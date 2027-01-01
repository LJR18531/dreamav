# 0.91.0 热路径 Rust 化：PE 导入/导出表与主动防御合并评估

本轮围绕四项要求推进：**Rust 化降低占用、优化现有功能、修复问题、提高主动防御速度**。所有改动均为静态/库级/微基准验证，**未启动 GUI、常驻 Guard 或内核驱动，未动态完整运行，未重打包 `dist/`**。

## 1. PE 导入/导出表解析与导入特征摘要下沉 Rust

### 新增 Rust 模块与直通 C ABI

- `rust/dreamav-core/src/peimports.rs`
  - 按 PE 规范解析导入表（OriginalFirstThunk/FirstThunk、32/64 位 thunk、序号导入、前向 512 字节字符串、RVA→文件偏移），语义逐行镜像 `dreamav/features/pe_features.py` 原 Python 实现；畸形/截断输入安全返回空结果。
  - 解析导出表（序号基址、函数/名称/序号表、转发器范围判定、空名计数、目录大小），同样保持原语义。
  - 新增导入特征预聚合 `ImportSummary`：在 Rust 内用 SHA-256 前 8 字节小端取模（与原 `stable_hash` 一致）直接生成 256 桶 DLL 计数、512 桶函数名计数、DLL 列表、每 DLL 函数数、函数/序号总数、去重小写函数名集合。
- `rust/dreamav-core/src/lib.rs`
  - 新增 `dreamav_pe_tables_json`：输入 PE 字节 + `pefile` 提取的扁平化节区四元组 + `SizeOfHeaders` + 位数，返回 `{imports, export, import_features}`。
  - 新增 `dreamav_pe_tables_summary_json`：同一解析器，但省略原始导入条目字符串，只返回 `{export, import_features}`，供特征提取热路径使用。
  - `system.info.scan` 登记新符号与 `pe_tables`/`pe_tables_summary` 标记。
- `dreamav/rust_core.py`
  - 绑定 `pe_tables()` / `pe_tables_summary()` 及 `pe_tables_available()` / `pe_tables_summary_available()`；旧 DLL 缺少符号或参数越界时返回 `None`。

### PE 特征提取接入与回退

- `dreamav/features/pe_features.py`
  - 原实现保留为 `_parse_import_table_python` / `_parse_export_table_python`；公开的 `parse_import_table`、`parse_export_table`、`parse_pe_tables` 优先走 Rust，失败自动回退纯 Python。
  - `_fill_pe` 优先走 `pe_tables_summary` 一次取回导出表与导入摘要；`_fill_imports` 直接使用 Rust 预聚合的桶计数/函数名集合，不再在 Python 中遍历 1000+ 导入函数逐条做 `stable_hash` 与 suspicious 匹配；`suspicious_apis` 因子最终仍为同样的排序去重集合。
  - 对比测试覆盖系统 PE：Rust 与 Python 的表结构、导入摘要计数、完整 1653 维向量与 `factors` **逐项精确相等**（`np.array_equal` + 字典全等）。

### 性能与内存（提取器/解析器层微基准，非实机全盘实测）

- 导入/导出解析（Python 参考 → Rust 摘要直通，min of 15）：

| 文件 | Python 参考 | Rust 摘要 | 速度 |
|---|---:|---:|---:|
| notepad.exe | 0.52 ms | 0.48 ms | 1.08× |
| kernel32.dll | 7.58 ms | 3.39 ms | 2.24× |
| shell32.dll | 4.41 ms | 2.32 ms | 1.90× |
| advapi32.dll | 3.85 ms | 1.78 ms | 2.16× |
| ntdll.dll | 10.13 ms | 2.67 ms | 3.79× |

- 完整 `PEFeatureExtractor.extract` 的 Python 堆峰值（`tracemalloc`）：kernel32 `857.1 → 769.1 KiB`（约 -88 KiB）、shell32 `540.6 → 487.6 KiB`（约 -53 KiB）、notepad `261.6 → 246.3 KiB`（约 -15 KiB）；advapi32/ntdll 基本持平（这两者导入表较小或导出表较大，峰值主要由 pefile 与共享向量构成）。
- cProfile 观察（仅用于定位热点，受 profiler 放大影响）：kernel32 的 `_fill_imports` 由约 11 ms 降至约 3 ms；提取器 Python 侧热点继续收缩，主要耗时现在集中在 Rust 共享尾部特征。

## 2. 主动防御：事件摄入 + 内置规则评估合并为一次 C ABI

### 实现

- `rust/dreamav-core/src/apirules.rs`：新增 `evaluate_loaded(context, limit)`，在已加载规则包上直接评估归一化上下文，不重新解析 JSON。
- `rust/dreamav-core/src/apiguard.rs`：新增 `ingest_handle_rules_json(handle, event_bytes, now, limit)`：事件 JSON 只解析一次，执行 Guard 摄入；当 Guard 无命中且未去重时，直接在归一化上下文上评估内置规则，返回 `{assessment, rules_ready, rule_evaluated, rule_matches}`。
  - `rules_ready=false` 表示规则包尚未加载/加载失败，Python 继续沿用原有后台预热与 Python 同语义回退；
  - 规则包已加载时，Python 不再二次编码/解析规则上下文，直接从返回的 `rule_matches` 生成冷却后的规则命中。
- `rust/dreamav-core/src/lib.rs`：新增直通 C ABI `dreamav_apiguard_ingest_rules_json`，并在 `system.info.apiguard` 登记 `direct_ingest_rules`。
- `dreamav/rust_core.py`：新增 `apiguard_ingest_rules()` / `apiguard_ingest_rules_available()`。
- `dreamav/api_guard.py`：`ApiBehaviorGuard.ingest_with_rules()`；非 Rust 后端、旧 DLL 或调用失败返回 `None`。
- `dreamav/guard/api_defense.py`：
  - Rust Guard 后端且内置规则已就绪时，`ingest_event` 先走合并调用；否则/失败时回退原 `guard.ingest` + `_collect_rule_findings` 路径；
  - `_collect_rule_findings(..., matches=...)` 支持复用预计算命中，冷却、统计、规则因子与事件输出保持不变；
  - 只有 `api_rulepack` 状态为 `ready` 时才启用合并路径，避免在规则预热/禁用/回退测试中改变原有语义。
- 微基准（事件摄入 + 规则评估，Python 侧守卫层，400 次均值参照，本机并行负载下）：合并路径约 **387 µs/事件**，原两步路径约 **472 µs/事件**，约 **1.22×**；命中/冷却/事件内容与旧路径逐字段一致。

## 3. 验证

- `cargo test --offline --lib`：**99 passed**（新增 `peimports` 4 项，覆盖节区映射、导入/导出解析与摘要、空/截断安全、扁平节区解码）。
- `tests/test_rust_hotpath_091.py`：**7 passed**（新 C ABI 可用性、Rust/Python 表与摘要精确对等、摘要提取与纯 Python 回退向量/因子精确对等、旧符号缺失回退、合并摄入与分开调用对等、管理器新旧路径结果与统计对等）。
- 联合回归（已部署 DLL）：
  - `test_rust_hotpath_091.py` + `090` + `089` + `test_active_defense_rust_084.py` + `test_api_guard_081.py` + `test_api_rulepack.py`：**507 passed**；
  - API Guard 其余回归（`context_042`、`enhance_077/080/082/083`）+ 特征回归（`test_features.py`、`test_pe_features_email.py`、`test_pe_lite.py`）：**395 passed**；
  - 实时扫描/实时 Rust 回归 5 文件：**29 passed / 2 failed**；两项失败为共享工作区既有规则数断言（测试写死 329，当前内置规则/内核规则摘要已扩至 335），与本次改动无关；本轮未修改这些断言或规则库。
- 已知既有失败：`tests/test_engine.py` 的 `test_scan_real_pe` / `test_cache_by_sha`（默认 `Config().engines.enabled` 含 hashes 导致本机白名单快速返回、缓存键为空），与本次改动无关，本轮未改 `engine.py`。

## 4. 部署

- 版本号：`0.91.0`。
- `rust/dreamav-core/dreamav_core.dll`：**2,915,840 字节**，SHA-256 `4CABD075D18B07E6648E35D4C449F1E2D11953EE3A96C6D598F11FBDE5A44CAC`。
- `rust/dreamav-core/dreamav-realtime.exe`：**374,784 字节**，SHA-256 `B0ADEEC7BFE45B6956209B3609F7EF552DB2D649A4FA457037CA4A412C46D445`。
- 未运行 GUI/常驻 Guard/驱动，未动态完整运行，未触发安全桌面；`dist/` 未重打包。

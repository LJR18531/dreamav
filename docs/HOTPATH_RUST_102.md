# 0.0.0.102 热路径 Rust 化：PE 节区特征直通 + 紧凑导出表摘要 + 只读 BITS 持久化巡检

本轮继续围绕 **Rust 化、降低占用、优化现有功能、修复问题、主动防御提速** 推进，版本号升为 **`0.0.0.102`**。核心有两条：把 PE 特征提取里仍然留在 Python 的节区特征计算与导出表统计搬到 Rust 直通路径；新增只读的 BITS 后台传输任务持久化巡检（CLI + Web API）。同时修复了两处过期测试夹具，使全量相关回归恢复绿色。**未启动 GUI、常驻 Guard 或内核驱动，未动态完整运行，未触发安全桌面，未重打包 `dist/`。**

## 1. 改动内容

### 1.1 Rust 预计算 PE 节区特征（`rust/dreamav-core/src/peinfo.rs`）

- `Section` 结构补充 `characteristics` 与 8 字节原始 `name`，`parse_pe_info` 解析节区时一并保存。
- 新增 `compute_section_features`，随 `dreamav_pe_info_json` 返回 `section_features = {"values": [168 f64], "sections": [...]}`，固定 **12 节 × 14 维**，顺序与 Python `_fill_sections` 完全一致：
  `present`、`name_hash`、`virtual_size_log`、`raw_size_log`、`raw_to_virtual`、`entropy`、`characteristics`、`is_readable`、`is_writable`、`is_executable`、`is_code`、`is_initialized`、`pad_ratio`、`packer_hint`。
- `name_hash` 复用 `peimports::stable_hash`，熵复用 `scan::shannon_entropy`，`packer_hint` 使用 `PACKER_SECTION_HINTS` 常量；保证与 pefile/Python 参考路径数值逐位一致。
- 仅对**标准布局**启用：ASCII 节区名、`get_PointerToRawData_adj() == PointerToRawData`；非标准/畸形 PE 省略 `section_features`，由 Python 原循环完整回退，不改变语义。
- `section_entropy_max`、`round(3)`、`high_entropy`、`packer_hint_sections` 仍由 Python 小循环按原公式生成 `factors`。

### 1.2 Python 直通（`dreamav/features/pe_features.py`）

- `_PEInfoView.__slots__` 增加 `_section_features`，构造时读取 `info.get("section_features")`。
- `_fill_sections` 在 `b.names is None` 且块长度完整（168 个值）时直通复制并构造 `factors`；条件不满足时完整回退原 Python 循环。`_Builder.extend` / `values` 未改，最终 1653 维向量与 `factors` 不变。

### 1.3 紧凑 PE 表摘要与独立 C ABI（`peimports.rs`、`lib.rs`、`rust_core.py`、`pe_features.py`）

- `peimports.rs` 新增 `ExportSummary`、`FeatureTablesSummary`、`summarize_exports`、`parse_feature_summary`。导出摘要仅包含 `num_functions / num_names / names_len / names_preview(前 20) / name_byte_counts(256 桶直方图) / name_len_max / name_len_sum / no_name / forwarders / ordinals_unique / ordinal_span / dir_size`，不再把完整导出名与序号数组跨 ctypes JSON 边界搬运。
- `lib.rs` 将 `pe_tables_json_impl` 末参改为 `mode: u8`（0 = full、1 = summary、2 = feature），新增 C ABI `dreamav_pe_feature_tables_json`，`system.info.scan.c_abi` 增加 `pe_feature_tables` 与 `dreamav_pe_feature_tables_json`。旧 `dreamav_pe_tables_summary_json` 与 `dreamav_pe_info_json` 契约保持不变。
- `rust_core.py` 注册 `pe_feature_tables` 符号，新增 `pe_feature_tables(data, sections, size_of_headers, is64)` 与 `pe_feature_tables_available()`。
- `pe_features.py` 新增 `_ExportSummary`；`_pe_tables_summary_rust` 优先调用 `rust_core.pe_feature_tables`，失败或旧 DLL 时回退 `rust_core.pe_tables_summary`；`_fill_exports` 支持 `_ExportSummary`，用 256 桶直方图 + numpy 按原式复现 `entropy_array` 与其余统计/因子。

### 1.4 新增只读 BITS 后台传输任务持久化巡检（`dreamav/scan/bits_guard.py`）

- Windows BITS 任务可被滥用于持久化下载执行（`NotifyCmdLine` 触发 powershell/cscript/mshta）与隐秘投递。新模块通过系统自带 Windows PowerShell `Get-BitsTransfer` **只读**查询当前用户任务，并在有权限时附加 `-AllUsers`；不创建、不修改、不完成、不取消任务，不执行 `NotifyCmdLine`；无权限查询 AllUsers 时在 `notes` 中明确记录。
- 支持离线 `records` 分析，便于测试与取证导入；解析兼容数组/单对象 JSON。
- 规则覆盖：
  - `NotifyCmdLine` 非空 → 至少 `high`；包含脚本宿主、命令行、编码执行、隐藏窗口、下载执行、UNC/临时目录/用户公共目录等 token → `critical`；
  - `FileList` 含可执行/脚本后缀 → `medium`；裸 IP 或可疑托管域（discord/telegram/ngrok/pastebin 等）→ `high`（叠加可执行载荷仍为 `high`）或 `medium`；
  - `DisplayName/Description` 含可疑命令/下载 token → `medium`；
  - 无 NotifyCmdLine、无可疑载荷的 Edge Component Updater/Windows Update 等系统更新任务保持 `none`，避免把日常更新误报为风险。
- 接入：
  - CLI `dreamav.cli` 新增 `bits-audit --limit --all --json` 与 `cmd_bits_audit`；
  - `dreamav/gui_web/api.py` 新增 `WebApi.bits_audit(limit=200, include_clean=False)`；
  - `dreamav/gui_web/server.py` 的 `_ALLOWED` 加入 `bits_audit`；
  - 为避开并行界面改动，本轮未改 `app.js/index.html` 添加专用卡片。

### 1.5 过期测试夹具修复

- `tests/test_engine.py` 的 `engine` 夹具由 `ScanEngine(Config(), use_cnn=False, use_yara=False, use_hashes=False, use_tree=False)` 改为 `ScanEngine(Config(), engines=["tree"])`。旧夹具已被新的配置优先级（`engines.enabled` 优先于 `use_*`）覆盖，默认配置里的哈希白名单会把系统 `notepad.exe` 直接短路，导致 `factors` 为空且不缓存；显式只启用 `tree` 既保留“轻量特征提取 + 缓存”测试意图，又验证了 `valid_pe` 与二次扫描 `cached=True`。
- `tests/test_realtime_rust_085.py` 将写死的规则数 `329` 改为 `builtin_rule_count()` 动态取值，并保留与 `len(rules)/len(summaries)/status rules` 的一致性断言，避免并行规则扩容后测试过期。

### 1.6 新增/更新回归测试

- `tests/test_rust_hotpath_101.py`（新，6 项）：紧凑表字段对照、紧凑导出 vs 旧完整路径 `extract` 全等、Rust 节区特征 vs Python 循环全等、`_fill_sections` 直通 vs 回退全等、异常紧凑 payload 回退、`_ExportSummary` 校验。
- `tests/test_bits_guard_101.py`（新，8 项）：正常 Edge 任务、critical `NotifyCmdLine`、high 普通通知、high 裸 IP exe、high 可疑域名 ps1、medium 描述 token、单对象 JSON 解析、Windows 实机只读枚举。
- Rust 既有单测中补充了 `peimports` 紧凑摘要断言与 `peinfo` `section_features` 断言。

## 2. 微基准（同机同进程配对，最小值/中位数；机器有并行负载）

### 2.1 `_fill_sections` 隔离（每文件 120 次交替 fast/legacy）

| 文件 | fast 最小 | 旧循环最小 | fast 中位 | 旧循环中位 |
|---|---:|---:|---:|---:|
| notepad.exe | 0.010 ms | 0.333 ms | 0.019 ms | 0.468 ms |
| kernel32.dll | 0.010 ms | 0.544 ms | 0.024 ms | 0.783 ms |
| ntdll.dll | 0.016 ms | 1.122 ms | 0.034 ms | 1.532 ms |

### 2.2 PE 表 C ABI 返回体量与调用耗时（每文件 12 次交替旧/新）

| 文件 | 旧 JSON 字符数 | 新 JSON 字符数 | 旧最小 | 新最小 | 旧中位 | 新中位 |
|---|---:|---:|---:|---:|---:|---:|
| notepad.exe | 10,580 | 11,466 | 0.511 ms | 0.486 ms | 0.570 ms | 0.608 ms |
| kernel32.dll | 85,677 | 37,894 | 2.779 ms | 2.075 ms | 3.433 ms | 2.845 ms |
| ntdll.dll | 79,480 | 4,246 | 1.923 ms | 1.157 ms | 3.012 ms | 1.765 ms |
| shell32.dll | 53,330 | 31,287 | 1.577 ms | 1.544 ms | 2.680 ms | 2.304 ms |

ntdll 导出名极多，紧凑摘要把跨边界 JSON 从约 79 KB 降到 4.2 KB（约 -94.7%），调用最小耗时约 -40%；kernel32 约 -56% 体量、约 -25% 耗时。notepad 体量略增是因为 `pe_info` 现在同时返回 168 个节区特征值，属于预期。

### 2.3 `PEFeatureExtractor.extract` 配对（每文件 12 次，同进程交替禁用/启用两项优化）

| 文件 | 旧最小 | 新最小 | 旧中位 | 新中位 |
|---|---:|---:|---:|---:|
| notepad.exe | 5.52 ms | 4.80 ms | 6.47 ms | 6.02 ms |
| kernel32.dll | 15.01 ms | 12.73 ms | 16.84 ms | 15.00 ms |
| ntdll.dll | 25.75 ms | 25.33 ms | 32.74 ms | 28.08 ms |
| shell32.dll | 50.68 ms | 45.17 ms | 57.92 ms | 48.58 ms |

说明：测量时机器存在并行评测/测试负载，wall-clock 有波动；上表是**同进程配对**最小/中位结果，仅用于衡量本轮被替换段的收益，不据此声称实机端到端提速倍数。ntdll 当前主要耗时已集中在 Rust 共享特征与导入表解析，Python 侧可压缩空间进一步变小。

## 3. 正确性验证

- Rust：`cargo test --offline --lib` **104 passed**；release 构建成功（仅既有 `src/apiguard.rs:6078` `unused_parens` warning）。
- 新 release DLL 先通过 `DREAMAV_RUST_CORE_LIB` 指向 `target/release/dreamav_core.dll` 跑 `test_rust_hotpath_101.py + 093 + 091 + test_bits_guard_101.py`：**24 passed**。
- 部署 DLL 后（不设置 `DREAMAV_RUST_CORE_LIB`）联合回归：
  `test_rust_hotpath_093/092/091/090/089/101` + `test_features` + `test_pe_features_email` + `test_pe_lite` + `test_bits_guard_101` + `test_active_defense_rust_084` + `test_api_guard_081` + `test_api_rulepack`：**533 passed in 20.76s**。
- 修复过期夹具后复跑 `test_engine.py + test_realtime_rust_085.py`：**26 passed**（修复前 4 failed / 22 passed）。
- 实机只读验证：
  - `python -m dreamav.cli bits-audit --limit 3 --all` 成功，检查 10 项当前用户 BITS 任务，风险 0 / 失效 0 / 正常 10（均为 Edge Component Updater），并记录 `all_users: Access is denied (0x80070005)`，exit 0；
  - `WebApi().bits_audit(limit=5, include_clean=True)` 返回 `ok=True, total=10, risky_count=0, clean_count=10, scope_counts={"current_user": 10}`，items 长度 5；
  - `rust_core.pe_feature_tables_available()` 为 `True`；`dreamav.__version__ == "0.0.0.102"`。
- 本轮未启动 GUI/常驻 Guard/内核驱动，未触发安全桌面，未执行恶意样本或第三方安全软件，`dist/` 未重打包。

## 4. 部署

- 版本号：`dreamav/__init__.py` 的 `__version__` 已改为 **`0.0.0.102`**（二进制替换，保留原文件其余字节）。
- `rust/dreamav-core/dreamav_core.dll` 已部署：**2,970,624 字节**，SHA-256 `99D0AC3F975F7114ACAE64B5585650ED1540D57BE6A4CF4A00B4239DF65D2EF9`；`target/release/dreamav_core.dll` 同 hash/同大小。
- `dreamav-realtime.exe` 本轮未改动。

## 5. 已知限制与后续

- BITS 巡检当前通过 PowerShell 只读枚举，普通权限只能看到当前用户任务；管理员权限可覆盖 AllUsers。该模块定位为“发现 + 证据”，未接自动处置（不自动删除/取消任务，符合只读安全边界）。
- WebUI 尚未增加 BITS 巡检专用卡片，API/CLI 已可用，后续可在不覆盖并行 UI 改动的前提下接入。
- 生产环境如需定时巡检，建议由现有巡检调度器低频调用 `bits_audit`，避免频繁拉起 PowerShell 带来额外开销。

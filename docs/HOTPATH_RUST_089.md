# 0.89.0 热路径 Rust 化与主动防御直通 ABI

本轮继续围绕「Rust 化、降占用、主动防御好用」推进，范围是实时/扫描热路径的非 PE 特征提取与主动防御事件评估链路。

## 1. 非 PE 特征提取下沉 Rust

- 新增 `rust/dreamav-core/src/pefeatures.rs`，按 `dreamav/features/pe_features.py` 的非 PE 零填充分支逐项实现：通用统计（文件大小对数、文件/头尾 1KB 熵）、parse_error 标记、9 项字符串统计（ASCII/UTF-16LE 字符串计数与长度、URL/IP/邮箱/注册表键计数）、48 项关键字（ASCII 大小写无关，重叠匹配）、256 桶字节直方图与 16×16 字节熵网格。
- 新增直通 C ABI `dreamav_pe_nonpe_features(data, len, out_f32, cap, meta)`，写入 1653 个 `f32` 与元数据；`0` 成功、`1` 表示 PE 输入（继续交给 Python PE 分支）、负值为参数/内部错误，不 panic 崩溃。
- `rust_core.py` 新增 `nonpe_features()` / `nonpe_features_available()`（旧 DLL 缺符号时返回 `None`）；`PEFeatureExtractor.extract()` 在输入不是 PE 时优先走 Rust，异常或旧 DLL 自动回退 `_extract_python()`；PE 及其它分支保持不变。
- 同时修复 `extract()` 的边界行为：坏输入（如 `None`）仍由 `_extract_python()` 统一降级为带 `error` 的 `ExtractResult`，不会向外抛异常。

### 一致性验证

对空数据、3B 文本、59B JS、272B PowerShell、混合 NUL/UTF-16LE、4KB 二进制、405KB/1MB 文本、PE 头夹具逐一对比 Rust 路径与 Python 参考路径：

- 特征向量最大绝对误差 **0**（`max_diff = 0`），`factors` 字典完全相等，`ok` 一致；
- PE 输入确认不调用 Rust 非 PE 入口。

### 性能（同机微基准，特征提取层，非真实流量/非完整扫描）

| 样本 | Rust 路径中位数 | Python 参考路径中位数 | 加速 |
|---|---:|---:|---:|
| 59B JS | 0.0495 ms | 0.2769 ms | 5.59× |
| 272B PowerShell | 0.0609 ms | 0.3911 ms | 6.42× |
| 4KB 二进制 | 0.1486 ms | 0.6706 ms | 4.51× |
| 405KB 文本 | 8.3347 ms | 38.0703 ms | 4.57× |
| 1MB 文本 | 21.3703 ms | 100.1750 ms | 4.69× |

`tracemalloc` 统计 5 次 405KB 特征提取的 Python 峰值分配：Python 参考路径 **6342.6 KiB**，Rust 路径 **47.6 KiB**（临时列表/集合/数组分配显著减少）。

## 2. 主动防御热路径直通 C ABI

- `apirules.rs` 新增 `evaluate_from_json_bytes(input, limit)` 与 C ABI `dreamav_apirules_evaluate_json(ctx_ptr, ctx_len, limit)`：直接接收上下文 JSON 字节，不再构造 `{"op":"apirules.evaluate","context":...}` 请求信封；返回与 JSON 操作相同的 `{backend,count,matches}`。
- `apiguard.rs` 新增 `ingest_handle_json(handle, event_bytes, now)` 与 `event_for_json_bytes(assessment, finding)`，对应 C ABI `dreamav_apiguard_ingest_json` / `dreamav_apiguard_event_for_json`：只解析一次事件/评估 JSON，省去通用 dispatch 的请求 Value 构造和 `event` 克隆。
- `rust_core.py` 新增 `apirules_evaluate()`、`apirules_uses_direct_evaluator()`、`apiguard_ingest()`、`apiguard_event_for()`；旧 DLL 缺符号时分别退回 `apirules.evaluate` / `apiguard.ingest` / `apiguard.event_for` JSON 调用。
- `api_rulepack.py` 的 `_rust_evaluate_builtin()` 优先走直通评估并上报 `evaluate_mode`（`direct-c-abi` / `json-dispatch`）；`ApiBehaviorGuard.ingest()` / `event_for()` 在 Rust 后端下优先走直通 ABI，异常保持原有 Python 回退。
- 主动防御可用性：`ApiDefenseManager.status()["api_rules"]` 增加 `evaluate_mode`；WebUI 运行状态显示「Rust 规则评估（直通 C ABI）」；一键自检 `rulepack_block` 明细显示「评估器 Rust 直通 C ABI」。自检仍为 5 项、不加载驱动、不结束进程、不写真实统计。

### 性能（同机微基准，合成事件，非真实流量）

- 内置规则评估 400 次均值：直通 C ABI **0.1373 ms/次**，通用 JSON dispatch **0.2014 ms/次**（约 **1.47×**）；命中结果逐字段一致（例如 `dreamav.api.memory_injection.remote_write_lsass`）。
- `apiguard` 摄入 250 次均值：直通 **0.2387 ms/次**，通用 JSON **0.2491 ms/次**（约 1.04×，事件归一化本身占比高；直通仍省去信封解析与 `event` 克隆）；返回结构与 JSON 路径一致。
- `apiguard.event_for` 直通结果与 JSON dispatch 完全一致（`dreamav.event.v1`）。

## 3. 测试与部署

- 新增 `tests/test_rust_hotpath_089.py`：**7 passed**（Rust/Python 特征一致性、Rust 快速路径接线、旧 DLL 回退、坏输入降级、规则评估直通与回退、事件摄入/event_for 跳过 JSON dispatch、主动防御状态/自检/UI 文案）。
- 特征与 0.88 回归：`tests/test_features.py`、`tests/test_pe_features_email.py`、`tests/test_rust_hotpath_089.py`、`tests/test_local_tts_rust_088.py`、`tests/test_tts_rust_087.py` 联合 **30 passed in 10.42s**。
- Rust：`cargo test --offline --lib` **94 passed**（含新增 `pefeatures` 5 项、直通特征/主动防御 ABI 往返 1 项、直通规则评估一致性 1 项；此前并行任务提到的 `apirules.rs` 测试编译错误已随本轮测试断言修正）。
- 主动防御回归：8 个规则/防御测试文件联合 **878 passed in 12.37s**；`tests/test_api_guard.py` **78 passed in 1.91s**；`tests/test_api_guard_enhance_089.py` + `tests/test_guard_self_attest_089.py` **10 passed**。
- AI / 实时 / UI 11 个测试文件联合 **65 passed in 14.94s**；`node --check app.js`、`py_compile`（`rust_core.py`、`pe_features.py`、`api_rulepack.py`、`api_defense.py`、`api_guard.py`）、`git diff --check` 通过。
- 部署：`rust/dreamav-core/dreamav_core.dll` **2,869,760 字节**，SHA-256 `19B96FE8B64A7F57C19244C4A15BE3E654A1F9347A9596C228759DD546CAC873`；`dreamav-realtime.exe` **374,272 字节**，SHA-256 `91E559EA8A5C1D88D6435E1887F1DBA6ECABCA18D1FC42F1BBF3C01FC0571BE5`。该 DLL 同时包含共享工作区并行任务的 59 个 API 检测器改动。
- 未启动 DreamAV GUI / 常驻 Guard / 驱动，未触发安全桌面；`dist/` 未重新打包；未做真实流量实测，性能数据均为同机微基准。
- 备注：`tests/test_engine.py` 有 2 项失败（`notepad.exe` 命中本机白名单快捷返回导致 `factors` 为空、缓存断言失败），来自共享工作区既有白名单/引擎改动，与本轮改动无关，未改动该文件。

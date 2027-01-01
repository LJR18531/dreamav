# 0.82.0 API 级主动防御增强说明（6 个新行为链检测器 + 定向阻断检测器）

本版本在 0.80/0.81 基础上继续强化 API 级主动防御：行为链检测器由 36 个（含 0.81 的 `amsi_evasion_abuse`）增加到 **42 个**，新增 `credential_query` 与 `debug_attach` 两个操作族，并在 `ApiDefenseManager` 中新增 `block_detectors` 定向阻断策略。Python 引擎（`dreamav/api_guard.py`）与 Rust 原生核心（`rust/dreamav-core/src/apiguard.rs`）保持检测语义、评分、标题与 reason 逐字段对等。

> 能力边界不变：本模块只产出检测结论与阻断/终止**建议**（`decision.block` / `terminate`），真正的同步拒绝由 `native/api_hook` 或合作加载器执行；ETW-TI 属事后遥测，不能回滚已完成调用。本次未改动驱动、未新增常驻进程、未启动 GUI/Guard 服务。

## 1. 新增 6 个行为链检测器

| 检测器 | 触发场景 | 严重度 / 评分 | 标题 |
| --- | --- | --- | --- |
| `credential_store_abuse` | `credential_query`（`CredReadW/A`、`CredEnumerateW/A`、`CredWriteW/A`、`CredDeleteW/A`）读取/枚举/写入/删除 Windows 凭据管理器凭据；跳过 Windows/Program Files 可信调用方 | 可疑/未知路径 critical 94，否则 high 86 | Windows 凭据管理器访问 |
| `debug_attach_abuse` | `debug_attach`（`DebugActiveProcess` / `NtDebugActiveProcess`）：目标为关键/安全进程（`lsass/winlogon/wininit/services/csrss/smss` 或 `msmpeng/securityhealthservice/...`）critical 95；目标为 `browser_targets` 浏览器进程按调用方可信度 critical 94 / high 86；其他目标仅在可疑/未知路径调用方时 high 86；可信调试器附加普通进程不报 | critical / high | 敏感进程调试附加 / 浏览器进程调试附加 / 可疑进程调试附加 |
| `file_assoc_hijack_abuse` | `registry_set` 写入 `\Classes\.<敏感扩展>\shell\open\command` 或 `exefile/txtfile/comfile/batfile/cmdfile/regfile/...` 的 `shell\open\command` 默认值，且命令含可疑路径/LOLBin/URL/脚本宿主/`cmd.exe /c`/编码标记 | 可疑调用方或 LOLBin/URL 等标记 critical 94，否则 high 86 | 文件关联/打开命令劫持 |
| `office_macro_abuse` | `registry_set` 写入 `\Microsoft\Office\...\Security`：`VBAWarnings=1`、`BlockContentExecutionFromInternet=0/false` 为 critical；`AccessVBOM=1/true` 为 high（可疑调用方 critical）；`\Security\Trusted Locations\...` 的 `Path` 指向 Temp/AppData/ProgramData/Users\Public/Downloads/UNC/HTTP 可疑位置为 critical | critical 94 / high 86 | Office 宏安全/受信任位置篡改 |
| `lolbin_command_abuse` | `process_create`：`certutil -urlcache/-verifyctl` + URL、`bitsadmin /transfer` + URL、`mshta` + URL/`javascript:`/`vbscript:`、`regsvr32` + `scrobj.dll` 或 `/i:http`、`rundll32` + `javascript:`/URL | 编码/脚本协议/scrobj/可疑路径 critical 94，否则 high 86 | LOLBin 下载/脚本执行命令行 |
| `root_cert_install_abuse` | `registry_set` 写入 `\SystemCertificates\Root\Certificates\` 或 `\SystemCertificates\Root\ProtectedRoots` 根证书存储；跳过 Windows/Program Files 可信调用方 | 可疑/未知路径 critical 94，否则 high 86 | 根证书存储写入/安装 |

### 误报控制

- `credential_store_abuse` / `root_cert_install_abuse` 跳过 Windows/Program Files 可信调用方（正常系统凭据访问与证书更新不报）；
- `debug_attach_abuse` 仅在敏感/安全/浏览器目标或可疑调用方时触发，可信调试器附加普通进程放行；
- `file_assoc_hijack_abuse` 仅匹配敏感扩展/系统 progid 的默认打开命令且命令可疑时触发，`OtherName` 非默认值、良性 `notepad.exe "%1"`、非敏感扩展不报；
- `office_macro_abuse` 仅对危险宏安全值与可疑受信任位置触发，`VBAWarnings=4`、Program Files 受信任位置不报；
- `lolbin_command_abuse` 仅匹配高置信下载/脚本命令行组合，`certutil -hashfile`、`bitsadmin /list`、`mshta about:blank` 等只读/无载荷命令不报。

## 2. 新操作族与归一化

- `API_OPERATIONS` 新增 `credential_query`、`debug_attach`（Python 与 Rust 同步），并加入非跨进程本地评估白名单与 `ApiDefenseManager._RULE_EVALUABLE_OPERATIONS`；
- 新增凭据管理器别名：`CredReadW/A`、`CredEnumerateW/A`、`CredWriteW/A`、`CredDeleteW/A`（`credential_query`，family=`credential`）；
- 新增调试附加别名：`DebugActiveProcess`、`NtDebugActiveProcess`（`debug_attach`，family=`process`）；Python `_API_TABLE`、Rust `lookup_api` 与 `supported_api_names` 同步；
- `API_OPERATIONS` 由 39 项扩展为 41 项、检测器 42 个、规范 API 名同步增加；Rust `Stats.detector_counts` 扩展为 `[u64; 42]`，`apiguard.info` 返回 42 个检测器。

## 3. 新增：定向阻断检测器（`ApiDefenseManager.block_detectors`）

实现位置：`dreamav/guard/api_defense.py`。

- **策略键**：`block_detectors`（默认 `[]`；接受字符串或列表，≤64 项、自动去重；条目必须是 `DETECTORS` 中的检测器或 `kill_chain_correlation`，非法类型/未知名称抛 `ValueError`）。
- **语义**：即使全局为 `mode="monitor"`，当同步 API 调用（`synchronous=true`）的 findings 命中 `block_detectors` 中任一检测器且当前决策尚不是 `block` 时，将决策改为 `action="block"`、`detector=<最高严重度/分值的命中检测器>`、`severity`/`reason` 取该 finding、`block=true`、`enforce=true`、`matched=true`；原有 `block/terminate` 决策不降级；异步事件不应用定向阻断。
- **统计与状态**：`stats.block_detector_blocks` 计数；`status.block_detectors` 暴露当前列表；`reset()` 保留配置、仅清零统计。
- **用途**：生产环境保持 `monitor` 默认低噪声观测，仅将高置信检测器（如 `office_spawn_abuse`、`credential_store_abuse`、`root_cert_install_abuse`、`kill_chain_correlation`）列入定向阻断，配合同步钩子按 `decision.block` 拒绝调用。

## 4. 验证与构建

- **Rust 核心**：`cargo test --offline --lib` **83 passed**；`cargo build --release --offline` 重建并部署 `rust/dreamav-core/dreamav_core.dll`（2,647,040 字节，SHA-256 `a65481d1e2098394dc0ee9539f5fbd37b3f06d9b0adea61ba4d0bc88331198ba`）；`apiguard.info` 返回 42 个检测器；Python/Rust 对等脚本对 23 组正负例检测结果逐字段一致。
- **新增回归**：`tests/test_api_guard_enhance_082.py` **100 passed**，覆盖 6 个检测器双后端正负例、评分/严重度/标题/reason 断言、11 个新 API 别名归一化、`block_detectors` 默认值与非法值校验、monitor 模式下定向同步阻断、非目标检测器不升级、异步事件不阻断、`kill_chain_correlation` 定向阻断、`reset()` 保留配置。
- **联合回归**：API 防护相关 12 个测试文件（`test_api_guard.py`、`test_api_guard_context_042.py`、`test_api_guard_enhance_077.py`、`test_api_guard_enhance_080.py`、`test_api_guard_081.py`、`test_api_guard_enhance_082.py`、`test_api_rulepack.py`、`test_kernel_api_guard.py`、`test_native_api_hook.py`、`test_partner_api_guard_150/160/170.py`）**905 passed in 26.84s**；同步修正 `test_api_guard_081.py` 中对检测器总数 36 的硬编码断言为动态计数。

## 5. 启用建议

- 仅想对高置信场景执行调用前阻断而不开启全局 `protect`：`configure({"block_detectors": ["office_spawn_abuse", "credential_store_abuse", "root_cert_install_abuse", "debug_attach_abuse"], "mode": "monitor"})`；
- 同时启用多阶段攻击链与定向阻断：`configure({"kill_chain_threshold": 3, "kill_chain_window_s": 600, "block_detectors": ["kill_chain_correlation"]})`；
- 相关文档：`docs/API_ACTIVE_DEFENSE_20261225.md`（总览，含 42 个检测器表、`credential_query`/`debug_attach` 与 `block_detectors` 说明）。

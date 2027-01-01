# 0.77.0 API 级主动防御增强说明（7 个新行为链检测器 + 高危熔断）

本版本在既有 API 级主动防御（`dreamav/api_guard.py` Python 引擎 + `rust/dreamav-core/src/apiguard.rs` Rust 原生核心 + `dreamav/guard/api_defense.py` 管理器）上新增 **7 个行为链检测器**、1 条本地评估操作与 2 个策略键，并在管理器层新增 **critical 高危熔断**策略。行为链检测器由 22 个扩展为 **29 个**，Python 与 Rust 双后端在检测器名、严重度、评分、标题与 reason 上逐字段对等。

> 能力边界（沿用既有规则）：行为链与熔断只产出**检测结论与阻断建议**（`decision.block` / `action="block"` / `terminate`）。真正拒绝 API 调用由同步钩子（`native/api_hook`）或合作加载器在调用前按 `decision.block` 执行；ETW-TI 属事后遥测，不能回滚已完成调用。本次未改动驱动、未新增常驻进程、未启动 GUI/Guard 服务。

## 1. 新增 7 个行为链检测器

定义位置：`dreamav/api_guard.py` 的 `DETECTORS` 与 `_PythonApiBehaviorGuard._detect()`；Rust 对等实现位于 `rust/dreamav-core/src/apiguard.rs` 的 `enum Detector` / `detect()`。

| 检测器 | 触发场景 | 严重度 / 评分 | 标题 |
| --- | --- | --- | --- |
| `lateral_execution_abuse` | `process_create` 的命令行命中横向远程执行：psexec / wmiexec / smbexec / atexec / dcomexec / crackmapexec / evil-winrm、`wmic /node:`、`winrs -r:`、`schtasks /s`、`sc \\host create\|start\|config\|stop\|delete`、`Invoke-Command`/`Enter-PSSession`/`New-PSSession`、向 `admin$`/`ipc$` 复制（copy/xcopy/robocopy） | critical 93（含可疑路径/编码参数/`\\`+`admin$`/`ipc$`）或 high 86 | 横向移动远程执行命令 |
| `process_masquerade_abuse` | `process_create` 的映像基名属于系统进程名（`_SYSTEM_PROCESS_BASENAMES`，如 lsass.exe、svchost.exe、explorer.exe、services.exe、csrss.exe、winlogon.exe 等 18 个），但实际路径不在 `\Windows\System32` / `\Windows\SysWOW64` | 可疑路径 critical 93、其他路径 high 85、裸文件名 high | 系统进程名伪装 |
| `registry_secret_abuse` | `registry_query` 访问凭据注册表路径：`HKLM\SAM\SAM`、`HKLM\SECURITY\Policy\Secrets`、`HKLM\SECURITY\Cache`、`...\Control\LSASecrets`、`...\LSA\DPAPI`（兼容 `\Registry\Machine\`、`\Registry\User\`、`HKEY_LOCAL_MACHINE\` 等别名）；调用方可疑为 critical 94，否则 high 86 | critical 94 / high 86 | 敏感凭据注册表查询/枚举 |
| `mass_file_abuse` | 同一主体在行为链窗口内累计 `file_delete` + `file_move` 次数达到 `mass_file_threshold`（默认 10，范围 3..64），且调用方不是 Windows 可信目录（Windows/Program Files） | 可疑 critical 94 / other high 88 | 批量文件删除/移动 |
| `browser_secret_abuse` | 目标映像基名匹配 `browser_targets`（默认 chrome.exe / msedge.exe / firefox.exe / brave.exe / opera.exe / vivaldi.exe / chromium.exe / iexplore.exe），操作为 read / write / dump / token，或 `open_process` 且 `desired_access` 命中凭据访问掩码；调用方位于 Windows/Program Files 时跳过 | 可疑 critical 94 / other high 86 | 浏览器进程凭据/内存访问 |
| `account_manipulation_abuse` | `process_create` 命令行：`net user ... /add`（high）、`net localgroup administrators ... /add`（critical 92）、`net user ... /active:yes`（critical）、`New-LocalUser`（high）、`Add-LocalGroupMember ... administrators`（critical） | critical 92 / high 85 | 账户创建/提权命令 |
| `firewall_tamper_abuse` | `process_create` 命令行：`netsh advfirewall ... state off`、`netsh firewall ... opmode disable`/`mode=disable`、`Set-NetFirewallProfile ... -Enabled False\|$false\|0` | critical 93 | 防火墙配置关闭/禁用 |

误报控制要点：

- `process_masquerade_abuse` 仅检查基名与目录，`C:\Windows\System32\svchost.exe` 等正常位置不触发；
- `registry_secret_abuse` 只在 `registry_query` 操作评估，且 `registry_query` 已加入非跨进程本地评估白名单（见第 2 节），因此不会改变远程事件的行为链语义；
- `mass_file_abuse` 仅统计同一主体窗口内的删除/移动次数，Windows/Program Files 系统维护不触发；阈值可配置；
- `browser_secret_abuse` 跳过 Windows 与 Program Files 下的调用方（浏览器自身更新/安装程序），目标列表可配置；
- `account_manipulation_abuse` / `firewall_tamper_abuse` 只匹配具体命令形态（如 `administrators ... /add`、`Set-NetFirewallProfile ... -Enabled False`），普通 `net user` 查询、普通 `netsh` 查看不命中。

## 2. 操作白名单与策略

- **本地评估操作白名单**：Python `_ingest_context` 与 Rust `ingest_context` 的非远程事件评估操作列表追加 `"registry_query"`，使 SAM/SECURITY/LSA 注册表查询/枚举进入行为链；原有操作列表与远程判定不变。
- **新增策略键**（`Policy` / `DETECTORS` 同步暴露于 Python 与 Rust，`ApiDefenseManager.configure()` 透传）：

| 键 | 类型与范围 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `browser_targets` | 非空字符串 glob 列表 | chrome.exe / msedge.exe / firefox.exe / brave.exe / opera.exe / vivaldi.exe / chromium.exe / iexplore.exe | 受保护的浏览器目标进程，用于 `browser_secret_abuse` |
| `mass_file_threshold` | 整数 3..64 | 10 | `mass_file_abuse` 窗口内删除/移动次数阈值 |

`configure()` 对 `browser_targets` 做非空校验与通配规范化（`/` → `\`、小写匹配），对 `mass_file_threshold` 做整数范围校验（越界或非整数抛 `ValueError`）；`policy()` / `status()` 均返回两项当前值。

- **Rust 核心**：`Stats.detector_counts` 由 `[u64; 22]` 扩展为 `[u64; 29]`，`apiguard.info` 返回 29 个检测器；`detect()` 在 `BehaviorContextChain` 之前插入 7 个分支，行为链历史窗口（按 actor + target）与 Python 保持一致。Rust 常量 `DEFAULT_BROWSER_TARGETS`、`MASS_FILE_DEFAULT/MIN/MAX_THRESHOLD`、`SYSTEM_PROCESS_BASENAMES`、`SECRET_REGISTRY_PREFIXES`、`LATERAL_TOOL_MARKERS`、`LATERAL_PS_MARKERS`、`LATERAL_ENCODED_MARKERS` 与 Python 常量同源同步。

## 3. 新增：critical 高危熔断（`ApiDefenseManager`）

实现位置：`dreamav/guard/api_defense.py`。

- **策略键**：`auto_block_after_critical`（布尔，默认 `False`，属于 `_LOCAL_POLICY_KEYS` 与 `DEFAULT_API_DEFENSE_POLICY`）。非布尔值抛 `ValueError`。
- **熔断触发**：仅当 `mode == "protect"` 且开关开启，同一主体（键为 `subject.pid` + `subject.create_time`；`pid <= 4` 的系统进程不熔断）在一次 `ingest_event` 中出现**非 `actor_fuse` 来源**的 critical finding（行为链命中或内置 API 规则命中）时登记熔断，有效期 `_FUSE_TTL_S = 300.0` 秒；熔断表上限 `_FUSE_MAX_ENTRIES = 256`，按 LRU 淘汰，过期条目按最近事件时钟裁剪。
- **熔断期内行为**：对该主体后续 `synchronous=True` 的 API 调用，若原 decision 不是 `block`，则强制改为：
  - finding：`detector="actor_fuse"`、`severity="critical"`、`score=99.0`、`title="高危行为链熔断"`、`source="actor_fuse"`；
  - decision：`action="block"`、`detector="actor_fuse"`、`block=True`、`enforce=True`、`matched=True`、`terminate=False`；
  - 计入 `stats.fuse_blocks`；首次触发熔断累计 `stats.fuse_tripped`。
- **保留原检测**：若本次调用本身已有更高优先级阻断（如行为链与内置规则同时给出 block），保留原检测器，仅由该次 critical 触发后续熔断；同一主体在熔断期内再次触发 critical 会刷新 TTL。
- **monitor 模式**：不触发、不消费熔断（只告警原则不变）。
- **生命周期**：`configure({"auto_block_after_critical": False})` 与 `reset()` 清空熔断表；`status()` 增加 `auto_block_after_critical`、`fuse: {enabled, ttl_s, active}`，`stats` 增加 `fuse_tripped`、`fuse_blocks`。
- **时钟**：`status()` 使用最近一次 `ingest_event` 的时间戳（`_last_clock`）裁剪熔断表，避免测试/回放注入的非单调时间戳与系统 `time.monotonic()` 混用导致状态误判。

## 4. 验证与构建

- **Rust 核心**：`cargo test --offline` 80 passed；`cargo build --release --offline` 重新构建并部署 `rust/dreamav-core/dreamav_core.dll`（2,575,360 字节，SHA-256 `4313317623b615f4b5a9576b513bc511f650a36f8c7c5772eb4a151a53506a8e`）；`apiguard.info`（`backend="rust"`）返回 29 个 detectors、`browser_targets` 默认列表与 `mass_file_threshold=10`。
- **新增回归**：`tests/test_api_guard_enhance_077.py`，共 100 项，覆盖 7 个检测器的正例/负例（Python 与 Rust 双后端）、策略默认值与非法值校验、阈值与行为链窗口、可信调用方跳过、自定义 `browser_targets`、Python/Rust 逐字段一致性，以及熔断的默认关闭、protect 阻断、TTL 过期、其他进程隔离、monitor 不熔断、关闭与 reset 清表、同步 critical 保留原检测器并触发下一次熔断。
- **联合回归**：13 个相关测试文件 **758 passed in 27.36s**（含 `test_api_guard.py`、`test_api_rulepack.py`、`test_guard_kernel_api.py`、`test_api_defense*` 等）；`py_compile` 通过。
- **真实边界**：全程未启动 GUI / Guard 服务 / 驱动，不触发安全桌面，未修改系统设置；`dist/` 未重新打包。

## 5. 接入建议

- 生产环境如希望自动阻断高危主体后续调用：在 `protect` 模式下设置 `configure({"auto_block_after_critical": True})`，并在同步钩子/加载器中按 `decision.block` 真正拒绝调用；若只希望观察熔断命中，可保持默认 `False`。
- 如需按业务调整浏览器保护范围或批量文件阈值：通过 `configure({"browser_targets": [...], "mass_file_threshold": 20})` 设置，Rust 与 Python 后端会同步生效。
- 相关文档：`docs/API_ACTIVE_DEFENSE_20261225.md`（API 主动防御总览，含 29 个检测器表格与策略说明）。

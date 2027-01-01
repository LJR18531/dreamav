# 0.83.0 API 级主动防御增强说明（6 个低误报持久化/劫持检测器）

本版本在 0.82.0 基础上继续扩展 API 级主动防御：行为链检测器由 42 个增加到 **48 个**，全部聚焦 `registry_set` 高置信持久化/劫持面，并以严格路径/异常值条件压低误报。Python 引擎（`dreamav/api_guard.py`）与 Rust 原生核心（`rust/dreamav-core/src/apiguard.rs`）保持检测语义、评分、标题与 reason 逐字段对等。

> 能力边界不变：本模块只产出检测结论与阻断/终止**建议**（`decision.block` / `terminate`），真正的同步拒绝由 `native/api_hook` 或合作加载器执行；ETW-TI 属事后遥测，不能回滚已完成调用。本次未改动驱动、未新增常驻进程、未启动 GUI/Guard 服务。

## 1. 新增 6 个行为链检测器

| 检测器 | 触发场景（均为 `registry_set`） | 严重度 / 评分 | 标题 |
| --- | --- | --- | --- |
| `shell_folder_abuse` | `Explorer\User Shell Folders` / `Shell Folders` 的 Startup / Common Startup / Desktop / Common Desktop / Personal / AppData / Local AppData / Programs / Common Programs / Recent 被修改，且数据不以对应标准后缀结尾（如 `\Start Menu\Programs\Startup`、`\Desktop`、`\Documents`、`\AppData\Roaming`、`\AppData\Local`、`\Start Menu\Programs`、`\Recent`）或指向 UNC/HTTP(S) | 可疑调用方或 UNC/URL critical 94，否则 high 86 | 用户 Shell 文件夹重定向劫持 |
| `native_messaging_abuse` | 写入浏览器 `\NativeMessagingHosts` 键默认值，数据位于 Temp/Windows Temp/Users\Public/Downloads/回收站、为 UNC/HTTP(S)，或以 `.exe/.dll/.bat/.cmd/.ps1/.vbs/.js/.msi/.scr/.lnk` 结尾 | 可疑调用方/UNC/URL/可执行后缀 critical 94，否则 high 86 | 浏览器本机消息宿主注册篡改 |
| `print_provider_abuse` | 写入 `\Control\Print\Monitors\`、`\Providers\` 或 `\Print Processors\` 配置，数据位于用户可写/UNC/URL 或为 Windows 目录外 `.dll/.exe`；跳过 Windows/Program Files 调用方 | 可疑调用方 critical 94，否则 high 86 | 打印提供程序/监视器注册劫持 |
| `lsa_package_abuse` | 写入 `\Control\Lsa`（含 `\OsConfig`）的 `Security Packages` / `Authentication Packages` / `Notification Packages`，数据含可疑路径（Temp/AppData/ProgramData/Public/Downloads/回收站）、`.dll`、UNC/URL 或非可信路径；跳过 Windows/Program Files 调用方 | 可疑调用方 critical 94，否则 high 86 | LSA 认证/安全包配置篡改 |
| `office_addin_abuse` | 写入 `\Microsoft\Office\...\Addins\`：`Manifest`/`ManifestPath` 指向 Temp/Windows Temp/Users\Public/Downloads/回收站/UNC/HTTP(S) 或 Windows 目录外可执行/脚本后缀（`.exe/.dll/.ps1/.vbs/.js/.hta/.bat/.cmd`）为 critical 94 或 high 86；可疑调用方把 `LoadBehavior` 设为 `3/16/18`（启动加载）为 high 86 | critical 94 / high 86 | Office 加载项注册劫持 |
| `winlogon_extension_abuse` | 写入 `\CurrentVersion\Winlogon`：`GinaDLL` 非空 critical 94；`Notify`/`AppSetup` 或 `Winlogon\Notify\*\DllName` 指向可疑/非 Windows 模块 high 86（可疑调用方 critical 94）；`Shell` 等既有项与 Windows 系统模块不报 | critical 94 / high 86 | Winlogon 扩展配置篡改 |

## 2. 低误报设计（针对“高检出、低误报”）

- **Shell 文件夹**：以标准目录后缀匹配为核心，正常 `%USERPROFILE%\Desktop`、`%USERPROFILE%\Documents`、`%USERPROFILE%\AppData\Roaming`、`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`、`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup` 均不触发；仅重定向到异常目录或 UNC/URL 时告警。
- **本机消息宿主**：Program Files 清单与 AppData 正常清单不报；仅可疑暂存/公共目录、UNC/URL 或可执行/脚本后缀触发。
- **打印提供程序**：跳过 Windows/Program Files 调用方；正常 `C:\Windows\System32\spool\drivers\...` 模块与普通 `Name` 字符串不报；仅用户可写/UNC/非系统模块路径触发。
- **LSA 包**：正常包名列表（`kerberos msv1_0 schannel wdigest`）不报，跳过 Windows/Program Files 调用方；仅可疑路径/`.dll`/UNC 触发。
- **Office 加载项**：只匹配 `Addins` 下的 `Manifest`/`ManifestPath`/`LoadBehavior`；Program Files/AppData 正常加载项清单不报，`LoadBehavior` 仅可疑调用方且值为启动加载（3/16/18）时告警。
- **Winlogon 扩展**：不重复处理既有 `Shell/Userinit/Taskman`（由 `persistence_abuse` 覆盖），仅处理 `GinaDLL`/`Notify`/`AppSetup`/`Notify\*\DllName`；默认 `Shell=explorer.exe`、`AppSetup=userinit.exe`、`Notify` 指向 System32 模块均不报。

另新增**良性系统活动回归矩阵**（22 条常见合法事件）：正常文档打开、`netsh ... show dns`、`auditpol /get`、`wevtutil qe`、`certutil -hashfile`、`bitsadmin /list`、`mshta about:blank`、`schtasks /query`、`powershell Get-Process`、可信调用方凭据读取、普通应用注册表写入、正常 Shell 文件夹/本机消息宿主/打印提供程序/LSA 包/Office 加载项/Winlogon 配置，双后端均断言 `findings=[]` 且 `decision.action="allow"`。

## 3. 变更范围与兼容性

- 无新增操作族/API 别名；沿用 `registry_set` 与非跨进程本地评估白名单；
- `DETECTORS` 42 → 48；Rust `Stats.detector_counts` 扩为 `[u64; 48]`；`apiguard.info` 返回 48 个检测器；
- 既有 `block_detectors` 策略可直接列用新检测器（如 `shell_folder_abuse`），测试覆盖 monitor 模式下同步定向阻断与异步不阻断。

## 4. 验证与构建

- **Rust 核心**：`cargo test --offline --lib` **83 passed**；`cargo build --release --offline` 重建并部署 `rust/dreamav-core/dreamav_core.dll`（2,667,008 字节，SHA-256 `10272bc4be6cac568f80d1211b6012d53daae053f0c628486fd720cd7155f367`）；`apiguard.info` 返回 48 个检测器；Python/Rust 对 22 组正负例逐字段对等 0 差异。
- **新增回归**：`tests/test_api_guard_enhance_083.py` **88 passed**，覆盖 6 个检测器双后端正/负例（64+ 条参数化用例）、良性系统活动矩阵（22 条 × 双后端）、字段对等与 `block_detectors` 集成。
- **联合回归**：API 防护相关 13 个测试文件 **993 passed in 76.02s**。
- **真实边界**：全程未启动 GUI/Guard 服务/驱动，不触发安全桌面，未修改系统设置；`dist/` 未重新打包。

## 5. 启用建议

- 默认 `monitor` 模式即可获得全部低误报告警；若需对持久化劫持做调用前阻断，可在 `monitor` 模式配置 `block_detectors` 仅纳入高置信项，例如 `["shell_folder_abuse", "lsa_package_abuse", "winlogon_extension_abuse", "native_messaging_abuse", "print_provider_abuse", "office_addin_abuse"]`，由同步钩子按 `decision.block` 执行拒绝；
- 对已确认的合法业务重定向（如企业统一桌面/受信任位置），优先用 `allow_images` 放行对应管理工具，而不是关闭整类检测器；
- 相关文档：`docs/API_ACTIVE_DEFENSE_20261225.md`（总览，含 48 个检测器表与低误报说明）。

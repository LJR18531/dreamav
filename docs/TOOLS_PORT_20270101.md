# XX小工具对标：DHCP 检测 / 网络体检 / 安全文件粉碎（2027-01-01）

本轮只读盘点功能面（17 个 `.ui` 中文文案与 PE 导入/字符串静态审计）后，在**不复制第三方代码、规则与厂商字符串**的前提下，为 DreamAV 原创落地三项缺失的小工具能力，并接入安全体验中心。所有能力均为只读默认 / 显式确认门控，**不加载任何内核驱动**。

## 1. DHCP 检测（`dreamav/scan/dhcp_guard.py`）

- **租约分析**：枚举适配器（PowerShell `Get-NetAdapter` / `Get-NetIPAddress` / `Get-NetRoute` / `Get-DnsClientServerAddress` / `Win32_NetworkAdapterConfiguration`，不依赖管理员），识别：
  - 已启用 DHCP 但仅有 APIPA（169.254/16）→ `high`，提示无法获得有效租约；
  - DHCP 服务器为回环/组播/保留地址 → `high`；
  - DHCP 服务器字段非法 → `medium`；租约过期 → `medium`；
  - 服务器不在本地子网 → `low`（可能为合法中继，不按风险计）；未读到服务器 → `low` 提示。
  - 同接口同时存在 APIPA 与有效地址时不误报 APIPA；多地址按各自掩码匹配子网（未提供掩码的额外地址跳过，不误判跨网段）。
- **主动探测**（默认关闭，仅 `active=True` 时发送）：构造标准 `DHCPDISCOVER` 广播（不发送 REQUEST、不占用地址），监听 `DHCPOFFER`，解析服务器 ID / 分配地址 / 掩码 / 网关 / DNS / 租期，按 xid 与 MAC 过滤，报文长度与选项做边界校验。
- **多服务器判定**：同一网段收到多个应答，配置一致（网关/掩码/DNS 相同、地址池不同）→ `medium`；网关等配置冲突 → `high`；与用户信任基线相比出现新服务器 → `medium`（基线由用户手动维护，不自动学习）。
- **API**：`dhcp_guard_audit(active=False, timeout=3.0)`（`active` 只接受严格布尔 `true`）、`dhcp_guard_trust(servers, clear=False)`。基线存 `DATA_DIR/security_suite/dhcp_guard/trusted_servers.json`。

## 2. 网络体检与可确认修复（`dreamav/scan/network_doctor.py`）

- **只读体检**聚合 9 类检查：接口 IPv4（含 APIPA 判定）、DHCP 租约、DHCP 服务、默认网关、DNS 配置、代理/Winsock、hosts、协议栈/网络提供程序、其他网络服务；输出 `ok / warn / error` 逐项状态、原因与处理建议，并把代理、协议栈、hosts、DHCP 等安全线索去重汇总为 `security_findings`。
- **修复动作**全部要求 `confirm is True`（字符串 `"true"` 无效）：
  1. `flush_dns`：`ipconfig /flushdns`（15 秒超时）；
  2. `renew_dhcp`：`ipconfig /renew [适配器名]`（60 秒超时；适配器名拒绝换行/控制字符，防止命令注入）；
  3. `reset_proxy`：**先备份**当前用户 `Internet Settings` 代理/PAC 注册表到 JSON，再关闭代理并清除 `ProxyServer` / `AutoConfigURL`；不触碰机器级 WinHTTP 代理，备份文件可手动恢复。
- **明确不做**：`netsh reset`、自动重启网卡、自动修改 DNS/路由/LSP/hosts。
- **API**：`network_doctor_report(limit=20)`、`network_doctor_repair(action, confirm, adapter)`。

## 3. 安全文件粉碎（`dreamav/guard/shredder.py`）

- **计划/执行分离**：`plan()` 只返回清单与大小（dry-run），`shred()` 必须 `confirm is True` 才执行（WebApi 与 SecuritySuite 两层均收紧为严格布尔 `is True`）。
- **覆写策略**：每遍随机数据覆写 + `fsync`，完成后截断为 0，再随机改名并删除；支持 1–7 遍（默认 3）与目录（必须显式 `recursive=True`）；单文件上限 64 GB，目录遍历有条目/字节上限。
- **安全边界**：拒绝相对路径、NUL/控制字符、符号链接/重解析点；保护 Windows/Program Files/ProgramData/回收站/用户根目录/本工具状态目录/自定义保护根，以及 `pagefile.sys`、`ntoskrnl.exe` 等关键文件名；若目标是受保护目录的**上级目录**也拒绝，防止递归误伤。
- **失败处理**：文件被占用或随机源异常时保留原文件并在结果/历史中记录失败，不抛异常打断流程；成功/失败/部分结果写入 `file_shred/history.jsonl` 供审计。
- **API**：`file_shred_plan(path, recursive, passes)`、`file_shred_execute(path, confirm, recursive, passes)`、`file_shred_history(limit)`。

## 4. 集成与安全体验中心

- `dreamav/gui_web/api.py` 新增上述 7 个桥接方法；`dreamav/gui_web/server.py` 将读接口加入 `_SECURITY_READS`，将 `file_shred_execute` / `network_doctor_repair` / `dhcp_guard_trust` 加入 `_SECURITY_WRITES` 并受本地会话写保护。
- `SecuritySuite` 新增 `shredder` 与 `file_shred_*` 方法，`status()["checklist"]` 增加 `file_shred`。
- WebUI 安全体验中心新增：
  - 「网络体检与断网修复」卡片：开始体检、DHCP 租约、主动探测、刷新 DNS、重新获取 DHCP、关闭当前用户代理（需确认）；
  - 「安全文件粉碎」卡片：路径、遍数、递归、生成计划、确认执行、计划清单、历史记录。
  - `clarity.js` 分组将两张卡片分别归入效率 / 隐私。

## 5. 验证

- 新增测试：
  - `tests/test_network_tools_094.py`：DHCP 报文构造/解析/xid 过滤、租约正常/APIPA/非法服务器/可疑服务器/跨网段/过期/混合地址、应答冲突/新服务器基线、主动探测 mock 与失败路径、信任基线读写、网络体检健康/断网/安全线索/主动 DHCP、三种修复动作的确认门控、超时/非零退出/适配器注入拒绝、代理备份门控。
  - `tests/test_file_shredder_094.py`：计划 dry-run、严格确认门控（`"false"` / `1` 均拒绝）、覆写字节数校验、目录递归与空目录、保护路径/上级目录/关键文件名、失败保留原文件、随机源异常容错、遍数钳制、SecuritySuite 集成、API 严格布尔与路由白名单静态核对、WebUI 卡片挂载。
- 运行方式（本机完整 pytest 导入链较慢，如遇超时请以后台方式运行）：
  ```powershell
  .\.venv\Scripts\python.exe -m pytest tests\test_network_tools_094.py tests\test_file_shredder_094.py -q
  ```
- 结果：**20 passed**（2027-01-01）。未在实机执行文件粉碎/修复动作（仅单测注入 mock 执行器与临时目录），不涉及驱动加载。

## 6. 后续增强：R0 文件粉碎与新增原创小工具（0.20.0）

### 6.1 R0 级文件粉碎（`driver/DreamAVKernel/Shred.c` + IOCTL 0x835）

- 驱动版本升至 `0.20.0`（`DREAMAV_DRIVER_VERSION = 0x1400`），新增 `DREAMAV_IOCTL_SHRED_FILE = 0x835`（`METHOD_BUFFERED`，`FILE_WRITE_DATA`）与 `DREAMAV_SHRED_INPUT`（2080 字节）/ `DREAMAV_SHRED_OUTPUT`（32 字节）。
- 内核路径：严格校验 DOS 绝对路径（拒绝 UNC/设备路径、相对路径、ADS、控制字符、`/`、结尾空格/点、`.`/`..`、受保护根目录与关键系统文件名）→ `IoCreateFileSpecifyDeviceObjectHint` 以 `OBJ_KERNEL_HANDLE | FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | IO_IGNORE_SHARE_ACCESS_CHECK` 打开 → `BCryptGenRandom` 64 KiB 分块随机覆写 1–7 遍并每遍 `ZwFlushBuffersFile` → 截断为 0 并 flush → 优先 POSIX 语义 `FileDispositionInformationEx`（含忽略只读），不支持时回退经典 `FileDispositionInformation`。单文件上限 16 GiB，异步 IRP 由内核同步处理（PASSIVE_LEVEL），返回 `STATUS_SUCCESS` 并由输出结构携带实际 NTSTATUS 与标志位。
- 用户态 `R0Client.shred_file(path, passes=3, max_bytes=0)` 负责严格参数校验、请求编码、结果解码与删除后 `lexists` 复核（目录项仍存在绝不报成功，挂起删除标记时标 `delete_pending` 并给出中文 NTSTATUS 提示）；`version()` 增加 `secure_delete` 能力位（>= 0x1400）。
- `FileShredder` 默认 **R0 优先、R3 回退**：驱动缺失/旧版/无权限（winerror 1/2/3/5/50/87/1168）时自动回退 R3，并如实记录 `engine`（`r0` / `r3` / `mixed` / `none`）、`r0_files`、`r3_files` 与回退原因；R0 真实失败（如文件被占用）不回退 R3 重复覆写，保留原文件并记录失败；随机源注入模式跳过 R0。新增 `r0_status()` 与 `file_shred_r0_status` 只读接口，WebUI 卡片显示当前 R0 可用性与历史引擎标签。
- 本轮只完成静态审计与 Release 构建，**未加载驱动**；驱动需在真实管理员环境按既有驱动审计流程验证后再启用。

### 6.2 弹窗窗口管控（`dreamav/guard/popup_guard.py`）

- 只读枚举当前可见且有标题的顶层窗口（`EnumWindows` + `IsWindowVisible` + 标题/类名/进程路径/PID/owner/用户可写路径），跳过桌面/任务栏等 Shell 类；每个窗口仅保留必要字段，不采集窗口内容。
- 规则由用户显式维护（最多 200 条，持久化到 `security_suite/popup_guard.json`）：`process`（精确进程名）、`title`（标题子串，忽略大小写）、`class_name`（精确类名），非空字段须全部匹配才命中；默认无规则、无后台循环拦截。
- `scan()` 只读；`apply_once(confirm=True)` 重新枚举窗口后仅对命中窗口调用 `ShowWindow(SW_HIDE)`，**不结束任何进程、不修改注册表**，不信任客户端窗口句柄；未传严格布尔 `confirm=True` 或规则未启用时不执行并返回 `confirmation_required`。
- API：`popup_guard_status`、`popup_guard_scan`（读）；`popup_guard_add_rule`、`popup_guard_remove_rule`、`popup_guard_toggle_rule`、`popup_guard_clear_rules`、`popup_guard_apply`（写，受本地会话保护）。WebUI 新增「弹窗窗口管控」卡片（规则增删/启停、扫描窗口、二次确认隐藏、清空规则）。

### 6.3 系统修复与补丁巡检（`dreamav/scan/system_repair.py`）

- 只读体检 `system_health_report()` 聚合：系统版本/UBR（注册表 `CurrentVersion`）、挂起重启标记（CBS `RebootPending`、Windows Update `RebootRequired`、`PendingFileRenameOperations`）、`wuauserv` 与 `TrustedInstaller` 启动类型（仅提示，不自动改动服务）、已安装补丁列表（`Win32_QuickFixEngineering`，解析日期并对超过 120 天无新补丁作提示，不声称缺少具体补丁）、核心系统文件签名/Catalog 完整性（复用 `system_integrity` 只读校验，可关闭）。
- 修复动作仅两条固定白名单命令：`sfc_scan` → `System32\sfc.exe /scannow`、`dism_restorehealth` → `System32\Dism.exe /Online /Cleanup-Image /RestoreHealth`；均使用绝对路径、不经 shell、不接受任意参数，必须 `confirm is True`（字符串/数字无效）且需要管理员权限；不自动重启，超时（30–7200 秒区间）可中止并如实返回输出末尾与退出码。
- API：`system_repair_report`（读）、`system_repair_execute`（写，受本地会话保护）；WebUI 新增「系统修复与补丁巡检」卡片（开始巡检、可选核心文件校验、SFC / DISM 二次确认执行）。
- `clarity.js` 将两张新卡片归入「效率」分组；`SecuritySuite.status()["checklist"]` 增加 `popup_guard` 与 `system_repair`。

### 6.4 验证（2027-01-01）

- 新增 `tests/test_r0_shred_095.py`（R0 结构体/IOCTL 布局、请求编码、删除复核、NTSTATUS 中文提示、参数/只读拒绝、R0 优先、目录 R0、旧驱动回退 R3、R0 真实失败不回退、r0_status）与 `tests/test_system_tools_096.py`（系统巡检正常/警告/错误、补丁解析与陈旧提示、修复命令确认门控与白名单、命令结果/超时/异常、弹窗规则 CRUD/持久化/校验、匹配与只读扫描、确认门控/只隐藏命中/失败计数、UI 与 server 静态接线），两文件 **20 passed in 1.77s**；`node --check` 通过。
- 驱动 `driver/build.ps1 -Configuration Release` 通过（修复 `ZwWriteFile` 偏移指针 C4133 警告后构建），产物仅签名/校验，未加载。

## 7. 后续增强：弹窗管控融合、官方更新与卸载残留清理（2027-01-01）

### 7.1 弹窗窗口管控 × 通知中心融合（`dreamav/guard/popup_guard.py`、`security_suite.py`、`security_suite.js`）

- 每条弹窗规则新增 `notify` 字段（默认 `True`，非布尔值按默认 `True` 处理，避免字符串 `"false"` 误关）；WebUI 规则表单新增「隐藏后记录到通知中心」开关，规则列表显示「记录通知 / 不记录通知」。
- `PopupGuard` 新增 `notification_sink` 回调与 `set_notification_sink()`；`apply_once()` 仅对**成功隐藏且规则开启 notify** 的窗口发出事件：`type=popup_guard.hidden`、`category=popup_guard`、`app=窗口进程名`、`severity=info`、`group_key=popup_guard:{rule_id}:{process}`、标题「已隐藏弹窗：进程名」、正文含窗口标题与规则 ID；不信任外部句柄、不结束进程。
- `SecuritySuite` 把 `PopupGuard` 的 sink 接到现有 `ExperienceCenter.push_notification()`：弹窗隐藏事件直接进入现有「通知中心与弹窗管理」列表并参与同类通知折叠（同一规则+进程在折叠窗口内合并计数）；**静音应用（`muted_apps`）、静默分类（`suppressed_categories` 含 `popup_guard`）、场景免打扰、仅高危桌面通知**等既有策略自动生效（被静音时仍记录/折叠但不弹出）；通知 sink 抛错不会影响窗口隐藏结果。`popup_apply()` 结果附带 `notification_center.delivered` 计数，UI 隐藏后即时 `refreshNotifications()` 刷新通知列表。

### 7.2 系统修复 → Windows 官方更新匹配、下载与安装（`dreamav/scan/windows_update.py`）

- **版本匹配**：`version_match_info()` 读取注册表 `CurrentVersion`（`ProductName` / `DisplayVersion` / `CurrentBuildNumber` / `UBR`）与当前进程架构（`PROCESSOR_ARCHITEW6432` / `PROCESSOR_ARCHITECTURE`，统一为 `x64/x86/ARM64/IA64`），输出 `match_key`、`match_text` 与 `os_supported`；`system_repair.read_os_info()` 同步附带 `architecture`，巡检「系统版本」检查显示架构。
- **官方源只走 Microsoft**：固定 PowerShell/COM 脚本调用 `Microsoft.Update.Session` → `IUpdateSearcher`，强制 `ServerSelection = 2`（Windows Update 官方服务）、`Online = $true`，固定查询 `IsInstalled=0 and IsHidden=0 and Type='Software'`；不访问第三方下载站、不接受用户 URL，`http/https` 不进入安装脚本。输出固定 `[Console]::OutputEncoding = UTF8` 以避免中文系统编码问题。
- **只读扫描** `scan_official_updates(runner=None, timeout=90)`：返回规范化的官方更新列表（`update_id` 小写 GUID、标题、KB、分类、严重级别、大小/大小文本、是否需重启、是否已下载/EULA、描述截断 500 字、`source`），去重、忽略非法 GUID，最多 100 条；返回 `downloaded=False`、`official_service_only=True` 与官方目录链接（仅信息展示）。失败场景（超时/非零/非法 JSON/官方 `ok=false`/执行器异常）都返回 `ok=False` + `stage` + 中文错误，不抛异常。
- **安装** `install_official_updates(update_ids, confirm=False, runner=None, timeout=3600)`：
  - `update_ids` 可为 GUID 列表或逗号分隔字符串，严格 GUID 校验、去重、1–50 个；非法输入在确认前直接拒绝；
  - 必须 `confirm is True`（`"true"`/`1`/`None` 均拒绝）并返回 `confirmation_required=True`，不触发任何下载；
  - 固定脚本只安装**本次官方搜索仍匹配**的所选更新：必要时接受该更新自带 Microsoft EULA → `IUpdateDownloader.Download()` → 仅把 `IsDownloaded` 的更新交给 `IUpdateInstaller.Install()`；不自动重启；
  - 结果解析 `OperationResultCode`（2 成功、3 部分成功、4 失败、5 中止），只有整体 2 才 `ok=True`；部分成功/失败/匹配不到/下载失败/超时/非法输出均如实返回 `ok=False`、阶段、退出码、结果明细与输出末尾，不宣称修复完成；`note` 提示保存工作后手动重启并再次巡检。
- API：`system_update_scan`（只读）、`system_update_install(update_ids, confirm)`（写，本地会话保护，严格布尔确认）；WebUI 系统修复卡片新增「检查官方更新」与「下载并安装所选更新」按钮及更新列表（逐项勾选、显示 KB/大小/严重级别/是否需重启，安装前二次确认并列出所选更新）。

### 7.3 新增「软件卸载残留清理」小工具（`dreamav/scan/uninstall_leftover.py`）

- **只读扫描**：读取 HKLM/HKCU 的 Uninstall 登记项（含 `WOW6432Node`，最多 4000 项）；跳过 `SystemComponent=1`、`ReleaseType` 为 Update/Hotfix/Security Update 等、带 `ParentKeyName`、无 `DisplayName` 或键名非法的项。
- **严格残留判据（宁漏不误删）**：仅当 `InstallLocation` 非空且路径不存在，或卸载程序为绝对路径且文件不存在时标为 `stale=True`、`removable=True` 并列出原因；未加引号但含空格的卸载路径按 `.exe/.com/.bat/.cmd` 完整截取，避免把 `C:\Program Files\...` 误切成 `C:\Program` 造成误报；`msiexec` / `.msi` 不校验路径；安装目录与卸载命令均为空的项标记 `incomplete`（无法判定），不提供清理。
- **清理边界** `clean_uninstall_leftovers(keys, confirm=False, backup_dir=...)`：
  - `keys` 必须为 `HIVE:子键`（`HKLM64/HKLM32/HKCU64/HKCU32`）且子键不含 `\ / :`、`..`、控制字符；最多 100 项，去重；
  - 必须 `confirm is True`（字符串/数字无效）；缺少备份目录直接中止；
  - 逐个键重新读取并复核仍为 `stale` 才处理，已恢复/无法判定/系统组件项进入 `rejected` 不删除；
  - 先原子写入 JSON 备份（含原始注册表值、分析结果、时间、唯一文件名 `uninstall_backup_YYYYmmdd_HHMMSS_<uuid8>.json`），写入失败则中止且不删除任何键；
  - 通过 `OpenKey(parent, DELETE | KEY_WOW64_64KEY)` + `winreg.DeleteKey(parent, subkey)` 只删除对应 Uninstall 注册表键；单键失败记录到 `failed` 不中断其他项；**绝不删除任何磁盘文件或文件夹**。
- API：`uninstall_leftover_scan`（只读）、`uninstall_leftover_clean(keys, confirm)`（写，本地会话保护）；WebUI 新增「软件卸载残留清理」卡片（扫描、逐项勾选、确认清理、显示备份路径与拒绝/失败明细）；`clarity.js` 归入「效率」分组，`SecuritySuite.status()["checklist"]` 增加 `uninstall_leftover`。

### 7.4 既有小工具回归与验证

- 新增 `tests/test_suite_tools_097.py`（11 项）：弹窗规则 notify 字段与持久化、sink 事件字段/关闭记录/异常隔离、SecuritySuite 与通知中心融合（默认可见 → 静音应用 `muted_app` 抑制 → 静默分类 `suppressed_category` 抑制）、官方更新版本匹配、扫描脚本固定参数与 JSON 规范化/容错、安装 GUID 校验与确认门控/固定脚本/成功/部分成功/失败/超时/非法输出、卸载残留分析（引号/空格路径、msiexec、无信息、系统组件、非法键）、扫描/清理门控/备份/拒绝/删除失败/reader 注入。
- 回归命令：`pytest -q tests\test_security_suite.py tests\test_network_tools_094.py tests\test_file_shredder_094.py tests\test_r0_shred_095.py tests\test_system_tools_096.py tests\test_suite_tools_097.py tests\test_r0_client.py`，最终结果 **93 passed in 11.73s**（2027-01-01，含 UTF-8 输出/唯一备份文件名/版本架构显示与 WebUI 交互修正后的复跑）；`node --check security_suite.js clarity.js` 通过。未在本机真实执行 Windows Update 下载/安装或真实注册表删除（均通过注入 runner/deleter 单测），未加载任何驱动。

## 8. 继续新增原创小工具与既有工具健壮性审计（2027-01-01）

### 8.1 监听端口与暴露面体检（`dreamav/scan/port_exposure.py`）

- **只读采集**：执行系统固定路径 `System32\netstat.exe -ano`（不经 shell、无用户参数、15 秒超时），仅解析 TCP 监听与 UDP 端点；不探测端口、不发起连接、不修改防火墙、不结束进程。`listeners` / `collector` / `path_resolver` 均可注入用于离线测试。
- **地址与进程归类**：区分仅回环（`127.0.0.0/8`、`::1`、`localhost`）、所有地址（`0.0.0.0`、`::`、`*`）、指定地址；使用 `QueryFullProcessImageNameW` 解析进程路径（无权限时如实标记路径不可读，不猜测）。去重 `(协议, 地址, 端口, PID)`，监听端点上限 400、关注项上限 300。
- **低噪声提示规则**：
  - 常见远程管理/共享/数据库/缓存端口对外监听给出配置建议：Telnet 23、Docker 2375、Memcached 11211 为高关注；FTP/TFTP/RPC/NetBIOS/SMB/SQL Server/MySQL/PostgreSQL/Redis/MongoDB/Elasticsearch/RDP/VNC/WinRM 为中关注；
  - Windows 默认系统进程（`System` / `svchost.exe`）的 135/139/445 自动降级为「提示」，不把默认系统服务当作告警；
  - 对外监听进程位于用户临时目录、Windows 临时目录、下载目录、公共目录等用户可写位置时标「高关注」，仅回环监听不触发；
  - 仅展示事实与建议，不判定漏洞或恶意；无高/中关注项时状态为 `ok`。
- API `port_exposure_scan`（只读）；WebUI 新增「监听端口与暴露面体检」卡片（扫描按钮、摘要计数、关注项与监听端点列表）。

### 8.2 蓝屏与崩溃诊断（`dreamav/scan/crash_doctor.py`）

- **只读转储元数据**：枚举系统 `%SystemRoot%\Minidump` 与应用 `%LOCALAPPDATA%\CrashDumps` 顶层 `.dmp` 文件（跳过符号链接/重解析点/子目录），仅记录名称、大小、修改时间并倒序展示；不读取或上传转储内容。
- **系统事件日志摘要**：固定 PowerShell `Get-WinEvent` 只读查询 `System` 日志最近 30 天（参数 1–365 天）事件 ID 41（意外重启）与 1001 中带 BugCheck/错误检查/停止代码的记录，最多 50 条；单条消息截断 1200 字；支持 `event_runner` 注入离线测试。
- **停止代码识别**：从消息提取并规范化 `0xXXXXXXXX`，内置 11 个常见停止代码的中文名称/含义/排查建议（0xA/0x1E/0x3B/0x50/0x7E/0xD1/0xEF/0xF4/0x9F/0x133/0x139），未收录代码如实标注「未收录的停止代码」；事件日志或部分转储目录失败时保留其余结果并返回 `warnings`，不把致因说死。
- API `crash_doctor_scan`（只读）；WebUI 新增「蓝屏与崩溃诊断」卡片（事件/停止代码/转储列表、警告与只读说明）。

### 8.3 垃圾与临时文件清理（`dreamav/scan/junk_cleaner.py`）

- **白名单目录**：用户临时目录（`%TEMP%`/`%LOCALAPPDATA%\Temp`）、Windows 临时目录、应用崩溃转储（仅 `.dmp`）、系统 Minidump（仅 `.dmp`）、IE/INetCache；普通临时目录与系统 Minidump 保留 7 天，应用崩溃转储默认保留 1 天；不触碰文档、系统、程序目录与回收站。
- **只读扫描** `scan_junk`：仅遍历白名单根目录，遇符号链接/重解析点直接跳过不跟随；只收集普通文件；单次扫描条目上限 20000、候选 5000、总量 2 GiB，展示前 200 项（按大小降序）并标注 `truncated`；不修改任何文件。
- **确认清理** `clean_junk(paths, confirm)`：
  - `paths` 必须为绝对路径列表、最多 200 项；`confirm` 必须严格布尔 `True`（字符串/数字拒绝），未确认只返回 `confirmation_required` 且不做任何文件操作；
  - 逐项复核：位于白名单根内（`commonpath` 包含检查）、路径祖先与根目录均非符号链接/重解析点、文件本身非重解析点且为普通文件、扩展名符合该根限制、超过保留时长、总大小不超过 2 GiB；
  - 先原子写入唯一命名 JSON 清理清单（`junk_backup_YYYYmmdd_HHMMSS_<uuid8>.json`，仅记录路径/大小/修改时间，不保留内容），写入失败即中止不删文件；缺少备份目录直接中止；
  - 删除前再次 `lstat` 复核类型、大小、修改时间未变化；变化/消失进 `skipped`，删除失败进 `failed` 不中断其他项；只 `unlink` 普通文件，绝不删除目录。
- API `junk_cleaner_scan`（只读）、`junk_cleaner_clean(paths, confirm)`（写，本地会话保护）；WebUI 新增「垃圾与临时文件清理」卡片（扫描、逐项勾选、二次确认清理、清理清单与结果展示）。

### 8.4 既有小工具审计与修复

- **弹窗窗口管控 `PopupGuard`**：
  - 规则新增/删除/启停/清空改为先保存再提交，磁盘写入失败时回滚内存规则并返回「保存弹窗规则失败」，避免内存状态与磁盘不一致；
  - `_hide_window` 在 `ShowWindow(SW_HIDE)` 后复核 `IsWindowVisible`，不再仅凭 `ShowWindow` 返回值误报隐藏成功；
  - `apply_once` 的 `notification_count` 改为实际成功送入通知 sink 的条数（失败/异常不计入，另给 `notification_attempts`），避免通知中心写入失败时虚报已记录。
- **软件卸载残留清理 `uninstall_leftover`**：收紧残留判定减少误报——
  - 安装目录缺失但卸载程序仍存在、安装目录仍在但卸载程序登记路径失效、或卸载命令由 Windows Installer（`msiexec`/`.msi`）管理时，不再标为 `stale/removable`，改列 `incomplete` 不提供清理；
  - 仅在卸载程序文件确实缺失且安装目录也不存在、或安装目录缺失且完全没有卸载命令、或卸载程序缺失且未登记安装目录时判为可清理残留；原有已缺失目录+卸载程序用例保持检出。
- **蓝屏与崩溃诊断**：兼容 PowerShell 单条事件被序列化为对象而非数组的情况，统一归一为事件列表。
- **WebUI 行为**：卸载残留与临时文件清理完成后重新扫描时保留「上次清理」结果（备份清单/拒绝/失败摘要），清理未执行时不再被重扫覆盖错误提示；此前轮次已修复的弹窗规则数量徽标不更新、巡检失败锁死 SFC/DISM 按钮、备份路径被重扫覆盖等问题保持修复。

### 8.5 验证（2027-01-01）

- 新增 `tests/test_suite_tools_098.py`（11 项）：netstat 解析与 IPv4/IPv6/UDP 过滤、监听归类/去重/端口建议/用户可写目录告警/系统默认端口降级、采集失败与注入；BugCheck 代码提取与中文说明、转储元数据排序/过滤/上限、事件日志过滤与失败降级、单对象兼容；临时文件白名单/保留时长/扩展名/根去重/展示截断、确认门控/路径校验/备份失败中止/清理成功与清单校验/删除失败不中断/扩展名二次拒绝、卸载残留误报防护、弹窗规则保存失败回滚与通知失败不计送达、静态接线（API/server/HTML/JS/clarity/SecuritySuite）。
- 回归命令：`pytest -q tests\test_security_suite.py tests\test_network_tools_094.py tests\test_file_shredder_094.py tests\test_r0_shred_095.py tests\test_system_tools_096.py tests\test_suite_tools_097.py tests\test_suite_tools_098.py tests\test_r0_client.py`，结果 **104 passed in 14.35s**；`node --check security_suite.js clarity.js` 通过。
- 边界：清理单测仅删除 pytest 临时目录中的测试文件；未对真实系统临时目录执行清理、未真实隐藏窗口、未加载任何驱动；仅在本机真实只读执行过一次 `netstat` 端口扫描验证采集与解析。

## 9. 新增只读体检小工具与既有工具缺陷修复（2027-01-01）

### 9.1 PATH 环境变量安全体检（`dreamav/scan/path_env_audit.py`）

- **只读来源**：Windows 下以 `winreg` 只读读取 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\Path` 与 `HKCU\Environment\Path`（64 位视图），也支持 `machine_path` / `user_path` / `env` / `path_exists` 注入；不修改环境变量或注册表，不执行 PATH 中的任何程序。
- **检查项**：
  - 空路径项（连续分号、开头或结尾分号，可能被解释为当前目录）为需关注；
  - 相对路径项（`.`、`bin`、缺少盘符/非绝对路径）为需关注；
  - 带引号、首尾空白、无法展开的环境变量、无效路径项、重复项、目录不存在为提示；
  - **系统 PATH** 指向临时目录、下载目录、公共目录或用户 AppData 等用户可写位置为需关注；**用户 PATH** 指向临时/下载/公共目录为提示；`%LOCALAPPDATA%\Programs` 在用户 PATH 中不误报；
  - PATH 中未发现 `System32` 仅作提示；控制字符会被清理并写入 `errors/warnings`；所有发现只描述配置线索，不直接判定恶意。
- 上限：展示 400 条目、200 发现项；`status=warn` 仅当存在需关注/高关注项。
- API `path_env_scan`（只读）；WebUI 新增「PATH 环境变量安全体检」卡片（扫描、摘要、发现项与 PATH 条目概览）。

### 9.2 系统证书信任库体检（`dreamav/scan/cert_health.py`）

- **只读查询**：通过固定 PowerShell 命令直接使用 .NET `X509Store` 以 `ReadOnly | OpenExistingOnly` 打开 `LocalMachine\Root`、`LocalMachine\CA`、`CurrentUser\Root`、`CurrentUser\CA`，读取主题、指纹、有效期、签名算法与 `HasPrivateKey`；不依赖 `Cert:` PSDrive，不打开个人证书存储 `My`，不导入/导出/删除/修改证书，不联网校验吊销状态。
- **低噪声判定**：
  - 已过期证书与无法解析有效期的证书：**按存储聚合**为一条低关注提示（含数量与最多 3 个主题样例），不逐条刷屏；已过期证书的 MD5 弱签名不再按生效风险告警；
  - 尚未生效证书：低关注；
  - 状态有效且 30 天内到期：需关注；
  - 状态有效且签名算法含 MD5/MD2/MD4：高关注；
  - 状态有效且在信任库中包含私钥：需关注（提示确认是否为有意部署的内部根/测试证书）；
  - SHA1 签名证书按存储聚合计数并给出一条低关注提示；
  - 同一指纹证书同时存在于 LocalMachine 与 CurrentUser 存储时，发现项与展示项按指纹去重，避免重复告警；单次最多读取 2500 张，展示 200 项。
- API `cert_health_scan`（只读）；WebUI 新增「系统证书信任库体检」卡片（扫描、存储摘要、发现项）。本机真实只读扫描（2027-01-01）读取 308 张证书/4 个存储，得到 5 个关注项（2 高、3 需关注）与 8 条聚合提示，均不修改系统证书。

### 9.3 磁盘健康与空间体检（`dreamav/scan/disk_health.py`）

- **只读查询**：固定 PowerShell 命令调用 `Get-PhysicalDisk` 与 `Get-Volume`；`Get-Volume` 不可用或无结果时降级只读 `Win32_LogicalDisk`（仅本地固定磁盘）；不运行 `chkdsk`/`format`/`clean`，不初始化磁盘，不修改分区或卷，查询脚本不接收用户输入。
- **物理磁盘**：健康状态含 unhealthy/failed/critical/error/bad 判高关注，warning/degraded 判需关注；运行状态包含 PredictiveFailure、LostCommunication、Offline、Failed、Error 判高关注，Degraded、Stressed 判需关注；Unknown 不猜测。同型号同容量多块磁盘按实际条目全部保留（不按名称/容量误去重）。
- **卷容量**：对带盘符的本地固定卷且容量不小于 256 MiB 的卷计算剩余比例：低于 5% 高关注、低于 10% 需关注、低于 15% 提示，其余正常；光驱、可移动盘、网络盘、无盘符卷与过小卷跳过容量判断；剩余空间大于总容量时钳制为总容量。卷/物理磁盘健康或运行状态异常按实际状态报告，失败时保留部分结果与 `warnings`。
- API `disk_health_scan`（只读）；WebUI 新增「磁盘健康与空间体检」卡片（扫描、物理磁盘与卷列表、发现项与建议）。本机真实只读扫描（2027-01-01）读取 2 块物理磁盘、5 个卷，发现 1 项磁盘剩余空间高关注。

### 9.4 Windows 防火墙入站规则与端口转发体检

- 复用既有原创只读模块 `dreamav/scan/firewall_guard.py` 的 `audit_firewall_settings`，新增 SecuritySuite 方法 `firewall_audit(include_clean=False)`、只读 API `firewall_audit` 与 WebUI「防火墙入站规则与端口转发体检」卡片；只读注册表防火墙规则与 `portproxy` 转发配置，不调用 `netsh`、不修改/删除规则、不探测端口。
- 卡片展示规则/端口转发/已启用入站允许数量，以及严重/高关注/需关注/提示/失效损坏统计与风险原因。本机真实只读巡检（2027-01-01）共 1167 条规则、0 条端口转发、17 条发现（4 需关注、13 提示）。

### 9.5 既有小工具缺陷修复

- **端口暴露面体检 `port_exposure`**：修复用户可写目录判定中 `%USERPROFILE%\..\Public` 未规范化导致公共目录 `C:\Users\Public` 漏判的问题；所有根目录统一 `normpath+abspath+normcase`，公共目录路径可被正确识别为用户可写路径。
- **临时文件清理 `junk_cleaner`**：删除前新增白名单归属与祖先目录重解析点二次复核，防止校验通过后父目录被替换成 junction/符号链接导致越界删除；单测验证二次复核发现异常时不调用 `unlink` 并计入 `skipped`。
- **Windows 官方更新安装 `windows_update`**：安装脚本比较 WUA UpdateID 时统一去掉可选花括号并转小写，修复 WUA 返回带花括号 GUID 与传入的无花括号 ID 不匹配、导致已确认更新未被选中的问题。
- **卸载残留清理 `uninstall_leftover`**：选中 key 去重与按 key 查找改为大小写不敏感（Windows 注册表键名大小写不敏感），避免同一键的不同大小写写法重复删除或读取不到条目。
- **证书体检实测问题修正**：真实只读扫描发现目标环境 Windows PowerShell 无 `Cert:` 提供程序（报「名为 Cert 的驱动器不存在」），已改用 .NET `X509Store` 只读 API 并复测通过；同时将过期/未知有效期/SHA1 改为按存储聚合、跨存储同指纹去重、已过期 MD5 不再报高关注，避免对默认 Windows 信任库产生数十条噪声。

### 9.6 验证（2027-01-01）

- 新增 `tests/test_suite_tools_099.py`（11 项）：PATH 发现项/去重/可写目录/空路径/控制字符；证书高/中/低判定、过期聚合、SHA1 聚合、跨存储去重、采集异常与部分错误；磁盘阈值、同型号双盘保留、跳过光驱/可移动盘/过小卷、采集降级与容量钳制；端口公共目录修复、清理 ancestor 二次复核、Windows Update GUID 归一化、卸载残留大小写去重；静态接线（API/server/HTML/JS/clarity/SecuritySuite）。
- 回归命令：`pytest -q tests\test_security_suite.py tests\test_network_tools_094.py tests\test_file_shredder_094.py tests\test_r0_shred_095.py tests\test_system_tools_096.py tests\test_suite_tools_097.py tests\test_suite_tools_098.py tests\test_suite_tools_099.py tests\test_r0_client.py`，结果 **115 passed in 18.98s**；`node --check security_suite.js clarity.js` 通过；`compileall` 通过。
- 真实只读冒烟（2027-01-01，本机）：PATH 39 条目（4 提示）、证书 308 张/4 存储（5 关注项 + 8 聚合提示）、磁盘 2 块/5 卷（1 高关注剩余空间）、防火墙 1167 条规则（17 条发现）。均为只读查询，未修改环境变量/注册表/证书/磁盘/防火墙，未加载任何内核驱动；新卡片未在浏览器中实际点击验证，写入/删除类工具未在真实系统执行清理。

## 10. 新增只读体检小工具（时钟同步/固件安全/USB 存储）与既有服务巡检降噪（2027-01-01）

### 10.1 系统时钟与时间同步体检（`dreamav/scan/clock_sync_audit.py`）

- **只读来源**：`winreg` 只读读取 `HKLM\SYSTEM\CurrentControlSet\Services\W32Time`（Start、DelayedAutoStart）、`W32Time\Parameters`（Type、NtpServer）、`W32Time\Config`（MaxPosPhaseCorrection、MaxNegPhaseCorrection）与 `Control\TimeZoneInformation`（时区名称/夏令时开关）；`snapshot` 与 `collector` 可注入。不调用 `w32tm`，不修改服务/时钟/时区，不联网探测 NTP。
- **判定规则**：
  - W32Time 服务注册表项缺失：需关注；启动类型为「已禁用」（4）：需关注；「手动」（3）：提示；
  - 同步类型 `NoSync`：需关注；类型为 `NTP`/`AllSync` 但 NtpServer 为空或没有有效地址：需关注；
  - 缺少 `Type` 值、NtpServer 中存在格式异常条目：提示；
  - 解析 `host,flags` 形式 NtpServer（如 `time.windows.com,0x9`），去重并限制 16 个；所有发现只描述配置风险，不直接判定恶意；`status=warn` 仅当存在需关注项。
- API `clock_sync_scan`（只读）；WebUI 新增「系统时钟与时间同步体检」卡片（时间服务/同步类型/NTP 服务器/时区摘要与发现项）。本机真实只读扫描（2027-01-01）：时间服务自动、同步类型 NTP、NTP 服务器 time.windows.com，未发现风险项。

### 10.2 固件与启动安全体检（`dreamav/scan/platform_security_audit.py`）

- **只读来源**：`HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State`（UEFISecureBootEnabled）、`Control\DeviceGuard`（VBS）、`DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`（HVCI）、`DeviceGuard\Scenarios\CredentialGuard`、`Control\Lsa`（RunAsPPL）与 `Control\SystemInformation`（厂商/机型/BIOS）；`snapshot` 与 `collector` 可注入。不调用 `bcdedit`，不修改固件/注册表/组策略，不启用或关闭任何安全功能。
- **判定规则**：
  - 安全启动状态为 0：需关注（启动链完整性保护减弱）；注册表状态缺失（可能为 Legacy BIOS 或系统未暴露）：标为「未知」，不当作风险；
  - VBS/HVCI 未启用或未配置：聚合为一条低关注加固建议；
  - LSA 保护（RunAsPPL）未启用：低关注加固建议（RunAsPPL=2 标为 UEFI 锁定）；明确说明加固缺口不等于系统被入侵。
- API `platform_security_scan`（只读）；WebUI 新增「固件与启动安全体检」卡片（设备/BIOS 信息、安全启动/VBS/HVCI/LSA 状态与发现项）。本机真实只读扫描（2027-01-01）：安全启动未启用（1 项需关注）、VBS/HVCI 与 LSA 保护未启用（2 项提示）。

### 10.3 USB 存储设备与写保护策略体检（`dreamav/scan/usb_storage_audit.py`）

- **只读来源**：`HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`（枚举设备类与实例，读取 FriendlyName/DeviceDesc/Mfg/Service，解析 Ven_/Prod_/Rev_）、`Control\StorageDevicePolicies`（WriteProtect）、`SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`（Deny_All/Read/Write/Execute）与 Explorer 自动播放策略；`snapshot` 与 `collector` 可注入。不读取 U 盘内容、不区分当前是否插入、不修改注册表或策略。
- **展示与判定**：
  - 历史 USB 存储设备清单（按设备类+序列号去重，最多展示 200 条）；设备类上限 200、单类实例上限 50、总实例上限 500，超出标记 `truncated`；
  - 写保护策略状态（已启用/已关闭/未配置）、可移动存储策略与自动播放策略事实；未配置写保护仅作信息展示，不作为风险告警；
  - WriteProtect 或 Deny_* 值非 0/1、USB 存储实例 Service 不在常见存储服务列表：低关注提示；存在历史设备记录与可移动存储限制同时出现时给出说明性信息项，不误判为当前仍可访问。
- API `usb_storage_scan`（只读）；WebUI 新增「USB 存储设备与写保护策略体检」卡片（写保护/策略摘要、信息项与历史设备清单）。本机真实只读扫描（2027-01-01）：1 个设备类/1 条历史记录，写保护策略未配置（仅信息项，无风险告警）。

### 10.4 既有服务巡检降噪修复

- **服务/驱动只读巡检 `service_audit`**：当服务启动类型 `Start=4`（已禁用）时，不再按自动启动服务给出 critical/high 告警：critical→medium、high→low，并在 `issues/reasons` 与返回字段中明确标注 `start_disabled/disabled_downgraded` 及降级说明；已禁用服务不会随系统启动，风险线索仍保留但减少噪声。正常/自动/手动服务的既有评分与测试断言保持不变。

### 10.5 验证（2027-01-01）

- 新增 `tests/test_suite_tools_100.py`（8 项）：时钟同步正常/禁用/NoSync/手动/缺少服务/缺少 Type/NTP 解析/采集异常；固件安全启用/未启用/未知/加固建议/采集异常；USB 历史清单/去重/写保护与拒绝策略/异常值/非预期服务/采集异常；服务巡检已禁用服务降级与正常服务不回归；静态接线（API/server/HTML/JS/clarity/SecuritySuite）。
- 回归命令：`pytest -q tests\test_security_suite.py tests\test_network_tools_094.py tests\test_file_shredder_094.py tests\test_r0_shred_095.py tests\test_system_tools_096.py tests\test_suite_tools_097.py tests\test_suite_tools_098.py tests\test_suite_tools_099.py tests\test_suite_tools_100.py tests\test_r0_client.py tests\test_service_hosts_070.py tests\test_shellex_smb_nsp_078.py tests\test_remote_access_guard_081.py`，结果 **147 passed in 40.91s**；`node --check security_suite.js clarity.js` 通过；`compileall` 通过。
- 真实只读冒烟（2027-01-01，本机，通过 SecuritySuite 聚合入口）：时钟同步 `ok` 无发现；固件与启动安全 `warn`（1 需关注 + 2 提示）；USB 存储 `ok`（1 条历史记录 + 2 信息项，无风险告警）。均为只读查询，未修改注册表/服务/时钟/策略/固件，未读取 U 盘内容，未加载或构建任何内核驱动；新卡片未在浏览器中实际点击验证。

## 11. 新增只读体检小工具（本地账户/活动连接/事件日志）与 USB 截断修复（2027-01-01）

### 11.1 本地账户与管理员组体检（`dreamav/scan/local_account_audit.py`）

- **只读来源**：固定 Windows PowerShell 脚本调用 `Get-LocalUser` 与 `Get-LocalGroup -SID 'S-1-5-32-544'`（按 SID 定位内置 Administrators 组，避免系统语言差异）只读输出 JSON；不读取密码哈希或明文，不修改账户/口令/启用状态/组策略，不导出账户数据库；`snapshot` 与 `collector` 可注入。
- **判定规则**：
  - 内置 Administrator（SID 以 `-500` 结尾）启用：需关注；
  - 内置 Guest（SID 以 `-501` 结尾）启用：需关注（不再重复按“未要求密码”告警）；
  - 已启用普通本地账户 `PasswordRequired=False`：需关注；
  - 禁用账户、`DefaultAccount`/`WDAGUtilityAccount` 等系统默认账户不告警；去重按 SID/名称（大小写不敏感），最多保留 200 个用户与 100 个管理员组成员，计数按全部去重条目统计。
- API `local_account_scan`（只读）；WebUI 新增「本地账户与管理员组体检」卡片（`suite-accounts-card`）。本机真实只读扫描（2027-01-01，经 WebApi）：8 个本地账户/5 个启用/2 个管理员组成员，发现 2 项需关注（内置 Guest 启用、Lenovo 未要求密码），无读取提示。

### 11.2 活动网络连接与进程外联体检（`dreamav/scan/connection_audit.py`）

- **只读来源**：固定执行 `netstat -ano` 并解析状态为 `ESTABLISHED`/「已建立」的 TCP（兼容 IPv4、IPv6 与方括号端点），按 PID 通过 `QueryFullProcessImageNameW` 只读映射可执行文件路径；不发起连接、不探测远端、不结束进程、不修改防火墙；`connections`/`collector`/`path_resolver`/`env` 可注入。
- **降噪与判定**：
  - 仅当进程可执行文件位于用户临时目录、`AppData\Local\Temp`、`Windows\Temp`、下载目录或公共目录，且存在非回环已建立外联时告警：有公网连接为高关注，仅内网/未知为需关注；
  - 仅整个 `AppData` 不视为暂存目录（正常应用如即时通讯/更新器位于 `AppData\Local` 下不误报）；路径未知或进程已退出时如实留空、不告警；回环连接单独计数不计入外联；
  - 对外展示最多 100 条连接、30 个进程、100 条发现，`truncated` 仅在非回环外联超过 100 条时为真。
- API `connection_scan`（只读）；WebUI 新增「活动网络连接与进程外联体检」卡片（`suite-conns-card`）。本机真实只读扫描（2027-01-01，经 WebApi）：已建立 TCP 223 条（回环 134 条），非回环外联 89 条（公网 89、内网 0），涉及 19 个进程，未发现暂存目录进程外联，未误报 `Doubao.exe`、`frpc.exe`、`gtgzgh.exe` 等 `AppData\Local` 下正常应用。

### 11.3 系统日志服务与审计可见性体检（`dreamav/scan/eventlog_audit.py`）

- **只读来源**：`winreg` 只读读取 `HKLM\SYSTEM\CurrentControlSet\Services\EventLog` 的 `Start`；固定 PowerShell 脚本调用 `Get-WinEvent -ListLog` 只读获取 Application/System/Security 的启用状态、最大容量、当前文件大小、记录数与循环模式，并用 `FilterHashtable` 查询近 30 天 System 104 / Security 1102 日志清空事件；不调用 `wevtutil`、不清空或修改日志、不修改服务；`snapshot` 与 `collector` 可注入。
- **判定规则**：
  - EventLog 服务缺失或已禁用：需关注；手动启动：提示；注册表读取失败只进读取提示，不误报“服务缺失”；
  - 关键日志已禁用：需关注；最大容量小于 5 MiB：提示；
  - 近 30 天出现日志清空事件：按日志聚合为需关注线索，并明确提示管理员维护也可能清空日志，需结合变更记录核实；
  - Security 日志通常需管理员权限读取，权限不足时仅显示读取提示、不判定为风险；重复日志项按名称去重。
- API `eventlog_scan`（只读）；WebUI 新增「系统日志服务与审计可见性体检」卡片（`suite-eventlog-card`）。本机真实只读扫描（2027-01-01）：EventLog 服务自动启动，读取到 Application/System 两个关键日志（均启用、最大容量 20.0 MB），近 30 天无清空事件，0 项发现；Security 日志读取权限提示 1 条（非管理员）。

### 11.4 既有缺陷修复与降噪

- **USB 存储体检截断计数修复**：`usb_storage_audit.analyze_usb_storage` 原先用展示列表 `devices` 长度作为 `device_count`，当去重设备超过 200 条时总数错误且 `truncated` 可能为假；现按全部去重设备统计 `device_count`，超过展示上限时强制 `truncated=True`，历史记录说明与策略提示同步使用真实总数。新增 205 条设备回归验证（展示 200 条、总数 205、截断标记为真、无服务误报）。
- **本地账户体检边界修复**：`enabled_count` 改为按全部去重账户统计（不再只统计前 200 个展示条目）；`snapshot.ok=False` 时把 `warnings` 合并进错误信息；移除冗余空扩展。
- **事件日志 PowerShell 查询降噪**：修复中文系统“找不到任何与指定的选择条件匹配的事件”被误列为读取警告的问题；仅在日志可读（`-ListLog` 成功）时查询清空事件，避免非管理员环境对 Security 日志产生误导性查询；Security 权限提示改为简明中文说明。

### 11.5 验证（2027-01-01）

- 新增 `tests/test_suite_tools_101.py`（10 项）：本地账户正常/风险组合（内置管理员、Guest、普通账户未要求密码、系统账户跳过、禁用账户跳过）、去重/205 用户计数/错误与警告合并；活动连接 `netstat` 解析（含中文状态、IPv6、去重）、暂存目录判定与低噪声（普通 AppData/边界目录/路径未知不误报）、120 条连接截断与错误注入；事件日志正常/服务禁用/手动/缺失/读取失败不误报、日志禁用与小容量、清空事件按日志聚合与重复日志去重、错误与警告保留；USB 205 条设备截断修复；静态接线（API/server/HTML/JS/clarity/SecuritySuite）。
- 回归命令：`pytest -q tests\test_security_suite.py tests\test_network_tools_094.py tests\test_file_shredder_094.py tests\test_r0_shred_095.py tests\test_system_tools_096.py tests\test_suite_tools_097.py tests\test_suite_tools_098.py tests\test_suite_tools_099.py tests\test_suite_tools_100.py tests\test_suite_tools_101.py tests\test_r0_client.py tests\test_service_hosts_070.py tests\test_shellex_smb_nsp_078.py tests\test_remote_access_guard_081.py`，结果 **157 passed in 14.32s**；`node --check dreamav\gui_web\webui\security_suite.js clarity.js app.js` 通过；`compileall` 通过。
- 真实只读冒烟（2027-01-01，本机，经 `WebApi`）：本地账户 `warn`（2 需关注）；活动连接 `ok`（89 条非回环外联/19 进程/0 发现）；事件日志 `ok`（0 发现，Security 权限读取提示 1 条）。均为只读查询，未修改账户/注册表/服务/日志/网络，未加载或构建任何内核驱动；新卡片未在浏览器中实际点击验证。

## 12. 新增只读体检小工具（TLS 强加密/打印策略/恢复能力）与既有缺陷修复（2027-01-01）

### 12.1 TLS 与 .NET 强加密配置体检（`dreamav/scan/tls_security_audit.py`）

- **只读来源**：`winreg` 只读枚举 `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols` 下各协议子键的 Client/Server 侧 `Enabled`、`DisabledByDefault`；枚举 64 位与 `WOW6432Node` 32 位视图中 `SOFTWARE\Microsoft\.NETFramework` 各 `v*` 运行时的 `SchUseStrongCrypto`、`SystemDefaultTlsVersions`。不修改注册表或加密策略、不重启服务、不发起 TLS 连接或网络请求；`snapshot` 与 `collector` 可注入。
- **判定规则（低误报）**：
  - 协议未配置或仅 `DisabledByDefault=1`：视为系统默认/默认禁用，不告警；`Enabled=1, DisabledByDefault=1` 视为“仅按需启用”，不当作风险；
  - 仅当 SSL 2.0/3.0、PCT 1.0 被显式默认启用（`Enabled=1, DisabledByDefault=0`）：需关注；TLS 1.0/1.1 被显式默认启用：提示；
  - 现代 TLS 1.2 被显式 `Enabled=0` 禁用：需关注；TLS 1.3 被显式禁用：提示；配置值不是 0/1：提示；
  - .NET `SchUseStrongCrypto=0` 或 `SystemDefaultTlsVersions=0`：聚合为一条提示；值异常：聚合提示；未配置视为使用系统默认不告警；同名协议按协议+侧别去重并排序。
- API `tls_security_scan`（只读）；WebUI 新增「TLS 与 .NET 强加密配置体检」卡片（`suite-tls-card`）。本机真实只读扫描（2027-01-01，经 WebApi）：Schannel 协议配置 1 项（TLS 1.2 客户端显式启用）、旧协议显式默认启用 0 项、.NET 运行时 8 个均未配置（使用系统默认），0 发现、无读取提示。

### 12.2 打印服务与 Point-and-Print 策略体检（`dreamav/scan/print_security_audit.py`）

- **只读来源**：`winreg` 只读读取 `HKLM\SYSTEM\CurrentControlSet\Services\Spooler` 的 `Start` 与存在性；`HKLM\SYSTEM\CurrentControlSet\Control\Print` 的 `RpcAuthnLevelPrivacyEnabled`；`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint` 的 `RestrictDriverInstallationToAdministrators`、`NoWarningNoElevationOnInstall`、`UpdatePromptSettings`；`...\Printers` 的 `DisableWebPnPDownload`。不打印测试页、不读取打印队列内容、不安装/修改驱动、不修改注册表或服务；`snapshot` 与 `collector` 可注入。
- **判定规则（低误报）**：
  - Spooler 自动/手动/禁用/缺失仅作为事实展示（禁用表示打印攻击面关闭），不单独告警；启动类型值异常提示；
  - 策略未配置视为系统默认不告警；
  - `NoWarningNoElevationOnInstall=1`：高关注；`UpdatePromptSettings=1`、`RestrictDriverInstallationToAdministrators=0`、`RpcAuthnLevelPrivacyEnabled=0`：需关注；`DisableWebPnPDownload=0`：提示；策略值不是 0/1：提示。
- API `print_security_scan`（只读）；WebUI 新增「打印服务与 Point-and-Print 策略体检」卡片（`suite-print-card`）。本机真实只读扫描（2027-01-01，经 WebApi）：Spooler 存在且自动启动，五项打印策略均未配置（使用系统默认），0 发现、无读取提示。

### 12.3 系统还原与卷影副本恢复能力体检（`dreamav/scan/recovery_readiness_audit.py`）

- **只读来源**：`winreg` 只读读取 `HKLM\SYSTEM\CurrentControlSet\Services\VSS` 与 `swprv` 的存在性及 `Start`；`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore` 与 `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore` 的 `DisableSR`/`DisableConfig`；只读检查 `%SystemRoot%\System32\Recovery\ReAgent.xml` 与 `Winre.wim` 文件是否存在。不调用 `vssadmin`/`rstrui`/`reagentc`，不创建/删除还原点，不修改服务、注册表或卷；`snapshot` 与 `collector` 可注入。
- **判定规则（低误报）**：
  - VSS/swprv 手动或自动启动为正常不告警；服务缺失、已禁用或启动类型异常：提示；
  - 未配置 `DisableSR` 为正常；当前版本或策略显式 `DisableSR=1`：合并为一条提示（恢复能力加固建议）；`DisableConfig=1`：提示；配置值不是 0/1：提示；
  - 默认路径下 ReAgent.xml 或 Winre.wim 任一存在即视为检测到恢复环境文件；两者均未检测到：提示并注明可能迁移到独立恢复分区，避免误报；所有发现均为低关注加固提示，不直接判定被入侵。
- API `recovery_readiness_scan`（只读）；WebUI 新增「系统还原与卷影副本恢复能力体检」卡片（`suite-recovery-card`）。本机真实只读扫描（2027-01-01，经 WebApi）：VSS 与 swprv 均为手动启动，系统还原未配置禁用，检测到 ReAgent.xml（Winre.wim 不在默认路径但恢复环境文件已检测到），0 发现、无读取提示。

### 12.4 既有缺陷修复

- **本地账户体检超过 200 个账户时漏检**：`local_account_audit` 原先只对保留的前 200 个展示用户做规则分析，第 200 个之后的启用账户/未要求密码风险会被漏掉；现全量规范化去重后分析（上限 5000 条），展示仍截断为前 200 个，并新增 `truncated` 标记与前端提示；保留 `user_count/enabled_count` 全量计数。
- **USB 枚举截断标记边界修复**：`usb_storage_audit._collect_registry` 原先单个设备类达到 50 条实例上限时静默停止且不标记 `truncated`，同时设备类达到 200 个上限时即使恰好没有更多类也会虚报截断；现单类达到 50 条时探测是否还有下一条实例再决定是否标记，且不中断后续设备类枚举；设备类达到 200 时同样探测是否还有下一个类。新增伪 `winreg` 离线测试验证 50 条恰好不截断、51 条标记截断并保留前 50 条。

### 12.5 验证（2027-01-01）

- 新增 `tests/test_suite_tools_102.py`（11 项）：TLS 正常/按需启用/未配置、旧 SSL 与旧 TLS 显式启用、TLS 1.2/1.3 禁用、配置值异常、.NET 强加密关闭与异常值、协议/运行时去重与排序、采集异常与 JSON 注入；打印策略正常与 Spooler 禁用/缺失/手动、全套弱化策略（1 高 + 3 需关注 + 1 提示）、异常值/启动类型、字符串 0/1 与采集异常；恢复能力正常、服务禁用/缺失、系统还原多来源禁用合并、配置禁用、恢复环境未检测到、异常值与采集异常；本地账户第 205 个风险用户仍检出且 `truncated=True`；伪 `winreg` 验证 USB 单类 50/51 条截断边界；静态接线（API/server/HTML/JS/clarity/SecuritySuite）。
- 回归命令：`pytest -q tests\test_security_suite.py tests\test_network_tools_094.py tests\test_file_shredder_094.py tests\test_r0_shred_095.py tests\test_system_tools_096.py tests\test_suite_tools_097.py tests\test_suite_tools_098.py tests\test_suite_tools_099.py tests\test_suite_tools_100.py tests\test_suite_tools_101.py tests\test_suite_tools_102.py tests\test_r0_client.py tests\test_service_hosts_070.py tests\test_shellex_smb_nsp_078.py tests\test_remote_access_guard_081.py`，结果 **168 passed in 22.93s**；`node --check dreamav\gui_web\webui\security_suite.js clarity.js app.js` 通过；`compileall` 通过。
- 真实只读冒烟（2027-01-01，本机，经 `WebApi`）：TLS `ok`（1 项协议配置/8 个 .NET 运行时/0 发现）；打印 `ok`（Spooler 自动/策略未配置/0 发现）；恢复能力 `ok`（VSS 与 swprv 手动/系统还原未配置禁用/检测到 ReAgent.xml/0 发现）。均为只读查询，未修改注册表/服务/策略/协议或还原配置，未发起网络请求、未安装或修改打印驱动，未加载或构建任何内核驱动；新卡片未在浏览器中实际点击验证。

## 13. 新增只读体检小工具（Wi-Fi 配置/安装提权与更新源/漏洞利用缓解）与既有缺陷修复（2027-01-01）

### 13.1 Wi-Fi 与 WLAN 配置安全体检（`dreamav/scan/wifi_security_audit.py`）

- **只读来源**：只读扫描 `%ProgramData%\Microsoft\Wlansvc\Profiles\Interfaces\*\*.xml`，仅解析根节点为 `WLANProfile` 的标准配置（忽略 Wi-Fi Direct 托管热点等 `WLANAPProfile`），仅提取配置名/SSID、`authentication`、`encryption`、`useOneX` 与 `connectionMode`；**不读取或输出 `sharedKey`/`keyMaterial` 等密钥字段**。单文件上限 512 KiB、最多 400 个文件，异常 XML 计入 `parse_error_count`；不调用 netsh、不连接/断开网络、不修改 WLAN 配置或注册表；`snapshot`、`collector`、`profiles_dir` 可注入。
- **判定规则（低误报）**：
  - 去重键为（SSID、认证、加密、useOneX、连接模式），避免多网卡重复配置刷屏；
  - 开放网络 + 自动连接：需关注（可能被伪造热点/中间人利用）；开放网络 + 手动连接：提示；WEP：需关注；WPA2-TKIP、WPA1：提示；
  - WPA2/WPA3 + AES、未知认证字段不猜测、不告警；未知认证仅作为读取提示；同一类风险聚合为一条发现项，列出最多 8 个 SSID。
- API `wifi_security_scan`（只读）；WebUI 新增「Wi-Fi 与 WLAN 配置安全体检」卡片（`suite-wifi-card`）。本机真实只读扫描（2027-01-01，经 WebApi）：读取 27 个 XML，忽略 1 个软 AP 配置，去重后 15 个 WLAN 配置（自动连接 10 个、开放网络 4 个且其中 3 个自动连接、WEP 0 个、WPA3 8 个）；发现 2 项：3 个开放网络自动连接（需关注）、1 个开放网络手动保存（提示）。

### 13.2 Windows Installer 提权与更新源策略体检（`dreamav/scan/installer_update_audit.py`）

- **只读来源**：`winreg` 只读读取 HKLM/HKCU `Software\Policies\Microsoft\Windows\Installer` 的 `AlwaysInstallElevated`、`EnableUserControl`；HKLM `Software\Policies\Microsoft\Windows\WindowsUpdate` 的 `WUServer`、`WUStatusServer`、`DoNotConnectToWindowsUpdateInternetLocations`、`DisableWindowsUpdateAccess`，以及 `...\WindowsUpdate\AU` 的 `NoAutoUpdate`、`UseWUServer`、`AUOptions`。不运行 `msiexec`、不触发更新、不访问网络、不修改注册表或服务；不重复检查更新服务启动类型；`snapshot` 与 `collector` 可注入。
- **判定规则（低误报）**：
  - `AlwaysInstallElevated` 仅在 HKLM 与 HKCU 同时为 1 时判为高关注提权；仅单侧为 1 只给提示；值异常聚合提示；`EnableUserControl=1` 提示；
  - 更新策略未配置视为 Windows Update 默认不告警；`DisableWindowsUpdateAccess=1` 需关注；`NoAutoUpdate=1` 提示；`DoNotConnectToWindowsUpdateInternetLocations=1` 且无有效 WUServer、或 `UseWUServer=1` 但无有效 WUServer 需关注；WUServer/WUStatusServer 非 http/https 完整 URL 提示；`AUOptions` 不在 2-5 提示；
  - 企业内网 WSUS 使用 http:// 不告警，仅做 URL 基本格式校验；展示更新源时只显示 `scheme://host[:port]`，不输出 URL 中的用户名/口令/路径。
- API `installer_update_scan`（只读）；WebUI 新增「Windows Installer 提权与更新源策略体检」卡片（`suite-installer-card`）。本机真实只读扫描（2027-01-01，经 WebApi）：AlwaysInstallElevated 两侧均未配置（未同时启用）、EnableUserControl 未配置、更新源为 Windows Update 默认，0 发现、无读取提示。

### 13.3 系统漏洞利用缓解配置体检（`dreamav/scan/exploit_mitigation_audit.py`）

- **只读来源**：固定 Windows PowerShell 脚本调用系统自带 `Get-ProcessMitigation -System` 读取系统默认进程缓解策略，仅提取 DEP、ASLR 自底向上/高熵/强制重定位、SEHOP、CFG、Strict CFG、严格句柄、阻止远程镜像、阻止动态代码、禁止子进程创建、禁用扩展点、用户态影子栈（CET）等 13 项状态；不修改注册表或任何进程缓解策略、不启动/终止进程、不访问网络；`snapshot` 与 `collector` 可注入。
- **判定规则（低误报）**：
  - `NOTSET`（未覆盖）表示使用 Windows 默认，不当作关闭；只有核心默认防护被显式 OFF 才告警：DEP 高关注，ASLR 自底向上/高熵、SEHOP 需关注；
  - 其他 CFG、严格句柄、阻止远程镜像等仅展示“已显式启用/已显式关闭/系统默认”事实，不因可选加固未启用告警；值异常聚合为提示；
  - 系统不提供 `Get-ProcessMitigation` 组件时如实返回 `available=false` 与读取提示，不猜测配置。
- API `exploit_mitigation_scan`（只读）；WebUI 新增「系统漏洞利用缓解配置体检」卡片（`suite-mitigation-card`）。本机真实只读扫描（2027-01-01，经 WebApi）：组件可用，13 项均为未覆盖（Windows 默认），核心显式禁用 0 项，0 发现、无读取提示。

### 13.4 既有缺陷修复

- **本地账户内置身份判定误报修复**：`local_account_audit` 原先只要账户名为 `administrator` 或 `guest` 就视为内置账户，普通账户取同名时会被误判；现存在 SID 时只按 SID 后缀 `-500`/`-501` 判定，仅 SID 缺失时才回退名称匹配。
- **连接体检无效行计入已建立连接数修复**：`connection_audit` 原先 `total_established_count = len(seen) + invalid_count`，把 UDP/端口非法等无效行算入已建立连接数；现改为仅统计去重后的有效已建立 TCP 记录，并新增 `invalid_row_count` 单独展示无效行数。
- **事件日志边界漏分析修复**：`eventlog_audit` 原先达到 20 条日志上限时在分析前 `break`，第 20 条日志不会被检查禁用/小容量；达到 50 条清空事件上限时在归入 `by_log` 前 `break`，第 50 条不计入清空发现聚合。现两处均改为先完成分析/分组再判断上限。

### 13.5 验证（2027-01-01）

- 新增 `tests/test_suite_tools_103.py`（14 项）：Wi-Fi 正常与风险聚合/多网卡去重/截断、真实临时目录 XML 解析（含 `keyMaterial` 哨兵值确认不读取不泄露、忽略 `WLANAPProfile`、hex SSID、损坏 XML 计数、缺少目录与异常注入）；安装提权/更新源正常、有效 WSUS 源不告警、高风险提权+更新策略组合、单侧残留、URL/AUOptions 异常、策略值异常与异常注入；漏洞利用缓解默认未覆盖不告警、核心显式关闭与可选 OFF 区分、值异常/组件不可用/异常注入；本地账户同名普通账户不误判内置账户、SID 缺失回退；连接体检无效行不计数；事件日志第 20 条日志与第 50 条清空事件边界；静态接线（API/server/HTML/JS/clarity/SecuritySuite）。
- 回归命令：`pytest -q tests\test_security_suite.py tests\test_network_tools_094.py tests\test_file_shredder_094.py tests\test_r0_shred_095.py tests\test_system_tools_096.py tests\test_suite_tools_097.py tests\test_suite_tools_098.py tests\test_suite_tools_099.py tests\test_suite_tools_100.py tests\test_suite_tools_101.py tests\test_suite_tools_102.py tests\test_suite_tools_103.py tests\test_r0_client.py tests\test_service_hosts_070.py tests\test_shellex_smb_nsp_078.py tests\test_remote_access_guard_081.py`，结果 **182 passed in 19.99s**；`node --check dreamav\gui_web\webui\security_suite.js clarity.js app.js` 通过；`compileall` 通过。
- 真实只读冒烟（2027-01-01，本机，经 `WebApi`）：Wi-Fi `warn`（15 个去重配置/自动连接 10/开放网络 4 且自动连接 3/WEP 0，2 项发现）；安装与更新源 `ok`（0 发现）；漏洞利用缓解 `ok`（13 项未覆盖/0 发现）。全程只读，未修改注册表/服务/策略/WLAN/更新设置，未读取 Wi-Fi 密钥，未发起网络请求，未运行 msiexec 或触发更新，未加载或构建任何内核驱动；新卡片未在浏览器中实际点击验证。

## 14. 只读体检小工具 Rust 化（1.00–1.03 批次 12 个工具，2027-01-01）

### 14.1 架构与 Rust 引擎

- 在 `rust/dreamav-core/src/tools/` 新增 Rust 小工具引擎（`common.rs`、`audits_a.rs`、`audits_b.rs`、`audits_c.rs`、`audits_d.rs`、`mod.rs`），通过统一 JSON 操作 `tools.analyze` 与 `tools.info` 暴露；`system.info` 的 `tools` 段声明 `engine=rust`、`backend=rust`、12 个工具名与 `fallback=python`。
- Rust 侧负责全部解析、归一化、规则判定、风险聚合、排序与统计，覆盖 12 个只读体检小工具：`clock_sync`、`platform_security`、`usb_storage`、`local_account`、`connection_audit`、`eventlog`、`tls_security`、`print_security`、`recovery_readiness`、`wifi_security`、`installer_update`、`exploit_mitigation`。
- Python 侧 `dreamav/rust_core.py` 新增 `tool_analyze()`、`tools_available()`、`tools_info()`，`status()` 返回 `tools` 段；每个 `analyze_*` 在快照为 dict 时优先调用 Rust，不依赖 Rust 库、版本不匹配或 Rust 调用失败时自动回退到保持同语义的 Python 实现（`connection_audit` 在薄封装中预取 PID 路径后把连接、路径与环境快照交给 Rust）。
- 只读边界不变：Rust 分析器不直接读注册表/文件/网络、不启动进程；操作系统采集仍由既有只读 Python 采集层负责（`winreg`、固定 PowerShell 查询、WLAN XML 只读解析、`netstat -ano` 等），不新增任何写入、服务变更、网络请求或驱动加载。
- 连接体检 Rust 实现同时迁移了地址归域（loopback/private/public/unknown，含 IPv4/IPv6 映射）、临时/下载/公共目录暂存路径判定与进程聚合；Wi-Fi 分类、安装更新 URL 脱敏、TLS 协议分类/排序、事件日志聚合等逻辑均在 Rust 中执行。

### 14.2 验证（2027-01-01）

- `cargo check --offline` 通过；`cargo build --release --offline` 构建成功并部署 `rust/dreamav-core/dreamav_core.dll`；`rust_core.tools_available() == True`、`tools_info()["tool_count"] == 12`。
- 新增 `tests/test_suite_tools_104.py`（4 项）：Rust 引擎广播与只读标记；12 个 `analyze_*` 入口全部把 dict 快照委派给 `tool_analyze` 且工具名一一对应；12 个工具在含告警/截断/异常值/回环连接/重复项/URL 凭据样例上 Rust 与 Python 回退结果逐字段完全一致；非 dict 快照同语义拒绝。
- 回归命令：`pytest -q tests\test_security_suite.py tests\test_network_tools_094.py tests\test_file_shredder_094.py tests\test_r0_shred_095.py tests\test_system_tools_096.py tests\test_suite_tools_097.py tests\test_suite_tools_098.py tests\test_suite_tools_099.py tests\test_suite_tools_100.py tests\test_suite_tools_101.py tests\test_suite_tools_102.py tests\test_suite_tools_103.py tests\test_suite_tools_104.py tests\test_r0_client.py tests\test_service_hosts_070.py tests\test_shellex_smb_nsp_078.py tests\test_remote_access_guard_081.py`，结果 **186 passed in 68.93s**。
- 真机只读冒烟（本机，经 `WebApi`，Rust 引擎已加载）：12 个扫描 API 全部 `ok=True`；Wi-Fi `profile_count=15`、自动连接 10、开放网络 4（自动 3）、WEP 0、WPA3 8，与迁移前一致；其余 11 个工具与关闭 Rust 委派后的 Python 回退结果逐字段一致（连接体检用同一份实时 `netstat` 原始快照比对，避免活动连接变化干扰，`parity_same_raw=True`）。
- 全程只读：未修改注册表/服务/策略/WLAN/更新设置，未读取 Wi-Fi 密钥，未发起网络请求，未运行 `msiexec` 或触发更新，未加载或构建任何内核驱动；范围限于 1.00–1.03 批次的 12 个只读体检小工具，旧动作类/其他历史小工具不在此次 Rust 化范围内。
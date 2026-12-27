# DreamAV API 级主动防御（2026-12-26 更新）

本文说明 API 调用级主动防御的输入归一化、行为链检测、Rust 原生核心、原生用户态 API Hook DLL、主程序管理器、合作加载器网关与接入边界。实现位于 `dreamav/api_guard.py`、`dreamav/rust_core.py`、`rust/dreamav-core/src/apiguard.rs`、`native/api_hook/`、`dreamav/guard/api_defense.py`、`dreamav/guard/api_rulepack.py`、`dreamav/guard/kernel_api_guard.py`、`dreamav/partner/api_guard.py`，回归测试位于 `tests/test_api_guard.py`、`tests/test_api_rulepack.py`、`tests/test_guard_kernel_api.py` 与 `tests/test_native_api_hook.py`。

> **主程序内置 API 行为规则包（2026-12-26 第五轮更新，1.4.0）**：`dreamav/guard/api_rulepack.py` 在主程序侧提供 **761 条原创 `dreamav.rule.v1` 规则**（命名为 `dreamav.api.<分类>.<规则>`），覆盖 37 个 API 操作族、13 个规则分类（持久化 102、破坏 99、防御规避 90、内存注入 82、防御篡改 73、横向移动 70、执行 65、凭据访问 56、命令与控制 45、权限提升 39、服务 16、发现 12、Rootkit 12），其中 **520 条 block / 241 条 alert**，严重度分布为 critical 288 / high 402 / medium 53 / low 18，全部通过 `dreamav.ipc.protocol.validate_rule` 静态校验且无重复条件、无第三方品牌字符串。第五轮新增 84 条高置信度规则：内存/线程/令牌跨进程目标（DreamAV、安全核心进程、浏览器）双约束，LOLBin/命令行高危组合（fltmc/fsutil/auditpol/bcdedit/diskshadow/卷影删除/事件日志清除/服务配置/计划任务/IFEO/AppInit/Winlogon/COM 劫持/WDigest/WMIC），RunOnceEx/BHO/AeDebug/屏幕保护/User Shell Folders/Office 宏/Defender TamperProtection/打印监视器/时间提供者/Winsock 注册表，防御核心路径文件删除/移动（RegBack/组策略/计划任务/CatRoot2/WMI 仓库/卷影存储/系统映像备份/NTDS），敏感管道打开/伪造（protected_storage/cryptsvc/docker_engine）、Windows Temp 模块加载、DreamAV 同名模块仿冒与云元数据地址外联。规则包仅归属主程序 `ApiDefenseManager`，**不进入合作加载器**（合作加载器仍为零内置规则）；策略键 `builtin_api_rules` 默认开启；低误报校准将 AppData 下正常按用户安装应用从通用阻断中剔除（改由更窄的高风险目录条件或仅告警规则覆盖），Windows/Program Files 可信目录维护操作不触发通用阻断。详见第 4.1 节与 `tests/test_api_rulepack.py`（455 项通过）。

> **2026-12-27 现行更新（DreamAVApiGuard 1.8.1：512 规则池 + 319 条系统规则）**：主程序直连系统租户 owner 0 并上传 **319 条**原创内置系统规则（**233 block / 86 monitor**，源 `dreamav/guard/apiguard_rulepack.py`）；驱动 1.8.1 保持 1.8.0 wire layout，租户规则压缩改为 overlap-safe `RtlMoveMemory`；共享规则池 **512**、单租户上限 **480**、至少保留 **32** 槽（系统常驻时合作租户最多 193 槽），旧 256 槽驱动被主程序与合作网关以版本冲突拒绝（`driver_version_rule_capacity_too_small` / `driver_version_conflict`）。`SET_RULES`/`GET_RULES` wire 尺寸 675,848 字节，客户端按实际规则数发送前缀；`version` 返回 `driver_version="1.8.1"`、`max_rules=512`、`max_owner_rules=480`。1.8.1 驱动已签名构建（`.sys` SHA-256 `33E1A453ED8F135426D60728A5A01389BE43B11DBA7A9A3ECD103B22D9283FAD`，未在本机加载），8 文件回归 151 passed。详见 `docs/KERNEL_RULES_APIGUARD_224.md` 第 22 节。

> **2026-12-26 现行更新（DreamAVApiGuard 1.3.0 多租户 + 224 条原创内置规则 + 主程序直连）**：主程序直接打开 `\\.\DreamAVApiGuard` 系统租户（owner 0），自动上传 224 条原创内置系统规则（45 block + 179 monitor，源 `dreamav/guard/apiguard_rulepack.py`）并将内核拦截事件映射为 `NtOpenProcess/NtSetValueKey/NtCreateUserProcess` 送入本文的行为链（注册表事件不带 value_data 时由内核专用分支识别 UAC/持久化/COM 劫持），同时写 `kernel_api_guard_event` 审计事件；`ApiDefenseManager` 新增 `kernel_guard_*` 策略与启停接口并已接入 `Guard`（`status.api_defense`）。合作加载器固定使用合作租户（owner 1），旧单租户驱动或共享 256 条规则池满返回 `ERR_CONFLICT`（`driver_version_conflict`/`rule_capacity_exhausted`）；1.3.0 规则池 256 槽（系统租户 224 + 合作租户保留 32），驱动按租户/类型索引规则匹配。详见 `docs/DREAMAV_APIGUARD_1.2_MULTI_TENANT.md`；下文涉及 1.1.0 单租户零内置规则的描述以新文档和实时 `drivers.catalog` 为准。

> **DreamAVApiGuard 1.4.0 内核 Hook（本次更新）**：驱动新增公开通知回调 `PsSetLoadImageNotifyRoutine`（系统级/用户态映像加载）与 `PsSetCreateThreadNotifyRoutine`（跨进程远程线程创建），规则类型扩展 `kernel_image` / `thread_create`，仅 `monitor` 观测（客户端与驱动双重拒绝 `block`），`callback_mask=0x3F`（6 类回调）；内置规则仍 224 条/45 block（`kernel_image` 4 条、`thread_create` 4 条 monitor，替换 4 条低价值注册表与 4 条低价值进程创建 monitor）。内核事件映射为 `NtLoadDriver`/`LdrLoadDll`/`NtCreateThreadEx` 进入行为链，审计 `category=driver|process`；`DreamAVApiGuard.sys 1.4.0` 已完成签名构建并实机升级加载，实机测试 11 passed。详见 `docs/KERNEL_HOOKS_APIGUARD_140.md`。

> **DreamAVApiGuard 1.5.0 内核 Hook（本次更新）**：在既有 `CmRegisterCallbackEx` 注册表通知内扩展 Hive 生命周期 Hook：`RegNtPreLoadKey` / `RegNtPreUnLoadKey` / `RegNtPreReplaceKey` / `RegNtPreSaveKey`（新增操作位 `load_key=0x80`、`unload_key=0x100`、`replace_key=0x200`、`save_key=0x400`，`REG_OP_ALL=0x7FF`），并补齐 `RegNtPreRenameKey` 新名称（`extra=NewName`）与 `RegNtPreRestoreKey`/`RegNtPreSaveKey` 的 Hive 文件路径解析（`ApigGetFileHandlePath`）。仍使用公开内核回调，6 类回调 `0x3F` 与 wire layout 不变。内置规则仍 224 条但 block 45→54：新增 9 条 Hive block（SAM/SECURITY/SYSTEM 的 save/replace 阻断、`\Registry\*` 从 Temp/Users\Public/Downloads 加载 Hive 阻断），移除 9 条低价值 registry monitor；`kernel_api_guard` 将 registry 事件映射为 `NtLoadKey/NtUnloadKey/NtReplaceKey/NtSaveKey/NtRenameKey/NtRestoreKey/NtSetKeySecurity` 并写入 `hive_file`/`new_name`；Python/Rust API 别名和合作加载器同步。`DreamAVApiGuard.sys 1.5.0`（SHA-256 `1183AF330DFDF23E3251FC08BDE0CE1AC29983394AE989202B38268B07DE2567`）已完成签名构建并由 1.4.0 原地升级加载，实机测试 14 passed（含真实 Hive 保存/加载/卸载/替换/重命名/恢复）。详见 `docs/KERNEL_HOOKS_APIGUARD_150.md`。

> **DreamAVApiGuard 1.6.0 内核 Hook（本次更新）**：在同一 `CmRegisterCallbackEx` 回调内新增可选只读注册表通知 `RegNtPreQueryKey` / `RegNtPreQueryValueKey` / `RegNtPreEnumerateKey` / `RegNtPreEnumerateValueKey`（新增操作位 `query_key=0x800`、`query_value=0x1000`、`enumerate_key=0x2000`、`enumerate_value=0x4000`，`REG_OP_QUERY_MASK=0x7800`、`REG_OP_VALID_MASK=0x7FFF`；`REG_OP_ALL=0x7FF` 仍只表示写入/生命周期，缺省/`all` 不隐式捕获读查询）。驱动新增 `g_ApigRegistryQueryRuleCount`，无显式查询规则时在读热路径解析路径/扫描规则前直接放行；默认内置规则仍 224 条（block 54 / monitor 170，无默认查询规则），`apiguard_rulepack.py` 额外导出 4 条可选 `REGISTRY_QUERY_MONITOR_RULES` monitor 预设。`kernel_api_guard` 将查询事件映射为 `NtQueryKey/NtQueryValueKey/NtEnumerateKey/NtEnumerateValueKey`，`query_value` 写入 `value_name` 且审计显示 `target\value`；Python/Rust 新增 `registry_query` 操作族与 14 个查询 API 规范名别名，合作伙伴同步 4 个操作位。仍使用公开内核回调，ABI 1、wire layout、6 类回调 `0x3F` 与 5 个规则类型槽不变。`DreamAVApiGuard.sys 1.6.0`（SHA-256 `3C549C30083A6D0F7A7171B1E6D8756D794B78C951D686292CBCE26D22EC0C30`）已由 1.5.0 原地升级加载，实机测试 15 passed（含显式查询/枚举 monitor、独立 block 拒绝及 `all` 写规则不捕获读取）；契约见 `docs/KERNEL_HOOKS_APIGUARD_160.md`。

> **DreamAVApiGuard 1.7.0 内核 Hook（本次更新）**：在同一 `CmRegisterCallbackEx` 回调内新增 `RegNtPreOpenKey/OpenKeyEx`（`open_key=0x8000`，事件 `OriginalAccess/AppliedAccess` 记录 `DesiredAccess` 与最终访问权限）、`RegNtPreSetInformationKey`（`set_information_key=0x10000`）和 `RegNtPreQueryKeySecurity`（`query_security=0x20000`）；新增 `REG_OP_READ_AUDIT_MASK=0x2F800`、`REG_OP_VALID_MASK=0x3FFFF`，`REG_OP_ALL=0x7FF` 仍只表示写入/生命周期，`open_key/query_security` 严格 opt-in，`g_ApigRegistryQueryRuleCount` 扩展为所有只读审计规则计数（默认规则为 0，读热路径快速放行）。修复 `RegOpenKeyExW/winreg` 相对 `CompleteName` 场景：`RegNtPreOpenKeyEx` 使用 `RootObject` 补全完整原生键路径，实机 `RegOpenKeyW/RegOpenKeyExW/winreg.OpenKey/NtOpenKey/NtOpenKeyEx` 均能产生 `open_key` 事件。内置规则仍 224 条（block 57 / monitor 167，新增 3 条 `HKLM\SAM*/SECURITY*/SYSTEM*` 的 `set_information_key` block，移除 3 条低价值 Office 16 安全策略 monitor），额外导出 2 条 opt-in `REGISTRY_ACCESS_AUDIT_MONITOR_RULES`（SAM Account / SECURITY Policy Secrets 的 `open_key + query_security`）。`kernel_api_guard` 映射 `open_key→NtOpenKey`、`set_information_key→NtSetInformationKey`、`query_security→NtQuerySecurityObject`；Python/Rust 新增 `NtOpenKey/NtOpenKeyEx/NtQuerySecurityObject/RegGetKeySecurity/RegOpenKey*/RegOpenKeyEx* → registry_query`、`NtSetInformationKey → registry_set` 别名；伙伴事件位解码同步 3 个操作位。仍为公开内核回调，ABI 1、wire layout、6 类回调 `0x3F` 与 5 个规则类型槽不变。`DreamAVApiGuard.sys 1.7.0`（SHA-256 `CE5B32E3C54140E0E6A3E26C109CBD3B5E39CF5349B4E21379295C68731F2975`）已由 1.7.0 原地升级加载，实机测试 16 passed（含 `open_key` desired/applied access 与三项独立 block 验证），联合单元回归 197 passed；契约见 `docs/KERNEL_HOOKS_APIGUARD_170.md`。

## 1. 能力边界（必须如实理解）

- **ETW-TI（Microsoft-Windows-Threat-Intelligence）** 事件在 API 调用完成后到达，属于事后遥测：可以告警、可按规则在 `protect` 模式终止调用方，但**不能回滚**已完成的调用。
- **API 钩子 / 合作方调用前监控** 在调用 API 之前同步上报 `synchronous=true` 时，返回的 `decision.block=true` 表示“请在真正调用前拒绝本次调用”，由钩子或合作加载器调用方执行拒绝。
- 合作加载器**不内置任何 API 检测规则**；它只提供归一化、规则匹配、同步阻断建议与主动响应网关。所有判定规则由合作方以 `dreamav.rule.v1` 编写（`events=["api_call"]`）。
- 行为链引擎把 API 调用归一化、检测与 `dreamav.event.v1` 审计事件构造（`apiguard.event_for`）放在进程内 Rust 核心（`dreamav_core.dll` 的 `apiguard.*` 操作）；Python 侧保留完整回退实现。不新增常驻进程和额外 DLL 打包入口。

## 2. 事件归一化（`dreamav.api_guard.normalize_api_call`）

支持三类输入，统一输出 `event="api_call"` 的规则上下文（schema `dreamav.api_call.v1`）：

1. **ETW-TI 原始事件**：`provider="Microsoft-Windows-Threat-Intelligence"` + `event_id` + `fields`。支持远程事件 ID `1/2/3/4/5/13/14` 与内核调用方 `21/22/23/24/25`；本地事件 ID `6/7/8/11/12/15..20/26..28` 归一化为 `operation="local"`（不进入行为链）。未知 ID 返回 `ApiEventError`，不猜测。
2. **`threat_intel.evaluate` 命中结果**：直接传入命中字典即可归一化；`CallerType` 只有 `Kernel/KernelMode/System/1/true/yes` 才视为内核调用方，`"User"` 等值不会被误判为内核调用方。`desired_access` 已由 `threat_intel.evaluate` 保留。
3. **通用 API 钩子上报**：`{"api": "NtWriteVirtualMemory", "pid": 1234, "target_pid": 5678, "image": "...", "target_image": "...", "protection": 0x40, "size": 4096, "address": "0x...", "desired_access": 0x1A, "synchronous": false, "remote"?: bool, "create_time"?: int|ISO8601, "target_create_time"?: int|ISO8601, "kernel_caller"?: bool, "source"?: "..."}`。也接受 `subject`/`object` 嵌套形式。可选扩展字段：`ppid`（调用方进程的父 PID，亦接受 `caller_parent_pid`/`subject_parent_pid` 或 `subject.ppid`/`subject.parent_pid`；与进程创建事件的 `parent_pid` 不同）、`command_line`、`hook_id`、`thread_id`、`module`、`registry_path`、`value_name`、`value_data`、`service_name`、`service_binary`、`creation_flags`、`parent_pid`、`pipe_name`（命名管道路径，自动规范化为 `\\.\pipe\<name>`，接受 `\\.\pipe\`、`\\?\pipe\`、`\??\pipe\`、`\Device\NamedPipe\` 等写法）、`driver_service`（`NtLoadDriver` 的服务名）、`driver_path`（服务 `ImagePath` 或驱动路径）、`disable_all`、`privilege_mask`、`privilege_count`、`token_information_class`；v1.6.0 扩展字段：`operation`（仅对多操作 API `CreateFileW/A/NtCreateFile/NtOpenFile` 的 `pipe_open/device_open` 与 `SetFileInformationByHandle/NtSetInformationFile` 的 `file_delete/file_move` 允许显式覆盖）、`file_path`、`file_target`、`registry_target`、`ioctl_code`、`information_class`、`information_value`、`url`、`network_host`、`network_port`、`service_action`（`create/config/start/delete/control`）、`service_control`、`user_name`。

时间与地址精度：ISO-8601 创建时间使用纯整数日/秒/100ns 运算（不经过浮点），保留 7 位 100ns 小数（如 `.698681300` → 6,986,813 ticks）；数字型 `address` 归一化为 `0x...` 十六进制字符串。映像名/路径通配策略将 `/` 规范化为 `\` 后忽略大小写匹配。

内置 API 别名覆盖注入、令牌、进程创建、注册表与服务写入原语：`VirtualAllocEx`/`NtAllocateVirtualMemory(Ex)`、`VirtualProtectEx`/`NtProtectVirtualMemory`、`WriteProcessMemory`/`NtWriteVirtualMemory`/`NtWow64WriteVirtualMemory64`、`ReadProcessMemory`/`NtReadVirtualMemory`/`NtWow64ReadVirtualMemory64`、`CreateRemoteThread(Ex)`/`NtCreateThread(Ex)`/`RtlCreateUserThread`、`QueueUserAPC`/`NtQueueApcThread(Ex/Ex2)`、`SetThreadContext`/`NtSetContextThread`、`MapViewOfFile(Ex)`/`NtMapViewOfSection`、`NtCreateSection`、`UnmapViewOfFile`/`NtUnmapViewOfSection`、`OpenProcess`/`NtOpenProcess`、`Suspend/Resume*`、`SetWindowsHookEx*`、`MiniDumpWriteDump`、`OpenProcessToken`/`OpenThreadToken*`/`DuplicateToken(Ex)`/`AdjustTokenPrivileges`/`LogonUser*`、`ImpersonateLoggedOnUser`/`SetThreadToken`/`CreateProcessWithToken*`、`CreateProcess*`/`CreateProcessAsUser*`/`CreateProcessWithLogon*`/`WinExec`/`ShellExecute*`/`NtCreateUserProcess`/`RtlCreateUserProcess`、`RegSetValueEx*`/`NtSetValueKey`、`CreateService*`/`ChangeServiceConfig*`/`StartService*`/`OpenSCManager*`、命名管道 `CreateFileW/A`/`NtCreateFile`（`pipe_open`）与 `CreateNamedPipeW/A`（`pipe_create`）、破坏性操作 `TerminateProcess`/`NtTerminateProcess`（`process_terminate`）、注册表删除 `RegDeleteValueW/A`/`RegDeleteKeyW/A`/`RegDeleteKeyExW/A`/`NtDeleteValueKey`/`NtDeleteKey`（`registry_delete`）与内核驱动加载 `NtLoadDriver`（`driver_load`）；v1.6.0 新增别名：`CreateProcessAsUserW/A`/`CreateProcessWithLogonW`/`ShellExecuteExW/A`/`NtCreateUserProcess`/`RtlCreateUserThread`（`process_create`/`thread_create`）、`NtCreateSection`（`section`）、`NtSetInformationThread`/`NtSetInformationProcess`（`defense_evasion`）、`OpenServiceW/A`/`CloseServiceHandle`/`StartServiceW/A`/`ChangeServiceConfigW/A`/`ChangeServiceConfig2W/A`/`DeleteService`/`ControlService`（`service`）、`RegCreateKeyExW/A`/`RegSetKeyValueW/A`/`RegRenameKey`/`RegRestoreKeyW/A`/`NtCreateKey`/`NtRenameKey`/`NtRestoreKey`（`registry_set`）、`DeleteFileW/A`/`MoveFileExW/A`/`SetFileInformationByHandle`/`NtSetInformationFile`（`file_delete`/`file_move`）、`NtOpenFile`、`DeviceIoControl`/`NtDeviceIoControlFile`（`device_control`）、`NtUnloadDriver`（`driver_unload`）、`URLDownloadToFileW/A`/`InternetOpenUrlW/A`（`network_download`）、`WinHttpConnect`（`network_connect`）、`LdrLoadDll`（`module_load`）、`CryptUnprotectData`（`dpapi_decrypt`）。未知 API 名可附带允许的 `operation`（`API_OPERATIONS`）作为通用 `call` 等操作进入评估；已知 API 的显式 `operation` 与内置族冲突时拒绝（防止把写内存伪造成本地调用），仅多操作 API 允许合法的覆盖值。

输出上下文关键字段（均可用于规则条件）：

| 规则字段 | 含义 |
| --- | --- |
| `event` | 固定 `"api_call"` |
| `source` / `category` / `action` | 遥测来源；类别 `memory/thread/process/system`；`api_call` 或 `api_blocked` |
| `subject.pid` / `subject.image` / `subject.create_time` / `subject.kernel_caller` / `subject.ppid` | 调用方 PID、映像路径、进程创建时间（FILETIME，未知为 0）、是否内核调用方、调用方父 PID（显式上报或 0） |
| `object.target_pid` / `object.target_image` / `object.target_create_time` | 目标进程 PID、映像、创建时间 |
| `object.desired_access` / `object.remote` / `object.protection` / `object.size` / `object.address` | 请求访问掩码、是否跨进程、PAGE_* 保护、区域大小、基址 |
| `object.synchronous` / `object.blocked` | 调用前同步事件 / 调用方声明已被阻断 |
| `object.command_line` / `object.hook_id` / `object.thread_id` / `object.module` | 进程创建命令行、钩子类型/线程、模块路径 |
| `object.registry_path` / `object.value_name` / `object.value_data` / `object.service_name` / `object.service_binary` | 注册表与服务持久化字段 |
| `object.creation_flags` / `object.parent_pid` | 进程创建标志与新进程父 PID（仅 `process_create` 事件语义；调用方自身父 PID 见 `subject.ppid`） |
| `object.pipe_name` | 规范化后的命名管道路径（`\\.\pipe\<name>`）；非命名管道事件为空字符串 |
| `object.driver_service` / `object.driver_path` | `NtLoadDriver`/`NtUnloadDriver` 的服务名与对应 `ImagePath`（查询不到时为空字符串） |
| `object.file_path` / `object.file_target` | 文件删除/移动/还原的源路径与目标路径；`device_open` 的原始设备路径；`URLDownloadToFile` 的落盘路径 |
| `object.registry_target` | `RegRenameKey`/`NtRenameKey` 重命名后的目标注册表路径 |
| `object.ioctl_code` / `object.information_class` / `object.information_value` | 设备控制码、`NtSetInformationThread/Process` 信息类与值 |
| `object.url` / `object.network_host` / `object.network_port` | 下载 URL、外联主机与端口 |
| `object.service_action` / `object.service_control` | 服务动作（`create/config/start/delete/control`）与控制码 |
| `object.user_name` | `CreateProcessWithLogonW` 的登录用户名 |
| `api.name` / `api.operation` / `api.family` | 规范 API 名、操作族、族类别 |
| `api.remote` / `api.protection_executable` / `api.protection_writable` / `api.size` / `api.address` | 便于编写合作方规则的派生布尔/数值字段 |

本地操作评估边界（v1.6.0）：非跨进程事件进入行为链的操作为 `hook`、`process_create`、`registry_set`、`registry_delete`、`service`、`token_use`、`pipe_open`、`pipe_create`、`driver_load`、`driver_unload`、`file_delete`、`file_move`、`device_open`、`device_control`、`network_download`、`network_connect`、`module_load`、`defense_evasion`、`dpapi_decrypt`、`section`；`process_terminate` 仅对远程目标（`remote=true`）评估；`local` 以及其余非跨进程 `alloc/write/read/protect/...` 仍直接放行。Rust 与 Python 的放行列表一致。

输入错误统一抛出 `ApiEventError`；`ApiBehaviorGuard.ingest` / `ApiDefenseManager.ingest_event` 不向调用线程抛出输入异常，而是返回 `ok=false` 并计入 `invalid` 统计。

## 3. 行为链检测器（`ApiBehaviorGuard`）

有界状态机（最多 4096 个调用主体 × 每主体 64 个目标 × 每目标 64 条窗口事件，LRU 淘汰；告警冷却表有上限）；另有按 PID 索引的子进程行为上下文表（最多 256 项 LRU、TTL 600 秒），将父进程高风险 finding（`high/critical` 或分数 ≥85）以每跳 ×0.65 衰减传播到显式携带 `ppid` 的子进程，最低有效分 35、最大继承深度 3。默认评估跨进程（`remote=true`）调用；非跨进程场景仅放行 `hook`、`process_create`、`registry_set`、`registry_delete`、`service`、`token_use`、`pipe_open`、`pipe_create`、`driver_load`、`driver_unload`、`file_delete`、`file_move`、`device_open`、`device_control`、`network_download`、`network_connect`、`module_load`、`defense_evasion`、`dpapi_decrypt`、`section` 进入检测，`local` 操作直接放行。历史窗口按 cutoff 过滤全部过期事件，不依赖队列顺序。

| 检测器 | 触发行为链 | 严重级别 |
| --- | --- | --- |
| `remote_injection` | 窗口内同一主体对同一目标组合内存操作（`alloc/write/mapview`，以及可写/可执行的 `protect`）与执行操作（`thread_create/apc/set_context`）；含 `write` 或可写/可执行 `protect` 才为 `critical`，只读 `protect` 不误报 | high / critical |
| `thread_hijack` | `set_context` + `write/suspend/alloc/mapview` | critical |
| `process_hollowing` | `suspend/unmap` + `write` + `set_context/resume/thread_create` | critical |
| `credential_access` | 目标映像命中 `credential_targets`（默认 `lsass.exe`，支持 glob）且发生 `read/write/dump/token`，或 `open_process` 请求了内存/令牌相关访问掩码（`CREDENTIAL_ACCESS_MASK=0x78`）；v1.6.0 额外识别可疑/未知路径进程调用 `CryptUnprotectData`（`dpapi_decrypt`） | critical / high（DPAPI 解密） |
| `exec_memory` | 目标被分配/改为可执行且可写（或随后被写入），并伴随写入/执行准备 | high |
| `token_abuse` | 敏感目标（`privileged_targets` 默认 `lsass.exe/winlogon.exe/services.exe/wininit.exe`，支持 glob）同时出现令牌获取（`token`）与令牌冒用/带令牌创建进程（`token_use`） | critical |
| `token_privilege_abuse` | 敏感目标（`privileged_targets`）令牌被修改：`AdjustTokenPrivileges/NtAdjustPrivilegesToken` 非 `disable_all` 且启用高风险特权位（`privilege_mask & 0x3FF`，含 SeDebug/SeImpersonate/SeAssignPrimaryToken/SeTcb/SeBackup/SeRestore/SeTakeOwnership/SeLoadDriver/SeCreateToken/SeSecurity 对应位）；或 `SetTokenInformation/NtSetInformationToken` 使用危险信息类（`2/3/4/5/6/12/25`） | critical |
| `global_hook` | `hook_id ∈ {2,3,5,7,13,14}`、`thread_id=0`，且模块为空、相对路径或位于 Temp/AppData/ProgramData/Public/Downloads 等可疑路径 | high |
| `shadow_copy_abuse` | `process_create` 命令行执行 `vssadmin delete shadow*`、`wmic shadowcopy delete`、`wbadmin delete catalog/systemstatebackup`、`bcdedit recoveryenabled no` / `bootstatuspolicy ignoreallfailures` / `deletevalue`、`reagentc disable`、PowerShell 删除/移除 ShadowCopy 等破坏行为 | critical |
| `persistence_abuse` | 高置信度自启动/服务持久化写入：Winlogon `Shell/UserInit/TaskMan/VmApplet` 异常、IFEO `Debugger` 指向高风险载荷、`AppInit_DLLs` 非空、`UserInitMprLogonScript`、`CurrentVersion\Run(Once/Services...)` 指向 Temp/AppData/Public/Downloads 或 LOLBin/URL 载荷、Win.ini `Load/Run`、服务 `ImagePath/ServiceDll` 指向可疑路径、`CreateService*` 二进制指向可疑路径 | high / critical |
| `defense_tamper` | 篡改 Windows 安全防护：Windows Defender 排除项/禁用值、安全服务（`WinDefend/WdNisSvc/WdFilter/WdNisDrv/SecurityHealthService/Sense/WscSvc/MpSvc/MsMpEng/MsSense`）注册表或服务配置、防火墙/UAC `EnableLUA=0`/SmartScreen/LSA `RunAsPPL=0`、以及 `sc/net/taskkill/reg/powershell` 停用安全服务或 `Set-MpPreference -Disable*/Add-MpPreference -Exclusion*` 等命令；v1.6.0 扩展：`RegRestoreKey*/NtRestoreKey` 整体恢复安全注册表、`RegRenameKey/NtRenameKey` 重命名安全注册表项、服务 API 对安全服务执行 `create/config/delete` 或 `control(STOP/PAUSE/CONTINUE)`（正常 `start` 不报）、服务配置被改为可疑载荷、`NtUnloadDriver` 卸载安全/核心驱动（`wdnissvc/wdfilter/wdnisdrv/mpsdrv/mssecflt/wdf01000/tcpip/ndis/afd/netio/wfplwfs/fileinfo/fltmgr`）或可疑路径进程卸载驱动 | high / critical |
| `uac_bypass` | 写入 UAC 自动提权命令键：`HKCU/HKLM\Software\Classes\ms-settings\Shell\Open\command`、`mscfile\shell\open\command`、`folder\shell\open\command`（含 `DelegateExecute`）或 `exefile\shell\runas\command` 被改为可疑命令；普通 `"%1" %*` 基线值与空写入放行 | high / critical |
| `scheduled_task_abuse` | 通过 `schtasks /create` 或 PowerShell `Register-ScheduledTask`/`New-ScheduledTaskAction` 创建计划任务，且命令指向 Temp/AppData/ProgramData/Public/Downloads 等可疑路径、编码/隐藏 PowerShell、LOLBin（mshta/rundll32/regsvr32/wscript/cscript/bitsadmin/certutil）或 HTTP(S) 载荷；正常 `C:\Program Files\...` 任务放行 | high / critical |
| `com_hijack` | 写入 `HKCU/HKLM\Software\Classes\CLSID\{...}\InprocServer32` 或 `LocalServer32` 默认值，且 DLL/EXE 位于 Temp/AppData/ProgramData/Users\Public 或 LOLBin/URL 等可疑载荷路径；普通 Program Files 注册放行 | high / critical |
| `named_pipe_abuse` | `pipe_open`/`pipe_create` 访问或创建高置信攻击工具管道前缀（`msagent_`、`meterpreter`、`cobaltstrike`、`beacon_`、`c2_`、`poshc2`、`empire_`），或来自可疑/未知路径（Temp/AppData/ProgramData/Users\Public/Downloads/回收站或空映像）的进程访问敏感 RPC/认证管道（`lsarpc/samr/svcctl/winreg/spoolss/epmapper/netlogon/lsass/keysvc/protected_storage/atsvc/schedsvc/eventlog/browser/ntsvcs/scerpc`）或仿冒创建同名敏感管道 | critical（工具管道/仿冒创建）/ high（敏感管道异常访问） |
| `process_termination_abuse` | `process_terminate`（远程 `TerminateProcess/NtTerminateProcess`）：目标为安全进程（`msmpeng.exe/securityhealthservice.exe/senseir.exe/nissrv.exe/mpcmdrun.exe`）或关键系统进程（`lsass.exe/winlogon.exe/wininit.exe/services.exe/csrss.exe/smss.exe`），且调用方不在控制器/安全进程白名单（`services.exe/wininit.exe/winlogon.exe/csrss.exe/smss.exe/svchost.exe` 及安全进程自身） | critical（96） |
| `driver_load_abuse` | `driver_load`（`NtLoadDriver`）：`driver_path` 规范化后位于 `Temp/AppData/ProgramData/Users\Public/Downloads/回收站` 等可疑目录，或调用方映像为空/位于 `Temp/AppData/ProgramData/Users\Public/回收站` 可疑路径 | critical（96） |
| `behavior_context_chain` | 子进程事件显式携带 `ppid`，父 PID 在 TTL 内存在未过期高风险行为上下文（深度 <3），且子进程本次自身产生高风险 finding（`high/critical` 或分数 ≥85）：输出二次执行链 finding；继承分按 ×0.65/跳衰减并记录祖先 PID、上下文检测器、继承深度与子进程触发项。无 `ppid`、`ppid=0`、`ppid=自身 PID`、父上下文过期/被 LRU 淘汰或深度达到 3 时不触发；该 finding 本身不回写为新上下文 | critical（继承分 ≥60）/ high |
| `file_tamper_abuse` | `file_delete`/`file_move`/`device_open`/`device_control`：可疑/未知路径进程删除或移动关键系统/安全文件（`System32\config`、`System32\drivers`、Defender 目录、`\boot\`、`\EFI\Microsoft\Boot\`、`\Recovery\` 等）为 `critical`，删除/移动普通系统文件或把系统文件移出受保护目录为 `high`；非可信进程打开 `\\.\PhysicalDrive*`/`\\.\Harddisk*`/`\\.\Volume*`/`\Device\PhysicalDrive*` 原始磁盘设备（带写意图或调用方可疑为 `critical`，否则 `high`）；发送破坏性磁盘控制码（`0x00070004/0x00070048/0x00070054/0x0007C018/0x0007C02C/0x0007C058/0x0007C080`）为 `critical`；Windows 目录下正常进程读取磁盘或删除普通文件不报 | high / critical（97/88） |
| `dll_side_load_abuse` | `module_load`（`LdrLoadDll`）从 Temp/AppData/ProgramData/Users\Public/Downloads 等可疑目录加载模块：已知可被侧加载的模块名（`version.dll/winmm.dll/dbghelp.dll/cryptbase.dll/uxtheme.dll/...` 共 20 个）由可信 Windows 进程加载为 `critical`、由不可信进程加载为 `high`；可信进程从可疑目录加载任意非白名单 DLL 为 `critical`；Windows 系统目录/Program Files 正常加载不报 | high / critical（95/86） |
| `evasion_abuse` | `defense_evasion`：可疑/未知路径进程调用 `NtSetInformationThread(ThreadHideFromDebugger=17)` 隐藏线程（`high`）；非 Windows 目录可信进程设置线程或进程 `BreakOnTermination=29`（反终止保护，`high`）；非 Windows 目录可信进程清除/可疑进程设置 `ProcessInstrumentationCallback=40`（`high`） | high（92） |
| `network_download_abuse` | `network_download`：LOLBin（`powershell/pwsh/wscript/cscript/mshta/rundll32/regsvr32/certutil/bitsadmin/curl/wget/installutil/msiexec`）或可疑路径进程下载 URL（落盘路径在可疑目录或为可执行/脚本后缀时 `critical`，否则 `high`）；非可疑进程使用明文 `http://` 下载可执行/脚本载荷为 `high`。`network_connect`：可疑/未知路径进程连接非 80/443 的非常规端口为 `high`；正常 HTTPS 下载或 Windows 进程外联不报 | high / critical（95/86） |

低误报设计：`persistence_abuse` 仅在注册表/服务写入内容命中可疑路径（Temp/AppData/Public/Downloads/ProgramData）或 LOLBin/URL 标记时触发，正常 `Run=OneDrive` 等启动项放行；`defense_tamper` 只在明确安全防护禁用/排除、安全服务被改写/删除（含 `registry_delete` 删除安全服务键、LSA 键或 `RunAsPPL` 值）时触发，普通注册表写入/删除不命中；`uac_bypass`、`scheduled_task_abuse`、`com_hijack` 仅在命中已知劫持键或可疑计划任务/COM 载荷时触发，并保留正常系统基线与 Program Files 路径作为良性对照；`named_pipe_abuse` 对正常 Program Files 应用访问 `spoolss` 或普通应用管道（如 `chrome_sandbox_*`）放行，只对攻击工具管道前缀或可疑/未知调用方的敏感管道访问/仿冒创建告警；`process_termination_abuse` 放行受信控制器（如 `services.exe`）终止安全进程以及普通目标进程终止；`driver_load_abuse` 放行 `svchost.exe` 等正常调用方加载 `System32\drivers` 下的系统驱动；`behavior_context_chain` 只沿显式 `ppid` 传播且必须子进程自身再次命中高风险行为链，白名单调用方不记录/不继承，纯低风险或正常子进程不会仅因父进程历史被单独告警；`file_tamper_abuse` 放行 Windows 目录可信进程打开磁盘/删除普通文件，仅对可疑调用方、关键系统/安全文件、原始磁盘写访问与破坏性磁盘控制码触发；`dll_side_load_abuse` 仅对可疑目录模块加载触发，正常 System32/Program Files 加载放行；`evasion_abuse` 仅对可疑调用方的 `ThreadHideFromDebugger` 或非可信环境防终止/回调篡改触发；`network_download_abuse` 放行正常 HTTPS 下载与 Windows 进程外联，仅对 LOLBin/可疑路径下载、明文 HTTP 可执行载荷与非常规端口外联告警。

### 3.1 策略键（`configure` / `policy`）

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `mode` | `monitor` | `monitor` 只告警；`protect` 下同步事件返回 `action="block"`，异步事件仅在 `auto_terminate=true` 且最高严重级别为 `critical` 时返回 `action="terminate"`，否则 `alert` |
| `window_s` | `15.0` | 行为链窗口（1..120 秒） |
| `cooldown_s` | `60.0` | 告警去重冷却（0..3600 秒），键为 `(caller_pid, caller_create_time, target_pid, target_create_time, detector)`；冷却期内仍保留阻断/终止决策，但 `findings=[]`、`deduplicated=true` |
| `auto_terminate` | `false` | 仅在 `protect` 模式下对异步 `critical` 命中给出终止建议 |
| `allow_images` | `[]` | 调用方映像通配符白名单（`fnmatch`，`/` 规范化为 `\`，忽略大小写） |
| `allow_pids` | `[]` | 调用方 PID 白名单（最多 256 个；注意 PID 复用风险，优先用 `allow_images`） |
| `credential_targets` | `["lsass.exe"]` | 凭据目标映像名 glob 策略（非空） |
| `privileged_targets` | `["lsass.exe","winlogon.exe","services.exe","wininit.exe"]` | 敏感令牌目标映像名 glob 策略（非空） |
| `detectors` | 全部 22 个 | 启用的检测器列表（核心检测器、扩展检测器及 `uac_bypass/scheduled_task_abuse/com_hijack/token_privilege_abuse/named_pipe_abuse/process_termination_abuse/driver_load_abuse/behavior_context_chain/file_tamper_abuse/dll_side_load_abuse/evasion_abuse/network_download_abuse`；旧链路上的行为不会因新增检测器被额外告警） |
| `allow_kernel_callers` | `false` | `false` 时内核调用方事件默认跳过行为链以压低误报；设为 `true` 才把内核调用方事件纳入检测 |
| `builtin_api_rules` | `true` | 主程序独享内置 API 规则包（`dreamav.api.*`，761 条）开关；合法布尔值校验，不影响合作加载器 |

决策对象：`{"action": "allow|alert|block|terminate", "detector", "severity", "reason", "block", "terminate", "enforce", "matched"}`。`event_for(assessment, finding)` 可把命中转成合法的 `dreamav.event.v1` 审计事件（`event="api_call"`、`source="dreamav-api-guard"`、`labels` 附带 `detector:*`）；Rust 后端通过 `apiguard.event_for` 在原生层直接构造审计事件（UTC 时间戳、字段/标签截断、手工 finding 覆盖），Python 回退与 Rust 输出字段完全一致。

### 3.2 Rust 原生核心与后端选择

- `rust/dreamav-core` 新增 `apiguard` 模块，JSON 操作：`apiguard.info / normalize / create / configure / ingest / status / reset / destroy`。句柄注册表上限 128，每个引擎使用独立互斥锁；Python 门面通过 `weakref.finalize` 释放句柄。
- `ApiBehaviorGuard(policy, backend="auto"|"rust"|"python")`：`auto` 在 `dreamav_core.dll` 提供 `apiguard` 时使用 Rust 引擎，否则回退 Python；可通过环境变量 `DREAMAV_API_GUARD_BACKEND=python|rust` 覆盖。`guard.backend` 与 `guard.status()["backend"]` 报告实际后端。
- 实测（本机单线程，10,000 条检测密集事件，含 5,100 次命中）：Python 后端约 15.6k events/s，Rust 后端经 ctypes JSON 桥约 11.9k events/s（每次调用约 0.08–0.11 ms；瓶颈在 Python 侧 JSON 编解码与跨 ABI 调用，而不是检测器）。Rust 核心优势是原生有界内存、`ctypes` 调用期间释放 GIL 与后续扩展空间；`dreamav_core.dll` 当前体积 1,187,840 字节，不新增进程。
- 回退策略：Rust 库缺失/旧版本自动回退 Python；Rust 调用异常时 `ingest` 仍回退 Python 处理，绝不把后端故障抛给 ETW/钩子回调。

### 3.3 原生用户态 API Hook DLL（`native/api_hook/`）

- 产物：`bin\api_hook\Release\DreamAVApiHook.dll`（x64 C++17，MSVC 构建）与测试探针 `api_hook_probe.exe`；构建命令：
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\native\api_hook\build-api-hook.ps1 -Configuration Release
  ```
- 导出 C ABI（`dreamav_api_hook.h`）：`DreamAVApiHookStart(const wchar_t* config_path)`（传空则读取 DLL 同目录 `DreamAVApiHook.ini`）、`DreamAVApiHookStop()`、`DreamAVApiHookGetStatus(DreamAVApiHookStatus*)`、`DreamAVApiHookVersion()`。DLL 加载时若同目录存在 `DreamAVApiHook.ini` 且 `enabled/autostart` 非 false，则后台线程自动安装 Hook 并连接加载器。
- 集成方式：目标业务进程加载 `DreamAVApiHook.dll`（LoadLibrary 或静态导入）；拦截到的危险 API 在真正执行前构造 `api_call` 事件，经 v1.1 认证命名管道向合作加载器发送 `api_guard.evaluate`（`synchronous=true`），收到 `decision.block=true` 时立刻返回 `FALSE` 并设置 `ERROR_ACCESS_DENIED`，不调用原 API。
- 覆盖最多 111 个 x64 原生钩子点（版本 `1.6.0`，`kMaxHooks=160`）：102 个常驻核心钩子 + 1 个 `MiniDumpWriteDump`（仅在宿主已加载 `dbghelp.dll` 时安装）+ 8 个可选模块钩子 `ShellExecuteExW/A`（shell32）、`URLDownloadToFileW/A`（urlmon）、`InternetOpenUrlW/A`（wininet）、`WinHttpConnect`（winhttp）、`CryptUnprotectData`（crypt32，仅在宿主已经加载对应 DLL 时挂钩，未加载则跳过且不计失败，避免安装期间加载新 DLL 造成重入死锁）；探针环境已加载 `dbghelp.dll` 且未加载其它可选模块时实测 `hooks=103, failed=0`。
  - **40 个 Win32 API**：进程内存 `VirtualAllocEx/VirtualProtectEx/WriteProcessMemory/ReadProcessMemory`，线程/执行 `CreateRemoteThread(Ex)/QueueUserAPC/SuspendThread/ResumeThread/SetThreadContext/SetWindowsHookExW/A`，进程/令牌 `CreateProcessW/A/WinExec/OpenProcess/OpenProcessToken/CreateProcessWithTokenW/DuplicateTokenEx/DuplicateToken/ImpersonateLoggedOnUser/SetThreadToken/AdjustTokenPrivileges/SetTokenInformation`，持久化 `RegSetValueExW/A/CreateServiceW/A`，命名管道 `CreateFileW/A/CreateNamedPipeW/A`，破坏性操作与注册表删除 `TerminateProcess/RegDeleteValueW/A/RegDeleteKeyW/A/RegDeleteKeyExW/A`，以及已加载 `dbghelp.dll` 时的 `MiniDumpWriteDump`。业务进程未加载 `dbghelp.dll` 时不强行加载，避免安装 Hook 期间 `LoadLibrary` 重入死锁。
  - **23 个 ntdll 原生同步钩子**（防止绕过 Win32 层直接调用 ntdll）：`NtAllocateVirtualMemory`、`NtProtectVirtualMemory`、`NtWriteVirtualMemory`、`NtReadVirtualMemory`、`NtOpenProcess`、`NtCreateThreadEx`、`NtQueueApcThread`、`NtSetContextThread`、`NtSuspendThread`、`NtResumeThread`、`NtOpenProcessToken`、`NtOpenProcessTokenEx`、`NtOpenThreadToken`、`NtAdjustPrivilegesToken`、`NtSetInformationToken`、`NtCreateFile`、`NtSetValueKey`、`NtDeleteValueKey`、`NtDeleteKey`、`NtLoadDriver`、`NtTerminateProcess`、`NtMapViewOfSection`、`NtUnmapViewOfSection`。远程操作仅在目标 PID 非本进程时构造事件并进入同步评估，本地操作直接转发原函数；`NtSetValueKey` 在本地也会评估 `registry_set`，绕过 Win32 `RegSetValueEx*` 仍受规则约束；`NtCreateFile` 仅对命名管道路径构造 `pipe_open` 事件，普通文件打开零额外 IPC；`NtDeleteValueKey/NtDeleteKey` 本地评估 `registry_delete`；`NtLoadDriver` 从 `DriverServiceName` 提取服务叶名写入 `driver_service`，并查询 `HKLM\SYSTEM\CurrentControlSet\Services\<service>\ImagePath` 写入 `driver_path` 后评估 `driver_load`；`NtTerminateProcess/TerminateProcess` 跳过自进程，对远程目标评估 `process_terminate`。
  - **令牌来源链追踪（v1.2.0）**：对 `OpenProcessToken` / `NtOpenProcessToken(Ex)` 成功打开的远程进程令牌，记录 `TokenId` LUID（`TOKEN_STATISTICS`）到来源进程的有界映射（最多 128 项，30 分钟 TTL，`TokenId` 不匹配时不采纳，避免句柄复用误归属）；`DuplicateTokenEx` / `DuplicateToken` 将来源链复制到新令牌。后续 `CreateProcessWithTokenW`、`ImpersonateLoggedOnUser`、`SetThreadToken` 会携带真实来源 `target_pid/target_image/remote=true`，使现有 `token_abuse` 行为链可以识别“打开敏感进程令牌 → 复制/修改 → 以该令牌启动或冒用”的链路。
  - **令牌特权修改审计（v1.3.0）**：`AdjustTokenPrivileges` / `SetTokenInformation` 与 ntdll `NtAdjustPrivilegesToken` / `NtSetInformationToken` 仅在令牌来源链可追溯到远程进程且非本进程时构造事件，携带来源 `target_pid/target_image/remote=true` 以及 `disable_all`、`privilege_mask`（高风险特权位掩码，最多 64 项，`__try/__except` 安全读取）、`privilege_count`（已启用项计数）、`token_information_class`、`token_information_length`；`operation="token"`，合作方可直接按 `api_call_guard` 规则匹配与同步阻断（返回 `ERROR_ACCESS_DENIED` / 对应 `NTSTATUS`），内置检测器 `token_privilege_abuse` 对敏感目标启用高风险特权或危险信息类给出 `critical`/96 分命中。
  - **命名管道访问/创建审计（v1.4.0）**：`CreateFileW/A` 与 ntdll `NtCreateFile` 仅在目标为命名管道路径（`\\.\pipe\`、`\\?\pipe\`、`\??\pipe\`、`\Device\NamedPipe\` 等）时构造 `operation="pipe_open"` 事件；`CreateNamedPipeW/A` 构造 `operation="pipe_create"` 事件；事件携带规范化 `pipe_name="\\.\pipe\<name>"` 与 `desired_access`，本地调用也进入评估并可由 `api_call_guard` 同步阻断（返回 `INVALID_HANDLE_VALUE` / `ERROR_ACCESS_DENIED` 或 `STATUS_ACCESS_DENIED`），内置检测器 `named_pipe_abuse` 对攻击工具管道与可疑路径敏感管道操作告警/阻断；普通文件 CreateFile 调用不产生 IPC 开销。
  - **破坏性操作审计（v1.5.0）**：`TerminateProcess/NtTerminateProcess` 仅对远程目标构造 `process_terminate` 事件（跳过自进程）；`RegDeleteValueW/A/RegDeleteKeyW/A/RegDeleteKeyExW/A` 与 ntdll `NtDeleteValueKey/NtDeleteKey` 构造本地 `registry_delete` 事件（携带完整 `registry_path` 与 `value_name`），Windows 路径同步删除实现（如 `RegDeleteKeyExW`）统一经回调进入评估；`NtLoadDriver` 构造 `driver_load` 事件并携带 `driver_service`/`driver_path`；调用前阻断返回 `ERROR_ACCESS_DENIED` 或 `STATUS_ACCESS_DENIED`。
  - **子进程父 PID 上报（v1.6.0）**：DLL 启动时用 Toolhelp32 进程快照缓存本进程创建父 PID，`BuildEvent` 为每个同步评估事件追加独立字段 `ppid`（调用方进程的父 PID，与 `CreateProcess*` 事件中表示“新进程父 PID=当前调用方”的 `parent_pid` 语义区分）；归一化写入 `subject.ppid`，供 Python/Rust 行为上下文传播使用。
  - **v1.6.0 扩展 48 个同步钩子**（从 63 个扩到最多 111 个调用点 = 102 个常驻核心 + `MiniDumpWriteDump` + 8 个可选模块）：
    - 进程/线程执行：`CreateProcessAsUserW/A`、`CreateProcessWithLogonW`（带 `user_name`）、`ShellExecuteExW/A`（可选 shell32）、`NtCreateUserProcess`、`RtlCreateUserThread`；
    - 内存/规避：`NtCreateSection`（仅可执行保护 `SectionPageProtection & 0xF0` 发 `section`，携带 `protection/creation_flags`）、`NtSetInformationThread`（仅 class 17/29）、`NtSetInformationProcess`（仅 class 29/40），后两者显式 `operation="defense_evasion"` 并携带 `information_class/information_value`；
    - 服务控制：`OpenServiceW/A`（成功后缓存 `SC_HANDLE→服务名`）、`CloseServiceHandle`、`StartServiceW/A`、`ChangeServiceConfigW/A`、`ChangeServiceConfig2W/A`、`DeleteService`、`ControlService`，事件统一 `operation="service"` 并携带 `service_action`（`create/config/start/delete/control`）、`service_control`、`information_class`；
    - 注册表变更：`RegCreateKeyExW/A`、`RegSetKeyValueW/A`、`RegRenameKey`、`RegRestoreKeyW/A`、`NtCreateKey`、`NtRenameKey`、`NtRestoreKey`；重命名写 `registry_target`，恢复写 `file_path`，`NtCreateKey` 将 `\Registry\Machine\`/`\Registry\User\` 归一化为 `HKLM\`/`HKU\`；
    - 文件/磁盘：`NtOpenFile`、`DeleteFileW/A`、`MoveFileExW/A`（旧名为空时按 `file_delete`）、`SetFileInformationByHandle`（class 3/4/21/22）、`NtSetInformationFile`（原生 class 10/13/64/65）、`DeviceIoControl` 与 `NtDeviceIoControlFile`（仅当 IOCTL 属于 `0x00070004/0x00070048/0x00070054/0x0007C018/0x0007C02C/0x0007C058/0x0007C080` 时发 `device_control`，携带 `ioctl_code/file_path`）；`CreateFileW/A`、`NtCreateFile`、`NtOpenFile` 在原有命名管道检测之外识别 `\\.\PhysicalDrive*`、`\\.\Harddisk*`、`\\.\Volume*`、`\Device\PhysicalDrive*` 等原始设备并生成 `device_open`；
    - 驱动卸载：`NtUnloadDriver`（`driver_unload`，解析 `driver_service/driver_path`）；
    - 网络/模块/凭据：`URLDownloadToFileW/A`（`network_download`，阻断返回 `HRESULT 0x80070005`）、`InternetOpenUrlW/A`（`network_download`+`url`）、`WinHttpConnect`（`network_connect`+`network_host/network_port`）、`LdrLoadDll`（`module_load`，仅绝对路径且不在 Windows/Program Files 目录下时生成事件）、`CryptUnprotectData`（`dpapi_decrypt`，`size=cbData`）。
- 运行时实测：探针环境已加载 `dbghelp.dll`、未加载可选模块时安装 103 个；宿主未加载 dbghelp 且无可选模块时安装 102 个；宿主加载 dbghelp 与全部可选 DLL 时最多 111 个；安装失败计入 `hooks_failed`，不会因单个 API 失败而中止其余钩子。
- 内联 Hook 引擎（原创实现，`hook_engine.cpp`）：解析 kernel32/advapi32/ntdll 转发桩（`FF 25` / `48 FF 25`）定位真实目标；指令解码与重定位支持 RIP 相对数据引用、`E8/E9`/`0F 8x` rel32 分支、`FF /2`/`FF /4` 间接调用/跳转，以及 Windows CRT/API prologue 常用的 SSE/MMX ModRM 指令（如 `RegDeleteKeyA` 的 `xorps xmm0,xmm0`）；跳回原函数使用寄存器无损的 `FF 25 00000000 + imm64`；`HookGuard` 防止安装/停止过程重入自身 Hook。安装分为两阶段：先在未冻结状态预解析全部模块/导出（避免持线程冻结时进入 loader/CRT 锁），再一次性冻结其他线程批量写入全部补丁；卸载同样只冻结一次批量恢复，避免逐钩子快照/挂起（旧版 39 次独立冻结已取消）。线程冻结/恢复直接调用 ntdll `NtSuspendThread/NtResumeThread`，不再次进入 Win32 `ResumeThread`。
- 同步阻断链路：`loader_client.cpp` 实现 v1.1 HMAC-SHA256 preauth、双向握手、会话派生密钥与有序帧，配置键见 `native/api_hook/DreamAVApiHook.ini.example`（`pipe/peer_id/secret_hex|secret/timeout_ms/connect_timeout_ms/reconnect_interval_ms/fail_mode/fail_closed/enabled|autostart`）。默认 `fail_mode=open`（加载器不可用/超时/握手失败时放行原 API，计入 `fail_open_allows`）；设为 `closed` 时请求失败将阻止原 API（计入 `fail_closed_blocks`）。连接失败后以“失败完成时刻 + `reconnect_interval_ms`”节流，短时间内连续 API 调用只会有首次等待 `connect_timeout_ms`，其余立即按 fail-open/fail-closed 策略处理，避免加载器离线时每次拦截都卡满超时。生产环境应把 ini ACL 限制为 SYSTEM/Administrators。
- 事件字段：`api`、`pid`、`ppid`、`image`、`operation`、`target_pid`、`target_image`、`desired_access`、`protection`、`size`、`address`、`command_line`、`registry_path`、`registry_target`、`value_name`、`value_data`、`service_name`、`service_binary`、`service_action`、`service_control`、`file_path`、`file_target`、`ioctl_code`、`information_class`、`information_value`、`url`、`network_host`、`network_port`、`user_name`、`disable_all`、`privilege_mask`、`privilege_count`、`token_information_class`、`token_information_length`、`pipe_name`、`driver_service`、`driver_path`、`synchronous=true`；本地 `registry_set/service/token_use/hook/process_create/pipe_open/pipe_create/registry_delete/driver_load/driver_unload/file_delete/file_move/device_open/device_control/network_download/network_connect/module_load/defense_evasion/dpapi_decrypt/section` 事件由网关规则评估（无需 `remote=true`），`process_terminate` 与其余内存/线程操作默认标记 `remote=true` 仅当目标 PID 不同。
- 调试：设置环境变量 `DREAMAV_API_HOOK_DEBUG=1` 可在 stderr 查看 Hook 准备/安装/失败/评估与 IPC 细节；默认静默。`api_hook_probe.exe --config <ini> --operation write|alloc|regset|process|token|tokenpriv|tokeninfo|ntwrite|ntregset|pipeopen|pipecreate|ntpipe|terminate|ntterminate|regdelete|regdeletekey|ntregdelete|ntregdeletekey|driverload|deletefile|movefile|fileinfo|ntfileinfo|devopen|deviceio|ntdeviceio|driverunload|ldrload|threadhide|section|regcreate|regsetkey` 为端到端测试探针（`token` 执行 OpenProcessToken → DuplicateTokenEx → CreateProcessWithTokenW 来源链验证，`tokenpriv` / `tokeninfo` 执行来源令牌上的 `AdjustTokenPrivileges` / `SetTokenInformation` 特权修改审计验证，`ntwrite` 直接调用 ntdll `NtWriteVirtualMemory`，`ntregset` 直接调用 `NtSetValueKey`，`pipeopen`/`pipecreate` 经 Win32 打开/创建命名管道，`ntpipe` 直接调用 `ntdll!NtCreateFile` 打开命名管道，`terminate`/`ntterminate` 终止挂起子进程验证进程终止审计，`regdelete`/`regdeletekey`/`ntregdelete`/`ntregdeletekey` 调用 Win32/ntdll 注册表删除原语，`driverload` 调用 `ntdll!NtLoadDriver`；v1.6.0 新增 `deletefile`/`movefile`/`fileinfo`/`ntfileinfo`、`devopen`/`deviceio`/`ntdeviceio`、`driverunload`、`ldrload`、`threadhide`、`section`、`regcreate`/`regsetkey`），stdout 最后一行输出 JSON 状态（`hooks/failed/connected/calls/blocks/ok/last_error/blocked`）。

## 4. 主程序侧（`dreamav.guard.api_defense.ApiDefenseManager`）

```python
from dreamav.guard import ApiDefenseManager

manager = ApiDefenseManager(
    {"mode": "monitor", "auto_terminate": False, "allow_images": [r"C:\Windows\System32\*"]},
    on_event=lambda ev: print(ev["event"], ev["severity"], ev["subject"]["pid"]),
)
# 1) API 钩子同步询问（默认 synchronous=True）
decision = manager.handle_api_call(
    {"api": "NtWriteVirtualMemory", "pid": 1000, "target_pid": 2000,
     "target_image": r"C:\Windows\System32\lsass.exe", "synchronous": True})
if decision["decision"].get("block"):
    ...  # 宿主 API 钩子在调用原 API 前拒绝
# 2) ETW-TI 异步事件
manager.ingest_event(etw_ti_raw_or_hit_dict)
# 3) 托管 ETW-TI watcher（无 sidecar/旧系统返回 False，不假装已启用）
if not manager.start_watcher():
    print(manager.status()["watcher"])
manager.stop_watcher()
```

- 默认策略为 **monitor**；内置检测器默认开启，但不自行杀进程。主程序要执行阻断/终止时由调用方按 `decision.block` / `decision.terminate` 完成，并自行做 PID/创建时间校验。
- `configure(patch)` 原子校验，未知键/非法值抛 `ValueError`；`status()` 返回 `guard` 完整策略与统计（含后端）、`watcher` 状态、管理器统计（`events/ignored/invalid/findings/events_emitted/watcher_hits/callback_errors`）。`findings/events_emitted` 在审计回调触发前累加，回调中读取状态可见本轮计数。
- `ThreatIntelWatcher` 的 start/stop 已用生命周期锁串行化，重复 `start()` 不会泄漏第二个 self-PPL sidecar；回调异常只记录 `callback_errors`，不会杀死消费线程。
- 模块通过 `dreamav.guard` 导出；`Guard` 已接入 `ApiDefenseManager`（`api_defense` 配置、启动时 `_start_api_defense()`、退出时 `_stop_api_defense()`，`status.api_defense` 暴露管理器/内核租户/策略/统计，内核事件与 ETW-TI 命中统一写入 Guard 审计）；宿主也可直接实例化 `ApiDefenseManager` 接入自身事件总线。

### 4.1 主程序内置 API 行为规则包（`dreamav/guard/api_rulepack.py`）

- **定位**：主程序侧原创高置信度检测规则，复用 `dreamav.partner.engine.match_condition` 对 `normalize_api_call` 产出的 `api_call` 上下文（`api` / `subject` / `object`）做条件匹配，规则结构经 `validate_rule` 校验并通过 `api.name` / `api.operation` 建立规则索引；合作加载器零内置规则保持不变，不读取、不分发本规则包。
- **规模**：`API_RULEPACK_VERSION = "1.4.0"`、`API_RULEPACK_NAMESPACE = "dreamav.api"`、`BUILTIN_API_RULES` 共 761 条、13 个分类（520 block / 241 alert；critical 288 / high 402 / medium 53 / low 18），`evaluate_builtin_api_rules(context, limit=4)` 返回按严重度/分值排序的命中；`rulepack_summary()` 返回版本、命名空间、计数、分类/处置/严重度分布与规则目录。第五轮在 1.3.0（677 条）基础上新增 84 条高置信度规则，覆盖内存/线程/令牌跨进程目标、命令行 LOLBin 高危组合、注册表持久化与防御篡改、防御核心文件删除/移动、敏感管道/模块/云元数据外联。
- **覆盖范围**：远程内存读写/分配/保护/节映射/远程线程/APC/上下文/挂起/转储/终止；窗口钩子；进程创建与 LOLBin 命令行（PowerShell 编码/下载/IEX/AMSI、certutil、bitsadmin、mshta、regsvr32、rundll32、wmic、schtasks、sc、vssadmin、wbadmin、bcdedit、wevtutil、taskkill、reg save、procdump/comsvcs、ntdsutil、InstallUtil/MSBuild 等）；服务创建/配置/删除/停止；注册表启动项/Winlogon/AppInit/AppCert/IFEO/LSA/SecurityProviders/BootExecute/UAC 绕过/WDigest/Defender/防火墙/SmartScreen/恢复/重命名/新建；启动/内核/系统 DLL/配置单元删除与移动、启动目录、drivers/System32、原始磁盘/VSS/破坏性 IOCTL；模块侧加载与 33 个高价值 DLL 侧加载告警；驱动加载/卸载；网络下载/外联端口/裸 IP/动态 DNS/免费 TLD/管理端口；防御规避（ThreadHideFromDebugger、BreakOnTermination、ProcessInstrumentationCallback）、DPAPI、令牌特权与令牌操作；敏感 RPC 命名管道打开/创建。
- **低误报校准**：通用内存/句柄/网络/服务/注册表规则以“非 Windows/Program Files 可信调用方”或公共/下载/Windows Temp 等高风险目录为前提；AppData 正常按用户安装应用（Discord/Teams/VS Code、按用户安装程序与更新器）不进入通用阻断条件，仅保留较少见的 `dpapi_appdata_caller` 等告警规则；系统更新/Defender/服务维护等 Windows 可信调用方不触发安全键/服务阻断；第五轮内存/线程/令牌规则额外要求 `api.remote=true`（防便携浏览器/工具操作自身误报），Downloads 便携 Docker CLI 与 VPN/LSP 安装器不作为管道/Winsock 阻断前提；同语义条件已去重（761 条规则无重复条件）。
- **与行为链合并**：`ingest_event` 仅在行为链未产生 finding、未命中行为链冷却去重、事件在规则范围内（`subject.image` 非空、非 `local`、非 `allow_pids`、非 `allow_images`、内核调用方默认跳过）且 `builtin_api_rules=true` 时评估内置规则。`protect` 模式下同步事件存在 `block` 规则命中返回 `decision.block=true`；异步事件在 `auto_terminate=true` 且存在 critical 可阻断规则时返回 `decision.terminate=true`；`monitor` 模式一律 `alert`。规则命中按 `(pid, create_time, target_pid, rule_id)` 做冷却去重（上限 8192，`cooldown_s` 复用管理器策略）。
- **状态与审计**：`status()` 新增 `builtin_api_rules` 与 `api_rules`（`enabled/version/namespace/count/stats`，含 `matches/findings/suppressed_cooldown/rule_counts`）；管理器 `stats` 新增 `rule_matches/rule_findings/rule_suppressed_cooldown`；命中审计事件（`dreamav.event.v1`）补充 `object.rule_id/rule_title/rule_category/rule_enforcement/rule_score/rule_mitre`，`labels` 追加 `rule:<rule_id>`（截断 64 字符）与 `dreamav-api-rulepack`；`reset()` 清空规则冷却表与规则计数。合作加载器 `api_guard.*` 不暴露该规则包。

## 5. 合作加载器 API 网关

合作加载器本身零内置规则；`api_guard.*` 只负责网关开关、模式、合作方 `api_call` 规则匹配、同步阻断建议与响应执行。

| 方法 | 权限 | 参数 | 返回 / 语义 |
| --- | --- | --- | --- |
| `api_guard.status` | `protection.read` | `{}` | `enabled`、`mode`（`monitor|protect`）、`schema="dreamav.api_call.v1"`、`event="api_call"`、`builtin_rules=false`、`operations`、`supported_api_count`、`stats`（含 `evaluated/matched/blocked/terminated/action_failed/alerted/recorded/disabled/decisions`）、`recent`（最近 64 条有界记录） |
| `api_guard.set_policy` | `protection.write` | `{"mode"?: "monitor|protect", "enabled"?: bool, "confirm"?: bool}` | 至少给 `mode` 或 `enabled`；切到 `protect` 必须 `confirm=true`，否则 `ERR_APPROVAL_REQUIRED`；返回最新 status |
| `api_guard.evaluate` | `events.publish` | `{"event": <API 事件对象>, "synchronous"?: bool}` | 归一化并评估全部已启用合作方的 `event="api_call"` 规则；`synchronous` 可覆盖事件内声明；返回 `enabled/mode/synchronous/event/matched/rules/alerts_queued/matched_rule_sets/decision` |

`api_guard.evaluate` 的 `decision` 结构：

```json
{
  "action": "allow|record|alert|block|terminate",
  "block": false,
  "terminate": false,
  "enforcement": "none|record|alert|block|terminate",
  "matched_rules": ["调用方自己的规则 ID；不泄露其他合作方规则 ID"],
  "action_result": {},
  "reason": ""
}
```

执行语义：

- 只有 `mode="protect"` 时 `block`/`terminate` 才会真正生效；`monitor` 模式一律降级为 `alert`，`action_result.reason="api_guard_monitor_mode"`。规则若配置 `block/terminate`，匹配它的合作方必须同时具备 `response.request`，否则降级为 `alert`。
- `block` 仅在 `synchronous=true` 时返回 `decision.block=true`，由调用前 API 钩子拒绝本次调用；异步事件（例如 ETW-TI）无法回滚，返回 `action="alert"` 且 `reason="post_call_event_cannot_block"`。
- `terminate` 终止**调用方 PID**（`subject.pid`，携带 `subject.create_time` 做校验），绝不终止被注入的目标进程；拒绝终止 PID≤4、加载器自身 PID、加载器自保护锚点 PID 以及任何已声明受保护进程（即使该进程由规则命中）。
- 多个合作方规则同时命中时按 `record < alert < block < terminate` 取最强有效动作；若同时存在生效的同步 `block` 规则与 `terminate` 规则，`decision.terminate=true` 的同时仍返回 `decision.block=true`（`action_result.block=true`、`block_enforced_by="api_guard_caller"`），即使终止被受保护进程策略拒绝，调用方钩子仍可在调用前拦截。告警事件只入队给规则所属合作方；调用方只看到自己的 `rules` 与 `matched_rules`。
- 网关可被 `enabled=false` 关闭（需 `protection.write`），关闭时 `evaluate` 返回 `decision.action="allow"`、`reason="api_guard_disabled"`，并计入 `disabled` 统计。
- 加载器正在关闭时请求返回 `ERR_BACKEND_UNAVAILABLE`；非法事件返回 `ERR_INVALID_PARAMS`，`api_guard.*` 方法已加入 `system.capabilities.methods`，features 含 `api_guard/api_guard_rules/api_guard_synchronous_block/api_guard_terminate`。加载器版本 `1.6.0`。

### 5.1 规则模板 `api_call_guard`

`rules.templates` 中的 `api_call_guard` 生成 `events=["api_call"]` 规则，参数：

| 参数 | 说明 |
| --- | --- |
| `apis` | 字符串或字符串数组（≤128，支持 `*`/`?` 通配），按 `api.name` 匹配 |
| `operations` | 字符串或数组（≤32），取值见 `API_OPERATIONS`（`alloc/protect/mapview/write/read/thread_create/apc/set_context/open_process/suspend/resume/unmap/hook/dump/token/call/local/token_use/process_create/section/registry_set/registry_delete/service/pipe_open/pipe_create/process_terminate/driver_load/file_delete/file_move/device_open/device_control/network_download/network_connect/module_load/defense_evasion/driver_unload/dpapi_decrypt`），按 `api.operation` 匹配 |
| `pipes` | 可选命名管道通配列表（≤256），按 `object.pipe_name` 使用 `path_match` 匹配；不含反斜杠的模式自动补全为 `\\.\pipe\<pattern>`（如 `msagent_*`、`lsass`），带反斜杠的模式按原样匹配完整规范路径（如 `*\spoolss`、`\\.\pipe\lsarpc`） |
| `drivers` | 可选驱动路径通配列表（≤256），按 `object.driver_path` 使用 `path_match` 匹配；不含反斜杠的模式自动补全为 `*\<pattern>`（如 `evil.sys` → `*\evil.sys`），带反斜杠的模式按原样匹配（如 `*\Temp\*.sys`） |
| `remote_only` | 布尔，默认 `true`；设置 `pipes` 或 `drivers` 时默认自动改为 `false`（本地事件），显式传值优先；评估本地注册表/服务/进程创建/钩子/令牌/命名管道/驱动加载事件时通常设为 `false` |
| `trusted` | 调用方映像通配符白名单（与 `_guard_actor` 组合为 `subject.image` 排除条件） |
| `targets` | 可选目标映像路径通配列表（≤256），按 `object.target_image` 使用 `path_match` 匹配（`/` 规范化为 `\` 且忽略大小写），用于限定 `WriteProcessMemory` 等操作只保护/阻断特定目标进程（如 `*\cmd.exe`、`*\lsass.exe`） |

不传 `apis`/`operations` 会生成仅按 `event + remote_only` 匹配所有跨进程 API 调用的宽规则，默认 `enforcement=alert`；生产建议至少给出 `apis` 或 `operations`。规则字段校验已包含 `subject.create_time/kernel_caller/ppid`、`object.target_create_time/target_pid/target_image/desired_access/remote/protection/size/address/synchronous/blocked/command_line/hook_id/thread_id/module/registry_path/registry_target/value_name/value_data/service_name/service_binary/service_action/service_control/creation_flags/parent_pid/pipe_name/driver_path/driver_service/file_path/file_target/ioctl_code/information_class/information_value/url/network_host/network_port/user_name/privilege_mask/privilege_count/disable_all/token_information_class` 与 `api.name/operation/family/remote/protection/protection_executable/protection_writable/size/address`。

## 6. 审查修复记录（本轮）

- `_create_time` 舍弃浮点秒运算与 6 位截断，改为整数日期运算 + 7 位 100ns 小数，修复 FILETIME 精度损失。
- **`remote_injection` 误报**：只读 `VirtualProtectEx`/`NtProtectVirtualMemory(PAGE_READONLY)` 不再被当作内存写链并判 `critical`；必须为可写/可执行保护或真实写入才升级。
- **冷却键补目标创建时间**：`(caller_pid, caller_create_time, target_pid, target_create_time, detector)`，避免目标 PID 复用后旧冷却抑制新进程告警。
- **窗口裁剪**：按 cutoff 过滤历史中的全部过期事件，修复乱序时间戳下队尾过期事件残留导致的误报。
- **白名单/策略规范化**：`allow_images`/`credential_targets`/`privileged_targets` 统一把 `/` 规范化为 `\` 并小写；凭据与敏感目标由精确匹配改为 glob（`fnmatch`）。
- **数字地址**：数字型 `address`/`BaseAddress` 归一化为 `0x...` 而不是被丢弃。
- **配置并发原子性**：Python 回退实现的 `configure` 全程持有可重入锁，非法 patch 不产生部分更新。
- **管理器统计顺序**：`findings/events_emitted` 在回调前累加，回调读取状态可见最新计数。
- **合作方同步阻断兜底**：同时命中其他合作方 `terminate` 规则（包括终止被拒）与同步 `block` 规则时保留 `decision.block=true`。
- 本轮再新增 2 个检测器（`persistence_abuse`、`defense_tamper`），将 `token_use/registry_set/service` 纳入非跨进程本地评估范围，并将 `token` 操作纳入 `credential_access` 检测；检测器总数 10、API 操作族 22、规范 API 名 85；`api_call_guard` 模板新增 `targets`（目标映像路径通配）。Rust 与 Python 双后端对等测试覆盖新增规则。
- 原生 API Hook DLL 本轮修复：转发桩 `48 FF 25` 解析、rel32 分支/间接跳转重定位、寄存器安全 trampoline 跳回、ntdll 线程冻结避免退出挂起、安装期 `HookGuard` 防重入、命名管道 JSON 键精确解析（避免 `"action":"block"` 中 `block` 被误当键而解析为 false）。
- ntdll 原生钩子加固（v1.1.0）：16 个 `Nt*` detour 只对远程操作构造事件，本地调用零 JSON/IPC 开销；`NativeClientId` 与 `UNICODE_STRING` 读取拆入无析构对象的 `__try/__except` 辅助函数，避免 MSVC `C2712` 且对无效指针安全降级；`NtResumeThread` 自身被挂钩前先发布 trampoline，确保线程冻结器恢复线程时不会递归或空指针；`NtWriteVirtualMemory`/`NtSetValueKey` 经探针端到端验证可被合作方规则同步阻断。性能：安装/卸载由逐钩子独立线程冻结改为“预解析 + 单次批量冻结”，无加载器探针总耗时约 11.3s 降至约 2.3s（其中 1s 为首次连接超时），Hook 安装约 0.14s、卸载约 0.16s；加载器离线时连续调用按重连间隔快速失败，不再重复等待超时。原生测试由约 62s 缩短至约 6.6s。
- v1.2.0 令牌来源链追踪：新增 4 个 Win32 钩子（`DuplicateTokenEx`、`DuplicateToken`、`ImpersonateLoggedOnUser`、`SetThreadToken`）并在 `OpenProcessToken` / `NtOpenProcessToken(Ex)` 成功后记录 `TokenId` → 来源进程映射；`CreateProcessWithTokenW` 等令牌使用事件会携带真实来源进程，补齐了此前仅含本进程目标导致 `token_abuse` 链无法命中的缺口。`tests/test_native_api_hook.py` 新增 `token` 探针端到端用例，验证来源目标字段与同步阻断。
- v1.3.0 令牌特权修改审计：新增 4 个钩子（`AdjustTokenPrivileges`、`SetTokenInformation`、`NtAdjustPrivilegesToken`、`NtSetInformationToken`）以及 `tokenpriv` / `tokeninfo` 探针操作；仅对具有远程来源链的令牌构造事件并携带来源进程和特权/信息类字段，Python 与 Rust 对等新增 `token_privilege_abuse` 检测器（14 类），双后端行为测试与原生端到端阻断测试通过。
- v1.4.0 命名管道访问/创建审计：新增 5 个钩子（`CreateFileW/A`、`CreateNamedPipeW/A`、`NtCreateFile`）以及 `pipeopen`/`pipecreate`/`ntpipe` 探针操作；只对命名管道路径构造 `pipe_open`/`pipe_create` 本地事件并携带规范化 `pipe_name`，Python 与 Rust 对等新增 `named_pipe_abuse` 检测器（15 类）、`pipe_open/pipe_create` 操作族和 `api_call_guard` 的 `pipes` 参数（不含反斜杠自动补全 `\\.\pipe\`，设置 `pipes` 时 `remote_only` 默认 false）；双后端行为测试与原生 Win32/ntdll 端到端同步阻断测试通过；`RULE_FIELD_PATHS` 新增 `object.privilege_mask/privilege_count/disable_all/token_information_class`（`object.pipe_name` 原本已开放）。
- v1.5.0 破坏性操作审计：新增 11 个钩子（`TerminateProcess`、`RegDeleteValueW/A`、`RegDeleteKeyW/A`、`RegDeleteKeyExW/A`、`NtTerminateProcess`、`NtDeleteValueKey`、`NtDeleteKey`、`NtLoadDriver`），最大 Hook 52→63；新增 `process_terminate`/`registry_delete`/`driver_load` 操作族、`driver_service`/`driver_path` 事件字段与 `api_call_guard` 的 `drivers` 参数；Python 与 Rust 对等新增 `process_termination_abuse`、`driver_load_abuse` 检测器（17 类），并扩展 `defense_tamper` 对安全服务/LSA 注册表删除的识别；修复 `hook_engine` 对 `xorps` 等 SSE/MMX prologue 指令解码、原生探针 `RegDeleteKeyA` 安装失败与注册表清理事件污染；双后端行为测试、Rust 单测与原生 Win32/ntdll 端到端同步阻断测试通过；`RULE_FIELD_PATHS` 新增 `object.driver_path/driver_service`。
- v1.6.0 子进程行为上下文传播（0.42.0）：`DreamAVApiHook 1.6.0` 为每个同步评估事件上报调用方父 PID（`ppid`），Python/Rust 归一化读取 `ppid`/`caller_parent_pid`/`subject_parent_pid`（及 `subject.ppid`/`subject.parent_pid` 别名）并写入 `subject.ppid`；新增第 18 个检测器 `behavior_context_chain`，维护 256 项 LRU + TTL 600 秒的按 PID 行为上下文表：父进程高风险 finding（`high/critical` 或 ≥85 分）记录上下文，子进程沿显式 `ppid` 继承并按每跳 ×0.65 衰减（最低 35 分、最大深度 3），当子进程本次也触发高风险 finding 时输出二次执行链 finding（继承分 ≥60 为 critical，否则 high，分数 `min(99, round1(max(子分, 继承分+18)))`）；无 `ppid`/自身 PID/过期/淘汰/超深度不触发，上下文链 finding 不回写上下文。Python 与 Rust 后端事件归一化、reason 文本、findings 与统计对等。详见 `docs/API_BEHAVIOR_CONTEXT_042.md`。
- v1.6.0 API Hook 全覆盖扩展（0.43.0）：原生 DLL 钩子从 63 个扩到最多 111 个调用点（102 个常驻核心 + `MiniDumpWriteDump` 条件钩子 + 8 个可选模块钩子，`kMaxHooks=160`），新增 48 个 API 覆盖进程/线程执行、内存/规避、服务控制、注册表变更、文件/磁盘、驱动卸载、网络下载/连接、模块侧加载与 DPAPI 解密；Python/Rust 新增 `file_delete/file_move/device_open/device_control/network_download/network_connect/module_load/defense_evasion/driver_unload/dpapi_decrypt` 10 个操作族、4 个检测器（`file_tamper_abuse/dll_side_load_abuse/evasion_abuse/network_download_abuse`，共 22 类），并扩展 `defense_tamper` 的安全注册表恢复/重命名、服务动作/控制码、驱动卸载识别与 `credential_access` 的 DPAPI 识别；`api_call_guard` 可用新 `object.*` 字段与新操作族；`tests/test_api_guard.py` 与 `tests/test_native_api_hook.py` 补充新操作归一化对等、检测器双后端对等与原生 Win32/ntdll 同步阻断端到端用例。修复：移除不存在的 `CreateProcessWithLogonA` 导出挂钩，避免 `hooks_failed=1`；`section` 加入原生本地评估白名单；Rust 默认策略与 `detector_counts` 同步 22 个检测器；`dreamav-core` 启用 `recursion_limit=512` 以容纳 45+ 字段的 JSON 输出；内部协议 `RULE_FIELD_PATHS` 追加 12 个新 `object.*` 字段；合作加载器版本升至 `1.6.0`。

## 7. 验证与已知限制

- Rust：`cargo test --offline --manifest-path rust\dreamav-core\Cargo.toml` 27 passed（含 apiguard 单测）；`cargo build --release --offline` 已重建 `target/release/dreamav_core.dll`。
- 主程序内置 API 规则包：`tests/test_api_rulepack.py` **455 passed**（761 条规则逐条 `validate_rule`、ID 唯一/命名空间、13 分类/严重度/处置统计、无重复条件与第三方品牌字符串、第五轮新增 84 条正例全部覆盖、正常应用/可信目录/便携工具负例与 Windows 可信维护负例、管理器默认开启/策略开关/同步阻断/异步终止/冷却/审计字段与 `validate_event`/白名单与空映像跳过）；与 `tests/test_api_guard.py`、上下文/内核/合作 API Guard 用例联合 **588 passed in 3.65s**。
- Python：`tests/test_api_guard.py` 53 passed（Rust 默认后端与 `DREAMAV_API_GUARD_BACKEND=python` 均通过）；`tests/test_native_api_hook.py` 16 passed、`tests/test_api_guard_context_042.py` 9 passed（需先执行 `native/api_hook/build-api-hook.ps1 -Configuration Release` 生成 `bin/api_hook/Release/DreamAVApiHook.dll` 与 `api_hook_probe.exe`；覆盖无加载器 fail-open、Win32 与 ntdll 直调同步阻断、本地 `NtSetValueKey` 阻断、令牌来源链/令牌特权审计、命名管道打开/创建/ntdll 直调同步阻断、进程终止/注册表删除/驱动加载、文件删除/移动/文件句柄信息、原始磁盘打开与破坏性 IOCTL、驱动卸载、线程隐藏、节保护、模块侧加载、注册表创建/设置、子进程 `ppid` 上下文继承与双后端对等）；连同 `test_partner_loader/test_partner_active_defense/test_partner_features/test_partner_rulecraft/test_ipc_protocol/test_guard_kernel_api/test_kernel_api_guard/test_platform_closure_040/test_platform_closure_041` 共 185 passed in 25.79s。
- API 级主动防御当前由“原生用户态 API Hook DLL 同步阻断 + 内核态 DreamAVApiGuard **1.8.1** 回调拦截（进程/线程句柄权限剥离、注册表写/删/建/重命名/安全/恢复/查询/打开与元数据拒绝、进程创建拒绝、映像加载与远程线程观测；**512 条共享规则池，单租户上限 480、至少保留 32 槽；系统租户 319 条原创内置规则（233 block / 86 monitor）+ 合作租户最多 193 槽**；驱动本身零内置规则）+ ETW-TI 事后遥测 + Rust/Python 行为链 + 合作加载器网关/规则引擎”组成；原生 Hook 最多覆盖 111 个 x64 调用点（102 个常驻核心钩子 + `MiniDumpWriteDump` 条件钩子 + 8 个可选模块钩子按宿主模块加载情况安装；`kMaxHooks=160`）；内核驱动只使用公开 `ObRegisterCallbacks`/`CmRegisterCallbackEx`/`PsSetCreateProcessNotifyRoutineEx`/`PsSetLoadImageNotifyRoutine`/`PsSetCreateThreadNotifyRoutine`，不修改 SSDT/KiServiceTable/ntoskrnl。1.8.1 驱动 Release 签名构建通过（`.sys` SHA256 `33E1A453ED8F135426D60728A5A01389BE43B11DBA7A9A3ECD103B22D9283FAD`，41,416 字节，InfVerif/Inf2Cat 无错误），本机未以管理员加载验证；1.2.0/1.1.0 实机记录见 `docs/ACTIVE_DEFENSE_DRIVER_STACK.md` 第 12 节；ARM64 及非 x64 平台未验证。
- 原生 Hook 只支持已列出的 111 个 API（102 个常驻核心 + `MiniDumpWriteDump` 条件钩子 + 可选模块 8）；若目标进程中的函数 prologue 不符合当前内联 Hook 解码/重定位约束，该 Hook 安装会失败并计入 `hooks_failed`，不会崩溃或破坏原函数。`MiniDumpWriteDump` 仅在进程已加载 `dbghelp.dll` 时挂钩；`ShellExecuteExW/A`、`URLDownloadToFileW/A`、`InternetOpenUrlW/A`、`WinHttpConnect`、`CryptUnprotectData` 仅在宿主已加载 shell32/urlmon/wininet/winhttp/crypt32 时挂钩，未加载跳过且不计失败；命名管道钩子对普通文件 `CreateFile` 路径快速前缀判定后直接转发，不构造事件或 IPC。
- 原生 Hook 线程冻结器最多枚举 512 个线程；极端多线程宿主下未冻结的线程可能与补丁写入并发（窗口仅为 `memcpy` 级），若对强实时宿主要求更高确定性，应在宿主启动早期安装 Hook。
- `ApiDefenseManager` 已由 `Guard` 启停并暴露 `status.api_defense`；其事件到 UI/Web 完整告警流仍由宿主接线。
- `DreamAVApiHook.dll` 需要宿主进程注入/加载，且需要已配置并运行的 DreamAV 合作加载器（含合作方自有 `api_call` 规则）才能实现同步阻断；默认无加载器时 fail-open 放行。
- ETW-TI 事件 ID 以 Windows 11 26100 清单为准，跨 Windows 版本可能变化；未知 ID 会被拒绝并计入 `invalid`，不会猜测。
- 内核态 API 拦截驱动 `DreamAVApiGuard.sys` **1.8.0** 规则上限 512 条（单租户 480、至少保留 32 槽）、事件环 128 条（每租户 64），仅在命中规则或 block 模式下产生可观测效果，不会自动接管未配置规则的操作。1.1.0/1.2.0 历史实机验证覆盖回调语义、锚点、只读边界、停止/重载/卸载与合作方规则引擎归一化；1.8.0 本轮完成签名构建与 Python/规则回归（8 文件 150 passed），实机加载需管理员 + testsigning，测试入口 `tests/test_kernel_api_guard_live.py`（默认跳过，需 `DREAMAV_LIVE_API_GUARD=1` 与管理员），本轮未执行。
- Rust 后端通过 ctypes JSON 桥接入，单线程极限吞吐目前低于纯 Python 回退实现；对 ETW-TI 事件率（约 0.1 ms/条）足够，若未来需要更高吞吐应增加批处理或直接 C ABI 结构体通道。
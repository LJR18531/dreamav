# WESP 官方文档全面接入与主动防御规则（2026-12-19）

依据微软官方文档完成 WESP（Windows Endpoint Security Platform）绑定、事件解码、规则生命周期、调试进程标记诊断与主动防御规则目录的全面对齐，并让自研 `DreamAVKernel` 通过共享规则目录提供同构能力（见 `docs/R0_WESP_PARITY.md`）。

官方依据：

- [WESP API 参考](https://learn.microsoft.com/zh-cn/windows/win32/wesp/wesp-api-reference)
- [WESP API 概述](https://learn.microsoft.com/zh-cn/windows/win32/wesp/wesp-api-overview)
- [WESP 调试进程标记](https://learn.microsoft.com/zh-cn/windows/win32/wesp/wesp-debug-process-tagging)

## 1. API 绑定覆盖

- `dreamav/wesp/constants.py` 固化官方枚举、全部 46 个事件类型、全部属性 ID 表、规则动作/生命周期/更新操作、过滤器比较类型、队列状态与 120 个导出函数清单。
- `dreamav/wesp/api.py` 覆盖 `espclient.dll` 本机全部 **120/120** 个导出函数，并经 `WespApi.export_coverage()` 自检；`EspGetProperty*` 属于头文件内联/宏辅助，由本地 `decode_property` 对照 `ESP_PROPERTY` 解析。
- 已覆盖的官方能力族：
  - 客户端：`EspRegisterClient` / `EspUnregisterClient` / `EspEnumerateRegisteredClients` / `EspEnumerateConnectedClients` / `EspConnectClient` / `EspDisconnectClient` / `EspQueryClientDescriptor`。
  - 能力与队列：`EspGetEventCapabilities`、`EspCreateEventQueue`、`EspConnectEventQueueWithCallback`、`EspConnectEventQueueWithIOCP`、队列 ID/清空/枚举、队列状态变更回调（`EspSetEventQueueStateChangeCallback` / `EspRemoveEventQueueStateChangeCallback`）、`EspAllocateEventNotification` / `EspArmEventNotification` / `EspCompleteEventNotification` / `EspFreeEventNotification`。
  - 规则：`EspCreateRule`、`EspUpdateRules`（ADD / ADD_OR_REPLACE / REMOVE / ENABLE / DISABLE）、`EspCloseRule`、规则枚举与规则 ID 查询；`RuleDescriptor` 保持官方 `0x468` 字节布局，新增 `set_event_filter()`（EventConfig.Filter @0x28）与 `set_block()`（Block union @0x458/@0x460）。
  - 过滤器：全部类型化 `EspCreate*Filter`、`EspCreateAndFilter` / `Or` / `Xor` / `Not`、`EspStringMatchesPattern`、`EspCloseFilter`；构造器 `make_pattern_comparison` 等。
  - 上下文键、集合、事件对象引用（进程/线程/注册表键/管道/邮槽/句柄复制）、属性查询与变体解码（Unicode 字符串、整数、GUID、Buffer、SID、FileId128、字符串列表、内存地址基础信息等）。
- 结构体尺寸与官方一致：`ESP_RULE_DESCRIPTOR=0x468`、`ESP_PROCESS_CREATE_CONFIG=0x530`、`ESP_EVENT_NOTIFICATION_DATA_V1=0xA8`、`ObCreateHandleConfig=0x240`、`ObDuplicateHandleConfig=0x550`、`ThreadCreateConfig=0x218` 等，由 `_ensure_sizes()` 启动自检。

## 2. 事件解码（覆盖 46 类）

worker 按事件类型请求最小必要属性并解码：

| 事件族 | 事件类型 | 解码字段 |
| --- | --- | --- |
| Thread | 1..3 | `thread_id`、所属进程 `pid`/`image`；1 号事件 `flags` 与 `remote`（`REMOTE=0x1`） |
| Process | 1000..1002 | `pid`、`image`、`command_line`（含 original_command_line）；加载镜像的 `image` |
| FileObject | 2000..2004 | 归一化文件路径；按扫描强度 `fast/balanced/deep/all` 过滤 |
| FileSystem | 3000..3009 | 文件路径 + 发起进程 `pid`/`image`（通过 `ESP_IO_OPERATION_CONFIG.process` @0x218 捕获） |
| KTM | 3010..3011 | 事务提交/回滚基础通知 |
| Volume | 4000..4002 | NT/DOS 路径、设备类型、FSCTL 控制码；属性不支持时降级为部分/仅元数据 |
| Pipe/Mailslot | 5000/6000 | 管道/邮槽路径 |
| Registry | 7000..7014 | 键路径；7003/7004 额外解码 `value_name`；全部注册表事件族可路径解码 |
| Object Handle | 8000/8001 | `target_type`、`target_pid`、`target_image`、`desired_access`、`original_desired_access`、`kernel_handle`；8001 另有源/目标进程信息 |
| Boot Driver | 9000 | 映像路径、注册表路径、发布者、颁发者；字段被拒绝时逐级回退 |

- 订阅能力按 `EspGetEventCapabilities` 探测；含 `MONITOR` 才发布通知规则；声明 `BLOCK` 才允许原生阻断。
- 队列状态回调跟踪 `NONE/FULL/MEMORY_THRESHOLD_EXCEEDED/RECOVERED`，指标包含 `queue_state`、`block_rules`、`defense_rules`、`active_block`。
- 通知解码兼容 `ESP_EVENT_NOTIFICATION_FLAGS_DISCONNECTED` 语义与 `RULE_ACTION_BLOCK` 异步阻断通知（`blocked=true`）。
- 未完整解码或未收到的字段不臆造：`field_states` 区分 `observed/not_provided/not_requested/error`。

## 3. 主动防御规则（用户态 + 原生阻断）

规则目录位于 `dreamav/wesp/defense.py`，共 **50 条**行为规则（critical 9 / high 30 / medium 11，13 条阻断候选），共享于 WESP worker、监控器、Guard 告警与 R0 驱动事件归一化层。仅评估已解码字段，不执行命令、不触碰文件。46 类事件中 **38 类**有对应规则，其余 **8 类**（`file_cleanup`、`fs_lock_file`、`fs_unlock_file`、`ktm_transaction_commit`、`ktm_transaction_rollback`、`thread_terminate`、`volume_mount`、`volume_dismount`）为纯遥测/上下文事件，显式列在 `TELEMETRY_ONLY_EVENTS`，避免对正常文件关闭、卷挂载/卸载与事务操作制造噪声；`catalog_summary()` 暴露 `events_total/events_covered/telemetry_only/unclassified_events` 供自检。

| 规则 ID | 严重级别 | 触发条件 | 处置提示 |
| --- | --- | --- | --- |
| `wesp.process.masquerade_system_name` | high | 系统进程名未出现在规范 System32/SysWOW64/Windows 位置（含 Windows\Temp 等伪装） | 告警 |
| `wesp.process.user_writable_image` | medium | 进程映像位于 Temp/Downloads/Desktop/Public/Startup 等 | 告警 |
| `wesp.process.lolbin_download_execute` | high | certutil/bitsadmin/mshta/regsvr32/rundll32/wmic/wscript/cscript/msiexec/forfiles 下载、远程或代理执行 | 告警 |
| `wesp.process.encoded_powershell` | high | PowerShell/Pwsh `-EncodedCommand`/`-enc`/`-ec` | 告警 |
| `wesp.process.powershell_download` | high | PowerShell 下载/加载载荷原语（含 Invoke-RestMethod/DownloadData/FromBase64String） | 告警 |
| `wesp.process.powershell_hidden_bypass` | high | PowerShell 同时使用隐藏窗口与 `-ExecutionPolicy Bypass` | 告警 |
| `wesp.process.recovery_or_defender_tamper` | high | 删卷影/关恢复/改 bootstatuspolicy/清日志/删 USN 日志/停或删安全服务/关 Defender 或防火墙（含 `Set-NetFirewallProfile -Enabled False`、`opmode disable`）/清审计策略/写 Defender 注册表或排除项（`Set-MpPreference -Disable* $false/0` 不误报） | 阻断候选 |
| `wesp.process.disk_or_volume_wipe` | critical | `bootsect` 改写引导、命令行格式化、`diskpart /s` 脚本、`Clear-Disk/Format-Volume/Remove-Partition`、原始 PhysicalDrive 写入、`mountvol /d\|/r\|/p`、`cipher /w` | 阻断候选 |
| `wesp.process.bitlocker_tamper` | critical | `manage-bde -off`、`manage-bde -protectors -delete/-deleteall`、`Disable-BitLocker`、`Remove-BitLockerKeyProtector` | 阻断候选 |
| `wesp.process.local_account_tamper` | high | `net user ... /add`、加入本地/域管理员组、`New-LocalUser`、`Add-LocalGroupMember` 管理员组 | 告警 |
| `wesp.process.password_policy_tamper` | high | `net accounts` 把最短口令/锁定阈值归零或口令永不过期、`net user /passwordreq:no` | 告警 |
| `wesp.process.eventlog_tamper` | high | `wevtutil sl/set-log /e:false`、停用/禁用 eventlog 服务、`Clear-EventLog` | 告警 |
| `wesp.thread.remote_create` | high | 线程创建带 `REMOTE_CREATE` 标志 | 告警 |
| `wesp.image.user_writable_load` | medium | 从用户可写目录加载 DLL/驱动映像 | 告警 |
| `wesp.file.double_extension` | high | 双扩展名伪装文件（如 `.pdf.exe`） | 阻断候选 |
| `wesp.file.trailing_dot_space` | high | 文件名尾部点/空格伪装 | 阻断候选 |
| `wesp.file.startup_drop` | critical | 启动目录落地可执行/脚本 | 阻断候选 |
| `wesp.file.user_writable_drop` | medium | 用户可写目录落地可执行/脚本（浏览器保存到 Downloads 的可执行文件不告警） | 告警 |
| `wesp.file.system_binary_drop` | critical | 用户可写目录进程向 System32/SysWOW64 写入可执行/驱动/脚本 | 阻断候选 |
| `wesp.fs.security_descriptor_change` | high | 修改敏感可执行/脚本/启动项/驱动配置/凭据存储 ACL（普通配置文本不告警） | 告警 |
| `wesp.fs.set_information_sensitive` | medium | 修改系统/启动目录可执行文件/驱动属性 | 告警 |
| `wesp.fs.user_writable_section` | medium | 从用户可写目录创建映像节 | 告警 |
| `wesp.reg.persistence_write` | high | Run/RunOnce/Winlogon/IFEO/AppInit/Userinit 脚本等自启动写入 | 告警 |
| `wesp.reg.ifeo_hijack` | high | 写入 Image File Execution Options | 告警 |
| `wesp.reg.service_imagepath` | medium | 修改服务 ImagePath/ServiceDll 等 | 告警 |
| `wesp.reg.security_tamper` | critical | 篡改 Defender/LSA/UAC/防火墙策略 | 阻断候选 |
| `wesp.reg.hive_load_restore` | high | 加载/还原/替换注册表配置单元 | 告警 |
| `wesp.reg.uac_bypass_hijack` | critical | 写入 ms-settings/mscfile/exefile `shell\open\command` 绕过 UAC | 阻断候选 |
| `wesp.reg.com_hijack` | high | 写入 HKCU `Classes\CLSID\{...}\InprocServer32/LocalServer32/TreatAs` | 告警 |
| `wesp.reg.shell_extension_hijack` | medium | 写入 Shell 扩展处理器/覆盖图标/BHO/上下文菜单持久化项 | 告警 |
| `wesp.reg.winsock_tamper` | high | 修改 WinSock2/WinSock Catalog 注册表参数 | 告警 |
| `wesp.reg.policy_restriction` | high | 写入 Policies\System `DisableTaskMgr`/`DisableRegistryTools`/`EnableLUA` 等策略值 | 告警 |
| `wesp.handle.lsass_dangerous_access` | critical | 对 LSASS/LSAISO 请求读/写/远程线程/复制句柄/终止权限（创建或复制句柄） | 阻断候选 |
| `wesp.handle.critical_process_write` | high | 对关键系统进程请求写入或远程线程权限 | 阻断候选 |
| `wesp.driver.boot_user_writable` | critical | 启动驱动位于用户可写目录 | 阻断候选 |
| `wesp.driver.boot_non_microsoft` | medium | 非微软发布的驱动位于系统驱动目录之外并启动加载 | 告警 |
| `wesp.pipe.suspicious_name` | high | 创建与横向移动/C2 工具匹配的命名管道或邮槽 | 告警 |
| `wesp.process.terminate_security_process` | high | Defender/安全中心/DreamAV 进程收到终止事件 | 告警 |
| `wesp.thread.start_user_writable_image` | medium | 线程起点位于用户可写目录中的可执行映像/脚本 | 告警 |
| `wesp.file.sensitive_credential_access` | high | 打开或读取 SAM/SYSTEM/SECURITY/NTDS.dit 等凭据存储（系统安全进程自身读取不告警） | 告警 |
| `wesp.fs.credential_store_query` | medium | 查询凭据存储文件/目录信息或打开句柄 | 告警 |
| `wesp.fs.fsctl_from_user_writable` | high | 用户可写目录进程对系统/启动目录文件发起 FSCTL | 告警 |
| `wesp.fs.extended_attribute_user_writable` | medium | 在用户可写/启动目录可执行文件上设置扩展属性 | 告警 |
| `wesp.reg.credential_hive_access` | high | 打开/查询/枚举 SAM/SECURITY/LSA Secrets 等凭据配置单元（系统安全进程自身读取不告警） | 告警 |
| `wesp.reg.hive_save` | high | 保存/导出 SAM、SECURITY 或 LSA 等敏感配置单元 | 告警 |
| `wesp.volume.fsctl_dangerous` | high | 对卷执行 `FSCTL_LOCK_VOLUME`/`DISMOUNT_VOLUME`/`ALLOW_EXTENDED_DASD_IO` | 告警 |

误报控制：普通系统进程（严格规范 System32/SysWOW64/SystemRoot 位置）、Program Files、微软签名启动驱动、仅有查询权限的 LSASS 句柄、普通非自启动注册表写入、普通文档落地、浏览器保存到 Downloads 的安装包、普通程序配置文本 ACL 修改、系统安全进程读取自身凭据存储、普通用户目录线程启动均不触发告警；隐藏窗口但未绕过执行策略的 PowerShell 不触发隐藏绕过规则；`Set-MpPreference -DisableRealtimeMonitoring $false/0`、`Set-NetFirewallProfile -Enabled True`、`manage-bde -status`、`net accounts`/`net localgroup administrators` 查询、`wevtutil sl /e:true`、`sc query eventlog` 等只读或恢复防护的良性近似不告警；COM/Shell 扩展写入若来源为非用户可写目录的安装程序则不告警。新增 WESP 规则信号已接入 Guard 多阶段场景关联（防御破坏/持久化/脚本执行链路，磁盘破坏与 BitLocker 关闭进入勒索链，事件日志篡改进入防御规避链，本地账户/口令策略篡改进入持久化投放链）。`file_open`/`file_read` 仅在 `wesp.scan_strength=all` 时订阅，命中规则时仍会绕过路径白名单上报。高频无命中事件（线程创建/开始、普通句柄/管道、普通 FS 操作、线程结束）不会上报到 Guard 审计，避免日志与 IPC 噪声。

### 原生 WESP BLOCK 规则（默认关闭，按需开启）

配置 `wesp.active_block=true` 且事件能力包含 `BLOCK` 时，worker 通过 `EspCreateProcessFilter` + `EspCreateRule(ESPRuleAction=BLOCK)` 发布以下阻断规则（使用异步队列和明确 block reason）：

- `native.process.vss_shadow_delete`：`*vssadmin*delete*shadows*`
- `native.process.wmic_shadow_delete`：`*wmic*shadowcopy*delete*`
- `native.process.wbadmin_catalog_delete`：`*wbadmin*delete*catalog*`
- `native.process.bcdedit_recovery_disable`：`*bcdedit*recoveryenabled*no*`
- `native.process.wevtutil_clear_log`：`*wevtutil*cl*`（`ACCESS_DENIED`，可能影响管理员排障，审慎开启）
- `native.process.firewall_disable`：`*netsh*advfirewall*set*state*off*`（`ACCESS_DENIED`，审慎开启）
- `native.process.fsutil_usn_delete`：`*fsutil*usn*deletejournal*`
- `native.process.bcdedit_bootstatuspolicy`：`*bcdedit*bootstatuspolicy*ignoreallfailures*`

每个规则的发布结果以 `type=block_rule` 上报；能力不足或失败时不影响 MONITOR 订阅并保留降级状态。关闭时按 `EspUpdateRules(REMOVE)` → 断开队列 → 关闭规则 → `EspCloseFilter` → 关闭队列 → 断开客户端的顺序清理。

## 4. WESP 调试进程标记（只读诊断）

`dreamav/wesp/tagging.py` 完整实现官方“调试进程标记”文档的诊断路径（不修改系统配置）：

1. PE 头 `DllCharacteristics & IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY (0x0080)`（即链接器 `/INTEGRITYCHECK`）。
2. IFEO `WespPermissions` REG_DWORD 读取。
3. 进程令牌 `TokenSecurityAttributes`（class 39）解析 `WESP://Permission` → 16 字节 `WESP_CLAIMS_V1`：Version=1、Permissions、DebugAttributes、Reserved（小端 uint32）。
4. `RtlGetVersion` + 注册表 UBR 获取真实 build；`NtQuerySystemInformation(103)` 检测 testsigning；预览支持判断按官方 25H2 `26200.9818` 基线。

内存读取使用 `ReadProcessMemory`，任何异常指针不会触发访问违规；诊断输出为 `probe()["debug_tagging"]`。测试签名、禁用 Secure Boot 等操作需在隔离 VM 按官方文档执行，本工具不自动修改。

## 5. 配置与运行

`config.json` 中 `wesp` 新增：

- `defense_rules`（默认 `true`）：启用上述用户态行为检测与告警。
- `active_block`（默认 `false`）：启用原生 WESP BLOCK 规则，需管理员与 WESP 客户端签名/授权。

独立客户端生命周期：

```powershell
python -m dreamav.wesp.worker --client-guid <GUID> --name "DreamAV WESP Client" --altitude 385000.45065 --register-client
python -m dreamav.wesp.worker --client-guid <GUID> --unregister-client
```

worker 默认自动注册仅用于开发便利；正式安装/卸载应显式调用上述命令。`--no-defense-rules`、`--active-block` 由 `WespMonitor` 根据配置传入。进程创建事件仍优先匹配 Guard 命令行规则；未命中时使用 WESP 主动防御规则，命中结果写入 Guard 审计并按事件类别路由到 `process/file/registry` 等 kind（`ob_*`/`thread_*`/`boot_*`/`pipe_*` 等带独立 action 标签）。

**主动防御闭环（修复）**：`WebApi._on_wesp_event()` 对带 `defense_matches` 或 `rule` 以 `wesp.` 开头的事件优先调用 `_record_wesp_rule_event()`，再进入旧的镜像仅记录/文件扫描/注册表敏感分支；因此 `process_load_image`、`file_open/file_read`、凭据注册表访问等规则命中不会被提前吞掉。审计动作按类别映射为 `wesp_rule`、`wesp_handle`、`wesp_thread`、`wesp_driver`、`wesp_pipe`、`wesp_registry_rule`、`wesp_file_rule`、`wesp_load_image_rule`、`wesp_terminate`，附带 `rule/rule_label/severity/mitre/action_hint/backend=wesp`。R0 侧由 `Guard._start_r0_telemetry()` 轮询驱动事件并走同一套规则与审计（详见 `docs/R0_WESP_PARITY.md`）。

## 6. 验证与边界

- 本机 `espclient.dll` 导出检查 120/120；`probe()` 返回真实 build `26200.9974`、`preview_build_supported=true`、`exports_missing=[]`、`loadable=true`。
- `tests/test_wesp.py`（27 项）全部通过；新增 `tests/test_wesp_defense.py` 覆盖规则判定、误报边界、线程/句柄/注册表解码、原生过滤/block 规则路径、协议编解码等（见提交说明）。
- 当前自动化会话非管理员，无法在本机实测 `EspRegisterClient`/`EspConnectClient`/创建/阻断规则的真实系统调用；这些路径已按官方布局、能力位与 HRESULT 降级实现，需在管理员/隔离 VM 环境做真实收件验收。
- WESP 官方文档为预览版（2026-11-17），本机 DLL `0.1.0.158348131` 与官网头文件可能存在版本差异；代码保留能力探测、字段降级与失败清理，不将 46 个事件名等同于 46 类字段完整可用。
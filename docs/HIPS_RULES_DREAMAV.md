# DreamAV 原创 HIPS 规则库（2027-01）

## 定位与原则

DreamAV 的 HIPS 规则按本仓库事件模型重新编写，规则数据集中在
`dreamav/guard/hips_rules.py`，由 `dreamav/guard/rule_studio.py` 统一编译、体检、自测和安装。
规则内容、命名、路径、条件与测试样例均为原创，不复制任何第三方 HIPS 数据库、私有规则或内部常量；
仅借鉴通用 HIPS 的“分域 + 行为族 + 正反自测”设计思路。

低误报、高检出的实现方式：

1. **精确条件组合**：进程路径、命令行参数边界、事件类型与动作共同约束；例如 PowerShell 编码规则要求
   `-enc/-EncodedCommand` 后接非空 Base64 片段，`-Encoding UTF8` 不命中；普通 `Invoke-WebRequest`
   下载不命中，只有与 IEX/Invoke-Expression/Start-Process 组合才进入下载执行链规则。
2. **双事件形态兼容**：注册表规则同时支持 `target=key|value` 外部事件与 Guard 把值名拼在 `path`
   末尾的加固事件；自启动、服务、计划任务、启动目录规则直接对齐 Guard 实际发出的事件结构。
3. **保守动作阶梯**：全部规则默认只 `observe / notify`，仅高置信度规则增加 `ask`；不含自动
   `deny/terminate/suspend`，由用户在规则工作台试运行后再升级动作。
4. **正反样例 + 良性语料**：53 条规则全部自带至少 1 条正例与 1 条反例（共 145 条），另有
   60+ 条常见合法运维/系统活动语料在全部规则下零命中回归。
5. **用户可写目录但避免误伤合法软件**：启动目录与自启动规则排除 `.lnk` 快捷方式和 AppData 下
   正常应用程序，仅 AppData 脚本扩展名命中；自启动规则对 Discord 等 AppData 合法启动项给出反例。

## 规则包与规模

| 规则包 | 域 | 规则数 | 自测样例 |
| --- | --- | ---: | ---: |
| `pack_script_behavior` | 脚本与命令行（兼容旧包，已收紧） | 4 | 11 |
| `pack_persistence_files` | 持久化与文件投放（兼容旧包，已收紧） | 4 | 10 |
| `pack_network_memory` | 网络与内存审计（兼容旧包） | 2 | 4 |
| `pack_hips_execution` | HIPS·执行链与脚本 | 11 | 36 |
| `pack_hips_persistence` | HIPS·持久化与自启动 | 12 | 29 |
| `pack_hips_credentials` | HIPS·凭据与系统完整性 | 12 | 33 |
| `pack_hips_injection` | HIPS·进程注入与 WMI 订阅 | 4 | 13 |
| `pack_hips_boundary` | HIPS·边界与驱动 | 4 | 9 |
| **合计** | 5 个 HIPS 域 + 3 个兼容包 | **53** | **145** |

内置包仍遵循既有设计“**默认不自动安装**”，在工作台选择需要的包安装即可；重复安装不会覆盖用户改动。

## 规则覆盖清单

### HIPS·执行链与脚本（`pack_hips_execution`）

- `pack_hips_ps_encoded_payload`：PowerShell/Pwsh 编码命令载荷。
- `pack_hips_ps_download_cradle`：DownloadString/WebClient 拉取地址，或 Web 请求与 IEX/Start-Process 组合。
- `pack_hips_ps_amsi_bypass`：`amsiInitFailed`、`AmsiUtils`、`amsi.dll` 内存补丁、`COMPlus_ETWEnabled=0`（仅 PowerShell 进程）。
- `pack_hips_lolbin_scriptlet_remote`：mshta/regsvr32/rundll32 远程脚本组件加载。
- `pack_hips_certutil_bits_download`：certutil 网络缓存/解码下载、bitsadmin 远程传输。
- `pack_hips_office_child_shell`：Office 父进程拉起 PowerShell/cmd/脚本宿主等子进程。
- `pack_hips_ps_frombase64_iex`：PowerShell Base64 解码/ScriptBlock 创建后接 IEX/Invoke-Expression。
- `pack_hips_msiexec_remote_msi`：MSIExec `/i` 或 `/package` 指向 HTTP/UNC 远程 MSI。
- `pack_hips_schtasks_script_payload`：schtasks `/create /tr` 载荷指向脚本宿主/下载工具/用户可写目录。
- `pack_hips_wmic_process_create_lolbin`：WMIC `process call create` 启动脚本宿主/下载工具/用户目录程序。
- `pack_hips_regsvr32_scrobj_scriptlet`：RegSvr32 加载 `scrobj.dll` 或本地 SCT/XML/图片 scriptlet。

### HIPS·持久化与自启动（`pack_hips_persistence`）

- `pack_hips_reg_ifeo_debugger`：IFEO `Debugger` 映像劫持。
- `pack_hips_reg_appinit_dlls`：`AppInit_DLLs` / `LoadAppInit_DLLs` 全局注入项。
- `pack_hips_reg_winlogon_values`：Winlogon `Shell/Userinit/GinaDLL/Taskman`。
- `pack_hips_reg_com_hkcu_hijack`：HKCU CLSID `InprocServer32/LocalServer32` COM 劫持。
- `pack_hips_reg_defender_tamper`：Defender 关闭类策略值或 Exclusions 键。
- `pack_hips_task_user_writable`：计划任务指向 Temp/Public/Downloads。
- `pack_hips_service_image_userdir`：服务/驱动 ImagePath 指向用户可写目录。
- `pack_hips_autostart_user_writable`：自启动命令位于 Temp/Public/Downloads 或 AppData 脚本。
- `pack_hips_startup_dir_observed`：启动文件夹出现脚本或可执行文件（排除 `.lnk`）。
- `pack_hips_reg_winlogon_notify`：Winlogon `Notify` 子键/DllName。
- `pack_hips_reg_lsa_packages`：LSA `Security/Authentication/Notification Packages`。
- `pack_hips_bits_notify_cmdline`：bitsadmin `/setnotifycmdline` 任务完成通知命令。

### HIPS·凭据与系统完整性（`pack_hips_credentials`）

- `pack_hips_lsass_minidump`：procdump/comsvcs 或命令行转储 LSASS。
- `pack_hips_credential_hive_export`：`reg save` 导出 SAM/SYSTEM/SECURITY/NTDS。
- `pack_hips_shadow_copy_delete`：删除卷影副本或 wbadmin 备份。
- `pack_hips_boot_recovery_tamper`：bcdedit 关闭恢复环境/忽略启动失败/安全启动篡改。
- `pack_hips_eventlog_audit_clear`：清空事件日志或清除审核策略（`Get-Help Clear-EventLog` 不命中）。
- `pack_hips_firewall_policy_disable`：关闭 Windows 防火墙。
- `pack_hips_defender_policy_disable`：Set/Add-MpPreference 关闭防护或加排除。
- `pack_hips_defender_service_tamper`：停止 windefend 服务或改 Defender 注册表。
- `pack_hips_system_acl_tamper`：icacls 破坏系统目录 ACL、takeown 接管系统目录。
- `pack_hips_ntdsutil_extract`：ntdsutil `ifm/create full/install from media` 导出域数据库。
- `pack_hips_fsutil_usn_delete`：fsutil 删除 NTFS USN 变更日志。
- `pack_hips_credential_tool_tokens`：命令行凭据操作模块标识（sekurlsa/lsadump/kerberos/vault 等）。

### HIPS·进程注入与 WMI 订阅（`pack_hips_injection`）

- `pack_hips_userdir_dll_exec`：rundll32/regsvr32 加载用户可写目录模块。
- `pack_hips_injection_api_tokens`：脚本宿主命令行出现 VirtualAllocEx/WriteProcessMemory/CreateRemoteThread 等注入 API。
- `pack_hips_wmi_event_subscription`：WMI 永久事件订阅（需同时出现创建动作，仅查询不命中）。
- `pack_hips_reflective_assembly_load`：PowerShell 反射加载由 Base64/WebClient/下载数据提供的程序集。

### HIPS·边界与驱动（`pack_hips_boundary`）

- `pack_hips_driver_userdir_load`：用户可写目录 `.sys` 驱动加载。
- `pack_hips_unc_module_load`：LOLBin 从 UNC/HTTP(S) 加载模块。
- `pack_hips_portproxy_tunnel`：`netsh interface portproxy add` 端口转发。
- `pack_hips_firewall_allow_userdir`：netsh 防火墙入站放行规则指向用户可写目录程序。

### 兼容旧规则包（已收紧宽泛条件）

- `pack_script_behavior`：编码 PowerShell（排除 `-Encoding UTF8`）、DownloadString、MSHTA 远程 HTA（排除本地路径含 http 字样）、WScript 临时目录脚本（排除 Temp2/attempt）。
- `pack_persistence_files`：Run/RunOnce（排除 RunMRU）、临时目录可执行投放、启动文件夹（排除 `.lnk` 与普通文档）、临时目录驱动。
- `pack_network_memory`：脚本解释器可疑端口、恶意可执行内存保护。

## 本轮同时修复的运行时字段映射

Guard 发出的事件字段与规则工作台原有取值存在两处缺口，已修复并补充集成形状测试：

- `process.cmdline` 增加对 Guard 事件字段 **`command`** 的读取；修复前规则工作台看不到 Guard 进程事件的命令行。
- `network.host` 增加对 WFP/Guard 事件字段 **`remote_address`** 的读取。
- 内置字段表登记 `entry.command / entry.key / entry.name / entry.kind`，用于 Guard 自启动事件。
- 用 Guard 实际形状验证：进程 `command`、网络 `remote_address`、注册表拼接路径、自启动 `entry.command`、服务 `detail`、启动目录、计划任务。

## 验证结果

- `tests/test_hips_rules.py`：**6 passed**（含 60+ 条良性活动零命中语料）。
- 规则包自测：**145/145 passed**；静态体检：**0 error / 0 warning / 1 info**（仅旧规则“恶意内存判定”使用 `process=*` 的提示）。
- `tests/test_hips_rules.py` + 规则工作台/规则分层/AI 工具/审计健康/命令规则/情报只读视图联合回归：**81 passed**。

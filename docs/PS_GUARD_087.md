# PowerShell 配置文件、日志策略与执行策略只读巡检（0.87.0）

## 背景

PowerShell 配置文件（`profile.ps1` / `Microsoft.PowerShell_profile.ps1`）会在每次启动对应宿主时
自动执行，是常见的用户态持久化位置；攻击者常在其中植入 AMSI 绕过、Defender 排除/关闭保护、
LSASS 转储/Mimikatz、WebClient 下载执行、`-EncodedCommand`/Base64 载荷或反射加载程序集。
此前 `browser_guard`、`uac_guard`、`credential_guard`、`remote_access_guard` 等只读巡检未覆盖
PowerShell 配置文件与日志/执行策略面。

## 新增模块：`dreamav/scan/ps_guard.py`

新增函数：`scan_profile_text()`、`analyze_ps_profile()`、`analyze_ps_logging()`、
`analyze_ps_execution_policy()`、`analyze_ps_record()`、`enumerate_ps_settings()`、
`audit_ps_settings()`。

只读检查：

1. **配置文件**（仅当文件存在时枚举；读取上限 512 KB，支持 UTF-8/UTF-16 BOM）：
   - Windows PowerShell 5.1：`%SystemRoot%\System32\WindowsPowerShell\v1.0\profile.ps1` /
     `Microsoft.PowerShell_profile.ps1`；`%USERPROFILE%\Documents\WindowsPowerShell\` 同名文件；
   - PowerShell 7：`%ProgramFiles%\PowerShell\7\`、`%USERPROFILE%\Documents\PowerShell\`
     同名文件；`OneDrive\Documents\{WindowsPowerShell,PowerShell}\` 同名文件。
2. **日志组策略**：`HKLM/HKCU\SOFTWARE\Policies\Microsoft\Windows\PowerShell\...` 与
   `...\PowerShellCore\...` 下的 `ScriptBlockLogging` / `ModuleLogging` / `Transcription` /
   `ProtectedEventLogging`（仅策略键存在时生成记录）。
3. **执行策略**：组策略 `ExecutionPolicy`（Machine/User）优先于 `HKCU/HKLM` 的
   `ShellIds\Microsoft.PowerShell\ExecutionPolicy` 偏好。

### 低误报、高检出规则

配置文件先移除 `<# ... #>` 块注释与整行 `#` 注释（保留行号），仅按高置信度指标告警；
普通配置文件（`Import-Module`、`Set-Alias`、conda 初始化、oh-my-posh/starship 初始化等）
不会命中：

| 指标 | 级别 | issue |
|---|---|---|
| AMSI 绕过标识（AmsiUtils/amsiInitFailed/amsiContext/AmsiScanBuffer/amsi.dll/AMSI bypass） | critical | `ps_amsi_bypass_indicator` |
| `Add/Set-MpPreference` 与 `Exclusion`/`DisableRealtimeMonitoring`/`DisableBehaviorMonitoring`/`DisableIOAVProtection` 等同时出现 | critical | `ps_defender_tamper_indicator` |
| `lsass` 与 `minidump`/`procdump`/`comsvcs`/`sekurlsa`/`.dmp` 同现，或 `Mimikatz`/`Invoke-Mimikatz`/`sekurlsa::`/`DumpCreds` | critical | `ps_credential_dump_indicator` |
| `IEX`/`Invoke-Expression`/`Invoke-Command`/`[ScriptBlock]` 与 `DownloadString`/`WebClient`/`Invoke-WebRequest`/`Start-BitsTransfer`/`http(s)://` 等同时出现 | high | `ps_download_execute_cradle` |
| 无执行调用但 `DownloadString`/`DownloadFile`/`WebClient`/`Start-BitsTransfer`/`bitsadmin`/`certutil -urlcache` 与 `http(s)://` 同现 | high | `ps_profile_download_activity` |
| `-EncodedCommand`/`-enc`，或 `FromBase64String` 与执行/解码调用 | high | `ps_encoded_command_indicator` |
| `[Reflection.Assembly]::Load`（含 System 前缀） | high | `ps_reflective_assembly_load` |
| 单行 300+ 字符连续 Base64 块 | medium | `ps_obfuscated_base64_blob` |
| 配置文件位于 UNC/URL 或暂存目录 | high | `ps_profile_remote_path` / `ps_profile_staging_path` |
| 缺路径/文件不存在/超 512 KB/不可读 | invalid | `missing_ps_profile_path` / `missing_ps_profile` / `oversized_ps_profile` / `unreadable_ps_profile` |

报告只记录命中指标与行号摘要，**不回显脚本原文/URL 中的敏感参数**。

其他规则：
- 日志策略：`EnableScriptBlockLogging=1` 正常；显式 `=0` → low（`ps_script_block_logging_disabled`）；
  仅配置其他日志未启用脚本块日志 → low（`ps_script_block_logging_not_configured`）；非法取值 invalid。
- 执行策略：`Unrestricted`/`Bypass` → medium（`ps_execution_policy_weak`）；`Restricted`/
  `AllSigned`/`RemoteSigned`/`Undefined` 正常；未显式配置正常；非法值 invalid。

## API / CLI / UI

- Web API：新增只读 `ps_audit(limit=200, include_clean=False)`（`server.py` `_ALLOWED` 同步加入）。
- CLI：新增 `dreamav ps-audit [--limit N] [--all] [--json]`。
- UI：`#hardening-more-audit` 新增「PowerShell 配置与日志」只读块
  （`#ps-audit-badge`/`#ps-audit-refresh`/`#ps-audit-summary`/`#ps-audit-list`），
  `app.js` 新增 `renderPsAudit`/`loadPsAudit` 并绑定刷新事件；不新增 CSS、保留既有控件 ID/事件。

## 当前机器只读实测（2027-01-01）

`python -m dreamav ps-audit --all` 与 `--all --json` 退出码 0：

- 共检查 1 项（配置文件 0 / 日志策略 0 / 执行策略 1），风险 0 项、失效 0 项、正常 1 项：
  - 未发现用户/机器 PowerShell 配置文件；
  - 未配置 PowerShell 日志组策略键（不生成记录，避免默认配置噪声）；
  - 执行策略为 HKCU 偏好 `RemoteSigned`（来源 user，正常）。
- 全程未运行任何脚本、未加载 PowerShell 引擎、未修改配置、未联网。

## 验证

- 新增 `tests/test_ps_guard_087.py` **7 passed**：普通配置文件零误报（conda 初始化、
  oh-my-posh/starship `Invoke-Expression`、注释中的恶意样本、普通 `Invoke-WebRequest` 文本等）；
  AMSI/Defender/LSASS/Mimikatz/下载执行/下载活动/编码命令/反射加载/超长 Base64 指标；
  合并命中与脚本敏感内容不回显；暂存/UNC/URL 路径与缺失/超限/空文件；UTF-8/UTF-16 解码；
  日志策略启用/禁用/未配置/非法值；执行策略组策略优先级与弱策略/非法值；审计计数、
  limit、skipped、真实枚举一致性；API/CLI/UI 接线。
- 相关联合回归：`test_ps_guard_087.py`、`test_credential_guard_082.py`、
  `test_remote_access_guard_081.py`、`test_native_messaging_guard_081.py`、
  `test_com_firewall_078.py` 与 UI 静态回归 2 个文件 **54 passed in 9.49s**。
- `py_compile`（新增/修改 Python 文件）与 `node --check app.js` 通过；实机只读 CLI 文本与
  `--json` 退出码 0。

## 限制

- 仅检查标准 profile 路径；`$PROFILE.CurrentUserAllHosts` 被环境变量/自定义宿主改写、
  或通过 `-NoProfile` 启动时不会生效（本模块不读取当前进程环境覆盖）。
- 静态内容规则面向高置信度指标；混淆/分段拼接/纯反射调用可能规避，需结合 AMSI/脚本块日志
  与端点行为检测。配置文件中不含敏感原文输出。
- 执行策略仅检查显式值；未显式配置按系统默认视为正常，不把默认环境误报为弱策略。

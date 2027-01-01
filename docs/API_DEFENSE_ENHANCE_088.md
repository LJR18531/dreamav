# API 级主动防御高置信检测扩展（0.88.0）

本轮在 0.83.0（检测器 48 个）基础上新增 **6 个命令行/进程派生类 API 行为链检测器**（总数 **54 个**），全部同时实现于 Python（`dreamav/api_guard.py`）与 Rust 核心（`rust/dreamav-core/src/apiguard.rs`），逐字段（detector/severity/score/title/reason）对等。设计目标是**高检出、低误报**：每条规则都要求明确的“工具 + 目标/路径/服务名”组合，并为常见合法运维/安装/备份场景保留放行条件。

## 1. 新增检测器

| 检测器 | 触发场景（`process_create` 命令行 / `registry_set`） | 评分 |
| --- | --- | --- |
| `credential_dump_command_abuse` | `procdump [-ma/-mm/-mp] lsass`、`rundll32 comsvcs.dll MiniDump`、`reg save HKLM\SAM\|SYSTEM\|SECURITY`、`ntdsutil ifm` / `create full`、`esentutl ... ntds.dit`、PowerShell 对 lsass 执行 `Out-Minidump/MiniDump`、已知凭据窃取工具名（mimikatz / lazagne / secretsdump / pwdump / nanodump / sharpdump / rubeus / wce 等） | critical 94（强特征/可疑调用方/输出路径为 Temp/AppData/Public/Downloads/回收站/UNC/URL）/ high 86 |
| `security_service_command_abuse` | PowerShell `Stop-Service` / `Set-Service -StartupType Disabled` / `Suspend-/Remove-/Disable-Service`、`wmic service ... StopService/Delete/ChangeService`、`reg add ...\services\<安全服务> /v Start /d 4`、`sc stop/delete/config ... disabled`、`net stop` 针对 `sharedaccess/bfe/eventlog/sysmon(sysmon64)`、`taskkill Sysmon64.exe`、PowerShell 结束安全进程 | critical 94（AV/防火墙/安全核心服务或进程、可疑调用方、编码命令）/ high 86（仅日志/Sysmon 服务或进程） |
| `remote_access_enable_abuse` | `registry_set` 写入 `Terminal Server` / `Terminal Services` / `RDP-Tcp` 的 `fDenyTSConnections=0\|false`；`process_create` 执行 `reg add ... fDenyTSConnections /d 0`、PowerShell `Set-ItemProperty/New-ItemProperty ... fDenyTSConnections 0`、`netsh advfirewall firewall add rule ... action=allow ... 3389/RemoteDesktop`、`netsh firewall set service remotedesktop enable` | critical 93（可疑调用方/编码/可疑路径）/ high 85 |
| `browser_data_theft_abuse` | `process_create`：复制/打包工具（`copy/xcopy/robocopy/Copy-Item/Compress-Archive/7z/rar/tar`）命令行同时包含浏览器配置目录（Chrome/Edge/Firefox/Brave/Opera/Yandex）与敏感文件（`Login Data`、`Cookies`、`Web Data`、`Local State`、`logins.json`、`key4.db/key3.db`、`cookies.sqlite`） | critical 94（导出到 Temp/Users\Public/Downloads/回收站/UNC/URL、使用归档工具或可疑调用方）/ high 86（显式备份到本地磁盘等） |
| `webserver_shell_spawn_abuse` | `process_create`：Web 服务进程（`w3wp/httpd/apache/nginx/php-cgi/tomcat*/prunsrv`）派生 `cmd/powershell/pwsh/wscript/cscript/mshta/certutil/bitsadmin/bash/wsl`；数据库进程（`sqlservr/mysqld/mariadbd/oracle/postgres`）派生同类子进程 | Web 服务 critical 94；数据库进程含编码/URL/可疑路径 critical 94，否则 high 86 |
| `installer_lolbin_abuse` | `process_create`：`msiexec /i\|/package\|/update\|/f` 目标为 `http(s)://`（critical 93）或 UNC `\\server\share`（high 85，可疑调用方/编码 critical 93）；`InstallUtil.exe` 目标为 URL/UNC 或 Temp/AppData/Users\Public/回收站（critical 93） | critical 93 / high 85 |

## 2. 低误报设计（已加入双后端良性回归矩阵）

- `credential_dump_command_abuse`：`procdump` 仅针对 `lsass` 才触发（`procdump -ma notepad` 不报）；`reg save` 仅匹配 `HKLM\SAM|SYSTEM|SECURITY` 或 `\Registry\Machine\` 下的同名 hive（`reg save HKCU\...` 与 `reg query` 不报）；`esentutl` 仅在命令行含 `ntds.dit` 时触发；普通 `Get-Process lsass` 不报。
- `security_service_command_abuse`：`Set-Service -StartupType Automatic`（启用/恢复安全服务）、`Get-Service`/`Get-MpComputerStatus`/`Restart-Service`、`sc query`/`net start`、非安全服务（Spooler 等）均不报；`sc/net/taskkill` 只覆盖 `defense_tamper` 未涵盖的额外服务/进程（`sharedaccess/bfe/eventlog/sysmon`），避免重复告警；`reg add` 仅在 `Start` 被设为 `4/0x4`（禁用）时触发。
- `remote_access_enable_abuse`：`reg query`、`netsh advfirewall firewall show rule`、将 `fDenyTSConnections` 设为 `1`（关闭 RDP）均不报；`netsh` 规则必须同时出现 `advfirewall + add + rule + action=allow` 与 `3389/RemoteDesktop`。
- `browser_data_theft_abuse`：整目录 `robocopy`（不含敏感文件名）与复制 `Bookmarks` 等非敏感文件不报；判定异常目的地时排除浏览器数据所在的 AppData，避免把正常源路径误判为 Temp/AppData 导出；仅显式复制凭据/会话文件到本地备份目录为 high，导出到临时目录/归档/UNC/URL 为 critical。
- `webserver_shell_spawn_abuse`：仅匹配服务端进程派生的 shell/脚本宿主/下载器；`nginx -s reload` 等自身命令行不报；普通 `cmd → cmd` 不报。
- `installer_lolbin_abuse`：`msiexec /i` 从 `AppData\Local\Temp\setup.msi` 或 `Program Files` 本地安装不报（合法安装器常见行为）；`InstallUtil.exe` 从项目输出目录（`C:\Projects\...\bin\Debug`）执行不报。

## 3. 双后端与构建

- Python `DETECTORS` 与 Rust `DETECTORS` / `enum Detector` / `Policy` 默认检测器 / `Stats.detector_counts: [u64; 54]` 同步为 54 个。
- Rust 新增辅助函数：`service_mentioned`、`credential_dump_command_finding`、`security_service_command_finding`、`remote_access_enable_finding`、`browser_data_theft_finding`、`webserver_shell_spawn_finding`、`installer_lolbin_finding`；常量与 Python 完全一致。
- `cargo test --offline --lib`：**88 passed**。
- 重建部署 `rust/dreamav-core/dreamav_core.dll`：**2,832,384 字节**，SHA-256 `dc1f2ab64ad18d697caf247014b0215c07bff416637b3c30dfca219502108872`（在并行 0.87.0 的 Rust 内置 API 规则评估器变更基础上构建）。
- 未改动 `API_OPERATIONS`、`ApiDefenseManager` 策略键和旧检测器语义；`block_detectors` 自动支持新检测器名称（通过 `DETECTORS` 校验）。

## 4. 验证

- 新增 `tests/test_api_guard_enhance_088.py`：**8 passed**，包含：
  - 54 个检测器注册与策略/统计双后端一致性、单个新检测器可独立禁用；
  - 49 条正/负用例矩阵在 Python 与 Rust 上逐条验证期望检测器与严重度，且确认无意外跨检测器命中；
  - 标题与分值断言、命中后 `detector_counts` 递增；
  - Python 与 Rust 对全部矩阵用例的 findings（detector/severity/score/title/reason）与 decision **完全一致**；
  - 16 条日常良性活动矩阵在两个后端均 0 命中新检测器；
  - `ApiDefenseManager(block_detectors=["credential_dump_command_abuse"])` 在 protect 模式同步命中返回 `block`，正常 `ipconfig` 不阻断。
- API 防护与弹窗交互相关 17 个测试文件联合回归：**1028 passed in 41.65s**（更新了 `test_api_guard_enhance_083.py` 的检测器总数断言为动态计数）。
- 未启动 GUI / Guard 服务 / 驱动，`dist/` 未重新打包。

## 5. 相关文件

- `dreamav/api_guard.py`
- `rust/dreamav-core/src/apiguard.rs`、`rust/dreamav-core/dreamav_core.dll`
- `tests/test_api_guard_enhance_088.py`、`tests/test_api_guard_enhance_083.py`
- `docs/API_ACTIVE_DEFENSE_20261225.md`、`CHANGELOG.md`

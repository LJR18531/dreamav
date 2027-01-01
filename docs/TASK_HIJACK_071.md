# 0.71.0：计划任务只读巡检、注册表启动劫持只读巡检、hosts 路径劫持缺失文件修复

## 1. 计划任务只读巡检（新防护项目）

**模块**：`dreamav/scan/task_audit.py`

只读枚举 `%SystemRoot%\System32\Tasks` 下的任务定义 XML（也可通过 `root` 指定目录或传入记录离线分析），不调用 `schtasks`，不注册、不运行、不删除任务。

### 解析能力
- **XML**：支持 UTF-16 LE/BE（含 BOM）、UTF-8（含 BOM）、带命名空间的 Task 1.2/1.4；拒绝含 `DOCTYPE/ENTITY` 的 DTD 声明；限制单文件 2 MB、最多 2000 个任务文件。
- **结构化字段**：`parse_task_xml()` 提取 `user_id`、`logon_type`、`run_level`、`hidden`、`enabled`、启用的 `triggers`（Logon/Boot/Time/Calendar/Registration/Event/SessionStateChange/Idle/Maintenance）与 `actions`（`Exec` 的 Command/Arguments/WorkingDirectory，`ComHandler` 的 ClassId）。
- **命令拆分**：`parse_task_command()` 识别带引号路径、含空格路径中的 `.exe/.com/.bat/.cmd/.ps1/.vbs/.js/.hta/.msi/.lnk` 等目标，以及无扩展名裸命令与内联参数。
- **路径规范化**：`normalize_target()` 处理 `\SystemRoot\`、`\??\`、`\\?\`、`\\?\UNC\`、`%windir%`/`%SystemRoot%` 环境变量与 `System32\...` 系统相对路径，区分 UNC 远程路径、相对路径与裸命令。

### 风险判定
- **用户可写目录动作**：系统主体（`SYSTEM`/`LocalSystem`/`NT AUTHORITY\SYSTEM`/S-1-5-18，以及 `TrustedInstaller` 的 SID 前缀）→ `critical`；普通用户 + `HighestAvailable` → `medium`；普通用户 + `LeastPrivilege` → `low`（不把用户级本地更新器任务全部误报为高危）。
- **可疑命令**：编码/隐藏窗口/下载执行/临时与公共目录/`schtasks`/`reg add`/`sc create`/`vssadmin`/`bcdedit` 等参数 → `suspicious_command`（系统账户或隐藏任务 `critical`，否则 `high`）；PowerShell/pwsh/wscript/cscript/mshta/certutil/bitsadmin 等脚本宿主单独出现 → `script_host`（系统+隐藏 `high`，否则 `medium`）。
- **其他**：UNC 远程路径 `high`；工作目录在用户可写目录时按主体分级（系统 `high`，用户 `medium`）；相对路径 `medium`；隐藏任务/禁用任务/裸命令 `low`。
- **失效/未检查单列**：无动作、空命令、目标不存在（非系统可写目录/可疑命令/远程路径场景）与 XML 损坏 → `severity="invalid"`，`risky=false`、`score=0`；无权限读取的受保护任务 → `severity="unreadable"`，`unreadable=true`、不计入 `invalid_count`/`clean_count`，默认不混入风险列表，仅汇总 `unreadable_count`。

### 汇总输出
`audit_tasks(records=None, *, root=None, limit=200, include_clean=False)` 返回 `ok/items/total/findings_count/truncated/risky_count/invalid_count/unreadable_count/clean_count/hidden_count/disabled_count/by_severity/note`，按严重级别与分数排序。

## 2. 注册表启动劫持只读巡检（新防护项目）

**模块**：`dreamav/scan/startup_hijack.py`

只读检查经典持久化/劫持位置，不修改/删除注册表键值、不加载 DLL、不执行命令：

| 类型 `kind` | 位置 | 判定 |
| --- | --- | --- |
| `ifeo_debugger` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe>\Debugger` | 非空即 `high`；目标在用户可写目录/UNC/HTTP 或含可疑命令时 `critical` |
| `ifeo_silent` | `...\Image File Execution Options\<exe>\SilentProcessExit\MonitorProcess` | 同上 |
| `winlogon_shell` | `HKLM\...\Winlogon\Shell` | 默认 `explorer.exe` 或 `%SystemRoot%\explorer.exe` 为正常；被替换/追加命令 `high`，带可疑/可写路径 `critical` |
| `winlogon_userinit` | `HKLM\...\Winlogon\Userinit` | 默认单个 `userinit.exe`（允许尾逗号）为正常；替换主程序或追加额外命令 `high`，带可疑/可写路径 `critical` |
| `winlogon_notify` | `HKLM\...\Winlogon\Notify\*\DllName` | 非空 `high`；用户可写/远程/可疑 `critical` |
| `appinit_dlls` | `HKLM\...\Windows\AppInit_DLLs`（64/32 位视图） | 非空 `high`；DLL 在用户可写目录/远程/可疑 `critical` |
| `cmd_autorun` | HKCU/HKLM `Software\Microsoft\Command Processor\AutoRun` | 非空 `medium`；可疑/可写/远程 `high` |
| `logon_script` | `HKCU\Environment\UserInitMprLogonScript` | 非空 `high`；可疑/可写/远程 `critical` |

- 空值、未知 `kind` → `severity="invalid"`，不计风险。
- `enumerate_hijacks()` 权限不足时逐键跳过，不抛异常；`audit_hijacks(records=None, *, limit=200, include_clean=False)` 返回 `total/risky_count/invalid_count/clean_count/by_severity/items/note`。

## 3. Bug 修复：hosts 路径劫持在文件缺失时漏报

**模块**：`dreamav/scan/hosts_guard.py`、`dreamav/cli/__main__.py`、`dreamav/gui_web/webui/app.js`

- **问题**：`audit_hosts()` 在 hosts 文件不存在时直接返回 `severity="none"`，即使注册表 `Tcpip\Parameters\DataBasePath` 已被改为非默认目录（`custom_database_path=True`）；CLI 只打印「未发现 hosts 文件」并返回；界面也只显示无文件提示。
- **修复**：hosts 缺失但 `DataBasePath` 非默认时现在返回 `high`、`issues=["custom_hosts_database_path"]` 及原因；CLI 继续打印高危结果与原因；前端 `renderHostsAudit()` 对非 `none` 的缺失结果展示告警卡片（标签、路径、原因），正常无文件且无路径劫持仍保持简洁提示。

## 4. API / CLI / UI 接入

- **Web API**：`WebApi.task_audit(limit=200, include_clean=False)`、`WebApi.startup_hijack_audit(limit=200, include_clean=False)`；`server._ALLOWED` 白名单新增 `task_audit`、`startup_hijack_audit`。
- **CLI**：
  - `dreamav task-audit [--root PATH] [--limit N] [--all] [--json]`
  - `dreamav hijack-audit [--limit N] [--all] [--json]`
- **UI**：现有 `#hardening-audit-card` 内新增默认折叠的 `<details id="hardening-more-audit">`，「更多只读巡检：计划任务 / 启动劫持」，包含 `#task-audit-badge`/`#task-audit-refresh`/`#task-audit-summary`/`#task-audit-list` 与 `#hijack-audit-badge`/`#hijack-audit-refresh`/`#hijack-audit-summary`/`#hijack-audit-list`；主卡片保持简洁、不新增 CSS、保留既有控件 ID/事件。

## 5. 验证记录

- 新增 `tests/test_task_hijack_071.py`（7 项）：任务 XML 解析/DTD 拒绝/命令拆分/路径规范化；任务风险/失效/未检查/损坏判定；任务汇总/排序/截断/目录枚举；启动劫持 8 类位置正常/高危/严重/失效判定；启动劫持汇总/枚举；hosts 缺失+自定义 DataBasePath 后端/CLI 修复；API/CLI/白名单/UI 静态断言。
- 联合回归（0.71 新测 + 0.70 服务/hosts/exclusions + 0.69 端口/autorun/网络 + WFP/netmon/removable/network_control/ops/0.68 核心加固）：**106 passed in 14.61s**。
- UI 静态回归（`test_ui_clarity_049` / `test_ui_features_054` / `test_ui_features_055` / `test_ui_scan_plans_052` / `test_ui_schedule_plan_053` / `test_ui_ux_050` / `test_ui_ux_051`）：**34 passed in 8.85s**。
- 只读实机调用（未启动 GUI/Guard/驱动、未修改任务或注册表）：
  - 计划任务：共 310 个定义，`risky_count=1`（`\DoubaoUpdateTaskMachineUA`，最高权限用户任务指向用户可写目录，medium）、`invalid_count=6`、`unreadable_count=61`（受保护系统任务无权限读取，单列为未检查）、`clean_count=161`、`hidden_count=47`、`disabled_count=42`、`by_severity={low:81, none:161, medium:1, invalid:6, unreadable:61}`。
  - 启动劫持：共检查 2 项（Winlogon Shell=`explorer.exe`、Userinit=`C:\windows\system32\userinit.exe,`），均正常；未发现 IFEO/AppInit_DLLs/AutoRun/登录脚本异常。
- `py_compile` 改动 Python 模块与测试通过；`node --check dreamav/gui_web/webui/app.js` 通过。
- 版本：`dreamav/__init__.py` 原始字节由 `0.70.0` 改为 `0.71.0`；`dist/` 未重新打包。

## 6. 已知边界

- 计划任务 XML 解析只覆盖 Windows 标准任务定义格式；受 ACL 保护无法读取的任务单列 `unreadable`，需以管理员身份运行才能纳入检查，不会误报为损坏。
- 用户可写目录判断基于环境变量与前缀启发式，不等价于 NTFS ACL 实际写权限；普通用户任务位于用户目录属于常见更新器布局，仅标低/中风险。
- 启动劫持巡检覆盖经典注册表位置，不替代 R3 主动防御实时拦截；不检查文件关联、COM 劫持或服务配置（分别由既有/其他巡检项目覆盖）。
- 所有新巡检均为**只读**：不自动清理、不自动修复、不修改系统设置；发现风险后由用户自行确认处理。

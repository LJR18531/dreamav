# DreamAV 0.75.0：WMI 事件订阅持久化巡检、PATH/环境变量/App Paths 劫持巡检、Defender 排除项巡检

日期：2026-12-31

本版新增两个只读安全防护模块，并扩展系统安全基线巡检，全部为只读检测：不修改注册表/环境变量/文件，不创建或删除 WMI 订阅，不执行消费者命令/脚本，不启动 GUI、Guard 服务或驱动。

## 1. WMI 事件订阅持久化只读巡检

模块：`dreamav/scan/wmi_guard.py`

通过系统自带 Windows PowerShell 的 `Get-CimInstance` 只读查询 `root/subscription` 命名空间，解析 JSON 后分析：

- `__EventFilter`：事件过滤器；
- `CommandLineEventConsumer`、`ActiveScriptEventConsumer`、`LogFileEventConsumer`、`NTEventLogEventConsumer`、`SMTPEventConsumer`：事件消费者；
- `__FilterToConsumerBinding`：过滤器与消费者的绑定关系。

### 风险规则

| 对象 | 判定 |
| --- | --- |
| Windows 内置 SCM | `SCM Event Log Filter`（查询 `MSFT_SCMEventLogEvent`）/ `SCM Event Log Consumer`（`NTEventLogEventConsumer`）及两者绑定 → `none`（系统正常组件） |
| 事件过滤器 | 空名称/空查询/非 WQL SELECT → `invalid`；监听进程/注册表/定时事件（`__InstanceCreationEvent`、`Win32_ProcessStartTrace`、`__IntervalTimerInstruction` 等）→ `medium`；其他非内置过滤器 → `low` |
| CommandLineEventConsumer | 空命令行 → `invalid`；指向用户可写目录 → `critical`；包含 UNC/HTTP(S) → `critical`；包含脚本宿主/`-enc`/隐藏窗口/下载执行等参数 → `critical`；其余任意命令行消费者 → `high` |
| ActiveScriptEventConsumer | 空脚本 → `invalid`；脚本含下载执行/编码/隐藏/COM 敏感调用（`CreateObject`、`WScript.Shell`、`powershell`、`FromBase64` 等）或脚本文件位于用户可写/UNC 路径 → `critical`；其余任意脚本消费者 → `high` |
| LogFileEventConsumer | 日志写入用户可写目录 → `high`；其他 → `medium` |
| SMTPEventConsumer / 非内置 NTEventLogEventConsumer / 未知消费者 | `medium` |
| __FilterToConsumerBinding | 内置 SCM 绑定 → `none`；非内置绑定继承过滤器/消费者两端最高风险（`critical`/`high`/`medium`）；引用的过滤器或消费者不存在（孤立绑定）→ `low`；缺少名称/无法解析 → `invalid` |

### 公开接口

- `analyze_filter(record)` / `analyze_consumer(record)` / `analyze_binding(record, filters=None, consumers=None)` / `analyze_wmi_record(record)`
- `parse_wmi_enumerator_output(text)`（容忍单元素数组被 PowerShell 折叠为对象）
- `normalize_wmi_records(data)`
- `enumerate_wmi_subscriptions()`（内部 `_run_wmi_powershell()`，可通过 monkeypatch 做离线测试）
- `audit_wmi_subscriptions(records=None, *, limit=200, include_clean=False)`

返回汇总字段：`ok`、`items`、`total`、`findings_count`、`truncated`、`risky_count`、`invalid_count`、`clean_count`、`by_severity`、`filters_count`、`consumers_count`、`bindings_count`、`note`。

## 2. PATH / 环境变量 / App Paths 劫持只读巡检

模块：`dreamav/scan/path_guard.py`

只读读取注册表：系统 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment` 与用户 `HKCU\Environment` 的 `Path` 和关键变量，以及 `HKLM`/`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths`。

### PATH 规则

| 范围 | 情况 | 级别 |
| --- | --- | --- |
| 系统 PATH | 用户可写目录（用户目录、AppData、Temp、Public、下载/桌面/文档） | `high` |
| 系统 PATH | UNC/远程/HTTP(S) 路径 | `high` |
| 系统 PATH | 相对路径 | `high` |
| 系统 PATH | 空条目（含 `;;`、首尾分号） | `high` |
| 系统 PATH | 目录不存在 | `low` |
| 用户 PATH | 空条目 / UNC 远程 / 相对路径 | `medium` |
| 用户 PATH | 包含 Temp/Downloads/Desktop/Documents/Public 等危险可写目录 | `medium` |
| 用户/系统 PATH | 同一目录重复出现（第二次及以后） | `low`（仅记录） |
| 用户 PATH | 普通用户工具目录（AppData、`.local`、`go/bin` 等） | `none` |

### 关键环境变量规则

- `ComSpec`：展开后必须指向 `<SystemRoot>\System32\cmd.exe`（或 SysWOW64 的 cmd.exe），否则 `high` `comspec_tampered`。
- `SystemRoot` / `windir`：必须展开为当前系统 Windows 目录，否则 `high` `systemroot_tampered`。
- `PATHEXT`：缺少 `.EXE` → `high`；额外包含 `.PS1` → `low`（信息记录）。
- `PSModulePath`：系统范围含用户可写/UNC/相对目录 → `high`；用户范围含 UNC/相对路径或 Temp/下载等危险目录 → `medium`。

### App Paths 规则

- 拆分为「可执行路径 + 额外参数」后再检查，避免合法程序名/路径包含 `powershell`、`cmd.exe` 等字样时误报。
- 空程序名 → `invalid`；子键未设置默认可执行路径（仅含 `Path`/`DropTarget`/`BlockOnTSNonInstallMode`/`UseURL` 等系统标志）→ `none`（正常）。
- 目标为 UNC/远程/HTTP → `high`；相对路径 → `medium`；额外参数包含脚本宿主/隐藏窗口/编码/下载等 → `critical`。
- HKLM 受保护程序名（cmd/powershell/explorer/mshta/rundll32/regsvr32/wscript/cscript/浏览器/Office 等）指向用户可写目录 → `high`；HKLM 其他程序指向用户目录（如按用户安装的 360 浏览器）→ `low` 仅记录，不当作劫持。
- HKCU 伪造受保护程序名，或 HKCU 覆盖同名 HKLM 项且目标不同 → `high`；HKCU 与 HKLM 指向同一目标 → `none`（正常重复注册）；普通 HKCU 用户级应用 → `none`。
- 目标文件不存在 → `low`（卸载残留等）；空值/未知类型 `invalid`。

### 公开接口

- `split_path_entries(raw_path)`、`expand_env(value)`、`analyze_path_entry(record)`、`analyze_env_var(record)`、`analyze_app_path(record)`、`analyze_path_record(record)`
- `enumerate_path_environment()`、`audit_path_environment(records=None, *, limit=200, include_clean=False)`

## 3. 安全基线扩展：Defender 排除项巡检

模块：`dreamav/scan/baseline_guard.py`

新增 `analyze_defender_exclusion(record)`，并读取：

- `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\{Paths,Extensions,Processes}`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\{Paths,Extensions,Processes}`

规则：

- **Paths**：`*` → `high`；UNC/远程/HTTP → `high`；`D:\*` 等过宽通配符 → `high`；用户可写目录 → `high`；Windows 系统目录 → `medium`；其他路径（如 Program Files 下第三方软件）→ `low`；空值 → `invalid`。
- **Extensions**：`*` → `high`；exe/dll/ps1/psm1/vbs/js/hta/bat/cmd/scr/com/msi/lnk/wsf/wsh 等 → `high`；docm/xlsm/pptm/py/reg 等脚本/宏类型 → `medium`；其他 → `low`。
- **Processes**：`*` → `high`；脚本宿主/系统工具进程名（powershell/pwsh/cmd/wscript/cscript/mshta/rundll32/regsvr32/certutil/bitsadmin）→ `high`；用户可写目录下进程 → `high`；其他 → `low`。
- 每条发现均附 `advice` 加固建议（如何删除/收窄排除项并复扫）。

## 4. API / CLI / UI 接入

- `dreamav/gui_web/api.py`：新增 `WebApi.wmi_audit(limit=200, include_clean=False)`、`WebApi.path_audit(limit=200, include_clean=False)`。
- `dreamav/gui_web/server.py`：`_ALLOWED` 加入 `wmi_audit`、`path_audit`。
- `dreamav/cli/__main__.py`：
  - `dreamav wmi-audit [--limit N] [--all] [--json]`
  - `dreamav path-audit [--limit N] [--all] [--json]`
- UI `#hardening-more-audit` 折叠区新增：
  - WMI 事件订阅：`#wmi-audit-badge`、`#wmi-audit-refresh`、`#wmi-audit-summary`、`#wmi-audit-list`；
  - PATH 与环境变量：`#path-audit-badge`、`#path-audit-refresh`、`#path-audit-summary`、`#path-audit-list`；
  - 安全基线说明同步标注 Defender 排除项。
- UI 不新增 CSS、保留全部既有控件 ID/事件。

## 5. 真实只读实测结果（当前机器，2026-12-31）

全程只读、未启动 GUI/Guard/驱动，未改动任何系统配置。

| 巡检 | 总数 | 风险 | 失效 | 正常 | 低风险记录 | 备注 |
| --- | --- | --- | --- | --- | --- | --- |
| WMI 事件订阅 `wmi-audit` | 3 | 0 | 0 | 3 | 0 | 仅 Windows 内置 `SCM Event Log Filter` / `SCM Event Log Consumer` / 绑定，识别为系统正常 |
| PATH/环境变量/App Paths `path-audit` | 125 | 0 | 0 | 116 | 9 | 9 项低风险：用户 PATH 重复 `.dotnet\tools` 1 项；App Paths 按用户安装的 360 浏览器（HKLM 指向用户目录）1 项；卸载残留/受保护路径缺失目标 7 项（Adobe Audition/Premiere、PCManager、ShellMcpServers、WindowsSandbox×3） |
| 安全基线 `baseline-audit` | 12 | 5 | 0 | 6 | 1 | 与 0.73/0.74 一致：high 3（公用/专用防火墙关闭、UAC 管理员提权无提示）、medium 2、low 1（RunAsPPL=0）；未配置 Defender 排除项 |

实测误报修复记录：

1. 合法 `PowerShell.exe`、`IEDIAGCMD.EXE` 的 App Paths 可执行路径包含 `powershell`/`cmd.exe` 子串，首版误判 `critical` → 改为只检查拆分后的额外参数。
2. `360se6.exe` HKLM 指向 `C:\Users\Lenovo\AppData\Roaming\360se6\...`、HKCU 同目标重复注册，首版分别误判 high → 调整为 HKLM 非受保护名指用户目录记 `low`，HKCU 与 HKLM 同目标判正常。
3. 11 个无默认值的 App Paths 子键（仅含 `Path`/`DropTarget`/`BlockOnTSNonInstallMode`/`UseURL` 标志）首版误判 `invalid` → 改为 `none` 正常，`invalid_count` 归零。

## 6. 测试

新增 `tests/test_wmi_path_075.py`（8 项）：

- WMI 内置 SCM 正常；过滤器/命令行消费者/脚本消费者/日志/SMTP/未知消费者/绑定/孤立绑定/无效记录分级；
- WMI 枚举器 JSON 单元素数组折叠解析、normalize、audit 汇总与截断、PowerShell 失败返回 `ok=False`；
- PATH 系统/用户规则、环境变量 ComSpec/SystemRoot/PATHEXT/PSModulePath；
- App Paths 真误报回归（PowerShell/IEDIAG、360 浏览器 HKLM/HKCU 同目标、HKCU 覆盖 HKLM、HKCU 受保护名、无默认值子键）；
- PATH 巡检汇总、重复低风险、真实枚举；
- Defender 排除项 Paths/Extensions/Processes 分级与建议；
- API/CLI/白名单/UI 控件与调用接入。

回归结果：**167 passed in 25.17s**（22 个后端+UI 测试文件）；`py_compile` 与 `node --check dreamav/gui_web/webui/app.js` 通过。

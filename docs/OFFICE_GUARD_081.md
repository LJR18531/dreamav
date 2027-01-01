# Office 宏安全设置 / 受信任位置 / 加载项只读巡检（office_guard）

## 背景

Office 宏与加载项是常见的初始访问与持久化入口：启用所有宏不提示（`VBAWarnings=1`）、
把宏所在目录加入受信任位置、或注册随 Office 启动自动加载的 COM/VBA 加载项，都会让
恶意文档/模块在打开 Office 或文档时无提示执行。本模块只读盘点这些配置，不修改任何设置。

## 覆盖范围与只读保证

- Office 版本：16.0 / 15.0 / 14.0 / 12.0；应用：Word / Excel / PowerPoint / Outlook /
  Access / Publisher / Visio / MS Project。
- `HKLM` 与 `HKCU` 下的 `Microsoft\Office\<ver>\<App>\Security` 设置
  （`VBAWarnings` / `AccessVBOM` / `BlockContentExecutionFromInternet`）与
  `Policies\Microsoft\Office\<ver>\<App>\Security`。
- `Trusted Locations` 与组策略受信任位置（每个 Location 子键的 `Path` /
  `AllowSubfolders` / `AllowNetworkLocations`）。
- COM 加载项 `Office\<App>\Addins\<ProgID>`（HKLM/HKCU/WOW6432Node），经 `CLSID` 或
  `CurVer` **子键**与 64/32 位注册表视图解析到 `InprocServer32` / `LocalServer32`；
  同时兼容 `ProgID` 本身是 `{GUID}` 或 Addins 键自带 `CLSID` 值的情形。
- 用户 Office 启动目录（`%APPDATA%\Microsoft\Word\STARTUP`、`Excel\XLSTART`、
  `PowerPoint\STARTUP`、`AddIns`）中的 VBA 加载项文件（`.xlam/.dotm/.xlsm/.ppam/.pptm/.xla/.dot/.docm`）。

**只读**：不修改注册表或 Office 设置、不注册/卸载加载项、不执行宏、不加载 DLL、不联网。

## 判定规则

| 项目 | 条件 | 严重度 |
|---|---|---|
| 宏设置 | `VBAWarnings=1`（启用所有宏不提示） | high |
| 宏设置 | `VBAWarnings=2/3/4`（禁用宏/仅数字签名宏） | none |
| 宏设置 | `VBAWarnings` 为 0 或非 1..4 | low |
| 宏设置 | `AccessVBOM=1`（允许程序化访问 VBA 工程） | medium |
| 宏设置 | `BlockContentExecutionFromInternet=0` | medium |
| 受信任位置 | 网络/UNC/URL | high |
| 受信任位置 | 暂存/公共可写目录（Temp/Downloads/Users\Public） | high |
| 受信任位置 | 磁盘根/系统根/用户根等宽泛目录 | high |
| 受信任位置 | 用户可写目录且允许子目录 | high |
| 受信任位置 | 其他用户可写目录 | medium |
| 受信任位置 | Office 默认用户可信目录（Templates/Startup/XLSTART/Addins） | low |
| 受信任位置 | 程序目录（Program Files Office 模板） | none |
| 受信任位置 | 路径为空 | invalid |
| COM 加载项 | 自动加载 + 用户可写目录 DLL/EXE | high |
| COM 加载项 | 自动加载 + 暂存目录 | high |
| COM 加载项 | 自动加载 + UNC/远程或脚本宿主 | critical |
| COM 加载项 | 程序目录自动加载 / 未启用自动加载 | none |
| COM 加载项 | 解析不到服务器路径 / 文件不存在 | invalid |
| VBA 加载项文件 | 用户启动目录 | medium |
| VBA 加载项文件 | 暂存/远程目录 | high |

`LoadBehavior` 的启动加载位为 `(value & 3) == 3`（如 3/7/11）。

## 接口

- 模块：`dreamav/scan/office_guard.py`
  - `analyze_office_setting(record)` / `analyze_trusted_location(record)` /
    `analyze_office_addin(record)` / `analyze_office_record(record)`
  - `enumerate_office_records()` / `audit_office_settings(records=None, limit=200, include_clean=False)`
  - `_resolve_addin_server(prog_id)`（只读 ProgID→CLSID→服务器路径解析）
- Web API：`office_audit(limit=200, include_clean=False)`（`server.py` `_ALLOWED`）
- CLI：`dreamav office-audit [--limit N] [--all] [--json]`
- UI：`#hardening-more-audit` 内「Office 宏与加载项」只读块（`#office-audit-*`，
  `renderOfficeAudit/loadOfficeAudit`，事件 `#office-audit-refresh`）

## 本机只读实测（2027-01-01）

- 共检查 27 项（宏设置 2 / 受信任位置 13 / 加载项 12），风险 2 项，失效 9 项，正常 9 项。
- 风险 2 项均为 high：`Baidu Netdisk Excel Addin`、`Baidu Netdisk PPT Addin`，
  `LoadBehavior=3` 且 `YunOfficeAddin64.dll` 位于
  `C:\Users\Lenovo\AppData\Roaming\baidu\BaiduNetdisk\`（用户可写目录，随 Office 启动自动加载）。
- 失效 9 项：未解析到 COM 服务器路径的孤立/未注册加载项（如 `MSOfficePLUS`、OneNote 链接笔记等）。
- low：Word `VBAWarnings=0`（非标准值）与 Office 默认用户可信目录（Templates / Startup / XLSTART / Addins）。

## 测试

- `tests/test_office_guard_081.py`：**21 passed**（宏设置/受信任位置/加载项离线判定、
  VBAWarnings 官方取值映射、加载项与受信任位置分级、聚合排序与 limit、Windows 实机枚举）。
- 与 cert 及全部 UI 静态契约回归联合：**77 passed**。
- `py_compile`（office_guard.py / api.py / server.py / cli/__main__.py）与 `node --check app.js` 通过；
  实机 `office-audit` 退出码 0。

## 边界

- 只读注册表与用户目录，不读取文档内容、不解析宏代码、不执行宏。
- 仅枚举标准 Office 注册表位置；不含 ClickOnce/商店版 Office 的特殊存放路径。
- 未解析到服务器路径的加载项标记为 `invalid`（失效/损坏），不计入风险等级。
- 企业统一部署的宏设置/受信任位置/加载项需结合环境确认是否为管理员策略。

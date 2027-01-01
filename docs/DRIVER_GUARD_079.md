# 驱动服务只读巡检（0.79.0）

## 目标

新增 Windows 内核/文件系统/识别器驱动服务配置巡检，补齐驱动层启动配置的只读可见性：

- 只读读取 `HKLM\SYSTEM\CurrentControlSet\Services` 下 `Type` 为 `1`（内核驱动）、`2`（文件系统驱动）、`8`（文件系统识别器驱动）的服务项。
- 解析 `ImagePath`、`Start`、`DisplayName`，检查驱动映像文件是否存在。
- 不加载/卸载驱动、不启动/停止服务、不调用 SCM 修改服务配置、不修改注册表、不联网，不触发安全桌面。

## 判定规则

- `ImagePath` 位于临时/下载/公共可写目录（`Temp`、`Downloads`、`Users\Public` 等）：
  - 文件存在 → `critical`（`driver_temp_image`）
  - 文件不存在 → `medium`（`driver_stale_temp_path`，残留服务项可被低权限用户预置同名驱动）
- `ImagePath` 位于用户可写目录（`AppData` 等）：
  - 文件存在 → `high`（`driver_user_writable_image`）
  - 文件不存在 → `medium`（`driver_stale_user_path`）
- UNC/远程路径或 URL → `high`（`remote_driver_image`）
- 脚本宿主/服务宿主（`cmd.exe`、`powershell`、`wscript`、`rundll32`、`svchost` 等）→ `high`（`script_driver_image`）
- 带命令行启动参数 → `high`（`driver_command_arguments`）
- 非系统目录/非 `Program Files`/非 `ProgramData` 的自定义路径且文件存在 → `medium`（`driver_nonstandard_path`）
- 系统/受信任路径但文件缺失 → `low`（`driver_image_missing`，残留失效，不计风险）
- 未限定路径（如裸 `foo.sys`）→ `low`（`unqualified_driver_path`）
- `Start=4` 已禁用且无其他问题 → `low`（`disabled_driver_service`，仅记录）
- 空 `ImagePath`/未知 `Type`/空名称 → `invalid`（不计风险）
- 13 个 Windows 内置、未显式写 `ImagePath` 的驱动（`Beep`、`CimFS`、`exfat`、`fastfat`、`Fs_Rec`、`Msfs`、`MsRpc`、`Npfs`、`Ntfs`、`Null`、`ReFS`、`ReFSv1`、`Wof`）判为正常，避免误报。

`ImagePath` 规范化支持引号、`\??\`、`\\?\`、`\SystemRoot\`、`System32\`/`SysWOW64\`、环境变量展开与远程路径识别。

## 接口

- 模块：`dreamav/scan/driver_guard.py`
  - `normalize_driver_path(raw)`
  - `analyze_driver_service(record)`
  - `analyze_driver_record(record)`
  - `enumerate_driver_services()`
  - `audit_driver_services(records=None, *, limit=200, include_clean=False, include_low=True)`
- Web API：`driver_audit(limit=200, include_clean=False)`，已加入 `server.py` 的 `_ALLOWED` 白名单。
- CLI：`dreamav driver-audit [--limit N] [--all] [--json]`
- WebUI：`#hardening-more-audit` 新增「驱动服务」只读块（`#driver-audit-badge`、`#driver-audit-refresh`、`#driver-audit-summary`、`#driver-audit-list`），不新增 CSS、保留全部既有控件 ID/事件。

## 本机只读实测（2027-01-01）

- 共检查 **504** 项（内核驱动 448 / 文件系统驱动 55 / 识别器驱动 1）。
- 风险 **4** 项（全部 medium）：
  - `cpuz159`：`\??\C:\WINDOWS\temp\cpuz159\cpuz159_x64.sys`（文件不存在残留，medium）
  - `FEsDrv`：`C:\Users\Lenovo\AppData\Local\Temp\FEs225dpP.sys`（文件不存在残留，medium）
  - `KswordARK`：`\??\E:\le\0Safe\Ksword\KswordARK.sys`（存在，非系统/非 Program Files 自定义路径，medium）
  - `ThrottleStop`：`C:\Users\Lenovo\AppData\Local\Temp\ThrottleStop.sys`（文件不存在残留，medium）
- 失效 **0** 项；正常 **490** 项；低危 **10** 项（已禁用或引用文件缺失的系统/旧驱动服务，仅记录）。
- 全程只读，未加载/卸载驱动、未启停服务、未修改注册表，未启动 GUI/Guard/驱动，不触发安全桌面。

## 验证

- `tests/test_driver_guard_079.py`：4 项通过。
- 联合回归见 0.79.0 CHANGELOG 记录。

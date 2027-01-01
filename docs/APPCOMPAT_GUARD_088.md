# 应用兼容性垫片与兼容层只读巡检（0.88.0）

对应模块：`dreamav/scan/appcompat_guard.py`
测试：`tests/test_appcompat_guard_088.py`
入口：CLI `dreamav appcompat-audit [--limit N] [--all] [--json]`、Web API `appcompat_audit`、
UI「更多只读巡检 → 应用兼容性垫片」（`#ac-audit-*`）。

## 覆盖内容与分级

只读枚举 `HKLM/HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags`（64/32 位视图去重）：

### 1. `InstalledSDB\<GUID>`（应用兼容性数据库）
- 读取 `DatabasePath`、`DatabaseType`、`DatabaseDescription`、`DatabaseInstallTimeStamp`。
- 暂存/下载/公共目录 `critical`；UNC/远程/URL、用户可写目录 `high`；非系统目录/ProgramData `low`；
  缺失且无其他风险标记 `invalid`（缺失但已有风险标记时保留风险等级）；`DatabasePath` 为空 `invalid`。
- 系统目录（如 `C:\Windows\AppPatch\CustomSDB`）内数据库判正常。

### 2. `Custom\<exe>`（把数据库应用到程序）
- 值名形如 `{GUID}.sdb`，解析 GUID 并映射到 InstalledSDB 的 `DatabasePath`。
- HKCU 自定义垫片（非管理员可写入、非常见默认配置）：至少 `medium`；目标为敏感系统/安全程序
  （`lsass.exe`/`winlogon.exe`/`explorer.exe`/`cmd.exe`/`powershell.exe`/`msmpeng.exe` 等按程序名匹配）
  `high`；引用数据库未注册 `medium`；数据库文件缺失 `medium`；数据库位于用户可写/暂存/远程
  `high`/`critical`。
- HKLM 系统级垫片：引用已注册且位于系统目录的数据库判正常；敏感系统程序目标 `medium`；
  未知/缺失数据库 `low`；数据库位于用户可写/暂存/远程 `high`/`critical`。

### 3. `Layers\<exe 路径>`（兼容性层设置）
- 解析层标志（`RUNASADMIN`、`HIGHDPIAWARE` 等）。
- 远程/URL 目标 `medium`；为可自动提权的系统程序（`fodhelper.exe`、`computerdefaults.exe`、
  `sdclt.exe`、`eventvwr.exe`、`slui.exe` 等）启用 `RUNASADMIN` `medium`（可能用于 UAC 绕过）。
- 暂存/用户可写目录目标只记 `low`（多数是用户手动设置的"以管理员身份运行"或 DPI 兼容选项，供确认，
  不计入风险）；受信任目录的普通兼容层设置（含 `RUNASADMIN`）判正常；目标程序不存在 `invalid`（残留配置）。

## 低误报说明
- 本机实测中用户此前为下载工具/调试器设置的 "以管理员身份运行"（RUNASADMIN）兼容层不会被标为风险，
  仅在目标不存在时归为失效/残留；
- 企业/系统垫片（IIS Express、AsusDialService、系统数据库）不误报；
- 认证与输出不包含数据库二进制内容。

## 只读保证
不修改注册表/文件、不加载 SDB 数据库、不执行任何程序、不联网；单条记录异常仅计入 `skipped_count`。

## 实机只读结果（本机）
`dreamav appcompat-audit --all` / `--all --json` 退出码 0：
- 共 20 项：InstalledSDB 3（均在 `C:\Windows\AppPatch\CustomSDB`）、Custom 垫片引用 6（IIS Express ×2、
  AsusDialService、PATCHSDB 测试项等，均引用已注册系统数据库）、Layers 11；
- 风险 0 项、失效 8 项（已卸载/已删除程序的残留兼容层设置）、低危 1 项（用户目录内调试器的
  RUNASADMIN 兼容层，文件存在）、正常 11 项。

## 验证
- 新增 `tests/test_appcompat_guard_088.py` **8 passed**（数据库位置分级、HKCU/HKLM 垫片、敏感程序目标、
  未知/缺失数据库、兼容层用户偏好零误报、自动提权程序 RUNASADMIN、审计计数/limit、真实枚举一致性、
  API/CLI/UI 接线）。
- 与 `test_logon_autostart_guard_088.py`、`test_ps_guard_087.py`、`test_credential_guard_082.py`、
  `test_remote_access_guard_081.py`、`test_native_messaging_guard_081.py`、`test_com_firewall_078.py`、
  `test_dns_route_076.py`、`test_ui_ux_051.py`、`test_ui_features_055.py` 联合回归 **84 passed**。
- `py_compile`、`node --check app.js` 通过。

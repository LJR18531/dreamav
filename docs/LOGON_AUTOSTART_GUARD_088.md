# 登录阶段自动执行点只读巡检（0.88.0）

对应模块：`dreamav/scan/logon_autostart_guard.py`
测试：`tests/test_logon_autostart_guard_088.py`
入口：CLI `dreamav logon-autostart-audit [--limit N] [--all] [--json]`、Web API `logon_autostart_audit`、
UI「更多只读巡检 → 登录自动执行点」（`#la-audit-*`）。

## 巡检范围与分级

### 1. Active Setup StubPath
- 枚举 `HKLM/HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components\*\StubPath`，覆盖 64/32 位
  注册表视图（同一 GUID 的不同 StubPath 分别审计，相同项合并 `views`）；HKCU 记录附带 HKLM 同名
  GUID 的 StubPath 用于比对。
- 非路径占位值（如系统内置的 `U`、`/UserInstall`）判为正常，不产生噪声。
- 目标位置/命令分级：
  - 临时/下载/公共目录 `critical`；远程 UNC/URL、用户可写目录、隐藏命令或用户可写脚本参数 `high`；
  - 脚本文件（.bat/.cmd/.ps1/.vbs/.js/.wsf/.hta）在用户可写/暂存目录 `high`，其他目录 `medium`；
  - 脚本宿主/命令解释器（PowerShell/Pwsh/WScript/MSHTA/cmd /c 等）带编码/下载执行标识 `critical`，
    远端参数 `critical`（host）/`high`（cmd /c），无危险参数 `medium`；
  - `rundll32/regsvr32`：加载系统/Program Files 模块按正常处理（如 Windows 内置 `mscories.dll,Install`），
    加载用户可写模块 `high`、暂存/远程 `critical`、非标准目录 `medium`；
  - 非系统/非 Program Files 目录或 ProgramData 目标 `low`（供核实）；未限定路径命令 `low`；
  - 目标缺失且无其他风险标记 `invalid`（失效/残留）；缺失但已有风险标记时保留风险等级并注明。
- HKCU 覆盖/新增：与 HKLM 一致判正常；HKLM 无对应项或值不同，非高风险时 `medium`（登录时以当前用户
  权限执行，非管理员即可写入），已有高风险保持高档。

### 2. 屏幕保护程序 SCRNSAVE.EXE
- 读取 `HKCU\Control Panel\Desktop\SCRNSAVE.EXE` 与
  `HKLM\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop\SCRNSAVE.EXE`。
- 暂存/公共目录 `critical`；用户可写、远程、脚本宿主+编码命令 `high`；非 .scr 扩展名在受信任目录
  `low`/其他目录 `medium`；脚本文件按目录 `medium/high`；缺失目标 `invalid`；受信任目录 .scr 正常
  （当前未启用屏保时注明"配置保留"）。

### 3. 组策略登录/启动脚本
- 目录：`System32\GroupPolicy\{Machine,User}\Scripts\{Startup,Shutdown,Logon,Logoff}` 与
  `System32\GroupPolicyUsers\*\User\Scripts\{Logon,Logoff}`（最多 64 个 SID、每目录 200 个文件、3 层）。
- 解析 `scripts.ini` / `psscripts.ini` 的 `NCmdLine` / `NParameters` 引用：
  - HTTP(S)/FTP `high`；UNC `medium`（域 NETLOGON 登录脚本常见，提示确认）；暂存 `critical`；
    用户可写 `high`；参数含 `-enc/-EncodedCommand/DownloadString/IEX` `high`，隐藏窗口 `medium`；
    引用缺失 `low`；位于组策略目录内由文件扫描覆盖。
- 扫描目录内脚本文件（上限 256 KB，UTF-16/UTF-8 解码）：
  - `.ps1` 复用 `ps_guard.scan_profile_text` 高置信指标（AMSI、Defender 篡改、LSASS 转储、下载执行
    调用链、`-EncodedCommand`、Reflection.Assembly、超长 Base64）；
  - `.bat/.cmd/.vbs/.js/.wsf/.hta` 使用高置信指标：编码 PowerShell、mshta 远程、下载对象/CDN 与 URL
    （支持跨行，如 VBScript `MSXML2.ServerXMLHTTP` 先建对象再 `Open URL`）、Defender 排除/停服务、
    卷影副本/备份删除、持久化命令、创建管理员账户、AMSI/凭据窃取标识、超长 Base64；
  - 普通脚本与含 URL 的说明性脚本不误报；`.exe` 仅提示 `low` 不解析内容；缺失/超限/不可读 `invalid`。
- 所有输出仅记录命中的指标名与行号，不回显脚本原文。

## 只读保证
不修改注册表与文件、不执行任何命令或脚本、不加载 DLL、不联网；单条记录异常仅计入 `skipped_count`，
不影响整体巡检。

## 实机只读结果（本机）
`dreamav logon-autostart-audit --all` / `--all --json` 退出码 0：
- 共 11 项：Active Setup 10（Windows 内置 6、Chrome/Edge 安装器 3、WOW64 视图项 1）、屏幕保护程序 1
  （`C:\Windows\System32\ssText3d.scr`）、组策略脚本 0；
- 风险 0 项、失效 0 项、正常 11 项（占位值 `U`/`/UserInstall` 与 `rundll32` 加载 System32 DLL 均未误报）。

## 验证
- 新增 `tests/test_logon_autostart_guard_088.py` **11 passed**（Active Setup 各风险等级与 HKCU 覆盖、
  屏保规则、批处理/VBScript 高置信指标、脚本文件/超限/缺失/不回显原文、组策略引用、审计计数与
  limit、真实枚举一致性、API/CLI/UI 接线）。
- 与 `test_ps_guard_087.py`、`test_credential_guard_082.py`、`test_remote_access_guard_081.py`、
  `test_native_messaging_guard_081.py`、`test_com_firewall_078.py`、`test_dns_route_076.py`、
  `test_ui_ux_051.py`、`test_ui_features_055.py` 联合回归 **76 passed**。
- `py_compile` 与 `node --check app.js` 通过。

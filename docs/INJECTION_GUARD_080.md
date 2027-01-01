# 注入与崩溃调试配置只读巡检（0.80.0）

## 目标

新增进程注入与崩溃调试配置面只读巡检，补齐持久化/注入链路中的配置可见性：

- `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls`：会被加载到调用 CreateProcess 系列 API 的进程中的 DLL；
- `AeDebug`（HKLM 64 位、HKLM 32 位视图、HKCU）：进程崩溃时自动启动的调试器；
- `WER LocalDumps`（HKLM 64/32 位视图的全局键与按映像子键）：Windows 错误报告本地崩溃转储配置；
- `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute`：系统启动阶段执行的原生程序。

全程只读注册表并检查路径/文件状态，不修改注册表、不加载 DLL、不执行调试器、不触发崩溃转储、不联网，不启动 GUI/Guard/驱动，不触发安全桌面。

## 判定规则

### AppCertDlls

- 临时/下载/公共可写目录：文件存在 `critical`、不存在 `medium`（可被预置同名 DLL）
- 用户可写目录：文件存在 `critical`、不存在 `medium`
- UNC/远程/URL 路径、脚本宿主/命令解释器：`high`
- 非系统/非 Program Files/非 ProgramData 自定义目录：存在 `medium`、不存在 `medium`
- 受信任目录：`low`（非默认配置或文件缺失，仅记录）
- 未限定文件名：`low`；非 `.dll` 条目：`medium`
- 未配置视为正常；配置值为空判为 `invalid`

### AeDebug

- 未配置视为正常；受信任目录中的 `vsjitdebugger.exe`/`windbg.exe`/`cdb.exe`/`ntsd.exe`/`kd.exe` 等默认调试器视为正常
- 临时/公共目录：文件存在 `critical`、不存在 `medium`
- 用户可写目录：文件存在 `high`、不存在 `medium`
- UNC/远程/URL 路径、脚本宿主/命令解释器：`high`
- 非受信任自定义目录且存在：`medium`；不存在：`low`
- 受信任目录中的自定义调试器：`low`；文件缺失：`low`
- 空 Debugger 配置判为 `invalid`

### WER LocalDumps

- 未配置视为正常
- 全局配置的转储目录：临时/公共目录或用户可写目录 `high`、UNC/远程 `high`、非受信任自定义目录 `medium`、受信任非标准目录/缺失 `low`、标准 `Windows\WER` / `Minidump` / `ProgramData\Microsoft\Windows\WER` 目录正常；当前用户标准 `%LOCALAPPDATA%\CrashDumps` 为 `low`
- 只设置 `DumpType`/`DumpCount` 而未指定 `DumpFolder`：`low`
- 按映像（子键）配置：第三方程序为自身映像配置转储属于常见行为，普通应用写入桌面/AppData 等用户目录不报警；仅针对系统/高权限进程（`lsass.exe`、`winlogon.exe`、`services.exe`、`svchost.exe`、`explorer.exe` 等）按全局规则告警；普通应用写入公共/临时目录给出 `low` 提示
- UNC/远程路径对全局与按映像配置均判 `high`

### BootExecute

- `autocheck autochk ...` 视为 Windows 默认自动磁盘检查，正常
- 临时/公共目录：文件存在 `critical`、不存在 `medium`
- 用户可写目录：文件存在 `critical`、不存在 `medium`
- UNC/远程/URL、脚本宿主/命令解释器：`high`
- 非受信任自定义目录：存在 `medium`、不存在 `low`
- 受信任目录中的非默认原生程序/文件缺失：`low`
- 未限定文件名：`low`；空条目判为 `invalid`

## 现有功能增强

- `dreamav/scan/categories.py` 的启动项范围新增 `_aedebug_paths()` 与 `_bootexecute_paths()`：全盘/自定义扫描的「启动项」现在也会解析 AeDebug 调试器可执行文件和非默认 BootExecute 原生程序，扫描范围说明同步补充 `AeDebug`、`BootExecute`。
- 本机只读执行 `resolve("autostart")` 返回 28 个已存在且去重路径，其中包含 `C:\WINDOWS\system32\vsjitdebugger.exe`；默认 `autocheck autochk *` 不产生额外扫描路径。

## 接口

- 模块：`dreamav/scan/injection_guard.py`
  - `analyze_appcert_dll(record)`、`analyze_aedebug(record)`、`analyze_wer_localdump(record)`、`analyze_boot_execute(record)`
  - `analyze_injection_record(record)`、`enumerate_injection_records()`
  - `audit_injection_settings(records=None, *, limit=200, include_clean=False)`
- Web API：`injection_audit(limit=200, include_clean=False)`，已加入 `server.py` `_ALLOWED` 白名单
- CLI：`dreamav injection-audit [--limit N] [--all] [--json]`
- WebUI：`#hardening-more-audit` 新增「注入与调试配置」只读块（`#injection-audit-badge`/`#injection-audit-refresh`/`#injection-audit-summary`/`#injection-audit-list`），不新增 CSS、保留全部既有控件 ID/事件

## 本机只读实测（2027-01-01）

- 共检查 **37** 项：风险 **0** 项，失效 **0** 项，正常 **35** 项，低危 **2** 项。
- AppCertDlls 未配置（正常）；AeDebug 64/32 位均指向受信任的 `C:\WINDOWS\system32\vsjitdebugger.exe`（正常），当前用户未配置（正常）；BootExecute 为默认 `autocheck autochk *`（正常）。
- WER LocalDumps 主要是应用程序按映像配置的崩溃转储；两条低危提示：
  - `LocalDumps（64 位） · AliWorkbench.exe`：转储目录位于 `C:\Users\Public\Documents\AliWorkbench\dumps_by_win` 公共目录（`low`）
  - `LocalDumps（64 位） · explorer.exe`：转储目录位于受信任但非标准的 `C:\ProgramData\Comms\BasicService\werdump`（`low`）
- 未修改任何注册表项，未加载 DLL、未启动调试器、未触发崩溃转储。

## 验证

- 新增 `tests/test_injection_guard_080.py` 7 项通过。
- 28 个测试文件联合回归 **223 passed in 57.26s**；`py_compile` 与 `node --check app.js` 通过。

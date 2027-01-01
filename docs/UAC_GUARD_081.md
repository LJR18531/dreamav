# 0.81.0 UAC 提权面与辅助功能程序只读巡检（`uac_guard`）

## 目标
补齐 DreamAV 非 AI 主动防护中此前缺少的一类持久化/提权入口：**UAC 自动提权（`ms-settings` / `shell\runas` / 文件类型命令覆盖）**与**登录界面辅助功能程序替换（`sethc` / `utilman` / `osk` 等粘滞键后门）**。两者都是攻击者无需常驻服务即可获得管理员/登录前执行能力的常见路径，本模块提供只读巡检与风险分级。

## 覆盖范围
1. **UAC / Shell 命令覆盖（`uac_class_override`）**：
   - 15 个 `HKCU\Software\Classes` 高风险目标：`ms-settings`（`shell\open\command`）、`mscfile`（open/runas）、`exefile`（open/runas）、`cmdfile`（open/runas）、`batfile`（open/runas）、`piffile`（open）、`comfile`（open）、`scrfile`（open）、`lnkfile`（open）、`Folder`（open）、`*`（runas）；
   - 1 个 `HKLM\Software\Classes\ms-settings\shell\open\command` 协议命令；
   - 每项读取 `command` 与 `DelegateExecute`，与内置默认命令/HKLM 值对比，检查目标文件是否存在、是否位于用户可写/临时/公共可写/UNC 远程路径、是否脚本宿主或带可疑参数。
2. **辅助功能系统程序（`accessibility_binary`）**：
   - 8 个登录界面可调用的辅助功能程序：`sethc.exe`、`osk.exe`、`utilman.exe`、`magnify.exe`、`narrator.exe`、`AtBroker.exe`、`DisplaySwitch.exe`、`charmap.exe`（位于 `%SystemRoot%\System32`）；
   - 检查文件存在性、Windows catalog 签名校验（`WinVerifyTrust` 间接 `catalog_trusted`）、发布者（`CompanyName`）与 PE 版本 `OriginalFilename` 是否在允许集合内（兼容不同版本/本地化的 `.mui`/重定向文件名）。

## 判定规则
### UAC / Shell 命令覆盖
- 未配置（占位记录 `present=False`）→ `none`；
- `ms-settings` 仅存在 HKCU 覆盖键（即使 command 为空或仅 DelegateExecute）→ `medium`；
- `ms-settings` command 非空 → `high`，叠加命令路径风险可升级 `critical`；
- `DelegateExecute` 与预期不一致（`ms-settings` 预期 `{4ed3a719-cea8-4bd9-910d-e252f997afc2}`，`Folder` 预期 `{11dbb47c-a525-400b-9e80-a54615a090c0}`）→ `high`；
- 命令与默认不一致：
  - 暂存/公共可写目录（Temp/Downloads/Users\Public）且文件存在、UNC/远程路径、用户可写目录且文件存在、脚本宿主或编码/隐藏/下载参数 → `critical`；
  - 非系统非 Program Files 自定义路径且文件不存在 → `medium`；系统/受信任路径但非默认命令 → `medium`；
  - 仅空覆盖键（无 command/delegate）→ `medium`；
  - 命令与默认一致 → `none`；
- 空 ProgID/子键 → `invalid`。

### 辅助功能系统程序
- 文件缺失 → `low`（记录，不当作提权后门）；
- catalog 签名校验失败 → `critical`；
- 发布者非 `Microsoft Corporation` → `high`；
- `OriginalFilename` 不在允许集合（典型：`cmd.exe` 改名覆盖 `sethc.exe`，catalog 按哈希匹配仍可能通过）→ `high`；
- 全部匹配 → `none`；空名称 → `invalid`。

> 说明：本机实验确认仅调用 `catalog_trusted()` 无法识别改名的 `cmd.exe`（按文件哈希仍能命中 catalog），因此必须保留版本 `OriginalFilename` 检查；`DisplaySwitch.exe` 的 `OriginalFilename` 实际为 `DisplaySwitch.exe.mui`，已做大小写归一与白名单兼容修复。

## API / CLI / WebUI
- **API**：`api.py` 新增只读 `uac_audit(limit=200, include_clean=False)` → `uac_guard.audit_uac_hijacks()`；`server.py` `_ALLOWED` 白名单加入 `"uac_audit"`。
- **CLI**：`dreamav uac-audit [--limit N] [--all] [--json]`（`cmd_uac_audit`），文本输出检查总数、Shell 覆盖数、辅助功能程序数、风险/失效/正常数与逐项明细。
- **WebUI**：`#hardening-more-audit` 新增「UAC 提权与辅助功能」只读块（`#uac-audit-badge` / `#uac-audit-refresh` / `#uac-audit-summary` / `#uac-audit-list`），`app.js` 新增 `renderUacAudit/loadUacAudit` 与 `#uac-audit-refresh` 绑定，复用 `.guard-item`/`.guard-tag`/`.startup-badge`/`.panel-note` 既有样式，不新增 CSS、保留全部既有控件 ID/事件。
- 只读保证：不修改注册表、不替换/删除文件、不执行命令、不启停服务、不联网。

## 本机只读实测（2027-01-01）
- `python -m dreamav.cli uac-audit`：共检查 24 项（Shell 命令覆盖 16 项 / 辅助功能程序 8 个），风险 0 项，失效 0 项，正常 24 项，退出码 0。
- 8 个辅助功能程序均存在、catalog 校验通过、发布者 `Microsoft Corporation`、`OriginalFilename` 匹配（`sethc.exe.mui`、`osk.exe.mui`、`utilman2.exe.mui`、`ScreenMagnifier.exe.mui`、`SR.exe.mui`、`ATBroker.exe`、`DisplaySwitch.exe.mui`、`charmap.exe.mui`）。
- 15 个 HKCU 高风险命令键均不存在；HKLM `ms-settings\shell\open\command` 仅默认 `DelegateExecute={4ed3a719-cea8-4bd9-910d-e252f997afc2}`，判正常。
- 未修改任何注册表/文件/服务/驱动，未启动 GUI/Guard 驱动，未触发安全桌面。

## 验证
- 新增 `tests/test_uac_guard_081.py` 5 项通过（命令覆盖全部规则分支、辅助功能程序各风险分支、聚合计数/过滤/截断、实机只读枚举、API/CLI/UI 接线）。
- 29 个测试文件联合回归 **228 passed in 50.68s**。
- `py_compile`（`uac_guard.py`、`api.py`、`server.py`、`cli/__main__.py`）与 `node --check dreamav/gui_web/webui/app.js` 通过。
- 版本 `0.80.0 → 0.81.0`；`dist/` 未重新打包。

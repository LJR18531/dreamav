# 0.78.0 Shell 扩展/BHO 劫持巡检、SMB 共享暴露巡检与 Winsock NSP 留痕

## 1. 本次目标

继续完善 DreamAV 非 AI 核心模块：新增两个只读防护项目（Shell 扩展/BHO/COM 劫持巡检、SMB 共享暴露与安全设置巡检），并补强既有网络配置巡检与变更留痕（Winsock 命名空间提供程序 NSP），同步逻辑、CLI、Web API、Web UI、测试、版本文档。

安全边界：全程只读查询注册表、SMB 共享配置与本地文件是否存在；**不修改任何共享/ACL/注册表/代理/DNS/hosts 设置，不加载 DLL、不执行命令、不连接远端共享、不发送网络探测请求；不启动 GUI/Guard 服务/驱动，不触发安全桌面。**

## 2. 新增防护项目一：Shell 扩展与 BHO/COM 劫持巡检

文件：`dreamav/scan/shellex_guard.py`

### 覆盖范围

- 资源管理器处理器：`ContextMenuHandlers`、`PropertySheetHandlers`、`DragDropHandlers`、`CopyHookHandlers`，覆盖 `*`、`Directory`、`Directory\Background`、`Folder`、`AllFilesystemObjects`、`Drive`、`LibraryFolder`，同时枚举 HKLM（含 WOW6432Node）与 HKCU。
- 特殊持久化项：`Explorer\ShellExecuteHooks`、`Explorer\ShellIconOverlayIdentifiers`、`Explorer\Browser Helper Objects`（BHO）。
- CLSID 解析：`InprocServer32` / `LocalServer32`（HKLM 64 位、HKLM WOW6432Node、HKCU），按 `(kind, clsid)` 聚合同一 CLSID 的多个注册位置并保留 `registrations`；风险行再按目标 DLL 合并（`clsid_count`、`related`），避免同一网盘/WPS 组件的多个 CLSID 刷屏。

### 定级规则

| 情况 | 级别 | issue |
| --- | --- | --- |
| 暂存目录（Temp / Downloads / Users\Public） | critical | `staging_shellex_dll` |
| UNC / 远程 / URL 路径 | high | `remote_shellex_dll` |
| 用户可写目录（AppData 等） | medium | `user_writable_shellex_dll` |
| ShellExecuteHooks 位于用户可写/暂存目录 | critical | `user_writable_shell_execute_hook` |
| ShellExecuteHooks 位于非系统、非用户可写目录 | high | `non_system_shell_execute_hook` |
| 同一 CLSID 同时有 HKCU 与 HKLM 注册且指向不同 DLL | high | `hkcu_clsid_override` |
| 未限定路径（无可执行目录） | low | `unqualified_shellex_path` |
| CLSID 非法 / 未解析到 COM 服务器 / 目标文件不存在 | invalid（不计风险） | `invalid_clsid` / `missing_shellex_dll` |
| 系统目录或 Program Files 已安装组件 | none | — |

### API

`extract_clsid()`、`normalize_shellex_path()`、`analyze_shellex_record()`、`enumerate_shellex_records()`、`audit_shellex(records=None, limit=200, include_clean=False, include_low=True)`。

### 本机只读实测（2027-01-01）

- 共 59 项（处理程序/钩子 46 / ShellExecuteHooks 与 BHO 13），风险 7 项、失效 2 项、正常 50 项。
- high 2：`qkdesktopshellext`、`QuarkAI.ContextMenu`（均为 HKCU 覆盖 HKLM 指向不同 DLL，属合法软件不同版本更新路径，提示用户确认）。
- medium 5：WPS `qingnse64.dll`（3 CLSID）、百度网盘 `YunShellExtV164.dll`（8 CLSID）、WPS `kwpsshellext64.dll`（3 CLSID）、豆包 `pip_remote.dll`（1 CLSID）、WPS `qingshellext64.dll`（1 CLSID），均位于用户可写目录。
- invalid 2：`XunleiBHO`、`cloudmusic`（CLSID 无 COM 服务器注册，残留失效项）。

## 3. 新增防护项目二：SMB 共享暴露与安全设置巡检

文件：`dreamav/scan/smb_guard.py`

### 数据来源

- 共享：系统自带 `Get-SmbShare` 与 `Get-SmbShareAccess`（只读；PowerShell 以 UTF-8 JSON 返回，单共享 ACL 失败记录 `acl_error` 不影响其他共享）。
- 设置：只读注册表
  - `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`：`RequireSecuritySignature`、`EnableSecuritySignature`、`RestrictNullSessAccess`、`NullSessionPipes`、`NullSessionShares`；
  - `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`：`AllowInsecureGuestAuth`、`RequireSecuritySignature`、`EnablePlainTextPassword`、`EnableSecuritySignature`；
  - `HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation`：`AllowInsecureGuestAuth`；
  - `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`：`LimitBlankPasswordUse`、`LmCompatibilityLevel`、`NoLmHash`、`RestrictAnonymousSAM`。

### 共享定级规则

| 情况 | 级别 | issue |
| --- | --- | --- |
| 自定义共享暴露磁盘根目录（如 `C:\`） | high | `share_exposes_drive` |
| 自定义共享覆盖 Windows 系统目录 | high | `share_exposes_system` |
| 自定义共享暴露用户配置根目录（如 `C:\Users`） | high | `share_exposes_user_profiles` |
| 自定义共享位于具体用户配置目录 | medium | `share_exposes_user_profile` |
| 共享路径为 UNC / 远程 / URL | high | `share_remote_path` |
| Guest / Anonymous Allow 完全控制或更改 | high | `share_anonymous_write` |
| Guest / Anonymous Allow 只读 | medium | `share_anonymous_read` |
| Everyone Allow 完全控制或更改 | medium | `share_everyone_write` |
| Everyone Allow 只读 | low | `share_everyone_read` |
| ACL 读取失败（自定义共享） | low | `share_acl_unavailable` |
| 自定义共享路径为空 / 共享无名称 / 未知类型 | invalid（不计风险） | `empty_share_path` / `empty_smb_share` / `unknown_kind` |

内置管理共享（`Special=true` 或 `ADMIN$`/`IPC$`/`PRINT$`/以 `$` 结尾）跳过路径暴露定级，仅保留 ACL 风险检查；`C:\Users\Public` 视为公共目录不报路径风险。

### 安全设置定级规则

| 范围/设置 | 风险条件 | 级别 |
| --- | --- | --- |
| 服务端 `RequireSecuritySignature` | ≠ 1 或未配置 | medium |
| 服务端 `EnableSecuritySignature` | = 0 | low |
| 服务端 `RestrictNullSessAccess` | = 0 | high |
| 服务端 `NullSessionPipes` | 非空 | medium |
| 服务端 `NullSessionShares` | 非空 | high |
| 客户端 `AllowInsecureGuestAuth` | = 1 | medium |
| 客户端 `RequireSecuritySignature` | ≠ 1 或未配置 | medium |
| 客户端 `EnablePlainTextPassword` | = 1 | high |
| 客户端 `EnableSecuritySignature` | = 0 | low |
| 组策略 `AllowInsecureGuestAuth` | = 1 | medium |
| LSA `LimitBlankPasswordUse` | = 0 | high |
| LSA `LmCompatibilityLevel` | 已配置且 < 3 | medium |
| LSA `NoLmHash` | = 0 | medium |
| LSA `RestrictAnonymousSAM` | = 0 | medium |

### API

`analyze_smb_share()`、`analyze_smb_setting()`、`analyze_smb_record()`、`parse_smb_enumerator_output()`、`enumerate_smb_settings()`、`audit_smb_settings(records=None, limit=200, include_clean=False)`。

### 本机只读实测（2027-01-01）

共 22 项（共享 8 个：自定义 3 / 内置 5；设置 14 项），风险 6 项、失效 0 项、正常 15 项：

- high 1：共享 `Users` 路径 `C:\Users`，`BUILTIN\Administrators` 与 `Everyone` 均为 Full（同时触发用户配置根目录暴露与 Everyone 写权限）。
- medium 5：客户端 `AllowInsecureGuestAuth=1`；客户端 `RequireSecuritySignature=0`；服务端 `RequireSecuritySignature=0`；共享 `DevelopmentFiles`（`C:\ProgramData\DeveloperTools`，Everyone Full）；共享 `工作`（`D:\工作`，`BUILTIN\Administrators` 与 `Everyone` 均为 Full）。
- low 1：服务端 `EnableSecuritySignature=0`。
- 其余共享 `ADMIN$`/`C$`/`D$`/`E$`/`IPC$` 均为内置管理共享；内置共享跳过路径暴露定级，其余设置正常。

> 以上仅为只读告警，未修改任何共享、ACL 或注册表；是否收紧共享请由用户自行决定。

## 4. Winsock 命名空间提供程序（NSP）审计与变更留痕

### `dreamav/scan/net_config_guard.py`

- 新增 `NAMESPACE_CATALOG_KEYS`（`NameSpace_Catalog5\Catalog_Entries` 与 `Catalog_Entries64`）、`KIND_LABELS["nsp"] = "Winsock 命名空间提供程序"`、`analyze_nsp()`。
- 枚举 `LibraryPath`、`DisplayString`、`Enabled`，按规范化 DLL 路径聚合（`catalog`/`catalogs`/`entries`/`display_strings`/`enabled`）。
- 规则与 LSP 对齐：用户可写目录 critical、UNC/远程 high、非系统目录 high、系统目录 DLL 缺失 low、已禁用 none、空路径 invalid、系统目录 DLL 正常 none。
- 网络配置巡检 6 → 11 项（3 系统 LSP + 5 NSP + 系统代理 + 代理环境变量 + WinHTTP）。

### `dreamav/scan/network_change_log.py`

- `build_network_snapshot()` 快照新增 `nsp`（并支持通过 `extras["nsp"]` 离线覆盖）。
- 新增 `_nsp_analysis()`、`_diff_nsp()`，`diff_snapshots()` 记录 `nsp.added`/`nsp.removed`/`nsp.modified`，复用 `analyze_nsp()` 定级（异常项至少 low，正常系统 NSP 变更 low）。
- `match_events_to_changes()` 支持匹配 `NameSpace_Catalog5` 注册表审核事件，并使 LSP 匹配排除 `NameSpace_Catalog5`，避免串匹配。
- **旧基线兼容**：上一版基线没有 `nsp` 键时，首次对比跳过 NSP 差异，不把现有系统 NSP 误报为新增；写回新基线后正常留痕。

### 本机只读实测（2027-01-01）

- 网络配置巡检 11 项，风险 0、失效 0、正常 11：3 个系统 LSP（`mswsock.dll`、`wshqos.dll`、`vsocklib.dll`）+ 5 个系统 NSP（`napinsp.dll`、`mswsock.dll`、`winrnr.dll`、`nlansp_c.dll`、`wshbth.dll`，均位于 `C:\WINDOWS\system32`，32/64 位目录均启用）+ 系统代理未启用 + 代理环境变量未配置 + WinHTTP 直连。
- `net-config-audit --record`：旧基线（缺少 `nsp`）平滑升级，`changed=False`、`changes_count=0`、`history_count=0`；新基线键为 `dns, gateway_arp, hosts, lsp, nrpt, nsp, proxy, routes, winhttp_hash`，`nsp` 含 5 个条目。

## 5. API / CLI / UI 接入

- Web API（`dreamav/gui_web/api.py`）：`WebApi.shellex_audit(limit=200, include_clean=False)`、`WebApi.smb_audit(limit=200, include_clean=False)`；`dreamav/gui_web/server.py` 的 `_ALLOWED` 已加入 `shellex_audit`、`smb_audit`。
- CLI（`dreamav/cli/__main__.py`）：
  - `dreamav shellex-audit [--limit N] [--all] [--json]`
  - `dreamav smb-audit [--limit N] [--all] [--json]`
  - `net-config-audit` / `net-config-history` 帮助更新为包含 Winsock NSP。
- Web UI（`dreamav/gui_web/webui/index.html`、`app.js`）：
  - 在 `#hardening-more-audit` 折叠区新增「Shell 扩展与 BHO 劫持」（`#shellex-audit-badge`/`#shellex-audit-refresh`/`#shellex-audit-summary`/`#shellex-audit-list`）与「SMB 共享与安全设置」（`#smb-audit-badge`/`#smb-audit-refresh`/`#smb-audit-summary`/`#smb-audit-list`）。
  - 新增 `renderShellexAudit/loadShellexAudit/renderSmbAudit/loadSmbAudit` 及按钮事件绑定；同步网络配置/变更记录说明中的 NSP 文案；不新增 CSS，保留全部既有控件 ID/事件与低饱和极简风格。

## 6. 测试与验证

- 新增 `tests/test_shellex_smb_nsp_078.py` 8 项：Shell 扩展规则与聚合、SMB 共享/设置规则、解析与统计计数、NSP 分析与网络巡检、NSP 快照差异/旧基线兼容/事件匹配、API/CLI/UI 接线检查。
- 新测试单独运行：**8 passed in 2.32s**。
- 25 个测试文件联合回归：**196 passed in 59.83s**（0.77 为 188 passed，新增 8 项无回归）。
- `py_compile` 检查全部改动 Python 文件通过；`node --check dreamav/gui_web/webui/app.js` 通过；`dreamav.__version__ == "0.78.0"`。
- 实机只读 CLI 验证：`shellex-audit`、`smb-audit`、`net-config-audit --record` 均退出码 0。
- 未启动 GUI、Guard 服务或驱动，不触发安全桌面；`dist/` 未重新打包。

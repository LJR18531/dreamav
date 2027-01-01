# 0.74.0：网络配置变更留痕与变更者归因（代理 / PAC / Winsock LSP / WinHTTP / DNS / hosts）

## 1. 新防护功能：网络配置变更记录

**模块**：`dreamav/scan/network_change_log.py`

在 0.72 的 `net_config_guard` 只读巡检基础上增加**快照对比 + 持久化历史 + 变更者归因**，不修改任何代理/PAC/LSP/DNS/hosts 设置，只写 DreamAV 自身的历史文件（默认 `data/security/network_config_history.json`）。

### 快照范围
- **系统代理**：`ProxyEnable`、`ProxyServer`、`ProxyOverride`
- **PAC 自动配置**：`AutoConfigURL`、`AutoDetect`
- **Winsock LSP**：32/64 位 `Catalog_Entries` 聚合后的 LSP DLL 列表、目录项、协议名；新增/移除/内容修改分别记录
- **WinHTTP 代理**：`Internet Settings\Connections\WinHttpSettings` 二进制配置的 SHA-256 摘要
- **DNS 服务器配置**：`Tcpip\Parameters\Interfaces\*` 的 `NameServer` / `DhcpNameServer`
- **hosts 文件**：`DataBasePath` 对应 hosts 文件路径、是否存在、大小、SHA-256

### 变更判定与风险
- 每次记录时与上次快照对比，任何字段变化都会生成结构化的 changes（旧值 → 新值、类别、说明）；
- 代理/PAC 变化复用 `net_config_guard.analyze_proxy()` 对**变更后的新配置**重新定级（远程 PAC → high，本机 PAC/外部/SOCKS 代理 → medium，关闭代理/清空 PAC/本机代理 → low 仅留痕）；
- LSP 新增/修改复用 `analyze_lsp()` 对变更后的条目定级（用户可写目录 → critical，远程/非系统 → high 等）；移除 → low；
- DNS、WinHTTP、hosts 变化 → medium（提示确认是否为网络切换/管理员或安全软件操作）；
- 整条变更记录的 `risk_severity` 取所有子变更的最高级别；历史最多保留 200 条，原子写入，损坏文件会提示后重新建立基线。

### 变更者归因（如实记录，不编造）
- 检测到变更时，只读查询 Windows 注册表修改审核事件：
  - **Windows 安全日志 Event ID 4657**（需开启注册表审核）；
  - **Microsoft-Windows-Sysmon/Operational Event ID 13**（安装 Sysmon 并启用注册表事件时）。
- 解析并匹配到对应注册表键/值（兼容 `Internet Settings` 带空格键名、Sysmon `TargetObject`、WinHTTP、LSP `Protocol_Catalog9`、TCP/IP 接口、hosts 路径）后，记录：
  - `changed_by.attributed = true`
  - `accounts`（域\账户）、`processes`（进程路径）、`actors`（含 PID、事件时间、目标键、旧/新值）
  - `display`（如 `CORP\alice（C:\Tools\setproxy.exe）`）、`source`（`security_4657` / `sysmon_13`）、`source_label`
- 未检测到事件或系统未开启审核时：
  - `changed_by.attributed = false`、`display = "未归因"`、`note` 明确说明原因并附开启注册表审核（`auditpol /set /subcategory:"Registry" /success:enable /failure:enable`）或 Sysmon 的建议；
  - 同时单独记录 `observed_by`（本次巡检执行账户），并在 UI/文档中明确它**不是**变更者。
- hosts 文件写入属于文件事件，当前不归因（历史里仍记录变更时间、大小与哈希变化，并说明原因）；DNS/SPN 等若被 DHCP 客户端/服务修改，Windows 审计事件同样适用。

### 公开接口
- `build_network_snapshot(records=None, *, include_system_extras=True, extras=None)`
- `diff_snapshots(prev, curr)`
- `parse_audit_events(xml_text, source)`、`match_events_to_changes(events, changes)`、`summarize_changed_by(events)`
- `collect_registry_audit_events(since, until)`（只读调用 `wevtutil qe`，无权限/未安装时返回空）
- `record_network_snapshot(store_path=None, records=None, *, now=None, lookup_actor=True, extras=None, include_system_extras=True)`：返回 `ok/initialized/changed/changes_count/changes/entry/baseline_at/checked_at/history_count/store/observed_by/note`
- `network_change_history(store_path=None, *, limit=50)`：读取历史（最新在前）

## 2. API / CLI / UI 接入

- **Web API**：
  - `WebApi.network_config_audit(limit=200, include_clean=False, record=False)`：新增 `record` 参数；`record=True` 时在只读巡检后记录快照，结果附带 `change_record`；记录失败不影响巡检结果，`change_record` 独立返回 `ok:false`
  - 新增只读 `WebApi.network_change_history(limit=50)`；`server._ALLOWED` 新增 `network_change_history`
- **CLI**：
  - `dreamav net-config-audit [--limit N] [--all] [--record] [--json]`：`--record` 记录本次快照并对比上次基线，文本/JSON 输出检测到的变更与变更者
  - 新增 `dreamav net-config-history [--limit N] [--json]`：查看变更历史；文本输出时间、摘要、变更者/未归因原因、逐项变更
- **UI**：网络配置区新增“网络配置变更记录”子块：
  - `#netcfg-history-badge`、`#netcfg-history-refresh`、`#netcfg-history-summary`、`#netcfg-history-list`
  - 点击「检查网络配置」现在调用 `network_config_audit(200, false, true)` 记录快照并自动刷新变更记录；历史条目显示严重级别、时间、摘要、逐项旧值→新值、变更者（已归因显示账户+进程+来源；未归因显示原因）、以及“巡检账户（仅执行者，不等同于变更者）”
  - 不新增 CSS，保留既有控件 ID/事件，折叠区默认收起。

## 3. 修复/规避的问题

1. **注册表路径带空格匹配失败**：Security 4657 的 `ObjectName` 中 `Internet Settings` 含空格，最初按 `internetsettings` 匹配导致真实事件无法归因；现统一对目标路径去空格后匹配，并补充带空格测试用例。
2. **`_diff_proxy` 遗留无效条件**：清理了 `("0", ...) is False` 的链式比较死代码，避免后续维护误判。
3. **离线/测试不污染真实历史**：API `record` 默认 `False`，既有 0.72 测试与纯只读巡检调用不受影响；CLI 只有显式 `--record` 或 UI 检查时才写入历史。

## 4. 验证记录

- 新增 `tests/test_network_change_074.py`（7 项）：代理/PAC 变更与定级；LSP 新增/修改/删除和 DNS/WinHTTP/hosts 变更；快照持久化、无变更不重复写、损坏文件恢复；4657 事件归因、字段过滤与不匹配事件不误归因；4657/Sysmon 13 XML 解析；事件匹配过滤；API/CLI/白名单/UI 静态断言。
- 0.74 新测：**7 passed in 14.41s**。
- 联合回归（0.74 + 0.73 + 0.72 + 0.71 + 0.70 + 0.69 + 0.68，共 14 个后端测试文件）：**125 passed in 37.55s**。
- UI 静态回归（7 个文件）：**34 passed in 8.85s**。
- `py_compile`（改动模块/测试）与 `node --check app.js` 通过。
- 实机只读验证（真实 `data/security/network_config_history.json`）：
  - 第 1 次 `net-config-audit --record`：建立基线（`initialized=true`、`changed=false`、历史 0 条）；
  - 第 2 次：与基线一致（`changed=false`、历史 0 条）；
  - `net-config-history`：返回 `ok=true`、`total=0`、已初始化。
  - 全程未修改代理/PAC/Winsock LSP/WinHTTP/DNS/hosts，未启动 GUI/Guard/驱动，未触发安全桌面。

## 5. 已知边界

- 归因依赖 Windows 注册表审核（Security 4657）或 Sysmon 13；默认系统通常未开启注册表审核，因此在实际修改发生前需要管理员先启用审核或部署 Sysmon，才能记录到操作账户/进程。未开启时功能仍会完整记录“改了什么、旧值/新值、何时发现”，但变更者明确标为未归因。
- `wevtutil` 查询范围为上次快照时间到本次记录时间；若两次巡检间隔内安全日志被清空/轮转或超出日志保留窗口，可能无法归因；`wevtutil` 读取 Security 日志通常需要管理员权限，普通权限下会静默返回空并标注未归因。
- hosts 文件内容变化可检测（哈希/大小/路径），但文件写入事件不在 4657/Sysmon 13 注册表事件范围内，暂不归因；DDNS/DHCP 合法更新也可能产生 DNS/hosts 变更记录，需要结合环境确认。
- 当前记录为“巡检时快照对比”，不是常驻实时监控；若两次巡检之间发生“改后又改回”，中间态不会留下记录。需要更细粒度需部署 Sysmon/审核日志或常驻监控。

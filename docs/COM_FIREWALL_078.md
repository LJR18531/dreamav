# COM 服务器注册劫持与 Windows 防火墙 / 端口转发只读巡检（0.78.0）

## 背景与目标

0.77.0 已覆盖启动项、浏览器策略、网络配置、DNS/路由、持久化、基线、计划任务、路径环境等
只读巡检；本轮继续补齐两类高频攻击面，并修复上一轮巡检模块中发现的输入容错缺陷：

1. **COM 服务器注册劫持**：攻击者常在 `HKCU\Software\Classes\CLSID` 下覆盖系统/第三方已注册
   的 CLSID，把 `InprocServer32` / `LocalServer32` 指向用户可写目录的 DLL/EXE 实现持久化或
   权限维持（经典 COM hijacking）。此前没有面向全部 CLSID 的专用只读巡检。
2. **防火墙入站规则与 PortProxy 端口转发**：攻击者或远控常通过 `netsh advfirewall` 放行
   脚本宿主/临时目录程序入站，或用 `netsh interface portproxy` 把本机端口转发到内网/外部；
   此前只有“监听端口暴露巡检”，缺少对防火墙规则与 portproxy 配置的只读审计。
3. **异常处理与边界加固**：检查 0.72–0.77 网络配置/浏览器策略/启动项巡检时发现：
   - `net_config_guard` 对畸形 IPv6 URL（如 `http://[::1`）直接调用 `urlparse` 会抛
     `ValueError`，单条记录异常被 `audit_*` 静默丢弃，导致已配置代理/PAC 的记录从巡检结果
     中消失；`parse_proxy_server` 对畸形项解析出空主机名后被误判为“本机/内网代理”；
   - `analyze_winhttp` 收到非 bytes/str 数据时返回“未配置代理”而非失效；
   - `browser_guard` 对 `values/subkeys` 类型错误静默当作空策略；`ProxyMode=direct/system`
     或 `DnsOverHttpsMode=off` 时仍把遗留的 `ProxyServer/PAC/模板` 当作生效策略误报；Chrome
     扩展 `disable_reasons` 非空时未识别为已禁用；`LOCALAPPDATA` 缺失时可能把相对路径当用户
     数据目录，且读取 Preferences 无大小上限；
   - `startup_risk_guard` 的公共目录硬编码 `c:\users\public`、未处理盘符根目录尾分隔符，
     未知环境变量（如 `%FOO%`）路径被判为“目标不存在”失效项。

## 新增模块

### 1. `dreamav/scan/com_hijack_guard.py`

只读枚举 `HKCU\Software\Classes\CLSID`（64/32 位视图），读取每个 CLSID 的
`InprocServer32` / `LocalServer32` / `InprocHandler32` 首个有效服务器，并查找 HKLM
同 CLSID 对应项。同一服务器路径/HKLM 对应项的多个 CLSID 聚合为一条记录（`clsids`、
`clsid_count`），避免办公套件/浏览器一次接管数十个 CLSID 时刷屏。

新增函数：`normalize_clsid()`、`parse_com_server()`、`analyze_com_server()`、
`analyze_com_record()`、`enumerate_com_servers()`、`audit_com_hijacks()`。

风险规则：

| 场景 | 级别 | issue |
|---|---|---|
| 服务器位于 Temp/Downloads/Users\\Public 暂存/公共可写目录 | critical | `staging_com_server` |
| 服务器指向 UNC/远程路径 | high | `remote_com_server` |
| 脚本宿主/解释器 + 编码/隐藏/下载参数 | critical | `suspicious_com_server_command` |
| 脚本宿主/解释器普通启动 | high | `script_host_com_server` |
| 非脚本宿主命令行含编码/隐藏/下载参数 | high | `suspicious_com_server_args` |
| HKCU 覆盖 HKLM 系统路径（Windows 目录）并指向用户可写目录 | high | `com_clsid_hijack` |
| HKCU 覆盖 HKLM 第三方程序（Program Files/Office 等）并指向用户可写目录 | medium | `com_clsid_hijack` |
| HKCU 覆盖 HKLM 且两边都在用户目录（按用户更新残留） | low | `hkcu_overrides_hklm_user_path` |
| HKCU 以非用户目录路径覆盖 HKLM | medium | `com_clsid_override` |
| HKCU 私有注册（无 HKLM）用非系统目录路径 | low | `per_user_com_server` |
| 机器级（HKLM）COM 服务器位于用户可写目录 | high | `hklm_user_writable_com_server` |
| HKLM 未限定路径（依赖搜索顺序） | low | `unqualified_com_server` |
| HKCU 私有注册位于用户目录且文件存在 | none（按用户软件常见） | - |
| 与 HKLM 服务器/参数完全一致的按用户副本 | none | - |
| 缺少 CLSID/服务器类型/路径、路径无法解析、目标文件不存在 | invalid | `empty_com_registration` / `malformed_com_server` / `missing_com_server` |

`parse_com_server()` 支持引号与参数拆分、`%SystemRoot%`/`\SystemRoot\`/`\??\`/`\\?\`
及 `\\?\UNC\`、`system32\`/`syswow64\` 相对路径；`InprocServer32` 中裸 DLL 名
（如 `mscoree.dll`）按系统目录解析，避免误报缺失。

### 2. `dreamav/scan/firewall_guard.py`

只读读取 `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\
FirewallRules` 下的 `v2.xx|Key=Value|...` 规则串，以及
`HKLM\SYSTEM\CurrentControlSet\Services\PortProxy` 下
`v4tov4/v4tov6/v6tov4/v6tov6` → `tcp/udp` 的端口转发值；**不调用 netsh/PowerShell，
不修改/删除规则，不重置 portproxy，不探测端口**。

新增函数：`normalize_app_path()`、`parse_endpoint()`、`parse_firewall_rule()`、
`_parse_port_tokens()`、`analyze_portproxy()`、`analyze_firewall_rule()`、
`analyze_firewall_record()`、`enumerate_firewall_settings()`、`audit_firewall_settings()`。

防火墙规则（仅分析 `Active=TRUE`、`Dir=In`、`Action=Allow`）：

- 规则解析支持重复 `Profile`、`RA4/RA6`、`LPort2_10/RPort2_10`（Windows 新式端口字段）、
  `App`、`Svc`、`PFN/AppPkgId`、`Edge`；`App=%SystemRoot%\...` 与环境变量展开。
- 应用商店/包身份（PFN/AppPkgId，且无 App 路径）作用域规则、阻止规则、未启用规则、
  出站规则直接判正常。
- 入站放行暂存/公共可写目录程序 high、UNC/远程路径 high、脚本宿主/命令解释器 high；
  用户可写目录程序 + 高危端口 + 任意远程 high，+ 高危端口中等 remote medium，普通
  用户可写程序入站规则视为 Windows 防火墙弹窗常见项（none，仅说明）。
- 无 App 且无端口/服务、对任意远程开放 → high（等同放开全部入站）；无 App 指定端口
  对任意远程 → 高危端口 medium、其他端口 low；高危端口列表：21/22/23/135/137/138/139/
  445/1433/1521/3306/3389/5432/5900/5985/5986/6379/9200/11211/2375/2376/27017。
- 系统/普通应用对任意远程开放高危端口 → medium；同时 `Edge=TRUE`（允许 Internet 入站）
  → high；仅 `LocalSubnet` 访问高危端口的系统文件共享规则不误报。
- 规则缺少/无法识别 `Action`/`Dir`/`Active` 字段或字段缺等号 → invalid。

PortProxy：

- 端点支持 `地址:端口`、`地址/端口`、`地址\端口`、`[IPv6]:端口`、`地址 端口`；端口范围
  1–65535 校验，空白、非数字、缺少端口、越界单列 invalid。
- 任意 portproxy 记录至少 medium（非系统默认，提示确认来源）；监听通配/非回环地址 high；
  连接外部公网地址 high；连接内网/主机名 medium；涉及高危端口 high；附带
  `netsh interface portproxy reset` 清理建议（仅提示，不自动执行）。

## API / CLI / UI

- Web API（`dreamav/gui_web/api.py`）：新增只读 `com_hijack_audit(limit=200,
  include_clean=False)`、`firewall_audit(limit=200, include_clean=False)`；服务端
  `server.py` `_ALLOWED` 白名单同步加入。
- CLI（`dreamav/cli/__main__.py`）：新增 `dreamav com-audit [--limit N] [--all] [--json]`
  与 `dreamav firewall-audit [--limit N] [--all] [--json]`，文本输出显示计数、逐条级别、
  原因与加固建议（仅提示）。
- UI（`index.html` / `app.js`）：`#hardening-more-audit` 折叠区新增「COM 服务器劫持
  （HKCU 覆盖）」(`#com-audit-badge/refresh/summary/list`) 与「防火墙与端口转发」
  (`#fw-audit-badge/refresh/summary/list`) 两个只读块，新增 `renderComAudit/loadComAudit/
  renderFirewallAudit/loadFirewallAudit` 并绑定刷新事件；不新增 CSS、保留全部既有控件
  ID/事件，不改动其他并行会话新增的 Shell 扩展/BHO 与 SMB 巡检联动。

## 现有模块加固（行为改进）

- `net_config_guard.py`：新增 `_safe_urlparse()`，`_split_host_port` / `_classify_pac_url` /
  `_parse_env_proxy` 统一容错，畸形 IPv6 URL 不再抛异常导致记录被静默丢弃；PAC URL 异常
  输出 `malformed_pac_url` / `winhttp_malformed_pac`；`ProxyServer` 含畸形项输出
  `malformed_proxy_server` 且不再把空主机名当本机代理；`analyze_winhttp` 对非二进制/字符串
  `raw` 输出 `malformed_winhttp_value`（invalid）。
- `browser_guard.py`：策略记录 `values/subkeys` 类型错误 → invalid
  （`invalid_browser_policy_fields`）；`ProxyMode=direct/system` 忽略遗留 `ProxyServer/
  ProxyPacUrl`，`DnsOverHttpsMode=off` 忽略遗留模板；扩展 `disable_reasons` 非空识别为
  已禁用；注册表值按 bytes 解码；`LOCALAPPDATA` 缺失时不读取相对目录；Preferences/
  Secure Preferences 超过 32MB 跳过读取。
- `startup_risk_guard.py`：用户可写/暂存目录根改为基于 `PUBLIC`/`SystemDrive`/环境变量并
  正确裁剪根目录尾分隔符；目标含未展开 `%VAR%` 时不再误判“目标不存在”失效项。

## 当前机器只读实测（2027-01-01，本机）

- `com-audit`：共 43 项（按服务器路径/HKLM 对应项聚合），风险 8 项（全部 medium：WPS
  办公套件 6 组覆盖 Microsoft Office CLSID、360 浏览器覆盖 IE CLSID、夸克 Shell 扩展
  CLSID 覆盖，均为 HKCU 覆盖 HKLM 第三方程序并指向用户可写目录，提示核实是否本人安装），
  低危 10 项（按用户私有 COM 注册、按用户更新残留、卸载残留），失效 2 项（360/ WPS 旧版本
  路径不存在），正常 23 项（与 HKLM 一致的系统 COM 组件/按用户私有安装程序）。
- `firewall-audit`：共 1166 项（规则 1166 / portproxy 0，已启用入站允许 657 项），风险 4 项
  （全部 medium：SMB 445 两条规则、OpenSSH 22、DCOM 135 对任意远程开放；已附建议），
  低危 13 项（未限定程序的普通端口入站规则如 HNS DNS/5357/动态端口范围等），其余 1149 项
  正常（含仅 LocalSubnet 的系统文件共享、包作用域、出站/阻止/未启用规则）。本机未配置
  portproxy。
- 全程未调用 netsh、未修改防火墙规则/端口转发/注册表/浏览器设置，未启动 GUI/Guard 服务/
  驱动，未触发安全桌面。

## 验证

- 新增 `tests/test_com_firewall_078.py` 13 项：COM 解析与劫持规则（暂存/远程/脚本宿主/
  HKCU 覆盖系统与第三方/双方用户目录/HKLM 用户可写/一致副本/缺失/类型异常）、聚合审计
  计数与 limit/skipped、真实枚举一致性；PortProxy 端点解析/越界/方向/风险分级；防火墙
  规则解析（LPort2_10/Profile/RA/Edge/PFN）、暂存/远程/脚本宿主/用户应用/高危端口/
  Edge/LocalSubnet/包作用域/阻止/关闭/出站/畸形/结构化记录；审计计数与真实机器一致性；
  网络配置畸形 IPv6 URL 不再丢记录、WinHTTP 类型异常；浏览器 direct/system/off 遗留值不
  误报、错误字段类型、disable_reasons；启动项未展开环境变量与 PUBLIC 根目录；API/CLI/UI
  接线检查。
- 既有相关回归：`test_startup_browser_077.py`、`test_assoc_netcfg_072.py`、
  `test_dns_route_076.py`、`test_wmi_path_075.py`、`test_network_change_074.py` 共
  **42 passed**；新增测试 **13 passed**；与并行 Shell 扩展/SMB 巡检及 UI 静态回归联合
  **73 passed in 28.34s**；`py_compile` 与 `node --check app.js` 通过。
- `com-audit --limit 5`、`firewall-audit --limit 5`、`com-audit --all --json`、
  `firewall-audit --all --json` 实机只读执行退出码均为 0。

## 限制与说明

- COM 巡检只读当前用户可见的 HKCU 64/32 位 CLSID 注册并与 HKLM 对比；不枚举全部 HKLM
  CLSID（约 8k 项），HKLM 用户可写服务器可由离线记录或 HKCU 覆盖场景发现。
- 按用户安装的办公套件/浏览器兼容接管（如 WPS 接管 Office CLSID）与按用户更新的路径差异
  会以 medium/low 提示，需结合实际安装环境确认，不直接判定为恶意。
- 防火墙规则来自注册表缓存，规则字符串未包含动态端口/服务解析细节；本机未检查实际
  监听进程（由 0.69 `port-audit` 负责）。只做只读风险提示，不修改系统配置。
- 与其他并行 0.78/0.79 会话共享 `CHANGELOG.md`、`api.py`、`server.py`、CLI、UI 文件；
  本次仅插入本功能条目与方法/控件，不覆盖其它功能。

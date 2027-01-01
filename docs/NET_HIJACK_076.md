# 0.76.0 网络劫持处理增强说明

本版本围绕“网络劫持处理”新增两个只读防护项目，并扩展既有网络配置巡检与变更留痕。所有检查均为只读：不修改 DNS/路由/ARP/代理/浏览器配置、不加载驱动、不启动 GUI/Guard 服务、不发送 DNS/ARP/网络探测请求；仅 `net-config-audit --record` 会写入 DreamAV 自身的网络配置历史文件。

## 1. 新增：DNS / NRPT / 浏览器安全 DNS 只读巡检

模块：`dreamav/scan/dns_guard.py`

API：`dns_audit(limit=200, include_clean=False)`；CLI：`dreamav dns-audit [--limit N] [--all] [--json]`；UI：`#dns-audit-badge` / `#dns-audit-refresh` / `#dns-audit-summary` / `#dns-audit-list`。

### 检查范围

- 网卡 IPv4/IPv6 DNS：`Tcpip(6)\Parameters\Interfaces\{GUID}` 的 `NameServer`、`DhcpNameServer`、`EnableDHCP`；
- 全局 DNS 覆盖：`Tcpip\Parameters\NameServer`、`Tcpip6\Parameters\NameServer`；
- 组策略 DNS：`Policies\Microsoft\Windows NT\DNSClient\NameServers`；
- NRPT 名称解析策略：`Dnscache\Parameters\DnsPolicyConfig\*` 的 `Name`、`GenericDNSServers`、`ConfigOptions`；
- 浏览器安全 DNS（DoH）：Edge / Chrome `Local State` 中的 `dns_over_https`（mode / templates）。

### 风险规则

| 场景 | 级别 | issue |
| --- | --- | --- |
| 网卡 DNS 指向回环/未指定地址 | medium | `loopback_dns_server` |
| 启用 DHCP 时静态 DNS 覆盖 DHCP 下发 DNS | low | `dns_static_override` |
| DNS 服务器地址格式异常 | medium | `malformed_dns_server` |
| 全局 `NameServer` 非空 | high | `global_dns_override` |
| DNS 组策略强制指定 DNS 服务器 | high | `dns_policy_override` |
| NRPT 通配规则（`.`/`*`） | high（有自定义 DNS） | `nrpt_wildcard_rule` |
| NRPT 针对敏感域名（系统更新、安全厂商、代码托管等）指定 DNS | high | `nrpt_sensitive_domain` |
| NRPT 其他带自定义 DNS 的规则 | medium | `nrpt_custom_rule` |
| NRPT 仅策略规则（未指定 DNS） | low | `nrpt_policy_rule` |
| 浏览器强制外部 DoH | medium | `browser_doh_secure_external` |
| 浏览器自动外部 DoH | low | `browser_doh_automatic_external` |
| 空/损坏记录、未知类型 | invalid | `empty_*` / `malformed_*` / `unknown_kind` |

说明：普通公共 DNS 不单独告警（不把 114/144/8.8.8.8 等判为风险）；VPN/企业内网 NRPT 规则会给出 medium/low 提示并请用户确认来源，避免把合法拆分解析直接当恶意。浏览器 DoH 被网络阻断时可能绕过系统 DNS/hosts 并导致解析超时、网页打不开，Edge 自动 Cloudflare DoH 正对应此场景。

## 2. 新增：IPv4 默认路由与 ARP 网关只读巡检

模块：`dreamav/scan/network_route_guard.py`

API：`route_audit(limit=200, include_clean=False)`；CLI：`dreamav route-audit [--limit N] [--all] [--json]`；UI：`#route-audit-badge` / `#route-audit-refresh` / `#route-audit-summary` / `#route-audit-list`。

通过系统自带 Windows PowerShell 调用 `Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0'`、`Get-NetIPAddress -AddressFamily IPv4`、`Get-NetNeighbor -AddressFamily IPv4`，输出 JSON 后在 Python 中解析、规范化与评分；不发送 ARP 请求，不调用驱动。

### 风险规则

| 场景 | 级别 | issue |
| --- | --- | --- |
| 默认路由下一跳不在该接口任何本地子网内 | medium | `gateway_off_subnet` |
| 默认路由下一跳为回环/未指定/组播地址 | medium | `suspicious_gateway` |
| 网关 MAC 同时对应同接口其他 IP | medium | `duplicate_gateway_mac` |
| 同一 IP 跨接口解析到多个 MAC | medium | `neighbor_mac_conflict` |
| 网关 ARP 为永久/静态项 | low | `static_gateway_neighbor` |
| 默认路由或邻居记录缺失/格式损坏 | invalid | `invalid_default_route` / `invalid_neighbor` / `invalid_interface_address` |

噪声控制：广播/组播 IP、`FF-FF-FF-FF-FF-FF` / `00-00-00-00-00-00` 空 MAC、组播 MAC（`01-00-5E-*`）、回环地址均过滤，不作为风险记录；多网卡、VPN 虚拟网卡（如 Radmin VPN）只要网关在该接口子网内即按正常记录。

## 3. 增强：WinHTTP 代理审计

模块：`dreamav/scan/net_config_guard.py`

- 新增 `extract_winhttp_strings()`：从 `WinHttpSettings` 二进制按 UTF-16LE/UTF-8/Latin-1 提取 PAC URL 与代理地址串；
- 新增 `analyze_winhttp()` 与 `kind=winhttp`：远程 PAC high、本机/内网 PAC medium、用户可写 PAC high、本地 PAC 文件 medium、PAC 文件缺失 low、外部代理/SOCKS 代理 high、本机/内网代理 medium、格式异常 medium、直连 none；
- `enumerate_network_settings()` 在原有 1 条系统代理 + 3 条系统 LSP 之外增加 1 条 WinHTTP 记录；真实本机 `WinHttpSettings` 为 20 字节直连头，判定正常。

## 4. 增强：网络配置变更留痕

模块：`dreamav/scan/network_change_log.py`

- 快照新增：
  - `nrpt`：规则 ID → `{namespace, servers, config_options}`；
  - `routes`：IPv4 默认路由列表（接口索引/别名、下一跳、route metric、interface metric、effective metric）。
- 差异对比：
  - NRPT 新增/修改复用 `analyze_nrpt_rule()` 定级，至少 medium；通配/敏感域名 high；移除 low；
  - 默认路由新增/修改至少 medium（新增默认路由会改变全部出站流量走向），移除 low；
  - `match_events_to_changes()` 新增 `DnsPolicyConfig` 注册表事件匹配，用于变更者归因。
- 旧基线迁移：0.74/0.75 的历史基线没有 `nrpt` / `routes` 键，首次对比自动跳过这两类，不产生误报；本次真实记录后基线已写入新键。路由查询失败时快照写 `null`，对比跳过，避免 PowerShell 临时异常导致“新增默认路由”误报。

## 5. 当前机器只读实测（2026-12-31）

- `dns-audit --all`：共 4 项（网卡 3 / NRPT 0 / 浏览器 DoH 1），风险 0、失效 0、正常 2、低危 2。
  - `[低危]` Edge 自动 DoH：`https://chrome.cloudflare-dns.com/dns-query`；
  - `[低危]` `{d88ed44e-fa70-4175-aa36-ea5c28bd9b2d}`：启用 DHCP 时静态 DNS `144.144.144.144,192.168.0.1` 覆盖 DHCP 下发 DNS（`114.114.114.114 218.30.19.40 61.134.1.4`）；
  - `[正常]` `{322ceb95-...}`（WLAN）与 `{eac4beff-...}`（以太网）：DHCP 下发 `192.168.0.1, 144.144.144.144`。
- `route-audit --all`：共 24 项（默认路由 3 / 邻居 13 / 接口地址 8），风险 0、失效 0、正常 24。
  - 默认路由：WLAN `192.168.0.1` 有效跃点 45；以太网 `192.168.0.1` 有效跃点 25；Radmin VPN `26.0.0.1` 有效跃点 9257；均落在对应接口本地子网内；
  - 网关 ARP：`192.168.0.1 → 80-2D-1A-70-53-BE` 在以太网（Reachable）与 WLAN（Stale）一致，无重复 MAC 或跨接口冲突；Radmin 网关 `26.0.0.1 → 02-00-00-00-51-00` 正常。
- `net-config-audit --all`：共 5 项全部正常（3 个系统 LSP `mswsock.dll`/`wshqos.dll`/`vsocklib.dll`；系统代理未启用；WinHTTP 直连未配置代理）。
- `net-config-audit --record --json`：旧基线平滑升级，`ok=True`、`initialized=False`、`changed=False`、`changes_count=0`、`history_count=0`，基线键更新为 `proxy,lsp,dns,winhttp_hash,hosts,nrpt,routes`。

## 6. 验证

- 新增 `tests/test_dns_route_076.py` 11 项，覆盖 DNS 网卡/全局/组策略、NRPT、浏览器 DoH、DNS 汇总、WinHTTP 类型、默认路由、ARP 邻居、PowerShell 枚举/失败回退、NRPT/路由变更迁移与归因、API/CLI/UI 接线。
- 联合回归 23 个后端+UI 测试文件：**178 passed in 44.25s**。
- `py_compile`（改动 Python 文件与测试）与 `node --check app.js` 通过。
- 未启动 GUI / Guard 服务 / 驱动，未触发安全桌面；未修改网络、代理、hosts 或浏览器设置；`dist/` 未重新打包。

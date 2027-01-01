# 0.77.0 启动项、浏览器策略/扩展与网络配置增强说明

本版本新增两个只读防护项目（启动项风险巡检、浏览器策略/扩展劫持巡检），并在既有网络配置巡检与变更留痕上增加代理环境变量审计与网关 ARP 绑定留痕。所有检查均为只读：不修改/禁用启动项、不修改浏览器策略或扩展、不修改代理/DNS/路由/ARP、不加载 DLL、不启动 GUI/Guard 服务或驱动、不发送网络探测请求；仅 `net-config-audit --record` 会写入 DreamAV 自身的网络配置历史文件。

## 1. 新增：启动项风险只读巡检

模块：`dreamav/scan/startup_risk_guard.py`

API：`startup_risk_audit(limit=200, include_clean=False)`；CLI：`dreamav startup-risk-audit [--limit N] [--all] [--json]`；UI：`#startup-risk-badge` / `#startup-risk-refresh` / `#startup-risk-summary` / `#startup-risk-list`。

### 检查范围

- 注册表 Run / RunOnce（HKLM/HKCU、WOW6432Node、`Policies\Explorer\Run`）；
- 用户与公共「启动」目录，解析 `.lnk` 快捷方式目标（复用 `startup._resolve_lnk`），目录内脚本/程序文件同样检查；
- 只枚举启用项，不调用 `disable_startup()` / `enable_startup()`。

### 风险规则

| 场景 | 级别 | issue |
| --- | --- | --- |
| 目标位于 Temp / Downloads / Users\Public 等暂存或公共可写目录 | high | `startup_staging_path` |
| 目标为 UNC/远程路径，或命令/参数含 HTTP(S)/FTP URL | high | `remote_startup_target` |
| 脚本宿主执行编码/下载执行命令（`-EncodedCommand`、`FromBase64String`、`DownloadString` 等） | critical | `suspicious_startup_encoded_command` |
| 脚本宿主执行远程脚本 | critical（run_key/脚本宿主）或 high（`cmd /c`） | `suspicious_startup_remote_script` |
| 脚本宿主运行隐藏窗口或用户可写脚本 | high | `suspicious_startup_script_host` |
| `rundll32`/`regsvr32` 加载可疑模块或脚本 | high | `suspicious_startup_proxy_exec` |
| 启动项直接运行脚本文件（用户可写/启动目录） | high | `script_startup_file` |
| 启动项直接运行脚本文件（其他位置） | medium | `script_startup_file` |
| 仅使用脚本宿主/命令解释器 | medium | `startup_script_host` |
| 普通程序位于用户可写目录（AppData 等） | low | `user_writable_startup` |
| 未限定路径命令（依赖 PATH/当前目录） | low | `unqualified_startup_target` |
| 目标文件/快捷方式目标不存在、名称为空/命令为空、未知类型 | invalid（不计风险） | `missing_target` / `empty_startup_item` / `unknown_kind` |
| `.lnk` 目标无法解析 | low | `unresolved_shortcut` |

### 误报控制

- 普通程序自带 `--hidden` 参数（如迷雾通 `gephgui-wry.exe --hidden`）不会被 `_HIDDEN_RE` 当作隐藏窗口执行；
- Program Files / 系统目录的正常程序为 none；
- 目标不存在的失效项单列 invalid，不计入风险数；
- 普通 AppData 用户目录安装的常见软件仅低危记录，不升为中/高危。

## 2. 新增：浏览器策略与扩展劫持只读巡检

模块：`dreamav/scan/browser_guard.py`

API：`browser_audit(limit=200, include_clean=False)`；CLI：`dreamav browser-audit [--limit N] [--all] [--json]`；UI：`#browser-audit-badge` / `#browser-audit-refresh` / `#browser-audit-summary` / `#browser-audit-list`。

### 检查范围

- Edge：`HKLM/HKCU\SOFTWARE\Policies\Microsoft\Edge`；
- Chrome：`HKLM/HKCU\SOFTWARE\Policies\Google\Chrome`；
- 策略值：`HomepageLocation`、`NewTabPageLocation`、`RestoreOnStartup`、`ProxyMode`、`ProxyServer`、`ProxyPacUrl`、`DnsOverHttpsMode`、`DnsOverHttpsTemplates`；
- 策略子键：`RestoreOnStartupURLs`、`ExtensionInstallForcelist`；
- 扩展：`%LOCALAPPDATA%\Microsoft\Edge\User Data` 与 `%LOCALAPPDATA%\Google\Chrome\User Data` 下 `Default` 与 `Profile *` 的 `Preferences` / `Secure Preferences` 的 `extensions.settings`。

### 风险规则

| 场景 | 级别 | issue |
| --- | --- | --- |
| 强制安装扩展的更新源不是官方商店（Google/Edge/Microsoft 官方域） | high | `browser_policy_force_extension_external` |
| 强制安装官方商店扩展 | medium | `browser_policy_force_extension` |
| 强制主页/新标签页 | medium | `browser_policy_homepage` |
| 强制启动页（RestoreOnStartupURLs） | medium | `browser_policy_startup_urls` |
| 浏览器级代理策略（fixed_servers/PAC 等） | high | `browser_policy_proxy` |
| 浏览器级 DoH 策略 | medium | `browser_policy_doh` |
| 扩展非官方更新源 | high | `browser_extension_external_update` |
| 扩展加载路径为 UNC/URL | high | `browser_extension_remote_path` |
| 解包/开发者模式扩展或本地路径扩展 | medium | `browser_extension_unpacked` |
| 已禁用扩展 | none（仅记录） | — |
| 官方商店扩展 | none | — |
| 空/损坏记录、未知类型 | invalid | `empty_browser_policy` / `empty_browser_extension` / `unknown_kind` |

### 噪声控制

- 内置组件扩展（`location` 为 5/10 且无第三方更新源）过滤，不作为风险记录；
- 已安装浏览器没有任何策略时仍生成一条干净策略记录，便于确认已检查；
- 企业统一策略与本人安装的扩展由说明文字提示结合环境确认，不直接判定恶意。

## 3. 增强：代理环境变量审计

模块：`dreamav/scan/net_config_guard.py`

- 新增 `kind=proxy_env`、`PROXY_ENV_NAMES=("HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","FTP_PROXY","NO_PROXY")`、`ENV_KEYS`、`_parse_env_proxy()`、`analyze_proxy_env()`；
- 只读枚举 `HKCU\Environment` 与 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`；
- 规则：回环 HTTP 代理 low（常见于本机代理客户端）；SOCKS / 内网私有地址 / 外部代理 medium；格式异常 medium；未配置 none；非代理环境变量混入时忽略；
- 网络配置巡检总数由 5 项扩展为 6 项；不修改环境变量。

## 4. 增强：网关 ARP 变更留痕

模块：`dreamav/scan/network_change_log.py`

- 快照新增 `gateway_arp`：默认路由网关 IP 对应同接口 ARP 邻居的 `interface_index`、`interface_alias`、`gateway`、`mac`；
- `_read_route_snapshots()` 一次 PowerShell 枚举同时返回默认路由与网关 ARP，避免重复调用；查询失败返回 `(None, None)`，对比时跳过，避免误报；
- 差异对比 `_diff_gateway_arp()`：新增绑定 low、移除绑定 low、网关 MAC 变化 **high**（可能为路由器更换/重连，也可能是 ARP 欺骗/中间人攻击，提示立即核对路由器真实 MAC）；
- 旧基线兼容：0.76 及更早基线没有 `gateway_arp` 键时自动跳过，不产生误报；`extras` 可离线覆盖。

## 5. 当前机器只读实测（2026-12-31）

- `startup-risk-audit --all`：共 28 项（注册表 25 / 启动目录 3），风险 1 项、低危记录 6 项、失效 2 项、正常 19 项。
  - 高危：`DeepSeekHarnessHidden` 通过 `wscript.exe //B //Nologo "C:\Users\Lenovo\AppData\Local\DSH-Autostart\start-dsh-hidden.vbs"` 运行用户可写 VBS；
  - 低危：BaiduYunDetect、Docker Desktop、doubao、QianwenUpdater、sesvc 位于用户可写目录；`SandboxRegProbePlain` 为未限定路径命令 `not-a-path`；
  - 失效：`SandboxRegProbeExe` 目标不存在；`CodexPlusPlusWatcher.lnk` 指向的 `Codex++\codex-plus-plus.exe` 不存在；
  - `迷雾通.lnk` 的 `--hidden` 参数未被误判为隐藏窗口命令，判正常。
- `browser-audit --all`：共 27 项（策略 2 / 扩展 25），风险 0、失效 0、正常 27；25 个 Edge/Chrome 扩展更新源均为官方商店；Edge 与 Chrome 策略注册表均无配置。
- `net-config-audit --all`：共 6 项全部正常（3 个系统 LSP `mswsock.dll`/`wshqos.dll`/`vsocklib.dll`、系统代理未启用、代理环境变量未配置、WinHTTP 直连）。
- `net-config-audit --record --json`：旧基线平滑升级，`initialized=False`、`changed=False`、`changes_count=0`、`history_count=0`，基线键更新为 `dns,gateway_arp,hosts,lsp,nrpt,proxy,routes,winhttp_hash`；网关 ARP 为 Radmin `26.0.0.1 → 02-00-00-00-51-00`、以太网/WLAN `192.168.0.1 → 80-2D-1A-70-53-BE`。

## 6. 验证

- 新增 `tests/test_startup_browser_077.py` 10 项，覆盖启动项脚本宿主/编码/隐藏/暂存/远程/启动目录/失效/未限定路径规则、浏览器策略与扩展规则、代理环境变量、网关 ARP 快照/差异/旧基线迁移、API/CLI/UI 接线。
- 联合回归 24 个后端+UI 测试文件：**188 passed in 50.01s**。
- `py_compile`（改动 Python 文件）与 `node --check app.js` 通过。
- 实机只读 CLI `startup-risk-audit --all`、`browser-audit --all`、`net-config-audit --all` 与 `net-config-audit --record --json` 均退出码 0。
- 未启动 GUI / Guard 服务 / 驱动，未触发安全桌面；未修改网络、代理、hosts、浏览器或启动项设置；`dist/` 未重新打包。

# Firefox 策略与配置文件只读巡检（0.90.0）

对应模块：`dreamav/scan/firefox_guard.py`
测试：`tests/test_firefox_guard_088.py`
入口：CLI `dreamav firefox-audit [--limit N] [--all] [--json]`、Web API `firefox_audit`、
UI「更多只读巡检 → Firefox 策略与配置」（`#ff-audit-*`）。

browser_guard 覆盖 Microsoft Edge / Google Chrome，本模块补齐 Firefox 浏览器劫持面。

## 覆盖内容与分级

### 1. 策略（`firefox_policy`）
来源：
- 注册表 `HKLM/HKCU\SOFTWARE\Policies\Mozilla\Firefox`（递归读取策略树，深度 ≤3）；
- 安装目录 `distribution\policies.json`（`Program Files`/`Program Files (x86)`/`ProgramW6432` 下的
  Mozilla Firefox、Mozilla Firefox ESR、Firefox、Firefox ESR，上限 256 KB，解析 `policies` 键）。

分级（对齐 browser_guard 的 Chrome/Edge 规则）：
- 强制手动代理且主机非本地 `high`；仅本地代理（如本机代理工具）`medium`；
- 强制 PAC 自动代理：远程 URL/用户可写或临时目录/UNC `high`，受信任本地文件或本机地址 `medium`；
- 强制自动检测代理（WPAD）`medium`；`Mode=system`/`none` 判正常；
- 强制安装扩展：非 `addons.mozilla.org` 源 `high`，AMO 强制安装 `medium`（支持字符串、列表、注册表
  数字键列表与 JSON 数组字符串形式）；
- 强制主页/启动页（非 `about:`）`medium`；DoH 策略（`DNSOverHTTPS.Enabled/ProviderURL`）`medium`；
  `DisableAppUpdate=true` 禁用浏览器更新 `medium`。

### 2. 配置文件（`firefox_profile`）
来源：`%APPDATA%\Mozilla\Firefox\profiles.ini`（解析 `Path`/`IsRelative`）与 `Profiles\*` 下包含
`prefs.js` 或 `user.js` 的目录（去重，最多 40 个）。读取 `prefs.js`（上限 16 MB）与 `user.js`（512 KB），
解析 `user_pref(...)` 并合并（`user.js` 覆盖 `prefs.js`，记录每个偏好来源）。

分级（高置信、低误报）：
- 更新/扩展服务地址（`app.update.url`、`app.update.url.override`、`extensions.update.url`、
  `extensions.update.background.url`、`extensions.getaddons.search.url`）主机非 Mozilla 域 `high`；
- 手动代理（`network.proxy.type=1`）指向远端主机 `medium`；仅本地代理正常；
- PAC（`network.proxy.type=2`）指向用户可写/临时目录或 UNC `high`，远端 URL `medium`；
- `xpinstall.signatures.required=false` 关闭扩展签名校验 `medium`；
- `general.config.filename` 启用 autoconfig 启动脚本 `medium`；
- `network.trr.mode=2/3` 且 `network.trr.uri` 非 Mozilla DoH 主机 `medium`；
- 仅出现在 `user.js` 中的 http(s) 主页 `low`（每次启动覆盖，供确认）；`about:blank` 等不告警；
- 目录缺失/`prefs.js` 与 `user.js` 缺失/超限/不可读 `invalid`。

## 只读保证
不修改策略、配置或扩展，不启动浏览器、不联网、不执行脚本；单条异常仅计入 `skipped_count`。

## 实机只读结果（本机）
`firefox-audit --all` 与 `--all --json` 退出码 0：本机未安装 Firefox（无策略注册表、无
`policies.json`、无配置目录），共检查 0 项，风险 0。模块通过单元测试覆盖策略/配置各类劫持场景。

## 验证
- 新增 `tests/test_firefox_guard_088.py` **11 passed**（主机/URL 解析、策略代理/PAC/主页/扩展/DoH/禁用更新分级、
  策略解析错误、配置良性项零误报、user.js 覆盖、更新地址劫持、签名关闭、autoconfig、自定义 DoH、文件读取/
  缺失/空目录、profiles.ini 与 Profiles 扫描去重、审计计数/limit、真实枚举一致性、API/CLI/UI 接线）。
- 与 `pending_ops`、`svchost`、`appcompat`、`logon_autostart`、`ps_guard`、`credential_guard`、`com_firewall`、
  `dns_route` 与 UI 静态回归联合 **92 passed**；`py_compile`、`node --check app.js` 通过。

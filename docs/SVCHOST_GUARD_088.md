# svchost 托管服务与 ServiceDll 只读巡检（0.88.0）

对应模块：`dreamav/scan/svchost_guard.py`
测试：`tests/test_svchost_guard_088.py`
入口：CLI `dreamav svchost-audit [--limit N] [--all] [--json]`、Web API `svchost_audit`、
UI「更多只读巡检 → svchost 托管服务」（`#sh-audit-*`）。

## 覆盖内容与分级

只读枚举 `HKLM\SYSTEM\CurrentControlSet\Services\*` 与
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost`（不加载 DLL、不启停服务）：

### 1. `service_dll`（svchost 托管服务的 `Parameters\ServiceDll`）
- 仅针对 `ImagePath` 使用 `svchost.exe` 的服务，读取其 `Parameters\ServiceDll`。
- 支持 `%SystemRoot%`、`\SystemRoot\`、`\Windows\`、`System32\` 相对路径与裸 DLL 名（按系统目录搜索解析），
  统一规范化并处理 `..` 路径穿越。
- 分级：暂存/下载/公共目录 `critical`；用户可写目录、UNC/远程/URL `high`；
  ProgramData/其他非标准目录 `medium`；Program Files `low`（第三方托管服务需确认）；
  未指向 `.dll` 文件 `medium`；DLL 缺失且无其他风险标记 `invalid`（有风险标记时保留等级并注明缺失）；
  `System32/SysWOW64/WinSxS` 内 `.dll` 判正常；服务名或路径为空 `invalid`。

### 2. `svchost_host`（宿主服务与 `-k` 服务组一致性）
- 解析 `ImagePath` 中的 `-k <组名>`，与 `Svchost` 注册表组清单比对（大小写不敏感）。
- 服务组在注册表不存在 `medium`（svchost 不会加载该服务，配置异常/可能被篡改）。
- 服务不在组清单 `medium`；按用户服务实例 `<服务名>_<十六进制>`（如 `AarSvc_142ff7`）按模板服务名
  `AarSvc` 匹配，属于 Windows 正常行为，不误报。

### 3. `svchost_member`（服务组成员与对应服务配置）
- 成员在系统中未安装（Windows 默认/历史清单，如 `netsvcs` 中的 `Ias`/`Wmi` 等）判正常。
- 成员服务存在且由 svchost 托管判正常。
- 成员服务存在但 `ImagePath` 并非 svchost 托管 `medium`（异常配置或被人为加入组清单）。

## 低误报说明
- Windows 默认 226 个 svchost 服务的 `ServiceDll`、256 个宿主服务组配置、255 个组成员（含跨组重复项）
  经实机校验全部判正常；
- 跨组重复成员（如 `dhcp` 同时出现在多个组）属于系统默认配置，不告警；
- `ServiceDll` 位于系统目录时只做路径校验，DLL 内容完整性交由文件签名与实时防护判断。

## 实机只读结果（本机）
`dreamav svchost-audit --limit 3` 与 `--all --json` 退出码 0：
- 共 737 项：ServiceDll 226、宿主服务组配置 256、组成员 255；
- 风险 0、失效 0、正常 737，耗时约 0.23s；全程未修改注册表/服务、未加载 DLL、未启停服务。

## 验证
- 新增 `tests/test_svchost_guard_088.py` **7 passed**（ServiceDll 各位置分级、环境变量/裸 DLL 名规范化、
  非 .dll 与缺失目标、按用户服务实例、组缺失/成员不匹配/成员非托管、审计计数/limit、真实枚举一致性、
  API/CLI/UI 接线）。
- 与 `test_appcompat_guard_088.py`、`test_logon_autostart_guard_088.py`、`test_ps_guard_087.py`、
  `test_credential_guard_082.py`、`test_remote_access_guard_081.py`、`test_native_messaging_guard_081.py`、
  `test_com_firewall_078.py`、`test_dns_route_076.py`、`test_ui_ux_051.py`、`test_ui_features_055.py`
  联合回归 **91 passed**。
- `py_compile`、`node --check app.js` 通过。

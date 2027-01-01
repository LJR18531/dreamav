# 0.82.0 网络协议栈与网络提供程序只读巡检（`network_stack_guard`）

## 目标
补齐 DreamAV 非 AI 防护中网络名称解析与网络协议栈层的巡检缺口：局域网内最常见的名称解析投毒/NTLM 中继面（LLMNR、mDNS、NetBIOS over TCP/IP）、IPv6 过渡隧道绕过面、网络提供程序 DLL 加载顺序以及 Netsh 辅助 DLL 持久化面。全部只读注册表与文件存在性，不修改任何配置、不加载 DLL、不执行 netsh/命令、不发起网络请求。

## 覆盖范围
1. **LLMNR（`llmnr`）**：读取 `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast`。
   - 未配置 → 默认启用，medium（可被 LLMNR 响应投毒并诱导 NTLM 中继）；
   - `0` 已禁用 → none；`1` 显式启用 → medium；非法值 → invalid。
2. **mDNS（`mdns`）**：读取策略 `DNSClient\EnableMDNS` 与 Dnscache 服务参数 `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\EnableMDNS`。
   - 两者均未配置 → 默认启用，low；任一为 `0` → 禁用（none）；任一为 `1` → low；
   - 两者出现 0/1 冲突时按启用保守判定并在原因中说明；非法值 → invalid。
3. **NetBIOS over TCP/IP（`netbios`）**：只读枚举 `HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_*` 的 `NetbiosOptions`，按全部接口聚合为一条记录，避免多网卡刷屏：
   - 任一接口 `1`（启用）→ medium；仅 `0`/未配置（由 DHCP 决定，默认启用）→ low；全部 `2`（禁用）→ none；非法值 → invalid。
4. **NetBT 全局参数（`netbt_global`）**：`EnableProxy=1` → medium；`NodeType=1/4`（B/M 节点依赖广播）→ low；`NodeType=2/8` 正常；非法值 → invalid。
5. **IPv6 过渡隧道（`ipv6_transition`）**：解析 `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\DisabledComponents`：
   - `0x01` 禁用所有隧道接口，或 `0x02|0x04|0x08` 分别禁用 6to4/ISATAP/Teredo 后无剩余 → none；
   - 仍有隧道未禁用 → low；若对应 Teredo/6to4/ISATAP 服务 `Start=2` 自动启动且未禁用 → medium；
   - 说明当前系统未检测到独立隧道服务注册项时实际可用性取决于系统版本与 IP Helper 服务，避免夸大；非法值 → invalid。
6. **网络提供程序（`network_provider`）**：读取 `HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order\ProviderOrder`，逐个解析 `HKLM\SYSTEM\CurrentControlSet\Services\<Provider>\NetworkProvider\ProviderPath` 与 `Name`：
   - 用户可写/临时/公共目录且文件存在 → critical；UNC/远程 → high；
   - 脚本宿主/可执行文件或可疑参数 → high；非系统/非 Program Files 自定义路径 → medium；
   - 非 Windows 内置提供程序（RDPNP/P9NP/LanmanWorkstation/webclient 之外）且文件存在 → medium；
   - 用户可写路径缺失 → medium；系统/受信任路径缺失 → low；空名称/空路径 → invalid。
7. **Netsh 辅助 DLL（`netsh_helper`）**：分别以 64 位/32 位视图枚举 `HKLM\SOFTWARE\Microsoft\NetSh` 值；裸文件名按视图解析到 `System32`/`SysWOW64`，`..\` 相对路径也按视图系统目录解析，UNC 标记远程：
   - 临时/公共可写且文件存在、用户可写且文件存在 → critical；远程 → high；
   - 非 DLL/脚本宿主/可执行文件、可疑参数 → high；System32/SysWOW64 之外的现有 DLL → medium；
   - 用户可写路径缺失 → medium；系统路径缺失 → low；空名称/空路径 → invalid。

只读保证：枚举只使用 `winreg` 读取与 `os.path.isfile` 存在性检查；不修改注册表/网络设置、不加载 DLL、不执行 netsh 或任何命令、不启停服务、不发起网络请求。

## API / CLI / WebUI
- **API**：`dreamav/gui_web/api.py` 新增 `network_stack_audit(limit=200, include_clean=False)` → `network_stack_guard.audit_network_stack()`；`server.py` `_ALLOWED` 白名单加入 `"network_stack_audit"`。
- **CLI**：`dreamav network-stack-audit [--limit N] [--all] [--json]`（`cmd_network_stack_audit`），文本输出总数及分项统计、风险/失效/低危/正常数与逐项原因、建议。
- **WebUI**：`#hardening-more-audit` 新增「网络协议栈与网络提供程序」只读块（`#network-stack-audit-badge` / `#network-stack-audit-refresh` / `#network-stack-audit-summary` / `#network-stack-audit-list`），`app.js` 新增 `renderNetworkStackAudit/loadNetworkStackAudit` 与 `#network-stack-audit-refresh` 绑定，复用既有样式，不新增 CSS、保留全部既有控件 ID/事件。

## 本机只读实测（2027-01-01）
- `python -m dreamav.cli network-stack-audit`：共检查 **49 项**（LLMNR/mDNS 2 / NetBIOS 与 NetBT 2 / IPv6 过渡 1 / 网络提供程序 4 / Netsh 辅助 DLL 40），风险 **1** 项，失效 **0** 项，低危 **3** 项，正常 **45** 项，退出码 0；`--json` 退出码 0。
- 风险 1 项（medium）：LLMNR 策略 `EnableMulticast` 未配置（Windows 默认启用）。
- 低危 3 项：mDNS 未通过策略或 Dnscache 参数禁用（默认启用）；10 个 NetBT 接口 `NetbiosOptions=0`（由 DHCP 决定，默认启用）；`DisabledComponents` 未配置（默认 0，过渡隧道未禁用；当前未检测到独立 Teredo/6to4/ISATAP 服务项）。
- 其余 45 项正常：NetBT 全局参数正常；4 个 Windows 内置网络提供程序（RDPNP / P9NP / LanmanWorkstation / webclient）DLL 均位于 System32 且存在；64/32 位视图 40 个 Netsh 辅助 DLL 均位于 System32/SysWOW64 且存在。
- 全程未修改注册表/网络配置、未加载 DLL、未执行 netsh、未启动 GUI/Guard 服务/驱动、未触发安全桌面。

## 同时修复的现有缺陷：`cert_guard` 根证书枚举在继承 PowerShell 7/沙箱 `PSModulePath` 时为空
- **现象**：`cert_guard.audit_root_certs()` 返回 `ok=True` 但 `total=0`，`tests/test_cert_guard_078.py::test_real_machine_audit` 失败；直接运行 `powershell.exe Test-Path Cert:\LocalMachine\Root` 返回 False，而在系统 PowerShell 环境中为 True。
- **根因**：`cert_guard._run_cert_powershell()` 启动 Windows PowerShell 5.1 时继承了 PowerShell 7/豆包运行时的 `PSModulePath`（包含 `sandbox_runtime/pwsh/Modules`），导致 5.1 无法加载证书提供程序 `Cert:` 驱动器，`Test-Path Cert:\...` 为 False，脚本跳过两个根存储并返回空数组。
- **修复**：`dreamav/scan/cert_guard.py` 新增 `_windows_powershell_env(exe)`：仅对 `powershell.exe`（不处理 `pwsh`）构造清理后的子进程环境，将 `PSModulePath` 设为 `%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules`（存在时追加 `%ProgramFiles%\WindowsPowerShell\Modules`）；`_run_cert_powershell()` 传入该环境。不修改系统环境变量、不修改证书信任库。
- **验证**：新增 `tests/test_cert_guard_env_fix_082.py` **2 passed**；`tests/test_cert_guard_078.py` **15 passed**；本机只读实测恢复为 **224 条**（LocalMachine 110 / CurrentUser 114），风险 88 项（high 10 / medium 78 / low 17）、正常 119 项，与修复前文档口径一致。

## 验证
- 新增 `tests/test_network_stack_guard_082.py` **9 passed**（LLMNR/mDNS 全分支含 Dnscache 参数与冲突；NetBIOS 聚合与非法值；NetBT 全局；IPv6 位掩码与服务自动启动；网络提供程序内置/第三方/用户可写/远程/脚本/缺失/非法；Netsh 相对路径解析/临时/远程/脚本/非系统目录/缺失/空；聚合计数/过滤/截断/未知类型；实机只读枚举；API/CLI/UI 接线）。
- 新增 `tests/test_cert_guard_env_fix_082.py` **2 passed**。
- 30 个测试文件联合回归 **237 passed in 84.81s**；与并行新增防护（远程访问/OpenSSH、本机消息宿主、根证书、COM/防火墙）联合再次回归 **48 passed in 13.63s**。
- `py_compile`（`network_stack_guard.py`、`cert_guard.py`、`api.py`、`server.py`、`cli/__main__.py`）与 `node --check dreamav/gui_web/webui/app.js` 通过。
- 版本 `0.81.0 → 0.82.0`；`dist/` 未重新打包。

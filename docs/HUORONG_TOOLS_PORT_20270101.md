# 火绒小工具对标：DHCP 检测 / 网络体检 / 安全文件粉碎（2027-01-01）

本轮只读盘点火绒 6.0.13.5 的功能面（17 个 `.ui` 中文文案与 PE 导入/字符串静态审计）后，在**不复制第三方代码、规则与厂商字符串**的前提下，为 DreamAV 原创落地三项缺失的小工具能力，并接入安全体验中心。所有能力均为只读默认 / 显式确认门控，**不加载任何内核驱动**。

## 1. DHCP 检测（`dreamav/scan/dhcp_guard.py`）

- **租约分析**：枚举适配器（PowerShell `Get-NetAdapter` / `Get-NetIPAddress` / `Get-NetRoute` / `Get-DnsClientServerAddress` / `Win32_NetworkAdapterConfiguration`，不依赖管理员），识别：
  - 已启用 DHCP 但仅有 APIPA（169.254/16）→ `high`，提示无法获得有效租约；
  - DHCP 服务器为回环/组播/保留地址 → `high`；
  - DHCP 服务器字段非法 → `medium`；租约过期 → `medium`；
  - 服务器不在本地子网 → `low`（可能为合法中继，不按风险计）；未读到服务器 → `low` 提示。
  - 同接口同时存在 APIPA 与有效地址时不误报 APIPA；多地址按各自掩码匹配子网（未提供掩码的额外地址跳过，不误判跨网段）。
- **主动探测**（默认关闭，仅 `active=True` 时发送）：构造标准 `DHCPDISCOVER` 广播（不发送 REQUEST、不占用地址），监听 `DHCPOFFER`，解析服务器 ID / 分配地址 / 掩码 / 网关 / DNS / 租期，按 xid 与 MAC 过滤，报文长度与选项做边界校验。
- **多服务器判定**：同一网段收到多个应答，配置一致（网关/掩码/DNS 相同、地址池不同）→ `medium`；网关等配置冲突 → `high`；与用户信任基线相比出现新服务器 → `medium`（基线由用户手动维护，不自动学习）。
- **API**：`dhcp_guard_audit(active=False, timeout=3.0)`（`active` 只接受严格布尔 `true`）、`dhcp_guard_trust(servers, clear=False)`。基线存 `DATA_DIR/security_suite/dhcp_guard/trusted_servers.json`。

## 2. 网络体检与可确认修复（`dreamav/scan/network_doctor.py`）

- **只读体检**聚合 9 类检查：接口 IPv4（含 APIPA 判定）、DHCP 租约、DHCP 服务、默认网关、DNS 配置、代理/Winsock、hosts、协议栈/网络提供程序、其他网络服务；输出 `ok / warn / error` 逐项状态、原因与处理建议，并把代理、协议栈、hosts、DHCP 等安全线索去重汇总为 `security_findings`。
- **修复动作**全部要求 `confirm is True`（字符串 `"true"` 无效）：
  1. `flush_dns`：`ipconfig /flushdns`（15 秒超时）；
  2. `renew_dhcp`：`ipconfig /renew [适配器名]`（60 秒超时；适配器名拒绝换行/控制字符，防止命令注入）；
  3. `reset_proxy`：**先备份**当前用户 `Internet Settings` 代理/PAC 注册表到 JSON，再关闭代理并清除 `ProxyServer` / `AutoConfigURL`；不触碰机器级 WinHTTP 代理，备份文件可手动恢复。
- **明确不做**：`netsh reset`、自动重启网卡、自动修改 DNS/路由/LSP/hosts。
- **API**：`network_doctor_report(limit=20)`、`network_doctor_repair(action, confirm, adapter)`。

## 3. 安全文件粉碎（`dreamav/guard/shredder.py`）

- **计划/执行分离**：`plan()` 只返回清单与大小（dry-run），`shred()` 必须 `confirm is True` 才执行（WebApi 与 SecuritySuite 两层均收紧为严格布尔 `is True`）。
- **覆写策略**：每遍随机数据覆写 + `fsync`，完成后截断为 0，再随机改名并删除；支持 1–7 遍（默认 3）与目录（必须显式 `recursive=True`）；单文件上限 64 GB，目录遍历有条目/字节上限。
- **安全边界**：拒绝相对路径、NUL/控制字符、符号链接/重解析点；保护 Windows/Program Files/ProgramData/回收站/用户根目录/本工具状态目录/自定义保护根，以及 `pagefile.sys`、`ntoskrnl.exe` 等关键文件名；若目标是受保护目录的**上级目录**也拒绝，防止递归误伤。
- **失败处理**：文件被占用或随机源异常时保留原文件并在结果/历史中记录失败，不抛异常打断流程；成功/失败/部分结果写入 `file_shred/history.jsonl` 供审计。
- **API**：`file_shred_plan(path, recursive, passes)`、`file_shred_execute(path, confirm, recursive, passes)`、`file_shred_history(limit)`。

## 4. 集成与安全体验中心

- `dreamav/gui_web/api.py` 新增上述 7 个桥接方法；`dreamav/gui_web/server.py` 将读接口加入 `_SECURITY_READS`，将 `file_shred_execute` / `network_doctor_repair` / `dhcp_guard_trust` 加入 `_SECURITY_WRITES` 并受本地会话写保护。
- `SecuritySuite` 新增 `shredder` 与 `file_shred_*` 方法，`status()["checklist"]` 增加 `file_shred`。
- WebUI 安全体验中心新增：
  - 「网络体检与断网修复」卡片：开始体检、DHCP 租约、主动探测、刷新 DNS、重新获取 DHCP、关闭当前用户代理（需确认）；
  - 「安全文件粉碎」卡片：路径、遍数、递归、生成计划、确认执行、计划清单、历史记录。
  - `clarity.js` 分组将两张卡片分别归入效率 / 隐私。

## 5. 验证

- 新增测试：
  - `tests/test_network_tools_094.py`：DHCP 报文构造/解析/xid 过滤、租约正常/APIPA/非法服务器/可疑服务器/跨网段/过期/混合地址、应答冲突/新服务器基线、主动探测 mock 与失败路径、信任基线读写、网络体检健康/断网/安全线索/主动 DHCP、三种修复动作的确认门控、超时/非零退出/适配器注入拒绝、代理备份门控。
  - `tests/test_file_shredder_094.py`：计划 dry-run、严格确认门控（`"false"` / `1` 均拒绝）、覆写字节数校验、目录递归与空目录、保护路径/上级目录/关键文件名、失败保留原文件、随机源异常容错、遍数钳制、SecuritySuite 集成、API 严格布尔与路由白名单静态核对、WebUI 卡片挂载。
- 运行方式（本机完整 pytest 导入链较慢，如遇超时请以后台方式运行）：
  ```powershell
  .\.venv\Scripts\python.exe -m pytest tests\test_network_tools_094.py tests\test_file_shredder_094.py -q
  ```
- 结果：**20 passed**（2027-01-01）。未在实机执行文件粉碎/修复动作（仅单测注入 mock 执行器与临时目录），不涉及驱动加载。

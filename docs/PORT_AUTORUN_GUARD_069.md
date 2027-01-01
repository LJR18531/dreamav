# 0.69.0：监听端口暴露巡检 / 入站本机端口阻断 / autorun.inf 巡检

## 1. 监听端口暴露巡检（新防护项目）

**问题修复**：`dreamav/scan/netmon.py` 的 `_is_loopback()` 此前把 `0.0.0.0` 和 `[::]` 通配监听也当成回环地址，导致默认 `include_loopback=False` 时最需要关注的「全网卡暴露监听」反而被隐藏。现已拆分 `_is_loopback()` 与 `_is_wildcard()`，并让 `list_connections(include_listening=True)`：

- 保留通配地址监听（`0.0.0.0:port`、`[::]:port`）；
- 识别 UDP 监听套接字（psutil 的 `status=NONE` 统一映射为 `LISTEN`）；
- 仍严格过滤真正的回环监听（`127.x`、`[::1]`）。

**新增只读巡检** `netmon.audit_listening_ports(limit=200, connections=None)`：

- 按协议、端口、PID、进程聚合多个绑定地址，并取最暴露的绑定级别；
- 暴露级别：`loopback`（仅本机回环）/ `interface`（指定网卡或局域网可达）/ `all`（全部网卡）；
- 内置 23 个高危端口服务：FTP 21、SSH 22、Telnet 23、RPC 135、NetBIOS 137/138/139、SMB 445、MSSQL 1433、Oracle 1521、Docker API 2375/2376、MySQL 3306、RDP 3389、PostgreSQL 5432、VNC 5900、WinRM 5985/5986、Redis 6379、Kubernetes API 6443、Elasticsearch 9200、Memcached 11211、MongoDB 27017；
- 输出 `severity`（critical/high/medium/low/info）、`score`、`risk_reason`、`rule_hint`（如 `TCP:445`）、`blockable`、`recommended_action`；
- 监听进程位于用户可写目录时提级并标注原因；
- 不发送探测包、不结束进程、不自动修改任何规则。

**界面**：网络控制页新增「监听端口暴露巡检」卡片（`#port-guard-card`）。「巡检」调用只读 API；逐条「加入黑名单」或「高危端口加入黑名单」只把 `TCP:445` 这类规则追加到原「黑名单端口」文本域（`#net-block-ports`）并标脏，必须由用户再点击「应用网络策略」才会写入 WFP，不会静默改网络。

**API**：`network_listening_audit(limit=200)`（服务端 `_ALLOWED` 白名单，只读）；`network_connections(..., include_listening=False)` 补上监听连接参数。

## 2. WFP 入站端口语义修复

### 问题

旧 `dreamav/network/wfp.py` 的 `block()` 无论方向都只生成 `-RemotePort`：当方向为 `Inbound` 且填写端口时，新建的规则封的是「远端源端口」而不是「本机监听端口」，导致“封入站 445”实际没有封住本机 445 监听。

### 修复

- `wfp.validate_rule(..., local_port="")` 新增本机端口校验（0..65535，数字），`wfp.block(..., local_port="")` 对端口规则输出 `-LocalPort`，出站远端端口仍输出 `-RemotePort`，协议为 `ANY` 且带端口时仍然拒绝；
- `wfp_backend.block(..., local_port="")`：当自定义驱动就绪但调用方要求本机端口选择器时，明确回退 Windows 防火墙并返回 `fallback_reason`——因为自定义驱动规则结构只有远端端口字段，不能假装支持本机端口；
- `WebApi.wfp_block(..., local_port="")` 透传；
- 前端 `blockWfp()`：方向选「入站」时，把端口作为 `local_port` 提交、远端端口留空；出站保持原行为；确认弹窗文案按入站/出站显示不同目标；提示支持展示 `fallback_reason`。

> 说明：此修复改变了此前内联 WFP 表单「入站 + 端口」的错误语义；出站与仅 IP/程序规则保持原行为。网络控制页的 `block_ports` 走 DreamAVWfp 驱动策略，不依赖这条表单路径。

## 3. 可移动盘 autorun.inf 巡检（新防护项目）

在 `dreamav/scan/removable.py` 新增：

- `inspect_autorun(root, hash_targets=False)`：只读检查根目录 `autorun.inf`，不执行任何命令；
  - 解析 `[autorun]` 的 `open`、`shellexecute`、`shell\*\command` 以及 `shell*` 段的 `command`；
  - 识别 UTF-8/BOM、UTF-16、MBCS/GBK 编码；
  - 检查引用目标是否就在该盘根目录内、是否存在、是否为可执行/脚本扩展名（exe/com/scr/pif/bat/cmd/vbs/js/wsf/ps1/msi/lnk/hta/jar/cpl/dll 等）；
  - 标记 PowerShell/WScript/MSHTA/rundll32/regsvr32/certutil/bitsadmin/隐藏窗口/编码命令/HTTP(S)/UNC 等特征；
  - 标记绝对路径、UNC 路径、目录穿越、超过 256 KB 的异常大 `autorun.inf`；
  - 可选 `hash_targets=True` 对盘内目标做 ≤32 MB 的 SHA-256；不会对 UNC/盘外路径发起访问；
  - 输出 `present`、`severity`、`score`、`reasons`、`commands`、`targets`、`sha256`。
- `autorun_policy_status()`：只读读取当前用户/系统 `Policies\Explorer` 的 `NoAutorun`、`NoDriveTypeAutoRun` 作为策略提示，不修改注册表。
- `audit_removable_autoruns(roots=None, hash_targets=False)`：汇总当前可移动盘或指定根目录的 `autorun.inf` 检查结果与风险数量。

**API/UI**：

- `WebApi.removable_drives()` 返回的每个盘符附带 `autorun` 摘要；
- 新增 `WebApi.removable_autorun_audit(hash_targets=False)`（服务端 `_ALLOWED` 白名单，只读）；
- 可移动盘卡片新增「检查 autorun.inf」按钮（`#removable-autorun-audit`）与结果列表（`#removable-autorun-list`）；盘符行展示 `autorun.inf` 风险徽标与原因，发现风险时可直接「扫描此盘」。不修改控件 ID/事件。

**CLI**：`dreamav port-audit [--limit N] [--json]` 与 `dreamav autorun-audit [路径...] [--hash-targets] [--json]`（`dreamav/cli/__main__.py`），只读输出文本或 JSON，不修改系统。

## 4. 验证记录

- 新增 `tests/test_network_port_guard_069.py`（11 项）：
  - 回环/通配判断与监听枚举（含 UDP 监听、通配监听不隐藏）；
  - 监听端口风险分级、聚合、排序、截断；
  - `local_port` 校验与 `-LocalPort`/`-RemotePort` 脚本生成；
  - 驱动就绪时本机端口阻断回退防火墙与 `fallback_reason`；
  - Web API 新入口透传与返回形状；
  - `autorun.inf` 可执行载荷、可疑/UNC 命令、纯标签、超限、UTF-16 解码与聚合；
  - CLI `port-audit` / `autorun-audit` 输出。
- 联合回归（`test_network_port_guard_069.py`、`test_wfp.py`、`test_netmon.py`、`test_removable_watcher.py`、`test_removable_auto.py`、`test_ops_enhancements.py`、`test_network_control.py`、`test_core_hardening_068.py`）：**90 passed in 23.10s**。
- UI 静态回归（`test_ui_clarity_049.py`、`test_ui_features_054.py`、`test_ui_features_055.py`、`test_ui_scan_plans_052.py`、`test_ui_schedule_plan_053.py`、`test_ui_ux_050.py`、`test_ui_ux_051.py`）：**34 passed in 11.47s**。
- `py_compile` 改动 Python 模块与测试通过；`node --check dreamav/gui_web/webui/app.js` 通过。
- 未启动 GUI / Guard 服务 / 驱动，未触发安全桌面；`dist/` 未重新打包。
- 版本：`dreamav/__init__.py` 原始字节由 `0.68.0` 改为 `0.69.0`。

## 5. 已知边界

- 端口巡检只反映当前进程可见的监听套接字；非管理员运行时部分监听可能不可见，psutil 权限错误会返回 `ok=False` 与原因。
- 阻断是否真正生效取决于 DreamAVWfp 服务/驱动状态及网络控制策略；界面只填表，不自动下发 WFP 规则。
- `autorun.inf` 巡检是启发式线索（扩展名、命令特征、路径与大小），不是杀毒引擎判定；发现可执行入口时应配合扫描与人工确认处理。
- 驱动 `DreamAVWfp` 的规则结构目前不支持本机端口选择器，入站单端口规则自动回退 Windows 防火墙；网络控制面板的端口黑名单策略走驱动路径，不受影响。

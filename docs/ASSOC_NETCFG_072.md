# 0.72.0：文件关联劫持只读巡检、代理/PAC 与 Winsock LSP 只读巡检、任务风险等级合并修复

## 1. 文件关联劫持只读巡检（新防护项目）

**模块**：`dreamav/scan/assoc_guard.py`

只读检查关键扩展名的默认关联类与 `shell\open\command` 打开命令，不修改文件关联、不写注册表、不执行任何命令。

| 类型 `kind` | 检查内容 |
| --- | --- |
| `extension_class` | `.exe→exefile`、`.com→comfile`、`.bat→batfile`、`.cmd→cmdfile`、`.scr→scrfile`、`.pif→piffile`、`.lnk→lnkfile`、`.reg→regfile`、`.hta→htafile` |
| `assoc_command` | `exefile/comfile/batfile/cmdfile/piffile` 默认 `"%1" %*`；`scrfile` 默认 `"%1" /S`；`htafile` 默认识别系统目录 `mshta.exe "%1" {GUID}%U{GUID} %*` 变体；`regfile` 允许 `regedit.exe "%1"` 或 `%SystemRoot%\...\regedit.exe "%1"` |

### 风险判定
- **关联类被改**：扩展名指向非预期 ProgID → `high`（`extension_class_hijack`）；类名本身像路径/命令 → `critical`。
- **打开命令被改**：
  - 目标位于用户可写目录、UNC/HTTP 远程、包含脚本宿主/下载器/隐藏窗口/编码/`& | > <` 等参数 → `critical`；
  - 其他非默认命令（如系统目录下替换为别的程序）→ `high`；
- **失效/损坏单列**：空关联类、空命令、未知扩展名、未知 `kind` → `severity="invalid"`，不计入风险等级。

### 公开接口
- `analyze_assoc(record)`：单条分析，输出 `kind/name/hive/location/value/target/user_writable/remote_path/suspicious_hits/issues/reasons/risk_reason/severity/risk/score/invalid/risky`。
- `enumerate_associations()`：只读枚举 HKLM/HKCU 的 Classes 关联与命令。
- `audit_associations(records=None, *, limit=200, include_clean=False)`：汇总 `ok/items/total/findings_count/truncated/risky_count/invalid_count/clean_count/by_severity/note`，按严重级别与分数排序。

## 2. 代理/PAC 与 Winsock LSP 只读巡检（新防护项目）

**模块**：`dreamav/scan/net_config_guard.py`

只读检查当前用户代理设置与 Winsock 分层服务提供者目录，不修改代理/网络设置、不加载任何 DLL、不发网络请求。

### 代理与 PAC

读取 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` 的 `ProxyEnable`、`ProxyServer`、`AutoConfigURL`、`AutoDetect`、`ProxyOverride`。

- `ProxyServer` 支持 `host:port`、`http=...;https=...;socks=...`、IPv6 `[::1]:1080`（通过 `parse_proxy_server()` 解析）。
- 未启用代理且没有 PAC：`none`（历史遗留的 `ProxyServer` 不告警）。
- 启用代理：
  - 外部代理 → `medium`（`external_proxy_enabled`）；
  - SOCKS 代理 → `medium`（`socks_proxy_enabled`）；
  - 仅本机/内网代理 → `low`（`local_proxy_enabled`，提示不直接判风险）；
  - 无法解析 → `medium`（`malformed_proxy_server`）。
- PAC `AutoConfigURL`：
  - 外部 `http(s)://` → `high`（`pac_remote_url`）；
  - 本机/内网 `http(s)://` → `medium`（`pac_local_url`）；
  - `file://` 用户可写目录文件 → `high`（`pac_user_writable_file`）；
  - `file://` 系统文件 → `medium`；文件不存在 → `low`。

### Winsock LSP

只读读取 `HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries` 与 `Catalog_Entries64`。

- `extract_lsp_dll(protocol_name, packed)`：从 `ProtocolName`（如 `@%SystemRoot%\System32\mswsock.dll,-60200`）或 `PackedCatalogItem` UTF-16/UTF-8 字节提取 DLL 路径（支持带空格路径）。
- `normalize_dll_path()` 处理 `%SystemRoot%`/`%windir%`/`System32\...` 相对路径；`is_system_dll()` 认定 System32、SysWOW64、WinSxS 下的 DLL 为系统 DLL。
- 风险判定：
  - DLL 位于用户可写目录 → `critical`（`user_writable_lsp`）；
  - UNC/远程路径 → `high`（`remote_lsp`）；
  - 非系统目录 → `high`（`non_system_lsp`）；
  - 系统 DLL 缺失 → `low`（`lsp_dll_missing`，提示性，不计风险）；
  - 无 DLL 路径或未知类型 → `invalid`。
- `enumerate_network_settings()` 按 DLL 去重聚合 `entries`/`protocol_names`；`audit_network_settings(records=None, *, limit=200, include_clean=False)` 返回与文件关联巡检一致的汇总字段。

## 3. Bug 修复

### 3.1 计划任务多风险并存时严重级别被低风险分支压低

**模块**：`dreamav/scan/task_audit.py`

- **问题**：原 `elif` 链中 `user_writable_path`（普通用户=low）排在 `script_host`（medium）之前，导致“用户可写目录中的 PowerShell 任务”只命中 low，严重级别被压低，评分也偏低。
- **修复**：收集所有命中的候选级别（`suspicious_command`、`user_writable_path`、`remote_path`、`user_writable_workdir`、`script_host`、`relative_path`、`hidden_task` 等），按 `_SEVERITY_RANK` 取最大值；普通用户 + 用户可写目录 + `powershell.exe` 现在正确输出 `medium`、`score=55`。

### 3.2 文件关联空值/未知项未输出 invalid 级别

**模块**：`dreamav/scan/assoc_guard.py`

- **问题**：空关联类、空打开命令、未知扩展名、未知 `kind` 只设置了 `invalid=True`，未同步设置 `severity="invalid"`，返回仍为 `none`。
- **修复**：所有失效分支显式设置 `severity="invalid"`，并补充回归用例。

### 3.3 Winsock LSP 带空格 DLL 路径提取失败

**模块**：`dreamav/scan/net_config_guard.py`

- **问题**：`_DLL_PATH_RE` 排除了空白字符，导致 `C:\Program Files\Vendor Net\lsp.dll` 这类带空格路径无法提取，进而漏检用户可写目录 LSP。
- **修复**：正则允许路径中的空格，仍以 `,`、NUL、双引号作为终止边界；补充带空格路径用例。

## 4. API / CLI / UI 接入

- **Web API**：`WebApi.assoc_audit(limit=200, include_clean=False)`、`WebApi.network_config_audit(limit=200, include_clean=False)`，模块懒导入、异常返回稳定 `ok:false` 结构；`server._ALLOWED` 新增 `assoc_audit`、`network_config_audit`。
- **CLI**：
  - `dreamav assoc-audit [--limit N] [--all] [--json]`
  - `dreamav net-config-audit [--limit N] [--all] [--json]`
- **UI**：现有 `#hardening-more-audit` 折叠区标题更新为「更多只读巡检：计划任务 / 启动劫持 / 文件关联 / 网络配置」，在计划任务/启动劫持后新增：
  - 文件关联区：`#assoc-audit-badge`、`#assoc-audit-refresh`、`#assoc-audit-summary`、`#assoc-audit-list`
  - 网络配置区：`#netcfg-audit-badge`、`#netcfg-audit-refresh`、`#netcfg-audit-summary`、`#netcfg-audit-list`
  - 前端 `renderAssocAudit()/loadAssocAudit()`、`renderNetcfgAudit()/loadNetcfgAudit()` 调用只读 API；不新增 CSS，保留既有控件 ID/事件，折叠区外主卡片保持简洁。

## 5. 验证记录

- 新增 `tests/test_assoc_netcfg_072.py`（6 项）：文件关联默认/篡改/用户可写/脚本宿主/远程 HTA/失效/汇总/枚举；代理与 PAC 各分支、LSP 提取（含带空格路径）/系统/用户可写/非系统/远程/缺失/失效、网络配置汇总与枚举；任务风险等级合并回归；API/CLI/白名单/UI 静态断言。
- 0.72 新测：**6 passed in 5.34s**（修正后复跑 6 passed in 5.61s）。
- 联合回归（0.72 新测 + 0.71 任务/劫持 + 0.70 服务/hosts/exclusions + 0.69 端口/autorun/网络 + WFP/netmon/removable/network_control/ops/0.68 核心加固）：**112 passed in 12.56s**。
- UI 静态回归（`test_ui_clarity_049` / `test_ui_features_054` / `test_ui_features_055` / `test_ui_scan_plans_052` / `test_ui_schedule_plan_053` / `test_ui_ux_050` / `test_ui_ux_051`）：**34 passed in 8.64s**。
- `py_compile`（改动 Python 模块与测试）与 `node --check dreamav/gui_web/webui/app.js` 通过；`dreamav assoc-audit --json --all`、`dreamav net-config-audit --json --all` 只读命令退出码 0。
- 只读实机调用（未启动 GUI/Guard/驱动、未修改关联/代理/网络/任务）：
  - 文件关联：共 17 项（9 个扩展名类 + 8 个命令），`risky_count=0`、`invalid_count=0`、`clean_count=17`、`by_severity={"none": 17}`。
  - 网络配置：共 4 项（3 个系统 LSP DLL + 1 条代理设置），`risky_count=0`、`invalid_count=0`、`clean_count=4`、`by_severity={"none": 4}`；代理未启用（历史 `ProxyServer=127.0.0.1:26561`，未告警），LSP 为 `mswsock.dll`、`wshqos.dll`、`vsocklib.dll`，均位于 System32。
  - 计划任务（修复后复跑）：共 310 个定义，`risky_count=1`（`\DoubaoUpdateTaskMachineUA`，medium 55，`user_writable_path`）、`invalid_count=6`、`unreadable_count=61`、`clean_count=161`、`hidden_count=47`、`disabled_count=42`、`by_severity={"low":81,"none":161,"medium":1,"invalid":6,"unreadable":61}`，与修复前一致，未因合并逻辑引入新告警。
- 版本：`dreamav/__init__.py` 原始字节由 `0.71.0` 改为 `0.72.0`；`dist/` 未重新打包。

## 6. 已知边界

- 文件关联巡检只覆盖 9 个高风险可执行/脚本类扩展名及 `shell\open\command`，不枚举全部用户自定义关联，也不检查 COM/ContextMenu 劫持；默认命令按真实系统默认值做规范化比对，UWP/商店应用关联由系统托管，不在本检查范围。
- 代理巡检基于当前用户 HKCU 设置；不检查 WinHTTP 代理、服务账户代理或企业策略强制代理；不对 PAC 脚本内容执行分析。
- LSP 巡检只读协议目录并检查 DLL 路径与系统/用户可写属性；不加载 LSP DLL，也不判断其是否实际启用或签名有效。
- 所有新巡检均为**只读**，不自动修复/清理；用户可写目录判断基于环境变量与路径前缀，不等价于 NTFS ACL 实际写权限。

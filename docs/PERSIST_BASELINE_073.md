# 0.73.0：LSA/凭据提供程序/打印驱动持久化只读巡检、系统安全基线只读巡检（带加固建议）

## 1. LSA 包 / 凭据提供程序 / 打印驱动持久化只读巡检（新防护项目）

**模块**：`dreamav/scan/persistence_guard.py`

只读检查高价值持久化位置，不修改注册表、不加载 DLL、不执行命令。

### 检查范围
| 类型 `kind` | 位置 |
| --- | --- |
| `lsa_package` | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` 的 `Security Packages` / `Authentication Packages` / `Notification Packages` |
| `credential_provider` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers` 与 `Credential Provider Filters` 子键 CLSID 的 `InprocServer32`（缺失时回退 `LocalServer32`） |
| `print_monitor` | `HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\*\Driver` |
| `print_processor` | `HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments\*\Print Processors\*\Driver` |

### 风险判定
- **LSA 包**：
  - 内置/常见 `Security Packages` / `Authentication Packages`（如 `msv1_0`、`kerberos`、`schannel`、`wdigest`、`tspkg`、`pku2u`、`cloudAP`、`negoexts`、`sshdpinauthlsa` 等）→ 正常；
  - 未知认证/安全包 → `medium`（`unknown_lsa_package`，第三方认证组件需确认来源）；
  - `Notification Packages` 属于密码通知筛选器，非内置包名 → `high`（`custom_notification_package`）；
  - 包名是路径时：用户可写目录 → `critical`（`user_writable_lsa_package`）、UNC/远程 → `high`（`remote_lsa_package`）、脚本宿主/可疑参数 → `high`、非系统目录 → `high`、系统 DLL 缺失 → `low`；
  - 空包名/引号空值 → `invalid`（且枚举时直接跳过注册表中的 `""` 占位项）。
- **凭据提供程序**：用户可写目录 → `critical`（`user_writable_credential_provider`）；UNC/远程或脚本宿主命令 → `high`；非系统目录第三方 DLL → `medium`（`non_system_credential_provider`）；系统 DLL 缺失 → `low`；缺少 CLSID/DLL → `invalid`。
- **打印监视器/处理器**：用户可写目录 → `critical`（`user_writable_print_driver`）；UNC/远程或脚本宿主 → `high`；非系统目录 → `medium`；系统 DLL 缺失 → `low`；空名称/驱动 → `invalid`。
- **打印处理器裸 DLL 路径解析**：按环境（`Windows x64` → `System32\spool\prtprocs\x64`，x86 → `w32x86`）定位实际加载目录，再回退 `System32`，避免把系统自带的 `winprint.dll` 误报为缺失。

### 公开接口
- `analyze_lsa_package(record)`、`analyze_credential_provider(record)`、`analyze_print_driver(record)`、`analyze_persistence_record(record)`
- `normalize_dll_path()`、`is_system_dll()`、`enumerate_persistence()`
- `audit_persistence(records=None, *, limit=200, include_clean=False)`：汇总 `ok/items/total/findings_count/truncated/risky_count/invalid_count/clean_count/by_severity/note`。

## 2. 系统安全基线只读巡检（新防护项目，附可操作加固建议）

**模块**：`dreamav/scan/baseline_guard.py`

只读检查注册表安全基线，**不修改** UAC、策略、防火墙或服务；每个发现附带 `advice` 字段，给出可直接照做的加固步骤。

| 类型 `kind` | 检查内容与判定 |
| --- | --- |
| `uac` | `EnableLUA=0` → high；`ConsentPromptBehaviorAdmin=0` → high、`=4` → medium；`PromptOnSecureDesktop=0` → medium；`LocalAccountTokenFilterPolicy=1` → high |
| `defender` | 策略/状态 `DisableAntiSpyware=1`、`DisableRealtimeMonitoring=1` → high；行为/IOAV/脚本扫描被禁 → medium；压缩包扫描被禁 → low |
| `smartscreen` | `SmartScreenEnabled=Off` 或策略 `EnableSmartScreen=0` → high |
| `firewall` | `EnableFirewall=0`：公用/专用（Standard）profile → high，域 profile → medium；`DefaultInboundAction=0`（默认允许入站）→ high |
| `smb1` | `SMB1=1` → high；`=0` 正常 |
| `rdp` | `fDenyTSConnections=0` 且 `UserAuthentication=0`（无 NLA）→ high；启用但已开启 NLA → medium；已禁用正常 |
| `powershell` | `ExecutionPolicy` 为 `Unrestricted` / `Bypass` → medium |
| `lsa_protection` | `RunAsPPL=0` → low（提示性，不计入 `risky_count`） |

- 未知 `kind`/设置名/非法取值 → `invalid`，不计风险。
- `enumerate_baseline()` 只读查询上述注册表值（缺失值不产生记录，避免把系统默认值误报为关闭）；`audit_baseline(records=None, *, limit=200, include_clean=False)` 返回与 0.72 巡检一致的汇总字段。

## 3. 真实只读实测中发现并修复的误报点

1. **LSA `Security Packages` 的 `""` 占位项**：本机该多字符串值包含字面量 `""`，最初被当成未知包报 medium；现会去除首尾引号并在枚举时跳过空包名。
2. **`SshdPinAuthLsa` 白名单拼写错误**：初始白名单误写成 `sshpinauthlsa`（漏了 `d`），导致本机 Windows OpenSSH 组件被报 medium；已更正为 `sshdpinauthlsa`。
3. **打印处理器 `winprint.dll` 误报缺失**：打印处理器 DLL 实际位于 `System32\spool\prtprocs\x64` 而非 `System32`，新增 `_resolve_print_driver()` 按环境解析裸 DLL 名，本机 `winprint.dll`、打印监视器 DLL 均正常。
4. 另清理 `baseline_guard` 中 Defender 布尔判断写法，避免非标准字符串被误判。

## 4. API / CLI / UI 接入

- **Web API**：`WebApi.persistence_audit(limit=200, include_clean=False)`、`WebApi.baseline_audit(limit=200, include_clean=False)`（异常返回稳定 `ok:false` 结构）；`server._ALLOWED` 新增 `persistence_audit`、`baseline_audit`。
- **CLI**：
  - `dreamav persistence-audit [--limit N] [--all] [--json]`
  - `dreamav baseline-audit [--limit N] [--all] [--json]`（文本输出同时打印“建议：...”）
- **UI**：既有 `#hardening-more-audit` 折叠区扩展为「计划任务 / 启动劫持 / 文件关联 / 网络配置 / 持久化 / 安全基线」，新增：
  - 持久化位置：`#persist-audit-badge`、`#persist-audit-refresh`、`#persist-audit-summary`、`#persist-audit-list`
  - 系统安全基线：`#baseline-audit-badge`、`#baseline-audit-refresh`、`#baseline-audit-summary`、`#baseline-audit-list`（展示 `建议：...`）
  - 不新增 CSS，保留既有控件 ID/事件，折叠区默认收起保持页面简洁。

## 5. 验证记录

- 新增 `tests/test_persistence_baseline_073.py`（6 项）：LSA 已知/未知/自定义通知包/路径/失效；凭据提供程序与打印监测/处理器判定；持久化汇总与真实枚举；UAC/Defender/SmartScreen/防火墙判定；SMB1/RDP/PowerShell/LSA 保护判定与基线汇总；API/CLI/白名单/UI 静态断言。
- 0.73 新测：**6 passed in 7.69s**。
- 联合回归（0.73 新测 + 0.72 文件关联/网络配置 + 0.71 任务/劫持 + 0.70 服务/hosts/exclusions + 0.69 端口/autorun/网络 + WFP/netmon/removable/network_control/ops/0.68 核心加固）：**118 passed in 17.24s**。
- UI 静态回归（7 个文件）：**34 passed in 9.02s**。
- `py_compile`（改动 Python 模块与测试）与 `node --check dreamav/gui_web/webui/app.js` 通过；未启动 GUI/Guard 服务/驱动，不触发安全桌面。
- 只读实机调用（未修改注册表/策略/防火墙/服务）：
  - 持久化巡检：共 36 项，全部正常（3 个 LSA 包 + 凭据提供程序/筛选器 + 8 个打印监视器 + 1 个打印处理器；`risky_count=0`、`invalid_count=0`、`clean_count=36`）。
  - 安全基线巡检：共 12 项，待加固 5 项（`high=3`：公用/专用防火墙关闭、UAC 管理员提权无提示；`medium=2`：RDP 已启用（NLA 已开）、UAC 未使用安全桌面；`low=1`：LSA 保护未启用），正常 6 项。仅报告并附加固建议，未改动系统。
- 版本：`dreamav/__init__.py` 原始字节由 `0.72.0` 改为 `0.73.0`；`dist/` 未重新打包。

## 6. 已知边界

- 持久化巡检只覆盖 LSA 包、凭据提供程序/筛选器与打印监视器/处理器；不枚举 COM 全量 CLSID、Shell 扩展、WMI 订阅或服务（服务由 `service_audit` 覆盖）。第三方安全/生物识别/打印组件位于非系统目录时会标 `medium` 提示确认，不代表恶意。
- 安全基线巡检读取的是注册表配置值，系统最终生效状态（尤其 Defender 实时保护、SmartScreen、防火墙）仍以 Windows 安全中心/策略实际状态为准；缺失值按系统默认处理，不主动告警。
- 所有新巡检均为**只读**，不自动修复、不自动清理；加固建议需用户按需手动执行。

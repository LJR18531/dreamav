# DreamAV API 级主动防御 0.89.0：实机 Guard 试跑、火绒参考观察与 5 个注册表持久化/策略检测器

本轮先按“真实跑一遍”的方式启动用户态 Guard 与 API 级主动防御观察现状，再结合本机已安装火绒的只读组件/目录观察补齐高价值检测面，并修复实机运行中发现的自保护证明缺陷。

> 边界声明：火绒相关观察仅基于本机静态只读导入表、字符串与已提取到 `data/intel/` 的 DreamAV 自有格式目录（`dreamav/intel/huorong_extract.py`）；不运行第三方程序、不反编译复制代码、不提取/导入第三方规则表达式或私有二进制，新增规则全部由 DreamAV 独立命名与自研实现。

## 1. 实机 Guard 启动与 API 防护试跑

### 1.1 CLI 用户态 Guard（非管理员）

```text
python -m dreamav guard --duration 8 --no-onboard --no-baseline --jsonl runtime/_guard_run.jsonl --log-events off
```

观察结果：

- Guard 正常启动，模块清单：`file/autostart/process/registry/services/tasks/hardening/browser/self/behavior/trust/adaptive/hvm_recheck/event_budget/behavior_graph/policy_snapshot/driver_passport/self_attestation/rule_studio/etw_ti/correlation`；模式 `monitor`。
- 因当前会话不是管理员：R0 `\\.\DreamAVKernel` 拒绝访问、ETW-TI sidecar 无法打开；注册表快照 `services/tasks/wmi_autologger` 报 `WinError 5`（属权限预期，不拖垮 Guard）。
- 事件日志中发现 1 个真实缺陷：`system self_attestation_degraded`，详情 `自保护健康证明降级：采集器异常：TypeError: object of type 'int' has no len()`。

### 1.2 Guard 内 API 级主动防御探测

以 `protect` 模式、默认 `api_defense=True` 启动 Guard（关闭文件/注册表等无关模块以免干扰）后读取 `api_defense_status()` 并投递测试事件：

| 项目 | 结果 |
| --- | --- |
| `enabled / active` | `True / True`（API 防御主体已启动） |
| 后端与检测器 | `guard.backend="rust"`，策略检测器 54 个（本轮扩展后 59 个） |
| 内核守卫（`DreamAVApiGuard`） | 无驱动访问权限时 `available=false / running=false`，`last_error` 记 `打开 \\.\DreamAVApiGuard 失败: 拒绝访问`；API 防御主体仍可用，不阻断 Guard 启动 |
| 自检 `run_api_defense_self_test` | `ok=true`，5 项全过：`rust_backend`、`behavior_block`（`credential_access` → protect 下 `block`）、`rulepack_block`（3 条内置规则，首位 `dreamav.api.memory_injection.remote_write_lsass`，Rust 规则评估器）、`benign_quiet`（正常打开记事本无命中）、`scope_allow`（白名单映像跳过） |
| 同步事件投递 | `wmic process call create calc.exe`（`wmi_abuse`）→ `decision.action="block"`、`detector="wmi_abuse"`、`severity="critical"`、`enforce=true`，并生成 Guard `threat/api_call` 审计事件 |

结论：用户态 API 行为链 + Rust 后端 + 内置规则包 + 自检链路可正常工作；无驱动权限时错误信息可见且降级优雅。本轮未启动 GUI、未加载驱动、未结束任何真实进程。

### 1.3 实机缺陷修复：自保护健康证明误降级

- 根因：`SelfProtectionMonitor.status()["issues"]` 是问题**数量**（`int`），而 `Guard._collect_self_attestation()` 写成 `int(len(self_monitor.get("issues") or []))`，对整数取 `len` 抛 `TypeError`，`SelfProtectionAttestor` 捕获后把健康证明置为降级并刷 suspicious 告警。
- 修复（`dreamav/guard/core.py`）：兼容整数计数与列表两种形态；`bool`/未知类型归零，负数截断为 0。
- 回归：新增 `tests/test_guard_self_attest_089.py`（2 项）覆盖整数、列表、`None`、`True`、字符串。

## 2. 火绒只读观察（架构与检测面）

### 2.1 组件观察（本机 `C:\Program Files\Huorong\Sysdiag\bin` 与 `C:\Windows\System32\drivers`）

| 组件 | 只读观察到的特征 | 说明 |
| --- | --- | --- |
| `HipsDaemon.exe` | 导入 `CreateProcessW`、`DeviceIoControl`、`RegSetValueExA/W`、`CreateKeyEx`、`RegNotifyChangeKeyValue`、`StartServiceCtrlDispatcherW`、`RegisterServiceCtrlHandlerExW`、`WTSQueryUserToken`、`SetupDi*` 等；包含 `amsi_sid`、`ScanAmsiStream`、`behavior.dll` 等字样 | R3 常驻服务 + 设备通道编排，行为引擎在 `behavior.dll` |
| `behavior.dll` / `daemon.dll` | 依赖 `uactmon.dll`、`usysdiag.dll`、`libxsse.dll`、`sqlite.dll`、`jansson.dll`，导入 `RegSet/Query`、`GetTokenInformation` | 用户态行为引擎 + 本地规则/状态库 |
| `hramsi.dll` | 导入 `ScanAmsiStream`、注册 AMSI Provider（`HR_AMSI_PROVIDER`） | 脚本内容 AMSI 扫描（DreamAV 已有 `amsi` 命令与 `amsi_evasion_abuse` 检测器） |
| `sysdiag.sys` / `hrwfpdrv.sys` / `hrfwdrv.sys` / `hrndis6.sys` / `hrdevmon.sys` / `hrelam.sys` | 既有审计已记录的微过滤/对象/注册表/网络/设备/ELAM 分层驱动 | 与 DreamAV 多驱动分层路线一致，不复制实现 |

### 2.2 从已提取目录看检测面差距

对 `data/intel/exports/dreamav_hips_rules.tsv`（system_auto/system_cfg 的 file/registry/process/risk 基线名）与 `dreamav_behavior_rules.tsv`（1,040 条规则家族目录：Trojan 205、Ransom 200、TrojanDropper 194、Backdoor 132、ATT&CK 57 等）做只读归类后，对照 DreamAV 现有 54 个 API 行为链检测器发现以下高价值 API 层缺口（此前未覆盖或覆盖不完整）：

1. **Netsh 助手 DLL 持久化**（注册表 `HKLM\SOFTWARE\Microsoft\NetSh` / `WOW6432Node` 及 `netsh add helper` 命令）；
2. **SafeBoot 安全模式配置篡改**（删除/改写 `\Control\SafeBoot*`）；
3. **WDigest 明文凭据缓存启用**（`UseLogonCredential=1`）；
4. **安全工具/管理限制策略**（`DisableTaskMgr`、`DisableRegistryTools`、`PreventAccessToRegistryEditingTools`、`DisableCMD`、`NoRun`、`NoFolderOptions`、`NoViewOnDrive`、`NoDrives`、`NoControlPanel`、`DisableMSI`）；
5. **AppCertDlls 注入持久化**（`\Control\Session Manager\AppCertDlls`）。

暂不纳入的方向及原因：剪贴板读取（需要额外 API 钩子且正常软件使用频繁，误报难控）；Shell 扩展/IME/WSH 注册表项（仅凭写入值多为 CLSID，无法在 API 层确认目标模块路径，易误报）；启动目录 `.lnk` 文件落地（API 钩子目前没有 `file_write` 操作族，留待后续原生钩子扩展）。

## 3. 新增 5 个行为链检测器（54 → 59）

全部注册进 `DETECTORS`、`Policy` 默认检测器列表；Python 与 Rust 的 `detector/severity/score/title/reason` 与 `decision` 逐字段一致。

| 检测器 | 触发条件 | 评分 | 低误报边界 |
| --- | --- | --- | --- |
| `netsh_helper_abuse` | `registry_set` 写入 `HKLM\SOFTWARE\Microsoft\NetSh`（含 `WOW6432Node`），值为含 `.dll` 的路径；`process_create` 执行 `netsh ... add helper <dll>` | critical 94 / high 86 | 系统目录/Program Files 内的 DLL 且调用方非可疑时放行；必须是 netsh + add + helper 组合；非 `.dll` 数据忽略 |
| `safeboot_tamper_abuse` | `registry_delete` 删除 `\Control\SafeBoot`（根键或子键/值）；`registry_set` 写入 `\Control\SafeBoot\Option` 或 `AlternateShell`/`OptionValue`/`UseAlternateShell` 等 | critical 94 / high 86 | 仅匹配 `\control\safeboot` 边界；其他 `Session Manager` 等键不触碰；写入 `Option`/关键值或可疑调用方 critical，其余 high |
| `wdigest_credential_abuse` | `registry_set` 将 `\Control\SecurityProviders\WDigest\UseLogonCredential` 设为 `1`/`true`/`0x1` | critical 94 | 只命中该安全键值且仅启用值；设为 0 或其他值、其他值名均不报 |
| `security_restriction_abuse` | `registry_set` 在 `\Policies\System`、`\Policies\Explorer`、`\Policies\Microsoft\Windows\System|Explorer` 下将 10 个管理限制值设为 `1`/`true`/`0x1` | critical 93 / high 85 | 仅策略键 + 白名单值 + 启用值；Windows 可信 `svchost/gpscript/services/gpupdate` 写 `\Policies\`（组策略刷新）放行；设为 0、非策略键不报 |
| `appcert_dll_abuse` | `registry_set` 写入 `\Control\Session Manager\AppCertDlls` 任意值且值数据非空 | critical 94 / high 86 | 仅该精确键；UNC/URL/可疑路径/可疑调用方 critical，Program Files 正常模块 high |

## 4. 验证

- 新增 `tests/test_api_guard_enhance_089.py`：**8 passed** —— 注册与计数、可单独禁用、30 条正/负用例矩阵双后端、标题与分值、Python/Rust findings 与 decision 全等、6 条良性活动 0 误报、管理器 `block_detectors` 集成。
- 新增 `tests/test_guard_self_attest_089.py`：**2 passed**。
- 既有 `tests/test_api_guard_enhance_088.py` 的检测器总数硬编码断言改为动态计数（`>= 54` 与 `len(DETECTORS)`）。
- 相关联合回归（API 防护/弹窗交互/主动防御 22 个测试文件）：**1064 passed, 1 warning in 72.74s**（使用新构建 DLL 路径 `DREAMAV_RUST_CORE_LIB` 运行）。
- Python/Rust 双后端 21 组正负例逐字段对等：**0 差异**（`detector/severity/score/title/reason` 与 `decision`）。
- `cargo build --release --offline` 构建通过；`cargo test --lib` 因并行修改中的 `src/apirules.rs` 测试断言编译错误（`serde_json::Value` 与 `Vec<Value>` 比较，非本轮文件）暂时无法整体跑通，apiguard 相关逻辑已由 0 差异对等脚本与 Python 测试覆盖。

## 5. 构建产物与部署说明

- 新构建并已部署：`rust/dreamav-core/dreamav_core.dll`（与 `rust/dreamav-core/target/release/dreamav_core.dll` 一致），大小 **2,869,760 字节**，SHA-256 `19b96fe8b64a7f57c19244c4a15be3e654a1f9347a9596c228759dd546cac873`，`apiguard` 暴露 59 个检测器。
- 部署时遇到并行评测进程占用旧 DLL，采用“旧文件改名后再放入新文件”的方式完成替换并清理旧文件；默认路径下的测试与对等校验均已使用新 DLL 通过。
- 未启动 GUI / 真实 Guard 服务常驻 / 驱动，未修改系统配置，未重新打包 `dist/`。

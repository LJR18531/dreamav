# DreamAVApiGuard 多租户隔离、主程序直连与规则池扩容（1.8.1 当前）

> 适用版本：`DreamAVApiGuard.sys` **1.8.1**（ABI 1 兼容；1.2.0 引入多租户，1.3.0 将共享规则池扩至 256 并加入按租户/类型内核索引，1.8.0 将共享规则池扩至 512，**1.8.1 保持相同 wire layout 并将规则压缩的重叠拷贝改为 `RtlMoveMemory`**；共享池 512 条、单租户上限 480 条、至少为另一租户保留 32 槽，当前系统内置规则 **319 条**：233 block / 86 monitor），驱动闭源专有；主程序 `dreamav/guard/kernel_api_guard.py`、`dreamav/guard/api_defense.py`、`dreamav/guard/core.py` 直连系统租户（owner 0）；合作加载器与 `dreamav/partner/drivers.py` 只使用合作租户（owner 1）。下文仅历史版本数字之处以本节 1.8.1 说明为准。

## 1. 为什么升级为多租户

DreamAV 主程序自己直接打开 `\\.\DreamAVApiGuard`，合作方则通过 DreamAV 合作加载器打开同一驱动。1.1.0 只有一份全局规则表、模式、锚点和事件环，任何一方执行 `set_rules` / `clear_rules` / `set_mode` / `set_anchor` 都会覆盖另一方的策略或抢走修改权，必然冲突。

1.2.0 在不改变设备名与 IOCTL 编号的前提下，把驱动状态拆成两个互相隔离的租户；1.3.0 继续沿用同一 ABI 与租户模型，只扩展规则池容量与内核匹配索引：

| 租户 | owner_id | 唯一使用者 | 说明 |
| --- | --- | --- | --- |
| system（系统租户） | `0` | DreamAV 主程序 | `KernelApiGuardService` 直接打开设备，上传主程序内置系统规则并使用独立模式/锚点/事件环 |
| partner（合作租户） | `1` | DreamAV 合作加载器 | 加载器独占该租户；合作方经内部通信协议 `drivers.invoke(driver="api_guard", ...)` 间接调用，零内置规则 |

驱动仍然**不内置任何规则**：主程序的 319 条原创系统规则（233 block / 86 monitor）由主程序在启动时上传到 owner 0；合作方规则由合作方通过加载器上传到 owner 1。1.8.1 共享池总容量 **512** 条，单租户上限 **480**、至少为另一租户保留 **32** 槽；系统常驻 319 条后，合作租户仍可使用最多 193 槽（并始终保留 32 槽下限）。任一租户都不能驱逐或覆盖另一租户的规则。

## 2. ABI 与 wire layout（ABI 1 不变，1.3.0 随规则池扩大可变结构尺寸）

设备：`\\.\DreamAVApiGuard`；IOCTL 编号与 1.1.0 相同（`FILE_DEVICE_UNKNOWN=0x22`，`0x880..0x888` 对应 `GET_VERSION/GET_STATUS/SET_MODE/SET_RULES/GET_RULES/CLEAR_RULES/GET_EVENTS/CLEAR_EVENTS/SET_ANCHOR`，即 `0x226200/0x226204/0x22E208/0x22E20C/0x22E210/0x22E214/0x22E218/0x22E21C/0x22E220`），全部 `METHOD_BUFFERED`。

1.8.0 将规则池从 256 扩至 **512**，因此 `SET_RULES` 输入与 `GET_RULES` 输出从 337928 字节扩为 **675848 字节**（`8 + 512*1320`），其余结构尺寸不变（32/88/1320/8/8/1608/8/25736）；客户端 `dreamav/r0/api_guard_client.py` 导入时断言尺寸与偏移。1.8.0 客户端 `set_rules` 只发送实际前缀（`8 + N*1320`）；旧 256 槽驱动会在客户端/合作网关被版本冲突拒绝（`max_rules<512`）。字段语义如下：

- `DREAMAV_APIG_VERSION`：`Reserved0 -> MaxOwners`（偏移 24），`Reserved1 -> EventsPerOwner`（偏移 28）。1.8.1 固定返回 `max_owners=2`、`events_per_owner=64`、`max_rules=512`、`driver_version=0x00010801`（`"1.8.1"`）；客户端额外暴露 `max_owner_rules=480`、`reserved_rules=32`。
- `DREAMAV_APIG_STATUS`：`Reserved -> BlockOwnerMask`（偏移 84），bit0=系统租户处于 block，bit1=合作租户处于 block。
- `DREAMAV_APIG_RULE`：`Reserved -> OwnerId`（偏移 20）。`SET_RULES` 输入时客户端可填 0 或本租户 ID，驱动强制写入当前操作租户；`GET_RULES` 输出为实际归属租户，`rule_index` 为该租户子集内的本地索引（0..N-1）。
- 新增 `DREAMAV_APIG_OWNER_INPUT {UINT32 OwnerId; UINT32 Flags;}`（8 字节）。输入 `Flags` 低 8 位携带目标租户（0/1），高位必须为 0，否则 `STATUS_INVALID_PARAMETER`。
- 事件 `Flags`：低 8 位保留原 flag（`would_block/thread_target/duplicate`），**高 8 位编码 owner**（`(flags & 0xFF00) >> 8`）。Python 解码输出 `owner_id`、`owner`。
- `GET_STATUS`：无输入（或 `OwnerId=0xFFFFFFFF`）返回全局聚合视图（`BlockOwnerMask` 合并、`AnchorPid` 取系统租户锚点、`EventCapacity=128`、规则/事件计数为两租户之和）；带 owner 输入返回该租户视图（`EventCapacity=64`）。
- `SET_MODE` / `SET_ANCHOR`：`Flags` 低 8 位=owner；只改变该租户的模式/锚点。
- `SET_RULES`：只替换该租户的规则子集，保留另一租户规则并按相对顺序压缩；1.8.0 两租户共享 **512** 条总池，且单租户 `Input->Count` 不得超过 `DREAMAV_APIG_MAX_OWNER_RULES`（**480**）；若 `Count > 480` 或 `otherCount + input.Count > 512` 返回 `STATUS_INSUFFICIENT_RESOURCES`，**不驱逐、不修改**对方租户，也不修改本租户原有快照，保证任一租户至少为另一租户保留 32 槽。`SET_RULES` 仍只要求 `InputBufferLength` 覆盖到实际规则条数（前缀校验），客户端据此只发送 `8 + N*1320` 字节。
- `GET_RULES` / `CLEAR_RULES` / `CLEAR_EVENTS`：带 owner 输入时只作用于该租户；无输入时兼容旧客户端，默认 `owner=0`。
- `GET_EVENTS`：必须携带输入（limit + owner flag），每次最多 16 条，只消费该租户的事件环。每租户独立 64 条非分页池事件环（总容量仍 128），满则各自 `EventDropped++`。
- 锚点：两租户独立。`SET_ANCHOR` 非 0 后，`SET_MODE/SET_RULES/CLEAR_RULES/SET_ANCHOR/GET_EVENTS/CLEAR_EVENTS` 只允许该租户锚点 PID 调用；另一租户的锚点完全不受影响。`GET_STATUS`、`GET_VERSION`、`GET_RULES` 诊断仍可用。

### 内核拦截语义

`ObRegisterCallbacks`（进程/线程句柄创建与复制）、`CmRegisterCallbackEx`（注册表写/删/建/重命名/安全/恢复）、`PsSetCreateProcessNotifyRoutineEx`（进程创建）回调会按租户/类型索引匹配规则。驱动在规则表更新时重建 `g_ApigTypeRuleIndex[owner][type][]`、`g_ApigTypeRuleCount[owner][type]` 与 `g_ApigRuleLocalIndex[]`，匹配时只扫描该租户该类型下的规则，保留“同租户同类型规则数组顺序第一条命中生效”的原有语义，避免 224+ 条规则全表线性扫描：

- 句柄访问位剥离：两租户同时命中时，各自按规则计算剥离权限并取并集剥离（只取各规则定义的危险位）；任一方安全判定都不可被另一方差掉。
- 注册表/进程创建阻断：任一租户处于 block 模式且自己的 block 规则命中即拒绝；另一租户 monitor 模式只记录自己的 `would_block` 事件。
- 事件归属：每个命中的租户各自在自己的事件环写入一条事件，`flags` 高 8 位=owner，`rule_index` 为该租户本地索引；不会把一方的规则索引/事件混到另一方。
- 仅使用公开内核回调，不改 SSDT/KiServiceTable/ntoskrnl；规则计数为 0 的租户回调快速放行。

## 3. DreamAV 主程序直连系统租户（owner 0）

### 3.1 模块与接线

- `dreamav/guard/kernel_api_guard.py`：`KernelApiGuardService` 直接持有 owner 0 客户端，负责启动/停止、内置规则、模式映射、轮询事件环、冲突检测与事件映射。
- `dreamav/guard/api_defense.py`：`ApiDefenseManager` 新增策略键：
  - `kernel_guard_enabled`（默认 `true`）
  - `kernel_guard_mode`（`auto|monitor|block`，默认 `auto`：行为链 `mode=protect` -> 驱动 `block`，`mode=monitor` -> 驱动 `monitor`）
  - `kernel_guard_anchor`（默认 `true`，锚定到主程序自身 PID）
  - `kernel_guard_builtin_rules`（默认 `true`，上传 319 条原创内置系统规则）
  - `kernel_guard_poll_interval`（默认 `0.2` 秒，范围 0.05–5.0）
- `dreamav/guard/core.py`：`Guard` 启动时调用 `_start_api_defense()`（位于 `_start_wfp_telemetry()` 之后），关闭时 `_shutdown()` 最先调用 `_stop_api_defense()`；`status()["api_defense"]` 暴露管理器状态（`guard`、`kernel_guard`、`kernel_policy`、`stats`）。`Guard` 不额外启动 `ThreatIntelWatcher`；ETW-TI 命中在 `_on_threat_intel` 中喂给同一个 `ApiDefenseManager` 行为链。
- 主程序主动调用接口：`KernelApiGuardService` 支持 `start(mode, anchor, use_builtin_rules, rules, poll_interval, on_events, start_thread)`、`stop()`、`poll_once()`、`apply_mode()`、`refresh_rules(rules|use_builtin)`、`set_use_builtin()`、`status()`；`ApiDefenseManager` 支持 `start_kernel_guard()`、`stop_kernel_guard()`、`kernel_guard_status()`、`set_kernel_guard_mode()`、`refresh_kernel_rules(rules|use_builtin)`、`ingest_kernel_event()`。

### 3.2 主程序内置系统规则（319 条：233 条 block + 86 条 monitor，仅 owner 0）

规则源单一真源为 `dreamav/guard/apiguard_rulepack.py` 的 `BUILTIN_SYSTEM_RULES`（`kernel_api_guard.py` 导入导出），全部原创；每条规则按同类型内 block 在前、monitor 在后排序，避免宽观测规则遮蔽窄阻断规则。当前分布（1.8.1）：

| 类型 | block | monitor | 覆盖重点（摘要） |
| --- | ---: | ---: | --- |
| `process_access` | 56 | 1 | block：核心安全/系统进程句柄保护，含 `lsass/lsaiso/winlogon/services/wininit/csrss/smss/spoolsv/explorer/dwm/svchost/MsMpEng/MpDefenderCoreService/SecurityHealthService/SenseIR/SenseCncProxy/SgrmBroker/sppsvc/taskhostw/runtimebroker/sihost/SearchIndexer/SearchProtocolHost/audiodg/fontdrvhost/MsSense` 及 `Sense*.exe` 助手组；monitor：`explorer.exe`（详见 `apiguard_rulepack.py`） |
| `registry` | 33 | 30 | block：IFEO `Debugger`/`SilentProcessExit`、UAC/协议处理器劫持（`ms-settings/mscfile/ms-msdt/search-ms/Folder/exefile/batfile/cmdfile/comfile/piffile/scrfile` 等）、安全基线 `EnableLUA`/`RunAsPPL*`/`UseLogonCredential`、Winlogon `Userinit`/`Shell`、Hive 保存/替换等；monitor：Run/RunOnce/RunServices、Winlogon、SpecialAccounts、LSA/SecurityProviders、Services、Defender/防火墙、IFEO、AppInit/AppCertDlls、Active Setup、Policies（System/Explorer/CredUI/Safer/AppLocker）、WMI、COM、浏览器扩展、Office 安全、Print Environments 等持久化/劫持面 |
| `process_create` | 144 | 26 | block：卷影/备份/恢复破坏、LOLBin/脚本宿主远程执行、停删/禁用/降级 Defender/防火墙/安全中心/`Sense` 服务（含 `start= demand`、PowerShell Manual、Defender 偏好禁用与用户可写目录排除、Defender 计划任务停删）、终止安全进程、受保护进程派生异常子进程、编码/隐藏 PowerShell 等；monitor：高信号 PowerShell/WMI/计划任务/证书工具/BITS 下载、公共/临时目录脚本宿主、防火墙重置/旧语法关闭等 |
| `kernel_image` | 0 | 8 | monitor：公共/临时/下载/ProgramData/任意用户目录/回收站等高关注目录的内核镜像加载，以及可疑镜像名 |
| `thread_create` | 0 | 21 | monitor：跨进程线程创建观测（安全/系统/登录界面/Defender/`Sense`/explorer/spoolsv/wmiprvse/SearchIndexer/SgrmBroker 等高价值目标） |
| **合计** | **233** | **86** | **319 条**（规范化签名唯一，block 全部位于同类型 monitor 之前） |

> 1.8.1 规则池上限 **512**：单租户上限 **480**、至少为另一租户保留 **32** 槽；主程序 319 条系统规则占 owner 0，系统常驻时合作租户 owner 1 最多可用 **193** 槽；池满返回 `ERR_CONFLICT(rule_capacity_exhausted)`，任何一方都不会驱逐另一方规则。`SET_RULES`/`GET_RULES` wire 尺寸 675848 字节（8+512×1320），客户端 `set_rules` 只发送实际前缀 `8+N×1320`。详细规则变更见 `docs/KERNEL_RULES_APIGUARD_224.md` 第 22 节。

内置规则在 `monitor` 模式只产生 `would_block`/观测事件；主程序行为链切到 `protect` 且 `kernel_guard_mode=auto`（或显式 `block`）时，驱动规则级 `block` 才在 API 生效前真正拒绝。主程序调用 `refresh_kernel_rules(custom)` 时只替换 owner 0 规则并自动关闭 `builtin_rules` 标记；之后仅改变模式不会把自定义规则重置回内置规则，显式 `configure({"kernel_guard_builtin_rules": true})` 或 `refresh_kernel_rules(use_builtin=True)` 才会恢复 319 条内置规则。内核事件除写 `kernel_api_guard_event` 审计外，还会进入 API 行为链；内核注册表事件不携带 `value_data` 时，`uac_bypass`/`persistence_abuse`/`com_hijack` 均识别 `source="dreamav-api-guard-kernel"` 并给出高置信告警（Rust 与 Python 后端一致）。

### 3.3 启动、冲突检测与退出顺序

1. 启动前 `stop()` 清理上一次本进程残留的 owner 0 会话。
2. `client.open(fallback_read_only=False)` 以读写方式打开设备；非管理员或驱动未加载时记录 `conflict="driver_not_available_or_not_admin"`，不影响 Guard 其他防护。
3. `version()` 检查 `max_owners>=2`、`events_per_owner>=64` 且 **`max_rules>=512`**；旧单租户驱动标记 `conflict="driver_version_not_multi_tenant"`，旧 256 槽驱动标记 `conflict="driver_version_rule_capacity_too_small"`，均不写任何规则/模式，避免污染全局状态。
4. `status()` 检查系统租户锚点：非 0 且不是当前 PID 时标记 `conflict="system_tenant_anchored_by_other_pid:<pid>"` 并关闭句柄，**不修改、不清空**其他进程的系统租户状态。
5. 依次执行 `set_anchor(self_pid)`（可选）→ `set_rules(builtin or custom)` → `set_mode(effective_mode)` → `clear_events()`（只清自己租户陈旧事件）→ 启动后台轮询线程。
6. 任何一步失败：best-effort 回滚**仅 owner 0**（`set_mode monitor`、`clear_rules`、`clear_events`、`set_anchor 0`）并关闭句柄。共享 512 规则池满或单租户超过 480（WinError 1450/8/14）标记 `conflict="shared_rule_capacity_exhausted"`，不驱逐合作租户规则。
7. 退出一律 `stop()`：停止轮询线程并等待结束 → `set_mode monitor` → `clear_rules` → `clear_events` → `set_anchor 0` → `close()`；只释放 owner 0，不触碰合作租户 owner 1 的规则/模式/锚点/事件。

### 3.4 内核事件进入行为链与审计日志

`kernel_event_to_api_call(event)` 将驱动事件映射成现有 `normalize_api_call` 可直接接受的通用 `api_call` 输入：

- `process_access` → `api="NtOpenProcess"`，`pid=caller_pid`、`target_pid`、`target_image`、`desired_access=original_access`、`remote=(caller_pid!=target_pid)`、`blocked`，并把 `kernel_guard_owner/rule_index/rule_action/operation_names/blocked/would_block/result_status` 等放入 `object`。
- `registry` → `api="NtSetValueKey"`，`registry_path=target`、`value_name=extra`、`blocked`。
- `process_create` → `api="NtCreateUserProcess"`，`pid=caller_pid`、`target_pid`、`target_image`、`command_line=extra`、`blocked`。

映射后的事件进入 `ApiBehaviorGuard` 行为链（与 ETW-TI、用户态钩子共享检测器/状态机/冷却去重），命中时产生 `event="api_call"` 事件；无论是否命中检测器，`kernel_event_audit(event)` 都会额外生成一条 `dreamav.event.v1` 审计事件：

- `source="dreamav-api-guard-kernel"`、`event="kernel_api_guard_event"`、`category=process|registry`
- 动作：驱动已拒绝 → `action="kernel_api_guard_blocked"`、`severity="high"`、`verdict="malicious"`；`would_block` → `action="kernel_api_guard_would_block"`、`severity="medium"`、`verdict="suspicious"`；其余观测 → `kernel_api_guard_observed` / `info` / `observed`
- `subject={pid, image}`；`object` 含 `type/owner_id/owner/operation/operation_names/rule_index/rule_action/target/target_display/target_pid/extra/original_access/applied_access/result_status/blocked/would_block/flags/flag_names/caller_native/target_native`
- `labels` 含 `source:dreamav-api-guard-kernel`、`guard:kernel_api_guard:system`、`api_guard_type:*`、`api_guard_action:*`、`api_guard_flag:*`
- `event_id="kernel-api-guard:<owner_id>:<rule_index>:<unix_ms>:<caller_pid>:<target_pid>"`

Guard 的 `_on_api_defense_event` 再把 `API_CALL_EVENT` 与内核审计事件统一写入 Guard 审计/体验通知/因果图；状态计数见 `api_defense.stats.kernel_events/kernel_findings/kernel_audit_events/kernel_invalid`。

## 4. 合作加载器（仅 owner 1）

- `dreamav/partner/drivers.py` 中 `RealDriverGateway` 的所有 `api_guard` 动作固定使用 `ApiGuardClient(owner_id=OWNER_PARTNER=1)`；Mock 网关状态/规则/事件同样标记 `owner_id=1, owner="partner"`，用于离线测试隔离语义。
- `api_guard.status` 先调用 `ag.probe(owner_id=1)`，若 `version.max_owners<2` 或 `version.max_rules<512` 返回 `ERR_CONFLICT`（`details.reason="driver_version_conflict"`、`required_version="1.8.0"`）；`version` 返回 `tenant_ready` 字段（要求 `max_owners>=2` 且 `max_rules>=512`）。
- 除 `version` 外所有动作先执行 `_require_api_guard_tenant` 校验多租户版本，避免旧全局驱动与主程序争抢状态。
- `set_rules` 仅替换 owner 1 子集并保留 owner 0 规则；单租户上限 480 且总池 512 条不足时驱动返回 `STATUS_INSUFFICIENT_RESOURCES`，网关映射为 `ERR_CONFLICT`（`details.reason="rule_capacity_exhausted"`、`winerror=1450`），不驱逐系统租户或已有规则。
- `events` 的 `limit` 上限为 `EVENTS_PER_OWNER=64`（每批 ≤16 自动循环），返回 `owner_id=1, owner="partner"`；`events.poll` 的加载器后台轮询同样把 `api_guard` 请求夹到 64，避免 1.2.0 驱动按 128 环参数返回 `INVALID_PARAMS` 导致 `guard_poll.api_guard.ok=false`；`clear_rules/clear_events` 仍需 `confirm=true`，且只清 owner 1。
- 锚点语义保持：建议 `set_anchor(process_id="loader")` 把 owner 1 锚定到加载器 PID；退出前 `set_mode("monitor")` → `clear_rules(confirm=true)` → `clear_events(confirm=true)`（只影响合作租户），再关闭加载器。
- 事件经 `normalize_api_guard_event` 归一化后进入合作方规则引擎（`event="api_guard_event"`、`source="dreamav-api-guard-kernel"`），并新增 `owner_id/owner` 上下文；合作方可用 `kernel_api_guard` 模板编写自己的规则。

## 5. 安装、升级与验证

构建与安装（管理员、testsigning=Yes、Secure Boot=Off 的测试环境）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\driver\build-api-guard.ps1 -Configuration Release
powershell -NoProfile -ExecutionPolicy Bypass -File .\driver\install-api-guard.ps1 -Configuration Release -TrustTestCertificate -Start
```

`install-api-guard.ps1` 的期望包标记为 `DreamAVApiGuard-1.8.1`，支持 DreamAV 管理的旧版 `DreamAVApiGuard-x.y.z` 服务原地升级（必须显式 `-Start`：停服 → 替换镜像 → 更新 `DreamAVPackageId` → 启动）；非 DreamAV 管理的同名服务拒绝覆盖。

当前（1.8.1）验证结果：

- 驱动 Release 签名构建成功：包目录 `bin/x64/Release/DreamAVApiGuardPackage/`，`.sys` 与 `.cat` 签名 `Valid`，`.sys` 41,416 字节、SHA-256 `33E1A453ED8F135426D60728A5A01389BE43B11DBA7A9A3ECD103B22D9283FAD`，`.cat` 2,946 字节、SHA-256 `45570EEB5D5034F1A0776DFBA190D0DBCB3E26D425A13E8319170D28AD026436`；`InfVerif`/`Inf2Cat` 无错误。
- Python 端 `ag.normalize_rules(builtin_system_rules())` 319 条（233 block / 86 monitor）全部通过 480 单租户上限与 512 规则池客户端校验，规则签名唯一；8 文件回归 **151 passed**（`tests/test_guard_kernel_api.py tests/test_kernel_api_guard.py tests/test_partner_api_guard_150.py tests/test_partner_api_guard_160.py tests/test_partner_api_guard_170.py tests/test_api_guard.py tests/test_partner_drivers.py tests/test_partner_active_defense.py`）。
- 本轮未以管理员权限在本机加载 1.8.1 驱动做实机 IOCTL 验证，`tests/test_kernel_api_guard_live.py` 未执行；实机加载需管理员 + testsigning 环境。

1.3.0 历史验证结果（保留作参考）：

- 驱动 Release 签名构建成功：包目录 `bin/x64/Release/DreamAVApiGuardPackage/`，`.sys` 与 `.cat` 签名 `Valid`，`.sys` SHA256 `3731586E11D7551EE0433365DAB18F18647A09A4558942DC42FBC20B57D5007D`；`InfVerif`/`Inf2Cat` 无错误无警告。
- Python 端 `ag.normalize_rules(builtin_system_rules())` 224 条全部通过 256 槽客户端校验，规则签名唯一；`tests/test_api_guard.py tests/test_guard_kernel_api.py tests/test_kernel_api_guard.py tests/test_partner_active_defense.py tests/test_partner_drivers.py tests/test_partner_features.py tests/test_native_api_hook.py` 回归 **116 passed**。
- 本轮未以管理员权限在本机加载 1.3.0 驱动做实机 IOCTL 验证（旧 1.2.0 实机记录见下）；1.3.0 的驱动构建已通过，实机加载与 `tests/test_kernel_api_guard_live.py` 需在管理员 + testsigning 环境执行。

1.2.0 历史验证记录（保留作参考）：

- 1.2.0 驱动 Release 签名构建与实机加载成功（Windows 11 10.0.26200 x64，管理员 + testsigning）：`version=1.2.0`、`max_owners=2`、`events_per_owner=64`、`callback_mask=0xF`；`tests/test_kernel_api_guard_live.py` 9 passed，验证两租户隔离与 32 条共享池满行为。
- 1.2.0 主程序系统租户实机集成验证通过：owner 0 锚定当前进程、20 条内置规则生效、真实写入被 block 拒绝并产生审计事件；同时 owner 1 规则保留且互不串事件。
- 单元回归：`tests/test_guard_kernel_api.py`、`tests/test_kernel_api_guard.py`、`tests/test_api_guard.py` 等全部通过。
- 未在实体 Windows 10 主机重复实机加载；驱动仅使用 Win7+ 公开回调与 `ExAllocatePoolWithTag` 等传统内核 API，Windows 10 x64 设计兼容。

### 清理测试环境

```powershell
sc.exe stop DreamAVApiGuard
sc.exe delete DreamAVApiGuard
Remove-Item -LiteralPath "$env:SystemRoot\System32\drivers\DreamAVApiGuard.sys" -Force -ErrorAction SilentlyContinue
```

## 6. 相关文件

- 驱动源码（闭源专有，仅仓库内部维护）：`driver/DreamAVApiGuard/{Protocol.h,Driver.h,Driver.c,Intercept.c,DreamAVApiGuard.inf}`、`driver/build-api-guard.ps1`、`driver/install-api-guard.ps1`
- 主程序：`dreamav/guard/kernel_api_guard.py`、`dreamav/guard/api_defense.py`、`dreamav/guard/core.py`
- 客户端：`dreamav/r0/api_guard_client.py`
- 合作加载器：`dreamav/partner/drivers.py`、`dreamav/partner/backend.py`
- 测试：`tests/test_guard_kernel_api.py`、`tests/test_kernel_api_guard.py`、`tests/test_kernel_api_guard_live.py`
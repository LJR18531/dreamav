# DreamAVApiGuard 1.2.0 多租户隔离与主程序直连

> 适用版本：`DreamAVApiGuard.sys` 1.2.0（ABI 1 兼容），驱动闭源专有；主程序 `dreamav/guard/kernel_api_guard.py`、`dreamav/guard/api_defense.py`、`dreamav/guard/core.py` 直连系统租户（owner 0）；合作加载器与 `dreamav/partner/drivers.py` 只使用合作租户（owner 1）。

## 1. 为什么升级为多租户

DreamAV 主程序自己直接打开 `\\.\DreamAVApiGuard`，合作方则通过 DreamAV 合作加载器打开同一驱动。1.1.0 只有一份全局规则表、模式、锚点和事件环，任何一方执行 `set_rules` / `clear_rules` / `set_mode` / `set_anchor` 都会覆盖另一方的策略或抢走修改权，必然冲突。

1.2.0 在不改变设备名与 IOCTL 编号的前提下，把驱动状态拆成两个互相隔离的租户：

| 租户 | owner_id | 唯一使用者 | 说明 |
| --- | --- | --- | --- |
| system（系统租户） | `0` | DreamAV 主程序 | `KernelApiGuardService` 直接打开设备，上传主程序内置系统规则并使用独立模式/锚点/事件环 |
| partner（合作租户） | `1` | DreamAV 合作加载器 | 加载器独占该租户；合作方经内部通信协议 `drivers.invoke(driver="api_guard", ...)` 间接调用，零内置规则 |

驱动仍然**不内置任何规则**：主程序的 20 条系统规则由主程序在启动时上传到 owner 0；合作方规则由合作方通过加载器上传到 owner 1（共享 32 条池扣除系统规则后剩余 12 槽）。

## 2. ABI 与 wire layout（ABI 1 不变大小，字段语义扩展）

设备：`\\.\DreamAVApiGuard`；IOCTL 编号与 1.1.0 相同（`FILE_DEVICE_UNKNOWN=0x22`，`0x880..0x888` 对应 `GET_VERSION/GET_STATUS/SET_MODE/SET_RULES/GET_RULES/CLEAR_RULES/GET_EVENTS/CLEAR_EVENTS/SET_ANCHOR`，即 `0x226200/0x226204/0x22E208/0x22E20C/0x22E210/0x22E214/0x22E218/0x22E21C/0x22E220`），全部 `METHOD_BUFFERED`。

结构体大小保持不变（32/88/1320/42248/42248/8/8/1608/8/25736），字段改名如下（Python 客户端 `dreamav/r0/api_guard_client.py` 导入时断言尺寸与偏移）：

- `DREAMAV_APIG_VERSION`：`Reserved0 -> MaxOwners`（偏移 24），`Reserved1 -> EventsPerOwner`（偏移 28）。1.2.0 固定返回 `max_owners=2`、`events_per_owner=64`、`driver_version=0x00010200`（`"1.2.0"`）。
- `DREAMAV_APIG_STATUS`：`Reserved -> BlockOwnerMask`（偏移 84），bit0=系统租户处于 block，bit1=合作租户处于 block。
- `DREAMAV_APIG_RULE`：`Reserved -> OwnerId`（偏移 20）。`SET_RULES` 输入时客户端可填 0 或本租户 ID，驱动强制写入当前操作租户；`GET_RULES` 输出为实际归属租户，`rule_index` 为该租户子集内的本地索引（0..N-1）。
- 新增 `DREAMAV_APIG_OWNER_INPUT {UINT32 OwnerId; UINT32 Flags;}`（8 字节）。输入 `Flags` 低 8 位携带目标租户（0/1），高位必须为 0，否则 `STATUS_INVALID_PARAMETER`。
- 事件 `Flags`：低 8 位保留原 flag（`would_block/thread_target/duplicate`），**高 8 位编码 owner**（`(flags & 0xFF00) >> 8`）。Python 解码输出 `owner_id`、`owner`。
- `GET_STATUS`：无输入（或 `OwnerId=0xFFFFFFFF`）返回全局聚合视图（`BlockOwnerMask` 合并、`AnchorPid` 取系统租户锚点、`EventCapacity=128`、规则/事件计数为两租户之和）；带 owner 输入返回该租户视图（`EventCapacity=64`）。
- `SET_MODE` / `SET_ANCHOR`：`Flags` 低 8 位=owner；只改变该租户的模式/锚点。
- `SET_RULES`：只替换该租户的规则子集，保留另一租户规则并按相对顺序压缩；两租户共享 32 条总池，若 `otherCount + input.Count > 32` 返回 `STATUS_INSUFFICIENT_RESOURCES`，**不驱逐、不修改**对方租户，也不修改本租户原有快照。
- `GET_RULES` / `CLEAR_RULES` / `CLEAR_EVENTS`：带 owner 输入时只作用于该租户；无输入时兼容旧客户端，默认 `owner=0`。
- `GET_EVENTS`：必须携带输入（limit + owner flag），每次最多 16 条，只消费该租户的事件环。每租户独立 64 条非分页池事件环（总容量仍 128），满则各自 `EventDropped++`。
- 锚点：两租户独立。`SET_ANCHOR` 非 0 后，`SET_MODE/SET_RULES/CLEAR_RULES/SET_ANCHOR/GET_EVENTS/CLEAR_EVENTS` 只允许该租户锚点 PID 调用；另一租户的锚点完全不受影响。`GET_STATUS`、`GET_VERSION`、`GET_RULES` 诊断仍可用。

### 内核拦截语义

`ObRegisterCallbacks`（进程/线程句柄创建与复制）、`CmRegisterCallbackEx`（注册表写/删/建/重命名/安全/恢复）、`PsSetCreateProcessNotifyRoutineEx`（进程创建）回调会按顺序匹配两个租户的规则：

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
  - `kernel_guard_builtin_rules`（默认 `true`，上传 20 条内置系统规则）
  - `kernel_guard_poll_interval`（默认 `0.2` 秒，范围 0.05–5.0）
- `dreamav/guard/core.py`：`Guard` 启动时调用 `_start_api_defense()`（位于 `_start_wfp_telemetry()` 之后），关闭时 `_shutdown()` 最先调用 `_stop_api_defense()`；`status()["api_defense"]` 暴露管理器状态（`guard`、`kernel_guard`、`kernel_policy`、`stats`）。`Guard` 不额外启动 `ThreatIntelWatcher`；ETW-TI 命中在 `_on_threat_intel` 中喂给同一个 `ApiDefenseManager` 行为链。
- 主程序主动调用接口：`KernelApiGuardService` 支持 `start(mode, anchor, use_builtin_rules, rules, poll_interval, on_events, start_thread)`、`stop()`、`poll_once()`、`apply_mode()`、`refresh_rules(rules|use_builtin)`、`set_use_builtin()`、`status()`；`ApiDefenseManager` 支持 `start_kernel_guard()`、`stop_kernel_guard()`、`kernel_guard_status()`、`set_kernel_guard_mode()`、`refresh_kernel_rules(rules|use_builtin)`、`ingest_kernel_event()`。

### 3.2 主程序内置系统规则（20 条：9 条 block + 11 条 monitor，仅 owner 0）

| 类型 | 动作（规则级） | 目标 | 说明 |
| --- | --- | --- | --- |
| process_access | block | `lsass.exe`（`create/duplicate`，access 0x7A：`TERMINATE|VM_READ|VM_WRITE|VM_OPERATION|CREATE_THREAD`） | 阻止窃取凭据/终止 LSASS 的高危句柄 |
| process_access | monitor | `winlogon.exe`、`services.exe` | 只观测：避免误伤无障碍/系统维护工具 |
| registry | block | `HKLM\SOFTWARE\*Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*`，value `Debugger`，`set_value`（覆盖 x64 与 WOW6432Node） | 阻止 IFEO 劫持/调试器替换 |
| registry | block | `HKCU\Software\Classes\ms-settings\Shell\Open\command`（默认值，任意操作） | 阻止 ms-settings UAC 绕过（fodhelper） |
| registry | block | `HKCU\Software\Classes\mscfile\Shell\Open\command`（默认值，任意操作） | 阻止 mscfile UAC 绕过（eventvwr） |
| registry | monitor | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa*` | 观测 LSA 篡改（含键自身），压误报 |
| registry | monitor | `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender*` | 观测篡改 Defender 策略（含键自身） |
| registry | monitor | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run*`，`set/delete` | 观测 Run 键修改（含键自身及子键） |
| registry | monitor | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run*`，`set/delete` | 观测当前用户 Run 键修改 |
| registry | monitor | `HKLM\SYSTEM\CurrentControlSet\Services\*`，value `ImagePath`，任意操作 | 观测服务二进制路径篡改 |
| registry | monitor | `HKCU\Software\Classes\CLSID\*\*Server32`（InprocServer32/LocalServer32） | 观测 COM 服务器劫持注册 |
| registry | monitor | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`，任意操作 | 观测 Winlogon 配置篡改 |
| process_create | block | `vssadmin.exe`，命令行 `*delete*shadows*` | 阻止删除卷影副本勒索/破坏行为 |
| process_create | block | `wbadmin.exe`，命令行 `*delete*catalog*` | 阻止删除备份目录 |
| process_create | block | `bcdedit.exe`，命令行 `*recoveryenabled*no*` | 阻止关闭恢复环境 |
| process_create | block | `schtasks.exe`，命令行 `* -enc*` | 阻止借计划任务执行编码/混淆载荷 |
| process_create | block | `schtasks.exe`，命令行 `*\users\public\*` | 阻止计划任务指向公共目录载荷 |
| process_create | monitor | `powershell.exe`，命令行 `* -enc*` | 仅观测编码命令，低误报 |
| process_create | monitor | `pwsh.exe`，命令行 `* -enc*` | 仅观测编码命令，低误报 |

> 规则总量上限 32：主程序 20 条系统规则占 owner 0，合作租户 owner 1 可用剩余 12 槽；池满返回 `ERR_CONFLICT(rule_capacity_exhausted)`，任何一方都不会驱逐另一方规则。

内置规则在 `monitor` 模式只产生 `would_block`/观测事件；主程序行为链切到 `protect` 且 `kernel_guard_mode=auto`（或显式 `block`）时，驱动规则级 `block` 才在 API 生效前真正拒绝。主程序调用 `refresh_kernel_rules(custom)` 时只替换 owner 0 规则并自动关闭 `builtin_rules` 标记；之后仅改变模式不会把自定义规则重置回内置规则，显式 `configure({"kernel_guard_builtin_rules": true})` 或 `refresh_kernel_rules(use_builtin=True)` 才会恢复 20 条内置规则。内核事件除写 `kernel_api_guard_event` 审计外，还会进入 API 行为链；内核注册表事件不携带 `value_data` 时，`uac_bypass`/`persistence_abuse`/`com_hijack` 均识别 `source="dreamav-api-guard-kernel"` 并给出高置信告警（Rust 与 Python 后端一致）。

### 3.3 启动、冲突检测与退出顺序

1. 启动前 `stop()` 清理上一次本进程残留的 owner 0 会话。
2. `client.open(fallback_read_only=False)` 以读写方式打开设备；非管理员或驱动未加载时记录 `conflict="driver_not_available_or_not_admin"`，不影响 Guard 其他防护。
3. `version()` 检查 `max_owners>=2` 且 `events_per_owner>=64`；旧单租户驱动直接拒绝并标记 `conflict="driver_version_not_multi_tenant"`，不写任何规则/模式，避免污染全局单租户状态。
4. `status()` 检查系统租户锚点：非 0 且不是当前 PID 时标记 `conflict="system_tenant_anchored_by_other_pid:<pid>"` 并关闭句柄，**不修改、不清空**其他进程的系统租户状态。
5. 依次执行 `set_anchor(self_pid)`（可选）→ `set_rules(builtin or custom)` → `set_mode(effective_mode)` → `clear_events()`（只清自己租户陈旧事件）→ 启动后台轮询线程。
6. 任何一步失败：best-effort 回滚**仅 owner 0**（`set_mode monitor`、`clear_rules`、`clear_events`、`set_anchor 0`）并关闭句柄。共享 32 规则池满（WinError 1450/8/14）标记 `conflict="shared_rule_capacity_exhausted"`，不驱逐合作租户规则。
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
- `api_guard.status` 先调用 `ag.probe(owner_id=1)`，若 `version.max_owners<2` 返回 `ERR_CONFLICT`（`details.reason="driver_version_conflict"`、`required_version="1.2.0"`）；`version` 返回 `tenant_ready` 字段。
- 除 `version` 外所有动作先执行 `_require_api_guard_tenant` 校验多租户版本，避免旧全局驱动与主程序争抢状态。
- `set_rules` 仅替换 owner 1 子集并保留 owner 0 规则；总池 32 条不足时驱动返回 `STATUS_INSUFFICIENT_RESOURCES`，网关映射为 `ERR_CONFLICT`（`details.reason="rule_capacity_exhausted"`、`winerror=1450`），不驱逐系统租户或已有规则。
- `events` 的 `limit` 上限为 `EVENTS_PER_OWNER=64`（每批 ≤16 自动循环），返回 `owner_id=1, owner="partner"`；`events.poll` 的加载器后台轮询同样把 `api_guard` 请求夹到 64，避免 1.2.0 驱动按 128 环参数返回 `INVALID_PARAMS` 导致 `guard_poll.api_guard.ok=false`；`clear_rules/clear_events` 仍需 `confirm=true`，且只清 owner 1。
- 锚点语义保持：建议 `set_anchor(process_id="loader")` 把 owner 1 锚定到加载器 PID；退出前 `set_mode("monitor")` → `clear_rules(confirm=true)` → `clear_events(confirm=true)`（只影响合作租户），再关闭加载器。
- 事件经 `normalize_api_guard_event` 归一化后进入合作方规则引擎（`event="api_guard_event"`、`source="dreamav-api-guard-kernel"`），并新增 `owner_id/owner` 上下文；合作方可用 `kernel_api_guard` 模板编写自己的规则。

## 5. 安装、升级与验证

构建与安装（管理员、testsigning=Yes、Secure Boot=Off 的测试环境）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\driver\build-api-guard.ps1 -Configuration Release
powershell -NoProfile -ExecutionPolicy Bypass -File .\driver\install-api-guard.ps1 -Configuration Release -TrustTestCertificate -Start
```

`install-api-guard.ps1` 的期望包标记为 `DreamAVApiGuard-1.2.0`，支持 DreamAV 管理的旧版 `DreamAVApiGuard-x.y.z` 服务原地升级（必须显式 `-Start`：停服 → 替换镜像 → 更新 `DreamAVPackageId` → 启动）；非 DreamAV 管理的同名服务拒绝覆盖。

本轮验证结果：

- 驱动 Release 签名构建成功：包目录 `bin/x64/Release/DreamAVApiGuardPackage/`，`.sys` 与 `.cat` 签名 `Valid`，`.sys` SHA256 `7C9F1B7D05669B3B373A41F645CD52FB0B42CA44572EB2D8EDBE3BDF8002037B`。
- 本机（Windows 11 10.0.26200 x64，管理员 + testsigning）安装并启动成功：`version=1.2.0`、`max_owners=2`、`events_per_owner=64`、`callback_mask=0xF`。
- 实机测试 `tests/test_kernel_api_guard_live.py`（`DREAMAV_LIVE_API_GUARD=1`，管理员）**9 passed**：新增 `test_live_multi_tenant_isolation_and_shared_capacity` 验证两租户规则/模式/锚点独立、替换/清空只影响自己、全局聚合计数、事件 owner 标记不串环、32 条共享池满返回错误且不驱逐。
- 主程序系统租户实机集成验证通过：`KernelApiGuardService`/`ApiDefenseManager` 启动后 owner 0 锚定当前进程、20 条内置规则生效；真实写入被 `block` 拒绝（`WinError 5`），产生 `kernel_api_guard_blocked` 审计事件；同时 owner 1 的合作规则保持不变、互不串事件；停止后 owner 0 恢复 monitor/0 规则/锚点 0，owner 1 仍保留原规则。
- 单元回归：`tests/test_guard_kernel_api.py`（9 项：内置规则边界、锚点占用拒绝、旧驱动拒绝、打不开设备、共享池满回滚、轮询/模式/规则/停止清理、事件映射与审计校验、auto 模式同步与自定义规则持久化、管理器事件接入）、`tests/test_kernel_api_guard.py`（14 项：ABI/客户端/网关租户归属/旧驱动与池满错误映射/Mock/模板/onboarding）、`tests/test_api_guard.py` 等全部通过。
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
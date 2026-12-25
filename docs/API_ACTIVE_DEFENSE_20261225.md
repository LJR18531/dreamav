# DreamAV API 级主动防御（2026-12-25）

本文说明 API 调用级主动防御的输入归一化、行为链检测、主程序管理器、合作加载器网关与接入边界。实现位于 `dreamav/api_guard.py`、`dreamav/guard/api_defense.py`、`dreamav/partner/api_guard.py`，回归测试位于 `tests/test_api_guard.py`。

## 1. 能力边界（必须如实理解）

- **ETW-TI（Microsoft-Windows-Threat-Intelligence）** 事件在 API 调用完成后到达，属于事后遥测：可以告警、可按规则在 `protect` 模式终止调用方，但**不能回滚**已完成的调用。
- **API 钩子 / 合作方调用前监控** 在调用 API 之前同步上报 `synchronous=true` 时，返回的 `decision.block=true` 表示“请在真正调用前拒绝本次调用”，由钩子或合作加载器调用方执行拒绝。
- 合作加载器**不内置任何 API 检测规则**；它只提供归一化、规则匹配、同步阻断建议与主动响应网关。所有判定规则由合作方以 `dreamav.rule.v1` 编写（`events=["api_call"]`）。

## 2. 事件归一化（`dreamav.api_guard.normalize_api_call`）

支持三类输入，统一输出 `event="api_call"` 的规则上下文（schema `dreamav.api_call.v1`）：

1. **ETW-TI 原始事件**：`provider="Microsoft-Windows-Threat-Intelligence"` + `event_id` + `fields`。支持远程事件 ID `1/2/3/4/5/13/14` 与内核调用方 `21/22/23/24/25`；本地事件 ID `6/7/8/11/12/15..20/26..28` 归一化为 `operation="local"`（不进入行为链）。未知 ID 返回 `ApiEventError`，不猜测。
2. **`threat_intel.evaluate` 命中结果**：直接传入命中字典即可归一化；`CallerType` 只有 `Kernel/KernelMode/System/1/true/yes` 才视为内核调用方，`"User"` 等值不会被误判为内核调用方。`desired_access` 已由 `threat_intel.evaluate` 保留。
3. **通用 API 钩子上报**：`{"api": "NtWriteVirtualMemory", "pid": 1234, "target_pid": 5678, "image": "...", "target_image": "...", "protection": 0x40, "size": 4096, "address": "0x...", "desired_access": 0x1A, "synchronous": false, "remote"?: bool, "create_time"?: int|ISO8601, "target_create_time"?: int|ISO8601, "kernel_caller"?: bool, "source"?: "..."}`。也接受 `subject`/`object` 嵌套形式。

内置 API 别名覆盖常见原生/Win32 注入原语：`VirtualAllocEx`/`NtAllocateVirtualMemory`、`VirtualProtectEx`/`NtProtectVirtualMemory`、`WriteProcessMemory`/`NtWriteVirtualMemory`、`ReadProcessMemory`/`NtReadVirtualMemory`、`CreateRemoteThread(Ex)`/`NtCreateThreadEx`/`RtlCreateUserThread`、`QueueUserAPC`/`NtQueueApcThread(Ex)`、`SetThreadContext`/`NtSetContextThread`、`MapViewOfFile`/`NtMapViewOfSection`、`UnmapViewOfFile`/`NtUnmapViewOfSection`、`OpenProcess`/`NtOpenProcess`、`Suspend/Resume*`、`SetWindowsHookEx*`、`MiniDumpWriteDump`、`OpenProcessToken`/`DuplicateTokenEx`/`AdjustTokenPrivileges`。未知 API 名可附带允许的 `operation`（`API_OPERATIONS`）作为通用 `call` 等操作进入评估；已知 API 的显式 `operation` 与内置族冲突时拒绝（防止把写内存伪造成本地调用）。

输出上下文关键字段（均可用于规则条件）：

| 规则字段 | 含义 |
| --- | --- |
| `event` | 固定 `"api_call"` |
| `source` / `category` / `action` | 遥测来源；类别 `memory/thread/process/system`；`api_call` 或 `api_blocked` |
| `subject.pid` / `subject.image` / `subject.create_time` / `subject.kernel_caller` | 调用方 PID、映像路径、进程创建时间（FILETIME，未知为 0）、是否内核调用方 |
| `object.target_pid` / `object.target_image` / `object.target_create_time` | 目标进程 PID、映像、创建时间 |
| `object.desired_access` / `object.remote` / `object.protection` / `object.size` / `object.address` | 请求访问掩码、是否跨进程、PAGE_* 保护、区域大小、基址 |
| `object.synchronous` / `object.blocked` | 调用前同步事件 / 调用方声明已被阻断 |
| `api.name` / `api.operation` / `api.family` | 规范 API 名、操作族、族类别 |
| `api.remote` / `api.protection_executable` / `api.protection_writable` / `api.size` / `api.address` | 便于编写合作方规则的派生布尔/数值字段 |

输入错误统一抛出 `ApiEventError`；`ApiBehaviorGuard.ingest` / `ApiDefenseManager.ingest_event` 不向调用线程抛出输入异常，而是返回 `ok=false` 并计入 `invalid` 统计。

## 3. 行为链检测器（`ApiBehaviorGuard`）

有界状态机（最多 4096 个调用主体 × 每主体 64 个目标 × 每目标 64 条窗口事件，LRU 淘汰；告警冷却表有上限），仅评估跨进程（`remote=true`）调用；本地操作与未标记跨进程的事件直接放行。

| 检测器 | 触发行为链 | 严重级别 |
| --- | --- | --- |
| `remote_injection` | 窗口内同一主体对同一目标组合内存操作（`alloc/write/mapview/protect`）与执行操作（`thread_create/apc/set_context`）；含 `write/protect` 时为 `critical` | high / critical |
| `thread_hijack` | `set_context` + `write/suspend/alloc/mapview` | critical |
| `process_hollowing` | `suspend/unmap` + `write` + `set_context/resume/thread_create` | critical |
| `credential_access` | 目标映像命中 `credential_targets`（默认 `lsass.exe`）且发生 `read/write/dump`，或 `open_process` 请求了内存/令牌相关访问掩码（`CREDENTIAL_ACCESS_MASK=0x78`） | critical |
| `exec_memory` | 目标被分配/改为可执行且可写（或随后被写入），并伴随写入/执行准备 | high |

### 3.1 策略键（`configure` / `policy`）

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `mode` | `monitor` | `monitor` 只告警；`protect` 下同步事件返回 `action="block"`，异步事件仅在 `auto_terminate=true` 且最高严重级别为 `critical` 时返回 `action="terminate"`，否则 `alert` |
| `window_s` | `15.0` | 行为链窗口（1..120 秒） |
| `cooldown_s` | `60.0` | 同一调用主体（PID+创建时间）+ 目标 PID + 检测器的告警去重冷却（0..3600 秒）；冷却期内仍保留阻断/终止决策，但 `findings=[]`、`deduplicated=true` |
| `auto_terminate` | `false` | 仅在 `protect` 模式下对异步 `critical` 命中给出终止建议 |
| `allow_images` | `[]` | 调用方映像通配符白名单（`fnmatch`，`/` 规范化为 `\`，忽略大小写） |
| `allow_pids` | `[]` | 调用方 PID 白名单（最多 256 个；注意 PID 复用风险，优先用 `allow_images`） |
| `credential_targets` | `["lsass.exe"]` | 凭据目标映像名通配策略（非空） |
| `detectors` | 全部 5 个 | 启用的检测器列表 |
| `allow_kernel_callers` | `false` | `false` 时内核调用方事件默认跳过行为链以压低误报；设为 `true` 才把内核调用方事件纳入检测（需要更高的可见性与调优） |

决策对象：`{"action": "allow|alert|block|terminate", "detector", "severity", "reason", "block", "terminate", "enforce", "matched"}`。`event_for(assessment, finding)` 可把命中转成合法的 `dreamav.event.v1` 审计事件（`event="api_call"`、`source="dreamav-api-guard"`、`labels` 附带 `detector:*`）。

## 4. 主程序侧（`dreamav.guard.api_defense.ApiDefenseManager`）

```python
from dreamav.guard import ApiDefenseManager

manager = ApiDefenseManager(
    {"mode": "monitor", "auto_terminate": False, "allow_images": [r"C:\Windows\System32\*"]},
    on_event=lambda ev: print(ev["event"], ev["severity"], ev["subject"]["pid"]),
)
# 1) API 钩子同步询问（默认 synchronous=True）
decision = manager.handle_api_call(
    {"api": "NtWriteVirtualMemory", "pid": 1000, "target_pid": 2000,
     "target_image": r"C:\Windows\System32\lsass.exe", "synchronous": True})
if decision["decision"].get("block"):
    ...  # 宿主 API 钩子在调用原 API 前拒绝
# 2) ETW-TI 异步事件
manager.ingest_event(etw_ti_raw_or_hit_dict)
# 3) 托管 ETW-TI watcher（无 sidecar/旧系统返回 False，不假装已启用）
if not manager.start_watcher():
    print(manager.status()["watcher"])
manager.stop_watcher()
```

- 默认策略为 **monitor**；内置检测器默认开启，但不自行杀进程。主程序要执行阻断/终止时由调用方按 `decision.block` / `decision.terminate` 完成，并自行做 PID/创建时间校验。
- `configure(patch)` 原子校验，未知键/非法值抛 `ValueError`；`status()` 返回 `guard` 完整策略与统计、`watcher` 状态、管理器统计（`events/ignored/invalid/findings/events_emitted/watcher_hits/callback_errors`）。
- `ThreatIntelWatcher` 的 start/stop 已用生命周期锁串行化，重复 `start()` 不会泄漏第二个 self-PPL sidecar；回调异常只记录 `callback_errors`，不会杀死消费线程。
- 模块通过 `dreamav.guard` 导出；尚未自动挂入 `Guard` 主循环的 UI/Web 事件流，宿主可直接实例化并接入自身事件总线。

## 5. 合作加载器 API 网关

合作加载器本身零内置规则；`api_guard.*` 只负责网关开关、模式、合作方 `api_call` 规则匹配、同步阻断建议与响应执行。

| 方法 | 权限 | 参数 | 返回 / 语义 |
| --- | --- | --- | --- |
| `api_guard.status` | `protection.read` | `{}` | `enabled`、`mode`（`monitor|protect`）、`schema="dreamav.api_call.v1"`、`event="api_call"`、`builtin_rules=false`、`operations`、`supported_api_count`、`stats`（含 `evaluated/matched/blocked/terminated/action_failed/alerted/recorded/disabled/decisions`）、`recent`（最近 64 条有界记录） |
| `api_guard.set_policy` | `protection.write` | `{"mode"?: "monitor|protect", "enabled"?: bool, "confirm"?: bool}` | 至少给 `mode` 或 `enabled`；切到 `protect` 必须 `confirm=true`，否则 `ERR_APPROVAL_REQUIRED`；返回最新 status |
| `api_guard.evaluate` | `events.publish` | `{"event": <API 事件对象>, "synchronous"?: bool}` | 归一化并评估全部已启用合作方的 `event="api_call"` 规则；`synchronous` 可覆盖事件内声明；返回 `enabled/mode/synchronous/event/matched/rules/alerts_queued/matched_rule_sets/decision` |

`api_guard.evaluate` 的 `decision` 结构：

```json
{
  "action": "allow|record|alert|block|terminate",
  "block": false,
  "terminate": false,
  "enforcement": "none|record|alert|block|terminate",
  "matched_rules": ["调用方自己的规则 ID；不泄露其他合作方规则 ID"],
  "action_result": {},
  "reason": ""
}
```

执行语义：

- 只有 `mode="protect"` 时 `block`/`terminate` 才会真正生效；`monitor` 模式一律降级为 `alert`，`action_result.reason="api_guard_monitor_mode"`。规则若配置 `block/terminate`，匹配它的合作方必须同时具备 `response.request`，否则降级为 `alert`。
- `block` 仅在 `synchronous=true` 时返回 `decision.block=true`，由调用前 API 钩子拒绝本次调用；异步事件（例如 ETW-TI）无法回滚，返回 `action="alert"` 且 `reason="post_call_event_cannot_block"`。
- `terminate` 终止**调用方 PID**（`subject.pid`，携带 `subject.create_time` 做校验），绝不终止被注入的目标进程；拒绝终止 PID≤4、加载器自身 PID、加载器自保护锚点 PID 以及任何已声明受保护进程（即使该进程由规则命中）。
- 多个合作方规则同时命中时按 `record < alert < block < terminate` 取最强有效动作；告警事件只入队给规则所属合作方；调用方只看到自己的 `rules` 与 `matched_rules`。
- 网关可被 `enabled=false` 关闭（需 `protection.write`），关闭时 `evaluate` 返回 `decision.action="allow"`、`reason="api_guard_disabled"`，并计入 `disabled` 统计。
- 加载器正在关闭时请求返回 `ERR_BACKEND_UNAVAILABLE`；非法事件返回 `ERR_INVALID_PARAMS`，`api_guard.*` 方法已加入 `system.capabilities.methods`，features 含 `api_guard/api_guard_rules/api_guard_synchronous_block/api_guard_terminate`。加载器版本 `1.4.0`。

### 5.1 规则模板 `api_call_guard`

`rules.templates` 中的 `api_call_guard` 生成 `events=["api_call"]` 规则，参数：

| 参数 | 说明 |
| --- | --- |
| `apis` | 字符串或字符串数组（≤128，支持 `*`/`?` 通配），按 `api.name` 匹配 |
| `operations` | 字符串或数组（≤32），取值见 `API_OPERATIONS`，按 `api.operation` 匹配 |
| `remote_only` | 布尔，默认 `true`，附加 `object.remote == true` |
| `trusted` | 调用方映像通配符白名单（与 `_guard_actor` 组合为 `subject.image` 排除条件） |

不传 `apis`/`operations` 会生成仅按 `event + remote_only` 匹配所有跨进程 API 调用的宽规则，默认 `enforcement=alert`；生产建议至少给出 `apis` 或 `operations`。规则字段校验已包含 `subject.create_time`、`object.target_create_time/target_pid/target_image/desired_access/remote/protection/size/address/synchronous/blocked` 与 `api.name/operation/family/remote/protection/protection_executable/protection_writable/size/address`。

## 6. 审查修复记录（本轮）

- 修复 `response.request` 的 `terminate_process` 是自保护旁路：此前只拒绝 PID 4 与 `os.getpid()`，可终止加载器自保护锚点 PID、`_loader_self_pid` 与已声明受保护进程；现在统一走 `_terminate_refusal_reason()`，受保护进程返回 `ERR_FORBIDDEN`，系统/加载器自身 PID 返回 `ERR_INVALID_PARAMS`。`drivers.invoke(kernel, terminate_process/terminate_thread)` 同样统一校验。
- 修复 ETW-TI 归一化把任意非空 `CallerType` 当成内核调用方、进而被默认策略整体放行的漏报；只有明确的 Kernel/KernelMode/System/1/true/yes 才算内核调用方。
- 修复 `threat_intel.evaluate` 丢弃 `desired_access` 的问题并贯通到归一化上下文，恢复凭据访问链的访问掩码条件。
- 告警冷却键加入调用方进程创建时间，避免 PID 复用后新进程被旧冷却记录抑制。
- `ThreatIntelWatcher.start()` 可重复启动导致第二个 self-PPL sidecar 泄漏的问题已修复（生命周期锁 + 失败回滚 stop）。

## 7. 已知限制

- API 级主动防御目前是“同步钩子判定 + ETW-TI 事后遥测 + 合作加载器网关”；未随附原生用户态 API Hook DLL 或内核 ETW-TI 拦截驱动。
- `ApiDefenseManager` 是独立模块，未自动接入 `guard/core.py` 的 UI/Web 事件流与主 Guard 规则引擎；宿主需显式实例化并接线。
- ETW-TI 事件 ID 以 Windows 11 26100 清单为准，跨 Windows 版本可能变化；未知 ID 会被拒绝并计入 `invalid`，不会猜测。
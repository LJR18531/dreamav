# DreamAVWfp 深度主动防御（2026-12-19）

本轮把自研 WFP callout 驱动 `DreamAVWfp` 从“只做规则表裁决”推进到：

1. **内核阻断事件遥测**：所有最终 `BLOCK` 命中的新连接授权都记录到非分页内存环形缓冲（256 条），用户态可按序列号游标读取，用于 Guard 审计、场景关联与误报聚合。
2. **进程级网络隔离**：`contain_process()` 按 PID 和/或程序 AppId 阻断出/入站连接；旧驱动使用原子规则表更新，1.3.0+ 使用内核托管的**瞬时隔离租约**。
3. **内核瞬时隔离租约（原创）**：隔离状态由驱动持有，优先级高于整个静态规则表；PID 绑定的租约在目标进程退出时由内核自动回收，避免 PID 复用导致误封；可选 TTL 到点自动失效并支持续约。
4. **Guard 闭环**：Guard 后台轮询 WFP 阻断事件，默认拒绝/防火墙规则与 Guard 主动封禁/租约阻断区分；出站非网络控制阻断与恶意落地/AMSI 命中组成 `scenario.network_c2_chain`，同源 IP 的入站阻断与暴力破解组成横向移动链。高频重复阻断按 15 秒窗口聚合，避免写爆审计日志。
5. **CLI 可操作性**：`python -m dreamav.network.wfp_cli` 提供 `events`、`clear-events`、`contain`、`leases`、`release-lease`、`renew-lease`、`flow-stats`、`lockdown`、`lockdown-status`、`release-lockdown`。

> 边界说明：驱动工作于 WFP **ALE 连接授权层**（TCP/UDP 新连接）；1.3.0 只裁决新连接，1.4.0 起对**已建立的 TCP 流**引入流感知隔离租约（见第 5 节），但仍不是逐包内容检测/IPS，不解析应用层负载。规则表、租约表与事件环都是易失的，驱动/BFE 重启后需由 Guard/网络控制重新下发策略。事件环不是持久化日志，被覆盖会由 Guard 记录 `wfp_events_lost`。

## 1. 驱动 ABI 增量（ABI 2 兼容）

- `DREAMAV_WFP_DRIVER_VERSION = 0x00010300`（1.3.0）；ABI 2 的规则结构 `DREAMAV_WFP_RULE` 与既有控制码 `0x800..0x806` 不变。
- `GET_VERSION.Flags` 能力位：
  - `DREAMAV_WFP_CAP_POLICY (2)`、`DREAMAV_WFP_CAP_EVENTS (4)`（1.2.1 引入）。
  - `DREAMAV_WFP_CAP_LEASES (8)`（1.3.0 引入）：旧驱动不置位时，`leases/release_lease/renew_lease` 返回 `unsupported=true`；`contain_process(..., ttl_seconds>0)` 在旧驱动上拒绝执行，不会把带 TTL 的临时隔离静默降级为永久规则。
- 新增控制码：

| 控制码 | IOCTL | 访问 | 作用 |
| --- | --- | --- | --- |
| `0x805` | `DREAMAV_WFP_GET_EVENTS` | `FILE_READ_DATA` | 按 `AfterSequence` 读取 BLOCK 事件环形队列 |
| `0x806` | `DREAMAV_WFP_CLEAR_EVENTS` | `FILE_WRITE_DATA` | 清空事件环（不重置序列号，避免混淆客户端游标） |
| `0x807` | `DREAMAV_WFP_CONTAIN_LEASE` | `FILE_WRITE_DATA` | 创建内核托管的瞬时隔离租约 |
| `0x808` | `DREAMAV_WFP_GET_LEASES` | `FILE_READ_DATA` | 读取活动租约快照（含命中次数、到期时间） |
| `0x809` | `DREAMAV_WFP_RELEASE_LEASE` | `FILE_WRITE_DATA` | 立即释放租约 |
| `0x80A` | `DREAMAV_WFP_RENEW_LEASE` | `FILE_WRITE_DATA` | 续约并更新到期时间 |

### 事件结构

- 查询输入 `DREAMAV_WFP_EVENT_QUERY`（24 字节）：`Size=24, Version=2, AfterSequence, MaxCount(0..256, 0=按缓冲区容量), Reserved=0`。
- 响应头 `DREAMAV_WFP_EVENT_HEADER`（48 字节）：`Size, Version, Count, Capacity, FirstSequence, NextSequence, OldestSequence, Dropped`。
- 事件 `DREAMAV_WFP_EVENT`（216 字节）：规则/租约 ID、事件/规则标志、方向、动作、地址族、协议、序列号、FILETIME、PID、16 字节本/远端地址、端口、AppId 内联前缀（128 字节）与原长度、完整规则标志。
- 序列号在单次驱动加载内从 1 递增、不复用；`AfterSequence` 为独占下界（0 表示从最旧可用事件开始）。若 `OldestSequence > cursor+1` 或 `NextSequence` 推进但无事件返回，说明环形缓冲已覆盖旧事件，Guard 会记录丢失数量。
- 内核对 BLOCK 事件只做定长结构拷贝与自旋锁入队，不分配内存、不阻塞等待；不会记录 PERMIT 命中，避免正常流量刷屏。

### 内核隔离租约结构（1.3.0）

- 固定上限 `DREAMAV_WFP_MAX_LEASES = 32`，非分页池一次分配；不占静态规则 4096 条额度，也不占网络控制保留编号段。
- 租约 ID 位于专用段 `0x4E450000..0x4E451000`；命中事件 `RuleFlags` 带 `DREAMAV_WFP_RULE_FLAG_LEASE (0x40)`，事件 `RuleId` 即租约 ID，便于通知/审计精确区分“隔离租约”与普通规则/网络控制规则。
- 创建输入 `DREAMAV_WFP_LEASE_CREATE`（1200 字节）：`ProcessId` 与 `AppId` 至少一项，`Flags` 为 `1=outbound / 2=inbound / 3=both`，`TtlSeconds` 为 `0`（不自动过期）或 `1..86400`，Name 最多 63 个 UTF-16 代码单元。
- 响应 `DREAMAV_WFP_LEASE_RESPONSE`（32 字节）；列表头 `DREAMAV_WFP_LEASE_HEADER`（24 字节）+ `DREAMAV_WFP_LEASE_INFO`（320 字节，AppId 前缀 128 字节）。
- **内核保证**：
  - 匹配顺序先于静态规则表，网络控制的 PERMIT/默认拒绝不能覆盖隔离租约。
  - 进程退出回调（`PsSetCreateProcessNotifyRoutine`）自动撤销同 PID 的租约，防止 PID 复用误封新进程；驱动卸载先注销通知并等待回调 rundown，再释放租约池。
  - TTL 到期在分类/查询/释放/续约路径惰性回收，不需要用户态定时器；`TtlSeconds=0` 仅接受显式释放（或 PID 退出）。
  - 租约表和匹配均在自旋锁内完成；分类热路径只做 32 槽位扫描，不分配内存、不等待。

## 2. 用户态接口

- `dreamav.network.wfp_client`：
  - `WfpClient.events(after_sequence=0, max_count=0)` 返回规范化事件（含 `rule_lease`）；`clear_events()` 清空事件环。
  - `WfpClient.contain_lease(process_id=0, app_id=b"", flags=3, ttl_seconds=0, name="")`、`leases()`、`release_lease(id)`、`renew_lease(id, ttl_seconds)`。
  - `version()` capabilities 包含 `events`、`event_capacity`、`leases`、`lease_capacity`、`lease_ttl_max`。
- `dreamav.network.wfp_backend`：
  - `events/clear_events` 返回统一 `ok/error` 字典。
  - `contain_process(process_id=0, program="", direction="both", name="", priority=0x7FFFFFFF, ttl_seconds=0)`：1.3.0+ 默认走内核租约，返回 `mode="lease"`、`keys=["lease:<id>"]`；旧驱动在 `ttl_seconds=0` 时回退为静态规则（`mode="static"`、`keys=["callout:<id>"]`），`ttl_seconds>0` 明确失败。
  - `leases()`、`release_lease(id)`、`renew_lease(id, ttl_seconds)`；`unblock(key)` 同时支持 `lease:<id>` 与 `callout:<id>`。
  - 驱动未就绪时明确失败，不静默回退到仅按 IP 的 Windows 防火墙。
- Guard 配置：`wfp_telemetry` 默认 `true`，`wfp_poll_s` 默认 `0.5` 秒（范围 0.2–30）；驱动不可用时自动退避到 1–5 秒重试，不刷错误日志。
- CLI：

```powershell
python -m dreamav.network.wfp_cli status
python -m dreamav.network.wfp_cli events --after 0 --max-count 256
python -m dreamav.network.wfp_cli clear-events
python -m dreamav.network.wfp_cli contain --pid 4321 --direction both --ttl 60 --name Contain-PID-4321
python -m dreamav.network.wfp_cli contain --program "C:\Temp\bad.exe" --direction outbound --ttl 30
python -m dreamav.network.wfp_cli leases
python -m dreamav.network.wfp_cli renew-lease --id 1313144832 --ttl 120
python -m dreamav.network.wfp_cli release-lease --id 1313144832
```

## 3. 主动防御规则与场景联动

- 事件适配器 `dreamav/guard/wfp_events.py` 的 `WfpEventTracker`：
  - 游标推进、驱动重载（序列号回落）自动复位、首次启动不把历史序列误报为丢失。
  - 按 `(rule_id, direction, pid, family, protocol, 五元组)` 在 15 秒窗口内聚合重复阻断，下一次上报附带 `occurrences`。
  - 网络控制策略规则（`rule_network_policy=true`）：入站判 `info`，出站判 `suspicious`；Guard/手工/合作方非网络控制阻断以及内核隔离租约阻断判 `high`，审计 `extra` 标记 `containment_lease=true`、`lease_id`，信号负载标记 `source="wfp_lease"`。
  - 输出信号：`network.wfp_outbound_blocked`、`network.wfp_inbound_blocked`、`network.wfp_policy_outbound_blocked`、`network.wfp_policy_inbound_blocked`。
- Guard 场景：
  - `scenario.network_c2_chain`（high，T1071）：非网络控制出站阻断 + 300 秒内恶意文件/AMSI/高危脚本落地证据。
  - `scenario.lateral_movement_chain` 扩展：同源 IP 暴力破解后出现 WFP 入站阻断（策略、Guard 规则或隔离租约）也可完成横向移动链。
- `wfp_events_lost` Guard 审计事件记录被环形缓冲覆盖的事件数，用于发现轮询阻塞或事件风暴。

## 4. 验证

- `tests/test_wfp_deep.py` / `tests/test_wfp_events.py` 覆盖：结构布局、IPv4/IPv6/AppId 解码、损坏响应拒绝、游标/丢失/驱动重载、窗口聚合、场景触发、租约请求编码/响应校验、租约列表/续约/释放/`lease:` 键解锁、TTL 旧驱动拒绝对永久规则降级、租约事件 Guard 审计标记。
- `driver/build-wfp.ps1 -Driver DreamAVWfp`（WDK 10.0.26100.0 Release + MSVC `/analyze`）通过：`Driver.c` 无新增源码级诊断，InfVerif/Inf2Cat 成功。
- 注意：构建产物为测试/未签名构建时需按 `docs/DRIVER_SIGNING.md` 在隔离 VM 测试签名后验证；本机驱动更新前请先停止运行中的 `DreamAVWfp` 服务。本轮未在真实内核加载 1.3.0 驱动，进程退出/TTL 回收逻辑以编译、静态分析和单元测试验证。
## 5. 1.4.0 流感知隔离租约与已建立 TCP 流追断（2026-12-19）

1.4.0 把“隔离”从“阻断后续新连接”推进到“阻断已经建立的 TCP 连接”，并保持 1.3.0 的 ABI 2 与控制码兼容。

### 5.1 驱动改动

- 驱动版本 `DREAMAV_WFP_DRIVER_VERSION = 0x00010400`（1.4.0）；`GET_VERSION.Flags` 新增 `DREAMAV_WFP_CAP_FLOW_EVICT (16)`。旧 Python 客户端不识别该能力位会拒绝新版本，已同步拒绝未知位逻辑与测试。
- 在 `FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4` / `_V6` 注册独立 callout/filter（`FWP_ACTION_CALLOUT_UNKNOWN` + `PERMIT_IF_CALLOUT_UNREGISTERED`），按租约表匹配已建立 TCP 流的五元组/PID/AppId/方向。同一流按 FlowHandle 只关联一次上下文，上限 `DREAMAV_WFP_MAX_TRACKED_FLOWS = 256`，超限不分配、记 `Dropped`。
- **两条追断路径**：
  - **新建租约主动追断**：`CreateLease` 发布租约后快照当前链表，对匹配租约的流调用 `FwpsFlowAbort0` 立即断开；成功记 `Evicted` 并发 `FLOW_EVICTED` 事件，失败记 `Failed`。
  - **新流分类追断**：`FlowClassify` 对 TCP 流先匹配租约，命中直接 `FwpsFlowAbort0`；未命中则关联上下文跟踪，供后续“创建租约”追断使用。
- 流上下文通过 `flowDeleteFn`（`FwpsFlowRemoveContext0` 同步/异步回调）与 rundown 引用计数安全回收；卸载顺序先停进程通知、等租约 rundown、关 WFP 引擎、等待 classify rundown 排空、移除全部 flow context、等 flow rundown、注销 callout。分类热路径使用自旋锁 + 固定池，不分配内存。
- 新增查询控制码 `DREAMAV_WFP_GET_FLOW_STATS`（`0x80B`，`FILE_READ_DATA`），返回 `DREAMAV_WFP_FLOW_STATS`（56 字节，ABI 2）：`Size/Version/Capacity(256)/Tracked` + `Observed/TrackedTotal/Evicted/Failed/Dropped`。
- 事件结构新增标志 `DREAMAV_WFP_EVENT_FLAG_FLOW_EVICTED (4)`：由追断触发的阻断事件可被精确识别，`RuleId` 指向命中的隔离租约。

### 5.2 用户态与 Guard 联动

- `dreamav.network.wfp_client`：`WfpClient.flow_stats()` 校验布局（56B、ABI 2、capacity=256、tracked<=capacity）并返回统计；`decode_event` 输出 `flow_evicted`；`version()` 能力新增 `flow_eviction`、`flow_capacity=256`。
- `dreamav.network.wfp_backend`：`contain_process` 成功结果带 `flow_eviction`（1.4.0+ 为 true）；`flow_stats()` 在旧驱动上返回 `unsupported=true` 并提示需要 1.4.0+。
- `dreamav.network.wfp_cli`：新增 `flow-stats` 子命令：

```powershell
python -m dreamav.network.wfp_cli flow-stats
```

- `dreamav.guard.wfp_events`：追断事件的审计 `detail` 标明“隔离租约追断已建立连接”，`extra` 增加 `flow_evicted=true`，信号负载同步携带 `flow_evicted=true`；信号名与既有场景规则（`network.wfp_outbound_blocked` 等）保持不变，不新增冲突规则。

### 5.3 验证与边界

- `driver/build-wfp.ps1 -Driver DreamAVWfp -Configuration Release` 通过（含 MSVC `/analyze` 与 InfVerif/Inf2Cat）；分析器曾检出 `TrackFlow` 泄漏（C6014）与方向未初始化（C6101），已修正。
- `tests/test_wfp_deep.py`、`tests/test_wfp_events.py` 补充 `GET_FLOW_STATS` 布局校验、`flow_evicted` 解码/审计/信号标记、能力位与旧驱动降级测试；本轮 WFP/R0/Guard 回归 164 passed。
- 限制：流上下文关联基于 TCP `FWPS_METADATA_FIELD_FLOW_HANDLE`；UDP 与 ICMP 仍只在新连接层按租约/规则阻断，不追断“已存在”的无连接会话。真实内核加载/断流/卸载无 BSOD 仍需在隔离 VM 签名后实测。

## 6. 1.5.0 内核应急网络锁定（Network Lockdown，2026-12-19）

1.5.0 增加比“按进程租约隔离”更彻底、但仍由内核原子执行的应急模式：所有非回环流量默认阻断，只放行最多 8 个显式白名单 PID，并在启用瞬间追断所有未放行的既有 TCP 流。

- 版本与 ABI：`DREAMAV_WFP_DRIVER_VERSION = 0x00010500`；`GET_VERSION.Flags` 新增 `DREAMAV_WFP_CAP_LOCKDOWN (32)`。旧驱动未置位时 `lockdown_status/enable_lockdown/release_lockdown` 与合作方网关动作全部返回 `unsupported=true` / `reason="unsupported_driver"`，不会静默降级为规则表操作。
- 新增控制码：

| 控制码 | IOCTL | 访问 | 作用 |
| --- | --- | --- | --- |
| `0x80C` | `DREAMAV_WFP_SET_LOCKDOWN` | `FILE_WRITE_DATA` | 启用/替换应急锁定（TTL 0..86400 秒、最多 8 个允许 PID、可选标签） |
| `0x80D` | `DREAMAV_WFP_GET_LOCKDOWN` | `FILE_READ_DATA` | 查询锁定状态、白名单 PID、创建/到期时间与累计阻断/追断统计 |
| `0x80E` | `DREAMAV_WFP_CLEAR_LOCKDOWN` | `FILE_WRITE_DATA` | 解除锁定（幂等；保留累计统计） |

- 结构（均已 `C_ASSERT` 固定布局）：
  - `DREAMAV_WFP_LOCKDOWN_CREATE`（208 字节）：`Size, Version, TtlSeconds, AllowCount, AllowProcessIds[8], Name[64]`。`AllowCount<=8`、PID 必须为 `1..0xffffffff` 且不重复、尾部槽位必须为 0；`Name` 最多 63 个 UTF-16 单元且不得含控制字符/孤立代理；`TtlSeconds=0` 表示持续到显式解除。
  - `DREAMAV_WFP_LOCKDOWN_STATUS`（256 字节）：`Size, Version, Active, AllowCount, Reserved`、4 字节结构对齐填充、`CreatedAt/ExpiresAt/Blocked/Evicted/Failed`（FILETIME/计数）以及 `AllowProcessIds[8]`、`Name[64]`。
- 裁决优先级：**回环流量始终放行 → 应急锁定（非白名单 PID 直接阻断）→ 隔离租约 → 静态规则表 → 默认动作**。因此网络控制规则、PERMIT 规则、默认拒绝都不能绕过或覆盖锁定；白名单 PID 仍受租约/静态规则约束。
- 安全细节：
  - 锁定状态由 `InterlockedCompareExchange` 原子发布，分类热路径只做一次原子读与最多 8 个 PID 比较，不分配内存、不等待。
  - 进程退出回调会把退出的 PID 从白名单移除，防止 PID 复用导致恶意进程继承放行。
  - 启用锁定会遍历既有已跟踪 TCP 流，对不在白名单的流调用 `FwpsFlowAbort0` 追断并累计 `Evicted`，同时发出带 `DREAMAV_WFP_EVENT_FLAG_LOCKDOWN (8)` 与 `RULE_FLAG_LOCKDOWN (0x80)` 的事件；新连接阻断同样带该标志。锁定规则 ID 固定为 `DREAMAV_WFP_LOCKDOWN_ID (0x4E470000)`，不与网络控制/租约/合作方保留段冲突。
  - 过期在分类、查询、配置与释放路径惰性处理；卸载/解除走 rundown 安全回收，不遗留引用。
- 用户态接口：
  - `WfpClient.set_lockdown(ttl_seconds=0, allow_process_ids=(), name="")`、`lockdown()`、`clear_lockdown()`；`version().capabilities` 新增 `lockdown` 与 `lockdown_allow_pids=8`。
  - `dreamav.network.wfp_backend`：`enable_lockdown(ttl_seconds=0, allow_process_ids=(), name="")`、`lockdown_status()`、`release_lockdown()`，统一返回 `{"ok", "backend", "lockdown": {...}}`，启用结果附带 `mode="kernel_lockdown"`。
  - CLI：`python -m dreamav.network.wfp_cli lockdown --ttl 600 --pid 4 --pid 1000 --name Emergency`、`lockdown-status`、`release-lockdown`。
- Guard 联动：`dreamav.guard.wfp_events.WfpEventTracker.format_audit` 识别 `lockdown`/`rule_lockdown`，审计 `detail` 标明“应急网络锁定阻断/追断已建立连接”，`extra` 增加 `network_lockdown=true`、`lockdown_id`，信号负载 `source="wfp_lockdown"`、`network_lockdown=true`；严重级别为 `info`（锁定是管理员主动隔离，阻断属预期）并继续复用方向信号进入既有场景关联与去重聚合。仅读取事件远不足以解除锁定，解除必须显式调用 `CLEAR_LOCKDOWN`（合作方网关还要求 `confirm=true`）。
- 合作方网关：`drivers.catalog` 的 `wfp` 动作新增 `lockdown_status`（`driver.read`）、`lockdown_enable`（`driver.write`，参数 `ttl_seconds/allow_process_ids/name`，严格校验）、`lockdown_release`（`driver.write`，需 `confirm=true`）；目录版本升级为 `catalog_version=5`。合作方不能关闭锁定后再绕过其他防护，加载器退出时按生命周期文档执行清理。
- 边界：应急锁定是“全流量阻断 + 白名单 + 追断既有 TCP”的应急控制，不解析应用层负载，也不阻断回环；真实内核加载、断流与卸载需在隔离 VM 签名后实测。

## 7. 1.6.0 内核出口速度守卫（Egress Velocity Guard，2026-12-20）

1.6.0 在 WFP ALE 授权连接热路径上增加“按 PID 的出口连接速度/目标分散度”检测：由内核固定表统计，达到阈值后可选进入临时刹车并追断既有出站 TCP 流。它面向短时间大量外联/多目标探测/扫描型恶意软件，不依赖用户态轮询或规则表匹配；监控与刹车均无需把每个连接送到 R3 决策。

### 7.1 版本、ABI 与开关

- 驱动版本：`DREAMAV_WFP_DRIVER_VERSION = 0x00010600`；`GET_VERSION.Flags` 新增 `DREAMAV_WFP_CAP_EGRESS_GUARD (64)`。旧驱动未置位时 `egress_guard_status/egress_guard_enable/egress_guard_clear`（用户态客户端/后端/合作方网关）返回 `ok=false, unsupported=true`（合作方为 `ERR_BACKEND_UNAVAILABLE(reason="unsupported_driver")`），不静默降级为规则表操作。
- 新增控制码：

| 控制码 | IOCTL | 访问 | 作用 |
| --- | --- | --- | --- |
| `0x80F` | `DREAMAV_WFP_SET_EGRESS_GUARD` | `FILE_WRITE_DATA` | 配置并重置守卫（`Mode=0` 等价于清空，仍校验参数一致） |
| `0x810` | `DREAMAV_WFP_GET_EGRESS_GUARD` | `FILE_READ_DATA` | 查询配置、固定表活跃进程/刹车数、累计计数与计数时间 |
| `0x811` | `DREAMAV_WFP_CLEAR_EGRESS_GUARD` | `FILE_WRITE_DATA` | 关闭并清空配置/固定表/累计计数（幂等） |

- 结构（均 `C_ASSERT` 固定布局）：
  - `DREAMAV_WFP_EGRESS_GUARD_CONFIG`（424 字节）：10 个 `UINT32`（`Size, Version, Mode, Flags, WindowSeconds, ConnectionThreshold, TargetThreshold, CooldownSeconds, AllowCount, Reserved`）+ `AllowProcessIds[32]` + `Name[64]`。
  - `DREAMAV_WFP_EGRESS_GUARD_STATUS`（512 字节）：12 个 `UINT32`（配置字段 + `TrackedProcesses, ActiveBrakes, TripEvents`）+ 9 个 `UINT64`（`CreatedAt, UpdatedAt, ObservedOutbound, Trips, Brakes, Blocked, Evicted, Failed, Dropped`）+ `AllowProcessIds[32]` + `Name[64]` + `Reserved/Reserved2`。
- 参数校验：`Mode` 仅 `0=off/1=monitor/2=brake`；`WindowSeconds` 1..60；`ConnectionThreshold` 1..4096；`TargetThreshold` 1..16；`CooldownSeconds` 0..3600（`brake` 模式至少 1）；`AllowCount<=32`，PID 必须为 `1..0xffffffff` 且不重复、尾部槽位为 0；`Flags` 仅 bit0 `EVICT`；`Name` 最多 63 个 UTF-16 单元、无控制字符/孤立代理；`Reserved` 必须为 0。非法参数返回 `STATUS_INVALID_PARAMETER`，不会部分生效。
- 常量：`EVENT_FLAG_VELOCITY=16`、`RULE_FLAG_VELOCITY=0x100`、`VELOCITY_ID=0x4E480000`；不与网络控制保留段 `0x4E430000..0x4E430FFF`、合作方段 `0x4E440000..0x4E440FFF`、租约 `0x4E450000..`、锁定 `0x4E470000` 冲突。

### 7.2 内核行为与性能

- **固定 64 桶、热路径零分配**：`g_EgressBuckets[64]` 为静态数组，每桶保存 PID、最近时间、窗口起点、刹车截止/最近事件时间、16 个目标哈希与尝试/目标计数；`g_EgressLock` 为自旋锁保护。分类热路径先做一次 `g_EgressActive` 原子读，未启用时零锁开销；启用后仅接受出口非回环连接的一次短临界区（无内存分配、无用户态等待），查询/配置路径除外。
- **评估范围**：仅 `Direction==OUTBOUND`、非回环、PID > 4（系统 PID 0..4 永不评估）、不在允许 PID 列表的 ALE 连接尝试；每窗口按 PID 统计“尝试次数”与“不同远端地址哈希数（FNV-1a，忽略端口）”。
- **窗口与触发**：窗口自该 PID 首条有效出口连接开始计 `WindowSeconds`；当 `Attempts >= ConnectionThreshold` 或 `Targets >= TargetThreshold` 时判定触发。每个窗口最多发射一次触发事件；`brake` 模式下触发连接本身即被阻断，并在 `CooldownSeconds` 内阻断该 PID 后续出口连接（刹车事件在 Cooldown 内最多每秒一条，避免刷爆事件环，但每次阻断都计入 `Blocked`）。刹车到期后惰性重置该桶窗口/计数；进程退出回调会移除其允许 PID 与桶（避免 PID 复用继承刹车或白名单）。
- **模式**：
  - `monitor`（默认建议）：只统计并每窗口发一次 `VELOCITY` 事件（`Action=PERMIT`、`Flags=EVENT_FLAG_VELOCITY`、`RuleFlags=ENABLED|RULE_FLAG_VELOCITY`），不阻断、不追断；
  - `brake`：触发后阻断该 PID 出口连接 `CooldownSeconds` 秒（`Action=BLOCK`）；若 `Flags & EGRESS_FLAG_EVICT`，在刹车开始时遍历流跟踪表，对该 PID 的既有出站 TCP 流调用 `FwpsFlowAbort0` 追断，并为每条成功追断的流发出带 `FLOW_EVICTED|VELOCITY` 的事件；`Evicted/Failed` 分别计数成功/失败。
- **裁决优先级**：**回环放行 → 应急锁定 → 隔离租约 → 出口速度守卫 → 静态规则表 → 默认动作**。因此静态 `PERMIT` 规则不能绕过生效中的刹车；锁定/租约先命中时不再进入速度统计。`monitor` 模式发射监测事件后仍继续评估静态规则（若静态规则同时阻断，会各记录一条事件，分别代表监测触发与实际阻断）。
- **固定表防绕过/安全细节**：新 PID 需要桶时优先空桶，其次淘汰最久未见的**非活跃刹车**桶；任何生效中的刹车桶都不会被挤出。若 64 桶全部处于活跃刹车，新 PID 本次只做放行 + `Dropped++`（有界 fail-open，不破坏既有刹车），不会出现越界访问。查询接口只读统计，不会清除刹车；`CLEAR`/重新 `SET` 会原子清空固定表与累计计数。支持允许 PID 上限 32，退出自动移除。

### 7.3 用户态、Guard 与合作方接口

- `dreamav.network.wfp_client`：
  - `version().capabilities` 新增 `egress_guard`、`egress_guard_buckets=64`、`egress_guard_allow_pids=32`、`egress_guard_evict`；
  - `WfpClient.set_egress_guard(mode="monitor", window_seconds=10, connection_threshold=64, target_threshold=12, cooldown_seconds=30, allow_process_ids=(), evict=False, name="")`、`egress_guard()`、`clear_egress_guard()`；`mode="off"` 走 `CLEAR` 并返回关闭状态；
  - 事件解码新增 `velocity`、`rule_velocity` 布尔字段。
- `dreamav.network.wfp_backend`：`enable_egress_guard(...)`、`egress_guard_status()`、`release_egress_guard()`；统一返回 `{"ok", "backend", "egress_guard": {...}}`，启用附带 `mode="kernel_egress_guard"`；严格校验参数类型/范围，旧驱动返回 `unsupported=true`。
- CLI：`python -m dreamav.network.wfp_cli egress-guard --mode monitor|brake|off --window 10 --connections 64 --targets 12 --cooldown 30 --pid 4 --evict --name EgressGuard`、`egress-guard-status`、`clear-egress-guard`。
- Guard：`WfpEventTracker.format_audit` 识别速度事件：
  - `monitor`：`action="wfp_velocity"`、`verdict="suspicious"`、信号 `network.wfp_egress_velocity`、`source="wfp_velocity"`，`detail` 明确“仅告警，未阻断”；场景关联新增 `scenario.egress_velocity_chain`（该信号 + 恶意文件/AMSI/高危脚本证据）；
  - `brake`/追断：`action="wfp_blocked"`、`verdict="high"`、复用 `network.wfp_outbound_blocked` 进入 `scenario.network_c2_chain`，`extra` 标记 `egress_velocity=true`、`velocity_monitor=false`、`velocity_id`，追断时同时 `flow_evicted=true`。事件按既有五元组/规则/方向 15 秒窗口聚合去重。
  - 场景关联器 `BehaviorCorrelator.observe_signal` 接收并忽略额外元数据字段，避免 WFP 信号负载中的附加标记导致遥测被静默丢弃。
- 合作方加载器：`drivers.catalog` 的 `wfp` 动作新增 `egress_guard_status`（`driver.read`）、`egress_guard_enable`（`driver.write`，参数 `mode/window_seconds/connection_threshold/target_threshold/cooldown_seconds/allow_process_ids/evict/name`）、`egress_guard_clear`（`driver.write`，需 `confirm=true`）；Mock 后端实现同等状态机与参数校验；旧驱动/未就绪语义与锁定一致。

### 7.4 误报控制与边界

- 默认推荐 `monitor` 观察后调阈值；`brake` 是显式启用策略，不会默默开启。`PID 0..4`、回环与最多 32 个允许 PID 豁免，避免系统网络栈/已知业务进程被刹车。
- 目标分散度用远端地址哈希（不带端口）计数，上限 16；哈希碰撞可能略增目标数，属于保守方向（更容易触发而非漏报）；阈值可调高降低误报。
- 刹车是时间换空间的“减损”控制：只阻断触发 PID 的**新** ALE 出口连接与可选追断其已跟踪出站 TCP 流，不改写已有静态规则、不解析 TLS/应用层负载、不覆盖锁定/租约的更高优先级；无法追断 UDP/ICMP 已有会话（与 1.4.0 流追踪边界一致）。
- 真实内核加载后的窗口计时、刹车到期、64 桶淘汰、`FwpsFlowAbort0` 追断与卸载无 BSOD 仍需在隔离 VM 使用测试签名包实测；本机 Release 构建通过 MSVC `/analyze` 与 InfVerif/Inf2Cat，构建产物不入库。

## 8. 1.7.0 内核入站扫描守卫（Inbound Sweep Guard，2026-12-20）

1.7.0 把内核侧频率/分散度检测扩展到**入站方向**：在 WFP ALE 入站接受连接热路径上按**来源 IP 地址**统计窗口内入站连接尝试数与本机不同本地端口数，识别端口扫描/服务探测/入站连接泛洪；达到阈值后可选临时刹车该来源地址，并可追断其既有入站 TCP 流。它保护本机监听服务面（RDP/SMB/Web/自定义端口），与 1.6.0 出口速度守卫互补，仍由内核固定表完成裁决，不依赖用户态轮询。

### 8.1 版本、ABI 与控制接口

- 驱动版本：`DREAMAV_WFP_DRIVER_VERSION = 0x00010700`；`GET_VERSION.Flags` 新增 `DREAMAV_WFP_CAP_SWEEP_GUARD (128)`。旧驱动未置位时 `sweep_guard_status/sweep_guard_enable/sweep_guard_clear`（客户端/后端/CLI/合作方网关）返回 `ok=false, unsupported=true`（合作为 `ERR_BACKEND_UNAVAILABLE(reason="unsupported_driver")`），不静默降级。
- 新增控制码：

| 控制码 | IOCTL | 访问 | 作用 |
| --- | --- | --- | --- |
| `0x812` | `DREAMAV_WFP_SET_SWEEP_GUARD` | `FILE_WRITE_DATA` | 校验并配置守卫（`Mode=0` 等价清空，仍校验参数一致） |
| `0x813` | `DREAMAV_WFP_GET_SWEEP_GUARD` | `FILE_READ_DATA` | 查询配置、固定表跟踪来源/活跃刹车数、累计计数与时间 |
| `0x814` | `DREAMAV_WFP_CLEAR_SWEEP_GUARD` | `FILE_WRITE_DATA` | 关闭并清空配置/固定表/累计计数（幂等） |

- 结构（`pragma pack(8)`，客户端 `struct.Struct` 对齐验证）：

| 结构 | 大小 | 布局 |
| --- | ---: | --- |
| `DREAMAV_WFP_SWEEP_SOURCE` | 24B | `Family(4/6)` + `Address[16]`（IPv4 仅前 4 字节，其余必须为 0）+ `Reserved(必须 0)` |
| `DREAMAV_WFP_SWEEP_GUARD_CONFIG` | 360B | 10 个 `UINT32`：`Size, Version, Mode, Flags, WindowSeconds, ConnectionThreshold, PortThreshold, CooldownSeconds, AllowCount, Reserved` + `AllowSources[8]`（8×24B）+ `Name[64]`（128B） |
| `DREAMAV_WFP_SWEEP_GUARD_STATUS` | 448B | 12 个 `UINT32`（配置字段 + `TrackedSources, ActiveBrakes, TripEvents`）+ 9 个 `UINT64`（`CreatedAt, UpdatedAt, ObservedInbound, Trips, Brakes, Blocked, Evicted, Failed, Dropped`）+ `AllowSources[8]` + `Name[64]` + `Reserved/Reserved2` |

- 参数校验：`Mode` 仅 `0=off/1=monitor/2=brake`；`WindowSeconds` 1..60；`ConnectionThreshold` 1..4096；`PortThreshold` 1..16；`CooldownSeconds` 0..3600（`brake` 至少 1）；`Flags` 仅 bit0 `SWEEP_FLAG_EVICT`；`AllowCount<=8`，允许来源为合法单播 IPv4/IPv6 地址（IPv4 后 12 字节为 0、IPv4/IPv6 地址不能全零、不能为未指定/组播/广播，IPv4-mapped IPv6 必须以规范 IPv4 形式提供）、`Reserved=0`、不重复，尾部槽位全零；`Name` 最多 63 个 UTF-16 单元，无控制字符/孤立代理；off 模式要求其余配置字段全 0。非法参数整体返回 `STATUS_INVALID_PARAMETER`，不会部分生效。
- 常量与事件标识：`EVENT_FLAG_SWEEP=32`、`RULE_FLAG_SWEEP=0x200`、`SWEEP_ID=0x4E490000`；与网络控制/合作方/租约/锁定/速度 ID 段无冲突。
- IPv4-mapped IPv6（`::ffff:a.b.c.d`）在进入内核表前统一折叠为 IPv4，使同一来源在 IPv4 与 IPv6 双栈监听端口上命中同一个桶；客户端与合作方网关对 `allow_sources` 也做同一归一化并去重。

### 8.2 内核行为与性能

- **固定 64 桶、热路径零分配**：`g_SweepBuckets[64]` 静态数组，每桶存规范化来源地址（family+16B）、`LastSeen/WindowStart/BrakeUntil/LastBrakeEvent`、`Attempts`、`Ports` 与最多 16 个本地端口 `LocalPorts[16]`；`g_SweepLock` 自旋锁保护。分类热路径先做一次 `g_SweepActive` 原子读，未启用零锁开销；启用后仅对入站非回环连接做短临界区操作（无内存分配、不等待用户态）。
- **评估范围**：仅 `Direction==INBOUND`、非回环、来源地址有效且非未指定/组播/广播、且不在 8 个允许来源中的 ALE 接受连接尝试；跳过来源 `0.0.0.0`、`255.255.255.255`、`224.0.0.0/4`、`::`、`ff00::/8`。来源按连接尝试计数，`localPort` 非 0 时加入去重本地端口集合。
- **窗口、阈值与刹车**：窗口自该来源首条有效入站尝试开始计 `WindowSeconds`；`Attempts >= ConnectionThreshold` 或 `Ports >= PortThreshold` 判定触发。每窗口每来源最多发一条触发事件。
  - `monitor`：只发 `SWEEP` 事件（`Action=PERMIT`、仅告警），不阻断、不追断，继续评估静态规则。
  - `brake`：触发连接本身即阻断，并在 `CooldownSeconds` 内阻断该来源后续所有入站连接（每次阻断计入 `Blocked`；刹车期事件每秒最多一条，避免告警风暴）；若 `Flags & SWEEP_FLAG_EVICT`，刹车开始时遍历流跟踪表，对 Direction=INBOUND 且来源匹配（含 IPv4-mapped 折叠）的既有 TCP 流调用 `FwpsFlowAbort0` 追断，每条成功追断的流发一条带 `FLOW_EVICTED|SWEEP` 的事件；`Evicted/Failed` 分别计数成功/失败。刹车到期后惰性重置该来源窗口/计数/端口集。
- **固定表防绕过/安全细节**：新来源优先使用空桶，其次淘汰最久未见的**非活跃刹车**桶；活跃刹车桶不被挤出。64 桶全部为活跃刹车时新来源本次放行并 `Dropped++`（有界 fail-open，不破坏既有刹车），不做越界访问。`GET` 仅只读统计、不清刹车；`CLEAR`/重新 `SET` 原子清空固定表与累计计数，并递增内部配置代次（epoch）：清空/重配前已触发的流追断不会追断新配置下的流，也不会把迟到结果计入新配置或关闭态的 `Evicted/Failed` 计数器。`Evict` 追断跳过回环流与已删除流，避免误断本机回环连接。`allow_sources` 拒绝未指定、组播、广播与 IPv4-mapped IPv6（必须写规范 IPv4），避免配置死项/重复项。8 个允许来源槽位与 64 个固定桶均无 PID 生命周期依赖（按来源地址而非进程键）。
- **裁决优先级**：**回环放行 → 应急锁定 → 隔离租约 → 出站出口速度守卫（outbound）/入站扫描守卫（inbound） → 静态规则表 → 默认动作**。入站扫描守卫与应急锁定/租约仍由更高优先级先裁决；静态 `PERMIT` 规则不能绕过生效中的入站刹车；monitor 发射监测事件后仍继续走静态规则。

### 8.3 用户态、Guard 与合作方接口

- `dreamav.network.wfp_client`：
  - `version().capabilities` 新增 `sweep_guard`、`sweep_guard_sources=64`、`sweep_guard_allow_sources=8`、`sweep_guard_ports=16`、`sweep_guard_evict`；
  - `WfpClient.set_sweep_guard(mode="monitor", window_seconds=10, connection_threshold=64, port_threshold=12, cooldown_seconds=60, allow_sources=(), evict=False, name="")`、`sweep_guard()`、`clear_sweep_guard()`；`mode="off"` 走 CLEAR 后 GET；`allow_sources` 只接受单个无 zone 无 CIDR 的 IPv4/IPv6 地址，IPv4-mapped IPv6 归一为 IPv4，拒绝未指定地址/重复/超过 8 个；
  - 事件解码新增 `sweep`、`rule_sweep`。
- `dreamav.network.wfp_backend`：`enable_sweep_guard(...)`、`sweep_guard_status()`、`release_sweep_guard()`；返回 `{"ok", "backend", "sweep_guard": {...}}`，启用附带 `mode="kernel_sweep_guard"`、`key="sweep_guard"`；严格校验类型/范围/来源；旧驱动返回 `unsupported=true` 且提示需要 1.7.0。
- CLI：`python -m dreamav.network.wfp_cli sweep-guard --mode monitor|brake|off --window 10 --connections 64 --ports 12 --cooldown 60 --allow-source 203.0.113.5 --evict --name SweepGuard`、`sweep-guard-status`、`clear-sweep-guard`。
- Guard：`WfpEventTracker.format_audit` 识别扫描事件：
  - `monitor`：`action="wfp_inbound_sweep"`、`verdict="suspicious"`、信号 `network.wfp_inbound_sweep`、`source="wfp_sweep"`，`detail` 标明“仅告警，未阻断”；
  - `brake`/追断：`action="wfp_blocked"`、`verdict="high"`，方向为 inbound 时复用 `network.wfp_inbound_blocked`（网络控制规则阻断时用 `network.wfp_policy_inbound_blocked`），`extra` 标记 `inbound_sweep=true`、`sweep_monitor=false`、`sweep_id`、`rule="wfp.sweep.<id>"`，追断时 `flow_evicted=true` 且事件带 `FLOW_EVICTED|SWEEP`；
  - 场景关联新增 `scenario.inbound_sweep_chain`（T1595，90 分，300s 窗口）：入站扫描告警/阻断信号 + 恶意文件/AMSI/高危脚本证据；原有 `scenario.lateral_movement_chain` 仍可因 `network.wfp_inbound_blocked` 与其他横向信号组合触发。
- 合作方加载器：`drivers.catalog` 的 `wfp` 动作新增 `sweep_guard_status`（`driver.read`）、`sweep_guard_enable`（`driver.write`，参数 `mode/window_seconds/connection_threshold/port_threshold/cooldown_seconds/allow_sources/evict/name`）、`sweep_guard_clear`（`driver.write`，需 `confirm=true`）；Mock 后端实现同等状态机与校验；旧驱动/未就绪语义与出站守卫一致。

### 8.4 误报控制与边界

- 默认推荐 `monitor` 观测后调阈值；`brake` 为显式启用策略。回环、未指定/组播/广播来源与最多 8 个允许来源（如授权扫描器/NAT 网关/负载均衡器）豁免。
- 按来源地址聚合，不依赖进程 PID（入站连接由本机服务进程处理，PID 不能代表攻击源）；同一来源访问大量不同本地端口时 `PortThreshold` 可提前触发，单端口高频连接由 `ConnectionThreshold` 覆盖。
- 刹车是减损控制：只阻断新 ALE 入站连接与可选追断已跟踪的入站 TCP 流，不改写静态规则、不解析应用层负载、不覆盖应急锁定/隔离租约的更高优先级；已建立但未被流跟踪的入站连接无法追断，需要后续流生命周期覆盖时保留边界说明。
- 真实内核加载后的窗口计时、来源桶淘汰、入站阻断、`FwpsFlowAbort0` 追断与卸载无 BSOD 仍需在隔离 VM 使用测试签名包实测；本机 Release 构建通过 MSVC `/analyze` 与 InfVerif/Inf2Cat，构建产物不入库。

## 9. 1.8.0 内核出站端口扫描守卫（Outbound Port-Scan / Lateral Sweep Guard，2026-12-20）

1.7.0 的入站扫描守卫保护监听服务面，1.6.0 出口速度守卫只按 PID 统计窗口连接数与目标主机分散度；1.8.0 补齐**单进程出站端口探测/横向扫描**空白：在 ALE 出站连接热路径按 PID 统计窗口内**去重远端主机数**与**去重远端端口数**，识别同一主机大量端口扫描（如 445/135/139/3389/22 横向探测）或同一服务端口在多个主机上扫荡（子网扫荡），支持 monitor 观测与 brake 临时刹车，并可选追断该 PID 既有出站 TCP 流。

### 9.1 版本、ABI 与控制接口

- 驱动版本：`DREAMAV_WFP_DRIVER_VERSION = 0x00010800`；`GET_VERSION.Flags` 新增 `DREAMAV_WFP_CAP_PORT_SCAN_GUARD (256)`。旧驱动未置位时 `port_scan_guard_status/port_scan_guard_enable/port_scan_guard_clear`（客户端/后端/CLI/合作方网关）返回 `ok=false, unsupported=true`（合作为 `ERR_BACKEND_UNAVAILABLE(reason="unsupported_driver")`），提示需要 1.8.0，不静默降级。
- 新增控制码：

| 控制码 | IOCTL | 访问 | 作用 |
| --- | --- | --- | --- |
| `0x815` | `DREAMAV_WFP_SET_PORT_SCAN_GUARD` | `FILE_WRITE_DATA` | 校验并配置守卫（`Mode=0` 等价清空，仍校验 off 参数一致性） |
| `0x816` | `DREAMAV_WFP_GET_PORT_SCAN_GUARD` | `FILE_READ_DATA` | 查询配置、固定表跟踪 PID/活跃刹车数、累计计数与时间 |
| `0x817` | `DREAMAV_WFP_CLEAR_PORT_SCAN_GUARD` | `FILE_WRITE_DATA` | 关闭并清空配置/固定表/累计计数（幂等） |

- 结构（`pragma pack(push, 8)`，与 1.7.0 相同；客户端 `struct.Struct` 对齐验证，`C_ASSERT` 固定大小）：

| 结构 | 大小 | 布局 |
| --- | ---: | --- |
| `DREAMAV_WFP_PORT_SCAN_GUARD_CONFIG` | 296B | 10 个 `UINT32`：`Size, Version, Mode, Flags, WindowSeconds, HostThreshold, PortThreshold, CooldownSeconds, AllowCount, Reserved` + `AllowProcessIds[16]`（16×8B，PID 为 64 位槽位但值限制 1..2^32-1）+ `Name[64]`（128B） |
| `DREAMAV_WFP_PORT_SCAN_GUARD_STATUS` | 384B | 12 个 `UINT32`（配置字段 + `TrackedProcesses, ActiveBrakes, TripEvents`）+ 9 个 `UINT64`（`CreatedAt, UpdatedAt, ObservedOutbound, Trips, Brakes, Blocked, Evicted, Failed, Dropped`）+ `AllowProcessIds[16]` + `Name[64]` + `Reserved/Reserved2` |

- 参数校验：`Mode` 仅 `0=off/1=monitor/2=brake`；`WindowSeconds` 1..60；`HostThreshold` 1..16；`PortThreshold` 1..32；`CooldownSeconds` 0..3600（`brake` 至少 1）；`Flags` 仅 bit0 `PORT_SCAN_FLAG_EVICT`；`AllowCount<=16`，PID 在 1..2^32-1 且不重复，尾部槽位全零；`Name` 最多 63 个 UTF-16 单元且无控制字符；off 模式要求其余配置字段、Flags、AllowCount 全 0。非法参数整体返回 `STATUS_INVALID_PARAMETER`，不会部分生效；SET 时 `in` 与 `Size` 必须为 296，`out` 至少 384 才返回状态。
- 常量与事件标识：`CAP_PORT_SCAN_GUARD=256`、`EVENT_FLAG_PORT_SCAN=64`、`RULE_FLAG_PORT_SCAN=0x400`、`PORT_SCAN_ID=0x4E4A0000`；位于现有 `0x4E470000..0x4E490000` 守卫 ID 段之后，与合作方保留段 `0x4E440000..0x4E440FFF` 无冲突。

### 9.2 内核行为与性能

- **固定 64 PID 桶、热路径零分配**：`g_PortScanBuckets[64]` 静态数组；每桶保存 `Pid, LastSeen, WindowStart, BrakeUntil, LastBrakeEvent, HostFamily[16], HostAddress[16][16], RemotePorts[32], Attempts, Hosts, Ports, TripEmitted`，`g_PortScanLock` 自旋锁保护。分类热路径先做一次 `g_PortScanActive` 原子读，未启用零锁开销；启用后仅对出站非回环、非豁免目标做短临界区操作，无内存分配、不等待用户态。
- **评估范围**：仅 ALE 出站非回环连接、PID > 4、远端地址有效且非未指定/组播/广播、且 PID 不在 16 个允许 PID 中的尝试；跳过 IPv4 `0.0.0.0` 与 `255.255.255.255`、`224.0.0.0/4`、IPv6 `::` 与 `ff00::/8`（复用 `SweepAddressIgnorable`）以及回环地址；IPv4-mapped IPv6 经 `CaptureSweepAddress` 折叠为 IPv4，使双栈目标命中同一主机去重项。远端端口非 0 时加入去重端口集合。
- **窗口、阈值与触发**：窗口自该 PID 首条有效出站尝试开始计 `WindowSeconds`；`Hosts >= HostThreshold`（单主机多端口或小型主机集合）或 `Ports >= PortThreshold`（同端口多主机扫荡）判定触发。每 PID 每窗口最多发一条触发事件。
  - `monitor`：发 `PORT_SCAN` 事件（`Action=PERMIT`、仅告警），不阻断、不追断，继续评估静态规则。
  - `brake`：触发连接本身即阻断，并在 `CooldownSeconds` 内阻断该 PID 后续所有出站连接（计入 `Blocked`；刹车期事件每秒最多一条，避免告警风暴）；若 `Flags & PORT_SCAN_FLAG_EVICT`，刹车开始时遍历流跟踪表，对 Direction=OUTBOUND、同 PID、非回环的既有 TCP 流调用 `FwpsFlowAbort0` 追断，每条成功追断的流发一条带 `FLOW_EVICTED|PORT_SCAN` 的事件（`RULE_FLAG_PORT_SCAN`）；`Evicted/Failed` 分别计数成功/失败。刹车到期后惰性重置该 PID 窗口/计数/主机端口集。
- **固定表防绕过/安全细节**：新 PID 优先使用空桶，其次淘汰最久未见的**非活跃刹车**桶；活跃刹车桶不被挤出。64 桶全部为活跃刹车时新 PID 本次放行并 `Dropped++`（有界 fail-open，不破坏既有刹车），不做越界访问。`GET` 仅只读统计、不清刹车；`CLEAR`/重新 `SET` 原子清空固定表与累计计数并递增内部配置代次（epoch）：重配/清空前触发的流追断不会追断新配置下的流，也不会把迟到结果计入新配置或关闭态的 `Evicted/Failed` 计数器。进程退出回调 `LeaseProcessNotify` 同步调用 `PortScanRemovePid(pid)` 移除该 PID 的允许项与桶，避免 PID 复用继承刹车；允许 PID 本身也跳过评估（PID 1..4 无论如何跳过）。
- **裁决优先级**：**回环放行 → 应急锁定 → 隔离租约 → 出站侧：出口速度守卫 → 出站端口扫描守卫 → 入站扫描守卫（仅入站） → 静态规则表 → 默认动作**。出站侧若出口速度守卫已阻断则不再评估端口扫描守卫；出口速度守卫仅 monitor 时二者均可评估。静态 `PERMIT` 规则不能绕过生效中的端口扫描刹车；monitor 发射监测事件后仍继续走静态规则。

### 9.3 用户态、Guard 与合作方接口

- `dreamav.network.wfp_client`：
  - `version().capabilities` 新增 `port_scan_guard`、`port_scan_guard_processes=64`、`port_scan_guard_allow_pids=16`、`port_scan_guard_hosts=16`、`port_scan_guard_ports=32`、`port_scan_guard_evict`；
  - `WfpClient.set_port_scan_guard(mode="monitor", window_seconds=10, host_threshold=8, port_threshold=16, cooldown_seconds=60, allow_process_ids=(), evict=False, name="")`、`port_scan_guard()`、`clear_port_scan_guard()`；`mode="off"` 走 CLEAR 后 GET；启用后严格比对响应配置、允许 PID、标签与请求一致，不符抛 `OSError`；关闭态响应任何脏字段均拒绝解码；
  - 事件解码新增 `port_scan`、`rule_port_scan`。
- `dreamav.network.wfp_backend`：`enable_port_scan_guard(...)`、`port_scan_guard_status()`、`release_port_scan_guard()`；返回 `{"ok", "backend", "port_scan_guard": {...}}`，启用附带 `mode="kernel_port_scan_guard"`、`key="port_scan_guard"`；严格校验类型/范围/PID（拒绝 bool、0、重复、超过 16 个）与标签；旧驱动返回 `unsupported=true` 且提示需要 1.8.0。
- CLI：`python -m dreamav.network.wfp_cli port-scan-guard --mode monitor|brake|off --window 10 --hosts 8 --ports 16 --cooldown 60 --pid 1234 --evict --name PortScanGuard`、`port-scan-guard-status`、`clear-port-scan-guard`。
- Guard：`WfpEventTracker.format_audit` 识别出站端口扫描事件：
  - `monitor`：`action="wfp_outbound_scan"`、`verdict="suspicious"`、信号 `network.wfp_outbound_scan`、`source="wfp_port_scan"`，`detail` 标明“仅告警，未阻断”，`extra` 含 `outbound_port_scan=true`、`port_scan_monitor=true`、`port_scan_id`、`rule="wfp.port_scan.<id>"`；
  - `brake`/追断：`action="wfp_blocked"`、`verdict="high"`，信号 `network.wfp_outbound_port_scan_blocked`（与普通出口守卫阻断 `network.wfp_outbound_blocked` 区分，避免误聚合），`extra.port_scan_monitor=false`，追断时 `flow_evicted=true` 且事件带 `FLOW_EVICTED|PORT_SCAN`；
  - 场景关联新增 `scenario.outbound_scan_chain`（T1046，90 分，300s 窗口）：出站端口扫描告警/阻断信号 + 恶意文件/AMSI/高危脚本证据。
- 合作方加载器：`drivers.catalog`（`catalog_version=6`）的 `wfp` 动作新增 `port_scan_guard_status`（`driver.read`）、`port_scan_guard_enable`（`driver.write`，参数 `mode/window_seconds/host_threshold/port_threshold/cooldown_seconds/allow_process_ids/evict/name`）、`port_scan_guard_clear`（`driver.write`，需 `confirm=true`）；Mock 后端升级 1.8.0 并实现同等状态机与校验；旧驱动 `unsupported_driver`，只读 peer 仅可读状态。

### 9.4 误报控制与边界

- 默认推荐 `monitor` 观测后调阈值；`brake` 为显式启用策略。回环、未指定/组播/广播目标、PID 0..4 与最多 16 个允许 PID（如授权扫描器/备份/监控代理）豁免；进程退出自动清理白名单与桶。
- 去重主机与去重端口采用双阈值 OR：单目标多端口（如横向 SMB/RDP 探测）由 `PortThreshold` 命中，同端口多主机（如子网 445 扫荡）由 `HostThreshold` 命中；单连接高频到同一 `host:port` 仍由 1.6.0 出口速度守卫覆盖，两者互补。
- 刹车是减损控制：只阻断新 ALE 出站连接与可选追断已跟踪的出站 TCP 流，不改写静态规则、不解析应用层负载、不覆盖应急锁定/隔离租约的更高优先级；无法追断 UDP/ICMP 已有会话（与 1.4.0 流追踪边界一致）。
- 真实内核加载后的窗口计时、刹车到期、64 桶淘汰、`FwpsFlowAbort0` 追断与卸载无 BSOD 仍需在隔离 VM 使用测试签名包实测；本机 Release 构建通过 MSVC `/analyze` 与 InfVerif/Inf2Cat（INF `DriverVer=12/19/2026,1.8.0.0`），构建产物不入库。

## 10. 1.9.0 网络控制边界扩展（逐包过滤 / 追断既有流 / 动态网段与域名，2027-01-01）

1. **全协议与逐包过滤**：网络面板无端口限制的规则不再拆成 TCP+UDP，而是单条 `ANY`（IP 协议号 0）规则：ALE 授权层覆盖所有协议的新建连接；驱动在 `FWPM_LAYER_OUTBOUND_TRANSPORT_V4/V6`、`FWPM_LAYER_INBOUND_TRANSPORT_V4/V6` 新增传输层 callout（`PacketClassify`），对全部 IP 协议逐包判定显式地址/协议/端口 BLOCK 与面板 PERMIT。
2. **逐包默认拒绝**：新增规则位 `DREAMAV_WFP_PACKET_DEFAULT (0x800)`，仅当某方向没有程序级 PERMIT 时，用户态规划器才给该方向的 `MATCH_ALL` 默认拒绝规则打此标记；驱动在包层对其非回环包阻断（含 ICMP/GRE/ESP 等非 TCP/UDP 协议）。有程序白名单的方向仍由 ALE 按进程执行，传输层没有 PID/AppID 上下文，不能误拦被放行的程序。
3. **策略替换即追断既有 TCP 流**：`ReplaceRules` 换表后调用 `EvictFlowsForTable`，按新表确定性顺序重新评估全部已跟踪 TCP 流，首条命中 BLOCK 即 `FwpsFlowAbort0` 追断并记录 `EVENT_FLAG_FLOW_EVICTED`。`FlowMatchesRule` 覆盖 PID/AppID、端口、IPv4/IPv6 前缀、IPv4-mapped IPv6、方向与回环语义。
4. **回环策略修复**：原 `(panel && loopback)` 无条件跳过改为仅 `MATCH_ALL` 默认拒绝保留回环（Windows 本地 RPC/LSP 等本地 IPC 需要）；显式面板 BLOCK（block_programs/block_addresses/block_ports）现在对回环同样生效，防止被阻断程序经本机代理/IPC 转发。
5. **动态跟随网络与 DNS**：`NetworkControl` 新增后台 monitor（默认 2 秒检查接口网段，20 秒强制重解析域名）；用 `plan_fingerprint(plan)` 与已保存指纹比较，只在网段/解析结果实际变化时重新下发，无变化不写驱动。`LocalSubnet` 不再一次性计算；DNS 解析失败或暂时无地址时保留最后一次成功的规则，不因 NXDOMAIN 删除旧封禁 IP。`status()["dynamic"]` 可观察运行状态，GUI 服务启动/停止自动接线。
6. **ABI 与能力校验**：驱动版本 `0x00010900`（1.9.0），新增 `CAP_PACKET_FILTER (512)`、`CAP_POLICY_EVICT (1024)`；Python `POLICY_DRIVER_VERSION="1.9.0"`，`WfpPolicyBackend.apply` 强校验 `default_deny/packet_filter/policy_eviction`，旧驱动明确报缺失能力，不静默降级、不写规则。
7. **测试与边界**：`tests/test_network_wfp_boundary.py` 覆盖 ANY/逐包默认位、旧驱动能力拒绝、网段切换重下发、无变化不写驱动、域名重解析且失败保留 last-known-good、monitor 启停与无回环网段；与 WFP/network 现有回归合计通过。真实内核加载后的逐包阻断、既有 TCP 流追断与卸载无 BSOD 仍需隔离 VM 测试签名包实测；本机构建产物未签名、不随仓库提交。程序级 BLOCK 对既有 UDP/ICMP 流没有 flow context 可追断；有程序级 PERMIT 的方向，既有 UDP/ICMP 会话不由传输层逐包默认拒绝覆盖。

## 11. 2.0.0 内核恶意网址过滤（Kernel URL/Domain Filter，2027-01-01）

把原先只在用户态查询/浏览器扩展生效的恶意网址库下沉到 `DreamAVWfp.sys`：用户态把域名归一化后只下发排序哈希表，驱动在出站传输层按包解析应用层主机名并在报文离开主机前阻断，不依赖浏览器、代理或用户态常驻进程。

### 11.1 版本、ABI 与控制接口

- 驱动版本：`DREAMAV_WFP_DRIVER_VERSION = 0x00020000`（2.0.0），`INF DriverVer=01/01/2027,2.0.0.0`；`GET_VERSION.Flags` 新增 `DREAMAV_WFP_CAP_URL_FILTER (2048)`，状态能力返回 `url_filter` 与 `url_domains=524288`；旧驱动无此位时用户态明确报“需要 2.0.0+”，不降级伪装已保护。
- 新增控制码：

| 控制码 | IOCTL | 访问 | 作用 |
| --- | --- | --- | --- |
| `0x818` | `DREAMAV_WFP_SET_URL_FILTER` | `FILE_WRITE_DATA` | 校验并原子替换域名哈希表（头部 + 排序条目），返回最新状态 |
| `0x819` | `DREAMAV_WFP_GET_URL_FILTER` | `FILE_READ_DATA` | 只读查询条目数、容量、代次、累计检查/阻断计数与最近 SET 状态 |
| `0x81A` | `DREAMAV_WFP_CLEAR_URL_FILTER` | `FILE_WRITE_DATA` | 清空域名表并关闭过滤（幂等） |

- 结构（`pragma pack(push, 8)`，`C_ASSERT` 固定大小）：
  - `DREAMAV_WFP_URL_FILTER_HEADER`：24B `{Size, Version, Count, Reserved, UINT64 Generation}`；
  - `DREAMAV_WFP_URL_ENTRY`：16B `{UINT64 Hash, UINT32 RuleId, UINT32 Reserved}`，Hash 严格升序且非 0，RuleId 非 0，Reserved 为 0；
  - `DREAMAV_WFP_URL_FILTER_STATUS`：64B `{Size, Version, Count, Capacity, Generation, Inspected, DnsBlocked, TlsBlocked, HttpBlocked, INT32 LastSetStatus, Reserved}`。
- 哈希与归一化：域名转小写、去除首尾空白与尾部点、通配前缀 `*.` 去掉；仅允许 ASCII 标签（小写字母/数字/连字符/下划线，单标签 ≤63，总长 ≤253）。使用标准 FNV-1a 64（offset `14695981039346656037`，prime `1099511628211`，0 重映射为 1），用户态与驱动一致。
- 事件：`EVENT_FLAG_URL_FILTER=128`，来源位 `URL_DNS=256`、`URL_TLS=512`、`URL_HTTP=1024`（恰好置一位）；`DREAMAV_WFP_EVENT.RuleId` 为命中条目编号，`AppId` 复用为小写 ASCII 域名（最多 128 字节），`AppIdTotal` 为完整主机名长度；驱动累计 `Inspected / DnsBlocked / TlsBlocked / HttpBlocked`，SET/CLEAR 时归零。

### 11.2 内核行为与安全细节

- **包级解析**：仅在 `FWPM_LAYER_OUTBOUND_TRANSPORT_V4/V6` 且 `g_UrlActive` 非零且协议为 TCP/UDP 时执行，读取 `layerData` 的 `NET_BUFFER_LIST`/MDL 前 2048 字节：
  - `DNS`：UDP 或 TCP 目的端口 53；校验 DNS 报文为查询（QR=0 且 QDCOUNT>0），解析 QNAME 标签序列（拒绝压缩指针/越界/保留长度）；TCP 兼容 2 字节长度前缀；
  - `TLS`：TCP 非 53 端口，负载以 `16 03 00..04` 开头且握手类型为 ClientHello；解析 ServerName 扩展（type 0）中的 host_name；握手/记录声明长度超过当前段时按实际可用字节截断，尽量从分段前缀提取 SNI；
  - `HTTP`：TCP 负载以常见 HTTP 方法开头（GET/POST/HEAD/PUT/DELETE/OPTIONS/PATCH/TRACE/CONNECT），逐行查找 `Host:` 头，忽略端口/空白，拒绝 IPv6 字面量；
  - 每个包都独立检查，因此同一 TCP 连接后续请求中的新 Host 也会被检查；解析失败安全返回不阻断。
- **匹配与阻断**：对完整主机名及其所有父后缀（如 `a.b.evil.com` → `b.evil.com` → `evil.com`）做哈希二分查找；**跳过不含点的单标签/TLD 后缀**（不匹配 `com` 这类裸 TLD），并在用户态选表时过滤单标签域名，防止污染列表或误配置造成整段 TLD 断网。命中即对该包返回 `FWP_ACTION_BLOCK` 并清 `FWPS_RIGHT_ACTION_WRITE`，优先于面板规则（即使面板有放行规则也不能绕过恶意网址库）；回环出站流量同样受检。命中后记录 URL 事件，未命中继续原静态规则/默认策略评估。
- **内存与并发**：`URL_TABLE` 使用 `NonPagedPoolNx` 分配（最多 524,288 条，约 8MB 非分页池），`g_UrlLock` 自旋锁 + `EX_RUNDOWN_REF` 保护；SET 在 `g_UpdateLock` 下分配并校验新表、原子替换、旧表等待引用排空后释放；GET 返回一致快照；CLEAR 同 SET Count=0。分类热路径只取 `ExAcquireRundownProtection`，包解析缓冲使用每 CPU NPaged lookaside（`POOL_NX_ALLOCATION`，深度 16），热路径不追加动态分配。卸载先停引擎、排空分类引用后再释放表与 lookaside。
- **参数校验**：SET 要求头 Size/Version/Reserved/Count 合法、`in == 24 + Count*16` 且 `out >= 64`；Count=0 允许空表且 entries 可为空；Count>0 时 entries 非空、逐条校验 Hash 非 0且严格递增、RuleId 非 0、Reserved 为 0；Generation 匹配当前代或 `0xFFFFFFFFFFFFFFFF`（任意代）。不合法输入整体拒绝、不改现有表。

### 11.3 用户态同步、UI/API 与测试

- `dreamav.network.wfp_client`：新增 `CAP_URL_FILTER/MAX_URL_DOMAINS/EVENT_FLAG_URL_*`、`normalize_url_domain`、`url_domain_hash`、`url_filter_request`、`_decode_url_filter_status`；`WfpClient.set_url_filter/url_filter_status/clear_url_filter`；`version().capabilities` 增加 `url_filter/url_domains`；`decode_event` 解析 `url_filter/url_kind/url_domain` 并把 `app_id` 置为域名。
- `dreamav.network.wfp_url_guard.UrlDriverGuard`：后台同步器，默认 15 秒轮询；按 URL 库文件时间戳判断变更，并检查驱动当前 count 是否为 0 以在驱动重启/重载后自动重下发；按分类优先级 `ransomware → malware → scam → phishing → unknown` 在超 524,288 条时截断；显式域名同步用于管理接口/测试；驱动缺失或版本低于 2.0.0 时返回 `ok=false, available=false`，不抛异常中断 GUI。
- GUI API/服务：`url_library_status` 增加 `driver` 状态字段，新增 `url_driver_status()` 与内部 `_url_driver_notify()`；导入网址库、更新公开源、自动更新循环、清空库后唤醒同步；`ApiServer.start()` 启动 `wfp_url_guard`，`stop()` 停止。
- 测试：`tests/test_wfp_url_filter.py` 覆盖 ABI 布局/IOCTL、域名归一化与 FNV、排序去重/严格校验、状态与事件解码、分类优先级截断且去重、单标签/TLD 过滤、同步/清空/旧驱动不支持；`tests/test_wfp_deep.py` 更新能力字典与未知能力位测试。

### 11.4 已知边界

- 仅解析**未加密的 DNS 查询、TLS ClientHello 明文 SNI、HTTP Host**，不解析 HTTPS 路径/正文，不做 TLS 中间人解密；DoH/DoT/ECH/HTTP/2-3 加密传输、DNS over HTTPS、非首包分片导致 SNI/Host 不在当前段、或超过 2048 字节的头部可能绕过；这是内核包级解析与隐私/性能的明确边界。
- 表为易失内核内存，重启/驱动重载后需重新下发；用户态同步器会在运行期间自动重下发。哈希碰撞概率约 2^-64 量级，不保存明文域名。
- 本机 Release 构建已通过 MSVC `/analyze`（Driver.c 零诊断）、InfVerif/Inf2Cat 与打包到 `driver/bin/x64/Release/DreamAVWfpPackage`（测试签名包，构建产物不入库）；当前机器尚未安装/加载 2.0.0 测试签名包做联网验证，因此不能声称“内核拦截已实测生效”；需在隔离测试机启用测试签名（或正式签名）安装 2.0.0 包后验证 DNS/TLS/HTTP 阻断、事件、规则优先级与卸载无 BSOD。

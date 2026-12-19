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

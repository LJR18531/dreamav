# 360 / 火绒主动防御驱动只读观察与 DreamAV 原创隔离租约（2026-12-19）

## 1. 调研边界

- 仅在本机对已安装的 360 安全卫士与火绒安全软件做**只读静态观察**：PE 版本信息、导入表、可见设备/符号字符串、服务注册状态。
- **不反编译复制第三方代码，不提取或导入第三方规则表达式/私有规则库，不嵌入任何第三方二进制，不尝试绕过或关闭其自保护。**
- 本文件只记录架构层面的借鉴与 DreamAV 的原创落点；没有复制 360/火绒的实现。

## 2. 360 主动防御组件观察

运行状态：`ZhuDongFangYu` 为 Auto 启动的常驻服务，进程名为 `zhudongfangyu.exe`。

| 组件 | 只读观察到的特征 | 架构层面借鉴 |
| --- | --- | --- |
| `ZhuDongFangYu.exe` | 导入服务控制（`StartServiceCtrlDispatcherW`、`ChangeServiceConfig2W`）、RPC 服务端（`RpcServerUseProtseqEpW`/`RpcServerListen`）、令牌/SID/ACL 操作、进程/线程操作、`DeviceIoControl`；导出含 `StartHook`/`StopHook`/`RemoveAllProtectedFile` | 用户态常驻服务负责策略协调、自我保护与 RPC 编排；事件/拦截下沉到内核驱动 |
| `360FsFlt.sys` | `FltRegisterFilter`/`FltCreateCommunicationPort`、进程通知、文件/注册表相关导入；字符串出现 `\Device\360SelfProtection`、`\Device\qutmipc`、`\Device\360Hvm` | 文件过滤用通信端口与用户态协作；自保护有独立设备/通道边界 |
| `qutmdrv*.sys` / `dsark*.sys` | 文件过滤/映像加载/注册表回调（`Flt*`、`PsSetLoadImageNotifyRoutine`、`CmRegisterCallback`、`IoCreateDevice`、`\DosDevices\qutmdrv`、`\DosDevices\DsArk`） | 按拦截域拆成多个驱动与设备，控制面与事件面分开 |
| `BAPIDRV*.sys` | 字符串可见 `\Device\BypassFS`、`\Device\BypassReg`、`\Device\BAPI` 等旁路路径与 `IoCreateFile`/注册表导入 | **不借鉴旁路设备**：DreamAV 不新增任何免检文件/注册表旁路通道，避免形成可被滥用的后门面 |

## 3. 火绒主动防御组件观察

| 组件 | 只读观察到的特征 | 架构层面借鉴 |
| --- | --- | --- |
| `sysdiag.sys` | `Flt*` 微过滤、`ObRegisterCallbacks`、`CmRegisterCallbackEx`、多个设备 `\Device\HR::Base` / `HR::ActMon` / `HR::DTrampo` / `HR::DevMon` / `SysDiag::IOKit`；配置可见 `ProtectDirs` / `ProtectKeys` / `ProtectProcs` | 文件/注册表/进程对象回调协同；声明式自保护清单；按功能拆分设备通道 |
| `hrwfpdrv.sys` | 导入 `fwpkclnt.sys`、`FwpsStreamInjectAsync0`、`FwpsApplyModifiedLayerData0`、`FwpsFlowAssociateContext0` 等，设备 `\Device\HrWfpFlt` | WFP 可以做到流层上下文与策略协同；DreamAV 当前聚焦 ALE 连接授权层，不盲目增加注入/重定向复杂度 |
| `hrfwdrv.sys` / `hrndis6.sys` / `hrdevmon.sys` / `hrelam.sys` | 分别可见 TDI 旧式过滤、NDIS 轻量过滤、设备监控、ELAM 类驱动 | 网络/设备/启动分层监控思路；DreamAV 不复制旧式 TDI/NDIS 路线，ELAM 受微软证书约束 |

## 4. 借鉴与原创的边界

借鉴的是**架构原则**：R0 执行、R3 编排；控制设备最小权限；声明式自保护；多域事件联动；拦截点前移。

DreamAV 的原创落点不是复制上述任何驱动或规则，而是针对“商业驱动规则表由用户态维护、进程隔离规则长期驻留”的痛点，在自研 `DreamAVWfp` 中引入**内核托管瞬时隔离租约（Kernel Containment Lease）**：

| 维度 | 传统静态规则表模式（360/火绒常见形态） | DreamAV 原创内核隔离租约（1.3.0） |
| --- | --- | --- |
| 生命周期归属 | 规则驻留内核，撤销/过期通常依赖用户态服务 | 租约由内核直接持有并管理生命周期 |
| 进程退出/PID 复用 | PID 条件规则不会随目标退出自动消失，PID 复用可能误封新进程 | `PsSetCreateProcessNotifyRoutine` 在进程退出时自动撤销同 PID 租约 |
| 临时隔离 | 需用户态定时清理，服务崩溃可能留下永久规则 | 可选 TTL（1..86400 秒）在内核惰性到期；到期自动失效，不依赖定时线程/用户态存活 |
| 优先级 | 依赖规则优先级/分表约定 | 租约匹配先于整个静态规则表，网络控制 PERMIT/默认拒绝不能覆盖 |
| 可观测性 | 规则命中与手动操作混在一起 | 专用租约 ID 段 `0x4E450000..` + 事件 `RULE_FLAG_LEASE`，Guard 审计区分 `containment_lease` |
| 旧驱动语义 | 无法降级验证 | `ttl_seconds>0` 在旧驱动上 fail-closed 返回 unsupported，不会静默装成永久规则 |
| 旁路设备 | 360 `BAPIDRV` 存在旁路设备字符串 | DreamAV 不新增任何旁路设备，所有控制仍走受限设备 `\\.\Global\DreamAVWfp`（SDDL 限定 SYSTEM/Administrators） |

### 租约设计摘要

- 上限 32 条，非分页池静态槽位；租约段 ID 与网络控制保留段、合作方保留段互不重叠。
- 支持 PID、程序 AppId 或两者组合；方向 `outbound` / `inbound` / `both`；`ttl_seconds=0` 明确表示仅显式释放。
- IOCTL：`CONTAIN_LEASE`、`GET_LEASES`、`RELEASE_LEASE`、`RENEW_LEASE`；能力位 `CAP_LEASES (8)`。
- 命中事件携带租约 ID 与 `RULE_FLAG_LEASE`；Guard `WfpEventTracker.format_audit` 输出 `containment_lease=true`、`lease_id`、`source=wfp_lease`，并继续走 `network.wfp_outbound_blocked` / `network.wfp_inbound_blocked` 场景链路。
- 用户态 `wfp_backend.contain_process(..., ttl_seconds=...)` 在 1.3.0+ 使用租约，返回 `mode="lease"` 与 `keys=["lease:<id>"]`；旧驱动无租约能力时只有 `ttl_seconds=0` 才回退静态规则。

## 5. 验证与限制

- WDK 10.0.26100.0 Release + MSVC `/analyze` 构建通过，`Driver.c` 无新增源码级诊断；InfVerif/Inf2Cat 通过。
- 单元测试覆盖租约结构布局、IOCTL 编码、列表/续约/释放/解锁、旧驱动 TTL 拒绝、事件解码与 Guard 审计标记。
- 尚未在真实内核加载 1.3.0 驱动做进程退出/TTL 回收实机验证；构建产物为未签名测试构建，正式分发仍需适用签名与隔离 VM 验证。
- 只读分析观察不代表对 360/火绒内部实现的完整还原，也不构成对其代码或规则的复用授权。
## 6. 1.4.0 流感知隔离与 0.13.19 注册表键护盾（2026-12-19 续）

在参考审计之后继续落地的两个 DreamAV 原创扩展：

- **DreamAVWfp 1.4.0：流感知隔离租约**：在 `ALE_FLOW_ESTABLISHED_V4/V6` 跟踪已建立 TCP 流，创建租约时用 `FwpsFlowAbort0` 追断匹配流；`GET_FLOW_STATS` 暴露容量/命中/驱逐/失败/丢弃计数；事件 `FLOW_EVICTED` 标志让 Guard 审计区分“新连接阻断”与“已建立连接追断”。详见 `docs/WFP_DEEP_ACTIVE_DEFENSE.md` 第 5 节。
- **DreamAVKernel 0.13.19：自保护注册表键护盾**：原自保护只护进程句柄/控制权，现在自保护激活期（anchor 在线）任何非 anchor 进程对 DreamAV 服务键（`\services\dreamav*`，覆盖 DreamAVKernel/Filter/Guard/Wfp 等）和 DreamAV 软件配置键（`\software\dreamav*`）的写/删除/重命名/改 ACL 操作都会被 `CmRegisterCallbackEx` 注册表回调拒绝并返回 `STATUS_ACCESS_DENIED`，同时把 `RegistryBlocked` 计数累加并通过 `DREAMAV_KERNEL_SELF_PROTECTION_OUTPUT.RegistryBlocked`（原保留字段复用，结构仍 48 字节）回报用户态。anchor 自身豁免，anchor 退出后自动解除护盾。

与商业产品的差异继续坚持：不复制第三方规则/代码，不新增旁路设备；注册表护盾和流追断都实现于自研驱动与自研 ABI，旧客户端通过能力位 `registry_shield` / `flow_eviction` 做显式版本判定，未升级时 fail-closed 明确提示。

## 7. 0.14.0 句柄剥离审计/远程线程防护与 1.5.0 应急网络锁定（2026-12-19 续）

- **DreamAVKernel 0.14.0：句柄剥离审计环 + 远程线程防护**：
  - 进程/线程对象回调在每次权限缩减时记录一条定长审计事件（调用方/目标 PID、目标类型、create/duplicate、原始与结果访问掩码、自保护/保护名单/远程线程防护标志）到 256 条有界非分页环；环满只增 `DroppedEvents`，热路径不分配内存；新增 `handle_audit_status`、`drain_handle_events`、`clear_handle_events` 等 IOCTL（`0x825..0x827`）。
  - 线程创建/退出事件升级为 V2（携带创建者 PID/TID、远程创建与 System 创建者标志），旧 24 字节事件仍保持兼容（flags 复用保留字段），旧客户端可通过 `GET_THREAD_EVENT_V2` 能力探测与回退。
  - 可选远程线程防护（`set_thread_guard`，默认关闭，`0x828/0x829`）：启用后跨进程打开/复制进程句柄时剥离 `PROCESS_CREATE_THREAD (0x0002)`，从源头阻断经新句柄的 `NtCreateThreadEx` 远程注入；只影响新打开/复制句柄，不追溯已打开旧句柄，并在状态中暴露观测到的远程线程/句柄缩减计数。
- **DreamAVWfp 1.5.0：内核应急网络锁定（Network Lockdown）**：
  - 在回环放行之后、隔离租约与静态规则之前，对非白名单 PID 的所有出入站流量直接阻断；最多 8 个允许 PID，进程退出自动从白名单移除防止 PID 复用；`ttl_seconds=0` 持续到显式释放，最大 86400 秒。
  - 启用瞬间对所有未放行的既有 TCP 流调用 `FwpsFlowAbort0` 追断，并发出带 `EVENT_FLAG_LOCKDOWN` / `RULE_FLAG_LOCKDOWN` 的事件；状态查询暴露 `blocked/evicted/failed` 计数；控制码 `0x80C..0x80E`，能力位 `CAP_LOCKDOWN (32)`。
  - 用户态、Guard（`source=wfp_lockdown`/`network_lockdown=true`，严重级别 `info` 以避免应急阻断刷爆告警）与合作方网关（`catalog_version=5`：`lockdown_status/lockdown_enable/lockdown_release`）全链路接入。
- 边界继续坚持：两扩展都位于自研驱动与自研 ABI，不复制第三方实现、不新增旁路设备；句柄防护不修改 EPROCESS，不伪造 PPL；网络锁定不解析应用层、不阻断回环；真实内核加载与断流/卸载效果仍需隔离 VM 签名后实测。详见 `docs/WFP_DEEP_ACTIVE_DEFENSE.md` 第 6 节与 `docs/ACTIVE_DEFENSE_DRIVER_STACK.md`。

## 8. 0.15.0 线程防护 2.0 与 1.6.0 内核出口速度守卫（2026-12-20 续）

在补充只读审计冰盾 iDefender（`iMonitor64.sys`/`iMonitor.sys`）、360（`360Camera64.sys`/`360lanprotect_x64.sys`/`EfiMon.sys`）与火绒（`hrndis51.sys` 等）之后，继续以“借鉴架构思想、全部自研实现”的方式落地两项能力；审计记录见 `docs/ACTIVE_DEFENSE_REFERENCE_AUDIT.md` 第 5 节。

- **DreamAVKernel 0.15.0：线程防护 2.0**：
  - 借鉴冰盾把“进程/线程打开 + APC/上下文 + 远程创建”视为同一注入面的观察，在 0.14.0 仅剥离进程句柄 `PROCESS_CREATE_THREAD (0x0002)` 的基础上，guard 开启时对跨进程**线程句柄**的新建/复制剥离控制写权限：`TERMINATE (0x0001)`、`SUSPEND_RESUME (0x0002)`、`SET_CONTEXT (0x0010)`、`SET_INFORMATION (0x0020)`、`SET_THREAD_TOKEN (0x0080)`、`IMPERSONATE (0x0100)`、`DIRECT_IMPERSONATION (0x0200)`、`SET_LIMITED_INFORMATION (0x0400)`，阻断经线程句柄执行 `NtSetContextThread`/`NtQueueApcThread(Ex)` 等 APC/上下文劫持通路。
  - 新增 `DREAMAV_HANDLE_FLAG_THREAD_HANDLE_GUARD (0x8)` 审计标志、`DreamAVThreadGuardNoteThreadReduced()` 独立计数，线程防护状态结构最后一个保留 `UINT32` 复用为 `thread_handles_reduced`（ABI 结构体大小不变）；默认关闭、显式启用，只影响新打开/复制句柄，不追溯旧句柄、不修改 EPROCESS。
  - Python 客户端 `thread_handle_guard` 事件解码、`thread_guard_status.thread_handles_reduced`、合作方 Mock 后端与防御目录 `thread_handle_guard` 覆盖项同步接入。
- **DreamAVWfp 1.6.0：内核出口速度守卫（Egress Velocity Guard）**：
  - 借鉴商业 WFP/主动防御的“频率 + 目标分散度策略 + 流级观察”思想，自研内核固定 64 桶（按 PID，每桶 16 个远端地址哈希槽、最多 32 个允许 PID）零分配热路径表，在 ALE 出口连接尝试上统计窗口内连接次数与不同目标数。
  - `monitor` 模式每 PID 每窗口最多发一条 `EVENT_FLAG_VELOCITY` 事件（`Action=PERMIT`，仅告警）；`brake` 模式阈值触发即阻断该 PID 后续出口连接 `cooldown_seconds`，可选 `EGRESS_FLAG_EVICT` 用 `FwpsFlowAbort0` 追断既有出站 TCP 流；活跃刹车桶不被新 PID 挤出，满表时新 PID 失败放行并 `Dropped++`；进程退出自动清桶/白名单；PID 0..4、回环与白名单豁免。
  - 优先级：**回环放行 → 应急锁定 → 隔离租约 → 出口速度守卫 → 静态规则 → 默认动作**；控制码 `0x80F..0x811`，能力位 `CAP_EGRESS_GUARD (64)`，事件/规则标志 `VELOCITY=16/0x100`，速度 ID `0x4E480000`。
  - 用户态客户端/后端/CLI、Guard 速度事件审计（monitor：`wfp_velocity`/suspicious，进入 `scenario.egress_velocity_chain`；brake/追断：`wfp_blocked`/high，复用 `network.wfp_outbound_blocked` 并标记 `egress_velocity=true`）、合作方网关动作（`egress_guard_status/egress_guard_enable/egress_guard_clear`，后二者 `driver.write`、clear 需 `confirm=true`）与 Mock 后端全链路接入，旧驱动 `unsupported_driver` fail-closed。
- 边界继续坚持：两项能力均实现于自研驱动/ABI，不复制第三方代码、规则、字符串或二进制；真实内核加载、刹车追断、线程句柄缩减与卸载无 BSOD 仍需隔离 VM 签名后实测。

## 9. DreamAVWfp 1.7.0 内核入站扫描守卫（2026-12-20 续）

延续“频率/分散度检测 + 内核固定表裁决 + 流级处置”的自研路线，不复制任何第三方驱动代码、规则表或字符串，新增面向入站方向的端口扫描/服务探测守卫：

- **检测模型**：在 WFP ALE 入站接受热路径按规范化来源 IP 地址统计窗口内入站连接尝试数与不同本地端口数（每桶 16 个端口、固定 64 桶、最多 8 个允许来源）；IPv4-mapped IPv6 折叠为 IPv4；回环、未指定、组播、广播与允许来源豁免；启用后仍为零内存分配热路径。
- **处置**：`monitor` 仅发 `EVENT_FLAG_SWEEP` 事件（每来源每窗口最多一条），继续评估静态规则；`brake` 触发即阻断该来源后续入站连接 `cooldown_seconds`，可选 `SWEEP_FLAG_EVICT` 用 `FwpsFlowAbort0` 追断该来源既有入站 TCP 流；活跃刹车桶不被新来源挤出，满表新来源失败放行并 `Dropped++`；`clear`/重新配置原子清表并保留只读 GET。
- **优先级与 ABI**：**回环放行 → 应急锁定 → 隔离租约 → 出口速度守卫/入站扫描守卫 → 静态规则 → 默认动作**；控制码 `0x812..0x814`，能力位 `CAP_SWEEP_GUARD (128)`，事件/规则标志 `SWEEP=32/0x200`，守卫 ID `0x4E490000`，配置 360B/状态 448B/来源 24B。
- **全链路**：客户端/后端/CLI、Guard 事件（monitor：`wfp_inbound_sweep`/suspicious，进入 `scenario.inbound_sweep_chain`；brake/追断：`wfp_blocked`/high，复用 `network.wfp_inbound_blocked` 并标记 `inbound_sweep=true`）、合作方网关（`sweep_guard_status/sweep_guard_enable/sweep_guard_clear`，后二者 `driver.write`、clear 需 `confirm=true`，旧驱动 `unsupported_driver`）与 Mock 1.7.0 全部接入。
- **边界**：不解析应用层负载、不追溯未被流跟踪的既有入站连接、不覆盖更高优先级的应急锁定/隔离租约；真实内核加载、刹车阻断/追断与卸载无 BSOD 仍需隔离 VM 管理员 + 测试签名包实测。详见 `docs/WFP_DEEP_ACTIVE_DEFENSE.md` 第 8 节。

## 10. DreamAVWfp 1.8.0 内核出站端口扫描守卫（2026-12-20 续）

1.7.0 入站扫描守卫保护监听服务面、1.6.0 出口速度守卫关注连接速率与目标主机分散度；本轮继续沿自研“内核固定表裁决 + 可选刹车 + 流级追断”路线，新增**单进程出站端口扫描/横向探测守卫**：

- **检测模型**：在 WFP ALE 出站热路径按 PID 统计窗口内去重远端主机数（最多 16）与去重远端端口数（最多 32），固定 64 个 PID 桶、最多 16 个允许 PID，热路径零分配；IPv4-mapped IPv6 折叠为 IPv4；PID 0..4、回环、未指定/组播/广播目标与允许 PID 豁免；进程退出自动清理白名单与桶；`HostThreshold` 或 `PortThreshold` 任一命中即触发。
- **处置**：`monitor` 仅发 `EVENT_FLAG_PORT_SCAN` 事件（每 PID 每窗口最多一条），继续评估静态规则；`brake` 触发即阻断该 PID 后续出站连接 `cooldown_seconds`（刹车期每秒最多一条事件），可选 `PORT_SCAN_FLAG_EVICT` 用 `FwpsFlowAbort0` 追断该 PID 既有非回环出站 TCP 流；活跃刹车桶不被新 PID 挤出，满表新 PID 失败放行并 `Dropped++`；`clear`/重新配置原子清表并保留只读 GET，epoch 防止迟到追断污染新配置。
- **优先级与 ABI**：**回环放行 → 应急锁定 → 隔离租约 → 出口速度守卫 → 出站端口扫描守卫 / 入站扫描守卫 → 静态规则 → 默认动作**；控制码 `0x815..0x817`，能力位 `CAP_PORT_SCAN_GUARD (256)`，事件/规则标志 `PORT_SCAN=64/0x400`，守卫 ID `0x4E4A0000`，配置 296B/状态 384B。
- **全链路**：客户端/后端/CLI、Guard 事件（monitor：`wfp_outbound_scan`/suspicious，信号 `network.wfp_outbound_scan`，进入 `scenario.outbound_scan_chain`；brake/追断：`wfp_blocked`/high，信号 `network.wfp_outbound_port_scan_blocked`）、合作方网关（`port_scan_guard_status/port_scan_guard_enable/port_scan_guard_clear`，后二者 `driver.write`、clear 需 `confirm=true`，旧驱动 `unsupported_driver`，`catalog_version=6`）与 Mock 1.8.0 全部接入。
- **边界**：不解析应用层负载、不追溯未被流跟踪的既有连接、不阻断 UDP/ICMP 既有会话、不覆盖出口速度守卫已阻断结果与更高优先级的应急锁定/隔离租约；真实内核加载、刹车阻断/追断与卸载无 BSOD 仍需隔离 VM 管理员 + 测试签名包实测。详见 `docs/WFP_DEEP_ACTIVE_DEFENSE.md` 第 9 节。

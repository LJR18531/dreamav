# DreamAV 主动防御驱动栈总览（全面搭建，2026-12-20 更新）

本文记录 DreamAV 自研 R0 驱动栈的分工、关键防护路径、跨组件联动与安全边界，作为 `docs/ACTIVE_DEFENSE_360_HUORONG_LEASES.md`、`docs/WFP_DEEP_ACTIVE_DEFENSE.md`、`docs/DREAMAV_INTERNAL_PROTOCOL.md` 与 `docs/DREAMAV_PARTNER_LOADER.md` 的总体索引。

> 原创边界：360/火绒等商业产品仅做只读静态观察与架构层面借鉴（R0 多驱动分工、R3 编排、声明式策略、设备 ACL、回调 rundown 安全卸载）；**不复制任何第三方代码、二进制、私有规则或字符串，不新增旁路/免检设备**。每项能力均在 DreamAV 自研驱动与自研 ABI 中重新设计并保持可验证的 fail-closed 语义。

> **2026-12-27 现行更新（DreamAVApiGuard 1.8.1：512 规则池 + 319 条系统规则）**：`DreamAVApiGuard.sys` 升至 **1.8.1**（wire layout 与 1.8.0 相同；`ApigSetRules`/`ApigClearRules` 租户压缩的重叠拷贝由 `RtlCopyMemory` 改为 overlap-safe `RtlMoveMemory`）。共享规则池 **512**，单租户上限 **480** 条并为另一租户硬保留 **32** 槽；系统内置规则扩至 **319** 条（233 block / 86 monitor），系统常驻时合作租户最多可用 193 槽。`SET_RULES`/`GET_RULES` wire 尺寸 675,848 字节，客户端按实际规则数发送 `8+N×1320` 前缀；旧 256 槽驱动被主程序与合作网关以版本冲突拒绝。1.8.1 驱动已签名构建（`.sys` 41,416 字节、SHA-256 `33E1A453ED8F135426D60728A5A01389BE43B11DBA7A9A3ECD103B22D9283FAD`，`cat` 2,946 字节，未在本机加载），8 文件回归 151 passed。详见 `docs/KERNEL_RULES_APIGUARD_224.md` 第 22 节与 `docs/KERNEL_HOOKS_APIGUARD_170.md` 顶部 1.8.1 补丁；下文 1.8.0/1.3.0/1.7.x 段落为历史记录。

> **2026-12-26 现行更新（DreamAVApiGuard 1.3.0 多租户 + 224 条原创规则 + 主程序直连）**：`DreamAVApiGuard.sys` 已升级为 1.3.0 多租户（owner 0 = DreamAV 主程序系统租户，owner 1 = 合作加载器租户），ABI 1；每租户独立规则子集/模式/锚点/64 条事件环，共享规则池 1.3.0 扩至 256 条（224 条系统租户槽 + 合作租户 32 槽），池满返回冲突且不驱逐。驱动重建按租户/类型的内核规则索引，匹配时不再线性扫描全部规则。DreamAV 主程序通过 `dreamav/guard/kernel_api_guard.py` 直连 owner 0 并自动上传 224 条原创内置系统规则（45 block + 179 monitor，规则源 `dreamav/guard/apiguard_rulepack.py`；`ApiDefenseManager`/`Guard` 已接线，内核事件进入 API 行为链并写 `kernel_api_guard_event` 审计日志）；合作加载器固定使用 owner 1，旧单租户驱动或池满返回 `ERR_CONFLICT`。详见 `docs/DREAMAV_APIGUARD_1.2_MULTI_TENANT.md`；下文第 12 节为 1.1.0/1.2.0 历史实现与验证记录，1.3.0 变更以新文档与本页顶部说明为准。

> **DreamAVApiGuard 1.4.0 内核 Hook（本次更新）**：在原有 Ob/Cm/Ps 回调外新增 `PsSetLoadImageNotifyRoutine`（映像加载）与 `PsSetCreateThreadNotifyRoutine`（跨进程远程线程创建），规则类型 `kernel_image` / `thread_create` 仅 `monitor` 观测不可阻断，`callback_mask=0x3F`；`DreamAVApiGuard.sys 1.4.0` SHA-256 `4C7D2A79BA3C406C98705EA688146B26D17A6133A5CE1D81EA99AD124559E40E`，已在本机由 1.3.0 原地升级加载并实机通过 11 项测试。详见 `docs/KERNEL_HOOKS_APIGUARD_140.md`。

> **DreamAVApiGuard 1.5.0 内核 Hook（本次更新）**：在既有 `CmRegisterCallbackEx` 回调内扩展注册表 Hive 生命周期 Hook（`RegNtPreLoadKey/UnLoadKey/ReplaceKey/SaveKey`，新增操作位 `load_key/unload_key/replace_key/save_key`，`REG_OP_ALL=0x7FF`），并补齐 `RegNtPreRenameKey` 新名称与 `RegNtPreRestoreKey`/`RegNtPreSaveKey` 的 Hive 文件路径解析；仍为公开内核回调，6 类回调 `0x3F`、ABI 1 与 wire layout 不变，不修改 SSDT/KiServiceTable。内置规则仍 224 条，block 45→54（新增 9 条 Hive block、移除 9 条低价值 registry monitor）；`DreamAVApiGuard.sys 1.5.0` SHA-256 `1183AF330DFDF23E3251FC08BDE0CE1AC29983394AE989202B38268B07DE2567`，已在本机由 1.4.0 原地升级加载，实机测试 14 passed（含真实 `RegSaveKey/RegLoadKey/RegUnLoadKey/RegReplaceKey/RegRenameKey/RegRestoreKey`）。详见 `docs/KERNEL_HOOKS_APIGUARD_150.md`。

> **DreamAVApiGuard 1.6.0 内核 Hook（本次更新）**：在既有 `CmRegisterCallbackEx` 回调内新增可选只读注册表查询/枚举 Hook（`RegNtPreQueryKey/QueryValueKey/EnumerateKey/EnumerateValueKey`，操作位 `query_key/query_value/enumerate_key/enumerate_value`，`REG_OP_QUERY_MASK=0x7800`、`REG_OP_VALID_MASK=0x7FFF`）；`REG_OP_ALL=0x7FF` 仍仅写入/生命周期，无显式查询规则时由 `g_ApigRegistryQueryRuleCount` 快速放行，默认 224 条内置规则不变并额外导出 4 条 opt-in 查询 monitor 预设。仍为公开内核回调，6 类回调 `0x3F`、ABI 1 与 wire layout 不变，不修改 SSDT/KiServiceTable。`DreamAVApiGuard.sys 1.6.0` SHA-256 `3C549C30083A6D0F7A7171B1E6D8756D794B78C951D686292CBCE26D22EC0C30`，已在本机由 1.5.0 原地升级加载，实机测试 15 passed（新增真实 `RegQueryInfoKey/RegQueryValueEx/RegEnumKeyEx/RegEnumValue` monitor 与逐项 block 验证）。详见 `docs/KERNEL_HOOKS_APIGUARD_160.md`。

> **DreamAVApiGuard 1.7.0 内核 Hook（本次更新）**：在既有 `CmRegisterCallbackEx` 回调内新增注册表打开/元数据/安全描述符 Hook（`RegNtPreOpenKey/OpenKeyEx` → `open_key=0x8000`、`RegNtPreSetInformationKey` → `set_information_key=0x10000`、`RegNtPreQueryKeySecurity` → `query_security=0x20000`；`REG_OP_READ_AUDIT_MASK=0x2F800`、`REG_OP_VALID_MASK=0x3FFFF`，`REG_OP_ALL=0x7FF` 不变）。`open_key` 事件用 `OriginalAccess/AppliedAccess` 记录 `DesiredAccess` 与最终访问权限，block 时 applied=0；修复 `RegOpenKeyExW/winreg` 相对 `CompleteName` 经 `RootObject` 补全原生键路径，实机 `RegOpenKeyW/RegOpenKeyExW/winreg/NtOpenKey/NtOpenKeyEx` 均可触发。无显式只读审计规则时读路径快速放行。默认内置规则仍 224 条（block 57 / monitor 167：新增 3 条 `HKLM\SAM*/SECURITY*/SYSTEM*` 的 `set_information_key` block，移除 3 条低价值 Office 16 安全策略 monitor），额外导出 2 条 opt-in `REGISTRY_ACCESS_AUDIT_MONITOR_RULES`。仍为公开内核回调，6 类回调 `0x3F`、ABI 1 与 wire layout 不变，不修改 SSDT/KiServiceTable。`DreamAVApiGuard.sys 1.7.0` SHA-256 `CE5B32E3C54140E0E6A3E26C109CBD3B5E39CF5349B4E21379295C68731F2975`，已在本机原地升级加载，实机测试 16 passed（含 `RegOpenKeyW/RegOpenKeyExW` 打开、真实 `NtSetInformationKey`/`RegGetKeySecurity` 与独立 block 验证），联合单元回归 197 passed。详见 `docs/KERNEL_HOOKS_APIGUARD_170.md`。

## 1. 分层架构

```
┌──────────────────────────── 用户态（R3）────────────────────────────┐
│ DreamAV 主程序 / Guard 服务 / 网络控制 / CLI / 合作方加载器           │
│   · 策略编排与规则引擎（dreamav.rule.v1 / 内置 builtin.* / 场景关联）  │
│   · 审计与告警处置（去重聚合、日志、UI 指标、可逆响应）                │
│   · 合作方加载器：唯一持有全部设备/端口/WESP worker 的代理与自保护锚点 │
└───────────────┬───────────────┬───────────────┬───────────────┬──────┘
                │ DeviceIoControl / 单连接端口 / 回调 / WESP API
┌───────────────▼───┐ ┌─────────▼─────────┐ ┌───▼──────────────┐ ┌▼─────┐
│ DreamAVKernel     │ │ DreamAVFilter     │ │ DreamAVWfp       │ │DreamAV│
│ 0.15.0            │ │ 文件微过滤/访问控制│ │ 1.8.0            │ │ Guard│
│ 进程/线程/映像/注册表│ │ 高级文件保护       │ │ WFP ALE + 流跟踪  │ │ 文件/ │
│ 句柄剥离与审计、自保护│ │                   │ │ 租约/锁定/出口速度/入站扫描/出站端口扫描│ │注册表/│
│ 内存扫描、BYOVD 策略 │ │                   │ │ 事件环/追断/刹车  │ │进程  │
└───────────────────┘ └───────────────────┘ └──────────────────┘ └──────┘
                     Windows 平台：WESP（Windows 11 25H2/26H2 预览版提供）
```

- **R0 执行、R3 编排**：驱动只负责在内核热路径上以固定上限、无阻塞、无分页分配的方式裁决/记录/保护；复杂规则匹配、场景关联、告警聚合和可逆处置在用户态完成。
- **控制面与事件面分离**：每个驱动使用受限设备/通信端口，设备 ACL 限定 SYSTEM/Administrators；事件环为有界内存结构，消费方必须按游标读取，不把内核队列当日志存储。
- **安全卸载（rundown）**：注册回调、对象回调、WFP callout/流上下文、进程通知在卸载前按“注销回调 → 等待 rundown → 释放池/上下文 → 关闭引擎”的顺序清理，避免回调仍访问已释放内存。

## 2. 各驱动职责

### 2.1 DreamAVKernel 0.16.0

- **进程/线程防护**：`ObRegisterCallbacks` 对自保护锚点进程、保护名单进程及受保护线程剥离危险访问权限（含 `PROCESS_VM_READ/WRITE`、`PROCESS_CREATE_THREAD`、`THREAD_SET_CONTEXT` 等），阻止跨进程内存读写、句柄复制滥用和远程线程注入。
- **句柄剥离审计环（0.14.0）**：每次权限缩减写入 256 条定长非分页环（`DREAMAV_HANDLE_EVENT`：调用方/目标 PID、目标类型、create/duplicate、原始/结果访问掩码、自保护/保护名单/远程线程防护标志），环满只增加 `DroppedEvents`；`total_reduced` 持续累计。IOCTL `0x825..0x827` 提供状态、排空与清空；旧驱动不支持时调用方得到明确错误。
- **线程审计 V2（0.14.0）**：线程创建/退出事件携带创建者 PID/TID、`REMOTE_CREATE`（创建者 PID != 目标 PID）与 `SYSTEM_CREATOR` 标志；旧 24 字节事件兼容（flags 复用保留字段），客户端通过 `GET_THREAD_EVENT_V2` 与回退逻辑适配 0.13.19 及更早驱动。
- **远程线程防护 2.0（0.15.0，可选）**：`set_thread_guard(true)` 后，跨进程打开/复制**进程句柄**移除 `PROCESS_CREATE_THREAD (0x0002)`，同时跨进程打开/复制**线程句柄**移除控制写权限：`TERMINATE (0x0001)`、`SUSPEND_RESUME (0x0002)`、`SET_CONTEXT (0x0010)`、`SET_INFORMATION (0x0020)`、`SET_THREAD_TOKEN (0x0080)`、`IMPERSONATE (0x0100)`、`DIRECT_IMPERSONATION (0x0200)`、`SET_LIMITED_INFORMATION (0x0400)`，同时封堵“进程句柄创建远程线程”和“线程句柄改上下文/队列 APC”两条注入通路（借鉴冰盾对 APC/上下文注入面的关注，自研实现）。默认关闭；状态暴露 `remote_threads_observed` / `cross_process_handle_reduced` / `thread_handles_reduced`；句柄事件 `HANDLE_FLAG_THREAD_HANDLE_GUARD (0x8)` 区分线程句柄缩减，客户端 `thread_handle_guard` 解码并在合作方 `kernel_thread_guard_status` 返回 `thread_handles_reduced`。**边界**：不追溯已打开的旧句柄；不修改 EPROCESS；不改对象回调/结构体大小。
- **映像审计与 BYOVD 驱动拦截**：映像加载通知记录事件；驱动加载策略按阻止/放行文件名与 SHA-256 哈希拦截易受攻击驱动（哈希名单支持分块/原子提交，无固定 1024 上限约束）。
- **内核内存扫描**：按 PID 只读扫描私有可执行/映射区，识别 MZ/PE 头、shellcode 标记、长 NOP/INT3 填充、高字节多样性等低置信线索；拒绝访问时返回动作级 `denied=true` 而非崩溃。
- **注册表键保护 / 护盾**：`CmRegisterCallbackEx` 保护系统关键键、自保护激活期的 DreamAV 服务与软件键（0.13.19+），拦截非授权写入/删除/重命名/改 ACL。
- **内核级自保护**：锚定调用进程，粘性剥离句柄权限、锁定控制面 IOCTL、锁定卸载；anchor 退出自动解除；`set_kernel_self_protection(false)` 对合作方永久禁止。
- **PPL-like 进程保护（0.13.18+，实验性）**：按引用计数合并的保护声明，近似提升 EPROCESS 保护级别（`0x31/7/7`），**不是微软官方 PPL/ELAM 授权**。

### 2.2 DreamAVFilter（文件微过滤与高级文件保护）

- 文件微过滤驱动 + 单连接通信端口，配合用户态 `FileProtectManager` 实现路径级访问控制（只读/只改/只删/读+删/读+删+重命名/完全控制）与受保护目录写入拦截。
- 状态端口只读查询不抢占单连接 broker 端口；broker 端口不对外开放给合作方，写策略必须经 `file_protect.*` 或受控 `access_reapply/access_clear`。
- Filter 连接/断开触发策略重置语义，避免孤儿策略长期驻留。

### 2.3 DreamAVWfp 1.8.0

- **WFP ALE 连接授权层**：对 TCP/UDP 出入站新连接做规则裁决（静态规则表上限 4096，支持地址/CIDR、端口、PID、程序 AppId、优先级、方向、协议、地址族），网络控制保留编号段 `0x4E430000..0x4E430FFF`，合作方保留段 `0x4E440000..0x4E440FFF`。
- **内核阻断事件环**：所有最终 BLOCK 的新连接命中写入 256 条非分页环（序列号单调、不重置），用户态按游标拉取；只记 BLOCK，不记 PERMIT，避免正常流量刷屏。
- **内核隔离租约（1.3.0+）**：上限 32 条，优先级高于静态规则表；支持 PID/AppId/方向/TTL（0 或 1..86400 秒）；进程退出自动撤销同 PID 租约防复用；TTL 惰性回收；专用 ID 段 `0x4E450000..0x4E4501FF`（`RULE_FLAG_LEASE=0x40`）。
- **流感知追断（1.4.0+）**：在 `ALE_FLOW_ESTABLISHED_V4/V6` 跟踪 TCP 流（上限 256），创建租约时对匹配既有流调用 `FwpsFlowAbort0` 追断；`GET_FLOW_STATS` 暴露容量/跟踪/驱逐/失败/丢弃计数；事件 `FLOW_EVICTED=4` 区分“新连接阻断”与“已建立连接追断”。
- **应急网络锁定（1.5.0）**：优先级为 **回环放行 → 应急锁定 → 隔离租约 → 出站出口速度守卫 → 出站端口扫描守卫 / 入站扫描守卫 → 静态规则 → 默认动作**。非白名单 PID 的所有非回环流量直接阻断；最多 8 个白名单 PID，进程退出自动移除；`ttl_seconds=0` 持续到显式释放，最大 86400 秒；启用瞬间追断所有未放行的既有 TCP 流；状态暴露 `blocked/evicted/failed`；控制码 `0x80C..0x80E`，能力位 `CAP_LOCKDOWN=32`，事件/规则标志 `LOCKDOWN=8/0x80`，锁定 ID `0x4E470000`。
- **内核出口速度守卫（1.6.0）**：借鉴商业方案“频率/分散度策略 + WFP 流级观察”的架构思想，自研固定 64 桶（按 PID，每桶 16 个远端地址哈希槽、最多 32 个允许 PID）零分配热路径表，统计窗口内出口连接数与目标分散度。`monitor` 模式每窗口最多一条 `VELOCITY` 告警事件（`Action=PERMIT`，仅审计）；`brake` 模式触发即阻断该 PID 后续出口连接 `CooldownSeconds`，可选 `EGRESS_FLAG_EVICT` 用 `FwpsFlowAbort0` 追断既有出站 TCP 流；活跃刹车桶不被新 PID 挤出，满表时新 PID 失败放行并 `Dropped++`；进程退出自动清桶与白名单。控制码 `0x80F..0x811`，能力位 `CAP_EGRESS_GUARD=64`，事件/规则标志 `VELOCITY=16/0x100`，速度 ID `0x4E480000`。Guard 对 monitor 命中记 `wfp_velocity`/`suspicious` 并接入 `scenario.egress_velocity_chain`（与脚本/恶意文件证据关联）；brake/追断复用 `network.wfp_outbound_blocked` 并标 `egress_velocity=true`。详见 `docs/WFP_DEEP_ACTIVE_DEFENSE.md` 第 7 节。
- **内核入站扫描守卫（1.7.0）**：在 ALE 入站接受热路径按规范化来源 IP 地址统计固定 64 桶（每桶最多 16 个本地端口、最多 8 个允许来源）零分配表，识别端口扫描/服务探测/入站连接泛洪；IPv4-mapped IPv6 折叠为 IPv4；跳过回环、未指定/组播/广播/允许来源。`monitor` 每来源每窗口最多一条 `SWEEP` 告警事件（`Action=PERMIT`，仅审计）；`brake` 模式阻断该来源后续入站连接 `CooldownSeconds`，可选 `SWEEP_FLAG_EVICT` 用 `FwpsFlowAbort0` 追断既有入站 TCP 流；活跃刹车桶不被新来源挤出，满表新来源失败放行并 `Dropped++`。控制码 `0x812..0x814`，能力位 `CAP_SWEEP_GUARD=128`，事件/规则标志 `SWEEP=32/0x200`，扫描 ID `0x4E490000`。Guard monitor 记 `wfp_inbound_sweep`/suspicious 并接入 `scenario.inbound_sweep_chain`；brake/追断复用 `network.wfp_inbound_blocked` 并标 `inbound_sweep=true`。详见 `docs/WFP_DEEP_ACTIVE_DEFENSE.md` 第 8 节。
- **内核出站端口扫描守卫（1.8.0）**：在 ALE 出站热路径按 PID 统计固定 64 桶（每桶最多 16 个去重远端主机、32 个去重远端端口、16 个允许 PID）零分配表，识别单进程多端口扫描与同端口子网扫荡；IPv4-mapped IPv6 折叠为 IPv4；跳过 PID 0..4、回环、未指定/组播/广播目标与允许 PID，进程退出自动移出白名单与桶。`Hosts >= HostThreshold` 或 `Ports >= PortThreshold` 触发；`monitor` 每 PID 每窗口最多一条 `PORT_SCAN` 告警（`Action=PERMIT`）；`brake` 阻断该 PID 后续出站连接 `CooldownSeconds`（刹车期每秒最多一条事件），可选 `PORT_SCAN_FLAG_EVICT` 用 `FwpsFlowAbort0` 追断该 PID 既有非回环出站 TCP 流；活跃刹车桶不被挤出，满表新 PID fail-open 并 `Dropped++`；重配/清空用 epoch 隔离迟到追断结果。控制码 `0x815..0x817`，能力位 `CAP_PORT_SCAN_GUARD=256`，事件/规则标志 `PORT_SCAN=64/0x400`，ID `0x4E4A0000`。Guard monitor 记 `wfp_outbound_scan`/suspicious、信号 `network.wfp_outbound_scan` 并接入 `scenario.outbound_scan_chain`；brake/追断记 `wfp_blocked`/high、信号 `network.wfp_outbound_port_scan_blocked`。详见 `docs/WFP_DEEP_ACTIVE_DEFENSE.md` 第 9 节。
- **性能**：分类热路径使用自旋锁 + 固定池/固定数组，不分配内存、不等待；锁定/速度守卫/扫描守卫/端口扫描守卫状态以原子标志/状态发布；租约/锁定/速度桶/来源桶/PID 桶匹配全部是固定上限线性/哈希槽比较。

### 2.4 DreamAVGuard

- 微过滤/策略驱动，支持文件/注册表/进程三类策略模式 `allow/audit/block`，由加载器/主程序持有单连接控制端口下发；连接断开或进程退出时自动恢复 allow，避免策略滞留。
- 与用户态 Guard 规则引擎、场景关联、审计日志与告警处置联动。

### 2.5 WESP（Windows 平台）

- 微软 Windows 11 25H2/26H2 预览版提供的 Windows Endpoint Security Platform，非 DreamAV 自研驱动，不随 DreamAV 安装/卸载。
- 加载器托管唯一 `WespRuntime`/监控 worker：内置 50 条防御规则目录、12 条原生 BLOCK 规则目录、schema 能力发现、事件归一化后进入内置+合作方规则引擎；低于 Windows 11 明确返回 `wesp_requires_windows_11`，不拉起 worker。

## 3. 纵深主动防御链路

| 攻击阶段 | 拦截/观测点 | 联动 |
| --- | --- | --- |
| 恶意驱动加载（BYOVD） | Kernel 驱动加载通知 + 名称/哈希策略 | 事件审计、阻断计数、Guard 告警 |
| 进程/线程注入 | Kernel 句柄权限剥离（进程句柄 `PROCESS_CREATE_THREAD` + 0.15.0 线程句柄控制写权限）、远程线程防护 2.0、线程事件 V2、远程线程审计 | 句柄审计环（含 `THREAD_HANDLE_GUARD` 标志）→ Guard 场景/告警 |
| 反射式载荷/无文件内存 | Kernel 内存扫描、映像审计 | 低置信线索交 Guard/人工复核，不单凭启发式终止 |
| 文件落地/篡改 | Filter 微过滤与访问控制、Guard 文件策略 | 规则引擎、隔离/处置 |
| 注册表持久化/自保护篡改 | Kernel 注册表回调/护盾、Guard 注册表策略 | 审计、阻断、自保护告警 |
| C2/横向移动/数据外传 | WFP 规则/租约/流追断/应急锁定/出口速度守卫/入站扫描守卫/出站端口扫描守卫、Guard 网络控制 | WFP 事件 → Guard `scenario.network_c2_chain` / `lateral_movement_chain`，速度 monitor 链 `scenario.egress_velocity_chain`，入站扫描链 `scenario.inbound_sweep_chain`，出站扫描链 `scenario.outbound_scan_chain` |
| 系统原生遥测 | WESP 事件归一化 + 原生 BLOCK 规则 | 内置+合作方规则引擎 |
| 进程自保护 | Kernel 锚点自保护（句柄/控制面/卸载/注册表键） | 加载器与主程序存活保障 |
| API 调用级主动防御（用户态） | `DreamAVApiHook.dll`（v1.6.0，`kMaxHooks=160`）内联 Hook 最多 111 个原生 API（102 个常驻核心 + `MiniDumpWriteDump` 条件钩子 + 8 个可选模块钩子，覆盖 40 个基线 Win32（含 `MiniDumpWriteDump`）+ 23 个基线 ntdll `Nt*` 以及新增的进程/线程执行、内存/规避、服务控制、注册表变更、文件/磁盘、驱动卸载、网络下载/连接、模块侧加载与 DPAPI 解密共 48 个调用点），覆盖 Win32 与直调 ntdll 两条路径；令牌来源链追踪、命名管道事件规范化 `pipe_name`、驱动加载/卸载 `driver_service`/`driver_path`、原始磁盘与破坏性 IOCTL、服务动作/控制码、DPAPI 解密与子进程父 PID `ppid` 均进入同步事件并支持本地同步阻断 | 同步经加载器 `api_guard.evaluate` 交由合作方规则判定，`protect` 模式下调用前拒绝；Rust/Python 行为链检测 22 类 API 滥用；两阶段批量冻结安装/卸载 + 加载器离线重连节流 |
| API 拦截（内核态） | `DreamAVApiGuard.sys`（**1.8.1**，多租户：owner 0 主程序直连、owner 1 合作加载器；驱动本身无内置规则）：`ObRegisterCallbacks`（进程/线程句柄创建与复制访问剥离）、`CmRegisterCallbackEx`（注册表写/删/建/重命名/安全/恢复/查询/打开与元数据）、`PsSetCreateProcessNotifyRoutineEx`（进程创建）、`PsSetLoadImageNotifyRoutine`（映像加载）、`PsSetCreateThreadNotifyRoutine`（远程线程创建） | 两租户各自规则/模式/锚点/64 条事件环，共享 **512** 条总池、单租户上限 **480** 并至少保留 **32** 槽且互不驱逐；主程序上传 **319** 条原创内置系统规则（**233 block / 86 monitor**）并接入 `ApiBehaviorGuard` 与 Guard 审计；系统常驻时合作方经 `drivers.invoke(api_guard, ...)` 可使用最多 193 槽；内核按 owner/type 索引规则降低匹配开销；`monitor` 仅记录，`block` 按规则剥离危险句柄权限/拒绝注册表写/拒绝进程创建；不修改 SSDT/KiServiceTable/ntoskrnl，不使用未公开内核技巧 |

**降噪与误报控制**：
- WFP 事件在 Guard 中按五元组/规则/方向做 15 秒窗口聚合，附带 `occurrences`，不重复刷审计；
- 应急锁定阻断为管理员主动隔离，Guard 审计级别设为 `info` 并显式标注 `network_lockdown=true`，避免与恶意告警混淆；
- 默认拒绝/网络控制策略阻断与 Guard 主动封禁/租约/锁定阻断在事件标志与 `source` 字段上严格区分；
- 内核内存启发式仅作线索，不单独触发不可逆处置；
- WFP 出口速度守卫默认推荐 `monitor` 观测后调阈值；`brake` 为显式启用，允许最多 32 个 PID 白名单并跳过系统 PID 0..4/回环，每 PID 每窗口触发事件最多一条、刹车期事件每秒最多一条，避免告警风暴；触发事件带 `velocity` 标志，Guard 区分 monitor（`wfp_velocity`/suspicious）与 brake（`wfp_blocked`/high）。
- WFP 入站扫描守卫同样默认推荐 `monitor`；`brake` 支持最多 8 个允许来源（IPv4-mapped 归一为 IPv4）并跳过回环/未指定/组播/广播，每来源每窗口触发事件最多一条、刹车期每秒最多一条；Guard 区分 monitor（`wfp_inbound_sweep`/suspicious）与 brake（`wfp_blocked`/high、`network.wfp_inbound_blocked`），并接入 `scenario.inbound_sweep_chain`。
- WFP 出站端口扫描守卫默认推荐 `monitor`；`brake` 支持最多 16 个允许 PID（PID 0..4/回环/未指定/组播/广播目标/白名单跳过，进程退出自动清理），每 PID 每窗口触发事件最多一条、刹车期每秒最多一条；Guard 区分 monitor（`wfp_outbound_scan`/suspicious/`network.wfp_outbound_scan`）与 brake（`wfp_blocked`/high/`network.wfp_outbound_port_scan_blocked`），并接入 `scenario.outbound_scan_chain`。

## 4. 自保护与生命周期

1. 加载器启动：内核自保护锚点（`self_protection`）→ 加载器自身保护声明（fail-closed）→ 按需启用保护名单/远程线程防护。
2. 正常/异常退出：停止管道与新连接 → 关闭活跃流 → 撤销加载器声明 → 关闭内核锚点 → 释放各驱动句柄/端口/WESP worker。
3. 控制台控制事件（Ctrl+C/Ctrl+Break/Close/Logoff/Shutdown）由加载器忽略，模拟 Ctrl+C 不会使主动防御掉线；只有具备 `system.shutdown` 权限的已认证合作方显式停服才优雅退出。
4. 驱动卸载由内核自保护/卸载锁定约束，用户态无法在 anchor 在线时关闭保护。

## 5. 通信与对外集成

- **主程序/组件内部**：各驱动通过独立 IOCTL/端口与用户态客户端交互；版本/能力位显式协商，旧驱动/旧客户端不支持时 fail-closed 并给出明确错误。
- **合作方加载器**：合作方不直接打开任何驱动设备/端口/WESP 句柄；通过命名管道上的 DreamAV 内部协议 v1.1 调用 `drivers.catalog/status/invoke`，加载器独占设备、校验权限/参数/冲突并记审计。`catalog_version=8` 开放全部驱动（含 DreamAVArp、DreamAVApiGuard 与 BootGuard）运行时动作（含 Kernel 0.15.0 句柄审计/线程防护 2.0 与 WFP 1.8.0 出口速度守卫、入站扫描守卫、出站端口扫描守卫、应急锁定）。
- **原生 API Hook DLL（用户态补充层）**：`native/api_hook/DreamAVApiHook.dll`（v1.6.0，`kMaxHooks=160`，最多 111 个 Win32/ntdll 钩子 = 102 个常驻核心 + `MiniDumpWriteDump` 条件钩子 + 8 个可选模块钩子，含令牌来源链追踪、令牌特权修改审计、命名管道访问/创建审计、破坏性操作审计、文件/磁盘/服务/注册表/网络/模块/DPAPI 扩展与父 PID 上报）不直接打开驱动设备，只通过加载器命名管道调用 `api_guard.evaluate`；由合作方自有 `api_call` 规则驱动同步阻断（可直接用 `NtWriteVirtualMemory/NtSetValueKey/AdjustTokenPrivileges/NtSetInformationToken/CreateFileW/CreateNamedPipeW/NtCreateFile/TerminateProcess/NtTerminateProcess/RegDeleteValueW/NtDeleteValueKey/NtLoadDriver/NtUnloadDriver/DeleteFileW/MoveFileExW/SetFileInformationByHandle/NtSetInformationFile/DeviceIoControl/NtDeviceIoControlFile/RegCreateKeyExW/RegSetKeyValueW/RegRestoreKeyW/NtSetInformationThread/NtCreateSection/LdrLoadDll/CryptUnprotectData` 等原生 API 名匹配，或用 `pipes`/`drivers` 匹配规范化管道名与驱动路径、用 `operations` 匹配 `file_delete/file_move/device_open/device_control/network_download/network_connect/module_load/defense_evasion/driver_unload/dpapi_decrypt/section` 等新操作族），不自带规则、不替代内核/微过滤/WFP 驱动。实现与接入细节见 `docs/API_ACTIVE_DEFENSE_20261225.md` 第 3.3 节和 `docs/DREAMAV_INTERNAL_PROTOCOL.md` 第 12 节。
- 详细线格式、握手、权限与会话安全见 `docs/DREAMAV_INTERNAL_PROTOCOL.md`；合作方接入、启动/退出顺序、动作表与错误语义见 `docs/DREAMAV_PARTNER_LOADER.md`。

## 6. 兼容性与验证边界

- Windows 10/11 内核构建目标；Kernel Release 构建（`driver/build.ps1 -Configuration Release -SkipSign`）与 WFP Release 构建（`driver/build-wfp.ps1 -Driver DreamAVWfp -Configuration Release`，含 MSVC `/analyze` 与 InfVerif/Inf2Cat）均已通过。
- Python 回归覆盖客户端协议解码/回退、句柄审计/线程防护 2.0、WFP 锁定/出口速度守卫/入站扫描守卫/出站端口扫描守卫 ABI/校验/后端/CLI、Guard 速度/入站扫描/出站端口扫描事件审计/场景关联、合作方网关动作/权限/冲突与 Mock 后端。
- **未完成实机验证的部分**：真实内核加载 0.15.0 / 1.8.0 驱动后的句柄剥离行为（含线程句柄控制权限缩减）、远程线程/APC 通路拦截、既有 TCP 流追断、出口速度/入站扫描/出站端口扫描刹车与追断、锁定过期/卸载无 BSOD 仍需在隔离 VM 使用测试签名包验证；本机测试产物为未签名 Release 构建，不随仓库提交。
- WESP 仅在 Windows 11 25H2/26H2 预览版且具备 `espclient.dll`/`wesp.sys` 与管理员权限时可用；低于 Windows 11 明确提示不可用。

## 7. 2026-12-20 升级摘要（0.15.0 / 1.6.0）

1. **DreamAVKernel 0.15.0（Thread Guard 2.0）**：`DREAMAV_DRIVER_VERSION=0x00000F00`，新增 `DREAMAV_HANDLE_FLAG_THREAD_HANDLE_GUARD=0x8`；`DreamAVThreadGuardNoteThreadReduced` 独立计数，线程防护状态 `Reserved[0]` 复用为 `thread_handles_reduced`，ABI 结构体大小不变。Python 客户端/防御目录/合作方 Mock 同步。
2. **DreamAVWfp 1.6.0（Egress Velocity Guard）**：`DREAMAV_WFP_DRIVER_VERSION=0x00010600`，能力位 64、IOCTL `0x80F..0x811`、配置 424B/状态 512B；客户端/后端/CLI/Guard 事件/场景/合作方网关全链路接入，旧驱动 fail-closed 为 `unsupported_driver`。
3. **参考审计续篇**：新增对冰盾 iMonitor64/iMonitor、360Camera64/360lanprotect/EfiMon、hrndis51 的只读函数级审计与既有驱动交叉复核，见 `docs/ACTIVE_DEFENSE_REFERENCE_AUDIT.md` 第 5 节；仍严禁复制第三方代码/规则/字符串。
4. **构建与验证**：Kernel 0.15.0 与 WFP 1.6.0 的 Release 构建（`-SkipSign`，含 `/analyze`、InfVerif、Inf2Cat）均通过；INF `DriverVer` 使用 `12/19/2026,0.15.0.0` 与 `12/19/2026,1.6.0.0` 以规避 Inf2Cat 将本机本地日期 12/20 判为未来日期。Python 回归与定向用例见最终验证记录；实机加载仍需管理员 + 测试签名/隔离 VM。

## 8. 2026-12-20 续：DreamAVWfp 1.7.0 入站扫描守卫

1. **DreamAVWfp 1.7.0（Inbound Sweep Guard）**：`DREAMAV_WFP_DRIVER_VERSION=0x00010700`，能力位 `CAP_SWEEP_GUARD=128`；固定 64 个规范化来源地址桶（每桶 16 个本地端口、最多 8 个允许来源），热路径零分配。`monitor` 只发 `SWEEP` 告警事件；`brake` 阻断触发来源 `CooldownSeconds`，可选追断既有入站 TCP 流；活跃刹车桶不被挤出，满表新来源 fail-open 并 `Dropped++`；IPv4-mapped IPv6 折叠为 IPv4；跳过回环/未指定/组播/广播/允许来源。
2. **ABI/IOCTL**：配置 360B、来源 24B、状态 448B；`SET/GET/CLEAR_SWEEP_GUARD=0x812..0x814`；事件/规则标志 `SWEEP=32/0x200`，扫描 ID `0x4E490000`；`version().capabilities` 新增 `sweep_guard/sweep_guard_sources/sweep_guard_allow_sources/sweep_guard_ports/sweep_guard_evict`。
3. **全链路接入**：`wfp_client` `set_sweep_guard/sweep_guard/clear_sweep_guard`；`wfp_backend` `enable_sweep_guard/sweep_guard_status/release_sweep_guard`；CLI `sweep-guard/sweep-guard-status/clear-sweep-guard`；Guard 事件 `wfp_inbound_sweep`/`wfp_blocked` 与 `scenario.inbound_sweep_chain`；合作方 `sweep_guard_status/sweep_guard_enable/sweep_guard_clear`（后二者需 `driver.write`、clear 需 `confirm=true`，旧驱动 `unsupported_driver`）与 Mock 后端。
4. **验证边界**：WFP 1.7.0 Release 构建通过（`/analyze`、InfVerif、Inf2Cat，INF `DriverVer=12/19/2026,1.7.0.0`），Python 定向与扩展回归全部通过；真实内核加载、入站阻断/追断与卸载需隔离 VM 管理员 + 测试签名包实测，不能在本机非管理员环境验证。

## 9. 2026-12-20 续：DreamAVWfp 1.8.0 出站端口扫描守卫

1. **DreamAVWfp 1.8.0（Outbound Port-Scan / Lateral Sweep Guard）**：`DREAMAV_WFP_DRIVER_VERSION=0x00010800`，能力位 `CAP_PORT_SCAN_GUARD=256`；固定 64 个 PID 桶（每桶最多 16 个去重远端主机、32 个去重远端端口、16 个允许 PID），热路径零分配。`Hosts >= HostThreshold` 或 `Ports >= PortThreshold` 触发；`monitor` 只发 `PORT_SCAN` 告警事件；`brake` 阻断该 PID 后续出站连接 `CooldownSeconds`，可选追断该 PID 既有非回环出站 TCP 流；活跃刹车桶不被挤出，满表新 PID fail-open 并 `Dropped++`；IPv4-mapped IPv6 折叠为 IPv4；跳过 PID 0..4/回环/未指定/组播/广播目标/允许 PID，进程退出自动清理白名单与桶；重配/清空以 epoch 防止迟到追断污染。
2. **ABI/IOCTL**：配置 296B、状态 384B；`SET/GET/CLEAR_PORT_SCAN_GUARD=0x815..0x817`；事件/规则标志 `PORT_SCAN=64/0x400`，ID `0x4E4A0000`；`version().capabilities` 新增 `port_scan_guard/port_scan_guard_processes/port_scan_guard_allow_pids/port_scan_guard_hosts/port_scan_guard_ports/port_scan_guard_evict`。
3. **全链路接入**：`wfp_client` `set_port_scan_guard/port_scan_guard/clear_port_scan_guard`；`wfp_backend` `enable_port_scan_guard/port_scan_guard_status/release_port_scan_guard`；CLI `port-scan-guard/port-scan-guard-status/clear-port-scan-guard`；Guard 事件 `wfp_outbound_scan`/`wfp_blocked` 与 `scenario.outbound_scan_chain`；合作方 `port_scan_guard_status/port_scan_guard_enable/port_scan_guard_clear`（后二者需 `driver.write`、clear 需 `confirm=true`，旧驱动 `unsupported_driver`）、`catalog_version=6` 与 Mock 1.8.0。
4. **验证边界**：WFP 1.8.0 Release 构建通过（`/analyze`、InfVerif、Inf2Cat，INF `DriverVer=12/19/2026,1.8.0.0`），Python 定向与扩展回归全部通过；真实内核加载、出站阻断/追断与卸载需隔离 VM 管理员 + 测试签名包实测，不能在本机非管理员环境验证。

## 10. 2026-12-25 续：DreamAVKernel 0.16.0 BootGuard 与 DreamAVArp 1.0.0

### 10.1 BootGuard（MBR/GPT/启动扇区保护，DreamAVKernel 0.16.0）

- 新增 `BootGuard.c`：在 `OFF/MONITOR/BLOCK` 模式间切换；启用时按需动态挂载每块磁盘 FDO（`\Device\HarddiskN\DR0`）上层过滤设备，挂载前配置 `IO_REMOVE_LOCK`，卸载先 acquire 再 `IoReleaseRemoveLockAndWait` 排空在途 IRP；拦截与前 `ProtectedBytes`（默认 1 MiB，合法 512..16 MiB）重叠的原始 `IRP_MJ_WRITE`（负偏移按重叠处理、正偏移做 64 位溢出检查）、分区表/布局控制 IOCTL（`SET_DRIVE_LAYOUT(_EX)`、`SET_PARTITION_INFO(_EX)`、`CREATE_DISK`、`DELETE_DRIVE_LAYOUT`）以及 SCSI/ATA/MPIO pass-through（CDB 写 opcode 判定；`0xA1/0x85` 解析内嵌 ATA 命令（byte 9 / byte 14）；ATA 按只读/非媒体白名单放行，未知/写/格式化/安全擦除命令按写处理，CDB 不足保守判写）；`monitor` 只记录，`block` 同时阻断；非 PASSIVE_LEVEL 设置/清除返回 `STATUS_INVALID_DEVICE_STATE`，关闭/清除会重置保护范围与允许 PID。
- 可信 PID：启用进程 PID、PID≤4 自动信任，另支持最多 8 个 `allow_pids`（按数字 PID，存在 PID 复用风险，源码注释已说明）；热路径 spinlock 快照、零分配；128 条非分页事件环（事件含 `DataLength`）；控制 IOCTL `0x82B..0x82F` 已纳入内核自保护控制面白名单（`DreamAVKernelSelfGuardedControl`）。
- 新 IOCTL：`SET_BOOT_GUARD 0x82B` / `GET_BOOT_GUARD 0x82C` / `CLEAR_BOOT_GUARD 0x82D` / `GET_BOOT_EVENT 0x82E` / `CLEAR_BOOT_EVENTS 0x82F`；版本 `0x00001000`、INF `0.16.0.0`、`DreamAVPackageId=DreamAVKernel-0.16.0`；`R0Client` 提供 `boot_guard_status/set_boot_guard/clear_boot_guard/read_boot_event/drain_boot_events/clear_boot_events`。
- 合作加载器通过 `drivers.invoke(kernel, boot_guard_status|set_boot_guard|clear_boot_guard|boot_guard_events|clear_boot_guard_events)` 调用；`mode=off`、`clear_*` 必须 `confirm=true`。`boot_guard_events` 返回前自动规范化并送入合作方规则引擎（`boot_raw_write`/`boot_partition_table`/`boot_scsi_passthrough`，category=`volume`），结果含 `evaluated`，告警 `object.event_data` 保留事件详情；合作加载器后台轮询每轮自动排空该事件环并支持 `events.poll` 同步排空（返回 `guard_poll`）。

### 10.2 DreamAVArp 1.0.0（NDIS 6.30 LWF，ARP 欺骗防护）

- 为什么独立驱动：WFP ALE callout 位于 IP/传输层，无法直接解析/阻断原始 ARP 帧；参考商业安全软件“NDIS 轻量过滤 + 控制设备”的通用架构思想（仅结构约定，不复制代码/字符串/规则），自研独立 `DreamAVArp` 驱动。
- 注册为 NDIS 6.30 轻量过滤驱动，控制设备 `\Device\DreamAVArp` / `\DosDevices\DreamAVArp`（SDDL 仅 SYSTEM/Administrators）；发送/接收热路径检测 Ethernet ARP（支持最多 4 层 802.1Q/802.1ad/QinQ 标签，TPID `0x8100/0x88A8/0x9100/0x9200`），零分配；128 条事件环；遍历 NBL 内所有 `NET_BUFFER`，任一命中整条 NBL 丢弃（发送逐 NBL 置 `NDIS_STATUS_SUCCESS` 后完成，接收返回 flags 只映射 `DISPATCH_LEVEL` 避免 `RESOURCES` 位错位）。
- 检测面：网关静态绑定不匹配（`gateway_mismatch=1`，任意方向）、静态 IP-MAC 绑定不匹配（`static_mismatch=2`）、同接口同 IP 的重复 MAC 声明（`duplicate_claim=4`）、零/多播/广播发送方 MAC（`invalid_sender=8`，需 `allow_unicast_only`）；可选 `learn_gateway` 仅在有效网关 MAC 为空时从入站首个合法 ARP 请求/应答学习 MAC（零/组播发送方、本机出站不学习，静态 MAC 优先）。
- 配置交叉校验（驱动与 `arp_client` / 合作加载器一致）：`gateway_mac` 非零须为单播且 `gateway_ip` 非零；`gateway_ip` 非零须配 `gateway_mac` 或 `learn_gateway`；`learn_gateway` 须有 `gateway_ip`；绑定 IP 非零、唯一且不等于 `gateway_ip`；绑定 MAC 非零单播、`flags=0`。
- 默认 `BlockReasons=3`（仅网关/静态不匹配阻断），`duplicate_claim`/`invalid_sender` 默认只告警不阻断以压低误报；仅在 `block` 模式且原因位在 `BlockReasons` 中时丢弃帧；`monitor` 全部只记录。
- IOCTL `0x901..0x905`（`GET_STATUS/SET_CONFIG/CLEAR/GET_EVENT/CLEAR_EVENTS`），ABI 见 `driver/DreamAVArp/dreamav_arp_abi.h`，Python 客户端 `dreamav/network/arp_client.py`（共享打开、返回长度校验、配置前置校验）；合作加载器通过 `drivers.invoke(arp, status|set_config|clear|events|clear_events)` 调用，`mode=off`/`clear`/`clear_events` 需 `confirm=true`；`events` 返回前自动规范化并送入合作方规则引擎（`arp_guard_event`，category=`network`，含 `object.gateway_mismatch/static_mismatch/duplicate_claim/invalid_sender` 布尔字段），结果含 `evaluated`。加载器后台轮询每轮自动排空 BootGuard/ARP 事件环（`events.poll` 也会同步排空并返回 `guard_poll`，`driver.status` 提供 `last_guard_poll`）；安装可使用 `driver/install-arp.ps1` 或合作加载器 `load-driver`（默认组件含 `arp`）。
- 安装边界：NDIS LWF 需按 INF 安装（`netcfg -l DreamAVArp.inf -c p -i DreamAVArp` 或等价方式），不能只 `sc create`；驱动包 `DreamAVArpPackage/` 含 `.sys/.inf/.cat`。

### 10.3 合作加载器零内置规则与许可边界

- `dreamav/partner/` 不再内置 33 条事件规则或 `builtin_policy.json` 策略层；合作方必须自行用 `dreamav.rule.v1` 编写全部规则。`builtin.` 仍是保留命名空间，`rules.builtins` 仅兼容返回空集。
- `drivers.catalog` v8：`kernel/filter/wfp/arp/guard/wesp/api_guard` 七项（六个 DreamAV 自研驱动 + WESP 平台）；`build.ps1` 不再随发布包复制 `driver/` 源码，仅可选携带编译后的驱动包与 `driver/LICENSE`。
- 详细接入见 `docs/DREAMAV_PARTNER_ZERO_BUILTIN_AND_BOOT_ARP.md` 与本文第 12 节。

## 11. 2026-12-25/26：API 级主动防御与 Rust 原生核心

- 新增 `dreamav/api_guard.py`（schema `dreamav.api_call.v1`）：把 ETW-TI 原始事件、`threat_intel.evaluate` 命中与合作方 API 钩子上报统一归一化为 `event="api_call"` 上下文；`ApiBehaviorGuard` 有界状态机检测 8 类行为链：`remote_injection`、`thread_hijack`、`process_hollowing`、`credential_access`、`exec_memory`、`token_abuse`、`global_hook`、`shadow_copy_abuse`，支持 `monitor/protect`、含目标创建时间的冷却去重、调用方白名单、凭据/敏感目标 glob、12 个新增 API 操作族与扩展对象字段；`event_for` 输出合法 `dreamav.event.v1` 审计事件。
- 新增 `rust/dreamav-core/src/apiguard.rs` 并接入 `lib.rs system.info`/JSON dispatch：`apiguard.info/normalize/create/configure/ingest/status/reset/destroy`，句柄上限 128；`ApiBehaviorGuard(policy, backend="auto")` 通过 `dreamav/rust_core.py` 的 ctypes 桥默认使用进程内 Rust 引擎，缺失/异常时自动回退 Python，`DREAMAV_API_GUARD_BACKEND=python|rust` 可覆盖，`status()["backend"]` 可观测。`cargo test` 22 passed（含 6 项 apiguard）、`cargo clippy --all-targets -- -D warnings` 通过；单线程检测密集基准 Python 约 15.6k ev/s、Rust 经 ctypes JSON 桥约 11.9k ev/s（0.08–0.11 ms/条，瓶颈在桥接）；`dreamav_core.dll` 1,099,776 字节，不新增进程。
- 新增 `dreamav/guard/api_defense.py` 并由 `dreamav.guard` 导出 `ApiDefenseManager`：提供 `ingest_event` / `handle_api_call` / `configure` / `status` / `reset` 与 ETW-TI `ThreatIntelWatcher` 托管（旧系统或无 sidecar 时 fail-closed 返回 False）。当前为独立模块，未自动挂入主 Guard UI/Web 事件流；审计回调前先累加 `findings/events_emitted` 统计。
- 合作加载器新增 `api_guard.status/set_policy/evaluate` 网关与 `api_call_guard` 规则模板；零内置规则，规则由合作方以 `dreamav.rule.v1`（`events=["api_call"]`）编写。`protect` 模式切需 `confirm=true`；同步事件可返回 `decision.block=true` 交由调用前钩子拒绝；异步遥测只告警/按规则终止调用方，不能回滚已完成调用。终止调用方前统一拒绝系统 PID、加载器自身/锚点 PID 与已声明受保护进程；同步 `block` 与其他合作方 `terminate` 同时命中时保留 `decision.block=true`。
- 本轮额外修复：ISO-8601 创建时间纯整数 100ns 精度；只读 `protect` 被 `remote_injection` 误判 critical；冷却键补目标创建时间；窗口按 cutoff 过滤全部过期事件；路径通配 `/`→`\` 规范化与目标 glob；数字地址归一化 `0x...`；Python `configure` 全程持锁原子更新；Rust 与 Python 双后端回归 41 项测试均通过。
本节阶段最初仅覆盖 API 事件归一化 + 行为链判定 + 合作加载器同步/事后网关；随后新增 `DreamAVApiHook.dll`（用户态原生钩子，见第 3 节链路表与 `docs/API_ACTIVE_DEFENSE_20261225.md` 第 3.3 节）与 `DreamAVApiGuard.sys`（内核态回调拦截驱动，见第 12 节）。ETW-TI 事件 ID 以 Windows 11 26100 清单为准。详见 `docs/API_ACTIVE_DEFENSE_20261225.md`，测试 `tests/test_api_guard.py`。

## 12. 2026-12-26：DreamAVApiGuard 1.1.0 内核态 API 拦截驱动（已实机验证）

- **定位与边界**：独立 WDM 内核驱动 `DreamAVApiGuard.sys`（版本 `1.1.0`，ABI 1），设备 `\Device\DreamAVApiGuard` / `\DosDevices\DreamAVApiGuard`（SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;IU)`：SYSTEM/Administrators 完全，Users 只读）。只使用微软公开支持的内核回调，不修改 SSDT/KiServiceTable/IDT/ntoskrnl 代码，不绕过 PatchGuard/HVCI；驱动**不内置任何规则**，规则全部由合作方经加载器写入。
- **内核拦截面**：
  - `ObRegisterCallbacks`（`PsProcessType`/`PsThreadType`，`HANDLE_CREATE|HANDLE_DUPLICATE`，altitude `385202.100`）：对应 `NtOpenProcess`/`NtOpenThread`/句柄复制路径，在句柄返回前按规则剥离危险访问位（进程默认 `0x00001FFB`，线程默认 `0x000007B3`，可按规则 `access_mask` 收窄），事件类型 `process_access`；跳过内核句柄与本进程自访问，`KernelHandle=true` 的请求直接放行不参与剥离。
  - `CmRegisterCallbackEx`（altitude `385202`）：拦截 `RegNtPreSetValueKey`、`RegNtPreDeleteValueKey`、`RegNtPreDeleteKey`、`RegNtPreRenameKey`、`RegNtPreSetKeySecurity`、`RegNtPreRestoreKey`、`RegNtPreCreateKeyEx`（`NtSetValueKey` 等内核注册表写路径）；事件类型 `registry`。
  - `PsSetCreateProcessNotifyRoutineEx`：拦截 `CreateProcess`/`NtCreateUserProcess`，按镜像路径与命令行通配符匹配规则，阻断时写 `CreateInfo->CreationStatus = STATUS_ACCESS_DENIED`；事件类型 `process_create`。
- **规则模型**：最多 **512** 条固定规则表（1.8.0 起；1.3.0–1.7.x 为 256 条，1.1.0/1.2.0 为 32 条），单租户上限 480、至少为另一租户保留 32 槽；全量快照原子替换，并按租户/类型建立内核索引，同租户同类型规则按数组顺序第一条匹配生效；每条规则含 `type`（`process_access|registry|process_create|kernel_image|thread_create`）、`action`（`monitor|block`）、`caller`（镜像通配符，支持文件名、DOS 路径或 native NT 路径）、`target`（镜像或注册表键通配符；注册表支持 `HKLM/HKCU/HKCR/HKU/HKCC` 别名）、`value`（注册表值名通配符，空=任意值；进程创建命令行通配符，空=任意）、`operations`、`access_mask`。Python 客户端 `dreamav/r0/api_guard_client.py` 在发送 IOCTL 前把 DOS 路径与注册表别名转换为 kernel native 形式（`\Device\HarddiskVolumeN\...`、`\Registry\Machine\...`）；驱动内不做用户态路径解析，热路径仅在规则命中时构造事件。
- **模式与自保护锚点（1.1.0 加固）**：全局模式 `monitor`（默认，所有规则只记录事件）或 `block`（`action=block` 的规则真正剥离/拒绝；`action=monitor` 仍只记录）；规则级 `block` 在全局 `monitor` 下记录 `WOULD_BLOCK` 标志。`SET_ANCHOR` 设置非 0 锚点 PID 后，`SET_MODE/SET_RULES/CLEAR_RULES/SET_ANCHOR/GET_EVENTS/CLEAR_EVENTS` 只允许锚点 PID 调用（加载器执行 IOCTL，合作方应使用 `process_id="loader"` 将锚点设为加载器自身 PID；`process_id=0` 仅锚点或未设锚点时清除；锚点非 0 时非锚点调用返回 `STATUS_ACCESS_DENIED`）。`GET_VERSION/GET_STATUS` 仍可由 Users 只读句柄查询；`GET_RULES`（IOCTL `0x22E210`）1.1.0 起改为 `FILE_READ_DATA|FILE_WRITE_DATA`，仅管理员读写句柄可读取规则快照（不受锚点限制，便于诊断）。`GET_VERSION/GET_STATUS/SET_MODE/SET_RULES/GET_RULES/CLEAR_RULES/GET_EVENTS/CLEAR_EVENTS/SET_ANCHOR` 对应 `0x880..0x888`，全部 `METHOD_BUFFERED`，ABI 结构体与静态断言见 `driver/DreamAVApiGuard/Protocol.h` / `Driver.c`，Python 客户端在导入时校核 10 个结构体尺寸与字段偏移。
- **事件环与性能（1.1.0 加固）**：固定 128 条非分页池事件环（`KSPIN_LOCK` 保护），满则 `EventDropped++`；`GET_EVENTS` 每次最多返回 16 条并从环头部消费（合作加载器 `events` 自动分批至最多 128 条）；事件含 FILETIME 时间戳、类型/动作/操作/规则索引/调用方与目标 PID、原始/应用后访问位、NTSTATUS、flag（`would_block/thread_target/duplicate`）及 caller/target/extra 路径。1.1.0 改为在自旋锁外调用 `KeQuerySystemTime`、锁内直接填充目标环槽位，避免在内核栈上分配 1608 字节事件结构并安全处理空指针。规则计数为 0 时回调快速放行；仅在 PASSIVE_LEVEL 路径做 image path 查询（`SeLocateProcessImageName`，进程创建回退 `CreateInfo->ImageFileName` 并归一化 `\??\`/DOS 路径），回调中不持有自旋锁分配内存。客户端解码新增 `unix_ms` 与 `operation_names`（进程/注册表操作名列表）。
- **合作加载器与规则引擎接入（1.1.0 新增）**：`drivers.catalog` 升级 `catalog_version=8`、`driver_order=[kernel,filter,wfp,arp,guard,wesp,api_guard]`；`drivers.invoke(driver=api_guard, action=status|version|set_mode|set_rules|get_rules|rules|clear_rules|events|clear_events|set_anchor)`，`clear_rules`/`clear_events` 需要 `confirm=true`；`events` 需 `events.read`，只读动作 `driver.read`，写动作 `driver.write`。真实网关将锚点/权限拒绝（`ERROR_ACCESS_DENIED` 或只读句柄写请求）映射为 `ERR_FORBIDDEN`（`details.reason="anchor_or_access_denied"`），驱动未加载返回 `ERR_BACKEND_UNAVAILABLE`。新增 `normalize_api_guard_event` 把驱动事件归一化为 `event="api_guard_event"`（`source="dreamav-api-guard-kernel"`、`category=registry|process`、`action=blocked|would_block|observed`，`object` 含 `type/path/target_path/target_pid/target_image/operation/operation_name/operation_names/rule_index/rule_action/original_access/applied_access/result_status/result_status_hex/blocked/would_block/thread_target/duplicate/flags/flag_names/caller_native/target_native`，注册表另有 `registry_path/value_name`，进程创建另有 `command_line`）；`dreamav/ipc/protocol.py` 的 `RULE_FIELD_PATHS` 已开放这些字段；后台轮询与 `events.poll` 每轮自动排空 api_guard 事件环送入合作方规则引擎，驱动不可用时报告 `api_guard:{ok:true,processed:0,available:false}` 不使整次 poll 失败；新增 `kernel_api_guard` 规则模板（参数 `types/callers/targets/only_blocked`）；`system.capabilities.features` 新增 `kernel_api_guard_events_in_rules` 与 `kernel_api_guard_background_poll`。Mock 网关同步执行锚点拒绝语义。
- **安装、签名构建与实机验证**：`driver/build-api-guard.ps1 -Configuration Release`（WDK 任务 17.0，`/INTEGRITYCHECK` + InfVerif + Inf2Cat + `dreamav.pfx` 签名）构建通过，包内 `.sys` 与 `.cat` 均 `Valid`，本次构建 SHA256 `5D074B8FAA43659447176FAE4A9EE84BD937C6E804BD9E754DB7EF57B69EF4FA`；`driver/install-api-guard.ps1 -Configuration Release -TrustTestCertificate -Start` 在本机（Windows 11 专业版 10.0.26200，testsigning=Yes、Secure Boot=Off）安装并加载成功，版本 `1.1.0`、`callback_mask=0xF`（进程/线程句柄、注册表、进程创建 4 类回调全部注册），INF 包标记 `DreamAVApiGuard-1.1.0`。验证后已 `sc stop` 确认设备消失、`sc start` 重载恢复干净状态（monitor/0 规则/锚点 0/0xF），最后停止并卸载服务、删除复制到 `System32\drivers` 的测试驱动文件，恢复测试前环境。安装脚本支持 DreamAV 管理的旧版 `DreamAVApiGuard-x.y.z` 服务原地升级（必须显式 `-Start`：停服、替换镜像、更新 `DreamAVPackageId` 并重启；已模拟旧 1.0.0 包标记+旧哈希升级到 1.1.0 并探测通过）。仅依赖 Win7+ 公开回调，Windows 10 x64 设计兼容，但本轮实机验证只在上述 Windows 11 主机执行，未在实体 Windows 10 主机重复加载。
- **实机验证结果（`tests/test_kernel_api_guard_live.py`，需管理员并设置 `DREAMAV_LIVE_API_GUARD=1`，默认跳过）**：8 项全部通过——版本/状态/四回调掩码；注册表规则 `monitor` 记录 `would_block`、`block` 模式拒绝匹配值且不误伤其他值、事件字段与计数正确；进程句柄规则在 `block` 模式剥离 `PROCESS_TERMINATE` 但保留 `SYNCHRONIZE`（`TerminateProcess` 返回拒绝访问），`monitor` 记录 `would_block`；`DuplicateHandle` 触发 `duplicate` 操作事件；`process_create` 在 `monitor` 记录并在 `block` 拒绝 Python 子进程创建，且完整路径规则 `C:\Windows\System32\cmd.exe` 正常命中；锚点 PID 下非锚点进程的 `set_mode/set_rules/clear_rules/get_events/clear_events/set_anchor` 全部返回 `ERROR_ACCESS_DENIED(5)`，而状态/版本/`get_rules` 诊断仍可读；真实合作加载器 `RealDriverGateway` 状态/版本/模式/设置规则/读规则/事件/清空规则与确认校验往返通过。另在普通用户令牌下验证：只读探测可查询状态（`read_only=true`），写权限打开被拒（WinError 5），只读句柄调用 `GET_RULES` 与原始 `SET_MODE` IOCTL 均被驱动/IO 管理器拒绝访问（WinError 5）。
- **回归测试**：`tests/test_kernel_api_guard.py` 13 项（ABI 尺寸/偏移/IOCTL、路径与规则归一化、事件解码含 `unix_ms/operation_names`、`normalize_api_guard_event` 三类事件与非法输入、事件进入合作方规则与后台轮询、驱动不可用降级、`kernel_api_guard` 模板、Mock 网关全动作/权限/锚点/清空确认、onboarding、源码仅使用公开回调静态检查）；与 `test_partner_drivers/test_partner_features/test_onboarding/test_partner_loader/test_ipc_protocol` 合计 96 passed；实机 8 项见上。

### 12.0 1.3.0 规则池扩容与内核索引摘要（2026-12-26，当前版本）

- **规则池**：`DREAMAV_APIG_MAX_RULES` 32 → 256；`DREAMAV_APIG_SET_RULES_INPUT`/`GET_RULES_OUTPUT` 42248 → 337928 字节；驱动版本 `0x00010300`（`1.3.0`）；`MAX_EVENTS=128`、`MAX_OWNERS=2`、`EVENTS_PER_OWNER=64` 不变。
- **原创规则包**：新增 `dreamav/guard/apiguard_rulepack.py`（224 条：45 block + 179 monitor；process_access 2/24、registry 6/108、process_create 37/47），`kernel_api_guard.py` 导入为 owner 0 内置系统规则；全部原创，无第三方代码或哈希库。
- **内核索引**：`Driver.c` 新增 `g_ApigTypeRuleIndex[MAX_OWNERS][3][MAX_RULES]`、`g_ApigTypeRuleCount`、`g_ApigRuleLocalIndex`；`ApigRecalcRuleCountsLocked` 在每次 SET/CLEAR 后重建；`ApigFindProcessRule/ApigFindRegistryRule/ApigFindProcessCreateRule` 只遍历当前租户当前类型的索引列表并保持本地 `rule_index` 语义；`ApigFillStatus(Owner)` 直接读取类型计数。
- **构建**：1.3.0 Release 签名构建通过（`bin/x64/Release/DreamAVApiGuardPackage/`，`.sys` SHA256 `3731586E11D7551EE0433365DAB18F18647A09A4558942DC42FBC20B57D5007D`，签名 Valid，InfVerif/Inf2Cat 无错误）；本轮未做管理员实机加载。

### 12.1 1.2.0 多租户升级摘要（2026-12-26，历史版本）

- **多租户隔离**：`Protocol.h` 新增 `DREAMAV_APIG_OWNER_INPUT`，`Version.MaxOwners=2`、`EventsPerOwner=64`，`Rules.OwnerId`、`Status.BlockOwnerMask`，事件 flags 高 8 位编码 owner；`SET_RULES/GET_RULES/CLEAR_RULES/SET_MODE/SET_ANCHOR/GET_EVENTS/CLEAR_EVENTS/GET_STATUS` 均支持按 owner 作用域，具体语义见 `docs/DREAMAV_APIGUARD_1.2_MULTI_TENANT.md`。
- **主程序直连**：新增 `dreamav/guard/kernel_api_guard.py`；`ApiDefenseManager` 新增 `kernel_guard_enabled/mode/anchor/builtin_rules/poll_interval` 策略、`start_kernel_guard/stop_kernel_guard/refresh_kernel_rules/ingest_kernel_event`；`Guard` 启停自动接线并在状态中输出 `api_defense`。主程序内置 20 条系统规则（9 条 block + 11 条 monitor；覆盖 LSASS 句柄、IFEO、UAC ms-settings/mscfile、卷影/备份/恢复环境/计划任务滥用及 LSA/Defender/Run/Services/CLSID/Winlogon 等观测面），共享 32 规则池对合作租户保留剩余 12 槽。驱动事件映射为 `NtOpenProcess/NtSetValueKey/NtCreateUserProcess` 进入现有行为链（内核注册表事件无 value_data 时由 `uac_bypass`/`persistence_abuse`/`com_hijack` 的专用分支判定），同时写 `event="kernel_api_guard_event"` 审计事件。
- **冲突保护**：旧单租户驱动（`max_owners<2`）拒绝使用；系统租户锚点被其他 PID 占用时仅报告冲突不修改；共享 32 条池满（WinError 1450）回滚仅本租户并返回 `ERR_CONFLICT/rule_capacity_exhausted`；停止时只恢复本租户（monitor/清规则/清事件/锚点 0）。
- **构建与实机验证**：驱动 Release 签名包 `.sys` SHA256 `7C9F1B7D05669B3B373A41F645CD52FB0B42CA44572EB2D8EDBE3BDF8002037B`，`.sys`/`.cat` 均 `Valid`；本机 Windows 11 10.0.26200 管理员 + testsigning 安装启动成功（1.2.0、`callback_mask=0xF`）。`tests/test_kernel_api_guard_live.py` 9 passed（含新增多租户隔离与共享池满用例）；主程序 owner 0 真实写注册表被阻断并产出审计事件、合作租户 owner 1 规则保留且不串事件。`tests/test_kernel_api_guard.py` 14 passed、`tests/test_guard_kernel_api.py` 9 passed。

# 主动防御第三方参考只读审计记录（2026-12-19）

本文件记录对 360 / 火绒主动防御相关二进制的**只读静态审计**：仅用于架构借鉴与创新方向确认，不复制任何第三方代码、规则、字符串或二进制；审计过程未动态运行第三方程序，也未修改第三方文件。

## 1. 审计对象与范围

审计使用自研临时脚本（`pefile` 解析 PE、`capstone` 反汇编），x64 按 `.pdata` 函数表全量反汇编，x86 按入口与 `call` 目标建立函数集合。共 21 个文件：

| 文件 | 来源 | 分析函数数 | 指令数 | 大小(B) |
| --- | --- | ---: | ---: | ---: |
| `ZhuDongFangYu.exe` | 360 deepscan | 855 | 57,880 | 264,096 |
| `360AntiHijack64.sys` | 360 驱动 | 150 | 16,156 | 116,544 |
| `360Box64.sys` | 360 驱动 | 485 | 51,934 | 360,664 |
| `360FsFlt.sys` | 360 文件过滤 | 949 | 101,451 | 542,984 |
| `360fsflt_win10.sys` | 360 Win10 变体 | 949 | 101,451 | 552,656 |
| `360Hvm64.sys` | 360 驱动 | 387 | 50,110 | 348,384 |
| `BAPIDRV.sys` | 360 驱动 | 382 | 52,417 | 199,432 |
| `BAPIDRV64.sys` | 360 驱动 | 211 | 30,860 | 228,616 |
| `dsark.sys` / `dsark_win10.sys` | 360 驱动 | 291 / 291 | 34,194 / 34,191 | 151,128 / 163,008 |
| `dsark64.sys` / `dsark64_win10.sys` | 360 驱动 | 237 / 237 | 29,014 / 29,018 | 179,288 / 191,216 |
| `FsWriteBack64.sys` | 360 文件过滤 | 252 | 24,123 | 167,176 |
| `qutmdrv.sys` / `qutmdrv_win10.sys` | 360 驱动 | 1,062 / 1,062 | 106,525 / 106,525 | 406,536 / 416,208 |
| `sysdiag.sys` | 360 驱动 | 1,894 | 100,732 | 561,840 |
| `hrwfpdrv.sys` | 火绒 WFP | 461 | 31,727 | 196,272 |
| `hrfwdrv.sys` | 火绒网络过滤 | 475 | 29,420 | 182,448 |
| `hrndis6.sys` | 火绒 NDIS | 56 | 5,027 | 49,840 |
| `hrdevmon.sys` | 火绒设备监控 | 132 | 5,249 | 58,032 |
| `hrelam.sys` | 火绒 ELAM | 2 | 17 | 30,720 |

> 注：两对 win10 变体与通用版本函数数相同但大小/指令地址不同；表中“分析函数数”含非导出内部函数，不代表每个函数都被逐条语义建模。

## 2. 架构观察（仅借鉴原则）

1. **R0 多驱动分工 + R3 服务编排**：360 与火绒均把文件过滤、进程/注册表回调、WFP/NDIS 网络过滤拆分到独立驱动（`360FsFlt`/`qutmdrv`/`hrwfpdrv`/`hrfwdrv`/`hrndis6` 等），由用户态主动防御服务 `ZhuDongFangYu.exe` 统一编排与下发。
2. **控制设备 ACL 与通信端口**：驱动通过受限设备/通信端口与用户态交互，并校验调用方身份；`BAPIDRV` 等存在旁路设备字符串，DreamAV 不采用旁路设备模式。
3. **声明式保护清单与多域回调**：文件 minifilter、`Ob`/`Cm`/`Ps` 回调、WFP/NDIS 与进程回调协同；自保护范围覆盖自身服务、驱动文件与注册表键（`360FsFlt`/`sysdiag` 把自身服务/驱动/注册表键纳入保护）。
4. **网络层流/注入能力**：`hrwfpdrv.sys` 导入 `FwpsFlowAssociateContext0`、`FwpsStreamInjectAsync0` 等流/传输层 API，说明商业 WFP 驱动已从“新连接裁决”延伸到“流级操作”。

## 3. DreamAV 自主原创落点

| 领域 | 借鉴的架构原则 | DreamAV 原创实现（不复制第三方代码/规则） |
| --- | --- | --- |
| 瞬时进程隔离 | R0 执行、R3 编排、优先级高于静态规则 | `DreamAVWfp 1.3.0` 内核隔离租约：内核持有生命周期、PID 退出自动撤销、TTL 惰性到期、专用租约 ID 段与事件标志 |
| 已建立连接追断 | WFP 流级上下文/流 API | `DreamAVWfp 1.4.0` 流感知隔离租约：`ALE_FLOW_ESTABLISHED` 跟踪 TCP 流，创建租约时 `FwpsFlowAbort0` 追断，`GET_FLOW_STATS` 可观测，事件 `FLOW_EVICTED` 可由 Guard 审计区分 |
| 自身服务与配置键保护 | 自保护覆盖自身服务/驱动/注册表键 | `DreamAVKernel 0.13.19` 注册表键护盾：anchor 激活期拦截非 anchor 对 `\services\dreamav*` 与 `\software\dreamav*` 的写/删/改名/ACL，计数经 `RegistryBlocked` 回报，anchor 退出自动解除 |
| 通信与自保护 | 受限控制设备、R3 编排 | 全部控制经受限设备与 DreamAV 内部通信协议 v1/ABI 2，能力位显式协商，旧驱动 fail-closed |

## 4. 合规边界

- 审计仅做静态读取与函数/导入/字符串统计，不反编译复制业务逻辑，不提取规则数据用于 DreamAV。
- DreamAV 未包含任何来自 360/火绒的代码、二进制、规则表、字符串或签名；所有实现均由自研源码构建。
- 第三方参考审计脚本与中间报告位于系统临时目录，未纳入仓库。

## 5. 2026-12-20 补充只读审计（冰盾 iDefender + 360/火绒驱动栈）

本轮在继续“先读完再写”的约束下，对上一轮未覆盖的 6 个二进制与 4 个关键参考文件做了全函数静态反汇编/导入/字符串复核；同时核实本机未安装 Deep Freeze/Faronics “冰点还原”，实际存在的是 **冰盾主动防御系统（iDefender）5.4.1.0**（`D:\Program Files\iDefender`），其内核驱动为 `iMonitor64.sys` 与 `iMonitor.sys`。仍仅做只读分析，不运行、不复制第三方实现。

### 5.1 新增对象与统计

| 文件 | 来源 | 分析函数数 | 指令数 | 导入数 | 大小(B) |
| --- | --- | ---: | ---: | ---: | ---: |
| `iMonitor64.sys` | 冰盾 iDefender | 2,004 | 103,288 | 286 | 611,416 |
| `iMonitor.sys` | 冰盾 iDefender | 1,246 | 129,797 | 290 | 465,920 |
| `360Camera64.sys` | 360 驱动 | 43 | 5,292 | 60 | — |
| `360lanprotect_x64.sys` | 360 防 ARP | 66 | 5,326 | 94 | — |
| `EfiMon.sys` | 360 EFI 监控 | 36 | 4,660 | 38 | — |
| `hrndis51.sys` | 火绒 NDIS 5.1 | 93 | 7,244 | 71 | — |

同时对既有 `sysdiag.sys`（1,894 函数 / 100,732 指令）、`hrwfpdrv.sys`（461 / 31,727）、`hrfwdrv.sys`（475 / 29,420）、`ZhuDongFangYu.exe`（855 / 57,880）的导入与事件/模块边界做了交叉复核。

### 5.2 架构级观察（只借鉴原则，不复制）

1. **冰盾单驱动多域监控**：`iMonitor64.sys` 同时导入 `FltRegisterFilter`/`FltCreateCommunicationPort`（文件微过滤）、`FwpmEngineOpen0`/`FwpmCalloutAdd0`/`FwpmFilterAdd0`/`FwpsCalloutRegister1`（WFP）、`ObRegisterCallbacks`、`PsSetCreateProcessNotifyRoutineEx`/`PsSetCreateThreadNotifyRoutine`/`PsSetLoadImageNotifyRoutine`、`CmRegisterCallbackEx` 与关机通知。其字符串/配置面可见 `enable_file_monitor`、`enable_process_monitor`、`enable_wfp_monitor`、`enable_self_protect`、`enable_self_open_protect` 等独立开关，以及进程名/路径/文件名/路径黑名单分域。
2. **冰盾事件模型与注入关注点**：事件类别覆盖 `ProcessCreate/ProcessStart/ProcessOpen`、`ThreadCreate/ThreadStart/ThreadOpen`、`DriverLoad`、`FileCreate/FilePostCreate/FileQueryOpen/FileCleanup/FileCreateSection`；相关字段/逻辑涉及 `RemoteThread`、`InjectPath`、`CurrentProcessCommandline`、`NtSetContextThread`、`NtQueueApcThread/NtQueueApcThreadEx`、`NtProtectVirtualMemory`、`NtSetInformationThread` 与 APC 地址保护。说明商业方案把“进程/线程打开 + APC/上下文 + 远程创建”作为同一注入面处理，而不是只看 `CreateRemoteThread`。
3. **冰盾网络面具备重定向/流注入能力**：`iMonitor64.sys` 导入 `FwpsRedirectHandleCreate0`、`FwpsAllocateCloneNetBufferList0`、`FwpsCloneStreamData0`、`FwpsInjectTransportReceiveAsync0`/`SendAsync1`、`FwpsStreamInjectAsync0` 等；`hrwfpdrv.sys` 同样导入流注入、流上下文、重定向句柄、可写层修改与大量内存规则特征。二者体现“WFP 新连接裁决 → 流级上下文/内容检查/可选重定向”的纵深方向。
4. **火绒分层驱动 + 安全设备 ACL**：`sysdiag.sys` 综合文件微过滤、注册表/对象/进程/线程回调、ETW 与多设备（`\Device\HR::Base`、`\Device\SysDiag::*` 等），使用 `IoCreateDeviceSecure` / `IoValidateDeviceIoControlAccess`，并把自身服务/驱动/键纳入自保护；`ZhuDongFangYu.exe` 负责 R3 RPC 编排、服务控制与 `\\.\360SelfProtection` 自保护设备交互。
5. **360 网络/外设自保护面**：`360Camera64.sys`、`360lanprotect_x64.sys`、`EfiMon.sys` 均把功能设备与自保护设备/服务键关联；`360lanprotect_x64.sys` 结合 NDIS 轻量过滤与 `fwpkclnt`。

### 5.3 本轮 DreamAV 原创落点（对应实现）

| 参考观察 | 借鉴的架构原则 | DreamAV 原创实现 |
| --- | --- | --- |
| 冰盾把进程句柄、线程句柄、APC/上下文视为同一注入面 | 远程执行防护需覆盖“进程句柄创建线程”和“线程句柄改上下文/APC”两条通路 | **DreamAVKernel 0.15.0 线程防护 2.0**：原有进程句柄剥离 `PROCESS_CREATE_THREAD (0x0002)` 保留，新增跨进程线程句柄控制写权限剥离（`TERMINATE/SUSPEND_RESUME/SET_CONTEXT/SET_INFORMATION/SET_THREAD_TOKEN/IMPERSONATE/DIRECT_IMPERSONATION/SET_LIMITED_INFORMATION`），不改变对象回调架构、不修改 EPROCESS、不追溯旧句柄；新增 `THREAD_HANDLE_GUARD` 审计标志与 `thread_handles_reduced` 统计 |
| 冰盾频率/黑名单规则与火绒 WFP 流级跟踪 | 高频外联/多目标探测应在内核热路径低开销发现，并可选择升级为临时刹车 | **DreamAVWfp 1.6.0 内核出口速度守卫**：固定 64 桶（每桶 PID 键 + 窗口计数 + 16 个目标哈希 + 可选刹车状态）、热路径零分配；支持 `monitor`（每窗口一次事件）与 `brake`（阻断触发 PID 出口连接 `cooldown` 秒，可追断既有出站 TCP 流）；跳过 PID 0..4/回环/白名单，活跃刹车桶不被新 PID 挤出；事件统一带 `VELOCITY` 标志进入 Guard 审计与场景关联 |
| 冰盾 `enable_*` 独立开关与能力探测、商业驱动多域分工 | 能力显式协商、旧驱动 fail-closed、内核状态由内核托管 | 新增 `CAP_EGRESS_GUARD (64)`、IOCTL `0x80F..0x811`；用户态客户端/后端/CLI/Guard/合作加载器网关全部按能力位探测，旧驱动返回 `unsupported_driver`，不静默降级 |
| 冰盾/火绒 WFP 流级观察与端口探测防护面 | 监听服务面的入站扫描应以来源地址聚合，在 ALE 入站热路径低开销发现并可临时刹车与追断已有流 | **DreamAVWfp 1.7.0 内核入站扫描守卫**：固定 64 个规范化来源 IP 桶（每桶 16 个本地端口、最多 8 个允许来源、IPv4-mapped IPv6 折叠）、零分配热路径；`monitor` 仅告警，`brake` 阻断该来源 `cooldown` 秒并可追断既有入站 TCP 流；跳过回环/未指定/组播/广播/允许来源，活跃刹车桶不被挤出；新增 `CAP_SWEEP_GUARD (128)`、IOCTL `0x812..0x814`、Guard 事件与场景关联、合作方网关动作与旧驱动 `unsupported_driver` |
| 横向移动前置的“单进程扫描探测”检测面 | 单进程对多主机/多端口扫描与同端口子网扫荡，需要按进程聚合去重主机/端口并在内核热路径快速裁决，且不能与已有出站速率守卫冲突 | **DreamAVWfp 1.8.0 内核出站端口扫描守卫**：固定 64 个 PID 桶（每桶 16 个去重主机、32 个去重端口、最多 16 个允许 PID、IPv4-mapped IPv6 折叠）、零分配热路径、进程退出自动清理；`HostThreshold`/`PortThreshold` 双阈值 OR；`monitor` 仅告警，`brake` 阻断该 PID `cooldown` 秒并可 epoch 安全追断其既有非回环出站 TCP 流；`CAP_PORT_SCAN_GUARD (256)`、IOCTL `0x815..0x817`、Guard `scenario.outbound_scan_chain`、合作方 `catalog_version=6` 动作与旧驱动 `unsupported_driver` |

上述实现全部为本仓库自研源码；未提取或复用第三方代码、规则数据、字符串或二进制。

## 6. 2026-12-25 补充：BootGuard 与 NDIS ARP 参考边界

- **DreamAVArp**：只读检查了火绒安装目录下的 NDIS 6.30 轻量过滤驱动 `hrndis6.sys` 及其 INF，归纳其“NDIS LWF + 独立控制设备 + INF NetService 安装”的通用架构约定；未复制任何第三方代码、规则、设备名、厂商字符串或私有常量。DreamAVArp 的 ARP 解析、双方向检测、网关/静态绑定/重复声明/非法发送方原因位、默认仅阻断网关与静态不匹配的低误报策略、事件环与 ABI 均为自有设计与实现。
- **BootGuard**：仅在 DreamAVKernel 既有磁盘过滤/IRP 拦截框架上原创实现 MBR/GPT 启动区写保护、分区表 IOCTL 与 SCSI pass-through 拦截，未引入任何第三方代码或规则常量。
- 商业产品仅作为“检测面与架构方向”的参考；所有实现、规则与协议字段均由 DreamAV 独立命名与编写。

## 7. 2026-12-26 复核：360 主动防御面与 DreamAV 对应边界

本轮按“只读观察、干净室借鉴”的原则，对 `ZhuDongFangYu.exe`、`dsark64.sys`、`qutmdrv.sys`、`360fsflt.sys` 的导入表、模块/路径字符串和能力面做了补充复核；未运行第三方程序，未复制任何代码、规则、常量、字符串或哈希库。本机未安装 Kaspersky，未联网下载其商业组件，也未提取任何第三方白/黑哈希数据。

### 7.1 观察到的设计面

1. **R3 服务编排 + 多域 R0 驱动**：`ZhuDongFangYu.exe` 中可见 Hook 启停、受保护文件清理、文件监控缓存回调、服务控制与 RPC 注册等导入/字符串；`dsark64.sys` 负责进程/注册表回调，`qutmdrv.sys` 组合文件过滤与进程/线程通知，`360fsflt.sys` 同时覆盖文件过滤、规则、例外、缓存与专项保护模块。整体是“用户态统一编排，内核按域分工”的分层结构。
2. **API/对象级行为监控面**：`qutmdrv.sys` 的导入覆盖 `NtMapViewOfSection`、`NtProtectVirtualMemory`、`NtCreateSection`、`NtAllocateVirtualMemory`、`NtQueryInformationProcess` 等远程内存/进程查询路径；`dsark64.sys` 覆盖进程打开、终止与注册表键操作；`ZhuDongFangYu.exe` 同时使用进程、线程、令牌与窗口/钩子相关接口。说明商业主动防御将“句柄访问 + 注入相关 API + 进程/线程回调”作为同一行为面，而不是只依赖单一系统回调。
3. **专项防护模块划分**：`360fsflt.sys` 的路径字符串暴露了规则、例外、文件缓存、COM 保护、RPC 阻断、MBR 写入防护与漏洞利用能力过滤等模块边界；二进制中还可观察到令牌比较、特权存在性判断与 fork/子进程消息传播等概念。这里仅借鉴“按攻击面拆分保护模块、在对象操作与系统调用层设卡”的架构思路，不读取或复用其规则数据。
4. **自保护与受保护资源清单**：第三方用户态服务与内核过滤驱动都把自身服务、驱动文件、注册表键及关键系统对象纳入保护，并通过独立控制面接收管理指令；DreamAV 只采用“受限控制设备 + 能力位协商 + 内核托管状态”的自有模式，不引入其设备名或旁路接口。

### 7.2 与 DreamAV 现有原创能力的对应

| 参考观察（架构级） | DreamAV 现有原创落点 |
| --- | --- |
| R3 编排 + R0 多域回调 | `DreamAVGuard` 统一编排；`DreamAVKernel`（进程/线程/注册表/启动区）、`DreamAVFilter`（文件）、`DreamAVWfp`（网络）、`DreamAVArp`（ARP）、`DreamAVApiGuard`（API 规则）按域拆分；全部走 DreamAV 内部通信协议 v1 / ABI 2 与受限设备 |
| 进程/线程/令牌/内存 API 行为面 | `DreamAVApiGuard` 1.3.0（224 条原创系统规则 + 合作租户 32 槽）、用户态原生 API Hook（v1.6.0，`kMaxHooks=160`，最多 111 个 Win32/ntdll/可选模块钩子，含令牌来源链、令牌特权审计、命名管道审计、破坏性操作审计、文件/磁盘/服务/注册表/网络/模块/DPAPI 扩展与父 PID 上报）、Rust `dreamav-core` 行为链检测器（22 类，含子进程行为上下文传播）；覆盖远程注入、线程劫持、进程镂空、凭据/令牌访问、特权修改、可执行内存、全局钩子、UAC 绕过、计划任务、COM 劫持、防御规避、卷影破坏、攻击工具/敏感命名管道滥用、安全/系统进程终止、可疑驱动加载/卸载、文件篡改、DLL 侧加载、规避技巧、可疑网络下载与外联与子进程二次执行链 |
| 对象操作与内核热路径设卡 | `DreamAVKernel` 线程防护 2.0、注册表键护盾；`DreamAVWfp` 内核隔离租约、流追断、出口速度守卫、入站扫描守卫、出站端口扫描守卫；`DreamAVKernel` BootGuard 启动区写保护；`DreamAVArp` 双向 ARP 检测与阻断 |
| 文件/规则/例外/缓存拆分 | DreamAV 以规则包、租户隔离、规则类型索引、事件环和合作方零内置规则网关实现同等“可配置、可观测、租户隔离”的边界，未使用第三方规则文本或常量 |
| 自我保护与受保护资源 | DreamAV 自保护进程声明、加载器自保护、受限设备 ACL、驱动/服务/注册表键护盾；主程序直连系统租户，合作加载器固定合作租户，避免与第三方扩展冲突 |

### 7.3 尚未照搬、留作后续原创方向的检测面

以下只作为后续可以独立设计的方向记录，当前未引入第三方实现或规则数据：

- **令牌操作审计（已落地两步）**：参考商业主动防御对令牌句柄与权限变更的检查思路，DreamAVApiHook 原创实现了两步审计。第一步（v1.2.0）为 `TokenId` 校验的令牌来源链：`OpenProcessToken/NtOpenProcessToken(Ex)` 记录的来源进程经 `DuplicateTokenEx/DuplicateToken` 传播，并在 `CreateProcessWithTokenW/ImpersonateLoggedOnUser/SetThreadToken` 事件中写入真实 `target_pid/target_image/remote=true`，使既有 `token_abuse` 链命中。第二步（v1.3.0）为令牌特权修改审计：`AdjustTokenPrivileges/NtAdjustPrivilegesToken` 解析 `TOKEN_PRIVILEGES` 获取高风险特权位掩码与启用计数，`SetTokenInformation/NtSetInformationToken` 携带信息类与长度；仅在来源链指向远程进程时构造事件，由合作方规则同步阻断，并由 `token_privilege_abuse` 检测器对敏感目标给出 critical 判定。未复制第三方任何代码、规则文本或私有字段。
- **RPC / 命名管道访问监控（已落地 v1.4.0）**：观察进程对高风险命名管道端点的访问和异常跨会话调用，同时避免影响普通文件与系统命名管道性能。DreamAVApiHook v1.4.0 新增 5 个钩子（`CreateFileW/A`、`CreateNamedPipeW/A`、`NtCreateFile`）：仅当路径为命名管道时构造 `pipe_open`/`pipe_create` 本地事件，统一规范化为 `\\.\pipe\<name>` 并携带 `pipe_name`；只对管道对象走 IPC，普通文件打开零额外开销。原创检测器 `named_pipe_abuse`（第 15 类）监控攻击工具管道前缀（如 `msagent_`/`meterpreter`/`cobaltstrike` 等）与可疑路径对敏感系统 RPC 管道（`lsarpc/samr/svcctl/winreg/spoolss/epmapper` 等）的访问/仿冒创建；合作方可用 `api_call_guard` 的 `pipes` 参数编写自有阻断规则。未复制第三方任何代码、规则文本或私有字段。
- **破坏性操作前置审计（已落地 v1.5.0）**：参考商业主动防御对“终止安全进程、删除安全服务注册项、加载可疑内核驱动”三类高破坏行为的监控思路，DreamAVApiHook v1.5.0 新增 11 个 Win32/ntdll 钩子（`TerminateProcess/NtTerminateProcess`、`RegDeleteValueW/A/RegDeleteKeyW/A/RegDeleteKeyExW/A/NtDeleteValueKey/NtDeleteKey`、`NtLoadDriver`），在调用原 API 前构造 `process_terminate`/`registry_delete`/`driver_load` 事件并支持合作方规则同步阻断。原创检测器 `process_termination_abuse` 与 `driver_load_abuse`（第 16、17 类）分别识别非受信主体终止安全/关键系统进程、可疑路径驱动或可疑调用方加载驱动，并扩展 `defense_tamper` 识别安全服务/LSA 保护删除；正常控制器终止与系统驱动加载作为良性对照放行。未复制第三方任何代码、规则文本或私有字段。
- **子进程行为上下文传播（已落地 v0.42.0）**：DreamAV 原创实现按 PID 索引的有界行为上下文表（256 项 LRU、TTL 600 秒）：父进程触发 `high/critical` 或 ≥85 分 finding 后记录上下文，子进程通过原生 API Hook 1.6.0 上报的显式 `ppid` 继承并按每跳 ×0.65 衰减（最低 35 分、最大深度 3），当子进程本次自身再次命中高风险行为链时输出 `behavior_context_chain`（第 18 类）二次执行链告警；无 `ppid`、父上下文过期/淘汰/超深度不触发。Python 与 Rust 双后端归一化、findings、决策与统计对等。未复制第三方任何代码、规则文本或私有字段。
- **全面 API 覆盖扩展（已落地 v1.6.0 / 0.43.0）**：原创扩展 48 个同步钩子（最多 111 个调用点 = 102 个常驻核心 + `MiniDumpWriteDump` 条件钩子 + 8 个可选模块钩子，`kMaxHooks=160`），覆盖进程/线程执行、内存节与信息类规避、服务生命周期、注册表新建/重命名/恢复、文件删除/移动/句柄信息、原始磁盘设备与破坏性 IOCTL、驱动卸载、网络下载/连接、DLL 侧加载与 DPAPI 解密；新增原创检测器 `file_tamper_abuse`、`dll_side_load_abuse`、`evasion_abuse`、`network_download_abuse`（第 19–22 类）并扩展 `defense_tamper` 与 `credential_access`。误报控制：可信 Windows 进程只读打开原始磁盘、普通程序清理 Windows Temp 文件、正常 HTTPS 下载、Windows 进程启动/停止安全服务基线、正常 System32/Program Files 模块加载均作为良性对照放行。未复制第三方任何代码、规则文本或私有字段。

上述方向若实施，必须继续遵守：只借鉴公开架构思路，所有字段、规则、名称与实现均由 DreamAV 原创编写，不复制第三方代码或私有数据。

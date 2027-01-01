# DreamAV R0 文件门控与内核驱动

> **2026-12-18（0.37.1）当前更新**：DreamAVKernel **0.13.15** 移除 `ExAllocatePool2`
> （改用 `ExAllocatePoolWithTag`，兼容 Win10 1507+），并将 self-PPL 与内核线程终止改为
> **保留 ABI 的安全桩**（返回 `STATUS_NOT_SUPPORTED 0xC00000BB`，不再修改 EPROCESS
> 私有字段/调用未公开例程）。下文 0.13.10–0.13.14 的 self-PPL `0x31/7/7` 与内核线程
> 终止真机记录均为历史行为；Guard 在 0.13.15 上把 self_ppl 标为 `supported=false`
> 并在 watchdog 中跳过。详见 [`DREAMAV_0.37.1_20261218.md`](DREAMAV_0.37.1_20261218.md)。
>
> **2027-01-01（0.18.0）补充**：DreamAVKernel 升级到 0.18.0，新增内核内存写入守卫
> （`0x833`/`0x834`，默认关闭）与扫描器 ABI 2（严格 PE 校验、deep 4×64 KiB 分块、
> 注入 API/PEB 遍历特征）。0.18.0 已完成 Release 构建与 R3 单元测试，尚未做实机加载验证；
> **2027-01-01（0.19.0）补充**：扫描器升级到 ABI 3：deep 采样改为覆盖首段/中段/末段的
> 4×64 KiB 分散分块，整块 64 KiB 扫描注入标记串，并识别非起始偏移的结构有效嵌入 PE
> （中等置信 85、不自动结束）；每区域仅附加目标地址空间一次。0.19.0 仅完成 Release 构建与
> R3 单测，尚未实机加载验证。详见 [`KERNEL_MEMORY_PROTECTION.md`](KERNEL_MEMORY_PROTECTION.md)。
> 下文 0.13.x–0.18.x 版本号为历史记录。

版本：DreamAV 0.37.1；R0 控制驱动协议版本 1、二进制版本 0.13.15（2026-12-18）
状态：R0 控制驱动、文件微过滤器、broker、WebView2 运行区、内核内存扫描器、内核线程终止、
实验性 self-only PPL 近似自保护、漏洞驱动拦截（BYOVD）和无固定上限 SHA-256 驱动哈希表已实现。
0.13.8 新增内核内存扫描/结束；0.13.9 新增线程终止（实验性，未完成真机线程探针）；
0.13.10 新增 self-only PPL 近似自保护；0.13.11 新增驱动服务 `ImagePath` 写前拦截
（0x81A/0x81B）；0.13.12 新增 SHA-256 哈希名单（0x81C，BCrypt，旧客户端 ≤1024 条）；
0.13.14 将哈希表改为分页池分块链表并新增 BEGIN/ADD/COMMIT（0x81D/0x81E/0x81F），
**无固定容量上限**。内存扫描、self-PPL、BYOVD 名称/路径拦截和 0.13.14 全量哈希拦截均已完成
真机加载验证（哈希探针见下）。2026-12-18 验证时三个驱动 **已安装且运行中**
（`onboard status` 三组件 `ready=true`）：DreamAVKernel 0.13.14 RUNNING、
DreamAVWfp 1.1.0 RUNNING、DreamAVFilter 已挂载（基础驱动能力就绪，门控/策略按 Guard 配置启用）。

## 能力与边界

DreamAVKernel 提供注册表写前策略、进程创建回调和有界事件队列。DreamAVFilter 在符合条件的用户态 `FILE_EXECUTE` PreCreate 请求上可同步向用户态 broker 请求判定，broker 调用 `ScanEngine.scan_file` 并回包。

门控默认关闭。启动 GUI broker 不会自动开启门控；必须由用户显式启用。门控请求的默认超时策略为 fail-open；fail-closed 仅在 CLI 显式传入时生效。没有 broker 时，过滤器不会获得引擎判定；过滤器断连会复位门控策略，因此不能把断连解释成已保护。

当前 WebView2 主动防御页有一个 R0 文件门控运行区：显示 broker/过滤器状态、判定计数和事件；可显式启动或停止 broker；门控开关在 broker 与过滤器连接后才可用。启动失败、门控切换失败、停止失败和停止时不能确认关门控都会显示错误。该运行区不提供恢复、临时放行或信任处置。

R0 文件门控只覆盖过滤器识别的执行打开请求，不等于覆盖脚本内容、所有映射方式或全部文件访问。驱动未加载时，GUI 状态与本地扫描能力都不能证明内核拦截已经生效。

控制驱动可按运行中的进程对象登记目标，并在显式启用后通过对象回调削减部分进程/线程句柄权限，包括部分终止、创建线程、VM 操作/读写、复制句柄和查询权限；默认名单为空、模式关闭。进程创建回调按映像规则拒绝创建；进程退出和线程创建/退出仅作有界审计，不可拒绝这些生命周期事件。系统映像加载也仅作审计。句柄回调不覆盖所有访问路径、同进程行为、全部 Token 操作，也不能对抗已取得内核执行权的恶意驱动。文件过滤器仍没有写入、删除、重命名或信息修改门控。浏览器扩展可将用户录入域名的顶层导航重定向到本地告警页，但 R0 不提供 WFP 全机网络过滤，也没有物理磁盘/MBR/GPT 保护；详细边界见 [V15_UPDATE.md](V15_UPDATE.md) 的能力说明。

## 组件

| 组件 | 职责 |
|---|---|
| `driver/DreamAVKernel/` | WDM 控制设备；注册表/进程规则、显式进程/线程句柄防护、进程退出与线程生命周期审计、有界事件队列和内核内存扫描器（`Memory.c`） |
| `driver/DreamAVKernel/Memory.c` | `ZwQueryVirtualMemory` + `KeStackAttachProcess` 有界读取私有可执行区；按创建时间校验后结束进程 |
| `dreamav/guard/kernel_memory.py` | 内核扫描后端探测、批量扫描、命中元数据、内核结束与显式 R3 回退 |
| `dreamav/guard/memory_protect.py` | 周期调度、去重、灵敏度/动作策略和状态 |
| `driver/DreamAVFilter/` | 文件事件、通信端口和可选同步执行门控 |
| `dreamav/r0/filter_client.py` | minifilter 同步通信、状态读取、原生路径映射和可取消读取 |
| `dreamav/r0/file_broker.py` | 单读者 broker、引擎判定、错误回包、审计和有界判定缓存 |
| `dreamav/gui_web/api.py` | R0 broker 启停、状态和门控 API；启动固定使用 gate-off |
| `dreamav/gui_web/webui/` | 主动防御页 R0 状态、启停、显式门控开关、事件和错误显示 |
| `driver/filter-package.ps1` | 文件微过滤器 primitive 包安装/卸载 API 绑定与 Driver Store INF 定位 |

## 0.13.11 漏洞驱动拦截（BYOVD）

- 注册表回调在 `RegNtPreSetValueKey` 处检查 `ImagePath`：名单内 basename、
  或指向 `System32\drivers` / `DriverStore` 之外的绝对路径时返回
  `STATUS_ACCESS_DENIED`。驱动加载器读不到路径，`.sys` 不会进入内核。
- 策略通过 `0x81A SET_DRIVER_POLICY` 下发（最多 64 条黑名单 + 64 条例外），
  `0x81B GET_DRIVER_POLICY` 读取计数；策略独立于全局 monitor/block 模式。
- 真机证据：`tools/guard_driver_block_probe.py`（0.13.11，管理员 + test signing）
  对照写入成功 → 开启策略后 Temp 路径被拒、名单驱动 `dbutil_2_3.sys` 被拒、
  正常 `System32\drivers` 路径与例外名单放行、`blocked_loads=3`。证据
  `evidence/guard_driver/driver_block_20261213-101007.json`。
- 边界：只覆盖服务 `ImagePath` 写入；已在内存中的驱动、被内存破坏后直接
  `NtLoadDriver` 的合法服务、以及不带服务键的内核加载不在覆盖范围；仍需
  Windows 自身的 HVCI/CI 策略兜底。

## 0.13.12 SHA-256 驱动哈希名单

- `0x81C SET_DRIVER_HASHES` 接收最多 1024 条 32 字节摘要（0.13.12 的旧通道，0.13.14 保留兼容）；
  驱动在
  `ImagePath` 写入时用 BCrypt 分块计算 `.sys` 的 SHA-256，命中即拒绝。
  哈希与文件名解耦，改名副本仍会命中。
- 在线名单：`python -m dreamav driver-blocklist update` 从
  `https://aka.ms/VulnerableDriverBlockList` 与 LOLDrivers 聚合名单并缓存到
  `data/guard/vulnerable_drivers.json`（2026-12-18 实测：微软 829 + LOLDrivers 2237，
  重叠 2，去重后 **3064 条 SHA-256**）；
  Guard 启动时加载并下发。
- 边界：哈希读取失败（文件被独占锁定、路径不可解析）时 fail-open；只覆盖
  服务 `ImagePath` 写入，不覆盖已在内存的驱动；名单需显式更新。
- 探针：`tools/driver_hash_block_probe.py`（管理员 + test signing）。
  真机结果：对照 ImagePath `ok` → 加入哈希 `denied` → 清空后 `ok`；
  在线 829 条一次下发，`hash_count=829`、`hash_blocked=1`；服务/文件清理。
  证据 `evidence/guard_driver/driver_hash_20261213-114935.json`，驱动 SHA256
  `7B4090A65216500FCBB3949262D255FB759A7C0B3670CC1E363EB1F3FCFFEE2B`。
  注意链接的是内核 `cng.lib`；`bcrypt.lib` 是用户态 DLL，误链会导致
  `sc start` 报“找不到文件”。

## 0.13.14 无固定上限哈希表与分块原子下发

- **旧限制**：0.13.12/0.13.13 的固定 1024/8192 槽方案已作废；8192 数组也不够容纳
  当前 3064 条且未来还会增长。0.13.14 将 `DREAMAV_MAX_DRIVER_HASHES` 彻底删除，
  改为**分页池分块链表**：块大小 `DREAMAV_DRIVER_HASH_BATCH=1016` 条 × 32 字节，
  按需 `ExAllocatePool2(POOL_FLAG_PAGED, ...)`，链表无固定总容量；内部仅保留
  整数溢出保护。分页池只在 PASSIVE_LEVEL 访问，符合 `ImagePath` 回调场景。
- **协议**（`driver/DreamAVKernel/Protocol.h`，`DREAMAV_DRIVER_VERSION=0x00000D0E`）：

| IOCTL | 输入 | 语义 |
|---|---|---|
| `0x81C SET_DRIVER_HASHES` | 旧批量（≤1024 条） | 兼容旧客户端；内部一次性换表 |
| `0x81D BEGIN_DRIVER_HASHES` | `{Total(仅提示), Reserved}` | 开始新暂存表；不修改活跃表/旧表继续拦截 |
| `0x81E ADD_DRIVER_HASHES` | `{Count, Reserved, Hashes[1016][32]}` | 锁外分配块并追加到暂存表；Count 可小于 1016 |
| `0x81F COMMIT_DRIVER_HASHES` | 无 | 独占锁下原子交换活跃/暂存 sentinel；旧活跃链表转入暂存并在解锁后释放 |

  `DREAMAV_DRIVER_STATUS.MAXHASHES` 语义改为 **0 = 无固定上限**（客户端
  `version()["driver_hash_unlimited"]` 要求 ≥0.13.14）。未 BEGIN、重复 COMMIT 返回
  `STATUS_INVALID_DEVICE_STATE`；失败或未提交不会破坏此前活跃名单。
- **客户端**：`R0Client.set_driver_hashes()` 校验 32 字节、去重、无容量上限；≤1024 走
  `0x81C`，>1024 走 `BEGIN → ADD(每批 1016) → COMMIT → driver_policy()` 校验。
- **构建**：Release 包 `DreamAVKernel.sys` SHA-256
  `A4B3423A5571437D65715CB170B989CB43A6F4A8103C4A2D7C09A79A24CDBEFB`；INF 标记
  `DreamAVKernel-0.13.14`、`DriverVer=12/18/2026,0.13.14.0`；链接内核 `cng.lib`
  （导入 `cng.sys`），cat 与 sys 签名 Valid。
- **真机探针**（`tools/driver_hash_block_probe.py`，管理员 + test signing，
  证据 `evidence/guard_driver/driver_hash_20261218-201636.json`）：
  - `version` 返回 `driver_version=3342 (0.13.14)`、`driver_hash_unlimited=true`；
  - 对照 ImagePath `ok` → 单条哈希 `denied` → 清空后 `ok`；
  - 在线抓取的 **3064 条** + 末尾追加探针副本 `dreamav_hash_probe.sys` 哈希 = **3065 条**
    经 BEGIN/ADD/COMMIT 下发，`hash_count=3065`、`max_hashes=0`；探针哈希在**索引
    3064（超过旧 1024 槽）**，写入 ImagePath 被拒；`hash_blocked` 由 1 增至 2；
  - 暂存原子性：在旧表 3065 条生效时重新 BEGIN 并 ADD 1 条（不 COMMIT），活跃表
    `hash_count` 仍为 3065，写探针 ImagePath 仍 `denied`；
  - 清空后写入恢复 `ok`；探针服务 `DreamAVKernelProbeHash`、临时测试键/文件全部清理。
- **真机 Guard 集成**（`evidence/guard_driver/guard_real_20261218-201751.json`）：
  `Guard.start()` 真实下发 3064 条 SHA-256 到 0.13.14 内核（`hash_count=3064`，
  `driver_block` 事件 35 条名单 / 0 条例外 / 3064 条 SHA-256），同时开启 `r0_block`、
  LSASS+自身关键进程句柄保护（`protected_processes=2`）和 self-PPL（`0x31/7/7`，
  `applied=true`）；`Guard.stop()` 后驱动策略禁用、self-PPL/进程保护归零，随后显式
  清空哈希（`hash_count=0`），无启动告警。
- **0.36.0 Guard 自保护复核**：用户态 watchdog（`Guard._verify_r0_self_protection()`，
  默认每 5s，可用 `--self-guard-interval` 调整）周期核对 self-PPL（`0x31/7/7`）、
  关键进程句柄保护（含 LSASS 重启后的新 PID）、驱动策略 `enabled/block_count/hash_count`、
  驱动阻止模式以及注册表写前规则；被外部清除/切换回 monitor 时自动重新施加并产生
  `verdict=high, reapplied=true` 事件。真机证据
  `evidence/guard_driver/self_guard_20261218-204236.json`：外部模拟清除后，下一轮恢复为
  self-PPL `0x31/7/7`、`protected_processes=2`、驱动策略 `enabled=true/block_count=35/
  hash_count=3064`、模式 `block`；`r0_self_guard.checks=2, reapplied=1`。这是用户态周期
  复核与自动恢复，不是新内核回调/不可绕过保护。
- **边界**：仍只覆盖服务 `ImagePath` 写入；文件不可读时 fail-open；链表无固定上限但
  仍受系统分页池/物理内存约束；哈希名单需显式 `driver-blocklist update`，无后台自动更新；
  仅 SHA-256 参与内核匹配（SHA-1 条目忽略）；测试签名不能用于未开启 test signing 或
  Secure Boot 的系统。

## 判定与停止行为

- 文件身份缓存键由卷设备号、文件 ID、大小和最后写入时间组成；缓存有容量上限，状态提供命中/未命中计数。
- 可信文件仍按内容 SHA256 绑定；可信命中会异步补扫，后台复扫发现威胁后撤销后续缓存放行。
- 扫描前后检查文件身份变化；无法映射路径、读取身份、计算哈希或引擎失败时作为错误回包，按当前 fail-open / 显式 fail-closed 策略处理并写入事件。
- 停止时先尝试经状态端口关闭门控，再尝试 broker 端口；随后取消同步消息读取。关门控无法确认时会保留错误提示，不把它报告成正常关闭。
- 同步读取取消、门控切换竞态、Driver Store 过滤器安装/卸载、控制驱动 INF 安装/卸载和真实端口交互均未在本轮运行验证。

线程审计可用 `DreamAV.exe r0 thread-audit-status` 和 `DreamAV.exe r0 thread-events --limit 20` 查看；进程退出事件从通用 `events` 接口读取。以上命令需要驱动设备可用，不代表回调已在当前系统注册。

## 内核内存扫描器（0.13.8）

控制驱动新增 3 个 IOCTL，全部是 `METHOD_BUFFERED`、固定大小布局：

| IOCTL | 功能 | 访问 |
|---|---|---|
| `0x813` | 读取扫描器版本、区域/命中/拒绝计数和最近扫描耗时 | `FILE_READ_DATA` |
| `0x814` | 对指定 PID 执行有界内存扫描，返回最多 16 条命中 | 读 + 写 |
| `0x815` | 按 PID（可选创建时间）结束进程，结束码 `0xE0000D01` | `FILE_WRITE_DATA` |
| `0x816` | 按 PID+TID（可选进程/线程创建时间）结束线程，结束码 `0xE0000D02` | `FILE_WRITE_DATA` |
| `0x817` | 读取调用方进程的 PPL 近似保护字节（实验性） | `FILE_READ_DATA` |
| `0x818` | 只对调用方进程写入/恢复 EPROCESS Protection/Signature 字节（实验性） | `FILE_WRITE_DATA` |
| `0x833` | 设置内核内存写入守卫模式（0.18.0：disabled/monitor/block） | `FILE_WRITE_DATA` |
| `0x834` | 读取内核内存写入守卫状态与 Observed/Reduced 计数（0.18.0） | `FILE_READ_DATA` |

0.19.0 扫描器 ABI 3：普通模式读取区首部最多 64 KiB，deep 模式对大区域最多
分块读取 4×64 KiB 并分散覆盖首段、两段等距中段与末段；整块 64 KiB 扫描注入
标记串，严格 PE 校验同时识别非起始偏移的嵌入 PE（中等置信 85、带
`embedded_pe` 标志、不自动结束）；每区域仅 `KeStackAttachProcess` 一次。
0.18.0 引入的内存写入守卫沿用：复用对象回调，在句柄创建/复制前对跨进程
`PROCESS_VM_OPERATION|PROCESS_VM_WRITE` 监控或剥离，默认关闭；不修改 SSDT，
不覆盖已打开句柄、内核写内存与 `NtMapViewOfSection`。
详见 [`KERNEL_MEMORY_PROTECTION.md`](KERNEL_MEMORY_PROTECTION.md)。

扫描只覆盖 `MEM_COMMIT` + `MEM_PRIVATE` + 可执行保护的区域（可选 RWX mapped），
单区读取首部最多 64 KiB，单进程总读取最多 16 MiB、最多 8192 个区域。
扫描器使用 `ZwQueryVirtualMemory` 枚举、`KeStackAttachProcess` + `ProbeForRead`
在目标地址空间读取，并用 `SEH` 处理扫描过程中的取消映射；不会在 DPC/高 IRQL 执行。
结束进程前用 `PsGetProcessCreateTimeQuadPart` 校验调用方传入的创建时间，拒绝 PID 复用。
设备 DACL 仍只给管理员写权限；非管理员只能读状态，扫描会显式回退 R3，不会冒充内核保护。
详见 [`KERNEL_MEMORY_PROTECTION.md`](KERNEL_MEMORY_PROTECTION.md)。

## 构建与测试机安装

只在可回滚的隔离测试机上操作。驱动未签名，正式系统不应加载开发包。本轮 Release 构建使用独立输出目录；只有显式安装命令才操作系统，驱动服务默认 demand-start。驱动未签名前不能加载，下面是供隔离测试机使用的命令：

```powershell
.\driver\build.ps1 -Configuration Release -OutputRoot 'E:\DreamAV-R0-build'
.\driver\build-filter.ps1 -Configuration Release -OutputRoot 'E:\DreamAV-R0-build'
.\driver\install-test.ps1 -Configuration Release -OutputRoot 'E:\DreamAV-R0-build' -Sign -TrustTestCertificate
.\driver\install-filter-test.ps1 -Configuration Release -OutputRoot 'E:\DreamAV-R0-build' -Sign -TrustTestCertificate
```

安装脚本需要管理员 PowerShell；如需切换 test signing，必须显式使用 `-EnableTestSigning`，按提示重启后再安装。Secure Boot 可能阻止测试签名驱动。过滤器安装脚本通过 `DiInstallDriver` 将架构装饰的 primitive INF 包放入 Driver Store，默认不加载；控制驱动安装脚本直接执行无 PnP 服务的 `DefaultInstall.NTamd64` INF 节并设为 demand-start，不使用 Driver Store。只有明确要在测试机挂载过滤器时才追加 `-Load`。卸载时控制驱动必须提供与安装镜像哈希一致的配置包，Debug 包使用 `-Configuration Debug`。

```powershell
fltmc filters
python -m dreamav.r0 filter-probe
python -m dreamav.r0 file-broker --duration 10
python -m dreamav.r0 file-broker --gate --duration 10
.\driver\uninstall.ps1
```

在 `file-broker --gate` 前先验证过滤器端口、无害文件和停止路径；恶意、超时、broker 断连和 fail-closed 应在可恢复的隔离环境分别验证。卸载脚本先检查过滤器 altitude、查询 `fltmc filters`、卸载已挂载实例，再以服务镜像定位已发布 INF 并调用 `DiUninstallDriver`。需要重启时脚本会提示。

## 验证记录

- 历史用户态记录：`tests/test_r0_file_broker.py` 7 项通过（引擎扫描/信任元数据/去重、门控 allow/block/error、
  suspicious 策略、决策缓存、可信哈希快速放行、`--deny-all` 只拒绝指定目标）；
  当时全量 pytest 244 passed。本轮没有运行测试。
- 隔离 Release 输出位于 `E:\DreamAV-R0-build`。`DreamAVKernel.sys` Native 子系统与完整性标志检查通过，SHA256 `52EFF2EC887C45459C4EA144F0DFB54DE57C957378248AF155AFC8A9707C3FD2`；控制 INF 经 InfVerif `/h` 与 Inf2Cat 通过。`DreamAVFilter.sys` Native 子系统检查通过，SHA256 `B4C298B939A7189090ADE1ECCD99D5B9F992E108821CEAC212341B59DFC1C4FD`；过滤器 INF 经 InfVerif `/w` 与 Inf2Cat 通过。两份 SYS 均未签名；没有执行驱动安装、启动、加载或运行验证。
- 用户态测试使用假引擎和假过滤器客户端，**没有加载驱动/过滤器**，不能证明内核路径。
- 真机加载、真实事件/扫描/阻止、门控超时/断连、死锁/蓝屏、Driver Verifier、性能、签名和重启后的安装卸载状态均未验证。
- 2026-12-12 更新：已在用户授权管理员 UAC 下完成一次控制驱动 0.13.7 与过滤器 v9 的
  安装/启动/状态查询/停止/删除验证；LSASS 句柄保护登记后 `protected_processes=1`，
  清除后 0；过滤器 `gate_enabled=0` 未做实际阻止。仍未做真实事件/阻止、门控超时/断连、
  死锁/蓝屏、Driver Verifier、性能和重启后状态；详见
  [`ELEVATED_VALIDATION_20261212.md`](ELEVATED_VALIDATION_20261212.md)。
- 2026-12-12 23:26 控制驱动 0.13.8 内核内存扫描验证：SHA256
  `8B788B0778ECE9661F8B653825848F322CE376C6EFF3BE69445FA2ECE00C567E`；临时服务
  `DreamAVKernelTest` 启动 RUNNING，跨进程扫描命中 8 KiB RWX 私有 MZ/PE（high 95），
  错误创建时间返回 `0xC0000225` 且未结束，正确创建时间结束成功；服务停止/删除。
  未做 Driver Verifier/soak/HVCI/PPL；证据见
  `evidence/kernel_memory_validation/kernel_memory_final_probe.json`。
- 2026-12-12 23:50 控制驱动 0.13.9 加载验证（内存部分通过）：SHA256
  `5B301B183B9E9677DDC939AD0C8C5134D8E0C2046853EBA157FB1F931958D777`；
  内存探针 `ok=true`，`thread_terminate=true`。线程终止 IOCTL 的独立探针因 UAC
  取消未执行；私有函数解析已用本机 `ntoskrnl.exe` 离线核对，**不能算真机验证**。
  线程探针：`tools/thread_terminate_probe.py`；要完成验收需重新加载驱动并运行
  `kernel_memory_load_test.ps1 -ThreadProbe`。
- 2026-12-12 23:57 控制驱动 0.13.10 self-only PPL 验证：SHA256
  `2CDADAF7536F97625A523022ED86B8DFAB3629346E624BEEC4B38705873E6484`；
  `self_ppl_probe_final.json` 返回 `ok=true`，启用后 `Protection=0x31`、
  `SignatureLevel=7/7`，非 PPL 辅助进程 `OpenProcess(PROCESS_TERMINATE)` 得到
  `WinError=5`；关闭后恢复 `0x00/0/0`；服务已删除，无蓝屏。
  这是 PPLcontrol 式近似自保护，不是 Microsoft PPL/ELAM；未做 PatchGuard/HVCI/
  Driver Verifier 压力验证，也未开放任意 PID。

## 尚未实现

- 注册表键创建前的精细阻止、注册表数据内容匹配、驱动自保护/PPL。
- 正式 Microsoft 驱动签名/WHQL 与发布验证。
- 内核常驻周期扫描线程（当前由 R3 调度；R3 不读目标内存）。
- 对 PPL/受保护进程的内存扫描与结束（当前会被拒绝）。
- R0 门控误报恢复、临时放行和 GUI 信任处置。
- 对所有脚本宿主、内存映射和文件访问方式的统一执行前覆盖。

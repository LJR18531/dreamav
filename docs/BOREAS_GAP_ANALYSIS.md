# Boreas 能力清单 × DreamAV 差距矩阵与技术路线

> 2026-12-12。以用户提供的 Boreas AntiVirus System 功能清单为基线；本文只做能力映射和工程路线，不代表 Boreas 的实现方式，也不代表 DreamAV 已具备这些能力。
>
> 结论先说：DreamAV 现在不是“缺几个函数”，而是缺 **进程/线程/映像句柄策略、注册表全量策略、全局文件过滤、磁盘类过滤、受保护进程（PPL/ETW-TI）** 这几层。部分项目在文档化 Windows 回调下**无法做到创建前拦截**，必须如实标注，不能用“能审计”冒充“能阻断”。
>
> 2026-12-12 补充：0.13.10 已加入 self-only PPL 近似自保护（0x817/0x818，默认关闭、
> 管理员确认、只作用于调用方进程），真机验证通过；但它不是 Microsoft PPL/ELAM。
> 2026-12-13 补充：该自保护进程可实验性订阅 ETW-TI；打开每进程 VmLogging 后
> 实测捕获 1,437 条跨进程读/写 TI 事件，Guard 新增可选 ETW-TI 行为源
> （跨进程分配/写内存/APC/线程上下文告警，60 条/分钟限流）。0.32.0 又加入
> 多步行为关联：远程分配+写入=注入准备、再加 APC/线程上下文=注入执行链、
> LSASS 访问=凭据窃取、父子链+高信号命令行=组合攻击链；受控探针已真机命中
> `corr.injection_stage`。这仍不是官方 PPL/ELAM 授权，只做异步检测，不提供
> 内核阻断。0.13.9 的内核线程终止已构建，但独立线程探针尚未执行。PPL 实现
> 方式见 [`PPL_KSWORD_RESEARCH.md`](PPL_KSWORD_RESEARCH.md)。

## 1. 当前 DreamAV 内核面

| 组件 | 现有能力 | 运行时状态 |
|---|---|---|
| `DreamAVKernel`（0.13.8） | 进程创建前 veto、进程退出审计、线程创建/退出审计、映像加载审计、进程/线程句柄权限削减（opt-in）、注册表保护键的写/删/改/恢复拦截、内核内存扫描与结束进程 | 测试签名；本轮临时加载验证后已卸载，未常驻 |
| `DreamAVFilter` | minifilter：可选同步执行门控；用户选择的“受保护目录”内写/新建/删除/改名/元数据修改阻断 | 源码/测试包存在；未常驻加载 |
| `DreamAVGuard` | 旧的独立策略过滤器，主要保护 `DreamAVGuard` 自身目录/注册表/进程；不是全量 EDR | 构建产物存在；未加载 |
| `DreamAVWfp` | WFP 网络 callout，不属于本清单 | 独立验证过，非本清单范围 |

Boreas 把能力拆成 `pt-proc.sys` / `pt-mem.sys` / `pt-reg.sys` / `pt-disk.sys` / `pt-lead`。DreamAV 目前是“一个控制驱动 + 一个文件过滤器”的混合体；要做同等能力，建议**按功能拆驱动、共享一个策略/遥测服务**，而不是继续把全部逻辑塞进 `DreamAVKernel`。

## 2. 差距矩阵

状态：✅ 已有；🟡 部分/有限范围；❌ 未实现；⛔ 按当前签名/权限不可行或不建议。

### 2.1 Process（pt-proc）

| Boreas 项 | DreamAV 当前 | 技术路线与关键限制 | 状态 |
|---|---|---|---|
| 进程创建/退出拦截 | `PsSetCreateProcessNotifyRoutineEx` 创建前可 `CreationStatus=STATUS_ACCESS_DENIED`；退出只审计 | 创建前阻断可做；退出本身没有“拒绝退出”的文档化回调，只能审计/句柄保护/结束 | 🟡 |
| 线程创建/退出拦截 | `PsSetCreateThreadNotifyRoutine` 只审计，不阻断 | 文档化线程通知 **没有创建前 veto 字段**；只能创建后挂起/终止，或走 ETW-TI/虚拟化。不能宣称“创建前拦截” | ❌（审计已有） |
| 映像文件加载拦截 | `PsSetLoadImageNotifyRoutine` 只审计 | 映像通知没有 veto；要阻断需 minifilter 在 `FILE_EXECUTE` 打开时拒绝，且不能覆盖所有映射/内核路径 | 🟡 |
| 获取进程句柄时拦截 | `ObRegisterCallbacks` 对 opt-in 保护进程削减 `VM_READ/VM_WRITE/TERMINATE/CREATE_THREAD` 等权限；0.13.10 另有 self-only 实验性 PPL 近似自保护 | Ob 回调只能削减 access mask，不能直接拒绝句柄创建；保护名单默认空；同进程/内核路径不覆盖；PPL 近似字节可被内核驱动改回，不是官方 PPL/ELAM | 🟡 |
| 内核结束进程 | 已有 `DREAMAV_IOCTL_TERMINATE_PROCESS`（0x815），创建时间防 PID 复用 | 已真机验证；仍需服务/签名/权限模型 | ✅ |
| 内核结束线程 | DreamAV 0.13.9 已新增 `0x816 TERMINATE_THREAD`：校验 PID/TID/进程创建时间/线程创建时间/归属，调用私有 `PspTerminateThreadByPointer`（从 `PsTerminateSystemThread` 指令形态解析并做映像验证，失败返回不支持） | 代码已构建（0.13.9）；线程探针尚未真机执行，不能算已验证；私有 ABI 版本相关，需 Driver Verifier/VM 测试 | 🟡 |
| 命令执行拦截（嵌套/加密命令） | R3 进程 watcher + 命令规则；内核进程回调当前不读 `CreateInfo->CommandLine` | 直接命令行可在进程创建前读取 `CreateInfo->CommandLine` 并按策略 veto；嵌套子进程会各自触发，但**任意加密/编码脚本不能在内核通用解密**。要接近 Boreas 需要 AMSI/脚本宿主钩子/ETW-TI，且仍有宿主内执行盲区 | 🟡（直接命令）/❌（加密保证） |

### 2.2 Memory（pt-mem）

| Boreas 项 | DreamAV 当前 | 技术路线与关键限制 | 状态 |
|---|---|---|---|
| 跨进程打开内存拦截 | 进程句柄 Ob 回调可削 `VM_READ/VM_OPERATION/VM_WRITE`，仅 opt-in 保护进程 | 只能削减权限，不是通用“禁止打开内存”；已有句柄、内核路径、PPL 进程不受控 | 🟡 |
| 跨进程加载拦截 | 无注入/APC/映射的通用阻断；映像加载只审计；ETW-TI 可选源可告警远程分配/写内存/APC/线程上下文 | 需组合 Ob（`VM_WRITE`/`CREATE_THREAD`）、minifilter、ETW-TI；APC/线程池/驱动注入无法全覆盖。TI 是异步告警，不是阻断；不能承诺“所有跨进程加载” | 🟡/❌ |
| 窃取权限 Token | 无 | Token 对象不在 `ObRegisterCallbacks` 的 process/thread 对象范围内；实验性 ETW-TI 可看到跨进程读内存（凭据窃取线索），但看不到 Token 对象本身，也没有官方 PPL 信任链；内核 hook 不建议、不可持续 | ❌/⛔ |

### 2.3 Registry（pt-reg）

| Boreas 项 | DreamAV 当前 | 技术路线与关键限制 | 状态 |
|---|---|---|---|
| 项增删改查拦截 | 保护键的 `SetValue/DeleteValue/DeleteKey/Rename/SetSecurity/Restore` 可拦截；`PreCreateKey` 未拦，查询未拦 | 加 `RegNtPreCreateKeyEx` 可拦新建；查询（Query/Enumerate）全拦会严重破坏系统兼容性，应只对明确保护范围做只读审计/拒绝 | 🟡 |
| 键增删改查拦截 | 同上；重命名/删除/安全描述符已有 | 需要“键对象 → 路径”缓存和对象 ID 释放；注意回调 IRQL/死锁 | 🟡 |
| 值增删改查拦截 | `SetValue/DeleteValue` 已有；值查询未拦 | 值写入前可检查数据；查询拦截风险高，默认不建议 | 🟡 |
| 载入注册表拦截 | `RegNtPreRestoreKey` 已有；`RegNtPreLoadKey/UnLoadKey` 未注册 | 增加 `PreLoadKey/PreUnLoadKey`；hive 文件写入仍需磁盘过滤器配合 | 🟡 |
| 延迟任务拦截（惰性写入/刷新） | 无 | Windows 没有公开“lazy flush”回调；`CmRegisterCallbackEx` 只在 SetValue/事务等路径触发。只能拦 SetValue + hive 文件写入/事务，不能保证捕获所有内核延迟刷新 | ❌ |

### 2.4 Disk（pt-disk）

| Boreas 项 | DreamAV 当前 | 技术路线与关键限制 | 状态 |
|---|---|---|---|
| 文件写入拦截 | `DreamAVFilter` 只对用户选定的受保护目录阻断写/改，不是全局写拦截 | 扩展 minifilter 策略到目录/进程/扩展名/信誉范围；注意 paging I/O、fast I/O、网络共享、直接卷写 | 🟡 |
| 文件新建拦截 | 受保护目录内 `IRP_MJ_CREATE` + mutation access 可拦 | 全局新建拦截误伤极大；需白名单/学习模式 | 🟡 |
| 文件删除拦截 | 受保护目录内 `IRP_MJ_SET_INFORMATION`（Disposition/Rename）可拦 | 覆盖 delete-on-close、rename、link、POSIX 语义；不能只拦 `DeleteFile` | 🟡 |
| 文件修改信息拦截 | 受保护目录内 Basic/Allocation/EOF/ValidData/Rename/Link 等 | 还需 `IRP_MJ_SET_SECURITY` 等；策略范围要扩大 | 🟡 |
| 反勒索系统 | R3 诱饵告警 + 受保护目录阻断；无内核级熵/事务/批量改写检测 | 需要 minifilter 事务/诱饵/扩展名/熵/进程信誉组合，且必须可回滚；不能只靠“扩展名黑名单” | 🟡/❌ |

### 2.5 Lead（pt-lead）

| Boreas 项 | DreamAV 当前 | 技术路线与关键限制 | 状态 |
|---|---|---|---|
| 物理磁盘打开拦截 | 无 | 需磁盘类过滤/下层过滤驱动（不是 minifilter），控制 `\Device\Harddisk*` 打开；对系统/备份软件影响大，必须白名单 | ❌ |
| 物理磁盘写入拦截 | 无 | 同上；要防 MBR/GPT/分区表/原始扇区写；需要 VM/快照测试 | ❌ |
| MBR/GPT 表备份 | 无 | 可做只读快照 + 哈希校验 + 恢复流程；绝不能默认写回；需处理 4K 扇区、GPT 备份头、动态磁盘 | ❌ |
| 内核级删文件 | 无通用实现 | `ZwDeleteFile`/`FltDeleteFile` 需严格路径/句柄校验；误删不可逆，建议只在隔离/用户确认路径使用 | ❌ |
| 内核级物理磁盘内存覆写 | 无 | **不建议默认实现**：对物理磁盘/分区表的覆写是不可逆破坏性操作，恶意利用风险高；如必须，限定为隔离区/取证工具的显式、双确认、可恢复流程 | ⛔ |

## 3. 硬性技术边界

1. **线程创建前阻断**：`PsSetCreateThreadNotifyRoutine` 没有 veto；`PsSetCreateThreadNotifyRoutineEx` 也只有通知类型，不提供创建前拒绝。Boreas 若声称“线程创建时拦截”，需要确认它指的是创建后立即挂起/终止，或使用了未文档化/虚拟化路径。
2. **映像加载前阻断**：`PsSetLoadImageNotifyRoutine(Ex)` 是通知，不是 veto。正确位置是文件系统执行打开门控，但仍不覆盖所有映射路径。
3. **Token 窃取**：标准 Ob 回调不覆盖 Token 对象；官方方案是 ETW-TI + PPL/ELAM，需要 Microsoft 反恶意软件签名，测试签名不能获得。本仓库的 PPL-like patch + ETW-TI 能观测跨进程读内存等线索，但看不到 Token 对象本身，也不能对标官方信任链。
4. **加密/编码命令**：内核只能看到命令行字符串，不能通用解密任意脚本。AMSI 只覆盖支持的脚本宿主；实验性 ETW-TI 只能看到执行后的内存/线程行为，不能还原明文。必须定义覆盖边界。
5. **注册表 lazy flush**：没有公开回调；只能拦写入路径 + hive 文件写，不能承诺捕获所有延迟刷新。
6. **物理磁盘覆写**：这是破坏性原语，不能作为普通 AV 功能默认开放；必须有隔离环境、双确认、快照/回滚和审计。
7. **五个内核驱动**：攻击面、蓝屏风险、签名/HVCI 兼容、Driver Verifier、升级回滚成本都会成倍增加。先做策略服务和测试基础设施，再拆驱动。

## 4. 建议路线

### P0：策略/服务/测试底座

- 统一用户态策略服务（SYSTEM 权限）和安全 IPC；GUI 不直接对每个驱动发裸 IOCTL。
- 统一事件/遥测 schema、策略版本、白名单、回滚/熔断。
- 测试：VM 快照、WinDbg/崩溃转储、Driver Verifier、HVCI、压力/并发/IRQL 检查。
- 先不新增物理盘写能力。

### P1：pt-proc 可交付子集

- 内核结束线程 IOCTL（带 PID/创建时间/线程 ID 校验）。
- 进程创建前读取 `CreateInfo->CommandLine`，支持直接命令行规则；明确“加密/嵌套不保证”。
- 映像加载审计 + minifilter 执行打开门控（复用现有 `DreamAVFilter`）。
- 句柄保护策略化（进程/线程 access mask 削减），默认空名单。
- 线程创建/退出只做审计；明确不提供创建前 veto。
- 验收：Driver Verifier 无告警；阻断/放行/回滚；不蓝屏。

### P2：pt-mem

- 复用 Ob 回调做保护进程的 `VM_READ/VM_WRITE/CREATE_THREAD` 权限削减。
- 增加内核结束线程/进程策略；内存扫描保持现有 0.13.8 后端。
- Token 窃取：ETW-TI 可行性已验证（sidecar 捕获真实 TI 事件）；继续扩展跨进程内存/线程规则，但明确没有官方 PPL 就不承诺阻断，不用内核 hook 冒充。
- ETW-TI 行为源：默认随 Guard 自动尝试（需 DreamAVKernel）；只告警、不做异步处置，避免误杀。
- 不做“所有跨进程内存打开一律阻断”。

### P3：pt-reg

- 扩展 `RegNtPreCreateKeyEx`、`PreLoadKey/UnLoadKey`；查询操作默认只审计，不做全局拒绝。
- 事务/回滚、白名单、键对象缓存、IRQL/死锁测试。
- 惰性刷新只做“SetValue + hive 文件写”的近似，不宣称全覆盖。

### P4：pt-disk / 反勒索

- 把 `DreamAVFilter` 从“单受保护目录”扩展为策略范围（目录/进程/扩展名/信誉）。
- 覆盖写、新建、删除、改名、元数据、`FILE_DELETE_ON_CLOSE`、网络共享/直接卷访问。
- 反勒索：事务/诱饵/熵/批量改写/进程信誉组合；默认告警/可回滚，自动阻断需白名单。
- 必须做 paging/fast I/O/重入/死锁测试。

### P5：pt-lead / 物理盘

- 独立磁盘类过滤/下层过滤，控制物理盘打开/写；先只读审计，再白名单写阻断。
- MBR/GPT 只读备份 + 哈希 + 恢复演练；不默认写回。
- 内核删文件只用于隔离/用户确认路径。
- 物理磁盘内存覆写：建议不实现；若做，限定隔离/取证模式，双确认+快照。

### P6：生产化

- Microsoft 签名/WHQL；官方 PPL/ELAM 需要微软反恶意软件资质；ETW-TI 官方访问也需要 PPL。实验性 PPL-like + self-PPL sidecar 不能替代这条生产化路径。
- 兼容 HVCI、Secure Boot、VBS、Windows 更新；驱动升级/回滚/崩溃恢复。
- 第三方评测/真实恶意样本检出率/误报率；不能只靠功能清单。

## 5. 建议先做哪一个

按“收益/风险/可验证性”排序，建议先做 **P1 的 pt-proc 子集**：

1. 内核结束线程；
2. 进程创建前命令行规则（直接命令）；
3. 映像加载审计 + 执行打开门控；
4. 句柄保护策略化。

这四项能复用现有 `DreamAVKernel` / `DreamAVFilter`，可在 VM 中做阻断/放行/回滚验证；不涉及物理盘覆写和 Token 窃取的高风险/高门槛。

不建议第一项就做 pt-lead 或物理盘覆写：验证成本高、误操作不可逆，而且没有 Microsoft 签名/PPL 时也无法达到 Boreas 声称的完整防护级别。

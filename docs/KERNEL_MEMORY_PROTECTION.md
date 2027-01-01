# 内核内存保护（DreamAVKernel 0.19.0 + Guard 0.20.0 内存增强）

版本：DreamAVKernel 0.19.0（2027-01-01），Scanner ABI 3，控制码 `0x813`–`0x818`、
`0x833`/`0x834`。第 4 节保留 0.13.8（Scanner ABI 1）的历史加载验证记录。
0.19.0 的改动已完成 Release 构建与 R3 单元测试，但本轮尚未在管理员会话中
加载新驱动做实机验证；加载前请按第 5 节在隔离测试机执行。

Guard 0.20.0（2027-01-01）在驱动扫描结果之上增加 R3 元数据关联与事件驱动
快速扫描，不改变驱动二进制、IOCTL 或协议版本：用于覆盖「PE 头被清零后」
的反射加载/手工映射载荷，并缩短新进程的扫描窗口。详见第 1.1 节。

状态：驱动默认只读扫描，内核内存写入守卫为显式选择加入（默认关闭）。
它不是 PPL/ELAM 反恶意软件组件，也不是 WHQL 驱动。

## 1. 它做什么

「病毒防御 · 内存防护」的默认后端改为 DreamAVKernel 内核扫描：

- 驱动用内核句柄打开目标进程，`ZwQueryVirtualMemory` 枚举虚拟内存区；
- 只检查 `MEM_COMMIT` + `MEM_PRIVATE` + 可执行保护（可选 RWX mapped）的区域；
- 通过 `KeStackAttachProcess` 在目标地址空间读取，SEH 处理取消映射竞态；
- 普通模式读取区首部最多 64 KiB；Scanner ABI 3 的 deep 模式对大区域按
  64 KiB 分块分散读取最多 4 块（首段、两段等距中段与末段，单区仍为
  4×64 KiB，受单进程总读取 16 MiB 限制），因此不再只覆盖区首部 256 KiB，
  追加在区域尾部的载荷也能被采样到；非 deep 模式保持只读区首部；
- 每处理一个区域只执行一次 `KeStackAttachProcess` / `KeUnstackDetachProcess`，
  同一区域多个 64 KiB 分块在已附加的地址空间内读取，减少重复附加/卸载开销；
- 严格校验 PE 头结构（MZ/e_lfanew/PE 签名、machine、节数量、可选头大小与
  magic、SizeOfImage、NumberOfRvaAndSizes、节表 RVAs）。只有结构有效的
  MZ/PE 为高置信（95），仅 MZ 无有效 PE 头降为中等置信（60），不会触发自动结束；
- deep 模式扫描整块 64 KiB（不再只扫首部 8 KiB）的 shellcode/注入 API 标记串，
  使用首字节索引单遍过滤控制开销；把 Ex/Nt/Zw 变体视为同一族避免一个字符串
  重复计数。此外在非起始偏移查找结构有效的嵌入 MZ/PE（每块最多验证 256 个
  `MZ` 候选，严格 PE 校验以防误报），命中给出中等置信（85）与
  `embedded_pe` / `DREAMAV_MEMORY_FINDING_FLAG_EMBEDDED_PE` 标志，
  不触发自动结束，只进入记录/告警路径；
- deep 模式还检测 x64/x86 PEB 遍历指令特征（低置信 35）、NOP/INT3 sled（25）
  与高字节多样性 RWX（20）；命中结果带 `deep_chunk` 标志说明来自后续分块；
- 自动处置由驱动 `ZwTerminateProcess` 结束进程，结束码
  `0xE0000D01`（`DREAMAV_EXIT_MEMORY_BLOCKED`）；
- 结束前按创建时间（FILETIME）校验 PID，拒绝 PID 复用；
- 每次扫描有界：最多 8192 个区域、单块 64 KiB、单进程总读取 16 MiB、
  最多返回 16 条命中，超出置 truncated/partial 标志。

R3 不调用 `ReadProcessMemory` 读取目标内存；内存枚举、扫描读取和结束进程仍在 R0。
Guard 0.20.0 起，R3 会额外调用 `OpenProcess`/`VirtualQueryEx` 读取**内存区属性**
并调用 `OpenThread`/`NtQueryInformationThread` 查询**线程起始地址**，用于无头
手工映射关联（不读取目标内存内容）。周期调度与事件快速扫描仍有检测窗口，
不能承诺在第一次执行前拦截。

### 1.1 Guard 0.20.0：无头手工映射与事件驱动快速扫描

- **线程起始地址关联**（`dreamav/guard/unbacked_threads.py`）：
  - 枚举存活线程，查询每个线程的 Win32 起始地址，再用 `VirtualQueryEx` 定位所在区；
  - 线程起始地址落在 `MEM_PRIVATE` 可执行区：区域 ≥64 KiB 且保护为 `X/RX/RWX`
    时判为**高置信（92）**，按内存处置策略（自动/询问/仅记录）处理；较小的私有可执行区
    为中等置信（76），只记录；
  - 线程起始地址落在 `MEM_MAPPED + RWX` 区：中等置信（74），只记录；
  - 普通 `MEM_IMAGE`（DLL/EXE 映像）、非可执行区、`PAGE_GUARD`/`PAGE_NOACCESS`
    不产生命中；默认周期扫描仍跳过浏览器/CLR/Node/Python 等 JIT 宿主；
  - 该信号不依赖 MZ/PE 头：加载器在 5 秒回调里把 `SizeOfHeaders` 清零后，
    只要仍有线程在该私有可执行区上运行（vshell/反射加载常见形态），仍可命中；
  - 为避免周期性全量开销，候选进程按 `PID+创建时间+线程数` 缓存 300 秒；
    新线程出现即改变键并重新检查，新进程不命中缓存。
- **候选过滤**：内核路径只对驱动返回 `private_executable_regions>0` 的进程做关联；
  R3 回退路径先用 `VirtualQueryEx` 过滤出有私有可执行区的进程（正结果缓存 300 秒、
  负结果缓存 10 秒），避免对数千个普通线程反复调用 `OpenThread`。
- **事件驱动新进程快速扫描**（`MemoryProtectionMonitor`）：
  - 内存防护启用后，除周期扫描线程外另起轻量线程，每 0.5 秒对比一次 PID 快照；
  - 发现新进程后以 `target_pids=[...]`、`deep=True` 提交通道，立即做深度扫描；
  - 目标是抢在延迟抹头（例如 5 秒 `CreateTimerQueueTimer` 回调）之前捕获 MZ/PE 头；
  - 即使错过了抹头前的窗口，随后的无头线程关联仍保留第二条检测线；
  - 状态新增 `event_driven`、`fast_scans`、`event_thread`、`unbacked_threads`、
    `thread_probe` 字段，便于 UI/接口确认快速通道是否工作。
- **实测**：本机用无害夹具（私有 `VirtualAlloc` 128 KiB → 清零首页 → `PAGE_EXECUTE_READ`
  → 在 `base+0x1000` 创建死循环线程）验证：正式扫描入口识别为
  `unbacked private executable thread start`，高置信 92、实际区域 126,976 字节；
  本机常规进程全量元数据探测无命中。该夹具不是恶意样本，不等同于 vshell 实机测试。

### 内核内存写入守卫（0.18.0 引入，0.19.0 沿用，默认关闭）

- 复用既有进程/线程 `ObRegisterCallbacks`，不修改 SSDT，不挂接系统服务表；
- 模式：`disabled`（默认）/ `monitor` / `block`；
- 对跨进程的**进程句柄**创建/复制，检查 `PROCESS_VM_OPERATION (0x0008)` 与
  `PROCESS_VM_WRITE (0x0020)`；
  - `monitor`：累计 `Observed` 并写入句柄审计环（标志 `0x10 MEMORY_GUARD`），
    不改变权限；
  - `block`：在句柄创建/复制前剥离这两个权限位，累计 `Reduced` 并写入
    `0x20 MEMORY_GUARD_BLOCKED`；可阻断 `VirtualAllocEx`/`WriteProcessMemory`/
    远程线程/APC 等依赖跨进程写权限的常规注入路径；
- 目标为调用方自身进程、内核句柄、已打开的旧句柄不受影响；受保护进程/线程
  既有剥离逻辑优先执行，守卫只处理剩余权限；
- 阻止模式可能影响调试器、远程注入类运维/自动化工具、无障碍/输入法等合法
  跨进程写内存场景，因此默认关闭，GUI 保存为 `block` 时要求二次确认；
- 仍非完整覆盖：不拦截 `NtCreateSection`/`NtMapViewOfSection` 等方式写入、
  不拦截内核驱动写内存，也不能追溯开启前的句柄。

R3 侧 `dreamav/guard/kernel_memory.py` 默认不再跳过 `lsass.exe`/`winlogon.exe`
等关键用户态系统进程（仅跳过纯内核伪进程与 JIT 宿主；`include_system=True`
时全量尝试，PPL/受保护进程由内核对拒绝计数）；内存监控去重键加入进程
`create_time`，避免 PID 复用抑制新进程命中。

## 2. 协议（与 `dreamav/r0/client.py` 同步）

| IOCTL | 功能 | 访问 |
|---|---|---|
| `0x813` `GET_MEMORY_STATUS` | 扫描器版本、区域/命中/拒绝计数、最近扫描耗时 | 读 |
| `0x814` `SCAN_MEMORY` | 对一个 PID 执行有界扫描，返回固定大小命中数组 | 读写 |
| `0x815` `TERMINATE_PROCESS` | 可选创建时间校验后结束进程 | 写 |
| `0x816` `TERMINATE_THREAD` | 0.13.9 新增；按 PID+TID/创建时间结束线程，实验性 | 写 |
| `0x817/0x818` `GET/SET_SELF_PROTECTION` | 0.13.10 新增；仅调用方进程的实验性 PPL 近似自保护 | 读 / 写 |

| `0x828/0x829` | `SET/GET_THREAD_GUARD` | 0.15.0 新增；跨进程远程线程与线程句柄防护 | 写 / 读 |
| `0x833` | `SET_MEMORY_GUARD` | 设置内核内存写入守卫模式（disabled/monitor/block） | 写 |
| `0x834` | `GET_MEMORY_GUARD` | 读取守卫生效模式、Observed/Reduced 计数和启用 PID | 读 |

结构体：`DREAMAV_MEMORY_STATUS`（48 B）、`DREAMAV_MEMORY_SCAN_INPUT`（16 B）、
`DREAMAV_MEMORY_FINDING`（40 B）、`DREAMAV_MEMORY_SCAN_OUTPUT`（712 B）、
`DREAMAV_MEMORY_TERMINATE_INPUT/OUTPUT`（各 16 B）、
`DREAMAV_MEMORY_GUARD_INPUT`（8 B）、`DREAMAV_MEMORY_GUARD_STATUS`（32 B）。
驱动 `Driver.c` 用 `C_ASSERT` 锁定布局，Python `tests/test_r0_client.py` 同步断言。

## 3. 访问控制与回退

设备 DACL 保持「管理员可写、交互用户只读」。扫描/结束 IOCTL 需要写权限，因此：

- DreamAV 以管理员身份运行且驱动已加载时，`backend=kernel`；
- 非管理员、驱动未安装/旧版本或只读打开时，不会把 R3 结果冒充内核结果；
  `kernel_memory.scan_with_fallback` 明确回退到 R3 只读扫描，状态
  `backend=user`、`fallback_reason` 说明原因，UI 显示「用户态回退」；
- 自动处置时，如果命中来自内核后端，优先调用驱动结束进程；驱动失败时才按
  路径/创建时间校验后回退 `psutil`，事件里记录实际处置后端。

## 4. 本机加载验证（2026-12-12 23:26）

条件：Windows 11，`testsigning=Yes`、`nointegritychecks=Yes`、Secure Boot=Off；
测试签名证书 `CN=dreamav`（仅本地测试，不是 Microsoft 反恶意软件签名）。

- 驱动：`bin\x64\Release\DreamAVKernel.sys`，SHA256
  `8B788B0778ECE9661F8B653825848F322CE376C6EFF3BE69445FA2ECE00C567E`，
  41,928 B，签名 `Valid`；
- 临时服务 `DreamAVKernelTest`：`sc start` = RUNNING，`r0 probe` 返回
  `driver_version=3336`（0.13.8）、`memory_scanner=true`；
- 扫描：探针在本进程和独立子进程各分配 8 KiB RWX 私有内存并写入 MZ/PE 头；
  内核扫描返回
  `MZ/PE in private executable memory`，命中地址与分配地址一致，
  `confidence=high (95)`，`private_executable_regions=1`，`read_failures=0`；
- 结束：错误创建时间返回 `NTSTATUS 0xC0000225` 且进程仍存活；正确创建时间
  返回 `terminated=true`，目标进程退出；
- 清理：`sc stop`/`sc delete` 成功，服务不存在；驱动未加载。未蓝屏；
- 原始证据：`evidence/kernel_memory_validation/kernel_memory_final_probe.json`、
  `kernel_memory_final_summary.json`、`kernel_memory_final.log`。

没有做：Driver Verifier、长时间 soak、HVCI 兼容、签名发布、PPL 进程、真实恶意样本
的检出率/误报率评测、首次执行前拦截。单次加载验证不能证明长期稳定或生产安全。

## 5. 安装/加载（测试机）

```powershell
# 管理员 PowerShell；构建并测试签名
.\driver\build.ps1 -Configuration Release
# 安装为 demand-start 并启动；测试后停止/删除
.\driver\install-test.ps1 -Configuration Release -Start
sc.exe stop DreamAVKernel
.\driver\uninstall.ps1 -Configuration Release
```

临时验证也可用 `sc create DreamAVKernelTest type= kernel start= demand binPath= <绝对路径>`
后 `sc start`；`tools/kernel_memory_load_test.ps1` 演示了完整的加载、探针与清理流程。
GUI 只有在管理员身份且服务已加载时才使用内核后端；否则显示用户态回退。

## 6. 边界

- 不是 PPL/ELAM：不能打开 PPL/受保护进程，测试签名不会授予该权限；
- 不是 ETW-TI/WHQL；
- 不拦截第一次执行，也不是内核常驻周期扫描线程；周期由 R3 调度；
- 无法还原加密载荷；无 PE 头且**没有任何存活线程**起始于该私有可执行区的纯
  shellcode 仍可能漏报（deep 模式仅做整块标记串、PEB 遍历、sled 与高多样性线索，
  且这些低置信线索不自动结束）；
- 无头线程关联依赖 `NtQueryInformationThread`/`VirtualQueryEx` 元数据：受保护进程
  或无权限线程会被跳过；线程不在该区域起始（例如从模块入口启动后再跳转/切换栈）时
  可能漏报；
- 正在运行反调试/反注入 JIT 或自修改代码的合法软件，若从私有可执行区直接创建线程，
  可能触发高置信告警；自动处置仅建议在已确认业务兼容性的环境中开启，默认动作为记录；
- 嵌入 PE 为非起始偏移命中，可能来自合法打包器/解包器或自加载运行时，固定为
  中等置信、只记录告警不自动结束；如业务环境确认误报可按进程/路径排除；
- JIT/浏览器/CLR 的私有可执行内存可能产生低置信噪声，自动处置只对高置信 MZ/PE；
- 隔离区只备份进程映像，不删除原件；
- 驱动是测试签名开发包，正式分发前必须走 Microsoft 签名/兼容性验证；
- 驱动未加载时，R3 回退仍是只读检查，不能宣称内核保护已生效。

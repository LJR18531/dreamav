# V7：Enzyme 第 3 层（VM 内存脱壳）+ Receptor（行为模拟）

日期：2026-11-14
代码：`dreamav/emu/core.py`、`dreamav/packers/vmunpack.py`、`dreamav/scan/receptor.py`
测试：`tools/test_emulator.py` → 原始报告 `data/cache/_emu_test/emu_eval.json`

---

## 0. 摘要（全部为本机真实运行数字）

| 项目 | 结果 |
|---|---|
| 模拟器 | 自写最小 PE 模拟器，unicorn 2.1.4，x86 + x86_64 |
| API 桩 | 290 个（覆盖任务要求的 32 个 + CRT/加载器/网络/加密/窗口站/NT/Ldr 等） |
| UPX 内存脱壳（x86，5 个系统小程序） | **5/5 成功**；`.text` 与 `upx -d` 参考 **100% 一致**；EP 全部正确；113–149ms/个 |
| VMProtect / 强壳（PYArkClient.vmp.exe + 4 个语料 VMProtect 样本） | **3/5 解出重建 PE**（x86 VMProtect 1.70，`.text` 解密、候选与加壳镜像差异 83%–96%、原生代码执行 310–339 次 API）；PYArkClient x64 与 1 个 x86 变体仍失败 |
| 普通未加壳恶意样本（8 个） | 8/8 真的跑起来；5 个跑出行为评分（0.25–0.99），7 个最终崩溃、1 个到指令预算 |
| 50 个恶意样本行为轨迹 | 50/50 模拟执行；28 崩溃 / 22 正常结束或到预算；平均 **92.5ms**、p95 203ms；`GetProcAddress` 884 次居首；行为类别覆盖 packing_evasion 16%、persistence 8%、download 4% |
| Receptor 200 恶意 vs 200 System32 良性 | **AUC 0.6443**，阈值 0.5 召回 **14.0%**、FPR **1.5%**；恶意模拟成功率 98.0%，良性 89.0%；平均耗时 109.7ms / 127.4ms（本次运行；负载不同会在 ~0.64–0.65 / ±20% 间波动） |
| Receptor 200 恶意 vs 200 SysWOW64 良性（架构对齐补充） | AUC 0.6376，召回 14.0%，FPR 1.5% |
| Receptor 只算「未崩溃」子集 | AUC **0.7054**（恶意 98 个 / 良性 167 个） |

结论先说清楚：**第 3 层对 UPX 这类「把原镜像解到内存再跳 OEP」的壳有效；
对 x86 VMProtect 1.70 这类「把原镜像重定位到堆里、解密后执行」的壳也成功解出了
3/5（重建 PE + 原生代码 API 证据）；对 PYArkClient 这种 x64 虚拟化壳仍然无解。**
Receptor 的区分度只有中等（AUC 0.65），因为多数老恶意样本在 CRT/壳初始化阶段
就崩溃，根本走不到注入/持久化/加密等行为。下面所有失败模式都按实测写，没有把
`0/5` 粉饰成「基本成功」，也没有把 3/5 说成 5/5。

---

## 1. 安全边界（硬性）

- **绝不在真机执行样本**：unicorn 只是本进程内的 CPU 解释器。样本的每条指令
  都在 Python 进程的模拟内存里执行，不产生系统调用。
- **所有 Win32 API 都是 Python 桩**：没有 `CreateProcess`，没有真实文件句柄，
  没有 socket，不读写注册表。`WriteFile` 只把内容记进内存缓冲；`URLDownloadToFile`
  直接返回成功但不发请求；`CreateRemoteThread` 只记录事件。
- 样本字节只从 corpus 的 zip 内存解压（`read_sample`），不落盘明文；测试脚本
  生成的 UPX 样本和参考文件只放在 `data/cache/_emu_test/`。
- 所有 API 桩都在 `dreamav/emu/core.py` 内，没有任何 `subprocess` 执行样本的路径。

---

## 2. 架构

### 2.1 PE 装载（`dreamav/emu/core.py: Emulator`）

1. `pefile` 解析 PE32/PE32+（校验 Machine 只接受 0x14C / 0x8664，其它报
   `unsupported_arch`）；
2. 从 `ImageBase` 起映射整个 `SizeOfImage`；PE 头写到 ImageBase，节区按
   `VirtualAddress` 写入原始数据，未初始化部分保持 0（内存镜像口径）；
3. 栈映射在 `0x00200000`（1MB，独立区域）；IAT 钩子页在栈之后（64KB）；
4. 堆区从 `0x20000000` 起；`VirtualAlloc/HeapAlloc` 从堆区 bump 分配；
5. 任何区域与镜像重叠时自动让位（`_pick_base`），例如 DLL 首选基址
   0x10000000/0x180000000；
6. 入口：栈顶压一个指向 hook 页的「返回哨兵」，`EIP/RIP = ImageBase + EP`。
   DLL 会额外准备 DllMain(hinst, DLL_PROCESS_ATTACH, 0) 的参数（按 x86 stdcall /
   x64 MS ABI）；x64 还准备 32 字节影子空间。
7. **最小 TEB/PEB**：很多 DLL 的 DllMain 第一条就是 `mov rax, gs:[0x30]` 或
   `mov eax, fs:[0x30]`。unicorn 2.1.4 的 `FS_BASE/GS_BASE` 写入后不参与地址
   计算（实测访问仍按线性地址），所以把 TEB 放在 **0 页**，段前缀访问自然落到
   `0+offset`；0x7FFD0000 处再放 PEB、空的 Ldr 链表环、TLS 页和假 ProcessHeap。
   **这是假环境**，只让标准初始化不立刻崩，不是完整加载器。

### 2.2 执行与预算

- 单次 `emu_start` 分块执行（首块 50k 条指令，后续 500k），块间检查时间预算；
  每块完成后累加指令数。崩溃/`ExitProcess`/OEP 停机发生在块内时，`insns` 是
  **下界**（`insns_lower_bound=True`），不伪造精确值。
- 预算（`Budget`）：

| 参数 | core 默认 | vmunpack 默认 | 说明 |
|---|---|---|---|
| `max_insns` | 2,000,000 | 6,000,000 | 超限停，`stopped_reason=max_insns`；**VM 系壳路径自动提到 ≥12,000,000** |
| `max_seconds` | 1.5 | 2.5 | 单样本墙钟上限（解包测试最多 3.0） |
| `max_api_calls` | 400 | 800 | API 桩调用次数上限 |
| `max_file_bytes` | 8MB | 8MB | 单个 dump 上限 |
| `max_dumps` | 4 | 4 | 候选去重后最多 4 个 |

- 主循环超时/异常/`ExitProcess`/OEP 都会写 `stopped_reason`，测试报告直接展示。
- VM 系壳路径（假系统环境）不加写/取指钩子，实测 x86 VMProtect 5.5–7.05M 条
  只需 0.4–1.5s；PYArkClient x64 跑满 12M 条约 1.7s。仍然受 `max_seconds` 硬约束。

### 2.3 IAT 钩子与调用约定

- 遍历 `DIRECTORY_ENTRY_IMPORT`（含 Delay Import），把每个 IAT 槽改写成 hook 页
  内的桩地址（每 16 字节一个 `ret` 桩）。`imp.address` 兼容 pefile 的 VA 口径和
  ImageBase=0 时的 RVA 口径。
- 执行到 hook 页时 `UC_HOOK_CODE` 命中：按 API 名查表；
  - **x86 stdcall**：参数在 `[esp+4...]`，返回后 `esp += 4 + 4*nargs`；
  - **x86 cdecl**：`memcpy/memset/malloc/free/wsprintfA/abort`，只 `esp += 4`；
  - **x64**：RCX/RDX/R8/R9 + 影子空间，第 5+ 参数在 `[rsp+0x28]`，返回写 RAX，
    `rsp += 8`。
- `LoadLibraryA/W` 返回假的模块句柄（映射一个零页，避免读 PE 头直接崩）；
  `GetProcAddress` 对已知 API 返回对应桩，对未知 API 返回 `unmodeled:<name>` 桩，
  返回值 0 并记录。这样即使样本大量动态解析 API，也不会把执行流跳进空地址。
- 未建模 API 的 x86 栈清理：先看返回地址处是不是 `add esp, imm`（cdecl），
  否则用 capstone 反汇编调用点前 48 字节，数连续 `push` 估参数个数。
  **这是启发式**，估计错会造成栈偏移；是失败模式之一。

### 2.4 解包检测与 dump（写入 + 写后执行）

1. `UC_HOOK_MEM_WRITE` 记录每个写入页、页内写入字节数、脏分配区；
2. 对可写节区和堆区挂 `UC_HOOK_CODE`：首次在「脏页」上取指 = **write→execute**；
3. **OEP 门槛（防自修改壳误报）**：
   - 目标在镜像内：要求镜像累计被写入 ≥ `max(4096, SizeOfImage/8)`；
   - 目标在堆分配内：要求目标页写入 ≥ 512 字节。
   实测 VMProtect 1.70 的入口 stub 只改 1–2KB 就跳进 `.data` 的 VM 字节码，
   若没有这个门槛会把它误判成 OEP（实测「解出」的候选与原始镜像 99.98% 相同）；
   门槛加上后这些样本全部如实报「无候选」。
4. dump 候选来源：
   - OEP 命中：镜像 dump（`memory-image`）或堆分配 dump（`alloc-pe` / `alloc-raw`）；
   - 收尾兜底：脏分配区扫描 `MZ` + `PE\0\0`；`WriteFile` 内存缓冲里出现完整 PE
     （`file-write`）；镜像被大量写入但没观察到 OEP（`memory-image-partial`）；
   - 按 sha256 去重，最多 4 个，每个 ≤8MB。
5. **文件布局重排**（`rebuild_file_image`）：内存镜像的节表没有文件对齐填充，
   直接给 `pefile`/特征提取器会读空节。vmunpack 在返回候选前把
   `FileAlignment` 改成 `SectionAlignment`（0x1000），RVA 与文件偏移 1:1，
   并把 PE 头里的 `AddressOfEntryPoint` 修正为 OEP。**不重建 IAT、不恢复原始
   节表**，所以是「可扫描的 dump」，不是原厂文件。

### 2.5 VM 系壳：假系统环境 + 堆镜像重建（V7 追加）

VMProtect 1.70 x86 的入口 stub 不走 IAT：它按 64KB 步长向下扫内存找 `MZ`，
再解析导出表找 `LoadLibraryA/GetProcAddress`。旧版模拟器只映射 PE 镜像本身，
扫到未映射页就崩（实测 40–50k 条指令、0 次 API）。修复分三层：

1. **假 kernel32/ntdll/user32**：在 0x100000 构造 PE32/PE32+ 假 kernel32，导出全部 290 个 API；
   桩；x86 把假 kernel32 到 ImageBase 之间的每个 64KB 边界映射成可读零页，
   让 MZ 扫描能一路走到假导出表；
2. **PEB Ldr 模块项**：在空链表环里挂一个 kernel32 条目（DllBase/SizeOfImage/
   BaseDllName），供走 Ldr 查找的 x64 stub 使用；
3. **堆镜像重建**：VMProtect 把原镜像重定位到堆里并解密节区，然后执行堆里的
   代码。模拟结束后按原文件节表从 `base+RVA` 读堆内存（允许镜像跨多个不连续
   分配，读不到的空洞补 0），再用 `rebuild_file_image` 生成文件布局 PE。
   质量门槛：EP 节区前 8KB 熵 ≥3.5、字节变化率 <0.5、至少 1 个节区真的被
   解密；用来排除「加密缓冲/全零缓冲」。候选 kind 为 `vm-memory`，note 里
   标明 EP 节区熵变化与「是否部分节区未映射」。

这条路径**不是完整虚拟化脱壳**：解出来的是「壳已经解密并执行的原始镜像」；
被 VMProtect 虚拟化成字节码的函数不在里面（PYArkClient x64 就是反例）。

### 2.6 模块划分

| 文件 | 职责 |
|---|---|
| `dreamav/emu/core.py` | PE 装载、unicorn 执行、290 个 API 桩、TEB/PEB、假 kernel32/ntdll/user32、NT/Ldr 语义、CPUID/RDTSC 反-反虚拟机、写钩子、OEP/dump、堆镜像重建、`rebuild_file_image` |
| `dreamav/packers/vmunpack.py` | 可疑度门槛（壳名/节区名/PEiD/熵）、跑模拟、把 dump 转成 `UnpackedCandidate` |
| `dreamav/scan/receptor.py` | 跑模拟 → 行为类别评分（注入/持久化/联网/加密/反分析/提权/释放/动态加载/执行） |
| `tools/test_emulator.py` | UPX/VMProtect/普通恶意/50 轨迹/200+200 AUC 的真实测试 |

---

### 2.6 通用 VM 拆解管线（不是只针对某个样本）

所有强壳样本走同一条管线，差异只由「壳能提供什么证据」决定：

1. **入口判定**：PEiD 入口签名 + 节区名/高熵节区 + `vm_suspicion`；
2. **假系统环境**：假 kernel32（API 桩导出）+ 假 ntdll/user32（导出名取自
   本机系统 DLL）+ PEB/TEB/Ldr + NT/Ldr 语义 + CloseHandle(0xDEADC0DE)
   反调试语义 + CPUID/RDTSC 反-反虚拟机；
3. **证据采集**：镜像写入、写后执行 OEP、堆分配中的重定位镜像、文件写出的
   新 PE、执行过的 API/字符串/对话框/互斥体；
4. **候选重建**：`rebuild_file_image` 把内存镜像重排成可解析 PE；对
   `memory-image` 候选再和原加壳镜像做字节差异门槛，丢弃「解出来还是原壳」
   的假 OEP；
5. **分级输出**：有 native PE 才报 `vm-memory`/`memory-image`；完全虚拟化
   且没有镜像写入的样本报 `no_native_candidate`，只给行为/API 轨迹，不伪造
   PE。这是当前「所有样本都能走的通用路径」，但不是「所有样本都能出 PE」：
   完全虚拟化型必须做 VM handler 还原，见 §9。

## 3. API 桩（共 290 个）

分组统计：内存 21、模块/加载 15、文件 17、注册表/服务 16、进程/线程/注入 29、
网络 27、加密 12、资源 6、其它（CRT/反调试/环境/窗口站/NT/Ldr/时间）147。
本轮新增了 21 个 NT/Ldr/SEH 相关桩：`NtAllocateVirtualMemory`、`NtFreeVirtualMemory`、
`NtProtectVirtualMemory`、`NtQueryVirtualMemory`、`NtQuerySystemInformation`、
`NtQueryObject`、`NtDuplicateObject`、`NtClose`、`RtlInitUnicodeString`、`RtlZeroMemory`、
`RtlGetVersion`、`RtlImageNtHeader`、`RtlImageDirectoryEntryToData`、`RtlAddFunctionTable`、
`RtlDeleteFunctionTable`、`RtlLookupFunctionEntry`、`RtlVirtualUnwind`、`RtlCaptureContext`、
`LdrLoadDll`、`LdrGetDllHandle`、`LdrGetProcedureAddress`。

任务要求的关键 API 全部覆盖，语义按「行为可见」实现：

| 类别 | API（节选） | 模拟语义 |
|---|---|---|
| 内存 | `VirtualAlloc/Ex`、`VirtualProtect/Ex`、`VirtualFree`、`VirtualQuery`、`HeapAlloc`、`LocalAlloc`、`GlobalAlloc`、`RtlMoveMemory`、`memcpy/memset` | 在模拟堆里真实分配/写内存；返回模拟地址；`VirtualFree` 不真正 unmap（避免释放后重用崩溃） |
| 模块 | `LoadLibraryA/W`、`LoadLibraryExW`、`GetModuleHandleA/W`、`GetProcAddress`、`GetModuleFileNameA/W` | 假模块句柄（映射零页）；`GetProcAddress` 返回 API 桩地址；未知 API 记 `unmodeled:` |
| 时间/反调试 | `Sleep`、`GetTickCount(64)`、`QueryPerformanceCounter`、`IsDebuggerPresent`、`CheckRemoteDebuggerPresent`、`NtQueryInformationProcess` | 虚拟时钟（Sleep 不真睡）；调试器查询返回 0；`NtQueryInformationProcess(7)` 写 ProcessDebugPort=0 |
| 字符串/环境 | `GetTempPathA/W`、`GetSystemDirectoryA`、`GetWindowsDirectoryA`、`GetCommandLineA/W`、`GetEnvironmentVariableA`、`GetComputerNameA/W`、`GetUserNameA/W` | 往模拟内存写固定字符串（如 `C:\Windows\System32`、`DESKTOP-9F3K2A9`） |
| 文件 | `CreateFileA/W`、`WriteFile`、`ReadFile`、`CloseHandle`、`GetFileSize`、`DeleteFileA`、`MoveFileA`、`CopyFileA`、`FindFirstFileA`、`GetFileAttributesA` | 假句柄；`WriteFile` 内容存内存缓冲（检测 MZ/PE，不落盘）；`ReadFile` 返回 0 字节（无真实文件系统） |
| 注册表/服务 | `RegOpenKeyExA/W`、`RegCreateKeyExA`、`RegSetValueExA/W`、`RegQueryValueExA`、`RegCloseKey`、`CreateServiceA`、`OpenSCManagerA`、`StartServiceA` | 假 HKEY；`RegSetValueEx` 把 key/value/data 记事件（持久化检测数据源）；`RegQueryValueEx` 返回「不存在」 |
| 进程/注入 | `CreateProcessA/W`、`ShellExecuteA/W`、`WinExec`、`OpenProcess`、`WriteProcessMemory`、`ReadProcessMemory`、`CreateRemoteThread`、`QueueUserAPC`、`SetThreadContext`、`AdjustTokenPrivileges`、`ExitProcess`、`TerminateProcess` | 记录命令行/地址/数据 sha；返回假句柄；`ExitProcess/TerminateProcess` 停止模拟 |
| 网络 | `URLDownloadToFileA/W`、`InternetOpenA`、`InternetOpenUrlA`、`WinHttpOpen/Connect/OpenRequest`、`WSAStartup`、`socket`、`connect`、`send/recv`、`gethostbyname` | 记录 URL/主机/端口；不建连接；`connect` 解析 sockaddr 里的 IP:port |
| 加密 | `CryptAcquireContextA`、`CryptGenKey`、`CryptEncrypt/Decrypt`、`BCryptOpenAlgorithmProvider`、`BCryptEncrypt`、`BCryptGenRandom` | 返回假密钥/句柄；记录算法与动作 |
| 资源 | `FindResourceA/W`、`LoadResource`、`SizeofResource`、`LockResource` | 真的解析 PE 资源目录并返回镜像内 RVA/大小（不是假数据） |
| 同步/其它 | `CreateMutexA`、`OpenMutexA`、`CreateThread`、`TlsAlloc/Get/Set`、`FlsAlloc/...`、`InitializeCriticalSection*`、`LCMapStringA/W`、`MultiByteToWideChar`、`WideCharToMultiByte`、`MessageBoxA/W` | 假句柄/空实现；`MessageBox` 记事件并返回 IDOK（不弹窗） |

**注意**：以上都是「近似语义」。返回 0、假句柄、空数据是刻意的，目的是让样本
继续跑并暴露行为，而不是伪造系统对象。

### 3.1 完整 API 桩清单（269 个基础桩 + 21 个 NT/Ldr）

**内存/堆（24）**：`VirtualAlloc`、`VirtualAllocEx`、`VirtualProtect`、`VirtualProtectEx`、`VirtualFree`、`VirtualQuery`、`HeapCreate`、`GetProcessHeap`、`HeapAlloc`、`HeapFree`、`HeapSize`、`HeapReAlloc`、`LocalAlloc`、`LocalFree`、`GlobalAlloc`、`GlobalFree`、`RtlMoveMemory`、`memcpy`、`memset`、`FlushInstructionCache`、`RtlInitializeCriticalSection`、`RtlDeleteCriticalSection`、`RtlEnterCriticalSection`、`RtlLeaveCriticalSection`

**模块/加载器（15）**：`LoadLibraryA`、`LoadLibraryW`、`LoadLibraryExA`、`GetModuleHandleA`、`GetModuleHandleW`、`GetModuleFileNameA`、`GetModuleFileNameW`、`GetProcAddress`、`FreeLibrary`、`GetModuleHandleExA`、`GetModuleHandleExW`、`LoadLibraryExW`、`LdrDisableThreadCalloutsForDll`、`GetProcessId`、`GetProcessWindowStation`

**文件（16）**：`CreateFileA`、`CreateFileW`、`WriteFile`、`ReadFile`、`CloseHandle`、`GetFileSize`、`SetFilePointer`、`CreateDirectoryA`、`DeleteFileA`、`MoveFileA`、`CopyFileA`、`GetFileAttributesA`、`SetFileAttributesA`、`FindFirstFileA`、`FindNextFileA`、`GetFileAttributesW`

**注册表/服务（16）**：`RegOpenKeyExA`、`RegOpenKeyExW`、`RegCreateKeyExA`、`RegSetValueExA`、`RegSetValueExW`、`RegQueryValueExA`、`RegCloseKey`、`RegDeleteValueA`、`RegDeleteKeyA`、`OpenSCManagerA`、`CreateServiceA`、`OpenServiceA`、`StartServiceA`、`ControlService`、`RegQueryValueExW`、`CloseServiceHandle`

**进程/线程/注入（43）**：`GetCurrentProcess`、`GetCurrentProcessId`、`GetCurrentThreadId`、`CreateProcessA`、`CreateProcessW`、`ShellExecuteA`、`ShellExecuteW`、`WinExec`、`ExitProcess`、`ExitThread`、`TerminateProcess`、`TerminateThread`、`OpenProcess`、`WriteProcessMemory`、`ReadProcessMemory`、`CreateRemoteThread`、`QueueUserAPC`、`OpenThread`、`SuspendThread`、`ResumeThread`、`GetThreadContext`、`SetThreadContext`、`OpenProcessToken`、`AdjustTokenPrivileges`、`LookupPrivilegeValueA`、`NetUserAdd`、`NetLocalGroupAddMembers`、`IsWow64Process`、`GetStartupInfoA`、`GetStartupInfoW`、`CreateMutexA`、`CreateMutexW`、`OpenMutexA`、`WaitForSingleObject`、`NtQueryInformationProcess`、`NtSetInformationThread`、`GetCurrentThread`、`GetThreadLocale`、`SetThreadLocale`、`CreateToolhelp32Snapshot`、`Process32First`、`Process32Next`、`CreateThread`

**网络（27）**：`URLDownloadToFileA`、`URLDownloadToFileW`、`URLDownloadToCacheFileA`、`InternetOpenA`、`InternetOpenW`、`InternetOpenUrlA`、`InternetOpenUrlW`、`InternetConnectA`、`HttpOpenRequestA`、`HttpSendRequestA`、`InternetReadFile`、`InternetCloseHandle`、`WinHttpOpen`、`WinHttpConnect`、`WinHttpOpenRequest`、`WinHttpSendRequest`、`WinHttpReceiveResponse`、`WinHttpReadData`、`WinHttpCloseHandle`、`WSAStartup`、`socket`、`connect`、`send`、`recv`、`closesocket`、`gethostbyname`、`inet_addr`

**加密（12）**：`CryptAcquireContextA`、`CryptGenKey`、`CryptEncrypt`、`CryptDecrypt`、`CryptDestroyKey`、`CryptReleaseContext`、`CryptImportKey`、`CryptExportKey`、`BCryptOpenAlgorithmProvider`、`BCryptEncrypt`、`BCryptDecrypt`、`BCryptGenRandom`

**资源（6）**：`FindResourceA`、`FindResourceW`、`LoadResource`、`SizeofResource`、`LockResource`、`FreeResource`

**CRT/反调试/环境/其它（110）**：`CharNextA`、`CharNextW`、`CheckRemoteDebuggerPresent`、`CloseDesktop`、`CorExitProcess`、`DecodePointer`、`DeleteCriticalSection`、`DeviceIoControl`、`EncodePointer`、`EnterCriticalSection`、`EtwRegisterTraceGuidsW`、`FindAtomA`、`FlsAlloc`、`FlsFree`、`FlsGetValue`、`FlsSetValue`、`FreeEnvironmentStringsW`、`GetACP`、`GetCPInfo`、`GetCommandLineA`、`GetCommandLineW`、`GetComputerNameA`、`GetComputerNameW`、`GetDesktopWindow`、`GetDriveTypeA`、`GetEnvironmentStringsW`、`GetEnvironmentVariableA`、`GetFileType`、`GetKeyboardType`、`GetLastError`、`GetLocalTime`、`GetLocaleInfoA`、`GetLocaleInfoW`、`GetLongPathNameA`、`GetLongPathNameW`、`GetOEMCP`、`GetStdHandle`、`GetStringTypeA`、`GetStringTypeW`、`GetSystemDefaultLCID`、`GetSystemDirectoryA`、`GetSystemInfo`、`GetSystemMetrics`、`GetSystemTime`、`GetSystemTimeAsFileTime`、`GetTempPathA`、`GetTempPathW`、`GetThreadDesktop`、`GetTickCount`、`GetTickCount64`、`GetTimeZoneInformation`、`GetUserDefaultLCID`、`GetUserNameA`、`GetUserNameW`、`GetUserObjectInformationA`、`GetUserObjectInformationW`、`GetVersion`、`GetVersionExA`、`GetWindowsDirectoryA`、`GlobalMemoryStatusEx`、`InitializeCriticalSection`、`InitializeCriticalSectionAndSpinCount`、`InitializeCriticalSectionEx`、`InterlockedDecrement`、`InterlockedIncrement`、`IsDebuggerPresent`、`IsProcessorFeaturePresent`、`IsValidCodePage`、`LCMapStringA`、`LCMapStringW`、`LeaveCriticalSection`、`LoadStringA`、`LoadStringW`、`MessageBoxA`、`MessageBoxW`、`MultiByteToWideChar`、`OpenInputDesktop`、`OutputDebugStringA`、`OutputDebugStringW`、`QueryPerformanceCounter`、`QueryPerformanceFrequency`、`RtlAnsiStringToUnicodeString`、`RtlFreeUnicodeString`、`RtlInitAnsiString`、`SHGetSpecialFolderPathA`、`SetErrorMode`、`SetHandleCount`、`SetLastError`、`SetUnhandledExceptionFilter`、`Sleep`、`TlsAlloc`、`TlsFree`、`TlsGetValue`、`TlsSetValue`、`UnhandledExceptionFilter`、`WideCharToMultiByte`、`__p__commode`、`__p__fmode`、`__set_app_type`、`_controlfp`、`_o__execute_onexit_table`、`_o__initialize_onexit_table`、`_o__register_onexit_function`、`abort`、`free`、`lstrcpynA`、`lstrlen`、`lstrlenA`、`malloc`、`wsprintfA`

---

## 4. 真实测试结果

复现：

```powershell
.venv\Scripts\python.exe tools\test_emulator.py --section all --workers 10
# 或分项：--section upx / vm / plain / traces / receptor
```

原始 JSON：`data/cache/_emu_test/emu_eval.json`（每次运行覆盖）。

### 4.1 UPX 内存脱壳（5/5）

用 `tools/upx/upx-5.3.0-win64/upx.exe` 现场压 5 个 `C:\Windows\SysWOW64` 小程序，
再用模拟器跑入口点、在 write→execute 处抓内存镜像、重排成文件布局，最后与
`upx -d` 参考文件按 RVA 比节区：

| 样本 | 停止原因 | 指令数 | API 调用 | 耗时 | `.text` 一致率 | EP 与参考一致 |
|---|---|---|---|---|---|---|
| winver.exe | oep_reached | 50,000（下界） | 45 | 113.0ms | **100%** | 是 |
| mshta.exe | oep_reached | 50,000 | 49 | 137.2ms | **100%** | 是 |
| hh.exe | oep_reached | 50,000 | 46 | 149.4ms | **100%** | 是 |
| find.exe | oep_reached | 50,000 | 89 | 138.8ms | **100%** | 是 |
| subst.exe | oep_reached | 50,000 | 87 | 144.4ms | **100%** | 是 |

- 5 个样本的 `.text` 全部 100% 还原，`.data` 也 100%；
- `.idata` 只有 30.4%–52.0%（UPX 的 IAT 是在装载时由 loader/壳重建的，内存镜像里
  不一定有原始 IAT 内容；`.text/.data/.idata` 的平均一致率 0.77–0.84）；
- `.rsrc`/`.reloc` 与参考不一致（UPX 把资源搬到别的 RVA，重排镜像保持「内存
  位置」，不是原始文件布局）——所以**不能宣称「与原文件字节一致」**，只能
  宣称「代码载荷一致、EP 正确、可被递归扫描」；
- 注：UPX 在正式接线中由第 2 层官方 `-d` 处理，本测试用 `force=True` 直接
  验证第 3 层的脱壳能力；`vm_suspicion()` 对 UPX 默认返回 False（不浪费 2.5s）。

### 4.2 VMProtect / 强壳（3/5 解出；x64 仍失败）

| 样本 | 架构 | 结果 | 候选 | 关键证据 |
|---|---|---|---|---|
| `PYArkClient.vmp.exe` | x64 | 12M 条（1734ms，3 API）无候选；额外 200M 条探测到 177.05M 时弹 `MessageBoxW("Initialization error 3")` 后 `ExitProcess(0xdeadc0de)` | 0 | 期间执行了 GetModuleFileNameW/GetProcessWindowStation/GetUserObjectInformationW/LoadLibraryA(user32)；**track_writes 探测全程 image_writes=0**，只有 4KB VM 上下文分配；无原生镜像可 dump |
| SdBot:19e6aeae22 | x86 | `exception:7`（5,550,000 条，774ms，310 API） | **2** | `vm-memory` 212,992B，EP=0x1000，`.text` 熵 7.98→6.62，与加壳镜像差异 93.54% |
| Lemmy:0f0cbb3ba3 | x86 | `exception:10`（7,050,000 条，427ms，339 API） | **2** | 520,192B，EP=0x1b000，`.text` 熵 8.00→6.84，差异 96.38% |
| Lemmy:d9ea8bb45c | x86 | `exception:10`（7,050,000 条，882ms，339 API） | **1** | 2,166,784B，EP=0xd9000，EP 前缀熵 6.22；部分节区未映射（空洞补 0），差异 83.19% |
| dataset2:6fe4418f18 | x86 | `exception:6`（7,550,000 条，1296ms，0 API） | 0 | 未通过假 kernel32/ntdll 解析，跳进 `.rsrc` 零页；无解 |

- 5 个样本全部进入模拟（gate：壳名 hint + 高熵节区 + PEiD 入口签名）；
- **3/5 解出**：3 个成功的都是 x86 VMProtect 1.70（SdBot/Lemmy）。解出的候选是
  按原文件节表重建的 PE，不是原始文件：`.text/.data/.rsrc` 等节区已被壳解密
  （熵从 7.9–8.0 降到 6.0–6.9），候选里能看到真实的原生字符串
  （`SOFTWARE\Borland\Delphi\RTL` 等），且运行期执行了 **310–339 次真实 API**
  （VirtualAlloc/VirtualFree/GetModuleHandleA/GetProcAddress/RegOpenKeyExA/
  LoadLibraryExA/TlsAlloc/GetCommandLineA…）；
- `d9ea` 只解出部分镜像：EP 节区前 8KB 已是原生代码（前缀熵 6.22），但 `.data`
  等节区在崩溃前没有映射完，重建时候空洞补 0，note 里如实标注；
- 3 个成功样本最终都崩溃了（`exception:7/10`），但崩溃发生在**原生代码执行之后**，
  不影响已重建的镜像；测试脚本用「独立 pefile 可解析 + 与加壳镜像差异 ≥1%」判定成功；
- 用 `ScanEngine(use_cnn=False)` 复扫 3 个重建候选：仍判 **malicious**，分数
  0.8466 / 0.9283 / 0.9838（原加壳文件 0.9989 / 0.9993 / 0.9977）——说明解出的
  PE 能被主引擎当正常 PE 扫描，不是坏文件；
- **2/5 仍失败**：PYArkClient 是 x64 虚拟化（VM handler 循环；200M 条探测到
  177.05M 时已能执行原生 `MessageBoxW("Initialization error 3")` 后
  `ExitProcess(0xdeadc0de)`，track_writes 下全程 0 次镜像写入，只有 4KB VM
  上下文分配，没有可 dump 的载荷）；`6fe` 是另一个 x86 VMProtect 1.70 变体
  （假 kernel32/ntdll、真实导出名、NT 语义都试过，仍是 0 API 后跳进零页）。

### 4.2b 跨壳家族通用拆解覆盖率（33 样本 / 11 家族）

`tools/test_emulator.py --section vm-corpus` 的结果（每个家族最多 3 个，
预算 12M 条 / 2.5s）：

| 壳家族 | n | 产出可扫描 PE | 无 native 候选 | 平均耗时 |
|---|---:|---:|---:|---:|
| FSG | 3 | **3** | 0 | 446ms |
| Petite | 3 | **1** | 0 | 297ms |
| VMProtect | 3 | 0 | 3 | 988ms |
| Themida | 3 | 0 | 2 | 399ms |
| ASPack | 3 | 0 | 0 | 2253ms |
| ASProtect | 3 | 0 | 0 | 620ms |
| Enigma | 3 | 0 | 0 | 1370ms |
| kkrunchy | 3 | 0 | 0 | 1857ms |
| MPRESS | 3 | 0 | 0 | 49ms |
| NSPack | 3 | 0 | 0 | 96ms |
| Obsidium | 3 | 0 | 0 | 919ms |

合计 **4/33（12.1%）** 产出可扫描 PE；其余是虚拟化/反调试/加载器失败。
这组抽样是随机 3 个/家族，不代表已知的 5 个 VMProtect 专项样本（专项
测试仍是 3/5）；它说明「重定位+解密」型壳可通用处理，而完全虚拟化型
（VMProtect 3.x、Themida、Enigma、Obsidium）没有 native 镜像可 dump。
本轮不声称是完整虚拟化脱壳：x86 VMProtect 1.70 成功的是「重定位+解密」
型壳，被虚拟化成字节码的函数仍不在候选里；PYArkClient 这类 x64 虚拟化
需要真正的 devirtualization。

### 4.3 普通未加壳恶意样本（8 个）

从 200 个随机恶意样本里挑出 `vm_suspicion=False` 的 8 个，用 Receptor 默认预算：

| 家族 | 停止原因 | 指令数 | API | 耗时 | 行为分 |
|---|---|---|---|---|---|
| dataset4 | exception:8 | 42 | 4 | 16ms | 0 |
| dataset8 | exception:6 | 550,000 | 128 | 94ms | 0.55（packing_evasion） |
| dataset10 | max_insns | 2,000,000 | 22 | 109ms | 0.745（packing 0.7 + 提权 0.15） |
| dataset8 | exception:10 | 13 | 1 | 15ms | 0 |
| Trojan-Dropper.Win32.Tab | exception:6 | 15 | 1 | 15ms | 0 |
| Win32.KerrDown | exception:6 | 8,164 | 112 | 47ms | 0.25（packing_evasion） |
| dataset2 | exception:7 | 1,050,000 | 131 | 94ms | 0.90（persistence 0.5 + packing 0.8） |
| Variant.Kazy | exception:6 | 550,000 | 87 | 63ms | **0.99**（提权 0.95 + packing 0.8） |

8/8 都真的执行了指令（`emulated=True`），但 7/8 最终因未映射内存/非法指令崩溃，
1/8 到指令预算。这是「指令级模拟」的真实成功率，不是「检出了 8 个」。

### 4.4 50 个恶意样本行为轨迹

- 50/50 都跑起来了；28 崩溃，22 正常结束/到预算；平均 **92.5ms**，p95 **203ms**，
  最大约 250ms（没有样本接近 1.5s 预算）。
- 总 API 调用 1,519 次，Top API（按每个样本 top10 汇总）：

| API | 次数 |
|---|---|
| GetProcAddress | 884 |
| InitializeCriticalSectionEx | 78 |
| GetLocaleInfoA | 57 |
| LoadLibraryA | 39 |
| HeapAlloc | 35 |
| LoadStringA | 31 |
| InitializeCriticalSectionAndSpinCount | 31 |
| GetStdHandle | 18 |
| GetFileType | 18 |
| VirtualAlloc | 15 |

- 行为类别分布（样本数 / 50）：
  - `packing_evasion`（动态加载/解包）：8（16%），含动态 `GetProcAddress` + 可执行内存分配的典型组合；
  - `persistence`：4（8%）；`download_network`：2（4%）；
  - `anti_analysis` / `dropper` / `execution`：0。
- 大多数样本在 CRT 初始化或解包 stub 阶段就崩溃了，**没有走到注入/持久化/加密
  等真正的高危行为**；Top API 里大量是 `GetProcAddress`/CRT 初始化，不是恶意
  行为本身。

### 4.5 Receptor 区分度（200 恶意 + 200 良性）

主评测按任务要求：200 个随机恶意样本（seed 20261114）vs 200 个
`C:\Windows\System32\*.dll` 随机样本（文件大小 4KB–64MB），预算 2M 指令/1.5s/400 API：

| 指标 | 主评测 System32 | 补充：SysWOW64（架构对齐） |
|---|---|---|
| AUC（全部，失败计 0 分） | **0.6443** | 0.6376 |
| AUC（仅模拟成功样本） | 0.6439 | 0.6350 |
| AUC（仅未崩溃样本） | **0.6984** | 0.6779 |
| 阈值 0.5 召回 | **14.0%**（28/200） | 14.0% |
| 阈值 0.5 FPR | **1.5%**（3/200） | **1.5%**（3/200） |
| 恶意模拟成功率 | 98.0%（196/200） | 98.0% |
| 良性模拟成功率 | 89.0%（178/200） | 86.5%（173/200） |
| 恶意平均耗时 | 109.7ms（p95 219ms） | 109.7ms |
| 良性平均耗时 | 127.4ms（p95 484ms） | 177.2ms（p95 578ms） |
| 恶意崩溃数 | 98/200 | 98/200 |
| 良性崩溃数 | 10/200 | 102/200 |

补充说明：

- **System32 的 DLL 是 x64 为主**（抽样 200 个里 198 个 x64），本模拟器 x64 只做
  尽力支持；良性成功率 86% 主要来自 DllMain 很快 return。
- 架构对齐子集（x86 恶意 vs SysWOW64 良性）：AUC 0.6489、召回 14.5%、FPR 1.0%
  （n=193/198）——没有因为架构错配而虚高。
- x64 恶意子集只有 3 个样本（AUC 0.8123），样本量太小，**不能当结论**。
- 恶意样本 200 个里有 98 个崩溃、66 个到指令预算；只有 14 个（7%）在阈值以上。
  这解释了为什么召回只有 14%：不是评分公式太保守，而是行为证据根本没出现。

### 4.6 Receptor 分数分布（主评测）

- 恶意：0 分 155 个；0<分<0.5 约 17 个；≥0.5 共 28 个（其中 0.9–1.0 有 7 个）；
- 良性：0 分 191 个；≥0.5 只有 3 个（两个 0.5–0.6、一个 0.81，均是运行时
  动态解析 API 的 DLL）；
- 最高分恶意样本举例：`Variant.Kazy` 0.99（提权 API 链）、`dataset2` 0.90
  （持久化+动态加载）、若干 0.95–1.0（注入/加密链）。

---

## 5. 失败模式（按实测频率）

1. **缺完整 Windows 环境**：没有 PEB 模块链表、TLS、SEH、完整 heap、COM/.NET
   运行时。DllMain/CRT 初始化里一旦遍历模块或访问未映射结构就
   `exception:6`（Invalid memory read），这是 200 个恶意样本里最大的一类（98/200）。
2. **API 未建模**：290 个桩仍未覆盖 VB6（`MSVBVM60.DLL!ordinal_100`）、MFC
   序号导入、.NET（`_CorExeMain`）、部分 COM/服务 API。未建模 API 返回 0 并记
   `unmodeled:`，样本常见反应是解引用 0 崩溃。
3. **未建模 API 的栈清理是启发式**：x86 无法从 PE 导入表得知参数个数；用
   「返回点是否 `add esp` + 调用点前连续 push 数」估计。Delphi/BCB 的寄存器
   传参、非连续 push 会估计错，导致栈偏移和后续崩溃。
4. **VM 系壳的三种失败形态**：x86 VMProtect 1.70 的「重定位+解密」型已通过
   假 kernel32 + 堆镜像重建解出 3/5；仍失败的是：(a) x64 虚拟化（PYArkClient
   的 VM handler 循环；200M 条探测到 177.05M 时已能执行原生
   `MessageBoxW("Initialization error 3")` 后 `ExitProcess(0xdeadc0de)`，但全程
   0 次镜像写入，没有可 dump 的载荷）、(b) 另一个 x86 变体（`6fe`，假 kernel32
   解析没走通、0 API 后跳进 `.rsrc` 零页）、(c) 被虚拟化成字节码的函数本身
   （解出的镜像里没有它们）。
5. **加壳样本需要更多预算**：x86 UPX notepad（307KB）解包需要约 2.8M 条指令 /
   2.5s；核心默认 2M/1.5s 不够，vmunpack 默认提到 6M/2.5s 才够；VM 路径自动
   提到 ≥12M 条、2.5s。超过 3s 的样本按预算停机，如实报 `max_seconds`。
6. **x64 DLL 的 TEB 是假的**：TLS、SEH、模块链表都是零/空环；部分 DLL 在
   DllMain 里做真实初始化会崩（SysWOW64 良性 DLL 崩溃 99/200，多数是 x86
   老 DLL 的初始化路径）。
7. **.NET / VB6 / 驱动**：.NET 的 EP 是 `jmp _CorExeMain`，模拟器无法进入 CLR；
   VB6 依赖 MSVBVM60 序号导出；驱动入口不是普通用户态 DllMain——这些都应该
   在接线时直接标 `unsupported`，不要浪费预算。
8. **dump 不是原厂文件**：IAT 不重建、节表不恢复、UPX 资源保持内存位置；
   递归扫描可以用，但不能当「原始载荷」做哈希比对。

---

## 6. 与真实沙箱的差距

| 维度 | 本实现（unicorn） | 真实沙箱（Cuckoo/PE-sieve 等） |
|---|---|---|
| 执行环境 | 纯用户态指令解释，无系统调用 | 真机/虚拟机，真实内核对象 |
| API | 290 个 Python 桩，近似返回 | 完整 Win32/内核 |
| 反调试/反 VM | 只能模拟 IsDebuggerPresent 等少数调用返回 0 | 可被样本真实检测到 |
| 解包能力 | UPX 与「重定位+解密」型 x86 VMProtect 1.70 有效；x64 虚拟化/完整 devirt 无效 | 真机脱壳 + 内存扫描 + IAT 重建 |
| 行为覆盖 | 只能看到崩溃前的 API | 完整进程生命周期 |
| 速度 | ~0.1s/样本（2M 指令预算）；VM 路径 0.6–1.4s（x86）/2.9s（x64 PYArk） | 分钟级，需虚拟机 |
| 安全 | 无系统调用、无落盘、无网络 | 需要隔离环境 |

结论：**Receptor 是「静态模型之外的补充证据」，不是沙箱替代品**。它适合在
扫描时对少量可疑/加壳样本做二次取证，不适合作为主力判定引擎。

---

## 7. 主引擎怎么接线（供 Lead）

> 按要求，本轮**没有修改** `dreamav/scan/engine.py`、`dreamav/packers/enzyme.py`。

### 7.1 Enzyme 第 3 层

在 `EnzymeEngine.unpack()`（或主引擎调用它的地方）里增加一步，位置放在
UPX/容器/嵌套 PE 之后、递归扫描之前：

```python
from dreamav.packers.vmunpack import vm_unpack, looks_like_strong_packer

# 只在「疑似 VM/强壳」时跑，UPX 交给第 2 层
if looks_like_strong_packer(blob, hint):
    for candidate in vm_unpack(blob, hint=hint, budget={"max_seconds": 2.5, "max_insns": 12_000_000}):
        # 与 enzyme.UnpackCandidate 合并；kind 为 "vm-memory"（VM 系壳）或
        # "memory-image"（UPX/一般内存镜像）
        ...
```

要点：

- `vm_unpack()` 返回 `list[UnpackedCandidate]`（`.data/.kind/.note/.source/.sha256`），
  解不出就是空列表，不会抛异常（内部全部转成结果/原因）；
- 需要原因时用 `vm_unpack_detailed()`，返回 `attempted/reasons/stopped_reason/insns/
  api_calls/api_names`；VM 系壳会自动走「假 kernel32 + 堆镜像重建」路径；
- 门槛默认：壳名 hint、VMProtect/Themida/Enigma 等强壳节区名、入口 PEiD 强壳
  签名、可执行节区熵 ≥7.2；**纯 UPX 明确排除**（第 2 层有官方 `-d`）；
- VM 候选的 kind 是 `vm-memory`：它是按原节表从堆镜像重建的 PE，`.text/.data`
  等已解密，但 **IAT/节头沿用原文件、未重建**；d9ea 这类只解出一部分节区的
  候选会在 note 写「部分节区未映射，空洞补 0」；
- 建议把 `report.candidates` 的 note 一起写入报告，例如
  `从堆中重定位镜像重建（EP 节区 0x1000 熵 7.98→6.62，4 个节区已解密）`。

### 7.2 Receptor

建议只在「可疑/恶意/加壳」路径上调用，避免全量扫描多花 0.1–1.5s：

```python
from dreamav.scan.receptor import analyze

r = analyze(data, hint=packer_name)
if r.emulated:
    # r.score ∈ [0,1]，r.categories 是各类别证据
    # 建议：score >= 0.9 且类别含 injection/dropper → 至少抬到「可疑」，
    # 但不要单独凭 Receptor 把样本判死；它也可能漏（大多数样本崩溃在初始化）。
    ...
```

接线建议：

1. **缓存**：按 `sha256` 缓存 Receptor 结果，避免同一文件多次模拟；
2. **多进程**：单样本 0.1–1.5s，批量扫描请用 `ProcessPoolExecutor`（测试脚本
   已验证 10 worker 跑 600 样本约 15–20s，视机器负载而定）；
3. **评分策略**：把 `r.score` 作为「行为证据分」参与融合时，建议只用于
   **上调可疑度**（上限到 suspicious），不要用它下调模型分；Receptor 的
   0 分不代表清白（98/200 恶意样本崩溃在初始化）；
4. **报告字段**：写入 `receptor: r.to_dict()`，至少包含 `score/categories/emulated/
   stopped_reason/insns/elapsed_ms`，让分析师能区分「没行为」和「没跑起来」；
5. **性能**：对 x64 大文件（PYArkClient 13.8MB）解析+映射约 1.5s；建议对
   >32MB 或 .NET/VB6/驱动直接跳过并标注原因。

---

## 8. 复现与产物

```powershell
# 全量（UPX + VMProtect + 普通恶意 + 50 轨迹 + 200+200 AUC，约 2–3 分钟）
.venv\Scripts\python.exe tools\test_emulator.py --section all --workers 10

# 只跑脱壳
.venv\Scripts\python.exe tools\test_emulator.py --section upx
.venv\Scripts\python.exe tools\test_emulator.py --section vm

# 只跑区分度
.venv\Scripts\python.exe tools\test_emulator.py --section receptor --workers 10
```

产物：

- `data/cache/_emu_test/emu_eval.json`：全部原始数字（含每样本 score/stop/耗时）；
- `data/cache/_emu_test/upx_*.exe`、`*.ref`：UPX 测试样本与 `upx -d` 参考（测试产物）；
- `data/cache/_emu_test/vm_candidates.json`：语料强壳扫描清单（500 条，含 PEiD 命中；
  如果不存在，`test_emulator.py` 会现场扫一遍语料并生成，约 10–20 秒）。

依赖：unicorn 2.1.4、pefile、capstone、yara-python；**没有安装 speakeasy/qiling**，
没有引入额外运行时依赖。

---

## 9. 已知限制与下一步

1. **VM 系壳只解出「重定位+解密」型**：x86 VMProtect 1.70 解出 3/5；x64
   PYArkClient（VM handler 循环，200M 条 track_writes 下仍无镜像写入，只弹
   应用初始化错误 3）和 `6fe` 变体仍无解；跨 11 个壳家族随机抽样只有 4/33
   产出可扫描 PE。被虚拟化成字节码的函数需要 devirtualization/真机，本轮不
   声称支持。
2. **IAT 未重建**：dump 里的导入表是壳/loader 留下的布局，递归扫描能看代码和
   字符串，但「导入表特征」不可信；下一步可做 Scylla 式的 IAT 重建。
3. **x64 覆盖弱**：SysWOW64 良性 DLL 崩溃 99/200，x64 的 TLS/SEH/模块链是假的；
   现在 PEB Ldr 已挂假 kernel32/ntdll/user32，导出名取自本机系统 DLL，并补了
   `LdrLoadDll`/`RtlInitUnicodeString`/`NtAllocateVirtualMemory` 等 NT 语义，
   PYArkClient 仍只到初始化错误 3、没有原生镜像。下一步是真正的 VM handler
   还原，而不是继续加 API 桩。
4. **API 桩语义有限**：`ReadFile` 永远 EOF、`RegQueryValueEx` 永远不存在、
   `GetProcAddress` 对未知 API 返回 0 桩；需要真实文件/注册表内容的样本会走偏。
5. **未建模 API 的 stdcall 清理是启发式**：可以用导入库/.pdata 或更多 API
   签名表降低栈偏移风险。
6. **Receptor 召回只有 14%**：主要瓶颈是崩溃率（98/200）。下一步优先补
   CRT/加载器 API、模块链表、x64 运行环境；行为类别公式可以再校准，但不应
   用「崩溃」本身当恶意信号（那是模拟器缺陷，不是样本行为）。
7. **没有真机对照**：本轮所有数字都是模拟器自身的结果，没有与 Cuckoo/PE-sieve
   的同一批样本对照；如果要做「模拟 vs 真机」的行为一致性，需要另开实验。
8. **VM 路径是「假系统」**：假 kernel32/ntdll/user32 与 PEB Ldr 会让样本走到
   真实 Windows 上可能不走的路径，VM 候选里的原生 API 调用只能当「样本确实
   包含这些代码」的证据，不能当完整行为沙箱结论；候选仍沿用原文件 IAT/节头，
   使用前要标注。
9. **完全虚拟化样本没有 native PE 可 dump**：PYArkClient 的 200M 条探测证明
   运行期 image_writes=0、只有 4KB VM 上下文，VM 只解释字节码；这不是「再跑
   久一点」能解决的，必须做 VM handler 识别/指令还原，或换真机沙箱。本机
   绝对禁止运行样本的约束下，不能用真机补这条路径。

# 终止前内存取证与 PEB 模块遍历（forensics）

日期：2027-01-01
模块：`dreamav/forensics.py`、`dreamav/scan/process_actions.py`

## 1. 目标

从网络连接视图或响应动作结束可疑进程前，先只读采集可执行/私有内存与 PEB 模块清单，落盘为带 SHA-256 的本地证据包，避免“先杀进程、现场全丢”。对应“1-10”中的第 3、4 项。

## 2. 已实现能力

- **PEB 模块遍历**：`snapshot_peb(pid)` 通过 `NtQueryInformationProcess(ProcessBasicInformation)` 取 PEB 地址，读取 `PEB->Ldr->InLoadOrderModuleList`（支持 x64 与 WOW64 x86 偏移），返回 DllBase / SizeOfImage / 完整路径 / 模块名。
- **PEB 异常分析**：`analyze_peb_modules` 检测：空模块列表、缺少 `ntdll.dll`/`kernel32.dll`、核心模块基址或大小无效、同名模块多基址加载、系统 DLL 从非 System32/SysWOW64 加载、用户可写/临时目录模块、MagicDot 尾部点/空格路径伪装（复用 `magicdot.py`）。
- **内存区域枚举**：`iter_memory_regions` 调用 `VirtualQueryEx`（x64/x86 结构偏移）；`collect_memory_map` 标记私有 RWX/RX/RW 与 Guard 页等可疑区域。
- **有界内存转储**：`dump_process_memory` 跳过镜像区/无访问页与不可读区域，按 `max_total_bytes`、`max_region_bytes`、`max_regions` 封顶，写 `region_*.bin` 和 `manifest.json`（每区 SHA-256、保护属性、类型、是否可疑、读取错误）；支持 `only_suspicious` 与 `include_images`。
- **终止前自动取证**：`pre_termination_capture(pid, out_dir=..., reason=...)` 默认仅采集可疑私有可执行/可写区域，上限 16 MiB，落盘到 `DATA_DIR/forensics/pid<pid>_<时间>_<自身pid>/`。
- **接入终止流程**：`dreamav.scan.process_actions.terminate(...)` 在 `proc.terminate()` 之前同步调用 `pre_termination_capture`，结果摘要写入 `process_actions.jsonl` 审计和返回值；取证失败不影响终止动作（只记录错误），可通过 `capture_forensics=False` 关闭。参数：`forensics_dir`、`max_forensics_bytes`。

## 3. 低误报/安全边界

- 对目标进程只读：`OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION)`、`ReadProcessMemory`、`VirtualQueryEx`、`NtQueryInformationProcess`，无写内存、无注入、无远程线程。
- PEB 分析只对核心 DLL/系统 DLL/临时目录/MagicDot 等明确异常报警；普通 Python 进程（当前进程实测）0 findings。
- 内存转储有硬上限，默认自动取证只取可疑区域并封顶 16 MiB，避免大进程耗尽磁盘。
- 受保护进程/更高权限进程可能 `OpenProcess` 失败；自动取证返回 `ok=false` 和错误原因，不阻塞终止，也不伪造成功。

## 4. 测试

- `tests/test_forensics.py`：合成 x64 PEB 链表遍历、PEB 异常正反例、活体当前进程 PEB 快照（实测包含 `ntdll.dll`、`kernel32.dll` 与当前 Python 可执行文件）、内存区域分类、有界转储与 SHA-256 校验、失败 PID 优雅返回。
- `tests/test_process_actions.py`：拒绝关键 PID/自身/PID 0，以及 monkeypatch 取证函数后验证 `terminate()` 在终止前调用取证并把摘要带入返回值。
- 结果：`tests/test_forensics.py` 6 passed；`tests/test_process_actions.py` 4 passed；与 `test_task_hijack_071.py`、`test_wmi_path_075.py` 合计 24 passed。
- 未对真实恶意进程或受保护进程做实机转储；当前为非管理员环境，仅验证了当前进程 PEB 与合成转储路径。

# KSword 的 PPL 设置是怎么实现的

> 结论：KSword 不是调用某个官方“设置 PPL”API，而是由内核驱动直接改目标进程
> `EPROCESS` 的三个保护相关字节：`Protection`、`SignatureLevel`、
> `SectionSignatureLevel`。这是 PPLcontrol 一类的 ARK 技巧，不是 Microsoft
> 反恶意软件/ELAM 授权，也不等于真正的 PPL 启动信任链。

## 1. 协议和入口

KSword 的共享头 `shared/driver/KswordArkProcessIoctl.h` 定义了：

```c
IOCTL_KSWORD_ARK_SET_PPL_LEVEL
```

请求结构是：

```c
typedef struct _KSWORD_ARK_SET_PPL_LEVEL_REQUEST {
    unsigned long processId;
    unsigned char protectionLevel;   // Type 位 0-2, Audit 位 3, Signer 位 4-7
    unsigned char reserved[3];
} ...
```

`protectionLevel` 直接使用 Windows `PS_PROTECTION` 的单字节布局：

- `Type=1`：PPL（`PsProtectedTypeProtectedLight`）
- `Type=2`：PP（`PsProtectedTypeProtected`）
- `Signer=3`：Antimalware（PPL 常用的签名者类型）
- `Signer=4/5/6/7/8`：LSA/Windows/WinTcb/WinSystem/App

## 2. 内核驱动实际做了什么

在 `KswordARKDriver/src/features/process/process_actions.c` 中：

1. `KswordARKDriverSetProcessPplLevelByPid()` 校验 PID、Protection Type 和 Signer；
2. 根据 Signer 映射出两个签名级别：
   - `SignatureLevel`
   - `SectionSignatureLevel`
3. 调用 `KswordARKProcessPatchProtectionByDynData()`。

在 `KswordARKDriver/src/features/process/process_extended.c` 中：

1. 优先从 `PsGetProcessProtection` / `PsGetProcessSignatureLevel` 等导出函数的
   指令形态恢复 `EPROCESS.Protection` / `EPROCESS.SignatureLevel` 偏移；
2. 偏移不可用时回退到 DynData/PDB profile；
3. 用 `RtlCopyMemory` 直接写目标 `EPROCESS` 的：
   - `Protection`
   - `SignatureLevel`
   - `SectionSignatureLevel`
4. 写入后回读校验，失败返回具体 NTSTATUS。

对应的私有设置函数在 `process_actions.c` 中明确写着
“PPLcontrol-style direct EPROCESS patching”。

## 3. 这意味着什么

- **不是官方 PPL**：没有 Microsoft 反恶意软件/ELAM 签名，也没有
  `PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL` 或
  `NtSetInformationProcess(ProcessProtectionInformation)` 的正规创建链。
  KSword 自己也是直接改 `EPROCESS`。
- **只影响内核对象保护判定**：内核打开进程/线程句柄时主要看
  `EPROCESS.Protection`；把字节改成 PPL/PP 后，普通管理员进程可能拿不到
  高权限句柄，看起来“杀不掉”。
- **不是不可逆的安全边界**：任何有内核写能力的驱动都可以改回去；它挡不住
  内核级攻击者、PPL 反恶意软件或带 Microsoft 签名的 ELAM 组件。
- **签名级别有副作用**：改 `SignatureLevel/SectionSignatureLevel` 会影响该进程
  后续加载映像/动态代码的判定；映射表不匹配可能让进程无法加载 DLL。
- **版本相关**：`EPROCESS` 偏移随 Windows 版本变化。KSword 用导出函数形态
  + DynData/PDB 校验；没有可靠偏移时必须返回不支持，不能硬编码猜测。

## 4. DreamAV 0.30.1 的实验性实现（self-only）

DreamAVKernel 0.13.10 已加入 **只对调用方进程生效** 的同类能力，而不是任意 PID：

- IOCTL `0x818 SET_SELF_PROTECTION` / `0x817 GET_SELF_PROTECTION`；
- 通过导出函数 `PsGetProcessProtection` / `PsGetProcessSignatureLevel` 的
  指令形态解析偏移，再用当前进程活体字节校验；解析失败返回
  `STATUS_PROCEDURE_NOT_FOUND`；
- 写入 `Protection=0x31`（PPL Light / Antimalware signer）、
  `SignatureLevel=0x07`、`SectionSignatureLevel=0x07`，回读校验；
- 保存原三字节，关闭时恢复；只接受当前进程，不提供任意 PID 接口；
- UI「驱动后端 → 实验性 PPL 近似自保护」默认关闭，需管理员 + 弹窗确认。

真机验证（2026-12-12 23:57，测试签名驱动 0.13.10）：

- `self_ppl_probe_final.json`：`ok=true`；启用后 `0x31/7/7`，关闭后 `0x00/0/0`；
- 保护期间，同一台机器上的非 PPL 辅助进程调用
  `OpenProcess(PROCESS_TERMINATE)` 失败，`WinError=5 (ACCESS_DENIED)`；
- 服务已停止/删除，无蓝屏；证据在
  `evidence/kernel_memory_validation/self_ppl_probe_final.json`。

仍然是 **PPLcontrol 式近似自保护**，不是 Microsoft PPL/ELAM；任何内核驱动仍可改回，
测试签名不授予 PPL/ELAM 信任。没有做任意 PID、PatchGuard/HVCI/Driver Verifier
压力验证，不能作为正式发布自保护。

### 4.1 自保护带来的 ETW-TI 访问（2026-12-13 验证）

`0x31/7/7` 让调用方满足 ETW-TI 的 PPL-AM 检查，因此同一个进程可以：

1. `StartTraceW` 创建实时会话；
2. `EnableTraceEx2` 订阅 `Microsoft-Windows-Threat-Intelligence`
   （`{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`）；
3. 消费内核 `EtwTiLog*` 写入的跨进程内存/线程事件。

实测：

- Python 探针：`StartTraceW=0`、`EnableTraceEx2=0`、`tracerpt` 解析出 **440** 条
  TI 事件；`evidence/kernel_memory_validation/etw_ti_ppl_probe_20261213-002038.json`。
- Rust sidecar `--provider etw-ti --self-ppl --duration 8`：退出码 0、
  **342** 条 TI 事件、`schema_errors=0`，退出后 `self_protection_after=0x00`；
  `evidence/kernel_memory_validation/etw_ti_sidecar_20261213-004916.json`。

### 4.2 打开每进程 VmLogging 后能看到真实跨进程事件

只订阅 TI 还不够：默认每个进程的 `ProcessEnableReadWriteVmLogging`（class 87）
可能关闭，READVM/WRITEVM 事件就不会发。该 class 在 Windows 11 上要求
PPL-Antimalware，因此自保护进程可以打开它：

- 对当前进程调用 `NtSetInformationProcess(NtCurrentProcess(), 87, flags=0x3)`
  返回 `STATUS_SUCCESS`；
- 对子进程同样返回 0，随后一次 **只读** 的 `ReadProcessMemory` 捕获到
  `READVM_REMOTE`（事件 13）：`event_ids={"0":2,"1":1,"6":167,"13":1}`，
  `remote_read_event_seen=true`；
  `evidence/kernel_memory_validation/kernel_memory_summary_20261213-005755.json`。
- Rust sidecar 增加 `--enable-vm-logging`：周期性枚举进程并打开日志（实测
  `passes=1 enabled=375 failed=10`），配合 `--keywords 0xAFCCC` 只订阅跨进程/
  内核调用方事件：10 秒捕获 **1,437** 条（事件 13 = 1,409，事件 14 = 28），
  NDJSON 1.35 MB，`threat_hits=1,437`；
  `evidence/kernel_memory_validation/kernel_memory_summary_20261213-010023.json`。
- Guard 端到端：`etw_ti=on` 时 sidecar 自保护 `0x31/7/7`，Guard
  `raw_events=326, hits=326`，实际产生 `threat` 告警并成功停止；
  `evidence/kernel_memory_validation/kernel_memory_summary_20261213-010047.json`。

边界：这仍是未授权路径，不是 Microsoft 的 PPL/ELAM 信任；BYOVD/内核漏洞可以
清空 `EtwThreatIntProvRegHandle` 或改回 EPROCESS 字节。Guard 的 ETW-TI 源只做
异步告警（每分钟最多 60 条，其余计入 suppressed），不提供内核阻断；每次启动
都需要驱动 + 管理员。打开全进程 VmLogging 会增加内核日志开销，这是 EDR 式取舍。

## 5. 对 DreamAV 的建议

不建议把“任意 PID 设为 PPL”做成默认功能，原因：

1. 它绕过 Windows 的保护进程信任模型，容易被安全软件/EDR 视为规避行为；
2. 测试签名驱动改 `EPROCESS` 没有 WHQL/微软授权，不能对外宣称“PPL/ELAM”；
3. 版本偏移错误会直接蓝屏；
4. 真正的自保护应优先用现有 `ObRegisterCallbacks` 句柄权限削减，再考虑
   Microsoft 签名的 ELAM/PPL 路径。

如果确实要做，建议限定为（本轮已按此限定实现 self-only）：

- 只允许保护 **DreamAV 自己**（调用方进程），不接受任意 PID；
- 默认关闭，显式管理员确认；
- 先解析并校验偏移，失败就返回不支持，不猜；
- UI 明确标注“实验性 PPL 近似自保护，不是 ELAM/PPL 授权”；
- 提供恢复/退出路径，并做 Driver Verifier + VM 快照测试。

## 6. 参考

- [KSword 项目](https://github.com/KSwordDEV/KSword)
- [KSword 功能技术文档](https://ksword.dev/learn/?doc=docs%2F%E5%8A%9F%E8%83%BD%E6%8A%80%E6%9C%AF%E6%96%87%E6%A1%A3.md)
- [KswordArkProcessIoctl.h](https://github.com/KSwordDEV/KSword/blob/main/shared/driver/KswordArkProcessIoctl.h)
- [process_actions.c](https://github.com/KSwordDEV/KSword/blob/main/KswordARKDriver/src/features/process/process_actions.c)
- [process_extended.c](https://github.com/KSwordDEV/KSword/blob/main/KswordARKDriver/src/features/process/process_extended.c)

本文只记录实现方式，不复制 KSword 的 GPL 源码；DreamAV 的实现为独立编写的 self-only 实验代码，仍需正式安全评审。

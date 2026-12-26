# 2026-12-26 DreamAVArp 首次安装蓝屏事故分析与修复

## 1. 结论摘要

- 事故时间：`2026-12-26 18:35:36.937`（本机时间，来自内核转储）。
- 触发动作：在 Windows 11 `10.0.26200.9974` 主机上，通过 `install-arp.ps1` 调用 `netcfg -l DreamAVArp.inf -c p -i DreamAVArp`，首次安装并加载 `DreamAVArp.sys 1.0.0`。安装前该主机 **不是隔离测试虚拟机**，这违反了驱动自身 README/需求文档的隔离验证约束；即使用户已授权加载驱动，也不应把未实机验证的 NDIS LWF 直接装到正在使用的主机。
- BugCheck：`0x0000001E KMODE_EXCEPTION_NOT_HANDLED`，异常码 `0xC0000005`（读访问冲突），故障指令地址 `fffff80048c20793`。
- 精确符号化结果：`ndis!ndisOidRequestComplete+0x273`，指令 `mov eax, dword ptr [rcx+0x20]`，当时 `rcx = 0`，读取地址 `0x20`，属于空指针解引用。WER 的响应桶为 `AV_ndis!ndisOidRequestComplete`。
- 直接故障代码位于 Windows 自身的 NDIS，但触发路径来自我们的驱动代码缺陷：`DreamAVArp` 注册了并不需要的常规/直接 OID 回调，并在回调里把 NDIS 传入的原始 `NDIS_OID_REQUEST` **未经克隆**直接传给 `NdisFOidRequest` / `NdisFDirectOidRequest`，随后把非 `PENDING` 状态原样返回给 NDIS。这违反 NDIS 过滤驱动 OID 转发契约。
- 修复方向：`DreamAVArp` 只检查以太网帧，不消费也不产生 OID 请求，因此不注册任何 OID 回调，让 NDIS 在 OID 路径上直接绕过本过滤器；同时修复收包低资源路径和收发完成标志映射的静态契约问题。
- 修复后仅进行了代码测试、WDK Release 编译/静态分析、测试签名验证；**修复后的驱动没有安装、启动或加载**，运行时有效性仍需在隔离虚拟机中用 Driver Verifier、OID 压力与 NDIS 重绑定测试确认。

## 2. 现场与时间线

| 时间 | 事件 |
| --- | --- |
| 18:34:47–18:34:49 | 将 `DreamAVWfp` 从 1.2.0 升级到 1.8.0；服务 RUNNING，版本/能力探测正常。 |
| 18:35:08–18:35:09 | 安装并挂载 `DreamAVGuard 0.1.0`；`fltmc filters` 显示正常，状态端口可读。 |
| 18:35:21 | 第一次 ARP 安装因 `install-arp.ps1` 缺少 UTF-8 BOM、Windows PowerShell 5.1 解析中文失败而退出，未安装驱动。 |
| 18:35:31–18:35:35 | 修正副本的编码后再次以 UAC 提升启动 ARP 安装；安装日志文件在崩溃时只留下 55 个零字节（未刷新）。 |
| 18:35:36.937 | 内核写入蓝屏转储；`DreamAVArp` 已在模块列表中（`fffff80044bd0000`–`fffff80044bdc000`）。 |
| 18:37:29 | 系统重新启动；`DreamAVArp` 服务不存在。 |
| 18:40 | 用户明确撤销加载驱动的授权；此后停止一切驱动加载/安装/启动操作。 |

崩溃前系统已连续运行约 1 天 9 小时 52 分钟；前一次蓝屏转储是 12 月 16 日，与本轮无关。

## 3. 转储证据

原始证据保存在工作产物目录 `artifacts/bsod-20261226/collected/`（未提交到仓库）：

- `122626-21734-01.dmp`（1,428,644 字节，由提权只读复制得到）；
- WER `Report.wer` 与 `setupapi.dev.log` 副本；
- `cdb-*.txt`：使用 WDK Debuggers 10.0.26100.9169 的离线分析；
- `symbols/ndis.pdb/9F5D711A38FD7E0C5FDA9B0CD4E76C491/ndis.pdb`：与本机 `C:\Windows\System32\drivers\ndis.sys` 的 CodeView RSDS 标识 `{9F5D711A-38FD-7E0C-5FDA-9B0CD4E76C49}`、Age 1 匹配，使 `ndis.sys` 内部符号可以离线解析。

关键字段：

```text
BUGCHECK_CODE:  1e
BUGCHECK_P1:    ffffffffc0000005
BUGCHECK_P2:    fffff80048c20793
BUGCHECK_P3:    ffffed038c645de8
BUGCHECK_P4:    ffffed038c645600
ImageSize:      001C4000, CheckSum: 001CAB16, Timestamp: 3727FCF1
```

异常上下文（`.cxr ffffed038c645600`）：

```text
rax=0000000000000000 rbx=ffffed038c646180 rcx=0000000000000000
rdx=ffff868b4f2b29a0 rsi=ffffed038c646a90 rdi=ffff868b51ed7010
rip=fffff80048c20793 rsp=ffffed038c646020 rbp=0000000000000000
 r8=ffff868b978f2cb8  r9=ffff868b978f2cb8 r10=fffff800b4f47f40
r11=0000000000000000 r12=0000000000000000 r13=ffff868b978f2a20

ndis!ndisOidRequestComplete+0x273:
mov eax,dword ptr [rcx+20h]  ds:002b:00000000`00000020=????????
```

故障对象是在 `ndisFDoOidRequestInternal` 栈帧中构造的本地请求跟踪结构；其中 `[rsi]`（`rsi = ffffed038c646a90`）是正在完成的 `NDIS_OID_REQUEST`：

```text
RequestType = 2 (NdisRequestQueryStatistics)
DATA.QUERY_INFORMATION.Oid = 0x00020106 (OID_GEN_STATISTICS)
```

调用关系（`kb` 的可靠部分）：

```text
#  RetAddr              Call Site
00 fffff800`48c20e3d   ndis!ndisOidRequestComplete+0x273
01 fffff800`b4edbef4   ndis!ndisFDoOidRequestInternal+0x40d
```

`ndisFDoOidRequestInternal` 在调用过滤器 OID 回调后，对非 `PENDING` 的返回状态走到 `+0x408` 的同步完成分支，进入 `ndisOidRequestComplete`；后者在构造 ETW 跟踪事件时读取已被清空的请求指针，触发空指针解引用。也就是说，**直接崩溃点是 NDIS 完成路径中一处缺少空值保护的代码**，但把请求送进这条路径的是我们的非契约用法。

转储模块列表中同时存在已加载的 `DreamAVKernel`、`DreamAVFilter`、`DreamAVWfp`、`DreamAVGuard`、`DreamAVApiGuard` 和 `DreamAVArp`；栈上没有 DreamAVArp 的返回地址。结合时间线，新增的变量是 NDIS LWF `DreamAVArp`；WFP/Guard 在崩溃前已正常存活数十秒，但不能仅凭此完全排除共享 NDIS 路径上的组合因素。

## 4. 代码根因

### 4.1 主因：未克隆就转发原始 OID 请求

修复前的 `driver/DreamAVArp/Driver.c`（`6deb2d5` 基线）：

```c
static NDIS_STATUS DreamAVArpOidRequest(NDIS_HANDLE FilterModuleContext,
                                        PNDIS_OID_REQUEST OidRequest)
{
    ...
    return NdisFOidRequest(ctx->NdisFilterHandle, OidRequest);
}

static NDIS_STATUS DreamAVArpDirectOidRequest(NDIS_HANDLE FilterModuleContext,
                                              PNDIS_OID_REQUEST OidRequest)
{
    ...
    return NdisFDirectOidRequest(ctx->NdisFilterHandle, OidRequest);
}
```

并在 `DriverEntry` 中把 `OidRequestHandler`、`OidRequestCompleteHandler`、`CancelOidRequestHandler`、`DirectOidRequestHandler`、`DirectOidRequestCompleteHandler`、`CancelDirectOidRequestHandler` 全部注册为转发函数。

Microsoft 的 NDIS 文档明确要求：

- [Filtering OID Requests in an NDIS Filter Driver](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filtering-oid-requests-in-an-ndis-filter-driver)：过滤器把 OID 请求转发给下层前，必须先用 `NdisAllocateCloneOidRequest` 分配自己的请求副本；不能把上层传入的原始 `NDIS_OID_REQUEST` 直接交给 `NdisFOidRequest`。
- [Example boilerplate for handling Regular or Direct OID requests](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/example-boilerplate-for-handling-regular-or-direct-oid-requests)：正确流程是“保存原始请求到副本的 `SourceReserved` → `NdisFOidRequest(ClonedRequest)` → 若同步完成则手动进入完成处理 → 复制回结果并 `NdisFreeCloneOidRequest` → 用原始请求调用 `NdisFOidRequestComplete`”，并且 `FilterOidRequest` 对上层返回 `NDIS_STATUS_PENDING`。
- [FILTER_OID_REQUEST](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_oid_request) / [NDIS_FILTER_DRIVER_CHARACTERISTICS](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_filter_driver_characteristics)：OID 回调是可选的，不需要处理 OID 的过滤器应把对应成员设为 `NULL`，NDIS 会绕过它。

`DreamAVArp` 只解析以太网 ARP 帧，完全没有理由参与 OID 处理。它却注册了六个回调并直接转发原请求；NDIS 在 `ndisFDoOidRequestInternal` 中随即以非 `PENDING` 状态进入 `ndisOidRequestComplete` 的同步完成/跟踪分支。这是本次蓝屏在代码层面的根因。

### 4.2 次因：接收低资源路径违反 NBL 所有权契约

旧代码在 `ReceiveFlags` 含 `NDIS_RECEIVE_FLAGS_RESOURCES` 时，仍会把链拆成 `allowedHead` / `dropHead`、对丢弃项调用 `NdisFReturnNetBufferLists`，并把修改后的子链交给 `NdisFIndicateReceiveNetBufferLists`。而 [FILTER_RECEIVE_NET_BUFFER_LISTS](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-filter_receive_net_buffer_lists) 要求：

- 设置 `RESOURCES` 时 NDIS 在回调返回时立即收回所有权；
- 过滤器必须保留**原始** NBL 链，不能保留/重链后不恢复；
- 丢弃缓冲区时，若 `RESOURCES` 已设置，应不采取返回动作直接返回，而不是调用 `NdisFReturnNetBufferLists`。

该缺陷在本次安装时尚未触发（驱动默认 `g_ArpMode = OFF`，收包路径直通、不会重链），但一旦用户把 ARP 模式切到 MONITOR/BLOCK，低资源收包就可能造成 NBL 双重归还/列表破坏，属于必须一并修复的同类内存安全问题。

### 4.3 次因：完成/归还标志映射不完整

- 发送路径丢弃 NBL 时，只根据 IRQL 设置了 `NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL`，丢掉了 `SINGLE_QUEUE` 与 `SWITCH_SINGLE_SOURCE` 到完成标志的映射。
- 接收丢弃路径只映射了 `DISPATCH_LEVEL`，丢掉了 `SINGLE_QUEUE` 与 `SWITCH_SINGLE_SOURCE`。
- NDIS 收发/归还三类标志位布局不同（如 receive 的 `RESOURCES` 是 `0x2`，return 的 `SINGLE_QUEUE` 也是 `0x2`），必须显式映射，不能直接复用。

### 4.4 安装脚本编码缺陷（非蓝屏根因）

`driver/install-arp.ps1` 为无 BOM UTF-8，Windows PowerShell 5.1 会把中文消息按 ANSI 解码，出现字符串引号被吞掉的语法错误（18:35:21 第一次安装即因此失败）。本次修复为该脚本加上 UTF-8 BOM，使其可被 Windows PowerShell 5.1 正常解析。该问题只影响安装脚本，不会造成内核蓝屏。

## 5. 本次修复

分支：`fix/arp-ndis-oid-crash`（独立 worktree，不改动正在使用的 `main` 工作区）。

1. `driver/DreamAVArp/Driver.c`
   - 删除 `DreamAVArpOidRequest`、`DreamAVArpOidRequestComplete`、`DreamAVArpCancelOidRequest`、`DreamAVArpDirectOidRequest`、`DreamAVArpDirectOidRequestComplete`、`DreamAVArpCancelDirectOidRequest`。
   - `NDIS_FILTER_DRIVER_CHARACTERISTICS` 对应六项保持零值（`NULL`）；`NdisFRegisterFilterDriver` 因此让 NDIS 在 OID 路径绕过 ARP 过滤器。不引入克隆/拷贝/完成状态机，避免在未做 VM 实测前增加新的生命周期复杂度。
   - 新增 `DreamAVArpSendCompleteFlags()` 与 `DreamAVArpReceiveReturnFlags()`，显式映射 `DISPATCH_LEVEL`、`SINGLE_QUEUE`、`SWITCH_SINGLE_SOURCE`（仅映射 NDK 头文件存在对应位的方向：`SWITCH_DESTINATION_GROUP` 没有对应 return/complete 位，不伪造标志）。
   - `DreamAVArpReceiveNetBufferLists` 在 `g_ArpMode != OFF` 且 `NDIS_RECEIVE_FLAGS_RESOURCES` 置位时，按原样 `NdisFIndicateReceiveNetBufferLists(..., NumberOfNetBufferLists, ReceiveFlags)` 直通并立即返回，不重链、不调用 `NdisFReturnNetBufferLists`。这是有意的低资源 fail-open 路径，已在代码注释与本文档记录；如需在此路径仍阻断，必须另行设计安全的复制/恢复策略并在 VM 验证。
2. `tests/test_arp_ndis_contract.py`
   - 静态检查 ARP 驱动不再注册六个 OID 回调，也不存在 `NdisFOidRequest`/`NdisFDirectOidRequest` 等转发调用；
   - 检查 RESOURCES 守卫在拆链之前且包含原链直通；
   - 检查完成/归还标志的显式映射；
   - 检查 `install-arp.ps1` 具备 PowerShell 5.1 所需的 UTF-8 BOM。
3. `driver/install-arp.ps1`：添加 UTF-8 BOM；仅做 PowerShell 语法解析检查，没有执行安装。

## 6. 已执行验证（均不加载驱动）

| 检查 | 结果 |
| --- | --- |
| `pytest -q tests/test_arp_ndis_contract.py tests/test_boot_arp_clients.py` | 10 passed（修复后） |
| WDK Release 编译 `build-arp.ps1 -Configuration Release -TestCertificateThumbprint ...` | 成功；`DreamAVArp.sys` 20,424 字节，`build-info.json` 中 `driver_source_diagnostics=0` |
| InfVerif / Inf2Cat | 成功，Errors: None，Warnings: None |
| 测试签名 | `.sys` / `.cat` 均为 `Valid`（本机 `CN=dreamav` 自签名证书，不代表正式发布签名） |
| 二进制导入表 | 旧驱动导入 6 个 OID 转发 API；新驱动 0 个，`NdisF*` 导入由 17 项降至 11 项 |
| 修复后新驱动加载/安装 | **未执行**；用户已撤销授权，本机不再加载任何驱动 |

修复构建产物（本机隔离目录，未提交）：

- `artifacts/arp-oid-fix-20261226/bin/x64/Release/DreamAVArpPackage/DreamAVArp.sys`
  - SHA-256 `16FCC2742E6542FFFBD47969234AC1B15715D524D1A2353A70B47B2AC787A0A8`
- 同目录 `dreamavarp.cat`
  - SHA-256 `D2971629DA2EBEA4B921365756367E31CFF818FFCDF09586E3EEFE1CE3D694E3`

## 7. 仍然存在的风险与后续门槛

1. **运行时未验证**：本次修复的正确性目前只有源码契约、测试和编译层面证据；不能宣称“已修复蓝屏”或“不会蓝屏”。必须在一次性隔离 VM（建议先 Windows 11 26200/26H2 快照，再考虑 Windows 10）中验证：
   - 安装/绑定/重启/卸载循环，至少覆盖多网卡、Wi-Fi、Hyper-V 虚拟交换机场景；
   - 启用 Driver Verifier（NDIS/特殊池/IRQL 检查）与 NDIS 调试日志，同时观察 `ndisOidRequestComplete`、`FilterReceiveNetBufferLists` 的 RESOURCES 路径；
   - 对 `OID_GEN_STATISTICS`、`OID_PNP_*` 等查询做过滤绑定压力测试；
   - 验证 ARP 正常流量、伪造网关、伪造绑定、重复声明、VLAN、高负载及低资源路径。
2. **NDIS 自身缺陷**：反汇编证据显示 `ndisOidRequestComplete` 在 ETW 路径读取已清零指针；不排除其他 NDIS LWF 在相同环境（启用 Microsoft-Windows-NDIS ETW）也会命中。需在隔离环境确认修复后的 bypass 行为，并考虑向 Microsoft 报告该 NDIS 版本缺陷。
3. **INF 与部署方式待复核**：当前 INF 为修改型 LWF、`FilterRunType=2`（可选）、`StartType=3`（手动启动）；Microsoft 的示例对修改型 LWF 使用 `StartType=1`。本次刻意未改成 system-start，以免修复验证前自动随开机加载；正式发布前应在隔离 VM 中确认启动类型、绑定行为和卸载残留（当前主机 DriverStore 中保留 `oem199.inf`，服务不存在，无 `DreamAVArp.sys` 在系统驱动目录）。
4. **清理与授权**：在用户明确要求前，不再操作主机上的驱动服务。若只需移除本次残留的已暂存 ARP 包，可由用户在确认后以提权执行 `pnputil /delete-driver oem199.inf /uninstall`；不要在修复验证前再次执行 `install-arp.ps1`。
5. **流程改进**：后续任何内核驱动安装必须满足：隔离 VM、测试签名可回滚、先加载空策略、Driver Verifier、串行一次一个驱动并记录基线；禁止在用户正在使用的主机上首次加载自研内核驱动。本次误在真实主机执行并导致蓝屏，由本轮操作负责。


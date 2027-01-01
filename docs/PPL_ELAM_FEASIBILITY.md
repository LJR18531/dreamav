# PPL / ELAM / ETW-TI 与测试签名：可行性边界

> 用户提出“PPL/ELAM 也要，测试模式是可行的”。这里必须把技术边界说清楚：
> **测试签名（testsigning）能让测试签名的内核驱动加载，但不会让自签名二进制获得
> PPL、ELAM 或 ETW-TI 的 Microsoft 签名级别。** 本仓库后来用“驱动 patch EPROCESS”
> 的 PPL-like 自保护打通了实验性 ETW-TI 访问；这不是微软 PPL/ELAM 授权，见下文。

## 1. 三件不同的事

| 机制 | 谁决定 | 测试签名能否绕过 | 说明 |
|---|---|---|---|
| 普通内核驱动/minifilter/WFP callout 加载 | Windows 驱动签名策略 | **可以**（testsigning=Yes，且证书被信任） | 只适合隔离 VM；正式分发仍需 WHQL/attestation |
| 官方 PPL（Protected Process Light） | Code Integrity 的签名级别/EKU | **不可以** | 受保护进程映像必须满足 Microsoft 的签名策略；第三方安全产品需要 Microsoft 的 antimalware PPL 签名 |
| PPL-like 自保护（本仓库实验实现） | 内核驱动直接改 EPROCESS 字段 | **可以**（通过 DreamAVKernel） | 只保护当前进程；不是官方信任，重启/任何内核驱动都能还原 |
| ELAM（Early Launch Anti-Malware） | Microsoft ELAM 证书 + 引导策略 | **不可以** | ELAM 驱动需要 Microsoft ELAM 签名；自签名证书不会被 ELAM 加载器接受 |
| 官方 ETW-TI（Threat-Intelligence） | 受保护 provider 的访问控制 | **不可以** | 普通 ETW 可读，但 ETW-TI 需要 PPL/微软授权；不能把普通 ETW 冒充 ETW-TI |
| 实验性 ETW-TI 访问（本仓库验证） | 自保护进程的 `0x31/7/7` + 自建实时会话 | **可以**（经过自保护 patch） | 2026-12-13 实测：`StartTraceW`/`EnableTraceEx2` 返回 0，sidecar 捕获 342 条真实 TI 事件；仍是未授权路径 |

`bcdedit /set testsigning on` 改变的是“允许测试签名驱动加载”的策略，不是“把自签名
证书升级成 Microsoft 反恶意软件证书”。PPL/ELAM 的校验发生在 Code Integrity 的
不同层级，测试模式不会授权这些 EKU。

本仓库的 PPL-like 自保护走的是另一条路：DreamAVKernel 在驱动里解析
`EPROCESS.Protection`、`SignatureLevel`、`SectionSignatureLevel` 的偏移，只对调用方
进程写入 `0x31/0x07/0x07`，退出时还原。KSword 的同类实现也是直接 patch EPROCESS
（`IOCTL_KSWORD_ARK_SET_PPL_LEVEL`），不是微软 PPL/ELAM 授权；本仓库没有复制其
GPL 代码。详见 `docs/PPL_KSWORD_RESEARCH.md`。

## 2. 为什么不能“硬做”

- 通过修改 `g_CiOptions`、关闭 Secure Boot/Code Integrity、打补丁绕过 PPL 校验，
  会直接削弱整机安全边界，且可能蓝屏/无法启动；这不是“和卡巴斯基一样”，
  而是把系统变得更不安全。
- 伪造 ELAM 注册/证书只会得到“驱动加载失败”或安全日志拒绝，不能产生真实保护。
- 本仓库不会提交或生成微软签名证书；生产 PPL/ELAM 必须走 Microsoft 的合作/签名流程。

## 3. 本轮真正落地/验证的部分

| 项 | 状态 | 验证 |
|---|---|---|
| WFP callout 驱动源码 + ABI | 源码已有；本轮重新构建并测试签名；2026-12-12 本机加载验证后回滚 | `DreamAVWfp.sys` 签名 Valid（测试证书），SHA256 `11ABEBFDDBCA0C7572C1096FB29BDD0D6ADE52A2DA753A31270234E48C63AB90`；`pnputil` 安装、`sc start` RUNNING、`wfp-driver status` = `loaded=true, ready=true, abi=2, version=1.1.0`；空策略 `stats` 71 classified / 71 continued / 0 blocked；测试后停止并删除服务/包 |
| AMSI Provider DLL | 新增原生 COM Provider，构建并测试签名；2026-12-12 注册后由 PowerShell 5.1 实际加载，验证后卸载 | `DreamAVAmsiProvider.dll` 签名 Valid，SHA256 `158EABE4B9C4DA21C253BB0EF8F4E5B8656B3C173BC9CABEDFC5CFE28EEF2018`；恶意探针退出 1（`ScriptContainedMaliciousContent`），良性脚本退出 0；卸载后 AMSI Provider/CLSID 键删除 |
| AMSI 用户态 broker | 新增命名管道 broker + 引擎扫描接线 | `tests/test_amsi_broker.py` 3 项、`tests/test_amsi_api.py` 1 项、`tests/test_amsi_encoding.py` 7 项通过；CLI `dreamav amsi serve` 可启动；PowerShell 5.1 以 UTF-16LE 送脚本，broker 已归一化为 UTF-8 后再扫描 |
| PPL | **官方 PPL 未实现**；新增实验性 PPL-like 自保护（仅当前进程） | `DreamAVKernel 0.13.10` 自保护 IOCTL 实测 `protection=0x31 signature=7 section=7`，禁用后归零；见 `evidence/kernel_memory_validation/self_ppl_probe_20261213-000256.json` |
| ELAM | **未实现，也不可能用测试证书实现** | 不宣称 |
| ETW-TI | **实验性访问已打通**：自保护 sidecar 自行订阅 TI provider，打开每进程 VmLogging 后能看到真实跨进程读/写事件，常驻 NDJSON；官方/未授权边界仍如实标注 | Python 探针 `start_trace_status=0`、`enable_trace_status=0`；Rust sidecar `--provider etw-ti --self-ppl --enable-vm-logging --keywords 0xAFCCC` 10 秒捕获 **1,437** 条 TI 事件（READVM_REMOTE 1,409、WRITEVM_REMOTE 28），`threat_hits=1,437`，退出后自保护归零；Guard 端到端 `raw_events=326, hits=326`；证据 `evidence/kernel_memory_validation/kernel_memory_summary_20261213-010023.json` 与 `...-010047.json` |
| 普通 ETW | 增加 `Microsoft-Windows-Kernel-Process` provider 与 EventData 解析 | `tests/test_etw.py` 2 项通过；仍非实时 ETW-TI |

AMSI Provider 在 PPL 宿主中加载还可能被 Code Integrity 以 `Event ID 3033`
拒绝，这是 [Microsoft AMSI 文档](https://learn.microsoft.com/en-us/windows/win32/amsi/dev-audience)
明确记录的已知问题；测试证书不能解决。

## 4. 缩小差距的可执行路线

1. **WFP callout（2026-12-12 的 DreamAVWfp 1.1.0 历史记录）**：当时只在 testsigning 本机完成安装/启动/状态/空策略/停止/删除验证，没有测网络限制流量。DreamAV 0.37.1 的 DreamAVWfp 1.2.0 已完成 Release 构建、InfVerif、Inf2Cat 和测试签名，本轮未加载；仍需在隔离 VM 跑 TCP/UDP、IPv4/IPv6、规则量、并发、BFE 重启和卸载压力，正式分发走 WHQL/attestation。
2. **AMSI**：已在管理员上下文注册 Provider，用 PowerShell 5.1 完成“恶意拦截 + 良性放行”实测并卸载；仍需 PowerShell 7、WSH、Office VBA、PPL 宿主和持久 broker 服务验证。若宿主拒绝加载，先查 Code Integrity 3033/5038，不用“关闭完整性”来掩盖问题。
3. **PPL/ELAM/ETW-TI**：官方 PPL/ELAM 仍需申请 Microsoft 安全产品合作/签名（ELAM
   证书、PPL antimalware signing）。本仓库已有实验性替代：PPL-like 自保护 + 自保护
   ETW-TI 实时消费者（Guard 的 `etw_ti=auto` 可选源）。它们能缩短与商业 EDR 的
   可见性差距，但不是受支持的信任链；正式产品仍应走微软官方签名/ELAM 流程。
4. **R3**：继续用父子链、AMSI 脚本、WMI/持久化、R0 句柄保护、命令直杀规则等
   用户态/可选内核能力提高覆盖，但每个能力都要标清“已加载/已注册/已验证”的状态。

## 5. 参考

- [Microsoft AMSI developer audience](https://learn.microsoft.com/en-us/windows/win32/amsi/dev-audience)
- [Protecting anti-malware services (PPL)](https://learn.microsoft.com/en-us/windows/win32/services/protecting-anti-malware-services-)
- [Early Launch Anti-Malware](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/early-launch-antimalware)

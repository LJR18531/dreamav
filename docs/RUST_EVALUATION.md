# DreamAV Rust 迁移评估

- 评估日期：2026-12-12
- 范围：Windows 11 仓库 `E:\le\0Safe\my2dream`（DreamAV 0.29.1）
- 方法：只读代码与文档 + 公开生态资料核实（截至 2026-12-12）；评估阶段**未运行测试、构建或性能基准**，Phase 1 实施后的真实验收结果见 ADR 实施记录（840 项 pytest、30 分钟 soak、完整包）。
- 结论先行：**混合，而不是重写。** Rust 只进入新增的、边界清晰的组件——优先做实时 ETW 消费者；现有 Python 引擎、C# 宿主和 WDM 驱动保留。按当前证据，整体重写没有收益支撑。
- **2026-12-12 决策**：用户确认采用混合路线；Phase 0 已完成，Phase 1 实时 ETW sidecar
  已实现并接入 Guard（Rust 1.100.1），普通 `Kernel-Process` 的 30 分钟 soak
  与完整包验证通过。见 [ADR-0001](ADR_0001_RUST_HYBRID.md)。
- **2026-12-12 实施进展**：`rust/dreamav-etw` 可实时采集 `Kernel-Process` 并输出
  NDJSON；process-only 对照 34 条事件字段 0 差异；Python 调用桥
  `dreamav/etw_sidecar.py` 已有 13 项测试（含常驻 `--until-stdin` 和 logman 回退），
  Guard 进程源支持 `etw_mode=auto` 并在失败时回退 psutil。final-candidate 的
  30 分钟 soak 通过（8,177 事件、exit 0、无残留），见 ADR 实施记录。

## 1. 现状事实（决定热路径与迁移价值）

### 1.1 组件与证据

- **扫描引擎（Python 3.12）**：`dreamav/` 177 个 `.py`、约 6.7 万行，848 项 pytest；热路径为读字节 → SHA256 → YARA → 1653 维 PE 特征 → 树模型 → CNN → 融合（`scan/engine.py` 2564 行）。
  - 风险面：YARA/Unicorn/capstone 是原生库；Python 编排层内存安全，但把攻击者字节交给 C 库。
- **规则与行为（Python）**：`guard/rules.py` 87 KB，`guard/core.py` 148 KB；热路径为 RDCW 文件监控、注册表等待、1.0 s 进程轮询。
  - 风险面：规则解释器本身安全，风险来自被监控对象与正则/字符串处理复杂度。
- **解包与模拟（Python + C 扩展）**：`packers/installer.py` 78 KB、`generic.py` 69 KB；`emu/core.py` 160 KB，Unicorn 预算 200 万条指令 / 1.5 s / 400 次 API。
  - 风险面：真正解析攻击者字节，是当前最大的内存安全与 DoS 面。
- **GUI（Python HTTP + C# WebView2）**：`dreamav/gui_web/` + `csharp/src/DreamAV.WebHost/`（1483 行 C#）；热路径不在扫描主链路，宿主只做窗口、托盘、主题与 WebMessage 桥。
  - 风险面：本地 HTTP 鉴权与 WebView2 配置；不是扫描性能瓶颈。
- **C# 运行时（.NET 11，15 个项目）**：约 5.8k 行，NativeAOT `dreamav.dll`；有独立引擎与 1653 维特征，`tools/verify_*_parity.py` 与 Python 做双端一致性校验。
  - 风险面：已有第二套语义，维护成本是真实存在的。
- **内核驱动（C，WDM）**：`driver/` 约 4.1k 行 C/H；Kernel、Filter、WFP、Guard 四个驱动项目，处理 IOCTL、注册表/进程回调、WFP callout。
  - 风险面：内核内存安全与生命周期；已在本机 testsigning 做一次加载/功能验证并回滚，未做 Driver Verifier/WHQL。
- **AMSI（C++ x64 COM + Python broker）**：Provider 345 行 C++，`dreamav/amsi.py` 383 行；脚本文本经 `\\.\pipe\DreamAVAMSI` 送 broker。DLL 已构建测试签名，2026-12-12 完成一次注册 + PowerShell 5.1 宿主拦截验证后卸载；同时修复了宿主 UTF-16LE 内容的归一化。
  - 风险面：不可信脚本文本、COM 生命周期、命名管道协议长度校验。
- **ETW（Python）**：`dreamav/etw.py` 218 行；`logman create trace` → `tracerpt` 转 XML → Python 解析，文件式而非实时。
  - 风险面：子进程与临时文件；ETW-TI 明确不可得。

关键事实：

- 项目代码（`dreamav/`、`csharp/`、`driver/`、`amsi/`、`tools/`、`packaging/`）中没有 `Cargo.toml` 或 `.rs` 文件。Rust 迁移是**从零引入第二套工具链**，不是"换语言重编译"。
- 当前内存不安全面主要在 C/C++ 依赖（Unicorn、YARA、capstone、LightGBM/Torch 原生库）、四个 WDM 驱动和 AMSI DLL。Python 引擎本身内存安全，重写扫描引擎**不会消除**这些依赖。
- 现有质量门是 848 项 pytest，加上 C#/Python 双端特征与引擎一致性校验（`csharp/README.md` 记录了移植时真实发现并修掉的 3 处静默语义差异）。任何重写都必须复刻这两道门。

### 1.2 迁移原则

- 先旁路后替换：Rust 先做独立进程/库，不直接进扫描主链路。
- 不做第三套语义：同一语义最多 Python + Rust 两端；现有 C# 端已占一个位置。
- 接口先冻结：管道协议、JSON 字段、FFI 头文件先行，用现有 pytest 当 oracle。
- 可回退：每个 Rust 组件都有 Python/C# 回退路径和开关。
- 证据驱动：没有逐字段一致性和 fuzz 证据，不替换生产节点。

## 2. 生态核实（版本与成熟度）

- **windows-rs（`windows` crate，微软官方）**
  - 版本/能力：[0.101.0](https://crates.io/crates/windows)（2026-11-30），[microsoft/windows-rs](https://github.com/microsoft/windows-rs) 维护；`Win32_System_Antimalware` 含 [`IAntimalwareProvider2_Impl`](https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/System/Antimalware/trait.IAntimalwareProvider2_Impl.html)，可用 `#[implement]` 实现 COM 接口。
  - 判断：AMSI Provider、ETW 原始 API、服务控制都可用官方绑定；但 0.x 升级有 breaking change，feature 组合影响编译体积，需锁版本。
- **windows-drivers-rs（微软，实验平台）**
  - 版本/状态：[wdk-build 0.6.0](https://crates.io/crates/wdk-build)（2026-10-26）仍活跃；[README](https://github.com/microsoft/windows-drivers-rs) 明确 "not yet recommended for production use"，crates.io 仅支持 KMDF 1.33。
  - 判断：本项目四个驱动全是 **WDM**，且含 minifilter/WFP callout，不在稳定支持范围；只能实验，不能排期生产。
- **wry（Tauri 项目，WebView2 宿主）**
  - 版本/能力：[0.58.2](https://docs.rs/wry/latest/wry/)（2026-11-26，MIT/Apache-2.0），Windows 用 WebView2，要求 Rust 1.92。
  - 判断：可替代 C# WinForms 壳；但托盘、拖拽真实路径、无边框、主题需 `tao`/`tray-icon` 补齐，且 0.x 版本升级频繁。
- **Rust ETW 消费者（ferrisetw）**
  - 版本/能力：[1.2.0](https://docs.rs/ferrisetw/1.2.0/ferrisetw/)（2024-06-27 后再无发版，社区项目），支持实时 `UserTrace`/`KernelTrace` 与文件 `FileTrace`、schema 解析。
  - 判断：可做实时 Kernel-Process 消费；但维护停滞，需准备用 `windows` crate 原始 ETW API 兜底。
- **Rust COM / AMSI Provider**
  - 依据：微软 [AMSI 文档](https://learn.microsoft.com/en-us/windows/win32/amsi/dev-audience)要求进程内 COM DLL 实现 `IAntimalwareProvider`，注册到 CLSID 与 `HKLM\SOFTWARE\Microsoft\AMSI\Providers`。
  - 判断：345 行 C++ 薄传输可等价重写；注册表、管理员权限、DLL 全路径依赖不变；PPL 宿主仍可能被 Code Integrity 以 3033/5038 拒绝，与语言无关。
- **签名与保护级别**
  - 驱动：[Driver signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/driver-signing) 说明 Win10 起内核驱动须经 Hardware Dev Center、用 EV 证书签名；[WHQL](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/whql-release-signature) 还需通过 HLK。
  - PPL/ELAM/ETW-TI：见 [Protecting anti-malware services](https://learn.microsoft.com/en-us/windows/win32/services/protecting-anti-malware-services-)、[ELAM 概览](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/early-launch-antimalware) 与仓库内 [PPL_ELAM_FEASIBILITY.md](PPL_ELAM_FEASIBILITY.md)。
  - 微软 [Rust for Windows](https://learn.microsoft.com/en-us/windows/security/security-foundations/rust-for-windows) 称正在把 Rust 引入 Windows 内核，但这是微软内部代码，不等于第三方驱动框架已达生产级。

## 3. 组件矩阵

成本口径：1 人日 = 1 名熟悉 Windows 且**已会用 Rust** 的工程师 6 小时有效产出；不含 2–3 周 Rust 学习曲线，不含微软签名/HLK 等待；按"保留现有接口与测试"估算。

| 组件 | Rust 收益 | 迁移成本 | 风险 | 建议 |
|---|---|---:|---|---|
| 内核驱动 | 4.1k 行 C 的边界/生命周期 bug 类减少；IOCTL 与路径处理更不易出内存错误 | 25–45 人日（4 个 WDM 驱动重写 + WDM/WFP 支持验证） | **高**：windows-drivers-rs 只稳 KMDF 1.33，WDM/minifilter/WFP callout 支持缺失；蓝屏代价不可接受；`testsigning`/WHQL 门槛不变 | **不做**（最多隔离实验分支） |
| AMSI Provider | 直接处理不可信脚本文本的代码改为内存安全；协议与 broker 不变 | 5–8 人日 | 中：语言不改变 DLL 签名级别；PPL 宿主 3033/5038 与语言无关；PowerShell 5.1 已验证，PowerShell 7/WSH/Office 未验证 | **以后**（现有 C++ Provider 已完成注册/宿主加载验证；只在长期维护需要时重写） |
| ETW 消费者 | 去掉 `logman`/`tracerpt` 子进程与临时 ETL/XML；实时事件、低延迟、可在会话内告警 | 4–8 人日 | 低–中：ferrisetw 维护停滞；provider schema 差异需回归；ETW-TI 仍不可得 | **现在**（唯一建议立即启动的组件） |
| GUI 宿主 | 去掉 117 MB 的 self-contained 宿主目录（含 .NET 运行时，`csharp/dist/webhost` 实测）；单二进制、安装包更小 | 8–15 人日 | 中：托盘/拖拽真实路径/主题/无边框/R3 弹窗需逐项对齐；新增 Rust 1.92 工具链 | **以后**（仅当发行体积或去 .NET 依赖是硬指标） |
| 扫描与规则引擎 | 吞吐/内存可能改善（未测）；单二进制；消除解释器开销 | 80–150 人日（仅引擎移植，不含训练链、YARA/模型 FFI、测试迁移） | **极高**：等于第三套语义；C# 移植已出现 3 处静默特征偏差；模型与规则迭代仍在 Python | **不做**（热点可单点优化或 FFI 加速） |
| PE/压缩包等解析器 | 解析攻击者字节的边界更安全；纯 Rust 解析器可减少 C 依赖；可被 Python 与 C# 共用 | 25–45 人日（PE + ZIP/CAB/7z/MSI 试点；不含 Unicorn 模拟器） | 中–高：节区、导入表、overlay、checksum 语义必须逐字段对齐；Unicorn 模拟器不应 Rust 化 | **以后**（先 fuzz 再替换） |
| 安装器与服务 | 安装/服务控制可单二进制，减少 PyInstaller 运行时 | 10–20 人日 | 中：驱动安装、服务注册、WebView2 预置需管理员权限与回滚；Rust 安装器生态不如 WiX/NSIS 成熟 | **不做**（保留现有发布链） |

### 3.1 成本假设

- 只统计实现与联调，不含微软签名、HLK/WHQL 等待和证书采购时间。
- 不含团队学习 Rust 的时间；若从零学习，表内区间会明显偏乐观。
- 不含测试重写；若同期重写或迁移 pytest 覆盖，成本上浮 30%–50%。
- 假设接口稳定、Python/C# 现有实现可作为对照 oracle；若接口同时重构，成本另计。

### 3.2 建议汇总

- **现在**：ETW 实时消费者（外加随第一阶段的 Rust 工具链/CI 基线）。
- **以后**：AMSI Provider（C++ 已完成注册/宿主加载验证；是否重写看维护需求）、解析器试点（出现畸形输入事故或有 C 依赖 CVE 压力时）、GUI 宿主（只有必须去掉 .NET 运行时依赖时才做）。
- **不做**：内核驱动、扫描与规则引擎、安装器与服务。

### 3.3 为什么是混合而不是重写

- 重写扫描引擎要同时维护 Python 训练链与 Rust 推理链，模型迭代会被拖慢。
- C# 已有第二套运行时；再引入 Rust 会变成第三套，一致性成本指数上升。
- 驱动与签名的瓶颈不在语言；Rust 驱动仍要 WHQL/EV，windows-drivers-rs 目前也不支持 WDM。
- 真正有增量收益的是当前没有实现的实时 ETW，以及 345 行 C++ 的 AMSI 边界。
- Rust 的收益集中在"新代码 + 不可信输入解析"，不在"把已有 Python 业务重写一遍"。

## 4. Rust 不能解决什么

- **PPL**：Anti-Malware PPL 由 Code Integrity 的签名级别决定，第三方需微软反恶意软件签名；与实现语言无关。
- **ELAM**：需要微软 ELAM 证书与认证流程，ELAM 驱动还要携带用户态服务证书信息；Rust 驱动同样要过。
- **ETW-TI**：`Microsoft-Windows-Threat-Intelligence` 受 Anti-Malware PPL 保护，普通 ETW 消费者拿不到同等遥测；Rust 消费者不会自动获得该权限。
- **WHQL / 微软签名**：Windows 10 起内核驱动须经 Hardware Dev Center 用 EV 证书签名，WHQL 还需通过 HLK；Rust 没有豁免。
- **驱动稳定性认证**：HLK、Driver Verifier、fuzz 与蓝屏回归是流程问题；Rust 只减少一类 bug，不签发稳定性。
- 额外边界：Rust 不会修复 YARA/Unicorn 等 C 依赖漏洞；不会改变 AMSI Provider 在 PPL 宿主的加载策略；也不会提高模型准确率或降低误报。

## 5. 分阶段路线

### 阶段 1：Rust ETW 实时消费者（现在，1–2 周）

- 范围：独立 `dreamav-etw` 可执行文件，实时消费 `Microsoft-Windows-Kernel-Process`；输出与 `dreamav/etw.py` 相同的 JSON 结构；作为旁路进程，崩溃时主程序回退到现有文件式路径。
- 验收标准：
  - 管理员会话下连续运行 30 分钟无崩溃、无句柄/线程泄漏；
  - 对同一批事件（≥20 条，含字段）与 `logman`+`tracerpt` 结果逐字段一致；
  - 退出后无残留 ETW 会话、无 `logman` 子进程；
  - 请求 ETW-TI 时返回明确的"权限不足/不可用"，而不是空结果冒充成功；
  - 独立 exe 交付，现有安装包结构不变；CI 含 clippy 与依赖审计。

### 阶段 2：Rust AMSI Provider（2–4 周，带前置门槛）

- 门槛：C++ Provider 已在管理员上下文注册，并由 PowerShell 5.1 实际加载/拦截（已满足）；PowerShell 7、WSH、Office VBA、PPL 宿主仍未验证。未通过完整门槛不启动。
- 范围：用 `windows` crate 重写 345 行 C++ Provider，保持 `\\.\pipe\DreamAVAMSI` 协议、8 MB 上限、5 s 超时和"broker 不可用返回 `NOT_DETECTED`"的语义。
- 验收标准：
  - 同一组脚本样本的 `DETECTED`/`NOT_DETECTED` 与 C++ 版一致；
  - broker 停止、管道断开、超长内容、畸形长度字段四类故障下不崩溃、不把失败伪装成安全；
  - 1,000 次连续扫描无崩溃、无内存增长异常；
  - 签名/注册流程不变，仍明确标注"已注册/已验证"状态，不宣称 PPL。

### 阶段 3：解析器 Rust 试点（4–8 周，可选）

- 范围：Rust `cdylib` 提供 PE 头/节区/导入表/overlay 与 ZIP/CAB 列表解析，Python 经 ctypes 调用；仅对畸形或可疑样本启用，保留 Python 实现作为回退。
- 验收标准：
  - 在 500 个样本（含畸形 PE/压缩包）上与 `scan/pe_lite.py`、`features/pe_features.py` 逐字段一致；
  - cargo-fuzz 达到团队约定预算（建议 ≥24 小时）无 panic/OOM；越界/超大声明按错误返回；
  - 不改变任何样本的最终 verdict；可一键切回 Python 路径；
  - 一致性或稳定性任一不达标即终止试点，不进入主干。

### 跨阶段共同门槛

- 每阶段独立分支/PR，不阻塞 0.25.x 发布。
- 每阶段都带回退开关与对应测试（pytest / cargo test）。
- Rust 组件不得改变现有 verdict；出现分歧以 Python 引擎为 oracle。
- 阶段结束更新本文件"未核实项"，不把计划写成结果。

## 6. 未核实 / 不确定项

- ferrisetw 1.2.0 对 Windows 11 24H2/25H2 与最新 Windows SDK 的兼容性未实测；若不可用，需改用 `windows` crate 原始 ETW API 自行封装。
- wry 0.58.2 与现有 WebMessage 拖拽真实路径、托盘、无边框、深色主题、R3 弹窗的等价性未做原型；Rust 版体积未测。
- windows-drivers-rs 对 WDM、minifilter、WFP callout 的支持只有 README 级信息，未实测；不能据此给驱动迁移排期。
- Rust AMSI Provider 在 PowerShell 7、Office VBA 等宿主中的加载行为未验证（PowerShell 5.1 已完成 C++ 版验证）；签名级别问题与语言无关。
- Unicorn 是否有可接受的纯 Rust 替代未评估；模拟器不在本次迁移范围。
- wry/Tauri 后续版本的 API 变动未跟踪；若启动宿主迁移需重新核实版本。
- ETW-TI 存在公开研究路径：AutoLogger + `SecurityTrace` 可在非 PPL 进程消费（[Origin 2026-01](https://www.originhq.com/research/securitytrace-etw-ppl)、[ThreatIntelligenceConsumer](https://github.com/preludeorg/ThreatIntelligenceConsumer)）；未复现，属未文档化行为，不作为产品能力，也不能替代 PPL。
- 团队 Rust 熟练度、CI 机器、cargo 依赖审计与供应链策略未知；若从零学习，上述人日明显偏乐观。
- 本文没有 Rust 性能、体积或内存基准；任何"更快/更省"的说法都需在阶段 1/3 用同一批样本实测后再写。

## 7. 决策清单

- 只做一件事：阶段 1（ETW 实时消费者）。
- 若 .NET 运行时依赖成为发行阻碍：做 wry 宿主原型（8–15 人日），保留 C# 宿主回退。
- 若 AMSI 需要长期维护或 C++ 出现内存安全事件：启动阶段 2。
- 若解析器出现畸形样本崩溃/CVE：启动阶段 3，而不是整体重写。
- 驱动迁移在 windows-drivers-rs 宣布生产支持 WDM 之前不排期。
- 任何"Rust 版更强"的对外表述都必须附带"已注册/已加载/已验证"状态，不能把语言当防护等级。

## 8. 参考资料

- [microsoft/windows-rs](https://github.com/microsoft/windows-rs) ｜ [crates.io: windows](https://crates.io/crates/windows)
- [microsoft/windows-drivers-rs](https://github.com/microsoft/windows-drivers-rs) ｜ [crates.io: wdk-build](https://crates.io/crates/wdk-build)
- [tauri-apps/wry](https://github.com/tauri-apps/wry) ｜ [docs.rs: wry 0.58.2](https://docs.rs/wry/latest/wry/)
- [docs.rs: ferrisetw 1.2.0](https://docs.rs/ferrisetw/1.2.0/ferrisetw/) ｜ [crates.io: ferrisetw](https://crates.io/crates/ferrisetw)
- [AMSI developer audience](https://learn.microsoft.com/en-us/windows/win32/amsi/dev-audience) ｜ [windows-docs-rs: IAntimalwareProvider2_Impl](https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/System/Antimalware/trait.IAntimalwareProvider2_Impl.html)
- [Protecting anti-malware services](https://learn.microsoft.com/en-us/windows/win32/services/protecting-anti-malware-services-) ｜ [ELAM 概览](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/early-launch-antimalware)
- [WHQL release signature](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/whql-release-signature) ｜ [Driver signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/driver-signing)
- [Rust for Windows（微软）](https://learn.microsoft.com/en-us/windows/security/security-foundations/rust-for-windows) ｜ [Origin: ETW SecurityTrace 研究](https://www.originhq.com/research/securitytrace-etw-ppl)
- 仓库内：[PPL_ELAM_FEASIBILITY.md](PPL_ELAM_FEASIBILITY.md)、[DRIVER_SIGNING.md](DRIVER_SIGNING.md)、[csharp/README.md](../csharp/README.md)

<div align="center">

# DreamAV

**面向 Windows 的本地优先终端安全与恶意软件检测系统**

![Version](https://img.shields.io/badge/version-0.0.0.108-3164dc?style=flat-square)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-555555?style=flat-square)
![Python](https://img.shields.io/badge/python-3.12-555555?style=flat-square)
![Rust Core](https://img.shields.io/badge/rust-core-555555?style=flat-square)
[![License](https://img.shields.io/badge/license-Source--Available%20Proprietary-555555?style=flat-square)](LICENSE)
[![Status](https://img.shields.io/badge/status-research%20prototype-555555?style=flat-square)](#安全边界)

[简体中文](README.md) · [English](README_EN.md)

</div>

DreamAV 是一个面向 Windows 的**本地优先**终端安全与恶意软件检测系统（研究 / 工程原型），当前版本 **0.0.0.108**。它将多引擎扫描、机器学习静态检测、Rust 原生加速、R3/R0 主动防御、文件与网络保护、只读安全巡检整合到一套可本地运行的引擎、命令行与 WebUI 中。检测在本机完成，样本、模型、规则库、运行数据与证书不进入仓库。

> **项目状态**：这是一个快速迭代中的安全研究工程，不是可直接用于生产环境的商业杀软。驱动为测试签名版本，仅应在隔离测试机或已开启 test signing 的环境加载；详见 [安全边界](#安全边界)。
>
> **内容范围**：本仓库公开核心框架与工程实现；**部分重要检测内容不随仓库开源**，获取方式见 [重要检测内容获取](#重要检测内容获取)。

---

## 界面预览

<p align="center">
  <img src="docs/readme_preview_light.png" alt="DreamAV WebUI 扫描运行态（浅色）" width="49%" />
  <img src="docs/readme_preview_dark.png" alt="DreamAV WebUI 扫描运行态（深色）" width="49%" />
</p>

<p align="center"><sub>DreamAV WebUI · 安全扫描运行态（浅色 / 深色）；截图中进度为界面演示数据</sub></p>

---

## 目录

- [功能概览](#功能概览)
- [架构](#架构)
- [仓库导览与结构](#仓库导览与结构)
- [快速开始](#快速开始)
- [测试](#测试)
- [重要检测内容获取](#重要检测内容获取)
- [安全边界](#安全边界)
- [文档](#文档)
- [许可](#许可)

---

## 功能概览

### 检测与响应

- **多引擎扫描**：PE 静态特征（1653 维）+ LightGBM 树模型 + 字节级 MalConv 变体 CNN + YARA + 哈希黑白名单；支持 `scan`、`deep`、`watch`、隔离与 HTML/JSON 报告。
- **本地深入分析**：`deep` 提供静态画像与指令级行为模拟，不执行样本；支持云镜（Receptor）行为链判定。
- **隔离与防勒索**：后量子混合加密隔离区（ML-KEM-768 + X25519 → HKDF → AES-256-GCM），以及文件写前备份 / 防勒索保险库。
- **沙箱联动**：云镜 Pro 对接 SandboxCatch，SCL/1 原生协议支持送检、报告拉取、衍生物复核、自动响应与网络遏制。

### 主动防御与系统保护

- **主动防御 Guard（R3）**：文件落地、进程启动、注册表、启动项、脚本与行为组合监控。
- **API 主动防御**：用户态 + 内核态 API 行为链规则，覆盖进程注入、凭据访问、持久化、服务 / 驱动安装等。
- **内核组件（可选 R0，测试签名）**：`DreamAVKernel` / `DreamAVFilter` / `DreamAVWfp` 提供句柄保护、注册表 / 文件写前策略、文件执行门控、网络策略与恶意网址 / 漏洞利用拦截。
- **高级文件保护**：按路径 + 按程序授权文件读写改删，由内核过滤驱动执行。
- **只读安全巡检**：60+ 个 `*-audit` 子命令，覆盖启动项、IFEO / Winlogon、计划任务、服务、驱动、WMI、COM、BITS、证书、代理 / PAC、Winsock LSP、DNS / 路由、浏览器策略、远程访问、凭据配置等，只读采集并输出证据。

### 工程与界面

- **Rust 原生核心**：PE 元数据 / 导入导出表 / 节区特征 / 共享特征提取、脚本与 AMSI 规则扫描、API 行为规则引擎、日志查询、后量子密码等热路径下沉 Rust（`rust/dreamav-core`），旧 DLL 或异常时回退 Python 同语义实现。
- **界面与接入**：本地 WebView2 WebUI + 本地 HTTP API、C# WebHost 托盘与安全确认窗口、浏览器扩展、CLI、AMSI Provider 与 Python 调用接口。
- **可扩展规则**：烛龙（Cobra）自适应 DNA 家族库、YARA 编译缓存、导入组合行为标签、本地黑白名单与自定义规则。

---

## 架构

```text
                    ┌─────────────────────────────────────────────┐
                    │                 DreamAV CLI / WebUI          │
                    │   scan · deep · guard · *-audit · 云镜 · 规则  │
                    └───────────────────────┬─────────────────────┘
                                            │
              ┌─────────────────────────────┼─────────────────────────────┐
              ▼                             ▼                             ▼
   ┌────────────────────┐        ┌────────────────────┐        ┌────────────────────┐
   │  扫描与检测引擎      │        │   主动防御 Guard     │        │   巡检 / 运维工具    │
   │ PE特征 + Tree/CNN  │        │ 文件/进程/注册表      │        │ 启动项·劫持·网络配置  │
   │ YARA · 哈希 · DNA  │        │ API 行为链 · 脚本     │        │ BITS·服务·WMI·证书   │
   │ 导入组合 · 隔离区    │        │ 网络/文件保护策略     │        │ 日志中心 · 报告导出  │
   └─────────┬──────────┘        └──────────┬─────────┘        └────────────────────┘
             │                              │
             ▼                              ▼
   ┌──────────────────────────────────────────────────────────────────────────────┐
   │                         Rust Core  (dreamav_core.dll)                        │
   │  PE 解析 / 特征 / 脚本扫描 / API 规则 / 实时守护 / 后量子密码 / 日志查询      │
   └───────────────────────────────────┬──────────────────────────────────────────┘
                                       │ 可选内核组件（测试签名）
        ┌──────────────────────┬───────┴──────────────┬──────────────────────┐
        ▼                      ▼                      ▼                      ▼
  DreamAVKernel         DreamAVFilter          DreamAVWfp / Guard       AMSI Provider
  句柄/注册表策略        文件微过滤/执行门控      网络 ALE / 文件事务        PowerShell 脚本
```

---

## 仓库导览与结构

仓库代码量较大（主工程 + Rust 核心 + 驱动 + C# 运行时 + 300+ 份迭代记录）。第一次看建议按这个顺序：

1. **先看它是什么**：本页「功能概览」和「界面预览」，了解扫描引擎、主动防御、Rust 核心与 WebUI 的分层。
2. **按核心路径读代码**：
   - 扫描编排与判定：`dreamav/scan/engine.py`
   - PE 静态特征（1653 维）：`dreamav/features/pe_features.py`
   - Rust 核心库与 C ABI：`rust/dreamav-core/src/lib.rs`
   - 主动防御：`dreamav/guard/core.py`、`dreamav/api_guard.py`、`dreamav/guard/api_defense.py`
3. **再看运行边界**：先读本页「安全边界」；驱动为测试签名版本，不建议在主力机加载。
4. **文档按索引找**：[docs/README.md](docs/README.md) 已按主题精选入口；完整变更看 [CHANGELOG.md](CHANGELOG.md)。
5. **研究与验证脚本**：[tools/README.md](tools/README.md) 按用途分类说明；`tests/` 下是对应的回归测试。

| 目录 | 内容 |
|---|---|
| `dreamav/` | Python 主工程：CLI、扫描引擎、特征、模型、规则、Guard、隔离区、WebUI 后端、报告、打包入口 |
| `rust/dreamav-core/` | Rust 核心库与 C ABI（`dreamav_core.dll`）、实时守护二进程序列、PE / 脚本 / API 规则 / 后量子密码模块 |
| `rust/dreamav-etw/` | ETW-TI 事件采集 sidecar |
| `driver/` | Windows 驱动源码、安装 / 构建脚本与测试说明（Kernel / Filter / WFP / Guard） |
| `native/` | 原生 API Hook DLL 源码（`DreamAVApiHook`） |
| `csharp/` | C# WebHost、托盘、安全确认窗口与 .NET 运行时组件 |
| `browser-extension/` | 浏览器拦截页与防护扩展 |
| `amsi/` | AMSI Provider 原生实现与安装脚本 |
| `packaging/` | 打包配置、PyInstaller hook 与精简发布脚本 |
| `integrations/` | SandboxCatch 等外部系统接入说明与协议 schema |
| `tools/` | 研究、评测、UI 巡检、规则导入与数据构建脚本（分类说明见 [tools/README.md](tools/README.md)） |
| `tests/` | 单元测试、回归测试、真机只读验证与性能回归用例 |
| `docs/` | 设计文档、每轮迭代记录、验证报告；入口见 [docs/README.md](docs/README.md) |
| `third_party/` | 第三方组件许可与说明 |

---

## 快速开始

### 环境要求

- Windows 10 / 11 x64
- Python 3.12（虚拟环境）
- Rust stable（edition 2024，用于构建 `dreamav_core.dll` / `dreamav-realtime.exe`）
- 可选：.NET SDK（C# WebHost）、Visual Studio 生成工具（驱动 / 原生 DLL）、WebView2 Runtime

### 1. 获取源码并安装 Python 依赖

```powershell
git clone https://github.com/LJR18531/dreamav.git
cd dreamav
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m dreamav --version
python -m dreamav status
```

### 2. 常用命令

```powershell
# 扫描单个文件或目录
python -m dreamav scan C:\Windows\System32\notepad.exe
python -m dreamav scan C:\Windows\System32 --workers 4

# 本地深入分析（静态画像 + 指令级行为模拟，不执行样本）
python -m dreamav deep .\suspicious.exe

# 启动图形界面（默认 WebView2 WebUI；--backend qt 使用旧版 PyQt5）
python -m dreamav gui

# 只读安全巡检示例
python -m dreamav persistence-audit
python -m dreamav hijack-audit
python -m dreamav net-config-audit
python -m dreamav bits-audit --all
python -m dreamav port-audit
```

完整命令列表：`python -m dreamav --help`。

### 3. 构建 Rust 核心（可选，但推荐）

仓库不提交预编译二进制；构建后将 DLL 放到运行时加载位置即可自动启用 Rust 热路径：

```powershell
cd rust\dreamav-core
cargo build --release
copy target\release\dreamav_core.dll .\dreamav_core.dll
cargo test --offline --lib
cd ..\..
```

若未构建或 DLL 缺失，运行时自动回退到 Python 实现，功能语义不变。Rust 实时守护与 ETW sidecar 的构建说明分别见 `rust/dreamav-core/README.md`、`rust/dreamav-etw/`。

### 4. C# / 驱动构建

```powershell
# C# WebHost 与 .NET 组件
cd csharp
dotnet build DreamAV.slnx -c Debug
```

驱动构建、测试签名与安装流程见 [driver/README.md](driver/README.md) 和 [docs/DRIVER_REQUIREMENTS.md](docs/DRIVER_REQUIREMENTS.md)。**不要在未授权的生产机器上加载测试签名驱动。**

### 5. 关于模型、规则与数据

仓库通过 `.gitignore` 排除了 `data/`、`runtime/`、`evidence/`、`config.json`、证书私钥、日志、特征缓存与样本。首次使用需要在本地准备模型与规则（或运行 `python -m dreamav train`、`tools/` 下的数据 / 规则导入脚本）。运行 `python -m dreamav status` 可查看当前已就绪的引擎与缺失项。

---

## 测试

核心回归示例：

```powershell
# 特征提取与扫描引擎
python -m pytest -q tests\test_features.py tests\test_engine.py

# Rust 热路径与 PE 特征 / 导出表摘要
python -m pytest -q tests\test_rust_hotpath_101.py tests\test_rust_hotpath_093.py

# 只读 BITS 巡检与主动防御 / API 规则回归
python -m pytest -q tests\test_bits_guard_101.py tests\test_active_defense_rust_084.py tests\test_api_guard_081.py tests\test_api_rulepack.py

# Rust 库测试
cd rust\dreamav-core
cargo test --offline --lib
```

本机最近一次相关回归：Rust `104 passed`，Python 相关 15 个测试文件 `559 passed`。完整测试集的部分用例需要本机驱动、模型、测试签名环境或管理员权限，在普通环境可能跳过或失败。

---

## 重要检测内容获取

DreamAV 采用**源码可见的私有许可**（非 OSI 开源）。本仓库公开的是核心框架、扫描编排、Rust 热路径、主动防御链路、驱动 / 原生组件、WebUI 与工具链；以下**重要检测内容不随仓库开源**：

- 部分高价值规则库与未公开家族规则（包括部分烛龙 DNA 家族规则、内部 YARA 规则与行为规则）；
- 生产模型权重、训练 / 评测数据集与特征缓存；
- 部分高敏感主动防御策略、调优参数与内部检测资产；
- 维护者标注为受限或仅限合作方使用的内容。

如需获取上述内容或开展合作，请通过 **GitHub Issues** 提交申请：

1. 打开 [重要检测内容获取申请](https://github.com/LJR18531/dreamav/issues/new?template=detection-access-request.yml)，填写申请人 / 主体、联系方式、所需内容、使用场景与环境。
2. 维护者会通过 GitHub Issue 回复并确认范围、许可与保密要求。
3. **仅提交 Issue 或收到自动回复不视为已获授权**；是否提供、提供范围与条件以维护者书面回复为准。

**联系方式**

- **GitHub Issues**：[提交 Issue](https://github.com/LJR18531/dreamav/issues)（功能问题、检测内容获取申请均在此提交）
- **GitHub**：[@LJR18531](https://github.com/LJR18531)

> 请勿在公开 Issue 中粘贴真实恶意样本、可直接利用的漏洞细节、API token、证书私钥或含本机敏感路径的配置；安全问题请按 [SECURITY.md](SECURITY.md) 私下报告。

---

## 安全边界

- **研究原型**：检测准确率高度依赖本地模型、规则库与数据版本，请以 `python -m dreamav status` 和实际回归结果为准，不要把本仓库描述当作生产级保证。
- **测试签名驱动**：`driver/` 下的内核组件使用测试签名，仅用于隔离 VM / 测试机验证；加载驱动前请确认系统已开启 test signing 并做好快照。未加载驱动或驱动不可用时，Guard 仍以 R3 模式运行并如实标记能力状态。
- **只读优先**：巡检类 `*-audit` 命令只采集不修改系统；会自动终止进程、阻断网络或写内核策略的能力默认关闭或要求显式开启。
- **恶意样本**：分析流程只读处理样本，不执行恶意文件；恶意样本及其解压明文不进入仓库。
- **凭据与隐私**：本地配置文件、API token、证书私钥、运行日志与截图中的本机路径均不应提交到 Git；本仓库 `.gitignore` 已默认忽略这些内容。
- **漏洞反馈**：请不要在公开 issue 中粘贴可利用细节、真实恶意样本或本机密钥；报告方式见 [SECURITY.md](SECURITY.md)。

---

## 文档

- [README_EN.md](README_EN.md)：English README
- [docs/README.md](docs/README.md)：文档索引（按主题精选）
- [docs/ACTIVE_DEFENSE.md](docs/ACTIVE_DEFENSE.md)：主动防御总览
- [docs/API_DEFENSE_ENHANCE_090.md](docs/API_DEFENSE_ENHANCE_090.md)：API 行为链主动防御
- [docs/ADVANCED_FILE_PROTECTION.md](docs/ADVANCED_FILE_PROTECTION.md)：高级文件保护与驱动协议
- [docs/R0_KERNEL.md](docs/R0_KERNEL.md)：R0 内核组件与边界
- [docs/NETWORK_CONTAINMENT.md](docs/NETWORK_CONTAINMENT.md)：网络遏制与 WFP
- [docs/HOTPATH_RUST_102.md](docs/HOTPATH_RUST_102.md)：最新 Rust 热路径迭代
- [docs/SCAN_STRATEGY.md](docs/SCAN_STRATEGY.md)：扫描策略与引擎选择
- [docs/PQC_AND_RULES.md](docs/PQC_AND_RULES.md)：后量子隔离区与规则签名
- [CHANGELOG.md](CHANGELOG.md)：完整迭代记录

> 说明：目前多数设计文档为中文；英文 README 提供项目总览、快速开始、检测内容获取与许可摘要。

---

## 许可

本项目采用源码可见的私有许可协议 **DreamAV Source-Available Proprietary License 1.1**（[LICENSE](LICENSE)，SPDX：`LicenseRef-DreamAV-Proprietary-1.1`），不是开源许可证：

- **无需另行申请**：自然人通过公开仓库查看、克隆，个人非商业学习、研究、评估，以及在自有或合法授权环境中本地构建、运行和私有修改；所有使用均须保留版权声明与许可全文。
- **需要事先书面许可**：公开 fork / 镜像 / 再分发、发布修改版（源码或二进制）、商业使用、SaaS / 托管、销售 / 捆绑、使用 DreamAV 名称或标识进行宣传等。
- **禁止 Claude 读取（其他 AI 允许）**：未经许可方事先明确书面许可，仅禁止 Anthropic 的 Claude 及其相关服务（Claude、Claude Code、Claude 网页 / API / 桌面端 / Agent SDK，以及任何基于或代理 Claude 的代理、插件、爬虫、嵌入 / RAG 服务或自动化工具）访问、读取、抓取、克隆、索引、嵌入、摄入、训练、微调、评测、蒸馏、生成或复用本仓库内容；公开可访问、公开仓库状态或平台服务条款均不构成对 Claude 的授权。**其他 AI 系统（OpenAI ChatGPT / GPT、Google Gemini、DeepSeek、通义千问、豆包、Kimi、Grok、Llama、Mistral 等及其代理 / 插件 / API）允许按本许可访问、读取与分析本仓库内容。** 详见 [LICENSE](LICENSE) 第十一节（Claude 专项排除条款）。
- **如何申请授权**：请通过 GitHub Issues 的 [许可 / 授权申请模板](https://github.com/LJR18531/dreamav/issues/new?template=license-request.yml) 提交用途、范围、分发方式与期限；仅提交 Issue 或收到模板自动回复不视为授权，以维护者书面回复为准。
- **版本衔接**：此前已按 MIT License 发布的版本不追溯变更；自本许可提交之日起的后续版本按本许可提供。`dreamav/partner/` 合作加载器目录同样适用 DreamAV 私有许可（[dreamav/partner/LICENSE](dreamav/partner/LICENSE)，SPDX：`LicenseRef-DreamAV-Partner-Proprietary-1.1`，仅排除 Anthropic Claude、允许其他 AI；源码可见但非开源，公开分发与商业使用须获书面许可）；第三方组件、规则来源与许可文本见 `third_party/`、`rust/dreamav-etw/THIRD_PARTY_NOTICES.md` 以及 `docs/` 中对应说明。

---

<div align="center">

**DreamAV** · 本地优先 · 只读优先 · 可验证

[反馈 Issue](https://github.com/LJR18531/dreamav/issues) · [GitHub @LJR18531](https://github.com/LJR18531) · [English](README_EN.md)

</div>

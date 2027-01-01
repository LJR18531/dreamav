# DreamAV v3：对齐 Lossta Sentry 架构

依据你提供的 OrangeCell 聊天记录整理出的规格，这一轮做了架构对齐。**下面每个数字都来自本机真实运行。**

---

## 1. 六引擎分层（已落地）

| 引擎 | 定位（OrangeCell 说法） | 本项目实现 | 状态 |
|---|---|---|---|
| **Genome** | 静态特征引擎 | 1653 维 PE 特征提取 | ✓ 已加载 |
| **Neuron** | 静态机器学习引擎 | LightGBM 240 棵 + 字节 CNN | ✓ 已加载 |
| **Motif** | 静态语义启发引擎 | YARA 8 个规则文件 + 结构启发式 | ✓ 已加载 |
| **Enzyme** | 静态仿真引擎 | 壳识别 / 容器解析 / UPX 去壳 / 嵌套 PE | ✓ 已加载 |
| **Receptor** | 动态行为防护引擎 | **未实现**（需要驱动 Hook 或沙箱，`SandboxCatch` 有这部分能力） | – |
| **Zerosta** | 云鉴定引擎 | **按你的要求不接云端** | – |

界面上显示为：`✓Genome ✓Neuron ✓Motif ✓Enzyme –Receptor –Zerosta`——**没加载的引擎不会显示成可用**。

## 2. 检测命名（已实现）

格式与 Lossta Sentry 一致：

```
Neuron!Enzyme@UPX:Trojan.Generic
  │       │      │        └─ 威胁分类（从规则标签/关键词推断）
  │       │      └────────── 壳家族（PEiD 签名归一化）
  │       └───────────────── 途经引擎（只有「去壳后才检出」才写）
  └───────────────────────── 主判引擎
```

实测样本输出（来自真实加壳样本）：

| 文件 | 判定 | 检测名 |
|---|---|---|
| UPX 加壳 dropper | 恶意 0.9994 | `Neuron!Enzyme@UPX:Trojan.Generic` |
| ASProtect 样本 | 可疑 0.6120 | `Motif@ASProtect:Trojan.Generic` |

## 3. Enzyme 三层体系

| 层 | OrangeCell 定义 | 本项目状态 |
|---|---|---|
| 第 1 层 | 容器解析 | ✓ 已实现：在文件里找内嵌 ZIP（自解压安装包），解出条目递归处理；7z/RAR/CAB 只识别不解包（无可靠解包库） |
| 第 2 层 | 已知壳解包 | ✓ 部分实现：**UPX 用官方 `upx -d` 真去壳**（实测还原 360448 字节，与原文件完全一致）；嵌套 PE 按节表切出真实镜像；其余壳走通用提取 |
| 第 3 层 | Enzyme 虚拟机脱壳 | ✗ **未实现**。需要 x86 模拟器 + 指令跟踪 + IAT 重建，这是数周级工程量，我不会假装有 |

**能力边界**：VMProtect / Themida 这类需要动态执行才能还原的壳，拆不出来就如实报 `failed`，不会标记成"已脱壳"。

## 4. 壳种类检出率与破壳率（真实数字，不粉饰）
| 指标 | 本项目 | OrangeCell 声称 |
|---|---|---|
| PEiD 壳签名（过滤编译器指纹后） | 2817 条 | — |
| 归一化后的壳家族 | **45 个** | 322+ 种 |
| 有专用去壳配方 | **1 个（UPX）** | 100+ 种 |
| 签名未归一化 | 170 条 | — |

差距是真实的：我们只有 45 个家族、1 个配方。要追到 322 种需要更完整的壳特征库
（PEiD 之外还有 ExeInfoPE/Signature 库），要追到 100+ 配方需要为 ASPack/Themida
等逐个实现或集成第三方解包器，这是渐进工程，不是一轮能补上的。

## 5. WebView2 GUI（自建宿主，已跑通）

**为什么不用 pywebview**：pywebview 6.2.1 + pythonnet 3.2.1 在本机启动时无限递归
（`window.native.AccessibilityObject... maximum recursion depth exceeded`），窗口起不来。

**改为自建**：
```
Python 本地 API 服务（ThreadingHTTPServer，/api/*）
        ↕ fetch
C# WebView2 宿主窗口（WinForms + Microsoft.Web.WebView2）
```
- 宿主：`csharp/src/DreamAV.WebHost`（约 70 行，72 KB exe）
- 服务：`dreamav/gui_web/server.py`
- 界面：`dreamav/gui_web/webui/{index.html,style.css,app.js}`

**验证证据**：
- 进程树：宿主 `DreamAV.WebHost.exe` → 子进程 `msedgewebview2.exe`（真 WebView2 内核）
- 窗口截图：`data/reports/webview2_real.png`（原生窗口内是真实界面）
- 无头 Edge 通过 HTTP 加载真实数据的截图：`data/reports/webui_http.png`

**功能**：全盘 / 快速（11 处常见落毒位置）/ 自定义（原生多选文件夹）、六引擎状态页、
隔离区与信任区（表头全选 + 批量操作）、日志实时查看、导出报告、扫描结果实时流式刷新。

> 踩到的坑：本机注册表配置了系统代理 `127.0.0.1:26561`，导致 urllib/Edge 访问
> localhost 的 POST 被代理劫持返回 404。WebView2 宿主已显式加 `--no-proxy-server`。

## 6. 性能 / 检出 / 误报（延续上一轮实测）

| 指标 | 数值 | 说明 |
|---|---|---|
| 单文件（Python） | ~155 ms | YARA 级联后 |
| 单文件（C#） | ~0.8 ms | 适合全盘 |
| 真实样本检出 | 91.9%（102/111） | theZoo 111 个 PE，66 家族 |
| 良性误报 | 0%（0/400） | 系统 + 第三方软件 |
| 家族隔离测试集 | AUC 0.9999 / 召回 86.8% / FPR 0 | 1060 恶意 / 71 家族 |

## 6.5 本轮追加的三项改动（都有实测）

### (1) Enzyme 第 1 层补完：ZIP / 7z / CAB

| 容器 | 实现 | 实测 |
|---|---|---|
| ZIP | 纯内存 `zipfile` | 提取 2 个条目，内层 PE 内容正确 |
| 7z | `py7zr` 的 `extract(factory=BytesIOFactory)` | 提取 1 个条目，内容正确 |
| CAB | 系统自带 `expand.exe`（临时文件用后即毁） | 提取 1 个条目，内容正确 |
| RAR | 无可靠 Python 库 | 只识别、不解包（如实标注） |

自检脚本：`tools/test_containers.py`（**全部通过**）。

> 踩坑记录：py7zr 1.1 移除了 `read()/readall()`，且 `BytesIOFactory` 不是上下文
> 管理器、必须传 `limit`；取数据要先 `seek(0)` 再 `read()`。

### (2) 多进程吞吐（真正能吃多核的路径）

Python 的特征提取全程持有 GIL，**线程池提速几乎为零**，所以改成进程池：
`dreamav/scan/parallel.py`，CLI 加 `--processes N`，WebView2 界面的批量扫描
（≥200 文件）也走这条路径。

| 场景 | 单进程 | 多进程 | 提速 |
|---|---|---|---|
| 基准工具 400 个系统 DLL | 76.7 s（5.2/s） | 29.3 s（13.6/s，10 进程） | **2.61×** |
| CLI 扫 `System32\drivers` 487 个驱动 | 61.9 s | 38.2 s（8 进程） | **1.62×** |
| 结果一致性 | — | 400/400、487/487 完全一致 | 0 条差异 |

**硬件天花板**：本机 18 逻辑核，纯 CPU 任务 12 进程只有 **4.09×**（大小核+功耗限制），
所以 2.6× 已经接近实际可用上限，不是代码没写好。

### (3) 修掉一类结构性误报

复扫 `System32\drivers`（487 个合法驱动）发现 6 个"可疑"，根因是
**CNN 把合法驱动打到 0.8、树模型只给 0.0003**，而"引擎分歧"规则会取较高分。

两处修正：
1. 分歧升级要求较高分 **≥0.90**，否则按加权处理（树模型对 PE 结构判别力更强）；
2. 非 PE 文件不做树模型推断，CNN 分数需 **≥0.90** 才采信（此前 .txt 被打 0.55）。

修正后：**487 个驱动 → 0 恶意 / 0 可疑**；theZoo 111 个真实恶意样本检出率
保持 **91.9%** 不变，良性误报 **0%**。

---

## 7. 仍然欠缺（诚实清单）
1. **Enzyme 第 3 层（虚拟机脱壳）没有**，VMProtect/Themida 拆不了；
2. 壳家族 45 个、配方 1 个，距离 322 种/100+ 配方还有很大差距；
3. **Receptor（动态行为）没有**——这需要驱动级 Hook 或沙箱，和 `SandboxCatch` 是同一类工程；
4. **银狐没有样本**，无法给出针对性结论；
5. 全盘扫描吞吐受 Python 特征提取限制，建议批量场景用 C# 引擎。

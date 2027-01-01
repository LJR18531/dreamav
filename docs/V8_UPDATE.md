# V8 更新：全面优化（能力、误报、性能、大文件、打包）

> **一句话**：V8 把「脚本类完全检不出」「大安装包误报」「误报压不住」「大文件签名盲区」四件事都做了
> 有真实数据的修复；同时用独立留出集把「98.93% 到底是不是过拟合」查清楚了：
> **不是 PE 过拟合，是报数口径 + 脚本空洞**。wave6 新鲜样本上 **PE 90.15%（n=132）**、
> 脚本从 1/12 提升到 **12/12**，干净良性硬误报 **20 → 13（0.15% → 0.097%）**，召回零损失。

- 各专题的完整数据在 `docs/V8_*.md`，本文只做汇总与口径约定
- 所有数字都来自本机真实运行（命令在各专题文档里，可复现）
- 版本：V8 / 2026-11-14 ~ 11-15

---

## 0. 一张表看变化

| 维度 | V7（上一版） | V8 | 证据 |
|---|---|---|---|
| 干净子集恶意检出（模型没见过，72 条） | 31/72 = 43.06% | **71/72 = 98.61%**（PE 26/26、脚本 40/40、仅 1 条 MSI dropper 停在可疑） | `V8_OVERFIT.md` + 本轮复测 |
| 脚本类（BAT/VBS/JS/HTA） | 0/41（0%） | **51/51 applicable = 100%**（只到可疑） | `V8_SCRIPTS.md` |
| 干净良性硬误报（13,397 条） | 20（0.149%） | **13（0.097%）**，总告警 73 不变（只降级不放行） | `V8_FPGUARD.md` |
| 干净良性软误报 | 53（0.54%） | 60（0.54%：7 条由硬误报降级转入） | 同上 |
| wave6 新鲜样本（146 条，从未参与训练） | — | **恶意 131/144 = 90.97%**（PE 119/132、脚本 12/12） | `V8_HELDOUT.md` |
| 283MB 官方微信安装包 | 判恶意 0.8915 | **clean 0.0**（流式签名 ok / Tencent + 可信发布者策略） | `V8_AUTHSTREAM.md`、`V8_HELDOUT.md` |
| 171MB Chrome 企业版 MSI | 判可疑 0.74 | **clean 0.0**（非 PE 容器跳过 CNN，YARA 只作证据） | 同上 |
| 开集门控（两阶段第二级） | 模块就绪未接线 | **已接线**（证据字段 + 可选抬分，ONNX 推理 0.107ms） | `V8_OPENSET.md` |
| 大文件 Authenticode | >256MiB 一律 skipped | **流式校验**：283MB 263ms / 16MB 内存，结论 ok | `V8_AUTHSTREAM.md` |
| 扫描吞吐 | 11.6 文件/秒（单进程） | 见 `V8_PERF.md` | 性能专题 |
| 发布包 | 网页界面、卡在枚举、ENOENT | **原生 WebView2 窗口 + 120MB 单文件夹 + 枚举 0.6s** | 本文 §6 |

---

## 1. 报数口径（必须先看这一节）

同一套引擎，数字可以差 8 个百分点，取决于测的是什么：

| 口径 | 含义 | 数字 |
|---|---|---|
| **in-sample** | 语料里训练/验证用过的 1,874 条恶意 | 99.18%（引擎级；这个数不能对外当"检出率"） |
| **干净子集** | 语料里剔除训练集后剩下的 72 条（PE 26 / 脚本 46） | 98.61%（PE 26/26、脚本 40/40、MSI 1 条可疑） |
| **wave6 新鲜样本** | 从 GitHub 新采的 144 条恶意（完全没参与任何环节） | **90.97%**（PE 90.15% / 脚本 12/12） |
| **真正陌生良性** | 13,397 条未见良性里 top-1 相似度 <0.90 的 1,747 条 | 硬误报 0.286%（本轮优化前测值；fpguard 之后整体 0.097%） |

**98.93% 那个数字的成因**（`V8_HELDOUT.md` §5 有完整归因）：
- 1,874 条评测恶意 **100% 在训练集里**（in-sample，虚高主要来源）；
- v2 之前脚本类是空洞，v3 补上后整体 gap 从 −15.60pp 收窄到 **−7.96pp**；
- 近重复只贡献 −0.32pp（**不是** gap 来源）；
- **PE 90.15% vs 干净子集 PE 26/26=100%，Fisher p=0.129 → 没有 PE 过拟合的显著证据**。

---

## 2. 能力：脚本检测链（最大的一块）

此前非 PE 走不了树模型，只剩拿 PE 训练出来的 CNN，再被"非 PE 置信度<0.90 一律按安全"钳到 0.34 分，
所以 40 条现代 BAT 服务看门狗 **0/40**。

`dreamav/scan/scripts.py`：73 条证据规则 + 组合打分（服务看门狗、计划任务持久化、PowerShell 下载执行、
bitsadmin/certutil/mshta、Run 键、破坏性命令、base64/混淆）。**分数上限 0.74，只抬到可疑**。

| 指标 | 结果 |
|---|---|
| 恶意脚本召回 | **51/51 applicable = 100%**（Wilson 95%CI 93.0–100）；bat 41/41、vbs 6/6、js 3/3、hta 1/1 |
| 良性脚本误报 | **1/700 = 0.14%**（唯一 FP 是 Node.js 官方安装器的 PowerShell 下载 cradle，未加白名单掩盖） |
| 单规则 vs 组合 | 最好的单条规则单独只检出 1/51，全部 51 条都靠 ≥2 条证据 |
| 耗时 | 160B BAT 0.18ms（mean）；良性 700 条 mean 2.77ms / p95 10.1ms |
| 接入后对 13,397 干净良性的新增可疑 | **0 条** |

缺口（如实写）：没有真 held-out（100% 是设计集上限）；浏览器扩展 JS dropper 不在覆盖内；
4 条 silerfox VBS 只有 0.352，刚过阈值，脆弱。

## 3. 误报治理：证据型降级器

`dreamav/scan/fpguard.py`：4 条规则（WDF 联装器 / 已签名可信安装器 / 签名失效但模型无证据 / 卸载器结构），
**只降级不放行**（最高恶意→可疑），0.009ms/次。

- 13,397 干净良性：硬误报 **20 → 13**（0.149% → 0.097%），7 条降级转可疑；**总告警 73 条不变**（不包装成总量下降）；
- 召回零损失：1,946 条语料恶意 1,930 → 1,930；wave6 131 → 131；降级 0 条；
- 主动放弃一条"看起来能降更多"的规则：实测"无签名 + 安装语义 + SFX 结构"会命中 **25 条恶意语料**，宁可不降。

剩余 13 条硬误报全部有解释（7 条无签名自解压安装器、3 条无签名 DLL、2 条 AviSynth 插件、1 条 7-Zip 卸载器被 YARA 硬阻断）。

## 4. 大文件：签名不再盲区 + 两条策略

### 4.1 流式 Authenticode（`authstream.py`）
- 200/200 小文件与内存版**逐字段完全一致**（13 字段）；
- 283MB 微信：`ok / CN=Tencent`，**263ms、RSSΔ 16.2MB**（内存版需要 270MB）；
- 117MB 篡改钉钉：`mismatch`（与 V8_OVERSIZE 的结论一致）；
- 非 PE：`unparsable`，只读文件头 0.5ms。

### 4.2 两条判定策略（写进 engine，可解释）
1. **截断降级**：>256MiB 只分析前缀时，不得下"恶意"结论 → 最高可疑（只有 YARA 硬阻断 / modern HashMismatch 能维持恶意）；且截断文件不触发 KNN 抬分。
2. **超大已签名安装包放行**：>100MB + **全文件**签名 ok + 发布者命中可信白名单 + 无 YARA 硬阻断 → 按安全处理。
   微信安装包走的就是这条；**风险已记录**：被盗/滥用证书签名的超大恶意文件会被同样放行（语料里有 `Trojan.Destover-SonySigned` 先例，但体积小走不到这条规则）。

### 4.3 非 PE 容器
`.msi/.cab/.zip/.7z/.rar/.gz/.tar/.iso`：跳过字节 CNN（CNN 看到的是压缩流），YARA 命中只作证据。
171MB Chrome MSI 因此从"可疑 0.74"变成 **clean 0.0**。
代价：拆包没解出内层时，MSI dropper 只能到"可疑"（实测 1 条 `Trojan.Dropper.MSI` 由恶意降为可疑）。

## 5. 开集门控接线（两阶段）

`openset.py` 接进 `engine.py`（`ScanEngine(use_openset?)` → 自动加载 prod 模型）：
- 输出 `result.openset`：`distance_to_known / nearest_family / nearest_similarity / topk / novel_flag / calibrated_score`；
- 单调性写死：只把安全抬到可疑、绝不越过恶意阈值；`openset.escalate=False`（默认）时**只作证据**，不改判定；
- 编码器已导出 ONNX，**0.107ms/样本**（torch 版 0.47ms），发布包不带 torch 也能用；
- 实测：prod 模型 230 原型 / 99 类 / 阈值 0.3087 / 独立良性 FPR 0.667%。

## 6. 打包与体验

| 项 | 之前 | 现在 |
|---|---|---|
| 界面 | 默认浏览器（PyQt5 被裁掉、WebView2 宿主没编译） | **原生 WebView2 窗口**（标题栏/最小化/关闭，1360×880），宿主缺失才退浏览器 |
| 快速扫描 | 11 个重目录递归 → ~110 万文件，界面卡在"正在枚举文件" | 8 个目标 + Temp/Downloads/Desktop 只扫一层 + 枚举进度与 20 万上限 → **4,768 文件 / 枚举 0.6s / 全扫 180s** |
| 目录联接 | `AppData\Local\Application Data` 被当普通目录递归（无限套娃） | 按 reparse point 剪枝 |
| 图片误报 | Temp/桌面的 39 张 PNG 被 CNN 打到 0.97 → 122 条"可疑"几乎全是截图 | 非 PE 媒体/文本跳过 CNN → 可疑 122 → 9 |
| 发布体积 | 119MB（无开集模型） | **121MB**（多了开集 ONNX 1.8MB） |

**已知打包缺陷（如实写）**：发布包在扫描 **>256MB 的单个 PE 安装包**时会在原生层崩溃
（`0xC0000409`，faulting module 是 bundled VCRUNTIME140.dll；源码运行/venv 同样输入正常）。
最小复现：`dist\DreamAV\DreamAV.exe scan <283MB 安装包>` ≈ 22s 崩溃；
`--no-tree --no-cnn`（只做签名+结构+规则）可正常完成并给出 clean。
范围：语料里只有 1 个这样的文件（wave6 的 283MB 微信安装包）；<256MB 的文件（含 172MB）不受影响。
建议用法：超大安装包用 `--no-tree --no-cnn`，或在源码环境（venv）扫描。

## 7. 性能

`docs/V8_PERF.md`（分阶段剖析 + 位精确优化）。要点：

| 优化 | 效果 | 一致性 |
|---|---|---|
| YARA 规则集按 PE/非 PE 分型（`packed.yar` 的 base64 规则以 `uint16(0)==0x5A4D` 为前提，非 MZ 输入不可能命中） | 非 PE 文本 **18.81 → 74.3 文件/秒（3.95×）**，YARA 阶段 43.4ms → 0.7ms | 判定不变 |
| PE 特征提取微优化 | 小 PE **1.20×**、200KB–5MB **1.24×**、46MB **1.23×** | 300 样本特征向量**逐位相同** |
| 并行/YARA/缓存 | 见文档 | 500 混合样本 verdict 全同、\|Δscore\|=0 |

**最大瓶颈不在 Python 特征提取，而在 PEiD 全文件壳签名扫描**（`packers/peid.py:207`，纯 Python
131072 次偏移 × 57 条通配签名）：400 个小 PE 基准里占 **88.4%** 的时间（240ms/文件，最慢 5.8s）。
本轮只加了「<4KB 不扫」的零风险护栏；**Aho-Corasick 锚点索引**的完整补丁写在 `V8_PERF.md §7.1`，留到下一轮。
另一个大项是大文件 YARA：`packed.yar` 的无上界 base64 正则在 46MB 文件上单次可达 5.25s，建议把
`{48,}` 改成 `{48,4096}`（规则内容问题，不是引擎问题）。

**硬约束**：特征向量必须与历史缓存逐位一致 —— `tools/check_feature_golden.py` 用 120 条样本对照
2026-11-14 20:31 的缓存，结果 **120/120 逐位相同**。

## 8. 回归状态（本轮最终）

| 测试 | 结果 |
|---|---|
| `pytest tests/` | 19 passed |
| `tools/test_cache.py` | 11/11 通过 |
| `tools/test_security_log.py` | 19/19 通过 |
| `tools/test_packers.py` / `tools/test_containers.py` | 全过 |
| `tools/test_oversize.py` | 默认 PASS 33 / FAIL 0（大样本全量版 PASS 97） |
| `tools/test_authstream.py` | PASS 62 / FAIL 0 |
| `tools/eval_scripts.py` | 退出码 0（51/51、1/700） |
| `tools/eval_fp.py` | 退出码 0（20→13 硬误报，召回 0 损失） |
| `tools/check_feature_golden.py` | 120/120 逐位一致 |

> 注：在 GBK 控制台直接跑带 ✓/✗ 的工具会因编码崩溃，请设 `PYTHONIOENCODING=utf-8`。

## 9. 仍然欠缺的（按影响排序）

1. **现代恶意样本几乎没有**：wave6 里 2024–2026 恶意 = 0（来源最新 2021），所以"能不能查最新样本"仍无证据；
2. **脚本链只到可疑**，且是设计集自测，没有真 held-out；
3. **MSI 拆包缺口**：`detect_installer(data)` 没传文件名，MSI 常识别失败 → 内层不拆，恶意 MSI 仍是盲区；
4. **证书链没验**：`authstream`/`modern` 只校验摘要一致性，自签"Microsoft Corporation"理论上能过；
5. **打包版超大 PE 崩溃**（§6）；
6. 13 条残余硬误报（§3）；
7. wave6 只有 2 条良性，**误报率无法从 wave6 外推**。

## 10. 复现命令

```powershell
# 干净子集（模型没见过的 72 条恶意）
.venv\Scripts\python.exe tools\eval_manifest.py --manifest data\corpus\manifest_unseen_mal.csv --processes 4 --no-knn --no-cache --tag unseen_mal_v8c

# 干净良性 13,397（约 17 分钟）
.venv\Scripts\python.exe tools\eval_manifest.py --manifest data\corpus\manifest_unseen_benign.csv --processes 6 --no-knn --no-cache --tag unseen_benign_v8b

# wave6 新鲜样本
.venv\Scripts\python.exe tools\eval_heldout.py --manifest data\corpus\manifest_wave6.csv

# 脚本链 / 误报降级 / 大文件签名
.venv\Scripts\python.exe -X utf8 tools\eval_scripts.py
.venv\Scripts\python.exe tools\eval_fp.py --set all
.venv\Scripts\python.exe tools\test_authstream.py

# 打包
powershell -ExecutionPolicy Bypass -File packaging\build.ps1
```

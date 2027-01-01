# V9 语料扩容与黑白平衡：做了什么、真实结果、为什么生产模型没换

> **一句话**：这一轮把语料从 **1,946 恶意 / 19,956 良性** 扩到 **2,578 恶意（+632）/ 25,561 良性（+5,605）**，
> 并做了 **1:1 / 1:1.5 / 1:2 / 1:3 / 1:4.1 五档黑白比例**的重训对照。
> 结论是**不换生产模型**：新模型在固定阈值下看着更"能查"（wave6 90.97% → 98.61%），
> 但**同口径 AUC 反而从 0.9979 掉到 0.9955**，且 4,000 条干净良性上的误报从 **0.07% 涨到 1.05%**。
> 这是"把工作点推高"而不是"判别力变强"。语料留下了，模型没上。

---

## 1. 语料扩容（真实数字）

### 1.1 黑样本：+632 个恶意 PE（253 个家族）

| 批次 | 来源 | 数量 | 说明 |
|---|---|---:|---|
| wave7 | GitHub 直读（cryptwareapps / mstfknn / DarkTux96 / CYB3RMX / corepy / x7peeps） | **98** | 23 家族；Carbanak / APT28 / Gozi / Turla / Stuxnet 等 |
| wave7b | GitHub 容器批次（密码 `infected` 的 zip/7z）：theZoo 239、wqsv 74、TestAccount4Github 66、fabrimagic72 63、jstrosch 57、Pyran1 18、kh4sh3i 9、mstfknn 8 | **534** | 132 家族；444 个容器 12.4 分钟 |
| 合计 | | **632** | 均通过：PE 头合法、sha256 逐条复核、与既有清单三方零重叠 |

恶意扩展名：`.exe 284 / 无扩展名 219 / .dll 104 / .bin 104 / 其他`。

### 1.2 白样本：+5,605 条（98 厂商 / 63 种工具链）

| 指标 | 数值 |
|---|---|
| 新增良性 | **5,605**（逐条 sha256 复核，与 6 份既有清单零重叠） |
| 厂商 | 98 个（Microsoft 873、Huawei 177、Alibaba 65、360.cn 54、Oracle 51、Qt 44、Adobe 26…） |
| 工具链 | 63 种（MSVC 2.24–2.56 / 6.0–14.51 跨代、**.NET 3,266**、Go 3、Rust 3） |
| 形态 | 安装器 706、MSI 263、驱动 194、Qt 177、Electron 75、SFX 8、普通应用 4,041、系统组件 144 |
| 大小 | <100KB 3,982 / 100KB–1MB 1,134 / 1–10MB 364 / >10MB 125 |
| 签名 | ok **84.1%（4,716）**、unsigned 617、unparsable 272（MSI）、mismatch 0 |

**必须说明的折扣**：第二轮"追加"里 2,161 条中有 2,067 条是 .NET 参考程序集、2,091 条无 CompanyName，
集中在 `dotnet\sdk|packs|shared`、`Reference Assemblies`、`Lenovo\Vantage\addins` 五个"装配场"（1,847 条），
厂商只 +1 —— 这正是既有良性语料的**同质化模式**。因此另存了**精选变体 3,758 条**（剔除这四个装配场），
训练用精选版；全量 5,605 条保留在 `manifest_wave7_benign.csv`（未删）。

### 1.3 平衡清单（新产物）

| 文件 | 行数 | 黑白比 | 用途 |
|---|---:|---|---|
| `data/corpus/manifest_train_balanced_v9_1to1.csv` | 5,012 | 恶意 2,506 : 良性 2,506 = **1:1** | 低 FPR 检出对照 |
| `data/corpus/manifest_train_balanced_v9_1to4.csv` | 12,823 | 2,506 : 10,317 ≈ **1:4.1** | "多看良性多样性"对照 |
| 旧 `manifest_train_balanced.csv` | 8,433 | 1,874 : 6,559 = 1:3.5 | V8 生产树用的口径 |

> 两个新清单都**不含任何评测集**：wave6（144 恶意 + 2 大安装包）、`manifest_unseen_mal`（72）、`manifest_unseen_benign`（13,397）保持完全留出。

---

## 2. 黑白比例扫描（同一家族隔离切分，300 棵树）

语料：2,506 恶意 / 10,317 良性；家族隔离留出 **130 个家族**，测试集 2,564 条（恶意 501）。

| 黑白比（良性:恶意） | 训练行数 | AUC | TPR@0.1%FPR | TPR@1%FPR | 召回@0.75 | FP@0.75 |
|---|---:|---:|---:|---:|---:|---:|
| **1:1.0** | 5,012 | 0.9958 | **70.5%** | 92.0% | **85.4%** | 0.388% |
| 1:1.5 | 5,013+ | 0.9960 | **70.5%** | 92.0% | 85.4% | 0.388% |
| 1:2.0 | 6,015 | 0.9966 | 69.3% | 92.8% | 84.2% | 0.291% |
| 1:3.0 | 8,020 | 0.9964 | 67.5% | 94.8% | 83.8% | 0.339% |
| 1:4.1（全部良性） | 12,823 | 0.9964 | 66.1% | 93.2% | 81.4% | 0.291% |

**读法**：
- 在**同一切分**下，1:1 的 TPR@0.1% 最高（70.5%），1:4.1 最低（66.1%）——把良性压得越少，低误报段越强；
- 但差异只有 4.4pp，且 1:1 的 FP@0.75（0.388%）比 1:4.1（0.291%）高；
- 这组数字**不能跨语料比较**（V8 的语料只有 121 家族，V9 有 253 家族、更难），所以必须看引擎级同一评测集。

---

## 3. 引擎级对照（同一评测集、同一 V8 引擎代码，只换树模型）

用 `config.json` 临时指向候选树，其它组件（CNN / modern / scripts / fpguard / Enzyme）完全一致：

| 评测集 | V8 生产树 | V9 新树（1:1） | 判读 |
|---|---:|---:|---|
| wave6 新鲜样本检出（144 恶意） | 131 = **90.97%** | 142 = **98.61%** | 看着大涨 |
| wave6 纯恶意 | 74.31% | 90.28% | 同上 |
| 干净良性 4,000 条：硬误报 | 3 = **0.07%** | **42 = 1.05%**（可疑 60 = 2.55%） | **崩了 15 倍** |
| 干净子集 72 条恶意 | 70 = 97.22% | 70 = 97.22% | 打平 |

**同口径 AUC（wave6 恶意 vs 4,000 良性，不依赖阈值）**：

| 模型 | AUC |
|---|---:|
| **V8 生产树** | **0.9979** |
| V9 新树 | 0.9955 |

**结论**：V9 在固定 0.75 阈值下"检出更多"，是因为它把整个分数分布往上推了（更激进），
**排序能力（AUC）反而下降**，同时把误报从 0.07% 推到 1.05%。这不是"提高检出"，是"移动工作点"。

---

## 4. 为什么没提升（分析，有证据的部分）

1. **新增恶意样本偏老、偏同类**：wave7 最新 2024（1 条），2025–2026 = 0；wave7b 2023+ 仅 3 条。
   wave6 评测集里引擎原来漏的 13 条 PE，恰恰不在这些老家族的能力范围内。
2. **1:1 平衡是"丢数据"换来的**：2,506 恶意只允许 2,506 良性，而旧口径有 6,559 良性。
   良性多样性下降 → 模型对良性边界的估计变松 → 误报上升。
3. **新良性样本里有 1,847 条 .NET 参考程序集**（去掉后仍有 1,453 条 .NET）：它们把"良性"往 .NET 方向拉，
   对非 .NET 的良性覆盖没有帮助，反而稀释了安装器/驱动的权重。
4. **阈值是全局的**：`malicious_threshold=0.75` 是 V8 语料上校出来的；换模型不重校阈值必然偏。

---

## 5. 因此本轮的处置

- **生产模型保持 V8（`data/models/tree_lgbm.txt`，222 棵树）**，不换。
- 新语料 + 平衡清单**全部保留**（后续轮次可直接用）：
  `manifest_wave7_mal.csv`、`manifest_wave7b_mal.csv`、`manifest_wave7_benign.csv`、
  `manifest_train_balanced_v9_1to1.csv`、`manifest_train_balanced_v9_1to4.csv`；
  特征缓存 `data/cache/v9/features.npz`（12,823 × 1653，406 秒抽完，可复用）。
- 训练产物保留在 `data/models/tree_v9/`（1:1）与 `data/models/tree_v9_r4/`（1:4.1），带完整 meta，可复现。

## 6. 下一轮该怎么做（按证据排序）

1. **先重校阈值再谈换模型**：把候选模型放到干净良性集上做保序回归/分位数校准，让 0.75 对应同样的 FPR，
   再比 TPR。本轮没做这一步，所以"固定阈值对比"对新模型不公平——但 AUC 已经说明判别力没提升，这才是关键。
2. **补现代样本**：2023–2026 的恶意样本是硬缺口（wave6 采集也是 0）。没有现代样本，任何增量的家族都帮不上现代检出。
3. **良性增量要"去装配场"**：用 curated 已经是这个思路；下一轮应主动按"应用目录/厂商"配额，而不是按文件数。
4. **黑样本优先补"引擎现在漏的那一类"**：wave6 的 13 条漏检集中在少数几类 PE（见 `V8_HELDOUT.md` §4），
   定向找同族样本比随机加量有效得多。

## 7. 复现

```powershell
# 黑样本采集（容器批次）
.venv\Scripts\python.exe tools\harvest_wave7.py verify --container
# 白样本采集（精选变体在 _meta 下）
.venv\Scripts\python.exe tools\harvest_wave7_benign.py --use-cache --append
# 平衡清单
.venv\Scripts\python.exe tools\build_balanced_corpus.py
# 比例扫描 + 重训
.venv\Scripts\python.exe tools\train_v9.py --mal-manifest manifest_wave7_mal.csv `
    --mal-manifest manifest_wave7b_mal.csv --mal-manifest manifest_train_balanced.csv `
    --benign-manifest manifest_train_balanced.csv `
    --benign-manifest data\raw\wave7_benign\_meta\manifest_wave7_benign_curated.csv `
    --ratio-sweep 1,1.5,2,3,4.1 --threads 6 --out data\models\tree_v9
# 同口径对照（换树 → 跑评测 → 比 AUC）
.venv\Scripts\python.exe tools\compare_auc.py
.venv\Scripts\python.exe tools\compare_operating_points.py
```

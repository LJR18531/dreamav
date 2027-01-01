# V6 神经指纹：度量学习零样本 + 多原型少样本 + 容量曲线

> **一句话结论**：把"家族分类边界"换成"度量空间"后，`FingerprintEncoder`（1653→256→128，**45.7 万参数**）
> 在**完全没见过的 67 个家族**上做出可用的检索/少样本证据：5-way 5-shot **74.89% ± 10.11**（PCA-kNN 74.05%）、
> recall@5 **89.83%**（PCA 79.83%）、开放集 AUROC（已知良性+恶意 vs 新家族）**0.9125**（PCA-kNN 0.7364）；
> 但零样本 retrieval@1 反而比 PCA 低 3.33pp。容量曲线证明 **0.43~0.49M 参数已经够用**，
> 继续加维度/代理没有可靠收益——**瓶颈是训练家族数（29 个 / 1,226 条恶意），不是参数量**。

- 代码：`dreamav/scan/fingerprint.py`、`tools/train_fingerprint.py`、`tools/eval_fingerprint.py`
- 模型产物：`data/models/fingerprint/`（`encoder.pt` 1.8MB、`proxies.npz` 44KB、`gallery.npz` 3.3MB、`meta.json`、`splits.npz`、`train.log`）
- 全部数字：`data/models/fingerprint/eval.json`、`capacity.csv`、`sensitivity.csv`（本机 CPU 实跑，2026-11-14）
- **所有指标来自家族隔离测试集；测试集从未参与任何超参选择**（选型用独立的 `select_novel` 家族，见 §2）

---

## 1. 方法

### 1.1 为什么放弃分类边界

V5 的 LightGBM 对训练家族召回 99.8%，但留出家族只有 93% 左右——分类边界对"没见过的家族"没有外推能力。
度量学习换一个目标：不学"这个样本属于哪个已知家族"，而是学一个嵌入空间，让**同族靠近、异族远离**。
于是：

- **零样本**：新家族一个样本都不给，也能看它落在已知样本邻域的哪里（开放集拒绝）；
- **少样本**：新家族给 5 个样本，用 support 均值当原型做 5-way 分类，**不重训网络**；
- **证据链**：直接返回"和你最像的 5 个样本及其家族"，比一个分数更可解释。

### 1.2 架构与参数量

```
原始 1653 维 PE 特征
  → (x − mean) / std                      # 标准化 buffer 随模型保存
  → Linear(1653, 256)
  → LayerNorm(256) → GELU
  → Linear(256, 128)
  → LayerNorm(128) → L2 normalize          # 可选残差：hidden==dim 直连，否则线性投影
```

- 默认配置：`hidden=256, dim=128`，**参数量 457,088**（满足 0.3M~2M 约束；12 个容量配置的参数量 432,224~490,240）
- 代理：每类 K 个可学习向量（K∈{1,4,8}），与嵌入同维、L2 归一化；最终模型 91 个代理
- `encoder.pt` 1.8MB、`proxies.npz` 44KB、`gallery.npz` 3.3MB（6,473×128 float32 + 元数据）

### 1.3 Multi-Proxy Anchor Loss（多代理锚损失）

每类有 K 个可学习代理 $\{p_{c,1},...,p_{c,K}\}$。对一个 anchor $x$（嵌入 $z$，单位球面）：

$$
L(x) = \underbrace{\mathrm{softplus}\big(\alpha(\delta-\max_{p\in P_{c(x)}} s(z,p))\big)}_{\text{拉最近的同类代理}}
     + \underbrace{\mathrm{softplus}\big(\alpha(\max_{q\notin P_{c(x)}} s(z,q)-\delta)\big)}_{\text{推最难的异类代理}}
$$

- $s$ 是余弦相似度，$\alpha$ 是相似度缩放，$\delta$ 是 margin。默认 **α=32、δ=0.1**（Proxy-Anchor 论文同量级）。
- **只拉最近同类代理**是刻意的：家族内多模态时（良性尤其明显），不同代理会被不同模态的样本"认领"，
  不会像单代理那样把多峰压成一个均值。异类侧取 hardest negative，提供难负样本。
- 与 CVPR'20 Proxy-Anchor 的差别：原论文对每个代理聚合所有同类/异类样本；这里按 anchor 做
  "最近正代理 + 最难负代理"，是多代理版本的 hard-assignment 形式，训练更稳、对多模态更友好。
- **任务书里的 α=0.1 也做了**：它对应"相似度缩放只有 0.1"，softplus 近似线性、margin 几乎无效。
  实测（§6.3）α=0.1 的选型 AUROC 只有 0.556~0.579，明显差于 α≥16 的 0.620~0.716。
  本实现默认 α=32，最终模型 α=16、δ=0.05。
- 损失用 PK 采样训练：每 batch 抽 16 个类 × 16 条样本（小类有放回），batch=256——避免良性
  占 80% 样本把损失淹没。

### 1.4 多原型初始化（KMeans / DBSCAN）

直接随机初始化 K 个代理会退化。流程是两段式：

1. **Phase A（热身，5 epochs）**：每类先只初始化 1 个"类均值代理"，让编码器先学出一个有结构的空间；
2. **Phase B**：在**当前嵌入空间**里对每类做 KMeans（默认；`--proxy-init dbscan` 可切 DBSCAN）
   得到至多 K 个原型，挂成可学习代理继续训练。DBSCAN 用余弦距离 + 近邻距离分位数定 eps，
   簇数不足 K 时用 KMeans 补齐；簇数超过 K 时取最大的 K 个簇。
3. 每类代理数自动截断到 `min(K, 该家族训练样本数)`——2~5 条样本的小家族只有 2~5 个代理。

### 1.5 推理接口

```python
from dreamav.scan.fingerprint import FingerprintEncoder
enc = FingerprintEncoder.load("data/models/fingerprint")

emb = enc.embed(feature_row_1653)          # -> (128,)，已 L2 归一化；输入是原始特征
neighbors = enc.retrieve(emb, k=5)         # -> [{sha256, family, label, similarity, rank}]
score = enc.open_set_score(emb)            # -> {class_conditional_distance, nearest_class,
                                           #     class_margin, gallery_top1_similarity, gallery_distance}
```

单条查询延迟（单线程 torch，本机实测 60 条中位数）：
**embed 0.426 ms + retrieve(k=5) 0.234 ms ≈ 0.66 ms/样本**；PCA-128 基线 project+kNN ≈ 0.17 ms。

### 1.6 训练协议

- 优化器 AdamW（lr 1e-3，weight decay 1e-4），线性 warmup 3 epochs + cosine 衰减，最多 60 epochs；
- 梯度裁剪 5.0；FP32 CPU 训练；
- 早停指标不是代理 loss（实测 val loss 会一直升），而是**已知家族留出集上的泛化分数**：
  `val_retrieval@1 + val_5way5shot`（support 从 fit 抽、query 从 fit_val 抽），patience=12；
- 最终模型实际训练 31 epochs（best epoch 18），**144.3 秒**；GPU 不需要；
- 训练日志逐 epoch 写 `data/models/fingerprint/train.log`。

---

## 2. 数据与家族隔离切分（预注册）

数据：`data/cache/features.npz` = `manifest_train_balanced.csv` 的 8,433 条（恶意 1,874 / 98 家族，良性 6,559）。
**没有使用 manifest.csv 的 1,874 恶意扩大训练集**，避免口径漂移。

切分协议 `v6-fingerprint-family-disjoint-v1`（`build_family_split`，seed=20261114）：

| 用途 | 家族数 | 恶意 | 良性 | 说明 |
|---|---:|---:|---:|---|
| `fit`（训练） | 29（7 大 + 22 小） | 1,226 | 5,247 | 编码器 + 代理，共 30 类（29 家族 + benign） |
| `fit_val`（早停） | 7 大族样本级 10% | 148 | 656 | 由训练家族样本级留出 |
| `known_eval`（开放集 known 侧） | 同上 | 148 | 656 | 训练家族样本级留出，open-set known 打分 |
| `select_novel`（选型） | 2（`dataset9`、`Tab`） | 193 | 0 | **只用于选超参，不进训练、不进最终测试** |
| `test`（最终报数） | 67（6 中型 + 61 单样本） | 159 | 0 | 6 个 6~55 样本家族 + 61 个单样本家族 |

**为什么训练只剩 29 个家族？** 这是被数据逼出来的，不是按分数挑的：

- 5-way 5-shot 要求测试家族至少 6 条样本。整个语料里 ≥6 样本的家族只有 15 个（1,752 条），
  其中 9 个必须留给训练/选型，只剩 6 个中型家族（6~55 条，共 98 条）能整族留出；
- 其余 61 个单样本家族无法做检索/少样本（没有 gallery/support），但**全部留作开放集未知家族**
  （159 条未知恶意里 61 条是单样本家族）——这反而是更真实的"新家族只有一条样本"场景；
- 良性只有一个 `benign` 家族，按样本随机 80/10/10 切分（无家族隔离可言）。

选型家族规则也事先定死：测试家族之外，**样本数最少的两个 ≥6 样本家族**（`dataset9` 93 条、`Tab` 100 条）。
它们只用于选型，最终测试集里没有它们的样本。

> 注意：`dataset2/4/8/9/10` 是采集批次号而不是真实家族名，家族语义比 AV 厂商命名粗；这是语料的已知限制。

---

## 3. 零样本检索（留出家族，同一 query/gallery）

协议：测试集 6 个「≥2 样本」的留出家族里，每次抽 **每个家族 1 个 query**，其余 153 条测试样本作
gallery（含 61 个单样本家族的干扰项），重复 100 次；query 从 gallery 剔除。检索@1 看 top-1 是否同族。

| 方法（dim=128） | retrieval@1 | recall@5 |
|---|---:|---:|
| **神经指纹**（K=4，α=16，δ=0.05） | 69.83% ± 13.27 | **89.83% ± 9.69** |
| PCA-128 kNN（V5 同约定） | **73.17% ± 11.99** | 79.83% ± 12.31 |
| 配对差（指纹 − PCA） | **−3.33pp ± 1.96pp** | **+10.00pp ± 2.31pp** |

**分家族 retrieval@1（100 次抽 query 的平均）**：

| 测试家族 | 样本数 | 指纹 | PCA-128 |
|---|---:|---:|---:|
| `Trojan.Loader.MSBuildStego` | 6 | 100.00% | 100.00% |
| `Trojan.Regin` | 13 | 100.00% | 100.00% |
| `PUA.FakeInstaller.Chrome` | 9 | 85.00% | 85.00% |
| `Trojan-Dropper.Win32.Eva` | 55 | 79.00% | 86.00% |
| `SilerFox.NetSupport` | 8 | 55.00% | 55.00% |
| `Win32.Cutwail` | 7 | 0.00% | 13.00% |

**怎么读**：

- 指纹的 top-1 更差（−3.33pp），差距主要来自 Eva（79% vs 86%）和 Cutwail（0% vs 13%）；
- 但 **recall@5 高 10pp**：同族样本整体更靠拢，只是"最近的一个"偶尔是别的家族（单样本家族/近似变种）；
- 6 个 query 家族的家族级样本量太小，这个差距不能外推成全语料结论（§8）。

---

## 4. 开放集：已知家族 vs 留出家族

协议：已知侧 = `known_eval` 的 148 条训练家族恶意（可选加入 656 条良性变成 all-known 口径）；
未知侧 = 159 条留出家族恶意。分数越大越"未知"，AUROC 以未知为正类，bootstrap 1000 次 95% CI。

### 4.1 分数定义（同一分数定义同时用于指纹和基线）

| 分数 | 定义 |
|---|---|
| **多代理最近原型距离**（指纹，任务书要求的类条件距离） | `min over 91 proxies (1 − cos)` |
| 单质心类条件距离（指纹 / PCA 同定义） | 每个已知类取训练样本均值质心，`min over 30 classes (1 − cos)` |
| gallery-kNN 距离（指纹 / PCA 同定义） | `1 − max cos to 6,473 条训练 gallery`（最近已知样本，也是一种类条件距离） |
| 多代理按类校准距离（失败变体） | 每类用 gallery 的"到该类代理平均距离"做 z-score 校准，再取 min |

### 4.2 主表：malicious-known vs unknown（148 vs 159）

| 方法 / 分数 | AUROC [95% CI] |
|---|---:|
| **指纹 多代理最近原型（任务书定义）** | **0.8107 [0.7641, 0.8563]** |
| 指纹 单质心类条件 | 0.8112 [0.7607, 0.8587] |
| **指纹 gallery-kNN** | **0.8474 [0.8026, 0.8896]** |
| 指纹 多代理按类校准（失败变体） | 0.7583 [0.7012, 0.8078] |
| PCA-128 单质心类条件 | 0.7178 [0.6610, 0.7696] |
| PCA-128 gallery-kNN | 0.8360 [0.7894, 0.8795] |

配对 bootstrap（同批 known/unknown 重采样）：

| 对照 | ΔAUROC [95% CI] | 判定 |
|---|---:|---|
| 指纹多代理 vs PCA 单质心 | **+0.0929 [+0.0225, +0.1634]** | 指纹更好 |
| 指纹单质心 vs PCA 单质心（同定义） | **+0.0933 [+0.0268, +0.1602]** | 指纹更好 |
| 指纹 gallery-kNN vs PCA gallery-kNN（同定义） | +0.0114 [−0.0196, +0.0430] | **打平** |
| 指纹按类校准 vs PCA 单质心 | +0.0405 [−0.0270, +0.1075] | 不显著 |

### 4.3 all-known 口径（804 known：148 恶意 + 656 良性，vs 159 未知恶意）

这是更接近"新恶意 vs 已知好/坏软件"的操作口径：

| 分数 | 指纹 | PCA-128 |
|---|---:|---:|
| 多代理最近原型 | **0.9137 [0.8893, 0.9372]** | 0.3298 [0.2889, 0.3730]（单质心定义） |
| 单质心类条件 | 0.9018 [0.8711, 0.9310] | 0.3298 |
| gallery-kNN | **0.9125 [0.8841, 0.9379]** | 0.7364 [0.6962, 0.7766] |

**读法**：良性是高度多峰的（驱动安装器/自解压/系统 DLL 差异巨大），PCA 的单质心被良性长尾拖死
（AUROC 0.33，低于随机），而指纹的 K 代理把良性拆成多个模态后，开放集明显更稳（0.90+）。
但注意 known 侧包含良性时，指纹单样本家族只有 1 个代理、拟合更"贴合"，AUROC 有乐观成分。

### 4.4 操作点（用于接线参考）

gallery-kNN 开放集分数在 `known_eval`（804 条）上的分位数阈值，测试未知家族的通过率：

| known 分位数（FPR） | 阈值 | unknown TPR |
|---|---:|---:|
| 90%（10%） | 0.0755 | 80.50% |
| 95%（5%） | 0.1076 | 69.18% |
| 99%（1%） | 0.1929 | 30.82% |

指纹多代理分数同口径：阈值 0.8101/0.8950/0.9971 → TPR 77.36%/61.64%/34.59%。

**结论**：它适合做"可疑证据/分诊"，**不适合单独当 1% FPR 的硬判定器**（1% 工作点只能抓到 31% 新家族）。
生产阈值必须在真实良性语料（19,924 条）上重新校准，不能照搬这里的 known_eval 分位数。

---

## 5. 5-way 5-shot 少样本

协议：6 个测试家族里每 episode 抽 5 类，每类 5 support（无放回），其余样本作 query（每类上限 20），
support 均值 L2 归一化后当原型，query 按余弦最近原型分类；1000 个 episode。**网络不重训**。
（1-shot 为同协议参考。）

| 方法 | 5-way 5-shot | 5-way 1-shot |
|---|---:|---:|
| **神经指纹** | **74.89% ± 10.11**（均值 95%CI 0.63pp） | **59.29% ± 10.04** |
| PCA-128 原型 | 74.05% ± 11.43 | 55.16% ± 10.59 |
| 配对差 | **+0.84pp ± 0.66pp** | **+4.13pp ± 0.65pp** |

补充：每 episode 平均 query 数 31.7（5-shot）/ 48.5（1-shot）；类别池只有 6 个家族，每个 episode 是
"5 of 6"。

**怎么读**：

- 5-shot 只赢 0.84pp，**幅度很小**；1-shot 赢 4.13pp，说明嵌入空间的"每类单样本原型"更稳；
- episode 级 95%CI 很窄是因为 1000 个 episode 高度相关（同一批 6 个家族、support 有重叠），
  **不能当家族级置信区间**。家族级 n=6，外部效度受限；
- 与文献（FIPAPNet 5-way 5-shot 93%）不可比：那是 Omniglot/ImageNet 级别的类多样性与样本量，
  我们只有 29 个训练家族、1,226 条恶意样本，且测试家族是真实恶意家族而不是手写字符。

---

## 6. 容量曲线与饱和点（回答"参数够不够用"）

### 6.1 12 个容量配置（dim × proxies；α=32、δ=0.1 固定，hidden=256）

选型分数 `selection_score` = mean(选型家族 retrieval@1, 2-way 5-shot, 开放集 AUROC)，
**只在 `dataset9/Tab` 两个选型家族上算，测试集不参与**。

| dim | K | 参数量 | 代理数 | 选型分数 | test ret@1 | test rec@5 | test 5-shot | test AUROC(proxy) | test AUROC(质心) | test AUROC(gallery) | epochs | 训练秒 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 32 | 1 | 432,224 | 30 | 0.8294 | 79.50% | 83.50% | 66.10% | 0.7605 | 0.8421 | 0.8349 | 33 | 49 |
| 32 | 4 | 432,224 | 91 | 0.8417 | 73.67% | 84.67% | 71.45% | 0.7745 | 0.8329 | 0.8432 | 51 | 77 |
| 32 | 8 | 432,224 | 125 | 0.8240 | 76.17% | 81.33% | 67.49% | 0.7727 | 0.8290 | 0.8415 | 37 | 38 |
| 64 | 1 | 440,512 | 30 | 0.8396 | 81.00% | 86.33% | 71.22% | 0.6997 | 0.8375 | 0.8409 | 20 | 45 |
| 64 | 4 | 440,512 | 91 | 0.8431 | 74.50% | 87.50% | 75.40% | 0.8036 | 0.8489 | 0.8454 | 34 | 55 |
| 64 | 8 | 440,512 | 125 | 0.8468 | 77.17% | 91.00% | 69.95% | 0.7428 | 0.8366 | 0.8320 | 35 | 60 |
| 128 | 1 | 457,088 | 30 | 0.8311 | 81.33% | 89.00% | 64.30% | 0.8282 | 0.8456 | 0.8294 | 36 | 42 |
| 128 | 4 | 457,088 | 91 | **0.8488** | 69.33% | 88.17% | 71.69% | 0.7661 | 0.8298 | 0.8319 | 38 | 102 |
| 128 | 8 | 457,088 | 125 | 0.8457 | 76.17% | 88.33% | 72.29% | 0.7807 | 0.8278 | 0.8302 | 42 | 77 |
| 256 | 1 | 490,240 | 30 | **0.8521** | 78.33% | 88.50% | 65.20% | 0.7973 | 0.8306 | 0.8326 | 40 | 70 |
| 256 | 4 | 490,240 | 91 | 0.8411 | 75.83% | 87.17% | 71.58% | 0.7416 | 0.8271 | 0.8209 | 38 | 81 |
| 256 | 8 | 490,240 | 125 | **0.8542** | 82.83% | 84.83% | 66.35% | 0.7775 | 0.7797 | 0.7960 | 57 | 159 |

### 6.2 PCA 容量曲线（同一测试集/同一指标）

| dim | 解释方差 | test ret@1 | test rec@5 | test 5-shot | AUROC(质心) | AUROC(gallery kNN) |
|---:|---:|---:|---:|---:|---:|---:|
| 32 | 42.2% | 74.33% | 77.67% | 70.18% | 0.7127 | 0.8470 |
| 64 | 50.1% | 76.33% | 79.33% | 71.03% | 0.7237 | 0.8471 |
| 128 | 60.1% | 73.17% | 79.83% | 74.05% | 0.7178 | 0.8360 |
| 256 | 72.0% | 72.00% | 76.67% | 75.70% | 0.7154 | 0.8194 |

PCA 的容量曲线同样没有单调收益（ret@1 在 64 维最好，AUROC 在 32/64 维最好）。这印证：
**这份语料上 128 维以上的"容量"不是有效自由度，继续加维只会加方差。**

### 6.3 饱和点判定

规则：每个 K 下，取 `selection_score ≥ 该 K 最大值 − 0.01` 的最小 dim（0.01 是选型集两家族带来的
噪声量级；单次 300-bootstrap 的 AUROC CI 半宽约 ±0.05）。

| K | 该 K 最佳选型分数 | 饱和 dim |
|---:|---:|---:|
| 1 | 0.8521（dim 256） | 256 |
| 4 | 0.8488（dim 128） | **32** |
| 8 | 0.8542（dim 256） | **64** |

边际平均增益（选型分数）：

- dim 32→64：**+1.15pp**；64→128：**−0.13pp**；128→256：**+0.73pp**
- K 1→4：**+0.56pp**；K 4→8：**−0.10pp**

**结论（回答"参数够不够用"）**：

1. **0.43~0.49M 参数已经够用**。K≥4 时 dim 32~64 就饱和；K=1 需要更大 dim 补偿单代理的表达力。
2. **继续加到 2M 参数没有理由**：所有 dim/K 的边际增益都在 ±1.2pp 内，且测试指标不随容量单调。
3. 真正的瓶颈是**训练家族多样性**（29 个家族 / 1,226 条恶意），不是网络容量。同一套 45.7 万参数的模型
   在 val 上到 0.86，但测试检索/开放集仍只有中等水平——加宽网络不会改变"训练家族太少"这个事实。
4. 选型规则（预注册，写在 eval 脚本里）：

   - 容量 12 格内：取 selection_score 最高，差 <0.005 时取参数更少者 → 选 **dim=256, K=1, 0.490M**
     （分数 0.8521）；
   - 把 11 个敏感性配置一起纳入（同一规则、同一 val）→ 全局最优是 **dim=128, K=4, α=16, δ=0.05**
     （0.8625）；最终交付模型按全局规则选这组。

   两个选择的分差只有 1.0pp（小于选型噪声），**不能宣称哪个真的更好**；最终模型选 128/4/α16/δ0.05
   是因为它在 val 上最高且参数更少。

### 6.4 α / δ 敏感性（dim=128、K=4 固定）

| α | δ | 选型分数 | select AUROC | test ret@1 | test 5-shot | test AUROC(proxy) |
|---:|---:|---:|---:|---:|---:|---:|
| 0.1 | 0.05 | 0.8309 | 0.556 | 75.33% | 76.63% | 0.7590 |
| 0.1 | 0.10 | 0.8392 | 0.577 | 75.50% | 76.81% | 0.7919 |
| 0.1 | 0.20 | 0.8248 | 0.556 | 77.17% | 79.18% | 0.7054 |
| 16 | 0.05 | **0.8625** | **0.716** | 69.83% | 75.05% | **0.8131** |
| 16 | 0.10 | 0.8355 | 0.620 | 71.00% | 74.77% | 0.7740 |
| 16 | 0.20 | 0.8458 | 0.698 | 76.00% | 68.24% | 0.7636 |
| 32 | 0.05 | 0.8515 | 0.683 | 75.67% | 71.46% | 0.7845 |
| 32 | 0.10 | 0.8488 | 0.696 | 69.33% | 71.69% | 0.7661 |
| 32 | 0.20 | 0.8447 | 0.695 | 75.00% | 64.90% | 0.7636 |
| 64 | 0.05 | 0.8157 | 0.630 | 80.83% | 72.28% | 0.7170 |
| 64 | 0.10 | 0.8565 | 0.707 | 74.50% | 74.23% | 0.7354 |
| 64 | 0.20 | 0.8567 | 0.708 | 76.17% | 73.94% | 0.7153 |

**结论**：

- **α=0.1 明显太弱**（val AUROC 0.556~0.579，α≥16 是 0.62~0.72）：softplus 在 α=0.1 时近似线性，
  margin 约束几乎不生效。任务书里的 α=0.1 在本实现参数化下不应该作为默认值。
- α∈[16,64]、δ∈[0.05,0.2] 的其余差异都在选型噪声内（分数 0.816~0.863），**不能宣称某个 δ 最优**。
- 值得记录的矛盾：α=0.1 的 **test** AUROC 有 0.705~0.792，而 **val** AUROC 只有 0.556~0.579——
  两个家族构成的选型集不足以稳定判断开放集质量。这也是为什么不拿 test 数字选型、并保留完整曲线的原因。

### 6.5 代理初始化：DBSCAN 对照（补充，单 seed）

同一 dim=128、K=4、α=32、δ=0.1，仅把 `--proxy-init kmeans` 换成 `dbscan`：

| 初始化 | 选型分数 | test ret@1 | test rec@5 | test 5-shot | test AUROC(proxy) | test AUROC(gallery) |
|---|---:|---:|---:|---:|---:|---:|
| KMeans（默认） | **0.8488** | 69.33% | 88.17% | 71.69% | 0.7661 | 0.8319 |
| DBSCAN | 0.8315 | 77.67% | 85.17% | 75.28% | 0.7701 | 0.8447 |

单 seed、单配置，**不能下结论**；DBSCAN 在检索/5-shot 上看起来更好、选型分数更差。默认保持 KMeans：
更稳定、超参少、val 分数更高。DBSCAN 的簇数/eps 对这份 1,226 条恶意的小语料太敏感。

---

## 7. 与 PCA-kNN 基线同口径对照（汇总）

基线就是 V5 `neighbors.py` 的约定：按训练集算 mean/std → PCA → 余弦近邻；**PCA 只 fit 在 6,473 条
训练样本上**（不是 V5 生产索引的 8,337 条），因此是严格的同切分对照。

| 指标 | 神经指纹 | PCA-128 | 配对差 [95% CI] | 判定 |
|---|---:|---:|---:|---|
| 零样本 retrieval@1 | 69.83% | 73.17% | −3.33pp ± 1.96pp | PCA 更好 |
| 零样本 recall@5 | **89.83%** | 79.83% | +10.00pp ± 2.31pp | 指纹更好 |
| 5-way 5-shot | **74.89%** | 74.05% | +0.84pp ± 0.66pp | 指纹略好（家族级 n=6） |
| 5-way 1-shot | **59.29%** | 55.16% | +4.13pp ± 0.65pp | 指纹更好 |
| 开放集 AUROC（mal-only，多代理 vs 质心） | **0.8107** | 0.7178 | +0.0929 [+0.0225, +0.1634] | 指纹更好 |
| 开放集 AUROC（mal-only，gallery vs gallery） | 0.8474 | 0.8360 | +0.0114 [−0.0196, +0.0430] | 打平 |
| 开放集 AUROC（all-known，gallery vs gallery） | **0.9125** | 0.7364 | 差值 +0.176（CI 不重叠） | 指纹更好 |
| 单样本查询延迟（1 线程） | 0.66 ms | 0.17 ms | — | PCA 快 3.9× |
| 内存/磁盘 | encoder 1.8MB + gallery 3.3MB | 组件 0.85MB | — | PCA 更省 |

**与 V5 生产数字的关系**：V5 的 93.46%→94.55% 是"树模型检出 + 1,668 条家族隔离测试集"的判定口径，
不是本节的检索/开放集口径；本节的 PCA 基线是重新 fit 的。**不要把两套数字直接对比**。
V5 的结论"kNN 证据 +1.09pp 召回、误报不增"仍然成立，但它衡量的是"已知家族邻域证据对树分数的补漏"，
本报告衡量的是"零样本家族聚类 + 开放集 + 少样本"，问题不同。

---

## 8. 失败、负面结果与限制（诚实清单）

1. **零样本 retrieval@1 没赢 PCA**（−3.33pp）：6 个测试家族里 Cutwail 直接 0%、Eva 79% vs 86%。
   检索@1 对"最近一个样本"极敏感，而单样本家族/近重复变种会抢 top-1；recall@5 赢 10pp 说明
   同族整体更紧凑，但 top-1 的证据链不可靠。
2. **多代理最近原型距离不是最好的开放集分数**：mal-only 下 0.8107，低于 gallery-kNN 0.8474，
   和单质心 0.8112 基本持平。"每类多代理"对良性多模态有帮助（all-known 0.9137 vs PCA 质心 0.3298），
   但在"恶意已知 vs 恶意未知"上，最近原型容易被多峰代理拉近，反而不如"最近已知样本"稳。
3. **按类校准的代理分数失败**：known 侧加入良性后 AUROC 0.2778（低于随机），
   原因是良性类内距离分布方差极小，z-score 被放大。这条路线不再推荐。
4. **选型集只有 2 个家族**（dataset9/Tab）：selection_score 的噪声约 ±1pp，α/δ 和容量曲线的大部分
   "差异"都在噪声内；最终模型配置是规则选出来的，不是"最优配置"的强结论。
5. **测试家族只有 6 个中型家族**（零样本/少样本口径），家族级外部效度弱；5-way episode 的窄 CI
   是 episode 级而非家族级。测试恶意只有 159 条。
6. **训练家族只有 29 个、恶意 1,226 条**：61 个单样本家族+6 个中型家族必须留出（5-shot/开放集约束），
   无法从这份数据区分"方法上限"和"数据上限"。想验证方法的真实上限，需要 50+ 个 ≥20 样本的家族。
7. **容量曲线没有干净的拐点**：K=4 的饱和 dim=32 只是"噪声内最早不差"，不是说 32 维最优；
   测试指标在不同容量间上下波动。
8. **DBSCAN 初始化只有单 seed 单配置**，不能证明它比 KMeans 差；只能说本语料上 KMeans 的 val 更稳。
9. **早停指标是已知家族留出集**（样本级），不是新家族；它选出的 epoch 对"新家族泛化"未必最优。
   这是本项目所有训练脚本的既有约定（V5 同样如此），但仍有偏乐观风险。
10. **家族标签语义**：`dataset2/4/8/9/10` 是采集批次而非真实家族名；这些"家族"内部可能混有多个家族，
    会系统性拉低检索/少样本指标（Eva 也可能有类似问题）。
11. **未做**：ONNX 导出、生产引擎 A/B、真实 21,798 条语料上的完整扫描（恶意只有 1,874 条，良性 19,924 条，
    但本任务口径只用 balanced 缓存的 8,433 条做家族隔离）。没有 GPU/更大模型的对照。

---

## 9. 主引擎接线建议

**建议：先以"可解释证据"接入，不进融合分数；默认权重 0，`--deep` 才加权。** 依据：

1. **开放集（最亮的点）**：all-known 口径 gallery-kNN AUROC 0.9125 vs PCA 0.7364。作为
   "这条样本像不像已知好/坏软件之外的家族"的分诊信号有实际价值；但 1% FPR 工作点只抓 30.8% 新家族，
   不能单独当判定器。
2. **少样本/召回@5**：recall@5 +10pp、1-shot +4.13pp，说明嵌入空间对"同族变种聚类"更好，
   适合给"案卷检索"换一个更紧的空间（V5 neighbors 的检索证据可以从 PCA 空间升级为指纹空间）。
3. **retrieval@1 和延迟不占优**：top-1 比 PCA 低 3.33pp，单查询 0.66ms vs 0.17ms。**不建议替换
   `neighbors.py` 的 PCA 索引**；可以并存，指纹用于少样本/开放集证据，PCA 用于最快 top-1。

具体接线（不改 `engine.py` 也能先验证）：

- **加载**：`data/models/fingerprint/encoder.pt` + `proxies.npz` + `gallery.npz`；按特征集
  `dreamav-pe-v4-sha256`/维度 1653 校验，不匹配拒绝加载（与 `neighbors.py` 同策略）。
- **缓存命名空间**：`fingerprint/<encoder_sha8>/<feature_set>/<threshold_hash>`，只读、fail-closed；
  指纹模型变更后旧缓存自动失效（沿用 V5 cache 的 HMAC 链设计）。
- **证据字段**：
  ```json
  "fingerprint": {
    "gallery_distance": 0.123,
    "nearest_family": "Backdoor.Win32.SdBot",
    "nearest_similarity": 0.877,
    "top5": [{"family": "...", "similarity": 0.91, "sha256": "..."}],
    "novel_family_flag": false
  }
  ```
- **单调性**：证据只能把"安全"抬到"可疑"，不能把可疑降成安全（沿用 neighbors.py 的安全约束）。
- **阈值**：不要用本报告的 0.1929（它是在 known_eval 上校准的、且 known 含良性）。生产上在
  19,924 条良性 + 1,874 条恶意上重新选工作点；建议先跑 `--deep` 影子模式统计误报，再决定权重。
- **成本**：多加载约 5.2MB、单文件约 +0.66ms（embed+retrieve），全盘扫描可忽略；若只做开放集证据
  可以只 embed（0.43ms），不做 gallery 检索。
- **部署前必须重训**：本报告模型只训练了 29 个已知家族（1,226 条恶意），是为了"家族隔离评估"；
  生产模型应在**全部 8,433 条**（98 家族）或扩充后的 21,798 条语料上重训，gallery 覆盖全部已知家族，
  然后在一个**新的**留出家族切分上重新评估——不能直接复用本报告的测试数字。
  ```powershell
  .venv\Scripts\python.exe tools\train_fingerprint.py --dim 128 --proxies 4 --epochs 60 --alpha 16 --delta 0.05
  ```

**不推荐现在做的**：把指纹分数加权进 tree/CNN 融合。V5 已经证明"离线增益"不一定迁移到生产
（视觉分支离线 AUC 0.976，加权后 +3 良性误报、检出零增益）；指纹的少样本收益只有 0.84pp、
检索@1 还退步，先影子模式跑通再谈权重。

---

## 10. 复现

```powershell
# 最终模型（45.7 万参数，CPU 约 2.5 分钟）
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 128 --proxies 4 --epochs 60 `
    --hidden 256 --alpha 16 --delta 0.05 --threads 12

# 全套评估（四件事 + PCA 基线 + 容量/敏感性表；约 4 分钟）
.venv\Scripts\python.exe tools\eval_fingerprint.py

# 容量曲线 12 格（可并行）
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 32  --proxies 1 --epochs 60 --out data\models\fingerprint\sweep\dim32_k1
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 32  --proxies 4 --epochs 60 --out data\models\fingerprint\sweep\dim32_k4
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 32  --proxies 8 --epochs 60 --out data\models\fingerprint\sweep\dim32_k8
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 64  --proxies 1 --epochs 60 --out data\models\fingerprint\sweep\dim64_k1
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 64  --proxies 4 --epochs 60 --out data\models\fingerprint\sweep\dim64_k4
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 64  --proxies 8 --epochs 60 --out data\models\fingerprint\sweep\dim64_k8
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 128 --proxies 1 --epochs 60 --out data\models\fingerprint\sweep\dim128_k1
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 128 --proxies 4 --epochs 60 --out data\models\fingerprint\sweep\dim128_k4
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 128 --proxies 8 --epochs 60 --out data\models\fingerprint\sweep\dim128_k8
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 256 --proxies 1 --epochs 60 --out data\models\fingerprint\sweep\dim256_k1
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 256 --proxies 4 --epochs 60 --out data\models\fingerprint\sweep\dim256_k4
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 256 --proxies 8 --epochs 60 --out data\models\fingerprint\sweep\dim256_k8

# 敏感性 α × δ（dim=128、K=4；除 32/0.1 与容量格重合外共 11 个）
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 128 --proxies 4 --epochs 60 --alpha 0.1 --delta 0.05 --out data\models\fingerprint\sweep\sens_a0.1_d0.05
# ... 其余 α∈{0.1,16,32,64} × δ∈{0.05,0.1,0.2}

# DBSCAN 初始化补充
.venv\Scripts\python.exe tools\train_fingerprint.py --dim 128 --proxies 4 --epochs 60 --proxy-init dbscan `
    --out data\models\fingerprint\extra\dbscan_dim128_k4

# 冒烟（3 epochs，小网络）
.venv\Scripts\python.exe tools\train_fingerprint.py --quick
.venv\Scripts\python.exe tools\eval_fingerprint.py --quick --skip-sweep
```

输出：

- `data/models/fingerprint/encoder.pt / proxies.npz / gallery.npz / meta.json / splits.npz / train.log`
- `data/models/fingerprint/eval.json`（四件事 + 基线 + 容量/敏感性全部数字）
- `data/models/fingerprint/capacity.csv`、`sensitivity.csv`
- 12 个容量模型 + 11 个敏感性模型 + DBSCAN 对照在 `data/models/fingerprint/sweep/`、`extra/`

---

## 11. 一句话总结

**方法成立但收益不均**：度量空间把"新家族聚类"（recall@5 +10pp、1-shot +4.13pp）和"新恶意 vs 已知
好/坏"（AUROC 0.91 vs 0.74）做起来了，但 top-1 检索和 5-shot 只打平 PCA，开放集的多代理分数还不是
最优分数；**参数容量（0.46M）完全够用，真正的瓶颈是训练家族数**。接入建议：以证据链/影子模式接入，
不替换现有 PCA 检索、不进融合权重，等更多家族数据（目标 50+ 个 ≥20 样本家族）再评估。

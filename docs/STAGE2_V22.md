# STAGE2_V22 — Stage-2 级联纠错层（HGB）在 clean v22 语料上的重训与消融

> 日期：2026-11-21  
> 结论先行：**不启用；建议删除该层。** 新语料没有救回 Stage-2：CV（家族隔离）AUC −0.0055、F1 −0.0013、recall@FPR1% −0.0074；测试集 AUC 虽然 +0.0015~+0.0024，但 AP 持平/略降、同 FP 约束下 F1 −0.0019~−0.0047，属于噪声级且不可操作。  
> 复现：`.venv\Scripts\python.exe tools\train_stage2_v22.py` → `.venv\Scripts\python.exe tools\plot_stage2_v22.py`。  
> 测试：`pytest tests -q` = **42 passed**（任务下发时基线 40；V14.1 已新增 2 个测试，本轮无新增失败）。

---

## 0. 一句话结论

在**干净 v22 语料**上，Stage-2 HGB 纠错层相对基座**没有可复现的正增益**：

| 口径 | ΔAUC | ΔF1 | Δrecall@FPR1% | 结论 |
|---|---:|---:|---:|---|
| CV（5 折家族隔离、未见家族） | **−0.00549** | −0.00130 | **−0.00743** | 泛化变差 |
| test（指定合并集 11,931，阈值按同 FP 回调） | +0.00235 | **−0.00474** | −0.00173 | 无操作增益 |
| test（去重合并集 9,754，阈值按同 FP 回调） | +0.00150 | **−0.00191** | +0.00099 | 噪声级 |

因此：**不接入生产/默认引擎；建议删除该层。** 本轮只新增实验文件，引擎默认与旧模型未改；删除时保留本目录作为证据即可。

---

## 1. 数据口径：污染批次已作废

### 1.1 污染事件

旧的 `manifest_v22_train_1to11.csv` / `data/cache/v10/v22/features.npz` 混入了评估集：

- `live_heldout`：1,015 / 1,015 条在 v22 清单里；
- `live_oct_heldout`：141 / 141 条在 v22 清单里（且全部是 `live_heldout` 子集）。

按任务要求“评估集绝不进训练”，这批数据不可用。**本报告全部数字来自重跑后的 clean 语料，污染 v22 的任何训练/评估结果均未写入本报告。** 本轮开始时基于污染语料跑出的中间产物已删除。

### 1.2 本轮实际输入

| 项 | 值 |
|---|---|
| 清单 | `data/corpus/manifest_v22_clean.csv`，23,741 行（11,305 恶意 / 12,436 良性） |
| 特征缓存 | `data/cache/v10/v22_clean/features.npz`，23,734 行 × 1,653 维（nostamp） |
| 缓存标签 | 11,299 恶意 / 12,435 良性 |
| 清单缺缓存 | 7 行（无特征，不参与训练） |
| 标签/家族不一致 | 0 / 0 |
| PE 解析失败 `ok=False` | 529 条（保留，与基座训练口径一致） |
| 评估集 SHA 交集 | **0**（`live_heldout` = 0、`live_oct_heldout` = 0、`benign_13397` = 0、`benign_4k` = 0） |

防御性剔除逻辑仍然保留：脚本会把四个评估集的 SHA 并集从训练集里扣掉；本轮实际扣除 **0 条**。

### 1.3 评估集与组合口径

任务给的四个套件实际有包含关系：

- `live_oct_heldout`（141）⊂ `live_heldout`（1,015）；
- `benign_4k`（4,000）⊂ `benign_13397`（13,397）；
- 6,775 条“纯白” = `benign_13397` ∩ `manifest_benign_hn_eval.csv`；
- `benign_4k` 与这 6,775 条的交集是 2,036 条。

因此本报告同时给两种 test 口径：

| 口径 | 组成 | n | 恶意 | 良性 |
|---|---|---:|---:|---:|
| **test_specified**（任务字面组合） | 1,015 + 141 + 6,775 + 4,000 | 11,931 | 1,156 | 10,775 |
| **test_unique**（按 SHA 去重，画图口径） | fresh ∪ oct ∪ hn ∪ 4k | 9,754 | 1,015 | 8,739 |

`test_specified` 的 141 个 Oct 恶意样本与 2,036 个 4k 良性样本被重复计入；`test_unique` 不重复计入。两个口径的结论一致（见 §4）。

**家族泄漏检查**：clean 语料与 `live_*` 的恶意家族交集只有 1 个（`Unknown`，48 个家族的 1 个；Oct 是 23 个家族的 1 个）。clean 语料实际上把 live 家族整簇移除了，外部 test 基本是家族隔离的——这一点比污染版更干净，也是本轮结论可信度较高的原因。

---

## 2. 协议

### 2.1 基座（本次现训，不调参）

`data/models/tree_v22.txt` 不存在，因此按任务规则：

- 模型：LightGBM，`dreamav.models.tree.DEFAULT_PARAMS`；
- 轮数：**300**，无 early stopping，无调参；
- 训练：clean 语料 23,734 条 × 1,653 维；
- 5 折 OOF：每折在其余 4 折上训练，给训练集每一条一个 OOF 分数；
- 全量重训：同一参数在全部 23,734 条上训练一个基座，用于 test 打分；
- 5 折 OOF AUC = **0.99239**；全量基座训练耗时 36.8s。

训练时**没有**使用旧 v22 `train_v22.py` 里的对抗/头字段伪造增广，也没有读取 `tree_lgbm.txt` 旧模型；这是任务给定的“v22 clean + DEFAULT_PARAMS 300 轮”口径。

> **基座身份澄清（重要）**：本轮 Stage-2 的基座是 **LightGBM × 1,653 维手工 PE 特征**，不是 `dreamav/models/seq_attn.py` / `cnn.py` 的深网，也不是 Raw Image + Asm Tokens 多模态模型；它没有 0.63M 可训练参数。`seq_attn`（A/B/C 档 0.17M/0.90M/4.56M）和 `cnn`（MalConv）是并行的另一条工作流，本轮没有把它们当基座。  
> 因此，本轮结果只能证明：**在一个已经使用全部 1,653 维 PE 特征的 GBDT 基座上，再叠 325 维 PE 子集 + 基座分数的 HGB 纠错层没有收益**。它不能证明“深网基座已经学会 PE 结构，所以手工特征对深网冗余”——那个命题需要另做“深网 OOF 分数 + PE 特征”的实验，不能拿本报告替它背书。

### 2.2 特征契约

按旧脚本 `dreamav/models/stage2.py` 的可用部分：

| 组 | 维度 | 说明 |
|---|---:|---|
| 基座派生 `base_features` | 33 | tree=fused=本次基座分数，cnn 缺失；33 维都是基座分数的单调变换（p、logit、log、平方、阈值标志等） |
| PE 可解释子集 `pe_subset` | 325 | general/header/sections 子字段/imports_agg/suspicious_api/exports/strings/keyword；排除 512+256+256+256 维哈希桶与字节直方图 |
| **base+PE 合计** | **358** | 主纠错器 |
| base-only 消融 | 33 | 只做基座分数的重标定 |
| 旧脚本内容特征 | 138 | **本轮未启用**：给定输入只有 1,653 维 PE 缓存，评估集缓存没有 locator，无法在不把评估集放进训练的前提下重抽原始字节；任务要求的消融是“基座分数 vs 基座分数+手工/PE 特征”，因此只启用 PE 子集。 |

### 2.3 纠错器（HGB）

- 模型：`sklearn.ensemble.HistGradientBoostingClassifier`；
- 参数：`learning_rate=0.04, max_leaf_nodes=31, min_samples_leaf=30, l2_regularization=5.0, max_bins=255, max_iter=1000`；
- 早停：内层按家族隔离留 10% 做验证，`n_iter_no_change=40`；
- 外层 5 折：每折用其余 4 折训练，预测外层折，得到 OOF 纠错分数；
- 全量重训：`max_iter` = 5 折 best_iter 中位数（base+PE = 110，base-only = 105），不再早停；
- 确定性模型：不设 seed 平均（HGB 无 bagging 时基本确定），这与旧脚本 3-seed LightGBM 不同，已在 §7 注明。

### 2.4 切分

- 5 折**恶意整族隔离**：366 个恶意家族按大小贪心分配到 5 折，单折恶意 2,139~2,741；
- 良性只有 `benign` 一个 family，按 `split_indices_grouped` 的惯例随机均衡到 5 折（单折 4,746~4,747）；
- 折大小 4,746~4,747，两个类别每折都有；
- 阈值只在 OOF 上选：基座 F1 最优阈值 0.2975；base-only 0.3664；base+PE 0.1709；同 FP 约束阈值分别为 0.7670 / 0.6485；生产阈值 0.75。

---

## 3. 消融：CV（5 折家族隔离）

“同 FP”列指把该方法的阈值回调到与基座 @0.75 在 OOF 上相同 FP 数（78）后的指标；这是可操作的对照点。

| 方法 | 维度 | AUC | F1 @OOF-F1 | 嵌套折 F1 | recall@FPR1%（嵌套） | FP | FN | 同 FP 时 F1 | 同 FP 时 recall | 同 FP 时 FP/FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **基座分数**（阈值 0.2975） | — | **0.99239** | **0.97690** | **0.97579** | **0.96618** | 149 | 368 | 0.97087（@0.75） | 0.94991 | 78 / 566 |
| base-only（仅重标定） | 33 | 0.98947 | 0.97654 | 0.97556 | 0.96412 | 155 | 370 | 0.96469 | 0.93805 | 76 / 700 |
| **base+PE（候选纠错层）** | **358** | **0.98690** | **0.97560** | **0.97356** | **0.95876** | 224 | 325 | **0.96643** | **0.94150** | 78 / **661** |
| Δ base+PE − 基座 | | **−0.00549** | **−0.00130** | **−0.00223** | **−0.00743** | +75 | −43 | **−0.00444** | **−0.00841** | 0 / +95 |

解读：

1. **base-only 已经回退**：AUC −0.00292、同 FP 时 F1 −0.00619（0.96469 vs 0.97087）。HGB 在 33 维单调变换上只能做重标定，理论上 AUC 应与基座相同；实际略低主要是直方图分箱/树输出的并列分数造成的（见 §7 局限）。这个对照说明“只重标定”没有收益。
2. **base+PE 在 CV 上更差**：AUC −0.00549、F1 −0.00130、recall@FPR1% −0.00743；同 FP 约束下 F1 −0.00444、recall −0.00841、多 95 个 FN。PE 特征没有提供超出基座排序的新信号。
3. 注意 FP/FN 的变化方向：F1 最优阈值下 base+PE 用 +75 FP 换 −43 FN，但同 FP 约束后变成 recall 下降、FN 增加——**不是“更敢报”，而是排序本身变差**。

---

## 4. 消融：test（held-out）

### 4.1 指定合并集 test_specified（n=11,931；1,156 恶意 / 10,775 良性）

可部署阈值（阈值只来自 OOF，不看 test）：

| 方法 | 阈值 | AUC | AP | F1 | recall | precision | FP | FN | recall@FPR1% |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 基座 @生产 0.75 | 0.7500 | 0.98256 | 0.94817 | **0.90405** | 0.88840 | 0.92025 | 89 | 129 | 0.89619 |
| 基座 @OOF-F1 | 0.2975 | 0.98256 | 0.94817 | 0.87817 | 0.91349 | 0.84547 | 193 | 100 | 0.89619 |
| base-only @OOF-F1 | 0.3664 | 0.98085 | 0.94299 | 0.84570 | 0.93166 | 0.77426 | 314 | 79 | 0.89619 |
| **base+PE @OOF-F1** | 0.1709 | 0.98491 | 0.94866 | 0.82281 | 0.93598 | 0.73405 | 392 | 74 | 0.89446 |
| base-only @同 FP | 0.7670 | 0.98085 | 0.94299 | 0.89706 | 0.89705 | 0.89705 | 119 | 119 | 0.89619 |
| **base+PE @同 FP** | 0.6485 | **0.98491** | 0.94866 | **0.89931** | **0.89619** | 0.90243 | 112 | 120 | 0.89446 |

> OOF-F1 阈值 0.1709 在 test 上把 FPR 推到 392/10,775 = 3.64%，不可直接部署；同 FP 约束阈值 0.6485 才是可比较的操作点。

test-oracle 参考（阈值在 test 上按 F1 选，**不可部署**，只用于区分“排序上限”与“阈值失配”）：

| 方法 | test-oracle 阈值 | F1（oracle） | 相对基座 oracle |
|---|---:|---:|---:|
| 基座 | 0.9415 | 0.91215 | — |
| base-only | 0.9218 | 0.90541 | −0.00674 |
| base+PE | 0.8819 | 0.91263 | **+0.00048** |

即使给 Stage-2 在 test 上开“oracle 阈值”后门，F1 也只比基座高 0.00048；排序上限没有实质提升。

### 4.2 去重合并集 test_unique（n=9,754；1,015 恶意 / 8,739 良性；画图口径）

| 方法 | AUC | AP | F1 @同 FP | recall | FP | FN | recall@FPR1% |
|---|---:|---:|---:|---:|---:|---:|---:|
| 基座 @0.75 | 0.98756 | **0.96037** | **0.91163** | 0.89950 | 75 | 102 | 0.90542 |
| base-only @同 FP | 0.98636 | 0.95504 | 0.90668 | 0.90935 | 98 | 92 | 0.90345 |
| **base+PE @同 FP** | **0.98906** | 0.95966 | 0.90972 | **0.90837** | 90 | 93 | **0.90640** |
| Δ base+PE − 基座 | **+0.00150** | −0.00071 | **−0.00191** | +0.00887 | +15 | −9 | +0.00099 |

同样：AUC 的 +0.0015 被 F1 的 −0.0019 和 AP 的 −0.0007 抵消；这是噪声级，不构成接入理由。

### 4.3 分套件

| 套件 | n | 恶意 | 基座 @0.75 | base+PE @同 FP（0.6485） |
|---|---:|---:|---|---|
| `live_heldout`（2026 fresh） | 1,015 | 1,015 | recall 0.8995（FN 102） | recall **0.9084**（FN 93） |
| `live_oct_heldout`（Oct） | 141 | 141 | recall 0.8085（FN 27） | recall 0.8085（FN 27） |
| `benign_hn`（6,775 纯白） | 6,775 | 0 | FP 52（FPR 0.7675%） | FP 68（FPR 1.0037%） |
| `benign_4k` | 4,000 | 0 | FP 37（FPR 0.9250%） | FP 44（FPR 1.1000%） |

如果直接用 OOF-F1 阈值 0.1709，`live_heldout` 召回可到 0.9507，但 `benign_hn` 的 FP 会到 241（FPR 3.56%），在“误报代价高”的杀毒场景不可接受；这也是该层不能按默认阈值接入的直接原因。

---

## 5. 图

### 5.1 消融 ROC / PR（CV OOF + held-out test）

![Stage-2 ablation ROC/PR](../data/models/stage2_v22/ablation_roc_pr.png)

- 上排：CV OOF（家族隔离 5 折）；下排：held-out test 去重合并集。
- 左列 ROC（AUC），右列 PR（AP）。
- 三条线：基座、base-only 重标定、base+PE（358 维）。
- 可见 CV 上 base+PE 的 ROC/PR 都低于基座；test 上 ROC 只有极小的局部差异。

### 5.2 阈值扫描

![Stage-2 threshold sweep](../data/models/stage2_v22/threshold_sweep.png)

- 左：Recall / F1 随阈值；右：FPR 随阈值（log）。
- 竖线：生产阈值 0.75、基座 OOF-F1 阈值 0.297、base+PE OOF-F1 阈值 0.171。
- 星标：各方法在 test 上的 F1 最优点（oracle，仅用于展示排序上限）。
- 在 FPR=1% 附近，base+PE 的 FPR 曲线并不低于基座；同 FP 约束下 F1 也没有超过基座。

图路径已写入 `data/models/stage2_v22/metrics.json` 的 `plots` 字段（同时写入 `data/reports/stage2_v22.json`）：

```json
"plots": {
  "ablation_roc_pr": "data/models/stage2_v22/ablation_roc_pr.png",
  "threshold_sweep": "data/models/stage2_v22/threshold_sweep.png"
}
```

---

## 6. 结论与建议

### 6.1 判定

**不启用；建议删除该层。**

三条独立证据都指向同一结论：

1. **CV（唯一衡量未见家族泛化的口径）全面回退**：AUC −0.0055、F1 −0.0013、嵌套折 F1 −0.0022、recall@FPR1% −0.0074；同 FP 约束下 F1 −0.0044、recall −0.0084、FN +95。
2. **test 没有可操作增益**：AUC 的 +0.0015~+0.0024 是噪声级，AP 持平/略降，F1 在同 FP 约束下 −0.0019~−0.0047；即使开 test-oracle 阈值，F1 也只 +0.0005。
3. **仅基座分数的重标定对照也回退**（同 FP 时 F1：CV −0.0062、test_unique −0.0050）：说明 HGB 没有把基座分数变成更好的排序器；“加特征”的增益假设在 PE 子集上不成立。

这与旧语料上的证伪结论一致（旧：F1 0.9468 vs 基座 0.9515、AUC −0.0071）。**换到 clean v22 语料后，该层仍不值得保留。**

### 6.2 行动建议

- **不要**把 Stage-2 接入 `fuse()` / `decide()` 或任何生产路径；不要改生产阈值。
- 从路线图中删除该层；本轮新增的 `data/models/stage2_v22/` 作为实验证据保留（含 `corrector.joblib`，但明确标注不启用）。
- **删除代码时的硬约束**：当前 `dreamav/` 里没有 Stage-2 调用点（`grep` 只命中模块自身、旧训练/评估工具和 `tests/test_frozen_root.py`），所以生产流程本身已经是干净的。但 `tests/test_frozen_root.py` 显式 `from dreamav.models import stage2` 并校验 `stage2.DEFAULT_DIR` 跟随 `DREAMAV_ROOT`；直接删 `dreamav/models/stage2.py` 会让 `pytest tests` 失败。要彻底删，需同时改这个测试（或把 `DEFAULT_DIR` 移到 `config`）。建议先把模块标为 deprecated、移除旧离线工具/旧 `data/models/stage2/`，再单独处理测试与模块删除。
- 如果未来仍想探索“基座之后再看内容”，需要同时满足：CV 的 AUC/F1/recall@FPR1% 三项不降、test 同 FP 约束 F1 不降；并且要解决 OOF→全量基座的阈值分布漂移（用同分布验证集或概率校准），否则阈值不可部署。
- 本轮没有修改 `dreamav/` 引擎默认、没有覆盖 `data/models/tree_lgbm.txt` 等旧模型；只新增了实验脚本、模型、报告、文档和图。

---

## 7. 局限与诚实备注

1. **138 维内容特征未启用**：这是旧脚本 496 维契约里唯一缺的部分。给定输入只有 PE 缓存，评估集缓存也没有 locator，无法在不把评估集放进训练的前提下重抽原始字节；因此本轮严格只回答任务要求的“基座分数 vs 基座分数+PE”。不能把本结论外推到“带内容特征的 496 维版本一定也不行”，但也不能用本轮结果替它背书。
2. **HGB 分箱让 base-only 对照略吃亏**：33 维都是基座分数的单调变换，理论上 AUC 应完全等于基座；实测 0.98947 vs 0.99239，差 0.0029 主要来自直方图分箱/树输出的并列分数。base+PE 的 AUC 更低（0.98690），不是这个对照能解释的。
3. **OOF→全量基座的阈值漂移**：纠错器在 5 折 OOF 分数上训练，test 用全量基座的分数；base+PE 的 OOF-F1 阈值 0.1709 在 test 上直接产生 3.6% FPR。本报告用“同 FP 约束阈值”做可操作对照，并明确标出 OOF 阈值不可直接部署；没有用 test 重选阈值（test-oracle 行仅作上限参考）。
4. **test 组合有重复**：任务给的四个套件本身有包含关系（Oct ⊂ fresh，4k ⊂ benign_13397 且与 6,775 纯白交 2,036）。本报告同时给指定组合 11,931 和去重 9,754，二者结论一致；画图用去重口径，避免重复样本加权。
5. **外部 test 不是旧的内部切分**：clean 语料与 live_* 的家族交集只有 `Unknown` 1 个，外部 test 基本家族隔离；但它不是旧报告里的 1,668 条内部家族隔离测试集，数字不能与旧报告的 0.9468/0.9515 直接逐项对比，只能比方向。
6. **7 行清单缺缓存 / 529 条 PE 解析失败**：按“标签来自缓存 y”的要求保留，未做样本过滤；基座与纠错器在同一口径下训练/评估。
7. **单模型确定性**：HGB 未做 3-seed 平均（无 bagging 子采样时基本确定），与旧脚本 3-seed LightGBM 不同；这不会改变“CV 与同 FP F1 均不升”的方向性结论，但会带来小数级差异。
8. **没有做引擎集成测试**：本轮未接生产，因此没有端到端扫描/打包回归；`pytest tests -q` 42 passed 只证明现有单测未被本轮新增文件破坏。

---

## 8. 复现、产物与耗时

### 8.1 命令

```powershell
.venv\Scripts\python.exe tools\train_stage2_v22.py
.venv\Scripts\python.exe tools\plot_stage2_v22.py
.venv\Scripts\python.exe -m pytest tests -q
```

冒烟（4,000 条分层抽样，输出到 `data/models/stage2_v22_smoke/`，不用于正式结论）：

```powershell
.venv\Scripts\python.exe tools\train_stage2_v22.py --smoke
```

### 8.2 产物

| 文件 | 说明 |
|---|---|
| `data/models/stage2_v22/corrector.joblib` | 主纠错器（base+PE，358 维，HGB，含阈值/特征名/基座路径） |
| `data/models/stage2_v22/corrector_base_only.joblib` | 消融对照（33 维重标定） |
| `data/models/stage2_v22/base_v22_lgbm.txt` | 本次现训的全量 LightGBM 基座（仅本实验用；未覆盖 `data/models/tree_lgbm.txt`） |
| `data/models/stage2_v22/meta.json` | 特征契约、参数、折、阈值、数据 SHA256、泄漏检查、结论 |
| `data/models/stage2_v22/metrics.json` | CV/test 全量指标、消融、图路径、结论 |
| `data/models/stage2_v22/oof.npz` | 训练集逐样本 OOF 分数（base / base-only / base+PE）与折号 |
| `data/models/stage2_v22/ablation_roc_pr.png` | 图 1：CV/test 的 ROC/PR 消融对比 |
| `data/models/stage2_v22/threshold_sweep.png` | 图 2：阈值扫描（Recall/F1/FPR） |
| `data/models/stage2_v22/train.log` | 训练日志 |
| `data/reports/stage2_v22.json` | 实验报告 JSON（含 meta + cv + test + verdict + 图路径） |
| `docs/STAGE2_V22.md` | 本文件 |
| `tools/train_stage2_v22.py` | 训练/评估脚本（clean 口径；旧 v22 路径不读取） |
| `tools/plot_stage2_v22.py` | 作图脚本（matplotlib Agg，英文轴标签） |

### 8.3 耗时

| 阶段 | 实测 |
|---|---:|
| 基座 5 折 OOF + 全量重训 | ~155s（5×20~27s + 36.8s） |
| HGB base-only（5 折 + 全量） | ~20s |
| HGB base+PE（5 折 + 全量） | ~87s |
| 训练 + CV + test + 保存 | **246.5s** |
| 作图 | 9.3s |
| `pytest tests -q` | 31.9s |

---

## 9. 一句话给决策者

> Stage-2 的 CV 排序/操作指标都低于现训基座，test 上 AUC 的微小上涨换不来 F1/recall@FPR1% 的提升；同 FP 约束下 F1 反而下降。**不启用，建议删除；本轮证据保留在 `data/models/stage2_v22/`。**

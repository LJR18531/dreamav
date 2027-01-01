# 生产替换决策：树 / ECSA（2026-12-12）

## 决策

**生产暂不切换；但模型层面已经出现支配候选。**

- 生产仍为 `0.9*tree_v20_hdr + 0.1*tree_v28`，融合阈值 0.75，`config.json` 未改。
- **新发现**：`0.5*stack + 0.5*生产树` 在 clean 上严格支配生产
  （live/wave7b 持平，fixed/wave6/benign 更好）。但它不是单模型，
  需要 second-stage stack 推理，当前引擎没有接入路径；端到端融合阈值也未校准。
- 其余候选（191k、ECSA、max 融合等）仍没有支配生产。

### 新的支配候选（模型层面）

| 指标 | 生产 @0.75 | 0.5 stack + 0.5 生产 |
|---|---:|---:|
| fixed recall / FPR | 99.19% / 3.04% | **100% / 0.607%** |
| live | 87.88% | **87.88%** |
| wave6 | 93.33% | **100%** |
| wave7b | 100% | **100%** |
| benign4k FPR | 0.517% | **0.278%** |
| benign13397 FPR | 0.443% | **0.192%** |

这是 tree-only clean 评测；stack 的 val OOF pAUC 0.9926、阈值 0.654972，
融合权重 w=0.5 是固定等权先验。clean 已参与权重扫描，因此还需要新的
holdout 和 shadow 复验，不能直接当作线上无偏结论。

## 对齐口径

clean = 排除 canonical train/val 中的精确 sha。样本量：

| 集合 | clean n | 说明 |
|---|---:|---|
| fixed_test | 866 | 372 黑 / 494 白 |
| live_heldout | 99 | 全黑 |
| wave6 | 15 | 全黑 |
| wave7b | 56 | 全黑 |
| benign_4k | 2,516 | 全白 |
| benign_13397 | 8,351 | 全白 |

live/wave6/wave7b 的 1 条差异就是 1~6 个百分点；不能只看百分比。

## 关键结果

### 预注册工作点：val 白 FPR=0.4%

| 模型 | fixed rec/FPR | live | wave6 | wave7b | benign4k FPR | benign13397 FPR |
|---|---:|---:|---:|---:|---:|---:|
| 生产 @0.75 | 99.19% / 3.04% | **87.88%** | 93.33% | **100%** | 0.52% | 0.44% |
| 191k GBDT @OOF0.4 | **100% / 0.41%** | 85.86% | 93.33% | 94.64% | 0.52% | **0.30%** |
| 169k GBDT @0.4 | **100% / 0.61%** | 84.85% | 86.67% | 96.43% | 0.68% | 0.36% |
| 0.7 新树 + 0.3 生产 @0.4 | **100% / 0.61%** | 85.86% | 93.33% | 96.43% | **0.36%** | 0.24% |

### Post-hoc 匹配生产 clean benign_13397 FPR≈0.44%（仅诊断，不是选阈值）

| 模型 | fixed rec/FPR | live | wave6 | wave7b | benign4k FPR |
|---|---:|---:|---:|---:|---:|
| 生产 @0.75 | 99.19% / 3.04% | 87.88% | 93.33% | **100%** | 0.52% |
| 0.7 新 + 0.3 生产 @0.6308 | **100% / 0.61%** | 87.88% | 93.33% | 96.43% | 0.80% |
| 191k @0.8338 | **100% / 0.41%** | 85.86% | 93.33% | 94.64% | 0.64% |

混合候选在匹配良性 FPR 时 live/wave6 追平生产，fixed FPR 从 3.04% 降到 0.61%；
但 **wave7b 低 3.57pp、benign4k FPR 高**。这是“不同取舍”，不是支配。

## v3 注意力与全模型调校

v3 增加全局 CLS、token gate、序列统计和 top-k MIL，416,659 参数，2 epoch。
结果没有超过 4×64：

| 指标 | 4×64 | v3 |
|---|---:|---:|
| val pAUC@FPR1% | **0.8657** | 0.8620 |
| clean fixed rec/FPR | **79.19% / 0.222%** | 77.03% / 0.444% |
| clean live | **36.36%** | 34.34% |
| clean wave7b | 41.07% | 41.07% |
| clean benign13397 FPR | **0.377%** | 0.943% |

统一调校脚本覆盖了 169k GBDT/deep/Extra/DART、GBDT+Extra、0.7 新树+0.3 生产、
191k、ECSA 2×48/4×64/v3，以及各 ECSA+tree169 混合；**没有任何候选在
live、wave7b、fixed、benign 上同时支配生产**。ECSA 混合会降低 clean live；
v3 也没有改变这个结论。

## 其他证据

- 随机 val AUC 0.9995 不可当线上估计；按来源 holdout AUC 0.9922、@0.4% FPR
  recall 78.39%，说明跨来源仍有明显下降。
- `third_exe` 子组在阈值 0.7901 下 FPR 2.49%、precision 75.4%，是主要误报来源。
- 191k 模型推理约 **8.1 µs/行**；生产双树合计约 **7.9 µs/行**；新模型 7.25MB，
  生产双模型 4.36MB。延迟/体积没有优势，不能作为替换理由。
- 源特征 shortcut：checksum/debug/is_dll/PDB 占 gain 大部；替换生产不会解决这个偏差，
  反而会让融合阈值重新失配。

## 为什么暂不切换

1. **stack 不是单模型**：它需要生产树 + 169k GBDT/Extra/deep/DART + 191k +
   ECSA 2/48/4/64/v3 的分数；当前引擎没有 second-stage stack 推理路径。
2. **191k 线上分布不一致**：stack 训练用 191k OOF 分数，线上只能用最终模型分数，
   分布不完全一致；这会影响 meta 校准。
3. **ECSA 依赖**：stack 需要 TriplePrism token 解码；生产扫描链路要新增依赖/缓存。
4. **权重有诊断偏差**：w=0.5 是固定等权先验，但 clean 已参与权重扫描；
   必须用新的 clean holdout 复核，不能把它当无偏部署估计。
5. **端到端阈值未校准**：生产 0.75 是“树+CNN+融合”的最终阈值；stack 是 tree-only，
   直接替换会让融合校准失效。必须先做全引擎 shadow 评估。
6. 其他候选仍没有支配生产；stack 是唯一达到“模型层面严格支配”的候选。

## 重新评估的条件

满足以下至少两条再考虑切换：

- 有一个 **≥1,000 条 live、≥300 条 wave** 的 clean holdout；
- stack 在固定 w=0.5、固定阈值下重复得到 live/wave7b 不低于生产、
  fixed/benign 更好；
- 端到端引擎 shadow 跑完，融合阈值重新校准后 FPR 不升；
- 跨来源/时间 holdout 的相对下降小于生产；
- stack 推理延迟和模型体积可接受。

## 文件

- `docs/RETRAIN_20261211.md`
- `docs/TREE_AUDIT_20261211.md`
- `docs/ECSA_V2_20261211.md`
- `data/reports/retrain_tree_full191k_20261211.json`
- `data/reports/threshold_curve_20261211.json`
- `data/reports/model_tuning_20261212.json`
- `data/reports/stack_tuning_20261212.json`
- `data/reports/stack_blend_val_20261212.json`
- `data/reports/blend_stack_prod_20261212.json`
- `data/reports/ecsa_v3_4x64_20261212.json`
- `data/reports/clean_eval_20261211.json`
- `data/reports/retrain_20261211_manifest.json`
- `docs/STACK_TUNING_20261212.md`

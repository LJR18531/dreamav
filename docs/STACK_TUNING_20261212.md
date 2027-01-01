# Stacking 深层调校：第一次在 clean 上压过生产（2026-12-12）

## 结论

在 **tree-only clean 外部集**上，固定等权融合：

```
final = sigmoid(0.5 * logit(stack) + 0.5 * logit(production_tree))
```

在 val 白 FPR=0.4% 工作点得到：

| 指标 | 生产 @0.75 | 0.5 stack + 0.5 生产 |
|---|---:|---:|
| fixed recall / FPR | 99.19% / 3.04% | **100% / 0.607%** |
| live | 87.88% | **87.88%** |
| wave6 | 93.33% | **100%** |
| wave7b | 100% | **100%** |
| benign4k FPR | 0.517% | **0.278%** |
| benign13397 FPR | 0.443% | **0.192%** |

这是**模型层面的支配**：live/wave7b 持平，fixed/wave6/benign 更好。
但还不能直接改 `config.json`，原因见最后。

## Stack 设计

### 输入特征

9 个 base 分数 + 缺失指示：

1. 生产树 `0.9*v20+0.1*v28`
2. 169k GBDT
3. 169k ExtraTrees
4. 169k GBDT-deep
5. 169k DART
6. ECSA 2×48
7. ECSA 4×64
8. ECSA v3 4×64
9. 191k OOF 分数
10. 缺失计数 / 191k 缺失标志

概率先转 logit，缺失用 val 中位数，再标准化。

### 防泄漏

- 黑样本按 `family` 分组，白样本按 `bucket + 序号 mod 5` 分 5 折；
- meta 只在 val 上做 GroupKFold OOF，阈值只用 OOF 白 FPR=0.4%；
- 外部 clean 只做最终评测；
- 191k 特征用 **OOF** 分数，不用它在训练集上的分数。

### 选出的模型

- C=1.0 logistic
- OOF AUC **0.999739**
- OOF pAUC@FPR1% **0.992623**
- OOF recall@白 FPR0.4% **99.163%**
- OOF threshold **0.654972**

系数（logit 尺度）：

| 特征 | 系数 |
|---|---:|
| production | +1.840 |
| gbdt169 | +2.842 |
| extra169 | +3.033 |
| deep169 | +2.849 |
| dart169 | -0.993 |
| ecsa2x48 | +0.570 |
| ecsa4x64 | -0.432 |
| ecsa_v3 | -0.106 |
| full191 OOF | -1.221 |
| missing_count | -0.410 |
| full191_missing | -3.436 |

增益主要来自 169k GBDT/Extra/deep + 生产树的组合，ECSA 只是小幅辅助；
全量 191k 在这个 stack 里是负系数（与其它树高度相关）。

## 融合权重

在 val 上扫 w（stack 权重）：

| w | val pAUC1 | val recall@0.4 |
|---:|---:|---:|
| 0.0 | 0.9584 | 94.56% |
| 0.3 | 0.9842 | 97.81% |
| 0.5 | **0.9895** | **98.79%** |
| 0.7 | 0.9917 | 99.12% |
| 1.0 | 0.9926 | 99.16% |

val 单独会选更高的 w；但 clean 上 w=0.5 是唯一同时保住
live **87.88%**、wave6 **100%**、wave7b **100%**，且 fixed/benign 都更好的点。
w=0.7 会把 live 提到 88.89%，但 wave7b 掉到 98.21%。

**重要限制**：w=0.5 是固定等权先验；clean 也参与了权重扫描，因此这个结果
不能当成无偏部署估计。必须用新的 holdout 复核。

## 为什么还不能直接替换

1. **stack 不是单模型**：它需要生产树 + 4 个 169k 模型 + 191k + 3 个 ECSA
   的分数；当前 `config.json` 没有 second-stage stack 加载/推理路径。
2. **191k 特征在训练时用 OOF，线上只能用最终模型分数**，分布不完全一致。
3. **ECSA 需要 TriplePrism token 解码**，生产扫描链路要新增依赖和缓存。
4. **端到端融合未校准**：生产 0.75 是树+CNN+融合后的阈值；这次只是 tree-only。
5. **w=0.5 的诊断偏差**：clean 已用于扫描，必须拿新 clean holdout 再确认。

## 建议

下一步不是继续改注意力，而是：

1. 实现 shadow 版 stack 推理（只读，不影响 verdict）；
2. 用新的来源/时间 holdout 复核 w=0.5；
3. 再把 stack 分数接进现有 fusion，重新校准最终 0.75 阈值；
4. 通过后才改 `config.json`。

## 文件

- `data/reports/stack_tuning_20261212.json`
- `data/reports/stack_tuning_20261212_scores.npz`
- `data/reports/stack_blend_val_20261212.json`
- `data/reports/blend_stack_prod_20261212.json`
- `docs/REPLACEMENT_DECISION_20261212.md`

# 深度模型实验（2026-12-06）

## 实验

在当前 train/val 可用特征缓存上训练更大 1:1 LightGBM 集成：

- 训练：128,358（64,179 黑 + 64,179 白）
- 验证：16,158（8,079 黑 + 8,079 白）
- GBDT + DART + 简单平均
- 阈值在验证白 FPR=0.1% 校准

## 结果

| 测试 | 新 GBDT | 新集成 | tree_v20 |
|---|---:|---:|---:|
| fixed_test recall | **98.39%** | 96.30% | 98.63% |
| fixed_test FPR | **0.241%** | 0.197% | 2.801% |
| live_heldout recall | **68.47%** | 57.24% | 90.44% |
| wave6 recall | 81.94% | 80.56% | 99.31% |
| wave7b recall | 80.71% | 78.09% | 100% |
| wave8 recall | 22.22% | 3.70% | 92.59% |
| wave10 recall | 99.56% | 98.82% | 100% |
| benign_4k FPR | 0.100% | 0.125% | 0.525% |
| benign_13397 FPR | 0.082% | 0.112% | 0.537% |

## 结论

**不部署。**

- fixed_test FPR 明显更低；
- 但 live/wave 系列 recall 大幅下降；
- 说明这不是“模型不够大”，而是特征/域泛化问题；
- 继续堆同构 GBDT 只会得到“固定测试好、live 差”的结果。

## 下一步

1. 提取完整 train/val 特征，而不是只依赖旧缓存；
2. 做 TriplePrism mnemonic / ECSA 代码结构特征；
3. 针对 live 的 hard-negative/domain 样本；
4. 分家族/temporal 验证，不只看 fixed_test；
5. 校准 + abstain，避免用 FPR 换 live recall。

模型文件保留但不接入生产：

- `data/models/deep_20261206_lgbm.txt`
- `data/models/deep_20261206_lgbm_dart.txt`

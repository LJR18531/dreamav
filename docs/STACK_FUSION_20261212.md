# 二级 Stack 融合（0.26.0 → 0.27.0，2026-12-12）

## 0.27.0 更新：ECSA 已导出 ONNX，9 分数接回

三个 ECSA 检查点已导出为 ONNX，温度烘焙进输出；在 1,024 条真实 val token 上
与 PyTorch 对齐：

| 模型 | ONNX 大小 | max abs diff | 判定一致 |
|---|---:|---:|---:|
| ecsa_v2_20261211 | 862,956 B | 3.58e-7 | 100% |
| ecsa_v2_4x64_20261211 | 1,640,268 B | 2.98e-7 | 100% |
| ecsa_v3_4x64_20261212 | 1,832,186 B | 4.17e-7 | 100% |

`stack_v2.json` 重新使用 9 个基分数（6 棵树 + 3 个 ECSA），clean 外部集
固定 0.75：

| clean 集 | 旧生产 | 0.26 六分数 | 0.27 九分数 |
|---|---:|---:|---:|
| fixed_test 866 | 99.19% / 3.04% | 100% / 0.607% | **100% / 0.607%** |
| live 99 | 87.88% | 87.88% | 87.88%（持平） |
| wave6 15 | 93.33% | 100% | 100% |
| wave7b 56 | 100% | 100% | 100% |
| benign_4k 2,516 | 0.517% | 0.477% | **0.278%** |
| benign_13397 8,351 | 0.443% | 0.323% | **0.192%** |

val OOF pAUC@FPR1% **0.992623**，融合阈值 **0.731276**。ECSA 的加入主要进一步
压低良性误报，recall 与 0.26 持平。

扫描链路：

- `extract_tokens_bytes()` 直接吃 PE 内存字节，不落临时文件；
- 只解码前 256 个 mnemonic，单文件 tokenizer 实测 **2–5ms**；
- 3 个 ECSA ONNX 每文件合计约 **10–13ms**；
- `tripleprism.dll`（266,752 B）与 MINT 许可证随包，仍**不带 torch**。

---

## 以下为 0.26.0 六分数版本记录

## 结论

生产引擎从「单棵/双棵树 + CNN」升级为「**6 分数 logistic stack + 生产树等权融合**」，
在 clean 外部集固定 0.75 阈值上严格支配旧生产树：

| clean 集 | 旧生产 @0.75 | stack 融合 @0.75 |
|---|---:|---:|
| fixed_test（372 黑 / 494 白） | 99.19% / 3.04% | **100% / 0.607%** |
| live_heldout（99 黑） | 87.88% | 87.88%（持平） |
| wave6（15 黑） | 93.33% | **100%** |
| wave7b（56 黑） | 100% | 100%（持平） |
| wave10（68 黑） | 100% | 100%（持平） |
| benign_4k（2,516 白） | 0.517% FPR | **0.477%** |
| benign_13397（8,351 白） | 0.443% FPR | **0.323%** |

val OOF：pAUC@FPR1% **0.992659**，AUC **0.999739**，白 FPR=0.4% 对应融合阈值
**0.73163**（与旧 0.75 很接近，因此没有改全局阈值）。

## 模型

`data/models/stack_v1.json`：

- 6 个基分数（先转 logit）：
  1. 生产树 `0.9*tree_v20_hdr + 0.1*tree_v28`
  2. `retrain_20261211_gbdt.txt`
  3. `retrain_20261211_extra.txt`
  4. `retrain_20261211_gbdt_deep.txt`
  5. `retrain_20261211_dart.txt`
  6. `retrain_20261211_gbdt_full191k.txt`
- logistic meta：`mean/scale/coef/intercept` 全部存在 JSON 里，推理只依赖 numpy +
  lightgbm，不依赖 sklearn。
- 缺失处理：logit 缺失用 val 中位数填补，并追加 `missing_count`（引擎内 191k
  模型始终可用，正常路径 missing=0）。
- 融合：`final = sigmoid(0.5*logit(stack) + 0.5*logit(prod))`，与调校阶段的
  `w=0.5` 固定先验一致。

训练/评测脚本：

- `tools/train_stack_prod_20261212.py`（可复现，约 10 秒）
- `tools/stack_variants_20261212.py`（5/4 树、±191k 对比）
- 报告：`data/reports/stack_prod_20261212.json`、`stack_variants_20261212.json`

## 引擎接入

- `dreamav/models/stack_fusion.py`：加载/推理/校验；配置不一致（tree/tree_aux 或
  aux_weight 不匹配）直接拒绝加载并回退，不会拿错基模型打分。
- `ScanEngine`：树模型之后、CNN 融合之前调用；只对 `valid_pe` 生效；异常只记
  reason，不影响主判定。
- 配置：

```json
"stack": { "enabled": true, "model": "stack_v1.json" }
```

- 缓存：`stack.model` 进入 verdict cache namespace（开关切换/模型替换都会失效）。
- 安装包内层复扫透传 `stack.enabled`、`stack.model`。

## 没部署什么

- **完整 9 模型 stack 的 ECSA 分量没有进包**：ECSA 2×48/4×64/v3 是 PyTorch 模型，
  BrewTotal scan-only 包明确排除 torch；强行塞入会让包体积和依赖失控。
- 191k 树在完整 9 模型 stack 里是负系数（与其它树高度相关）；本版 6 特征重新
  训练后它仍为负系数（-1.27），但 191k 的加入把 live/wave7b 从各掉 1 条恢复到
  与生产持平，因此保留。
- **不是新的盲测结论**：21,450 条来源/时间 holdout 的 6,511 条黑样本全部在树
  基模型训练集里，ECSA 训练子集也覆盖 16,626 条；该 holdout 只能算训练集内
  复测，不能作为上线授权。fixed_test 的 866 条 clean 是「排除 canonical
  train/val 精确 sha」的外部集，也不是全新盲集。
- 没有做端到端 CNN/视觉融合阈值的重新扫参：当前证据是 tree-only 口径，生产
  0.75 阈值保持不变；后续如要严格校准，需要一次全新盲 holdout + 全链路扫描。

## 回滚

把 `config.json` 的 `stack.enabled` 改为 `false` 即可回到 0.25.0 的生产树路径；
模型文件与旧树都不删除。BrewTotal 包内同理，改 `config.json` 后重启引擎。

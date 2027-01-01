# PE 段感知双向 Transformer（seq_attn v2）

> 状态：实验分支；不接引擎默认判定。所有数字来自本机真实训练/评估，未完成项明确标注。

## 1. 为什么要改 v1

v1 用 TriGate **因果**线性注意力，把 192 个 PE token 当作时间序列。PE 并不是时间序列：
节区、导入、字节窗口、头部、安全目录是**并列的结构片段**。因果 mask 让前面的 token
看不到后面的证书/调试目录，跨结构组合只能靠层间间接传播；同时 v1 只有全局绝对位置，
容易把「第 150 个 token = 校验和」学成捷径（v29 树模型已经证实这类捷径会虚高测试集）。

v2 的目标不是堆参数，而是把 PE 的**结构先验**显式写进注意力：

1. **双向全注意力**：176 token（169 真实 + 7 段 CLS），key-padding mask，CPU 仍是小矩阵；
2. **段类型 + 段内位置**：7 类段嵌入（section/dll/func/window/header/dir/summary）+
   段内序号，不再用全局绝对位置；
3. **段 CLS**：每段一个可学习 CLS，参与全局注意力，输出段级摘要；
4. **PMA 池化 + 段门控 + masked max**：4 个可学习 query 对真实 token 做 multi-head
   attention pooling，段 CLS 做门控加权，替代 v1 的 mean+max；
5. **有效位**：tokenizer v2 第 32 维 valid，padding 与真实零值分离；
6. **Q/K LayerNorm**：稳定深层注意力 logits，ONNX 可导出；
7. **字节 3-gram 草图 + 全局摘要 token**：窗口 token 增加 16 维 3-gram 哈希桶计数，
   保留局部字节顺序；位置 168 汇总整文件熵、overlay、Rich header、证书/调试目录、
   W+X 节区比例、.NET、时间戳异常、导出/TLS 等。

## 2. 结构

```text
tokens (B,192,33)
  ├─ 前 169 个真实 token：32 特征 + valid
  ├─ type embedding (7 段) + within-segment position
  └─ 7 个段 CLS（可学习）
        │
  3 × SegmentBlock
    pre-norm → 双向 MHA（Q/K LayerNorm + key mask）→ LayerScale/DropPath
    pre-norm → FFN(GELU, 3×) → LayerScale/DropPath
        │
  输出：7 个段 CLS + 真实 token
    ├─ 段门控：sigmoid(Linear(cls)) 加权和
    ├─ PMA：4 query × multi-head attention pooling
    └─ masked max
        │
  concat(6d) → MLP → 1 logit
```

参数量（d=96, 3 层, 6 头, ffn×3）：**440,610**；ONNX fp32 约 **1.9 MB**。

## 3. 训练配方

- 数据：v29 干净基座（23,960 条入清单）+ 新黑 3,173（训练）/448（时间测试）/200（Bazaar
  源偏移测试）+ 新白 2,139（训练）/367（供应商测试）；token 缓存 30,287 条、可用 30,198；
- fixed_test 复用 v29_clean test sha（3,584；token 可用 3,582），且 **fixed 恶意家族 616 个
  在训练集出现次数为 0**；white_vendor 的 VLC/PuTTY 在训练集出现次数为 0；
- 训练/验证：家族隔离 val 8%；val 2,048 条；训练 21,536 条（黑 10,255 / 白 11,281，
  **白:黑 = 1.10:1**）；
- 增广：8% 特征 dropout、6% 段内 token dropout、整段 dropout、校验和/调试目录/
  时间戳/.NET/summary 标志的反事实翻转；增广视图只做 no_grad 教师，避免多张反向图；
- 损失：BCE + 30% batch 的一致性 MSE + 20% batch 的 shortcut 不变性 MSE；
- AdamW，lr 8e-4，5% warmup + cosine，batch 96，最多 5 epochs，早停 patience 2；
- 评估：fixed test AUC/AP、recall@1%FPR、FPR@95%recall、ECE、bootstrap CI；
  temporal/white/Bazaar 用 **val 定的 1%FPR 阈值**，不用 test 挑阈值；另报 0/367 的
  Wilson 95% 上界；shortcut probe 清零可疑位后再测；live_heldout 外部召回。

### 3.1 泄漏审计（`data/reports/v30_leakage_check.json`）

| 检查 | 结果 |
|---|---:|
| train ∩ fixed_test | 0 |
| train ∩ temporal_test | 0 |
| train ∩ white_vendor_test | 0 |
| train 恶意样本落在 fixed 616 家族 | **0** |
| fixed 恶意样本落在 train 家族 | **0** |
| train 中 VLC/PuTTY 行 | **0** |
| train 中 2026-10 incoming / 2026-11 MB | 0 / 0 |
| train ∩ live_heldout / benign_4k / benign_13397 | 0 / 0 / 0 |

Bazaar.2026.09 与 fixed_test 的 610 条同家族，因此 **Bazaar 全部不进训练**，只保留
200 条 `bazaar_test` 作为源偏移测试。temporal 是**时间隔离**（同家族新样本允许出现，
模拟真实部署），不是家族隔离。

## 4. 结果

训练 5 epochs，best epoch 4，耗时 2,954 s；参数量 440,610，ONNX 1.94 MB
（动态 batch 1/17/64 全过，真实 8 条最大误差 1.4e-6）。所有指标在 fixed
3,582 条（token 可用）上重算，v29 基线用**同一批 sha** 重跑。

| 指标 | v2 | v29（同 fixed 3,582） |
|---|---:|---:|
| AUC | 0.9959 | **0.9968** |
| AP | 0.9961 | 0.9970 |
| recall@1%FPR（各集自身阈值协议） | 0.8980 | **0.8997** |
| FPR@95%recall | **1.34%** | 1.51% |
| ECE（温度校准后） | **0.0095** | 0.0341 |
| fixed @val 1%FPR 阈值 | recall 95.09% / FPR 1.34% | — |
| family-clean fixed（家族重叠 0） | 与全 fixed 相同 3,582 条 | — |
| temporal（448 条，时间隔离） | recall@valThr **75.22%**（Wilson 71.0–79.0%） | — |
| Bazaar 源偏移（200 条） | recall@valThr **89.0%** | — |
| white vendor（367 条，VLC/PuTTY 隔离） | FPR **0.27%**（1/367；Wilson 0.05–1.53%） | — |
| live_heldout（1,015 条） | recall@0.5 **85.0%**；@valThr 76.8% | @0.5 68.5%；@0.7086 56.6% |

**怎么读**：v2 在 fixed test 上与 v29 基本打平（AUC −0.0009、recall@1%FPR −0.17pp），
但校准显著更好（ECE 0.0095 vs 0.0341），FPR@95%recall 更低；**live_heldout 外部召回
明显更高**（85.0% vs 68.5% @0.5）。temporal 只有 75.2%，说明时间漂移仍是主要缺口，
不能拿 fixed test 的 89.8% 代表线上。

### 4.1 shortcut probe（fixed test）

| 清零组 | AUC | recall@1%FPR |
|---|---:|---:|
| clean | 0.9959 | 0.898 |
| checksum + debug | 0.9952 | 0.914 |
| summary flags（rich/cert/debug/checksum/is_dll） | 0.9864 | 0.628 |
| 全部 9 个 cell | 0.9491 | 0.299 |

结论：v29 的两个头号捷径 **checksum_valid / has_debug 已不再是依赖**（单独/联合清零
AUC 不降）；但 summary token 里的证书/调试/Rich/checksum/is_dll 组合仍有影响，
全部清零时 AUC 掉到 0.949。注意 all-cells 的 recall 从 0.898 掉到 0.299 还混有
**阈值漂移**（probe 后分数整体上移；换 val 阈值时 recall 0.993/FPR 0.332），
所以应以 AUC 判断排序能力，不能只读数表里的 recall。下一轮应把 summary 的
这些布尔位也做反事实增广或直接移除。

### 4.2 图表

- `data/reports/seq_attn_v2/training_curves.png`
- `roc_pr.png`、`threshold_sweep.png`
- `shortcut_probe.png`（含 checksum+debug / summary / all 对比）
- `worst_families.png`、`per_family_recall.png`
- `segment_gates.png`、`temporal_white.png`

## 5. 已知限制

- 仍是 PE 专用；非 PE（.msi/脚本）会得到全零序列，训练时剔除、推理时应跳过；
- 训练语料的 family 字段来自采集数据集/家族名，不是严格家族谱系；
- winget 安装包只保证来源血统，未对每个解包 PE 做 Authenticode 验签；
- 时间隔离测试 448 条恶意、Bazaar 源偏移 200 条，召回置信区间较宽；
- 白供应商测试 367 条、实测 1 个误报（0.27%），Wilson 95% 上界 **1.53%**，
  不能宣称「FPR≤1%」；
- 本分支尚未接入引擎融合；接入前必须做分数校准和 stacker，且不能用 test 调权重；
- 本轮的树模型/vision 未用这批新数据重训，不能把 v2 指标当成整机指标。

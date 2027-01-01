# seq_attn 注意力深挖（v1，2026-11-22）

> 不是再训一个更大的模型（文档已论证 C 档 4.56M/18.4MB、CPU 5× 成本、指标无收益），
> 而是对现有 **B 档**（898,377 参数，test AUC 0.9884 / recall@1%FPR 0.9255）
> 做 **token 区域梯度显著性**分析：它到底在看 PE 的哪一部分？

## 方法

* 数据：`data/cache/seq_attn/features.npz`（192×16 token），split.json 的 test 集里
  各取 200 条恶意/200 条良性；
* 归因：`x = embed(tokens)+pos`，前向到 logit，取 `|∂logit/∂x · x|` 在 16 维上求和，
  得到每个 token 的显著性（gradient × input，不是 softmax 注意力权重本身）；
* 按 tokenizer 的语义分区聚合：节区 0-15 / DLL 16-47 / 导入函数 48-79 /
  4KB 窗口 80-143 / 头部 144-151 / 数据目录 152-167 / 补零 168-191。

## 结果（`data/reports/attn/summary.json`）

| 区域 | 恶意占比 | 良性占比 | 差 |
|---|---|---|---|
| 导入函数（48-79） | **33.3%** | 26.5% | **+6.8pp** |
| 节区（0-15） | 18.3% | **22.4%** | −4.1pp |
| 4KB 窗口（80-143） | **17.8%** | 15.1% | +2.7pp |
| 导入 DLL（16-47） | **11.3%** | 9.0% | +2.3pp |
| 数据目录（152-167） | 9.5% | **16.8%** | −7.3pp |
| 头部标量（144-151） | 8.6% | 9.4% | −0.8pp |
| 补零 | 1.2% | 0.9% | — |

显著性熵：恶意 3.83 nats、良性 3.64 nats——恶意样本的注意力更分散（组合更多证据），
良性更集中（看节区/数据目录这类「正常结构」）。

**解读**：模型对恶意样本主要看 **导入函数名 + DLL 名 + 文件窗口**，对良性样本更依赖
**节区布局 + 数据目录**。这与「恶意软件常用可疑导入组合、加壳窗口熵高、节区异常」的
人工经验一致，说明注意力分支不是靠某个捷径维度。

## 图表

| 文件 | 内容 |
|---|---|
| `data/reports/attn/saliency_by_region.png` | 各 token 区域显著性占比（恶意 vs 良性） |
| `data/reports/attn/saliency_by_position.png` | 逐 token 位置曲线（标出语义分区） |
| `data/reports/attn/saliency_entropy.png` | 每样本显著性熵分布 |

## 限制

1. gradient×input 是**归因**近似，不等于注意力层真实的 softmax 权重（TriGate 是分块线性
   注意力 + 块间状态，权重形状也与普通 Transformer 不同）；
2. 只分析了 B 档和 400 条 test 样本；C 档没有训练（成本/收益已论证不划算）；
3. 区域占比是「模型证据分布」，不能直接反推每条判定原因；解释时仍以
   `dreamav/scan/explain.py` 的 SHAP 证据链为准。

## 复现

```powershell
.venv\Scripts\python.exe tools\analyze_seq_attn.py
```

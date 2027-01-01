# 特征补齐结果（2026-12-06）

## 目标

train/val 缺失 1653 维 PE 特征：94,251。

## 结果

| 阶段 | 成功 |
|---|---:|
| checkpoint 批量 | 92,200 |
| 剩余逐文件子进程（12s 超时） | 1,265 |
| **合计** | **93,465 / 94,251** |

剩余 **786**：

- 610：`PEFeatureExtractor` 返回 ok=False 且无错误（超大/异常 PE，无法产出有效特征）
- 13：12 秒超时
- 其余：路径已失效/文件不存在
- 另有部分数据集 C/D 源文件被软件更新删除，已从 dataset 清理

这些不是静默丢弃，失败清单：

- `data/reports/feature_remaining_fail.json`
- `data/reports/feature_extract_missing_fail.json`

## 训练实际规模

排除 fixed/live/wave/benign 评测哈希后，当前严格 1:1 可用：

- 训练：168,996（84,498 黑 + 84,498 白）
- 验证：21,254

没有达到 202k；因为可训练黑样本和评测排除共同限制了上限。

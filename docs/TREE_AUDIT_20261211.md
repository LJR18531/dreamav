# 树模型审计：早停、val_white、泄漏与 holdout（2026-12-11）

## 0. 结论

1. **早停确实触发了**。`best_iteration == num_trees == 362` 不是“跑满上限”；
   LightGBM 早停后会把模型截断到最佳迭代，所以 `num_trees()` 也变成 362。
   真正停止点是 **462**（`num_boost_round=1200`，`early_stopping_rounds=100`）。
2. **val AUC 0.9995 不能当线上估计**。val 是随机同分布切分：
   26,036/26,852 条 val 与 train 共享 family，26,852/26,852 共享 bucket；
   只有 816 条未见 family（且全是黑样本）。真正按来源留出的 holdout AUC
   降到 **0.9922**，@白 FPR 0.4% 黑 recall 只有 **78.39%**。
3. 高 AUC 的主要来源是 **PE 头字段 shortcut**，不是 ID/时间戳直接泄漏：
   `header/checksum_valid` 占 gain 44.1%、`header/has_debug` 17.0%、
   `exports/is_dll` 9.5%、`header/pdb_present` 4.0%。
   这些字段在恶意/良性采集之间系统性不同，会把随机验证集 AUC 抬得很高。
4. **val_white 指标已补**：@val 白 FPR 0.4% 时 FPR=0.3912%，all-val precision=99.408%，
   black recall=98.437%；但 `third_exe` 子组 FPR=2.49%、precision=75.4%，
   说明“总 FPR”会掩盖 exe 安装器类误报。
5. **没有修改生产模型**。这些是审计结果，不是替换依据。

## 1. 早停证据

同参数 probe 训练（不是改已保存模型）：

| 字段 | 值 |
|---|---:|
| `num_boost_round` | 1200 |
| `early_stopping_rounds` | 100 |
| `best_iteration` | 362 |
| 回调最后记录 iteration | 461 |
| 实际停止 iteration | **462** |
| `booster.current_iteration()` | 362（截断后） |
| `booster.num_trees()` | 362（截断后） |
| `early_stopped` | true |

LightGBM 的 `num_trees()` 在早停后返回截断后的树数，所以它和 `best_iteration`
相等是正常的；不能据此判断早停没触发。报告里新增了
`recorder_last_iteration/stop_iteration` 作为证据。

## 2. val_white / all-val 指标

阈值来自 val 白，指标在全部 val（10,747 黑 + 16,105 白）上计算：

| 目标白 FPR | 阈值 | 实际白 FPR | 黑 recall | all-val precision | balanced precision |
|---:|---:|---:|---:|---:|---:|
| 0.1% | 0.986361 | 0.0931% | 94.08% | 99.852% | 99.911% |
| 0.4% | 0.790102 | 0.3912% | 98.44% | 99.408% | 99.614% |
| 1.0% | 0.264361 | 0.9935% | 99.47% | 98.525% | 99.055% |

- val all AUC：**0.999486**
- val balanced AUC：0.999497
- val all logloss：0.023317
- val white 分数分位（50/90/99/99.9/100%）：
  `0.000223 / 0.003669 / 0.264286 / 0.983935 / 0.998604`
- val black 分数分位（1/5/10/50/90%）：
  `0.584443 / 0.979716 / 0.995827 / 0.999869 / 0.999984`

白样本尾部仍有高分，单看 AUC 会掩盖；必须单独看 FPR。

## 3. 泄漏审计

### 3.1 样本重叠

- train/val **精确 sha 重叠：0**
- train/val **精确 1653 维特征向量重复：50 个向量**（约 0.19% val 行）：
  - 48 个 white→white
  - 2 个 black→black
  - **0 个 white→black / black→white**
  - train 内部标签冲突 0，val 内部标签冲突 0
  因此这 50 个是近重复结构，不是跨标签泄漏。
- val family：
  - 与 train 共享 family：**26,036**
  - 未见 family：**816**（全是黑样本，无白样本可测 FPR）
- val bucket：
  - 与 train 共享 bucket：**26,852（100%）**
  - 未见 bucket：**0**

所以 val 不是时间/来源 holdout，只是同分布随机验证。

### 3.2 强 shortcut 特征

现有 GBDT 的 gain Top-5：

| 特征 | gain 占比 |
|---|---:|
| `header/checksum_valid` | 44.12% |
| `header/has_debug` | 16.99% |
| `exports/is_dll` | 9.48% |
| `header/pdb_present` | 4.04% |
| `header/security_size_log` | 3.73% |

单特征 AUC 最高也只有约 0.216（`checksum_valid` 反向），没有单一特征
AUC 接近 1；高 AUC 是多个 PE 头/节区 shortcut 的组合，不是某个 ID 列直接泄漏。
但这些字段与“恶意样本常无有效校验和/无调试信息/非 DLL”高度相关，随机划分
会高估线上性能。特征集是 `dreamav-pe-v5-nostamp`，3 个时间戳特征已移除；
Top gain 中没有时间戳、路径、sha 或 ID 类列。

`third_exe` 子组在阈值 0.7901 下：

- FPR **2.49%**
- precision **75.4%**
- black recall 95.36%

这比总 FPR 0.39% 高得多，是当前最值得补的误报来源。

## 4. 来源/时间 holdout

为了不只依赖随机 val，训练了一个来源留出 probe：

- 留出黑来源日期：`2024-12-26`（6,511 条）
- 留出白来源：`third_exe`（14,939 条）
- 训练：150,246（75,123 黑 + 75,123 白）
- holdout：21,450

结果：

| 指标 | 值 |
|---|---:|
| holdout AUC | **0.992184** |
| holdout logloss | 1.802615 |
| @白 FPR 0.1% | 黑 recall 48.53% |
| @白 FPR 0.4% | 黑 recall **78.39%**，precision 98.876% |
| @白 FPR 1.0% | 黑 recall 85.95% |

与随机 val 的 98.44%@0.4% 相比，**掉约 20 个百分点**。这是本次审计最重要的
数字：随机 val AUC 0.9995 不能代表跨来源效果。

## 4.1 训练集更大后的结果

`tools/train_tree_full191k_20261211.py` 已用 train+val 全部 **191,488** 重训
（3 折 OOF 选阈值，外部 clean 只评测）。clean @OOF 白 FPR 0.4%：
fixed 100% / 0.41% FPR、live 85.86%、wave6 93.33%、wave7b 94.64%、
benign4k 0.52%。比 169k 的 wave6 高 6.7pp，但仍低于生产 live 2.0pp、
wave7b 1.8pp；没有全面替换。详见 `docs/RETRAIN_20261211.md` 2.5。

## 5. 建议

1. 训练日志固定输出 val_white FPR / precision / recall，不只报平衡 AUC。
2. 每次上线前保留一个 **family/来源/时间 holdout**；clean 外部集也要继续保留。
3. 对 `checksum_valid`、`has_debug`、`pdb_present`、`is_dll` 做消融/重加权，
   或补足“安装器/第三方 exe”良性样本，压 `third_exe` 的 2.49% FPR。
4. 早停报告记录 `stop_iteration`，不要用 `num_trees()` 反推是否早停。
5. ECSA 容量：当前 187,369 参数确实偏小；训练脚本已加
   `--d-model/--layers/--dropout`，下次可试 `64/4/0.05`，但 CPU 成本约 3~4 倍，
   本次没有用未验证的大模型替换现有结果。

## 6. 文件

- `data/reports/tree_audit_20261211.json`
- `data/reports/tree_source_holdout_20261211.json`
- `data/reports/feature_duplicate_labels_20261211.json`
- `data/reports/retrain_tree_full191k_20261211.json`
- `tools/audit_tree_20261211.py`
- `tools/audit_source_holdout_20261211.py`
- `tools/audit_dup_labels_20261211.py`
- 早停/val 指标：`data/reports/tree_audit_20261211.json`

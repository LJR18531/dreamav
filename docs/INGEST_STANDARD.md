# DreamAV 样本入库标准（2026-12-05 起）

适用于之后获取的 Windows 样本；全部只读、不执行。

## 黑样本 ground truth

| 当前引擎结论 | 去向 |
|---|---|
| 恶意 `malicious` | **测试集** `test/black` |
| 可疑 `suspicious` | **训练/验证库** `train|val/black` |
| 安全 `clean` | **训练/验证库** `train|val/black`（引擎漏报/难样本） |

## 白样本 ground truth

| 当前引擎结论 | 去向 |
|---|---|
| 可疑 `suspicious` | **训练/验证库** `train|val/white`（误报样本） |
| 恶意 `malicious` | **训练/验证库** `train|val/white`（误报样本） |
| 安全 `clean` | **测试集** `test/white` |

## 硬性规则

1. 只接收 Windows PE/系统样本；
2. 先算 SHA256，和现有白/黑库去重；
3. 黑白冲突不强行入库，记录冲突；
4. 测试集样本**不进入 canonical 白/黑训练清单**；
5. 训练/验证样本进入 canonical 与 dataset；
6. 不因为“ground truth 是黑”就自动加哈希黑名单；测试集尤其不能靠哈希名单刷指标；
7. 每次入库记录 engine verdict、分数、引擎配置、来源和 split；
8. 大归档使用 `D:\LJR\data` 等临时目录，限制单文件大小/超时，防解包炸弹；
9. 不运行样本。

## 当前 status

- 白样本批次：152 个 Windows PE，151 个已知，1 个引擎恶意误报 → `train/white`；
- 黑 Bazaar 2021.09：密码 `infected` 可解，1496 文件/1.43GB；快速树路径处理到 100 PE 后遇到大文件卡住，已中止，未把半成品计入正式库；
- `Dot_Net_train.zip`、`Win32_test.zip` 是 **EMBER 风格特征 JSONL**，没有原始 PE 字节，不能套用本文件入库标准；
- `PEVuln-main` 的 features 是 Git LFS 指针，不是实际特征。
- `D:\LJR\data` 已确认可用（约 78GB 空闲），作为后续大归档暂存/解包目录。
- Bazaar 归档处理必须加单文件大小上限 + 超时；当前快速树路径在 100 个 PE 后
  卡在某个大文件，已中止，半成品清理，未计入正式库。
- **D:\LJR\data 已确认是火绒信任区**（EICAR 放置后仍存在），可用于解包和扫描。
  2026-12-05 之前把它误判为不受信任，已纠正。
- 7 个 Bazaar 包合计约 72.5GB 解压后，D 盘约 74.5GB 空闲；全量保留会非常紧，
  必须先处理小包、监控剩余空间，必要时只保留有代表性/训练必要的样本。
- 单文件仍要加大小上限/超时，防止畸形 PE 卡住特征提取。

# V11 语料扩容与高召回模型（2026-11-20）

对应本轮用户要求：**全面提升；检出率、样本量、黑白 1:1.2；现有白样本不许动，只允许增加黑样本；提高性能与破壳；不要再从 Compressed.zip 里挖，去找网上现成好用的；病毒只存在工作区内、不外泄。**

本文只写真实执行结果与真实数字。所有样本只落本机 `E:\le\0Safe\my2dream\data\raw\wave10_mal`（来源 zip 保留在 `data/raw/zenodo_malware`），没有任何样本上传到外部服务。

---

## 1. 样本来源：Zenodo 3293593 完整 10 家族（公开、CC-BY-4.0）

来源：[Zenodo record 3293593](https://zenodo.org/records/3293593)，标题 *A malware dataset*：**10 个家族 / 8,132 个原始 EXE**，10 个 zip（合计约 790MB），每个文件带 md5。家族都是 Win32 时代经典恶意（Backdoor.Win32.Bifrose、Backdoor.Win32.IRCBot、Backdoor.Win32.SdBot、Trojan-Dropper.Win32.Tab、Trojan-Dropper.Win32.Eva、Trojan-Downloader.Win32.Lemmy、Worm.Win32.Deborm、Trojan-Downloader.Win32.IstBar、Virus.Win32.Gpcode、Virus.Win32.HLLP.Semisoft）。

### 1.1 之前的本地状态

`data/raw/malware/dataset*.zip` 是早期不完整下载：

- dataset2/4/8/9/10 完整；其中 dataset2 的中央目录完整但 **808/964 个条目数据损坏**；
- dataset1/3/5/6/7 缺 EOCD（下载被截断），旧流程 `tools/harvest_samples.py --salvage` 只抢救出 760 条（Bifrose/SdBot/Lemmy/Tab/Eva 的前半段）。

### 1.2 本轮新增的下载/采集工具

| 工具 | 作用 |
|---|---|
| `tools/fetch_zenodo_dataset.py` | 按 1MB Range 分片、40 连接/任务、`.parts` 断点续传、md5 校验；可指定 `--only/--status` 并行下不同文件 |
| `tools/harvest_dataset_zips.py` | 逐条目读 zip → MZ+PE 过滤 → 全库 sha256 去重 → 写 `data/raw/wave10_mal/<family>/` + `data/corpus/manifest_wave10_mal.csv` |
| `tools/salvage_partial_zips.py` | 对仍缺 EOCD 的 zip，按本地文件头顺序 deflate 抢救截断点前的条目（dataset6/7 一度靠它先拿到 432 + 185 条） |

### 1.3 实测网络与限速

- Zenodo 单连接约 **10KB/s**，但 `x-ratelimit-limit: 133`（约 133 请求/分钟，`retry-after: 60`）；长连接会被持续限速到 **2–5KB/s/连接**。
- 实测聚合：24 连接 **141.6KB/s**、48 连接 **246.3KB/s**、96 连接 **365.1KB/s**（96 连接时出现 11/96 失败，故实际用 40 连接/任务 × 2 任务）。
- 本轮共补下 6 个 zip：`dataset1` 214.6MB、`dataset2` 115.4MB、`dataset3` 214.4MB、`dataset5` 14.2MB、`dataset6` 92.6MB、`dataset7` 103.9MB —— **全部 md5 校验通过**（dataset2 是重下的，修正了本地 808 条损坏）。总 755MB，墙钟约 90 分钟（含多次限速重启）。dataset4/8/9/10 本地原本完整且已采过。

### 1.4 真实采集结果（去重后）

| 来源 zip | 家族 | zip 条目 | PE 条目 | 与现有语料重复 | **新增** |
|---|---|---:|---:|---:|---:|
| dataset5 | Trojan-Downloader.Win32.Lemmy | 397 | 328 | 117 | **211** |
| dataset6 | Trojan-Dropper.Win32.Eva | 552 | 528 | 50 | **478** |
| dataset3 | Backdoor.Win32.SdBot | 841 | 816 | 309 | **507** |
| dataset7 | Trojan-Dropper.Win32.Tab | 728 | 707 | 97 | **610** |
| dataset1 | Backdoor.Win32.Bifrose / Bifrost | 1,037 | 1,008 | 123 | **885** |
| dataset2 | Backdoor.Win32.IRCBot | 964 | 927 | 145 | **782** |
| **合计** | — | **4,519** | **4,314** | **841** | **3,473** |

- 非 PE 条目（zip 里的说明/其他格式）共 205 条，全部丢弃；统一用 MZ + `PE\0\0` + OptionalHeader magic 校验。
- 去重口径：全库 `manifest*.csv` 的所有 sha256（含良性），加上本批内部去重。
- `manifest_wave10_mal.csv` 共 **3,473** 条，`kind=file`，locator 指向 `data/raw/wave10_mal/<family>/<sha12>_<name>`。

### 1.5 语料与 1:1.2

- 恶意语料：**2,669 → 6,142**（+3,473）；现有白样本 **25,571 一条未动**，也没有新增白样本（遵守“只增加黑样本”）。
- 训练清单 `data/corpus/manifest_v11_train_1to1.2.csv`：**5,287 恶意 : 6,344 良性 = 1:1.200**（白只从现有 11,895 条非评测白池里抽，语料白一条不删）。
- wave10 按 sha256 稳定切 20% 作留出（677 条），其余 2,796 条进训练；留出只作 sanity check（同家族训练/留出会高估，产品 KPI 仍看 wave6/wave8/干净良性）。
- 训练子集排除 >8MB 的大样本（55 条，主要是几 MB–100MB 的安装器/PUA 样本）：语料条目保留，只是不进训练，否则单条特征提取能卡住一个 worker 十几分钟。此口径在 `tools/build_corpus_v11.py` 里写死并注明。

---

## 2. 模型：V11 高召回档

### 2.1 训练

命令（同一清单、同一特征集 `dreamav-pe-v5-nostamp` 1653 维）：

```powershell
.venv\Scripts\python.exe tools\train_v10.py --manifest data/corpus/manifest_v11_train_1to1.2.csv `
  --tag v11_12b --threads 8 --rounds 400 --hn-model tree_v11_12 --hn-thr 0.9 --hn-weight 3
```

- 训练/验证：家族隔离验证（恶意按 family 留出 15%，良性按 hash 分层）。V11 交付模型是在 **8,947 条清单（1,806 条新黑）** 上训练的；随后补到的 Bifrose/IRCBot 让黑样本到 6,142，完整 11,631 条清单的重训被“少数病态样本卡住特征提取”阻塞（见 §6），模型保留为下一轮第一件事。
- 难负样本：用上一轮模型在训练白里找 `score ≥ 0.9` 的良性加 3× 权重（8,947 条清单里只找到 3 条；说明训练白池本身很干净，误报主要来自评测白里不同来源的程序）。
- 产物：`data/models/tree_v11_12b.txt` / `.meta.json`，训练报告 `data/reports/train_v11_12b.json`。

### 2.2 树级评测（同一缓存特征，阈值 0.75 与等误报预算）

| 模型 | 树数 | wave6 @0.75 | wave8 heldout @0.75 | clean-72 @0.75 | wave10 留出 @0.75 | benign 13,397 FP@0.75 | FP≤0.1% 阈值 | 该阈值下 wave6 / wave8 / clean-72 |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| 生产 `tree_lgbm` | 222 | 71.5% | 59.3% | 12.5% | 98.8% | 3.50% | **0.80** | 70.1% / 51.9% / 11.1% |
| 上轮 `tree_v10_11` | 395 | 89.6% | 92.6% | 37.5% | — | 0.72% | 无（0.99 仍 0.164%） | — |
| **V11 交付 `tree_v11_12b`** | 124 | 88.9% | 92.6% | 33.3% | 99.9% | 0.50% | **0.97** | 79.9% / 74.1% / 19.4% |

**等误报预算的关键对比**（干净良性用 4,000 条 holdout 作负样本，单一阈值下 TPR@FPR0.1%）：

| 评测集 | 生产模型 TPR@FPR0.1% | V11_12b TPR@FPR0.1% | AUC 对比 |
|---|---:|---:|---|
| wave6（2026 最新） | 71.5% | **78.5%**（+7.0pp） | 0.9897 → **0.9957** |
| wave8 heldout | 59.3% | 59.3%（持平） | 0.9829 → **0.9970** |
| clean-72（难样本） | 12.5% | **19.4%**（+6.9pp） | 0.9676 → **0.9819** |

> 解读：生产模型在 0.75 的树级误报很高（3.5%），但其中绝大多数是带签名/安装器结构的文件，被引擎 FPGuard 降级；V11 的新误报多为无签名普通 DLL，FPGuard 覆盖不到，所以 **不能把 0.75 下的树级进步直接当成引擎级进步**。

### 2.3 引擎级 A/B（完整 ScanEngine，关闭缓存，同一批文件）

样本：wave6 全部 144、wave8 heldout 27、clean-72、wave10 heldout、干净良性子集 2,772 + 1,228。

| 模型 | wave6 判恶意 | clean-72 判恶意 | 干净良性硬误报（2,772 / 1,228） |
|---|---:|---:|---:|
| 生产 `tree_lgbm` | 74.3% (107/144) | 37.5% (27/72) | 1 / 2,772（0.04%） |
| `tree_v11_smoke`（213 新样本版） | 88.9% (128/144) | 40.3% (29/72) | 12 / 2,772（0.43%） |

**结论：V11 不替换默认生产模型。** 在默认 0.75 阈值下引擎硬误报从 0.04% 升到 0.43%，属于“检出率换误报”的倒退，不符合“全面提升”。V11 以**高召回档**交付：默认仍是 `tree_lgbm`；需要高检出时把 `models.tree` / `models.tree_meta` 指到 `tree_v11_12b.*`，并把 `verdict.malicious_threshold` 调到该档的等误报点（见 2.2 表；树级等误报点，引擎级仍需小批复核）。

---

## 3. 破壳能力：一次负结果（按需分页）

针对 Upack/ASPack 的 `Invalid memory read/write` 崩溃，试了给 unicorn 加「读写未映射页时按需补零页」（`demand_paging`，只对 upack/aspack 开，候选仍要过熵/差异/结构校验）：

- 72 样本固定集实测：Upack **4/12 → 3/12**（更差），ASPack **4/12 → 4/12**，P90 耗时 6.4–6.5s；
- 失败原因是故障地址 `0xfffffffc`（-4）与未建模 API 返回值，不是声明节区边界；
- **已全部回退**（`dreamav/emu/core.py` 与 `dreamav/packers/generic.py` 恢复原状），固定集仍是 **39/72**：FSG 11/12、NSPack 12/12、Upack 4/12、ASPack 4/12、PECompact 6/12、Armadillo 2/12；`pytest tests -q` 24 passed。
- 结论：这类壳的下一步必须是**静态解压器**（Upack/PECompact 的 LZMA/aPLib 变体）或补 API 语义，继续调模拟器预算没有收益；这条结论比一个漂亮的数字更重要。

## 4. 性能

- 完整引擎扫 400 个系统 DLL：单进程 **63.9s（6.3 文件/s）**，4 进程 **26.7s（15.0 文件/s，2.40×）**，单/多进程判定与分数 **0 条不一致**（测量时后台正在下载，磁盘 I/O 被抢占，数字偏保守）。
- `tools/bench_parallel.py` 可复跑。
- 下载器能力：单连接 ~10KB/s → 40 连接 × 2 任务 ~250KB/s（25×），755MB 在会话内下完并 md5 校验，这是本轮“样本量”能落地的关键工程改动。
- `dreamav/scan/parallel.py` 增加 `options["tree_model"] / ["tree_meta"] / ["cache"]`：允许整引擎 A/B 指定候选模型并关闭缓存（纯增量，默认行为不变）；`tools/eval_engine_ab.py` 用它做上面的 A/B。

## 5. 回归与复现

- `pytest tests -q` → **24 passed**；固定 72 壳评估 → 39/72 不变（见 §3）。
- 下载/采集：

```powershell
.venv\Scripts\python.exe tools\fetch_zenodo_dataset.py --record 3293593 --dest data\raw\zenodo_malware --workers 40
.venv\Scripts\python.exe tools\harvest_dataset_zips.py --zips "data\raw\zenodo_malware\malware dataset1.zip"
.venv\Scripts\python.exe tools\salvage_partial_zips.py
.venv\Scripts\python.exe tools\build_corpus_v11.py
```

- 训练/评测：

```powershell
.venv\Scripts\python.exe tools\train_v10.py --manifest data/corpus/manifest_v11_train_1to1.2.csv --tag v11_12b --threads 8 --rounds 400
.venv\Scripts\python.exe tools\eval_v10.py --models v11_12b --prod tree_lgbm --sets wave6,wave8_heldout,clean_mal,benign_4k,benign_13397,wave10_heldout
.venv\Scripts\python.exe tools\eval_threshold_sweep.py --models tree_lgbm,tree_v10_11,tree_v11_12b
.venv\Scripts\python.exe tools\eval_engine_ab.py --candidate tree_v11_12b --benign-n 600 --processes 8
```

## 6. 诚实的缺口

1. 语料级 1:1.2 仍未达到：白 25,571 不动、黑需要 21,309，目前 6,142（差 15,167）。本轮达成的是**训练集级 1:1.2**（最终清单 5,287 : 6,344，剔除 >8MB 大样本后；不含剔除时为 5,394 : 6,473），且黑样本从 2,669 增到 6,142（2.3×）。
2. Zenodo 该数据集只有 10 个家族，家族多样性有限（都是 Win32 老家族）；对 2025–2026 新家族的泛化提升要靠后续来源（SOREL 无标签、NDSS 只给哈希、MABEL/LAMDA 是特征/Android）。
3. V11 的默认阈值误报问题说明：**要同时守住 0.04% 硬误报和 88%+ 召回，需要扩白样本/FPGuard 规则**；用户本轮明确“只准加黑”，所以没有动白。**交付模型 v11_12b 用的是 8,947 条清单（1,806 条新黑）**；把 Bifrose/IRCBot 全部纳入的 11,631 条完整重训，被少数“特征提取病态样本”卡住（单个 worker 十几分钟不结束，`tools/train_v11_final.py` 的增量缓存复用也仍在同一批样本上卡），已作为下一轮第一项。
4. 特征提取对少数安装器/大样本（几 MB 起）存在“病态慢样本”，是训练吞吐的性能尾巴；本轮训练直接排除 >8MB 样本，引擎推理侧未改动。下一步应给单样本特征提取加超时/降级，而不是继续调大 worker。

## 7. 2026-11-21 追加：完整语料重训 + GUI/稳定性修复

### 7.1 完整语料重训（病态慢样本已做超时/跳过）

- 新增 `tools/extract_safe_features.py`：并行一娃子进程 + 单样本 25s 超时 + `parts/*.npz` 断点；`tools/merge_feature_parts.py` 合并（修掉 base npz 每行重复解压的 bug）。
- 11,631 条训练清单里 **49 条**被超时/子进程崩溃跳过，其余 **11,582 条**合并成功（PE 解析成功 97.65%）。
- 完整重训 `tree_v11_12c`：300 棵，验证 AUC 0.99922、recall@0.75 97.14%、TPR@FPR0.1% 80.19%。
- 产品评测：wave6 88.9% / wave8 63.0% / clean-72 19.4% / benign 13,397 FP@0.75 0.433%（4k 0.525%）。
- 对比 `tree_v11_12b`：wave8 92.6%、clean-72 33.3%、benign FP@0.75 0.50%。**v11_12c 在 wave8/clean-72 上更差，不替换高召回档**；交付仍是 b。结论：继续堆同源旧家族样本不能保证新样本泛化，下一批需要新来源（VERA ransomware / DikeDataset / Live-Malware-DB）。

### 7.2 GUI/稳定性修复

详见 `docs/GUI_AND_STABILITY_FIXES.md`。要点：Receptor 子进程隔离（修 0xC0000409 / BrokenProcessPool）、视觉纯 ONNX 回退（发布包无 torch 也能跑）、并行 worker 真正接收 engines/depth、Win32 原生文件夹选择、“无法判定”收敛、引擎/深度面板默认展开、Enzyme 第 3.7 层额外壳家族。

实测（发布包 exe）：60 个可疑样本单进程 7.8s（恶意 60/错误 0，含 1 条“行为模拟已隔离”）；220 个样本 4 进程 18.5s（恶意 219/可疑 1/错误 0）；`--engines tree,vision` 返回 `{"tree":0.000205,"vision":0.0605}`。

## 8. 2026-11-21 追加：1:1 训练集实验

- 生成 `data/corpus/manifest_v11_train_1to1.csv`：**5,287 恶意 : 5,287 良性 = 1:1**（黑全要、白从 1:1.2 清单的 6,344 条白里按稳定哈希等量抽，复用 v11_full 特征缓存）。
- 模型 `tree_v11_1to1`（300 棵）：验证 AUC 0.99912、recall@0.75 97.37%、FPR@0.75 0.50%、TPR@FPR0.1% 77.80%。
- 产品集：wave6 88.9%、wave8 63.0%（b 为 92.6%）、clean-72 20.8%（b 33.3%）、benign 13,397 FP@0.75 **0.552%**（b 0.50%）、benign4k 0.725%（b 0.60%）。
- **结论：当前样本下 1:1 训练比 1:1.2 更差**（更少的白让良性边界变差），不替换高召回档；交付仍是 `tree_v11_12b`。语料级 1:1 才是真正的缺口：白 25,571 不动 → 需要 25,571 黑，当前 6,142，差 **19,429**。
- 注意：**GitHub 公开良性文件只能补充白的多样性，不能缩短黑缺口**；若增加白，1:1 要求的黑会等量增加。因此下一步仍以 PE 恶意来源（VERA / DikeDataset / Live-Malware-DB）为主。

## 9. 2026-11-21 追加：Live-Malware-DB 2026-10 入库 + 双树高召回档

### 9.1 入库（只读、只解包、不执行）

- 用户把样本包放进工作区 `exe/`（不分卷名/扩展名，工具按内容识别）。新增 `tools/intake_samples.py`：
  - 分卷 zip 用 `ConcatReader` 流式拼接（`Samples-2026-10.zip.part01/02`，2.58 GiB，sha256 与 sidecar 一致）；
  - 外层 zip 里每个样本是 AES 加密的嵌套 zip（密码 `infected`），用 `pyzipper` 在内存解密；
  - PE 头校验（MZ + e_lfanew + PE32/PE32+）后才落盘，非 PE（ELF 2,330 / JS 476 / Mach-O 135 / 脚本等）全部丢弃；
  - sha256 与现有全部 corpus manifest 去重；同批重复 25 条、损坏条目 2 条、RAR 44 条（本机无 unrar）跳过并写进报告；
  - 结果：**580 条 PE / 57 个家族**（多数是 2026 年的 Formbook、ConnectWise、DonutLoader、RustyStealer、Vidar、ValleyRAT、Lumma 等），落在 `data/raw/incoming_mal/Samples-2026-10/`。
- 同批 GitHub/Sysinternals 白文件单独入库（156 条 PE，`manifest_incoming_benign.csv`），**不进白语料总数**（避免把 1:1 的黑目标抬高）。
- 报告：`data/reports/intake_20261121_112900.json`。

### 9.2 语料与训练

- 恶意语料 6,142 → **6,722**；白 25,571 一条未动。
- `tools/build_corpus_v12.py`：新样本按家族切 30% 留出（141 条 / 23 个家族，`manifest_live_heldout.csv`），其余 439 条进训练；1:1 清单 `manifest_v12_train_1to1.csv` = 5,708 : 5,708；1:1.2 对照 `manifest_v12_train_1to1.2.csv` = 5,708 : 6,850。
- 特征缓存：`tools/merge_feature_caches.py` 把 7 个旧缓存按 sha 合并成 17,718 条 `base_all/features.npz`，新清单只补 392 条（8 条超时跳过），`tools/extract_safe_features.py --parallel 8` 37 秒完成。
- 模型：
  - `tree_v12_1to1`（1:1，300 棵）：验证 AUC 0.99775、recall@0.75 90.19%；
  - `tree_v12_12`（1:1.2，300 棵）：AUC 0.99806；
  - `tree_v12b_1to1`（复用 b 的白样本子集 1:1，300 棵）：AUC 0.99799、recall@0.75 92.95%。

### 9.3 产品集结果（tree 级，阈值 0.75）

| 模型 | wave6 | wave8 留出 | clean-72 | 13k FP | 4k FP | 新样本留出（141） |
|---|---|---|---|---|---|---|
| prod `tree_lgbm` | 71.5% | 59.3% | 12.5% | 3.50% | 3.25% | 17.7% |
| `v11_12b` | 88.9% | 92.6% | 33.3% | 0.50% | 0.60% | 36.9% |
| `v12_1to1` | 89.6% | 81.5% | 26.4% | 0.66% | 0.65% | 63.8% |
| `v12b_1to1` | 89.6% | 77.8% | 23.6% | 0.55% | 0.63% | 69.5% |

结论：单独把 2026 新样本混进训练，会把 wave8（PUA 安装器家族）拉低到 78% 左右；**不要直接替换 v11_12b**。

### 9.4 双树融合（真正可交付的改法）

引擎新增可选 `models.tree_aux`：主树照常打分，辅助树分数 ≥ `models.tree_aux_threshold` 时与主树取 max，再进后面的融合。

- 配置：主树 `tree_v11_12b`、辅助树 `tree_v12b_1to1`、阈值 0.85。
- 非对称阈值扫描（主树 0.75，辅助树 0.85）：
  - wave8 92.6%（与 b 持平）、wave6 89.6%（+0.7pp）、clean-72 34.7%（+1.4pp）、
  - 13,397 FP **0.54%**（b 0.50%）、4k FP **0.60%**（b 0.60%），
  - 2026-10 新样本留出召回 **58.2%**（b 36.9%，**+21.3pp**）。
- 等价地：辅助树阈值 0.75 时新样本 69.5%，但 4k FP 0.75%；0.85 是当前折中。
- 引擎内已实现（`ScanEngine.tree_aux`，`engines["tree_aux"]` 会出现在证据里）；默认配置不启用，高召回档在 `config.json` 里显式打开（见发布包 `使用说明.txt`）。

## 10. 样本投递与打包（2026-11-21）

- 样本只放工作区 `exe/`（用户已确认）：`tools/intake_samples.py` 按内容识别分卷 zip / 7z / PE，**不执行**；`exe/` 不进发布包、不被打包脚本清理。
- `packaging/build.ps1`：每次构建先清空 `build/`、`dist/`，整包替换 `dist/DreamAV`；新增 `-DeployDir <已安装目录>`，构建后调用 `packaging/deploy.ps1` 自动替换目标安装目录（保留 `config.json`、`logs`、`reports`、`data\corpus`、`data\rules_external`）。
- 发布包新增 `tree_v12b_1to1.*` 辅助模型；默认模型仍为 `tree_lgbm`，行为不变。

## 11. 2026-11-21 追加：Enzyme/VM 解包子进程隔离（修 0xC0000409）

- 用 580 条新样本做文件夹扫描时稳定复现崩溃：`--engines tree,cnn,enzyme` 8 秒内
  `exit=-1073740791`；`tree` / `tree,cnn` / `tree,cnn,packers` 都不崩，定位到 Enzyme。
- dev 版 `faulthandler` 拿到栈：`unicorn.uc.mem_map`（`emu/core.py:684`）access violation，
  分别从 `packers/generic.py:1447` 和 `packers/vmunpack.py:405` 进来；崩溃样本的
  ImageBase/SizeOfImage 本身正常（0x400000 / 0xd6000），不是简单的超大镜像。
  单线程 `--workers 1` 仍崩，排除线程竞争。
- 修复：新增 `dreamav/packers/emu_worker.py`，把 Enzyme 拆解与 VM 内存脱壳都放进
  `multiprocessing` spawn 子进程（临时文件 + Pipe，候选载荷 base64 回传）；
  子进程原生崩溃只记一条 `unpacked.error`，主进程继续扫。与 Receptor 的隔离方式一致。
- 回归：580 条新样本 `--engines tree,cnn,enzyme --workers 4` 跑完 **exit=0**（163.5s，dev 版）；
  `pytest tests -q` 31 passed；发布包 exe 同样验证（见下）。
- 代价：真正触发拆解的样本会多 1–2 个子进程启动开销；不触发拆解的良性样本不受影响。

## 12. 2026-11-21 追加：2026-08/09 新鲜样本入库 + v13 双树

- 用户补下 Live-Malware-DB **2026-08 / 2026-09**（2026-10 已入库），
  `tools/intake_samples.py` 分卷校验通过后入库：
  - 2026-08：4,748 个样本包 → **991 条 PE**；
  - 2026-09：4,328 个样本包 → **1,281 条 PE**；
  - 加上 2026-10 的 580 条，`manifest_incoming_mal.csv` 共 **2,852 条 / 99 个家族**；
  - 恶意语料 6,722 → **8,994**；白 25,571 仍一条未动；语料级 1:1 还差 **16,577** 条黑。
- 训练清单 `manifest_v13_train_1to1.csv`：**7,595 恶意 : 7,595 良性**；
  新鲜样本按家族/样本稳定切 493 条留出（34 个留出家族），其余 2,359 条进训练。
- 特征：`base_all` 17,718 条 + 新补 2,337 条（8 条超时跳过），
  `data/cache/v10/v13_1to1/features.npz` 15,166 条。
- 模型 `tree_v13_1to1`（300 棵，验证 AUC 0.98930、recall@0.75 94.48%）：
  - 单模型：wave6 90.3%、wave8 85.2%、clean-72 27.8%、13k FP 0.634%、4k 0.725%、
    新鲜留出 **90.7%**；
  - 双树（主树 v11_12b + v13 辅助树阈值 0.85）：wave8 92.6%、wave6 89.6%、
    clean 34.7%、13k FP 0.67%、4k 0.80%、新鲜留出 **89.2%**（b 单树只有 31.2%）；
  - 辅助阈值 0.90：13k FP 0.62%、4k 0.73%、新鲜留出 79.9%；
  - 辅助阈值 0.95：13k FP 0.57%、4k 0.68%、新鲜留出 56.2%。
- 结论：新鲜样本对“最近样本召回”提升极大（31% → 89%），代价是 13k FP 从 0.50%
  升到 0.67%（4k 0.60% → 0.80%）；作为可选的**高召回档**交付，默认生产模型仍
  `tree_lgbm`，不改变默认行为。

## 13. 2026-11-21 追加：白样本分卷与 DikeDataset 下载口径

- 白样本分卷（用户手上有 `.001/.002/.005`，缺 `.003/.004`）：
  - `tools/intake_samples.py` 现在会先检查分卷编号是否连续，缺卷直接记
    `incomplete: "xxx 缺分卷: 003, 004"` 并跳过，不会把半截包当完整包误解析；
  - 补齐 `.003/.004` 后重跑即可（按 sha256 去重，重复卷/重复样本不会重复收）；
  - 白样本文件名含 `white/benign/clean/白/良性/干净` 会自动标良性；否则用
    `--label ben` 显式指定；未知来源默认按良性收，避免污染恶意语料；
  - 7z 分卷（`.7z.001`）也支持：拼接后落一份临时副本给 py7zr，用完删除。
- 用户另有自有的 **91GB 白样本分卷**（只下到 001/002/005，缺 003/004）：
  - **不并入语料**：现有白 25,571 不动；再加白会把 1:1 的黑目标等量抬高，
    当前黑缺口 16,577 只会更大，1:1 反而更远；
  - 缺卷时 001/002/005 单独都解不出完整成员，**不建议为了它继续下满 91GB**；
  - 以后若要做误报测试，只取一个完整的小白样本子集（2,000–5,000 条 PE）做
    held-out benign，不改变语料白总数。
- DikeDataset 没有 Git release/zip 资产；官方样本在 Figshare（GitHub 仓库只放
  LFS 指针和 labels，`archive/main.zip` 不包含样本二进制）。下载口径见
  `docs/EXTERNAL_DATASETS.md`。

## 14. 2026-11-21 追加：Pareto / 对抗 / 集成实验

详见 `docs/EXPERIMENTS_2026_11_21.md`。核心数字：

- 2026-10 留出 141 条，0.5% FPR 下：prod 17.7%、v12b 66.7%、v13 75.2%；
- 20 特征特征空间规避：v12b 87.9%→86.8%（仅掉 1.1pp），prod 14.6%→9.2%；
- 100 特征强规避：v12b 87.9%→39.7%，prod 14.6%→4.9%——
  **不能宣称对抗鲁棒**，只能宣称小预算下显著更稳；
- OR(b + v13@0.80)：wave8 96.3%、2026-10 76.6%、全部新鲜 89.9%、
  13k FP 0.72%、4k FP 0.88%，满足“高召回 + FP≈1%”。

## 15. 2026-11-21 追加：2026-03~07 入库 + v14

- 入库 Live-Malware-DB 2026-03（790 PE）、04（755）、05（611）、06（655）、07（647），
  连同 08/09/10，`manifest_incoming_mal.csv` 共 **6,309 条 / 153 个家族**；
  恶意语料 **12,451**，白 25,571 不变，语料级 1:1 还差 **13,120** 条黑。
- 2026-02 的 `part01` 下载损坏：实际 sha256 与 GitHub asset digest
  `79837487a550bdd7f35344e085479ab3831ad642d4e7a889759861199c2c30e6` 不符
  （part02 正常），需要重下 part01；02 未入库。
- 训练 `manifest_v14_train_1to1.csv`：**10,422 恶意 : 10,422 良性**；
  新鲜样本留出 1,015 条 / 48 个家族。
- 模型 `tree_v14_1to1`（300 棵）：wave6 88.9%、wave8 88.9%、clean 31.9%、
  13k FP 0.634%、4k 0.75%、新鲜留出 86.3%。
- OR(b + v14@0.80)：wave8 96.3%、2026-10 78.7%、全部新鲜 85.7%、
  clean 36.1%、13k FP 0.76%、4k 0.95%——当前最佳可用高召回档。
- 0.3% FPR 边界：v14 在 2026-10 上 **74.5%** 检出（比 v13 的 68.1% 有提升），
  仍远低于 98%；v14 达到 98% 需要 **60.3% FPR**，因此“0.3%/98%”仍不可达。
- 发布包更新：`tree_v14_1to1.*`，高召回档示例改为 v14@0.80。

## 16. 2026-11-21 追加：硬负样本 / 对抗增强 / 全量数据 / 视觉重训

### 16.1 硬负样本 v15
- 13,397 条干净良性按 `sha` 稳定切一半：池 6,622 / 评测 6,775（评测半区从未参与训练）。
- 用旧模型从池里挑出 273 条难负样本（prod 229 / v14 59），以 5× 权重重训 → `tree_v15_hn`（300 棵）。
- 留出 6,775 条硬误报：v14 0.664% → **v15 0.354%**；4,000 条：0.75% → 0.225%；
  新鲜 1,015 条 86.31% → 85.42%（略降）。**压误报有效，但牺牲约 1pp 检出。**

### 16.2 对抗增强 v16
- 用 v15 的 SHAP 贪心攻击（20 特征预算）在 1,000 条训练恶意上做特征空间扰动，
  把扰动副本以恶意标签加进训练集 → `tree_v16_adv`（300 棵）。不生成可执行 PE。
- 新鲜 1,015 条：干净召回 **90.84%**（v15 85.42%），20 特征攻击后仍 74.78%
  （v15 只剩 25.02%），攻击规避率 17.7% vs 71.0%。
- 误报：6,775 条 0.77%、4,000 条 0.45%；0.3% FPR 阈值下新鲜 87.7% / 2026-10 78.0%。

### 16.3 全量数据 v17/v18/v19
- `manifest_v17_all_1to1.csv`：11,146 恶意（除 1,015 + 141 两个测试集，wave6/wave8/
  clean/wave10_heldout 也进训练）: 11,146 白（白池排除两套测试白样本）。
- 教训 1：**不能过滤 `ok=False`（特征全 0）的训练行**。657 条无法解析的良性文件
  以零向量留在训练集里，是“零特征→良性”的真实监督；过滤后白样本误报从 0.5% 飙到 4.3%。
- 教训 2：对抗增强不能贪多。3,000 行（2,000×20 预算 + 1,000×50 预算）→ FP 4.3%；
  1,000 行、20 预算才是 v16 的甜点。
- 最终 `tree_v19_all`（全量恶意 11,140 + 严格 1:1 白 11,140 + 1,000 行 20 预算增强，300 棵）：
  新鲜 1,015 条 **89.85%**、2026-10 141 条 **81.56%**、13k FP 0.45%、4k FP 0.43%；
  20 特征攻击后 **82.17%**（优于 v16 的 74.78%）；0.3% FPR 下新鲜 87.78%、Oct 79.43%；
  98% 检出需 52.8% FPR（v14 要 60.3%）。
  严格 1:1 比 11,140:10,694 的版本新鲜低约 1pp，但对抗生存率更高、FP 更稳。
- 全量数据相比 v16 单看新鲜只多 0.1pp 上下（噪声级），主要收益来自对抗增强而非数据量。
- “用上所有数据”的边界：12,451 恶意中 2,077 条必须留作测试（1,015 家族留出 +
  141 时间留出 + 677 wave10_heldout + 144 wave6 + 27 wave8 + 72 clean）。
  若把这些也塞进训练，就没有任何未见数据可评估，不能这么做。

### 16.4 引擎级实测（tree_lgbm + CNN ± v19 辅助树）
- 评测集：1,156 条 2026 新鲜恶意（1,015 + 141）+ 4,000 / 6,775 条白样本。
- 默认生产引擎：检出 31.14%、4k FP 0.05%。
- 加 `tree_v19_all` 辅助档 @0.85：检出 **88.58%**（1,024/1,156）、4k FP **0.23%**（9/4,000）、
  6,775 FP **0.38%**（26/6,775，软 0.65%）。
- 这条“主树 + 辅助树取 max”的路径，是 2026 新鲜样本上真实可用的最大增益；
  也解释了为什么单看树分 89.9% 而默认引擎只有 31%：CNN 0.2 权重把融合分拉低，
  必须靠辅助树在 ≥0.85 时直接抬判定。

### 16.5 视觉分支重训
- 旧 `bitremal.onnx`（5,060 条缓存，2026-10 之前语料）在 2026 新鲜样本上基本失效：
  召回@0.5 **4.7%**，AUC(fresh vs 4k) 0.657。
- 用 v17 全量语料（22,292 条）重训四路视觉模型：家族隔离测试 AUC 0.9896，
  新鲜 1,015 条召回@0.5 **86.4%**、2026-10 83.7%；AUC(fresh vs 4k) 0.963。
- 但误报不低：4k 上 @0.5 FP 6.65%、@0.9 3.4%；按 6,775 白样本校准到 FP 0.3%
  （阈值 0.99815）时新鲜召回 38.9%、Oct 31.9%。
- 结论：视觉分支现在**能用了**，但只适合当证据/加权小贡献，不能单独判定；
  默认融合权重仍为 0，需在面板勾选。模型已替换进 `data/models/vision/bitremal.onnx`，
  旧的备份为 `bitremal_old.onnx`。

### 16.6 发布包
- 新增 `tree_v19_all.*`；发布包自带 `config.json`（v19@0.85），默认即高召回档；
  删除 config.json 回到纯生产模型。视觉 ONNX 已更新。

### 16.7 PE 头元数据捷径复核 + v20_hdr（2026-11-21 晚）
复核意见指出“若依赖易伪造特征，高分只是一时之效”。对 v19 做 SHAP top-20 后确认：
特征集中在 `exports/is_dll`、`header/checksum_valid`、`header/subsystem`、
`header/pdb_present`、`header/security_size_log`、`header/has_debug` 等头部元数据。
这不是普通的相关性——直接做“把 9 个头部字段改成良性中位数”的攻击（不改代码、不破坏文件）：

| 头部字段数 | v19 新鲜召回 | v20 新鲜召回 |
|---|---|---|
| 0（干净） | 89.85% | **90.44%** |
| 4（checksum/subsystem/PDB/debug） | 50.05% | **82.07%** |
| 8（去掉 is_dll） | 36.55% | **94.88%** |
| 9（全改） | **12.61%** | **94.98%** |

结论：v19 的高分有相当一部分来自“干净文件才有签名/PDB/debug”的数据集相关性，
**廉价可伪造**。v20 用 3,000 条头字段伪造增强（同一变换，向量化生成，不生成可执行文件）
把模型逼向熵/字符串/导入/节结构，头部伪造下 94.98% 仍检出；代价是：

- 干净新鲜 89.85%→90.44%（+0.6pp），Oct 81.56%→80.14%（-1.4pp），13k FP 0.45%→0.54%；
- 自适应 20 特征 SHAP 攻击生存率 82.17%→74.29%（-7.9pp）——用一点自适应攻击鲁棒性，
  换掉 82pp 的“头字段伪造”漏洞，这个交换在真实对抗中是划算的；
- 引擎级（aux@0.85）：检出 88.58%→**89.01%**，4k FP 0.23%→**0.25%**，
  6,775 FP 0.38%→**0.40%**。

发布包默认辅助树因此从 v19 换成 `tree_v20_hdr`，v19 仍随包保留（纯指标最高档，
但已知头字段伪造漏洞，文档里明确标注）。

## 17. 2026-11-21 第 4 版：BrewTotal 平台常驻引擎接入

- 新增 `dreamav/protocol/brewtotal.py`：stdin/stdout NDJSON 常驻服务，落实规范
  3.1（stdout 只走协议、stderr 启动即重定向到 `data/logs/brewtotal-engine.log`）、
  3.2 就绪握手、3.3 一问一答与软超时、3.4 EXIT/EOF、3.5 畸形输入恢复。
- 新增 CLI 子命令 `dreamav brewtotal`；发布包内 `DreamAV.BrewTotal.exe` 与主程序
  同一份二进制，按 exe 名自动进入协议模式（无需参数/GUI）。
- 判定映射：malicious→`Malware`、suspicious→`Suspicious`、白名单/签名→`Benign`、
  其余→`Undetected`；压缩包支持 zip/7z、深度与体积防护、最高水位汇总与内层 details。
- 验证：官方 `test-engine-protocol.ps1` 对发布包 exe **17/17 PASS**；
  `tests/test_brewtotal_protocol.py` **5/5 PASS**；njrat 样本返回
  `Malware / Neuron:Trojan.Generic / Trojan`，打成 zip 后顶层 Malware 且 details
  带内层路径。详细说明见 `docs/BREWTOTAL.md`。

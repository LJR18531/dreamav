# 外部概念漂移数据集：真实下载结果（2026-11-20）

用户问「这么多样本你不下载吗？」——下载了能下的，并把不能下的原因量化。本机网络实测：

| 目标 | 单连接 | 8 连接并行 | 结论 |
|---|---:|---:|---|
| Cloudflare 基准 | 200 KB/s | — | 本机出口上限约 200KB/s |
| Zenodo（`additional_data.tar.gz`） | **9.6–12.8 KB/s** | **71.9 KB/s** | 31.3GB ≈ **5 天**（8 连接） |
| GitHub codeload | 26 KB/s | — | 小文件可用 |
| GitHub LFS media（MABEL） | **34 KB/s** | — | 2.14GB/分段 ≈ **17 小时/段** |
| HuggingFace 直连 | 超时 | — | 不可用 |
| hf-mirror.com | 6.7 KB/s | — | 不可用 |

结论：本机只有 ~200KB/s 出口，学术站点更低（10–70KB/s）。**31.3GB / 8.6GB 级原始数据集在本机不可能在会话内下完**，但**派生的特征矩阵/元数据/哈希清单只有 MB~几十 MB，已真实下载并用于实验**。

---

## 1. PRISM（已完整下载，49,204 样本）

来源：Zenodo record [20480349](https://zenodo.org/records/20480349)（CC-BY-4.0），论文 *PRISM: PE Relational Inter-Section Matrix*（2026）。

| 文件 | 大小 | 状态 |
|---|---:|---|
| `prism_ff.npz` | 7,879,828 B | ✅ 下载并校验大小 |
| `meta_ff.csv` | 4,241,153 B | ✅ 下载并校验大小 |
| `README.md` | 2,557 B | ✅ |

- 矩阵：49,204 × 17 × 26（family-filtered：恶意 19,737 / 良性 29,467）；425 维有效（去掉保留列 22）。
- 元数据：sha256、source、label、family、**timestamp_first_seen**；恶意时间范围 **2019-08-29 ~ 2020-09-30**，16,231 条有时间戳。
- **真实时间切分探针**（`tools/external_prism_temporal.py`，恶意按 timestamp 80 分位 = 2020-07-25，良性随机；LightGBM 300 轮）：

| 切分 | 训练 / 测试 | 测试恶意 | AUC | TPR@FPR0.1% |
|---|---|---:|---:|---:|
| 时间切分 | 40,065 / 9,139 | 3,246 | **0.99978** | 0.99969 |
| 随机切分 | 40,065 / 9,139 | 3,714 | 0.99990 | 0.99758 |
| 漂移差 | — | — | **-0.00012** | +0.00212 |

- 训练/测试家族：630 → 187；测试集新家族样本 112 条，召回（阈值 0.5）**99.1%**。
- 解读：PRISM 的二分类任务已饱和（论文自己也说 binary task saturated），**在这个外部语料上没有观察到时间漂移导致的 AUC 下降**；且该数据集良性全部来自 SOREL、恶意来自 BODMAS/CAPE/MalwareBazaar，存在 source↔label 近共线（论文自述 source probe AUC≈0.9999），所以绝对数不能当外场性能，只能当“时间切分 vs 随机切分”的对照。
- 产物：`data/reports/external_prism_temporal.json`。

## 2. NDSS 2025 概念漂移扩展集（只下载了哈希清单；原始二进制不公开）

来源：论文扩展数据 [Zenodo 15596550](https://zenodo.org/records/15596550)（CC-BY-4.0）单个文件 **`additional_data.tar.gz` 31,256,799,046 B**；代码仓库 [gloryer/malware-detection-concept-drift](https://github.com/gloryer/malware-detection-concept-drift)。

- 已下载：`Datasets/mb24/{march,april,may,july,aug,sep}_malware.csv`（6 个月，652KB）——**8,649 条唯一恶意 SHA-256、256 个家族**；月份分布：Mar 1,505 / Apr 1,080 / May 1,496 / Jul 1,618 / Aug 1,613 / Sep 1,337。
- Top 家族：unknown 2,948、formbook 581、stealc 464、agenttesla 439、guloader 328、remcosrat 317、redlinestealer 290、lummastealer 274、socks5systemz 246、dcrat 166。
- 与 DreamAV 现有语料的哈希交集：**8 条**（说明 MB-24 家族与我们近期的样本有重叠，可作为外部时间验证的锚点）。
- **重要事实**：作者明确“不分享 Windows 良性样本、不提供原始二进制”，只给哈希；原始恶意样本要按哈希从 MalwareBazaar/VirusShare 获取。这两个源在本机此前全部不可达，所以 **31.3GB 的 `additional_data.tar.gz` 是特征/中间数据，不是样本本体**；即使下完也不等于拿到 8,649 个可执行样本。
- 31.3GB 已用 `tools/fetch_external_datasets.py --dataset ndss_ext -j 8` 启动断点续传（实测 71.9KB/s，ETA ≈5 天）；断点保存在 `D:\datasets\ndss_ext\.additional_data.tar.gz.parts/`，随时可停可续。
- 产物：`data/corpus/external_ndss_mb24_hashes.csv`、`data/reports/external_ndss_mb24.json`。

## 3. MABEL（ESORICS 2025，82,000 样本 / 468 家族）

来源：[action-ai-institute/MABEL-dataset](https://github.com/action-ai-institute/MABEL-dataset)。数据用 **Git LFS** 分发：

- `mabel_dataset_v2.10_condensed_001/002.csv`：每段 **2,139,971,534 B（2.14GB）**，共 4.3GB（300+ 特征 × 82k 样本）；
- `mabel_dataset_v2.10_full_001..004.csv`：每段 2.14GB，共 8.6GB（2,000+ 特征）。
- 实测 LFS 单连接 **34KB/s** → condensed 约 35 小时、full 约 70 小时；本机不可行。
- 已下载：`mabel_release_README.md`（77KB，说明 FULL/CONDENSED 配置、segment 拼接方式）、`mabel_datatypes_README.md`（数据字典）。
- 时间维度：README 没有给时间戳字段，做漂移实验前需要确认特征里是否有 first_seen；这也是它不适合当“时间切分主数据集”的原因。

## 4. LAMDA（ICLR 2026，Android，2013–2025，100 万+ APK）

来源：[iqsec-lab/lamda](https://github.com/iqsec-lab/lamda)，APK 本体在 HuggingFace（本机超时）。

- **已完整下载**：仓库 `metadata.csv.gz`（**49,047,738 B**，实测 22–35KB/s，分 3 段续传完成）。
- **真实内容**：1,008,381 行；列 `sha256,vt_detection,added,label,year,year_month,family`；
  良性 638,475 / 恶意 369,906；年份 2013–2025（无 2015，与论文一致）。
- 恶意样本按年：2013 44,383 / 2014 45,756 / 2016 45,134 / 2017 21,359 / 2018 39,350 /
  2019 41,585 / 2020 46,355 / 2021 35,627 / 2022 41,648 / **2023 7,892 / 2024 794 / 2025 23**。
  → 2023 起恶意标注数量断崖式下降（良性仍是 ~45k/年），这是数据集本身的标注/采集偏移，
  做时间切分实验时必须显式报告，不能当成“漂移消失”。
- 家族：恶意侧 151,985 个不同 family 值（粒度极细、大量单例；top：dowgin 32,475、kuguo 20,966、
  airpush 18,086、smsreg 15,114、dnotua 10,171、gappusin 9,036、revmob 6,873、leadbolt 6,589、adwo 6,096）。
- 年际家族分布 JS 散度（脚本 `tools/external_lamda_metadata.py`）：

| 相邻年 | JS 散度 |
|---|---:|
| 2020→2021 | 0.3682 |
| 2021→2022 | 0.3743 |
| 2022→2023 | 0.2929 |
| 2023→2024 | 0.0792 |
| 2024→2025 | 0.0083 |

（后两年数值低是因为恶意标注样本太少，不能解读为“漂移变小”。）
- 产物：`data/reports/external_lamda_metadata.json`；脚本可对任意 LAMDA metadata 版本复跑。

## 5. McNdroid（2026）

本次没有找到可信的公开仓库/下载入口（搜索结果只有论文描述），**未下载**；需要作者提供链接后再评估。

---

## 6. 复现命令

```powershell
# 已下好的 PRISM 时间探针
.venv\Scripts\python.exe tools\external_prism_temporal.py --data-dir D:\datasets\prism

# NDSS MB-24 哈希清单解析
.venv\Scripts\python.exe tools\external_ndss_mb24.py --dir D:\datasets\ndss_mb24

# 断点续传（大文件；可随时 Ctrl-C，再跑同一命令续传）
.venv\Scripts\python.exe tools\fetch_external_datasets.py --dataset ndss_ext --dest D:\datasets\ndss_ext -j 8
.venv\Scripts\python.exe tools\fetch_external_datasets.py --dataset prism_ff --dest D:\datasets\prism -j 8

# LAMDA 元数据
.venv\Scripts\python.exe tools\external_lamda_metadata.py --path D:\datasets\lamda\metadata.csv.gz
```

## 7. 结论与建议

1. **能下的已下**：PRISM 全量派生矩阵（49,204 样本）+ NDSS MB-24 哈希/家族/月份清单（8,649 条）+ MABEL 数据字典 + LAMDA 元数据（下载中）。
2. **下不动的**：NDSS 31.3GB（5 天@72KB/s）、MABEL 4.3/8.6GB（35/70 小时@34KB/s）、LAMDA APK 本体（HF 不可达 + 数百 GB）——不是“不下载”，是网络实测不允许。
3. 如果要把这些数据真正用于 DreamAV 引擎评测，最短路径是：**PRISM 用派生矩阵做时间探针（已做）**；NDSS 只做哈希/家族时间结构 + 等有二进制时再补；MABEL 等换网络/挂机；LAMDA 先做标签级漂移。
4. 想挂机过夜：`fetch_external_datasets.py` 支持断点续传；31.3GB 建议至少 2–3 天，且需要先确认 D 盘空间（解压后可能 >60GB）。

## 8. Zenodo 3293593「A malware dataset」（2026-11-20 完整补齐，真正补到样本）

来源：[Zenodo record 3293593](https://zenodo.org/records/3293593)（CC-BY-4.0）：**10 个家族 / 8,132 个原始 EXE**，10 个 zip（合计约 790MB），每个文件带 md5。家族基线：Backdoor.Win32.Bifrose、Backdoor.Win32.IRCBot、Backdoor.Win32.SdBot、Trojan-Dropper.Win32.Tab、Trojan-Dropper.Win32.Eva、Trojan-Downloader.Win32.Lemmy、Worm.Win32.Deborm、Trojan-Downloader.Win32.IstBar、Virus.Win32.Gpcode、Virus.Win32.HLLP.Semisoft。

- 之前的本地状态：`data/raw/malware/dataset*.zip` 只有 dataset2/4/8/9/10 完整（dataset2 内部 808/964 条数据损坏），dataset1/3/5/6/7 缺 EOCD，旧 salvage 只抢救出 760 条。
- 本轮补下 dataset1/2/3/5/6/7 六个 zip（214.6/115.4/214.4/14.2/92.6/103.9MB），**全部 md5 校验通过**；dataset2 是重下，修正了 808 条损坏。
- Zenodo 实测：单连接 ~10KB/s；`x-ratelimit-limit: 133`（约 133 请求/分钟，`retry-after: 60`）；长连接被持续限速到 2–5KB/s/连接。聚合实测 24 连接 141.6KB/s、48 连接 246.3KB/s、96 连接 365.1KB/s（96 时有 11/96 失败）。
- 工具：`tools/fetch_zenodo_dataset.py`（1MB Range、40 连接/任务、`.parts` 续传、md5）、`tools/harvest_dataset_zips.py`（逐条目 PE 过滤 + 全库 sha256 去重）、`tools/salvage_partial_zips.py`（缺 EOCD 的 zip 顺序 deflate 抢救）。
- 采集结果（去重后新增）：Lemmy 211、Eva 478、SdBot 507、Tab 610、Bifrose/Bifrost 885、IRCBot 782 = **3,473 条**（另有 841 条与现有语料重复、205 条非 PE 丢弃）。明细：`data/reports/wave10_harvest.json`、`manifest_wave10_mal.csv`。
- 语料影响：恶意 2,669 → **6,142**；现有白 25,571 一条未动；训练清单 `manifest_v11_train_1to1.2.csv` = 5,287 恶意 : 6,344 良性（1:1.200，剔除 >8MB 大样本后）。
- 所有样本只落在 `data/raw/wave10_mal` 与 `data/raw/zenodo_malware`，未上传任何外部服务。
- 复现：

```powershell
.venv\Scripts\python.exe tools\fetch_zenodo_dataset.py --record 3293593 --dest data\raw\zenodo_malware --workers 40
.venv\Scripts\python.exe tools\harvest_dataset_zips.py --zips "data\raw\zenodo_malware\malware dataset1.zip"
.venv\Scripts\python.exe tools\salvage_partial_zips.py
.venv\Scripts\python.exe tools\build_corpus_v11.py
```

## 9. DikeDataset 下载（2026-11-21，不用 git）

> **2026-11-21 更新：不推荐再下。** DikeDataset 的 PE 来源是 2018/2019 年的
> “Malware Detection PE-Based…” 数据集，用户明确要**新鲜样本**，Dike 的家族和
> 样本都偏旧；同样的下载量应优先给 Live-Malware-DB 2026 月份或 MalwareBazaar
> 最近样本。下面链接仅作存档。

DikeDataset（10,000 条带 malice/家族标签的 PE/OLE）没有 GitHub Release/zip 资产；
GitHub 仓库里的 `files/` 是 **Git LFS 指针**，`archive/refs/heads/main.zip` 下下来只是
几 KB 的指针文本，不是样本。**不要用 git clone / archive zip。**

可用的直接下载口径：

1. **官方原始包（单文件，推荐）**  
   - 文章页：https://figshare.com/articles/dataset/Malware_Detection_PE-Based_Analysis_Using_Deep_Learning_Algorithm_Dataset/6635642  
   - 直链：https://ndownloader.figshare.com/files/12149696  
   - 下载得到 `Dataset.rar`（体积以页面为准），用 7-Zip/WinRAR 解压；DikeDataset 的
     benign/malware 就是从这份原始包里重命名、打标签得到的。
   - 本机当前网络对 figshare 返回 403（不是链接失效，是出口被挡）；用户侧能打开页面即可。

2. **HuggingFace 镜像（3.14GB / 10,456 个文件，不用 git）**  
   - 仓库页：https://huggingface.co/datasets/cycloevan/DikeDataset  
   - 用 `huggingface_hub` 直接下载（不是 git）：
   ```powershell
   .venv\Scripts\python.exe -m pip install -U huggingface_hub
   $env:HF_ENDPOINT = "https://hf-mirror.com"   # 直连 huggingface.co 不通时用镜像
   .venv\Scripts\python.exe -c "from huggingface_hub import snapshot_download; snapshot_download('cycloevan/DikeDataset', repo_type='dataset', local_dir=r'E:\le\0Safe\my2dream\exe\dike')"
   ```
   - 文件按 `files/benign/<hash>.exe`、`files/malware/<hash>.exe` 组织，`labels/*.csv` 是标签；
     下载后把目录丢进 `exe\`（或直接放到 `exe\dike`），入库工具会递归识别。

3. **不推荐**：Kaggle 的 `sapation/dikedataset-process-with-speed-easy-emulator` 是
   speakeasy 行为特征版（1.6GB/16.9k 文件），不是原始 PE，不能当训练语料。

下载后统一放工作区 `exe\`（可以是子目录），不用解压也行；`tools/intake_samples.py`
会按内容挑 PE、按文件名/目录判断 benign，并与现有语料 sha256 去重。

### 9.1 白样本分卷（缺卷处理）

- 用户只有 `.001/.002/.005` 时，缺 `.003/.004` 无法解出任何完整成员；工具会记
  `incomplete: "xxx 缺分卷: 003, 004"` 并跳过，不会把半截包当完整包。
- 补齐后重跑即可；分卷命名保持原样（`.001`、`.part01` 都行），**不要改名/不要只留 005**。
- 白样本文件名含 `white/benign/clean/白/良性/干净` 自动标良性；不确定时加
  `--label ben` 强制按白样本收。


# SAMPLES9：尚未使用、当前可下载的 Windows PE 恶意样本来源

生成：2026-11-21（Asia/Shanghai）　范围：只做调研与文档

> **纪律声明**：本轮**没有下载、解压或执行任何恶意样本**。本文所有“可访问”结论来自
> `web_fetch` 打开页面或官方 API 返回；所有规模/数量要么是来源页面写明的数字，要么明确标注
> “估算”。网络出口/Cloudflare 拦截的情况单独列出，不把“打不开”写成“已核实”。
>
> 现有语料基线（供估算新增量）：恶意 **12,451**、良性 **25,571**。
> 恶意来源以 Live-Malware-DB 2026-03..10（6,309）和 V11 的 Zenodo/GitHub 批次（6,142）为主。

---

## 1. 一页结论：优先下载哪 3 个

| 优先级 | 来源 | 首轮成本 | 估算可新增黑样本（去重前 → 去重后） | 说明 |
|---|---|---|---:|---|
| **1** | **MalwareBazaar**（abuse.ch） | 免费 Key；API 限额 2,000 文件/天/IP | 1 周 7,000–14,000 → **5,000–11,000** | 最新、最省流量；按天增量拉，适合持续补“近年样本” |
| **2** | **VERA**（Zenodo 17904705） | 单文件 26.1 GB | 15,324 → **10,000–14,000** | 行为验证过的 Windows 勒索软件原始二进制；CC-BY-4.0，无 Key |
| **3** | **Kaggle PE Malware Dataset** | 126.3 GB；Kaggle 账号 | 按恶意占 40–60% 估算 80,000–120,000 → **60,000–100,000** | 量最大、CC0；但体积大、标签来源未在页面说明，必须先抽样复核 |

**一句话建议**：

- 只做一次、要最新样本 → 先 **MalwareBazaar**（每天 1,000–2,000 条，按 sha256 去重后入库）。
- 要一次性补高置信勒索软件 → 下 **VERA**（26.1 GB，15,324 条已动态验证）。
- 磁盘和时间都充裕、要最大语料量 → 再下 **Kaggle 201k**（126.3 GB，约 10 万条恶意，估算）。
- **前三项合计（1 周 MalwareBazaar + VERA 全量 + Kaggle 全量）估算可新增 7–12 万条恶意候选**；
  若只做前两项，保守估计 **1.5–2.5 万条**。以上全部是**估算**，真实新增必须以 `sha256` 对
  `data/corpus/manifest*.csv` 去重后的结果为准。

为什么不是 MalShare/Triage：MalShare 规模也大（1M+ 样本），但本轮只把它列为备选（见 §3/§4），
因为它的下载配额是 **2,000 次 API 调用/天**，而其中查询也会消耗配额；Triage 在本机被 Cloudflare
拦截，未能核实（见 §6）。

---

## 2. 已用过来源表（避免重复推荐）

### 2.1 学术 / 数据集

| 来源 | 数据集 ID / 仓库 | 已用内容 | 下载方式 |
|---|---|---|---|
| Zenodo「A malware dataset」 | record **3293593** | 10 家族 / 8,132 EXE；本轮补齐 dataset1/2/3/5/6/7，去重后 **+3,473 PE** | `tools/fetch_zenodo_dataset.py --record 3293593`（多 Range 断点续传，CC-BY-4.0） |
| Zenodo PRISM | record **20480349** | 49,204×17×26 特征矩阵 + meta CSV（恶意 19,737 / 良性 29,467）；只下派生特征，未下二进制 | `tools/fetch_external_datasets.py --dataset prism_ff`；`tools/external_prism_temporal.py`（CC-BY-4.0） |
| Zenodo NDSS 2025 概念漂移扩展 | record **15596550** | 只下 6 个月 MalwareBazaar 哈希 CSV：**8,649 个唯一恶意 SHA-256 / 256 家族**；`additional_data.tar.gz` 31.3 GB 未下完 | 直接 Range 下载；哈希解析 `tools/external_ndss_mb24.py`（CC-BY-4.0） |
| MABEL（ESORICS 2025） | GitHub **action-ai-institute/MABEL-dataset** | 只下 README/数据字典；82,000 样本特征，4.3/8.6 GB 分段未下 | Git LFS；本机实测 34 KB/s，未完成 |
| LAMDA（ICLR 2026，Android） | GitHub **iqsec-lab/lamda** | 只下 `metadata.csv.gz`（49 MB，1,008,381 行，Android）；APK 未下 | GitHub 直链；APK 在 HuggingFace（本机超时） |
| DikeDataset（存档评估） | figshare **6635642** / HF **cycloevan/DikeDataset** | **未成功**：figshare 403、HF 超时；且样本为 2018/2019 旧数据，文档明确“不推荐再下” | `docs/EXTERNAL_DATASETS.md` §9 有直链/命令，仅存档 |

### 2.2 GitHub 样本仓库（真实产出）

| 仓库 | 已用批次 / 产出 | 下载方式 |
|---|---|---|
| **ytisf/theZoo** | wave6 前已用 144 包 → 111 PE；wave7b **239 PE** | `raw.githubusercontent.com`，zip 密码 `infected`；`tools/fetch_thezoo.py`、`tools/harvest_thezoo.py` |
| **Da2dalus/The-MALWARE-Repo** | wave6 **132 恶意 PE**（130 exe + 2 dll）+ 12 脚本 | GitHub raw + 1 MiB Range；`tools/harvest_github.py` |
| **Endermanch/MalwareDatabase** | wave6：24/146 个包，仅 **2 PE**（Downloadly、Walliant） | GitHub raw；密码 `mysubsarethebest`（README 明写） |
| **cryptwareapps/Malware-Database** | wave7 **41 PE** | GitHub raw；`tools/harvest_wave7.py` |
| **mstfknn/malware-sample-library** | wave7 **28 PE** + wave7b **8 PE** | 同上 |
| **DarkTux96/MalwareSamples** | wave7 **18 PE** | 同上 |
| **CYB3RMX/MalwareAnalysis101** | wave7 **7 PE** | 同上 |
| **corepy/malwaresamples** | wave7 **3 PE** | 同上 |
| **x7peeps/MalwareSamples** | wave7 **1 PE** | 同上 |
| **wqsv/MalwareRepository** | wave7b **74 PE** | 容器批次（zip/7z 解包） |
| **TestAccount4Github/MalwareSamples** | wave7b **66 PE** | 同上 |
| **fabrimagic72/malware-samples** | wave7b **63 PE** | 同上 |
| **jstrosch/malware-samples** | wave7b **57 PE** | 同上 |
| **Pyran1/MalwareCollection** | wave7b **18 PE**；`Pyran1/MalwareDatabase` 在 V5 另用 **5 条** | 同上 |
| **kh4sh3i/Ransomware-Samples** | wave7b **9 PE** | 同上 |

> 三批口径：wave6 144 行（**132 恶意 PE** + 12 脚本 + 2 良性）、wave7 98 条恶意 PE、
> wave7b 534 条恶意 PE；**恶意 PE 合计 764 条**（wave6 的 132 + 98 + 534），均已 sha256
> 复核、与主清单零重叠。

### 2.3 用户提供 / 本机收集（非公开 URL）

| 来源 | 已用内容 | 下载方式 |
|---|---|---|
| **Live-Malware-DB 月度包**（`Samples-2026-03..10`） | **6,309 PE / 153 家族**（2026-03..10）；含分卷 zip、tar.gz、AES 嵌套 zip | 用户手动下载到 `exe/`，`tools/intake_samples.py` 识别；**工程内没有记录发布页 URL，无法核实具体下载地址** |
| `D:\LJR\20260419` / `20260712` / `D:\Downloads` | wave5/8/9：银狐链、仿冒安装器/PUA 等，wave8 **91 条**（2024=2 / 2025=28 / 2026=6） | 本机只读枚举 + 7z 解包；非网络来源 |

### 2.4 已尝试但当时不可用（不要当成“没试过”）

| 通道 | 实测结果 | 现状判断 |
|---|---|---|
| **MalwareBazaar API** | HTTP **401**（自 2024 起强制 Auth-Key；本机无 Key），没有伪造样本 | 现在注册免费 Key 即可用 → 见 §3 第 1 条 |
| **VirusShare API** | `/file` 首次 200，随后 `error code: 1010`（Cloudflare）；`/download` 403（Key 无下载权限）；限额 4 req/min | 仍未修复；不列入可下载清单 |
| **SOREL-20M S3** | 桶可列举，但下载 1.6 KB/s + read timeout；样本是 zlib 压缩 | 带宽不可行 |
| **VX-Underground / GitHub raw（部分）** | 连接重置 WinError 10054；镜像 0.03–0.2 MB/s | 未作为本轮来源 |
| **URLhaus CSV 导出** | HTTP 410 Gone（旧导出接口已下线；新接口的认证方式本轮未核实） | 不作为样本源 |
| **theZoo 之外的容器仓**（InQuest 等） | wave7 计划过，无产出；未计入已用 | 不重复推荐 |

---

## 3. 新来源表（本轮核实可用的 7 个）

> 说明：MalwareBazaar 是“此前尝试失败、现在可激活”的通道；其余 6 个是此前未接触的来源。
> “PE 占比”没有官方数字的一律写“未知/估算”，不编造。

| 来源 | URL | 获取方式 | 规模 | 许可 / 条款 | 需要 Key | 备注 / 风险 |
|---|---|---|---|---|---|---|
| **1. MalwareBazaar** | https://bazaar.abuse.ch/ | API（POST `mb-api.abuse.ch/api/v1/`）或网页；注册免费账号拿 Auth-Key | 官方/页面未给出总量；abuse.ch 首页近期统计列出 exe 9,093 / dll 754（近期口径，非总量） | abuse.ch Terms / Fair Use；免费研究用途；不得再分发 | **是**（免费，https://auth.abuse.ch/） | zip 密码 `infected`；API 单次 `get_file_type` 最多 1,000 条；**文件下载限额 2,000/天/IP**（第三方指南口径；本机未实测）；网页对本机自动抓取返回 405，属反爬不是下线 |
| **2. MalShare** | https://malshare.com/ | 网页注册 → API Key；`/api.php?api_key=...&action=getfile&hash=...` | 1M+ 样本（第三方 SDK 描述）；免费账号 **2,000 API 调用/天** | MalShare ToS；免费注册；研究用途 | **是**（免费，https://malshare.com/register.php） | 通常是**原文件**（无密码）；也有非 PE（文档/脚本），入库前必须按 PE 头过滤；`getlist` 只给最近 24h，历史靠 `type`/`search` 或 hash |
| **3. VERA** | https://zenodo.org/records/17904705 | Zenodo 直链单文件下载（26.1 GB） | **15,324 条 VERA-Active**；记录另提到 22,957 条 VERA-Silent（是否在同一 zip 内未确认） | **CC-BY-4.0**（可再分发，需署名） | 否 | 单文件 `VERA Dataset.zip` 26,062,059,189 B，md5 `c7485378d51bc0e6f2d1aa9bf4ea2ab6`；100% Windows 勒索软件（作者声明动态验证）；体积大 |
| **4. Kaggle PE Malware Dataset** | https://www.kaggle.com/datasets/domenicobianchini/pe-malware-dataset | Kaggle 账号 + API Token；`kaggle datasets download` | **201,549 个 PE 文件**（train 161,239 / test 40,310），126,261,113,294 B ≈ 117.6 GiB | **CC0**（页面标注） | **是**（Kaggle 账号 + `kaggle.json`） | 密码约定：**无压缩密码**（下载后按 zip/目录展开）；`samples/` 下是 PE 本体，`labels.csv` 给 goodware/malware；**恶意占比未在页面给出**，按 40–60% 估算；来源/标签质量需抽样复核；下载 126 GB |
| **5. Pyran1/MalwareDatabaseUnsorted** | https://github.com/Pyran1/MalwareDatabaseUnsorted | `git clone --depth 1`（约 2.3 GB）或逐文件 raw | 仓库描述 **5,000+ 恶意样本**；API 显示约 2.3 GB | **GPL-3.0**（仓库 LICENSE）；样本来自 abuse.ch，版权/再分发责任需自担 | 否 | 密码约定：**无密码**（README 明写）；最后一次 push **2022-07-30**，样本偏旧；PE 占比未知（含玩笑/脚本可能） |
| **6. ToxicDatabase** | https://github.com/thedudefello/ToxicDatabase | `git clone` + sparse checkout（约 10.2 GB）；7z 解包 | 仓库约 10.2 GB；68 stars；按 `Ransomware/Trojan/RAT/Virus/Worm/Adware/...` 分类，样本/家族打成 7z | 仓库**无 LICENSE**；README 只有免责声明（“just another malware database”） | 否 | 7z 密码 **`infected`**（README 折叠块）；**已 archived（最后 push 2025-09-14）**；同时含 Android/Linux/macOS，必须只取 Windows 目录；样本质量/标签未知，建议只当补充池 |
| **7. BODMAS** | https://whyisyoung.github.io/BODMAS/ | 特征/元数据公开；**恶意二进制需邮件申请**（Google Drive 链接） | **57,293 恶意 + 77,142 良性**，581 家族；2019-08..2020-09 | 学术研究用；**不得再分发**；需机构邮箱/主页/用途说明 | 否（但需人工审批） | 密码约定：**无压缩密码**（Google Drive 原始二进制）；100% PE；原始二进制仅给恶意侧（良性因版权不发布）；审批周期不可控、数据偏旧；适合大批量补充而非“最新样本” |

**PE 占比汇总**：VERA 100%（作者声明）；BODMAS 100%（PE 数据集）；Kaggle 100%（页面称 Windows PE）；
MalwareBazaar 高（exe/dll 为主，但含文档/脚本）；MalShare 中高（PE32/PE32+ 常见，混合类型）；
Pyran1、ToxicDatabase **未知**。

---

## 4. 每个来源的下载步骤（用户手动执行；本轮不执行）

> 统一约定：所有下载只落到工作区 `exe/`（或 `exe/` 的子目录），**不要直接写 `data/raw`**；
> 由 `tools/intake_samples.py` 做 PE 头识别、sha256 去重后再进入语料。

### 4.1 MalwareBazaar（需免费 Key）

1. 打开 https://auth.abuse.ch/ ，用 GitHub / Google / LinkedIn 登录，进入账号页生成 **Auth-Key**。
2. PowerShell：

```powershell
$env:MB_API_KEY = "你的-Auth-Key"
cd E:\le\0Safe\my2dream
.venv\Scripts\python.exe tools\fetch_malwarebazaar.py --limit 1000 --dest exe\mb_recent
```

3. 说明：脚本用 `get_file_type&file_type=exe&limit=1000` 取最新 1,000 条，再逐条 `get_file`
   下载加密 zip；已存在同 sha256 的 zip 会跳过。想换 32/64 位或 DLL，可在脚本里把 `file_type`
   改成 `dll`（需改代码，或直接用 curl 调 API）。
4. 按第三方文档的 2,000/天/IP 下载限额，用完就停；第二天再跑同一命令即可增量补齐。
5. 入库：

```powershell
.venv\Scripts\python.exe tools\intake_samples.py --drop exe\mb_recent --label mal
```

（`intake_samples.py` 的密码表含 `infected`；解出的 PE 写 `data/raw/incoming_mal/` 并生成
`data/corpus/manifest_incoming_mal.csv`。）

### 4.2 MalShare（需免费注册）

1. 打开 https://malshare.com/register.php 注册并登录；在账号/API 页面拿 Key。
2. 先看类型/配额，再下载：

```powershell
$key = "你的-MalShare-Key"
curl.exe "https://malshare.com/api.php?api_key=$key&action=gettypes"
curl.exe "https://malshare.com/api.php?api_key=$key&action=type&type=PE32"  -o exe\malshare_pe32.txt
# 逐个 hash 下载（示例；脚本自行循环）
curl.exe "https://malshare.com/api.php?api_key=$key&action=getfile&hash=<SHA256>" -o exe\malshare\<SHA256>
```

3. 免费额度 2,000 次/天（`getlist`/`type`/`details` 也算），建议先按 `type=PE32`/`PE32+`
   取列表，再挑新 hash；不要把 2,000 次全花在详情查询上。
4. 入库：

```powershell
.venv\Scripts\python.exe tools\intake_samples.py --drop exe\malshare --label mal
```

（MalShare 给的是原文件，没有 zip 密码；`intake_samples.py` 会按 MZ+PE 头过滤。）

### 4.3 VERA（Zenodo 直链，26.1 GB）

```powershell
cd E:\le\0Safe\my2dream
curl.exe -L --retry 5 -C - -o "exe\VERA_Dataset.zip" `
  "https://zenodo.org/records/17904705/files/VERA%20Dataset.zip?download=1"
# 校验（md5 由 Zenodo 页面给出）
Get-FileHash -Algorithm MD5 "exe\VERA_Dataset.zip"   # 应为 c7485378d51bc0e6f2d1aa9bf4ea2ab6
# 解压到 exe\vera（先确认解压后占用；26 GB 压缩包通常更大）
7z x "exe\VERA_Dataset.zip" -o"exe\vera" -y
.venv\Scripts\python.exe tools\intake_samples.py --drop exe\vera --label mal
```

- 页面没有写解压密码；如果 7z 询问密码，先 `7z l` 查看是否加密，再查仓库 README/记录说明，
  **不要猜密码后强行入库**。
- 26 GB 下载 + 解压空间，建议先看 `E:` 剩余空间。
- 许可 CC-BY-4.0：可再分发但需署名；入库时建议在 manifest `source` 写
  `zenodo:17904705`。

### 4.4 Kaggle PE Malware Dataset（126.3 GB）

1. Kaggle 账号 → Account → Create New API Token，得到 `kaggle.json`，放到
   `%USERPROFILE%\.kaggle\kaggle.json`。
2. 安装/调用 CLI（项目 venv 里即可）：

```powershell
.venv\Scripts\python.exe -m pip install -U kaggle
.venv\Scripts\kaggle.exe datasets download `
  -d domenicobianchini/pe-malware-dataset -p exe\kaggle_pe --unzip
```

3. 只取恶意标签（先确认 `labels.csv` 的列名/取值）：

```powershell
# 先抽查
Get-Content exe\kaggle_pe\train\labels.csv -TotalCount 5
# 再由脚本按 label=malware 复制/硬链接到 exe\kaggle_mal\，不要手工全选
.venv\Scripts\python.exe tools\intake_samples.py --drop exe\kaggle_mal --label mal
```

4. 注意：126 GB 下载 + 解压后可能 130 GB 以上；CC0 允许再分发，但**标签来源和样本年代未说明**，
   建议先随机抽 200 条做 PE 头/签名/引擎一致性检查，再决定是否全量入库。

### 4.5 Pyran1/MalwareDatabaseUnsorted（2.3 GB，无密码）

```powershell
cd E:\le\0Safe\my2dream
git clone --depth 1 https://github.com/Pyran1/MalwareDatabaseUnsorted.git exe\pyran1_unsorted
.venv\Scripts\python.exe tools\intake_samples.py --drop exe\pyran1_unsorted --label mal
```

- README 明写无密码；若个别文件是 7z/zip，`intake_samples.py` 会按内容识别。
- 2022 年的仓库，去重后新增可能明显低于 5,000；不要按 5,000 预估。

### 4.6 ToxicDatabase（约 10.2 GB，7z 密码 `infected`）

```powershell
cd E:\le\0Safe\my2dream
git clone --depth 1 --filter=blob:none --sparse https://github.com/thedudefello/ToxicDatabase.git exe\toxic
cd exe\toxic
git sparse-checkout set Ransomware Trojan RAT Virus Worm Adware RogueAV
cd E:\le\0Safe\my2dream
# 逐个 7z 解包（示例；只解 Windows 相关目录，跳过 Android/Linux/MacOS）
Get-ChildItem "exe\toxic\Ransomware" -Filter *.7z | ForEach-Object {
  7z x $_.FullName -o"exe\toxic_unpacked" -pinfected -y
}
.venv\Scripts\python.exe tools\intake_samples.py --drop exe\toxic_unpacked --label mal
```

- 仓库已 archived，样本不再更新；README 有免责声明，**无 LICENSE**，只建议本机研究用。
- 部分 7z 可能是分卷（`.001`），按 README FAQ：先下同目录全部分卷，再对 `.001` 解压。

### 4.7 BODMAS（57,293 恶意 PE，邮件申请）

1. 读 https://whyisyoung.github.io/BODMAS/ 的申请条件。
2. 用**机构邮箱**发信给 `pirouz.naghavi@gmail.com`，CC `gangw@illinois.edu`；正文包含：
   Gmail 地址（用于加 Google Drive 权限）、机构主页、数据用途简述；工业界需公司邮箱 + 正式信头
   的说明信。
3. 获批后用 Google Drive 链接下载恶意二进制；**良性样本不发布**，不要按 134,435 条估算。
4. 入库同样先落 `exe/bodmas/`，再跑 `intake_samples.py --drop exe\bodmas --label mal`。

---

## 5. 去重与入库提醒（务必遵守）

1. **按 sha256 去重，不按文件名/家族名。** 现有全部清单是 `data/corpus/manifest*.csv`；
   `intake_samples.py` 会读全部 manifest，命中即跳过。新来源之间也要去重（同一批内、跨批）。
2. **统一走 `exe/` → `tools/intake_samples.py`**：
   - 支持普通 PE、zip/7z/rar、分卷 zip（`.part01`/`.001`）、AES 嵌套 zip（Live-Malware 风格）、
     密码 `infected`/`malware`/`virus`/`thezoo`；
   - 只把通过 MZ + `e_lfanew` + `PE\0\0` 校验的条目写 `data/raw/incoming_mal/`；
   - 结果写 `data/corpus/manifest_incoming_mal.csv` 与 `data/reports/intake_*.json`；
   - 白样本用 `--label ben`，不要用 `--label mal` 混入。
3. **已有采集器能复用的**：
   - zip 数据集：`tools/harvest_dataset_zips.py --zips <zip>`（逐条目 PE 过滤 + 全库 sha256 去重）；
   - GitHub 老仓库：`tools/harvest_github.py` / `tools/harvest_wave7.py`（硬编码了旧仓库表，
     新仓库建议直接用 `intake_samples.py`，不要改脚本去猜 URL）；
   - Zenodo 大文件续传：`tools/fetch_zenodo_dataset.py` 的 Range/`.parts` 逻辑可参考。
4. **不要直接放进 `data/raw`**：`data/raw` 是已入库语料的最终位置；未验证的下载一律先放 `exe/`。
   更不要把样本复制进 `data/corpus/` 或提交到 git。
5. **未验证的样本不要执行**。本工程只做静态解析；下载后不要双击、不要 `cmd /c start`、
   不要用 `regsvr32`/`rundll32` 加载。建议在无网络隔离虚拟机里做只读存放。
6. **标签复核**：MalwareBazaar 的家族名来自社区/引擎，Kaggle 的 `labels.csv` 来源未说明，
   Toxic/Pyran1 是社区整理；入库后先抽 100–200 条核对 PE 合法性、签名、家族与引擎分数，
   再把它们并入训练集。不要把“来源标注”直接当成团队判决。
7. **许可再分发**：VERA 是 CC-BY-4.0，Kaggle 是 CC0，但 MalwareBazaar/MalShare/BODMAS 的条款
   都限制再分发；无论哪种，**样本只留在本机工作区，不上传、不提交、不外发**。
8. **磁盘预算**：VERA 26.1 GB、Kaggle 126.3 GB、Toxic ~10.2 GB、Pyran1 ~2.3 GB；
   下载前先看 `E:` 剩余空间与解压后体积。

---

## 6. 我没能核实 / 不可用的候选（不编造）

| 候选 | URL | 结论 | 原因 |
|---|---|---|---|
| **Triage 公开样本** | https://tria.ge/ | **未核实** | 本机 `web_fetch` 被 Cloudflare 403；只有搜索结果提到账号页/API token，**未能独立打开页面核实**公开样本的下载权限。需要用户用浏览器登录后自行确认 |
| **Hybrid Analysis** | https://hybrid-analysis.com/ | **未核实/门槛高** | 首页可开，但下载样本需 **Vetting 审核** + API Key；没有账号无法证实实际下载路径 |
| **PEVuln** | https://github.com/nross12/PEVuln ；https://zenodo.org/records/17721798 | **暂不可用** | 仓库 README 称 45k 样本（684 漏洞恶意 + 35,241 非漏洞恶意 + 1,425/7,905 良性）、用 Git LFS；但 Zenodo 只发布 3.3 MB 软件包，GitHub 仓库仅约 35 MB，**未找到样本本体/密码包**。不要把 45k 当成可下载量 |
| **Avast-CTU Public CAPE Dataset** | https://github.com/avast/avast-ctu-cape-dataset | **可能无二进制** | 仓库页本轮未打开；论文摘要称发布的是 48,976 个样本的 **CAPEv2 JSON 报告**，不是 PE 本体；故不计入 |
| **AU-PEMal-2025** | https://zenodo.org/records/16924564 | **不可用（无二进制）** | 只发布 `AU-PEMal-2025-V1.csv`（7.0 MB）+ `V2.csv`（5.3 MB）特征表；描述里的 15,500 恶意/良性样本**没有随数据集发布** |
| **Windows PE Malware Dataset（Zenodo 15038698）** | https://zenodo.org/records/15038698 | **不可用（无二进制）** | 只有 `1000_malware_sample_malicious.csv` + `1000_whitelist_sample_benign.csv`（共 4.5 MB 特征/属性），不是 1,000 个 EXE |
| **WinMET** | https://zenodo.org/records/16414116 | **不可用（无二进制）** | 5 卷 7z 共 31,844 条 **CAPE 执行轨迹 JSON**（解压 ~750 GB），不是 PE |
| **CFG of Cryptojacking** | https://zenodo.org/records/20053301 | **不可用（无二进制）** | 1.3 GB 的 Control-Flow-Graph 数据，不是样本本体 |
| **MalTree / PROV-PE 等 2026 新集** | https://zenodo.org/records/20261117 ；https://zenodo.org/records/23157392 | **不可用（特征/嵌入）** | MalTree 只有 embeddings，明文说明“Raw samples are not distributed”；PROV-PE 只有特征/provenance，README 明说“Original PE binaries ... are not part of this release”（后者仅来自搜索结果，未单独打开记录页） |
| **figshare「Training Files」14,000 Win32 malware** | https://figshare.com/articles/dataset/Training_Files/29107697/1 | **未核实** | 本机访问 figshare 返回 403（出口拦截，与 `EXTERNAL_DATASETS.md` 记录一致）；搜索摘要称 14,000 个带标签 Win32 恶意样本（从 19,600 中筛出），但**我没能打开页面确认文件列表/密码/条款**，故不计入清单 |
| **Das Malwerk** | https://dasmalwerk.eu/ | **不可用** | 域名已易主为无关的德国手工艺网站，不再提供恶意样本；**不要按旧资料去下载** |
| **Live-Malware-DB 发布页** | 未记录 | **无法核实** | 工程文档/工具只记录了本地 `Samples-2026-*.partNN` 的使用方式，没有保存发布仓库/Release URL；用户后续补 2026-02 时曾遇到 part01 损坏（sha256 与 asset digest 不符），说明下载页可能是 GitHub Release，但**无凭据不写具体 URL** |
| **The DFIR Report / Malware-Traffic-Analysis** | https://thedfirreport.com/ ；https://www.malware-traffic-analysis.net/ | **不是样本源** | 2026 年页面可访问，但 MTA 只给 pcap（zip 密码在 about 页），DFIR 是叙事报告；**本轮未能确认二者提供可批量抓取的样本哈希清单**，故未计入来源数 |

---

## 7. 本轮核验记录（可复查）

- `https://auth.abuse.ch/` → HTTP 200（免费账号入口；GitHub/Google/LinkedIn 登录）。
- `https://abuse.ch/` → HTTP 200（MalwareBazaar 官方入口与近期文件类型统计）。
- `https://bazaar.abuse.ch/` → 本机 HTTP **405**（Varnish 反爬）；不是 404，不能据此判断下线。
- `https://malshare.com/`、`/doc.php`、`/register.php` → HTTP 200。
- `https://zenodo.org/records/17904705` → HTTP 200；文件 26,062,059,189 B；CC-BY-4.0。
- `https://www.kaggle.com/datasets/domenicobianchini/pe-malware-dataset` → HTTP 200；
  Kaggle API 元数据：201,549 样本，126,261,113,294 B，CC0，lastUpdated 2026-07-24。
- `https://github.com/Pyran1/MalwareDatabaseUnsorted`（API）→ 200；size 2,312,808 KB；GPL-3.0；
  pushed 2022-07-30；README 明确“无密码”。
- `https://github.com/thedudefello/ToxicDatabase`（API）→ 200；size 10,245,450 KB；archived；
  pushed 2025-09-14；README 密码 `infected`；无 LICENSE。
- `https://whyisyoung.github.io/BODMAS/` → HTTP 200；57,293 恶意 / 77,142 良性；恶意二进制
  邮件申请。
- 不可用项均来自 Zenodo API/页面或搜索结果的明确文件清单（见 §6），未用估算数字冒充真实规模。

**下一步（不在本轮执行）**：由用户按 §4 下载 → 放 `exe/` → `intake_samples.py`
→ 对新增条目做 sha256 去重/PE 校验/抽样复核 → 再决定是否并入训练与评测。

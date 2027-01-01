# SAMPLES8 — wave8 最近样本采集报告（2025-2026 时间对照）

生成时间：2026-11-20（UTC+8）
脚本：`tools/harvest_wave8.py`（可复现；`--scan` / `--verify` / `--classify-only`）
清单：`data/corpus/manifest_wave8_mal.csv`、`data/corpus/manifest_wave8_benign.csv`
报告：`data/reports/wave8_harvest.json`、`data/reports/wave8_verify.json`、`data/reports/wave8_analysis.jsonl`

## 1. 结果总览

| 指标 | 值 |
|---|---|
| 新恶意/PUA 样本 | **91** |
| 恶意清单唯一 sha256 | 91（内部去重后） |
| 恶意按签名状态 | unsigned 55 / mismatch 22 / unparsable 14（**auth=ok 为 0**） |
| 恶意按年份（核心要求） | **2024=2、2025=28、2026=6** |
| 恶意家族数 | 24（主要：Sogou、WPS、Chrome、LetsVPN、DingTalk、Huorong、Generic） |
| 新良性官方安装包 | **10**（auth=ok + 大厂签名 + 官方安装器路径） |
| 良性厂商 | Microsoft 2、Kingsoft 1、CPUID 1、Tencent 1、Other(已在 data 内注明) 5 |
| 与现有 12 个 manifest（28,985 条）重叠 | **0** |
| 与 lead 的 `manifest_wave8_heldout.csv`（27 条）重叠 | 24（heldout 由 lead 从同一候选池切出；V10 训练集已排除 heldout：heldout∩V10=0。若 wave8_mal 未来用于训练，建议先剔除这 24 条） |
| 与 lead 的 V10 语料重叠 | 39（V10 已吸收的同源样本，属预期） |
| 引擎评分 | 9 条有 engine 结果（均 malicious，score 0.76–1.0），其余因时间盒 `engine=skipped_timebox` |

## 2. 来源（全部本机真实文件，只读）

| 来源 | 说明 |
|---|---|
| `D:\LJR\20260419` | 银狐系仿冒安装器活动集：ChoneSetup_*/Chorme_*/ChromeSetup*/sougou*/WPS*/dingtalk*/letsvpn*/kuailian*/VVPS/SG.Setup*/fake google/谷歌浏览器_Installer_Setup_HH 等目录；以及 360c0mpkill、样本相关目录 |
| `D:\LJR\20260419\*.zip` | 同目录未解压的安装器归档（≤300MB 条目，按 (文件名,大小) 与已解压文件预去重后取新样本） |
| `D:\LJR\20260712\Programs.zip` | 官方安装器 + 少量仿冒 Chrome 安装器 |
| `D:\Downloads` | `压缩文件\10.29KLcqievnrutnueg`、`lesklvpn-kltest`、`dingtaik_setup`、`winx64-Letsvvpnkauliian` 等活动目录 |
| 现有清单 | `data/corpus/manifest*.csv` 全部 sha256（28,985）用于零重叠过滤 |

`data/reports/_recon_ljr.json` 的 recon 结论（D:\LJR\20260419 下 443 个不在清单的 MZ）与本轮枚举一致；本轮进一步加入 zip 内条目与 D:\Downloads，去重后实际分析 436 个候选。

## 3. 分类依据（证据写进 manifest 的 `source` 字段，分号分隔）

恶意判据（同时满足）：
1. Authenticode 为 `unsigned` / `mismatch` / `unparsable`（**auth=ok 一律不进恶意**，即使有仿冒路径或引擎分数）；
2. 至少一条强证据：路径命中仿冒品牌/活动关键词（Chrome/WPS/搜狗/钉钉/LetsVPN/快连/VVPS/SG.Setup/火绒/样本 bait 等）、内嵌 PE（>1 个嵌套 MZ+PE 头）、PEiD 壳名（UPX/Armadillo/…）。

良性判据（同时满足）：`auth=ok` + 签名主体命中可信大厂白名单（Microsoft/Google/Tencent/Kingsoft/Sogou/Xunlei/Huorong/CPUID/VMware/Moonshot 等）+ 路径为官方安装器/官方应用（`Programs`、`Programs.zip`、`Downloads\程序`、`AppData\Local`），第三方捆绑包里的系统 DLL 不收。

`source` 示例：
`pathkw=PUA.FakeInstaller.Chrome.2026;auth=unsigned;signer=;embedded=2@328816;engine=skipped_timebox;year=2026;src=dingtalk_x64\dingtalk_x64.exe`

### 被排除的 auth=ok 9 条（重要）

| sha256 前 12 | 签名主体 | 排除原因 |
|---|---|---|
| 5131aabf08f5 | CN=Lbh-ssy-CA v1.01 | `signed_ok_official_or_insufficient`（仿冒钉钉但签名 ok，有争议，宁少勿错） |
| 861032eba9f8 | Beijing Qihu Technology（360 工具） | `signed_ok_official_or_insufficient` |
| beb0c161be6c | Beijing Qihu Technology（360 工具） | 同上 |
| 0b3bbc7e664d | LetsGo Network（LetsVPN 官方） | 同上 |
| 543071f11ac6 | LetsGo Network（LetsVPN 官方） | 同上 |
| de6ca2c8acd2 | Beijing Duyou（LetsVPN 官方组件 kernel_o.dll） | 同上 |
| d9f5dc33e27c | Beijing Duyou（LetsVPN 官方组件 kernel.dll） | 同上 |
| 42d363c0ac63 | Beijing Duyou（LetsVPN 官方组件 libcef.dll） | 同上 |
| ecfbe44eedee | Internet Widgits Pty Ltd | 同上 |

全部 `auth=ok` 样本已写入 `data/reports/wave8_harvest.json` 的 `excluded_signed_ok`，未进入恶意清单。

其他排除：`insufficient_evidence` 125（仿冒路径但无签名/静态强证据）、`already_in_known_manifests` 79（与本机既有 28,985 条重复）、`trusted_signer_noninstaller` 42、`hard_normal_dir` 35（Mass.WinUI/火绒组件/Python 嵌入包/010Editor/WiFi 破解工具等正常软件目录）、`trusted_signer_official` 10（已作为良性对照或已并入 V10）、`trusted_signer_nonofficial` 5。

## 4. 家族与年份分布

| 家族 | 数量 |
|---|---|
| PUA.FakeInstaller.Sogou.2025 / .2020 / .2011 / .2010 等 | 25 |
| PUA.FakeInstaller.WPS.2025 / .2020 / .2011 等 | 15 |
| PUA.FakeInstaller.Chrome(.2025/.2026/.2010/.2011) | 15 |
| PUA.FakeInstaller.LetsVPN(.2025/.2026/.2022/.2010) | 10 |
| PUA.FakeInstaller.DingTalk.2009 | 1 |
| PUA.FakeInstaller.Huorong(.2014) | 2 |
| PUA.FakeInstaller.Generic（带 PE 年份后缀） | 23 |

PE TimeDateStamp 年份：2025=28、2026=6、2024=2、2020=10、2010=10、2011=6、2022=4、2021=2、2014=2、2019=2、2009=1、2018=1、2023=1、2016=1、无时间戳=15（.NET/自解压安装器）。

2024 覆盖说明：显式保留 2 条 2024 编译/投放样本（含 `Sougюu-x643-pc.exe`，unsigned + 5 个内嵌 PE + 西里尔字母仿冒搜狗路径）。

## 5. 良性对照（10 条）

- Microsoft：VC_redist.x64.exe(2024)、vcredist_x64.exe；
- Kingsoft WPS：WPS_Setup_25225.exe（286MB，授权安装器）；
- Tencent：QClaw-Setup（腾讯官方安装器）；
- CPUID：cpu-z_2.19-cn.exe(2024)；
- 其余为已签名的官方安装器/组件（`vendor` 写在 source 末尾）。
- **2025 年良性为 0**：时间盒内未在 `Programs.zip`/`Programs` 中找到满足「签名 ok + 大厂 + 官方安装器」的 2025 年新包；建议最近良性继续由 `data/corpus/manifest_wave7_benign.csv`（5,605 条，2025=1,199 / 2026=2,357）覆盖，避免「新=恶意」偏置。
- 2024/2026 良性各有覆盖（2024=2、2026=1、2020=4、2019=1、2018=1、2014=1）。

## 6. 产出与复制策略

- 恶意清单：`data/corpus/manifest_wave8_mal.csv`（列：sha256,label,size,family,kind,locator,timestamp,source；可被 `dreamav.data.corpus.load_manifest` 读取）
- 良性清单：`data/corpus/manifest_wave8_benign.csv`
- 样本副本：≤64MB 的复制到 `data/raw/wave8_mal/<family>/<sha12>_<原名>` 与 `data/raw/wave8_benign/<vendor>/...`；**>64MB 的不复制，locator 直接指向原始文件或压缩包条目**（节省约 12GB 磁盘，避免重复大文件拷贝）；`kind=file|zip`。
- `data/reports/wave8_analysis.jsonl` 保留 436 个候选的逐条分析缓存（可复现、断点续传）。

## 7. 验收（真跑）

`python tools/harvest_wave8.py --verify`（结果 `data/reports/wave8_verify.json`）：
- 恶意 91 条 / 良性 10 条，`sha256_mismatch=0`，唯一性 100%；
- 与原始 12 个 manifest（28,985 条）重叠 = **0**；与 heldout 重叠 24、与 V10 重叠 39（同源/协同产物，已在上面说明）；
- 年份（PE TimeDateStamp）：2024=2 / 2025=28 / 2026=6（恶意），良性 2024=2 / 2026=1；
- 数据来自 `data/reports/wave8_analysis.jsonl`（436 个候选的逐条分析缓存）。

注：`wave8_mal` 当前为 91 条；lead 在 19:08 看到的 81 条是同一候选池在「排除已被 V10 吸收的 10 条」口径下的快照，V10 语料已按其自身口径构建，不受本清单后续 10 条影响。

## 8. 局限与合规

- 全程**只读**源文件，**绝不执行**任何样本；仅做 sha256、PE 头、PEiD、Authenticode、内嵌 PE 搜索与静态引擎扫描。
- 引擎时间盒：仅 9 条在截止前完成引擎评分，其余标记 `engine=skipped_timebox`，判定依赖静态证据；未把无证据的正常工具标恶意。
- zip 内 >40MB 大条目在时间盒内未逐个解压分析，仅使用本机已解压的同名文件；`D:\LJR\20260712\Programs.zip` 中 >40MB 的合法安装器只用于良性筛选，未穷尽。
- 本目录样本仅用于本机恶意软件检测研究，**不对外分发、不重分发**；遵守项目原有「恶意样本仅压缩/隔离保存」纪律。

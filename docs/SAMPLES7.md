# SAMPLES7：wave7 恶意 PE 采集报告

日期：2026-11-15（Asia/Shanghai）　执行：采集团队成员 harvest7　任务：task-22

## 1. 结论（先说数量）

| 指标 | 目标 | 实际 |
|---|---|---|
| 新增恶意 PE（去重后） | ≥300 | **98** |
| 家族数 | — | 23 |
| 与 `manifest.csv` sha256 重叠 | 0 | **0** |
| 与 `manifest_wave6.csv` sha256 重叠 | 0 | **0** |
| wave7 内部 sha256 重复 | 0 | **0** |
| PE 合法性 / sha 复核失败 | — | **98/98 合法，0 失败** |

产出：`data/corpus/manifest_wave7_mal.csv`（98 行，34.47 MiB）、样本落盘 `data/raw/wave7/<family>/<sha12>_<name>`。
**未达 300，缺口 202，原因见 §7，不虚构。** 所有 98 条均为真实 PE（exe 85 / dll 13），仅静态解析，未执行。

## 2. 来源分布（全部为公开研究仓库的原始二进制）

| 来源仓库 | 入库 | 去重丢弃 | 说明 |
|---|---|---|---|
| `cryptwareapps/Malware-Database` | 41 | 18（Da2dalus 镜像同 sha） | 与 Da2dalus 目录结构镜像，按「同名+同大小+sha」去重 |
| `mstfknn/malware-sample-library` | 28 | 1 | Carbanak、APT28、Gozi、Turla、Stuxnet 等 APT 样本 |
| `DarkTux96/MalwareSamples` | 18 | 32（仓库内 33 份同文件副本） | 玩笑/破坏型样本 |
| `CYB3RMX/MalwareAnalysis101` | 7 | 0 | 挖矿、DLL 劫持等 |
| `corepy/malwaresamples` | 3 | 0 | 野外样本 |
| `x7peeps/MalwareSamples` | 1 | 0 | Worm |
| **合计** | **98** | **52** | 另外 4 个非 PE（见 §6） |

查找路径：GitHub 仓库搜索 API（未认证，`search/repositories`）+ `git/trees?recursive=1` 一次拉全树后本地筛 PE。树缓存 17 个仓库在 `data/raw/wave7/_meta/trees/`。

## 3. 家族与类型

23 个家族（按「仓库标签.路径类别」保守命名，同一家族多条目一致）：

`Cryptware.Ransomware` 13、`Cryptware.Other` 12、`Mstfknn.Carbanak` 12、`DarkTux96.EXE_With_Icons` 10、`Cryptware.Rogues` 7、`CYB3RMX.Windows` 7、`Mstfknn.APT28_FancyBear` 5、`Mstfknn.GoziGroup` 5、`Cryptware.Builders` 3、`DarkTux96.root` 3、`DarkTux96.Game_Malware` 3、`Corepy.root` 3、`Cryptware.Wipers` 2、`Mstfknn.DPRK` 2、`Mstfknn.GandCrab` 2、`DarkTux96.SkrillexMalware` 2、`Cryptware.Stealer` 1、`Mstfknn.Turla` 1、`Cryptware.Net_Worm` 1、`Cryptware.RAT` 1、`Mstfknn.Coinminers` 1、`Cryptware.Trojan` 1、`X7peeps.Worm` 1。

kind：`exe` 85 / `dll` 13。体积：最小 3,584 B，中位数 149,248 B，最大 4,242,432 B（单文件上限 6 MiB）。

> `cryptwareapps` 的 `Malware/Rogues`（流氓杀软）与 Da2dalus `rogues` 同属 PUA 类，但 wave6 已把 Da2dalus.rogues 计入恶意，故本波命名口径保持一致；`DarkTux96` 的 Game/Destroyer 属玩笑破坏型，归入恶意（与 Da2dalus.Joke 不同：后者是纯玩笑，已显式排除，见 §6）。

## 4. PE 编译时间分布（TimeDateStamp，UTC）

`1992`×8（DOS 时代 MZ 内嵌 PE，时间戳异常偏早）、`2004`×1、`2007`×2、`2008`×3、`2009`×5、`2010`×2、`2011`×3、`2012`×2、`2013`×1、`2014`×4、`2015`×3、`2016`×9、`2017`×11、`2018`×9、`2020`×2、`2021`×9、`2022`×3、`2023`×2、`2024`×1；**无有效时间戳 18**（TimeDateStamp=0 或超出 1980–2036 视为伪造）。

- 2023 年及以后仅 **3** 条，2025–2026 = 0。**这批样本不适合单独做「近年恶意 PE」评测**，只能作为训练/补充的黑样本，且需注意时间漂移。
- `1992` 的 8 条时间戳为伪造/继承值，勿作为年代标签。

## 5. 验收自检（真实执行，`verify` 模式原文）

```text
[verify] manifest 行数 98
[verify] load_manifest 读取 98 条
[verify] PE 合法: 98/98；sha 复核失败 0，size 不符 0
[verify] 内部重复 sha 0；与 manifest.csv 重叠 0；与 wave6 重叠 0
[verify] kind: {'dll': 13, 'exe': 85}
[verify] 家族 23 个
[verify] 来源: {'cryptwareapps/Malware-Database@main': 41, 'mstfknn/malware-sample-library@master': 28,
  'DarkTux96/MalwareSamples@main': 18, 'CYB3RMX/MalwareAnalysis101@master': 7,
  'corepy/malwaresamples@main': 3, 'x7peeps/MalwareSamples@master': 1}
[verify] 结论: PASS
```

## 6. 失败 / 剔除清单（完整）

下载失败 **0**（重试 3 次，1 MiB 闭区间 Range，断点续传）；未下载完成因时间预算主动停止（见 §7）。

非 PE（下载后文件头判定，已删除缓存、不入库）4 个，全是 Da2dalus 的 DOS/MZ 程序：
`Virus/MadMan.exe`、`Virus/Walker.com`、`RAT/Adwind.exe`(5.6KB DOS)、`Net-Worm/CodeRed.a.exe`。

主动剔除：
- `Da2dalus/Joke/*`（21 个，玩笑程序非恶意）——与 wave6 口径一致。
- `Da2dalus` 中已入 wave6 的 130 个路径（按 source 路径跳过，不重复下载）。
- `cryptwareapps` 中与 Da2dalus 同名同大小的 150 个文件（镜像，省带宽；sha 去重后本也会丢）。
- `mikesiko/PracticalMalwareAnalysis-Labs`：仓库仅 1 个 1.0MB 自解压安装器（书配套实验包的 benign 打包器），**不能标恶意**，排除。
- `wqsv/MalwareRepository`：39 个 PE 全是 `Sources/` 源代码编译产物（obj/Debug 等），非真实野外样本，排除。
- `MalwareDatabase`（Endermanch）：树内 0 个 PE 后缀文件，包内以 DOS 病毒/假杀软页面为主；本波未重跑。
- `theZoo`：958.3MB、1455 blob、0 个直读 PE（全在加密压缩包内），本波未取。

来源侧失败/不可用：
- `RamadhanAmizudin/malware`：tree API 90s 超时（599MB 仓库），未取。
- `0xN1nja/malware`、`MalwareSamples/Windows-Malware-Samples`：404（名字不存在/已改名），未取。
- `pypi`/pip 不可用（只有 GitHub 域名通），故 `rarfile`/`cabarchive` 无法安装；本机无 `unrar`、无系统 7z，但项目内有 `tools/unpack_tools/7z/7z.exe` 可解 zip/7z（含密码），本波**未用到**（没时间做容器批次）。

## 7. 未达 300 的真实原因与下一步

在「只收真实恶意 PE + 去重 + 45 分钟」约束下，公开仓库里**直接可 RAW 下载的 PE 池本身就只有约 200 个**：
- Da2dalus 163 个 PE 后缀文件里，130 已入 wave6、21 是 Joke、4 个是 DOS 非 PE、≤6MB 可新取仅 6 个；>6MB 的 7 个（6–17MB）因带宽未取。
- cryptwareapps 255 个中 150 个是 Da2dalus 镜像。
- 其余小仓库合计约 65 个。
- 本机到 `raw.githubusercontent.com` 实测约 40–60 KB/s/连接；4 连接并行 45 分钟约 100MB 量级，而 98 条已占 34.47MB + 52 条重复/半成品下载。

要补到 300+，按性价比下一步应做（本波未完成）：
1. **容器批次**：`jstrosch/malware-samples`（1.8GB，5266 blob，样本在密码 `infected` 的 zip 内）、`theZoo`（958MB，1455 blob，同密码）、`InQuest/malware-samples`（516 blob，0 直读 PE）、`fabrimagic72/malware-samples`（109 blob，0 直读 PE）、`TestAccount4Github/MalwareSamples`（78 blob，0 直读 PE）。用 `tools/unpack_tools/7z/7z.exe` 解包后静态筛 PE——预计每个仓库几十到数百个 PE，但需要 1–2 小时下载窗口。
2. Da2dalus 剩余 7 个大文件（Zika/000/ClassicShell/Azorult/RedEye/Dharma/Annabelle，6–17MB，合计 81MB）单独排一夜。
3. 本地 `D:\LJR\20260419`（271 个压缩包 31GB，rar 无解压器）与 `D:\LJR\20260712\Programs.zip`（3.3GB）未穷尽；明确标样本的包（样本/病毒样本/风险文件等）约 12 个、PE 条目约 10 个，量小，优先级低。

## 8. 合规与安全

- **全程未执行任何样本**：只做 HTTP 下载、zip/7z 读取、`pefile` 头部解析、`sha256` 计算。
- 样本只落本地 `data/raw/wave7/`，不重分发、不上传；来源仓库均为公开研究/教育用途，各自 License 以原仓库为准。
- **未改动** `data/corpus/manifest.csv`、`data/corpus/manifest_wave6.csv`、任何训练集/模型/评测脚本。
- `manifest_wave6.csv` 仍是外部验证集；wave7 与其 sha256 重叠已强制校验为 0。wave7 仅建议作**训练补充**，不得并入 wave6 验证集。

## 9. 复现

```powershell
cd E:\le\0Safe\my2dream
$env:PYTHONPATH='.'

# 1) 拉树 + 生成计划（会命中 data/raw/wave7/_meta/trees 缓存；--dry-run 只看计划）
.venv\Scripts\python.exe tools\harvest_wave7.py plan --max-mb 6 --repos Da2dalus cryptwareapps mstfknn InQuest Pyran1

# 2) 下载 + 去重 + 落盘（断点续传；重复跑会跳过已完成路径，不覆盖 CSV）
.venv\Scripts\python.exe tools\harvest_wave7.py download --max-mb 6 --threads 4 --max-total-mb 115

# 3) 小仓库补批（DarkTux96/CYB3RMX/corepy/x7peeps）
.venv\Scripts\python.exe tools\harvest_wave7.py plan --max-mb 6 --repos DarkTux96 CYB3RMX corepy x7peeps
.venv\Scripts\python.exe tools\harvest_wave7.py download --max-mb 6 --threads 4 --max-total-mb 40

# 4) 验收（重算 sha、PE 头、与两清单重叠、家族/年份分布）
.venv\Scripts\python.exe tools\harvest_wave7.py verify
```

状态文件：`data/raw/wave7/_meta/harvest_log.jsonl`（每个文件的 ok/dup/non-pe 记录）、`failures.json`、`stats.json`。删除 `manifest_wave7_mal.csv` 后重跑 download 会从日志跳过已完成项，CSV 由日志重新生成——如需从头重来，先删 CSV 与 `harvest_log.jsonl`。

## 10. 已知限制

- 未做 AV 扫描/沙箱确认；恶意标签来自来源仓库的目录语义（Ransomware/Stealer/APT28/Carbanak 等），不代表本团队逐样本独立判定。`Cryptware.Other` 12 条语义最弱。
- 18 条无有效时间戳；8 条 1992 年时间戳为伪造值。
- 2023+ 仅 3 条，无 2025–2026 样本，年代覆盖偏旧。
- 与 wave6 的时间/家族口径不完全一致（wave6 侧重 1981–2021 的经典恶意软件，本波混入 APT 与玩笑破坏型）。

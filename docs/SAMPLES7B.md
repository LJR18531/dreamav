# wave7b 恶意 PE 容器批次（zip/7z 解包）

- 生成时间：2026-11-15 01:13（Asia/Shanghai）
- 清单：`data/corpus/manifest_wave7b_mal.csv`（534 条，label=1）
- 样本目录：`data/raw/wave7b/<family>/`，文件名 `<sha256前12>_<原始文件名>`
- 采集工具：`tools/harvest_wave7.py download --container`（复用 wave7 采集器，新增容器模式）
- 性质：**训练补充批次**；wave6 仍是外部验证集，wave7b 与 wave7 一样不进入验证集

## 1. 数量与验收

| 项目 | 值 |
| --- | --- |
| 新增 PE 样本 | **534** |
| 家族数 | 132 |
| kind 分布 | {'exe': 377, 'dll': 157} |
| 总体积 | 305.28 MiB |
| 最小/中位/最大 | 1556 / 188416 / 6983680 B |
| PE 头校验失败 | 0 |
| 内部重复 sha256 | 0 |
| 与 manifest.csv 重叠 | 0 |
| 与 manifest_wave6.csv 重叠 | 0 |
| 与 manifest_wave7_mal.csv 重叠 | 0 |

## 2. 来源分布（按仓库）

| 仓库 | 新增 PE | 处理容器（有产出/无 PE）|
| --- | ---: | ---: |
| ytisf/theZoo | 239 | 0 |
| wqsv/MalwareRepository | 74 | 0 |
| TestAccount4Github/MalwareSamples | 66 | 0 |
| fabrimagic72/malware-samples | 63 | 0 |
| jstrosch/malware-samples | 57 | 0 |
| Pyran1/MalwareCollection | 18 | 0 |
| kh4sh3i/Ransomware-Samples | 9 | 0 |
| mstfknn/malware-sample-library | 8 | 0 |
| MalwareCollection | 0 | 61 |
| malware-samples | 0 | 115 |
| malware-sample-library | 0 | 35 |
| MalwareRepository | 0 | 80 |
| Ransomware-Samples | 0 | 18 |
| The-MALWARE-Repo | 0 | 1 |
| MalwareSamples | 0 | 70 |
| theZoo | 0 | 240 |

## 3. 家族分布（Top 40）

| 家族 | 样本数 |
| --- | ---: |
| `Wqsv.Sources` | 61 |
| `TestAccount4G.root` | 32 |
| `Fabrimagic.Ransomware` | 25 |
| `TheZoo.Duqu2` | 22 |
| `TheZoo.Raccoon.Stealer.v2.sha` | 21 |
| `TheZoo.WMIGhost` | 18 |
| `Jstrosch.nanocore` | 15 |
| `TheZoo.WinX.OperationDianxun` | 14 |
| `TestAccount4G.FakePAV` | 13 |
| `TheZoo.Win32.Fareit` | 10 |
| `TheZoo.Dyre` | 10 |
| `TheZoo.njRAT-v0.6.4` | 9 |
| `Wqsv.Worm` | 8 |
| `TheZoo.All.ElectroRAT` | 8 |
| `TheZoo.Trojan.Sinowal` | 8 |
| `Pyran1Collection.Worm` | 7 |
| `Fabrimagic.Pepex` | 7 |
| `TestAccount4G.Fakepav3` | 7 |
| `TheZoo.Win32.Turla` | 6 |
| `Pyran1Collection.Trojan` | 6 |
| `Jstrosch.agenttesla` | 6 |
| `Fabrimagic.Generic_Trojan` | 6 |
| `TheZoo.Rustock` | 6 |
| `Jstrosch.azorult` | 5 |
| `TheZoo.Win32.FASTCash` | 5 |
| `TheZoo.Backdoor.MSIL.Tyupkin` | 5 |
| `TheZoo.Win32.Vobfus` | 4 |
| `TheZoo.Careto_Feb2014` | 4 |
| `Mstfknn.Flame` | 4 |
| `Jstrosch.formbook` | 4 |
| `Fabrimagic.Muldrop` | 4 |
| `Fabrimagic.Wisdomeyes` | 4 |
| `TheZoo.Win32.RedDelta` | 4 |
| `TheZoo.Win32.ZeroCleare` | 4 |
| `TheZoo.Win32Dircrypt.Trojan.Ransom.ABZ` | 4 |
| `TheZoo.PlugX` | 4 |
| `TheZoo.ZeusGameover_Feb2014` | 4 |
| `TheZoo.Win32.GreenBug` | 4 |
| `TestAccount4G.Sorting` | 4 |
| `TestAccount4G.FakePAV2` | 4 |
| …其余 92 个家族 | 430 |

## 4. 编译时间戳分布（PE TimeDateStamp，UTC）

| 年份 | 样本数 |
| --- | ---: |
| 1982 | 1 |
| 1983 | 1 |
| 1987 | 1 |
| 1988 | 2 |
| 1992 | 33 |
| 1994 | 2 |
| 1995 | 3 |
| 1997 | 1 |
| 1998 | 1 |
| 1999 | 3 |
| 2001 | 1 |
| 2002 | 8 |
| 2003 | 15 |
| 2004 | 33 |
| 2005 | 12 |
| 2006 | 26 |
| 2007 | 17 |
| 2008 | 15 |
| 2009 | 21 |
| 2010 | 20 |
| 2011 | 33 |
| 2012 | 23 |
| 2013 | 35 |
| 2014 | 33 |
| 2015 | 15 |
| 2016 | 10 |
| 2017 | 57 |
| 2018 | 13 |
| 2019 | 15 |
| 2020 | 35 |
| 2021 | 1 |
| 2022 | 25 |
| 2023 | 2 |
| 2024 | 1 |
| 2025 | 1 |
| unknown | 19 |

## 5. 失败清单（真实记录）

- 下载失败：0
- 密码全部失败（infected/mysubsarethebest/123456/空 + theZoo 同名 .pass）：4 个容器（跨批次重复记录已去重）
  - `AntiVirusStudio2010.zip`
  - `malware/Binaries/Dropper.Taleret/Dropper.Taleret.zip`
  - `malware/Binaries/SpyEye/SpyEye.zip`
  - `malware/Binaries/Trojan.Tapaoux/Trojan.Tapaoux.zip`

## 6. 方法与合规

- **绝不执行样本**：全程只做 HTTP 下载、7z 解包、`MZ`/`e_lfanew`/`PE\0\0` 头校验、TimeDateStamp 字段解析（pefile fast_load）。
- 解包：`tools/unpack_tools/7z/7z.exe x -y -bd -p<pw>`；密码顺序 `infected` → `mysubsarethebest` → `123456` → 空；theZoo 额外读同目录 `.pass`。
- 护栏：单容器 ≤ 数 MB（plan 阶段按体积筛）、解包总量 ≤ 400MiB、文件数 ≤ 20000、解包超时 120s，触发即记为 `bomb-guard` 并丢弃，不进库。
- 去重：sha256 与 `manifest.csv`(21,902) + `manifest_wave6.csv` + `manifest_wave7_mal.csv` 三方零重叠，批内零重复。
- 家族名从容器路径保守推断（`<来源标签>.<目录或包名>`），不做样本内部启发式重命名。
- 仅用于本地模型训练/评测，不重分发原始样本。

## 7. 复现

```powershell
.venv\Scripts\python.exe tools\harvest_wave7.py plan     --container --replan
.venv\Scripts\python.exe tools\harvest_wave7.py download --container --threads 6 --time-budget-min 33
.venv\Scripts\python.exe tools\harvest_wave7.py verify   --container
```

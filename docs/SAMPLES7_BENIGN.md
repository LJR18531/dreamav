# SAMPLES7_BENIGN — wave7 良性样本采集报告

生成时间（UTC）：2026-11-14T17:17:25+00:00　·　用时：301.4s
脚本：`tools/harvest_wave7_benign.py`　·　清单：`data\corpus\manifest_wave7_benign.csv`

## 1. 结果

| 指标 | 值 |
|---|---|
| 新增良性样本 | **5605** |
| 清单内唯一 sha256 | 5605 |
| 与现有全部清单 sha256 重叠 | **0 个清单非零** |
| 不同厂商（CompanyName） | **98** |
| 无版本信息文件 | 4011 |
| 不同链接器/编译器版本 | **63** |
| .NET 文件 | 3266 |
| 签名有效（status=ok） | 4716（84.1%） |
| 未签名 | 617 |
| 签名不匹配/损坏 | 0 |
| 不可解析签名 | 272 |
| .msi 安装包 | 263 |
| Electron 应用文件 | 79 |
| Qt 应用文件 | 197 |
| 总字节 | 9,631,996,792（均值 1,718,465 B） |

## 2. 与现有清单重叠（验收要求 = 0）

| 清单 | 重叠数 |
|---|---|
| manifest.csv | 0 |
| manifest_wave6.csv | 0 |
| manifest_train_balanced.csv | 0 |
| manifest_unseen_benign.csv | 0 |
| manifest_benign_scripts.csv | 0 |
| manifest_extra.csv | 0 |

## 3. 形态分布

| 形态 | 数量 |
|---|---|
| app | 4041 |
| driver | 191 |
| electron | 75 |
| installer | 706 |
| msi | 263 |
| qt | 177 |
| sfx | 8 |
| system | 144 |

| kind | 数量 |
|---|---|
| dll | 4620 |
| efi | 3 |
| exe | 527 |
| msi | 263 |
| sys | 192 |

| 来源目录类别 | 数量 |
|---|---|
| appdata | 146 |
| installer | 43 |
| programdata | 700 |
| programfiles | 4356 |
| windows | 360 |

## 4. 大小分档

| 分档 | 数量 |
|---|---|
| <100KB | 3982 |
| 100KB-1MB | 1134 |
| 1MB-10MB | 364 |
| >10MB | 125 |

## 5. 多样性：厂商 top20

| CompanyName | 文件数 |
|---|---|
| Microsoft Corporation | 873 |
| Huawei Device Co., Ltd. | 142 |
| Oracle Corporation | 70 |
| Alibaba Group | 67 |
| 360.cn | 54 |
| The Qt Company Ltd. | 50 |
| Lenovo | 35 |
| Huawei Technologies Co., Ltd. | 35 |
| N/A | 24 |
| The ICU Project | 21 |
| Adobe Systems Incorporated | 15 |
| Adobe Inc. | 11 |
| Google LLC | 9 |
| 成都俊云科技有限公司 | 9 |
| The OpenSSL Project, https://www.openssl.org/ | 8 |
| Beijing Huorong Network Technology Co., Ltd. | 8 |
| Lenovo Group Ltd. | 8 |
| Igor Pavlov | 7 |
| Intel Corporation | 7 |
| Sogou.com | 5 |

## 6. 多样性：链接器 / 编译器版本 top15

| linker / compiler | 文件数 |
|---|---|
| 48.0 | 2400 |
| 11.0 | 805 |
| 14.38 | 415 |
| unknown | 270 |
| 14.16 | 261 |
| 14.0 | 165 |
| 14.29 | 105 |
| 14.44 | 100 |
| 12.10 | 92 |
| 14.36 | 91 |
| 2.45 | 66 |
| 9.0 | 63 |
| 2.44 | 61 |
| 8.0 | 60 |
| 14.50 | 58 |

## 7. 自检（真跑）

- CSV 行数：5605
- 逐条 sha256 复算一致：**通过**
- 内部重复 sha256：0
- 缺失/不可读文件：0
- 非法长度 sha256：0
- 结论：**全部通过**

## 8. 方法

- 只读扫描本地磁盘（不联网、不执行任何样本）；文件体积上限 200MB。
- 枚举 `C:\Program Files`、`C:\Program Files (x86)`、`C:\ProgramData`、`%LOCALAPPDATA%\Programs`、
  `%LOCALAPPDATA%`（深度≤2）、`%USERPROFILE%\Downloads`、`C:\Windows\System32`、
  `C:\Windows\SysWOW64`、`C:\Windows\System32\drivers`、`D:\`/`E:\`（深度≤2，找安装包）；
  跳过 WinSxS / servicing / DriverStore / Windows\Installer / 各类 Cache 与 reparse point（防 junction 环）。
- 去重三重：与 6 个既有清单的 sha256 全等 → 弃；清单内部全等 → 弃；枚举阶段 `(filename,size)` 预去重。
- 反向偏向新目录：既有清单里出现过的路径直接跳过，且按既有 `dirfreq` 排序时新目录优先。
- 每厂商上限 240 个文件、每链接器版本上限、每 source/kind/目录/应用配额，
  防止系统 DLL 洪水；配额按优先级顺序填充（msi > SFX > installer > Electron > Qt > driver > app > system）。
- 签名：`dreamav.scan.authstream.verify_authenticode_file`（status ok/unsigned/mismatch/unparsable）。
- 逐条 sha256 复算由 `--verify` 完成（默认开启）。

## 9. 注意

- 本清单**未**并入任何训练集（`manifest_train_balanced.csv` 等保持原样），由 lead 统一决定是否入训。
- 未修改 `data/models`、未修改既有清单。
- 扫描统计：`{"analyzed": 4749, "dup_existing": 1045, "accepted": 2161, "skip_vendor_cap": 452, "skip_cap": 1918, "dup_internal": 14, "skip_linker_cap": 1077, "elapsed_s": 300.7, "vendor_cap": 240}`

## 10. append 扩充轮（3444 -> 5605）与 curated 变体

第二轮 --append --boost-minority --cap-scale 6 用时 300s，新增 2161 条，最终 **5605** 条（逐条 sha256 复算通过、与 6 份清单重叠 0）。

但增量构成本身需要如实记录：2161 条里 2067 条是 .NET、2047 条 <100KB、2091 条无 CompanyName，
且集中在少量大目录（174 个应用目录）：

| 目录 | 新增数 |
|---|---|
| C:\Program Files\dotnet\sdk\10.0.100-rc.1.25451.107 | 235 |
| C:\Program Files\dotnet\packs\microsoft.netcore.app.ref | 185 |
| C:\ProgramData\Lenovo\Vantage\addins | 179 |
| C:\Program Files (x86)\Reference Assemblies\Microsoft\Framework | 113 |
| C:\Program Files\dotnet\packs\microsoft.aspnetcore.app.ref | 111 |

也就是说这一轮的边际多样性有限（厂商仅 +1，链接器 +1），主要价值是
installer 464->706、.NET 1199->3266；大量 .NET 参考程序集属于「同一厂商同质化」风险。

因此另存一份精选变体（排除 dotnet SDK/packs/shared、Reference Assemblies、Lenovo Vantage addins 四个装配场）：

- 路径：data/raw/wave7_benign/_meta/manifest_wave7_benign_curated.csv
- 3758 条，厂商 98、.NET 1453、installer 449、msi 263、driver 191、Qt 177、Electron 75、SFX 7、应用目录 1394
- 主清单 manifest_wave7_benign.csv 保持 5605 条不动，由 lead 决定训练用哪一份。

## 11. 复现命令

`
.venv\Scripts\python.exe tools/harvest_wave7_benign.py --use-cache --append --boost-minority --cap-scale 6 --target 5600 --threads 4 --time-budget 300
.venv\Scripts\python.exe tools/harvest_wave7_benign.py --reanalyze      # 只重算厂商/签名统计
.venv\Scripts\python.exe tools/harvest_wave7_benign.py --dry-run        # 仅枚举候选
`

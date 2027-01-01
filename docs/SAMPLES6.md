# Wave 6 GitHub 样本采集（task-13）

采集日期：2026-11-14　仓库：`E:\le\0Safe\my2dream`
产出：`data/corpus/manifest_wave6.csv`、`data/raw/wave6/<family>/<sha256前12位>_<原名>`、
`tools/harvest_github.py`、本文件。
所有数字均来自真实下载/静态解析，未执行任何样本，未虚构样本或时间戳。

## 1. 来源、合规与安全

| 仓库 | ref | 采集内容 | GitHub license | 采集时 stars / last push |
|---|---|---|---|---|
| Da2dalus/The-MALWARE-Repo | master | Ransomware/Stealer/Trojan/Worm/RAT 等目录的 exe/dll + 脚本 | 未声明（API license=null） | 1742 / 2023-12-24 |
| Endermanch/MalwareDatabase | master | zip/7z（README 写明密码 `mysubsarethebest`） | 未声明（API license=null） | 2962 / 2026-07-21 |
| ytisf/theZoo | master | 本次未使用（见 §7），未核验其许可 | — |

合规说明：

- 两个来源都是公开 GitHub 仓库，但**均未声明 LICENSE**；样本版权归原作者/仓库所有者。
  本目录中的样本**仅用于本机离线静态研究与评测，不重分发、不再上传、不提交回任何仓库**。
- 全程只做 HTTP 下载、容器解压（Python `zipfile` / `py7zr`）、PE 头静态解析（`pefile`）。
  未调用 `exec`/`subprocess` 执行样本，未使用 `regsvr32`、`cmd /c start`、双击或任何加载器。
- 明文样本落盘在 `data/raw/wave6/`（与 wave5 的存储约定一致）。不要在有真实数据的机器上直接
  双击；建议在隔离环境/无网络虚拟机中把该目录当只读语料。样本自身未经本任务杀毒扫描。
- GitHub 未认证 API 限额 60 次/小时：tree 走 `git/trees/<branch>?recursive=1` 一次取全，
  结果缓存在 `data/raw/wave6/_meta/*_tree.json`，脚本可离线复用。

## 2. 产出格式

`data/corpus/manifest_wave6.csv` 表头：

```
sha256,label,size,family,kind,locator,timestamp,source
```

- `label`：1=恶意，0=良性；本次没有 uncertain（没有使用 label=2）。
- `kind`：`exe`/`dll`（PE）、`script`（非 PE 脚本）、`installer`（大型良性安装包）。
  `script` 只收 Da2dalus 仓库的恶意脚本；MalwareDatabase fakescanner 包内混入的
  jquery/bootstrap/analytics 等正常网站 JS 库已在人工复核后剔除（见 §7）。
- `locator`：真实文件绝对路径（下游 `read_sample` 对非 `zip` 的 kind 直接读文件）。
- `timestamp`：PE `FILE_HEADER.TimeDateStamp` 的 UTC ISO（`YYYY-MM-DDTHH:MM:SSZ`）；
  非 PE（脚本、MSI）或时间戳越界（1980–2036 之外）留空。
- `source`：`github:<owner>/<repo>@<ref>:<path>`（压缩包条目再加 `!<entry>`），
  大型良性包为 `official:<vendor>:<url>`。
- `dreamav.data.corpus.load_manifest` 用 `csv.DictReader`，多出的 `timestamp`/`source`
  `timestamp`/`source` 列不影响读取（已实测读回 146 条）。

采集脚本：`tools/harvest_github.py`
（`malware` / `benign` / `verify` / `all` 子命令；`--dry-run`、`--limit`、
`--max-mb`、`--malwaredb-limit`、`--jobs`、`--retries`、`--timeout`、
`.part` 断点续传、统一 User-Agent、1MiB 闭区间 Range 分块下载）。
未修改 `tools/harvest_samples.py` 与 `dreamav/` 下任何源码。

## 3. 数量总览

| 项目 | 数量 |
|---|---|
| manifest 总行数 | 146（sha256 全唯一） |
| 恶意（label=1） | 144 |
| —— 恶意 PE | **132**（exe 130 + dll 2） |
| —— 恶意脚本（非 PE，单独 kind） | 12（js 3 / vbs 6 / bat 2 / hta 1） |
| 良性（label=0） | 2（均为 >100MB 已签名安装包） |
| uncertain | 0 |
| 总字节 | 510.7 MiB（恶意 77.0 MiB，良性 433.7 MiB） |
| 恶意家族数 | 13（口径见 §5） |
| 2024–2026 恶意样本 | **0** |
| 有合法 PE 时间戳的恶意样本 | 123 / 144 |
| 与 `data/corpus/manifest.csv` 的 sha256 重叠 | **0** |

目标要求“≥120 个恶意 PE”，实际 132 个；非 PE 脚本单独标 `kind=script`，不计入 PE 统计。

## 4. 时间分布（PE TimeDateStamp，UTC）

恶意样本按年份（仅列出有值年份；无值 21 条 = 12 个脚本 + 9 个 PE 时间戳为 0/越界）：

```
1981:1  1987:1  1990:1  1992:15 1998:1  1999:4  2000:6  2001:9  2002:8
2003:7  2004:4  2006:3  2007:1  2008:5  2009:1  2010:3  2011:3  2012:3
2013:4  2015:4  2016:11 2017:14 2018:3  2019:3  2020:7  2021:1
```

| 时间段 | 恶意样本数 |
|---|---|
| < 1990 | 2 |
| 1990–1999 | 21 |
| 2000–2009 | 44 |
| 2010–2019 | 48 |
| 2020–2026 | 8（最新 2021） |
| 无有效时间戳 | 21 |
| **2024–2026** | **0** |

良性安装包：WeChatSetup.exe 的 PE 编译时间为 `2015-08-05T00:46:30Z`；
Chrome Enterprise MSI 是 MSI（无 PE TimeDateStamp），留空。因此良性侧 2024–2026 也是 0。
（`verify` 的全量年份统计会把这条 2015 的良性安装器也算进去，故全量 2015=5，恶意侧 2015=4。）

结论：**两个来源的恶意样本明显偏旧**（1990s–2010s 占比最高），2024–2026 恶意样本为 0。
这不是漏采，而是来源本身的时间分布；如实记录，不用伪造时间戳充数。

## 5. 家族分布

`family` 口径：Da2dalus 用仓库一级分类（Ransomware/Email-Worm/...，仓库分类不是厂商家族名）；
MalwareDatabase 用压缩包名（每个包对应一个具名样本/工具，`modern/` 两个同为 PUP/下载器）。
共 13 个 family：

| family | 数量 |
|---|---|
| Da2dalus.Email-Worm | 39 |
| Da2dalus.Ransomware | 33 |
| Da2dalus.Trojan | 31 |
| Da2dalus.Worm | 10 |
| Da2dalus.Net-Worm | 8 |
| Da2dalus.RAT | 8 |
| Da2dalus.Virus | 6 |
| Da2dalus.Spyware | 3 |
| Da2dalus.rogues | 2 |
| Da2dalus.Banking-Malware | 1 |
| Da2dalus.Stealer | 1 |
| MalwareDB.Downloadly | 1 |
| MalwareDB.Walliant | 1 |

代表性样本（仅举例，未执行）：WannaCry/WannaCrypt0r、Petya/NotPetya、BadRabbit、
GandCrab、CryptoLocker、Locky、Cerber5、DanaBot、Lokibot、AgentTesla、Remcos、
RevengeRAT、WarzoneRAT、Sasser、Blaster、ILOVEYOU/MyDoom 等邮件蠕虫。

## 6. 大型良性安装包（>100MB，已签名）

| 样本 | 大小 | sha256 | 签名校验 |
|---|---|---|---|
| Google Chrome Enterprise 64-bit MSI | 171,634,688 B (163.7 MiB) | `ecab69b2cf541ddf70acab65bf7c7fc7f3d590dbac28c7342f441a0a7f75cba2` | `signtool verify /pa` 成功；Get-AuthenticodeSignature=Valid；签名者 `CN=Google LLC` |
| WeChatSetup.exe（腾讯官方直链） | 283,125,176 B (270.0 MiB) | `c29fc05630cfc95ef6483f6b5b52aabfe74265bb260e210e78ae437d305d8990` | `signtool verify /pa` 成功；Get-AuthenticodeSignature=Valid；签名者 `CN=Tencent Technology (Shenzhen) Company Limited` |

两者均来自官方直链，只下载未安装；Chrome 为 MSI（`kind=installer`，无 PE 时间戳），
WeChat 为 PE 安装器（`kind=installer`，TimeDateStamp=2015-08-05）。

探查但未纳入的候选（真实测得的 HTTP 状态/限速，非臆测）：

| 候选 | 结果 |
|---|---|
| VS Code latest GitHub Release | release `1.146.0` 的 `assets` 为空（官方走 update server），无安装包资产 |
| OBS Studio 33.0.1 Windows installer (186.7MB) | GitHub Release 资产存在，但本机到 objects.githubusercontent.com 约 41 KB/s，未在时限内下载 |
| PowerToys 0.102.3101 x64 (309MB) | 同上，GitHub 资产限速未取 |
| LibreOffice 25.2.5 MSI | 官方 URL 404（版本号不匹配） |
| Edge 企业版离线包 | `go.microsoft.com` 302 后 403 |
| Adobe Acrobat Reader DC | 版本化直链 404 |
| DingTalk 猜测版本直链 | 404（未找到稳定官方版本化 URL） |
| Microsoft Teams 经典安装器 | 403 |
| Slack / Discord | 404 / 502 |
| Zoom 全量安装器 (118MB) | 有 206 响应但约 30 KB/s，放弃 |

## 7. 去重、跳过与失败清单

最终清单：

- `manifest_wave6.csv` 内部 sha256 唯一（146/146）；
- 与主清单 `data/corpus/manifest.csv` 的 sha256 交集 = **0**；另外也对照了
  `manifest_extra.csv`（wave5），重复的直接丢弃；
- 逐条复核：146 个 locator 全部存在、size 一致、sha256 重算一致。

采集过程中丢弃/失败的明细（来自 `data/raw/wave6/_meta/harvest_report.json` 的 `failures` 列表；
最终重叠以 §9 的复核结果为准）：

| 类别 | 数量 | 说明 |
|---|---|---|
| 与主清单重复 | 1 | Da2dalus `Ransomware/Satana.exe`（主清单已收录同 hash） |
| 与 wave6 内已收样本重复 | 7 | MalwareDatabase 与 Da2dalus 同 hash：MEMZ、TaskILL、ColorBug、InfinityCrypt、HMBlocker、PowerPoint、Xyeta，先到先得 |
| 7z 解压失败 | 1 个包（3 次密码尝试记录） | `trojans/FakeGame2.7z`：py7zr 1.1.4 报 `Maximum cascade of filters is 4 but got 8`，属于工具不支持的 filter 链，非样本损坏 |
| zip 条目解压失败 | 2 条 | `ransomwares/Krotten.zip!Endermanch@Krotten.exe`、`trojans/Illerka.C.zip!Endermanch@Illerka.C.exe`：`compression method not supported`（deflate64 一类，zipfile 不支持）；两者在 Da2dalus 中已有等价样本 |
| 非 PE 被跳过（不计入样本） | 3 | `Net-Worm/CodeRed.a.exe`（实为 HTTP GET 文本）、`RAT/Adwind.exe`（实为 ZIP）、`Virus/MadMan.exe`（16-bit MZ，不是 PE） |
| 人工复核剔除 | 13 | MalwareDatabase fakescanner 包里的 jquery/bootstrap/analytics 等正常网站 JS 库，运行日志曾按 `kind=script` 收进，复核后从清单删除（只保留 Da2dalus 的 12 条恶意脚本）；`harvest_report.json` 已加 `post_run_cleanup` 说明 |
| 体积上限未取 | 4 | 本轮 `--max-mb 5`，跳过 EternalRocks 5.28MB、Zika 5.92MB、000 6.98MB、ClassicShell 7.15MB；默认上限 8MB 时更早还排除了 Annabelle 16.7MB、Dharma 12.1MB、RedEye 11.1MB、Azorult 10.5MB |
| MalwareDatabase 压缩包未处理 | 122 / 146 | 为本机到 raw.githubusercontent 约 40–60 KB/s 限速下的时间预算，只处理了 `modern/` + 最小 22 个包（24/146）；其中 2 个 PE（Downloadly/Walliant）入库，其余为 fakescanner 网页/JS 或重复样本；其余包保留在缓存，未虚构入库 |

其他说明：

- MalwareDatabase 的密码是仓库 README 明写的 `mysubsarethebest`（不是 theZoo 的 `infected`）。
  第一次试错阶段因此 0 入库，修正密码后重新解压，未把“密码错”当成样本损坏。
- `theZoo` 本次未取：仓库约 1.1GB、以 DOS/脚本与老样本为主，且现有 `manifest.csv`
  已包含 theZoo 语料，重叠风险高；在恶意 PE 已 132 条的情况下按需跳过（非失败）。
- 明文样本与压缩包缓存：`data/raw/wave6/_downloads/malwaredb/`（64 个 zip/7z，约 30MB）
  仅作来源缓存；`_meta/` 存 tree JSON、release JSON 与统计/探查脚本。

## 8. 复现

```powershell
cd E:\le\0Safe\my2dream

# 只看计划，不下载
.venv\Scripts\python.exe tools\harvest_github.py malware --dry-run

# 本次实际使用的恶意样本采集命令（断点续传；重跑会跳过已入库 source）
.venv\Scripts\python.exe tools\harvest_github.py malware `
    --max-mb 5 --malwaredb-limit 24 --per-archive 8 --timeout 90

# >100MB 已签名良性安装包（Chrome MSI + 微信官方安装器；signtool 校验通过才入库）
.venv\Scripts\python.exe tools\harvest_github.py benign --benign-limit 2 --timeout 120

# 验收：load_manifest + locator/sha256 复核 + 与主清单重叠 + 时间/家族统计
.venv\Scripts\python.exe tools\harvest_github.py verify

# 另一条硬性验收命令
.venv\Scripts\python.exe -c "from dreamav.data.corpus import load_manifest; s=load_manifest('data/corpus/manifest_wave6.csv'); print(len(s))"
```

说明：本机到 `raw.githubusercontent.com` 的大文件吞吐约 40–60 KB/s，且 open-ended Range
经常长时间无响应；脚本因此改为 1MiB 闭区间 `bytes=a-b` 分块下载（`_fetch_known_size`）。
默认全量（146 个 MalwareDatabase 包、8MB 上限）在慢网络下可能需要数小时；本次用
`--malwaredb-limit 24` 与 `--max-mb 5` 控制时间，取舍已写入 §7。

## 9. 验收自检（已真实执行）

```text
[verify] load_manifest 读取 146 条（510.7 MiB）
[verify] label: 恶意 144 / 良性 2
[verify] kind: {'exe': 130, 'script': 12, 'dll': 2, 'installer': 2}
[verify] 家族 13 个
[verify] 编译年份分布: 1981..2021（见 §4）
[verify] 2024-2026 样本: 0
[verify] 与 manifest.csv 重叠: 0
[verify] locator/sha256 复核失败: 0
```

## 10. 已知限制

- 恶意样本时间分布陈旧，2024–2026 = 0，不适合单独做“近年恶意 PE”评测；时间漂移分析需
  结合其他来源。
- 21 条恶意样本没有有效 PE 时间戳（12 条脚本 + 9 条 PE 时间戳为 0/越界）。
- MalwareDatabase 146 个包只处理了 24 个，其中只有 2 个 PE（modern/ 的 Downloadly、Walliant）
  入库；其余未纳入的包未用任何生成数据填充。
- 只有 2 个 >100MB 良性安装包（Chrome MSI/微信），样本类型单一（均为安装器），
  大文件误报测试的覆盖面有限。
- 明文恶意 PE 落盘，且未做 AV 扫描/沙箱确认；标签来自来源仓库，不代表本团队对每个样本的
  独立判决。

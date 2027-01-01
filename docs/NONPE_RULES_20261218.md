# 非 PE 检测规则优化（2026-12-18）

本轮在上一版“格式/脚本/压缩包按魔数”基础上，只补高精度结构信号；目标是在
非 PE 300 黑 / 1100 白回归中增加检出、保持白样本告警数不上升。

## 1. 新增/修改规则

### 1.1 OOXML 活动关系 / VBA / 嵌入 OLE（`dreamav/scan/formats.py`）

之前 `dreamav/protocol/brewtotal.py` 明确把 OOXML/JAR/APK/MSIX 排除出普通 ZIP 拆解；
OOXML 宏链又因为样本后缀是 `.gen-<hash>` 被 `looks_like_macro_container()` 跳过。
本轮新增 `_scan_ooxml_structure(data, label)`，在 `format_analyze` 对 `PK\x03\x04` 输入调用：

- 需要 `[Content_Types].xml` + 主文档（`word/document.xml`、`xl/workbook.xml`、
  `ppt/presentation.xml` 等）才按 OOXML 处理；
- 遍历 `*.rels`（≤2MB/个，总量预算 64MB），用 `ElementTree` 解析：
  - 关系类型 `vbaProject` 指向外部地址 → Suspicious 0.80；
  - 关系类型 `vbaProject` 指向包内 OLE/随机名 bin：读取目标并由
    `scan_macro_bytes()` 解码；宏恶意 → Malicious 0.90；有宏/可疑/解析器不可用但
    目标为 OLE → Suspicious 0.62–0.68；
  - `attachedTemplate`、`subDocument`、`aFChunk` 等主动关系 `TargetMode="External"`
    且目标为 HTTP(S)/UNC → Suspicious 0.78；
  - 普通外部超链接（`hyperlink`）、普通相对关系不报。
- 遍历包内 `*/embeddings/*`：
  - 只处理 OLE 魔数 `D0 CF 11 E0 A1 B1 1A E1`，用 `formats.analyze(embedded, name)`
    复用 OLE 结构检查；内嵌 PE/Equation 等 malicious → Malicious 0.90，乱码流/
    加密等 suspicious → Suspicious 0.66–0.76；
  - 正常 Word/Workbook 嵌入对象有标准流，`_scan_ole_structure()` 返回 None，不告警。
- 不执行文件、不调用 Office、不把 Office 文档当普通 ZIP 全量拆包；解压仅按需读
  关系/嵌入/VBA 条目，单成员≤32MB、总读取≤64MB、ZIP>256MB 跳过。

覆盖旧漏报：4 个 OOXML 样本（2 个 Excel 内嵌恶意 OLE；1 个 Word 随机名 VBA 工程；
1 个 Word `attachedTemplate` 指向 `http://…intention.accdb`）。

### 1.2 MSIX/PSF 脚本宿主释放链（`dreamav/scan/formats.py`）

新增 `_scan_msix_psf_structure()`：仅当 ZIP 同时包含 `AppxManifest.xml` 与 `config.json`
（PSF 打包）时，读取 `config.json` 的 `scriptPath`/`showWindow`，并对包内脚本调用
`dreamav.scan.scripts.analyze` + 结构检查。告警条件（高精度组合）：

1. 脚本含 `Start-Process`/WScript.Shell/.Run/cmd 启动；
2. 脚本出现用户可写目录（`C:\Users\Public`、AppData、ProgramData、Temp、
   `$env:TEMP` 等）下的可执行文件/脚本路径；
3. 同时满足：脚本用 `7z/7za/unzip/expand/tar` 解包（尤其 `-p<password>`）**或**
   内嵌脚本自身得分 ≥0.35。

命中返回 `kind=msix, verdict=suspicious, score=0.82`，信号
`msix_psf_script_drop / msix_psf_user_writable_exec / msix_psf_archive_extract /
msix_psf_hidden_script`。正常 PSF 维护脚本、仅隐藏窗口但只做无害操作不报。

协议路由同时补了内容嗅探缺口：`dreamav/protocol/brewtotal.py` 的
`_content_is_archive()` 现在排除 `appxmanifest.xml`，扩展名缺失的 MSIX/PSF 包改走
`_scan_blob`（触发上述格式链），并在 `_scan_path()` 的 else 分支对这类 MSIX 仍调用
`_scan_zip_script_members()` 补充扫描包内脚本成员。否则旧路由会把它当普通 ZIP 拆包，
格式链根本看不到整个包。

覆盖旧漏报：`HEUR-Trojan.PowerShell.Msips.c`：`fix.ps1` 在 `showWindow=false` 下用
`7za.exe e ... -oC:\Users\Public\Client -p...` 解包，随后 `Start-Process` 启动
`client32.exe`。

### 1.3 Linux ELF 家族行为组合 + PIE 处理（`dreamav/scan/formats.py`）

- **ET_DYN 正确区分**：原实现只处理 `ET_EXEC`，把带 `PT_INTERP` 的 PIE 可执行文件
  也当共享库跳过（Babuk 勒索样本 e_type=3 因此漏掉）。新增 `_elf_is_pie_executable()`
  检查程序头 `PT_INTERP`：仅处理 PIE 可执行文件；无解释器的 `ET_DYN` 共享库仍不碰。
- **高区分度家族字符串**（`_ELF_STRONG`）：新增 Mirai/Gafgyt 的
  `[http flood]`、`[attack] killing all ongoing attacks`、`HTTP_CONN_QUEUE_RESTART`、
  `[huawei] scanner process initiated`、`POST /ctrlt/DeviceUpgrade_1`、`$(/bin/busybox wget`、
  `WANPPPConnection`、`SNQUERY: 127.0.0.1:AAAAAA:xsvr`。
- **多条件组合**（比单词命中更抗误报）：
  - `/tmp/encoder` + `/proc/%d/exe` + `/proc/%d/stat` → Mirai 进程保护/编码器路径；
  - 勒索信含 “Your files are encrypted” + `torproject.org` + `RSA_public_encrypt`
    或 `Encrypting [%s]` → 勒索加密器（Babuk）；
  - `wget http://` + `chmod 777` + `tftp1.sh/bins.sh` + `ftpget` → Gafgyt 下载器脚本；
  - `/usr/bin/lsbexec` + `/bin/lsbexec` → Linux Agent 持久化路径组合。
- **极简节表 + HTTP 模板**：x86/x64 ET_EXEC、<128KB、节数≤10、含 `.text/.rodata`
  且无 `.dynamic/.interp/.symtab/.note/.plt/.got`，同时内嵌 HTTP/1.1 + 至少两个
  请求头/方法模板（`User-Agent:`、`Cookie:`、`POST /`、`M-SEARCH * HTTP/1.1`）并含
  `/dev/null` 或 `User-Agent:` → Suspicious 0.70（覆盖两个很小的 Mirai 变种）。
  该启发式只在极简节表条件下生效，普通动态/静态链接程序的节表远多于此。
- 非 x86 ET_EXEC 规则保持不变；边界仍包括交叉编译产物可能被判恶意，可用
  `linux_elf.enabled=false` 关闭整条链。

覆盖旧漏报：11/11 残余 ELF（Mirai×8、Gafgyt×1、Linux.Agent×1、Babuk×1）。

### 1.4 Shell 扫描/爆破工具（`dreamav/scan/scripts.py`）

新增信号 `shell_masscan_bruteforce`（权重 0.42，> `SUSPICIOUS_THRESHOLD=0.35`）：
Shell 脚本同时出现：

- `masscan` 且带 `--range/--ports/--max-rate` 或 `./masscan`；
- `brute/banner/hydra/medusa/patator/sshpass/found.ssh` 等后接行为；
- 以及 `ssh/22/banner/brute/found.ssh` 之一的上下文。

正常批量扫描脚本若无 banner/brute 后续不命中。覆盖旧漏报：`HackTool.Shell.Brute.b`。

## 2. 回归测量

测量方式：`BrewTotalEngine(config_path="packaging/config.brewtotal-scanonly.json",
deep=True)`，从真实 `.py` 文件运行（避免 Windows multiprocessing 从 stdin 启动
Enzyme worker 失败导致假回归），逐文件 `_scan_path(..., max_bytes=500MB, depth=4,
heuristics=True)` + `_build_response`；结果文件：

- 黑样本：`data/reports/source_nonpe_black_after_optim_20261218.jsonl`
- 白样本：`data/reports/source_nonpe_white_after_optim_20261218.jsonl`

### 黑样本（Bazaar 非 PE 300）

| 指标 | 旧（0.33.1 包报告） | 新（2026-12-18 源码规则） |
|---|---:|---:|
| 成功扫描 | 300/300 | 300/300 |
| 检出（Malware+Suspicious） | 272/300 = 90.67% | **289/300 = 96.33%** |
| Malware / Suspicious | 197 / 75 | **206 / 83** |
| 漏检 | 28 | **11** |
| 新增检出 / 回归 | — | **+17 / 0** |
| ELF 检出 | 168/179 = 93.85% | **179/179 = 100%** |
| 非 ELF 检出 | 104/121 = 85.95% | **110/121 = 90.91%** |

17 个新检出：11 个 ELF + 4 个 OOXML + 1 个 MSIX/PSF + 1 个 Shell 爆破脚本。
全部 17 个旧漏报在对应独立规则探针中命中（不依赖其它引擎）：
ELF 179/179、OOXML 4/4、MSIX 1/1、Shell 1/1 直接 `formats.analyze` / `scripts.analyze`
均有 finding。

### 白样本（1100 个非 PE 白样本）

| 指标 | 旧 | 新 |
|---|---:|---:|
| 成功 `SUCCESS` | 1068 | 1068 |
| `ERR_EXTRACTION` | 32 | 32 |
| Malware / Suspicious / Undetected | 3 / 20 / 1045 | **3 / 20 / 1045** |
| 告警总数 | 23/1100 = 2.09% | **23/1100 = 2.09%** |
| 真误报（剔除 20 riskbat 标签噪声 + 1 冒名 Chrome 安装器） | 2/1047 = 0.19% | **2/1047 = 0.19%** |

白样本逐样本 `(status, verdict)` **0 变化**（1100/1100 一致）：本轮 OOXML/MSIX/
ELF/Shell 规则未增加任何白样本告警。另外对 205 个白 ZIP 单独跑 `_scan_ooxml_structure`
全部无 finding。

## 3. 新增测试

`tests/test_nonpe_formats.py` 新增：

- OOXML 远程 attachedTemplate → suspicious；
- OOXML 普通外部超链接 → 不报；
- OOXML `vbaProject` 指向不可解析 OLE → suspicious；
- MSIX/PSF 解包到 Public + Start-Process 可执行文件 → suspicious；
- 正常 PSF 维护脚本 → 不报；
- 带 PT_INTERP 的 PIE + 勒索信/加密 API 字符串 → malicious；
- Shell masscan+banner+brute → 检测；
- 原有共享库 ET_DYN 不报、非 x86 ELF 恶意、剥离节表 x86 suspicious 等回归保留。

## 4. 仍漏检的 11 个黑样本（如实边界）

- Android APK/AAR/Native APK：`HEUR-Trojan-Dropper.AndroidOS.Hqwar.bk`、
  `UDS-Trojan.AndroidOS.Boogr.gsh`；
- Java JAR/字节码：`HEUR-Trojan-PSW.Java.Generic`、`HEUR-Trojan.Java.Agent.gen`；
- .NET/Windows 其它容器：`HEUR-Trojan-PSW.MSIL.Agensla.gen`（DAA 魔数）；
- WMA 媒体漏洞/钓鱼文档：`Trojan-Downloader.WMA.GetCodec.o`；
- EPS/PostScript：`HEUR-Exploit.Win32.Generic`（`%!PS-Adobe`）；
- Mach-O：`HEUR-Trojan-PSW.OSX.Amos.o`；
- PDF 钓鱼（仅图片 + 单个 Firebase ZIP URL，无 JS/OpenAction/嵌入文件）：
  `Hoax.PDF.Phish.yo`；
- 219KB 纯零前缀样本：`HEUR-Trojan-Spy.Win32.Stealer.gen`；
- 高噪声伪脚本：`HEUR-Trojan.PowerShell.Generic-51fa3f...`（仅 `=AAAA…` 和随机
  ASCII 非标准 Base64，无法形成高精度语义规则，未强行加特征）。

## 5. 误报/能力边界

- **ELF 白样本覆盖不足**：1100 白批中没有 ELF 文件（10 个 Shell、205 个 ZIP、885 个
  其它），因此新增 ELF 组合/极简节表启发式的真实良性 ELF 误报率未被本批白样本验证；
  规则使用家族特定多字符串组合与极简节表约束，但 `linux_elf.enabled=false` 可整体关闭。
- **非 x86 ELF 自动 Malicious** 是旧策略，Windows 主机上的交叉编译产物/嵌入式固件
  工具可能误报；本批黑样本中该策略帮助覆盖 Mirai/Gafgyt，但不是对所有环境的安全保证。
- **OOXML 仅覆盖结构可解析的 ZIP 条目**；加密 OOXML 为 CFB（已有 General suspicious
  策略）、损坏 ZIP、加密/混淆宏工程、外部 OLE 链接可能仍漏；单个 OOXML 超 256MB 或
  成员超 32MB 不分析。正常带宏的 Office 文档会因 VBA 宏工程被判 Suspicious，需要人工
  复核；不是所有宏都恶意。
- **MSIX/PSF** 规则只覆盖“脚本解包/释放 + 从用户可写目录启动可执行文件”一类；正常
  PSF 维护脚本可能因为 `Start-Process` 到公共目录的特定组合被误报（阈值 0.82，语义
  较窄），但未做大规模合法 PSF 库验证。
- **Shell** 仅新增 masscan+banner/brute 组合，不覆盖其它 hacktool/exploit 脚本；
  普通安全扫描脚本若出现 masscan 且调用 banner/brute 关键字可能被判 Suspicious。
- 未实际上传 BrewTotal；未在 WHQL/Driver Verifier/HVCI/重启真实环境重新验证驱动侧
  或本轮 Guard 智能判断。

## 6. 相关文件

- `dreamav/scan/formats.py`
- `dreamav/scan/scripts.py`
- `dreamav/protocol/brewtotal.py`
- `tests/test_nonpe_formats.py`
- 黑/白回归 JSONL 见第 2 节

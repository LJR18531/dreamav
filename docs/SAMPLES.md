# DreamAV 样本扩充与银狐（SilerFox）挖掘报告

> 生成：2026-11-14T20:34:08　工具：`tools/harvest_samples.py`
> 本报告只描述**静态读取**结果：没有执行任何样本。

## 1. 结论速览

- 银狐样本：**发现**（置信度 high，家族 `SilerFox.NetSupport`）
- 本次新增样本 **3319 条**（恶意 815 / 良性 2504，家族 30 个）
- 其中 3313 条已被并行工作流并入 `manifest.csv`（当前 21798 条），`manifest_extra.csv` 只写尚未合并的 **6 条增量**（恶意 6 / 良性 0）
- 枚举目标文件：829 个 / 50.54 GiB；全量文件 8974 个
- 合并后语料总量为 21804 条

## 2. 枚举（D:\LJR\20260419 与 D:\LJR\20260712）

| 扩展名 | 数量 | MiB |
|---|---:|---:|
| .7z | 7 | 203.5 |
| .bat | 9 | 0.0 |
| .dll | 433 | 352.2 |
| .exe | 79 | 7995.8 |
| .js | 15 | 4.1 |
| .msi | 15 | 1624.4 |
| .rar | 27 | 2983.8 |
| .sys | 2 | 0.1 |
| .zip | 238 | 31421.4 |

时间分布（按年）：`{'2012': 1, '2016': 7, '2020': 1, '2021': 1, '2022': 8, '2023': 2, '2024': 15, '2025': 33, '2026': 761}`

说明：20260712 只有 1 个 `Programs.zip`（3.27 GiB，35 个安装包条目）；suspicious 文件名命中 92 个，但绝大多数是正常软件名，真正的证据来自内容分析（见下节）。

## 3. 银狐（SilerFox）证据链

在两个 2026 目录中找到一条完整银狐投放链：852486.7z 内 36915.msi（伪装 7z Arch Package）→ 内嵌 VBS 用硬编码密码解 altera.7z/lnk.7z→ %ProgramData%\sysinfo 落 NetSupport 远控组件（client32.ini 指向 freegaten.com:443 / freegaten.info:443）→ Startup 快捷方式自启；另有 40 个 rllaOUvDOR 服务守护 bat 与 MSXML2.XMLHTTP 下载器 VBS（https://throbsuns2.h4puonhajw.workers.dev、https://diploma.gov.ua）。

| 环节 | 证据 |
|---|---|
| MSI_7z_NetSupport | `36915.msi`（2269184 B，sha256 `a47e3628d1e61b00…`）伪装 7z Arch Package，内嵌 VBS 解 `altera.7z`(密码 grenworls) 到 %ProgramData%\sysinfo，解 `lnk.7z`(密码 limosik) 到 Startup |
| service_watchdog | `风险文件.7z` 内 40 个随机名 bat，全部守护服务 `{'rllaOUvDOR': 40}`，进程掉线即 `sc start` |
| vbs_downloader | `2_17_8_1906_18.03.2026.vbs`（103869 B，sha256 `ef239b58b6bae303…`）MSXML2.XMLHTTP 下载器；静态重建 URL：https://throbsuns2.h4puonhajw.workers.dev, https://diploma.gov.ua |
| purchase_order_lure | `公司采购单：解压密码123.rar`（密码 123）→ `采购单_99.exe`（内部名 `no120小马`，CompanyName `vanbc`） |
| hacktool_wificrack | WiFi 密码破解工具（PyInstaller，未签名），按 HackTool/风险软件入库 |

### IOC

- C2：`['freegaten.com:443', 'freegaten.info:443']`（443）
- 下载器 URL：`['https://throbsuns2.h4puonhajw.workers.dev', 'https://diploma.gov.ua']`
- 随机服务名：`rllaOUvDOR`
- 落地路径：`%ProgramData%\sysinfo\`、`%LOCALAPPDATA%\sysinfo\`、Startup `sysinfo.lnk`
- 7z 密码：`limosik`（lnk.7z）、`grenworls`（altera.7z）

> 判定依据：MSI 自解压链 + 硬编码密码 + NetSupport 远控组件 + 境外 443 网关 + Startup 自启 + 随机名服务守护 + 财税诱饵加密 RAR，与 CNCERT/国家计算机病毒应急处理中心通报的银狐投递手法一致（加密压缩包、财税诱饵、NetSupport GATEWAY、随机服务名守护）。

### 静态证据（节区名 / 导入表 / PEiD 壳签名 / 签名）

| 样本 | 架构 | 节区 | 导入 DLL（前 6） | 壳 / 签名 |
|---|---|---|---|---|
| 56ebaf8922749b9a_sysinfo.exe | x86 | .text, .rdata, .rsrc, .reloc | PCICL32.dll, KERNEL32.dll | 未识别 / 有签名 |
| abd28aecb2d57660_PCICL32.DLL | x86/DLL | .text, .rdata, .data, .tls, .hhshare, .rsrc | SHFOLDER.dll, pcichek.dll, PCICAPI.dll, MPR.dll, COMCTL32.dll, VERSION.dll | 未识别 / 有签名 |
| 6562585009f15155_HTCTL32.DLL | x86/DLL | .text, .rdata, .data, .rsrc, .reloc | WSOCK32.dll, WINMM.dll, KERNEL32.dll, USER32.dll, ADVAPI32.dll | 未识别 / 有签名 |
| 6ffe12cdfe0a36de_TCCTL32.DLL | x86/DLL | .text, .rdata, .data, .rsrc, .reloc | WINMM.dll, KERNEL32.dll, USER32.dll, ADVAPI32.dll, OLEAUT32.dll | 未识别 / 有签名 |
| 2cc8ebea55c06981_AudioCapture.dll | x86/DLL | .text, .rdata, .data, .rsrc, .reloc | KERNEL32.dll, USER32.dll, ole32.dll | 未识别 / 有签名 |
| 2dfdc169dfc27462_pcicapi.dll | x86/DLL | .text, .rdata, .data, .rsrc, .reloc | KERNEL32.dll, USER32.dll, ADVAPI32.dll | 未识别 / 有签名 |
| 0cff893b1e7716d0_PCICHEK.DLL | x86/DLL | .text, .rdata, .data, .rsrc, .reloc | KERNEL32.dll, USER32.dll, MSVCR100.dll | 未识别 / 有签名 |
| b11380f81b0a704e_remcmdstub.exe | x86 | .text, .rdata, .data, .rsrc, .reloc | KERNEL32.dll, USER32.dll | 未识别 / 有签名 |
| 43907e54cf3d1258_ExePayload | x86 | .text, .rdata, .data, .sxdata, .rsrc, .reloc | OLEAUT32.dll, USER32.dll, ADVAPI32.dll, MSVCRT.dll, KERNEL32.dll | 未识别 / 有签名 |
| b17c3e4058aacdcc_DllPayload | x86/DLL | .text, .rdata, .data, .sxdata, .rsrc, .reloc | OLEAUT32.dll, USER32.dll, MSVCRT.dll, KERNEL32.dll | NSIS / 有签名 |
| 0645bf1c38f56ef6_采购单_99.exe | x64 | .text, .rdata, .data, .pdata, .fptable, .rsrc | KERNEL32.dll, USER32.dll, GDI32.dll, ADVAPI32.dll, SHELL32.dll, ole32.dll | NSIS / 未签名 |
| cd194966aff292c9_WifiCrackTool--3.68.exe | x64 | .text, .rdata, .data, .pdata, _RDATA, .rsrc | KERNEL32.dll, ADVAPI32.dll | PyInstaller / 未签名 |
| ee508f04e379cc34_WifiCrackTool--3.70.exe | x64 | .text, .rdata, .data, .pdata, _RDATA, .rsrc | KERNEL32.dll, ADVAPI32.dll | PyInstaller / 未签名 |
| 5ca20f6432b78882_WifiCrackTool--win10.exe | x64 | .text, .rdata, .data, .pdata, _RDATA, .rsrc | USER32.dll, KERNEL32.dll, ADVAPI32.dll | PyInstaller / 未签名 |
| 16401effb1ddeb38_WifiCrackTool-3.72.exe | x64 | .text, .rdata, .data, .pdata, _RDATA, .rsrc | KERNEL32.dll, ADVAPI32.dll | PyInstaller / 未签名 |
| 010EditorPortable.exe | x64 | .text, .rdata, .data, .pdata, _RDATA, .rsrc | KERNEL32.dll, USER32.dll | 未识别 / 有签名 |
| XunLeiWebSetup12.4.10.3940.exe | x86 | .text, .rdata, .data, .rsrc, .reloc | IPHLPAPI.DLL, KERNEL32.dll, USER32.dll, ADVAPI32.dll, SHELL32.dll, ole32.dll | 未识别 / 有签名 |

## 4. 样本扩充来源

| 来源 | 新增条数 |
|---|---:|
| salvage_truncated_dataset_zip | 760 |
| harvest_findings | 17 |
| harvest_findings_wave2 | 18 |
| harvest_findings_wave3 | 18 |
| harvest_findings_wave4 | 6 |
| benign_program_files | 2500 |

### 4.1 截断 dataset zip 抢救

`data/raw/malware/dataset1/3/5/6/7.zip` 下载不完整（缺 zip 中央目录，Python `zipfile` 直接报 `BadZipFile`）。`salvage` 子命令按本地文件头顺序解压，把可用条目重新打包成 `data/raw/silerfox/salvage_dataset*.zip`（不加密，保持标准 zip 供 `read_sample` 读取），全部按 sha256 去重、不修改原文件。

| 源包 | 扫到条目 | PE | 新增 | 家族上限/重复 |
|---|---:|---:|---:|---|
| dataset1.zip | 130 | 130 | 130 | capped 0 / dup 0 |
| dataset3.zip | 326 | 326 | 326 | capped 0 / dup 0 |
| dataset5.zip | 149 | 149 | 149 | capped 0 / dup 0 |
| dataset6.zip | 55 | 55 | 55 | capped 0 / dup 0 |
| dataset7.zip | 100 | 100 | 100 | capped 0 / dup 0 |

### 4.2 良性多样性

从 `C:\Program Files`、`C:\Program Files (x86)`、`C:\ProgramData` 按厂商分桶轮转抽样，新增 **2500** 条良性（厂商 280 个，.NET 515 条，候选池 25057）。全部与 `manifest.csv` 按 sha256 去重，不复制文件、只引用原路径。

### 4.3 第二波：D:\LJR 收集目录中的其它恶意样本（不限于银狐）

从 `样本.zip`、`病毒样本.zip`、`病毒样本，冒充语言包260103，密码infected.zip`、`Flash.zip`、`Windows Security Service.exe.zip`、`Mimikatz…zip`、`GG_DesktopSetup.zip`、`ChromeSetup.zip` 等收集包中新增 **18** 条恶意样本，PNG 隐写载荷已按 `DEADBEEFCAFEBABE + 长度` 静态提取。

| 家族 | 条数 |
|---|---:|
| Trojan.Loader.MSBuildStego | 6 |
| Trojan.Sideload.CalculatorApp | 2 |
| Trojan.Sideload.Cortana | 2 |
| Trojan.Sideload.Tencent | 2 |
| Trojan.Dropper.LanguagePack | 1 |
| Trojan.FakeAV.Go | 1 |
| Stealer.Steam | 1 |
| HackTool.Mimikatz | 1 |
| PUA.Lure.FakeMicrosoft | 1 |
| PUA.FakeChrome | 1 |

代表性证据：

- `feeddata.xml`（6282 B）：MSBuild 内联任务加载器（PNG 隐写 .NET 载荷）
- `launcher_advanceddata.vbs`（741 B）：VBS 启动器
- `persistence_installerdata.vbs`（2277 B）：VBS 持久化：复制到 %APPDATA%\Microsoft\Windows\Templates\UpdatesData + HKCU Run
- `startupdata.vbs`（327 B）：VBS 启动 WUDfgMgrData.exe
- `feed.xml`（5954 B）：MSBuild 内联任务加载器（%TEMP%\config.png）
- `startup.vbs`（255 B）：VBS 从 %TEMP% 启动 WUDfgMgr.exe
- `startup2.vbs`（320 B）：VBS 从 %LOCALAPPDATA%\Microsoft\Windows\Fonts 启动
- `config.png`（233818 B）：PNG 隐写容器（内含 .NET 程序集）
- `configdata.png`（234330 B）：PNG 隐写容器（内含 .NET 程序集）
- `样本 请勿删除.doc`（63488 B）：OLE 文档，含 themeManager.xml / e2.tlb / #OLE Automation 特征，CVE-2017-11882 公式编辑器利用文档
- `火绒日志_20260210.txt`（10430 B）：感染日志：随机名 .bat 驻留、http://103.15.217.159:7744/project1_se.exe、WinSysDrv.sys(BYOVD)、mem://
- `病毒源码_新.py`（24082 B）：Steam 令牌窃取器源码：C2 brightly.to:4551 / 202.144.192.29:4541、audit.php、HKCU Run WindowsUpdateService
- `redirect_page_62FB4AA.html`（5239 B）：HTML 跳转页（疑似钓鱼/下载跳转页面）
- `gzip_blob_6BDEFEF8.bin`（2441 B）：gzip 压缩数据（未展开，疑似配置/响应包）

- IOC（C2 / 持久化）：`['http://103.15.217.159:7744/project1_se.exe', 'https://42.193.219.195/', 'http://brightly.to:4551/aer.php', 'http://202.144.192.29:4541/aer.php', 'http://202.144.192.29:4540/aer.php', 'http://202.144.192.29/audit.php']`

### 4.4 第三波：钓鱼站点下载的冒名安装器 / PUP / 篡改签名

用户明确说明这些文件来自钓鱼站点；共新增 **18** 条（冒名 Chrome/钉钉安装器、Authenticode HashMismatch 的篡改签名二进制、Steam 假入库工具包与 AV/更新屏蔽工具）。

| 家族 | 条数 |
|---|---:|
| PUA.FakeInstaller.Chrome | 9 |
| Trojan.TamperedBinary | 2 |
| PUA.SteamFakeLibrary | 2 |
| PUA.FakeInstaller.DingTalk | 1 |
| Trojan.Masquerade.MDEServer | 1 |
| PUA.Activator | 1 |
| HackTool.ArkClient | 1 |
| PUA.AVDisabler | 1 |

- 关键证据：`ChromeSetup_1.1.exe` 签名 HashMismatch（Valve Corp 证书）+ 随机词填充的版本信息；`chromne-x64/Chrome.exe` 签名 HashMismatch（Google LLC 证书）；`ChoormeInsaller.exe` 伪造公司 `ChoormeInsaller LCC @2026`；`GW2YHem.exe` 伪造 Microsoft MDEServer；`PYArkClient.vmp.exe` 为 VMProtect 加壳、版本信息占位符 `TODO: <公司名>` 的未签名 ARK 工具。

### 4.5 第四波：继续从压缩包内捞出的样本

新增 **6** 条：ARCHPR 密码爆破、WiFi 密码查看器、冒名 Chrome 的 GPT/Gemini 浏览器安装器（壳公司签名）、PyInstaller 代码混淆器。

| 家族 | 条数 |
|---|---:|
| HackTool.ARCHPR | 2 |
| HackTool.WifiCrack | 1 |
| PUA.FakeBrowser.GPT | 1 |
| PUA.FakeBrowser.Gemini | 1 |
| HackTool.Obfuscator | 1 |

- 未入库：`Windows10Upgrade9252.exe`（微软有效签名）、`ChromeSetup.exe`（Google 有效签名）、`winsdksetup.exe`、`iDefender.exe`、`letsvpn-latest.exe` 均为有效签名软件；`Compressed.zip` 内条目为 ZipCrypto 加密（flag_bits=0x1），需要用户提供密码；`小叮当_v0.4.0.rar` 提取失败（密码/分卷）。

### 4.6 第五波：Programs.zip 全量 + 20260419 残留 + E: 盘压缩包

操作：只读枚举/解包，不执行任何样本；与 `manifest.csv` 的 sha256 零重叠；单家族上限 500。

- 新增恶意样本 **66** 条，良性 **32** 条；扫描候选 174 条，manifest 去重命中 14 条。
- 2024–2026（按 PE TimeDateStamp）：新增恶意中 8 条；年代分布：{'2020': 5, '2025': 4, '2026': 4, '2022': 4, '2021': 1, '2018': 1, '2010': 1}。
- 新增家族：

| 家族 | 条数 |
| --- | --- |
| Trojan.Script.ServiceRestart | 40 |
| benign | 32 |
| PUA.FakeInstaller.Chrome | 9 |
| PUA.FakeInstaller.WPS | 5 |
| PUA.FakeVPN.LetsVPN | 4 |
| PUA.FakeInstaller.DingTalk | 2 |
| Trojan.TamperedBinary.Chrome | 2 |
| Trojan.TamperedBinary.DingTalk | 1 |
| Trojan.Dropper.MSI | 1 |
| Trojan.VBS.Loader | 1 |
| Trojan.TamperedBinary.Generic | 1 |

- 上限/未挖完：Programs.zip 35 条全量枚举；>120MB 的大安装器只做签名核验未入库; 11 个文件超单条 200MB 上限未解
- 复现：`.venv\Scripts\python.exe tools\harvest_samples.py wave5`，汇总 `data\reports\harvest_wave5_summary.json`。
- 高价值来源与证据：
  - `风险文件.7z`：40 个随机名 BAT，轮询 PID 后反复 `sc start "rllaOUvDOR"` 重启服务（看门狗），→ `Trojan.Script.ServiceRestart`。
  - `852486.7z`：混淆 VBS（`CreateObject` + `ExpandEnvironmentStrings`）与 `36915.msi`（7z 列表含 `ExePayload`/`DllPayload`/`LnkPayload` 载荷项）→ `Trojan.VBS.Loader` / `Trojan.Dropper.MSI`。
  - Authenticode 摘要不匹配：`ChoneStup_x64tcpched.exe`、`ChoneSetup_clodjk.exe` → `Trojan.TamperedBinary.Chrome`；`dding_start-x_64.exe` → `Trojan.TamperedBinary.DingTalk`；`SG.Setupbiyi.5.16.11.5lln.exe` → `Trojan.TamperedBinary.Generic`。
  - 冒名品牌且未签名：`Chrome_Setnp.exe`、`chronmwin.msi`、`Chome-staller-win64.exe`、`GbrowserSetup.exe`、`谷歌浏览器.msi`；`WpsSetup_office.exe` 等 5 条；`letsvpn.world-2026.exe`、`letsvpn.msi` 等 4 条；`ddingstartx.zip`/`dingtalk_windows.zip` 内层 exe 与 `dingtalk_x64.exe`。
- 2024–2026（PE `TimeDateStamp`）新增恶意 **8** 条：`bf-chrome-03-12-01.exe`(2026-03-12)、`dingtalk_x64.exe`(2026-03-28)、`letsvpm-chn2026.exe`(2025-03-09)、`letsvpn.world-2026.exe`(2026-01-02)、`dding_start-x_64.exe`(2026)、`dingtalk_windows.exe`(2026)、`WpsSetup_office.exe`(2025-01-29)、`SG.Setupbiyi.5.16.11.5lln.exe`(2025-11-11)。其余恶意样本时间戳多为 2010–2022（冒名安装器常见旧/伪造时间戳）。
- E: 盘：`网址.zip`、`Sysdiag_20260807_111637.zip`、`E:\下载`、`E:\zhuomian`、`E:\wendang`、`E:\Documents`、`E:\乐子瑶` 有界扫描（深度≤3），仅 2 个压缩包（日志/文本），未发现含 PE 的包；E 盘 Program Files/SteamLibrary 等已排除目录未扫。
- 未入库但已核验：`3.7火ifenerm.exe`（109MB 未签名、火绒相关，性质存疑）、`hrkill_unsign-1.0.0.154.zip`（去签名火绒专杀，证据不足）、`zjeufh.dll`（`123.7z` 内 524MB，超单条上限未解）。
- 限制：`Programs.zip` 实际只有 35 个顶层条目（已全量枚举，解出 22 个 zip/msi/≤120MB exe，其余大安装器只验签）；11 个 >200MB 文件未解；`Compressed.zip`（ZipCrypto 密码未知）与 `小叮当_v0.4.0.rar` 仍未作为恶意证据突破。
- 良性增量 32 条来自 `D:\LJR\20260419\Mass.WinUI1.8.228.1953` 可验签 PE（CommunityToolkit/DotNetty/coreclr/DirectML 等），非恶意判定，仅为多样性补充。

## 5. 引擎自检（新增样本）

- 恶意抽样 100 条：判定 {'malicious': 97, 'clean': 2, 'suspicious': 1}，平均分 0.9619
- 良性抽样 100 条：判定 {'clean': 97, 'malicious': 1, 'suspicious': 2}，平均分 0.0339

> 该自检只说明新样本能被现有引擎正常读取/打分，不代表重训后的指标。

- 第二波新家族样本 18 条：判定 {'suspicious': 5, 'clean': 12, 'malicious': 1}，平均分 0.2112；其中判恶/可疑仅 6 条 —— 说明这些家族在现有模型盲区，正是本次扩充要补的样本。

- 第三波（冒名安装器/PUP）18 条：判定 {'clean': 9, 'suspicious': 9}，平均分 0.2627；现有引擎不把 PUP 判恶属预期，但说明需要补充 PUP/签名滥用类特征。

## 6. 判定原则与限制

- 恶意标签只给有内容证据的样本：银狐链条中的 NetSupport 组件、  Defender/UAC 篡改 + Startup 自启的诱饵样本、明确的 HackTool；  不确定的安装包（如 GPT 浏览器、双核浏览器、Mass 启动器）**没有**标恶意。
- 合法签名的 7-Zip 19.00（银狐白利用载体本体）按**良性**入库，避免把签名当恶意特征。
- 只做静态读取与解包，未执行任何样本；RAR/7z 均用本机 7z 只读解包。
- 限制：截断 zip 只能抢救到断点前的条目；`dataset1/3/5/6/7.zip` 若之后被重新下载完整，  可用 `salvage` 重跑来获得更多条目；D:\LJR 的大型安装包没有全部拆解  （另一个工作流负责 installer 拆解）；E: 盘递归搜索结果只有 `data/raw/malware` 下  这 10 个 dataset zip，没有发现额外的 dataset 包。

## 7. 复现命令

```powershell
.venv\Scripts\python.exe tools\harvest_samples.py scan
.venv\Scripts\python.exe tools\harvest_samples.py salvage --per-family 400
.venv\Scripts\python.exe tools\harvest_samples.py benign --target 2500 --per-vendor 30
.venv\Scripts\python.exe tools\harvest_samples.py findings
.venv\Scripts\python.exe tools\harvest_samples.py manifest
.venv\Scripts\python.exe tools\harvest_samples.py report
```

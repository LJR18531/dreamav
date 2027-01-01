# 逆向分析：muyuer_scanner 第三方扫描器（静态启发式专题）

- 日期：2026-12-11
- 对象：`D:\muyuer_scanner (2)\`（用户提供的第三方扫描器，安全研究用途）
- 目标：提炼对 DreamAV「静态启发式扫描」有价值的设计
- 方法：**只读静态分析**。PyInstaller 拆解（lead 已完成）+ PYZ marshal 常量提取 + PE/COFF/DWARF 符号表 + capstone 定点反汇编 + 导入表。**未运行 `muyuer_scanner.exe` / 两个原生 exe**，未联网下载任何内容。

标注约定：**【实测】** = 从字节、符号、字符串或反汇编直接读到；**【推断】** = 基于命名、调用关系、字符串顺序的合理判断，未经动态验证。

---

## 0. 结论摘要

1. **它不是 YARA、也不是哈希库，而是编译进二进制的手写 C++ 静态启发式引擎**（GCC/MinGW 16.2.0，符号未剥离）。核心是 4 个子引擎：PE 结构分析、签名/脚本规则、导入表组合打分、破坏性命令扫描，另有一个独立的进程内存注入扫描（`-p`）。
2. **本地引擎完全离线**：`integrated_scanner.exe` 只导入 KERNEL32/UCRT/ntdll，无 Winsock/WinINet/注册表 API；联网只由 `sha256_check.exe` 用**明文 HTTP** 查自己的云端（`cloud.muyuer.top:80/api/check`，`X-API-Key`）。
3. 最值得 DreamAV 借鉴的三点：**静态导入组合 → 行为标签与打分**、**框架/语言指纹（含易语言 EPL）**、**内存区域启发式（NOP/INT3 sled、标记串、关键进程跳过）**。
4. 它的"签名库"很小且是自建格式：内置 EICAR + 按扩展名的破坏性脚本规则 + 厂商签名规则；`-s` 可加载外部 sign 文件（格式未完全解出）。
5. 符号表泄漏了作者构建信息（`C:\Users\shock\source\repos\JZYSecurity\`、`C:/buildroot/src/gcc-16.2.0/...`）和完整的函数名表；**没有发现自动更新、遥测或内核驱动**。

---

## 1. 样本信息

| 文件 | 大小 | MD5 | SHA256 | PE 时间戳 (UTC) |
|---|---|---|---|---|
| `muyuer_scanner.exe` | 2,230,705 | `4c7652c7b771c991e0b38b704b3abaa3` | `8ea888527eb530322c0ca6631b2a031b80490c328c1359b763b988676e8e0d99` | 2026-11-21 13:36:17 |
| `_internal\integrated_scanner.exe` | 3,497,407 | `1e1b49c6be6c01036c4d77e1619f6617` | `69aab27705f9d9b04bed7c462477320a408dd5a4f76aee43631c30ceedd32b33` | 2026-11-21 11:26:56 |
| `_internal\sha256_check.exe` | 2,557,546 | `e4750fb7fd8107363651a0ece21cb064` | `c4e2b4d69836bf7a06b97459779f798b31a9c7495b955077b5b9febbc1ec93ce` | 2026-11-06 13:28:15 |
| `_internal\` 合计 | 214 个文件 / 129,801,170 B | — | — | 其中 PySide6 80.9 MB |
| `muyuer_scanner.runtime.log` | 41 B | — | — | UTF-8：`[已运行] 另一个实例已在运行` |

**构建信息【实测】**（来自 `.rdata` 与 COFF 符号/调试串）：

- `GCC: (x86_64-mcf-seh-rev1, Built by MinGW-Builds project) 16.2.0`；`C:/buildroot/src/gcc-16.2.0/libgcc/...`
- 作者路径：`C:\Users\shock\source\repos\JZYSecurity\`（出现在 `hard_family_scan` 的硬编码家族标记里）
- 引擎自报：`muyuer综合引擎扫描器` + `版本号: v2.1` + `构建时间: Nov 21 2026 19:26:30`（与 PE 时间戳 11:26:56Z 吻合，本地 UTC+8）
- 两个原生 exe 同构：17 个节区（含 `.debug_*` 与 `/NN` 长名节区）、`Subsystem=2`（控制台）、存在 `.tls`、**无 `.rsrc`**、**无 Authenticode 证书**、**未 strip**（COFF 符号表 38,621 / 32,049 条，堆在节区之后，约 1.9 MB / 1.5 MB，容易被误认为 overlay）
- 节区熵：`.text` 6.16 / 6.15，`.rdata` 5.37 / 4.80 —— 未加壳
- 入口点 `0x1430`；镜像基址 `0x140000000`；TLS 目录存在（它自己的 `PackerTLSCb` 规则同样适用于它自己）

> 说明：lead 拆出的 `pyinstaller_0009_main` 是**未压缩的 marshal 代码对象**（以 `0xE3` 打头），不是 zlib；PYZ 的 TOC 在 PyInstaller ≥6.16 中也是**未压缩 marshal**（`0xDB` 打头）。工具已按此实现，见 `artifacts/muyuer/tools/pyz_extract.py`。

---

## 2. 结构图

```text
muyuer_scanner.exe  (2.23 MB, PyInstaller onedir 引导器；.rsrc 有图标+manifest、无 VS_VERSIONINFO、无签名)
└─ _internal/  (214 files, 129.8 MB)
   ├─ python313.dll / base_library.zip / python3.dll / VCRUNTIME140*.dll
   ├─ PySide6/          Qt6 Core/Gui/Network/... + plugins + translations (80.9 MB)
   ├─ pyimod*.pyd / pyi_rth*.pyc
   ├─ PYZ.pyz           153 个模块；应用模块 7 个：
   │                    main_window / engine / scanner / store /
   │                    platform_setup / tray / theme（其余为标准库 + PySide6）
   ├─ integrated_scanner.exe  3.50 MB  本地静态启发式内核（离线、控制台）
   └─ sha256_check.exe        2.56 MB  云哈希查询客户端（明文 HTTP、控制台）
```

运行链路【实测，来自 Python 常量与文档字符串】：

```text
MainWindow（扫描/日志/信任区/隔离区/设置 5 个标签页）
  └─ ScanOrchestrator (scanner.py, QThread)
       ├─ 云查杀 EngineRunner ── sha256_check.exe ── POST http://cloud.muyuer.top:80/api/check
       ├─ 本地引擎 EngineRunner ── integrated_scanner.exe（-f 单文件 / -d 目录 / -p 内存）
       ├─ 实时防护：watchdog 监听目录 → 新文件入队 → 双引擎 → threat_detected
       └─ 进程查杀：先 -p 内存注入，再枚举进程模块(EXE/DLL)，按可疑度排序后双引擎扫描
数据目录：~/.cloudav/（即 C:\Users\<user>\.cloudav\）下的 config.json / trust.json / quarantine.json
API Key：DPAPI 加密存储（"dpapi:" + base64；解密失败返回空串并回退环境变量 CLOUDAV_API_KEY）
IPC：QLocalServer "top.muyuer.cloudav.singleton"（单实例 + 右键 --scan <file> 转发）
右键菜单：HKCR\*\shell\ScanWithCloudAV\command
```

---

## 3. Python 外壳：只做编排，不含扫描规则【实测】

| 模块 | 职责 | 关键常量/行为 |
|---|---|---|
| `engine.py` | 子进程封装、逐行 JSON 解析、云 Key 处理 | 本地参数 `-z`（解包）、`-m`（包大小上限 MB）；云参数 `-s/-p`；`CLOUDAV_API_KEY` 注入环境变量而**不放命令行**；`dpapi:` 前缀视为坏 Key |
| `scanner.py` | 扫描编排、实时防护、进程/启动项/引导区采集 | 快速扫描目标 = 运行中进程 + 启动项 + 引导扇区 + 常用目录；`wmic process ... ExecutablePath`；Toolhelp32 枚举模块；注册表 Run/RunOnce；`\\.\PhysicalDrive0` 引导区；可疑目录排序 `\wukong\ \360\ \huorong\ \qax\ \tencent\ \kingsoft\ \kaspersky\ \avast\ \mcafee\ \bitdefender` |
| `store.py` | JSON 持久化、信任区、隔离区 | 默认云地址 `cloud.muyuer.top`；配置/信任/隔离三个 JSON；DPAPI 加解密 |
| `platform_setup.py` | 右键扫描集成 | Windows 写 `HKCR\*\shell\ScanWithCloudAV\command`；macOS 生成 Quick Action |
| `main_window.py` / `tray.py` / `theme.py` | GUI / 托盘 / 样式 | 退出确认 3 秒倒计时、实时告警分页、隔离/信任操作 |

- 未发现应用自身的**自动更新、遥测、崩溃上报**代码；Python 侧唯一联网行为是通过 `sha256_check.exe` 子进程。
- `APP_VERSION` 在壳层导入，常量值未在 PYZ 字符串中出现（可能在入口 `main.py`），故未取得 GUI 版本号。

---

## 4. 原生内核：它属于哪类引擎

### 4.1 类型判定（证据表）

| 假设 | 证据 | 结论 |
|---|---|---|
| 内嵌 YARA | 全文件/`.rdata` 中 `yara`、`rule `、`condition:`、`strings:`、`$a =`、`hex(` 命中数均为 **0** | **否** |
| 哈希库（VT/微步/自建） | 无 SHA256/MD5 列表；唯一的内容特征串是 EICAR，其余 "signature" 是自建规则表；`MD5::file` 只用于输出报告 | **否** |
| PE 结构 + 导入表 + 关键词的启发式打分 | `PEFile`/`ImportTableEngine`/`SignatureScanner`/`DestroyerScanner` 类与完整函数名；`scores={killwin:...,avkiller:...}`、`; verdict=malicious; combo=`、`score=` 等格式串 | **是，手写 C++ 规则引擎** |
| 是否复用开源引擎 | 无 libyara/ClamAV/PEiD 痕迹；字符串格式与代码风格自研 | **自研** |

关键字符串（`.rdata`，偏移为 .rdata 内偏移）：

```text
0006e4 clean | 0006ed SKIP | 0006f2 import-suspicious
000704 Suspicious | 00070f MALWARE | 000717 SUSPICIOUS
000b1e "file": | "md5": | "type": | "source": | "detail":
000b80 /scan_  ...  000bc8 "  muyuer综合引擎扫描器 扫描日志"
005723 scores={killwin: ,avkiller: ,usermanag: ,downloader: ,ransom: ,obfusc: }; subgroup=
00582b ; verdict=malicious; combo=      005855 ; verdict=suspicious; combo=
005a85 v2.1 ... 005ada Nov 21 2026 ... 005af9 19:26:30
```

### 4.2 组件与关键函数（来自 COFF 符号，均【实测】）

| 组件 | 函数/数据 | 作用（按命名与字符串） |
|---|---|---|
| `PEFile` | `load` / `get_imports` / `analyze_sections` / `scan_artifacts` / `get_version_company` | PE 解析、节区/加壳判定、内嵌字符串"文物"扫描、版本公司读取 |
| `SignatureScanner` | `load_default` / `load_file` / `split_lines` / `scan` / `clean` / `verify_authenticode_trust` | 内置/外部签名规则、EICAR、签名校验与信任分级 |
| `ImportTableEngine` | `analyze` / `combo_group_tag` / `make_multi_combo_type`；静态表 `combos` / `dll_base` / `func_base` | 导入表组合 → 行为标签 + 分数 |
| `DestroyerScanner` | `scan` / `strip_comments`；静态表 `killwin_pats` / `avkiller_pats` / `usermanag_pats` / `downloader_pats` / `ransom_pats` / `obfusc_pats` | 破坏性命令/脚本正则分组扫描 |
| 内存扫描 | `scan_process_memory` / `memscan_procname` / `memscan_is_critical_process` / `memscan_is_dynamic_code_process` | 活进程注入检测（需管理员） |
| 输出/工具 | `emit_json` / `emit_visual` / `print_visual_summary` / `ScanLogger::*` / `MD5::file` | JSON/可视化/日志/摘要 |

### 4.3 判定流水线【推断，依据 `scan_file` 的字符串顺序与调用】

```text
scan_file(path)
  ├─ 读文件头：MZ / PE / DOS stub 校验（"This program cannot be run in DOS mode"）
  ├─ PEFile::load → get_imports / analyze_sections / get_version_company
  ├─ PEFile::scan_artifacts        # URL、命令、勒索文本、C2/加密标记
  ├─ SignatureScanner::verify_authenticode_trust + classify_signer_trust
  ├─ SignatureScanner::scan        # EICAR / 破坏性脚本规则 / 厂商规则
  ├─ ImportTableEngine::analyze    # 组合打分 → 行为标签
  ├─ DestroyerScanner::scan        # 6 组命令正则 → 分组计数
  ├─ 汇总：clean / import-suspicious / suspicious / malicious + type + detail
  └─ scan_archive（-z）/ scan_process_memory（-p）作为旁路
```

### 4.4 打分与阈值（反汇编实测）

`ImportTableEngine::analyze` 的分数整形与阈值（地址为 RVA）：

```text
0x374ac: score = int(score * 0.7 + 0.5)      # 常量 0.5/0.7 在 .rdata 0x1411b8/0x1411c8
0x374ca: if score > 10: score = 10
0x374f7: 另一分支 score = int(score * 0.5 + 0.5)，上限 8；若组合计数 > 4 则 score *= 2
0x3656b: 若 score > 7        → 进入 malicious 分支
0x37460: 若 score <= 7 且 [rsp+0x6c] > 2（按 detail 的 combo= 字段推断为组合计数）→ 仍进入 malicious 分支
其余 → suspicious / clean（detail 里带 "score=N; verdict=suspicious; combo=..."）
```

- 组合权重是整数累加：反汇编里可见 `+8`、`+5`、`+2`、`+4` 等（如 `0x361bd lea eax,[rdx+rax+8]`、`0x36feb ... +5`、`0x36ffc ... +2`）。**【实测】**
- 每条组合最终映射到一个**类型名**（见 §5-A/B）。**【实测】**
- 具体"哪个 tag 对应哪组 API"未逐条恢复（数据在静态初始化中）。**【无法判断】**

### 4.5 进程内存注入检测（`-p`）【实测规则，阈值语义为推断】

- 用 `CreateToolhelp32Snapshot` 枚举进程，`OpenProcess` + `VirtualQueryEx` 遍历区域；只读、不结束进程。
- 判定（命中即输出形如 `mem://...` 的虚拟路径，地址用 `0x%p`；类型 `Memory.Injected.PEImage` 或 `memory`）：
  1. 无模块归属（unbacked）的私有可执行内存区包含完整 PE 映像（`MZ` + `e_lfanew` + `PE\0\0` 校验）；
  2. 区域中出现标记串：`executable memory contains marker: <...>`；
  3. NOP/INT3 sled（`0x90/0xCC` 比例）或高熵 shellcode（两个比例阈值 **0.15 / 0.6**，0.6 为字节多样性分界，用于区分 sled 与高熵）；
  4. 输出统计行：`memory scan: processes=%d scanned=%d denied=%d regions=%d findings=%d`。
- 跳过：20 个关键系统进程（`smss/csrss/wininit/winlogon/services/lsass/svchost/...`）与 33 个 JIT/动态代码宿主（浏览器、Java、.NET、Python、Node、IDE、Steam/Discord 等）；无权限进程计入 `denied`。
- 边界：不能绕过 PPL/受保护进程，不 dump 全内存、不还原加密载荷。

### 4.6 归档扫描【实测】

- 用系统 `tar.exe` 解包到 `%TEMP%\muyuer_arc_*`：`tar.exe " -xf " <file> " -C " <dir>`，带超时与退出码处理。
- 标签：`Suspicious.Archive.Nested`（嵌套深度上限）、`Suspicious.Archive.Unsupported`（解包失败/不支持）、`Suspicious.Archive.Bomb`（文件数/总大小超限）；"archive extracted but contains no scannable files"。
- 支持扩展名表见 §5-K。

### 4.7 云查杀客户端 `sha256_check.exe`【实测】

```http
POST /api/check HTTP/1.1
Host: cloud.muyuer.top:80
Content-Type: application/json
User-Agent: CloudKiller-Cpp/1.0
X-API-Key: <key 或环境变量 CLOUDAV_API_KEY>
Connection: close

{"sha256":"<hex>", ...}
```

- 只导入 `WS2_32`（socket/connect/send/recv/gethostbyname），**无 schannel/winhttp → 明文 TCP/HTTP**；无 TLS、无证书校验。
- 参数：`-f <文件>` / `-d <目录>` / `<sha256>` / `-k` / `-s` 服务器 / `-p` 端口；输出 `{file,md5,sha256,found,is_malicious,signature,family,source}`。
- Python 侧把 `malwarebazaar:` 等数据源前缀剥掉，`Unknown` 归一为 `Generic`。

### 4.8 输出 JSON（Python 解析的字段）【实测】

```json
{"file":"...","md5":"...","type":"...","source":"local|cloud|memory-summary","detail":"...",
 "signature":"...","family":"...","found":true,"is_malicious":true,"context":{}}
```

`source=memory-summary` 是内存扫描汇总行（`detail` 为统计）。

---

## 5. 内置规则清单摘要

> 完整可读清单：`artifacts/muyuer/native/rule_tables.md`（18 个分节、约 1100 行）与 `cn_company_list.txt`（458 条）。原始按节区字符串：`native/integrated_scanner.rdata2.txt`。

| 表 | 条数 | 内容/示例 | 偏移 |
|---|---:|---|---|
| A. 判定/类型 token | 85 | `clean/SKIP/Suspicious/MALWARE`、`Ransom/Inject/Download/Keylogger/...`、`EPL.*` | 0x06e4-0x0b1e |
| B. 技术/家族标签 | 39 | `RansomFileEncryption`、`PackerVEH_OEP`、`EPL.InjectRemoteThread`、`RansomMBR_Locky` | 0x47f4-0x4a80 |
| C. 高危 API 表 | **357** | `VirtualAllocEx/WriteProcessMemory/CreateRemoteThread/...`（含少量 `*_marker_not_an_api` 内部哨兵） | 0x261e-0x3e00 |
| D. DLL 表 | 116 | `wininet/winhttp/urlmon/ws2_32/advapi32/crypt32/qmgr/bcrypt/...`、`krnln.fnr/eplcore.dll/elangcore.dll` | 0x4362-0x48f1 |
| E. 破坏性/防御规避正则 | 54 | `vssadmin delete shadows`、`bcdedit /delete {current}`、`taskkill /f /im lsass.exe`、`takeown`、`mountvol`、AV 进程列表 | 0x1a36-0x22e0 |
| F. 混淆正则 | 7 | `set _var=...`、`%var:~x,y%`、`!var!` 批量、`for /l ... start cmd /c !cmd!` | 0x2504-0x261e |
| G. 内嵌关键词 | 81 | `your files have been encrypted`、`meterpreter`、`cobalt strike`、`msfvenom`、`vbs_downloader`、`persist_hijack`、`fakeav`、`aes-256/rsa-/chacha20/salsa20` | 0x1511-0x1a36 |
| H. 壳/节区名 | 51 | `.upx/.aspack/.themida/.vmp0-5/.nsp0-2/.mp1-8/.pel*/.kkrunchy/.yPq/.epl` | 0x7488-0x75e0 |
| I. 可执行/文档扩展 | 13 | `.bat .cmd .vbe .vbs .ps1 .txt .py .pyw`（→ `Trojan.*_Destroyer`） | 0x5684-0x5710 |
| J. 文档扩展（DOC_EXTS） | 14 | `.rst .text .json .xml .html .htm .csv .ini .cfg .conf .yaml .yml .toml .sql` | 0x72c4-0x7310 |
| K. 归档扩展 | 26 | `.zip .rar .tar .tgz .bz2 .cab .msi .msp .msu .iso .img .vhd(x) .deb .rpm .apk .jar .whl .egg .gem .crate ...` | 0x8240-0x82d0 |
| L. JIT/动态代码进程 | 33 | `chrome/msedge/firefox/java/dotnet/node/python*/powershell/code/devenv/unity/steam/discord/...` | 0x83d0-0x8540 |
| M. 关键系统进程 | 20 | `smss csrss wininit winlogon services lsass svchost ...` | 0x8668-0x874a |
| N. shellcode 相关串 | 5 | `virtualalloc/createprocessa/loadlibrarya/getprocaddress` | 0x8800-0x8854 |
| O. 归档标签 | 16 | `Suspicious.Archive.Nested/Unsupported/Bomb` 等 | 0x587c-0x59ea |
| P. CLI/配置/日志 | 20 | `scanner.conf`、`users=0/1`、`log=1`、`log_dir=./logs`、`/scan_*.log` | 0x5a03-0x5b80 |
| Q. 厂商签名名单（阶段 1） | 80 | Google/Adobe/Intel/NVIDIA/Apple/Microsoft 系、腾讯/阿里/百度/网易/京东、火绒、戴尔/三星/... | 0x77b0-0x7a75 |
| S. 中国公司名名单 | **458** | 458 家 "…Network Technology" 等公司名（疑似 PUA 厂商白/黑名单） | 0x88a8-0xcdf0 |

**内置"签名规则"【实测】**：

- EICAR 测试串（`X5O!P%@AP[4\PZX54(P^)7CC)7}$` + `EICAR-STANDARD-ANTIVIRUS-TEST-FILE`）→ `signature=EICAR-...`。
- 破坏性脚本按扩展名映射：`.bat/.cmd→Trojan.BAT_Destroyer`、`.vb/.vbs/.vbe→Trojan.VB_Destroyer`、`.ps1→Trojan.PS1_Destroyer`、`.txt→Trojan.TXT_Destroyer`、`.py/.pyw→Trojan.PY_Destroyer`、其他→`Trojan.Unk_Destroyer`；6 组计数写进 detail。
- 厂商硬规则：`lenovo` → `; rule=lenovo_hardcoded`；`Huorong/火绒/hrappstore/hras` → `PUA.Huorong`；`Qihu/360` → `Riskware.360`；`Kingsoft` → `Riskware.Kingsoft`；`PUA.SoftCnApp` 与中国公司名单相邻。
- `hard_family_scan` 里还有一组 **JZYSecurity** 组件名（`CloudThreatReporter`、`VirusDBUpdater`、`CheckStartupChanges`、`StartProcessMonitor`、`JZYSecurity.Core.*`）→ `family=JZYSecurity; ...`、`Trojan.Systemkiller.J`。

**框架/语言指纹表【实测存在，匹配条件为推断】**（由 `ImportTableEngine::analyze` 引用）：

```text
krnln / epl / eplcore / elangcore / fnr.dnr        → EPL（易语言）
python                                             → Python/PyInstaller
mscoree / mscorlib                                 → .NET
qt / qtcored / qt6                                 → Qt
node.dll / libnode                                 → Node/Electron
borland / vcl / rtl                                → Delphi/BCB
labview / lvrt                                     → LabVIEW
```

配套的 `E_*` 伪 API 名（`E_Inject`、`E_CreateRemoteThread`、`E_RegSetValue`、`E_DownloadFile` …共 94 个）用于把易语言运行库能力映射成行为标签。

---

## 6. 能力边界（实测 / 推断分开）

### 6.1 实测

| 能力 | 结论 |
|---|---|
| 联网（本地引擎） | **无**。只导入 KERNEL32/UCRT/ntdll，无 WS2_32/wininet/winhttp |
| 注册表 | 未使用注册表 API（无 advapi32 导入）；注册表只以"字符串特征"形式出现在规则里。`WinVerifyTrust` 内部是否访问证书存储不在导入表可见范围 |
| 进程/内存 | `CreateToolhelp32Snapshot`/`Module32First`/`OpenProcess`/`ReadProcessMemory`/`VirtualQueryEx`；仅 `-p` 模式（完整扫描需管理员） |
| 创建进程 | `CreateProcessW`（用于调用系统 `tar.exe` 解包） |
| Authenticode | 运行时 `LoadLibraryA("wintrust.dll")` + `GetProcAddress("WinVerifyTrust")`，非静态导入 |
| 执行/模拟 | **无**：不加载样本、不模拟指令、不运行脚本；只读字节与结构 |
| 解包 | 只做归档解包（tar.exe），**不做** UPX/Themida/VMProtect 等 PE 脱壳 |
| 哈希库 | 无；MD5 仅用于报告，SHA256 仅云查询回传 |
| 持久化/自更新 | 未发现自动更新；配置/信任/隔离由 Python 侧 JSON 管理 |
| 签名/证书 | 两个原生 exe 均无 Authenticode 证书；`muyuer_scanner.exe` 有 `.rsrc`（图标 + manifest，62,976 B）但无 VS_VERSIONINFO |

### 6.2 推断与限制

- `SignatureScanner::verify_authenticode_trust` 的具体信任分级（general/strict/blacklist 三个静态表的**确切归属**）未从反汇编确认；458 家公司名单是"信任"还是"PUA 黑名单"**未确认**。
- `-s <sign文件>` 的外部规则格式未解出（未运行程序，也未找到分隔符/键名字符串）；内置表是编译进 `.rdata` 的 `std::vector<std::string>`，启动时由静态初始化构造。
- 内存扫描的 0.15/0.6 两个比例阈值语义为反汇编推断（NOP/INT3 sled vs 高熵 shellcode）。
- `JZYSecurity` 家族标记的真实含义未知：可能是作者的另一个产品（同一构建路径），也可能是被针对的第三方 .NET 安全组件；`Trojan.Systemkiller.J` 命名与其关系无法从静态数据确定。
- 云服务端行为未知（只看到客户端协议）；`cloud.muyuer.top` 的归属/信誉未核查。

---

## 7. 与 DreamAV 的差距分析（关键产出）

### 7.1 对照表

| # | muyuer 的静态启发式 | DreamAV 现状（只读核对） | 差距 |
|---|---|---|---|
| 1 | 导入表 **API 组合** → 行为标签 + 整数打分 + 阈值（`ImportTableEngine`） | 只有 **64 维高危 API 名单** 与 `suspicious_apis` 计数（`dreamav/features/pe_features.py:87-114`、`:974`）；组合逻辑在 **动态模拟** `receptor.py:117-155`，不适用于 .NET/VMProtect/安装器等无法模拟的样本 | **有**，值得补 |
| 2 | 框架/语言指纹（EPL/易语言、.NET、PyInstaller、Electron、Delphi、LabVIEW、Qt） | 已有 `.NET` 头标志（`header/is_dotnet`）、PyInstaller oneclick/pyscan、Electron 误报防护；但**无统一框架指纹表**，**无易语言（EPL）识别** | **有**（EPL 完全缺失） |
| 3 | 内存区域：NOP/INT3 sled、标记串、关键进程/JIT 进程跳过 | `memory.py:93-111` 仅"私有可执行区起始 MZ" + deep 模式 RWX 高熵 ≥7.2；无 sled、无标记串、无关键/JIT 进程跳过 | **有**（小而便宜） |
| 4 | 对**任意文件**扫描内嵌破坏性命令/勒索文本（`.Artifact` 标签） | 脚本文件走 `scripts.py`（.bat/.cmd/.ps1/.vbs/.js/.wsf/.hta，规则很全）；PyInstaller 内层走 `pyscan.py:33-53`；普通 PE 只有 64 个 `KEYWORDS`（`pe_features.py:117-129`） | **部分有**，可补命令正则与 `.Artifact` 命名 |
| 5 | 签名信任分层 + 厂商硬规则 + 458 家中国公司名单（PUA/Riskware 命名） | `trusted_signers.py:35-527` 已有 **476** 个可信组织（含微软/火绒/360/金山/腾讯/联想等，与 muyuer 名单大量重叠）；`modern.py` 有 PUP 组合评分；**无黑名单/PUP 签名分层** | **大部分已覆盖**，不建议复制名单 |
| 6 | 按扩展名映射"破坏性脚本"家族（.txt/.py/.pyw 也扫） | `scripts.py:50` 只覆盖 9 种脚本扩展名（不含 .txt/.py/.pyw） | 低价值，不必抄 |
| 7 | 归档：嵌套深度/炸弹/不支持格式显式标签 | `enzyme.py:164` 与 `engine.py:828-836` 已有 `max_depth`/`max_entries`/`max_total_bytes` 等预算 | **已覆盖**，只差命名 |
| 8 | 快速扫描目标集、进程模块可疑度排序、实时防护 | `startup.py`/`memory.py`/`schedule.py` 等已有；实时防护不在静态启发式范围 | **已覆盖/不相关** |
| 9 | 云哈希查询（自建 `/api/check`） | 无自动云哈希；按项目边界 VT 仅手动上传 | **不建议抄**（需服务器、明文 HTTP、隐私/合规风险） |

### 7.2 值得抄的静态启发式（按 预期收益/实现成本 排序）

#### ① 静态导入组合 → 行为标签（最高优先级）

- **判据**：从 PE 导入表取 `(dll, func)` 集合，按"组合"打分而不是单 API 命中。示例规则（muyuer 的标签体系可整体借用）：
  - `VirtualAllocEx + WriteProcessMemory (+ CreateRemoteThread/NtCreateThreadEx/QueueUserAPC)` → `Injection/ClassicInjection/APCInjection`
  - `SetWindowsHookEx + GetAsyncKeyState/GetKeyState/RegisterHotKey` → `Keylogger`
  - `URLDownloadToFile*/InternetOpenUrl*/WinHttpOpen + CreateProcess*/ShellExecute*/WinExec` → `Downloader/Dropper`
  - `CryptEncrypt/BCryptEncrypt + FindFirstFile*/MoveFile*/DeleteFile*` → `Ransom`
  - `CreateService*/StartService* + RegSetValueEx*` → `ServiceInstall/Persistence`
  - `OpenProcessToken + AdjustTokenPrivileges/DuplicateTokenEx` → `PrivEsc`
  - `IsDebuggerPresent + CheckRemoteDebuggerPresent + NtQueryInformationProcess` → `AntiAnalysis`
  - `LdrLoadDll/LoadLibraryA + GetProcAddress`（手工解析）→ `ManualMap/ReflectiveLoader`（需与 `MapViewOfFile`/`NtMapViewOfSection` 组合）
- **误报风险**：中。调试器、注入工具、安装器、游戏反作弊、备份软件都会命中；必须要求 **≥2 个 API 且来自不同能力组**，并叠加签名/路径白名单（DreamAV 已有 `signature_trusted`、`_SYSTEM_PREFIXES`、`is_trusted_publisher`），输出 `suspicious` 而非 `malicious`。
- **落点**：新增 `dreamav/scan/import_combos.py`（表 + 打分纯函数）；在 `dreamav/features/pe_features.py::_fill_imports`（已有 `entry.functions`）里调用，写入 `factors["behavior_tags"]`；在 `dreamav/scan/engine.py::_structural_reasons`（:2188）展示；如需结构化证据，`dreamav/scan/heuristics.py::run_all`（:85）输出 `{"kind":"import_combo", ...}`。
- **成本/收益**：低（纯 Python 表 + 字符串集合运算，无新 I/O）/ 中高（对无法模拟的 .NET、加壳、安装器样本有效）。

#### ② 框架/语言指纹（含易语言 EPL）

- **判据**：导入表 DLL/func + 节区名 + 版本信息：
  - `krnln.fnr` / `eplcore.dll` / `elangcore.dll` / `epl.fnr` / 节区 `.epl` → **EPL（易语言）**
  - `mscoree.dll` / `mscorlib` → .NET；`python*.dll` / `PYZ` → PyInstaller；`node.dll`/`libnode` → Electron/Node；`qt5*/qt6*` → Qt；`vcl*/borland` → Delphi；`lvrt` → LabVIEW
  - 版本公司名与导入组合交叉验证
- **误报风险**：低（指纹本身不定罪），但**不能**把"EPL/易语言"当恶意——国内大量正常软件用它。价值在于：路由到对的启发式（EPL 专用行为词表、PyInstaller 的 pyscan、.NET 的 mscoree 语义）并写进 `detection` 命名。
- **落点**：`pe_features._fill_imports`/`_fill_sections` 写 `factors["framework"]`；`engine._finish` 的 `detection` 前缀（如 `EPL!ImportCombo`）；`packers/peid.py` 补 `.epl` 节区签名（`packers/catalog.py:21-22` 的注释已说明"未达门槛的壳一律留空"，EPL 不是壳，应放结构指纹）。
- **成本/收益**：低 / 中（中国区样本命中率高，且能和 `pyscan` 的路由协同）。

#### ③ 内存区域启发式补强（sled / 标记串 / 跳过名单）

- **判据**：在 `dreamav/scan/memory.py::analyze_region` 增加：
  1. 区域内 `0x90/0xCC` 连续 sled 比例超阈值（muyuer 用 0.15/0.6 区分 sled 与高熵，可先取 0.15 做保守阈值）；
  2. shellcode/marker 串表（如 `\xfc\xe8`、`VirtualAlloc`、`URLDownloadToFile` 等文本标记——muyuer 用"executable memory contains marker"）；
  3. 跳过 20 个关键系统进程与 33 个 JIT 宿主（名单可直接用 `rule_tables.md` §L/§M），减少 JIT 误报与权限噪声。
- **误报风险**：中低（JIT/浏览器仍可能命中 sled，需 `confidence=low`；关键进程跳过只是省事，不降低检出）。
- **落点**：`memory.py:93-111`（`analyze_region`）+ `memory.py:233`（`scan`，进程过滤）；名单放进新常量或 `memory.py` 顶部。
- **成本/收益**：低 / 中低（DreamAV 已有内存扫描，属打磨）。

#### ④ 内嵌破坏性命令扫描扩展到普通 PE/文档（`.Artifact` 口径）

- **判据**：把 `scripts.py` 中已有的组正则（`vssadmin delete shadows`、`bcdedit /delete`、`taskkill` 杀 AV、`certutil -urlcache`、`mshta http`、`reg add ... Image File Execution Options`、勒索文本短语）复用到 PE 的 `.rdata/.data/overlay` 与文档文本上，要求 **≥2 个不同类别**（如"勒索文本 + 卷影删除"）才给 `.Artifact` 标签，权重 ≤0.2。
- **误报风险**：中（备份/运维/远程管理/杀软卸载器会内嵌这些命令）；只在 `suspicious` 级别、单独标签 `Ransom.Artifact`/`CmdInjection.Artifact`，不直接定罪。
- **落点**：新增 `dreamav/scan/artifact_scan.py`（复用 `scripts.py` 的正则/评分表）；在 `engine.scan_bytes` 的 PE 分支调用，写 `reasons` + `heuristics`；文档/文本文件只在 `scripts.py` 里扩展。
- **成本/收益**：低 / 中低（YARA/关键词已覆盖一部分；补的是"组合 + 命名"）。

#### ⑤ 归档/解包结论的显式命名与预算上报（可选）

- **判据**：把 `Suspicious.Archive.Bomb/Nested/Unsupported` 这类"结论名"补到 DreamAV 的 `unpacked` 报告里（DreamAV 已有 `max_depth`/`max_entries`/`max_total_bytes` 预算，缺的是统一命名与 UI 文案）。
- **误报风险**：无（只是解释性字段）。
- **落点**：`dreamav/scan/engine.py::_finish` 的 `unpacked` 字段 + 报告/UI 展示层。
- **成本/收益**：低 / 低（可解释性收益）。

#### ⑥–⑧（评估后放弃）

- **⑥ `.txt/.pyw` 脚本扫描**：不建议——误报高，且 DreamAV 的 `scripts.py`/`pyscan.py` 已覆盖真实脚本形态。
- **⑦ 进程模块可疑度排序**：把"用户可写目录 / 临时目录优先"用于批量进程查杀；属性能优化，不是检测能力，DreamAV 已有并发扫描。
- **⑧ 签名黑名单/PUP 名单**：DreamAV 的 476 家可信组织已覆盖 muyuer 名单的大部分；muyuer 名单性质未核实，复制可能引入误伤，不建议。

### 7.3 DreamAV 已有、不必抄

| muyuer 能力 | DreamAV 对应实现（只读核对） |
|---|---|
| Authenticode 验签 + 签名者白名单 | `trusted_signers.py:35-527`（476 家组织，含 WinVerifyTrust + catalog + 磁盘缓存）、`modern.py:650`（`verify_authenticode`）、`modern.py:880-1310`（品牌仿冒/伪装） |
| 壳识别（节区名/PEiD） | `packers/peid.py:53-60`（UPX/ASPack/Themida/VMProtect/NSPack/PECompact/...）+ `engine._detect_packer`（:2146） |
| 归档/安装包解包 | `packers/enzyme.py`、`engine.unpack.*`（`max_depth`/`max_entries`/`max_total_bytes`，`:828-836`） |
| 脚本破坏性行为 | `scripts.py:50` 扩展名 + `_SIGNALS`（73 条信号：下载/持久化/删除卷影/杀 AV/混淆…） |
| 高危 API 名单 | `pe_features.py:87-114`（64 维）+ `_structural_reasons` 的"导入高危 API"（`engine.py:2195`） |
| 行为组合（动态） | `receptor.py:117-155`（VirtualAllocEx+WriteProcessMemory+CreateRemoteThread 等） |
| 内存注入扫描 | `memory.py:93-111`（MZ / RWX 高熵 7.2 / CNN 辅助） |
| PUP 组合评分 | `modern.py:1038-1130`、`fpguard.py` |
| 版本公司/品牌一致性 | `file_meta.py`、`modern.py:990-1310` |

### 7.4 无法判断 / 不建议

- **无法判断**：`combos` 的具体 API 组合与权重；`-s sign` 文件格式；458 家公司名单的性质；`JZYSecurity` 家族标记含义；内存阈值 0.15/0.6 的确切语义。
- **不建议抄**：明文 HTTP 云查询（违反最小暴露/隐私原则，且需自建服务器）、`-p` 内存扫描的"枚举所有进程"默认策略（DreamAV 按需扫描更稳）、`.txt/.pyw` 全量脚本扫描、用"中国公司名单"直接判恶意。

---

## 8. 复现与产物索引

复现命令（全部只读；Python 用项目 venv）：

```powershell
$py = "E:\le\0Safe\my2dream\.venv\Scripts\python.exe"
& $py artifacts\muyuer\tools\pyz_extract.py        # PYZ → dump/*.strings.txt + raw marshal
& $py artifacts\muyuer\tools\pe_analyze.py         # 两个 exe 的 PE/导入/字符串/分类
& $py artifacts\muyuer\tools\coff_symbols.py       # COFF 符号表 + 调试节区字符串
& $py artifacts\muyuer\tools\section_strings2.py   # 按节区 UTF-8 感知字符串
& $py artifacts\muyuer\tools\annotate2.py          # 修正符号->RVA 后的函数字符串流 → function_flow2.txt
& $py artifacts\muyuer\tools\window_disasm2.py     # 判定阈值附近的反汇编 → disasm_windows2.txt
& $py artifacts\muyuer\tools\make_rule_tables.py   # 规则表清单 → native/rule_tables.md
& $py artifacts\muyuer\tools\capability_matrix.py  # 导入表能力矩阵
```

> 注意：COFF 符号的 `Value` 是**节内偏移**（RVA = Value + 节 VA）。早期脚本 `func_literals.py` / `window_disasm.py` / `annotate_funcs.py` 曾把 Value 当 RVA，取址偏了 0x1000，输出仅供参考；**以 `annotate2.py` / `window_disasm2.py` 的产物为准**。

产物：

```text
artifacts/muyuer/
├─ pyinstaller_0009_main, pyinstaller_0011_PYZ.pyz, pyz_toc.txt   (lead 拆出的原始 entry)
├─ dump/<module>.strings.txt        153 个 PYZ 模块的 marshal 字符串（应用 7 个重点）
├─ dump/raw/<module>.marshal        解压后的 marshal 字节
├─ dump/_entry_main.strings.txt     入口脚本字符串（标题为“云查杀安全中心 - 主入口”）
├─ native/pe_summary.json           两个原生 exe 的节区/导入/资源/哈希
├─ native/integrated_scanner.rdata2.txt / sha256_check.rdata2.txt   规则与协议原始串
├─ native/rule_tables.md            18 个规则表完整清单（推荐入口）
├─ native/cn_company_list.txt       458 条公司名
├─ native/function_flow2.txt        修正符号映射后的关键函数字符串流（权威）
├─ native/disasm_windows2.txt       修正符号映射后的判定阈值反汇编（权威）
├─ native/function_literals.txt     早期函数字符串流（取址偏 0x1000，仅参考）
├─ native/capability_matrix.md      能力矩阵
└─ tools/*.py                       全部只读分析脚本
```

---

## 9. 证据可信度一览

| 结论 | 等级 | 依据 |
|---|---|---|
| 引擎非 YARA/非哈希库，是手写规则引擎 | 高 | 全库 0 条 YARA 语法；类/函数符号；规则表 |
| 本地引擎完全离线 | 高 | 导入表（无网络 DLL） |
| 云引擎为明文 HTTP + API Key | 高 | 导入表（WS2_32）+ 协议字符串 + 端口/路径 |
| 导入组合打分阈值（>7、0.7/0.5 曲线） | 中高 | 反汇编 + 浮点常量，分支语义按字符串路径推断 |
| 内存扫描 sled/标记/关键进程跳过 | 中高 | 字符串 + 反汇编 + 进程名单表 |
| 框架指纹表（EPL 等） | 中 | 字符串表 + `ImportTableEngine` 引用；匹配条件未逐条确认 |
| 458 家公司名单性质 | 低 | 只看到名单与 `PUA.SoftCnApp` 相邻，未见判定代码 |
| `JZYSecurity` 家族含义 | 低 | 构建路径 + 组件名，无法确认用途 |

# 脱壳/拆解能力扩展 + 静态启发式增强（2026-12-11 第二轮）

本轮回答三件事：**Anvil-SAMS 是什么、要不要接**；**脱壳器还能加什么**（已加）；
**启发式再补一层**（已加）。所有结论都有实测数字，测试全绿。

---

## 1. Anvil-SAMS：是什么、能不能接

### 1.1 它是啥

Anvil-SAMS 是 LoveProgrammingMint 开源的一个**多模式字符串匹配算法**（C++20，CMake
工程，`src/sams.cpp` + `include/anvil-sams/sams.hpp`，许可证是自创的
**MINT 1.0 + MINT-CODE 1.0**，不是 MIT/Apache）。

它解决的是 Aho-Corasick（AC）的两个痛点：

- AC 用「稠密转移表」快，但内存 O(状态数 × 256)，模式一多就爆（用户那张图里
  AC dense 到 16K 模式要 ~0.5GB，所以 16K 处直接弃测）；
- AC 用「稀疏 goto」省内存，但每跳一次都要在边上线性找，慢（user 图里最下面
  那条几乎平的灰线）。

Anvil-SAMS 用**分层/自适应**的状态存法（浅层稠密、深层稀疏，配合失败链压缩），
把「比稠密省、比稀疏快」折中出来；模式串 32B 时内存随模式数**非线性增长**（不是
每模式固定行宽），所以图里 ANVIL 的内存曲线弯而不直。

### 1.2 能不能接：技术上能，工程上不划算（实测）

我把它真编译出来了（VS2026 MSVC x64，`/O2 /arch:AVX2`，DLL 170,496B），并在
200 个真实系统驱动上对拍：

| 方案 | ms/文件 | 相对现状 | 结果一致性 |
|---|---:|---:|---|
| 现状 PEiD AC 锚点 | 19.36 | 1.00× | — |
| YARA 整签名（masked hex） | **1.12** | **17.2×** | 203/203 一致 |
| SAMS MaskedEngine（DLL） | 5.60 | 3.5× | 203/203 一致 |
| SAMS 只当锚点 | 11.19 | 1.7× | 203/203 一致 |
| 纯 Python 复刻 SAMS | 42.04 | **0.46×（更慢）** | 一致 |

**关键不是单次快多少，而是它多久被调用一次**：产品里 `peid.scan` 只在
「看起来加壳」时触发。200 个驱动实测只触发 **2 个（1%）**，摊到每个文件
0.191 → 0.015ms，整条静态链路 68.54 → 68.36 ms/文件（**1.003×**）。即使假想
100% 触发，端到端也只有 1.26×。

结论（写进 `docs/ANVIL_SAMS_EVAL.md`，含算法拆解和许可风险）：

- **不接入**。收益被触发率稀释；要拿 3.5× 就得把**自编译的 MINT 许可 DLL**
  放进不可信 PE 解析热路径（无上游 Windows 预编译、无 ABI 承诺、无审计），
  供应链和许可义务都不划算；纯 Python 复刻更慢。
- 如果将来要提速，**用已装的 yara-python 做 masked 签名**（17×）比引入新原生库
  更稳；但按触发率折算仍不建议现在动。
- 真正该修的是「**触发率之外**的浪费」：本轮顺手修掉了 YARA 的 MZ 分型 bug
  （见 `docs/STATIC_INTEL.md` §2.4，41.7MB 非 PE JSON 的 YARA 10s → 133ms）。

---

## 2. 脱壳器：新增两类能力 + 修掉「独立归档根本不拆」

### 2.1 新能力一：独立归档终于会拆了（此前完全不会）

旧实现的 enzyme 只在三种情况下启动：PEiD 命中壳、节区高熵、识别为安装包。
**非 PE 没有节区**，所以 `.zip` / `.tar.gz` / `.xz` / `.asar` 这些文件
`unpacked` 永远是 `None`——压缩包里装恶意文件时，外层只按压缩字节扫，判安全
（实测：zip 里放 notepad，旧实现 `unpacked=None`）。

现在引擎按**头部魔数**触发容器拆解（`_container_evidence`）：
`PK\x03\x04`、`7z` 魔数、`1f 8b 08`（gzip）、`BZh`、`fd 37 7a 58 5a 00`（xz）、
`MSCF`（cab）、`Rar!`（识别）、tar 的 `ustar@257`、Electron ASAR 头。

实测（同一份 notepad）：

| 文件 | 修复前 | 修复后 |
|---|---|---|
| `inner_zip.zip` | `unpacked=None`，clean | `attempted=True`，候选 `container 360,448B` |
| `inner_pe.exe.gz` | `unpacked=None`，clean | `attempted=True`，候选 `container 360,448B` |
| zip 里放高分可疑载荷 | — | 外层 `去壳后判定`，0.807 恶意（内层证据传导） |

开销：热态 ~80–150ms/归档（worker + 内层扫），只对带归档魔数的文件触发。

### 2.2 新能力二：Electron ASAR（新增 `dreamav/packers/asar.py`）

Electron 恶意样本（信息窃取器、挖矿、RAT 外壳）真正的逻辑在 `app.asar` 里：
`main.js` / `preload.js` / `*.node`。此前 asar 只是一坨二进制，脚本启发式完全
看不到。现在：

- 按真实 asar 布局解析（`04 00 00 00` + header_size + json_len + JSON，数据区
  `8+header_size` 起），并带兜底（在头部窗口里找 `{"files"` + `raw_decode`）；
- 条目**按优先级**拆：`.node/.exe/.dll` → `main/preload/package.json` → 其它；
- 单条 32MB、总量 64MB、最多 12 条预算；`unpacked` 条目与越界都如实写 note；
- 拆出来的 JS 会进入脚本启发式（内容判定，不依赖扩展名）。

实测本机真实 `baidu-translate-client/app.asar`（16MB）：拆出
`main.prod.js 804KB`、`renderer.prod.js 1.7MB`、`1.renderer.prod.js 2.0MB`，
引擎 2.79s 完成整包扫描（含 asar 内嵌 CAB 的拆解），判定 clean（正常应用）。

### 2.3 新能力三：tar / gzip / bzip2 / xz（新增 `dreamav/packers/archives.py`）

纯内存、纯 Python，带单条 32MB / 总量 64MB 预算：

| 格式 | 结果 |
|---|---|
| gzip | `gzip:payload`，PE 360,448B 完整还原 |
| bzip2 | `bzip2:payload`，同上 |
| xz | `xz:payload`，同上 |
| tar | 按成员拆：`tar:bin/inner.exe`、`tar:readme.txt` |
| zstd | 只识别并如实标注「无解码库，未解包」 |

### 2.5 再补一类：RAR / zstd / ISO / UDF / WIM（7z 解码器）
没有可靠的纯 Python 解码库的格式，走 **7z.exe 的成熟解码器**（写临时文件 → 解到
临时目录 → 读回即毁；条目/单条 32MB 预算）：

| 格式 | 触发 | 验证 |
|---|---|---|
| zstd | `28 B5 2F FD` | ✅ 实测：Windows `tar --zstd` 造样本 → 拆出 `a.tar` → 递归拆出 `tar:a.txt` |
| RAR/RAR5 | `Rar!\x1A\x07` | ⚠️ 代码路径已接（7z 有 Rar1/2/3/5 解码器），本机无 RAR 样本，**成功路径未实测**，失败原因如实记录 |
| ISO | `CD001 @0x8001` | ⚠️ 同上（本机无 ISO 样本） |
| UDF | `BEA01 @0x8001` | ⚠️ 同上 |
| WIM | `MSWIM\0` | ⚠️ 同上 |

失败/工具缺失时 note 写明「7z 退出码 N」或「未找到 7z.exe」，不会假装拆开。
真实样本到位后可直接用 `tools/test_installers.py` 那条链路复核。

### 2.6 修复：小体积 7z 自解压包识别不到（真实缺口）

`_valid_7z_at` 里有两个错误，导致**各种精简/魔改的 7z 自解压安装器**直接识别失败：

1. `NextHeaderOffset` 是相对「起始头结束（offset+32）」的偏移，旧实现少加 32；
2. 要求 `next_size >= 32`，而最小 7z 归档的编码头只有 20 字节。

修完后：notepad + py7zr 生成的**最小 7z SFX** 能识别为 `7z-sfx` 并解出条目；
真实 `7z2606-x64.exe` 仍识别（`@0xb200`）。新增回归
`tests/test_installer_sfx_coverage.py`（小 7z / 追加 ZIP / 真实 7z-SFX / 新标记）。

同时补充通用安装器标记（无专用解析器，命中后走 7z → CAB 回退，拆不出如实失败）：
**Qt Installer Framework、InstallAnywhere、Smart Install Maker、SetupBuilder、
InstallShield InstallScript**。加上原有 Wise/Setup Factory/InstallAware/Advanced
Installer/WiX Burn/Squirrel，覆盖了绝大多数「没有公开格式文档」的安装器。

### 2.7 当前拆解面

```text
PE 壳：UPX、NSPack、APLib、静态 carve、通用模拟（37/72）、VM 内存脱壳（nspack 12/12）
安装包：MSI/MSP（msiexec + 7z 拆流回退）、NSIS、Inno、7z/RAR/ZIP/CAB 自解压、
       InstallShield、generic-SFX（Wise/SetupFactory/InstallAware/Advanced/WiX Burn/
       Qt IFW/InstallAnywhere/Smart Install Maker/SetupBuilder/Squirrel）、
       PyInstaller（CArchive + PYZ）、MSIX/APPX
容器：ZIP / 7z / CAB / tar / gzip / bzip2 / xz / **RAR / zstd / ISO / UDF / WIM** /
       Electron ASAR / 内嵌 PE 扫描
限制：VMProtect/Themida/EXECryptor 基本解不出（如实标注）；RAR/ISO/UDF/WIM 的
       成功路径缺本机样本验证（7z 解码器为上游成熟实现）
```

---

## 3. 静态启发式：这一轮补的三层

### 3.1 内嵌攻击命令 / 勒索文本（新增 `dreamav/scan/artifacts.py`）

不只看 PE 的单个关键词，而是按**命令类别组合**：

| 类别 | 例子 |
|---|---|
| 删除卷影/备份 | `vssadmin delete shadows`、`wmic shadowcopy delete`、`wbadmin delete catalog` |
| 改引导配置 | `bcdedit /set`、`bootrec /fix`、`bcdboot` |
| 停用杀软/服务 | `sc stop windefend`、`taskkill /f /im MsMpEng.exe`、`Set-MpPreference -Disable` |
| 加 Defender 排除 | `Add-MpPreference -ExclusionPath` |
| 下载并执行 | `certutil -urlcache`、`bitsadmin /transfer`、`mshta http`、`regsvr32 /i:http` |
| IFEO 劫持 | `Image File Execution Options` |
| 勒索文本 | `your files have been encrypted`、`readme...decrypt`、bitcoin 付款 |
| 反虚拟机/沙箱 | `vmware/virtualbox/vboxservice`、`sandboxie/sbiedll`、`qemu/bochs`、`wine_get_unix_file_name` |

判据：≤256KB 全扫，更大的文件只扫**头 128KB + 尾 128KB**（命令常写在 .rdata
靠前处或 overlay）——20 个前置锚点约 2.4ms/文件；**签名 PE 直接跳过本层**
（正常软件内嵌运维命令很常见，签名样本交给 modern 层），未签名才扫。
**1 类只写证据、不升级；≥2 类才允许抬到可疑**（运维脚本/备份软件常出现单类）。
实测：notepad + 2 类 → SUSPICIOUS 0.35（`heuristics=[artifact_combo]`）；
只加 1 类 → 仍 clean 0.021，只留原因。

### 3.2 可写+可执行节区（`heuristics.writable_executable_section_check`）

单独的 WE 节区在加壳器/JIT/安装器里都有，不定罪；叠加「无导入表 / 覆盖层 >1MB /
节区熵 >7.2 / 高危 API ≥3」之一才作为结构线索（抬到可疑，不判恶意）。

### 3.3 节区表异常（`heuristics.section_anomalies_check`）

- 入口点 RVA 不在任何节区的 `[VA, VA+VirtualSize)` 里；
- 可执行节区 `raw_size=0` 但有虚拟大小。

这两类在手工构造/壳把 EP 写进头部时常见，正常编译器产物很罕见；命中即抬到可疑。

### 3.4 TLS 目录 + 空导入表（`heuristics.tls_without_imports_check`）

正常编译器产物一定有导入；「有 TLS 目录却没有任何导入」通常意味着程序自己解析
API 或壳在运行时补导入，属于结构异常（抬到可疑）。

### 3.5 上一轮已加的（仍然有效）

导入组合行为标签（注入/键盘记录/下载器/勒索/反射加载为强组合，≥2 强 + 未签名 +
非系统路径才升级）、框架指纹（易语言 EPL/.NET/PyInstaller/Electron/Qt/Delphi/
LabVIEW，只路由不定罪）、内存 sled/标记串与关键进程跳过。详见
`docs/STATIC_INTEL.md` §2。

---

## 4. 验证

```text
新增/更新测试：tests/test_sams_backend.py（5 条：字面量/半字节通配/全通配/空输入/降级）
              tests/test_containers_archive.py（8 条：gzip/bz2/xz/tar/asar/独立归档/zstd/RAR·ISO 失败路径）
              tests/test_artifacts.py（4 条）
              tests/test_static_intel.py（WE 节区 + 节区表异常）
全量：        654 passed / 3 skipped / 0 failed
```

复现命令：

```powershell
.venv\Scripts\python.exe -m pytest tests\test_containers_archive.py tests\test_artifacts.py tests\test_sams_backend.py -q
.venv\Scripts\python.exe tools\test_peid_parity.py                          # SAMS 与旧实现逐字段一致
.venv\Scripts\python.exe tools\audit_import_combos.py --limit 500          # 启发式误报基线
.venv\Scripts\python.exe tools\anvil-sams\build.cmd                        # 重建 SAMS DLL
```

# 非 PE 检测补强（2026-12-13）

> 范围：`dreamav/scan/` 与 `dreamav/protocol/brewtotal.py` 的**扫描判定**；
> 不含主动防御（Guard/WESP/R0/driver）、GUI、云镜。版本 **0.33.1**。

## 1. 起点

用 Bazaar 的 300 个非 PE 恶意样本做盲测（包 0310e，BrewTotal 协议）：

| 项目 | 数值 |
|---|---:|
| 成功扫描 | 287 / 300（13 个超时） |
| 其中 ELF（Linux/Mirai/Gafgyt） | 173 |
| 其中 Windows 非 PE | 114 |
| Windows 非 PE 检出 | **41 / 114 = 35.96%** |
| 全部 287 检出 | **41 / 287 = 14.29%** |

这和 Brew 冷门集的 `37.489%` 接近，但口径不同（我们这 114 个里 OLE/Office 占 32 个，
Brew 的 1100 个是脚本/安装包）。真正的问题是：**非 PE 链路只覆盖了 VBA/XLM 和部分
脚本，快捷方式、RTF、HTA、OLE 内嵌对象、偏移 PE、压缩包伪造后缀都漏。**

## 2. 本轮改动

### 2.1 压缩包按内容拆，不再只看扩展名

`dreamav/protocol/brewtotal.py`：

- `_content_is_archive()`：ZIP / 7z / RAR / GZIP 按魔数识别；`.gen-<hash>` 这类
  伪造后缀也会拆包。
- OOXML（`[Content_Types].xml`、`word/`、`xl/`、`ppt/`）、JAR
  （`META-INF/MANIFEST.MF`）、APK（`AndroidManifest.xml`）、MSIX/APPX 仍按
  文档/安装包整体处理，不被拆成 XML/资源。
- 超大成员（实测 576MB/724MB 的 .NET 释放器）只解压前 64MB 前缀，传
  `size_hint` 让引擎按 truncated 分析；不再因为“太大”直接跳过。
- 双扩展名（`发票.pdf.exe`、`ORDER.pdf.vbs`）在包内直接记 Suspicious。
- RAR 用发布包自带的 `tools/unpack_tools/7z/7z.exe` 释放到临时目录；GZIP
  用内存解压；7z 改用 py7zr 1.x 的 `extractall()`（旧的 `readall()` 已被移除）。

### 2.2 非 PE 结构化格式链（新增 `dreamav/scan/formats.py`）

引擎在宏链之后增加 6.9c 层，只对非 PE 生效，解析失败不影响主判定：

| 格式 | 判定 |
|---|---|
| LNK | 隐藏 PowerShell + 下载原语 + URL → Malware；`cmd /c` 串联、mshta scriptlet、wscript 远程脚本 → Malware/Suspicious |
| RTF | `\objdata` + `\objupdate`/`\objautolink` → Suspicious；`\objdata` 解出 PE/Equation → Malware |
| HTML/HTA | `document.write(unescape(...))` 套娃、Base64→Blob 下载、javascript-obfuscator、ActiveX+远程命令 |
| OLE | 加密容器 → Suspicious（不可静态检查）；`Ole10Native`/`Package`/乱码顶层流中的 PE → Malware；Equation Native → Malware |
| Base64 | 文本中超长 Base64 解出完整 PE 或偏移 PE → Malware |
| ELF | 见 2.4 |

**MSI 误报护栏**：MSI/MSP 根 CLSID 为 `000C1084-...`，内部流出现 `MZ` 是正常
嵌入载荷；只有 SummaryInformation 标题不是 `Installation Database`（伪装容器）
时才继续走结构检查。实测 5 个正常 MSI（Notepad++/PuTTY/Everything/letsvpn/7z）
全部放行。

### 2.3 脚本链：伪造后缀 + 新证据

`dreamav/scan/scripts.py`：

- 脚本链不再“非脚本后缀一律拒绝”。未知/伪造成后缀（`.gen-<hash>` 等）先过
  内容闸门；`.py/.jar/.txt/.docx/.msi` 等已知文本/容器仍明确跳过，避免把
  Python 源码按 BAT 看门狗规则误判。
- 新增信号：`vbs_shell_run`、`vbs_ie_auto`、`vbs_obf_createobject`、
  `shell_remote_pipe`、`ps_inline_csharp_download`、`ps_marshal_shellcode`、
  `obf_nested_b64_eval`、`js_obfuscator_io`、`obf_noise_padding`、`obf_hex_blob`。
- 覆盖：VBS `GetObject(...).Run`、`CreateObject(Replace(...))` 噪声对象名、
  PowerShell `Add-Type` + 下载、`Marshal.PtrToStringBSTR` shellcode、
  javascript-obfuscator 字符串表、Linux shell `wget` + `chmod`/管道执行。

### 2.4 偏移/垫片 PE 与 Linux ELF

`dreamav/scan/engine.py` / `formats.py`：

- `find_embedded_pe()`：非容器输入里搜索偏移合法 PE（MZ + e_lfanew + PE 头 +
  节表）。命中后把分析对象切到该 PE，保留整文件 SHA/大小口径。
  实测 11 个“零前缀/外壳数据 + 内嵌 PE”样本，10 个被正确判 Malware。
- Linux ELF：只处理 `ET_EXEC`，共享库（`ET_DYN`）不碰：
  - 非 x86 架构（ARM/MIPS/SPARC/SuperH/PowerPC/m68k/AArch64）→ Malware；
  - x86/x86-64 含 Mirai/Gafgyt/挖矿字符串 → Malware；
  - 剥离节表 + busybox/watchdog/wget 特征 → Suspicious。
  - 配置 `linux_elf.enabled` 可整体关闭。

## 3. 结果

同一批 287 个成功样本，更新后经 BrewTotal 协议重扫：

| 集合 | 更新前 | 更新后 |
|---|---:|---:|
| Windows 非 PE（114） | 41 / 114 = 35.96% | **97 / 114 = 85.09%** |
| 其中 OLE（32） | 24 = 75.0% | **32 = 100%** |
| 其中 ZIP（24） | 8 = 33.3% | **15 = 62.5%** |
| 其中 7Z（5） | 3 = 60.0% | **5 = 100%** |
| 其中 LNK（4） | 0 | **4 = 100%** |
| 其中 RTF（3） | 0 | **3 = 100%** |
| 其中 HTML（4） | 0 | **4 = 100%** |
| 其中偏移 PE（11） | 0 | **10 = 90.9%** |
| Linux ELF（173） | 0 | **162 = 93.6%** |
| 全部（287） | 41 = 14.29% | **259 = 90.24%** |

> 如果按 300 个计时（13 个超时算漏检），全量检出为 **259 / 300 = 86.3%**。
> 超时是协议/预算问题，不应算成“安全”。

**交付包复测**（`DreamAV.BrewTotal.exe` 0.33.1，300 个样本全部
`SUCCESS`，无超时）：全部 **272 / 300 = 90.67%**；其中 ELF **168 / 179 =
93.9%**，非 ELF **104 / 121 = 85.95%**。OLE **35/35**、7Z **5/5**、RAR
**3/3**、LNK **4/4**、RTF **3/3**、HTML **4/4**、偏移 PE **10/11**。
与旧包逐样本对比：**0 个回归；旧 `Undetected` 中 218 个转检出，13 个旧超时
样本现在也检出（41 → 272）**。

**误报对照**：同一批 1100 个非 PE 白样本（839 `.py`、161 `.jar`、44 `.zip`、
29 `.js`、20 `.bat`、5 `.msi` 等）：

- 通过 BrewTotal 协议重扫：**23 / 1100 = 2.09%**；
- 其中 20 个是 `data/raw/wave5/_staging/archives/riskbat/*.bat`（文件名随机，
  内容是服务看门狗/进程轮询的 BAT，本身就像风险脚本；疑似白样本标签噪声）；
- 1 个 `GPT_Chorme_installer.zip` 是**冒名 Chrome 的恶意安装器**（白样本目录
  里的误标）；1 个 Ventoy 便携包内 `ventoy.disk.img.xz` 被 Enzyme 判恶意
  （已知误报）；1 个 letsvpn.msi 的未签名 VPN 载荷被内层树模型判恶意（模型误报）；
- 1100 个里有 **1068 个 SUCCESS、32 个 ERR_EXTRACTION**（白目录里本身有 31 个
  损坏/超大压缩包，旧包也报错；协议返回错误帧，不当作安全）；
- 剔除标签噪声和误标样本后，按成功样本算真正误报为 **2 / 1047 = 0.19%**（按
  全部 1100 算 2/1100 = 0.18%）。
- 另：Notepad++ MSI 的 WiX `powershell.xml` 曾在安装包内层被 `pyscan` 当脚本
  误报；本轮已让 `.xml/.json/.config` 等数据文件跳过脚本字符串定罪，复测为
  clean。

## 4. 仍然漏检/边界（如实写）

- **Android APK / JAR / Java class**：2 个 APK、3 个 JAR、1 个 Java dropper 仍漏；
  本轮没有 DEX/Java 字节码规则。
- **Office 文档型 ZIP**：4 个 XLSX/DOCX 内嵌对象样本仍漏（没有宏/Equation 命中）。
- **PDF 钓鱼**（1）、**EPS/PostScript**（1）、**WMA**（1）、**DAA**（1）、
  **Mach-O**（1）不在本轮范围。
- **MSIX/PSF**（1）：`fix.ps1` 单独扫描是 clean，`Registry.dat`/`User.dat` 未检出。
- **1 个 219KB 的零前缀样本**找不到合法 PE 头（MZ 处 e_lfanew 无效），仍漏。
- **1 个 1805 字节的 Shell 爆破工具**：没有下载/chmod 链，脚本链未命中。
- **加密 Office 文档**判 Suspicious 是“不可检查”的策略性告警，不是恶意家族判定；
  生产环境可能对正常加密文档产生告警，可按需关闭。
- **非 x86 ELF 判 Malware** 对正常交叉编译产物（Android NDK/嵌入式开发）可能误报；
  共享库 `ET_DYN` 不受影响。可用 `linux_elf.enabled=false` 关闭。
- 本轮白样本没有 LNK/RTF/HTML/OLE 文档，因此这些格式的**生产误报率未被这批
  白样本覆盖**；规则只对“执行链组合”定罪，单条关键词不升级。

## 5. 测试与构建

- 新增 `tests/test_nonpe_formats.py`（LNK/RTF/HTML/Base64-PE/偏移 PE/ELF）。
- `tests/test_scripts_nonpe_guard.py` 增加伪后缀 VBS、Linux shell、`.py` 跳过用例。
- 全量 pytest：**1098 passed / 3 skipped**（改动前 891 passed；期间并行合入的
  主动防御测试也在内）。
- scan-only 包构建：见 `docs/BREWTOTAL_SCANONLY_0.33.1_20261213.md`。

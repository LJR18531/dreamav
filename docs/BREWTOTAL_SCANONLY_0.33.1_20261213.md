# BrewTotal 扫描专用包（2026-12-13，0.33.1 非 PE 补强版）

> 引擎：**DreamAV 0.33.1** · 架构：**LJR&YJH Center**
> 基于 0.29.1 scan-only 包结构；本轮合入非 PE 检测补强（见
> `docs/NONPE_DETECTION_20261213.md`）。不含 Guard/WESP/R0/driver/GUI/URL/
> CloudMirror/sandbox。

## 产物

| 项目 | 值 |
|---|---|
| 目录 | `D:\brewtotal_scanonly_0331c\final\DreamAV` |
| 目录大小 | **320,475,300 B（305.63 MiB）/ 885 文件** |
| ZIP | `D:\brewtotal_scanonly_0331c\final\DreamAV.zip` |
| ZIP 大小 | **139,248,727 B（132.80 MiB）** |
| ZIP SHA256 | **3371C22BD78C3DDAC7F1E3E254F199FAD404636EA031F29F268DA27DAFB53D0F** |
| exe | `DreamAV.BrewTotal.exe`，`engine_version=0.33.1` |
| 构建 | PyInstaller 6.22.3 onedir + `packaging/prepare_brewtotal_scanonly.ps1 -Zip` |

## 本轮新增

- `dreamav/scan/formats.py`：LNK / RTF / HTML-HTA / OLE / Base64-PE / Linux ELF。
- `dreamav/scan/scripts.py`：伪造后缀内容闸门 + VBS/JavaScript/PowerShell/
  Linux shell 新证据。
- `dreamav/protocol/brewtotal.py`：ZIP/7z/RAR/GZIP 按魔数拆包；OOXML/JAR/APK/
  MSIX 排除；超大成员 64MB 前缀；双扩展名；修复 `ERR_EXTRACTION` 后
  `KeyError: engine_metadata` 导致的**一请求两帧/协议串位**。
- `dreamav/scan/pyscan.py`：`.xml/.json/.config` 等数据文件不再按脚本字符串定罪
  （修复 Notepad++ MSI 的 WiX `powershell.xml` 误报）。

## 验证

- **官方自检：17/17 PASS**
  （`test-engine-protocol.ps1`，报告 `data/reports/brewtotal_official_selftest_final_0331c.txt`）
- **协议冒烟：14/14 PASS**
  （`data/reports/brewtotal_protocol_smoke_final_0331c.json`）
  - `engine_version=0.33.1`；notepad.exe → Benign；applogrs.dll → Malware；
    adoc.exe → Undetected；缺失文件/URL/坏 JSON/未知 command/EXIT 全部符合规范。
- **非 PE 黑样本 300（Bazaar）**：
  - 300/300 `SUCCESS`（无超时、无 DESYNC）
  - 检出 **272/300 = 90.67%**
  - 其中 ELF **168/179 = 93.9%**；非 ELF **104/121 = 85.95%**
  - 与旧包逐样本对比：**0 回归；旧 `Undetected` 中 218 个转检出，13 个旧超时
    样本现在也检出（41 → 272）**
  - 结果：`data/reports/package_black_after_c.jsonl`
- **非 PE 白样本 1100**：
  - 1068 `SUCCESS` / 32 `ERR_EXTRACTION`（后者是白目录里 31 个损坏/超大压缩包，
    旧包同样存在；协议返回错误帧，不当作安全）
  - 告警 **23 / 1100 = 2.09%**（按成功样本 23/1068 = 2.15%）
  - 23 个中：20 个 `wave5/_staging/archives/riskbat/*.bat` 疑似标签噪声；
    1 个 `GPT_Chorme_installer.zip` 是误标为白样本的恶意冒名 Chrome 安装器；
    真正误报 2 个（Ventoy 内 `ventoy.disk.img.xz`、letsvpn.msi 内层 VPN 载荷）
    = **2/1047 = 0.19%**
  - 结果：`data/reports/package_white_after_c.jsonl`

## 速度

- 冷启动官方自检 **2.2s** 左右；notepad.exe 扫描 **0.12–0.19s**。
- 300 个非 PE 黑样本顺序扫描 **145s**（含拆包/ELF/RTF/OLE）。
- 1100 个白样本顺序扫描 **183s**（含 44 个 ZIP 拆包）。

## 边界

- 仍是**静态扫描**，不执行样本；LNK/RTF/OLE/ELF 的判定是证据组合，不是沙箱。
- Android APK/JAR/Office 文档型 ZIP、PDF 钓鱼、EPS/WMA/DAA/Mach-O 仍漏；
  详见 `docs/NONPE_DETECTION_20261213.md` §4。
- 加密 Office 文档判 Suspicious 是“不可检查”告警；`linux_elf.enabled=false`
  可关闭 ELF 层。
- 未实际上传 BrewTotal；只生成独立包。

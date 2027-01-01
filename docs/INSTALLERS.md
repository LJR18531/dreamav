# 安装包拆解（Enzyme 第 1 层扩展）

> 本文所有数字都来自 **2026-11-14 本机真实运行**，不是估算。
> 复现脚本：`tools/test_installers.py`；原始结果：`data/cache/installers/test_installers_report.json`。
> 运行环境：Windows，Python 3.12.4，7-Zip 26.06 (x64)，innoextract 1.9，系统自带 `msiexec.exe`。

---

## 1. 结论：能拆什么、拆不了什么

| 类别 | 状态 | 依据 |
|---|---|---|
| **MSI** | ✅ 真实样本成功 | `msiexec /a`（Windows 自带）；`36915.msi` 解出 5 个文件 / 2 个 PE |
| **NSIS** | ✅ 真实样本成功 | 官方 `7z.exe`（完整版带 Nsis 解码器）；`4.19107火绒.exe` 解出 6 个文件 / 5 个 PE |
| **Inno Setup（较旧版本）** | ✅ 真实样本成功 | `innoextract 1.9`；`K7j9aS6dM3J.exe` 解出 30 个文件 / 2 个 PE |
| **Inno Setup（6.2+ / 改动过的包）** | ❌ 识别成功、解包失败 | `letsvpn.world-2026.exe`：`Unexpected setup loader revision: 2` / 校验和不匹配 |
| **7z 自解压 EXE** | ✅ 真实样本成功 | 官方 7-Zip 安装包 `7z2606-x64.exe`：107 个文件 / 9 个 PE |
| **RAR 自解压 EXE** | ⚠ 机制已验证，无真实 SFX 样本 | 7-Zip 完整版含 Rar/Rar5 解码器；用「PE + 真实 RAR」合成样本验证 |
| **ZIP 自解压 EXE** | ⚠ 机制已验证，无真实 SFX 样本 | `zipfile` 按内嵌 ZIP 偏移精确解析；合成样本解出 2 个文件 |
| **CAB 自解压 EXE** | ⚠ 机制已验证，无真实 SFX 样本 | `expand.exe -I`；合成样本解出 1 个文件 |
| **InstallShield** | ⚠ 仅启发式识别，未用真实样本验证 | 7z 尝试 + 内嵌 CAB 回退；没有可靠的通用解包器 |
| MSIX / AppX / WiX Bundle | ❌ 未实现 | 不在这轮范围 |
| 16 位 NE 安装包 | ❌ 未实现 | 识别只接受 PE（`MZ` + `PE\0\0`） |
| 加密 / 自定义格式安装包 | ❌ 拆不开就报失败 | 例：`3.7火ifenerm.exe`（火绒系自定义包）未识别 |

---

## 2. 格式识别与结构校验

识别优先级：**MSI → NSIS → Inno Setup → InstallShield → 7z/RAR/ZIP/CAB 自解压**。

只看字符串会误报：`kernel32.dll` 里就有 Windows 安装包兼容性字符串表
（`NullsoftInst`、`idska32`、`InstallShield.Setup`、`Rar!`）。因此实现了结构校验：

| 格式 | 识别条件（全部满足才算） |
|---|---|
| MSI | CFB/OLE 魔数 `D0CF11E0A1B11AE1`；路径 API 用 `.msi/.msp/.msm` 扩展名兜底，内存 API 再要求出现 `Windows Installer` / `Microsoft Installer`（ASCII 或 UTF-16） |
| NSIS | PE 且非 DLL；前 4MB 内有连续的 `0xDEADBEEF` + `NullsoftInst`（或 `NullSoftInst`） |
| Inno Setup | PE 且非 DLL；前 16MB 内有 `Inno Setup Setup Data` 或 `rDlPtS02`；`idska` 单独出现**不采信**，只有和 Inno 上下文同窗出现才采信 |
| InstallShield | PE 且非 DLL；前 512KB 内有 `InstallShield` / `ISSetup` 等字符串（启发式，见限制） |
| 7z SFX | PE 且非 DLL；`7z` 魔数要满足版本字节 `0.y`、下一头偏移/大小合法，且偏移 ≥ PE 镜像末尾（overlay） |
| RAR SFX | PE 且非 DLL；RAR4 `Rar!\x1A\x07\x00` 或 RAR5 `Rar!\x1A\x07\x01\x00`，且偏移 ≥ overlay |
| ZIP SFX | PE 且非 DLL；局部头 + 中央目录/EOCD 结构能对上，且偏移 ≥ overlay |
| CAB SFX | PE 且非 DLL；`MSCF` 头字段（保留位、cabinet 大小、文件夹/文件数）合法，且偏移 ≥ overlay |

实测误报：随机抽 400 个 `C:\Windows\System32` 下的 PE 文件（dll/exe/sys/cpl/ocx）
做字节识别，**0 个误报**，平均 **0.52 ms/文件**（约 1,020 MB/s）。

---

## 3. 工具获取（不装系统、不改 PATH）

```powershell
.venv\Scripts\python.exe tools\fetch_unpack_tools.py
```

工具全部落在 `tools/unpack_tools/`，来源与校验记录在 `tools/unpack_tools/manifest.json`：

| 工具 | 路径 | 版本 | 来源 |
|---|---|---|---|
| 7z.exe | `tools/unpack_tools/7z/7z.exe` | 7-Zip 26.06 (x64) | 官方安装包 `7z2606-x64.exe` |
| 7z.dll | `tools/unpack_tools/7z/7z.dll` | 26.06 | 同上（必须与 7z.exe 同目录） |
| 7zr.exe | `tools/unpack_tools/7z/7zr.exe` | 7-Zip (r) 26.06 | 官方直链，仅用于引导解包 |
| innoextract | `tools/unpack_tools/innoextract/innoextract.exe` | 1.9 | 官方 GitHub release |
| msiexec | `C:\Windows\System32\msiexec.exe` | Windows 自带 | 不下载 |

### 3.1 真实踩坑（都已实测，不是猜测）

1. **任务书里的 `https://www.7-zip.org/a/7z2408-extra.7z` 已经 404**。
   2026-11 官网当前版本是 26.06，旧 24.08 文件已下架。
2. **官方 `*-extra.7z` 用 BCJ2 滤镜，py7zr 1.1.4 解不了**：
   `UnsupportedCompressionMethodError: BCJ2 filter is not supported by py7zr`（26.06 和 23.01 都实测过）。
3. **就算解出 extra 里的 `7za.exe`，它也不支持 NSIS**：
   实测 `7za.exe` 对 NSIS 安装包报 `Cannot open the file as archive`；
   NSIS 解码器在完整版 `7z.dll` 里，`7za` 是精简独立版。
4. 因此改为可复现的官方引导链：
   **官方 `7zr.exe`（直链）→ 解官方 7-Zip 安装包（不执行安装包）→ `7z.exe` + `7z.dll`**。
   实测成功解出 107 个文件，`7z i` 确认包含 `Nsis` / `Rar` / `Cab` / `Zip` / `7z` 解码器。

### 3.2 网络失败处理

- 下载默认走系统代理，失败自动切直连（本机曾出现代理劫持外网/本地请求）；
- 每个文件重试（`--retries`，默认 3 次），失败如实打印并返回非零；
- 已存在且自检通过的工具跳过下载（`--force` 可强制重下）；
- MSI 不依赖网络，`msiexec` 缺失会明确报错。

工具许可：7-Zip 为 LGPL（含 unRAR 限制），innoextract 的 Boost/liblzma/libstdc++ 许可见
`tools/unpack_tools/innoextract/license/`。分发前请按各自许可证处理。

---

## 4. API

```python
from dreamav.packers.installer import (
    UnpackedEntry, InstallerReport, InstallerFormat,
    detect_installer, detect_installer_file,
    unpack_installer, unpack_installer_report, unpack_installer_bytes,
    tool_status,
)
```

| 接口 | 说明 |
|---|---|
| `unpack_installer(path, max_entries=2000, max_total_bytes=256MB) -> list[UnpackedEntry]` | 统一入口；失败返回空列表 |
| `unpack_installer_report(path, ...) -> InstallerReport` | 完整报告：`failed` / `partial` / `reason` / `elapsed_ms` / `detect_ms` / `tool` / 条目 |
| `unpack_installer_bytes(data, suffix=".exe", ...) -> InstallerReport` | 内存字节版，供 Enzyme 使用；源文件和解包目录一起清理 |
| `detect_installer(data, filename=None) -> InstallerFormat \| None` | 内存识别 |
| `detect_installer_file(path) -> InstallerFormat \| None` | 按文件识别（带结构校验） |
| `tool_status()` | 真实工具路径/版本/可用性 |

`InstallerReport.to_dict()` 包含：格式、证据、工具、条目数、PE 数、总字节、
`failed`、`partial`、失败原因、耗时、跳过原因。

可选参数：

- `max_entries=2000`：最多读回多少个条目；
- `max_total_bytes=256MB`：读回总字节上限；默认单条上限等于总上限（否则大载荷会被一刀切掉）；
- `max_entry_bytes`：单条独立上限；
- `timeout=120s`：每个外部进程的超时；
- `temp_dir`：默认 `data/cache/installers`；
- `tools_dir`：默认 `tools/unpack_tools`；
- `allow_msiexec=True`：设为 `False` 时不运行 msiexec（见安全边界）。

---

## 5. 安全边界（病毒分析场景）

1. **只解包，不执行安装包，也不执行解出来的任何程序**；解出的 PE 只做读取与检测。
2. 所有外部进程带超时；超时用 `taskkill /PID <pid> /T /F` 杀掉**整个进程树**。
3. 临时目录在 `data/cache/installers` 下，`finally` 删除；解包失败也清理。
4. 三重上限：条目数、总读取字节、单条字节；解包工具自身写盘不受单条上限约束，
   但读回检测时严格截断，避免把几百 MB 全部塞进内存。
5. **不修改系统 PATH / 注册表 / 启动项**；工具只在 `tools/unpack_tools/` 内。
6. 识别阶段要求 **非 DLL + PE overlay + 结构校验**，避免把 `kernel32.dll`
   这类带安装包字符串表的系统文件误判成安装包。
7. `expand.exe` 使用 `-I`（忽略目录结构），避免恶意 CAB 用 `..\` 路径写出临时目录。
8. **MSI 的额外风险**：`msiexec /a` 是管理安装，不会生成普通安装的注册表启动项，
   但 Windows Installer 仍会处理 MSI 逻辑；恶意 MSI 的 CustomAction 有机会执行。
   对不受信任样本建议：
   ```powershell
   $env:DREAMAV_INSTALLER_MSIEXEC = "0"   # 禁用 msiexec，退到 7z 拆流 / expand 拆 CAB
   ```
   该模式下实测 `36915.msi` 由 `7z` 解出 4 个流：`AltPayload`、`DllPayload`、`ExePayload`、`LnkPayload`
   （语义是「拆流」，不是完整安装树）。默认仍保留 msiexec 路径以满足检测完整性。

环境变量开关：

| 环境变量 | 作用 |
|---|---|
| `DREAMAV_INSTALLER_UNPACK=0` | 完全关闭 Enzyme 安装包层 |
| `DREAMAV_INSTALLER_MSIEXEC=0` | MSI 不跑 msiexec，改用 7z / expand 回退 |
| `DREAMAV_UNPACK_TOOLS` | 覆盖工具根目录 |
| `DREAMAV_7Z` / `DREAMAV_INNOEXTRACT` | 覆盖单个工具路径 |
| `DREAMAV_INSTALLER_TEMP` | 覆盖解包临时根目录 |

---

## 6. 真实安装包实测结果

样本与结果来自 `tools/test_installers.py` 真实运行（2026-11-14 17:52）。

| 样本 | 大小 | 识别 | 工具 | 条目 | PE | 读入字节 | 解包+读回 | 总墙钟 | 结果 |
|---|---:|---|---|---:|---:|---:|---:|---:|---|
| `D:\LJR\20260419\852486\36915.msi` | 2,269,184 | MSI | msiexec | 5 | 2 | 2,958,499 | 1,143 ms | 1,161 ms | ✅ 成功 |
| `D:\LJR\20260419\4.19107火绒\4.19107火绒.exe` | 226,232,022 | NSIS | 7z 26.06 | 6 | 5 | 231,131,152 | 2,015 ms | 2,078 ms | ✅ 成功 |
| `D:\LJR\20260419\K7j9aS6dM3J\K7j9aS6dM3J.exe` | 118,729,473 | Inno | innoextract 1.9 | 30 | 2 | 125,455,900 | 2,183 ms | 2,304 ms | ✅ 成功 |
| `D:\LJR\20260419\letsvpn.world-2026\letsvpn.world-2026.exe` | 115,211,432 | Inno | innoextract 1.9 | 0 | 0 | 0 | 36 ms | 79 ms | ❌ 解包失败（版本不支持） |
| `D:\LJR\20260419\3.7火ifenerm\3.7火ifenerm.exe` | 114,728,327 | 未识别 | - | 0 | 0 | 0 | 0 ms | 206 ms | ⚠ 不是受支持格式 |
| `tools/unpack_tools/_downloads/7z2606-x64.exe` | 1,659,704 | 7z SFX | 7z 26.06 | 107 | 9 | 5,899,436 | 345 ms | 420 ms | ✅ 成功 |

补充事实：

- MSI 解出的 5 个文件：`36915.msi`（32,768 字节的管理安装输出文件）、`sysinfo/7z.dll`、`sysinfo/7z.exe`、
  `sysinfo/altera.7z`、`sysinfo/lnk.7z`。内层 7z 会继续参与递归检测。
- NSIS 解出的 6 个文件中，最关键的两个是 **161,044,416 字节的 `AweSun_x16_x64_16.3.0.29006.exe`**
  和 **67,974,896 字节的 `sysdiag-all-x64-6.0.8.5-2026.01.11.1.exe`**；
  这是「安装包套安装包」的真实案例。
- Inno 成功的样本解出 30 个文件，其中 2 个 PE（`app/kbyvnnp/picdjegdbt.exe` 16.5 MB、
  `app/uhjwxkky/pcdnacc7.exe` 8.3 MB）；其余是混淆命名数据文件。
- Inno 失败的样本识别证据是 `Inno Setup Setup Data @0xb510c`，失败原因是
  `Unexpected setup loader revision: 2` + `Setup loader checksum mismatch!` +
  `Could not determine setup data version!`；innoextract 1.9 发布于 2020 年，
  只支持到较旧的 Inno Setup 数据版本。失败被如实写进 `failed=True` / `reason`，没有假装成功。
- `3.7火ifenerm.exe` 是火绒系自定义安装器（版本信息 `huorongwea`），
  没有任何受支持容器签名；识别为「未识别」，不做解包。

### 6.1 上限保护实测

对 `36915.msi` 传入 `max_entries=2, max_total_bytes=100000`：

```
entries=2，读入 33,218 字节，skipped=3
notes:
  跳过超大条目 sysinfo/7z.dll（1,151,864 字节 > 单条上限 100,000）
  跳过超大条目 sysinfo/7z.exe（303,480 字节 > 单条上限 100,000）
  跳过超大条目 sysinfo/altera.7z（1,469,937 字节 > 单条上限 100,000）
```

没有无限展开：条目、总体积、单条体积都按上限截断，并记录跳过原因。

### 6.2 合成 SFX 机制自检（明确标注：不是真实安装包）

为了验证 ZIP/RAR/CAB 自解压分支，用「`notepad.exe` + 真实容器」拼接了合成样本；
只验证识别/解包机制，**不当作真实安装包成绩**：

| 合成样本 | 识别 | 工具 | 条目 | 校验 |
|---|---|---|---:|---|
| `notepad.exe` + ZIP（内含 `inner.exe`/`readme.txt`） | zip-sfx | zipfile | 2 | `inner.exe` 内容命中标记 ✅ |
| `notepad.exe` + makecab 生成的 CAB（内含 `inner.exe`） | cab-sfx | expand -I | 1 | `inner.exe` 内容命中标记 ✅ |
| `notepad.exe` + 真实 RAR（`4.11火绒日志.rar`） | rar-sfx | 7z 26.06 | 1 | 解出 `4.11火绒日志.txt` ✅ |

---

## 7. 集成进 Enzyme 第 1 层

改动位置：`dreamav/packers/enzyme.py`（导入 `detect_installer` / `unpack_installer_bytes`）。

处理顺序（每个待拆 blob）：

```
UPX 去壳
  → 安装包识别/解包（MSI / NSIS / Inno / InstallShield / SFX）
  → 若安装包成功解出文件：跳过通用容器解析（不重复解同一批载荷）
  → 若安装包失败/未识别：回退到原有 ZIP/7z/CAB 容器解析
  → 嵌套 PE 提取
  → 每个解出条目按既有 max_depth 递归
```

行为细节：

- 安装包解出的每个文件生成 `UnpackCandidate(kind="installer", note="<格式> → <条目名>")`；
  受既有 `max_candidates` 限制（默认 4），但解包本身仍按 2000 条目 / 256MB 上限读回。
- `EnzymeReport` 新增 `installers: list[dict]`（格式、证据、工具、条目数、PE 数、字节数、
  耗时、`failed`、`reason`、`skipped`），并新增一行人类可读的 note。
- **失败不吞**：工具缺失、超时、版本不支持、无文件产出都会写 `failed=True` 和具体原因；
  此时仍会回退到原有容器解析和嵌套 PE 提取，不阻断 Enzyme。
- `max_depth` 仍由 Enzyme 控制；安装包解包本身只展开一层，不做无限嵌套。
- 关闭开关：`DREAMAV_INSTALLER_UNPACK=0`（或 `EnzymeEngine(enable_installers=False)`）。

实测集成（`tools/test_installers.py` 最后一段）：

```
36915.msi: installers=['msi'] candidates=4 installer_candidates=4 failed=False
  note: 安装包 MSI (Windows Installer)：解出 5 个条目（PE 2，2.8MB，761ms）
7z2606-x64.exe: installers=['7z-sfx'] candidates=4 installer_candidates=4 failed=False
  note: 安装包 7z 自解压：解出 107 个条目（PE 9，5.6MB，350ms）
```

---

## 8. 性能影响（实测）

### 8.1 格式识别开销

| 输入 | 字节识别 | 文件识别 | 说明 |
|---|---:|---:|---|
| 400 个 System32 PE（随机抽样） | **0.52 ms/文件** 平均 | - | 0 误报；约 1,020 MB/s |
| MSI 2.2MB | 0.5 ms | 4–10 ms | 文件识别含读盘 |
| NSIS 226MB | 2.6–3.1 ms | 10–18 ms | 头部命中即返回，不读全文件 |
| Inno 118MB | 14.6–19.5 ms | 17–30 ms | 扫 16MB 头部 |
| 未识别 114MB PE | 63–78 ms | 115–203 ms | 文件识别为做 SFX 结构校验会读全文件 |
| 7z SFX 1.6MB | 3–4 ms | 8–11 ms | 头/尾窗口 + 结构校验 |

### 8.2 解包耗时（真实样本，范围来自多次运行）

| 格式 | 样本大小 | 解包+读回 | 说明 |
|---|---:|---:|---|
| MSI | 2.2 MB | 0.6–1.2 s | msiexec 启动成本为主 |
| NSIS | 226 MB | 1.2–2.2 s | 写出 221MB，读回 231MB |
| Inno | 118 MB | 1.3–2.2 s | 30 个文件，读回 125MB |
| Inno 不支持 | 115 MB | 0.04–0.2 s | 工具快速失败，如实标 failed |
| 7z SFX | 1.6 MB | 0.3–0.6 s | 107 个文件 |
| 合成 ZIP/CAB/RAR SFX | 0.36 MB | 未单独计时（样本很小） | 机制验证 |

### 8.3 对 Enzyme 整体耗时的影响

同进程、工具版本探测已预热、`max_depth=2, max_candidates=4` 的一次对比运行：

| 样本 | 关闭安装包层（等价旧行为） | 开启安装包层 | 差分 |
|---|---:|---:|---:|
| MSI 2.2MB | 213 ms / 0 candidate | 625 ms / 4 candidate | +412 ms |
| NSIS 226MB | 837 ms / 0 candidate | 2,279 ms / 4 candidate | +1,442 ms |
| Inno 118MB | 426 ms / 0 candidate | 2,098 ms / 4 candidate | +1,672 ms |
| Inno 不支持 115MB | 430 ms / 0 candidate | 663 ms / 0 candidate，failed=True | +233 ms |
| 未识别 114MB | 453 ms / 0 candidate | 538 ms / 0 candidate | +85 ms |
| 7z SFX 1.6MB | 5 ms / 0 candidate | 593 ms / 4 candidate | +588 ms |

> 关闭安装包层时这些安装包全部产出 0 个 candidate；开启后 MSI/NSIS/Inno/7z SFX
> 分别产出 4 个 candidate。代价只发生在「格式识别命中 + Enzyme 被触发」的样本上；
> 普通 PE 只付识别开销（小文件约 0.5 ms，见 8.1）。不同运行波动较大
> （NSIS 曾在 1.2–2.3s 之间浮动，取决于磁盘缓存和进程调度），上表是同一进程内的一次对照。

### 8.4 其它成本

- 进程内首次解包会探测工具版本（`7z i` + `innoextract --version`），实测 50–161 ms，
  之后 `lru_cache` 复用。
- 解包写盘：NSIS 样本临时目录峰值约 221MB，读回 231MB；用后删除。
- 内存：默认最多读回 256MB 条目；`max_entry_bytes` 默认等于总上限，
  所以单个大载荷不会被 64MB 之类的小上限误杀。
- 仅当 Enzyme 被触发时才会执行安装包识别（现有扫描引擎只在「有壳证据或节区熵 > 7.0」
  时调用 Enzyme），正常文件不会无故解包。

---

## 9. 已知限制（诚实清单）

1. **innoextract 1.9 太旧**：不支持新版/改动过的 Inno Setup。真实样本
   `letsvpn.world-2026.exe` 已失败并记录原因；没有可用的更新版 innoextract 官方 Windows 发布。
2. **InstallShield 只有启发式识别**：没有可靠通用解包器，7z + 内嵌 CAB 回退不保证成功；
   本轮没有真实 InstallShield 样本，不能宣称「已验证」。
3. **RAR/ZIP/CAB 自解压没有真实 SFX 样本**：只做了合成机制验证；
   RAR 解码能力来自 7-Zip 完整版（已用真实 RAR 文件验证）。
4. **MSI 依赖管理安装**：加密 MSI、禁止管理安装的包会失败；恶意 CustomAction 风险见安全边界，
   可用 `DREAMAV_INSTALLER_MSIEXEC=0` 降级为拆流。
5. **只接受 PE 安装包**：16 位 NE、`.msix`/`.appx`、部分 WiX Burn 不在范围。
6. **超大文件降级**：>512MB 的文件只做头/尾签名识别，不做完整结构校验（避免整文件读入）；
   MSI/Inno/NSIS 的头部识别不受影响。
7. **内存版 MSI 识别**依赖 `Windows Installer` 字符串；按路径 API 时 `.msi` 扩展名可兜底。
8. **工具获取依赖网络**：任务书给的 24.08 URL 已 404；脚本用当前官方 26.06 引导链，
   未来官方链接变化时需更新脚本常量。失败会重试并如实报错，不会假装工具可用。
9. **`max_candidates=4` 意味着**：安装包解出很多 PE 时，进入深度递归/扫描的只有前 4 个
   （按 PE/可执行优先排序）；其余仍被读入报告，但不会全部送检测引擎。
10. **不是通用脱壳**：VMProtect/Themida 等仍需执行才能还原的壳，不在本轮能力内。

---

## 10. 复现

```powershell
# 1) 获取工具（7z.exe/7z.dll + innoextract；msiexec 系统自带）
.venv\Scripts\python.exe tools\fetch_unpack_tools.py

# 2) 安装包真实样本测试（约 10 秒）
.venv\Scripts\python.exe tools\test_installers.py

# 3) 回归：原有容器层 + 壳/Enzyme 自检
.venv\Scripts\python.exe tools\test_containers.py
.venv\Scripts\python.exe tools\test_packers.py
```

`tools/test_installers.py` 会把真实数字写进
`data/cache/installers/test_installers_report.json`；每个样本记录：
识别格式、工具、条目数、PE 数、总字节、`detect_ms`、`elapsed_ms`、墙钟耗时、失败原因。

## 9. 内层路径与性能（2026-11-27）

- `InstallerReport.to_dict()` 的 `entry_list` 现在同时给出 `inner_path`（安装包内部相对路径）
  和 `extracted_path`（临时解包路径）；路径模式的 `entry_files` 也走同一套结构。
- Enzyme worker 的安装包报告会把最多 500 条 `entry_list` 带回主进程，GUI 详情新增
  「安装包内层文件」区块，显示路径、大小、类型和逐文件判定；超过 300 条只渲染前 300 条，
  但条目总数照实显示。
- 默认全量：`unpack.installer_scan_candidates = 0`（所有内层条目都喂模型）。
- **所有文件类型都进模型**：PE 走完整树+CNN；脚本/PYZ/pyc 先做高信号静态检查，
  再做字节 CNN；文本、配置、图片、压缩包等也按 32 条一批喂给同一个 MalConv。
  `unpack.installer_all_files_model = true` 默认开启，`installer_model_batch = 32`。
- 非 PE 的 CNN 分只作证据（`cnn`/`model_fed`/`model_review`），不会仅凭该分直接判恶意，
  避免把正常文档误报成威胁；PE 仍按完整融合判定。
- 并行度：`unpack.installer_inner_workers = 8`（2026-11-27 由 4 提升）。
  合成 96 个内层条目（48 PE + 48 文本）实测热态：1 线程 2.501s、4 线程 1.621s、8 线程 1.162s。首次运行还含模型冷启动（约 7s），不能只看热态数字。
  复现：`.venv\Scripts\python.exe tools/bench_inner_scan.py`。
- 可选 `unpack.installer_inner_dedupe = true`：内容完全相同的内层文件复用一次结果并标记
  `deduped`，默认关闭（保证“每个内层文件都进模型”）；7z 解包加 `-mmt=on`。
- 7z 自解压实测：106 个内层条目全部带路径，48 个内层代码条目有逐文件判定；
  解包本身仍受 7z/innoextract/msiexec 超时与 HARD_MAX_* 预算约束。
- 大文件读取：安装包条目只读 CNN 需要的首尾窗口（而不是整文件），
  公式见 `dreamav/packers/emu_worker.py::_read_model_window`；脚本静态检查最多读 32MB。

### 8.6 常驻拆解 worker（0.14.0）

旧路径每遇到一个安装包/壳就 spawn 一个 Python 子进程；Windows spawn + import
模型约 3–4 秒。现在 `unpack.warm_worker=true`（默认）复用同一个 worker 进程：

```text
one-shot[0] 4.080s
one-shot[1] 3.941s
warm[0]     4.006s   # 首次仍含启动/导入
warm[1]     0.158s   # 后续复用
warm[2]     0.158s
```

合成 PyInstaller 样本，复现：`.venv\Scripts\python.exe tools/bench_warm_emu.py --runs 3`。
常驻 worker 遇到 unicorn 原生崩溃会退出，父进程下一次请求自动重启，并回退到原来的
一次性 spawn 路径；安全边界没有改变（拆解仍在独立进程，崩溃只丢本次结果）。
该优化对「连续扫描多个壳/安装包」最明显；单个样本首次拆解仍要付启动成本。

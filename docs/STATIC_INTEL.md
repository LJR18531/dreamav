# 静态启发式与脱壳器：2026-12-11 验证与增强

本轮做三件事：**确认脱壳器真能用**（并修两个真实缺口）、**评估 Anvil-SAMS**（见
`docs/ANVIL_SAMS_EVAL.md`）、**按逆向结果增强静态启发式**（易语言/.NET 等框架指纹、
导入组合行为标签、内存 sled/标记串、关键进程跳过）。

---

## 1. 脱壳器验证矩阵（全部实跑）

验证口径：解包结果必须能落到磁盘/内存并被内层扫描链看到，失败必须如实记原因。

| 格式 | 样本 | 结果 |
| --- | --- | --- |
| UPX | `notepad.exe` 用 `tools/upx` 压到 360,448B | ✅ 去壳 360,448B，与原始一致；引擎识别 `x64 - UPX exe - NRV2E/7` + `UPX v3.95`，`unpacked.candidates[0].kind=upx` |
| PyInstaller | `muyuer_scanner.exe`（2.23MB，Python 3.13） | ✅ CArchive 11 个条目，PYZ 1.83MB；内层 11 个非 PE 条目全部走 `pyscan`（`_pyz` TOC 153 模块） |
| NSIS | 真实安装包 `source.exe`（1.35MB 固实压缩） | ✅ 11 个条目 / 20.2MB（PE 1、文本 9、二进制 1） |
| 7z 自解压 | `7z2606-x64.exe` | ✅ 107 个条目 / 5.9MB |
| ZIP / 7z / CAB 容器 | 合成内层 PE | ✅ 三类都能取出且内容一致 |
| MSI（有文件） | 真实 MSI | ✅ `msiexec /a` 管理安装 |
| MSI（msiexec 失败） | `C:\Windows\Installer\2cb8039.msi`（45KB 补丁 MSI，无文件） | ✅ 新增 7z 拆流回退：21 个 CFB 流（`!_StringData` 等），`partial=True` 并如实写明「不是完整安装树」 |
| Inno | 本机无样本 | ⚠️ 只验证了工具存在（`innoextract 1.9`）与失败路径；成功路径未实测，不宣称通过 |
| 通用模拟脱壳 | `tools/test_generic_unpack.py` | 37/72（nspack 12/12；upack 3/12；aspack 4/12；pecompact 5/12；armadillo 2/12），失败原因已分类记录 |
| 强 VM 壳 | `tools/test_extra_packers.py` | 5/81（VMProtect/Themida/EXECryptor 基本无候选）；如实标注为已知限制 |

自检入口（都能在默认 GBK 控制台直接跑，已修 UnicodeEncodeError）：

```powershell
.venv\Scripts\python.exe tools\test_packers.py        # UPX + dropper + 引擎集成
.venv\Scripts\python.exe tools\test_containers.py     # ZIP/7z/CAB
.venv\Scripts\python.exe tools\test_installers.py     # 安装包（缺样本会 SKIP 并说明）
.venv\Scripts\python.exe tools\test_oneclick_unpack.py# 一键脱壳（样本缺失时自动现场生成）
.venv\Scripts\python.exe tools\test_generic_unpack.py # 通用模拟脱壳评测
.venv\Scripts\python.exe tools\test_extra_packers.py  # 强壳评测（已知限制）
.venv\Scripts\python.exe tools\test_peid_parity.py    # 壳签名索引与旧实现逐字段一致
```

发布包（0.16.1）实跑：`DreamAV.exe scan` 对 UPX 样本输出
`unpack.attempted=True, candidates=[{kind:upx, size:65536}]`，对 PyInstaller 样本
输出 `installers=1, entries=11, inner_scan=11` —— 冻结包里 `tools/upx`、
`tools/unpack_tools/{7z,innoextract}` 都能被找到。

### 1.1 本轮修的两个真实缺口

1. **真实 MSI 根本不触发拆包**（`dreamav/scan/engine.py`）
   `should_unpack` 的探测调用是 `detect_installer(data)`，没带文件名。真实 MSI
   （如 `Windows\Installer` 里的补丁 MSI）CFB 里不一定有 MSI 标记串，bytes-only
   探测返回 `None`，整条拆包链路（含内层复扫）都不触发。改为
   `detect_installer(data, Path(label).name)`，与 `detect_installer_file` 口径一致。

2. **msiexec 管理安装失败 = 0 证据**（`dreamav/packers/installer.py`）
   `/a` 返回 1603/1619（没有可安装文件、缺 AdminExecuteSequence、CustomAction 条件
   不满足）时旧实现直接判失败。新增 `_extract_msi_stream`：失败后回退 7z 拆 CFB
   流（Binary 表自定义动作、内嵌 CAB、`!_StringData` 命令行），报告标
   `partial=True`、`tool=7z-msi-stream（版本）`，reason 明确写「不是完整安装树」。
   同一条回退也用于 `allow_msiexec=False` 的安全模式，并且**补上了此前缺失的
   `partial` 标记**（旧实现把拆流说成完整解包）。

3. **报告把数据流说成 PE**（`engine.py` 内层汇总）
   内层条目的 `kind` 有 `pe/script/data` 三种，旧代码把所有非 script 都算 PE，
   于是「MSI 20 个表流」被写成「20 个 PE」。现在按 kind 分开统计，数据/文本流
   单独一行说明「也喂了模型」。

4. **「脱壳后变成 `.data`、`.reus`」：7z 的 PE 格式提取被当成安装树**
   （`dreamav/packers/installer.py`）
   7z 在找不到可识别归档时会退化成**PE 格式解析**，把外层 PE 的节区与资源导成
   文件：`.data`、`.text`、`.reus`（某些壳的节区名）、`.rsrc/ICON/…`、`version.txt`。
   旧实现对 NSIS/7z-SFX/generic-SFX/InstallShield/ZIP-SFX/CAB-SFX 只要 7z 退出码
   为 0 就报「解出 N 个条目」，于是：
   - 报告把外层 PE 的节区当成安装包内容；
   - 引擎把这些节区/资源当内层文件扫（纯噪声、浪费预算）；
   - 用户在结果里看到 `.data`、`.reus`。
   修复：新增 `_pe_section_names` + `_seven_pe_metadata_dump`，解包后比对
   「输出顶层文件名 vs 源 PE 节区名」，≥min(3, 节区数) 命中即判定为 PE 格式提取，
   **清空假条目并如实报解包失败**；InstallShield/generic-SFX 继续走 CAB 回退；
   Inno 的 `7z-pe-metadata` 仍保留「部分解包」语义（魔改 Inno 需要它避免 §6.7
   把资源文件当内层清白），但原因文案会写明到底拆到了什么。
   同时把 worker 的报告文案改对：失败时写「解包失败（原因）」，不再写
   「解出 0 个文件」（后者会被读成「包里本来没东西」）。

   实测：普通 PE + `Wise Installation` 标记（会被识别成 generic-sfx）从
   「38 个条目（.rsrc/ICON/…、.data、.didat）」变成
   「解包失败：7z 只拆出 PE 节区/资源（.data、.didat、.pdata），不是安装树」；
   真实 NSIS 仍是 11 个条目 / 20.2MB，真实 7z-SFX 仍是 107 个条目，均无回归。
   回归测试：`tests/test_installer_pe_section_dump.py`（3 条）。

回归测试：`tests/test_installer_msi_fallback.py`（5 条，含引擎必须带文件名探测）。

---

## 2. 静态启发式增强（按 `docs/REVERSE_MUYUER.md` 的排序）

### 2.1 导入组合 → 行为标签（新 `dreamav/scan/static_intel.py`）

- 8 组「跨能力组」组合：注入、键盘记录、下载器、勒索、反射加载（强组合）；
  反调试、提权、服务安装（弱组合，只解释不升级）。
- 命中结果写进 `factors["behavior_tags" / "behavior_tag_ids" /
  "behavior_strong_ids" / "behavior_score"]`，`engine._structural_reasons`
  输出「导入组合: …」。
- **升级门槛**（`heuristics.import_combo_check`）：≥2 个强组合 + 未签名 +
  非系统目录 + ≥15 个导入，才把「安全」抬到「可疑」，绝不直接判恶意。
- 误报基线（`tools/audit_import_combos.py`，真实良性 PE）：
  - 修正前：`anti_debug` 58%（两组都含 `OutputDebugString`，一个 API 满足两组）；
  - 修正后 250~500 个样本：`priv_esc` ~8%、`service_install` ~6%、`anti_debug` ~5%、
    `ransomware` ~4%、`keylogger` ~1.6%、`reflective_load` ~1.2%、`injection` 0%；
  - **同时命中 2 个强组合的良性文件：0/358**（Program Files 抽样，含签名检查），
    所以升级门槛在真实良性样本上是干净的。

### 2.2 框架/语言指纹（含易语言 EPL）

`static_intel.framework_fingerprint` 识别：易语言（`krnln.fnr`/`eplcore.dll`/`.epl`
节区）、.NET（CLR 头 / `mscoree.dll`）、PyInstaller、Electron/Node、Qt、Delphi、
LabVIEW。结果写 `factors["framework"/"framework_label"]`，只在证据链里展示并标注
「只作路由，不参与定罪」——国内大量正常软件是易语言写的，不能当恶意特征。
实测：`powershell.exe`/`adplus.exe` → `.NET`；`integrated_scanner.exe` → 无指纹。

### 2.3 内存区域启发式（`dreamav/scan/memory.py`）

- 新增 **shellcode 标记串**（≥2 个 API 名，或 `cld; call` stager 头 + 1 个）
  与 **NOP/INT3 sled**（连续 ≥512 字节）两类 low-confidence 线索；
- 默认跳过 20 个关键系统进程与 33 个 JIT 宿主（浏览器/CLR/Node/Python/Java/
  Unity/游戏平台），`include_system=True` 时全扫；返回值新增 `skipped_reserved`；
- 原有「私有可执行区 MZ」高置信判定保持不变。

### 2.4 顺手修掉的真实性能缺陷：YARA 的 MZ 分型从未生效

`dreamav/rules/yara_engine.py` 会把「所有规则都以 `uint16(0) == 0x5A4D` 为前提」的
规则文件在**非 MZ 输入**上整份跳过（这些规则在非 PE 上不可能命中，等价优化）。
但 `_MZ_GATE_RE` 只接受同一行的 `and`，而本机规则库是换行写的：

```yara
condition:
    uint16(0) == 0x5A4D
    and (($upx0 and $upx1) or $upx_magic)
```

于是 8 个规则文件里「已识别为门控」的数量一直是 0，`packed.yar` 的 base64 正则在
**每个非 PE 文件**上都要跑一遍。修正后：

| 输入 | 修正前 | 修正后 |
| --- | ---: | ---: |
| 41.7MB 非 PE JSON（`url_blacklist.json`） | ~10,000 ms | **133 ms** |
| 28.5MB PE（`DreamAV.exe`） | ~1,809 ms | 1,809 ms（PE 本来就该跑全规则） |
| 门控文件数 | 0/8 | 6/8（`packed`/`injection`/`c2` 等） |

语义等价性验证：120 个非 MZ 真实文件分别用「全量规则集」和「去门控规则集」扫描，
命中集合 **0 处不一致**（规则自带 MZ 门，跳过它只会少跑不可能命中的规则）。
回归：`tests/test_yara_rules_optimized.py`（换行门控/`or` 不算门控/混合文件不跳过）。

### 2.5 未做的部分（如实记录）

- 把 `scripts.py` 的破坏性命令正则复用到普通 PE 的 `.rdata/overlay`（报告建议④）
  未做：YARA + `KEYWORDS` 已覆盖一部分，收益/误报比需要单独评测。
- `.txt/.pyw` 全量脚本扫描、458 家中国公司名单、云哈希查询：按报告建议**不抄**。
- `packed.yar` 的 base64 正则上界（`{48,}` → `{48,4096}`）没改：规则库是用户
  自己的只读参考库（`E:\le\rules`），本项目不改写它；只能作为建议转达。

### 2.6 其他修复

- **`dreamav guard --duration N` 在忙机器上偶发退出码 1**：`_shutdown` 把
  `guard-warmup`（引擎预热，模型加载可能超过 2 秒停等窗口）算进「尚未停止」，
  于是停止被判定失败。预热是 daemon 可选优化，监控/扫描服务此时已经停了，
  现在不再计入 pending；新增 `tests/test_guard_stop_warmup.py` 用「慢引擎工厂」
  稳定复现（旧实现必失败）。

回归测试：`tests/test_static_intel.py`（7 条）、`tests/test_memory_scan.py`（新增
sled/标记串/名单断言）、`tests/test_yara_rules_optimized.py`（门控分型）、
`tests/test_installer_pe_section_dump.py`（PE 节区假条目）。

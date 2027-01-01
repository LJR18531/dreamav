# BrewTotal 模型扫描速度优化与病毒库更新（2026-12-31）

## 问题

用户反馈 DreamAV 接入 BrewTotal 后模型扫描约 **2235ms/文件**（复现样本：
`D:\Program Files\iDefender\PluginManager.dll`，旧包实测 `scan_time_ms=2199`）。

## 根因与修复

1. **打包配置仍指向旧模型叠层**
   - `packaging/config.brewtotal-scanonly.json` / `config.brewtotal.json` 仍启用
     `tree_v20_hdr + tree_v28 + stack_v2`（5 树 + 3 个 ECSA ONNX 二级融合），
     而源码默认已是更快的候选 A（`leakfree_v1_tree.txt`：1653 维、355 棵树、
     `stack.enabled=false`、无 aux/ECSA）。
   - 已将两份打包配置切到候选 A；`BrewTotalEngine._apply_deep_config()` 在
     包内 `data/models/leakfree_v1_tree.txt` 存在时强制候选 A、清空 aux、关闭
     stack，避免平台旧配置回退到慢叠层（CNN/视觉仍保留，仅去掉旧叠层与旧
     `stack_v2`/ECSA 二次融合）。
2. **首次扫描加载与本机重复开销**
   - `dreamav/models/cnn.py`：PyTorch 真正延迟导入，ONNX 路径（BrewTotal）
     不再在首次扫描时 import torch（原会额外耗时 4~5s）；只有回退
     `malconv.pt` 或训练时才 `_ensure_torch()`。
   - `dreamav/packers/emu_pool.py` / `emu_worker.py`：常驻拆解 worker 增加
     `warm()` 预热，`BrewTotalEngine.initialize()` 在 ready 前同步预热
     Enzyme/installer/vmunpack，预热耗时 0.6~1.0s，计入 init，不占用首文件扫描。
   - `dreamav/protocol/brewtotal.py`：新增单次顺序读取同时生成分析前缀与整文件
     SHA-256（`_read_capped_with_sha256`），替换原先两次读盘；cap=0/4KiB/9MiB/
     12MiB/20MiB 下验证前缀与整文件哈希一致。
   - `dreamav/scan/openset.py` / `engine.py`：树分在灰区外时跳过 embedding ONNX
     forward；PluginManager 暖扫原约 124ms 中 openset 约 55ms。
3. **打包版 VM 拆解崩溃导致每文件回退一次性 spawn**
   - 候选 A 配置下旧打包版对 PluginManager 仍有 2832/3574/4007ms；同配置源码
     （CPU 视觉）仅 224/127ms。
   - 定位：PluginManager 被 PEiD 标为 `Armadillo v4.x`，触发 Enzyme 第 3 层
     VM 内存脱壳与烛龙 HVM `_emu_isolated(mode="vm")`；在 PyInstaller 冻结进程
     里 unicorn `Emulator.run()` 原生崩溃（worker 管道 EOF），每次扫描都退回到
     一次性 spawn，额外吃掉约 1.5~2s，且两种路径对普通 PE 均无有效候选。
   - 新增配置 `unpack.vm_enabled`（默认 `true`，源码/GUI 不受影响）。BrewTotal
     的打包配置与 `_apply_deep_config()` 设为 `false`，同时跳过 Enzyme VM 第 3
     层与烛龙 HVM 调用；UPX/静态/安装包/通用壳拆解保留。

## 实测结果（本机，外部评测并行负载下）

| 对象/配置 | PluginManager 扫描耗时 |
|---|---:|
| 旧打包版（旧配置） | 2199ms |
| 候选 A 打包版（未关 VM 层） | 2832 / 3574 / 4007ms |
| 源码 + 打包配置（CPU 视觉，关 VM 前） | 651 / 150ms |
| 源码 + 打包配置（CPU 视觉，关 VM 后） | 224 / 127ms |
| **最终打包版** `D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe` | **186 / 124 / 130ms** |

- 30 个良性文件顺序扫描：进程总 wall **4.507s**（含 init 2.05~2.23s 与 worker
  预热 0.63s）；30 个文件中位约 4~5ms（多数走哈希白名单/快路径），最慢
  `msvcp140.dll` 182ms，`PluginManager.dll` 163ms，无任何文件超过 200ms。
- 最终包启动日志确认：`树模型已加载（1653 维, 355 棵树）`，无辅助树/二级融合；
  视觉分支 `Bitremal，CPU`；`warm_worker prewarm=ok`；版本 `0.68.0`。
- 最终包：369 文件 / 274.30 MB（`D:\brewtotal_scanonly_0420\final`）。

## 病毒库更新

执行 `.venv\Scripts\python.exe -m dreamav.intel.huorong_extract` 从本机火绒
只读源目录刷新：

| 项目 | 更新后 | 变化 |
|---|---:|---:|
| 白指纹 | 217,063 | +14 |
| 黑指纹 | 167,062 | +692 |
| 恶意域名（去重） | 62,426 | +103 |
| 恶意域名记录 | 62,437 | +104 |
| URL 分类 | 27,560 | +51 |
| 可信域名 | 211 | — |
| IP | 12,652 | +25 |
| 驱动黑名单 | 261 | −3 |
| 软件白名单 | 87 | — |
| 风险软件 | 217 | — |
| 行为规则 | 1,040 | +3 |
| 启动画像 | 1,304 | — |
| HIPS 系统规则 | 186 | — |
| HIPS 用户规则 | 45 | — |
| 下载规则 | 124 | — |
| 策略 | 128 | — |
| 用户信任 | 161 | +4 |
| 源目录文件 | 600 | −2 |

- 产物：`data/intel/dreamav_intel.sqlite3`（更新后 67,735,552 字节，
  `quick_check=ok`）、`data/intel/dreamav_intel_manifest.json`（3,454 字节）、
  `data/intel/exports/`；`docs/HUORONG_INTEL_20261219.md` 已追加本次对照表。
- 打包收尾时 SQLite 经 slim VACUUM 为约 62.51 MB（内容不变）。

## 验证

- `tests/test_brewtotal_deep.py` 新增 `unpack.vm_enabled` 断言并覆盖候选 A
  强制切换；BrewTotal 相关 7 个测试文件 **43 passed in 49.91s**。
- `tests/test_engine.py` **17 passed / 2 failed**：失败为既有环境数据问题
  （notepad 命中哈希白名单快路径导致 `factors={}` 且 `cached=False`），与本轮
  BrewTotal 改动无关。
- 未提交 git（仓库存在并行会话的大量未提交改动）；本轮只改 BrewTotal
  性能相关文件、打包配置、测试、文档与情报库。

## 第二轮继续加速（同日）

### 新增优化

1. **情报指纹按 SQLite 主键查询，不再构建 38 万行内存字典**
   - `dreamav/intel/store.py:lookup_fingerprint()` 改为按 `fingerprints(kind,h1,h2)`
     主键索引精确查询（单次约 1ms），移除了首次非 PE 扫描时全表构建 dict 的
     约 1.3~3s 开销与数百 MB 峰值内存。
   - 实测纯文本 `sample.txt` 扫描：**1030ms → 13ms**。
2. **树模型高度确信安全时跳过视觉/无效拆解（仅 BrewTotal 配置开启）**
   - `fusion.vision_skip_below_tree=0.005`：树分 ≤0.005 的 PE 跳过视觉分支；
     该区间视觉融合最高只能到约 0.24（<0.35 可疑阈值），且 YARA 硬阻断要求
     tree ≥ 0.5，跳过不改变裁决。省约 100ms/PE。
   - `unpack.skip_signed_clean_below=0.005`：有效签名 + 树分 ≤0.005 + 非安装包/
     容器时跳过拆解 worker（PluginManager 虽被 PEiD 误报 Armadillo 但不需要拆），
     省约 20ms/PE。
3. **烛龙 DNA 默认库快速路径**
   - 默认库只有内置 EICAR 片段；数据中不含 EICAR 原文时直接返回未命中，
     跳过 4096 片段的全文件滚动哈希（约 45ms/PE）；含 EICAR 或有自学习家族时
     仍走原完整逻辑，检测语义不变。
4. **对象识别节熵 numpy 化**
   - `dreamav/cobra/object_id.py:_entropy()` 对 ≥2KB 数据用 `np.bincount` 计算熵，
     11 个节区熵合计约 24ms → ~8ms。

### 第二轮实测（最终包已重建）

| 对象 | 第一轮最终包 | 第二轮最终包 |
|---|---:|---:|
| PluginManager.dll（三连扫） | 186 / 124 / 130ms | **55 / 45 / 43ms** |
| sample.txt（首个非 PE） | 1030ms | **13ms** |
| charmap.exe | 109ms | **46ms** |
| msvcp140.dll（可疑路径） | — | 151 / 117ms |
| 30 个良性文件全流程 | 4.507s | **4.048s** |
| 30 个文件最大单文件 scan_time_ms | 182ms | **117ms** |

- 30 个良性文件中位扫描耗时约 5~6ms，平均约 20ms；PluginManager 已从最初
  2199ms 降到 43ms（约 **51 倍**）。
- 最终包仍为 369 文件 / 274.30 MB；BrewTotal 配置新增
  `fusion.vision_skip_below_tree=0.005`、`unpack.skip_signed_clean_below=0.005`
  （源码/GUI 默认关闭，不影响默认检测路径）。
- 回归：`pytest tests -k 'cobra or dna or intel or brewtotal'` **103 passed,
  1 skipped**；新增配置断言在 `tests/test_brewtotal_deep.py` 中通过。

## 第三轮：继续提速 + 补充烛龙 DNA 家族库（同日）

### 1. DNA 提取与匹配加速（`dreamav/cobra/dna.py`）

- `extract_dna_fragments()`：分块 numpy `np.correlate` 向量化滚动哈希，按块懒转换
  `uint8→uint64`（通常前 ~64KB 抽满 4096 片段，避免为 2MB 上限整段分配），
  达到 `max_fragments` 即停；无 numpy/小样本仍走原标量实现。与旧标量输出逐位等价
  （随机、全零、重复模式、PE 等 14 组用例验证）。PluginManager 提取
  **49.6ms → 7.1~8.4ms**。
- `DNADatabase._ensure_match_index()`：新增 `fragment → families` 倒排索引，
  匹配从「家族数×片段」降为「样本片段数」；`match()` 增加 numpy 整数片段预筛：
  无命中或任何家族都达不到 `min_sample_coverage` 时直接返回，不再构造 4096 个
  十六进制字符串和字典查询；达到门槛才回退完整统计，结果与旧逻辑一致。
  1000 个 val 白样本实测 DNA 匹配平均 **6.09ms → 2.56ms**（轻负载下；本机
  外部负载高时数字会上浮）。
- 新增 `match(..., min_sample_coverage=0.30)` 误报守卫：样本至少 30% 的 DNA 片段
  属于某家族才计为家族命中；单元测试覆盖宽松阈值对比。库加载约 45~92ms，首次
  构建索引一次性约 0.15~0.31s（随系统负载波动）。

### 2. 真实家族 DNA 库（`data/cobra/dna.json`）

- 新增可复现构建脚本 `tools/build_cobra_dna.py`：仅取训练集黑样本中有明确家族标签
  且样本数 ≥2 的家族（排除 HEUR/UDS/Generic/PUA/工具类等泛标签），每家族按跨样本
  出现次数取片段（上限 2048），并从 300 个白样本（697,613 个背景片段）中剔除
  良性公共片段；低于 64 个有效片段的家族丢弃。
- 产物：**64 个真实家族、490 个训练样本、128,391 个片段**（加内置 EICAR 后共
  65 家族 / 128,397 片段），`data/cobra/dna.json` **2,610,117 字节**。
- 真实 `DNADatabase.match()` 验证（默认 `min_sample_coverage=0.30`）：

| 数据集 | 命中 | 家族数/说明 |
|---|---:|---|
| val 黑样本 216 | 43（19.9%） | top1 与标签同家族 20；主要 CoreWarrior.e 23、Mansabo.btu 8、Agent.nevqwm 3、Cosmu.bwts 2 |
| test 黑样本 1077 | 52（4.8%） | top1 同家族 26（test 中 867 个文件无标签，不计同家族） |
| val 白样本 1000（随机） | **0 误报** | 过滤前朴素片段库误报 84/300，过滤+阈值后 0/1000 |

### 3. 打包与最终实测

- 打包 spec 新增收集 `data/cobra/dna.json`；最终包
  `D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`：
  **370 文件 / 276.80 MB**（构建时工作区版本 0.71.0），包内 `data/cobra/dna.json`
  与仓库 SHA-256 一致；启动日志确认 `DNA 家族 65 个 / 片段 128397 个`。
- 最终包 30 个良性文件基准（本机外部负载约 57% 且并行任务干扰，耗时波动大）：
  轻负载一轮 wall **4.827s**、30 文件 `scan_time_ms` 合计 **838ms**，
  `PluginManager.dll` **55ms**；高负载复测 wall 8.655s / 合计 1240ms /
  PluginManager 72ms。相对上一轮 30 文件 532ms，增量来自首个进入烛龙的样本
  一次性建索引约 0.15s + 每文件 DNA 预筛平均约 2.6ms（轻负载 1000 白样本实测）；
  整体仍比最初 2199ms 快约 40 倍。
- 回归：`pytest tests -k 'cobra or dna or intel or brewtotal'` **112 passed,
  1 skipped**；新增 `test_dna_min_sample_coverage_guard` 通过。

---

## 第四轮：从公开 YARA 规则扩充烛龙 DNA 家族库（2026-12-31）

### 1. 在线来源与许可

- **GCTI**（`chronicle/GCTI`，Apache-2.0）：36 个 `.yara`（CobaltStrike 34、Sliver 2）。
- **ESET**（`eset/malware-ioc`，BSD-2-Clause）：24 个 `.yar`，覆盖 turla、redline、
  badiis、windigo 等 16 个目录。
- **Citizen Lab**（`citizenlab/malware-signatures`，CC BY 4.0）：`malware-families/`
  45 个 `.yara`。
- **sivolko**（`comprehensive-yara-rules`，仓库 README 声明 MIT）：6 个非 cloud 规则文件。
- **Neo23x0/signature-base**（DRL 1.1）：选取 `apt/crime/mal/spy/seaspy/cn` 前缀
  470 个家族/APT 规则文件；排除 `gen/generic/susp/expl/vul` 等通用启发式与
  `pentestset_tools/webshells` 等工具/通用规则。
- MalwareBazaar API 需要 Auth-Key，本轮未下载任何活体恶意样本；GPLv2 的
  `Yara-Rules/rules` 未使用。
- 第三方声明与许可文本：`data/cobra/THIRD_PARTY_NOTICES.md` +
  `data/cobra/licenses/`（GCTI Apache-2.0、ESET BSD-2、signature-base DRL 1.1），
  打包 spec 已一并收集。

### 2. 抽取方式与误报收敛

- 只解析 `strings:` 段的 >=12 字节无通配符字面量（ASCII 字符串与 hex 固定字节串），
  跳过 `nocase/xor/base64/regex` 与纯宽字符 `wide` 字面量；每个字面量取 1 个抽样
  DNA 哈希（12 字节滚动哈希、低 4 位为 0），并按 1300 个 `test/white` 白样本
  （2,853,738 个背景片段）过滤；每家族至少 4 个片段才收录。
- 误报收敛记录：
  1. 初版包含 `wide` 且每字面量保留全部抽样窗口：347 家族 / 9,949 片段；
     val 白 1000 出现 2 个误报（PE 资源里的宽字符版本信息/UI 字符串），排除
     `wide` 后降至 299 家族 / 7,221 片段。
  2. 仍出现 2 个误报：同一个通用 API 名 `HNetGetFirewallSettingsPage` 的 4 个重叠
     窗口命中 `SignatureBase.spy.equation.fiveeyes`；改为**每个独立字面量最多贡献
     1 个 DNA 片段**。
  3. 最终：**223 个种子家族 / 2,917 个片段**（CitizenLab 11/83、ESET 12/163、
     GCTI 1/32、Sivolko 1/6、SignatureBase 198/2,633）；`hits >= 4` 实际意味着
     至少命中 4 条不同字面量，更接近 YARA 多字符串证据语义。

### 3. 运行时接入（`dreamav/cobra/dna.py`）

- `_load` / `_save` 保留 `kind="seed"` 及 `origin/source_url/license/license_url/
  authors/rule_files` 审计字段；`list_families()` 同步返回 `kind/origin/license`。
- `match()` 对种子家族：仍要求 `hits >= 4` 且 `family_coverage >= 0.12`
  （`containment` 门槛），但不再要求 `sample_coverage >= 0.30`（稀疏字面量不可能
  占满整个文件）；numpy 快速预筛同步以家族覆盖率判断候选；普通训练基因组家族
  `min_sample_coverage=0.30` 逻辑不变；所有命中最高仍只抬到 Suspicious（0.74），
  不单独判恶意。
- 新增 `tools/import_online_yara_dna.py` 负责解析/过滤/合并/幂等替换种子家族；
  `tools/build_cobra_dna.py` 重跑时会保留已有 `kind=seed` 家族，避免重建本地库时冲掉。

### 4. 库产物与验证

- `data/cobra/dna.json`：存储 **287 家族 / 131,308 片段**（64 个本地训练家族 +
  223 个在线种子家族），运行时加内置 EICAR 共 **288 家族 / 131,314 片段**；
  文件 **2,798,937 字节**，SHA-256
  `01FADCC4462D4804AA9C6EEBFD57E5ED460850EF2B2707C533FEFB5D8DEA9107`。
- 真实 `DNADatabase.match()` 复验：
  - val 黑样本 **44/216**（本地库 43 + `SignatureBase.crime.mal.nitol` 1），
    top1 同标签家族 20；
  - test 黑样本 **52/1077**（与本地库持平），top1 同标签 26；
  - val 白样本 1000（随机 seed 42）**0 误报**。
- 负载波动下库加载约 70~98ms、首次建索引约 0.27~0.39s；白样本平均匹配 5.2~8.8ms
  （仅新增 2,917 个片段与 223 个家族键，未增加每文件扫描复杂度）。
- 回归：`pytest tests -k 'cobra or dna or intel or brewtotal'` **115 passed,
  1 skipped**；新增 `test_dna_seed_family_matches_sparse_literals`（覆盖种子稀疏命中、
  hits=3 拒绝、普通家族 30% 守卫仍拒绝、重载保留 seed 语义）。

### 5. 最终包与实测

- 重建 `D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`（构建时版本 0.76.0）：
  **374 文件 / 277.01 MB**；包内 `data\cobra\dna.json` SHA-256 与仓库一致，
  `THIRD_PARTY_NOTICES.md` 与 3 个许可证文件已收集；`DreamAV.BrewTotal.exe`
  SHA-256 `A839C98790D28BBF4D4722A47AABF8F1D16852CE515F321B03D4010541E9ACD5`；
  启动日志确认 `烛龙引擎: 就绪（DNA 家族 288 个 / 片段 131314 个）`。
- 30 个良性文件基准（系统负载约 51%）：wall **7.982s**、30 文件 `scan_time_ms`
  合计 **899ms**、最慢首个文件 384ms（含一次性建索引），`PluginManager.dll` **52ms**；
  与上一轮高负载 8.655s / 1240ms / 72ms 同量级，无退化。

## 第五轮：继续扩充在线 DNA 来源 + 本地标签归一化（2026-12-31）

### 1. 新增来源（7 源共 250 个种子家族 / 3,241 片段）

- 采用 Bartblaze `Yara-rules`（MIT，仅 `rules/APT`、`rules/crimeware`、`rules/ransomware`，
  17 家族 / 123 片段）与 Intezer `yara-rules`（MIT，4 家族 / 58 片段）。
- Neo23x0/signature-base 在原有 `apt/crime/mal/spy/seaspy/cn` 前缀外，新增
  `SIGNATUREBASE_EXTRA_GEN` 白名单 25 个明确工具/家族规则（CobaltStrike、Sliver、
  BitPaymer、CrimsonRAT、HawkEye、Chaos、CactusTorch、Floxif、Empire、Impacket、
  Kerberoast、Mimikatz、SharpCat、Shikataganai、SolarWinds credential stealer、
  TSCookieRAT、XtremeRAT、ysoserial、TempRacer、AutoCAD LSP、WMI implant 等），
  实际 +6 家族 / 143 片段，合计 SignatureBase 204 家族 / 2,776 片段。
- 许可文本新增 `licenses/MIT-bartblaze.txt`、`licenses/MIT-Intezer.txt`；
  `THIRD_PARTY_NOTICES.md` 已更新为 7 个来源（11,089 字节）。
- 未采用：`Yara-Rules/rules`（GPLv2 不兼容）、`mikesxrs/Open-Source-YARA-rules`
  与 `jeFF0Falltrades/YARA-Signatures`（无明确许可/NOASSERTION）、
  `cystack/stealer-fingerprints`（无 YARA 规则）、`ReversingLabs/yara-rules`（404）、
  `airbnb/binaryalert`（下载失败）、`InQuest/yara-rules`（23MB 未下载）。

### 2. 本地训练家族标签归一化

- `tools/build_cobra_dna.py` 新增 `normalize_family()`：去除标签前缀
  `HEUR.` / `UDS.` 后再聚合家族（policy 记录 `normalize_heur_uds_prefix=True`）。
- 本地训练集 3000 个黑样本（1707/216/1077）归一化后，明确家族由 64 个 / 490 文件
  变为 **76 个 / 839 文件**（`Flooder.Win32.CoreWarrior.a` 达到 340 样本、
  `Trojan-Dropper.Win32.Daws.gen` 138 样本），新增 12 个 ≥2 样本家族 / 351 文件。
- 单样本家族试验（`--min-samples 1`）：350 家族 / 665,426 片段 / 13.0MB，
  val 68/216、test 78/1077，但 val 白 1000 出现 1 个误报
  （`VHO.HackTool.Win32.Inject.gen`），且索引与体积成本明显增大，**未写入正式库**。

### 3. 库产物与验证

- `data/cobra/dna.json`：存储 **326 家族（本地 76 + 种子 250）/ 154,647 片段**
  （本地 151,406 + 种子 3,241），运行时含内置 EICAR **327 家族 / 154,653 片段**；
  文件 **3,312,897 字节**，SHA-256
  `618FB21696991ABD7A3644F43543996F58B1A2938F0AAA63862162E1FEB675C4`。
- 真实 `DNADatabase.match()` 复验：
  - val 黑 **59/216**（上轮 44；归一化同家族 49/59；top：CoreWarrior.a 23、
    Daws.gen 13、Mansabo.btu 8、Agent.nevqwm 3、Cosmu.bwts 2、Debris.b 2）；
  - test 黑 **67/1077**（上轮 52；归一化同家族 60/67；top：CoreWarrior.a 22、
    Daws.gen 14、Cosmu.bwts 8、VB.mz 3、Mansabo.btu 3、Vidar 3、Debris.b 3）；
  - val 白 1000 **0 误报**（平均 12.9ms / p95 40.2ms，负载波动下）。
- 种子来源分布：SignatureBase 204/2,776、Bartblaze 17/123、ESET 12/163、
  CitizenLab 11/83、Intezer 4/58、GCTI 1/32、Sivolko 1/6。

### 4. 回归与最终包实测

- 回归：`pytest tests -k 'cobra or dna or intel or brewtotal'` **115 passed, 1 skipped**。
- 重建 `D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`（当前仓库版本 0.77.0）：
  **803 文件 / 280.63 MB**；包内 `data\cobra\dna.json` SHA-256 与仓库一致
  `618FB21696991ABD7A3644F43543996F58B1A2938F0AAA63862162E1FEB675C4`，
  `THIRD_PARTY_NOTICES.md` 与 5 个许可文件已收集；exe SHA-256
  `E8DEE636C8B7D035F708F196F85F1A7DF12ADFEB5AB8FD9F963CB03AA982884E`；
  启动日志确认 `烛龙引擎: 就绪（DNA 家族 327 个 / 片段 154653 个）`。
- 30 个良性文件基准（并行 rustc 构建高负载下）：wall **10.087s**、30 文件
  `scan_time_ms` 合计 **1447ms**、最慢首个文件 519ms、`PluginManager.dll` **82ms**；
  上轮 ~51% 负载为 7.982s / 899ms / 52ms，负载差异明显，无 DNA 扫描退化证据。

## 第六轮：GPLv2 参考、8 个新许可兼容来源与 Go 白样本背景修复（2027-01-01）

### 1. GPLv2 仓库的定位

- `Yara-Rules/rules`（GPLv2）只克隆到工作区作结构与分类参考（566 个规则文件，
  含 malware / cve_rules / maldocs / packers / webshells / capabilities 等分类），
  **没有导入任何规则或字面量，也没有复制其内容进入 dna.json**；实际入库只使用
  MIT / Apache-2.0 / BSD / CC BY / DRL 等许可兼容来源。

### 2. 新增 8 个许可兼容来源（15 源共 331 个种子家族 / 4,664 片段）

- ReversingLabs（MIT，排除 certificate/pua/exploit）：11 家族 / 75 片段
- Trellix ATR（Apache-2.0，APT/malware/ransomware/stealer/miners）：29 / 288
- GoDaddy（MIT，仅根目录家族规则）：1 / 7
- Tenable（BSD-3-Clause，malware 与具名 webshell）：1 / 4
- Stairwell（MIT，仅 whispergate）：1 / 9
- InQuest（MIT，仅 AgentTesla 与 Emotet 聚合规则）：2 / 691
- 100DaysofYARA 2024（MIT，仅 `MAL_/APT_/CRIME_/SI_APT_/SI_MAL_` 前缀，排除 generic）：29 / 285
- Brandefense（CC BY 4.0，文本内嵌具名家族 YARA 段）：7 / 64
- 保留上轮 7 源：SignatureBase 204/2,776、Bartblaze 17/123、ESET 12/163、
  CitizenLab 11/83、Intezer 4/58、GCTI 1/32、Sivolko 1/6。
- 未采用：100Days 中 INFO/SUSP/TTP 通用规则、InQuest 文档/漏洞规则、Tenable 通用 webshell 规则、
  Telekom（根目录许可不明确）、GPLv2 的 Yara-Rules/rules。

### 3. 全量白样本复验发现并修复本地 Vidar 误报

- 1000 个 val 白样本 0 误报，但扩大复验后发现：
  val 白 15,250 条中 1 条、test 白 14,907 条中 2 条命中本地 `Vidar` 家族；
  3 条都是 Go 编译的 PE 二进制，Vidar 训练样本包含大量 Go runtime 公共机器码，
  属于**既有本地家族误报**，与新增在线规则无关。
- `tools/build_cobra_dna.py` 新增 `collect_go_white()` 与 `--background-go`（默认开启）：
  扫描白样本目录头部 `Go build ID:` 标记，将全部 Go 二进制加入背景过滤；
  本次背景 313 个文件 / 730,007 片段（其中 Go 二进制 13 个），重建本地家族。
- 修复后全量复验：val 白 **0 / 15,250**、test 白 **0 / 14,907**（合计 30,157 条 0 误报）；
  val 黑 **59/216**（归一化同家族 49/59）、test 黑 **64/1077**（归一化同家族 60/64；
  因过滤掉 Go 公共片段，Vidar 的 3 条 test 命中不再计入，换取全量白样本 0 误报）。

### 4. 库产物与声明

- `data/cobra/dna.json`：存储 **407 家族（本地 76 + 种子 331）/ 156,070 片段**
  （本地 151,406 + 种子 4,664），运行时含内置 EICAR **408 家族 / 156,076 片段**；
  文件 **3,384,481 字节**，SHA-256
  `E34D7B1FAC29C2E3560747A8A2DC951B153F708FB8C559E8885AEEB1573B9C1D`。
- `data/cobra/THIRD_PARTY_NOTICES.md` 更新为 15 个来源（16,499 字节）；
  `data/cobra/licenses/` 共 13 份许可文本（新增 ReversingLabs/Trellix/GoDaddy/Tenable/
  Stairwell/InQuest/100Days/Brandefense 共 8 份）。

### 5. 回归与最终包实测

- 回归：`pytest tests -k 'cobra or dna or intel or brewtotal'` **115 passed, 1 skipped**。
- 重建 `D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`（当前仓库版本 0.81.0）：
  **811 文件 / 280.76 MB**；包内 `data\cobra\dna.json` SHA-256 与仓库一致
  `E34D7B1FAC29C2E3560747A8A2DC951B153F708FB8C559E8885AEEB1573B9C1D`，
  `THIRD_PARTY_NOTICES.md`（16,499 字节）与 13 份许可已收集；exe SHA-256
  `0CBA901199F982D935433A5BC970B56585CE6108C71321EE2AE10546C7F58C87`；
  启动日志确认 `烛龙引擎: 就绪（DNA 家族 408 个 / 片段 156076 个）`。
- 30 个良性文件基准：wall **5.009s**、30 文件 `scan_time_ms` 合计 **759ms**、
  最慢首个文件 345ms、`PluginManager.dll` **45ms**；上一轮高负载为 10.087s / 1447ms / 82ms，
  本轮更快且无退化。

## 第七轮：第二批 3 个许可兼容来源（Mandiant / Airbnb / 100DaysYARA 2025）

### 1. 新增来源与许可

- Mandiant `red_team_tool_countermeasures`（BSD-2-Clause，仅 `rules/*/production/yara`，按家族目录聚合）：
  7 家族 / 59 片段（DSHELL、EXCAVATOR、G2JS、MATRYOSHKA、PGF、REDFLARE、REDFLARE (Gorat)）。
- Airbnb `binaryalert`（Apache-2.0，仅 `rules/public/malware`，多文件家族合并）：5 家族 / 44 片段
  （apt.sofacy.xagent、apt_whitebear、bella、moonlightmaze、xrat.quasarrat）。
- 100DaysofYARA 2025（MIT，仅 `MAL_/APT_` 前缀与 9 个具名家族白名单）：3 家族 / 17 片段
  （agenda.ransomware、CL0P.MOVEit.Webshell.CVE.2023.34362、Day.20.qbit.stealer）。
- 未收录：100Days 2023（无仓库级许可）、100Days 2022（无许可）、embee（无许可）、
  yara_endpoint（无规则）、Telekom 非 icedid 目录（许可不明确）、Telekom icedid（MIT 但无家族达到 4 片段）；
  GPLv2 `Yara-Rules/rules` 仍只作结构参考，未导入任何内容。
- 新增许可文本：`BSD-2-Clause-Mandiant.txt`、`Apache-2.0-Airbnb.txt`、`MIT-100DaysYARA2025.txt`。

### 2. 库产物与验证

- 规则解析 760 家族 / 5,925 候选片段；`>=4` 片段家族 346，丢弃 414 个不足家族，种子片段 4,784。
- `data/cobra/dna.json`：存储 **422 家族（本地 76 + 种子 346）/ 156,190 片段**
  （本地 151,406 + 种子 4,784），运行时含 EICAR **423 家族 / 156,196 片段**；
  文件 **3,397,084 字节**，SHA-256
  `5BEA2B9BDA3CEF5DB3514B3C28C27CA1410535BDD79239BD02A7BCC3894AF0A4`。
- `data/cobra/THIRD_PARTY_NOTICES.md` 更新为 **18 个来源**（17,968 字节），`data/cobra/licenses/` 共 **16 份**许可文本。
- 全量白样本复验：val 白 **0 / 15,250**、test 白 **0 / 14,907**（合计 30,157 条 0 误报）；
  val 黑 **59/216**（归一化同家族 49/59）、test 黑 **64/1077**（归一化同家族 60/64），与上一轮一致。
- 1000 白样本抽验：0 误报，平均 6.68ms / p95 13.1ms。
- 回归：`pytest tests -k 'cobra or dna or intel or brewtotal'` **115 passed, 1 skipped**。

### 3. 最终包实测

- 重建 `D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`（当前仓库版本 **0.82.0**）：
  **814 文件 / 280.83 MB**；包内 `data\cobra\dna.json` 3,397,084 字节，SHA-256 与仓库一致
  `5BEA2B9BDA3CEF5DB3514B3C28C27CA1410535BDD79239BD02A7BCC3894AF0A4`；
  `THIRD_PARTY_NOTICES.md` 17,968 字节（18 源），`licenses/` 16 份；exe SHA-256
  `1073330A63E69EE63568B373B93B38BBD0025B2FC55633B10889F0B69E23EA15`。
- 启动日志确认版本 `0.82.0`，`烛龙引擎: 就绪（DNA 家族 423 个 / 片段 156196 个）`。
- 30 个良性文件基准两次：wall **9.254s / 7.442s**、30 文件 `scan_time_ms` 合计 **1201ms / 1119ms**、
  最慢文件 `_yaml.pyd` 518ms / 467ms、`PluginManager.dll` 63ms / 71ms（首轮另有 211ms 的 `msvcp140.dll`）。
  本轮未改动扫描热路径，DNA 单独匹配 30 文件仅首个文件 302ms 建索引、其余均 <20ms 且无命中；
  与上一轮 5.009s / 759ms 的差异主要落在 `_yaml.pyd` 与 `msvcp140.dll` 等非 DNA 路径，受当前系统负载/并行会话影响，
  不据此声称性能提升或退化，打包后启动与 423/156196 载入正常。

## 第八轮：第三批 5 个许可兼容来源（Marjoriefort / jeFF0Falltrades / Ditekshen / f0wl / jipegit）

### 1. 新增来源与许可

- Marjoriefort `fresh-yara-rules`（BSD-3-Clause）：按规则 meta `famille` 聚合并跳过 ConnectWise，
  22 家族 / 678 片段（AMOS、AgentTesla、AsyncRAT、AzaleaAgent、CoinMiner、EtherRAT、Formbook、
  Gafgyt、GuLoader、Havoc、Konni、MassLogger、Mirai、PhantomStealer、PureLogsStealer、PythonStealer、
  RemcosRAT、RustyStealer、SalatStealer、SilentNet、SnakeBiteAgent、XWorm）。
- jeFF0Falltrades `YARA-Signatures`（DRL 1.1，仅 APT 与 Broadbased 具名家族，跳过通用 Behavioral）：
  8 家族 / 61 片段。
- ditekSHen `detection`（BSD-2-Clause，仅 `yara/malware.yar` 逐条具名恶意家族规则，跳过证书/工具/RMM/
  可疑指标等 hunting 规则文件）：120 家族 / 712 片段（单条规则 536 条，其中仅片段数达标的 120 条进入库）。
- Marius Genheimer (f0wl) `yara_rules`（MIT，跳过通用 ESXi 命令与 UAC 技术规则）：5 家族 / 26 片段。
- jipegit `yara-rules-public`（CC BY 4.0，仅 Banker 与 RAT 具名家族，跳过文档/加壳器通用规则）：
  2 家族 / 13 片段。
- 新增许可文本：`BSD-3-Clause-Marjoriefort.txt`、`DRL-1.1-jeFF0Falltrades.txt`、
  `BSD-2-Clause-Ditekshen.txt`、`MIT-f0wl.txt`、`CC-BY-4.0-jipegit.txt`。
- 本轮未采用：Malpedia signator-rules（CC BY-SA 4.0，ShareAlike 传染性不兼容当前库分发策略）、
  ghostyara（仅限非商业）、fsYara / deadbits / StrangerealIntel DailyIOC / anyrun / securitymagic
  （无明确许可）、cystack stealer-fingerprints（Apache-2.0，但规则针对窃密日志文本而非 PE 样本）、
  Elastic protections-artifacts（Elastic License 2.0）。GPLv2 `Yara-Rules/rules` 仍只作结构参考，未导入任何内容。

### 2. 库产物与验证

- 规则解析 1,242 家族 / 8,177 候选片段；`>=4` 片段家族 503，因片段不足丢弃 739，种子片段合计 **6,274**。
- `data/cobra/dna.json`：存储 **579 家族（本地 76 + 种子 503）/ 157,680 片段**
  （本地 151,406 + 种子 6,274），运行时含 EICAR **580 家族 / 157,686 片段**；
  文件 **3,509,819 字节**，SHA-256 `CF6911E26BE235E79A91C666490D6B34EC21233DC577030A316A5C3CF9CC8623`。
- `data/cobra/THIRD_PARTY_NOTICES.md` 更新为 **23 个来源**（24,207 字节），`data/cobra/licenses/` 共 **21 份**许可文本。
- 全量白样本复验：val 白 **0 / 15,250**、test 白 **0 / 14,907**（合计 30,157 条 0 误报，6 进程 45.89s）；
  val 黑 **60/216**（归一化同家族 18/60；新增 1 条 `Ditekshen.Win.RedLine` 命中，5 hits / family_coverage 0.45）、
  test 黑 **64/1077**（归一化同家族 25/64），test 与上一轮一致。
- 1000 白样本抽验：0 误报，平均 4.35ms / p95 7.54ms。
- 回归：`pytest tests -k 'cobra or dna or intel or brewtotal'` **115 passed, 1 skipped**。

### 3. 最终包实测

- 重建 `D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`（当前仓库版本 **0.86.0**）：
  **1,040 文件 / 281.45 MB**；包内 `data/cobra/dna.json` 3,509,819 字节，SHA-256 与仓库一致
  `CF6911E26BE235E79A91C666490D6B34EC21233DC577030A316A5C3CF9CC8623`；
  `THIRD_PARTY_NOTICES.md` 24,207 字节（23 源），`licenses/` 21 份；exe SHA-256
  `1AE90BA7836C2C7DAAD24FBBE51F56000047ABA0FFE7520EDA8E810FA805F2D8`。
- 启动日志确认版本 `0.86.0`，`YARA 已加载 639 个规则文件`，
  `烛龙引擎: 就绪（DNA 家族 580 个 / 片段 157686 个）`，`init=4.03s / 3.67s`。
- 30 个良性文件基准两次：wall **7.421s / 6.531s**、30 文件 `scan_time_ms` 合计 **391ms / 382ms**、
  最慢文件 `_yaml.pyd` 361ms / 360ms；`PluginManager.dll` 三连扫 **397ms / 69ms / 65ms**
  （首文件含一次性 DNA 索引构建，暖扫与上一轮 63ms / 71ms 同量级，无 DNA 扫描退化证据）。

## 第九轮：第四批 5 个许可兼容来源（Volexity / Rapid7 / CyberDefenses / EpicFury / Saluca）

### 1. 新增来源与许可

- Volexity `threat-intel`（BSD-2-Clause）：逐条解析 28 个 `yara.yar`/`rules.yar` 中的 `apt_`/`malware_`
  具名家族与 APT 规则，跳过 webshell/exploit/susp/hacktool/informational 等通用或狩猎规则；
  新增 `_iter_rule_blocks()` 支持 `rule name: description` 语法与多行 `{`。
  收录 **30 家族 / 234 片段**（含 StormBamboo、InkySquid、BrazenBamboo、DISGOMOJI 等）。
- Rapid7 `Rapid7-Labs`（MIT）：只取 `Yara/` 根目录具名恶意家族规则，跳过已由 `100DaysYARA` 覆盖的
  `100DaysOfYara_2024` 子目录及 ClickFix 网页/脚本规则；收录 **1 家族 / 4 片段**（Webworm NtMonitor）。
- CyberDefenses `CDI_yara`（MIT）：3 条具名规则逐条抽取，入库 **1 家族 / 5 片段**（installmonstr）。
- Paolo Costanzo `operation-epic-fury-rules`（README 声明 MIT）：`yara/` 下 2026 伊朗关联 APT 规则，
  入库 **1 家族 / 4 片段**（LotAccess）。
- Saluca Labs `borrowed-trust-detections`（Apache-2.0）：按 BoryptGrab / FDMTP / LummaVPN 三个 2026
  活动聚合，跳过纯哈希、C2 域名与网页投递规则；入库 **1 家族 / 6 片段**（BoryptGrab）。
- 新增许可文本：`BSD-2-Clause-Volexity.txt`、`MIT-Rapid7.txt`、`MIT-CyberDefenses.txt`、
  `Apache-2.0-Saluca.txt`；EpicFury 在声明中引用 MIT 链接与仓库 README 许可声明。
- 本轮未采用：NSA `Mitigating-Web-Shells`（CC0，但 core 规则为通用 webshell 检测器，包含
  `<?php`/`eval` 等短通用串，不适合作为家族 DNA 种子）；Hestat `lw-yara`（GPL-3.0）；
  kevthehermit `YaraRules`、delivr.to `detections`（无明确许可）；`fsYara` / `deadbits` /
  `StrangerealIntel DailyIOC` / `anyrun` / `securitymagic`（无明确许可）；Malpedia signator-rules
  （CC BY-SA 4.0 ShareAlike）；ghostyara（仅限非商业）；Elastic protections-artifacts（Elastic License 2.0）。

### 2. 库产物与验证

- 规则解析 1,349 家族 / 8,586 候选片段；`>=4` 片段家族 **537**，因片段不足丢弃 812，种子片段合计 **6,527**。
- `data/cobra/dna.json`：存储 **613 家族（本地 76 + 种子 537）/ 157,933 片段**
  （本地 151,406 + 种子 6,527），运行时含 EICAR **614 家族 / 157,939 片段**；
  文件 **3,533,589 字节**，SHA-256 `3C65E7442EE683150D8328C78F0C7D7445CB94280AD8F3777BB3D0F177E76316`。
- `data/cobra/THIRD_PARTY_NOTICES.md` 更新为 **28 个来源**（27,697 字节），`data/cobra/licenses/` 共 **25 份**许可文本。
- 全量白样本复验：val 白 **0 / 15,250**、test 白 **0 / 14,907**（合计 **30,157 条 0 误报**，6 进程 44.57s）。
- val 黑 **60/216**（归一化同家族 18/60）、test 黑 **64/1077**（归一化同家族 25/64），与上一轮一致；
  本轮新来源家族在 val/test 黑样本上 **0 命中**（不影响已有评测指标，主要补充 APT/新活动覆盖）。
- 1000 白样本抽验：0 误报，平均 4.10ms / p95 7.68ms。
- 回归：`pytest tests -k 'cobra or dna or intel or brewtotal'` **115 passed, 1 skipped**。

### 3. 最终包实测

- 重建 `D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`（当前仓库版本 **0.88.0**）：
  **1,044 文件 / 281.63 MB**；包内 `data/cobra/dna.json` 3,533,589 字节，SHA-256 与仓库一致
  `3C65E7442EE683150D8328C78F0C7D7445CB94280AD8F3777BB3D0F177E76316`；
  `THIRD_PARTY_NOTICES.md` 27,697 字节（28 源），`licenses/` 25 份；exe SHA-256
  `5E499AE30EFBB60FD3BE0F9D17728E5A080FE6D338D218EF45AD1820BE9C0725`。
- 启动日志确认版本 `0.88.0`，`YARA 已加载 639 个规则文件`，
  `烛龙引擎: 就绪（DNA 家族 614 个 / 片段 157939 个）`，本次三次启动 `init=5.05s / 5.55s / 4.42s`。
- 30 个良性文件基准两次：wall **9.232s / 9.562s**、30 文件 `scan_time_ms` 合计 **673ms / 678ms**、
  最慢文件 `_yaml.pyd` 649ms / 655ms；`PluginManager.dll` 三连扫 **561ms / 64ms / 96ms**
  （首文件含一次性 DNA 索引构建；本次系统并行负载下 `_yaml.pyd` 高于上一轮 361ms，
  本轮未改动扫描热路径，不据此声称性能提升或退化）。

## 第十轮：第五批许可兼容来源（k3rnelcallz + 候选来源排查）

### 1. 新增来源与许可

- k3rnelcallz `yara-rules`（MIT，Copyright (c) 2025 Pratik Gurav）：只取 `linux/` 与 `win/` 下的具名家族规则，
  跳过 `office/`、`scripts/` 中通用文档/脚本检测器；收录 **3 家族 / 43 片段**
  （`k3rnelcallz.bckdr.mirai` 4、`k3rnelcallz.phantom.stealer` 11、`k3rnelcallz.tokyocore.fsociety` 28）。
- 新增许可文本：`MIT-k3rnelcallz.txt`。
- 本轮排查但未采用：
  - `inquest/yara-rules-vt`（MIT）：除 APT29 DLL 外均为通用文档/Office 格式检测器，APT29 规则不足 4 条可用字面量，
    最终 0 家族，不加入库与声明；
  - `100DaysofYARA/2023`：仅 `glesnewich/` 子目录有 DRL 1.1 许可且 `MAL_`/`APT_` 规则不足 4 条可用字面量；
    其他贡献者目录无明确许可，不导入；
  - `t4d/PhishingKit-Yara-Rules`（AGPL-3.0）、`Hestat/lw-yara`（GPL-3.0）、`sophos/yaraml_rules`
    （仅示例模型/生成器，无成规模家族规则）、`k3rnelcallz` 的 office/scripts 通用检测器、
    `NSA Mitigating-Web-Shells`（通用 webshell 检测器含短通用串）不采用；
  - `Malpedia signator-rules`（CC BY-SA 4.0）、`ghostyara`（非商业）、`Elastic protections-artifacts`
    （Elastic License 2.0）、`fsYara`/`deadbits`/`DailyIOC`/`anyrun`/`securitymagic`/`kevthehermit`/`delivr.to`
    （无明确许可）不采用；GPLv2 `Yara-Rules/rules` 仍仅参考不导入。

### 2. 库产物与验证

- 规则解析 1,356 家族 / 8,638 候选片段；`>=4` 片段家族 **540**，因片段不足丢弃 816，种子片段合计 **6,570**。
- `data/cobra/dna.json`：存储 **616 家族（本地 76 + 种子 540）/ 157,976 片段**
  （本地 151,406 + 种子 6,570），运行时含 EICAR **617 家族 / 157,982 片段**；
  文件 **3,535,884 字节**，SHA-256 `3C521D79CAE6F7BA9712E07E51BFD88A7B269143381D69A151FE99C0E189ADE5`。
- `data/cobra/THIRD_PARTY_NOTICES.md` 更新为 **29 个来源**（28,200 字节），`data/cobra/licenses/` 共 **26 份**许可文本。
- 全量白样本复验：val 白 **0 / 15,250**、test 白 **0 / 14,907**（合计 **30,157 条 0 误报**，6 进程 92.27s；
  系统并行负载下耗时偏高）。
- val 黑 **60/216**（归一化同家族 18/60）、test 黑 **64/1077**（归一化同家族 25/64），与上一轮一致；
  1000 白样本抽验：0 误报（本轮并行负载下平均 6.95ms / p95 12.46ms，不据此判定性能变化）。
- 回归：`pytest tests -k 'cobra or dna or intel or brewtotal'` **115 passed, 1 skipped**（3,509 deselected，135.07s）。

### 3. 最终包实测

- 重建 `D:\brewtotal_scanonly_0420\final\DreamAV.BrewTotal.exe`（当前仓库版本 **0.89.0**）：
  **1,045 文件 / 281.71 MB**；包内 `data/cobra/dna.json` 3,535,884 字节，SHA-256 与仓库一致
  `3C521D79CAE6F7BA9712E07E51BFD88A7B269143381D69A151FE99C0E189ADE5`；
  `THIRD_PARTY_NOTICES.md` 28,200 字节（29 源），`licenses/` 26 份；exe SHA-256
  `E99449F43912DF2398C501914471B89283EF4BE03E91F68204B6789C7C0A1869`。
- 启动日志确认版本 `0.89.0`，`YARA 已加载 639 个规则文件`，
  `烛龙引擎: 就绪（DNA 家族 617 个 / 片段 157982 个）`，`init=2.75s / 3.19s`。
- 30 个良性文件基准两次：wall **4.758s / 4.903s**、30 文件 `scan_time_ms` 合计 **689ms / 739ms**、
  最慢文件 `_yaml.pyd` 288ms / 326ms；`PluginManager.dll` 三连扫 **282ms / 39ms / 41ms**
  （首文件含一次性 DNA 索引构建，暖扫 39ms / 41ms 处于此前 63–96ms 同量级或更低；本轮未改动扫描热路径，
  受系统瞬时负载影响明显，不据此单独声称提速）。

## 第十一轮：Dragon ThreatResearchHQ（MIT，APT/恶意家族/C2/勒索聚合）

### 1. 新增来源与收录

- `frknaykc/Dragon-ThreatResearchHQ`（MIT，Copyright (c) 2024 NaxoziwuS / Dragon Threat Intelligence）：
  100 个 YARA 文件 / 141 条规则，按目录聚合为 APT 组织、恶意家族、C2 框架、勒索家族和 2024–2026 活动；
  跳过 `Detection-Rules/` 下的通用 Office Startup / XOR 检测器。收录 **11 家族 / 97 片段**：
  `Dragon.APT.Groups.Lazarus.APT38`(4)、`Dragon.APT.Groups.MirageKitten.UNC1549`(5)、
  `Dragon.APT.Groups.Tortoiseshell.ImperialKitten`(6)、`Dragon.C2.Frameworks.CobaltStrike`(9)、
  `Dragon.C2.Frameworks.Mythic`(4)、`Dragon.C2.Frameworks.Sliver`(5)、
  `Dragon.Malware.Backdoors.Brickstorm`(34)、`Dragon.Malware.Loaders.AeternumLoader`(6)、
  `Dragon.Malware.RAT.CraxsRAT`(12)、`Dragon.Malware.Stealers.AMOS.AtomicStealer`(5)、
  `Dragon.Malware.Stealers.MacSync`(7)。
- 其余规则因主要字符串带 `nocase` 被按既定严格策略跳过、或独立片段不足 4 条未进入 DNA 库（如多数 APT28/APT29/FIN7 规则）。
- 新增许可文本：`MIT-DragonThreat.txt`。
- 本轮未采用：`st-mn/yarset`（无明确许可）、`k3rnelcallz` 的 office/scripts 通用规则、
  `t4d/PhishingKit-Yara-Rules`（AGPL-3.0）、`Hestat/lw-yara`（GPL-3.0）、
  `Malpedia signator-rules`（CC BY-SA 4.0）、`ghostyara`（非商业）、
  `Elastic protections-artifacts`（Elastic License 2.0）、无明确许可仓库；GPLv2 `Yara-Rules/rules` 仍仅参考不导入。

### 2. 库产物与验证

- 规则解析 1,397 家族 / 8,799 候选片段；`>=4` 片段家族 **551**，因片段不足丢弃 846，种子片段合计 **6,667**。
- `data/cobra/dna.json`：存储 **627 家族（本地 76 + 种子 551）/ 158,073 片段**
  （本地 151,406 + 种子 6,667），运行时含 EICAR **628 家族 / 158,079 片段**；
  文件 **3,544,089 字节**，SHA-256 `D1727AA633A8E210B30815B95B29997988D020F2EBCF478A0362D99DC8D9BA61`。
- `data/cobra/THIRD_PARTY_NOTICES.md` 更新为 **30 个来源**（29,117 字节），`data/cobra/licenses/` 共 **27 份**许可文本。
- 全量白样本复验：val 白 **0 / 15,250**、test 白 **0 / 14,907**（合计 **30,157 条 0 误报**，6 进程 57.13s）。
- val 黑 **60/216**（归一化同家族 18/60）、test 黑 **64/1077**（归一化同家族 25/64），与上一轮一致；
  1000 白样本抽验：0 误报，平均 5.67ms / p95 10.43ms。
- 回归：`pytest tests -k 'cobra or dna or intel or brewtotal'` 结果见下方执行记录。

### 3. 最终包实测

- 重建 `D:\brewtotal_scanonly_0420\final`：**1,046 文件 / 281.72 MB**，`DreamAV.BrewTotal.exe`（0.89.0）SHA-256
  `D353D5E5A80F120F8BD463D11749AF1F62D9FABA83835A14BD40A1F249CD9C6E`；包内 `dna.json` 3,544,089 字节、
  SHA 与仓库一致，`THIRD_PARTY_NOTICES.md` 29,117 字节（30 源）与 **27 份**许可已收集。
- 启动日志：`YARA 已加载 639 个规则文件`、`烛龙引擎: 就绪（DNA 家族 628 个 / 片段 158079 个）`、
  `version=0.89.0`；本轮 `init=5.20s`（上轮 2.75s/3.19s，当前系统负载明显偏高，未改动启动路径）。
- 30 个良性文件基准：wall **8.946s / 8.901s / 8.607s**、`scan_time_ms` 合计 **1166ms / 1154ms / 1230ms**，
  `_yaml.pyd` 532ms / 548ms / 617ms；`PluginManager.dll` 三连扫 **459ms / 39ms / 39ms**
  （系统瞬时负载同样偏高，本轮仅新增 DNA 家族数据、未改动扫描热路径，不据此声称提速或回退）。
- 回归：`pytest tests -k 'cobra or dna or intel or brewtotal'` **115 passed, 1 skipped, 3514 deselected**（152.20s）。
- 验证后已删除包内基准产生的 `data/logs/brewtotal-engine.log`，最终包恢复 **1,046 文件**。

## 第十二轮：blade391off YARA-rules（MIT）+ 白样本评估集扩至 50,000

### 1. 新增来源与收录

- `blade391off/YARA-rules`（MIT，Copyright (c) 2026 blade / Timofiy）：71 个 YARA 文件，按 Stealers / Ransomware /
  Trojans / HackTools / ThreatActors 等目录组织；聚合 Stealers 与 Ransomware 家族子目录下
  Deep/Production/Triage 规则，跳过 `index.yar`、`Generic/` 与 `Default_Trojan` / `Generic_Loader` / `Ransomware_gen`
  等通用规则。收录 **9 家族 / 137 片段**：`Blade.Ransomware.Petya`(52)、`Blade.CVE.2021.44228`(35)、
  `Blade.Stealers.Lumma`(12)、`Blade.Trojans.Agent.Tesla`(12)、`Blade.Stealers.SalatStealer`(9)、
  `Blade.Trojans.MEMZ.Trojan`(5)、`Blade.Other.Wiper.01Wiper`(4)、`Blade.Trojans.Carberp`(4)、
  `Blade.Trojans.RAT.AsyncRAT`(4)。
- 新增许可文本 `MIT-Blade391off.txt`。
- 本轮评估未采用：`ThreatDefence/agentic-attack-detections`（MIT，但主要为 AI Agent/提示注入检测，非恶意家族规则）、
  `ThreatFlux/Yara-Rules`（MIT，多为文件类型/known_good/通用规则，仅 Zebrocy 1 个具名家族）、
  `VigiSecTech/yara_rules`（仓库 MIT 但聚合第三方厂商规则，上游许可不清晰）、`z0mb13w4r/yara-rules`（通用壳/工具规则）、
  `VaccinatorSec/yara-rules`（分类器/编译器规则）、`CybercentreCanada/CCCS-Yara`（仅模板）、
  `Yara-Rules/yara-endpoint` 与 `hyuunnn/Hyara`（无 YARA 规则文件）；`advanced-threat-research/Yara-Rules` 已是 Trellix 来源。

### 2. 白样本评估集扩展与误报治理

- 白样本评估集从 30,157 扩至 **50,000**（固定种子 20270101，持久化清单 `data/corpus/white_50k_manifest.txt`）：
  原 val 白 15,250 + test 白 14,907 + 从 `data/dataset/train/white` 无放回抽取 19,843（按文件名去重，0 重叠）。
  训练已停止，train/white 不再参与训练，仅作为扩展白评估池；未移动或删除原数据集文件。
- **疑似误标样本剔除（2 条）**：扩展抽样命中两条来自 `huorong_white` 的 GuLoader 强关联样本 ——
  `4232b8e9…ffb0.exe`（DNA 命中 1053 片段 / 样本覆盖 36.14%，PE 无常规导入、10,201 字节 overlay）与
  `801c1d6a…6f19.bin`（DNA 命中 996 片段 / 33.91%，非 PE、内含 `Letsvpm-chn2026.exe`）；
  高度疑似被误放入白集的 GuLoader 样本，已从白评估集剔除并登记到 `data/corpus/white_50k_excluded.csv` 待复核，
  原文件保留未删。
- **通用 PE 存根字面量过滤**：导入器新增 `_is_generic_pe_stub()`，跳过所有 PE 通用的 DOS 头/DOS stub 十六进制
  与文本字面量（`MZ…`、`0e 1f ba 0e…`、`This program cannot be run in DOS mode.`），全库减少 4 个噪声片段。
- **弱种子命中收紧**：50k 发现 `52b4618c…af64.bin`（122,880 字节 64 位驱动类 PE）仅凭
  `SignatureBase.spy.regin.fiveeyes` 4/20 片段（样本覆盖仅 0.1%）被误报；根因是规则内通用驱动调试字符串 +
  4 命中仅要求家族覆盖 12%。现 `dreamav/cobra/dna.py` 要求 **hits=4 的种子家族同时满足家族覆盖率 >=50%**
  （hits>=5 或 4/4、4/8 等紧凑家族不受影响），并新增回归用例
  `test_dna_seed_four_hits_requires_half_family_coverage`；修复后该白样本不再命中，val/test 指标不变。

### 3. 库产物与验证

- 规则解析 1,429 家族 / 8,993 候选片段；`>=4` 片段种子家族 **560**，种子片段合计 **6,800**。
- `data/cobra/dna.json`：存储 **636 家族（本地 76 + 种子 560）/ 158,206 片段**
  （本地 151,406 + 种子 6,800），运行时含 EICAR **637 家族 / 158,212 片段**；
  文件 **3,551,048 字节**，SHA-256 `90288B4D47FCE38B0AEC6CDEBC1CAD0A948259F480226BB278A012B8ED7B269E`。
- `data/cobra/THIRD_PARTY_NOTICES.md` 更新为 **31 个来源**（29,863 字节），`data/cobra/licenses/` 共 **28 份**许可文本。
- **50,000 条白样本全量复验：0 命中**（6 进程 104.94s，0 误报）；排除样本已记录，清单共 50,000 条。
- val 黑 **60/216**（归一化同家族 18/60）、test 黑 **64/1077**（归一化同家族 25/64），与上一轮一致；
  1000 白样本抽验 0 误报；加载 77.7ms，val 平均 8.91ms / p95 19.72ms，test 平均 4.60ms / p95 12.89ms。
- 回归：`pytest tests -k 'cobra or dna or intel or brewtotal'` **124 passed, 1 skipped, 3640 deselected**（144.81s）；
  新增 `test_dna_seed_four_hits_requires_half_family_coverage` 通过。

### 4. 最终包实测

- 重建 `D:\brewtotal_scanonly_0420\final`：**1,047 文件 / 281.85 MB**（版本 0.91.0，含并行会话改动），
  `DreamAV.BrewTotal.exe` SHA-256 `59F40277E2C43D1EA52F9C504367183C18D973F6DC9550AAEFCFCE056F18D554`；
  包内 `dna.json` 3,551,048 字节、SHA-256
  `90288B4D47FCE38B0AEC6CDEBC1CAD0A948259F480226BB278A012B8ED7B269E` 与仓库一致；
  `THIRD_PARTY_NOTICES.md` 29,863 字节（31 源）与 **28 份**许可已收集。
- 启动日志：`YARA 已加载 639 个规则文件`、`烛龙引擎: 就绪（DNA 家族 637 个 / 片段 158212 个）`、
  `version=0.91.0`、`init=3.89s`。
- 30 个良性文件基准：wall **6.702s / 6.057s**、`scan_time_ms` 合计 **898ms / 824ms**，
  `_yaml.pyd` 402ms / 409ms；`PluginManager.dll` 三连扫 **318ms / 29ms / 28ms**
  （系统负载较上轮回落，仍未改动扫描热路径，不据此单独声称提速）。
- 验证后已删除包内基准产生的 `data/logs/brewtotal-engine.log`，最终包恢复 **1,047 文件**。

## 第十三轮：albertzsigovits/malware-yara（MIT）+ YARA 编译缓存

### 1. 新增来源与收录

- `albertzsigovits/malware-yara`（MIT，Copyright (c) 2025 Albert Zsigovits）：22 个 YARA 文件，本轮只取
  `malware/` 下具名 Windows 恶意家族规则并逐文件白名单映射；跳过 `botnet_gafgyt` / `botnet_mirai`（HTTP/通用协议串 +
  ELF 门控，字面量过于泛化）、`linux_shdownloader`（Linux shell 通用命令串）、`infostealer_redline`（杀软注册表键/
  命令行参数指纹，不是家族代码特征）、`trojan_fakepdf`（仅 hash 条件无字面量），以及 `dotnet/`、`lang/`、`lnk/`、`pe/`
  等非恶意家族规则。
- 收录 **7 家族 / 49 片段**：`AlbertZ.Kangaroo`(9)、`AlbertZ.DarkBit`(9)、`AlbertZ.TinyDownloader`(8)、
  `AlbertZ.Shamanic`(7)、`AlbertZ.Cl0p`(6)、`AlbertZ.BlackBasta`(5)、`AlbertZ.Esxiargs`(5)；其余映射文件经
  1300 白样本背景过滤与 `>=4` 片段门槛后不足 4 片段未收录。
- 新增许可文本 `MIT-AlbertZsigovits.txt`；`THIRD_PARTY_NOTICES.md` 更新为 **32 个来源**（30,554 字节），
  `data/cobra/licenses/` 共 **29 份**许可文本。

### 2. YARA 编译缓存（`dreamav/rules/yara_engine.py`、`dreamav/scan/engine.py`）

- `YaraEngine` 新增可选 `cache_dir`，利用 yara-python 4.5.4 的 `Rules.save()` / `yara.load()` 缓存编译产物：
  缓存键 = 缓存格式版本 + yara 版本 + 所有规则文件路径/大小/纳秒修改时间（不读规则正文；规则增删改自动换键）；
  元数据 JSON + 全量规则集 `.full.yrc` + 非 MZ 规则集 `.nonmz.yrc` 三件套，临时文件写后 `os.replace` 原子替换。
  缓存缺失/损坏/版本不匹配/读写失败均静默回退正常编译，不产生 `load_errors`、不改变判定；`force=True` 强制重编译。
- `ScanEngine._load_yara` 仅当 `cache.enabled=true` 时传入 `CACHE_DIR / "yara"`；BrewTotal 扫描平台
  `cache.enabled=false` 时完全不读写缓存，维持「包内不落 `data/cache`」约定。
- 实测真实规则目录（639 文件 / 737 规则 / 23 个 MZ 门控文件）：冷启动未命中 **2.13s–2.91s**，热命中 **0.99s–1.14s**
  （其中 `yara.load` 约 0.05s，其余为目录发现/`stat` 指纹与规则包策略扫描；不再读 639 个规则正文）；编译缓存磁盘占用约 **9.4MB**。
- 新增回归 `tests/test_yara_rules_optimized.py::test_compile_cache_hit_invalidates_on_change_and_recovers_from_corruption`：
  验证冷编译→热命中结果一致、规则正文变更自动失效、缓存文件损坏静默回退重编译，且非 MZ 跳过语义在缓存命中后保持一致。

### 3. 库产物与验证

- 规则解析 1,439 家族 / 9,062 候选片段（背景过滤 2,853,738 片段）；`>=4` 片段种子家族 **567**，种子片段合计 **6,849**。
- `data/cobra/dna.json`：存储 **643 家族（本地 76 + 种子 567）/ 158,255 片段**
  （本地 151,406 + 种子 6,849），运行时含 EICAR **644 家族 / 158,261 片段**；
  文件 **3,555,442 字节**，SHA-256 `EE4F3D6B9E3E4A39D66CBFB2C014186FBA54056A5864DCD8A101BA6C91059EC3`。
- **50,000 条白样本全量复验：0 命中**（6 进程 102.71s，0 误报）。
- val 黑 **60/216**（归一化同家族 18/60，avg 10.38ms / p95 23.99ms）、test 黑 **64/1077**
  （归一化同家族 25/64，avg 4.88ms / p95 13.53ms），与上轮完全一致；1000 白样本抽验 0 误报（avg 5.95ms / p95 11.08ms）；
  DNA 加载 92.4ms，索引构建+首匹配 369.5ms。
- 回归：`tests/test_yara_rules_optimized.py`、`tests/test_open_source_yara.py`、`tests/test_brewtotal_no_cache.py` **17 passed**；
  `pytest tests -k 'cobra or dna or intel or brewtotal' tests/test_yara_rules_optimized.py tests/test_open_source_yara.py -q`
  **124 passed, 1 skipped, 3659 deselected**（386.70s）。

### 4. 最终包实测

- 重建 `D:\brewtotal_scanonly_0420\final`：**1,048 文件 / 281.88 MB**（较上轮多出的 1 个文件为新增
  `data/cobra/licenses/MIT-AlbertZsigovits.txt`；版本号沿用并行会话最新值 `0.0.0.101`），
  `DreamAV.BrewTotal.exe` SHA-256 `72314A1173C9C660C9B60727E02474AE965B5DFA03903FB87BF8C667BDD3F6C6`；
  包内 `dna.json` 3,555,442 字节、SHA-256
  `EE4F3D6B9E3E4A39D66CBFB2C014186FBA54056A5864DCD8A101BA6C91059EC3` 与仓库一致；
  `THIRD_PARTY_NOTICES.md` 30,554 字节（32 源）与 **29 份**许可已收集；包内无 `data/cache`。
- 启动日志：`YARA 已加载 639 个规则文件`、`烛龙引擎: 就绪（DNA 家族 644 个 / 片段 158261 个）`、
  `version=0.0.0.101`、`init=5.09s / 5.35s`（当前系统有并行会话负载，未与上轮 3.89s 做直接性能比较）；
  BrewTotal `cache.enabled=false`，实测运行后 `data/cache` 不存在、未落任何 YARA 编译缓存。
- 30 个良性文件基准：wall **8.336s / 8.720s**、`scan_time_ms` 合计 **975ms / 1241ms**，`_yaml.pyd` 438ms / 663ms；
  `PluginManager.dll` 三连扫 **544ms / 42ms / 34ms**（含并行会话负载，本轮未改扫描热路径，不据此声称提速或回退）。
- 验证后已删除包内 `data/logs/brewtotal-engine.log`，最终包恢复 **1,048 文件**。







## 第十四轮：Google Threat / Zscaler ThreatLabz + 连续 hex 字面量解析

### 1. 新增来源与收录

- `google/threat-team`（Apache-2.0，Google Threat Intelligence Group / Mandiant）：13 个 YARA 文件，
  按规则名聚合具名 APT/恶意家族规则，收录 **3 家族 / 26 片段**：`GoogleThreat.SPICA`(8)、
  `GoogleThreat.LOSTKEYS`(7)、`GoogleThreat.BRICKSTORM`(11)。TOUGHPROGRESS、PLUSDROP、GOLDVEIN、
  SAGEGIFT、SAGELEAF、SAGEWAVE 经 12 字节字面量、1300 白样本背景过滤与 `>=4` 片段门槛后不足 4 片段未收录。
- `ThreatLabz/iocs`（MIT，Copyright (c) 2022 Zscaler ThreatLabz）：只取 ares / bruteratel / dreambus
  三个具名工具/恶意家族目录，收录 **2 家族 / 86 片段**：`ThreatLabz.Ares`(22)、`ThreatLabz.BruteRatel`(64)；
  Dreambus 因短字面量抽样后不足 4 片段未收录。
- 评估未采用：`dominik_yara`（BSD-3，Turla Kazuar v3 含大量通用 .NET 反射/运行时字符串，字面量 DNA 易误撞正常 .NET 软件）；
  `blackberry/threat-research-and-intelligence`（Apache-2.0，11 个规则文件多为 wide 串或带通配符的碎裂 hex，过滤后无家族达到 4 片段）；
  `100DaysofYARA/2023` glesnewich（DRL 1.1，MAL 规则同样不足 4 片段）；`byt3n33dl3/OffensiveYARA`、
  `pratik0x/yara-rules`（分别为 ReversingLabs、k3rnelcallz 已有来源的重复副本）；`GithubInfosec/latest-yara-rules`（聚合仓库，许可链不清）。
- 新增许可文本 `data/cobra/licenses/Apache-2.0-GoogleThreat.txt`、`MIT-ThreatLabz.txt`；
  `THIRD_PARTY_NOTICES.md` 更新为 **34 个来源**（31,930 字节，SHA-256
  `C4836A5F666D9B489A7D50B56D6757F8665D405CA9F2437BD3BB40221E3D44E9`），`licenses/` 共 **31 份**。

### 2. 连续 hex 字面量解析修复

- `_extract_hex_runs()` 之前只接受 2 个十六进制字符一个 token 的写法，遇到 `{ 4d5a9000... }` 这种
  省略字节间空格的 YARA hex 字面量会把整段当非字节 token 丢弃。现对纯 hex 且偶数长度的 token 按字节拆开，
  与空格分隔写法一致进入 12 字节窗口抽样；通配符 `??`/半字节通配/跳转仍作为断点切开，短于窗口的固定段丢弃。
- 修复后已有来源新增 **10 个种子家族 / 83 片段**：`GoDaddy.emotet`(7)、`GoDaddy.wiper`(4)、
  `SignatureBase.apt.project.sauron`(5)、`Trellix.APT.Troj.HermWiper`(10)、`Trellix.APT.acidbox`(9)、
  `Trellix.MALW.masslogger.stealer`(4)、`Trellix.RANSOM.BabukLocker.Jan2021`(4)、
  `Trellix.RANSOM.Darkside`(7)、`Trellix.ransom.BlackKingDom`(29)、`f0wl.blackmatter.linux.decryptor`(4)；
  另有 9 个既有家族片段数增加（合计 +34，其中 `SignatureBase.apt.hiddencobra.bankshot` 6→18、
  `SignatureBase.apt.ta17.293A` 15→22、`Trellix.RANSOM.netwalker` 6→12、`f0wl.blackmatter.linux.encryptor` 4→8），共新增 117 片段。
- 新增回归 `tests/test_import_online_yara_dna.py`：覆盖连续 hex、空格分隔写法、通配符切分、短段丢弃与规则文本字面量提取。

### 3. 库产物与验证

- 规则解析 1,470 家族 / 9,319 候选片段（背景过滤 2,853,738 片段）；`>=4` 片段种子家族 **582**，种子片段合计 **7,078**。
- `data/cobra/dna.json`：存储 **658 家族（本地 76 + 种子 582）/ 158,484 片段**
  （本地 151,406 + 种子 7,078），运行时含 EICAR **659 家族 / 158,490 片段**；
  文件 **3,568,071 字节**，SHA-256 `0A6DDB63B613A47746DA9DCB81C5D7A4E990069EF78CE7E4211CB6079BB8CC7E`。
- **50,000 条白样本全量复验：0 命中**（6 进程 133.21s，0 误报）。
- val 黑 **60/216**（归一化同家族 18/60，avg 11.6ms / p95 27.1ms）、test 黑 **64/1077**
  （归一化同家族 25/64，avg 5.65ms / p95 15.73ms），与上轮一致；1000 白样本抽验 0 误报
  （avg 6.09ms / p95 10.83ms）；DNA 加载 89.7ms，索引构建+首匹配 414.5ms。
- 回归：`tests/test_import_online_yara_dna.py`、`tests/test_open_source_yara.py`、`tests/test_yara_rules_optimized.py`、
  `tests/test_brewtotal_no_cache.py`、`tests/test_cobra_engine.py`、`tests/test_cobra_stream.py`、
  `tests/test_dreamav_yara_rules.py` 共 **46 passed in 27.29s**。

### 4. 最终包实测

- 重建 `D:\brewtotal_scanonly_0420\final`：**1,050 文件 / 281.92 MB**（较上轮多 2 个新增许可文件；
  版本号沿用并行会话最新值 `0.0.0.102`），`DreamAV.BrewTotal.exe` SHA-256
  `5B43A1EF7B1A47653ECAFCDCD168B1A284D80572A6E0B2FAFEFB80C3BBCC1A72`；
  包内 `dna.json` 3,568,071 字节、SHA-256 `0A6DDB63B613A47746DA9DCB81C5D7A4E990069EF78CE7E4211CB6079BB8CC7E`
  与仓库一致；`THIRD_PARTY_NOTICES.md` 31,930 字节（34 源）与 **31 份**许可已收集；包内无 `data/cache`。
- 启动日志：`YARA 已加载 639 个规则文件`、`烛龙引擎: 就绪（DNA 家族 659 个 / 片段 158490 个）`、
  `version=0.0.0.102`、`init=4.79s`。
- 30 个良性文件基准：wall **8.27s**、`scan_time_ms` 合计 **981ms**（单文件最大 472ms）；
  `PluginManager.dll` 三连扫 **383ms / 29ms / 28ms**（本轮未改扫描热路径，受并行负载影响，不据此声称提速）。
- 验证后已删除包内基准产生的 `data/logs/brewtotal-engine.log`，最终包恢复 **1,050 文件**。

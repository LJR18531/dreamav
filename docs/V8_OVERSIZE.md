# DreamAV V8：256MB 生产上限与大文件正确性

> 全部数字来自 2026-11-14 本机真实运行（`.venv\Scripts\python.exe`，Windows）。
> 这一轮不加检测能力，而是把「大文件」这条路径上的口径统一，并修掉实测到的四处缺陷：
> **哈希口径、截断标注、缓存键、裁决矛盾**。

---

## 1. 一句话看结果

| 项 | 状态 | 真实证据 |
|---|---|---|
| 分析读取上限统一 **256MB** | ✅ | `featureset` 64MB / `enzyme` 32MB / `harvest` 32/64MB 的静默截断全部收敛到 `scan.max_file_bytes` |
| **真实整文件 SHA256** | ✅ | manifest 里 21 个 >60MB 样本 21/21 与记录一致；260MB 真实文件扫描出的 sha 等于整文件流式哈希 |
| **truncated 显式标注** | ✅ | `ScanResult.truncated/analyzed_bytes`、`factors.truncated`、`modern.signature.status=skipped`、`unpacked.truncated.{input,budget_entries}` |
| **缓存键不串** | ✅ | 同前缀不同尾部两个文件：真实 sha 不同、内存/磁盘缓存互不命中；换读取上限也不复用旧结论 |
| **裁决矛盾修复** | ✅ | 21 个大样本里 **2 个**从「分数 1.0 却只有可疑」变成恶意；其余 19 个判定与分数完全不变 |
| 小文件不回归 | ✅ | 同进程交错 A/B（改动前路径 vs `scan_file`）：默认轮 **-2.8%**、`--full` 轮 **+6.3%**，两轮都在 +10% 容差内；大文件 A/B **-0.9%** |
| 残留限制 | ⚠️ | >256MB 只分析前 256MB；截断文件 Authenticode 永远 `skipped`；解包/模拟内部预算保留并显式标注 |

---

## 2. 实测到的四个问题（为什么必须改）

| # | 问题 | 实测证据 |
|---|---|---|
| 1 | 中间层静默截断：`data/featureset.py` 读 64MB、`packers/enzyme.py` 的 7z 条目 32MB、`tools/harvest_samples.py` 32/64MB | 同一个文件，训练特征与分析读到的字节数不同 |
| 2 | **SHA256 只对截断后的字节算**：`scan_bytes` 对 `data` 求哈希，>cap 文件日志/缓存里的 SHA256 不是真实文件哈希 | 同一前缀不同尾部的两个文件会共享同一个「SHA256」 |
| 3 | 结果里没有截断标记：只分析前 256MB 却被当成「看了全文」 | Authenticode 只算一半文件摘要 → 会把合法签名的超大文件报成 mismatch（误报源） |
| 4 | **裁决矛盾**：YARA「规则命中但模型冲突」分支只看 tree/cnn，把 modern 层 HashMismatch 抬到 1.0 的结论压成可疑 | 117MB DingTalk 篡改样本：`verdict=SUSPICIOUS, score=1.000`；172MB SG.Setupbiyi 同样 |

问题 4 的根因（`dreamav/scan/engine.py` 的 YARA 裁决段）：

```python
model_max = max(tree_score or 0.0, cnn_score or 0.0)      # DingTalk: 0.0908
if model_max < 0.5 and require_model_agreement:
    verdict = Verdict.SUSPICIOUS                          # ← 把已由 HashMismatch 撑到 1.0 的结论压成可疑
```

---

## 3. 改动清单

| 文件 | 改了什么（一句话） |
|---|---|
| `dreamav/config.py` | 新增 `ANALYSIS_MAX_BYTES = 256MB` 作为唯一口径常量，`scan.max_file_bytes` 默认值引用它，并写明「上限只作用于送分析的字节，SHA256 覆盖整文件」 |
| `dreamav/scan/verdict.py` | `ScanResult` 新增 `truncated: bool` / `analyzed_bytes: int`，进 `to_dict()` 与 `brief()` |
| `dreamav/scan/cache.py` | `CacheEntry` 持久化 `truncated/analyzed_bytes`；`get(sha, size, analyzed_bytes)` 增加「分析字节数」校验，换读取上限不复用旧结论；命中缓存仍标 truncated |
| `dreamav/scan/engine.py` | `scan_file` 改为「读前 cap 字节 + 流式哈希剩余字节」得真实整文件 SHA256；`scan_bytes` 接受 `sha256=/truncated=` 并在 `size_hint>len(data)` 时自动推断；`factors` 标 truncated/analyzed_bytes；modern/enzyme 传 truncated；**YARA 冲突降级加入确定性证据守卫**；已签名卸载器降级加入 HashMismatch 守卫；`describe()` 增加 `limits` |
| `dreamav/scan/modern.py` | `SignatureInfo` 新增 `skipped` 状态与 `truncated` 字段；`verify_authenticode/analyze` 支持 `truncated=`；截断文件**不评分**（HashMismatch/品牌仿冒/PUP 都不下结论，理由写清楚） |
| `dreamav/packers/enzyme.py` | 新增 `CONTAINER_ENTRY_MAX_BYTES=32MB` / `ZIP_ENTRY_MAX_BYTES=16MB` 预算常量；`UnpackCandidate.truncated`、`EnzymeReport.input_truncated/budget_truncated`、`report["truncated"]={input,budget_entries}`；7z/ZIP/CAB/内嵌 PE 因预算或输入被切的一律显式标注（旧行为是 py7zr 静默吐半个载荷） |
| `dreamav/data/featureset.py` | 单样本读取上限改为配置口径（256MB）；`max_bytes` 纳入特征缓存指纹（64MB 口径的旧 `features.npz` 自动失效，不会静默混用） |
| `tools/harvest_samples.py` | `probe_file`/`analyze_loose` 上限统一 256MB，`sha256` 永远是整文件流式哈希，超限显式 `truncated=True` + 前缀哈希另存 `sha256_head`；`cmd_findings` 静态证据读取同步到 256MB |
| `tools/test_oversize.py` | 新增 T1–T8 自检（可独立运行、PASS/FAIL 表、退出码） |
| `docs/V8_OVERSIZE.md` | 本文件 |

---

## 4. 新口径（写死成契约）

1. **读多少**：`scan_file` 只把前 `scan.max_file_bytes`（256MB）送进分析；超过的文件不报错、不跳过（`skip_over_bytes` 512MB 才是跳过）。
2. **哈希多少**：报告的 `sha256` 是**整文件真实哈希**（流式哈希到 EOF）。只有前缀哈希时（调用方只给前缀且没给整文件哈希）会在理由里写明「sha256 仅为前缀摘要」。
3. **标什么**：`truncated=True` + `analyzed_bytes=cap` + `size=原始大小`；`factors.truncated/analyzed_bytes`；modern 层 `signature.status=skipped`；拆解报告 `unpacked.truncated`。
4. **缓存键**：`真实 sha256` + `文件大小` + `分析字节数`。同前缀不同尾部 → 不同键；换 cap → 不同键。
5. **内部预算（保留，只标注不静默）**：
   - 7z 单条目 32MB、ZIP 单条目 16MB、安装包 2000 条目/256MB；
   - `harvest` 字符串扫描 24MB、`analyze_loose` 超过 2×cap 不解析；
   - 模拟器 `emu/core.py` 的单次分配 64MB / 单次读取 32MB（VM 脱壳内部预算，不动）。
   以上任何一个生效时，结果里都会出现 `truncated`/`budget_truncated`/`notes` 说明。

---

## 5. 裁决矛盾修复（本次最重要的缺陷）

### 5.1 修法

在 YARA「规则命中但模型冲突」的降级分支前先收集**确定性恶意证据**：

- 融合分已 ≥ `verdict.malicious_threshold`（0.75）；或
- modern 层 `signature.status == 'mismatch'`（Authenticode HashMismatch）；或
- modern 层自身 `verdict=malicious` 且分数 ≥ 恶意阈值。

有证据时：**保留原判定与分数**，把冲突写进理由（「但已有确定性恶意证据：…；维持当前判定，不做降级」），且不把 `engines.yara` 记成 1.0（不冒充规则硬阻断的权威）。

没有证据时：**保留 V7 的既有行为**——规则命中 + 模型最高分 < 0.5 → 降级为可疑待复核（理由仍是「降级为可疑待复核」）。这条规则是用来压「只匹配 API 名字的 high 规则」误报的，实测 60 个系统 DLL 有 50 个命中，不能删。

另外顺手补了同类一致性守卫：已签名 `unins*.exe` 的「结构像自解压器」降级，遇到 modern 层 HashMismatch 时不再降级——签名后被篡改的文件恰恰最不该用文件名洗白。

### 5.2 修复前后（真实样本）

| 样本 | 大小 | 修复前 | 修复后 | Authenticode |
|---|---:|---|---|---|
| `24373de82fce2677_dding_start-x_64.exe` | 117.2MB | **SUSPICIOUS** / 1.000 | **MALICIOUS** / 1.000 | HashMismatch（理由保留） |
| `cf5323cbad4ef8a7_SG.Setupbiyi.5.16.11.5lln.exe` | 172.3MB | **SUSPICIOUS** / 1.000 | **MALICIOUS** / 1.000 | HashMismatch（理由保留） |
| 另外 19 个 >60MB 样本 | — | — | 判定/分数完全不变 | — |

DingTalk 修复后的理由链（真实输出，截断）：

```
现代样本层: Authenticode 摘要不匹配（HashMismatch）：签名记录 sha1:24bee590…，按 PE 规范重算 be679277…
现代样本层: 品牌仿冒：ProductName「dingtalk」声称 DingTalk，但签名主体是 C=CN, O=Hunan Mgtv.com …
YARA 命中 HVM_Injection_APCInjection
规则命中但与模型冲突（模型最高分 0.0908 < 0.50，规则 HVM_AntiSandbox_Sleep），
但已有确定性恶意证据：融合分数 1.00 ≥ 恶意阈值 0.75；维持当前判定，不做降级
```

---

## 6. 真实数字：21 个 >60MB 样本各扫一次

口径：`tools` 基准脚本（与 `tools/test_oversize.py` 同一套流程），`use_vision=False`、磁盘缓存关闭、安全日志关闭，逐样本 `scan_file`。
峰值内存 = 扫描期间的进程 RSS 峰值 − 引擎加载后的基线 RSS（psutil 10ms 采样）。

> ⚠️ 测量条件：after 这一轮运行时机器上还有 3 个其他代理的扫描任务在跑（
> 实测 `python` 进程 15+ 个、其中一个已累计 340s CPU），所以**耗时列不能横向对比**；
> 可比的量是：sha256 全部一致、truncated 全为 False、峰值内存逐样本一致（差 ≤0.4MB）、
> 判定只有 2 处按预期变化。大文件路径的公平 A/B 见 §7。

| 样本（截断显示） | MB | 修复前判定/分 | 修复后判定/分 | Authenticode | sha256=manifest | 耗时(前)ms | 耗时(后)ms | 峰值Δ(前)MB | 峰值Δ(后)MB |
|---|---:|---|---|---|---|---:|---:|---:|---:|
| cf5323cbad4ef8a7_SG.Setupbiyi… | 172.3 | **SUSPICIOUS→MALICIOUS** / 1.000 | **MALICIOUS** / 1.000 | mismatch | 是 | 22765 | 26973 | 1728 | 1728 |
| 4da3213babe3fb83_谷歌浏览器_Installer…msi | 138.0 | suspicious / 0.740 | suspicious / 0.740 | 非 PE | 是 | 23768 | 31963 | 503 | 503 |
| ceaf736dd698c789_bf-chrome-03-12-01.exe | 136.6 | malicious / 0.820 | malicious / 0.820 | unsigned | 是 | 5926 | 10042 | 988 | 1011 |
| 51b26ef56fad5f1b_ChoneStup_x64tcpched.exe | 124.0 | malicious / 1.000 | malicious / 1.000 | mismatch | 是 | 7039 | 10549 | 1323 | 1323 |
| e4dd40d90041ee1d_ChoneSetup_clodjk.exe | 122.8 | malicious / 1.000 | malicious / 1.000 | mismatch | 是 | 7158 | 11040 | 1431 | 1431 |
| 24373de82fce2677_dding_start-x_64.exe | 117.2 | **SUSPICIOUS→MALICIOUS** / 1.000 | **MALICIOUS** / 1.000 | mismatch | 是 | 17811 | 25866 | 1619 | 1619 |
| fa0c4d1830f7e6a7_letsvpn.world-2026.exe | 112.7 | malicious / 1.000 | malicious / 1.000 | unsigned | 是 | 17700 | 31875 | 1691 | 1691 |
| 45f43a44d1eb474c_letsvpn.world-2026.exe | 109.9 | malicious / 1.000 | malicious / 1.000 | unsigned | 是 | 19866 | 22360 | 1775 | 1775 |
| 856d8935e3b6552e_Win64_-_WPS.exe | 107.2 | malicious / 1.000 | malicious / 1.000 | unsigned | 是 | 19192 | 20109 | 1859 | 1859 |
| ead9159f4c34dd47_Chorme_Setup_1858_1.3.exe | 107.1 | malicious / 0.920 | malicious / 0.920 | unsigned | 是 | 26995 | 43741 | 1526 | 1526 |
| e1c9029c794a0789_Chome-staller-win64.exe | 105.7 | malicious / 1.000 | malicious / 1.000 | unsigned | 是 | 24725 | 32021 | 1619 | 1619 |
| a5c649e7e869c2a9_Wps_Office_v10_x64_win.exe | 105.7 | malicious / 1.000 | malicious / 1.000 | unsigned | 是 | 17687 | 19738 | 1719 | 1719 |
| 705421d2508594bc_wpsles_x64.exe | 105.7 | malicious / 1.000 | malicious / 1.000 | unsigned | 是 | 18302 | 23340 | 1823 | 1823 |
| cdb22eef3c6ca456_WPSoffice_Desktop_260112192.exe | 105.0 | malicious / 1.000 | malicious / 1.000 | unsigned | 是 | 16729 | 22615 | 1922 | 1923 |
| 0948dd8a647cb181_chromeXX_64.exe | 102.5 | malicious / 1.000 | malicious / 1.000 | unsigned | 是 | 14991 | 26903 | 2010 | 2011 |
| d44e0bee5cb7367e_Chrome_Setnp.exe | 102.4 | malicious / 1.000 | malicious / 1.000 | unsigned | 是 | 15674 | 28586 | 1581 | 1579 |
| fa8218bcf7ea6a39_谷歌浏览器.msi | 83.0 | suspicious / 0.740 | suspicious / 0.740 | 非 PE | 是 | 24572 | 41471 | 1499 | 1499 |
| 8a0e0ba8e00b4b15_Letsvpm-chn2026.exe | 74.9 | malicious / 1.000 | malicious / 1.000 | unsigned | 是 | 11574 | 16709 | 1492 | 1492 |
| 7076167b8a766de3_GbrowserSetup.exe | 65.2 | malicious / 0.900 | malicious / 0.900 | ok | 是 | 18697 | 27731 | 1464 | 1464 |
| Ghost-Downloader-3.exe（良性） | 61.2 | clean / 0.001 | clean / 0.001 | ok | 是 | 4231 | 8674 | 641 | 640 |
| Undocked.PowerShell.Worker.exe（良性） | 60.7 | clean / 0.000 | clean / 0.000 | ok | 是 | 1073 | 2798 | 760 | 761 |

汇总：**21/21 sha256 与 manifest 一致**、**21/21 truncated=False**、Authenticode 分布 `mismatch 4 / unsigned 12 / ok 3 / 非 PE 2`（修复前后完全一致）、
峰值内存 mean **1474.8MB → 1476.0MB**（+1.2MB，噪声级）、max 2010.2 → 2010.6MB。

### 峰值内存说明（诚实归因）

峰值 delta 远大于文件本身（172MB 文件 → 1728MB），而且 before/after 几乎一样，说明这**不是本次改动引入的**。
归一因看：大文件路径的主要开销是「识别到安装包/加壳 → 拆出载荷 → 载荷再扫一遍（深度 2）」，
候选载荷会被复制到内存并各自再做一次特征提取；峰值由这条递归链决定。
本次只在大文件尾部多读 8MB 分块（不保留），对峰值影响 <10MB。

---

## 7. 大文件路径开销（改动前后公平 A/B）

耗时列受并行任务影响不可比，所以又做了一次**同一进程内交错 A/B**（老路径 = V7 的「读 min(size,cap) 后
scan_bytes」；新路径 = `scan_file` 流式整文件哈希 + 截断标记；每样本 2 轮，轮间交换执行顺序）：

| 样本 | MB | 老路径 ms | 新路径 ms | 差 | 判定/sha 一致 |
|---|---:|---:|---:|---:|---|
| `GbrowserSetup.exe` | 65.2 | 16231 | 16260 | +0.2% | 是 |
| `Wps_Office_v10_x64_win.exe` | 105.7 | 14175 | 13973 | -1.4% | 是 |
| `SG.Setupbiyi.5.16.11.5lln.exe` | 172.3 | 22176 | 21884 | -1.3% | 是 |
| **平均** | — | **17527.0** | **17372.6** | **-0.9%** | 是 |

结论：对 ≤cap 的文件，新路径与老路径是同一份读取 + 同一份哈希，只多一个分支和几个字段，
大文件没有可测的额外开销（-0.9% 属于测量噪声）。
原始数据：`data/reports/v8_oversize_ab_large.json`。

---

## 8. 测试

### 8.1 新增 `tools/test_oversize.py`（可独立运行，打印 PASS/FAIL 表并返回退出码）

| 用例 | 覆盖内容 | 结果 |
|---|---|---|
| T1 | 21 个 >60MB 真实样本流式 SHA256 = manifest | **PASS**（21/21） |
| T2 | 真实大样本 `scan_file`：sha/truncated/判定与分数不矛盾；`--full` 扫全部 21 个 | **PASS**（21/21） |
| T3 | cap 覆盖后 `truncated=True`、`size=原始`、`analyzed_bytes=cap`、`factors.truncated` | PASS |
| T4 | 截断文件 Authenticode = `skipped`（≠unparsable≠mismatch），且不误判 | PASS |
| T5 | 同前缀不同尾部：真实 sha 不同、内存/磁盘缓存互不命中、换 cap 不复用 | PASS |
| T6 | 裁决矛盾修复：有确定性证据不降级；无证据仍降级（保留既有行为） | PASS |
| T7 | `--full`：真实 260MB 文件只分析前 256MB，sha 仍是整文件真实哈希 | **PASS**：`truncated=True / size=260MB / analyzed=256MB / sha=整文件真实哈希`，单次 3068ms |
| T8 | 小文件耗时回归（同进程交错 A/B，20 样本 × 2 轮） | **PASS**：默认轮 -2.8%（276.96 vs 284.94ms）、`--full` 轮 +6.3%（178.98 vs 168.40ms），两轮都在 +10% 容差内 |

运行记录：
- 默认：`PASS 33 / FAIL 0 / SKIP 1`（跳过 T7，54.4s）
- `--full`：`PASS 97 / FAIL 0 / SKIP 0`（459.6s，T1 21/21、T2 扫完全部 21 个 >60MB 样本、T7 260MB 真实文件）

### 8.2 既有测试

| 命令 | 结果 |
|---|---|
| `python -m pytest -q tests/` | **19 passed**（17.6s） |
| `python -m pytest -q`（仓库根，会收集 `tools/`） | 19 passed + 5 个 `tools/test_emulator.py` 既有收集错误（`test_*(samples)` 需要 `samples` fixture，是独立工具入口而不是 pytest 用例，与本次改动无关） |
| `tools/test_cache.py` | **11/11 通过**（含「体积不符则 miss」；新增「分析字节数不符则 miss」） |
| `tools/test_containers.py` | **全部通过**（ZIP / 7z / CAB 都能拆出内层 PE） |
| `tools/test_packers.py` | **全部通过**（UPX 去壳、内嵌 PE、干净系统文件无误判、引擎端到端 0.9055） |
| `tools/test_security_log.py` | **19/19 通过**（格式契约不受本轮影响） |
| `python tools/eval_modern.py --help` | 正常（`--manifest/--benign/--workers/--modern-workers/--no-engine/--limit/--tag`） |

---

## 9. 仍然存在的限制（不粉饰）

1. **>256MB 只分析前 256MB**：判定基于前缀；尾部载荷可能被漏掉。这是执行上限，不是「已全部分析」。
2. **截断文件的 Authenticode 永远 `skipped`**：只算一半摘要会误报，所以本层选择「不下结论」。
   截断文件同样不做品牌仿冒/PUP 评分（证书主体/版本信息可能在后半段）——这是保守方向。
3. **`skip_over_bytes` 仍是 512MB**：超过直接不扫（`walk` 会跳过），不是截断分析。
4. **训练特征缓存会整体重算一次**：`features.npz` 指纹里加了 `max_bytes`，64MB 口径的旧缓存自动失效。
5. **评测/开发脚本各有自己的读取上限**（`tools/eval_manifest.py` 32MB、`tools/eval_temporal.py`/`eval_rank_fusion.py`/`eval_leak.py`/`verify_strings.py` 64MB 等）：
   它们不是生产扫描路径，本次未统一；用它们做对比时要注意「读的不是全文」。
6. **语料构建策略不变**：`data/corpus.py: build_manifest(max_size=64MB)` 是采集筛选，不是分析读取。
7. **解包/模拟预算保留**：7z 32MB / ZIP 16MB / 安装包 2000 条目·256MB / emu 单次分配 64MB。超预算一律显式标注，但内容确实没分析。
8. **并行扫描的内存风险**：单进程扫 172MB 安装器实测峰值 delta ~1.7GB；12 个 worker 同时遇到大文件会成倍放大。
   大文件批量扫描时应限制并发（`workers`）或串行处理 >60MB 文件。
9. **截断文件在 YARA 冲突分支中的行为**：确定性证据守卫同样适用；如果前缀里没有 HashMismatch（因为证书表在后半段），仍可能走「冲突降级为可疑」，这是正确方向（不假装确定）。

---

## 10. 复现命令

```powershell
cd E:\le\0Safe\my2dream

# 大文件端到端自检（默认约 1 分钟；--full 额外扫 21 个大样本 + 260MB 真实用例）
.venv\Scripts\python.exe tools\test_oversize.py
.venv\Scripts\python.exe tools\test_oversize.py --full

# 既有回归
.venv\Scripts\python.exe -m pytest -q tests/
.venv\Scripts\python.exe tools\test_cache.py
.venv\Scripts\python.exe tools\test_containers.py
.venv\Scripts\python.exe tools\test_packers.py
.venv\Scripts\python.exe tools\test_security_log.py
```

原始测量数据：`data/reports/v8_oversize_bench_before.json` / `data/reports/v8_oversize_bench_after.json`

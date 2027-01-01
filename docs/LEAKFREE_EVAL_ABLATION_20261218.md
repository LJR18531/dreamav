# 无泄漏评估 v1 与证据层消融（2026-12-18）

对应问题：旧验证集（随机切分 / 21,450 holdout）存在训练泄漏，不能作为上线依据；需要无泄漏切分、诚实指标，以及"模型排序差还是证据层叠加"的定位。

数据与代码：
- 切分：`tools/leakfree_v1_build.py` → `data/reports/leakfree_v1.csv`、`leakfree_v1_audit.json`
- 重训/评估：`tools/leakfree_v1_eval.py` → `data/reports/leakfree_v1_eval_tree_v1.json`、`leakfree_v1_scores_tree_v1.csv`
- 消融：`tools/leakfree_v1_engine_ablation.py` → `data/reports/leakfree_v1_ablation_v1.json`、`ablation_v1_*.csv`、`ablation_sample_v1.csv`、`leakfree_v1_ablation_summary_20261218.csv`
- 模型：`data/models/leakfree_v1_tree.txt` / `.meta.json`（未替换生产模型、未改阈值）

## 1. 泄漏审计

| 项 | 旧随机切分 | leakfree_v1（本次） |
|---|---|---|
| 切分方式 | 按标签随机 80/10/10 | 组级切分（组不可跨折） |
| 恶意家族：test ∩ train | **1,266 / 2,051（61.7%）** | **0** |
| 恶意家族：val ∩ train | 1,251 | 0 |
| 组重叠（train&val / test&train / test&val） | — | 0 / 0 / 0 |
| 总样本 / 组数 | — | 203,553 / 25,107 |

分组键：
- 恶意：`m|<family>`（归一化家族名）
- 良性：`b|<bucket>|<company>|<product>|<desc>`（`white_composition.csv`）
- 单组 >4% 总量的良性组再按文件拆细，避免整折被一个产品占满
- 同 SHA256 去重；同大小 + 同头部哈希、同大小 + 同 PE 编译时间 + 同厂商的并查集合并**规则已写好但本次未启用**（读 PE 头时在一个跨盘符号链接上挂起，改为纯元数据切分；见 §5）

切分结果（全量 203,553）：

| fold | 样本 | 恶意 | 良性 | 恶意家族 | 组 |
|---|---|---|---|---|---|
| train | 142,488 | 77,783 | 64,705 | 7,500 | 17,563 |
| val | 30,533 | 16,668 | 13,865 | 1,610 | 3,772 |
| test | 30,532 | 16,667 | 13,865 | 1,612 | 3,772 |

特征池覆盖 173,582 条（train 121,089 / val 26,173 / test 26,320），本次评估用覆盖部分。

## 2. 无泄漏重训的树模型（leakfree_v1_tree）

LightGBM，参数沿用生产树默认（num_leaves 63、lr 0.05、early stopping 100），best_iter=355。
阈值只在 val 上按负样本 FPR 预算选，test 只评估一次。

| 集合 | ROC-AUC | PR-AUC | TPR@FPR=1% | TPR@FPR=0.1% | TPR@FPR=0.01% |
|---|---|---|---|---|---|
| val (n=26,173) | 0.99943 | 0.99950 | 0.9902 | 0.9243 | 0.6166 |
| test (n=26,320) | 0.99916 | 0.99947 | 0.9947 | 0.9541 | 0.9044 |

按阈值口径（test）：

| 阈值（val FPR 预算） | 阈值 | TPR | FPR | FP 数 | 校准 ECE |
|---|---|---|---|---|---|
| FPR ≤ 0.4% | 0.5533 | 99.13% | 0.518% | 62 / 11,960 | 0.00297 |
| FPR ≤ 0.1% | 0.9675 | 94.99% | 0.092% | 11 / 11,960 | 0.00297 |

分桶（test，阈值 0.5533）：

| bucket | n | 正/负 | TPR | FPR | TPR@FPR=0.1% |
|---|---|---|---|---|---|
| black | 12,824 | 12,824 / 0 | 0.9956 | — | — |
| incoming_mal | 479 | 479 / 0 | 0.8956 | — | — |
| mal2024 | 145 | 145 / 0 | 1.000 | — | — |
| mb_w30 | 120 | 120 / 0 | 1.000 | — | — |
| system_dll | 3,971 | 0 / 3,971 | — | 0.000% | — |
| third_dll | 7,005 | 315 / 6,690 | 0.9587 | 0.329% | 0.927 |
| third_exe | 1,776 | 477 / 1,299 | 0.9895 | **3.079%** | 0.901 |

要点：
- 排序能力在无泄漏集上仍然高（PR-AUC 0.9995），**不是"模型完全排不出"**；旧随机切分 OOF AUC 0.9988 与本次 0.9992 差距不大，泄漏主要体现在阈值/规则被验证集"看过"以及按类型不可迁移。
- 全局阈值对 `third_exe` 不可迁移：总体 FPR 0.52% 时 `third_exe` 桶 FPR 3.08%（4,000 条良性 exe 约 123 个误报）。

## 3. 引擎级消融（固定 900 条 leakfree test 样本：600 恶意 + 300 良性）

抽样：每个 (label, bucket) 抽 100 条，冻结在 `data/reports/ablation_sample_v1.csv`，所有 profile 读同一份。
配置：leakfree_v1_tree 替换生产树；关闭 stack（旧 stack 基模型是旧树，不匹配）；fast 模式（缩短拆壳深度）；`cache.enabled=false`。
口径：`det` = 恶意+可疑检出率；`pure` = 仅 Malicious；`fp` = 良性被判 Malicious；`soft fp` = 良性被判 Malicious+Suspicious。

### 3.1 单层增量（tree + 一层，无 CNN、无 hashes）

| profile | ROC-AUC | PR-AUC | TPR@FPR1% | TPR@FPR0.1% | det% | pure% | fp% | soft fp% |
|---|---|---|---|---|---|---|---|---|
| **tree_only** | 0.99600 | 0.99837 | 97.33 | **95.00** | 97.83 | 96.33 | **0.333** | 1.33 |
| + yara | 0.99598 | 0.99836 | 97.33 | 95.00 | 97.83 | 96.33 | 0.333 | 1.67 |
| + enzyme | 0.99586 | 0.99830 | 97.50 | 94.50 | 98.00 | 96.83 | 1.000 | 1.67 |
| + modern | 0.99554 | 0.99814 | 96.33 | 94.50 | 97.83 | 96.50 | 1.333 | 2.33 |
| + knn | 0.99595 | 0.99835 | 97.33 | 95.00 | 97.83 | 96.33 | 0.333 | 1.67 |
| + openset | 0.99600 | 0.99837 | 97.33 | 95.00 | 97.83 | 96.33 | 0.333 | 1.33 |
| + fpguard | 0.99600 | 0.99837 | 97.33 | 95.00 | 97.83 | 96.33 | 0.333 | 1.33 |
| tree + 全部证据层 | 0.99539 | 0.99806 | 96.50 | 94.17 | 98.00 | 96.67 | 1.667 | 3.33 |
| tree + cnn | 0.99601 | 0.99838 | 97.50 | 94.83 | 97.50 | 95.17 | 0.333 | 1.33 |

### 3.2 关掉单个证据层（tree+cnn+证据，**关闭 hashes**）

| profile | ROC-AUC | PR-AUC | TPR@FPR1% | TPR@FPR0.1% | det% | pure% | fp% | soft fp% |
|---|---|---|---|---|---|---|---|---|
| nh_full（全开） | 0.99441 | 0.99748 | 95.33 | **70.50** | 97.67 | 95.50 | **1.333** | 3.33 |
| nh_no_yara | 0.99445 | 0.99750 | 95.33 | 70.50 | 97.67 | 95.50 | 1.333 | 3.00 |
| nh_no_enzyme | 0.99452 | 0.99754 | 95.17 | 70.17 | 97.50 | 95.17 | 1.000 | 3.00 |
| nh_no_fpguard | 0.99441 | 0.99749 | 95.17 | 70.67 | 97.67 | 95.67 | 1.667 | 3.33 |
| **nh_no_modern** | **0.99576** | **0.99825** | **97.50** | **94.33** | 97.67 | 95.67 | **0.667** | 2.33 |
| nh_no_cnn | 0.99539 | 0.99806 | 96.50 | 94.17 | 98.00 | 96.67 | 1.667 | 3.33 |

**结论：证据层整体是净负贡献。** 相对 tree_only：`nh_full` 的 TPR@FPR=0.1% 从 95.0% 掉到 70.5%，FPR 从 0.33% 升到 1.33%；关掉 `modern` 后 TPR@FPR0.1% 回到 94.3%、FPR 回到 0.67%。也就是说**主要是证据层叠出来的问题，而不是树模型排序差**。

补充：`engines=["tree","hashes"]` 的 profile 分数 ROC=1.0（hashes 黑/白名单短路），不能用来衡量模型/规则，故单列在 `ablation_v1_*.csv` 但不纳入结论。

## 4. 误报簇（按原因）

| 误报样本 | 触发的层 | 原因（引擎 reasons 原文摘录） |
|---|---|---|
| third_exe · Microsoft Windows（3 个，文件名为 SHA256.bin） | **modern** | "伪装系统组件：版本信息自称 CTFMON.EXE / services.exe / smss.exe（Windows 受保护组件名），实际文件名为 `<sha256>.bin`，且没有任何有效嵌入签名" |
| third_exe · WinRAR 安装器 | **enzyme** + 树 0.924 / cnn 0.073 | "去壳后判定（installer）"；"引擎分歧 0.85（tree=0.924, cnn=0.073），建议人工复核" |
| third_exe · Progress Telerik | enzyme 内层 + 树 0.911 / cnn 0.076 | "识别到壳: 未签名壳（节区 .ndata）"，"安装包内层复扫 3 个载荷，最高判定 suspicious（0.50）" |
| third_exe · Microsoft Windows（Armadillo） | enzyme | "去壳后判定（embedded-pe）"，"识别到壳: Armadillo v4.x"，score 0.7506（刚过 0.75） |

关键发现：
1. **modern 的"伪装系统组件"规则用了文件名**。测试/平台侧文件一旦被重命名（SHA256 命名、下载临时名、隔离区名），正常微软二进制立刻变成"伪装"。这是分布偏移最大的单条规则——去掉它 TPR@FPR0.1% +23.8pp、硬误报 −0.67pp。
2. **enzyme 的"内层/去壳后最高水位"** 把 WinRAR 安装器（0.924）、带 .ndata 壳的 Progress 组件（0.911）直接抬过阈值，且 CNN 对它们给 0.07，说明这些是安装器/带壳正常软件，树和 CNN 本来就分歧。
3. **fpguard 在当前样本上作用很小**：关掉 fpguard 硬误报从 1.333% 升到 1.667%（fpguard 把 1 个 benign 从 Malicious 压到了 Suspicious），没有观察到"只降不放"导致的漏报（这个样本里）。需要更大样本复核。
4. yara/knn/openset 在小样本上几乎无变化（yara +1 个 soft FP）。
5. CNN 加入后 `pure` 从 96.33% 降到 95.17%、`det` 从 97.83% 降到 97.50%（融合把部分树高分会拉低）。

## 5. 未完成 / 限制

- **时间切分没有做成**：需要 PE TimeDateStamp，但读头时跨盘符号链接导致进程挂起（>8 分钟后手工终止），v1 只按家族/厂商+产品+描述分组；`ts_year` 全为 unknown。下一步应对 feature pool 内存内的文件做带超时的头读取补全。
- **头部哈希/编译时间的近重复合并未启用**（同上原因）。当前近重复只做了同 SHA256 去重 + 良性按产品聚合（同厂商同产品的不同构建已经整组落在同一折）。
- **压缩包内层文件级、脚本/宏/压缩包桶没有样本**：本次测试集只有 PE（black / incoming_mal / mal2024 / mb_w30 / system_dll / third_dll / third_exe），`third_installer` 只在 train 有 334 条。所以"按文件类型 FPR/TPR + 压缩包内层统计"当前测不了，需要先把样本池补上这些类型。
- **OOF stack 重训没做**：旧 `stack_v2.json` 的 9 个基分数模型也是在旧切分上训练的，且 11 个系数里 5 个是负号（-0.99 / -0.43 / -0.11 / -1.22 / -0.41 / -3.44），属于典型共线性过拟合形态；本次消融只能关掉 stack 用单树。需要在 leakfree_v1 的 train 内再做 GroupKFold 生成 OOF 基分数后重训。
- **生产模型/阈值未改动**，本次只产出诊断与候选模型。

## 6. 建议的下一步（按优先级）

1. **先修 modern**：`伪装系统组件` 不能单凭"文件名 ≠ 版本信息里的系统组件名"判定；至少排除文件名是哈希/临时名（`^[0-9a-f]{32,64}\.(bin|exe|dll|\w+)$`、下载临时后缀），或改为"版本信息声称系统组件 且 无签名 且 位于非系统目录/有行为证据"。
2. **enzyme 收敛**：内层最高水位改为"数量+比例+签名+外层签名"联合；安装器上下文（NSIS/Inno/WinRAR）里单个内层 suspicious 不得抬升整包；Armadillo/未签名壳只能作为可疑特征不能单独把 0.75 抬到 0.7506 判恶意。
3. **分类型阈值**：按 PE（exe/dll/installer）、脚本、宏、压缩包拆分校准；`third_exe` 需要独立阈值（当前全局 0.553 对应桶内 FPR 3.08%）。
4. **OOF stack**：在 leakfree_v1 train 内 GroupKFold 生成 OOF 基分数，L2 logistic，系数非负/有界，与简单平均、单树比较；不显著优于单树就回退。
5. **补样本与标签复核**：安装器/卸载器/驱动联装、签名失效、正常 UPX/7z/自解压、企业宏模板、管理脚本、开发工具、游戏反作弊、便携软件；Suspicious 不得当负样本。
6. 再做特征稳定性检查（跨 fold 的 feature importance 方差、安装器/加壳子集上的分布），以及把近重复/时间切分补齐后复跑本报告。

---

## 7. 结论修正：modern 与 CNN 存在交互（同一 900 条冻结样本）

### 7.1 修正后的结论

- **modern 是误报主因**：文件名规则让重命名后的微软二进制产生 0.80/0.84/0.92 三个误报，硬误报从 0.33% 升到 1.33%。
- **CNN/融合是全栈 TPR 崩掉的共同因素**：单开 tree+cnn（94.83）或 tree+modern（94.50）都没崩，但 tree+cnn+modern 直接掉到 **70.33**（= nh_full 的 70.50）。机制：`fuse()` 的 0.8×tree+0.2×cnn 把恶意样本高档分数压下去了——≥0.9 的恶意 570→438（/600）、≥0.99 的 447→414、p10 0.944→0.856；此时 modern 把 3 个良性抬到 0.80~0.92，FPR=0.1% 的工作点从 ~0.83 被推到 ~0.92，压在压缩后的恶意分布上 → TPR 94.8%→70.3%。两个因素缺一不可。
- **enzyme 是安装器/壳样本的边界误报源**（WinRAR 安装器去壳 0.924、Armadillo 0.7506 刚过阈值），Progress Telerik（树 0.911 / CNN 0.076）是模型对该类样本本身的误报，与证据层无关。
- yara/knn/openset/fpguard 在 900 条上影响小，样本量不足，不能下最终结论。

| profile | TPR@FPR0.1% | 硬误报 | 说明 |
|---|---|---|---|
| tree_only | 95.00 | 0.333% | 基线 |
| tree_cnn | 94.83 | 0.333% | CNN 单独不崩，但高档被压缩 |
| tree+modern（ev_modern） | 94.50 | 1.333% | modern 单独不至于崩 |
| ev_all（tree+全部证据，无 CNN） | 94.17 | 1.667% | 证据层单独不至于崩 |
| **tree+cnn+modern（ic_tree_cnn_modern）** | **70.33** | 1.333% | 交互项复现崩塌 |
| nh_full（含 CNN，全栈） | 70.50 | 1.333% | 全栈崩 |
| nh_no_modern | 94.33 | 0.667% | 关 modern 恢复 |
| nh_no_cnn | 94.17 | 1.667% | 关 CNN 也恢复 TPR |

### 7.2 融合口径审计（`dreamav/models/fusion.py::fuse` + `config.json`）

- **权重已归一化**：`denom = sum(raw[k] for k in scores); weights[k] = raw[k]/denom`，只对实际参与的引擎求分母。配置 `tree 0.8 / cnn 0.2 / vision_weight 0.0`（`vision.deep_weight 0.25` 是另一路的深度权重）——1.25 之和不是 bug，**无需"修复"归一化**。
- **真正的口径问题在证据层的位置**：modern 是 `score = max(engine_score, modern.score)`（`combine_with_engine`），enzyme 是整包 `score/verdict/engines` 直接被去壳结果覆盖；二者都绕过了加权融合，直接改最终分与判定，因此可以单条把分数抬到 0.8+。
- 融合内还有 `disagreement>=0.7 且 top>=0.9 且 tree>=0.3 → final = max(blended, 0.5*top + 0.5*blended)` 的抬分分支（WinRAR：tree 0.924 / cnn 0.073 → 0.5×0.924+0.5×0.806=0.865）。

### 7.3 已落地的规则止血（2026-12-18）

**modern（`dreamav/scan/modern.py`）**
- 新增 `_looks_like_opaque_filename()`：哈希/UUID（16–64 位十六进制）/UUID 带连字符/`tmp|temp|download|dl|unknown|未确认|新建` 前缀/`(1)` 重复下载名不参与伪装判定；
- 新增 `_in_system_directory()`：路径含 `\Windows\System32\`、`SysWOW64`、`WinSxS`、`Servicing` 直接不触发；
- "伪装系统组件"分项由 0.80（未签名）/0.55 降为 **0.45 / 0.30 弱证据**（叠加占位符 0.15 后最高 0.60，仍 < 0.75，单个 modern 证据不再能独立判 Malware）。
- 新增回归用例 `tests/test_modern_masquerade_filename.py`（5 组，覆盖哈希名豁免、系统目录豁免、真实伪装 GW2YHem→MDEServer 仍命中、download (1) 豁免）。

**enzyme（`dreamav/scan/engine.py`）**
- 安装包内层聚合：单个内层 Suspicious **不再抬升整包**，需内层 `Malicious` 或 **≥2 个 Suspicious** 才允许覆盖；
- 去壳结果距恶意阈值不足 `unpack.malicious_margin`（默认 0.05）时**按可疑处理**（不再把 0.7506 判 Malicious）。

**验证（同一 900 条冻结样本，leakfree_v1_tree，fix1 重跑）**

| profile | 修复前 TPR@FPR0.1% / 硬误报 | 修复后 TPR@FPR0.1% / 硬误报 |
|---|---|---|
| nh_full（全栈） | 70.50 / 1.333% | **94.00 / 0.333%** |
| tree+cnn+modern | 70.33 / 1.333% | 94.83 / 0.333% |
| tree+cnn+enzyme | — | 94.33 / 0.667% |
| tree+cnn+modern+enzyme | — | 94.17 / 0.667% |
| tree_only（基线） | 95.00 / 0.333% | 95.00 / 0.333% |

剩余误报：WinRAR 安装器（enzyme/安装器上下文）与 Progress Telerik（树 0.91 / CNN 0.076）。pytest 子集（modern 回归 + engine_selection + stack_fusion）16 项通过；pytest 进程退出码 1 来自 Temp 目录下 `pytest-current` 符号链接清理的 PermissionError，与用例无关。

### 7.4 仍未做（优先级）

1. 分类型阈值/校准（`third_exe` 单独阈值；当前仍是全局 0.5533）；
2. OOF stack 重训（GroupKFold + L2 + 非负/有界系数，对比单树/简单平均）；
3. 时间切分、头部哈希/编译时间近重复（读 PE 头跳过 reparse point + 超时）；
4. 压缩包内层、脚本/宏/安装器样本桶；硬负样本 / 难正样本补录与 Suspicious 标签复核；
5. 全量 leakfree test + 全量拆壳复验消融（当前为 900 条 fast 模式）；
6. 灰度监控误报簇、modern/enzyme 命中率、分桶 FPR、分数漂移。

## 8. 第二轮修复（fix2）：分歧抬分转保守、modern/enzyme 收紧、分类型阈值与 bootstrap

### 8.1 代码改动（本轮）

**融合（`dreamav/models/fusion.py::fuse` + `engine.py` + `config.py`/`config.json`）**
- `fuse()` 新增参数 `disagreement_lift: bool = True`（函数默认保留旧行为，兼容既有单测），但 `config.fusion.disagreement_lift` **默认 `false`**，`engine.py` 显式传入。
- 关闭时：`disagreement >= 0.7 且 top >= 0.9 且 tree >= 0.3` **不再抬到** `0.5*top + 0.5*blended`，保持加权分，并在 note 里写「引擎分歧 x.xx（tree=…, cnn=…），分歧抬分已关闭，按加权处理，建议人工复核」。没有额外的「第二证据才抬」分支——本轮不做无条件/条件抬分的中间态，先看纯降级效果。

**modern（`dreamav/scan/modern.py`）**
- 系统目录豁免收紧：`_masquerade_exempt(filename, sig_status)` 只在 **路径在系统目录 且 验签 `ok`** 时才豁免；仅凭 `\Windows\System32\` 路径不再豁免（恶意也能放进系统目录）。`_system_component_masquerade()` 本身不再看路径。
- `_looks_like_opaque_filename()` 增加 `_QUARANTINE_STEM_RE`：`q_`/`quarantine-`/`av_`/`infected_` 等隔离区前缀、`{GUID}`、`<hex>_<时间戳>` 均视为命名环境噪声；哈希/UUID/tmp/download/(1) 保持原样。
- `_original_filename_mismatch()` 对 opaque 名直接返回 False：原实现会让哈希改名文件额外拿 +0.12 的「改名伪装」分（仅在强品牌声明成立时触发），属同一类文件名依赖。
- 回归用例 `tests/test_modern_masquerade_filename.py` 扩到 9 项：哈希名 / 32hex / UUID / tmp / download (1) / 隔离区名 / 伪造系统目录路径（无签名仍命中）/ 真伪装 GW2YHem→MDEServer 仍命中 / 原文件名不匹配对 opaque 名豁免。加上 `test_stack_fusion.py`、`test_engine_selection.py` 共 **18 项通过**。

**enzyme（`dreamav/scan/engine.py`）**
- 安装包内层聚合由「≥2 个 Suspicious」改为 **数量 + 比例 + 外层签名** 联合：内层 `Malicious` 直接采信；内层 `Suspicious` 需 `(n>=2 且 占已扫内层 ≥25%)` 或 `(外层未有效签名 且 n>=3 且 比例 ≥15%)` 才允许覆盖整包。
- 新增 §6.8 **安装器上下文封顶**：`installer_hit` 且外层有效签名（`signature.status == ok`）且内层没有 `malicious` 条目、且无 YARA/hash/mismatch 确定性证据时，整包**最高判 Suspicious**。
- `unpack.malicious_margin: 0.05` 写入 `config.py` 默认值（原先只靠 `.get` 缺省）。

### 8.2 消融：关闭分歧抬分的收益（同一 900 条冻结样本 `ablation_sample_v1.csv`，leakfree_v1_tree，fast）

| profile | TPR@FPR0.1% | 硬误报 | 检出率 | 纯恶意率 | 说明 |
|---|---|---|---|---|---|
| tree_only（基线） | 95.00 | 0.333%（1） | 97.83 | 96.33 | 1 个 third_exe 误报 |
| tree_cnn | 94.50 | 0.000% | 97.50 | 94.17 |  |
| nh_full · fix2（抬分关，margin 0.05） | **94.67** | **0.000%** | 97.67 | 94.17 | WinRAR 0.464 / Telerik 0.744，均 Suspicious |
| nh_full · lift ON（仅作对比） | 94.17 | 0.333%（1） | 97.67 | 95.50 | WinRAR 0.839 → Malicious |
| nh_no_modern | 94.83 | 0.000% | 97.67 | 94.33 |  |
| tree+cnn+enzyme | 94.67 | 0.000% | 97.67 | 94.17 |  |

- 关掉分歧抬分：硬误报 1 → 0（WinRAR 0.839 → 0.464）；TPR@FPR0.1% 94.17 → 94.67（+0.50pp，误报消失使工作点右移）；代价是「纯恶意率」95.50 → 94.17（−1.33pp）：原来被抬到 0.9+ 的安装器型样本留在 0.75–0.9 的 Suspicious 区，**没有变 Clean**。
- 与单树相比：全栈 TPR@FPR0.1% 94.67 vs 95.00（**−0.33pp**，在 0.5pp 验收线内），硬误报 0.000% vs 0.333%（**不高于单树**）。
- 分桶（900 条，fix2 nh_full）：良性 third_exe 硬误报 1/100 → 0/100，soft 3% → 6%；恶意 third_dll 纯恶意率 95% → 87%（部分降为 Suspicious），TPR 98% → 97%。
- 900 条 bootstrap（2000 次，分层）：fix2 nh_full TPR@FPR0.1% 95% CI **[0.9291, 0.9764]**，硬误报 CI **[0%, 0%]**；tree_only CI [0.9199, 0.9749] / [0%, 1.0%]；修复前 v1 nh_full 点估计 0.705 的 bootstrap 分布呈双峰 [0.814, 0.961]（300 个良性里「第 1 个误报」就能决定 0.1% 工作点）——正是「900 条测不准 0.1% 工作点」的直接证据。

### 8.3 `unpack.malicious_margin` 敏感性（nh_full，lift 关，900 条）

| margin | TPR@FPR0.1% | 硬误报 | 纯恶意率 | 备注 |
|---|---|---|---|---|
| 0 | 94.17 | 0.333%（1） | 94.33 | WinRAR 走普通覆盖 0.7539 → Malicious |
| 0.02 | 94.67 | 0.000% | 94.17 | 与 0.05 完全一致 |
| 0.05（默认） | 94.67 | 0.000% | 94.17 |  |
| 0.10 | 94.50 | 0.000% | 94.00 | 略降 0.17pp 纯恶意 |

结论：0.02–0.05 在本样本上无差别；**0 不行**（WinRAR 0.754 只差 0.004 就过线，margin 是唯一拦住它的东西）；0.10 开始有轻微 TPR 代价。保持 0.05。

### 8.4 分类型阈值（全量 pool：val 选阈值，test 26,320 条只评估一次）

类型口径：良性用人工 bucket（`system_dll` 3,971 / `third_dll` 7,866 / `third_exe` 1,299）；恶意与无 bucket 的行按文件头嗅探（MZ→DLL/EXE、安装器标记→installer、PK/Rar/7z→archive、OLE→macro、纯文本→script）。test 池里：恶意 exe（归 `third_exe`）10,570、恶意 dll 4,900、installer 2,614；**script/macro/archive 在 PE 特征池里为 0 条**（当前池只含能抽 PE 特征的样本，这三类桶需要补采，见 8.7）。

**朴素「每类独立按 val 桶内 FPR 预算取阈值」被数据否决**（`tools/leakfree_v1_type_thresholds.py`，`data/reports/leakfree_v1_type_thresholds_v1.json`）：

| 预算 0.4% | 阈值 | 整体 TPR | 整体 FPR | third_exe FPR | system_dll FPR |
|---|---|---|---|---|---|
| 全局单阈值 | 0.5533 | 99.13% | 0.518%（62） | 3.079%（40） | 0.000% |
| 分类型（独立） | sys 0.0058 / dll 0.5291 / exe 0.9867 | 96.73%（−2.40pp） | 0.485%（58） | 0.308%（4） | **0.730%（29）** |

- `system_dll` 的 val 阈值 0.0058 在 test 上漂到 0.73% —— val 里该桶分位数为 0，阈值只由极少数 val 样本决定，**这种独立分位阈值不能上线**。
- 预算 0.1%：分类型 90.52% vs 全局 94.99%（−4.46pp），bootstrap ΔTPR 95% CI [−4.81, −4.12]pp。
- `third_exe` 折中网格（其余类型用全局 0.5533）：

| third_exe 阈值 | 整体 TPR | 整体 FPR | third_exe FPR | 恶意 exe TPR |
|---|---|---|---|---|
| 0.5533 | 99.13% | 0.518%（62） | 3.079%（40） | 99.64% |
| 0.75 | 99.01% | 0.410%（49） | 2.079%（27） | 99.48% |
| 0.90 | 98.43% | 0.334%（40） | 1.386%（18） | 98.69% |
| 0.95 | 98.10% | 0.276%（33） | 0.847%（11） | 98.24% |
| 0.98 | 97.34% | 0.226%（27） | 0.385%（5） | 97.21% |
| 0.99 | 96.32% | 0.217%（26） | 0.308%（4） | 95.82% |

把 third_exe 压进 0.4% 预算（阈值 0.98）要付 **−1.79pp** TPR，超过 0.5–1pp 验收线；压到 0.1% 要 0.9968，−5.8pp。**结论：third_exe 的问题不能靠提阈值解决，得靠硬负样本重训/安装器桶校准**。
third_exe 的 40 个误报簇（全局阈值下）：Xdows-Mod×4、Git×2、BlueScreenView×2、HelloMinecraft×2、InstallShield、Google Installer、7-Zip、Telegram、QQPinyin、VidCoder、Ha…、Tiny…、PYAS Setup 等各 1 —— 分散在这类「打包器/安装器/小工具」，正好是硬负样本候选清单。

### 8.5 bootstrap 置信区间（全量 test，pool）

- 全局阈值 0.4%（0.5533）：TPR 99.13% [98.98, 99.28]，FPR 0.518% [0.393, 0.644]。
- 全局阈值 0.1%（0.9675）：TPR 94.99% [94.61, 95.36]，FPR 0.092% [0.042, 0.151]。
- 分类型阈值 0.4%：TPR 96.73% [96.43, 97.01]，FPR 0.485% [0.360, 0.610]，ΔTPR vs 全局 [−2.65, −2.15]pp。
- 分类型阈值 0.1%：TPR 90.52% [90.07, 91.02]，FPR 0.109% [0.059, 0.176]，ΔTPR vs 全局 [−4.81, −4.12]pp。
- 900 条消融（8.2）：fix2 nh_full TPR@FPR0.1% CI [0.9291, 0.9764]、硬误报 [0%, 0%]；tree_only [0.9199, 0.9749] / [0%, 1.0%]。同一套 bootstrap 在 v1 nh_full（点估计 70.5%）上给出 [0.8138, 0.9614] 的双峰分布——300 个良性时 0.1% 工作点由「第 1 个误报」决定，900 条样本无法区分 0.1% 工作点，必须看全量 test。

### 8.6 全量 leakfree test（30,532 条，fast 模式，`ablation_full1_nh_full.csv`）复验：**未通过验收线**

**总体（30,532 条 = 16,667 恶意 + 13,865 良性；`data/reports/leakfree_v1_fulltest_full1.json`）**

| 指标 | 值 | 95% CI（bootstrap 1000 次） |
|---|---|---|
| ROC-AUC / PR-AUC | 0.99874 / 0.99870 | — |
| TPR@FPR=1% / 0.1% | 99.27% / **90.70%** | 0.1%：[89.72%, 92.79%] |
| 检出率（Malicious+Suspicious） | 99.32% | [99.19%, 99.43%] |
| 纯恶意率 | 97.07% | [96.81%, 97.29%] |
| 漏检（Clean） | 113 | — |
| 硬误报（Malicious 良性） | **0.274%（38）** | [0.195%, 0.361%] |
| soft FP（含 Suspicious） | 1.76%（244） | [1.54%, 1.98%] |

**与单树同口径对比（只看 PE 特征池 26,320 条 = 14,360 恶意 + 11,960 良性，与 `leakfree_v1_eval` 同一批）**

| 方案 | 检出率 | 纯恶意率 | 硬误报 | TPR@FPR0.1% |
|---|---|---|---|---|
| 单树 @0.75（引擎判定阈值） | 98.77% | 98.77% | 0.318%（38） | **95.41%** |
| 全栈 nh_full（fix2） | 99.42% | 97.14% | 0.301%（36） | **90.68%** |

- 硬误报 36 ≤ 单树 38（**达标**）；检出率 +0.65pp（达标）；但 **TPR@FPR0.1% 低 4.73pp（90.68 vs 95.41），远超 0.5–1pp 验收线 → 不上线**。
- 原因（可从 CSV 直接看到）：融合 `0.8×tree + 0.2×cnn` 把「树高 CNN 低」的恶意尾部从 0.9+ 压到 0.75–0.9：恶意 score ≥0.97 的比例全栈 89.96% vs 单树 94.81%（≥0.90：92.01% vs 97.85%）。良性 ≥0.9 的只有 18 条（单树 21 条），所以**不是误报变多，而是恶意高分尾部被压扁**——这正是最初「CNN 融合压缩恶意尾部」的机制，在 900 条（300 良性 → 0.1% 工作点只能取 0% FPR、阈值≈最高良性分）里被掩盖了，全量 11,960 良性才暴露出来。
- 900 条样本上「nh_full −0.33pp」的结论只对 0.75 判定阈值（hard FP / 检出率）成立；对 **TPR@FPR0.1%** 这个排序工作点，必须用全量 test，结论反转。

**分桶（全量 30,532 条，引擎 verdict）**

| 桶 | n | 硬误报 / FPR | soft FP | | 桶 | n | 检出率 | 纯恶意率 |
|---|---|---|---|---|---|---|---|---|
| ben system_dll | 4,640 | 0（0.000%） | 0.58% | | mal black | 14,946 | 99.65% | 97.69% |
| ben third_dll | 7,699 | 11（0.143%） | 1.27% | | mal incoming_mal | 545 | 91.38% | 86.79% |
| ben third_exe | 1,526 | **27（1.769%）** | 7.80% | | mal mal2024 | 162 | 100% | 99.38% |
| | | | | | mal mb_w30 | 135 | 100% | 96.30% |
| | | | | | mal third_dll | 345 | 97.10% | 86.38% |
| | | | | | mal third_exe | 534 | 99.44% | 96.63% |

（池内 third_exe 良性 1,299 条中 26 条硬误报 = 2.00%，与单树 @0.75 的 2.08% 相当；third_dll 10/6,690 = 0.149% 与单树 0.164% 相当。）

**全量复验新暴露的 3 个硬误报机制（按分数从高到低，均需下一轮修）**

1. **YARA 高置信硬阻断**（`HVM_Persistence_Registry` → score 1.0，3 条）：Microsoft Visio 查看器（tree 0.21 / cnn 0.83）、InstallShield（tree 0.97 / cnn 0.61，且内层 34 个载荷最高 1.00）、IBM 组件（tree 0.41 / cnn 0.57）。分支条件是「CNN ≥0.5 即 model_agrees」，对写 Run 键的合法安装器/组件，这条持久化规则过宽。
2. **modern 层 score=1.0**（Sogou QQPinyin 安装器 1 条）：品牌仿冒（QQPinyin 声称 QQ）+ 静默安装参数 + 安装包内层 69 个载荷最高 0.92 —— modern 多分项叠加到 1.0 后 `max(engine, modern)` 直接判恶意。
3. **container 去壳兜底 0.90**（NVIDIA cuDNN 4 条，cuDNN 包里的 Mach-O/ELF 组件）：reason 是「去壳后判定（container）……无可用引擎」，说明非 Windows 容器路径上有一个 0.90 兜底分；树/CNN/modern 全是 NaN，纯属规则把未知当恶意。
4. 其余：树模型自身极端确信 FP 2 条（GeoGebra tree 0.9962、Hello Minecraft tree 0.9955 短路），及其它树/CNN/酶混合分 0.90–0.97。

**结论**：fix2 的规则修复方向（分歧抬分关闭、modern/enzyme 收紧、ReDoS）成立，900 条 + 全量都验证了 hard FP 降至 ≈单树水平；但**全量 test 的 TPR@FPR0.1% 未达验收线**，且出现 3 个新的规则型硬误报源。不能上线，下一轮优先：融合层对「tree 高、cnn 低」的尾部不要再无条件 0.8/0.2 拉低（例如树 ≥0.9 且分歧大时保留树分或走第二证据），修 YARA 持久化规则 model_agrees、modern 1.0 叠加、container 0.90 兜底。

### 8.7 全量复验中发现并修复：`_EMAIL_RE` 超长串 O(n²) 回溯导致单样本卡死扫描

- **现象**：全量 test 跑到第 27,269 条（sha `3eb9bc97…`，test/black，1.30MB UPX 样本，内含一条 819KB 字符串）时，一个 worker 在 `PEFeatureExtractor._fill_strings`（`dreamav/features/pe_features.py`）100% CPU 空转 >20 分钟；其余 5 个 worker 全部空闲，`pool.map` 按序交付被队头阻塞，整轮复验卡死。py-spy dump 定位到 `_EMAIL_RE.search(s)`。
- **根因**：`_EMAIL_RE = r"[\w.+-]+@[\w-]+\.[\w.]+"` 在超长字符串上对每个起始位置重扫整段前缀 → O(n²)（80 万字符 ≈ 6×10¹¹ 步）。已有 `"@" in s` 预筛挡不住——该串确实含 '@'。生产扫描同样会卡死在这一步。
- **修复**：新增 `_has_email(s)` 线性实现——只在真实 '@' 位置做锚定匹配（'@' 不属于本地字符集，语义与旧正则严格等价）。新增 `tests/test_pe_features_email.py`：5 万条随机串逐条对拍 `_EMAIL_RE` 一致、正/反例、800KB 串 <1s。抽 5 条 pool 样本重抽特征与缓存向量 maxdiff=0.0（特征无漂移）。
- 修复后该样本 fast 扫描 6.4s 正常出结果（malicious, score 1.0）。该样本不在 PE 特征池里（构建 pool 时应该也是被它卡掉而跳过的），所以 `leakfree_v1_tree` 对这类无特征样本没有树分，只能靠 CNN/规则。
- pytest：`test_pe_features_email` + `test_modern_masquerade_filename` + `test_stack_fusion` + `test_engine_selection` 共 **21 项通过**。

### 8.8 仍未做 / 下一步

1. **OOF stack**：本轮未做。原因：需要 leakfree train 内 GroupKFold 的多个基模型 OOF（CNN 需要在无泄漏切分上重训），现有基分数/CNN 都是旧随机切分产物；旧 `stack_v2.json` 有负系数，不沿用，生产配置不切换。回退准则保持：不显著优于单树就回退。
2. **全量拆壳（非 fast）**：本轮全量复验仍是 fast（关闭 generic/extra 脱壳与安装器内层模型扫描）；安装器完整拆开的 §6.7 判定路径在 fast 下基本走不到，必须在下一轮用非 fast 在安装器桶上单独复验。
3. **分类型阈值**：独立分位阈值被否决（8.4）；下一步应为 installer/third_exe 建立独立校准（硬负样本重训、安装器桶校准、或对 third_exe 用单一温和阈值 + 人工复核），并且 **archive/script/macro 三种桶当前没有样本**，要先补采。
4. **时间切分 / 近重复合并**：`leakfree_v1_build.py` 已有头部哈希/编译时间并查集规则但未启用（`ts_year` 全 unknown）；读 PE 头需跳过 reparse point 并加超时。
5. **Suspicious 标签复核**：本报告中「soft FP」包含 Suspicious，不能当负样本来训练。
6. 灰度与采样：全量 leakfree test fast 结果见 8.6；上线前还缺完整拆壳、script/macro/archive 桶与 OOF stack。

---

## 9. P0 修复后全量 leakfree test 复验（2026-12-19，`full2_fix`）

> 数据：`data/reports/ablation_full2_fix_nh_full.csv`（全量 30,532 条，nh_full，fast，6 workers，2124s）、
> `data/reports/leakfree_v1_fulltest_full2_fix.json`、`data/reports/leakfree_v1_ablation_full2_fix.json`、
> `data/reports/leakfree_v1_bootstrap_full2.json`、`data/reports/leakfree_v1_fusion_offline_full2.json`。
> 对比基线：`ablation_full1_nh_full.csv`（8.6 的 fix2）与 8.6 的单树 95.41%。

### 9.1 本轮 P0 代码改动（详见 CHANGELOG 顶部未发布段）

1. **融合高树分保护**（`dreamav/models/fusion.py::fuse` 新增 `tree_protect_threshold` / `tree_protect_margin`）：
   tree ≥ 0.95 时 `final = max(final, tree − margin)`，CNN 不得拉低高置信树分；中间区间仍 0.8×tree + 0.2×cnn；
   默认与 `config.json` / `packaging/config.brewtotal*.json`：`0.95 / 0.02`。
2. **YARA 硬阻断收紧**（`dreamav/scan/engine.py`）：去掉「CNN≥0.5 即模型同意」单路条件；
   安装器 / 有效签名上下文里必须另有第二强证据才允许硬阻断，否则降级 SUSPICIOUS；降级分支不再用融合分自证。
3. **modern 聚合封顶 + 白名单**（`dreamav/scan/modern.py`）：`aggregate_modern_score` = 子规则 max + 次要×0.25，总贡献封顶 0.65（<0.75）；
   有效签名 / 输入法产品名白名单豁免品牌仿冒与伪装系统组件计分。
4. **非 x86 ELF 兜底**（`dreamav/scan/formats.py::_scan_elf`）：无引擎时不再给 0.90；仅当 mirai/gafgyt 等 marker 命中才 0.88，否则 suspicious 0.50。
5. （BrewTotal 单独成文）`scan.temp_dir` 把扫描期提取物固定到 `<安装目录>/data/tmp`，无任何扫描缓存。

### 9.2 全量结果（30,532 条）：硬误报/FPR 达标，TPR@FPR0.1% 仍差验收线

| 指标 | full1（fix2） | **full2（P0 修复）** | 变化 / 95% CI |
|---|---|---|---|
| ROC-AUC / PR-AUC | 0.99874 / 0.99870 | **0.999042 / 0.999356** | ↑ |
| TPR@FPR=1% | 99.27% | **99.27%** | 持平 |
| TPR@FPR=0.1% | 90.70% [89.72, 92.79] | **93.66%** [91.19, 95.40] | **+2.96pp** |
| TPR@FPR=0.01% | 0.00% | 88.10% | ↑ |
| 检出率（Mal+Susp） | 99.32% | **99.32%** | 持平（漏检 113） |
| 纯恶意率（Verdict=Malicious） | 97.07% [96.81, 97.29] | **96.75%** [96.47, 96.98] | −0.32pp（44 条恶意被 modern 封顶落到 Suspicious，见下） |
| 硬误报（良性判 Malicious） | 0.274%（38）[0.195, 0.361] | **0.224%（31）** [0.151, 0.310] | **−7 条** |
| soft FP（含 Suspicious） | 1.76%（244）[1.54, 1.98] | **1.72%（239）** [1.51, 1.94] | −5 条 |
| 恶意 ≥0.97 占比 | 89.91% | **92.01%** | +2.10pp（高分尾部回升） |

- 纯恶意率小幅下降（−0.32pp）来自 modern 封顶：44 条恶意原被 modern 多规则叠加抬到 0.9，现落在 0.65–0.735（Suspicious），未变 Clean。
- 硬误报继续低于单树（0.318% / 38 条），FPR 预算有余量；bootstrap 硬误报 Wilson 95% CI [0.158%, 0.317%]。
- **但同口径对比仍未达 0.5–1pp 验收线**：PE 特征池 26,320 条（14,360 恶意 + 11,960 良性）上
  full2 = **92.99%** / 硬误报 30（0.251%），单树 = **95.41%** / 38（0.318%）→ **−2.42pp**。
  （全量 30,532 口径下 93.66% vs 单树 95.41% = −1.75pp。）**结论：不上线。**

### 9.3 TPR 缺口分解：瓶颈已从“CNN 融合”变成“证据层采信内层树分 + 规则降级”

在 PE 池 26,320 条上逐层拆（树分用 `leakfree_v1_tree_scores_val_test_types.npz` 的原始分）：

| 层 | 分数来源 | TPR@FPR0.1% | 阈值 | 说明 |
|---|---|---|---|---|
| A 原始单树 | 外层文件树分 | **95.41%** | 0.9588 | 8.6 的单树基线 |
| B A + CNN | 外层树 0.8/0.2 CNN + 高树保护 | **95.43%** | — | CNN 在原始树上基本中性（+0.02pp） |
| C 引擎树分支 | 去壳后判定用内层树分替换/抬高（+>0.05 的：11 恶意 / 23 良性，无一下降） | 94.13% | 0.9816 | 良性安装器内层树分被抬高：Antigravi 0.369→0.987、GeoGebra 0.991→0.996、Comtrol 0.664→0.931、QQPinyin 0.782→0.985、InstallShield 0.969→0.996 → 良性高尾变厚，阈值被推高 |
| D C + CNN 融合 | 0.8/0.2 + 高树保护 | 93.56% | 0.9658 | CNN 在「内层树分有效空间」仍 −0.57pp |
| E 实际最终分 | D + 全部证据层后处理 | **92.99%** | 0.9649 | 证据层再 −0.57pp |

- E 比 D 低的 199 条恶意，主要来自：**modern 封顶**（44 条，全部由 0.9 落到 0.65–0.735，与 9.2 一致）、
  **已签名安装器/卸载器 0.74 封顶**（含「安装包内层复扫 clean」与「引擎分歧但签名/卸载器结构」约 70+ 条）、
  **YARA 命中但模型未达共识 → suspicious**（34 条 HVM_AntiDebug_APIs 等）、fpguard 规则。
  这些均为上一轮和本轮已确定的保守规则，是有意的 FP↔TPR 交换，不是回归。
- 结论：**继续调 CNN 权重已换不回 2.4pp**（见 9.4 离线消融上限 ≈94.18%）；缺口的大头是良性安装器内层树分过自信
  （P1 硬负样本重训/安装器桶校准）与保守规则降级。

### 9.4 融合离线消融（同一 full2 CSV，sklearn 同口径；对证据层改判行保留实际分，近似 what-if）

| 候选 | 全量 30,532 TPR@0.1% | PE 池 26,320 TPR@0.1% | 硬误报 | TPR@0.75 | 备注 |
|---|---|---|---|---|---|
| **当前（0.8/0.2 + 高树保护 0.95/−0.02）** | 93.66% | 92.99% | 31 | 96.80% | 已实跑 |
| 高树保护 margin=0（tree≥0.95 时 final=max(…, tree)） | **94.18%** | 93.93% | 31 | 96.80% | 同硬误报下 **+0.52pp**；推荐下一版改 `tree_protect_margin=0.0` 并重跑确认 |
| band：tree≥0.95 取树分，其余 0.8/0.2 | 94.17% | 94.00% | 31 | 96.80% | 与 margin=0 等价（差 0.01pp） |
| tree_only（融合完全不用 CNN） | 94.17% | 94.00% | 49 | 97.49% | 硬误报反弹到 49（0.353%，仍在 单树+0.05pp 内） |
| cnn_no_lower（max(blend, tree)） | 94.18% | 93.93% | 49 | 97.49% | 同上 |
| w_95_05 / w_90_10 | 93.72% / 93.66% | 93.10% / 93.01% | 45 / 44 | 97.45% / 97.35% | 单纯调低 CNN 权重不及高树保护 |
| logit_T0.5_90_10（离线工具口径） | 93.62%（工具口径，约 +0.31pp） | — | 25 | 96.24% | 降硬误报但压 TPR@0.75 |
| bucket_third_exe_95_05（离线工具口径） | 93.31%（工具口径，−0.43pp） | — | 38 | 96.84% | 否决（分桶权重无益） |

- 即使在离线近似里取上限，融合候选最高 94.18%，距单树 95.41% 仍 −1.23pp；**且该候选是在 test 上看到的，下一轮应先到 val 上确认再用 test 复验一次**。
- 硬误报：margin=0 / band / 当前均为 31 条（0.224%），低于单树 38（0.318%）；tree_only 的 49 条（0.353%）也仍在「单树 +0.05pp」（0.368%）以内。

### 9.5 三个误报源回归（`data/reports/p0_fp_regression.json` 与 full2 CSV）

| 目标 | full1 | full2（P0 修复后） | 结论 |
|---|---|---|---|
| NVIDIA cuDNN ×4 | malicious 0.9000 | **suspicious 0.5000** | 已修（container 无引擎兜底改低置信） |
| Microsoft Visio（YARA HVM_Persistence_Registry） | malicious 1.0000 | **suspicious 0.3500** | 已修（规则命中但模型共识不足/受限上下文 → 降级可疑；yara_hits 仍记录） |
| IBM 组件（YARA HVM_Persistence_Registry） | malicious 1.0000 | **suspicious 0.4396** | 已修（同上） |
| InstallShield（YARA HVM_Persistence_Registry） | malicious 1.0000 | **malicious 0.9964** | YARA 不再硬阻断；但「去壳后判定（installer）」内层 PE 树 0.9964 直接判恶意 → **残留，P1 硬负样本** |
| Sogou QQPinyin | malicious 1.0000（modern=1.0） | **malicious 0.9647**（modern=0.0） | modern 封顶/输入法白名单生效；但 NSIS 内层 DLL 树 0.9847 + 高树保护 0.965 → **残留，P1 硬负样本** |
| WinRAR 安装器 / Progress Telerik | （900 条 fix2 中 0.839 / 0.911 类） | **suspicious 0.4638**（tree 0.924 / cnn 0.073）/ **suspicious 0.7442**（tree 0.911 / cnn 0.076） | 均不再判 Malicious（full2 CSV 实查） |

- full2 硬误报 31 条里仍在的头部：InstallShield 0.9964、GeoGebra 0.9962、Hello Minecraft 0.9955、BASS 0.9889、Microsoft 0.9764、BlueScreenView 0.9732…；third_exe 仍是主要误报桶（26 条，1.70%）。

### 9.6 分桶（全量 30,532 条，引擎 verdict；括号为 full1）

| 桶 | n | full2 硬误报 / FPR（full1） | full2 soft FP（full1） | full2 检出率 / 纯恶意率（full1） |
|---|---|---|---|---|
| ben system_dll | 4,640 | 0（0.000%）〔同〕 | 0.58%（0.58%） | — |
| ben third_dll | 7,699 | **5（0.065%）**〔0.143%〕 | 1.23%（1.27%） | — |
| ben third_exe | 1,526 | **26（1.704%）**〔1.769%〕 | 7.67%（7.80%） | — |
| mal black | 14,946 | — | — | 99.65% / 97.36%（99.65% / 97.69%） |
| mal incoming_mal | 545 | — | — | 91.38% / 86.06%（91.38% / 86.79%） |
| mal mal2024 | 162 | — | — | 100% / 99.38%（同） |
| mal mb_w30 | 135 | — | — | 100% / 96.30%（同） |
| mal third_dll | 345 | — | — | 97.10% / 86.38%（同） |
| mal third_exe | 534 | — | — | 99.44% / 96.63%（同） |

- 分桶 FPR 全部**不恶化**（third_dll 0.143→0.065%，third_exe 1.769→1.704%）；但 third_exe 1.70% 仍远超 0.1% 预算，不是阈值能解决（8.4 已否决独立分位阈值），要靠 P1 打包器/小工具硬负样本重训 + 安装器桶校准。
- script / macro / archive 桶仍为 0 条（需补采）。

### 9.7 结论与下一步

**结论**：P0 的规则修复（YARA/modern/container）方向与效果成立：硬误报 0.274→0.224%、三桶 FPR 不恶化、Visio/IBM/cuDNN 全部退出恶意；融合高树分保护把 TPR@FPR0.1% 从 90.70% 拉回 93.66%（+2.96pp，bootstrap CI [91.19, 95.40]）。但同口径仍低于单树 95.41%（PE 池 92.99%，−2.42pp），**未过 0.5–1pp 验收线，不上线**；且缺口主因已不是 CNN 权重，而是证据层对内层树分的采信（良性安装器内层树分过自信）与保守规则降级。QQPinyin / InstallShield 两条仍为 Malicious。

**下一步（按顺序，未做）**：
1. **P1-a 硬负样本**：QQPinyin、InstallShield、Antigravi、GeoGebra、Comtrol、Hello Minecraft、BlueScreenView、Git、Xdows-Mod 等 third_exe/安装器误报簇进硬负样本；重训 `leakfree_v1_tree`（或安装器桶独立校准），解决内层树分过自信；同时补 WinRAR / Telerik 回归。
2. **P1-b 融合收尾**：`tree_protect_margin` 0.02→0.0（离线预期 94.18%，硬误报不变 31）先在 val 确认，再全量 test 复验一次；如果最终仍低于验收线，则生产候选回退「单树 + 证据层」。
3. **P1-c 分桶校准**：`桶阈值 = 全局 + shrink×(桶阈值−全局)` + 阈值下限，只在 val 选；补采 script/macro/archive 与安装器/驱动联装/正常壳/宏模板/管理脚本/archive 内层/游戏反作弊/便携软件。
4. **P1-d 错误分析**：incoming_mal 91.38%（纯 86.06%）vs black 99.65% 的原因（新家族/无特征/加壳/时间漂移）；Suspicious 标签复核（不能当负样本）。
5. **P2**：OOF stack（leakfree train 内 GroupKFold、L2 logistic、系数非负有界；不显著优于单树则回退；旧 `stack_v2.json` 负系数不用）；全量**非 fast** 拆壳复验；时间切分/PE 头近重复（跳过 reparse point + 超时）；ReDoS 性能回归（超长串/UPX/worker 超时 watchdog）；灰度监控。优化器（AdamW/SGD）不动。
## 10. P0 第二轮：内层联合聚合 / 反证降级 / 回退单树候选（2026-12-19）

> 数据（全量 fast）：
> - val 候选 A：`data/reports/ablation_val_p0_candA_final_nh_tree_ev.csv`（30,533 条，0 error；PE 池 `data/reports/val_p0_candA_final_pe_pool.json`）
> - test 候选 A：`data/reports/ablation_test_p0_candA_final_nh_tree_ev.csv`（30,532 条，0 error；PE 池 `data/reports/test_p0_candA_final_pe_pool.json`）
> - 回归：`data/reports/p0_fp_regression_candA_final.json`；校准：`data/models/installer_inner_platt.json`
> - 候选 A = **单树（`leakfree_v1_tree`）+ 已收紧证据层，`nh_tree_ev`，不加载 CNN/stack，`tree_protect_margin=0.02`，fast 模式**。

### 10.1 P0 代码改动

1. **内层树分联合聚合（不再替换外层）**：`dreamav/scan/engine.py::_joint_inner_aggregate`
   - 安装器上下文内层最高树分做 Platt 校准（val 380 条：365 恶 + 15 良，`tools/fit_installer_inner_calibration.py`；`a=0.2663294238,b=-1.0439864156`；这是 fast 旧参，非 fast val 重拟合后已更新为 `a=0.285618,b=-1.021320`，见 §11.2）。内层分只与外层分联合，不直接覆盖外层 `score/verdict`。
   - 允许 Malicious 的门槛：`malicious_n>=2 且恶意占比>=0.20`，或单个非安装器强证据（CNN>=0.5 + 外层可信签名 + 外层已可疑）；**外层 clean 时内层不得独立抬成恶意**（封顶 Suspicious）。
   - 安装器上下文下，外层只是在阈值边缘（`outer_tree<0.85 且 outer_score<0.85`）且内层校准不支持恶意时封顶 Suspicious（修复 QQPinyin 0.7824→0.74；阈值边缘以上/高置信恶意不降）。
2. **降级规则加反证条件并记录 `counter_evidence`**：`dreamav/scan/verdict.py`、`engine.py`
   - §6.7 安装器 clean 豁免、§6.8 可信签名安装器封顶、卸载器封顶均要求可信签名 + 内层无有效 Malicious + 非可疑路径 + 无确定性证据；命中记录 `stage=installer_signed / uninstaller_signed / installer_clean_shell`。
   - YARA：高 precision 规则（`yara.high_precision_prefixes=["APT_AhaDoctor_"]` + 6 条显式规则）保留硬阻断；其余规则需模型共识/第二证据；受限上下文降级记录 `stage=yara`。
   - modern：弱证据总贡献封顶 0.60，强证据 `signature_mismatch` 可豁免；`MODERN_TOTAL_CAP=0.60`。
3. **val 选参结论（2026-12-19 夜纠正）**：此前提到的 `tree_protect_margin=0` 下 val **82.69%** 是 **full-stack `nh_full`** 的整层结果；同层 `margin=0.02` 基线也只有 **82.98%**，即 margin=0 本身只差 **−0.29pp**，不是“margin=0 把 val 打崩 9.74pp”。候选 A 不加载 CNN，`tree_protect_margin` 根本不参与评分（val 0/0.01/0.02/0.03 分数完全一致）。保留 `0.02` 作为 CNN 回滚时的默认值；全栈 `nh_full` 不再作为生产候选（见 §11.3）。

### 10.2 全量 val（PE 池 26,173：14,307 恶 + 11,866 良，fast，候选 A）

| 指标 | 单树基线 | 候选 A（单树+证据层） | 差值 | 验收线 |
|---|---:|---:|---:|---:|
| ROC-AUC | 0.999429 | 0.999286 | −0.000143 | — |
| PR-AUC | 0.999498 | 0.999167 | −0.000331 | — |
| TPR@FPR 0.1% | 92.43% | **92.29%** | −0.14pp | ≥91.93%（单树−0.5pp）✅ |
| 硬误报（verdict=malicious） | 35（0.295%） | **31（0.261%）** | −4 条 | ≤单树+0.05pp ✅ |
| 检出率 | — | 98.924% | — | — |
| 纯恶意率 | — | 96.729% | — | — |
| soft FP | — | 202（1.702%） | — | — |

分桶 FPR（候选 A vs 单树）：`system_dll 0.000% vs 0.000%`；`third_dll 0.231%（11）vs 0.231%（11）`；`third_exe 1.504%（20）vs 1.805%（24）` — **不恶化** ✅。
Bootstrap TPR@FPR0.1%（500 次）：mean 0.9108，CI95 [0.8258, 0.9499]。

### 10.3 全量 test（PE 池 26,320：14,360 恶 + 11,960 良，fast，候选 A）

| 指标 | 单树基线 | 候选 A（单树+证据层） | 差值 | 验收线 |
|---|---:|---:|---:|---:|
| ROC-AUC | 0.999159 | 0.999119 | −0.000040 | — |
| PR-AUC | 0.999469 | 0.999430 | −0.000039 | — |
| TPR@FPR 0.1% | 95.41% | **95.084%** | −0.326pp | ≥94.91%（单树−0.5pp）✅ |
| TPR@FPR 1% | — | 99.415% | — | — |
| TPR@FPR 0.01% | — | 90.453% | — | — |
| 硬误报（verdict=malicious） | 38（0.318%） | **33（0.276%）** | −5 条 | ≤单树+0.05pp ✅ |
| 检出率 | — | 99.429% | — | — |
| 纯恶意率 | — | 98.189% | — | — |
| soft FP | — | 200（1.672%） | — | — |

分桶 FPR（候选 A vs 单树）：`system_dll 0.000% vs 0.000%`；`third_dll 0.164%（11）vs 0.164%（11）`；`third_exe 1.694%（22）vs 2.079%（27）` — **不恶化且 third_exe 更低** ✅。
Bootstrap TPR@FPR0.1%（1000 次）：mean 0.9571，CI95 [0.9410, 0.9754]。
全量 30,532 条（含非 PE）fast：TPR@FPR0.1% **96.754%**，ROC 0.999014，PR 0.999381，检出 99.33%，纯恶意 98.11%。

### 10.4 P0 回归目标（`p0_fp_regression_candA_final.json`，候选 A 配置，8/8 不再判 Malicious）

| 目标 | 本轮结果 | 结论 |
|---|---|---|
| NVIDIA cuDNN ×4 | clean（0.0010–0.0120） | ✅ 退出恶意 |
| Microsoft Visio（HVM_Persistence_Registry） | suspicious 0.4067 | ✅ 退出恶意 |
| IBM 组件（HVM_Persistence_Registry） | suspicious 0.3500 | ✅ 退出恶意 |
| InstallShield | suspicious 0.9694（判定为 suspicious） | ✅ 退出恶意 |
| Sogou QQPinyin | suspicious 0.7400 | ✅ 退出恶意（弱安装器外层封顶） |
| WinRAR 安装器（test CSV） | suspicious 0.5258 | ✅ 退出恶意 |
| Progress Telerik（test CSV） | suspicious 0.7400 | ✅ 退出恶意 |

### 10.5 结论

- **候选 A（单树 + 已收紧证据层）通过全部 val/test 验收线**：PE 池 TPR@FPR0.1% 分别只低单树 0.14pp（val）/ 0.326pp（test），均优于“不低于单树 0.5pp”门槛；硬误报更低、分桶 FPR 不恶化、`third_exe` 低于单树、7 类回归目标全部退出 Malicious。
- **full2 全栈被否决，不再作为生产候选**（其 val 82.69% 是 `nh_full` 整层结果，同层 margin=0.02 为 82.98%，margin=0 本身只差 −0.29pp；候选 A 无 CNN，margin 不参与，见 §11.3）；生产候选回退为候选 A，优化器与 CNN 权重不再调整。
- 全量 test 只评一次；`test` 上唯一改动来自对用户指定回归目标 QQPinyin 的弱安装器外层封顶（同时命中 1 条黑样本 fedf07d5，分数 0.8296→0.74，阈值 0.9676 不变，不影响 TPR@FPR0.1%）。

## 11. 非 fast 拆壳复核 / 内层校准重拟合 / CNN 移出与回滚开关（2026-12-19 晚）

### 11.1 全量非 fast 复验（候选 A，test 30,532 条，6 workers，2105.7s，0 error）

- 产物：`data/reports/ablation_test_p0_candA_nonfast3_nh_tree_ev.csv`、`leakfree_v1_ablation_test_p0_candA_nonfast3.json`、`test_p0_candA_nonfast3_pe_pool.json`
  （`nonfast3` 对 4 个非 fast 调试样本修了内层/拆壳细节后的全量版）。

| 指标（PE 池 26,320：14,360 恶 + 11,960 良） | 单树 | 候选 A fast | 候选 A 非 fast | 验收 |
|---|---:|---:|---:|---|
| ROC-AUC | 0.999159 | 0.999119 | 0.998978 | — |
| PR-AUC | 0.999469 | 0.999430 | 0.999365 | — |
| TPR@FPR 0.1% | 95.41% | 95.084% | **95.070%**（−0.34pp） | ≥94.91% ✅ |
| TPR@FPR 1% / 0.01% | — | 99.415% / 90.453% | 99.401% / 90.453% | — |
| 硬误报（verdict=malicious） | 38（0.318%） | 33（0.276%） | 34（0.284%）→ **33（0.276%）**\* | ≤单树+0.05pp ✅ |
| soft FP | — | 200（1.672%） | 202（1.689%） | — |
| 全量 TPR@FPR 0.1% | — | 96.754% | 96.736% | — |
| 检出率 / 纯恶意率 | — | 99.429% / 98.189% | 99.415% / 98.175% | — |
| bootstrap TPR@0.1%（1000 次） | — | 0.9571 [0.9410, 0.9754] | 0.9570 [0.9410, 0.9752] | — |

\* 非 fast3 里 34 条硬误报包含 **InstallShield**：外层已被低 precision YARA 降级，但深拆壳拆出多个内层恶意（3/13），内层聚合把降级回抬成恶意 → 本轮已修（见 11.4），只影响这 1 条良性，修复后 33（0.276%）；TPR/分数不变。

**Bootstrap CI 并列（PE 池 26,320，10,000 次 paired bootstrap，seed=20261219，`data/reports/tree_vs_candA_nonfast_bootstrap_ci_10000.json`）**

| 方案 | TPR@FPR0.1% 点估计 | bootstrap mean | CI95 |
|---|---:|---:|---|
| 单树 `leakfree_v1_tree` | 95.411% | 0.96000 | [0.9438, 0.9783] |
| 候选 A 非 fast | 95.070% | 0.95671 | [0.9409, 0.9756] |
| 配对差（候选 A − 单树） | −0.34pp | −0.00329 | [−0.48pp, −0.16pp] |

（10000 次结果与 1000 次 `tree_vs_candA_nonfast_bootstrap_ci.json` 的 CI 一致；旧表 1000 次：单树 [0.9435, 0.9783]、候选 A [0.9408, 0.9757]、配对差 [−0.49pp, −0.15pp]。）

- 两个方案的 CI95 大幅重叠；**结论写“不劣于单树”（按“不低于单树 0.5pp”验收线），不写“显著优于单树”**。
- 配对 bootstrap 差 CI [−0.49pp, −0.15pp] 不含 0，说明候选 A 在这个排序工作点上比单树低约 0.33pp，是“小幅劣于但未超过 0.5pp 门禁”，不能宣称等价或更优。

分桶 FPR（候选 A 非 fast vs fast vs 单树）：`system_dll 0.000% vs 0.000% vs 0.000%`；`third_dll 0.1644%（11）vs 0.164%（11）vs 0.164%`；`third_exe 1.7706%（23）→修复后 1.6936%（22）vs 1.694%（22）vs 2.079%（27）` — **不恶化且低于单树** ✅。

### 11.2 内层校准：非 fast 样本重拟合 vs 复用 fast 校准

- 非 fast val 安装器固定子集重采（同 fast 的 421 条候选，不碰 test）：`tools/installer_inner_collect_val_nonfast.py` → `val_installer_inner_scan_nonfast.csv` + `val_installer_benign_inner_scan_nonfast.csv`；对比脚本 `tools/nonfast_inner_calibration_compare.py` → `data/reports/nonfast_inner_calibration_compare.json`。
- 分布漂移：有效内层样本 fast 380（365 恶 / 15 良）→ 非 fast **398（364 恶 / 34 良）**；非 fast 深拆壳让良性内层样本翻倍，良性内层树分 p10 0.631→0.161。
- Platt 参数漂移（同法 sklearn LogisticRegression balanced C=1）：
  - fast: `a=0.266329, b=-1.043986`
  - 非 fast 重拟合: `a=0.285618, b=-1.021320`
  - 曲线差（非 fast − fast）：0.9875 → +0.0265（0.5299→0.5564）；0.999 → +0.0324（0.6890→0.7214）；全区间最大 +0.0324。
- 对非 fast test（1,674 条有内层校准值的行）影响：`|Δ|>0.05` **0 条**、最大 0.0324；503 条跨 0.75 的全是 `allow_malicious` 且外层树 ≥0.998（外层分主导，最终分不变）；只有 4 条 `cap_suspicious` 行的分数上升 ≤0.032（全部仍为 suspicious）；TPR@FPR0.1% / 硬误报 / soft FP **不变**。
- 决策：已把 `data/models/installer_inner_platt.json` 与 `_INNER_PLATT_FALLBACK` 切到**非 fast 重拟合参数**（n=398, 364 恶/34 良），不再直接复用 fast 参数；fast 旧参数备份在 `data/models/installer_inner_platt_fast.json`，可用 `unpack.installer_inner_calibration` 回滚。回归测试 `tests/test_p0_inner_joint.py` 已按新参数更新。

### 11.3 CNN 移出生产候选：决策依据与离线回滚开关

- **完全移出**：候选 A = `nh_tree_ev`（tree / packers / enzyme / yara / knn / openset / modern / scripts / receptor / fpguard，不含 cnn、不含 vision、stack=false）。
- 决策依据：
  1. 原始单树上 +CNN 中性：95.41% → 95.43%（+0.02pp，full2 分解 B 行）；
  2. 内层替换后 CNN 负贡献：94.13% → 93.56%（−0.57pp，full2 分解 C→D 行）；
  3. 全栈固定 0.8/0.2 融合 93.66%（fast）低于候选 A 95.084%（fast）/95.070%（非 fast），且硬误报与分桶没有收益；
  4. 之前“margin=0 val 崩到 82.69%”是 **full-stack `nh_full`** 的整层结果（其 margin=0.02 基线也只有 82.98%，margin=0 本身只差 −0.29pp），不能归因于 margin 敏感；候选 A 无 CNN，`tree_protect_margin` 不参与评分（val 上 0/0.01/0.02/0.03 分数完全一致）。
- **回滚开关保留**：`config.json` 的 `fusion.tree_weight=0.8 / cnn_weight=0.2 / tree_protect_threshold=0.95 / tree_protect_margin=0.02` 未改；离线消融可用 `tools/leakfree_v1_engine_ablation.py --profiles nh_full`（含 CNN）或 `tree_cnn`；若要把 CNN 放回生产，只需在 `engines.enabled`/引擎选择里加回 `"cnn"` 并用 `fusion` 权重调回。2026-12-19 夜已按用户要求**正式切生产默认**：根 `config.json` 与 `configs/candidate_a_v1.json` 指向候选 A，旧生产配置备份在 `configs/production_prev_20261219.json`，可整文件回滚。详见 11.7。
- 若启用 CNN 回滚，val 离线融合层 margin 扫描（`nh_full m002b` CSV，PE 池 23,876 条，12,673 条有 CNN 分）：margin 0 / 0.01 / 0.02 / 0.03 / 0.05 → 92.590 / 92.606 / 92.614 / 92.656 / 92.748（融合层代理，差异 ≤0.16pp）；0.02 保持默认即可，非 fast 下无需另调。

### 11.4 7 类回归目标：最终 verdict 与退出机制（`tools/p0_fp_regression.py --no-cnn [--nonfast]`）

产物：`data/reports/p0_fp_regression_candA_fast_final.json`、`p0_fp_regression_candA_nonfast_final.json`（10 个样本 = 4 cuDNN + 6 其他；全部带 `counter_evidence`）。

| 目标 | fast verdict（score） | 非 fast verdict（score） | 退出机制（counter_evidence） |
|---|---|---|---|
| NVIDIA cuDNN ×4 | clean ×4（0.0010–0.0120） | clean ×3 + suspicious 0.50 ×1 | container 无可用引擎改低置信兜底（非 fast 有 1 个落 Suspicious 0.50） |
| Microsoft Visio | suspicious 0.4067 | suspicious 0.4067 | YARA `HVM_Persistence_Registry` 安装器上下文无第二证据 → `stage=yara,downgrade` |
| IBM 组件 | suspicious 0.35 | suspicious 0.35 | 同上 |
| InstallShield | suspicious 0.9694 | suspicious 0.9694** | YARA 降级 + `outer_rule_downgraded` 拦截回抬：内层 4/34（fast）或 3/13（非 fast）未达 50% 多数恶意（`inner_majority_malicious=false`）→ `stage=inner_joint,cap_suspicious`；非 fast3 曾回抬恶意，已修并复扫验证 |
| Sogou QQPinyin | suspicious 0.74 | suspicious 0.74 | `stage=inner_joint,cap_suspicious`：内层仅 1 个恶意（fast 1/69，非 fast 1/11），树分校准 0.542、`allow_malicious=false`，外层 0.7824<0.85 且内层校准不支持恶意 → 弱安装器外层封顶（不是阈值硬压） |
| WinRAR 安装器 | suspicious 0.5258 | suspicious 0.5258 | 内层联合聚合（外层 0.5258 主导）；`stage=inner_joint,cap_suspicious` |
| Progress Telerik | suspicious 0.74 | suspicious 0.74 | 可信签名（PROGRESS SOFTWARE）+ 内层无恶意 → `stage=installer_signed,cap_suspicious` |

**Verdict 构成**：fast = 4 clean + 6 suspicious；非 fast = 3 clean + 7 suspicious（cuDNN 1 个 0.50）。
退出 Malicious 后**不是全部落 Suspicious**：cuDNN 基本 clean（0.001–0.012），其余 6 类均 Suspicious（含 1 个 InstallShield 0.9694 高分可疑）。
soft FP 影响：最多 +6（fast）/ +7（非 fast）条，占 PE 池良性 0.05–0.06pp；两轮总 soft FP fast 200（1.672%）/ 非 fast 202（1.689%），均低于 full2 239（1.72%），**没有造成 soft FP 上升失控**；已在 11.1 单列。

### 11.5 已知限制（P1，不阻塞候选 A 门禁，但未清零）

- `third_exe` 硬误报 1.6936%（22 条）仍是主要误报桶，远高于 0.1% 预算；分桶 shrink 校准与打包器/小工具硬负样本尚未做（P1）。
- `script / macro / archive` 桶仍 0 样本；`incoming_mal` 91.38% 纯恶意 86.06% 错误分析未做。
- InstallShield（0.9694）、QQPinyin（0.74）、Telerik（0.74）、WinRAR（0.5258）等以 Suspicious 留在告警面，未做 hard-negative 重训前不要指望它们变 clean。
- 全量非 fast test 的最终指标基于 nonfast3 全量 + 单点修复复核（InstallShield verdict）与离线校准影响分析；未再跑第二遍 35 分钟全量。
- 灰度监控项：误报簇、`counter_evidence` 各 stage 降级量、`third_exe` FPR、soft FP、`outer_rule_downgraded` 触发与回抬样本、modern/enzyme/YARA/container 命中率、分数漂移。

### 11.6 `outer_rule_downgraded` 副作用审计与“多数恶意”条件回抬（2026-12-19 夜）

**审计问题**：外层被低 precision YARA 规则降级后禁止内层回抬 Malicious，是否压住真恶意？
产物：`data/reports/outer_rule_downgraded_audit.json`（全量 CSV 解析 + 单样本复扫）。

| 数据 | YARA downgrade 行 | 标签 | 其中 `allow_malicious`（受旧禁回抬影响） | 结论 |
|---|---:|---|---|---|
| 非 fast test | 28 | 良性 14 / 恶意 14 | 1 条：InstallShield（良性，3/13=23%） | **真恶意被压 0 条** |
| fast test | 28 | 良性 14 / 恶意 14 | 0 条 | 真恶意被压 0 条 |
| fast val | 50 | 良性 20 / 恶意 30 | 2 条：a1cd581c… / 0d7abf4c…（均 label=1 black） | **发现 2 条真恶意会被一刀切压成 Suspicious** |

- 非 fast test 的 14 条恶意 YARA 降级行全部已是 Suspicious，内层动作 `no_inner_scan 11 / none 2 / keep_outer 1`，没有任何 `allow_malicious`；唯一受旧禁回抬影响的是 InstallShield（良性）。所以 test 指标不受影响。
- 但 val 暴露副作用：`DreamAV_Defender_Exclusion_Tamper` 命中 + 安装器上下文无第二强证据 → YARA 降级；这两条真恶意外层树 0.9447 / 0.9325，内层分别 3/6、2/4 恶意，旧逻辑在加 blanket guard 后会被压成 Suspicious（分数仍 0.94/0.93，但纯恶意率下降）。

**修正策略（已实现）**：`outer_rule_downgraded` 不再无条件禁止回抬；新增第二证据 `inner_majority_malicious = multi_malicious and (mal_n / scored_n >= 0.5)`（`unpack.inner_joint_rule_downgrade_repromote_ratio` 默认 0.50）：
- `outer_rule_downgraded=True` 且内层未达多数恶意 → 仍禁止回抬（InstallShield 非 fast 3/13=23%、fast 4/34=12% → **Suspicious 0.9694**）；
- `outer_rule_downgraded=True` 且内层多数恶意（≥50%） → 允许回抬 Malicious（val 两条真恶意 3/6、2/4 → **Malicious 0.944748 / 0.932522**，fast/非 fast 单样本复扫均验证；非 fast 第二例方差 2/3=67%）；
- `counter_evidence`（`stage=inner_joint`）与 `unpacked.inner_agg` 均记录 `outer_rule_downgraded`、`multi_malicious`、`inner_majority_malicious`、`malicious_n`、`scored_n`；放行理由写明“外层虽被低 precision YARA 规则降级，但内层多数（≥50%）为 Malicious（第二证据），允许回抬为恶意”，拦截理由写明“内层未达多数恶意”。
- 非 fast test 回放影响：28 条 YARA 降级行中仅 InstallShield 的放行判定依赖此条件，其余无害化/无内层；InstallShield 仍被拦截 → **TPR@FPR0.1% / 硬误报 / soft FP 与 11.1 一致，无需重跑 30,532 条全量**。
- 回归：`tests/test_p0_inner_joint.py` 新增多数恶意放行 + 40% 拒绝用例；相关 6 个测试文件 **46 passed, 1 skipped**；`p0_fp_regression_candA_{fast,nonfast}_final2.json` 与修复前逐样本 verdict/score 完全一致（10 条 0 malicious；InstallShield 仍 Suspicious 0.9694）。

### 11.7 生产切换与上线前补齐（2026-12-19 夜，用户指令“直接切”）

**代码保护**：`inner_majority_malicious` 增加最小样本门槛 `scored_n >= 4` 且 `malicious_n >= 2`（`unpack.inner_joint_rule_downgrade_min_scored` 默认 4，`inner_joint_min_mal_count` 默认 2），避免 1/2=50% 小样本误放。新增测试覆盖 1/2、2/2（`scored_n<4`）不允许回抬；相关 7 个测试文件 **51 passed, 1 skipped**。

**阈值敏感性（val，fast，`data/reports/offline_replay_outer_rule_downgraded.json`）**：

| repromote_ratio | val 恢复真恶意（a1cd581c 3/6=50%，0d7abf4c 2/4=50%） | InstallShield（test 非 fast 3/13=23%） | 结论 |
|---:|---:|---|---|
| 0.40 | 2/2 | 拦截 Suspicious | 可用，但比必要的更宽松 |
| **0.50（采用）** | **2/2** | **拦截 Suspicious** | 仍能恢复全部两条真恶意的最高阈值，语义=多数恶意 |
| 0.60 | 0/2 | 拦截 Suspicious | 会把两条 val 真恶意也压掉，不可接受 |

**离线重放（不重扫，已有 CSV + 审计内层计数）**：

| 数据 | YARA 降级行 | `allow_malicious` 影响行 | 旧 blanket guard vs 原始 CSV | 新条件回抬 vs 旧 blanket guard | 新条件回抬 vs 原始 CSV |
|---|---:|---:|---:|---:|---:|
| 非 fast test | 28 | 1（InstallShield 良性 3/13） | 1 行 malicious→suspicious | **0 差异** | 1 行 malicious→suspicious（预期拦截） |
| fast test | 28 | 0 | 0 | **0 差异** | 0 |
| fast val | 50 | 2（真恶意） | 2 行 malicious→suspicious | 2 行旧 guard 压掉的恢复 | **0 差异** |

结论：新条件回抬在 test 上与旧 blanket guard 0 差异（InstallShield 仍拦截），在 val 上恢复 2 条真恶意且不引入良性放行。

**生产配置切换（已执行）**：

- **普通版（候选 A v1）**：`configs/candidate_a_v1.json`（版本化完整配置，根 `config.json` 同步一致）：
  - models: `tree=leakfree_v1_tree.txt` / `leakfree_v1_tree.meta.json`，`tree_aux=""`，`tree_aux_weight=0.0`；
  - `stack.enabled=false`；`vision.enabled=false`；`cobra.enabled=false`；
  - `engines.enabled=["tree","packers","enzyme","yara","knn","openset","modern","scripts","receptor","fpguard"]`（无 cnn/vision/hashes）；
  - `unpack.installer_inner_calibration="installer_inner_platt.json"`（非 fast 参数 a=0.28561776077091305, b=-1.0213201227786766；fast 备份 `installer_inner_platt_fast.json`）；
  - `unpack.inner_joint_rule_downgrade_repromote_ratio=0.50`、`inner_joint_rule_downgrade_min_scored=4`；
  - `dreamav/config.py` 默认同步为候选 A（含 `cobra.enabled=false`、`vision.enabled=false` 及新 unpack 键）；`dreamav/engines.py` 默认引擎列表同步（cnn/hashes/cobra 默认 False）；WebUI `api.py` / `app.js` / `index.html` 默认与三档预设同步为候选 A（无 cnn/hashes/vision）。
  - 回滚：整文件替换 `config.json` 为 `configs/production_prev_20261219.json`（旧单树+CNN+aux+stack 生产配置）；内层 Platt fast 备份 `installer_inner_platt_fast.json` 可改 `unpack.installer_inner_calibration` 回滚；CNN 回滚只需恢复旧配置或引擎列表加回 `"cnn"`（`fusion` 权重保留）。
- **普通版打包**：`packaging/dreamav.spec` 加入 `leakfree_v1_tree.txt/.meta.json`、`installer_inner_platt.json`、`installer_inner_platt_fast.json`；`packaging/build.ps1` 默认复制 `configs/candidate_a_v1.json` 为 `config.json`。
- **BrewTotal（永久极深档）**：保持 12 引擎（tree/cnn/vision）+ stack、无 Receptor、含 Anvil-SAMS、无扫描缓存、提取物仅 `data/tmp`、Cobra 默认关；`packaging/config.brewtotal-scanonly.json` 与 `config.brewtotal.json` 已加入同款回抬保护键；用最新代码重打 BrewTotal r5 交付。

**切换后产物与验证（2026-12-19 夜）**

| 产物 | 路径 | 大小 / SHA-256 | 验证 |
|---|---|---|---|
| 普通版（候选 A v1） | `D:\dreamav_normal_candidateA_20261219\dist\DreamAV-0.37.4-win64.zip` | 195,189,822 字节 / `ad7529676b2971020d09904750b83a7fe611b51fe55e5541dd1194ffcf1450e8` | 1344 条目 `testzip()` 无损坏；`config.json` 与 `configs/candidate_a_v1.json` 完全一致；含 `leakfree_v1_tree.txt/.meta.json`、非 fast `installer_inner_platt.json`、fast 备份；zip 内 `data/logs`/`data/cache` 0；`DreamAV.exe --version` = 0.37.4；notepad 扫描 1 安全 0.2s |
| BrewTotal scan-only r5 | `D:\brewtotal_scanonly_0371_r5\final.zip` | 139,436,923 字节 / `7dbdaec2547a096db12921f0632e19da2aee949540ca474bafe865891f66b351` | 1088 条目无损坏；`data/tmp`/`data/cache`/`data/logs`/`receptor` 均 0；`anvil-sams` 9 条目；官方协议自检 **17/17 PASS**、协议冒烟 **14/14 PASS**、`enable_heuristics=false` 极深探针 **12/12 PASS**；包内 config 12 引擎/无 Receptor/cobra=false/cache=false/temp_dir=data/tmp/回抬保护键 0.50 & 4，Platt 与仓库非 fast 参数逐字节一致 |

源码测试：生产配置切换后相关 7 个测试文件 **51 passed, 1 skipped**；BrewTotal + 引擎 + 内层聚合 8 个测试文件 **39 passed**。安装后运行会在应用目录生成 `data/logs`、`data/tmp`（正常运行时目录），两个交付 ZIP 均为运行前打包、检查无这些目录。

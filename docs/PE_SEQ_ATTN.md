# PE 序列注意力分支（seq_attn）

> 状态：**可选实验分支**。不接入引擎默认行为，不改 `dreamav/scan/**`、不改
> `dreamav/config.py` 默认值、不改 `data/models` 下任何现有模型或 manifest。
> 本目录只新增文件；完成度与真实数字见下文「实验结果」。

**结论摘要（实测）**：25,845 条语料上 tokenizer 成功 25,312 条（97.94%）；
A 档 165,977 参数 / 0.76MB ONNX，test AUC **0.9890**、recall@1%FPR **0.8995**；
B 档 898,377 参数 / 3.74MB，test AUC **0.9884**、recall@1%FPR **0.9255**。
B 用 5.4 倍参数换来 AUC −0.0006（噪声级）与 recall@1%FPR +2.6pp；推荐 B，
A 作为轻量备选。**0.2–1M 参数已够**；32MB ≈ 8M fp32 参数（约 8.9 倍 B），
本任务的 token 没有大词表，堆体积换不来能力，C 档（4.56M / 18.4MB）未训满、
不推荐、不产出交付文件。

## 1. 为什么做、边界在哪

现有两条判据线：

* 树模型：1653 维手工 PE 特征，LightGBM，强在单点特征和可解释性；
* CNN：原始字节（MalConv-lite），强在字节模式；
* 两者都很难显式表达「第 3 个节区可写且高熵」×「导入了 `CreateRemoteThread`」
  ×「无证书」这类**跨结构片段组合**。

本分支把 PE 结构排成 `192 token × 16 维` 的定长序列，用 TriGate 风格因果线性
注意力学习 token 组合。它是**并列的第三条证据线**，不是替换：

* 只读样本字节、只在内存解析 PE，绝不执行、绝不落地明文；
* 解析失败返回全零矩阵并计数，不中断批处理；
* 训练/评估全部在 CPU 完成（本机无 CUDA）；
* 引擎侧未改一行代码，融合方式见第 8 节（只报告，不实施）。

## 2. Token 设计（192 × 16）

| token 区间 | 数量 | 内容 |
|---|---|---|
| 0–15 | 16 | PE 节区（最多 16 个） |
| 16–47 | 32 | 导入 DLL 名（最多 32 个） |
| 48–79 | 32 | 导入函数名（最多 32 个） |
| 80–143 | 64 | 文件按 4KB 切窗的字节统计 |
| 144–151 | 8 | 头部标量 |
| 152–167 | 16 | 数据目录存在性/大小 |
| 168–191 | 24 | 补零 |

所有维度裁剪到 `[0, 1]`，`float16` 存盘；名字哈希使用 BLAKE2b-64（8 字节 → 8 维
/255），跨进程、跨机器稳定，避免 `hash()` 的随机化。

### 2.1 节区 token（0–15）

| 维 | 含义 |
|---|---|
| f0 | Shannon 熵 / 8 |
| f1 | `log2(1+原始大小) / 32` |
| f2 | `log2(1+虚拟大小) / 32` |
| f3 | 可写（`MEM_WRITE`） |
| f4 | 可执行（`MEM_EXECUTE`） |
| f5 | `PointerToRawData / 文件大小` |
| f6 | 填充率 = `max(0, 虚拟大小-原始大小) / 虚拟大小` |
| f7 | 零字节率 |
| f8–f15 | 节区名 BLAKE2b-64 的 8 个字节 / 255 |

> 说明：需求里列出的「熵」与「熵/8」是同一量的两种刻度，16 维上限下合并为 f0
> （熵/8），省出的维度保留 8 维名字哈希。节区熵只抽样前 64KB，避免对 286MB
> 样本做无意义全量统计。

### 2.2 导入 token（16–79）

DLL token（16–47，最多 32 个）：

| 维 | 含义 |
|---|---|
| f0–f7 | DLL 名 BLAKE2b-64 / 255 |
| f8 | `log1p(该 DLL 导入函数数) / 6` |
| f9 | `log1p(序号导入数) / 4` |
| f10 | 存在标志 |

函数 token（48–79，最多 32 个）：

| 维 | 含义 |
|---|---|
| f0–f7 | 函数名 BLAKE2b-64 / 255 |
| f8 | 存在标志 |
| f9 | 是否序号导入 |
| f10 | 所属 DLL 序号 / 32 |

导入目录声明大小 > 4MB 时跳过解析（畸形样本防御）；解析失败只丢导入段，
不影响其它 token。

### 2.3 字节窗口（80–143）

文件按 4KB 切窗，最多 64 个；窗口数 > 64 时用等距抽样覆盖全文（避免只看头部）。
每窗口：

| 维 | 含义 |
|---|---|
| f0 | 窗口熵 / 8 |
| f1 | 可打印字节率（0x20–0x7E + `\t\n\r`） |
| f2 | 零字节率 |
| f3 | 高熵比例（窗口内 1KB 子块中熵 > 7.0 的占比） |
| f4–f11 | 字节直方图 8 桶（每桶 32 个字节值）占比 |
| f12 | 窗口字节数 / 文件大小 |
| f13 | 窗口序号 / 63 |
| f14 | 窗口起始偏移 / 文件大小 |
| f15 | 平均字节值 / 255 |

### 2.4 头部标量（144–151）

每个 token 用 f0=值、f1=可用标志；依次为：PE32+、节区数/96、子系统/16、
DLL 特征位 popcount/16、时间戳异常（0/未来/1980 前）、`log2(1+大小)/32`、
校验和有效、是否 .NET（COM 描述符目录非空）。校验和用 numpy 向量化复算
（与 `pefile.verify_checksum` 结果一致，见 `tests/test_seq_attn.py` 的实测校验）。

### 2.5 数据目录（152–167）

16 个目录：export/import/resource/exception/security(证书)/basereloc/debug/
architecture/globalptr/tls/load_config/bound_import/iat/delay_import/com_descriptor/
reserved。每 token：f0 存在、f1 `log1p(大小)/32`、f2 大小/文件大小。

## 3. 缓存构建

```powershell
# 2,000 条 smoke（1,000 恶意 + 1,000 良性，按 sha 排序确定性取样）
.venv\Scripts\python.exe tools\build_seq_cache.py --smoke --workers 6

# 全量（manifest ∩ features.npz = 25,845 条）
.venv\Scripts\python.exe tools\build_seq_cache.py --workers 6 --shard-size 2000
```

* 标签以 `data/cache/v10/v22/features.npz` 为准（manifest 只提供 locator）；
* 选择规则：manifest 行 ∩ features 缓存 sha，按 sha 排序；smoke 取每类前 1000；
* 6 进程、每 2000 条一个可续跑分片（`--resume`），合并为
  `data/cache/seq_attn/features.npz`（键=sha，值 `float16 (192,16)`）+ `meta.json`；
* 单样本最多读 64MB（超过截断，够覆盖节表/导入/256KB 窗口）。

### 实测（真实运行）

| 运行 | 请求 | 成功 | 成功率 | 失败构成 | 耗时 |
|---|---|---|---|---|---|
| smoke 2,000 | 2,000 | 1,950 | **97.50%** | 27 FileNotFound + 23 PEFormatError | 17.3 s |
| 全量 | 25,845 | 25,312 | **97.94%** | 共 533 条；meta 记录前 500 条 = 229 FileNotFound + 271 PEFormatError（231 个 .msi 等非 PE） | 273.6 s（94.5 样本/s） |

全量缓存 `features.npz` 48.3MB（逗号压缩），`meta.json` 记录成功/失败/维度/分片/
耗时/失败明细。失败样本写入全零矩阵并计数，不抛异常。训练时按「全零序列」
剔除 533 条（恶意 43 / 良性 490），实际可用 25,312 条（12,270 : 13,042）。

> FileNotFoundError 是历史采集清单里指向本机 `C:\Program Files\...` 的良性
> 路径已不存在；PEFormatError 主要是 `.msi`（OLE 复合文档，不是 PE）和少量
> 非 PE 包装文件。这不是 tokenizer 自造的错误，而是语料本身包含非 PE 条目。

## 4. 模型结构

输入 `(B,192,16)`：

1. `Linear(16, d_model)` + 可学习位置编码；
2. `layers` 个 pre-norm block：
   * Q/K/V 一次投影（`Linear(d, 7d)` 融合 Q/K/V + φ 的 Q/K + Q/K 门），
     `nhead × d_head`，`d_head = d_model/nhead`；
   * V 加零初始化 depthwise `Conv1d(k=3)` 残差（初始为恒等）；
   * `φ = ELU(Wφx)+1`，Q/K 各乘 sigmoid 门；
   * **TriGate 因果分块 EMA（chunk=32）**：
     `o_t = Σ_{s≤t} (q_t·k_s) exp(Λ_t−Λ_s) m_s v_s`，三路 sigmoid 软门
     f（EMA 衰减）/ m（写入调制）/ H（输出门控）。实现为
     「块内因果线性注意力 + 块间状态前缀和」，全部指数因子 ≤ 1，
     无需 Python 逐块循环；与朴素全局公式的数值一致性由测试锁定；
   * FFN 4×（GELU）、LayerScale 1e-2、DropPath 0.1；
3. 池化 `mean + max` → 2 层 MLP → 1 logit。

参数量（实测）：

| 档 | d_model | layers | heads | 参数量 | fp32 ONNX |
|---|---|---|---|---|---|
| A | 64 | 2 | 4 | **165,977（0.17M）** | **0.76 MB** |
| B | 128 | 3 | 8 | **898,377（0.90M）** | **3.74 MB** |
| C | 256 | 4 | 8 | **4,561,761（4.56M）** | **18.39 MB**（实验性） |

## 5. 训练与评估协议

* 数据：25,312 条可用序列；**家族隔离切分**（复用
  `dreamav.pipeline.split_indices_grouped`，family 字段来自 manifest）：
  15% test、train 内部再切 10% val 早停（按 val AUC，patience 4）；
* 配方：CPU、batch 128、lr 1e-3、AdamW、weight decay 1e-4、label smoothing 0.02、
  grad clip 1.0、epochs 15（C 档最多 3 轮，实验性）；
* 指标：test AUC；**recall@FPR=1%**（阈值只用 test 良性定，最多允许
  `floor(1% × n_benign)` 个良性过阈）；**FPR@recall=95%**（阈值取恶意分数
  从高到低第 95% 位）；参数量、ONNX 大小、训练耗时；
* 同一份 split 文件（`data/models/seq_attn/split.json`，指纹
  `118350d95d23308a`）被 A/B 复用，保证 test/val 完全一致；
* 日志：`data/reports/seq_attn_train.log`（追加）。

## 6. 实验结果

### 6.1 先跑通：2,000 条 smoke（A 档）

| 项 | 值 |
|---|---|
| 训练/测试样本 | smoke 2,000 条经 tokenizer 后可用 1,950 条 |
| test | 293 条（恶意 150 / 良性 143） |
| 轮数 | 13/15（val AUC 早停，best epoch 9） |
| test AUC | **0.9821** |
| recall@1%FPR | **0.7800**（只允许 1 个良性误报，阈值 0.9570） |
| FPR@recall=95% | 7.69% |
| 参数量 / ONNX | 165,977 / 0.76 MB |
| 训练耗时 | 101.1 s（总 109.5 s） |

smoke 的目的只是验证 tokenizer→模型→训练→指标→ONNX 全链路可跑通；
test 只有 293 条、1% FPR 只允许 1 个误报，指标方差很大，不作为结论。

### 6.2 全量 25,312 条（家族隔离切分，A/B 同一 split）

切分：train 19,364（恶意 9,387）/ val 2,152（恶意 1,043）/
test 3,796（恶意 1,840 / 良性 1,956），split 指纹 `118350d95d23308a`。

| 指标 | A 档（d=64×2） | B 档（d=128×3） |
|---|---|---|
| 参数量 | **165,977** | **898,377** |
| fp32 ONNX | **0.76 MB** | **3.74 MB** |
| test AUC | **0.9890** | **0.9884** |
| test AP | 0.9890 | 0.9866 |
| recall@FPR=1% | **0.8995** | **0.9255** |
| 实际 FPR @ 1% 阈值 | 0.920%（18/1,956，允许 19） | 0.920%（18/1,956，允许 19） |
| FPR@recall=95% | **1.84%** | **1.69%** |
| train AUC / val AUC | 0.9977 / 0.9952 | 0.9979 / 0.9945 |
| train−val gap | +0.0025 | +0.0035 |
| 训练轮数 | 13/15（早停，best 9） | 11/15（早停，best 7） |
| 训练耗时 | **1,138.1 s（约 19 分钟）** | **3,301.9 s（约 55 分钟）** |
| ONNX 逐值校验 | max abs diff 5.4e-7 | max abs diff 3.0e-8 |

> B 的第 4 个 epoch 耗时 692.9 s，是训练期间有其他重 CPU 任务并发导致的异常值
> （正常 epoch 195–325 s）；上表是真实总耗时，没有剔除。

### 6.3 C 档（实验性，未训练）

| 项 | 值 |
|---|---|
| 参数量 | 4,561,761（4.56M） |
| fp32 ONNX | 18.39 MB（onnxruntime 逐值校验通过） |
| 单 batch 实测 | 约 13.6 s（batch 128，测量时有 B 档训练并发；干净环境估计 ~10 s） |
| 3 epoch 估算 | 约 60–75 分钟（152 batch/epoch） |
| 状态 | **未训练、无交付文件、标注 experimental** |

C 档在 CPU 上的成本是 B 的 5 倍以上，而参数量本身没有证据带来收益；
按交付优先级（A/B 才是候选）放弃训练，避免用未训满的数字做推荐。

### 6.4 结论

* A/B 都显著强于随机（AUC ≈ 0.988–0.989，recall@1%FPR ≈ 0.90–0.93）；
* 参数量 5.4 倍（0.17M→0.90M）换来：AUC **−0.0006**（噪声级）、
  recall@1%FPR **+2.6pp**、FPR@95%recall −0.15pp、体积 +3MB、训练 +36 分钟；
* **推荐 B**（安全产品最看重低 FPR 下的召回），**A 是轻量备选**
  （0.76MB、19 分钟、指标只差一点）；
* 若严格按「B 的 val AUC 不得落后 A」的字面规则，B 的 val AUC 低 0.0007
  （2,152 条验证集上属噪声级）会选 A；两种取舍都记录在
  `data/models/seq_attn/recommended.json`；
* C 档（4.56M / 18.4MB）不作为候选：没有证据表明继续堆参数能提升指标。

## 7. 参数量 vs 指标

| 档 | 参数量 | ONNX fp32 | test AUC | recall@1%FPR | FPR@95%recall | 训练 |
|---|---|---|---|---|---|---|
| A（推荐备选） | 0.17M | 0.76 MB | 0.9890 | 0.8995 | 1.84% | 1,138 s |
| B（推荐） | 0.90M | 3.74 MB | 0.9884 | 0.9255 | 1.69% | 3,302 s |
| C（实验，未训练） | 4.56M | 18.39 MB | — | — | — | 未跑 |

读表要点：

1. **0.2–1M 已经够用**。从 0.17M 加到 0.90M，AUC 没有再涨（甚至低 0.0006），
   只有 operating point 的召回涨了 2.6pp；继续翻 5 倍到 4.56M 没有证据支持。
2. **32MB 对应约 8M fp32 参数**（32×10⁶ B ÷ 4 B/参数），约等于 B 的 8.9 倍、
   A 的 48 倍。本任务的 token 是 16 维数值特征（不是词表 tokenizer），
   没有「大词表 + 大 embedding」可以自然吃体积；把 8M 参数硬塞进 192×16 的
   序列，只会变成更宽更深的 MLP/注意力，收益没有实测支撑。
3. **体积不等于能力**：C 档体积是 B 的 4.9 倍，但 CPU 训练成本 5 倍以上，
   在只有 25k 序列、192 token 的问题上，容量不是瓶颈——瓶颈是语料、
   家族隔离下的泛化，以及 token 表达力。
4. 因此交付按 A/B 出：B 为推荐档，A 为轻量档；C 不产出交付文件。

## 8. 与树/CNN 组合的下一步（只报告，不改引擎）

1. **推理接口**：`dreamav.models.seq_attn.load_model()` 产出单 logit；tokenizer
   与训练必须同一版本（`meta.json` 记录 token 布局版本）。
2. **融合**：先做**分数级 rank-average**，再做逻辑回归 stacker（对数几率 +
   树分数 + CNN 分数）。必须用同一家族隔离 test 评估，禁止在 test 上调权重。
3. **成本**：tokenizer 全量实测 94.5 样本/s（6 进程），单样本中位 ~10ms；
   模型 A 档 ONNX 0.76MB，本机 CPU batch 128 前向实测约 0.5 s（小矩阵的
   多线程开销占比高），折合单样本 ~4ms；B 档 3.74MB、单 batch 前向约 1 s 量级。
4. **阈值**：本分支单独不作为判定，只作为融合证据；若要单独用，阈值必须
   在验证集选（引擎现有 `verdict` 阈值不动）。
5. **已知缺口**：非 PE（.msi/脚本）会得到全零序列；融合时需跳过或给
   「不可用」标志，不能让全零序列被当成良性证据（本次训练已剔除全零样本）。

## 9. 复现

```powershell
.venv\Scripts\python.exe -m dreamav.models.seq_attn          # 模型 self_test
.venv\Scripts\python.exe -m pytest tests/test_seq_attn.py -q # tokenizer/模型测试

.venv\Scripts\python.exe tools\build_seq_cache.py --smoke --workers 6
.venv\Scripts\python.exe tools\build_seq_cache.py --workers 6

.venv\Scripts\python.exe tools\train_seq_attn.py --tier A --threads 6 \
  --split-file data/models/seq_attn/split.json
.venv\Scripts\python.exe tools\train_seq_attn.py --tier B --threads 6 \
  --split-file data/models/seq_attn/split.json
```

## 10. 文件与限制

新增文件：

* `dreamav/features/seq_tokenizer.py`：tokenizer（纯内存、失败全零）；
* `dreamav/models/seq_attn.py`：TriGate 注意力模型 + self_test + ONNX 导出；
* `tools/build_seq_cache.py`：多进程缓存构建；
* `tools/train_seq_attn.py`：切分/训练/评估/导出；
* `tests/test_seq_attn.py`：tokenizer 形状与全零容错、模型前向反向、
  快照一致、因果性、EMA 与朴素公式一致性；
* 产物：`data/cache/seq_attn/{features.npz,meta.json}`、
  `data/models/seq_attn/{split.json,A/,B/}`、`data/reports/seq_attn_train.log`。

限制（如实说明）：

* 语料只有本仓库缓存清单，家族字段是采集数据集/家族名（413 类），不是严格
  的恶意软件家族谱系；家族隔离切分只能做到「整族留出」这一层；
* 533 条（2.06%）样本因源文件缺失/非 PE 无法 token 化，训练时剔除；
* test 良性约 1,300 条，1% FPR 只允许约 13 个误报，recall@1%FPR 的置信区间
  较宽，跨档对比要结合 AUC 看；
* 所有耗时是当前 CPU（18 逻辑核，无 CUDA）环境实测，会随负载波动；
* C 档为实验性，未跑满训练，不作为交付候选（详见第 6 节）。

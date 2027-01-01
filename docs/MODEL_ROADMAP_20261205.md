# DreamAV 多模型与注意力改进规划（2026-12-05）

## 1. 目标

在不牺牲误报率的前提下提升检出率，并让模型组合对不同文件类型、不同家族、
不同时间的新样本更稳：

1. 增加**互补**的实用模型，而不是堆同质模型；
2. 注意力机制针对 PE 结构、长字节序列、开集和不确定性做改进；
3. 所有模型都走统一数据切分、统一评测和灰度上线，不用离线缓存结果冒充线上效果。

## 2. 当前基础

- 树集成：`0.9 * tree_v20_hdr + 0.1 * tree_v28`，阈值 0.75；
- 字节 CNN：MalConv 路线；
- 视觉：Bitremal v29_clean，历史离线 AUC 0.9871 / recall@0.5 91.58% / FPR@0.5 3.56%，未部署；
- 序列注意力：v5 训练 OOM，尚无可用权重；
- 白池 174,017，黑库 111,098；固定 held-out 和 4:3:3/hard-negative 评测集；
- 安装器、YARA、哈希、Receptor/Enzyme 已独立存在。

以上历史数字只作为基线参考，不作为新方案效果承诺。

## 2.1 新约束（2026-12-05 确认）

- 延迟越短越好；目标是**全量一级模型毫秒级**，重模型只进灰区；
- 核显可用、显存大，但**不允许高占用**：优先 CPU/ONNX Runtime，DirectML/OpenVINO
  只做可选后端；单模型常驻显存目标 < 512MB，峰值 < 1GB；
- 误报率低、检出率高，不允许用“效果换体积”；
- 体积要小，但量化/蒸馏后必须过效果门槛，否则回滚；
- 不过拟合：时间/家族分组切分、固定 10k held-out、固定 FPR 选型；
- 弃权率硬上限 **3%**，超过就惩罚，不允许把普通灰区全丢给人工/沙箱。

建议的级联延迟目标（先测基线再定最终值）：

| 层级 | 内容 | 目标 P95 |
|---|---|---:|
| Tier 0 | 哈希/YARA + 树 | ≤ 2ms |
| Tier 1 | Router/校准/原型（仅 PE） | +1–3ms |
| Tier 2 | SRA/ByteCNN v2（仅 5–10% 灰区） | 总额外 ≤ 15ms |
| Tier 3 | 行为/视觉（仅高风险） | ≤ 50ms，异步 |

## 2.2 最终约束（2026-12-05 确认）

- 核显为 **Intel**：优先 **ONNX Runtime + OpenVINO EP**，CPU 作为稳定回退；
  不建议把重模型常驻 iGPU，显存/共享内存占用要可控；
- **10 秒是硬上限，不是目标**：正常路径仍按毫秒级设计，Tier 2 灰区目标
  P95 15ms 左右；超过预算就异步，不阻塞返回；
- 弃权不设全局 3%/5% 死阈值，改**分层 + 代价敏感**：
  - 个人终端默认目标 ≤**1%**，最多不超过 3%；
  - 企业网关可到 **5%**；
  - 安装器允许 **8%**，但只进异步内层剥离；
  - JS/VBS 等脚本默认不弃权，直接树模型硬判；
- 单文件先返回快速结论；需要沙箱/内层的走后台，不要求用户等 10 秒。

## 2.3 Phase 0 环境盘点（2026-12-05 实测）

| 项 | 实测 |
|---|---|
| CPU | Intel Core Ultra 5 125H，14 核 / 18 线程 |
| iGPU | Intel Arc Graphics |
| RAM | 31.6 GB |
| ONNX Runtime | 1.32.0，当前仅 CPU/Azure provider |
| OpenVINO | 未安装 |
| XGBoost / CatBoost | 未安装 |
| LightGBM / sklearn | 已安装 |

结论：当前还不能直接宣称 OpenVINO iGPU 路径可用；Phase 0 必须先安装并验证
`onnxruntime-openvino`/OpenVINO EP、XGBoost、CatBoost，再测真实冷启动和热推理。

### Phase 0 首轮实测（CPU，未装 OpenVINO）

| 测试 | 实测 |
|---|---|
| 树模型加载 | 16.5ms，2.1MB |
| 树单文件 | P50 0.059ms / P95 0.144ms |
| MalConv ONNX，2 线程 | 冷建 91ms，热 P50 5.0ms / P95 6.3ms |
| MalConv ONNX，4 线程 | 冷建 11ms，热 P50 2.6ms / P95 4.1ms |
| Vision v29_clean，2 线程 | 冷建 105ms，热 P50 1.9ms / P95 3.5ms |
| Vision v29_clean，4 线程 | 冷建 96ms，热 P50 1.5ms / P95 2.6ms |
| 当前 `pefile` 路由解析（200 个 System32 exe） | P50 1.63ms / P95 3.19ms |
| 新 `pe_lite` 头解析（同 200 个 exe） | P50 0.121ms / P95 0.236ms，达标 |
| OpenVINO 原生 GPU，MalConv | P50 0.36ms / P95 0.99ms |
| OpenVINO 原生 CPU，MalConv | P50 2.18ms / P95 3.03ms |
| OpenVINO 原生 CPU，Vision v29_clean | P50 1.94ms / P95 3.43ms |
| OpenVINO 原生 GPU，Vision v29_clean | 当前模型 Conv 层编译失败，保留 CPU |
| 三套小型 GBDT 同时驻留 | RSS 增量约 22MB，模型合计约 0.6MB；5k 三模型预测 61.8ms |

结论：

- 树模型达标；
- ONNX 热推理可接受，但**冷启动 90–105ms**，必须后台 warm-up；
- **路由解析已解决**：新 `pe_lite` P95 0.236ms，达到 <0.5ms；`pefile` 不再进
  Tier 2 路由热路径；
- OpenVINO 原生 API 可用：GPU MalConv P95 0.99ms；Vision 当前模型 GPU 编译
  失败，先保留 CPU；ONNX Runtime 的 OpenVINO EP 因 DLL 依赖当前不可用，
  不能把 CPU fallback 当成 iGPU；
- 三套小型 GBDT 同时驻留增量约 22MB，模型 <1MB，容量上可行；但这是小型
  代理模型，不代表最终效果；
- RSS 约 850MB 是含 100k 特征缓存，不是模型单独占用，后续要分离测量。

### Phase 0 必须产出的数字

1. 冷启动：首次初始化/图优化/算子分配时间；
2. 热启动：P50/P95/P99，单文件 batch=1；
3. 峰值 RSS/共享内存；
4. 模型文件体积；
5. 线程配置：`intra_op_num_threads=2/4`、`inter_op_num_threads=1` 的对比；
6. 5k 混合集（恶意/正常/安装器）同时跑三套 GBDT 的内存峰值；
7. Router 特征计算耗时（目标 <0.5ms）；
8. PE 解析异常时的降级路径耗时。

## 2.4 个人终端脚本策略（用户确认）

PowerShell/JS/VBS 等脚本不走沙箱、不参与弃权：

- 树模型直接吃 AST、字符串、API/关键字、编码/混淆特征；
- 本地硬判，允许误杀，不做异步沙箱；
- 原因：脚本变形快，沙箱跟不上；异步还会破坏“本地瞬间出结果”的体验；
- 脚本模型单独维护阈值和 hard-negative，不和 PE 的弃权策略混用；
- 这是一项明确的产品取舍：脚本优先确定性，不追求零误杀。

## 3. 模型组合

| 模型 | 作用 | 输入/规模 | 部署位置 | 优先级 |
|---|---|---|---|---|
| GBDT 变体（LightGBM-DART / XGBoost-hist / CatBoost） | 表格特征互补；类别特征/版本/区段统计更稳；按体积/延迟择优 | 现有 1,653 特征；CPU | 一级，所有 PE | P0 |
| GBDT-DART/排序头 | 与 LightGBM 互补，改善灰区排序和校准 | 现有特征；CPU | 一级 | P1 |
| ByteCNN v2 | 字节级局部模式；轻量 depthwise + 多尺度 | 原始字节；1–5M 参数 | 二级，灰区 | P0 |
| Section Transformer (SRA) | 按 PE 区段建模，抓加壳/资源/嵌入载荷 | 区段字节 + 元数据；1–3M | 二级 | P0 |
| Bitremal Vision v2 | 字节/区段多视图图像；补 CNN 盲区 | 灰度图；0.6–3M | 二级 | P1 |
| Behavior Seq Model | Receptor/Enzyme API 序列；行为证据 | API 序列；1–5M | 三级，仅高成本样本 | P1 |
| Bundle/Installer Router | 区分“安装器外壳”和“恶意内层”，降低安装器误报 | 解包元数据 + 签名/内层分 | 一级，独立决策 | P0 |
| Script AST/String Model | PowerShell/JS/VBS 无文件攻击，本地硬判 | AST + 字符串/API 特征；CPU | 脚本入口，不弃权 | P0 |
| Prototype/Open-set | 新家族检测和弃权；原型记忆注意力 | 嵌入 + 原型库 | 一级/二级 | P1 |
| Document/Macro Model | OOXML/OLE/宏文档；Expiro v2 类文档感染 | 文档结构/宏 token | 独立入口 | P2 |
| Meta-Fusion + Abstain | 多模型概率、分歧、签名/行为证据融合；不确定时弃权 | 轻量 GBDT/逻辑回归 | 最终裁决 | P0 |

原则：

- 先做能立即上线的一级模型和 router，再做高成本模型；
- 每个新模型必须证明**互补性**，不能只重复树模型结论；
- 三级模型只在树/CNN 灰区、分歧区或高风险文件上运行，控制 CPU 延迟；
- 模型全部版本化、可回滚，默认 shadow 评估。

## 4. 注意力机制改进与创新

### 4.1 Section-Relational Attention (SRA，主创新)

不把整个文件当一条长序列，而是：

1. 每个 PE 区段（`.text/.rdata/.data/.rsrc/overlay`）切成 256B token；
2. 加入区段类型 embedding、可执行/可写属性、熵、相对位置；
3. 区段内局部窗口注意力 + 区段级 global token；
4. 跨区段关系注意力，显式建模“代码段 ↔ 资源段 ↔ 覆盖层”。

复杂度约为 `O(L·W + S²)`，比全文 Transformer 低一个量级，且带 PE 结构先验。

### 4.2 Dual-Resolution Cross-Attention (DRCA)

- 粗粒度 token（4KB patch）看全局；
- 细粒度 token（256B）只从高熵、可执行、资源异常区域抽取 Top-K；
- 粗 token 作为 query，细 token 作为 key/value 做 cross-attention。

目的：在不读完整长文件的情况下，保留“全局布局 + 局部载荷”两种证据。

### 4.3 Budgeted Sparse Attention (BSA)

学习一个 token router，只保留 Top-K 可疑 token + 固定局部窗口：

- 复杂度近似线性；
- 训练时用 Gumbel/straight-through 保持可微；
- 推理时显式限制 FLOPs，适配实时监控。

### 4.4 Prototype Memory Attention (PMA)

- 维护家族/类别原型向量作为 attention keys；
- 输出不仅给分类 logits，还给“最像哪些原型”的证据；
- attention 熵 + 原型距离用于开集弃权，减少新家族硬判。

### 4.5 Evidential / Uncertainty Attention

- Dirichlet 证据头，输出类别证据和不确定性；
- 注意力熵、模型分歧、签名冲突作为弃权特征；
- 目标不是“更敢判”，而是把高误报区间交给人工/沙箱。

### 4.6 注意力的可解释性验证

不能只画 attention 热图就宣称可解释。要做：

- section/token occlusion 的 deletion/insertion；
- attention 权重与真实证据位置的一致性；
- 与随机 attention、mean/max pooling 的对照；
- 在加壳、签名、安装器、白加黑场景下的稳定性测试。

## 4.7 对 Review 意见的工程落地

- **Cascade**：树模型仍是主闸门；仅 `0.05 < p < 0.95` 或模型分歧大的样本
  进入 Tier 2。阈值必须在固定测试集上校准，不能把“确定性”拍脑袋设成 0.05/0.95。
- **Installer Router**：方向正确，但“50% 误报来自安装器”不能直接当指标。
  本机黑样本审计里 installer-like 为 7.6%（4,204/54,991），白样本安装器误报
  也需要单独统计。Router 要用“规则 + 轻量模型 + 内层复扫”验证收益，不靠口号。
  Tier 1 **只输出 `is_installer` 标志，不做内层解包**；内层剥离放 Tier 2/3
  异步执行，并设最大条目数、总字节、递归深度、超时；剥离出的内层 EXE
  回灌 Tier 0，避免 zip bomb 和递归解包炸弹。
- **SRA 边界防御**：解析前校验 `NumberOfSections`、`SizeOfRawData`、
  `VirtualSize`、对齐、文件边界、重叠区段；所有 token 读取做 bounds check；
  畸形/超大区段直接降级到粗粒度或拒绝深度模型，绝不按攻击者声明的尺寸分配内存。
- **DRCA 异常门控**：4KB 粗 token 先算熵、节区异常、可执行比例、资源异常分；
  只对 Top-K 异常区域抽 256B 细 token；K 硬上限，保证延迟可控。
- **BSA 硬预算**：不把 token 选择完全交给可学习 router。固定 64 个 token：
  - `.text` 前 16 个；
  - `.rsrc` 尾部 8 个；
  - Overlay 尾部 8 个；
  - `.data` 尾部 8 个（防止低熵段藏解密 payload）；
  - 剩余 24 个给全局最高熵；
  学习的分数只用于排序，不改变预算上限。
- **弃权率约束**：Dirichlet 不确定性阈值要带 **≤3% 弃权惩罚**；弃权优先送
  沙箱/二次扫描，不直接送人工。训练目标里加入 `abstain_rate` 惩罚项和
  “高置信错误”惩罚，避免模型靠弃权刷低误报。
- **CatBoost 取舍**：只把节区名、导入 DLL 名这类高基数类别特征交给 CatBoost；
  数值特征继续 LightGBM-DART。若 CatBoost 让 P95 或体积超标，直接用
  LightGBM 的 categorical_feature，不强行上 CatBoost。
- **冷启动**：服务启动后在后台线程做一次空转 warm-up；冷/热启动分开测；
  首次扫描不得触发图优化卡顿；ONNX 优化后模型可缓存。
- **线程上限**：`intra_op_num_threads=2`（最多 4），`inter_op_num_threads=1`；
  留出 CPU 给系统和主进程，避免多文件并发时吃满 18 线程。
- **Router 成本**：高熵/区段异常信号提取必须 <0.5ms；优先 C++/Rust/Cython，
  不允许用重的 Python/PE 解析器拖慢路由。
- **PE 异常兜底**：任何越界/畸形区段不抛异常；返回 `UNCERTAIN` 标记并异步，
  不伪造概率；如果必须给分数，用训练集 base rate，而不是 0.5 硬编码。
- **异构 GBDT 融合**：三个模型只保留概率输出，Stacking 用轻量 LR；
  不在实时路径同时保留三套大模型。内存吃紧时只保留 LR 权重和预计算分。
- **小体积**：优先 INT8 QAT/ONNX；蒸馏学生模型必须和教师同口径 A/B；
  效果下降超过门槛就不上线，不用“体积小”抵扣检出/误报。
- **不过拟合**：模型选择只看固定 held-out；不反复看测试集调阈值；
  加 early stopping、weight decay、dropout、label smoothing；
  对家族/时间做 group split，报告置信区间。

## 4.8 分层弃权与代价敏感（采纳 Review）

不设全局固定弃权率。Meta-Fusion 对每个文件类别分别优化：

```
E[cost] = p_miss * C_miss
        + p_fp   * C_fp
        + p_abstain * C_abstain
        + capacity_shadow_price * p_abstain
```

- `C_miss/C_fp/C_abstain` 作为可配置业务代价，不写死；
- `capacity_shadow_price` 由沙箱/内层队列实时容量决定：
  - `util = pending / max_capacity`；
  - `C_abstain_effective = C_abstain / (1 - util + ε)`，队列越满，弃权成本
    非线性上升；`util` 到 1 时直接禁止新增弃权；
  - 也可以用 `C_abstain * (1 + β·util)` 做温和线性版本，两者在 Phase 0
    用真实吞吐数据比较；
- 队列空闲时弃权便宜，模型可以在 0.4 左右概率弃权；队列拥塞时弃权变贵，
  模型必须强行给硬判，保证沙箱不崩；
- 个人终端 profile：弃权目标 ≤1%，硬上限 3%；
- 企业网关 profile：允许到 5%；
- 安装器：Tier 1 只输出 `is_installer`，异步剥离允许 8% 弃权；
- 脚本：不弃权，直接用高置信树模型，避免无意义的深度沙箱。

弃权率是**结果指标**，不是训练时硬编码的常量；但必须有硬上限和队列容量约束。

## 4.9 Tier 2 串行路由（不并行跑 SRA + ByteCNN）

Tier 2 不默认同时跑两个重模型。用极低成本信号分流：

| 便宜信号 | 走哪条 |
|---|---|
| 高熵/加壳/覆盖层比例大 | **ByteCNN v2**（字节块快） |
| `.rsrc`/资源异常、区段关系可疑 | **SRA** |
| 两者都不明显 | 树/校准/原型，或直接低风险放行 |
| 两个信号冲突 | 只跑低成本的，另一个异步 |

要求：

- SRA 在 CPU/OpenVINO 上必须 INT8；FP32 不得进入实时路径；
- ONNX 模型 mmap/lazy load，避免常驻内存；
- 单文件批大小固定为 1，避免核显调度抖动；
- 超过 15ms 预算立即降级到树模型返回，重模型转异步。

## 4.10 蒸馏预案（iGPU 兜底）

如果 Phase 2 的 SRA + ByteCNN v2 在核显/CPU 上跑不进预算：

1. 在实验室 GPU 上训练大模型/集成，保存**教师 logits**（含恶意概率、家族/原型
   分布、不确定性）；
2. 用 1M 级 MobileNet 风格学生（depthwise、INT8）拟合教师软标签：
   `L = α·CE(hard) + β·T²·KL(teacher_soft || student_soft)`；
3. 对学生做 QAT/ONNX INT8，测 iGPU 显存与 P95；
4. **验收不能只看 accuracy**：必须看同 FPR 下的 recall、FPR、安装器/白加黑
   子集和 P95；相对教师下降超过约定门槛就回滚，不上线；
5. 目标是把参数压到几 MB、显存占用可控，但不接受“体积小、效果明显变差”。

## 4.11 Phase 1 分组切分首轮结果（不部署）

按恶意家族分组切分 train/calib/val（7:1.5:1.5），固定测试 8,302 条，
阈值在独立 calibration 上按 FPR 0.1% 选：

| 模型 | test recall | test FPR | unseen-family recall |
|---|---:|---:|---:|
| LightGBM-DART | 96.28% | 0.241% | 95.57% |
| XGBoost-hist | **97.37%** | 0.241% | **96.33%** |
| tree_v20_hdr | 80.23% | 0.175% | 75.42% |

但外部集：

| 集 | DART | XGB | tree_v20 |
|---|---:|---:|---:|
| live recall | 54.68% | 64.93% | **71.63%** |
| benign_4k FPR | 0.25% | 0.15% | **0%** |
| benign_13397 FPR | 0.187% | 0.134% | **0.007%** |

结论：分组切分后，新 GBDT 在固定测试和 unseen-family 上仍明显更强，
但 **live 召回下降、benign FPR 升高**；说明固定测试的收益不能迁移到
live 的时间/来源分布。**不部署**，先补时间切分、hard negative、独立校准，
再重训；不能拿固定测试的高 recall 当线上效果。

## 4.12 Phase 1 hard-negative 增强（5k，不部署）

从本机签名软件/安装器/补漏白样本抽 5,000 个 hard negative，只加入训练，
不进入 calib/test/external。重训后：

| 模型 | test recall | test FPR | live recall | benign_13397 FPR |
|---|---:|---:|---:|---:|
| DART + 5k HN | 95.85% | 0.241% | 52.22% | 0.149% |
| XGB + 5k HN | 96.44% | 0.175% | 60.39% | 0.112% |
| 无 HN DART | 96.28% | 0.241% | 54.68% | 0.187% |
| 无 HN XGB | 97.37% | 0.241% | 64.93% | 0.134% |
| tree_v20 | 80.23% | 0.175% | **71.63%** | **0.007%** |

结论：加 hard negative 没有修复 live 退化，live 反而略降；benign FPR 仍高于
现有树。**不部署**。下一步不是继续加大模型，而是解决时间/来源分布漂移，
并把 live 分布作为验证目标而不是训练泄漏。

## 4.13 Phase 1 时间切分首轮（不部署）

用 manifest 路径里的 `Samples-YYYY-MM` / `malware_YYYY_MM` 做时间切分：

- fit 76,075，cal 15,778，fixed_test 8,302；
- 2026-09+ 的 hold 样本未能从路径正则里稳定提取，hold=0；
- cal 黑样本只有 362 条，时间校准样本太少。

| 模型 | test recall | live recall |
|---|---:|---:|
| DART | 93.68% | 36.95% |
| XGBoost | 97.05% | 58.13% |
| tree_v20 | 77.55% | **69.95%** |

结论：时间切分没有修复 live 退化，反而更差；路径正则不是可靠时间源。
**不部署**，先建立真实的样本采集时间索引（Bazaar first_seen / 下载时间 /
wave 清单时间），再做时间验证。

## 4.14 严格 1:1 更大训练集（2026-12-05）

按用户要求：黑:白 = 1:1，训练集扩大。

- 使用 v28 大特征缓存 + 5k 本机 hard negative；
- 训练集 fit：**111,580**（黑 55,790 / 白 55,790，比例 **1.000**）；
- cal 24,964 / val 19,296 / fixed_test 8,302；
- fixed_test/live/benign_4k/benign_13397 的 SHA 从训练中全部排除。

| 模型 | test recall | test FPR | live recall | benign_4k FPR | benign_13397 FPR |
|---|---:|---:|---:|---:|---:|
| DART 1:1 | 94.43% | 0.197% | 52.81% | 0.05% | 0.075% |
| XGB 1:1 | **98.07%** | 0.219% | **71.53%** | 0.05% | 0.09% |
| tree_v20 | 76.99% | 0.131% | 69.46% | 0% | 0.007% |

结论：

- 1:1 更大训练集让 XGB 的 live 略高于现有树，固定测试也强；
- 但 benign FPR 仍比现有树高一个量级，**不部署**；
- 下一步必须在独立 benign 校准集上把 FPR 压到与现有树同量级，
  再比较 live recall；不能直接拿这个 0.219% 阈值上线。

## 4.15 严格 80k 黑 + 80k 白（2026-12-05）

按用户要求：

- fit：**80,000 黑 + 80,000 白 = 160,000**，比例 **1.000000**
- 黑：v28 黑 77,920 + 新增抽取黑 **2,399** 中取 80,000
- 白：5,000 本机 hard negative + v28 白补足 80,000
- fixed/live/benign 的 SHA 全部从训练移除
- 独立白校准集：18,499 条（未参与训练）

| 模型 | test recall | test FPR | live recall | benign_4k FPR | benign_13397 FPR |
|---|---:|---:|---:|---:|---:|
| DART 80k/80k | 96.17% | 0.219% | 54.29% | 0.175% | 0.149% |
| XGB 80k/80k | **98.90%** | 0.219% | 72.71% | 0.125% | 0.134% |
| tree_v20 | 78.46% | 0.175% | 70.64% | 0% | 0.007% |

补充：用 `benign_13397` 做探索性“同 FPR”阈值扫描（仅诊断，不能当部署阈值）
显示，在 FPR≈0.1% 时 tree_v20 的 live 反而更高；XGB 在更低 FPR 下
live 掉得很快。**不部署**。

## 5. 数据与评测

### 数据

- 固定 10k held-out，绝不参与训练/调参；
- 时间切分 + 家族分组切分，避免同家族泄漏；
- 黑:白保持 1:1.1；白样本继续执行 4:3:3；
- 新增 hard negative：本机签名软件、安装器、开发工具、驱动、脚本库；
- 新增 family/time 标签，支持 per-family 和 temporal 报告；
- Expiro 类感染样本单独建组，避免“感染宿主”被当普通黑样本。

### 指标

- Recall @ FPR 0.1% / 0.5% / 1%；
- PR-AUC、AUC；
- 每 10,000 个干净文件的误报数；
- ECE/校准曲线、弃权覆盖率、弃权后的风险；
- per-family recall、temporal recall；
- P50/P95 延迟、峰值内存、模型体积；
- 与当前树集成的 McNemar / bootstrap 置信区间。

### 上线门槛（建议，待确认）

- 同 FPR 下 recall 有统计显著提升；或同 recall 下 FP 显著下降；
- 4:3:3/hard-negative 不退化；
- 灰区延迟满足预算；
- 通过 shadow 期，无严重回归才切主模型。

## 6. 分阶段计划

### Phase 0：基线与评测冻结（2–3 天）

- 重跑当前树/CNN/vision 在固定测试集、temporal、hard-negative 的结果；
- 测当前模型在 CPU/核显的 P50/P95/P99、峰值内存、模型体积、冷启动；
- 固化数据清单、切分、指标脚本；
- 产出基线报告，后续所有比较都用同一套。

### Phase 1：快速实用增益（约 1 周）

- CatBoost + DART/排序头；
- Bundle/Installer Router；
- 概率校准和 Meta-Fusion 原型；
- 先解决安装器/本机软件误报和灰区排序。

### Phase 2：注意力主模型（约 2 周）

- SRA（Section-Relational Attention）；
- ByteCNN v2 + DRCA/BSA；
- 与 MalConv、mean/max pooling、标准 Transformer、线性注意力做消融；
- 先 CPU/INT8 小模型；若 iGPU 仍超预算，启用 4.10 教师 logits + 1M 学生蒸馏。

### Phase 3：多视图与行为（约 1–2 周）

- Bitremal Vision v2 多视图；
- Behavior Seq Model（如果 Receptor API 序列覆盖足够）；
- Document/Macro（如果文档样本量够）。

### Phase 4：开集、弃权、融合（约 1 周）

- PMA/Open-set；
- Evidential/Uncertainty head；
- Meta-Fusion + 弃权策略；
- 灰区级联和阈值重标定。

### Phase 5：Shadow/A-B/打包（约 1 周）

- 只记录不拦截的 shadow；
- 对比误报、检出、延迟；
- 版本化、回滚、发布包更新。

## 7. 关键风险

1. **同质模型堆叠**：必须先看 disagreement 和互补性，不互补就不上；
2. **数据泄漏**：家族/时间切分，固定 10k 不碰；
3. **attention 当解释**：没有 occlusion/faithfulness 验证就不宣称可解释；
4. **长文件/加壳**：SRA/BSA 要测极端大小和畸形 PE；
5. **签名/白加黑**：签名不是绝对白，安装器 router 要和内层复扫结合；
6. **延迟**：高成本模型只进灰区，先测 P95 再定级联；
7. **标签噪声**：Expiro/感染宿主、Huorong oracle 结果都要有来源标记。

## 8. 需要确认的约束

1. 训练/推理有没有可用 GPU，显存多少？
2. 单文件实时扫描的延迟预算（P95）是多少？
3. 当前优先级是“同 FPR 提 recall”还是“同 recall 降 FP”？
4. 生产环境是否允许运行 Receptor/Enzyme 这类行为模拟？
5. 发布包能接受多大的模型体积增量？

在这些约束确认前，不建议同时开所有模型；先做 Phase 0/1，再按结果投入 SRA/ByteCNN v2。

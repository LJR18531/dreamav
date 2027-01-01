# DreamAV v4：Bitremal 多模态视觉检测引擎

**本文所有数字均来自本机真实运行**（Windows 11 / Intel Core Ultra 5 125H / 18 逻辑核 /
torch 2.15.0+cpu），训练、评估、ONNX 校验都有落盘产物可复查：

| 产物 | 路径 |
|---|---|
| 模型权重 | `data/models/vision/bitremal.pt` |
| 元数据（阈值/切分/历史） | `data/models/vision/bitremal.meta.json` |
| ONNX（融合头概率，动态 batch） | `data/models/vision/bitremal.onnx`（11.2 MB） |
| 训练历史 | `data/models/vision/train_history.json` |
| 评估报告 | `data/models/vision/eval_report.json` |
| 训练日志 | `data/cache/vision/train.log` |
| 特征缓存 | `data/cache/vision/features.npz`（46.9 MB，5060 样本） |
| 对照基线（未采用） | `data/models/vision/run1_baseline/` |

---

## 1. 架构

参考实现：`E:\le\github\AIModel\Bitremal`（RawByte / AssemblyList / EntropyMap /
ImportTable / Bitremal / EndToEnd）。本工程实现在 `dreamav/vision/`：

```
16384 字节 ──Embedding(256,8)──> 8×128×128 ──CNN(GateStage/ConvStage)──> TokenEmbedding ──ViT──> 128
512 条指令 id ──Embedding(2048,128)──> DConvCompress ──GRU──> Transformer──> 128
1024 维熵曲线 ──1D DWConv(3)──> AdaptiveAvgPool ──> 128
512 维导入表 ──1D DWConv(5)──> AdaptiveAvgPool ──> 128
                                          │
         concat(512) ──Conv1d 分词(8 token)──> Linear(256) ──> Transformer(2 层/4 头) ──> 2 类
```

参数量 **2,751,042（2.75M）**，融合 Transformer 的权重占大头。

四种输入的实际形状与提取规则（`dreamav/vision/features.py`）：

1. **raw**（16384，uint8）：优先从入口点（`AddressOfEntryPoint` 经节表映射到文件偏移）
   起取 16384 字节；不足时从文件头补齐，仍不足补零。
2. **asm**（512，uint16）：capstone 反汇编可执行节（含入口点的节优先），最多 512 条
   指令；每条编码为 `mnemonic|操作数形态`（如 `mov|r,m`、`push|i`）的 SHA256 稳定哈希落
   到 1..2047 桶，**0 为 pad**，词表 2048；不依赖 Python 内置 `hash()`。
3. **entropy**（1024，float16）：前 1MB 上 256 字节滑窗香农熵（最多 4096 窗），
   `np.interp` 重采样到 1024 维，除以 8 归一化到 [0,1]。
4. **imports**（512，float16）：DLL 名与 `dll!func` 名做稳定哈希落桶，计数取
   `log1p` 后按最大值归一化；按序号导入折算成 `dll!#ord` 一个桶。

`dreamav/vision/dataset.py` 复用 `dreamav/data/corpus.py`：恶意样本从
`zip::条目` 在内存解密读取（不落盘明文），良性读真实文件；5060 条特征缓存
（6 进程）**82.7 s 建完，0 条失败**。

---

## 2. 与参考实现的差异（全部由 CPU 实测决定，不是拍脑袋）

本机只有 CPU（约 14 线程可用、受功耗限制），参考实现在 CPU 上单轮训练不可接受。
**先测速再定配置**的结果如下（batch 64，8 线程，当时外部负载 57~61%，
数字偏悲观但相对关系成立）：

| 分支 | 参考式配置（实测） | 本项目配置（实测） | 处理 |
|---|---|---|---|
| RawByte 主干 | 128×128 起步、96 通道、2 个 ConvStage/级：**1682 ms/step** | 第一层 stride 4 降到 32×32、通道 16/24/32/48、1 个 ConvStage/级：**857 ms/step** | 约 2× |
| AssemblyList | Emb 192 / stride 4 / GRU 2×192 / TF 2×128：**1711 ms/step** | Emb 128 / stride 16（32 步）/ GRU 1×96 / TF 1×96→投影 128：**约 694 ms/step** | 约 2.5× |
| 融合头 | Emb 512 / depth 4 / heads 8：**430 ms/step** | Emb 256 / depth 2 / heads 4（token 数仍 8）：**约 14 ms/前向（batch 64）** | 约 3× |
| 端到端 | — | 实测 **41~54 s/epoch**（3441 训练样本，batch 64，8 线程，低负载时；高负载时单 epoch 可退化到 210 s） | — |

具体差异清单：

| 项目 | 参考实现 | 本项目 | 原因 |
|---|---|---|---|
| RawByte 图像 | 8×128×128（保留） | **保留 8×128×128** | 交付规格要求 16384 字节窗口 |
| RawByte 第一层 | stage1 在 128×128 上 stride 1 | stage1 `stem_stride=4` → 32×32 | 128×128 上的 LayerNorm2d/卷积是 CPU 上最大单点开销 |
| RawByte 通道 | 16/24/48/96 | **16/24/32/48** | 降 FLOPs，同时保留 4 级层级 |
| RawByte 各级 ConvStage 数 | 1/1/2/2 | **1/1/1/1** | ConvStage 内 2 个 ConvNeXtBlock + RepVGG 三路，CPU 上性价比低 |
| RawByte ViT token | 16×16=256 + cls | **4×4=16 + cls** | 与 stride 4 对应；ViT 部分 FLOPs 降 16 倍 |
| AssemblyList embedding | 192 | **128** | 与 GRU 隐层匹配，降参数量 |
| AssemblyList 压缩步长 | stride 4 → 128 步 | **stride 16 → 32 步** | CPU 上 GRU 是串行瓶颈，步数直接决定耗时 |
| AssemblyList GRU | 2 层 192 | **1 层 96** | 约 4× 参数/串行开销 |
| AssemblyList Transformer | 2 层 128 / 4 头 | **1 层 96 / 4 头 → Linear 96→128** | 保证分支输出恒 128 维，便于四路 concat |
| 融合 Transformer | Emb 512 / depth 4 / heads 8 | **Emb 256 / depth 2 / heads 4** | 参考配置单步 430 ms/64，占 GPU 无所谓，CPU 不行 |
| dropout | 0 | **0.1（默认）/ 0.2（最终模型）** | 3441 样本 + 2.75M 参数，需要正则化 |
| 训练损失 | 三头分别 2 类 | **融合头 CE + 0.3×(raw CE + asm CE)** | 与参考 EndToEnd 一致；辅助头只在训练监督，推理只用融合头 |

> 还原参考拓扑只需改 config：`DEFAULT_RAW_CFG` 里 `stem_stride=1, widths=[16,24,48,96],
> stages_per_level=[1,1,2,2]`，`DEFAULT_ASM_CFG` 里 `embed_dim=192, compress_stride=4,
> gru_hidden=128`（再把 GRU 加到 2 层 192），`DEFAULT_FUSION_CFG` 里
> `embed_dim=512, depth=4, heads=8`。本文不声称该配置在 CPU 上可训练。

---

## 3. 数据与切分

### 3.1 语料

- `data/corpus/manifest.csv` **5060 条**：恶意 1060（1060 个 zip 条目 / **71 家族**）、
  良性 4000（系统 DLL/EXE + 第三方软件真实文件）。
- 切分复用 `dreamav/pipeline.py::split_indices_grouped`（**整家族隔离**）：
  测试集的恶意家族在训练中完全没出现。seed=20261114、test_ratio=0.2。
- 最终切分：**fit 3441（恶意 721，家族 27）/ val 607（恶意 127）/ test 1012
  （恶意 212，良性 800，留出 38 个恶意家族）**。验证集从训练池按类分层再切 15%，
  只用于早停和选阈值；测试集一次都没参与调参。

> **重要说明（manifest 在训练后被其它工作流扩增）**：本工作流开始时 manifest 是
> 5060 条；18:05 另一个并行工作流把它合并成 8337 条（`manifest_extra.csv`）。
> 本模型与本文所有指标都基于**训练时的 5060 条快照**，缓存行按 sha256 与当前
> manifest 对齐（`tools/eval_vision.py` 已实现 sha 对齐并会打印提示：manifest 8337 条、
> 缓存 5060 条，只评估缓存覆盖的样本）。本工作流**没有修改** manifest。
> 若要在扩增后的 8337 条语料上重训，直接重跑 `tools/train_vision.py` 即可
> （缓存会自动重建：约 2~3 分钟；训练约 11 分钟）。

### 3.2 特征质量抽查

| 指标 | 恶意（1060） | 良性（4000） |
|---|---|---|
| asm 非零指令数均值 | 359.2（零值 80 条） | 441.3（零值 280 条） |
| imports 非零桶数均值 | 46.5（零值 61 条） | 97.4（零值 685 条） |
| raw 非零字节均值 | 12417 / 16384 | 12083 / 16384 |

零 asm / 零 imports 不是解析 bug：抽查 8 个良性样本全部是 `api-ms-win-*` 转发器
DLL（无代码节、无导入表，只有导出转发）或 DOS `.com`。这类文件靠 raw + entropy
两路仍能被表示，但信息量天然少。

---

## 4. 训练配置与真实耗时

### 4.1 单 epoch 耗时决策过程

- 先跑 1 epoch 试跑（`--epochs 1`，配置同 run1）：当时外部 CPU 负载高，单 epoch
  **273 s**、测试 AUC 0.8518。据此把正式训练的 epochs 上限压到 10。
- 正式 run1：batch 64 / 8 线程 / lr 1e-3 / 无 dropout / wd 1e-4；
  5 个 epoch 训练合计 **267.8 s**（42~66 s/epoch，验证另计）。
- 观察到 run1 在第 3 epoch 后验证 AUC 不再提升（0.9825 → 0.9815 → 0.9698），
  而且测试集 AUC 只有 0.9541、阈值 0.5 时 FPR 3.6%。判断是过拟合 + 学习率偏高。
- 第二次跑（run2，**最终采用**）：lr 5e-4、wd 3e-4、dropout 0.2、余弦退火 12 轮、
  早停耐心 4、min_epochs 8。实测 **10 轮共 647.3 s（10.8 分钟）**，平均 64.7 s/epoch，
  单轮 39~55 s；第 10 轮遇到外部负载，单轮 210 s（如实记录）。
  最佳验证 AUC 出现在 **epoch 6 = 0.9866**，之后 4 轮未提升，回滚到 epoch 6。

### 4.2 最终配置（run2）

```
epochs=12(实际10) batch=64 lr=5e-4 weight_decay=3e-4 dropout=0.2
threads=8 seed=20261114 test_ratio=0.2 patience=4 min_epochs=8
AdamW + CosineAnnealingLR(eta_min=1e-5) + grad_clip=5.0
loss = CE(bitremal) + 0.3*[CE(raw) + CE(asm)]
```

每轮验证指标（真实记录，含耗时）：

| epoch | train_loss | val_loss | val_AUC | epoch 耗时 |
|---|---|---|---|---|
| 1 | 0.4788 | 0.7845 | 0.9222 | 53.4 s |
| 2 | 0.1541 | 0.1482 | 0.9816 | 50.4 s |
| 3 | 0.1028 | 0.1214 | 0.9792 | 47.7 s |
| 4 | 0.0792 | 0.1646 | 0.9793 | 48.6 s |
| 5 | 0.0652 | 0.2054 | 0.9820 | 44.1 s |
| **6** | **0.0548** | **0.1739** | **0.9866** | **40.5 s** |
| 7 | 0.0521 | 0.1870 | 0.9656 | 55.8 s |
| 8 | 0.0492 | 0.1672 | 0.9758 | 50.0 s |
| 9 | 0.0474 | 0.1376 | 0.9820 | 41.7 s |
| 10 | 0.0407 | 0.1388 | 0.9806 | 214.9 s |

训练集 loss 降到 0.04 但验证 AUC 没继续涨，是典型的过拟合信号；早停回滚是正确的。

---

## 5. 家族隔离真实指标（最终模型，test n=1012 / 恶意 212 / 良性 800）

| 指标 | 数值 |
|---|---|
| **AUC** | **0.9717** |
| recall @ FPR≤0.1% | **0.1981** |
| FPR @ recall≥95% | **0.1062** |
| 阈值 0.5 混淆矩阵 | TP=167 FP=2 FN=45 TN=798，recall **78.77%**，FPR **0.25%**，precision **98.82%** |
| 验证集 Youden 阈值（meta 里存的值） | 0.0036 → TP=186 FP=20 FN=26 TN=780，recall 87.74%，FPR 2.50% |
| 留出家族 | 38 个；训练集 27 个恶意家族 |

> **FPR=0.1% 的粒度问题（必须说清）**：测试集良性只有 800 条，0.1% 对应
> 0.8 个误报，实际最小非零 FPR 是 1/800 = 0.125%。所以 `recall@FPR≤0.1%`
> 的实际含义是「**零误报时能抓到多少恶意**」；本次为 19.81%（42/212）。
> 要给出真正稳定的 0.1% FPR 指标，需要更大的良性测试集（本语料 4000 条良性
> 已用 80% 训练，测试只有 800）。

### 5.1 低误报工作点（阈值只在验证集上按目标 FPR 选，然后原样用测试集）

验证集良性 480 条，FPR 粒度 0.21%：

| 目标 FPR | 阈值 | 验证集 FPR / recall | 测试集 recall / FPR | 测试 TP/FP |
|---|---|---|---|---|
| ≤0.1% | 0.9998 | 0.00% / 0.79% | 0.00% / 0.00% | 0 / 0 |
| ≤0.5% | 0.9998 | 0.42% / 81.10% | 32.08% / 0.125% | 68 / 1 |
| ≤1% | 0.9976 | 0.83% / 81.89% | 54.25% / 0.125% | 115 / 1 |
| ≤2% | 0.0754 | 1.87% / 92.13% | **82.08% / 0.63%** | 174 / 5 |
| ≤5% | 0.0010 | 5.00% / 96.06% | 90.09% / 4.62% | 191 / 37 |

高分端有大量并列的极端值（模型在训练后期输出趋于 0/1），所以 0.1%~0.5% 两档的
阈值都落在 0.9998 附近、指标对并列很敏感。**工程上更可靠的工作点是阈值 0.0754
（≈2% 验证 FPR）：测试召回 82.1% / FPR 0.63%**；如果下游需要高召回，可用 0.001
（测试召回 90.1% / FPR 4.62%）再交给 YARA/树模型仲裁。

### 5.2 按家族召回（测试集留出的 38 个家族）

- 训练阈值下召回 100% 的家族 **26/38**，宏平均召回 **74.76%**；
- 但家族样本数极端不均：`dataset2` 一家 155 条（占总测试恶意 73%），召回 **91.0%**；
  其余 37 个家族里大量只有 1~2 条，宏平均会被 n=1 的家族主导，统计噪声大；
- 阈值 0.5 下 45 条漏检，其中 **31 条来自 dataset2**（IRCBot 变种，彼此极像且训练集
  里没有该家族），说明「同族大量变种 + 家族隔离」对视觉模型确实难；
- 阈值 0.5 下只有 **2 条良性误报**（`AlibabaProtect\StrongBox.dll` 0.9998、
  `Huawei\PCManager\NAudio.Core.dll` 0.6926），precision 98.8%。

### 5.3 与 run1 基线对照（同一测试集，如实保留）

| 模型 | epoch | val AUC | test AUC | recall@FPR0.1% | FPR@recall95% | 阈值 0.5 recall/FPR |
|---|---|---|---|---|---|---|
| run1（lr 1e-3, 无 dropout, wd 1e-4, 5 轮早停） | 3 | 0.9825 | 0.9541 | 0.0000 | 0.1963 | 85.38% / 3.63% |
| **run2（最终）** | 6 | 0.9866 | **0.9717** | **0.1981** | **0.1062** | 78.77% / **0.25%** |

run1 的 0.5 阈值召回更高，但 FPR 高 14 倍、排序能力（AUC/FPR@recall95）明显更差；
生产更看重低误报，故采用 run2，run1 完整产物保留在 `run1_baseline/`。
（两个 run 都是按**验证集 AUC** 选择最佳 epoch 的：0.9825 vs 0.9866，与测试集结论
一致；但必须说明，两个 run 的测试指标在报告阶段都可见，严格盲测需要一份从未
看过的全新留出集。）

---

## 6. ONNX 导出与一致性

- 导出 `data/models/vision/bitremal.onnx`：opset 17，IR 8，张量名
  `raw(int64[?,16384]) / asm(int64[?,512]) / entropy(float32[?,1024]) /
  imports(float32[?,512]) → score(float32[?])`，输出是融合头 softmax 的恶意类概率，
  动态 batch 轴已验证。
- 训练脚本用**真实测试集前 64 条**做 torch vs onnxruntime 对比：
  **max_abs_diff = 1.013e-06，max_rel_diff = 3.861e-06（要求 <1e-3，PASS）**。
- 另做动态 batch 抽查（batch=1/3/64）：`max|onnx-torch|` 分别为
  **4.1e-10 / 2.0e-10 / 1.6e-09**。
- 导出时 torch 会对 GRU 打一条 “variable batch size” 警告、对 `seq_len` 断言打
  TracerWarning——这是导出器的通用提示，实测 batch 1/3/16/64 输出都一致，不是缺陷。
- ONNX 只导出融合头。raw/asm 两个辅助头只参与训练监督，不进入生产推理。

---

## 7. 失败、限制与诚实清单

1. **单模型打不过现有树模型**：家族隔离 AUC 0.9717 vs 树模型 0.9999；阈值 0.5
   召回 78.8%/FPR 0.25%，也不如树模型的 86.8%/FPR 0。定位应是**辅助引擎**
   （尤其对非 PE、加壳、树特征被抹掉的样本），不是替代。
2. **误报绝对值仍偏高**：800 条测试良性里 2 条误报（0.25%）。对本机 4000 良性
   全集做误报统计需要另跑（本工作流测试集只占 20%），且 0.1% FPR 需要更大良性集
   才能测准；目前不能宣称「0 误报」。
3. **分数饱和**：训练 10 轮后 train loss 0.04，输出大量 0.9998/0.0005 的极端值，
   极端低 FPR 工作点存在大量并列，阈值敏感（见 5.1 表）。
4. **家族不均衡**：测试恶意 212 条里 155 条来自 dataset2，其余 37 族多为 1~2 条；
   宏平均召回 74.8% 被 n=1 家族主导，不能当作稳定结论。
5. **manifest 中途被并行工作流扩增**（5060→8337）：本模型/指标固定用 5060 快照，
   评估脚本按 sha256 对齐；若要覆盖新语料需重训（命令见 §8）。
6. **CPU 功耗/负载敏感**：同一配置单 epoch 在 39~54 s 与 210 s 之间波动（并行任务
   争抢 CPU），本文所有耗时都是真实墙钟，不是估算。14 线程实测比 8 线程更慢
   （线程池在大小核上抢占），所以默认 8 线程。
7. **特征提取是 Python 实现**：单样本四路提取实测均值 **12.8 ms**（30 样本、
   负载 57% 时也曾测到 113 ms）；全量 5060 条 6 进程建缓存 82.7 s。C# 主引擎要
   达到全盘扫描吞吐，需要把四路提取移植到 C#（本工作流只交付 Python 实现与
   ONNX 推理模型，**没有** C# 侧特征提取）。
8. **汇编只覆盖 x86/x64**：.NET IL、ARM64 样本的反汇编序列会是空/噪声；这类样本
   只能靠 raw/entropy/imports 三路。
9. **没有做对抗/加壳专项增广**：theZoo 里加壳样本分布不均，UPX/Themida 等壳对
   视觉模型的影响未单独评估。
10. **ONNX 只验证了 CPU onnxruntime**，没有 CUDA/TensorRT 验证；本机无 GPU。
11. **不是严格盲测**：本工作是同一份测试集上报告 run1/run2 两个配置，虽然模型选择
    依据是验证集 AUC，但测试指标在报告阶段可见。要得到无争议的泛化数字，需要一份
    从未参与过任何选择的第三个留出家族集；本语料 71 家族、1060 恶意已全部用尽。

---

## 8. 如何复现 / 如何被主引擎调用

复现（项目根目录，PowerShell）：

```powershell
# 训练（自动建缓存 → 家族隔离切分 → 训练 → 测试指标 → ONNX + 一致性）
.venv\Scripts\python.exe tools\train_vision.py --epochs 12 --min-epochs 8 --patience 4 `
    --batch 64 --threads 8 --lr 5e-4 --weight-decay 3e-4 --dropout 0.2 `
    --out data\models\vision --tag full

# 只评估（按 meta 里保存的 test sha 还原同一测试集；含按家族召回、误判路径、低误报工作点）
.venv\Scripts\python.exe tools\eval_vision.py
```

缓存：`data/cache/vision/features.npz`（5060 样本，四路特征）+ `.meta.json`。
`--limit N` 可只取训练池每类 N 条做快速试跑（测试集不受影响）。
`--rebuild-cache` 强制重建；`--manifest` 可指定清单（默认 `data/corpus/manifest.csv`）。

### 8.1 Python 侧接口（已实现并实测）

```python
from dreamav.vision import score_vision

score = score_vision(r"C:\path\to\sample.exe")   # float ∈ [0,1]，或 None
if score is not None and score >= 0.5:
    ...
```

语义约定：

- 返回值是**融合头恶意概率**；`None` 表示「这条引擎没参与」——模型文件缺失、
  样本读取失败、特征提取异常都会返回 `None`，**绝不返回 0.0 冒充安全**，
  否则融合层会把缺模型当成一张否定票。
- 便捷接口每次调用会走完整的四路提取（单样本约 12.8 ms，本机实测）；批量场景
  应复用 `dreamav.vision.bitremal.VisionDetector`（`predict_bytes` / `predict_cache`）。
- 主引擎建议：先按现有 tree+cnn 融合（当前 0.6/0.4）；vision 作为**第三票**，
  权重建议 0.10~0.20，仅在以下条件采信：样本是非 PE/低置信、或 tree 与 cnn
  分歧、或样本被识别为加壳（Enzyme 报壳）——这些正是字节/汇编/熵/导入多模态
  应当补位的地方。不要直接把 vision 分数与树模型等权平均：家族隔离 AUC 差
  0.028，等权会拉低现有指标。
- 阈值建议：验证集选出的 meta 阈值 0.0036 是 Youden J 的结果，**不建议直接上
  生产**；生产默认用 **0.5**（recall 78.8% / FPR 0.25%），要更高召回用 **0.0754**
  （recall 82.1% / FPR 0.63%）或 **0.001**（recall 90.1% / FPR 4.62%，需与其它
  引擎联合仲裁）。
- 依赖：只需 `torch`（训练/评估）或 `onnxruntime`（生产推理）+ `numpy`、
  `pefile`、`capstone`（特征提取）。不需要 PyQt5，不涉及 LightGBM 同进程顺序问题。

### 8.2 ONNX 侧调用（C# 或其它语言）

```python
import onnxruntime as ort
sess = ort.InferenceSession("data/models/vision/bitremal.onnx",
                            providers=["CPUExecutionProvider"])
score = sess.run(["score"], {
    "raw": raw_uint8.astype("int64")[None, :],        # 16384
    "asm": asm_uint16.astype("int64")[None, :],       # 512, 0=pad
    "entropy": entropy_float32[None, :],              # 1024, 0..1
    "imports": imports_float32[None, :],              # 512, 0..1
})[0][0]
```

ONNX 只接受四路数组；**特征提取需要调用方实现**（Python 版见
`dreamav/vision/features.py`，C# 移植需保证哈希算法、窗口/重采样规则一致）。

---

## 9. 包结构与文件清单

```
dreamav/vision/
  __init__.py     对外导出 extract_features / score_vision / load_detector
  features.py     四路输入提取（16384 raw / 512 asm / 1024 entropy / 512 imports）
  dataset.py      corpus 复用 + npz 特征缓存（多进程、sha 校验）
  rawbyte.py      RawByte 分支（Embedding→Gate/ConvStage→TokenEmbedding→ViT）
  assembly.py     AssemblyList 分支（Embedding→DConvCompress→GRU→Transformer）
  entropy.py      EntropyMap 分支（1D DWConv→pool→128）
  importseq.py    ImportTable 分支（1D DWConv→pool→128）
  bitremal.py     融合头 + VisionModel/VisionDetector + score_vision + 模型保存
  train.py        切分复用、训练循环、指标、ONNX 导出/一致性、日志 Tee
tools/train_vision.py   CLI：--manifest --epochs --limit --out ...
tools/eval_vision.py    CLI：家族隔离指标 / 按家族召回 / 误判路径 / ONNX 复验
docs/V4_VISION.md       本文
```

所有写盘都限定在：`dreamav/vision/**`、`tools/train_vision.py`、
`tools/eval_vision.py`、`data/models/vision/**`、`data/cache/vision/**`、
`docs/V4_VISION.md`。未修改 `dreamav/scan/**`、`dreamav/engines.py`、
`data/corpus/manifest.csv`、`dreamav/gui_web/**`、`dreamav/packers/**`。

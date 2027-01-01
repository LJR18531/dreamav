# DreamAV V5：视觉分支深度优化（Bitremal V5，默认开启）

> **本文所有数字都来自本机真实运行**（Windows 11 / Intel Core Ultra 5 125H / 18 逻辑核 /
> torch 2.15.0+cpu / onnxruntime 1.32.0 / capstone 5.0.7）。测量文件集固定为
> **240 个真实 PE（160 个良性系统文件 + 80 个恶意样本）**，清单冻结在
> `data/cache/vision/bench_files.json`；V4/V5 的对照用**同一进程内逐文件交替**的配对测量
> （`data/cache/vision/bench_compare_v4_vs_v5.json`），以抵消机器负载漂移。
> 训练、评估、ONNX 校验全部有落盘产物可复查（见 §10）。

## 0. 一句话结论

| 硬指标 | V4（优化前） | V5（优化后） | 变化 |
|---|---|---|---|
| **单文件端到端（含特征提取+推理）** | **16.99 / 11.60 / 46.54 ms**（均值/p50/p95） | **8.56 / 7.47 / 16.73 ms** | **均值 2.0×、p95 2.8×** |
| **参数量** | 2,751,042 | **628,450** | **−77.2%**（对标 Axon v3 的 696K） |
| **家族隔离 AUC（n=1012）** | 0.9717 | **0.9760** | **+0.0043（不降反升）** |
| recall @ FPR≤0.1% | 0.1981 | **0.2453** | +0.0472 |
| FPR @ recall≥95% | 0.1062 | **0.0400** | −0.0662 |
| ONNX vs torch max_abs_diff | 1.013e-06 | **3.964e-06**（全 1012 条测试样本） | 均 < 1e-3，PASS |
| 模型体积（pt / onnx） | 10.67 MB / 11.2 MB | **2.73 MB / 2.68 MB** | −75% / −76% |
| 特征缓存构建（5060 样本 6 进程） | 82.7 s | **12.8 s** | 6.5× |

**结论：V5 满足全部硬指标。** 端到端 p95 16.7 ms（目标 <60 ms，理想 <30 ms），参数量
628K（目标 ~700K 量级），AUC 0.9760 > 0.95 且高于 V4。唯一需要说明的取舍是
**阈值 0.5 下的召回从 78.8% 降到 45.3%**（排序能力与低误报指标都更好，见 §6.4），
生产建议用验证集选出的工作点而不是硬编码 0.5。

---

## 1. 测量方法与复现命令

### 1.1 文件集（≥200 个真实文件，冻结）

`dreamav.vision.bench select` 从当前 manifest 里确定性地抽 160 个良性系统 PE + 80 个恶意
PE（恶意样本从 zip 内存解密读取，不落盘），全部是有效 PE（vision 的默认 `mode=pe` 才会跑）。
文件大小：p50 0.09 MB、p95 3.04 MB、max 26.2 MB（大文件是延迟尾部的主要来源）。

### 1.2 口径

- `extract`：四路特征提取（输入是已读入内存的字节）；
- `torch` / `onnx`：四路数组 → 恶意概率，单样本 batch=1；
- `e2e`：字节 → 概率（extract + forward），即主引擎为 vision 额外付的延迟；
- 不计文件读取与 SHA256（主引擎在 vision 之前已经做过）；
- V4 旧模型加载时自动走 `legacy` 特征（1024 维熵图 / 前 1MB），保证对照的就是 V4 的真实路径。

### 1.3 命令

```powershell
# 冻结文件集（只跑一次）
.venv\Scripts\python.exe -m dreamav.vision.bench select

# V4 vs V5 配对基准（本文主表来源；同进程逐条交替，V4/V5 各 240 次）
.venv\Scripts\python.exe -m dreamav.vision.bench compare --tag v4_vs_v5

# 单模型基准（含 torch/ONNX 线程数扫描；V4 用 *_v4 路径）
.venv\Scripts\python.exe -m dreamav.vision.bench run --tag v5_clean
.venv\Scripts\python.exe -m dreamav.vision.bench run --tag v4_clean `
    --model data/models/vision/bitremal_v4.pt `
    --meta data/models/vision/bitremal_v4.meta.json `
    --onnx data/models/vision/bitremal_v4.onnx
```

### 1.4 负载说明（重要，如实记录）

本机是共享机器（同时有其它 DeepSeek 工作流/IDE 在跑），同一配置在不同时刻能差 2~3 倍。
证据：同为 V5 特征提取，19:05 的空闲窗口是 mean 5.01 / p95 12.82 ms，19:16 负载约 25%
时是 mean 13.25 / p95 34.61 ms。所以**优化前/后的主表用配对测量**（同一秒内交替跑 V4/V5），
单模型基准只用于线程数扫描与交叉验证。

> **关于任务书里的「295~657 ms/文件」**：本次从头复测**没有复现**这个量级。
> 同一台机器、同一份 V4 权重与代码，在 19:03 的负载下实测是
> 特征提取 mean 25.2 ms（p95 85.6 / max 347.8）+ torch 前向 mean 16.7 ms（p95 21.1），
> 端到端 torch mean 50.8 ms、ORT mean 21.7 ms；配对测量里 V4 端到端 ORT 是 17.0 ms。
> 295~657 ms 更可能来自「当时机器负载很高 + torch 单线程」的组合（本次也观察到
> 单样本提取 max 348 ms 的尖峰）。**本文不拿这个旧数字当优化前的基线**，而是用同一批
> 文件、同一进程、相邻时间重新测得的 V4 配对数字，避免自欺。

---

## 2. 优化前后对照表（配对测量，同一进程逐文件交替）

来源：`data/cache/vision/bench_compare_v4_vs_v5.json`（2026-11-14 19:20，n=240）。

| 指标（ms，batch=1） | V4 | V5 | 加速 |
|---|---|---|---|
| 特征提取 mean / p50 / p95 | 12.64 / 6.13 / 42.30 | **5.84 / 4.82 / 14.63** | **2.16× / 2.89×**（p95） |
| torch 前向（threads=1）mean / p50 / p95 | 12.84 / 12.07 / 17.75 | 9.88 / 9.38 / 14.32 | 1.30× |
| **ONNX 前向（intra=1）mean / p50 / p95** | 4.35 / 3.98 / 6.54 | **2.43 / 2.07 / 4.33** | **1.79×** |
| **端到端（ONNX）mean / p50 / p95 / max** | **16.99 / 11.60 / 46.54 / 51.02** | **8.56 / 7.47 / 16.73 / 26.06** | **1.98× / 2.78×（p95）** |

单模型重复测量（`bench_v5_clean.json` / `bench_v4_clean.json`，与配对测量同一天相邻时段）：

| 指标（ms） | V4 clean | V5 clean |
|---|---|---|
| 特征提取 mean / p50 / p95 / max | 15.50 / 7.09 / 55.51 / 88.50 | 7.39 / 5.63 / 18.06 / 74.57 |
| torch 前向 threads=1/2/4（mean） | 19.60 / 13.46 / 11.81 | 9.14 / 9.53 / 11.27 |
| ONNX 前向 intra=1/2/4（mean） | 4.92 / 4.26 / 3.63 | 2.37 / 2.46 / 1.98 |
| ONNX 前向 intra=1/2/4（p95） | 5.99 / 5.56 / 4.79 | 4.11 / 3.58 / 3.13 |
| 端到端 ONNX intra=1（mean / p95） | 19.90 / 57.76 | **8.80 / 18.04** |
| 端到端 torch threads=1（mean / p95） | 34.63 / 71.92 | 16.88 / 26.22 |

**线程数结论（测了 N=1/2/4，采用 N=1）**：ONNX Runtime 的 intra_op 1/2/4 线程差异在噪声内
（V5 clean：2.37 / 2.46 / 1.98 ms，p95 4.11 / 3.58 / 3.13 ms；V4 反而 4 线程略快）。
选择 **N=1**：小模型单线程已经够快，且不给同进程的树模型/CNN/YARA 线程池添乱；
可用环境变量 `DREAMAV_VISION_ORT_THREADS` 覆盖。
torch 前向在 threads=2/4 下**没有稳定收益**（V5 9.14→9.53→11.27），所以**没有**在推理时
临时改 `torch.set_num_threads`——主引擎全局设置保持 MalConv 的 1 线程，避免影响其它引擎。

---

## 3. 优化项：哪些做了、哪些没做（全部有测量依据）

| 允许的手段 | 采用 | 实测依据 |
|---|---|---|
| **ONNX Runtime 推理** | ✅ 默认 | ORT 2.43 ms vs torch 9.88 ms（V5，batch=1），且 ORT 尾部更稳定（p95 4.33 vs 14.32）。ONNX 不可用时自动回退 torch |
| **限制反汇编规模**（只切 64KB/节） | ✅ | capstone 从 mean 8.79 / p95 31.31 / **max 231.87 ms** 降到 mean 2.51 / p95 7.86 ms。旧实现按整节大小做 `bytes` 切片，26MB 文件上光拷贝就上百毫秒 |
| **熵图降采样** | ✅（并加尾部窗口） | 熵计算 mean 12.30 → **1.73 ms**（1MB/1024 维 → 256KB/512 维 + 一次 bincount 的向量化公式）。见 §4.2 的 head+tail 说明 |
| **模型减宽减层** | ✅ | 参数量 2.75M → 628K；ORT 前向 4.35 → 2.43 ms |
| **消除重复 PE 解析** | ✅ 接口就绪 | `extract_features(data, pe=..., factors=..., imports=...)`。实测 V5 提取 7.39 → 6.79 ms（`reuse(pe+imports)`，省 **0.60 ms**）；V4 省 0.75 ms。收益不大，但主引擎接线后可白拿，见 §8 |
| **图像缩小到 8×64×64** | ❌ 未采用 | 算术不成立：16384 字节 × 8 维嵌入 = **8×128×128**；8×64×64 只有 1/4 像素，强行 reshape 会把 3/4 字节窗口丢掉或把嵌入压到 2 维。实测 ORT 前向已经只有 2.4 ms，不是瓶颈，保留 128×128 空间分辨率换 AUC 更划算。仍按任务书把通道压到 12/16/24/32 |
| **指令 ID 换成 n-gram/字节直方图** | ❌ 未采用 | 64KB 上限后 capstone mean 已降到 2.51 ms，不再是瓶颈；换近似特征会丢掉 `mnemonic|操作数形态` 语义，不划算 |
| **推理时临时提高 torch 线程** | ❌ 未采用 | 见 §2：threads=2/4 无稳定收益，且 `torch.set_num_threads` 是全局状态，会干扰主引擎 CNN |

---

## 4. 特征提取改动（`dreamav/vision/features.py`）

特征版本升到 **`dreamav-vision-v2`**；**V4 旧模型通过 `legacy=True` 完整兼容**
（熵图切回 1MB/1024 维），回退不需要改代码。

### 4.1 四路输入（V5）

1. **raw**（16384，uint8）：入口点优先的 16384 字节窗口，不变。
2. **asm**（512，uint16）：capstone 反汇编可执行节，最多 512 条指令；**每个节只把前 64KB
   交给反汇编器**（`ASM_MAX_SECTION_BYTES`）。遇到非法指令停止该节（不启用 `skipdata`：
   跳过数据字节会产出伪指令 token，改变 V4 语义且没有实测收益）。
3. **entropy**（512，float16）：**头 192KB + 尾 64KB** 共 256KB 上做 256 字节窗香农熵，
   `np.interp` 重采样到 512 维，除以 8 归一化。
4. **imports**（512，float32）：DLL 名 + `dll!func` 稳定哈希落桶，log1p 归一化，**哈希结果
   按字符串缓存**（同名 API 跨样本大量重复）。

> **为什么要头+尾而不是只算前 256KB**：PE 的 overlay（加壳/追加载荷）在文件尾部，
> 只算头部会把最有信息量的尾部熵完全丢掉。成本与 256KB 纯头部相同（1.73 ms），
> 所以采用 head 192KB + tail 64KB。这是对任务书建议的一处**有意偏离**，已如实标注。

### 4.2 分项耗时（240 条真实 PE）

| 分项 | V4（旧实现） | V5（新实现） | 说明 |
|---|---|---|---|
| pefile（fast_load） | 0.47 ms (p95 0.86) | 0.47 ms（可被 `pe=` 省掉） | 本来就不贵 |
| capstone | **8.79 ms**（p95 31.31 / max 231.87） | **2.51 ms**（p95 7.86） | 64KB 切片上限 |
| 熵图 | **12.30 ms**（p95 48.55） | **1.73 ms**（p95 3.81） | 256KB/512 + bincount 公式 |
| 导入表 | 0.53 ms（p95 1.68） | 0.28 ms（p95 0.94） | 字符串哈希缓存 |
| **四路合计** | **22.18 ms**（p50 7.90 / p95 69.89 / max 276.98） | **5.01 ms**（p50 3.88 / p95 12.82 / max 16.22） | 上一行为 19:05 空闲窗口的同一脚本；配对表见 §2 |

### 4.3 V4 兼容性验证

对 24 条随机样本用 `extract_features(data, legacy=True)` 与 V4 特征缓存逐元素对比：

- raw：max diff **0**；asm：max diff **0**；
- entropy / imports：max diff 2.44e-04 / 2.40e-04 —— **来自缓存以 float16 存储的量化误差**，
  不是算法差异；
- 用 V4 ONNX（ORT）对同一批样本打分 vs 老缓存 torch 批量打分：max|diff| = **4.77e-07**。

### 4.4 缓存重建

`data/cache/vision/features.npz`（v2，5060 样本，43.6 MB）用 6 进程 **12.8 s** 建完，
0 条失败（V4 是 82.7 s）。样本与切分沿用训练时的 5060 条快照
（`data/cache/vision/manifest_v4_snapshot.csv`，即当前 8373 条 manifest 的前 5060 行，
顺序与缓存逐行一致），这样 AUC 与 V4 的 0.9717 **严格可比**。

---

## 5. 模型结构与参数量（`dreamav/vision/*.py`）

```
16384 字节 ──Embedding(256,8)──> 8×128×128 ──CNN(12/16/24/32)──> 4×4×32 ──ViT 1 层 96──> 128
512 条指令 id ──Embedding(2048,96)──> DConvCompress(stride16→32步) ──GRU 64──> TF 1 层 64──> 128
512 维熵曲线 ──1D DWConv(1→32→64)──> pool ──> 128
512 维导入表 ──1D DWConv(1→32→64)──> pool ──> 128
                                        │
        concat(512) ──Conv1d 分词(8 token)──> Linear(128) ──> Transformer 1 层/4 头 MLP×2 ──> 2 类
```

| 分支 | V4 参数 | V5 参数 | 变化 |
|---|---|---|---|
| raw（CNN+ViT+embedding） | 548,542 | **158,654** | −71% |
| assembly（Emb+GRU+TF） | 485,634 | **288,994** | −40% |
| entropy | 25,600 | **10,816** | −58% |
| imports | 25,728 | **10,880** | −58% |
| fusion（含融合头） | 1,665,538 | **159,106** | −90% |
| **合计** | **2,751,042** | **628,450** | **−77.2%** |

V5 的关键压缩：融合头 256 维 2 层 → 128 维 1 层、MLP 4×→2×（−1.5M）；
raw ViT 128 维 2 层 → 96 维 1 层（−390K）；asm Emb/GRU/TF 128/96/96 → 96/64/64（−197K）。
`entropy/imports` 的输出维度保持 128，四路 concat 仍是 512，融合接口不变。
**与 Axon v3（696K 可训练参数）同一量级**；我们没有复刻它的 MHDSRA 注意力，
而是沿用 Bitremal 的融合头 + 四分支结构，只做宽度/深度/输入成本优化。

配置写在 checkpoint 的 `cfg` 里（`bitremal.meta.json` 的 `model_cfg` 也有），
`mlp_ratio` 只在显式完整配置里出现，缺省按 V4 的 4.0 取，**V4 旧 checkpoint 可原样加载**
（已实测：2,751,042 参数、前向正常、ONNX 打分与旧缓存一致性 4.77e-07）。

---

## 6. 训练与家族隔离指标

### 6.1 训练配置

```text
manifest = data/cache/vision/manifest_v4_snapshot.csv（5060 条，与 V4 同一快照）
split    = 家族隔离，seed=20261114, test_ratio=0.2
           fit 3441（恶意 721 / 27 家族）, val 607（恶意 127）, test 1012（恶意 212 / 良性 800 / 38 留出家族）
model    = V5（628,450 参数，raw 8×128×128，asm seq=512，entropy=512，imports=512）
train    = batch 64, threads 8, AdamW lr 1e-3, wd 3e-4, dropout 0.15, cosine, grad_clip 5.0
loss     = CE(fusion) + 0.3 × [CE(raw) + CE(asm)]
early stop = 验证 AUC 连 4 轮不升；最多 20 epoch
```

**实测 9 个 epoch 后早停（5.4 分钟，36 s/epoch）**，最佳 epoch 5（val AUC 0.9901），
回滚到该轮；阈值用验证集 Youden J 选（**0.00242**，不用测试集调）。

| epoch | train_loss | val_loss | val_AUC | 耗时 |
|---|---|---|---|---|
| 1 | 0.3925 | 0.1807 | 0.9829 | 36.5 s |
| 2 | 0.1363 | 0.1123 | 0.9894 | 28.2 s |
| 3 | 0.0837 | 0.1007 | 0.9864 | 30.7 s |
| 4 | 0.0689 | 0.1223 | 0.9874 | 29.5 s |
| **5** | **0.0756** | **0.1491** | **0.9901** | 36.3 s |
| 6 | 0.0628 | 0.1619 | 0.9868 | 38.5 s |
| 7 | 0.0496 | 0.1226 | 0.9893 | 39.7 s |
| 8 | 0.0298 | 0.1567 | 0.9870 | 37.1 s |
| 9 | 0.0247 | 0.1463 | 0.9883 | 50.0 s |

### 6.2 家族隔离测试集指标（n=1012：恶意 212 / 良性 800 / 38 个留出家族）

| 指标 | V4（docs/V4_VISION.md） | **V5** | 变化 |
|---|---|---|---|
| **AUC** | 0.9717 | **0.9760** | **+0.0043** |
| recall @ FPR≤0.1% | 0.1981 | **0.2453** | +0.0472 |
| FPR @ recall≥95% | 0.1062 | **0.0400** | −0.0662 |
| 阈值 0.5：TP/FP/FN/TN | 167/2/45/798 | 96/4/116/796 | — |
| 阈值 0.5：recall / FPR / precision | 78.77% / 0.25% / 98.82% | **45.28% / 0.50% / 96.00%** | **召回下降（见 6.4）** |
| 验证集阈值（0.00242）：TP/FP/FN/TN | 186/20/26/780 | 188/17/24/783 | — |
| 验证集阈值：recall / FPR / precision | 87.74% / 2.50% / 90.29% | **88.68% / 2.13% / 91.71%** | 略好 |

> FPR=0.1% 的粒度限制同 V4：测试良性只有 800 条，0.1% 对应 0.8 个误报，实际最小非零
> FPR 是 1/800 = 0.125%。`recall@FPR≤0.1%` 的真实含义是「**零误报时能抓到多少恶意**」，
> V5 为 24.53%（52/212），V4 为 19.81%（42/212）。

### 6.3 低误报工作点（阈值只在验证集上按目标 FPR 选，再原样用到测试集）

来源：`tools/eval_vision.py`，验证集 607 条（良性 480，FPR 粒度 0.21%）。

| 目标 FPR | 阈值 | 验证 FPR / recall | 测试 recall / FPR | 测试 TP/FP |
|---|---|---|---|---|
| ≤0.1% | 0.9988 | 0.00% / 50.39% | 12.26% / 0.00% | 26 / 0 |
| ≤0.5% | 0.9906 | 0.42% / 80.31% | 37.74% / 0.125% | 80 / 1 |
| ≤1% | 0.0443 | 0.83% / 92.13% | **72.17% / 0.63%** | 153 / 5 |
| ≤2% | 0.0050 | 1.87% / 96.06% | **82.55% / 1.12%** | 175 / 9 |
| ≤5% | 0.0015 | 5.00% / 97.64% | 95.75% / 4.37% | 203 / 35 |

工程建议：**≤1% FPR 档（thr≈0.0443，测试 72.2% / 0.63%）** 或 **≤2% 档
（thr≈0.0050，测试 82.6% / 1.12%）**，按下游对误报的容忍度选；不要直接用 0.5。

### 6.4 关于「阈值 0.5 召回下降」的诚实说明

V5 的**排序能力全面更好**（AUC、recall@低 FPR、FPR@高召回都优于 V4），但阈值 0.5 下的
召回只有 45.3%（V4 78.8%）。原因是早停选的是**验证集 AUC 最高**的 epoch 5，此时分数还没
饱和到 0/1（train_loss 0.076），0.5 这个固定阈值对 V5 偏保守；验证集 Youden 阈值只有
0.00242，说明分数分布整体更靠 0。我们没有为了好看去改阈值选择规则，也没有用测试集
挑 epoch。**引擎是加权融合（vision 只是第三票），实际起作用的是排序与工作点，不是 0.5。**
如果下游确实要 0.5 语义，建议把 vision 分数做一次只在验证集上拟合的校准（Platt/等距，
不属于本次交付范围）。

### 6.5 按家族召回

- 测试集 38 个留出家族，验证阈值下召回 100% 的 **28 个**（V4: 26 个），宏平均 **78.32%**（V4: 74.76%）；
- `dataset2` 一家 155 条（占测试恶意 73%），召回 **90.3%**（V4: 91.0%）；
- 其余 37 个家族多数只有 1~2 条，宏平均被 n=1 家族主导，统计噪声大（与 V4 相同的限制）。

---

## 7. ONNX 导出与一致性

- 产物：`data/models/vision/bitremal.onnx`，opset 17，**2.68 MB**（V4 11.2 MB）；
  输入 `raw(int64[?,16384]) / asm(int64[?,512]) / entropy(float32[?,512]) /
  imports(float32[?,512])`，输出 `score(float32[?])` = 融合头 softmax 恶意概率，动态 batch。
  导出维度从 `feature_spec` 读取，V4 旧模型也能正确导出（1024 维）。
- **一致性（全部 1012 条测试样本，不是抽样 64 条）**：
  `max_abs_diff = 3.964e-06`、`max_rel_diff = 2.605e-05`（要求 <1e-3，**PASS**）。
- 推理封装：`VisionDetector` 默认优先 ONNX Runtime，**创建/推理失败自动回退 torch**；
  `detector.backend` 可查当前后端；`DREAMAV_VISION_ORT_THREADS` 控制 intra_op 线程数（默认 1）。
- ORT 单样本耗时：配对测量 mean 2.43 / p50 2.07 / p95 4.33 ms；训练脚本内实测
  （进程里 torch 占 8 线程、机器有负载）mean 4.03 / p95 5.06 ms，评估脚本内
  （`eval_report.json` 的 `onnx_latency`）mean 3.08 / p50 2.76 / p95 4.57 ms
  —— 三个数字都是真机实测，差异来自负载与进程线程状态，报告里不合并成一个数。

---

## 8. 主引擎接线建议（API 形态）与整机扫描影响

### 8.1 接线（**不需要**改 vision 之外的任何文件即可工作）

当前 `dreamav/scan/engine.py` 的调用 `self.vision.predict_bytes(data)` **已经兼容 V5**，
直接把默认模型换成 V5 即可，单文件代价 ≈ 8.6 ms（§2）。若想再省 ~0.6 ms，按下面接线：

```python
# dreamav/scan/engine.py（接线方的工作，本次未改动 scan/**）
# 现有：feature_vec, factors, ok = self.extractor.extract(data) 之类
vision_score = float(self.vision.predict_bytes(
    data,
    pe=parsed_pe,            # PEFeatureExtractor 已经解析过的 pefile.PE（需要它把对象留下来）
    factors=factors,         # 可选：复用 valid_pe / is_pe64 提示
    imports=import_table,    # 可选：parse_import_table 的结果（主引擎算过就传，别丢）
))
```

对应的 vision 侧 API（已实现并测试）：

```python
from dreamav.vision.features import extract_features, feature_spec
feats = extract_features(data, pe=None, factors=None, imports=None, legacy=False)
#   pe      : 已解析的 pefile.PE（fast_load=True 即可），省一次 pefile 解析
#   factors : PEFeatureExtractor.extract(data).factors，只读 valid_pe / is_pe64
#   imports : parse_import_table(data, pe) 的结果，省一次导入表解析
#   legacy  : True 时按 V4 特征提取（只给 bitremal_v4.pt 回退用）

from dreamav.vision import load_detector
det = load_detector()                      # 自动加载 bitremal.pt + bitremal.onnx
det.predict_bytes(data, pe=..., factors=..., imports=...)  # float
det.backend                                # "onnx" | "torch"
```

要拿到 `parsed_pe`，需要 `PEFeatureExtractor` 在内部把 `pefile.PE(data=..., fast_load=True)`
的对象暴露出来（例如 `ExtractResult.pe` 或 `extractor.last_pe`）。**这是唯一需要接线方
配合的改动**；不接也能跑，只是每次多付 ~0.5 ms 的 pefile 解析。

### 8.2 配置建议（`dreamav/config.py` 不在本次写盘范围，由接线方改）

```python
"vision": {"enabled": True, "mode": "pe", "model": "vision/bitremal.pt", ...},
"fusion": {
    # 当前默认 0.0（关闭）。V5 实测端到端 ~8.6ms，建议默认 0.15~0.25。
    # 参考：V4 文档说「深度扫描 deep_weight=0.25 等效 vision 约 20%」。
    "vision_weight": 0.20,
}
```

**注意**：`ScanEngine._load_vision()` 现在调用的是无参 `load_detector()`，并不读
`config.vision.model`。若要让 `vision.model` 配置真正生效（例如回退 V4），接线处需要改成
`load_detector(self.config.vision_model_path, self.config.vision_meta_path)`。

### 8.3 对整机扫描速度的影响（真实扫描引擎实测）

用 `ScanEngine.scan_bytes` 扫 158 个良性系统 PE（关掉磁盘判定缓存，避免三个引擎互相命中；
三种配置逐文件交替），结果见 `data/cache/vision/scan_bench.json`：

| 配置 | mean | p50 | p95 | max |
|---|---|---|---|---|
| vision 关闭（当前默认） | 98.31 | 31.13 | 262.14 | 2841.76 |
| vision=V4（weight 0.2） | 124.72 | 47.58 | 324.83 | 3000.36 |
| **vision=V5（weight 0.2）** | **108.15** | **43.78** | **277.92** | **2900.82** |

- vision 的**配对额外耗时**（同一文件三种配置交替的差值）：V4 **mean 26.41 / p50 15.94 /
  p95 77.48 ms**；V5 **mean 9.84 / p50 9.42 / p95 28.87 ms**（约为 V4 的 37%）；
- 相对**本次实测的扫描基线 98.31 ms/文件**：V5 默认开启 **+10.0%**；若按任务书引用的
  ~143 ms/文件基线折算，则约 **+6.9%** —— 两种口径都远低于「不超过 30%」的红线；
- 扫描尾部（p95 262→278 ms）主要来自大文件的其它引擎，vision 只占 p95 的 ~29 ms；
- 分数侧：在 158 个良性系统 PE 上，V4 把融合分相对「vision 关闭」最多改变 0.1375，
  V5 只改变 0.0545（更保守，不易把良性顶到判定阈值）；

### 8.4 回退到 V4（已实测可复现）

```powershell
# 只评估 V4：用 v4 特征缓存目录 + v4 模型（实测复现 V4 文档指标 AUC 0.9717）
.venv\Scripts\python.exe tools\eval_vision.py `
    --manifest data/cache/vision/manifest_v4_snapshot.csv `
    --cache-dir data/cache/vision/v4 `
    --model data/models/vision/bitremal_v4.pt `
    --meta data/models/vision/bitremal_v4.meta.json `
    --onnx data/models/vision/bitremal_v4.onnx `
    --out data/cache/vision/v4/eval_report.json
```

回退验证结果：AUC **0.9717**、阈值 0.5 混淆矩阵 TP167/FP2/FN45/TN798（recall 78.77% /
FPR 0.25%）——与 `docs/V4_VISION.md` 完全一致；V4 ONNX 在全部 1012 条测试样本上
max_abs_diff **4.65e-06**（PASS）。生产回退只需把 `vision.model` 指向
`vision/bitremal_v4.pt`（需要 §8.2 的接线改动），或把 4 个 v4 文件复制回
`bitremal.pt/.meta.json/.onnx` + `data/cache/vision/features.npz`（v4 目录里那份）；
`VisionDetector` 会按 meta 的 `feature_spec.entropy_dim==1024` 自动切回 legacy 特征提取。

---

## 9. 失败、限制与诚实清单

1. **任务书里的 295~657 ms 没有复现**。同机、同权重复测 V4 端到端是 ORT 17.0 ms /
   torch 34.6 ms（配对/单模型），历史数字更可能来自高负载 + torch 单线程。本文所有对照
   都用重新实测的数字；旧数字仅作背景记录（§1.4）。
2. **阈值 0.5 召回退化**：45.3% vs V4 78.8%，原因与建议见 §6.4；排序指标全面更好。
3. **熵图不是「只算前 256KB」**：采用头 192KB + 尾 64KB，保留 overlay 信号；成本相同。
4. **图像没有缩到 8×64×64**：输入算术上不成立（16384×8 维 = 8×128×128），且 ORT 前向
   已经只有 2.4 ms，不是瓶颈；保留空间分辨率换 AUC（实测 AUC 反而更高）。通道已按建议
   压到 12/16/24/32。
5. **AUC 提升不是盲测**：测试集与 V4 文档里报告过的是同一个（n=1012、同 38 个留出家族），
   V5 的模型选择只用了验证集 AUC；但严格盲测需要一份从未参与任何选择的第三个留出家族集，
   本语料（71 家族 / 1060 恶意）已经用尽。
6. **语料是 5060 条快照**：当前 manifest 已被并行工作流扩增到 8373 条，V5 仍用训练快照
   以保证与 V4 严格可比；在 8373 条上重训是另一件事（重跑 `tools/train_vision.py` 即可，
   特征缓存约 20 s）。
7. **扫描影响只在良性系统 PE 上测**（恶意样本会触发 Enzyme 拆解等长尾路径，视觉开销本身
   与样本内容无关）；且关掉了磁盘判定缓存，绝对值比带缓存的生产扫描更保守。
8. **ONNX 只验证 CPU onnxruntime**，未验证 CUDA/TensorRT（本机无 GPU）；C# 侧特征提取
   仍需按 `feature_spec`（v2）移植，本次只交付 Python 提取 + ONNX 模型。
9. **torch 线程数测量噪声大**（threads=2 曾出现 3.4 s 的线程池异常尖峰），所以默认选
   ORT 单线程；这也是对「默认开启」最稳的选择。
10. **旧模型仍可用**：`bitremal_v4.pt / .meta.json / .onnx` + `features_v4.npz` 都保留；
    `VisionDetector.load()` 会根据 meta 的 `feature_spec.entropy_dim==1024` 自动切到
    V4 特征提取，无需改代码。

---

## 10. 产物与复现

| 产物 | 路径 |
|---|---|
| V5 模型权重（628,450 参数） | `data/models/vision/bitremal.pt` |
| V5 元数据（阈值/切分/历史/ONNX 延迟） | `data/models/vision/bitremal.meta.json` |
| V5 ONNX（2.68 MB，动态 batch） | `data/models/vision/bitremal.onnx` |
| V5 训练历史 / 切分 | `data/models/vision/train_history.json` / `split.json` |
| V5 评估报告（全测试集 ONNX 一致性、按家族、工作点） | `data/models/vision/eval_report.json` |
| V5 特征缓存（5060 样本，v2） | `data/cache/vision/features.npz` + `.meta.json` |
| 训练 / 评估日志 | `data/cache/vision/v5_train.log` / `v5_eval.log` |
| 配对延迟基准 | `data/cache/vision/bench_compare_v4_vs_v5.json` |
| 单模型基准（线程扫描） | `data/cache/vision/bench_v5_clean.json` / `bench_v4_clean.json` |
| 旧基线（V4，可回退） | `data/models/vision/bitremal_v4.pt` / `.meta.json` / `.onnx` |
| 旧特征缓存（V4，可回退） | `data/cache/vision/v4/features.npz` / `.meta.json` |
| 旧模型 V4 复评产物 | `data/cache/vision/v4/eval_report.json` / `eval.log` |
| 5060 条样本快照 | `data/cache/vision/manifest_v4_snapshot.csv` |
| 扫描引擎三态对照 | `data/cache/vision/scan_bench.json` |

复现命令：

```powershell
# 训练（自动复用 5060 条 v2 特征缓存 → 家族隔离切分 → 训练 → 测试指标 → ONNX + 一致性 + 延迟）
.venv\Scripts\python.exe tools\train_vision.py `
    --manifest data/cache/vision/manifest_v4_snapshot.csv --cache-dir data/cache/vision `
    --epochs 20 --min-epochs 8 --patience 4 --batch 64 --threads 8 `
    --lr 1e-3 --weight-decay 3e-4 --dropout 0.15 --out data/models/vision --tag v5

# 只评估（全测试集 ONNX 一致性 + 按家族 + 低误报工作点）
.venv\Scripts\python.exe tools\eval_vision.py `
    --manifest data/cache/vision/manifest_v4_snapshot.csv --cache-dir data/cache/vision

# 延迟基准（配对 / 单模型 / 扫描引擎）
.venv\Scripts\python.exe -m dreamav.vision.bench compare --tag v4_vs_v5
.venv\Scripts\python.exe -m dreamav.vision.bench run --tag v5_clean
.venv\Scripts\python.exe data\cache\vision\scan_bench.py
```

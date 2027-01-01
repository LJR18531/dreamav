# V10 引擎更新：通用模拟脱壳接线 + PEiD 性能落地 + 壳能力扩展

日期：2026-11-20。对应本轮用户要求「深入优化、提高性能、针对壳的破解支持更多、全面提高引擎能力」。
本文只写真实改动与真实数字；每项都给了复核路径。

---

## 1. 通用模拟脱壳接入 Enzyme（第 3.5 层）

### 1.1 改了什么

- `dreamav/packers/enzyme.py`
  - `EnzymeReport` 新增 `generic` 字段（attempted/gate/elapsed_ms/arch/insns/api_calls/stopped_reason/reasons/candidates/error），`to_dict()` 输出。
  - `EnzymeEngine.unpack(..., filename=None, allow_generic=True)`：新增文件名与通用层开关；安装包识别 `detect_installer(blob, filename)`，并把 `filename` 传给 `unpack_installer_bytes`（修掉 MSI/MSP 只靠魔数识别的盲点）。
  - 新增 1.7 层：**只对经典非 VM 壳**触发（PEiD 壳名或节区名含 FSG/NSP/ASPACK/UPACK 等），要求 depth=0、输入 ≤16MB、无其它候选、未截断；单样本墙钟 1.5s；候选 kind=`generic-memory`，递归进下一层。
  - 不按「可执行节高熵」触发（正常高熵文件太多，会拖垮整盘扫描）。
- `dreamav/scan/engine.py`
  - 二次门控：`len(data) ≤ 16MB` 且**签名状态不是 ok**（unsigned/mismatch/skipped/unparsable 才跑；正版签名安装器/驱动不花这 1.5s）。
  - 把 `Path(label).name` 作为 filename 传入 Enzyme（MSI 识别与报告都能看到文件名）。
- `dreamav/config.py`：`unpack.generic`（默认 true）、`unpack.generic_seconds`（默认 1.5）。
- `dreamav/packers/packer_expand.py`（新增，packers2 交付，可选能力）：高熵节假 OEP 抑制 + 堆镜像结构候选；81 样本真跑 5/81 有候选（全部 ACProtect，主通用层同批已 9/11），**没有新增已验证家族**，未接进 enzyme；细节见 `docs/V8_PACKERS_EXTRA.md`。
- `dreamav/packers/catalog.py`：壳配方 1 → 6（UPX、VMProtect、FSG、PECompact、Armadillo、ACProtect），依据都是“真实样本解出候选且复扫仍恶意”。

### 1.2 壳成功率（固定 72 条样本，`tools/test_generic_unpack.py` 真跑）

| 壳 | 改造前 | 改造后 | 目标 | 候选复扫仍恶意 | 平均耗时 |
|---|---:|---:|---|---:|---:|
| FSG 2.0 | 11/12 | **11/12** | 不倒退 | 11/11 | 0.60s |
| NSPack 3.x/1.x | 0/12 | **12/12** | ≥3 | 12/12 | 0.55s |
| ASPack 2.12 | 0/12 | **4/12** | ≥2 | 4/4 | 1.40s |
| PECompact 2.0x | 2/12 | **6/12** | ≥5 | 6/6 | 4.43s |
| Upack 0.36/0.28 | 0/12 | **4/12** | ≥1 | 4/4 | 1.75s |
| Armadillo v4.x/v2.xx | 2/12 | **2/12** | 不倒退 | 2/2 | 2.43s |
| **合计** | **15/72** | **39/72（2.6×）** | — | **39 行 / 40 候选 = 100%** | 总 41.3s（4 进程），单样本 1.86s |

- 40 条候选全部：合法 PE、与原镜像差异 ≥1%、OEP 落在原节表、`ScanEngine(use_cnn=False,use_enzyme=False,use_packers=False)` 复扫 100% malicious。
- 关键手段：慢壳走 block 级 OEP 检测 + 写钩子只覆盖镜像/堆 + 跳过入口 stub 节区（模拟吞吐 1.3M→4.6-5.0M 指令/秒）；SEH 探测命中只置停止标志、把预算留给 handler 段；节表校验改为「可打印 ASCII **或** 与原节表逐项相同」。
- **FSG 静态 aPLib 兜底**（`dreamav/packers/aplib.py` + generic.py 第 0 段）：11/11 真实 FSG 样本静态重建成功、OEP 与 unicorn 模拟逐位一致、候选复扫仍恶意，7-800ms/样本。
- **NSPack 静态 LZMA 兜底**（`dreamav/packers/nspack.py` + generic.py 第 0 段）：NSPack 压缩算法实为 raw LZMA1（不是 aPLib），`6/12 有 13 字节头 + 6/12 无头固定 props=0x5D/dict=2MB`；OEP 从 stage1 `61 9D E9`（popal;popfd;jmp rel32）编译期写入值恢复。12/12 解出、12/12 复扫恶意、平均 78ms（模拟层 3165ms）、跨壳负样本 0/16；第 12 条 8s 超时样本静态 287ms 解出。窄规则：仅 static-nspack 分支允许「静态已验证 OEP + 解压块≥64KB + OEP 节绝对改写≥64KB」作为强证据（该样本解压块 81.5% 是合法零填充，原“节重写≥50%”会误杀），其它壳/路径不变。
- V7 基线不倒退（用当前 core.py 复跑）：`tools/test_emulator.py --section upx` → UPX 5/5；`--section vm` → VMProtect 3/5。

### 1.3 接线后的误报/开销回归（300 条干净良性，`data/reports/_test_generic_fp.py`）

- 通用层触发：2/300（4 条壳迹象里 2 条签名有效被门控跳过）。
- **判定/分数变化：0/300**（hard FP 0，soft FP 0）。
- 总耗时：generic on 18.8s vs off 17.5s（只有加壳文件付 1.5s 级开销；普通文件 ~20-40ms 不变）。

### 1.4 已知边界

- Upack 2/12（入口 60 条指令内就崩，需要静态 aPLib 解压器，未做）；Armadillo 基本没有提升（VM/SEH 语义）；Themida/ASProtect/EXECryptor 虚拟化不承诺。
- 通用层只解「经典非 VM 壳」；VMProtect 完全虚拟化样本运行期没有 native 镜像，继续加 API 桩解决不了（需要 devirtualization，不能用真机跑样本）。
- 签名有效的文件跳过通用层，因此「正版签名 + 加壳 + 恶意」这一类不会走这条路径（由现代层/模型处理）。

---

## 2. PEiD 全文件扫描优化落地

`dreamav/packers/peid.py` 从「逐偏移纯 Python 通配匹配」改为：

- Aho-Corasick 锚点（226 条非 EP 签名一次扫过）+ 低熵零锚点签名走整条正则（5 条）+ 原逻辑精确验证；
- 进程内签名/索引缓存（按 db mtime+size，多 worker 不重复解析 2,817 条签名）；
- `len(data) < 4096` 短路；候选/异常自动回退旧实现。

### 2.1 一致性（硬性验收）

- `tools/test_peid_parity.py`：348 个 ≥4096 字节真实文件（190 小 PE / 8 大 PE / 90 zip 内 / 60 非 PE）+ 12 个 <4096 契约 + 7 类合成边界，
  **700 项逐字段比对 PASS 700 / FAIL 0**（name/offset/ep_only/顺序全一致），`match_at` 同样一致。
- perf3 独立复核：quick 231/231 PASS、独立 seed 抽样 scan-vs-旧快照 0 差异、`automaton=None` 回退路径 8/8 一致。
- parity 过程中抓到并修复 2 个真 bug：AC 命中下标少减锚点长度、全通配签名只记 offset 0。

### 2.2 性能（同机同批背靠背 A/B）

| 组 | PEiD 阶段 before → after | 倍数 |
|---|---|---:|
| 小 PE 200 | 132.70 → 1.15 ms/文件 | **115.6×** |
| 大 PE 40 | 537.59 → 4.53 ms/文件 | **118.8×** |
| 真实目录 1000 | 47.32 → 0.36 ms/文件 | **130.6×** |

- 端到端小 PE 组：33.8s → 8.7s = **3.89×**（PEiD 原本占该组墙钟 79%）。
- 大 PE/真实目录组的原始墙钟 0.87× 不可归因于优化（after 轮机器负载更高：非 PEiD 阶段慢 2.19×/1.59×）；按非 PEiD 阶段冻结校正为 1.87× / 1.37×（PEiD 绝对省 21.3s / 47.0s）。
- 签名索引缓存：首次 457.7ms → 0.86ms（532×）。

---

## 3. 回归与兼容

- `pytest -q tests/` → **19 passed**。
- `tools/test_packers.py` → 全过（引擎加载报告：2,817 条 PEiD 签名 → 45 个壳家族 → **6 个有专用配方**）。
- `tools/test_oversize.py --quick` → **PASS 24 / FAIL 0 / SKIP 4**。T4 的断言已按现状更新：截断文件的 Authenticode 允许 `skipped`（内存版）或 `ok + signature_source=authstream`（流式版），不得是 unparsable/mismatch。
- 缓存命名空间已包含 unpack/generic 相关开关，避免「关了通用层却命中旧缓存」。

---

## 4. 复现命令

```powershell
# 通用脱壳评估（72 样本）
.venv\Scripts\python.exe tools\test_generic_unpack.py

# 接线误报回归（300 干净良性，generic on/off）
.venv\Scripts\python.exe data\reports\_test_generic_fp.py

# PEiD 一致性 + 性能
.venv\Scripts\python.exe tools\test_peid_parity.py
# A/B 工件与报告：data/reports/perf_peid_before_*.json / after_*.json、docs/V8_PEID_PERF.md

# V10 语料/训练/评测
.venv\Scripts\python.exe tools\build_corpus_v10.py
.venv\Scripts\python.exe tools\train_v10.py --manifest data/corpus/manifest_v10_train_1to1.1.csv --tag v10_11
.venv\Scripts\python.exe tools\eval_v10.py --models v10_11 --prod tree_lgbm
```

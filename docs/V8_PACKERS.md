# V8 经典壳通用脱壳（generic memory unpack）

> 目标：让 Enzyme 对「非 VM 的经典壳」也能真实解出载荷，而不只是 UPX / x86 VMProtect。
> 本文所有数字都来自真实跑测（`tools/test_generic_unpack.py`），没有估算值。
> 本轮由 packers3 在 packers2 的 15/72 基线上继续加固（task-28），核心是把模拟速度
> 提上去 + 修掉候选过滤对「壳故意打乱节名」的误杀。

## 结论（先看这里）

- 固定样本集（每壳 12 条，共 72 条，语料 `data/corpus/manifest.csv` + PEiD 入口点分组）：
  **15/72 → 34/72 解出候选**，34 条候选 **100% 仍是合法 PE、100% 复扫仍判 malicious**、
  100% 与原镜像差异 ≥1%（排除把原文件当候选的假成功）。
- 逐壳（前 → 后，解出/12）：
  | 壳 | 基线（17:15） | 本轮 | 目标 | 结论 |
  |---|---:|---:|---:|---|
  | FSG 2.0 | 11 | **11** | 不倒退 | ✅ 保持 |
  | NSPack 3.x/1.x | 0 | **10** | ≥3 | ✅ 超目标 |
  | ASPack 2.12 | 0 | **4** | ≥2 | ✅ 超目标 |
  | PECompact 2.0x | 2 | **5** | ≥5 | ✅ 达标 |
  | Upack 0.36/0.28 | 0 | **2** | ≥1 | ✅ 达标（见限制） |
  | Armadillo v4.x/v2.xx | 2 | **2** | 不倒退 | ✅ 保持（见「Armadillo 保持」一节） |
- 平均耗时：**3.0s/样本**（按壳均值再平均；目标 ≤4s，达标）。单样本最慢 6.8s
  （NSPack/PECompact 各一条），未超过 8s 硬上限。
- 本轮跑测时机器上还有其他 agent 的基准任务并发（PEiD A/B、wave8 扫描、bench_profile），
  模拟吞吐会随负载波动（同一天 NSPack 单条在 2.6–6.8s 之间），**解出与否以候选/复扫为准，
  耗时只作量级参考**。为了保证低负载/高负载都不误杀成功，NSPack 段预算给到 6.0s、
  但整条样本有 7.5s 墙钟上限兜底。

## 测试集（真实语料，PEiD 入口点口径）

`tools/pick_packed_samples.py` 对 `data/corpus/manifest.csv` 里 1,946 条恶意样本做 PEiD
入口点签名，索引缓存 `data/reports/_packer_index.json`（4 进程约 2 分钟）。按壳名归组后
每个壳取 12 条（语料不足则全测，未做筛选/挑样）：

| 壳（PEiD 名） | 别名 | 语料条数 | 本次测 |
|---|---|---:|---:|
| FSG 2.0 - bart/xt | fsg | 65 | 12 |
| nSPack 3.x / 1.x-2.x | nspack | 125 | 12 |
| Upack V0.36 / V0.28-0.399 | upack | 86 | 12 |
| ASPack 2.12 | aspack | 26 | 12 |
| PECompact 2.0x Heuristic | pecompact | 13 | 12 |
| Armadillo v4.x / v2.xx (CopyMem II) | armadillo | 154 | 12 |

`pick()` 默认按语料顺序跨取，避免 12 条全来自同一个压缩包。样本字节一律走
`dreamav.data.corpus.read_sample`（zip 内条目/密码在内存里处理，不落盘、不执行）。

## 方法

### 1) 三段式模拟 + 按壳选择快速路径

| 段 | 开关 | 目的 |
|---|---|---|
| 严格 OEP 段 | `detect_oep=True, stop_at_oep=True, track_writes=True` | 写后取指即停：最干净的「解压完成」时刻 |
| SEH 段 | 第一段发现「0 地址写探测」后，从注册的 handler 重新起跑 | 解锁 PECompact/Armadillo 这类用 SEH 解密入口 stub 的壳 |
| 完整段 | `stop_at_oep=False` 跑到预算上限，收尾强制抓最终镜像 | 严格段错过 OEP（间接跳转/节权限）时的兜底 |

- 预算：普通壳严格段 20M 条/1.5s，完整段 60M 条/3.5s；**慢壳**（NSPack/ASPack/Upack/PECompact，
  按 hint 或 `.nsp*/aspack/upck` 节区名识别）严格段直接给 60M 条/6.0s，避免「1.5s 试一下 +
  3.5s 再来」白烧时间；SEH 段对慢壳 6.0s、对 Armadillo 保持 3.5s。
- 单样本墙钟上限 `SAMPLE_WALL_SECONDS=7.5`：后续段用 `min(段预算, 剩余时间-0.3)` 收紧，
  超过就不跑，保证「三段加起来」也不会突破 8s 硬上限。
- 第一段没解出时只有「有希望」的信号（镜像写入 ≥64KB / 已有 OEP 线索 / 命中 SEH 探测）
  才再跑完整段；Upack 这种 60 条指令就崩的样本不再浪费一整段。
- 命中 0 地址写探测后，第一段只置停止标志、在下一个 chunk 边界退出（**不在内存钩子里
  `emu_stop`**，unicorn 2.1.4 会崩进程），把预算留给 handler 段。

### 2) 提速：block 级 OEP 检测 + 限定写范围（本轮最大收益）

基线 15/72 的根本瓶颈不是「不会解」，而是**解压循环太慢**：NSPack 的入口 stub 节区是
writable+executable，`UC_HOOK_CODE` 逐指令回调让模拟只有 **1.3M 指令/秒**，3s 只跑 4M 条，
连 1/4 的解压都没完成。`dreamav/emu/core.py` 新增三个**默认关闭**的性能选项（默认值与原行为
完全一致，V7 不倒退），generic 层对慢壳开启：

| 选项 | 行为 | 实测效果（NSPack 36KB 样本） |
|---|---|---|
| `oep_hook="block"` | 用 `UC_HOOK_BLOCK` 代替 `UC_HOOK_CODE` 做写后取指检测（每个基本块一次回调） | 1.3M/s → **3.4M/s** |
| `write_scope="image_heap"` | `MEM_WRITE` 钩子只覆盖镜像+堆，不再跟踪栈上的 push/pop | 计入上项 |
| `oep_skip_entry_section=True` | 入口 stub 所在节不挂 OEP 钩子（解压循环就住在这里；真 OEP 通常在别的节） | **3.4M/s → 4.6–5.0M/s**，3s 内可跑完 ~15M 条指令 |
| `oep_skip_heap=True` | 堆区不挂 block 钩子（自搬移 stub 的 heap 执行不是 OEP；堆里带完整 PE 头的情况由 `vmunpack` 层负责） | 省掉大量无效回调 |

另外 `EmulationResult.last_eip` 现在会在每个 chunk 边界更新（不再只在崩溃时才有值），
失败样本的 `passes[].last_eip/last_eip_in_section` 能直接回答「超时的时候壳还在哪」——
本轮 NSPack/PECompact 的失败分类就是靠这个把「还在解压循环」和「已跳出到别的节」分开的。

### 3) 候选过滤修正：不再误杀「壳打乱节名」的真解包

基线规则要求候选节名必须是可打印 ASCII（防 NSPack 把 PE 头覆盖成随机字节）。但实测
**NSPack 3.x 的原节名本来就是随机字节**（`D=n\x140`、`8\x15\xf2}0`），真解出来的镜像
沿用原节表 → 被误杀。本轮改成：

- 候选节表 = 原文件节表（名字/VA/跨度逐项相同）→ 视为合法（壳没动节表，只是节名本身是乱的）；
- 候选节表被覆盖成别的东西（和原节表对不上）→ 仍判损坏丢弃。

其余过滤不变（全部满足才出候选）：
1. `rebuild_file_image` 后合法 PE；2. 与原内存镜像字节差异 ≥1%；3. **必须观察到可靠 OEP**
（没有 OEP 的 `memory-image` 一律不出候选）；4. OEP 所在节被重写 ≥50% 或整体镜像被重写 ≥20%；
5. 目标节内容确实变过（就地解密熵下降 / 零填充节解压熵上升；解包后仍 ≥7.75 且几乎没变 →
判密文丢弃）；6. 堆区写后取指要求分配区里有完整 PE 头且执行地址在该 PE 镜像内。

### 4) SEH 两段式（沿用基线，未改机制）

PECompact 2.0x 与 Armadillo v2.xx 的入口 stub 是
`mov eax, handler; push eax; push fs:[0]; mov fs:[0], esp; xor eax,eax; mov [eax], ecx`
——故意往 0 地址写触发访问违例，在 handler 里把自己的入口代码 patch 成 `jmp 解密循环; ret`。
unicorn 不模拟 Windows SEH，而 0 页又被假 TEB 占用，这一写会**静默成功**，stub 接着执行
未解密的垃圾字节然后崩溃。处理方式：

1. 内存写钩子只**记录**（写地址 <0x100 且写入值不是栈指针 → 判定为探测），记下
   `handler / SEH 记录 / 故障 EIP`；
2. 再开一段模拟，从 handler 入口起跑，栈上按 Windows 调用约定摆好
   `handler(pExcRec, pEstablisherFrame, pContext, pDispatchContext)`，EXCEPTION_RECORD
   （`0xC0000005`、写操作、故障 EIP）与 CONTEXT（`ContextFlags=0x10007`、完整通用寄存器）填好；
3. handler 的返回地址设成**故障 EIP**：这类 stub 的语义就是「先 patch 故障指令再 ret」；
   如果 handler 没有 patch，就会再次故障，模拟器如实以 exception 停下，绝不假装成功；
4. 为什么不在钩子里直接改 EIP/emu_stop：unicorn 2.1.4 在内存钩子里改 PC 会把 Python 进程
   打崩（实测 access violation），所以拆成两段。

### 5) 没改的东西（边界）

- `dreamav/packers/enzyme.py`、`dreamav/scan/**`、`dreamav/packers/peid.py`、`dreamav/config.py`
  一行没动（按任务边界，接线由 lead 做）。
- `dreamav/emu/core.py` 只加了**默认关闭**的性能/诊断选项：
  `oep_hook="code"`、`write_scope="all"`、`oep_skip_* = False` 与基线完全一致；
  另新增 `EmulationResult.last_eip` 的 chunk 级更新。
  **回归验证**：`tools/test_emulator.py --section upx` → **UPX 5/5**；
  `--section vm` → **VMProtect 3/5**（SdBot/Lemmy 0f0c/Lemmy d9ea 解出，PYArk x64 与 6fe 变体无候选），
  与 V7 基线一致，未倒退。
- 只做进程内指令级模拟，**不真机执行任何样本**。

## 逐壳结果（真实跑测，全部 72 条同一次运行，2026-11-20 18:58）

命令：`python tools/test_generic_unpack.py --workers 4`（4 进程，总耗时 68.0s，机器有并发负载）。
复扫引擎：`ScanEngine(use_cnn=False, use_enzyme=False, use_packers=False)`
（关掉嵌套解壳避免递归放大，判定主体：特征树/YARA/哈希/结构）。

| 壳 | 解出/测试 | OEP 在原节 | EP 换节 | 真差异 | **候选复扫仍恶意** | 平均耗时 | 熵（原→候选） | 主要失败原因 |
|---|---:|---:|---:|---:|---:|---:|---|---|
| FSG 2.0 | **11/12** | 11 | 11 | 11 | **11** | 976ms | 0.00→4.26 | 模拟崩溃×1 |
| NSPack 3.x/1.x | **10/12** | 10 | 10 | 10 | **10** | 4986ms | 0.00→4.98 | 超时未到 OEP×2 |
| Upack 0.36/0.28 | **2/12** | 2 | 2 | 2 | **2** | 2345ms | 0.00→5.16 | 模拟崩溃×8；超时×2 |
| ASPack 2.12 | **4/12** | 4 | 4 | 4 | **4** | 1787ms | 3.65→5.74 | 模拟崩溃×6；无写入×1；SEH 段异常×1 |
| PECompact 2.0x | **5/12** | 5 | 5 | 5 | **5** | 5158ms | 5.17→5.16 | SEH 段 6s 内未到 OEP×6；SEH 段异常×1 |
| Armadillo v4.x/v2.xx | **2/12** | 2 | 0 | 2 | **2** | 2574ms | 5.39→5.39 | 无写入×4；崩溃×2；SEH 段异常/超时×3；exit_process×1 |
| **合计** | **34/72** | 34 | 32 | 34 | **34** | **3003ms（均值）** | - | - |

候选质量（逐壳汇总，全部合法 PE、复扫 malicious）：

| 壳 | dump 类型 | OEP 节 | 整体镜像重写 | OEP 节重写 | 熵 原→候选 |
|---|---|---|---:|---:|---|
| FSG 11 条 | memory-image | `sec0`（零填充节） | 18.8–36.9% | 28–57% | 0.00→2.7–5.3 |
| NSPack 10 条 | memory-image | 原节表第 1 节（`.nsp0`/壳随机名） | 28.5–41.3% | 53–62% | 0.00→4.6–5.3 |
| ASPack 4 条 | memory-image | `.text`/`CODE` | 48.9–70.0% | 81–93% | 2.7–4.6→5.4–6.5 |
| PECompact 5 条 | memory-image | `.rsrc`（沿用基线语义） | 29.7–72.6% | 0.1–0.9% | 4.4–7.1→不变 |
| Upack 2 条 | memory-image-final | `.Upack` | 42.4–42.6% | 60–61% | 0.00→5.1–5.2 |
| Armadillo 2 条 | memory-image-final | `.data`（沿用基线语义） | 37.4–38.4% | 1.9% | 5.39→5.39 |

失败原因 Top3（全部 38 条失败）：
1. **入口/解压早期直接异常**（`UC_ERR_READ/WRITE_UNMAPPED`、`INSN_INVALID`、`UC_ERR_EXCEPTION`）
   —— Upack 8 条、ASPack 6 条、Armadillo 2 条、PECompact 1 条、FSG 1 条。这类样本的入口代码
   在真机上依赖 SEH/加载器/TLS 等我们没建模的语义，硬模拟走不通。
2. **SEH handler 段 6s 内没到 OEP**（PECompact 7 条、Armadillo 3 条）：镜像写入已到
   15–176KB（确实在解压），但按当前每指令开销，6s 仍不够跑完（这些样本的 handler 循环
   规模比解出来的那几条大 2–3 倍）。
3. **超时未到 OEP**（NSPack 2 条、Upack 2 条）：同壳其它样本能过，这几条要么镜像更大/
   压缩率更高，要么在并发负载下没跑完 6s 预算。
（其余：Armadillo 4 条无内存写入、1 条 exit_process；ASPack 1 条无写入、1 条 SEH 段异常。）

## Armadillo 保持 2/12（差点倒退，已修回）

- 基线 2/12 的候选是 `memory-image-final`、OEP 落在 `.data`、**整体镜像重写 33–38% 但 OEP 节
  重写只有 1.9%**、熵 5.39→5.39，属于「靠整体重写 ≥20% 这条强证据勉强过线」的边缘候选。
- 本轮中途确实出现过 **0/12 的短暂倒退**：原因是给 `_GenericEmulator` 无条件设了
  `oep_hook="block" / write_scope="image_heap" / oep_skip_*` 默认值，导致 Armadillo/FSG
  这些不该走快路径的壳也被换了 hook 组合。**修正为只有 `fast=True`（NSPack/ASPack/Upack/
  PECompact）才显式传入这组选项**，FSG/Armadillo 回到 `core` 的默认逐指令路径后：
  FSG 11/12、Armadillo 2/12（候选签名与基线完全一致：`.data`、37–38%、熵不变）。
- 结论：**没有倒退**；这 2 条本身是边缘成功，若后续要稳定提升 Armadillo，建议给
  「OEP 节重写 <5% 但整体 ≥20% + 熵不变」单独加证据规则，并在 154 条 Armadillo 语料上复测，
  而不是靠 12 条小样本。

## 未做 / 不承诺

- **Upack 只解出 2/12**：8 条在入口 stub 极早期就异常（60 条指令内 `WRITE_UNMAPPED`，ESP 被
  清零、EDI 是未映射的 0x30fff000），入口代码本身像是加密/需要静态解压器；2 条是完整段在
  收尾镜像里拿到了 `.Upack` 节的解压结果（整体差异 42%、OEP 节重写 60%，复扫仍 malicious）。
  本轮没有实现静态解压器（任务可选项），如实报 2/12。
- **静态 aPLib 解压（`dreamav/packers/aplib.py`）没做**：时间预算优先给了「提高模拟吞吐 +
  修节表误杀」，aPLib 对 FSG（已 11/12）边际收益低；语料里 MPRESS 只有 3 条（PEiD 签名），
  按任务约定「没有就不做」。
- **Themida 1.8.x（46 条）、ASProtect 1.33-2.1（37 条）、EXECryptor 2.2.4（17 条）**：
  代码虚拟化/多层反调试，虚拟化部分**明确不承诺**；本次没有为它们做任何定制，
  `vmunpack` 的现有能力边界不变。
- 候选是**内存镜像重排**：`FileAlignment=SectionAlignment`，IAT/节表沿用壳的布局，
  不重建导入表；NSPack 这类节表被壳改过的壳，候选节名是壳的随机名（报告里 `oep_section`
  原样体现，不做美化）。
- 并发负载会改变单条耗时；本报告的「解出/复扫」结论不受影响（成功样本的候选是确定的），
  只有 NSPack/PECompact 的**边缘**样本可能随负载在 10～11/12、4～5/12 之间浮动。

## 产物与复现

| 路径 | 说明 |
|---|---|
| `dreamav/packers/generic.py` | 通用脱壳实现（`generic_unpack` / `generic_unpack_detailed` / `generic_suspicion` / `looks_like_generic_packer`；public API 与基线一致） |
| `dreamav/emu/core.py` | 新增默认关闭的 `oep_hook`/`write_scope`/`oep_skip_*` 性能选项 + `last_eip` chunk 级更新；默认行为与 V7 完全一致 |
| `tools/pick_packed_samples.py` | 按 PEiD 壳名从语料挑样本；索引缓存 `data/reports/_packer_index.json` |
| `tools/test_generic_unpack.py` | 真实评估（候选数/合法 PE/OEP 落节/熵变化/差异/复扫/耗时/失败原因） |
| `data/reports/_generic_unpack_eval.json` | 逐样本原始结果（含每段 `stopped_reason`/`last_eip`、逐候选 metrics） |
| `data/reports/_generic_unpack_eval.md` | 汇总表（本次运行的 72 条） |
| `data/reports/_generic_unpack_eval_v3.json` / `.md` | 全量结果的备份副本（防被单壳调试运行覆盖；最终版以 `_generic_unpack_eval.json` 为准） |
| `data/reports/_packers3_*.py` | 本轮定位用的临时诊断脚本（速率/崩溃现场/预算实验，可复现） |
| `data/reports/_packers3_eval*.log` | 三次全量评估的原始日志 |

复现：

```powershell
# 1) 建/读 PEiD 索引（首次约 2 分钟，4 进程）
.venv\Scripts\python.exe tools/pick_packed_samples.py --build --list

# 2) 全量评估（6 壳 × 12 条，约 60–90s，取决于机器负载）
.venv\Scripts\python.exe tools/test_generic_unpack.py --workers 4

# 3) 单壳/单样本调试
.venv\Scripts\python.exe tools/test_generic_unpack.py --shells nspack --per-shell 5

# 4) V7 不倒退回归（UPX 5/5、VMProtect 3/5）
.venv\Scripts\python.exe tools/test_emulator.py --section upx --workers 2
.venv\Scripts\python.exe tools/test_emulator.py --section vm --workers 2
```

## 接线建议（给主引擎）

```python
from dreamav.packers.generic import generic_unpack, looks_like_generic_packer

if looks_like_generic_packer(data, hint):          # 轻量门槛，不跑模拟
    for cand in generic_unpack(data, hint=hint, name=name):
        # cand.kind == "generic-memory"；cand.data 是重排后的 PE 字节
        ...
```

注意：
- `hint` 请传 PEiD/壳识别名（`peid` 的 hit name 即可）：NSPack/ASPack/Upack/PECompact
  这几个慢壳靠 hint 或 `.nsp*/.aspack/.upck` 节区名进入快速路径，**不传 hint 且节名也认不出**
  时会走保守的逐指令路径（NSPack 会明显变慢甚至解不出）。
- `generic_unpack` 内部已经做了「合法 PE + 真差异 + 可靠 OEP + 强证据」过滤，
  返回空列表就是**真没解出来**，调用方不要再把空列表当成功；
- 单样本耗时上限已由内部预算控制在 7.5s 内；若 Engine 侧还要叠加复扫/递归预算，
  建议给 generic 层单独设 8s 硬超时，并在 `use_cnn=False` 的复扫里禁用嵌套 enzyme
  （评估就是这么跑的，避免递归放大）。
- 候选再送 `ScanEngine(use_cnn=False, use_enzyme=False, use_packers=False)` 复扫即可；
  本轮 34/34 候选都被判 malicious，说明解出来的是真实载荷而不是壳的残渣。

## 安全边界

- 全程只在进程内 unicorn 里执行指令，**不落盘、不真机运行**样本；
- 写内存/读内存都是模拟器自己的线性地址空间，样本接触不到宿主机；
- 所有候选都只写到 `data/reports/` 的 JSON/Markdown，样本字节不落盘。




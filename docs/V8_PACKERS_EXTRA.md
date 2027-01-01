# V8 扩展：更多经典壳/保护器家族的尝试与真实边界（packer_expand）

> 目标：在 FSG / NSPack / ASPack / PECompact / Upack / Armadillo 之外，**再增加可解的壳种类**。
> 本文所有成功率都来自真实跑测（`tools/test_extra_packers.py`、`tools/test_molebox_unpack.py`），
> 没有估算、没有「理论上能解」。

## 结论（诚实版）

1. 新增 `dreamav/packers/packer_expand.py`（**不修改任何现有文件**），实现两种新机制，覆盖
   10 个额外家族：ACProtect、Petite、Safeguard、MEW、MPRESS、Crinkler、ASProtect、
   Themida、EXECryptor、**MoleBox**。
2. **本轮真正新增的已验证家族：MoleBox v2.3X —— wave10 新语料 8/10 解出，8 条候选复扫仍恶意**
   （平均 9.9s/样本；证据：OEP 所在节重写 84%、整体镜像差异 30–75%）。此前默认预算（4s）
   下它 0/6，原因是 VFS 逐字节解压要到 ~400 万条指令 / 8s 才跳 OEP。
3. 2026-11-20 的历史跑测（9 壳 × 12 条 = 81 条）里，5 条解出且全是有 OEP 验证的候选，
   5/5 复扫仍恶意，但全部来自 ACProtect；其余 8 个家族 0 条达到验证门槛。
4. **ACProtect 不是新覆盖**：主通用层 `generic.py` 在同一批样本上已经能解 9/11，本模块只是
   提供独立、更严格的复核路径（5/11）。
5. Petite 单样本探测里拿到过整体重写 64% 的镜像，但 OEP 落在未被改写的 `.petite` stub 节，
   按规则只能算「结构候选」，固定 12 条评估里也不稳定——**按未达门槛处理，不虚报**。

## 两种新机制（真跑验证过的部分）

### 1) 高熵节假 OEP 抑制（`strategy="emulate"`）

经典壳的解密循环经常跑在自己的压缩数据节里（该节在原文件里熵 ≥7.5）。core 的
「写后取指 = OEP」会在第一次自解密循环时提前停机，外层就永远看不到真正解压后的 OEP：

- MEW 0031ef…：入口 3 万条指令时在熵 7.91 的压缩节里被判定 OEP，此时只解出 20 KB；
- MPRESS 2c7b…：在熵 8.0 的打包节里自解密循环被当成 OEP，候选节表仍是密文（随机节名）；
- Petite 4b3b…：OEP 落在 `.petite`（只重写 4%），是壳自己的 stub。

`_ExpandEmulator` 覆盖 `_on_oep_code`：若取指落在「原文件熵 ≥7.0 且有文件数据」的节里，
**用带缓存的改写比例判定**——该节相对原文件改写 <30% 就忽略这次写后取指；≥30% 说明是就地
解密出来的真 payload，放行。缓存按「每新写 32 KB 重算一次」，避免每次取指都读整节
（不做缓存时实测 5ms 变 6s）。

### 2) 堆镜像结构候选（`strategy="heap_image"`）

对 ASProtect / Themida / EXECryptor，用 `fake_system=True + reconstruct_heap_image=True`
（与 vmunpack 的 VM 路径同源）让 core 从堆分配区里按原节表重建文件布局 PE。这类候选
**没有 OEP**，因此单独标记、不混进「已验证」：

`kind="extra-heap-image"`、`oep_detected=False`、`verification="heap-image-structural"`，
必须同时满足：合法 PE + 节表可解析 + 与原镜像差异 ≥50% + 至少一个原熵 ≥7.5 的节被解到 <4.5
+ 候选自身代码节熵落在 4.0–7.7。

实测：ASProtect 12 条里堆镜像差异普遍只有 **29.4%–47.8%（<50%）**，另有 2 条「没有像样的
代码节熵」——都按规则拒绝；单个样本 79d269… 曾重建出差异 94.5%、`.rsrc/sec3/.data` 被解密的
镜像，但不在固定 12 条抽样内，未计入成功率。

## 3) MoleBox v2.3X：本轮新增的已验证家族

MoleBox 是「虚拟文件系统」打包器：外层 loader 把内层程序逐字节解压进内存再跳过去执行。
wave10 新语料里 PEiD `MoleBox V2.3X` 共 26 条（脚本统计见
`data/reports/_wave10_packer_coverage.md`）。此前的通用层 0/6，两种失败模式：

- 默认 4s 预算下 15.7s 级「跑满超时」：解压还没完成就被砍（实测要 ~400 万条指令 / 8s 才跳 OEP）；
- 严格段确实到了 OEP 的样本，被 `_section_table_sane` 挡住：MoleBox 的节名是
  `b"4\x00ext"` 这种**内嵌 NUL** 的形式，被旧规则误判成「节表损坏」。

修复（都在 `packer_expand.py` 里，未改 core/generic）：

1. `EXTRA_HINT_RE` 增加 `molebox`；`_family_strategy` 给 MoleBox **16s** 预算（4s 的 4 倍）；
2. MoleBox 不做「高熵节假 OEP 抑制」（它的 OEP 就落在被逐字节重写的节里，抑制会挡住真 OEP），
   也不做堆镜像重建（它写在原镜像里）；
3. 节名可打印检查先去掉 NUL 再判（其它控制字符/高位字节仍视为损坏）；
4. 严格段看到 OEP 后不再跑第二段，单样本最坏 ~16s，避免 2×16s。

真实评估（`tools/test_molebox_unpack.py --workers 2`，wave10 的 10 条 MoleBox）：

| 指标 | 值 |
|---|---:|
| 测试 | 10 |
| 有候选（strict-OEP） | **8** |
| 候选复扫仍恶意 | **8** |
| 平均耗时 | 9.9s |
| 最慢 | 14.4s |

逐候选证据：整体镜像差异 30.1%–75.3%，OEP 所在节重写 83.9%–84.4%，候选全部是合法 PE，
`ScanEngine(use_cnn=False)` 复扫 8/8 malicious。失败 2 条：`5e272deba3`（OEP 到了但整体差异
仅 3.6%、OEP 节 0.01%，按规则拒绝——疑似只解了部分）、`6d5ab09c86`（差异 2.6%，同上）。
完整数据：`data/reports/_molebox_unpack_eval.json`。

成本提醒：MoleBox 单样本 ~10s（最慢 14.4s），比常规壳贵一个数量级；只应在 PEiD hint 命中
MoleBox 且前面各层空手时调用（Enzyme 的 extra 层正是这个门控）。

## 逐壳结果（81 条，2026-11-20 19:17 实跑，109.5s）

| 壳 | 有候选/测试 | 有 OEP 验证 | 仅结构证据 | 复扫仍恶意 | 平均耗时 | 平均镜像差异 | 主要失败原因（每壳前 3） |
|---|---:|---:|---:|---:|---:|---:|---|
| ACProtect 1.3x | **5/11** | **5** | 0 | **5** | 5386ms | 44.9% | 未观察到可靠 OEP×5；`.perplex` 节只重写 34%×1 |
| Petite | 0/3 | 0 | 0 | 0 | 2319ms | - | OEP 在 `.petite` 只重写 4%×1；差异 0.0%×1；模拟崩溃×1 |
| Safeguard 1.03 | 0/12 | 0 | 0 | 0 | 3117ms | - | 候选节表损坏×2；模拟崩溃×3；差异 0.0%×2；`exit_process`×1；超时×1 |
| MEW | 0/5 | 0 | 0 | 0 | 9409ms | - | 候选节表损坏×5（节名是密文） |
| MPRESS | 0/3 | 0 | 0 | 0 | 5799ms | - | 差异 0.0%×1；无法重排×1；候选节表损坏×1 |
| Crinkler | 0/11 | 0 | 0 | 0 | 8037ms | - | 候选节表损坏×10；模拟崩溃×1 |
| ASProtect 1.33-2.1 | 0/12 | 0 | 0 | 0 | 4476ms | - | 堆镜像差异 29.4–47.8%（<50%）×6；无代码节熵×4；超时×2 |
| Themida 1.8.x | 0/12 | 0 | 0 | 0 | 4464ms | - | 超时未到 OEP×12 |
| EXECryptor 2.2.4 | 0/12 | 0 | 0 | 0 | 3856ms | - | 超时未到 OEP×9；`exit_process`×2；模拟崩溃×1 |

总计：**5/81 有候选，5/5 是 OEP 验证且复扫仍恶意**（全部 ACProtect）。

## 产品侧：壳配方（catalog）从 1 种增加到 7 种

`dreamav/packers/catalog.py` 的 `recipe` 是产品里「这个壳能不能破」的唯一口径。之前只有
UPX 有配方（`upx-d`），其它家族即使通用层能解也显示「无配方」。本次按**真实验证结果**补上：

| 家族 | 配方 | 证据 |
|---|---|---|
| UPX | `upx-d` | 既有 V7 基线 5/5 |
| VMProtect | `vm-memory` | V7 基线 x86 3/5（候选复扫仍恶意） |
| FSG | `generic-memory` | 通用层 11/12，候选 11/11 复扫恶意 |
| PECompact | `generic-memory+seh` | 通用层 2/12（SEH 段解出，候选复扫恶意） |
| Armadillo | `generic-memory` | 通用层 2/12，候选复扫恶意 |
| ACProtect | `generic-memory` | 通用层 9/11、本扩展层 5/11，候选复扫恶意 |
| **MoleBox** | **`extra-memory`** | **本扩展层 wave10 8/10 strict-OEP，8/8 复扫恶意** |

**没有**给 NSPack / ASPack / Upack 加配方：它们仍在并行任务（task-28）加固中，当前成功率
不达标；MPRESS/MEW/Safeguard/Crinkler/ASProtect/Themida/EXECryptor 也未达门槛，一律留空。
catalog 里加了注释说明「配方 = 已验证解出的壳，不是理论上能解」。

## 限制 / 不承诺

- **MoleBox**：8/10 已解出，但单样本 ~10s（最慢 14.4s）；剩余 2 条只解出 2.6%–3.6% 的镜像，
  按规则拒绝（不把部分解包当成功）。MoleBox 是「VFS 打包器」，解出的内层程序文件（DLL/数据）
  不在本轮范围，只能拿到加载器把主程序解到内存后的镜像。
- **Themida 1.8.x、EXECryptor 2.2.4、ASProtect 的虚拟化/反调试部分**：不承诺。本轮只做到
  「堆里可能重建出原映像」的结构候选，且多数连 50% 重写都不到。
- **MEW**：抑制假 OEP 后能持续解压（350 万条指令/292 KB；20s 预算到 8.5M 指令/467 KB 时
  先撞 API 上限），但没到真 OEP。放宽预算收益不成比例，暂不承诺。
- **MPRESS / MEW / Crinkler**：候选节表在内存里被加密/覆盖（节名非 ASCII），
  `rebuild_file_image` 无法产出合法 PE。真正要解需要「用原文件头回填 + 静态 LZMA/aPLib
  解压器」，本轮没做。
- **Safeguard**：入口 stub 早期 `ret` 到垃圾地址/访问违例，需要单独的 SEH/TLS 语义。
- **AHTeam EP Protector**：wave10 里 46 条；只有「GetTickCount 延迟循环」型（约 1/3）
  在让虚拟时间随调用推进后能到 OEP，但 OEP 落点字节与原文件一致（疑似 EP 保护器把入口挪到
  混淆区），按「不得虚报」拒绝，不计入覆盖。
- **Armadillo v2.xx CopyMem II**：wave10 里 41 条，模拟器实际已经在跑原程序（正常 CRT 启动 +
  MessageBox + ExitProcess），没有发生大段解密，按「entry-only stub / 无需解包」处理；
  不计入脱壳成功。
- **Petite**：单样本能拿到 64% 重写的镜像，但 OEP 不可信、固定抽样复现不稳定，
  按未达门槛处理。
- 单样本耗时：`emulate` 策略一般最多两段（4–5s/段），MoleBox 单段 16s 上限；
  失败样本会跑满预算。建议只在 hint 命中时调用，并把 `extra-heap-image` 当作
  「可疑证据」而非完整载荷。

## 产物与复现

| 路径 | 说明 |
|---|---|
| `dreamav/packers/packer_expand.py` | 新模块：`extra_unpack` / `extra_unpack_detailed` / `extra_suspicion` / `looks_like_extra_packer`；本轮加 MoleBox 策略（16s 预算、不做高熵抑制/堆重建、NUL 节名容忍） |
| `dreamav/packers/catalog.py` | 壳配方：UPX 之外新增 FSG / PECompact / Armadillo / ACProtect / VMProtect / **MoleBox**（1→7） |
| `tools/test_extra_packers.py` | 9 个额外家族真实评估（候选/OEP 验证/结构证据/复扫/耗时/失败原因） |
| `tools/test_molebox_unpack.py` | **MoleBox 专项评估**（wave10 10 条，走 Enzyme 生产路径接口） |
| `data/reports/_extra_packers_eval.json` | 逐样本原始结果（含每段 `stopped_reason`、逐候选 metrics） |
| `data/reports/_extra_packers_eval.md` | 汇总表 |
| `data/reports/_molebox_unpack_eval.json` / `.md` | **MoleBox 8/10 的逐样本证据** |
| `data/reports/_wave10_packer_coverage.md` | wave10 新语料逐壳覆盖率（含 MoleBox 修复前的 0/6） |

```powershell
# 历史 9 家族
.venv\Scripts\python.exe tools/test_extra_packers.py --workers 4
# MoleBox 专项（wave10）
.venv\Scripts\python.exe tools/test_molebox_unpack.py --workers 2
```

## 接线建议（给主引擎）

```python
from dreamav.packers.packer_expand import extra_unpack, looks_like_extra_packer

if looks_like_extra_packer(data, hint):
    for cand in extra_unpack(data, hint=hint, name=name):
        # cand.kind in {"extra-memory", "extra-heap-image"}
        # 只有 verification=="strict-oep" 才当完整解包；heap/structural 只当可疑证据
        ...
```

- `extra-memory` 可直接进递归扫描；
- `extra-heap-image` 没有 OEP、IAT/节表未重建，建议只用于抬分/取证，不要当完整载荷；
- 主通用层仍应优先（ACProtect 上它 9/11 > 本层 5/11），本层作为「hint 命中但主层空手」的兜底；
- **MoleBox 单样本 ~10s（最慢 14.4s）**：Enzyme 的 extra 层默认 `extra_max_seconds=2.0`，
  但 `packer_expand` 内部会按家族下限抬到 16s（`seconds = max(caller, family_seconds)`），
  所以生产路径上不需要改 enzyme 预算；若不想承担这个成本，可给 `enable_extra` 或 hint
  白名单加限制。

## 安全边界

- 全程只在进程内 unicorn 里执行指令，不落盘、不真机运行样本；
- 候选只写进测试报告（JSON），样本字节不落盘；
- 不做网络请求、不写注册表/文件（模拟器里的 API 都是桩）。

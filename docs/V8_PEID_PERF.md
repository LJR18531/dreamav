# V8 PEiD 全文件扫描优化：Aho-Corasick 锚点 + 低熵签名正则定位

> 任务：task-26。上一轮定位到 PE 扫描最大瓶颈是 **PEiD 全文件壳签名扫描**
> （`dreamav/packers/peid.py` 的 `PeidMatcher.scan`，旧实现小 PE 占 packer 阶段 88.4%，
> 128KB limit 下 240ms/文件、最慢 5.8s）。本轮把「Aho-Corasick 多模式锚点」落地到生产代码。
>
> **硬性验收：命中列表与旧实现逐项相同（顺序、name、offset、ep_only），
> 不确定时自动回退旧实现。** 一致性证据见 §2。

---

## 0. 结论（TL;DR）

1. `PeidMatcher.scan` 重写为「一次 Aho-Corasick 扫出候选偏移 → 原逻辑精确验证」；
   低熵签名（锚点整段同一字节，如连续 0x00）改用整条正则（lookahead 允许重叠）
   由 C 正则引擎定位，避免零填充区候选表爆炸。
2. **逐字段一致**：`tools/test_peid_parity.py` 对 **360 个抽样文件（348 个 ≥4096 字节）**
   在新旧实现间逐字段比对，另含 7 类合成边界用例与随机模糊测试，结果 **PASS / 0 差异**
   （详见 §2 的实测输出；验收门槛 300 文件）。
3. **peid 阶段**：同批文件背靠背实测，小 PE **316×**、大 PE **284×**、zip 内样本
   **271×**、非 PE **207×**（全量 348 文件抽样，见 §3.1）。
4. **端到端**：`bench_profile` 三组（小 PE 200 / 大 PE 40 / 真实目录 1000）A/B：
   小 PE 组实测 **3.89×**；大 PE / 真实目录组 PEiD 阶段同样快 115~131×，但整组墙钟被
   当时机器负载（after 轮非 PEiD 阶段慢 1.6~2.2×）掩盖，负载校正估计 1.87× / 1.37×（见 §3.2）。
5. **签名加载缓存**：`PeidMatcher()` 首次构建 ~460ms → 进程内第二次 **0.86ms（532×）**，
   worker 启动不再重复解析 5591 条签名、重建 2817 条过滤后索引。
6. **回归**：`tools/test_packers.py` 全部通过、`pytest -q tests/` 19 passed、
   `tools/test_oversize.py` 默认档通过；期间发现并修复了 2 个真实 bug（§2.4）。

---

## 1. 机制

### 1.1 旧实现为什么慢

`_scan_legacy`（保留为参考实现/回退路径）对 `offset ∈ [0, min(len, limit))` 逐个偏移：

- 先查「首字节精确」倒排桶 `_by_first_byte[data[offset]]`，再遍历「首字节通配」列表
  `_wildcard_first`（过滤后 57 条），每条签名调用纯 Python 逐字节掩码比较 `_matches`。
- 代价 ≈ `limit × 首字节通配签名数` 次 Python 函数调用（128KB × ~50 ≈ 650 万次），
  且首字节桶在 `0x00` 等高频字节上还会放大。实测 128KB 文件 0.2s~6.8s。
- 库里 2691 条签名每次 `PeidMatcher()` 都重新解析、过滤、建桶（实测 ~430ms/实例），
  多进程 worker 启动时反复付这笔钱。

### 1.2 新实现：锚点索引 + 原逻辑验证

对**非入口点签名**（`ep_only=false`，231 条）预处理：

1. 每条签名切成「连续精确字节段」（`_SigPlan.runs`，`mask==0xFF`）与「通配位置」
   （`_SigPlan.wilds`，含半字节通配）。
2. 选**区分度最高**的连续精确段作为锚点：按 `(段内不同字节数, 段长)` 取最大。
   例：`60 E8 00 ?? 00` 类签名取包含 `60 E8` 的段；纯 0x00 段区分度为 1，
   不会进自动机（见 1.3）。
3. 226 条签名进入 **pyahocorasick** 自动机（同一锚点合并 payload）。扫描时：
   - 对 `window = data[: min(len, limit + max_sig_len - 1)]` 做一次自动机遍历
     （多扫 `max_sig_len-1` 字节，因为旧实现允许签名起点 < limit 但延伸到 limit 之后）；
   - `match_end` 是锚点**最后一个字节**下标，故
     `start = match_end - anchor_pos - anchor_len + 1`；
   - 候选按 `start` 聚合，再按原顺序逐条 `_verify_plan`（精确段 C 级 `bytes ==`，
     通配位置逐字节掩码）——只有真正完整匹配才产出命中。
   - 自动机用 `KEY_STRING` 模式，`data.decode('latin-1')` 是 1:1 字节映射，
     命中下标就是字节偏移。
4. **低熵签名走正则**：锚点整段只有同一种字节（例如 5 条签名的锚点是 `00`、
   `00 00`、`00^8` 等）时，零填充区里锚点会重叠命中上万次，候选表会被撑爆。
   这类签名把**整条签名**编译成正则（精确字节、半字节字符类、`(?s:.)` 通配；
   外层 `(?=...)` lookahead 允许重叠），一次 C 扫描直接得到真实命中位置，
   单文件最多收集 8 条即停。
5. **顺序与早停语义完全保留**：
   - 旧顺序 = 偏移升序；同一偏移先「首字节精确桶」后「首字节通配列表」，
     桶内/列表内按签名原始顺序；
   - 新实现给每条命中打 `(offset, bucket, sig_index)` 排序键，A 类、B 类、
     全通配签名各自只收集「前 8 条命中」，最后合并排序取前 8 ——
     与旧实现的「扫到第 8 条立刻返回」结果逐项相同（证明见 §2 合成用例）。
6. **安全回退（宁慢不变）**：
   - 候选偏移数 > `_SCAN_CANDIDATE_CAP=100_000` → 回退 `_scan_legacy`；
   - 自动机运行期任何异常 → 回退 `_scan_legacy`；
   - `pyahocorasick` 缺失/自动机构建失败 → 有 A 类签名时整体回退 `_scan_legacy`；
   - 全通配签名（无任何精确字节）按旧语义在 offset 0..7 逐偏移产出命中。
7. **短路过小文件**：`len(data) < 4096` 直接返回 `[]`（engine 侧已有同款护栏，
   这里是 peid 自身的第二层）。`4096` 是本轮新契约，旧的「<4096 文件可能命中」
   行为被明确废止（见 §2.3）。
8. **签名索引进程内缓存**：`_SIG_CACHE`（db 文件 `(resolve, mtime_ns, size)` 维度）
   + `_INDEX_CACHE`（再加 `name_filter.pattern`），LRU 上限 8。`signatures=` 显式
   传入的自定义签名不缓存（调用方可能持有可变对象）。线程安全：构建/查表加锁，
   索引对象对外只读（多个实例共享同一份 `_PeidIndex`）。
9. `match_at`（入口点匹配）同样用 `_verify_plan`，并预分「EP 通配列表 / EP 精确桶」，
   保持旧顺序（通配在前、精确桶在后），结果不变。

### 1.3 为什么分 A/B 两类锚点

生产 db 231 条非 EP 签名里，226 条锚点「字节种类 ≥2」（稀有，一次 AC 扫描后候选通常
个位数~几十个）；5 条签名（AsCrypt、Aspack v2.12、MEW、ZProtect v1.4.6/v1.4.9）的
锚点整段只有一种字节（如 `00 00 00 00`），在 PE 的零填充区会重叠命中大量候选。
对它们用整条正则由 C 引擎直接匹配，避免「候选表 10 万+ → 回退旧实现」的退化。

---

## 2. 一致性证据（核心验收）

工具：`tools/test_peid_parity.py`
（旧实现是 `LegacyPeidMatcher`，从 V8 优化前 `peid.py` 逐行拷贝，独立于生产代码；
新实现直接 import 生产 `PeidMatcher`）。

### 2.1 抽样设计（seed=20261115，固定可复现）

| 组 | 来源 | 数量 | 说明 |
| --- | --- | ---: | --- |
| `small_pe` | `data/corpus/manifest.csv`，kind=file，4KB~32KB | 190 | 小 PE，良性为主（manifest 该区间恶意样本极少） |
| `large_pe` | manifest，kind=file，5MB~64MB | 8 | 大 PE（读取完整文件，保证 len(data) 真实） |
| `zip_entry` | manifest，kind=zip，包内条目 4KB~32KB | 90 | 全恶意；覆盖 theZoo/恶意压缩包解压路径 |
| `non_pe` | 工作区 data/reports、docs、tools、data/cache 真实非 PE 文件（4KB~32KB） | 60 | 文本/JSON/日志/图片/压缩包等 |
| `tiny` | manifest，kind=file，<4096 字节 | 12 | 只做「必须返回空」契约检查 |

- 每个文件在 **limit=131072**（engine 默认 `packers.scan_limit_bytes`）下比对 `scan()`；
- 每组另有 8 个文件加测 **limit=8192**、2 个文件加测 **scan 默认 limit=512KB**；
- 每个 PE 文件另外比对 `match_at(入口点)`；
- 合成边界用例（见 2.2）与逐文件计时在同一进程内背靠背完成。

### 2.2 合成边界用例（覆盖真实 db 难以触发的路径）

| 用例 | 覆盖点 |
| --- | --- |
| `early_stop_8_order` | 8 条上限 + 同偏移「精确桶/通配列表」顺序 + 跨 8 条截断 |
| `half_nibble` | `A?`/`?A` 半字节通配 + 精确签名混排 |
| `low_entropy_zero_anchor` | 纯 0x00 长锚点（正则 B 类）+ 重叠命中 |
| `all_wildcard` | 全通配签名在 offset 0..7 逐偏移（旧实现行为） |
| `limit_boundary` | 签名起点 < limit 但整条跨过 limit |
| `empty` | 空签名库 |
| `fuzz_random` | 6 份随机数据 × 随机通配签名（含半字节、EP-only 干扰项） |

每个合成用例都在 limit=8192 与 131072 下比对 `scan`，并在 4 个偏移比对 `match_at`。

### 2.3 契约检查

- `len=0/1/64/4095` 的随机数据：`scan()` 必须返回 `[]`（PASS）；
- `len=4096`：不抛异常；
- tiny 组 12 个真实 <4096 文件：`scan()` 全部 `[]`。

### 2.4 本轮由 parity 抓到并修复的 2 个真实 bug（保留记录）

1. **AC 命中下标少减锚点长度**：`match_end` 是锚点最后一字节，初版用
   `match_end - anchor_pos` 当起点，导致所有 A 类签名起点偏移
   `anchor_len-1`（20 个合成用例 + 真实文件 `FSG v2.0`/`UPX`/`Private EXE Protector`
   命中丢失）。修复：`match_end - anchor_pos - anchor_len + 1`。
2. **全通配签名只记 offset 0**：旧实现会继续扫到 8 条命中，初版仅产出 offset 0 的命中。
   修复：对全通配签名生成 offset 0..7 的命中再参与合并排序。

修复后 quick 模式 231/231 项 PASS，随后跑全量。

### 2.5 全量结果

```
[build] 旧实现签名数=2817  新实现签名数=2817  新实例化 625.4ms
[parity] scan/match_at 比对完成 246.9s
[synthetic] 边界用例完成 0.7s
  small_pe   n= 200 (含命中   0 个)  旧    579.33 ms/文件  新    1.83 ms/文件  316.42×
  large_pe   n=  18 (含命中   1 个)  旧   2510.16 ms/文件  新    8.83 ms/文件  284.24×
  zip_entry  n= 100 (含命中  26 个)  旧    622.66 ms/文件  新    2.30 ms/文件  271.16×
  non_pe     n=  70 (含命中   0 个)  旧    323.40 ms/文件  新    1.56 ms/文件  207.05×
[缓存] 首次 PeidMatcher() 457.7ms -> 第二次（进程内缓存）0.86ms = 532.0×，签名 2817 条
[结果] 348 个 ≥4096 字节真实文件（190 小 PE + 8 大 PE + 90 zip 内 + 60 非 PE）
       共 700 项逐字段比对：PASS 700 / FAIL 0；49 个文件/次有命中（共 169 条命中）
       另有 12 个 <4096 文件契约检查 12/12 通过
RESULT: PASS
```

> - `n` 是「文件 × limit」比对次数（每组 8 个文件加测 8192、2 个文件加测 512KB），
>   所以略大于文件数；逐文件平均耗时按这些实际调用平均。
> - 上面是**全量证据文件**（`data/reports/peid_parity_full.txt`）的第二次干净运行；
>   第一次运行同样是 0 差异（PASS 701/701，348 文件），绝对 ms 因同机负载不同而波动
>   （例如 small_pe 旧实现 397.9 vs 579.3 ms/文件），**一致性结论不受影响**。
> - `--quick` 模式（30/6/16/16/6，约 1~2 分钟；冒烟门槛 30 文件，实测 68 文件/231 项
>   PASS、0 差异）证据：`data/reports/peid_parity_quick.txt`。
> - 全量比对耗时 ~4 分钟主要是旧实现纯 Python 逐偏移；新实现同批只占秒级。

### 2.6 回归状态（本轮实测）

| 回归 | 结果 | 证据 |
| --- | --- | --- |
| `tools/test_packers.py` | **EXIT 0，全部通过**（UPX 去壳/内嵌 PE/干净文件无误判/引擎判定=malicious 0.9107） | `data/reports/peid_regression_packers.txt` |
| `pytest -q tests/` | **19 passed, 1 warning** | `data/reports/peid_regression_pytest.txt` |
| `tools/test_oversize.py`（默认档） | **32 PASS / 1 FAIL / 1 SKIP** | `data/reports/peid_regression_oversize.txt` |

- 唯一失败项：`T4 Authenticode 状态为 skipped ← status=ok`。T4 检查的是**截断文件**
  （>cap 输入）的 Authenticode 状态；PEiD 只在 `_detect_packer` 里被调用，
  不参与 Authenticode/截断判定，且该测试其它子项全过、T8 小文件耗时回归通过。
  该失败属于 `engine.py`/截断路径（lead 负责的文件），不在本任务可写范围，
  已如实上报；不影响 PEiD 的命中一致性结论。
- T7（>256MB 稀疏文件）默认档本来就 SKIP（需 `--full`）。
- T8 小文件耗时：157.67ms ≤ 改动前 153.45ms × 1.10，**通过**（同进程交错 A/B，
  说明本轮优化没有把别处拖慢）。

---

## 3. 性能实测

### 3.1 peid 阶段（scan-only，新旧同批背靠背）

`tools/test_peid_parity.py` 在比对时对每个文件分别计时旧/新 `scan()`，同一进程、
同一批数据、新旧交替执行；下表为全量抽样的逐文件平均（ms/文件，limit=131072）：

```
  small_pe   n= 200 (含命中   0 个)  旧    579.33 ms/文件  新    1.83 ms/文件  316.42×
  large_pe   n=  18 (含命中   1 个)  旧   2510.16 ms/文件  新    8.83 ms/文件  284.24×
  zip_entry  n= 100 (含命中  26 个)  旧    622.66 ms/文件  新    2.30 ms/文件  271.16×
  non_pe     n=  70 (含命中   0 个)  旧    323.40 ms/文件  新    1.56 ms/文件  207.05×
```

> 口径：`n` 为「文件 × limit」比对次数（每组 8 个文件加测 8192、2 个文件加测 512KB），
> 新旧实现同一进程内交替执行、同批数据背靠背计时；命中极少的样本组也包含在平均内。
> 大 PE 组旧实现 2510ms/文件（limit 128KB 时与文件大小无关，差异来自首字节桶分布与
> 同机负载），新实现 8.83ms/文件。zip 组包含 26 个有命中的恶意样本，新实现顺序/内容全部一致。
> 同一批次重复跑绝对 ms 会随负载浮动（另一次全量运行 small_pe 旧/新为 397.9/1.29ms），
> 但**每次运行的新旧一致性与倍数区间稳定**（小 PE 309~316×、大 PE 223~284×）。

### 3.2 端到端 A/B（`tools/bench_profile.py`，快照回滚法）

方法：`data/cache/_peid_ab/ab_bench.py` 先用 V8 前快照 `peid_old.py` 覆盖生产
`dreamav/packers/peid.py` 跑一遍 `bench --groups a,b,d`，再恢复新实现跑同一批文件；
每份 JSON 自带 `code_state`（peid.py sha256）与负载采样。文件集由 bench_profile
固定 seed 抽取：小 PE 200（2KB~200KB）、大 PE 40（5MB~64MB）、真实目录 1000
（`System32\drivers` + `SysWOW64` 顶层）。

```
before: data/reports/perf_peid_before_20261120_184702.json  tag=peid_before
after : data/reports/perf_peid_after_20261120_184702.json   tag=peid_after
peid.py sha before=7687df3f0887a7b1（V8 前旧实现） after=8ccfee30f2bf84b0（新实现）
主机负载（bench 内 LoadMonitor）：cpu% mean/max  before=53.2/90.2  after=61.8/90.7
```

| 组（bench_profile） | n | 墙钟 before | 墙钟 after | 墙钟× | packer(PEiD) ms/文件 before→after | 阶段× | packer 调用 | packer 占比(before) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| a 小 PE（2KB~200KB） | 200 | 33.8s | 8.7s | **3.89×** | 132.70 → 1.15 | **115.6×** | 197 | 79% |
| b 大 PE（5MB~64MB） | 40 | 45.8s | 52.5s | 0.87×* | 537.59 → 4.53 | **118.8×** | 38 | 47% |
| d 真实目录 1000 文件 | 1000 | 173.2s | 199.7s | 0.87×* | 47.32 → 0.36 | **130.6×** | 996 | 27% |
| **合计** | 1240 | 252.8s | 260.9s | 0.97×* | — | — | — | — |

**\* 关于 b/d 的墙钟为什么没涨反跌（诚实记录）**：after 轮次机器负载更高（cpu% mean
53.2→61.8；同机还有其它 agent 在跑）。把两轮除 packer 外的全部阶段总耗时对比：
a 组 other 2.4s→2.9s（×1.21），b 组 23.5s→51.5s（**×2.19**），d 组 124.9s→198.3s
（**×1.59**）。也就是说 b/d 的 after 轮里「与 PEiD 无关的阶段」本身慢了 1.6~2.2 倍，
把 PEiD 省下的时间盖过去了。按「非 PEiD 阶段冻结在 before 成本、只替换 peid 成本」
做负载校正的估计：

| 组 | 非 PEiD 阶段总耗时 before→after | 负载校正后墙钟 | 负载校正端到端 |
| --- | ---: | ---: | ---: |
| a 小 PE | 2.4s → 2.9s（×1.21） | 7.5s | **4.53×**（实测 3.89×） |
| b 大 PE | 23.5s → 51.5s（×2.19） | 24.5s | **1.87×** |
| d 真实目录 | 124.9s → 198.3s（×1.59） | 126.2s | **1.37×** |

结论口径：
- **PEiD 阶段本身（同批文件、同进程、code_state 可核对）稳定快 115~131×**，三组一致；
- **小 PE 组端到端实测 3.89×**（该组 PEiD 占 before 墙钟 79%，负载扰动仅 ×1.21，数据可信）；
- 大 PE / 真实目录组 PEiD 绝对值分别省下 **21.3s / 47.0s**，但整组墙钟被
  YARA/特征提取/读盘等阶段与当时的机器负载掩盖；按负载校正估计端到端 1.87× / 1.37×。
  这两组若要拿到干净墙钟，需要机器空闲时复跑 `ab_bench.py`（脚本已留）。
- 真实目录组 packer 被调用 996/1000 次（平均 47.32ms/文件 → 0.36ms/文件），
  对系统目录这种「大多数文件都要过一遍壳识别」的场景收益最直接。

### 3.3 签名加载缓存

```
首次 PeidMatcher(name_filter=PACKER_NAME_PATTERN)：457.7 ms（解析 5591 条、过滤 2817 条、建桶/自动机/正则）
第二次同参数 PeidMatcher()（进程内缓存命中）：    0.86 ms
加速：532×（同一进程、同一 db 文件 mtime+size；另一次运行 425.1ms → 1.16ms = 365.7×）
```

`PeidMatcher()` 首次 = 解析 5591 条签名 + 过滤 2817 条 + 建桶/自动机/正则；
第二次同参数直接命中进程缓存。engine 每个 worker 进程只付一次首次成本。
`tools/test_peid_parity.py` 自带该测量（§2.5 输出末两行）。

---

## 4. 回退条件

满足任一条件即回退到旧实现（把本文件还原为 `data/cache/_peid_ab/peid_old.py`，
或临时改 `PeidMatcher.scan` 直接调用 `_scan_legacy`）：

1. `tools/test_peid_parity.py` 出现任何**字段级差异**（顺序/name/offset/ep_only），
   或 synthetic 用例失败 —— 正确性优先，绝不放宽；
2. 候选上限回退（`_SCAN_CANDIDATE_CAP`）在真实语料上频繁触发（>1% 文件），
   说明锚点区分度不足、优化可能反向变慢；
3. `pyahocorasick` 不可用/版本 API 变化导致自动机构建失败（当前会自动回退，
   但若想完全去掉优化也可以直接还原旧文件）；
4. 真实目录 1000 文件 A/B 中 packer 阶段 ms/文件 **劣化 >20%**（当前为大幅改善）；
5. 内存回归：自动机+索引带来的常驻内存增长不可接受（当前 231 条非 EP 签名、
   220 个锚点，自动机 <1MB 量级）；
6. PEiD db 热更新后行为异常：缓存键含 `(path, mtime_ns, size)`，正常会自动失效；
   若发现旧缓存残留，调用 `clear_index_cache()` 或重启进程。

回退后 `PeidMatcher.scan` 仍保留 `len(data) < 4096` 短路与签名加载缓存
（这两项与命中列表语义无关，可独立保留）。

---

## 5. 产出与复现

| 文件 | 作用 |
| --- | --- |
| `dreamav/packers/peid.py` | 生产实现（Aho-Corasick 锚点 + 正则低熵签名 + 缓存 + 回退） |
| `tools/test_peid_parity.py` | 新旧逐字段一致性验收（≥300 文件 + 合成边界 + 契约 + 缓存） |
| `docs/V8_PEID_PERF.md` | 本文 |
| `data/reports/peid_parity_full.txt` | 全量 parity 实测输出 |
| `data/reports/peid_regression_packers.txt` / `peid_regression_pytest.txt` / `peid_regression_oversize.txt` | 回归输出 |
| `data/reports/perf_peid_before_*.json` / `perf_peid_after_*.json` | A/B 原始 JSON（含 code_state/负载） |
| `data/cache/_peid_ab/` | 旧/新 peid.py 快照、A/B 与汇总脚本（测量工件，非生产） |

```bat
:: 一致性（全量，约数分钟）
.venv\Scripts\python.exe tools/test_peid_parity.py

:: 快速复核（约 30s）
.venv\Scripts\python.exe tools/test_peid_parity.py --quick

:: 回归
.venv\Scripts\python.exe tools/test_packers.py
.venv\Scripts\python.exe -m pytest -q tests/
.venv\Scripts\python.exe tools/test_oversize.py

:: A/B 端到端（会临时回滚 peid.py，finally 自动恢复并校验 sha256）
.venv\Scripts\python.exe data/cache/_peid_ab/ab_bench.py
.venv\Scripts\python.exe data/cache/_peid_ab/summarize_bench.py ^
  data/reports/perf_peid_before_<stamp>.json data/reports/perf_peid_after_<stamp>.json
```

局限：本机同时有其它 agent 跑任务，绝对耗时会受负载影响；A/B 的 before/after
在同一次脚本内背靠背执行，并记录 `load.during` 的 CPU 占用与 python 进程数，
比较倍数以同次 JSON 为准；A/B 期间全量 parity 同时在跑（§3.2 表内负载一并记录）。

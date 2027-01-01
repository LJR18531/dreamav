# Anvil-SAMS 评估：能否替换 PEiD 的 pyahocorasick 锚点匹配

> 日期：2026-12-11（本机实测）
> 任务：只做研究与测量——读源码、编译可选 DLL、在真实文件上做基准、定位静态启发式扫描耗时大头。
> 边界：**未修改 `dreamav/` 任何文件、未改测试、未打包、未动版本号**。所有实验代码在
> `tools/bench_peid_match.py`（新文件）与 `artifacts/anvil/`（研究材料）下。

---

## 0. 结论（TL;DR）

1. **不集成 Anvil-SAMS。** 它的收益要么不足以抵消成本，要么只能用「自编译 MINT 许可 DLL」
   换到：
   - 只把 SAMS 当 A 类锚点定位器：PEiD `scan` **19.36 → 11.19 ms/文件（1.73×）**，
     203 个真实文件逐条一致；但同等收益用**已安装的 yara-python** 也能拿到
     （**1.74×**，零新依赖、零新许可）。
   - SAMS 的 `MaskedEngine`（PEiD 掩码签名专用 API）能做到 **5.60 ms/文件（3.46×）**，
     203/203 文件 top-8 一致；但这需要把 `src_sams.cpp` 用 MSVC 自己编成 DLL
     ——上游 release 只有 V0.1 源码 tar.gz，**没有 Windows 预编译**；MINT + CODE
     许可是逐文件互惠（改过的源文件必须继续用该许可并公开）、要求保留版权/许可副本，
     且没有版本化 ABI、没有上游测试/审计。评估结论：**不引入**。
   - 纯 Python 复刻同款混合自动机：**0.45–0.59×，更慢**（Python 每字节解释开销）。
2. **真正更划算的替代方案（不需要任何新依赖/新许可）**：把 PEiD 全部 534 条非入口点
   签名整体编成 **YARA hex string**（`??`、`?F` 原生支持 PEiD 通配），一次
   `yara.match()` 同时完成 A 类锚点与 B 类低熵签名的整条校验：
   **19.36 → 1.12 ms/文件（17.23×）**，203/203 文件 top-8 逐条一致；
   另外 534 条签名逐条「植入零填充文件」的对拍 **534/534 一致**（含 4 条半字节通配签名）。
   YARA 编译规则一次性 **18.7 ms**（534 条，规则源 162,547 B）。
3. **PEiD 现状的耗时结构**（200 个 `.sys`，每次 scan 中位数 20.07 ms）：
   - A 类 pyahocorasick 锚点扫描 **9.56 ms（49%）**；
   - 候选验证只占 **~0.2 ms（1%）**——V8_PERF 建议的「候选偏移 → 只验证子集」
     **现状已经实现**（`peid.py:_scan_indexed` 的 `candidates[start]`），没有多少剩余收益；
   - B 类 6 条低熵签名的整条正则 **9.57 ms（49%）**，而且在这 200 个文件上
     **一个命中都没有**（纯成本）。
4. **静态启发式链路的大头不是 PEiD，而是 YARA**：同批 200 个文件
   YARA **33.27 ms/文件（37.9%）** > PE 特征提取 28.76（32.8%）> PEiD 19.36（22.1%）
   > keyword_hits 6.32（7.2%）。`packed.yar` 单独就占 YARA 的 **32.38 / 33.27 = 97%**
   （base64 正则）。大文件上 YARA 完全主导：41.7 MB 的 `url_blacklist.json`
   单文件 YARA **10.01 s**（PEiD 19.48 ms、features 170 ms 可以忽略）。
5. **顺带发现（实测，非本次改动）**：`dreamav/rules/yara_engine.py` 的「非 MZ 跳过
   packed.yar」优化当前**没有生效**：`rule_file_is_mz_gated(E:\le\rules\packed.yar)`
   返回 `False`，`YaraEngine.describe()` 里 `mz_gated_rule_files=[]`、
   `non_mz_ruleset=false`。原因见 §4.3：当前规则把 `and` 写在 `uint16(0) == 0x5A4D`
   的下一行，而 `_MZ_GATE_RE`（`yara_engine.py:56`）只接受同一行 `and` 或条件在
   此处结束。后果：非 PE 大文件仍然付 packed.yar 的 base64 正则钱（41.7 MB JSON 10.0 s）。
6. **端到端触发比例（实测，良性样本）**：200 个系统驱动只有 **1.0%（2/200）** 会走
   `peid.scan`（EP 命中 5、`looks_packed` 2），30 个良性安装包 **0/30**。按此折算，
   PEiD 替换在静态启发式链路上只有 **1.003×**；即使 100% 触发，上界也只有 **1.26×**
   （YARA masked）/ **1.19×**（SAMS masked）。详见 §5.1。因此「17×/3.5×」是
   **每次 scan** 的收益，不是端到端收益。

---

## 1. 方法与口径

**机器**：Windows 11（10.0.26200），18 逻辑核；Python 3.12.4；pyahocorasick 2.3.1（C 扩展
`ahocorasick.cp312-win_amd64.pyd`）、yara-python 4.5.4、pefile 2024.8.26、numpy 2.5.4。
测量时同机可能有其它进程，JSON 里记录纯 Python 忙等探针 `cpu_probe_ms=76.1`（本次）。

**工具**：`tools/bench_peid_match.py`，一次运行同时测：

| 变体 | 说明 |
| --- | --- |
| `peid.scan (product)` | 现状 `PeidMatcher.scan(data, limit=131072)` |
| `anchor only (AC)` | 只跑 A 类锚点定位（pyahocorasick `iter` + 候选表），不验证 |
| `anchor only (YARA)` | 501 条锚点编成一条 YARA rule 定位，不验证 |
| `anchor only (SAMS DLL)` | 编译出的 `anvil-sams.dll`（ctypes）定位锚点，不验证 |
| `anchor only (SAMS py)` | 纯 Python 复刻 SAMS 表示法定位锚点 |
| `scan via AC (control)` | 用可插拔定位器**逐行复刻** `_scan_indexed`（A+B+全通配+8 条上限），验证复刻正确性 |
| `scan via YARA` / `scan via SAMS DLL` | 同上，只替换 A 类定位器 |
| `scan via SAMS py` | 同上，纯 Python 定位器；**必须与现状命中列表逐条一致**（203/203 通过） |
| `scan via SAMS masked (C)` | 用 `AnvilSamsCreateMasked` 把 534 条非 EP 签名（含 B 类）整体交给 C |
| `scan via YARA masked (C)` | 把 534 条非 EP 签名整体编成 YARA hex string（零新依赖） |
| `B class only (regex)` | 只跑 6 条低熵正则锚点（+全通配）的耗时 |
| `match_at (EP)` | 入口点签名匹配（现状 `match_at`） |

**文件集**（JSON 里逐文件记录路径/字节数）：

- **驱动**：`C:\Windows\System32\drivers` 下 **480 个** MZ 且 ≥4096 B 的 `.sys`，按
  *(size, name)* 排序后等距抽 **200 个**；合计 **63,435,528 B**，中位数 131,072 B，
  p90 589,824 B，最大 6,228,848 B（`RTKVHD64.sys`）。
  > 说明：目录里最大的 59.1 MB 文件是 `RTAIODAT.DAT`（不是 `.sys`、首字节也不是 MZ），
  > 不在 PE 文件集内，避免用非 PE 数据污染 PEiD 结论。
- **仓库大文件**：`release-0.14.3-r60/dist/DreamAV/DreamAV.exe`（29.9 MB，PE）、
  `.../_internal/unicorn/lib/unicorn.lib`（49.9 MB，非 PE）、
  `.../data/rules/url_blacklist.json`（43.7 MB，非 PE 文本）。

**口径**：同一份 `bytes` 上每个变体重复 `--repeats 3` 取**中位数**（纯 Python SAMS 1 次、
YARA/特征/pefile 1 次；SAMS masked/YARA masked 3 次）。PEiD 的 `limit` 用产品配置
`packers.scan_limit_bytes=131072`，窗口与 `_scan_indexed` 相同（多扫 `max_sig_len-1=751` B）。
**基准对 200 个文件无条件调用 `scan`**；产品只在 `looks_packed` 时调用，所以这里是
「每次 scan 的成本」，不是端到端占比。

**代码/规则指纹**（JSON `meta.code_hashes`）：

```
dreamav/packers/peid.py           11abd4b00bbacc735c93ce04d4e65cee381654552c93eb2182c8d8cdd9968f9c
dreamav/features/pe_features.py    9dc768d2ce704ffd11525619f1197a6eee25e94c3429372ec56405e17847c3f2
dreamav/rules/yara_engine.py       05c5d337087e8a3f298daf971e79a7a1fbc7edb65879750efc7fe14b9fd24a03
data/rules/peid/userdb.txt         b57cb7732a5c8a55bf64437c62b584de9038cbc08cb9142ea4592532f0112c6c
E:\le\rules\packed.yar             74aa848cedde4672abb1ff5b3820402d790f0b9e79069860f4e268b2c36de3d1
```

复现命令：

```powershell
.venv\Scripts\python.exe tools\bench_peid_match.py --help
.venv\Scripts\python.exe tools\bench_peid_match.py `
    --limit-sweep --limit-sweep-files 60 --b-class-detail `
    --json-out data/reports/peid_match_bench_anvil_20261211.json
# 快速版本（30 个驱动、不测仓库大文件）：
.venv\Scripts\python.exe tools\bench_peid_match.py --quick
```

---

## 2. Anvil-SAMS 到底是什么（源码事实）

仓库：<https://github.com/LoveProgrammingMint/Anvil-SAMS>，`master` 单 commit
`c373eb2a`（2026-12-06），整仓约 10 KB，只有 `src/sams.cpp`（35,805 B）、
`include/anvil-sams/sams.hpp`（1,696 B）、两个 LICENSE、`CMakeLists.txt`、
`MINT-COMPONENTS.toml`；**没有 README、没有测试、没有基准**。release 只有 `V0.1`，
唯一资产是 31,076 B 的 `anvil-sams.tar.gz` 源码包，**没有 Windows DLL**。

### 2.1 节点与转移的存法

`src_sams.cpp:388-394` 的节点记录是 4×`uint32`（16 B）：

```cpp
struct Node { uint32_t a, b, c, aux; };
```

`aux` 低 2 位是 tag（`:18-20`）：

| tag | 存法 | 每字节转移成本 |
| --- | --- | --- |
| `TagRow`(0) | 该节点拥有 **256×int32 的稠密行**（`a` = 行基址）；只有 BFS 前 4096 个节点（`FRONTIER_ROWS`，`:16`）有行 | 一次数组索引 |
| `TagInline`(1) | 该节点相对「共享回退行」只有 **1–2 个不同转移**；标签塞在 `aux` 的 bit2..9 / bit10..17，目标放 `b`、`c` | ≤2 次字节比较 |
| `TagBitmap`(2) | 该节点有 >2 个不同转移：4×`uint64` 256 位图（在全局 `global_`，`b` 是字索引）+ rank/select 的紧凑目标数组（`c` 是槽起点） | 位测试 + 最多 3 次 `popcount` + 一次索引 |

**关键设计（第一次读很容易漏）**：非 frontier 节点的位图不是「自己的出边」，而是
「自己的出边 ∪ `fail[node]` 的位图」——构建时从失败节点继承（`:250-264`）：

```cpp
bitmap[node*4+w] = bitmap[back*4+w];     // back = fail[node]
for (edge of node) bitmap[node*4 + (byte>>6)] |= 1ull << (byte & 63);
```

位图里每个字节都存了**精确目标**（自己的子节点，或 `Step(fail[node], byte)`，
`:482-486 EdgeTarget`）；位图外的字节走「共享 anchor 行」。也就是说：**每个节点只存
「相对某个共享稠密行的差异」**，而不是完整的 256 项转移表。

### 2.2 失败链与 anchor 行（为什么是正确的）

- 前 4096 个 BFS 节点（根 + 浅层高频节点）各有一行 `256×int32`；非 frontier 节点
  `anchor[node] = anchor[fail[node]]` 沿失败链继承一个 frontier 祖先的行（`:286-293`）。
- 对 frontier 节点 `R`，`FillRow` 把行填成**完整转移** `δ(R, c)`：先复制
  `Step(fail[R], c)`，再用自己的子边覆盖（`:488-502`）。
- 对非 frontier 节点 `X`，位图里出现的字节总能在紧凑目标里拿到精确
  `δ(X,c)`（自己的子边或 `δ(fail[X],c)`）；位图外的字节，沿整条失败链都没有对应
  子边，`δ(X,c)` 就等于 `anchor` 行的值。归纳下来 `Step` 不需要像教科书 AC 那样
  每字节 `while` 爬 `fail` 链，**匹配期没有失败链循环**（`:403-435`）。
- 失败链本身只在构建期用：BFS 逐层求 `fail`（`:125-151`），`FindChild` 是
  排序后的 `(bytes_, nodes_)` 上的二分查找（`:75-87`），最坏情况仍可能爬链，见 §2.7。

### 2.3 输出与过滤

- 每个终态节点有自己的输出（打包成 `(length<<32)|pattern_id`）；`merge_outputs=1` 时
  `MergeOutputs`（`:166-190`）按 BFS 顺序把 `fail` 链上的输出并进每个节点，扫描时
  一次查表就能拿到「所有以当前位置结尾的模式」。
- `out_bits_`（`:352-360`）是 1 bit/节点的输出过滤位图：节点数 ≥65536 且带输出节点
  ≤一半时启用，扫描时先测一位再取输出，省掉大多数空节点的输出数组访问。
- `SelectHot`（`:437-480`）：节点数 ≥65536 且调用方给了 sample + `hot_rows>0` 时，按
  sample 上的访问频次挑最热的 `hot_rows` 个深层节点，给它们也铺稠密行。**PEiD 锚点集
  只有 25,876 个节点，低于 65536 阈值，这条路径不会启用**（实测 `hot_rows=0`）。

### 2.4 匹配主循环：多 lane 交错

`Dispatch`（`:547-556`）按文本长度把扫描切成最多 16 条独立 lane（`Rounds<C>`，
`:558-618`）：每个 lane 从自己的起点前 `window=max_pattern_len` 字节处开始重建状态
（`:581-587`），然后 16 个状态机**交错推进**。这样 16 条独立的随机访存链能同时挂在
CPU 的多个 outstanding load 上，掩盖 `targets_`（4.2 MB）的 L2/L3 延迟；每条 lane
的 step 仍是 O(1) 查表。`window` 大时有启动开销：本机 PEiD `max_pattern_len=752`，
16 条 lane 的预扫最多 16×752=12,032 B，对 131,823 B 窗口约 **9%** 的额外步数
（估算，未被单独计时）。

### 2.5 MaskedEngine（PEiD 形状的 API）

`:632-805` 的 `MaskedEngine` 接收「每条签名逐字节的 256 位允许集合」（4×`uint64`/字节）。
它为每条签名挑**最长的单字节连续段**作 atom（`:656-688`），把 atom 集合交给内部
`SamsEngine`（atom 自动机）；命中 atom 后在 C++ 里按允许集合逐字节校验整条签名
（`:785-796`）。没有 atom 的签名走 `noatom_` 的全偏移暴力校验。PEiD 的 534 条非 EP
签名里 **noatom=0**（atom 长度 min 1 / 中位数 35.5 / p90 138 / max 752），所以这条路
能覆盖整个 PEiD 扫描（包括 B 类低熵签名）。
**注意线程安全**：`MaskedEngine::Scan` 会写成员 `hits_`/`atom_hits_`（`:710-745`），
不是线程安全的；`SamsEngine::Scan` 是 `const`、只用局部数组，才是线程安全的。

### 2.6 与 Aho-Corasick 的对比

| | AC 稠密表 | AC 稀疏 goto（pyahocorasick 的实现） | Anvil-SAMS |
| --- | --- | --- | --- |
| 每状态转移 | 256×int32（1 KB/状态），一次索引 | 子边链表/有序结构，按出边数线性或 log 查找；失败要走 `fail` 链 | 浅层 4096 节点 256 行；深层存差异（inline ≤2 / 位图+rank-select），**匹配期无 fail 循环** |
| PEiD 锚点集内存 | 25,876×1 KB ≈ **25.3 MiB** | 未暴露；O(节点+边)，约几 MiB | **4.84 MiB**（实测 DLL `MemoryBytes`，公式见 §2.7） |
| 构建 | O(总字节) 填表 | O(总字节) 插入 | 额外 4096×256 行填充（约 1M 次 step）+ 失败链继承位图 |
| 最坏情况 | 内存爆（字母表大/模式多） | 每字节多次指针追逐；root 出边多时尤其慢 | 深层高扇出节点走位图路径（popcount×3）；构建期失败链仍可能爬链、`MergeOutputs` 对「模式互为后缀」会放大 |
| 线程安全 | 读安全 | 读安全 | `SamsEngine` 读安全；`MaskedEngine` 不是 |

**实测的「快在哪」**（PEiD 锚点定位，131,823 B 窗口，200 驱动均值）：

| 实现 | 均值 | 折合 ns/字节（估算） |
| --- | ---: | ---: |
| pyahocorasick 锚点定位 | 9.56 ms | ≈ 72.6 |
| YARA 锚点定位 | 1.22 ms | ≈ 9.3 |
| SAMS DLL 锚点定位 | 0.78 ms | ≈ 5.9 |

pyahocorasick 是 C，但它的 goto 是**稀疏链表**；PEiD 锚点集的 root 有 94 个不同首字节，
随机/PE 字节在浅层频繁失败，每次失败都要沿出边链表找 + 爬 fail，所以 131 KB 要 9.6 ms。
SAMS 把这部分换成浅层稠密行（一次 int32 索引）+ 深层小扇出（inline ≤2 / 位图），
再叠 16 lane 交错，才拿到 0.78 ms。**这是实现级常数差异，不是算法复杂度差异**
（两者匹配都是 O(n + 命中数)）。

### 2.7 构建复杂度与内存（按源码公式）

设 `N`=trie 节点数、`F=min(N+1,4096)`、`S`=非 frontier 且位图 popcount>2 的节点的
rank 之和、`B`=这些节点的个数、`O`=合并后的输出条目数，则

```
M ≈ N*16                       # Node 记录
  + (F*256 + S)*4              # frontier 行 + rank/select 紧凑目标
  + B*32                       # 每个位图节点的 4×uint64
  + ceil(N/64)*8 + N*8         # out_bits + (offset,count) 元数据
  + O*8                        # 输出池
```

PEiD 锚点集实测：`N=25,876, F=4,096, S=2,258, B=340, O=616` →
**4,843,408 B**，与 DLL 自报的 `MemoryBytes()` **逐字节相同**；稠密行等价是
`N*256*4 = 26,497,024 B`，**5.47×**。构建时间：DLL 10.2 ms，纯 Python 复刻 258 ms
（Python 复刻主要是 4096×256 的 Python 循环，不代表 C++ 构建）。

复杂度方面：trie 插入用线性扫当前节点邻接表的 `Child`（`:89-100`），
`BuildFail` 每条边二分 `FindChild` + 可能的 fail 爬链（`:125-151`），
`MergeOutputs` 对每个节点 `memcpy` 整条合并输出（`:166-190`）。**最坏情况不是严格线性**：
失败链爬升和输出合并都可能被「长模式 / 互为后缀的模式集」放大；对 PEiD 的 501 条长锚点
实测没问题，但作为通用库需要压力测试。扫描是 O(n)，每字节常数见 §2.4。

### 2.8 「32B 串、内存非线性增长」怎么解释

仓库里**没有**这张图/基准数据，无法核实原始测法（只有 10 KB 源码，无 README/bench）。
按源码公式可以给出三个结构性原因（**推断**，不是对原图的复现）：

1. **固定 4 MiB 的 frontier 行**：`F*256*4 = 4,194,304 B` 与模式数无关。模式集小时
   它占主导，所以「总内存/模式数」会随模式数增加而下降，看起来是凸曲线/非线性。
   实测（Python 模型，按源码公式）：256 字母表 8 B 随机串，500 条时 SAMS
   3.73 MiB **反而略大于**稠密表 3.64 MiB；4,000 条时 4.68 vs 27.46 MiB。
2. **前缀共享**：32 B 随机串在 256 字母表下几乎不共享前缀（节点≈32×N），在 4 字母表下
   共享明显（同样 4,000×32 B：124,122 vs 107,293 节点），内存曲线取决于字母表/串长。
3. **`S`（失败链继承的差异位图）**：每个非 frontier 节点存的是整条 fail 链的差异字节集合，
   深 trie/高扇出结构会让 `S` 增长，且上界是 256/节点；这不是简单的「每模式常数」。

实测 scaling（`artifacts/anvil/scaling.py`，纯 Python 按源码公式推算，非 C++ 运行时）：

| 字母表 | 串长 | 模式数 | 节点 | SAMS MiB | 稠密 MiB | SAMS B/模式 | 稠密 B/模式 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 | 32 | 500 | 15,721 | 4.37 | 15.35 | 9,155 | 32,197 |
| 256 | 32 | 1,000 | 31,246 | 4.73 | 30.51 | 4,956 | 31,996 |
| 256 | 32 | 2,000 | 62,227 | 5.45 | 60.77 | 2,856 | 31,860 |
| 256 | 32 | 4,000 | 124,122 | 6.89 | 121.21 | 1,805 | 31,775 |
| 4 | 32 | 4,000 | 107,293 | 6.56 | 104.78 | 1,721 | 27,467 |
| 256 | 8 | 500 | 3,723 | 3.73 | 3.64 | 7,814 | 7,625 |
| 256 | 8 | 4,000 | 28,119 | 4.68 | 27.46 | 1,226 | 7,199 |

结论：**总内存对节点数近似线性 + 固定 4 MiB**；所谓非线性更可能是「固定成本摊销 /
前缀共享 / 失败链差异集合」叠加的观感，而不是算法级超线性增长。若上游要证明「非线性」，
需要公开它的测法与数据（仓库里没有）。

---

## 3. 实测：PEiD 各变体（200 个驱动，ms/文件）

`--repeats 3` 取中位数；YARA/纯 Python 变体见口径。**203/203 = 200 驱动 + 3 仓库大文件**
的 top-8 命中逐条一致（顺序、name、offset、ep_only 全同）。

| 变体 | 均值 | 中位 | p90 | vs 现状 | 203 文件一致 |
| --- | ---: | ---: | ---: | ---: | ---: |
| **现状 `peid.scan`** | **19.36** | 20.07 | 24.72 | 1.00× | — |
| 只定位：pyahocorasick 锚点 | 9.56 | 9.88 | 13.19 | 2.02× | — |
| 只定位：YARA 锚点（501 串） | 1.22 | 1.27 | 1.72 | 15.87× | — |
| 只定位：SAMS DLL | 0.78 | 0.76 | 1.21 | 24.70× | — |
| 只定位：SAMS 纯 Python | 32.55 | 33.73 | 42.00 | 0.59× | — |
| 完整 scan：AC 复刻（对照） | 19.47 | 19.71 | 25.13 | 0.99× | 0/203 不一致 |
| 完整 scan：YARA 锚点 | 11.12 | 12.58 | 15.22 | 1.74× | 0/203 不一致 |
| 完整 scan：SAMS DLL 锚点 | 11.19 | 12.38 | 15.24 | 1.73× | 0/203 不一致 |
| 完整 scan：SAMS 纯 Python | 42.04 | 44.14 | 53.95 | 0.46× | 0/203 不一致 |
| **完整 scan：SAMS MaskedEngine** | **5.60** | 5.91 | 8.06 | **3.46×** | 0/203 不一致 |
| **完整 scan：YARA 整签名** | **1.12** | 1.20 | 1.47 | **17.23×** | 0/203 不一致 |
| 只跑 B 类（6 条低熵正则） | 9.57 | 10.88 | 13.12 | — | — |
| `match_at`（入口点） | 0.07 | 0.06 | 0.09 | — | — |

**候选统计**（200 文件）：候选偏移均值 106、中位 85、最大 866；实际验证次数均值 100、
最大 393；`_SCAN_CANDIDATE_CAP=100000` 的回退 **0 次**；103/200 个文件有命中
（8 个文件命中 8 条上限），B 类在这 200 个文件上**验证成功 0 条**。

**解读**：

- 把 A 类锚点从 pyahocorasick 换成 SAMS DLL/YARA 后，`scan` 只从 19.36 → 11.1 ms：
  因为 **B 类正则 9.57 ms 没动**。SAMS 的"锚点 24.7×"只在锚点段成立，端到端被 B 类吞掉。
- 「候选→只验证子集」的剩余收益：`19.36 - (9.56 + 9.57) ≈ 0.23 ms`（约 1%）——
  现状 `_scan_indexed` 已经是候选表 `dict[start][sig_idx]`，**V8_PERF §7.1 建议的这条已实现**。
- SAMS 纯 Python 复刻 0.46–0.59×：表示法对 Python 不友好（每字节 tag 分支 + 位图
  popcount + 索引），证明「SAMS 快」只在 C/C++ 实现下成立。
- 完整 scan 的 203 文件一致性说明：**可插拔定位器复刻没有语义偏差**；SAMS 的
  `MaskedEngine` 与 YARA 整签名都覆盖了 A+B 全部 534 条非 EP 签名。

---

## 4. 静态启发式链路的阶段耗时（同 200 个驱动）

### 4.1 分阶段表

| 阶段 | 均值 ms/文件 | 中位 | p90 | 占比（4 个可加项） | 说明 |
| --- | ---: | ---: | ---: | ---: | --- |
| `keyword_hits`（≤4 MB，latin-1 AC） | 6.32 | 2.52 | 12.75 | 7.2% | 产品 `_fill_strings` 只取 `data[:4MB]` |
| `peid.scan` | 19.36 | 20.07 | 24.72 | 22.1% | 仅 A+B；`match_at` 另 0.07 ms |
| `yara`（全规则集） | 33.27 | 14.35 | 60.61 | 37.9% | 其中 `packed.yar` 单独 32.38 ms（97%） |
| `PE features extract` | 28.76 | 14.67 | 55.44 | 32.8% | 含 pefile 解析、熵、字符串、1653 维 |
| `pefile.PE(fast_load=True)` | 33.84 | 34.71 | 42.94 | 诊断项 | 属于 features 内部的子成本，**不参与占比相加** |

（占比 = 阶段总耗时 / 4 个可加阶段总耗时；不是端到端墙钟。特征提取与 pefile 有重叠，
pefile 行只用于说明「光解析 PE 头就要 ~34 ms」。）

### 4.2 大文件（仓库 3 个文件，PEiD 仍只扫前 128 KB）

| 文件 | 大小 | peid | keyword | yara | features | YARA masked（只扫 128 KB 窗口） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `DreamAV.exe`（PE） | 28.5 MB | 19.69 ms | 91.5 ms | **2,896.1 ms** | 528.1 ms | 1.49 ms |
| `unicorn.lib`（非 PE） | 47.6 MB | 18.40 ms | 76.7 ms | **5,397.9 ms** | 260.1 ms | 0.55 ms |
| `url_blacklist.json`（非 PE） | 41.7 MB | 19.48 ms | 97.1 ms | **10,011.4 ms** | 170.0 ms | 0.97 ms |

**PEiD 的 scan 成本被 `limit=128 KB` 钉死**，与文件大小无关（这 3 个 30–50 MB 文件都 ~19 ms）；
大文件真正的墙钟大头是 YARA（10–35 秒级）。

### 4.3 `packed.yar` 与 MZ 分型：一个实测到的现状缺口

- `packed.yar` 的 `$b64 = /[A-Za-z0-9+\/]{48,}={0,2}/` / `$b64_special` 是
  无锚点、无上界的字符类正则；6 条规则条件都以 `uint16(0) == 0x5A4D` 为前提。
- 本机当前 `packed.yar` 的条件写法是：

  ```
  condition:
      uint16(0) == 0x5A4D
      and (($upx0 and $upx1) or $upx_magic)
  ```

  而 `dreamav/rules/yara_engine.py:56` 的 `_MZ_GATE_RE` 要求 `0x5A4D` 与 `and`
  **同一行**（`[ \t]+and\b`）或条件在 `0x5A4D` 处结束；换行 + `and` 不匹配。
- 实测：`rule_file_is_mz_gated(packed.yar) = False`；
  `YaraEngine.describe()` → `{"mz_gated_rule_files": [], "non_mz_ruleset": false}`；
  4 MB 非 MZ 文本切片 `scan_bytes` 641.6 ms（`scan_full` 计数 +1），
  41.7 MB `url_blacklist.json` 全量 **10.0 s**；而 7 个非 packed 规则文件单独扫
  41.7 MB 合计只有 **827 ms**。
- 结论：**V8_PERF §4.1 的 MZ 分型在当前规则文本下未生效**（可能规则在 V8 之后改过
  格式）；非 PE 大文件仍在付 base64 正则的钱。修复属于 `yara_engine.py`/规则维护者
  的决策，本次不改产品，只报告并提供行号。

### 4.4 B 类 6 条低熵签名的单条成本（10 个等距驱动）

| 签名 | 长度 | 精确字节段 | 均值 ms/文件 |
| --- | ---: | --- | ---: |
| Aspack v2.12 -> www.aspack.com | 85 | 只有单字节段（4/79/84） | 1.77 |
| UPolyX 0.3 -> delikon | 13 | 单字节段 | 1.69 |
| ZProtect v1.4.6 -> * Sign by phpbb3 | 66 | 单字节段 + 2 字节 | 1.12 |
| ZProtect v1.4.9 | 64 | 单字节段 + 3 字节 | 1.11 |
| MEW 11 SE 1.2 | 17 | 8×0x00 | 1.11 |
| AsCrypt v0.1 -> SToRM | 9 | 单字节段 | 1.09 |

这 6 条签名在这 200 个驱动上 **0 命中**，但每次 scan 要付 ~9.6 ms。原因不是「候选太多」，
而是 Python `re` 对「80+ 个 `(?s:.)` 通配 + 少量精确字节」的整条正则逐偏移尝试
（6 条各 ~1 ms）。可优化的方向：用 1–2 个稀有精确字节/字节对做锚点 + 整条校验，
或把 6 条也交给 YARA hex string（`??`/`?F` 原生支持，见 §3 的 YARA 整签名方案）。

> **注意**：B 类命中列表在 200 个驱动上为空，不代表可以删签名——恶意/加壳样本上
> 这些签名才可能命中；改匹配实现必须重跑等价性（至少 V8_PERF 的 1496 文件流程）。

---

## 5. `scan_limit` 敏感性（产品同一代码，仅改 `limit`）

60 个等距抽样的驱动（避免只测小文件）：

| limit | 均值 ms/文件 | 中位 | 命中列表变化 | +命中 | -命中 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 131,072（现状） | 18.80 | 19.29 | 0/60 | 0 | 0 |
| 65,536 | 11.15 | 10.13 | 12/60 | 0 | 20 |
| 32,768 | 5.48 | 5.28 | 18/60 | 0 | 39 |
| 16,384 | 2.94 | 3.01 | 23/60 | 0 | 56 |

降到 64 KB 有 1.69×，但 12/60 文件命中变化（共丢 20 条）；16 KB 有 6.4× 但要丢
23/60 文件的 56 条命中。与 V8_PERF §7.1 的结论一致：**`scan_limit` 不是免费加速**，
不建议为了性能默认降低。

### 5.1 触发比例与端到端折算（PEiD 替换的真实收益）

产品只有在 `not hits and looks_packed and len(data)>=4096` 时才调用 `scan`
（`dreamav/scan/engine.py:2169-2172`），所以「每次 scan 17×」不等于端到端 17×。
本机按同一条件实测（`entry_point_offset` + `match_at` + `PEFeatureExtractor.extract` 的
`packer_hint_sections` / `section_entropy_max`；`artifacts/anvil/probe_trigger.py`）：

| 样本 | n | 触发 scan | 有 EP 命中 | hint | entropy>7 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 200 个系统驱动 | 200 | **2（1.0%）** | 5 | 0 | 2 |
| 30 个良性安装包（`data/raw/whites_w30`） | 30 | **0（0%）** | 28 | 0 | 0 |

- 驱动组：PEiD 摊到每个文件 **0.191 ms**（替换成 YARA masked 后 0.015 ms），
  静态启发式链路 **68.54 → 68.36 ms/文件（1.003×）**。
- **100% 触发的上界**（假设每个文件都触发）：`87.71 → 69.47 ms`（YARA masked，**1.26×**）；
  SAMS MaskedEngine：`87.71 → 73.95 ms`（**1.19×**）。
  也就是说，即便对 PEiD 扫描本身做 17×/3.5× 的优化，静态链路端到端也**到不了 1.3×**。
- 恶意/加壳样本的触发比例本轮**无法测**：仓库里没有解压的恶意 PE
  （`data/raw/malware` 只有 `dataset*.zip`）。V8_PERF §2(b) 的 40 个大 PE 组
  packer 约 1096 ms/次、约每文件一次，提示恶意样本上触发率可能高得多，但那是旧数据、
  不同样本，只能作为敏感性参考。
- 触发比例 T 的折算：`saving/file ≈ T × 18.24 ms`；相对良性驱动静态链路（68.5 ms）
  ≈ `T × 26.6%`。

**因此**：按真实调用路径折算，PEiD 优化在良性文件集上几乎不可见；即使 100% 触发，
静态链路也只有 ~1.19–1.26×。真正的大头是 YARA（33.27 ms/文件，其中 packed.yar
32.38 ms）与特征提取（28.76 ms/文件），见 §4。

---

## 6. 一致性验证（全部真跑）

| 验证 | 结果 |
| --- | --- |
| 锚点重建 vs 线上 pyahocorasick 自动机 | 501/501 key 一致、528 条签名引用一致，0 mismatch（`reconstruct_anchors` 运行时断言） |
| 产品 vs AC 复刻控制组 | 203/203 文件 top-8 全同（0 不一致） |
| 产品 vs SAMS DLL 锚点 full scan | 0/203 不一致 |
| 产品 vs 纯 Python SAMS full scan | 0/203 不一致 |
| 产品 vs SAMS MaskedEngine | 0/203 不一致 |
| 产品 vs YARA 整签名（hex string） full scan | 0/203 不一致 |
| 534 条非 EP 签名逐条「植入零填充文件」 | YARA 整签名 534/534 一致；SAMS MaskedEngine 534/534 一致；含 4 条半字节通配签名 |
| 合成 trie：8192 条 13 B 全枚举二进制串、5000 条随机二进制、4000 条 4 符号 | 修正测试口径后 0 差异 |

> 合成对拍时曾出现「SAMS 多 1 条」的假阳性：根因是 **pyahocorasick 对重复 pattern key
> 会覆盖 value**（5000 条 20 B 随机二进制串里有 12 条重复），测试端用 `(pid, end)` 集合
> 对拍时 AC 少了重复 key 的命中；改用唯一 key/暴力验证后 SAMS 的结果是对的。这不是
> SAMS 的 bug，但说明**对拍脚本本身也要防重复 key**。

**边界**：以上是「真实文件行为一致」，不是数学证明。YARA 整签名方案尚未在恶意/加壳
样本、超大 PE、以及「同一签名在窗口内命中成千上万次」的对抗输入上验证；YARA
在 200 KB 全零数据上对我们的 534 条规则 0 命中（0.78 ms），但一个「多次植入通配签名」
的文件可能让 YARA 物化大量 `instances`，接入前需要补这一类压力测试和上限保护。

---

## 7. 许可与供应链风险（MINT + CODE）

事实来源：仓库 `LICENSE-MINT`（4,214 B）、`LICENSE-MINT-CODE`（2,496 B）、
`MINT-COMPONENTS.toml`。

1. **不是 MIT/Apache**：MINT 1.0 + CODE 模块（`MINT-COMPONENTS.toml` 把 `include/`
   与 `src/` 都标成 `MINT + CODE`）。基础许可授予复制/修改/分发与专利许可，但要求
   保留版权/许可声明并注明来源（Attribution）。
2. **CODE 模块的逐文件互惠**：如果你修改了 Work 中任何源文件，**该修改文件必须继续
   以 MINT-CODE 授权，并在分发时向接收者提供修改后的源文件**；义务按文件计，不扩展到
   非派生文件。我们评估时没有修改 `src_sams.cpp`（只加了编译参数 `/DSAMS_EXPORTS`），
   但如果产品集成要改端口/导出/异常处理，就会触发公开修改文件的义务。
3. **没有 Windows 预编译**：release 只有 `V0.1` + `anvil-sams.tar.gz`（31,076 B 源码），
   没有 DLL/静态库；`CMakeLists.txt` 里是 clang 专用参数（`-flto=thin`、`-mllvm ...`、
   `-Wl,/OPT:REF`），`src_sams.cpp` 用 MSVC intrinsics（`_BitScanForward64`/`__popcnt64`）、
   `__declspec`。本机是 VS2026 自带 MSVC（默认 toolset 14.52.37025，x64），用
   `/LD /MT /O2 /std:c++20 /EHsc /DSAMS_EXPORTS /arch:AVX2` 编出 170,496 B 的 DLL：
   `artifacts/anvil/build/anvil-sams.dll`
   SHA256 `e8c2867085f24712c5deb231ee52766e7cfbbddd81c05b76fb3d79d282ffbe0a`
   （仅本地评估，不随产品分发；`artifacts/anvil/` 保留了 MINT 许可副本）。
   `/arch:AVX2` 意味着该二进制要求 AVX2 CPU（POPCNT 等），是部署约束。
4. **ABI/构建不可复现**：`extern "C"` + `sams.hpp` 的结构体布局简单（`SamsMatch`
   4+4+8），但上游没有版本号/SONAME/ABI 承诺、没有 CI、没有 Windows 构建产物；
   我们的 DLL 由本机 MSVC 生成，**不能当成第三方可信二进制**。产品若要用，必须自己
   建可复现的签名/校验/升级链路。
5. **无测试/无审计 + 原生攻击面**：上游只有 1 个 commit、10 KB 源码、无 README/测试；
   该库会把**不可信的 PE 字节**喂进 C++ 热路径（`Emis`/rank-select/位图全部由输入
   驱动），内存安全缺陷会直接变成杀软进程的 RCE 面。AV 产品引入这类新原生库的成本
   远高于普通工具。
6. **纯 Python 复刻的许可**：`tools/bench_peid_match.py` 里的 `SamsPyMatcher` 是
   按公开源码行为独立写的 Python 实现（没有复制 C++ 代码），不附带 MINT 义务；
   `artifacts/anvil/` 下保留了上游源码与许可，仅作评估材料。

---

## 8. 建议（明确「集成/不集成」）

### 8.1 不集成 Anvil-SAMS

理由（按分量排序）：

1. **收益最高的路径只能靠自编译 MINT DLL**：MaskedEngine 3.46×（19.36→5.60 ms）
   需要引入 MINT+CODE 源码、自行构建/签名 DLL、承担逐文件互惠与原生攻击面；
   上游无 Windows 预编译、无 ABI 版本、无测试。按本轮边界与风险评估：**不集成**。
2. **不引入新依赖就有更好/等价的收益**：
   - YARA 整签名（534 条 hex string）**17.23×**（1.12 ms/文件），203/203 一致，
     534/534 植入测试一致；yara-python 已是 `requirements.txt` 的硬依赖。
   - 即使只做锚点替换，YARA 锚点 **1.74×** 与 SAMS DLL 锚点 **1.73×** 等价；
     SAMS 的锚点优势（24.7×）被 B 类正则（9.57 ms）掩盖，说明**瓶颈不在锚点**。
3. 纯 Python SAMS 0.46–0.59×，更慢，没有集成理由。

### 8.2 建议 lead 评估的下一步（按收益/风险，不是本次改动）

| 优先级 | 事项 | 实测依据 | 风险/前置 |
| ---: | --- | --- | --- |
| P0 | 修/确认 YARA MZ 分型：让 `_MZ_GATE_RE` 接受 `uint16(0)==0x5A4D` 换行后的 `and`（或改规则格式） | 非 MZ 41.7 MB 文件当前 YARA 10.0 s，7 个非 packed 规则合计仅 0.83 s | 改动 `yara_engine.py` 后必须重跑 V8_PERF 的 1496 文件等价性；规则集哈希变化会让判定缓存失效（这是预期） |
| P1 | 评估用「YARA hex string 整签名」替换 `PeidMatcher.scan` 的匹配内核 | 每次 scan 19.36→1.12 ms（17.23×），203/203 & 534/534 一致；但良性样本触发率仅 1.0%，端到端静态链路 1.003×，100% 触发上界 1.26×（§5.1） | 需产品 owner 认可架构变化；补恶意/加壳样本、超大 PE、对抗性重复命中、YARA 不可用时的回退；`yara.compile` 冷启动 +18.7 ms |
| P2 | 若保留 pyahocorasick：只优化 B 类 6 条低熵签名 | B 类 9.57 ms/文件（49%），200 文件 0 命中；单独 6 条 1.09–1.77 ms | 需要「稀有字节/字节对锚点 + 整条校验」且保持命中顺序/8 条上限；重跑等价性 |
| P3 | 不建议降低 `scan_limit` | 64 KB 1.69× 但 12/60 文件命中变化（-20 条）；16 KB 6.4× 但 23/60 变化（-56） | 会改变「远离入口点的壳签名」命中，属于判定变更 |
| — | 不引入 SAMS 源/DLL（包括「零改动偷偷带一个 DLL」） | 见 §7 | MINT 互惠、ABI、供应链、原生攻击面 |

### 8.3 明确不做 / 本次边界

- 未改 `dreamav/` 任何文件、未改测试、未打包、未动版本号、未删 release 目录。
- 本报告中的所有「优化建议」都只是研究结论，落地需要 lead/产品 owner 决策与等价性回归。

---

## 9. 产出与复现材料

| 路径 | 内容 |
| --- | --- |
| `tools/bench_peid_match.py` | 可复现基准（`--help`；SAMS 纯 Python 复刻 + 可选 DLL + YARA 两条零依赖方案 + 阶段计时 + parity + limit sweep + B 类明细） |
| `docs/ANVIL_SAMS_EVAL.md` | 本文 |
| `data/reports/peid_match_bench_anvil_20261211.json` | 本次 203 文件完整原始数据（逐文件、逐变体、code_hashes、cpu_probe） |
| `artifacts/anvil/src_sams.cpp`、`include/anvil-sams/sams.hpp`、`LICENSE-MINT*`、`MINT-COMPONENTS.toml`、`CMakeLists.txt` | 上游源码/许可/构建文件（评估材料） |
| `artifacts/anvil/build/anvil-sams.dll`、`build.cmd` | 本机 MSVC 评估 DLL 与构建脚本（**不入产品**） |
| `artifacts/anvil/probe_sams.py`、`probe_masked.py`、`probe_yara_anchor.py`、`probe_yara_masked.py`、`probe_planted*.py`、`scaling.py` | 辅助实验（锚点对拍、MaskedEngine、YARA 两条方案、植入测试、内存 scaling） |

---

## 附录 A：实测 vs 推断

- **实测**：所有 ms/文件、倍速、内存字节、节点数、命中一致性（203 文件 / 534 植入）、
  YARA 分型失效（`mz_gated_rule_files=[]`）、`packed.yar` 单独耗时、limit 敏感性、
  DLL 构建与哈希、release/许可事实。
- **按源码公式推算**：SAMS 内存构成与 scaling 表（Python 模型；DLL 的 `MemoryBytes`
  与公式逐字节一致，可作为交叉验证）。
- **推断（未单独测量）**：多 lane 的 9% 预扫开销（按 16×752/131,823 估算）、
  pyahocorasick 慢在稀疏 goto/fail 爬链（由 0.78/9.56/1.22 ms 差值与 C 实现结构推断）、
  「原图的非线性」解释（仓库无原始数据，无法核实）。

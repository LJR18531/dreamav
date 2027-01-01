# V8 扫描性能深度剖析与优化

> 任务：DreamAV V8「扫描吞吐 + 启动时间」优化，**判定必须逐样本一致**（verdict 全同、
> |Δscore| < 1e-6），否则优化作废。
>
> 代码状态（本文数据对应）：`pe_features.py=842ff9284869`、`parallel.py=778001a48214`、
> `yara_engine.py=d31aa17cf7c1`、`cache.py=eb7803041435`、`tools/bench_profile.py=dd6572c1302a`
> （`engine.py`/`config.py` 由 lead 同时间段内改动，两次 A/B 的指纹记录在各 JSON 的
> `code_state` 里，见 §5 的注意事项）。

## 0. 结论（TL;DR）

1. **本机 PE 扫描的最大瓶颈不在 Python 特征提取，而在 PEiD 全文件壳签名扫描**
   （`dreamav/packers/peid.py:207 PeidMatcher.scan`）：小 PE 基准里它占 **88.4%**
   的时间（240ms/文件，最慢单个 5.8s）；大 PE 49.4%；真实目录 26.9%。
   **这部分不在我的可改文件范围内**，已给出行号 + 可实施方案（§7.1，原型实测 3.5×，
   按「只验证锚点命中的签名」还能再快一个数量级）。
2. 可改文件范围内最大收益是 **YARA 规则集按 PE/非 PE 分型**：非 PE 文本/日志的
   YARA 阶段 **43.4 → 0.5 ms/文件（29.2×）**（`packed.yar` 的 base64 正则在文本上极贵，
   而它的 6 条规则条件全部以 `uint16(0) == 0x5A4D` 为前提，非 MZ 输入**不可能命中**）。
   非 PE 小文件基准吞吐 **13.1 → 101.9 文件/秒**（同批 99 个共同文件：40.4 → 116.5，
   **2.88×**）；`C:\Windows\Temp` 端到端 **1.32×**。
3. **PE 特征提取 1.47×（小 PE）/ 1.33×（大 PE）/ 1.49×（真实目录）**，
   向量与旧实现**逐位相同**（300 个样本 0 维差异）。
4. 判定一致性（全部真跑）：**1496 个文件逐条 verdict 全同、|Δscore| 最大值 0.000e+00**；
   560 样本 capture：**0 处 verdict 差异、|Δscore|max=0.000e+00**；
   特征向量逐位对比 300 样本 **0 维差异**；非 PE 60 文件组件级等价；
   `tools/verify_strings.py` 通过；缓存 11 项测试全过。
5. **`tools/verify_parity.py` 目前不通过，但与本优化无关（改动前就不通过）**：
   28/28 文件只在 `general/timestamp_{raw,is_future}` 1~2 维上不同 —— Python 侧按 V6
   决策把时间戳三维置零（旧实现快照同样输出 0.0），C# 端仍输出真实时间戳。见 §6.6。
6. 小文件 PE 吞吐没有到 1.5×，**原因是实测的**：该基准 88% 时间花在 PEiD 上，
   Python 侧可动的那部分（features）只占 4.3% —— 即使 features 优化到 0 也最多 1.05×。
   非 PE 小文件基准（也就是「小文件基准」里真正我能控制的那一组）拿到了 2.88×；
   Temp 目录 1.32×。

---

## 1. 测量方法与口径

**机器**：Intel Core Ultra 5 125H（14 核 / 18 逻辑核），Windows，Python 3.12.4，
numpy 2.5.4、pefile 2024.8.26、yara-python 4.5.4、onnxruntime 1.32.0。
**同机还有其它 agent 在跑**，所以每次运行都记录：CPU 占用采样、纯 Python 忙等探针
（`cpu_probe_ms`）、同机 python 进程数。

**工具**：`tools/bench_profile.py`（本次新建）。子命令：

| 子命令 | 作用 |
| --- | --- |
| `bench` | 五组基准（a 小 PE / b 大 PE / c 非 PE / d 真实目录 1000 文件 / e `C:\Windows\Temp`）+ 分阶段计时 + cProfile top20 + 冷启动 + 多进程吞吐 |
| `capture` | 560 个样本（500 混合 PE + 60 真实非 PE）逐条保存 verdict / score / 引擎分 |
| `compare` | 两份 bench JSON 出吞吐与分阶段差表 |
| `parity` | 两份 capture JSON 验证 verdict 全同、\|Δscore\| < 1e-6 |
| `vectors` / `vector-parity` | 特征向量导出与**逐位**对比（`--module` 可加载旧实现快照，用于验证 bit-exact） |

**分阶段计时**：不改产品代码，全部 monkeypatch 取精确耗时：`read`
（`_read_capped_with_sha256`）、`features`（`PEFeatureExtractor.extract`）、`packer`
（`ScanEngine._detect_packer`）、`heuristics`、`tree`、`tree_explain`、`cnn`、`vision`、
`yara`、`modern`、`receptor`、`enzyme`、`enzyme_vm`、`knn`、`openset`、`fuse`、`decide`、
`evidence`、`detection`、`finish`，其余归 `other`。跑完 `restore()` 还原。
注意 engine.py 里是 `from x import y` 直接绑定，所以引擎模块命名空间里的名字必须改
**引擎模块自己**的属性（改源模块不生效）。

**口径与陷阱**：

- `a/b/c` 组用 `scan_bytes` 测**纯分析**延迟（读盘单独记在 `load_ms`）；`d/e` 用
  `scan_file` 测端到端（含真实读盘 + 整文件 SHA256）。
- **每次重复前清空引擎内存结果缓存**，否则第二轮全是缓存命中（第一版踩过）。
- bench 的运行对比统一关闭磁盘判定缓存（`cache.enabled=False`），否则第一轮写入的
  决定性判定会让第二轮变缓存命中，前后不可比。判定缓存读路径用合成缓存单独测（§4.7）。
- 样本集固定 seed（`SEED=20261114`）且文件清单写进 JSON；非 PE 组建组时先试读一次，
  被独占锁定的文件不进基准（否则两轮分母不同）。
- `c`、`e` 两组取自真实目录（`C:\Windows\Temp` 等），**两次运行之间文件会漂移**，
  所以 §5 的端到端对比用「两轮共同文件子集」（脚本见 `data/reports/perf_compare_*.txt`），
  分阶段数据以共同子集为准。

---

## 2. 基线：分阶段耗时表

命令：`python tools/bench_profile.py bench --tag baseline --repeats 2`
→ `data/reports/perf_baseline_20261114_234154.json`

> 这次基线跑在**同机负载很高**的时段：`cpu_probe_ms=57.8`、`cpu_percent_mean=61.9 /
> max=87.9`、同机 python 进程最多 28 个。所以绝对耗时比 §5 的 A/B（负载 34~49%）慢很多，
> **不同时段的数据不能直接横比**；表格用来说明「时间花在哪个阶段」。

### (a) 200 个小 PE（<200KB，100 恶意 + 100 良性，13.1MB）

| 阶段 | 总耗时 | 占墙钟 | 每文件 | 调用数 |
| --- | ---: | ---: | ---: | ---: |
| packer（PEiD） | 48.04s | **88.4%** | 240.2ms | 200 |
| features（1653 维） | 2.36s | 4.3% | 11.8ms | 200 |
| cnn | 2.01s | 3.7% | 10.0ms | 100 |
| tree_explain | 0.36s | 0.7% | 1.8ms | 99 |
| receptor / tree / modern / knn / openset / yara / finish / enzyme | 0.75s | 1.4% | — | — |
| **合计** | **54.32s** | **3.68 文件/秒** | 269.3ms | p50=29.5ms p90=713ms max=5843ms |

### (b) 40 个大 PE（>5MB，600.8MB；默认取 40 个，`--limit-b 100` 可跑满）

| 阶段 | 总耗时 | 占墙钟 | 每文件 | 调用数 |
| --- | ---: | ---: | ---: | ---: |
| packer | 43.86s | **49.4%** | 1096.5ms | 41 |
| yara | 19.16s | **21.6%** | 478.9ms | 6 |
| features | 16.40s | **18.4%** | 409.9ms | 41 |
| enzyme_vm | 5.37s | 6.0% | 134.2ms | 4 |
| enzyme | 2.01s | 2.3% | 50.2ms | 37 |
| modern | 0.65s | 0.7% | 16.3ms | 41 |
| 其它 | 0.40s | 0.5% | — | — |
| **合计** | **88.87s** | **0.45 文件/秒** | 2207.8ms | p50=572ms p90=5614ms max=11072ms |

### (c) 200 个非 PE 文件（文本/日志/图片/压缩包，29.5MB）

| 阶段 | 总耗时 | 占墙钟 | 每文件 | 调用数 |
| --- | ---: | ---: | ---: | ---: |
| yara | 8.68s | **81.7%** | 43.4ms | 191 |
| features | 2.23s | 21.0% | 11.2ms | 192 |
| cnn | 0.21s | 1.9% | 1.0ms | 12 |
| 其它 | 0.06s | 0.6% | — | — |
| **合计** | **10.63s** | **18.81 文件/秒** | 52.5ms | p50=9.6ms p90=93.6ms max=1570ms |

### (d) 真实目录 1000 个文件（`System32\drivers` + `SysWOW64` 顶层，471.3MB）

| 阶段 | 总耗时 | 占墙钟 | 每文件 |
| --- | ---: | ---: | ---: |
| read（读盘 + 整文件 SHA256） | 73.42s | **40.8%** | 73.4ms |
| packer | 48.40s | **26.9%** | 48.4ms |
| features | 40.56s | **22.5%** | 40.6ms |
| yara | 6.44s | 3.6% | 6.4ms |
| enzyme_vm | 5.52s | 3.1% | 5.5ms |
| 其它（modern/enzyme/knn/tree/openset/cnn/receptor） | 5.4s | 3.0% | — |
| **合计** | **179.89s** | **5.56 文件/秒** | 179.8ms |

> 471MB/1000 文件读盘只有 6.4MB/s —— 这一项是**磁盘与同机负载瓶颈**（当时 3 个 agent
> 同时读写），不是 Python 能优化的。端到端口径包含真实 I/O。

### (e) `C:\Windows\Temp` 顶层 151 个文件（112.2MB，lead 初始基线同口径）

| 阶段 | 总耗时 | 占墙钟 | 每文件 |
| --- | ---: | ---: | ---: |
| read | 43.69s | **56.6%** | 289.4ms |
| yara | 26.79s | **34.7%** | 177.4ms |
| features | 12.57s | 16.3% | 83.3ms |
| packer | 7.98s | 10.3% | 52.8ms |
| cnn / enzyme / 其它 | 1.3s | 1.7% | — |
| **合计** | **77.19s** | **1.96 文件/秒** | 511.1ms |

### 冷启动（独立进程，3 次取最快）

| 项 | 高负载时段 | 低负载时段（A/B 用的时段） |
| --- | ---: | ---: |
| `from dreamav.scan.engine import ScanEngine` | 1.685s | **1.170s** |
| `ScanEngine(load_config())` | 6.321s | **2.211s** |
| 合计（进程启动 → 引擎可用） | 9.951s | **4.174s** |

引擎内部加载项占比（空闲时段单测）：

| 加载项 | 耗时 |
| --- | ---: |
| `_load_cnn`（onnxruntime session 创建） | **2600ms** |
| `_load_packers`（PEiD userdb 1.5MB 解析 + 归一化） | **399ms** |
| `_load_vision`（Bitremal） | **256ms** |
| `_init_openset` / `_init_knn` | 87 / 41ms |
| `_load_tree` / `_init_verdict_cache` / `_load_yara` | 14 / 13 / 12ms |

---

## 3. cProfile 热点（baseline）

| 组 | Top1 | Top2 | Top3 |
| --- | --- | --- | --- |
| a 小 PE | `peid._matches` **11.34s**（167 万次） | onnxruntime `run` 1.01s | `peid.scan` 0.46s |
| c 非 PE | `yara.Rules.match` 2.10s（38 次） | `_byte_entropy_grid` 0.20s | `count_strings` 0.14s |
| b 大 PE | `peid._matches` **27.53s**（491 万次） | `entropy_array` 1.90s | `yara.Rules.match` 1.11s |

特征提取内部热点（200 个小 PE，未优化前）：

| 函数 | 每文件（profiled） | 说明 |
| --- | ---: | --- |
| pefile 解析 IMPORT/EXPORT 目录（`parse_imports`/`get_import_table`/`__unpack__`/`retrieve_flags`） | ~3.5ms | **我们根本不用它解析出来的结构** |
| `_Builder.add/extend/vector`（1653 维拼 f-string + append） | ~2.6ms | 名字只给 `feature_names()` 用 |
| `_byte_entropy_grid` | 1.7ms | 两遍 bincount + 1M 元素索引数组 |
| `keyword_hits` | 1.2ms | 4MB 样本先解码成 str 再跑自动机 |
| `count_strings` | 1.0ms | 在 `utils.py`（不在可改范围） |
| `pe_checksum` | 小 PE 0.2ms / **46MB 74ms** | 三次整文件复制 |

---

## 4. 优化项与机制

> 权限边界：只改 `dreamav/features/pe_features.py`、`dreamav/scan/parallel.py`、
> `dreamav/rules/yara_engine.py`、`dreamav/scan/cache.py` 与新建
> `tools/bench_profile.py`、`data/reports/perf_*`、`docs/V8_PERF.md`。
> `engine.py`/`modern.py`/`config.py`/`models/`/`vision/` 的建议见 §7。

### 4.1 YARA：按 PE / 非 PE 分型规则集（`yara_engine.py`）

**机制**：本机规则库 `E:\le\rules\packed.yar` 里

```
$b64 = /[A-Za-z0-9+\/]{48,}={0,2}/
$b64_special = /[A-Za-z0-9]{20,}[+\/][A-Za-z0-9+\/]{20,}={0,2}/
```

是无锚点、无上限的字符类正则，YARA 在每个位置都要试：实测 100KB 的 XML **512ms**、
21KB 的日志 **3.6s**。而 `packed.yar` 的 **6 条规则条件全部是**
`uint16(0) == 0x5A4D and ...` —— 输入不是 PE 时恒假。

实现三步：

1. `rule_file_is_mz_gated(source)`：静态检查规则文件里**每一条**规则的 `condition:`
   是否以 `uint16(0) == 0x5A4D` 开头并用 `and` 连接后续条件。规则块解析用
   `^[ \t]*(?:(?:private|global)[ \t]+)?rule[ \t]+NAME\s*\{`，并要求
   「规则块数 == `rule` 声明数」「每块恰有一个 `condition:`」；任何一条对不上就
   返回 False（**fail-open，不跳过**）。
2. `load()` 时额外编译一份「去掉这些仅 PE 规则文件」的规则集 `rules_non_mz`
   （本机只去掉 `packed`；编译失败则 `rules_non_mz=None`，退回全量）。
3. `scan_bytes()` / `scan_file()`：输入前两字节不是 `MZ` → 用 `rules_non_mz`；
   若所有规则都带 MZ 前门（`rules_non_mz=False`）→ 直接返回空（等价于「扫了但不可能命中」）。

**判定等价的论证**：被跳过的规则以 `uint16(0) == 0x5A4D` 为必要条件，非 MZ 输入下
条件恒假，规则不可能命中；跳过与否结果完全相同。解析不确定 → 退回全量。

**实测**：

| 指标 | 优化前 | 优化后 |
| --- | ---: | ---: |
| 100KB XML（`DEV_0287_*.xml`）单文件扫描 | 428.8ms | **0.5ms** |
| 21KB 日志单文件扫描 | 3590ms | **0.3ms** |
| c 组 yara 阶段（共同 99 文件） | 15.464ms/文件 | **0.529ms/文件（29.2×）** |
| e 组 yara 阶段（共同 157 文件） | 56.697ms/文件 | **2.095ms/文件（27.1×）** |
| d 组 yara 阶段（1000 文件） | 7.559ms/文件 | **0.568ms/文件（13.3×）** |
| `packed.yar` 单独扫那个 XML | 512.0ms | 0（其余 7 个规则文件合计 31ms） |

**等价性验证**：40 个非 MZ 真实文件逐条与全量规则集比对命中列表 → 0 处不一致；
60 个非 PE 文件组件级 A/B（旧 YARA vs 新 YARA）→ 命中列表完全相同（12/12）；
560 样本 capture 与 1496 文件 bench 逐条判定一致（§6）。
`describe()` 新增 `mz_gated_rule_files` / `non_mz_ruleset` / `scan_stats` 便于复核。

### 4.2 PE 特征：只解析真正要用的 DEBUG 目录（`_parse_directories`）

**机制**：原实现让 pefile 解析 IMPORT / EXPORT / RESOURCE / DEBUG / TLS / COM 六个目录。
但特征里只有 PDB 路径要读 DEBUG 目录**内容**；导入/导出表是我们自己按 PE 规范解析的
（为了和 C# 端逐位一致），其余目录只用 `oh.DATA_DIRECTORY[i].Size`，不需要解析。
pefile 解析 IMPORT 目录实测 ~2ms/文件（46MB 样本 3.7ms），纯浪费。
优化后 `wanted = ["IMAGE_DIRECTORY_ENTRY_DEBUG"]`。

**位精确**：所有特征仍来自同一份 `sections` / `OPTIONAL_HEADER` / `DATA_DIRECTORY` /
自解析导入导出表；DEBUG 照常解析（`pdb_present` 等维不变）。300 样本向量逐位相同、
`factors` 逐键相同。

### 4.3 `_Builder` 快速模式

**机制**：扫描热路径每文件写 1653 维，旧实现每维 `names.append(f"{prefix}/{i}")` +
`values.append(float(v))`；名字只在 `feature_names()` 建表时用得到。改成
`_Builder(with_names=False)` 按固定下标写预分配列表、`extend()` 用切片赋值
`values[i:i+n] = arr.tolist()`（一次 C 层拷贝），`size` 记录写了多少维用于维度自检。

**位精确**：`np.asarray(values, dtype=np.float32)` 与旧路径 `float(v)` 再转 float32
在这些取值上等价；少写/多写维度依然会报错。

### 4.4 `_byte_entropy_grid`：一次 bincount

**机制**：16×16 网格的行 = 窗口内出现最多的半字节，列 = 窗口熵分档。旧实现为「行」
又建一遍 1M 元素索引数组 + 第二次 bincount；实际上每个窗口的 256 桶直方图
**一次 bincount** 就够：`counts.reshape(n_win,16,16).sum(axis=2)` 就是各半字节计数。

**位精确**：`argmax` 并列取第一个（与旧实现同序）、累加与除法顺序不变。

### 4.5 `pe_checksum` 零拷贝

**机制**：旧实现 `bytearray(data)` → 清零 CheckSum → `bytes(buf)` →
`np.frombuffer(...)` → `.astype(np.int64)`，46MB 样本要复制三遍。现在直接
`np.frombuffer(data, np.uint16)` 零拷贝求和，再把被清零的 4 个字节的贡献减掉
（字节和对权重是线性的：偶数位 ×1、奇数位 ×256），奇数长度补 0 等价于加上最后一个字节。
**46MB 样本 73.8ms → ~9ms**；**位精确**（同一组 uint16 字求和，uint64 累加不溢出）。

### 4.6 `_fill_strings` 局部化热点查找

**机制**：把 `_IP_RE.search` / `_EMAIL_RE.search` 提到循环外做局部变量（每文件几千次
属性查找）；循环语义与判定完全不变。**这项收益很小（~0.05ms/文件），如实记录。**

> 试过并**已回退**：给 `keyword_hits` 建 bytes 版 Aho-Corasick 自动机（省掉
> `latin-1` 解码）。pyahocorasick 的 `add_word` 只接受 str，bytes 会抛
> `TypeError: string expected`，`KEY_SEQUENCE` 模式也不接受 bytes；失败会让整个
> 自动机退化成逐个 `bytes in` 扫描（4MB 样本 ~60ms）。所以保留原 str 自动机，
> 详见 §8。

### 4.7 判定缓存读路径：O(1) LRU（`cache.py`）

**机制**：旧实现 `_entries: dict` + `_order: list[str]`，**每次命中**都
`_order.remove(sha)` —— 20 万条缓存上是 O(n) 线性扫描（实测 ~1ms/命中）。
改为 `_entries: OrderedDict`，命中 `move_to_end`、淘汰 `popitem(last=False)`（均 O(1)）。
保留 `_order` 兼容视图（`clear()/append()/remove()/迭代`），
`tools/test_oversize.py` 里 `_order.clear()` 之类调用不受影响。

**安全性不变**：内容寻址、整文件 SHA256 键、命名空间绑定、HMAC 链、fail-closed 全不动。
`tools/test_cache.py` 11 项（T4 篡改整份作废、T3 命名空间失效、T8 损坏文件）全过。

### 4.8 多进程 worker：跳过视觉模型加载（`parallel.py`）

**机制**：`scan_bytes` 里只有 `fusion.vision_weight > 0` 才真正跑视觉推理（默认权重 0），
此时加载 Bitremal 模型只是给每个 worker 白付 **~256ms** 启动时间（`_load_vision` 单项实测），
对判定没有任何影响。`_init_worker` 按权重决定 `use_vision`；权重 >0 时照常加载。

**实测**：并行吞吐没有变化（见 §5.4，该负载 40% 是磁盘 I/O，进程启动不是瓶颈）。
保留它的理由是「每个 worker 少 256ms 的确定性成本」对**小批量扫描**（worker 启动占大头）
有意义，且语义零风险；`options["vision"]` 可显式覆盖。

> 试过并**已回退**：按字节数均衡切块 + 大文件自动降并发。1000 文件基准测不出收益
> （I/O 主导），按「没收益就不留在代码里」回退，见 §8。

---

## 5. 前后对比（A/B）

**方法**：同一台机器、同一批文件、同样 `--repeats 1`；**先把 4 个文件还原成基线版本
跑一轮，再换回优化版本跑一轮**（back-to-back，中间只做文件复制），两轮的
`engine.py`/`config.py` 指纹记录在各 JSON 的 `code_state`。

### 5.1 端到端（负载相近的一次：before 00:34，after 00:42；cpu 34.1% vs 41.8%）

| 组 | n | 优化前 | 优化后 | 加速 |
| --- | ---: | ---: | ---: | ---: |
| a 小 PE | 200 | 47.04s（4.25 文件/秒） | 42.15s（4.74） | **1.12×** |
| b 大 PE | 40 | 74.85s（0.53） | 70.11s（0.57） | **1.07×** |
| c 非 PE（共同 99 文件） | 99 | 2.45s（40.43） | 0.85s（116.49） | **2.88×** |
| d 真实目录 | 1000 | 204.34s（4.89） | 168.55s（5.93） | **1.21×** |
| e Temp（共同 157 文件） | 157 | 25.09s（6.26） | 18.97s（8.28） | **1.32×** |

> c 组「全量 200 文件」的对比是 15.26s → 1.96s（7.8×），但两轮文件集不同
> （26.3MB vs 22.2MB，Temp 文件漂移），**以 99 个共同文件子集为准**。
> d 组第二轮（最终代码）遇到负载升高（cpu 48.9%）：`read` 91.1→154.9ms/文件，
> 端到端 0.73×，**不能横比**；同一轮的 CPU 阶段（tree/knn/openset 等未改动项）也同步变慢
> 0.45~0.49×，证明是整机争用而不是代码回归。

### 5.2 分阶段（负载相近的一次，共同文件子集，ms/文件）

| 组 | 阶段 | 优化前 | 优化后 | 加速 |
| --- | --- | ---: | ---: | ---: |
| a | **features** | 9.713 | **6.590** | **1.47×** |
| a | packer（未改） | 211.096 | 189.934 | 1.11×（噪声） |
| b | **features** | 371.058 | **279.746** | **1.33×** |
| c | **yara** | 15.464 | **0.529** | **29.2×** |
| c | features | 7.530 | 6.464 | 1.16× |
| d | **features** | 43.757 | **29.271** | **1.49×** |
| d | **yara** | 7.559 | **0.568** | **13.3×** |
| d | read（I/O，未改） | 91.140 | 81.901 | 1.11×（噪声） |
| e | **yara** | 56.697 | **2.095** | **27.1×** |

其余阶段（tree/cnn/modern/knn/openset/enzyme/receptor/finish）全部 ~1.00×（0.94~1.08），
证明改动没有把成本转移到别处。

### 5.3 最终代码的第二轮（keyword 回退修复后，负载更高：cpu 48.9%）

| 组 | 阶段 | 优化前 | 优化后（最终代码） | 加速 |
| --- | --- | ---: | ---: | ---: |
| a | features | 9.713 | **6.139** | **1.58×** |
| b | features | 371.058 | 299.059 | 1.24× |
| c | yara | 6.479 | 0.416 | 15.6× |
| e | yara | 56.697 | 2.136 | 26.5× |
| e | features | 21.685 | 17.742 | 1.22× |

（这一轮 d 组的 `read` 被争用拖慢 0.59×，所以不引用它的端到端数字。）

### 5.4 多进程

| | 6 进程 1000 文件 | 单进程同批 | 并行加速 |
| --- | ---: | ---: | ---: |
| 优化前 | 57.67s（17.34 文件/秒） | 204.34s（4.89） | 3.54× |
| 优化后 | 59.69s（16.75 文件/秒） | 168.55s（5.93） | 2.82× |

并行吞吐没有提升（在噪声内）——该负载 read 占 40.8%，是**磁盘瓶颈**；
增加进程不再增加吞吐。并行路径本身仍然正确：两轮都做了「单进程 vs 6 进程」
1000 文件逐条 verdict+score 比对，**0 处不一致**。

### 5.5 冷启动

| | 优化前 | 优化后（最终代码） |
| --- | ---: | ---: |
| `import ScanEngine` | 1.170s | 1.147s |
| `ScanEngine(load_config())` | 2.211s | 2.166s |
| 合计 | 4.174s | ~4.1s |

**主进程冷启动没有变化**（我的改动不涉及主进程初始化路径；多出的 YARA 第二份规则集
编译约 +12ms，在噪声内）。可动的是 `engine.py` 里的 CNN 惰性加载 / 视觉门控 /
模块级 import（§7.3：2600ms + 256ms + ~0.3s 的确定项）。worker 侧每人省 256ms（§4.8）。

---

## 6. 判定一致性验证（全部真跑）

### 6.1 混合 PE 样本 capture（500 个：250 恶意 + 250 良性，大小分层）

```
python tools/bench_profile.py parity \
  --before data/reports/perf_capture_before_20261115_002204.json \
  --after  data/reports/perf_capture_after_20261115_002824.json
→ common samples: 500
  verdict mismatches: 0
  max |Δscore| = 0.000e+00   (阈值 1e-6)
  samples with |Δscore| >= 1e-6: 0
  engine score diffs: 0
  verdict hist before: {'clean': 254, 'malicious': 239, 'suspicious': 7}
  verdict hist after : {'clean': 254, 'malicious': 239, 'suspicious': 7}
[PASS] 判定一致性：verdict 全同，|Δscore|max=0.000e+00
```

> 注意：这两轮之间 lead 也在改 `engine.py`（新增 authstream/scripts 等，只作用于
> 非 PE 与截断文件），但 PE 样本的 score **逐位相同**，说明该改动不影响这批 PE 走的分支。

### 6.2 bench 级别逐条对比（覆盖五个基准组，含 1000 个真实文件）

| 对比 | 共同文件 | verdict 不一致 | \|Δscore\|max | score 逐位相同 | 引擎分不一致 |
| --- | ---: | ---: | ---: | ---: | ---: |
| before vs after（匹配负载那次） | 1496 | 0 | 0.000e+00 | 1496 | 0 |
| before vs after（最终代码那次） | 1436 | 0 | 0.000e+00 | 1436 | 0 |

（`data/reports/perf_parity_bench_before_after.txt`）

### 6.3 特征向量逐位对比（工具化，可复现）

```
python tools/bench_profile.py vectors --tag before --module data/reports/perf_snap_pe_features.py \
      --out data/reports/perf_vectors_before_20261115.json
python tools/bench_profile.py vectors --tag after \
      --out data/reports/perf_vectors_after_20261115.json
python tools/bench_profile.py vector-parity --before ... --after ...
→ 300 个样本（150 恶意 + 150 良性，2KB~8MB），1653 维
  逐位不同的维度总数: 0
  有差异的样本: 0/300
[PASS] 特征向量逐位一致
```

### 6.4 非 PE 输入组件级等价（YARA 分型 + 特征提取）

60 个真实非 PE 文件（文本/日志/图片/压缩包）：

| 项 | 结果 |
| --- | --- |
| 特征向量逐位不同 | **0/60** |
| factors 不同 | **0/60** |
| YARA 命中列表不同（旧实现 vs 新实现） | **0/60**（旧总命中 12 / 新总命中 12） |

### 6.5 官方质量门

| 工具 | 结果 |
| --- | --- |
| `tools/verify_strings.py 200` | **通过**：`count_strings` 200 个文件 0 差异；整链路 58 个样本与缓存特征矩阵 0 差异 |
| `tools/test_cache.py` | **11/11 通过**（含 T3 命名空间失效、T4 篡改整份作废、T8 损坏文件、T9 体积校验） |
| `tools/verify_parity.py 24`（C# 双端） | **不通过：28/28 文件**，但见 6.6 —— 与本优化无关 |

### 6.6 `verify_parity` 的失败是**改动前就存在**的 C# 侧漂移

```
  DIFF 1~2维 max=1e+09 ...（28 个文件全部如此）
差异最大的特征（按维度去重）：
  general/timestamp_raw         py=0.000000      cs=4291991552.000000
  general/timestamp_is_future   py=0.000000      cs=1.000000
```

- 每个文件只有 **1~2 维**不同，全部是 `general/timestamp_*` 三维；
- Python 侧按 **V6 决策**把时间戳三维置零（`pe_features.py` 里
  `b.add("general/timestamp_raw", 0.0)` 等，注释写明「用概念漂移鲁棒性换同分布表现」）；
- **旧实现快照 `perf_snap_pe_features.py` 同样输出 0.0**（用 notepad.exe 验证：
  old/new 向量逐位相同、三维都是 0.0），而 C# 端仍输出真实时间戳；
- 结论：这是 **C# FeatureExtractor 没有跟上 V6 决策**的既有缺口，不是本次优化引入的。
  建议 lead 让 C# 端把这三维也置零（或统一回滚该决策），重建 `dreamav-features.exe` 后
  再跑 `tools/verify_parity.py`：除此之外零差异，重建后应可直接通过。

---

## 7. 剩余瓶颈与给 lead 的补丁建议

> 这些文件不在我的可改范围（`engine.py` / `packers/peid.py` 等），只给行号 + 片段。
> 行号基于本轮测量时的 `dreamav/scan/engine.py`（1497 行）、`dreamav/packers/peid.py`（225 行）。

### 7.1 PEiD 全文件签名扫描（**最大收益**）

`dreamav/packers/peid.py:207-225 PeidMatcher.scan`：

```python
for offset in range(end):                      # 131072 次
    candidates = self._wildcard_first          # 57 条「首字节通配」签名
    ...
    for sig in candidates:                     # 每条都跑一次 Python 循环比字节
        if not sig.ep_only and self._matches(data, offset, sig):
```

触发点 `dreamav/scan/engine.py:1277-1282`：

```python
if not hits and looks_packed:
    limit = int(self.config.get("packers.scan_limit_bytes", 131072))
    hits = self.peid.scan(data, limit=limit)      # <- 这里 0.7~5.8 秒
```

**实测代价**：a 组 240ms/文件、占 88.4%；b 组 1096ms/文件、占 49.4%；d 组 48ms/文件、
占 26.9%。`_matches` 在 40 个小 PE 上被调用 167 万次（b 组 491 万次）。

**原型实测**（只测量，不改产品代码；脚本 `_peid_ac.py` 输出见下）：

| 方案 | 结果 |
| --- | --- |
| 现状 | 1559.7 ms/文件（38 个触发全文件扫描的样本） |
| 锚点候选集（`bytes.find` 收集候选偏移，按偏移升序验证） | 2824.5 ms/文件（**0.6×，更慢**，候选偏移太多，已弃用） |
| **Aho-Corasick 多模式锚点**（每条签名取最长连续实字节子串，latin-1 str 模式） | **442.9 ms/文件（3.5×）**，80 个文件命中列表 **0 处不一致** |

AC 原型仍对每个候选偏移验证**全部**签名；如果按「候选偏移 → 命中该锚点的签名子集」
验证（`dict[offset] -> [sig...]`），还能再快一个数量级。这也是我推荐给 lead 的实现路径：
`pyahocorasick` 本机已装（`keyword_hits` 正在用），零新依赖。
若要最小改动，次优是把 `packers.scan_limit_bytes` 从 131072 降到 16384（4~8×），
但会改变「远离入口点的壳签名」命中结果，**不建议默认开启**。

零风险的小改动：`engine.py:1277` 的触发条件加 `len(data) >= 4096`
（小于 4KB 的样本不可能有 packer stub），能跳过一部分无意义扫描。

### 7.2 大文件 YARA（`packed.yar` 的 base64 正则）

b 组 `yara` 21.6%（6 次调用共 19.2s，单次最高 5.25s，46MB 文件）；e 组 34.7%。
原因同 §4.1，但 PE 文件（MZ）无法用「非 MZ 跳过」规避，且正则没有上界。
**这是规则内容问题，不是引擎问题**：建议把 `$b64` 改成带上界的 `{48,4096}`，
或加 `filesize < 32MB`。规则集哈希变化 → 判定缓存命名空间自动失效，不会复用旧结论。

### 7.3 冷启动：`engine.py` 三处

| 位置 | 现状 | 建议 |
| --- | --- | --- |
| `engine.py:216-217` `if use_cnn: self._load_cnn()` | 无条件加载，占 init **2600ms**（onnxruntime session） | 改**惰性加载**：`__init__` 只置 `self.cnn=None`，在 `scan_bytes` 第一次真正要用 CNN 处（`engine.py` 里 `if self.cnn is not None and len(data) > 0 and not skip_cnn and not media_skip:` 之前）调用 `_load_cnn()`。树模型已决定的大多数文件不需要 CNN。 |
| `engine.py:219-222` 视觉分支 | `use_vision` 默认跟随 `vision.enabled=True`，加载 **256ms** | 门控改为 `use_vision and fusion.vision_weight > 0`（`engine.py:679-680` 已经是这个条件）。我的 `parallel.py` 已在 worker 里这么做。 |
| `engine.py:37` `from ..features.pe_features import ...` | 模块级导入 pefile/numpy，`import ScanEngine` 阶段 1.17~1.69s | 移到 `__init__` 内函数级导入（`self.extractor = PEFeatureExtractor()` 处），GUI 首屏可少等 ~0.3s。 |

另外 `_load_packers` 399ms（PEiD userdb 1.5MB 文本解析）可做紧凑缓存文件，
与 §7.1 一起改更划算。

### 7.4 非 PE 文件：1653 维特征是白算的（`engine.py:582-590`）

非 PE 文件里 `PEFeatureExtractor.extract` 的 1653 维向量**没有消费者**：tree
（`factors["valid_pe"]` 门控）、knn、openset 全部跳过，只有 `factors` 里的
`num_strings/urls/keywords` 用于原因和命名。而这条路径在真实非 PE 文件上要
11.2ms/文件（c 组 features 2.23s/200 文件），大文件更贵（1MB 文本 ~93ms，
10MB 二进制 ~205ms）。

建议：`_fill` 里对 `not valid_pe` 跳过 1653 维填充，只算「字符串统计 + keyword_hits」；
非 PE 的向量本来就只有这几组非零，**向量逐位不变**。这需要引擎侧决定「非 PE 不产出
向量」（`engine.py:584` 前后加分支），可行性我已用 factors 一致性验证过（0 差异）。

### 7.5 大文件 features 的剩余大头（我这边还能继续挖）

46MB PE 的 `extract` 优化后仍要 **400ms**：`count_strings(4MB)` 52ms、
`keyword_hits(4MB)` 65ms、overlay 熵（45MB）~100ms、`entropy_array(4MB)` 15ms、
`_byte_entropy_grid(1MB)` ~20ms、`pe_checksum` ~9ms。其中 `count_strings` 与
`entropy_array` 在 `dreamav/features/utils.py`（不在可改范围）。允许改的话，下一步是
把 `count_strings` 的 4 趟内存扫描合并成 1~2 趟（预估 52ms → ~30ms），
并给 `entropy_array` 加 256 项 log 查表。

---

## 8. 无效 / 已回退项（如实记录）

| 尝试 | 结果 | 处理 |
| --- | --- | --- |
| `keyword_hits` 改 bytes 版 Aho-Corasick（省 latin-1 解码） | pyahocorasick `add_word` 只接受 str，bytes 抛 `TypeError`；失败会让自动机退化成逐个 `bytes in`（4MB 样本 ~60ms） | **已回退**，保留原 str 自动机；`_fill_strings` 只留局部变量优化 |
| `parallel.py` 按字节均衡分块 + 大文件降并发 | 1000 文件基准测不出收益（read 占 40.8%，I/O 主导）；单进程 vs 并行差值在噪声内 | **已回退**，只保留 worker 视觉门控 |
| PEiD `scan()` 只按第一个具体字节建锚点 + `bytes.find` 候选集 | 命中列表对，但候选偏移太多，**比原实现慢（0.6×）** | 未采用；改推荐 AC 多模式方案（§7.1） |
| `pe_checksum` 按 word 索引扣除清零字段 | CheckSum 字段起始为奇数字节时会跨 word 算错 | 改为按**字节**线性扣减（实测与旧实现一致） |
| `_Builder` 每维加越界防御检查 | 1653 次比较/文件，反而变慢 | 只保留填充后的 `b.size` 断言 |
| `LoadMonitor` 在采样循环里 `psutil.process_iter` | 每 0.5s 0.1~0.3s CPU，把被测吞吐拖慢 2~5% | 改为只在开始/结束时各取一次 |

---

## 9. 复现命令与产出清单

```powershell
# 1) 基线（旧实现）与优化后（新实现）各跑一轮；A/B 要用同一时段、同负载
.\.venv\Scripts\python.exe tools\bench_profile.py bench --tag before --repeats 1 --skip-profile
.\.venv\Scripts\python.exe tools\bench_profile.py bench --tag after  --repeats 1 --skip-profile

# 2) 判定一致性（500 混合 PE + 60 真实非 PE）
.\.venv\Scripts\python.exe tools\bench_profile.py capture --tag before
.\.venv\Scripts\python.exe tools\bench_profile.py capture --tag after
.\.venv\Scripts\python.exe tools\bench_profile.py parity --before ... --after ...

# 3) 特征向量逐位对比（旧实现从快照加载）
.\.venv\Scripts\python.exe tools\bench_profile.py vectors --tag before --module data\reports\perf_snap_pe_features.py
.\.venv\Scripts\python.exe tools\bench_profile.py vectors --tag after
.\.venv\Scripts\python.exe tools\bench_profile.py vector-parity --before ... --after ...

# 4) 官方质量门
.\.venv\Scripts\python.exe tools\verify_strings.py 200
.\.venv\Scripts\python.exe tools\verify_parity.py 24
.\.venv\Scripts\python.exe -X utf8 tools\test_cache.py
```

产出（`data/reports/perf_*`）：

| 文件 | 内容 |
| --- | --- |
| `perf_baseline_20261114_234154.json` | 高负载时段的完整基线（5 组 + cProfile + 冷启动 + 并行） |
| `perf_before_20261115_003439.json` | A/B 的「优化前」（基线代码） |
| `perf_after_20261115_004212.json` | A/B 的「优化后」（负载匹配，用于端到端对比） |
| `perf_after_20261115_005328.json` | 最终代码（keyword 回退修复后）第二轮 |
| `perf_capture_before/after_*.json` | 560 样本逐条 verdict/score |
| `perf_vectors_before/after_*.json`、`perf_vector_parity.txt` | 1653 维逐位对比 |
| `perf_compare_before_after_matchedload.txt` / `_final.txt` | 共同文件子集的端到端 + 分阶段对比 |
| `perf_parity_bench_before_after.txt` | 1436~1496 文件逐条 verdict/score 对比 |
| `perf_verify_strings.txt` / `perf_verify_parity.txt` | 官方质量门原始输出 |
| `perf_snap_*.py` | 基线/优化后 4 个文件与 engine/config 的快照（可复现、可回滚） |

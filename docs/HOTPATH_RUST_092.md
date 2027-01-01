# 0.92.0 热路径 Rust 化：PE 共享特征提取极速化与占用优化

本轮继续围绕 **Rust 化、降低占用、优化现有功能、修复问题、主动防御提速** 推进。改动集中在所有 PE / 非 PE 文件扫描都会经过的共享特征提取 `dreamav_pe_shared_features` 热路径。**未启动 GUI、常驻 Guard 或内核驱动，未动态完整运行，未重打包 `dist/`**。

## 1. 改动内容

### 1.1 关键字扫描：零临时大分配 + 2 字节前缀直查表

`rust/dreamav-core/src/pefeatures.rs`：

- **消除每次扫描的 4.5 MiB 临时内存**：旧实现每次调用都会：
  - 分配并写入 4 MiB 的 `lowered: Vec<u8>`（`sample` 小写副本）；
  - 分配并清零 512 KiB 的 `first2: [u64; 65536]` 两张首字节/首二字节位图；
  - 分配 patterns / slices 若干小对象。
  新实现改为进程级 `LazyLock<KeywordMatcher>`：
  - `LOWER_BYTES: [u8; 256]` 静态 ASCII 折叠表，原字节直接扫描、不复制 haystack；
  - `pair_index: Box<[u8; 65536]>`（64 KiB）二字节前缀直接映射表：0 表示没有以该二元组开头的关键字，否则返回 pattern 分组编号；只有真实前缀才进入极小的分组比较；
  - `single_mask: [u64; 256]` 保留通用单字节关键字支持；
  - 48 个 pattern 只在进程首次使用时构建一次。
- 匹配语义保持与 Python `kw in sample.lower()` 完全一致：ASCII 大小写折叠、允许重叠、48 位命中位图。

### 1.2 宽字符串（UTF-16LE 可打印串）扫描块化

- 旧实现对两种字节对齐逐 pair 探测（4 MiB 样本每个对齐各 200 万次循环）。
- 新实现按 8 字节块读取 4 个 pair：若 4 个高位字节都非 0，说明该块不存在任何宽可打印字符，直接跳过；否则在一次块处理中检查 4 个 pair，避免旧实现每次只推进一个 pair 再重叠重载。
- 块边界保留连续 run 状态，尾部不足 8 字节的少量 pair 单独处理；ASCII/宽字符串的 run 长度、总数、最大长度统计与原 Python 参考正则 `[\x20-\x7e]{4,}` / `(?:[\x20-\x7e]\x00){4,}` 严格一致。

### 1.3 字符串统计与熵计算微优化

- 每条 ASCII 字符串事先合并为单次扫描同时判断 `.` 与 `@`，避免分别 `contains('.')` / `contains('@')` 两次扫完整串。
- `byte_entropy_grid` 的 0..2048 计数对数表改为进程级 `LazyLock`，消除每次提取重复计算 2049 次 `log2`。
- 宽字符串 run 记账抽为 `#[inline] fn record_wide_run`，减少重复分支代码体积。

### 1.4 新增回归测试

- Rust：`pefeatures::tests::optimized_keyword_and_wide_scans_match_reference_on_mixed_inputs`，使用 24 组确定性混合样本（随机 ASCII 字母、大小写混合关键字、NUL、高字节、`@`、`.`、URL/IP/邮箱/CurrentVersion、跨块宽字符串）与参考实现逐字段比对关键字位图与字符串统计。
- Python：`tests/test_rust_hotpath_092.py`（4 项）：
  - 4 个系统 PE（notepad/kernel32/advapi32/ntdll）Rust 提取器与 Python 参考向量、factors 精确相等；
  - 合成 PE 与跨块宽字符串/大小写混合关键字样本重复两次提取与 Python 参考精确相等（验证静态匹配器无跨调用状态污染）；
  - 空输入、1~2 字节、宽串最小边界、4096 字节伪随机噪声与 Python 参考精确相等。

## 2. 性能与内存实测（同机微基准，min of N；非实机全盘/实时压测）

### 2.1 `PEFeatureExtractor.extract` 整函数（0.91 旧 DLL → 0.92 新 DLL）

| 文件 | 0.91 旧 DLL | 0.92 新 DLL | 提升 |
|---|---:|---:|---:|
| notepad.exe（360 KB） | 14.05 ms | 6.07 ms | 2.31× |
| kernel32.dll（862 KB） | 42.89 ms | 16.73 ms | 2.56× |
| shell32.dll（8.31 MB） | 107.87 ms | 51.67 ms | 2.09× |
| advapi32.dll（795 KB） | 21.93 ms | 12.58 ms | 1.74× |
| ntdll.dll（2.58 MB） | 78.87 ms | 30.64 ms | 2.57× |

### 2.2 `dreamav_pe_shared_features` 纯 Rust 调用

| 文件 | 0.91 旧 DLL | 0.92 新 DLL | 提升 |
|---|---:|---:|---:|
| kernel32.dll | 25.86 ms | 9.69 ms | 2.67× |
| shell32.dll | 96.60 ms | 41.09 ms | 2.35× |
| advapi32.dll | 13.32 ms | 8.00 ms | 1.66× |
| ntdll.dll | 45.58 ms | 22.51 ms | 2.03× |

- cProfile 复核（含 profiler 放大）：ntdll.dll 单次提取由约 39 ms 降至约 26 ms，其中 Rust `shared_features` 26.6 ms、剩余 Python 侧约 12 ms（`pe_tables_summary` 3.2 ms、pefile 3.2 ms、sections/entropy 2.4 ms、header 1 ms、exports 1 ms、checksum 1 ms）。

### 2.3 峰值工作集（Windows `psutil`，shell32.dll 连续 20 次提取）

- 0.91 旧 DLL：预热后 RSS 47.1 MB，循环峰值 52.8 MB（相对预热 RSS 峰值增长 **+5.7 MB**）。
- 0.92 新 DLL：预热后 RSS 47.3 MB，循环峰值 48.6 MB（峰值增长 **+1.3 MB**）。
- 循环峰值增长降低约 **4.4 MB**，主要来自消除每次调用 4 MiB lowered 副本与 512 KiB 前缀表分配；常驻静态匹配表仅约 64 KiB。

## 3. 正确性验证

- Rust：`cargo test --offline --lib`：**100 passed**（含新增优化对等测试）。
- 32 个 `C:\Windows\System32` 系统 PE 全量对比：`extract` 与 `_extract_python` 的 1653 维向量 `np.array_equal`、factors 字典全等，**mismatches=0**。
- Python 联合回归：`test_rust_hotpath_092.py` + `091` + `090` + `089` + `test_active_defense_rust_084.py` + `test_api_guard_081.py` + `test_api_rulepack.py`：**510 passed**；特征回归 `test_rust_hotpath_092.py + test_features.py + test_pe_features_email.py + test_pe_lite.py`：**9 passed**。
- 主动防御合并路径（`ingest_with_rules`）在新 DLL 下回归通过，行为与 0.91 相同；本轮未改主动防御 C ABI，重点让所有扫描共享的 PE 特征热路径提速。
- 已知既有失败（与 0.92 改动无关）：`tests/test_engine.py` 2 项（旧测试显式 `use_*=False` 与默认 `engines.enabled` 优先级不一致）；`tests/test_realtime_rust_085.py` 2 项规则数量写死 329 断言。

## 4. 部署

- 版本：`0.92.0`。
- `rust/dreamav-core/dreamav_core.dll`：**2,936,320 字节**，SHA-256 `517C6DAE62F92B92EC9FE5E38E27C62E5EBE86ED546487093F2A7EDDD254758D`。
- `rust/dreamav-core/dreamav-realtime.exe`：**374,784 字节**（未变化），SHA-256 `B0ADEEC7BFE45B6956209B3609F7EF552DB2D649A4FA457037CA4A412C46D445`。
- 未启动 GUI、常驻 Guard 或内核驱动；未动态完整运行，未触发安全桌面；`dist/` 未重打包。

# 0.0.0.101 热路径 Rust 化：PE 元数据解析下沉 Rust（跳过 pefile 对象图）

本轮继续围绕 **Rust 化、降低占用、优化现有功能、修复问题、主动防御提速** 推进，并把版本号按用户要求改为 **`0.0.0.101`**。改动集中在 PE 特征提取必经的元数据解析路径：PE 头、数据目录、节区表、DEBUG 目录 PDB 路径与 PE 校验和全部改由 Rust 原生解析，Python 侧用轻量视图对象替代 `pefile.PE` 对象图。**未启动 GUI、常驻 Guard 或内核驱动，未动态完整运行，未触发安全桌面，未重打包 `dist/`。**

## 1. 改动内容

### 1.1 Rust 原生 PE 元数据解析（`rust/dreamav-core/src/peinfo.rs`）

- 新增 `parse_pe_info(data) -> Option<Value>`，对标准 PE 直接按固定布局读取：
  - `MZ` / `e_lfanew` / `PE\0\0` 签名；
  - `FILE_HEADER`（Machine / NumberOfSections / TimeDateStamp / Characteristics）；
  - `OPTIONAL_HEADER`（PE32 与 PE32+ 两套布局，包含 ImageBase、SectionAlignment、FileAlignment、SizeOfImage、SizeOfHeaders、CheckSum、Subsystem、DllCharacteristics、SizeOfStackReserve / SizeOfHeapReserve、NumberOfRvaAndSizes 等）；
  - `DATA_DIRECTORY`（最多 16 项，供头/导出/PDB 特征读取 Size 与 RVA）；
  - 节区表（Name 十六进制、VirtualSize、VirtualAddress、SizeOfRawData、PointerToRawData、Characteristics）；
  - `DEBUG` 目录的 CodeView PDB 路径（支持 `RSDS`（PDB 7.0，24 字节头）与 `NB10`（PDB 2.0，16 字节头））；
  - PE CheckSum（与 Python `pe_checksum` 逐位一致）。
- 新增 C ABI `dreamav_pe_info_json`（`lib.rs` 注册 `pub mod peinfo;`，`system.info.scan.c_abi` 增加 `dreamav_pe_info_json` 与 `pe_info: true`）。
- `dreamav/rust_core.py` 新增 `pe_info` 符号绑定、`pe_info(data)` 与 `pe_info_available()`；旧 DLL 缺少符号时返回 `None`/`False`，不影响原有路径。

### 1.2 轻量 PE 视图接入特征提取（`dreamav/features/pe_features.py`）

- 新增 `_PEInfoSection` / `_PEInfoView` / `_pe_info_view_rust(data)`，提供特征提取器实际读取的 `FILE_HEADER`、`OPTIONAL_HEADER`（含 `DATA_DIRECTORY` 列表）、`sections`、`DIRECTORY_ENTRY_DEBUG` 与 `_computed_checksum`。
- `_fill()` 在 `looks_like_pe` 为真时优先使用 Rust 视图，不再构造 `pefile.PE(data, fast_load=True)` 与解析 DEBUG 目录的 Python 对象图；旧 DLL、Rust 符号缺失、调用异常、非标准 PE 或字段长度异常时自动回退原 `pefile` 路径。
- `_fill_header()` 优先使用视图预计算的 `_computed_checksum`，跳过 Python 侧 `pe_checksum(data)` 的 numpy 求和；`pefile` 回退路径仍走原实现。
- 原 Python `pe_features` 的所有特征公式、维度（1653）、`factors` 字段与导出/导入热路径（`pe_tables_summary`）保持不变。

### 1.3 畸形/非标准 PE 的保守回退（保证与 pefile 逐位一致）

实现过程中用变异样本与 pefile 做了差分测试，发现以下非标准布局会让 pefile 产生不同的节区排序/截断/PDB 结果，现全部保守回退到 pefile 原路径，不进入 Rust 快速视图：

- 节区数超过 pefile 的 `MAX_SECTIONS`（0x800）、节区头全零；
- 节区原始数据越界、VirtualSize 超过 0x10000000、VirtualAddress 未按有效对齐对齐或超过 0x10000000、PointerToRawData 未按 FileAlignment 对齐或未按 0x200 对齐、PointerToRawData & ~0x1FF 越界；
- 节区 VirtualAddress 非严格递增、相邻节区虚拟范围重叠（pefile 会重新排序/裁剪）；
- DEBUG 目录条目数量超过 64 条（超大损坏 Size 会令 pefile 遍历到不可读条目后丢弃整个 DEBUG 列表，回退后语义一致）；
- PDB 解析按 pefile 语义逐条校验 28 字节目录项并映射 RVA：任一条目不可读/解包失败则整个 PDB 列表视为无效；CodeView 记录截断时跳过该条，RSDS / NB10 的 PDB 字节长度与 pefile `PdbFileName` 完全相同（包含标准 PE 常见的尾部 `\0`）。

### 1.4 校验和向量化

- `pe_checksum` 的 16 位字求和改为 x86_64 SSE2 实现：`_mm_loadu_si128` 一次读 16 字节，分别对低字节/高字节用 `_mm_sad_epu8` 求无符号字节和并累加到 u64 轨道，最终 `sum(low) + 256 * sum(high)` 即全部 little-endian 16 位字之和；尾部不足 16 字节与奇数字节按原逻辑处理，非 x86_64 保留标量实现。
- 该实现与 Python `pe_checksum` 的“清零 CheckSum 字段后两次折叠加文件长度”算法逐位一致，避免了普通 Rust 标量循环扫描 8 MB DLL 时比 numpy 更慢的问题。

### 1.5 新增回归测试

- Rust（`peinfo::tests` 4 项）：
  - `parses_minimal_pe_headers_sections_pdb_and_checksum`：最小 PE32+ 头、节区名、PDB 路径、校验和公式独立复算；
  - `checksum_matches_scalar_reference_across_lengths`：26 种长度（含 0/1/奇偶/15~17/151~153 等边界与 CheckSum 字段附近）与标量参考逐位相等；
  - `rejects_ambiguous_layouts_for_pefile_fallback`：超大 DEBUG Size、未对齐节区指针必须返回 `None` 走回退；
  - `rejects_non_pe_and_truncated_inputs`：非 PE / 截断输入返回 `None`。
- Python（`tests/test_rust_hotpath_093.py` 4 项）：
  - 系统 PE（notepad / kernel32 / advapi32 / ntdll / SysWOW64 kernel32）Rust 视图逐字段对照 pefile（FILE_HEADER、OPTIONAL_HEADER 24 字段、16 项 DATA_DIRECTORY、节区表全部字段与 `get_data()`、PDB、checksum），同时 `extract` 的 1653 维向量与 `factors` 与 pefile 原路径完全一致；
  - 5 类畸形/非标准 PE（超大 DEBUG Size、未对齐 raw pointer、节区 VA 倒序、全零节区头、截断节区表）必须回退且结果与 pefile 原路径一致；
  - `rust_core.pe_info` 返回 `None` 或抛异常时回退 pefile，结果不变；
  - 120 组确定性变异样本差分测试，向量/factors 与 pefile 原路径零差异。

## 2. 微基准（同机，单次调用最小值）

被替换的 **PE 元数据解析段**（旧：`pefile.PE(fast_load=True) + parse_data_directories(DEBUG) + Python pe_checksum(data)`；新：`_pe_info_view_rust(data)`，含 Rust 解析与 SSE2 校验和）对比：

| 文件 | 旧 pefile + Python checksum | 新 Rust 视图 | 提升 |
|---|---:|---:|---:|
| notepad.exe（360 KB） | 0.67 ms | 0.17 ms | 3.9× |
| kernel32.dll（862 KB） | 0.72 ms | 0.19 ms | 3.8× |
| shell32.dll（8.31 MB） | 2.63 ms | 0.63 ms | 4.2× |
| advapi32.dll（795 KB） | 0.82 ms | 0.19 ms | 4.3× |
| ntdll.dll（2.58 MB） | 1.95 ms | 0.37 ms | 5.2× |

说明：最终一轮微基准时机器上有并行评测/测试进程（多进程 pytest 与 14 工人白样本评估）运行，整函数 `extract` 的端到端耗时波动明显，本报告不据此声称整函数端到端提速倍数；上表仅衡量本轮被替换的 PE 元数据解析 + 校验和段。该段在全部 5 个样本上稳定降低到原耗时的 1/3.8~1/5.2，并同时消除了每文件 pefile 的 Python 对象图分配。

## 3. 正确性验证

- Rust：`cargo test --offline --lib` **104 passed**（含新增 `peinfo` 4 项与 `checksum` 标量对等手段）。
- 系统 PE 差分：`C:\Windows\System32` 抽 90 个 + `C:\Windows\SysWOW64` 抽 40 个（共 130 个 `.dll/.exe`，覆盖 32/64 位），Rust 新视图全部命中，`extract` 与“强制回退 pefile”的 1653 维向量 `np.array_equal` 与 `factors` 全等，**accepted=130 / mismatches=0**。
- 变异差分：notepad 600 组 + kernel32（32/64 位）900 组确定性字节翻转/随机片段覆盖/截断，共 1500 组，Rust 视图 vs pefile 回退路径 `factors` 与向量零差异；其中未通过严格布局检查的样本全部回退 pefile。
- 部署后 Python 联合回归：`test_rust_hotpath_093.py` + `092` + `091` + `090` + `089` + `test_active_defense_rust_084.py` + `test_api_guard_081.py` + `test_api_rulepack.py` + `test_features.py` + `test_pe_features_email.py` + `test_pe_lite.py`：**520 passed**。
- 部署前的 `target/release` 新 DLL 也单独跑了 `test_rust_hotpath_093.py + 092.py`：**7 passed**；系统 PE 校验和与 Python `pe_checksum` 逐 PE 相等。
- 已知既有失败（与本轮改动无关，未改相关逻辑）：`tests/test_engine.py` 2 项（测试用旧 `use_*=False` 与默认 `engines.enabled` 优先级不一致）；`tests/test_realtime_rust_085.py` 2 项（规则数量断言写死 329，当前为 335）。

## 4. 部署

- 版本号：`dreamav/__init__.py` 的 `__version__` 已改为 **`0.0.0.101`**。
- `rust/dreamav-core/dreamav_core.dll`：**2,949,120 字节**，SHA-256 `42B84F22283656544EC3AB1959D47D27AA21C8C70D9B0369096D974557AA4DE6`；已覆盖部署到 `rust/dreamav-core/dreamav_core.dll`。
- `rust/dreamav-core/dreamav-realtime.exe`：**374,784 字节**（未变化），SHA-256 `B0ADEEC7BFE45B6956209B3609F7EF552DB2D649A4FA457037CA4A412C46D445`。
- 未启动 GUI、常驻 Guard 或内核驱动；未动态完整运行，未触发安全桌面；`dist/` 未重打包。

# 0.90.0 热路径 Rust 化：PE 分支共享尾部特征 + 区间熵 + 关键字大小写修复

## 目标

继续围绕用户四条线推进：**Rust 化、降低占用、提高性能、修复 bug**。本轮聚焦实时文件防护/扫描热路径中的 **PE 特征提取**：在 0.89.0 非 PE 分支已 Rust 化之后，PE 分支仍然在 Python 中完成昂贵的字符串统计、关键词匹配、字节分布/熵网格、整体熵与节区熵计算。本轮把这些共享计算下沉到 Rust，并修复 0.89.0 Rust 非 PE 路径的关键字大小写漏检 bug。

> 约束说明：本轮未启动 DreamAV GUI、常驻 Guard 或内核驱动，未做动态完整运行，未触发安全桌面；`dist/` 未重新打包。以下性能数据均为**同机、提取器层的微基准**，不代表实机实时防护全盘实测收益。

## 改动内容

### 1. PE 分支共享尾部特征下沉 Rust

- `rust/dreamav-core/src/pefeatures.rs`
  - 抽出 `shared_extract(data)`：对任意输入（含 PE）计算共享尾部特征，沿用既有非 PE 路径的字符串统计（ASCII/UTF-16LE、URL/IP/邮箱/注册表键）、48 项关键字位图、256 桶字节直方图、16×16 字节-熵二维网格，以及整体/头尾熵；`non_pe_extract` 复用该函数，行为保持不变。
  - 优化 Rust 共享特征实现：
    - `byte_entropy_grid` 预计算 `log2(count)` 表，移除每窗口 256 次 `log2` 调用；
    - `keyword_mask` 按字节小写折叠后，以首字节预筛 + 前两字节 64K 查找表定位候选关键字，避免逐字节扫描所有模式；
    - `contains_subslice` 改为首字节定位后再比较，减少大样本逐窗口比较开销。
- `rust/dreamav-core/src/lib.rs`
  - 新增直通 C ABI `dreamav_pe_shared_features(data,len,out,cap,meta)`：与 `dreamav_pe_nonpe_features` 相同布局，但对 PE 输入也返回共享特征（0 成功 / -1 参数错误 / -3 panic）。
  - 新增直通 C ABI `dreamav_pe_entropy_ranges(data,len,starts,lens,count,out)`：一次调用批量计算任意 `(start,length)` 区间香农熵，只传偏移/长度，不复制 Python 字节切片；越界自动裁剪为空区间 0.0。
  - `system.info.scan.c_abi` 登记新符号并标记 `shared_features=true`、`entropy_ranges=true`。
- `dreamav/rust_core.py`
  - 新增绑定与 Python 包装：`shared_features()` / `shared_features_available()`、`entropy_ranges()` / `entropy_ranges_available()`；旧 DLL 缺符号时返回 `None`。
- `dreamav/features/pe_features.py`
  - PE 输入先通过 `rust_core.shared_features` 预取共享向量/元数据，再交给 `_extract_python(data, shared=...)`；`_fill` 使用 Rust 的文件/头尾熵与字符串/关键字/字节分布尾部；`_fill_pe` 使用 Rust 区间熵计算覆盖层熵；`_fill_sections` 使用 Rust 批量区间熵计算区段熵。
  - `_extract_python(data)` 保持单参数兼容；外部单参数 monkeypatch 触发 `TypeError` 时自动回退完整 Python 路径；旧 DLL / Rust 不可用 / 共享数据异常均回退原 Python 实现，检测语义不变。
  - 新增固定偏移常量 `STRINGS_OFFSET` / `KEYWORD_OFFSET` / `BYTE_HIST_OFFSET` / `BYTE_ENT_OFFSET`，与 Rust 向量布局对齐。

### 2. 修复 Rust 关键字大小写漏检 bug

0.89.0 的 Rust `keyword_mask` 将样本统一小写后，却直接与原始 `KEYWORDS` 中的混合大小写模式比较（如 `IsDebuggerPresent`、`CreateRemoteThread`、`GetProcAddress`、`LoadLibrary`、`RSA`、`Tor`、`AES`、`WScript.Shell` 等），导致这些关键字在 Rust 快速路径中永远无法命中，与非 PE/PE 的 Python 参考路径语义不一致。

- 修复：构造匹配模式时统一做 ASCII 小写折叠，与 Python `kw in sample.lower()` 一致（`keyword_mask`，`rust/dreamav-core/src/pefeatures.rs`）。
- 回归：新增 Rust 单测覆盖全部 48 个关键字与混合大小写样本；Python 端对非 PE / PE 样本逐向量、逐 `factors` 与 `_extract_python` 对比完全相等。

## 验证

### Rust

- `cargo test --offline --lib`：**95 passed, 0 failed**（含新增 `shared_extract_handles_pe_input_without_claiming_non_pe`、`shared_features + entropy_ranges` C ABI 往返测试、48 关键字混合大小写测试）。
- `cargo build --release --offline` 成功。

### Python 测试

- 新增 `tests/test_rust_hotpath_090.py`（8 项）：共享特征/区间熵可用性与语义、混合大小写关键字、PE 分支向量/因子精确对等、PE 共享路径调用与旧 DLL 回退、单参数 `_extract_python` monkeypatch 兼容、无符号回退。
- `pytest tests/test_rust_hotpath_090.py tests/test_rust_hotpath_089.py tests/test_features.py tests/test_pe_features_email.py tests/test_pe_lite.py -q`：**21 passed**。
- 实时相关回归：`test_realtime_scan.py`、`test_realtime_rust_085.py`、`test_realtime_rust_086.py`、`test_rust_realtime_064.py`、`test_rust_realtime_065.py`：**31 passed**。
- `pytest tests/test_engine.py -q`：**17 passed, 2 failed**，为共享工作区既有失败（`test_scan_real_pe` 的 `factors={}`、`test_cache_by_sha` 的 `r2.cached=False`；根因是当前默认 `Config().engines.enabled` 含 `hashes`，导致 `use_hashes=False` 仍加载本机白名单并命中 notepad 白名单快速返回，与本轮改动无关，本轮未改动 `engine.py`）。

### 提取器层微基准（同机，非实机全盘/实时防护实测）

PE 输入，单次提取取 3 次最小耗时（Python 参考路径 `_extract_python(data)` vs 新共享路径 `extract(data)`，矩阵向量/因子逐位一致）：

| 系统 PE | 大小 | Python 参考 | Rust 共享尾部 | 提取器层加速 |
|---|---:|---:|---:|---:|
| notepad.exe | 360,448 B | 21.0 ms | 7.5 ms | 2.82× |
| kernel32.dll | 862,048 B | 65.2 ms | 24.0 ms | 2.71× |
| shell32.dll | 8,306,176 B | 152.5 ms | 89.9 ms | 1.70× |
| advapi32.dll | 795,272 B | 45.8 ms | 17.8 ms | 2.57× |
| ntdll.dll | 2,575,072 B | 91.4 ms | 52.8 ms | 1.73× |

Python 堆峰值（`tracemalloc`，提取器层，**仅 Python 分配，不含 Rust 原生临时内存**）：

| 样本 | Python 参考峰值 | Rust 共享尾部路径峰值 |
|---|---:|---:|
| kernel32.dll | 13,564.1 KiB | 602.7 KiB |
| shell32.dll | 39,754.7 KiB | 411.6 KiB |

Rust 共享特征单独耗时：notepad 5.2 ms、kernel32 14.1 ms、shell32 65.8 ms、advapi32 11.5 ms、ntdll 31.0 ms。

## 部署

- `rust/dreamav-core/dreamav_core.dll`：**2,874,368 字节**，SHA-256 `D8C8F3E5FD7C44410B8D76DDFEF2E0BC8636B85C403262C0288A25DD8DE7E665`
- `rust/dreamav-core/dreamav-realtime.exe`：**374,784 字节**，SHA-256 `39241728243D53CDE6DFC8DEF73DDD7F590FD4CB01760D5DC4829A5ABCC3C0A4`
- 版本号 `dreamav/__init__.py`：`0.90.0`
- 未启动 GUI / 常驻 Guard / 驱动，未动态完整运行，未触发安全桌面；`dist/` 未重打包。

## 修改文件

- `rust/dreamav-core/src/pefeatures.rs`
- `rust/dreamav-core/src/lib.rs`
- `dreamav/rust_core.py`
- `dreamav/features/pe_features.py`
- `dreamav/__init__.py`
- `tests/test_rust_hotpath_090.py`
- `docs/HOTPATH_RUST_090.md`
- `CHANGELOG.md`

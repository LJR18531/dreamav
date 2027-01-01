# DreamAV 0.59.0 实时防护热路径 Rust 化说明

日期：2026-12-31。遵守“不完整动态运行”约束：本轮未启动 DreamAV GUI/Guard/驱动，未触发安全桌面；验证仅使用 Rust 单元测试、Python 单元测试和库级微基准。

## 改动

### 1. Rust 哈希与单次扫描
- 新增 `rust/dreamav-core/src/hash.rs`：纯 Rust `FileSha256` 封装（基于 `sha2`），供 `scan.rs` 的 `hash_file`、`file_features_with_sample`、`read_file_capped_into` 共用。
- 流式读取块 64KiB → 256KiB，并新增 `read_chunk_size`：按文件大小在 4KiB–256KiB 间取值，小文件不再分配 256KiB 缓冲。
- `file_features_with_sample` 在一次流式读取中返回特征与前 4MiB 采样；`realtime::scan_path` 直接复用采样解析 PE data directory 和 `.rsrc` 感染快判据，避免二次 `open`/`read`。非 PE 文件不再解析 data directories。
- 新 C ABI `dreamav_sha256_file_hex(path_ptr, path_len, out_ptr, out_cap)`；`system.info.scan.c_abi` 已列出。

### 2. Python 接入与重复 I/O
- `dreamav/rust_core.py`：绑定 `dreamav_sha256_file_hex`，新增 `sha256_file_hex(path)`（校验 64 位十六进制，失败返回 `None`）。
- `dreamav/trust/store.py`：`sha256_file` 默认块（1MiB）优先调用 Rust 哈希，不可用/失败回退 `hashlib`；自定义 `chunk` 保持原实现。
- `realtime_scan` 请求字段修正为 `max_scan_prefix`；Rust `handle_scan` 同时兼容旧的 `max_prefix`。
- R0 `_trusted_rescan` 对大文件只调用一次 `_run_rust_large_scan`，并复用其哈希给 `_scan_gate`，消除 Python `sha256_file` + Rust 重读。

### 3. 判定与统计修复
- Guard `RealtimeScanEngine._fast_scan_large` 与 R0 `FileScanBroker._rust_large_scan`：仅 `recommended == "fast_clean"` 且 `needs_deep` 为假才直接 clean；`malicious` 必须带 `infection.detected`，无感染证据或未知枚举一律回退完整引擎深扫。
- Guard 恶意文件修复方案的 `quick.elapsed_ms` 改为从扫描开始计算的总耗时。

### 4. Sidecar 与监听器生命周期
- `realtime_watch.rs`：`has_prefix` 不再 `format!` 分配，`extension_of` 返回 `&str`；`EventProcessor` 增加 `next_due_cache`，无到期项时 tick O(1) 早退。
- `dreamav-realtime.rs`：批量 flush 输出；`stat_candidate` 单次 `symlink_metadata` 读属性；`parse_notifications` 将文件名长度限制在单条记录边界内并要求偶数 UTF-16 长度，遇 NUL 截断。
- `rust_watcher.py`：reader/stderr 线程绑定进程对象；`_mark_dead` 仅处理当前进程；写锁内检查存活状态；新增 `_fail_pending` 唤醒等待线程；`stop()` 清理。
- `watchers.py`：`_on_rust_root_error`/`_on_rust_exit` 增加来源校验，忽略旧 sidecar 迟到回调。

## 验证

- Rust：`cargo test --offline` 结果 lib **46 passed** + bin **1 passed**；`cargo build --release --offline` 成功，无 warning。
- Python：相关回归最终 **61 passed**（`test_rust_realtime_059.py`、`test_rust_realtime_058.py`、`test_realtime_scan.py`、`test_r0_file_broker.py`、`test_trust_store.py` 共 35；`test_guard_etw.py`、`test_guard_trust.py`、`test_guard_ransomware_burst.py`、`test_file_hash_tool_054.py` 共 26）。
- 新增 `tests/test_rust_realtime_059.py`：哈希与回退、`max_scan_prefix`、严格快扫判定（Guard/R0）、旧 reader/旧 sidecar 回调隔离。

## 425MiB 微基准

原始结果见 `docs/realtime_bench_059.json`（425MiB = 445,644,800 字节，SHA-256 `5266a02a…4b58c11510`，3 次取中位）：

| 路径 | 中位耗时 | 说明 |
| --- | ---: | --- |
| Python `hashlib.file_digest` | 338.3 ms | 打开 + 读 + 哈希 |
| Python `sha256` 1MiB 分块 | 394.5 ms | 旧 `trust.store.sha256_file` 风格 |
| Rust `sha256_file_hex` | 320.4 ms | 纯 Rust 流式读 + SHA-256 |
| Rust `realtime.scan` | 351.3 ms | 整文件 SHA-256 + 4MiB 前缀/64KiB 尾部特征 + PE 快判据，约 1.27GB/s |

结论：Rust 哈希与 CPython `file_digest` 基本同级（略快约 5%），比旧 Python 1MiB 分块读取哈希约快 19%；`realtime.scan` 在 351ms 内完成整文件哈希和特征分析。以上为缓存热态下的库级数据，不含驱动门控、策略引擎与整机后台防护影响。

## 未做/边界

- 未重新打包冻结包；`dist/` 仍是 0.58.0 产物。需完成真机/驱动验证后再运行 `packaging\build.ps1`。
- Guard 小文件 `scan_file`/`scan_snapshot` 仍由 Python 读 bytes（pinned handle 语义复杂，未在本轮改动）。
- sidecar 事件批量 JSON 协议、全仓库 Python 迁移未纳入本轮。

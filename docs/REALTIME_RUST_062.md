# 0.62.0 实时文件防护 Rust 化继续：Rust 句柄精确读取与 Guard 单次验证打开

日期：2026-12-31

## 本轮改动

### 1. Rust 句柄精确读取 C ABI
- `rust/dreamav-core/src/scan.rs` 新增 `read_handle_bytes(handle, expected_size, max_bytes)`：
  - Windows 下用 `ManuallyDrop<File>` 借用调用方文件句柄，不接管/不关闭句柄。
  - 读取前校验 `metadata().is_file()`、实际大小必须严格等于 `expected_size` 且不超过 `max_bytes`。
  - 保存并恢复调用方共享文件游标（Windows 复制/借用句柄共享游标）；读取后检查长度仍等于 `expected_size`，拒绝读到变化中的文件。
  - 非 Windows 提供返回错误的桩函数，保持跨平台编译。
- `rust/dreamav-core/src/lib.rs` 新增 C ABI：
  - `dreamav_read_handle_bytes_alloc`：返回新分配的精确字节缓冲区指针/长度；错误码 `-1` 打开/元数据失败、`-2` 读取失败、`-3` 大小不匹配或超过上限、`-5` 参数无效。
  - `dreamav_free_bytes`：释放上述缓冲区。
  - `system.info` 的 `scan.c_abi` 增加这两个符号。
- 新增 Rust 单测 `handle_read_checks_size_and_restores_cursor`（读取、游标恢复、大小不匹配/超上限拒绝）。

### 2. Python 桥与 Guard 接入
- `dreamav/rust_core.py`：可选绑定 `dreamav_read_handle_bytes_alloc` / `dreamav_free_bytes`（旧 DLL 缺符号时保持兼容，不破坏加载）；新增 `read_handle_bytes(handle, expected_size, *, max_bytes=None) -> bytes | None`，失败/旧 DLL 返回 `None` 供回退。
- `dreamav/guard/winapi.py` 新增 `read_verified_handle(handle, expected_size)`：
  - `<=128 KiB` 小文件优先走 Rust 句柄精确读取；旧 DLL、桥异常或长度不符时回退 `read_open_file`。
  - `>128 KiB` 继续走 Python 文件流单次读取：ctypes 返回需要额外一次内存拷贝，实测 1 MiB 时 Rust 句柄路径 0.827 ms 对 Python 0.535 ms，避免让中等文件变慢。
- `dreamav/guard/scanner.py`：`ScanService._scan_snapshot` 小文件分支从 `read_open_file` 改为 `read_verified_handle`，在 `checked_file` 的只共享读已验证句柄内完成 Rust 精确读取；失败保持原 Python 回退与大小变化异常语义。
- `dreamav/guard/realtime_engine.py`：`RealtimeScanEngine.scan_file` 所有普通文件先通过 `verified_file` 一次打开并校验，再按大小走：
  - 大于 `fast_scan_threshold`：保持 Rust `realtime.scan_handle` 句柄快扫；需深扫且 `<=64 MiB` 时复用同一已验证句柄读取后交完整引擎，`>64 MiB` 交由基础引擎。
  - 小/中等文件：通过 `read_verified_handle` 读取后交 `scan_bytes`；已验证句柄路径已尝试后不再按路径重复快扫。
  - `verified_file` 打开失败（硬链接/重解析点/非普通文件）回退原 `p.stat()/p.read_bytes()` 路径逻辑与基础引擎。
  - 不再对普通文件先 `p.stat()` 再按路径重开；`Path.read_bytes()` 仅在小文件大小上限内或回退路径使用。

### 3. Sidecar 通知解析减分配与状态可观测
- `rust/dreamav-core/src/bin/dreamav-realtime.rs`：
  - `parse_notifications` 返回 `(&'static str, String)`，动作名不再每条通知 `to_string()` 分配。
  - 预计算 `root.trim_end_matches('\\')`，避免每条通知重复裁剪；仅在文件名实际包含 `/` 时执行 `replace`。
  - 新增单测 `parse_notifications_normalizes_forward_slashes_and_action`。
- `dreamav/guard/rust_watcher.py`：`RustRealtimeSidecar.status()` 各分支透出 `event_batching`，配合 0.61 的批处理协议方便状态检查。

## 验证（遵守“不要动态完整运行”约束）

- 未启动 DreamAV GUI、Guard、服务、驱动或任何会触发安全桌面的完整运行；仅做 Rust 单元测试、release 构建、Python 单元/库级测试与独立 sidecar `--info`。
- Rust：`cargo test --offline` **58 passed（lib）+ 3 passed（dreamav-realtime bin）**；`cargo build --release --offline` 成功。
- Python：`tests/test_rust_realtime_062.py` **7 passed**；与 `test_rust_realtime_058.py`、`059`、`060`、`061`、`test_realtime_scan.py`、`test_r0_file_broker.py`、`test_rust_pq.py` 联合回归 **57 passed in 34.86s**；修改的 5 个 Python 文件 `py_compile` 通过。
- 独立 sidecar `dreamav-realtime.exe --info`：`{"backend":"rust-rdcw","event_batching":true,"max_roots":60,"pid":...,"version":"1.0"}`。

## 真实微基准（`docs/realtime_bench_062.json`）

单机、每项 5 次预热 + 100 次中位数，包含 `verified_file` 打开/校验：

| 文件大小 | Python 文件流读取 | Rust 句柄读取 | 实际选用 |
|---:|---:|---:|---|
| 1 KiB | 0.247 ms | 0.203 ms | Rust |
| 4 KiB | 0.299 ms | 0.239 ms | Rust |
| 64 KiB | 0.260 ms | 0.221 ms | Rust |
| 256 KiB | 0.259 ms | 0.237 ms | Python 流（阈值保守） |
| 1 MiB | 0.535 ms | 0.827 ms | Python 流（避免双拷贝） |

**如实说明**：小文件（≤128 KiB）Rust 句柄读取有小幅收益（约 0.02–0.06 ms/文件，微基准有噪声），主要收益是把小文件读取从 Python `DuplicateHandle` + `os.fdopen` 链路迁入 Rust，并保持已验证句柄约束；1 MiB 时 ctypes 额外拷贝使 Rust 路径反而慢约 0.29 ms，因此阈值设为 128 KiB。本轮未重跑 425 MiB 大文件基准，不宣称大文件吞吐提升；Guard 小文件完整 Python 引擎仍未迁移，仓库整体 Python 代码占比未在本轮重新统计，不虚报占比数字。

## 版本与边界

- `dreamav/__init__.py` 由 `0.61.0` 升至 `0.62.0`（按原始字节替换）。
- 未重新打包，`dist/` 仍为 0.58.0 旧产物；需管理员环境完成后续真机/驱动验证后再打包。
- 外部并发修改的 `rust/dreamav-core/src/scriptscan.rs` 未触碰；构建期间其测试数从 56 变为 58，属于外部并行改动。

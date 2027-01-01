# 0.60.0 实时防护 Rust 句柄快扫与单次打开

## 目标与约束

- 继续 Rust 化实时文件防护热路径、降低 Python 占比、修掉按路径重复打开带来的性能与竞态问题。
- 按用户要求，本轮**不启动 DreamAV GUI、Guard、驱动，不进行完整动态运行**，避免出现无法关闭的安全桌面；只做静态检查、Rust 单元测试、release 构建、Python 单元/库级集成测试。

## Rust 改动（`rust/dreamav-core/src/`）

1. `scan.rs`
   - 新增 `file_features_with_sample_from_file(&mut File, path, max_scan_prefix)`：从文件开头重置游标后，一次流式读取完成整文件 SHA-256、4MiB 前缀采样、尾部 64KiB 采样、PE 解析、字符串统计与 overlay 熵；返回特征与前缀样本。
   - 原 `file_features_with_sample(path, ...)` 改为“打开文件 + 调用上述函数”的薄封装，路径扫描与句柄扫描共用同一实现。
2. `realtime.rs`
   - Windows `win_id::identity` 改为 `identity_from_file(&File, size)`，直接对已打开句柄调用 `GetFileInformationByHandle`，不再二次 `File::open`。
   - 新增 `scan_open_file(&mut File, path, expected_size, max_prefix)`：同一句柄上完成 `metadata`、文件身份、流式特征（含哈希）与 PE 感染快判据；`expected_size` 不匹配直接报错。
   - `scan_path` 由原先“metadata + 打开文件取身份 + 再次打开扫描”改为**单次 open**。
   - 新增 `scan_handle(handle, path, expected_size, max_prefix)`（Windows）：通过 `File::from_raw_handle` + `ManuallyDrop` 借用调用方句柄，再 `try_clone()` 给扫描使用，不关闭调用方句柄；扫描前保存当前文件指针，扫描后（含失败路径）恢复，避免 Windows 复制句柄共享文件对象游标带来的副作用。
   - `quick_pe_infection` 改为接收 `&mut File`；当 `.rsrc` 节超出 4MiB 采样时，在同一句柄上 seek 到节起始并读取，不再按路径重新打开文件。
   - 新增 JSON 协议 `realtime.scan_handle`，`realtime.info` 的 `ops` 与 `handle_scan` 能力同步暴露。

## Python 接入（`dreamav/`）

1. `rust_core.py`
   - 新增 `realtime_scan_handle(handle, path, *, expected_size=None, max_prefix=None)`；非 Windows 或无效句柄直接抛 `RustCoreError`，调用 `realtime.scan_handle`。
2. `guard/realtime_engine.py`
   - `_fast_scan_large(path, size, *, handle=None)`：有句柄时优先调用 `rust_core.realtime_scan_handle(handle, path, expected_size=size)`；句柄调用异常（例如旧 DLL 未实现该方法）时回退 `rust_core.realtime_scan(path)`。
   - `fast_scan_file(path, *, handle=None, size=None)`：支持调用方传入已校验大小与句柄，避免再次 `stat`/按路径打开。
3. `guard/scanner.py`
   - `ScanService._scan_snapshot` 大文件分支重构：仍在 `pinned_parent` + `checked_file` 上下文内（句柄以只共享读方式打开，写入/替换会被拒绝）时，调用 `fast_scan_file(task.path, handle=handle, size=info.size)`；扫描后再用 `pinned_parent` + `checked_file` 校验父目录 identity 与文件 identity 未变。
   - 旧引擎的 `fast_scan_file(path)` 不接受 `handle` 关键字时，捕获 `TypeError` 回退原签名，不破坏兼容测试。
   - 保留扫描前的停止/ `_should_scan` 检查，避免任务取消后仍继续扫描。

## 测试与验证

- Rust：`cargo test --offline` 结果 **47 passed（lib）+ 1 passed（dreamav-realtime bin）**；新增 `realtime::tests::scan_handle_matches_path_scan_and_checks_expected_size`，验证句柄扫描与路径扫描 SHA-256/大小/推荐一致、调用方文件游标保持、错误 `expected_size` 被拒绝。
- Rust release：`cargo build --release --offline` 成功；`dreamav_core.dll`、`dreamav-realtime.exe` 已更新（本机时间 2026/12/31 19:16）。
- Python：新增 `tests/test_rust_realtime_060.py`（3 项）；与 `tests/test_rust_realtime_059.py`、`tests/test_rust_realtime_058.py`、`tests/test_realtime_scan.py` 联合回归 **25 passed in 22.38s**。
  - `test_realtime_scan_handle_matches_path_and_restores_cursor`：真实 Python 文件句柄经 `msvcrt.get_osfhandle` 传给 Rust，结果与路径扫描一致，扫描前后 `tell()`/后续读取保持正常，错误大小抛 `RustCoreError`。
  - `test_realtime_engine_prefers_handle_scan_and_falls_back_to_path`：验证引擎优先走句柄扫描，句柄调用异常时回退路径扫描。
  - `test_scan_service_snapshot_scans_pinned_handle_via_rust`：构造 2MiB 文件，通过真实 `ScanService._scan_snapshot` 的 pinned 句柄 + 真实 Rust DLL 完成大文件快扫，且不调用 `read_open_file`、不按路径重开。

## 如实说明

- 本轮收益主要是结构性的：路径扫描打开次数 3→1；Guard 大文件快照不再按路径重开文件，扫描期间保持只共享读句柄并二次核验身份，缩小 TOCTOU 窗口；`quick_pe_infection` 对大 `.rsrc` 节不再二次打开。
- 本轮未重新创建 425MiB 基准文件，不报告新的吞吐量数字，也不宣称数量级提速。
- 尚未迁移的部分：Guard 小文件仍走完整 Python 引擎；R0 `FileScanBroker` 大文件扫描仍是 Python 身份读取 + Rust 路径扫描 + Python 复核；整个仓库 Python 占比未在本轮重新统计。
- 未重新打包；`dist/` 仍为 0.58.0 旧产物。版本号 `dreamav/__init__.py` 已按原始编码字节升至 `0.60.0`。

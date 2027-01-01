# 0.65.0 实时文件防护全链路优化（Rust 直通 C ABI、watcher 调度与有界统计）

日期：2026-12-31

本轮在 0.64.0 真机驱动验证的基础上，继续优化实时文件防护的 Rust 热路径、减少 Python 侧开销并修复长期运行缺陷；同时重新加载驱动做了真机文件门控验证。未启动 GUI，未运行恶意样本。

## 本轮改动

### 1. Rust 实时快扫直通 C ABI（减少 JSON 双层往返）
- `rust/dreamav-core/src/lib.rs` 新增导出：
  - `dreamav_realtime_scan_path(path_ptr, path_len, max_prefix)`；
  - `dreamav_realtime_scan_handle(handle, path_ptr, path_len, expected_size, max_prefix)`。
  两者在 Rust 内直接调用 `realtime::scan_path` / `realtime::scan_handle`，只把结果包一层 `{"ok":true,"result":...}` 返回，不再经过通用 JSON 请求解析 + `serde_json::Value` 二次封装；`realtime.info` 增列 `c_abi`。
- `rust/dreamav-core/src/realtime.rs::scan_open_file` 复用调用方已取得的文件大小，不再让 `file_features_with_sample_from_file` 二次 `metadata()`；结果构造改为移动 `features` 的 `path/sha256/pe/strings_sample` 等字段，去掉整份 PE 区段表、字符串样本、路径与哈希的克隆。
- `dreamav/rust_core.py` 绑定新符号为可选能力：新 DLL 走直通 C ABI，旧 DLL 缺少符号时自动回退原 `realtime.scan` / `realtime.scan_handle` JSON 调用，不影响兼容性。
- Rust 单测 `realtime_direct_c_abi_matches_json_dispatch` 校验直通路径/句柄结果与 JSON 分发一致；Python 新增 `test_direct_realtime_c_abi_avoids_json_call_roundtrip` 与缺失符号回退测试。

### 2. Rust watcher 候选调度 O(n) → O(log n)
- `rust/dreamav-core/src/realtime_watch.rs::EventProcessor` 新增有序截止时间表 `BTreeSet<(ready_ms, normalized_path)>`，移除 `due_dirty`/`next_due_cache`。
  - 新增/合并/删除候选只做 O(log n) 的插入/删除，不再每次合并都置脏并在下一轮全量扫描 `pending`；
  - `next_due_ms()` 直接取有序集合首元素；
  - `tick()` 用一次 `split_off` 取出所有到期候选，天然按 `(ready_ms, normalized_path)` 排序，保持原稳定顺序且不再每候选克隆 key 字符串；
  - 截止时间使用 `saturating_add`。
- 新增单测 `schedule_tracks_heavy_remerge_churn_and_tie_order`：80 个候选 + 对最早候选 500 次连续重写，断言调度表无过期项、重合并候选只在新截止时间触发一次。

### 3. sidecar 事件与通知解析减分配
- `dreamav-realtime.rs` 事件输出改为 `encode_events` 直接 `serde_json::to_writer` 写入字节缓冲：单事件/`events` 批消息不再为每条事件构造 `serde_json::Value` 树；`WatchEvent` 增加可选 `kind` 字段（仅文件变更事件序列化为 `"kind":"change"`，burst/overflow 不输出），JSON 结构与原实现一致。
- `parse_notifications` 的 UTF-16 文件名解码改为直接 `decode_utf16` 流式收集，去掉每条通知的临时 `Vec<u16>`；主循环复用 `handles` / `wait_to_root` 向量，避免每轮重建。
- 更新 bin 单测 `event_batch_keeps_single_event_shape_and_change_kind` 覆盖单事件、批事件、空输入与 burst 无 `kind` 字段。

### 4. Python 实时路径开销与长期运行 bug
- **修复统计列表无限增长**：`dreamav/guard/realtime_engine.py` 原来每次扫描向 `_rust_fast_ms` / `_fast_ms` 列表追加耗时并永久保留，长期运行内存持续增长、`status()` 为 O(n)。改为累计 `total_ms` + `max_ms`，`status()` O(1) 且平均值/最大值语义与原实现一致。新增测试连续 300 次快扫后检查计数、均值/最大值且不再存在历史列表。
- **修复重启 sidecar 线程未回收**：`dreamav/guard/rust_watcher.py::RustRealtimeSidecar.stop` 关闭管道后 join reader/stderr 线程（超时 0.5s，若从回调线程自身调用则跳过防自锁），避免频繁重启累积旧线程。
- **R0 broker 路径过滤预归一化**：`dreamav/r0/file_broker.py::_skip_path` 不再每次请求/事件重复 `abspath/normcase` 计算 `DATA_DIR`、安装目录与系统目录，初始化时预计算一次。
- **修复可信复扫记录无界增长**：`_trusted_rescan_last` 超过 `max(4096, cache_capacity*2)` 时按复扫冷却期淘汰旧记录，新增测试填充 4200 条旧记录验证只保留新记录。

## 真机驱动验证（`docs/realtime_driver_065.json`）

环境：Windows 本机 UAC 提权，DreamAVKernel/Filter/WFP 已加载；Rust 核心新 DLL 已加载（`rust_direct_abi=true`，`realtime.info.c_abi` 含两个直通符号）。`FileScanBroker(gate=True, include_system=True)` 连接过滤驱动；测试 `.exe` 均为零填充+MZ 头，子进程用 `CreateFileW(FILE_EXECUTE|SYNCHRONIZE)` 以 `FILE_EXECUTE` 打开（小文件用轻量 fake 引擎，未跑完整 Python 引擎）。

| 测试 | 首次打开 | 缓存后打开 |
|---|---|---|
| 17 MiB `.exe`（>16 MiB，走 Rust 大文件快扫） | 42.644 ms | 1.917 / 1.748 ms |
| 1 MiB `.exe`（<16 MiB，走 broker 常规引擎路径） | 17.014 ms | 2.008 / 2.485 ms |

- 状态计数：`rust_fast_scans=4`、`rust_fast_clean=4`、`rust_fast_errors=0`、`errors=0`；1 MiB 文件进入引擎 2 次（首次 + 事件扫描），17 MiB 文件未进入 Python 完整引擎，由 Rust 直通句柄快扫放行。
- `broker.stop()` 返回 `ok=true, warning=""`，策略已清除。本轮未跑 425 MiB 基准，机器有其他外部负载，时间读数存在波动。

## 微基准与如实说明（`docs/realtime_bench_065.json`）

`tools/bench_realtime_065.py` 同机对比直通 C ABI 与旧 JSON 调用（64 KiB 文件 400 次、17 MiB 文件 5 次）：

- 路径快扫 64 KiB：直通中位 1146.75 µs vs JSON 1126.65 µs（差异在噪声内，**未测得加速**）；
- 句柄快扫 64 KiB：直通中位 839.40 µs vs JSON 872.25 µs（中位节省约 32.85 µs）；
- 17 MiB 路径快扫：直通中位 66.41 ms vs JSON 61.47 ms（I/O 与机器负载主导，噪声内）；
- 额外用不存在路径隔离包装层错误路径：直通中位 238.05 µs vs JSON 254.40 µs（约 16 µs 差异）。

结论：直通 C ABI 的主要价值是移除请求/结果的 JSON 双层序列化、让实时快扫调用链继续 Rust 化，实际端到端收益受文件读取/哈希与机器负载影响很大，不能宣称显著提速。Rust watcher 的 O(log n) 调度和 sidecar 减分配本轮未单独做微基准，仅由单测验证行为正确。

## 验证

- Rust：`cargo test --offline` **65 passed（lib）+ 3 passed（dreamav-realtime bin）**；`cargo build --release --offline` 成功（0.65 新 DLL 已用于上述真机测试）。
- Python：`py_compile` 全部改动文件通过；联合回归 058–065 + `test_realtime_scan.py` + `test_r0_file_broker.py` + `test_rust_pq.py` **66 passed in 50.78s**；`tests/test_rust_realtime_065.py` 4 项通过。
- 版本：`dreamav/__init__.py` 由 `0.64.1` 升至 `0.65.0`（按原始字节替换并验证导入）。`dist/` 仍未重新打包。
- 驱动状态：三驱动保持加载；临时 UAC 脚本目录已删除。

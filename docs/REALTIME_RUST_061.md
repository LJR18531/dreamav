# 0.61.0 实时防护批处理与已验证句柄

## 目标与约束

- 继续把实时文件防护热路径往 Rust 下沉、提高性能、修复竞态/重复打开问题。
- 按用户要求，本轮**不启动 DreamAV GUI、Guard、驱动，不进行完整动态运行**，避免出现无法关闭的安全桌面；只做静态检查、Rust 单元测试、release 构建、Python 单元/库级测试与既有独立 sidecar 监听测试。

## 1. Rust sidecar 事件批处理

文件：`rust/dreamav-core/src/bin/dreamav-realtime.rs`

- 新增 `event_value(&WatchEvent) -> Option<Value>`：保留原来将 `type=event` 映射为 `kind="change"` 的逻辑。
- 新增 `batch_value(Vec<Value>) -> Option<Value>`：0 个事件返回 `None`；1 个事件保持原单条格式；多个事件合并为 `{"type":"events","items":[...]}`。
- 新增 `emit_events(out, &[WatchEvent])`，在 `handle_root_event` 中将同一批目录通知产生的全部事件一次性序列化写入，在 `main` 中把 `processor.tick` 同次到期的稳定候选也合并写入；命令响应与错误行仍单独发送，`out.flush()` 每个通知批次调用一次。
- `hello` 与 `--info` 增加 `"event_batching": true`。

文件：`dreamav/guard/rust_watcher.py`

- `RustRealtimeSidecar` 新增 `event_batching` 字段，收到 `hello` 时记录。
- `_dispatch` 新增 `events` 分支，遍历 `items` 中每个 dict 调用 `_dispatch`，保持逐事件回调顺序与单事件语义一致；非法非 dict 项忽略，截断/损坏的 JSON 仍按原逻辑跳过。

## 2. Win32 已验证文件句柄

文件：`dreamav/guard/winapi.py`

- 新增 `verified_file(path, *, share=_SHARE_READ)` 上下文管理器：
  - `CreateFileW` 只请求 `GENERIC_READ`，共享模式仅 `FILE_SHARE_READ`，带 `FILE_FLAG_OPEN_REPARSE_POINT`；
  - 通过 `_check_handle(handle, path, directory=False)` 校验：普通磁盘文件、非目录、非重解析点、硬链接数为 1、`GetFinalPathNameByHandleW` 与传入路径一致；
  - 句柄持有期间其他写入/替换/删除会因共享模式被 Windows 拒绝，退出上下文后关闭句柄恢复可写；
  - 非本地盘符/不支持路径由 `safe_file_path` 拒绝，调用方走回退。

## 3. Guard 大文件扫描优先已验证句柄

文件：`dreamav/guard/realtime_engine.py`

- 新增 `_fast_scan_verified(path, size) -> (ScanResult | None, bool)`：
  - 用 `verified_file` 打开文件并确认 `info.size == size` 后，调用 `_fast_scan_large(path, size, handle=handle)`，Rust 直接从该只共享读句柄流式扫描；
  - 返回 `handled=True` 表示句柄路径已经尝试过（即使结果为 `None` 表示需深扫），调用方不再按路径重复快扫；
  - 打开失败/非普通文件返回 `(None, False)`，回退原路径快扫。
- `RealtimeScanEngine.scan_file` 大文件分支与 `fast_scan_file`（未传句柄时）均改为先走 `_fast_scan_verified`；`_scan_snapshot` 仍直接传入自身 pinned 句柄。
- 重构只改变大文件快扫的打开方式；`malicious` 必须带确认感染证据、`fast_clean` 才直接放行、深层/异常回退完整引擎的判定边界保持不变。

## 4. R0 大文件快扫优先已验证句柄

文件：`dreamav/r0/file_broker.py`

- 新增静态 `_win_identity_matches(identity, info)`：Windows CPython `os.stat().st_dev` 编码与 `GetFileInformationByHandle` 卷序列号不同（本机实测 `st_dev=6636190721495541730`，卷序列号 `410789858`），但 `st_ino`、大小、`mtime_ns` 一致，因此比对这三项。
- `_run_rust_large_scan`：
  - 优先 `verified_file(path)` 打开只共享读句柄，身份匹配后调用 `rust_core.realtime_scan_handle(handle, path, expected_size=info.size)`，扫描期间阻止写入/替换/删除且不再按路径重开；
  - 文件被替换导致句柄身份不匹配、硬链接/重解析点/非 NTFS、旧 DLL 不支持 `realtime_scan_handle`、句柄打开失败时，自动回退原 `rust_core.realtime_scan(path)`；
  - 原有扫描后 `_file_identity(path) == identity` 复核保留，异常计数与错误信息路径不变。

## 验证

- Rust：`cargo test --offline` **56 passed（lib）+ 2 passed（dreamav-realtime bin）**；新增 `event_batch_keeps_single_event_shape_and_change_kind` 验证单事件格式不变、`type=event` 仍映射 `kind=change`、多事件生成 `type=events` 且 items 保留 2 项。`cargo build --release --offline` 成功；`dreamav-realtime.exe --info` 实测输出 `"event_batching":true`。
- Python 新增 `tests/test_rust_realtime_061.py`（5 项）：
  1. `verified_file` 句柄持有期间写入被拒绝、释放后可写、硬链接被拒绝；
  2. Guard `scan_file` 大文件只调用 `realtime_scan_handle`，不调用路径快扫；
  3. R0 `_run_rust_large_scan` 优先句柄扫描，硬链接自动回退路径扫描；
  4. sidecar `events` 批消息逐项分发 event/burst/overflow 并保持顺序，非法项忽略；
  5. Guard 未传句柄的 `fast_scan_file` 也优先走 `verified_file`。
- 联合回归：`tests/test_rust_realtime_061.py`、`060`、`059`、`058`、`tests/test_realtime_scan.py`、`tests/test_r0_file_broker.py` 共 **39 passed in 31.99s**。`058` 原有 mock `realtime_scan` 的用例同步补充 mock `realtime_scan_handle`，以匹配新的句柄优先行为。
- 单独运行 `058` 的两项真实 sidecar 集成测试（`test_rust_sidecar_event_pipeline_filters_noise`、`test_rust_sidecar_burst_event_reaches_python`）通过；仅启动独立 `dreamav-realtime` 监听子进程，不涉及 Guard/驱动/GUI/安全桌面。
- `py_compile` 检查修改的 Python 文件通过；`import dreamav` 版本为 `0.61.0`。

## 如实说明

- 本轮没有重新创建 425MiB 基准文件，不报告新的吞吐量数字；收益是结构性的：sidecar 批量 JSON 行减少 Python 逐行解析次数、Guard/R0 大文件扫描优先只共享读已验证句柄、扫描期间阻止改写并消除路径重开窗口。批处理的总体吞吐提升取决于事件是否集中到达，未做定量宣称。
- 尚未迁移：Guard 小文件（≤ 快扫阈值）仍读入 Python bytes 走完整引擎；整个仓库的 Python 行数占比未在本轮重新统计；`dist/` 仍为 0.58.0 旧包，未重新打包。

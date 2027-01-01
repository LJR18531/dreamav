# 0.63.0 实时文件防护 Rust 化继续：watcher 减分配、空文件计数修复与 Guard 快扫校验收口

日期：2026-12-31

## 本轮改动

### 1. Rust watcher 事件热路径减分配与 bug 修复
- `rust/dreamav-core/src/realtime_watch.rs`：
  - `normalize_path` 从 `raw.replace('/', "\\")` 后再 `to_ascii_lowercase()` 的两次分配，改为一次预分配、单次字符遍历完成分隔符统一、ASCII 小写与尾部反斜杠裁剪；保留 `len > 3` 才裁剪、非 ASCII 字符原样保留的语义。新增单测 `normalize_path_matches_legacy_replace_lower_trim`，与原实现逐一比对多种路径（大小写、`/` 混用、盘符根 `C:\`、UNC、中文）。
  - `EventProcessor::tick` 不再先收集并克隆每个到期候选的 `path`/`action` 字符串（旧实现每候选两次克隆）；现在只收集 `(ready_ms, norm_key)` 排序，循环中 `pending.remove(&norm)` 取得候选所有权；不稳定重试的截止时间改用 `saturating_add` 防止溢出；`due_dirty` 失效逻辑与原有合并语义不变。
  - 修复计数：`size == 0` 的候选原来落入 `skipped_oversize`；`WatchCounts` 新增 `skipped_empty` 字段并单独计数，超过 `max_file_bytes` 仍计入 `skipped_oversize`。新增单测 `empty_candidates_are_counted_separately_from_oversize`。

### 2. Guard 大文件快扫去掉重复路径校验开销
- `dreamav/guard/scanner.py::ScanService._scan_snapshot`：删除 `fast_scan_file(handle=...)` 返回后再次按路径调用 `pinned_parent` + `checked_file` 的复核。
- 依据：整个快扫期间外层 `parent`（`pinned_directory`/`pinned_child` 打开，共享模式为 `FILE_SHARE_READ | FILE_SHARE_WRITE`，不含 `FILE_SHARE_DELETE`）与 `checked_file`（只共享读、不含 `FILE_SHARE_DELETE`）句柄始终持有；Windows 会阻止其他进程替换/重命名该文件以及重命名父目录，扫描结束前不可能发生“路径已更换”。外层 `parent.identity` 与 `info.identity` 已在进入快扫前校验，结束后再逐级重开父目录属于冗余 Python/内核开销。
- 新增 `tests/test_rust_realtime_063.py`：伪引擎 `fast_scan_file` 内真实尝试 `os.replace`、重命名文件、重命名父目录，全部被 Windows 拒绝；并断言 `pinned_parent` 只调用 1 次；扫描返回后文件可正常重命名。

### 3. 路径校验缓冲清理
- `dreamav/guard/winapi.py::_named_file_information`：`GetFinalPathNameByHandleW` 缓冲从固定 32768 宽字符改为先 512 宽字符，若返回所需长度 `length >= len(actual)` 则按 `length + 1` 扩容重新查询一次；普通文件/目录校验、拒绝重解析点/硬链接/路径别名的语义保持不变。

### 4. 静态扫描库级剖析（未迁移部分如实说明）
- 在禁用动态引擎（`receptor`/`cobra`/`unpack` 关闭、`cache` 关闭）的库级静态剖析中，Guard 实时小文件仍会进入 `RealtimeScanEngine.scan_bytes` → `ScanEngine.scan_bytes` 的 Python 完整静态链路：约 640 字节 JS 文本平均约 3.6 ms，其中 `PEFeatureExtractor.extract`（字符串统计/熵/字节网格）约 1 ms、`formats.analyze` 与 `scripts.analyze` 各约 0.3–0.5 ms、YARA 约 0.3–0.5 ms；98 KiB PE 的热扫描路径则主要走哈希/白名单短路。该剖析仅用于定位，未改变完整引擎判定逻辑，不将其作为吞吐基准。

## 验证（遵守“不要动态完整运行”约束）

- 未启动 DreamAV GUI、Guard、服务、驱动或任何会触发安全桌面的完整运行；仅 Rust 单元测试、release 构建、Python 单元/库级测试与独立 sidecar `--info`。
- Rust：`cargo test --offline` **60 passed（lib）+ 3 passed（dreamav-realtime bin）**。
- Release：`cargo build --release --offline` 成功；`dreamav_core.dll` 2,443,776 字节、`dreamav-realtime.exe` 398,336 字节。
- 独立 sidecar：`dreamav-realtime.exe --info` → `{"backend":"rust-rdcw","event_batching":true,"max_roots":60,"pid":...,"version":"1.0"}`。
- Python：`tests/test_rust_realtime_063.py` 通过；与 058–062、`test_realtime_scan.py`、`test_r0_file_broker.py`、`test_rust_pq.py` 联合回归 **58 passed in 35.85s**。

## 真实微基准（`docs/realtime_bench_063.json`）

单机、每项 10 次预热 + 100 次中位数，监听根位于 8 段 temp 路径：

| 项目（旧实现额外校验） | 中位 | p90 |
|---|---:|---:|
| `pinned_parent + checked_file`（已移除的重复校验） | 3.504 ms | 4.634 ms |
| 单次固定+打开对照 | 2.975 ms | 3.706 ms |

**如实说明**：该开销随监听根路径深度线性变化（每级 `NtCreateFile` + `OBJ_DONT_REPARSE` 校验约 0.2 ms），直接位于用户目录下的浅层监听根收益更小（约 0.6–0.9 ms/次）；`_named_file_information` 缓冲调整收益很小（约 40.7µs → 38.9µs，有噪声）；本轮未重跑 425 MiB 大文件基准，不宣称大文件吞吐量级提升；Guard 小文件完整扫描引擎仍为 Python，仓库整体 Python 代码占比未在本轮重新统计，不虚报占比数字。

## 版本与边界

- `dreamav/__init__.py` 按原始字节由 `0.62.0` 升至 `0.63.0`。
- 未重新打包，`dist/` 仍为 0.58.0 旧产物；需管理员环境完成真机/驱动验证后再打包。
- 外部并发修改的 `rust/dreamav-core/src/scriptscan.rs` 未触碰；其现有测试继续通过。

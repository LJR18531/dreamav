# 0.86.0 实时文件调度提速与“抢时间”优先级

本轮目标对应“速度要快，要跟病毒抢时间”，未改 Rust 核心动态库（上一轮 0.85 已更新 `stabilized` 直通并部署），重点修复 Python 调度器与外部事件路径中的等待/竞态问题。

## 1. 调度线程按截止时间精确唤醒

**问题**
- `Guard._file_loop()` 固定 `self._file_queue.get(timeout=0.2)`。
- 当某文件 `ready = now + 0.2`（敏感路径/非稳定事件）而队列随后无新事件时，线程在 0.2s 轮询边界醒来；调度抖动可能让它在到期前几微秒醒来，`_drain_pending_files()` 判定未到期，于是再睡 0.2s，实际延迟可达约 0.4s。
- 即使未抖动，0.2s 的固定轮询也会把到期时间对齐到下一个 200ms 边界，平均多加约 100ms。

**改动**
- `dreamav/guard/core.py` 新增 `_next_pending_deadline()`：在 `_reconfig_lock` 下取 `_pending_files` 与 `_pending_external` 最早 `ready`。
- `_file_loop()` 计算 `delay = deadline - monotonic()`：
  - `delay <= 0` 时用 `get_nowait()` 立即进入 drain；
  - 否则 `timeout = min(0.2, delay + 0.001)`，在到期后约 1ms 唤醒；
  - 无待扫描项时仍保持 0.2s 超时，停止响应不受影响。

**实测（本地单测调度线程）**：将一条外部待扫描项设为 70ms 后到期并唤醒，实际在 0.06–0.16s 区间内完成 drain，而非等到 0.2s 轮询边界。

## 2. 外部文件立即唤醒 + 修复 `_pending_external` 并发竞态

**问题**
- `scan_external_file()`（WESP/外部扫描入口）运行在调用方线程，直接读写 `self._pending_external`；`_file_loop()` 在另一线程 drain。并发增删可能触发 `dictionary changed size during iteration`，或刚更新的 `ready` 丢失。
- 外部文件排入后没有唤醒队列，稳定文件（`ready=now`）也要等下一次 `queue.get` 超时（最多 0.2s）才被提交扫描。

**改动**
- 新增 `_wake_file_loop()`：向 `_file_queue` 投递 `(0, None)` 轻量哨兵（队列满时忽略）；`_file_loop` 收到 `file_change is None` 时跳过事件处理直接 drain。
- `scan_external_file()` 对 `_pending_external` 的查重/顺延/插入统一放入 `_reconfig_lock`，并在新增或更新后调用 `_wake_file_loop()`。
- `_file_queue` 类型注释放宽为 `tuple[int, FileChange | None]`。

**效果**：WESP 外部落地文件在稳定后立即被文件调度线程接管，不再依赖 0.2s 轮询；并发调用不再破坏字典迭代。

## 3. 高风险目录可执行文件提权扫描

**问题**：批量投放/勒索风暴中，普通文档扫描、基线/溢出补扫与真正需要抢先判定的新落地 EXE/脚本共用 `file` 优先级 3，按入队顺序 FIFO 处理，恶意可执行文件可能排在大量普通文件之后。

**改动**
- `dreamav/guard/core.py` 新增 `URGENT_SCAN_PRIORITY = 2`、`URGENT_SCAN_TOKENS` 与 `_urgent_scan_priority(path, extra)`：
  - 扩展名属于 `EXECUTABLE_EXT`（exe/dll/sys/scr/bat/cmd/ps1/vbs/js/hta/lnk/msi/jar 等）；
  - 位于 `\downloads\`、`\temp\`、`\tmp\`、`\startup\`、`\desktop\`、`\users\public\`、`\appdata\local\`、`\appdata\roaming\`，或 `heuristic_source` 为 `download`/`usb`/`web`；
  - 返回优先级 2（与启动项同级、高于普通 file 3、baseline 4、overflow 5）。
- `_submit_scan()` 仅对 `kind == "file"` 的实时文件事件自动附加 `extra["scan_priority"] = 2`；已显式指定优先级时不覆盖。
- `ScanService.submit()` 读取可选 `extra["scan_priority"]`，限制在 0–9 后作为 `ScanTask.priority`；非法值静默回退 `PRIORITY[kind]`。`task.kind` 不变，结果处理/处置语义零改动。

## 4. 主动防御检测器目录缓存

- `dreamav/guard/api_defense.py`：`detector_catalog()` 改为从模块导入时生成的 `_DETECTOR_CATALOG_TEMPLATE` 构造新 dict 列表，去掉每次状态查询时重建名称列表与标签查找；调用方修改返回列表不影响模板。
- 主动防御 0.86 的处置记忆/弹窗交互增强已由同版本条目单独记录。

## 验证结果

- 新增 `tests/test_realtime_rust_086.py`：**6 passed**。
  - `test_urgent_scan_priority_for_high_risk_executables`
  - `test_scan_service_honors_priority_override`
  - `test_file_loop_external_wake_is_immediate`（外部排入后 <100ms 被 drain）
  - `test_file_loop_wakes_at_pending_deadline_not_poll_timeout`（70ms 到期任务 0.06–0.16s 内被处理）
  - `test_scan_external_file_wakes_and_locks_pending`
  - `test_detector_catalog_returns_independent_copies`
- Rust 实时/主动防御相关 7 个测试文件（`test_realtime_rust_085/086.py`、`test_active_defense_rust_084.py`、`test_rust_realtime_058/060/062/063.py`）：**38 passed**。
- 主动防御诱饵/勒索突发/信任/规则 7 个测试文件：**286 passed in 24.65s**。
- 主动防御弹窗交互 085/086、内核 API、策略编排、停止预热与 086 新增测试联合：**52 passed in 26.28s**。
- `tests/test_guard_r3.py`：**25 passed in 65.30s**（单独完整重跑；此前并行运行两套守卫测试时出现过 1 次 Windows 文件占用导致的瞬时 `PermissionError`，单独复跑通过）。
- `py_compile`（`core.py`、`scanner.py`、`api_defense.py`）与 `git diff --check` 通过。
- 未启动 GUI、Guard 服务或驱动，未触发安全桌面；`dist/` 未重新打包。

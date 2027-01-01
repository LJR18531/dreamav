# 0.85.0 实时文件防护 Rust 化与减负说明

本轮围绕“实时文件防护继续 Rust 化、降低占用、修复 bug”完成四项改动，未启动 GUI/Guard 服务/驱动。

## 1. Rust 稳定候选事件直通，去掉 Python 重复去抖

**问题**
- Rust sidecar 对非敏感候选文件已完成 `debounce_ms` + 稳定期（`stable_age_ms`）校验后才发 `change` 事件；
- Python `Guard._handle_file_change()` 收到后仍调用 `_schedule_pending_file()` 再等 `file_debounce`（默认 0.2s）；
- `_drain_pending_files()` 首次检查时 `_PendingFile.signature` 还是 `None`，与本次 `lstat` 签名必然不等，于是再等一个 `file_debounce`；
- 实际链路：Rust 稳定期 0.2s（另有去抖）→ Python 0.2s → 首轮签名不匹配再 0.2s，典型查杀提交被额外延迟约 400ms。

**改动**
- `rust/dreamav-core/src/realtime_watch.rs`：`WatchEvent` 新增 `stabilized: Option<bool>`，仅 `tick()` 中通过去抖与稳定期校验的候选事件置 `Some(true)`；原始/敏感/规则命中/突发事件保持 `None`（不改变既有语义）。新增/更新 Rust 单测断言。
- `dreamav/guard/winapi.py`：`FileChange` 末尾新增 `stabilized: bool = False`（保持位置参数兼容）。
- `dreamav/guard/rust_watcher.py`：`_handle_watch_event()` 读取 `message.get("stabilized")`。
- `dreamav/guard/core.py`：
  - `_handle_file_change()` 复用本次已做的 `lstat` 结果计算签名并传给 `_schedule_pending_file(..., signature=...)`；
  - `_PendingFile` 创建时预填签名，`_drain_pending_files()` 首轮即可判断“签名未变且 mtime 已过稳定期”，不必凭空多等一轮；
  - `stabilized=True` 的事件以 `delay=0.0` 入队，在同轮 `_drain_pending_files()` 立即复核签名与 `file_stable_age` 后提交；
  - 文件仍在写入、签名变化或 mtime 太新时，仍按原逻辑回退 `file_debounce` 重试（最多 8 次），不降低安全性；
  - 敏感事件（`stabilized=False`）仍按 `file_debounce` 等待，只是去掉了首轮签名必不匹配造成的额外一轮等待。

## 2. 内核规则摘要缓存，减少重复深拷贝

`dreamav/guard/kernel_api_guard.py`
- `builtin_system_rules()` 去掉 `copy.deepcopy` 后再逐条 `dict()` 的重复拷贝。
- 新增 `builtin_rule_count()`：直接返回缓存长度，避免仅为了计数深拷贝 329 条规则。
- `builtin_rule_summaries()` 改为从不可变摘要模板构造返回列表，`operations` 每次返回新 `list`，调用方修改返回值不会污染模板。
- `KernelApiGuardService.status(include_rules=True)`：新增关键字参数；`False` 时返回 `rules: []`、`rules_omitted: true`，其余计数/统计保持完整。

## 3. 每 1.5s 界面轮询不再序列化 329 条内核规则

`dreamav/guard/api_defense.py`、`dreamav/guard/core.py`
- `ApiDefenseManager.status(include_kernel_rules=True)` 新增关键字参数，默认 `True` 保持既有调用方兼容。
- `Guard.api_defense_status()` 调用 `manager.status(include_kernel_rules=False)`；`kernel_guard_status()` 仍返回完整规则列表。
- `close()` 路径跳过摘要构造。
- 实测同一个 `ApiDefenseManager` 实例（`kernel_guard_enabled=False`，本机只读）：
  - 完整状态 JSON：49,475 字节
  - 精简状态 JSON：7,755 字节
  - 减少 41,720 字节（-84.3%）

## 4. 界面展示 Rust 过滤观测

`dreamav/gui_web/webui/app.js`
- `#guard-watchers` 在 Rust sidecar 存活时追加：`Rust 过滤 N%`（`rust_handled_share × 100`）与 `规则直通 N`（`counts.rule_matched_events`）。
- 用户可直接看到 Rust 侧拦截/过滤了多少底层通知，以及有多少事件由自定义规则在 Rust 内直通转发；不新增控件 ID，不改动既有事件。

## 验证结果

- `cargo test --offline --lib`：**84 passed, 0 failed**。
- `cargo build --release --offline`：通过（55.63s）。
- 已部署：
  - `rust/dreamav-core/dreamav_core.dll`：2,667,008 字节，SHA-256 `14A8F0DB7EB2121F259B265433DF373CA4A6D382C21C42BD04F6B90533020A05`
  - `rust/dreamav-core/dreamav-realtime.exe`：374,272 字节，SHA-256 `9F37A29224C29EA3D4D925B712DCDB53ADFC163860A2AC486B1732FE16BACB6A`
- 新增 `tests/test_realtime_rust_085.py`：**7 passed**。覆盖：
  - 内核规则摘要模板独立副本与 O(1) 计数；
  - `ApiDefenseManager.status(include_kernel_rules=False)` 精简字段与体积下降；
  - `RustRealtimeSidecar._handle_watch_event` 保留 `stabilized` 标记；
  - 预填签名时 `_drain_pending_files()` 单轮提交；
  - 签名变化时回退去抖、不直接扫描，稳定后再提交；
  - 真实 Rust sidecar 端到端：临时目录创建候选文件后收到 `stabilized=True` 事件，且 `counts.candidate_events >= 1`；
  - `app.js` 显示 `rust_handled_share` / `Rust 过滤` / `rule_matched_events` 的静态接线。
- 关联回归：
  - `test_rust_realtime_058/059/060/061/062/063/064/065.py`、`test_realtime_rust_085.py`、`test_active_defense_rust_084.py`、`test_realtime_scan.py`、`test_guard_kernel_api.py`：**76 passed in 41.75s**。
  - 主动防御核心/规则/策略/诱饵/勒索突发/信任 11 个测试文件（`test_guard.py`、`test_guard_r3.py`、`test_guard_ransomware_burst.py`、`test_guard_decoys.py`、`test_guard_policy_orchestration.py`、`test_guard_stop_warmup.py`、`test_guard_trust.py`、`test_guard_rules_extra.py`、`test_guard_rules_layers.py`、`test_guard_rules_v2.py`、`test_guard_rules_v153.py`）：**325 passed in 106.56s**。
  - 8 个 `test_ui_*.py` 测试文件：**41 passed in 11.67s**。
- `py_compile`（`core.py`、`api_defense.py`、`kernel_api_guard.py`、`rust_watcher.py`、`winapi.py`）与 `node --check app.js` 通过；`git diff --check` 无空白错误。
- 未启动 GUI、Guard 服务、驱动，未触发安全桌面；`dist/` 未重新打包。

# 0.84.0：实时防护 Rust 规则预过滤、API 主动防御设置闭环与热路径优化

## 1. 实时文件防护为什么 Python 占比高

`rust/dreamav-core/src/realtime_watch.rs` 的 sidecar 原本按以下顺序过滤：

1. 敏感路径/忽略目录/内部临时文件/跳过扩展名；
2. `policy.emit_all` 为真时，所有剩余原始通知直接发往 Python；
3. 否则才进入 Rust 候选去抖、存在性/大小/稳定性和突发聚合。

`dreamav/guard/core.py` 旧逻辑只要存在任意启用的 `target="file"` 规则就设置
`emit_all=true`。内置文件规则（Hosts、启动目录、DreamAV 自身等）默认启用，
因此所有非跳过扩展名的写入都会逐条跨进程进入 Python，导致
`python_event_share` 偏高。

### 本次改动

- `WatchPolicy` 新增 `rule_patterns: Vec<String>`（serde 默认空，兼容旧配置）。
- `EventProcessor` 在启动时把规则模式编译为精确/前缀列表与 `*`/`?` glob：
  - 无通配符：按 `match_file_pattern` 的路径/目录前缀语义匹配；
  - `*` 可跨目录分隔符、`?` 匹配单字符，与 Python `fnmatchcase` 保持一致；
  - 含有 `[` 或 `]` 的规则由 Python 设置 `emit_all=true` 回退，语义不降级。
- Rust 在跳过扩展名之后、候选去抖之前匹配规则，命中即转发并计数
  `counts.rule_matched_events`；未命中继续留在 Rust 过滤/聚合，不再逐条进
  Python。
- Python `_realtime_watch_policy()` 下发规范化后的启用文件规则并仅在字符类
  回退时开启 `emit_all`。

### 自定义文件规则监控修复

- `_watch_roots()` 为内置规则之外的用户文件规则增加监控根：
  精确路径挂父目录（本身是目录则挂自身），通配符挂首个通配符之前最深已存在
  目录；跳过 UNC/远程路径与盘符根目录，避免阻塞式 SMB 探测与全盘递归。
- 内置规则继续由既有受保护目标/启动目录覆盖，不额外为它们挂整目录递归根。
- `_handle_file_change()` 先匹配文件规则再判断 `scan_root`，修复规则目标不在
  默认扫描目录时命中事件被提前丢弃的缺陷。

## 2. API 级主动防御热路径

`ApiDefenseManager.ingest_event()` 旧实现中 `policy` 在无内置规则命中时为空，
熔断、攻击链、定向阻断分支会重复调用 `ApiBehaviorGuard.policy()`，每次都是
ctypes + JSON 序列化/解析往返（最多 4 次/事件）。

- `configure()` 成功后缓存静态策略快照 `_policy_cache`；
- `ingest_event()` 每条事件仅 `_policy_snapshot()` 一次；
- `_effective_kernel_mode()` 与 `status()` 读取缓存，不再轮询 FFI；
- 新增 `close()` 供临时校验实例释放原生句柄，新增 `detector_catalog()` 与
  `build_api_defense_status()` 供界面/预览使用。

## 3. 「API 级主动防御」设置闭环

- Web API：
  - `api_defense_status()`：Guard 运行中返回 `ApiDefenseManager.status()`；未启动
    返回已保存策略预览（`active=false`）。
  - `api_defense_configure(patch)`：合并已有 `api_defense.policy` 与补丁，先用临时
    `ApiDefenseManager` 原子校验，Guard 运行中立即热应用，再写入配置；非法值
    （未知键、模式、阈值、检测器、白名单格式等）返回 `ok=false`，不落盘也不改
    运行态。
  - `server.py` 将 `api_defense_status` 纳入 `_ALLOWED`，
    `api_defense_configure` 纳入 `_GUARD_WRITES`、`_ACCESS_PROTECTED` 与
    `_ALLOWED`。
  - `guard_start` 把 `api_defense.policy` 传入 Guard；Guard 启动时在默认策略上
    应用已有覆盖，覆盖项无效时仅忽略覆盖并记录错误，默认 API 防御继续生效。
- WebUI（主动防御页新增 `#api-defense-card`）：
  - 运行状态、判定核心（Rust 原生 / Python 回退）、事件/命中/定向阻断统计、
    内核 API 守卫状态、熔断与攻击链摘要；
  - 模式：监控 / 防护；内核模式：跟随 / 监控 / 阻断；
  - 内置 API 规则包开关、critical 自动熔断开关、攻击链阈值（0–10）与窗口
    （10–3600 秒）；
  - 49 项定向阻断检测器中文标签复选清单（原始 ID 作为悬停提示）；
  - 信任映像白名单（每行一个，支持 `*`/`?`）；
  - 未保存修改时轮询只更新状态不覆盖表单；高风险配置保存前经
    `secureConfirm` 确认；运行中保存提示热生效，未启动保存提示下次启动生效。

## 4. 验证

- `cargo test --offline --lib`：**84 passed**（新增
  `realtime_watch::tests::rule_patterns_filter_raw_events_in_rust`）。
- `cargo build --release --offline`：通过；部署
  - `rust/dreamav-core/dreamav_core.dll` 2,667,008 字节，SHA-256
    `3F646B8835D677541C2A35D87467E8A3B8554C0983607293D9B6F93FE088FAB4`
  - `rust/dreamav-core/dreamav-realtime.exe` 373,248 字节，SHA-256
    `4EACD09F43F817C4B368095B435F99AEA2E80F03B65A3F3922C9210F6241E433`
- 新增 `tests/test_active_defense_rust_084.py`：**7 passed**。
- API 防护与 Rust 实时监控 15 个测试文件：**526 passed in 15.07s**。
- 主动防御核心/规则/策略/信任/行为/增强 14 个测试文件：**442 passed in 127.81s**。
- `py_compile`（`core.py`/`api_defense.py`/`api.py`/`server.py`）与
  `node --check app.js` 通过。
- 全程未启动 GUI、Guard 服务或驱动，不触发安全桌面；`dist/` 未重新打包。

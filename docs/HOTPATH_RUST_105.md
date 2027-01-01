# 0.0.0.105：主动防御热路径 Rust 化（guardcmd + behaviorgraph）

## 目标

把 DreamAV R3 主动防御中仍由 Python 承担的两条高频路径下沉到 Rust 核心，同时保留 Python 同语义回退：

1. **命令行行为规则匹配**（`dreamav/guard/rules.py`）：进程启动事件的命令行规则扫描。
2. **行为因果图**（`dreamav/guard/behavior_graph.py`）：每个 Guard 审计结果上的 `BehaviorGraph.ingest()`。

## Rust 新引擎

### `guardcmd`（`rust/dreamav-core/src/guardcmd.rs`）

- 新增 ops：`guardcmd.info` / `guardcmd.load` / `guardcmd.match`。
- 一次性编译 `COMMAND_RULES` 中 Rust regex 兼容规则（`case_insensitive(true)`、`dot_matches_new_line(true)`，单规则 size limit 2 MiB），支持 `first`、`all`、`sensitive_first` 三种匹配模式与 disabled 规则过滤。
- Rust regex 不支持前瞻/后顾，加载结果显式返回 `unsupported` 索引；Python 仅对这 3 条不兼容规则（`cmd.ps_hidden`、`cmd.share_create`、`cmd.net_user_password`）按原顺序补评，并与 Rust 命中合并保持原有规则顺序。
- Python 侧：
  - `import` 时不再 eagerly 编译 135 个命令行正则；Rust 可用时仅编译上述 3 条不兼容规则，其余 132 条由 Rust 执行。旧 DLL、DLL 缺失或运行异常时自动回退完整 Python 正则实现，结果同语义。
  - 新增 `command_engine_status()`，可查询 `backend`、`supported` 与 `unsupported` 规则。
  - `Guard._command_rule_context` 改为从一次全量命中结果中直接选取隐藏窗口/其它/敏感规则，去掉同一条命令行上的第二次敏感规则匹配。
  - 兼容/高级接口：`match_command_rule`、`match_command_rules`、`match_sensitive_command_rule`。

### `behaviorgraph`（`rust/dreamav-core/src/behaviorgraph.rs`）

- 新增 ops：`behaviorgraph.info` / `create` / `ingest` / `explain` / `status` / `reset` / `destroy`。
- Rust 侧实现与 Python `BehaviorGraph` 同语义的有界因果图：节点/边 LRU（节点上限默认 2048、边上限默认 4096，下限收敛 64/128）、TTL 剪枝（周期 120 秒，默认 TTL 1800 秒）、风险与规则传播、重复边计数、`explain` 多跳反查与稳定排序、`status` 摘要。
- handle 注册表上限 128，opaque handle 隔离 Python 调用方；`close()` / `__del__` 释放句柄，对象销毁后自动回到 Python 实现。
- `BehaviorGraph(..., use_rust=True)` 默认优先 Rust，`use_rust=False` 或旧 DLL/异常时走原 Python 实现；公开 `backend` 属性（`rust` / `python`）。

## 验证结果

- **Rust 单元测试**：`cargo test --offline --lib` → **127 passed, 0 failed**（含 `guardcmd` 3 项、`behaviorgraph` 4 项）。
- **Python 回归**：
  - 新增 `tests/test_active_defense_rust_105.py` 5 项：Rust 引擎状态与不兼容规则拆分、60+ 命令行样本 Rust/Python parity（含 disabled 与良性对照）、子进程验证 Python 正则延迟编译、行为图 Rust/Python parity（13 类事件、重复边、风险传播、explain、reset）、TTL 剪枝与 close 回退。
  - 主动防御相关 12 个测试文件 + 新测试：**485 passed in 44.67s**。
- **库级微基准**（仅测命令行匹配热路径，非整机/实机提升声明）：2000 次典型下载型 PowerShell 命令行，Rust 单次全量扫描 + Python 选取约 128.9 ms，原 Python 全量规则 + 敏感规则匹配约 688.0 ms，约 **5.3×**；单独全量 `match_command_rules` 约 3.9×。
- **部署 DLL**：`rust/dreamav-core/dreamav_core.dll` 3,189,248 字节，SHA-256 `1E1783EEF6C03FE20E905C1939ACDE0FB685085B160D8D1186FB96EFDF048738`。
- 按要求未启动 GUI、常驻 Guard 或完整动态运行，未触发安全桌面；未进行实机全链路性能结论声明。

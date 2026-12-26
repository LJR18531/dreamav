# DreamAV 0.42.0：子进程行为上下文传播与原生 API Hook 1.6.0 父 PID 上报

0.42.0 接续 0.41.0，在 API 行为链检测器中补齐“父进程高风险行为标记向子进程有界传播”的能力，用于识别 fork/注入后的二次执行链；同时让原生 API Hook 为每条同步评估事件上报调用方进程的父 PID，打通真实进程谱系。本文说明机制、接入方式、测试与验收数据。

## 1. 目标与问题

原有行为链状态机按 `(caller_pid, caller_create_time)` 隔离历史，父进程触发远程注入/凭据访问等高风险行为后，子进程即使继续执行同类高危 API 链，也只能被当作全新的独立主体，丢失“它来自一个已经被判定高风险的父进程”这一上下文。0.42.0 新增：

1. 按 PID 索引的**有界行为上下文表**，记录父进程高风险 finding 及其检测器、分数、祖先 PID、继承深度与过期时间；
2. 子进程事件显式携带 `ppid` 时按跳衰减继承父上下文；子进程本次自身再次命中高风险 finding 时追加二次执行链 finding（检测器 `behavior_context_chain`）；
3. 原生 `DreamAVApiHook 1.6.0` 为每个评估事件写入调用方父 PID（`ppid`），Python/Rust 归一化输出 `subject.ppid`。

## 2. 上下文传播规则（Python / Rust 对等）

实现位于 `dreamav/api_guard.py`（`_PythonApiBehaviorGuard`）与 `rust/dreamav-core/src/apiguard.rs`（`Engine`），常量与判断逻辑一致：

| 常量/规则 | 值 | 说明 |
| --- | --- | --- |
| 上下文表上限 | 256 项 | 按 PID 索引，Python `OrderedDict` / Rust `last_used` 最近最少使用淘汰 |
| TTL | 600 秒 | 每次访问/更新刷新当前条目过期时间；子进程纯继承条目的过期时间取 `min(父过期时间, 当前时间+600s)` |
| 高风险门槛 | `severity ∈ {high, critical}` 或 `score ≥ 85` | 仅这类 finding（排除 `behavior_context_chain` 自身）会建立/合并上下文 |
| 每跳衰减 | ×0.65 | 继承分 `round1(父分 × 0.65)`，`round1(x)=floor(x×10+0.5)/10`（两端实现一致） |
| 最低有效分 | 35.0 | 衰减后低于 35 不继承，也不写入子上下文 |
| 最大继承深度 | 3 | 父上下文深度 ≥3 时不再向下一代传播 |
| 上下文检测器上限 | 8 个 | 排序去重后截断，继承时原样携带父上下文检测器列表 |
| 继承告警严重级别 | 继承分 ≥60 → `critical`，否则 `high` | 子进程本次自身必须已有高风险 finding |
| 继承告警分数 | `min(99.0, round1(max(子 finding 最高分, 继承分 + 18.0)))` | 子进程自身命中项取 `(severity_rank, score, detector 名称)` 最大者 |

处理顺序（`ingest_context`，Python/Rust 相同）：

1. 本地/非跨进程放行与白名单检查（白名单调用方直接返回，不读取也不写入上下文）；
2. 清理过期上下文；
3. 若事件 `subject.ppid` 非 0 且不等于调用方自身 PID，查找父 PID 上下文；若仍未过期且深度 <3，按 ×0.65 计算继承分，≥35 则记为 `inherited`，并把子进程纯继承上下文写入表（若子进程已有未过期自身上下文则不覆盖）；
4. 正常写入调用方窗口历史并执行全部既有检测器；
5. 若 `behavior_context_chain` 启用、`inherited` 存在且本次自身 finding 中至少一个为高风险，则追加 `behavior_context_chain` finding，reason 固定格式例：
   `子进程 PID 3000（C:\Users\Public\p3000.exe，PPID 1000）继承了祖先 PID 1000 的高风险行为上下文（remote_injection；衰减后 62.4 分，继承深度 1），并在本次调用中触发 remote_injection（critical/96.0），构成二次执行链。`
6. 将本次自身高风险 finding（排除 `behavior_context_chain`）合并回调用方上下文：已有未过期上下文保留祖先 PID 与深度，检测器并集、分数取最大、过期时间刷新；否则新建深度 0、根 PID 为自身的上下文；超过 256 项时淘汰最久未使用条目；
7. 按既有冷却键与决策规则输出；`stats.detector_counts` 增加 `behavior_context_chain`（Rust 数组长度 17→18），策略默认检测器列表与 `parse_detectors` 同步新增，默认开启。

典型传播效果（父进程 1000 远程注入 score=96）：

- 子进程 3000 携带 `ppid=1000` 首次无 finding 调用时建立继承上下文（depth=1, score=62.4）；随后自身触发远程注入时得到 `remote_injection(96)` + `behavior_context_chain(critical, 96)`；
- 孙进程 4000（`ppid=3000`）继承 depth=2、score=62.4，继续触发二次执行链；
- 曾孙 5000（`ppid=4000`）继承 depth=3、score=62.4；
- 再下一代（`ppid=5000`）因父上下文深度已达 3 不再继承，仅按自身命中处理；
- TTL 到期、LRU 淘汰、无 `ppid`/`ppid=0`/`ppid=自身` 或显式关闭 `behavior_context_chain` 时均不产生链式 finding；纯低风险/正常子进程不会仅因父进程历史被单独告警。

## 3. 事件字段与归一化

- 新字段 **`ppid`** 表示“调用方进程的父 PID”。它区别于 `CreateProcess*`/`WinExec` 事件中既有的 `parent_pid`：后者在 `process_create` 语义中表示“新进程的父 PID = 当前调用方 PID”，原生 Hook 将其写入 `object.parent_pid`；两者不可互换。
- Python `normalize_api_call` 与 Rust `normalize_event` 依次读取顶层 `ppid`、`caller_parent_pid`、`subject_parent_pid`，随后读取 `subject.ppid` / `subject.parent_pid`（Rust 另外按既有取值逻辑检查合并后的字段对象）；写入标准上下文 `subject.ppid`，未提供时为 0。
- Rust `Normalized` 新增 `caller_ppid`，`to_json` 输出 `subject.ppid`；Python 与 Rust 对同一输入产生一致的事件结构。

## 4. 原生 API Hook 1.6.0

改动位于 `native/api_hook/DreamAVApiHook.cpp`（钩子集合与 IPC 协议保持不变）：

- `kVersion = "1.6.0"`；
- 启动时 `CacheSelfIdentity()` 在缓存自身 PID/映像/创建时间的同时，用 `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` + `Process32FirstW/NextW` 查找本进程 `th32ParentProcessID` 并缓存 `g_self_ppid`；快照失败时保持 0，不阻塞 Hook 安装；
- `BuildEvent` 在 `pid` 之后为所有同步评估事件追加 `"ppid":<g_self_ppid>`（`AppendU64Field`），覆盖 Win32 与 ntdll 钩子、远程与本地评估事件；
- 不改动 `process_create` 事件的 `parent_pid=g_self_pid` 语义，避免破坏既有进程创建规则。

边界：`ppid` 是 DLL 启动时进程创建父 PID 的快照；Windows 不提供跨进程重设父进程的常规语义，因此不在运行期刷新。父上下文表仅按 PID 索引，依赖 TTL 与 LRU 限制 PID 复用窗口；这是用户态旁路关联能力，不替代内核进程谱系/令牌归因。

## 5. 测试与验证

新增/更新的测试：

- `tests/test_api_guard_context_042.py`（新增）：归一化 `ppid` 及默认值/别名/非法值；默认策略与检测器校验；传播/衰减/深度上限/TTL；无 `ppid`、`ppid=0`、`ppid=自身` 与关闭检测器；256 项 LRU 淘汰；Rust/Python 逐事件 `event`/`findings`/`decision`/`sequence`/`stats`/`detectors` 全量对等。
- `tests/test_native_api_hook.py`（更新）：新增真实 DLL/加载器端到端用例，捕获原生事件并校验 DLL 上报的 `ppid` 等于父 pytest 进程 PID、归一化后写入 `subject.ppid`。
- `rust/dreamav-core/src/apiguard.rs`：新增单元测试 `engine_behavior_context_chain_detector`（无 ppid 不触发、链式 finding 文本/分数、统计、reset 清理上下文）。

本轮实际结果：

| 验证项 | 结果 |
| --- | --- |
| `pytest tests/test_api_guard_context_042.py -q` | **9 passed**（0.45s） |
| `pytest tests/test_api_guard.py -q` | **51 passed**（0.64s） |
| `pytest tests/test_native_api_hook.py -q` | **14 passed**（14.20s） |
| 联合回归：上下文 042 + API Guard + 原生 Hook + 内核 API Guard + 0.41 平台闭环 | **93 passed**（19.71s） |
| `cargo test --offline --manifest-path rust/dreamav-core/Cargo.toml` | **27 passed**（0.15s） |
| `cargo clippy --offline --all-targets -- -D warnings` | 通过（无警告；顺带修正 `canonical_pipe_name` 冗余闭包） |
| `cargo build --release --offline` | 成功；`dreamav_core.dll` 1,187,840 字节 SHA-256 `EE1C0B23D33A6329C0ED3D3B68CF60BAB212663B2346D8EEB3A4A880C93F4BB5`；`dreamav-core-cli.exe` 1,132,032 字节 SHA-256 `CEFD4D17C4E4C870B69D408EB310E22B749077DBE30162A0726912E966DC211C` |
| 原生构建 `native/api_hook/build-api-hook.ps1 -Configuration Release` | 成功；`DreamAVApiHook.dll` 346,624 字节 SHA-256 `D7F10064E1334F9D61F53E5E78AF4091EE3121F459F6887F205DD70526BE9F77`；`api_hook_probe.exe` 197,632 字节 SHA-256 `9E7EECD3E1FF093B493C4DD46EC0626B71442FB4C919226A295D4EC33C80B3F8` |

## 6. 0.42.0 打包验收

- **主发布包** `dist\DreamAV`（`packaging\build.ps1 -NoZip`）：**608 文件 / 约 331.00 MB**；`DreamAV.exe --version` 返回 `DreamAV 0.42.0`（exit 0）；`status` 以 `Start-Process` 捕获标准输出/标准错误执行，**exit 0**、无 stderr、输出 14,702 字节合法 JSON；真实扫描 `C:\Windows\System32\notepad.exe --json` **exit 0 / verdict=clean / elapsed_ms=40.12**；`DreamAV.exe` SHA-256 `3A0C341B23FCA54BAC02B083304A3E6FC56FB2B7FB23826B59BBF735628B8826`；包内 `rust\dreamav-core\dreamav_core.dll` SHA-256 `EE1C0B23D33A6329C0ED3D3B68CF60BAB212663B2346D8EEB3A4A880C93F4BB5`，与本轮 Rust release 产物一致（包含 `behavior_context_chain` 与上下文传播）；`docs\API_BEHAVIOR_CONTEXT_042.md`、`docs\API_ACTIVE_DEFENSE_20261225.md`、`docs\ACTIVE_DEFENSE_REFERENCE_AUDIT.md` 已同步至包内 `docs`。本轮未加 `-IncludeDrivers`，沿用现有打包配置（不包含驱动 payload 与原生 Hook DLL）。
- **BrewTotal 纯扫描包** `D:\brewtotal_scanonly_0420\final`（构建脚本 `D:\brewtotal_scanonly_0420\build_0420.ps1`，`pwsh.exe` 运行）：**383 文件 / 279.66 MB**（293,244,193 字节）；`DreamAV.BrewTotal.exe --version` 返回 `{"engine_status":{"code":"SUCCESS","message":"Engine initialized and ready."}}`（exit 0）；协议冒烟 `tools\brewtotal_protocol_smoke.py` **14/14 passed**（6.4s）；强制极深扫描 `tools\brewtotal_always_deep_probe.py` **12/12 passed**；`DreamAV.BrewTotal.exe` SHA-256 `79664F6FA3C36FE13287A7F2973CCC0F0FFA533F6B8687F8872D9B0DDE1C5426`；包内 `rust\dreamav-core\dreamav_core.dll` 与本轮 Rust 产物哈希一致。
- 两包验收产生的 `data\logs`、`data\cache`、`data\tmp` 内容与临时输出文件已清理。
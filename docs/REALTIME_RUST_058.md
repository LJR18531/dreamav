# DreamAV 0.58.0：Rust 原生实时文件防护与大文件快扫

## 1. 起因与根因

用户提供了第三方安全软件“关闭实时防护后 425MB 顺序读取从 3468ms / 122MB/s 恢复到 211ms / 2012MB/s（16.5 倍）”的对比，要求确认 DreamAV 是否存在同样的同步阻塞，并把实时文件防护用 Rust 重写（此前实时防护实现以 Python 为主）。

核查 DreamAV 旧实时链路后确认存在同类瓶颈：

- `dreamav/guard/realtime_engine.py` 的 `RealtimeScanEngine.scan_file()` 对 `<= 64MB` 文件会先整体读入 Python `bytes`，再走完整 `ScanEngine`（YARA、特征、模型等）。实测 425MB PE 走完整引擎耗时约 15～19 秒，其中 `yara.Rules.match` 独占约 16.8 秒。
- R0 `dreamav/r0/file_broker.py` 的 `FileScanBroker._scan_gate()`（驱动创建/打开门控，默认门控超时 5000ms）在门控开启时会同步调用完整 `ScanEngine.scan_file()`；未知大 PE 首次打开会把 5 秒门控窗口耗尽，表现就是“打开可执行文件卡住数秒”。
- 目录实时监控原由 Python 线程 + ctypes `ReadDirectoryChangesW` 逐事件处理，噪声文件（`.log`/`.tmp` 等）也全部进入 Python 队列并在 Python 中做过滤/突发统计。

## 2. 本次实现

### 2.1 Rust 实时快扫核心（`rust/dreamav-core/src/realtime.rs`）

- 新增 JSON dispatch：`realtime.scan`、`realtime.info`，并并入 `system.info.realtime`。
- `realtime.scan` 单次流式读取完成：整文件 SHA-256 + 前 4MiB 头部特征（PE 解析、节熵、导入/字符串摘要） + 64KiB 尾部熵；不把整个文件读入 Python 或内存。
- PE 感染型 D 变种快速判据：唯一 `.rsrc` 节、raw 覆盖到 EOF、slack 400KB–1500KB、头 4KB 熵 ≤6.0、尾 64KB 熵 ≥7.0；命中直接返回 `recommended="malicious"`。
- 需深扫信号（`pe_infection_resource_payload`、`writable_exec_high_entropy_section`、`entrypoint_outside_sections`、`suspicious_command_strings`）返回 `recommended="deep_scan"`，交由完整引擎复核；其余返回 `fast_clean`。
- 返回协议字段：`size`、`sha256`、`is_pe`、`head_entropy`、`tail_entropy`、`pe_infection`、`risk_flags`、`analyzed_prefix_bytes`、`fast_path_limit_hit`、`recommended`、`needs_deep_scan`、`elapsed_us`、`version="1.0"`。

### 2.2 Rust 原生实时监控 sidecar（`realtime_watch.rs` + `src/bin/dreamav-realtime.rs`）

- 新二进制 `dreamav-realtime.exe`：单个进程原生 overlapped `ReadDirectoryChangesW` 监听最多 60 个根目录；将事件过滤、忽略前缀/扩展名、内部临时文件过滤、敏感路径优先透传、勒索批量改写突发聚合（含删除/重命名）、按路径去抖与文件稳定检查全部留在 Rust。
- 所有非忽略扩展名文件（含文档、数据、未知扩展名）在去抖稳定后仍作为候选事件发给 Python 进入原有扫描链路，不降低 Guard 原有扫描覆盖率；`.tmp/.part/.log/.etl/.jsonl/.dmp/.lock/.pid/.swp` 与 `~$` / `dreamav-emu-` / `dreamav-receptor-` / `dreamav-enzyme` / `dreamav-installer-` 等噪声只留在 Rust 内处理。
- JSON 行协议：`configure`（roots + policy）、`status`、`stop`；事件输出 `event` / `burst` / `overflow`。
- Python 侧 `dreamav/guard/rust_watcher.py` 负责启动、协议读写与退出检测；`FileWatcherManager` 默认优先使用 Rust 后端，sidecar 缺失、启动失败、根打开失败或意外退出时自动回退到原有 Python RDCW / 轮询实现。`FileWatcherManager.status()` 透出 `backend: "rust-rdcw"`、每个根 `backend: "rust"`，以及 raw/emitted/suppressed、`python_event_share`、`rust_handled_share` 等计数。
- Guard `core.py` 新增 `_realtime_watch_policy()`：把保险库 / 诱饵 / 受保护目标 / 启动项 / 用户规则文件列为敏感路径；把数据目录、隔离区、Guard 备份等列为忽略前缀；勒索突发通过 `FileChange(action="burst")` 直接进入 `_handle_file_burst` / `_report_ransomware_burst`，避免 Python 侧重复计数。

### 2.3 Guard 大文件快扫与快照路径

- `RealtimeScanEngine` 新增 `fast_scan_threshold`（默认 16MiB，可通过 Guard 配置 `realtime_fast_scan_mb` 在 0–64 调整，0 关闭）与 `_fast_scan_large()`：
  - `malicious` 且 Rust 确认 PE 感染：返回可修复结果（≤64MB 时复用既有 `_quick_infection` 生成修复方案；>64MB 返回不可修复恶意结果），不再把整文件交给 YARA；
  - `deep_scan` 或需要深扫：回退完整引擎；
  - `fast_clean`：返回 CLEAN 结果（`engines={"rust_realtime": 0.0}`、`fast_path="rust_fast_clean"`），标注 `truncated` / `analyzed_bytes=4MiB` 与原因；
  - Rust 不可用/异常/大小不符：回退完整引擎。
- `ScanService._scan_snapshot()`：超过阈值的大文件不再调用 `read_open_file()` 整体读入 Python `bytes`，改走 `engine.fast_scan_file()`（Rust 路径按路径流式扫描），扫描完成后用 pinned 父目录与 `checked_file` 再次核验文件身份未变化；deep_scan 时同样不再先复制一份 Python bytes 再回退完整引擎。
- Guard 状态 `realtime_scan.fast_scan_threshold_mb` 与引擎统计 `rust_fast_scans/clean/malicious/deep/errors/avg_ms/max_ms` 透出。

### 2.4 R0 文件门控 broker 大文件快扫

- `FileScanBroker` 新增 `fast_scan_threshold`（默认 16MiB）与大文件 Rust 快扫路径：
  - 门控 `handle_scan_request` 与后台 `scan_event` 在计算身份后先调用一次 Rust `realtime.scan`，用其返回的整文件 SHA-256 继续信任库判定，**不再由 Python `sha256_file` 对同一 425MB 文件再完整读一遍**；
  - `malicious` 且 `pe_infection.detected`：直接生成 `verdict=malicious`、`score=0.97`、`fast_path=rust-realtime` 条目并阻断；`deep_scan` 或强风险信号回退完整引擎；`fast_clean` 生成 clean 条目并带完整 SHA-256；
  - 校验 Rust 返回大小、SHA-256 与扫描前后文件身份一致；Rust 缺失/异常/不一致时自动回退原完整引擎路径并计入 `rust_fast_errors`；
  - `status()` 透出 `fast_scan_threshold_bytes` 及 rust 快扫计数。

### 2.5 打包与状态

- `packaging/dreamav.spec` 将 `rust/dreamav-core/target/release/dreamav-realtime.exe` 收进发布包 `rust/dreamav-core/`，并加入 `dreamav.guard.rust_watcher` 隐藏导入；`packaging/build.ps1` 原有 `rust` 目录搬移逻辑会把它放到冻结包 exe 旁。
- Guard 配置新增 `realtime_fast_scan_mb`（默认 16，0–64），`_realtime_status()` 透出 `fast_scan_threshold_mb`；`FileWatcherManager.status()` 透出 Rust 监控后端与 sidecar 状态。

## 3. 真实基准（`docs/realtime_bench_058.json`）

测试环境：本机 Windows 11，`dreamav` 0.58.0 源码 + Release Rust 核心；`big_read_test.exe` 为 System32 `notepad.exe` 头部 + 补零到 425MiB（445,644,800 字节）；`guard_32mb.exe` 同法构造 32MiB。脚本 `tools/bench_realtime_058.py`，所有数字均为本次真实测量。

| 项目 | 结果 |
| --- | --- |
| 425MiB 裸顺序读取（无扫描，5 次） | 最佳 **117.3ms / 3622.8MB/s**（中位 119.6ms） |
| Rust `realtime.scan` 425MiB（3 次） | 最佳 **426.0ms / 997.6MB/s**；`recommended=fast_clean`，`sha256=bf6ebec2…f90870d66` 与文件一致 |
| R0 门控 Rust 快路径冷启动（3 次独立进程） | **427.5 / 432.8 / 426.8ms**，中位 **427.5ms**；决策 allow/clean，`fast_path=rust-realtime`，`engine_constructed=false` |
| R0 门控 Rust 快路径缓存命中 | **1.19ms** |
| R0 门控 Rust 快路径内存 | 进程峰值工作集 51.35MB（基线 44.54MB），**峰值增量 6.81MB** |
| R0 门控旧完整引擎路径（425MiB） | **18,945.1ms（18.95s）**；`score=0.125`；引擎预热另计 3,667.6ms |
| R0 门控旧路径内存 | 峰值工作集 **3,054.45MB**，峰值增量 **3,009.81MB** |
| R0 425MiB 门控加速比 | **44.3×**（18,945.1ms → 427.5ms） |
| R0 门控超时对比 | 默认门控超时 5000ms；旧路径超时约 3.8 倍，会卡满 5s 窗口；Rust 路径仅占超时窗口约 8.6% |
| Guard 32MiB `RealtimeScanEngine.scan_file` | 最佳 **46.1ms**（3 次 49.4/46.1/48.7ms），Rust `fast_clean`，未构造完整引擎 |
| Guard 32MiB 旧完整引擎 | **2,345.1ms**（引擎预热另计 1,247.5ms） |
| Guard 32MiB 快照 `ScanService._scan_snapshot` | **57.5ms**；`python_read_open_file_calls=0`、`python_bytes_read=0`，`fast_path=rust_fast_clean` |
| Rust sidecar 事件流水线 | 200 个噪声文件（100 `.log` + 100 `.tmp`）+ 5 个 `.txt` 候选：raw 410 → emitted 5（suppressed 405），Python 回调 5 次；`python_event_share=1.22%`，`rust_handled_share=98.78%`；启动就绪 57.4ms，正常 stop |

### 3.1 代码语言占比（本轮新增实时热路径范围）

| 文件 | 行数 |
| --- | ---: |
| `rust/dreamav-core/src/realtime.rs`（Rust 实时快扫核心） | 720 |
| `rust/dreamav-core/src/realtime_watch.rs`（事件过滤/突发/去抖） | 693 |
| `rust/dreamav-core/src/bin/dreamav-realtime.rs`（原生 RDCW sidecar） | 614 |
| **Rust 合计** | **2027（84.99%）** |
| `dreamav/guard/rust_watcher.py`（Python sidecar 客户端接入层） | 358（15.01%） |

口径说明：以上只统计本轮新增/迁出的“实时监控事件热路径 + 大文件快扫核心 + sidecar 接入层”。Guard 既有 Python 规则、UI、历史深扫与其它模块未重写，因此这不是整个仓库的语言占比；此前实时监控/快扫热路径几乎全部是 Python，现在已迁至 Rust，Python 只保留薄接入层与判定结果落地逻辑。

## 4. 安全语义与已知边界

1. **Guard 默认文件监控只响应变更，不响应纯读取**：默认 `FileWatcherManager` 监听目录创建/写入/重命名/删除事件；单纯顺序读取 425MiB 文件不会触发 Guard 扫描，裸读基线不受影响。R0 过滤驱动门控的是受保护目录内可执行文件的创建/打开，才是与截图“打开文件被同步扫描拖慢”对应的路径。
2. **小文件与强信号仍走完整引擎**：仅大于阈值（默认 16MiB）的文件走 Rust 快扫；≤阈值文件保持原完整引擎/既有快速感染通道。Rust 返回 `deep_scan`、强风险标记或异常时回退完整引擎；`malicious` 仅在 PE 感染快速判据命中时直接给出。
3. **大文件快扫仍做完整哈希与头部/尾部检查**：Rust 流式读取整个文件计算 SHA-256，并检查前 4MiB 与尾 64KiB；425MiB 实测 426ms 是受控的顺序 I/O + 哈希开销，不是跳过校验，也未命中截图那种 122MB/s 级的同步扫描退化。
4. **不能实机验证驱动门控**：当前机器 `DreamAVFilter` 服务状态为 STOPPED，当前会话为普通权限（`fltmc` 访问被拒 0x80070005），无法在本轮真实加载驱动验证；上述 R0 数字用 `FileScanBroker.handle_scan_request()` + 模拟过滤器回复测得（真实 Rust DLL、真实 425MiB 文件、真实完整引擎对照），不冒充实机驱动链路结果。驱动协议与门控超时逻辑未修改。
5. **回退与失败安全**：Rust sidecar 找不到/启动失败/退出时回退 Python 文件监控；Rust 快扫失败时回退完整引擎，不因为服务不可用而放行或阻断错误。
6. **Python 占比的口径**：用户指出此前“Python 含量 80% 多”属实（实时监控、快扫都主要用 Python 写）。本轮将事件循环/过滤/突发聚合/快扫热路径改为 Rust；Python 仍保留 Guard 业务编排、规则、UI、结果处置等，不能宣称整个项目已变成 Rust 为主。

## 5. 测试

- 新增 `tests/test_rust_realtime_058.py`：**7 passed**（R0 单次读取与缓存、R0 恶意阻断/深扫回退/Rust 异常回退、`RealtimeScanEngine` 快扫与恶意分支、`ScanService` 快照不读 Python bytes、Rust sidecar 过滤噪声、sidecar 勒索突发事件到 Python）。
- 联合回归（Guard 实时扫描、PE 感染 A–E 变体、诱饵、勒索突发、规则分层、场景、威胁溯源、R0 broker、Guard 健康与增强）：**119 passed**。
- Rust 侧 `cargo test --offline --manifest-path rust\dreamav-core\Cargo.toml`：**39 passed**（含 `realtime` 3 项、`realtime_watch` 7 项与全部既有核心测试）；`cargo build --release --offline` 无告警通过。本文件中的基准数字来自 `tools/bench_realtime_058.py` 真实运行输出，原始 JSON 为 `docs/realtime_bench_058.json`。

## 6. 0.58.0 冻结包验收

- `packaging\build.ps1 -IncludeDrivers` 构建 `dist\DreamAV` 与 `dist\DreamAV-0.58.0-win64.zip`。
- `dist\DreamAV`：**663 文件 / 约 360 MB**（清理验收运行产物后）；`DreamAV.exe` **16,075,725 字节**、SHA-256 `6CCAA053E33038C5221E69D21744069D32A226E1635F2F75A4B9BFFC1DC065C7`。
- `dist\DreamAV-0.58.0-win64.zip`：`zipfile.testzip()` 通过，781 条目 / 663 文件，不含 `data/logs` 与运行缓存；最终体积与 SHA-256 见 `CHANGELOG.md` 0.58.0 条目。
- 包内 `rust/dreamav-core/dreamav-realtime.exe`（424,960 字节，SHA-256 `CF082890A73A7648A4A54BEBFD337E66A974F55BDFE4278B7DCD1FA0248D2968`）与 `dreamav_core.dll` 与源码 release 产物哈希一致；`pyi-archive_viewer -l -r dist\DreamAV\DreamAV.exe` 确认 PYZ 含 `dreamav.guard.rust_watcher`；`dreamav-realtime.exe --info` 输出 `{"backend":"rust-rdcw","max_roots":60,"version":"1.0"}` 且 exit 0。
- 冻结包 `DreamAV.exe --version` 输出 `DreamAV 0.58.0`；`status` exit 0、stderr 空、30 个顶层键、`version=0.58.0`；`scan C:\Windows\System32\notepad.exe --json` exit 0、`verdict=clean`、`score=0.0004`、`elapsed_ms=165.66`。
- 验收运行生成的 `dist\DreamAV\data\logs`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 已清理，`data\cache\enzyme` 保留空目录。
# 0.64.0 真机驱动运行验证与实时防护 bug 收口

日期：2026-12-31

本轮用户允许加载驱动运行。实际完成了 DreamAVKernel / DreamAVFilter / DreamAVWfp 的安装与加载，并在真实驱动 + Guard 环境下做了 425 MiB 读取/执行门控实测；同时修复了真机运行中暴露的两个 bug。Rust 实时快扫与 watcher 改动沿用 0.63.0 已构建的 release（60 lib + 3 bin 测试通过）。

## 本轮改动

### 1. 驱动安装脚本编码 bug（真机暴露）
- 首次 `onboard apply --components kernel wfp filter`：Kernel 0.17.0 与 Filter 加载成功，**WFP 安装失败**于 `driver/install-wfp.ps1` 在 Windows PowerShell 5.1 下报 `UnexpectedToken` 解析错误。
- 原因：脚本为 **UTF-8 无 BOM** 且包含中文；Windows PowerShell 5.1 按系统 ANSI 代码页解码，引号/字符串错位。
- 修复：为 `driver/` 下 6 个无 BOM 脚本（`build-api-guard.ps1`、`build-arp.ps1`、`build-wfp.ps1`、`install-api-guard.ps1`、`install-arp.ps1`、`install-wfp.ps1`）补 UTF-8 BOM；用 PowerShell 5.1 的 `Parser.ParseFile` 校验全部 13 个 `driver/*.ps1` 零语法错误。补 BOM 后重跑 `onboard apply --components wfp` 成功：DreamAVWfp 1.8.0 加载，ABI 2，能力包含 `default_deny` 等。
- 新增回归 `tests/test_rust_realtime_064.py::test_driver_powershell_scripts_have_utf8_bom`。

### 2. R0 文件门控“瞬时消失文件”刷错误 bug
- 真机 gate 运行时，临时文件/测试文件可能在过滤驱动发出 scan 请求后、broker 取 `os.stat`/算哈希前已被删除或改名；旧逻辑返回 `DECISION_ERROR` 并累加 `errors`、更新 `last_error`。
- 修复：`dreamav/r0/file_broker.py` 新增 `_is_missing_error`（`FileNotFoundError` 或 WinError 2/3）与 `_finish_missing_gate`。
  - 默认 fail-open：记 `skipped`，返回 `DECISION_ALLOW`，审计 verdict=`missing`，不再计入 `errors` 或污染 `last_error`；
  - `fail_closed=True` 时仍返回 `DECISION_ERROR`，不放宽严格模式；
  - 非门控事件路径（`scan_event`）同样静默跳过已消失文件。
- 新增测试：门控缺失文件（fail-open 与 fail-closed 两分支）、事件缺失文件（`test_rust_realtime_064.py`）。

## 真机运行结果（`docs/realtime_driver_064.json`）

环境：Windows 本机，UAC 提权；DreamAVKernel 0.17.0 RUNNING、DreamAVFilter ready、DreamAVWfp 1.8.0 loaded。

- **过滤执行门控（DreamAVFilter PreCreate）**：独立子进程用 `FILE_EXECUTE` 打开 425 MiB（445,644,800 字节）测试 `.exe`：
  - 无 broker 基线打开：0.09 ms；
  - 门控首次执行打开：**586.6 ms**（broker 内 Rust 整文件流式快扫 **582.1 ms**，verdict `clean` / `rust-realtime-fast-clean`，decision allow）；
  - 同文件缓存后执行打开：中位 **1.06 ms**（0.68–1.42 ms）；
  - 普通数据读取不触发门控：gate 活跃期间读取该文件没有产生该目标的 scan 事件；
  - 说明：过滤驱动仅拦截带 `FILE_EXECUTE` 的打开，普通读文件不进入同步扫描；首次执行打开一次约 0.59 s，之后走 60 s 决策缓存约 1 ms，不是每次读取扫描。
- **Guard R3 实时文件监控（Rust RDCW sidecar）**：`max_file_mb=1024`、`realtime_fast_scan_mb=16`，监听临时目录写入 425 MiB：
  - 写入后异步触发 1 次 Rust 大文件快扫（`rust_fast_scans=1`、`rust_fast_clean=1`，单次样本 895.2 ms，机器有外部负载噪声）；
  - 之后热缓存读取 425 MiB 中位约 **133 ms**（约 3.2 GiB/s，基线约 100 ms，机器波动较大），未出现被压到百 MB/s 的持久拖慢；clean 结果不写事件，只计数；
  - 注意：Guard 默认 `max_file_mb=64` 时 425 MiB 文件会被直接跳过（默认不上报也不扫描）；本轮为了触发大文件路径显式提高到 1024。
- 驱动目前保持加载状态；未做完整 GUI 启动或恶意样本动态运行。

## 验证

- Rust：沿用 0.63.0 release 构建与测试（**60 lib + 3 bin passed**；0.64 未改动 Rust 源码）。
- Python：`tests/test_rust_realtime_058..064.py`、`test_realtime_scan.py`、`test_r0_file_broker.py`、`test_rust_pq.py` 联合回归 **62 passed in 30.19s**；新增 `test_rust_realtime_064.py` 4 项通过；修改文件 `py_compile` 通过。
- 真机：`onboard apply` 三组件 ready；独立 sidecar/Guard 与过滤门控运行完成后均正常停止，无残留 DreamAV Python 进程。

## 如实说明

- 真机基准有外部进程/负载干扰：普通读取基线 110.8 ms、门控活跃读取 155.3 ms（波动 111–207 ms），不能把该差异归因于驱动；能确认的是普通读取不进入门控、不会触发扫描。
- 425 MiB 首次门控 Rust 快扫 582 ms、Guard 异步快扫单样本 895 ms，机器噪声较大，不宣称稳定吞吐；如需严谨吞吐应在空闲机器多轮中位数重测。
- 本轮未重新打包 `dist/`（仍为 0.58.0 旧产物）。

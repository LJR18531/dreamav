# DreamAV Rust 组件

本目录包含两个独立 Rust 工程：

- **`dreamav-core`**（2026-12-25 新增，2026-12-26 扩展）：真实后量子密码（ML-KEM-768 / ML-DSA-65）、
  DER X.509 后量子证书、高速扫描原语、结构化 JSONL 日志查询与 API 级主动防御行为链引擎
  （`apiguard.*`，10 个检测器/22 个 API 操作族，支持原生 API Hook DLL 的同步评估）；构建为 `dreamav_core.dll` 由 Python 进程内
  ctypes 加载，同时提供 `dreamav-core-cli.exe` 诊断 CLI。详见
  [`dreamav-core/README.md`](dreamav-core/README.md) 与
  [`docs/RUST_PQ_20261225.md`](../docs/RUST_PQ_20261225.md)。
- **`dreamav-etw`**：ETW 实时进程 sidecar（Phase 1，见下文）。

---

# DreamAV Rust ETW sidecar（Phase 1）

状态：**Phase 1 已完成（2026-12-12，普通 `Kernel-Process`）**。Guard 可在管理员且
sidecar 随包时启用实时进程源；30 分钟 soak、自动回退、完整包和 840 项 pytest 已通过。
仍不参与扫描 verdict，不是 PPL/ELAM/ETW-TI，也不是内核进程回调。

路线决策见 [`docs/ADR_0001_RUST_HYBRID.md`](../docs/ADR_0001_RUST_HYBRID.md)，
评估见 [`docs/RUST_EVALUATION.md`](../docs/RUST_EVALUATION.md)。

## 1. 当前能做什么

- 实时消费 `Microsoft-Windows-Kernel-Process`，stdout 输出 NDJSON：
  `provider / event_id / time / process_id / fields`，与 `dreamav/etw.py::_parse_events`
  的字段名对齐。
- `time` 统一为 UTC、固定 9 位小数：
  `2026-12-12T12:28:57.570111700Z`。
- `--keywords HEX` 可只抓某类事件（诊断用；例如 `0x10` 只抓进程开始/结束）。
- `--duration`、`--max-events` 控制运行时长/条数。
- `--until-stdin` 常驻模式：stdin 关闭即优雅停止并 `trace.stop()`，供 Guard 实时进程源使用。
- 非管理员启动返回退出码 2；ETW-TI 显式返回退出码 2，不伪装成普通 ETW。

```text
dreamav-etw [--provider kernel-process] [--duration SECONDS]
            [--max-events N] [--keywords HEX] [--until-stdin]
```

退出码：`0` 正常，`1` 内部错误，`2` 权限/ETW 不可用。

## 2. 构建与运行

```bat
set PATH=%USERPROFILE%\.cargo\bin;%PATH%
cargo build --release --manifest-path rust\dreamav-etw\Cargo.toml --offline
rust\dreamav-etw\target\release\dreamav-etw.exe --duration 30 --keywords 0x10
```

需要 x64 Windows + 管理员权限才能启动 ETW session。普通诊断/非管理员运行会返回 2。

常驻模式（由 `dreamav.etw_sidecar.LiveSidecar` 使用）：

```bat
dreamav-etw --provider kernel-process --duration 0 --until-stdin --keywords 0x10 --out -
```

stdin 保持打开时一直运行；关闭 stdin（或父进程退出）后 sidecar 自己停止 ETW
session 并退出 0，不需要强杀。

## 3. 本地 vendor 补丁

`vendor/ferrisetw` 是 crates.io `ferrisetw 1.2.0` 的最小副本（MIT OR Apache-2.0），
只打了两个必要补丁：

1. `src/schema.rs`：新增 `Schema::property_names()` / `property_types()`。
   上游把 `properties()` 设为 `pub(crate)`，sidecar 无法枚举任意 EventData 字段。
2. `src/native/time.rs`：修复 `FileTime::as_quad()` 的 low 32 位丢失
   （原实现把 `dwHighDateTime` OR 了两次，导致所有事件时间被量化到同一值）。

补丁只服务本 sidecar；升级 `ferrisetw` 时必须重新核对这两个点。

## 4. 已验证

- `cargo test`：3 项通过（时间 9 位小数、FILETIME epoch、GUID 格式）。
- `cargo clippy --no-deps -D warnings`：通过（vendor 自身有 3 条历史 warning，不参与 `-D warnings`）。
- 非管理员启动：退出码 2。
- 提权实测：`Kernel-Process` 实时事件，字段名与 Python `logman/tracerpt` 对照；
  **process-only 对照 34 条同一事件，字段集合差异 0、字段值差异 0**
  （`event_id 1/2`，按 `ImageName + ProcessID` 匹配）。
- Python 调用桥 `dreamav/etw_sidecar.py`：路径可覆盖（`DREAMAV_ETW_SIDECAR`）、
  NDJSON 契约校验、超时/非零退出不静默吞掉；`collect_with_fallback()` 在 sidecar
  失败/缺失时显式回退 `logman/tracerpt`，返回 `backend` 和原始错误；13 项 pytest。
- `LiveSidecar` 常驻桥：`--until-stdin` 优雅停止；启动失败明确返回 False，
  不假装实时 ETW 已工作；fake sidecar 的启动/事件/停止/失败 4 项测试通过。
- Guard 集成：`ProcessWatcher` 支持 `etw_mode=off|auto|on`。`auto` 只在管理员且
  sidecar 存在时尝试；启动失败或运行中退出会自动回退 `psutil` 轮询，并在状态里
  保留 `backend/etw_error`。`tests/test_guard_etw.py` 7 项通过。
- final-candidate 二进制的提权 live probe：启动 ready，捕获 12 条事件/6 个
  process start；关闭 stdin 后 exit 0，自己的 `DreamAV-ETW-<pid>` session 在
  5 秒复查时已消失（`evidence/etw_soak/live_probe.json`）。
- `ProcessWatcher` 真实 ETW 探针：backend=etw，8 条 process-start 回调，
  sidecar 共 18 条事件；停止后 exit 0，自己的 session 无残留
  （`evidence/etw_soak/guard_probe.json`）。
- 全量事件类型对照：`event_id 3/5/6/7/8` 的字段名集合一致，抽样匹配字段值 0 差异。
- 5 分钟 Release soak（旧二进制）：1228 条事件，句柄数 115 全程不变，RSS 7.8 MiB，
  CPU 0.27s；退出后立即查 `logman` 曾短暂看到 session，2 秒后复查无
  `DreamAV-ETW-*` 残留（`etw_soak_release.*`）。
- 30 分钟 Release soak（旧二进制）：13,583 条事件，62 个采样，1814.7 秒正常退出，
  句柄 108 全程不变，RSS 7.53–8.02 MiB，无 `DreamAV-ETW-*` 残留
  （`evidence/etw_soak/soak30/`）。
- 30 分钟 Release soak（final-candidate，含 `--until-stdin`）：8,177 条事件，
  62 个采样，1814.8 秒正常退出；句柄 108 全程不变，RSS 7.54–8.04 MiB，
  CPU 累计 0.75s；无 `DreamAV-ETW-*` 残留、无 sidecar 进程
  （`evidence/etw_soak/soak30-final/`）。
- 旧 Release 二进制：337,408 B，SHA256
  `B9EDB10FFC573CB08F5872D0B9069285B5BBB8867256DA366EA12E1ADFFFDF0D`。
- final-candidate 二进制（含 `--until-stdin`）：352,768 B，SHA256
  `99C95D4CE5422D7DF8D05976CB88026F273AEBCAF4E67D43A94DCDBDC2713C9F`。
- 非管理员启动 `2`；`--provider etw-ti` 显式 `2`；`--out` 非 `-` 返回 `1`。

## 5. 验收结论与剩余边界

**Phase 1 已验收（2026-12-12，限定普通 `Kernel-Process`）**：

- final-candidate 30 分钟 soak 通过：8,177 事件、62 采样、1814.8 秒 exit 0，
  句柄 108 全程不变，RSS 7.54–8.04 MiB，CPU 0.75s，无残留 session/进程。
- Guard 真实 ETW 探针通过；Python 全量 848 passed / 3 skipped。
- 完整包已构建（0.29.1，含内存防护与精简首页），包内 sidecar SHA256 与
  final-candidate 一致，许可证齐全；`DreamAV.exe guard --memory-protect` 冒烟退出 0。

剩余边界：

- 退出后 `logman query -ets` 有约 2 秒的清理窗口；验收等待了 10 秒再复查，
  不凭退出瞬间的一次查询判定残留。
- `time` 与旧 Python 路径的**字符串**不同：sidecar 是 UTC `Z`，`tracerpt` 输出本地
  `+07:59`（工具自身的偏移格式化 bug）。两者表示同一时刻；对照时按 UTC 归一化，
  不把字符串直接相等当验收条件。
- 仅支持 `Kernel-Process`；ETW-TI 仍不可得，sidecar 明确拒绝；不是 PPL/ELAM。
- 不是 Windows 服务：Guard 以子进程方式启动 sidecar，停止时关闭 stdin 让其
  自行清理 ETW session；服务化/开机自启仍未做。
- 完整包只验证了 sidecar 存在、hash、`--version` 和内存防护 CLI 冒烟，
  未在该包上启动 GUI/驱动。
- vendor 是 2024 年的 `ferrisetw 1.2.0`，升级需重新做字段/时间对照。
- 未做 Driver/服务集成、CI 打包和签名产物。

## 6. 许可

`ferrisetw` 上游为 MIT OR Apache-2.0，副本保留 `License.md`。本 sidecar 代码为 MIT。

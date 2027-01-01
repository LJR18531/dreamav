# ADR-0001：Rust 混合路线（后续实施）

- 状态：**Accepted**（2026-12-12）；Phase 0 已完成，Phase 1 已实现并接入 Guard，普通 `Kernel-Process` 30 分钟验收通过。2026-12-13 追加实验性 `--provider etw-ti --self-ppl`，真机捕获 342 条 TI 事件；不是微软 PPL/ELAM 授权。
- 决策人：用户确认“后续 Rust 混合”
- 关联：[RUST_EVALUATION.md](RUST_EVALUATION.md)
- 当前工具链：Rust 1.100.1（用户目录）；sidecar 源码在 `rust/dreamav-etw/`；验收状态见 §5。

## 1. 决策

采用 **混合**，不整体重写：

| 组件 | 保留/迁移 | 说明 |
|---|---|---|
| Python 扫描/规则/模型/CLI | **保留** | 现有 848 项 pytest 是行为基准 |
| C# + WebView2 宿主 | **保留** | 只有“必须去掉 .NET 运行时”时才另议 |
| C/WDM 内核驱动 | **保留** | `windows-drivers-rs` 不覆盖本项目 WDM/minifilter/WFP，且不推荐生产 |
| AMSI C++ Provider | **保留** | 2026-12-12 已完成 PowerShell 5.1 实机拦截验证；Rust 重写不是当前优先级 |
| 实时 ETW 消费者 | **后续新增 Rust sidecar** | 唯一批准的 Phase 1 组件；现有 Python 文件式路径保留为回退 |

不批准：扫描引擎重写、规则引擎重写、内核驱动重写、GUI 宿主重写、AMSI 立即重写。

## 2. 为什么只做 ETW

- 现有 `dreamav/etw.py` 走 `logman` → `tracerpt` → XML → Python 解析，是文件式，
  不适合实时告警；这是当前真实缺口。
- Rust sidecar 是独立进程，失败可回退到现有路径，不影响扫描 verdict。
- 其余组件已有可工作的 C++/Python/C# 实现，重写会增加第三套语义和维护成本。
- Rust 不改变 PPL/ELAM/ETW-TI/WHQL 的微软签名要求；不要把语言当防护等级。

## 3. Phase 1 数据契约（先冻结，再写代码）

输入 provider：

```text
Microsoft-Windows-Kernel-Process
{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
```

输出：stdout **每行一个 JSON 对象（NDJSON）**，字段与
`dreamav/etw.py::_parse_events` 对齐：

```json
{
  "provider": "Microsoft-Windows-Kernel-Process",
  "event_id": "1",
  "time": "2026-12-12T00:00:00Z",
  "process_id": "4242",
  "fields": {
    "ImageName": "C:\\Windows\\System32\\cmd.exe",
    "ParentProcessID": "100"
  }
}
```

约束：

- `fields` 只包含 **有 Name 的 EventData**；值按现有 Python 行为截断到 2000 字符；
- 事件顺序按采集顺序输出，不排序；
- stdout 只输出事件/单个错误对象；诊断日志写 stderr，避免污染 NDJSON；
- 退出码：`0` 正常结束，`1` 内部错误，`2` 权限/ETW 不可用（包括 ETW-TI 被拒绝）；
- 不允许“权限不足却返回 0 个事件并假装成功”；ETW-TI 必须明确 `unavailable`；
- 默认只消费 `kernel-process`；`etw-ti` 必须显式 `--provider etw-ti --self-ppl`，
  并在驱动未加载/自保护失败时返回真实错误（退出码 2），不伪装成功。
- 2026-12-13 补充：`etw-ti` 已从“只能明确拒绝”升级为“经实验性 self-PPL 可订阅”；
  返回的事件来自真实 `Microsoft-Windows-Threat-Intelligence`，但访问路径仍非官方授权。

建议 CLI（以后实现时再定稿）：

```text
dreamav-etw --provider kernel-process --duration 30 --out -
dreamav-etw --provider kernel-process --duration 0 --until-stdin --out -
```

## 4. 验收标准（Phase 1）

1. 管理员会话下连续运行 30 分钟，无崩溃、无句柄/线程泄漏；
2. 与现有 `logman`+`tracerpt` 对同一批 ≥20 条事件逐字段一致（provider/event_id/
   time/process_id/fields）；
3. 退出后无残留 ETW session、无 `logman` 子进程；
4. 非管理员启动返回退出码 2，并给出明确错误，不静默成功；
5. 请求 ETW-TI 返回明确的权限不足/不可用，不把它包装成普通 ETW 成果；
6. 独立 exe 交付；实际在完整包新增可选 `rust/dreamav-etw/` 子目录，现有 Python
   路径仍可用，scan-only 包不受影响；
7. `cargo clippy`、依赖审计、基础单测通过；CI 不依赖 Rust 也能跑现有 848 项 pytest。

## 5. Phase 0/1 实施记录（2026-12-12）

Phase 0 已完成：

- Rust stable **1.100.1**（2026-11-25）安装到用户目录；`rustc`/`cargo`/`clippy`/`rustfmt` 可用。
  官方 `static.rust-lang.org` 当前 TCP 超时，安装使用清华镜像；未改系统 PATH。
- 工程：`rust/dreamav-etw/`，`Cargo.lock` + `rust-toolchain.toml` 固定版本；
  依赖 `ferrisetw 1.2.0`（本地 vendor，MIT/Apache-2.0）。
- vendor 补丁：
  1. `Schema::property_names()` / `property_types()`，用于枚举任意 EventData；
  2. 修复 `FileTime::as_quad()` 丢失 low 32 位导致所有时间相同。
- 基线：process-only 对照抓到同批 `event_id 1/2` **34 条匹配事件，
  字段集合差异 0、字段值差异 0**（按 `ImageName + ProcessID` 匹配）；
  `event_id 3/5/6/7/8` 字段名集合也一致。
- 构建/测试：`cargo test` 3 项通过；`cargo clippy --no-deps -D warnings` 通过；
  非管理员运行返回退出码 2；`--provider etw-ti` 返回 2；Release 二进制
  337,408 B，SHA256 `B9EDB10F...DFFFDF0D`。
- Python 调用桥 `dreamav/etw_sidecar.py`：13 项 pytest（契约校验/fake sidecar/
  非零退出不吞/环境变量路径/显式 logman 回退/打包路径/常驻启动停止）。
  `collect_with_fallback()` 返回 `backend` 和 sidecar 原始错误，不静默回退。
- 常驻桥 `LiveSidecar`：sidecar 新增 `--until-stdin`；stdin 关闭时自己
  `trace.stop()` 并退出 0。启动失败明确返回 False，不假装实时 ETW 已工作。
- Guard 集成：`ProcessWatcher` 支持 `etw_mode=off|auto|on`；`auto` 只在管理员
  且 sidecar 存在时尝试，启动失败/运行中退出自动回退 `psutil` 轮询，状态保留
  `backend/etw_error`。`tests/test_guard_etw.py` 7 项通过。
- 提权 live probe：12 条事件/6 个 process start，关闭 stdin 后 exit 0，
  自己的 `DreamAV-ETW-<pid>` session 5 秒复查无残留。
- `ProcessWatcher` 真实 ETW 探针：backend=etw，8 条 process-start 回调，
  sidecar 18 条事件，停止后 exit 0、自己的 session 无残留。
- final-candidate 二进制约 352,768 B，SHA256
  `99C95D4CE5422D7DF8D05976CB88026F273AEBCAF4E67D43A94DCDBDC2713C9F`。
- 打包：完整包 spec 带入 sidecar + ferrisetw 许可，`build.ps1` 把 `rust/` 移到
  exe 旁边；scan-only 包不含 Guard，故不带 sidecar。完整包已实际构建成功，
  `dist\DreamAV\rust\dreamav-etw\dreamav-etw.exe` SHA256 与 final-candidate 一致，
  `DreamAV.exe --version` 输出 0.29.1；未在该包上启动 GUI/驱动。
- 30 分钟 Release soak（旧二进制）：13,583 条事件，62 个采样，1814.7 秒正常退出，
  句柄 108 全程不变，RSS 7.53–8.02 MiB，无 `DreamAV-ETW-*` 残留。
- 30 分钟 Release soak（final-candidate）：8,177 条事件，62 个采样，1814.8 秒
  exit 0；句柄 108 全程不变，RSS 7.54–8.04 MiB，CPU 0.75s；无残留 session/进程。
- 5 分钟 Release soak：1228 条事件，句柄数 115 不变，RSS 7.8 MiB；
  退出后约 2 秒复查 `logman query -ets` 无 `DreamAV-ETW-*` 残留。

Phase 1 验收结论：**普通 `Kernel-Process` 实时源通过**（30 分钟 soak、Guard
回退、完整包、840 项 pytest）。2026-12-13 追加 **ETW-TI 实验性验收**：自保护
sidecar 捕获 342 条 TI 事件、退出 0、自保护归零（证据见 `PPL_KSWORD_RESEARCH.md`）。
以下仍不在能力范围内：

- ETW-TI 不是官方 PPL/ELAM 授权，只是 self-PPL patch 的未授权访问；不是内核进程回调。
- `time` 字符串与旧 Python/tracerpt 的 `+07:59` 本地偏移差异：sidecar 固定 UTC，
  对照时按时刻归一化，不做字符串直接相等。
- Windows 服务化/开机自启未做；Guard 以子进程方式启动 sidecar。
- 完整包只验证 sidecar 存在、hash 与 `--version`，未在该包上启动 GUI/驱动。
- 完整依赖许可审计、CI 打包和签名产物未完成。

## 6. 护栏

- Rust 组件不得改变现有 verdict；出现分歧以 Python 引擎为 oracle。
- 不做第三套扫描语义；Rust 只做 sidecar/解析等边界明确的组件。
- 不把 Rust 组件默认放进主链路；先旁路、可开关、可回退。
- 每阶段独立分支，更新本 ADR 的“状态/未核实项”，不把计划写成结果。
- 不宣称 Rust 能获得 PPL/ELAM/ETW-TI/WHQL。

## 7. 复审触发条件

- Phase 1 验收通过后，再评估是否进入解析器试点；
- ETW-TI 的合法访问路径/微软签名状态发生变化；
- 发行体积/去 .NET 运行时成为硬指标（才评估 wry 宿主）；
- AMSI C++ 出现内存安全事件或长期维护成本明显上升（才评估 Rust 重写）。

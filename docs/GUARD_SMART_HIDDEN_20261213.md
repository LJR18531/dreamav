# 隐藏 PowerShell 智能判断（2026-12-13）

> 参考：火绒论坛《建议7.0大版本增加“智能判断”模式》
> <https://bbs.huorong.cn/thread-158357-1-1.html>
>
> 该帖的核心不是“再补一条放行规则”，而是：系统加固里误报高的项目，应该用
> **父进程签名信誉 + 操作进程签名信誉 + 命令安全性 + 目标注册表敏感度**
> 综合打分，低于阈值时放行；只靠用户逐个反馈孤立样本无法收敛误报。
>
> 本轮把同一方法论落到 DreamAV Guard 的 `cmd.ps_hidden` 规则上。Guard 不在
> BrewTotal scan-only 包里，因此不影响扫描包体积与协议。

## 1. 问题

`dreamav/guard/rules.py` 中的规则：

```text
cmd.ps_hidden = powershell ... -(WindowStyle|w) hidden
```

单条命中就发 `process / observed`。企业运维、安装器、IDE、计划任务都会用
隐藏窗口执行 PowerShell，导致告警量高、用户需要不断反馈；这正是论坛帖描述
的“反馈一个、加白一个”的困境。

## 2. 实现

新增 `dreamav/guard/smart.py`：

- `judge_hidden_powershell(exe, cmdline, parent_pid, parent_name, parent_exe)`
- 输出可解释的 `SmartDecision(allow, score, verdict, reasons, factors)`。
- 纯静态评分：不执行命令、不联网、不调用模型。

### 评分

| 因素 | 分值 |
|---|---:|
| 基础（隐藏窗口本身） | +3 |
| PowerShell 在 `System32\WindowsPowerShell\v1.0` 或 `Program Files\PowerShell\7` | -1 |
| PowerShell 不在受信任路径（复制/重命名解释器） | +3 |
| 父进程是 explorer/cmd/终端/IDE/msiexec 等常见场景 | -2 |
| 父进程是 Office/浏览器/脚本宿主 | +3 |
| 父进程映像在用户可写目录 | +2 |
| `-EncodedCommand` / Base64 编码 | +5 |
| 下载原语（DownloadString/WebClient/IWR/Invoke-WebRequest） | +4 |
| IEX / Invoke-Expression | +3 |
| `FromBase64String` | +3 |
| 绕过执行策略（`-ep bypass`/`-nop`/`-noprofile`/`-noni`） | +2 |
| Defender 排除/关闭 | +5 |
| 计划任务/注册表 Run 持久化 | +4 |
| 执行用户可写目录里的 `.ps1/.bat/.cmd/.vbs/.js` | +3 |
| 命令行含远程 URL | +2 |
| `-Command` 只跑本地只读/常规 cmdlet（Get/Set/Test/Start-Sleep 等） | -1 |

- 分数截断到 **0–10**；
- **低于 4 放行**，否则保留告警；
- 任何强证据（编码/下载/IEX/Defender/持久化）都会把分数推过阈值，
  所以智能层只过滤“隐藏窗口 + 正常本地 cmdlet”的运维误报，不会放过
  真正的下载执行链。

### 集成

`dreamav/guard/core.py`：

- `smart_hidden` 配置默认 `true`（`guard.smart_hidden=false` 可整体关闭）；
- 进程行为回调先算分（此时能拿到父进程 PID/名称），按 PID 缓存 30 秒；
- `_on_process` 对隐藏 PowerShell 读取缓存：
  - 放行时发 `process / allowed`（`silent=True`，仍写入审计/时间线，
    事件带 `smart` 字段和理由），不再发加固的 `observed`；
  - 告警时发 `observed`，事件带 `smart.score` 与 `smart.factors`；
  - 如果命令行同时命中更高优先级的 `cmd.powershell_encoded` 等规则，
    智能分仍会附在事件上，不会把强规则吞掉。
- 父进程映像路径通过 psutil 按需读取；失败不影响判定（只用名称）。

## 3. 测试

`tests/test_guard_smart.py`：

- 隐藏窗口 + `Get-ChildItem` + explorer 父进程 → **放行**（score < 4）；
- 隐藏 + `DownloadString` → **告警**；
- 隐藏 + `-EncodedCommand` + 用户目录 powershell → **告警**；
- 隐藏 + Office 父进程 → **告警**；
- Guard 集成：`_on_process_behavior` 先算分，`_on_process` 发 allowed，
  不出现 observed；编码命令仍 observed；
- 返回的 `factors/reasons` 可 JSON 序列化。

目标测试：`test_guard_smart.py` 7 passed；`test_guard_command_rules.py` 4 passed。

## 4. 边界（如实写）

- 本轮只覆盖 **`cmd.ps_hidden`** 一条规则；`cmd.powershell_encoded`、
  `cmd.powershell_download` 等强规则仍一律告警，不做智能放行。
- 父进程“有效数字签名”目前用**进程路径 + 进程名信任表**近似，
  没有对父进程逐个做 WinVerifyTrust（避免在进程回调里做重 IO）；
  父进程映像在用户可写目录会加分。
- 目标注册表敏感度用于隐藏 PowerShell 时暂未接入：命令规则本身不携带
  注册表目标；后续可在 `correlator` 里把同 PID 的注册表写入事件与命令关联。
- 这是**用户态事后判断**，不是内核拦截；`mode=monitor` 下仍只记录不处置。
- 未在真实企业终端上做误报率 A/B；需要后续用 Guard 事件流验证阈值 4 是否合适。

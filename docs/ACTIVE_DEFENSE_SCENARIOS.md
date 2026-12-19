# DreamAV 主动防御：多阶段攻击场景关联（System Watcher 式）

本文说明 DreamAV Guard 的跨源主动防御场景引擎，以及它如何与 WESP（R0）、AMSI、命令规则、父子链、勒索诱饵/批量改写、文件扫描、暴破和横向移动检测联动。

## 目标与边界

- **目标**：把单点告警升级为短时间窗内的多阶段行为链判定，降低“每一步都告警”的噪声，同时提高真实攻击链的置信度，并提供可选自动处置。
- **边界**：R3 场景引擎是用户态事后关联与处置，不是内核执行前拦截；WESP 规则/阻断在 R0 完成，AMSI 在脚本执行前由 Provider 阻断。DreamAV 不宣称与商业杀软功能完全等同，所有自动处置都以显式配置和文件信任判定为前提。

## 信号归一化

Guard 将各检测源统一转换成 `channel:signal` 信号并送入 `BehaviorCorrelator.observe_signal()`：

| 通道 | 来源 | 示例 |
| --- | --- | --- |
| `command` | 进程命令规则命中 | `command:cmd.vssadmin_shadow_delete` |
| `behavior` | 父子链行为规则 | `behavior:behavior.office_shell` |
| `correlation` | ETW-TI/注入/LSASS 关联命中 | `correlation:corr.lsass_access` |
| `ransomware` | 勒索诱饵被触碰、批量数据文件改写 | `ransomware:ransomware.decoy` |
| `persistence` | 自启动/服务/计划任务高危新增 | `persistence:service` |
| `file` | 文件/进程扫描判恶意 | `file:malicious` |
| `bruteforce` | 远程暴破检测 | `bruteforce:bruteforce.detected` |
| `lateral` | 横向移动检测 | `lateral:lateral.remote_service_install` |
| `wesp` | WESP 主动防御规则命中（经 Guard API 桥接） | `wesp:wesp.reg.service_imagepath` |
| `amsi` | AMSI 脚本检测阻断（经 Guard API 桥接，不保存脚本正文） | `amsi:detected` |

每条信号包含可选元数据：`pid`、`exe`、`name`、`path`、`remote`、`detail`、`severity`、`create_time`。仅记录风险特征和元数据，不保存 AMSI 脚本正文。

## 场景规则

每个场景由若干阶段组成；同一作用域内所有阶段在时间窗内都命中才触发。支持 `distinct=True`（要求两个不同信号，防止同一行为重复计数填满两阶段）和 `scope`（`global` 跨进程，`ip` 按来源 IP 聚合）。

| 规则 | 严重度 / 分数 | ATT&CK | 窗口 | 触发条件 |
| --- | --- | --- | --- | --- |
| `scenario.ransomware_chain` | critical / 98 | T1486 | 180s | 破坏卷影/备份/恢复环境（命令或 WESP 规则）+ 批量数据文件改写或勒索诱饵触发 |
| `scenario.credential_theft_chain` | critical / 97 | T1003 | 120s | LSASS 访问/转储或凭据存储访问（ETW-TI、命令规则、WESP 句柄/注册表规则）+ 另一类凭据收集行为 |
| `scenario.defense_evasion_chain` | critical / 95 | T1562 | 90s | 两种不同的关闭 Defender/防火墙/日志/AMSI/UAC 或终止安全进程行为 |
| `scenario.persistence_payload_chain` | high / 90 | T1547 | 180s | 自启动/服务/计划任务持久化（含 WESP 注册表/启动目录规则）+ 恶意文件、可疑父子链或下载执行命令 |
| `scenario.download_execution_chain` | high / 92 | T1204 | 300s | 下载类 LOLBin/PowerShell 命令 + 恶意文件、漏洞利用父子链或 WESP LOLBin/远程线程信号 |
| `scenario.lateral_movement_chain` | critical / 96 | T1021 | 1800s | 同一来源 IP 暴破后出现远程服务安装、计划任务或管理共享访问 |
| `scenario.exploit_execution_chain` | critical / 94 | T1204 | 120s | Office/浏览器/阅读器/脚本宿主等异常父子链 + AMSI 恶意脚本、恶意文件或危险脚本落地 |

## 处置闭环

场景命中后走统一的 `CorrelationHit` 路径：

1. 发出 `threat / detected` 事件，带 `correlation=scenario.*`、`source=scenarios`、`steps`、ATT&CK 技术和调用方身份；由 Guard 审计/界面展示。
2. **R0 阻止后续启动**：`r0_block=True` 且调用方文件不可信时，将调用方映像加入 R0 进程阻止名单；即使进程已退出，只要场景证据携带不可信的 `caller_path` 也会拉黑，防止再次启动。
3. **可选自动处置**：`scenario_action` 支持：
   - `alert`（默认）：只告警；
   - `suspend` / `terminate`：仅当 `mode="protect"` 时，对场景携带的调用方 PID 执行挂起/终止。
4. **信任豁免**：自动处置前按文件身份调用 `trust.evaluate`，系统目录冒牌程序也会被判定为不可信；高置信场景涉及可信系统进程时只告警，不自动处置。
5. **去重与状态上限**：同一场景+作用域默认 180 秒冷却；场景状态上限 4096 条，过期阶段按窗口清理，避免长跑内存增长。

示例配置：

```json
{
  "mode": "protect",
  "scenario_action": "terminate",
  "r0_block": true
}
```

## 状态观测

`Guard.status()["correlation"]` 除原有 TI/进程/去重统计外，还包含：

- `scenario_rules`：已加载场景规则数；
- `scenario_detections` / `scenario_suppressed`：场景命中与去重次数；
- `scenario_states`：当前保留的阶段状态数；
- `scenario_hits`：按规则 ID 统计的命中次数。

`Guard.status()["scenario_action"]` 返回当前场景处置策略。

## 验证

- `tests/test_guard_scenarios.py`：阶段完整性、时间窗过期、distinct 防重复、来源 IP 作用域、去重/冷却、WESP/AMSI 跨层信号、Guard 信号喂入、`scenario_action` 终止与 R0 拉黑。
- `tests/test_correlator.py`、`tests/test_guard_*.py`、`tests/test_amsi_*.py`、`tests/test_wesp_*.py`：完整回归（637 项通过）。
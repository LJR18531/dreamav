# 主动防御原创增强 · HVM 双视图复核、证据治理与可逆处置（2026-12-19）

## 1. 目标与边界

本轮把「主动防御全量提取报告」中的全部原创增强方向落地到 DreamAV Guard，并优先完成
HVM 双视图内存复核。实现只借鉴公开的架构思路（多视图交叉验证、事件聚合、策略快照、
短期租约、分级可逆处置等），**不复制第三方代码、驱动、设备名、规则表达式或厂商常量**；
新增模块和新增 UI 文案均为中性术语，产品代码不写入参考产品名称。

全部 9 个增强模块均为纯 Python 原创实现，可离线单测；系统能力通过可选采样器/回调注入，
在无驱动、无提权环境下也能运行回归测试。

## 2. 新增模块（共 9 个）

| 模块 | 核心职责 | 关键设计 |
|---|---|---|
| `dreamav/guard/hvm_recheck.py` | **HVM 双视图内存复核（优先）** | 把内核私有可执行区签名线索与用户态只读采样（最多 64 KiB）、已加载模块区间、磁盘进程映像视图交叉验证；输出六档结论：`confirmed_hidden_pe` / `probable_hidden_pe` / `probable_hidden_code` / `module_backed_runtime` / `benign_runtime_clue` / `inconclusive`；明确隐藏 PE 保持/提升置信度，模块内或动态宿主低置信线索降级；复核结果写入短期租约，命中租约不重复读内存 |
| `dreamav/guard/policy_snapshot.py` | 统一策略编译快照 | 将 WESP 规则、Guard 规则、受保护目标、自适应策略、驱动策略与附加配置编译为带 `snapshot_hash` 的只读快照；支持差异对比、历史缓存与回退。Guard 启动、规则变更、内存策略变更及 watchdog 周期（60 秒）刷新快照 |
| `dreamav/guard/event_budget.py` | 事件预算与证据环 | 按「对象/动作/规则」合并刷屏，窗口 60 秒；保留首条证据并累计次数，`critical`/`high` 且 `verdict=malicious` 不压制；只做观测聚合，不丢弃原始审计日志 |
| `dreamav/guard/behavior_graph.py` | 行为因果图 | 有界内存图，节点覆盖进程、文件、注册表、服务、任务、网络、内存、驱动；事件作为带时间/规则/置信度的证据边，支持 `explain` 前驱/后继反查 |
| `dreamav/guard/evidence_confirm.py` | 事件触发式二次确认 | 在进入自适应账本前复核对象存在性、用户可写目录、关键系统目标、严重度、跨域来源、重复次数、血缘上下文；给出 `confirmed` / `weakened` / `inconclusive` / `not_required` 与分数修正量 |
| `dreamav/guard/driver_passport.py` | 驱动准入护照 | 基于卷序列、文件索引、大小、修改时间、签名信任级别签发准入护照；支持允许/禁止名单与 SHA-256 封禁；文件替换导致指纹变化时旧护照失效；TTL 默认 300 秒 |
| `dreamav/guard/decision_lease.py` | 短期决策租约缓存 | 线程安全 LRU；租约绑定身份、目标、动作、策略快照哈希与过期时间；身份/动作/快照变化自动失效；供 HVM 复核与驱动护照复用 |
| `dreamav/guard/self_attest.py` | 自保护健康证明 | 周期采集自保护组件清单（配置、监控状态、驱动能力、策略快照哈希等），摘要哈希链式串联；相对基线变化时记录变化组件并标记降级 |
| `dreamav/guard/containment.py` | 可逆分级处置台账 | 记录挂起/结束动作、回调、TTL 与状态；支持按 ID 回退、按行为主体批量释放、到期自动释放；无回调的可逆动作记为 `failed` 而非伪成功；结束类动作标记不可逆 |

## 3. Guard 与内存防护接入

- **`dreamav/guard/memory_protect.py`**
  - `MemoryPolicy` 新增 `hvm_recheck`、`hvm_user_read`（策略字典中为 `hvm_recheck_enabled`，
    避免与状态字典 `hvm_recheck` 重名）。
  - 每次内存扫描产生新发现后先执行 `DualViewHvmRechecker.recheck_batch`，再回调
    `_on_finding`；`status()`、`hvm_status()` 返回复核统计。
  - `memory_hvm_recheck` / `memory_hvm_user_read` 配置项可持久化到 `memory_policy.json`。
- **`dreamav/guard/core.py`**
  - 初始化全部 9 个增强组件；`status()` 顶层新增 `hvm_recheck`、`enhanced_defense`；
    `adaptive_defense.containment` 提供台账摘要；`_module_flags()` 暴露各增强模块开关状态。
  - `_emit()` 事件主链顺序调整为：事件预算观测 → 自适应账本观测（可能先生成升级事件）
    → 原始事件审计 → 行为因果图入图。这样既保留自适应升级事件，也保证事件流最后一条
    始终是触发事件本身，便于调用方/回归测试定位。
  - 二次确认结果叠加到送入自适应引擎的 `score`；事件预算与行为图失败不会中断主链。
  - 驱动护照在 `process_load_image` 的 `.sys` 遥测中检查；`_start_driver_block()` 同步名单
    与哈希；`check_driver_passport(path, emit=False)` 暴露按需查询。
  - 自适应挂起动作写入可逆台账并注册恢复回调，恢复前校验 PID、映像与创建时间；
    `released`/`deescalated` 或 watchdog 到期自动释放对应主体可逆处置。
  - watchdog 周期执行自保护健康证明（默认 30 秒），降级时产生
    `self_attestation_degraded` 事件。
  - 新增查询/操作接口：`enhanced_defense_status()`、`explain_behavior(query, depth=2)`、
    `rollback_containment(entry_id)`、`policy_snapshot_status()`、
    `rollback_policy_snapshot()`、`self_attestation_status()`。

## 4. API 与 WebUI

新增 Web API（全部加入 `server.py` 白名单）：

| API | 类型 | 说明 |
|---|---|---|
| `guard_enhanced_status` | 只读 | 汇总 HVM 复核、事件预算、行为图、二次确认、策略快照、驱动护照、自保护证明、可逆台账 |
| `guard_behavior_explain(query, depth=2)` | 只读 | 按对象名/路径/PID 查询因果链节点与证据边 |
| `guard_containment_rollback(entry_id, reason)` | 写/受访问保护 | 手动撤销可逆处置台账中的条目 |
| `guard_policy_snapshot_rollback` | 写/受访问保护 | 回退到上一版策略快照（仅回退审计快照，不自动修改磁盘规则/配置） |
| `guard_driver_passport_check(path, emit=false)` | 写/受访问保护 | 检查指定驱动的准入护照结论；`emit=true` 时可写入审计事件 |

WebUI 更新：

- 内存防护区域新增 `#memory-hvm-recheck` 开关与 `#memory-hvm-status` 状态行，支持读取、回填、保存。
- 新增「原创主动防御增强 · 证据治理与可逆处置」卡片 `#enhanced-defense-card`：展示增强模块
  状态、行为因果链查询输入、策略快照回退按钮与处置台账（可逆租约/不可逆）列表及回退操作。

## 5. 测试与验收

- 新增 `tests/test_guard_enhancements.py`：**19 passed**
  - 覆盖 HVM 双视图分类与 PE 头解析、租约命中、策略快照编译/差异/回退、事件预算合并与高优先级不压制、
    行为因果图解释、二次确认、驱动护照文件身份/封禁/缓存、自保护证明链与降级、可逆台账回退/到期/失败语义、
    Guard 状态与配置持久化、HVM 开关持久化、自适应升级事件不遮蔽触发事件（最后一条为原始事件）、
    新增 API 路由与白名单/访问保护校验。
- 回归：全部 `test_guard*.py` + `test_brewtotal_scanonly_config.py` + `test_realtime_scan.py` +
  `test_hvm_packer_fingerprints.py` + `test_vulnerable_driver.py` + `test_memory_scan.py` +
  `test_ui_isolation_security.py` → **582 passed**（105.34s）。
- 前端语法检查：`node --check dreamav/gui_web/webui/app.js` 通过。
- 命名检查：新增与修改的主动防御代码中未包含参考产品名称、驱动名、设备名或厂商字符串。

## 6. 已知边界

- 策略快照回退只恢复审计快照基线，不自动回滚磁盘上的规则文件或配置，避免在用户不知情时改变防护策略。
- 驱动护照依赖可选的文件身份与信任评估器；在无权限/无驱动环境下降级为 `os.stat` 或 `audit` 结论。
- HVM 用户态只读采样在无权限读取目标进程时自动跳过，仅依据内核线索、模块区间与磁盘视图给出 `inconclusive`，
  不会因证据不足而错误降级明确的高置信隐藏 PE。
- 事件预算仅聚合观测与证据，不删除原始审计日志；自适应阈值保持原有默认（watch 36 / contain 80 / lockdown 95）。
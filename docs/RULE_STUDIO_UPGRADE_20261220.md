# 原创行为规则工作台升级：性能、修订回滚、导入预检与冲突体检（2026-12-20）

## 1. 本轮目标与边界

在既有的原创 `BehaviorRuleStudio`（模板化条件树、布尔匹配、作用域信任、动作裁决、回放模拟、静态体检、AI 配置助手）基础上，本轮聚焦三件事：

1. **优化热路径**：事件求值不再逐条扫描全部规则，体检与状态轮询不再重复做全量体检；
2. **提升工作台可运维性**：增加修订历史、单步回滚、导入隔离预检、最近真实事件回放；
3. **提升规则质量**：增强静态体检，新增同条件动作冲突与必然矛盾条件检测，并支持哈希字段条件/信任。

创新与合规边界保持不变：

- 只对第三方主机防护产品的二进制与本地数据做**离线只读静态观察**，吸收通用设计思路后全部改写为 DreamAV 自有数据模型与实现；
- 不复制第三方代码、驱动、设备名、规则文本、私有表名或厂商常量；
- 产品代码与 WebUI 文案不出现参考产品名称；
- 规则命中仍只产生 `rule_match` 审计事件，不绕过 Guard 既有事件预算、自适应账本、可逆处置台账与审计链；
- 工作台默认零规则，不自动导入任何第三方规则。

## 2. 第三方静态观察与原创映射

本轮再次只读检查了本机已安装主机防护产品的规则/日志目录与二进制字符串（不运行、不修改、不复制），可归纳出以下通用设计模式：

| 观察到的通用模式 | 本轮 DreamAV 原创落地 |
|---|---|
| 规则记录通常同时保存主体/父进程/命令行/策略动作/时间戳等规范化字段，并区分手工规则与自动生成规则 | 已有规则字段保持规范化与 `source` 标记；新增每次变更的持久化修订历史，记录动作、字段差异、来源、时间与前后快照 |
| 白名单按路径、哈希等不同维度拆分，信任区域独立于单条规则管理 | 在原有每规则作用域信任基础上，新增 `process.sha256` / `file.sha256` 字段别名，使哈希可直接用于条件与作用域信任；不复制其表结构 |
| 临时封禁/临时信任带有 TTL 与备注 | 保留并继续使用规则级 TTL 信任与学习型信任；体检缓存会感知最近一次信任到期时间并自动刷新 |
| 事件日志表常按对象、时间、关联 ID 建索引以支持快速回放/审计 | 修订历史按递增修订号与规则 ID 组织；规则求值侧建立事件类型预筛索引与按类型候选缓存 |
| 维护建议/任务列表通常具有优先级、状态与时间索引，便于工作台分诊 | 体检结果继续保留级别/规则/建议字段，新增确定性冲突与矛盾代码；状态接口输出性能与历史计数供 UI 展示 |

## 3. 性能优化

核心文件：`dreamav/guard/rule_studio.py`。

### 3.1 事件求值热路径

- **启用规则编译列表**：`_rebuild_compiled()` 在规则增删改/启停/导入时一次性构建 `_active_entries`，只包含已启用且表达式/信任可编译的规则；事件求值不再遍历停用规则或失效规则。
- **事件类型预筛索引**：`_required_kind_set()` 仅从根条件或顶层 `all` 链中提取正向 `eq` / `eq_cs` / `in` 事件类型约束作为必要条件；`any` 或 `not` 内的类型约束不会被误当必要条件。求值时按 `event.kind` 过滤候选规则并按类型缓存（最多缓存 32 种事件类型），缓存随规则变更自动失效。
- **语义保护**：若自定义事件直接携带点号键 `event.kind`，跳过预筛直接遍历启用规则，确保与既有字段解析语义一致；候选规则保持原始规则顺序，`trust_overrides` 顺序、匹配排序与动作合并结果不变。
- **事件内字段解析缓存**：同一次事件求值中，条件、信任匹配、对象/目标提取共享字段解析结果（`field_cache`），同一字段只解析一次。
- **决策缓存过期清理节流**：`evaluate_event()` 不再每条事件都全量扫描决策缓存，改为最多每 10 秒清理一次；命中的单条缓存过期仍在 `_cached_decision()` 中即时判定并移除，`status()` / `simulate()` / `remember_choice()` 会强制清理，行为语义不变。

### 3.2 体检与状态轮询

- `lint()` 增加结果缓存：以内部 `_state_version`（规则/信任/导入/回滚变更时递增）和“最近一条未来过期信任的到期时间”作为失效条件；规则变更、信任变更或跨过信任到期时刻时自动重新体检。
- `status()` 中的体检计数改用 `lint()` 缓存结果，避免高频状态轮询重复 O(n²) 遮蔽检测；`status()["performance"]` 新增：
  - `compiled_rules`、`enabled_rules`、`cached_kinds`
  - `candidate_skips`（累计被事件类型预筛跳过的规则求值次数）
  - `lint_cache_hits`、`lint_computes`

### 3.3 本机微基准

合成场景：400 条均带 `event.kind` 约束的自定义规则（4 种事件类型各 100 条），连续求值 2,000 个文件事件（`mutate=False`）：

- 2,000 次求值耗时 **0.687 s**（约 **2,911 次事件/秒**）；
- 累计 `candidate_skips = 600,000`（平均每次事件跳过 300 条不相关类型规则）；
- 体检缓存命中后连续 100 次 `status()` 耗时 **0.30 s**。

说明：以上为本机 Python 环境的微基准，用于验证优化方向，不代表所有规则形态的绝对性能。

## 4. 工作台能力提升

### 4.1 修订历史与单步回滚

- 新增持久化修订历史（默认最多保留 200 条）：
  - 覆盖新增、更新、删除、启停、信任项添加/移除（含学习型信任）、导入新增/更新/副本、回滚；
  - 每条记录包含 `rev`、`ts`、`action`、`rule_id`、`rule_name`、`source`、`summary`、`changed_fields`、`before`、`after`；
  - 与规则、决策缓存一起写入 `data/guard/rule_studio.json`（新增 `history` 与 `history_rev` 字段，兼容旧文件）。
- 新增方法：
  - `history(limit=50, include_snapshots=False)`：默认返回最新在前的摘要与变更字段，按需返回前后快照；
  - `rollback_revision(rev)`：将对应规则恢复到该修订发生前的单规则状态。恢复已有规则时保留当前命中统计并递增版本；恢复被删除规则时重新加入规则列表；撤回新增修订时移除规则；每次回滚写入一条新的 `rollback` 修订，可继续回滚回滚本身。
- 回滚后的策略内容与 `policy_hash()` 回到目标状态；Guard 侧调用 `_rule_studio_changed()` 同步统一策略快照。

### 4.2 导入隔离预检

- 新增 `preview_import(payload, mode)`：在内存中的隔离副本上执行与真实导入相同的规范化与合并逻辑，返回：
  - 常规导入摘要（`added` / `updated` / `duplicated` / `skipped` / `errors`）；
  - `changes` 变更清单（动作、规则 ID/名称、变更字段、动作集）；
  - 预检 `lint` 计数与最多 30 条发现；
  - 导入前后的完整 `policy_hash_before` / `policy_hash_after` 与 `policy_changed`。
- 预检不修改现有规则、决策缓存、修订历史、磁盘文件或策略快照；可先预检再执行真实导入。

### 4.3 静态体检增强

保留既有 `broad_wildcard`、`danger_without_trust`、`shadowed_rule`、`duplicate_rule`、`complex_regex`、`expired_trust` 等检查，新增：

| 代码 | 级别 | 触发条件 |
|---|---|---|
| `conflicting_rule` | warning（双方启用） | 两条规则条件表达式相同但动作集合不同；同时命中时动作会合并并取更强处置，提示用户合并或调整作用域 |
| `contradictory_condition` | warning | 顶层 `all` 中同一字段的约束必然不可同时满足：`exists` 与 `not_exists` 并存、多个 `eq`/`in` 取值交集为空、允许取值全被 `neq`/`not_in` 排除、数值上下界矛盾、`between` 下界大于上界，或事件类型约束交集为空 |

矛盾检测仅覆盖确定不可满足的组合，不对跨字段/复杂布尔关系做不可靠推断。

### 4.4 最近事件回放

- Guard 新增 `rule_studio_simulate_recent(limit=100)`：读取最近审计事件，排除 `rule_match`、`adaptive`、`system`、`prompt` 元事件后，用 `simulate()` 按当前规则只读回放，返回命中事件数、规则命中排行、动作计数与逐事件详情，**不修改**命中统计与决策缓存。
- 回放上限与 `MAX_SIMULATE_EVENTS`（500）一致，默认回放最近 100 条真实行为事件。

### 4.5 哈希字段支持

- 字段别名新增：
  - `process.sha256` → `sha256` / `process_sha256` / `file_sha256`（并支持嵌套路径回退）；
  - `file.sha256` → `sha256` / `file_sha256` / `target_sha256`。
- 可直接用于规则条件、`simulate` 回放、`explain_event` 解释与每规则作用域信任。

## 5. Guard、API 与 WebUI 集成

### 5.1 Guard 接口（`dreamav/guard/core.py`）

新增：

- `rule_studio_preview_import(payload, mode="keep_trust")`
- `rule_studio_history(limit=30)`
- `rule_studio_rollback(rev)`
- `rule_studio_simulate_recent(limit=100)`

`status()["rule_studio"]` 新增 `history_entries`、`revision`、`performance`。

### 5.2 Web API（`dreamav/gui_web/api.py`、`server.py`）

- 只读（加入 `_ALLOWED`）：`guard_rule_studio_preview_import`、`guard_rule_studio_history`、`guard_rule_studio_simulate_recent`；
- 写/访问保护（加入 `_ALLOWED`、`_GUARD_WRITES`、`_ACCESS_PROTECTED`）：`guard_rule_studio_rollback`；
- `guard_rule_studio_preview_import` 与导入接口一致，支持 JSON 字符串或对象入参，解析失败返回错误而不抛异常。

### 5.3 WebUI（`webui/index.html`、`webui/app.js`）

「原创行为规则工作台」卡片 `#rule-studio-card` 增强：

- 新增「执行性能 / 修订历史」行（已编译/启用数、预筛跳过、类型缓存、体检缓存命中、修订号与历史条数）；
- 新增「回放最近事件」按钮与 `#rs-replay-result` 回放结果区；
- 新增「导入预检」按钮与 `#rs-import-preview` 提示行，展示未写入的变更、体检计数与策略摘要变化；
- 新增「修订历史与回滚」列表 `#rs-history-list`，显示最近 10 条修订与「恢复到此修订前」按钮，回滚前二次确认；
- 所有动态文本均经 `escapeHtml` 转义；`loadRuleStudio()` 并行加载状态、规则列表与历史摘要。

## 6. 测试与验证

- `tests/test_rule_studio.py`：**13 passed**（原 8 项 + 新增 5 项）：
  - 事件类型预筛、any/not 语义保护、停用规则不编译入活跃集、哈希字段解析、lint 缓存命中与规则变更/信任到期失效；
  - 同条件动作冲突、kind 矛盾、数值区间矛盾、排除矛盾及可满足边界；
  - 修订历史、回滚删除/启停/更新/新增、回滚回滚、磁盘重载与继续回滚；
  - 导入预检不改规则/文件/历史/策略摘要、变更清单与 lint、真实导入后策略摘要与预检一致；
  - Guard 最近事件回放只读性、Guard/API 新接口与 `server.py` 白名单。
- 相关回归（全部 `tests/test_guard*.py` + 规则工作台 + 访问控制 + UI 隔离安全）：**587 passed**。
- `node --check dreamav/gui_web/webui/app.js`：通过。
- 原有规则工作台、AI 配置助手、Guard 增强、访问控制与 UI 安全测试均未回退。

## 7. 主要改动文件

- `dreamav/guard/rule_studio.py`
- `dreamav/guard/core.py`
- `dreamav/gui_web/api.py`
- `dreamav/gui_web/server.py`
- `dreamav/gui_web/webui/index.html`
- `dreamav/gui_web/webui/app.js`
- `tests/test_rule_studio.py`
- `docs/RULE_STUDIO_UPGRADE_20261220.md`

## 8. 第二轮深度加固：稳定性修复与缓存优化（2026-12-20 续）

在完成工作台升级后，对求值、决策缓存、信任生命周期、导入/回滚、策略摘要、缓存一致性与边界输入做了逐行审查，修复了以下实际缺陷并继续优化性能。

### 8.1 关键逻辑缺陷修复

| 问题 | 影响 | 修复 |
|---|---|---|
| 决策缓存保存为数组，加载逻辑却只接受对象 | 重载后人工 allow/deny 缓存全部丢失，与“持久化”目标不符 | 加载同时支持数组（当前格式）与对象（旧格式），过滤不存在的规则 ID 与非有限过期时间，兼容清理字段 |
| 人工裁决缓存未绑定规则版本 | 更新/导入覆盖/回滚规则后，旧 `allow` 缓存仍可跳过新规则，存在绕过风险 | 决策写入 `rule_version`，`_cached_decision()` 与清理逻辑校验当前规则版本，版本不一致立即失效并移除 |
| 回放/解释清理决策缓存 | `simulate()`、`explain_event()` 虽不改统计，却会删除过期决策 | 清理动作只在 `mutate=True` 时执行；过期/版本失效项在只读路径仅被忽略，不删除 |
| `cached_allow` 未累计命中计数 | `counts.cache_hits` 漏计放行覆盖 | 将缓存命中计数移出 `if matches` 分支，放行覆盖同样计数 |
| 策略摘要包含信任项运行态字段 | 信任命中更新 `hits/last_used` 会让 `policy_hash()` 漂移，回滚/预检比较可能失真 | 策略摘要仅纳入信任语义字段；纳入 `severity/record_event/notify_when_blocked` 等处置/审计语义字段，并以状态版本缓存摘要 |
| 同签名过期信任无法重新学习 | `remember_trust` 与 `remember_choice(add_trust=True)` 返回旧过期项，学习例外看似成功但实际无效 | 命中同签名项时刷新有效期（有限 TTL 取较晚，0 永久优先）；重复信任项规范化/合并时同样合并有效期并保留统计 |
| 非法 `expires_at` 静默变成永久信任 | 配置错误可能把限时信任变成永久 | 非数字、NaN、Inf 明确拒绝；`hits/last_used` 做安全钳制 |
| 无进程/目标标识时仍写入学习信任 | 生成匹配空路径/空目标的信任条件，可能错误覆盖同类事件 | `remember_choice(add_trust=True)` 检测空标识并返回 `trust_warning`，不写入信任项 |
| 导入副本继承统计 | 复制规则后命中数/版本被带入副本 | `duplicate` 重置 `hits/last_hit/version/created/updated` 与信任项 `hits/last_used` |
| 损坏的历史快照被当作 `None` | 非对象 `before` 加载后变成 `None`，回滚可能误判为“规则之前不存在”并删除当前规则 | 加载时跳过 `before/after` 类型损坏的条目，回滚返回不存在错误 |
| 表达式/信任输入资源无上限 | 超大条件树或海量信任项可造成编译与内存压力 | 新增 `MAX_EXPR_NODES=512`、`MAX_TRUST_INPUT=1000`；`between` 等原有校验保留 |

其他边界修复：`simulate(dict)` 返回“events 必须是事件数组”；`remember_choice/remember_trust` 校验事件对象；TTL 为 NaN/Inf 返回明确错误；`export_rules` 接受单个规则 ID 字符串；`merge_trust` 对非数组 `trust` 输入给出跳过错误而不是按字符拆解。

### 8.2 缓存一致性与性能优化

- **表达式编译缓存**：按“规则 ID + 规范化表达式 JSON 签名”缓存 `ExprNode`、特异度与事件类型作用域；规则表达式变更时签名不匹配自动重编译，删除规则时清理缓存。信任条件每次重建并绑定**当前**规则信任条目对象，避免复用缓存时命中统计写入旧条目。
- **候选类型缓存 LRU**：事件类型缓存命中后移到末尾，新增类型超过 32 种时只淘汰最久未用的一项，不再清空全部缓存导致抖动。
- **特异度预计算**：`_specificity()` 直接读取 `CompiledRule.specificity`，匹配排序不再重复遍历条件与正则判断。
- **体检缓存计数直读**：`status()` 命中体检缓存时只取 `counts`，不再深拷贝完整 findings；`lint()` 仍返回深拷贝避免外部修改污染缓存。
- **策略摘要缓存**：`policy_hash()` 按状态版本与 `enabled_only` 维度缓存，状态轮询不再重复序列化全部规则。
- **导入按需重建**：无实际新增/更新/副本时不重建编译缓存、不写文件。

### 8.3 本轮基准（同一合成场景，本机 Python 环境）

400 条带 `event.kind` 与进程名通配条件的规则：

- 逐条批量新增 400 条（含每次重建编译层）：**2.184s → 0.457s**；
- 回放 2,000 个事件（`mutate=False`，全部命中）：**1.543s → 0.787s**（约 **2,541 次事件/秒**）；
- 体检缓存预热后连续 100 次 `status()`：**0.376s → 0.012s**；
- 400 条规则下更新单条规则并重建：约 **0.0026s**。

### 8.4 补充测试与回归

- `tests/test_rule_studio.py`：**20 passed**（新增 7 项）：
  - 决策缓存持久化、规则版本失效与 `cached_allow` 计数；
  - 学习信任过期刷新、永久优先、重复签名合并、非法过期时间拒绝；
  - 策略摘要不随信任命中漂移、随审计/通知行为字段变化、重建后信任统计不写入旧条目；
  - `simulate/explain` 不删除过期决策、`simulate(dict)` 错误与单 ID 导出；
  - 导入副本统计清零、`merge_trust` 刷新同签名有效期；
  - 条件树节点上限、损坏历史快照跳过、学习信任空标识与非法输入边界；
  - 候选类型 LRU 有界淘汰及表达式缓存随条件变更失效。
- 全部 `test_guard*.py` + 规则工作台 + 访问控制 + UI 隔离安全回归：**594 passed**（99.85s）。
- `node --check dreamav/gui_web/webui/app.js`、`py_compile` 均通过。

## 9. 新功能：原创场景规则包与规则自测回归（2026-12-20 第三轮）

### 9.1 内置原创场景规则包

- 新增 3 个 DreamAV 原创规则包（共 10 条规则，**全部默认不安装**，不包含、不导入任何第三方规则内容或厂商标识）：
  - `pack_script_behavior`《脚本与命令行行为》：PowerShell 编码参数、PowerShell DownloadString、MSHTA 远程 HTA、WScript 临时目录脚本；
  - `pack_persistence_files`《持久化与文件投放》：Run 启动项写入、临时目录可执行文件投放、启动文件夹文件投放、临时目录驱动文件加载；
  - `pack_network_memory`《网络与内存审计》：脚本解释器访问常见可疑端口、可执行内存改写判定。
- 每条内置规则都自带至少 1 个应命中与 1 个不应命中的自测事件样例（共 20 个用例），安装后可直接一键回归。
- 新增 `BehaviorRuleStudio.rule_packs()` 与 `install_pack(pack_id, overwrite=False)`：返回每包安装状态与规则摘要；默认跳过已存在规则 ID，`overwrite=True` 以 `merge_trust` 模式覆盖规则定义，同时保留已有信任项与命中统计；安装动作通过 `import_rules` 写入修订历史与磁盘。

### 9.2 规则自测用例与一键回归

- 规则规范化字段新增 `tests`（单条规则最多 20 个用例，单事件 ≤ 8192 字节，用例 ID 仅允许字母/数字/`_ . : -` 且不可重复；`expect_match` 支持布尔与 `"true"/"false"` 等写法）；`tests` 随规则导出、导入、修订历史与回滚，但**不纳入 `policy_hash()`**，不会因补充自测用例改变策略摘要。
- 新增 `set_rule_tests(rule_id, tests)`：整体替换并规范化自测用例，记录可回滚修订；用例内容未变化时返回 `unchanged=True` 且不产生修订。
- 新增只读 `run_rule_tests(rule_id=None)`：仅验证规则表达式是否按预期命中（忽略信任项与人工决策缓存），不改变命中统计、决策缓存、策略摘要或审计计数；返回 `all_passed/total/passed/failed/rule_results` 及每个失败用例的期望/实际结果；单次运行总用例上限 `MAX_TEST_RUN_CASES=2000`，超限时提示指定单条规则。规则表达式编译失败时在失败明细中返回明确错误。
- 体检新增 `untested_rule`（info）：带阻断/结束/挂起动作但未配置自测用例的规则会得到补充用例提示；`status()` 新增 `test_cases` 与 `rules_with_tests`。

### 9.3 Guard / API / WebUI 集成

- Guard：新增 `rule_studio_rule_packs()`、`rule_studio_install_pack()`、`rule_studio_set_rule_tests()`、`rule_studio_run_tests()`；安装/修改用例后同步策略快照。
- Web API：新增 `guard_rule_studio_packs`、`guard_rule_studio_install_pack`、`guard_rule_studio_set_tests`、`guard_rule_studio_run_tests`；写入接口 `install_pack/set_tests` 加入 `_GUARD_WRITES` 与 `_ACCESS_PROTECTED`，四个接口均加入 `_ALLOWED`。
- WebUI 规则工作台新增「原创场景规则包」列表（展示规则徽标、安装进度、安装缺失规则/覆盖重装）、每条规则的「运行自测」按钮、顶部「运行规则自测」按钮与结果区（通过/失败统计与失败用例明细），规则列表显示自测数量。

### 9.4 测试

- `tests/test_rule_studio.py`：**24 passed**（新增 4 项）：内置规则包默认不安装/安装/重复安装跳过/覆盖重装保留信任与命中统计/20 个内置用例全部通过且只读；自测用例校验边界、策略摘要与版本隔离、历史回滚、导入保留/替换、`untested_rule` 体检提示；失败明细与只读验证；Guard/Web API/白名单集成与 Guard 未启动错误路径。
- 全部 `test_guard*.py` + 规则工作台 + 访问控制 + UI 隔离安全回归：**598 passed**（81.62s）。
- `node --check dreamav/gui_web/webui/app.js`、`py_compile` 均通过。
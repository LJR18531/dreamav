# 原创行为规则工作台 · 模板化条件树、作用域信任与回放审计（2026-12-19）

## 1. 目标与创新边界

本次对第三方主机防护产品的规则模型做了**离线只读静态研究**，只吸收通用设计思想，并全部改写为 DreamAV 自己的数据模型与实现：

- 没有复制任何第三方代码、驱动、设备名、规则表达式、模板文本或厂商常量；
- 产品代码与新增 UI 文案使用中性术语，不出现参考产品名称；
- 工作台默认**零规则**，不自动导入第三方规则；规则由用户通过 API 或 WebUI 主动添加/导入；
- 规则命中只产生 `rule_match` **建议事件**，不绕过 Guard 既有的自适应账本、可逆处置台账、事件预算与审计链。

在通用思路之上，本轮加入了 DreamAV 原创能力：**静态规则体检 lint**（上线前发现过宽规则、危险动作无信任、规则遮蔽、重复规则、复杂正则、过期信任）、**事件回放模拟 simulate**（不改真实命中统计）、**逐条件解释 explain**（可视化布尔条件树每个字段的实际取值与通过情况）、**学习型信任与人工裁决缓存**（带 TTL，支持把一次裁决升级为可过期的学习例外）、**策略哈希纳入统一策略快照**。

## 2. 数据模型

核心模块：`dreamav/guard/rule_studio.py`，持久化默认路径 `data/guard/rule_studio.json`。

### 2.1 规则结构

```json
{
  "schema": "dreamav.rule_studio/v1",
  "rules": [
    {
      "id": "rs_cmd",
      "name": "编码命令观察",
      "template": "command_behavior",
      "params": {"process": "*powershell.exe", "command": "*-enc*"},
      "expression": {"all": [
        {"field": "process.path", "op": "wildcard", "value": "*powershell.exe"},
        {"field": "process.cmdline", "op": "wildcard", "value": "*-enc*"}
      ]},
      "actions": ["observe", "notify"],
      "severity": "medium",
      "trust": [
        {"id": "tr_xxx", "field": "process.path", "op": "eq", "value": "C:\\Windows\\System32\\powershell.exe",
         "source": "manual", "expires_at": 0}
      ],
      "trust_break": true,
      "enabled": true,
      "priority": 100,
      "folder": "默认",
      "description": "",
      "version": 1,
      "created": 0,
      "updated": 0,
      "hits": 0,
      "last_hit": 0
    }
  ]
}
```

- **模板**：`custom`（自由布尔表达式）、`command_behavior`（命令行行为）、`registry_write`（注册表写入）、`file_drop`（文件落盘）、`network_egress`（网络外联）、`driver_load`（驱动加载）、`memory_event`（内存事件）。模板只负责生成条件树，落库后仍是统一的 `expression`。
- **布尔条件树**：节点支持 `all` / `any` / `not`；叶条件为 `{field, op, value}`。
- **字段别名**：`event.kind` / `event.action` / `event.score` / `event.severity`，以及 `process.path`、`process.name`、`process.pid`、`process.cmdline`、`file.path`、`file.name`、`file.ext`、`registry.path`、`registry.key`、`registry.value`、`network.host`、`network.port`、`network.protocol`、`target.path`、`driver.path`、`driver.signer`、`memory.*` 等；支持直接写事件原始字段。
- **操作符**：`eq` / `neq` / `eq_cs` / `neq_cs`、`contains` / `not_contains` / `contains_cs` / `not_contains_cs`、`wildcard` / `not_wildcard` / `wildcard_cs` / `not_wildcard_cs`、`regex` / `not_regex` / `regex_cs` / `not_regex_cs`、`in` / `not_in`、`gt` / `gte` / `lt` / `lte` / `between`、`ip_in` / `not_ip_in`（支持单 IP、CIDR、区间）、`bit_has` / `not_bit_has`。非法正则或类型不匹配按“条件不通过”安全处理，不抛异常。

### 2.2 动作与裁决

支持动作：`observe`、`notify`、`ask`、`suspend`、`terminate`、`deny`。

- 动作按固定安全顺序规范化：`observe → notify → ask → suspend → terminate → deny`；`deny` 优先成为最终动作。
- 危害等级映射：`info` / `low` / `medium` / `high` / `critical`，综合评分取最高规则严重度、命中规则加权平均分与动作升级。最终裁决：`deny/terminate` → `malicious`；`suspend` → `suspicious`；`ask` → `suspicious`；`observe/notify` → `suspicious` 或 `info`（低分时）。

### 2.3 作用域信任例外

- 每条规则拥有独立 `trust` 列表，支持字段、操作符、值、来源（`manual` / `learned` / `imported`）、TTL 到期时间、命中次数与备注。
- 默认 `trust_break=true`：命中信任时完全跳过该规则，并记录 `trust_overrides`。
- `trust_break=false`：弱信任，规则仍记命中，但动作收敛为仅 `observe` / `notify`，不会执行阻断类动作。
- 过期信任项自动清理，不再生效；`remember_trust` 可从事件自动提取进程/目标生成学习型例外；`remember_choice(add_trust=true)` 可把一次人工 allow 裁决升级为学习型信任。

### 2.4 人工裁决缓存

- `remember_choice(rule_id, event, allow|deny, ttl_s)` 为同一 `(rule, 对象, 目标)` 写入带 TTL 的裁决：
  - `allow`：缓存有效期内跳过该规则（对应用户选择“允许并记住”）；
  - `deny`：缓存有效期内命中该规则时把最终动作提升为 `deny`（对应用户选择“阻断并记住”）。
- 缓存受规则删除/清空、TTL、对象键变化约束；`clear_decisions` 可一键清空。

### 2.5 导入 / 导出

- 导出格式：`{"schema": "dreamav.rule_studio/v1", "exported_at": ..., "rules": [...]}`，可按规则 ID 过滤。
- 导入模式：
  - `keep_trust`：同 ID 规则更新模板/参数/动作/严重度，但保留原有信任列表；
  - `merge_trust`：更新并合并导入信任项（按签名去重）；
  - `overwrite`：完全覆盖同 ID 规则并递增版本；
  - `duplicate`：导入为新规则（ID 冲突时重新生成，名称加副本后缀），不修改原规则。
- 无效规则跳过并返回 `skipped` 与错误明细，不阻断其他规则；导入列表长度、单规则条件数、规则总数均有上限保护；导入后持久化并重建编译缓存。

### 2.6 静态体检 lint

`lint()` 返回 `ok`、`counts` 与 `findings`（含规则 ID、级别、代码、说明）。覆盖：

| 代码 | 级别 | 触发条件 |
|---|---|---|
| `broad_wildcard` | warning | 条件值为全量通配 `*` / `**` / `*\*` |
| `danger_without_trust` | warning | `deny/terminate/suspend` 动作但无信任例外 |
| `shadowed_rule` | warning | 同文件夹中已有一条更宽泛的单条件全通配规则排在前面，导致当前规则不可能独立命中 |
| `duplicate_rule` | warning | 表达式与动作相同的重复规则 |
| `complex_regex` | info | 疑似回溯风险的正则（嵌套量词、`.*.*`、`(?R)` / `(?1)`） |
| `expired_trust` | info | 信任项已过期 |
| `disabled_rule` / `empty_rule` | info | 规则未启用或缺少有效条件 |

非法规则/加载失败计为 `error`，并使 `lint.ok=false`。

### 2.7 回放模拟与解释

- `simulate(events, max_events=200)`：在锁内按真实评估逻辑回放事件列表，输出 `events`、`matched_events`、`unmatched_events`、`rule_hits`、`action_counts`、`verdict_counts`、逐事件详情；**不修改**规则命中计数、决策缓存和信任计数。
- `explain_event(event)`：输出每条规则的启用状态、匹配结果、状态（`matched` / `not_matched` / `trusted_override` / `cached_allow` / `cached_deny` / `disabled`）、信任匹配与条件树逐节点轨迹（字段、操作符、期望值、实际值、是否通过），同样不产生副作用。

### 2.8 策略快照与统一哈希

`policy_hash()` 将规则 ID、启用状态、条件表达式、动作、信任、`trust_break`、优先级按规则 ID 排序后计算 SHA-256；该哈希通过 Guard 的 `policy_snapshot` 扩展字段 `rule_studio_hash` 纳入统一策略快照，规则变更会体现为策略差异。

## 3. Guard、API 与 WebUI 集成

### 3.1 Guard（`dreamav/guard/core.py`）

- 初始化 `BehaviorRuleStudio(data_dir / "guard" / "rule_studio.json")`。
- `_emit()` 中新增 `_observe_rule_studio_event()`：对 `kind not in ("adaptive", "system", "prompt", "rule_match")` 且非规则工作台自产的事件，先评估规则；命中则按 `record_event=true` 先写一条 `rule_match` 审计事件（含 `rule_ids`、`rule_names`、`final_action`、`verdict`、`severity`、`score`、`actions`、`matches`），随后仍写入原始触发事件，保证**原始事件始终为最后一条**。
- 规则命中不递归：`rule_match` 事件被显式排除，避免规则自触发循环。
- `status()` 顶层新增 `rule_studio` 摘要；`modules.rule_studio=true`；`counts.rule_matches` 累计规则命中事件数；watchdog 每 60 秒策略刷新时顺带落盘未保存规则。
- 新增 Guard 接口：`rule_studio_status`、`rule_studio_list`、`rule_studio_add_rule`、`rule_studio_update_rule`、`rule_studio_delete_rule`、`rule_studio_set_enabled`、`rule_studio_import`、`rule_studio_export`、`rule_studio_lint`、`rule_studio_simulate`、`rule_studio_explain`、`rule_studio_remember_choice`、`rule_studio_remember_trust`、`rule_studio_remove_trust`、`rule_studio_clear_decisions`。

### 3.2 Web API（`dreamav/gui_web/api.py`、`server.py`）

新增 API（均已加入 `_ALLOWED`，写接口加入 `_GUARD_WRITES` 与 `_ACCESS_PROTECTED`）：

- 只读：`guard_rule_studio_status`、`guard_rule_studio_list`、`guard_rule_studio_export`、`guard_rule_studio_lint`、`guard_rule_studio_simulate`、`guard_rule_studio_explain`；
- 写/受访问保护：`guard_rule_studio_add`、`guard_rule_studio_update`、`guard_rule_studio_delete`、`guard_rule_studio_toggle`、`guard_rule_studio_import`、`guard_rule_studio_remember_choice`、`guard_rule_studio_remember_trust`、`guard_rule_studio_remove_trust`、`guard_rule_studio_clear_decisions`。

### 3.3 WebUI（`webui/index.html`、`webui/app.js`）

新增「原创行为规则工作台」卡片 `#rule-studio-card`：展示规则数/启用数/模板数、信任项、决策缓存、策略哈希与体检计数；规则列表支持启停/删除；提供体检、导出、按模式导入（`keep_trust` / `merge_trust` / `overwrite` / `duplicate`）、清空裁决缓存；`loadGuard()` 自动刷新，所有新增控件已完成事件绑定。

## 4. 测试与验收

- 新增 `tests/test_rule_studio.py`：**8 passed**
  - 模板生成与字段别名、布尔组合与全部操作符（含非法类型安全失败）；
  - 动作优先级与裁决、作用域信任/弱信任/过期信任；
  - 决策缓存 allow/deny 与 TTL 过期、学习型信任持久化与删除；
  - 四种导入模式、导出过滤、无效规则跳过、非法模式拒绝；
  - lint 全部告警类型、simulate 统计与不修改真实计数、explain 轨迹与无副作用；
  - Guard `_emit` 集成（`rule_match` 先入审计、原始事件最后一条、无递归、计数正确）、Guard 接口、Web API、白名单/写保护/访问保护校验。
- 相关回归：`test_rule_studio` + `test_guard_enhancements` + `test_access_control` + `test_guard*`（10 个文件）→ **337 passed**（53.87s）。
- 前端：`node --check dreamav/gui_web/webui/app.js` 通过。
- 全量回归：`pytest -q` → **1827 passed, 4 skipped, 5 failed**（355.65s）。5 个失败均为与规则工作台无关的旧扫描模型用例（`test_engine.py::test_scan_real_pe`、`test_cache_by_sha`，`test_engine_content_sniff.py` 的 tree/cnn 两个内容嗅探用例，`test_stack_fusion.py::test_engine_falls_back_when_stack_model_missing`），单独复跑同样失败，涉及 tree/cnn/stack 模型加载与缓存断言。全部 Guard、访问控制、规则工作台用例通过。
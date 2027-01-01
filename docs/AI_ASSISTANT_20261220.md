# DreamAV AI 配置助手（2026-12-20）

## 1. 功能概览

DreamAV 新增一个可接入外部大模型的 **AI 配置助手**，用自然语言即可配置行为规则与已开放的主动防御设置，也可对当前规则/状态提问。核心模块为 `dreamav/guard/ai_assistant.py`，已接入 Guard、Web API 与 WebUI，配置与管理界面位于主动防御页的「AI 配置助手」卡片 `#ai-assistant-card`。

支持两类使用方式：

1. **接入 AI**：配置任意 OpenAI 兼容的 `/chat/completions` 服务（OpenAI、DeepSeek、Ollama、本地推理服务或自建代理），保存/测试连接后即可对话；
2. **配置规则与设置**：AI 用自然语言生成受限操作计划，经本地规则工作台副本逐个校验、静态体检后，由用户查看预览并点击「应用计划」写入配置。

> 设计原则：AI 只能生成**待确认计划**，不能直接改系统状态；不绕过规则工作台、Guard 策略快照、审计事件与既有处置/可逆台账。

## 2. 接入配置

### 2.1 配置字段

| 字段 | 说明 | 默认值 / 约束 |
|---|---|---|
| `enabled` | 是否启用 AI 助手 | `false`；启用时必须填写 `base_url` 与 `model` |
| `provider` | 服务预设标识（仅用于 UI 预填，不限制实际地址） | `openai_compatible` |
| `base_url` | API 根地址，如 `https://api.openai.com/v1`；本地服务可只写 `http://127.0.0.1:11434`（自动补 `/v1`） | `https://api.openai.com/v1`；仅允许 `http/https`，禁止内嵌账号密码、查询参数、片段 |
| `api_key` | 访问密钥；仅保存在本机配置文件，接口状态永不回显明文 | 空；可留空用于本地服务 |
| `model` | 模型名称 | `gpt-4o-mini` |
| `temperature` | 采样温度 | `0.2`，范围 `0.0 ~ 2.0` |
| `max_tokens` | 单次最大输出 token | `800`，范围 `64 ~ 4096` |
| `timeout_s` | HTTP 超时（秒） | `45.0`，范围 `5 ~ 180` |
| `allow_apply` | 是否允许应用 AI 计划；`false` 时 AI 只能生成待确认/已校验计划但不能应用 | `true` |
| `system_prompt` | 用户附加系统提示（最多 2000 字） | 空 |

内置预设（仅用于前端自动填充）：OpenAI 兼容、DeepSeek、Ollama 本地、自定义兼容接口。接口地址会自动归一化：

- 填 `http://127.0.0.1:11434` → 对话 `http://127.0.0.1:11434/v1/chat/completions`，模型列表 `http://127.0.0.1:11434/v1/models`；
- 填 `https://host/v1` → `https://host/v1/chat/completions` 与 `/v1/models`；
- 填完整 `.../chat/completions` → 直接使用，模型列表去掉后缀 + `/models`。

### 2.2 密钥与隐私

- 配置保存在 `data/guard/ai_config.json`（POSIX 下以 `0600` 权限原子写入）；
- `status` / 配置返回值只包含 `api_key_set` 与脱敏提示（如同 `••••1234`），**不包含 `api_key` 字段**；错误信息、最近测试错误与统计字段会替换密钥明文和 `Bearer` 令牌；
- 请求失败或返回非 JSON 时不会把原始请求头写入日志/事件；
- 普通对话不会产生 Guard 审计事件；只有真正应用计划时才写入 `system:ai_plan_applied` / `system:ai_settings_applied` 审计；
- AI 不能通过动作修改自身接口地址、密钥或模型配置，避免提示注入把后续上下文转发到其它端点；
- 测试连接与对话仅向用户配置的端点发送请求；本机回环地址（`127.0.0.1` / `localhost` / `::1`）会绕过系统代理，避免本地 Ollama 等服务被代理拦截。

### 2.3 连接测试

`test_connection` 先请求 `GET {root}/models`：

- 成功：返回模型数量与前 15 个模型名；
- `400 / 404 / 405`（部分兼容服务未实现 `/models`）：自动回退到一次最小 `POST /chat/completions`（`"ping"`，`max_tokens=8`）；
- `401 / 403` 等鉴权/限流/服务端错误：直接返回可读错误，**不回退**。

支持用未保存的表单参数临时测试（`guard_ai_test(patch)`），测试不会改动已保存配置。

## 3. AI 对话与待确认计划

### 3.1 请求与输出协议

对话请求携带：

- `system` 提示词：角色、JSON 输出格式、安全约束、用户附加提示；
- 当前上下文（JSON）：历史会话消息、模板目录及参数 schema、字段列表、合法操作符/规则动作/严重度、现有规则摘要（最多 40 条，过长时省略表达式细节）、可调设置及当前值、Guard 运行状态/计数/最近 5 条事件摘要；
- 用户消息（最多 4000 字符）。

AI 必须返回单个 JSON 对象：

```json
{
  "reply": "给用户的简洁说明",
  "actions": [
    {"type": "add_rule", "rule": {"id": "可选", "name": "规则名", "template": "command_behavior",
      "params": {"process": "*powershell.exe", "command": "*-enc*"},
      "actions": ["observe", "notify"], "severity": "medium"}},
    {"type": "update_rule", "rule_id": "rs_x", "patch": {"severity": "high"}},
    {"type": "delete_rule", "rule_id": "rs_x"},
    {"type": "toggle_rule", "rule_id": "rs_x", "enabled": false},
    {"type": "set_setting", "key": "adaptive_threshold", "value": 70}
  ]
}
```

- 兼容 Markdown 代码围栏中的 JSON，以及前后带说明文字的 JSON 对象；解析失败时把原始文本作为普通回复返回（`parse_ok=false`，不生成计划、不报错）；
- 兼容常见动作别名（`create_rule`/`add`、`edit_rule`、`remove_rule`、`set_enabled`、`update_setting` 等）与 `set_settings` 批量设置对象；
- 单次计划最多 20 个动作，动作必须符合严格白名单；未知动作、未知设置项、非法值都会使计划标记为无效（`valid=false`）并在结果中给出中文错误；
- `add_rule` 缺省 `id` 时由后端生成 `ai_<10位十六进制>`，并在预览与正式应用间保持一致。

### 3.2 计划生成与校验

AI 返回 `actions` 后，后端**不会立即修改任何状态**，而是：

1. 导出当前规则工作台快照到临时内存工作台副本，按顺序在副本上模拟执行所有动作；
2. 对 `set_setting` 使用设置白名单校验并模拟更新当前值；
3. 为每个动作生成 `results`（索引、类型、状态、中文摘要、更新前/后摘要或错误信息）；
4. 在临时副本上执行规则静态体检，提取涉及本次动作规则的告警（如宽泛通配、无信任危险动作、重复/遮蔽、复杂正则、过期信任）作为 `lint.findings`；
5. 保存为内存计划（有效期 10 分钟，最多保留 20 条）：`{id, created, expires_at, session_id, message, actions, results, valid, lint, status, applied, ...}`。

任何一步校验失败都只会得到 `valid=false` 的计划，真实规则与设置保持不变。

### 3.3 预览、应用、拒绝与回滚

- **应用**：`guard_ai_apply_plan(plan_id)`（或 UI「应用计划」按钮，带二次确认）执行以下步骤：
  1. 检查 `allow_apply` 开关与计划有效性；
  2. 基于**最新**规则/设置状态重新校验整个计划（防止预览后状态被手动修改）；
  3. 按顺序通过规则工作台既有接口应用规则动作，通过 Guard 设置应用器一次性应用设置集合；
  4. 若中途任一步失败：逆序补偿已执行的规则动作（新增→删除、更新→恢复旧定义、删除→重新添加旧定义、启停→恢复原状态），并尝试恢复已修改设置；返回 `rolled_back` 与回滚提示；
  5. 成功后计划标记 `status="applied"`，触发策略快照刷新，Guard 写入 `system:ai_plan_applied` 审计事件（设置应用自身写入 `system:ai_settings_applied`）；规则命中仍只按既有链路产生 `rule_match` 建议事件。
- **拒绝**：`guard_ai_reject_plan(plan_id, reason)` 将计划标记 `rejected`，不修改任何规则/设置。
- **过期**：计划超过 10 分钟自动清理，`apply_plan` 返回「计划不存在或已过期」。
- **禁用应用**：`allow_apply=false` 时仍可生成和校验计划，但 `apply_plan` 拒绝执行；对话 `auto_apply=true` 也不会应用，计划保持待确认。
- **自动应用**：API/Guard 支持 `guard_ai_chat(message, session_id, auto_apply=true)`，仅在 `allow_apply=true` 且计划校验通过时立即应用；WebUI 默认不自动应用，统一由用户点击确认。

### 3.4 会话历史

- 每个 `session_id` 保留最近 12 条消息（最多 20 个会话），内存存储，不写入 Guard 审计/日志；
- 仅成功对话写入历史；网络/鉴权错误不污染历史；
- `guard_ai_history(session_id)` 查询，`guard_ai_clear_history(session_id | 空)` 清空单会话或全部。

## 4. AI 可配置的防护设置白名单

AI 只能修改以下可运行时热更新的设置；所有值经过类型、枚举与边界校验：

| key | 类型 / 取值 | 说明 |
|---|---|---|
| `mode` | `monitor` / `protect` | 防护模式；`protect` 才允许执行处置动作 |
| `ask` | bool | 命中高危规则时是否询问确认 |
| `hardening` | `off` / `alert` / `restore` | 注册表加固策略 |
| `behavior_rules` | bool | 父子链/行为规则匹配开关 |
| `behavior_action` | `alert` / `suspend` / `terminate` | 行为规则动作 |
| `scenario_action` | `alert` / `suspend` / `terminate` | 多阶段场景动作 |
| `adaptive_defense` | bool | 自适应风险账本开关 |
| `adaptive_action` | `alert` / `suspend` / `terminate` | 自适应处置动作 |
| `adaptive_threshold` | 数值 `40 ~ 120` | 自适应 contain 阈值 |
| `adaptive_half_life_s` | 数值 `15 ~ 3600` | 风险积分半衰期（秒） |
| `adaptive_recovery_quiet_s` | 数值 `5 ~ 600` | 恢复静默期（秒） |
| `adaptive_cooldown_s` | 数值 `30 ~ 3600` | 重复升级冷却（秒） |
| `smart_hidden` | bool | 隐藏 PowerShell 智能判断 |
| `sensitive_action` | `alert` / `block` | 敏感动作处置 |

应用设置时同步刷新 `self._adaptive.policy`（阈值/半衰期/静默期/冷却），并刷新 Guard 策略快照。`apply_ai_settings` 自身也做全量校验，失败或异常会恢复修改前值。AI 不可修改 AI 自身配置、驱动/内核开关、白名单/信任文件等未列入白名单的字段。

## 5. Guard / API / WebUI 集成

### 5.1 Guard（`dreamav/guard/core.py`）

- 初始化 `GuardAiAssistant(data_dir / "guard" / "ai_config.json", rule_studio=..., settings_provider=..., settings_applier=..., context_provider=..., on_change=...)`；
- `status()` 新增顶层 `ai` 摘要（配置脱敏、服务预设、设置 schema、动作白名单、统计、待确认计划数、最近连接测试）；
- `modules.ai` 表示 AI 是否启用；
- 新增接口：`ai_status`、`ai_configure`、`ai_test_connection`、`ai_chat`、`ai_history`、`ai_clear_history`、`ai_plans`、`ai_apply_plan`、`ai_reject_plan`、`ai_settings_snapshot`、`apply_ai_settings`。

### 5.2 Web API（`dreamav/gui_web/api.py`、`server.py`）

| API | 读/写 | 说明 |
|---|---|---|
| `guard_ai_status` | 读 | 读取状态；Guard 未启动时读取独立配置实例（`standalone=true`，仅可配置/测试） |
| `guard_ai_history` | 读 | 读取会话历史 |
| `guard_ai_plans` | 读 | 读取待确认/最近计划列表 |
| `guard_ai_configure` | 写 | 保存配置（支持 `clear_api_key`；空密钥保留原值） |
| `guard_ai_test` | 写 | 测试连接（可带未保存的表单覆盖值） |
| `guard_ai_chat` | 写 | 发送消息生成回复与待确认计划；Guard 未启动时明确返回错误 |
| `guard_ai_apply_plan` | 写 | 应用待确认计划 |
| `guard_ai_reject_plan` | 写 | 拒绝计划 |
| `guard_ai_clear_history` | 写 | 清空对话历史 |

所有读接口已加入 `_ALLOWED`；写接口加入 `_GUARD_WRITES` 与 `_ACCESS_PROTECTED`。Guard 未启动时允许通过独立 `AiConfigStore` 保存/测试 AI 配置（与 Guard 启动后读取的是同一文件）。

### 5.3 WebUI（`webui/index.html`、`webui/app.js`、`webui/enhancements.css`）

新增「AI 配置助手」卡片 `#ai-assistant-card`：

- 状态行：启用/模型/是否允许应用/待确认计划/规则与设置就绪情况、可调设置与动作数量、已应用/拒绝/错误计数、最近连接测试；
- 接口配置：服务预设下拉（切换自动填充地址与模型）、接口地址、模型、API Key（密码框，只显示是否已保存与脱敏提示，不回填明文）、启用开关、允许应用开关、温度/最大输出/超时、附加系统提示；按钮「保存配置」「测试连接」「清除密钥」；
- 对话区：气泡式消息记录（自动加载后端历史）、输入框、「发送给 AI」（支持 `Ctrl+Enter`）、「清空对话」；
- 计划区：展示计划编号、状态、逐项动作摘要/错误、静态体检提示；待确认计划提供「应用计划」（二次确认）与「拒绝」按钮；应用后自动刷新规则工作台与 AI 状态；
- 卡片状态按需加载一次，不随 1.5 秒 Guard 状态轮询反复刷新，避免打断用户输入。

## 6. 测试与验收

新增 `tests/test_guard_ai_assistant.py`（10 项全部通过）：

- 配置校验/密钥脱敏/持久化/重载/清除密钥/损坏配置回退；
- URL 归一化、设置类型与边界校验；
- 连接测试（`/models` 成功、401 不回退且密钥脱敏、404 回退最小对话、网络异常、未保存 override）；
- 规则计划预览不改真实规则、应用、重复应用拦截、拒绝；
- 设置变更与规则更新/停用/删除；
- `allow_apply=false` 阻止应用、`auto_apply` 语义、无效设置/未知动作/不存在规则、计划 10 分钟过期、普通文本/围栏 JSON 解析；
- 设置应用失败时规则更新回滚；
- 错误脱敏、历史隔离/清空、上下文包含当前规则与设置；
- 真实回环 `ThreadingHTTPServer` 验证 urllib 传输、Bearer 头与本地代理绕过；
- Guard 集成（设置/规则应用、`ai_settings_applied` 与 `ai_plan_applied` 审计事件、自适应策略阈值同步、模块标志、状态无密钥）；
- WebApi 代理与独立配置模式、非法 JSON 参数、服务端 `_ALLOWED`/`_GUARD_WRITES`/`_ACCESS_PROTECTED` 白名单校验。

回归结果：

- 新增 AI 测试：**10 passed**（6.80s）；
- AI + 规则工作台 + Guard/访问控制/UI 安全等 16 个测试文件：**459 passed**（49.79s）；
- `node --check dreamav/gui_web/webui/app.js`：通过；
- 文档更新：`CHANGELOG.md` 与本文件。

## 7. 使用示例

1. 打开主动防御页 →「AI 配置助手」，选择预设（如 DeepSeek 或 Ollama 本地），填写接口地址、模型与 API Key；
2. 点击「测试连接」确认可用，勾选「启用 AI 助手」，按需勾选「允许应用 AI 计划」，点击「保存配置」；
3. 在输入框输入：「新增一条规则：PowerShell 使用 -enc 编码命令时只观察并通知；再解释这条规则会如何生效」；
4. 查看 AI 回复与下方待确认计划，确认无误后点击「应用计划」；随后在规则工作台可直接看到新规则并继续启停/导出/体检；
5. 也可以输入：「把自适应阈值改成 70」「切换到 protect 模式并开启自适应防御」「停用规则 ai_xxxxxxxx」等指令。
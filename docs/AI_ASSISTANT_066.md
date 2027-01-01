# DreamAV 0.66.0：内置 AI 能力增强（只读诊断工具调用 + 计划结果记忆）

## 目标与安全边界

0.66.0 在原有「AI 配置助手」基础上升级内置 AI，不改变原有安全模型：

- **仍然只能提交待确认计划**：`add_rule` / `update_rule` / `delete_rule` / `toggle_rule` / `set_setting` 全部先生成计划，经本地校验、预览，由用户手动确认后才应用；`allow_apply` 恒为 `False`、`manual_confirm_required` 恒为 `True`。
- **新增的 8 个工具全部只读**：没有任何写配置、执行命令、访问网络或读取任意文件的能力，也不暴露 API Key。
- **API Key 不进入模型上下文**：配置、状态、历史、工具错误文本继续脱敏；工具执行异常统一 `_scrub_secret` 后返回。

## 新增能力

### 1. OpenAI 兼容 function calling（只读诊断工具）

`dreamav/guard/ai_assistant.py` 定义并向支持 tools 的 OpenAI 兼容接口发送 8 个工具：

| 工具 | 作用 |
| --- | --- |
| `get_guard_status` | 读取主动防御当前运行状态、计数与最近事件摘要 |
| `list_rules` | 按关键词 / 文件夹筛选行为规则（id、名称、模板、启停、动作、严重级别） |
| `get_rule` | 读取指定规则完整定义（信任项压到前 8 条并附 `trust_count`；超 4800 字符时压缩 expression/tests/params） |
| `lint_rules` | 运行规则静态体检，返回计数与前 40 条 findings |
| `get_rule_history` | 读取最近修订历史（不含完整快照） |
| `list_rule_templates` | 列出规则模板、参数结构与允许动作 |
| `get_recent_events` | 读取最近事件并支持关键词过滤（给模型解释告警、排查误报） |
| `get_setting_schema` | 读取 14 项可调设置的当前值、类型、范围/选项与说明 |

工具循环约束：

- 每轮最多 8 个工具调用，单次对话最多 24 个，最多 `max_tool_rounds` 轮（默认 4，可配 0..8，硬上限 8）。
- 工具结果上限 6000 字符，超长时替换为 `{"ok":...,"truncated":true,"preview":"..."}`，避免撑爆上下文。
- 最后一轮强制不带 `tools`，要求模型直接给出 JSON 终稿。
- 旧服务或本地网关若不认识 `tools`（首个带工具请求返回 HTTP 400/404/422），自动退回不带工具的普通对话，不计为错误。
- 新增配置字段：`tool_calling`（默认 `true`）、`max_tool_rounds`（默认 4）。

### 2. 计划应用 / 拒绝结果记忆

- `apply_plan` 成功和 `reject_plan` 拒绝时，向对应会话追加一条 `system` 备注（如「计划 xxx 已由用户确认并应用：…」/「已被用户拒绝，未做任何修改；原因：…」）。
- 下一轮对话会把备注随历史重放给模型，让 AI 知道上一轮方案是否落地，避免重复建议或误以为已生效。
- 历史查看接口仍只返回当前裁剪窗口内的消息；会话最多 12 条、最多 20 个会话。

### 3. Guard 事件来源接入

`dreamav/guard/core.py` 为 AI 助手接入 `events_provider=_ai_recent_events`，`get_recent_events` 可直接读取 Guard 最近事件（最多 50 条，字段：kind/action/path/verdict/severity/detail/ts），并支持关键词过滤；上下文摘要也复用它。

### 4. 状态统计与界面

- `status()` 新增 `tool_calling`、`tools` 列表；统计新增 `tool_calls`、`tool_errors`、`tool_rounds`、`last_tools`。
- `chat()` 返回新增 `tool_trace`（每次工具调用：轮次、名称、是否成功、摘要）。
- Web UI：
  - AI 助手卡片会显示「只读诊断工具 N 个（已关闭）」；
  - 对话回复下方附「已调用只读工具：…」；
  - 会话历史保留 `system` 备注角色，不再误显示为 assistant；
  - 占位示例增加「检查当前规则有没有误报风险」「最近有什么告警？帮我解释命中原因」。
- 不新增设置控件、不改变既有控件 ID/事件，保持界面减法。

## 验证

- 新增 `tests/test_guard_ai_tools_066.py`（5 项）：工具调用完整回路与请求体校验、全部 8 个工具/未知工具/不存在规则与密钥脱敏、轮数上限与旧服务回退、计划应用/拒绝备注重放、Guard 事件源与配置校验。
- `tests/test_guard_ai_tools_066.py` + `tests/test_guard_ai_assistant.py` + `tests/test_ui_clarity_049.py`：**21 passed**。
- `py_compile`：`dreamav/guard/ai_assistant.py`、`dreamav/guard/core.py` 通过；`node --check dreamav/gui_web/webui/app.js` 通过。
- 本轮仅运行纯库级/单元测试与静态检查，未启动 DreamAV GUI/Guard 服务/驱动，也未运行恶意样本。
- 版本：`0.65.0 → 0.66.0`（按原始字节修改 `dreamav/__init__.py`）；未重新打包，`dist/` 仍为旧产物。

## 说明与边界

- 只读工具调用的实际收益取决于用户所接模型是否支持 OpenAI function calling；不支持时自动回退原有单轮 JSON 对话，体验不变。
- 工具调用会增加模型请求轮数与 token 消耗（最多 4 轮工具 + 1 轮终稿），`max_tool_rounds` 可通过配置接口调低或关闭 `tool_calling`。
- 计划应用/拒绝备注会占用会话历史窗口（12 条）中的一条 system 消息，不影响安全边界。

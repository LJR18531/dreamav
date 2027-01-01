# DreamAV 0.67.0：内置 AI 继续增强（规则草稿校验、自测工具、网络重试与 Token 统计）

## 目标与安全边界

0.67.0 继续增强内置 AI 配置助手，同时修复原有实现中的一个变量遮蔽 bug：

- **安全边界不变**：AI 仍然只能输出 `add_rule` / `update_rule` / `delete_rule` / `toggle_rule` / `set_setting` 待确认计划，经用户手动确认后才应用；`allow_apply` 恒为 `False`、`manual_confirm_required` 恒为 `True`。
- **新增工具全部只读或隔离副本校验**：`validate_rule_draft` 只在内存隔离副本上校验规则草稿，`run_rule_tests` 只运行已保存规则的自测用例，均不修改规则、设置、统计或信任项，不读写任意文件/网络，也不暴露 API Key。
- **密钥继续脱敏**：错误文本、工具异常、状态、历史均不包含明文 API Key。

## 1. 新增只读/校验工具（工具总数 8 → 10）

| 工具 | 作用 |
| --- | --- |
| `validate_rule_draft` | 在隔离副本上校验待提交规则草稿（字段同 `add_rule` 的 `rule`）：模板/表达式/动作/自测用例是否合法；可选 `replace_rule_id` 按更新已有规则校验；返回规范化规则摘要、告警、自测结果与仅与该规则相关的 lint 提示 |
| `run_rule_tests` | 只读运行已保存规则的自测用例（可指定 `rule_id`，留空运行全部有测试用例的规则），返回通过/失败统计与失败用例详情；结果裁剪到最多 12 条规则、每条最多 8 个失败用例 |

配套改动：

- 系统提示词要求 AI 在新增/修改规则时可提供 1~4 条正/反 `tests` 用例，提交计划前优先调用 `validate_rule_draft` 校验，草稿无效时先修正再提交。
- `chat()` 的工具轨迹摘要支持新工具：`草稿有效` / `草稿无效` / `自测 x/y 通过`。

## 2. 计划预览附带规则自测

- `_validate_plan_actions_locked` 在隔离预览工作台上对新增/更新的规则运行该规则的自测用例，把 `{total, passed, failed, all_passed, failures}` 写入计划结果的 `tests` 字段，并在动作摘要追加「自测 x/y 通过」。
- 前端计划预览行同步展示自测结果（已有摘要含「自测」时不重复追加），不新增控件或事件。

## 3. 网络请求有限重试

- 新增配置 `request_retries`（0..3，默认 1），对瞬时故障做有限重试：
  - HTTP 408 / 409 / 425 / 429 / 500 / 502 / 503 / 504；
  - 连接超时 / 连接拒绝 / 网络异常。
- 重试采用 0.4s、0.8s、1.2s...（封顶 2s）退避；使用可注入的 `sleep` 便于测试。
- 400 / 401 / 403 / 404 / 422 等业务错误不重试（首个带 `tools` 的 400/404/422 仍保留 0.66.0 的普通对话回退）。
- 统计新增 `http_retries`、`retry_successes`，成功重试后记为一次成功而非错误。
- 注意：POST 对话请求重试可能重复计费/消耗 token；默认只重试 1 次，可在配置中设为 0 关闭。

## 4. Token 用量统计

- 解析 OpenAI 兼容响应中的 `usage`（兼容 `prompt_tokens`/`input_tokens`、`completion_tokens`/`output_tokens`、`total_tokens`；缺失时按前两者求和），跨工具轮次累加。
- `chat()` 返回本次 `usage`（`prompt_tokens` / `completion_tokens` / `total_tokens`）。
- `status().stats` 新增累计 `prompt_tokens`、`completion_tokens`、`total_tokens` 与 `last_usage`。
- Web UI 状态摘要仅在累计 Token > 0 时追加「累计 Token N」，不增加设置控件。

## 5. 修复的 bug

- **修复 token 统计循环变量遮蔽会话 `key` 的 bug**：初版实现使用 `for key in (...)` 累加 token，导致 `chat()` 后续把历史写入错误的 session key，使 `history()` 为空；已改为 `stat_key`，并由原 0.66.0 回归测试捕获验证。

## 验证

- 新增 `tests/test_guard_ai_067.py`（4 项）：瞬时 HTTP/网络重试与不退避错误、token 跨轮累计、草稿校验/自测工具与计划自测预览、工具声明与只读性。
- 回归：`tests/test_guard_ai_067.py` + `tests/test_guard_ai_tools_066.py` + `tests/test_guard_ai_assistant.py` + `tests/test_ui_clarity_049.py` 联合 **25 passed**。
- `py_compile` 通过；`node --check dreamav/gui_web/webui/app.js` 通过。
- 本轮只运行库级/单元测试与静态检查，未启动 DreamAV GUI/Guard 服务/驱动，也未运行恶意样本。
- 版本：`0.66.0 → 0.67.0`（按原始字节修改 `dreamav/__init__.py`）；`dist/` 未重新打包。

## 说明与边界

- 草稿校验与自测只在隔离副本执行，不会改动真实规则工作台；计划应用仍由原 `_apply_plan_locked` 走既有 Guard 接口。
- `validate_rule_draft` 对 `update_rule` 的校验是“用草稿对象合并/更新”，若模型要校验局部 patch，可把 patch 字段放入 `rule`；与真实 `update_rule` 的合并语义一致。
- 网络重试对 POST 请求可能产生重复 token 计费，默认仅 1 次，可通过 `request_retries=0` 关闭。

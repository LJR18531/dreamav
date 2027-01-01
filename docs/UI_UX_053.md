# DreamAV 0.53.0 定时计划绑定扫描方案

0.53.0 把 0.52.0 的「我的扫描方案」接入「计划与历史」的定时扫描：新建计划时可直接从「扫描方式」中选择已保存的扫描方案，按方案的模式、位置/系统项目、引擎、深度、有效执行预设与「显示全部」整套执行；方案被删除时计划会明确标为缺失并禁止运行，不再静默失败。不涉及扫描引擎、主动防御或驱动改动。

## 1. 改动总览

| 场景 | 0.53.0 处理 |
| --- | --- |
| 定时计划只能选快速/全盘/指定目录，无法定时跑自定义引擎/深度/系统项目 | 计划绑定 `plan_id`，触发时读取方案完整配置：模式、存在路径、系统项目 id、引擎、深度、`profile`、`show_all` |
| 计划保存一份复制配置，方案修改后容易漂移 | 计划只存 `plan_id` 与名称快照，执行时读取方案最新内容；生成扫描载荷时再过滤已不存在路径 |
| 方案被删除后计划仍可能空跑或只报“没有可扫描的目标” | 计划列表标出「方案已缺失」、给出红色重建提示并禁用「立即运行」；后端调度/立即运行返回“绑定的扫描方案「…」已删除或不可用” |
| 新建计划时看不出可选方案及其参数 | 「扫描方式」下拉动态追加 `我的扫描方案` 分组，选中后显示一行摘要（模式/路径数/系统项目数/强度/深度），悬停显示完整参数与路径 |
| 切回内置「指定目录」后残留的旧目录输入被误提交 | 选中方案时隐藏并忽略目录输入；提交只传 `plan_id`（不传旧 `targets`） |

## 2. 后端实现

### 2.1 计划存储（`dreamav/scan/schedule.py`）

- `add(payload)` 新增 `plan_id`：存在时通过 `scan_plans.get()` 校验方案存在并读取其 `name/mode`，写入 `plan_id`、`plan_name` 快照，`mode` 取方案模式，`targets` 留空（方案自行管理目标）；未知 `plan_id` 抛出“扫描方案不存在（可能已被删除）”。未传 `plan_id` 的旧式快速/全盘/指定目录计划行为保持不变。
- `_decorate()` 每次列表读取时动态解析方案：存在则用最新方案名刷新 `plan_name` 并标 `plan_missing=False`；方案被删除或不可读则保留名称快照并标 `plan_missing=True`。
- `due()` / `set_enabled()` / `mark_run()` 等输出均带 `plan_id / plan_name / plan_missing`，旧计划文件无需迁移。

### 2.2 执行载荷与 API（`dreamav/gui_web/api.py`）

- `_schedule_payload(item)` 当计划绑定方案时：读取方案 → 按方案 `mode` 生成目标（`custom` 仅保留仍存在的自定义路径并附带 `categories` 系统项目 id；`full` 取 `list_drives()`；`quick` 取 `quick_targets()`）→ `options` 精确传入 `engines / depth / profile / show_all`，并带 `_scheduled=True` 与 `_schedule_id`。若没有任何可用路径且无系统项目则返回 `None`。
- 新增 `_schedule_payload_error(item)`：绑定方案不存在时报“绑定的扫描方案「…」已删除或不可用”，方案无可用目标时报“绑定的扫描方案没有可用的扫描目标（路径可能已不存在）”，旧式计划仍为“没有可扫描的目标”。调度线程与 `schedule_run_now()` 均使用该明确错误写入 `last_error` / 返回给前端。
- `scan_schedules()` 返回新增顶层 `plans`（全部扫描方案）并为绑定方案的计划附加 `plan` 完整对象（方案缺失为 `None`），供前端展示徽标、摘要与方案选择；`schedule_add()` 校验/保存仍通过既有白名单接口，无需新增路由。

## 3. 前端界面（`index.html` / `ux.css` / `app.js`）

### 3.1 新建计划表单

- `#schedule-mode` 保留内置 `快速扫描 / 全盘深度扫描 / 指定目录` 三项，并在 `schedulePlans` 非空时动态追加 `<optgroup label="我的扫描方案">`，选项值为 `plan:<方案id>`，显示方案名；刷新/重新打开面板时保留仍然有效的当前选择。`#schedule-mode` 增加 `title` 说明可套用已保存方案。
- 新增 `#schedule-plan-hint`（默认 `hidden`）：选中方案时显示“将套用扫描方案「名称」：自定义 · 1 个路径 · 自定义引擎 · 深度 3”摘要，`title` 为完整多行方案参数（路径/系统项目/引擎数/显示全部）；隐藏 `#schedule-targets` 并把计划名称占位改为“计划名称（例如：每天 方案名）”；切回内置模式时恢复提示与输入框状态。
- `addSchedule()` 根据 `plan:<id>` 解析 `boundPlanId`：校验方案仍存在后提交 `{name, kind, time, mode: plan.mode, weekdays, targets: [], plan_id}`；内置「指定目录」仍校验至少一个路径；成功提示“计划已添加，将按方案「…」扫描”。

### 3.2 我的计划列表

- 绑定方案的计划标题旁显示「扫描方案」徽标，悬停给出完整方案参数；元信息第一行显示“方案「名称」 · 模式 · N 个路径/系统项目 · 强度 · 深度”，第二行保留上次运行时间/结果/运行次数。
- 方案已删除时：徽标变为红色「方案已缺失」并用 `is-warn` 行提示“绑定的扫描方案「…」已删除，请删除此计划后重新创建”；「立即运行」按钮 `disabled` 且悬停说明原因，暂停/启用与删除仍可用，便于用户清理。
- `schedulePlanText()` / `scheduleText()` 统一格式化计划摘要；`renderScheduleFormOptions()` 与 `updateScheduleModeFields()` 负责下拉选项、提示与输入框显隐。

### 3.3 样式

- `ux.css` 新增 `schedule-plan-hint`（紧凑说明行、`[hidden]` 强制隐藏）、`schedule-plan-badge`（低饱和主题色圆角徽标、`is-missing` 红色态）与 `schedule-item .schedule-meta.is-warn` 警示色；沿用现有主题变量，兼容深色主题与窄屏。

## 4. 新增/调整文件

| 文件 | 说明 |
| --- | --- |
| `dreamav/scan/schedule.py` | 计划绑定 `plan_id/plan_name`、方案缺失动态标记 |
| `dreamav/gui_web/api.py` | 绑定方案载荷还原、系统项目、明确缺失错误、`scan_schedules` 返回 `plans/plan` |
| `dreamav/gui_web/webui/index.html` | 计划页说明、`#schedule-mode` 标题、`#schedule-plan-hint` |
| `dreamav/gui_web/webui/app.js` | 方案分组选项、提示与悬停、`plan_id` 提交、列表徽标/缺失态/禁用运行 |
| `dreamav/gui_web/webui/ux.css` | 方案提示、徽标与缺失警示样式 |
| `dreamav/__init__.py` | 版本号 `0.52.0 → 0.53.0`（`ux.js` 保持 `0.51.0`） |
| `tests/test_schedule_plan_053.py` | 新建：后端/API 7 项测试 |
| `tests/test_ui_schedule_plan_053.py` | 新建：前端静态契约 4 项 |
| `tools/ui_ux_check_053.py` | 新建：Edge CDP 真实界面验收 10 项，支持 `--shots` |

## 5. 验证结果

- 新增测试：`tests/test_schedule_plan_053.py` + `tests/test_ui_schedule_plan_053.py` **11 passed in 1.95s**；覆盖计划绑定/未知方案拒绝/删除后缺失标记、`scan_schedules` 的 `plans/plan` 结构、自定义方案载荷精确字段（含系统项目与失效路径过滤）、失效路径/删除方案错误、quick/full 方案载荷、`schedule_run_now` 载荷与运行计数、旧式计划兼容，以及前端静态契约。
- 20 文件联合回归（0.53 新增 + 0.52/0.51/0.50/0.49 UI 与计划/方案/排除、高级防护、平台闭环 039–041、Guard 内存/内核、日志中心、安全套件、隔离安全、AI 助手）：**154 passed in 21.64s**。
- 真实界面验收 `tools/ui_ux_check_053.py --shots …`（Edge CDP 1440×1000，临时目录隔离方案/计划/历史，真实执行一次定时扫描）：**10/10 PASS**、零运行时 JS 异常。覆盖方案分组选项与内置模式共存、预置缺失方案计划状态、选择方案摘要/悬停/隐藏目录输入、添加计划落盘 `plan_id` 且周期/时间正确、仅系统项目方案绑定且旧目录输入不提交、立即运行按方案参数（hashes / 深度 0 / profile fast / show_all false）真实扫描并追加 `source=schedule` 历史与 `spec`、列表显示已运行 1 次无失败、删除方案后计划立即缺失/禁用运行/选项移除、1440 与 1100 宽度无横向溢出。
- 既有界面检查无回退：`tools/ui_ux_check_052.py` **17/17 PASS**、`tools/ui_ux_check_051.py` **20/20 PASS**、`tools/ui_clarity_check.py` **39/39 PASS**、`tools/ui_ux_check.py` **37/37 PASS**、`tools/ui_smoke.py` **`[PASS] Web 界面冒烟全部通过`**。
- `node --check`：`app.js / ux.js` 及全部界面脚本通过。

## 6. 截图与验收产物

- 真实界面截图：`C:\Users\Lenovo\AppData\Local\Temp\ux_shots_053\`（3 张：`01_schedule_plan_hint.png` 选择方案后的摘要/悬停与占位提示、`02_schedule_plan_list.png` 三个计划含方案徽标与已运行 1 次、`03_schedule_plan_missing.png` 删除方案后计划标缺失与禁用运行）。
- 验收日志：`C:\Users\Lenovo\AppData\Local\Temp\ui_ux_check_053_run1.txt`（最终 10/10）；回归日志 `ui_ux_check_052_r053.txt`、`ui_ux_check_051_r053.txt`、`ui_clarity_check_r053.txt`、`ui_ux_check_r053.txt`、`ui_smoke_r053.txt`。

## 7. 0.53.0 主包

见 `CHANGELOG.md` 0.53.0 条目；主包位于 `dist\DreamAV`，版本与 SHA-256 以该条目和实际冻结包验收为准。
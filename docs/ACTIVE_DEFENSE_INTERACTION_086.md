# 主动防御交互改进（0.86.0）：API 弹窗处置记忆管理、重复弹窗抑制与审计增强

本文记录 0.86.0 对 0.85.0「API 主动防御弹窗拦截/放行」的可用性补强。目标是让弹窗在真实使用中**不刷屏、可撤销、可追溯**，并保持 0.85.0 的行为兼容。

## 1. 已记住的 API 处置选择可查看、可撤销

**问题**：0.85.0 支持在弹窗中勾选「记住选择」，按“映像 + 检测器”持久化到 `data/guard/decisions.json`，但记住之后界面上没有任何入口查看或撤销；只能手工删文件，用户一旦误点「记住拦截」就无法恢复询问。

**改进**：
- `dreamav/guard/prompts.py`
  - 记忆条目新增可选 `meta`（仅保存 `str/int/float/bool/None`，字符串截断到 512 字符，键截断到 64），`remember(key, action, meta=None)` 兼容旧调用；
  - `load()` 保留并清洗 `meta`，旧 `decisions.json` 仍可加载；
  - 新增 `remembered_action(key)`、`decisions()`（按时间倒序返回 `key/action/created/meta`）、`forget(key)`（删除并原子写回文件）。
- `dreamav/guard/core.py`
  - API 记忆写入时附带 `meta={kind:"api", detector, detector_label, image}`；
  - 新增 `Guard.api_prompt_decisions()`、`forget_api_prompt_decision(key)`、`clear_api_prompt_decisions()`；
  - 主动防御未运行时也可通过持久化文件查看/撤销 API 记忆，但仅能删除 `meta.kind=="api"` 的条目，不影响注册表规则等其他弹窗记忆。
- `dreamav/gui_web/api.py` 与 `dreamav/gui_web/server.py`
  - 新增 `guard_prompt_decisions`（只读）、`guard_forget_prompt_decision`、`guard_clear_prompt_decisions`（写入，需本地会话鉴权，加入 `_GUARD_WRITES` / `_ACCESS_PROTECTED` / `_ALLOWED`）。
- 前端（`index.html` / `app.js`）
  - API 防御卡片新增「已记住的 API 处置选择（N）」列表，逐条显示动作（拦截/放行）、检测器中文名、映像与时间，提供「忘记」与「清空全部」按钮（均带二次确认），操作后立即刷新；
  - 弹窗提交决策（面板卡片或桌面弹窗）后同步刷新该列表。

## 2. 同一进程同一检测器重复弹窗抑制

**问题**：一个进程连续触发同一检测器时，若用户选择「放行」（未勾选记住），每次命中都会重新弹窗；超时默认放行后也容易形成周期性打扰。

**改进**：
- 新增 Guard 选项 `api_prompt_quiet_s`（默认 **30 秒**，范围 0–600，0 表示关闭静默）；
- 弹窗处置完成（用户选择或超时回调）后，对 `(pid, create_time, detector)` 记录静默截止时间；静默期内同一进程同一检测器不再弹窗，但事件仍完整审计，并累加 `counts.api_prompt_suppressed`；
- 静默键包含创建时间，PID 复用不会误抑制；**不同检测器**、**不同进程**仍正常弹窗；
- 已记住的选择仍在静默期内自动回放（继续产生 `api allowed/blocked` 审计事件，不弹窗），保持 0.85.0 语义；
- 静默表上限 512 项，超限时清理过期项。

## 3. 弹窗详情与审计字段增强

- 弹窗详情补充：检测器中文名与 ID、严重度、评分（若有）、来源、进程完整路径与 PID、API 名称、原因；内置 API 规则命中时优先显示 `rule_title` 作为标题与标签，而不是只显示规则 ID。
- `api blocked / allowed / failed / cancelled` 事件新增 `prompt_id`（由当前询问 ID 回填）与 `remembered`（本次是否勾选记住）；`prompt remembered` 事件附带 `detector`，便于把用户处置与原始命中/询问完整串起来。
- 询问队列满（`PromptManager.max_pending`）时，原有行为只记录原始事件；现在额外发出 `prompt/queue_full` 事件（30 秒节流一次），说明跳过了哪个检测器与进程，并继续按策略判定。
- `threat` 事件详情同步补充 `进程=<完整路径>（PID n）`、`规则=<rule_title>`、`评分=<n>`。

## 4. 兼容性与边界

- 0.85.0 的弹窗标题、选项（`block` / `allow`）、默认动作（超时放行）、`kind="api"`、记忆键算法（`sha256("api-defense|<detector>|<lower image>")`）均保持不变，已有 `decisions.json` 中由 0.85.0 写入的 API 记忆因缺少 `meta` 不会出现在新列表里（仍会被 PromptManager 自动回放；重新勾选记住或清空文件即可管理）。
- 弹窗仍为**异步事后询问**：拦截的真实动作是结束调用方进程；「放行」仅表示本次不处置，不改变 `ApiDefenseManager` 对同步调用返回的 `decision`。真正调用前阻断仍由内核 API 守卫、同步 API 钩子按 `decision.block` 或 `block_detectors` 策略执行。
- 未改动 Rust 核心与 `dreamav_core.dll`；`dist/` 未重新打包。

## 5. 验证

- 新增 `tests/test_active_defense_prompt_086.py`：**13 passed**，覆盖：
  - `PromptManager` 记忆 `meta` 持久化/清洗/旧格式兼容/重新加载/`forget`；
  - Guard 列出与撤销 API 记忆、错误键与非 API 记忆保护、清空仅删 API 记忆、未运行时经持久化文件查看与撤销；
  - 同进程同检测器静默抑制、不同检测器/不同创建时间/不同进程不抑制、静默关闭（0 秒）与过期后恢复弹窗、记忆回放仍产生审计且 `remembered=False`；
  - 详情包含完整映像路径/PID/API/评分、`blocked`/`allowed` 事件携带 `prompt_id` 与 `remembered`；
  - 规则类检测器使用 `rule_title` 作为弹窗标题与记忆标签；
  - 询问队列满发出 `prompt/queue_full` 且受 30 秒节流；
  - Web API 方法、服务端白名单与前端接线静态断言。
- 联合回归（`test_active_defense_prompt_085.py`、`test_active_defense_prompt_086.py`、`test_active_defense_rust_084.py`、`test_defense_setup.py`、`test_guard.py`、`test_guard_r3.py`、`test_guard_audit.py`、`test_guard_enhancements.py`、`test_guard_policy_orchestration.py`、`test_api_guard_enhance_083.py`）：**190 passed in 93.12s**。
- `py_compile`（`prompts.py`、`core.py`、`api.py`、`server.py`）与 `node --check app.js` 通过。

## 6. 相关文件

- `dreamav/guard/prompts.py`、`dreamav/guard/core.py`
- `dreamav/gui_web/api.py`、`dreamav/gui_web/server.py`
- `dreamav/gui_web/webui/index.html`、`dreamav/gui_web/webui/app.js`
- `tests/test_active_defense_prompt_086.py`
- `docs/API_ACTIVE_DEFENSE_20261225.md`、`CHANGELOG.md`

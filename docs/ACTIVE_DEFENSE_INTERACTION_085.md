# 0.85.0 主动防御交互增强：API 级主动防御启用与真实拦截/放行弹窗

本版本让 API 级主动防御从“只记录/只给建议”变为**在主动防御里真正可操作**：
打开主动防御（标准/严格档位）时 API 防御默认启用；命中高危 API 行为会弹出
「拦截 / 放行」询问；选择拦截会真实结束调用方进程，选择放行仅本次不处置，
支持“记住选择”持久化。

## 1. 打开主动防御即启用 API 级主动防御

- `Guard` 的 `api_defense` 配置默认 `True`；三个内置档位（`balanced` / `strict` / `monitor`）均新增
  `"api_defense": True`，`resolve_guard_options()` 返回该字段；
- 主动防御启动表单新增复选框 `#guard-api-defense`（默认勾选）“启用 API 级主动防御（行为链 + 内核 API 守卫；高危命中弹窗可拦截/放行）”；
  `startGuard()` 将其作为 `api_defense` 选项提交；运行态时从 `guard_status().api_defense.enabled` 回填；
- 标准/严格档位默认 `ask=true`（界面“发现恶意行为时弹窗询问”复选框默认勾选），监控档位保持 `ask=false`（只观察）；
- 未启动主动防御时 API 策略仍可保存，下次启动生效；启动后 API 防御面板“运行状态”显示运行中的 Rust/Python 后端。

## 2. 高危 API 行为命中弹窗：拦截 / 放行

实现位置：`dreamav/guard/core.py`（`_on_api_defense_event` / `_maybe_prompt_api_defense_event` /
`_apply_api_defense_allow` / `_apply_api_defense_block`），复用 `dreamav/guard/prompts.py` 的 `PromptManager`。

### 触发条件

- 主动防御处于运行态、`mode="protect"` 且 `ask=true`；
- API 防御事件为 `high` / `critical`，带有 `detector`，且未被内核提前阻断（`object.blocked != true`）；
- 调用方进程可被安全处置：`pid > 4`、不是 DreamAV 自身、映像名非系统关键进程（`system/registry/memory compression/smss.exe/csrss.exe/wininit.exe/services.exe/lsass.exe/winlogon.exe/fontdrvhost.exe/dwm.exe`）；
- 同一进程 `(pid, create_time)` 的待处理询问自动合并，避免一次命中多个检测器时连续弹窗；
- 未满足条件时保持原有行为：只写 `threat` 审计事件与通知，不弹窗。

### 弹窗内容

- 类型：`kind="api"`；标题：`API 主动防御命中：<检测器中文名>`；
- 主体：`<进程名>（PID <pid>）· <API 或检测器>`；
- 详情：检测器标签与 ID、严重度、来源、命中原因、拦截/放行后果与超时默认放行说明；
- 选项：`block`「拦截（结束该进程）」、`allow`「放行（不处置）」；默认超时动作 `allow`（25 秒，`prompt_timeout` 可配）；
- 复用界面已有「待处理事件」卡片与桌面紧急弹窗（带按钮与“记住选择”复选框）。

### 用户选择后的真实操作

- **拦截（`block`）**：
  1. 重新校验主动防御仍在运行且进程仍可处置（防止停止后或 PID 复用误杀）；
  2. 调用 `_terminate_observed_process(pid, name)` 先校验当前进程名与事件映像一致，再 `terminate()`（超时 `kill()`）；
  3. 成功写入 `kind="api"`、`action="blocked"` 审计事件（`terminated=true`，含 `pid/detector/api/source/layer=prompt`），`counts.blocked` 与 `counts.terminated` 递增；
  4. 失败（进程已退出、权限不足、名称不一致、受保护进程）写入 `action="failed"` 事件并说明原因，不谎报成功；
  5. 勾选“记住选择”时按 `映像 + 检测器` 记住选择，后续同一组合命中自动执行拦截。
- **放行（`allow`）**：
  1. 不结束进程、不改变进程状态，写入 `kind="api"`、`action="allowed"` 审计事件（仅本次不处置）；
  2. 勾选“记住选择”后后续同一映像+检测器命中自动放行（不再弹窗）。
- **记住选择的持久化**：`PromptManager.decisions.json` 保存哈希后的 `映像+检测器 → 动作`，重启主动防御后仍生效；`remember` 在回调成功后写入，避免“记住了但动作失败”造成后续静默漏拦。

### 事件与界面联动

- 待处理询问期间原始 `threat` 事件携带 `prompt_id`、`layer="prompt"`、`prompt_pending=true`，并跳过重复的经验中心通知；
- 前端 `guardAlertLevel` 对带 `prompt_id` 的非 `prompt` 事件不再重复弹桌面提醒，由 `prompt` 弹窗统一承载「拦截/放行」按钮；
- 前端新增 `api` 事件类型中文标签「API 防御」；选择结果写入审计后可在事件流与待处理事件卡片看到。

## 3. 验证

- 新增 `tests/test_active_defense_prompt_085.py` **7 passed**：
  - 档位默认 `api_defense=true`、balanced/strict `ask=true`、monitor `ask=false`；
  - 高危 API 事件弹窗（`kind=api`、选项 `block/allow`、默认 `allow`、`prompt_id` 关联、跳过重复通知）；
  - 选择拦截调用真实终止路径并写 `blocked` 事件、`counts.blocked` 递增；选择放行写 `allowed` 事件且不终止；
  - `ask=false` / `monitor` / PID≤4 / `lsass.exe` 受保护进程不弹窗；
  - “记住选择”按映像+检测器自动放行，不同检测器仍弹窗；
  - 终止失败（进程已退出）如实写 `failed` 事件且不计数；
  - 真实子进程拦截端到端：弹窗选择拦截后子进程真实退出、审计事件与计数正确；
  - 前端静态接线：`#guard-api-defense`、`startGuard` 提交、预设回填、运行态回填、`api` 标签与重复弹窗抑制。
- 相关回归：`test_defense_setup.py`、`test_active_defense_rust_084.py`、`test_guard_policy_orchestration.py`、`test_guard_audit.py`、`test_guard_r3.py`、`test_guard_enhancements.py`、`test_active_defense_prompt_085.py`、`test_api_guard_enhance_083.py`、`test_api_guard_enhance_082.py`、`test_api_guard_081.py` 联合 **295 passed in 98.24s**。
- `py_compile`（`core.py`/`presets.py`）与 `node --check app.js` 通过；未启动 GUI/Guard 服务/驱动，`dist/` 未重新打包。

## 4. 安全边界与说明

- 弹窗拦截仅针对 API 防御事件中的调用方进程，且内置系统关键进程/自身保护与进程名校验，避免误杀；
- ETW-TI 事件本身是事后遥测，拦截是“终止调用方进程”而非回滚已完成调用；内核驱动态（`kernel_guard_mode=block`）仍由驱动在调用前拒绝，已阻断事件不重复询问；
- 默认超时放行，避免无人值守环境自动杀进程；无桌面/无界面时由超时按默认动作处理；
- 未修改驱动、未新增常驻进程；未启动 GUI/Guard 服务/驱动进行实测，`dist/` 未重新打包。

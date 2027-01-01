# DreamAV 0.52.0 扫描方案与历史复用

0.52.0 在扫描页新增两项日常真正用得上的能力：**我的扫描方案**（把常用的扫描模式、位置、系统项目、引擎、深度与强度保存为命名方案，一键套用或删除）和**历史扫描复用**（历史记录保存完整扫描参数，展示威胁摘要，并支持“再次扫描 / 存为方案”）。纯本地存储，不涉及扫描引擎、主动防御、驱动或网络上传。

## 1. 改动总览

| 日常痛点 | 0.52.0 处理 |
| --- | --- |
| 常用的自定义扫描组合每次都要重新选路径、引擎和深度 | 新增命名“扫描方案”，保存/套用/删除，最多 20 个，持久化到 `data/scan_plans.json`，重载后仍保留 |
| 只想扫“服务与驱动”等系统项目时无法只选分类不开路径 | 自定义模式允许“仅系统项目、无路径”启动扫描；保存为方案时保留系统项目 id |
| 历史记录只记了扫描结果，想重扫只能手动重新配置 | 历史记录新增完整 `spec`（模式/原始请求路径/系统项目/引擎/深度/有效执行预设/显示全部），支持“再次扫描”按原参数直接重扫 |
| 历史记录看不到当时检出了什么 | 每条历史显示最多 3 个威胁胶囊（恶意/可疑 + 文件名，悬停给路径与原因），超出显示“另有 N 项”或旧记录提示 |
| 某次扫描配置不错，想以后继续用 | 历史行新增“存为方案”，带入完整配置、预填名称并聚焦输入框，确认后保存 |
| 历史配置里的自定义引擎在重扫时会被模式默认值覆盖 | 方案与历史保存“有效执行预设”`profile`，前端新增 `profileOverride`，启动扫描优先使用覆盖值，保证再次扫描参数精确 |

## 2. 后端实现

### 2.1 扫描方案存储（新文件 `dreamav/scan/plans.py`）

- 存储位置 `data/scan_plans.json`（`PLANS_FILE`），结构 `{"version": 1, "items": [...]}`；线程锁 + 临时文件 `fsync` + `os.replace` 原子写入。
- 上限：`MAX_PLANS=20`、`MAX_TARGETS=50`、`MAX_CATEGORIES=20`、`NAME_MAX=40`、`PATH_MAX=512`。
- 归一化字段：`mode`（`quick/full/custom`）、`targets`、`categories`、`engines`、`depth`（0–4）、`intensity`（`fast/deep/ultra/custom`）、`profile`（`fast/deep/ultra`，实际执行预设）、`show_all`。
- 约束：`quick/full` 模式清空 `targets/categories`；`custom` 模式至少提供一个绝对路径或一个可用系统项目；路径支持盘符与 UNC、`/` 转 `\`、去除多余尾部 `\`、Windows `normcase` 去重；分类必须是系统项目目录中已知且 `available` 的 id；引擎必须是 `AVAILABLE_ENGINES` 已知键并按界面顺序归一化；名称空白折叠，同名（忽略大小写）拒绝。
- `profile` 缺失时按 `intensity` 或 `mode` 推导（`intensity` 属于预设则取之；否则 `custom` 模式用 `ultra`、其余用 `fast`）；非法 `profile` 抛“不支持的扫描执行预设”。
- 更新：带 `id` 时原地更新并保留 `created_at`；新建插入列表头部；删除不存在返回明确失败信息。

### 2.2 WebApi / 服务端 / 备份（`api.py` / `server.py` / `ops.py`）

- `WebApi` 新增 `scan_plans_list()`、`scan_plans_save(payload)`、`scan_plans_delete(plan_id)`，分别返回 `{ok, items}` / `{ok, item}` / `{ok, removed, error?}`。
- `start_scan` 在目标校验通过后记录本次**原始请求**的扫描路径与系统项目（`_scan_requested_targets / _scan_requested_categories`），避免把系统项目展开出的成千上万条路径写入历史。
- `_record_scan_history` 新增 `spec: {mode, targets, categories, engines, depth, profile, show_all}`；顶层 `targets` 数量与 `threats`（最多 8 条 path/verdict/score/reasons[:2]）保持兼容。
- `server.py` 的 `_ALLOWED` 新增三个接口，`_ACCESS_PROTECTED` 将 `scan_plans_save / scan_plans_delete` 纳入访问保护。
- `ops.py` 配置备份允许清单与显示标签新增 `data/scan_plans.json`（“扫描方案”）。

## 3. 前端界面（`index.html` / `ux.css` / `app.js`）

### 3.1 扫描方案栏

- `index.html` 在 `#target-chips` 之后、`#recent-paths` 之前新增 `#scan-plans.ux-plan-bar`（`role="group"`、`aria-label="我的扫描方案"`）：`#scan-plan-chips`、`#scan-plan-save`（展开/收起）、隐藏的 `#scan-plan-form`（名称输入 `maxlength=40`、保存/取消）。
- 方案胶囊显示名称与紧凑参数摘要（如 `自定义 · 1 个路径 · 自定义引擎 · 深度 3`），悬停 `title` 给出完整参数；胶囊上的删除按钮即时移除并更新存储。
- 保存流程：空态/已有方案均可“＋ 保存当前”；打开后自动聚焦并全选名称输入框；空名称、同名冲突保留表单并提示；`Esc` 关闭并恢复焦点到保存按钮；扫描进行中禁用方案操作。
- `ux.css` 新增方案栏、胶囊、表单与历史复用样式，沿用低饱和主题变量，窄屏 `760px` 自动换行，支持 `:focus-visible` 描边与 `[hidden]`。

### 3.2 套用与参数精确还原

- 新增 `applyScanSpec(spec, {quiet})`：扫描中拒绝；自定义模式归一路径并去重、按需懒加载系统项目标签（跳过不可用项），替换当前自定义目标与分类；非自定义模式清空分类；套用过程不抢走方案表单焦点（`setMode(mode, { focusInput: false })`）。
- 根据 `spec.intensity` 或历史 `spec.profile + engines + depth` 判定使用预设还是自定义组合；还原引擎勾选、拆解深度、`显示全部`（关闭时同步取消“仅显示干净”），并计算 `state.profileOverride` 保证“自定义引擎 + 原始执行预设”在再次扫描时精确复用。
- `startScan` 允许“仅系统项目无路径”的自定义扫描；请求 `options.profile` 优先取 `state.profileOverride`。`profileOverride` 随既有偏好持久化，用户手动调整强度或引擎时自动清空。
- `window.DreamAVBridge` 追加导出 `loadScanPlans / applyScanSpec / applyPlanById / saveCurrentScanPlan / loadSchedule`。

### 3.3 历史威胁摘要与一键复用

- `renderHistory` 重写：每条历史保留统计与进度条，新增最多 3 个威胁胶囊（`恶意`/`可疑` 标签 + 文件名，悬停给完整路径与前两条原因）；超过 3 条显示 `另有 N 项`；旧记录无摘要且仍有威胁时显示 `共 N 项威胁（旧记录无摘要）`。
- 每行操作区新增“再次扫描”与“存为方案”按钮：`rerunHistoryScan` 套用 `row.spec`（静默）→ 关闭面板 → 直接发起扫描；`saveHistoryAsPlan` 套用配置 → 关闭面板 → 预填 `${配置简称} ${月日 时分秒}` 名称并打开方案表单。
- 旧记录没有 `row.spec` 时两个按钮禁用，悬停说明“旧记录未保存完整扫描参数；0.52.0 起的新扫描支持复用”。

## 4. 新增/调整文件

| 文件 | 说明 |
| --- | --- |
| `dreamav/scan/plans.py` | 新建：扫描方案归一化、持久化、增删改查与数量/长度约束 |
| `dreamav/gui_web/api.py` | 扫描方案 API、历史 `spec`、原始请求目标记录 |
| `dreamav/gui_web/server.py` | 接口白名单与写操作访问保护 |
| `dreamav/gui_web/ops.py` | 配置备份纳入 `data/scan_plans.json` |
| `dreamav/gui_web/webui/index.html` | 方案栏 DOM |
| `dreamav/gui_web/webui/ux.css` | 方案栏与历史复用样式、窄屏适配 |
| `dreamav/gui_web/webui/app.js` | 方案保存/套用/删除、`profileOverride`、历史摘要与复用 |
| `dreamav/__init__.py` | 版本号 `0.51.0 → 0.52.0` |
| `tests/test_scan_plans.py` | 新建：后端 7 项测试 |
| `tests/test_ui_scan_plans_052.py` | 新建：前端静态契约 4 项（含 `ux.js` 保持 0.51.0） |
| `tools/ui_ux_check_052.py` | 新建：无头浏览器真实界面验收 17 项，支持 `--shots` |

## 5. 验证结果

- 静态/后端：`tests/test_scan_plans.py` + `tests/test_ui_scan_plans_052.py` 联合 **10 passed in 2.98s**。
- 联合回归（0.52 新增测试、0.51/0.50/0.49 UI、高级防护、平台闭环 039–041、Guard 内存与内核内存、日志中心、安全套件、隔离安全、AI 助手、定时/历史 API、扫描排除共 18 个测试文件）：**143 passed in 23.30s**。
- `node --check`：`app.js / ux.js` 及全部界面脚本通过。
- 真实界面验收 `tools/ui_ux_check_052.py --shots …`（Edge CDP 1440×1000，临时目录隔离方案/历史存储）：**17/17 PASS**、零运行时 JS 异常。覆盖方案栏空态、保存/摘要与悬停/同名拒绝/删除/一键套用/重载保留、仅系统项目方案可套用并启动、历史威胁胶囊与旧记录禁用、历史“存为方案”预填聚焦并完整保存、历史“再次扫描”按参数发起并真实完成追加带 `spec` 新历史、1100px 窄窗口无横向溢出。
- 既有界面检查无回退：`tools/ui_ux_check_051.py` **20/20 PASS**、`tools/ui_clarity_check.py` **39/39 PASS**、`tools/ui_ux_check.py` **37/37 PASS**、`tools/ui_smoke.py` **78 PASS / 0 FAIL**（最终 `[PASS] Web 界面冒烟全部通过`）。

## 6. 截图与验收产物

- 真实界面截图：`C:\Users\Lenovo\AppData\Local\Temp\ux_shots_052\`（5 张：`01_plan_saved.png` 保存方案后方案栏、`02_plan_applied.png` 同名拒绝与套用、`03_category_plan.png` 仅系统项目方案、`04_history_reuse.png` 历史威胁摘要与复用按钮、`05_history_plan_saved.png` 历史存为方案后三方案并排）。
- 验收日志：`C:\Users\Lenovo\AppData\Local\Temp\ui_ux_check_052_run4.txt`（最终 17/17）；回归日志 `ui_ux_check_051_r052.txt`、`ui_clarity_check_r052.txt`、`ui_ux_check_r052.txt`、`ui_smoke_r052.txt`。

## 7. 0.52.0 主包

见 `CHANGELOG.md` 0.52.0 条目；主包位于 `dist\DreamAV`，版本与 SHA-256 以该条目和实际冻结包验收为准。
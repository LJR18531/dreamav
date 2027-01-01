# DreamAV 0.51.0 连续性与反馈体验层

0.51.0 在 0.50.0 全局体验层基础上继续补齐“操作被打断后如何接回来”的连续性问题：扫描目标不用反复粘贴、慢请求有明确反馈、任何长页面都能一键回到顶部并交还焦点、本地服务断开时自动重试并在恢复后重新装载界面。不涉及扫描引擎、主动防御与驱动后端改动。

## 1. 改动总览

| 连续性短板 | 0.51.0 处理 |
| --- | --- |
| 自定义扫描路径每次都要重新输入 | 记录最近 8 条扫描路径并持久化；未加入当前目标时显示为可点击胶囊，一键加入并聚焦输入框 |
| 请求稍慢时界面像“没反应” | 请求耗时超过 280ms 才在顶部显示 2px 全局进度条，全部结束后自动收起 |
| 主扫描页滑到底只能手动拖回顶部 | 滚动超过 360px 显示“顶部”按钮；点击归零、隐藏并聚焦页面标题 `#scan-title` |
| 详情抽屉内容较长时回到顶部不便 | 详情抽屉滚动超过 180px 显示“顶部”按钮；点击归零并聚焦 `#detail-title` |
| 侧面板回到顶部后焦点落回 body | 0.50 的侧面板“顶部”按钮点击后聚焦 `#panel-title` |
| 本地服务断开后只有空状态里的手动重连 | 顶部断线提示 + 5 秒自动重试 + 手动重试 + 恢复后自动刷新并重新连接 |
| 各体验样式生效顺序不统一 | `ux.css` 调整到 `tools_clean.css` 之后，确保新体验层样式最后加载 |

## 2. 详细实现

### 2.1 最近自定义扫描路径（`app.js` / `index.html` / `ux.css`）

- 新增 `RECENT_PATHS_MAX = 8`；`state.recentPaths` 存入既有偏好键 `dreamav.prefs.v1` 的 `recentPaths` 字段，`savePrefs()` 同步保存，`applySavedPrefs()` 归一化（去空、去重、最多 8 条）并恢复。
- `addCustomTargets()` 记录本次新加入的路径；`rememberRecentPaths()` 按“最近使用在前”重排并去重，写入偏好后刷新最近路径区。
- 仅在**自定义扫描模式**、**未在扫描**、且最近路径**尚未加入当前目标**时显示 `#recent-paths`；每条胶囊显示文件名 + 目录，悬停 `title` 给出完整路径。
- 点击最近路径会调用 `addCustomTargets([path])` 并聚焦 `#path-input`，提示“已把最近路径加入扫描目标”；“清除记录”按钮清空偏好并提示“已清除最近路径记录”。
- `renderTargets()` 与 `setScanning()` 均调用 `renderRecentPaths()`，目标变化或开始扫描时自动刷新/隐藏。

### 2.2 全局慢请求进度条（`app.js` / `ux.js` / `ux.css`）

- `app.js` 新增请求计数 `requestActivity`、`noteRequestStart()/noteRequestEnd()` 与 `emitBusy(active)`，通过 `dreamav:busy` 事件广播 `{ pending, active }`。
- 仅当首个请求持续超过 280ms 时才派发 `active: true`，避免本地快请求造成进度条闪烁；所有请求结束后派发 `active: false`。
- `ux.js` 的 `initGlobalProgress()` 在 `body` 追加 `#global-progress.ux-global-progress`（`aria-hidden` 随状态切换），收到 busy 后显示，结束后延迟 120ms 收起；`ux.css` 用 2px 顶部滑动条与半透明轨道呈现，减弱动效模式下禁用动画。

### 2.3 回到顶部与焦点回标题（`ux.js` / `ux.css`）

- `focusHeading(id)` 为标题补 `tabindex="-1"` 后聚焦（`preventScroll: true`，不支持时回退普通 `focus()`），并去掉标题聚焦描边。
- 侧面板：保留 0.50 的 `#panel-backtop`（阈值 180px，`body.scrollTop > 180`），点击后新增聚焦 `#panel-title`。
- 主扫描页：在 `.stage` 内追加 `#view-backtop.ux-view-backtop`，滚动容器 `#view-scan`（阈值 360px）；侧面板打开、独立窗口模式或详情抽屉打开时自动隐藏；点击归零并聚焦 `#scan-title`。
- 详情抽屉：在 `#detail` 内追加 `#detail-backtop.ux-detail-backtop`，滚动容器 `.detail-body`（阈值 180px）；仅 `detail.is-open` 时显示；点击归零并聚焦 `#detail-title`。
- 通过滚动监听、`MutationObserver`（`body` 的 class / `data-panel`、`#detail` 的 class）与 `resize` 同步按钮显隐、`tabIndex` 与 `aria-hidden`。

### 2.4 本地服务断线守护（`app.js` / `ux.js` / `ux.css`）

- `app.js` 的 `callApi()` 改为通过 `fetchOnce()` 执行：网络异常（`TypeError` 或 `Failed to fetch / NetworkError / Load failed / fetch failed / network`）统一转为 `本地服务连接中断，请确认 DreamAV 仍在运行`（带 `isNetworkError`），派发 `dreamav:connection`（`online: false`、`failStreak`）；收到任意响应后派发 `online: true`。403 `needs_auth` 分支在验证前后各执行一次 `fetchOnce()`。
- `ux.js` 的 `initConnectionGuard()` 在 `body` 追加 `#conn-banner.ux-conn-banner`（`role="status"`、`aria-live="polite"`、默认 `hidden`），仅在页面已就绪（`documentElement.dataset.ready === 'true'`）后响应离线，450ms 防抖。
- 断线提示：“与本地服务的连接已中断，正在自动重试…”；每 5 秒自动调用 `DreamAVBridge.callApi('get_status')` 重试，也可点“立即重试”；重试期间按钮禁用并显示“重试中…”，失败显示“连接仍未恢复（第 N 次重试），5 秒后继续自动重试…”。
- 恢复路径（任一 `online: true` 事件或重试成功）：进入恢复态 `.is-ok`，文案“连接已恢复，正在重新加载界面…”，隐藏重试按钮，Toast“本地服务连接已恢复”，900ms 后 `location.reload()` 重新装载界面；新页面自动重建连接。
- 并发保护：手动重试的 `callApi` 若在后台定时请求已先恢复连接之后才失败，`attemptReconnect` 的 catch 直接返回，不再用失败文案覆盖恢复态。
- 暴露 `window.DreamAVUx.retryConnection`，供自动化验收或后续诊断调用。

### 2.5 资源加载顺序与版本

- `index.html`：`#target-chips` 后新增 `<div class="ux-recent-paths" id="recent-paths" aria-label="最近使用的扫描路径" hidden></div>`；`ux.css` 从 `clarity.css` 后移动到 `tools_clean.css` 之后（顺序：`style.css → enhancements.css → minimal.css → refined.css → advanced_suite.css → log_center.css → polish.css → clarity.css → guard_clean.css → tools_clean.css → ux.css`）。
- `ux.js` 重写为 0.51.0（`window.DreamAVUx.version = '0.51.0'`），`dreamav/__init__.py` 版本升至 `0.51.0`。

## 3. 新增/调整文件

| 文件 | 说明 |
| --- | --- |
| `dreamav/gui_web/webui/app.js` | 最近路径持久化与渲染、请求活动计数、连接事件、`fetchOnce` 与网络错误文案 |
| `dreamav/gui_web/webui/ux.js` | 0.51.0 全局体验层：三处回到顶部、全局进度条、断线守护与恢复刷新 |
| `dreamav/gui_web/webui/ux.css` | 最近路径胶囊、主视图/详情回顶、进度条、断线横幅、响应式与减弱动效 |
| `dreamav/gui_web/webui/index.html` | 新增 `#recent-paths`，调整 `ux.css` 加载到最后 |
| `dreamav/__init__.py` | 版本号 `0.50.0 → 0.51.0` |
| `tests/test_ui_ux_051.py` | 新建：0.51.0 静态契约测试（5 项） |
| `tools/ui_ux_check_051.py` | 新建：无头浏览器真实界面体验验收（20 项，支持 `--shots` 输出截图） |

## 4. 验证结果

- 静态契约 `tests/test_ui_ux_051.py`：**5 passed**；与 `test_ui_ux_050.py`、`test_ui_clarity_049.py` 联合 **16 passed in 1.18s**。
- 联合回归（新增 0.51 静态契约 + 0.50 全套 UI/高级防护/平台闭环/Guard 内存/日志中心/安全套件/隔离安全/AI 助手共 13 个测试文件）：**124 passed in 27.07s**。
- `node --check`：`app.js / ux.js` 及全部界面脚本均通过。
- 真实界面验收 `tools/ui_ux_check_051.py --shots …`：**20/20 PASS**、零运行时 JS 异常；修复断线恢复并发竞争后连续 4 次运行均 20/20，最终归档运行 20/20。覆盖最近路径写入/重载保留/排序/一键复用/清除、慢请求进度条显隐、主视图与详情抽屉回顶及焦点、侧面板回顶焦点、断线提示、手动重试失败计数与恢复自动刷新重连。
- `tools/ui_ux_check.py`（0.50 体验验收）：**37/37 PASS**（无回退）。
- `tools/ui_clarity_check.py`：**39/39 PASS**（0.49 信息架构无回退）。
- `tools/ui_smoke.py`：**78 PASS / 0 FAIL**，最终 `[PASS] Web 界面冒烟全部通过`。

## 5. 截图与验收产物

- 真实界面截图：`C:\Users\Lenovo\AppData\Local\Temp\ux_shots_051\`（5 张：`01_recent_paths.png`、`02_global_progress.png`、`03_view_backtop.png`、`04_detail_backtop.png`、`05_connection_banner.png`）。
- 日志：`C:\Users\Lenovo\AppData\Local\Temp\ui_ux_check_051.txt`、`ui_ux_check_050_recheck.txt`、`ui_clarity_check_051.txt`、`ui_smoke_051.txt`、`pytest_regress_051.txt`。

## 6. 0.51.0 主包

见 `CHANGELOG.md` 0.51.0 条目；主包位于 `dist\DreamAV`，版本与 SHA-256 以该条目和实际冻结包验收为准。
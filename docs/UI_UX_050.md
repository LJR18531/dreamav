# DreamAV 0.50.0 全局体验层（UX）

0.50.0 在 0.49.0 的减法信息架构上继续推进，不改动扫描、主动防御与驱动后端，只围绕日常使用中最容易打断操作的体验短板进行统一治理：提示不丢失、确认不连环、焦点不迷路、状态不误读、常用入口可快速再次到达。

## 1. 改动总览

| 体验短板 | 0.50.0 处理 |
| --- | --- |
| 连续操作时后一条 Toast 直接覆盖前一条 | Toast 2.0 堆叠（最多 4 条、同文案去重、独立计时、悬停/聚焦暂停、关闭按钮、进度条） |
| 启动主动防御连续弹多个确认框 | 高影响项合并为一次确认；询问模式自动切换与防护模式变更并入清单 |
| 确认框按 Esc 把下层侧面板也关掉、关闭后焦点丢失 | 焦点圈定在取消/确认之间、Esc 阻止穿透、关闭后恢复触发焦点 |
| 未启动状态仍显示绿色徽标 | `is-on / is-ok / is-off / is-busy / is-warn` 分态显示；未启动为灰点，未知/清理未确认为警告色 |
| 防护组件已跳过仍显示“暂不（本次跳过）” | 已就绪、已跳过或向导未就绪时隐藏该按钮 |
| 命令面板每次都要重新找常用命令 | 最近使用最多 5 条，空查询时置顶“最近使用”分组；关闭后焦点回触发按钮 |
| 工具箱每次都要重新找刚用过的工具 | “最近使用”最多 4 个，搜索时自动让位给搜索结果 |
| 长侧面板滚到底只能手动拖回顶部 | 滚动超过 180px 出现右下角“顶部”按钮；关闭侧面板/详情后焦点回到入口 |
| 本地服务启动失败时只能刷新页面 | 空状态提供“重新连接本地服务”按钮，连接恢复后自动隐藏 |
| 快捷键藏在帮助里不可查 | 设置 → 常规增加折叠的快捷键说明卡（`Alt+1..5`、`Ctrl+K`、`Ctrl+F`、`Esc`） |
| 键盘焦点不可见、动画无法减弱 | 全局 `:focus-visible` 描边、`prefers-reduced-motion` 下关闭过渡/动画、760px 以下窄屏适配 |

## 2. 详细实现

### 2.1 Toast 2.0（`index.html` / `app.js` / `ux.css`）

- 旧单条 `#toast` 替换为 `#toast-stack.toast-stack`（`role="region"`、`aria-label="操作提示"`、`aria-live="polite"`、`aria-relevant="additions"`），保持 `window.DreamAVBridge.toast` 入口不变。
- 生命周期：`success 3200ms`、`info 3400ms`、`warn 4600ms`、`error 6200ms`；`TOAST_MAX=4`；同文案同颜色去重并刷新已有条目；鼠标悬停或键盘聚焦暂停计时，离开后恢复剩余时间。
- 每条提示包含语义色条、消息文本、关闭按钮与进度条；淡出后从 DOM 移除。`ux.css` 在减弱动效模式下把进度条静态化。

### 2.2 确认框焦点与 Esc 守卫（`app.js` / `ux.css`）

- `webSecureConfirm` 打开时记录 `previousFocus` 并把初始焦点放在取消按钮；`Tab/Shift+Tab` 只在取消与确认之间循环；聚焦取消时按 Enter 仍返回取消（避免误触高影响操作）；Esc 返回取消并 `stopPropagation`。
- 关闭后 180ms 把焦点还给触发确认的控件（若仍存在）；全局侧面板 Esc 监听遇到 `.confirm-overlay` 直接返回，修复 Esc 同时关闭下层侧面板的问题。
- `.confirm-body` 支持 `max-height: min(48vh, 380px); overflow-y: auto;`，容纳合并后的多条高影响说明。

### 2.3 主动防御启动合并确认（`app.js`）

- `startGuard` 将“询问模式自动切防护模式”“切换防护模式”“行为链”“自适应熔断”“敏感动作阻断”“内存自动清除”“R0 阻止”“注册表 R0 写前阻断”“关键进程句柄保护”“横向/暴破封禁”等影响项合并成一个 `impacts` 列表，只调用一次 `secureConfirm('启动主动防御', …, '启用并启动' / '启动', impacts.length > 0)`。
- 询问模式自动切换时确认按钮为“启用并启动”，确认通过后才同步 `#guard-mode` 下拉框并启动；取消时界面与后端状态保持一致。成功 Toast 会附注“已自动切换到防护模式”。

### 2.4 状态徽标与防护组件（`app.js` / `guard_clean.css`）

- `renderGuardStatus` 统一设置 `is-on / is-ok / is-off / is-busy / is-warn` 与 `title` 说明：未启动为灰点，运行/就绪为绿点，加载为蓝色，清理未确认/未知为警告色，避免“灰状态 + 绿点”的误导。
- `loadOnboarding` 在防护组件已就绪、已选择跳过或向导不可用时隐藏重复的“暂不（本次跳过）”按钮。

### 2.5 命令面板与工具箱最近使用（`enhancements.js` / `clarity.js` / `ux.css`）

- 命令面板：`dreamav.paletteRecent.v1` 记录最多 5 条本地命令；空查询时置顶“最近使用”分组并标注 `最近`；运行本地命令前写入记录；关闭后恢复 `palette.previousFocus`。
- 工具箱：`dreamav.toolboxRecent.v1` 记录最多 4 个入口；在首个分组前动态插入“最近使用”分区，复用原入口标题/图标/副标题并兼容 i18n；搜索时隐藏最近分区，清空搜索恢复；不改变原始 12 个入口的统计与结构。

### 2.6 回到顶部与焦点恢复（`ux.js` / `app.js`）

- `ux.js` 为 `#side-panel` 动态追加 `#panel-backtop`（“顶部”，`tabIndex=0`、`aria-hidden` 随状态切换）；仅当侧面板打开且 `.panel-body.scrollTop > 180` 时显示；点击平滑滚回顶部（减弱动效下瞬间滚动）。
- `closePanel` 在焦点位于面板内时把焦点交还当前激活的 `.rail-btn`；`openDetail / closeDetail` 记录并恢复 `detailReturnFocus`，键盘用户关闭详情后不会丢焦点。

### 2.7 连接失败重试与快捷键说明（`index.html` / `app.js` / `ux.css`）

- 空状态中提供默认隐藏的 `#retry-connection`（“重新连接本地服务”），`boot()` 失败时显示，点击重新加载；连接成功或进入空闲态时隐藏。
- 设置 → 常规新增折叠 `<details id="settings-shortcuts">`，列出 `Alt+1..5`、`Ctrl+K`、`Ctrl+F`、`Esc` 四组快捷键与说明，`summary` 可键盘操作。

### 2.8 无障碍与响应式（`ux.css`）

- 全局 `:focus-visible` 使用主题强调色 2px 描边与 2px 偏移；`prefers-reduced-motion: reduce` 下关闭全局过渡/动画并禁用 Toast 进度动画；`max-width: 760px` 对窄屏边距和按钮排列做适配。
- 1100px 窗口下工具箱、设置页无横向溢出（`scrollWidth <= clientWidth`）。

## 3. 新增/调整文件

| 文件 | 说明 |
| --- | --- |
| `dreamav/gui_web/webui/ux.css` | 新建：Toast 2.0、确认框滚动区、回到顶部按钮、快捷键卡、焦点可见、减弱动效、窄屏样式 |
| `dreamav/gui_web/webui/ux.js` | 新建：侧面板回到顶部按钮（`window.DreamAVUx.version = '0.50.0'`） |
| `dreamav/gui_web/webui/index.html` | Toast 容器、重试按钮、快捷键说明卡、引入 `ux.css/ux.js` |
| `dreamav/gui_web/webui/app.js` | Toast 2.0、确认框焦点管理、主动防御合并确认、状态徽标、向导按钮去重、详情/面板焦点恢复、重连按钮 |
| `dreamav/gui_web/webui/enhancements.js` | 命令面板最近使用与焦点恢复 |
| `dreamav/gui_web/webui/clarity.js` | 工具箱最近使用分区 |
| `tests/test_ui_ux_050.py` | 新建：0.50.0 静态契约测试 |
| `tools/ui_ux_check.py` | 新建：无头浏览器真实界面体验验收（37 项，支持 `--shots` 输出截图） |

## 4. 验证结果

- `tests/test_ui_ux_050.py`：**5 passed**；与 `test_ui_clarity_049.py`、`test_advanced_security.py`、`test_platform_closure_039/040/041.py`、`test_guard_memory.py`、`test_guard_kernel_memory.py`、`test_log_center.py`、`test_security_suite.py`、`test_ui_isolation_security.py`、`test_guard_ai_assistant.py` 联合回归 **119 passed in 33.05s**。
- `node --check`：`app.js / enhancements.js / clarity.js / ux.js / guard_clean.js / log_center.js` 全部通过。
- `tools/ui_ux_check.py --shots …`：**37/37 PASS**，零运行时 JS 异常；真实检查 Toast 堆叠/去重/上限/暂停/关闭、合并确认、未启动灰色徽标、最近命令、工具箱最近使用与再次打开、回到顶部、面板/详情焦点恢复、快捷键卡片、1100px 窄窗口无横向溢出、`prefers-reduced-motion` 生效。
- `tools/ui_clarity_check.py`：**39/39 PASS**（0.49.0 界面减法无回退）。
- `tools/ui_smoke.py`：**78 PASS / 0 FAIL**，最终 `[PASS] Web 界面冒烟全部通过`（含主动防御真实启停与 finally 兜底停止）。
- 源码版本 `python -m dreamav --version` → `DreamAV 0.50.0`。

## 5. 截图与验收产物

- 体验验收截图：`C:\Users\Lenovo\AppData\Local\Temp\ux_shots_050\`（9 张，含 Toast 堆叠、合并确认、未启动徽标、命令面板最近使用、工具箱最近使用、回到顶部、快捷键卡片、1100px 窄窗、深色首页）。
- 完整日志：`C:\Users\Lenovo\AppData\Local\Temp\ui_ux_check_050.txt`、`ui_clarity_check_050.txt`、`ui_smoke_050.txt`、`pytest_regress_050.txt`。

## 6. 0.50.0 主包

见 `CHANGELOG.md` 0.50.0 条目；主包位于 `dist\DreamAV`，版本与 SHA-256 以该条目和实际冻结包验收为准。
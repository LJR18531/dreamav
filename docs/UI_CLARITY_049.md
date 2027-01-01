# DreamAV 0.49.0 界面减法（Clarity）说明

## 1. 重构目标

0.48.x 把大量防护能力直接堆在首页、主动防御页和侧边栏，导致入口重叠、低频选项占据首屏、页面滚动高度过长。0.49.0 只做信息架构与视觉层减法：

- 不删除既有功能、不改变后端 API 与扫描/防护行为、不重命名任何既有 DOM ID 或事件；
- 左侧导航从多入口收敛为 **5 个一级入口**；
- 默认使用 **标准模式**，只展示高频状态与操作；高级选项折叠或收进工具箱，随时可展开；
- 提供 **专家模式**，一键自动展开全部折叠区，适合调试与规则调优；
- 所有工作区页签、模式选择与折叠状态在切页、关闭面板、刷新后保持可预期。

实现集中在独立的前端层，不改动后端业务模块：

| 文件 | 作用 |
| --- | --- |
| `dreamav/gui_web/webui/clarity.css` | 导航、工作区栏、页内标签、工具箱、设置页、折叠控件与标准/专家模式样式 |
| `dreamav/gui_web/webui/clarity.js` | 模式切换、页内标签记忆、工具箱搜索与折叠、主动防御折叠、AI 卡片归位、快捷键 |
| `dreamav/gui_web/webui/index.html` | 5 入口侧栏、工作区容器、工具箱/设置页与资源引入 |
| `dreamav/gui_web/webui/app.js` | `openWorkspace/openPanel/closePanel` 路由、页签记忆、切页后台任务清理、Bridge 扩展 |
| `dreamav/gui_web/webui/enhancements.js` | 命令面板新增“入口 / 工具 / 设置”类本地命令 |
| `dreamav/gui_web/webui/advanced_suite.js` | 多语言切换时同步更新工具箱内套件/高级防护入口文案 |

加载顺序（保持既有扩展钩子可覆盖）：

- CSS：`style.css → enhancements.css → minimal.css → refined.css → advanced_suite.css → log_center.css → polish.css → clarity.css`
- JS：`app.js → log_center.js → enhancements.js → security_suite.js → advanced_suite.js → clarity.js → guard_clean.js`

## 2. 一级入口与页内导航

| 快捷键 | 一级入口 | 包含的工作区页签 | 说明 |
| --- | --- | --- | --- |
| `Alt+1` | 安全扫描 | 首页 | 主动防御/上次扫描/历史威胁三张概览卡（标准模式隐藏第 4 张白签名库卡）、扫描动作区与结果区不变 |
| `Alt+2` | 主动防御 | 概览 / 病毒防御 / 驱动后端 / 网络 / ETW / 规则中心 | 概览首屏按“防护体检 → 防护策略 → 防护组件/待处理/事件 → 更多状态”排序；切换分区自动回到顶部 |
| `Alt+3` | 工具箱 | 12 个工具子页 | 顶部提供搜索框；子页显示“← 返回工具箱”与所属工作区眉标 |
| `Alt+4` | 日志与报告 | 日志中心 / 时间线 / 报告 / 计划与历史 | 记住上次停留的页签（`dreamav.logsTab.v1`） |
| `Alt+5` | 设置与关于 | 常规 / AI 配置助手 / 关于 | 记住上次停留的页签（`dreamav.settingsTab.v1`） |

快捷键在输入框、文本域、下拉框或可编辑区域内不触发；`Alt+1` 会关闭当前次级面板返回扫描首页。

### 2.1 主动防御

- 左侧分段条只保留 6 个页签，宽度收敛，不再拉满整行。
- 概览默认仅显示：防护体检、防护策略、防护组件/待处理/事件，以及“更多状态与访问保护”折叠按钮；原先常驻的访问保护、防护态势、运行详情 3 张卡收进该折叠区。
- 防护策略保留核心开关（规则档位、模式、系统加固、事件日志、8 个核心防护模块与启动/停止/刷新）；行为链规则、R0 联动、自适应熔断、爆破与横向防护、监控目录等收进“显示高级选项”。
- 病毒防御分区只显示 `amsi-card`、`memory-card`、`enhanced-defense-card`。
- 规则中心分区包含 `guard-protected-card`、`guard-rules-card` 与增强规则工作台 `rule-studio-card`。
- 切换分区时折叠区自动复位、滚动位置归零；实时加载期间不会闪出全部卡片。

### 2.2 工具箱（12 个入口）

| 分组 | 入口 |
| --- | --- |
| 常用（默认展开） | 隔离区、启动项管理、网络控制、信任区 |
| 防护与隐私（默认折叠） | 高级文件保护、安全体验中心、高级防护中心、恶意网址库 |
| 深度分析（默认折叠） | 威胁溯源、引擎详情、烛龙引擎、SandboxCatch |

- 搜索同时匹配标题与关键词（如输入“启动项”只保留启动项管理），无结果展示空状态，清空按钮恢复分组。
- 专家模式自动展开全部折叠分组；标准模式在无搜索词时恢复默认折叠。
- 原先左栏的“套件”“高级防护”入口迁入工具箱，子页顶部有“← 返回工具箱”。

### 2.3 安全体验中心与高级防护中心

- 安全体验中心分两组页签：
  - 场景与效率：场景模式、文件解锁、通知与免打扰、右键管理；
  - 数据与隐私：保险库、邮件保护、网址管理、隐私清理。
  - 记忆键：`dreamav.suiteTab.v1`。
- 高级防护中心分 4 组页签并记住上次选择（`dreamav.advTab.v1`）：
  - 常用防护：`install`、`exec`、`zerotrust`；
  - 系统控制：驱动控制、敏感操作、日志、密码保护、爆破防护、启发式、零日、加速、OEM；
  - 网络与隐私：流量、抓包、加密流量、网页、密码、身份、清理、扩展；
  - 界面语言：仅多语言卡片。
- 高级防护总览卡里的能力自检清单默认折叠，只保留一行状态摘要；专家模式自动展开。

### 2.4 设置与关于

- 常规页提供“界面模式（标准 / 专家）”“主题（白天 / 黑夜）”、重新打开首次使用向导、重新查看界面导览、驱动后端入口。
- 原位于主动防御/首页的 **AI 配置助手** 卡片移入独立的“AI 配置助手”页签，原有按钮、事件与后端 API 不变。
- 关于页保留项目目录、日志文件、报告目录、资源管理器右键扫描、界面设置等全部既有功能。

## 3. 标准模式与专家模式

- 持久化键：`dreamav.uiMode.v1`，首次启动默认 `standard`。
- 启动时由 `index.html` 内联脚本读取并写入 `<html data-ui-mode>`，避免首屏闪烁；`clarity.js` 接管切换与联动。
- **标准模式**：
  - 首页安全概览仅 3 张卡（隐藏白签名库卡）；
  - 隐藏旧顶栏菜单与调试检查按钮；
  - 主动防御“更多状态/高级选项”、工具箱低频分组、高级防护能力自检均默认折叠。
- **专家模式**：
  - 自动展开主动防御折叠区、工具箱全部折叠组与高级防护能力自检；
  - 其他工作区布局不变，仅增加可见信息密度。
- 模式切换后派发 `dreamav:uimode` 事件，供后续扩展监听；`DreamAVClarity.getMode()` / `setMode()` 可用于程序化读写。

## 4. 命令面板与兼容接口

- 命令面板新增本地命令：打开工具箱、打开设置与关于、打开高级防护中心、打开安全体验中心、打开高级防护中心（文件保护）、切换标准/专家模式；原有“打开某面板”命令继续通过 `DreamAVBridge.openPanel` 跳转并落到对应工作区高亮。
- `window.DreamAVBridge` 扩展：`openWorkspace(name)`、`openPanel(name)`、`closePanel()`；`openPanel` 会按 `WORKSPACE_OF_PANEL` 自动展开所属工作区并高亮左侧入口。
- 保留全部既有调试入口：`__dreamavOpenWorkspace`、`__dreamavOpenPanel`、`__dreamavOpenGuardTab`、`__dreamavCurrentPanel`。
- 切换面板时 `stopPanelTasksFor(nextName)` 停止上一工作区的轮询定时器（主动防御刷新、日志流等），避免后台继续占用资源。
- 独立窗口模式 `WINDOW_PANEL_MAP.settings` 指向新的 `settings` 页签；`closePanel()` 恢复扫描入口并清除工作区栏。

## 5. 验收

### 5.1 静态契约

`python -m pytest tests/test_ui_clarity_049.py` → **6 passed**：校验 5 个一级入口及旧导航移除、工作区页签与记忆键存在、`DreamAVBridge` 新接口、工具箱/高级防护/安全体验分组、模式切换与快捷键、资源加载顺序。

### 5.2 真实无头界面验收

`python tools/ui_clarity_check.py --shots <目录>`：使用真实 `ApiServer`（带会话令牌）与临时 Edge profile，在 1440×1000 视口下逐项操作 DOM 并检查可见性/尺寸/滚动位置，最终 **39/39 PASS**、零运行时 JS 异常。覆盖：

- 左栏恰好 5 个入口与标准模式提示；
- 标准模式首页 3 张概览卡、隐藏旧顶栏菜单；
- 主动防御首屏卡片集合、紧凑分段条、卡片视觉顺序、两处折叠默认态、概览滚动高度收敛、展开交互、病毒防御 3 卡、切分区滚动归顶、规则中心增强工作台；
- 工具箱唯一视图、12 入口、低频组默认折叠、搜索定位启动项、子页返回栏；
- 安全体验中心两组切换、返回工具箱；
- 高级防护常用 3 卡、自检折叠/展开、界面语言只留多语言卡；
- 设置三页签、眉标不重复、深色主题、专家模式写入与自动展开、AI 卡片归位、关于页；
- 日志四页签与时间线记忆；
- `Alt+2 / Alt+3 / Alt+5 / Alt+1` 切换与返回首页。

### 5.3 回归与冒烟

- 相关 Python 回归（高级防护、平台闭环 0.39–0.41、主动防御内存与内核内存、日志中心、安全体验、UI 隔离、Guard AI 助手）**108 passed**；加入新增 6 项后 **114 passed**。
- `node --check app.js / enhancements.js / clarity.js / advanced_suite.js` 全部通过。
- `tools/ui_smoke.py`：同时修复了三个与 0.49 安全/界面现状不符的旧假设——启动地址改用 `ApiServer.launch_url`（必须带 `#r0-session` 会话令牌，否则全部 API 显示未连接）、启动项检查改用增强列表 `#enh-s-list .enh-startup-row`、停止主动防御检查改为验证页面确认流程（提交后仍需核心进程在独立安全桌面二次确认，无头环境无法操作该桌面；finally 中直连 `guard_stop` 兜底清理）。最终 **78 PASS / 0 FAIL**。

### 5.4 0.49.0 主包

由 `packaging/build.ps1 -NoZip -IncludeDrivers` 构建，产物位于 `dist\DreamAV`：

- 646 个文件 / 332.62 MB（348,773,992 字节）；`DreamAV.exe` 15,878,563 字节，SHA-256 `4CD8C5686D9647CA2348EE64807F5786D46BECFCC4EB4AB421E3AC22A4C77E98`；
- `driver_payload_status(project_root=dist\DreamAV)`：`ok=True, missing=[]`；
- 包内 `_internal\dreamav\gui_web\webui\` 下的 `clarity.js`、`clarity.css`、`index.html`、`app.js`、`enhancements.js`、`advanced_suite.js` 与 `docs\UI_CLARITY_049.md` 哈希均与源码一致；
- 冻结包 `DreamAV.exe --version` 输出 `DreamAV 0.49.0`（无 stderr）；`status` 返回 14,702 字节合法 JSON（30 个顶层键，`version=0.49.0`）；`scan C:\Windows\System32\notepad.exe --json` 首次运行 `verdict=clean`、`elapsed_ms=91.64`，再次运行命中磁盘缓存 `elapsed_ms=0.05`；
- 验收生成的 `data\logs\dreamav.log`、`data\cache\.cache_key`、`data\cache\verdicts.jsonl` 已清理，`data\cache\enzyme` 保留为空目录。完整记录见 `CHANGELOG.md` 的 0.49.0 条目。

## 6. 已知边界

- 本次是展示层与路由层重构，不引入新后端能力；驱动、规则包、检测引擎版本与 0.48.2 相同。
- 旧版截图/验收脚本中依赖旧侧栏选择器（`.rail-btn[data-panel=...]`）的步骤已迁移到 `window.DreamAVBridge.openPanel(...)` 或新工作区选择器；如外部脚本仍直接点击旧选择器，需要同步更新。
- 标准模式隐藏的卡片只是 CSS 隐藏，DOM 与事件完整保留；需要自动化读取时可在专家模式或直接查询 DOM。
# 跨模块实用功能增强（威胁溯源之外）

2026-12-19

## 目标

在威胁溯源完成之后，补齐其余模块的高频运维与安全处置能力，重点是「隔离区自动清理必须完全由用户手动配置、绝不误删」：

- 隔离区：手动开关 + 手动天数的自动清理、过期预览、批量还原（默认拒绝覆盖）、批量删除；
- 启动项：风险评分与标签、风险/状态筛选、排序、批量启用/禁用、加入扫描；
- 信任区：分类（文件 / 仅哈希）、永久 / 临时信任（TTL）、路径失效与内容变化检测、失效清理；
- 全局命令面板（`Ctrl/⌘+K`）：页面跳转 + 跨模块搜索（溯源、规则、启动项、隔离区）；
- 一键应急处置剧本：按固定顺序预览并执行安全处置动作，写审计与历史；
- 规则中心：近 N 天命中统计、误报反馈、关联到威胁溯源；
- 网络外联：风险评分、筛选/排序、快速封禁 IP / 程序 / 结束进程；
- 时间线：关键事件标记、备注、仅看关键标记、摘要统计；
- 定时安全报告：计划配置、立即生成、周期对比、历史快照；
- 配置备份与恢复：白名单导出、SHA-256 校验、差异预览、恢复前自动安全备份；
- 扫描结果：误报标记、排序、批量处置；最近操作审计。

## 关键安全语义：隔离区自动清理

用户明确要求：「自动清理要是手动设置的，可以手动设置天数或开关（别清错了！）」。实现遵循以下约束：

1. **默认关闭**：`data/quarantine/auto_clean.json` 缺省为 `enabled=false`、`days=30`；不会自行开启。
2. **保存设置不删任何文件**：`quarantine_auto_clean_set(enabled, days)` 只写配置并记录审计，返回 `deleted=0`；前端保存后提示「未删除任何文件」。
3. **天数手动校验**：仅接受 `1–3650` 的整数；`0`、负数、小数、非数字、布尔值均返回明确错误，不改变旧配置。
4. **开启时刻保护旧条目（`enabled_at`）**：每次从关闭切换为开启时写入 `enabled_at`。自动清理只处理「隔离时间 ≥ `enabled_at`」且已超过保留天数的新条目；开启前已存在的旧条目全部标记为「开启前旧条目（仅手动清理）」，即使过期也不会被自动删除。
5. **自动清理候选与实际删除分离**：`quarantine_auto_clean_preview` / `dry_run` 只统计与展示候选；真正执行 `auto_clean_run(dry_run=False, confirm=True, trigger="auto")` 仅在 `enabled=true` 时清理开启后新隔离且过期的条目，并受后台每小时检查节流限制（`auto_clean_tick`）。
6. **手动清理明确确认**：手动清理（`trigger="manual"`）可以清理全部过期条目（包括受保护的旧条目），但必须先预览；确认框明确告知将永久删除 N 条、其中 M 条是开启自动清理前已存在的旧条目，用户再次确认后才删除。前端先 `dry_run` 预览 → `secureConfirm` → 再确认执行。
7. **绝不触碰非过期条目**：所有清理只按保留天数判断，不清理未过期样本。

## 各模块功能

### 1. 隔离区批量管理 + 手动自动清理

- 统计卡：隔离条目、已过期、自动清理候选、开启前受保护、占用空间。
- 列表：搜索（文件名 / 路径 / SHA-256 / 判定）、判定筛选、排序（最新 / 最早 / 判定 / 大小）、行内标签（判定、过期/未过期、后量子混合加密、开启前旧条目）。
- 自动清理配置：开关 + 保留下拉/输入（1–3650 天）+ 「保存设置」；「预览过期项」「清理自动项…」「清理全部过期项…」。
- 批量还原：全量预检 → 解密校验 → 默认拒绝覆盖（目标已存在则该条失败并保留在隔离区）→ `open("xb")` 原子写；成功还原后从隔离区移除该条目的加密副本与索引，失败条目保持原位。
- 批量删除：必须确认，只删隔离副本，不动还原目标。
- 后端：`dreamav/gui_web/ops.py`（`auto_clean_config/set/preview/run/tick`、`quarantine_list_enhanced`、`quarantine_batch`）。

### 2. 启动项风险标签与批量启停

- `startup_enhanced(query, status, risk, sort)`：返回启动项 + 风险评分 / 级别（严重 / 高危 / 中危 / 低危 / 无）/ 风险标签（用户可写目录、未签名/无法验证、常见启动位置等）/ 可否禁用 / 是否需要管理员。
- 统计卡：启动项总数、有风险、严重、高危、目标不存在；支持风险筛选、状态筛选、搜索、风险/名称/类型排序。
- 批量禁用/启用带确认框；部分失败返回首条错误；「全部加入扫描」将存在且启用的目标交给扫描页。
- 后端：`dreamav/scan/startup.py`（`enrich_startup_items`）、`ops.startup_enhanced` / `startup_batch`、`api.startup_enhanced` / `startup_batch`。

### 3. 信任区分类 / 临时信任 / 失效清理

- `trust_enhanced(query, kind, status, sort, limit)`：对 17 万+ 条信任记录做服务端过滤与分页式截断；返回总数、文件信任、仅哈希、临时信任、路径失效 / 变化计数。
- 元数据扩展：`data/ops/trust_meta.json` 记录分类、TTL 过期时间、备注；临时信任到期后读取时自动撤销并写审计。
- 添加信任：可浏览选择文件、永久或 1 小时 / 24 小时 / 7 天 / 自定义小时，附备注；文件信任校验内容哈希；路径失效或内容变化展示「路径失效」。
- 清理失效 / 过期：先预览（范围：全部 / 仅失效 / 仅过期 / 失效+过期）再确认清理，只移除信任记录。
- 后端：`dreamav/trust/store.py`（`remove_many`）、`ops.trust_enhanced` / `trust_cleanup`、`api.trust_enhanced` / `trust_cleanup`、`api._trust_meta_apply`。

### 4. 全局命令面板

- `Ctrl/⌘+K` 或顶栏按钮打开；支持静态页面/功能命令（威胁溯源、规则中心、网络外联封禁、隔离区、信任区、启动项、时间线、报告、扫描等）与 `global_search(query)` 结果（溯源案件、规则、启动项、隔离区条目）。
- 键盘上下选择、Enter 执行、Esc 关闭；确认框打开时让出快捷键，避免抢焦点；搜索结果带模块徽标。
- 后端：`ops.global_search` / `api.global_search`。

### 5. 一键应急处置剧本

- `incident_playbook_preview(trace_id, ...)`：根据案件与实时状态生成固定顺序动作：挂起进程 → 结束进程 → 隔离样本文件 → 封禁外联 IP/程序 → 禁用关联启动项 → 导出证据包 ZIP → 案件标记处理中并写备注。
- 每个动作返回 `available` / `reason` / `default_selected` / `risk`；不可用动作禁选并说明原因；系统关键进程与 DreamAV 自身路径受保护，拒绝终止/隔离。
- 执行前预览 + 确认框（统一样式确认框层级高于剧本弹窗）；执行结果逐动作展示成功/失败、记录编号、证据路径；历史保存在 `ops_audit` 同目录的剧本历史中。
- 后端：`ops.incident_playbook_*`、`api.incident_playbook_preview` / `incident_playbook_execute` / `incident_playbook_history`。

### 6. 规则命中统计与误报反馈

- `guard_rule_stats(days=7)`：读取 `data/logs/guard.jsonl` 统计每个规则命中次数与拦截/告警/放行分布；规则中心顶部展示命中统计条。
- 规则卡片显示命中 chip；支持「标记误报 / 取消误报」与备注；误报规则在统计条中单独计数；「关联溯源」跳转威胁溯源并按规则 ID 搜索。
- 后端：`ops.guard_rule_stats` / `guard_rule_feedback`、`api.guard_rule_stats` / `guard_rule_feedback`。

### 7. 网络外联风险评分 / 筛选 / 快捷封禁

- `network_enhanced(query, risk, sort, ...)`：本地出站/入站/监听连接评分（用户可写目录、未签名、脚本宿主外联、高风险端口、公网地址等），返回风险分、级别、标签、进程路径与协议。
- 默认关闭 WFP 状态显式查询（`check_wfp=False`），面板加载约 0.03–1.5 秒；支持按风险筛选、排序、搜索、定位。
- 快速封禁 IP（使用远端地址与端口、协议）与封禁程序（调用既有防火墙封禁能力并二次确认）；结束进程需确认；5 秒自动刷新仅在网络标签可见时开启。
- 后端：`ops.network_enhanced`、`api.network_enhanced` / `network_quick_block`。

### 8. 时间线关键标记与摘要

- 时间线摘要 chips：当前条数、关键标记数、严重/高危计数、规则 TOP、进程 TOP。
- 每条事件支持标记/取消关键标记、填写备注；「仅看关键标记」服务端过滤参数 `markedOnly`；标记持久化且与时间线索引关联。
- 后端：`ops.timeline_mark` / `timeline_marks`；`api.timeline_events` 扩展 `markedOnly`；`webui/enhancements.js` 装饰列表与按钮。

### 9. 定时安全报告与周期对比

- `report_schedule_set(enabled, frequency, time, weekday)`：支持每日 / 每周计划，保存下次运行时间；可关闭。
- 立即生成并对比：调用既有安全报告生成器，保存评分快照到历史；再次生成显示与上次的评分、隔离区、信任区、外联连接、启动项数量变化。
- 后台调度器在 `_scheduler_extensions_tick()` 中检查计划并自动生成（每分钟节流重试）；前端显示已启用状态与下次运行时间、报告历史列表。
- 后端：`ops.report_schedule_*` / `report_history_*`、`api.report_schedule_get/set/run_now` / `report_history`。

### 10. 配置备份与恢复 + 操作审计

- 备份白名单：`config.json`、规则库、信任库、哈希白名单、恶意网址库、排除项、计划任务、网址库、自动清理设置、定时报告设置等（不包含隔离样本、扫描结果、原始日志）。
- 导出 ZIP 带 `manifest.json`（文件 SHA-256、大小、生成时间、备注）；列表显示文件数量与大小、校验状态。
- 恢复前预览：逐文件显示相同/有变化并映射中文标签；恢复确认框说明将覆盖哪些白名单文件、相同文件跳过、恢复前自动生成「恢复前自动备份」；恢复后校验 SHA-256。
- 最近操作审计：隔离清理、样本处置、快捷封禁、配置恢复等敏感操作追加到 `data/ops/audit.jsonl`，前端显示最近记录（动作、对象、结果摘要、时间）。
- 后端：`ops.config_backup_*` / `ops.audit` / `ops_audit`、`api.config_backup_export/list/preview/restore` / `ops_audit`。

### 11. 扫描结果误报标记 / 排序 / 批量处置

- 扫描结果工具栏新增排序（默认、判定优先、风险分高/低、文件名、大小、耗时）与「标记误报」批量按钮；行上显示「误报」徽标，详情抽屉显示误报按钮与备注。
- 误报记录保存在 `data/ops/scan_false_positives.json`（仅本机复核记录，不修改信任库、不改变原始结果）；支持取消误报。
- 排序只重排 DOM 行并保留 `data-index`，不影响勾选、详情与隔离/信任等既有操作。
- 后端：`ops.scan_fp_*`、`api.scan_fp_list` / `scan_mark_false_positive`。

## 前端实现

- 新增 `dreamav/gui_web/webui/enhancements.js`（IIFE，挂载 `window.DreamAVEnhance`）与 `enhancements.css`；`index.html` 增加对应 `#enh-*` DOM 与资源引用；`app.js` 导出 `window.DreamAVBridge` 并在 `openPanel` / `closePanel` 调用 `DreamAVEnhance.onPanelOpen/onPanelShown/onPanelClose`，写接口加入 `SESSION_WRITES`。
- 层级：统一确认框 `z-index 1600`，增强弹窗 `1500`，带输入提示框 `1550`，命令面板 `1400`；确认框打开时全局快捷键让位，Esc 由弹窗自己处理。
- 深色主题与 `prefers-reduced-motion` 覆盖；640px/980px 响应式；时间线工具栏改为 5 列网格以容纳「仅看关键标记」复选框，避免溢出面板。
- 严重/高危/失效/风险等均用文本 + 颜色双编码，不仅依赖颜色。

## 测试与验收

### 单元 / 集成测试

```powershell
& .\.venv\Scripts\python.exe -m pytest tests\test_ops_enhancements.py tests\test_quarantine_export.py tests\test_trust_store.py tests\test_startup_manager.py tests\test_timeline.py tests\test_threat_trace.py tests\test_security_report.py -q --basetemp="$env:LOCALAPPDATA\Temp\dreamav-pt-ops-final"
```

结果：**42 passed**（含隔离区自动清理保护语义、批量还原拒绝覆盖并移除隔离副本、信任元数据与失效清理、启动项风险评分、网络评分、时间线标记、报告对比、配置备份恢复、剧本、规则统计与误报、扫描误报、全局搜索等）。

### 无头 Edge 端到端验收（隔离沙箱）

- 使用独立 `DREAMAV_ROOT` 沙箱（`%LOCALAPPDATA%\Temp\dreamav_ui_ops_root2`），复制只读配置 / 规则 / 信任库 / 历史并在沙箱内注入 6 条隔离样本、扫描样本与信任样本；真实隔离区、真实信任库、真实审计与真实系统启动项/注册表均未被测试改动。
- 验收脚本通过浏览器真实点击与 API 双向核对，覆盖：
  - 命令面板：静态命令、搜索 `veyra` 命中溯源与隔离区、跳转 demo 溯源详情（7 步攻击链）、Esc/`Ctrl+K`；
  - 剧本：预览 7 个动作（2 个默认选中、5 个禁用并说明原因）、确认框层级检查、执行 2 个动作成功、历史记录与案件状态写入沙箱；
  - 隔离区：6 条展示与统计、排序/筛选/搜索；保存关闭 + 45 天不删文件；重新开启 + 30 天时旧条目全部受保护（4 条过期但自动候选 0）；非法天数 `0` 被拒绝；预览 4 条过期 / 0 自动 / 4 受保护；自动运行不删任何文件；手动清理确认文案准确并删除 4 条；批量还原 1 成功 1 失败（已存在目标 `KEEP-ME` 未被覆盖）、成功条目从隔离区移除；批量删除剩余 1 条；
  - 信任区：174,355 条大库加载（约 3 秒）、分类/状态筛选、添加永久与 24 小时临时信任、备注显示、删除磁盘文件后路径失效、清理预览/确认/应用、移除永久信任后库恢复 174,355 条；
  - 启动项：31 项风险评分/标签渲染、高危筛选、排序、全选仅选中 29 个可禁用项（测试不触发真实启停）；
  - 时间线：标记备注、仅看关键标记筛选、取消标记、摘要计数更新、工具栏无溢出；
  - 网络外联：命令面板跳转 324ms 级加载、评分环/风险标签/快捷封禁入口、高危筛选与重置；
  - 规则中心：命中统计条、命中卡片装饰、标记误报/取消误报、关联溯源带规则 ID 搜索；
  - 报告与备份：启用每日 09:00 计划、生成两次报告并出现周期对比、导出备份、修改自动清理天数为 45、预览显示「有变化：隔离区自动清理设置」、恢复确认中文标签、恢复后设置回到 30 天并生成「恢复前自动备份」、审计列表显示操作；
  - 扫描结果：扫描 2 个沙箱样本（勾选显示安全文件）、默认顺序/按文件名排序/恢复默认索引、批量标记误报、详情抽屉备注与取消误报；
  - 全程 `window.__errs` 为空，无未捕获 JS 错误。
- 验收脚本按主流程（命令面板 → 剧本 → 隔离区 → 信任区 → 启动项 → 时间线 → 网络 → 规则 → 报告/备份/审计）与收尾流程（扫描排序/误报标记/详情、深色主题、错误检查）两段执行，两段日志均为全部 PASS；收尾段扫描 2 个沙箱样本耗时约 5.9 秒，结果 2 行（`hello_safe.txt` 160 B / `readme_clean.md` 44 B），按名称与大小排序、恢复默认顺序、批量误报与详情取消误报、`scan_fp_list` 与界面一致均通过。
- 截图保存在 `data/reports/ui_ops_shots/`（`ops_01_palette_commands.png` … `ops_30_network_dark.png`）。

### 真实环境限制说明

- 真实机器上的启动项启停、网络进程结束 / 防火墙封禁属于系统级写操作，端到端 UI 验收只在沙箱验证预览、筛选、风险显示与确认框，未在测试中点击真实启停/封禁；这些动作的单元测试与后端接口已覆盖。
- 信任库大库查询与清理只在沙箱副本上执行；真实信任库文件未被测试写入。
- 网络面板默认不查询 WFP 过滤规则（`check_wfp=False`），需要准确「已有阻断规则」状态时可显式开启；面板中已注明。
- 自动清理后台检查受 `AUTO_CLEAN_CHECK_INTERVAL` 节流，且只清理开启后新隔离且过期条目；不会清理开启前旧条目。

## 变更文件

- 新建：`dreamav/gui_web/ops.py`、`dreamav/gui_web/webui/enhancements.js`、`dreamav/gui_web/webui/enhancements.css`、`tests/test_ops_enhancements.py`、`docs/OPS_ENHANCEMENTS_20261219.md`
- 修改：`dreamav/gui_web/api.py`、`dreamav/gui_web/server.py`、`dreamav/gui_web/webui/index.html`、`dreamav/gui_web/webui/app.js`、`dreamav/trust/store.py`、`dreamav/scan/startup.py`
- 修复（本轮验收发现）：
  - 批量还原成功后现在会移除隔离区副本与索引，失败/拒绝覆盖条目仍保留；
  - 信任区列表现在正确显示元数据中的备注（此前只显示条目自带备注）；
  - 时间线工具栏改为 5 列网格（`minmax(0,1fr) 96px 96px auto 30px`），解决新增「仅看关键标记」后溢出面板的问题；
  - 剧本确认框层级高于剧本弹窗，确认框打开时快捷键让位。
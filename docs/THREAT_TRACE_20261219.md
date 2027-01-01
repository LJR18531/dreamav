# 威胁溯源（Threat Trace）

2026-12-19

## 目标

在 DreamAV WebUI 增加一个只读的「威胁溯源」面板：把本机 Guard / WESP / 扫描日志聚合为
威胁案件，用「操作时间线 → 攻击链 → 节点详情」还原一次威胁的完整经过，并支持导出。
全部数据来自本机时间线库与 `guard.jsonl`，不执行命令、不读取文件内容、不上传任何数据。

## 后端

- `dreamav/gui_web/trace.py`
  - `normalize_event(raw)`：把时间线事件归一为节点，包含 31 种中文操作类型
    （进程创建 / 子进程创建 / 命令行执行 / 内存注入 / 远程线程 / 凭据访问 / 卷影删除 /
    恢复禁用 / 日志清除 / 防火墙篡改 / 文件写入 / 文件删除 / 权限修改 / 启动项篡改 /
    自启动写入 / 注册表修改 / 安全策略篡改 / 服务创建 / 计划任务 / 批量加密 / …）、
    最终裁决（放行 / 已阻止 / 已终止 / 已挂起 / 已清除 / 已移除 / 已恢复 / 已隔离 /
    已检出 / 已告警 / 待确认 / 处理失败 / 已记录）、严重度、ATT&CK、命令行与目标。
  - `build_traces(events)`：并查集按 PID（600s）、root_pid（900s）、进程/文件路径（900s）、
    父子/祖先快照、父进程名（300s）聚合事件；只保留含锚点（拦截、隔离、恶意/高危、
    threat/memory/scan 等）的案件；单案最多 80 节点、最多 100 案；稳定案件 ID 取最强锚点
    指纹的 SHA-1 前 12 位；`seq` 按首次出现时间从旧到新编号。
  - `_chain_edges()`：按时间顺序连边，优先同进程上一节点，其次父进程节点，最后按目标进程回找。
  - `export_trace(trace, fmt)`：`json` / `csv`（UTF-8-SIG 中文表头）/ `html`（自包含内联样式）。
  - `ThreatTraceEngine(store)`：按 `store.stats()` 的 `(total, newest)` + 1s TTL 缓存；
    `list(limit, query, decision, severity)`、`detail(id)`、`export(id, fmt)`。
- API（`dreamav/gui_web/api.py`，已加入 `server.py` 的 `_ALLOWED`）
  - `threat_trace_list(limit=80, query="", decision="", severity="")`
    → `{ok, traces[], stats{total, matched, blocked, quarantined, alert, allowed, newest}, generated_at, errors}`
  - `threat_trace_detail(trace_id)` → `{ok, trace, errors}`
  - `threat_trace_export(trace_id, fmt)` → `{ok, path, filename, format, label, size}`，
    写入 `data/reports/traces/`。

## 时间线优化（`dreamav/gui_web/timeline.py`）

- `events` 新增 `meta TEXT` 列；旧库在 `_migrate()` 中 `ALTER TABLE` 补 `root_pid` / `meta`
  并建 `idx_events_root_ts`。correlation / technique / target_process / calling_process /
  reasons / score 等关联字段存入 `meta`，读取时回填到事件顶层。
- `_derive_severity()`：旧 Guard 日志没有 severity 时按 verdict 推导（malicious→high，
  suspicious→medium）。
- `add_many()`：单连接单事务，先查已存在指纹跳过旧事件，批内缓存祖先快照，
  `executemany INSERT OR IGNORE`；`add()` 委托给它。新增 `_db()` 上下文管理器避免连接泄漏。
- `recent(limit<=20000, since)`：升序返回最近事件，供建链使用。
- `sync_jsonl(path, source, offset, max_bytes)`：增量读取 `guard.jsonl`，只消费到最后一个
  完整换行；半行留待下次；损坏行跳过；文件截断/轮转时重置偏移。
- 修复 `_proc_ancestry()` 在 `cursor.parent()` 返回 `None` 时的 `AttributeError`。
- `api._sync_guard_audit_log()`：每次同步时间线时增量补入历史 Guard 审计日志（回退路径
  `<project_root>/data/logs/guard.jsonl`，测试用临时项目根时不会读真实机器日志）；
  首次最多回溯最近 4MB。扫描事件补充 `detection` / `reasons` / `score`。

## 前端（`webui/index.html` / `app.js` / `style.css`）

- 左侧 rail 新增「威胁溯源」按钮（`data-panel="trace"`），支持 `#trace` 直接打开。
- 打开后为铺满左侧导航以外整个窗口的全屏工作台（列表 / 详情切换，不再使用窄抽屉）：
  列表页为统计头 + 工具条 + 自适应卡片栅格；详情页高度占满窗口，上方为操作时间线，
  下方为「攻击链 + 节点详情」两栏，攻击链视口随窗口自适应并由 JS 计算缩放居中，
  完整展示整条链；卡片带裁决色条与胶囊徽标，窄屏自动纵向堆叠。
- 列表视图：统计 hero（威胁 / 已处置 / 仅告警）、搜索（防抖 220ms）、裁决与严重度筛选、
  刷新、5 秒轮询（仅列表可见时）。
- 详情视图：
  - 标题（威胁名称 / 相对时间 / 第 N 个威胁 / 分类 / 严重度 / 裁决标签）；
  - 导出攻击链下拉（JSON / CSV / HTML），导出后显示路径与「打开」；
  - 操作时间线：全部 / 已阻止 / 已隔离 / 已放行 / 已告警，点击选中并横向滚动居中；
  - 攻击链：按入边最长路径分层布局，SVG 贝塞尔连线；按住空白拖动平移，Shift+滚轮横向
    平移，「重置视图」；
  - 节点详情：可复制字段（点击复制并 toast），脚注说明数据来源。
- 样式追加 `.trace-*` 小节，适配浅色/暗色主题与窄屏（≤1020px 单栏、≤640px hero 竖排）。

## 样本溯源演练（攻击链与阻断链还原）

为验证「恶意样本 → 攻击链 → 阻断裁决」的端到端还原，新增一套安全的无害演示样本：

- `samples/attack_chain/veyra-worker.cs` → 编译为 `samples/attack_chain/bin/veyra-worker.exe`
  （同源码副本 `vssadmin.exe` / `payload-host.exe` 仅作休眠桩，不会删除卷影或执行注入代码）。
  样本按顺序执行无害行为：写两个文本文件、拉起只 `Start-Sleep` 的编码 PowerShell、
  `cmd.exe /c echo vssadmin delete shadows ...`（只 echo 文本）、启动同名休眠桩
  `vssadmin.exe`、对自己拉起的休眠桩做 4 字节跨进程内存写入（`VirtualAllocEx` +
  `WriteProcessMemory`，不创建远程线程）。
- `tools/attack_chain_demo.py`：在 `data/demo/attack_chain/runtime` 下启动隔离配置的真实
  Guard（`protect` + `sensitive_action=block` + `behavior_action=terminate`，仅监控演练沙箱，
  日志写 `runtime/guard.jsonl`，不改动用户的真实守护规则），由 `explorer.exe` 拉起样本，
  实时把演示事件写入 `data/events/timeline.sqlite3`，并用内置关联引擎产出阻断/终止：
  1. 进程创建 `explorer.exe → veyra-worker.exe` — **放行**（演练放行规则）；
  2. 文件写入 `stage_2.bin` — **已隔离**（演练文件规则，Guard 真实隔离到 runtime/quarantine）；
  3. 子进程创建 `veyra-worker.exe → powershell.exe -EncodedCommand` — **已告警**；
  4. 命令行执行 `cmd.exe /c echo vssadmin delete shadows ...` — **已阻止**（Guard 终止 cmd.exe）；
  5. 卷影删除 `vssadmin.exe delete shadows /all /quiet`（休眠桩）— **已阻止**（Guard 终止桩进程）；
  6. 内存注入 `veyra-worker.exe → payload-host.exe` — **已检出**（关联阶段：分配+写入）；
  7. 内存注入 — **已终止**（关联链：跨进程注入执行链，Guard 按策略结束未签名调用方）。
- 说明：本机无内核 ETW-TI 遥测，脚本以样本自报的真实 PID 把 `remote_alloc`（静默预热）、
  `remote_write`、`remote_thread_context` 送入 Guard 关联引擎，后续判定/审计/终止动作均由
  Guard 真实执行；Guard 的 R3 文件事件不含写入者，脚本按“沙箱单写者”的已知条件补全 writer
  PID/祖先。报告导出到 `data/reports/traces/DreamAV-trace-<id>-<时间>.{json,csv,html}`。
- `tools/trace_demo_shots.py`：打开 WebUI 威胁溯源，截取演练列表、详情、已阻止筛选与节点详情。
- Guard 侧优化：`_process_context()` 在 `_on_process` / `_maybe_block_sensitive_action` /
  `_on_process_behavior` / `_on_correlation` / `_act_on_correlation` 上报事件时附带
  当时采集的 `ancestry` / `parent` / `parent_pid` / `ppid` 与 `calling_process` /
  `target_process`，使溯源不必依赖事后 psutil 查询也能离线还原进程树；关联终止事件保留
  调用方/目标归因。
- 溯源侧优化：过滤 Guard 例行 `clean` 进程扫描确认事件；合并同一 PID+规则/关联「先 observed
  或 detected、后 blocked/terminated/quarantined」的重复记录，只保留最终裁决节点并继承
  前序字段；整体裁决优先级调整为 `blocked > quarantined > alert > allowed > info`；
  `threat` / `memory` 事件中 `critical`/`high` verdict 还原为「恶意」。

## 测试与工具

- `tests/test_threat_trace.py`：操作类型分类、6 步攻击链聚类/标题/裁决/连边、seq 编号、
  三种导出、引擎筛选与缓存、`add_many` / `meta` / `recent`、`sync_jsonl` 增量、
  先观察后阻断合并与 clean 扫描噪声过滤、Guard 进程祖先快照。
- `tools/attack_chain_demo.py` + `samples/attack_chain/veyra-worker.cs`：无害样本演练与报告导出。
- `tools/trace_demo_shots.py`：演练案件 WebUI 截图（`data/reports/ui_trace_shots/demo_trace_*.png`）。
- `tools/ui_shots.py`：新增 `trace` 视图；导航 URL 带 `r0-session` 会话令牌；截图前自动
  跳过首次使用向导。

## 已知边界

- 时间线中若有大量自动化测试写入的事件，会与真实事件一起出现在列表里（按时间倒序）。
- 攻击链节点数很多时横向滚动/拖动查看，不提供缩放。
- 仅展示本机已有日志字段，未观测到的值保持为空（例如非进程事件没有 PID）。

---

# 增强版（2026-12-19）：研判 + 处置 + 回放 + 一键演练

## 1. 结构化 IOC 与原始证据

- `_build_ioc_items(trace)` 从全部节点抽取：进程、文件路径、命中规则（原样列出规则 ID，
  包括 `user-*` 一次性规则）、命令行、ATT&CK 技术、注册表、
  网络与 SHA256；按 `进程 → 文件路径 → 规则 → 命令行 → ATT&CK → 注册表 → 网络 →
  SHA256` 排序去重，最多 80 项，每项带 `type` / `type_label` / `value` / `count` /
  `node_ids`。
- 节点新增 `telemetry` / `telemetry_label` / `sha256` / `evidence`（原始事件证据）
  字段；`evidence` 去除内部 `_` 前缀字段，仅包含时间线保存的结构化上下文，不含文件内容。
- UI 详情页新增「IOC 汇总」胶囊列表（点击复制）与「同源案件」面板，节点详情底部可展开
  「查看原始事件证据」JSON。

## 2. 跨案件同源关联

- `_relation_profile(trace)` 提取案件的共享规则（排除 `proc.create`、`file.write`、
  `scan.result` 等通用规则）、文件路径、常见进程名（排除 explorer / cmd / powershell
  等）与 SHA256。
- `attach_relations(traces)` 对同时具备两个以上案件共享特征（或共享专属规则/哈希）的
  案件挂载 `related_traces` / `related_count`，列表卡片显示「同源 N」，详情页同源案件
  可点击直接跳转。

## 3. 多维度筛选、趋势与折叠开关

- `ThreatTraceEngine.list(..., range_key="all", include_ignored=False)`：
  `range_key` 支持 `all / today / 7d / 30d`；返回 `trend`（近 7 天按天统计总数与已处置数）、
  `top_techniques`（ATT&CK 技术按案件数 TOP 10）、`settings`、`range`；
  `stats` 增加 `ignored` / `handled` / `handled_rate`。
- `build_traces(..., fold_duplicates=True)` 支持关闭「先观察后阻断」重复记录折叠；
  偏好与误报列表持久化到 `data/events/trace_state.json`（原子写入）。
- 列表页新增：顶部遥测状态胶囊、快捷键提示、近 7 天趋势柱状图、ATT&CK 热点、
  时间范围下拉、「合并重复告警」开关、「显示已忽略」开关与「运行样本演练」按钮。

## 4. 误报忽略

- `ThreatTraceEngine.ignore(trace_id, note)` / `unignore(trace_id)`：只记录展示偏好，
  不删除任何时间线日志。
- API：`threat_trace_ignore(trace_id, note, ignored)`、`threat_trace_prefs(fold_duplicates)`。
- UI：详情页「标记误报 / 恢复显示」；忽略后从默认列表隐藏，勾选「显示已忽略」可见，
  卡片显示「已忽略误报」并降低透明度。

## 5. 遥测来源透明化

- `TELEMETRY_LABEL` 定义：`etw-ti`（内核 ETW-TI）、`correlator`（关联引擎）、
  `guard`（Guard 用户态）、`sample-self-report`（样本自报（演示））、
  `demo-runner`（演练运行器补全（演示））、`wesp`、`scan`、`other`。
- 每个节点带 `telemetry` / `telemetry_label`；案件带 `telemetry_sources`、
  `real_telemetry`、`demo_telemetry`；列表和详情都显示来源标签，演示案件明确标注
  「演示遥测」，不与真实内核遥测混淆。
- `api._trace_telemetry_status()` 调用 `dreamav.etw.capabilities()` 与
  `guard.etw_ti`，返回 `etw_ti_official / etw_ti_experimental / etw_ti_enabled /
  etw_ti_active / label / reason`，列表页顶部显示当前 ETW-TI 能力与限制说明。
- `timeline.py` 的 `_META_KEYS` 新增 `event_source` / `telemetry_source` / `sha256`；
  `sync_guard` / `sync_jsonl` 保留非 guard 原始来源到 `event_source`。

## 6. 节点联动处置与规则查询

- `threat_trace_act(action, trace_id, node_id, path, pid, name, exe, note, rule_id)`：
  - `terminate`：复用 `dreamav.scan.process_actions.terminate`，校验 PID 与进程名/路径；
  - `quarantine`：校验普通文件并拒绝 `WINDIR` / `ProgramFiles` 系统目录，调用
    `Quarantine().add` 后移除原文件；
  - `trust`：调用现有 `trust_add_file` 加入信任名单；
  - `open`：逐级回退到存在的父目录后调用 `open_path` 在资源管理器中定位；
  - `ignore` / `unignore`：误报标记；
  - `rule`：调用 `guard_rules_search(query=rule_id)` 返回规则库匹配条目。
- 详情页节点详情按节点类型展示：终止进程（PID>4）、隔离文件 / 加入信任 / 打开位置
  （仅非系统目录文件）；所有破坏性动作先经 `uiConfirm` 弹窗确认。
- 安全约束：`terminate` / `quarantine` / `trust` / `ignore` / `prefs` / `demo_start`
  加入 `server.py` 的 `_TRACE_WRITES`（要求本会话令牌）与 `_ACCESS_PROTECTED`
  （访问保护校验）；`demo_start` 为独立后台线程，带 `_trace_demo_lock` 防并发。

## 7. 一键样本演练

- `threat_trace_demo_start(timeout)` 在后台线程运行
  `tools/attack_chain_demo.py --timeout <秒>`，解析输出中的 `TRACE_ID=`，
  结束时失效溯源缓存；`threat_trace_demo_status()` 返回
  `{running, started_at, finished_at, success, trace_id, error, output, elapsed}`。
- UI 点击「运行样本演练」后按钮禁用并显示进度条（耗时 +「演示样本无害，仅在本机隔离
  沙箱中执行」）；完成后提示新案件 ID，自动返回列表、刷新并打开新案件、延时 750ms
  自动开始时间线回放；失败时显示错误原因。

## 8. 时间线回放与快捷键

- 详情页回放控件：`‹` 上一步、`▶ 播放 / ⏸ 暂停`、`›` 下一步、`n / N` 进度；
  播放时每 1.5s 自动选中下一节点并联动攻击链与节点详情，到末尾自动停止。
- 快捷键（详情页且焦点不在输入框）：`←` / `→` 切换节点，空格播放/暂停，`Esc` 返回列表。

## 9. 复制摘要与导出升级

- 「复制摘要」生成 Markdown：案件编号、裁决、严重度、分类、时间范围、主要进程、
  攻击链概要、命中说明、遥测来源、状态、IOC 列表与同源案件。
- 导出格式扩展为 `json / csv / html / svg / png`：
  - `_trace_html` 新版：深色封面、统计、安全结论与处置建议、案件概要、攻击链卡片、
    IOC 汇总、同源案件、含遥测来源列的时间线、打印/另存 PDF 按钮（无 `<script`）。
  - `_trace_svg`：可缩放矢量长图；`_trace_png`：Pillow 高清长图（微软雅黑粗体 /
    微软雅黑 / 黑体回退）。
  - `export_trace(..., include_commands=True)`；取消勾选时 `_redact_trace` 把节点
    command、target 内的命令串及 IOC command 值同步替换为「（已隐藏命令行）」。
  - `threat_trace_export` 返回 `out_dir` 与 `include_commands`；UI 导出结果条提供
    「打开」与「打开所在文件夹」。
- 截图脚本 `tools/trace_demo_shots.py` 新增导出菜单截图 `demo_trace_export.png`。

## 10. 样本演练修复与验证

- 修复文件隔离事件早于样本进程创建事件到达时归因丢失的问题：`handle_event` 把
  沙箱文件事件先缓存到 `pending_files`，拿到样本 PID 后补全 `pid / process /
  process_path / 祖先 / attribution` 与 `telemetry_source="demo-runner"` 再入库，
  文件节点与样本攻击链重新合并为同一案件（7 节点）。
- 注入遥测事件（`corr.injection*` 或原来源 `etw-ti`）标记 `telemetry_source="sample-self-report"`。
- 演示案件最终 7 节点：文件写入（已隔离）→ 进程创建（放行）→ 子进程创建（已告警）→
  命令行执行（已阻止）→ 卷影删除（已阻止）→ 内存注入（已检出）→ 内存注入（已终止）。
- 回归：
  - `pytest tests/test_threat_trace.py -q` → **13 passed**（新增 IOC / 遥测 / 证据 /
    同源、时间范围统计 / 忽略 / 折叠 / 持久化、SVG / PNG / 脱敏 HTML / 报告章节、
    写接口注册）。
  - 无头 Edge 端到端验收：列表洞察与卡片标签、详情 IOC / 证据 / 规则查询、回放按钮与
    键盘、导出菜单与 HTML 导出结果、复制摘要、误报标记与恢复、Esc 返回、折叠开关、
    一键演练全流程与自动回放全部通过。
  - 新版截图：`data/reports/ui_trace_shots/demo_trace_{list,detail,export,blocked,node}.png`
    （最终演练案件 `T948efddc88f1`，1440×1000）。

## 11. 后续可选实用功能（建议）

- 证据包 ZIP 导出：一键打包 JSON / CSV / HTML / SVG / PNG 与事件快照，便于上报或归档。
- 案件批量操作：多选忽略、批量导出、按时间清理已忽略案件（不删原始日志）。
- 导出报告完整性校验：在 HTML/JSON 中附带证据 SHA256 清单，便于确认报告未被篡改。
- 规则快速跳转：从节点详情直接打开主动防御规则详情并临时停用/启用。
- 案件标签与备注：为案件添加处置状态（待处理 / 处理中 / 已闭环）与备注，支持按状态筛选。

> 以上 5 项连同列表排序已全部落地，详见第 12 节。

## 12. 排序 / 案件处置状态 / 批量管理 / ZIP 证据包 / 规则中心跳转

### 12.1 排序与状态筛选
- 列表工具栏新增排序下拉（7 种）：`最新优先`、`最早优先`、`严重度优先`、`已处置优先`、`节点数最多`、`IOC 最多`、`同源最多`；排序在后端 `filtered[:limit]` 之前完成，`ThreatTraceEngine.list(sort=...)` 返回规范化后的 `sort`。
- 新增处置状态筛选下拉：`全部状态`、`待处理`、`处理中`、`已闭环`、`已忽略`；选择「已忽略」时后端自动把忽略案件纳入候选池，不需要再勾选「显示已忽略」。`stats.status_counts` 返回 `all / open / investigating / closed / ignored` 计数。
- 列表刷新增加排队机制（`reloadQueued`），快速切换搜索、排序、状态或筛选时不会丢失最后一次请求。

### 12.2 案件处置状态与备注
- 状态：`open`（待处理）/ `investigating`（处理中）/ `closed`（已闭环）；备注最多 500 字，随状态与 `updated_at` 持久化到 `data/events/trace_state.json` 的 `cases` 节点，不改动原始时间线日志。
- 详情头部新增案件状态条：状态芯片、状态下拉、备注输入框、「保存状态」按钮（支持备注框回车保存）与最近更新时间；`renderTraceDetail` 通过 `renderTraceCaseBar` 同步显示。
- 列表卡片展示状态标签（按状态着色）与「有备注」标签；复制 Markdown 摘要包含「处置状态」与「案件备注」。
- API：`threat_trace_case(trace_id, status, note)`。

### 12.3 批量操作
- 列表工具栏新增「批量管理」开关；进入后卡片显示勾选框、底部出现批量栏：`全选当前页`、`已选 n / N 个案件`、`导出含命令行`、`标记误报`、`恢复所选`、`导出证据包 ZIP`、`清理忽略标记`。
- 全部批量写操作均弹确认框；只修改 `trace_state.json` 中的忽略/处置状态，不删除原始时间线日志。批量导出未勾选时自动打包全部未忽略案件。
- API：`threat_trace_batch(action, ids, include_commands)`，支持 `ignore / unignore / export / clear_ignored`；写接口已加入 `server.py` 的 `_TRACE_WRITES` 与 `_ALLOWED` 白名单。

### 12.4 ZIP 证据包与完整性清单
- 单案件导出菜单新增「证据包 ZIP」，导出格式扩展为 `json / csv / html / svg / png / zip`；`export_trace(..., "zip")` 直接返回证据包结果。
- ZIP 结构：根目录 `manifest.json` + 每个案件 `case-<trace_id>/{trace.json, trace.csv, report.html, chain.svg, chain.png}`。`manifest.json` 记录生成时间、是否隐藏命令行、案件数/文件数、每个案件的 `trace_sha256`、节点数、IOC 数，以及每个文件的 `path / sha256 / size`；PNG 失败时记录到 `errors` 而不会中断其余文件导出。
- 完整性校验：`_trace_integrity` 对规范化（`sort_keys=True`、紧凑分隔符）的案件 JSON 计算 SHA-256；该哈希写入 JSON 顶层 `integrity`、HTML 的「完整性校验」卡片与页脚、ZIP 清单。隐藏命令行时先脱敏再计算哈希，同一案件在相同导出选项下各格式哈希一致。
- 批量导出支持 `ThreatTraceEngine.export_many(ids, fmt="zip", include_commands=...)`，自动跳过失效案件并在结果中返回 `missing`。

### 12.5 节点 → 规则中心快速跳转
- 节点详情「规则」行新增「规则中心」按钮（`data-trace-act="jump-rule"`）；点击后停止溯源轮询/回放，切到「主动防御 → 规则中心」标签页，把规则 ID 填入 `#guard-rule-filter` 并触发筛选与滚动定位，不自动修改任何规则；样本演练运行中会阻止跳转并提示。
- 修复/兼容逻辑：当前已在 `guard` 面板时不重复调用 `openPanel`（避免把面板切换关闭）；通过 `setGuardTab('rules')` 先写 `localStorage` 再切面板，并延迟重试填充过滤框，兼容规则列表异步加载。

### 12.6 测试与验收
- `pytest tests/test_threat_trace.py -q` → **15 passed**（新增 `test_trace_sort_status_notes_and_persistence` 与 `test_trace_batch_ignore_unignore_clear_and_export_bundle`，覆盖 7 种排序、状态与备注持久化、批量忽略/恢复/清理、单案件与批量 ZIP 清单哈希、JSON/HTML 完整性一致、隐藏命令行、接口白名单）。
- `node --check dreamav/gui_web/webui/app.js` 通过。
- API 端到端脚本通过：排序结果校验（节点数/最早/严重度）、状态筛选与恢复、批量忽略→已忽略筛选→恢复→清理、单案件 ZIP 与批量 ZIP（隐藏命令行）清单逐个文件哈希校验。
- 无头 Edge 端到端验收通过：工具栏 7 排序/5 状态、节点数排序与最早排序 DOM 校验、状态与备注保存并持久化、6 格式导出菜单与 ZIP 导出结果、规则中心跳转与过滤框填充、批量选择/导出确认/全选/退出、状态筛选。
- 截图更新：`data/reports/ui_trace_shots/demo_trace_{list,detail,export,blocked,node,rule_jump,batch}.png`（1440×1000，最终演练案件 `T948efddc88f1`）。
- 样例证据包：`data/reports/traces/DreamAV-evidence-T948efddc88f1-*.zip`（含 manifest.json SHA-256 清单）。

## 13. 关联增强（2026-12-19 跨模块增强轮次）

- **一键应急处置剧本**：详情页新增「一键应急处置剧本」按钮，先预览固定顺序的 7 个动作及可用性（挂起进程 / 结束进程 / 隔离样本文件 / 封禁外联 IP 或程序 / 禁用关联启动项 / 导出证据包 ZIP / 案件标记处理中并写入备注）；不可用动作禁选并显示原因，执行前弹出确认框并逐动作显示结果与记录编号，历史持久化并写入操作审计。系统关键进程与 DreamAV 自身路径受保护。
- **全局命令面板**：`Ctrl/⌘+K` 或顶栏入口可跨模块搜索溯源案件、规则、启动项、隔离区条目（`global_search`），点击溯源结果直接打开对应案件详情。
- **规则中心 → 溯源回链**：规则卡片新增「关联溯源」按钮，跳转威胁溯源并按规则 ID 搜索；与节点「规则中心」跳转构成双向联动。
- 新增强制/说明文档：`docs/OPS_ENHANCEMENTS_20261219.md`；升级日志见 `CHANGELOG.md`。

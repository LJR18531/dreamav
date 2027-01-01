# DreamAV 日志中心与时间线体验优化交付（2026-12-26）

## 1. 总览

本轮围绕“日志功能继续改善”和“全面优化现有功能、提高使用体验、不要有 bug”完成了日志中心、日志生命周期、时间线、全局搜索/命令面板四块改造，全部落在现有 WebUI 与后端服务中，未引入第三方前端依赖，未改动原有扫描、主动防御与访问控制边界。

核心成果：

- 日志面板从单一文本尾随升级为 **六来源结构化日志中心**：安全日志、主动防御、运行日志、扫描日志、操作审计、网络控制。
- 修复日志清空后旧文本复活、首条事件延迟落盘、清空不释放句柄/备份等问题。
- 日志接入全局搜索与命令面板，支持跨来源定位、筛选、展开、高亮目标记录。
- 时间线补齐跨天/跨年时间格式、加载更多、防抖筛选、竞态保护、内联错误与空态体验。
- 暗色模式、独立日志窗口（`?window=logs`）均完成真实无头浏览器验收。

## 2. 后端日志中心

新增 `dreamav/report/log_center.py`，以只读解析为主、统一六类日志：

| 来源 key | 名称 | 文件/格式 | 说明 |
| --- | --- | --- | --- |
| `security` | 安全日志 | `data/logs/security.log`（分块文本） | 病毒防护/文件监控/行为拦截等安全事件 |
| `guard` | 主动防御 | `data/logs/guard.jsonl` | Guard 持久化事件，解析规则、动作、裁决与进程 |
| `app` | 运行日志 | `data/logs/dreamav.log`（标准日志行） | 程序运行、界面桥接与异常信息 |
| `scan` | 扫描日志 | `data/logs/gui_scan_*.jsonl` | 按批次选择，带路径穿越防护 |
| `ops` | 操作审计 | `data/ops/audit.jsonl` | 清理、恢复配置等操作结果 |
| `network` | 网络控制 | `data/logs/network_control_audit.jsonl` | 外联封禁/策略应用审计 |

能力细节：

- `LogCenter.query(...)`：`lines/query/level/category/since/before/scan_file/rev` 过滤；token 采用 AND 匹配；支持 `critical/error` 合并错误档；输出中文 `fields`、原始 `raw`、分类统计、级别统计、解析错误计数、截断标记与 `rev` 增量指纹。
- `changed=False` 时返回空记录与 `stats.unchanged=true`，实时轮询无变化不重绘列表。
- `LogCenter.export(...)`：支持 TXT / JSON / CSV；CSV 对公式注入前缀（`= + - @` 等）做转义；导出文件落盘到 `reports/log_exports/` 并返回路径、条数与字节数。
- `LogCenter.clear(...)`：按来源安全清空；扫描来源支持删除指定批次；路径解析带越界/符号链接防护。
- `LogCenter.search(q, limit=5)`：供全局搜索复用，按最新记录倒序返回日志命中。

相关 API 与白名单：

- `dreamav/gui_web/api.py`：新增 `log_query`、`log_export`、`clear_log`，惰性初始化 `_log_center_obj()`；`log_tail` 保持向后兼容；`global_search` 追加日志命中（`group=日志`）。
- `dreamav/gui_web/server.py`：`_ALLOWED` 加入 `log_query`、`log_export`；`clear_log` 纳入 `_ACCESS_PROTECTED` 写保护。

## 3. 日志生命周期修复（真实缺陷）

- `dreamav/logging_setup.py`
  - `tail()` 改为 64KB 反向分块读取，上限 8MB / 10000 行，避免大日志整文件读入。
  - 新增 `clear_log_file(path, backups=True)`：在 `RotatingFileHandler` 锁内截断活动流，并清理 `.1/.2...` 数字备份；保留非数字后缀文件。
- `dreamav/guard/audit.py`
  - 新增 `AuditLog.clear_persisted()`：关闭写句柄、截断 active 与 `.1`、重置 `_size/_written`，不停止写线程。
  - 修复清空后 `_last_flush` 未重置导致首条新事件短时间不落盘的缺陷，清空后第一条事件立即 flush。
- `dreamav/report/security_log.py`
  - 新增 `SecurityLog.clear(remove_backup=True)`：清空缓冲、`_existing_text`、`_index` 并重置 `_loaded=True`，截断 active 与备份，防止旧文本在下次 flush 复活。

## 4. WebUI 日志中心

新增 `dreamav/gui_web/webui/log_center.js`、`log_center.css`，并在 `index.html` 中以结构化 DOM 替换旧日志面板：

- **来源标签栏**：六个来源带文件大小与当前来源描述，不可用来源自动回退到首个可用来源。
- **筛选工具栏**：搜索（240ms 防抖 + 服务端 token AND 搜索）、级别、分类、时间范围、扫描批次、条数、实时刷新、自动换行、复制、导出、刷新、清空。
- **日志列表**：最新在前；中文结构化摘要 + 级别色条 + 分类/进程/PID/路径/规则字段；点击或 Enter 展开中文详情字段、原始日志与“复制原文”；XSS 场景按纯文本输出。
- **搜索高亮**：关键词在标题、详情与原文中高亮命中片段；清除搜索、无结果空态与“清空筛选/重新读取”入口完整。
- **实时刷新**：2 秒轮询带 `rev` 指纹；无变化跳过，有新日志保持滚动锚点；时间范围筛选时强制全量查询，避免增量漏过滤。
- **偏好持久化**：来源、条数、级别、时间范围、实时、换行写入 `localStorage`。
- **导出结果条**：显示导出路径、条数与复制路径按钮，位于列表上方；失败时显示内联错误。
- **安全清空**：走现有安全确认框，清空后刷新为空态并提示释放空间。
- **快捷键**：日志面板内 Ctrl/Cmd+F 聚焦日志搜索并全选。
- **复制顺序**：修复复制全部日志时顺序与界面/表头“最新在前”不一致的问题；复制内容与可见列表顺序一致。
- **路径归属**：修复启动状态回调把 `#log-path` 覆盖为运行日志路径的缺陷，日志路径现在始终与当前来源一致。
- **独立日志窗口**：`?window=logs` 下仅呈现日志中心并正常完成首次加载。

## 5. 时间线体验改造

在 `dreamav/gui_web/webui/app.js`、`index.html`、`style.css` 中完成：

- **时间格式**：同日显示 `HH:MM:SS`；跨天 `MM-DD HH:MM`；跨年 `YYYY-MM-DD HH:MM`；悬停 `title` 显示完整本地时间（`toLocaleString('zh-CN', {hour12:false})`）。
- **时间列布局**：固定 104px 等宽数字列 + `white-space: nowrap`，修复跨年时间被折成两行的问题。
- **加载更多**：默认 300 条，按 300 → 600 → 1000 步进；显示“加载更早的事件（当前 N 条）”与下一次读取条数提示；达到 1000 条上限给出明确提示；全部加载后隐藏按钮。
- **防抖筛选**：搜索文本 220ms 防抖，Enter 立即查询；类型/级别/仅看关键标记切换立即重置到 300 条并查询。
- **竞态保护**：`timelineSeq` 序号丢弃过期响应；已有内容保留并设置 `aria-busy`；加载更多期间按钮禁用并显示“正在加载…”。
- **错误处理**：请求失败在 `#timeline-error` 内联提示；首屏失败时列表内也有错误文案；保留旧内容不清空。
- **统计文案**：筛选时显示“共 N 条 · 筛选后显示 M 条”，明确区分全库总数与筛选结果，避免把过滤后少量结果误写成“最近 300 条范围内”。
- **空态**：无匹配事件给出引导文案；仅看关键标记无结果时正常呈现空态。

## 6. 全局搜索与命令面板联动

- `enhancements.js` 命令面板占位提示纳入“日志”，日志命中使用“日志”徽标；选择后关闭面板并跳转日志中心。
- 日志集中 `window.DreamAVLogCenter.focus({source, query, record_id})`：切到目标来源、清空冲突筛选、执行搜索、展开目标记录、滚动定位并添加 1.6 秒聚焦闪烁；找不到时给出提示。
- `window.DreamAVBridge` 补充暴露 `copyText`，供日志详情与列表复制复用。

## 7. 自动化测试与真实界面验收

### 7.1 后端与回归测试

- 新增 `tests/test_log_center.py`（8 项）覆盖：六来源解析与扫描批次/路径穿越防护、过滤/token/级别/分类/时间/`rev`、TXT/JSON/CSV 导出与公式注入、各来源清空与扫描批次删除、`SecurityLog.clear` 不复活旧文本、`AuditLog.clear_persisted` 写线程存活与首条立即落盘、`logging_setup.clear_log_file` 句柄截断/备份清理/`tail`（含跨 64KB 分块 700 行回读）、WebApi 接口与 `global_search` 日志命中及 server 白名单断言。
- 日志/审计/轮转/时间线相关 6 个测试文件：**30 passed**。
- API 增强、UI 隔离、访问控制等 4 个测试文件：**78 passed**。
- 全量 `pytest tests`：**1934 passed, 4 skipped, 5 failed**；5 项失败与第四批基线完全一致（`test_engine.py` 2 项、`test_engine_content_sniff.py` 2 项、`test_stack_fusion.py` 1 项旧夹具/旧模型失败），无本批新增失败；相比基线 1926 passed 新增 8 项日志中心测试全部通过。
- JS 语法检查：`node --check dreamav/gui_web/webui/{log_center.js,app.js,enhancements.js}` 全部通过。
- 复跑确认：修复 `logging_setup.tail()` 在 64KB 分块边界恰好落在行首时多丢一行完整日志、以及时间线加载更多失败后按钮丢失当前条数文案两处边界细节后，`tests/test_log_center.py` 8 项与无头 Edge 91 项验收再次全部通过。

### 7.2 无头 Edge 端到端验收

使用隔离临时数据根 + 无头 Edge CDP 驱动真实界面，共 **91 项断言全部通过**，无未捕获异常、无 console error、无 404/资源加载失败：

- 六来源切换、默认安全日志加载与最新在前排序；
- 搜索防抖/命中高亮/清除、级别/分类/时间筛选、无结果空态与重置筛选；
- 详情展开（中文字段 + 原文）、XSS 转义（脚本/图片/HTML 标签均按文本渲染）；
- 实时开关、自动换行、回到最新、复制全部日志（6 条完整且保持最新在前）、Ctrl+F 聚焦搜索；
- TXT 导出落盘、内容校验、结果条位于列表上方与条数显示；
- 扫描批次倒序与干净/恶意区分、操作审计失败项置顶、网络控制标题可读；
- 命令面板日志命中、跳转日志中心、聚焦来源/搜索/展开/高亮闪烁、命令面板关闭；
- 时间线：默认 300 条、总数 706 条提示、300→600→706 加载更多与提示、全部加载后隐藏按钮、跨天 `MM-DD HH:MM`、跨年 `YYYY-MM-DD HH:MM`、防抖筛选、仅看关键标记空态与错误占位隐藏；
- UI 清空运行日志：安全确认后文件截断为 0 字节、列表空态、清空后来源切换正常；
- 暗色主题日志中心、独立日志窗口（`?window=logs`）正常加载；
- 验收后真实 `data/events/timeline.sqlite3` 无夹具事件残留（临时验收时间线完全隔离）。

验收截图：`docs/gui_log_center_light.png`、`docs/gui_log_center_dark.png`、`docs/gui_log_window.png`。

## 8. 范围与边界

- 本轮未改变扫描引擎、主动防御判定、隔离区文件格式与访问控制策略；日志清空仍受原有安全确认与访问保护约束。
- 日志导出按写入顺序（较早在前）落盘，界面与复制内容为最新在前，避免大日志导出打乱原始时间顺序。
- 时间线单次最多显示 1000 条，超过时提示用筛选缩小范围。
- 独立日志窗口复用同一 WebUI 资源与日志中心逻辑，不额外维护第二套界面。

## 9. 最终打包

- 版本号更新为 `0.37.6`（`dreamav/__init__.py`）。
- 主程序包：`E:\le\0Safe\my2dream\dist\DreamAV`，**1135 文件 / 557.29 MB**；`DreamAV.exe --version` 输出 `DreamAV 0.37.6`；`DreamAV.exe` SHA-256 `E4DA81E8923D655E699055CBE5754706AD177DBAAF5425699443DFDB0D96D49D`；已确认打包内包含 `log_center.js`（44,975 字节）、`log_center.css`（15,281 字节）及本交付文档与截图。
- BrewTotal 扫描包：`D:\brewtotal_scanonly_0376\final`，**902 文件 / 375.75 MB**；`DreamAV.BrewTotal.exe --version` 返回 `{"engine_status":{"code":"SUCCESS","message":"Engine initialized and ready."}}`（exit 0）；`DreamAV.BrewTotal.exe` SHA-256 `1EC62C8283662A3ECD56B568E35D4C822C93BA47511FE375D46053ED06318B39`；验证产生的 `data/logs/brewtotal-engine.log` 已清理。
- 两包均使用最终源码重新构建（包含上述两处边界细节修复）。

## 10. 0.37.7 日志中心体验增强、日志存储管理与发布包瘦身（2026-12-26 第二轮）

在 0.37.6 六来源日志中心的基础上，按“日志界面更好看、支持设置日志大小、支持清空日志、支持按时间选择日志、解决界面凌乱”的要求完成前端重构，并同步落地日志存储管理、跨项目根隔离修复与发布包体积优化。

### 10.1 用户可见改进

- **紧凑日志列表**：`log_center.css` / `log_center.js` 重写列表视觉，表头与记录统一四列（级别 56px / 时间 146px / 分类 112px / 标题与摘要自适应），去掉层层嵌套卡片与多余分隔线；摘要仅在确有额外信息时单行显示，过长自动省略，展开后显示字段网格（进程、PID、路径、规则、动作、结论等）与完整原始日志及“复制原文”。
- **按时间选择日志**：工具栏时间筛选展开为时间面板，提供“今天 / 昨天 / 近 7 天”快捷区间（填入后可调整再点“应用”）与自定义开始/结束时间；无秒输入自动补到该分钟末，开始晚于结束会就地校验拦截；当前生效区间以 chip 明示并可一键清除；`syncControls`、`refresh`、`exportCurrent` 统一使用 `{since, before}`，存在时间过滤时强制清空 `rev` 做全量查询避免增量漏记录。
- **紧凑统计摘要**：顶部改为“显示 N 条 / 命中 M 条 / 载入 N 条”单行摘要，级别统计改为可点击 pill（点击即筛选对应级别），时间/分类过滤以 chip 展示，并补充文件大小、更新时间、截断与异常提示、实时轮询状态。
- **日志存储管理弹窗**：设置按钮显示当前总上限（默认 128 MB），弹窗展示六类受管日志的占用明细与总量进度条；预设 32 / 64 / 128 / 256 / 512 MB，也支持输入 4–4096 MB 任意整数；保存后立即更新运行中的日志句柄上限并裁剪超限文件，提示释放空间并刷新列表与占用条。
- **清空日志**：单个来源清空与“清空全部”均使用安全确认；清空全部后弹窗保持打开并把占用刷新为 0 B，关闭后列表同步为空态。清空只作用于当前项目根的六类受管日志，不误删非受管文件。
- **弹窗键盘隔离**：日志存储弹窗在 document 捕获阶段处理 Esc 并阻止继续传播，修复按 Esc 关闭弹窗时同时触发全局快捷键关闭整个日志侧栏的问题。
- **视觉验收截图**：`docs/gui_log_center_light.png`、`docs/gui_log_center_detail.png`、`docs/gui_log_center_time.png`、`docs/gui_log_center_storage.png`、`docs/gui_log_center_dark.png`、`docs/gui_log_window.png` 均已替换为新版真实界面截图（独立日志窗口支持 `?window=logs`）。

### 10.2 后端与安全边界

- `LogCenter`（`dreamav/report/log_center.py`）新增 `get_settings()` / `set_settings(max_total_mb)` / `apply_saved_settings()`：配置持久化到 `<data>/log_settings.json`，默认上限 128 MB（范围 4–4096 MB）；按六类占比（安全 15%、主动防御 25%、运行 25%、扫描 25%、操作审计 5%、网络控制 5%）分配预算，活动文件与 `.1` 备份各占一半，扫描批次按新到旧保留；同时支持被管日志总占用统计与安全裁剪。
- `WebApi` 新增只读 `log_settings` 与写接口 `set_log_settings(max_total_mb)`，扩展 `clear_log(source="all")`；`server.py` 已将 `log_settings` 加入 `_ALLOWED`、`set_log_settings` 加入 `_ACCESS_PROTECTED` 与 `_ALLOWED`。
- 修复跨项目根日志句柄误操作（真实缺陷）：`WebApi` 新增 `_log_handle_matches` / `_log_live_handles`，`clear_log` 与限额同步只使用路径精确匹配当前 `center.logs_dir` 的活动 RotatingFileHandler / AuditLog / SecurityLog 句柄。此前测试服务以临时项目根运行时，`engine.security_log` 与 `_guard.audit` 指向真实仓库路径，可能导致“清空全部”未清夹具日志却触及真实仓库安全日志；修复后隔离测试不再触碰真实目录，并新增 `test_clear_log_ignores_live_handles_from_other_root`。
- 六类来源、Rust JSONL 快路径与回退、按时间过滤、导出（TXT/JSON/CSV 防公式注入）等既有语义保持不变。

### 10.3 发布包体积优化与冻结运行修复

- `packaging/dreamav.spec` / `packaging/dreamav_brewtotal_scanonly.spec`：排除 scipy、sklearn、onnx、pandas、torch 等训练期依赖；`unicorn / yara / py7zr / pefile` 使用 `collect_all` 但过滤 `.lib/.a`；`onnxruntime / lightgbm / capstone` 定向收集动态库；新增 `packaging/pyi_hooks/hook-lightgbm.py` 只收 LightGBM 自身原生库，避免自带 hook 把 scipy/sklearn 的 OpenBLAS 等 DLL 带入。
- `packaging/slim_release.py`：清理训练期依赖残留、静态库/PDB、`__pycache__`、第三方测试目录、webhost 非 x64 运行库与 XML、docs 中截图/视频；网址库 `url_blacklist.json` 以保留 mtime 的 gzip 存储（约 60 MB → 5.89 MB），删除与主键/复合主键前缀重复的 SQLite 索引并 VACUUM（网址库 44.17 → 31.99 MB，情报库 66.57 → 62.42 MB）；`dreamav/scan/url_library.py` 与 `dreamav/intel/huorong_extract.py` 同步移除冗余索引，网址库支持 `.json.gz` 回退。
- 冻结运行真实缺陷与修复：首次瘦身打包后 `DreamAV.exe status` 报 `ModuleNotFoundError: No module named 'scipy'`，原因是 LightGBM 4.7 顶层执行 `import scipy.sparse`（即使只用密集 numpy 推理）。新增运行时钩子 `packaging/pyi_hooks/rthook_scipy_shim.py`，真实 scipy 不存在时安装最小 `scipy.sparse` 占位（`spmatrix/csr_matrix/csc_matrix/issparse`；稀疏矩阵创建/拼接会抛出明确 `RuntimeError`），并已接入主包与 BrewTotal 包 spec；验证 LightGBM 模型可正常加载与预测。
- 最终主程序包（测试产物清理后）：`E:\le\0Safe\my2dream\dist\DreamAV`，**597 文件 / 328.14 MB**（0.37.6 为 1135 文件 / 557.29 MB，约 **-41.1%**）；`DreamAV.exe --version` 返回 `DreamAV 0.37.7`；`DreamAV.exe status` 正常初始化（树模型 1653 维 355 棵树、YARA、PEiD、Enzyme、KNN、开集 ONNX 等）；实际扫描 PE 正常；exe SHA-256 `72B4E2C6B5C1EDA9B9A6EA2F2A3B18470A8ED8D4B8088C2210E33A22090392F5`；包内包含新版 `log_center.js`（63,663 字节）与 `log_center.css`（27,602 字节）、`rust/dreamav-core/dreamav_core.dll`、`onnxruntime`、`capstone`、`lightgbm`、`unicorn` 与 `yara` 原生库，无 scipy 残留。
- 最终 BrewTotal 扫描包：`D:\brewtotal_scanonly_0377\final`，**383 文件 / 279.49 MB**（0.37.6 为 902 文件 / 375.75 MB，约 **-25.6%**）；`DreamAV.BrewTotal.exe --version` 返回 `{"engine_status":{"code":"SUCCESS","message":"Engine initialized and ready."}}`（exit 0），`DreamAV.BrewTotal.exe` SHA-256 `1273DF02AFC21A7C630C14A2E588EA8C77EC6DE6C3B4CD40A8C33FDA904B16B1`；含完整 13 引擎（含 CNN/视觉/烛龙/哈希/情报库）、LightGBM 原生库与黑白名单，无 scipy 残留；验证产生的 `data/logs` 已清理，`data/cache`/`data/tmp` 不存在。

### 10.4 测试与验收

- `tests/test_log_center.py`：**14 passed**（新增跨项目根活动日志句柄隔离用例，并调整全局搜索/清空顺序断言）。
- 联合回归 `tests/test_rust_pq.py + test_log_center.py + test_url_library.py + test_url_library_api.py + test_url_feeds.py`：**39 passed**。
- 界面隔离/时间线/日志轮转/定时历史回归 `test_ui_isolation_security.py + test_timeline.py + test_security_log_rotation.py + test_schedule_history_api.py`：**13 passed**。
- 无头 Edge 新版日志 UI 端到端验收 **46 项断言全部通过**（`ALL_V2_UI_CHECKS_PASSED 46`，`exceptions=0`、`consoleErrors=0`、`badResources=0`）：四列对齐/摘要对齐、无横向溢出、详情展开、自定义/非法/快捷时间区间、今天/昨天范围、存储弹窗占用与预设、64 MB 保存持久化与回开回显、取消/Esc 隔离、暗色主题、清空全部（文件 0 字节、弹窗占用 0 B、实时保持）以及独立日志窗口。
- 冻结包运行验收：主包 `DreamAV.exe --version`（`DreamAV 0.37.7`）、`status`（exit 0，引擎正常加载）、真实 PE 扫描（exit 0，0.1s 安全）通过；BrewTotal 包 `tools/brewtotal_protocol_smoke.py` **14/14 passed**（7.5s，含 notepad Benign、恶意帧 Malware、错误帧与退出码校验，stderr 为空）、`tools/brewtotal_always_deep_probe.py` **12/12 passed**（3.9s，`enable_heuristics=false/true` 均强制极深扫描，良性/恶意判定与置信度一致，日志记录 `heuristics=True`，无 `data/cache` 生成、stderr 为空、退出码 0）。

## 11. 0.37.8：系统事件生命周期日志、日志详情增强与规则弹窗

### 11.1 用户可见改进

- **日志详情换行与逐字段复制**：日志展开详情中，长度超过 56 字符或含换行的字段独占整行并自动换行，不再单行横向滚动；每个字段提供独立「复制」按钮，并在原始日志头部提供「复制全部字段」与「复制原文」。命令行、路径等长内容可直接分行阅读与复制。
- **日志详情取消自动拦截**：对包含拦截地址/域名/URL 的日志记录（兼容 `address/domain/host/url/拦截地址/远端地址/目标地址/主机` 等字段与原文中的 URL/域名），详情底部显示「取消该地址自动拦截」，确认后调用 `logs.cancel_auto_block(address, add_allow=true)` 写入放行并刷新日志，无需到规则列表逐条查找。
- **系统事件日志与设置**：新增「防火墙」日志分类与中文字段（服务名、显示名称、驱动路径、父进程ID、规则增删改数量与名称等）。主动防御设置中新增「记录系统事件日志」卡片，可分别开关进程创建、驱动加载、Windows 防火墙变更并查看运行计数与最近错误。DreamAV 本体启动、正常退出、退出原因与异常退出都写入日志中心主动防御来源。
- **自动处理规则表格、搜索与编辑弹窗**：安装拦截白名单改为「类型/规则/备注/操作」表格，支持搜索、匹配计数、空态提示与编辑弹窗（类型、规则、备注）；程序执行控制规则支持搜索与编辑弹窗（名称、匹配类型、匹配内容、动作、启停、备注），Esc/遮罩/取消关闭，保存失败就地提示并保留输入。
- **设置窗口重播首次引导**：主动防御/设置面板新增「引导与导览」卡片，可重新打开首次使用向导或重新查看界面导览，不重置扫描历史、隔离区与规则。
- **通知与托盘管理**：安全体验中心新增「显示托盘消息提示」与「仅高危及严重事件弹出系统通知」「静默分类」配置并持久化，关闭桌面通知后事件仍进入通知中心。
- **文件选择器最大化与边缘缩放**：DreamAV 调起的系统文件/目录选择对话框补充最大化、最小化与可调整边框样式，高分辨率屏幕下可直接最大化选择和自由拖动缩放。

### 11.2 后端与稳定性

- 新增 `dreamav/guard/lifecycle_monitor.py`：统一写入与日志中心 `_parse_guard` 兼容的 `guard.jsonl`  JSONL 事件（`persist: true`）。`LifecycleMonitor` 后台线程用 Toolhelp 进程快照（`CreateToolhelp32Snapshot + Process32FirstW/NextW + GetProcessTimes`）做 PID/PID 复用差分，仅对新增 PID 按需读取 exe/命令行；用 `EnumServicesStatusExW` + 注册表 ImagePath 审计运行中驱动加载；用注册表配置与 FirewallRules 快照差分记录 Windows 防火墙配置/规则变更（任一配置被停用标记 warning）。单轮新进程上限与省略计数防止日志风暴，所有异常隔离只累加错误计数。
- `Guard.configure_system_events(patch)` 与 `WebApi.advanced_action("logs","configure_system_events")` 支持总开关与三项采集开关，运行中即时启停监控线程；`AuditLog._should_persist` 对 `persist` 或 `source=lifecycle` 强制落盘（仍尊重 `audit_mode=off`）。
- `SoftwareInstallGuard.update_whitelist` 与 `ExecutionControl.update_rule` 增加后端校验（类型非空、SHA-256 格式、去重、动作合法、启停），`advanced_defense.py` 新增 `install/update_whitelist` 路由。
- `ExperienceCenter` 新增 `desktop_notifications` 与 `desktop_critical_only` 并在推送通知时按严重级别/`critical` 穿透控制；`NativePicker.cs` 动态扩展 `#32770` 对话框样式并在关闭后停止监测。

### 11.3 测试与界面验收

- `tests/test_system_events_lifecycle.py` **11 passed**：覆盖事件落盘与日志中心解析、防火墙 warning 分类、本体启停/异常退出日志、AuditLog important 持久化、进程差分/PID 复用、驱动与防火墙差分、监控启停、白名单与执行规则编辑、WebApi 启停日志、运行时系统事件配置、通知托盘/仅高危开关。
- 真实 `Guard` 启停实测：监控线程启动并记录 `monitor_started`、4 个 `process_create` 等事件，识别 235 个运行中驱动与 513 条防火墙规则，停止后记录 `monitor_stopped` 且线程退出。
- 无头 Edge 真实界面端到端验收：v3 **27 项**全通过（详情逐字段复制/复制全部字段/无横向溢出、注入地址日志取消自动拦截并移除后端规则、系统事件状态/开关保存、设置重播首次使用向导、通知配置回显持久化、0 未捕获异常/0 console.error/0 坏资源）；v4 **34 项**全通过（安装白名单备注列/搜索/编辑保存、执行控制规则搜索/编辑/动作/备注/Esc 关闭、0 异常）。
- 全量 `pytest tests` **1974 passed, 4 skipped, 6 failed**；5 项为既有历史失败（`test_engine.py` 2、`test_engine_content_sniff.py` 2、`test_stack_fusion.py` 1）；另 1 项 `test_guard_r3.py::test_cli_guard_short_run` 暴露出初版系统事件监控用 `psutil.process_iter` 读取全部进程详情拖慢 Guard 启动导致 40s 超时，已改为 Toolhelp 快照 + 新进程按需读取后复测 `test_guard_r3.py::test_cli_guard_short_run` + `tests/test_system_events_lifecycle.py` **12 passed**（10.75s），无新增回归。
- `node --check log_center.js` 语法通过；`dotnet build csharp/src/DreamAV.WebHost/DreamAV.WebHost.csproj -c Release` 0 错误（1 条既有的 WebView2/WPF 框架版本警告）。
- 测试夹具隔离：UI 验收夹具显式把 `_advanced` / `_security_suite` 指向临时 root，未向仓库真实 `data/` 写入测试规则或事件。

### 11.4 0.37.8 打包与冻结运行验收

- 主发布包 `E:\le\0Safe\my2dream\dist\DreamAV` 重建完成，**597 文件 / 328.36 MB**；`DreamAV.exe --version` 返回 `DreamAV 0.37.8`；`status` 通过管道捕获 exit 0（树模型 1653 维 355 棵树、YARA 10 规则文件、PEiD、Enzyme、KNN、开集 ONNX 正常加载）；真实扫描 `C:\Windows\System32\notepad.exe --json` exit 0，判定 `clean`，`elapsed_ms=37.72`；`DreamAV.exe` SHA-256 `BDAEDAE764F63B240294C3933940E228D6A43D95B5EEE962C122F754835C6C73`；包内 `_internal/dreamav/gui_web/webui/log_center.js` 含 `cancel_auto_block`、`advanced_suite.js` 含 `openRuleEditor`。
- BrewTotal 扫描包 `D:\brewtotal_scanonly_0378\final` 重建完成，**383 文件 / 279.53 MB**；`DreamAV.BrewTotal.exe --version` 返回 `{"engine_status":{"code":"SUCCESS","message":"Engine initialized and ready."}}`（exit 0）；`tools/brewtotal_protocol_smoke.py` **14/14 passed**（5.5s），`tools/brewtotal_always_deep_probe.py` **12/12 passed**；`DreamAV.BrewTotal.exe` SHA-256 `D47FF294CB080E59E8EA00870997E9E3223E64E85E79666683C314B1328BD4DB`。
- 打包脚本：主包 `packaging\build.ps1 -NoZip`（PyInstaller + WebView2 宿主发布 + `slim_release.py` 瘦身）；BrewTotal 使用 `D:\brewtotal_scanonly_0378\build_0378.ps1`（`dreamav_brewtotal_scanonly.spec` → `prepare_brewtotal_scanonly.ps1`）；两包验证产生的 `data/logs`、`data/cache`、`data/tmp` 已清理。

## 12. 0.37.9 用户态策略闭环与通知/场景联动（2026-12-26）

### 12.1 功能与联动补齐

- **用户态安装拦截**：`Guard._on_process` 在程序执行控制后调用 `_handle_user_install_event`，当 `_r0_telemetry_thread` 存活（内核回调桥已评估安装）时跳过；Windows 系统目录进程不评估以避免干扰系统更新。`ask` 通过 `PromptManager` 弹窗（允许/拒绝，默认拒绝；拒绝在 `mode=="protect"` 下终止安装进程）；`notify_only` 记录中等级事件；白名单/UAC 继承/静默参数写入 `kind=install` 事件与日志。`SoftwareInstallGuard.evaluate` 补齐 `cmdline` 并在提示/询问详情追加静默参数；`advanced_suite.js` 待处理安装行展示静默参数徽章与 200 字命令行，日志类型筛选加入 `install`。
- **驱动首次加载策略**：`LifecycleMonitor.set_driver_callback` 在新运行驱动出现时回调 `Guard._on_lifecycle_driver_load`；解析服务映像路径、读取 PE 固定版本 `file_meta.file_version`、用 `_signature_state` 判定签名/发布者/WHQL（微软 WHQL 基底视为可信忽略）；首次未知驱动写入 `DriverControl.first_loads`，`notify/ask/block` 分别产出 `kind=driver` 日志，`enforcement="user_mode_audit"` 明示用户态审计，不宣称内核已阻断。`KernelTelemetryBridge._handle_image_event` 同样传入真实版本。
- **通知中心与场景自动识别**：`Guard.set_experience_center(center, scenario_interval=4.0)` 启动 `DreamAV-ScenarioAuto` 周期线程执行 `center.detect_scenario()`；`Guard._emit` 通过 `_notify_experience` 只把高价值事件推入通知中心（遵守托盘开关、仅高危、应用/分类静音、聚合）。`WebApi.guard_start` 与 `_enh_security_suite` 双向绑定，启动失败自动解绑。
- **日志持久化**：`AuditLog._should_persist` 重要模式增加 `high/critical` 裁决以及 `install/driver/firewall` 类别落盘；`report/log_center.py` 增加 `install → 软件安装` 与安装/驱动中文字段标签。

### 12.2 测试与验收

- `tests/test_guard_policy_orchestration.py` **8 passed**：覆盖用户态安装询问与静默参数、待处理记录、白名单/仅提示、拒绝终止安装进程、驱动首次加载与去重、生命周期驱动回调、体验中心通知过滤与场景线程启停、PE 固定版本读取、日志中心安装/驱动字段解析。
- 联合回归：`test_guard_policy_orchestration + test_guard_audit + test_system_events_lifecycle + test_advanced_security + test_security_suite` **63 passed**（61.47s）；Guard 与内核 API 回归 **204 passed**（119.55s，含 `test_guard_r3.py::test_cli_guard_short_run`）；`node --check advanced_suite.js` 通过。
- 0.37.9 冻结包验收：主发布包 `dist\DreamAV` **598 文件 / 328.51 MB**，`--version` 为 `DreamAV 0.37.9`，`status` 与 `notepad.exe` 真实扫描均 exit 0 / `clean`，`DreamAV.exe` SHA-256 `2231B337E961369D7D3AA907D43254000729A871CAEC479AEC3665CA4DCCEF83`；BrewTotal 包 `D:\brewtotal_scanonly_0379\final` **383 文件 / 279.53 MB**，`--version` 返回 `SUCCESS / Engine initialized and ready.`，协议冒烟 **14/14 passed**（7.4s）、强制深扫探针 **12/12 passed**，`DreamAV.BrewTotal.exe` SHA-256 `40D0A45ABBCE9570435362F1540DCD0BCD0CA5BECF4ADB9D11F4EBC1D6F52E9A`；验证产生的日志/缓存/临时目录已清理。
- 边界：本轮未重跑第二轮全量 pytest，也未重新执行无头 Edge 端到端 UI 验收；用户态安装/驱动拦截为策略闭环，驱动 `block` 仍明确标记 `enforcement=user_mode_audit`（不冒充内核阻断）。

## 13. 0.38.0 场景自动识别升级、启动项误报治理与系统级闭环（2026-12-26）

### 13.1 场景自动识别方式

- `DreamAV-ScenarioAuto` 线程每 4 秒调用 `ExperienceCenter.detect_scenario(auto=True)`，只读取前台窗口进程/标题/矩形与屏幕尺寸；不读取浏览历史、不联网。识别结果只影响通知免打扰，不关闭任何防护，`critical` 始终穿透。
- 分类优先级：专用会议客户端（Teams/Zoom/腾讯会议/WeMeet/Webex）前台即 `meeting` → 任意前台标题命中会议/通话/屏幕共享 → 游戏应用（启动器商店/库/社区页面除外）→ 办公/协作应用（飞书/钉钉/企业微信/Lark/Skype 普通窗口只算 `office`）→ 默认 `default`（全屏只记证据）。
- 自动防抖：自动轮询下连续 `scenario_confirm_polls`（默认 2，可配 1–10）次同一新场景才切换；未确认前保持当前场景并返回 `candidate/pending_count/pending_required`；手工/API 检测立即生效。`WebApi.scenario_detect` 新增 `window_title` 参数，`scenario_configure` 可配置 `scenario_confirm_polls`。
- 详情与全部规则见 `docs/SCENARIO_STARTUP_DRIVER_038.md`。

### 13.2 启动项误报治理

- `startup._publisher` 用 `signature_trusted` 校验证书链与可信名单，区分嵌入签名与 catalog 签名（修复 `ok` 被当未签名、ctfmon/SecurityHealth 等被误判）。
- `.lnk` 启动目录项通过 COM `WScript.Shell`（失败回退 ShellLink LinkInfo 二进制解析）读取目标与参数后再判定签名/路径/公司；无法解析的快捷方式只记低权重“快捷方式未解析”。
- `ops.enrich_startup_items` 新评分：可信签名+用户可写 0 分；有效证书链+用户可写 +4；无有效签名 +15；普通 PowerShell/脚本宿主/CMD +6；编码命令/隐藏窗口/URL/远程下载 +28；`\programdata\` 不再算临时目录；“建议关闭自启” +2；PUP 画像 +12（可信签名 +6）；目标不存在 +20。
- 本机 28 项启动项基线由 2 严重 + 6 高危 + 7 中危降为 **0 严重 / 0 高危 / 4 中危（均为目标不存在）/ 12 低危 / 12 无风险**。前端徽章改为可信发布者签名/已签名（证书链有效）/未签名或无法验证/快捷方式未解析。

### 13.3 驱动规则同步、网址桥接、零信任联动与驱动实际加载

- `Guard._driver_control_policy` + `reapply_driver_policy`：将 `DriverControl` 中启用的 `action=block` 规则（`.sys` 名单或 SHA-256）与 path/publisher/signature/hash 例外合并进 `VulnerableDriverGuard` 并下发内核；`WebApi.advanced_action("driver", ...)` 变更后立即热同步并返回 `kernel_sync`；总开关关闭时仅保留内置漏洞驱动名单。
- 浏览器扩展 `service-worker.js` 以 `&url=` 传完整地址，`WebApi.url_lookup(domain, url="")` 追加 `ExperienceCenter.classify_url` 实时分类；恶意网址调用 `handle_url_event` 并返回 `block=true/action=browser_page_block`，扩展兼容 `data.block || data.found`；清单版本 0.2.1，移除第三方品牌字样。
- `Guard._zero_trust_file_check` 把勒索诱饵篡改与文件批量改写登记到 `ZeroTrustRansomGuard.check`，事件附加 `zero_trust_protected/zero_trust_action/attribution=unknown/enforced=False`，明确无进程归因不自动阻断。
- 系统 UAC 提权启动已安装驱动后：`DreamAVKernel`（原有运行中）、`DreamAVWfp`（RUNNING）、`DreamAVFilter`（RUNNING）三驱动同时运行；内核仍保持只读 `monitor` 模式，非管理员 `python -m dreamav.r0 status` 返回 `available=true/read_only=true`。

### 13.4 测试与验收

- 新增 `tests/test_platform_closure_038.py` **8 passed**（场景多信号与协作软件不误判、自动防抖/3 次确认/手工立即生效、启动项评分、LNK 解析、驱动规则/哈希/例外/总开关同步、URL 实时分类与旧域名库兼容、零信任登记、扩展静态检查）。
- 联合回归 **81 passed**（40.76s）；Guard 核心/API/内核回归 **120 passed**（98.01s）；启动项评分定向 **6 passed**；`node --check enhancements.js` 与 `browser-extension/service-worker.js` 通过。
- 0.38.0 冻结包验收：主发布包 `dist\DreamAV` **604 文件 / 330.66 MB**，`--version` 为 `DreamAV 0.38.0`，`status` exit 0，真实扫描 `notepad.exe --json` exit 0 / `elapsed_ms=41.58`，`DreamAV.exe` SHA-256 `13BF4957BA02491E8955D54570521FF212BA6639B6EA55838E5E93010BDC35FF`；BrewTotal 包 `D:\brewtotal_scanonly_0380\final` **383 文件 / 279.59 MB**，`--version` 返回 `SUCCESS / Engine initialized and ready.`，协议冒烟 **14/14 passed**（6.6s）、强制深扫探针 **12/12 passed**，`DreamAV.BrewTotal.exe` SHA-256 `C7706AFA5E4311BB330896330F6975E5D6DF5C828CE5069D8874B34BA88F37A1`；验证产生的日志/缓存/临时目录已清理。主包由 `packaging\build.ps1 -NoZip` 构建，BrewTotal 由 `D:\brewtotal_scanonly_0380\build_0380.ps1` 构建。
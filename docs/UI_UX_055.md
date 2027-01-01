# DreamAV 0.55.0 · 跨模块实用新功能：运行诊断 / 扫描摘要 / 时间线导出 / 报告复制导出

0.55.0 围绕「看得懂、带得走、好排障」新增四组跨模块能力，并顺带修复了打开沙箱面板时的运行时异常。

## 1. 设置 → 关于：运行诊断摘要

- 新增 `dreamav/features/diagnostics.py::collect_diagnostics()`，**纯只读**收集运行环境，不修改任何配置、不访问网络、不上传数据。
- 检查项（固定 6 项，每项含 `id / level / label / title / detail / advice`）：
  1. **数据目录**：不存在 → 提醒；被文件占用 → 异常；可访问 → 正常。
  2. **磁盘空间**：读取数据目录所在分区；可用 `< 512 MB` → 异常（建议清理），`< 2 GB` → 提醒，其余正常。
  3. **日志占用**：统计 `data/logs` 文件数与总大小；`≥ 256 MB` → 提醒，`≥ 1 GB` → 异常，建议在日志中心清理或调整上限。
  4. **隔离区**：复用 `ops.quarantine_list_enhanced()` 的统计与自动清理配置；存在过期项且自动清理未开启 → 提醒；占用 `≥ 1 GB` → 提醒；读取失败时回退目录统计并提醒。
  5. **驱动安装组件**：调用 `driver_payload_status(project_root=root)`，缺少 `kernel/wfp/filter` 组件或安装脚本 → 提醒。
  6. **引擎资产**：只检查 5 项资产文件是否存在（树模型 `leakfree_v1_tree.txt`、CNN 模型 `malconv.onnx`、`dreamav_modern.yar`、`url_blacklist.json.sqlite3`、`dreamav_intel.sqlite3`），**不加载模型**；缺失列出名称并提醒。
- 汇总 `summary{status,label,ok,warn,error,total}`：任一异常 → `error/存在异常`，否则任一提醒 → `warn/有提醒项`，否则 `ok/运行正常`。
- 返回 `text` 纯文本摘要（版本、冻结/源码、管理员、系统、目录、磁盘、占用、组件、逐项 `[OK]/[提醒]/[异常]` 与建议），便于复制到工单或聊天记录。
- 后端：`WebApi.diagnostics_report()` 调用 `collect_diagnostics(self.root, self._enh_data_dir())`，`server.py::_ALLOWED` 加入 `diagnostics_report`；异常时返回 `{ok: false, error}` 中文错误。
- 前端：关于页新增 `#enh-diag-card`（状态胶囊 `#enh-diag-pill`、汇总 `#enh-diag-summary`、`重新检查` / `复制诊断信息` 按钮、逐项列表 `#enh-diag-checks`）。`onPanelShown('about')` 绑定并加载，不拦截原有 `loadAbout()`；失败态胶囊变红为「检查失败」并禁用复制，重新检查成功后恢复；复制成功提示「已复制运行诊断信息」。

## 2. 扫描结果：复制摘要

- `#section-actions` 在「导出 CSV」旁新增 `#enh-result-summary-btn`（「复制摘要」，悬停说明生成内容）。
- `enhancements.js::buildScanSummaryText()` 读取当前 `state.results / counts / mode / intensity / targets`：
  - 头部：`DreamAV 扫描摘要`、版本、生成时间、扫描模式与强度、扫描目标（最多 5 项，超出显示总数）；
  - 统计：`共 N 项 | 恶意 X | 可疑 Y | 安全 Z`（有错误项时追加 `| 错误 E`）；
  - 重点项：判定为恶意/可疑/错误或分数 `≥ 0.5` 的结果按风险分降序排列，最多 20 条，格式 `序号. [判定] 分数 路径 · 检测名`；超过 20 条时追加 `… 其余 N 条请使用「导出 CSV」查看。`；
  - 无威胁时写明「未发现恶意或可疑项。」；无任何结果时 Toast 提示「当前没有可复制的扫描结果」，不覆盖剪贴板；
  - 成功复制后 Toast「已复制扫描摘要」。

## 3. 安全时间线：导出当前筛选 CSV

- `.timeline-toolbar` 新增 `#timeline-export-csv`（悬停说明「导出当前筛选已加载的时间线事件（最多 1000 条），包含关键标记与备注」）。
- `app.js::renderTimeline(data)` 保存 `state.timelineEvents = events` 并调用 `syncTimelineExportBtn()`：无事件禁用按钮并显示「导出 CSV」，有事件显示 `导出 CSV（N）`；空结果或清空索引后自动禁用。
- `exportTimelineCsv()` 使用当前已加载（即当前筛选与条数范围）的事件：
  - 列：`时间 / 事件ID / 类型 / 严重度 / 关键标记 / 标记备注 / 进程 / 进程ID / 路径 / 规则ID / 详情 / 命令行 / 祖先链`；
  - 类型与严重度转中文标签；关键标记输出 `是/否`，仅标记项写入备注；祖先链与页面展示顺序一致（最多 5 级，`祖先 > 子进程`）；
  - 所有字段标准 CSV 引号转义，添加 UTF-8 BOM 与 CRLF，文件类型 `text/csv;charset=utf-8`；
  - 文件名 `dreamav-timeline-YYYYMMDD-HHMMSS.csv`，通过临时 `<a download>` + Blob URL 下载，4 秒后回收 URL；
  - 成功 Toast `已导出 N 条时间线事件：文件名`；失败给出中文错误。

## 4. 深入分析报告 / 沙箱 AI 解读：复制与导出 TXT

- 本地深入分析卡片在 `#deep-state` 后新增 `#deep-report-actions`（`复制报告` / `导出 TXT`）；共享 AI 小助手在 `#sandbox-ai-state` 后新增 `#sandbox-ai-actions`（`复制解读` / `导出 TXT`）；初始均 `hidden`，不占用未生成报告时的界面空间。
- `enhancements.js::initSandboxReportTools()` 为两个 `<pre>` 绑定 `MutationObserver`（监听 `hidden` 属性、子节点与文本变化）：
  - 报告/解读出现且非空时自动显示操作行；清空、隐藏或重新开始分析时自动隐藏；
  - 复制：使用统一 `copyText`，失败给出中文提示；成功 Toast「已复制深入分析报告」/「已复制 AI 解读」；
  - 导出：`text/plain;charset=utf-8` Blob 下载，文件名 `dreamav-deep-report-YYYYMMDD-HHMMSS.txt` / `dreamav-sandbox-ai-YYYYMMDD-HHMMSS.txt`，成功后 Toast 带文件名。

## 5. 顺带修复：打开沙箱面板的运行时异常

- 原 `loadPanel('sandbox')` 与云镜事件分支直接调用局部函数 `loadCloudmirrorCenter()`，导致打开沙箱面板时抛出 `ReferenceError: loadCloudmirrorCenter is not defined` 并中断后续初始化。
- 现将 `loadCloudmirrorCenter` 暴露为 `window.__dreamavLoadCloudmirrorCenter`，上述两处调用改为可选链调用，消除异常；其余局部调用保持不变。

## 6. 涉及文件

- 新增：`dreamav/features/diagnostics.py`、`tests/test_diagnostics_055.py`、`tests/test_ui_features_055.py`、`tools/ui_ux_check_055.py`、`docs/UI_UX_055.md`。
- 修改：`dreamav/__init__.py`（0.55.0）、`dreamav/gui_web/api.py`、`dreamav/gui_web/server.py`、`dreamav/gui_web/webui/index.html`、`app.js`、`enhancements.js`、`ux.css`、`CHANGELOG.md`。

## 7. 测试与验收

- 新增测试：`tests/test_diagnostics_055.py`（7 项：正常报告与文本、磁盘提醒/异常阈值、缺目录/驱动/资产提醒、日志与隔离区过期提醒、自动清理开启正常、API 与白名单、最小报告格式化）+ `tests/test_ui_features_055.py`（5 项：HTML 界面、白名单与后端方法、enhancements 绑定、时间线导出实现、CSS 覆盖）共 **12 passed**。
- 25 文件联合回归（0.55 新增 2 个 + 0.54/0.53/0.52/0.51/0.50/0.49 基线 23 个）**180 passed in 26.78s**。
- 新增无头真实界面验收 `tools/ui_ux_check_055.py`（Edge CDP，1440×1000 与 1100×900，临时数据目录 + 内存假时间线，不触碰真实配置）**19/19 PASS**，零运行时 JS 异常，覆盖：
  - 关于页 6 项诊断展示、复制文本、重新检查计数、失败态禁用复制、恢复；
  - 扫描摘要 25 条结果中截断 20 条、风险分排序、检测名、截断提示与空结果提示；
  - 时间线导出 2 条事件的 CSV 字节 BOM、表头、中文标签、关键标记/备注、命令行、祖先链、文件名与 Toast，空结果按钮禁用；
  - 深入分析报告与 AI 解读初始隐藏、出现后操作行显示、复制、TXT 导出内容与文件名、清空后隐藏；
  - 1440 与 1100 宽度关于页诊断卡、时间线工具栏无横向溢出；修复沙箱面板打开异常后全流程零 JS 异常。
- 既有界面检查全部无回退：`ui_ux_check_054.py` **25/25**、`ui_ux_check_052.py` **17/17**、`ui_ux_check_051.py` **20/20**、`ui_clarity_check.py` **39/39**、`ui_ux_check.py` **37/37**、`ui_smoke.py` **冒烟全部通过**。
- `node --check`（`app.js` / `enhancements.js`）与 `py_compile` 通过。
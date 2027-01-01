# DreamAV 0.54.0 跨模块实用功能

0.54.0 在多个互不相同的功能区同时补上四组高频实用能力：工具箱新增**文件指纹校验**，启动项管理新增**状态快照备份与恢复**，日志中心新增**筛选预设收藏**，隔离区与网络外联列表新增**一键复制**。不涉及扫描引擎、主动防御规则或驱动改动。

## 1. 改动总览

| 功能区 | 0.54.0 新增能力 | 解决的实际问题 |
| --- | --- | --- |
| 工具箱 | 文件指纹校验（MD5 / SHA-1 / SHA-256 / SHA-512） | 下载文件后核对官网摘要，不必打开命令行或第三方网站；支持自动识别期望值算法、即时重比、拖放、复制 |
| 工具箱 → 启动项管理 | 启动项状态快照：备份当前启停状态、恢复前差异预览、二次确认恢复、删除快照 | 调整启动项前先备份；装机/排障后一键还原到已知状态，失效/缺失项自动跳过，快照后新增项不受影响 |
| 日志与报告 → 日志中心 | 筛选预设收藏（来源 / 搜索 / 级别 / 分类 / 时间 / 扫描批次 / 载入条数） | 常用排查视图一键复用；预设保存在本地，刷新和重启后仍在 |
| 工具箱 → 隔离区 | 每条隔离项新增「复制哈希」 | 复制完整 SHA-256 提交上报或比对，不改变勾选状态 |
| 主动防御 → 网络 / ETW | 每条外联新增「复制」 | 一键复制进程/PID/本地/远端/协议/状态/风险分/路径/发布者/签名与阻断详情 |

## 2. 后端与接口

### 2.1 文件指纹校验（`dreamav/features/file_hash_tool.py`）

- `compute_fingerprint(path, expected="")` 以 1 MiB 分块流式计算 MD5、SHA-1、SHA-256、SHA-512，使用 `hashlib.new(name, usedforsecurity=False)` 兼容 FIPS 环境；全程只读、不修改文件、不上传网络。
- `normalize_expected_digest(raw)` 去除空白、冒号、连字符和常见 `SHA256:` / `MD5=` 等前缀后按长度识别算法（32→MD5、40→SHA-1、64→SHA-256、128→SHA-512）；格式/长度非法在 `match.error` 返回中文原因。
- 返回 `ok/path/name/size/mtime/mtime_ts/hashes/match/elapsed_ms`，`match` 含 `provided/algorithm/label/value/matched/error`；目录、缺失或空白路径返回 `ok=False` 中文错误。
- `WebApi.file_fingerprint(path, expected)` 与 `server.py` 白名单 `file_fingerprint` 接入本地 HTTP 服务。

### 2.2 启动项状态快照（`dreamav/scan/startup_snapshot.py`）

- 存储文件 `data/startup/snapshot.json`（版本 1），保存时读取当前启动项并在锁内以临时文件 + `os.replace` 原子写入；只保存 `id/name/enabled/path/source` 与 `saved_at/counts`。
- `status()` 返回快照元信息（是否存在、保存时间、计数）与当前启动项计数；`save()` 覆盖旧快照并返回新状态；`delete()` 删除快照文件。
- `restore(dry_run=True, confirm=False)`：预览阶段读取快照并逐项比较当前启动项，生成启用/禁用计划与跳过列表——当前系统未找到该项、目标文件已失效（`exists=False`）、不支持启停（`can_disable=False`）均写入跳过原因；快照之后新增的项不触碰。执行阶段要求 `confirm=True`（否则返回“需二次确认”错误），逐项调用 `startup.enable_startup / disable_startup`，单项失败单独记录到 `failed`，不会中途推翻已完成项；部分失败时 `ok=True` 且 `complete=False`。
- 损坏 JSON 返回中文 `ValueError`，`status()` 暴露错误，`save()` 可覆盖修复。
- `WebApi` 新增 `startup_snapshot_status / save / restore / delete`，`server.py` 白名单同步加入；保存、恢复、删除写入 `ops.audit` 审计；配置备份 allowlist 加入 `data/startup/snapshot.json`（标签「启动项状态快照」）。

### 2.3 日志中心筛选预设

- 纯前端 `localStorage` 持久化（键 `dreamav.log.presets.v1`，最多 8 个、名称最长 24 字），不新增后端接口。
- 预设保存 `id/name/source/query/level/category/range/customStart/customEnd/scanFile/lines`；同名忽略大小写覆盖更新，读取时兼容数组与 `{version, items}` 两种结构并去重截断。
- 保存后以胶囊形式显示在筛选区下方，悬停 `title` 给出完整筛选摘要；点击胶囊一键恢复全部筛选控件、同步持久化偏好并刷新日志；`×` 删除；`Esc` 关闭命名表单。

### 2.4 复制增强与样式

- 隔离区条目增加 `data-enh-q-copy` 按钮，点击时阻止事件冒泡到整行勾选框，复制完整 `sha256` 后仅提示、不调用选中逻辑，重载列表时改为保留已有勾选集合（只防抖刷新数据）。
- 网络外联每行操作区首位新增「复制」按钮，`networkConnectionText(item)` 输出进程/PID、本地/远端、协议/状态、风险分与标签、程序路径、发布者、签名状态、阻断标记的多行纯文本。
- `ux.css` 新增启动项快照栏、文件指纹卡片（拖放区、哈希行、主行高亮、校验一致/不一致/格式提示）、日志预设胶囊与命名表单样式，沿用现有浅色/深色主题变量与 `[hidden]` 规则，窄屏自动换行。

## 3. 前端界面

- `index.html`：工具箱常用工具新增第 5 个入口「文件指纹校验」（`data-toolbox-target="fingerprint"`，图标复用 `#i-fileprotect`，搜索关键词含文件指纹 / fingerprint / 哈希 / md5 / sha1 / sha256 / sha512）；新增 `data-view="fingerprint"` 面板（路径输入、计算/清空、拖放区、期望摘要输入、结果卡片）；启动项面板新增 `#enh-s-snapshot` 状态栏与三个按钮；日志筛选卡片新增 `#log-preset-row` 与命名表单。
- `app.js`：`PANELS.fingerprint`、`WORKSPACE_OF_PANEL.fingerprint = 'toolbox'`，`DreamAVBridge` 导出 `hostDropPaths`。
- `enhancements.js`：文件指纹计算/比对/复制/拖放/回车触发；启动项快照保存/状态渲染/差异预览文本/二次确认恢复/删除确认；隔离区与网络外联复制。
- `log_center.js`：预设加载/清洗/持久化/渲染/保存/同名更新/套用/删除、`Esc` 优先级与控件同步。
- 工具箱入口总数由 12 增至 13，同步更新既有静态与真实界面检查中的入口数量断言（工具能力本身未变）。

## 4. 新增与修改文件

| 文件 | 说明 |
| --- | --- |
| `dreamav/features/file_hash_tool.py` | 新增：本地文件指纹计算与期望摘要比对 |
| `dreamav/scan/startup_snapshot.py` | 新增：启动项状态快照存储、差异预览与恢复 |
| `dreamav/gui_web/api.py` | 新增 `file_fingerprint` 与四个 `startup_snapshot_*` 方法 |
| `dreamav/gui_web/server.py` | 白名单加入 5 个新 API |
| `dreamav/gui_web/ops.py` | 快照文件加入配置备份 allowlist 与标签 |
| `dreamav/gui_web/webui/index.html` | 指纹面板与入口、启动项快照栏、日志预设行 |
| `dreamav/gui_web/webui/app.js` | 指纹面板路由与拖放路径桥接 |
| `dreamav/gui_web/webui/enhancements.js` | 指纹、快照、隔离区/网络复制逻辑 |
| `dreamav/gui_web/webui/log_center.js` | 筛选预设收藏全套逻辑 |
| `dreamav/gui_web/webui/ux.css` | 三组新界面样式 |
| `dreamav/__init__.py` | 版本号 `0.53.0 → 0.54.0`（`ux.js` 保持 `0.51.0`） |
| `tests/test_file_hash_tool_054.py` | 新增：指纹归一化、计算、比对与错误路径 |
| `tests/test_startup_snapshot_054.py` | 新增：快照保存/状态/预览跳过/确认门槛/执行/删除/坏文件 |
| `tests/test_ui_features_054.py` | 新增：前端与 API 静态契约 |
| `tools/ui_ux_check_054.py` | 新增：Edge CDP 真实界面验收 25 项，支持 `--shots` |
| `docs/UI_UX_054.md` | 新增：本文档 |

## 5. 验证结果

- 0.54 新增 3 个测试文件：**14 passed in 3.43s**。
- 23 文件联合回归（0.54 新增 + 0.53/0.52/0.51/0.50/0.49 UI 与计划/方案/排除、高级防护、平台闭环 039–041、Guard 内存/内核、日志中心、安全套件、隔离安全、AI 助手）：**168 passed in 25.30s**。
- 真实界面验收 `tools/ui_ux_check_054.py --shots …`（Edge CDP 1440×1000 与 1100×900，临时目录隔离快照、审计与假启动项，假隔离区/网络数据）：**25/25 PASS**、零运行时 JS 异常。覆盖：
  - 工具箱搜索入口打开指纹面板；真实文件计算四种摘要且 SHA-256/MD5 与 Python `hashlib` 一致；带 `SHA256:` 前缀、大写、空格、冒号的期望值即时识别并“校验一致”；`0`×64 显示红色“校验不一致”；非法格式显示格式提示；复制 SHA-256 与完整路径；清空复位；缺失文件明确报错。
  - 启动项快照栏初始“尚未备份”；点击备份写入 4 项（启用 3 / 禁用 1）；把假启动项 A/B 反转、移除 E、新增 F 后点恢复，弹出二次确认并正确列出“启用 Alpha / 禁用 Beta / 跳过 GoneLater / 新增 1 项不受影响”；确认后实际调用启停恢复 A=true、B=false、C=true、F=false 并刷新列表；再次恢复直接提示无需恢复且不弹框；删除快照需确认、不改变当前状态并禁用恢复/删除按钮。
  - 日志预设空态、收藏按钮预填当前搜索词、`Esc` 关闭表单、保存后 localStorage 结构完整、重置筛选后点胶囊恢复来源/搜索/级别/时间范围/条数并提示、同名更新不重复、整页刷新后预设仍在且可套用、删除后胶囊与存储同步清空。
  - 隔离区「复制哈希」写入完整 SHA-256、不勾选且“已选 0 项”；网络外联「复制」输出完整连接详情并保留定位/后续操作按钮。
  - 1440 与 1100 宽度无横向溢出，全流程无运行时 JS 异常。
- 既有界面检查无回退：`tools/ui_ux_check_052.py` **17/17 PASS**、`tools/ui_ux_check_051.py` **20/20 PASS**、`tools/ui_clarity_check.py` **39/39 PASS**、`tools/ui_ux_check.py` **37/37 PASS**、`tools/ui_smoke.py` **`[PASS] Web 界面冒烟全部通过`**。
- `node --check` 对 `app.js / enhancements.js / log_center.js` 与 `py_compile` 均通过。

## 6. 截图与验收产物

- 真实界面截图：`C:\Users\Lenovo\AppData\Local\Temp\ux_shots_054\`（3 张：`01_fingerprint_match.png` 文件指纹校验一致与四种摘要、`02_startup_snapshot_confirm.png` 启动项快照差异预览确认框、`03_log_presets.png` 日志中心预设胶囊与已套用筛选）。
- 验收日志：`C:\Users\Lenovo\AppData\Local\Temp\ui_clarity_check_r054.txt`、`ui_ux_check_r054.txt`、`ui_ux_check_052_r054.txt`、`ui_ux_check_051_r054.txt`、`ui_smoke_r054.txt`。

## 7. 0.54.0 主包

主包位于 `dist\DreamAV` 与 `dist\DreamAV-0.54.0-win64.zip`，文件数、体积、SHA-256 与冻结包验收结果见 `CHANGELOG.md` 0.54.0 条目。
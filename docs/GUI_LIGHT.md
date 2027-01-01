# DreamAV 浅色主界面重构（GUI_LIGHT）

> 用户反馈原话：**“这个主界面不太好。1.太杂了 2.要是白的 3.要美观”**
>
> 本文记录 `dreamav/gui_web/webui/` 的重构结果、设计规范、真实 HTTP 证据与未解决项。
> 接口契约（`dreamav/gui_web/api.py` / `server.py`）未做任何修改。

## 1. 结果概览

主界面从“深色 5 页堆叠”改为“白色三块 + 图标导航次级面板”：

```
┌────┬──────────────────────────────────────────────────────────────────┐
│    │  DreamAV │ 安全扫描          ✓Genome ✓Neuron ✓Motif ✓Enzyme      │
│ 图 │                          –Receptor –Zerosta     引擎详情 ›     │
│ 标 ├──────────────────────────────────────────────────────────────────┤
│ 导 │ 检查这台电脑                                 [本机引擎已就绪]    │
│ 航 │ 扫描完全在本机完成，文件不会离开你的设备。                      │
│    │ ┌──────────────┐┌──────────────┐┌──────────────┐               │
│ 扫 │ │ 全盘扫描      ││ 快速扫描 ✓   ││ 自定义扫描    │               │
│ 描 │ └──────────────┘└──────────────┘└──────────────┘               │
│ 隔 │ 已选择 11 个扫描位置                        [开始扫描]          │
│ 离 │ [C:\...Temp] [C:\...Local] [C:\...Roaming] …                    │
│ 信 │ 拖入文件或文件夹 / 粘贴路径                                     │
│ 任 │ 进度：扫描完成  9 个文件 · 10.6 秒  ████████████████████████    │
│ 日 ├──────────────────────────────────────────────────────────────────┤
│ 志 │ 扫描结果  9 个文件 · 用时 10.6 秒  ●恶意 6  ●可疑 0  ●安全 3  │
│ 报 │ 文件名 │ 判定 │ 风险分 │ 检测名 │ 大小 │ 耗时      [隔离][信任] │
│ 告 │ ...实时追加的结果行...                              → 右侧详情  │
│ 引 │                                                                  │
│ 擎 │                                                                  │
└────┴──────────────────────────────────────────────────────────────────┘
```

* **顶部细标题栏（56px）**：品牌字标 + “安全扫描” + 引擎状态汇总胶囊（如「引擎 5/6」，
  点击展开详情）+ 引擎详情入口 + 主题切换按钮。
* **中央扫描动作区**：全盘 / 快速 / 自定义三张模式卡；目标摘要、已选路径 chips、
  开始/停止、拖拽区、进度条；“引擎/深度”高级选项**默认收起**，点开为浮层，
  选择强度、引擎开关、拆解深度，不占用主界面空间。
* **结果区**：空状态 → 结果表格（文件名、判定、风险分、检测名、大小、耗时）+ 右侧
  点击展开的详情抽屉；有结果时出现搜索框，可即时筛选文件名/检测名。
* **快捷键**：`Ctrl+Enter` 开始扫描，`Ctrl+K` 聚焦筛选框（无结果时聚焦路径输入），
  `Ctrl+Shift+L` 切换深色/浅色；主题按钮 Shift+点击恢复“跟随系统”。
* **左侧 68px 图标导航**：扫描、启动项、主动防御、隔离区、信任区、日志、报告、引擎详情、关于。
  除“扫描”外全部收进左滑次级面板，**默认收起**；打开时面板标题同步到顶部标题栏。
* **启动项管理**：真实枚举 HKCU/HKLM 的 Run/RunOnce、WOW6432 与启动目录；
  显示来源、命令、公司名、用户可写/目标缺失/签名白名单标记；支持单个/全部加入扫描；
  注册表项可禁用/恢复，禁用前把原值备份到 `data/startup/disabled.json`，系统级需要管理员。
* **系统托盘**：常驻托盘菜单「打开 DreamAV / 快速扫描 / 退出」，双击托盘图标恢复窗口；
  最小化仍保持系统默认行为。

### 1.1 截图

浅色（高级选项默认收起、顶部引擎汇总）：

![浅色首页](gui_home_light.png)

深色（同一套组件，仅 token 变化）：

![深色首页](gui_home_dark.png)

R3 深色侧边面板：

![主动防御深色](gui_guard_dark.png)

结果筛选：

![结果筛选](gui_results_filter.png)

启动项管理：

![启动项管理](gui_startup.png)

## 2. 设计规范

### 2.1 色板（`style.css :root`）

| 语义 | 色值 | 用途 |
|---|---|---|
| 主背景 | `#FFFFFF` | 页面、卡片、抽屉、面板 |
| 分区 | `#F5F6F8` / `#F9FAFB` | 图标底座、表头、空状态图标、浅色分区 |
| 描边 | `#E7E9EE`（1px）/ `#D7DAE2` | 卡片、表格、面板分隔 |
| 正文 | `#14161A` / `#3F4756` / `#5B6472` / `#6B7280` | 四级文字层次 |
| 主色 | `#4F46E5`，hover `#4338CA`，浅底 `#EEF0FF`，描边 `#C9CAFE` | 主按钮、选中态、焦点、进度 |
| 安全 | 文字 `#067647` / 底 `#ECFDF3` / 描边 `#ABEFC6` | clean 徽章 |
| 可疑 | 文字 `#B54708` / 底 `#FFFAEB` / 描边 `#FEDF89` | suspicious 徽章 |
| 恶意 | 文字 `#B42318` / 底 `#FEF3F2` / 描边 `#FECDCA` | malicious 徽章 |

圆角：卡片/面板/抽屉 `12px`，控件 `9px`，小按钮 `8px`，胶囊 `999px`。
阴影：`0 1px 2px rgba(16,24,40,.05)` 起步；抽屉/面板用大而淡的投影，不使用彩色发光。
字体：`"Microsoft YaHei UI", "Microsoft YaHei", "Segoe UI", system-ui`，正文 12.5–13px，
标题 22/17/15px，辅助文字 11–11.5px；行高紧凑但保留呼吸感。

**深色主题**：同一套语义 token 由 `html[data-theme="dark"]` 覆盖（背景 `#0B1017`、
卡片 `#151D29`、描边 `#253243`、正文 `#E8EEF7`、主色 `#818CF8`）；所有组件共用
`--surface / --line / --ink-*`，不另写一套深色选择器。默认跟随系统，选择写入
`localStorage` 的 `dreamav.theme`；首屏在 CSS 前用内联脚本定主题，避免白屏闪烁。

**原生宿主同步**：页面 `applyTheme` 还会发 `{type:"dreamav.theme", dark}`，宿主据此
切换 DWM 深色标题栏、窗口/WebView2 默认底色和 R3 原生告警配色；首次启动按系统
`AppsUseLightTheme` 猜测，页面加载后校正。主窗口位置/大小/最大化写入
`%LOCALAPPDATA%\DreamAV\window.json`，下次恢复；宿主启用 PerMonitorV2 DPI。

![宿主深色标题栏](gui_host_dark.png)

原生告警也跟随深色主题（合成 `dreamav.alert` 实测）：

![深色右下角提示](gui_alert_dark_toast.png)

![深色紧急弹窗](gui_alert_dark_urgent.png)

**任务栏进度与完成提示**：扫描时通过 `dreamav.scan` 消息更新 Windows 任务栏进度条
（进行中/暂停/出错/清除）；窗口不在前台且扫描完成发现威胁（或出错）时，宿主在
右下角弹一次完成提示，点击回到主窗口。

### 2.2 对比度审计（WCAG）

用脚本按相对亮度计算（文字阈值 4.5:1，控件边界 3:1）：

| 前景 / 背景 | 比值 | 结论 |
|---|---|---|
| `#14161A` / `#FFFFFF` | 18.11 | AA |
| `#3F4756` / `#FFFFFF` | 9.35 | AA |
| `#5B6472` / `#FFFFFF` | 5.98 | AA |
| `#6B7280` / `#FFFFFF` | 4.83 | AA |
| `#6B7280` / `#F9FAFB` | 4.63 | AA |
| `#4F46E5` / `#FFFFFF` | 6.29 | AA |
| 白字 / `#4F46E5` | 6.29 | AA |
| `#B42318` / `#FEF3F2` | 6.05 | AA |
| `#B54708` / `#FFFAEB` | 5.20 | AA |
| `#067647` / `#ECFDF3` | 5.40 | AA |
| 表头 `#667085` / `#F9FAFB` | 4.76 | AA |
| 控件边界 `#8A94A3` / `#FFFFFF` | 3.07 | UI 3:1 |

唯一低于 4.5 的 `#6B7280 / #F5F6F8`（4.47）只用于装饰性图标，不承载文字。

### 2.3 图标与资源

* 27 个内联 SVG `<symbol>`，统一 24×24 viewBox、1.5px 线性描边；
  `currentColor` 继承文字/状态色，无 emoji。
* 无任何外部 CDN、字体、图片、`@import`、远程 `url()`。
  真实 HTTP 校验：`http_links=0, css_import=0, css_url_http=0, js_fetch_external=0`。
* 状态用“图标 + 文字 + 颜色”三重表达，未加载引擎显示 `–`，不会伪装成可用。

### 2.4 动效与性能

* 页面切换/次级面板/详情抽屉用 `transform + opacity`（160–240ms）；选项浮层、
  目录树对话框、结果行、chips 各 140–180ms 入场；按钮按下 100ms；主题切换
  220ms 颜色过渡。全部只动 `transform/opacity/颜色`，不触发布局。
* 结果筛选即时生效，隐藏行不参与全选/批量操作，避免误处置隐藏项。
* 尊重 `prefers-reduced-motion`：系统开启减少动态时，动画/过渡降到 0.001ms。
* 没有整页刷新、没有框架、没有远程请求；页面加载 = 1 个 HTML + 1 个 CSS + 1 个 JS。
* 结果流式刷新：`poll_events` 320ms 轮询 → 结果进入队列 → `requestAnimationFrame`
  每帧最多插入 80 行；扫描结束时同步排空队列，保证“完成”时表格完整。
* 单个 DOM 上限 4000 行（防全盘扫描几十万文件卡死），超出时表格底部提示
  “仅渲染前 4000 条；统计与导出仍包含全部 N 条”，不丢后端数据。

## 3. 功能保留清单

| 原功能 | 新界面实现 | 验证 |
|---|---|---|
| 扫描结果流式刷新 | `/api/poll_events` + rAF 批量追加 | E2E：9 行逐条出现，`rows=9` |
| 风险分级徽章 | 恶意/可疑/安全/无法判定四色徽章 + 风险分细条 | 截图与 DOM 校验 |
| 表头全选 | 表头自定义复选框，含 indeterminate | E2E：`checked=9, selectedRows=9` |
| 批量隔离 / 信任 | 结果区按钮 → `quarantine_add` / `trust_add` | 按钮启用状态已验证；写操作未执行（见 §7） |
| 导出报告 | 结果区“导出报告” → `export_report`；报告面板显示 HTML/JSON 路径并可打开 | 面板计数/按钮可用已验证；写操作未执行 |
| 日志实时查看 | 日志面板 2s 轮询 `log_tail`，可切行数/清空/暂停实时 | E2E：3213 字符，真实日志路径 |
| 隔离区 / 信任区 | 左侧图标面板，列表 + 全选 + 还原/删除、移除 | 真实读取：0 条隔离 / 0 条白名单 |
| 六引擎状态 | 顶部「引擎 N/6」汇总胶囊（tooltip 列出各引擎）+ 引擎详情面板 | 与后端 `engines` 一致 |
| 全盘 / 快速 / 自定义 | 三种模式读取 `list_drives` / `quick_targets` / 自定义路径 | E2E：3 / 11 / 9 个目标 |
| 引擎选项 | “引擎/深度”浮层（默认收起）；复选框 + 拆解深度滑杆 + 默认/全开 | 默认收起后仍可一键展开，选项值不变 |
| 主题 | 顶部主题按钮：深色/浅色一键切换，Shift+点击跟随系统；持久化到 localStorage | smoke 校验深色背景/面板颜色 |
| 原生宿主 | 深色标题栏/窗口底色/告警配色随页面主题切换；窗口位置大小最大化记忆；PerMonitorV2 | 深色标题栏截图 + 关闭重开恢复窗口 1200×800@(100,100) |
| 任务栏 / 完成提示 | 扫描进度写入任务栏；窗口不在前台且发现威胁时右下角完成提示 | 合成 `dreamav.scan` 消息实测，深色告警截图 |
| 结果筛选 | 有结果时显示搜索框，按文件名/路径/检测名过滤；隐藏行不参与全选 | smoke 校验筛选/清空 |
| 安全文件 | 目标栏勾选「安全文件」，扫描时把 clean 行也返回；扫描完成后勾选会提示下次生效 | smoke 校验选项存在 |
| 安装包内层文件 | 结果详情显示安装包内层路径、大小、类型和逐文件判定；超过 300 条只展示前 300 | 真实 7z SFX 解出 106 条 path；API payload 校验 |
| 启动项管理 | 枚举 Run/RunOnce/启动目录；标记公司、用户可写、目标缺失、签名白名单；加入扫描/定位/禁用/恢复 | smoke 校验真实启动项列表；HKCU 测试键完成禁用→恢复真实读写 |
| 系统托盘 | 菜单：打开 DreamAV / 快速扫描 / 退出；双击图标恢复窗口 | 宿主编译 + 托盘入口代码 |
| 路径选择 | 系统文件夹选择（`pick_folders`）+ 手工绝对路径 + 拖入 | 见 §7 限制 |
| 关于 / 版本 | 关于面板显示版本、根目录、日志与报告路径 | E2E：v0.1.0 与真实路径 |

其他交互：`Esc` 依次关闭详情 / 面板 / 选项浮层；抽屉打开时焦点进入对话框；
`Ctrl+Enter` 开始扫描，`Ctrl+K` 聚焦筛选/路径，`Ctrl+Shift+L` 切换主题；
提示条 2.6s 自动消失；空状态、无结果、后端断连都有独立文案。

## 4. 后端契约（未改动）

前端只调用现有 `_ALLOWED` 方法，全部为 `POST /api/<方法名>`，body `{"args":[...]}`：

```
get_status, list_drives, quick_targets, pick_folders,
start_scan, stop_scan, poll_events,
quarantine_add, quarantine_list, quarantine_restore, quarantine_delete,
trust_list, trust_add, trust_remove, trust_add_file,
log_tail, clear_log, export_report, open_path
```

说明：任务简报里的 `/api/engines`、`/api/status` 在现有 `server.py` 中并不存在；
真实契约是上面的“方法名端点”，状态统一从 `get_status` 获取。本次**没有**为了
方便而新增端点或修改字段，`api.py`、`server.py` 均未改动（文件时间戳可核对）。

## 5. 真实证据

### 5.1 最终 HTTP 冒烟（真实服务，no-proxy opener）

服务：`ApiServer(WebApi(), port=18083)`，真实 `ThreadingHTTPServer`。

```
GET  /              -> 200 text/html       26366 bytes
GET  /style.css     -> 200 text/css        40951 bytes
GET  /app.js        -> 200 application/js  61891 bytes
external dependency scan: http_links=0 css_import=0 css_url_http=0 js_fetch_external=0
light tokens: white=True bg_subtle=True accent=True radius12=True inline_svg_symbols=27
POST get_status     -> 200 4.2ms  ok=True  version=0.1.0
engines: ✓Genome ✓Neuron ✓Motif ✓Enzyme –Receptor –Zerosta  (4/6 loaded)
POST quick_targets  -> 200 2.6ms  count=11
POST list_drives    -> 200 1.5ms  ['C:\\', 'D:\\', 'E:\\']
POST start_scan (C:\Windows\System32\notepad.exe) -> 200 660.1ms {'ok': True}
scan done=True results=1 elapsed=1.2s
  verdict=clean 安全 score=0.001815 size=360448 elapsed_ms=154.94 detection=(none)
  sha256=468ffe129c395abf…  path=C:\Windows\System32\notepad.exe
POST quarantine_list -> 200 entries=0
POST trust_list      -> 200 entries=0
POST log_tail        -> 200 chars=1642
```

官方自检 `tools/test_webapi.py`（直接调用每个 WebApi 方法）：

```
[status] ok=True 版本=0.1.0
[引擎] Genome=✓ Neuron=✓ Motif=✓ Enzyme=✓ Receptor=– Zerosta=–
[壳] 45 家族 / 1 配方
[快速扫描目标] 11 个
[盘符] ['C:\\', 'D:\\', 'E:\\']
[扫描] 收到 857 条结果
[隔离区] 0 条   [信任区] 0 条   [日志] 1642 字符
[结果] 全部通过
```

### 5.2 真实 UI 端到端（无头 Edge + CDP 操作真实按钮）

不是 Mock、不是拼接假数据：浏览器打开真实 `http://127.0.0.1:18083/`，由脚本
**点击页面里的真实 DOM**（自定义模式 → 输入框 → 添加 → 开始扫描 → 点击结果行 →
左侧图标导航），所有数据来自 Python 服务。

扫描目标（9 个真实文件）：

* 6 个真实恶意样本：从项目自带 `data/raw/malware/dataset4.zip`（MalwareBazaar
  Trojan-Downloader.Win32.IstBar 集合）临时解出到 `%TEMP%\dreamav_gui\samples\IstBar_0*.exe`；
* 3 个真实系统文件：`C:\Windows\System32\notepad.exe`、`kernel32.dll`、
  `WindowsPowerShell\v1.0\powershell.exe`。

E2E 断言（全部通过，浏览器 console errors = `[]`）：

```
boot: 6 pills, 4 on / 2 off, 11 quick targets, mode=quick, ready=true
custom targets: 9
scan: scanState=done, results=9, rows=9
      counts: 恶意 6 可疑 0 安全 3
      progress: 扫描完成 · 9 个文件 · 10.6 秒
      targetSub: 9 个位置 · 共 9 个文件
select-all: checked=9, selectedRows=9, 隔离/信任按钮 enabled
detail: IstBar_02.exe · 恶意 · 0.9997 · Neuron:Trojan.Generic
        engineScores=2, SHA256 present, actions visible
engines panel: 6 行（Genome/Neuron/Motif/Enzyme 已加载；Receptor 未加载；Zerosta 已停用）
               thresholds ≥0.85 / ≥0.55，壳识别 45 家族 / 1 配方
log panel: 3213 字符，真实日志路径
quarantine / trust: 0 条（真实读取）
options: 3 个复选框，depth=2
modes: full=3 / quick=11 / custom=9
reports: 9 个文件，导出按钮可用，报告目录真实
about: v0.1.0，项目根目录真实
console errors: []
```

### 5.3 截图（真实 HTTP 路径 + 真实数据）

| 文件 | 内容 |
|---|---|
| `data/reports/gui_light_empty.png` | 空状态主界面：真实 4/6 引擎、11 个快速扫描目标、清爽空状态 |
| `data/reports/gui_light_scan.png` | 扫描结果态：9 个真实文件，6 恶意 / 3 安全，进度完成 |
| `data/reports/gui_light_results.png` | 结果区滚动视图：表格完整行、判定/风险分/检测名/大小/耗时 |
| `data/reports/gui_light_detail.png` | 右侧详情抽屉：真实恶意样本的判定依据、引擎分、壳识别、哈希 |
| `data/reports/gui_light_engines.png` | 左侧图标导航打开的引擎详情次级面板：六引擎真实状态 |

分辨率 1440×900 @1.25 DPR（1800×1125 PNG）。缩略：

![空状态](../data/reports/gui_light_empty.png)
![扫描结果](../data/reports/gui_light_scan.png)
![详情抽屉](../data/reports/gui_light_detail.png)

### 5.4 视觉自查（人工阅读截图）

* 三块信息层级清楚，主色只出现在主按钮、选中模式和进度；没有大面积彩色。
* 表格行高 44–48px，文件名/目录两行，鼠标悬停与选中都有反馈；空状态居中且留白充足。
* 抽屉只压暗背景，不改变底层布局；详情信息分组（文件信息 / 引擎分 / 依据 / 壳 / 哈希）。
* 引擎面板用“状态图标 + 已加载/未加载/已停用”文案，未加载引擎没有被显示成可用。

## 6. PyQt5 主题兼容

`dreamav/gui/theme.py` **没有删除任何旧常量**：

* 原 `COLORS`、`VERDICT_COLORS`、`QSS`（深色）原样保留，PyQt5 版继续使用深色主题；
* 新增 `LIGHT_COLORS`、`LIGHT_VERDICT_COLORS`、`LIGHT_QSS`，与 WebView2 浅色界面同一套
  色板，供后续需要浅色的 Qt 窗口引用；
* 验证：`python -m py_compile dreamav/gui/theme.py` 通过；`from dreamav.gui import theme`
  成功，深色 `COLORS` 15 个键、浅色 23 个键，QSS 均可正常格式化。

## 7. 已知限制 / 未解决项

1. ~~**文件夹选择依赖宿主桥**~~（2026-11-22 已修复）：主入口改成应用内的
   「选择查杀目录」对话框（`dreamav/gui_web/webui/app.js` 的 `dirPicker`）：常用位置
   预设 + 磁盘目录树 + 复选框多选，可一次勾选任意多个目录后统一添加；原生
   `IFileOpenDialog`（`dreamav/gui_web/folder_picker.py`，支持 Ctrl 多选）保留为
   对话框里的「系统对话框…」备用入口。pywebview 可用时仍优先用它。
2. ~~**操作系统拖拽拿不到绝对路径**~~（2026-11-22 已修复）：结论要分两层——**网页 JS**
   按 Chromium 标准确实拿不到 `File.path`；但**宿主**有官方通道。网页调用
   `chrome.webview.postMessageWithAdditionalObjects(json, [File, ...])`，C# 宿主在
   `WebMessageReceived` 的 `AdditionalObjects` 里取 `CoreWebView2File.Path`，再
   `PostWebMessageAsJson` 回传页面（`csharp/src/DreamAV.WebHost/Program.cs`、
   `dreamav/gui_web/webui/app.js` 的 `hostDropPaths`）。Microsoft 的
   [ICoreWebView2File](https://learn.microsoft.com/en-us/microsoft-edge/webview2/reference/win32/icorewebview2file)
   参考示例就是为「拿到拖入文件的路径」而写的。纯浏览器打开时仍退回粘贴路径。
   文件夹拖入仍只给目录句柄、没有绝对路径，用「选择文件夹」按钮。
3. **导出 / 隔离 / 信任的写操作未在验证中执行**：本次写盘范围只允许
   `data/reports/gui_*.png`，而这三个动作会写 `data/reports/*.html`、`data/quarantine`、
   哈希白名单。代码路径未删，按钮已接线并在真实 DOM 中验证为可用；建议集成阶段在
   允许写的环境里补一次端到端点击验证。
4. **截图工具**：仓库里的 `tools/gui_screenshot.py` 是 PyQt5 离屏截图，拍不到 WebView2
   前端；本次用“真实 HTTP 服务 + 系统 Edge（与 WebView2 同 Chromium 内核）+ CDP 驱动
   真实页面”的方式取图。C# WebView2 宿主本体未启动、未修改。截图驱动脚本属于临时
   验证资产，受写盘范围限制未提交到仓库。
5. **大结果集**：DOM 上限 4000 行（后端结果、统计、导出不受影响），如需全量浏览应做
   虚拟列表；本次优先保证 WebView2 不卡顿。
6. **PyQt5 版仍是深色**：本次只补浅色常量，没有切换 Qt 窗口主题，避免影响现有 PyQt5
   版；若需要统一切浅色，在 `main_window.py` 里改用 `theme.LIGHT_QSS` 即可（未改）。

## 8. 改动文件

| 文件 | 说明 |
|---|---|
| `dreamav/gui_web/webui/index.html` | 全量重写：三块主结构、27 个内联 SVG、详情抽屉、6 个次级面板 |
| `dreamav/gui_web/webui/style.css` | 全量重写：浅色设计变量、布局与组件样式、响应式、减少动效 |
| `dreamav/gui_web/webui/app.js` | 全量重写：HTTP 传输、扫描状态机、rAF 批量渲染、抽屉/面板、日志轮询 |
| `dreamav/gui/theme.py` | 追加浅色常量与 `LIGHT_QSS`，旧深色常量未动 |
| `data/reports/gui_light_*.png` | 5 张真实截图证据 |
| `docs/GUI_LIGHT.md` | 本文件 |

**未修改**：`dreamav/gui_web/api.py`、`server.py`、`dreamav/scan/**`、`dreamav/packers/**`、
`data/corpus/**`。运行真实扫描/HTTP 验证时日志会追加到 `data/logs/dreamav.log`，这是
应用正常运行时行为，不是手工改动。

## 9. 复现步骤

```powershell
# 1) 起真实本地服务（默认会尝试打开 WebView2 宿主 / 浏览器）
.\.venv\Scripts\python.exe -m dreamav.gui_web.app

# 或只起 HTTP 服务用于无头验证：
.\.venv\Scripts\python.exe -c "from dreamav.gui_web.api import WebApi; from dreamav.gui_web.server import ApiServer; s=ApiServer(WebApi(), port=18083); s.start(); import time; time.sleep(600)"

# 2) 官方 WebApi 自检
.\.venv\Scripts\python.exe tools\test_webapi.py

# 3) 浏览器 / 无头 Edge（本机系统代理会劫持 localhost，必须 no-proxy）
msedge.exe --headless=new --no-proxy-server --remote-debugging-port=9333 `
  --user-data-dir=%TEMP%\dreamav_shot http://127.0.0.1:18083/
```

截图驱动流程：等待 `document.documentElement.dataset.ready === "true"` → 截图空状态 →
点击“自定义扫描” → 在 `#path-input` 填入真实路径并点“添加” → 点“开始扫描” →
等待 `document.body.dataset.scanState === "done"` → 截图结果 → 点击表格首行截图详情 →
点击左侧“引擎详情”截图次级面板。页面同时暴露 `data-mode`、`data-results`、
`data-scan-state` 等只读状态标记，便于做无侵入自动化验收。

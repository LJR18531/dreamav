# DreamAV 0.39.0：启动项失效语义、启动目录启停、场景配置界面与邮件目录监听

## 1. 启动项“损坏就是损坏，不是危险”

### 判定与评分

`dreamav/gui_web/ops.py` 的 `enrich_startup_items` 现在先计算：

```python
broken = bool(not exists and (path or item.get("command")))
```

- `broken=True` 的启动项：
  - `broken: true`、`health: "broken"`；
  - `risk_score = 0`、`risk_level = "none"`、`risk_label = "无明显风险"`；
  - `risk_tags = ["目标不存在"]`（不再因为“目标不存在”加 20 分，也不把脚本/目录/情报标签叠加成风险等级）；
  - 原计算出的其他标签保留在 `diagnostic_tags` 供排查，不参与风险判定。
- `broken=False` 且目标存在的项目仍沿用 0.38.0 的降误报评分规则（可信签名、证书链、用户可写目录、弱/强命令信号、情报画像）。

### 筛选、统计与排序

`startup_stats` 返回 `broken` 字段，`risky` 只统计未损坏且 `risk_level` 为 `critical/high/medium` 的项；`startup_filter` 支持：

| 参数 | 行为 |
| --- | --- |
| `risk=risky` | 只返回未损坏的中/高/严重项 |
| `risk=broken`（别名 `invalid`） | 只返回失效项 |
| `risk=none` | 只返回未损坏的无风险项 |
| `risk=critical/high/medium/low` | 按等级过滤（失效项等级为 `none`） |
| `sort=broken` | 失效项排在最前，其余按启用状态与名称 |

### 前端

- 启动项统计卡：“启动项失效”展示 `broken` 数，并明确标注“仅作清理提示，不计风险”；“有风险”说明改为“不含失效项”。
- 列表徽章：失效项显示中性警示 `启动项损坏 · 目标不存在（非风险）`，不再显示中危/高危红色徽章，也不显示用户可写/签名等风险暗示徽章。
- 风险筛选新增“已失效（非风险）”，排序新增“失效项优先”。
- 新增“清理失效项”按钮：仅对 `broken && enabled` 的项调用 `startup_batch("disable", ids)`，仍然走可逆备份（注册表值保存原值、启动目录文件移入备份区），弹窗确认后执行，失败项单独列出。
- 本机 28 项实测：`{total: 28, enabled: 28, disabled: 0, broken: 4, risky: 0, critical: 0, high: 0, medium: 0, low: 12}`。4 个失效项为 Docker Desktop、SandboxRegProbeExe、SandboxRegProbePlain、CodexPlusPlusWatcher.lnk；此前均为中危，现在均为 `none`。

## 2. 启动目录项可逆禁用/启用

`dreamav/scan/startup.py`：

- `_read_startup_files` 的条目 `can_disable=True`。
- `disable_startup` 同时查找注册表 Run 项与启动目录条目：
  - 注册表项：保持原有逻辑（备份值、类型、原路径到 `disabled.json`，HKLM 需要管理员）；
  - 启动目录项：把启动目录里的真实文件（`.lnk` 快捷方式自身，或 `.bat/.cmd/.exe/.vbs...` 文件）移动到 `data/startup/files/<时间>_<pid>_<原文件名>`，在 `disabled.json` 写入 `kind: "startup_folder"`、`original_path`、`backup_path` 等字段；ProgramData 公共启动目录需要管理员；备份索引写入失败会把文件移回原位。
- `enable_startup` 遇到 `kind=startup_folder` 时把备份文件移动回 `original_path`；如果原位置已有同名文件则拒绝覆盖；备份文件不存在时返回明确错误。
- `_disabled_items` 同时输出注册表与启动目录的历史禁用项，均 `can_disable=True`，前端可重新启用。
- 前端批量操作按当前项的启用状态过滤：对已禁用项只允许“启用”，对启用项只允许“禁用/清理”，避免把已禁用项再次送去禁用。
- 备份索引位于 `data/startup/disabled.json`，备份文件位于 `data/startup/files/`。两者需要一并保留才能恢复启动目录项；若手工删除备份文件，恢复会报“启动目录备份文件不存在，无法恢复”。

## 3. 场景识别配置界面补齐

后端 `_scenario_payload_locked` 新增 `auto_dnd_enabled` 与 `muted_scenarios`，使前端能够正确回显配置（此前 `auto_dnd` 实际是“当前场景是否触发自动免打扰”的计算结果，会被误当作总开关）。场景卡片新增并绑定：

- 启用场景识别开关（`scenario_detection_enabled`）；
- 自动识别场景并免打扰开关（`auto_dnd`，读取 `auto_dnd_enabled`）；
- 游戏程序、办公程序、会议程序（`custom_game_apps / custom_office_apps / custom_meeting_apps`，逗号分隔）；
- 自动切换确认次数 1–10（`scenario_confirm_polls`）；
- 自动免打扰场景复选：游戏 / 办公 / 会议（`muted_scenarios`）；
- 实时展示：前台进程与窗口标题（`foreground / foreground_title`）、待确认候选与防抖计数（`pending / confirm_polls`）、最近检查时间、证据与抑制级别。

识别规则与防抖逻辑延续 0.38.0：多信号（前台进程、全屏、窗口标题、会议/游戏启动器上下文）识别，自动轮询连续 `scenario_confirm_polls` 次确认后才切换，手工/API 检测立即生效；免打扰只调整通知展示，不关闭防护或拦截。

## 4. 邮件目录实时监听（目录级 `.eml`）

### 实现

`ExperienceCenter`（`dreamav/guard/experience.py`）新增：

- `configure_mail_watch({enabled, dirs, interval})`：校验目录存在、间隔 1–300 秒；开启后启动后台线程 `DreamAV-MailWatch`；关闭时停止线程并持久化。启动时先建立基线（记录已有 `.eml` 的 `mtime_ns` 与大小，不扫描旧邮件），之后每隔 `interval` 轮询一次，发现新增或变化的 `.eml` 即调用 `scan_eml`。
- `mail_watch_scan_once(include_existing=False)`：手动扫描一次，默认只扫描新增/变化文件，`include_existing=True` 强制重扫目录内所有 `.eml`；每轮最多 50 封并返回剩余数量。
- `mail_watch_status(resume=False)`：返回运行状态、配置目录、自动检测目录、实际目录、间隔、累计扫描数、基线文件数、最近扫描时间与错误；`resume=True` 时如果配置为开启且线程未运行则恢复监听（界面打开状态时调用）。
- `stop_mail_watch()`：关闭配置并停止线程。
- 后台每轮最多扫描 25 封，单次最多收集 2000 个 `.eml`，目录递归深度限制 6 层；被跳过的超量文件在后续轮询继续处理。
- 恶意/可疑邮件会写入通知中心：标题“邮件附件威胁 / 邮件附件可疑”，`category=mail`、`app=mail_watch`，恶意判决 `critical=True` 穿透免打扰；扫描结果仍进入 `mail_history` 与统计数据。
- 监控目录：自定义目录优先；留空时自动检测真实存在的 `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`、`%APPDATA%\Foxmail`、`%APPDATA%\Thunderbird\Profiles`。开启时若没有任何可用目录会明确报错，要求填写自定义目录。

### API 与界面

- 服务端白名单：只读 `mail_guard_watch_status`；写接口 `mail_guard_watch_configure`、`mail_guard_watch_scan`。
- 邮件卡片新增：实时监听状态栏（运行/停止、监控目录、间隔、累计扫描、基线数量、错误）、监控目录输入框、轮询间隔、开启/停止实时监听、立即扫描监控目录、扫描结果列表（含剩余待扫描提示）。

### 能力边界（不夸大）

- 这是**目录级 `.eml` 文件监听**，不是邮件客户端协议 Hook、账号接入或内存 Hook；
- 不解析 Outlook `.msg`/PST 文件，也不读取邮箱服务器或收件箱；
- Outlook 仅在其附件/邮件落盘为 `.eml` 到被监控目录时才会被发现；Foxmail/Thunderbird 同理取决于本地是否有 `.eml` 文件写入；
- 监听动作是“扫描 + 通知”，不会自动删除或修改邮件原文件；钓鱼链接与附件判决复用 `scan_eml` 的静态检查逻辑，不保证对所有未知恶意附件检出。

## 5. 测试与改动文件

- 新增 `tests/test_platform_closure_039.py`（6 项）：场景配置载荷与开关回显、邮件监听配置校验/后台运行/基线/新文件恶意邮件通知/停止、手动增量与强制重扫/嵌套目录/忽略非邮件文件、持久化恢复监听、WebApi 包装与白名单、启动项失效语义与 UI 静态标记。
- 更新 `tests/test_ops_enhancements.py`：失效项断言为 `broken=True / risk_level=none / risk_score=0`，`risky==1`、`broken==1`，覆盖 `risk=broken`、`risk=none` 排除失效项、`sort=broken`。
- 更新 `tests/test_startup_manager.py`：新增启动目录 `.bat` 禁用→文件移入备份区→已禁用项可启用→恢复原文件→备份缺失报错的生命周期测试。
- 主要改动文件：`dreamav/scan/startup.py`、`dreamav/gui_web/ops.py`、`dreamav/guard/experience.py`、`dreamav/gui_web/api.py`、`dreamav/gui_web/server.py`、`dreamav/gui_web/webui/index.html`、`dreamav/gui_web/webui/enhancements.js`、`dreamav/gui_web/webui/security_suite.js`、`dreamav/__init__.py`、`CHANGELOG.md`。

## 6. 0.39.0 打包与冻结包验收

- 主发布包 `E:\le\0Safe\my2dream\dist\DreamAV`：**605 文件 / 330.75 MB**；`DreamAV.exe --version` 返回 `DreamAV 0.39.0`（exit 0）；`DreamAV.exe status` exit 0；真实扫描 `C:\Windows\System32\notepad.exe --json` 返回 `verdict: "clean"`（exit 0，`elapsed_ms: 42.58`）；`DreamAV.exe` SHA-256 为 `249364366DFC7EA90384A3D6B9C83EF29F02B3D399E5673BBC1D33671DB187D0`。包内 `_internal/dreamav/gui_web/webui/enhancements.js` 已包含“清理失效项”，`security_suite.js` 已包含 `mail_guard_watch_configure`，`docs/STARTUP_MAIL_SCENARIO_039.md` 已随包。
- BrewTotal 纯扫描包 `D:\brewtotal_scanonly_0390\final`：**383 文件 / 279.59 MB**；`DreamAV.BrewTotal.exe --version` 返回 `{"engine_status":{"code":"SUCCESS","message":"Engine initialized and ready."}}`（exit 0）；`tools/brewtotal_protocol_smoke.py` **14/14 passed**（5.8s）；`tools/brewtotal_always_deep_probe.py` **12/12 passed**；`DreamAV.BrewTotal.exe` SHA-256 为 `DB8C90ACF3A7EF0DC5EE1AE8E90524F320D9F2E223C5C21863E58D6FC41B6D7D`。
- 构建脚本：主包 `packaging\build.ps1 -NoZip`；BrewTotal `D:\brewtotal_scanonly_0390\build_0390.ps1`。验证后已清理两包内验收生成的 `data\logs`、`data\cache`、`data\tmp` 内容（主包文件数保持 605；BrewTotal 保持 383）。
- 本轮未重复运行完整全量 pytest（仅运行第 5 节列出的 88 项平台回归与 122 项 Guard 回归），也未重新做无头 Edge 端到端界面截图复验；界面改动通过静态标记断言、`node --check` 与后端载荷测试验证。
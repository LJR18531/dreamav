# 0.38.0 场景自动识别、启动项误报治理与系统级闭环

日期：2026-12-26

## 1. 场景自动识别方式（当前实现）

自动识别由 `DreamAV-ScenarioAuto` 后台线程每 **4 秒** 调用 `ExperienceCenter.detect_scenario(auto=True)`，不依赖网络、不读取浏览历史，只读取当前桌面前台窗口；识别结果只调整通知展示（免打扰/软免打扰），**不会关闭任何实时防护、主动防御或拦截能力**，`critical` 告警始终穿透。

### 1.1 信号来源

| 信号 | 读取方式 | 用途 |
| --- | --- | --- |
| 前台窗口进程 | `GetForegroundWindow` → `GetWindowThreadProcessId` → 进程映像路径 | 只信前台进程，后台残留游戏/会议进程不再误判 |
| 窗口标题 | `GetWindowTextW` | 区分“协作软件普通聊天”与“正在开会”；识别浏览器网页会议 |
| 窗口矩形 / 屏幕尺寸 | `GetWindowRect` + `GetSystemMetrics` | 判断是否全屏；全屏只作为辅助证据 |
| 手工/API 覆盖 | `detect_scenario(foreground=..., processes=..., fullscreen=..., window_title=...)` | 自动化测试、调试、API 手动检测 |

### 1.2 分类优先级与规则

1. **专用会议客户端**（`teams.exe`、`ms-teams.exe`、`zoom.exe`、`tencentmeeting.exe`、`wemeetapp.exe`、`webexmta.exe`，以及自定义 `custom_meeting_apps`）：在前台即可判 `meeting`，置信度 0.96；标题命中会议词提升到 0.99。
2. **会议窗口标题**（正则 `MEETING_TITLE_RE`：视频会议、语音会议、会议中、正在开会、电话会议、多人通话、语音/视频通话、正在通话、通话中、屏幕共享、正在共享、webinar、zoom meeting、teams meeting、in a call、on a call、screen share 等）：任何前台窗口命中即判 `meeting`；浏览器里的网页会议通过此路径识别。
3. **游戏应用**（`GAME_APPS` + `custom_game_apps`）：前台命中判 `game`（0.92，全屏 +0.04）。Steam、Epic、WeGame、战网、Riot Client、HMCL 等启动器若标题为商店/游戏库/社区/好友/商城/launcher，不按游戏处理，避免挂机启动器触发免打扰。
4. **办公/协作应用**（`OFFICE_APPS`、`COLLAB_APPS` 含飞书、钉钉、企业微信、Lark、Skype + 自定义办公应用）：普通窗口只判 `office`（0.86），不会再仅因打开飞书/钉钉就被当成会议。
5. **兜底 `default`**：未知程序即使全屏也只记录“前台窗口处于全屏但无法确认场景”（置信度 0.35）；浏览器全屏记录“视频/演示”证据（0.25），不直接切换会议/游戏或免打扰。
6. 所有结果包含 `scenario/label/confidence/evidence/fullscreen/foreground/foreground_title/source/auto_dnd/soft_dnd/dnd/suppress_severities`。默认 `muted_scenarios` 包含 `game` 与 `meeting`，`office` 默认使用软免打扰（只压低信息类通知，不阻断重要告警）。
7. 自定义配置通过 `scenario_configure`（`configure_scenario`）设置 `muted_scenarios`、`custom_game_apps/custom_office_apps/custom_meeting_apps`、`auto_dnd`、`manual_dnd`、`scenario_detection_enabled`、`scenario_confirm_polls`，保存于体验中心状态文件。

### 1.3 自动防抖

- Guard 自动轮询使用 `auto=True`：当识别结果与当前场景不同，先记录候选（`candidate`、`candidate_confidence`、`candidate_evidence`、`pending_count`），连续 `scenario_confirm_polls` 次（默认 **2**，允许 1–10）识别到同一新场景才真正切换并写入历史；中途变化会重新计数，避免 Alt-Tab 瞬间误切免打扰。
- 切换后的场景立即同步到 `Guard._scenario_payload`，通知中心按新的 `dnd/soft_dnd/suppress_severities` 裁决。
- 手工/API 调用（`auto=False`）立即提交，保证用户点击“立即识别”和既有测试行为一致。
- `scenario_status` 返回最近状态、`foreground_title`、`history` 以及 `pending` 候选；`WebApi.scenario_detect` 支持传入 `window_title`。

## 2. 启动项误报治理

### 2.1 根因与修复

| 原问题 | 修复 |
| --- | --- |
| `verify_authenticode_file` 返回 `ok`，但前端/评分只认 `valid/trusted/signed`，导致有效签名被标“未签名” | `scan/startup.py` 统一 `ok` 为有效签名，并区分嵌入签名 `embedded_chain_valid` 与系统目录签名 `catalog_trusted`（ctfmon、SecurityHealth 等 catalog 签名不再误报） |
| `trusted_publisher` 只按证书主体名字匹配，未校验证书链 | 改为 `publisher_match(subject) and signature_trusted(path, subject)`，证书链必须有效才进可信名单 |
| 启动目录 `.lnk` 不解析目标，直接把快捷方式当未签名二进制 | 新增 `_resolve_lnk`：优先 `WScript.Shell` COM 解析 `TargetPath/Arguments`，失败时回退 ShellLink 二进制 LinkInfo 解析；再对真实目标做签名/路径/公司判断，保留 `lnk_path/resolved/target_missing` |
| `\programdata\` 被当临时/下载目录 | 移除 `\programdata\`；仅保留 `\temp\`、`\tmp\`、`AppData\Local\Temp`、`\downloads\`、`\users\public\` |
| 可信签名程序放在用户目录也 +30 | 可信签名 + 用户可写 **0 分**；有效签名但不在可信名单 +4；无有效签名才 +15 |
| 情报库 `suggest=1`（建议关闭自启）+15 被当风险 | 只保留标签“建议关闭自启：…”，+2 |
| PUP/风险软件画像无条件 +25 | 可信签名 +6，其他 +12 |
| 普通脚本宿主/CMD 与编码下载命令同权重 | 弱信号（PowerShell/PowerShell Core/wscript/cscript/mshta/regsvr32/rundll32/cmd.exe）+6；强信号（`-EncodedCommand`/`-enc`、`frombase64string`、`downloadstring`、`invoke-expression`、隐藏窗口、URL、certutil、bitsadmin）+28 |
| 未解析快捷方式被按未签名 +20 | 标记“快捷方式未解析”仅 +3；已解析目标不存在按“目标不存在”+20 |

### 2.2 当前评分阈值

`none=0`、`low<20`、`medium>=20`、`high>=45`、`critical>=70`；禁用项最高只显示 `high`。前端启动项徽章改为显示“可信发布者签名 / 已签名（证书链有效）/ 未签名或无法验证 / 签名校验失败 / 快捷方式未解析”，用户可写目录只在未签名时使用警告样式。

### 2.3 本机 28 项启动项前后对比

- 治理前：2 严重 + 6 高危 + 7 中危（高危/中危合计 15 项），包含百度云检测/360 浏览器服务（严重）、豆包/千问更新器/Codex++/OneNote 快捷方式（高危）等。
- 治理后：**0 严重 / 0 高危 / 4 中危 / 12 低危 / 12 无风险**。4 项中危均为“目标不存在”（Docker Desktop、SandboxRegProbeExe、SandboxRegProbePlain、CodexPlusPlusWatcher.lnk），属于实际失效启动项；Everything、MuseHub、豆包、QQNT、百度云、360Safetray 等均降为低危或无明显风险，并保留可信签名/已签名标记。
- SandboxRegProbe 两项属于历史沙箱探测残留启动值，程序已不存在，评分只做提示、不自动删除。

## 3. 驱动控制规则内核同步

- `Guard._driver_control_policy()` 读取 `AdvancedDefenseCenter.driver`（`DriverControl`）：
  - 仅当总开关 `enabled=true` 时生效；
  - `rules` 中 `action=block` 且启用：`driver` 为 64 位十六进制按 SHA-256 加入哈希名单，否则取文件名（`.sys` 名）加入内核 `block_names`；
  - `exceptions` 中启用的 `hash` 从哈希名单豁免；`path/publisher/signature` 且文件名为 `.sys` 的加入 `allow_names`（并将同名项从 `block_names` 移除）；
  - 总开关关闭时规则与例外均不下发，只保留内置漏洞驱动名单。
- `_start_driver_block` 启动时合并内置漏洞驱动名单 + 驱动控制规则后调用 `VulnerableDriverGuard.apply()` 下发 `DREAMAV_IOCTL_SET_DRIVER_POLICY` / `DREAMAV_IOCTL_SET_DRIVER_HASHES`。
- `Guard.reapply_driver_policy()` 用于运行中热更新：`WebApi.advanced_action("driver", configure/add_rule/remove_rule/add_exception/update_exception/remove_exception)` 成功后立即调用，返回值附带 `kernel_sync`，并写入 `_driver_blocklist.control_sync`。
- 语义边界：内核名单/哈希是真实下发到 `DreamAVKernel` 的阻断策略；但内核当前处于 `monitor` 监测模式时不会直接拒绝加载，只有策略模式切换到 `block` 后由 `PsSetLoadImageNotifyRoutine`/注册表回调执行。

## 4. 浏览器网址扩展桥接

- `browser-extension/service-worker.js` 在每个主框架导航时请求 `GET {bridge}/api/url_lookup?domain=<domain>&url=<完整 URL>`，缓存键改为完整 URL（命中缓存 10 分钟 / 未命中 1 分钟）。
- `dreamav/gui_web/server.py` 解析 `domain` 与 `url` 并传给 `WebApi.url_lookup(domain, url="")`。
- `url_lookup` 先查本地恶意域名库；当扩展携带完整 URL 时再调用 `ExperienceCenter.classify_url` 做实时分类（仿冒域名、钓鱼、恶意下载、关键词等），恶意且未在白名单时调用 `handle_url_event(..., process_name="browser-extension", is_browser=True, user_initiated=True)` 登记拦截事件并返回 `browser_page_block`；响应包含 `found/block/malicious/category/category_label/reasons/risk_score`。
- 扩展按 `data.block || data.found` 跳转到 `blocked.html`；旧调用 `url_lookup(domain)` 无 `url` 参数时保持只查域名库的兼容行为。扩展清单版本 0.2.1，描述移除第三方品牌字样。

## 5. 零信任文件守卫联动

- `Guard._zero_trust_file_check(path, trigger)` 在以下事件调用 `ZeroTrustRansomGuard.check("", path)`：
  - 勒索诱饵文件状态为 `changed/missing`（`ransomware.decoy`）；
  - 短窗口内文档/数据文件批量改写达到阈值（`ransomware.burst`）。
- 检查结果只登记到零信任事件列表并在 Guard 事件中附加 `zero_trust_protected/zero_trust_action/attribution="unknown"/enforced=False`；RDCW 文件通知无 PID 归因，因此明确不自动阻断、不冒充内核拦截。零信任模式（ask/block）只作为记录字段，真正阻断需后续接入可归因的内核文件事件。

## 6. 驱动实际加载状态

通过系统 UAC 提权执行启动脚本后核验：

| 服务 | 类型 | 状态 |
| --- | --- | --- |
| `DreamAVKernel` | 内核驱动（0.17.0 协议 v1） | RUNNING（原有） |
| `DreamAVWfp` | WFP 网络阻断驱动 | RUNNING（本轮启动） |
| `DreamAVFilter` | 文件遥测过滤驱动 | RUNNING（本轮启动） |

非管理员只读 `python -m dreamav.r0 status` 返回 `available=true / read_only=true / mode=monitor`。未在缺少明确策略配置时把内核切换到 `block` 模式。`C:\Windows\System32\drivers\DreamAVKernel.sys` SHA-256：`621DA2238F251FA5B46B0E33F10F9B122552B08A7C94DD712607782D473A524E`。

## 7. 回归与产物

- `tests/test_platform_closure_038.py`：8 passed。
- 联合回归：81 passed（40.76s）；Guard 核心/API/内核回归：120 passed（98.01s）；启动项评分定向：6 passed；`node --check` 通过。
- 发布包与 SHA-256 见 `CHANGELOG.md` 0.38.0 条目及 `docs/LOG_CENTER_UI_20261226.md` 第 13 节。
- 冻结验收：主包 `dist\DreamAV` 604 文件 / 330.66 MB，`--version` = `DreamAV 0.38.0`，`status` exit 0，`notepad.exe --json` exit 0 / 41.58ms，`DreamAV.exe` SHA-256 `13BF4957BA02491E8955D54570521FF212BA6639B6EA55838E5E93010BDC35FF`；BrewTotal `D:\brewtotal_scanonly_0380\final` 383 文件 / 279.59 MB，`--version` 返回 `SUCCESS / Engine initialized and ready.`，协议冒烟 14/14（6.6s）、强制深扫 12/12，`DreamAV.BrewTotal.exe` SHA-256 `C7706AFA5E4311BB330896330F6975E5D6DF5C828CE5069D8874B34BA88F37A1`。
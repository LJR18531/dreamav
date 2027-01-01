# DreamAV 安全体验中心（2026-12-25）

本次落地聚焦可直接交付、可单测验证的安全体验与数据兜底能力，全部为 DreamAV 原创实现，产品代码不包含任何第三方安全软件品牌名、驱动名、设备名或规则文本。

> 后续更新（2026-12-25 第二批）：第 10 节列出的策略/隐私/抓包/多语言等未开始项已由「高级防护中心」落地并接入 Guard/API/WebUI，详见 `docs/ADVANCED_DEFENSE_20261225.md`；本文件保留第一批交付记录与当时边界。
>
> 后续更新（2026-12-25 第三批）：第 10 节列出的 Rust 核心与后量子密码/证书已落地：`rust/dreamav-core` 提供真实 ML-KEM-768 + X25519 混合 KEM、ML-DSA-65 签名与后量子证书、流式哈希与扫描特征原语，已接入 Python 默认后量子后端、扫描前缀读取与高级防护中心，详见 `docs/RUST_PQ_20261225.md`。

## 1. 防勒索保险库（`dreamav/guard/vault.py`）

- **定位**：与隔离区完全独立的加密容器，用于用户主动存放核心文档、照片、工程文件；不是病毒样本隔离区。
- **密码学**：密码经 `scrypt(password, salt, n=2^14, r=8, p=1)` 派生 256 位密钥；清单与每个文件分别使用 AES-256-GCM 加密并绑定 AAD；磁盘仅保存 `vault.dat` 密文与 `blobs/*.bin` 密文，不保存密码、密钥或明文文件名；`meta.json` 只保存条目数与已用字节，供锁定状态展示。
- **访问控制**：锁定状态下禁止枚举条目、读取、写入、删除、恢复；解锁带 TTL（默认取 `auto_lock_minutes`，可用参数覆盖），到期自动回锁，状态查询自动清理过期密钥。
- **数据完整性**：恢复与预览时校验 SHA-256；修改密码时先在内存生成全部新密文、再逐文件原子替换并写新清单，失败时恢复旧密文。
- **配额与备份**：`configure` 可设容量上限（1 MB–100 GB，不得小于已用）、备份源路径、备份间隔、自动备份开关、自动回锁时间；`backup_now()` 增量跳过同来源同哈希文件；`SecuritySuite.status(run_due_backup=True)` 在 UI 刷新/API 查询时检查到期备份并执行。锁定时不执行备份。
- **安全校验**：拒绝符号链接、保险库自身目录、超过 256 MB 单文件、超过 5000 文件目录展开、配额不足；恢复文件名经过清洗，防止路径穿越。
- **API**：`ransom_vault_status/initialize/unlock/lock/add/extract/delete/configure/backup_now/change_password`。

## 2. 文件解除占用（`dreamav/guard/unlocker.py`）

- 独立安全工具，从文件粉碎中剥离；`file_unlock_scan(path)` 通过 Windows Restart Manager 查询持有句柄的进程；`file_unlock_unresponsive()` 枚举无响应的可见窗口进程。
- `file_unlock_terminate(path, pid)` 会先重新扫描，确认 PID 仍占用目标文件且不是 DreamAV 自身，再结束进程，避免误杀。
- 解除后登记 30 秒临时程序执行控制规则（`temp_rule`），按进程路径匹配，过期自动清理；`file_unlock_temp_rules()` 可查看剩余时间。该规则由安全体验中心维护，可供执行控制链路轮询消费。
- 非 Windows 或 API 不可用时返回明确错误；不假设 `psutil` 存在。

## 3. 场景免打扰与通知中心（`dreamav/guard/experience.py`）

- 场景：`game`（游戏）、`office`（办公）、`meeting`（会议）、`default`（日常）；支持前台进程/进程列表/全屏输入，也支持无参读取系统前台窗口。支持自定义游戏/办公/会议应用列表（精确名、包含或通配符）。
- 策略：
  - 游戏/会议：自动免打扰，抑制 `info/low/medium/promo` 通知；
  - 办公：轻免打扰，仅抑制 `info/promo`；
  - 手动免打扰：抑制所有非 critical 通知；
  - `critical` 永远放行；免打扰只影响通知展示，不关闭任何实时防护、主动防御或拦截。
- 通知聚合：同 `group_key` 在窗口期（默认 90 秒，可配置）内折叠计数；静音应用/分类只记录并标记 `suppressed`；通知中心提供列表、忽略、清空、配置接口。
- 状态持久化在 `experience.json`，重启后保留配置、场景历史、通知与统计。

## 4. 恶意网址分类与场景化处置

- 分类：`remote_control`（远控）、`credential_theft`（盗号）、`phishing`（钓鱼）、`impersonation`（仿冒，含 Punycode 与编辑距离近似域名）、`ransomware`（勒索）、`fraud`（诈骗）、`gambling`（赌博）、`adult`（不良内容）、`malware_delivery`（恶意下载）。
- 白名单：支持 `*.dp.cleanip.io` 通配，匹配子域与自身；API `url_guard_whitelist_add/remove`，状态中返回 `url_guard_whitelist`。
- 双路径处置：
  - 用户主动在专用浏览器打开：`action=browser_page_block`，返回自包含《DreamAV 已拦截》页面 HTML 供内嵌/扩展展示，不弹系统通知；
  - QQ/微信/Steam 等内嵌浏览器：`is_browser=True` 或 `user_initiated=True` 时同样页面拦截；否则默认按后台软件调用处理；
  - 后台软件/输入法调用已入库恶意域名：`action=silent_block_and_guidance`，静默阻断并按 `应用+域名` 聚合通知，文案引导用户杀毒扫描或上报样本；重复调用只增加折叠计数，不刷屏。
- API：`url_guard_classify/handle/whitelist_add/whitelist_remove/events`。

## 5. 隐私设备与敏感行为权限

- 设备/权限：`camera`（摄像头）、`microphone`（麦克风）、`location`（位置信息）、`screen`（屏幕录制/截屏）、`clipboard`（剪贴板）、`notifications`（系统通知读取）、`cookies`（浏览器 Cookies）、`chat_data`（聊天工具缓存）。
- 动作：`allow` / `ask` / `block` / `notify`；规则支持进程名或路径通配 `*`；浏览器访问自身 cookies 自动放行，非浏览器读取 cookies/聊天缓存默认询问。
- API：`privacy_guard_status/check/set_rule/remove_rule`。当前交付权限决策与审计引擎，操作系统级驱动挂钩/安全桌面弹窗需由桌面宿主接入该决策接口。

## 6. 邮件附件防护

- `mail_guard_scan(path)` 解析 `.eml`，逐个附件裁决：危险扩展名、双扩展名、宏文档、PE `MZ` 头、压缩包内可执行文件、加密/损坏压缩包降级可疑；若 `ScanEngine` 已加载则复用 `scan_bytes(..., detached=True)`，否则仅启发式裁决。
- 提取正文 URL 并复用网址分类器，报告钓鱼链接；`mail_guard_status()` 展示支持客户端：Outlook Classic、Outlook PWA、Mozilla Thunderbird、网易邮箱大师、Foxmail。
- `mail_guard_scan_bytes(name, data_b64)` 支持前端/其他链路直接送检附件字节。

## 7. 右键菜单管理

- 枚举 HKCU/HKLM `Software\Classes\{*,Directory,Directory\Background,Folder}\shellex\ContextMenuHandlers`，读取 HKCU `Shell Extensions\Blocked` 判断停用状态；
- 停用/恢复均写入当前用户 Blocked 键，非破坏性；系统（Win11 外层 XAML 等）已关闭的项不会在此被重新启用。
- API：`rightclick_scan`、`rightclick_toggle(clsid, disabled, name)`。

## 8. AI 自主规则决策 + 强制人工确认

- 所有规则与已开放设置修改都由内部 AI 自主生成方案（包括规则条件、动作、来源/备注、启停/删除/更新与设置项），不再要求用户逐项口述；
- **强制人工确认**：
  - `DEFAULT_AI_CONFIG` 中 `allow_apply=False`、`manual_confirm_required=True`；
  - 读取旧配置强制归零自动应用；配置补丁请求 `allow_apply=True` 会被忽略且保存后仍为 false；尝试关闭 `manual_confirm_required` 直接报错；
  - `chat(auto_apply=True)` 不执行任何写入，只返回待确认计划并说明必须手动确认；
  - 核心 `apply_plan(plan_id)` 未传 `confirmed=True` 时拒绝（`confirmation_required=True`）；应用前基于最新状态重新校验，失败逆序回滚；成功后写入 `confirmed_by_user=True`、`confirmed_at` 与审计事件；
  - Web API `guard_ai_apply_plan` 的调用来自 UI 预览后的“确认应用”按钮，默认按人工确认传递 `confirmed=True`，也可显式传 `confirmation=False` 拒绝；WebUI 保留二次确认对话框。
- AI 助手已支持 OpenAI 兼容、DeepSeek、Ollama 本地与自定义接口，可作为生成式 AI 帮助功能的统一入口。

## 9. 接入与界面

- `SecuritySuite` 统一包装以上模块；`WebApi` 新增对应方法并写入 `server.py` 白名单：
  - 读：`security_center_status`、`ransom_vault_status`、`file_unlock_scan/unresponsive/temp_rules`、`scenario_status`、`notification_center_status`、`url_guard_classify/events`、`privacy_guard_status/check`、`mail_guard_status/scan/scan_bytes`、`rightclick_scan`；
  - 写：`ransom_vault_*`（初始化/解锁/回锁/入库/恢复/删除/配置/备份/改密）、`file_unlock_terminate`、`scenario_detect/configure`、`notification_center_push/dismiss/clear/configure`、`url_guard_handle/whitelist_add/whitelist_remove`、`privacy_guard_set_rule/remove_rule`、`rightclick_toggle`。
  - 所有写接口纳入 `_SECURITY_WRITES` → 本地会话写保护，并全部列入 `_ACCESS_PROTECTED`（访问保护开启后需要 DreamAV 访问密码）。
- WebUI：左侧导航新增「安全体验中心」入口与 `suite` 面板（`security_suite.js`），包含场景免打扰、保险库、文件解除占用、通知中心、网址分类/白名单、隐私权限、邮件附件、右键管理七个卡片；左侧任意功能面板打开时默认铺满除左导航外的窗口（独立窗口模式保持原布局）。首次使用向导在设置窗口中已提供“重新打开首次使用向导”。

## 10. 本次测试与范围边界

- 自动化验证：
  - `python -m pytest tests/test_security_suite.py tests/test_guard_ai_assistant.py tests/test_rule_studio.py tests/test_active_defense_intel.py tests/test_huorong_intel.py -q` → **58 passed**；
  - 全部 `test_guard*.py` + 规则/访问控制/UI 隔离安全/升级增强/右键/选择器/安全中心回归 → **632 passed**（80.00s）；
  - `node --check security_suite.js / app.js / enhancements.js` 通过。
- **已落地的是核心后端 + Web API + WebUI 面板 + 回归测试**；以下依赖内核驱动、桌面宿主或平台签名/硬件的能力尚未在本次交付中完成，不在本次“已实现”范围内：
  - 打包方式/Rust 重写/扫描速度与内存占用优化、NPU 硬件加速；
  - 加密流量检测与后量子证书（现有隔离区 `PQVault` 可复用，但流量侧尚未接入）；
  - 0 日/自动化攻击防护、无文件/内存/HVM 深化（沿用前序 Guard/烛龙能力，本次未改）；
  - 驱动控制规则、驱动签名警告/版本匹配、软件安装拦截（仅提示/UAC 继承/捆绑拓扑图）、零信任勒索模式；
  - 弹窗/系统通知管理目前是应用内通知决策与聚合，尚未接管 Windows 系统 Toast；
  - 文件解除占用临时执行控制规则已登记，但尚未接入内核/Guard 执行控制的实际拦截消费链路，需要后续把 `SecuritySuite.unlocker` 提供给 Guard 事件管线；
  - 密码管理器、身份泄漏监控、隐私清理、浏览器插件清理、抓包工具拆分、OEM 引擎、多语言页面、隔离区虚拟盘映射等尚未开始；
  - 右键菜单选择器最大化/边缘拉伸、设置独立窗口改造等桌面宿主 UI 项不在本次变更。
- 这些未完成项应按模块分别排期，避免把“占位/决策引擎”误报为系统级强制拦截已生效。
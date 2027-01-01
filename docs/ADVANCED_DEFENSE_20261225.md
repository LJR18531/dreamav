# DreamAV 高级防护中心（第二批，2026-12-25）

本批在第一批“安全体验中心”基础上，补齐用户清单中的策略引擎、隐私工具、网络抓包与多语言能力，并接入 Guard、Web API 与 WebUI。全部为 DreamAV 原创实现；新增模块不包含任何第三方安全软件品牌名、驱动名、设备名或规则常量。

## 1. 交付内容总览

| 能力 | 后端模块 | API / 入口 | WebUI 卡片 |
| --- | --- | --- | --- |
| 软件安装拦截增强 | `guard/protection_policies.py::SoftwareInstallGuard` | `advanced_action("install", ...)` | 软件安装拦截 |
| 驱动控制与版本匹配 | `DriverControl` | `driver` 域 | 驱动控制 |
| 程序执行控制（临时规则真实消费） | `ExecutionControl` + `guard/unlocker.py` | `execution` 域 | 程序执行控制 |
| 敏感数据 / 截屏 / 内录音权限 | `SensitiveDataGuard` | `sensitive` 域 | 敏感数据防护 |
| 零信任勒索与隔离区外部访问 | `ZeroTrustRansomGuard` | `zerotrust` 域 | 零信任勒索防护 |
| 智能安全日志 | `LogIntelligence` | `logs` 域 | 智能安全日志 |
| 密码保护策略 | `PasswordProtectionPolicy` | `password_guard` 域 | 密码保护策略 |
| 爆破防护“询问我” | `BruteForceDecisionPolicy` + `guard/core.py` | `brute` 域 | 爆破防护询问 |
| 流量内容抓取 | `guard/network_privacy.py::TrafficContentInspector` | `traffic` 域 | 流量内容抓取 |
| 三类傻瓜抓包工具 | `TrafficContentInspector.run_profile` | `capture` 域 | 极简抓包工具 |
| 加密流量 / 后量子证书 | `EncryptedTrafficGuard` | `encrypted` 域 | 加密流量与后量子证书 |
| Web 扫描与排除项 | `WebContentGuard` | `web` 域 | Web 扫描与排除项 |
| 高启发扫描范围 | `HighHeuristicPolicy` | `heuristic` 域 | 高启发扫描范围 |
| 0 日 / 自动化攻击行为链 | `ZeroDayAutomatedGuard` | `zeroday` 域 | 0 日与自动化攻击防护 |
| NPU / 推理加速 | `models/acceleration.py` + `models/cnn.py` / `ecsa_onnx.py` | `acceleration` 域 | NPU / 推理加速 |
| 可选外部引擎槽位 | `OemEngineManager` | `oem` 域 | 可选外部引擎 |
| 密码管理器 | `guard/privacy_tools.py::PasswordManager` | `passwords` 域 | 密码管理器 |
| 身份泄漏监控 | `IdentityLeakMonitor` | `identity` 域 | 身份泄漏监控 |
| 隐私清理 | `PrivacyCleaner` | `cleaner` 域 | 隐私清理 |
| 浏览器插件管理 | `BrowserExtensionScanner` | `extensions` 域 | 浏览器插件管理 |
| 多语言界面 | `I18nCatalog` | `i18n` 域 + `i18n_bundle` | 界面语言 |

聚合层：`dreamav/guard/advanced_defense.py::AdvancedDefenseCenter`。读写严格分离：`query()` 只读白名单、`action()` 写白名单；`status()` 在 2026-12-25 第二批交付时为 20 个分区与 19 项能力清单，0.56.0 起增至 21 个分区（含 `memory` 内存自适应优化）、20 项清单与 22 张前端卡片。

## 2. 关键策略语义

### 2.1 软件安装拦截
- 按路径、命令行与静默参数识别安装包；支持 `process` / `name` / `hash` / `signature` / `publisher` 五类白名单（`*` 通配）。
- 评估结果 `ignore / allow_audit / notify / ask`；仅提示模式只记录并返回 `notify`。
- 用户允许安装可写入 8 小时 UAC 继承授权（同发起程序或同安装包），到期自动失效。
- 拒绝安装时可按配置删除安装包（`delete_installer_on_reject`），返回 `installer_deleted / delete_error`；删除只针对事件记录的真实安装包路径。
- 捆绑安装拓扑图：`record_install_action` 记录主程序 → 子程序 → 注册表/磁盘/服务/计划任务/DLL 注入等行为，`topology()` 输出节点与边。

### 2.2 驱动控制
- 版本比较：`parse_version / version_matches`，操作符 `= != >= <= > <`，任意版本留空。
- 例外支持 `path / signature / publisher / hash` + 版本操作符；自定义规则支持发起程序、驱动、动作（`allow/ask/block/notify`）与版本条件。
- WHQL / Windows Update 硬件兼容发布者直接忽略；未启用时仍可记录首次加载未知驱动（`first_loads`），支持人工确认（`acknowledge_first_load`）并统计未确认数量。

### 2.3 程序执行控制与解除占用联动
- `FileUnlockService` 新增可选 `state_path`，临时规则原子写入 JSON 并在读取时按 mtime 同步。
- Guard 与安全体验中心共享 `DATA_DIR/guard/unlocker_temp_rules.json`：文件解除占用登记的 30 秒临时规则会被 `ExecutionControl.evaluate` 真实消费，返回 `temporary=True / reason=temp_unlocker`。
- Guard `_on_process` 在原有规则匹配之前消费执行控制：`allow` 静默放行；`audit` 记录事件后继续；`block` 在 protect 模式终止已观察进程（psutil 校验进程名防 PID 复用误杀），monitor 模式记为 observed。
- 自定义规则支持按名称/匹配内容/备注搜索、启停、更新、删除。

### 2.4 敏感数据与零信任
- 敏感数据类型：`cookies / chat_data / screen / audio_capture / clipboard / location`，默认均为 `ask`；规则支持进程名/路径通配，系统进程放行，浏览器访问自身 Cookies 放行；支持 `check` 检测访问。
- 零信任勒索：受保护扩展名默认为文档/表格/演示/图片/数据库/压缩包等，无有效签名程序改写关键扩展名默认询问或阻止；可信签名放行；动作支持 `ask/block/notify/allow`。
- 隔离区外部访问：`check_quarantine_access` 在隔离区根目录内的文件被外部程序读取/复制/解密时返回 `block`，DreamAV 自身进程放行。

### 2.5 智能安全日志
- 内存有界队列 + JSON 持久化；支持按关键词、应用、PID、远端地址、类型检索，并统计按应用/地址/类型分组。
- 同应用 + 同地址 + 同动作 + 已拦截的网络日志在 24 小时内合并并累加 `occurrences`。
- `cancel_auto_block` 在日志检索结果中一键取消自动拦截：移除自动封禁记录、回调 Guard 解封 WFP/防火墙临时封禁、写入放行规则并记录；可按事件 ID/地址/应用/PID 批量取消。
- `record_lifecycle` 记录启动/退出/异常退出/进程创建/驱动加载/防火墙修改事件；Guard `_emit` 每个非提示事件都会进入日志与 0 日观测。

### 2.6 密码保护与爆破询问
- `PasswordProtectionPolicy`：只读预览不需要密码；修改策略必须验证 DreamAV 访问密码（`AccessControl.verify_password`）；只要启用任意保护项或总开关，卸载 DreamAV 必须密码，且 `uninstall_requires_password` 不能被关闭；灰度覆盖默认无需密码，可配置。
- `BruteForceDecisionPolicy`：动作 `block` 或 `ask`；`ask` 模式生成待处理询问（不自动封禁），`respond` 选择 `block` 写入永久黑名单并调用封禁执行器，选择 `allow` 写入永久信任并同步监控器放行集合。
- Guard `_on_bruteforce_event` 先经过策略层：受信任/永久白名单不封禁；询问模式仅生成 pending；永久黑名单立即封禁；事件携带 `brute_decision / decision_id / decision_status / question`。

### 2.7 流量内容抓取与抓包工具
- HTTP 解析与内容分析：凭据外泄、Cookie/Authorization 外传、编码/混淆载荷、银行卡等 PII、DNS 隧道、C2 特征、明文 HTTP 认证、命中黑名单主机。
- 风险分 ≥ 50 给出 `recommended_action=block`（只给建议，不自行修改系统防火墙）；支持查询、清空、导出抓包与按主机/标记筛选。
- 三类傻瓜抓包报告：`performance`（性能与冻结/无响应进程）、`privacy`（隐私相关行为）、`network`（网络通信与外联），输出人类可读摘要与结构化报告。

### 2.8 加密流量与后量子证书
- `parse_client_hello` 解析 TLS ClientHello 的 SNI、ALPN、版本与扩展；失败返回明确错误。
- `cert_algorithms / assess_certificate` 通过 OID 识别 ML-KEM-512/768/1024、ML-DSA-44/65/87、SLH-DSA 与 RSA/ECC 等传统算法，给出 `post_quantum / hybrid / legacy / unknown` 状态。
- **2026-12-25 第三批升级**：`encrypted` 域新增 `pq_status` / `pq_selftest` / `cert_parse` / `cert_verify` 查询与 `cert_self_sign` / `cert_issue` 写动作；`assess_certificate` 对真实 DER/PEM/Base64 后量子证书返回 `structured`（主题/签发者/有效期/ML-KEM 公钥）与 `verification`（自签验签结果），非结构化输入仍走原有 OID 识别。证书由 Rust `dreamav-core` 真实 ML-DSA-65 签发/验证（OID `2.16.840.1.101.3.4.3.18`，扩展 `1.3.6.1.4.1.57264.1.1` 携带 ML-KEM-768 SPKI），详见 `docs/RUST_PQ_20261225.md`。
- `EncryptedTrafficGuard`：窗口内某域名连续扫描异常达到阈值时自动加入白名单（`reason=scan_anomaly`），并支持手动白名单、`*.` 通配匹配与移除。
- 修复了证书评估字典键名与状态名不一致导致的 `KeyError`。

### 2.9 Web 扫描、排除项与高启发
- `WebContentGuard`：排除项增/改/删；`merge_exclusions(suffix)` 将同后缀随机前缀合并为 `*.suffix` 并保留 `merged_from`；网址白名单；受信任进程跳过扫描；HTTPS 扫描端口默认 `[443, 8443]`；`popup_for_url_block` 控制拦截弹窗开关。
- 分类拦截：`gambling / adult / phishing / malware / fraud / violence`，支持内容分类与 URL 分类结果；拦截页为自包含 HTML。
- 高启发范围：U 盘、下载、Web 三项默认全部关闭；开启后压缩包命中恶意仅记录（`record_only=True`），不自动隔离；无有效签名的可执行文件/驱动/安装包执行高启发扫描。

### 2.10 0 日 / 自动化攻击与外部引擎
- `ZeroDayAutomatedGuard`：同一主体在 10 秒内出现 8 次事件触发 `rapid_automation`；60 秒内覆盖 ≥3 个攻击阶段触发 `multi_stage_chain`；去重冷却 120 秒；输出 `recommended_action=isolate_process`（仅建议，不绕过 Guard 处置流程）。
- `OemEngineManager`：`slot1 / slot2` 两个可选外部引擎槽位，默认不启用；子进程 `shell=False` 调用 `[*cmd, path]` 并设置超时；解析 stdout 最后一行 JSON（`verdict/score/detail`），未安装/未启用/超时/不存在文件返回明确错误。

### 2.11 NPU / 推理加速
- `AccelerationManager`：偏好 `cpu / auto / npu`，持久化；探测 ONNX Runtime 可用 Provider，NPU 优先 QNN / VitisAI / OpenVINO / NNAPI / CAN，其次 DirectML / TensorRT / CUDA / ROCm / CoreML，最终始终回退 CPU。
- `create_session` 加载失败自动回退 CPU；`MalConvOnnx.load` 与 `ECSAOnnxModel` 接入统一会话创建逻辑并记录实际使用的 Provider。

### 2.12 隐私工具
- **密码管理器**：scrypt（n=2^14, r=8, p=1）派生 256 位密钥 + AES-256-GCM 加密整个清单；单文件 `password_manager.dat`；锁定/解锁/TTL 自动回锁（默认 600 秒）/改密/增删改查/显示密码/强密码生成与强度评估；磁盘不保存明文名称或密码；文件权限在支持平台收紧为仅当前用户。
- **身份泄漏监控**：邮箱格式校验；仅发送 SHA-1 前 5 位进行 k-匿名查询；默认完全离线，可导入本地泄漏哈希；`fetcher` 可注入用于测试或自定义在线接口；记录账号状态与检查事件。
- **隐私清理**：只清理缓存/临时/崩溃转储（`Cache`、`Crashpad`、`.tmp/.log/.dmp` 等）；`Cookies / Login Data / History / Bookmarks / Web Data / logins.json / key4.db / prefs.js` 等永不进入清理列表；限制在用户授权根目录内、不跟随符号链接、默认 dry-run，支持仅预览与按项清理。
- **浏览器插件管理**：解析 Chromium 目录型插件 `manifest.json` 与 Firefox `.xpi`；按权限/主机权限/内容脚本/外部连接等计算风险分与高/中/低等级；移除插件前校验路径在已扫描根目录内，再移动到 `quarantined_extensions` 隔离备份（保留记录，可手动恢复）。
- **多语言**：`zh-CN / zh-TW / en / de / pt / ja / es` 7 种语言；覆盖应用名、导航、面板标题/副标题、刷新/保存/启用/停用/添加/删除/搜索/空态/预览/应用、20 张卡片标题、状态与免打扰提示；持久化当前语言；前端切换后立即应用 `data-i18n` 文本并更新导航提示与当前面板标题。

## 3. Guard / API / Server / WebUI 集成

- **Guard**：`Guard` 新增 `advanced_status / advanced_query / advanced_action / advanced_set_access_control`；`status()` 返回 `advanced` 摘要；`_emit` 事件进入日志与 0 日观测；执行控制拦截、爆破询问、日志取消自动拦截回调均已接线。
- **Web API**：新增 `advanced_status`、`advanced_query`、`advanced_action`、`i18n_bundle`；Guard 已启动时复用 Guard 的高级中心实例，确保策略即时生效；否则按 `DATA_DIR/guard` 懒加载。
- **Server 白名单**：`_ADVANCED_WRITES = {"advanced_action"}`、`_ADVANCED_READS = {"advanced_status", "advanced_query", "i18n_bundle"}`，全部加入 `_ALLOWED`；写接口加入会话写保护与 `_ACCESS_PROTECTED`（访问密码开启时需要验证）。
- **WebUI**：左侧导航新增「高级防护中心」入口与 `advanced` 面板；`advanced_suite.js` 动态生成 20 张可交互卡片与总览清单，`advanced_suite.css` 提供低饱和、无障碍样式；日志卡片提供“取消此自动拦截”，Web 卡片提供排除项编辑/合并与弹窗开关，高启发三项默认不勾选，语言切换实时生效。

## 4. 测试与验证结果

- 新增 `tests/test_advanced_security.py` **26 项**，覆盖：版本/安装包识别、安装白名单/UAC 继承/拒绝删除/拓扑、驱动例外与首次加载、执行控制与共享临时规则、敏感数据与零信任、日志合并/取消自动拦截、密码保护策略、爆破询问、流量解析与三类报告、加密异常自动白名单与后量子 OID、Web 排除项合并/分类/弹窗开关、高启发默认关闭与压缩包只记录、0 日爆发与行为链、OEM 子进程 JSON 协议、密码库加密往返、身份泄漏离线 k-匿名、隐私清理保护浏览器数据、插件扫描与隔离移动、多语言、聚合层读写白名单、Guard 执行控制/爆破询问/状态降级、Web API/Server 白名单、WebUI 静态资源、HVM 恶意文件名健壮性。
- 回归结果：`tests/test_advanced_security.py` + `test_security_suite.py` + `test_defense_setup.py` + `test_guard_bruteforce.py` + `test_guard_r3.py` + `test_guard_smart.py` + `test_guard_ai_assistant.py` + `test_guard_enhancements.py` + `test_access_control.py` + `test_ui_isolation_security.py` + `test_guard_rules_layers.py` + `test_guard_sensitive_action.py` 共 **222 passed**（60.57s）。
- `node --check advanced_suite.js / app.js` 通过；新增与修改 Python 文件 `py_compile` 通过。

## 5. 真实边界说明（未伪装为已完成的部分）

> **2026-12-25 第四批更新**：以下第 2、4、5、6、7 项边界已实际推进——高启发范围已接入真实扫描管线；新增回环显式 TLS 解密代理并完成本地 HTTPS 端到端验证；NPU 增加真实 Windows PnP 硬件探测（本机检测到 `Intel(R) AI Boost`，但 ONNX Runtime 仍仅 CPU，不虚报已加速）；OEM 增加 Rust 参考引擎与一键接入；Windows 原生 Toast（WinRT + `DreamAV.Desktop` AUMID）与 DreamAVKernel 0.17.0 真实加载/系统回调均已验证。详见 `docs/GROUNDED_DELIVERY_20261225.md`。以下为第二批交付时的原始边界记录，保留作历史对照。

以下能力需要内核驱动、签名服务、真实硬件或外部产品配合，本批交付的是可运行策略/工具/接口与 UI，不声称已完成系统级强制接管：

1. **策略引擎 vs 系统事件源**：软件安装拦截、驱动控制、敏感数据（截屏/内录音/剪贴板/位置）、零信任勒索目前提供完整判定与状态/API，并已把“程序执行控制 + 共享临时规则 + 爆破询问 + 日志观测 + 日志取消自动拦截”接入 Guard 主流程；但 Windows 安装监控、驱动加载监控、屏幕/麦克风权限挂钩需要由内核驱动或系统回调把真实事件送入对应 `evaluate/check` 接口，当前未替换系统驱动层。
2. ~~**高启发范围**：三开关与判定引擎已就绪，但现有 U 盘/下载/Web 扫描入口尚未全部强制改为调用该策略；已开启时的实际高启发模型调用仍取决于扫描管线接入。~~ 第四批已接入 `ScanEngine`/Guard/API 扫描管线（压缩包恶意命中仅记录日志不自动隔离）。
3. **流量内容抓取 / 抓包工具**：提供 HTTP 内容解析、风险分析、查询与三类诊断报告；未安装系统级 WFP/NDIS 抓包驱动，网络流量需由既有 WFP 遥测或调用方送入 `traffic.ingest`（第四批新增显式 TLS 代理可把解密后的明文送入该入口）。
4. ~~**加密流量**：提供 ClientHello/证书解析、后量子算法识别与异常白名单策略；未在系统层终止/解密 TLS，真实握手数据需由 WFP/代理层送入。~~ 第四批已新增 `dreamav/network/tls_proxy.py` 回环显式本地 TLS 解密代理并接入本中心 `encrypted` 域。
5. **NPU 加速**：Provider 选择与自动 CPU 回退已接入模型加载；是否真正使用 NPU 取决于本机 ONNX Runtime 安装的 Execution Provider 与硬件驱动（第四批增加真实 Windows PnP 硬件探测并区分 `hardware_available` 与 `npu_available`）。
6. **外部 OEM 引擎**：保留两个通用槽位与本地子进程 JSON 协议；第四批新增 DreamAV 自有 Rust 参考引擎 `dreamav-oem-reference` 与 `install_reference` 一键接入，但仍不内置或自动下载第三方引擎二进制。
7. **桌面/宿主与内核级项**：第四批已落地 Windows 原生 Toast（WinRT `Windows.UI.Notifications` + 开始菜单 `DreamAV.Desktop` AUMID）并真实加载验证 DreamAVKernel 0.17.0 进程命令行系统回调与阻止事件；隔离区虚拟盘映射仍不在本批代码范围内。Rust 核心（后量子密码/证书、扫描前缀加速、TLS/HTTP 解析、OEM CLI）见 `docs/RUST_PQ_20261225.md` 与 `docs/GROUNDED_DELIVERY_20261225.md`。
8. **浏览器插件移除**：采用退出到 DreamAV 隔离备份目录的方式（重启浏览器生效，可手动恢复），不调用浏览器厂商私有接口做在线卸载。
9. **旧文件第三方注释**：新增与本次修改模块不含第三方品牌；仓库内历史文件仍有旧注释提及参考产品名，属于既有资产，未在本批全量清理。
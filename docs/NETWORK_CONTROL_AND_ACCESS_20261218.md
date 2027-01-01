# 网络控制、访问保护、微软安全桌面与首次使用向导（0.37.1，2026-12-18）

本轮新增四块功能，并保留一个原则：**能在界面里停掉/改掉的防护，先验证身份；改网络的按钮要明确提示可能断开远程。**

## 1. 网络控制（`dreamav/network_control.py`）

网络控制后端由 DreamAVWfp 驱动在 WFP ALE 连接授权层处理新建 TCP/UDP 流量；不逐包过滤，
不覆盖其他 IP 协议，也不保证撤销既有连接。默认拒绝、程序/IP/CIDR/端口规则不依赖
Windows 防火墙配置文件开关；PERMIT 仍会继续经过其他 WFP provider。规则表在内存中易失，
DreamAV 运行时不监视 BFE 重启；BFE 重启后须重新启动 DreamAV 或手动应用策略。状态文件
`data/security/network_policy.json`，审计日志
`data/logs/network_control_audit.jsonl`。

### 模式

| 模式 | 行为 |
|---|---|
| `normal` 正常上网 | 不改默认动作；只给“禁止联网的程序”添加出站/入站 Block 规则 |
| `outbound_only` 阻止入站 TCP/UDP 新连接 | 出站不限制；入站 TCP/UDP 新授权默认阻止 |
| `inbound_only` 阻止出站 TCP/UDP 新连接 | 出站 TCP/UDP 默认阻止；允许程序/地址/端口与可选 DNS/DHCP 规则 |
| `lan_only` TCP/UDP 局域网限制 | 入站、出站新 TCP/UDP 默认阻止；按应用时已连接接口网段及 DHCP 放行 |
| `whitelist` TCP/UDP 白名单 | 出站 TCP/UDP 默认阻止；放行允许程序、IP/CIDR/域名（应用时解析）、端口及可选 DNS/DHCP |
| `blocked` 阻止 TCP/UDP 新连接 | 入站与出站 TCP/UDP 新授权默认阻止；本机回环跳过面板规则 |

- 面板规则通过 ABI 标志和保留 ID 段管理；更新和恢复时保留 Guard 与其他 WFP 规则。
  显式 BLOCK 先于面板 PERMIT，面板 PERMIT 又先于面板默认拒绝；面板 PERMIT 不会越过
  其他 provider 的阻止决定。
- 旧版 firewall-only 状态不会自动迁移；应用新策略前须显式恢复旧状态。关闭时只移除
  面板 WFP 规则，并在有旧备份时尝试恢复 Windows 防火墙配置。
- “仅局域网”在应用时从状态为 Connected 的接口采样网段（含虚拟接口）；切换网络后
  需要重新应用。域名只在应用时解析，不跟随 CDN 变化；白名单域名均解析失败且无其他
  可用规则时拒绝应用。
- 端口格式 `TCP:443` / `UDP:53`；允许程序必须为带盘符的本地绝对路径。
- 输入校验：白名单至少一个可用程序/地址/端口；限制列表条数；无效输入返回错误，不改驱动规则。

### 接口/命令

- Web API：`network_control_status`、`network_control_preview`（不改系统）、
  `network_control_apply`、`network_control_disable`、`network_control_restore`、
  `network_control_pick_program`。
- CLI：`python -m dreamav network-control status|preview|apply|restore`；驱动可访问时，
  `restore` 清理面板规则并尝试恢复已保存的旧版防火墙配置。
- 正常退出 DreamAV 不会撤销 WFP 网络策略；应用启动时会按已保存的 WFP 策略核验并尝试
  重下发。DreamAV 运行期间不监视 BFE 重启；遇到 BFE 重启需重新启动 DreamAV 或手动应用策略。
- 防误操作：界面“应用网络策略”先弹安全确认；已启用访问保护时再要求访问验证。
  远程管理时明确提示可能断开。

### 验证

- `tests/test_network_control.py` 使用替身驱动覆盖各模式、CIDR、默认拒绝、DNS/DHCP、
  Guard 保留、CAS 冲突、状态指纹、旧状态恢复与落盘失败，不修改本机驱动或防火墙。
- `tests/test_access_network_api.py` 验证网络 API 受访问令牌保护。
- 本轮没有安装/加载新版驱动、没有切换 Windows 防火墙或实际下发限制策略。IPv4/IPv6
  TCP/UDP 流量、CIDR、规则优先级、BFE 重启后的行为与恢复流程仍须在隔离 VM 验证。

## 2. 访问保护与微软安全桌面（`dreamav/access_control.py` + C# `AccessGate.cs`）

### 两种验证方式

1. **Windows 安全桌面（默认推荐，`windows_secure`）**
   - Python 调用微软 `CredUIPromptForWindowsCredentialsW`，flags =
     `CREDUIWIN_GENERIC | CREDUIWIN_SECURE_PROMPT`，在 Windows 安全桌面输入当前
     Windows 账户密码；
   - 用 `CredUnPackAuthenticationBufferW` 取出凭据后调用 `LogonUserW`
     （`LOGON32_LOGON_INTERACTIVE`）验证；验证后清理密码缓冲区，不保存 Windows 密码。
   - 本机 `access_status.secure_desktop.available=true`，provider 为
     `Microsoft CredUIPromptForWindowsCredentials (CREDUIWIN_SECURE_PROMPT)`。
   - **边界**：安全桌面弹窗真的会切换桌面并等待用户输入，未在自动化测试中实际点击；
     自动测试用替身验证了提示调用、成功发令牌、取消、失败与锁定逻辑。真实交互需在有
     登录桌面的 Windows 上使用；远程/无人值守环境可能看不到安全桌面。
2. **DreamAV 访问密码（`app_password`）**
   - PBKDF2-HMAC-SHA256，随机 16 字节盐，310,000 次迭代；不保存明文，文件
     `data/security/access.json`。
   - 至少 6 位；连续失败 5 次开始锁定（30s 起、最长 300s）；成功清零。
   - 验证成功发 300 秒进程内随机令牌；同一会话 5 分钟内无需重复输入。

### 关键功能与退出

- Web API 层（`_ACCESS_PROTECTED` 64 项）在访问保护启用后强制要求
  `X-DreamAV-Auth` 令牌，覆盖：启动/停止 Guard、驱动安装 `onboarding_apply`、
  修改/重载 Guard 规则、清隔离/信任/排除项/启动项/计划任务/日志、WFP 封禁/清理、
  R0 文件/自保护/进程保护写操作、网络控制应用/关闭/恢复、终止进程、AMSI/WESP 启停等。
  读状态、扫描等不要求验证。
- 修改访问保护方式/关闭保护需要旧令牌；首次启用（尚无访问保护）不需要旧密码但必须
  带本地会话头；`access_verify_password/windows` 不需要旧令牌（否则悖论）。
- 修改访问保护后服务端撤销全部旧令牌；前端清空本地令牌。
- 退出：点击窗口关闭只收进托盘（不是退出）；托盘“退出 DreamAV”会调用
  `AccessGate.AuthorizeExit()`：
  - 未启用访问保护 → 保留原来的安全确认框；
  - `windows_secure` → 请求后端 `access_verify_windows`，由 Python 弹微软安全桌面，
    验证通过才真正退出；
  - `app_password` → 在应用隔离桌面显示密码输入框（`SecurePrompt.PromptPassword`，
    不是 Winlogon 安全桌面），最多 3 次，通过后端验密后退出。
- 退出时 WFP 网络策略会继续保留；Ctrl+C 或任务管理器/管理员强制结束进程无法被密码拦截
  （本地管理员始终可通过 `python -m dreamav access reset` 重置）。

### 前端/后端接口

- API：`access_status`、`access_configure`、`access_verify_password`、
  `access_verify_windows`、`access_revoke_tokens`。
- JS `callApi` 自动附本地会话头；受保护请求返回 403 `needs_auth` 时弹出验证层
  （`#access-gate`），Windows 方式自动触发微软安全桌面，应用密码方式显示密码框；
  通过后保存短时令牌并自动重试原操作。
- 主动防御面板新增“访问保护”卡片；首次向导中默认引导启用。
- C# `AccessGate.cs` 禁用系统代理（避免本地 HTTP 被代理劫持），从启动 URL fragment
  读取本地会话令牌，调用后端验证。C# 宿主 `dotnet build -c Release` 通过（0 错误，
  既有 WindowsBase 版本警告）。

## 3. 首次使用向导与文案

- 新增全屏 5 步向导（`#setup-wizard`）：
  1. 欢迎：DreamAV 做什么、扫描判定在本机、接下来设置什么；
  2. 访问保护：推荐 Windows 安全桌面，可选应用密码并在此设置（带二次确认）；
  3. 网络控制：不限制/阻止入站 TCP/UDP 新连接/阻止出站 TCP/UDP 新连接/局域网限制/
     阻止 TCP/UDP 新连接；细项留给网络控制面板，远程管理时提示先别在向导里限制；
  4. 防护组件：显示三个驱动的实际就绪状态，可当场安装/重载驱动，说明测试签名限制；
  5. 完成：汇总访问保护/网络控制/组件状态，给出下一步去哪找。
- 首次自动出现；标记存 `data/guard/onboarding.json`（`guide_completed_at` 或
  `guide_skipped_at`），关闭/跳过之后不再每次启动弹；关于页可“重新打开首次使用向导”。
- 去掉营销式措辞，使用短句和具体后果说明；窗口标题从“DreamAV · 机器学习杀毒引擎”
  改为“DreamAV”，关于页副标题改为“本地扫描与主动防护”。
- 原 Guard 面板的驱动安装引导不再在首次打开面板时重复弹窗，仍保留卡片与按钮。

## 4. 验证与边界

- Python 新增/扩展测试：`tests/test_access_control.py`（12）、
  `tests/test_network_control.py`（22）、`tests/test_access_network_api.py`（2）、
  `tests/test_onboarding.py`（13，其中向导标记 3 项）；最终聚焦 49 passed。
- 全量 pytest：1265 passed / 3 skipped；4 个失败均为 `tests/test_sandboxcatch_mcp.py`
  的 MCP HTTP 404（隔离重跑同样失败，与本轮网络控制/访问保护改动无关）。
- 前端：`node --check dreamav/gui_web/webui/app.js` 通过；未做真实 WebView2 点击全流程
  自动化（环境无法可靠启用无头 Edge/Chrome dump-dom），交互逻辑以静态检查、API 测试
  与 C# 编译验证为主。
- 真实微软安全桌面凭据窗口与 Windows 账户密码验证未自动操作；新版 WFP 驱动没有在本机
  加载，默认阻止策略及真实双栈流量效果均待隔离 VM 验证。ALE 规则只处理 TCP/UDP 新授权，
  不逐包过滤、不能主动切断既有连接，也不覆盖所有 IP 协议。本机管理员仍可停用驱动/BFE。
- 网络控制与应用密码均为本机管理员权限下生效；`data/security/access.json` 是本地
  加盐哈希，能抵抗直接读文件得到明文，但能被本机管理员删除/重置。
- 端口/域名放行是地址级而非应用层协议识别；不代理解密 HTTPS 内容。

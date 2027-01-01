# DreamAV 0.37.0 交付说明（2026-12-18）

> 历史版本说明：0.37.0 网络控制曾使用 Windows 防火墙；0.37.1 已改为由 DreamAVWfp
> 在 WFP ALE 授权层处理 TCP/UDP 新连接。当前语义和边界见
> [网络控制说明](NETWORK_CONTROL_AND_ACCESS_20261218.md)。

本轮新增：网络控制（按程序/单向/局域网/白名单/断网）、访问保护（微软安全桌面或
DreamAV 密码，关键 API 与退出验证）、5 步首次使用向导与更朴实的界面文案。

## 1. 交付物

- 应用目录：`D:\dreamav_0370\dist\DreamAV`
  - 文件数：1180
  - 大小：464,532,018 字节（约 443 MiB）
  - 内含 WebView2 宿主 `webhost\DreamAV.WebHost.exe`（本次 C# Release 构建）
- 完整 ZIP：`D:\dreamav_0370\dist\DreamAV-0.37.0-win64.zip`
  - 大小：196,321,620 字节（约 187 MiB）
  - SHA-256：`7BB65FC61EE17AEB9CD0D8C94EF5368099AA4C38FBCEF118C8A47C65A69662F7`
- 版本：`0.37.0`
- 包内未带入开发机的访问保护配置、网络策略状态、首次向导标记或日志文件。

## 2. 用户怎么用

### 网络控制（0.37.0 原始包行为）

本交付物的 Windows 防火墙设置和下方冒烟记录仅反映 0.37.0。0.37.1 起由 DreamAVWfp
1.2.0 处理 TCP/UDP ALE 新连接授权；不依赖 Windows 防火墙配置文件开关，也不会在驱动
不可用时静默回退。当前规则、恢复路径及功能边界见
[网络控制说明](NETWORK_CONTROL_AND_ACCESS_20261218.md)。

### 访问保护
- 首次向导第 2 步会引导选择：
  - **Windows 安全桌面**（推荐）：验证时弹出微软凭据窗口
    `CredUIPromptForWindowsCredentialsW`（`CREDUIWIN_SECURE_PROMPT`），在安全桌面输入
    当前 Windows 账户密码，再用 `LogonUserW` 校验；
  - **DreamAV 访问密码**：至少 6 位，PBKDF2-HMAC-SHA256（随机盐、310k 迭代）保存，
    连续失败会锁定；验证时在应用隔离桌面显示密码框。
- 启用后，以下操作会弹验证层，验证通过后 5 分钟内不重复输入（令牌 300 秒、进程内）：
  启停主动防御、安装驱动、改规则/保护项、清隔离/信任/排除项/启动项/计划任务/日志、
  WFP/R0 写操作、应用/关闭/恢复网络控制、结束进程、MCP 启动/停止/保存配置等 64 项。
- 退出：窗口右上角关闭仍只收进托盘；托盘右键“退出 DreamAV”会先验证（Windows 安全
  桌面或 DreamAV 密码）才真正退出。窗口关闭不等于退出。
- 0.37.0 正常退出曾尝试恢复防火墙设置；0.37.1 起 WFP 策略会在 DreamAV 退出后继续保留。
- 忘记密码：本地管理员可运行 `DreamAV.exe access reset`（或删除
  `data/security/access.json`）。

### 首次向导
- 第一次启动自动弹出 5 步向导：欢迎 → 访问保护 → 网络限制（可选）→ 防护组件检查/安装
  → 完成汇总。
- 可“暂时跳过”或右上角关闭；标记保存在 `data/guard/onboarding.json`，之后不再每次启动
  弹出。关于页有“重新打开首次使用向导”。
- 文案已改为短句和具体后果说明；窗口标题改为“DreamAV”，副标题改为“本地扫描与主动
  防护”。

## 3. 验证

- 新功能/相关测试：**49 passed**
  - `tests/test_access_control.py` 12
  - `tests/test_network_control.py` 22
  - `tests/test_access_network_api.py` 2
  - `tests/test_onboarding.py` 13
- 全量 pytest：**1265 passed / 3 skipped**；4 个失败均为已有的
  `tests/test_sandboxcatch_mcp.py` MCP HTTP 404（隔离重跑同样失败，与本轮无关）。
- `node --check dreamav/gui_web/webui/app.js`：通过。
- C# `DreamAV.WebHost` Release 构建：通过（0 错误，既有 WindowsBase 版本警告）。
- 真实 Windows 防火墙低风险冒烟：临时应用“正常上网 + 阻止 where.exe”实际创建 2 条
  `DreamAV-NetCtl-BlockProgram01-Out/In` 规则，规则数 0→2→0；`disable` 后配置文件
  状态恢复一致、无警告，未碰其他规则。
- 打包后 CLI 冒烟：`DreamAV.exe --version` = 0.37.0；
  `DreamAV.exe network-control preview --mode outbound_only` 输出预期入站 Block 规则；
  `DreamAV.exe access status` 报告 `secure_desktop.available=true`；WebHost 与新向导/
  网络控制 HTML 均在包内。

## 4. 边界与未自动验证的部分

- **没有实际点击验证微软安全桌面凭据窗口**：它会切换桌面并等用户输入当前 Windows
  密码；自动测试用替身验证了成功/取消/失败/锁定逻辑与令牌签发。真实交互需在带登录
  桌面的 Windows 上验证。远程/无人值守会话可能看不到安全桌面或无法验证 Windows 凭据。
- 0.37.0 默认阻止模式未在本机实测；0.37.1 的新版 WFP 驱动也未在本机加载或实测限制
  流量，需在隔离 VM 验证。DreamAVWfp 仅检查 ALE TCP/UDP 新连接授权，不逐包过滤、不覆盖
  所有 IP 协议，也不主动切断既有连接；本机管理员可停用驱动或相关服务。
- 域名白名单在应用时解析为 IP，不跟随 CDN/域名后续变更；不做 HTTPS 内容解密/按 URL
  路径过滤。
- 网络控制需要管理员权限；普通用户下驱动写入会返回错误，界面提示应用失败。WFP 表为
  易失状态；进程崩溃后策略仍可能留在驱动中，可用 CLI `restore` 清理。
- 访问保护启用后，本地管理员仍可重置配置/杀进程；Ctrl+C、任务管理器结束不属于托盘退出
  流程，无法由密码拦截。Windows 安全桌面验证需要当前 Windows 账户密码；DreamAV 密码
  存在本机加盐哈希，不是硬件密钥。
- 首次向导/网络/访问保护界面的完整鼠标点击流程未在真实 WebView2 窗口自动演练
  （当前环境无法可靠无头 dump DOM）；已通过 JS 语法检查、元素引用检查、HTTP API 授权
  测试、C# 构建和打包资产检查验证。用户第一次打开时若有布局/交互问题需要现场确认。
- 未做真实企业终端/学校机房的误报率或断网恢复演练；未上传/推送本轮改动（当前工作区
  未提交；外部并发任务另有提交）。

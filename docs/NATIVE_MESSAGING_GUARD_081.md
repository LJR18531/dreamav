# 浏览器本机消息宿主只读巡检（Native Messaging Host，0.81.0）

## 背景

Chrome / Edge / Firefox / Chromium / Brave 通过「本机消息宿主（Native Messaging Host）」让浏览器扩展
启动本机可执行程序并通过标准输入输出通信。扩展仅凭 `nativeMessaging` 权限即可借助宿主读取
本地文件、调用本机能力或转发命令；恶意扩展、被替换的宿主脚本/程序、被篡改的清单
（`allowed_origins` 通配符）常被用于持久化、凭据窃取与浏览器到本机的横向移动。此前的
`browser_guard` 覆盖浏览器策略/扩展与 DoH，但没有检查 NativeMessagingHosts 注册与宿主清单。

## 新增模块：`dreamav/scan/native_messaging_guard.py`

只读枚举：
- `HKLM` / `HKCU` 下 `SOFTWARE\Google\Chrome\NativeMessagingHosts`、
  `SOFTWARE\Microsoft\Edge\NativeMessagingHosts`、`SOFTWARE\Mozilla\NativeMessagingHosts`、
  `SOFTWARE\Chromium\NativeMessagingHosts`、
  `SOFTWARE\BraveSoftware\Brave-Browser\NativeMessagingHosts`（64/32 位视图）；
- 宿主子键默认值为清单 JSON 路径；同一宿主名、同一清单在多个浏览器/位视图下的注册聚合为
  一条记录（`browsers`/`locations`/`views`），并关联 HKCU 与 HKLM 同宿主项。

新增函数：`resolve_host_executable()`、`analyze_native_messaging_host()`、
`analyze_native_messaging_record()`、`enumerate_native_messaging_hosts()`、
`audit_native_messaging_hosts()`。

清单校验：
- 读取上限 1 MB，UTF-8（容忍 BOM）；清单缺失、读取/JSON 解析失败、根节点非对象、
  `name`/`path`/`type` 缺失、`type != stdio`、`allowed_origins`/`allowed_extensions` 缺失或为空
  → invalid（失效/损坏，不计入风险）；
- `path` 支持引号与参数拆分、相对清单目录解析（如 `BrowserCore.exe`、`runhost.bat`）、
  `%ENV%`、`\SystemRoot\`、`\??\`/`\\?\`、`\\?\UNC\`、UNC/HTTP(S) URL；相对路径缺少清单目录
  → invalid（`unresolved_native_host_path`）。

风险规则：

| 场景 | 级别 | issue |
|---|---|---|
| 清单或宿主程序位于 Temp/Downloads/Users\\Public 等暂存/公共可写目录 | critical | `staging_native_host_manifest` / `staging_native_host_exe` |
| 清单或宿主程序位于 UNC/远程/URL | high | `remote_native_host_manifest` / `remote_native_host_exe` |
| 宿主为脚本文件（.bat/.cmd/.ps1/.vbs/.js/.wsf/.hta 等）或脚本宿主 | high | `script_native_host` |
| 脚本/脚本宿主带编码、隐藏、下载参数 | critical | `suspicious_native_host_command` |
| 普通宿主程序带编码、隐藏、下载参数 | high | `suspicious_native_host_args` |
| 机器级（HKLM）宿主程序位于用户可写目录 | high | `hklm_user_writable_native_host` |
| 机器级（HKLM）清单位于用户可写目录 | high | `hklm_user_writable_manifest` |
| 当前用户（HKCU）宿主程序位于用户可写目录（按用户安装常见，提示核实） | medium | `user_writable_native_host` |
| `allowed_origins` / `allowed_extensions` 含通配符 | high | `wildcard_native_origin` |
| 清单 `name` 与注册表宿主名不一致 | medium | `native_host_name_mismatch` |
| HKCU 覆盖 HKLM：用户可写程序覆盖受信任程序 | high | `native_host_hkcu_override` |
| HKCU 与 HKLM 清单/程序不同（双方受信任目录，如版本更新） | low | `native_host_hkcu_override` |
| 与 HKLM 清单一致，或清单不同但宿主程序相同（浏览器专用清单） | none | - |
| 系统/程序目录宿主、允许来源正常 | none | - |
| 宿主程序不存在且不在上述风险位置 | invalid | `missing_native_host_exe` |

## 顺带修复：DNS DoH 模板解析

- `dreamav/scan/dns_guard.py`：新增 `_safe_url_host()` / `_is_loopback_host()`，
  `analyze_browser_doh()` 改用 URL 解析提取主机名。修复此前用
  `split(":", 1)[0].strip("[]")` 解析导致 `https://[::1]/dns-query` 被误判为外部 DoH、
  `https://[2001:db8::1]/dns-query` 主机被截断为 `2001`、畸形 `http://[::1` 提取出异常
  主机的问题；本地 IPv6 DoH（`[::1]`/`127.0.0.1`/`localhost`）现正确判为本地，外部与
  畸形模板按外部 DoH 提示；枚举 `Local State` 时增加 16 MB 文件大小上限，避免超大 JSON
  读取占用内存。

## API / CLI / UI

- Web API：新增只读 `native_messaging_audit(limit=200, include_clean=False)`；`server.py`
  `_ALLOWED` 白名单同步加入 `"native_messaging_audit"`。
- CLI：新增 `dreamav native-messaging-audit [--limit N] [--all] [--json]`，文本输出显示
  聚合计数、宿主名/注册根键/浏览器、宿主路径、允许来源数量与原因。
- UI：`#hardening-more-audit` 折叠区新增「浏览器本机消息宿主」只读块
  （`#nm-audit-badge`/`#nm-audit-refresh`/`#nm-audit-summary`/`#nm-audit-list`），
  `app.js` 新增 `renderNativeMessagingAudit`/`loadNativeMessagingAudit` 并绑定刷新事件，
  同步折叠区摘要文字；不新增 CSS、保留全部既有控件 ID/事件，与并行会话新增的 UAC/根证书/
  驱动/注入配置控件并存。

## 当前机器只读实测（2027-01-01）

`python -m dreamav native-messaging-audit --limit 5` 与 `--all --json` 退出码 0：

- 共 17 项（按宿主名+清单+注册根键聚合，覆盖 Chrome/Edge/Firefox/Chromium/Brave 64/32 位
  重复注册），风险 3 项：
  - high 1：HKCU `com.kingsoft.chrome.extension.host`（WPS 浏览器宿主）清单指向用户目录
    `runhost.bat` 批处理脚本，脚本可被替换执行；
  - medium 2：HKCU `com.qoder.app.connector`（Qoder 连接器，Chrome/Edge/Chromium/Brave
    共用）与 `com.workbuddy.extension`（Chrome/Edge/Chromium 共用）宿主程序位于用户目录
    `.qoder` / `.workbuddy`（按用户安装本地工具常见，提示核实）；
  - low 1：HKCU `com.quark.hostclient` 指向 Quark 7.4 版本清单，与 HKLM 旧版 6.1.5 清单不同
    （按用户更新残留/覆盖）；
- 失效 3 项：`com.gopeed.gopeed`、HKLM `com.microsoft.onedrive.nucleus.auth.provider`、
  HKLM `com.quark.hostclient` 的清单文件不存在（卸载/升级残留，不计入风险）；
- 正常 10 项：Microsoft BrowserCore/Defender/IDM/Xunlei 等系统或 Program Files 宿主，
  允许来源为具体扩展 ID；IDM/Xunlei 的 Firefox 专用清单与 HKLM Chrome 宿主程序相同，
  未误报为 HKCU 覆盖。

全程未修改注册表或清单文件、未执行任何宿主程序、未启动浏览器、未联网。

## 验证

- 新增 `tests/test_native_messaging_guard_081.py` **9 passed**：`resolve_host_executable`
  （引号/参数/相对路径/UNC/URL/畸形）；可信宿主/暂存/远程/脚本/编码/可疑参数/HKLM 与 HKCU
  用户可写/缺失宿主；通配符来源/名称不一致/暂存清单/HKLM 可写清单/内联字段校验/非法 hive/
  空宿主/未知类型/非字典异常；清单缺失/损坏 JSON/非对象 JSON；HKCU 覆盖高/低/同程序专用
  清单（monkeypatch `_probe_manifest_executable`）；审计计数/limit/skipped/真实枚举一致性；
  DNS DoH 本地 IPv6、外部 IPv6、畸形 URL 与自动模式回归；API/CLI/UI 接线。
- 相关回归联合：`test_native_messaging_guard_081.py`、`test_com_firewall_078.py`、
  `test_dns_route_076.py`、`test_startup_browser_077.py`、UI 静态回归两个文件
  **53 passed in 9.08s**。
- `py_compile`（新增/修改 Python 文件）与 `node --check app.js` 通过；实机只读 CLI 文本与
  `--json` 退出码 0。

## 限制

- 仅读取 Windows 注册表 `NativeMessagingHosts` 与本地清单；不扫描浏览器扩展安装目录或
  扩展 CRX 内容（由 `browser_guard` 覆盖扩展条目），不判断允许来源扩展 ID 是否为官方商店
  扩展（无法离线核验商店来源）。
- 按用户安装的本地工具宿主（如 `.workbuddy`、`.qoder`、WPS `runhost.bat`）位于用户可写
  目录，会以 medium/high 提示，需要结合用户实际安装环境确认，不直接判定为恶意。
- 不修改任何注册表/清单，不执行宿主程序，不启动浏览器；本机实测数字随安装软件变化。

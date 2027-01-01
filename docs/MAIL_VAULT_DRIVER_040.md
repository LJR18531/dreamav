# DreamAV 0.40.0：Outlook 邮件实时防护、保险库只读虚拟盘与 ApiGuard 1.3.0 实机加载

日期：2026-12-26（DreamAV 0.40.0）

## 1. Outlook `.msg` 解析与统一邮件扫描

新增 `dreamav/guard/outlook_msg.py`，以只读方式解析 Outlook 独立邮件文件（OLE/CFBF 复合文档，依赖 `olefile`）：

- 从 `__substg1.0_*` 属性流提取主题（0037）、发件人姓名/邮箱（0C1A/0065）、收件人（0E04）、纯文本正文（1000）与 HTML 正文（1013）。
- 遍历 `__attach_version1.0_#*` 附件存储，读取长/短文件名（3707/3704）与附件原始字节（3701/0102）。
- 安全限制：邮件文件上限 100 MB、单附件上限 64 MB、最多 100 个附件、HTML/正文各截断至 200 万字符；内嵌邮件或没有独立字节的附件标记为 `verdict="skipped"`，不会误报成恶意；畸形/非复合文档返回中文错误而不抛到外层。
- **边界**：不解析 PST/OST 邮箱数据库文件；`.msg` 仅作为独立邮件文件扫描（Outlook COM 事件监听另行覆盖收件箱新邮件）。

`ExperienceCenter` 邮件扫描统一为：

- `scan_eml(path)`：保留原 `.eml` 行为，内部改走共享的 `_scan_mail_parts`。
- `scan_msg(path)`：解析 `.msg` 后复用同一套附件裁决（可执行文件、宏文档、双扩展名、压缩包递归、扫描引擎回调）与钓鱼链接分类；历史记录带 `format="msg"`。
- `scan_mail_file(path)`：按扩展名分派 `.eml`/`.msg`，其他扩展名返回明确错误。
- `SecuritySuite.mail_scan` 与 Web API `mail_guard_scan` 均走 `scan_mail_file`，前端单文件扫描支持 `.msg` 并展示 `EML/MSG` 徽章。

## 2. 邮件实时监听：`.eml/.msg` 目录轮询 + Outlook COM 事件

### 2.1 目录监听补齐

`DreamAV-MailWatch` 后台线程现在同时收集 `.eml` 与 `.msg`：

- `file_types` 更新为 `[".eml", ".msg"]`，状态说明更新为目录级 `.eml/.msg` 文件监听。
- 自动发现目录补充 `%APPDATA%\Foxmail\Storage` 及 `%ProgramFiles(x86)%\Foxmail\Storage`、`%ProgramFiles%\Foxmail\Storage`（仅返回真实存在的目录）。
- 后台/手动轮询、基线、通知中心（`app=mail_watch`，`category=mail`）与历史记录逻辑复用原实现；结果摘要新增 `format` 字段。

### 2.2 Outlook 桌面版 COM 实时事件

新增 `dreamav/guard/outlook_live.py` 的 `OutlookLiveMonitor`：

- 通过 `win32com.client.Dispatch("Outlook.Application")` 获取 MAPI 命名空间与默认收件箱（`GetDefaultFolder(6)`），对 `Inbox.Items` 使用 `DispatchWithEvents` 订阅 `OnItemAdd` 事件；守护线程泵送 COM 消息（`PumpWaitingMessages`）。
- 收到新邮件后在临时目录 `dreamav-outlook-*` 中调用附件 `SaveAsFile` 读取字节（上限 64 MB、最多 50 个），读取后无论成功失败都在 `finally` 中删除临时目录；主题、发件人、正文/HTML 与附件字节交给 `ExperienceCenter._handle_outlook_live_mail`，走统一裁决、`mail_history`（`format="outlook_com"`）与通知中心（`app=outlook_live`）。
- 可用性检测只读注册表 `HKCR\Outlook.Application\CLSID`（及 `.16`），**不会主动启动 Outlook**；未安装桌面版 Outlook 或缺少 pywin32 时返回 `available=false` 与明确原因，不影响目录监听。
- 邮件监听配置新增键 `outlook_live_enabled`（默认关闭）。`mail_guard_watch_configure` 的 `patch` 支持 `outlook_live: true/false`；只有 `enabled=true` 才启动监听线程。无监控目录且 Outlook COM 不可用时会拒绝开启并说明原因。
- Web API 仍为 `mail_guard_watch_status`（只读，含 `outlook_live` 子对象）、`mail_guard_watch_configure`、`mail_guard_watch_scan`；前端新增 `#suite-mail-outlook-live` 复选框与 `#suite-mail-outlook-info` 状态；监听运行中切换复选框会立即重新配置。
- **本机实测**：当前机器未安装桌面版 Outlook，`outlook_live_status()` 返回 `available=false`、原因“未检测到桌面版 Outlook（Outlook.Application COM 未注册）”；界面如实显示不可用。使用模拟 COM 邮件对象对 `_handle_item` 做了附件落盘→读取→清理链路测试，并对 `_handle_outlook_live_mail` 回调验证了恶意附件裁决、通知与历史记录。安装了经典版 Outlook 的机器上启用该开关即可接入真实事件。
- **边界**：不解析 PST/OST、不读取或删除邮箱中的邮件、不修改邮件已读状态；未安装 Outlook 时只有目录级 `.eml/.msg` 轮询可用。Outlook PWA/网页版邮箱不提供该 COM 接口，浏览器下载的附件由目录监控或下载保护覆盖。

## 3. 保险库只读虚拟盘挂载与自动清理

`dreamav/guard/vault.py` 的 `RansomVault` 新增：

- `mount()`：要求已解锁且保险库非空；逐个条目解密并校验 SHA-256，在 `ransom_vault/mount/v_<随机>/` 生成明文快照，每个文件写入后设置只读属性（`stat.S_IREAD`）；从未占用的盘符（优先 `Z:` 到 `M:`）中选择空闲盘符，通过 Windows 自带 `subst <盘符>: <快照目录>` 映射为独立虚拟盘。同名文件自动追加 `(2)` 等序号。
- 状态字段：`status()` 新增 `mount_supported` 与 `mount` 对象：`mounted`、`supported`、`drive`、`drive_path`、`read_only=true`、`mounted_at`、`entries`、`files`（`entry_id/name/size/sha256`）、`stale`、说明文本。
- **内容变更**：入库、删除等修改清单后 `mount.stale=true`；再次调用 `mount()` 会自动卸载旧盘符、清理旧快照并重新生成最新快照；也可先 `unmount()` 再挂载。
- `unmount()`：幂等卸载，执行 `subst <盘符>: /D` 并强制清理只读快照目录（先恢复写属性再删除）以及空的 `mount` 目录。
- **自动清理**：`lock()`、解锁 TTL 到期（`_check_unlock_ttl_locked`，在 `status()`/读取前触发）、`remove_all()` 均自动卸载并清理明文快照；构造 `RansomVault` 时会扫描 `subst` 列表与 `mount/` 目录，清理上次异常退出遗留的映射和快照。
- **访问限制与边界**：这是**只读解密快照 + 用户态盘符映射**——文件带只读属性，直接在盘内修改会收到 `PermissionError`，即使手动去除只读属性后修改/删除，也不会写回保险库密文（再次挂载恢复原内容）；不是内核强制加密文件系统（不依赖驱动），拥有管理员权限的进程仍可修改快照目录。锁定或到期后盘符和明文目录都会被移除。
- API：新增写接口 `ransom_vault_mount`、`ransom_vault_unmount` 并登记 `server.py::_SECURITY_WRITES`；`SecuritySuite` 新增 `vault_mount/vault_unmount` 与 `dispatch_vault("mount"/"unmount")`。
- UI：保险库卡片解锁区新增「挂载只读虚拟盘」「卸载虚拟盘」按钮与状态文本 `#suite-vault-mount-info`，展示盘符、文件数、快照过期提示；锁定提示改为“保险库已锁定，虚拟盘已自动卸载”。

## 4. DreamAVApiGuard 1.3.0 驱动实机加载与验证

- 本机条件（提权脚本读取）：`testsigning Yes`、`nointegritychecks Yes`、`SecureBoot False`、Windows 11 10.0.26200 x64。
- 通过 UAC 提权运行 `driver/install-api-guard.ps1 -Configuration Release -TrustTestCertificate -Start`：
  - 通过 `DefaultInstall.NTamd64` INF 安装 `DreamAVApiGuard` 服务（内核驱动，`DEMAND_START`，`\SystemRoot\system32\DRIVERS\DreamAVApiGuard.sys`），安装后 `STATE 4 RUNNING`。
  - 安装后的 `C:\Windows\System32\drivers\DreamAVApiGuard.sys` SHA-256 为 `3731586E11D7551EE0433365DAB18F18647A09A4558942DC42FBC20B57D5007D`，与构建包 `bin\x64\Release\DreamAVApiGuardPackage\DreamAVApiGuard.sys` 一致（包标记 `DreamAVApiGuard-1.3.0`）。
- 实机内核测试：`DREAMAV_LIVE_API_GUARD=1 .venv\Scripts\python.exe -m pytest tests\test_kernel_api_guard_live.py -q` → **9 passed in 5.66s**（真实打开 `\\.\DreamAVApiGuard` 设备，测试夹具清理规则/锚点并在结束后恢复 `monitor` 模式）。
- 非管理员只读探测 `dreamav.r0.api_guard_client.probe()`：`available=True`、`driver_version='1.3.0'`、`abi_version=1`、`max_rules=256`、`max_events=128`、`event_batch=16`、`max_owners=2`、`events_per_owner=64`、`callback_mask=15`（`process_handle/thread_handle/registry/process_create` 四个内核回调全部注册）。
- 当前四个内核驱动服务均为 `RUNNING`：`DreamAVKernel`、`DreamAVWfp`、`DreamAVFilter`、`DreamAVApiGuard`。**未**在未配置规则的情况下把 `DreamAVKernel` 从只读监测切换为阻断模式；ApiGuard 1.3.0 为多租户（owner0 主程序 / owner1 合作加载器）按需加载，主程序 Guard 启动后自动上传 owner0 规则。
- 说明：DreamAVApiGuard 1.3.0 的源码与构建包由并行工作流产出；本轮只负责安装、启动、探测与实机验证，未覆盖其文件，构建包与已安装二进制哈希一致。

## 5. 测试与验收

- 新增 `tests/test_platform_closure_040.py`：含 `tests/_msg_fixture.py`（仅测试用的最小 OLE/CFBF `.msg` 构造器），**12 passed**（13.88s）：
  - `.msg` 元数据/附件解析、非法字节拒绝、无字节附件 `skipped`；
  - `scan_msg`/`scan_mail_file` 分派与恶意 `.pdf.exe`/钓鱼链接裁决、历史格式；
  - 目录监听同时收集 `.eml/.msg` 与通知；
  - Outlook 实时回调历史/通知、不可用时明确原因、模拟 COM 邮件对象附件读取与临时目录清理；
  - `outlook_live` 配置校验与不可用提示；
  - 保险库挂载/只读属性写入拒绝/入库后 `stale` 与重新挂载刷新/卸载清理/幂等；
  - 锁定与 TTL 到期自动卸载并删除盘符和快照；空库/锁定挂载拒绝；
  - Web API/`dispatch_vault`、写接口白名单与前端静态标记。
- 平台回归集合：`test_platform_closure_040 + test_platform_closure_039 + test_platform_closure_038 + test_security_suite + test_guard_policy_orchestration + test_ops_enhancements + test_active_defense_intel + test_startup_manager + test_url_library_api + test_extension_bridge_static + test_advanced_security` → **100 passed**（42.83s）。
- `tests/test_platform_closure_039.py` 中 `file_types` 断言由 `[".eml"]` 更新为 `[".eml", ".msg"]`。
- JS 语法：`node --check security_suite.js` 通过。
- Guard 回归集合 `test_guard + test_guard_r3 + test_guard_kernel_api + test_api_guard + test_guard_enhancements + test_guard_audit + test_system_events_lifecycle`：首次运行受并行修改 `tests/test_api_guard.py` 影响为 121 passed / 3 failed（101.41s）；并行工作流完成修复后，先复跑相关 3 项 **3 passed**（0.28s），再完整复跑最终 **124 passed**（92.50s），无失败。
- 额外实机验证：保险库挂载实测映射到 `Z:`、写入只读文件被 `PermissionError` 拒绝、卸载/锁定后盘符与 `vault/mount` 目录消失；ApiGuard 服务与二进制哈希见第 4 节。

## 6. 0.40.0 实际打包与冻结验收

- **主发布包** `dist\DreamAV`（`packaging\build.ps1 -NoZip` 构建）：**606 文件 / 330.83 MB**；`DreamAV.exe --version` 返回 `DreamAV 0.40.0`（exit 0），`status` exit 0，真实扫描 `C:\Windows\System32\notepad.exe --json` exit 0；`DreamAV.exe` SHA-256 `803D0FF33FD1C78D05AB8911A7CDB7785656C3E9FC6CD2A97E00FD5D7B702C22`。包内 `_internal\dreamav\gui_web\webui\security_suite.js` SHA-256 `0B9CD06E9CFF2ED257E61C939A85634A1DB6AAC8B59AA961C4143A9639D67FBF`、`index.html` SHA-256 `D368F2679ECAB489D4B6C09411D0ABD474F8B4D5B67EB34A0A2FC76A4AF7AB80`，均与源码一致且包含挂载/Outlook 实时监听标记；包内 `docs\MAIL_VAULT_DRIVER_040.md` 存在。打包清单已包含 `olefile`、`win32com`、`pythoncom`、`pywintypes`，`_internal\pywin32_system32\pythoncom312.dll` 与 `pywintypes312.dll` 存在。本轮未加 `-IncludeDrivers`，包内不含驱动安装包（与 0.39.0 一致），驱动安装使用源码树 `driver/install-api-guard.ps1` 与 `bin\x64\Release\DreamAVApiGuardPackage`。
- **BrewTotal 纯扫描包** `D:\brewtotal_scanonly_0400\final`（脚本 `D:\brewtotal_scanonly_0400\build_0400.ps1`）：**383 文件 / 279.60 MB**；`DreamAV.BrewTotal.exe --version` 返回 `{"engine_status":{"code":"SUCCESS","message":"Engine initialized and ready."}}`（exit 0）；`tools\brewtotal_protocol_smoke.py` **14/14 passed**（7.6s），`tools\brewtotal_always_deep_probe.py` **12/12 passed**；`DreamAV.BrewTotal.exe` SHA-256 `DAAA14EBF26FF4DE4FC6CDD76BFD9617905B9C49D439320A5B9C1B740E9912DA`。
- 两包验收产生的 `data\logs`、`data\cache`、`data\tmp` 内容已清理；驱动服务 `DreamAVApiGuard`（1.3.0）、`DreamAVKernel`、`DreamAVWfp`、`DreamAVFilter` 保持 `RUNNING`。
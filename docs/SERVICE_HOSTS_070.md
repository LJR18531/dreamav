# 0.70.0：服务/驱动配置巡检、hosts 劫持巡检、排除项关键目录防护

## 1. 服务/驱动配置只读巡检（新防护项目）

**模块**：`dreamav/scan/service_audit.py`

只读枚举 `HKLM\SYSTEM\CurrentControlSet\Services`（也可传入记录离线分析），不修改注册表、不启停服务。检查项：

- **未加引号服务路径**：`ImagePath` 含空格但未加双引号（如 `C:\Program Files\Vendor App\svc.exe -k`），可能是经典 Windows 服务路径劫持面；
- **用户可写目录服务**：可执行文件/驱动位于 `%LOCALAPPDATA%`、`%APPDATA%`、`%TEMP%`、`%USERPROFILE%`、`%SystemRoot%\Temp`、`C:\Users\Public`、下载/桌面/文档等目录；系统账户（LocalSystem/LocalService/NetworkService/AUTHORITY 系统账户/空账户）运行时判严重；
- **可疑命令**：命令行包含 `powershell/pwsh/wscript/cscript/mshta/rundll32/regsvr32/certutil/bitsadmin/cmd.exe /c`、HTTP(S)、`-enc/-encodedcommand/-w hidden/-windowstyle hidden/downloadstring/frombase64string/invoke-expression/iex` 等；
- **远程/相对/畸形路径**：UNC 路径、相对路径、双引号未闭合等；
- **失效/损坏单列**：目标文件不存在或 `ImagePath` 为空时标为 `severity="invalid"`、`risky=false`，按约定不计入风险等级；
- **路径语法修正**：支持 `\SystemRoot\...`、`\??\C:\...`、`\\?\C:\...` 前缀；`System32\...`/`SysWOW64\...` 系统相对路径按 `%SystemRoot%` 展开，不误报为普通相对路径；
- 输出字段：`severity`（critical/high/medium/invalid/none）、`risk`、`score`、`issues`、`reasons`、`risk_reason`、`kind`（service/driver）、`start_label`、`account`、`system_account`、`user_writable`、`exists`、`target_missing` 等。

**API / CLI / UI**：

- `WebApi.service_audit(limit=200, include_clean=False)`（只读，服务端白名单）
- `dreamav service-audit [--limit N] [--all] [--json]`
- 计划/可移动盘页新增「服务与 Hosts 加固巡检」卡片：`#service-audit-refresh` 一键巡检，`#service-audit-badge` 显示风险数量，列表展示级别、服务名、类型/启动方式、镜像路径与原因；`--all` / `include_clean` 可选显示正常项。

## 2. hosts 文件只读劫持巡检（新防护项目）

**模块**：`dreamav/scan/hosts_guard.py`

只读解析 hosts 文件（默认 `%SystemRoot%\System32\drivers\etc\hosts`），不发 DNS/网络请求、不修改 hosts 或注册表：

- **敏感域名重定向**：内置系统更新/安全厂商/代码托管等敏感域（windowsupdate.com、update.microsoft.com、microsoft.com、windows.com、windowsdefender.com、msftconnecttest.com、msftncsi.com、verisign.com、digicert.com、globalsign.com、symantec.com、kaspersky.com、huorong.cn、360.cn、virustotal.com、github.com、githubusercontent.com 等）：
  - 被映射到外部 IP → `critical`；
  - 被映射到 `0.0.0.0` / `127.0.0.1` / `::` / `::1` → `medium`（提示若是有意屏蔽更新可确认）；
- **多 IP 冲突**：同一主机名映射到多个地址 → `medium`；
- **无效行**：非注释且缺少主机名、IP 无效或主机名无效的行 → `low`；
- **异常体积/条目**：超过 1 MB、截断或超过 500 条 → `medium`；外部 IP 映射超过 50 条 → `medium`；
- **隐藏/系统属性**：hosts 带隐藏或系统属性 → `low`；
- **Hosts 路径劫持**：读取 `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\DataBasePath`，被改到非默认目录 → `high`（`\SystemRoot\System32\drivers\etc` 与 `%SystemRoot%\System32\drivers\etc` 视为默认）。
- 输出 `present`、`entries_count`、`external_mappings`、`invalid_lines`、`sensitive_redirects`、`conflicts`、`issues`、`reasons`、`severity`、`score`、`file_attributes`、`registry_data_base_path`、`custom_database_path`。

**API / CLI / UI**：

- `WebApi.hosts_audit()`（只读，服务端白名单）
- `dreamav hosts-audit [--file PATH] [--data-base-path PATH] [--json]`
- 同一加固卡片内 `#hosts-audit-refresh` 按钮与 `#hosts-audit-list` 结果区，展示严重级别、路径、映射/外部映射/敏感重定向/无效行数量与原因。

## 3. 排除项系统关键目录防护（bug 修复）

**模块**：`dreamav/scan/exclusions.py`

- **修复**：此前只禁止排除 Windows 根目录及其上级，却允许把 `C:\Windows\System32`、`SysWOW64`、`WinSxS`、`Boot`、`servicing`、Windows Defender 目录及其子目录加入扫描排除项，用户误操作可能让关键系统目录被整体跳过。现在 `_forbidden()` 明确拒绝上述系统关键目录。
- **防绕过**：`add()` 在校验字面路径之外同时校验 `os.path.realpath()`，目录联接/符号链接指向系统关键目录时同样拒绝。
- **防手工篡改**：`is_excluded()` 会忽略排除 JSON 中指向磁盘根目录、Windows 系统目录/关键目录的条目，不再让被手工改坏的配置把整盘排除。

## 4. 验证记录

- 新增 `tests/test_service_hosts_070.py`（7 项）：路径解析前缀/引号/系统相对路径、服务风险分类与失效单列、`audit_services` 汇总/排序/截断/显示正常项、API 与 CLI（含 parser 解析）、hosts 敏感重定向/本机屏蔽/冲突/无效行、hosts 自定义 DataBasePath/缺失/超限、排除项关键目录/联接逃逸/篡改 JSON 防护。
- 联合回归（`test_service_hosts_070.py`、`test_exclusions.py`、`test_network_port_guard_069.py`、`test_wfp.py`、`test_netmon.py`、`test_removable_watcher.py`、`test_removable_auto.py`、`test_ops_enhancements.py`、`test_network_control.py`、`test_core_hardening_068.py`）：**99 passed in 12.22s**。
- UI 静态回归（`test_ui_clarity_049.py`、`test_ui_features_054.py`、`test_ui_features_055.py`、`test_ui_scan_plans_052.py`、`test_ui_schedule_plan_053.py`、`test_ui_ux_050.py`、`test_ui_ux_051.py`）：**34 passed in 7.09s**。
- 只读实机调用（未启动 GUI/Guard/驱动、未修改系统）：当前机器服务/驱动共 874 个，风险 11 个（用户可写目录服务 4、未加引号路径服务 6、可疑命令+相对路径 1），失效 4 个，正常 859 个；本机 hosts 文件 4.1 MB，触发“异常偏大/大量无效行”提示。
- `py_compile` 改动 Python 模块与测试通过；`node --check dreamav/gui_web/webui/app.js` 通过。
- 版本：`dreamav/__init__.py` 原始字节由 `0.69.0` 改为 `0.70.0`；`dist/` 未重新打包。

## 5. 已知边界

- 用户可写目录判断基于环境变量与前缀启发式，不等价于 NTFS ACL 实际写权限；`user_writable` 字段可在记录中显式传入用于离线测试。
- 服务路径/命令风险是配置面线索，不替代文件扫描或驱动行为拦截；本模块不自动修复服务配置。
- hosts 巡检对“本机屏蔽敏感域名”只作中危提示；发现异常大文件/大量无效行时请确认是否为第三方过滤规则或其他软件写入，再决定是否清理。
- 排除项只影响 GUI/计划扫描的文件枚举，不关闭 R3 主动防御（既有语义保持不变）。

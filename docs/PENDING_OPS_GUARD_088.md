# 待重启文件操作（PendingFileRenameOperations）只读巡检（0.90.0）

对应模块：`dreamav/scan/pending_ops_guard.py`
测试：`tests/test_pending_ops_guard_088.py`
入口：CLI `dreamav pending-ops-audit [--limit N] [--all] [--json]`、Web API `pending_ops_audit`、
UI「更多只读巡检 → 待重启文件操作」（`#po-audit-*`）。

## 覆盖内容与分级

只读读取 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations`
与 `PendingFileRenameOperations2`（存在时），把 `REG_MULTI_SZ` 按 `(源, 目标)` 成对解析：
目标为空表示「重启时删除源文件」，目标非空表示「重启时移动/覆盖到目标」。支持
`*N\??\`、`\??\`、`\\?\` 前缀、`\SystemRoot\`/`\Windows\` 相对前缀与环境变量展开。

### 1. 待删除（`pending_delete`，按父目录聚合）
- 避免安全软件快照清理/更新残留造成成百上千条记录刷屏：同一父目录下的删除合并为一条记录，
  保留条目数与示例文件名。
- 删除 `System32`/`SysWOW64` 根目录或 `System32\drivers` 下文件 → `medium`（系统核心目录被计划删除）。
- 删除系统目录其他子目录 → `low`。
- 临时/下载/公共/ProgramData/Program Files/用户目录/安全软件记录目录 → 正常（清理常见）。

### 2. 待移动/替换（`pending_rename`，逐条分析）
- 源为 UNC/远程路径或 URL → `high`；目标为远程/URL → `high`（异常）。
- 源在临时/用户可写目录，且目标位于系统核心目录（`System32`/`SysWOW64`/`System32\drivers`/`Boot`）
  → `high`（可绕过文件占用保护替换系统文件）。
- 源在临时/用户可写目录，目标为安全软件目录（Defender/火绒/360/QQ 电脑管家/金软/Kaspersky/ESET 等）
  → `high`（疑似关闭防护）。
- 源在临时/用户可写目录，目标为 Program Files/ProgramData/其他目录 → `medium`（若近期未安装/更新软件请核实）。
- 源在受信任目录（如 Windows 更新从 `WinSxS` 替换 `System32`、安装程序从 Package Cache 替换 Program Files）
  → 正常；受信任目录 → 用户可写/暂存目录 → `low`；用户可写 → 用户可写 → `low`。
- 空路径或未限定的畸形路径 → `invalid`。

### 3. 队列格式异常（`pending_malformed`）
- 条目为奇数（缺成对路径）、源为空或值类型异常 → 单列 `invalid`，不计入风险。

## 低误报说明
- 合法 Windows 更新与安装程序会使用该队列替换占用中的文件，因此受信任来源 → 受信任目标判正常，
  只有「用户可写/暂存/远程来源 → 系统核心目录或安全软件目录」等高危组合才提升为风险。
- 删除操作按目录聚合，安全软件自身清理记录不会产生大量告警。

## 实机只读结果（本机）
`dreamav pending-ops-audit --limit 5` 与 `--all --json` 退出码均为 0：
- 待重启队列共 **583 个条目**，全部为安全软件（火绒）PopupSnap 记录目录下的待重启删除项，
  按父目录聚合为 **4 条**（`record\20261229` 54 项、`record\20261228` 393 项、`record\20261221` 91 项、
  `record\20261230` 45 项）；
- 待移动/替换 0 项；风险 0、失效 0、正常 4。
- 全程未修改/清空该队列、未注册新操作、未重启系统。

## 验证
- 新增 `tests/test_pending_ops_guard_088.py` **8 passed**（路径前缀规范化与 UNC/URL/未限定识别、队列成对解析与聚合、
  畸形条目、待删除核心系统目录 medium/系统子目录 low/正常清理、待移动各风险组合、审计计数与 limit、
  真实枚举一致性、API/CLI/UI 接线）。
- 与 `svchost`、`appcompat`、`logon_autostart`、`ps_guard`、`credential_guard`、`remote_access_guard`、
  `native_messaging_guard`、`com_firewall`、`dns_route` 与 UI 静态回归联合 **99 passed**。
- `py_compile`、`node --check app.js` 通过。

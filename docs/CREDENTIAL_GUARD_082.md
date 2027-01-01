# 凭据暴露面只读巡检（0.82.0）

## 背景

本地凭据泄露面常见于三类容易被忽略的配置：Winlogon 自动登录把明文口令直接写入注册表
（`DefaultPassword`）、WDigest 被设为 `UseLogonCredential=1` 让明文口令常驻 LSASS 内存、
以及装机/封装镜像遗留的 `Unattend.xml`/`sysprep.xml`（Panther/Sysprep 目录或 `C:\`）
中保存了可读/可逆的本地账户或自动登录口令。三者都具有**低误报（默认应为关闭/不存在）
与高检出（一旦出现即高风险）**的特点，此前只有 baseline/persistence 覆盖 UAC、LSA
保护与 LSA 包，没有针对上述凭据面的检查。

## 新增模块：`dreamav/scan/credential_guard.py`

新增函数：`analyze_autologon_config()`、`analyze_wdigest_config()`、
`analyze_unattend_file()`、`analyze_credential_record()`、
`enumerate_credential_exposure()`、`audit_credential_exposure()`。

只读检查：

1. **Winlogon 自动登录**
   `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` 的 `AutoAdminLogon`、
   `DefaultPassword`、`DefaultUserName`、`DefaultDomainName`。枚举记录只携带
   `has_default_password` 布尔标记，**不保存/不输出 `DefaultPassword` 原文**；分析器兼容
   离线传入 `default_password` 但任何输出字段与原因均不回显口令内容。
2. **WDigest**
   `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential`；
   未配置/0 视为现代 Windows 默认正常，记录 `configured=False`。
3. **无人值守安装残留文件**
   只读检查 `C:\Windows\Panther\Unattend.xml`、`Panther\Unattend\Unattend.xml`、
   `Panther\unattend\Unattend.xml`、`System32\Sysprep\Unattend.xml`、
   `System32\Sysprep\sysprep.xml`、`C:\unattend.xml`（≤1 MB）。解析 XML 前拒绝任何
   `<!DOCTYPE`/`<!ENTITY`（避免 XXE/实体扩展），使用 ElementTree 本地解析；查找
   `Password/Value`、`AdministratorPassword/Value`、`UserPassword/Value`、
   `PasswordValue/Value`、`<cpassword>` 元素或任意元素 `cpassword` 属性。只记录字段路径、
   长度与数量，**不回显口令/编码值**。

### 规则

| 对象 | 场景 | 级别 | issue |
|---|---|---|---|
| 自动登录 | 未启用且无 `DefaultPassword` | none | - |
| 自动登录 | `AutoAdminLogon=1` 且无明文口令 | medium | `autologon_enabled` |
| 自动登录 | 存在非空 `DefaultPassword`（启用自动登录时同时附 `autologon_enabled`） | high | `winlogon_plaintext_password` |
| 自动登录 | `AutoAdminLogon` 取值无法识别 | invalid | `invalid_autologon_value` |
| WDigest | 未配置 / 0 / false | none | - |
| WDigest | 1 / true | high | `wdigest_plaintext_cache` |
| WDigest | 取值无法识别 | invalid | `invalid_wdigest_value` |
| 无人值守文件 | 存在 `Password/Value`/`AdministratorPassword/Value`/`cpassword` 等 | high | `unattend_credentials`（+ `unattend_cpassword_exposed`） |
| 无人值守文件 | 文件存在但无凭据字段 | low | `unattend_leftover` |
| 无人值守文件 | 缺路径/文件不存在/超 1 MB/不可读/XML 损坏/含 DOCTYPE 或 ENTITY | invalid | `missing_unattend_path` / `missing_unattend_file` / `oversized_unattend_file` / `unreadable_unattend_file` / `malformed_unattend_xml` / `unsafe_unattend_xml` |

## API / CLI / UI

- Web API：新增只读 `credential_audit(limit=200, include_clean=False)`；`server.py`
  `_ALLOWED` 白名单同步加入 `"credential_audit"`。
- CLI：新增 `dreamav credential-audit [--limit N] [--all] [--json]`。
- UI：`#hardening-more-audit` 新增「凭据暴露面」只读块
  （`#cred-audit-badge`/`#cred-audit-refresh`/`#cred-audit-summary`/`#cred-audit-list`），
  `app.js` 新增 `renderCredentialAudit`/`loadCredentialAudit` 并绑定刷新事件；
  不新增 CSS、保留全部既有控件 ID/事件，与并行会话新增的控件并存。

## 当前机器只读实测（2027-01-01）

`python -m dreamav credential-audit --all` 与 `--all --json` 退出码 0：

- 共检查 2 项：Winlogon 自动登录（`AutoAdminLogon=0`、无 `DefaultPassword`、账户 Lenovo）
  正常；WDigest `UseLogonCredential` 未配置（现代 Windows 默认不回退明文缓存）正常；
- 风险 0 项、失效 0 项、正常 2 项；本机未发现 Panther/Sysprep 无人值守残留文件。
- 全程未修改注册表/文件、未读取输出任何口令原文、未执行命令、未联网。

## 验证

- 新增 `tests/test_credential_guard_082.py` **6 passed**：自动登录禁用/启用无口令/启用+
  明文口令/禁用但残留明文口令/布尔标记/非法值/非字典异常，且断言明文口令不出现在 JSON
  序列化结果；WDigest 未配置/0/false/1/true/非法值；无人值守 XML 3 处凭据字段识别与
  口令/编码值脱敏、cpassword 属性与元素、无凭据残留 low、DOCTYPE/ENTITY 拒绝、XML 损坏、
  缺路径、文件读取、缺失、超限；审计计数/limit/skipped/真实枚举一致性（枚举记录不含
  `default_password` 字段）；API/CLI/UI 接线。
- 相关联合回归：`test_credential_guard_082.py`、`test_remote_access_guard_081.py`、
  `test_native_messaging_guard_081.py`、`test_com_firewall_078.py` 与 UI 静态回归 2 个文件
  **47 passed in 11.28s**。
- `py_compile`（新增/修改 Python 文件）与 `node --check app.js` 通过；实机只读 CLI 文本与
  `--json` 退出码 0。

## 限制

- 只检查固定候选路径的无人值守残留文件，不遍历整个磁盘（避免高误报与耗时）；若
  `Unattend.xml` 被改名/移动到其他目录不会发现。
- 不枚举无人值守 XML 中所有可能的自定义凭据字段（仅 Password/AdministratorPassword/
  UserPassword/PasswordValue 与 cpassword）；不尝试解密/解码凭据值，只判断是否存在。
- 自动登录启用（无明文口令）按 medium 提示，需结合设备用途（如展厅/测试机）确认；WDigest
  设为 1 在极少数遗留环境可能为兼容旧应用而配置，但仍建议改为 0。

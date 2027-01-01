# 远程访问面与 OpenSSH 只读巡检（0.81.0）

## 背景

远程办公/开发环境常同时开启 RDP、远程协助、WinRM 与 OpenSSH 服务。弱配置（NLA 关闭、
RDP 弱安全层、口令认证/空口令、GatewayPorts、弱 RSA 密钥或带任意命令的授权公钥）会直接
成为远程入侵入口；此前只有 baseline_guard 简单检查 RDP 启用/NLA，缺少对远程服务启动类型、
远程协助、sshd_config 与 SSH authorized_keys 的只读审计。

## 新增模块：`dreamav/scan/remote_access_guard.py`

只读检查四类对象，不修改注册表/配置/公钥、不启停服务、不执行命令、不连接远程主机、
不做 SSH 握手或网络探测：

1. **RDP 配置**（策略优先，回退控制面）：
   `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` vs
   `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server` 与
   `...\Terminal Server\WinStations\RDP-Tcp` 的 `fDenyTSConnections`、
   `UserAuthentication`、`SecurityLayer`、`MinEncryptionLevel`、`PortNumber`。
2. **远程协助**：`HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance` 的
   `fAllowToGetHelp` / `fAllowFullControl`。
3. **远程访问服务**：`WinRM`（并读取 `WSMAN\Service` 的 `AllowUnencrypted`/`AuthBasic`）、
   `RemoteRegistry`、`TlntSvr`（Telnet）的 `Start` 类型。
4. **OpenSSH**：`%ProgramData%\ssh\sshd_config` 与
   `%SystemRoot%\System32\OpenSSH\sshd_config`（≤1 MB），以及
   `%ProgramData%\ssh\administrators_authorized_keys` 和各用户
   `<用户目录>\.ssh\authorized_keys`（≤1 MB）。

新增函数：`analyze_rdp_config()`、`analyze_remote_assistance()`、
`analyze_remote_service()`、`parse_sshd_config_text()`、`analyze_sshd_config()`、
`parse_authorized_keys_text()`、`analyze_ssh_authorized_key()`、
`analyze_remote_access_record()`、`enumerate_remote_access()`、`audit_remote_access()`。

### 规则

| 对象 | 场景 | 级别 | issue |
|---|---|---|---|
| RDP | 未启用（`fDenyTSConnections=1`） | none | - |
| RDP | 启用但 NLA=1、SecurityLayer=2、MinEncryptionLevel≥2 | low | `rdp_enabled` |
| RDP | NLA 关闭（`UserAuthentication=0`） | high | `rdp_nla_disabled` |
| RDP | `SecurityLayer=0` / `=1` | high / medium | `rdp_weak_security_layer` / `rdp_negotiate_security_layer` |
| RDP | `MinEncryptionLevel` 在 1..2 之间 | medium | `rdp_weak_encryption` |
| 远程协助 | `fAllowToGetHelp=1` / `fAllowFullControl=1` | medium | `remote_assistance_enabled` / `remote_assistance_full_control` |
| WinRM | 手动启动（Start=3）/ 自动启动（Start=0/1/2） | low / medium | `remote_service_manual` / `winrm_enabled` |
| WinRM | `AllowUnencrypted=True` / `AuthBasic=True` | high / medium | `winrm_allow_unencrypted` / `winrm_basic_auth` |
| RemoteRegistry | 手动（3）/ 自动（0/1/2） | low / medium | `remote_service_manual` / `remote_registry_enabled` |
| Telnet | 未禁用（Start≠4） | high | `telnet_enabled` |
| sshd_config | `PermitRootLogin yes` | high | `sshd_permit_root_login` |
| sshd_config | 口令认证有效开启（显式非 no 或未配置的默认 yes；含 Match 块） | medium | `sshd_password_auth_enabled` |
| sshd_config | `PermitEmptyPasswords yes` | high | `sshd_empty_password_allowed` |
| sshd_config | `GatewayPorts yes` / `clientspecified` | high / medium | `sshd_gateway_ports` / `sshd_gateway_ports_clientspecified` |
| sshd_config | `StrictModes no` | medium | `sshd_strict_modes_disabled` |
| sshd_config | `AuthorizedKeysFile` 指向 UNC/暂存目录 / 含 `..` / 用户可写非 .ssh 路径 | high / medium / medium | `sshd_authorized_keys_remote` / `_staging` / `_traversal` / `_user_path` |
| sshd_config 文件 | 位于暂存目录 / 用户可写目录（非 `%ProgramData%\ssh`） / UNC | critical / high / high | `staging_sshd_config` / `user_writable_sshd_config` / `remote_sshd_config` |
| 授权公钥 | RSA < 2048 位 / ssh-dss | medium | `weak_ssh_key` / `legacy_ssh_key_type` |
| 授权公钥 | `command=` 含 PowerShell/CMD/编码/下载/HTTP/UNC | high | `suspicious_authorized_key_command` |
| 授权公钥 | 其他 `command=`（受限强制命令） / `from=` 含通配符 / `permitopen`/`environment`/`tunnel` 通配 | low | `forced_authorized_key_command` / `wildcard_authorized_key_from` / `permissive_authorized_key_option` |
| 授权公钥 | 管理员级（`administrators_authorized_keys`）有效密钥（无其他问题） | low | `admin_authorized_key` |
| 授权公钥 | 位于 UNC / 暂存目录 | high | `remote_authorized_keys` / `staging_authorized_keys` |
| 授权公钥 | 格式无法解析 / 文件不可读 / 缺少类型 | invalid | `malformed_authorized_key` / `unreadable_authorized_keys` / `missing_authorized_key_type` |

其他输入校验：RDP 配置缺失/取值无法识别、服务启动类型缺失/越界/未知服务、sshd_config
缺少路径或文件不存在/超大/不可读，均单列 invalid（失效/损坏，不计入风险）。

## API / CLI / UI

- Web API：新增只读 `remote_access_audit(limit=200, include_clean=False)`；`server.py`
  `_ALLOWED` 白名单同步加入 `"remote_access_audit"`。
- CLI：新增 `dreamav remote-access-audit [--limit N] [--all] [--json]`。
- UI：`#hardening-more-audit` 新增「远程访问与 OpenSSH」只读块
  （`#ra-audit-badge`/`#ra-audit-refresh`/`#ra-audit-summary`/`#ra-audit-list`），
  `app.js` 新增 `renderRemoteAccessAudit`/`loadRemoteAccessAudit` 并绑定刷新事件；
  不新增 CSS、保留全部既有控件 ID/事件。

## 当前机器只读实测（2027-01-01）

`python -m dreamav remote-access-audit --limit 5` 与 `--all --json` 退出码 0：

- 共 5 项（RDP 1 / 远程服务 2 / sshd_config 1 / 授权公钥 0），风险 2 项（均 medium）：
  - 远程协助：`fAllowToGetHelp=1` 且 `fAllowFullControl=1`（允许获取帮助与完全控制）；
  - OpenSSH `C:\ProgramData\ssh\sshd_config`：未显式禁用口令认证（默认
    `PasswordAuthentication yes`，文件仅配置 `AuthorizedKeysFile` 与 `Subsystem sftp`）；
- 低危 2 项：RDP 已启用但 NLA=1、SecurityLayer=2、MinEncryptionLevel=2、端口 3389（仅提示，
  不计入风险）；WinRM 服务为手动启动（Start=3）；RemoteRegistry Start=4 禁用判正常；
- 失效 0 项，未发现管理员/用户 authorized_keys 文件。
- 全程未修改注册表/配置/公钥、未启停服务、未执行命令、未连接远程主机、未进行 SSH 握手。

## 验证

- 新增 `tests/test_remote_access_guard_081.py` **9 passed**：RDP 启用/禁用/NLA/安全层/加密/
  非默认端口/畸形输入/类型异常；远程协助开关与畸变；WinRM/RemoteRegistry/Telnet 启动类型
  与 WSMan 标记/越界/未知服务；`parse_sshd_config_text`（注释/Match 块）与权限规则/
  Match 块口令认证/暂存与用户可写配置路径/文件缺失；`parse_authorized_keys_text` 与
  RSA 1024 弱密钥、RSA 2048 正常、ssh-dss、可疑/普通强制命令、通配 from、管理员级密钥、
  暂存目录公钥、畸形行、不可读文件、缺类型；审计计数/limit/skipped/真实枚举一致性；
  API/CLI/UI 接线。
- 相关联合回归：`test_remote_access_guard_081.py`、`test_native_messaging_guard_081.py`、
  `test_com_firewall_078.py`、`test_dns_route_076.py`、UI 静态回归 2 个文件
  **52 passed in 2.99s**。
- `py_compile`（新增/修改 Python 文件）与 `node --check app.js` 通过；实机只读 CLI 文本与
  `--json` 退出码 0。

## 限制

- RDP 策略解析基于注册表当前值，不调用 `qwinsta`/`netsh`/Win32 API 查询会话或监听状态；
  WinRM/RemoteRegistry/Telnet 只判断启动类型与 WSMan 两个显式安全开关，不枚举 WinRM 监听
  与信任主机（如需可结合 `port-audit`/`firewall-audit` 查看监听与入站规则）。
- OpenSSH 仅检查本地配置文件与标准路径授权公钥，不验证配置语法（sshd -t 需要执行程序），
  不枚举 Group Policy 覆盖的 AuthorizedKeysFile 自定义路径；公钥位数只对 RSA/ssh-dss 判断，
  Ed25519/ECDSA 仅检查类型与选项。
- 口令认证默认开启按 OpenSSH 默认值提示 medium；若环境已通过其他方式限制来源（如防火墙
  仅允许管理网段），需结合实际确认。

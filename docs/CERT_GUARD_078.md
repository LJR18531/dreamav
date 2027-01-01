# 受信任根证书信任库只读巡检（cert_guard，0.78.0 / 现行 0.80.0）

## 背景

恶意程序或中间人（MITM）代理常向「受信任的根证书颁发机构」存储写入自签名根证书，
从而在不触发浏览器告警的情况下伪造任意 HTTPS 站点证书（例如抓包调试代理、企业 TLS 审查
代理，或恶意根证书）。本模块只读盘点本机与当前用户两个受信任根存储，识别其中的可疑根。

## 覆盖范围与只读保证

- 通过系统自带 Windows PowerShell `Get-ChildItem Cert:\LocalMachine\Root` 与
  `Cert:\CurrentUser\Root` 只读读取证书属性（主题、颁发者、指纹、有效期、签名算法、
  密钥长度、友好名）。
- **不导入/导出/删除证书、不修改信任库、不发起网络请求、不验证证书链。**
- 仅读取属性，不私钥操作、不导出公钥/私钥。

## 判定规则

| 情形 | 严重度 | issue |
|---|---|---|
| 具 MITM/抓包代理特征（Yakit/Fiddler/Burp/PortSwigger/mitmproxy/localhost/CN 与本机计算机名相同等） | high | `root_cert_mitm` |
| 私有/测试/非 CA 用途标签（game/booster/test/debug/dreamav/机器名等）：用户态 high、本机 medium | high/medium | `root_cert_private_label` |
| 已知安全软件/企业 TLS 审查根（Kaspersky/ESET/Bitdefender/Avast/Zscaler 等） | low | `root_cert_tls_inspection` |
| 已被主流信任计划移除/不推荐的 CA（WoSign/StartCom 等） | medium | `root_cert_distrusted_ca` |
| 未知自签名根（用户态/本机均提示核实，避免把合法公共 CA 误报为高危） | medium | `root_cert_unknown_self_signed` / `root_cert_unknown` |
| SHA-1 签名 | medium | `root_cert_sha1` |
| RSA 密钥 <2048 位 | medium | `root_cert_weak_key` |
| 已过期 | low | `root_cert_expired` |
| 尚未生效 | medium | `root_cert_not_yet_valid` |
| 根存储中的非自签名证书（位置异常） | low | `root_cert_not_self_signed` |
| 未知记录类型 / 缺少主题与指纹 | invalid | `unknown_kind` / `empty_root_cert` |

知名公共 CA/软件厂商根（含完整名称片段识别，如 Go Daddy、DST Root、HARICA、WISeKey、
GlobalSign、DigiCert、Microsoft 等）判 `none`。判定顺序：安全软件审查 → MITM/机器名 →
不推荐 CA → 知名 CA → 私有标签 → 未知自签名 → 未知证书，再叠加弱密码学/有效期/位置修正。

## 接口

- 模块：`dreamav/scan/cert_guard.py`
  - `analyze_root_cert(record, now=None)` / `analyze_cert_record(record, now=None)`
  - `parse_cert_enumerator_output(text)` / `enumerate_root_certs()`
  - `audit_root_certs(records=None, limit=200, include_clean=False, now=None)`
- Web API：`cert_audit(limit=200, include_clean=False)`（`server.py` `_ALLOWED` 白名单）
- CLI：`dreamav cert-audit [--limit N] [--all] [--json]`
- UI：`#hardening-more-audit` 内「受信任根证书」只读块（`#cert-audit-*`，
  `renderCertAudit/loadCertAudit`，事件绑定 `#cert-audit-refresh`）

## 本机只读实测（2027-01-01）

- 共检查 **224** 项（本机 110 / 当前用户 114），风险 **88** 项，正常 **119** 项。
- 分级：high 10 / medium 78 / low 17；无失效项。
- high 项为明确的 MITM/私有根：`Yakit MITM Root CA`、`PortSwigger CA`、
  `CN=dreamav, O=LJR`（项目测试根）、`CN=MyDriverTest`、`CN=LAPTOP-42RL5KL9`（本机计算机名）、
  `Game Center`、`O=ETALIEN Game Booster CA`、`SandboxCatch Driver Test Sign` 等。
- medium 主要来自已知 CA 的 SHA-1 签名/弱密钥/过期/不推荐 CA 修正项，以及未知自签名根。
- 复测确认已知公共 CA（DST Root CA X3、Go Daddy、HARICA、WISeKey、GlobalSign、DigiCert、
  Microsoft 等）均判 `none`，未误报。

## 测试

- `tests/test_cert_guard_078.py`：**15 passed**（离线判定 + 枚举输出解析 + 聚合排序 +
  Windows 实机枚举）。
- 与并行新增防护/UI 静态回归联合：**63 passed**（cert/com_firewall/shellex_smb_nsp/
  driver_guard_079/injection_guard_080/ui_clarity_049/startup_browser_077）。
- `py_compile`（cert_guard.py、api.py、server.py、cli/__main__.py）与 `node --check app.js` 通过。

## 边界

- 仅覆盖 `LocalMachine\Root` 与 `CurrentUser\Root`；不含 `AuthRoot`、企业 GPO 根证书分发、
  中间证书存储。
- 「未知自签名根」按 medium 提示核实，不直接断言为恶意；企业 TLS 审查与本人安装的调试/安全
  软件根需结合环境确认。
- 不做证书链验证、不检查吊销（CRL/OCSP）、不联网。

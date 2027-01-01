"""受信任根证书信任库只读巡检（新防护项目）。

恶意程序或中间人（MITM）代理常向「受信任的根证书颁发机构」存储写入自签名根证书，
从而伪造任意 HTTPS 站点证书而不触发浏览器告警（如 Fiddler/mitmproxy/企业 TLS 审查代理，
或恶意根证书）。本模块只读枚举：
- ``Cert:\\LocalMachine\\Root``（本机受信任根，对所有用户生效）；
- ``Cert:\\CurrentUser\\Root``（当前用户受信任根，用户态写入无需管理员，更常被滥用）。

风险规则：
- 具中间人（MITM）/抓包代理特征的根（Yakit/Fiddler/Burp/PortSwigger/mitmproxy/localhost/
  CN 与本机计算机名相同等）high；
- 私有/测试/非 CA 用途标签根（game/booster/test/debug/dreamav/机器名等）：用户态 high、本机 medium；
- 已知安全软件/代理 TLS 审查根（Kaspersky/ESET/Bitdefender/Avast/Zscaler 等）low（提示确认）；
- 已被主流信任计划移除的 CA（WoSign/StartCom 等）medium；
- 其余未知自签名根 medium（用户态/本机均提示核实，避免把合法公共 CA 误报为高危）；
- SHA-1 签名或 RSA 密钥 <2048 位 medium（弱密码学）；
- 已过期根 low、尚未生效根 medium、根存储中的非自签名证书 low（位置异常）；
- 知名公共 CA/软件厂商根 none（含完整名称片段识别，如 Go Daddy/DST Root/HARICA/WISeKey）；
  缺少主题/指纹 invalid。

本模块通过系统自带 Windows PowerShell ``Get-ChildItem Cert:\\...\\Root`` 只读读取证书属性，
不导入/导出/删除证书、不修改信任库、不发起网络请求、不验证证书链。
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any

KIND_LABELS = {
    "root_cert": "受信任根证书",
}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}

# 知名公共 CA / 软件厂商根证书关键词（命中即视为正常信任根，避免把系统内置根刷屏）。
# 同时收录完整名称片段（如 "go daddy"/"dst root"/"hellenic"/"wisekey"），
# 因为证书主题常用全名而非缩写，仅匹配缩写会把合法公共 CA 误判为未知根。
KNOWN_CA_KEYWORDS = (
    "microsoft", "digicert", "globalsign", "sectigo", "comodo", "usertrust", "entrust",
    "verisign", "thawte", "geotrust", "isrg", "let's encrypt", "lets encrypt", "amazon",
    "google trust", "godaddy", "go daddy", "starfield", "buypass", "certum", "actalis",
    "ssl.com", "identrust", "digital signature trust", "dst root", "harica", "hellenic",
    "academic and research", "telia", "chunghwa", "cnnic", "cfca", "d-trust", "t-systems",
    "swisssign", "quovadis", "cybertrust", "baltimore", "equifax", "addtrust", "utn",
    "certinomis", "certigna", "certplus", "opentrust", "keynectis", "camerfirma", "fnmt",
    "firmaprofesional", "consorci", "aoc", "accv", "anf ac", "izenpe", "microsec",
    "e-szigno", "netlock", "postsignum", "první", "sertifitseerimiskeskus", "sk id",
    "e-tugra", "turktrust", "kamu sm", "e-guven", "atos", "siemens",
    "deutsche telekom", "t-telesec", "datev", "dgn", "sparkassen", "s-trust", "a-trust",
    "globaltrust", "trustcor", "trustwave", "securetrust", "xramp", "wells fargo",
    "wellssecure", "wisekey", "oiste", "visa", "american express", "discover",
    "mastercard", "carrefour", "banque de france", "certiposte", "la poste", "certeurope",
    "chamber of commerce", "hongkong post", "epki", "twca", "taica", "gca", "macao post",
    "vnpt", "bkav", "sagate", "vna", "trustgate", "posdigicert", "raffey", "digicert sdn",
    "etda", "inet", "cat telecom", "national root ca", "kisa", "crosscert",
    "dreamsecurity", "signkorea", "tradesign", "yessign", "kftc", "signgate", "coscom",
    "trustasia", "vtrus", "sheca", "unitrust", "shanghai electronic", "bcca",
    "bjca", "beijing digital", "china financial", "cpca", "nrcac", "sinorail", "crcc",
    "srca", "gfa", "itruschina", "itrus", "jit", "koal", "ahcac", "szca", "shenzhen",
    "gdca", "guangdong", "petrochina", "cnpc", "sinopec", "state grid", "sgcc", "cec",
    "china electronics", "ceca", "unionpay", "tenpay", "alipay", "alibaba", "aliyun",
    "taobao", "tencent", "wechat", "baidu", "jingdong", "netease", "sohu", "sina",
    "weibo", "xiaomi", "huawei", "hisilicon", "zte", "lenovo", "dell", "intel", "amd",
    "nvidia", "realtek", "broadcom", "qualcomm", "mediatek", "samsung", "sony",
    "panasonic", "toshiba", "fujitsu", "hitachi", "mitsubishi", "canon", "epson",
    "brother", "xerox", "ricoh", "konica", "kyocera", "oracle", "ibm", "red hat",
    "canonical", "ubuntu", "debian", "fedora", "suse", "centos", "rocky", "almalinux",
    "cloudflare", "akamai", "fastly", "azure", "office 365", "outlook",
    "hotmail", "msn", "bing", "xbox", "skype", "linkedin", "github", "gitlab",
    "atlassian", "jetbrains", "adobe", "autodesk", "intuit", "quickbooks", "turbotax",
    "sage", "xero", "myob", "zoho", "salesforce", "netsuite", "workday", "servicenow",
    "zendesk", "hubspot", "mailchimp", "sendgrid", "twilio", "stripe", "paypal",
    "square", "braintree", "adyen", "klarna", "affirm", "afterpay", "apple", "iphone",
    "mac os", "macos", "itunes", "icloud", "mozilla", "firefox", "thunderbird",
    "chromium", "chrome", "opera", "vivaldi", "brave", "tor project", "tor browser",
    "eff", "electronic frontier", "spdx", "open source", "freebsd", "openbsd", "netbsd",
    "linux foundation", "kernel", "certification authority", "certificate authority",
    "autoridad de certificacion", "autoritat de certificacio", "certificacio",
    "certificación", "certificacion", "raiz", "firma digital", "certificado",
    "certificat", "certifikat", "sertifik", "tanúsítvány", "根证书", "证书颁发",
    "认证中心", "数字证书", "ca中心", "postal", "post office", "telecom", "university",
    "research institution", "government", "ministry", "national", "state of",
    "republic", "federation", "association", "organization", "organisation",
)
# 明确的中间人（MITM）/抓包调试代理根证书关键词（命中直接 high，这是真正的威胁信号）。
# 不含通用 "inspection" 词，避免把合法 AV 的 "SSL Inspection" 根误判为 MITM。
MITM_KEYWORDS = (
    "mitm", "man-in-the-middle", "man in the middle", "fiddler", "yakit", "burp",
    "portswigger", "charles proxy", "mitmproxy", "do_not_trust", "donottrust",
    "do not trust", "intercept", "localhost", "127.0.0.1", "wireshark", "proxyman",
    "http toolkit", "httptoolkit", "owasp", "zap", "ssl proxy", "tls proxy",
)
# 私有/测试/非 CA 用途根证书标签（命中按私有根处理：用户态 high、本机 medium）。
PRIVATE_LABEL_KEYWORDS = (
    "game", "booster", "cheat", "hack", "crack", "keygen", "activator", "kms",
    "dreamav", "mydriver", "driver test", "test cert", "test root", "test ca",
    "debug", "sandbox", "sample", "example", "self-signed", "selfsigned",
    "self signed", "untrust", "inject", "hook", "patch", "bypass", "loader",
    "laptop-", "desktop-", "win-", "pc-", "computer", "localhost", "development",
    "developer", "staging", "internal", "private", "personal", "home", "lab",
)
# 安全软件 / 企业 TLS 审查根（合法但会解密 HTTPS，提示用户确认是否本人安装）。
# 仅收录具体厂商名，避免与调试 MITM 工具或通用 "inspection" 词混淆。
INSPECTION_KEYWORDS = (
    "kaspersky", "eset", "bitdefender", "avast", "mcafee", "trend micro",
    "trendmicro", "norton", "sophos", "fortinet", "fortigate", "palo alto",
    "paloalto", "blue coat", "bluecoat", "zscaler", "netskope", "forcepoint", "websense",
    "check point", "checkpoint", "watchguard", "sonicwall", "barracuda", "untangle",
    "pfsense", "opnsense", "cisco umbrella", "opendns", "web security",
    "secure web gateway", "antivirus", "anti-virus", "internet security",
    "endpoint protection", "endpoint security", "qihoo", "huorong", "kingsoft",
    "rising", "jiangmin", "dbappsecurity", "nsfocus", "venustech", "sangfor", "topsec",
    "leadsec", "hillstone", "hanbang", "anysec",
)
# 已被主流信任计划移除/不推荐的 CA。
DISTRUSTED_KEYWORDS = ("wosign", "startcom", "startssl", "symantec class", "geotrust global",
                       "thawte premium", "verisign class", "equifax secure")


def _base_row(kind: str, name: str, location: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind or "未知类型"),
        "name": name,
        "location": location,
        "target": "",
        "value": "",
        "issues": [],
        "reasons": [],
        "risk_reason": "",
        "severity": "none",
        "risk": "none",
        "score": 0,
        "invalid": False,
        "risky": False,
    }


def _finish(row: dict[str, Any]) -> dict[str, Any]:
    severity = row.get("severity") or "none"
    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and len(set(row.get("issues") or [])) > 1:
        score = min(100, score + 5)
    row["risk"] = severity
    row["score"] = score
    row["invalid"] = severity == "invalid"
    row["risky"] = severity in ("critical", "high", "medium")
    row["risk_reason"] = "；".join(row.get("reasons") or [])
    return row


def _match_keyword(text: str, keywords: tuple[str, ...]) -> str:
    low = str(text or "").lower()
    for keyword in keywords:
        if keyword in low:
            return keyword
    return ""


def _parse_time(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        return None


def analyze_root_cert(record: dict[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
    """分析一条受信任根证书记录（可离线传入 subject/issuer/store 等）。"""
    if not isinstance(record, dict):
        raise TypeError("根证书记录必须是字典")
    kind = str(record.get("kind") or "root_cert").strip()
    store = str(record.get("store") or "").strip()
    subject = str(record.get("subject") or "").strip()
    issuer = str(record.get("issuer") or "").strip()
    thumbprint = str(record.get("thumbprint") or "").strip()
    friendly = str(record.get("friendly_name") or "").strip()
    sig_alg = str(record.get("signature_algorithm") or "").strip()
    key_size = record.get("key_size")
    try:
        key_size = int(key_size) if key_size not in (None, "") else 0
    except (TypeError, ValueError):
        key_size = 0
    self_signed_raw = record.get("self_signed")
    if isinstance(self_signed_raw, bool):
        self_signed = self_signed_raw
    else:
        self_signed = bool(subject and issuer and subject == issuer)
    location = str(record.get("location") or f"Cert:\\{store}\\Root\\{thumbprint}")
    display = friendly or subject or issuer or thumbprint or "(未知证书)"
    row = _base_row(kind or "root_cert", display, location)
    row.update({"store": store, "subject": subject, "issuer": issuer, "thumbprint": thumbprint,
                "signature_algorithm": sig_alg, "key_size": key_size, "self_signed": self_signed})
    row["target"] = thumbprint
    row["value"] = f"{subject or issuer} · {sig_alg or '未知算法'}{(' · ' + str(key_size) + ' 位') if key_size else ''}"
    if kind != "root_cert":
        row["severity"] = "invalid"
        row["issues"].append("unknown_kind")
        row["reasons"].append("未知的证书巡检记录类型（失效/损坏）")
        return _finish(row)
    if not subject and not issuer and not thumbprint:
        row["severity"] = "invalid"
        row["issues"].append("empty_root_cert")
        row["reasons"].append("根证书记录缺少主题/颁发者/指纹（失效/损坏，不计入风险等级）")
        return _finish(row)
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    identity = f"{subject} {issuer} {friendly}"
    user_store = store.lower() in ("currentuser", "current user", "hkcu", "user")
    mitm_hit = _match_keyword(identity, MITM_KEYWORDS)
    inspection_hit = _match_keyword(identity, INSPECTION_KEYWORDS)
    known_hit = _match_keyword(identity, KNOWN_CA_KEYWORDS)
    distrusted_hit = _match_keyword(identity, DISTRUSTED_KEYWORDS)
    private_hit = _match_keyword(identity, PRIVATE_LABEL_KEYWORDS)
    computer_name = str(os.environ.get("COMPUTERNAME") or "").strip().lower()
    cn = ""
    for part in subject.split(","):
        part = part.strip()
        if part.lower().startswith("cn="):
            cn = part[3:].strip().lower()
            break
    machine_cn = bool(computer_name and cn and cn == computer_name)

    if inspection_hit:
        add("low", "root_cert_tls_inspection",
            f"受信任根来自安全软件/代理 TLS 审查组件（关键词：{inspection_hit}），会解密 HTTPS 流量；"
            f"请确认是本人安装的安全软件/企业代理：{display}")
    elif mitm_hit or machine_cn:
        label = mitm_hit or f"CN 与本机计算机名 {computer_name} 相同"
        add("high", "root_cert_mitm",
            f"受信任根证书具有中间人（MITM）/抓包代理特征（{label}），可伪造任意 HTTPS 站点证书而不告警，"
            f"如非本人主动安装的调试/代理工具请立即移除：{display}")
    elif distrusted_hit:
        add("medium", "root_cert_distrusted_ca",
            f"受信任根来自已被主流信任计划移除/不推荐的 CA（关键词：{distrusted_hit}），建议从信任库移除：{display}")
    elif known_hit:
        pass  # 知名公共 CA/厂商根，视为正常
    elif private_hit:
        add("high" if user_store else "medium", "root_cert_private_label",
            f"受信任根带有私有/测试/非 CA 用途标签（关键词：{private_hit}），"
            f"{'用户态写入无需管理员，常被恶意程序用于 MITM，请核实来源' if user_store else '请核实是否为可信内部根'}：{display}")
    elif self_signed:
        add("medium", "root_cert_unknown_self_signed",
            f"受信任根存储中存在未知自签名根证书（{'当前用户存储，用户态写入无需管理员' if user_store else '本机存储'}），"
            f"可能为企业 TLS 审查或恶意根证书，可伪造站点证书而不告警，请核实来源：{display}")
    else:
        add("medium", "root_cert_unknown",
            f"受信任根存储中存在未知颁发者的证书，请核实是否为可信 CA：{display}")
    if sig_alg and "sha1" in sig_alg.lower().replace("-", ""):
        add("medium", "root_cert_sha1",
            f"根证书使用 SHA-1 签名算法（{sig_alg}），已被认为不安全，建议替换为 SHA-256 或更强：{display}")
    if key_size and key_size < 2048 and "rsa" in (sig_alg.lower() or "rsa"):
        add("medium", "root_cert_weak_key",
            f"根证书 RSA 密钥长度仅 {key_size} 位（<2048），强度不足：{display}")
    elif key_size and key_size < 2048 and not sig_alg:
        add("medium", "root_cert_weak_key",
            f"根证书密钥长度仅 {key_size} 位（<2048），强度不足：{display}")
    reference = now or datetime.now(timezone.utc)
    not_after = _parse_time(record.get("not_after"))
    not_before = _parse_time(record.get("not_before"))
    if not_after and not_after < reference:
        add("low", "root_cert_expired",
            f"根证书已过期（NotAfter={not_after.date().isoformat()}），通常不再被使用，建议清理：{display}")
    if not_before and not_before > reference:
        add("medium", "root_cert_not_yet_valid",
            f"根证书尚未生效（NotBefore={not_before.date().isoformat()}），时间异常，请核实：{display}")
    if not self_signed and subject and issuer:
        add("low", "root_cert_not_self_signed",
            f"受信任根存储中的证书并非自签名（颁发者与主题不同），可能是误放入根存储的中间证书：{display}")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"知名 CA/厂商受信任根证书：{display}")
    return _finish(row)


def analyze_cert_record(record: dict[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("证书巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "root_cert":
        return analyze_root_cert(record, now=now)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的证书巡检记录类型（失效/损坏）")
    return _finish(row)


_PS_SCRIPT = r"""
try {
  [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
  $out = @()
  foreach ($store in @('LocalMachine','CurrentUser')) {
    $path = "Cert:\$store\Root"
    if (Test-Path $path) {
      Get-ChildItem $path -ErrorAction SilentlyContinue | ForEach-Object {
        $keySize = 0
        try { $keySize = [int]$_.PublicKey.Key.KeySize } catch { $keySize = 0 }
        $sig = ''
        try { $sig = [string]$_.SignatureAlgorithm.FriendlyName } catch { $sig = '' }
        $out += [pscustomobject]@{
          Store = $store
          Subject = [string]$_.Subject
          Issuer = [string]$_.Issuer
          Thumbprint = [string]$_.Thumbprint
          FriendlyName = [string]$_.FriendlyName
          NotBefore = $_.NotBefore.ToString('o')
          NotAfter = $_.NotAfter.ToString('o')
          SelfSigned = ($_.Subject -eq $_.Issuer)
          SignatureAlgorithm = $sig
          KeySize = $keySize
          SerialNumber = [string]$_.SerialNumber
        }
      }
    }
  }
  [pscustomobject]@{ ok = $true; roots = @($out) } | ConvertTo-Json -Depth 5 -Compress
} catch {
  [pscustomobject]@{ ok = $false; error = [string]$_.Exception.Message } | ConvertTo-Json -Depth 3 -Compress
}
"""


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _windows_powershell_env(exe: str) -> dict[str, str] | None:
    """为 Windows PowerShell 5.1 清理从 PowerShell 7/沙箱继承的 PSModulePath。

    PowerShell 7 的 PSModulePath（含 sandbox_runtime/pwsh/Modules）会让 5.1 的
    证书提供程序（Cert: 驱动器）加载失败，导致 Test-Path Cert:\\... 为 False、
    根证书枚举结果为空；仅对 powershell.exe 生效，pwsh 保持原环境。
    """
    if not os.path.basename(str(exe or "")).lower().startswith("powershell"):
        return None
    env = os.environ.copy()
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    modules = [
        os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "Modules"),
    ]
    program_files = os.environ.get("ProgramFiles")
    if program_files:
        extra = os.path.join(program_files, "WindowsPowerShell", "Modules")
        if os.path.isdir(extra):
            modules.append(extra)
    env["PSModulePath"] = os.pathsep.join(modules)
    return env


def _run_cert_powershell(timeout: float = 25.0) -> str:
    exe = shutil.which("powershell") or shutil.which("powershell.exe")
    if not exe:
        candidate = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows",
                                 "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        exe = candidate if os.path.isfile(candidate) else ""
    if not exe:
        exe = shutil.which("pwsh") or ""
    if not exe:
        raise RuntimeError("未找到 Windows PowerShell/pwsh，无法只读查询根证书信任库")
    encoded = base64.b64encode(_PS_SCRIPT.encode("utf-16-le")).decode("ascii")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-EncodedCommand", encoded],
            capture_output=True, timeout=timeout, creationflags=flags,
            env=_windows_powershell_env(exe))
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"调用 PowerShell 查询根证书失败：{type(exc).__name__}: {exc}") from exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace")[:300] if proc.stderr else ""
        raise RuntimeError(f"PowerShell 查询根证书失败（退出码 {proc.returncode}）：{err}")
    raw = proc.stdout
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def parse_cert_enumerator_output(text: str) -> list[dict[str, Any]]:
    """解析根证书枚举 JSON（容忍单元素数组被折叠为对象）。"""
    raw = str(text or "").strip()
    if not raw:
        raise RuntimeError("根证书查询没有返回内容")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise RuntimeError(f"根证书查询输出不是有效 JSON：{exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError("根证书查询输出格式无效")
    if data.get("ok") is False:
        raise RuntimeError(str(data.get("error") or "根证书查询返回失败"))
    records: list[dict[str, Any]] = []
    for item in _as_list(data.get("roots")):
        if not isinstance(item, dict):
            continue
        store = str(item.get("Store") or item.get("store") or "").strip()
        subject = str(item.get("Subject") or item.get("subject") or "").strip()
        issuer = str(item.get("Issuer") or item.get("issuer") or "").strip()
        thumbprint = str(item.get("Thumbprint") or item.get("thumbprint") or "").strip()
        records.append({
            "kind": "root_cert",
            "store": store,
            "subject": subject,
            "issuer": issuer,
            "thumbprint": thumbprint,
            "friendly_name": str(item.get("FriendlyName") or item.get("friendly_name") or "").strip(),
            "not_before": str(item.get("NotBefore") or item.get("not_before") or "").strip(),
            "not_after": str(item.get("NotAfter") or item.get("not_after") or "").strip(),
            "self_signed": item.get("SelfSigned") if item.get("SelfSigned") is not None else item.get("self_signed"),
            "signature_algorithm": str(item.get("SignatureAlgorithm") or item.get("signature_algorithm") or "").strip(),
            "key_size": item.get("KeySize") if item.get("KeySize") is not None else item.get("key_size"),
            "serial_number": str(item.get("SerialNumber") or item.get("serial_number") or "").strip(),
            "location": f"Cert:\\{store}\\Root\\{thumbprint}",
        })
    return records


def enumerate_root_certs() -> list[dict[str, Any]]:
    """只读枚举本机/当前用户受信任根证书；不修改信任库、不发起网络请求。"""
    if os.name != "nt":
        raise RuntimeError("仅 Windows 支持根证书信任库巡检；离线分析请传入 records")
    return parse_cert_enumerator_output(_run_cert_powershell())


def audit_root_certs(records: list[dict[str, Any]] | None = None, *,
                     limit: int = 200, include_clean: bool = False,
                     now: datetime | None = None) -> dict[str, Any]:
    """只读巡检受信任根证书信任库 MITM 线索；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持根证书信任库巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_root_certs()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    analyzed: list[dict[str, Any]] = []
    for record in records or []:
        if not isinstance(record, dict):
            continue
        try:
            analyzed.append(analyze_cert_record(record, now=now))
        except Exception:  # noqa: BLE001
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["name"].lower()))
    return {
        "ok": True,
        "items": findings[:limit],
        "total": len(analyzed),
        "findings_count": len(findings),
        "truncated": len(findings) > limit,
        "risky_count": sum(1 for row in analyzed if row["risky"]),
        "invalid_count": sum(1 for row in analyzed if row["severity"] == "invalid"),
        "clean_count": sum(1 for row in analyzed if row["severity"] == "none"),
        "by_severity": by_severity,
        "machine_count": sum(1 for row in analyzed if str(row.get("store", "")).lower() == "localmachine"),
        "user_count": sum(1 for row in analyzed if str(row.get("store", "")).lower() == "currentuser"),
        "note": "只读枚举 Cert:\\LocalMachine\\Root 与 Cert:\\CurrentUser\\Root 受信任根证书，"
                "识别未知自签名根、用户态根写入、TLS 审查代理根、弱密码学与过期/未生效证书；"
                "不导入/导出/删除证书、不修改信任库、不发起网络请求。企业 TLS 审查与本人安装的安全软件根请结合环境确认。",
    }
"""远程访问面与 OpenSSH 配置只读巡检（新防护项目）。

只读检查：
- 远程桌面配置：策略/控制面 ``fDenyTSConnections``、``UserAuthentication``（NLA）、
  ``SecurityLayer``、``MinEncryptionLevel``、监听端口，以及远程协助 ``fAllowToGetHelp``/
  ``fAllowFullControl``；
- 远程访问服务启动类型：WinRM（含 WSMan ``AllowUnencrypted``/``AuthBasic``）、
  RemoteRegistry、Telnet 服务（``TlntSvr``）；
- OpenSSH 服务端配置（``C:\\ProgramData\\ssh\\sshd_config``、
  ``C:\\Windows\\System32\\OpenSSH\\sshd_config``）：全局与 ``Match`` 块中的
  ``PermitRootLogin``/``PasswordAuthentication``/``PermitEmptyPasswords``/
  ``GatewayPorts``/``StrictModes``/``AuthorizedKeysFile``；
- SSH 授权公钥（``administrators_authorized_keys`` 与各用户 ``.ssh/authorized_keys``）：
  密钥类型/位数、``command=`` 强制命令、``from=`` 通配来源、管理员级密钥。

规则：
- RDP 未启用正常；启用仅 low 提示；关闭 NLA high；``SecurityLayer=0`` high / ``=1`` medium；
  ``MinEncryptionLevel<2`` medium；策略键优先于控制面键；
- 远程协助允许获取帮助/完全控制 medium；
- WinRM 自动启动 medium、手动启动 low、禁用正常，``AllowUnencrypted`` high、``AuthBasic`` medium；
  RemoteRegistry 自动启动 medium、手动 low；Telnet 未禁用 high；
- sshd 显式 ``PermitRootLogin yes`` high、密码认证有效开启（默认开启）medium、
  空密码 high、GatewayPorts yes high / clientspecified medium、StrictModes no medium、
  PermitTunnel yes/ethernet high / point-to-point medium、PermitUserEnvironment yes high、
  AuthorizedKeysFile 指向 UNC/暂存目录 high 或含 ``..`` medium；sshd_config 位于用户可写/
  暂存目录 high/critical；
- 授权公钥：RSA < 2048 位 medium、ssh-dss medium、强制命令含 PowerShell/下载/编码 high、
  ``from=`` 带通配符 low、管理员级有效密钥 low 提示、畸形公钥行 invalid（不计风险）。

本模块只读注册表与本地文件（清单/配置/公钥上限 1 MB），不修改任何配置、不启动/停止服务、
不执行命令、不连接远程主机、不进行 SSH 握手或网络探测。
"""
from __future__ import annotations

import base64
import os
import re
import struct
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "rdp_config": "远程桌面 (RDP) 配置",
    "remote_assistance": "远程协助配置",
    "remote_service": "远程访问服务",
    "sshd_config": "OpenSSH 服务端配置",
    "ssh_authorized_key": "SSH 授权公钥",
}
SERVICE_LABELS = {
    "WinRM": "WinRM（Windows 远程管理）",
    "RemoteRegistry": "RemoteRegistry（远程注册表）",
    "TlntSvr": "Telnet 服务端",
}
_SECURITY_LAYER_LABELS = {0: "RDP 安全层（较弱）", 1: "协商（可回退）", 2: "SSL/TLS"}
_HIGH_RISK_SSH_CMD_RE = re.compile(
    r"(?i)powershell|pwsh|cmd\.exe|cmd\s*/c|wscript|cscript|mshta|rundll32|regsvr32|"
    r"certutil|bitsadmin|-enc\b|-encodedcommand|frombase64|downloadstring|downloadfile|"
    r"invoke-expression|\biex\b|https?://|\\\\")
_SSH_KEY_TYPE_RE = re.compile(
    r"(?:^|\s)(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|"
    r"ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com|"
    r"ssh-rsa-cert-v01@openssh\.com|ssh-ed25519-cert-v01@openssh\.com|"
    r"ecdsa-sha2-nistp256-cert-v01@openssh\.com)(\s+)([A-Za-z0-9+/=]+)")
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}
MAX_CONFIG_BYTES = 1024 * 1024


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


def _to_int(value: Any, default: int | None = None) -> int | None:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value if value is not None else "").strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    return None


def _norm_path(path: str) -> str:
    try:
        return os.path.normcase(os.path.abspath(os.path.expandvars(str(path).strip().strip('"'))))
    except (OSError, ValueError):
        return ""


def _under_root(target: str, root: str) -> bool:
    if not target or not root:
        return False
    clean = root.rstrip("\\/")
    if not clean:
        return False
    return target == clean or target.startswith(clean + os.sep)


def _system_roots() -> tuple[str, str]:
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    system_drive = os.environ.get("SystemDrive") or (system_root[:2] if len(system_root) > 2 else "C:")
    program_data = os.environ.get("ProgramData") or os.path.join(system_drive + os.sep, "ProgramData")
    return system_root, program_data


def _user_writable_roots() -> list[str]:
    roots: list[str] = []
    for env in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"):
        value = os.environ.get(env)
        if value:
            item = _norm_path(value)
            if item:
                roots.append(item)
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        for sub in ("Downloads", "Desktop", "Documents", "AppData"):
            item = _norm_path(os.path.join(userprofile, sub))
            if item:
                roots.append(item)
    system_root, _program_data = _system_roots()
    system_drive = os.environ.get("SystemDrive") or "C:"
    for value in (os.path.join(system_root, "Temp"),
                  os.environ.get("PUBLIC") or os.path.join(system_drive + "\\", "Users", "Public")):
        item = _norm_path(value)
        if item:
            roots.append(item)
    return roots


def _staging_roots() -> list[str]:
    roots: list[str] = []
    for env in ("TEMP", "TMP"):
        value = os.environ.get(env)
        if value:
            item = _norm_path(value)
            if item:
                roots.append(item)
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        item = _norm_path(os.path.join(userprofile, "Downloads"))
        if item:
            roots.append(item)
    system_root, _program_data = _system_roots()
    drive = os.environ.get("SystemDrive") or "C:"
    public = os.environ.get("PUBLIC") or os.path.join(drive + os.sep, "Users", "Public")
    for value in (os.path.join(system_root, "Temp"), public):
        item = _norm_path(value)
        if item:
            roots.append(item)
    return roots


def _is_under_any(path: str, roots: list[str]) -> bool:
    if not path:
        return False
    target = _norm_path(path)
    if not target:
        return False
    return any(_under_root(target, root) for root in roots)


def _is_user_writable_path(path: str) -> bool:
    return _is_under_any(path, _user_writable_roots())


def _is_staging_path(path: str) -> bool:
    return _is_under_any(path, _staging_roots())


# ------------------------------------------------------------------ registry helpers
def _query_value(root: Any, path: str, name: str) -> Any:
    if winreg is None:
        return None
    try:
        access = winreg.KEY_READ
        if hasattr(winreg, "KEY_WOW64_64KEY"):
            access |= winreg.KEY_WOW64_64KEY
        with winreg.OpenKey(root, path, 0, access) as key:
            value, _kind = winreg.QueryValueEx(key, name)
            return value
    except OSError:
        return None


def _service_start(name: str) -> int | None:
    if winreg is None:
        return None
    root = winreg.HKEY_LOCAL_MACHINE
    value = _query_value(root, f"SYSTEM\\CurrentControlSet\\Services\\{name}", "Start")
    if value is None:
        return None
    return _to_int(value)


# ------------------------------------------------------------------ RDP / assistance
def analyze_rdp_config(record: dict[str, Any]) -> dict[str, Any]:
    """分析远程桌面配置记录（字段可直接离线传入）。"""
    if not isinstance(record, dict):
        raise TypeError("远程桌面配置记录必须是字典")
    enabled_raw = record.get("enabled")
    if enabled_raw is None:
        deny_raw = record.get("f_deny_ts_connections", record.get("fDenyTSConnections"))
        if deny_raw is None:
            return _finish_invalid("rdp_config", "远程桌面配置", record, "missing_rdp_config",
                                   "缺少 fDenyTSConnections/远程桌面启用状态（失效/损坏，不计入风险）")
        deny = _as_bool(deny_raw)
        if deny is None:
            return _finish_invalid("rdp_config", "远程桌面配置", record, "invalid_rdp_config",
                                   f"fDenyTSConnections 取值无法识别：{deny_raw!r}（失效/损坏）")
        enabled = not deny
    else:
        parsed_enabled = _as_bool(enabled_raw)
        if parsed_enabled is None:
            return _finish_invalid("rdp_config", "远程桌面配置", record, "invalid_rdp_config",
                                   f"enabled 取值无法识别：{enabled_raw!r}（失效/损坏）")
        enabled = parsed_enabled
    nla_raw = record.get("nla", record.get("user_authentication", record.get("UserAuthentication")))
    nla = _as_bool(nla_raw) if nla_raw is not None else None
    security_layer_raw = record.get("security_layer", record.get("SecurityLayer"))
    security_layer = _to_int(security_layer_raw) if security_layer_raw is not None else None
    min_enc_raw = record.get("min_encryption_level", record.get("MinEncryptionLevel"))
    min_encryption = _to_int(min_enc_raw) if min_enc_raw is not None else None
    port = _to_int(record.get("port", record.get("PortNumber")))
    location = str(record.get("location") or "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server")
    row = _base_row("rdp_config", "远程桌面 (RDP)", location)
    row.update({"enabled": enabled, "nla": nla, "security_layer": security_layer,
                "min_encryption_level": min_encryption, "port": port})
    row["value"] = "；".join(part for part in (
        f"启用={'是' if enabled else '否'}",
        f"NLA={'开启' if nla else ('关闭' if nla is False else '未知')}",
        f"SecurityLayer={security_layer if security_layer is not None else '?'}"
        + (f"（{_SECURITY_LAYER_LABELS.get(security_layer, '未知')}）" if security_layer is not None else ""),
        f"MinEncryptionLevel={min_encryption if min_encryption is not None else '?'}",
        f"端口={port if port else '?'}",
    ) if part)
    if not enabled:
        row["reasons"].append("远程桌面未启用（fDenyTSConnections=1）")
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

    add("low", "rdp_enabled",
        "远程桌面已启用（fDenyTSConnections=0）；如无需远程办公建议关闭或限制来源 IP")
    if nla is False:
        add("high", "rdp_nla_disabled",
            "远程桌面未启用网络级别身份验证（UserAuthentication=0/NLA 关闭），"
            "未认证会话可直接触达登录前组件，增加 BlueKeep 类漏洞与暴力破解风险")
    if security_layer == 0:
        add("high", "rdp_weak_security_layer",
            "远程桌面 SecurityLayer=0（RDP 安全层），认证/加密强度较弱，建议使用 SSL/TLS（SecurityLayer=2）")
    elif security_layer == 1:
        add("medium", "rdp_negotiate_security_layer",
            "远程桌面 SecurityLayer=1（协商），客户端可回退到较弱的 RDP 安全层，建议强制 SSL/TLS（2）")
    if min_encryption is not None and 0 < min_encryption < 2:
        add("medium", "rdp_weak_encryption",
            f"远程桌面 MinEncryptionLevel={min_encryption} 低于 2（客户端兼容），加密强度偏低")
    if port and port != 3389:
        reasons.append(f"RDP 使用非默认端口 {port}（安全提示：仅隐藏端口不能替代 NLA/防火墙限制）")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    return _finish(row)


def _finish_invalid(kind: str, name: str, record: dict[str, Any], issue: str, reason: str) -> dict[str, Any]:
    location = str(record.get("location") or "")
    row = _base_row(kind, name, location)
    row["severity"] = "invalid"
    row["issues"].append(issue)
    row["reasons"].append(reason)
    return _finish(row)


def analyze_remote_assistance(record: dict[str, Any]) -> dict[str, Any]:
    """分析远程协助配置记录。"""
    if not isinstance(record, dict):
        raise TypeError("远程协助配置记录必须是字典")
    allow_raw = record.get("allow_to_get_help", record.get("fAllowToGetHelp"))
    allow = _as_bool(allow_raw) if allow_raw is not None else False
    full_raw = record.get("allow_full_control", record.get("fAllowFullControl"))
    full = _as_bool(full_raw) if full_raw is not None else False
    location = str(record.get("location") or "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Remote Assistance")
    row = _base_row("remote_assistance", "远程协助", location)
    row.update({"allow_to_get_help": allow, "allow_full_control": full})
    row["value"] = f"允许获取帮助={'是' if allow else '否'}；允许完全控制={'是' if full else '否'}"
    if allow_raw is not None and _as_bool(allow_raw) is None:
        row["severity"] = "invalid"
        row["issues"].append("invalid_remote_assistance")
        row["reasons"].append(f"fAllowToGetHelp 取值无法识别：{allow_raw!r}（失效/损坏）")
        return _finish(row)
    if full_raw is not None and _as_bool(full_raw) is None:
        row["severity"] = "invalid"
        row["issues"].append("invalid_remote_assistance")
        row["reasons"].append(f"fAllowFullControl 取值无法识别：{full_raw!r}（失效/损坏）")
        return _finish(row)
    candidates: list[str] = []
    issues: list[str] = []
    if allow:
        candidates.append("medium")
        issues.append("remote_assistance_enabled")
        row["reasons"].append("远程协助允许获取帮助（fAllowToGetHelp=1），可能被用于社工/远程控制，请确认是否必需")
    if full:
        candidates.append("medium")
        issues.append("remote_assistance_full_control")
        row["reasons"].append("远程协助允许完全控制（fAllowFullControl=1），建议限制为查看或关闭")
    row["issues"] = issues
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not row["reasons"]:
        row["reasons"].append("远程协助未启用")
    return _finish(row)


# ------------------------------------------------------------------ remote services
def analyze_remote_service(record: dict[str, Any]) -> dict[str, Any]:
    """分析 WinRM / RemoteRegistry / Telnet 服务启动类型与 WSMan 安全参数。"""
    if not isinstance(record, dict):
        raise TypeError("远程访问服务记录必须是字典")
    service = str(record.get("service") or "").strip()
    start_raw = record.get("start")
    start = _to_int(start_raw) if start_raw is not None else None
    name = SERVICE_LABELS.get(service, service or "(未知服务)")
    location = str(record.get("location") or f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{service or '?'}")
    row = _base_row("remote_service", name, location)
    row.update({
        "service": service, "start": start,
        "start_label": {0: "boot", 1: "system", 2: "automatic", 3: "manual", 4: "disabled"}.get(start, "unknown"),
    })
    row["value"] = f"Start={start if start is not None else '?'}（{row['start_label']}）"
    if not service:
        row["severity"] = "invalid"
        row["issues"].append("missing_remote_service")
        row["reasons"].append("远程访问服务记录缺少服务名（失效/损坏）")
        return _finish(row)
    if start is None or not 0 <= start <= 4:
        row["severity"] = "invalid"
        row["issues"].append("invalid_service_start")
        row["reasons"].append(f"服务启动类型无效：{start_raw!r}（失效/损坏，不计入风险）")
        return _finish(row)
    if service not in SERVICE_LABELS:
        row["severity"] = "invalid"
        row["issues"].append("unknown_remote_service")
        row["reasons"].append(f"未知的远程访问服务：{service}（失效/损坏）")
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

    if service == "TlntSvr":
        if start != 4:
            add("high", "telnet_enabled",
                "Telnet 服务端未禁用（Start≠4），Telnet 明文传输账号口令且缺乏完整性保护，应禁用并改用 SSH")
        else:
            reasons.append("Telnet 服务端已禁用")
    elif service == "WinRM":
        if start == 4:
            reasons.append("WinRM 服务已禁用")
        elif start == 3:
            add("low", "remote_service_manual",
                "WinRM 服务为手动/按需启动（Start=3），可被远程管理工具按需拉起，请确认未配置监听与信任主机")
        else:
            add("medium", "winrm_enabled",
                f"WinRM 服务启动类型为 {row['start_label']}（Start={start}），提供远程 PowerShell/WSMan 管理入口，"
                "请确认监听范围、认证方式与信任主机")
        allow_unencrypted = _as_bool(record.get("allow_unencrypted"))
        if allow_unencrypted is True:
            add("high", "winrm_allow_unencrypted",
                "WSMan 服务端允许未加密流量（AllowUnencrypted=True），凭据与命令可能明文传输")
        basic_auth = _as_bool(record.get("basic_auth"))
        if basic_auth is True:
            add("medium", "winrm_basic_auth",
                "WSMan 服务端启用 Basic 认证，凭据以可逆/明文形式传输，建议改用 Kerberos/Negotiate 或证书")
    elif service == "RemoteRegistry":
        if start == 4:
            reasons.append("RemoteRegistry 服务已禁用")
        elif start == 3:
            add("low", "remote_service_manual",
                "RemoteRegistry 服务为手动/按需启动（Start=3），远程注册表访问可被按需启用，请确认是否需要")
        else:
            add("medium", "remote_registry_enabled",
                f"RemoteRegistry 服务启动类型为 {row['start_label']}（Start={start}），允许远程读取/修改注册表，"
                "建议禁用（Start=4）")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not row["reasons"]:
        row["reasons"].append("远程访问服务未启用/配置正常")
    return _finish(row)


# ------------------------------------------------------------------ sshd_config
def parse_sshd_config_text(text: str) -> dict[str, Any]:
    """只读解析 sshd_config 文本，保留全局与 Match 块的首个指令值。"""
    global_values: dict[str, list[tuple[int, str, str]]] = {}
    matches: list[dict[str, Any]] = []
    current_match: dict[str, Any] | None = None
    for line_no, raw_line in enumerate(str(text or "").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # 去掉行内注释（不在引号内时遇到 # 截断）
        quote = ""
        cut = len(line)
        for index, ch in enumerate(line):
            if ch in ('"', "'"):
                quote = "" if quote == ch else (ch if not quote else quote)
            elif ch == "#" and not quote:
                cut = index
                break
        body = line[:cut].strip()
        if not body:
            continue
        parts = body.split(None, 1)
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        if key == "match":
            current_match = {"line": line_no, "pattern": value, "values": {}}
            matches.append(current_match)
            continue
        target = current_match["values"] if current_match is not None else global_values
        target.setdefault(key, []).append((line_no, value, parts[0]))
    return {"global": global_values, "matches": matches}


def _first_ssh_value(mapping: dict[str, list[tuple[int, str, str]]], key: str) -> str | None:
    values = mapping.get(key)
    if not values:
        return None
    return values[0][1].strip().strip('"').strip("'")


def analyze_sshd_config(record: dict[str, Any]) -> dict[str, Any]:
    """分析 OpenSSH 服务端 sshd_config 配置记录。"""
    if not isinstance(record, dict):
        raise TypeError("sshd_config 记录必须是字典")
    path = str(record.get("path") or "").strip()
    location = str(record.get("location") or path or "sshd_config")
    row = _base_row("sshd_config", os.path.basename(path) or "sshd_config", location)
    row["target"] = path
    text_value: Any = record.get("text")
    if isinstance(text_value, str):
        text = text_value
    else:
        if not path:
            row["severity"] = "invalid"
            row["issues"].append("missing_sshd_config_path")
            row["reasons"].append("sshd_config 记录缺少配置文件路径或文本内容（失效/损坏）")
            return _finish(row)
        try:
            if not os.path.isfile(path):
                row["severity"] = "invalid"
                row["issues"].append("missing_sshd_config")
                row["reasons"].append(f"sshd_config 文件不存在：{path}（失效/损坏，不计入风险）")
                return _finish(row)
            if os.path.getsize(path) > MAX_CONFIG_BYTES:
                row["severity"] = "invalid"
                row["issues"].append("oversized_sshd_config")
                row["reasons"].append(f"sshd_config 文件超过 {MAX_CONFIG_BYTES // 1024} KB 上限：{path}（失效/损坏）")
                return _finish(row)
            with open(path, "r", encoding="utf-8-sig", errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            row["severity"] = "invalid"
            row["issues"].append("unreadable_sshd_config")
            row["reasons"].append(f"sshd_config 读取失败：{type(exc).__name__}: {exc}（失效/损坏）")
            return _finish(row)
    parsed = parse_sshd_config_text(text)
    directives = parsed["global"]
    matches = parsed["matches"]
    row["directive_count"] = sum(len(values) for values in directives.values()) + sum(
        len(block["values"]) for block in matches)
    row["value"] = f"{path or '(内联文本)'} · 全局指令 {len(directives)} 项 / Match 块 {len(matches)} 个"
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    if path:
        low_path = path.lower()
        if low_path.startswith(("\\\\", "//")) or "://" in low_path:
            add("high", "remote_sshd_config", f"sshd_config 位于 UNC/远程路径：{path}")
        elif _is_staging_path(path):
            add("critical", "staging_sshd_config", f"sshd_config 位于临时/公共可写目录，可被替换控制 SSH 服务：{path}")
        elif _is_user_writable_path(path) and not _under_root(
                _norm_path(path), _norm_path(os.path.join(_system_roots()[1], "ssh"))):
            add("high", "user_writable_sshd_config",
                f"sshd_config 位于用户可写目录，可能被低权限用户替换服务端配置：{path}")

    def check_scope(scope_label: str, mapping: dict[str, list[tuple[int, str, str]]],
                    apply_defaults: bool) -> None:
        suffix = f"（{scope_label}）" if scope_label else ""
        root_login = _first_ssh_value(mapping, "permitrootlogin")
        if root_login is not None and root_login.lower() == "yes":
            add("high", "sshd_permit_root_login",
                f"sshd_config 显式允许管理员/root 直接登录（PermitRootLogin yes）{suffix}，"
                "建议改为 prohibit-password 或 no 并限制登录账户")
        password_auth = _first_ssh_value(mapping, "passwordauthentication")
        if password_auth is not None:
            if password_auth.lower() != "no":
                add("medium", "sshd_password_auth_enabled",
                    f"sshd_config 启用口令认证（PasswordAuthentication {password_auth}）{suffix}，"
                    "存在暴力破解与凭据泄露风险，建议设置 PasswordAuthentication no 并改用密钥")
        elif apply_defaults:
            add("medium", "sshd_password_auth_enabled",
                "sshd_config 未禁用口令认证（OpenSSH 默认 PasswordAuthentication yes），"
                "建议显式设置 PasswordAuthentication no 并改用密钥/证书")
        empty = _first_ssh_value(mapping, "permitemptypasswords")
        if empty is not None and empty.lower() == "yes":
            add("high", "sshd_empty_password_allowed",
                f"sshd_config 允许空口令登录（PermitEmptyPasswords yes）{suffix}")
        gateway = _first_ssh_value(mapping, "gatewayports")
        if gateway is not None:
            low = gateway.lower()
            if low == "yes":
                add("high", "sshd_gateway_ports",
                    f"sshd_config 允许远程端口转发监听所有网卡（GatewayPorts yes）{suffix}，"
                    "可能把内网服务暴露给外部连接")
            elif low == "clientspecified":
                add("medium", "sshd_gateway_ports_clientspecified",
                    f"sshd_config GatewayPorts=clientspecified{suffix}，客户端可指定转发监听地址，"
                    "请确认是否需要远程端口转发")
        strict = _first_ssh_value(mapping, "strictmodes")
        if strict is not None and strict.lower() == "no":
            add("medium", "sshd_strict_modes_disabled",
                f"sshd_config 关闭 StrictModes（StrictModes no）{suffix}，弱权限的公钥/配置文件仍会被接受")
        tunnel = _first_ssh_value(mapping, "permittunnel")
        if tunnel is not None and tunnel.lower() not in ("no", ""):
            tunnel_low = tunnel.lower()
            if tunnel_low in ("yes", "ethernet"):
                add("high", "sshd_permit_tunnel",
                    f"sshd_config 允许建立 SSH 隧道（PermitTunnel {tunnel}）{suffix}，"
                    "可绕过网络边界转发流量，建议保持默认 PermitTunnel no")
            else:
                add("medium", "sshd_permit_tunnel",
                    f"sshd_config 允许点对点 SSH 隧道（PermitTunnel {tunnel}）{suffix}，"
                    "请确认是否确需 VPN 式端到端转发")
        user_env = _first_ssh_value(mapping, "permituserenvironment")
        if user_env is not None and user_env.lower() == "yes":
            add("high", "sshd_permit_user_environment",
                f"sshd_config 启用用户环境文件（PermitUserEnvironment yes）{suffix}，"
                "用户可覆盖登录环境变量，可能绕过受限命令或会话隔离")
        authorized = _first_ssh_value(mapping, "authorizedkeysfile")
        if authorized:
            for token in authorized.split():
                _program_data = _system_roots()[1]
                expanded = token.replace("__PROGRAMDATA__", _program_data).strip('"')
                if token.lower().startswith(("\\\\", "//")) or "://" in token.lower():
                    add("high", "sshd_authorized_keys_remote",
                        f"sshd_config AuthorizedKeysFile 指向 UNC/远程路径：{token}{suffix}")
                elif ".." in token:
                    add("medium", "sshd_authorized_keys_traversal",
                        f"sshd_config AuthorizedKeysFile 含目录穿越（..）：{token}{suffix}")
                elif expanded and _is_staging_path(expanded):
                    add("high", "sshd_authorized_keys_staging",
                        f"sshd_config AuthorizedKeysFile 位于临时/公共可写目录：{token}{suffix}")
                elif _DRIVE_RE.match(expanded) and _is_user_writable_path(expanded) \
                        and token.lower().replace("/", "\\").find("\\.ssh\\") < 0:
                    add("medium", "sshd_authorized_keys_user_path",
                        f"sshd_config AuthorizedKeysFile 指向用户可写目录中的非标准路径：{token}{suffix}")

    check_scope("", directives, True)
    for block in matches:
        label = f"Match {block['pattern']}".strip()
        check_scope(label, block["values"], False)
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not row["reasons"]:
        row["reasons"].append("sshd_config 未发现不安全的显式配置（口令认证已禁用或配置正常）")
    return _finish(row)


# ------------------------------------------------------------------ authorized_keys
def _ssh_blob_bits(key_type: str, b64: str) -> int | None:
    """计算 RSA 公钥模数位数；其他类型返回 None。不进行任何加密操作。"""
    if key_type != "ssh-rsa":
        return None
    try:
        raw = base64.b64decode(b64, validate=False)
        if len(raw) < 4:
            return None

        def read_string(buf: bytes, offset: int) -> tuple[bytes, int]:
            if offset + 4 > len(buf):
                raise ValueError("truncated")
            (length,) = struct.unpack(">I", buf[offset:offset + 4])
            offset += 4
            if length > len(buf) - offset:
                raise ValueError("truncated")
            return buf[offset:offset + length], offset + length

        inner, offset = read_string(raw, 0)
        if inner != b"ssh-rsa":
            return None
        _exponent, offset = read_string(raw, offset)
        modulus, offset = read_string(raw, offset)
        if not modulus:
            return None
        return int.from_bytes(modulus, "big").bit_length()
    except Exception:  # noqa: BLE001
        return None


def _split_ssh_options(text: str) -> dict[str, str]:
    options: dict[str, str] = {}
    if not text.strip():
        return options
    tokens: list[str] = []
    current = ""
    quote = ""
    for ch in text:
        if ch in ('"', "'"):
            if quote == ch:
                quote = ""
            elif not quote:
                quote = ch
            current += ch
        elif ch == "," and not quote:
            if current.strip():
                tokens.append(current.strip())
            current = ""
        else:
            current += ch
    if current.strip():
        tokens.append(current.strip())
    for token in tokens:
        if "=" in token:
            name, value = token.split("=", 1)
            options[name.strip().lower()] = value.strip().strip('"').strip("'")
        else:
            options[token.lower()] = "true"
    return options


def parse_authorized_keys_text(text: str) -> list[dict[str, Any]]:
    """解析 authorized_keys 文本为公钥条目；不验证签名、不连接远端。"""
    entries: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(str(text or "").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _SSH_KEY_TYPE_RE.search(line)
        if not match:
            entries.append({"line": line_no, "valid": False, "error": "无法识别的公钥类型/格式",
                            "raw": line[:200], "key_type": "", "bits": None, "options": {}, "comment": ""})
            continue
        key_type, blob = match.group(1), match.group(3)
        prefix = line[:match.start(1)].strip()
        options = _split_ssh_options(prefix) if prefix else {}
        trailing = line[match.end():].strip()
        bits = _ssh_blob_bits(key_type, blob)
        if key_type == "ssh-rsa" and bits is None:
            entries.append({"line": line_no, "valid": False, "error": "ssh-rsa 公钥数据无法解析",
                            "raw": line[:200], "key_type": key_type, "bits": None,
                            "options": options, "comment": trailing})
            continue
        entries.append({"line": line_no, "valid": True, "error": "", "raw": line[:200],
                        "key_type": key_type, "bits": bits, "options": options, "comment": trailing})
    return entries


def analyze_ssh_authorized_key(record: dict[str, Any]) -> dict[str, Any]:
    """分析单条 SSH 授权公钥记录（支持直接字段或 line_text）。"""
    if not isinstance(record, dict):
        raise TypeError("SSH 授权公钥记录必须是字典")
    path = str(record.get("path") or "").strip()
    scope = str(record.get("scope") or "").strip().lower()
    line_no = _to_int(record.get("line"), 0) or 0
    line_text = record.get("line_text")
    fields = dict(record)
    if isinstance(line_text, str) and line_text.strip():
        parsed_list = parse_authorized_keys_text(line_text)
        if not parsed_list:
            parsed_list = [{"line": line_no or 1, "valid": False, "error": "空公钥行"}]
        fields.update(parsed_list[0])
    key_type = str(fields.get("key_type") or "").strip()
    valid = fields.get("valid", True) if isinstance(fields.get("valid"), bool) else True
    error = str(fields.get("error") or "")
    bits = _to_int(fields.get("bits"))
    options = fields.get("options") if isinstance(fields.get("options"), dict) else {}
    comment = str(fields.get("comment") or "").strip()
    location = str(record.get("location") or "").strip()
    if not location:
        location = f"{path or 'authorized_keys'}:{line_no}" if line_no else (path or "authorized_keys")
    display = f"{os.path.basename(path) or 'authorized_keys'}#{line_no}" if line_no else (
        os.path.basename(path) or "authorized_keys")
    row = _base_row("ssh_authorized_key", display, location)
    row.update({"key_type": key_type, "bits": bits, "options": options, "comment": comment,
                "line": line_no, "scope": scope, "path": path})
    row["value"] = " ".join(part for part in (
        key_type, f"{bits} bit" if bits else "", f"command={options.get('command')}" if "command" in options else "",
        f"from={options.get('from')}" if "from" in options else "", comment[:80]) if part)
    if record.get("unreadable"):
        row["severity"] = "invalid"
        row["issues"].append("unreadable_authorized_keys")
        row["reasons"].append(f"授权公钥文件无法读取：{path}（失效/损坏，不计入风险）")
        return _finish(row)
    if not valid:
        row["severity"] = "invalid"
        row["issues"].append("malformed_authorized_key")
        row["reasons"].append(f"授权公钥行格式异常：{error or '无法解析'}（失效/损坏，不计入风险）")
        return _finish(row)
    if not key_type:
        row["severity"] = "invalid"
        row["issues"].append("missing_authorized_key_type")
        row["reasons"].append("授权公钥记录缺少密钥类型（失效/损坏，不计入风险）")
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

    if path:
        if path.lower().startswith(("\\\\", "//")):
            add("high", "remote_authorized_keys", f"授权公钥文件位于 UNC/远程路径：{path}")
        elif _is_staging_path(path):
            add("high", "staging_authorized_keys", f"授权公钥文件位于临时/公共可写目录：{path}")
    if key_type == "ssh-dss":
        add("medium", "legacy_ssh_key_type",
            "授权公钥使用已弃用的 DSA（ssh-dss）算法，建议更换为 Ed25519 或 RSA≥2048/ECDSA")
    elif key_type == "ssh-rsa" and bits is not None and bits < 2048:
        add("medium", "weak_ssh_key",
            f"授权公钥为 {bits} 位 RSA（低于 2048 位），建议更换为 Ed25519 或 RSA 3072/4096")
    command = str(options.get("command") or "")
    if command:
        if _HIGH_RISK_SSH_CMD_RE.search(command):
            add("high", "suspicious_authorized_key_command",
                f"授权公钥强制命令包含脚本宿主/编码/下载/远程内容：{command[:160]}")
        else:
            add("low", "forced_authorized_key_command",
                f"授权公钥配置了强制命令（command=\"{command[:120]}\"），仅允许执行该命令，请确认用途")
    from_value = str(options.get("from") or "")
    if from_value and "*" in from_value:
        add("low", "wildcard_authorized_key_from",
            f"授权公钥 from=\"{from_value[:100]}\" 含通配符，来源主机限制较宽")
    for option_name in ("environment", "permitopen", "tunnel"):
        if option_name in options and "*" in str(options.get(option_name)):
            add("low", "permissive_authorized_key_option",
                f"授权公钥选项 {option_name}={options.get(option_name)!r} 含通配符")
    admin_scope = scope.startswith("admin") or os.path.basename(path).lower() == "administrators_authorized_keys"
    if admin_scope and valid and not candidates:
        add("low", "admin_authorized_key",
            f"管理员级 SSH 授权公钥已配置（{path}），请确认密钥归属与用途；不需要时移除")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not row["reasons"]:
        row["reasons"].append(f"用户 SSH 授权公钥（{key_type}，正常）：{comment or '(无注释)'}")
    return _finish(row)


def analyze_remote_access_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("远程访问巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "rdp_config":
        return analyze_rdp_config(record)
    if kind == "remote_assistance":
        return analyze_remote_assistance(record)
    if kind == "remote_service":
        return analyze_remote_service(record)
    if kind == "sshd_config":
        return analyze_sshd_config(record)
    if kind == "ssh_authorized_key":
        return analyze_ssh_authorized_key(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的远程访问巡检记录类型（失效/损坏）")
    return _finish(row)


# ------------------------------------------------------------------ enumeration
def _decode_reg_text(value: Any) -> str:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-16-le", errors="replace").rstrip("\x00").strip()
        except Exception:  # noqa: BLE001
            return value.decode("utf-8", errors="replace").strip()
    return str(value if value is not None else "").strip()


def _rdp_record() -> dict[str, Any] | None:
    if winreg is None:
        return None
    root = winreg.HKEY_LOCAL_MACHINE
    policy_key = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
    control_key = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
    station_key = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
    deny = _query_value(root, policy_key, "fDenyTSConnections")
    source = "policy" if deny is not None else "control"
    if deny is None:
        deny = _query_value(root, control_key, "fDenyTSConnections")
    if deny is None:
        return None
    nla = _query_value(root, policy_key, "UserAuthentication")
    if nla is None:
        nla = _query_value(root, station_key, "UserAuthentication")
    security_layer = _query_value(root, policy_key, "SecurityLayer")
    if security_layer is None:
        security_layer = _query_value(root, station_key, "SecurityLayer")
    min_enc = _query_value(root, policy_key, "MinEncryptionLevel")
    if min_enc is None:
        min_enc = _query_value(root, station_key, "MinEncryptionLevel")
    port = _query_value(root, station_key, "PortNumber")
    return {
        "kind": "rdp_config", "fDenyTSConnections": deny, "UserAuthentication": nla,
        "SecurityLayer": security_layer, "MinEncryptionLevel": min_enc, "PortNumber": port,
        "location": f"HKLM\\{policy_key if source == 'policy' else control_key} ; HKLM\\{station_key}",
    }


def _remote_assistance_record() -> dict[str, Any] | None:
    if winreg is None:
        return None
    key_path = r"SYSTEM\CurrentControlSet\Control\Remote Assistance"
    root = winreg.HKEY_LOCAL_MACHINE
    allow = _query_value(root, key_path, "fAllowToGetHelp")
    full = _query_value(root, key_path, "fAllowFullControl")
    if allow is None and full is None:
        return None
    return {"kind": "remote_assistance", "fAllowToGetHelp": allow, "fAllowFullControl": full,
            "location": f"HKLM\\{key_path}"}


def _remote_service_records() -> list[dict[str, Any]]:
    if winreg is None:
        return []
    root = winreg.HKEY_LOCAL_MACHINE
    records: list[dict[str, Any]] = []
    for service in ("WinRM", "RemoteRegistry", "TlntSvr"):
        start = _service_start(service)
        if start is None:
            continue
        record: dict[str, Any] = {
            "kind": "remote_service", "service": service, "start": start,
            "location": f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{service}",
        }
        if service == "WinRM":
            wsman = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service"
            allow_unencrypted = _query_value(root, wsman, "AllowUnencrypted")
            basic_auth = _query_value(root, wsman, "AuthBasic")
            if allow_unencrypted is not None:
                record["allow_unencrypted"] = allow_unencrypted
            if basic_auth is not None:
                record["basic_auth"] = basic_auth
        records.append(record)
    return records


def _sshd_config_records() -> list[dict[str, Any]]:
    _system_root, program_data = _system_roots()
    candidates = [
        os.path.join(program_data, "ssh", "sshd_config"),
        os.path.join(_system_root, "System32", "OpenSSH", "sshd_config"),
    ]
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for path in candidates:
        key = _norm_path(path)
        if not key or key in seen:
            continue
        seen.add(key)
        if not os.path.isfile(path):
            continue
        records.append({"kind": "sshd_config", "path": path})
    return records


def _authorized_key_files() -> list[tuple[str, str, bool]]:
    """返回 (文件路径, scope, is_admin_file) 列表。"""
    _system_root, program_data = _system_roots()
    files: list[tuple[str, str, bool]] = []
    admin_file = os.path.join(program_data, "ssh", "administrators_authorized_keys")
    if os.path.isfile(admin_file):
        files.append((admin_file, "administrators", True))
    user_root = os.path.join(os.environ.get("SystemDrive") or "C:", os.sep, "Users")
    seen: set[str] = set()
    if os.path.isdir(user_root):
        try:
            entries = sorted(os.scandir(user_root), key=lambda item: item.name.lower())
        except OSError:
            entries = []
        for entry in entries:
            try:
                if not entry.is_dir():
                    continue
            except OSError:
                continue
            path = os.path.join(entry.path, ".ssh", "authorized_keys")
            key = _norm_path(path)
            if key in seen or not os.path.isfile(path):
                continue
            seen.add(key)
            files.append((path, "user", False))
    userprofile = os.environ.get("USERPROFILE") or ""
    if userprofile:
        path = os.path.join(userprofile, ".ssh", "authorized_keys")
        key = _norm_path(path)
        if key not in seen and os.path.isfile(path):
            seen.add(key)
            files.append((path, "user", False))
    return files


def enumerate_remote_access() -> list[dict[str, Any]]:
    """只读枚举 RDP/远程协助/远程服务/sshd_config/SSH 授权公钥；不修改系统。"""
    if os.name != "nt" or winreg is None:
        return []
    records: list[dict[str, Any]] = []
    rdp = _rdp_record()
    if rdp is not None:
        records.append(rdp)
    assistance = _remote_assistance_record()
    if assistance is not None:
        records.append(assistance)
    records.extend(_remote_service_records())
    records.extend(_sshd_config_records())
    for path, scope, _is_admin in _authorized_key_files():
        try:
            if os.path.getsize(path) > MAX_CONFIG_BYTES:
                records.append({"kind": "ssh_authorized_key", "path": path, "scope": scope,
                                "line": 0, "unreadable": True,
                                "location": f"{path}:0"})
                continue
            with open(path, "r", encoding="utf-8-sig", errors="replace") as handle:
                text = handle.read()
        except OSError:
            records.append({"kind": "ssh_authorized_key", "path": path, "scope": scope,
                            "line": 0, "unreadable": True, "location": f"{path}:0"})
            continue
        for entry in parse_authorized_keys_text(text):
            records.append({
                "kind": "ssh_authorized_key", "path": path, "scope": scope,
                "line": entry["line"], "valid": entry["valid"], "error": entry["error"],
                "key_type": entry["key_type"], "bits": entry["bits"],
                "options": entry["options"], "comment": entry["comment"],
                "location": f"{path}:{entry['line']}",
            })
    return records


def audit_remote_access(records: list[dict[str, Any]] | None = None, *,
                        limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检远程访问面与 OpenSSH 配置；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt" or winreg is None:
            return {"ok": False, "error": "仅 Windows 支持远程访问/OpenSSH 巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_remote_access()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    analyzed: list[dict[str, Any]] = []
    skipped = 0
    for record in records or []:
        if not isinstance(record, dict):
            skipped += 1
            continue
        try:
            analyzed.append(analyze_remote_access_record(record))
        except Exception:  # noqa: BLE001 - 单条异常不拖垮整体巡检
            skipped += 1
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["name"].lower(), row["location"].lower()))
    return {
        "ok": True,
        "items": findings[:limit],
        "total": len(analyzed),
        "findings_count": len(findings),
        "truncated": len(findings) > limit,
        "risky_count": sum(1 for row in analyzed if row["risky"]),
        "invalid_count": sum(1 for row in analyzed if row["severity"] == "invalid"),
        "clean_count": sum(1 for row in analyzed if row["severity"] == "none"),
        "skipped_count": skipped,
        "by_severity": by_severity,
        "rdp_count": sum(1 for row in analyzed if row["kind"] == "rdp_config"),
        "remote_service_count": sum(1 for row in analyzed if row["kind"] == "remote_service"),
        "sshd_config_count": sum(1 for row in analyzed if row["kind"] == "sshd_config"),
        "authorized_key_count": sum(1 for row in analyzed if row["kind"] == "ssh_authorized_key"),
        "note": "只读检查 RDP/远程协助配置、WinRM/RemoteRegistry/Telnet 服务启动类型、OpenSSH sshd_config"
                " 与授权公钥（弱密钥/强制命令/管理员级密钥等）；不修改注册表或配置、不启停服务、"
                "不执行命令、不连接远程主机、不做 SSH 握手或网络探测；远程办公/开发环境请结合业务确认。",
    }

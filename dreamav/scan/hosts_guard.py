"""Windows hosts 文件只读劫持巡检（新防护项目）。

只读解析 hosts 映射并检查：
- 安全厂商/系统更新等敏感域名被重定向到外部 IP（高危）或被屏蔽到本机/空地址（提示）；
- 同一主机名映射到多个地址（解析冲突/劫持线索）；
- hosts 文件隐藏/系统属性、异常大小、大量外部映射与无效行；
- ``Tcpip\\Parameters\\DataBasePath`` 被改到非默认目录（hosts 路径劫持）。
本模块不修改 hosts 文件或注册表，也不发起 DNS/网络请求。
"""
from __future__ import annotations

import ipaddress
import os
import re
import stat
from pathlib import Path
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

MAX_HOSTS_BYTES = 1024 * 1024
MAX_EXTERNAL_MAPPINGS = 50
MAX_ENTRIES = 500
SENSITIVE_DOMAINS = (
    "windowsupdate.com", "update.microsoft.com", "microsoft.com", "windows.com",
    "windowsdefender.com", "wdcp.microsoft.com", "msftconnecttest.com", "msftncsi.com",
    "verisign.com", "digicert.com", "globalsign.com", "symantec.com",
    "kaspersky.com", "huorong.cn", "360.cn", "virustotal.com", "github.com",
    "githubusercontent.com",
)
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?$")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "none": 0}


def default_hosts_path() -> Path:
    return Path(os.environ.get("SystemRoot") or r"C:\Windows") / "System32" / "drivers" / "etc" / "hosts"


DEFAULT_HOSTS = default_hosts_path()


def _is_sensitive_domain(host: str) -> bool:
    value = str(host or "").strip().lower().rstrip(".")
    return any(value == domain or value.endswith("." + domain) for domain in SENSITIVE_DOMAINS)


def parse_hosts_text(text: str) -> dict[str, Any]:
    """解析 hosts 文本为映射条目与无效行；不访问磁盘/网络。"""
    mappings: list[dict[str, Any]] = []
    invalid_lines: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(str(text or "").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        parts = body.split()
        if len(parts) < 2:
            invalid_lines.append({"line": line_no, "text": raw_line[:200], "reason": "缺少主机名"})
            continue
        ip_text = parts[0]
        try:
            ip_obj = ipaddress.ip_address(ip_text)
        except ValueError:
            invalid_lines.append({"line": line_no, "text": raw_line[:200], "reason": "IP 地址无效"})
            continue
        hosts = []
        bad_host = ""
        for host in parts[1:]:
            candidate = host.strip().rstrip(".")
            if (not candidate or len(candidate) > 253 or ".." in candidate
                    or not _HOSTNAME_RE.match(candidate)):
                bad_host = host
                break
            hosts.append(candidate)
        if bad_host or not hosts:
            invalid_lines.append({"line": line_no, "text": raw_line[:200],
                                  "reason": f"主机名无效：{bad_host or '空'}"})
            continue
        local_sink = bool(ip_obj.is_loopback or ip_obj.is_unspecified)
        for host in hosts:
            mappings.append({
                "line": line_no,
                "ip": str(ip_obj),
                "host": host,
                "local_sink": local_sink,
                "external": not local_sink,
                "sensitive": _is_sensitive_domain(host),
            })
    return {"mappings": mappings, "invalid_lines": invalid_lines}


def _read_database_path() -> str:
    if os.name != "nt" or winreg is None:
        return ""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
            0, winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0),
        ) as key:
            value, _kind = winreg.QueryValueEx(key, "DataBasePath")
            return str(value or "").strip()
    except OSError:
        return ""


def _normalize_dir(path: str) -> str:
    text = str(path or "").strip().strip('"')
    if text.lower().startswith("\\systemroot\\"):
        system_root = os.environ.get("SystemRoot") or r"C:\Windows"
        text = os.path.join(system_root, text[12:])
    text = os.path.expandvars(text)
    try:
        return os.path.normcase(os.path.abspath(text)).rstrip("\\/")
    except (OSError, ValueError):
        return os.path.normcase(text).rstrip("\\/")


def _is_custom_database_path(raw: str) -> bool:
    if not raw:
        return False
    expected = os.environ.get("SystemRoot") or r"C:\Windows"
    expected_norm = _normalize_dir(os.path.join(expected, "System32", "drivers", "etc"))
    raw_low = raw.strip().strip('"').lower().rstrip("\\/")
    if raw_low in (r"%systemroot%\system32\drivers\etc",
                   r"\systemroot\system32\drivers\etc"):
        return False
    return _normalize_dir(raw) != expected_norm


def audit_hosts(path: str | Path | None = None, *,
                data_base_path: str | None = None) -> dict[str, Any]:
    """只读巡检 hosts 文件；可用 ``path`` / ``data_base_path`` 做隔离测试。"""
    target = Path(path) if path is not None else default_hosts_path()
    registry_value = _read_database_path() if data_base_path is None else str(data_base_path)
    custom_db_path = _is_custom_database_path(registry_value)
    base: dict[str, Any] = {
        "ok": True, "present": False, "path": str(target), "size": 0,
        "entries_count": 0, "unique_hosts": 0, "external_mappings": 0,
        "invalid_lines": [], "sensitive_redirects": [], "issues": [], "reasons": [],
        "severity": "none", "risk": "none", "score": 0,
        "file_attributes": {"hidden": False, "system": False, "readonly": False},
        "registry_data_base_path": registry_value, "custom_database_path": custom_db_path,
        "truncated": False,
    }
    if not target.is_file():
        if custom_db_path:
            base.update({
                "issues": ["custom_hosts_database_path"],
                "reasons": [
                    "未发现 hosts 文件，但 hosts 目录注册表 DataBasePath 被改为非默认路径："
                    f"{registry_value}",
                ],
                "severity": "high",
                "risk": "high",
                "score": _SCORES["high"],
            })
        else:
            base["reasons"] = ["未发现 hosts 文件"]
        return base
    try:
        st = target.stat()
        with target.open("rb") as handle:
            raw = handle.read(MAX_HOSTS_BYTES + 1)
    except OSError as exc:
        return {**base, "ok": False, "error": f"{type(exc).__name__}: {exc}"}
    truncated = len(raw) > MAX_HOSTS_BYTES
    if truncated:
        raw = raw[:MAX_HOSTS_BYTES]
    text = raw.decode("utf-8-sig", errors="replace")
    parsed = parse_hosts_text(text)
    mappings = parsed["mappings"]
    invalid_lines = parsed["invalid_lines"]

    host_to_ips: dict[str, set[str]] = {}
    for entry in mappings:
        host_to_ips.setdefault(entry["host"].lower(), set()).add(entry["ip"])
    external_mappings = sum(1 for entry in mappings if entry["external"])
    sensitive_redirects = []
    issues: list[str] = []
    reasons: list[str] = []
    severity = "none"

    def raise_issue(level: str, code: str, reason: str) -> None:
        nonlocal severity
        issues.append(code)
        reasons.append(reason)
        if _SEVERITY_RANK[level] > _SEVERITY_RANK[severity]:
            severity = level

    seen_sensitive: set[tuple[str, str]] = set()
    for entry in mappings:
        if not entry["sensitive"]:
            continue
        key = (entry["host"].lower(), entry["ip"])
        if key in seen_sensitive:
            continue
        seen_sensitive.add(key)
        sensitive_redirects.append({"host": entry["host"], "ip": entry["ip"],
                                    "line": entry["line"], "local_sink": entry["local_sink"]})
        if entry["local_sink"]:
            raise_issue("medium", "sensitive_domain_blocked",
                        f"敏感域名 {entry['host']} 被 hosts 指向 {entry['ip']}（若是有意屏蔽更新请确认）")
        else:
            raise_issue("critical", "sensitive_domain_redirect",
                        f"敏感域名 {entry['host']} 被重定向到外部 IP {entry['ip']}，存在 DNS/供应链劫持风险")

    conflicts = []
    for host, ips in host_to_ips.items():
        if len(ips) > 1:
            conflicts.append({"host": host, "ips": sorted(ips)})
    if conflicts:
        preview = ", ".join(row["host"] for row in conflicts[:5])
        raise_issue("medium", "duplicate_host_conflict",
                    f"同一主机名映射到多个地址（{preview}），可能导致解析冲突或劫持")

    if invalid_lines:
        raise_issue("low", "invalid_lines",
                    f"hosts 中存在 {len(invalid_lines)} 行无效或无法解析的记录")
    if len(mappings) > MAX_ENTRIES or truncated:
        raise_issue("medium", "oversized_hosts",
                    f"hosts 条目数/体积异常（{len(mappings)} 条，截断={truncated}），可能被大量写入")
    if external_mappings > MAX_EXTERNAL_MAPPINGS:
        raise_issue("medium", "excessive_external_mappings",
                    f"hosts 存在 {external_mappings} 条外部 IP 映射，需确认是否被篡改")

    attrs = int(getattr(st, "st_file_attributes", 0) or 0)
    file_attrs = {
        "hidden": bool(attrs & getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2)),
        "system": bool(attrs & getattr(stat, "FILE_ATTRIBUTE_SYSTEM", 0x4)),
        "readonly": bool(attrs & getattr(stat, "FILE_ATTRIBUTE_READONLY", 0x1)),
    }
    if file_attrs["hidden"] or file_attrs["system"]:
        raise_issue("low", "hidden_hosts_file",
                    "hosts 文件带有隐藏/系统属性，可能被恶意软件刻意隐藏")
    if custom_db_path:
        raise_issue("high", "custom_hosts_database_path",
                    f"hosts 目录注册表 DataBasePath 被改为非默认路径：{registry_value}")

    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and len(issues) > 1:
        score = min(100, score + 5 * (len(issues) - 1))
    return {
        **base,
        "present": True,
        "size": int(st.st_size),
        "truncated": truncated,
        "entries_count": len(mappings),
        "unique_hosts": len(host_to_ips),
        "external_mappings": external_mappings,
        "invalid_lines": invalid_lines[:50],
        "invalid_count": len(invalid_lines),
        "sensitive_redirects": sensitive_redirects[:50],
        "conflicts": conflicts[:50],
        "issues": issues,
        "reasons": reasons,
        "severity": severity,
        "risk": severity,
        "score": min(100, score),
        "file_attributes": file_attrs,
        "note": "只读检查 hosts 映射与注册表 DataBasePath，不修改文件/注册表；敏感域名屏蔽建议结合业务确认。",
    }

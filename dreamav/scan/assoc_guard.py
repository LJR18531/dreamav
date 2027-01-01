"""Windows 文件关联劫持只读巡检（新防护项目）。

只读检查关键可执行/脚本类型的注册表文件关联（或分析离线记录），识别：
- 可执行文件关联（exefile/comfile/batfile/cmdfile/scrfile/piffile/htafile）的
  ``shell\\open\\command`` 不再使用系统默认的 ``"%1" %*``；
- ``.reg`` 注册表文件打开命令不再使用 ``regedit.exe "%1"``；
- ``.exe/.com/.bat/.cmd/.scr/.pif/.lnk/.reg/.hta`` 扩展名默认类被改到其他 ProgID；
- 篡改后的命令指向用户可写目录、UNC 远程路径，或包含脚本宿主/隐藏窗口/下载等可疑参数时提级为严重。
本模块只读注册表，不修改文件关联、不写入注册表、不执行命令。
"""
from __future__ import annotations

import os
import re
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

EXPECTED_EXT_CLASSES = {
    ".exe": "exefile",
    ".com": "comfile",
    ".bat": "batfile",
    ".cmd": "cmdfile",
    ".scr": "scrfile",
    ".pif": "piffile",
    ".lnk": "lnkfile",
    ".reg": "regfile",
    ".hta": "htafile",
}
PASS_THROUGH_CLASSES = (
    "exefile", "comfile", "batfile", "cmdfile", "scrfile", "piffile", "htafile",
)
REG_CLASSES = ("regfile",)
KIND_LABELS = {
    "extension_class": "文件扩展名关联",
    "assoc_command": "文件打开命令",
}
_COMMAND_EXT_RE = re.compile(
    r"(?i)(.*?\.(?:exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|msi|scr|pif|lnk|dll))(?=[\s%&|]|$)",
)
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_PASS_THROUGH_RE = re.compile(r'^\s*"%1"\s+%\*\s*$')
_SCREENSAVER_RE = re.compile(r'^\s*"%1"\s+/S\s*$', re.IGNORECASE)
_HTA_DEFAULT_RE = re.compile(
    r'^\s*"?[^"]*mshta\.exe"?\s+"%1"'
    r'(?:\s+\{[0-9A-Fa-f-]{36}\}%U\{[0-9A-Fa-f-]{36}\})?\s+%\*\s*$',
    re.IGNORECASE,
)
_REGFILE_RE = re.compile(
    r'^\s*(?:"?(?:[A-Za-z]:\\[^"]*?\\|%systemroot%\\|\\systemroot\\)?'
    r'(?:system32\\)?regedit(?:\.exe)?"?)\s+"%1"\s*$',
    re.IGNORECASE,
)
_SUSPICIOUS_TOKENS = (
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "certutil", "bitsadmin", "cmd.exe", "cmd /c", "cmd /k",
    "http://", "https://", "ftp://", "-enc", "-encodedcommand", "hidden",
    "downloadstring", "downloadfile", "frombase64string", "invoke-expression",
    "\\users\\public", "%public%", "%temp%", "%appdata%", "\\temp\\",
    "&", "|", ">", "<",
)
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}


def _is_user_writable_path(path: str) -> bool:
    if not path:
        return False
    try:
        target = os.path.normcase(os.path.abspath(os.path.expandvars(str(path))))
    except (OSError, ValueError):
        return False
    roots: list[str] = []
    for env in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"):
        value = os.environ.get(env)
        if value:
            roots.append(os.path.normcase(os.path.abspath(value)))
    for sub in ("Downloads", "Desktop", "Documents"):
        value = os.environ.get("USERPROFILE")
        if value:
            roots.append(os.path.normcase(os.path.abspath(os.path.join(value, sub))))
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    roots.append(os.path.normcase(os.path.abspath(os.path.join(system_root, "Temp"))))
    roots.append(r"c:\users\public")
    return any(target == root or target.startswith(root + os.sep) for root in roots)


def _extract_target(command: str) -> str:
    raw = str(command or "").strip()
    if not raw:
        return ""
    if raw.startswith('"'):
        end = raw.find('"', 1)
        if end > 0:
            return raw[1:end].strip()
        return raw.strip('"').strip()
    match = _COMMAND_EXT_RE.match(raw)
    if match:
        return match.group(1).strip()
    return raw.split(None, 1)[0].strip().strip('"')


def normalize_target(target: str) -> dict[str, Any]:
    original = str(target or "").strip().strip('"')
    text = original
    remote = False
    low = text.lower()
    if low.startswith("\\\\?\\unc\\"):
        remote = True
        text = "\\\\" + text[8:]
    elif text[:4].lower() in ("\\??\\", "\\\\?\\"):
        text = text[4:]
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    if text[:12].lower() == "\\systemroot\\":
        text = os.path.join(system_root, text[12:])
    text = os.path.expandvars(text)
    if text and not _DRIVE_RE.match(text) and not remote and text.lower().startswith(
            ("system32\\", "syswow64\\")):
        text = os.path.join(system_root, text)
    if text.startswith("\\\\") or text.startswith("//"):
        remote = True
    has_drive = bool(_DRIVE_RE.match(text))
    has_sep = ("\\" in text) or ("/" in text)
    unqualified = bool(text) and not has_drive and not remote and not has_sep
    return {"original": original, "target": text, "remote_path": remote,
            "unqualified": unqualified}


def _is_system_dir_path(path: str) -> bool:
    if not path or path.startswith(("\\\\", "//")):
        return False
    try:
        norm = os.path.normcase(os.path.abspath(os.path.expandvars(path)))
    except (OSError, ValueError):
        return False
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    for sub in ("System32", "SysWOW64"):
        root = os.path.normcase(os.path.abspath(os.path.join(system_root, sub)))
        if norm == root or norm.startswith(root + os.sep):
            return True
    return False


def _is_default_hta_command(command: str) -> bool:
    if not _HTA_DEFAULT_RE.match(command):
        return False
    target = normalize_target(_extract_target(command))["target"]
    return os.path.basename(target).lower() == "mshta.exe" and _is_system_dir_path(target)


def _is_default_command(progid: str, command: str) -> bool:
    low_progid = str(progid or "").strip().lower()
    if low_progid == "scrfile":
        return bool(_SCREENSAVER_RE.match(command))
    if low_progid == "htafile":
        return _is_default_hta_command(command)
    if low_progid in PASS_THROUGH_CLASSES:
        return bool(_PASS_THROUGH_RE.match(command))
    if low_progid in REG_CLASSES:
        return bool(_REGFILE_RE.match(command))
    return False


def analyze_assoc(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条文件关联记录；不访问系统。"""
    if not isinstance(record, dict):
        raise TypeError("文件关联记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    kind_label = KIND_LABELS.get(kind, kind or "未知类型")
    name = str(record.get("name") or "").strip()
    hive = str(record.get("hive") or "").strip()
    location = str(record.get("location") or "").strip()
    value = str(record.get("value") or record.get("command") or "").strip()
    issues: list[str] = []
    reasons: list[str] = []
    severity = "none"
    invalid = False
    target = ""
    user_writable = False
    remote = False
    hits: list[str] = []

    if kind == "extension_class":
        expected = EXPECTED_EXT_CLASSES.get(name.lower(), "")
        if not expected:
            invalid = True
            severity = "invalid"
            issues.append("unknown_extension")
            reasons.append(f"未知的扩展名检查类型：{name or '(空)'}")
        elif not value:
            invalid = True
            severity = "invalid"
            issues.append("empty_class")
            reasons.append(f"{name} 默认关联类为空（失效/损坏，不计入风险等级）")
        elif value.strip().lower() != expected:
            issues.append("extension_class_hijack")
            reasons.append(f"{name} 默认关联类被改为 {value}（系统默认应为 {expected}）")
            if ("\\" in value or "/" in value or any(
                    token in value.lower() for token in ("powershell", "cmd.exe", "wscript", "http"))):
                severity = "critical"
            else:
                severity = "high"
    elif kind == "assoc_command":
        progid = name
        if not value:
            invalid = True
            severity = "invalid"
            issues.append("empty_command")
            reasons.append(f"{progid or '未知类型'} 打开命令为空（失效/损坏，不计入风险等级）")
        elif not progid or not (_is_default_command(progid, value)):
            if progid.lower() == "scrfile":
                expected_desc = '"%1" /S'
            elif progid.lower() == "htafile":
                expected_desc = '系统 mshta.exe "%1" ...'
            elif progid.lower() in PASS_THROUGH_CLASSES:
                expected_desc = '"%1" %*'
            else:
                expected_desc = 'regedit.exe "%1"'
            if not progid:
                invalid = True
                severity = "invalid"
                issues.append("unknown_class")
                reasons.append("文件关联命令缺少 ProgID（失效/损坏）")
            else:
                issues.append("association_command_modified")
                reasons.append(f"{progid} 打开命令已被修改：{value}（系统默认应为 {expected_desc}）")
                target_raw = _extract_target(value)
                info = normalize_target(target_raw)
                target = info["target"]
                remote = bool(
                    info["remote_path"] or any(
                        token in value.lower() for token in ("http://", "https://", "ftp://"))
                )
                user_writable = bool(target and not remote and _is_user_writable_path(target))
                joined = f"{value} {target}".lower()
                hits = [token for token in _SUSPICIOUS_TOKENS if token in joined]
                if hits:
                    reasons.append("打开命令包含可疑参数/脚本宿主/公共临时目录："
                                   + ", ".join(hits[:4]))
                    issues.append("suspicious_command")
                if user_writable:
                    reasons.append(f"打开命令指向用户可写目录：{target}")
                if remote:
                    reasons.append("打开命令指向 UNC/远程地址")
                severity = "critical" if (user_writable or remote or hits) else "high"
    else:
        invalid = True
        severity = "invalid"
        issues.append("unknown_kind")
        reasons.append("未知的文件关联检查类型（失效/损坏）")

    return {
        "kind": kind,
        "kind_label": kind_label,
        "name": name,
        "hive": hive,
        "location": location,
        "value": value,
        "target": target,
        "user_writable": user_writable,
        "remote_path": remote,
        "suspicious_hits": hits[:10],
        "issues": issues,
        "reasons": reasons,
        "risk_reason": "；".join(reasons),
        "severity": severity,
        "risk": severity,
        "score": _SCORES.get(severity, 0),
        "invalid": invalid,
        "risky": severity in ("critical", "high", "medium"),
    }


def _access_read() -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _query_default(root: Any, path: str) -> str | None:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
            value, _kind = winreg.QueryValueEx(key, "")
            if value is None:
                return None
            return str(value)
    except OSError:
        return None


def enumerate_associations() -> list[dict[str, Any]]:
    """只读枚举关键文件关联注册表项；权限不足/键不存在时跳过，不修改系统。"""
    if os.name != "nt" or winreg is None:
        return []
    records: list[dict[str, Any]] = []
    hklm = winreg.HKEY_LOCAL_MACHINE
    hkcu = winreg.HKEY_CURRENT_USER
    hives = ((hklm, "HKLM"), (hkcu, "HKCU"))
    for hive, hive_name in hives:
        for ext, _expected in EXPECTED_EXT_CLASSES.items():
            path = f"Software\\Classes\\{ext}"
            value = _query_default(hive, path)
            if value is None:
                continue
            records.append({
                "kind": "extension_class", "name": ext, "hive": hive_name,
                "location": f"{hive_name}\\{path}", "value": value,
            })
        for progid in PASS_THROUGH_CLASSES + REG_CLASSES:
            path = f"Software\\Classes\\{progid}\\shell\\open\\command"
            value = _query_default(hive, path)
            if value is None:
                continue
            records.append({
                "kind": "assoc_command", "name": progid, "hive": hive_name,
                "location": f"{hive_name}\\{path}", "value": value,
            })
    return records


def audit_associations(records: list[dict[str, Any]] | None = None, *,
                       limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检文件关联劫持；传入 ``records`` 可离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持文件关联巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_associations()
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
            analyzed.append(analyze_assoc(record))
        except Exception:  # noqa: BLE001 - 单条记录异常不影响整体巡检
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["location"].lower(), row["name"]))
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
        "note": "只读巡检关键文件关联与打开命令，不修改注册表、不执行命令；"
                "空命令/空关联类单独标注为失效，不计入风险等级。",
    }

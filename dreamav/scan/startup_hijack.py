"""Windows 注册表启动劫持只读巡检（新防护项目）。

只读检查经典持久化/劫持位置（或分析离线记录）：
- Image File Execution Options 下的 ``Debugger`` 与 ``SilentProcessExit\\MonitorProcess``；
- ``Winlogon\\Shell``、``Winlogon\\Userinit``（与系统默认值对比，追加/替换即告警）；
- ``Winlogon\\Notify\\*\\DllName``（遗留登录通知 DLL）；
- ``AppInit_DLLs``（32/64 位视图，DLL 注入持久化）；
- ``Command Processor\\AutoRun``（cmd 启动自动执行）与 ``UserInitMprLogonScript`` 登录脚本。
本模块只读注册表，不修改/删除任何键值，不加载 DLL、不执行命令。
"""
from __future__ import annotations

import os
import re
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "ifeo_debugger": "IFEO Debugger 劫持",
    "ifeo_silent": "IFEO SilentProcessExit",
    "winlogon_shell": "Winlogon Shell",
    "winlogon_userinit": "Winlogon Userinit",
    "winlogon_notify": "Winlogon Notify",
    "appinit_dlls": "AppInit_DLLs 注入",
    "cmd_autorun": "CMD AutoRun",
    "logon_script": "登录脚本",
}
_COMMAND_EXT_RE = re.compile(
    r"(?i)(.*?\.(?:exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|msi|scr|pif|lnk|dll))(?=[\s,]|$)",
)
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_SUSPICIOUS_TOKENS = (
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "certutil", "bitsadmin", "cmd.exe", "cmd /c", "cmd /k",
    "http://", "https://", "ftp://", "-enc", "-encodedcommand",
    "hidden", "downloadstring", "downloadfile", "frombase64string",
    "invoke-expression", "iex ", "\\users\\public", "%public%", "%temp%",
    "%appdata%", "\\temp\\", ".vbs", ".hta", ".ps1", ".bat", ".cmd",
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


def _extract_target(text: str) -> str:
    raw = str(text or "").strip()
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


def _split_entries(value: str, kind: str) -> list[str]:
    text = str(value or "").strip()
    if not text:
        return []
    if kind in ("winlogon_shell", "winlogon_userinit"):
        parts = [part.strip().strip('"').strip() for part in text.split(",")]
        if kind == "winlogon_shell":
            # Shell 正常只有一条命令；若含逗号也视为追加条目。
            return [part for part in parts if part]
        return [part for part in parts if part]
    if kind == "appinit_dlls":
        if any(sep in text for sep in (",", ";")):
            parts = re.split(r"[,;]+", text)
            return [part.strip().strip('"') for part in parts if part.strip()]
        tokens = text.split()
        if len(tokens) > 1 and all(token.lower().endswith(".dll") for token in tokens):
            return tokens
        return [text.strip('"')]
    return [text]


def _expected_system_exe(name: str, subdir: str = "") -> list[str]:
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    paths = [name.lower()]
    if subdir:
        paths.append(os.path.normcase(os.path.abspath(
            os.path.join(system_root, subdir, name))).lower())
    else:
        paths.append(os.path.normcase(os.path.abspath(
            os.path.join(system_root, name))).lower())
    return paths


def _entry_info(entry: str) -> dict[str, Any]:
    target_raw = _extract_target(entry)
    info = normalize_target(target_raw)
    target = info["target"]
    joined = f"{entry} {target}".lower()
    hits = [token for token in _SUSPICIOUS_TOKENS if token in joined]
    # 避免把整段字符串中普通单词 hidden 之类的误报重复；保留命中列表供展示。
    remote = bool(info["remote_path"] or any(
        token in entry.lower() for token in ("http://", "https://", "ftp://")))
    user_writable = bool(target and not remote and _is_user_writable_path(target))
    exists: bool | None = None
    if target and not remote and not info["unqualified"]:
        try:
            exists = bool(os.path.exists(target))
        except OSError:
            exists = False
    return {"entry": entry, "target": target, "remote_path": remote,
            "user_writable": user_writable, "suspicious_hits": hits, "exists": exists}


def analyze_hijack(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条启动劫持记录；不访问系统（存在性可由 ``exists`` 覆盖）。"""
    if not isinstance(record, dict):
        raise TypeError("启动劫持记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    kind_label = KIND_LABELS.get(kind, kind or "未知类型")
    location = str(record.get("location") or "").strip()
    name = str(record.get("name") or "").strip()
    value = str(record.get("value") or "").strip()
    issues: list[str] = []
    reasons: list[str] = []
    entries = _split_entries(value, kind)
    infos = [_entry_info(entry) for entry in entries]
    user_writable = any(info["user_writable"] for info in infos)
    remote = any(info["remote_path"] for info in infos)
    hits: list[str] = []
    for info in infos:
        for token in info["suspicious_hits"]:
            if token not in hits:
                hits.append(token)
    if isinstance(record.get("exists"), bool):
        exists: bool | None = bool(record.get("exists"))
    elif infos:
        exists = next((info["exists"] for info in infos if info["exists"] is not None), None)
    else:
        exists = None
    target = infos[0]["target"] if infos else ""

    severity = "none"
    invalid = False
    if kind not in KIND_LABELS:
        invalid = True
        issues.append("unknown_kind")
        reasons.append("未知的启动劫持检查类型（失效/损坏）")
        severity = "invalid"
    elif not value:
        invalid = True
        issues.append("missing_value")
        reasons.append("注册表值为空（失效/损坏，不计入风险等级）")
        severity = "invalid"
    elif kind == "winlogon_shell":
        expected = _expected_system_exe("explorer.exe")
        actual = infos[0]["target"].lower() if infos else ""
        if len(infos) == 1 and actual in expected:
            pass
        else:
            issues.append("winlogon_shell_modified")
            reasons.append(f"Winlogon Shell 被修改为非默认值：{value}")
            severity = "critical" if (user_writable or remote or hits) else "high"
    elif kind == "winlogon_userinit":
        expected = _expected_system_exe("userinit.exe", "System32")
        first = infos[0]["target"].lower() if infos else ""
        extras = infos[1:]
        if first not in expected or extras:
            issues.append("winlogon_userinit_modified")
            if first not in expected:
                reasons.append(f"Winlogon Userinit 主程序被替换：{value}")
            if extras:
                reasons.append("Winlogon Userinit 追加了额外命令：" + "；".join(
                    info["entry"] for info in extras))
            if user_writable or remote or hits:
                severity = "critical"
            else:
                severity = "high"
    elif kind in ("ifeo_debugger", "ifeo_silent"):
        code = "ifeo_debugger_set" if kind == "ifeo_debugger" else "ifeo_silent_monitor_set"
        issues.append(code)
        reasons.append(f"{kind_label} 已配置：{value}")
        severity = "critical" if (user_writable or remote or hits) else "high"
    elif kind == "winlogon_notify":
        issues.append("winlogon_notify_dll")
        reasons.append(f"Winlogon Notify 注册了通知 DLL：{name or '-'} → {value}")
        severity = "critical" if (user_writable or remote or hits) else "high"
    elif kind == "appinit_dlls":
        issues.append("appinit_dlls_set")
        reasons.append(f"AppInit_DLLs 非空，将向多个用户态进程注入 DLL：{value}")
        severity = "critical" if (user_writable or remote or hits) else "high"
    elif kind == "cmd_autorun":
        issues.append("cmd_autorun_set")
        reasons.append(f"Command Processor AutoRun 已配置：{value}")
        severity = "high" if (user_writable or remote or hits) else "medium"
    elif kind == "logon_script":
        issues.append("logon_script_set")
        reasons.append(f"UserInitMprLogonScript 登录脚本已配置：{value}")
        severity = "critical" if (user_writable or remote or hits) else "high"

    if hits and not invalid:
        joined_hits = ", ".join(hits[:4])
        if not any("可疑" in reason for reason in reasons):
            reasons.append(f"启动项包含可疑命令/脚本宿主/临时或公共目录：{joined_hits}")
        if "suspicious_command" not in issues:
            issues.append("suspicious_command")
    return {
        "kind": kind,
        "kind_label": kind_label,
        "location": location,
        "name": name,
        "value": value,
        "target": target,
        "user_writable": user_writable,
        "remote_path": remote,
        "suspicious_hits": hits[:10],
        "exists": exists,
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


def _query_value(root: Any, path: str, name: str) -> str | None:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
            value, _kind = winreg.QueryValueEx(key, name)
            if value is None:
                return None
            return str(value)
    except OSError:
        return None


def _enum_subkeys(root: Any, path: str) -> list[str]:
    if winreg is None:
        return []
    names: list[str] = []
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
            index = 0
            while True:
                try:
                    names.append(winreg.EnumKey(key, index))
                except OSError:
                    break
                index += 1
    except OSError:
        return []
    return names


def enumerate_hijacks() -> list[dict[str, Any]]:
    """只读枚举经典启动劫持注册表位置；权限不足/键不存在时跳过，不修改系统。"""
    if os.name != "nt" or winreg is None:
        return []
    records: list[dict[str, Any]] = []
    hklm = winreg.HKEY_LOCAL_MACHINE
    hkcu = winreg.HKEY_CURRENT_USER

    winlogon = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    for name in ("Shell", "Userinit"):
        value = _query_value(hklm, winlogon, name)
        if value is not None:
            records.append({
                "kind": "winlogon_shell" if name == "Shell" else "winlogon_userinit",
                "location": f"HKLM\\{winlogon}\\{name}",
                "name": name,
                "value": value,
            })

    notify_path = winlogon + r"\Notify"
    for sub in _enum_subkeys(hklm, notify_path):
        dll = _query_value(hklm, f"{notify_path}\\{sub}", "DllName")
        if dll and dll.strip():
            records.append({
                "kind": "winlogon_notify",
                "location": f"HKLM\\{notify_path}\\{sub}\\DllName",
                "name": sub,
                "value": dll,
            })

    for win_path in (
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
    ):
        value = _query_value(hklm, win_path, "AppInit_DLLs")
        if value and value.strip():
            records.append({
                "kind": "appinit_dlls",
                "location": f"HKLM\\{win_path}\\AppInit_DLLs",
                "name": "AppInit_DLLs",
                "value": value,
            })

    ifeo_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    for sub in _enum_subkeys(hklm, ifeo_path):
        debugger = _query_value(hklm, f"{ifeo_path}\\{sub}", "Debugger")
        if debugger and debugger.strip():
            records.append({
                "kind": "ifeo_debugger",
                "location": f"HKLM\\{ifeo_path}\\{sub}\\Debugger",
                "name": sub,
                "value": debugger,
            })
        monitor = _query_value(hklm, f"{ifeo_path}\\{sub}\\SilentProcessExit", "MonitorProcess")
        if monitor and monitor.strip():
            records.append({
                "kind": "ifeo_silent",
                "location": f"HKLM\\{ifeo_path}\\{sub}\\SilentProcessExit\\MonitorProcess",
                "name": sub,
                "value": monitor,
            })

    for hive, hive_name, prefix in (
        (hkcu, "HKCU", r"Software\Microsoft\Command Processor"),
        (hklm, "HKLM", r"SOFTWARE\Microsoft\Command Processor"),
    ):
        value = _query_value(hive, prefix, "AutoRun")
        if value and value.strip():
            records.append({
                "kind": "cmd_autorun",
                "location": f"{hive_name}\\{prefix}\\AutoRun",
                "name": "AutoRun",
                "value": value,
            })

    logon_script = _query_value(hkcu, r"Environment", "UserInitMprLogonScript")
    if logon_script and logon_script.strip():
        records.append({
            "kind": "logon_script",
            "location": r"HKCU\Environment\UserInitMprLogonScript",
            "name": "UserInitMprLogonScript",
            "value": logon_script,
        })
    return records


def audit_hijacks(records: list[dict[str, Any]] | None = None, *,
                  limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检经典注册表启动劫持；传入 ``records`` 可离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持启动劫持巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_hijacks()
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
            analyzed.append(analyze_hijack(record))
        except Exception:  # noqa: BLE001 - 单条损坏记录不影响整体巡检
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["location"].lower(), row["kind"]))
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
        "note": "只读检查 Winlogon/IFEO/AppInit_DLLs/CMD AutoRun/登录脚本等经典启动劫持位置，"
                "不修改注册表、不加载 DLL、不执行命令。",
    }

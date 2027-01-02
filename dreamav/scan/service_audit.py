"""Windows 服务/驱动配置只读巡检（新防护项目）。

只读枚举 ``HKLM\\SYSTEM\\CurrentControlSet\\Services`` 或分析给定记录，重点检查：
- 服务 ImagePath 含空格但未加引号（经典 Windows 未加引号服务路径劫持风险）；
- 服务可执行文件/驱动位于用户可写目录；
- 命令行含脚本解释器、下载器、隐藏窗口或编码参数；
- 远程 UNC 路径、相对路径、畸形引号；
- 目标文件不存在/ImagePath 为空的失效服务：按“失效/损坏”单列，不计入风险等级。
本模块不修改服务、驱动或注册表，也不启动/停止任何服务。
"""
from __future__ import annotations

import os
import re
from typing import Any

from .. import rust_core

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

SYSTEM_ACCOUNTS = {
    "", "localsystem", "localservice", "networkservice", "system",
    "nt authority\\system", "nt authority\\local service",
    "nt authority\\network service",
}
START_LABELS = {
    0: "boot", 1: "system", 2: "automatic", 3: "manual", 4: "disabled",
}
_DRIVER_TYPES = {1, 2, 11, 12}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 1, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}
_SUSPICIOUS_COMMAND_TOKENS = (
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "certutil", "bitsadmin", "cmd.exe", "cmd /c", "cmd /k", "http://", "https://",
)
_SUSPICIOUS_ARGUMENT_TOKENS = (
    "-enc", "-encodedcommand", "-w hidden", "-windowstyle hidden",
    "downloadstring", "frombase64string", "invoke-expression", "iex ",
)
_UNQUOTED_EXE_RE = re.compile(
    r"^(.*?\.(?:exe|sys|dll|com|bat|cmd|scr|ps1|vbs|js))(?:\s+(.*))?$", re.IGNORECASE,
)
_DRIVE_OR_UNC_RE = re.compile(r"^(?:[A-Za-z]:|\\\\)")


def _int_value(value: Any, default: int | None = None) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _is_system_account(account: str) -> bool:
    return str(account or "").strip().lower() in SYSTEM_ACCOUNTS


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


def parse_image_path(raw: str) -> dict[str, Any]:
    """解析服务/驱动的 ImagePath，不访问系统、不启动进程。"""
    text = str(raw or "").strip()
    result: dict[str, Any] = {
        "raw": text, "target": "", "expanded": "", "arguments": "",
        "quoted": False, "unquoted": False, "spaced": False,
        "unquoted_space_risk": False, "remote_path": False, "relative": False,
        "system_relative": False, "malformed": "",
    }
    if not text:
        result["malformed"] = "ImagePath 为空"
        return result
    if text.startswith('"'):
        result["quoted"] = True
        end = text.find('"', 1)
        if end < 0:
            target = text[1:].strip()
            arguments = ""
            result["malformed"] = "双引号未闭合"
        else:
            target = text[1:end].strip()
            arguments = text[end + 1:].strip()
            if not target:
                result["malformed"] = "双引号内路径为空"
            elif '"' in arguments:
                result["malformed"] = "路径后存在多余双引号"
    else:
        result["unquoted"] = True
        match = _UNQUOTED_EXE_RE.match(text)
        if match:
            target = match.group(1).strip()
            arguments = (match.group(2) or "").strip()
        else:
            parts = text.split(None, 1)
            target = parts[0].strip()
            arguments = parts[1].strip() if len(parts) > 1 else ""
    spaced = any(ch.isspace() for ch in target)
    result.update({
        "target": target,
        "arguments": arguments,
        "spaced": spaced,
        "unquoted_space_risk": bool(result["unquoted"] and spaced
                                    and _DRIVE_OR_UNC_RE.match(target or "")),
    })
    expanded = target
    if expanded[:4].lower() in ("\\??\\", "\\\\?\\"):
        expanded = expanded[4:]
    if expanded[:12].lower() == "\\systemroot\\":
        system_root = os.environ.get("SystemRoot") or r"C:\Windows"
        expanded = os.path.join(system_root, expanded[12:])
    if expanded:
        expanded = os.path.expandvars(expanded)
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    system_relative = bool(
        expanded and not re.match(r"^[A-Za-z]:", expanded)
        and not expanded.startswith(("\\\\", "/"))
        and expanded.lower().startswith(("system32\\", "syswow64\\"))
    )
    if system_relative:
        expanded = os.path.join(system_root, expanded)
    remote = bool(
        not system_relative and (
            (target.startswith("\\\\") and not target.startswith("\\\\?\\"))
            or (expanded.startswith("\\\\") and not expanded.startswith("\\\\?\\"))
        )
    )
    has_drive = bool(re.match(r"^[A-Za-z]:[\\/]", expanded))
    relative = bool(expanded) and not system_relative and not (
        has_drive or remote or expanded.startswith("/"))
    result.update({"expanded": expanded, "remote_path": remote, "relative": relative,
                   "system_relative": system_relative})
    return result


def analyze_service(record: dict[str, Any]) -> dict[str, Any]:
    """分析单条服务/驱动记录；``exists`` 可由记录显式提供以便离线测试。"""
    if not isinstance(record, dict):
        raise TypeError("服务记录必须是字典")
    name = str(record.get("name") or record.get("service_name") or "").strip()
    display_name = str(record.get("display_name") or record.get("DisplayName") or name).strip()
    raw = str(record.get("image_path") or record.get("ImagePath") or "").strip()
    account = str(record.get("account") or record.get("ObjectName") or "").strip()
    requested_type = _int_value(record.get("service_type", record.get("Type", 16)), 16) or 16
    start_type = _int_value(record.get("start_type", record.get("Start", 2)), 2)
    if start_type is None or start_type not in START_LABELS:
        start_type = 2
    kind = "driver" if requested_type in _DRIVER_TYPES else "service"
    system_account = _is_system_account(account)
    parsed = parse_image_path(raw)
    issues: list[str] = []
    reasons: list[str] = []

    if parsed["malformed"]:
        issues.append("malformed_path")
        reasons.append(f"ImagePath 格式异常：{parsed['malformed']}")
    if parsed["unquoted_space_risk"]:
        issues.append("unquoted_service_path")
        reasons.append("服务路径包含空格但未用双引号包裹，可能被中间路径同名程序劫持")
    if parsed["remote_path"]:
        issues.append("remote_path")
        reasons.append("服务指向 UNC/网络路径，存在远程加载与劫持风险")
    if parsed["relative"]:
        issues.append("relative_path")
        reasons.append("服务使用相对路径，启动目录不确定，建议改为完整绝对路径")

    command_text = raw.lower()
    command_hits = [token for token in _SUSPICIOUS_COMMAND_TOKENS if token in command_text]
    argument_hits = [token for token in _SUSPICIOUS_ARGUMENT_TOKENS if token in command_text]
    if command_hits or argument_hits:
        issues.append("suspicious_command")
        reasons.append("命令行包含脚本解释器/下载器/隐藏窗口或编码参数："
                       + ", ".join((command_hits + argument_hits)[:4]))

    display_target = parsed["expanded"] or parsed["target"]
    user_writable_override = record.get("user_writable")
    if isinstance(user_writable_override, bool):
        user_writable = user_writable_override
    else:
        user_writable = bool(display_target and not parsed["remote_path"]
                             and _is_user_writable_path(display_target))
    if user_writable:
        issues.append("user_writable_path")
        reasons.append("服务可执行文件/驱动位于用户可写目录，存在被替换劫持风险")

    exists_override = record.get("exists")
    if isinstance(exists_override, bool):
        exists = exists_override
    elif display_target and not parsed["remote_path"]:
        try:
            exists = bool(os.path.isfile(display_target))
        except OSError:
            exists = False
    else:
        exists = False
    missing = (not raw) or (not parsed["remote_path"] and not exists)
    if not raw:
        reasons.append("ImagePath 为空（服务失效/损坏）")
    elif missing:
        reasons.append("目标文件不存在（服务失效/损坏，不计入风险等级）")

    if "suspicious_command" in issues:
        severity = "critical" if system_account and start_type in (0, 1, 2) else "high"
    elif "user_writable_path" in issues:
        severity = "critical" if system_account else "high"
    elif "unquoted_service_path" in issues or "remote_path" in issues:
        severity = "high"
    elif "malformed_path" in issues or "relative_path" in issues:
        severity = "medium"
    elif missing:
        severity = "invalid"
    else:
        severity = "none"
    disabled_downgraded = False
    if start_type == 4 and severity in ("critical", "high"):
        # 已禁用服务不会随系统启动；保留风险线索但降低告警等级，减少噪声。
        severity = "medium" if severity == "critical" else "low"
        disabled_downgraded = True
        reasons.append("服务启动类型为已禁用（disabled），不会自动启动，已降低告警等级")
    score = min(100, _SCORES.get(severity, 0) + (
        5 if severity in ("critical", "high", "medium") and start_type in (0, 1, 2) else 0))
    return {
        "name": name,
        "display_name": display_name or name,
        "image_path": raw,
        "target": display_target,
        "arguments": parsed["arguments"],
        "quoted": parsed["quoted"],
        "unquoted": parsed["unquoted"],
        "start_type": start_type,
        "start_label": START_LABELS.get(start_type, "unknown") if start_type is not None else "unknown",
        "start_disabled": bool(start_type == 4),
        "disabled_downgraded": bool(disabled_downgraded),
        "service_type": requested_type,
        "kind": kind,
        "account": account or "LocalSystem",
        "system_account": system_account,
        "exists": bool(exists),
        "target_missing": bool(missing),
        "invalid": bool(missing),
        "user_writable": bool(user_writable),
        "issues": issues,
        "reasons": reasons,
        "risk_reason": "；".join(reasons),
        "severity": severity,
        "risk": severity,
        "score": score,
        "risky": severity in ("critical", "high", "medium"),
    }


def _reg_read(subkey: Any, name: str) -> Any:
    try:
        value, _kind = winreg.QueryValueEx(subkey, name)
        return value
    except OSError:
        return None


def enumerate_services() -> list[dict[str, Any]]:
    """只读枚举 Windows 服务/驱动注册表项；失败项跳过，不修改系统。"""
    if os.name != "nt" or winreg is None:
        return []
    records: list[dict[str, Any]] = []
    try:
        access = winreg.KEY_READ
        if hasattr(winreg, "KEY_WOW64_64KEY"):
            access |= winreg.KEY_WOW64_64KEY
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Services", 0, access) as root:
            index = 0
            while True:
                try:
                    name = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                try:
                    with winreg.OpenKey(root, name, 0, access) as sub:
                        image_path = _reg_read(sub, "ImagePath")
                        if not image_path:
                            continue
                        records.append({
                            "name": name,
                            "display_name": str(_reg_read(sub, "DisplayName") or name),
                            "image_path": str(image_path),
                            "start_type": _reg_read(sub, "Start"),
                            "service_type": _reg_read(sub, "Type"),
                            "account": str(_reg_read(sub, "ObjectName") or ""),
                        })
                except OSError:
                    continue
    except OSError:
        return []
    return records


def audit_services(records: list[dict[str, Any]] | None = None, *,
                   limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检服务/驱动配置；传入 ``records`` 可离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持服务/驱动配置巡检",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_services()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    try:
        snapshots: list[dict[str, Any]] = []
        for record in records or []:
            if not isinstance(record, dict):
                continue
            try:
                name = str(record.get("name") or record.get("service_name") or "").strip()
                display_name = str(record.get("display_name") or record.get("DisplayName") or name).strip()
                raw = str(record.get("image_path") or record.get("ImagePath") or "").strip()
                account = str(record.get("account") or record.get("ObjectName") or "").strip()
                requested_type = _int_value(record.get("service_type", record.get("Type", 16)), 16) or 16
                start_type = _int_value(record.get("start_type", record.get("Start", 2)), 2)
                if start_type is None or start_type not in START_LABELS:
                    start_type = 2
                parsed = parse_image_path(raw)
                display_target = parsed["expanded"] or parsed["target"]
                user_writable_override = record.get("user_writable")
                if isinstance(user_writable_override, bool):
                    user_writable = user_writable_override
                else:
                    user_writable = bool(display_target and not parsed["remote_path"]
                                         and _is_user_writable_path(display_target))
                exists_override = record.get("exists")
                if isinstance(exists_override, bool):
                    exists = exists_override
                elif display_target and not parsed["remote_path"]:
                    try:
                        exists = bool(os.path.isfile(display_target))
                    except OSError:
                        exists = False
                else:
                    exists = False
                snapshots.append({
                    "name": name, "display_name": display_name, "raw": raw, "account": account,
                    "requested_type": requested_type, "start_type": start_type,
                    "parsed": parsed, "user_writable": user_writable, "exists": exists,
                })
            except Exception:  # noqa: BLE001 - 单条记录异常不影响整体巡检
                continue
        rust_result = rust_core.tool_analyze("service_audit", {
            "records": snapshots, "limit": limit, "include_clean": include_clean,
        })
        if isinstance(rust_result, dict):
            return rust_result
    except Exception:  # noqa: BLE001 - 快照/原生引擎异常时回退 Python 同语义实现
        rust_result = None
    analyzed: list[dict[str, Any]] = []
    for record in records or []:
        if not isinstance(record, dict):
            continue
        try:
            analyzed.append(analyze_service(record))
        except Exception:  # noqa: BLE001 - 单条记录异常不影响整体巡检
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["name"].lower()))
    risky_count = sum(1 for row in analyzed if row["risky"])
    invalid_count = sum(1 for row in analyzed if row["severity"] == "invalid")
    clean_count = sum(1 for row in analyzed if row["severity"] == "none")
    return {
        "ok": True,
        "items": findings[:limit],
        "total": len(analyzed),
        "findings_count": len(findings),
        "truncated": len(findings) > limit,
        "risky_count": risky_count,
        "invalid_count": invalid_count,
        "clean_count": clean_count,
        "by_severity": by_severity,
        "note": "只读巡检服务/驱动配置，不修改注册表、不启停服务；目标不存在/ImagePath 为空的失效项单独标注，不计入风险等级。",
    }

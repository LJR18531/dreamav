"""Windows 计划任务只读巡检（新防护项目）。

只读解析 ``%SystemRoot%\\System32\\Tasks`` 下的任务定义 XML（或分析离线记录），检查：
- 动作指向用户可写目录（临时/下载/桌面/公共等），系统账户/最高权限任务直接判严重；
- PowerShell/脚本宿主/证书工具/命令行解释器等可疑命令与隐藏窗口、编码参数、下载执行特征；
- UNC 远程路径、相对路径、无路径限定的裸命令；
- 任务被标记隐藏（Hidden）或未启用；
- 无动作/空命令/目标文件不存在/XML 损坏等失效项：按“失效/损坏”单列，不计入风险等级。
本模块不注册、不运行、不删除计划任务，不调用 schtasks，不修改系统。
"""
from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

MAX_TASK_FILES = 2000
MAX_TASK_XML_BYTES = 2 * 1024 * 1024

SYSTEM_PRINCIPALS = {
    "system", "localsystem", "nt authority\\system", "s-1-5-18",
    "localservice", "nt authority\\localservice", "s-1-5-19",
    "networkservice", "nt authority\\networkservice", "s-1-5-20",
}
_SCRIPT_HOST_TOKENS = (
    "powershell", "pwsh", "wscript", "cscript", "mshta",
    "certutil", "bitsadmin",
)
_SUSPICIOUS_ARG_TOKENS = (
    "-enc", "-encodedcommand", "-w hidden", "-windowstyle hidden",
    "downloadstring", "downloadfile", "frombase64string", "invoke-expression",
    "iex ", "-urlcache", "http://", "https://", "ftp://",
    "\\users\\public", "%public%", "%temp%", "%appdata%", "\\temp\\",
    "schtasks", "reg add", "reg delete", "sc create", "sc config", "net user",
    "vssadmin", "bcdedit", "wmic ", "curl ", "bitsadmin", "certutil",
)
_COMMAND_EXT_RE = re.compile(
    r"(?i)(.*?\.(?:exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|msi|scr|pif|lnk))(?=\s|$)",
)
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1,
                  "invalid": 0, "unreadable": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0,
           "unreadable": 0, "none": 0}
_TRIGGER_NAMES = {
    "LogonTrigger", "BootTrigger", "TimeTrigger", "CalendarTrigger",
    "RegistrationTrigger", "EventTrigger", "SessionStateChangeTrigger",
    "IdleTrigger", "MaintenanceTrigger",
}


def _local(tag: Any) -> str:
    return str(tag or "").rsplit("}", 1)[-1]


def _first(parent: Any, name: str) -> Any:
    if parent is None:
        return None
    for child in list(parent):
        if _local(child.tag) == name:
            return child
    return None


def _direct_text(parent: Any, name: str, default: str = "") -> str:
    elem = _first(parent, name)
    if elem is None:
        return default
    return str(elem.text or "").strip()


def _parse_bool(value: Any, default: bool = False) -> bool:
    text = str(value or "").strip().lower()
    if text in ("true", "1", "yes"):
        return True
    if text in ("false", "0", "no"):
        return False
    return default


def _decode_task_bytes(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    if len(raw) >= 4 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00":
        return raw.decode("utf-16-le", errors="replace")
    if len(raw) >= 4 and raw[0:1] == b"\x00" and raw[2:3] == b"\x00":
        return raw.decode("utf-16-be", errors="replace")
    return raw.decode("utf-8", errors="replace")


def parse_task_xml(raw: bytes | str, name: str = "") -> dict[str, Any]:
    """把任务 XML 解析为结构化记录；解析失败返回 ``parse_error``，不访问系统。"""
    result: dict[str, Any] = {
        "name": str(name or ""), "path": "", "user_id": "", "logon_type": "",
        "run_level": "LeastPrivilege", "hidden": False, "enabled": True,
        "triggers": [], "actions": [], "parse_error": "", "read_error": "",
    }
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    payload = bytes(raw or b"")
    if not payload:
        result["parse_error"] = "任务定义文件为空"
        return result
    if len(payload) > MAX_TASK_XML_BYTES:
        result["parse_error"] = f"任务定义文件超过 {MAX_TASK_XML_BYTES} 字节上限"
        return result
    text = _decode_task_bytes(payload)
    text = re.sub(r"^\ufeff?\s*<\?xml[^>]*\?>", "", text, count=1)
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
        result["parse_error"] = "任务定义包含 DTD/实体声明，已拒绝解析"
        return result
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        result["parse_error"] = f"XML 解析失败：{exc}"
        return result
    if _local(root.tag) != "Task":
        result["parse_error"] = "根元素不是 Task"
        return result

    principals = _first(root, "Principals")
    principal = _first(principals, "Principal")
    if principal is not None:
        result["user_id"] = _direct_text(principal, "UserId")
        result["logon_type"] = _direct_text(principal, "LogonType")
        result["run_level"] = _direct_text(principal, "RunLevel") or "LeastPrivilege"

    settings = _first(root, "Settings")
    if settings is not None:
        result["hidden"] = _parse_bool(_direct_text(settings, "Hidden"), False)
        result["enabled"] = _parse_bool(_direct_text(settings, "Enabled"), True)

    triggers_elem = _first(root, "Triggers")
    if triggers_elem is not None:
        for child in list(triggers_elem):
            tag = _local(child.tag)
            if tag not in _TRIGGER_NAMES:
                continue
            if _parse_bool(_direct_text(child, "Enabled"), True):
                result["triggers"].append(tag)

    actions_elem = _first(root, "Actions")
    if actions_elem is not None:
        for child in list(actions_elem):
            tag = _local(child.tag)
            if tag == "Exec":
                result["actions"].append({
                    "type": "exec",
                    "command": _direct_text(child, "Command"),
                    "arguments": _direct_text(child, "Arguments"),
                    "working_directory": _direct_text(child, "WorkingDirectory"),
                })
            elif tag == "ComHandler":
                result["actions"].append({
                    "type": "com", "class_id": _direct_text(child, "ClassId"),
                })
    return result


def parse_task_command(command: str) -> tuple[str, str]:
    """从 Exec 命令字段中拆出可执行文件与内联参数（不访问磁盘）。"""
    text = str(command or "").strip()
    if not text:
        return "", ""
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 0:
            return text[1:end].strip(), text[end + 1:].strip()
        return text.strip('"').strip(), ""
    match = _COMMAND_EXT_RE.match(text)
    if match:
        return match.group(1).strip(), text[match.end():].strip()
    parts = text.split(None, 1)
    return parts[0].strip(), (parts[1].strip() if len(parts) > 1 else "")


def normalize_target(target: str) -> dict[str, Any]:
    """规范任务目标路径，识别 UNC 远程路径、相对路径与裸命令。"""
    original = str(target or "").strip().strip('"')
    text = original
    remote = False
    low = text.lower()
    if low.startswith("\\\\?\\unc\\"):
        remote = True
        text = "\\\\" + text[8:]
    elif text[:4].lower() in ("\\??\\", "\\\\?\\"):
        text = text[4:]
    if text[:12].lower() == "\\systemroot\\":
        system_root = os.environ.get("SystemRoot") or r"C:\Windows"
        text = os.path.join(system_root, text[12:])
    if text:
        text = os.path.expandvars(text)
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    if text and not _DRIVE_RE.match(text) and not remote and text.lower().startswith(
            ("system32\\", "syswow64\\")):
        text = os.path.join(system_root, text)
    if text.startswith("\\\\") or text.startswith("//"):
        remote = True
    has_drive = bool(_DRIVE_RE.match(text))
    has_sep = ("\\" in text) or ("/" in text)
    unqualified = bool(text) and not has_drive and not remote and not has_sep
    relative = bool(text) and not has_drive and not remote and not unqualified and not text.startswith("/")
    return {
        "original": original, "target": text, "remote_path": remote,
        "relative_path": relative, "unqualified": unqualified,
    }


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


def _is_system_principal(user_id: str) -> bool:
    value = str(user_id or "").strip().lower()
    if value.startswith("s-1-5-80-956008885-"):
        return True
    return value in SYSTEM_PRINCIPALS


def analyze_task(record: dict[str, Any]) -> dict[str, Any]:
    """分析单条计划任务记录；``exists`` 可由记录/动作显式提供以便离线测试。"""
    if not isinstance(record, dict):
        raise TypeError("计划任务记录必须是字典")
    name = str(record.get("name") or "").strip()
    path = str(record.get("path") or "").strip()
    user_id = str(record.get("user_id") or "").strip()
    logon_type = str(record.get("logon_type") or "").strip()
    run_level = str(record.get("run_level") or "LeastPrivilege").strip()
    highest = run_level.lower() == "highestavailable"
    hidden = bool(record.get("hidden"))
    enabled = bool(record.get("enabled", True))
    triggers = [str(item) for item in (record.get("triggers") or []) if item]
    actions = record.get("actions") if isinstance(record.get("actions"), list) else []
    parse_error = str(record.get("parse_error") or "").strip()
    read_error = str(record.get("read_error") or "").strip()
    system_account = _is_system_principal(user_id)

    issues: list[str] = []
    reasons: list[str] = []
    if read_error:
        issues.append("unreadable")
        reasons.append(f"无权限读取任务定义（未检查，不计入风险/失效）：{read_error}")
        return {
            "name": name, "path": path, "user_id": user_id or "unknown",
            "logon_type": logon_type, "run_level": run_level,
            "system_account": system_account, "highest": highest,
            "hidden": False, "enabled": True, "triggers": [], "actions": [],
            "command": "", "arguments": "", "working_directory": "", "target": "",
            "remote_path": False, "relative_path": False, "unqualified": False,
            "user_writable": False, "exists": None, "target_missing": False,
            "invalid": False, "issues": issues, "reasons": reasons,
            "risk_reason": "；".join(reasons), "severity": "unreadable",
            "risk": "unreadable", "score": 0, "risky": False,
            "unreadable": True,
        }
    if parse_error:
        issues.append("parse_error")
        reasons.append(f"任务定义损坏：{parse_error}")

    exec_actions = [a for a in actions if isinstance(a, dict) and a.get("type", "exec") == "exec"]
    com_actions = [a for a in actions if isinstance(a, dict) and a.get("type") == "com"]
    primary_command = ""
    primary_arguments = ""
    primary_dir = ""
    primary_target = ""
    primary_expanded = ""
    exists: bool | None = None
    missing = False
    remote = False
    relative = False
    unqualified = False
    user_writable = False
    user_writable_dir = False
    script_hits: list[str] = []
    arg_hits: list[str] = []
    explicit_exists = record.get("exists")
    valid_action_count = 0
    if not parse_error and not actions:
        issues.append("invalid_action")
        reasons.append("任务未定义任何动作（失效/损坏，不计入风险等级）")

    for action in actions:
        if not isinstance(action, dict):
            continue
        if action.get("type") == "com":
            if not str(action.get("class_id") or "").strip():
                issues.append("invalid_action")
                reasons.append("ComHandler 动作缺少 ClassId（失效/损坏）")
            continue
        command = str(action.get("command") or "").strip()
        arguments = str(action.get("arguments") or "").strip()
        working_dir = str(action.get("working_directory") or "").strip()
        target_raw, inline_args = parse_task_command(command)
        if inline_args:
            arguments = (inline_args + " " + arguments).strip()
        if not primary_command:
            primary_command = command
            primary_arguments = arguments
            primary_dir = working_dir
        if not target_raw:
            issues.append("invalid_action")
            reasons.append("Exec 动作命令为空（失效/损坏）")
            continue
        valid_action_count += 1
        info = normalize_target(target_raw)
        if not primary_target:
            primary_target = info["target"]
            primary_expanded = info["target"]
        action_remote = info["remote_path"]
        action_relative = info["relative_path"]
        action_unqualified = info["unqualified"]
        remote = remote or action_remote
        relative = relative or action_relative
        unqualified = unqualified or action_unqualified
        if action_remote:
            if "remote_path" not in issues:
                issues.append("remote_path")
                reasons.append(f"计划任务动作指向 UNC/远程路径：{info['target']}")
        elif action_relative:
            if "relative_path" not in issues:
                issues.append("relative_path")
                reasons.append(f"计划任务动作使用相对路径，启动目录不确定：{info['target']}")
        elif action_unqualified:
            if "unqualified_command" not in issues:
                issues.append("unqualified_command")
                reasons.append(f"计划任务动作使用未限定路径的命令，依赖 PATH 解析：{info['target']}")

        if action_remote or action_unqualified or action_relative:
            action_exists: bool | None = None
        elif isinstance(action.get("exists"), bool):
            action_exists = bool(action.get("exists"))
        elif isinstance(explicit_exists, bool):
            action_exists = bool(explicit_exists)
        else:
            try:
                action_exists = bool(os.path.isfile(info["target"]))
            except OSError:
                action_exists = False
        if action_exists is False and not action_remote and not action_unqualified:
            missing = True
            if "target_missing" not in issues:
                issues.append("target_missing")
                reasons.append(f"计划任务动作目标不存在（失效/损坏，不计入风险等级）：{info['target']}")
        if exists is None and action_exists is not None:
            exists = action_exists

        if info["target"] and not action_remote and _is_user_writable_path(info["target"]):
            user_writable = True
            if "user_writable_path" not in issues:
                issues.append("user_writable_path")
                reasons.append(f"计划任务动作位于用户可写目录：{info['target']}")

        if working_dir:
            dir_info = normalize_target(working_dir)
            if (dir_info["target"] and not dir_info["remote_path"]
                    and _is_user_writable_path(dir_info["target"])):
                user_writable_dir = True
                if "user_writable_workdir" not in issues:
                    issues.append("user_writable_workdir")
                    reasons.append(f"计划任务工作目录位于用户可写目录：{dir_info['target']}")

        command_text = " ".join(part for part in (info["target"], arguments, command) if part).lower()
        for token in _SCRIPT_HOST_TOKENS:
            if token in command_text and token not in script_hits:
                script_hits.append(token)
        for token in _SUSPICIOUS_ARG_TOKENS:
            if token in command_text and token not in arg_hits:
                arg_hits.append(token)

    if parse_error:
        pass
    elif arg_hits:
        issues.append("suspicious_command")
        reasons.append("计划任务命令包含下载/编码/隐藏窗口/公共临时目录等可疑参数："
                       + ", ".join(arg_hits[:4]))
    elif script_hits:
        issues.append("script_host")
        reasons.append("计划任务通过脚本宿主/命令行解释器执行："
                       + ", ".join(script_hits[:4]))

    if hidden and not parse_error:
        issues.append("hidden_task")
        reasons.append("任务设置为隐藏（Hidden=true）")
    if not parse_error and not enabled:
        issues.append("task_disabled")
        reasons.append("任务当前处于禁用状态（仍可能被重新启用）")

    has_valid_com = any(
        isinstance(action, dict) and action.get("type") == "com"
        and str(action.get("class_id") or "").strip()
        for action in actions
    )
    has_valid_action = bool(valid_action_count or has_valid_com)
    danger_missing = bool(
        missing and ("suspicious_command" in issues or "remote_path" in issues
                     or (system_account and "user_writable_path" in issues))
    )
    invalid = bool(parse_error or not actions or not has_valid_action
                   or (missing and not danger_missing))
    if invalid:
        severity = "invalid"
    else:
        # 多个风险同时出现时取最高等级，避免低风险分支吞掉脚本宿主等更高风险。
        candidates: list[str] = []
        if "suspicious_command" in issues:
            candidates.append("critical" if (system_account or hidden) else "high")
        if "user_writable_path" in issues:
            if system_account:
                candidates.append("critical")
            else:
                candidates.append("medium" if highest else "low")
        if "remote_path" in issues:
            candidates.append("high")
        if "user_writable_workdir" in issues:
            candidates.append("high" if system_account else "medium")
        if "script_host" in issues:
            candidates.append("high" if (system_account and hidden) else "medium")
        if "relative_path" in issues:
            candidates.append("medium")
        if "hidden_task" in issues or "unqualified_command" in issues or "task_disabled" in issues:
            candidates.append("low")
        severity = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"

    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and hidden:
        score = min(100, score + 5)
    return {
        "name": name,
        "path": path,
        "user_id": user_id or "unknown",
        "logon_type": logon_type,
        "run_level": run_level,
        "system_account": system_account,
        "highest": highest,
        "hidden": hidden,
        "enabled": enabled,
        "triggers": triggers,
        "actions": actions,
        "command": primary_command,
        "arguments": primary_arguments,
        "working_directory": primary_dir,
        "target": primary_expanded or primary_target,
        "remote_path": remote,
        "relative_path": relative,
        "unqualified": unqualified,
        "user_writable": user_writable or user_writable_dir,
        "exists": exists,
        "target_missing": bool(missing),
        "invalid": invalid,
        "issues": issues,
        "reasons": reasons,
        "risk_reason": "；".join(reasons),
        "severity": severity,
        "risk": severity,
        "score": score,
        "risky": severity in ("critical", "high", "medium"),
    }


def enumerate_tasks(root: str | Path | None = None, *, max_files: int = MAX_TASK_FILES) -> list[dict[str, Any]]:
    """只读递归读取任务定义文件并解析；不调用 schtasks、不修改系统。"""
    base = Path(root) if root is not None else Path(
        os.environ.get("SystemRoot") or r"C:\Windows") / "System32" / "Tasks"
    if not base.is_dir():
        return []
    records: list[dict[str, Any]] = []
    try:
        max_files = max(1, min(MAX_TASK_FILES, int(max_files)))
    except (TypeError, ValueError):
        max_files = MAX_TASK_FILES
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames.sort(key=str.lower)
        for filename in sorted(filenames, key=str.lower):
            if len(records) >= max_files:
                return records
            file_path = Path(dirpath) / filename
            try:
                rel = file_path.relative_to(base).as_posix().replace("/", "\\")
            except ValueError:
                continue
            try:
                if not file_path.is_file():
                    continue
                with file_path.open("rb") as handle:
                    raw = handle.read(MAX_TASK_XML_BYTES + 1)
            except OSError as exc:
                records.append({"name": "\\" + rel, "path": str(file_path),
                                "read_error": f"{type(exc).__name__}: {exc}"})
                continue
            record = parse_task_xml(raw, name="\\" + rel)
            record["path"] = str(file_path)
            records.append(record)
    return records


def audit_tasks(records: list[dict[str, Any]] | None = None, *,
                root: str | Path | None = None, limit: int = 200,
                include_clean: bool = False) -> dict[str, Any]:
    """只读巡检计划任务；传入 ``records`` 或 ``root`` 可离线/隔离分析。"""
    if records is None:
        if root is None and os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持计划任务巡检；离线分析请传入 records/root",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_tasks(root)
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
            analyzed.append(analyze_task(record))
        except Exception:  # noqa: BLE001 - 单条损坏记录不影响整体巡检
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed
                if include_clean or row["severity"] not in ("none", "unreadable")]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["name"].lower()))
    return {
        "ok": True,
        "items": findings[:limit],
        "total": len(analyzed),
        "findings_count": len(findings),
        "truncated": len(findings) > limit,
        "risky_count": sum(1 for row in analyzed if row["risky"]),
        "invalid_count": sum(1 for row in analyzed if row["severity"] == "invalid"),
        "unreadable_count": sum(1 for row in analyzed if row["severity"] == "unreadable"),
        "clean_count": sum(1 for row in analyzed if row["severity"] == "none"),
        "hidden_count": sum(1 for row in analyzed if row["hidden"]),
        "disabled_count": sum(1 for row in analyzed if not row["enabled"]),
        "by_severity": by_severity,
        "note": "只读巡检计划任务定义，不注册、不运行、不删除任务，不调用 schtasks；"
                "无动作/空命令/目标不存在的失效项单独标注，不计入风险等级；"
                "无权限读取的任务单列为未检查，不误报为损坏。",
    }

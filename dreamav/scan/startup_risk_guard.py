"""开机启动项风险只读巡检（新防护项目）。

覆盖传统自启动位置（与 ``startup.py`` 可逆启动项管理互补，本模块只读、不禁用）：
- 注册表 Run / RunOnce（HKLM/HKCU、WOW6432Node、Policies\\Explorer\\Run）；
- 用户与公共「启动」目录（含 .lnk 快捷方式目标解析，及目录内脚本/程序文件）。

规则：
- 目标位于 Temp / Downloads / Users\\Public 等临时或公共可写目录 high；
- 目标为远程 UNC / HTTP(S) URL 或命令参数含远程 URL high；
- 启动目录/注册表直接运行脚本文件（vbs/js/hta/ps1/bat/cmd 等）：位于用户可写/启动目录 high，其余 medium；
- 脚本宿主/下载器/代理执行器（wscript/cscript/powershell/mshta/rundll32/regsvr32/certutil/bitsadmin/msiexec）
  或 ``cmd /c``：带编码命令/隐藏窗口/下载执行/远程地址 critical，带用户可写脚本参数 high，仅有 script host 提示 medium；
- 普通程序位于用户可写目录（AppData/Roaming 等按用户安装软件常见）仅 low 记录；
- 目标文件/快捷方式目标不存在单列 invalid（失效/损坏，不计入风险）；.lnk 目标无法解析 low；未限定路径命令 low。
本模块不修改/删除启动项、不执行启动命令、不加载 DLL、不修改注册表。
"""
from __future__ import annotations

import os
import re
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

from .startup import RUN_KEYS, STARTUP_DIRS, STARTUP_EXT

KIND_LABELS = {
    "run_key": "注册表启动项",
    "startup_folder": "启动目录项",
}
_SCRIPT_EXTS = (".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".ps1", ".bat", ".cmd", ".scr", ".pif")
_SCRIPT_HOSTS = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "wscript.exe", "wscript",
    "cscript.exe", "cscript", "mshta.exe", "mshta", "rundll32.exe", "rundll32",
    "regsvr32.exe", "regsvr32", "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
    "msiexec.exe", "msiexec",
}
_SHELL_HOSTS = {"cmd.exe", "cmd"}
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_COMMAND_EXT_RE = re.compile(
    r"(?i)^(.*?\.(?:exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|msi|scr|pif|lnk|dll))(?=\s|,|$)")
_SCRIPT_ARG_RE = re.compile(
    r'(?i)(?:"([^"]+\.(?:vbs|vbe|js|jse|wsf|wsh|hta|ps1|bat|cmd|scr))"|([^\s"]+\.(?:vbs|vbe|js|jse|wsf|wsh|hta|ps1|bat|cmd|scr)))')
_ENCODED_RE = re.compile(r"(?i)(?:^|\s)-(?:enc|encodedcommand|e)\b|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b")
_HIDDEN_RE = re.compile(r"(?i)(?:^|\s)(?:-windowstyle\s+hidden|-w\s+hidden|hidden)\b")
_REMOTE_RE = re.compile(r"(?i)(?:https?|ftp)://|\\\\[A-Za-z0-9_.$%-]+\\")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}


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


def _public_root() -> str:
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    system_drive = os.environ.get("SystemDrive") or (system_root[:2] if len(system_root) > 2 else "C:")
    return os.environ.get("PUBLIC") or os.path.join(system_drive + os.sep, "Users", "Public")


def _is_user_writable_path(path: str) -> bool:
    if not path:
        return False
    target = _norm_path(path)
    if not target:
        return False
    roots: list[str] = []
    for env in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"):
        value = os.environ.get(env)
        if value:
            item = _norm_path(value)
            if item:
                roots.append(item)
    for sub in ("Downloads", "Desktop", "Documents"):
        value = os.environ.get("USERPROFILE")
        if value:
            item = _norm_path(os.path.join(value, sub))
            if item:
                roots.append(item)
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    for value in (os.path.join(system_root, "Temp"), _public_root()):
        item = _norm_path(value)
        if item:
            roots.append(item)
    return any(_under_root(target, root) for root in roots)


def _is_staging_path(path: str) -> bool:
    """Temp / Downloads / Users\\Public 等恶意软件常用暂存/公共目录。"""
    if not path:
        return False
    target = _norm_path(path)
    if not target:
        return False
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
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    for value in (os.path.join(system_root, "Temp"), _public_root()):
        item = _norm_path(value)
        if item:
            roots.append(item)
    return any(_under_root(target, root) for root in roots)


def _split_command(command: str) -> tuple[str, str]:
    raw = str(command or "").strip()
    if not raw:
        return "", ""
    if raw.startswith('"'):
        end = raw.find('"', 1)
        if end > 0:
            return raw[1:end].strip(), raw[end + 1:].strip()
        return raw.strip('"').strip(), ""
    match = _COMMAND_EXT_RE.match(raw)
    if match:
        target = match.group(1).strip()
        return target, raw[match.end():].strip()
    parts = raw.split(None, 1)
    return parts[0].strip().strip('"'), (parts[1].strip() if len(parts) > 1 else "")


def _normalize_target(target: str) -> dict[str, Any]:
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
    return {"original": original, "target": text, "remote_path": remote, "unqualified": unqualified}


def _extract_script_args(arguments: str) -> list[str]:
    result: list[str] = []
    for quoted, bare in _SCRIPT_ARG_RE.findall(str(arguments or "")):
        item = (quoted or bare or "").strip().strip('"')
        if item:
            expanded = os.path.expandvars(item)
            if expanded not in result:
                result.append(expanded)
    return result


def _script_arg_content_clean(args: list[str]) -> bool:
    """启动项通过脚本宿主启动用户目录脚本时，用静态脚本链复核内容是否可疑。

    仅当每个用户可写脚本参数都存在、脚本链判定适用且分数低于可疑阈值时返回
    True；文件不存在、读取失败或脚本本身可疑时一律返回 False（保持原告警）。
    """
    checked = 0
    for arg in args:
        if not _is_user_writable_path(arg):
            continue
        checked += 1
        try:
            if not os.path.isfile(arg):
                return False
            from . import scripts as scripts_mod

            result = scripts_mod.analyze_file(arg)
            if not getattr(result, "applicable", False):
                return False
            if float(getattr(result, "score", 1.0) or 0.0) >= scripts_mod.SUSPICIOUS_THRESHOLD:
                return False
            intent = getattr(result, "intent", None)
            if isinstance(intent, dict) and str(intent.get("verdict") or "").lower() in (
                "suspicious", "malicious",
            ):
                return False
        except Exception:  # noqa: BLE001
            return False
    return checked > 0


def analyze_startup_record(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条注册表 Run/RunOnce 或启动目录项；不访问系统（存在性可用 exists 覆盖）。"""
    if not isinstance(record, dict):
        raise TypeError("启动项记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind not in ("run_key", "startup_folder"):
        row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
        row["severity"] = "invalid"
        row["issues"].append("unknown_kind")
        row["reasons"].append("未知的启动项记录类型（失效/损坏）")
        return _finish(row)
    name = str(record.get("name") or "").strip()
    value = str(record.get("value") or record.get("command") or "").strip()
    location = str(record.get("location") or "").strip()
    row = _base_row(kind, name, location)
    row["value"] = value
    if not name or not value:
        row["severity"] = "invalid"
        row["issues"].append("empty_startup_item")
        row["reasons"].append("启动项名称为空或命令为空（失效/损坏，不计入风险等级）")
        return _finish(row)
    if kind == "startup_folder" and "target" in record:
        target_raw = str(record.get("target") or "").strip()
        arguments = str(record.get("arguments") or "").strip()
        resolved = record.get("resolved")
        if resolved is False and not target_raw:
            target_info = {"original": "", "target": "", "remote_path": False, "unqualified": False}
        else:
            target_info = _normalize_target(target_raw)
    else:
        target_raw, arguments = _split_command(value)
        target_info = _normalize_target(target_raw)
    target = target_info["target"]
    base = target.replace("/", "\\").rsplit("\\", 1)[-1].lower() if target else ""
    ext = os.path.splitext(base)[1].lower() if base else ""
    row.update({"target": target, "arguments": arguments, "basename": base})
    if kind == "startup_folder" and value.lower().endswith(".lnk") and not target:
        row["severity"] = "low"
        row["issues"].append("unresolved_shortcut")
        row["reasons"].append("启动目录快捷方式目标无法解析，无法判断实际启动命令，请人工确认")
        return _finish(row)
    if kind == "startup_folder" and not target:
        row["severity"] = "invalid"
        row["issues"].append("missing_target")
        row["reasons"].append("启动目录项缺少有效目标（失效/损坏，不计入风险等级）")
        return _finish(row)
    remote = bool(target_info["remote_path"] or _REMOTE_RE.search(arguments or "") or
                  _REMOTE_RE.search(value or ""))
    unqualified = bool(target_info["unqualified"])
    exists_raw = record.get("exists")
    exists: bool | None
    if isinstance(exists_raw, bool):
        exists = exists_raw
    elif target and not remote and not unqualified and not re.search(r"%[^%]+%", target):
        try:
            exists = bool(os.path.isfile(target))
        except OSError:
            exists = False
    else:
        exists = None
    row["exists"] = exists
    if exists is False and not remote:
        row["severity"] = "invalid"
        row["issues"].append("missing_target")
        row["reasons"].append(f"启动项目标文件不存在：{target}（失效项，不计入风险等级）")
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

    if remote:
        add("high", "remote_startup_target",
            f"启动项指向远程路径或 URL，可能加载远程载荷：{value[:160]}")
    user_writable = bool(target and not remote and _is_user_writable_path(target))
    staged = bool(target and not remote and _is_staging_path(target))
    row["user_writable"] = user_writable
    row["staging_path"] = staged
    if staged:
        add("high", "startup_staging_path",
            f"启动项目标位于临时/下载/公共可写目录，易被替换利用：{target}")
    script_args = _extract_script_args(arguments)
    script_arg_user_writable = any(_is_user_writable_path(arg) for arg in script_args)
    script_arg_remote = any(_REMOTE_RE.search(arg) for arg in script_args)
    encoded = bool(_ENCODED_RE.search(arguments or "") or _ENCODED_RE.search(value or ""))
    hidden = bool(_HIDDEN_RE.search(arguments or ""))
    if ext in _SCRIPT_EXTS or (kind == "startup_folder" and _path_suffix(value) in _SCRIPT_EXTS):
        level = "high" if (user_writable or kind == "startup_folder") else "medium"
        add(level, "script_startup_file",
            f"启动项直接运行脚本文件（{ext or _path_suffix(value)}），启动阶段执行脚本可能被用于持久化/绕过检测：{target or value}")
    is_host = base in _SCRIPT_HOSTS
    is_shell = base in _SHELL_HOSTS and bool(re.search(r"(?i)(?:^|\s)/c\b", arguments or ""))
    row["script_host"] = base if (is_host or is_shell) else ""
    if is_host or is_shell:
        if encoded or "downloadstring" in (arguments or "").lower() or "downloadfile" in (arguments or "").lower():
            add("critical", "suspicious_startup_encoded_command",
                f"启动项通过脚本宿主/命令解释器执行编码或下载执行命令：{value[:160]}")
        elif remote or script_arg_remote:
            add("critical" if is_host else "high", "suspicious_startup_remote_script",
                f"启动项通过脚本宿主/命令解释器执行远程内容：{value[:160]}")
        elif hidden or script_arg_user_writable:
            if (not hidden) and script_arg_user_writable and _script_arg_content_clean(script_args):
                add("medium", "startup_script_host",
                    f"启动项通过脚本宿主运行用户可写位置脚本，但脚本内容静态分析未发现可疑行为（仅提示）：{value[:160]}")
            else:
                add("high", "suspicious_startup_script_host",
                    f"启动项通过脚本宿主/命令解释器运行隐藏命令或用户可写脚本：{value[:160]}")
        else:
            add("medium", "startup_script_host",
                f"启动项使用脚本宿主/命令解释器，请确认脚本来源与必要性：{value[:160]}")
        if base in ("rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32") and (
                user_writable or remote or script_args):
            add("high", "suspicious_startup_proxy_exec",
                f"启动项通过 {base} 加载可疑模块/脚本：{value[:160]}")
    if unqualified and not (is_host or is_shell):
        add("low", "unqualified_startup_target",
            f"启动项使用未限定路径的命令（依赖 PATH/当前目录解析）：{value[:120]}")
    if user_writable and not staged and ext not in _SCRIPT_EXTS and not (is_host or is_shell):
        add("low", "user_writable_startup",
            f"启动项位于用户可写目录（常见于按用户安装的程序；如非本人安装请核实）：{target}")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"启动项正常：{value[:160]}")
    return _finish(row)


def _path_suffix(value: str) -> str:
    return os.path.splitext(str(value or "").strip().strip('"'))[1].lower()


def _decode_value(value: Any) -> str:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-16-le", errors="replace").rstrip("\x00")
        except Exception:  # noqa: BLE001
            return value.decode("utf-8", errors="replace")
    return str(value or "")


def _resolve_shortcut(path: str) -> tuple[str, str]:
    from .startup import _resolve_lnk

    return _resolve_lnk(path)


def enumerate_startup_records() -> list[dict[str, Any]]:
    """只读枚举注册表 Run/RunOnce 与启动目录项；不修改/禁用/执行。"""
    if os.name != "nt" or winreg is None:
        return []
    records: list[dict[str, Any]] = []
    hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
    for hive_name, key_path, source in RUN_KEYS:
        hive = hives.get(hive_name)
        if hive is None:
            continue
        try:
            with winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ) as key:
                index = 0
                while True:
                    try:
                        name, raw_value, _value_type = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    index += 1
                    if not name:
                        continue
                    command = _decode_value(raw_value).strip()
                    if not command:
                        continue
                    records.append({
                        "kind": "run_key", "hive": hive_name, "key": key_path,
                        "name": str(name), "value": command, "source": source,
                        "location": f"{hive_name}\\{key_path}",
                    })
        except OSError:
            continue
    for raw_dir in STARTUP_DIRS:
        root = os.path.expandvars(raw_dir)
        if not os.path.isdir(root):
            continue
        try:
            names = sorted(os.listdir(root))
        except OSError:
            continue
        for filename in names:
            path = os.path.join(root, filename)
            suffix = _path_suffix(filename)
            if not os.path.isfile(path) or suffix not in STARTUP_EXT:
                continue
            if suffix == ".lnk":
                target, arguments = _resolve_shortcut(path)
                resolved = bool(target)
                exists: bool | None = None
                if resolved:
                    exists = bool(os.path.isfile(target))
                    value = ('"' + target + '"' + ((" " + arguments) if arguments else "")).strip()
                else:
                    value = path
                records.append({
                    "kind": "startup_folder", "name": filename, "value": value,
                    "location": root, "path": path, "lnk_path": path,
                    "target": target, "arguments": arguments, "resolved": resolved,
                    "exists": exists,
                })
            else:
                records.append({
                    "kind": "startup_folder", "name": filename, "value": path,
                    "location": root, "path": path, "target": path, "arguments": "",
                    "resolved": True, "exists": os.path.isfile(path),
                })
    return records


def audit_startup_items(records: list[dict[str, Any]] | None = None, *,
                        limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检启动项风险；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持启动项风险巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_startup_records()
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
            analyzed.append(analyze_startup_record(record))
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
        "run_key_count": sum(1 for row in analyzed if row["kind"] == "run_key"),
        "startup_folder_count": sum(1 for row in analyzed if row["kind"] == "startup_folder"),
        "note": "只读检查注册表 Run/RunOnce 与启动目录项，识别用户可写/临时目录、脚本宿主、隐藏/编码命令、远程路径与损坏项；"
                "不修改或禁用启动项、不执行命令、不加载 DLL。",
    }

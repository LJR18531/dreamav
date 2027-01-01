"""重启时文件操作（PendingFileRenameOperations）只读巡检（新防护项目）。

只读检查会话管理器中的待重启文件操作队列（不修改/删除该值、不注册任何新操作、不重启系统）：
- ``HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\PendingFileRenameOperations``
- ``HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\PendingFileRenameOperations2``（存在时）

REG_MULTI_SZ 按 (源, 目标) 成对解析：目标为空表示「重启时删除源文件」，目标非空表示「重启时把源文件
移动/覆盖到目标」。支持 ``*N\\??\\`` / ``\\??\\`` / ``\\\\?\\`` 前缀与 ``\\SystemRoot\\`` 路径。

风险判定（低误报优先）：
- 待删除操作按父目录聚合为一条记录（避免安全软件/更新残留上千条刷屏）：
  删除 ``System32`` / ``SysWOW64`` 根目录或 ``System32\\drivers`` 下文件 medium（系统核心目录被计划删除）；
  其他系统子目录 low；临时/下载/公共/ProgramData/Program Files/用户目录删除判正常（清理与安全软件记录常见）；
- 待移动/替换操作逐条分析：
  源为 UNC/远程/URL high；源在临时/用户可写目录且目标为系统核心目录（System32/SysWOW64/drivers/Boot）
  high；源在临时/用户可写目录且目标为安全软件目录 high；源在临时/用户可写目录、目标为
  Program Files/ProgramData/其他目录 medium（若近期未安装/更新软件请核实）；目标为用户可写/暂存目录 low；
  源与目标均在受信任目录（如 Windows 更新从 WinSxS 替换 System32）判正常；
- 奇数项配对缺失、源为空等畸形队列 invalid。

说明：合法安装程序/Windows 更新确实会使用该队列替换正在占用的文件，因此仅对「用户可写/暂存/远程来源
→ 系统核心目录/安全软件目录」等高风险组合提高等级，其余给出可核实的低等级或正常记录。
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
    "pending_delete": "待重启删除（按目录聚合）",
    "pending_rename": "待重启移动/替换",
    "pending_malformed": "待重启操作（格式异常）",
}
SESSION_MANAGER_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager"
PENDING_VALUE_NAMES = ("PendingFileRenameOperations", "PendingFileRenameOperations2")
_LEADING_MARK_RE = re.compile(r"^\*+\d*")
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_ENV_RESIDUE_RE = re.compile(r"%[^%\s]+%")
_REMOTE_RE = re.compile(r"(?i)(?:https?|ftp)://|\\\\[A-Za-z0-9_.$%-]+\\")
_SECURITY_DIR_TOKENS = (
    "windows defender", "huorong", "sysdiag", "360safe", "360total", "360tray", "qihoo",
    "kingsoft", "qqpcmgr", "avast", "avira", "kaspersky", "eset", "bitdefender",
    "mcafee", "symantec", "norton", "trend micro", "火绒",
)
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


# ------------------------------------------------------------------ path helpers
def _norm_path(path: str) -> str:
    try:
        return os.path.normcase(os.path.abspath(os.path.expandvars(str(path).strip().strip('"'))))
    except (OSError, ValueError):
        return ""


def _under_root(target: str, root: str) -> bool:
    if not target or not root:
        return False
    clean = root.rstrip("\\/")
    return bool(clean) and (target == clean or target.startswith(clean + os.sep))


def _system_root() -> str:
    return os.environ.get("SystemRoot") or r"C:\Windows"


def _public_root() -> str:
    system_drive = os.environ.get("SystemDrive") or "C:"
    return os.environ.get("PUBLIC") or os.path.join(system_drive + os.sep, "Users", "Public")


def _roots_from_env(names: tuple[str, ...]) -> list[str]:
    result: list[str] = []
    for name in names:
        value = os.environ.get(name)
        if value:
            item = _norm_path(value)
            if item and item not in result:
                result.append(item)
    return result


def _staging_roots() -> list[str]:
    roots = _roots_from_env(("TEMP", "TMP"))
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        item = _norm_path(os.path.join(userprofile, "Downloads"))
        if item:
            roots.append(item)
    system_root = _system_root()
    for value in (os.path.join(system_root, "Temp"), _public_root()):
        item = _norm_path(value)
        if item:
            roots.append(item)
    return roots


def _user_writable_roots() -> list[str]:
    return _roots_from_env(("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"))


def _program_files_roots() -> list[str]:
    return _roots_from_env(("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"))


def _program_data_roots() -> list[str]:
    roots = _roots_from_env(("ProgramData", "ALLUSERSPROFILE"))
    if not roots:
        drive = os.environ.get("SystemDrive") or "C:"
        roots.append(_norm_path(os.path.join(drive + os.sep, "ProgramData")))
    return roots


def classify_location(path: str, *, remote: bool = False, unqualified: bool = False) -> str:
    """返回 remote/staging/user_writable/system/program_files/program_data/other/unqualified。"""
    if remote:
        return "remote"
    if unqualified:
        return "unqualified"
    target = _norm_path(path)
    if not target:
        return ""
    for root in _staging_roots():
        if _under_root(target, root):
            return "staging"
    for root in _user_writable_roots():
        if _under_root(target, root):
            return "user_writable"
    if _under_root(target, _norm_path(_system_root())):
        return "system"
    for root in _program_files_roots():
        if _under_root(target, root):
            return "program_files"
    for root in _program_data_roots():
        if _under_root(target, root):
            return "program_data"
    return "other"


def normalize_pending_path(raw: str) -> dict[str, Any]:
    """解析待重启操作路径：去 ``*N\\??\\``/``\\??\\``/``\\\\?\\`` 前缀，展开环境变量与系统根。"""
    original = str(raw or "").strip()
    text = original
    remote = False
    if not text:
        return {"original": original, "target": "", "remote_path": False, "unqualified": False}
    match = _LEADING_MARK_RE.match(text)
    if match:
        text = text[match.end():]
    low = text.lower()
    if low.startswith("\\??\\unc\\"):
        remote = True
        text = "\\\\" + text[8:]
    elif low.startswith("\\??\\") or low.startswith("\\\\?\\"):
        text = text[4:]
    if text[:12].lower() == "\\systemroot\\":
        text = os.path.join(_system_root(), text[12:])
    elif text[:10].lower() == "\\windows\\":
        drive = os.environ.get("SystemDrive") or "C:"
        text = os.path.join(drive + "\\", text.lstrip("\\"))
    text = os.path.expandvars(text)
    if text[:12].lower() == "\\systemroot\\":
        text = os.path.join(_system_root(), text[12:])
    if text.startswith("\\\\") or text.startswith("//"):
        remote = True
    if re.match(r"(?i)^(?:https?|ftp)://", text):
        remote = True
    has_drive = bool(_DRIVE_RE.match(text))
    has_sep = ("\\" in text) or ("/" in text)
    unqualified = bool(text) and not has_drive and not remote and not has_sep
    return {"original": original, "target": text, "remote_path": remote, "unqualified": unqualified}


def _core_system_dirs() -> list[str]:
    root = _system_root()
    return [_norm_path(os.path.join(root, part)) for part in
            ("System32", "SysWOW64", "System32\\drivers", "SysWOW64\\drivers", "Boot")]


def is_core_system_path(path: str) -> bool:
    target = _norm_path(path)
    if not target:
        return False
    return any(_under_root(target, root) for root in _core_system_dirs())


def is_security_vendor_path(path: str) -> bool:
    low = str(path or "").lower().replace("/", "\\")
    return any(token in low for token in _SECURITY_DIR_TOKENS)


def _is_system_core_directory(directory: str) -> bool:
    """待删除目录本身是否为系统核心目录（System32/SysWOW64/drivers 等）。"""
    target = _norm_path(directory)
    if not target:
        return False
    root = _norm_path(_system_root())
    sys32 = _norm_path(os.path.join(_system_root(), "System32"))
    syswow = _norm_path(os.path.join(_system_root(), "SysWOW64"))
    if target in (sys32, syswow):
        return True
    return _under_root(target, _norm_path(os.path.join(_system_root(), "System32", "drivers")))


def is_system_subdirectory(directory: str) -> bool:
    target = _norm_path(directory)
    return bool(target) and _under_root(target, _norm_path(_system_root()))


# ------------------------------------------------------------------ analyzers
def analyze_pending_delete(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条按目录聚合的待重启删除记录。"""
    if not isinstance(record, dict):
        raise TypeError("待重启删除记录必须是字典")
    directory = str(record.get("directory") or "").strip()
    raw_count = record.get("count")
    try:
        count = max(0, int(raw_count))
    except (TypeError, ValueError):
        count = 0
    sample = str(record.get("sample") or "").strip()
    location = str(record.get("location") or f"HKLM\\{SESSION_MANAGER_KEY}\\PendingFileRenameOperations")
    row = _base_row("pending_delete", f"待重启删除 · {count} 项", location)
    row.update({"directory": directory, "count": count, "sample": sample,
                "value_name": str(record.get("value_name") or "PendingFileRenameOperations")})
    row["value"] = f"{directory}（{count} 个文件" + (f"，示例：{sample}" if sample else "") + "）"
    if not directory:
        row["severity"] = "invalid"
        row["issues"].append("missing_pending_directory")
        row["reasons"].append("待重启删除记录缺少目录（失效/损坏，不计入风险）")
        return _finish(row)
    row["target"] = directory
    loc = classify_location(directory)
    row["location_class"] = loc
    if _is_system_core_directory(directory):
        row["severity"] = "medium"
        row["issues"].append("pending_delete_system_core_dir")
        row["reasons"].append(
            f"计划在重启时删除系统核心目录（System32/SysWOW64/drivers）内的 {count} 个文件，"
            f"请确认是否由系统更新/受信任卸载程序发起：{directory}")
        return _finish(row)
    if loc == "system":
        row["severity"] = "low"
        row["issues"].append("pending_delete_system_dir")
        row["reasons"].append(
            f"计划在重启时删除系统目录内的 {count} 个文件（可能为更新/卸载残留），请确认：{directory}")
        return _finish(row)
    row["reasons"].append(
        f"计划在重启时删除 {count} 个文件（临时/软件清理与安全软件记录删除常见，正常）：{directory}")
    return _finish(row)


def analyze_pending_rename(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条待重启移动/替换记录（源 → 目标）。"""
    if not isinstance(record, dict):
        raise TypeError("待重启移动记录必须是字典")
    raw_source = str(record.get("source") or record.get("raw_source") or "").strip()
    raw_destination = str(record.get("destination") or record.get("raw_destination") or "").strip()
    location = str(record.get("location") or f"HKLM\\{SESSION_MANAGER_KEY}\\PendingFileRenameOperations")
    source_info = normalize_pending_path(raw_source)
    dest_info = normalize_pending_path(raw_destination)
    source = source_info["target"]
    destination = dest_info["target"]
    row = _base_row("pending_rename", "待重启移动/替换", location)
    row.update({
        "source": source,
        "destination": destination,
        "raw_source": raw_source,
        "raw_destination": raw_destination,
        "value_name": str(record.get("value_name") or "PendingFileRenameOperations"),
    })
    row["value"] = (f"{source or raw_source} → {destination or raw_destination}")[:300]
    if not raw_source or not raw_destination or not source or not destination:
        row["severity"] = "invalid"
        row["issues"].append("empty_pending_rename")
        row["reasons"].append("待重启移动记录缺少源路径或目标路径（失效/损坏，不计入风险）")
        return _finish(row)
    row["target"] = destination
    src_remote = bool(source_info["remote_path"] or _REMOTE_RE.search(raw_source))
    dst_remote = bool(dest_info["remote_path"] or _REMOTE_RE.search(raw_destination))
    src_loc = classify_location(source, remote=src_remote, unqualified=bool(source_info["unqualified"]))
    dst_loc = classify_location(destination, remote=dst_remote, unqualified=bool(dest_info["unqualified"]))
    row.update({"source_location_class": src_loc, "destination_location_class": dst_loc,
                "source_remote": src_remote, "destination_remote": dst_remote})
    if source_info["unqualified"] or dest_info["unqualified"]:
        row["severity"] = "invalid"
        row["issues"].append("malformed_pending_target")
        row["reasons"].append("待重启移动记录包含未限定/畸形路径（失效/损坏，不计入风险）")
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

    source_writable = src_loc in ("staging", "user_writable")
    core_target = is_core_system_path(destination)
    security_target = is_security_vendor_path(destination)

    if src_remote:
        add("high", "pending_rename_remote_source",
            f"计划在重启时从远程路径/URL 移动或替换文件：{raw_source[:120]} → {destination[:160]}")
    if dst_remote or dst_loc == "remote":
        add("high", "pending_rename_remote_destination",
            f"待重启移动的目标为远程路径/URL（异常）：{destination[:160]}")
    if source_writable and core_target:
        add("high", "pending_rename_system_core",
            f"计划在重启时用临时/用户可写目录中的文件替换系统核心目录文件（可绕过文件占用保护，"
            f"请确认是否为受信任更新）：{source[:160]} → {destination[:160]}")
    elif source_writable and security_target:
        add("high", "pending_rename_security_target",
            f"计划在重启时用临时/用户可写目录中的文件替换安全软件目录文件（疑似关闭防护）："
            f"{source[:160]} → {destination[:160]}")
    elif source_writable:
        if dst_loc in ("staging", "user_writable"):
            add("low", "pending_rename_writable",
                f"计划在重启时移动/替换用户可写目录内文件（请确认）：{source[:160]} → {destination[:160]}")
        else:
            add("medium", "pending_rename_from_writable",
                f"计划在重启时用临时/用户可写目录中的文件替换目标（若近期未安装/更新软件请核实）："
                f"{source[:160]} → {destination[:160]}")
    elif src_loc in ("system", "program_files", "program_data") and dst_loc in (
            "system", "program_files", "program_data", "other"):
        if core_target or "update" in destination.lower() or "servicing" in destination.lower():
            reasons.append(f"系统/软件更新待重启替换文件（正常）：{source[:120]} → {destination[:120]}")
        else:
            reasons.append(f"受信任目录之间的待重启文件移动（正常）：{source[:120]} → {destination[:120]}")
    elif dst_loc in ("staging", "user_writable") and not source_writable:
        add("low", "pending_rename_to_writable",
            f"计划在重启时把受信任目录文件移动到用户可写/暂存目录（请确认）："
            f"{source[:160]} → {destination[:160]}")

    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"待重启文件移动未发现高风险组合（正常）：{source[:120]} → {destination[:120]}")
    return _finish(row)


def analyze_pending_malformed(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("待重启格式异常记录必须是字典")
    detail = str(record.get("detail") or "队列长度/配对异常").strip()
    location = str(record.get("location") or f"HKLM\\{SESSION_MANAGER_KEY}\\PendingFileRenameOperations")
    row = _base_row("pending_malformed", "待重启操作队列格式异常", location)
    row["value"] = detail[:200]
    row["severity"] = "invalid"
    row["issues"].append("malformed_pending_queue")
    row["reasons"].append(f"PendingFileRenameOperations 队列格式异常（{detail}；失效/损坏，不计入风险）")
    return _finish(row)


def analyze_pending_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("待重启操作巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "pending_delete":
        return analyze_pending_delete(record)
    if kind == "pending_rename":
        return analyze_pending_rename(record)
    if kind == "pending_malformed":
        return analyze_pending_malformed(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的待重启操作巡检记录类型（失效/损坏）")
    return _finish(row)


# ------------------------------------------------------------------ enumeration
def _to_items(value: Any) -> list[str] | None:
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        try:
            text = bytes(value).decode("utf-16-le", errors="replace")
        except Exception:  # noqa: BLE001
            return None
        return [part for part in text.split("\x00")]
    if isinstance(value, str):
        return value.split("\x00")
    return None


def _split_pairs(items: list[str]) -> tuple[list[tuple[str, str]], int]:
    """把 REG_MULTI_SZ 项切成 (源, 目标) 对；返回 (pairs, 畸形计数)。"""
    pairs: list[tuple[str, str]] = []
    malformed = 0
    index = 0
    total = len(items)
    while index < total:
        source = items[index]
        if index + 1 >= total:
            malformed += 1
            break
        destination = items[index + 1]
        index += 2
        if not source.strip() and not destination.strip():
            # 末尾多余空串：忽略
            continue
        if not source.strip():
            malformed += 1
            continue
        pairs.append((source, destination))
    return pairs, malformed


def _records_from_value(value: Any, value_name: str) -> list[dict[str, Any]]:
    location = f"HKLM\\{SESSION_MANAGER_KEY}\\{value_name}"
    records: list[dict[str, Any]] = []
    items = _to_items(value)
    if items is None:
        records.append({"kind": "pending_malformed", "detail": "值类型不是 REG_MULTI_SZ/字符串",
                        "value_name": value_name, "location": location})
        return records
    if not items:
        return records
    pairs, malformed = _split_pairs(items)
    delete_groups: dict[str, dict[str, Any]] = {}
    for source_raw, destination_raw in pairs:
        source = normalize_pending_path(source_raw)["target"]
        destination = normalize_pending_path(destination_raw)["target"] if destination_raw.strip() else ""
        if not destination:
            if not source:
                malformed += 1
                continue
            directory = os.path.dirname(source) if re.match(r"^[A-Za-z]:[\\/]", source) or source.startswith("\\\\") else ""
            key = os.path.normcase(directory or source_raw)
            group = delete_groups.get(key)
            if group is None:
                group = {
                    "kind": "pending_delete",
                    "directory": directory or source_raw,
                    "count": 0,
                    "sample": os.path.basename(source) if source else "",
                    "value_name": value_name,
                    "location": location,
                }
                delete_groups[key] = group
            group["count"] += 1
            continue
        records.append({
            "kind": "pending_rename",
            "source": source,
            "destination": destination,
            "raw_source": source_raw,
            "raw_destination": destination_raw,
            "value_name": value_name,
            "location": location,
        })
    records.extend(delete_groups.values())
    if malformed:
        records.append({"kind": "pending_malformed", "detail": f"{malformed} 个条目缺少成对路径",
                        "value_name": value_name, "location": location})
    return records


def enumerate_pending_ops() -> list[dict[str, Any]]:
    """只读读取会话管理器中的待重启文件操作队列；不修改/清空该值。"""
    if winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    records: list[dict[str, Any]] = []
    for value_name in PENDING_VALUE_NAMES:
        try:
            with winreg.OpenKey(hklm, SESSION_MANAGER_KEY, 0, access) as key:
                value, _kind = winreg.QueryValueEx(key, value_name)
        except OSError:
            continue
        records.extend(_records_from_value(value, value_name))
    return records


def audit_pending_ops(records: list[dict[str, Any]] | None = None, *,
                      limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检待重启文件操作队列；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持待重启操作巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        if winreg is None:
            return {"ok": False, "error": "缺少 winreg 模块，无法读取会话管理器；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_pending_ops()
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
            analyzed.append(analyze_pending_record(record))
        except Exception:  # noqa: BLE001 - 单条异常不拖垮整体巡检
            skipped += 1
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["name"].lower(), row["location"].lower()))
    delete_entries = sum(row.get("count", 0) for row in analyzed if row["kind"] == "pending_delete")
    rename_entries = sum(1 for row in analyzed if row["kind"] == "pending_rename")
    return {
        "ok": True,
        "items": findings[:limit],
        "total": len(analyzed),
        "findings_count": len(findings),
        "truncated": len(findings) > limit,
        "risky_count": sum(1 for row in analyzed if row["risky"]),
        "invalid_count": sum(1 for row in analyzed if row["severity"] == "invalid"),
        "clean_count": sum(1 for row in analyzed if row["severity"] == "none"),
        "low_count": sum(1 for row in analyzed if row["severity"] == "low"),
        "skipped_count": skipped,
        "by_severity": by_severity,
        "pending_delete_count": sum(1 for row in analyzed if row["kind"] == "pending_delete"),
        "pending_rename_count": rename_entries,
        "entry_count": delete_entries + rename_entries,
        "note": "只读检查会话管理器 PendingFileRenameOperations/PendingFileRenameOperations2 待重启文件操作："
                "待删除按目录聚合，待移动逐条分析（远程来源、临时/用户可写来源替换系统核心或安全软件文件、"
                "受信任来源更新替换等）；不修改/清空队列、不注册新操作、不重启系统；"
                "系统更新与合法安装程序也会使用该队列，请结合近期安装/更新记录判断。",
    }

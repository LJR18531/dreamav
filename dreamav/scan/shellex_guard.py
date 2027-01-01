"""Shell 扩展与 COM 劫持只读巡检（新防护项目）。

只读枚举资源管理器 Shell 扩展注册与 CLSID 解析（或分析离线记录）：
- ContextMenuHandlers / PropertySheetHandlers / DragDropHandlers / CopyHookHandlers
  （``*``、``Directory``、``Directory\\Background``、``Folder``、``AllFilesystemObjects``、
  ``Drive``、``LibraryFolder``，HKLM、HKCU 以及 HKLM WOW6432Node 视图）；
- ``Explorer\\ShellExecuteHooks``、``Explorer\\ShellIconOverlayIdentifiers``、
  ``Explorer\\Browser Helper Objects``（BHO）；
- 解析 CLSID 的 ``InprocServer32`` / ``LocalServer32``（HKLM 64/32 位、HKCU），
  识别 HKCU 用户级 CLSID 覆盖机器级组件指向不同 DLL、用户可写目录、暂存目录与远程路径。

风险规则：
- CLSID 指向 Temp/Downloads/Users\\Public 等暂存目录 critical；
- CLSID 指向用户可写目录（AppData 等）medium（按用户安装软件常见，恶意程序也可借此持久化）；
- CLSID 指向 UNC/远程路径 high；
- 同一 CLSID 同时存在 HKCU 与 HKLM 注册且解析到不同 DLL → high（用户级 COM 劫持）；
- ShellExecuteHooks 非系统 DLL high、用户可写/暂存目录 critical；
- 目标 DLL/EXE 不存在、CLSID 为空或非法、COM 服务器未注册 → invalid（失效/损坏，不计风险）；
- 系统目录 DLL 与 Program Files 已安装第三方组件为 none。
本模块只读注册表与本地文件是否存在，不修改/删除注册表，不加载 DLL、不执行命令、不联网。
"""
from __future__ import annotations

import ntpath
import os
import re
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "shellex_handler": "Shell 扩展处理器",
    "shell_execute_hook": "ShellExecuteHooks 钩子",
    "shell_icon_overlay": "图标叠加扩展",
    "browser_helper": "浏览器辅助对象 BHO",
}
HANDLER_BASES = (
    r"*\shellex\ContextMenuHandlers",
    r"Directory\shellex\ContextMenuHandlers",
    r"Directory\Background\shellex\ContextMenuHandlers",
    r"Folder\shellex\ContextMenuHandlers",
    r"AllFilesystemObjects\shellex\ContextMenuHandlers",
    r"Drive\shellex\ContextMenuHandlers",
    r"LibraryFolder\shellex\ContextMenuHandlers",
    r"*\shellex\PropertySheetHandlers",
    r"Directory\shellex\PropertySheetHandlers",
    r"Folder\shellex\PropertySheetHandlers",
    r"AllFilesystemObjects\shellex\PropertySheetHandlers",
    r"Directory\shellex\DragDropHandlers",
    r"*\shellex\DragDropHandlers",
    r"Directory\shellex\CopyHookHandlers",
    r"Folder\shellex\CopyHookHandlers",
)
SPECIAL_KEYS = (
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks", "shell_execute_hook"),
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers", "shell_icon_overlay"),
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", "browser_helper"),
)
_GUID_RE = re.compile(
    r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}"
)
_TARGET_EXT_RE = re.compile(
    r"(?i)^(.*?\.(?:dll|ocx|cpl|exe|scr))(?=\s|,|$)"
)
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}


def _system_root() -> str:
    return os.environ.get("SystemRoot") or r"C:\Windows"


def _norm_key(path: str) -> str:
    text = str(path or "").strip()
    if not text:
        return ""
    try:
        return ntpath.normcase(ntpath.normpath(text))
    except (TypeError, ValueError):
        return text.lower()


def _is_user_writable_path(path: str) -> bool:
    if not path:
        return False
    roots: list[str] = []
    for env in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"):
        value = os.environ.get(env)
        if value:
            roots.append(_norm_key(os.path.expandvars(value)))
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        for sub in ("Downloads", "Desktop", "Documents"):
            roots.append(_norm_key(ntpath.join(os.path.expandvars(userprofile), sub)))
    roots.append(_norm_key(ntpath.join(_system_root(), "Temp")))
    roots.append(_norm_key(r"C:\Users\Public"))
    target = _norm_key(os.path.expandvars(str(path)))
    return any(target == root or target.startswith(root + os.sep) for root in roots)


def _is_staging_path(path: str) -> bool:
    if not path:
        return False
    roots: list[str] = []
    for env in ("TEMP", "TMP"):
        value = os.environ.get(env)
        if value:
            roots.append(_norm_key(os.path.expandvars(value)))
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        roots.append(_norm_key(ntpath.join(os.path.expandvars(userprofile), "Downloads")))
    roots.append(_norm_key(ntpath.join(_system_root(), "Temp")))
    roots.append(_norm_key(r"C:\Users\Public"))
    target = _norm_key(os.path.expandvars(str(path)))
    return any(target == root or target.startswith(root + os.sep) for root in roots)


def _is_system_path(path: str) -> bool:
    if not path:
        return False
    root = _norm_key(_system_root())
    target = _norm_key(os.path.expandvars(str(path)))
    if not (target == root or target.startswith(root + os.sep)):
        return False
    # C:\Windows\Temp 属于暂存目录，不算系统只读目录。
    return not target.startswith(_norm_key(ntpath.join(_system_root(), "Temp")) + os.sep)


def extract_clsid(text: str) -> str:
    match = _GUID_RE.search(str(text or ""))
    return match.group(0).upper() if match else ""


def normalize_shellex_path(raw: str) -> dict[str, Any]:
    """解析 COM 服务器路径/命令行；不访问系统、不加载 DLL。"""
    original = str(raw or "").strip()
    text = original
    remote = False
    if text.startswith('"'):
        end = text.find('"', 1)
        text = text[1:end].strip() if end > 0 else text.strip('"').strip()
    else:
        match = _TARGET_EXT_RE.match(text)
        if match:
            text = match.group(1).strip()
        else:
            text = text.split(None, 1)[0].strip().strip('"')
    low = text.lower()
    if low.startswith("\\\\?\\unc\\"):
        remote = True
        text = "\\\\" + text[8:]
    elif text[:4].lower() in ("\\??\\", "\\\\?\\"):
        text = text[4:]
    if text[:12].lower() == "\\systemroot\\":
        text = ntpath.join(_system_root(), text[12:])
    text = os.path.expandvars(text)
    if text and not _DRIVE_RE.match(text) and not remote and text.lower().startswith(
            ("system32\\", "syswow64\\")):
        text = ntpath.join(_system_root(), text)
    if text.startswith("\\\\") or text.startswith("//") or "://" in text:
        remote = True
    has_drive = bool(_DRIVE_RE.match(text))
    has_sep = ("\\" in text) or ("/" in text)
    unqualified = bool(text) and not has_drive and not remote and not has_sep and not text.startswith("\\\\")
    return {"original": original, "target": text, "remote_path": remote, "unqualified": unqualified}


def _base_row(kind: str, name: str, location: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind or "未知类型"),
        "name": name,
        "location": location,
        "target": "",
        "value": "",
        "clsid": "",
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


def analyze_shellex_record(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 Shell 扩展/BHO/ShellExecuteHook 记录；可离线传入 exists。"""
    if not isinstance(record, dict):
        raise TypeError("Shell 扩展记录必须是字典")
    kind = str(record.get("kind") or "shellex_handler").strip()
    clsid = extract_clsid(record.get("clsid") or "") or str(record.get("clsid") or "").strip().upper()
    name = str(record.get("name") or clsid or "(未知扩展)").strip()
    location = str(record.get("location") or "").strip()
    row = _base_row(kind, name, location)
    row["clsid"] = clsid
    raw_dll = str(record.get("dll") or record.get("path") or "").strip()
    hkcu_raw = str(record.get("hkcu_dll") or "").strip()
    hklm_raw = str(record.get("hklm_dll") or "").strip()
    row["hkcu_dll"] = hkcu_raw
    row["hklm_dll"] = hklm_raw
    row["registrations"] = record.get("registrations") or []
    if kind not in KIND_LABELS:
        row["severity"] = "invalid"
        row["issues"].append("unknown_kind")
        row["reasons"].append("未知的 Shell 扩展记录类型（失效/损坏，不计入风险等级）")
        return _finish(row)
    if not clsid or not _GUID_RE.fullmatch(clsid):
        row["severity"] = "invalid"
        row["issues"].append("invalid_clsid")
        row["reasons"].append("Shell 扩展处理器未指定有效 CLSID（失效/损坏，不计入风险等级）")
        return _finish(row)
    if not raw_dll:
        row["severity"] = "invalid"
        row["issues"].append("missing_shellex_dll")
        row["reasons"].append("CLSID 未解析到 InprocServer32/LocalServer32 路径（失效/损坏，不计入风险等级）")
        return _finish(row)
    info = normalize_shellex_path(raw_dll)
    target = info["target"]
    remote = bool(info["remote_path"])
    unqualified = bool(info["unqualified"])
    row["target"] = target
    row["dll"] = target or raw_dll
    if not target:
        row["severity"] = "invalid"
        row["issues"].append("missing_shellex_dll")
        row["reasons"].append("COM 服务器路径为空（失效/损坏，不计入风险等级）")
        return _finish(row)
    exists_raw = record.get("exists")
    if isinstance(exists_raw, bool):
        exists: bool | None = exists_raw
    elif remote or unqualified:
        exists = None
    else:
        try:
            exists = bool(os.path.isfile(target))
        except OSError:
            exists = False
    row["exists"] = exists
    if exists is False:
        row["severity"] = "invalid"
        row["issues"].append("missing_shellex_dll")
        row["reasons"].append(f"Shell 扩展引用的文件不存在：{target}（失效/损坏，不计入风险等级）")
        return _finish(row)
    user_writable = bool(not remote and _is_user_writable_path(target))
    staging = bool(not remote and _is_staging_path(target))
    system_file = bool(not remote and _is_system_path(target))
    row["user_writable"] = user_writable
    row["staging_path"] = staging
    row["system_path"] = system_file
    row["value"] = f"{target} · {clsid}"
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
        add("high", "remote_shellex_dll",
            f"Shell 扩展 COM 服务器指向 UNC/远程/URL 路径，可能加载远程代码：{target}")
    elif staging:
        add("critical", "staging_shellex_dll",
            f"Shell 扩展 COM 服务器位于临时/下载/公共可写目录，易被替换为持久化后门：{target}")
    elif user_writable:
        if kind == "shell_execute_hook":
            add("critical", "user_writable_shell_execute_hook",
                f"ShellExecuteHooks 钩子指向用户可写目录，可劫持所有文件执行流程：{target}")
        else:
            add("medium", "user_writable_shellex_dll",
                f"Shell 扩展/COM 组件位于用户可写目录（按用户安装软件常见，恶意程序也可借此劫持资源管理器）：{target}")
    if kind == "shell_execute_hook" and not system_file and not remote and not staging and not user_writable:
        add("high", "non_system_shell_execute_hook",
            f"ShellExecuteHooks 注册了非系统目录 DLL，文件执行钩子极少由普通软件使用，请核实来源：{target}")
    if unqualified and not remote:
        add("low", "unqualified_shellex_path",
            f"COM 服务器使用未限定路径（依赖系统搜索顺序，可能被同名 DLL 劫持）：{target}")
    # HKCU 用户级 CLSID 覆盖 HKLM 机器级注册且指向不同文件：经典 COM 劫持手法。
    if hkcu_raw and hklm_raw:
        hkcu_info = normalize_shellex_path(hkcu_raw)
        hklm_info = normalize_shellex_path(hklm_raw)
        if hkcu_info["target"] and hklm_info["target"] and _norm_key(hkcu_info["target"]) != _norm_key(hklm_info["target"]):
            add("high", "hkcu_clsid_override",
                f"HKCU 用户级 CLSID 覆盖 HKLM 机器级组件并指向不同文件：HKLM={hklm_info['target']}；"
                f"HKCU={hkcu_info['target']}；请确认是否为可信软件更新，谨防 COM 劫持持久化")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"系统目录或已安装目录内的 Shell 扩展组件：{target}")
    return _finish(row)


def _access_read(access_wow64: bool = True) -> int:
    access = winreg.KEY_READ
    if access_wow64 and hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _enum_subkeys(root: Any, path: str, access: int) -> list[str]:
    if winreg is None:
        return []
    names: list[str] = []
    try:
        with winreg.OpenKey(root, path, 0, access) as key:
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


def _read_default(root: Any, path: str, access: int) -> str:
    if winreg is None:
        return ""
    try:
        with winreg.OpenKey(root, path, 0, access) as key:
            value, _kind = winreg.QueryValueEx(key, "")
            if isinstance(value, bytes):
                return value.decode("utf-16-le", errors="replace").rstrip("\x00")
            return str(value or "")
    except OSError:
        return ""


class _ClsidResolver:
    def __init__(self) -> None:
        self._cache: dict[str, dict[str, str]] = {}

    def resolve(self, clsid: str) -> dict[str, str]:
        key = clsid.upper()
        if key in self._cache:
            return self._cache[key]
        result: dict[str, str] = {}
        if winreg is not None:
            hklm = winreg.HKEY_LOCAL_MACHINE
            hkcu = winreg.HKEY_CURRENT_USER
            acc64 = _access_read(True)
            acc_plain = _access_read(False)
            for label, root, path, access in (
                ("hkcu_inproc", hkcu, f"Software\\Classes\\CLSID\\{key}\\InprocServer32", acc_plain),
                ("hklm_inproc", hklm, f"SOFTWARE\\Classes\\CLSID\\{key}\\InprocServer32", acc64),
                ("hklm_wow64_inproc", hklm, f"SOFTWARE\\Classes\\WOW6432Node\\CLSID\\{key}\\InprocServer32", acc64),
                ("hkcu_local", hkcu, f"Software\\Classes\\CLSID\\{key}\\LocalServer32", acc_plain),
                ("hklm_local", hklm, f"SOFTWARE\\Classes\\CLSID\\{key}\\LocalServer32", acc64),
                ("hklm_wow64_local", hklm, f"SOFTWARE\\Classes\\WOW6432Node\\CLSID\\{key}\\LocalServer32", acc64),
            ):
                value = _read_default(root, path, access).strip()
                if value:
                    result[label] = value
        self._cache[key] = result
        return result


def _pick(dlls: dict[str, str]) -> tuple[str, str]:
    for key in ("hkcu_inproc", "hklm_inproc", "hklm_wow64_inproc", "hkcu_local", "hklm_local", "hklm_wow64_local"):
        if dlls.get(key):
            return dlls[key], key
    return "", ""


def _hkcu_dll(dlls: dict[str, str]) -> str:
    return dlls.get("hkcu_inproc") or dlls.get("hkcu_local") or ""


def _hklm_dll(dlls: dict[str, str]) -> str:
    return (dlls.get("hklm_inproc") or dlls.get("hklm_wow64_inproc")
            or dlls.get("hklm_local") or dlls.get("hklm_wow64_local") or "")


def enumerate_shellex_records() -> list[dict[str, Any]]:
    """只读枚举 Shell 扩展处理器与特殊钩子并解析 CLSID 路径；不修改注册表/不加载 DLL。"""
    if os.name != "nt" or winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    hkcu = winreg.HKEY_CURRENT_USER
    resolver = _ClsidResolver()
    aggregated: dict[tuple[str, str], dict[str, Any]] = {}

    def add_record(kind: str, clsid: str, hive: str, location: str, name: str) -> None:
        clsid = extract_clsid(clsid) or (clsid if _GUID_RE.fullmatch(str(clsid or "").strip().upper()) else "")
        if not clsid:
            return
        key = (kind, clsid.upper())
        row = aggregated.get(key)
        if row is None:
            dlls = resolver.resolve(clsid)
            chosen, source_key = _pick(dlls)
            source_label = {
                "hkcu_inproc": "HKCU InprocServer32",
                "hklm_inproc": "HKLM InprocServer32",
                "hklm_wow64_inproc": "HKLM WOW6432Node InprocServer32",
                "hkcu_local": "HKCU LocalServer32",
                "hklm_local": "HKLM LocalServer32",
                "hklm_wow64_local": "HKLM WOW6432Node LocalServer32",
            }.get(source_key, "")
            row = {
                "kind": kind, "clsid": clsid, "name": name or clsid,
                "dll": chosen, "hkcu_dll": _hkcu_dll(dlls), "hklm_dll": _hklm_dll(dlls),
                "registrations": [], "names": [], "source": source_label,
            }
            aggregated[key] = row
        reg = {"hive": hive, "location": location, "name": name}
        if reg not in row["registrations"]:
            row["registrations"].append(reg)
        if name and name not in row["names"]:
            row["names"].append(name)
        # 记录来源路径，便于 UI 展示“等 N 处”。
        first = row["registrations"][0]
        extra = len(row["registrations"]) - 1
        row["location"] = first["location"] + (f" 等 {extra + 1} 处" if extra > 0 else "")
        if len(row.get("names") or []) > 1:
            row["name"] = " / ".join(row["names"][:3]) + (" 等" if len(row["names"]) > 3 else "")

    # 1) 资源管理器扩展处理器（按 CLSID 聚合多个注册位置，避免同组件重复告警）
    for base in HANDLER_BASES:
        for hive, root, access, prefixes in (
            ("HKLM", hklm, _access_read(True), ("", "WOW6432Node\\")),
            ("HKCU", hkcu, _access_read(False), ("",)),
        ):
            for prefix in prefixes:
                path = f"Software\\Classes\\{prefix}{base}"
                display_path = f"{hive}\\{path}"
                for sub in _enum_subkeys(root, path, access):
                    full = f"{path}\\{sub}"
                    raw_clsid = _read_default(root, full, access)
                    clsid = extract_clsid(raw_clsid)
                    if not clsid:
                        clsid = extract_clsid(sub)
                    if not clsid:
                        continue
                    add_record("shellex_handler", clsid, hive, f"{display_path}\\{sub}", sub.strip())

    # 2) ShellExecuteHooks / 图标叠加 / BHO
    for rel, kind in SPECIAL_KEYS:
        for hive, root, access in (("HKLM", hklm, _access_read(True)), ("HKCU", hkcu, _access_read(False))):
            for sub in _enum_subkeys(root, rel, access):
                full = f"{rel}\\{sub}"
                default = _read_default(root, full, access)
                clsid = extract_clsid(default) or extract_clsid(sub)
                if not clsid:
                    continue
                if kind == "browser_helper":
                    name = default.strip() or sub
                elif kind == "shell_icon_overlay":
                    name = sub.strip() or clsid
                else:
                    name = "ShellExecuteHook"
                add_record(kind, clsid, hive, f"{hive}\\{full}", name)
    return list(aggregated.values())


def audit_shellex(records: list[dict[str, Any]] | None = None, *,
                  limit: int = 200, include_clean: bool = False,
                  include_low: bool = True) -> dict[str, Any]:
    """只读巡检 Shell 扩展/COM 劫持线索；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持 Shell 扩展巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_shellex_records()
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
            analyzed.append(analyze_shellex_record(record))
        except Exception:  # noqa: BLE001
            continue
    # 同一 DLL 常被多个 CLSID/注册位置引用（例如网盘的 7 个图标叠加扩展）；
    # 对风险项按文件路径聚合，避免同一文件刷屏，同时保留关联项明细。
    grouped_order: list[tuple[str, Any]] = []
    risky_groups: dict[str, list[dict[str, Any]]] = {}
    for row in analyzed:
        if row["risky"] and row.get("target"):
            key = _norm_key(row["target"])
            if key not in risky_groups:
                risky_groups[key] = []
                grouped_order.append(("group", key))
            risky_groups[key].append(row)
        else:
            grouped_order.append(("row", row))
    aggregated: list[dict[str, Any]] = []
    for tag, value in grouped_order:
        if tag == "row":
            aggregated.append(value)
            continue
        rows = risky_groups[value]
        if len(rows) == 1:
            aggregated.append(rows[0])
            continue
        base = sorted(rows, key=lambda r: (-_SEVERITY_RANK.get(r["severity"], 0), -r["score"],
                                           r["kind"], r["name"].lower()))[0]
        merged = dict(base)
        names: list[str] = []
        clids: list[str] = []
        issues: list[str] = []
        reasons: list[str] = []
        for item in rows:
            if item["name"] and item["name"] not in names:
                names.append(item["name"])
            if item["clsid"] and item["clsid"] not in clids:
                clids.append(item["clsid"])
            for issue in item.get("issues") or []:
                if issue not in issues:
                    issues.append(issue)
            for reason in item.get("reasons") or []:
                if reason not in reasons:
                    reasons.append(reason)
        merged["clsid_count"] = len(clids)
        merged["clsid"] = clids[0] if len(clids) == 1 else f"{len(clids)} 个 CLSID"
        kinds = {item["kind"] for item in rows}
        if len(kinds) > 1:
            merged["kind_label"] = "Shell 扩展/BHO 组件"
        merged["name"] = " / ".join(names[:2]) + (f" 等 {len(names)} 项" if len(names) > 2 else "")
        merged["issues"] = issues
        merged["reasons"] = reasons + [f"同一文件被 {len(rows)} 个 Shell 扩展/BHO 注册引用"]
        merged["risk_reason"] = "；".join(merged["reasons"])
        merged["score"] = min(100, _SCORES.get(merged["severity"], 0) + 5)
        merged["value"] = f"{merged.get('target', '')} · {len(clids)} 个 CLSID"
        merged["related"] = [{"kind": item["kind"], "clsid": item["clsid"], "name": item["name"]}
                             for item in rows]
        aggregated.append(merged)
    analyzed = aggregated
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    def visible(row: dict[str, Any]) -> bool:
        severity = row["severity"]
        if include_clean:
            return True
        if severity == "none":
            return False
        if severity == "low" and not include_low:
            return False
        return True
    findings = [row for row in analyzed if visible(row)]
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
        "handler_count": sum(1 for row in analyzed if row["kind"] == "shellex_handler"),
        "hook_count": sum(1 for row in analyzed if row["kind"] != "shellex_handler"),
        "note": "只读检查资源管理器 Shell 扩展处理器、ShellExecuteHooks、图标叠加与 BHO 的 CLSID 解析路径，"
                "识别用户可写/暂存/远程 DLL 与 HKCU 用户级 CLSID 覆盖；不修改注册表、不加载 DLL、不执行命令、不联网。",
    }

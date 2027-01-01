"""svchost 托管服务与 ServiceDll 只读巡检（新防护项目）。

只读枚举以下注册表位置（不修改注册表/服务、不加载 DLL、不启停服务、不联网）：
- ``HKLM\\SYSTEM\\CurrentControlSet\\Services\\<服务>``：``ImagePath`` 使用 ``svchost.exe -k <组>``
  托管的服务及其 ``Parameters\\ServiceDll``；
- ``HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Svchost``：各服务组的成员清单（REG_MULTI_SZ）。

风险判定（低误报优先）：
- ``ServiceDll`` 位于临时/下载/公共可写目录 critical；位于用户可写目录或 UNC/远程/URL high；
  位于 ProgramData/非标准目录 medium；位于 Program Files low（第三方托管服务需确认）；
  位于 System32/SysWOW64/WinSxS 判正常；未指向 .dll 文件 medium；缺失且无其他风险标记 invalid；
- 服务使用 ``svchost -k <组>`` 但注册表不存在该服务组 medium；服务不在该组清单中
  （按用户服务实例 ``<服务名>_<十六进制>`` 按模板服务名匹配）medium；
- 服务组清单成员对应的服务未安装（Windows 历史/默认清单）判正常；成员对应服务存在但
  ``ImagePath`` 并非 svchost 托管 medium（异常配置或被篡改）；正常托管判正常。

说明：svchost 只加载注册在其 ``-k`` 组清单中的服务，因此「组缺失 / 成员不匹配 / 成员非托管」
属于结构性异常，是服务配置篡改的稳定指标；Windows 内置服务（226+ 个 ServiceDll）全部位于
System32，不会误报。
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
    "service_dll": "svchost 托管服务 ServiceDll",
    "svchost_host": "svchost 宿主服务配置",
    "svchost_member": "svchost 服务组成员",
}
SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
SVCHOST_GROUP_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost"
_SVCHOST_RE = re.compile(r"(?i)\bsvchost(?:\.exe)?\b")
_GROUP_RE = re.compile(r"(?i)\s-k\s+([^\s\"]+)")
_USER_INSTANCE_RE = re.compile(r"_[0-9a-fA-F]{4,}$")
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_ENV_RESIDUE_RE = re.compile(r"%[^%\s]+%")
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


def _trusted_system_roots() -> list[str]:
    system_root = _norm_path(_system_root())
    roots = [system_root]
    for part in ("System32", "SysWOW64", "WinSxS"):
        item = _norm_path(os.path.join(_system_root(), part))
        if item:
            roots.append(item)
    return roots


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
    system_root = _system_root()
    if text[:12].lower() == "\\systemroot\\":
        text = os.path.join(system_root, text[12:])
    elif text[:9].lower() == "\\windows\\":
        drive = os.environ.get("SystemDrive") or "C:"
        text = os.path.join(drive + "\\", text.lstrip("\\"))
    text = os.path.expandvars(text)
    if text and not _DRIVE_RE.match(text) and not remote and text.lower().startswith(
            ("system32\\", "syswow64\\")):
        text = os.path.join(system_root, text)
    if text.startswith("\\\\") or text.startswith("//"):
        remote = True
    has_drive = bool(_DRIVE_RE.match(text))
    has_sep = ("\\" in text) or ("/" in text)
    unqualified = bool(text) and not has_drive and not remote and not has_sep
    if unqualified and text.lower().endswith(".dll"):
        # 裸 DLL 名：Windows 按系统目录搜索顺序加载，等价于 System32 下文件
        text = os.path.join(system_root, "System32", text.split("\\")[-1])
        unqualified = False
    return {"original": original, "target": text, "remote_path": remote, "unqualified": unqualified}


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
    if any(_under_root(target, root) for root in _trusted_system_roots()):
        return "system"
    for root in _program_files_roots():
        if _under_root(target, root):
            return "program_files"
    for root in _program_data_roots():
        if _under_root(target, root):
            return "program_data"
    return "other"


def _file_exists(record: dict[str, Any], target: str, remote: bool, unqualified: bool) -> bool | None:
    exists_raw = record.get("exists")
    if isinstance(exists_raw, bool):
        return exists_raw
    if target and not remote and not unqualified and not _ENV_RESIDUE_RE.search(target):
        try:
            return bool(os.path.isfile(target))
        except OSError:
            return False
    return None


# ------------------------------------------------------------------ analyzers
def analyze_service_dll(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 svchost 托管服务的 ServiceDll 记录。"""
    if not isinstance(record, dict):
        raise TypeError("ServiceDll 记录必须是字典")
    service = str(record.get("service") or record.get("name") or "").strip()
    raw_dll = str(record.get("service_dll") or record.get("value") or "").strip()
    location = str(record.get("location") or f"HKLM\\{SERVICES_KEY}\\{service}\\Parameters\\ServiceDll")
    row = _base_row("service_dll", service or "(缺少服务名)", location)
    row.update({
        "service": service,
        "service_dll": raw_dll,
        "image_path": str(record.get("image_path") or "").strip(),
        "group": str(record.get("group") or "").strip(),
        "parameters_dir": str(record.get("parameters_dir") or "").strip(),
    })
    row["value"] = raw_dll
    if not service or not raw_dll:
        row["severity"] = "invalid"
        row["issues"].append("empty_service_dll")
        row["reasons"].append("ServiceDll 记录缺少服务名或 DLL 路径（失效/损坏，不计入风险）")
        return _finish(row)
    info = _normalize_target(raw_dll)
    target = info["target"]
    remote = bool(info["remote_path"] or _REMOTE_RE.search(raw_dll))
    unqualified = bool(info["unqualified"])
    loc = classify_location(target, remote=remote, unqualified=unqualified)
    row.update({"target": target, "remote_path": remote, "location_class": loc})
    row["exists"] = _file_exists(record, target, remote, unqualified)
    base = target.replace("/", "\\").rsplit("\\", 1)[-1].lower() if target else ""
    ext = os.path.splitext(base)[1].lower() if base else ""

    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    if loc == "remote":
        add("high", "svchost_dll_remote_path",
            f"ServiceDll 指向远程路径/URL，服务启动时可能加载远程 DLL：{raw_dll[:160]}")
    if loc == "staging":
        add("critical", "svchost_dll_staging_path",
            f"ServiceDll 位于临时/下载/公共可写目录，易被替换并在服务启动时加载：{target}")
    elif loc == "user_writable":
        add("high", "svchost_dll_user_writable",
            f"ServiceDll 位于用户可写目录，普通用户可篡改并在服务启动时以高权限加载：{target}")
    elif loc in ("program_data", "other"):
        add("medium", "svchost_dll_nonstandard_dir",
            f"ServiceDll 位于非系统目录，请确认是否为受支持的服务组件：{target}")
    elif loc == "program_files":
        add("low", "svchost_dll_third_party",
            f"ServiceDll 位于 Program Files（第三方 svchost 托管服务），请确认来源：{target}")
    elif ext and ext != ".dll":
        add("medium", "svchost_dll_not_dll",
            f"ServiceDll 未指向 .dll 文件（{ext}），异常配置请确认：{target}")
    elif loc == "system" and target and not os.path.basename(target).lower().endswith(".dll"):
        add("medium", "svchost_dll_not_dll",
            f"ServiceDll 未指向 .dll 文件，异常配置请确认：{target}")

    if row["exists"] is False:
        current = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
        if current in ("none", "low"):
            row["severity"] = "invalid"
            row["issues"] = issues + ["missing_service_dll"]
            row["reasons"] = [f"ServiceDll 指向的 DLL 文件不存在（失效/残留，不计入风险）：{target}"]
            return _finish(row)
        reasons.append(f"ServiceDll 指向的 DLL 文件当前不存在：{target}")

    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"ServiceDll 位于受信任系统目录（正常）：{target}")
    return _finish(row)


def analyze_svchost_host(record: dict[str, Any]) -> dict[str, Any]:
    """分析 svchost 宿主服务与 -k 服务组的一致性。"""
    if not isinstance(record, dict):
        raise TypeError("svchost 宿主服务记录必须是字典")
    service = str(record.get("service") or record.get("name") or "").strip()
    group = str(record.get("group") or "").strip()
    image_path = str(record.get("image_path") or "").strip()
    location = str(record.get("location") or f"HKLM\\{SERVICES_KEY}\\{service}")
    row = _base_row("svchost_host", service or "(缺少服务名)", location)
    members = record.get("group_members")
    if not isinstance(members, list):
        members = []
    member_names = [str(item).strip() for item in members if str(item).strip()]
    group_exists_raw = record.get("group_exists")
    group_exists = group_exists_raw if isinstance(group_exists_raw, bool) else bool(member_names)
    row.update({
        "service": service,
        "group": group,
        "image_path": image_path,
        "group_exists": group_exists,
        "group_member_count": len(member_names),
        "template_service": "",
    })
    row["value"] = image_path or f"svchost -k {group}".strip()
    if not service or not group:
        row["severity"] = "invalid"
        row["issues"].append("missing_svchost_group")
        row["reasons"].append("svchost 宿主服务记录缺少服务名或服务组（失效/损坏，不计入风险）")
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

    if not group_exists:
        add("medium", "svchost_group_missing",
            f"服务 {service} 通过 svchost -k {group} 托管，但 Svchost 注册表中不存在该服务组"
            f"（svchost 不会加载该服务，配置异常或可能被篡改）")
    else:
        names = {item.lower() for item in member_names}
        template = _USER_INSTANCE_RE.sub("", service)
        row["template_service"] = template if template.lower() != service.lower() else service
        if service.lower() in names:
            reasons.append(f"服务在 svchost 组 {group} 成员清单中（正常）")
        elif template.lower() in names and template.lower() != service.lower():
            reasons.append(f"按用户服务实例（模板服务 {template} 在组 {group} 清单中，正常）")
        else:
            add("medium", "svchost_group_mismatch",
                f"服务 {service} 使用 svchost -k {group}，但不在该服务组成员清单中"
                f"（Windows 不会按预期加载该服务，配置异常或可能被篡改）")

    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    return _finish(row)


def analyze_svchost_member(record: dict[str, Any]) -> dict[str, Any]:
    """分析 Svchost 服务组成员与对应服务配置是否一致。"""
    if not isinstance(record, dict):
        raise TypeError("svchost 服务组成员记录必须是字典")
    group = str(record.get("group") or "").strip()
    member = str(record.get("member") or record.get("name") or "").strip()
    location = str(record.get("location") or f"HKLM\\{SVCHOST_GROUP_KEY}\\{group}")
    row = _base_row("svchost_member", f"{group} · {member}" if group and member else (member or "(空成员)"), location)
    service_name = str(record.get("service_name") or "").strip()
    service_exists = bool(record.get("service_exists"))
    hosted = bool(record.get("hosted"))
    image_path = str(record.get("image_path") or "").strip()
    row.update({
        "group": group,
        "member": member,
        "service_name": service_name,
        "service_exists": service_exists,
        "hosted": hosted,
        "image_path": image_path,
    })
    row["value"] = image_path or member
    if not group or not member:
        row["severity"] = "invalid"
        row["issues"].append("empty_svchost_member")
        row["reasons"].append("svchost 服务组成员记录缺少组名或成员名（失效/损坏，不计入风险）")
        return _finish(row)
    if not service_exists:
        row["reasons"].append("组清单成员在系统中未安装（Windows 默认/历史清单，正常）")
        return _finish(row)
    if hosted:
        row["reasons"].append(f"成员服务由 svchost 托管，与组 {group} 清单一致（正常）")
        return _finish(row)
    row["severity"] = "medium"
    row["issues"].append("svchost_group_non_hosted")
    row["reasons"].append(
        f"服务组成员 {member} 对应的服务存在，但 ImagePath 并非 svchost 托管（异常配置或可能被篡改）："
        f"{image_path or '(缺少 ImagePath)'}")
    return _finish(row)


def analyze_svchost_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("svchost 巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "service_dll":
        return analyze_service_dll(record)
    if kind == "svchost_host":
        return analyze_svchost_host(record)
    if kind == "svchost_member":
        return analyze_svchost_member(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的 svchost 巡检记录类型（失效/损坏）")
    return _finish(row)


# ------------------------------------------------------------------ enumeration
def _read_access() -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _query_value(root: Any, path: str, name: str, access: int) -> Any:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, path, 0, access) as key:
            value, _kind = winreg.QueryValueEx(key, name)
            return value
    except OSError:
        return None


def _enum_subkeys(root: Any, path: str, access: int) -> list[str]:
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


def _multi_sz(value: Any) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if str(item).strip()]
    text = str(value or "")
    return [part.strip() for part in text.split("\x00") if part.strip()]


def _read_svchost_groups(hklm: Any, access: int) -> dict[str, dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    try:
        with winreg.OpenKey(hklm, SVCHOST_GROUP_KEY, 0, access) as key:
            index = 0
            while True:
                try:
                    name, value, _kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                index += 1
                if not name:
                    continue
                groups[str(name).lower()] = {"name": str(name), "members": _multi_sz(value)}
    except OSError:
        return {}
    return groups


def enumerate_svchost() -> list[dict[str, Any]]:
    """只读枚举 svchost 托管服务、ServiceDll 与 Svchost 服务组成员。"""
    if winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    access = _read_access()
    groups = _read_svchost_groups(hklm, access)
    all_services: dict[str, str] = {}
    svchost_services: dict[str, dict[str, str]] = {}
    for name in _enum_subkeys(hklm, SERVICES_KEY, access):
        image = _query_value(hklm, f"{SERVICES_KEY}\\{name}", "ImagePath", access)
        if not image or not str(image).strip():
            continue
        image_text = str(image)
        all_services[name] = image_text
        if not _SVCHOST_RE.search(image_text):
            continue
        match = _GROUP_RE.search(image_text)
        group = match.group(1).strip('"') if match else ""
        dll = _query_value(hklm, f"{SERVICES_KEY}\\{name}\\Parameters", "ServiceDll", access)
        svchost_services[name] = {
            "image": image_text,
            "group": group,
            "dll": str(dll).strip() if dll is not None else "",
        }

    records: list[dict[str, Any]] = []
    for name in sorted(svchost_services, key=str.lower):
        info = svchost_services[name]
        if info["dll"]:
            records.append({
                "kind": "service_dll",
                "service": name,
                "image_path": info["image"],
                "group": info["group"],
                "service_dll": info["dll"],
                "location": f"HKLM\\{SERVICES_KEY}\\{name}\\Parameters\\ServiceDll",
            })
        if info["group"]:
            group_entry = groups.get(info["group"].lower())
            records.append({
                "kind": "svchost_host",
                "service": name,
                "group": info["group"],
                "image_path": info["image"],
                "group_exists": bool(group_entry),
                "group_members": list(group_entry["members"]) if group_entry else [],
                "location": f"HKLM\\{SERVICES_KEY}\\{name}",
            })

    services_lower = {name.lower(): name for name in all_services}
    hosts_lower = {name.lower() for name in svchost_services}
    for group_key in sorted(groups, key=str.lower):
        group = groups[group_key]
        for member in group["members"]:
            original = services_lower.get(member.lower())
            hosted = bool(original and original.lower() in hosts_lower)
            records.append({
                "kind": "svchost_member",
                "group": group["name"],
                "member": member,
                "service_name": original or "",
                "service_exists": bool(original),
                "hosted": hosted,
                "image_path": all_services.get(original, "") if original else "",
                "location": f"HKLM\\{SVCHOST_GROUP_KEY}\\{group['name']}",
            })
    return records


def audit_svchost(records: list[dict[str, Any]] | None = None, *,
                  limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检 svchost 托管服务 ServiceDll 与服务组配置；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持 svchost 巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        if winreg is None:
            return {"ok": False, "error": "缺少 winreg 模块，无法枚举注册表；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_svchost()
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
            analyzed.append(analyze_svchost_record(record))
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
        "low_count": sum(1 for row in analyzed if row["severity"] == "low"),
        "skipped_count": skipped,
        "by_severity": by_severity,
        "service_dll_count": sum(1 for row in analyzed if row["kind"] == "service_dll"),
        "svchost_host_count": sum(1 for row in analyzed if row["kind"] == "svchost_host"),
        "svchost_member_count": sum(1 for row in analyzed if row["kind"] == "svchost_member"),
        "note": "只读检查 svchost 托管服务的 Parameters\\ServiceDll 路径与 Svchost 服务组成员清单："
                "识别用户可写/暂存/远程 DLL、非标准目录 DLL、服务组缺失/成员不匹配/成员非托管等配置篡改；"
                "不修改注册表/服务、不加载 DLL、不启停服务、不联网；ServiceDll 位于系统目录时仅做路径校验，"
                "DLL 内容完整性需结合文件签名与实时防护判断。",
    }

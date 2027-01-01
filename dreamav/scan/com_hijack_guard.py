"""COM 服务器注册劫持只读巡检（新防护项目）。

只读检查当前用户 COM 注册（``HKCU\\Software\\Classes\\CLSID``，64/32 位视图）：
- 与 HKLM 同 CLSID 比对，识别 HKCU 覆盖 HKLM 的 CLSID 劫持（经典 COM 劫持手法）；
- HKCU 覆盖指向临时/公共可写目录、UNC/远程路径或脚本宿主命令 critical/high；
- HKCU 覆盖 HKLM 系统路径服务器并指向用户可写目录 high；覆盖 HKLM 第三方程序 COM 注册
  （如办公套件/浏览器兼容接管）medium；两边都在用户目录（按用户更新残留）low；
- HKCU 私有 COM 注册（无 HKLM 对应）位于用户目录且文件存在视为按用户安装的正常项；
  位于暂存/远程/脚本宿主路径仍按 critical/high 处理；
- 与 HKLM 完全一致的按用户副本视为正常；缺少 CLSID/服务器路径或目标缺失单列 invalid。

同一服务器路径/同一 HKLM 对应项的多个 CLSID 聚合为一条记录（``clsids`` 列出全部 CLSID），
避免办公套件/浏览器一次性接管数十个 CLSID 时刷屏。
本模块只读注册表并检查文件是否存在，不修改/删除注册表、不加载 DLL、不实例化 COM、不执行命令。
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
    "com_server": "COM 服务器注册",
}
SERVER_TYPES = ("InprocServer32", "LocalServer32", "InprocHandler32")
_SCRIPT_HOSTS = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "wscript.exe", "wscript",
    "cscript.exe", "cscript", "mshta.exe", "mshta", "rundll32.exe", "rundll32",
    "regsvr32.exe", "regsvr32", "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
    "cmd.exe", "cmd",
}
_SUSPICIOUS_ARG_RE = re.compile(
    r"(?i)(?:^|\s)-(?:enc|encodedcommand|e)\b|frombase64string|downloadstring|downloadfile|"
    r"invoke-expression|\biex\b|-windowstyle\s+hidden|-w\s+hidden|https?://")
_CLSID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")
_COMMAND_EXT_RE = re.compile(
    r"(?i)^(.*?\.(?:exe|dll|ocx|cpl|com|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta))(?=\s|,|$)")
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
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


def _system_roots() -> tuple[str, str]:
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    system_drive = os.environ.get("SystemDrive") or (system_root[:2] if len(system_root) > 2 else "C:")
    public_dir = os.environ.get("PUBLIC") or os.path.join(system_drive + os.sep, "Users", "Public")
    return system_root, public_dir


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
    system_root, public_dir = _system_roots()
    for value in (os.path.join(system_root, "Temp"), public_dir):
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
    system_root, public_dir = _system_roots()
    for value in (os.path.join(system_root, "Temp"), public_dir):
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


def _is_system_path(path: str) -> bool:
    if not path:
        return False
    system_root, _public = _system_roots()
    return _under_root(_norm_path(path), _norm_path(system_root))


def normalize_clsid(text: Any) -> str:
    match = _CLSID_RE.search(str(text or ""))
    return match.group(0).upper() if match else ""


def parse_com_server(raw: Any, server_type: str = "InprocServer32") -> dict[str, Any]:
    """解析 COM 服务器路径/命令行；不访问注册表、不加载任何模块。"""
    text = str(raw or "").strip()
    result: dict[str, Any] = {
        "raw": text, "target": "", "arguments": "", "remote": False, "unqualified": False,
        "system_relative": False, "malformed": "",
    }
    if not text:
        result["malformed"] = "服务器路径为空"
        return result
    if text.startswith('"'):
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
    else:
        match = _COMMAND_EXT_RE.match(text)
        if match:
            target = match.group(1).strip()
            arguments = text[match.end():].strip()
        else:
            parts = text.split(None, 1)
            target = parts[0].strip().strip('"')
            arguments = parts[1].strip() if len(parts) > 1 else ""
    expanded = target
    remote = False
    low = expanded.lower()
    if low.startswith("\\\\?\\unc\\"):
        remote = True
        expanded = "\\\\" + expanded[8:]
    elif expanded[:4].lower() in ("\\??\\", "\\\\?\\"):
        expanded = expanded[4:]
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    if expanded[:12].lower() == "\\systemroot\\":
        expanded = os.path.join(system_root, expanded[12:])
    if expanded:
        expanded = os.path.expandvars(expanded)
    if expanded.startswith(("\\\\", "//")):
        remote = True
    system_relative = False
    if expanded and not _DRIVE_RE.match(expanded) and not remote and "\\" not in expanded and "/" not in expanded:
        if expanded.lower().endswith((".dll", ".ocx", ".cpl")) and server_type.startswith("Inproc"):
            # InprocServer32 常见裸 DLL 名（如 mscoree.dll）由系统目录解析
            expanded = os.path.join(system_root, "System32", expanded)
            system_relative = True
    elif expanded and not _DRIVE_RE.match(expanded) and not remote and expanded.lower().startswith(
            ("system32\\", "syswow64\\")):
        expanded = os.path.join(system_root, expanded)
        system_relative = True
    unqualified = bool(expanded) and not _DRIVE_RE.match(expanded) and not remote and not system_relative
    result.update({"target": expanded, "arguments": arguments, "remote": remote,
                   "unqualified": unqualified, "system_relative": system_relative})
    return result


def _same_path(left: str, right: str) -> bool:
    if not left or not right:
        return False
    return _norm_path(left) == _norm_path(right)


def _target_exists(path: str, record: dict[str, Any], remote: bool) -> bool | None:
    override = record.get("exists")
    if isinstance(override, bool):
        return override
    if not path or remote:
        return None
    try:
        return bool(os.path.isfile(path))
    except OSError:
        return False


def _server_flags(parsed: dict[str, Any]) -> dict[str, Any]:
    target = parsed["target"]
    base = target.replace("/", "\\").rsplit("\\", 1)[-1].lower() if target else ""
    ext = os.path.splitext(base)[1].lower() if base else ""
    remote = bool(parsed["remote"])
    user_writable = bool(target and not remote and _is_user_writable_path(target))
    staging = bool(target and not remote and _is_staging_path(target))
    return {
        "basename": base, "extension": ext, "remote": remote,
        "user_writable": user_writable, "staging": staging,
        "script_host": base in _SCRIPT_HOSTS,
        "suspicious_args": bool(_SUSPICIOUS_ARG_RE.search(parsed.get("arguments") or "")),
    }


def analyze_com_server(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 HKCU/HKLM COM 服务器注册记录（可离线传入字段）。"""
    if not isinstance(record, dict):
        raise TypeError("COM 服务器记录必须是字典")
    clsid = normalize_clsid(record.get("clsid")) or str(record.get("clsid") or "").strip()
    hive = str(record.get("hive") or "HKCU").strip().upper()
    server_type = str(record.get("server_type") or "InprocServer32").strip()
    raw = str(record.get("server") or record.get("value") or "").strip()
    hklm_raw = record.get("hklm_server")
    hklm_raw = str(hklm_raw).strip() if hklm_raw not in (None, "") else ""
    location = str(record.get("location") or f"{hive}\\Software\\Classes\\CLSID\\{clsid}\\{server_type or '?'}")
    display = str(record.get("display_name") or clsid or "(缺少 CLSID)")
    row = _base_row("com_server", display, location)
    row.update({"clsid": clsid, "hive": hive, "server_type": server_type,
                "server": raw, "hklm_server": hklm_raw,
                "clsids": list(record.get("clsids") or ([clsid] if clsid else []))})
    row["value"] = raw
    if not clsid or not raw or server_type not in SERVER_TYPES:
        row["severity"] = "invalid"
        row["issues"].append("empty_com_registration")
        row["reasons"].append("COM 服务器记录缺少 CLSID、受支持的服务器类型或服务器路径（失效/损坏）")
        return _finish(row)
    parsed = parse_com_server(raw, server_type)
    if not parsed["target"]:
        row["severity"] = "invalid"
        row["issues"].append("malformed_com_server")
        row["reasons"].append(f"COM 服务器路径无法解析：{parsed['malformed'] or '为空'}（失效/损坏）")
        return _finish(row)
    row["target"] = parsed["target"]
    row["arguments"] = parsed["arguments"]
    flags = _server_flags(parsed)
    row.update({key: flags[key] for key in ("remote", "user_writable", "staging", "script_host", "basename")})
    hklm_parsed = parse_com_server(hklm_raw, server_type) if hklm_raw else None
    hklm_target = hklm_parsed["target"] if hklm_parsed else ""
    hklm_flags = _server_flags(hklm_parsed) if hklm_parsed and hklm_target else None
    shadows = bool(hive == "HKCU" and hklm_raw)
    same_as_hklm = bool(shadows and hklm_parsed and _same_path(parsed["target"], hklm_target)
                        and (parsed.get("arguments") or "") == (hklm_parsed.get("arguments") or ""))
    row["shadows_hklm"] = shadows
    row["hklm_target"] = hklm_target
    row["same_as_hklm"] = same_as_hklm
    exists = _target_exists(parsed["target"], record, flags["remote"])
    row["exists"] = exists
    if same_as_hklm:
        row["reasons"].append("与 HKLM 注册的服务器一致（按用户副本，正常）")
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

    risky_location = bool(flags["staging"] or flags["remote"] or flags["script_host"] or flags["suspicious_args"])
    if flags["staging"]:
        add("critical", "staging_com_server",
            f"COM 服务器位于临时/下载/公共可写目录，可能被替换劫持或用于持久化：{parsed['target']}")
    if flags["remote"]:
        add("high", "remote_com_server",
            f"COM 服务器指向 UNC/远程路径，可能加载远程载荷：{parsed['target']}")
    if flags["script_host"]:
        if flags["suspicious_args"]:
            add("critical", "suspicious_com_server_command",
                f"COM 服务器通过脚本宿主执行编码/隐藏/下载命令：{raw[:160]}")
        else:
            add("high", "script_host_com_server",
                f"COM 服务器通过脚本宿主/命令解释器启动：{raw[:160]}")
    elif flags["suspicious_args"]:
        add("high", "suspicious_com_server_args",
            f"COM 服务器命令行包含编码/隐藏/下载等可疑参数：{raw[:160]}")

    if hive == "HKCU" and shadows and hklm_target:
        if flags["user_writable"]:
            if hklm_flags and not hklm_flags["user_writable"]:
                if _is_system_path(hklm_target):
                    add("high", "com_clsid_hijack",
                        f"当前用户 COM 注册（HKCU）覆盖了 HKLM 同 CLSID 的系统路径服务器，"
                        f"并指向用户可写目录：{parsed['target']}（原 HKLM：{hklm_target}）")
                else:
                    add("medium", "com_clsid_hijack",
                        f"当前用户 COM 注册（HKCU）覆盖 HKLM 第三方程序 COM 注册并指向用户可写目录"
                        f"（如办公套件/浏览器兼容接管，请确认是否本人安装；若不知情需警惕 COM 劫持）："
                        f"{parsed['target']}（原 HKLM：{hklm_target}）")
            elif hklm_flags and hklm_flags["user_writable"]:
                add("low", "hkcu_overrides_hklm_user_path",
                    f"HKCU 覆盖 HKLM 且两边均位于用户目录（常见于按用户安装/自动更新残留，请确认）："
                    f"{parsed['target']}（原 HKLM：{hklm_target}）")
            elif not hklm_flags:
                add("low", "hkcu_overrides_hklm_user_path",
                    f"HKCU 覆盖 HKLM 且指向用户可写目录（原 HKLM 路径无法解析，请确认）：{parsed['target']}")
        elif not risky_location:
            if hklm_flags and hklm_flags["user_writable"]:
                add("medium", "com_clsid_override",
                    f"HKCU 用非用户目录路径覆盖 HKLM 的按用户 COM 注册：{parsed['target']}（原 HKLM：{hklm_target}）")
            else:
                add("medium", "com_clsid_override",
                    f"HKCU COM 注册与 HKLM 同 CLSID 但服务器不同：{parsed['target']}（原 HKLM：{hklm_target}）")
    elif hive == "HKCU" and not shadows:
        if flags["user_writable"] and not risky_location and exists is False:
            row["severity"] = "invalid"
            row["issues"].append("missing_com_server")
            row["reasons"].append(f"当前用户 COM 服务器目标文件不存在：{parsed['target']}（失效项，不计入风险）")
            return _finish(row)
        if not flags["user_writable"] and not risky_location and not _is_system_path(parsed["target"]):
            add("low", "per_user_com_server",
                f"当前用户私有 COM 注册（仅当前用户可见，服务器不在用户目录）：{parsed['target']}")
    elif hive == "HKLM":
        if flags["user_writable"]:
            add("high", "hklm_user_writable_com_server",
                f"机器级（HKLM）COM 服务器位于用户可写目录，可被替换劫持：{parsed['target']}")
        if parsed.get("unqualified") and not risky_location:
            add("low", "unqualified_com_server",
                f"COM 服务器使用未限定路径（依赖系统 DLL 搜索顺序）：{raw[:120]}")

    if exists is False and not risky_location and not flags["user_writable"] and not candidates:
        row["severity"] = "invalid"
        row["issues"].append("missing_com_server")
        row["reasons"].append(f"COM 服务器目标文件不存在：{parsed['target']}（失效项，不计入风险）")
        return _finish(row)
    if exists is False and not risky_location and not flags["user_writable"] and candidates:
        add("low", "missing_com_server_file",
            f"COM 服务器目标文件不存在（残留注册，不计入风险）：{parsed['target']}")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not row["reasons"]:
        if hive == "HKCU" and not shadows and _is_system_path(parsed["target"]):
            row["reasons"].append(f"系统目录 COM 组件（当前用户注册，正常）：{parsed['target']}")
        elif hive == "HKCU" and not shadows:
            row["reasons"].append(f"当前用户私有 COM 注册（按用户软件常见）：{parsed['target']}")
        else:
            row["reasons"].append(f"COM 服务器注册正常：{parsed['target']}")
    return _finish(row)


def analyze_com_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("COM 巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "com_server":
        return analyze_com_server(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的 COM 巡检记录类型（失效/损坏）")
    return _finish(row)


# ------------------------------------------------------------------ registry enumeration
def _read_access(wow: int = 64) -> int:
    access = winreg.KEY_READ
    if wow == 32 and hasattr(winreg, "KEY_WOW64_32KEY"):
        access |= winreg.KEY_WOW64_32KEY
    elif hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _read_default(root: Any, path: str, access: int) -> str:
    if winreg is None:
        return ""
    try:
        with winreg.OpenKey(root, path, 0, access) as key:
            value, _kind = winreg.QueryValueEx(key, "")
            if isinstance(value, bytes):
                try:
                    return value.decode("utf-16-le", errors="replace").rstrip("\x00").strip()
                except Exception:  # noqa: BLE001
                    return value.decode("utf-8", errors="replace").strip()
            return str(value if value is not None else "").strip()
    except OSError:
        return ""


def _enum_subkeys(root: Any, path: str, access: int) -> list[str]:
    if winreg is None:
        return []
    names: list[str] = []
    try:
        with winreg.OpenKey(root, path, 0, access) as key:
            index = 0
            while True:
                try:
                    names.append(str(winreg.EnumKey(key, index)))
                except OSError:
                    break
                index += 1
    except OSError:
        return []
    return names


def _read_clsid_server(root: Any, clsid: str, access: int) -> tuple[str, str]:
    for server_type in SERVER_TYPES:
        value = _read_default(root, f"Software\\Classes\\CLSID\\{clsid}\\{server_type}", access)
        if value:
            return server_type, value
    return "", ""


def enumerate_com_servers() -> list[dict[str, Any]]:
    """只读枚举当前用户（HKCU 64/32 位视图）COM 服务器注册，并查找 HKLM 对应项。

    同一服务器路径/同一 HKLM 对应项的多个 CLSID 聚合为一条记录（``clsids`` 列出全部
    CLSID），避免办公套件/浏览器一次性接管数十个 CLSID 时刷屏。
    """
    if os.name != "nt" or winreg is None:
        return []
    hkcu = winreg.HKEY_CURRENT_USER
    hklm = winreg.HKEY_LOCAL_MACHINE
    individual: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for wow in (64, 32):
        access = _read_access(wow)
        for sub in _enum_subkeys(hkcu, r"Software\Classes\CLSID", access):
            clsid = normalize_clsid(sub)
            if not clsid:
                continue
            server_type, server = _read_clsid_server(hkcu, sub, access)
            if not server:
                continue
            dedupe_key = (clsid, server_type, server)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            hklm_server = ""
            for hklm_wow in (wow, 64, 32):
                _st, value = _read_clsid_server(hklm, sub, _read_access(hklm_wow))
                if value:
                    hklm_server = value
                    break
            individual.append({
                "clsid": clsid, "server_type": server_type, "server": server,
                "hklm_server": hklm_server, "wow": wow,
            })
    grouped: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for item in individual:
        parsed = parse_com_server(item["server"], item["server_type"])
        hklm_parsed = parse_com_server(item["hklm_server"], item["server_type"]) if item["hklm_server"] else None
        server_key = _norm_path(parsed["target"]) or item["server"].lower()
        hklm_key = _norm_path(hklm_parsed["target"]) if hklm_parsed and hklm_parsed["target"] else ""
        key = (item["server_type"].lower(), server_key, hklm_key, "1" if item["hklm_server"] else "0")
        entry = grouped.get(key)
        if entry is None:
            grouped[key] = {
                "kind": "com_server", "clsid": item["clsid"], "hive": "HKCU",
                "server_type": item["server_type"], "server": item["server"],
                "hklm_server": item["hklm_server"], "clsids": [item["clsid"]],
                "view": f"{item['wow']}-bit",
                "location": f"HKCU\\Software\\Classes\\CLSID\\{item['clsid']}\\{item['server_type']}",
            }
        elif item["clsid"] not in entry["clsids"]:
            entry["clsids"].append(item["clsid"])
    records: list[dict[str, Any]] = []
    for entry in grouped.values():
        entry["clsids"].sort()
        count = len(entry["clsids"])
        if count > 1:
            entry["display_name"] = f"{entry['clsids'][0]} 等 {count} 个 CLSID"
        else:
            entry["display_name"] = entry["clsids"][0]
        entry["clsid_count"] = count
        records.append(entry)
    records.sort(key=lambda row: row["clsids"][0])
    return records


def audit_com_hijacks(records: list[dict[str, Any]] | None = None, *,
                      limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检 COM 服务器注册劫持；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt" or winreg is None:
            return {"ok": False, "error": "仅 Windows 支持 COM 劫持巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_com_servers()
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
            analyzed.append(analyze_com_record(record))
        except Exception:  # noqa: BLE001 - 单条异常不拖垮整体巡检
            skipped += 1
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["name"].lower(), row["location"].lower()))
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
        "com_server_count": sum(1 for row in analyzed if row["kind"] == "com_server"),
        "note": "只读检查当前用户 COM 注册（HKCU 64/32 位视图）并与 HKLM 比对，识别 HKCU 覆盖 HKLM 的 CLSID 劫持、"
                "用户可写/暂存/远程/脚本宿主服务器；不修改注册表、不加载 DLL、不实例化 COM、不执行命令；"
                "按用户安装的办公套件/浏览器兼容接管请结合环境确认。",
    }

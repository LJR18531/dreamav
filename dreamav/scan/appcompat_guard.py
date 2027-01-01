"""应用兼容性垫片（Shim）与兼容层只读巡检（新防护项目）。

只读检查 ``HKLM/HKCU\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags``
下的三类持久化/兼容性配置（枚举 64/32 位视图并去重），不修改注册表/文件、不加载 SDB、
不执行程序、不联网：
- ``InstalledSDB\\<GUID>``：已注册应用程序兼容性数据库（``DatabasePath``）；
  暂存/公共目录 critical，UNC/远程/URL high，用户可写目录 high，非系统目录 low；
  目标缺失且无其他风险标记 invalid；
- ``Custom\\<exe>``：把兼容性数据库应用到指定程序（值名 ``{GUID}.sdb``）；
  HKCU 自定义垫片非管理员即可写入，至少 medium（指向敏感系统/安全程序 high，引用未知或
  缺失数据库 medium）；HKLM 系统级垫片指向敏感系统程序 medium、未知/缺失数据库 low，
  所引用数据库位于用户可写/暂存/远程位置 high/critical；
- ``Layers\\<exe 路径>``：兼容性层设置（如 ``RUNASADMIN``/``HIGHDPIAWARE``）；
  远程目标 medium，为可自动提权的系统程序（fodhelper/computerdefaults/sdclt 等）启用
  RUNASADMIN medium（可能用于 UAC 绕过）；暂存/用户可写目录目标仅 low（多为用户手动设置的
  "以管理员身份运行"/DPI 兼容选项，供确认）；受信任目录普通层设置判正常；缺失目标 invalid。

低误报约束：系统目录 ``Windows\\AppPatch\\CustomSDB`` 内的数据库、引用已注册数据库的
HKLM 企业/系统垫片（IIS Express、AsusDialService 等）判为正常；Layers 中用户自行设置的
DPI/管理员运行兼容选项不会标为风险；仅对 HKCU 自定义垫片、用户可写/暂存/远程数据库路径、
敏感系统程序垫片、未知数据库引用与自动提权程序 RUNASADMIN 处置信。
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
    "installed_sdb": "应用兼容性数据库 (InstalledSDB)",
    "custom_shim": "应用兼容性垫片 (Custom)",
    "compat_layer": "兼容性层设置 (Layers)",
}
APPCOMPAT_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags"
INSTALLED_SDB_KEY = APPCOMPAT_KEY + r"\InstalledSDB"
CUSTOM_SHIM_KEY = APPCOMPAT_KEY + r"\Custom"
COMPAT_LAYERS_KEY = APPCOMPAT_KEY + r"\Layers"

# 被垫片劫持影响较大的系统/安全程序（按可执行文件名匹配）
_SENSITIVE_EXE_NAMES = {
    "lsass.exe", "winlogon.exe", "services.exe", "smss.exe", "csrss.exe", "wininit.exe",
    "explorer.exe", "svchost.exe", "userinit.exe", "taskhostw.exe", "consent.exe",
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "regedit.exe", "taskmgr.exe", "mmc.exe",
    "msmpeng.exe", "nissrv.exe", "smartscreen.exe", "securityhealthservice.exe",
    "securityhealthsystray.exe", "mssense.exe", "wscsvc.exe", "windefend.exe",
}
_GUID_RE = re.compile(r"\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}")
# 可自动提权的系统程序：为它们设置 RUNASADMIN 兼容层可能被用于 UAC 绕过
_AUTO_ELEVATE_BINARIES = {
    "fodhelper.exe", "computerdefaults.exe", "sdclt.exe", "eventvwr.exe", "slui.exe",
    "wsreset.exe", "useraccountcontrolsettings.exe", "pkgmgr.exe", "perfmon.exe",
}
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


def _normalize_path(target: str) -> dict[str, Any]:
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
    text = os.path.expandvars(text)
    if text and not _DRIVE_RE.match(text) and not remote and text.lower().startswith(
            ("system32\\", "syswow64\\", "apppatch\\")):
        text = os.path.join(system_root, text)
    if text.startswith("\\\\") or text.startswith("//"):
        remote = True
    has_drive = bool(_DRIVE_RE.match(text))
    has_sep = ("\\" in text) or ("/" in text)
    unqualified = bool(text) and not has_drive and not remote and not has_sep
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
    if _under_root(target, _norm_path(_system_root())):
        return "system"
    for root in _program_files_roots():
        if _under_root(target, root):
            return "program_files"
    for root in _program_data_roots():
        if _under_root(target, root):
            return "program_data"
    return "other"


def _file_exists(record: dict[str, Any], key: str, target: str, remote: bool, unqualified: bool) -> bool | None:
    exists_raw = record.get(key)
    if isinstance(exists_raw, bool):
        return exists_raw
    if target and not remote and not unqualified and not _ENV_RESIDUE_RE.search(target):
        try:
            return bool(os.path.isfile(target))
        except OSError:
            return False
    return None


def extract_sdb_guid(ref: str) -> str:
    """从 Custom 值名（如 ``{GUID}.sdb``）提取兼容性数据库 GUID（大写）。"""
    match = _GUID_RE.search(str(ref or ""))
    return match.group(0).upper() if match else ""


# ------------------------------------------------------------------ analyzers
def analyze_installed_sdb(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 InstalledSDB 数据库注册记录（不加载 SDB）。"""
    if not isinstance(record, dict):
        raise TypeError("应用兼容性数据库记录必须是字典")
    guid = str(record.get("guid") or "").strip()
    raw_path = str(record.get("database_path") or record.get("path") or "").strip()
    hive = str(record.get("hive") or "HKLM").strip().upper() or "HKLM"
    location = str(record.get("location") or f"{hive}\\{INSTALLED_SDB_KEY}\\{guid}")
    row = _base_row("installed_sdb", guid or "(缺少 GUID)", location)
    row.update({
        "hive": hive,
        "guid": guid,
        "database_path": raw_path,
        "description": str(record.get("description") or "").strip(),
        "database_type": record.get("database_type"),
        "install_timestamp": record.get("timestamp"),
    })
    row["value"] = raw_path
    if not raw_path:
        row["severity"] = "invalid"
        row["issues"].append("empty_sdb_path")
        row["reasons"].append("InstalledSDB 缺少 DatabasePath（失效/损坏，不计入风险）")
        return _finish(row)
    info = _normalize_path(raw_path)
    target = info["target"]
    remote = bool(info["remote_path"] or _REMOTE_RE.search(raw_path))
    unqualified = bool(info["unqualified"])
    loc = classify_location(target, remote=remote, unqualified=unqualified)
    row.update({"target": target, "remote_path": remote, "location_class": loc})
    row["exists"] = _file_exists(record, "exists", target, remote, unqualified)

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
        add("high", "sdb_remote_path",
            f"应用兼容性数据库位于远程路径/URL，可能被远程替换并注入兼容性修复逻辑：{raw_path[:160]}")
    if loc == "staging":
        add("critical", "sdb_staging_path",
            f"应用兼容性数据库位于临时/下载/公共可写目录，易被替换并应用于进程：{target}")
    elif loc == "user_writable":
        add("high", "sdb_user_writable",
            f"应用兼容性数据库位于用户可写目录，普通用户可篡改兼容性数据库并在程序启动时加载：{target}")
    if loc in ("other", "program_data"):
        add("low", "sdb_nonstandard_dir",
            f"应用兼容性数据库位于非系统目录，请确认来源：{target}")

    if row["exists"] is False:
        current = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
        if current in ("none", "low"):
            row["severity"] = "invalid"
            row["issues"] = issues + ["missing_sdb"]
            row["reasons"] = [f"应用兼容性数据库文件不存在（失效/残留，不计入风险）：{target}"]
            return _finish(row)
        reasons.append(f"应用兼容性数据库文件当前不存在：{target}")

    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"应用兼容性数据库位于系统目录（正常）：{target}")
    return _finish(row)


def analyze_custom_shim(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条 Custom 垫片应用记录（exe → 兼容性数据库）。"""
    if not isinstance(record, dict):
        raise TypeError("应用兼容性垫片记录必须是字典")
    exe_name = str(record.get("exe_name") or record.get("name") or "").strip()
    sdb_ref = str(record.get("sdb_ref") or record.get("value") or "").strip()
    hive = str(record.get("hive") or "HKLM").strip().upper() or "HKLM"
    location = str(record.get("location") or f"{hive}\\{CUSTOM_SHIM_KEY}\\{exe_name}")
    row = _base_row("custom_shim", exe_name or "(缺少程序名)", location)
    sdb_path = str(record.get("sdb_path") or "").strip()
    sdb_guid = extract_sdb_guid(sdb_ref)
    row.update({
        "hive": hive,
        "exe_name": exe_name,
        "sdb_ref": sdb_ref,
        "sdb_guid": sdb_guid,
        "sdb_path": sdb_path,
        "hklm_has_same": bool(record.get("hklm_has_same")),
    })
    row["value"] = f"{exe_name} → {sdb_ref}" if (exe_name or sdb_ref) else ""
    if not exe_name or not sdb_ref:
        row["severity"] = "invalid"
        row["issues"].append("empty_custom_shim")
        row["reasons"].append("应用兼容性垫片记录缺少程序名或数据库引用（失效/损坏，不计入风险）")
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

    sensitive = exe_name.lower() in _SENSITIVE_EXE_NAMES
    row["sensitive_target"] = sensitive
    loc = ""
    sdb_exists: bool | None = None
    if sdb_path:
        info = _normalize_path(sdb_path)
        target = info["target"]
        remote = bool(info["remote_path"] or _REMOTE_RE.search(sdb_path))
        lo = classify_location(target, remote=remote, unqualified=bool(info["unqualified"]))
        loc = lo
        row["sdb_location_class"] = loc
        row["sdb_target"] = target
        sdb_exists = _file_exists(record, "sdb_exists", target, remote, bool(info["unqualified"]))
        row["sdb_exists"] = sdb_exists
        if loc == "remote":
            add("high", "shim_sdb_remote_path",
                f"垫片引用的兼容性数据库位于远程路径/URL：{sdb_path[:160]}")
        elif loc == "staging":
            add("critical", "shim_sdb_staging_path",
                f"垫片引用的兼容性数据库位于临时/下载/公共可写目录，易被替换：{target}")
        elif loc == "user_writable":
            add("high", "shim_sdb_user_writable",
                f"垫片引用的兼容性数据库位于用户可写目录，普通用户可篡改：{target}")

    if hive == "HKCU":
        add("medium", "hkcu_custom_shim",
            f"当前用户自定义应用兼容垫片（HKCU Custom，非管理员即可写入，非常见默认配置），请核实来源："
            f"{exe_name} → {sdb_ref}")
        if sensitive:
            add("high", "shim_targets_system_binary",
                f"当前用户垫片应用于敏感系统/安全程序（按程序名匹配所有同名进程）：{exe_name}")
        elif not sdb_path:
            add("medium", "unknown_shim_database",
                f"当前用户垫片引用的数据库未在 HKLM InstalledSDB 中注册：{sdb_ref}")
        elif sdb_exists is False and loc not in ("staging", "user_writable", "remote"):
            add("medium", "missing_shim_database",
                f"当前用户垫片引用的数据库文件不存在：{sdb_path}")
    else:
        if sensitive:
            add("medium", "shim_targets_system_binary",
                f"系统级垫片应用于敏感系统/安全程序，请确认来源与必要性：{exe_name}")
        if not sdb_path:
            add("low", "unknown_shim_database",
                f"垫片引用的数据库未在 InstalledSDB 中注册（可能为残留引用，请核实）：{sdb_ref}")
        elif sdb_exists is False and loc not in ("staging", "user_writable", "remote"):
            add("low", "missing_shim_database",
                f"垫片引用的数据库文件不存在（残留引用，请核实）：{sdb_path}")

    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"系统级垫片引用已注册的兼容性数据库（正常）：{exe_name} → {sdb_ref}")
    return _finish(row)


def analyze_compat_layer(record: dict[str, Any]) -> dict[str, Any]:
    """分析一条兼容性层（Layers）设置记录。"""
    if not isinstance(record, dict):
        raise TypeError("兼容性层记录必须是字典")
    exe_path = str(record.get("exe_path") or record.get("path") or record.get("name") or "").strip()
    layers = str(record.get("layers") or record.get("value") or "").strip()
    hive = str(record.get("hive") or "HKCU").strip().upper() or "HKCU"
    location = str(record.get("location") or f"{hive}\\{COMPAT_LAYERS_KEY}\\{exe_path}")
    row = _base_row("compat_layer", exe_path or "(缺少程序路径)", location)
    tokens = [token.upper() for token in re.split(r"[\s,;]+", layers) if token.strip()]
    runas = "RUNASADMIN" in tokens
    row.update({
        "hive": hive,
        "exe_path": exe_path,
        "layers": layers,
        "layer_tokens": tokens[:10],
        "runasadmin": runas,
    })
    row["value"] = layers
    if not exe_path or not layers:
        row["severity"] = "invalid"
        row["issues"].append("empty_compat_layer")
        row["reasons"].append("兼容性层记录缺少程序路径或层设置（失效/损坏，不计入风险）")
        return _finish(row)
    info = _normalize_path(exe_path)
    target = info["target"]
    remote = bool(info["remote_path"] or _REMOTE_RE.search(exe_path))
    unqualified = bool(info["unqualified"])
    loc = classify_location(target, remote=remote, unqualified=unqualified)
    row.update({"target": target, "remote_path": remote, "location_class": loc})
    row["exists"] = _file_exists(record, "exists", target, remote, unqualified)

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
        add("medium", "layer_remote_target",
            f"兼容性层设置指向远程路径/URL，程序启动时可能加载远程内容：{exe_path[:160]}")
    base = target.replace("/", "\\").rsplit("\\", 1)[-1].lower() if target else ""
    if runas and loc == "system" and base in _AUTO_ELEVATE_BINARIES:
        add("medium", "layer_runasadmin_autoelevate",
            f"为可自动提权的系统程序设置 RUNASADMIN 兼容层（可能被用于 UAC 绕过），请核实来源：{target}")
    if loc == "staging":
        add("low", "layer_staging_target",
            f"兼容性层（用户/程序设置的兼容性选项）应用于临时/下载/公共可写目录程序"
            f"{'（含 RUNASADMIN）' if runas else ''}，请确认：{target}")
    elif loc == "user_writable":
        add("low", "layer_user_writable",
            f"兼容性层设置应用于用户可写目录程序"
            f"{'（含 RUNASADMIN，每次启动请求提权）' if runas else ''}，请确认：{target}")

    if row["exists"] is False:
        current = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
        if current in ("none", "low"):
            row["severity"] = "invalid"
            row["issues"] = issues + ["missing_layer_target"]
            row["reasons"] = [f"兼容性层设置指向的程序不存在（残留配置，不计入风险）：{target}"]
            return _finish(row)
        reasons.append(f"兼容性层设置指向的程序当前不存在：{target}")

    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not reasons:
        reasons.append(f"兼容性层设置指向受信任目录程序（正常）：{target}")
    return _finish(row)


def analyze_appcompat_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("应用兼容性巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "installed_sdb":
        return analyze_installed_sdb(record)
    if kind == "custom_shim":
        return analyze_custom_shim(record)
    if kind == "compat_layer":
        return analyze_compat_layer(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的应用兼容性巡检记录类型（失效/损坏）")
    return _finish(row)


# ------------------------------------------------------------------ enumeration
def _read_access(wow: int = 64) -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY if wow == 64 else winreg.KEY_WOW64_32KEY
    return access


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


def _enum_values(root: Any, path: str, access: int) -> list[tuple[str, Any]]:
    values: list[tuple[str, Any]] = []
    try:
        with winreg.OpenKey(root, path, 0, access) as key:
            index = 0
            while True:
                try:
                    name, value, _kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                index += 1
                values.append((str(name), value))
    except OSError:
        return []
    return values


def enumerate_appcompat() -> list[dict[str, Any]]:
    """只读枚举 InstalledSDB / Custom / Layers，并解析 Custom 引用的数据库路径。"""
    if winreg is None:
        return []
    hklm = winreg.HKEY_LOCAL_MACHINE
    hkcu = winreg.HKEY_CURRENT_USER
    raw: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    sdb_map: dict[str, str] = {}
    hklm_custom: set[tuple[str, str]] = set()

    for hive_name, root in (("HKLM", hklm), ("HKCU", hkcu)):
        for wow in (64, 32):
            access = _read_access(wow)
            for guid in _enum_subkeys(root, INSTALLED_SDB_KEY, access):
                values = dict(_enum_values(root, f"{INSTALLED_SDB_KEY}\\{guid}", access))
                db_path = str(values.get("DatabasePath") or "").strip()
                key = ("installed_sdb", hive_name, guid.lower(), db_path.lower())
                if key in seen:
                    continue
                seen.add(key)
                record = {
                    "kind": "installed_sdb",
                    "hive": hive_name,
                    "guid": guid,
                    "database_path": db_path,
                    "description": str(values.get("DatabaseDescription") or "").strip(),
                    "database_type": values.get("DatabaseType"),
                    "timestamp": values.get("DatabaseInstallTimeStamp"),
                    "location": f"{hive_name}\\{INSTALLED_SDB_KEY}\\{guid}",
                }
                raw.append(record)
                if db_path:
                    sdb_map[guid.upper()] = db_path
            for exe_name in _enum_subkeys(root, CUSTOM_SHIM_KEY, access):
                for value_name, value in _enum_values(root, f"{CUSTOM_SHIM_KEY}\\{exe_name}", access):
                    ref = str(value_name or "").strip()
                    if not ref:
                        continue
                    key = ("custom_shim", hive_name, exe_name.lower(), ref.lower())
                    if key in seen:
                        continue
                    seen.add(key)
                    if hive_name == "HKLM":
                        hklm_custom.add((exe_name.lower(), ref.lower()))
                    raw.append({
                        "kind": "custom_shim",
                        "hive": hive_name,
                        "exe_name": exe_name,
                        "sdb_ref": ref,
                        "sdb_timestamp": value,
                        "location": f"{hive_name}\\{CUSTOM_SHIM_KEY}\\{exe_name}",
                    })
            for value_name, value in _enum_values(root, COMPAT_LAYERS_KEY, access):
                exe_path = str(value_name or "").strip()
                if not exe_path:
                    continue
                if isinstance(value, bytes):
                    layer_text = value.decode("utf-16-le", errors="replace").strip("\x00")
                else:
                    layer_text = str(value or "").strip()
                key = ("compat_layer", hive_name, exe_path.lower(), layer_text.lower())
                if key in seen:
                    continue
                seen.add(key)
                raw.append({
                    "kind": "compat_layer",
                    "hive": hive_name,
                    "exe_path": exe_path,
                    "layers": layer_text,
                    "location": f"{hive_name}\\{COMPAT_LAYERS_KEY}\\{exe_path}",
                })

    records: list[dict[str, Any]] = []
    for record in raw:
        if record["kind"] == "custom_shim":
            guid = extract_sdb_guid(record["sdb_ref"])
            record["sdb_guid"] = guid
            record["sdb_path"] = sdb_map.get(guid, "") if guid else ""
            record["hklm_has_same"] = (
                (record["exe_name"].lower(), record["sdb_ref"].lower()) in hklm_custom)
        records.append(record)
    return records


def audit_appcompat(records: list[dict[str, Any]] | None = None, *,
                    limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检应用兼容性垫片与兼容层；可传入 records 离线分析。"""
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持应用兼容性巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        if winreg is None:
            return {"ok": False, "error": "缺少 winreg 模块，无法枚举注册表；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_appcompat()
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
            analyzed.append(analyze_appcompat_record(record))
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
        "skipped_count": skipped,
        "by_severity": by_severity,
        "sdb_count": sum(1 for row in analyzed if row["kind"] == "installed_sdb"),
        "custom_shim_count": sum(1 for row in analyzed if row["kind"] == "custom_shim"),
        "compat_layer_count": sum(1 for row in analyzed if row["kind"] == "compat_layer"),
        "note": "只读检查应用兼容性配置（InstalledSDB 数据库路径、Custom 垫片引用、Layers 兼容层）："
                "识别 HKCU 自定义垫片、用户可写/暂存/远程数据库、敏感系统程序垫片与异常 RUNASADMIN 层；"
                "不修改注册表/文件、不加载 SDB、不执行程序、不联网；兼容性数据库内部修复逻辑需结合签名与"
                "实际加载行为进一步确认。",
    }

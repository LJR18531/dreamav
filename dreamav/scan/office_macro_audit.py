"""Microsoft Office 宏安全与受信任位置只读体检（原创小工具）。

只读读取本机/策略下 Office 各版本的 ``Security`` 配置与
``Security\\Trusted Locations``，检查：
- ``VBAWarnings`` 是否启用所有宏或配置值异常；
- ``BlockContentExecutionFromInternet`` 是否显式允许 Internet 宏；
- ``AccessVBOM`` 是否允许程序化访问 VBA 工程；
- 受信任位置是否指向磁盘根目录或用户可写暂存目录。

本模块**只读**：不修改注册表、不启动 Office、不读取文档内容、不联网。
Rust 引擎负责判定/聚合；原生库不可用或异常时回退本文件的同语义 Python 实现。
"""
from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_APPS = (("access", "Access"), ("excel", "Excel"),
         ("powerpoint", "PowerPoint"), ("word", "Word"))
_SETTING_NAMES = ("VBAWarnings", "AccessVBOM", "BlockContentExecutionFromInternet")
_MAX_VERSIONS = 20
_MAX_LOCATIONS = 500
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}
_VBA_LABELS = {
    0: "默认/未配置",
    1: "启用所有宏",
    2: "禁用并通知",
    3: "仅启用签名宏",
    4: "禁用所有宏",
}
_VERSION_RE = re.compile(r"^\d+\.0$")


def _clean_text(value: Any, limit: int = 400) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        text = "True" if value else "False"
    elif isinstance(value, (str, int, float)):
        text = str(value)
    else:
        text = str(value)
    filtered = "".join(ch for ch in text if ch >= " " or ch == "\t")
    return filtered.strip()[:limit]


def _to_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return int(value) == 1
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes")
    return False


def _warnings(snapshot: dict[str, Any]) -> list[str]:
    raw = snapshot.get("warnings")
    if isinstance(raw, str):
        items: list[Any] = [raw]
    elif isinstance(raw, list):
        items = raw
    else:
        return []
    out: list[str] = []
    for item in items:
        text = _clean_text(item, 4096)
        if text:
            out.append(text)
    return out


def _error_result(error: str, warnings: list[str] | None = None, now: Any = 0.0) -> dict[str, Any]:
    return {
        "ok": False,
        "error": error,
        "office_detected": False,
        "versions": [],
        "settings": [],
        "trusted_location_count": 0,
        "trusted_locations": [],
        "truncated": False,
        "status": "ok",
        "findings": [],
        "finding_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "warnings": warnings or [],
        "generated_at": now,
    }


def _add(findings: list[dict[str, Any]], severity: str, code: str,
         title: str, detail: str, advice: str) -> None:
    findings.append({
        "severity": severity,
        "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code,
        "title": title,
        "detail": detail,
        "advice": advice,
    })


def _raw_int(container: Any, key: str) -> int | None:
    if not isinstance(container, dict):
        return None
    return _to_int(container.get(key))


def _effective(record: dict[str, Any], key: str) -> tuple[int | None, str]:
    policy = _raw_int(record.get("policy"), key)
    if policy is not None:
        return policy, "policy"
    user = _raw_int(record.get("user"), key)
    if user is not None:
        return user, "user"
    return None, "default"


def _is_broad_trusted_path(path: str) -> bool:
    trimmed = str(path).strip()
    if trimmed in ("*", "/", "\\"):
        return True
    if len(trimmed) >= 2 and trimmed[0].isascii() and trimmed[0].isalpha() and trimmed[1] == ":":
        rest = trimmed[2:].strip("\\/")
        if not rest:
            return True
    return False


def _is_writable_trusted_path(path: str) -> bool:
    low = str(path).strip().lower().replace("/", "\\")
    markers = (
        "%temp%", "%tmp%", "%public%", "%userprofile%\\downloads",
        "\\appdata\\local\\temp", "\\windows\\temp",
    )
    if any(marker in low for marker in markers):
        return True
    segments = (
        low.endswith("\\users\\public") or "\\users\\public\\" in low
        or low.endswith("\\downloads") or "\\downloads\\" in low
        or low.endswith("\\temp") or "\\temp\\" in low
    )
    return segments


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "Office 宏安全快照读取失败",
                             warnings, now)

    versions_raw = snapshot.get("versions")
    versions: list[str] = []
    if isinstance(versions_raw, list):
        for item in versions_raw:
            text = _clean_text(item, 20)
            if text and text not in versions:
                versions.append(text)
            if len(versions) >= 50:
                break
    versions.sort()

    raw_settings = snapshot.get("settings")
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    vba_enabled: list[str] = []
    vba_invalid: list[str] = []
    internet_macros: list[str] = []
    vbom_enabled: list[str] = []
    if isinstance(raw_settings, list):
        for record in raw_settings:
            if not isinstance(record, dict):
                continue
            version = _clean_text(record.get("version"), 20) or "未知"
            app = _clean_text(record.get("app"), 40).lower() or "unknown"
            key = (version, app)
            if key in seen:
                continue
            seen.add(key)
            vba, vba_src = _effective(record, "VBAWarnings")
            vbom, vbom_src = _effective(record, "AccessVBOM")
            block, block_src = _effective(record, "BlockContentExecutionFromInternet")
            label = f"{version}/{app}"
            if vba == 1:
                vba_enabled.append(label)
            elif vba is not None and vba not in (0, 1, 2, 3, 4):
                vba_invalid.append(f"{label}={vba}")
            if block == 0:
                internet_macros.append(label)
            if vbom == 1:
                vbom_enabled.append(label)
            rows.append({
                "version": version,
                "app": app,
                "vba_warnings": vba,
                "vba_warnings_label": _VBA_LABELS.get(vba, "未配置") if vba is None else _VBA_LABELS.get(vba, "未知"),
                "vba_warnings_source": vba_src,
                "access_vbom": vbom,
                "access_vbom_source": vbom_src,
                "block_internet": block,
                "block_internet_source": block_src,
            })
    rows.sort(key=lambda r: (r["version"], r["app"]))
    rows = rows[:200]

    raw_locations = snapshot.get("trusted_locations")
    locations: list[dict[str, Any]] = []
    if isinstance(raw_locations, list):
        for index, item in enumerate(raw_locations):
            if not isinstance(item, dict):
                continue
            path = _clean_text(item.get("path"), 500)
            if not path:
                continue
            scope = _clean_text(item.get("scope"), 20).lower() or "user"
            if scope not in ("user", "policy"):
                scope = "user"
            locations.append({
                "scope": scope,
                "version": _clean_text(item.get("version"), 20) or "未知",
                "app": _clean_text(item.get("app"), 40).lower() or "unknown",
                "id": _clean_text(item.get("id"), 80) or str(index),
                "path": path,
                "allow_subfolders": _to_bool(item.get("allow_subfolders")),
                "description": _clean_text(item.get("description"), 200),
            })
            if len(locations) >= _MAX_LOCATIONS:
                break
    locations.sort(key=lambda x: (x["scope"], x["version"], x["app"], x["id"], x["path"]))
    total_locations = len(locations)
    truncated = total_locations > 200 or total_locations >= _MAX_LOCATIONS
    broad_locations: list[dict[str, Any]] = []
    writable_locations: list[dict[str, Any]] = []
    for loc in locations:
        if _is_broad_trusted_path(loc["path"]):
            broad_locations.append(loc)
        elif _is_writable_trusted_path(loc["path"]):
            writable_locations.append(loc)

    findings: list[dict[str, Any]] = []
    if vba_enabled:
        _add(findings, "high", "office_vba_enabled_all",
             "Microsoft Office 宏被配置为全部启用",
             f"VBAWarnings=1（启用所有宏）：{'；'.join(sorted(vba_enabled)[:8])}。未签名的恶意宏可直接执行。",
             "将 Word/Excel/PowerPoint/Access 的宏设置改为“禁用所有宏”或“禁用并通知/仅启用签名宏”，并检查策略来源。")
    if internet_macros:
        _add(findings, "medium", "office_internet_macros_allowed",
             "Microsoft Office 显式允许执行来自 Internet 的宏",
             f"BlockContentExecutionFromInternet=0：{'；'.join(sorted(internet_macros)[:8])}。",
             "启用来自 Internet 的宏阻止策略，避免下载文档绕过“受保护的视图”后直接运行宏。")
    if vbom_enabled:
        _add(findings, "medium", "office_vbom_access_enabled",
             "Microsoft Office 允许程序化访问 VBA 工程",
             f"AccessVBOM=1：{'；'.join(sorted(vbom_enabled)[:8])}。",
             "除非有受控的自动化需求，否则将 AccessVBOM 设为 0，避免脚本读写 VBA 工程。")
    if vba_invalid:
        _add(findings, "low", "office_vba_invalid_setting",
             "Microsoft Office 宏安全配置值异常",
             f"VBAWarnings 不是有效的 0-4 配置值（0 视为默认/未配置）：{'；'.join(sorted(vba_invalid)[:8])}。",
             "核对 Office 安全策略与用户设置，恢复明确有效的宏安全级别。")
    if broad_locations:
        names = [f"{x['version']}/{x['app']}:{x['path']}" for x in broad_locations]
        _add(findings, "high", "office_trusted_location_broad",
             "Microsoft Office 受信任位置指向磁盘根目录或通配符",
             f"受信任位置范围过宽：{'；'.join(names[:8])}。",
             "删除通配符或磁盘根目录的受信任位置，仅保留受控的业务目录。")
    if writable_locations:
        names = [f"{x['version']}/{x['app']}:{x['path']}" + ("（含子目录）" if x["allow_subfolders"] else "")
                 for x in writable_locations]
        _add(findings, "medium", "office_trusted_location_writable",
             "Microsoft Office 受信任位置位于用户可写暂存目录",
             f"恶意文档可放入这些目录并绕过宏/受保护视图限制：{'；'.join(names[:8])}。",
             "移除临时目录、下载目录、公共目录或 AppData\\Local\\Temp 下的受信任位置，并限制剩余位置的写权限。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    all_versions = sorted(set(versions) | {r["version"] for r in rows if r["version"] != "未知"})
    office_detected = bool(all_versions or rows or locations)
    return {
        "ok": True,
        "office_detected": office_detected,
        "versions": all_versions,
        "settings": rows,
        "trusted_location_count": total_locations,
        "trusted_locations": locations[:200],
        "truncated": truncated,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 Office 宏安全配置与受信任位置，不修改注册表、"
                 "不启动 Office、不读取文档内容、不联网；未配置项按系统默认处理，不直接告警。"),
    }


def analyze_office_macro(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a collected Office macro snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("Office 宏安全快照格式无效", [])
    try:
        rust_result = rust_core.tool_analyze("office_macro_audit", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _enum_subkeys(winreg: Any, root: Any, subkey: str, access: int,
                  warnings: list[str], label: str) -> list[str]:
    names: list[str] = []
    try:
        with winreg.OpenKey(root, subkey, 0, access) as handle:
            index = 0
            while True:
                try:
                    name = winreg.EnumKey(handle, index)
                except OSError:
                    break
                index += 1
                names.append(str(name))
    except FileNotFoundError:
        return []
    except OSError as exc:
        warnings.append(f"枚举{label}失败：{type(exc).__name__}: {exc}")
    return names


def _read_values(winreg: Any, root: Any, subkey: str, names: tuple[str, ...],
                 access: int, warnings: list[str], label: str) -> tuple[bool, dict[str, Any]]:
    values: dict[str, Any] = {name: None for name in names}
    try:
        with winreg.OpenKey(root, subkey, 0, access) as handle:
            for name in names:
                try:
                    value, _kind = winreg.QueryValueEx(handle, name)
                    values[name] = value
                except OSError:
                    continue
    except FileNotFoundError:
        return False, values
    except OSError as exc:
        warnings.append(f"读取{label}失败：{type(exc).__name__}: {exc}")
        return False, values
    return True, values


def _collect_trusted_locations(winreg: Any, root: Any, key: str, scope: str,
                               version: str, app: str, access: int, warnings: list[str],
                               out: list[dict[str, Any]]) -> None:
    if len(out) >= _MAX_LOCATIONS:
        return
    for location_id in _enum_subkeys(winreg, root, key, access, warnings, "Office 受信任位置"):
        if len(out) >= _MAX_LOCATIONS:
            return
        present, values = _read_values(
            winreg, root, key + "\\" + location_id,
            ("Path", "AllowSubfolders", "Description"),
            access, warnings, "Office 受信任位置")
        if not present:
            continue
        out.append({
            "scope": scope,
            "version": version,
            "app": app,
            "id": location_id,
            "path": values.get("Path"),
            "allow_subfolders": _to_bool(values.get("AllowSubfolders")),
            "description": values.get("Description"),
        })


def _collect_office_macro() -> dict[str, Any]:
    """Read Office macro security configuration (read-only)."""
    if os.name != "nt":
        return {"ok": False, "error": "Office 宏安全体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hkcu = winreg.HKEY_CURRENT_USER
    hklm = winreg.HKEY_LOCAL_MACHINE
    versions: set[str] = set()
    for root, base, label in (
        (hkcu, r"Software\Microsoft\Office", "Office 用户版本"),
        (hkcu, r"Software\Policies\Microsoft\Office", "Office 用户策略版本"),
        (hklm, r"Software\Policies\Microsoft\Office", "Office 机器策略版本"),
    ):
        for name in _enum_subkeys(winreg, root, base, access, warnings, label):
            if _VERSION_RE.match(name):
                versions.add(name)
    version_list = sorted(versions)[:_MAX_VERSIONS]
    settings: list[dict[str, Any]] = []
    trusted_locations: list[dict[str, Any]] = []
    for version in version_list:
        for app, registry_app in _APPS:
            user_key = rf"Software\Microsoft\Office\{version}\{registry_app}\Security"
            machine_policy_key = rf"Software\Policies\Microsoft\Office\{version}\{registry_app}\Security"
            user_policy_key = machine_policy_key
            _present, user_vals = _read_values(winreg, hkcu, user_key, _SETTING_NAMES,
                                               access, warnings, "Office 用户宏安全配置")
            _mp, machine_vals = _read_values(winreg, hklm, machine_policy_key, _SETTING_NAMES,
                                             access, warnings, "Office 机器策略宏安全配置")
            _up, user_policy_vals = _read_values(winreg, hkcu, user_policy_key, _SETTING_NAMES,
                                                 access, warnings, "Office 用户策略宏安全配置")
            policy_vals = {
                name: (user_policy_vals.get(name) if user_policy_vals.get(name) is not None
                       else machine_vals.get(name))
                for name in _SETTING_NAMES
            }
            settings.append({
                "version": version,
                "app": app,
                "user": user_vals,
                "policy": policy_vals,
            })
            _collect_trusted_locations(
                winreg, hkcu, user_key + r"\Trusted Locations", "user",
                version, app, access, warnings, trusted_locations)
            _collect_trusted_locations(
                winreg, hklm, machine_policy_key + r"\Trusted Locations", "policy",
                version, app, access, warnings, trusted_locations)
            _collect_trusted_locations(
                winreg, hkcu, user_policy_key + r"\Trusted Locations", "policy",
                version, app, access, warnings, trusted_locations)
    return {
        "ok": True,
        "versions": version_list,
        "settings": settings,
        "trusted_locations": trusted_locations,
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_office_macro_audit(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_office_macro
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"Office 宏安全体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("Office 宏安全快照格式无效", [])
    try:
        return analyze_office_macro(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"Office 宏安全体检分析失败：{type(exc).__name__}: {exc}", [])

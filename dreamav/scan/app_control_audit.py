"""应用程序控制（AppLocker / WDAC）与漏洞驱动阻止列表只读体检（原创小工具）。

只读读取：
- AppLocker 策略注册表 ``HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\SrpV2``
  下各规则类型的 ``EnforcementMode``，以及 ``AppIDSvc`` 服务启动类型；
- WDAC 活动策略目录 ``%SystemRoot%\\System32\\CodeIntegrity\\CiPolicies\\Active``
  中的 ``.cip`` 文件数量（不读取策略内容、不修改任何策略）；
- 易受攻击驱动程序阻止列表开关
  ``HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config\\VulnerableDriverBlocklistEnable``。

本模块**只读**：不修改 AppLocker/WDAC/CI 策略、不启停服务、不修改注册表、不加载驱动、不联网。
Rust 引擎负责判定/聚合；原生库不可用或异常时回退本文件的同语义 Python 实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_SRP_KEY = r"SOFTWARE\Policies\Microsoft\Windows\SrpV2"
_APPIDSVC_KEY = r"SYSTEM\CurrentControlSet\Services\AppIDSvc"
_CI_CONFIG_KEY = r"SYSTEM\CurrentControlSet\Control\CI\Config"
_WDAC_REL_DIR = r"System32\CodeIntegrity\CiPolicies\Active"
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}


def _clean_text(value: Any, limit: int = 400) -> str:
    if value is None:
        return ""
    text = "True" if value is True else ("False" if value is False else str(value))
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
        "applocker_configured": False,
        "applocker_types": [],
        "applocker_audit_only": False,
        "app_idsvc_start": None,
        "app_idsvc_label": "未知",
        "wdac_active_policy_count": 0,
        "wdac_dir_present": False,
        "vulnerable_driver_blocklist": None,
        "app_control_configured": False,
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


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "应用控制快照读取失败",
                             warnings, now)

    raw_types = snapshot.get("applocker")
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    if isinstance(raw_types, list):
        for item in raw_types:
            if not isinstance(item, dict):
                continue
            kind = _clean_text(item.get("type"), 40)
            if not kind:
                continue
            key = kind.casefold()
            if key in seen:
                continue
            seen.add(key)
            mode = _to_int(item.get("enforcement_mode"))
            label = {0: "仅审核", 1: "强制"}.get(mode, "未配置/未知")
            rows.append({
                "type": kind,
                "enforcement_mode": mode,
                "mode_label": label,
            })
            if len(rows) >= 50:
                break
    rows.sort(key=lambda r: r["type"].casefold())
    applocker_configured = bool(rows)
    applocker_audit_only = bool(rows) and all(r["enforcement_mode"] == 0 for r in rows)

    app_idsvc_start = _to_int(snapshot.get("app_idsvc_start"))
    service_label = {2: "自动", 3: "手动", 4: "已禁用"}.get(app_idsvc_start, "未知")
    wdac_raw = snapshot.get("wdac_active_policy_count")
    wdac_count = _to_int(wdac_raw)
    wdac_count = max(0, wdac_count) if wdac_count is not None else 0
    wdac_dir_present = bool(snapshot.get("wdac_dir_present"))
    vdb = _to_int(snapshot.get("vulnerable_driver_blocklist"))
    app_control_configured = applocker_configured or wdac_count > 0

    findings: list[dict[str, Any]] = []
    if vdb == 0:
        _add(findings, "medium", "driver_blocklist_disabled",
             "易受攻击驱动程序阻止列表被关闭",
             "VulnerableDriverBlocklistEnable=0；已知存在漏洞的第三方驱动可能被加载进内核。",
             "将 CI\\Config\\VulnerableDriverBlocklistEnable 恢复为 1（或删除显式禁用值），重启后生效。")
    if applocker_configured and app_idsvc_start == 4:
        _add(findings, "medium", "applocker_service_disabled",
             "已配置 AppLocker 策略但 AppIDSvc 服务被禁用",
             "检测到 SrpV2 策略，但 AppIDSvc Start=4（已禁用），策略将无法正常执行。",
             "将 AppIDSvc 恢复为手动（按需启动）并重启应用身份服务，再核对 AppLocker 策略生效状态。")
    if applocker_audit_only:
        _add(findings, "low", "applocker_audit_only",
             "AppLocker 策略全部处于仅审核模式",
             "SrpV2 中所有规则类型的 EnforcementMode 均为 0（仅审核），不会阻止未授权程序运行。",
             "在业务验证完成后将需要执行的规则类型调整为强制模式（EnforcementMode=1）。")
    if not app_control_configured:
        _add(findings, "low", "app_control_not_configured",
             "未检测到 AppLocker 或 WDAC 应用程序控制策略",
             "未发现 SrpV2 策略，也没有活动的 WDAC .cip 策略；应用白名单/黑名单控制未启用。",
             "对高价值终端可按需部署 AppLocker 或 WDAC 策略，先审核后强制执行，避免一次性误拦业务软件。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "applocker_configured": applocker_configured,
        "applocker_types": rows,
        "applocker_audit_only": applocker_audit_only,
        "app_idsvc_start": app_idsvc_start,
        "app_idsvc_label": service_label,
        "wdac_active_policy_count": wdac_count,
        "wdac_dir_present": wdac_dir_present,
        "vulnerable_driver_blocklist": vdb,
        "app_control_configured": app_control_configured,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 AppLocker 策略模式、AppIDSvc 启动类型、WDAC 活动策略文件数量与"
                 "易受攻击驱动阻止列表开关，不读取策略内容、不修改策略、不启停服务、不加载驱动、不联网。"),
    }


def analyze_app_control(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a collected app-control snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("应用控制快照格式无效", [])
    try:
        rust_result = rust_core.tool_analyze("app_control_audit", snapshot)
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
            while len(names) < 50:
                try:
                    names.append(str(winreg.EnumKey(handle, index)))
                except OSError:
                    break
                index += 1
    except FileNotFoundError:
        return []
    except OSError as exc:
        warnings.append(f"枚举{label}失败：{type(exc).__name__}: {exc}")
    return names


def _query_value(winreg: Any, root: Any, subkey: str, name: str,
                 access: int, warnings: list[str], label: str) -> Any:
    try:
        with winreg.OpenKey(root, subkey, 0, access) as handle:
            try:
                value, _kind = winreg.QueryValueEx(handle, name)
                return value
            except OSError:
                return None
    except FileNotFoundError:
        return None
    except OSError as exc:
        warnings.append(f"读取{label}失败：{type(exc).__name__}: {exc}")
        return None


def _collect_app_control() -> dict[str, Any]:
    """Read AppLocker/WDAC/driver-blocklist configuration (read-only)."""
    if os.name != "nt":
        return {"ok": False, "error": "应用控制体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    applocker: list[dict[str, Any]] = []
    for kind in _enum_subkeys(winreg, hklm, _SRP_KEY, access, warnings, "AppLocker 策略"):
        mode = _query_value(winreg, hklm, _SRP_KEY + "\\" + kind, "EnforcementMode",
                            access, warnings, "AppLocker 强制模式")
        applocker.append({"type": kind, "enforcement_mode": mode})
    app_idsvc_start = _query_value(winreg, hklm, _APPIDSVC_KEY, "Start", access,
                                   warnings, "AppIDSvc 服务配置")
    vdb = _query_value(winreg, hklm, _CI_CONFIG_KEY, "VulnerableDriverBlocklistEnable",
                       access, warnings, "漏洞驱动阻止列表配置")
    wdac_count = 0
    wdac_dir_present = False
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    wdac_dir = os.path.join(system_root, _WDAC_REL_DIR)
    try:
        if os.path.isdir(wdac_dir):
            wdac_dir_present = True
            with os.scandir(wdac_dir) as entries:
                for entry in entries:
                    try:
                        if entry.is_file() and entry.name.lower().endswith(".cip"):
                            wdac_count += 1
                            if wdac_count >= 500:
                                break
                    except OSError:
                        continue
    except OSError as exc:
        warnings.append(f"读取 WDAC 策略目录失败：{type(exc).__name__}: {exc}")
    return {
        "ok": True,
        "applocker": applocker,
        "app_idsvc_start": app_idsvc_start,
        "vulnerable_driver_blocklist": vdb,
        "wdac_active_policy_count": wdac_count,
        "wdac_dir_present": wdac_dir_present,
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_app_control(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_app_control
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"应用控制体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("应用控制快照格式无效", [])
    try:
        return analyze_app_control(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"应用控制体检分析失败：{type(exc).__name__}: {exc}", [])

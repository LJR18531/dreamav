"""远程桌面（RDP）安全配置只读体检（原创小工具）。

只读读取以下注册表项，分析 RDP 开关、NLA、安全层与最小加密级别：
- ``HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server``
- ``HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp``
- ``HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services``

本模块**只读**：不修改注册表、不启停服务、不打开端口、不发起网络连接。
Rust 引擎负责判定/聚合；原生库不可用或异常时回退本文件的同语义 Python 实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_TOP_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
_RDP_TCP_KEY = _TOP_KEY + r"\WinStations\RDP-Tcp"
_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
_TOP_NAMES = ("fDenyTSConnections",)
_RDP_NAMES = ("PortNumber", "SecurityLayer", "MinEncryptionLevel",
              "UserAuthentication", "fDisableClip", "fDisableCdm")
_POLICY_NAMES = ("fDenyTSConnections", "UserAuthentication", "SecurityLayer",
                 "MinEncryptionLevel", "DisablePasswordSaving",
                 "fPromptForPassword", "AlwaysPromptForPassword",
                 "fDisableClip", "fDisableCdm")
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}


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
    if value is None or isinstance(value, bool):
        return 1 if value is True else (0 if value is False else None)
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
        "rdp_enabled": None,
        "enabled_source": "unknown",
        "deny_connections": None,
        "port": 3389,
        "port_source": "default",
        "nla_required": None,
        "security_layer": None,
        "security_layer_label": "未知",
        "min_encryption_level": None,
        "min_encryption_label": "未知",
        "clipboard_redirect_disabled": False,
        "drive_redirect_disabled": False,
        "status": "ok",
        "findings": [],
        "finding_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "warnings": warnings or [],
        "generated_at": now,
    }


def _section_int(snapshot: dict[str, Any], section: str, key: str) -> int | None:
    obj = snapshot.get(section)
    if not isinstance(obj, dict):
        return None
    return _to_int(obj.get(key))


def _effective(snapshot: dict[str, Any], sections: tuple[str, ...],
               key: str) -> tuple[int | None, str]:
    for section in sections:
        value = _section_int(snapshot, section, key)
        if value is not None:
            return value, section
    return None, "default"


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
        return _error_result(_clean_text(snapshot.get("error"), 400) or "RDP 安全快照读取失败",
                             warnings, now)
    deny, deny_source = _effective(snapshot, ("policy", "top"), "fDenyTSConnections")
    if deny == 1:
        rdp_enabled: bool | None = False
    elif deny == 0:
        rdp_enabled = True
    else:
        rdp_enabled = None
    enabled_source = deny_source if deny in (0, 1) else "unknown"

    raw_port = _section_int(snapshot, "rdp_tcp", "PortNumber")
    if raw_port is not None and 1 <= raw_port <= 65535:
        port, port_source = raw_port, "configured"
    elif raw_port is None:
        port, port_source = 3389, "default"
    else:
        port, port_source = 3389, "invalid_default"

    nla, _ = _effective(snapshot, ("policy", "rdp_tcp"), "UserAuthentication")
    security_layer, _ = _effective(snapshot, ("policy", "rdp_tcp"), "SecurityLayer")
    min_enc, _ = _effective(snapshot, ("policy", "rdp_tcp"), "MinEncryptionLevel")
    clip, _ = _effective(snapshot, ("policy", "rdp_tcp"), "fDisableClip")
    drive, _ = _effective(snapshot, ("policy", "rdp_tcp"), "fDisableCdm")

    sec_labels = {0: "旧版 RDP 安全层", 1: "协商（Negotiate）", 2: "SSL/TLS"}
    enc_labels = {1: "低", 2: "客户端兼容", 3: "高", 4: "FIPS"}
    findings: list[dict[str, Any]] = []
    if rdp_enabled is not False:
        if nla == 0:
            _add(findings, "medium", "rdp_nla_disabled",
                 "远程桌面未强制网络级身份验证（NLA）",
                 "UserAuthentication=0；未启用 NLA 时，未认证客户端可接触 RDP 登录前攻击面（如历史 BlueKeep 类漏洞）。",
                 "启用“仅允许运行使用网络级别身份验证的远程桌面的计算机连接”（NLA），并限制 3389 仅对可信来源开放。")
        elif nla is not None and nla not in (0, 1):
            _add(findings, "low", "rdp_invalid_nla_setting",
                 "远程桌面 NLA 配置值异常",
                 f"UserAuthentication={nla}，不是有效的 0/1 配置值。",
                 "核对 Terminal Services 策略与 RDP-Tcp 配置，恢复明确的 NLA 开关值。")
        if security_layer == 0:
            _add(findings, "medium", "rdp_legacy_security_layer",
                 "远程桌面使用旧版 RDP 安全层",
                 "SecurityLayer=0（RDP Security Layer），未使用 TLS/SSL 保护 RDP 会话。",
                 "将 RDP 安全层设置为“协商”或“SSL/TLS”（SecurityLayer=1 或 2），并配置有效证书。")
        elif security_layer is not None and security_layer not in (0, 1, 2):
            _add(findings, "low", "rdp_invalid_security_layer",
                 "远程桌面安全层配置值异常",
                 f"SecurityLayer={security_layer}，不是有效的 0/1/2 配置值。",
                 "核对 Terminal Services 策略与 RDP-Tcp 配置，恢复标准安全层。")
        if min_enc == 1:
            _add(findings, "medium", "rdp_low_encryption",
                 "远程桌面最小加密级别过低",
                 "MinEncryptionLevel=1（低），允许弱加密的 RDP 会话。",
                 "将最小加密级别提高到“高”或合适的 FIPS 级别。")
        elif min_enc == 2:
            _add(findings, "low", "rdp_client_compatible_encryption",
                 "远程桌面最小加密级别为客户端兼容",
                 "MinEncryptionLevel=2（客户端兼容），安全性低于“高”。",
                 "如客户端支持，建议将最小加密级别提高到“高”。")
        elif min_enc is not None and min_enc not in (1, 2, 3, 4):
            _add(findings, "low", "rdp_invalid_encryption_setting",
                 "远程桌面最小加密级别配置值异常",
                 f"MinEncryptionLevel={min_enc}，不是有效的 1-4 配置值。",
                 "核对 Terminal Services 策略与 RDP-Tcp 配置，恢复标准加密级别。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "rdp_enabled": rdp_enabled,
        "enabled_source": enabled_source,
        "deny_connections": deny,
        "port": port,
        "port_source": port_source,
        "nla_required": None if nla is None else bool(nla == 1),
        "security_layer": security_layer,
        "security_layer_label": sec_labels.get(security_layer, "未知") if security_layer is not None else "未知",
        "min_encryption_level": min_enc,
        "min_encryption_label": enc_labels.get(min_enc, "未知") if min_enc is not None else "未知",
        "clipboard_redirect_disabled": clip == 1,
        "drive_redirect_disabled": drive == 1,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 RDP 开关、NLA、安全层、最小加密级别与重定向配置，"
                 "不修改注册表、不启停服务、不打开端口、不发起网络连接；"
                 "RDP 已禁用时不产生弱配置告警。"),
    }


def analyze_rdp_security(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a collected RDP snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("RDP 安全快照格式无效", [])
    try:
        rust_result = rust_core.tool_analyze("rdp_security_audit", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _read_values(winreg: Any, root: Any, subkey: str, names: tuple[str, ...],
                 access: int, warnings: list[str], label: str) -> dict[str, Any]:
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
        return values
    except OSError as exc:
        warnings.append(f"读取{label}失败：{type(exc).__name__}: {exc}")
    return values


def _collect_rdp_security() -> dict[str, Any]:
    """Read RDP configuration (read-only). Returns an analysis snapshot."""
    if os.name != "nt":
        return {"ok": False, "error": "RDP 安全体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    top = _read_values(winreg, hklm, _TOP_KEY, _TOP_NAMES, access, warnings, "Terminal Server 配置")
    rdp_tcp = _read_values(winreg, hklm, _RDP_TCP_KEY, _RDP_NAMES, access, warnings,
                           "RDP-Tcp 配置")
    policy = _read_values(winreg, hklm, _POLICY_KEY, _POLICY_NAMES, access, warnings,
                          "Terminal Services 策略")
    return {
        "ok": True,
        "top": top,
        "rdp_tcp": rdp_tcp,
        "policy": policy,
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_rdp_security(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_rdp_security
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"RDP 安全体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("RDP 安全快照格式无效", [])
    try:
        return analyze_rdp_security(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"RDP 安全体检分析失败：{type(exc).__name__}: {exc}", [])

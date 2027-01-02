"""Netlogon 安全通道与域控 LDAP 签名/通道绑定只读体检（原创小工具）。

只读读取：
- ``HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters``：
  ``RequireSignOrSeal``、``SignSecureChannel``、``SealSecureChannel``、
  ``RequireStrongKey``、``DisablePasswordChange``、``MaximumPasswordAge``；
- ``HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters``（仅域控存在）：
  ``LDAPServerIntegrity``（LDAP 签名要求）与 ``LdapEnforceChannelBinding``
  （LDAP 通道绑定强制级别）。

判定要点：
- Netlogon 显式禁用密码更新/签名/加密/强密钥或放宽计算机账户密码周期 -> 高/中关注；
- NTDS 存在（域控制器）但未配置 LDAP 签名/通道绑定，按默认未加固给出高/中关注；
  显式 ``LDAPServerIntegrity=2`` 与 ``LdapEnforceChannelBinding=2`` 为安全基线；
- 未配置的 Netlogon 值按系统安全默认处理，不告警；
- 本模块只读：不修改注册表、不调用 LSA/Netlogon、不访问域控制器、不联网。
Rust 引擎负责判定/聚合；原生库不可用或异常时回退本文件的同语义 Python 实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_NETLOGON_KEY = r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"
_NTDS_KEY = r"SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
_NETLOGON_VALUES = (
    "RequireSignOrSeal",
    "SignSecureChannel",
    "SealSecureChannel",
    "RequireStrongKey",
    "DisablePasswordChange",
    "MaximumPasswordAge",
)
_NTDS_VALUES = ("LDAPServerIntegrity", "LdapEnforceChannelBinding")
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}


def _clean_text(value: Any, limit: int = 400) -> str:
    if value is None:
        return ""
    text = "True" if value is True else ("False" if value is False else str(value))
    return "".join(ch for ch in text if ch >= " " or ch == "\t").strip()[:limit]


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


def _to_bool_opt(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("1", "true", "yes", "on"):
            return True
        if text in ("0", "false", "no", "off"):
            return False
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
        "ok": False, "error": error,
        "netlogon_present": False, "ntds_present": False,
        "require_sign_or_seal": None, "sign_secure_channel": None,
        "seal_secure_channel": None, "require_strong_key": None,
        "disable_password_change": None, "maximum_password_age": None,
        "ldap_server_integrity": None, "ldap_enforce_channel_binding": None,
        "status": "ok", "findings": [], "finding_count": 0,
        "high_count": 0, "medium_count": 0, "low_count": 0,
        "warnings": warnings or [], "generated_at": now,
    }


def _add(findings: list[dict[str, Any]], severity: str, code: str,
         title: str, detail: str, advice: str) -> None:
    findings.append({
        "severity": severity,
        "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code, "title": title, "detail": detail, "advice": advice,
    })


def _section(snapshot: dict[str, Any], name: str) -> dict[str, Any]:
    raw = snapshot.get(name)
    return raw if isinstance(raw, dict) else {}


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "Netlogon/LDAP 快照读取失败",
                             warnings, now)
    netlogon_present = bool(snapshot.get("netlogon_present"))
    ntds_present = bool(snapshot.get("ntds_present"))
    nl = _section(snapshot, "netlogon")
    ntds = _section(snapshot, "ntds")

    require_sign_or_seal = _to_int(nl.get("RequireSignOrSeal"))
    sign = _to_int(nl.get("SignSecureChannel"))
    seal = _to_int(nl.get("SealSecureChannel"))
    strong = _to_int(nl.get("RequireStrongKey"))
    no_pwd = _to_int(nl.get("DisablePasswordChange"))
    max_age = _to_int(nl.get("MaximumPasswordAge"))
    integrity = _to_int(ntds.get("LDAPServerIntegrity"))
    binding = _to_int(ntds.get("LdapEnforceChannelBinding"))

    findings: list[dict[str, Any]] = []
    if no_pwd == 1:
        _add(findings, "high", "netlogon_password_change_disabled",
             "Netlogon 已禁用计算机账户密码更新",
             "Netlogon\\Parameters 的 DisablePasswordChange=1；计算机账户密码不再自动轮换，机器账户凭据泄露后可长期滥用。",
             "将 DisablePasswordChange 恢复为 0（或删除该值），并检查计算机账户密码是否已长期未更新。")
    if require_sign_or_seal == 0:
        _add(findings, "high", "netlogon_require_sign_or_seal_disabled",
             "Netlogon 未要求安全通道签名或加密",
             "Netlogon\\Parameters 的 RequireSignOrSeal=0；域内 Netlogon 安全通道可被降级为不签名/不加密，易被中间人篡改或中继。",
             "将 RequireSignOrSeal 恢复为 1，并确认 SignSecureChannel 与 SealSecureChannel 同为 1。")
    if sign == 0:
        _add(findings, "high", "netlogon_signing_disabled",
             "Netlogon 安全通道签名已关闭",
             "Netlogon\\Parameters 的 SignSecureChannel=0；安全通道流量缺少完整性校验。",
             "将 SignSecureChannel 设为 1，并核查组策略安全选项“数字签名安全通道数据”。")
    if seal == 0:
        _add(findings, "high", "netlogon_sealing_disabled",
             "Netlogon 安全通道加密已关闭",
             "Netlogon\\Parameters 的 SealSecureChannel=0；安全通道流量未加密，可能泄露认证与目录数据。",
             "将 SealSecureChannel 设为 1，并核查组策略安全选项“加密安全通道数据”。")
    if strong == 0:
        _add(findings, "medium", "netlogon_strong_key_not_required",
             "Netlogon 未要求强密钥",
             "Netlogon\\Parameters 的 RequireStrongKey=0；安全通道可协商较弱的会话密钥。",
             "将 RequireStrongKey 设为 1，并保持 RequireSignOrSeal/SignSecureChannel/SealSecureChannel 开启。")
    if max_age is not None and max_age > 30:
        _add(findings, "medium", "netlogon_password_age_excessive",
             "计算机账户密码最大周期过长",
             f"Netlogon\\Parameters 的 MaximumPasswordAge={max_age} 天，超过默认 30 天；机器账户密码长期不轮换会增加凭据滥用窗口。",
             "如无特殊兼容需求，将 MaximumPasswordAge 恢复为 30 天或更短。")

    if ntds_present and integrity is None:
        _add(findings, "high", "ldap_signing_not_configured",
             "域控制器未配置 LDAP 签名要求",
             "检测到 NTDS\\Parameters 但未设置 LDAPServerIntegrity；默认不要求 LDAP 签名，域内 LDAP 会话易被反射/中继。",
             "将 LDAPServerIntegrity 设为 2（要求 LDAP 签名），并在启用前确认所有客户端支持签名。")
    elif integrity is not None and integrity != 2:
        _add(findings, "high", "ldap_signing_not_required",
             "域控制器 LDAP 签名未设为“要求”",
             f"NTDS\\Parameters 的 LDAPServerIntegrity={integrity}（1 表示不要求、2 表示要求）；未强制签名时 LDAP 流量可被中继或篡改。",
             "将 LDAPServerIntegrity 设为 2，并遵循 Microsoft 的 LDAP 签名加固推进步骤。")
    if ntds_present and binding is None:
        _add(findings, "medium", "ldap_channel_binding_not_configured",
             "域控制器未配置 LDAP 通道绑定",
             "检测到 NTDS\\Parameters 但未设置 LdapEnforceChannelBinding；默认从不强制通道绑定，难以防御 NTLM 中继类 LDAP 攻击。",
             "优先将 LdapEnforceChannelBinding 设为 2（始终强制），过渡期可评估设为 1。")
    elif binding == 1:
        _add(findings, "medium", "ldap_channel_binding_when_supported",
             "域控制器仅在支持时强制 LDAP 通道绑定",
             "NTDS\\Parameters 的 LdapEnforceChannelBinding=1；不支持通道绑定的客户端仍可绕过强制。",
             "在客户端兼容性确认后，将 LdapEnforceChannelBinding 提升为 2（始终强制）。")
    elif binding is not None and binding != 2:
        _add(findings, "high", "ldap_channel_binding_disabled",
             "域控制器未强制 LDAP 通道绑定",
             f"NTDS\\Parameters 的 LdapEnforceChannelBinding={binding}（0 表示从不强制）；LDAP 会话易受 NTLM 中继攻击。",
             "将 LdapEnforceChannelBinding 设为 2，并核查域内审计/中继防护策略。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "netlogon_present": netlogon_present,
        "ntds_present": ntds_present,
        "require_sign_or_seal": require_sign_or_seal,
        "sign_secure_channel": sign,
        "seal_secure_channel": seal,
        "require_strong_key": strong,
        "disable_password_change": no_pwd,
        "maximum_password_age": max_age,
        "ldap_server_integrity": integrity,
        "ldap_enforce_channel_binding": binding,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high, "medium_count": medium, "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 Netlogon 安全通道签名/加密/强密钥/计算机账户密码更新设置，"
                 "以及域控制器 NTDS 的 LDAP 签名与通道绑定配置；未配置的 Netlogon 值按系统安全默认处理，"
                 "NTDS 存在但未配置签名/通道绑定时按默认未加固提示；不修改注册表、不调用 LSA/Netlogon、"
                 "不访问域控制器、不联网。"),
    }


def analyze_netlogon_ldap(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a Netlogon/NTDS snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("Netlogon/LDAP 快照格式无效", [])
    try:
        rust_result = rust_core.tool_analyze("netlogon_ldap_audit", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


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
            return True, values
    except FileNotFoundError:
        return False, values
    except OSError as exc:
        warnings.append(f"读取{label}失败：{type(exc).__name__}: {exc}")
        return False, values


def _collect_netlogon_ldap() -> dict[str, Any]:
    """Read Netlogon and NTDS parameters (read-only)."""
    if os.name != "nt":
        return {"ok": False, "error": "Netlogon/LDAP 体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    netlogon_present, nl = _read_values(
        winreg, hklm, _NETLOGON_KEY, _NETLOGON_VALUES, access, warnings, "Netlogon 参数")
    ntds_present, ntds = _read_values(
        winreg, hklm, _NTDS_KEY, _NTDS_VALUES, access, warnings, "NTDS 参数")
    return {
        "ok": True,
        "netlogon_present": netlogon_present,
        "netlogon": nl,
        "ntds_present": ntds_present,
        "ntds": ntds,
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_netlogon_ldap(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_netlogon_ldap
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"Netlogon/LDAP 体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("Netlogon/LDAP 快照格式无效", [])
    try:
        return analyze_netlogon_ldap(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"Netlogon/LDAP 体检分析失败：{type(exc).__name__}: {exc}", [])

"""Windows 防火墙配置文件开关只读体检（原创小工具）。

只读读取域 / 专用 / 公用三个 Windows 防火墙配置文件（FirewallPolicy）的：
- 本地策略：``HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\{DomainProfile,StandardProfile,PublicProfile}``；
- 组策略：``HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\{DomainProfile,StandardProfile,PublicProfile}``。

判定要点：
- ``EnableFirewall=0`` 且未被组策略覆盖为启用 -> 高关注“防火墙已关闭”；
- ``EnableFirewall=1`` 但 ``DefaultInboundAction=0``（默认允许入站）-> 高关注；
- ``DisableNotifications=1`` 且防火墙启用 -> 低关注提示；
- 组策略值优先于本地值；未配置项按 Windows 默认处理，不告警；显式安全值（启用 + 默认阻止入站）不告警。

本模块**只读**：不修改防火墙配置、不启停服务、不调用 netsh/PowerShell、不读写共享规则、不联网。
Rust 引擎负责判定/聚合；原生库不可用或异常时回退本文件的同语义 Python 实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_PROFILES = (
    ("domain", "域", "DomainProfile"),
    ("private", "专用", "StandardProfile"),
    ("public", "公用", "PublicProfile"),
)
_VALUES = (
    "EnableFirewall",
    "DefaultInboundAction",
    "DefaultOutboundAction",
    "DisableNotifications",
    "AllowLocalPolicyMerge",
    "AllowLocalIpsecPolicyMerge",
)
_LOCAL_BASE = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
_POLICY_BASE = r"SOFTWARE\Policies\Microsoft\WindowsFirewall"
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
        "profiles": [],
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


def _section(snapshot: dict[str, Any], name: str) -> dict[str, Any]:
    raw = snapshot.get(name)
    return raw if isinstance(raw, dict) else {}


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "防火墙配置文件快照读取失败",
                             warnings, now)

    source_profiles = _section(snapshot, "profiles")
    rows: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for pid, label, _registry_name in _PROFILES:
        entry = source_profiles.get(pid)
        entry = entry if isinstance(entry, dict) else {}
        local = entry.get("local") if isinstance(entry.get("local"), dict) else {}
        policy = entry.get("policy") if isinstance(entry.get("policy"), dict) else {}

        local_enable = _to_int(local.get("EnableFirewall"))
        policy_enable = _to_int(policy.get("EnableFirewall"))
        if policy_enable is not None:
            enable_effective, enable_source = policy_enable, "policy"
        elif local_enable is not None:
            enable_effective, enable_source = local_enable, "local"
        else:
            enable_effective, enable_source = None, "default"

        local_inbound = _to_int(local.get("DefaultInboundAction"))
        policy_inbound = _to_int(policy.get("DefaultInboundAction"))
        if policy_inbound is not None:
            inbound_effective, inbound_source = policy_inbound, "policy"
        elif local_inbound is not None:
            inbound_effective, inbound_source = local_inbound, "local"
        else:
            inbound_effective, inbound_source = None, "default"

        local_notify = _to_int(local.get("DisableNotifications"))
        policy_notify = _to_int(policy.get("DisableNotifications"))
        if policy_notify is not None:
            notify_effective, notify_source = policy_notify, "policy"
        elif local_notify is not None:
            notify_effective, notify_source = local_notify, "local"
        else:
            notify_effective, notify_source = None, "default"

        row = {
            "profile": pid,
            "label": label,
            "local_enable_firewall": local_enable,
            "policy_enable_firewall": policy_enable,
            "firewall_enabled": enable_effective,
            "firewall_enabled_source": enable_source,
            "local_default_inbound_action": local_inbound,
            "policy_default_inbound_action": policy_inbound,
            "default_inbound_action": inbound_effective,
            "default_inbound_action_source": inbound_source,
            "notifications_disabled": notify_effective,
            "notifications_disabled_source": notify_source,
        }
        rows.append(row)

        if enable_effective == 0:
            _add(findings, "high", f"firewall_disabled_{pid}",
                 f"{label}配置文件防火墙已关闭",
                 f"{label}配置文件 EnableFirewall=0（来源：{enable_source}；本地={local_enable if local_enable is not None else '未配置'}、"
                 f"策略={policy_enable if policy_enable is not None else '未配置'}）；入站连接不再由 Windows 防火墙过滤。",
                 f"在 Windows 安全中心或组策略中为{label}配置文件启用防火墙，并确认没有第三方策略覆盖。")
            continue

        if enable_effective == 1 and inbound_effective == 0:
            _add(findings, "high", f"firewall_inbound_allow_{pid}",
                 f"{label}配置文件默认允许入站",
                 f"{label}配置文件 DefaultInboundAction=0（来源：{inbound_source}）；防火墙默认放行入站连接，"
                 "即使防火墙处于启用状态也等同于未建立默认拒绝边界。",
                 f"将{label}配置文件默认入站操作恢复为“阻止”（DefaultInboundAction=1），仅按需放行具体程序和端口。")

        if enable_effective == 1 and notify_effective == 1:
            _add(findings, "low", f"firewall_notifications_disabled_{pid}",
                 f"{label}配置文件已关闭防火墙通知",
                 f"{label}配置文件 DisableNotifications=1（来源：{notify_source}）；防火墙拦截或异常时不显示通知，可能掩盖攻击。",
                 f"将{label}配置文件 DisableNotifications 恢复为 0，保留拦截通知。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "profiles": rows,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取域/专用/公用防火墙配置文件的启用开关、默认入站动作与通知开关，组策略优先于本地值；"
                 "未配置项按系统默认处理，不修改防火墙配置、不启停服务、不调用 netsh/PowerShell、不联网。"),
    }


def analyze_firewall_profile(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a collected firewall profile snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("防火墙配置文件快照格式无效", [])
    try:
        rust_result = rust_core.tool_analyze("firewall_profile_audit", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _read_values(winreg: Any, root: Any, subkey: str, access: int,
                 warnings: list[str], label: str) -> dict[str, Any]:
    values: dict[str, Any] = {name: None for name in _VALUES}
    try:
        with winreg.OpenKey(root, subkey, 0, access) as handle:
            for name in _VALUES:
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


def _collect_firewall_profile() -> dict[str, Any]:
    """Read firewall profile values (read-only). Returns an analysis snapshot."""
    if os.name != "nt":
        return {"ok": False, "error": "防火墙配置文件体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    profiles: dict[str, Any] = {}
    for pid, label, registry_name in _PROFILES:
        local_key = f"{_LOCAL_BASE}\\{registry_name}"
        policy_key = f"{_POLICY_BASE}\\{registry_name}"
        profiles[pid] = {
            "local": _read_values(winreg, hklm, local_key, access, warnings,
                                  f"{label}防火墙本地配置"),
            "policy": _read_values(winreg, hklm, policy_key, access, warnings,
                                   f"{label}防火墙组策略"),
        }
    return {
        "ok": True,
        "profiles": profiles,
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_firewall_profile(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_firewall_profile
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"防火墙配置文件体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("防火墙配置文件快照格式无效", [])
    try:
        return analyze_firewall_profile(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"防火墙配置文件体检分析失败：{type(exc).__name__}: {exc}", [])

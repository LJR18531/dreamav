"""名称解析安全体检：LLMNR / NetBIOS over TCP/IP / mDNS（原创只读小工具）。

只读读取：
- LLMNR 组策略 ``HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient`` 的
  ``EnableMulticast``（0 禁用、1 启用）；
- mDNS 配置 ``HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters`` 的
  ``EnableMdns``（0 禁用、1 启用）；
- NetBIOS over TCP/IP 各接口
  ``HKLM\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\\Tcpip_*``
  的 ``NetbiosOptions``（0 随 DHCP、1 启用、2 禁用）。

低误报约束：未配置项按 Windows 默认处理，不告警；仅对显式启用 LLMNR/mDNS、
接口显式启用 NetBIOS 或取值异常给出低关注提示。本模块**只读**：不修改注册表
或网络适配器、不发送 LLMNR/mDNS 查询、不访问网络；``snapshot`` 与 ``collector``
可注入。Rust 负责判定/聚合/排序；原生库不可用或异常时回退本文件同语义实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
_DNSCACHE_KEY = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters"
_NETBT_INTERFACES = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces"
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
        "llmnr_policy": None, "llmnr_state": "unknown",
        "mdns_value": None, "mdns_state": "unknown",
        "netbios_enabled_count": 0, "netbios_disabled_count": 0,
        "netbios_default_count": 0,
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


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "名称解析体检快照读取失败",
                             warnings, now)
    findings: list[dict[str, Any]] = []

    llmnr_policy: int | None = None
    llmnr_state = "not_configured"
    if "llmnr_policy" in snapshot and snapshot.get("llmnr_policy") is not None:
        raw_llmnr = snapshot.get("llmnr_policy")
        llmnr_policy = _to_int(raw_llmnr)
        if llmnr_policy == 0:
            llmnr_state = "disabled"
        elif llmnr_policy == 1:
            llmnr_state = "enabled"
            _add(findings, "low", "llmnr_enabled",
                 "LLMNR 组策略显式启用",
                 "DNSClient\\EnableMulticast=1；LLMNR 组播名称解析可被同网段攻击者伪造响应进行名称投毒。",
                 "如无必须依赖 LLMNR 的旧应用，将 DNSClient\\EnableMulticast 设为 0（禁用 LLMNR）。")
        else:
            llmnr_state = "invalid"
            _add(findings, "low", "llmnr_policy_invalid_value",
                 "LLMNR 策略取值无法识别",
                 f"DNSClient\\EnableMulticast={_clean_text(raw_llmnr, 120)} 无法识别为 0/1。",
                 "将 DNSClient\\EnableMulticast 设为 0（禁用 LLMNR）或删除该值以使用默认策略。")

    mdns_value: int | None = None
    mdns_state = "not_configured"
    if "mdns_value" in snapshot and snapshot.get("mdns_value") is not None:
        raw_mdns = snapshot.get("mdns_value")
        mdns_value = _to_int(raw_mdns)
        if mdns_value == 0:
            mdns_state = "disabled"
        elif mdns_value == 1:
            mdns_state = "enabled"
            _add(findings, "low", "mdns_enabled",
                 "mDNS 组播名称解析显式启用",
                 "Dnscache\\Parameters\\EnableMdns=1；mDNS 可在本地网络广播主机名与服务信息，扩大局域网暴露面。",
                 "如无本地 mDNS 设备发现需求，将 Dnscache\\Parameters\\EnableMdns 设为 0 或删除该值使用系统默认。")
        else:
            mdns_state = "invalid"
            _add(findings, "low", "mdns_value_invalid_value",
                 "mDNS 配置取值无法识别",
                 f"Dnscache\\Parameters\\EnableMdns={_clean_text(raw_mdns, 120)} 无法识别为 0/1。",
                 "将 Dnscache\\Parameters\\EnableMdns 设为 0（禁用）或删除该值使用系统默认。")

    enabled_names: list[str] = []
    invalid_names: list[str] = []
    disabled_count = 0
    default_count = 0
    interfaces = snapshot.get("netbios_interfaces")
    if isinstance(interfaces, list):
        for item in interfaces:
            if not isinstance(item, dict):
                continue
            iface_name = _clean_text(item.get("name"), 120)
            label = iface_name or "未命名接口"
            raw_opt = item.get("options")
            if raw_opt is None:
                default_count += 1
                continue
            parsed = _to_int(raw_opt)
            if parsed == 1:
                enabled_names.append(label)
            elif parsed == 2:
                disabled_count += 1
            elif parsed == 0:
                default_count += 1
            else:
                invalid_names.append(label)

    if enabled_names:
        total = len(enabled_names)
        preview = "、".join(enabled_names[:8])
        suffix = " 等" if total > len(enabled_names[:8]) else ""
        _add(findings, "low", "netbios_explicitly_enabled",
             "NetBIOS over TCP/IP 在部分接口显式启用",
             f"NetBT\\Parameters\\Interfaces 中有 {total} 个接口 NetbiosOptions=1（显式启用）：{preview}{suffix}。",
             "如无旧版局域网 NetBIOS 应用需求，将相关接口的 NetbiosOptions 设为 2（禁用）或 0（随 DHCP 配置）。")
    if invalid_names:
        total = len(invalid_names)
        preview = "、".join(invalid_names[:8])
        suffix = " 等" if total > len(invalid_names[:8]) else ""
        _add(findings, "low", "netbios_options_invalid_value",
             "NetBIOS 接口配置取值无法识别",
             f"NetBT\\Parameters\\Interfaces 中有 {total} 个接口 NetbiosOptions 非 0/1/2：{preview}{suffix}。",
             "将 NetbiosOptions 设为 0/1/2，或删除异常值后复查网络适配器配置。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "llmnr_policy": llmnr_policy,
        "llmnr_state": llmnr_state,
        "mdns_value": mdns_value,
        "mdns_state": mdns_state,
        "netbios_enabled_count": len(enabled_names),
        "netbios_disabled_count": disabled_count,
        "netbios_default_count": default_count,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 LLMNR 组策略（DNSClient\\EnableMulticast）、mDNS 配置（Dnscache\\Parameters\\EnableMdns）"
                 "与 NetBT 接口 NetbiosOptions；未配置项按系统默认不告警，仅对显式启用/异常配置给出低关注提示；"
                 "不修改注册表或网络适配器、不发送 LLMNR/mDNS 查询、不访问网络。"),
    }


def analyze_name_resolution(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a name-resolution snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("名称解析体检快照格式无效", [])
    try:
        result = rust_core.tool_analyze("name_resolution_audit", snapshot)
        if isinstance(result, dict):
            return result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _read_value(winreg: Any, root: Any, path: str, name: str, access: int,
                warnings: list[str], label: str) -> Any:
    try:
        with winreg.OpenKey(root, path, 0, access) as handle:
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


def _collect_netbios(winreg: Any, access: int, warnings: list[str]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _NETBT_INTERFACES, 0, access) as parent:
            index = 0
            while index < 256:
                try:
                    name = winreg.EnumKey(parent, index)
                except OSError:
                    break
                index += 1
                path = _NETBT_INTERFACES + "\\" + name
                options = _read_value(winreg, winreg.HKEY_LOCAL_MACHINE, path,
                                      "NetbiosOptions", access, warnings, "NetBIOS 接口配置")
                entries.append({"name": name, "options": options})
    except FileNotFoundError:
        pass
    except OSError as exc:
        warnings.append(f"读取 NetBIOS 接口列表失败：{type(exc).__name__}: {exc}")
    return entries


def _collect_name_resolution() -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "名称解析体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    return {
        "ok": True,
        "llmnr_policy": _read_value(winreg, hklm, _POLICY_KEY, "EnableMulticast",
                                    access, warnings, "LLMNR 组策略"),
        "mdns_value": _read_value(winreg, hklm, _DNSCACHE_KEY, "EnableMdns",
                                  access, warnings, "mDNS 配置"),
        "netbios_interfaces": _collect_netbios(winreg, access, warnings),
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_name_resolution(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_name_resolution
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"名称解析体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("名称解析体检快照格式无效", [])
    try:
        return analyze_name_resolution(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"名称解析体检分析失败：{type(exc).__name__}: {exc}", [])

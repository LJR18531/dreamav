"""网络体检与可确认修复（原创实现，借鉴同类小工具「断网修复」的功能面）。

只读诊断聚合：
- 本机 IPv4 地址、默认路由、ARP 邻居（复用 ``network_route_guard``）；
- DHCP 租约与局域网 DHCP 异常（复用 ``dhcp_guard``）；
- DNS/NRPT/DoH、hosts、系统代理/PAC/Winsock LSP/NSP、协议栈与网络提供程序
  （复用已有只读巡检模块，不重复实现规则）；
- DHCP Client / DNS Client 等网络关键服务的启动类型（注册表只读）。

修复动作必须显式确认（``confirm=True``），默认返回待确认计划、绝不执行命令或修改设置：
- ``flush_dns``：执行固定命令 ``ipconfig /flushdns``，不改持久配置；
- ``renew_dhcp``：执行固定命令 ``ipconfig /renew [适配器名]``，短暂刷新 DHCP 租约；
- ``reset_proxy``：先把当前用户代理/PAC 值备份到 JSON，再关闭当前用户代理并清除
  ProxyServer/AutoConfigURL（可手动恢复备份）；不触碰机器级 WinHTTP 代理。

本模块不执行 netsh 重置（可能需要重启且影响 VPN/静态配置）、不自动重启网卡、
不修改 DNS/路由/LSP/hosts；这些仅在诊断结果中给出人工处理建议，避免误修复扩大断网范围。
"""
from __future__ import annotations

import ctypes
import json
import locale
import os
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "invalid": 1, "none": 0}
STATUS_RANK = {"info": 0, "ok": 1, "warn": 2, "error": 3, "unknown": 1}
STATUS_LABEL = {"ok": "正常", "warn": "需要关注", "error": "异常", "info": "提示", "unknown": "未知"}
ACTION_IDS = ("flush_dns", "renew_dhcp", "reset_proxy")
_CRITICAL_SERVICES = {"Dhcp", "Dnscache", "NlaSvc", "nsi"}
_SERVICE_LABELS = {
    "Dhcp": "DHCP 客户端 (Dhcp)",
    "Dnscache": "DNS 客户端 (Dnscache)",
    "NlaSvc": "网络位置感知 (NlaSvc)",
    "NetMan": "网络连接 (NetMan)",
    "nsi": "网络存储接口 (nsi)",
    "Wcmsvc": "Windows 连接管理器 (Wcmsvc)",
}
_START_LABELS = {0: "引导启动", 1: "系统启动", 2: "自动", 3: "手动", 4: "禁用"}


def _safe_audit(fn: Callable[..., dict[str, Any]], **kwargs: Any) -> dict[str, Any]:
    try:
        result = fn(**kwargs)
        if isinstance(result, dict):
            return result
        return {"ok": False, "error": "巡检返回格式无效", "items": []}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "items": []}


def _items_of(result: dict[str, Any] | None, limit: int = 200) -> list[dict[str, Any]]:
    if not isinstance(result, dict):
        return []
    rows = result.get("items")
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, dict)][:limit]


def _row_severity(row: dict[str, Any]) -> str:
    sev = str(row.get("severity") or row.get("risk") or "none").strip().lower()
    return sev if sev in SEVERITY_RANK else "none"


def _row_reason(row: dict[str, Any]) -> str:
    text = str(row.get("risk_reason") or "").strip()
    if text:
        return text
    reasons = row.get("reasons")
    if isinstance(reasons, list):
        return "；".join(str(x) for x in reasons if x)
    return str(reasons or row.get("detail") or "")


def read_network_service_states() -> list[dict[str, Any]]:
    """只读读取网络关键服务启动类型（Windows 注册表）。"""
    if os.name != "nt":
        return []
    try:
        import winreg
    except ImportError:
        return []
    rows: list[dict[str, Any]] = []
    for name in _SERVICE_LABELS:
        start: int | None = None
        error = ""
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                rf"SYSTEM\CurrentControlSet\Services\{name}", 0, winreg.KEY_READ) as key:
                value, _kind = winreg.QueryValueEx(key, "Start")
                start = int(value)
        except FileNotFoundError:
            error = "not_found"
        except OSError as exc:
            error = f"{type(exc).__name__}: {exc}"
        rows.append({"name": name, "label": _SERVICE_LABELS[name], "start": start, "error": error})
    return rows


def _normalize_service_states(raw: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if isinstance(raw, dict):
        iterable = []
        for name, value in raw.items():
            if isinstance(value, dict):
                iterable.append({"name": name, **value})
            else:
                iterable.append({"name": name, "start": value})
    elif isinstance(raw, list):
        iterable = [x for x in raw if isinstance(x, dict)]
    else:
        iterable = []
    seen: set[str] = set()
    for row in iterable:
        name = str(row.get("name") or "").strip()
        if not name:
            continue
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        start_raw = row.get("start")
        try:
            start = int(start_raw) if start_raw is not None else None
        except (TypeError, ValueError):
            start = None
        rows.append({
            "name": name,
            "label": str(row.get("label") or _SERVICE_LABELS.get(name) or name),
            "start": start,
            "error": str(row.get("error") or ("" if start is not None else "missing")),
        })
    return rows


def _check_service(service: dict[str, Any], *, critical: bool | None = None) -> tuple[str, str]:
    name = str(service.get("name") or "")
    if critical is None:
        critical = name in _CRITICAL_SERVICES or name in {n.lower() for n in _CRITICAL_SERVICES}
    label = str(service.get("label") or name)
    start = service.get("start")
    if start is None:
        return "unknown", f"未读取到 {label} 的启动类型（{service.get('error') or '未知原因'}）"
    if start == 4:
        return ("error" if critical else "warn"), f"{label} 已被禁用（Start=4），可能导致网络获取/解析失败"
    if start == 3 and critical:
        return "warn", f"{label} 启动类型为手动（Start=3），开机可能未及时启动"
    if start in (0, 1, 2):
        return "ok", f"{label} 启动类型：{_START_LABELS.get(start, start)}"
    return "unknown", f"{label} 启动类型值异常：{start}"


def _make_check(check_id: str, title: str, status: str, detail: str,
                advice: str = "", *, evidence: list[Any] | None = None) -> dict[str, Any]:
    return {
        "id": check_id,
        "title": title,
        "status": status,
        "status_label": STATUS_LABEL.get(status, status),
        "detail": detail,
        "advice": advice,
        "evidence": evidence or [],
    }


def _summarize_rows(rows: list[dict[str, Any]], limit: int = 5) -> str:
    parts = []
    for row in rows[:limit]:
        name = str(row.get("name") or row.get("value") or row.get("kind") or "").strip()
        reason = _row_reason(row)
        if reason:
            parts.append(f"{name}：{reason}" if name else reason)
        elif name:
            parts.append(name)
    return "；".join(parts)


def _collect_interface_items(routes: dict[str, Any] | None) -> list[dict[str, Any]]:
    return [row for row in _items_of(routes, 2000)
            if row.get("kind") == "interface_address" and _row_severity(row) != "invalid"
            and str(row.get("ip") or "").strip()]


def _normalize_adapter_name(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) > 128 or any(ch in text for ch in "\r\n\x00"):
        raise ValueError("适配器名称长度超限或包含非法字符")
    return text


def _decode_command_output(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
        candidates = ["utf-8", locale.getpreferredencoding(False) or "", "gbk", "mbcs"]
        for enc in candidates:
            if not enc:
                continue
            try:
                return data.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue
        return data.decode("utf-8", errors="replace")
    return str(raw)


def _run_command(cmd: list[str], timeout: float) -> dict[str, Any]:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=flags,
                              shell=False)
    except subprocess.TimeoutExpired:
        return {"code": -1, "stdout": "", "stderr": f"命令执行超时（{int(timeout)} 秒）", "timed_out": True}
    except OSError as exc:
        return {"code": -1, "stdout": "", "stderr": f"{type(exc).__name__}: {exc}", "timed_out": False}
    return {
        "code": int(proc.returncode),
        "stdout": _decode_command_output(proc.stdout),
        "stderr": _decode_command_output(proc.stderr),
        "timed_out": False,
    }


def _refresh_internet_options() -> None:
    try:
        wininet = ctypes.WinDLL("wininet", use_last_error=True)
        wininet.InternetSetOptionW.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong]
        wininet.InternetSetOptionW.restype = ctypes.c_int
        wininet.InternetSetOptionW(None, 39, None, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(None, 37, None, 0)  # INTERNET_OPTION_REFRESH
    except Exception:  # noqa: BLE001 - 刷新通知是尽力而为
        pass


def _reset_user_proxy(backup_dir: str | os.PathLike[str] | None) -> dict[str, Any]:
    """备份当前用户代理后关闭 IE/系统代理并清除 PAC；仅 HKCU。"""
    if os.name != "nt":
        return {"ok": False, "error": "重置当前用户代理仅支持 Windows"}
    if backup_dir is None:
        return {"ok": False, "error": "未指定代理设置备份目录，已中止修改"}
    import winreg

    subkey = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    names = ("ProxyEnable", "ProxyServer", "AutoConfigURL", "ProxyOverride")
    snapshot: dict[str, Any] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
            for name in names:
                try:
                    value, kind = winreg.QueryValueEx(key, name)
                    snapshot[name] = {"value": value, "type": int(kind)}
                except FileNotFoundError:
                    continue
    except OSError as exc:
        return {"ok": False, "error": f"读取当前用户代理配置失败：{type(exc).__name__}: {exc}"}

    backup_path = ""
    if backup_dir is not None:
        directory = Path(backup_dir)
        try:
            directory.mkdir(parents=True, exist_ok=True)
            stamp = time.strftime("%Y%m%d_%H%M%S", time.localtime())
            candidates = [directory / f"proxy_backup_{stamp}.json"]
            for i in range(1, 100):
                if candidates[-1].exists():
                    candidates[-1] = directory / f"proxy_backup_{stamp}_{i:02d}.json"
                else:
                    break
            target = candidates[-1]
            payload = {"version": 1, "created_at": time.time(), "subkey": subkey, "values": snapshot}
            target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            backup_path = str(target)
        except OSError as exc:
            return {"ok": False, "error": f"备份当前用户代理配置失败，已中止修改：{type(exc).__name__}: {exc}"}

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
    except OSError as exc:
        return {"ok": False, "error": f"关闭当前用户代理失败：{type(exc).__name__}: {exc}", "backup_path": backup_path}
    deleted: list[str] = []
    for name in ("ProxyServer", "AutoConfigURL"):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, name)
            deleted.append(name)
        except FileNotFoundError:
            continue
        except OSError as exc:
            return {"ok": False, "error": f"清除 {name} 失败：{type(exc).__name__}: {exc}",
                    "backup_path": backup_path}
    _refresh_internet_options()
    return {"ok": True, "executed": True, "deleted": deleted, "backup_path": backup_path,
            "previous": {k: v.get("value") for k, v in snapshot.items()},
            "note": "仅关闭当前用户代理并清除 ProxyServer/AutoConfigURL，已先备份原值；"
                    "机器级 WinHTTP 代理与其他用户设置未改动。"}


def diagnose_network(*, routes: dict[str, Any] | None = None,
                     dns: dict[str, Any] | None = None,
                     hosts: dict[str, Any] | None = None,
                     config: dict[str, Any] | None = None,
                     stack: dict[str, Any] | None = None,
                     dhcp: dict[str, Any] | None = None,
                     services: Any = None,
                     limit: int = 20) -> dict[str, Any]:
    """聚合只读网络体检结果并返回检查项、安全线索与可确认修复建议。"""
    # 延迟导入避免循环依赖，也便于离线测试只传部分结果。
    from . import (
        dhcp_guard,
        dns_guard,
        hosts_guard,
        net_config_guard,
        network_route_guard,
        network_stack_guard,
    )

    if routes is None:
        routes = _safe_audit(network_route_guard.audit_network_routes, limit=1000, include_clean=True)
    if dns is None:
        dns = _safe_audit(dns_guard.audit_dns_settings, limit=200, include_clean=False)
    if hosts is None:
        hosts = _safe_audit(hosts_guard.audit_hosts)
    if config is None:
        config = _safe_audit(net_config_guard.audit_network_settings, limit=200, include_clean=False)
    if stack is None:
        stack = _safe_audit(network_stack_guard.audit_network_stack, limit=200, include_clean=False)
    if dhcp is None:
        dhcp = _safe_audit(dhcp_guard.audit_dhcp, limit=200)
    service_rows = _normalize_service_states(
        read_network_service_states() if services is None else services)
    try:
        limit = max(1, min(100, int(limit)))
    except (TypeError, ValueError):
        limit = 20

    checks: list[dict[str, Any]] = []
    advisories: list[dict[str, Any]] = []

    def add_advisory(source: str, row: dict[str, Any]) -> None:
        sev = _row_severity(row)
        if sev in ("none", "invalid"):
            return
        advisories.append({
            "source": source,
            "kind": str(row.get("kind") or ""),
            "kind_label": str(row.get("kind_label") or row.get("kind") or ""),
            "name": str(row.get("name") or ""),
            "location": str(row.get("location") or ""),
            "severity": sev,
            "reason": _row_reason(row),
        })

    # ---- 1) 接口 IPv4 与 DHCP
    route_ok = isinstance(routes, dict) and routes.get("ok") is not False
    addr_items = _collect_interface_items(routes)
    addresses = [str(row.get("ip") or "").strip() for row in addr_items]
    valid_addresses = [ip for ip in addresses if not ip.startswith("169.254.") and not ip.startswith("127.")]
    apipa_addresses = [ip for ip in addresses if ip.startswith("169.254.")]
    route_count = routes.get("routes_count") if isinstance(routes, dict) else None
    if route_count is None:
        route_count = sum(1 for row in _items_of(routes, 2000) if row.get("kind") == "default_route")

    dhcp_items = _items_of(dhcp, 500)
    dhcp_high = [r for r in dhcp_items if _row_severity(r) in ("critical", "high")]
    dhcp_medium = [r for r in dhcp_items if _row_severity(r) == "medium"]
    dhcp_enabled_count = int(dhcp.get("dhcp_enabled_count") or 0) if isinstance(dhcp, dict) else 0
    if dhcp_enabled_count == 0:
        dhcp_enabled_count = sum(1 for r in dhcp_items if r.get("kind") == "interface_lease" and r.get("dhcp_enabled"))

    if not route_ok:
        checks.append(_make_check("ipv4_address", "IPv4 地址", "unknown",
                                  f"路由/接口只读巡检不可用：{routes.get('error') if isinstance(routes, dict) else '无结果'}",
                                  "可稍后重试；若系统网络异常请先检查网卡与驱动状态。"))
    elif not addresses:
        checks.append(_make_check("ipv4_address", "IPv4 地址", "error",
                                  "未检测到任何有效 IPv4 地址（网卡未连接、被禁用或 DHCP 未获取地址）。",
                                  "检查网线/Wi-Fi 连接，确认网卡已启用，再尝试重新获取 DHCP 租约。"))
    elif not valid_addresses:
        checks.append(_make_check("ipv4_address", "IPv4 地址", "error",
                                  f"仅获取到 APIPA 自动私有地址：{', '.join(apipa_addresses[:5])}，未能从 DHCP 获得有效地址。",
                                  "检查路由器/DHCP 服务器是否正常，尝试重新获取 DHCP 租约。"))
    else:
        detail = f"检测到 IPv4 地址：{', '.join(valid_addresses[:6])}"
        if apipa_addresses:
            detail += f"；另有 APIPA 地址：{', '.join(apipa_addresses[:3])}"
        checks.append(_make_check("ipv4_address", "IPv4 地址", "ok", detail))

    if dhcp is None or not isinstance(dhcp, dict) or dhcp.get("ok") is False:
        checks.append(_make_check("dhcp_lease", "DHCP 租约", "unknown",
                                  f"DHCP 只读巡检不可用：{dhcp.get('error') if isinstance(dhcp, dict) else '无结果'}"))
    elif dhcp_high or dhcp_medium:
        rows = dhcp_high + dhcp_medium
        status = "error" if dhcp_high else "warn"
        checks.append(_make_check("dhcp_lease", "DHCP 租约", status,
                                  _summarize_rows(rows) or "DHCP 租约存在异常",
                                  "确认路由器/DHCP 服务器地址与租约状态；必要时重新获取 DHCP 租约。",
                                  evidence=rows[:5]))
    else:
        servers = dhcp.get("servers") or []
        detail = f"本机 DHCP 租约未发现明显异常（已启用 DHCP 接口 {dhcp_enabled_count} 个"
        if servers:
            detail += f"，当前服务器：{', '.join(str(s) for s in servers[:5])}"
        detail += "）"
        checks.append(_make_check("dhcp_lease", "DHCP 租约", "ok", detail))
    for row in dhcp_items:
        add_advisory("dhcp_guard", row)

    # ---- 2) DHCP / DNS 关键服务启动类型
    service_map = {str(row.get("name") or "").lower(): row for row in service_rows}
    dhcp_service = service_map.get("dhcp")
    if dhcp_service is not None:
        status, detail = _check_service(dhcp_service)
        if status != "ok" and dhcp_enabled_count == 0 and status == "warn":
            # 没有启用 DHCP 的接口时，手动启动类型不作为断网警告
            status = "info"
        advice = "将 DHCP 客户端服务恢复为自动启动并重启服务。" if status == "error" else ""
        checks.append(_make_check("dhcp_service", "DHCP 客户端服务", status, detail, advice))
    dns_service = service_map.get("dnscache")
    if dns_service is not None:
        status, detail = _check_service(dns_service)
        advice = "将 DNS 客户端服务恢复为自动启动并重启服务。" if status == "error" else ""
        checks.append(_make_check("dns_service", "DNS 客户端服务", status, detail, advice))
    other_service_problems = []
    for name, row in service_map.items():
        if name in ("dhcp", "dnscache"):
            continue
        status, detail = _check_service(row)
        if status in ("error", "warn"):
            other_service_problems.append({"name": name, "status": status, "detail": detail})
    if other_service_problems:
        checks.append(_make_check(
            "network_services", "其他网络服务", "warn",
            "；".join(str(x["detail"]) for x in other_service_problems),
            "确认这些服务是否被优化工具或策略禁用。"))
    elif service_rows:
        checks.append(_make_check("network_services", "其他网络服务", "ok", "网络位置感知/连接管理等服务启动类型未见异常。"))

    # ---- 3) 默认网关
    gateway_items = [r for r in _items_of(routes, 2000) if r.get("kind") == "default_route"]
    gateway_risk = [r for r in gateway_items if _row_severity(r) in ("critical", "high", "medium")]
    if not route_ok:
        checks.append(_make_check("default_gateway", "默认网关", "unknown", "缺少路由巡检结果"))
    elif route_count == 0 and gateway_items == []:
        if valid_addresses:
            checks.append(_make_check("default_gateway", "默认网关", "warn",
                                      "已获取 IPv4 地址，但未检测到 IPv4 默认网关（0.0.0.0/0）；可能无法访问外网。",
                                      "确认路由器/网关地址与 DHCP 下发配置；若为内网隔离环境可忽略。"))
        else:
            checks.append(_make_check("default_gateway", "默认网关", "warn", "未检测到 IPv4 默认网关。"))
    elif gateway_risk:
        checks.append(_make_check("default_gateway", "默认网关", "warn",
                                  _summarize_rows(gateway_risk) or "默认路由存在异常线索",
                                  "核对默认网关与路由来源；VPN/多网卡环境可能产生正常的多网关记录。",
                                  evidence=gateway_risk[:5]))
    else:
        hops = [str(r.get("next_hop") or "") for r in gateway_items if str(r.get("next_hop") or "").strip()]
        detail = f"默认网关：{', '.join(hops[:5])}" if hops else f"检测到 {route_count} 条 IPv4 默认路由"
        checks.append(_make_check("default_gateway", "默认网关", "ok", detail))
    for row in gateway_items:
        add_advisory("network_route_guard", row)

    # ---- 4) DNS 配置
    dns_items = _items_of(dns, 500)
    dns_ok = isinstance(dns, dict) and dns.get("ok") is not False
    dns_severe = [r for r in dns_items if _row_severity(r) in ("critical", "high")]
    dns_medium = [r for r in dns_items if _row_severity(r) == "medium"]
    if not dns_ok:
        checks.append(_make_check("dns_config", "DNS 配置", "unknown",
                                  f"DNS 只读巡检不可用：{dns.get('error') if isinstance(dns, dict) else '无结果'}"))
    elif dns_severe:
        checks.append(_make_check("dns_config", "DNS 配置", "error", _summarize_rows(dns_severe),
                                  "核对 DNS 服务器、组策略/NRPT 规则；若并非企业或 VPN 配置，建议恢复自动获取 DNS。",
                                  evidence=dns_severe[:5]))
    elif dns_medium:
        checks.append(_make_check("dns_config", "DNS 配置", "warn", _summarize_rows(dns_medium),
                                  "核对 DNS 与浏览器安全 DNS（DoH）配置；若网页打不开可尝试刷新 DNS 缓存。",
                                  evidence=dns_medium[:5]))
    else:
        checks.append(_make_check("dns_config", "DNS 配置", "ok", "DNS 配置未发现高/中风险线索"))
    for row in dns_items:
        add_advisory("dns_guard", row)

    # ---- 5) 代理 / Winsock LSP / NSP
    config_items = _items_of(config, 500)
    config_ok = isinstance(config, dict) and config.get("ok") is not False
    lsp_bad = [r for r in config_items if r.get("kind") in ("lsp", "nsp") and _row_severity(r) in ("critical", "high", "medium")]
    proxy_bad = [r for r in config_items if r.get("kind") in ("proxy", "winhttp", "proxy_env") and _row_severity(r) in ("critical", "high")]
    proxy_medium = [r for r in config_items if r.get("kind") in ("proxy", "winhttp", "proxy_env") and _row_severity(r) == "medium"]
    if not config_ok:
        checks.append(_make_check("proxy_stack", "代理与 Winsock 配置", "unknown",
                                  f"网络配置只读巡检不可用：{config.get('error') if isinstance(config, dict) else '无结果'}"))
    elif lsp_bad or proxy_bad:
        rows = lsp_bad + proxy_bad
        checks.append(_make_check("proxy_stack", "代理与 Winsock 配置", "error", _summarize_rows(rows),
                                  "先备份再检查 Winsock LSP/NSP 与代理/PAC 来源；不要在不清楚来源时直接重置全部网络。",
                                  evidence=rows[:5]))
    elif proxy_medium:
        checks.append(_make_check("proxy_stack", "代理与 Winsock 配置", "warn", _summarize_rows(proxy_medium),
                                  "确认代理/PAC 是否为你主动配置；若无法上网可尝试关闭当前用户代理（会先备份）。",
                                  evidence=proxy_medium[:5]))
    else:
        checks.append(_make_check("proxy_stack", "代理与 Winsock 配置", "ok", "未发现高/中风险的代理、LSP 或 NSP 配置"))
    for row in config_items:
        add_advisory("net_config_guard", row)

    # ---- 6) hosts
    hosts_ok = isinstance(hosts, dict) and hosts.get("ok") is not False
    hosts_sev = str(hosts.get("severity") or "none").lower() if isinstance(hosts, dict) else "none"
    hosts_reasons = hosts.get("reasons") if isinstance(hosts, dict) and isinstance(hosts.get("reasons"), list) else []
    if not hosts_ok:
        checks.append(_make_check("hosts", "hosts 文件", "unknown",
                                  f"hosts 只读巡检不可用：{hosts.get('error') if isinstance(hosts, dict) else '无结果'}"))
    elif hosts_sev in ("critical", "high"):
        checks.append(_make_check("hosts", "hosts 文件", "error",
                                  "；".join(str(x) for x in hosts_reasons[:5]) or "hosts 存在高危重定向",
                                  "检查 hosts 中的敏感域名重定向；清理前先备份原文件。"))
    elif hosts_sev == "medium":
        checks.append(_make_check("hosts", "hosts 文件", "warn",
                                  "；".join(str(x) for x in hosts_reasons[:5]) or "hosts 存在可疑映射",
                                  "确认是否为你自己添加的屏蔽项；不要直接删除未知来源条目。"))
    else:
        checks.append(_make_check("hosts", "hosts 文件", "ok", "hosts 文件未发现敏感域名劫持或冲突"))
    if hosts_ok and hosts_sev in ("critical", "high", "medium", "low"):
        advisories.append({
            "source": "hosts_guard",
            "kind": "hosts",
            "kind_label": "hosts 文件",
            "name": "hosts 域名映射异常",
            "location": r"C:\Windows\System32\drivers\etc\hosts",
            "severity": hosts_sev,
            "reason": "；".join(str(x) for x in hosts_reasons[:5]) or f"hosts 巡检等级：{hosts_sev}",
        })

    # ---- 7) 协议栈 / 网络提供程序（多数是安全加固建议，只有高危才算异常）
    stack_items = _items_of(stack, 500)
    stack_ok = isinstance(stack, dict) and stack.get("ok") is not False
    stack_bad = [r for r in stack_items if _row_severity(r) in ("critical", "high")]
    stack_warn_count = sum(1 for r in stack_items if _row_severity(r) in ("medium", "low"))
    if not stack_ok:
        checks.append(_make_check("network_stack", "网络协议栈与提供程序", "unknown",
                                  f"协议栈只读巡检不可用：{stack.get('error') if isinstance(stack, dict) else '无结果'}"))
    elif stack_bad:
        checks.append(_make_check("network_stack", "网络协议栈与提供程序", "error", _summarize_rows(stack_bad),
                                  "检查网络提供程序顺序 / Netsh 辅助 DLL 是否被第三方软件写入。",
                                  evidence=stack_bad[:5]))
    else:
        detail = "未发现高危网络提供程序/Netsh 辅助项"
        if stack_warn_count:
            detail += f"；另有 {stack_warn_count} 条安全加固建议（如 LLMNR/mDNS/NetBIOS 默认开启），不属于断网故障"
        checks.append(_make_check("network_stack", "网络协议栈与提供程序", "ok", detail))
    for row in stack_items:
        add_advisory("network_stack_guard", row)

    # ---- 汇总安全线索（按严重度排序，去重）
    advisories.sort(key=lambda r: (-SEVERITY_RANK.get(r["severity"], 0), r["source"], r["name"]))
    uniq: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for row in advisories:
        key = (row["source"], row["kind"], row["name"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(row)

    errors = sum(1 for c in checks if c["status"] == "error")
    warnings = sum(1 for c in checks if c["status"] == "warn")
    overall = "error" if errors else ("warn" if warnings else "ok")
    overall_labels = {"ok": "网络正常", "warn": "需要关注", "error": "网络异常"}

    # ---- 可确认修复计划
    dns_related = any(c["id"] in ("dns_config", "dns_service", "hosts", "proxy_stack") and c["status"] in ("error", "warn")
                      for c in checks)
    dhcp_related = any(c["id"] in ("ipv4_address", "dhcp_lease", "dhcp_service", "default_gateway") and c["status"] in ("error", "warn")
                       for c in checks)
    proxy_related = any(c["id"] == "proxy_stack" and c["status"] in ("error", "warn") for c in checks)
    actions = [
        {
            "id": "flush_dns",
            "label": "刷新 DNS 缓存",
            "description": "执行 ipconfig /flushdns，清除本机 DNS 解析缓存；不修改任何持久配置。",
            "requires_admin": False,
            "recommended": dns_related,
            "confirmation_required": True,
        },
        {
            "id": "renew_dhcp",
            "label": "重新获取 DHCP 租约",
            "description": "执行 ipconfig /renew（可指定适配器名），短暂刷新网络连接与 DHCP 租约，不修改静态配置。",
            "requires_admin": False,
            "recommended": dhcp_related,
            "confirmation_required": True,
        },
        {
            "id": "reset_proxy",
            "label": "关闭当前用户代理并清除 PAC",
            "description": "先备份当前用户 Internet 代理/PAC 设置到 JSON，再关闭代理并清除 ProxyServer/AutoConfigURL；"
                           "不触碰机器级 WinHTTP 代理，备份文件可手动恢复。",
            "requires_admin": False,
            "recommended": proxy_related,
            "confirmation_required": True,
        },
    ]

    return {
        "ok": True,
        "generated_at": time.time(),
        "generated_at_text": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        "status": overall,
        "status_label": overall_labels[overall],
        "errors": errors,
        "warnings": warnings,
        "checks_count": len(checks),
        "checks": checks,
        "security_findings_count": len(uniq),
        "security_findings": uniq[:limit],
        "actions": actions,
        "sources": {
            "routes_ok": route_ok,
            "dns_ok": dns_ok,
            "config_ok": config_ok,
            "hosts_ok": hosts_ok,
            "stack_ok": stack_ok,
            "dhcp_ok": isinstance(dhcp, dict) and dhcp.get("ok") is not False,
            "service_count": len(service_rows),
        },
        "note": "本页是只读网络体检与安全加固线索汇总，不执行任何修复；点击修复动作时仍需显式确认。"
                "LLMNR/mDNS/NetBIOS 等默认开启属于安全加固建议，不等同于断网故障；"
                "多网卡/VPN/企业内网 NRPT/代理配置需结合环境判断。",
    }


def _normalize_runner_result(result: Any) -> dict[str, Any]:
    if isinstance(result, dict):
        raw_code = result.get("code", result.get("returncode", -1))
        try:
            code = int(raw_code) if raw_code is not None else -1
        except (TypeError, ValueError):
            code = -1
        return {
            "code": code,
            "stdout": _decode_command_output(result.get("stdout", "")),
            "stderr": _decode_command_output(result.get("stderr", "")),
            "timed_out": bool(result.get("timed_out", False)),
        }
    if isinstance(result, (tuple, list)) and len(result) >= 3:
        return {"code": int(result[0]), "stdout": _decode_command_output(result[1]),
                "stderr": _decode_command_output(result[2]), "timed_out": False}
    return {"code": -1, "stdout": "", "stderr": "命令执行器返回格式无效", "timed_out": False}


def repair_network(action: str, *, confirm: bool = False, adapter: str = "",
                   runner: Callable[[list[str], float], Any] | None = None,
                   backup_dir: str | os.PathLike[str] | None = None,
                   proxy_reset_func: Callable[[str | os.PathLike[str] | None], dict[str, Any]] | None = None) -> dict[str, Any]:
    """执行用户显式确认的网络修复动作；未确认时只返回待确认说明。"""
    act = str(action or "").strip().lower()
    if act not in ACTION_IDS:
        return {"ok": False, "error": f"未知网络修复动作：{action}（仅支持 {', '.join(ACTION_IDS)}）"}
    try:
        adapter_name = _normalize_adapter_name(adapter)
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "action": act}

    commands: dict[str, tuple[list[str], float]] = {
        "flush_dns": (["ipconfig", "/flushdns"], 15.0),
        "renew_dhcp": (["ipconfig", "/renew"] + ([adapter_name] if adapter_name else []), 60.0),
        "reset_proxy": ([], 0.0),
    }
    if confirm is not True:
        return {
            "ok": False,
            "confirmation_required": True,
            "executed": False,
            "action": act,
            "command": commands[act][0] if act != "reset_proxy" else [],
            "message": "网络修复动作必须显式传入 confirm=True 才会执行；本次未做任何修改。",
        }
    if act in ("flush_dns", "renew_dhcp"):
        if os.name != "nt":
            return {"ok": False, "executed": False, "action": act, "error": "网络修复命令仅支持 Windows"}
        cmd, timeout = commands[act]
        run = runner or _run_command
        try:
            raw = run(cmd, timeout)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "executed": False, "action": act, "command": cmd,
                    "error": f"执行 {cmd[0]} 失败：{type(exc).__name__}: {exc}"}
        result = _normalize_runner_result(raw)
        ok = result["code"] == 0 and not result["timed_out"]
        out: dict[str, Any] = {
            "ok": ok,
            "executed": True,
            "action": act,
            "label": "刷新 DNS 缓存" if act == "flush_dns" else "重新获取 DHCP 租约",
            "command": cmd,
            "adapter": adapter_name,
            "returncode": result["code"],
            "timed_out": result["timed_out"],
            "stdout": result["stdout"][-4000:],
            "stderr": result["stderr"][-2000:],
        }
        if not ok:
            out["error"] = result["stderr"].strip() or ("命令执行超时" if result["timed_out"]
                                                       else f"命令退出码 {result['code']}")
        elif act == "renew_dhcp":
            out["note"] = "命令已执行完成；若仍无法联网，请检查网线/Wi-Fi、路由器与 DHCP 服务器。"
        else:
            out["note"] = "DNS 缓存已刷新；未修改任何持久配置。"
        return out

    if os.name != "nt":
        return {"ok": False, "executed": False, "action": act, "error": "重置当前用户代理仅支持 Windows"}
    if proxy_reset_func is None and backup_dir is None:
        return {"ok": False, "executed": False, "action": act,
                "error": "重置当前用户代理需要指定备份目录，已中止修改"}
    reset = proxy_reset_func or _reset_user_proxy
    try:
        res = reset(backup_dir)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "executed": False, "action": act,
                "error": f"重置当前用户代理失败：{type(exc).__name__}: {exc}"}
    if not isinstance(res, dict):
        return {"ok": False, "executed": False, "action": act, "error": "代理重置返回格式无效"}
    out = {"action": act, "label": "关闭当前用户代理并清除 PAC", **res}
    if out.get("ok"):
        out.setdefault("executed", True)
    else:
        out.setdefault("executed", False)
    return out

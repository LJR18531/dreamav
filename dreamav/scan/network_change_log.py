"""网络配置变更记录与变更者归因（新防护功能）。

在 ``net_config_guard`` 只读巡检的基础上做快照对比与历史留痕：
- 快照范围：系统代理/PAC（ProxyEnable/ProxyServer/AutoConfigURL/AutoDetect/ProxyOverride）、
  Winsock LSP 目录项、Winsock 命名空间提供程序（NameSpace_Catalog5）、WinHTTP 代理二进制配置摘要、TCP/IP DNS 服务器设置、
  NRPT 名称解析策略（DnsPolicyConfig）、IPv4 默认路由表、网关 ARP 绑定（网关 IP → MAC）、
  hosts 文件摘要与路径；
- 每次记录与上一次快照对比，新增/删除/修改都写入历史 JSON（``data/security/network_config_history.json``）；
- 变更者归因：只读查询 Windows 安全日志 4657（注册表值修改审核）与
  Microsoft-Windows-Sysmon/Operational 事件 13（注册表值设置）；未检测到事件时
  明确标记“未归因”，并单独记录本次巡检执行账户（``observed_by``），不把巡检者当成变更者。

本模块不修改代理/PAC/LSP/DNS/hosts 设置，只写自身的历史记录文件。
"""
from __future__ import annotations

import getpass
import hashlib
import json
import os
import shutil
import subprocess
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import DATA_DIR

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

LOCK = threading.Lock()
MAX_ENTRIES = 200
PROXY_FIELDS = (
    ("ProxyEnable", "proxy_enable"),
    ("ProxyServer", "proxy_server"),
    ("AutoConfigURL", "auto_config_url"),
    ("AutoDetect", "auto_detect"),
    ("ProxyOverride", "proxy_override"),
)
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_KIND_LABELS = {
    "proxy": "系统代理",
    "pac": "PAC 自动配置",
    "lsp": "Winsock LSP",
    "nsp": "Winsock 命名空间提供程序",
    "dns": "DNS 服务器配置",
    "winhttp_proxy": "WinHTTP 代理",
    "nrpt": "NRPT 名称解析策略",
    "route": "IPv4 默认路由",
    "gateway_arp": "网关 ARP 绑定",
    "hosts_file": "hosts 文件",
}
_ACTOR_NOTE = (
    "未检测到匹配的 Windows 注册表审核事件（Security 4657）或 Sysmon 事件 13；"
    "已记录变更时间与内容，变更者标记为未归因。"
    "如需记录操作账户与进程，请管理员启用注册表审核"
    "（auditpol /set /subcategory:\"Registry\" /success:enable /failure:enable）"
    "或安装 Sysmon 并开启注册表事件。"
)


def default_store_path() -> Path:
    return Path(DATA_DIR) / "security" / "network_config_history.json"


def _now_utc(now: datetime | float | int | None = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, (int, float)):
        return datetime.fromtimestamp(float(now), tz=timezone.utc)
    if isinstance(now, datetime):
        if now.tzinfo is None:
            return now.replace(tzinfo=timezone.utc)
        return now.astimezone(timezone.utc)
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def _winreg_time(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _access_read() -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _query_value(root: Any, path: str, name: str) -> Any:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
            value, _kind = winreg.QueryValueEx(key, name)
            return value
    except OSError:
        return None


def _enum_subkeys(root: Any, path: str) -> list[str]:
    if winreg is None:
        return []
    names: list[str] = []
    try:
        with winreg.OpenKey(root, path, 0, _access_read()) as key:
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


def _sha256_file(path: str) -> tuple[bool, str, int]:
    try:
        if not path or not os.path.isfile(path):
            return False, "", 0
        digest = hashlib.sha256()
        size = 0
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
        return True, digest.hexdigest(), size
    except OSError:
        return False, "", 0


def _read_dns_registry() -> dict[str, dict[str, str]]:
    """只读 TCP/IP 接口的 NameServer / DhcpNameServer。"""
    if os.name != "nt" or winreg is None:
        return {}
    hklm = winreg.HKEY_LOCAL_MACHINE
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    result: dict[str, dict[str, str]] = {}
    for sub in sorted(_enum_subkeys(hklm, base)):
        path = f"{base}\\{sub}"
        row: dict[str, str] = {}
        for field in ("NameServer", "DhcpNameServer"):
            value = _query_value(hklm, path, field)
            if value not in (None, ""):
                row[field] = str(value).strip()
        if row:
            result[sub] = row
    return result


def _read_winhttp_hash() -> str:
    if os.name != "nt" or winreg is None:
        return ""
    raw = _query_value(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections",
        "WinHttpSettings",
    )
    if isinstance(raw, (bytes, bytearray)):
        return hashlib.sha256(bytes(raw)).hexdigest()
    if raw is None:
        return ""
    return hashlib.sha256(str(raw).encode("utf-8")).hexdigest()


def _read_hosts_info() -> dict[str, Any]:
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    data_base = r"%SystemRoot%\System32\drivers\etc"
    if os.name == "nt" and winreg is not None:
        raw = _query_value(winreg.HKEY_LOCAL_MACHINE,
                           r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "DataBasePath")
        if raw:
            data_base = str(raw)
    directory = os.path.expandvars(data_base.replace("%SystemRoot%", system_root))
    path = os.path.join(directory, "hosts")
    exists, digest, size = _sha256_file(path)
    return {"path": os.path.normcase(os.path.abspath(path)), "exists": exists,
            "sha256": digest, "size": size}


def _read_nrpt_snapshot() -> dict[str, dict[str, str]] | None:
    """只读 NRPT 名称解析策略快照；枚举失败返回 None 以便对比时跳过。"""
    if os.name != "nt":
        return {}
    try:
        from . import dns_guard

        result: dict[str, dict[str, str]] = {}
        for record in dns_guard.enumerate_dns_settings():
            if not isinstance(record, dict) or record.get("kind") != "nrpt_rule":
                continue
            rule_id = str(record.get("rule_id") or "").strip()
            if not rule_id:
                continue
            options = record.get("config_options")
            result[rule_id] = {
                "namespace": str(record.get("namespace") or "").strip(),
                "servers": str(record.get("generic_dns_servers") or "").strip(),
                "config_options": "" if options is None else str(options),
            }
        return result
    except Exception:  # noqa: BLE001
        return None


def _routes_from_records(records: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for record in records or []:
        if not isinstance(record, dict) or record.get("kind") != "default_route":
            continue
        route_metric = int(record.get("route_metric") or 0)
        interface_metric = int(record.get("interface_metric") or 0)
        rows.append({
            "interface_index": str(record.get("interface_index") if record.get("interface_index") is not None else ""),
            "interface_alias": str(record.get("interface_alias") or ""),
            "next_hop": str(record.get("next_hop") or ""),
            "route_metric": route_metric,
            "interface_metric": interface_metric,
            "effective_metric": route_metric + interface_metric,
        })
    rows.sort(key=lambda row: (row["interface_index"], row["interface_alias"].lower(),
                               row["next_hop"], row["effective_metric"]))
    return rows


def _gateway_arp_from_records(records: list[Any]) -> list[dict[str, str]]:
    neighbors: list[dict[str, Any]] = []
    for record in records or []:
        if not isinstance(record, dict) or record.get("kind") != "neighbor":
            continue
        ip = str(record.get("ip") or "").strip()
        mac = str(record.get("mac") or "").strip().upper().replace(":", "-")
        if ip and mac and mac not in ("FF-FF-FF-FF-FF-FF", "00-00-00-00-00-00"):
            neighbors.append({
                "interface_index": str(record.get("interface_index") if record.get("interface_index") is not None else ""),
                "interface_alias": str(record.get("interface_alias") or "").lower(),
                "ip": ip, "mac": mac,
            })
    rows: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for record in records or []:
        if not isinstance(record, dict) or record.get("kind") != "default_route":
            continue
        hop = str(record.get("next_hop") or "").strip()
        if not hop:
            continue
        index = str(record.get("interface_index") if record.get("interface_index") is not None else "")
        alias = str(record.get("interface_alias") or "")
        alias_key = alias.lower()
        matched = None
        for neighbor in neighbors:
            if neighbor["ip"] != hop:
                continue
            if index and neighbor["interface_index"]:
                if neighbor["interface_index"] != index:
                    continue
            elif alias_key and neighbor["interface_alias"] and neighbor["interface_alias"] != alias_key:
                continue
            matched = neighbor
            break
        if matched is None:
            continue
        key = (index, alias_key, hop)
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "interface_index": index,
            "interface_alias": alias,
            "gateway": hop,
            "mac": matched["mac"],
        })
    rows.sort(key=lambda row: (row["interface_index"], row["interface_alias"].lower(), row["gateway"]))
    return rows


def _read_route_snapshots() -> tuple[list[dict[str, Any]] | None, list[dict[str, str]] | None]:
    """一次 PowerShell 查询同时得到默认路由与网关 ARP 快照；失败返回 (None, None) 跳过对比。"""
    if os.name != "nt":
        return [], []
    try:
        from . import network_route_guard

        records = network_route_guard.enumerate_network_routes()
        return _routes_from_records(records), _gateway_arp_from_records(records)
    except Exception:  # noqa: BLE001
        return None, None


def _read_routes_snapshot() -> list[dict[str, Any]] | None:
    """只读 IPv4 默认路由快照；查询失败返回 None 以便对比时跳过（避免误报路由新增）。"""
    return _read_route_snapshots()[0]


def build_network_snapshot(records: list[dict[str, Any]] | None = None, *,
                           include_system_extras: bool = True,
                           extras: dict[str, Any] | None = None) -> dict[str, Any]:
    """构建网络配置快照；``records`` 可传入离线巡检记录，``extras`` 可覆盖 DNS/WinHTTP/hosts/NRPT/路由/网关 ARP/NSP。"""
    if records is None:
        from . import net_config_guard

        records = net_config_guard.enumerate_network_settings()
    proxy: dict[str, str] = {}
    lsp: dict[str, dict[str, Any]] = {}
    nsp: dict[str, dict[str, Any]] = {}
    for record in records or []:
        if not isinstance(record, dict):
            continue
        kind = str(record.get("kind") or "")
        if kind == "proxy":
            proxy = {
                "ProxyEnable": str(record.get("proxy_enable") if record.get("proxy_enable") is not None else 0),
                "ProxyServer": str(record.get("proxy_server") or ""),
                "AutoConfigURL": str(record.get("auto_config_url") or ""),
                "AutoDetect": str(record.get("auto_detect") if record.get("auto_detect") is not None else ""),
                "ProxyOverride": str(record.get("proxy_override") or ""),
            }
        elif kind == "lsp":
            dll = str(record.get("dll") or "").strip()
            if not dll:
                continue
            key = os.path.normcase(dll)
            lsp[key] = {
                "dll": dll,
                "catalog": str(record.get("catalog") or ""),
                "entries": sorted(str(x) for x in (record.get("entries") or []) if x),
                "protocol_names": sorted(str(x) for x in (record.get("protocol_names") or []) if x),
            }
        elif kind == "nsp":
            dll = str(record.get("dll") or "").strip()
            if not dll:
                continue
            key = os.path.normcase(dll)
            nsp[key] = {
                "dll": dll,
                "catalog": str(record.get("catalog") or ""),
                "catalogs": sorted(str(x) for x in (record.get("catalogs") or []) if x),
                "entries": sorted(str(x) for x in (record.get("entries") or []) if x),
                "display_strings": sorted(str(x) for x in (record.get("display_strings") or []) if x),
                "enabled": bool(record.get("enabled", True)),
            }
    if not proxy:
        proxy = {name: "" for name, _ in PROXY_FIELDS}
    if extras is not None:
        system_extras = {
            "nsp": extras.get("nsp") if isinstance(extras.get("nsp"), dict) else nsp,
            "dns": extras.get("dns") or {},
            "winhttp_hash": str(extras.get("winhttp_hash") or ""),
            "hosts": extras.get("hosts") or {"path": "", "exists": False, "sha256": "", "size": 0},
            "nrpt": extras.get("nrpt") if isinstance(extras.get("nrpt"), dict) else {},
            "routes": extras.get("routes") if isinstance(extras.get("routes"), list) else [],
            "gateway_arp": extras.get("gateway_arp") if isinstance(extras.get("gateway_arp"), list) else [],
        }
    elif include_system_extras:
        routes, gateway_arp = _read_route_snapshots()
        system_extras = {
            "nsp": nsp,
            "dns": _read_dns_registry(),
            "winhttp_hash": _read_winhttp_hash(),
            "hosts": _read_hosts_info(),
            "nrpt": _read_nrpt_snapshot(),
            "routes": routes,
            "gateway_arp": gateway_arp,
        }
    else:
        system_extras = {
            "nsp": nsp,
            "dns": {},
            "winhttp_hash": "",
            "hosts": {"path": "", "exists": False, "sha256": "", "size": 0},
            "nrpt": {},
            "routes": [],
            "gateway_arp": [],
        }
    return {"proxy": proxy, "lsp": lsp, **system_extras}


def _proxy_analysis(proxy: dict[str, Any]) -> dict[str, Any]:
    from . import net_config_guard

    enable_raw = str(proxy.get("ProxyEnable") or "0").strip().lower()
    enabled = enable_raw in ("1", "true", "yes", "on")
    return net_config_guard.analyze_proxy({
        "kind": "proxy",
        "proxy_enable": 1 if enabled else 0,
        "proxy_server": str(proxy.get("ProxyServer") or ""),
        "auto_config_url": str(proxy.get("AutoConfigURL") or ""),
        "auto_detect": proxy.get("AutoDetect"),
        "proxy_override": str(proxy.get("ProxyOverride") or ""),
    })


def _lsp_analysis(row: dict[str, Any]) -> dict[str, Any]:
    from . import net_config_guard

    return net_config_guard.analyze_lsp({
        "kind": "lsp",
        "dll": row.get("dll", ""),
        "catalog": row.get("catalog", ""),
        "entries": row.get("entries") or [],
        "protocol_names": row.get("protocol_names") or [],
        "location": f"HKLM\\{row.get('catalog', '')}" if row.get("catalog") else "",
    })


def _proxy_risk_for_change(new_proxy: dict[str, Any]) -> tuple[str, str]:
    analysis = _proxy_analysis(new_proxy)
    severity = analysis.get("severity") or "none"
    if severity in ("critical", "high", "medium"):
        return severity, str(analysis.get("risk_reason") or "")
    return "low", str(analysis.get("risk_reason") or "系统代理/PAC 未启用或配置正常")


def _diff_proxy(prev_proxy: dict[str, Any], curr_proxy: dict[str, Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for field, _key in PROXY_FIELDS:
        old = str(prev_proxy.get(field) or "")
        new = str(curr_proxy.get(field) or "")
        if old == new:
            continue
        category = "pac" if field in ("AutoConfigURL", "AutoDetect") else "proxy"
        severity, reason = _proxy_risk_for_change(curr_proxy)
        if field == "ProxyEnable" and new.strip().lower() in ("0", "false", "no", ""):
            severity = "low"
            reason = "系统代理已关闭（仅记录变更）"
        elif field == "AutoConfigURL" and not new.strip():
            severity = "low"
            reason = "PAC 自动配置脚本已清空（仅记录变更）"
        changes.append({
            "category": category,
            "category_label": _KIND_LABELS[category],
            "field": field,
            "old": old,
            "new": new,
            "summary": f"{field}: {old or '(空)'} → {new or '(空)'}",
            "severity": severity,
            "reason": reason,
        })
    return changes


def _diff_lsp(prev_lsp: dict[str, Any], curr_lsp: dict[str, Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    prev_lsp = prev_lsp or {}
    curr_lsp = curr_lsp or {}
    for key in sorted(set(curr_lsp) - set(prev_lsp)):
        row = curr_lsp[key]
        analysis = _lsp_analysis(row)
        severity = analysis.get("severity") or "none"
        if severity not in ("critical", "high", "medium"):
            severity = "low"
        changes.append({
            "category": "lsp", "category_label": _KIND_LABELS["lsp"],
            "field": "lsp.added", "key": row.get("dll") or key,
            "old": "", "new": row.get("dll") or key,
            "summary": f"新增 LSP 目录项：{row.get('dll') or key}",
            "severity": severity,
            "reason": str(analysis.get("risk_reason") or "新增 LSP 组件，请确认来源"),
        })
    for key in sorted(set(prev_lsp) - set(curr_lsp)):
        row = prev_lsp[key]
        changes.append({
            "category": "lsp", "category_label": _KIND_LABELS["lsp"],
            "field": "lsp.removed", "key": row.get("dll") or key,
            "old": row.get("dll") or key, "new": "",
            "summary": f"移除 LSP 目录项：{row.get('dll') or key}",
            "severity": "low",
            "reason": "LSP 目录项被移除（仅记录变更）",
        })
    for key in sorted(set(prev_lsp) & set(curr_lsp)):
        old_row, new_row = prev_lsp[key], curr_lsp[key]
        old_sig = (old_row.get("catalog"), old_row.get("entries"), old_row.get("protocol_names"))
        new_sig = (new_row.get("catalog"), new_row.get("entries"), new_row.get("protocol_names"))
        if old_sig == new_sig:
            continue
        analysis = _lsp_analysis(new_row)
        severity = analysis.get("severity") or "none"
        if severity not in ("critical", "high", "medium"):
            severity = "low"
        changes.append({
            "category": "lsp", "category_label": _KIND_LABELS["lsp"],
            "field": "lsp.modified", "key": new_row.get("dll") or key,
            "old": json.dumps({"entries": old_row.get("entries") or [],
                               "protocol_names": old_row.get("protocol_names") or []},
                              ensure_ascii=False),
            "new": json.dumps({"entries": new_row.get("entries") or [],
                               "protocol_names": new_row.get("protocol_names") or []},
                              ensure_ascii=False),
            "summary": f"LSP 目录项内容变更：{new_row.get('dll') or key}",
            "severity": severity,
            "reason": str(analysis.get("risk_reason") or "LSP 目录项内容发生变化，请确认来源"),
        })
    return changes


def _nsp_analysis(row: dict[str, Any]) -> dict[str, Any]:
    from . import net_config_guard

    return net_config_guard.analyze_nsp({
        "kind": "nsp",
        "dll": row.get("dll", ""),
        "catalog": row.get("catalog", ""),
        "catalogs": row.get("catalogs") or [],
        "entries": row.get("entries") or [],
        "display_strings": row.get("display_strings") or [],
        "enabled": row.get("enabled", True),
        "location": f"HKLM\\{row.get('catalog', '')}" if row.get("catalog") else "",
    })


def _diff_nsp(prev_nsp: dict[str, Any], curr_nsp: dict[str, Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    prev_nsp = prev_nsp or {}
    curr_nsp = curr_nsp or {}
    for key in sorted(set(curr_nsp) - set(prev_nsp)):
        row = curr_nsp[key] if isinstance(curr_nsp[key], dict) else {}
        analysis = _nsp_analysis(row)
        severity = analysis.get("severity") or "none"
        if severity not in ("critical", "high", "medium"):
            severity = "low"
        changes.append({
            "category": "nsp", "category_label": _KIND_LABELS["nsp"],
            "field": "nsp.added", "key": row.get("dll") or key,
            "old": "", "new": row.get("dll") or key,
            "summary": f"新增 Winsock 命名空间提供程序：{row.get('dll') or key}",
            "severity": severity,
            "reason": str(analysis.get("risk_reason") or "新增 Winsock 命名空间提供程序（可影响域名/服务名称解析），请确认来源"),
        })
    for key in sorted(set(prev_nsp) - set(curr_nsp)):
        row = prev_nsp[key] if isinstance(prev_nsp[key], dict) else {}
        changes.append({
            "category": "nsp", "category_label": _KIND_LABELS["nsp"],
            "field": "nsp.removed", "key": row.get("dll") or key,
            "old": row.get("dll") or key, "new": "",
            "summary": f"移除 Winsock 命名空间提供程序：{row.get('dll') or key}",
            "severity": "low",
            "reason": "Winsock 命名空间提供程序被移除（仅记录变更）",
        })
    for key in sorted(set(prev_nsp) & set(curr_nsp)):
        old_row, new_row = prev_nsp[key], curr_nsp[key]
        old_sig = (old_row.get("catalog"), old_row.get("catalogs"), old_row.get("entries"),
                   old_row.get("display_strings"), old_row.get("enabled"))
        new_sig = (new_row.get("catalog"), new_row.get("catalogs"), new_row.get("entries"),
                   new_row.get("display_strings"), new_row.get("enabled"))
        if old_sig == new_sig:
            continue
        analysis = _nsp_analysis(new_row)
        severity = analysis.get("severity") or "none"
        if severity not in ("critical", "high", "medium"):
            severity = "low"
        changes.append({
            "category": "nsp", "category_label": _KIND_LABELS["nsp"],
            "field": "nsp.modified", "key": new_row.get("dll") or key,
            "old": json.dumps({"entries": old_row.get("entries") or [],
                               "display_strings": old_row.get("display_strings") or [],
                               "enabled": old_row.get("enabled")}, ensure_ascii=False),
            "new": json.dumps({"entries": new_row.get("entries") or [],
                               "display_strings": new_row.get("display_strings") or [],
                               "enabled": new_row.get("enabled")}, ensure_ascii=False),
            "summary": f"Winsock 命名空间提供程序内容变更：{new_row.get('dll') or key}",
            "severity": severity,
            "reason": str(analysis.get("risk_reason") or "Winsock 命名空间提供程序内容发生变化，请确认来源"),
        })
    return changes


def _diff_system_extras(prev: dict[str, Any], curr: dict[str, Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    prev_dns = prev.get("dns") or {}
    curr_dns = curr.get("dns") or {}
    keys = set(prev_dns) | set(curr_dns)
    for iface in sorted(keys):
        old_row = prev_dns.get(iface) or {}
        new_row = curr_dns.get(iface) or {}
        for field in sorted(set(old_row) | set(new_row)):
            old = str(old_row.get(field) or "")
            new = str(new_row.get(field) or "")
            if old == new:
                continue
            changes.append({
                "category": "dns", "category_label": _KIND_LABELS["dns"],
                "field": f"dns.{iface}.{field}",
                "old": old, "new": new,
                "summary": f"接口 {iface} {field}: {old or '(空)'} → {new or '(空)'}",
                "severity": "medium",
                "reason": "DNS 服务器配置发生变化，请确认是否为网络切换/管理员操作，谨防 DNS 劫持",
            })
    old_wh = str(prev.get("winhttp_hash") or "")
    new_wh = str(curr.get("winhttp_hash") or "")
    if old_wh != new_wh:
        changes.append({
            "category": "winhttp_proxy", "category_label": _KIND_LABELS["winhttp_proxy"],
            "field": "WinHttpSettings",
            "old": old_wh, "new": new_wh,
            "summary": "WinHTTP 代理配置摘要发生变化",
            "severity": "medium",
            "reason": "WinHTTP 代理配置被修改，请确认是否为可信代理/管理员操作",
        })
    old_hosts = prev.get("hosts") or {}
    new_hosts = curr.get("hosts") or {}
    old_sig = (old_hosts.get("path"), bool(old_hosts.get("exists")), old_hosts.get("sha256"), old_hosts.get("size"))
    new_sig = (new_hosts.get("path"), bool(new_hosts.get("exists")), new_hosts.get("sha256"), new_hosts.get("size"))
    if old_sig != new_sig:
        old_disp = f"{old_hosts.get('sha256') or '(无)'} ({old_hosts.get('size', 0)} 字节)"
        new_disp = f"{new_hosts.get('sha256') or '(无)'} ({new_hosts.get('size', 0)} 字节)"
        changes.append({
            "category": "hosts_file", "category_label": _KIND_LABELS["hosts_file"],
            "field": "hosts.sha256",
            "old": old_disp, "new": new_disp,
            "summary": f"hosts 文件内容或路径发生变化：{old_hosts.get('path') or '(空)'} → {new_hosts.get('path') or '(空)'}",
            "severity": "medium",
            "reason": "hosts 文件发生变化，请确认是否为管理员/安全软件操作；文件写入事件暂不包含变更者归因",
        })
    prev_nrpt = prev.get("nrpt")
    curr_nrpt = curr.get("nrpt")
    if isinstance(prev_nrpt, dict) and isinstance(curr_nrpt, dict):
        changes.extend(_diff_nrpt(prev_nrpt, curr_nrpt))
    prev_routes = prev.get("routes")
    curr_routes = curr.get("routes")
    if isinstance(prev_routes, list) and isinstance(curr_routes, list):
        changes.extend(_diff_routes(prev_routes, curr_routes))
    prev_arp = prev.get("gateway_arp")
    curr_arp = curr.get("gateway_arp")
    if isinstance(prev_arp, list) and isinstance(curr_arp, list):
        changes.extend(_diff_gateway_arp(prev_arp, curr_arp))
    return changes


def _nrpt_analysis(row: dict[str, Any], rule_id: str = "") -> dict[str, Any]:
    from . import dns_guard

    return dns_guard.analyze_nrpt_rule({
        "kind": "nrpt_rule",
        "rule_id": rule_id,
        "namespace": str(row.get("namespace") or ""),
        "generic_dns_servers": str(row.get("servers") or ""),
        "config_options": row.get("config_options"),
        "location": f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig\\{rule_id}",
    })


def _diff_nrpt(prev_nrpt: dict[str, Any], curr_nrpt: dict[str, Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for key in sorted(set(curr_nrpt) - set(prev_nrpt)):
        row = curr_nrpt[key] if isinstance(curr_nrpt[key], dict) else {}
        analysis = _nrpt_analysis(row, key)
        severity = str(analysis.get("severity") or "none")
        if severity not in ("critical", "high", "medium"):
            severity = "medium"
        name = str(row.get("namespace") or key)
        servers = str(row.get("servers") or "")
        reason = str(analysis.get("risk_reason") or "")
        if not reason:
            reason = "NRPT 名称解析策略发生变化，请确认是否为 VPN/企业内网策略或 DNS 劫持"
        changes.append({
            "category": "nrpt", "category_label": _KIND_LABELS["nrpt"],
            "field": "nrpt.added", "key": key,
            "old": "", "new": json.dumps(row, ensure_ascii=False),
            "summary": f"新增 NRPT 名称解析策略：{name} → {servers or '(未指定 DNS)'}",
            "severity": severity, "reason": reason,
        })
    for key in sorted(set(prev_nrpt) - set(curr_nrpt)):
        row = prev_nrpt[key] if isinstance(prev_nrpt[key], dict) else {}
        name = str(row.get("namespace") or key)
        changes.append({
            "category": "nrpt", "category_label": _KIND_LABELS["nrpt"],
            "field": "nrpt.removed", "key": key,
            "old": json.dumps(row, ensure_ascii=False), "new": "",
            "summary": f"移除 NRPT 名称解析策略：{name}",
            "severity": "low",
            "reason": "NRPT 名称解析策略被移除，请确认是否为 VPN 断开或管理员操作（仅记录变更）",
        })
    for key in sorted(set(prev_nrpt) & set(curr_nrpt)):
        old_row = prev_nrpt[key] if isinstance(prev_nrpt[key], dict) else {}
        new_row = curr_nrpt[key] if isinstance(curr_nrpt[key], dict) else {}
        old_sig = (old_row.get("namespace"), old_row.get("servers"), old_row.get("config_options"))
        new_sig = (new_row.get("namespace"), new_row.get("servers"), new_row.get("config_options"))
        if old_sig == new_sig:
            continue
        analysis = _nrpt_analysis(new_row, key)
        severity = str(analysis.get("severity") or "none")
        if severity not in ("critical", "high", "medium"):
            severity = "medium"
        name = str(new_row.get("namespace") or key)
        reason = str(analysis.get("risk_reason") or "")
        if not reason:
            reason = "NRPT 名称解析策略发生变化，请确认是否为 VPN/企业内网策略或 DNS 劫持"
        changes.append({
            "category": "nrpt", "category_label": _KIND_LABELS["nrpt"],
            "field": "nrpt.modified", "key": key,
            "old": json.dumps(old_row, ensure_ascii=False),
            "new": json.dumps(new_row, ensure_ascii=False),
            "summary": f"NRPT 名称解析策略变更：{name}",
            "severity": severity, "reason": reason,
        })
    return changes


def _route_analysis(row: dict[str, Any]) -> dict[str, Any]:
    from . import network_route_guard

    return network_route_guard.analyze_default_route({
        "kind": "default_route",
        "destination": "0.0.0.0/0",
        "next_hop": str(row.get("next_hop") or ""),
        "interface_index": row.get("interface_index"),
        "interface_alias": str(row.get("interface_alias") or ""),
        "route_metric": row.get("route_metric") or 0,
        "interface_metric": row.get("interface_metric") or 0,
        "location": f"route:{row.get('interface_alias') or row.get('interface_index') or ''}:{row.get('next_hop') or ''}",
    }, None)


def _route_key(row: dict[str, Any]) -> tuple[str, str, str]:
    return (str(row.get("interface_index") or ""),
            str(row.get("interface_alias") or "").lower(),
            str(row.get("next_hop") or ""))


def _route_signature(row: dict[str, Any]) -> tuple[int, int, int]:
    return (int(row.get("route_metric") or 0), int(row.get("interface_metric") or 0),
            int(row.get("effective_metric") or 0))


def _diff_routes(prev_routes: list[Any], curr_routes: list[Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    prev_map = {_route_key(row): row for row in prev_routes if isinstance(row, dict)}
    curr_map = {_route_key(row): row for row in curr_routes if isinstance(row, dict)}
    for key in sorted(set(curr_map) - set(prev_map)):
        row = curr_map[key]
        hop, alias = str(row.get("next_hop") or "(空)"), str(row.get("interface_alias") or "")
        analysis = _route_analysis(row)
        severity = str(analysis.get("severity") or "none")
        if severity not in ("critical", "high", "medium"):
            severity = "medium"
        reason = str(analysis.get("risk_reason") or "")
        if not reason:
            reason = "新增默认路由会改变全部出站流量的走向（VPN/代理/网关劫持），请确认来源"
        changes.append({
            "category": "route", "category_label": _KIND_LABELS["route"],
            "field": "route.added", "key": f"{alias}:{hop}",
            "old": "", "new": json.dumps(row, ensure_ascii=False),
            "summary": f"新增默认路由：下一跳 {hop}（{alias or '未知接口'}，有效跃点 {row.get('effective_metric', 0)}）",
            "severity": severity, "reason": reason,
        })
    for key in sorted(set(prev_map) - set(curr_map)):
        row = prev_map[key]
        hop, alias = str(row.get("next_hop") or "(空)"), str(row.get("interface_alias") or "")
        changes.append({
            "category": "route", "category_label": _KIND_LABELS["route"],
            "field": "route.removed", "key": f"{alias}:{hop}",
            "old": json.dumps(row, ensure_ascii=False), "new": "",
            "summary": f"移除默认路由：下一跳 {hop}（{alias or '未知接口'}）",
            "severity": "low",
            "reason": "默认路由被移除，请确认是否为网络切换/VPN 断开或管理员操作（仅记录变更）",
        })
    for key in sorted(set(prev_map) & set(curr_map)):
        old_row, new_row = prev_map[key], curr_map[key]
        if _route_signature(old_row) == _route_signature(new_row):
            continue
        hop, alias = str(new_row.get("next_hop") or "(空)"), str(new_row.get("interface_alias") or "")
        analysis = _route_analysis(new_row)
        severity = str(analysis.get("severity") or "none")
        if severity not in ("critical", "high", "medium"):
            severity = "medium"
        reason = str(analysis.get("risk_reason") or "")
        if not reason:
            reason = "默认路由跃点等参数发生变化，请确认是否为网络切换/VPN 调整或异常路由修改"
        changes.append({
            "category": "route", "category_label": _KIND_LABELS["route"],
            "field": "route.modified", "key": f"{alias}:{hop}",
            "old": json.dumps(old_row, ensure_ascii=False),
            "new": json.dumps(new_row, ensure_ascii=False),
            "summary": f"默认路由参数变更：下一跳 {hop}（{alias or '未知接口'}，"
                       f"有效跃点 {old_row.get('effective_metric', 0)} → {new_row.get('effective_metric', 0)}）",
            "severity": severity, "reason": reason,
        })
    return changes


def _gateway_arp_key(row: dict[str, Any]) -> tuple[str, str, str]:
    return (str(row.get("interface_index") or ""),
            str(row.get("interface_alias") or "").lower(),
            str(row.get("gateway") or ""))


def _diff_gateway_arp(prev_arp: list[Any], curr_arp: list[Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    prev_map = {_gateway_arp_key(row): row for row in prev_arp if isinstance(row, dict)}
    curr_map = {_gateway_arp_key(row): row for row in curr_arp if isinstance(row, dict)}
    for key in sorted(set(curr_map) - set(prev_map)):
        row = curr_map[key]
        alias = str(row.get("interface_alias") or "")
        gateway = str(row.get("gateway") or "")
        mac = str(row.get("mac") or "")
        changes.append({
            "category": "gateway_arp", "category_label": _KIND_LABELS["gateway_arp"],
            "field": "gateway_arp.added", "key": f"{alias}:{gateway}",
            "old": "", "new": f"{gateway} → {mac}",
            "summary": f"新增网关 ARP 绑定：{gateway} → {mac}（{alias or '未知接口'}）",
            "severity": "low",
            "reason": "发现新的默认网关 ARP 绑定（可能为 VPN/网卡切换或路由器变更），仅记录并建议核对",
        })
    for key in sorted(set(prev_map) - set(curr_map)):
        row = prev_map[key]
        alias = str(row.get("interface_alias") or "")
        gateway = str(row.get("gateway") or "")
        mac = str(row.get("mac") or "")
        changes.append({
            "category": "gateway_arp", "category_label": _KIND_LABELS["gateway_arp"],
            "field": "gateway_arp.removed", "key": f"{alias}:{gateway}",
            "old": f"{gateway} → {mac}", "new": "",
            "summary": f"移除网关 ARP 绑定：{gateway} → {mac}（{alias or '未知接口'}）",
            "severity": "low",
            "reason": "默认网关 ARP 绑定消失（可能为网络断开/网卡切换/VPN 退出），仅记录变更",
        })
    for key in sorted(set(prev_map) & set(curr_map)):
        old_mac = str(prev_map[key].get("mac") or "").upper()
        new_mac = str(curr_map[key].get("mac") or "").upper()
        if old_mac == new_mac:
            continue
        row = curr_map[key]
        alias = str(row.get("interface_alias") or "")
        gateway = str(row.get("gateway") or "")
        changes.append({
            "category": "gateway_arp", "category_label": _KIND_LABELS["gateway_arp"],
            "field": "gateway_arp.changed", "key": f"{alias}:{gateway}",
            "old": old_mac, "new": new_mac,
            "summary": f"网关 ARP 绑定变化：{gateway} 的 MAC {old_mac} → {new_mac}（{alias or '未知接口'}）",
            "severity": "high",
            "reason": "默认网关 MAC 地址发生变化，可能为路由器更换/网络重连，也可能是 ARP 欺骗/中间人攻击，请立即核对路由器真实 MAC",
        })
    return changes


def diff_snapshots(prev: dict[str, Any], curr: dict[str, Any]) -> list[dict[str, Any]]:
    """对比两个网络配置快照，返回结构化变更列表。"""
    changes = _diff_proxy(prev.get("proxy") or {}, curr.get("proxy") or {})
    changes.extend(_diff_lsp(prev.get("lsp") or {}, curr.get("lsp") or {}))
    # 旧基线没有 nsp 键时跳过 NSP 差异，避免旧记录升级后误报“新增”全部系统 NSP
    if "nsp" in prev and "nsp" in curr and isinstance(prev.get("nsp"), dict) and isinstance(curr.get("nsp"), dict):
        changes.extend(_diff_nsp(prev.get("nsp") or {}, curr.get("nsp") or {}))
    changes.extend(_diff_system_extras(prev, curr))
    return changes


def _local(tag: Any) -> str:
    text = str(tag)
    return text.rsplit("}", 1)[-1] if "}" in text else text


def parse_audit_events(xml_text: str, source: str) -> list[dict[str, Any]]:
    """解析 wevtutil XML：Security 4657 或 Sysmon 13 注册表事件。"""
    text = str(xml_text or "").strip()
    if not text:
        return []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []
    events: list[dict[str, Any]] = []
    for node in root.iter():
        if _local(node.tag) != "Event":
            continue
        event_id = ""
        event_time = ""
        data: dict[str, str] = {}
        for child in node.iter():
            local = _local(child.tag)
            if local == "EventID":
                event_id = str(child.text or "").strip()
            elif local == "TimeCreated":
                event_time = str(child.attrib.get("SystemTime") or "")
            elif local == "Data":
                name = str(child.attrib.get("Name") or "")
                if name:
                    data[name] = str(child.text or "")
        if source == "security_4657":
            if event_id != "4657":
                continue
            target = data.get("ObjectName") or ""
            value_name = data.get("ObjectValueName") or ""
            account = "\\".join(x for x in (data.get("SubjectDomainName"), data.get("SubjectUserName")) if x)
            process = data.get("ProcessName") or ""
            pid = data.get("ProcessId") or ""
            old_value = data.get("OldValue") or ""
            new_value = data.get("NewValue") or ""
        elif source == "sysmon_13":
            if event_id != "13":
                continue
            target = data.get("TargetObject") or ""
            value_name = target.rsplit("\\", 1)[-1] if "\\" in target else ""
            account = data.get("User") or ""
            process = data.get("Image") or ""
            pid = data.get("ProcessId") or ""
            old_value = ""
            new_value = data.get("Details") or ""
        else:
            continue
        if not target and not value_name:
            continue
        events.append({
            "source": source, "event_id": event_id, "time": event_time,
            "target": target, "value_name": value_name,
            "old_value": old_value, "new_value": new_value,
            "account": account, "process": process, "pid": pid,
        })
    return events


def _run_wevtutil(log_name: str, query: str, *, max_events: int = 100, timeout: float = 8.0) -> str:
    exe = shutil.which("wevtutil") or shutil.which("wevtutil.exe")
    if not exe:
        return ""
    cmd = [exe, "qe", log_name, f"/q:{query}", "/f:xml", "/rd:true", f"/c:{max_events}"]
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=flags)
    except (OSError, subprocess.SubprocessError):
        return ""
    if proc.returncode != 0 or not proc.stdout:
        return ""
    raw = proc.stdout
    try:
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            return raw.decode("utf-16", errors="replace")
        return raw.decode("utf-8-sig", errors="replace")
    except Exception:  # noqa: BLE001
        return ""


def _event_query(event_id: int, since: datetime, until: datetime) -> str:
    return (f"*[System[(EventID={event_id}) and "
            f"TimeCreated[@SystemTime>='{_winreg_time(since)}' and "
            f"@SystemTime<='{_winreg_time(until)}']]]")


def collect_registry_audit_events(since: datetime, until: datetime) -> list[dict[str, Any]]:
    """只读查询 Security 4657 与 Sysmon 13；无权限/未启用时返回空列表。"""
    if os.name != "nt":
        return []
    if until < since:
        since, until = until, since
    events: list[dict[str, Any]] = []
    sec_xml = _run_wevtutil("Security", _event_query(4657, since, until))
    if sec_xml:
        events.extend(parse_audit_events(sec_xml, "security_4657"))
    sysmon_xml = _run_wevtutil("Microsoft-Windows-Sysmon/Operational", _event_query(13, since, until))
    if sysmon_xml:
        events.extend(parse_audit_events(sysmon_xml, "sysmon_13"))
    return events


def match_events_to_changes(events: list[dict[str, Any]], changes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """把审计事件匹配到具体变更所属的配置类别/字段。"""
    proxy_changed = {str(c.get("field") or "").lower() for c in changes
                     if c.get("category") in ("proxy", "pac")}
    has_lsp = any(c.get("category") == "lsp" for c in changes)
    has_nsp = any(c.get("category") == "nsp" for c in changes)
    has_dns = any(c.get("category") == "dns" for c in changes)
    has_winhttp = any(c.get("category") == "winhttp_proxy" for c in changes)
    has_nrpt = any(c.get("category") == "nrpt" for c in changes)
    has_hosts = any(c.get("category") == "hosts_file" for c in changes)
    matched: list[dict[str, Any]] = []
    for event in events or []:
        target = str(event.get("target") or "").lower().replace("/", "\\")
        target_norm = target.replace(" ", "")
        value_name = str(event.get("value_name") or "").lower()
        hit = False
        if proxy_changed:
            if "internetsettings" in target_norm and "winhttpsettings" not in target_norm:
                if not value_name or value_name in proxy_changed:
                    hit = True
        if not hit and has_winhttp and ("winhttpsettings" in target_norm or
                                        ("internetsettings\\connections" in target_norm and value_name == "winhttpsettings")):
            hit = True
        if not hit and has_lsp and any(marker in target_norm for marker in (
                "protocol_catalog9", "winsock2\\parameters", "catalog_entries")) and "namespace_catalog5" not in target_norm:
            hit = True
        if not hit and has_nsp and "namespace_catalog5" in target_norm:
            hit = True
        if not hit and has_nrpt and "dnspolicyconfig" in target_norm:
            hit = True
        if not hit and has_dns and any(marker in target_norm for marker in (
                "tcpip\\parameters\\interfaces", "dhcpnameserver", "nameserver")):
            hit = True
        if not hit and has_hosts and any(marker in target_norm for marker in (
                "drivers\\etc\\hosts", "databasepath")):
            hit = True
        if hit:
            matched.append(event)
    seen: set[tuple[str, str, str, str, str]] = set()
    unique: list[dict[str, Any]] = []
    for event in matched:
        key = (str(event.get("source") or ""), str(event.get("time") or ""),
               str(event.get("account") or ""), str(event.get("process") or ""),
               str(event.get("pid") or ""))
        if key in seen:
            continue
        seen.add(key)
        unique.append(event)
    return unique


def summarize_changed_by(events: list[dict[str, Any]]) -> dict[str, Any]:
    if not events:
        return {
            "attributed": False,
            "accounts": [],
            "processes": [],
            "actors": [],
            "source": "none",
            "display": "未归因",
            "note": _ACTOR_NOTE,
        }
    accounts: list[str] = []
    processes: list[str] = []
    sources: list[str] = []
    actors: list[dict[str, Any]] = []
    for event in events:
        account = str(event.get("account") or "")
        process = str(event.get("process") or "")
        if account and account not in accounts:
            accounts.append(account)
        if process and process not in processes:
            processes.append(process)
        source = str(event.get("source") or "")
        if source and source not in sources:
            sources.append(source)
        actors.append({
            "account": account,
            "process": process,
            "pid": str(event.get("pid") or ""),
            "source": source,
            "time": str(event.get("time") or ""),
            "target": str(event.get("target") or ""),
            "value_name": str(event.get("value_name") or ""),
            "old_value": str(event.get("old_value") or ""),
            "new_value": str(event.get("new_value") or ""),
        })
    display_parts = []
    for actor in actors:
        account = actor["account"] or "未知账户"
        process = actor["process"] or "未知进程"
        display_parts.append(f"{account}（{process}）")
    display = "；".join(dict.fromkeys(display_parts))
    source_label = "Windows 安全日志 4657" if "security_4657" in sources else "Sysmon 事件 13"
    if "security_4657" in sources and "sysmon_13" in sources:
        source_label = "Windows 安全日志 4657 + Sysmon 13"
    return {
        "attributed": True,
        "accounts": accounts,
        "processes": processes,
        "actors": actors,
        "source": "+".join(sources) or "none",
        "source_label": source_label,
        "display": display,
        "note": f"来自 {source_label} 的注册表修改审核事件。",
    }


def _load_store(path: Path) -> tuple[dict[str, Any] | None, str]:
    try:
        if not path.exists():
            return None, ""
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("baseline"), dict):
            return None, "历史记录文件格式无效"
        if not isinstance(data.get("history"), list):
            data["history"] = []
        return data, ""
    except (OSError, ValueError, TypeError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def _save_store(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _observed_by() -> str:
    user = getpass.getuser() or ""
    domain = os.environ.get("USERDOMAIN") or ""
    if domain and user and "\\" not in user:
        return f"{domain}\\{user}"
    return user


def _max_severity(changes: list[dict[str, Any]]) -> str:
    if not changes:
        return "none"
    return max((str(c.get("severity") or "low") for c in changes),
               key=lambda level: _SEVERITY_RANK.get(level, 0))


def record_network_snapshot(store_path: str | Path | None = None,
                            records: list[dict[str, Any]] | None = None, *,
                            now: datetime | float | int | None = None,
                            lookup_actor: bool = True,
                            extras: dict[str, Any] | None = None,
                            include_system_extras: bool = True) -> dict[str, Any]:
    """保存当前网络配置快照并与上次快照对比，记录变更内容与变更者归因尝试结果。"""
    path = Path(store_path) if store_path else default_store_path()
    current_dt = _now_utc(now)
    current_snapshot = build_network_snapshot(
        records, include_system_extras=include_system_extras, extras=extras)
    with LOCK:
        store, load_error = _load_store(path)
        if store is None:
            baseline = current_snapshot
            history: list[dict[str, Any]] = []
            initialized = True
            entry = None
            changes: list[dict[str, Any]] = []
        else:
            baseline = store["baseline"]
            history = list(store.get("history") or [])
            changes = diff_snapshots(baseline, current_snapshot)
            initialized = False
            entry = None
            if changes:
                previous_at_raw = str(store.get("baseline_at") or store.get("updated_at") or "")
                try:
                    previous_dt = datetime.fromisoformat(previous_at_raw.replace("Z", "+00:00"))
                    if previous_dt.tzinfo is None:
                        previous_dt = previous_dt.replace(tzinfo=timezone.utc)
                except ValueError:
                    previous_dt = current_dt
                events: list[dict[str, Any]] = []
                if lookup_actor:
                    try:
                        events = collect_registry_audit_events(previous_dt, current_dt)
                    except Exception:  # noqa: BLE001 - 归因失败不能影响变更记录
                        events = []
                matched = match_events_to_changes(events, changes)
                changed_by = summarize_changed_by(matched)
                risk_severity = _max_severity(changes)
                entry = {
                    "id": uuid.uuid4().hex[:12],
                    "detected_at": _iso(current_dt),
                    "window_start": _iso(previous_dt),
                    "window_end": _iso(current_dt),
                    "changes": changes,
                    "summary": "；".join(str(c.get("summary") or "") for c in changes[:5])
                               + (" 等" if len(changes) > 5 else ""),
                    "risk_severity": risk_severity,
                    "risky": _SEVERITY_RANK.get(risk_severity, 0) >= 2,
                    "changed_by": changed_by,
                    "observed_by": _observed_by(),
                    "observed_from": "dreamav.network_change_log",
                }
                history.append(entry)
                history = history[-MAX_ENTRIES:]
        result_store = {
            "version": 1,
            "created_at": (store or {}).get("created_at") or _iso(current_dt),
            "updated_at": _iso(current_dt),
            "baseline_at": _iso(current_dt),
            "last_checked_at": _iso(current_dt),
            "baseline": current_snapshot,
            "history": history,
        }
        save_error = ""
        try:
            _save_store(path, result_store)
        except OSError as exc:
            save_error = f"{type(exc).__name__}: {exc}"
    if save_error:
        return {"ok": False, "error": f"保存网络配置变更历史失败：{save_error}",
                "initialized": initialized, "changed": False, "changes_count": 0,
                "entry": None, "history_count": len(history), "store": str(path)}
    result: dict[str, Any] = {
        "ok": True,
        "initialized": initialized,
        "changed": bool(changes),
        "changes_count": len(changes),
        "changes": changes,
        "entry": entry,
        "baseline_at": _iso(current_dt),
        "checked_at": _iso(current_dt),
        "history_count": len(history),
        "store": str(path),
        "observed_by": _observed_by(),
        "note": ("首次建立网络配置基线；后续巡检将自动对比并记录代理/PAC、Winsock LSP、Winsock 命名空间提供程序、"
                 "WinHTTP、DNS、NRPT、IPv4 默认路由、网关 ARP 与 hosts 变化。" if initialized else
                 ("检测到网络配置变更，已记录变更内容与时间"+(
                     "并完成变更者归因。" if entry and entry["changed_by"].get("attributed")
                     else "；变更者未归因（原因见 changed_by.note）。") if changes else
                  "与上次基线一致，无变更。")),
    }
    if load_error:
        result["warning"] = f"原历史记录无法读取（{load_error}），已重新建立基线。"
    return result


def network_change_history(store_path: str | Path | None = None, *,
                           limit: int = 50) -> dict[str, Any]:
    """读取网络配置变更历史（最新在前）。"""
    path = Path(store_path) if store_path else default_store_path()
    try:
        limit = max(1, min(500, int(limit)))
    except (TypeError, ValueError):
        limit = 50
    store, load_error = _load_store(path)
    if store is None:
        return {
            "ok": True, "items": [], "total": 0, "initialized": False,
            "baseline_at": "", "last_checked_at": "", "store": str(path),
            "warning": (f"历史记录无法读取：{load_error}" if load_error else ""),
            "note": "尚未建立网络配置基线；点击「检查网络配置」或运行 net-config-audit --record 后开始记录变更。",
        }
    history = list(store.get("history") or [])
    return {
        "ok": True,
        "items": list(reversed(history[-limit:])),
        "total": len(history),
        "initialized": True,
        "created_at": str(store.get("created_at") or ""),
        "baseline_at": str(store.get("baseline_at") or ""),
        "last_checked_at": str(store.get("last_checked_at") or ""),
        "store": str(path),
        "note": "代理/PAC、Winsock LSP、Winsock 命名空间提供程序、WinHTTP、DNS、NRPT、IPv4 默认路由、网关 ARP 与 hosts 配置变更历史；"
                "变更者优先来自 Windows 安全日志 4657 或 Sysmon 13，未检测到时标注未归因。",
    }

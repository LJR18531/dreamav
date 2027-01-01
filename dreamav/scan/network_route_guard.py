"""默认路由 / 网关 ARP 邻居缓存只读巡检（新防护项目）。

通过系统自带 Windows PowerShell 的 ``Get-NetRoute`` / ``Get-NetIPAddress`` /
``Get-NetNeighbor`` 只读获取：
- IPv4 默认路由（``0.0.0.0/0``）：下一跳不在该接口任何本地子网内 medium（可能是异常路由或
  VPN/点对点链路，需要确认）；下一跳为回环/未指定地址或格式异常 invalid/medium；
- ARP 邻居缓存：网关 MAC 同时对应其他 IP medium（ARP 欺骗/代理 ARP 线索）；
  同一 IP 在不同接口解析到不同 MAC medium（ARP 冲突/多网关异常）；网关为永久/静态 ARP 项 low；
  广播/组播/空 MAC 记录忽略；格式损坏记录 invalid。

本模块只读系统网络状态：不修改路由表、不发送 ARP/DNS/网络请求、不加载驱动或启动服务。
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import shutil
import subprocess
from typing import Any

KIND_LABELS = {
    "default_route": "IPv4 默认路由",
    "neighbor": "ARP 邻居缓存",
    "interface_address": "接口 IPv4 地址",
}
_MAC_RE = re.compile(r"^[0-9A-F]{2}(?:-[0-9A-F]{2}){5}$")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}
_BAD_MACS = {"", "FF-FF-FF-FF-FF-FF", "00-00-00-00-00-00"}

_PS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Select-Object DestinationPrefix,NextHop,InterfaceIndex,InterfaceAlias,RouteMetric,InterfaceMetric,Protocol,PolicyStore)
$addrs = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' } | Select-Object InterfaceIndex,InterfaceAlias,IPAddress,PrefixLength)
$neighbors = @(Get-NetNeighbor -AddressFamily IPv4 | Select-Object InterfaceIndex,InterfaceAlias,IPAddress,LinkLayerAddress,@{n='State';e={[string]$_.State}})
[pscustomobject]@{ ok = $true; routes = @($routes); addresses = @($addrs); neighbors = @($neighbors) } | ConvertTo-Json -Depth 5 -Compress
"""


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


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def normalize_mac(value: Any) -> str:
    text = str(value or "").strip().upper().replace(":", "-")
    if not text:
        return ""
    parts = text.split("-")
    if all(len(part) == 1 for part in parts) and len(parts) == 6:
        text = "-".join(f"0{part}" for part in parts)
    return text


def _iface_keys(record: dict[str, Any]) -> list[str]:
    keys: list[str] = []
    idx = str(record.get("interface_index") if record.get("interface_index") is not None else "").strip()
    alias = str(record.get("interface_alias") or "").strip().lower()
    if idx != "":
        keys.append(f"idx:{idx}")
    if alias:
        keys.append(f"alias:{alias}")
    return keys


def _iface_display(record: dict[str, Any]) -> str:
    alias = str(record.get("interface_alias") or "").strip()
    idx = str(record.get("interface_index") if record.get("interface_index") is not None else "").strip()
    if alias and idx:
        return f"{alias}（ifIndex {idx}）"
    return alias or (f"ifIndex {idx}" if idx else "未知接口")


def _normalize_ip(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return ipaddress.ip_address(text).compressed
    except ValueError:
        return ""


def analyze_default_route(record: dict[str, Any],
                          addresses: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """分析单条 IPv4 默认路由；addresses 传入接口地址用于计算下一跳是否在本地子网内。"""
    next_hop_raw = str(record.get("next_hop") if record.get("next_hop") is not None else record.get("gateway") or "").strip()
    destination = str(record.get("destination") or "0.0.0.0/0").strip()
    iface = _iface_display(record)
    location = str(record.get("location") or f"route:{iface}")
    row = _base_row("default_route", f"{destination} via {next_hop_raw or '(空)'}", location)
    row.update({
        "destination": destination,
        "next_hop": next_hop_raw,
        "interface_index": record.get("interface_index"),
        "interface_alias": str(record.get("interface_alias") or ""),
        "route_metric": _to_int(record.get("route_metric")),
        "interface_metric": _to_int(record.get("interface_metric")),
        "protocol": str(record.get("protocol") or ""),
    })
    row["effective_metric"] = row["route_metric"] + row["interface_metric"]
    row["value"] = f"下一跳 {next_hop_raw or '(空)'} · {iface} · 有效跃点 {row['effective_metric']}"
    if not next_hop_raw:
        row["severity"] = "invalid"
        row["issues"].append("invalid_default_route")
        row["reasons"].append("默认路由缺少下一跳地址（失效/损坏，不计入风险等级）")
        return _finish(row)
    try:
        hop_obj = ipaddress.ip_address(next_hop_raw)
    except ValueError:
        row["severity"] = "invalid"
        row["issues"].append("invalid_default_route")
        row["reasons"].append(f"默认路由下一跳地址格式无效：{next_hop_raw}（失效/损坏）")
        return _finish(row)
    if not isinstance(hop_obj, ipaddress.IPv4Address):
        row["severity"] = "invalid"
        row["issues"].append("invalid_default_route")
        row["reasons"].append(f"IPv4 默认路由下一跳不是 IPv4 地址：{next_hop_raw}（失效/损坏）")
        return _finish(row)
    row["next_hop"] = hop_obj.compressed
    row["target"] = hop_obj.compressed
    candidates: list[str] = []
    if hop_obj.is_loopback or hop_obj.is_unspecified or hop_obj.is_multicast:
        candidates.append("medium")
        row["issues"].append("suspicious_gateway")
        row["reasons"].append(f"默认路由下一跳为回环/未指定/组播地址：{hop_obj}，可能被异常路由劫持，请检查路由来源")
    elif addresses is not None:
        keys = set(_iface_keys(record))
        on_link = False
        same_iface: list[dict[str, Any]] = []
        for addr in addresses:
            if not isinstance(addr, dict):
                continue
            if keys and not (keys & set(_iface_keys(addr))):
                continue
            same_iface.append(addr)
            ip_text = str(addr.get("ip") or "").strip()
            prefix = _to_int(addr.get("prefix_length"), -1)
            if not ip_text or prefix < 0 or prefix > 32:
                continue
            try:
                network = ipaddress.ip_network(f"{ip_text}/{prefix}", strict=False)
            except ValueError:
                continue
            if hop_obj in network:
                on_link = True
                break
        if not on_link:
            candidates.append("medium")
            row["issues"].append("gateway_off_subnet")
            detail = f"（该接口未解析到本地地址）" if not same_iface else ""
            row["reasons"].append(
                f"默认路由下一跳 {hop_obj} 不在接口 {iface} 的任何本地子网内{detail}，"
                "可能被添加了异常路由，或为 VPN/点对点链路，请确认来源")
        elif not candidates:
            row["reasons"].append(f"默认路由正常：下一跳 {hop_obj}（{iface}，有效跃点 {row['effective_metric']}，本地子网内）")
    if candidates:
        row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0))
    elif not row["reasons"]:
        row["reasons"].append(f"默认路由：下一跳 {hop_obj}（{iface}，有效跃点 {row['effective_metric']}）")
    return _finish(row)


def analyze_neighbor(record: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
    """分析 ARP 邻居记录；context 包含 gateways 映射与 all_neighbors 用于 ARP 欺骗关联判断。"""
    ip_raw = str(record.get("ip") or record.get("IPAddress") or "").strip()
    mac = normalize_mac(record.get("mac") if record.get("mac") is not None else record.get("link_layer_address"))
    state = str(record.get("state") or "").strip()
    iface = _iface_display(record)
    location = str(record.get("location") or f"ARP:{iface}:{ip_raw}")
    row = _base_row("neighbor", f"{ip_raw or '(空)'} → {mac or '(无 MAC)'}", location)
    row.update({"ip": ip_raw, "mac": mac, "state": state, "interface_index": record.get("interface_index"),
                "interface_alias": str(record.get("interface_alias") or "")})
    row["value"] = f"{ip_raw} → {mac or '(空)'} ({state or '未知状态'}) · {iface}"
    if not ip_raw or not mac or not _MAC_RE.match(mac) or mac in _BAD_MACS or mac.startswith("01-00-5E"):
        row["severity"] = "invalid"
        row["issues"].append("invalid_neighbor")
        row["reasons"].append("ARP 邻居记录缺少有效 IP/MAC（失效/损坏，不计入分析）")
        return _finish(row)
    try:
        ip_obj = ipaddress.ip_address(ip_raw)
        if not isinstance(ip_obj, ipaddress.IPv4Address) or ip_obj.is_multicast or ip_obj.is_loopback:
            raise ValueError("non-unicast")
    except ValueError:
        row["severity"] = "invalid"
        row["issues"].append("invalid_neighbor")
        row["reasons"].append(f"ARP 邻居记录 IP 不是有效单播 IPv4 地址：{ip_raw}（失效/损坏）")
        return _finish(row)
    row["ip"] = ip_obj.compressed
    soho = context or {}
    gateways: dict[str, set[str]] = soho.get("gateways") or {}
    gateway_ips: set[str] = set()
    for key in _iface_keys(record):
        gateway_ips |= set(gateways.get(key) or set())
    all_neighbors = soho.get("all_neighbors") or []
    candidates: list[str] = []
    is_gateway = ip_obj.compressed in gateway_ips
    row["is_gateway"] = is_gateway
    if is_gateway:
        row["target"] = mac
        if state.strip().lower() in ("permanent", "static"):
            candidates.append("low")
            row["issues"].append("static_gateway_neighbor")
            row["reasons"].append("网关 IP 的 ARP 记录为静态/永久项，可能是手动绑定防 ARP 欺骗，也可能是异常配置，请确认来源")
        keys = set(_iface_keys(record))
        conflict_ips: list[str] = []
        for other in all_neighbors:
            if not isinstance(other, dict):
                continue
            if not (keys & set(_iface_keys(other))):
                continue
            other_ip = _normalize_ip(other.get("ip"))
            other_mac = normalize_mac(other.get("mac"))
            if other_ip and other_ip != ip_obj.compressed and other_mac == mac:
                if other_ip not in conflict_ips:
                    conflict_ips.append(other_ip)
        if conflict_ips:
            candidates.append("medium")
            row["issues"].append("duplicate_gateway_mac")
            row["reasons"].append(
                f"网关 {ip_obj.compressed} 的 MAC（{mac}）同时出现在同接口其他 IP（{', '.join(conflict_ips[:5])}），"
                "可能存在 ARP 欺骗/代理 ARP，请核对路由器真实 MAC")
    by_ip: dict[str, set[str]] = {}
    for other in all_neighbors:
        if not isinstance(other, dict):
            continue
        other_ip = _normalize_ip(other.get("ip"))
        other_mac = normalize_mac(other.get("mac"))
        if not other_ip or not other_mac or not _MAC_RE.match(other_mac) or other_mac in _BAD_MACS:
            continue
        by_ip.setdefault(other_ip, set()).add(other_mac)
    macs_for_ip = by_ip.get(ip_obj.compressed) or set()
    if len(macs_for_ip) > 1:
        candidates.append("medium")
        row["issues"].append("neighbor_mac_conflict")
        row["reasons"].append(
            f"同一 IP {ip_obj.compressed} 在不同接口/记录中解析到多个 MAC（{', '.join(sorted(macs_for_ip))}），"
            "可能存在 ARP 冲突或 ARP 欺骗，请确认是否多网卡/代理 ARP")
    if candidates:
        row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0))
    elif not row["reasons"]:
        if is_gateway:
            row["reasons"].append(f"网关 ARP 正常：{ip_obj.compressed} → {mac}（{state or '未知状态'}）")
        else:
            row["reasons"].append(f"ARP 邻居缓存正常：{ip_obj.compressed} → {mac}（{state or '未知状态'}）")
    return _finish(row)


def analyze_interface_address(record: dict[str, Any]) -> dict[str, Any]:
    ip_raw = str(record.get("ip") or record.get("IPAddress") or "").strip()
    prefix = _to_int(record.get("prefix_length") if record.get("prefix_length") is not None else record.get("PrefixLength"), -1)
    iface = _iface_display(record)
    location = str(record.get("location") or f"addr:{iface}")
    row = _base_row("interface_address", f"{ip_raw or '(空)'}/{prefix if prefix >= 0 else ''}", location)
    row.update({"ip": ip_raw, "prefix_length": prefix,
                "interface_index": record.get("interface_index"),
                "interface_alias": str(record.get("interface_alias") or "")})
    row["value"] = f"{ip_raw}/{prefix if prefix >= 0 else '?'} · {iface}"
    try:
        ip_obj = ipaddress.ip_address(ip_raw)
        if not isinstance(ip_obj, ipaddress.IPv4Address) or prefix < 0 or prefix > 32:
            raise ValueError("invalid")
    except ValueError:
        row["severity"] = "invalid"
        row["issues"].append("invalid_interface_address")
        row["reasons"].append("接口 IPv4 地址或前缀长度无效（失效/损坏，不计入风险等级）")
        return _finish(row)
    row["target"] = f"{ip_obj.compressed}/{prefix}"
    row["reasons"].append(f"接口地址：{ip_obj.compressed}/{prefix}（{iface}）")
    return _finish(row)


def analyze_route_record(record: dict[str, Any],
                         addresses: list[dict[str, Any]] | None = None,
                         context: dict[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("路由巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "default_route":
        return analyze_default_route(record, addresses)
    if kind == "neighbor":
        return analyze_neighbor(record, context)
    if kind == "interface_address":
        return analyze_interface_address(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的路由/ARP 巡检记录类型（失效/损坏）")
    return _finish(row)


def _run_route_powershell(timeout: float = 15.0) -> str:
    exe = shutil.which("powershell") or shutil.which("powershell.exe")
    if not exe:
        candidate = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows",
                                 "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        exe = candidate if os.path.isfile(candidate) else ""
    if not exe:
        exe = shutil.which("pwsh") or ""
    if not exe:
        raise RuntimeError("未找到 Windows PowerShell/pwsh，无法只读查询路由与邻居缓存")
    encoded = base64.b64encode(_PS_SCRIPT.encode("utf-16-le")).decode("ascii")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-EncodedCommand", encoded],
            capture_output=True, timeout=timeout, creationflags=flags)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"调用 PowerShell 查询路由/邻居缓存失败：{type(exc).__name__}: {exc}") from exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace")[:300] if proc.stderr else ""
        raise RuntimeError(f"PowerShell 查询路由/邻居缓存失败（退出码 {proc.returncode}）：{err}")
    raw = proc.stdout
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def parse_route_enumerator_output(text: str) -> dict[str, list[Any]]:
    """解析路由/邻居枚举器 JSON（容忍单元素数组被折叠为对象）。"""
    raw = str(text or "").strip()
    if not raw:
        raise RuntimeError("路由/邻居查询没有返回内容")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise RuntimeError(f"路由/邻居查询输出不是有效 JSON：{exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError("路由/邻居查询输出格式无效")
    if data.get("ok") is False:
        raise RuntimeError(str(data.get("error") or "路由/邻居查询返回失败"))
    return {
        "routes": _as_list(data.get("routes")),
        "addresses": _as_list(data.get("addresses")),
        "neighbors": _as_list(data.get("neighbors")),
    }


def normalize_route_records(data: dict[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for item in data.get("routes") or []:
        if not isinstance(item, dict):
            continue
        alias = str(item.get("InterfaceAlias") or item.get("interface_alias") or "")
        hop = str(item.get("NextHop") or item.get("next_hop") or "")
        records.append({
            "kind": "default_route",
            "destination": str(item.get("DestinationPrefix") or "0.0.0.0/0"),
            "next_hop": hop,
            "interface_index": item.get("InterfaceIndex"),
            "interface_alias": alias,
            "route_metric": _to_int(item.get("RouteMetric")),
            "interface_metric": _to_int(item.get("InterfaceMetric")),
            "protocol": str(item.get("Protocol") or ""),
            "policy_store": str(item.get("PolicyStore") or ""),
            "location": f"route:{alias or 'ifIndex'}:{hop}",
        })
    for item in data.get("addresses") or []:
        if not isinstance(item, dict):
            continue
        ip = str(item.get("IPAddress") or item.get("ip") or "")
        if ip.startswith("127."):
            continue
        alias = str(item.get("InterfaceAlias") or item.get("interface_alias") or "")
        records.append({
            "kind": "interface_address",
            "ip": ip,
            "prefix_length": _to_int(item.get("PrefixLength"), -1),
            "interface_index": item.get("InterfaceIndex"),
            "interface_alias": alias,
            "location": f"addr:{alias or 'ifIndex'}:{ip}",
        })
    for item in data.get("neighbors") or []:
        if not isinstance(item, dict):
            continue
        ip_text = str(item.get("IPAddress") or item.get("ip") or "").strip()
        mac = normalize_mac(item.get("LinkLayerAddress") if item.get("LinkLayerAddress") is not None
                            else item.get("mac"))
        alias = str(item.get("InterfaceAlias") or item.get("interface_alias") or "")
        # 过滤广播/组播/空 MAC/回环等系统噪声，不作为巡检记录
        if not ip_text or not mac or mac in _BAD_MACS or mac.startswith("01-00-5E"):
            continue
        probe = _normalize_ip(ip_text)
        if not probe:
            continue
        try:
            ip_obj = ipaddress.ip_address(probe)
            if not isinstance(ip_obj, ipaddress.IPv4Address) or ip_obj.is_multicast or ip_obj.is_loopback:
                continue
        except ValueError:
            continue
        records.append({
            "kind": "neighbor",
            "ip": probe,
            "mac": mac,
            "state": str(item.get("State") or ""),
            "interface_index": item.get("InterfaceIndex"),
            "interface_alias": alias,
            "location": f"ARP:{alias or 'ifIndex'}:{probe}",
        })
    return records


def enumerate_network_routes() -> list[dict[str, Any]]:
    """只读查询 IPv4 默认路由、接口地址与 ARP 邻居缓存；不修改系统。"""
    if os.name != "nt":
        raise RuntimeError("仅 Windows 支持默认路由/ARP 巡检；离线分析请传入 records")
    return normalize_route_records(parse_route_enumerator_output(_run_route_powershell()))


def audit_network_routes(records: list[dict[str, Any]] | None = None, *,
                         limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检默认路由与 ARP 邻居缓存；可传入 records 离线分析。"""
    if records is None:
        try:
            records = enumerate_network_routes()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    normalized = [record for record in (records or []) if isinstance(record, dict)]
    addresses = [record for record in normalized if record.get("kind") == "interface_address"]
    gateways: dict[str, set[str]] = {}
    for record in normalized:
        if record.get("kind") != "default_route":
            continue
        hop = _normalize_ip(record.get("next_hop") if record.get("next_hop") is not None else record.get("gateway"))
        if not hop:
            continue
        for key in _iface_keys(record):
            gateways.setdefault(key, set()).add(hop)
    neighbors = [record for record in normalized if record.get("kind") == "neighbor"]
    context = {"gateways": gateways, "all_neighbors": neighbors}
    analyzed: list[dict[str, Any]] = []
    for record in normalized:
        try:
            kind = record.get("kind")
            if kind == "default_route":
                analyzed.append(analyze_default_route(record, addresses))
            elif kind == "neighbor":
                analyzed.append(analyze_neighbor(record, context))
            elif kind == "interface_address":
                analyzed.append(analyze_interface_address(record))
            else:
                analyzed.append(analyze_route_record(record))
        except Exception:  # noqa: BLE001 - 单条异常不影响整体巡检
            continue
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["name"].lower()))
    return {
        "ok": True,
        "items": findings[:limit],
        "total": len(analyzed),
        "findings_count": len(findings),
        "truncated": len(findings) > limit,
        "risky_count": sum(1 for row in analyzed if row["risky"]),
        "invalid_count": sum(1 for row in analyzed if row["severity"] == "invalid"),
        "clean_count": sum(1 for row in analyzed if row["severity"] == "none"),
        "by_severity": by_severity,
        "routes_count": sum(1 for row in analyzed if row["kind"] == "default_route"),
        "neighbors_count": sum(1 for row in analyzed if row["kind"] == "neighbor"),
        "addresses_count": sum(1 for row in analyzed if row["kind"] == "interface_address"),
        "gateways_count": len({ip for values in gateways.values() for ip in values}),
        "note": "只读查询 IPv4 默认路由、接口地址与 ARP 邻居缓存，不修改路由表、不发送 ARP/DNS/网络请求、"
                "不加载驱动；VPN/多网卡/代理 ARP 可能产生正常的多网关或多 MAC 记录，请结合网络环境确认。",
    }

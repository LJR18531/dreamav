"""DHCP 租约巡检与局域网 DHCP 服务器安全探测（原创实现）。

借鉴同类安全软件「DHCP 检测」小工具的功能面：展示网卡 DHCP 租约、发现局域网内
活动 DHCP 服务器并提示异常；本模块不复制任何第三方代码、规则或常量。

设计边界与低误报原则：
- 被动巡检只读取本机网络适配器配置（Windows CIM/NetTCPIP 只读查询），不发包、不改配置；
- 租约检查只在**明确异常**时提升等级：仅获得 APIPA（169.254.0.0/16）地址、已启用 DHCP
  但无有效 IPv4 地址、DHCP 服务器地址格式非法/为回环或组播、租约已过期、DHCP 服务器
  不在本地子网（仅 low，提示可能为 DHCP 中继）；
- 主动探测需要调用方显式开启（``active=True`` / ``discover_dhcp_offers``），发送标准
  DHCPDISCOVER（不发送 REQUEST、不领取租约、不修改本机 IP），只接收 DHCPOFFER；
  单服务器且配置自洽视为正常；多服务器提供相同配置为 medium（可能是合法冗余），
  多服务器提供冲突网关/DNS/掩码为 high；不在已信任基线内的新服务器提示 medium；
  服务器给出的网关不在客户端子网内为 high（典型私接路由器/伪造 DHCP 症状）；
- 所有分析函数支持离线记录与模拟探测结果，便于单元测试；非 Windows 仅支持离线分析。
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import random
import shutil
import socket
import struct
import subprocess
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

KIND_LABELS = {
    "interface_lease": "DHCP 租约",
    "dhcp_offer": "DHCP 服务器应答",
    "dhcp_announcement": "局域网 DHCP 服务器",
}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}
_MAGIC = b"\x63\x82\x53\x63"
_BAD_SERVERS = {"0.0.0.0", "255.255.255.255", "127.0.0.1"}
_MAX_RECORDS = 512

_PS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
function Normalize-Guid($g) {
  if ($null -eq $g) { return '' }
  return ([string]$g).Trim().Trim('{', '}').ToLowerInvariant()
}
$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name, InterfaceDescription, InterfaceIndex, InterfaceGuid, MacAddress, Status)
$addrs = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object InterfaceIndex, IPAddress, PrefixLength)
$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object InterfaceIndex, NextHop)
$dnsRows = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object InterfaceIndex, ServerAddresses)
$cfgs = @(Get-CimInstance Win32_NetworkAdapterConfiguration -ErrorAction SilentlyContinue | Select-Object SettingID, Description, Index, MACAddress, IPEnabled, DHCPEnabled, DHCPServer, DHCPLeaseObtained, DHCPLeaseExpires, IPAddress, IPSubnet, DefaultIPGateway, DNSServerSearchOrder)
$rows = @()
foreach ($cfg in $cfgs) {
  if (-not $cfg.IPEnabled) { continue }
  $guid = Normalize-Guid $cfg.SettingID
  $ad = $adapters | Where-Object { (Normalize-Guid $_.InterfaceGuid) -eq $guid -and $guid -ne '' } | Select-Object -First 1
  if ($ad) { $idx = [int]$ad.InterfaceIndex } elseif ($null -ne $cfg.Index) { $idx = [int]$cfg.Index } else { $idx = -1 }
  $ips = @()
  foreach ($a in $addrs) {
    if ([int]$a.InterfaceIndex -eq $idx -and ([string]$a.IPAddress) -notlike '127.*') {
      $ips += [pscustomobject]@{ ip = [string]$a.IPAddress; prefix = [int]$a.PrefixLength }
    }
  }
  if ($ips.Count -eq 0 -and $cfg.IPAddress) {
    $rawIps = @($cfg.IPAddress)
    $rawMasks = @($cfg.IPSubnet)
    for ($i = 0; $i -lt $rawIps.Count; $i++) {
      $ip = [string]$rawIps[$i]
      if ($ip -match '^\d+\.\d+\.\d+\.\d+$') {
        $mask = ''
        if ($i -lt $rawMasks.Count) { $mask = [string]$rawMasks[$i] }
        $ips += [pscustomobject]@{ ip = $ip; prefix = -1; mask = $mask }
      }
    }
  }
  $gws = @()
  foreach ($r in $routes) { if ([int]$r.InterfaceIndex -eq $idx) { $gws += [string]$r.NextHop } }
  if ($gws.Count -eq 0 -and $cfg.DefaultIPGateway) { $gws = @($cfg.DefaultIPGateway | ForEach-Object { [string]$_ }) }
  $dnsList = @()
  foreach ($d in $dnsRows) { if ([int]$d.InterfaceIndex -eq $idx) { $dnsList += @($d.ServerAddresses | ForEach-Object { [string]$_ }) } }
  if ($dnsList.Count -eq 0 -and $cfg.DNSServerSearchOrder) { $dnsList = @($cfg.DNSServerSearchOrder | ForEach-Object { [string]$_ }) }
  $alias = ''
  $desc = ''
  $mac = ''
  $status = ''
  if ($ad) { $alias = [string]$ad.Name; $desc = [string]$ad.InterfaceDescription; $mac = [string]$ad.MacAddress; $status = [string]$ad.Status }
  if (-not $alias -and $cfg.Description) { $alias = [string]$cfg.Description }
  if (-not $desc -and $cfg.Description) { $desc = [string]$cfg.Description }
  if (-not $mac -and $cfg.MACAddress) { $mac = [string]$cfg.MACAddress }
  $leaseObtained = ''
  $leaseExpires = ''
  if ($cfg.DHCPLeaseObtained) { $leaseObtained = ([datetime]$cfg.DHCPLeaseObtained).ToUniversalTime().ToString('o') }
  if ($cfg.DHCPLeaseExpires) { $leaseExpires = ([datetime]$cfg.DHCPLeaseExpires).ToUniversalTime().ToString('o') }
  $rows += [pscustomobject]@{
    interface_alias = $alias
    description = $desc
    guid = $guid
    interface_index = $idx
    mac = $mac
    status = $status
    ipv4 = @($ips)
    ip = @($ips | ForEach-Object { $_.ip })
    gateway = @($gws)
    dns = @($dnsList)
    dhcp_enabled = [bool]$cfg.DHCPEnabled
    dhcp_server = ([string]$cfg.DHCPServer).Trim()
    lease_obtained = $leaseObtained
    lease_expires = $leaseExpires
    ip_enabled = [bool]$cfg.IPEnabled
  }
}
[pscustomobject]@{ ok = $true; interfaces = @($rows) } | ConvertTo-Json -Depth 7 -Compress
"""


# ------------------------------------------------------------------ 基础工具

def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _to_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off", ""):
        return False
    return default


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _normalize_ipv4(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        return ""
    return ip.compressed


def _is_apipa(ip: str) -> bool:
    try:
        return ipaddress.IPv4Address(ip) in ipaddress.IPv4Network("169.254.0.0/16")
    except ValueError:
        return False


def _is_bad_server(ip: str) -> bool:
    if not ip or ip in _BAD_SERVERS:
        return True
    try:
        obj = ipaddress.IPv4Address(ip)
    except ValueError:
        return True
    return bool(obj.is_loopback or obj.is_multicast or obj.is_unspecified or obj.is_reserved)


def mask_to_prefix(mask: Any) -> int:
    """点分十进制子网掩码转前缀长度；非法/非连续掩码返回 -1。"""
    text = str(mask or "").strip()
    if not text:
        return -1
    try:
        ip = ipaddress.IPv4Address(text)
        prefix = ipaddress.IPv4Network(f"0.0.0.0/{text}").prefixlen
    except ValueError:
        return -1
    expected = ((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF) if prefix else 0
    if int(ip) != expected:
        return -1
    return prefix


def _parse_time(value: Any) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number <= 0:
            return None
        # 兼容毫秒/秒时间戳与 CIM 的 100ns 间隔（异常大时忽略）
        if number > 1e14:
            return None
        return number / 1000.0 if number > 1e11 else number
    text = str(value).strip()
    if not text:
        return None
    # Windows PowerShell /Date(1700000000000)/
    if text.startswith("/Date(") and text.endswith(")/"):
        digits = text[6:-2].split("+")[0].split("-")[0]
        try:
            return float(digits) / 1000.0
        except ValueError:
            return None
    # CIM datetime: yyyymmddHHMMSS.ffffff+UUU
    if len(text) >= 14 and text[:14].isdigit():
        try:
            import datetime as _dt
            base = _dt.datetime.strptime(text[:14], "%Y%m%d%H%M%S")
            return base.replace(tzinfo=_dt.UTC).timestamp()
        except ValueError:
            return None
    try:
        from datetime import datetime
        iso = text.replace("Z", "+00:00")
        parsed = datetime.fromisoformat(iso)
        if parsed.tzinfo is None:
            return parsed.timestamp()
        return parsed.timestamp()
    except ValueError:
        return None


def _base_row(kind: str, name: str, location: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind),
        "name": name,
        "location": location,
        "value": "",
        "severity": "none",
        "issues": [],
        "reasons": [],
        "risk": "none",
        "score": 0,
        "invalid": False,
        "risky": False,
    }


def _finish(row: dict[str, Any]) -> dict[str, Any]:
    severity = row.get("severity") or "none"
    if severity in ("critical", "high", "medium", "low") and len(set(row.get("issues") or [])) > 1:
        score = min(100, _SCORES.get(severity, 0) + 5)
    else:
        score = _SCORES.get(severity, 0)
    row["risk"] = severity
    row["score"] = score
    row["invalid"] = severity == "invalid"
    row["risky"] = severity in ("critical", "high", "medium")
    row["risk_reason"] = "；".join(row.get("reasons") or [])
    return row


def _raise(row: dict[str, Any], level: str, code: str, reason: str) -> None:
    row["issues"].append(code)
    row["reasons"].append(reason)
    if _SEVERITY_RANK.get(level, 0) > _SEVERITY_RANK.get(row.get("severity") or "none", 0):
        row["severity"] = level


def _normalize_addresses(value: Any) -> list[dict[str, Any]]:
    """把 ipv4/ip/subnet_mask/prefix_length 等字段归一成 [{ip,prefix,mask}]。"""
    entries: list[dict[str, Any]] = []
    raw_ipv4 = value.get("ipv4") if isinstance(value, dict) else None
    if isinstance(raw_ipv4, list):
        for item in raw_ipv4:
            if isinstance(item, dict):
                ip = _normalize_ipv4(item.get("ip") or item.get("IPAddress"))
                prefix = _to_int(item.get("prefix") if item.get("prefix") is not None else item.get("prefix_length"), -1)
                mask = str(item.get("mask") or item.get("subnet_mask") or "")
                if prefix < 0 and mask:
                    prefix = mask_to_prefix(mask)
                if ip:
                    entries.append({"ip": ip, "prefix": prefix, "mask": mask})
            elif isinstance(item, str):
                ip = _normalize_ipv4(item)
                if ip:
                    entries.append({"ip": ip, "prefix": -1, "mask": ""})
    if entries:
        return entries
    ips = [_normalize_ipv4(x) for x in _as_list(value.get("ip") or value.get("IPAddress"))]
    ips = [x for x in ips if x]
    masks = _as_list(value.get("subnet_mask") or value.get("SubnetMask") or value.get("mask"))
    prefixes = _as_list(value.get("prefix_length") if value.get("prefix_length") is not None else value.get("prefix_lengths"))
    for idx, ip in enumerate(ips):
        mask = str(masks[idx]) if idx < len(masks) else ""
        prefix = _to_int(prefixes[idx], -1) if idx < len(prefixes) else -1
        if prefix < 0 and mask:
            prefix = mask_to_prefix(mask)
        entries.append({"ip": ip, "prefix": prefix, "mask": mask})
    return entries


def _networks_for(addresses: list[dict[str, Any]]) -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = []
    for entry in addresses:
        ip = entry.get("ip")
        prefix = entry.get("prefix", -1)
        if not ip or prefix < 0 or prefix > 32:
            continue
        try:
            nets.append(ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False))
        except ValueError:
            continue
    return nets


def _in_any_network(ip: str, networks: list[ipaddress.IPv4Network]) -> bool:
    try:
        obj = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return any(obj in net for net in networks)


# ------------------------------------------------------------------ 租约分析

def analyze_lease(record: dict[str, Any], now: float | None = None) -> dict[str, Any]:
    """分析单个网络适配器的 DHCP 租约记录（只读、无网络访问）。"""
    if not isinstance(record, dict):
        raise TypeError("DHCP 租约记录必须是字典")
    alias = str(record.get("interface_alias") or record.get("alias") or record.get("name")
                or record.get("description") or record.get("guid") or "未知接口").strip()
    location = str(record.get("location") or f"dhcp:{alias}")
    row = _base_row("interface_lease", alias, location)
    row.update({
        "interface_alias": alias,
        "guid": str(record.get("guid") or "").lower().strip("{}"),
        "interface_index": record.get("interface_index"),
        "mac": str(record.get("mac") or "").upper().replace(":", "-"),
    })

    malformed = []
    if "dhcp_enabled" in record and not isinstance(record.get("dhcp_enabled"), (bool, int)):
        if str(record.get("dhcp_enabled")).strip().lower() not in ("0", "1", "true", "false", "yes", "no"):
            malformed.append("dhcp_enabled")
    if malformed:
        row["severity"] = "invalid"
        row["issues"].append("invalid_dhcp_record")
        row["reasons"].append(f"DHCP 租约记录字段格式异常：{', '.join(malformed)}（不计入风险）")
        return _finish(row)

    ip_enabled = _to_bool(record.get("ip_enabled"), True)
    addresses = _normalize_addresses(record)
    dhcp_enabled = _to_bool(record.get("dhcp_enabled"), False)
    server_raw = str(record.get("dhcp_server") or record.get("DHCPServer") or "").strip()
    server = _normalize_ipv4(server_raw)
    gateways = [x for x in (_normalize_ipv4(v) for v in _as_list(record.get("gateway") or record.get("DefaultIPGateway"))) if x]
    dns_list = [x for x in (_normalize_ipv4(v) for v in _as_list(record.get("dns") or record.get("DNSServerSearchOrder"))) if x]
    networks = _networks_for(addresses)
    now_ts = time.time() if now is None else float(now)
    lease_expires = _parse_time(record.get("lease_expires") if record.get("lease_expires") is not None else record.get("DHCPLeaseExpires"))
    lease_obtained = _parse_time(record.get("lease_obtained") if record.get("lease_obtained") is not None else record.get("DHCPLeaseObtained"))

    row.update({
        "dhcp_enabled": dhcp_enabled,
        "ip_enabled": ip_enabled,
        "ipv4": [e["ip"] for e in addresses],
        "prefix_lengths": [e["prefix"] for e in addresses],
        "subnet_mask": [e["mask"] for e in addresses],
        "gateway": gateways,
        "dns": dns_list,
        "dhcp_server": server,
        "dhcp_server_raw": server_raw,
        "lease_obtained": lease_obtained,
        "lease_expires": lease_expires,
        "networks": [str(n) for n in networks],
    })

    if not ip_enabled or not addresses:
        row["severity"] = "none"
        row["reasons"].append("接口未启用 IPv4 或未分配 IPv4 地址")
        row["value"] = "未启用 IPv4"
        return _finish(row)

    valid_ips = [e["ip"] for e in addresses]
    non_apipa = [ip for ip in valid_ips if not _is_apipa(ip)]
    row["apipa"] = not non_apipa
    if not dhcp_enabled:
        row["value"] = f"静态地址 {', '.join(valid_ips)}（未启用 DHCP）"
        row["reasons"].append(row["value"])
        if gateways:
            row["reasons"].append(f"默认网关：{', '.join(gateways)}")
        return _finish(row)

    if not non_apipa:
        _raise(row, "high", "apipa_no_lease",
               f"接口 {alias} 已启用 DHCP，但仅获取到 APIPA 自动私有地址 {', '.join(valid_ips)}，"
               "未能从 DHCP 服务器获得有效租约（可能导致无法上网/访问局域网）")
    elif server_raw and not server:
        _raise(row, "medium", "invalid_dhcp_server",
               f"DHCP 服务器字段不是有效 IPv4 地址：{server_raw}（可能配置损坏或被异常写入）")
    elif server:
        if _is_bad_server(server):
            _raise(row, "high", "suspicious_dhcp_server",
                   f"DHCP 服务器地址为 {server}，属于回环/组播/保留地址，租约来源异常")
        elif networks and not _in_any_network(server, networks):
            _raise(row, "low", "dhcp_server_off_subnet",
                   f"DHCP 服务器 {server} 不在接口本地子网（{', '.join(str(n) for n in networks)}）内，"
                   "可能为合法的 DHCP 中继，也可能为跨网段伪造应答，请结合网络环境确认")
    elif non_apipa:
        # 有租约地址但注册表/接口信息未给出服务器地址：仅提示信息，不按风险处理
        _raise(row, "low", "dhcp_server_unknown",
               "已启用 DHCP 且持有有效地址，但未读取到 DHCP 服务器地址（可能租约缓存已清理）")

    if lease_expires is not None and lease_expires < now_ts - 1.0:
        _raise(row, "medium", "dhcp_lease_expired",
               f"DHCP 租约已过期（到期时间戳 {int(lease_expires)}），可能无法续租或网络配置异常")
    if lease_obtained is not None and lease_expires is not None and lease_expires <= lease_obtained:
        _raise(row, "low", "dhcp_lease_time_inconsistent",
               "DHCP 租约获取时间晚于或等于到期时间，租约时间记录不一致")

    if not row["issues"]:
        row["reasons"].append(
            f"DHCP 租约正常：{alias} 地址 {', '.join(valid_ips)}"
            + (f"，服务器 {server}" if server else "")
            + (f"，网关 {', '.join(gateways)}" if gateways else ""))
    row["value"] = (f"DHCP {', '.join(valid_ips)}"
                    + (f" ← 服务器 {server or '未知'}" if dhcp_enabled else ""))
    return _finish(row)


# ------------------------------------------------------------------ DHCP 报文

def _pack_option(code: int, payload: bytes) -> bytes:
    return bytes([code, len(payload)]) + payload


def build_dhcp_discover(mac: str, xid: int | None = None, hostname: str | None = None) -> tuple[bytes, int]:
    """构造标准 DHCPDISCOVER 广播报文；返回 (报文, 事务 ID)。"""
    cleaned = "".join(ch for ch in str(mac or "") if ch.isalnum())
    if len(cleaned) != 12:
        raise ValueError("MAC 地址格式无效")
    try:
        mac_bytes = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError("MAC 地址格式无效") from exc
    if xid is None:
        xid = random.SystemRandom().randrange(1, 0xFFFFFFFF)
    xid &= 0xFFFFFFFF
    packet = bytearray(240)
    packet[0] = 1          # BOOTREQUEST
    packet[1] = 1          # Ethernet
    packet[2] = 6          # MAC 长度
    packet[3] = 0
    struct.pack_into("!I", packet, 4, xid)
    struct.pack_into("!H", packet, 10, 0x8000)  # 广播标志，避免服务器单播到 chaddr
    packet[28:34] = mac_bytes
    packet[236:240] = _MAGIC
    options = bytearray()
    options += _pack_option(53, b"\x01")            # DHCP Discover
    options += _pack_option(55, bytes([1, 3, 6, 15, 28, 51, 58, 59]))
    options += _pack_option(61, b"\x01" + mac_bytes)  # Client Identifier
    if hostname:
        text = str(hostname).encode("idna", "ignore")[:63]
        if text:
            options += _pack_option(12, text)
    options += b"\xff"
    packet += options
    if len(packet) < 300:
        packet += b"\x00" * (300 - len(packet))
    return bytes(packet), xid


def parse_dhcp_offer(data: bytes, expected_xid: int | None = None) -> dict[str, Any] | None:
    """解析 DHCPOFFER；非 OFFER、报文损坏或 xid 不匹配时返回 None。"""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 240:
        return None
    if data[0] != 2 or data[236:240] != _MAGIC:
        return None
    xid = struct.unpack_from("!I", data, 4)[0]
    if expected_xid is not None and xid != (expected_xid & 0xFFFFFFFF):
        return None
    options: dict[int, bytes] = {}
    i = 240
    while i < len(data):
        code = data[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(data):
            break
        length = data[i + 1]
        if i + 2 + length > len(data):
            break
        options[code] = bytes(data[i + 2:i + 2 + length])
        i += 2 + length
    msg_type = options.get(53, b"\x00")[0] if options.get(53) else 0
    if msg_type != 2:  # OFFER
        return None
    server_raw = options.get(54, b"")
    server = _normalize_ipv4(socket.inet_ntoa(server_raw[:4])) if len(server_raw) >= 4 else ""
    if not server:
        server = _normalize_ipv4(socket.inet_ntoa(data[20:24]))
    offered_ip = _normalize_ipv4(socket.inet_ntoa(data[16:20]))
    mask = _normalize_ipv4(socket.inet_ntoa(options[1][:4])) if len(options.get(1, b"")) >= 4 else ""
    routers_raw = options.get(3, b"")
    routers = []
    for j in range(0, len(routers_raw) - 3, 4):
        ip = _normalize_ipv4(socket.inet_ntoa(routers_raw[j:j + 4]))
        if ip:
            routers.append(ip)
    dns_raw = options.get(6, b"")
    dns = []
    for j in range(0, len(dns_raw) - 3, 4):
        ip = _normalize_ipv4(socket.inet_ntoa(dns_raw[j:j + 4]))
        if ip:
            dns.append(ip)
    lease_time = struct.unpack_from("!I", options[51], 0)[0] if len(options.get(51, b"")) >= 4 else None
    chaddr = data[28:34].hex().upper()
    chaddr = "-".join(chaddr[j:j + 2] for j in range(0, 12, 2))
    return {
        "source": "dhcp_offer",
        "xid": xid,
        "server_id": server,
        "offered_ip": offered_ip,
        "subnet_mask": mask,
        "router": routers,
        "gateway": routers,
        "dns": dns,
        "lease_time": lease_time,
        "client_mac": chaddr,
        "raw_len": len(data),
    }


def _udp_discover(packet: bytes, xid: int, timeout: float = 3.0, *,
                  bind_host: str = "", bind_port: int = 68,
                  target: tuple[str, int] = ("255.255.255.255", 67)) -> list[dict[str, Any]]:
    """发送 DHCPDISCOVER 并收集 DHCPOFFER（只发送 DISCOVER，不发送 REQUEST）。"""
    if os.name != "nt":
        raise RuntimeError("主动 DHCP 探测仅支持 Windows")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    offers: list[dict[str, Any]] = []
    seen: set[str] = set()
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((bind_host, int(bind_port)))
        except OSError as exc:
            raise RuntimeError(
                f"无法绑定本地 UDP {bind_port} 端口接收 DHCP 应答：{type(exc).__name__}: {exc}") from exc
        sock.sendto(packet, target)
        deadline = time.monotonic() + max(0.2, min(10.0, float(timeout)))
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            sock.settimeout(remaining)
            try:
                data, addr = sock.recvfrom(4096)
            except TimeoutError:
                break
            except OSError:
                break
            offer = parse_dhcp_offer(data, expected_xid=xid)
            if not offer:
                continue
            offer["reported_by"] = str(addr[0]) if addr else ""
            key = offer.get("server_id") or offer.get("reported_by") or ""
            if key in seen:
                continue
            seen.add(key)
            offers.append(offer)
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return offers


def discover_dhcp_offers(timeout: float = 3.0, *, mac: str | None = None,
                         sender: Callable[..., list[dict[str, Any]]] | None = None) -> dict[str, Any]:
    """主动探测局域网 DHCP 服务器；仅发送标准 DHCPDISCOVER。"""
    try:
        mac_text = str(mac or "").strip()
        if not mac_text:
            node = random.SystemRandom().getrandbits(48)
            node = (node & ~0x020000000000) | 0x020000000000  # 本地管理地址
            mac_text = ":".join(f"{(node >> shift) & 0xFF:02X}" for shift in range(40, -1, -8))
        packet, xid = build_dhcp_discover(mac_text)
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "offers": [], "probe_sent": False}
    try:
        if sender is not None:
            raw = sender(packet, xid, timeout)
        else:
            raw = _udp_discover(packet, xid, timeout)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                "offers": [], "probe_sent": False, "xid": xid}
    offers: list[dict[str, Any]] = []
    for item in raw or []:
        if not isinstance(item, dict):
            continue
        offers.append(dict(item))
    return {"ok": True, "offers": offers, "probe_sent": True, "xid": xid,
            "note": "仅发送 DHCPDISCOVER 广播以发现 DHCP 服务器，不发送 REQUEST、不领取或更改本机租约。"}


# ------------------------------------------------------------------ 应答分析

def analyze_offer(offer: dict[str, Any], interface: dict[str, Any] | None = None) -> dict[str, Any]:
    """分析单条 DHCPOFFER 的自洽性与安全性。"""
    if not isinstance(offer, dict):
        raise TypeError("DHCPOFFER 必须是字典")
    server_raw = str(offer.get("server_id") or "").strip()
    server = _normalize_ipv4(server_raw)
    offered_raw = str(offer.get("offered_ip") or "").strip()
    offered = _normalize_ipv4(offered_raw)
    name = f"{server or server_raw or '未知服务器'} → {offered or offered_raw or '未知地址'}"
    row = _base_row("dhcp_offer", name, f"offer:{server or server_raw}:{offered or offered_raw}")
    row.update({
        "server_id": server,
        "offered_ip": offered,
        "server_raw": server_raw,
        "offered_raw": offered_raw,
        "reported_by": str(offer.get("reported_by") or ""),
        "subnet_mask": _normalize_ipv4(offer.get("subnet_mask")),
        "gateway": [x for x in (_normalize_ipv4(v) for v in _as_list(offer.get("router") or offer.get("gateway"))) if x],
        "dns": [x for x in (_normalize_ipv4(v) for v in _as_list(offer.get("dns"))) if x],
        "lease_time": _to_int(offer.get("lease_time"), -1) if offer.get("lease_time") is not None else None,
    })
    if not server or _is_bad_server(server):
        row["severity"] = "invalid"
        row["issues"].append("invalid_offer_server")
        row["reasons"].append(f"DHCPOFFER 缺少有效服务器标识：{server_raw or '(空)'}（忽略该应答）")
        return _finish(row)
    if not offered:
        row["severity"] = "invalid"
        row["issues"].append("invalid_offer_address")
        row["reasons"].append(f"DHCPOFFER 未给出有效客户端地址：{offered_raw or '(空)'}（忽略该应答）")
        return _finish(row)

    mask = row["subnet_mask"]
    prefix = mask_to_prefix(mask) if mask else -1
    networks: list[ipaddress.IPv4Network] = []
    if prefix >= 0:
        try:
            networks.append(ipaddress.IPv4Network(f"{offered}/{prefix}", strict=False))
        except ValueError:
            pass
    if networks:
        net = networks[0]
        if ipaddress.IPv4Address(offered) in (net.network_address, net.broadcast_address):
            _raise(row, "high", "offer_ip_network_or_broadcast",
                   f"DHCPOFFER 分配了网络地址/广播地址 {offered}/{prefix}，配置异常或存在投毒风险")
        for router in row["gateway"]:
            if router == offered:
                _raise(row, "high", "offer_router_is_client_ip",
                       f"DHCPOFFER 将客户端地址 {offered} 同时作为默认网关，可能导致流量被劫持")
            elif not _in_any_network(router, networks):
                _raise(row, "high", "offer_gateway_off_subnet",
                       f"DHCPOFFER 给出的默认网关 {router} 不在客户端子网 {net} 内，可能导致断网或流量劫持")
        if not _in_any_network(server, networks):
            _raise(row, "low", "offer_server_off_subnet",
                   f"DHCP 服务器 {server} 不在客户端子网 {net} 内，可能为合法的 DHCP 中继")
    if row["lease_time"] is not None and 0 <= row["lease_time"] < 60:
        _raise(row, "low", "offer_short_lease",
               f"DHCPOFFER 租期仅 {row['lease_time']} 秒，明显短于常见配置，可能为私接/测试 DHCP 服务")
    if interface:
        iface_nets = _networks_for(_normalize_addresses(interface))
        if iface_nets and not _in_any_network(offered, iface_nets):
            _raise(row, "low", "offer_off_interface_subnet",
                   f"DHCPOFFER 地址 {offered} 不在本机接口子网（{', '.join(str(n) for n in iface_nets)}）内")
    if not row["issues"]:
        row["reasons"].append(
            f"DHCPOFFER 正常：服务器 {server} 提供 {offered}"
            + (f"/{prefix}" if prefix >= 0 else "")
            + (f"，网关 {', '.join(row['gateway'])}" if row["gateway"] else ""))
    row["value"] = (f"{server} → {offered}"
                    + (f"/{prefix}" if prefix >= 0 else "")
                    + (f" 网关 {', '.join(row['gateway'])}" if row["gateway"] else ""))
    return _finish(row)


def analyze_offers(offers: Iterable[dict[str, Any]], interface: dict[str, Any] | None = None,
                   baseline: Iterable[str] | None = None) -> dict[str, Any]:
    """汇总多条 DHCPOFFER：识别多服务器、配置冲突与新服务器。"""
    valid_offers: list[dict[str, Any]] = []
    invalid_offers: list[dict[str, Any]] = []
    dedup: dict[str, dict[str, Any]] = {}
    for raw in offers or []:
        if isinstance(raw, (bytes, bytearray)):
            raw = parse_dhcp_offer(raw)
        if not isinstance(raw, dict):
            continue
        try:
            parsed = raw
            if isinstance(raw.get("raw"), (bytes, bytearray)):
                parsed = parse_dhcp_offer(raw.get("raw"), expected_xid=raw.get("xid")) or {}
            row = analyze_offer(parsed, interface)
        except Exception:  # noqa: BLE001
            continue
        if row["severity"] == "invalid":
            invalid_offers.append(row)
            continue
        server = row["server_id"]
        if server not in dedup:
            dedup[server] = row
            valid_offers.append(row)
    rows: list[dict[str, Any]] = list(valid_offers) + invalid_offers
    announcement_rows: list[dict[str, Any]] = []
    servers = sorted(dedup)
    if len(servers) > 1:
        signatures = {
            (tuple(sorted(row["gateway"])), tuple(sorted(row["dns"])), row["subnet_mask"])
            for row in valid_offers
        }
        conflict = len(signatures) > 1
        row = _base_row("dhcp_announcement", f"发现 {len(servers)} 个 DHCP 服务器",
                        "dhcp:announcement")
        row.update({"servers": servers, "conflicting": conflict})
        if conflict:
            row["severity"] = "high"
            row["issues"].append("multiple_dhcp_servers_conflict")
            row["reasons"].append(
                f"局域网内发现 {len(servers)} 个 DHCP 服务器（{', '.join(servers)}），且它们提供不同的"
                "地址/网关/DNS 配置；可能是私接路由器、恶意 DHCP 服务器或配置错误，请立即核实")
        else:
            row["severity"] = "medium"
            row["issues"].append("multiple_dhcp_servers")
            row["reasons"].append(
                f"局域网内发现 {len(servers)} 个 DHCP 服务器（{', '.join(servers)}）提供相同配置，"
                "可能为合法的 DHCP 冗余/故障转移，也可能是伪造服务器，请确认是否为已知设备")
        row["value"] = f"服务器：{', '.join(servers)}"
        announcement_rows.append(_finish(row))
    elif len(servers) == 1:
        row = _base_row("dhcp_announcement", "局域网 DHCP 服务器", "dhcp:announcement")
        row.update({"servers": servers, "conflicting": False})
        row["reasons"].append(f"仅收到一个 DHCP 服务器应答：{servers[0]}")
        row["value"] = servers[0]
        announcement_rows.append(_finish(row))

    trusted = sorted({_normalize_ipv4(x) for x in (baseline or []) if _normalize_ipv4(x)})
    if trusted and servers:
        unknown = [s for s in servers if s not in trusted]
        if unknown:
            row = _base_row("dhcp_announcement", "新的 DHCP 服务器", "dhcp:baseline")
            row.update({"servers": unknown, "trusted_servers": trusted})
            row["severity"] = "medium"
            row["issues"].append("new_dhcp_server")
            row["reasons"].append(
                f"发现不在已信任基线内的 DHCP 服务器：{', '.join(unknown)}（已信任：{', '.join(trusted)}）；"
                "可能为合法更换路由器/新增冗余，也可能是私接或伪造 DHCP 服务器，请确认")
            row["value"] = ", ".join(unknown)
            announcement_rows.append(_finish(row))

    rows.extend(announcement_rows)
    return {
        "ok": True,
        "items": rows,
        "servers": servers,
        "offers_count": len(valid_offers),
        "invalid_offers": len(invalid_offers),
        "baseline": trusted,
    }


# ------------------------------------------------------------------ 枚举与入口

def _run_dhcp_powershell(timeout: float = 15.0) -> str:
    exe = shutil.which("powershell") or shutil.which("powershell.exe")
    if not exe:
        candidate = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows",
                                 "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        exe = candidate if os.path.isfile(candidate) else ""
    if not exe:
        exe = shutil.which("pwsh") or ""
    if not exe:
        raise RuntimeError("未找到 Windows PowerShell/pwsh，无法只读查询 DHCP 配置")
    encoded = base64.b64encode(_PS_SCRIPT.encode("utf-16-le")).decode("ascii")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-EncodedCommand", encoded],
            capture_output=True, timeout=timeout, creationflags=flags)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"调用 PowerShell 查询 DHCP 配置失败：{type(exc).__name__}: {exc}") from exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace")[:300] if proc.stderr else ""
        raise RuntimeError(f"PowerShell 查询 DHCP 配置失败（退出码 {proc.returncode}）：{err}")
    raw = proc.stdout
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def parse_dhcp_enumerator_output(text: str) -> list[dict[str, Any]]:
    raw = str(text or "").strip()
    if not raw:
        raise RuntimeError("DHCP 配置查询没有返回内容")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise RuntimeError(f"DHCP 配置查询输出不是有效 JSON：{exc}") from exc
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if not isinstance(data, dict):
        raise RuntimeError("DHCP 配置查询输出格式无效")
    if data.get("ok") is False:
        raise RuntimeError(str(data.get("error") or "DHCP 配置查询返回失败"))
    rows = data.get("interfaces")
    if isinstance(rows, dict):
        rows = [rows]
    return [x for x in (rows or []) if isinstance(x, dict)]


def enumerate_dhcp_leases(timeout: float = 15.0) -> list[dict[str, Any]]:
    """只读枚举本机网络适配器 DHCP 租约（Windows）。"""
    if os.name != "nt":
        raise RuntimeError("仅 Windows 支持 DHCP 租约枚举；离线分析请传入 records")
    return parse_dhcp_enumerator_output(_run_dhcp_powershell(timeout=timeout))


def normalize_trusted_servers(servers: Iterable[Any]) -> list[str]:
    """过滤并去重有效的单播 IPv4 服务器地址。"""
    cleaned: list[str] = []
    for item in servers or []:
        ip = _normalize_ipv4(item)
        if ip and not _is_bad_server(ip) and ip not in cleaned:
            cleaned.append(ip)
    return cleaned


def load_trusted_servers(path: str | os.PathLike[str] | None) -> list[str]:
    """读取已信任 DHCP 服务器基线（JSON：{"servers": [...]} 或列表）。"""
    if not path:
        return []
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    rows = data.get("servers") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        return []
    result: list[str] = []
    for item in rows:
        ip = _normalize_ipv4(item)
        if ip and not _is_bad_server(ip) and ip not in result:
            result.append(ip)
    return result


def save_trusted_servers(path: str | os.PathLike[str], servers: Iterable[str]) -> dict[str, Any]:
    """保存已信任 DHCP 服务器基线（用于发现新服务器），仅接受有效单播 IPv4。"""
    cleaned = normalize_trusted_servers(servers)
    if not cleaned:
        return {"ok": False, "error": "至少需要一个有效的 DHCP 服务器 IPv4 地址"}
    p = Path(path)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "servers": cleaned}
        p.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as exc:
        return {"ok": False, "error": f"写入 DHCP 信任基线失败：{type(exc).__name__}: {exc}"}
    return {"ok": True, "servers": cleaned, "path": str(p)}


def audit_dhcp(records: list[dict[str, Any]] | None = None, *,
               active: bool = False, timeout: float = 3.0,
               offers: list[dict[str, Any]] | None = None,
               now: float | None = None,
               baseline: Iterable[str] | None = None,
               probe_func: Callable[..., dict[str, Any]] | None = None,
               limit: int = 200) -> dict[str, Any]:
    """DHCP 租约巡检 + 可选的局域网 DHCP 服务器主动探测。

    - ``records`` 传入时完全离线分析；为 None 时在 Windows 上只读枚举本机租约；
    - ``active=True`` 或传入 ``offers`` 时分析 DHCPOFFER；``probe_func`` 可注入模拟探测；
    - 主动探测仅发送 DHCPDISCOVER，不发送 REQUEST、不更改本机网络配置。
    """
    if records is None:
        if os.name != "nt":
            return {"ok": False, "error": "仅 Windows 支持 DHCP 租约巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}, "interfaces_count": 0,
                    "dhcp_enabled_count": 0, "servers": [], "offers": []}
        try:
            records = enumerate_dhcp_leases()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}, "interfaces_count": 0,
                    "dhcp_enabled_count": 0, "servers": [], "offers": []}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    analyzed: list[dict[str, Any]] = []
    raw_records = [r for r in (records or []) if isinstance(r, dict)][:_MAX_RECORDS]
    for record in raw_records:
        try:
            analyzed.append(analyze_lease(record, now=now))
        except Exception:  # noqa: BLE001 - 单条损坏记录不影响整体巡检
            continue

    probe_error = ""
    probe_sent = False
    effective_offers: list[dict[str, Any]] = list(offers or [])
    if active and not effective_offers:
        probe = (probe_func or discover_dhcp_offers)(timeout=timeout)
        if isinstance(probe, dict):
            if probe.get("ok") is False:
                probe_error = str(probe.get("error") or "主动 DHCP 探测失败")
            probe_sent = bool(probe.get("probe_sent"))
            effective_offers = [x for x in (probe.get("offers") or []) if isinstance(x, dict)]
        else:
            probe_error = "主动 DHCP 探测返回格式无效"
    offer_result: dict[str, Any] | None = None
    if effective_offers or offers is not None or active:
        # 多网卡时无法确定探测应答来自哪个接口，避免误报跨子网提示，仅在单接口时传入。
        single_iface = raw_records[0] if len(raw_records) == 1 else None
        offer_result = analyze_offers(effective_offers, interface=single_iface, baseline=baseline)
        analyzed.extend(offer_result.get("items") or [])

    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["name"].lower()))
    servers = offer_result.get("servers", []) if offer_result else []
    if not servers:
        for row in analyzed:
            if row["kind"] == "interface_lease" and row.get("dhcp_server"):
                if row["dhcp_server"] not in servers:
                    servers.append(row["dhcp_server"])
    result: dict[str, Any] = {
        "ok": True,
        "items": findings[:limit],
        "total": len(analyzed),
        "findings_count": len(findings),
        "truncated": len(findings) > limit,
        "risky_count": sum(1 for row in analyzed if row["risky"]),
        "invalid_count": sum(1 for row in analyzed if row["severity"] == "invalid"),
        "clean_count": sum(1 for row in analyzed if row["severity"] == "none"),
        "by_severity": by_severity,
        "interfaces_count": sum(1 for row in analyzed if row["kind"] == "interface_lease"),
        "dhcp_enabled_count": sum(1 for row in analyzed
                                  if row["kind"] == "interface_lease" and row.get("dhcp_enabled")),
        "servers": servers,
        "offers": effective_offers,
        "probe_sent": probe_sent,
        "probe_error": probe_error,
        "note": "只读检查本机 DHCP 租约；仅当显式开启主动探测时才发送标准 DHCPDISCOVER 广播，"
                "不发送 REQUEST、不领取租约、不修改网络配置；多 DHCP 服务器/新服务器可能为合法冗余，"
                "请结合路由器与局域网环境确认。",
    }
    if baseline is not None:
        result["baseline"] = sorted({_normalize_ipv4(x) for x in baseline if _normalize_ipv4(x)})
    return result

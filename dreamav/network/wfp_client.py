from __future__ import annotations

import ctypes as ct
import ipaddress
import ntpath
import os
import struct
from datetime import datetime, timezone
from ctypes import wintypes as win
from typing import Iterable

ABI = 2
MAX_RULES = 4096
MAX_EVENTS = 256
EVENT_APP_ID_BYTES = 128
MAX_LEASES = 32
LEASE_APP_ID_BYTES = 128
LEASE_TTL_MAX = 86400
ANY_GENERATION = (1 << 64) - 1
DEVICE = r"\\.\Global\DreamAVWfp"
ENABLED, LOCAL_ADDRESS, REMOTE_ADDRESS = 1, 2, 4
MATCH_ALL, PREFIXED, NETWORK_POLICY = 8, 16, 32
NETWORK_ID_START, NETWORK_ID_LIMIT = 0x4E430000, 0x4E431000
LEASE_ID_START, LEASE_ID_LIMIT = 0x4E450000, 0x4E451000
RULE_FLAG_LEASE = 0x40
RULE_FLAG_LOCKDOWN = 0x80
RULE_FLAG_VELOCITY = 0x100
RULE_FLAG_SWEEP = 0x200
RULE_FLAG_PORT_SCAN = 0x400
LOCKDOWN_ID = 0x4E470000
VELOCITY_ID = 0x4E480000
SWEEP_ID = 0x4E490000
PORT_SCAN_ID = 0x4E4A0000
MAX_LOCKDOWN_ALLOW_PIDS = 8
MAX_EGRESS_PROCESSES = 64
MAX_EGRESS_ALLOW_PIDS = 32
MAX_EGRESS_TARGETS = 16
EGRESS_WINDOW_MAX = 60
EGRESS_CONNECTIONS_MAX = 4096
EGRESS_COOLDOWN_MAX = 3600
EGRESS_FLAG_EVICT = 1
EGRESS_MODE_OFF, EGRESS_MODE_MONITOR, EGRESS_MODE_BRAKE = 0, 1, 2
EGRESS_MODES = {"off": EGRESS_MODE_OFF, "monitor": EGRESS_MODE_MONITOR, "brake": EGRESS_MODE_BRAKE}
MAX_SWEEP_SOURCES = 64
MAX_SWEEP_ALLOW_SOURCES = 8
MAX_SWEEP_PORTS = 16
SWEEP_WINDOW_MAX = 60
SWEEP_CONNECTIONS_MAX = 4096
SWEEP_COOLDOWN_MAX = 3600
SWEEP_FLAG_EVICT = 1
SWEEP_MODE_OFF, SWEEP_MODE_MONITOR, SWEEP_MODE_BRAKE = 0, 1, 2
SWEEP_MODES = {"off": SWEEP_MODE_OFF, "monitor": SWEEP_MODE_MONITOR, "brake": SWEEP_MODE_BRAKE}
MAX_PORT_SCAN_PROCESSES = 64
MAX_PORT_SCAN_ALLOW_PIDS = 16
MAX_PORT_SCAN_HOSTS = 16
MAX_PORT_SCAN_PORTS = 32
PORT_SCAN_WINDOW_MAX = 60
PORT_SCAN_COOLDOWN_MAX = 3600
PORT_SCAN_FLAG_EVICT = 1
PORT_SCAN_MODE_OFF, PORT_SCAN_MODE_MONITOR, PORT_SCAN_MODE_BRAKE = 0, 1, 2
PORT_SCAN_MODES = {"off": PORT_SCAN_MODE_OFF, "monitor": PORT_SCAN_MODE_MONITOR,
                   "brake": PORT_SCAN_MODE_BRAKE}
LEASE_OUTBOUND, LEASE_INBOUND, LEASE_BOTH = 1, 2, 3
MAX_TRACKED_FLOWS = 256
READY, CAP_POLICY, CAP_EVENTS, CAP_LEASES, CAP_FLOW_EVICT, CAP_LOCKDOWN, CAP_EGRESS_GUARD, CAP_SWEEP_GUARD = 1, 2, 4, 8, 16, 32, 64, 128
CAP_PORT_SCAN_GUARD = 256
CAP_PACKET_FILTER = 512
CAP_POLICY_EVICT = 1024
CAP_URL_FILTER = 2048
MAX_URL_DOMAINS = 524288
URL_MAX_DOMAIN_LENGTH = 253
EVENT_FLAG_LOOPBACK, EVENT_FLAG_V4_MAPPED, EVENT_FLAG_FLOW_EVICTED, EVENT_FLAG_LOCKDOWN, EVENT_FLAG_VELOCITY, EVENT_FLAG_SWEEP = 1, 2, 4, 8, 16, 32
EVENT_FLAG_PORT_SCAN = 64
EVENT_FLAG_URL_FILTER = 128
EVENT_FLAG_URL_DNS = 256
EVENT_FLAG_URL_TLS = 512
EVENT_FLAG_URL_HTTP = 1024
# WFP STREAM 层 HTTP 漏洞盾命中事件；AppId 字段承载规则 ID。
EVENT_FLAG_HTTP_EXPLOIT = 2048
# Driver-owned rule bit: default-deny rule that is safe to enforce per packet at
# the transport layers without app/PID context (only emitted when no panel
# permit rule depends on a program selector).
PACKET_DEFAULT = 0x800
POLICY_DRIVER_VERSION = "2.0.0"
ERROR_REVISION_MISMATCH = 1306
DIRECTIONS = {"outbound": 0, "inbound": 1}
PROTOCOLS = {"ANY": 0, "TCP": 6, "UDP": 17}
_PROTOCOL_EXTRA = {
    "ICMP": 1, "IGMP": 2, "IPIP": 4, "GRE": 47, "ESP": 50, "AH": 51,
    "ICMPV6": 58, "EIGRP": 88, "L2TP": 115, "SCTP": 132, "UDPLITE": 136,
}
ACTIONS = {"PERMIT": 1, "BLOCK": 2}
_DIRECTION_NAMES = {value: key for key, value in DIRECTIONS.items()}
_ACTION_NAMES = {value: key for key, value in ACTIONS.items()}
_PROTOCOL_NAMES = {**{value: key for key, value in PROTOCOLS.items()},
                   **{value: key for key, value in _PROTOCOL_EXTRA.items()}}
REQUEST = struct.Struct("<II")
TABLE = struct.Struct("<IIIIQ")
RULE = struct.Struct("<IIIIQ16s16sHHBBBBII1040s128s")
VERSION = struct.Struct("<IIIIIi")
STATS = struct.Struct("<IIQQQQQQIi")
RULE_STATS = struct.Struct("<IIQQ")
EVENT_QUERY = struct.Struct("<IIQII")
EVENT_HEADER = struct.Struct("<IIIIQQQQ")
EVENT = struct.Struct("<IIIBBBBQQQ16s16sHHII128sI")
LEASE_CREATE = struct.Struct("<IIQIIII1040s128s")
LEASE_CONTROL = struct.Struct("<IIII")
LEASE_RESPONSE = struct.Struct("<IIIIQQ")
LEASE_HEADER = struct.Struct("<IIIIQ")
LEASE_INFO = struct.Struct("<IIIIQQQQQII128s128s")
FLOW_STATS = struct.Struct("<IIIIQQQQQ")
LOCKDOWN_CREATE = struct.Struct("<IIII8Q128s")
LOCKDOWN_STATUS = struct.Struct("<IIIII4xQQQQQ8Q128s")
EGRESS_CONFIG = struct.Struct("<10I32Q128s")
EGRESS_STATUS = struct.Struct("<12I9Q32Q128sII")
SWEEP_SOURCE = struct.Struct("<I16sI")
SWEEP_CONFIG = struct.Struct("<10I" + "I16sI" * 8 + "128s")
SWEEP_STATUS = struct.Struct("<12I9Q" + "I16sI" * 8 + "128sII")
PORT_SCAN_CONFIG = struct.Struct("<10I16Q128s")
PORT_SCAN_STATUS = struct.Struct("<12I9Q16Q128sII")
URL_FILTER_HEADER = struct.Struct("<IIIIQ")
URL_ENTRY = struct.Struct("<QII")
URL_FILTER_STATUS = struct.Struct("<IIIIQQQQQiI")
FILETIME_EPOCH_DELTA = 116444736000000000


def _code(function: int, access: int) -> int:
    return (0x12 << 16) | (access << 14) | (function << 2)


SET_RULES = _code(0x800, 2)
CLEAR_RULES = _code(0x801, 2)
GET_STATS = _code(0x802, 1)
GET_VERSION = _code(0x803, 1)
GET_RULES = _code(0x804, 1)
GET_EVENTS = _code(0x805, 1)
CLEAR_EVENTS = _code(0x806, 2)
CONTAIN_LEASE = _code(0x807, 2)
GET_LEASES = _code(0x808, 1)
RELEASE_LEASE = _code(0x809, 2)
RENEW_LEASE = _code(0x80A, 2)
GET_FLOW_STATS = _code(0x80B, 1)
SET_LOCKDOWN = _code(0x80C, 2)
GET_LOCKDOWN = _code(0x80D, 1)
CLEAR_LOCKDOWN = _code(0x80E, 2)
SET_EGRESS_GUARD = _code(0x80F, 2)
GET_EGRESS_GUARD = _code(0x810, 1)
CLEAR_EGRESS_GUARD = _code(0x811, 2)
SET_SWEEP_GUARD = _code(0x812, 2)
GET_SWEEP_GUARD = _code(0x813, 1)
CLEAR_SWEEP_GUARD = _code(0x814, 2)
SET_PORT_SCAN_GUARD = _code(0x815, 2)
GET_PORT_SCAN_GUARD = _code(0x816, 1)
CLEAR_PORT_SCAN_GUARD = _code(0x817, 2)
SET_URL_FILTER = _code(0x818, 2)
GET_URL_FILTER = _code(0x819, 1)
CLEAR_URL_FILTER = _code(0x81A, 2)


class _Blob(ct.Structure):
    _fields_ = [("size", ct.c_uint32), ("data", ct.c_void_p)]


def application_id(path: str) -> bytes:
    drive, tail = ntpath.splitdrive(path)
    if (len(drive) != 2 or not drive[0].isascii() or not drive[0].isalpha() or drive[1] != ":" or
            not tail.startswith(("\\", "/")) or any(c in path for c in '\x00*?') or ":" in tail):
        raise ValueError("程序路径必须是本地盘符的绝对文件路径")
    api = ct.WinDLL("fwpuclnt", use_last_error=True)
    get_id = api.FwpmGetAppIdFromFileName0
    get_id.argtypes = [win.LPCWSTR, ct.POINTER(ct.POINTER(_Blob))]
    get_id.restype = win.DWORD
    free = api.FwpmFreeMemory0
    free.argtypes = [ct.POINTER(ct.POINTER(_Blob))]
    free.restype = None
    blob = ct.POINTER(_Blob)()
    error = get_id(ntpath.normpath(path), ct.byref(blob))
    if error:
        raise OSError(f"WFP 无法转换程序路径 (0x{error:08x})：{path}")
    try:
        if not blob or not blob.contents.data or not 4 <= blob.contents.size <= 1040:
            raise ValueError("WFP 程序标识长度无效")
        return ct.string_at(blob.contents.data, blob.contents.size)
    finally:
        free(ct.byref(blob))


def _uint(value: int | str, bits: int, field: str) -> int:
    if type(value) is not int and not (isinstance(value, str) and value.isascii() and value.isdecimal()):
        raise ValueError(f"{field} 必须是整数")
    number = int(value)
    if not 0 <= number < (1 << bits):
        raise ValueError(f"{field} 超出范围")
    return number


def _address(text: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address | None, int | None]:
    if not text:
        return None, None
    if "%" in text:
        raise ValueError("地址必须是无 zone 的 IPv4/IPv6 地址")
    if "/" in text:
        net = ipaddress.ip_network(text, strict=False)
        return net.network_address, net.prefixlen
    return ipaddress.ip_address(text), None


def protocol_number(value: object, *, allow_any: bool = True) -> int:
    """Resolve a protocol name or decimal number (0..255) to its IP protocol value."""
    if isinstance(value, bool):
        raise ValueError("协议编号无效")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip().upper()
        if text in PROTOCOLS:
            number = PROTOCOLS[text]
        elif text in _PROTOCOL_EXTRA:
            number = _PROTOCOL_EXTRA[text]
        elif text.isascii() and text.isdecimal():
            number = int(text)
        else:
            raise ValueError(f"不支持的 IP 协议：{value}")
    else:
        raise ValueError("协议必须是名称或数字")
    if not 0 <= number <= 255 or (number == 0 and not allow_any):
        raise ValueError("协议编号超出范围")
    return number


def pack_rule(rule_id: int, *, direction: str = "outbound", protocol: str | int = "ANY",
              local_address: str = "", remote_address: str = "", local_port: int = 0,
              remote_port: int = 0, process_id: int = 0, program: str = "", priority: int = 0,
              action: str = "BLOCK", enabled: bool = True, family: int = 0, name: str = "",
              match_all: bool = False, network_policy: bool = False,
              packet_default: bool = False) -> bytes:
    if not isinstance(name, str) or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError("规则名不能包含控制字符")
    label = name.encode("utf-16-le")
    if len(label) >= 128:
        raise ValueError("规则名最多 63 个 UTF-16 代码单元")
    rid = _uint(rule_id, 32, "RuleId")
    priority = _uint(priority, 32, "Priority")
    pid = _uint(process_id, 64, "PID")
    lp = _uint(local_port, 16, "本地端口")
    rp = _uint(remote_port, 16, "远端端口")
    if (not rid or type(enabled) is not bool or type(match_all) is not bool or
            type(network_policy) is not bool or type(packet_default) is not bool or
            type(family) is not int or family not in (0, 4, 6) or
            not all(isinstance(field, str) for field in (direction, action, program,
                                                         local_address, remote_address)) or
            direction.lower() not in DIRECTIONS or action.upper() not in ACTIONS):
        raise ValueError("规则编号、动作、方向、协议、启用状态或地址族无效")
    try:
        protocol_code = protocol_number(protocol)
    except ValueError as exc:
        raise ValueError(f"不支持的 IP 协议：{protocol}") from exc
    if not network_policy and protocol_code not in (0, 6, 17):
        raise ValueError("非网络控制规则仅支持 TCP/UDP 或任意协议")
    flags = ENABLED if enabled else 0
    if network_policy:
        if not NETWORK_ID_START <= rid < NETWORK_ID_LIMIT:
            raise ValueError("网络控制规则编号不在保留段")
        flags |= NETWORK_POLICY
    action = action.upper()
    protocol = str(protocol).strip().upper()
    if network_policy and (lp or rp) and protocol_code not in (6, 17):
        raise ValueError("网络控制的端口规则须指定 TCP 或 UDP")
    if packet_default:
        if not match_all or not network_policy or action != "BLOCK":
            raise ValueError("逐包默认阻止只能用于无条件的网络控制默认阻止规则")
        flags |= PACKET_DEFAULT
    if match_all:
        if not network_policy or action != "BLOCK" or any((local_address, remote_address, lp, rp, pid, program)):
            raise ValueError("默认阻止只适用于没有地址、端口、PID 或程序条件的网络控制规则")
        return RULE.pack(RULE.size, rid, priority, flags | MATCH_ALL, 0, b"", b"", 0, 0,
                         family, protocol_code, DIRECTIONS[direction.lower()],
                         ACTIONS["BLOCK"], 0, 0, b"", label)

    local_ip, local_bits = _address(local_address)
    remote_ip, remote_bits = _address(remote_address)
    addresses: list[bytes] = []
    reserved = 0
    if local_bits is not None or remote_bits is not None:
        flags |= PREFIXED
    for address, bits, flag, shift in ((local_ip, local_bits, LOCAL_ADDRESS, 0),
                                      (remote_ip, remote_bits, REMOTE_ADDRESS, 8)):
        if address is None:
            addresses.append(b"")
            continue
        if family and family != address.version:
            raise ValueError("本地和远端地址必须属于同一地址族")
        family = address.version
        flags |= flag
        addresses.append(address.packed)
        if flags & PREFIXED:
            reserved |= (address.max_prefixlen if bits is None else bits) << shift
    app = application_id(program) if program else b""
    if (action == "BLOCK" or network_policy) and not (flags & (LOCAL_ADDRESS | REMOTE_ADDRESS) or lp or rp or pid or app):
        raise ValueError("特定规则必须指定至少一个地址、端口、PID 或程序")
    return RULE.pack(RULE.size, rid, priority, flags, pid, *addresses, lp, rp, family,
                     protocol_code, DIRECTIONS[direction.lower()], ACTIONS[action],
                     len(app), reserved, app, label)


def normalize_url_domain(value: object) -> str:
    """Normalize a malicious-site domain to the driver's lower-case ASCII form."""
    text = str(value or "").strip().lower().rstrip(".")
    if text.startswith("*."):
        text = text[2:]
    if not text or len(text) > URL_MAX_DOMAIN_LENGTH or not text.isascii():
        return ""
    if text.startswith(".") or ".." in text:
        return ""
    labels = text.split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") or
           any(not (ch.islower() or ch.isdigit() or ch in "-_") for ch in label)
           for label in labels):
        return ""
    return text


def url_domain_hash(domain: str) -> int:
    """FNV-1a 64-bit over the normalized lower-case domain (same as DreamAVWfp)."""
    text = normalize_url_domain(domain)
    if not text:
        raise ValueError(f"无效的恶意网址域名：{domain!r}")
    value = 14695981039346656037
    for byte in text.encode("ascii"):
        value ^= byte
        value = (value * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return value or 1


def url_filter_request(domains: Iterable[str], generation: int = ANY_GENERATION) -> bytes:
    """Build the sorted hash table consumed by SET_URL_FILTER (2.0.0+)."""
    hashes: dict[int, str] = {}
    for raw in domains:
        text = normalize_url_domain(raw)
        if not text:
            raise ValueError(f"无效的恶意网址域名：{raw!r}")
        digest = url_domain_hash(text)
        hashes.setdefault(digest, text)
    if len(hashes) > MAX_URL_DOMAINS:
        raise ValueError(f"恶意网址域名数量超过驱动上限 {MAX_URL_DOMAINS}")
    ordered = sorted(hashes)
    rows = [URL_ENTRY.pack(digest, index + 1, 0) for index, digest in enumerate(ordered)]
    header = URL_FILTER_HEADER.pack(URL_FILTER_HEADER.size, ABI, len(rows), 0, generation)
    return header + b"".join(rows)


def table_request(rows: Iterable[bytes], generation: int = ANY_GENERATION) -> bytes:
    items = []
    ids = set()
    for row in rows:
        if len(items) == MAX_RULES:
            raise ValueError(f"最多 {MAX_RULES} 条规则")
        if len(row) != RULE.size:
            raise ValueError("规则记录长度无效")
        _, rule_id = struct.unpack_from("<II", row)
        if rule_id in ids:
            raise ValueError(f"规则编号重复：{rule_id}")
        ids.add(rule_id)
        items.append(row)
    return TABLE.pack(TABLE.size, ABI, len(items), 0, generation) + b"".join(items)


def _decode_app_id(raw: bytes) -> str:
    """将 WFP AppId 内联前缀尽量解码为 UTF-16 路径；否则返回十六进制。"""
    if not raw:
        return ""
    if len(raw) % 2 == 0:
        try:
            text = raw.decode("utf-16-le").rstrip("\x00")
        except UnicodeDecodeError:
            text = ""
        if text and all(ch.isprintable() for ch in text):
            return text
    return "0x" + raw.hex()


def _filetime_to_iso(value: int) -> tuple[float, str]:
    if not value:
        return 0.0, ""
    seconds = (value - FILETIME_EPOCH_DELTA) / 10_000_000
    try:
        return seconds, datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return seconds, ""


def _lease_direction(flags: int) -> str:
    return {LEASE_BOTH: "both", LEASE_OUTBOUND: "outbound", LEASE_INBOUND: "inbound"}.get(flags, "")


def _decode_lease_response(raw: bytes) -> dict:
    if len(raw) != LEASE_RESPONSE.size:
        raise OSError("WFP 租约响应长度错误")
    size, abi, lease_id, flags, created, expires = LEASE_RESPONSE.unpack(raw)
    if (size, abi) != (LEASE_RESPONSE.size, ABI) or flags not in (LEASE_OUTBOUND, LEASE_INBOUND, LEASE_BOTH):
        raise OSError("WFP 租约响应不符合 ABI")
    if not LEASE_ID_START <= lease_id < LEASE_ID_LIMIT or not created or (expires and expires < created):
        raise OSError("WFP 租约编号或时间无效")
    created_unix, created_iso = _filetime_to_iso(created)
    expires_unix, expires_iso = _filetime_to_iso(expires)
    return {
        "lease_id": lease_id, "flags": flags, "direction": _lease_direction(flags),
        "outbound": bool(flags & LEASE_OUTBOUND), "inbound": bool(flags & LEASE_INBOUND),
        "created_filetime": created, "created_unix": created_unix, "created": created_iso,
        "expires_filetime": expires, "expires_unix": expires_unix, "expires": expires_iso,
    }


def decode_lease(raw: bytes, offset: int = 0) -> dict:
    if len(raw) - offset < LEASE_INFO.size:
        raise OSError("WFP 租约记录过短")
    (size, lease_id, flags, app_bytes, process_id, created, expires, matches,
     last_match, app_total, reserved, app_raw, name_raw) = LEASE_INFO.unpack_from(raw, offset)
    if (size != LEASE_INFO.size or flags not in (LEASE_OUTBOUND, LEASE_INBOUND, LEASE_BOTH) or
            app_bytes > LEASE_APP_ID_BYTES or not LEASE_ID_START <= lease_id < LEASE_ID_LIMIT or
            not created or (expires and expires < created) or reserved != 0):
        raise OSError("WFP 租约记录不符合 ABI")
    created_unix, created_iso = _filetime_to_iso(created)
    expires_unix, expires_iso = _filetime_to_iso(expires)
    _, last_match_iso = _filetime_to_iso(last_match)
    name = name_raw.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    return {
        "size": size, "lease_id": lease_id, "flags": flags, "direction": _lease_direction(flags),
        "outbound": bool(flags & LEASE_OUTBOUND), "inbound": bool(flags & LEASE_INBOUND),
        "process_id": process_id, "app_id": _decode_app_id(app_raw[:app_bytes]),
        "app_id_bytes": app_bytes, "app_id_total": app_total,
        "created_filetime": created, "created_unix": created_unix, "created": created_iso,
        "expires_filetime": expires, "expires_unix": expires_unix, "expires": expires_iso,
        "matches": matches, "last_match_filetime": last_match, "last_match": last_match_iso,
        "name": name,
    }


def decode_event(raw: bytes, offset: int = 0) -> dict:
    if len(raw) - offset < EVENT.size:
        raise OSError("WFP 事件响应过短")
    (size, rule_id, flags, direction, action, family, protocol, sequence, time_filetime,
     process_id, local_raw, remote_raw, local_port, remote_port, app_id_bytes,
     app_id_total, app_raw, rule_flags) = EVENT.unpack_from(raw, offset)
    if size != EVENT.size or app_id_bytes > EVENT_APP_ID_BYTES or family not in (0, 4, 6):
        raise OSError("WFP 事件记录不符合 ABI")
    if family == 4:
        local_address = str(ipaddress.IPv4Address(local_raw[:4]))
        remote_address = str(ipaddress.IPv4Address(remote_raw[:4]))
    elif family == 6:
        local_address = str(ipaddress.IPv6Address(local_raw))
        remote_address = str(ipaddress.IPv6Address(remote_raw))
    else:
        local_address = local_raw.hex()
        remote_address = remote_raw.hex()
    seconds, time_iso = _filetime_to_iso(time_filetime)
    app_bytes = app_raw[:app_id_bytes]
    url_filter = bool(flags & EVENT_FLAG_URL_FILTER)
    http_exploit = bool(flags & EVENT_FLAG_HTTP_EXPLOIT)
    if url_filter:
        url_kind = ("http_exploit" if http_exploit else
                    "dns" if flags & EVENT_FLAG_URL_DNS else
                    "tls" if flags & EVENT_FLAG_URL_TLS else
                    "http" if flags & EVENT_FLAG_URL_HTTP else "")
        url_domain = app_bytes.decode("ascii", errors="replace").rstrip("\x00")
        app_id = url_domain
    else:
        url_kind = ""
        url_domain = ""
        app_id = _decode_app_id(app_bytes)
    return {
        "size": size, "sequence": sequence, "rule_id": rule_id,
        "flags": flags, "loopback": bool(flags & EVENT_FLAG_LOOPBACK),
        "ipv4_mapped": bool(flags & EVENT_FLAG_V4_MAPPED),
        "flow_evicted": bool(flags & EVENT_FLAG_FLOW_EVICTED),
        "lockdown": bool(flags & EVENT_FLAG_LOCKDOWN),
        "velocity": bool(flags & EVENT_FLAG_VELOCITY),
        "sweep": bool(flags & EVENT_FLAG_SWEEP),
        "port_scan": bool(flags & EVENT_FLAG_PORT_SCAN),
        "url_filter": url_filter, "url_kind": url_kind, "url_domain": url_domain,
        "http_exploit": http_exploit,
        "http_exploit_rule": url_domain if http_exploit else "",
        "direction": _DIRECTION_NAMES.get(direction, str(direction)),
        "action": _ACTION_NAMES.get(action, str(action)),
        "family": family, "protocol": _PROTOCOL_NAMES.get(protocol, str(protocol)),
        "local_address": local_address, "local_port": local_port,
        "remote_address": remote_address, "remote_port": remote_port,
        "process_id": process_id, "app_id": app_id,
        "app_id_bytes": app_id_bytes, "app_id_total": app_id_total,
        "rule_flags": rule_flags,
        "rule_network_policy": bool(rule_flags & NETWORK_POLICY),
        "rule_lease": bool(rule_flags & RULE_FLAG_LEASE),
        "rule_lockdown": bool(rule_flags & RULE_FLAG_LOCKDOWN),
        "rule_velocity": bool(rule_flags & RULE_FLAG_VELOCITY),
        "rule_sweep": bool(rule_flags & RULE_FLAG_SWEEP),
        "rule_port_scan": bool(rule_flags & RULE_FLAG_PORT_SCAN),
        "rule_match_all": bool(rule_flags & MATCH_ALL),
        "rule_packet_default": bool(rule_flags & PACKET_DEFAULT),
        "rule_prefixed": bool(rule_flags & PREFIXED),
        "rule_enabled": bool(rule_flags & ENABLED),
        "time_filetime": time_filetime, "time_unix": seconds, "time": time_iso,
    }


def _decode_lockdown_status(raw: bytes) -> dict:
    if len(raw) != LOCKDOWN_STATUS.size:
        raise OSError("WFP 网络锁定响应长度错误")
    parts = LOCKDOWN_STATUS.unpack(raw)
    (size, abi, active, allow_count, reserved, created, expires, blocked,
     evicted, failed) = parts[:10]
    pids = list(parts[10:18])
    name_raw = parts[18]
    if (size, abi, reserved) != (LOCKDOWN_STATUS.size, ABI, 0) or active not in (0, 1) or \
            allow_count > MAX_LOCKDOWN_ALLOW_PIDS or (not active and allow_count) or \
            any(pids[allow_count:]):
        raise OSError("WFP 网络锁定响应不符合 ABI")
    if active and (not created or (expires and expires < created)):
        raise OSError("WFP 网络锁定时间无效")
    created_unix, created_iso = _filetime_to_iso(created if active else 0)
    expires_unix, expires_iso = _filetime_to_iso(expires if active else 0)
    name = name_raw.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    return {
        "size": size, "active": bool(active), "allow_count": allow_count,
        "allow_process_ids": pids[:allow_count],
        "created_filetime": created if active else 0,
        "created_unix": created_unix if active else 0.0,
        "created": created_iso if active else "",
        "expires_filetime": expires if active else 0,
        "expires_unix": expires_unix if active else 0.0,
        "expires": expires_iso if active else "",
        "blocked": blocked, "evicted": evicted, "failed": failed,
        "name": name if active else "",
    }


_EGRESS_MODE_NAMES = {EGRESS_MODE_OFF: "off", EGRESS_MODE_MONITOR: "monitor",
                      EGRESS_MODE_BRAKE: "brake"}


def _decode_egress_status(raw: bytes) -> dict:
    if len(raw) != EGRESS_STATUS.size:
        raise OSError("WFP 出口速度守卫响应长度错误")
    parts = EGRESS_STATUS.unpack(raw)
    (size, abi, mode, flags, window, conn, target, cooldown, allow_count,
     tracked, active_brakes, trip_events) = parts[:12]
    (created, updated, observed, trips, brakes, blocked, evicted, failed,
     dropped) = parts[12:21]
    pids = list(parts[21:53])
    name_raw = parts[53]
    reserved, reserved2 = parts[54:56]
    if (size, abi, reserved, reserved2) != (EGRESS_STATUS.size, ABI, 0, 0) or \
            mode not in _EGRESS_MODE_NAMES or flags & ~EGRESS_FLAG_EVICT or \
            allow_count > MAX_EGRESS_ALLOW_PIDS or tracked > MAX_EGRESS_PROCESSES or \
            active_brakes > tracked or any(pids[allow_count:]):
        raise OSError("WFP 出口速度守卫响应不符合 ABI")
    if mode == EGRESS_MODE_OFF:
        if flags or window or conn or target or cooldown or allow_count or tracked or \
                active_brakes or trip_events or created or updated or observed or trips or \
                brakes or blocked or evicted or failed or dropped:
            raise OSError("WFP 出口速度守卫关闭状态不干净")
        created_unix, created_iso = 0.0, ""
        updated_unix, updated_iso = 0.0, ""
        name = ""
    else:
        if window < 1 or window > EGRESS_WINDOW_MAX or conn < 1 or \
                conn > EGRESS_CONNECTIONS_MAX or target < 1 or target > MAX_EGRESS_TARGETS or \
                cooldown > EGRESS_COOLDOWN_MAX or (mode == EGRESS_MODE_BRAKE and cooldown < 1):
            raise OSError("WFP 出口速度守卫阈值不符合 ABI")
        if not created or updated < created:
            raise OSError("WFP 出口速度守卫时间无效")
        if any(pid == 0 or pid > 0xffffffff for pid in pids[:allow_count]) or \
                len(set(pids[:allow_count])) != allow_count:
            raise OSError("WFP 出口速度守卫白名单无效")
        created_unix, created_iso = _filetime_to_iso(created)
        updated_unix, updated_iso = _filetime_to_iso(updated)
        name = name_raw.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    return {
        "size": size, "active": mode != EGRESS_MODE_OFF,
        "mode": _EGRESS_MODE_NAMES[mode], "mode_value": mode, "flags": flags,
        "evict": bool(flags & EGRESS_FLAG_EVICT),
        "window_seconds": window, "connection_threshold": conn,
        "target_threshold": target, "cooldown_seconds": cooldown,
        "allow_count": allow_count, "allow_process_ids": pids[:allow_count],
        "tracked_processes": tracked, "active_brakes": active_brakes,
        "trip_events": trip_events,
        "created_filetime": created, "created_unix": created_unix, "created": created_iso,
        "updated_filetime": updated, "updated_unix": updated_unix, "updated": updated_iso,
        "observed_outbound": observed, "trips": trips, "brakes": brakes,
        "blocked": blocked, "evicted": evicted, "failed": failed, "dropped": dropped,
        "name": name,
    }


_SWEEP_MODE_NAMES = {SWEEP_MODE_OFF: "off", SWEEP_MODE_MONITOR: "monitor",
                     SWEEP_MODE_BRAKE: "brake"}


_SWEEP_IPV4_BROADCAST = ipaddress.IPv4Address("255.255.255.255")


def _sweep_address_allowed(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if address.is_unspecified or address.is_multicast:
        return False
    if isinstance(address, ipaddress.IPv4Address) and address == _SWEEP_IPV4_BROADCAST:
        return False
    return True


def _sweep_source_text(family: int, address: bytes, reserved: int) -> str:
    if reserved != 0 or family not in (4, 6):
        raise OSError("WFP 入站扫描守卫允许来源无效")
    if family == 4:
        if address[4:] != b"\x00" * 12 or address[:4] == b"\x00" * 4:
            raise OSError("WFP 入站扫描守卫允许来源无效")
        parsed: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.IPv4Address(address[:4])
    else:
        if address == b"\x00" * 16:
            raise OSError("WFP 入站扫描守卫允许来源无效")
        parsed = ipaddress.IPv6Address(address)
        if parsed.ipv4_mapped is not None:
            raise OSError("WFP 入站扫描守卫允许来源不能是 IPv4-mapped IPv6")
    if not _sweep_address_allowed(parsed):
        raise OSError("WFP 入站扫描守卫允许来源不能是未指定、组播或广播地址")
    return str(parsed)


def _decode_sweep_status(raw: bytes) -> dict:
    if len(raw) != SWEEP_STATUS.size:
        raise OSError("WFP 入站扫描守卫响应长度错误")
    parts = SWEEP_STATUS.unpack(raw)
    (size, abi, mode, flags, window, conn, ports, cooldown, allow_count,
     tracked, active_brakes, trip_events) = parts[:12]
    (created, updated, observed, trips, brakes, blocked, evicted, failed,
     dropped) = parts[12:21]
    index = 21
    slots: list[tuple[int, bytes, int]] = []
    for _ in range(MAX_SWEEP_ALLOW_SOURCES):
        slots.append((parts[index], parts[index + 1], parts[index + 2]))
        index += 3
    name_raw = parts[index]
    reserved, reserved2 = parts[index + 1:index + 3]
    if (size, abi, reserved, reserved2) != (SWEEP_STATUS.size, ABI, 0, 0) or \
            mode not in _SWEEP_MODE_NAMES or flags & ~SWEEP_FLAG_EVICT or \
            allow_count > MAX_SWEEP_ALLOW_SOURCES or tracked > MAX_SWEEP_SOURCES or \
            active_brakes > tracked:
        raise OSError("WFP 入站扫描守卫响应不符合 ABI")
    sources: list[str] = []
    for slot_index, (family, address, slot_reserved) in enumerate(slots):
        if slot_index >= allow_count:
            if family != 0 or slot_reserved != 0 or address != b"\x00" * 16:
                raise OSError("WFP 入站扫描守卫未使用来源槽位不干净")
            continue
        source = _sweep_source_text(family, address, slot_reserved)
        if source in sources:
            raise OSError("WFP 入站扫描守卫允许来源重复")
        sources.append(source)
    if mode == SWEEP_MODE_OFF:
        if flags or window or conn or ports or cooldown or allow_count or tracked or \
                active_brakes or trip_events or created or updated or observed or trips or \
                brakes or blocked or evicted or failed or dropped or \
                name_raw != b"\x00" * 128:
            raise OSError("WFP 入站扫描守卫关闭状态不干净")
        created_unix, created_iso = 0.0, ""
        updated_unix, updated_iso = 0.0, ""
        name = ""
    else:
        if window < 1 or window > SWEEP_WINDOW_MAX or conn < 1 or \
                conn > SWEEP_CONNECTIONS_MAX or ports < 1 or ports > MAX_SWEEP_PORTS or \
                cooldown > SWEEP_COOLDOWN_MAX or (mode == SWEEP_MODE_BRAKE and cooldown < 1):
            raise OSError("WFP 入站扫描守卫阈值不符合 ABI")
        if not created or updated < created:
            raise OSError("WFP 入站扫描守卫时间无效")
        created_unix, created_iso = _filetime_to_iso(created)
        updated_unix, updated_iso = _filetime_to_iso(updated)
        name = name_raw.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    return {
        "size": size, "active": mode != SWEEP_MODE_OFF,
        "mode": _SWEEP_MODE_NAMES[mode], "mode_value": mode, "flags": flags,
        "evict": bool(flags & SWEEP_FLAG_EVICT),
        "window_seconds": window, "connection_threshold": conn,
        "port_threshold": ports, "cooldown_seconds": cooldown,
        "allow_count": allow_count, "allow_sources": sources,
        "tracked_sources": tracked, "active_brakes": active_brakes,
        "trip_events": trip_events,
        "created_filetime": created, "created_unix": created_unix, "created": created_iso,
        "updated_filetime": updated, "updated_unix": updated_unix, "updated": updated_iso,
        "observed_inbound": observed, "trips": trips, "brakes": brakes,
        "blocked": blocked, "evicted": evicted, "failed": failed, "dropped": dropped,
        "name": name,
    }


_PORT_SCAN_MODE_NAMES = {PORT_SCAN_MODE_OFF: "off", PORT_SCAN_MODE_MONITOR: "monitor",
                         PORT_SCAN_MODE_BRAKE: "brake"}


def _decode_port_scan_status(raw: bytes) -> dict:
    if len(raw) != PORT_SCAN_STATUS.size:
        raise OSError("WFP 端口扫描守卫响应长度错误")
    parts = PORT_SCAN_STATUS.unpack(raw)
    (size, abi, mode, flags, window, hosts, ports, cooldown, allow_count,
     tracked, active_brakes, trip_events) = parts[:12]
    (created, updated, observed, trips, brakes, blocked, evicted, failed,
     dropped) = parts[12:21]
    pids = list(parts[21:37])
    name_raw = parts[37]
    reserved, reserved2 = parts[38:40]
    if (size, abi, reserved, reserved2) != (PORT_SCAN_STATUS.size, ABI, 0, 0) or \
            mode not in _PORT_SCAN_MODE_NAMES or flags & ~PORT_SCAN_FLAG_EVICT or \
            allow_count > MAX_PORT_SCAN_ALLOW_PIDS or \
            tracked > MAX_PORT_SCAN_PROCESSES or active_brakes > tracked or \
            any(pids[allow_count:]):
        raise OSError("WFP 端口扫描守卫响应不符合 ABI")
    if mode == PORT_SCAN_MODE_OFF:
        if flags or window or hosts or ports or cooldown or allow_count or tracked or \
                active_brakes or trip_events or created or updated or observed or trips or \
                brakes or blocked or evicted or failed or dropped or \
                name_raw != b"\x00" * 128:
            raise OSError("WFP 端口扫描守卫关闭状态不干净")
        created_unix, created_iso = 0.0, ""
        updated_unix, updated_iso = 0.0, ""
        name = ""
    else:
        if window < 1 or window > PORT_SCAN_WINDOW_MAX or hosts < 1 or \
                hosts > MAX_PORT_SCAN_HOSTS or ports < 1 or \
                ports > MAX_PORT_SCAN_PORTS or cooldown > PORT_SCAN_COOLDOWN_MAX or \
                (mode == PORT_SCAN_MODE_BRAKE and cooldown < 1):
            raise OSError("WFP 端口扫描守卫阈值不符合 ABI")
        if not created or updated < created:
            raise OSError("WFP 端口扫描守卫时间无效")
        if any(pid == 0 or pid > 0xffffffff for pid in pids[:allow_count]) or \
                len(set(pids[:allow_count])) != allow_count:
            raise OSError("WFP 端口扫描守卫白名单无效")
        created_unix, created_iso = _filetime_to_iso(created)
        updated_unix, updated_iso = _filetime_to_iso(updated)
        name = name_raw.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    return {
        "size": size, "active": mode != PORT_SCAN_MODE_OFF,
        "mode": _PORT_SCAN_MODE_NAMES[mode], "mode_value": mode, "flags": flags,
        "evict": bool(flags & PORT_SCAN_FLAG_EVICT),
        "window_seconds": window, "host_threshold": hosts,
        "port_threshold": ports, "cooldown_seconds": cooldown,
        "allow_count": allow_count, "allow_process_ids": pids[:allow_count],
        "tracked_processes": tracked, "active_brakes": active_brakes,
        "trip_events": trip_events,
        "created_filetime": created, "created_unix": created_unix, "created": created_iso,
        "updated_filetime": updated, "updated_unix": updated_unix, "updated": updated_iso,
        "observed_outbound": observed, "trips": trips, "brakes": brakes,
        "blocked": blocked, "evicted": evicted, "failed": failed, "dropped": dropped,
        "name": name,
    }


def _decode_url_filter_status(raw: bytes) -> dict:
    if len(raw) != URL_FILTER_STATUS.size:
        raise OSError("WFP 恶意网址过滤响应长度错误")
    (size, version, count, capacity, generation, inspected, dns_blocked,
     tls_blocked, http_blocked, last_set_status, reserved) = URL_FILTER_STATUS.unpack(raw)
    if (size, version) != (URL_FILTER_STATUS.size, ABI) or capacity != MAX_URL_DOMAINS or \
            count > capacity or reserved != 0:
        raise OSError("WFP 恶意网址过滤响应不符合 ABI")
    return {
        "size": size, "count": count, "capacity": capacity, "generation": generation,
        "inspected": inspected, "dns_blocked": dns_blocked, "tls_blocked": tls_blocked,
        "http_blocked": http_blocked,
        "blocked_total": dns_blocked + tls_blocked + http_blocked,
        "last_set_status": last_set_status,
        "last_set_status_hex": f"0x{last_set_status & 0xffffffff:08x}",
    }


def _sweep_source_parts(value: object) -> tuple[int, bytes, int, str]:
    if not isinstance(value, str) or not value or "%" in value or "/" in value:
        raise ValueError("允许来源必须是单个不带 zone 的 IPv4/IPv6 地址")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"无效的允许来源地址：{value}") from exc
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if not _sweep_address_allowed(address):
        raise ValueError("允许来源地址不能是未指定、组播或广播地址")
    if isinstance(address, ipaddress.IPv4Address):
        return 4, address.packed.ljust(16, b"\x00"), 0, str(address)
    return 6, address.packed, 0, str(address)


class WfpClient:
    def __init__(self, *, write: bool = False) -> None:
        self.write = write
        self.handle = None

    def __enter__(self) -> WfpClient:
        if os.name != "nt":
            raise OSError("DreamAVWfp 仅支持 Windows")
        from ..r0.client import _kernel32

        self.api = _kernel32
        access = 0x80000000 | (0x40000000 if self.write else 0)
        handle = self.api.CreateFileW(DEVICE, access, 3, None, 3, 0, None)
        if not handle or handle == ct.c_void_p(-1).value:
            raise ct.WinError(ct.get_last_error())
        self.handle = handle
        return self

    def __exit__(self, *_exc: object) -> None:
        self.api.CloseHandle(self.handle)
        self.handle = None

    def ioctl(self, code: int, data: bytes, capacity: int = 0) -> bytes:
        out = ct.create_string_buffer(capacity) if capacity else None
        size = win.DWORD()
        if not self.api.DeviceIoControl(self.handle, code, data, len(data), out, capacity, ct.byref(size), None):
            raise ct.WinError(ct.get_last_error())
        if size.value > capacity:
            raise OSError("驱动返回无效缓冲区长度")
        return out.raw[:size.value] if out is not None else b""

    def query(self, code: int, capacity: int) -> bytes:
        return self.ioctl(code, REQUEST.pack(REQUEST.size, ABI), capacity)

    def version(self) -> dict:
        raw = self.query(GET_VERSION, VERSION.size)
        if len(raw) != VERSION.size:
            raise OSError("驱动版本响应长度错误")
        size, abi, version, limit, flags, status = VERSION.unpack(raw)
        if (size, abi, limit) != (VERSION.size, ABI, MAX_RULES) or \
                flags & ~(READY | CAP_POLICY | CAP_EVENTS | CAP_LEASES | CAP_FLOW_EVICT |
                          CAP_LOCKDOWN | CAP_EGRESS_GUARD | CAP_SWEEP_GUARD |
                          CAP_PORT_SCAN_GUARD | CAP_PACKET_FILTER | CAP_POLICY_EVICT |
                          CAP_URL_FILTER):
            raise OSError("不兼容的 DreamAVWfp ABI")
        capability = bool(flags & CAP_POLICY)
        events = bool(flags & CAP_EVENTS)
        leases = bool(flags & CAP_LEASES)
        flow_evict = bool(flags & CAP_FLOW_EVICT)
        lockdown = bool(flags & CAP_LOCKDOWN)
        egress_guard = bool(flags & CAP_EGRESS_GUARD)
        sweep_guard = bool(flags & CAP_SWEEP_GUARD)
        port_scan_guard = bool(flags & CAP_PORT_SCAN_GUARD)
        packet_filter = bool(flags & CAP_PACKET_FILTER)
        policy_evict = bool(flags & CAP_POLICY_EVICT)
        url_filter = bool(flags & CAP_URL_FILTER)
        return {"loaded": True, "ready": bool(flags & READY), "abi": abi,
                "version": f"{version >> 16}.{(version >> 8) & 255}.{version & 255}",
                "limit": limit, "engine_status": f"0x{status & 0xffffffff:08x}",
                "capabilities": {"default_deny": capability, "cidr": capability,
                                 "packet_filter": packet_filter,
                                 "policy_eviction": policy_evict,
                                 "loopback_policy": policy_evict,
                                 "events": events,
                                 "event_capacity": MAX_EVENTS if events else 0,
                                 "leases": leases,
                                 "lease_capacity": MAX_LEASES if leases else 0,
                                 "lease_ttl_max": LEASE_TTL_MAX if leases else 0,
                                 "flow_eviction": flow_evict,
                                 "flow_capacity": MAX_TRACKED_FLOWS if flow_evict else 0,
                                 "lockdown": lockdown,
                                 "lockdown_allow_pids": (
                                     MAX_LOCKDOWN_ALLOW_PIDS if lockdown else 0),
                                 "egress_guard": egress_guard,
                                 "egress_guard_buckets": (
                                     MAX_EGRESS_PROCESSES if egress_guard else 0),
                                 "egress_guard_allow_pids": (
                                     MAX_EGRESS_ALLOW_PIDS if egress_guard else 0),
                                 "egress_guard_evict": egress_guard,
                                 "sweep_guard": sweep_guard,
                                 "sweep_guard_sources": (
                                     MAX_SWEEP_SOURCES if sweep_guard else 0),
                                 "sweep_guard_allow_sources": (
                                     MAX_SWEEP_ALLOW_SOURCES if sweep_guard else 0),
                                 "sweep_guard_ports": (
                                     MAX_SWEEP_PORTS if sweep_guard else 0),
                                 "sweep_guard_evict": sweep_guard,
                                 "port_scan_guard": port_scan_guard,
                                 "port_scan_guard_processes": (
                                     MAX_PORT_SCAN_PROCESSES if port_scan_guard else 0),
                                 "port_scan_guard_allow_pids": (
                                     MAX_PORT_SCAN_ALLOW_PIDS if port_scan_guard else 0),
                                 "port_scan_guard_hosts": (
                                     MAX_PORT_SCAN_HOSTS if port_scan_guard else 0),
                                 "port_scan_guard_ports": (
                                     MAX_PORT_SCAN_PORTS if port_scan_guard else 0),
                                 "port_scan_guard_evict": port_scan_guard,
                                 "url_filter": url_filter,
                                 "url_domains": MAX_URL_DOMAINS if url_filter else 0}}

    def rules(self) -> tuple[int, list[bytes]]:
        raw = self.query(GET_RULES, TABLE.size + MAX_RULES * RULE.size)
        if len(raw) < TABLE.size:
            raise OSError("驱动规则响应过短")
        size, abi, count, reserved, generation = TABLE.unpack_from(raw)
        if (size, abi, reserved) != (TABLE.size, ABI, 0) or count > MAX_RULES or len(raw) != size + count * RULE.size:
            raise OSError("驱动规则响应不符合 ABI")
        return generation, [raw[i:i + RULE.size] for i in range(size, len(raw), RULE.size)]

    def stats(self) -> dict:
        raw = self.query(GET_STATS, STATS.size + MAX_RULES * RULE_STATS.size)
        if len(raw) < STATS.size:
            raise OSError("驱动统计响应过短")
        size, abi, generation, classified, continued, blocked, no_right, matched, count, status = STATS.unpack_from(raw)
        if (size, abi) != (STATS.size, ABI) or count > MAX_RULES or len(raw) != size + count * RULE_STATS.size:
            raise OSError("驱动统计响应不符合 ABI")
        return {"generation": generation, "classified": classified, "continued": continued, "blocked": blocked,
                "no_action_right": no_right, "matched": matched, "rule_count": count,
                "last_set_status": f"0x{status & 0xffffffff:08x}",
                "matches": [{"rule_id": rid, "matches": hits, "last_match_filetime": last}
                            for rid, _, hits, last in RULE_STATS.iter_unpack(raw[size:])]}

    def set_rules(self, rows: Iterable[bytes], generation: int = ANY_GENERATION) -> None:
        self.ioctl(SET_RULES, table_request(rows, generation))

    def clear_rules(self, generation: int = ANY_GENERATION) -> None:
        self.ioctl(CLEAR_RULES, table_request((), generation))

    def events(self, after_sequence: int = 0, max_count: int = 0) -> dict:
        after = _uint(after_sequence, 64, "AfterSequence")
        limit = _uint(max_count, 32, "MaxCount")
        if limit > MAX_EVENTS:
            raise ValueError(f"MaxCount 不能超过 {MAX_EVENTS}")
        query = EVENT_QUERY.pack(EVENT_QUERY.size, ABI, after, limit, 0)
        raw = self.ioctl(GET_EVENTS, query,
                         EVENT_HEADER.size + MAX_EVENTS * EVENT.size)
        if len(raw) < EVENT_HEADER.size:
            raise OSError("WFP 事件响应过短")
        size, abi, count, capacity, first, next_sequence, oldest, dropped = \
            EVENT_HEADER.unpack_from(raw)
        if (size, abi) != (EVENT_HEADER.size, ABI) or capacity != MAX_EVENTS \
                or count > capacity or len(raw) != size + count * EVENT.size:
            raise OSError("WFP 事件响应不符合 ABI")
        events = [decode_event(raw, size + index * EVENT.size) for index in range(count)]
        previous = first
        for index, event in enumerate(events):
            sequence = event["sequence"]
            if sequence <= after or (index and sequence <= previous):
                raise OSError("WFP 事件序列无效")
            previous = sequence
        if count and first != events[0]["sequence"]:
            raise OSError("WFP 事件首序列不一致")
        return {
            "events": events, "count": count, "capacity": capacity,
            "first_sequence": first, "next_sequence": next_sequence,
            "oldest_sequence": oldest, "dropped": dropped,
        }

    def clear_events(self) -> None:
        self.ioctl(CLEAR_EVENTS, REQUEST.pack(REQUEST.size, ABI))

    def contain_lease(self, process_id: int = 0, app_id: bytes = b"",
                      flags: int = LEASE_BOTH, ttl_seconds: int = 0,
                      name: str = "") -> dict:
        pid = _uint(process_id, 64, "ProcessId")
        if type(flags) is not int or flags not in (LEASE_OUTBOUND, LEASE_INBOUND, LEASE_BOTH):
            raise ValueError("Flags 必须是 outbound/inbound/both 掩码")
        ttl = _uint(ttl_seconds, 32, "TtlSeconds")
        if ttl > LEASE_TTL_MAX:
            raise ValueError(f"TtlSeconds 不能超过 {LEASE_TTL_MAX}")
        if not isinstance(app_id, (bytes, bytearray)):
            raise ValueError("AppId 必须是 bytes")
        app = bytes(app_id)
        if len(app) > 1040:
            raise ValueError("AppId 超过 1040 字节上限")
        if not pid and not app:
            raise ValueError("ProcessId 与 AppId 至少提供一项")
        if not isinstance(name, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
            raise ValueError("租约名不能包含控制字符")
        label = name.encode("utf-16-le")
        if len(label) >= 128:
            raise ValueError("租约名最多 63 个 UTF-16 代码单元")
        request = LEASE_CREATE.pack(LEASE_CREATE.size, ABI, pid, flags, ttl, len(app), 0,
                                    app.ljust(1040, b"\x00"), label.ljust(128, b"\x00"))
        raw = self.ioctl(CONTAIN_LEASE, request, LEASE_RESPONSE.size)
        response = _decode_lease_response(raw)
        if response["flags"] != flags:
            raise OSError("WFP 租约响应与请求标志不一致")
        return response

    def leases(self) -> dict:
        raw = self.ioctl(GET_LEASES, REQUEST.pack(REQUEST.size, ABI),
                         LEASE_HEADER.size + MAX_LEASES * LEASE_INFO.size)
        if len(raw) < LEASE_HEADER.size:
            raise OSError("WFP 租约列表响应过短")
        size, abi, count, capacity, next_lease_id = LEASE_HEADER.unpack_from(raw)
        if (size, abi) != (LEASE_HEADER.size, ABI) or capacity != MAX_LEASES or count > capacity or \
                len(raw) != size + count * LEASE_INFO.size:
            raise OSError("WFP 租约列表响应不符合 ABI")
        leases = [decode_lease(raw, size + index * LEASE_INFO.size) for index in range(count)]
        if len({item["lease_id"] for item in leases}) != len(leases):
            raise OSError("WFP 租约编号重复")
        return {"leases": leases, "count": count, "capacity": capacity,
                "next_lease_id": next_lease_id}

    def release_lease(self, lease_id: int) -> None:
        lid = _uint(lease_id, 32, "LeaseId")
        if not lid:
            raise ValueError("LeaseId 不能为 0")
        self.ioctl(RELEASE_LEASE, LEASE_CONTROL.pack(LEASE_CONTROL.size, ABI, lid, 0))

    def renew_lease(self, lease_id: int, ttl_seconds: int) -> dict:
        lid = _uint(lease_id, 32, "LeaseId")
        ttl = _uint(ttl_seconds, 32, "TtlSeconds")
        if not lid:
            raise ValueError("LeaseId 不能为 0")
        if not 1 <= ttl <= LEASE_TTL_MAX:
            raise ValueError(f"TtlSeconds 必须在 1..{LEASE_TTL_MAX}")
        raw = self.ioctl(RENEW_LEASE, LEASE_CONTROL.pack(LEASE_CONTROL.size, ABI, lid, ttl),
                         LEASE_RESPONSE.size)
        response = _decode_lease_response(raw)
        if response["lease_id"] != lid:
            raise OSError("WFP 续约响应编号不一致")
        return response

    def flow_stats(self) -> dict:
        raw = self.ioctl(GET_FLOW_STATS, REQUEST.pack(REQUEST.size, ABI), FLOW_STATS.size)
        if len(raw) != FLOW_STATS.size:
            raise OSError("WFP 流跟踪统计响应长度错误")
        (size, abi, capacity, tracked, observed, tracked_total,
         evicted, failed, dropped) = FLOW_STATS.unpack(raw)
        if (size, abi, capacity) != (FLOW_STATS.size, ABI, MAX_TRACKED_FLOWS) or \
                tracked > capacity:
            raise OSError("WFP 流跟踪统计响应不符合 ABI")
        return {
            "capacity": capacity, "tracked": tracked, "observed": observed,
            "tracked_total": tracked_total, "evicted": evicted,
            "failed": failed, "dropped": dropped,
        }

    def set_lockdown(self, ttl_seconds: int = 0, allow_process_ids: Iterable[int] = (),
                     name: str = "") -> dict:
        """Activate emergency network lockdown (block all non-loopback traffic
        except allowlisted PIDs); ttl_seconds=0 keeps it until explicit release.
        """
        ttl = _uint(ttl_seconds, 32, "TtlSeconds")
        if ttl > LEASE_TTL_MAX:
            raise ValueError(f"TtlSeconds 不能超过 {LEASE_TTL_MAX}")
        if not isinstance(name, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
            raise ValueError("网络锁定名不能包含控制字符")
        label = name.encode("utf-16-le")
        if len(label) >= 128:
            raise ValueError("网络锁定名最多 63 个 UTF-16 代码单元")
        pids: list[int] = []
        for raw_pid in allow_process_ids or ():
            pid = _uint(raw_pid, 32, "允许进程 PID")
            if not pid:
                raise ValueError("允许进程 PID 不能为 0")
            if pid in pids:
                raise ValueError("允许进程 PID 不能重复")
            pids.append(pid)
        if len(pids) > MAX_LOCKDOWN_ALLOW_PIDS:
            raise ValueError(f"允许进程最多 {MAX_LOCKDOWN_ALLOW_PIDS} 个")
        padded = pids + [0] * (MAX_LOCKDOWN_ALLOW_PIDS - len(pids))
        request = LOCKDOWN_CREATE.pack(
            LOCKDOWN_CREATE.size, ABI, ttl, len(pids), *padded,
            label.ljust(128, b"\x00"))
        response = _decode_lockdown_status(
            self.ioctl(SET_LOCKDOWN, request, LOCKDOWN_STATUS.size))
        if not response["active"] or response["allow_count"] != len(pids) or \
                set(response["allow_process_ids"]) != set(pids):
            raise OSError("WFP 网络锁定响应与请求不一致")
        return response

    def lockdown(self) -> dict:
        raw = self.ioctl(GET_LOCKDOWN, REQUEST.pack(REQUEST.size, ABI),
                         LOCKDOWN_STATUS.size)
        return _decode_lockdown_status(raw)

    def clear_lockdown(self) -> None:
        self.ioctl(CLEAR_LOCKDOWN, REQUEST.pack(REQUEST.size, ABI))

    def set_egress_guard(self, *, mode: str = "monitor", window_seconds: int = 10,
                         connection_threshold: int = 64, target_threshold: int = 12,
                         cooldown_seconds: int = 30,
                         allow_process_ids: Iterable[int] = (), evict: bool = False,
                         name: str = "") -> dict:
        """Configure the kernel egress velocity guard (monitor or brake mode)."""
        if not isinstance(mode, str):
            raise ValueError("mode 必须是 off/monitor/brake")
        mode_name = mode.strip().lower()
        if mode_name not in EGRESS_MODES:
            raise ValueError("mode 必须是 off/monitor/brake")
        if mode_name == "off":
            self.clear_egress_guard()
            return self.egress_guard()
        mode_value = EGRESS_MODES[mode_name]
        window = _uint(window_seconds, 32, "WindowSeconds")
        if not 1 <= window <= EGRESS_WINDOW_MAX:
            raise ValueError(f"WindowSeconds 必须在 1..{EGRESS_WINDOW_MAX}")
        conn = _uint(connection_threshold, 32, "ConnectionThreshold")
        if not 1 <= conn <= EGRESS_CONNECTIONS_MAX:
            raise ValueError(f"ConnectionThreshold 必须在 1..{EGRESS_CONNECTIONS_MAX}")
        target = _uint(target_threshold, 32, "TargetThreshold")
        if not 1 <= target <= MAX_EGRESS_TARGETS:
            raise ValueError(f"TargetThreshold 必须在 1..{MAX_EGRESS_TARGETS}")
        cooldown = _uint(cooldown_seconds, 32, "CooldownSeconds")
        if cooldown > EGRESS_COOLDOWN_MAX or (mode_value == EGRESS_MODE_BRAKE and cooldown < 1):
            raise ValueError(f"CooldownSeconds 必须在 0..{EGRESS_COOLDOWN_MAX}，brake 模式至少 1")
        if not isinstance(evict, bool):
            raise ValueError("evict 必须是布尔值")
        if not isinstance(name, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
            raise ValueError("出口守卫名不能包含控制字符")
        label = name.encode("utf-16-le")
        if len(label) >= 128:
            raise ValueError("出口守卫名最多 63 个 UTF-16 代码单元")
        if isinstance(allow_process_ids, (str, bytes, int)):
            raise ValueError("允许进程 PID 列表格式错误")
        pids: list[int] = []
        for raw_pid in allow_process_ids:
            pid = _uint(raw_pid, 32, "允许进程 PID")
            if not pid:
                raise ValueError("允许进程 PID 不能为 0")
            if pid in pids:
                raise ValueError("允许进程 PID 不能重复")
            pids.append(pid)
        if len(pids) > MAX_EGRESS_ALLOW_PIDS:
            raise ValueError(f"允许进程最多 {MAX_EGRESS_ALLOW_PIDS} 个")
        padded = pids + [0] * (MAX_EGRESS_ALLOW_PIDS - len(pids))
        flags = EGRESS_FLAG_EVICT if evict else 0
        request = EGRESS_CONFIG.pack(
            EGRESS_CONFIG.size, ABI, mode_value, flags, window, conn, target, cooldown,
            len(pids), 0, *padded, label.ljust(128, b"\x00"))
        response = _decode_egress_status(
            self.ioctl(SET_EGRESS_GUARD, request, EGRESS_STATUS.size))
        if (not response["active"] or response["mode"] != mode_name or
                response["flags"] != flags or response["window_seconds"] != window or
                response["connection_threshold"] != conn or
                response["target_threshold"] != target or
                response["cooldown_seconds"] != cooldown or
                response["allow_process_ids"] != pids):
            raise OSError("WFP 出口速度守卫响应与请求不一致")
        return response

    def egress_guard(self) -> dict:
        raw = self.ioctl(GET_EGRESS_GUARD, REQUEST.pack(REQUEST.size, ABI),
                         EGRESS_STATUS.size)
        return _decode_egress_status(raw)

    def clear_egress_guard(self) -> None:
        self.ioctl(CLEAR_EGRESS_GUARD, REQUEST.pack(REQUEST.size, ABI))

    def set_sweep_guard(self, *, mode: str = "monitor", window_seconds: int = 10,
                        connection_threshold: int = 64, port_threshold: int = 12,
                        cooldown_seconds: int = 60,
                        allow_sources: Iterable[str] = (), evict: bool = False,
                        name: str = "") -> dict:
        """Configure the kernel inbound sweep/port-probe guard (1.7.0+)."""
        if not isinstance(mode, str):
            raise ValueError("mode 必须是 off/monitor/brake")
        mode_name = mode.strip().lower()
        if mode_name not in SWEEP_MODES:
            raise ValueError("mode 必须是 off/monitor/brake")
        if mode_name == "off":
            self.clear_sweep_guard()
            return self.sweep_guard()
        mode_value = SWEEP_MODES[mode_name]
        window = _uint(window_seconds, 32, "WindowSeconds")
        if not 1 <= window <= SWEEP_WINDOW_MAX:
            raise ValueError(f"WindowSeconds 必须在 1..{SWEEP_WINDOW_MAX}")
        conn = _uint(connection_threshold, 32, "ConnectionThreshold")
        if not 1 <= conn <= SWEEP_CONNECTIONS_MAX:
            raise ValueError(f"ConnectionThreshold 必须在 1..{SWEEP_CONNECTIONS_MAX}")
        ports = _uint(port_threshold, 32, "PortThreshold")
        if not 1 <= ports <= MAX_SWEEP_PORTS:
            raise ValueError(f"PortThreshold 必须在 1..{MAX_SWEEP_PORTS}")
        cooldown = _uint(cooldown_seconds, 32, "CooldownSeconds")
        if cooldown > SWEEP_COOLDOWN_MAX or (mode_value == SWEEP_MODE_BRAKE and cooldown < 1):
            raise ValueError(f"CooldownSeconds 必须在 0..{SWEEP_COOLDOWN_MAX}，brake 模式至少 1")
        if not isinstance(evict, bool):
            raise ValueError("evict 必须是布尔值")
        if not isinstance(name, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
            raise ValueError("入站扫描守卫名不能包含控制字符")
        label = name.encode("utf-16-le")
        if len(label) >= 128:
            raise ValueError("入站扫描守卫名最多 63 个 UTF-16 代码单元")
        if isinstance(allow_sources, (str, bytes, int)):
            raise ValueError("允许来源列表格式错误")
        sources: list[str] = []
        slots: list[tuple[int, bytes, int]] = []
        for raw_source in allow_sources:
            family, packed, reserved, canonical = _sweep_source_parts(raw_source)
            if canonical in sources:
                raise ValueError("允许来源不能重复")
            sources.append(canonical)
            slots.append((family, packed, reserved))
        if len(sources) > MAX_SWEEP_ALLOW_SOURCES:
            raise ValueError(f"允许来源最多 {MAX_SWEEP_ALLOW_SOURCES} 个")
        while len(slots) < MAX_SWEEP_ALLOW_SOURCES:
            slots.append((0, b"\x00" * 16, 0))
        flat: list[object] = []
        for slot in slots:
            flat.extend(slot)
        flags = SWEEP_FLAG_EVICT if evict else 0
        request = SWEEP_CONFIG.pack(
            SWEEP_CONFIG.size, ABI, mode_value, flags, window, conn, ports, cooldown,
            len(sources), 0, *flat, label.ljust(128, b"\x00"))
        response = _decode_sweep_status(
            self.ioctl(SET_SWEEP_GUARD, request, SWEEP_STATUS.size))
        if (not response["active"] or response["mode"] != mode_name or
                response["flags"] != flags or response["window_seconds"] != window or
                response["connection_threshold"] != conn or
                response["port_threshold"] != ports or
                response["cooldown_seconds"] != cooldown or
                response["allow_sources"] != sources or
                response["name"] != name):
            raise OSError("WFP 入站扫描守卫响应与请求不一致")
        return response

    def sweep_guard(self) -> dict:
        raw = self.ioctl(GET_SWEEP_GUARD, REQUEST.pack(REQUEST.size, ABI),
                         SWEEP_STATUS.size)
        return _decode_sweep_status(raw)

    def clear_sweep_guard(self) -> None:
        self.ioctl(CLEAR_SWEEP_GUARD, REQUEST.pack(REQUEST.size, ABI))

    def set_port_scan_guard(self, *, mode: str = "monitor", window_seconds: int = 10,
                            host_threshold: int = 8, port_threshold: int = 16,
                            cooldown_seconds: int = 60,
                            allow_process_ids: Iterable[int] = (), evict: bool = False,
                            name: str = "") -> dict:
        """Configure the kernel outbound port-scan guard (1.8.0+)."""
        if not isinstance(mode, str):
            raise ValueError("mode 必须是 off/monitor/brake")
        mode_name = mode.strip().lower()
        if mode_name not in PORT_SCAN_MODES:
            raise ValueError("mode 必须是 off/monitor/brake")
        if mode_name == "off":
            self.clear_port_scan_guard()
            return self.port_scan_guard()
        mode_value = PORT_SCAN_MODES[mode_name]
        window = _uint(window_seconds, 32, "WindowSeconds")
        if not 1 <= window <= PORT_SCAN_WINDOW_MAX:
            raise ValueError(f"WindowSeconds 必须在 1..{PORT_SCAN_WINDOW_MAX}")
        hosts = _uint(host_threshold, 32, "HostThreshold")
        if not 1 <= hosts <= MAX_PORT_SCAN_HOSTS:
            raise ValueError(f"HostThreshold 必须在 1..{MAX_PORT_SCAN_HOSTS}")
        ports = _uint(port_threshold, 32, "PortThreshold")
        if not 1 <= ports <= MAX_PORT_SCAN_PORTS:
            raise ValueError(f"PortThreshold 必须在 1..{MAX_PORT_SCAN_PORTS}")
        cooldown = _uint(cooldown_seconds, 32, "CooldownSeconds")
        if cooldown > PORT_SCAN_COOLDOWN_MAX or \
                (mode_value == PORT_SCAN_MODE_BRAKE and cooldown < 1):
            raise ValueError(f"CooldownSeconds 必须在 0..{PORT_SCAN_COOLDOWN_MAX}，brake 模式至少 1")
        if not isinstance(evict, bool):
            raise ValueError("evict 必须是布尔值")
        if not isinstance(name, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
            raise ValueError("端口扫描守卫名不能包含控制字符")
        label = name.encode("utf-16-le")
        if len(label) >= 128:
            raise ValueError("端口扫描守卫名最多 63 个 UTF-16 代码单元")
        if isinstance(allow_process_ids, (str, bytes, int)):
            raise ValueError("允许进程 PID 列表格式错误")
        pids: list[int] = []
        for raw_pid in allow_process_ids:
            pid = _uint(raw_pid, 32, "允许进程 PID")
            if not pid:
                raise ValueError("允许进程 PID 不能为 0")
            if pid in pids:
                raise ValueError("允许进程 PID 不能重复")
            pids.append(pid)
        if len(pids) > MAX_PORT_SCAN_ALLOW_PIDS:
            raise ValueError(f"允许进程最多 {MAX_PORT_SCAN_ALLOW_PIDS} 个")
        padded = pids + [0] * (MAX_PORT_SCAN_ALLOW_PIDS - len(pids))
        flags = PORT_SCAN_FLAG_EVICT if evict else 0
        request = PORT_SCAN_CONFIG.pack(
            PORT_SCAN_CONFIG.size, ABI, mode_value, flags, window, hosts, ports,
            cooldown, len(pids), 0, *padded, label.ljust(128, b"\x00"))
        response = _decode_port_scan_status(
            self.ioctl(SET_PORT_SCAN_GUARD, request, PORT_SCAN_STATUS.size))
        if (not response["active"] or response["mode"] != mode_name or
                response["flags"] != flags or response["window_seconds"] != window or
                response["host_threshold"] != hosts or
                response["port_threshold"] != ports or
                response["cooldown_seconds"] != cooldown or
                response["allow_process_ids"] != pids or
                response["name"] != name):
            raise OSError("WFP 端口扫描守卫响应与请求不一致")
        return response

    def port_scan_guard(self) -> dict:
        raw = self.ioctl(GET_PORT_SCAN_GUARD, REQUEST.pack(REQUEST.size, ABI),
                         PORT_SCAN_STATUS.size)
        return _decode_port_scan_status(raw)

    def clear_port_scan_guard(self) -> None:
        self.ioctl(CLEAR_PORT_SCAN_GUARD, REQUEST.pack(REQUEST.size, ABI))

    def set_url_filter(self, domains: Iterable[str],
                       generation: int = ANY_GENERATION) -> dict:
        """Replace the kernel malicious-domain hash table (2.0.0+)."""
        payload = url_filter_request(domains, generation)
        response = _decode_url_filter_status(
            self.ioctl(SET_URL_FILTER, payload, URL_FILTER_STATUS.size))
        return response

    def url_filter_status(self) -> dict:
        raw = self.ioctl(GET_URL_FILTER, REQUEST.pack(REQUEST.size, ABI),
                         URL_FILTER_STATUS.size)
        return _decode_url_filter_status(raw)

    def clear_url_filter(self) -> dict:
        raw = self.ioctl(CLEAR_URL_FILTER, REQUEST.pack(REQUEST.size, ABI),
                         URL_FILTER_STATUS.size)
        return _decode_url_filter_status(raw)


def driver_status() -> dict:
    status = {"loaded": None, "ready": False, "abi": None, "version": None, "rule_count": None}
    try:
        with WfpClient() as client:
            status["loaded"] = True
            status.update(client.version())
            status["rule_count"] = client.stats()["rule_count"]
            status["error"] = "" if status["ready"] else f"WFP 过滤未就绪：{status['engine_status']}"
    except OSError as exc:
        if getattr(exc, "winerror", None) in (2, 3):
            status["loaded"] = False
        status.update(ready=False, error=str(exc))
    return status

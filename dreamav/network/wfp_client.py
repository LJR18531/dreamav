from __future__ import annotations

import ctypes as ct
import ipaddress
import ntpath
import os
import struct
from ctypes import wintypes as win
from typing import Iterable

ABI = 2
MAX_RULES = 4096
ANY_GENERATION = (1 << 64) - 1
DEVICE = r"\\.\Global\DreamAVWfp"
ENABLED, LOCAL_ADDRESS, REMOTE_ADDRESS = 1, 2, 4
MATCH_ALL, PREFIXED, NETWORK_POLICY = 8, 16, 32
NETWORK_ID_START, NETWORK_ID_LIMIT = 0x4E430000, 0x4E431000
READY, CAP_POLICY = 1, 2
POLICY_DRIVER_VERSION = "1.2.0"
ERROR_REVISION_MISMATCH = 1306
DIRECTIONS = {"outbound": 0, "inbound": 1}
PROTOCOLS = {"ANY": 0, "TCP": 6, "UDP": 17}
ACTIONS = {"PERMIT": 1, "BLOCK": 2}
REQUEST = struct.Struct("<II")
TABLE = struct.Struct("<IIIIQ")
RULE = struct.Struct("<IIIIQ16s16sHHBBBBII1040s128s")
VERSION = struct.Struct("<IIIIIi")
STATS = struct.Struct("<IIQQQQQQIi")
RULE_STATS = struct.Struct("<IIQQ")


def _code(function: int, access: int) -> int:
    return (0x12 << 16) | (access << 14) | (function << 2)


SET_RULES = _code(0x800, 2)
CLEAR_RULES = _code(0x801, 2)
GET_STATS = _code(0x802, 1)
GET_VERSION = _code(0x803, 1)
GET_RULES = _code(0x804, 1)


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


def pack_rule(rule_id: int, *, direction: str = "outbound", protocol: str = "ANY",
              local_address: str = "", remote_address: str = "", local_port: int = 0,
              remote_port: int = 0, process_id: int = 0, program: str = "", priority: int = 0,
              action: str = "BLOCK", enabled: bool = True, family: int = 0, name: str = "",
              match_all: bool = False, network_policy: bool = False) -> bytes:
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
    if (not rid or type(enabled) is not bool or type(match_all) is not bool or type(network_policy) is not bool or
            type(family) is not int or family not in (0, 4, 6) or
            not all(isinstance(field, str) for field in (direction, protocol, action, program,
                                                         local_address, remote_address)) or
            direction.lower() not in DIRECTIONS or protocol.upper() not in PROTOCOLS or
            action.upper() not in ACTIONS):
        raise ValueError("规则编号、动作、方向、协议、启用状态或地址族无效")
    flags = ENABLED if enabled else 0
    if network_policy:
        if not NETWORK_ID_START <= rid < NETWORK_ID_LIMIT:
            raise ValueError("网络控制规则编号不在保留段")
        flags |= NETWORK_POLICY
    action = action.upper()
    protocol = protocol.upper()
    if network_policy and (lp or rp) and protocol == "ANY":
        raise ValueError("网络控制的端口规则须指定 TCP 或 UDP")
    if match_all:
        if not network_policy or action != "BLOCK" or any((local_address, remote_address, lp, rp, pid, program)):
            raise ValueError("默认阻止只适用于没有地址、端口、PID 或程序条件的网络控制规则")
        return RULE.pack(RULE.size, rid, priority, flags | MATCH_ALL, 0, b"", b"", 0, 0,
                         family, PROTOCOLS[protocol], DIRECTIONS[direction.lower()],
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
                     PROTOCOLS[protocol], DIRECTIONS[direction.lower()], ACTIONS[action],
                     len(app), reserved, app, label)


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
        if (size, abi, limit) != (VERSION.size, ABI, MAX_RULES) or flags & ~(READY | CAP_POLICY):
            raise OSError("不兼容的 DreamAVWfp ABI")
        capability = bool(flags & CAP_POLICY)
        return {"loaded": True, "ready": bool(flags & READY), "abi": abi,
                "version": f"{version >> 16}.{(version >> 8) & 255}.{version & 255}",
                "limit": limit, "engine_status": f"0x{status & 0xffffffff:08x}",
                "capabilities": {"default_deny": capability, "cidr": capability}}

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

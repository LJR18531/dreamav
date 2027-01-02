"""User-mode client for the DreamAVArp NDIS lightweight filter control device.

Mirrors ``driver/DreamAVArp/dreamav_arp_abi.h``.  Every IOCTL is
``METHOD_BUFFERED``; the driver attaches to NDIS interfaces and inspects ARP
frames on the send/receive hot paths, so the control device only carries
configuration, counters and the event ring.
"""
from __future__ import annotations

import ctypes
import socket
from collections.abc import Iterable
from ctypes import wintypes
from typing import Any

DEFAULT_DEVICE = r"\\.\DreamAVArp"
ABI_VERSION = 1
DRIVER_VERSION = 0x00010100
VERSION_ERROR = "DreamAVArp 版本不兼容，需使用 1.1.0（ABI 1）；已拒绝启用监视或阻断。"

FILE_DEVICE_UNKNOWN = 0x22
METHOD_BUFFERED = 0
FILE_READ_DATA = 1
FILE_WRITE_DATA = 2
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_NO_MORE_ITEMS = 259

MODE_OFF = 0
MODE_MONITOR = 1
MODE_BLOCK = 2
MODE_NAMES = {MODE_OFF: "off", MODE_MONITOR: "monitor", MODE_BLOCK: "block"}
MODE_VALUES = {name: value for value, name in MODE_NAMES.items()}

FLAG_LEARN_GATEWAY = 0x1
FLAG_ALLOW_UNICAST_ONLY = 0x2
FLAG_NAMES = {"learn_gateway": FLAG_LEARN_GATEWAY,
              "allow_unicast_only": FLAG_ALLOW_UNICAST_ONLY}

REASON_GATEWAY_MISMATCH = 0x1
REASON_STATIC_MISMATCH = 0x2
REASON_DUPLICATE_CLAIM = 0x4
REASON_INVALID_SENDER = 0x8
REASON_NAMES = {
    REASON_GATEWAY_MISMATCH: "gateway_mismatch",
    REASON_STATIC_MISMATCH: "static_mismatch",
    REASON_DUPLICATE_CLAIM: "duplicate_claim",
    REASON_INVALID_SENDER: "invalid_sender",
}
REASON_VALUES = {name: value for value, name in REASON_NAMES.items()}
DEFAULT_BLOCK_REASONS = REASON_GATEWAY_MISMATCH | REASON_STATIC_MISMATCH
ALL_REASONS = sum(REASON_NAMES)

MAX_BINDINGS = 16
MAX_EVENTS = 128
DEFAULT_WINDOW_SECONDS = 300
MIN_WINDOW_SECONDS = 5
MAX_WINDOW_SECONDS = 3600


def _ctl_code(function: int, access: int = FILE_READ_DATA | FILE_WRITE_DATA) -> int:
    return (FILE_DEVICE_UNKNOWN << 16) | (access << 14) | (function << 2) | METHOD_BUFFERED


IOCTL_GET_STATUS = _ctl_code(0x901, FILE_READ_DATA)
IOCTL_SET_CONFIG = _ctl_code(0x902)
IOCTL_CLEAR = _ctl_code(0x903)
IOCTL_GET_EVENT = _ctl_code(0x904)
IOCTL_CLEAR_EVENTS = _ctl_code(0x905, FILE_WRITE_DATA)

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]
_kernel32.CreateFileW.restype = wintypes.HANDLE
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL
_kernel32.DeviceIoControl.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
    wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
]
_kernel32.DeviceIoControl.restype = wintypes.BOOL


class ArpError(RuntimeError):
    def __init__(self, message: str, winerror: int | None = None) -> None:
        super().__init__(message)
        self.winerror = winerror


class _Binding(ctypes.Structure):
    _fields_ = [
        ("ip", ctypes.c_ubyte * 4),
        ("mac", ctypes.c_ubyte * 6),
        ("flags", wintypes.USHORT),
        ("reserved", wintypes.ULONG),
    ]


class _Config(ctypes.Structure):
    _fields_ = [
        ("version", wintypes.ULONG),
        ("mode", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("block_reasons", wintypes.ULONG),
        ("window_seconds", wintypes.ULONG),
        ("gateway_ip", ctypes.c_ubyte * 4),
        ("gateway_mac", ctypes.c_ubyte * 6),
        ("binding_count", wintypes.USHORT),
        ("bindings", _Binding * MAX_BINDINGS),
    ]


class _Status(ctypes.Structure):
    _fields_ = [
        ("version", wintypes.ULONG),
        ("mode", wintypes.ULONG),
        ("active", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("block_reasons", wintypes.ULONG),
        ("window_seconds", wintypes.ULONG),
        ("attached_interfaces", wintypes.ULONG),
        ("binding_count", wintypes.ULONG),
        ("queued_events", wintypes.ULONG),
        ("dropped_events", wintypes.ULONG),
        ("observed", wintypes.ULONG),
        ("blocked", wintypes.ULONG),
        ("last_error", wintypes.ULONG),
        ("driver_version", wintypes.ULONG),  # ABI 1: formerly reserved, zero on old builds
        ("gateway_ip", ctypes.c_ubyte * 4),
        ("gateway_mac", ctypes.c_ubyte * 6),
        ("effective_gateway_mac", ctypes.c_ubyte * 6),
    ]


class _Event(ctypes.Structure):
    _fields_ = [
        ("time", ctypes.c_longlong),
        ("interface_index", wintypes.ULONG),
        ("direction", wintypes.ULONG),
        ("operation", wintypes.ULONG),
        ("reasons", wintypes.ULONG),
        ("blocked", wintypes.ULONG),
        ("sender_mac", ctypes.c_ubyte * 6),
        ("sender_ip", ctypes.c_ubyte * 4),
        ("target_mac", ctypes.c_ubyte * 6),
        ("target_ip", ctypes.c_ubyte * 4),
        ("reserved2", wintypes.ULONG),
    ]


def _ip_bytes(text: Any, field: str) -> bytes:
    if text in (None, "", "0.0.0.0"):
        return b"\x00\x00\x00\x00"
    if not isinstance(text, str):
        raise ValueError(f"{field} must be an IPv4 address string")
    try:
        raw = socket.inet_aton(text.strip())
    except OSError as exc:
        raise ValueError(f"{field} is not a valid IPv4 address: {text!r}") from exc
    if len(raw) != 4:
        raise ValueError(f"{field} must be an IPv4 address")
    return raw


def _mac_bytes(text: Any, field: str) -> bytes:
    if text in (None, "", "00:00:00:00:00:00", "0"):
        return b"\x00" * 6
    if isinstance(text, (bytes, bytearray)):
        if len(text) == 6:
            return bytes(text)
        raise ValueError(f"{field} must be 6 bytes")
    if not isinstance(text, str):
        raise ValueError(f"{field} must be a MAC string")
    parts = text.strip().replace("-", ":").split(":")
    if len(parts) != 6:
        raise ValueError(f"{field} must look like aa:bb:cc:dd:ee:ff")
    try:
        values = [int(part, 16) for part in parts]
    except ValueError as exc:
        raise ValueError(f"{field} must look like aa:bb:cc:dd:ee:ff") from exc
    if any(not 0 <= value <= 255 for value in values):
        raise ValueError(f"{field} MAC octets must be 0..255")
    return bytes(values)


def _mac_text(raw: Any) -> str:
    return ":".join(f"{int(byte):02x}" for byte in raw)


def _ip_text(raw: Any) -> str:
    return socket.inet_ntoa(bytes(raw))


def _mode_value(mode: Any) -> int:
    if isinstance(mode, bool):
        raise ValueError("mode must be off, monitor or block")
    if isinstance(mode, int) and mode in MODE_NAMES:
        return mode
    if isinstance(mode, str) and mode.strip().lower() in MODE_VALUES:
        return MODE_VALUES[mode.strip().lower()]
    raise ValueError("mode must be off, monitor or block")


def _flags_value(flags: Any) -> int:
    if flags is None:
        return 0
    if isinstance(flags, bool):
        raise ValueError("flags must be an object/string/list/bitmask")
    if isinstance(flags, int):
        if flags & ~sum(FLAG_NAMES.values()):
            raise ValueError("flags contains unknown bits")
        return flags
    if isinstance(flags, str):
        names = [part.strip() for part in flags.replace(",", " ").split() if part.strip()]
    elif isinstance(flags, dict):
        names = [name for name, enabled in flags.items() if enabled]
    elif isinstance(flags, (list, tuple, set)):
        names = [str(name) for name in flags]
    else:
        raise ValueError("flags must be an object/string/list/bitmask")
    value = 0
    for name in names:
        key = name.strip().lower().replace("-", "_")
        if key not in FLAG_NAMES:
            raise ValueError(f"unknown ARP flag: {name!r}")
        value |= FLAG_NAMES[key]
    return value


def _reasons_value(reasons: Any) -> int:
    if reasons is None:
        return DEFAULT_BLOCK_REASONS
    if isinstance(reasons, bool):
        raise ValueError("block_reasons must be a bitmask or reason-name list")
    if isinstance(reasons, int):
        if reasons & ~ALL_REASONS:
            raise ValueError("block_reasons contains unknown bits")
        return reasons
    if isinstance(reasons, str):
        names = [part.strip() for part in reasons.replace(",", " ").split() if part.strip()]
    elif isinstance(reasons, (list, tuple, set)):
        names = [str(name) for name in reasons]
    else:
        raise ValueError("block_reasons must be a bitmask or reason-name list")
    value = 0
    for name in names:
        key = name.strip().lower()
        if key not in REASON_VALUES:
            raise ValueError(f"unknown ARP block reason: {name!r}")
        value |= REASON_VALUES[key]
    return value


def _reasons_text(mask: int) -> list[str]:
    return [name for bit, name in REASON_NAMES.items() if mask & bit]


def validate_config_rules(gateway_ip: bytes, gateway_mac: bytes, flags: int,
                          bindings: Iterable[tuple[bytes, bytes, int]]) -> None:
    """Mirror the driver's cross-field validation before an IOCTL is sent."""
    zero_ip = b"\x00\x00\x00\x00"
    zero_mac = b"\x00" * 6
    learn = bool(flags & FLAG_LEARN_GATEWAY)
    if gateway_mac == zero_mac:
        if gateway_ip == zero_ip and learn:
            raise ValueError("learn_gateway requires a non-zero gateway_ip")
    else:
        if mac_is_multicast(gateway_mac):
            raise ValueError("gateway_mac must be a unicast MAC address")
        if gateway_ip == zero_ip:
            raise ValueError("gateway_mac requires a non-zero gateway_ip")
    if gateway_ip != zero_ip and gateway_mac == zero_mac and not learn:
        raise ValueError("gateway_ip requires gateway_mac or the learn_gateway flag")
    seen: set[bytes] = set()
    for index, (ip, mac, bind_flags) in enumerate(bindings):
        if ip == zero_ip:
            raise ValueError(f"bindings[{index}].ip must be a non-zero IPv4 address")
        if mac == zero_mac or mac_is_multicast(mac):
            raise ValueError(f"bindings[{index}].mac must be a non-zero unicast MAC")
        if bind_flags != 0:
            raise ValueError(f"bindings[{index}].flags must be 0 (reserved)")
        if gateway_ip != zero_ip and ip == gateway_ip:
            raise ValueError(f"bindings[{index}].ip conflicts with gateway_ip")
        if ip in seen:
            raise ValueError(f"bindings[{index}].ip duplicates an earlier binding")
        seen.add(ip)


def mac_is_multicast(mac: bytes) -> bool:
    return len(mac) == 6 and (mac[0] & 0x01) != 0


def compatible_status(status: dict[str, Any]) -> bool:
    """Opening an old device is not evidence that it is safe to configure."""
    return bool(status.get("available") and status.get("version") == ABI_VERSION
                and status.get("driver_version") == DRIVER_VERSION)


class ArpClient:
    """Synchronous client for ``\\\\.\\DreamAVArp``."""

    def __init__(self, device: str = DEFAULT_DEVICE) -> None:
        self.device = device
        self._handle: int | None = None

    @property
    def connected(self) -> bool:
        return self._handle is not None

    def open(self) -> ArpClient:
        if self._handle is not None:
            return self
        handle = _kernel32.CreateFileW(
            self.device, GENERIC_READ | GENERIC_WRITE,
            0x00000001 | 0x00000002,  # FILE_SHARE_READ | FILE_SHARE_WRITE
            None, OPEN_EXISTING, 0, None)
        if handle == INVALID_HANDLE_VALUE or not handle:
            err = ctypes.get_last_error()
            raise ArpError(f"打开 {self.device} 失败: {ctypes.FormatError(err)}", err)
        self._handle = handle
        return self

    def close(self) -> None:
        if self._handle is not None:
            _kernel32.CloseHandle(self._handle)
            self._handle = None

    def __enter__(self) -> ArpClient:
        return self.open()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _ioctl(self, code: int, input_obj: Any | None = None,
               output_size: int = 0) -> bytes:
        if self._handle is None:
            raise ArpError("DreamAVArp 控制设备未连接")
        in_ptr = ctypes.byref(input_obj) if input_obj is not None else None
        in_size = ctypes.sizeof(input_obj) if input_obj is not None else 0
        out_buffer = ctypes.create_string_buffer(max(1, output_size))
        returned = wintypes.DWORD(0)
        ok = _kernel32.DeviceIoControl(
            self._handle, code, in_ptr, in_size, out_buffer, output_size,
            ctypes.byref(returned), None)
        if not ok:
            err = ctypes.get_last_error()
            if err == ERROR_NO_MORE_ITEMS and code == IOCTL_GET_EVENT:
                return b""
            raise ArpError(
                f"DeviceIoControl 0x{code:08X} 失败: {ctypes.FormatError(err)}", err)
        return bytes(out_buffer.raw[:returned.value])

    @staticmethod
    def _decode(raw: bytes, cls: Any, label: str) -> Any:
        size = ctypes.sizeof(cls)
        if len(raw) < size:
            raise ArpError(f"DreamAVArp {label} 返回长度无效: {len(raw)} < {size}")
        return cls.from_buffer_copy(raw)

    @staticmethod
    def _status_dict(value: _Status) -> dict[str, Any]:
        status = {
            "available": True,
            "version": int(value.version),
            "driver_version": int(value.driver_version),
            "mode": MODE_NAMES.get(int(value.mode), f"unknown:{int(value.mode)}"),
            "active": bool(value.active),
            "flags": int(value.flags),
            "flag_names": [name for name, bit in FLAG_NAMES.items() if value.flags & bit],
            "block_reasons": int(value.block_reasons),
            "block_reason_names": _reasons_text(int(value.block_reasons)),
            "window_seconds": int(value.window_seconds),
            "attached_interfaces": int(value.attached_interfaces),
            "binding_count": int(value.binding_count),
            "queued_events": int(value.queued_events),
            "dropped_events": int(value.dropped_events),
            "observed": int(value.observed),
            "blocked": int(value.blocked),
            "last_error": int(value.last_error),
            "gateway_ip": _ip_text(value.gateway_ip),
            "gateway_mac": _mac_text(value.gateway_mac),
            "effective_gateway_mac": _mac_text(value.effective_gateway_mac),
        }
        status["ready"] = compatible_status(status)
        if not status["ready"]:
            status["error"] = VERSION_ERROR
        return status

    def status(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_GET_STATUS, output_size=ctypes.sizeof(_Status))
        return self._status_dict(self._decode(raw, _Status, "status"))

    def set_config(self, *, mode: Any = "monitor", flags: Any = None,
                   block_reasons: Any = None, window_seconds: int = 0,
                   gateway_ip: Any = "0.0.0.0", gateway_mac: Any = "00:00:00:00:00:00",
                   bindings: Iterable[dict[str, Any]] | None = None) -> dict[str, Any]:
        """Upload a full configuration snapshot and return driver status.

        ``window_seconds=0`` selects the default 300s duplicate-claim window.
        ``block_reasons`` defaults to gateway+static mismatch; duplicate claims
        and invalid sender MACs are detected/reported but not blocked unless
        explicitly added to ``block_reasons``.
        """
        data = _Config()
        data.version = ABI_VERSION
        data.mode = _mode_value(mode)
        data.flags = _flags_value(flags)
        reasons = _reasons_value(block_reasons)
        data.block_reasons = reasons
        if isinstance(window_seconds, bool) or not isinstance(window_seconds, int):
            raise ValueError("window_seconds must be an integer")
        if window_seconds == 0:
            window_seconds = DEFAULT_WINDOW_SECONDS
        if not MIN_WINDOW_SECONDS <= window_seconds <= MAX_WINDOW_SECONDS:
            raise ValueError(
                f"window_seconds must be 0 or {MIN_WINDOW_SECONDS}..{MAX_WINDOW_SECONDS}")
        data.window_seconds = window_seconds
        gateway_ip_raw = _ip_bytes(gateway_ip, "gateway_ip")
        gateway_mac_raw = _mac_bytes(gateway_mac, "gateway_mac")
        rows = list(bindings or ())
        if len(rows) > MAX_BINDINGS:
            raise ValueError(f"bindings supports at most {MAX_BINDINGS} entries")
        parsed: list[tuple[bytes, bytes, int]] = []
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                raise ValueError("each binding must be an object with ip/mac")
            ip = _ip_bytes(row.get("ip"), f"bindings[{index}].ip")
            mac = _mac_bytes(row.get("mac"), f"bindings[{index}].mac")
            raw_flags = row.get("flags", 0)
            if raw_flags is None:
                raw_flags = 0
            if isinstance(raw_flags, bool) or not isinstance(raw_flags, int) \
                    or not 0 <= raw_flags <= 0xFFFF:
                raise ValueError(f"bindings[{index}].flags must be 0 (reserved)")
            parsed.append((ip, mac, raw_flags))
        validate_config_rules(gateway_ip_raw, gateway_mac_raw, data.flags, parsed)
        data.gateway_ip[:] = gateway_ip_raw
        data.gateway_mac[:] = gateway_mac_raw
        data.binding_count = len(parsed)
        for index, (ip, mac, bind_flags) in enumerate(parsed):
            data.bindings[index].ip[:] = ip
            data.bindings[index].mac[:] = mac
            data.bindings[index].flags = bind_flags
            data.bindings[index].reserved = 0
        # Check this open handle after local validation, not a separate probe.
        # Diagnostics, OFF and CLEAR must still work on legacy ABI 1 builds.
        if data.mode != MODE_OFF and not compatible_status(self.status()):
            raise ArpError(VERSION_ERROR, 1306)  # ERROR_REVISION_MISMATCH
        raw = self._ioctl(IOCTL_SET_CONFIG, data, output_size=ctypes.sizeof(_Status))
        return self._status_dict(self._decode(raw, _Status, "set_config"))

    def clear(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_CLEAR, None, output_size=ctypes.sizeof(_Status))
        return self._status_dict(self._decode(raw, _Status, "clear"))

    def read_event(self) -> dict[str, Any] | None:
        raw = self._ioctl(IOCTL_GET_EVENT, output_size=ctypes.sizeof(_Event))
        if not raw:
            return None
        value = self._decode(raw, _Event, "event")
        return {
            "time": int(value.time),
            "interface_index": int(value.interface_index),
            "direction": {1: "inbound", 2: "outbound"}.get(
                int(value.direction), f"unknown:{int(value.direction)}"),
            "direction_code": int(value.direction),
            "operation": {1: "request", 2: "reply"}.get(
                int(value.operation), f"unknown:{int(value.operation)}"),
            "operation_code": int(value.operation),
            "reasons": int(value.reasons),
            "reason_names": _reasons_text(int(value.reasons)),
            "blocked": bool(value.blocked),
            "sender_mac": _mac_text(value.sender_mac),
            "sender_ip": _ip_text(value.sender_ip),
            "target_mac": _mac_text(value.target_mac),
            "target_ip": _ip_text(value.target_ip),
        }

    def drain_events(self, limit: int = MAX_EVENTS) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for _ in range(max(0, min(int(limit), MAX_EVENTS))):
            item = self.read_event()
            if item is None:
                break
            items.append(item)
        return items

    def clear_events(self) -> None:
        self._ioctl(IOCTL_CLEAR_EVENTS, None, 0)


def probe(device: str = DEFAULT_DEVICE) -> dict[str, Any]:
    """Return availability/status without raising when the filter is absent."""
    client = ArpClient(device)
    try:
        client.open()
        status = client.status()
        return {"device": device, **status}
    except Exception as exc:  # noqa: BLE001 - probe must never break the caller
        return {"available": False, "device": device,
                "error": f"{type(exc).__name__}: {exc}"}
    finally:
        client.close()


def driver_status() -> dict[str, Any]:
    return probe()

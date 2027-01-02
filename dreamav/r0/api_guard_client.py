"""User-mode client for the DreamAVApiGuard kernel API interception driver.

Mirrors ``driver/DreamAVApiGuard/Protocol.h`` (ABI version 1, driver 1.8.1,
multi-tenant). The driver uses documented Windows kernel callbacks only
(ObRegisterCallbacks, CmRegisterCallbackEx, PsSetCreateProcessNotifyRoutineEx,
PsSetLoadImageNotifyRoutine, PsSetCreateThreadNotifyRoutine); no SSDT or
ntoskrnl patching is performed. 1.4.0 adds system-wide image-load and
remote-thread-create monitor hook rule/event types (``kernel_image`` /
``thread_create``); 1.5.0 keeps the wire layout and extends the registry hook
with hive lifecycle operations (``load_key`` / ``unload_key`` / ``replace_key``
/ ``save_key``); 1.6.0 keeps the wire layout and adds opt-in registry read
query/enumerate operations (``query_key`` / ``query_value`` / ``enumerate_key``
/ ``enumerate_value``); 1.7.0 keeps the wire layout and adds registry
open-key access auditing (``open_key``), key metadata writes
(``set_information_key``) and security-descriptor queries
(``query_security``). ``operations="all"`` remains the write/lifecycle mask
0x7FF; all read-audit and 1.7 metadata operations must be declared explicitly.
The driver contains no built-in
rules: DreamAV itself directly owns tenant 0 (system), while the partner loader
owns tenant 1 (partner). Rules, enforcement modes, anchors and event rings are
isolated per tenant; clearing or polling one tenant never consumes or clears the
other's state. 1.8.0 expands the shared rule pool to 512 entries (max 480
rules per tenant, 32 slots reserved for the other owner) and indexes rules per
tenant and type in the kernel for low-overhead matching. 1.8.1 keeps the wire
layout identical and makes tenant rule compaction use overlap-safe kernel
copies.

Paths in rules may use local DOS drive paths or native ``\\Device\\...`` paths;
registry rules may use ``HKLM``/``HKCU``/``HKCR``/``HKU``/``HKCC`` aliases or
native ``\\Registry\\...`` paths. They are normalized to kernel-native form
before the IOCTL is sent. Events are decoded back to DOS-friendly display
paths while retaining the raw native paths under ``*_native`` keys.
"""
from __future__ import annotations

import ctypes
import datetime as _dt
import re
from ctypes import wintypes
from functools import lru_cache
from typing import Any, Iterable

DEFAULT_DEVICE = r"\\.\DreamAVApiGuard"
ABI_VERSION = 1
DRIVER_VERSION = 0x00010801
DRIVER_VERSION_TEXT = "1.8.1"
MAX_RULES = 512
RESERVED_RULES = 32
MAX_OWNER_RULES = MAX_RULES - RESERVED_RULES
MAX_EVENTS = 128
MAX_OWNERS = 2
EVENTS_PER_OWNER = 64
EVENT_BATCH = 16
MAX_PATTERN_CHARS = 260
MAX_VALUE_CHARS = 128

OWNER_SYSTEM = 0
OWNER_PARTNER = 1
OWNER_NAMES = {OWNER_SYSTEM: "system", OWNER_PARTNER: "partner"}
OWNER_VALUES = {name: value for value, name in OWNER_NAMES.items()}
OWNER_MASK = 0xFF
EVENT_OWNER_SHIFT = 8
EVENT_OWNER_MASK = 0xFF00

FILE_DEVICE_UNKNOWN = 0x22
METHOD_BUFFERED = 0
FILE_READ_DATA = 1
FILE_WRITE_DATA = 2
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_ACCESS_DENIED = 5
TOKEN_QUERY = 0x0008

RULE_PROCESS_ACCESS = 1
RULE_REGISTRY = 2
RULE_PROCESS_CREATE = 3
RULE_KERNEL_IMAGE = 4
RULE_THREAD_CREATE = 5
RULE_TYPE_NAMES = {
    RULE_PROCESS_ACCESS: "process_access",
    RULE_REGISTRY: "registry",
    RULE_PROCESS_CREATE: "process_create",
    RULE_KERNEL_IMAGE: "kernel_image",
    RULE_THREAD_CREATE: "thread_create",
}
RULE_TYPE_VALUES = {name: value for value, name in RULE_TYPE_NAMES.items()}
RULE_TYPE_VALUES.update({"process": RULE_PROCESS_ACCESS, "handle": RULE_PROCESS_ACCESS,
                         "process_handle": RULE_PROCESS_ACCESS,
                         "reg": RULE_REGISTRY, "create_process": RULE_PROCESS_CREATE,
                         "image": RULE_KERNEL_IMAGE, "image_load": RULE_KERNEL_IMAGE,
                         "kernel_image_load": RULE_KERNEL_IMAGE,
                         "remote_thread": RULE_THREAD_CREATE,
                         "thread": RULE_THREAD_CREATE})

ACTION_MONITOR = 1
ACTION_BLOCK = 2
ACTION_NAMES = {ACTION_MONITOR: "monitor", ACTION_BLOCK: "block"}
ACTION_VALUES = {name: value for value, name in ACTION_NAMES.items()}

MODE_MONITOR = 0
MODE_BLOCK = 1
MODE_NAMES = {MODE_MONITOR: "monitor", MODE_BLOCK: "block"}
MODE_VALUES = {name: value for value, name in MODE_NAMES.items()}

PROC_OP_CREATE = 0x1
PROC_OP_DUPLICATE = 0x2
PROC_OP_ALL = 0x3
PROC_OP_NAMES = {PROC_OP_CREATE: "create", PROC_OP_DUPLICATE: "duplicate"}
PROC_OP_VALUES = {name: bit for bit, name in PROC_OP_NAMES.items()}
PROC_OP_VALUES.update({"all": PROC_OP_ALL, "open": PROC_OP_CREATE,
                       "open_process": PROC_OP_CREATE,
                       "open_thread": PROC_OP_CREATE})

REG_OP_SET_VALUE = 0x1
REG_OP_DELETE_VALUE = 0x2
REG_OP_CREATE_KEY = 0x4
REG_OP_DELETE_KEY = 0x8
REG_OP_RENAME_KEY = 0x10
REG_OP_SET_SECURITY = 0x20
REG_OP_RESTORE = 0x40
REG_OP_LOAD_KEY = 0x80
REG_OP_UNLOAD_KEY = 0x100
REG_OP_REPLACE_KEY = 0x200
REG_OP_SAVE_KEY = 0x400
# "all" write/lifecycle mask (0x7FF); query/enumerate/open/query_security and
# 1.7 set_information_key operations must be explicit.
REG_OP_ALL = 0x7FF
REG_OP_QUERY_KEY = 0x800
REG_OP_QUERY_VALUE = 0x1000
REG_OP_ENUMERATE_KEY = 0x2000
REG_OP_ENUMERATE_VALUE = 0x4000
REG_OP_QUERY_MASK = 0x7800
REG_OP_OPEN_KEY = 0x8000
REG_OP_SET_INFORMATION_KEY = 0x10000
REG_OP_QUERY_SECURITY = 0x20000
REG_OP_READ_AUDIT_MASK = REG_OP_QUERY_MASK | REG_OP_OPEN_KEY | REG_OP_QUERY_SECURITY
REG_OP_VALID_MASK = (REG_OP_ALL | REG_OP_SET_INFORMATION_KEY
                     | REG_OP_READ_AUDIT_MASK)
REG_OP_NAMES = {
    REG_OP_SET_VALUE: "set_value",
    REG_OP_DELETE_VALUE: "delete_value",
    REG_OP_CREATE_KEY: "create_key",
    REG_OP_DELETE_KEY: "delete_key",
    REG_OP_RENAME_KEY: "rename_key",
    REG_OP_SET_SECURITY: "set_security",
    REG_OP_RESTORE: "restore",
    REG_OP_LOAD_KEY: "load_key",
    REG_OP_UNLOAD_KEY: "unload_key",
    REG_OP_REPLACE_KEY: "replace_key",
    REG_OP_SAVE_KEY: "save_key",
    REG_OP_QUERY_KEY: "query_key",
    REG_OP_QUERY_VALUE: "query_value",
    REG_OP_ENUMERATE_KEY: "enumerate_key",
    REG_OP_ENUMERATE_VALUE: "enumerate_value",
    REG_OP_OPEN_KEY: "open_key",
    REG_OP_SET_INFORMATION_KEY: "set_information_key",
    REG_OP_QUERY_SECURITY: "query_security",
}
REG_OP_VALUES = {name: bit for bit, name in REG_OP_NAMES.items()}
REG_OP_VALUES.update({
    "all": REG_OP_ALL,
    "write_all": REG_OP_ALL,
    "queries": REG_OP_QUERY_MASK,
    "query_all": REG_OP_QUERY_MASK,
    "read_all": REG_OP_READ_AUDIT_MASK,
})

IMAGE_OP_LOAD = 0x1
IMAGE_OP_ALL = 0x1
IMAGE_OP_NAMES = {IMAGE_OP_LOAD: "load"}
IMAGE_OP_VALUES = {name: bit for bit, name in IMAGE_OP_NAMES.items()}
IMAGE_OP_VALUES["all"] = IMAGE_OP_ALL

THREAD_OP_CREATE = 0x1
THREAD_OP_ALL = 0x1
THREAD_OP_NAMES = {THREAD_OP_CREATE: "create"}
THREAD_OP_VALUES = {name: bit for bit, name in THREAD_OP_NAMES.items()}
THREAD_OP_VALUES["all"] = THREAD_OP_ALL

PROC_STRIP_MASK = 0x00001FFB
THREAD_STRIP_MASK = 0x000007B3
ACCESS_MASK_ALL = PROC_STRIP_MASK | THREAD_STRIP_MASK

EVENT_FLAG_WOULD_BLOCK = 0x1
EVENT_FLAG_THREAD_TARGET = 0x2
EVENT_FLAG_DUPLICATE = 0x4
EVENT_FLAG_NAMES = {
    EVENT_FLAG_WOULD_BLOCK: "would_block",
    EVENT_FLAG_THREAD_TARGET: "thread_target",
    EVENT_FLAG_DUPLICATE: "duplicate",
}

CB_PROCESS_HANDLE = 0x1
CB_THREAD_HANDLE = 0x2
CB_REGISTRY = 0x4
CB_PROCESS_CREATE = 0x8
CB_IMAGE_LOAD = 0x10
CB_THREAD_CREATE = 0x20
CB_NAMES = {
    CB_PROCESS_HANDLE: "process_handle",
    CB_THREAD_HANDLE: "thread_handle",
    CB_REGISTRY: "registry",
    CB_PROCESS_CREATE: "process_create",
    CB_IMAGE_LOAD: "image_load",
    CB_THREAD_CREATE: "thread_create",
}
CB_ALL = (CB_PROCESS_HANDLE | CB_THREAD_HANDLE | CB_REGISTRY
          | CB_PROCESS_CREATE | CB_IMAGE_LOAD | CB_THREAD_CREATE)
STATUS_ACCESS_DENIED = 0xC0000022


def _ctl_code(function: int, access: int = FILE_READ_DATA | FILE_WRITE_DATA) -> int:
    return (FILE_DEVICE_UNKNOWN << 16) | (access << 14) | (function << 2) | METHOD_BUFFERED


IOCTL_GET_VERSION = _ctl_code(0x880, FILE_READ_DATA)
IOCTL_GET_STATUS = _ctl_code(0x881, FILE_READ_DATA)
IOCTL_SET_MODE = _ctl_code(0x882)
IOCTL_SET_RULES = _ctl_code(0x883)
IOCTL_GET_RULES = _ctl_code(0x884)  # 1.1.0: rules are sensitive, require RW access
IOCTL_CLEAR_RULES = _ctl_code(0x885)
IOCTL_GET_EVENTS = _ctl_code(0x886)
IOCTL_CLEAR_EVENTS = _ctl_code(0x887)
IOCTL_SET_ANCHOR = _ctl_code(0x888)

U32 = ctypes.c_uint32


class _Version(ctypes.Structure):
    _fields_ = [
        ("abi_version", U32), ("driver_version", U32),
        ("max_rules", U32), ("max_events", U32), ("event_batch", U32),
        ("callback_mask", U32), ("max_owners", U32), ("events_per_owner", U32),
    ]


class _Status(ctypes.Structure):
    _fields_ = [
        ("abi_version", U32), ("driver_version", U32), ("enabled", U32),
        ("mode", U32), ("rule_count", U32), ("rule_generation", U32),
        ("process_rule_count", U32), ("registry_rule_count", U32),
        ("process_create_rule_count", U32), ("event_count", U32),
        ("event_capacity", U32), ("event_dropped", U32),
        ("process_access_checks", U32), ("process_access_blocked", U32),
        ("registry_checks", U32), ("registry_blocked", U32),
        ("process_create_checks", U32), ("process_create_blocked", U32),
        ("callback_mask", U32), ("anchor_pid", U32), ("last_error", U32),
        ("block_owner_mask", U32),
    ]


class _Rule(ctypes.Structure):
    _fields_ = [
        ("type", U32), ("action", U32), ("operations", U32), ("access_mask", U32),
        ("flags", U32), ("owner_id", U32),
        ("caller", wintypes.WCHAR * MAX_PATTERN_CHARS),
        ("target", wintypes.WCHAR * MAX_PATTERN_CHARS),
        ("value", wintypes.WCHAR * MAX_VALUE_CHARS),
    ]


class _SetRulesInput(ctypes.Structure):
    _fields_ = [("count", U32), ("flags", U32), ("rules", _Rule * MAX_RULES)]


class _GetRulesOutput(ctypes.Structure):
    _fields_ = [("count", U32), ("generation", U32), ("rules", _Rule * MAX_RULES)]


class _ModeInput(ctypes.Structure):
    _fields_ = [("mode", U32), ("flags", U32)]


class _AnchorInput(ctypes.Structure):
    _fields_ = [("process_id", U32), ("flags", U32)]


class _OwnerInput(ctypes.Structure):
    _fields_ = [("owner_id", U32), ("flags", U32)]


class _Event(ctypes.Structure):
    _fields_ = [
        ("timestamp", ctypes.c_int64), ("type", U32), ("action", U32),
        ("operation", U32), ("rule_index", U32), ("caller_pid", U32),
        ("target_pid", U32), ("original_access", U32), ("applied_access", U32),
        ("result_status", U32), ("flags", U32),
        ("caller", wintypes.WCHAR * MAX_PATTERN_CHARS),
        ("target", wintypes.WCHAR * MAX_PATTERN_CHARS),
        ("extra", wintypes.WCHAR * MAX_PATTERN_CHARS),
    ]


class _EventsInput(ctypes.Structure):
    _fields_ = [("limit", U32), ("flags", U32)]


class _EventsOutput(ctypes.Structure):
    _fields_ = [
        ("count", U32), ("dropped", U32),
        ("events", _Event * EVENT_BATCH),
    ]


_STRUCT_SIZES = {
    "_Version": (_Version, 32), "_Status": (_Status, 88), "_Rule": (_Rule, 1320),
    "_SetRulesInput": (_SetRulesInput, 675848), "_GetRulesOutput": (_GetRulesOutput, 675848),
    "_ModeInput": (_ModeInput, 8), "_AnchorInput": (_AnchorInput, 8),
    "_OwnerInput": (_OwnerInput, 8),
    "_Event": (_Event, 1608), "_EventsInput": (_EventsInput, 8),
    "_EventsOutput": (_EventsOutput, 25736),
}
for _name, (_cls, _expected) in _STRUCT_SIZES.items():
    _actual = ctypes.sizeof(_cls)
    if _actual != _expected:
        raise RuntimeError(f"{_name} ABI size mismatch: {_actual} != {_expected}")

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
_kernel32.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
_kernel32.QueryDosDeviceW.restype = wintypes.DWORD
_kernel32.GetCurrentProcess.argtypes = []
_kernel32.GetCurrentProcess.restype = wintypes.HANDLE
_kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
_kernel32.LocalFree.restype = wintypes.HLOCAL

_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                       ctypes.POINTER(wintypes.HANDLE)]
_advapi32.OpenProcessToken.restype = wintypes.BOOL
_advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                          wintypes.LPVOID, wintypes.DWORD,
                                          ctypes.POINTER(wintypes.DWORD)]
_advapi32.GetTokenInformation.restype = wintypes.BOOL
_advapi32.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID,
                                              ctypes.POINTER(wintypes.LPWSTR)]
_advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL


class ApiGuardError(RuntimeError):
    def __init__(self, message: str, winerror: int | None = None) -> None:
        super().__init__(message)
        self.winerror = winerror


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [("sid", wintypes.LPVOID), ("attributes", wintypes.DWORD)]


class _TokenUser(ctypes.Structure):
    _fields_ = [("user", _SidAndAttributes)]


@lru_cache(maxsize=1)
def current_user_sid() -> str:
    token = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), TOKEN_QUERY,
                                      ctypes.byref(token)):
        err = ctypes.get_last_error()
        raise ApiGuardError(f"OpenProcessToken 失败: {ctypes.FormatError(err)}", err)
    try:
        size = wintypes.DWORD(0)
        _advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        if size.value == 0:
            err = ctypes.get_last_error()
            raise ApiGuardError(f"GetTokenInformation(size) 失败: {ctypes.FormatError(err)}", err)
        buffer = ctypes.create_string_buffer(size.value)
        if not _advapi32.GetTokenInformation(token, 1, buffer, size.value,
                                             ctypes.byref(size)):
            err = ctypes.get_last_error()
            raise ApiGuardError(f"GetTokenInformation 失败: {ctypes.FormatError(err)}", err)
        token_user = ctypes.cast(buffer, ctypes.POINTER(_TokenUser)).contents
        string_sid = wintypes.LPWSTR()
        if not _advapi32.ConvertSidToStringSidW(token_user.user.sid,
                                                ctypes.byref(string_sid)):
            err = ctypes.get_last_error()
            raise ApiGuardError(f"ConvertSidToStringSidW 失败: {ctypes.FormatError(err)}", err)
        try:
            return str(string_sid.value or "")
        finally:
            _kernel32.LocalFree(string_sid)
    finally:
        _kernel32.CloseHandle(token)


_DRIVE_CACHE: dict[str, str] = {}
_DRIVE_REVERSE_CACHE: dict[str, str] | None = None
_HIVES = {
    "HKLM": r"\Registry\Machine",
    "HKEY_LOCAL_MACHINE": r"\Registry\Machine",
    "HKU": r"\Registry\User",
    "HKEY_USERS": r"\Registry\User",
    "HKCR": r"\Registry\Machine\Software\Classes",
    "HKEY_CLASSES_ROOT": r"\Registry\Machine\Software\Classes",
    "HKCC": r"\Registry\Machine\System\CurrentControlSet\Hardware Profiles\Current",
    "HKEY_CURRENT_CONFIG": r"\Registry\Machine\System\CurrentControlSet\Hardware Profiles\Current",
}


def _drive_native_prefix(drive: str) -> str:
    upper = drive.upper()
    if upper in _DRIVE_CACHE:
        return _DRIVE_CACHE[upper]
    buffer = ctypes.create_unicode_buffer(1024)
    length = _kernel32.QueryDosDeviceW(upper, buffer, len(buffer))
    if not length:
        err = ctypes.get_last_error()
        raise ValueError(f"无法映射盘符 {upper}: {ctypes.FormatError(err)}")
    native = buffer.value.rstrip("\\")
    if not native.lower().startswith("\\device\\"):
        raise ValueError(f"盘符 {upper} 不是本地设备映射: {native}")
    _DRIVE_CACHE[upper] = native
    return native


def _clear_drive_cache() -> None:
    global _DRIVE_REVERSE_CACHE
    _DRIVE_CACHE.clear()
    _DRIVE_REVERSE_CACHE = None


def _reverse_drive_map() -> dict[str, str]:
    global _DRIVE_REVERSE_CACHE
    if _DRIVE_REVERSE_CACHE is None:
        mapping: dict[str, str] = {}
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            drive = letter + ":"
            try:
                prefix = _drive_native_prefix(drive).lower()
            except Exception:
                continue
            mapping.setdefault(prefix, drive)
        _DRIVE_REVERSE_CACHE = mapping
    return _DRIVE_REVERSE_CACHE


def dos_pattern_to_native(pattern: str) -> str:
    """Normalize a local DOS path/wildcard pattern to a native NT path."""
    text = str(pattern or "").strip().replace("/", "\\")
    if not text:
        return ""
    if text.startswith("\\??\\"):
        text = text[4:]
    if text.lower().startswith(("\\device\\", "\\registry\\")):
        return text
    match = re.match(r"^([A-Za-z]):(?:\\+(.*))?$", text)
    if match:
        drive = match.group(1).upper() + ":"
        rest = match.group(2) or ""
        base = _drive_native_prefix(drive)
        return base + ("\\" + rest if rest else "\\*")
    return text


def _native_to_dos_pattern(text: str) -> str:
    if not text:
        return text
    lowered = text.lower()
    for prefix, drive in _reverse_drive_map().items():
        if lowered == prefix or lowered.startswith(prefix + "\\"):
            return drive + text[len(prefix):]
    return text


def registry_pattern_to_native(pattern: str) -> str:
    """Normalize a Win32 registry key/wildcard pattern to ``\\Registry\\...``."""
    text = str(pattern or "").strip().replace("/", "\\")
    if not text:
        return ""
    if text.lower().startswith("\\registry\\"):
        return text
    if text.startswith("\\"):
        return text
    hive, separator, rest = text.partition("\\")
    upper = hive.upper()
    if upper in ("HKCU", "HKEY_CURRENT_USER"):
        base = rf"\Registry\User\{current_user_sid()}"
    else:
        base = _HIVES.get(upper)
        if base is None:
            raise ValueError(f"不支持的注册表根键: {hive}")
    return base + (rf"\{rest}" if separator and rest else "")


def _registry_to_display(text: str) -> str:
    if not text:
        return text
    machine = r"\Registry\Machine"
    if text.lower() == machine.lower():
        return "HKLM"
    if text[:len(machine) + 1].lower() == (machine + "\\").lower():
        return "HKLM" + text[len(machine):]
    user = r"\Registry\User"
    if text.lower() == user.lower():
        return "HKU"
    if text[:len(user) + 1].lower() == (user + "\\").lower():
        return "HKU" + text[len(user):]
    return text


def _operation_mask(value: Any, *, name_map: dict[str, int], all_bits: int,
                    field: str, valid_bits: int | None = None) -> int:
    if valid_bits is None:
        valid_bits = all_bits
    if value is None:
        return all_bits
    if isinstance(value, bool):
        raise ValueError(f"{field} must be a bitmask or operation-name list")
    if isinstance(value, int):
        if value & ~valid_bits:
            raise ValueError(f"{field} contains unknown bits: 0x{value:X}")
        return value or all_bits
    if isinstance(value, str):
        names = [part.strip() for part in value.replace(",", " ").split() if part.strip()]
    elif isinstance(value, (list, tuple, set)):
        names = [str(part) for part in value]
    else:
        raise ValueError(f"{field} must be a bitmask or operation-name list")
    mask = 0
    for name in names:
        key = name.strip().lower().replace("-", "_")
        bit = name_map.get(key)
        if bit is None:
            raise ValueError(f"{field} contains unknown operation: {name!r}")
        mask |= bit
    return mask or all_bits


def _type_value(value: Any) -> int:
    error = "rule type must be process_access, registry, process_create, kernel_image or thread_create"
    if isinstance(value, bool):
        raise ValueError(error)
    if isinstance(value, int) and value in RULE_TYPE_NAMES:
        return value
    if isinstance(value, str) and value.strip().lower().replace("-", "_") in RULE_TYPE_VALUES:
        return RULE_TYPE_VALUES[value.strip().lower().replace("-", "_")]
    raise ValueError(error)


def _action_value(value: Any, *, allow_zero: bool = False) -> int:
    if allow_zero and value in (None, 0, ""):
        return 0
    if isinstance(value, bool):
        raise ValueError("action must be monitor or block")
    if isinstance(value, int) and value in ACTION_NAMES:
        return value
    if isinstance(value, str) and value.strip().lower() in ACTION_VALUES:
        return ACTION_VALUES[value.strip().lower()]
    raise ValueError("action must be monitor or block")


def normalize_rule(rule: dict[str, Any], index: int = 0) -> dict[str, Any]:
    """Validate one partner rule and return normalized native-path fields."""
    if not isinstance(rule, dict):
        raise ValueError(f"rule[{index}] must be an object")
    allowed_keys = {"type", "action", "caller", "target", "value", "operations",
                    "access_mask", "flags"}
    unknown = set(rule) - allowed_keys
    if unknown:
        raise ValueError(f"rule[{index}] has unknown fields: {sorted(unknown)}")
    rule_type = _type_value(rule.get("type"))
    action = _action_value(rule.get("action", "block"))
    caller_raw = rule.get("caller", "*")
    target_raw = rule.get("target", "")
    value_raw = rule.get("value", "")
    if caller_raw is None:
        caller_raw = "*"
    if target_raw is None:
        target_raw = ""
    if value_raw is None:
        value_raw = ""
    if not isinstance(caller_raw, str) or not isinstance(target_raw, str) \
            or not isinstance(value_raw, str):
        raise ValueError(f"rule[{index}] caller/target/value must be strings")
    if "\x00" in caller_raw or "\x00" in target_raw or "\x00" in value_raw:
        raise ValueError(f"rule[{index}] must not contain NUL")
    caller = caller_raw.strip() or "*"
    target = target_raw.strip()
    value = value_raw.strip()
    flags = rule.get("flags", 0)
    if flags != 0:
        raise ValueError(f"rule[{index}] flags must be 0")
    if not target:
        raise ValueError(f"rule[{index}] target is required")
    if rule_type == RULE_PROCESS_ACCESS:
        caller = dos_pattern_to_native(caller) if ("\\" in caller or ":" in caller or "/" in caller) else caller
        target = dos_pattern_to_native(target)
        operations = _operation_mask(rule.get("operations"), name_map=PROC_OP_VALUES,
                                     all_bits=PROC_OP_ALL, field=f"rule[{index}].operations")
        raw_mask = rule.get("access_mask", 0)
        if raw_mask is None:
            raw_mask = 0
        if isinstance(raw_mask, bool) or not isinstance(raw_mask, int) \
                or raw_mask < 0 or raw_mask & ~ACCESS_MASK_ALL:
            raise ValueError(f"rule[{index}].access_mask must be 0 or a subset of 0x{ACCESS_MASK_ALL:X}")
        access_mask = raw_mask
        value = ""
    elif rule_type == RULE_REGISTRY:
        caller = dos_pattern_to_native(caller) if ("\\" in caller or ":" in caller or "/" in caller) else caller
        target = registry_pattern_to_native(target)
        operations = _operation_mask(rule.get("operations"), name_map=REG_OP_VALUES,
                                     all_bits=REG_OP_ALL, valid_bits=REG_OP_VALID_MASK,
                                     field=f"rule[{index}].operations")
        if rule.get("access_mask", 0) not in (0, None):
            raise ValueError(f"rule[{index}].access_mask must be 0 for registry rules")
        access_mask = 0
    elif rule_type == RULE_KERNEL_IMAGE:
        if action != ACTION_MONITOR:
            raise ValueError(f"rule[{index}].action must be monitor for kernel_image rules")
        caller = dos_pattern_to_native(caller) if ("\\" in caller or ":" in caller or "/" in caller) else caller
        target = dos_pattern_to_native(target)
        operations = _operation_mask(rule.get("operations"), name_map=IMAGE_OP_VALUES,
                                     all_bits=IMAGE_OP_ALL, field=f"rule[{index}].operations")
        if rule.get("access_mask", 0) not in (0, None):
            raise ValueError(f"rule[{index}].access_mask must be 0 for kernel_image rules")
        if value not in ("", "kernel", "user"):
            raise ValueError(f"rule[{index}].value must be '', 'kernel' or 'user' for kernel_image rules")
        access_mask = 0
    elif rule_type == RULE_THREAD_CREATE:
        if action != ACTION_MONITOR:
            raise ValueError(f"rule[{index}].action must be monitor for thread_create rules")
        caller = dos_pattern_to_native(caller) if ("\\" in caller or ":" in caller or "/" in caller) else caller
        target = dos_pattern_to_native(target)
        operations = _operation_mask(rule.get("operations"), name_map=THREAD_OP_VALUES,
                                     all_bits=THREAD_OP_ALL, field=f"rule[{index}].operations")
        if rule.get("access_mask", 0) not in (0, None):
            raise ValueError(f"rule[{index}].access_mask must be 0 for thread_create rules")
        if value != "":
            raise ValueError(f"rule[{index}].value must be empty for thread_create rules")
        access_mask = 0
    else:
        caller = dos_pattern_to_native(caller) if ("\\" in caller or ":" in caller or "/" in caller) else caller
        target = dos_pattern_to_native(target)
        operations = 0
        if rule.get("operations") not in (0, None):
            raise ValueError(f"rule[{index}].operations must be 0 for process_create rules")
        if rule.get("access_mask", 0) not in (0, None):
            raise ValueError(f"rule[{index}].access_mask must be 0 for process_create rules")
        access_mask = 0
    if len(caller) >= MAX_PATTERN_CHARS or len(target) >= MAX_PATTERN_CHARS:
        raise ValueError(f"rule[{index}] caller/target exceeds {MAX_PATTERN_CHARS - 1} characters")
    if len(value) >= MAX_VALUE_CHARS:
        raise ValueError(f"rule[{index}] value exceeds {MAX_VALUE_CHARS - 1} characters")
    return {
        "type": rule_type, "action": action, "operations": operations,
        "access_mask": access_mask, "caller": caller, "target": target,
        "value": value,
    }


def normalize_rules(rules: Iterable[dict[str, Any]] | None) -> list[dict[str, Any]]:
    rows = list(rules or ())
    if len(rows) > MAX_RULES:
        raise ValueError(f"rules supports at most {MAX_RULES} entries")
    return [normalize_rule(row, index) for index, row in enumerate(rows)]


def _write_wide_array(owner: Any, field_name: str, text: str, max_chars: int) -> None:
    """Write a NUL-terminated UTF-16 string into a c_wchar array field of owner."""
    descriptor = getattr(type(owner), field_name)
    address = ctypes.addressof(owner) + int(descriptor.offset)
    encoded = text.encode("utf-16-le")
    chars = len(encoded) // 2
    if chars >= max_chars:
        raise ValueError(f"字符串过长（最多 {max_chars - 1} 个 UTF-16 代码单元）")
    ctypes.memset(address, 0, max_chars * ctypes.sizeof(wintypes.WCHAR))
    if encoded:
        ctypes.memmove(address, encoded, len(encoded))


def _version_text(code: int) -> str:
    return f"{(code >> 16) & 0xFF}.{(code >> 8) & 0xFF}.{code & 0xFF}"


def _flag_names(mask: int, names: dict[int, str]) -> list[str]:
    return [name for bit, name in names.items() if mask & bit]


def readiness_error(version: dict[str, Any], status: dict[str, Any] | None = None) -> str:
    """Validate the fixed wire layout and all six registered callbacks, without I/O.

    GET_STATUS.Enabled is always 1 in this ABI, even if registration only
    partially succeeded or no tenant has installed any rules.
    """
    if not isinstance(version, dict):
        return "DreamAVApiGuard 版本信息无效"
    # These sizes are compiled into the ctypes rule/event arrays. A larger
    # buffer on one side is not automatically compatible with the other.
    expected = {"abi_version": ABI_VERSION, "driver_version_code": DRIVER_VERSION,
                "driver_version": DRIVER_VERSION_TEXT, "callback_mask": CB_ALL,
                "max_rules": MAX_RULES, "max_events": MAX_EVENTS, "event_batch": EVENT_BATCH,
                "max_owners": MAX_OWNERS, "events_per_owner": EVENTS_PER_OWNER}
    for field, value in expected.items():
        actual = version.get(field)
        if type(actual) is not type(value) or actual != value:
            return f"DreamAVApiGuard {field} 不匹配：{actual!r}，需要 {value!r}"
    if status is None:
        return ""
    if not isinstance(status, dict):
        return "DreamAVApiGuard 状态信息无效"
    for field in ("abi_version", "driver_version_code", "driver_version", "callback_mask"):
        actual = status.get(field)
        if type(actual) is not type(expected[field]) or actual != expected[field]:
            return f"DreamAVApiGuard 状态与版本中的 {field} 不一致：{actual!r}"
    if status.get("enabled") is not True or status.get("mode") not in ("monitor", "block"):
        return "DreamAVApiGuard 未启用或工作模式不受支持"
    count = status.get("rule_count")
    limit = MAX_OWNER_RULES if status.get("scope") == "tenant" else MAX_RULES
    if type(count) is not int or not 0 <= count <= limit:
        return "DreamAVApiGuard 规则数量无效"
    return ""


def _status_dict(value: _Status, *, device: str | None = None,
                 read_only: bool | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "available": True,
        "abi_version": int(value.abi_version),
        "driver_version": _version_text(int(value.driver_version)),
        "driver_version_code": int(value.driver_version),
        "enabled": bool(value.enabled),
        "mode": MODE_NAMES.get(int(value.mode), f"unknown:{int(value.mode)}"),
        "mode_code": int(value.mode),
        "rule_count": int(value.rule_count),
        "rule_generation": int(value.rule_generation),
        "process_rule_count": int(value.process_rule_count),
        "registry_rule_count": int(value.registry_rule_count),
        "process_create_rule_count": int(value.process_create_rule_count),
        "event_count": int(value.event_count),
        "event_capacity": int(value.event_capacity),
        "event_dropped": int(value.event_dropped),
        "process_access_checks": int(value.process_access_checks),
        "process_access_blocked": int(value.process_access_blocked),
        "registry_checks": int(value.registry_checks),
        "registry_blocked": int(value.registry_blocked),
        "process_create_checks": int(value.process_create_checks),
        "process_create_blocked": int(value.process_create_blocked),
        "callback_mask": int(value.callback_mask),
        "callback_names": _flag_names(int(value.callback_mask), CB_NAMES),
        "anchor_pid": int(value.anchor_pid),
        "last_error": int(value.last_error),
        "last_error_hex": f"0x{int(value.last_error):08X}",
        "block_owner_mask": int(value.block_owner_mask),
        "block_owner_mask_hex": f"0x{int(value.block_owner_mask):08X}",
        "block_owner_names": [
            OWNER_NAMES.get(owner, f"owner{owner}")
            for owner in OWNER_NAMES
            if int(value.block_owner_mask) & (1 << owner)
        ],
    }
    if device is not None:
        result["device"] = device
    if read_only is not None:
        result["read_only"] = read_only
    return result


def _rule_to_dict(rule: _Rule, index: int) -> dict[str, Any]:
    type_code = int(rule.type)
    action_code = int(rule.action)
    operations = int(rule.operations)
    if type_code == RULE_PROCESS_ACCESS:
        op_names = _flag_names(operations, PROC_OP_NAMES)
    elif type_code == RULE_REGISTRY:
        op_names = _flag_names(operations, REG_OP_NAMES)
    elif type_code == RULE_KERNEL_IMAGE:
        op_names = _flag_names(operations, IMAGE_OP_NAMES)
    elif type_code == RULE_THREAD_CREATE:
        op_names = _flag_names(operations, THREAD_OP_NAMES)
    else:
        op_names = []
    return {
        "index": index,
        "type": RULE_TYPE_NAMES.get(type_code, f"unknown:{type_code}"),
        "type_code": type_code,
        "action": ACTION_NAMES.get(action_code, f"unknown:{action_code}"),
        "action_code": action_code,
        "operations": operations,
        "operation_names": op_names,
        "access_mask": int(rule.access_mask),
        "access_mask_hex": f"0x{int(rule.access_mask):08X}",
        "flags": int(rule.flags),
        "owner_id": int(rule.owner_id),
        "owner": OWNER_NAMES.get(int(rule.owner_id), f"owner{int(rule.owner_id)}"),
        "caller": str(rule.caller),
        "target": str(rule.target),
        "value": str(rule.value),
    }


def _filetime_to_iso(timestamp: int) -> str:
    try:
        unix_seconds = timestamp / 10_000_000 - 11644473600
        dt = _dt.datetime.fromtimestamp(unix_seconds, tz=_dt.timezone.utc)
        return dt.isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return ""


def _filetime_to_unix_ms(timestamp: int) -> int:
    try:
        return int(timestamp // 10_000 - 11_644_473_600_000)
    except (OverflowError, ValueError):
        return 0


def _operation_names(type_code: int, operation: int) -> list[str]:
    if type_code == RULE_PROCESS_ACCESS:
        return _flag_names(operation, PROC_OP_NAMES)
    if type_code == RULE_REGISTRY:
        return _flag_names(operation, REG_OP_NAMES)
    if type_code == RULE_KERNEL_IMAGE:
        return _flag_names(operation, IMAGE_OP_NAMES)
    if type_code == RULE_THREAD_CREATE:
        return _flag_names(operation, THREAD_OP_NAMES)
    return []


def _event_to_dict(value: _Event) -> dict[str, Any]:
    type_code = int(value.type)
    action_code = int(value.action)
    flags = int(value.flags)
    operation = int(value.operation)
    caller_native = str(value.caller)
    target_native = str(value.target)
    extra_native = str(value.extra)
    if type_code == RULE_REGISTRY:
        caller_display = _native_to_dos_pattern(caller_native)
        target_display = _registry_to_display(target_native)
        extra_display = extra_native
    else:
        caller_display = _native_to_dos_pattern(caller_native)
        target_display = _native_to_dos_pattern(target_native)
        extra_display = extra_native
    result_status = int(value.result_status)
    owner_id = (flags & EVENT_OWNER_MASK) >> EVENT_OWNER_SHIFT
    return {
        "timestamp": int(value.timestamp),
        "unix_ms": _filetime_to_unix_ms(int(value.timestamp)),
        "time": _filetime_to_iso(int(value.timestamp)),
        "owner_id": owner_id,
        "owner": OWNER_NAMES.get(owner_id, f"owner{owner_id}"),
        "type": RULE_TYPE_NAMES.get(type_code, f"unknown:{type_code}"),
        "type_code": type_code,
        "action": ACTION_NAMES.get(action_code, f"unknown:{action_code}"),
        "action_code": action_code,
        "operation": operation,
        "operation_names": _operation_names(type_code, operation),
        "rule_index": int(value.rule_index),
        "caller_pid": int(value.caller_pid),
        "target_pid": int(value.target_pid),
        "original_access": int(value.original_access),
        "original_access_hex": f"0x{int(value.original_access):08X}",
        "applied_access": int(value.applied_access),
        "applied_access_hex": f"0x{int(value.applied_access):08X}",
        "result_status": result_status,
        "result_status_hex": f"0x{result_status:08X}",
        # Older drivers reported a shared denial to monitor-only owners too.
        "blocked": (result_status == STATUS_ACCESS_DENIED and action_code == ACTION_BLOCK
                    and not (flags & EVENT_FLAG_WOULD_BLOCK)),
        "flags": flags,
        "flag_names": _flag_names(flags, EVENT_FLAG_NAMES),
        "caller": caller_display,
        "target": target_display,
        "extra": extra_display,
        "caller_native": caller_native,
        "target_native": target_native,
    }


_UNSET = object()


class ApiGuardClient:
    """Synchronous, tenant-scoped client for ``\\\\.\\DreamAVApiGuard``.

    ``owner_id`` selects the isolated tenant: 0 = DreamAV 主程序系统租户，
    1 = 合作加载器租户。所有规则、模式、事件、锚点操作都自动携带租户 ID，
    不会读写、清空或消费其他租户的状态。
    """

    def __init__(self, device: str = DEFAULT_DEVICE,
                 owner_id: int = OWNER_SYSTEM) -> None:
        if isinstance(owner_id, bool) or owner_id not in OWNER_NAMES:
            raise ValueError(f"owner_id must be one of {sorted(OWNER_NAMES)}")
        self.device = device
        self.owner_id = int(owner_id)
        self.owner = OWNER_NAMES[self.owner_id]
        self._handle: int | None = None
        self.read_only = False

    def _owner_input(self) -> _OwnerInput:
        return _OwnerInput(owner_id=self.owner_id, flags=0)

    @property
    def connected(self) -> bool:
        return self._handle is not None

    def open(self, *, read_only: bool = False, fallback_read_only: bool = False) -> "ApiGuardClient":
        if self._handle is not None:
            if not read_only and self.read_only:
                raise ApiGuardError("当前 DreamAVApiGuard 句柄为只读；请重新以管理员权限打开")
            return self
        desired = GENERIC_READ | (0 if read_only else GENERIC_WRITE)
        handle = _kernel32.CreateFileW(self.device, desired, 0x1 | 0x2, None,
                                       OPEN_EXISTING, 0, None)
        opened_read_only = read_only
        if (handle == INVALID_HANDLE_VALUE or not handle) and not read_only and fallback_read_only:
            err = ctypes.get_last_error()
            if err == ERROR_ACCESS_DENIED:
                handle = _kernel32.CreateFileW(self.device, GENERIC_READ, 0x1 | 0x2,
                                               None, OPEN_EXISTING, 0, None)
                opened_read_only = True
        if handle == INVALID_HANDLE_VALUE or not handle:
            err = ctypes.get_last_error()
            raise ApiGuardError(f"打开 {self.device} 失败: {ctypes.FormatError(err)}", err)
        self._handle = handle
        self.read_only = opened_read_only
        return self

    def close(self) -> None:
        if self._handle is not None:
            _kernel32.CloseHandle(self._handle)
            self._handle = None
        self.read_only = False

    def __enter__(self) -> "ApiGuardClient":
        return self.open()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _require_writable(self, action: str) -> None:
        if self._handle is None:
            raise ApiGuardError("DreamAVApiGuard 控制设备未连接")
        if self.read_only:
            raise ApiGuardError(f"{action} 需要管理员写权限；当前句柄为只读")

    def _ioctl(self, code: int, input_obj: Any | None = None,
               output_size: int = 0, *, writable: bool = False,
               input_size: int | None = None) -> bytes:
        if self._handle is None:
            raise ApiGuardError("DreamAVApiGuard 控制设备未连接")
        if writable:
            self._require_writable(f"DeviceIoControl 0x{code:08X}")
        in_ptr = ctypes.byref(input_obj) if input_obj is not None else None
        in_size = ctypes.sizeof(input_obj) if input_obj is not None else 0
        if input_size is not None:
            if input_obj is None:
                raise ValueError("input_size requires input_obj")
            in_size = int(input_size)
            if not 0 < in_size <= ctypes.sizeof(input_obj):
                raise ValueError("input_size is outside the input structure")
        out_buffer = ctypes.create_string_buffer(max(1, output_size))
        returned = wintypes.DWORD(0)
        ok = _kernel32.DeviceIoControl(self._handle, code, in_ptr, in_size,
                                       out_buffer, output_size,
                                       ctypes.byref(returned), None)
        if not ok:
            err = ctypes.get_last_error()
            raise ApiGuardError(
                f"DeviceIoControl 0x{code:08X} 失败: {ctypes.FormatError(err)}", err)
        return bytes(out_buffer.raw[:returned.value])

    @staticmethod
    def _decode(raw: bytes, cls: Any, label: str) -> Any:
        size = ctypes.sizeof(cls)
        if len(raw) < size:
            raise ApiGuardError(f"DreamAVApiGuard {label} 返回长度无效: {len(raw)} < {size}")
        return cls.from_buffer_copy(raw)

    def _status_from(self, raw: bytes, label: str, *,
                     owner_id: int | None = _UNSET) -> dict[str, Any]:
        result = _status_dict(self._decode(raw, _Status, label), read_only=self.read_only)
        scope = self.owner_id if owner_id is _UNSET else owner_id
        if isinstance(scope, int) and scope in OWNER_NAMES:
            result["owner_id"] = scope
            result["owner"] = OWNER_NAMES[scope]
            result["scope"] = "tenant"
        else:
            result["owner_id"] = None
            result["owner"] = "global"
            result["scope"] = "global"
        return result

    def version(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_GET_VERSION, output_size=ctypes.sizeof(_Version))
        value = self._decode(raw, _Version, "version")
        return {
            "abi_version": int(value.abi_version),
            "driver_version": _version_text(int(value.driver_version)),
            "driver_version_code": int(value.driver_version),
            "max_rules": int(value.max_rules),
            "max_events": int(value.max_events),
            "event_batch": int(value.event_batch),
            "max_owners": int(value.max_owners),
            "events_per_owner": int(value.events_per_owner),
            "callback_mask": int(value.callback_mask),
            "callback_names": _flag_names(int(value.callback_mask), CB_NAMES),
        }

    def status(self, owner_id: int | None = _UNSET) -> dict[str, Any]:
        """Read tenant-scoped status by default; ``None`` reads global aggregate."""
        scope: int | None
        if owner_id is _UNSET:
            scope = self.owner_id
        elif owner_id is None:
            scope = None
        elif not isinstance(owner_id, bool) and owner_id in OWNER_NAMES:
            scope = int(owner_id)
        else:
            raise ValueError(f"owner_id must be one of {sorted(OWNER_NAMES)} or None")
        if scope is None:
            raw = self._ioctl(IOCTL_GET_STATUS, output_size=ctypes.sizeof(_Status))
        else:
            raw = self._ioctl(IOCTL_GET_STATUS, _OwnerInput(owner_id=scope, flags=0),
                              ctypes.sizeof(_Status))
        return self._status_from(raw, "status", owner_id=scope)

    def set_mode(self, mode: Any = "monitor") -> dict[str, Any]:
        if isinstance(mode, bool):
            raise ValueError("mode must be monitor or block")
        if isinstance(mode, int) and mode in MODE_NAMES:
            mode_value = mode
        elif isinstance(mode, str) and mode.strip().lower() in MODE_VALUES:
            mode_value = MODE_VALUES[mode.strip().lower()]
        else:
            raise ValueError("mode must be monitor or block")
        data = _ModeInput(mode=mode_value, flags=self.owner_id)
        raw = self._ioctl(IOCTL_SET_MODE, data, ctypes.sizeof(_Status), writable=True)
        return self._status_from(raw, "set_mode", owner_id=self.owner_id)

    def set_rules(self, rules: Iterable[dict[str, Any]] | None) -> dict[str, Any]:
        normalized = normalize_rules(rules)
        data = _SetRulesInput()
        data.count = len(normalized)
        data.flags = self.owner_id
        for index, rule in enumerate(normalized):
            target = data.rules[index]
            target.type = rule["type"]
            target.action = rule["action"]
            target.operations = rule["operations"]
            target.access_mask = rule["access_mask"]
            target.flags = 0
            target.owner_id = self.owner_id
            _write_wide_array(target, "caller", rule["caller"], MAX_PATTERN_CHARS)
            _write_wide_array(target, "target", rule["target"], MAX_PATTERN_CHARS)
            _write_wide_array(target, "value", rule["value"], MAX_VALUE_CHARS)
        # 1.8.0: send only the populated prefix (header + N rules) instead of
        # the full 512-rule 675848-byte structure; the driver validates the
        # same prefix length and ignores bytes beyond Input->Count.
        header_size = ctypes.sizeof(_SetRulesInput) - ctypes.sizeof(_Rule) * MAX_RULES
        in_size = header_size + len(normalized) * ctypes.sizeof(_Rule)
        raw = self._ioctl(IOCTL_SET_RULES, data, ctypes.sizeof(_Status),
                          writable=True, input_size=in_size)
        return self._status_from(raw, "set_rules", owner_id=self.owner_id)

    def get_rules(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_GET_RULES, self._owner_input(),
                          ctypes.sizeof(_GetRulesOutput))
        value = self._decode(raw, _GetRulesOutput, "rules")
        count = min(int(value.count), MAX_RULES)
        return {
            "count": count,
            "generation": int(value.generation),
            "owner_id": self.owner_id,
            "owner": self.owner,
            "rules": [_rule_to_dict(value.rules[index], index) for index in range(count)],
        }

    def clear_rules(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_CLEAR_RULES, self._owner_input(),
                          ctypes.sizeof(_Status), writable=True)
        return self._status_from(raw, "clear_rules", owner_id=self.owner_id)

    def get_events(self, limit: int = EVENT_BATCH) -> dict[str, Any]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_EVENTS:
            raise ValueError(f"limit must be an integer in 1..{MAX_EVENTS}")
        data = _EventsInput(limit=limit, flags=self.owner_id)
        raw = self._ioctl(IOCTL_GET_EVENTS, data, ctypes.sizeof(_EventsOutput), writable=True)
        value = self._decode(raw, _EventsOutput, "events")
        count = min(int(value.count), EVENT_BATCH)
        return {
            "count": count,
            "dropped": int(value.dropped),
            "owner_id": self.owner_id,
            "owner": self.owner,
            "events": [_event_to_dict(value.events[index]) for index in range(count)],
        }

    def clear_events(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_CLEAR_EVENTS, self._owner_input(),
                          ctypes.sizeof(_Status), writable=True)
        if len(raw) >= ctypes.sizeof(_Status):
            return self._status_from(raw, "clear_events", owner_id=self.owner_id)
        return {"cleared": True, "owner_id": self.owner_id, "owner": self.owner,
                "read_only": self.read_only}

    def set_anchor(self, process_id: int) -> dict[str, Any]:
        if isinstance(process_id, bool) or not isinstance(process_id, int) \
                or not 0 <= process_id <= 0xFFFFFFFF:
            raise ValueError("process_id must be an integer in 0..4294967295 (0 clears)")
        data = _AnchorInput(process_id=process_id, flags=self.owner_id)
        raw = self._ioctl(IOCTL_SET_ANCHOR, data, ctypes.sizeof(_Status), writable=True)
        return self._status_from(raw, "set_anchor", owner_id=self.owner_id)


def probe(device: str = DEFAULT_DEVICE, owner_id: int | None = None) -> dict[str, Any]:
    """Return availability/status without raising when the driver is absent.

    With ``owner_id=None`` (default) the global aggregate is returned; pass 0 or 1
    to inspect a single tenant without modifying anything.
    """
    client = ApiGuardClient(device, owner_id=OWNER_SYSTEM)
    opened = False
    try:
        client.open(fallback_read_only=True)
        opened = True
        status = client.status(owner_id=owner_id)
        version = client.version()
        error = readiness_error(version, status)
        return {**status, "available": True, "device": device, "version": version,
                "ready": not error, "active": not error and status["rule_count"] > 0,
                "degraded": bool(error or status.get("last_error")), "error": error,
                "read_only": client.read_only}
    except Exception as exc:  # noqa: BLE001 - probe must never break the caller
        return {"available": opened, "device": device, "ready": False,
                "active": False, "degraded": opened,
                "error": f"{type(exc).__name__}: {exc}"}
    finally:
        client.close()


def driver_status() -> dict[str, Any]:
    return probe()

"""User-mode client for the optional DreamAV R0 control device.

The wire layout is fixed-size and mirrors driver/DreamAVKernel/Protocol.h.
Every IOCTL is METHOD_BUFFERED; the driver validates lengths, path characters
and policy limits. Opening the device requires Administrator/SYSTEM because the
driver applies an explicit DACL.
"""
from __future__ import annotations

import ctypes
import os
import threading
import time
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Any

DEFAULT_DEVICE = r"\\.\DreamAVKernel"

PROTOCOL_VERSION = 1
DRIVER_VERSION = 0x00001401  # 0.20.1
DRIVER_VERSION_TEXT = f"{DRIVER_VERSION >> 16}.{DRIVER_VERSION >> 8 & 255}.{DRIVER_VERSION & 255}"
MAX_PATH_CHARS = 1024
MAX_VALUE_CHARS = 256
MAX_PROCESS_CHARS = 1024
MAX_KEYS = 128
MAX_PROCESS_RULES = 64
MAX_ALLOW_PROCESSES = 16
MAX_PROTECTED_PROCESSES = 64
MAX_EVENTS = 256
MAX_IMAGE_EVENTS = 64
MAX_THREAD_EVENTS = 64
MAX_PROCESS_EVENTS = 128
PROCESS_FLAG_EXIT = 0x00000001
PROCESS_FLAG_COMMAND_TRUNCATED = 0x00000002
PROCESS_FLAG_PATH_TRUNCATED = 0x00000004
MAX_HANDLE_EVENTS = 64
MAX_BOOT_EVENTS = 128
MAX_BOOT_GUARD_ALLOW_PIDS = 8
MAX_BOOT_DISKS = 16
BOOT_GUARD_MIN_PROTECTED_BYTES = 512
BOOT_GUARD_MAX_PROTECTED_BYTES = 16 * 1024 * 1024
BOOT_GUARD_DEFAULT_PROTECTED_BYTES = 1024 * 1024
BOOT_MODE_OFF = 0
BOOT_MODE_MONITOR = 1
BOOT_MODE_BLOCK = 2
BOOT_GUARD_HOLD = "BootGuard 磁盘过滤已暂停，避免影响正常磁盘 I/O；仅支持查询和关闭。"
BOOT_MODES = {"off": BOOT_MODE_OFF, "monitor": BOOT_MODE_MONITOR, "block": BOOT_MODE_BLOCK}
BOOT_OPERATIONS = {1: "raw_write", 2: "partition_table", 3: "scsi_passthrough"}
MAX_DRIVER_RULES = 64
DRIVER_NAME_CHARS = 64
# 0.13.14 起驱动哈希表为无固定上限的分页池链表（0x81D begin / 0x81E add /
# 0x81F commit）。旧 0x81C 仍保留 1024 条上限以兼容 METHOD_BUFFERED 64 KiB 限制。
DRIVER_HASH_LEGACY_MAX = 1024
DRIVER_HASH_BATCH = 1016
DRIVER_HASH_BEGIN_INPUT_SIZE = 8
DRIVER_HASH_BATCH_INPUT_SIZE = 8 + DRIVER_HASH_BATCH * 32
IMAGE_PATH_TRUNCATED = 1
MAX_MEMORY_FINDINGS = 16
MEMORY_MAX_REGIONS = 8192
MEMORY_MAX_READ = 65536
MEMORY_SCAN_DEEP = 0x00000001
MEMORY_SCAN_INCLUDE_MAPPED = 0x00000002
MEMORY_FLAG_TRUNCATED = 0x00000001
MEMORY_FLAG_DENIED = 0x00000002
MEMORY_FLAG_PARTIAL = 0x00000004
MEMORY_SIG_MZ = 0x00000001
MEMORY_SIG_PE = 0x00000002
MEMORY_SIG_SHELLCODE = 0x00000004
MEMORY_SIG_SLED = 0x00000008
MEMORY_SIG_HIGH_DIVERSITY = 0x00000010
MEMORY_SIG_PEB_WALK = 0x00000020
MEMORY_SIG_EMBEDDED_PE = 0x00000040
MEMORY_FINDING_FLAG_DEEP_CHUNK = 0x00000001
MEMORY_FINDING_FLAG_EMBEDDED_PE = 0x00000002
MEMORY_GUARD_DISABLED = 0
MEMORY_GUARD_MONITOR = 1
MEMORY_GUARD_BLOCK = 2
MEMORY_GUARD_MODES = {
    "disabled": MEMORY_GUARD_DISABLED,
    "off": MEMORY_GUARD_DISABLED,
    "monitor": MEMORY_GUARD_MONITOR,
    "block": MEMORY_GUARD_BLOCK,
}
MEMORY_GUARD_MODE_NAMES = {
    MEMORY_GUARD_DISABLED: "disabled",
    MEMORY_GUARD_MONITOR: "monitor",
    MEMORY_GUARD_BLOCK: "block",
}
SHRED_MAX_PASSES = 7
SHRED_MAX_FILE_BYTES = 16 * 1024 * 1024 * 1024
SHRED_FLAG_OVERWRITTEN = 0x00000001
SHRED_FLAG_TRUNCATED = 0x00000002
SHRED_FLAG_DELETED = 0x00000004
SHRED_FLAG_DELETE_PENDING = 0x00000008
SHRED_FLAG_FALLBACK_DISPOSITION = 0x00000010
SHRED_NTSTATUS_HINTS = {
    0xC0000022: "拒绝访问",
    0xC0000034: "文件不存在",
    0xC0000043: "共享冲突",
    0xC00000BA: "目标是目录",
    0xC00000BB: "驱动不支持该操作",
    0xC000007F: "磁盘空间不足或写入失败",
    0xC0000280: "拒绝重解析点或符号链接",
    0xC0000904: "文件超过 R0 粉碎上限（16 GiB）",
}

MODE_MONITOR = 0
MODE_BLOCK = 1
PROTECTION_DISABLED = 0
PROTECTION_ENABLED = 1
PROTECT_SUBTREE = 1
EVENT_REGISTRY = 1
EVENT_PROCESS = 2
EVENT_THREAD = 3
EVENT_PROCESS_EXIT = 4
ACTION_OBSERVED = 1
ACTION_BLOCKED = 2
HANDLE_TARGET_PROCESS = 1
HANDLE_TARGET_THREAD = 2
HANDLE_OP_CREATE = 1
HANDLE_OP_DUPLICATE = 2
HANDLE_FLAG_SELF_PROTECTED = 0x00000001
HANDLE_FLAG_PROTECTED_LIST = 0x00000002
HANDLE_FLAG_REMOTE_THREAD_GUARD = 0x00000004
HANDLE_FLAG_THREAD_HANDLE_GUARD = 0x00000008
HANDLE_FLAG_MEMORY_GUARD = 0x00000010
HANDLE_FLAG_MEMORY_GUARD_BLOCKED = 0x00000020
THREAD_FLAG_REMOTE_CREATE = 0x00000001
THREAD_FLAG_SYSTEM_CREATOR = 0x00000002
THREAD_GUARD_DISABLED = 0
THREAD_GUARD_BLOCK_REMOTE = 1

FILE_DEVICE_UNKNOWN = 0x22
METHOD_BUFFERED = 0
FILE_READ_DATA = 1
FILE_WRITE_DATA = 2
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_NO_MORE_ITEMS = 259
ERROR_INSUFFICIENT_BUFFER = 122
TOKEN_QUERY = 0x0008


def _ctl_code(function: int, access: int = FILE_READ_DATA | FILE_WRITE_DATA) -> int:
    return (FILE_DEVICE_UNKNOWN << 16) | (access << 14) | (function << 2) | METHOD_BUFFERED


IOCTL_GET_VERSION = _ctl_code(0x800, FILE_READ_DATA)
IOCTL_GET_STATUS = _ctl_code(0x801, FILE_READ_DATA)
IOCTL_ADD_KEY = _ctl_code(0x802)
IOCTL_CLEAR_KEYS = _ctl_code(0x803, FILE_WRITE_DATA)
IOCTL_ADD_PROCESS = _ctl_code(0x804)
IOCTL_CLEAR_PROCESSES = _ctl_code(0x805, FILE_WRITE_DATA)
IOCTL_SET_MODE = _ctl_code(0x806, FILE_WRITE_DATA)
IOCTL_GET_EVENT = _ctl_code(0x807)
IOCTL_CLEAR_EVENTS = _ctl_code(0x808, FILE_WRITE_DATA)
IOCTL_ADD_ALLOW_PROCESS = _ctl_code(0x809)
IOCTL_CLEAR_ALLOW_PROCESSES = _ctl_code(0x80A, FILE_WRITE_DATA)
IOCTL_GET_PROTECTION_STATUS = _ctl_code(0x80B, FILE_READ_DATA)
IOCTL_ADD_PROTECTED_PROCESS = _ctl_code(0x80C)
IOCTL_CLEAR_PROTECTED_PROCESSES = _ctl_code(0x80D, FILE_WRITE_DATA)
IOCTL_SET_PROTECTION_MODE = _ctl_code(0x80E, FILE_WRITE_DATA)
IOCTL_GET_IMAGE_AUDIT_STATUS = _ctl_code(0x80F, FILE_READ_DATA)
IOCTL_GET_IMAGE_EVENT = _ctl_code(0x810)
IOCTL_GET_THREAD_AUDIT_STATUS = _ctl_code(0x811, FILE_READ_DATA)
IOCTL_GET_THREAD_EVENT = _ctl_code(0x812)
IOCTL_GET_MEMORY_STATUS = _ctl_code(0x813, FILE_READ_DATA)
IOCTL_SCAN_MEMORY = _ctl_code(0x814)
IOCTL_TERMINATE_PROCESS = _ctl_code(0x815, FILE_WRITE_DATA)
IOCTL_TERMINATE_THREAD = _ctl_code(0x816, FILE_WRITE_DATA)
IOCTL_GET_SELF_PROTECTION = _ctl_code(0x817, FILE_READ_DATA)
IOCTL_SET_SELF_PROTECTION = _ctl_code(0x818, FILE_WRITE_DATA)
IOCTL_SET_DRIVER_POLICY = _ctl_code(0x81A, FILE_WRITE_DATA)
IOCTL_GET_DRIVER_POLICY = _ctl_code(0x81B, FILE_READ_DATA)
IOCTL_SET_DRIVER_HASHES = _ctl_code(0x81C, FILE_WRITE_DATA)
IOCTL_BEGIN_DRIVER_HASHES = _ctl_code(0x81D, FILE_WRITE_DATA)
IOCTL_ADD_DRIVER_HASHES = _ctl_code(0x81E, FILE_WRITE_DATA)
IOCTL_COMMIT_DRIVER_HASHES = _ctl_code(0x81F, FILE_WRITE_DATA)
IOCTL_GET_KERNEL_SELF_PROTECTION = _ctl_code(0x820, FILE_READ_DATA)
IOCTL_SET_KERNEL_SELF_PROTECTION = _ctl_code(0x821, FILE_WRITE_DATA)
IOCTL_REMOVE_PROTECTED_PROCESS = _ctl_code(0x822, FILE_WRITE_DATA)
IOCTL_SET_PROCESS_PPL = _ctl_code(0x823)
IOCTL_GET_PROCESS_PPL = _ctl_code(0x824, FILE_READ_DATA)
IOCTL_GET_HANDLE_AUDIT_STATUS = _ctl_code(0x825, FILE_READ_DATA)
IOCTL_GET_HANDLE_EVENT = _ctl_code(0x826)
IOCTL_CLEAR_HANDLE_EVENTS = _ctl_code(0x827, FILE_WRITE_DATA)
IOCTL_SET_THREAD_GUARD = _ctl_code(0x828, FILE_WRITE_DATA)
IOCTL_GET_THREAD_GUARD = _ctl_code(0x829, FILE_READ_DATA)
IOCTL_GET_THREAD_EVENT_V2 = _ctl_code(0x82A)
IOCTL_SET_BOOT_GUARD = _ctl_code(0x82B)
IOCTL_GET_BOOT_GUARD = _ctl_code(0x82C, FILE_READ_DATA)
IOCTL_CLEAR_BOOT_GUARD = _ctl_code(0x82D, FILE_WRITE_DATA)
IOCTL_GET_BOOT_EVENT = _ctl_code(0x82E)
IOCTL_CLEAR_BOOT_EVENTS = _ctl_code(0x82F, FILE_WRITE_DATA)
IOCTL_GET_PROCESS_AUDIT_STATUS = _ctl_code(0x830, FILE_READ_DATA)
IOCTL_GET_PROCESS_EVENT = _ctl_code(0x831)
IOCTL_CLEAR_PROCESS_EVENTS = _ctl_code(0x832, FILE_WRITE_DATA)
IOCTL_SET_MEMORY_GUARD = _ctl_code(0x833, FILE_WRITE_DATA)
IOCTL_GET_MEMORY_GUARD = _ctl_code(0x834, FILE_READ_DATA)
IOCTL_SHRED_FILE = _ctl_code(0x835, FILE_WRITE_DATA)
SELF_PROTECTION_FLAG_CONFIRMED = 0x00000001
KERNEL_SELF_PROTECTION_FLAG_CONFIRMED = 0x00000001
PROCESS_PPL_FLAG_CONFIRMED = 0x00000001
PROCESS_PPL_LEVEL_ANTIMALWARE = 1
PROCESS_PPL_LEVELS = {"antimalware": PROCESS_PPL_LEVEL_ANTIMALWARE}
PROCESS_PPL_PROTECTION_ANTIMALWARE = 0x31
PROCESS_PPL_SIGNATURE_ANTIMALWARE = 7
PROCESS_PPL_SECTION_ANTIMALWARE = 7
MAX_PPL_PROCESSES = 16
PROCESS_PPL_REASON_NAMES = {
    0: "none", 1: "unsupported", 2: "invalid", 3: "forbidden",
    4: "already_protected", 5: "quota", 6: "busy",
}

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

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
_kernel32.GetCurrentProcess.restype = wintypes.HANDLE
_kernel32.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
_kernel32.QueryDosDeviceW.restype = wintypes.DWORD
_kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
_kernel32.LocalFree.restype = wintypes.HLOCAL

_advapi32.OpenProcessToken.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
]
_advapi32.OpenProcessToken.restype = wintypes.BOOL
_advapi32.GetTokenInformation.argtypes = [
    wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
_advapi32.GetTokenInformation.restype = wintypes.BOOL
_advapi32.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
_advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL


class _Version(ctypes.Structure):
    _fields_ = [
        ("protocol_version", wintypes.ULONG),
        ("driver_version", wintypes.ULONG),
        ("max_keys", wintypes.ULONG),
        ("max_process_rules", wintypes.ULONG),
        ("max_events", wintypes.ULONG),
    ]


class _Status(ctypes.Structure):
    _fields_ = [
        ("protocol_version", wintypes.ULONG),
        ("driver_version", wintypes.ULONG),
        ("mode", wintypes.ULONG),
        ("protected_keys", wintypes.ULONG),
        ("process_rules", wintypes.ULONG),
        ("queued_events", wintypes.ULONG),
        ("dropped_events", wintypes.ULONG),
        ("registry_blocked", wintypes.ULONG),
        ("process_blocked", wintypes.ULONG),
        ("allowed_processes", wintypes.ULONG),
    ]


class _ProtectionStatus(ctypes.Structure):
    _fields_ = [
        ("object_callbacks_registered", wintypes.ULONG),
        ("protection_mode", wintypes.ULONG),
        ("protected_processes", wintypes.ULONG),
        ("max_protected_processes", wintypes.ULONG),
        ("handle_access_reduced", wintypes.ULONG),
        ("callback_status", wintypes.ULONG),
    ]


class _ProcessIdInput(ctypes.Structure):
    _fields_ = [("process_id", wintypes.ULONG)]


class _DriverPolicyInput(ctypes.Structure):
    _fields_ = [
        ("enabled", wintypes.ULONG),
        ("block_count", wintypes.ULONG),
        ("allow_count", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
        ("block_names", (wintypes.WCHAR * DRIVER_NAME_CHARS) * MAX_DRIVER_RULES),
        ("allow_names", (wintypes.WCHAR * DRIVER_NAME_CHARS) * MAX_DRIVER_RULES),
    ]


class _DriverHashInput(ctypes.Structure):
    _fields_ = [
        ("count", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
        ("hashes", (ctypes.c_ubyte * 32) * DRIVER_HASH_LEGACY_MAX),
    ]


class _DriverHashBeginInput(ctypes.Structure):
    _fields_ = [
        ("total", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
    ]


class _DriverHashBatchInput(ctypes.Structure):
    _fields_ = [
        ("count", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
        ("hashes", (ctypes.c_ubyte * 32) * DRIVER_HASH_BATCH),
    ]


class _DriverPolicyStatus(ctypes.Structure):
    _fields_ = [
        ("enabled", wintypes.ULONG),
        ("block_count", wintypes.ULONG),
        ("allow_count", wintypes.ULONG),
        ("blocked_loads", wintypes.ULONG),
        ("max_rules", wintypes.ULONG),
        ("hash_count", wintypes.ULONG),
        ("hash_blocked", wintypes.ULONG),
        ("max_hashes", wintypes.ULONG),
    ]


class _ImageAuditStatus(ctypes.Structure):
    _fields_ = [
        ("callback_registered", wintypes.ULONG),
        ("callback_status", wintypes.ULONG),
        ("queued_events", wintypes.ULONG),
        ("dropped_events", wintypes.ULONG),
        ("max_events", wintypes.ULONG),
    ]


class _ImageEvent(ctypes.Structure):
    _fields_ = [
        ("time", ctypes.c_longlong),
        ("path_chars", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("image_path", ctypes.c_ubyte * (MAX_PATH_CHARS * 2)),
    ]


class _ProcessAuditStatus(ctypes.Structure):
    _fields_ = [
        ("callback_registered", wintypes.ULONG),
        ("callback_status", wintypes.ULONG),
        ("queued_events", wintypes.ULONG),
        ("dropped_events", wintypes.ULONG),
        ("max_events", wintypes.ULONG),
        ("total_observed", wintypes.ULONG),
        ("total_blocked", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
    ]


class _ProcessEvent(ctypes.Structure):
    _fields_ = [
        ("time", ctypes.c_longlong),
        ("size", wintypes.ULONG),
        ("action", wintypes.ULONG),
        ("process_id", wintypes.ULONG),
        ("parent_process_id", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("image_chars", wintypes.ULONG),
        ("command_chars", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
        ("process_path", ctypes.c_ubyte * (MAX_PROCESS_CHARS * 2)),
        ("command_line", ctypes.c_ubyte * (MAX_PROCESS_CHARS * 2)),
    ]


class _ThreadAuditStatus(ctypes.Structure):
    _fields_ = [
        ("callback_registered", wintypes.ULONG),
        ("callback_status", wintypes.ULONG),
        ("queued_events", wintypes.ULONG),
        ("dropped_events", wintypes.ULONG),
        ("max_events", wintypes.ULONG),
    ]


class _ThreadEvent(ctypes.Structure):
    _fields_ = [
        ("time", ctypes.c_longlong),
        ("process_id", wintypes.ULONG),
        ("thread_id", wintypes.ULONG),
        ("created", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
    ]


class _ThreadEventV2(ctypes.Structure):
    _fields_ = [
        ("time", ctypes.c_longlong),
        ("process_id", wintypes.ULONG),
        ("thread_id", wintypes.ULONG),
        ("creator_process_id", wintypes.ULONG),
        ("creator_thread_id", wintypes.ULONG),
        ("created", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("reserved", wintypes.ULONG * 2),
    ]


class _HandleAuditStatus(ctypes.Structure):
    _fields_ = [
        ("callback_registered", wintypes.ULONG),
        ("callback_status", wintypes.ULONG),
        ("queued_events", wintypes.ULONG),
        ("dropped_events", wintypes.ULONG),
        ("max_events", wintypes.ULONG),
        ("total_reduced", wintypes.ULONG),
        ("reserved", wintypes.ULONG * 2),
    ]


class _HandleEvent(ctypes.Structure):
    _fields_ = [
        ("time", ctypes.c_longlong),
        ("caller_process_id", wintypes.ULONG),
        ("target_process_id", wintypes.ULONG),
        ("target_type", wintypes.ULONG),
        ("operation", wintypes.ULONG),
        ("original_access", wintypes.ULONG),
        ("result_access", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
    ]


class _ThreadGuardInput(ctypes.Structure):
    _fields_ = [
        ("enabled", wintypes.ULONG),
        ("flags", wintypes.ULONG),
    ]


class _ThreadGuardStatus(ctypes.Structure):
    _fields_ = [
        ("enabled", wintypes.ULONG),
        ("remote_threads_observed", wintypes.ULONG),
        ("cross_process_handle_reduced", wintypes.ULONG),
        ("callback_status", wintypes.ULONG),
        ("reserved", wintypes.ULONG * 4),
    ]


class _MemoryStatus(ctypes.Structure):
    _fields_ = [
        ("available", wintypes.ULONG),
        ("scanner_version", wintypes.ULONG),
        ("max_regions", wintypes.ULONG),
        ("max_read_bytes", wintypes.ULONG),
        ("scanned_processes", wintypes.ULONG),
        ("total_findings", wintypes.ULONG),
        ("denied_processes", wintypes.ULONG),
        ("last_scan_status", wintypes.ULONG),
        ("last_scan_process_id", wintypes.ULONG),
        ("last_scan_regions", wintypes.ULONG),
        ("last_scan_findings", wintypes.ULONG),
        ("last_scan_elapsed_ms", wintypes.ULONG),
    ]


class _MemoryGuardInput(ctypes.Structure):
    _fields_ = [
        ("mode", wintypes.ULONG),
        ("flags", wintypes.ULONG),
    ]


class _MemoryGuardStatus(ctypes.Structure):
    _fields_ = [
        ("mode", wintypes.ULONG),
        ("active", wintypes.ULONG),
        ("observed", wintypes.ULONG),
        ("reduced", wintypes.ULONG),
        ("enable_pid", wintypes.ULONG),
        ("reserved", wintypes.ULONG * 3),
    ]


class _ShredInput(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("passes", wintypes.ULONG),
        ("path_chars", wintypes.ULONG),
        ("max_bytes", ctypes.c_uint64),
        ("reserved", wintypes.ULONG),
        ("reserved2", wintypes.ULONG),
        ("path", wintypes.WCHAR * MAX_PATH_CHARS),
    ]


class _ShredOutput(ctypes.Structure):
    _fields_ = [
        ("ntstatus", wintypes.ULONG),
        ("passes_completed", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
        ("file_size", ctypes.c_uint64),
        ("bytes_written", ctypes.c_uint64),
    ]


class _MemoryScanInput(ctypes.Structure):
    _fields_ = [
        ("process_id", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("max_regions", wintypes.ULONG),
        ("max_findings", wintypes.ULONG),
    ]


class _MemoryFinding(ctypes.Structure):
    _fields_ = [
        ("base_address", ctypes.c_uint64),
        ("region_size", ctypes.c_uint64),
        ("protect", wintypes.ULONG),
        ("mem_type", wintypes.ULONG),
        ("signature", wintypes.ULONG),
        ("confidence", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
    ]


class _MemoryScanOutput(ctypes.Structure):
    _fields_ = [
        ("process_id", wintypes.ULONG),
        ("scanned_regions", wintypes.ULONG),
        ("suspicious_regions", wintypes.ULONG),
        ("count", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("ntstatus", wintypes.ULONG),
        ("private_executable_regions", wintypes.ULONG),
        ("read_failures", wintypes.ULONG),
        ("create_time", ctypes.c_uint64),
        ("last_base_address", ctypes.c_uint64),
        ("last_region_size", ctypes.c_uint64),
        ("commit_regions", wintypes.ULONG),
        ("private_regions", wintypes.ULONG),
        ("executable_regions", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
        ("findings", _MemoryFinding * MAX_MEMORY_FINDINGS),
    ]


class _MemoryTerminateInput(ctypes.Structure):
    _fields_ = [
        ("process_id", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("create_time", ctypes.c_uint64),
    ]


class _MemoryTerminateOutput(ctypes.Structure):
    _fields_ = [
        ("process_id", wintypes.ULONG),
        ("ntstatus", wintypes.ULONG),
        ("terminated", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
    ]


class _ThreadTerminateInput(ctypes.Structure):
    _fields_ = [
        ("process_id", wintypes.ULONG),
        ("thread_id", wintypes.ULONG),
        ("process_create_time", ctypes.c_uint64),
        ("thread_create_time", ctypes.c_uint64),
        ("flags", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
    ]


class _ThreadTerminateOutput(ctypes.Structure):
    _fields_ = [
        ("process_id", wintypes.ULONG),
        ("thread_id", wintypes.ULONG),
        ("ntstatus", wintypes.ULONG),
        ("terminated", wintypes.ULONG),
    ]


class _SelfProtectionInput(ctypes.Structure):
    _fields_ = [
        ("enable", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
        ("reserved2", wintypes.ULONG),
    ]


class _SelfProtectionOutput(ctypes.Structure):
    _fields_ = [
        ("process_id", wintypes.ULONG),
        ("protection", wintypes.ULONG),
        ("signature_level", wintypes.ULONG),
        ("section_signature_level", wintypes.ULONG),
        ("applied", wintypes.ULONG),
        ("ntstatus", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
        ("reserved2", wintypes.ULONG),
    ]


class _KernelSelfProtectionInput(ctypes.Structure):
    _fields_ = [
        ("enable", wintypes.ULONG),
        ("flags", wintypes.ULONG),
    ]


class _KernelSelfProtectionOutput(ctypes.Structure):
    _fields_ = [
        ("active", wintypes.ULONG),
        ("process_id", wintypes.ULONG),
        ("self_protected", wintypes.ULONG),
        ("protection_mode", wintypes.ULONG),
        ("control_locked", wintypes.ULONG),
        ("unload_locked", wintypes.ULONG),
        ("control_rejected", wintypes.ULONG),
        ("enable_rejected", wintypes.ULONG),
        ("handle_access_reduced", wintypes.ULONG),
        ("callback_status", wintypes.ULONG),
        ("protected_processes", wintypes.ULONG),
        ("registry_blocked", wintypes.ULONG),
    ]


class _ProcessPplInput(ctypes.Structure):
    _fields_ = [
        ("process_id", wintypes.ULONG),
        ("enable", wintypes.ULONG),
        ("level", wintypes.ULONG),
        ("flags", wintypes.ULONG),
    ]


class _ProcessPplOutput(ctypes.Structure):
    _fields_ = [
        ("process_id", wintypes.ULONG),
        ("supported", wintypes.ULONG),
        ("applied", wintypes.ULONG),
        ("tracked", wintypes.ULONG),
        ("protection", wintypes.ULONG),
        ("signature_level", wintypes.ULONG),
        ("section_signature_level", wintypes.ULONG),
        ("original_protection", wintypes.ULONG),
        ("original_signature_level", wintypes.ULONG),
        ("original_section_signature_level", wintypes.ULONG),
        ("ntstatus", wintypes.ULONG),
        ("reason", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
    ]


class _ModeInput(ctypes.Structure):
    _fields_ = [("mode", wintypes.ULONG)]


class _PathInput(ctypes.Structure):
    _fields_ = [
        ("flags", wintypes.ULONG),
        ("path_chars", wintypes.ULONG),
        ("path", wintypes.WCHAR * MAX_PATH_CHARS),
    ]


class _KeyInput(ctypes.Structure):
    _fields_ = [
        ("flags", wintypes.ULONG),
        ("path_chars", wintypes.ULONG),
        ("value_chars", wintypes.ULONG),
        ("path", wintypes.WCHAR * MAX_PATH_CHARS),
        ("value_pattern", wintypes.WCHAR * MAX_VALUE_CHARS),
    ]


class _BootGuardInput(ctypes.Structure):
    _fields_ = [
        ("mode", wintypes.ULONG),
        ("flags", wintypes.ULONG),
        ("protected_bytes", wintypes.ULONG),
        ("allow_count", wintypes.ULONG),
        ("allow_pids", wintypes.ULONG * MAX_BOOT_GUARD_ALLOW_PIDS),
    ]


class _BootGuardStatus(ctypes.Structure):
    _fields_ = [
        ("version", wintypes.ULONG),
        ("mode", wintypes.ULONG),
        ("active", wintypes.ULONG),
        ("protected_bytes", wintypes.ULONG),
        ("attached_disks", wintypes.ULONG),
        ("max_disks", wintypes.ULONG),
        ("allow_count", wintypes.ULONG),
        ("queued_events", wintypes.ULONG),
        ("dropped_events", wintypes.ULONG),
        ("observed", wintypes.ULONG),
        ("blocked", wintypes.ULONG),
        ("last_error", wintypes.ULONG),
        ("enable_pid", wintypes.ULONG),
        ("allow_pids", wintypes.ULONG * MAX_BOOT_GUARD_ALLOW_PIDS),
    ]


class _BootEvent(ctypes.Structure):
    _fields_ = [
        ("time", ctypes.c_longlong),
        ("disk_index", wintypes.ULONG),
        ("operation", wintypes.ULONG),
        ("process_id", wintypes.ULONG),
        ("blocked", wintypes.ULONG),
        ("data_length", wintypes.ULONG),
        ("reserved", wintypes.ULONG),
        ("offset", ctypes.c_ulonglong),
        ("length", ctypes.c_ulonglong),
        ("reserved2", wintypes.ULONG * 2),
    ]


class _Event(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.ULONG),
        ("type", wintypes.ULONG),
        ("action", wintypes.ULONG),
        ("process_id", wintypes.ULONG),
        ("parent_process_id", wintypes.ULONG),
        ("value_chars", wintypes.ULONG),
        ("time", ctypes.c_longlong),
        ("process_path", wintypes.WCHAR * MAX_PROCESS_CHARS),
        ("key_path", wintypes.WCHAR * MAX_PATH_CHARS),
        ("value_name", wintypes.WCHAR * MAX_VALUE_CHARS),
    ]


class R0Error(RuntimeError):
    def __init__(self, message: str, winerror: int | None = None) -> None:
        super().__init__(message)
        self.winerror = winerror


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("sid", wintypes.LPVOID), ("attributes", wintypes.DWORD)]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [("user", _SID_AND_ATTRIBUTES)]


def _raise_last_error(action: str) -> None:
    err = ctypes.get_last_error()
    raise R0Error(f"{action}失败: {ctypes.FormatError(err)}", err)


@lru_cache(maxsize=1)
def current_user_sid() -> str:
    """Return the current token SID without a subprocess or pywin32 dependency."""
    token = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), TOKEN_QUERY,
                                      ctypes.byref(token)):
        _raise_last_error("OpenProcessToken")
    try:
        size = wintypes.DWORD(0)
        _advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        if size.value == 0:
            _raise_last_error("GetTokenInformation(size)")
        buffer = ctypes.create_string_buffer(size.value)
        if not _advapi32.GetTokenInformation(token, 1, buffer, size.value,
                                             ctypes.byref(size)):
            _raise_last_error("GetTokenInformation")
        token_user = ctypes.cast(buffer, ctypes.POINTER(_TOKEN_USER)).contents
        string_sid = wintypes.LPWSTR()
        if not _advapi32.ConvertSidToStringSidW(token_user.user.sid,
                                                ctypes.byref(string_sid)):
            _raise_last_error("ConvertSidToStringSidW")
        try:
            return str(string_sid.value or "")
        finally:
            _kernel32.LocalFree(string_sid)
    finally:
        _kernel32.CloseHandle(token)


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


def split_registry_path(text: str) -> tuple[str, str | None]:
    """Split ``HIVE\\Key|Value`` but keep value-pattern semantics for callers."""
    raw = str(text or "").strip().replace("/", "\\")
    value: str | None = None
    if "|" in raw:
        raw, value = raw.split("|", 1)
        value = value.strip() or None
    return raw.rstrip("\\"), value


def native_registry_path(text: str, sid: str | None = None) -> str:
    """Convert a Win32 registry path to the kernel native path.

    HKLM/HKCR/HKCC/HKU are static; HKCU needs the current token SID. Value
    filters (``|Value``) are intentionally dropped; use ``split_registry_path``
    when the value name must be retained.
    """
    key, _value = split_registry_path(text)
    if not key:
        raise ValueError("注册表路径为空")
    if key.lower().startswith("\\registry\\"):
        return key
    hive, separator, rest = key.partition("\\")
    upper = hive.upper()
    if upper == "HKCU" or upper == "HKEY_CURRENT_USER":
        user_sid = sid or current_user_sid()
        base = rf"\Registry\User\{user_sid}"
        return base + (rf"\{rest}" if separator and rest else "")
    base = _HIVES.get(upper)
    if base is None:
        raise ValueError(f"不支持的注册表根键: {hive}")
    return base + (rf"\{rest}" if separator and rest else "")


def dos_to_native_path(path: str) -> str:
    """Map a local DOS path to the native ``\\Device\\...`` path.

    The R0 driver compares process names from ``SeLocateProcessImageName``,
    which are native paths. UNC/network paths are rejected because they cannot
    be mapped with ``QueryDosDevice`` and should not be trusted as exact.
    """
    text = os.path.abspath(str(path or ""))
    if text.lower().startswith("\\device\\"):
        return text
    drive, tail = os.path.splitdrive(text)
    if len(drive) != 2 or drive[1] != ":":
        raise ValueError("只支持本地盘符路径（无法映射 UNC/网络路径）")
    buffer = ctypes.create_unicode_buffer(1024)
    length = _kernel32.QueryDosDeviceW(drive.upper(), buffer, len(buffer))
    if not length:
        _raise_last_error(f"QueryDosDevice({drive})")
    native = buffer.value.rstrip("\\")
    if not native.lower().startswith("\\device\\"):
        raise ValueError(f"盘符映射不是本地设备: {native}")
    return native + tail


def _write_wide_array(base: int, text: str, max_chars: int) -> int:
    encoded = text.encode("utf-16-le")
    chars = len(encoded) // 2
    if chars >= max_chars:
        raise ValueError(f"字符串过长（最多 {max_chars - 1} 个 UTF-16 代码单元）")
    ctypes.memmove(base, encoded + b"\x00\x00", len(encoded) + 2)
    return chars


def _path_input(path: str, flags: int = 0) -> _PathInput:
    text = str(path or "")
    if not text or "\x00" in text:
        raise ValueError("路径为空或包含 NUL")
    item = _PathInput()
    item.flags = flags
    item.path_chars = _write_wide_array(ctypes.addressof(item) + _PathInput.path.offset,
                                       text, MAX_PATH_CHARS)
    return item


def _key_input(path: str, value: str | None, flags: int = 0) -> _KeyInput:
    key = str(path or "")
    value_text = str(value or "")
    if not key or "\x00" in key or "\x00" in value_text:
        raise ValueError("注册表路径为空或路径/值名包含 NUL")
    item = _KeyInput()
    item.flags = flags
    base = ctypes.addressof(item)
    item.path_chars = _write_wide_array(base + _KeyInput.path.offset, key, MAX_PATH_CHARS)
    item.value_chars = _write_wide_array(base + _KeyInput.value_pattern.offset,
                                        value_text, MAX_VALUE_CHARS)
    return item


def _filetime_iso(value: int) -> str:
    if not value:
        return ""
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc)
                + timedelta(microseconds=value / 10)).isoformat()
    except (OverflowError, ValueError):
        return ""


def _event_dict(raw: _Event) -> dict[str, Any]:
    return {
        "type": {
            EVENT_REGISTRY: "registry",
            EVENT_PROCESS: "process",
            EVENT_THREAD: "thread",
            EVENT_PROCESS_EXIT: "process_exit",
        }.get(raw.type, "unknown"),
        "action": {
            ACTION_OBSERVED: "observed",
            ACTION_BLOCKED: "blocked",
        }.get(raw.action, "unknown"),
        "process_id": int(raw.process_id),
        "parent_process_id": int(raw.parent_process_id),
        "process_path": raw.process_path,
        "key_path": raw.key_path,
        "value_name": raw.value_name,
        "time": int(raw.time),
        "time_iso": _filetime_iso(int(raw.time)),
    }


def memory_protection_label(protect: int) -> str:
    base = int(protect) & 0xFF
    return {
        0x10: "X", 0x20: "RX", 0x40: "RWX", 0x80: "RWX-COW",
        0x04: "R", 0x08: "RW", 0x02: "R", 0x01: "NOACCESS",
    }.get(base, f"0x{int(protect):X}")


def memory_signature_text(signature: int) -> str:
    bits = int(signature)
    if bits & MEMORY_SIG_MZ:
        if bits & MEMORY_SIG_PE:
            if bits & MEMORY_SIG_EMBEDDED_PE:
                return "embedded MZ/PE in private executable memory"
            return "MZ/PE in private executable memory"
        return "MZ in private executable memory"
    if bits & MEMORY_SIG_SHELLCODE:
        return "shellcode marker strings"
    if bits & MEMORY_SIG_PEB_WALK:
        return "PEB walk in private executable memory"
    if bits & MEMORY_SIG_SLED:
        return "executable sled in private memory"
    if bits & MEMORY_SIG_HIGH_DIVERSITY:
        return "high-diversity RWX"
    return "kernel memory clue"


def memory_confidence_label(score: int) -> str:
    value = int(score)
    if value >= 90:
        return "high"
    if value >= 60:
        return "medium"
    return "low"


def memory_signature_note(signature: int) -> str:
    bits = int(signature)
    if bits & MEMORY_SIG_MZ:
        if bits & MEMORY_SIG_PE:
            if bits & MEMORY_SIG_EMBEDDED_PE:
                return ("内核扫描：私有可执行内存块非起始偏移发现结构有效的嵌入 MZ/PE 头；"
                        "可能是打包解包产物、反射加载或载荷内嵌 DLL，标记为中等置信，"
                        "记录告警但不自动结束进程")
            return ("内核扫描：私有可执行内存区起始为 MZ 且含 PE 头；"
                    "可能是反射式 DLL/手工映射 PE，需人工复核")
        return "内核扫描：私有可执行内存区起始为 MZ；缺少完整有效的 PE 头，仅中等置信线索"
    if bits & MEMORY_SIG_SHELLCODE:
        return ("内核扫描：私有可执行区含多个 shellcode/注入 API 标记串（整块扫描）；"
                "只作低置信线索，需结合行为取证")
    if bits & MEMORY_SIG_PEB_WALK:
        return ("内核扫描：私有可执行区含 PEB/FS/GS 遍历指令特征；"
                "可能是定位模块或 API 的 shellcode，仅低置信线索")
    if bits & MEMORY_SIG_SLED:
        return "内核扫描：私有可执行区有长 NOP/INT3 填充；JIT 也可能如此，仅线索"
    if bits & MEMORY_SIG_HIGH_DIVERSITY:
        return "内核扫描：RWX 私有区字节多样性高；JIT 也可能如此，仅低置信线索"
    return "内核扫描返回未知线索"


def readiness_error(info: dict[str, Any]) -> str:
    """Return why this connection cannot apply the current protection policy."""
    if not isinstance(info, dict) or info.get("available") is False:
        return "DreamAVKernel 不可用"
    if (type(info.get("protocol_version")) is not int or info["protocol_version"] != PROTOCOL_VERSION
            or type(info.get("driver_version")) is not int or info["driver_version"] != DRIVER_VERSION):
        return f"DreamAVKernel 版本不匹配，需要 {DRIVER_VERSION_TEXT}（协议 {PROTOCOL_VERSION}）"
    if info.get("read_only") is not False:
        return "DreamAVKernel 仅可读取，当前连接不能设置防护策略"
    return ""


class R0Client:
    """Synchronous control-device client. Use as a context manager.

    ``read_only=True`` opens ``\\\\.\\DreamAVKernel`` with ``GENERIC_READ`` only.
    The driver DACL grants that to interactive users so the GUI can show
    status without elevation; state-changing calls and event-queue pops then
    fail with an explicit :class:`R0Error` instead of a bare access denial.
    """

    def __init__(self, device: str = DEFAULT_DEVICE, *, read_only: bool = False) -> None:
        self.device = device
        self.read_only = bool(read_only)
        self._handle: int | None = None
        self._thread_v2: bool | None = None
        self._io_lock = threading.RLock()
        self._verified_handle: int | None = None

    @property
    def connected(self) -> bool:
        return self._handle is not None

    def _require_write(self, action: str) -> None:
        if self.read_only:
            raise R0Error(f"只读连接不能{action}；请以管理员身份运行")

    def open(self, *, read_only: bool | None = None) -> "R0Client":
        with self._io_lock:
            return self._open_locked(read_only)

    def _open_locked(self, read_only: bool | None) -> "R0Client":
        if self._handle is not None:
            if read_only is not None and bool(read_only) != self.read_only:
                raise R0Error("无法更改已打开句柄的访问权限，请先关闭连接")
            return self
        if read_only is not None:
            self.read_only = bool(read_only)
        access = GENERIC_READ if self.read_only else GENERIC_READ | GENERIC_WRITE
        handle = _kernel32.CreateFileW(
            self.device, access, 0, None, OPEN_EXISTING, 0, None,
        )
        if handle == INVALID_HANDLE_VALUE or not handle:
            _raise_last_error(f"打开 {self.device}")
        self._handle = handle
        return self

    def close(self) -> None:
        with self._io_lock:
            if self._handle is not None:
                _kernel32.CloseHandle(self._handle)
                self._handle = None
            self._thread_v2 = None
            self._verified_handle = None

    def __enter__(self) -> "R0Client":
        return self.open()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _ioctl(self, code: int, input_obj: Any | None = None,
               output_size: int = 0) -> bytes:
        # Keep the version check and the actual call on the same handle. Close
        # invalidates the result even if Windows reuses the numeric handle.
        with self._io_lock:
            return self._ioctl_locked(code, input_obj, output_size)

    def _ioctl_locked(self, code: int, input_obj: Any | None, output_size: int) -> bytes:
        if code in (IOCTL_SHRED_FILE, IOCTL_SET_SELF_PROTECTION, IOCTL_SET_PROCESS_PPL):
            raise R0Error("当前客户端已停用此旧版内核写操作", 50)
        if self._handle is None:
            raise R0Error("R0 控制设备未连接")
        if code & (FILE_WRITE_DATA << 14):
            self._require_write("修改驱动状态或读取事件队列")
            if self._verified_handle != self._handle:
                error = readiness_error(self.version())
                if error:
                    raise R0Error(error, 50)
                self._verified_handle = self._handle
        elif code == IOCTL_GET_VERSION:
            self._verified_handle = None
        in_ptr = ctypes.byref(input_obj) if input_obj is not None else None
        in_size = ctypes.sizeof(input_obj) if input_obj is not None else 0
        out_buffer = ctypes.create_string_buffer(max(1, output_size))
        returned = wintypes.DWORD(0)
        ok = _kernel32.DeviceIoControl(
            self._handle, code, in_ptr, in_size, out_buffer, output_size,
            ctypes.byref(returned), None,
        )
        if not ok:
            err = ctypes.get_last_error()
            if err == ERROR_NO_MORE_ITEMS and code in (
                IOCTL_GET_EVENT, IOCTL_GET_IMAGE_EVENT, IOCTL_GET_THREAD_EVENT,
                IOCTL_GET_THREAD_EVENT_V2, IOCTL_GET_HANDLE_EVENT,
                IOCTL_GET_BOOT_EVENT, IOCTL_GET_PROCESS_EVENT,
            ):
                return b""
            raise R0Error(f"DeviceIoControl 0x{code:08X} 失败: {ctypes.FormatError(err)}", err)
        return bytes(out_buffer.raw[:returned.value])

    def version(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_GET_VERSION, output_size=ctypes.sizeof(_Version))
        if len(raw) != ctypes.sizeof(_Version):
            raise R0Error("控制驱动返回的版本结构长度不匹配")
        value = _Version.from_buffer_copy(raw)
        return {
            "read_only": self.read_only,
            "protocol_version": int(value.protocol_version),
            "driver_version": int(value.driver_version),
            "driver_version_text": f"{value.driver_version >> 16}.{(value.driver_version >> 8) & 0xFF}.{value.driver_version & 0xFF}",
            "max_keys": int(value.max_keys),
            "max_process_rules": int(value.max_process_rules),
            "max_events": int(value.max_events),
            "memory_scanner": bool(value.driver_version >= 0x00000D08),
            # 0.13.15 起内核不再修改 EPROCESS 私有字段/调用未公开内核例程：
            # 这两个 IOCTL 保留 ABI 但始终返回 STATUS_NOT_SUPPORTED（0xC00000BB）。
            "thread_terminate": bool(0x00000D09 <= value.driver_version < 0x00000D0F),
            "self_protection": False,
            # 0.13.16: 内核级自保护（锚定调用进程 + 回调粘性剥离句柄权限 +
            # 控制面锁定）。0.19.1 不再改写卸载入口。
            "kernel_self_protection": bool(value.driver_version >= 0x00000D10),
            # The old private-structure experiment is not a supported capability.
            "process_ppl": False,
            "process_ppl_ioctl": bool(value.driver_version >= 0x00000D12),
            # 0.13.19: anchor self-protection also shields DreamAV service and
            # software registry keys from non-anchor writers.
            "registry_shield": bool(value.driver_version >= 0x00000D13),
            # 0.14.0: handle-strip audit ring and opt-in remote-thread guard.
            "thread_event_v2": bool(value.driver_version >= 0x00000E00),
            "handle_audit": bool(value.driver_version >= 0x00000E00),
            "remote_thread_guard": bool(value.driver_version >= 0x00000E00),
            "thread_guard_thread_handles": bool(value.driver_version >= 0x00000F00),
            "self_protection_ioctl": bool(value.driver_version >= 0x00000D0A),
            "driver_block": bool(value.driver_version >= 0x00000D0B),
            "driver_hash_block": bool(value.driver_version >= 0x00000D0C),
            "driver_hash_chunked": bool(value.driver_version >= 0x00000D0D),
            "driver_hash_unlimited": bool(value.driver_version >= 0x00000D0E),
            "boot_guard": False,
            "boot_guard_ioctl": bool(value.driver_version >= 0x00001000),
            "process_command_line": bool(value.driver_version >= 0x00001100),
            "memory_guard": bool(value.driver_version >= 0x00001200),
            "memory_scanner_v3": bool(value.driver_version >= 0x00001300),
            # The legacy destructive operation is not a protection capability.
            "secure_delete": False,
        }

    def status(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_GET_STATUS, output_size=ctypes.sizeof(_Status))
        value = _Status.from_buffer_copy(raw)
        return {
            "protocol_version": int(value.protocol_version),
            "driver_version": int(value.driver_version),
            "mode": "block" if value.mode == MODE_BLOCK else "monitor",
            "protected_keys": int(value.protected_keys),
            "process_rules": int(value.process_rules),
            "queued_events": int(value.queued_events),
            "dropped_events": int(value.dropped_events),
            "registry_blocked": int(value.registry_blocked),
            "process_blocked": int(value.process_blocked),
            "allowed_processes": int(value.allowed_processes),
        }

    def protection_status(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_GET_PROTECTION_STATUS,
                          output_size=ctypes.sizeof(_ProtectionStatus))
        value = _ProtectionStatus.from_buffer_copy(raw)
        return {
            "available": True,
            "object_callbacks_registered": bool(value.object_callbacks_registered),
            "enabled": value.protection_mode == PROTECTION_ENABLED,
            "protected_processes": int(value.protected_processes),
            "max_protected_processes": int(value.max_protected_processes),
            "handle_access_reduced": int(value.handle_access_reduced),
            "callback_status": int(value.callback_status),
        }

    def add_protected_process(self, process_id: int) -> None:
        value = int(process_id)
        if value <= 0 or value > 0xFFFFFFFF:
            raise ValueError("PID 必须在 1 到 4294967295 之间")
        self._require_write("加入句柄保护名单")
        self._ioctl(IOCTL_ADD_PROTECTED_PROCESS, _ProcessIdInput(value))

    def clear_protected_processes(self) -> None:
        self._require_write("清空句柄保护名单")
        self._ioctl(IOCTL_CLEAR_PROTECTED_PROCESSES, _ModeInput(0), 0)

    def remove_protected_process(self, process_id: int) -> None:
        value = int(process_id)
        if value <= 0 or value > 0xFFFFFFFF:
            raise ValueError("PID 必须在 1 到 4294967295 之间")
        self._require_write("从句柄保护名单移除进程")
        self._ioctl(IOCTL_REMOVE_PROTECTED_PROCESS, _ProcessIdInput(value), 0)

    def set_protection_mode(self, mode: str) -> None:
        value = {"disabled": PROTECTION_DISABLED,
                 "enabled": PROTECTION_ENABLED}.get(str(mode).lower())
        if value is None:
            raise ValueError("句柄防护模式必须是 disabled 或 enabled")
        self._require_write("切换句柄防护模式")
        self._ioctl(IOCTL_SET_PROTECTION_MODE, _ModeInput(value), 0)

    def image_audit_status(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_GET_IMAGE_AUDIT_STATUS,
                          output_size=ctypes.sizeof(_ImageAuditStatus))
        value = _ImageAuditStatus.from_buffer_copy(raw)
        return {
            "callback_registered": bool(value.callback_registered),
            "callback_status": int(value.callback_status),
            "queued_events": int(value.queued_events),
            "dropped_events": int(value.dropped_events),
            "max_events": int(value.max_events),
        }

    def drain_image_events(self, limit: int = MAX_IMAGE_EVENTS) -> list[dict[str, Any]]:
        self._require_write("读取并移除映像审计事件")
        items: list[dict[str, Any]] = []
        for _ in range(max(0, min(int(limit), MAX_IMAGE_EVENTS))):
            raw = self._ioctl(IOCTL_GET_IMAGE_EVENT, output_size=ctypes.sizeof(_ImageEvent))
            if not raw:
                break
            value = _ImageEvent.from_buffer_copy(raw)
            if value.path_chars >= MAX_PATH_CHARS:
                raise R0Error("内核映像事件路径长度无效")
            items.append({
                "image_path": bytes(value.image_path[:value.path_chars * 2]).decode(
                    "utf-16-le", errors="replace"),
                "path_truncated": bool(value.flags & IMAGE_PATH_TRUNCATED),
                "time": int(value.time),
                "time_iso": _filetime_iso(int(value.time)),
            })
        return items

    def process_audit_status(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_GET_PROCESS_AUDIT_STATUS,
                          output_size=ctypes.sizeof(_ProcessAuditStatus))
        value = _ProcessAuditStatus.from_buffer_copy(raw)
        return {
            "callback_registered": bool(value.callback_registered),
            "callback_status": int(value.callback_status),
            "queued_events": int(value.queued_events),
            "dropped_events": int(value.dropped_events),
            "max_events": int(value.max_events),
            "total_observed": int(value.total_observed),
            "total_blocked": int(value.total_blocked),
        }

    def drain_process_events(self, limit: int = MAX_PROCESS_EVENTS) -> list[dict[str, Any]]:
        """Pop process create/exit callback records, including real command lines."""
        self._require_write("读取并移除进程命令遥测事件")
        items: list[dict[str, Any]] = []
        for _ in range(max(0, min(int(limit), MAX_PROCESS_EVENTS))):
            raw = self._ioctl(IOCTL_GET_PROCESS_EVENT, output_size=ctypes.sizeof(_ProcessEvent))
            if not raw:
                break
            value = _ProcessEvent.from_buffer_copy(raw)
            if value.image_chars >= MAX_PROCESS_CHARS or value.command_chars >= MAX_PROCESS_CHARS:
                raise R0Error("内核进程事件字符串长度无效")
            flags = int(value.flags)
            action_code = int(value.action)
            items.append({
                "process_id": int(value.process_id),
                "parent_process_id": int(value.parent_process_id),
                "action": "blocked" if action_code == ACTION_BLOCKED else "observed",
                "action_code": action_code,
                "exited": bool(flags & PROCESS_FLAG_EXIT),
                "flags": flags,
                "process_path": bytes(value.process_path[:value.image_chars * 2]).decode(
                    "utf-16-le", errors="replace"),
                "command_line": bytes(value.command_line[:value.command_chars * 2]).decode(
                    "utf-16-le", errors="replace"),
                "path_truncated": bool(flags & PROCESS_FLAG_PATH_TRUNCATED),
                "command_truncated": bool(flags & PROCESS_FLAG_COMMAND_TRUNCATED),
                "time": int(value.time),
                "time_iso": _filetime_iso(int(value.time)),
                "event_version": 3,
            })
        return items

    def clear_process_events(self) -> None:
        self._require_write("清空进程命令遥测事件队列")
        self._ioctl(IOCTL_CLEAR_PROCESS_EVENTS, None, 0)

    def thread_audit_status(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_GET_THREAD_AUDIT_STATUS,
                          output_size=ctypes.sizeof(_ThreadAuditStatus))
        value = _ThreadAuditStatus.from_buffer_copy(raw)
        return {
            "callback_registered": bool(value.callback_registered),
            "callback_status": int(value.callback_status),
            "queued_events": int(value.queued_events),
            "dropped_events": int(value.dropped_events),
            "max_events": int(value.max_events),
        }

    def drain_thread_events(self, limit: int = MAX_THREAD_EVENTS) -> list[dict[str, Any]]:
        """Pop thread create/exit audit events.

        Drivers >= 0.14.0 use the V2 event carrying creator PID/TID and remote
        create flags. Older drivers fall back to the 24-byte event; its reserved
        field is interpreted as flags because 0.14.0 also fills it for legacy
        readers.
        """
        self._require_write("读取并移除线程审计事件")
        items: list[dict[str, Any]] = []
        count = max(0, min(int(limit), MAX_THREAD_EVENTS))
        while len(items) < count:
            raw: bytes | None = None
            use_v2 = self._thread_v2 is not False
            if use_v2:
                try:
                    raw = self._ioctl(
                        IOCTL_GET_THREAD_EVENT_V2,
                        output_size=ctypes.sizeof(_ThreadEventV2),
                    )
                    if raw and len(raw) < ctypes.sizeof(_ThreadEventV2):
                        raise R0Error("内核线程事件 V2 返回长度无效")
                    self._thread_v2 = True
                except R0Error as exc:
                    if self._thread_v2 is None and exc.winerror in (1, 87, 50):
                        self._thread_v2 = False
                        use_v2 = False
                        raw = None
                    else:
                        raise
            if not use_v2 or self._thread_v2 is False:
                raw = self._ioctl(
                    IOCTL_GET_THREAD_EVENT,
                    output_size=ctypes.sizeof(_ThreadEvent),
                )
            if not raw:
                break
            if self._thread_v2:
                value = _ThreadEventV2.from_buffer_copy(raw)
                flags = int(value.flags)
                item = {
                    "process_id": int(value.process_id),
                    "thread_id": int(value.thread_id),
                    "creator_process_id": int(value.creator_process_id),
                    "creator_thread_id": int(value.creator_thread_id),
                    "event": "created" if value.created else "exited",
                    "flags": flags,
                    "remote_create": bool(flags & THREAD_FLAG_REMOTE_CREATE),
                    "system_creator": bool(flags & THREAD_FLAG_SYSTEM_CREATOR),
                    "time": int(value.time),
                    "time_iso": _filetime_iso(int(value.time)),
                    "event_version": 2,
                }
            else:
                value = _ThreadEvent.from_buffer_copy(raw)
                flags = int(value.reserved)
                item = {
                    "process_id": int(value.process_id),
                    "thread_id": int(value.thread_id),
                    "creator_process_id": 0,
                    "creator_thread_id": 0,
                    "event": "created" if value.created else "exited",
                    "flags": flags,
                    "remote_create": bool(flags & THREAD_FLAG_REMOTE_CREATE),
                    "system_creator": bool(flags & THREAD_FLAG_SYSTEM_CREATOR),
                    "time": int(value.time),
                    "time_iso": _filetime_iso(int(value.time)),
                    "event_version": 1,
                }
            items.append(item)
        return items

    def handle_audit_status(self) -> dict[str, Any]:
        """Read the bounded handle-strip audit ring status."""
        raw = self._ioctl(
            IOCTL_GET_HANDLE_AUDIT_STATUS,
            output_size=ctypes.sizeof(_HandleAuditStatus),
        )
        if len(raw) < ctypes.sizeof(_HandleAuditStatus):
            raise R0Error("内核句柄审计状态返回长度无效")
        value = _HandleAuditStatus.from_buffer_copy(raw)
        return {
            "callback_registered": bool(value.callback_registered),
            "callback_status": int(value.callback_status),
            "queued_events": int(value.queued_events),
            "dropped_events": int(value.dropped_events),
            "max_events": int(value.max_events),
            "total_reduced": int(value.total_reduced),
        }

    def drain_handle_events(self, limit: int = MAX_HANDLE_EVENTS) -> list[dict[str, Any]]:
        """Pop handle open/duplicate records whose access mask was reduced."""
        self._require_write("读取并移除句柄防护审计事件")
        items: list[dict[str, Any]] = []
        count = max(0, min(int(limit), MAX_HANDLE_EVENTS))
        for _ in range(count):
            raw = self._ioctl(
                IOCTL_GET_HANDLE_EVENT,
                output_size=ctypes.sizeof(_HandleEvent),
            )
            if not raw:
                break
            value = _HandleEvent.from_buffer_copy(raw)
            flags = int(value.flags)
            original_access = int(value.original_access)
            result_access = int(value.result_access)
            items.append({
                "time": int(value.time),
                "time_iso": _filetime_iso(int(value.time)),
                "caller_process_id": int(value.caller_process_id),
                "target_process_id": int(value.target_process_id),
                "target_type": {
                    HANDLE_TARGET_PROCESS: "process",
                    HANDLE_TARGET_THREAD: "thread",
                }.get(int(value.target_type), f"unknown_{int(value.target_type)}"),
                "operation": {
                    HANDLE_OP_CREATE: "create",
                    HANDLE_OP_DUPLICATE: "duplicate",
                }.get(int(value.operation), f"unknown_{int(value.operation)}"),
                "original_access": original_access,
                "original_access_hex": f"0x{original_access:08X}",
                "result_access": result_access,
                "result_access_hex": f"0x{result_access:08X}",
                "flags": flags,
                "self_protected": bool(flags & HANDLE_FLAG_SELF_PROTECTED),
                "protected_list": bool(flags & HANDLE_FLAG_PROTECTED_LIST),
                "remote_thread_guard": bool(flags & HANDLE_FLAG_REMOTE_THREAD_GUARD),
                "thread_handle_guard": bool(flags & HANDLE_FLAG_THREAD_HANDLE_GUARD),
                "memory_guard": bool(flags & HANDLE_FLAG_MEMORY_GUARD),
                "memory_guard_blocked": bool(flags & HANDLE_FLAG_MEMORY_GUARD_BLOCKED),
            })
        return items

    def clear_handle_events(self) -> None:
        self._require_write("清空句柄防护审计事件")
        self._ioctl(IOCTL_CLEAR_HANDLE_EVENTS, _ModeInput(0), 0)

    def thread_guard_status(self) -> dict[str, Any]:
        """Read the opt-in cross-process remote-thread guard state."""
        raw = self._ioctl(
            IOCTL_GET_THREAD_GUARD,
            output_size=ctypes.sizeof(_ThreadGuardStatus),
        )
        if len(raw) < ctypes.sizeof(_ThreadGuardStatus):
            raise R0Error("内核远程线程防护状态返回长度无效")
        value = _ThreadGuardStatus.from_buffer_copy(raw)
        return {
            "ok": True,
            "enabled": bool(value.enabled),
            "remote_threads_observed": int(value.remote_threads_observed),
            "cross_process_handle_reduced": int(value.cross_process_handle_reduced),
            "thread_handles_reduced": int(value.reserved[0]),
            "callback_status": int(value.callback_status),
        }

    def set_thread_guard(self, enabled: bool = True) -> dict[str, Any]:
        """Enable/disable cross-process remote-execution handle stripping.

        Since 0.15.0, when enabled, any cross-process process handle open/duplicate
        loses ``PROCESS_CREATE_THREAD`` (0x0002), and any cross-process thread handle
        open/duplicate loses control-write rights (terminate, suspend/resume,
        set-context, set-information, impersonation and related bits), blocking both
        NtCreateThreadEx and APC/context hijacking through newly acquired handles.
        Already open handles are not revoked. Disabled by default; requires driver
        0.14.0+ (thread-handle coverage requires 0.15.0+).
        """
        self._require_write("设置远程线程防护策略")
        request = _ThreadGuardInput(
            THREAD_GUARD_BLOCK_REMOTE if enabled else THREAD_GUARD_DISABLED, 0)
        self._ioctl(IOCTL_SET_THREAD_GUARD, request, 0)
        result = self.thread_guard_status()
        if result["enabled"] != bool(enabled):
            result["ok"] = False
            result["error"] = (
                "远程线程防护状态校验失败: "
                f"enabled={result['enabled']} expected={bool(enabled)}")
        else:
            result["error"] = ""
        return result

    def memory_status(self) -> dict[str, Any]:
        """Read the kernel scanner counters; safe on a read-only handle."""
        raw = self._ioctl(IOCTL_GET_MEMORY_STATUS,
                          output_size=ctypes.sizeof(_MemoryStatus))
        if len(raw) < ctypes.sizeof(_MemoryStatus):
            raise R0Error("内核内存状态返回长度无效")
        value = _MemoryStatus.from_buffer_copy(raw)
        return {
            "available": bool(value.available),
            "scanner_version": int(value.scanner_version),
            "max_regions": int(value.max_regions),
            "max_read_bytes": int(value.max_read_bytes),
            "scanned_processes": int(value.scanned_processes),
            "total_findings": int(value.total_findings),
            "denied_processes": int(value.denied_processes),
            "last_scan_status": int(value.last_scan_status),
            "last_scan_process_id": int(value.last_scan_process_id),
            "last_scan_regions": int(value.last_scan_regions),
            "last_scan_findings": int(value.last_scan_findings),
            "last_scan_elapsed_ms": int(value.last_scan_elapsed_ms),
        }

    def memory_guard_status(self) -> dict[str, Any]:
        """Read the opt-in kernel cross-process memory-write guard state."""
        raw = self._ioctl(
            IOCTL_GET_MEMORY_GUARD,
            output_size=ctypes.sizeof(_MemoryGuardStatus),
        )
        if len(raw) < ctypes.sizeof(_MemoryGuardStatus):
            raise R0Error("内核内存写入防护状态返回长度无效")
        value = _MemoryGuardStatus.from_buffer_copy(raw)
        mode_id = int(value.mode)
        mode = MEMORY_GUARD_MODE_NAMES.get(mode_id, "disabled")
        return {
            "ok": True,
            "mode": mode,
            "mode_id": mode_id,
            "enabled": mode_id != MEMORY_GUARD_DISABLED,
            "active": bool(value.active),
            "observed": int(value.observed),
            "reduced": int(value.reduced),
            "enable_pid": int(value.enable_pid),
        }

    def set_memory_guard(self, mode: str = "monitor") -> dict[str, Any]:
        """Enable/disable cross-process VM_OPERATION/VM_WRITE handle stripping.

        ``monitor`` counts and audits cross-process process handles requesting
        ``PROCESS_VM_OPERATION`` (0x0008) or ``PROCESS_VM_WRITE`` (0x0020);
        ``block`` also strips those bits before the handle is created or
        duplicated. Disabled by default; requires driver 0.18.0+. Already open
        handles, self-opens and kernel handles are not affected.
        """
        self._require_write("设置内核内存写入防护策略")
        normalized = str(mode).strip().lower()
        if normalized not in MEMORY_GUARD_MODES:
            raise ValueError("内存写入防护模式必须是 disabled / monitor / block")
        requested = MEMORY_GUARD_MODES[normalized]
        expected = MEMORY_GUARD_MODE_NAMES[requested]
        request = _MemoryGuardInput(requested, 0)
        self._ioctl(IOCTL_SET_MEMORY_GUARD, request, 0)
        result = self.memory_guard_status()
        if result.get("mode") != expected:
            result["ok"] = False
            result["error"] = (
                "内核内存写入防护状态校验失败: "
                f"mode={result.get('mode')} expected={expected}")
        else:
            result["error"] = ""
        return result

    def scan_process_memory(self, process_id: int, *, deep: bool = False,
                            include_mapped: bool = False,
                            max_regions: int = MEMORY_MAX_REGIONS,
                            max_findings: int = MAX_MEMORY_FINDINGS) -> dict[str, Any]:
        """Run the kernel scanner against one process.

        The driver enumerates private executable regions and copies the first
        64 KiB; in deep mode large regions are sampled in up to four 64 KiB
        chunks spread across the region (first, two interior blocks, last),
        bounded by the global read budget. Scanner v3 also detects a
        structurally valid PE header embedded at a non-zero offset (reported
        as medium confidence) and scans the full chunk for shellcode markers.
        It returns findings, counters and a denial status instead of raising
        for a single inaccessible process. The handle must have write access
        because ``DREAMAV_IOCTL_SCAN_MEMORY`` is read/write.
        """
        pid = int(process_id)
        if pid <= 0 or pid > 0xFFFFFFFF:
            raise ValueError("PID 必须在 1 到 4294967295 之间")
        self._require_write("执行内核内存扫描")
        flags = MEMORY_SCAN_DEEP if deep else 0
        if include_mapped:
            flags |= MEMORY_SCAN_INCLUDE_MAPPED
        request = _MemoryScanInput(
            pid, flags,
            max(1, min(int(max_regions), MEMORY_MAX_REGIONS)),
            max(1, min(int(max_findings), MAX_MEMORY_FINDINGS)),
        )
        raw = self._ioctl(IOCTL_SCAN_MEMORY, request,
                          output_size=ctypes.sizeof(_MemoryScanOutput))
        if len(raw) < ctypes.sizeof(_MemoryScanOutput):
            raise R0Error("内核内存扫描返回长度无效")
        value = _MemoryScanOutput.from_buffer_copy(raw)
        items: list[dict[str, Any]] = []
        for index in range(min(int(value.count), MAX_MEMORY_FINDINGS)):
            finding = value.findings[index]
            signature = memory_signature_text(int(finding.signature))
            score = int(finding.confidence)
            items.append({
                "pid": pid,
                "address": int(finding.base_address),
                "size": int(finding.region_size),
                "protection": memory_protection_label(int(finding.protect)),
                "mem_type": int(finding.mem_type),
                "signature": signature,
                "signature_bits": int(finding.signature),
                "confidence": memory_confidence_label(score),
                "confidence_score": score,
                "note": memory_signature_note(int(finding.signature)),
                "backend": "kernel",
                "create_time": int(value.create_time),
                "flags": int(finding.flags),
                "deep_chunk": bool(int(finding.flags) & MEMORY_FINDING_FLAG_DEEP_CHUNK),
                "embedded_pe": bool(int(finding.flags) & MEMORY_FINDING_FLAG_EMBEDDED_PE),
            })
        ntstatus = int(value.ntstatus)
        denied = bool(value.flags & MEMORY_FLAG_DENIED)
        return {
            "ok": not denied,
            "error": f"内核拒绝访问进程: NTSTATUS 0x{ntstatus:08X}" if denied else "",
            "process_id": pid,
            "create_time": int(value.create_time),
            "scanned_regions": int(value.scanned_regions),
            "suspicious_regions": int(value.suspicious_regions),
            "findings": items,
            "flags": int(value.flags),
            "truncated": bool(value.flags & MEMORY_FLAG_TRUNCATED),
            "denied": denied,
            "partial": bool(value.flags & MEMORY_FLAG_PARTIAL),
            "private_executable_regions": int(value.private_executable_regions),
            "read_failures": int(value.read_failures),
            "last_base_address": int(value.last_base_address),
            "last_region_size": int(value.last_region_size),
            "commit_regions": int(value.commit_regions),
            "private_regions": int(value.private_regions),
            "executable_regions": int(value.executable_regions),
            "ntstatus": ntstatus,
        }

    def terminate_process(self, process_id: int, *, create_time: int = 0) -> dict[str, Any]:
        """Ask the driver to terminate a process, optionally pinning its create time."""
        pid = int(process_id)
        if pid <= 0 or pid > 0xFFFFFFFF:
            raise ValueError("PID 必须在 1 到 4294967295 之间")
        self._require_write("通过内核结束进程")
        request = _MemoryTerminateInput(pid, 0, int(create_time or 0))
        raw = self._ioctl(IOCTL_TERMINATE_PROCESS, request,
                          output_size=ctypes.sizeof(_MemoryTerminateOutput))
        if len(raw) < ctypes.sizeof(_MemoryTerminateOutput):
            raise R0Error("内核终止进程返回长度无效")
        value = _MemoryTerminateOutput.from_buffer_copy(raw)
        return {
            "ok": bool(value.terminated),
            "process_id": int(value.process_id),
            "ntstatus": int(value.ntstatus),
            "terminated": bool(value.terminated),
            "error": "" if value.terminated else
                     f"内核终止失败: NTSTATUS 0x{int(value.ntstatus):08X}",
        }

    def terminate_thread(self, process_id: int, thread_id: int, *,
                         process_create_time: int = 0,
                         thread_create_time: int = 0) -> dict[str, Any]:
        """Terminate one thread, binding the request to process/thread identity.

        The driver verifies that the thread belongs to the resolved process and
        optionally checks both creation timestamps. 0.13.9–0.13.14 could return
        ``STATUS_PROCEDURE_NOT_FOUND`` on builds without a usable private
        thread-termination routine; since 0.13.15 the kernel no longer
        terminates threads at all and always returns ``STATUS_NOT_SUPPORTED``
        (0xC00000BB).
        """
        pid = int(process_id)
        tid = int(thread_id)
        if pid <= 0 or pid > 0xFFFFFFFF:
            raise ValueError("PID 必须在 1 到 4294967295 之间")
        if tid <= 0 or tid > 0xFFFFFFFF:
            raise ValueError("TID 必须在 1 到 4294967295 之间")
        self._require_write("通过内核结束线程")
        request = _ThreadTerminateInput(
            pid, tid, int(process_create_time or 0),
            int(thread_create_time or 0), 0, 0)
        raw = self._ioctl(IOCTL_TERMINATE_THREAD, request,
                          output_size=ctypes.sizeof(_ThreadTerminateOutput))
        if len(raw) < ctypes.sizeof(_ThreadTerminateOutput):
            raise R0Error("内核终止线程返回长度无效")
        value = _ThreadTerminateOutput.from_buffer_copy(raw)
        return {
            "ok": bool(value.terminated),
            "process_id": int(value.process_id),
            "thread_id": int(value.thread_id),
            "ntstatus": int(value.ntstatus),
            "terminated": bool(value.terminated),
            "error": "" if value.terminated else
                     f"内核终止线程失败: NTSTATUS 0x{int(value.ntstatus):08X}",
        }

    def _decode_kernel_self_protection(self, raw: bytes) -> dict[str, Any]:
        if len(raw) < ctypes.sizeof(_KernelSelfProtectionOutput):
            raise R0Error("内核级自保护状态返回长度无效")
        value = _KernelSelfProtectionOutput.from_buffer_copy(raw)
        return {
            "ok": True,
            "active": bool(value.active),
            "process_id": int(value.process_id),
            "self_protected": bool(value.self_protected),
            "protection_mode": int(value.protection_mode),
            "protection_enabled": int(value.protection_mode) == PROTECTION_ENABLED,
            "control_locked": bool(value.control_locked),
            "unload_locked": bool(value.unload_locked),
            "control_rejected": int(value.control_rejected),
            "enable_rejected": int(value.enable_rejected),
            "handle_access_reduced": int(value.handle_access_reduced),
            "callback_status": int(value.callback_status),
            "protected_processes": int(value.protected_processes),
            "registry_blocked": int(value.registry_blocked),
            "ntstatus": 0,
            "error": "",
        }

    def kernel_self_protection_status(self) -> dict[str, Any]:
        """Read kernel-level self-protection status (anchor/sticky/control lock)."""
        raw = self._ioctl(IOCTL_GET_KERNEL_SELF_PROTECTION,
                          output_size=ctypes.sizeof(_KernelSelfProtectionOutput))
        return self._decode_kernel_self_protection(raw)

    def set_kernel_self_protection(self, enabled: bool, *,
                                   confirmed: bool = True) -> dict[str, Any]:
        """Enable/disable kernel-level self-protection for the calling process.

        Enabling anchors the caller process in the driver: handle access is
        stripped even if the generic list/mode is changed, destructive control
        IOCTLs are refused for other processes. This no longer changes the
        driver's unload entry point.
        """
        self._require_write("修改内核级自保护")
        flags = KERNEL_SELF_PROTECTION_FLAG_CONFIRMED if confirmed else 0
        request = _KernelSelfProtectionInput(1 if enabled else 0, flags)
        raw = self._ioctl(IOCTL_SET_KERNEL_SELF_PROTECTION, request,
                          output_size=ctypes.sizeof(_KernelSelfProtectionOutput))
        result = self._decode_kernel_self_protection(raw)
        if enabled and not result["active"]:
            result["ok"] = False
            result["error"] = "内核级自保护启用后未处于激活状态"
        return result

    def self_protection_status(self) -> dict[str, Any]:
        """Read the caller process' PPL-like protection bytes."""
        raw = self._ioctl(IOCTL_GET_SELF_PROTECTION,
                          output_size=ctypes.sizeof(_SelfProtectionOutput))
        if len(raw) < ctypes.sizeof(_SelfProtectionOutput):
            raise R0Error("内核自保护状态返回长度无效")
        value = _SelfProtectionOutput.from_buffer_copy(raw)
        return {
            "ok": int(value.ntstatus) == 0,
            "process_id": int(value.process_id),
            "protection": int(value.protection),
            "protection_hex": f"0x{int(value.protection):02X}",
            "signature_level": int(value.signature_level),
            "section_signature_level": int(value.section_signature_level),
            "applied": bool(value.applied),
            "ntstatus": int(value.ntstatus),
            "error": "" if int(value.ntstatus) == 0 else
                     f"自保护状态读取失败: NTSTATUS 0x{int(value.ntstatus):08X}",
        }

    def set_self_protection(self, enabled: bool, *,
                            confirmed: bool = True) -> dict[str, Any]:
        """Legacy API retained for callers, never sent to any driver build."""
        raise R0Error("实验性 self-PPL 已停用；句柄保护不是 PPL。", 50)

    def _decode_process_ppl(self, raw: bytes) -> dict[str, Any]:
        if len(raw) < ctypes.sizeof(_ProcessPplOutput):
            raise R0Error("进程 PPL 状态返回长度无效")
        value = _ProcessPplOutput.from_buffer_copy(raw)
        ntstatus = int(value.ntstatus)
        reason_code = int(value.reason)
        reason = PROCESS_PPL_REASON_NAMES.get(reason_code, f"unknown_{reason_code}")
        result = {
            "ok": ntstatus == 0,
            "process_id": int(value.process_id),
            "supported": bool(value.supported),
            "applied": bool(value.applied),
            "tracked": bool(value.tracked),
            "protection": int(value.protection),
            "protection_hex": f"0x{int(value.protection):02X}",
            "signature_level": int(value.signature_level),
            "section_signature_level": int(value.section_signature_level),
            "original_protection": int(value.original_protection),
            "original_signature_level": int(value.original_signature_level),
            "original_section_signature_level": int(
                value.original_section_signature_level),
            "ntstatus": ntstatus,
            "reason_code": reason_code,
            "reason": reason,
            "error": "" if ntstatus == 0 else
                     f"进程 PPL 操作失败: NTSTATUS 0x{ntstatus:08X} ({reason})",
        }
        return result

    def get_process_ppl(self, process_id: int) -> dict[str, Any]:
        """Query the PPL-like protection bytes/tracking state of one process."""
        pid = self._validate_pid(process_id)
        raw = self._ioctl(IOCTL_GET_PROCESS_PPL, _ProcessIdInput(pid),
                          output_size=ctypes.sizeof(_ProcessPplOutput))
        result = self._decode_process_ppl(raw)
        if not result["ok"]:
            result["error"] = f"进程 PPL 状态读取失败: NTSTATUS 0x{result['ntstatus']:08X} ({result['reason']})"
        return result

    def set_process_ppl(self, process_id: int, enabled: bool = True, *,
                        level: str = "antimalware",
                        confirmed: bool = True) -> dict[str, Any]:
        """The private OS patching interface is retired in both directions."""
        self._validate_pid(process_id)
        level_text = str(level or "antimalware").strip().lower()
        if level_text not in PROCESS_PPL_LEVELS:
            raise ValueError("PPL 等级仅支持 antimalware（PPL-like 反恶意软件签名者）")
        raise R0Error("实验性进程 PPL 修改已停用，不发送设置或清除请求。", 50)

    def _validate_pid(self, value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 0xFFFFFFFF:
            raise ValueError("PID 必须在 1 到 4294967295 之间")
        return value

    def add_key(self, key: str, subtree: bool = True,
                value: str | None = None) -> None:
        raw = str(key or "")
        key_text, inline_value = split_registry_path(raw)
        value_pattern = value if value is not None else inline_value
        if value_pattern:
            value_pattern = str(value_pattern).strip()
            if any(ch in value_pattern for ch in "*?["):
                raise ValueError("R0 值级规则暂只支持精确值名，不支持通配符")
        path = key_text if key_text.lower().startswith("\\registry\\") else \
            native_registry_path(key_text)
        self._require_write("添加注册表保护规则")
        self._ioctl(IOCTL_ADD_KEY,
                    _key_input(path, value_pattern,
                               PROTECT_SUBTREE if subtree else 0))

    def clear_keys(self) -> None:
        self._require_write("清空注册表保护规则")
        self._ioctl(IOCTL_CLEAR_KEYS, _ModeInput(0), 0)

    def add_process(self, image_path: str) -> None:
        text = os.path.abspath(str(image_path))
        if not os.path.isabs(text):
            raise ValueError("进程规则必须是绝对路径")
        self._require_write("添加进程阻止规则")
        self._ioctl(IOCTL_ADD_PROCESS, _path_input(text, 0))

    def clear_processes(self) -> None:
        self._require_write("清空进程阻止规则")
        self._ioctl(IOCTL_CLEAR_PROCESSES, _ModeInput(0), 0)

    def add_allow_process(self, image_path: str) -> None:
        text = str(image_path or "")
        native = text if text.lower().startswith("\\device\\") else dos_to_native_path(text)
        self._require_write("添加驱动放行进程")
        self._ioctl(IOCTL_ADD_ALLOW_PROCESS, _path_input(native, 0))

    def clear_allow_processes(self) -> None:
        self._require_write("清空驱动放行进程")
        self._ioctl(IOCTL_CLEAR_ALLOW_PROCESSES, _ModeInput(0), 0)

    def set_mode(self, mode: str) -> None:
        value = {"monitor": MODE_MONITOR, "block": MODE_BLOCK}.get(str(mode).lower())
        if value is None:
            raise ValueError("模式必须是 monitor 或 block")
        self._require_write("切换 monitor/block 模式")
        self._ioctl(IOCTL_SET_MODE, _ModeInput(value), 0)

    def set_driver_policy(self, block_names: Any, allow_names: Any = (),
                          enabled: bool = True) -> dict[str, Any]:
        """设置 BYOVD 驱动服务 ImagePath 策略（按 basename 匹配）。"""
        block = [str(item or "").strip() for item in (block_names or ())]
        allow = [str(item or "").strip() for item in (allow_names or ())]
        block = [item for item in block if item]
        allow = [item for item in allow if item]
        for item in block + allow:
            if "/" in item or "\\" in item:
                raise ValueError("驱动拦截名单只接受文件名，不接受路径")
            if len(item) >= DRIVER_NAME_CHARS:
                raise ValueError(f"驱动文件名过长（最多 {DRIVER_NAME_CHARS - 1} 字符）")
        if len(block) > MAX_DRIVER_RULES or len(allow) > MAX_DRIVER_RULES:
            raise ValueError(f"驱动拦截名单最多 {MAX_DRIVER_RULES} 条")
        data = _DriverPolicyInput()
        data.enabled = 1 if enabled else 0
        data.block_count = len(block)
        data.allow_count = len(allow)
        for index, name in enumerate(block):
            for offset, char in enumerate(name):
                data.block_names[index][offset] = char
        for index, name in enumerate(allow):
            for offset, char in enumerate(name):
                data.allow_names[index][offset] = char
        self._require_write("设置驱动加载拦截策略")
        self._ioctl(IOCTL_SET_DRIVER_POLICY, data, 0)
        return self.driver_policy()

    def set_driver_hashes(self, hashes: Any) -> dict[str, Any]:
        """设置 BYOVD SHA-256 哈希名单（每条 32 字节，无固定条数上限）。

        不超过 1024 条时继续走旧 ``0x81C``（兼容旧驱动）；更大的名单用
        ``0x81D`` 开始暂存、按 1016 条一批用 ``0x81E`` 追加到驱动分页池链表，
        最后用 ``0x81F`` 提交；提交时内核在独占锁内一次性切换到新表。上传
        中途失败不会清空旧名单。容量只受内核分页池/内存约束。
        """
        digests: list[bytes] = []
        seen: set[bytes] = set()
        for digest in hashes or ():
            value = bytes(digest)
            if len(value) != 32:
                raise ValueError("驱动哈希必须是 32 字节 SHA-256")
            if value not in seen:
                seen.add(value)
                digests.append(value)
        self._require_write("设置驱动哈希拦截名单")
        if len(digests) > DRIVER_HASH_LEGACY_MAX:
            begin = _DriverHashBeginInput()
            begin.total = len(digests)  # informational hint only
            self._ioctl(IOCTL_BEGIN_DRIVER_HASHES, begin, 0)
            for offset in range(0, len(digests), DRIVER_HASH_BATCH):
                chunk = digests[offset:offset + DRIVER_HASH_BATCH]
                batch = _DriverHashBatchInput()
                batch.count = len(chunk)
                for index, value in enumerate(chunk):
                    for byte_index, byte in enumerate(value):
                        batch.hashes[index][byte_index] = byte
                self._ioctl(IOCTL_ADD_DRIVER_HASHES, batch, 0)
            self._ioctl(IOCTL_COMMIT_DRIVER_HASHES, None, 0)
            return self.driver_policy()
        data = _DriverHashInput()
        data.count = len(digests)
        for index, value in enumerate(digests):
            for offset, byte in enumerate(value):
                data.hashes[index][offset] = byte
        self._ioctl(IOCTL_SET_DRIVER_HASHES, data, 0)
        return self.driver_policy()

    def clear_driver_hashes(self) -> dict[str, Any]:
        return self.set_driver_hashes([])

    def driver_policy(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_GET_DRIVER_POLICY,
                          output_size=ctypes.sizeof(_DriverPolicyStatus))
        value = _DriverPolicyStatus.from_buffer_copy(raw)
        return {
            "enabled": bool(value.enabled),
            "block_count": int(value.block_count),
            "allow_count": int(value.allow_count),
            "blocked_loads": int(value.blocked_loads),
            "max_rules": int(value.max_rules),
            "hash_count": int(value.hash_count),
            "hash_blocked": int(value.hash_blocked),
            "max_hashes": int(value.max_hashes),
        }

    # ------------------------------------------------------- boot-sector guard
    @staticmethod
    def _boot_mode_value(mode: Any) -> int:
        if isinstance(mode, bool):
            raise ValueError("boot guard mode must be off, monitor or block")
        if isinstance(mode, int):
            if mode not in (BOOT_MODE_OFF, BOOT_MODE_MONITOR, BOOT_MODE_BLOCK):
                raise ValueError("boot guard mode must be 0, 1 or 2")
            return mode
        if isinstance(mode, str):
            key = mode.strip().lower()
            if key in BOOT_MODES:
                return BOOT_MODES[key]
        raise ValueError("boot guard mode must be off, monitor or block")

    @staticmethod
    def _boot_status_dict(value: _BootGuardStatus) -> dict[str, Any]:
        names = {BOOT_MODE_OFF: "off", BOOT_MODE_MONITOR: "monitor",
                 BOOT_MODE_BLOCK: "block"}
        allow = [int(pid) for pid in value.allow_pids[:int(value.allow_count)]]
        return {
            "available": True,
            "can_enable": False,
            "disabled_reason": BOOT_GUARD_HOLD,
            "version": int(value.version),
            "mode": names.get(int(value.mode), f"unknown:{int(value.mode)}"),
            "active": bool(value.active),
            "protected_bytes": int(value.protected_bytes),
            "attached_disks": int(value.attached_disks),
            "max_disks": int(value.max_disks),
            "allow_count": int(value.allow_count),
            "queued_events": int(value.queued_events),
            "dropped_events": int(value.dropped_events),
            "observed": int(value.observed),
            "blocked": int(value.blocked),
            "last_error": int(value.last_error),
            "enable_pid": int(value.enable_pid),
            "allow_pids": allow,
        }

    @staticmethod
    def _decode_boot_struct(raw: bytes, cls: Any, label: str) -> Any:
        size = ctypes.sizeof(cls)
        if len(raw) < size:
            raise R0Error(f"启动引导保护 {label} 返回长度无效: {len(raw)} < {size}")
        return cls.from_buffer_copy(raw)

    def boot_guard_status(self) -> dict[str, Any]:
        raw = self._ioctl(IOCTL_GET_BOOT_GUARD,
                          output_size=ctypes.sizeof(_BootGuardStatus))
        return self._boot_status_dict(
            self._decode_boot_struct(raw, _BootGuardStatus, "状态"))

    def set_boot_guard(self, mode: Any = "monitor", *,
                       protected_bytes: int = 0,
                       allow_pids: Any = ()) -> dict[str, Any]:
        """Allow OFF only. Even monitor mode would attach a disk filter."""
        mode_value = self._boot_mode_value(mode)
        if isinstance(protected_bytes, bool) or not isinstance(protected_bytes, int):
            raise ValueError("protected_bytes must be an integer")
        if protected_bytes != 0 and not (
                BOOT_GUARD_MIN_PROTECTED_BYTES <= protected_bytes
                <= BOOT_GUARD_MAX_PROTECTED_BYTES):
            raise ValueError("protected_bytes must be 0 or 512..16777216")
        if allow_pids is None:
            allow_pids = ()
        pids: list[int] = []
        for raw_pid in allow_pids:
            if isinstance(raw_pid, bool) or not isinstance(raw_pid, int) \
                    or not 1 <= raw_pid < 0xFFFFFFFF:
                raise ValueError("allow_pids entries must be PID integers 1..4294967294")
            if raw_pid not in pids:
                pids.append(raw_pid)
        if len(pids) > MAX_BOOT_GUARD_ALLOW_PIDS:
            raise ValueError(f"allow_pids supports at most {MAX_BOOT_GUARD_ALLOW_PIDS} PIDs")
        if mode_value != BOOT_MODE_OFF:
            raise R0Error(BOOT_GUARD_HOLD, 50)  # ERROR_NOT_SUPPORTED, even on old drivers
        data = _BootGuardInput()
        data.mode = mode_value
        data.flags = 0
        data.protected_bytes = protected_bytes
        data.allow_count = len(pids)
        for index, pid in enumerate(pids):
            data.allow_pids[index] = pid
        self._require_write("设置 MBR/启动引导保护")
        raw = self._ioctl(IOCTL_SET_BOOT_GUARD, data,
                          output_size=ctypes.sizeof(_BootGuardStatus))
        return self._boot_status_dict(
            self._decode_boot_struct(raw, _BootGuardStatus, "设置"))

    def clear_boot_guard(self) -> dict[str, Any]:
        self._require_write("关闭 MBR/启动引导保护")
        raw = self._ioctl(IOCTL_CLEAR_BOOT_GUARD, None,
                          output_size=ctypes.sizeof(_BootGuardStatus))
        return self._boot_status_dict(
            self._decode_boot_struct(raw, _BootGuardStatus, "清除"))

    @staticmethod
    def _boot_event_dict(value: _BootEvent) -> dict[str, Any]:
        return {
            "time": int(value.time),
            "disk_index": int(value.disk_index),
            "operation": int(value.operation),
            "operation_name": BOOT_OPERATIONS.get(int(value.operation),
                                                  f"unknown:{int(value.operation)}"),
            "process_id": int(value.process_id),
            "blocked": bool(value.blocked),
            "data_length": int(value.data_length),
            "offset": int(value.offset),
            "length": int(value.length),
        }

    def read_boot_event(self) -> dict[str, Any] | None:
        self._require_write("读取并移除启动区保护事件")
        raw = self._ioctl(IOCTL_GET_BOOT_EVENT,
                          output_size=ctypes.sizeof(_BootEvent))
        if not raw:
            return None
        return self._boot_event_dict(
            self._decode_boot_struct(raw, _BootEvent, "事件"))

    def drain_boot_events(self, limit: int = MAX_BOOT_EVENTS) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for _ in range(max(0, min(int(limit), MAX_BOOT_EVENTS))):
            item = self.read_boot_event()
            if item is None:
                break
            items.append(item)
        return items

    def clear_boot_events(self) -> None:
        self._require_write("清空启动区保护事件队列")
        self._ioctl(IOCTL_CLEAR_BOOT_EVENTS, None, 0)

    def read_event(self) -> dict[str, Any] | None:
        self._require_write("读取并移除驱动事件")
        raw = self._ioctl(IOCTL_GET_EVENT, output_size=ctypes.sizeof(_Event))
        if not raw:
            return None
        value = _Event.from_buffer_copy(raw)
        return _event_dict(value)

    def drain_events(self, limit: int = MAX_EVENTS) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for _ in range(max(0, min(int(limit), 4096))):
            item = self.read_event()
            if item is None:
                break
            items.append(item)
        return items

    def clear_events(self) -> None:
        self._require_write("清空驱动事件队列")
        self._ioctl(IOCTL_CLEAR_EVENTS, _ModeInput(0), 0)

    def shred_file(self, path: str, *, passes: int = 3,
                   max_bytes: int = 0) -> dict[str, Any]:
        """Legacy ABI only; the transport rejects this request before device I/O."""
        self._require_write("通过内核粉碎文件")
        if isinstance(passes, bool) or not isinstance(passes, int) or not (
                1 <= passes <= SHRED_MAX_PASSES):
            raise ValueError("passes 必须是 1 到 7 的整数")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
            raise ValueError("max_bytes 必须是非负整数")
        raw = os.fspath(path) if path is not None else ""
        if not isinstance(raw, str) or not raw:
            raise ValueError("路径不能为空")
        if len(raw) < 4 or not raw[0].isalpha() or raw[1:3] != ":\\":
            raise ValueError("R0 粉碎只接受绝对本地盘符路径（例如 C:\\dir\\file）")
        if ":" in raw[2:]:
            raise ValueError("R0 粉碎不接受备用数据流或设备路径")
        if "\x00" in raw or "\n" in raw or "\r" in raw:
            raise ValueError("路径包含非法字符")
        encoded = raw.encode("utf-16-le")
        chars = len(encoded) // 2
        if chars >= MAX_PATH_CHARS:
            raise ValueError(f"路径过长（最多 {MAX_PATH_CHARS - 1} 个 UTF-16 单元）")

        request = _ShredInput()
        request.size = ctypes.sizeof(_ShredInput)
        request.flags = 0
        request.passes = passes
        request.path_chars = chars
        request.max_bytes = int(max_bytes)
        request.reserved = 0
        request.reserved2 = 0
        _write_wide_array(ctypes.addressof(request) + _ShredInput.path.offset,
                          raw, MAX_PATH_CHARS)
        raw_out = self._ioctl(IOCTL_SHRED_FILE, request,
                              output_size=ctypes.sizeof(_ShredOutput))
        if len(raw_out) < ctypes.sizeof(_ShredOutput):
            raise R0Error("内核粉碎返回长度无效")
        value = _ShredOutput.from_buffer_copy(raw_out)
        ntstatus = int(value.ntstatus)
        flags = int(value.flags)
        nt_ok = ntstatus == 0
        # 文件系统删除在 IOCTL 返回前已经发生（POSIX）或随最后一个句柄关闭发生；
        # 以目录项是否真正消失作为成功标准，避免把“仅置删除标记”误报为已删除。
        exists = os.path.lexists(raw)
        deleted_flag = bool(flags & (SHRED_FLAG_DELETED | SHRED_FLAG_DELETE_PENDING))
        deleted = bool(nt_ok and deleted_flag and not exists)
        delete_pending = bool(nt_ok and exists and (flags & SHRED_FLAG_DELETE_PENDING))
        error = ""
        if not deleted:
            if not nt_ok:
                hint = SHRED_NTSTATUS_HINTS.get(ntstatus, "")
                error = f"内核粉碎失败: NTSTATUS 0x{ntstatus:08X}" + (f"（{hint}）" if hint else "")
            elif exists:
                error = "内核已置删除标记，但文件仍存在（可能被其他句柄映射或占用）"
            else:
                error = "内核未确认删除目录项"
        return {
            "ok": deleted,
            "deleted": deleted,
            "delete_pending": delete_pending,
            "ntstatus": ntstatus,
            "flags": flags,
            "passes_completed": int(value.passes_completed),
            "file_size": int(value.file_size),
            "bytes_written": int(value.bytes_written),
            "overwritten": bool(flags & SHRED_FLAG_OVERWRITTEN),
            "truncated": bool(flags & SHRED_FLAG_TRUNCATED),
            "fallback_disposition": bool(flags & SHRED_FLAG_FALLBACK_DISPOSITION),
            "error": error,
        }


def open_control(device: str = DEFAULT_DEVICE) -> R0Client:
    """Open read-write; fall back to a read-only handle for status queries."""
    client = R0Client(device)
    try:
        return client.open()
    except R0Error:
        client.close()
    return R0Client(device, read_only=True).open()


def _probe_connection(client: R0Client) -> dict[str, Any]:
    info = client.version()
    callbacks: dict[str, bool] = {}
    errors: dict[str, str] = {}
    # A read-only handle may diagnose registrations, never configure them.
    if not readiness_error({**info, "read_only": False}):
        for channel, method, field in (
            ("object", "protection_status", "object_callbacks_registered"),
            ("process", "process_audit_status", "callback_registered"),
            ("image", "image_audit_status", "callback_registered"),
            ("thread", "thread_audit_status", "callback_registered"),
        ):
            try:
                callbacks[channel] = getattr(client, method)().get(field) is True
            except Exception as exc:  # One unverified channel must not hide the version or the rest.
                callbacks[channel] = False
                errors[channel] = f"{type(exc).__name__}: {exc}"
    error = readiness_error(info)
    if not error and not all(callbacks.values()):
        error = "内核回调未就绪：" + "、".join(k for k, ok in callbacks.items() if not ok)
    return {**info, "callbacks": callbacks, "callback_errors": errors,
            "ready": not error, "error": error}


def probe(device: str = DEFAULT_DEVICE) -> dict[str, Any]:
    """Return availability/version without raising when the driver is absent."""
    admin_error = ""
    client = R0Client(device)
    try:
        client.open()
        info = _probe_connection(client)
        return {**info, "available": True, "read_only": False, "device": device}
    except Exception as exc:  # noqa: BLE001 - probe must never break the GUI
        admin_error = f"{type(exc).__name__}: {exc}"
    finally:
        client.close()
    client = R0Client(device, read_only=True)
    try:
        client.open()
        info = _probe_connection(client)
        return {**info, "available": True, "read_only": True, "device": device,
                "admin_error": admin_error}
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "ready": False, "device": device, "read_only": False,
                "error": f"{type(exc).__name__}: {exc}", "admin_error": admin_error}
    finally:
        client.close()


def wait_for_device(timeout: float = 2.0, device: str = DEFAULT_DEVICE) -> dict[str, Any]:
    """Small retry helper for service start, not a security boundary."""
    deadline = time.monotonic() + max(0.0, timeout)
    last = probe(device)
    while not last.get("available") and time.monotonic() < deadline:
        time.sleep(0.1)
        last = probe(device)
    return last

"""Small Windows security helpers for the Partner Loader pipe."""
from __future__ import annotations

import ctypes
import hashlib
import os
from ctypes import wintypes

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_OPEN_PROCESS = ctypes.WinDLL("kernel32", use_last_error=True)
_OPEN_PROCESS.OpenProcess.restype = wintypes.HANDLE
_OPEN_PROCESS.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_OPEN_PROCESS.QueryFullProcessImageNameW.restype = wintypes.BOOL
_OPEN_PROCESS.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
]
_OPEN_PROCESS.CloseHandle.argtypes = [wintypes.HANDLE]
_OPEN_PROCESS.CloseHandle.restype = wintypes.BOOL
_OPEN_PROCESS.GetProcessTimes.restype = wintypes.BOOL
_OPEN_PROCESS.GetProcessTimes.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME),
    ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME),
]


def _filetime_to_int(value: wintypes.FILETIME) -> int:
    return (int(value.dwHighDateTime) << 32) | int(value.dwLowDateTime)


def process_create_time(process_id: int) -> int | None:
    """Return the Windows FILETIME creation stamp of ``process_id``.

    ``0`` means the process does not exist or cannot be queried.  The stamp is
    used to reject PID-reuse when a partner declares a process for protection
    or when the loader restores declarations after a restart.
    """
    if os.name != "nt" or not isinstance(process_id, int) or process_id <= 0:
        return None
    handle = _OPEN_PROCESS.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(process_id))
    if not handle:
        return None
    try:
        creation = wintypes.FILETIME()
        exit_time = wintypes.FILETIME()
        kernel = wintypes.FILETIME()
        user = wintypes.FILETIME()
        ok = _OPEN_PROCESS.GetProcessTimes(
            handle, ctypes.byref(creation), ctypes.byref(exit_time),
            ctypes.byref(kernel), ctypes.byref(user),
        )
        if not ok:
            return None
        value = _filetime_to_int(creation)
        return value or None
    finally:
        _OPEN_PROCESS.CloseHandle(handle)


def process_image_path(process_id: int) -> str | None:
    if os.name != "nt" or process_id <= 0:
        return None
    handle = _OPEN_PROCESS.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(process_id))
    if not handle:
        return None
    try:
        size = wintypes.DWORD(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        ok = _OPEN_PROCESS.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size))
        return buffer.value if ok else None
    finally:
        _OPEN_PROCESS.CloseHandle(handle)


def process_sha256(process_id: int) -> str | None:
    path = process_image_path(process_id)
    if not path:
        return None
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None
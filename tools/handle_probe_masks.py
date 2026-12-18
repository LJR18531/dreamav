"""Probe OpenProcess with several access masks and report results."""
from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

MASKS = [
    ("terminate", 0x0001),
    ("query_limited", 0x1000),
    ("query_info", 0x0400),
    ("vm_write", 0x0020),
    ("all_access", 0x1F0FFF),
    ("terminate_query", 0x0001 | 0x1000),
]


def main() -> int:
    pid = int(sys.argv[1])
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    for label, access in MASKS:
        handle = kernel32.OpenProcess(access, False, pid)
        if handle:
            print(f"{label}: opened handle={handle} access=0x{access:04X}")
            kernel32.CloseHandle(handle)
        else:
            error = ctypes.get_last_error()
            print(f"{label}: denied err={error} {ctypes.FormatError(error).strip()} "
                  f"access=0x{access:04X}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

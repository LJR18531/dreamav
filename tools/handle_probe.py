"""Probe whether this (non-elevated) process can open another process for termination."""
from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: handle_probe.py <pid>")
        return 2
    pid = int(sys.argv[1])
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    results = {}
    for label, access in (("terminate", PROCESS_TERMINATE),
                          ("query_limited", PROCESS_QUERY_LIMITED_INFORMATION)):
        handle = kernel32.OpenProcess(access, False, pid)
        if handle:
            results[label] = {"opened": True, "handle": int(handle)}
            kernel32.CloseHandle(handle)
        else:
            error = ctypes.get_last_error()
            results[label] = {"opened": False, "error": error,
                              "error_text": ctypes.FormatError(error).strip()}
    print(results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

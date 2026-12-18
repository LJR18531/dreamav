"""Open PROCESS_TERMINATE and actually attempt TerminateProcess (effective-access test)."""
from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

PROCESS_TERMINATE = 0x0001


def main() -> int:
    pid = int(sys.argv[1])
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    handle = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not handle:
        error = ctypes.get_last_error()
        print(f"OPEN_DENIED err={error} {ctypes.FormatError(error).strip()}")
        return 0
    ok = kernel32.TerminateProcess(handle, 0)
    if ok:
        print("TERMINATE_SUCCEEDED (protection ineffective)")
    else:
        error = ctypes.get_last_error()
        print(f"TERMINATE_DENIED err={error} {ctypes.FormatError(error).strip()} "
              f"(handle opened, effective access stripped)")
    kernel32.CloseHandle(handle)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

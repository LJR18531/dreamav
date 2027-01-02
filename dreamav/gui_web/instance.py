"""One desktop backend per interactive Windows session. CLI workers never enter here."""
from __future__ import annotations

import ctypes
import os
from contextlib import contextmanager
from ctypes import wintypes


class DesktopInstance:
    def __init__(self, kernel=None, event=None, event_name=""):
        self.kernel = kernel
        self.event = event
        self.event_name = event_name

    def activation_pending(self) -> bool:
        return bool(self.event and self.kernel.WaitForSingleObject(self.event, 0) == 0)


@contextmanager
def single_desktop(*, check: bool = False):
    if os.name != "nt":
        yield DesktopInstance()
        return
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    for name, result, args in (
        ("CreateEventW", wintypes.HANDLE, [wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]),
        ("CreateMutexW", wintypes.HANDLE, [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]),
        ("WaitForSingleObject", wintypes.DWORD, [wintypes.HANDLE, wintypes.DWORD]),
        ("SetEvent", wintypes.BOOL, [wintypes.HANDLE]),
        ("ReleaseMutex", wintypes.BOOL, [wintypes.HANDLE]),
        ("CloseHandle", wintypes.BOOL, [wintypes.HANDLE]),
    ):
        fn = getattr(k, name)
        fn.argtypes, fn.restype = args, result
    # Local\ is session-scoped, not machine-wide. Do not require SeCreateGlobalPrivilege.
    name = r"Local\DreamAV.Desktop.v1" + (".UiCheck" if check else "")
    event_name = name + ".Show"
    # Create first so a second click cannot race the host's event registration.
    # The auto-reset event retains one wakeup even while Python is importing.
    event = k.CreateEventW(None, False, False, event_name)
    if not event:
        raise ctypes.WinError(ctypes.get_last_error())
    mutex = None
    owned = False
    try:
        mutex = k.CreateMutexW(None, False, name)
        if not mutex:
            raise ctypes.WinError(ctypes.get_last_error())
        result = k.WaitForSingleObject(mutex, 0)
        if result == 258:  # WAIT_TIMEOUT: another backend owns the mutex
            if not k.SetEvent(event):
                raise ctypes.WinError(ctypes.get_last_error())
            yield None
        elif result in (0, 0x80):  # WAIT_OBJECT_0 / WAIT_ABANDONED
            owned = True
            yield DesktopInstance(k, event, event_name)
        else:
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        if owned:
            k.ReleaseMutex(mutex)
        if mutex:
            k.CloseHandle(mutex)
        k.CloseHandle(event)

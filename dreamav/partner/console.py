"""Windows console control-event hardening for the Partner Loader.

``serve`` must never lose active protection because another process sends a
console control event (``GenerateConsoleCtrlEvent(CTRL_C_EVENT/CTRL_BREAK_EVENT)``
after ``AttachConsole`` or closing a console window).  Installing a top-level
``SetConsoleCtrlHandler`` that returns TRUE for every event makes Ctrl+C,
Ctrl+Break, console close/logoff/shutdown requests no-ops for this process.
Graceful shutdown is intentionally available only through the authenticated
``system.shutdown`` protocol request (or the local ``shutdown`` helper CLI).
"""
from __future__ import annotations

import ctypes
import os
from typing import Any

_handler_ref: tuple[Any, Any] | None = None


def install_ignore_console_control_events() -> bool:
    """Ignore all Windows console control events for the current process.

    Returns True on Windows after the handler is installed, False on
    non-Windows hosts.  Raises OSError if Windows rejects the handler.
    """
    global _handler_ref
    if os.name != "nt":
        return False
    if _handler_ref is not None:
        return True
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handler_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

    def _ignore_console_ctrl(_event_type: int) -> bool:
        # CTRL_C_EVENT(0), CTRL_BREAK_EVENT(1), CTRL_CLOSE_EVENT(2),
        # CTRL_LOGOFF_EVENT(5), CTRL_SHUTDOWN_EVENT(6): all handled/ignored.
        return True

    handler = handler_type(_ignore_console_ctrl)
    kernel32.SetConsoleCtrlHandler.argtypes = [handler_type, wintypes.BOOL]
    kernel32.SetConsoleCtrlHandler.restype = wintypes.BOOL
    if not kernel32.SetConsoleCtrlHandler(handler, True):
        raise OSError(ctypes.get_last_error(), "SetConsoleCtrlHandler failed")
    # Keep both the DLL object and callback alive for the process lifetime.
    _handler_ref = (kernel32, handler)
    return True
"""Read-only WESP environment probe.

Does not call the privileged registration path unless explicitly asked by the
caller; this function only checks files, OS build, admin state and DLL exports.
"""

from __future__ import annotations

import ctypes
import os
import platform
from pathlib import Path
from typing import Any

from ..elevation import is_admin


def _version_string() -> str:
    try:
        return platform.version()
    except Exception:  # noqa: BLE001
        return ""


def probe(check_registry: bool = False) -> dict[str, Any]:
    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    dll = root / "System32" / "espclient.dll"
    driver = root / "System32" / "drivers" / "wesp.sys"
    result: dict[str, Any] = {
        "ok": True,
        "installed": dll.is_file() and driver.is_file(),
        "dll": str(dll) if dll.is_file() else "",
        "driver": str(driver) if driver.is_file() else "",
        "windows": _version_string(),
        "admin": bool(is_admin()),
        "test_mode": False,
        "loadable": False,
        "registered_clients": [],
        "error": "",
    }
    if not result["installed"]:
        result["error"] = "本机没有 espclient.dll / wesp.sys"
        return result
    try:
        win = ctypes.windll.kernel32
        build = ctypes.c_uint32()
        # RtlGetVersion is not exported; read build via registry less reliably.
        # Keep this field optional and avoid requiring admin.
        result["build"] = ""
        result["test_mode"] = False
        api = __import__("dreamav.wesp.api", fromlist=["WespApi"]).WespApi()
        required = [
            "EspRegisterClient", "EspConnectClient", "EspCreateEventQueue",
            "EspConnectEventQueueWithCallback", "EspCreateRule",
            "EspUpdateRules", "EspAllocateEventNotification",
            "EspArmEventNotification", "EspCompleteEventNotification",
        ]
        missing = [name for name in required if getattr(api._dll, name, None) is None]
        result["loadable"] = not missing
        result["exports_missing"] = missing
        if check_registry and result["admin"]:
            result["registered_clients"] = api.enumerate_clients()
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result

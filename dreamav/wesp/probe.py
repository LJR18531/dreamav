"""Read-only WESP environment probe.

Does not call the privileged registration path unless explicitly asked by the
caller; this function only checks files, OS build, admin state and DLL exports.
"""

from __future__ import annotations

import ctypes
import os
import platform
import sys
from pathlib import Path
from typing import Any

from ..elevation import is_admin
from .tagging import (debug_tagging_status, ifeo_wesp_permissions,
                      pe_has_integrity_check, preview_build_supported,
                      token_wesp_claim, windows_build_info)


def _version_string() -> str:
    try:
        info = windows_build_info()
        if info.get("full"):
            return f"10.0.{info['full']}"
        return platform.version()
    except Exception:  # noqa: BLE001
        return ""


def _test_signing_enabled() -> bool:
    """Read CodeIntegrityOptions via NtQuerySystemInformation (no admin needed)."""
    try:
        ntdll = ctypes.WinDLL("ntdll")
        buffer = (ctypes.c_uint32 * 2)()
        returned = ctypes.c_uint32(0)
        status = int(ntdll.NtQuerySystemInformation(
            103, ctypes.byref(buffer), ctypes.sizeof(buffer), ctypes.byref(returned)))
        return status == 0 and bool(int(buffer[1]) & 0x00000002)
    except Exception:  # noqa: BLE001
        return False


def probe(check_registry: bool = False) -> dict[str, Any]:
    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    dll = root / "System32" / "espclient.dll"
    driver = root / "System32" / "drivers" / "wesp.sys"
    build_info = windows_build_info()
    result: dict[str, Any] = {
        "ok": True,
        "installed": dll.is_file() and driver.is_file(),
        "dll": str(dll) if dll.is_file() else "",
        "driver": str(driver) if driver.is_file() else "",
        "windows": _version_string(),
        "build": build_info.get("full", ""),
        "preview_build_supported": preview_build_supported(build_info),
        "admin": bool(is_admin()),
        "test_mode": _test_signing_enabled(),
        "loadable": False,
        "registered_clients": [],
        "error": "",
    }
    if not result["installed"]:
        result["error"] = "本机没有 espclient.dll / wesp.sys"
        return result
    try:
        api = __import__("dreamav.wesp.api", fromlist=["WespApi"]).WespApi()
        coverage = api.export_coverage()
        result["exports"] = {key: coverage[key] for key in ("required", "available")}
        result["exports_missing"] = coverage["missing"]
        result["loadable"] = not coverage["missing"]
        try:
            result["debug_tagging"] = {
                "integrity_check": pe_has_integrity_check(sys.executable),
                "ifeo_wesp_permissions": ifeo_wesp_permissions(Path(sys.executable).name),
                "token_claim_found": bool(token_wesp_claim().get("found")),
                "permission": debug_tagging_status().get("effective_debug_permission"),
                "ready": debug_tagging_status().get("ready"),
            }
        except Exception as exc:  # noqa: BLE001
            result["debug_tagging"] = {"error": f"{type(exc).__name__}: {exc}"}
        if check_registry and result["admin"]:
            result["registered_clients"] = api.enumerate_clients()
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result

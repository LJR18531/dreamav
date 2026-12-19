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

WINDOWS_11_MIN_BUILD = 22000
WESP_REQUIREMENT_TEXT = (
    "WESP 仅支持 Windows 11 25H2/26H2 预览版"
    "（26200.9818 / 26300.9818 及以上构建）"
)


def windows_below_11(build_info: dict[str, Any] | None = None) -> bool:
    """Return True on Windows 10/8/7 (NT build below 22000) and similar older systems."""
    info = build_info or windows_build_info()
    try:
        build = int(info.get("build") or 0)
    except (TypeError, ValueError):
        return False
    return 0 < build < WINDOWS_11_MIN_BUILD


def _below_windows_11_message(build_info: dict[str, Any]) -> str:
    build = build_info.get("build") or ""
    version = f"Windows 10 或更早版本（构建 {build}）" if build else "Windows 10 或更早版本"
    return f"当前系统低于 Windows 11，WESP 不可用：{version}不支持 WESP；{WESP_REQUIREMENT_TEXT}"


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
    below_win11 = windows_below_11(build_info)
    result: dict[str, Any] = {
        "ok": True,
        "installed": dll.is_file() and driver.is_file(),
        "dll": str(dll) if dll.is_file() else "",
        "driver": str(driver) if driver.is_file() else "",
        "windows": _version_string(),
        "build": build_info.get("full", ""),
        "os_supported": not below_win11,
        "os_below_windows_11": below_win11,
        "requires_windows_11": True,
        "preview_build_supported": preview_build_supported(build_info),
        "admin": bool(is_admin()),
        "test_mode": _test_signing_enabled(),
        "loadable": False,
        "registered_clients": [],
        "reason": "",
        "error": "",
    }
    if below_win11:
        result["reason"] = "wesp_requires_windows_11"
        result["error"] = _below_windows_11_message(build_info)
        return result
    if not result["installed"]:
        result["reason"] = "wesp_runtime_missing"
        result["error"] = (
            "本机没有 WESP 运行时（espclient.dll / wesp.sys）；" + WESP_REQUIREMENT_TEXT
        )
        return result
    try:
        api = __import__("dreamav.wesp.api", fromlist=["WespApi"]).WespApi()
        coverage = api.export_coverage()
        result["exports"] = {key: coverage[key] for key in ("required", "available")}
        result["exports_missing"] = coverage["missing"]
        result["loadable"] = bool(not coverage["missing"] and result["preview_build_supported"])
        if not result["preview_build_supported"]:
            result["reason"] = "wesp_preview_build_required"
            result["error"] = (
                f"当前 Windows 11 构建 {result['build'] or build_info.get('build') or '未知'} "
                f"不在 WESP 支持的预览版范围内；{WESP_REQUIREMENT_TEXT}"
            )
        elif coverage["missing"]:
            result["reason"] = "wesp_exports_missing"
            result["error"] = (
                f"WESP 运行时导出不完整（缺少 {len(coverage['missing'])} 个导出）；"
                + WESP_REQUIREMENT_TEXT
            )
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
        result["reason"] = "wesp_probe_failed"
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result

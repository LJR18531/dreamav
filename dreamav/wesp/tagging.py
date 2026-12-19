"""Read-only diagnostics for WESP debug process tagging (预览版文档 § 调试进程标记).

Production WESP permissions are granted by Microsoft's code-signing / EKU
policy.  In isolated test machines the documented test hook is the per-image
IFEO ``WespPermissions`` REG_DWORD plus a token claim ``WESP://Permission``.
This module only inspects state; it never writes IFEO, BCD or token claims.
"""

from __future__ import annotations

import ctypes
import os
import struct
import sys
from ctypes import wintypes
from pathlib import Path
from typing import Any

WESP_CLAIM_NAME = "WESP://Permission"
WESP_CLAIM_SIZE = 16
WESP_CLAIM_VERSION = 1
WESP_PERMISSION_MONITOR = 0x01
TOKEN_QUERY = 0x0008
TOKEN_SECURITY_ATTRIBUTES_INFORMATION_CLASS = 39
CLAIM_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING = 4


def parse_wesp_claim(data: bytes) -> dict[str, int] | None:
    """Decode the 16-byte little-endian WESP_CLAIMS_V1 token claim."""
    if len(data) != WESP_CLAIM_SIZE:
        return None
    version, permissions, debug_attributes, reserved = struct.unpack("<IIII", data)
    return {"version": version, "permissions": permissions,
            "debug_attributes": debug_attributes, "reserved": reserved,
            "valid_version": version == WESP_CLAIM_VERSION}


def pe_has_integrity_check(path: str | Path) -> bool:
    """Return whether the PE image has IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY."""
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return False
    try:
        if len(raw) < 0x40 or raw[:2] != b"MZ":
            return False
        pe_offset = struct.unpack_from("<I", raw, 0x3C)[0]
        if raw[pe_offset:pe_offset + 4] != b"PE\0\0":
            return False
        optional = pe_offset + 24
        magic = struct.unpack_from("<H", raw, optional)[0]
        if magic not in (0x10B, 0x20B):
            return False
        dll_characteristics = struct.unpack_from("<H", raw, optional + 0x46)[0]
        return bool(dll_characteristics & 0x0080)
    except (struct.error, IndexError):
        return False


def ifeo_wesp_permissions(image_name: str | None = None) -> dict[str, Any]:
    """Read HKLM IFEO WespPermissions for an image file name (read-only)."""
    name = image_name or Path(sys.executable).name
    key_path = (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution "
                rf"Options\{name}")
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            value, value_type = winreg.QueryValueEx(key, "WespPermissions")
        return {"image": name, "value": int(value),
                "type": "REG_DWORD" if value_type == 4 else str(value_type)}
    except (OSError, ImportError, ValueError):
        return {"image": name, "value": None, "type": None}


def _safe_read(address: int, size: int) -> bytes:
    """Read memory from the current process without raising an access violation."""
    if not address or size <= 0 or size > 0x100000:
        return b""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                           ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL
    buffer = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(wintypes.HANDLE(int(kernel32.GetCurrentProcess())),
                                    ctypes.c_void_p(address), buffer, size, ctypes.byref(read))
    return buffer.raw[:read.value] if ok else b""


def _safe_wstring(address: int, max_chars: int = 512) -> str:
    if not address or address < 0x10000:
        return ""
    chars: list[str] = []
    chunk = 64
    offset = 0
    while len(chars) < max_chars:
        raw = _safe_read(address + offset * 2, chunk * 2)
        if not raw:
            return ""
        for index in range(0, len(raw) - 1, 2):
            code = raw[index] | (raw[index + 1] << 8)
            if code == 0:
                return "".join(chars)
            chars.append(chr(code))
            if len(chars) >= max_chars:
                break
        offset += chunk
    return "".join(chars)


def _read_process_token_claims(process_handle: int | None = None) -> dict[str, Any]:
    """Read TokenSecurityAttributes (class 39) and decode WESP://Permission."""
    result: dict[str, Any] = {"found": False, "claim": None, "attributes": [],
                              "error": ""}
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    token = wintypes.HANDLE()
    if process_handle is None:
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        process_handle = int(kernel32.GetCurrentProcess())
    if not advapi32.OpenProcessToken(wintypes.HANDLE(process_handle), TOKEN_QUERY,
                                     ctypes.byref(token)):
        result["error"] = f"OpenProcessToken failed: {ctypes.get_last_error()}"
        return result
    try:
        size = wintypes.DWORD(0)
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD)]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.GetTokenInformation(token, TOKEN_SECURITY_ATTRIBUTES_INFORMATION_CLASS,
                                     None, 0, ctypes.byref(size))
        if not size.value:
            result["error"] = (f"GetTokenInformation size failed: "
                               f"{ctypes.get_last_error()}")
            return result
        raw = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(token,
                                            TOKEN_SECURITY_ATTRIBUTES_INFORMATION_CLASS,
                                            raw, size.value, ctypes.byref(size)):
            result["error"] = (f"GetTokenInformation failed: "
                               f"{ctypes.get_last_error()}")
            return result
        # TOKEN_SECURITY_ATTRIBUTES_INFORMATION (x64):
        # ULONG Version @0, ULONG Reserved @4, ULONG AttributeCount @8,
        # padding @12, PVOID pAttributeV1 @16.
        header = raw.raw[:24]
        if len(header) < 24:
            return result
        version = struct.unpack_from("<I", header, 0)[0]
        count = struct.unpack_from("<I", header, 8)[0]
        pointer = struct.unpack_from("<Q", header, 16)[0]
        result["version"] = version
        if not pointer or count > 1024:
            return result
        entries = _safe_read(pointer, count * 32)
        for index in range(count):
            blob = entries[index * 32:(index + 1) * 32]
            if len(blob) < 32:
                break
            # CLAIM_SECURITY_ATTRIBUTE_V1 (x64): Name @0, ValueType @8,
            # Flags @12, ValueCount @16, padding @20, Values @24.
            name_ptr = struct.unpack_from("<Q", blob, 0)[0]
            value_type = struct.unpack_from("<H", blob, 8)[0]
            value_count = struct.unpack_from("<I", blob, 16)[0]
            values_ptr = struct.unpack_from("<Q", blob, 24)[0]
            name = _safe_wstring(name_ptr) if name_ptr else ""
            if not name:
                continue
            result["attributes"].append(name)
            if name != WESP_CLAIM_NAME:
                continue
            result["found"] = True
            if value_type != CLAIM_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING or not values_ptr:
                continue
            # Values is an array of CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING:
            # PBYTE pValue @0, DWORD Length @8 (size 16 on x64).
            value_array = _safe_read(values_ptr, min(int(value_count), 8) * 16)
            for value_index in range(len(value_array) // 16):
                item = value_array[value_index * 16:(value_index + 1) * 16]
                data_ptr, data_len = struct.unpack_from("<QI", item, 0)
                if data_ptr and data_len == WESP_CLAIM_SIZE:
                    claim = parse_wesp_claim(_safe_read(data_ptr, data_len))
                    if claim is not None:
                        result["claim"] = claim
                        break
            break
    finally:
        kernel32.CloseHandle(token)
    return result


def token_wesp_claim() -> dict[str, Any]:
    try:
        return _read_process_token_claims()
    except (OSError, ValueError) as exc:
        return {"found": False, "claim": None, "attributes": [], "error": str(exc)}


def windows_build_info() -> dict[str, Any]:
    """Read the real NT build/UBR (not manifest-dependent platform.version)."""
    info = {"major": 0, "minor": 0, "build": 0, "ubr": 0, "full": ""}
    try:
        class OSVERSIONINFOW(ctypes.Structure):
            _fields_ = [("dwOSVersionInfoSize", wintypes.DWORD),
                        ("dwMajorVersion", wintypes.DWORD),
                        ("dwMinorVersion", wintypes.DWORD),
                        ("dwBuildNumber", wintypes.DWORD),
                        ("dwPlatformId", wintypes.DWORD),
                        ("szCSDVersion", wintypes.WCHAR * 128)]

        ntdll = ctypes.WinDLL("ntdll")
        version = OSVERSIONINFOW()
        version.dwOSVersionInfoSize = ctypes.sizeof(version)
        status = int(ntdll.RtlGetVersion(ctypes.byref(version)))
        if status == 0:
            info.update(major=int(version.dwMajorVersion),
                        minor=int(version.dwMinorVersion),
                        build=int(version.dwBuildNumber))
    except (OSError, ValueError):
        pass
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
            build = winreg.QueryValueEx(key, "CurrentBuildNumber")[0]
            ubr = int(winreg.QueryValueEx(key, "UBR")[0])
            info["build"] = int(build)
            info["ubr"] = ubr
    except (OSError, ImportError, ValueError):
        pass
    if info["build"]:
        info["full"] = f"{info['build']}.{info['ubr']}"
    return info


def preview_build_supported(build_info: dict[str, Any] | None = None) -> bool:
    """Documented WESP preview builds: 25H2 26200.9818 / 26H2 26300.9818."""
    info = build_info or windows_build_info()
    build = int(info.get("build") or 0)
    ubr = int(info.get("ubr") or 0)
    if build == 26200:
        return ubr >= 9818
    if build == 26300:
        return ubr >= 9818
    return build > 26300


def debug_tagging_status(image_path: str | Path | None = None) -> dict[str, Any]:
    """Summarise debug-process-tagging prerequisites for the current process."""
    exe = str(image_path or sys.executable)
    build = windows_build_info()
    claim = token_wesp_claim()
    ifeo = ifeo_wesp_permissions(Path(exe).name)
    integrity = pe_has_integrity_check(exe)
    permission = None
    if isinstance(claim.get("claim"), dict):
        permission = claim["claim"].get("permissions")
    return {
        "build": build,
        "preview_build_supported": preview_build_supported(build),
        "executable": exe,
        "integrity_check": integrity,
        "ifeo_wesp_permissions": ifeo,
        "token_claim": claim,
        "effective_debug_permission": permission,
        "ready": bool(integrity and permission is not None
                      and (permission & WESP_PERMISSION_MONITOR)),
    }
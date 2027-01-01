"""快速读取 PE 版本信息里的 CompanyName（只读资源段，不读整个文件）。

用途：系统进程/启动项里成千上万个模块，按“公司名是否可信”做扫描优先级排序。
刻意**不做签名校验**——WinVerifyTrust 单文件实测约 0.2 秒，几千个模块会拖垮解析；
签名校验仍由扫描引擎在真正扫到文件时做。公司名只作为“先扫谁”的启发式证据。

缓存键 = (绝对路径, 文件大小, mtime_ns)，文件变了会自动失效。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import struct
import threading
from collections import OrderedDict

_MAX_CACHE = 8192
_cache: OrderedDict[tuple[str, int, int], str] = OrderedDict()
_lock = threading.Lock()

_version = ctypes.WinDLL("version", use_last_error=True)
_version.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
_version.GetFileVersionInfoSizeW.restype = wintypes.DWORD
_version.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD,
                                         wintypes.DWORD, ctypes.c_void_p]
_version.GetFileVersionInfoW.restype = wintypes.BOOL
_version.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR,
                                    ctypes.POINTER(ctypes.c_void_p),
                                    ctypes.POINTER(wintypes.UINT)]
_version.VerQueryValueW.restype = wintypes.BOOL


def _read_company(path: str) -> str:
    try:
        dummy = wintypes.DWORD(0)
        size = _version.GetFileVersionInfoSizeW(path, ctypes.byref(dummy))
        if not size:
            return ""
        buffer = ctypes.create_string_buffer(int(size))
        if not _version.GetFileVersionInfoW(path, 0, int(size), buffer):
            return ""
        pointer = ctypes.c_void_p()
        length = wintypes.UINT(0)
        if not _version.VerQueryValueW(buffer, "\\VarFileInfo\\Translation",
                                       ctypes.byref(pointer), ctypes.byref(length)):
            return ""
        if not pointer.value or length.value < 4:
            return ""
        language, codepage = struct.unpack("<HH", ctypes.string_at(pointer, 4))
        sub = f"\\StringFileInfo\\{language:04x}{codepage:04x}\\CompanyName"
        pointer = ctypes.c_void_p()
        length = wintypes.UINT(0)
        if not _version.VerQueryValueW(buffer, sub, ctypes.byref(pointer),
                                       ctypes.byref(length)):
            return ""
        if not pointer.value:
            return ""
        return ctypes.wstring_at(pointer.value).strip()
    except Exception:  # noqa: BLE001 - 版本资源损坏/被锁定时视为未知公司
        return ""


def _read_company_pefile(path: str) -> str:
    """ctypes/version.dll 不可用时的纯 Python 兜底（只读资源目录）。"""
    try:
        import pefile

        pe = pefile.PE(path, fast_load=True)
        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
            )
            for group in getattr(pe, "FileInfo", []) or []:
                for file_info in group:
                    for table in getattr(file_info, "StringTable", []) or []:
                        entries = getattr(table, "entries", {}) or {}
                        for key, value in entries.items():
                            name = key.decode("utf-8", "ignore") if isinstance(key, bytes) else str(key)
                            if name.casefold() != "companyname":
                                continue
                            if isinstance(value, bytes):
                                return value.decode("utf-8", "ignore").strip().strip("\x00")
                            return str(value).strip().strip("\x00")
        finally:
            try:
                pe.close()
            except Exception:  # noqa: BLE001
                pass
    except Exception:  # noqa: BLE001 - 坏 PE/无版本资源
        return ""
    return ""


def file_version(path: str | os.PathLike[str]) -> str:
    """读取 PE 固定文件版本（a.b.c.d），用于驱动例外版本匹配；失败返回空串。"""
    text = str(path or "")
    if not text:
        return ""
    try:
        dummy = wintypes.DWORD(0)
        size = _version.GetFileVersionInfoSizeW(text, ctypes.byref(dummy))
        if not size:
            return ""
        buffer = ctypes.create_string_buffer(int(size))
        if not _version.GetFileVersionInfoW(text, 0, int(size), buffer):
            return ""
        pointer = ctypes.c_void_p()
        length = wintypes.UINT(0)
        if not _version.VerQueryValueW(buffer, "\\", ctypes.byref(pointer), ctypes.byref(length)):
            return ""
        if not pointer.value or length.value < 16:
            return ""
        signature, _struc, ms, ls = struct.unpack("<IIII", ctypes.string_at(pointer.value, 16))
        if signature != 0xFEEF04BD:
            return ""
        return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
    except Exception:  # noqa: BLE001 - 无版本资源/损坏时返回空串
        return ""


def company_name(path: str | os.PathLike[str]) -> str:
    """返回文件的 CompanyName；读不到返回空串（缓存）。"""
    text = str(path or "")
    if not text:
        return ""
    try:
        stat = os.stat(text)
    except OSError:
        return ""
    key = (os.path.normcase(os.path.abspath(text)), int(stat.st_size),
           int(getattr(stat, "st_mtime_ns", int(stat.st_mtime * 1e9))))
    with _lock:
        cached = _cache.get(key)
        if cached is not None:
            _cache.move_to_end(key)
            return cached
    company = _read_company(text)
    if not company:
        company = _read_company_pefile(text)
    with _lock:
        _cache[key] = company
        while len(_cache) > _MAX_CACHE:
            _cache.popitem(last=False)
    return company

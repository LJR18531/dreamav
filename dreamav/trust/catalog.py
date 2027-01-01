"""Windows Catalog 签名校验（ctypes 调用 wintrust！）。

`WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)` 的文件模式只检查 PE 内嵌
证书表，覆盖不了 Windows 系统目录大量 catalog 签名文件。本模块用
`CryptCATAdmin*` 枚举哈希匹配的 catalog，再以
`WINTRUST_CATALOG_INFO` + `WinVerifyTrust` 完成真实目录签名验证（离线缓存策略，
不访问网络）。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import threading
import time
from typing import Any

MAX_CACHE = 2048
_CACHE: dict[tuple[str, int, int, str], dict[str, Any]] = {}
_CACHE_LOCK = threading.Lock()
_IS_WINDOWS = os.name == "nt"

_wintrust = None
_WTD_UI_NONE = 2
_WTD_CHOICE_CATALOG = 2
_WTD_STATEACTION_VERIFY = 1
_WTD_STATEACTION_CLOSE = 2
_WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000
_WTD_REVOCATION_CHECK_NONE = 0x00000010

_GENERIC_VERIFY_V2 = None


class _GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]


class _CATALOG_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD),
                ("wszCatalogFile", wintypes.WCHAR * 260)]


class _WINTRUST_CATALOG_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("dwCatalogVersion", wintypes.DWORD),
        ("pcwszCatalogFilePath", wintypes.LPCWSTR),
        ("pcwszMemberTag", wintypes.LPCWSTR),
        ("pcwszMemberFilePath", wintypes.LPCWSTR),
        ("hMemberFile", wintypes.HANDLE),
        ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCalculatedFileHash", wintypes.DWORD),
        ("pcCatalogContext", ctypes.c_void_p),
        ("hCatAdmin", wintypes.HANDLE),
    ]


class _WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pCatalog", ctypes.POINTER(_WINTRUST_CATALOG_INFO)),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPCWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


def _api():
    global _wintrust, _GENERIC_VERIFY_V2
    if _wintrust is not None:
        return _wintrust
    if not _IS_WINDOWS:
        raise OSError("catalog 校验仅在 Windows 可用")
    w = ctypes.WinDLL("wintrust", use_last_error=True)
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                              ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                              wintypes.HANDLE]
    k.CreateFileW.restype = wintypes.HANDLE
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.CloseHandle.restype = wintypes.BOOL
    w.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.c_void_p]
    w.WinVerifyTrust.restype = ctypes.c_long
    for name in ("CryptCATAdminAcquireContext", "CryptCATAdminAcquireContext2",
                 "CryptCATAdminReleaseContext", "CryptCATAdminCalcHashFromFileHandle",
                 "CryptCATAdminCalcHashFromFileHandle2",
                 "CryptCATAdminEnumCatalogFromHash", "CryptCATAdminReleaseCatalogContext",
                 "CryptCATCatalogInfoFromContext"):
        if hasattr(w, name):
            fn = getattr(w, name)
            fn.restype = ctypes.c_long if name in (
                "CryptCATAdminAcquireContext", "CryptCATAdminAcquireContext2",
                "CryptCATAdminReleaseContext", "CryptCATAdminCalcHashFromFileHandle",
                "CryptCATAdminCalcHashFromFileHandle2",
                "CryptCATAdminReleaseCatalogContext", "CryptCATCatalogInfoFromContext",
            ) else ctypes.c_void_p
    w.CryptCATAdminAcquireContext.argtypes = [
        ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(_GUID), wintypes.DWORD]
    w.CryptCATAdminReleaseContext.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    w.CryptCATAdminCalcHashFromFileHandle.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(ctypes.c_ubyte), wintypes.DWORD]
    if hasattr(w, "CryptCATAdminAcquireContext2"):
        w.CryptCATAdminAcquireContext2.argtypes = [
            ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(_GUID),
            wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD]
    if hasattr(w, "CryptCATAdminCalcHashFromFileHandle2"):
        w.CryptCATAdminCalcHashFromFileHandle2.argtypes = [
            wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_ubyte), wintypes.DWORD]
    w.CryptCATAdminEnumCatalogFromHash.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(ctypes.c_ubyte), wintypes.DWORD,
        wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    w.CryptCATAdminEnumCatalogFromHash.restype = ctypes.c_void_p
    w.CryptCATAdminReleaseCatalogContext.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
    w.CryptCATCatalogInfoFromContext.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(_CATALOG_INFO), wintypes.DWORD]
    _wintrust = (w, k)
    _GENERIC_VERIFY_V2 = _GUID(
        0x00AAC56B, 0xCD44, 0x11D0,
        (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    return _wintrust


def _open_file(path: str):
    _w, k = _api()
    GENERIC_READ = 0x80000000
    FILE_SHARE_ALL = 0x1 | 0x2 | 0x4
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x80
    h = k.CreateFileW(path, GENERIC_READ, FILE_SHARE_ALL, None, OPEN_EXISTING,
                      FILE_ATTRIBUTE_NORMAL, None)
    if not h or h == wintypes.HANDLE(-1).value:
        raise OSError(f"CreateFileW 失败: WinError {ctypes.get_last_error()}")
    return h


def _acquire_context(algorithm: str | None = None):
    w, _k = _api()
    h = wintypes.HANDLE(0)
    if algorithm and hasattr(w, "CryptCATAdminAcquireContext2"):
        ok = w.CryptCATAdminAcquireContext2(ctypes.byref(h), None, algorithm, None, 0)
        if ok and h.value:
            return h.value, algorithm
    ok = w.CryptCATAdminAcquireContext(ctypes.byref(h), None, 0)
    if not ok or not h.value:
        raise OSError(f"CryptCATAdminAcquireContext 失败: WinError {ctypes.get_last_error()}")
    return h.value, "sha1"


def _calc_hash(ctx, hfile, algorithm: str | None):
    w, _k = _api()
    buf = (ctypes.c_ubyte * 256)()
    cb = wintypes.DWORD(256)
    if algorithm and hasattr(w, "CryptCATAdminCalcHashFromFileHandle2"):
        ok = w.CryptCATAdminCalcHashFromFileHandle2(
            ctx, hfile, ctypes.byref(cb), buf, 0)
    else:
        ok = w.CryptCATAdminCalcHashFromFileHandle(
            hfile, ctypes.byref(cb), buf, 0)
    if not ok or cb.value == 0 or cb.value > 256:
        raise OSError(f"CryptCATAdminCalcHash 失败: WinError {ctypes.get_last_error()}")
    return bytes(buf[: cb.value])


def _release_ctx(w, ctx):
    try:
        w.CryptCATAdminReleaseContext(ctx, 0)
    except Exception:  # noqa: BLE001
        pass


def _catalog_entries(w, ctx, digest: bytes):
    """Yield (hcat_info, catalog_path, prev_pointer)."""
    prev = ctypes.c_void_p(None)
    digest_buf = (ctypes.c_ubyte * len(digest)).from_buffer_copy(digest)
    while True:
        hinfo = w.CryptCATAdminEnumCatalogFromHash(
            ctx, digest_buf, len(digest), 0, ctypes.byref(prev))
        if not hinfo:
            return
        prev = ctypes.c_void_p(hinfo)
        info = _CATALOG_INFO()
        info.cbStruct = ctypes.sizeof(_CATALOG_INFO)
        if w.CryptCATCatalogInfoFromContext(hinfo, ctypes.byref(info), 0):
            yield hinfo, info.wszCatalogFile
        else:
            try:
                w.CryptCATAdminReleaseCatalogContext(ctx, hinfo, 0)
            except Exception:  # noqa: BLE001
                pass


def _verify_one(w, ctx, hfile, path: str, digest: bytes, catalog: str,
                member_tag: str) -> int:
    wdata = _WINTRUST_DATA()
    wdata.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
    wdata.dwUIChoice = _WTD_UI_NONE
    wdata.fdwRevocationChecks = 0
    wdata.dwUnionChoice = _WTD_CHOICE_CATALOG
    wdata.dwStateAction = _WTD_STATEACTION_VERIFY
    wdata.dwProvFlags = _WTD_CACHE_ONLY_URL_RETRIEVAL | _WTD_REVOCATION_CHECK_NONE
    wci = _WINTRUST_CATALOG_INFO()
    wci.cbStruct = ctypes.sizeof(_WINTRUST_CATALOG_INFO)
    wci.dwCatalogVersion = 0
    wci.pcwszCatalogFilePath = catalog
    wci.pcwszMemberTag = member_tag or None
    wci.pcwszMemberFilePath = path
    wci.hMemberFile = hfile
    buf = (ctypes.c_ubyte * len(digest)).from_buffer_copy(digest)
    wci.pbCalculatedFileHash = buf
    wci.cbCalculatedFileHash = len(digest)
    wci.pcCatalogContext = None
    wci.hCatAdmin = ctx
    wdata.pCatalog = ctypes.pointer(wci)
    try:
        rc = w.WinVerifyTrust(None, ctypes.byref(_GENERIC_VERIFY_V2), ctypes.byref(wdata))
        return int(rc) & 0xFFFFFFFF
    finally:
        wdata.dwStateAction = _WTD_STATEACTION_CLOSE
        try:
            w.WinVerifyTrust(None, ctypes.byref(_GENERIC_VERIFY_V2), ctypes.byref(wdata))
        except Exception:  # noqa: BLE001
            pass


def verify_catalog(path: str, *, algorithms: tuple[str | None, ...] = (
        "SHA256", None)) -> dict[str, Any]:
    """Verify a file against Windows catalog signatures.

    Returns ``{"ok": bool, "verified": bool, "hr": int, "catalog": str,
    "hash_algorithm": str, "error": str}``.  ``ok`` means the check ran
    without API error; ``verified`` means WinVerifyTrust returned 0.
    """
    text = os.path.abspath(str(path))
    result: dict[str, Any] = {
        "ok": False, "verified": False, "hr": 0x800B0100, "catalog": "",
        "member_tag": "", "hash_algorithm": "", "path": text, "error": "",
    }
    if not _IS_WINDOWS:
        result["error"] = "非 Windows 环境"
        return result
    try:
        w, _k = _api()
        hfile = _open_file(text)
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    try:
        for algorithm in algorithms:
            ctx = None
            try:
                try:
                    ctx, used_alg = _acquire_context(algorithm)
                except Exception as exc:  # noqa: BLE001
                    result["error"] = str(exc)
                    continue
                try:
                    digest = _calc_hash(ctx, hfile, algorithm if used_alg != "sha1" else None)
                except Exception as exc:  # noqa: BLE001
                    result["error"] = str(exc)
                    _release_ctx(w, ctx)
                    continue
                result["hash_algorithm"] = used_alg
                result["member_tag"] = digest.hex().upper()
                # Some Windows versions expect the lower-case hex tag; try both.
                tags = [digest.hex().upper(), digest.hex().lower(), ""]
                found_any = False
                for hinfo, catalog in _catalog_entries(w, ctx, digest):
                    found_any = True
                    result["ok"] = True
                    result["catalog"] = catalog
                    for tag in tags:
                        rc = _verify_one(w, ctx, hfile, text, digest, catalog, tag)
                        if rc == 0:
                            result["verified"] = True
                            result["hr"] = 0
                            try:
                                w.CryptCATAdminReleaseCatalogContext(ctx, hinfo, 0)
                            except Exception:  # noqa: BLE001
                                pass
                            return result
                        result["hr"] = rc
                    try:
                        w.CryptCATAdminReleaseCatalogContext(ctx, hinfo, 0)
                    except Exception:  # noqa: BLE001
                        pass
                _release_ctx(w, ctx)
                ctx = None
                if found_any and not result["verified"]:
                    # Catalog matched but verification failed; keep trying other hash.
                    continue
                if not found_any and result["error"] == "":
                    result["error"] = "未找到匹配 catalog"
            finally:
                if ctx is not None:
                    _release_ctx(w, ctx)
        return result
    finally:
        try:
            _k.CloseHandle(hfile)
        except Exception:  # noqa: BLE001
            pass


def verify_file_trust(path: str, *, embedded_rc: int | None = None) -> dict[str, Any]:
    """Unified verification: embedded signature first, then catalog."""
    from ..guard.context import verify_embedded  # avoid circular import at module load
    text = os.path.abspath(str(path))
    rc = int(verify_embedded(text)) if embedded_rc is None else int(embedded_rc)
    if rc == 0:
        return {"ok": True, "verified": True, "kind": "embedded", "hr": 0,
                "catalog": "", "path": text}
    cat = verify_catalog(text)
    if cat.get("verified"):
        return {"ok": True, "verified": True, "kind": "catalog",
                "hr": 0, "catalog": cat.get("catalog", ""), "path": text,
                "hash_algorithm": cat.get("hash_algorithm", "")}
    return {"ok": bool(cat.get("ok")), "verified": False,
            "kind": "catalog" if cat.get("ok") else "none",
            "hr": int(cat.get("hr") or rc), "catalog": cat.get("catalog", ""),
            "path": text, "error": cat.get("error", "")}


def cached_verify(path: str) -> dict[str, Any]:
    try:
        st = os.stat(path)
    except OSError:
        return {"ok": False, "verified": False, "kind": "none", "error": "文件不存在"}
    key = (os.path.abspath(str(path)), int(st.st_size),
           int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))), "catalog")
    with _CACHE_LOCK:
        if key in _CACHE:
            return dict(_CACHE[key])
    out = verify_file_trust(path)
    with _CACHE_LOCK:
        if len(_CACHE) > MAX_CACHE:
            _CACHE.clear()
        _CACHE[key] = dict(out)
    return out


def clear_cache() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()

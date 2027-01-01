"""Pre-termination memory forensics and PEB module traversal.

This module is read-only with respect to target processes.  It uses WinAPI
`VirtualQueryEx`, `ReadProcessMemory` and `NtQueryInformationProcess` through
ctypes so that a suspicious process can be captured *before* containment
terminates it.  All collected files stay on the local machine under the
forensics output directory and a JSON manifest records SHA-256 hashes.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import struct
import sys
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any, Iterable

from .config import DATA_DIR
from .magicdot import is_magicdot_path

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000

PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100
EXECUTABLE_PROTECTIONS = {0x10, 0x20, 0x40, 0x80}  # EXECUTE* family
WRITABLE_PROTECTIONS = {0x04, 0x08, 0x40, 0x80}  # RW / WRITECOPY / RWX

_SYSTEM_ROOT = os.environ.get("SystemRoot", r"C:\Windows")
_SYSTEM_DLL_NAMES = {
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "advapi32.dll",
    "user32.dll", "gdi32.dll", "ws2_32.dll", "rpcrt4.dll", "sechost.dll",
    "bcrypt.dll", "crypt32.dll", "msvcrt.dll", "ole32.dll", "shell32.dll",
}

_IS_WINDOWS = os.name == "nt"
_kernel32 = None
_ntdll = None
_api_error: str | None = None


def _kernel():
    global _kernel32, _api_error
    if _kernel32 is not None:
        return _kernel32
    if not _IS_WINDOWS:
        raise OSError("forensics WinAPI 仅在 Windows 可用")
    try:
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k.OpenProcess.restype = wintypes.HANDLE
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.CloseHandle.restype = wintypes.BOOL
        k.ReadProcessMemory.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
        ]
        k.ReadProcessMemory.restype = wintypes.BOOL
        k.VirtualQueryEx.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
        ]
        k.VirtualQueryEx.restype = ctypes.c_size_t
        k.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
        k.IsWow64Process.restype = wintypes.BOOL
        k.GetCurrentProcess.restype = wintypes.HANDLE
        _kernel32 = k
    except Exception as exc:  # noqa: BLE001
        _api_error = f"{type(exc).__name__}: {exc}"
        raise OSError(f"加载 kernel32 失败: {_api_error}") from exc
    return _kernel32


def _ntdll_api():
    global _ntdll
    if _ntdll is not None:
        return _ntdll
    if not _IS_WINDOWS:
        raise OSError("NtQueryInformationProcess 仅在 Windows 可用")
    n = ctypes.WinDLL("ntdll")
    n.NtQueryInformationProcess.argtypes = [
        wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p,
        wintypes.ULONG, ctypes.POINTER(wintypes.ULONG),
    ]
    n.NtQueryInformationProcess.restype = ctypes.c_long
    _ntdll = n
    return n


class ProcessMemory:
    """A minimal read-only process memory reader.

    A custom ``reader`` callable can be supplied to tests; it receives an
    integer address and a byte count.  Closing a caller-owned handle is never
    attempted.
    """

    def __init__(self, pid: int | None = None, *, own_handle: bool = True,
                 reader: Any = None, wow64: bool | None = None):
        self.pid = int(os.getpid() if pid is None else pid)
        self._own_handle = own_handle
        self._handle = None
        self._reader = reader
        self._custom = reader is not None
        self.wow64 = bool(wow64) if wow64 is not None else False
        if not self._custom:
            k = _kernel()
            if self.pid == os.getpid():
                self._handle = k.GetCurrentProcess()
                self._own_handle = False
            else:
                access = PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION
                handle = k.OpenProcess(access, False, self.pid)
                if not handle:
                    raise OSError(f"OpenProcess({self.pid}) 失败: WinError {ctypes.get_last_error()}")
                self._handle = handle
                self._own_handle = True
            if wow64 is None and self.pid != os.getpid():
                try:
                    wow = wintypes.BOOL(False)
                    if k.IsWow64Process(self._handle, ctypes.byref(wow)):
                        self.wow64 = bool(wow.value)
                except Exception:  # noqa: BLE001
                    pass

    def read(self, address: int, size: int) -> bytes:
        size = int(size)
        if size <= 0:
            return b""
        if self._custom:
            data = self._reader(int(address), size)
            return bytes(data or b"")
        k = _kernel()
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t(0)
        ok = k.ReadProcessMemory(self._handle, ctypes.c_void_p(int(address)),
                                 buf, size, ctypes.byref(got))
        if not ok:
            raise OSError(f"ReadProcessMemory(0x{int(address):x}, {size}) 失败: "
                          f"WinError {ctypes.get_last_error()}")
        return buf.raw[: got.value]

    def read_u64(self, address: int) -> int:
        return struct.unpack("<Q", self.read(address, 8))[0]

    def read_u32(self, address: int) -> int:
        return struct.unpack("<I", self.read(address, 4))[0]

    def u16(self, address: int) -> int:
        return struct.unpack("<H", self.read(address, 2))[0]

    def close(self) -> None:
        if self._custom or self._handle is None:
            return
        if self._own_handle:
            try:
                _kernel().CloseHandle(self._handle)
            except Exception:  # noqa: BLE001
                pass
        self._handle = None

    def __enter__(self) -> "ProcessMemory":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def _query_peb_address(pid: int, *, wow64: bool | None = None) -> tuple[int, bool]:
    """Return (peb_address, is_wow64) for a live process."""
    if not _IS_WINDOWS:
        raise OSError("PEB 查询仅在 Windows 可用")
    k = _kernel()
    if pid == os.getpid():
        handle = k.GetCurrentProcess()
        own = False
    else:
        handle = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            raise OSError(f"OpenProcess(QUERY, {pid}) 失败: WinError {ctypes.get_last_error()}")
        own = True
    try:
        is_wow = bool(wow64) if wow64 is not None else (struct.calcsize("P") == 4)
        if wow64 is None and pid != os.getpid():
            try:
                flag = wintypes.BOOL(False)
                if k.IsWow64Process(handle, ctypes.byref(flag)):
                    is_wow = bool(flag.value)
            except Exception:  # noqa: BLE001
                pass
        buf_len = 24 if is_wow else 48
        buf = ctypes.create_string_buffer(buf_len)
        ret_len = wintypes.ULONG(0)
        status = _ntdll_api().NtQueryInformationProcess(
            handle, 0, buf, buf_len, ctypes.byref(ret_len))
        if status != 0:
            raise OSError(f"NtQueryInformationProcess 失败: NTSTATUS 0x{status & 0xFFFFFFFF:08X}")
        peb = struct.unpack_from("<I", buf.raw, 4)[0] if is_wow else struct.unpack_from("<Q", buf.raw, 8)[0]
        if not peb:
            raise OSError("NtQueryInformationProcess 返回空 PEB 地址")
        return int(peb), is_wow
    finally:
        if own:
            k.CloseHandle(handle)


def _read_unicode_string(reader: Any, address: int, is_wow: bool) -> str:
    length = struct.unpack("<H", reader.read(address, 2))[0]
    if length <= 0:
        return ""
    if length > 0x8000:
        length = 0x8000
    if is_wow:
        buf_ptr = struct.unpack("<I", reader.read(address + 4, 4))[0]
    else:
        # UNICODE_STRING is 16 bytes on x64: Length/MaxLength + 4 pad + Buffer
        buf_ptr = struct.unpack("<Q", reader.read(address + 8, 8))[0]
    if not buf_ptr:
        return ""
    return reader.read(buf_ptr, length).decode("utf-16-le", errors="replace").rstrip("\x00")


def iter_peb_modules(reader: Any, *, peb_address: int | None = None,
                     is_wow64: bool = False, max_modules: int = 512) -> list[dict[str, Any]]:
    """Walk PEB->Ldr->InLoadOrderModuleList using a reader object."""
    if peb_address is None:
        raise ValueError("peb_address 或顶层 snapshot 入口必须提供")
    if is_wow64:
        ldr_off, list_off = 0x0C, 0x0C
        entry_offs = dict(dll_base=0x18, entry=0x1C, size=0x20, full=0x24, base=0x2C)
        ptr = "<I"
        ptr_size = 4
    else:
        ldr_off, list_off = 0x18, 0x10
        entry_offs = dict(dll_base=0x30, entry=0x38, size=0x40, full=0x48, base=0x58)
        ptr = "<Q"
        ptr_size = 8
    unpack_ptr = lambda b: struct.unpack(ptr, b)[0]  # noqa: E731
    ldr = unpack_ptr(reader.read(peb_address + ldr_off, ptr_size))
    if not ldr:
        return []
    head = ldr + list_off
    current = unpack_ptr(reader.read(head, ptr_size))
    modules: list[dict[str, Any]] = []
    visited: set[int] = set()
    while current and current != head and len(modules) < max_modules:
        if current in visited or current < 0x10000:
            break
        visited.add(current)
        try:
            next_link = unpack_ptr(reader.read(current, ptr_size))
            dll_base = unpack_ptr(reader.read(current + entry_offs["dll_base"], ptr_size))
            size_of_image = struct.unpack("<I", reader.read(current + entry_offs["size"], 4))[0]
            entry_point = unpack_ptr(reader.read(current + entry_offs["entry"], ptr_size))
            full_name = _read_unicode_string(reader, current + entry_offs["full"], is_wow64)
            base_name = _read_unicode_string(reader, current + entry_offs["base"], is_wow64)
        except Exception:  # noqa: BLE001
            break
        modules.append({
            "base": int(dll_base), "size": int(size_of_image),
            "entry": int(entry_point), "full_name": full_name,
            "name": base_name or os.path.basename(full_name),
        })
        current = next_link
    return modules


def snapshot_peb(pid: int | None = None, *, wow64: bool | None = None,
                 max_modules: int = 512) -> dict[str, Any]:
    """Read the live PEB module list of a process (read-only)."""
    pid = int(os.getpid() if pid is None else pid)
    peb, is_wow = _query_peb_address(pid, wow64=wow64)
    with ProcessMemory(pid, wow64=is_wow) as reader:
        modules = iter_peb_modules(reader, peb_address=peb, is_wow64=is_wow,
                                   max_modules=max_modules)
    return {"ok": True, "pid": pid, "peb": peb, "wow64": is_wow,
            "modules": modules, "module_count": len(modules)}


def _norm_path(path: str) -> str:
    return os.path.normcase(os.path.normpath(path.replace("/", "\\")))


def analyze_peb_modules(modules: Iterable[dict[str, Any]], *,
                        system_root: str | None = None,
                        exe_path: str | None = None) -> list[dict[str, Any]]:
    """Detect common PEB module-list anomalies with low false positives."""
    items = [m for m in modules if isinstance(m, dict)]
    root = _norm_path(system_root or _SYSTEM_ROOT)
    sys32 = root + r"\system32"
    syswow = root + r"\syswow64"
    findings: list[dict[str, Any]] = []
    names: dict[str, list[dict[str, Any]]] = {}
    for m in items:
        name = os.path.basename(str(m.get("full_name") or m.get("name") or "")).lower()
        if not name:
            continue
        names.setdefault(name, []).append(m)
    if not items:
        findings.append({
            "type": "peb.empty_module_list", "severity": "high", "score": 80,
            "message": "PEB 加载模块列表为空，进程可能处于早期加载或 PEB 被篡改",
        })
        return findings
    for core in ("ntdll.dll", "kernel32.dll"):
        entries = names.get(core) or []
        if not entries:
            findings.append({
                "type": "peb.missing_core_module", "severity": "high", "score": 82,
                "module": core, "message": f"PEB 模块列表缺少核心模块 {core}",
            })
        for m in entries:
            full = str(m.get("full_name") or "")
            if not m.get("base") or not m.get("size"):
                findings.append({
                    "type": "peb.invalid_core_module", "severity": "critical", "score": 90,
                    "module": core, "path": full,
                    "message": f"核心模块 {core} 的 DllBase/SizeOfImage 无效",
                })
    for name, entries in names.items():
        if len(entries) > 1:
            bases = sorted({int(e.get("base") or 0) for e in entries})
            if len(bases) > 1:
                findings.append({
                    "type": "peb.duplicate_module_name", "severity": "high", "score": 84,
                    "module": name, "bases": bases,
                    "message": f"同名模块以不同基址多次加载: {name}",
                })
        for e in entries:
            full = str(e.get("full_name") or "")
            if not full:
                continue
            low = full.lower().rstrip(" .")
            base = os.path.basename(full.replace("/", "\\")).lower().rstrip(" .")
            if is_magicdot_path(full):
                findings.append({
                    "type": "peb.module_magicdot", "severity": "critical", "score": 92,
                    "module": base, "path": full,
                    "message": "PEB 模块路径包含 MagicDot 尾部点/空格伪装",
                })
            if name in _SYSTEM_DLL_NAMES:
                norm = _norm_path(full)
                if not (norm.startswith(sys32 + "\\") or norm.startswith(syswow + "\\")):
                    findings.append({
                        "type": "peb.system_dll_outside_system",
                        "severity": "critical", "score": 93,
                        "module": name, "path": full,
                        "message": f"系统 DLL {name} 从非系统目录加载: {full}",
                    })
            low_norm = _norm_path(full)
            if any(tok in low_norm for tok in (
                    "\\appdata\\", "\\temp\\", "\\downloads\\",
                    "\\users\\public\\", "\\recycle.bin\\")):
                if not exe_path or low_norm != _norm_path(exe_path):
                    findings.append({
                        "type": "peb.module_user_writable",
                        "severity": "high", "score": 80,
                        "module": name, "path": full,
                        "message": f"PEB 模块位于用户可写/临时目录: {full}",
                    })
    # Deduplicate exact finding signatures.
    out: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for f in findings:
        key = (f.get("type"), f.get("module"), f.get("path"))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def memory_protect_name(protect: int) -> str:
    base = protect & 0xFF
    names = {
        0x01: "NOACCESS", 0x02: "R", 0x04: "RW", 0x08: "WRITECOPY",
        0x10: "X", 0x20: "RX", 0x40: "RWX", 0x80: "WRITECOPY_X",
    }
    name = names.get(base, f"0x{base:02X}")
    if protect & PAGE_GUARD:
        name += "+GUARD"
    return name


def iter_memory_regions(reader: Any, *, max_regions: int = 20000) -> list[dict[str, Any]]:
    """Enumerate process virtual memory regions via VirtualQueryEx."""
    if getattr(reader, "_custom", False):
        # A synthetic reader exposes .regions in tests.
        return list(getattr(reader, "regions", []) or [])
    k = _kernel()
    is_wow = bool(getattr(reader, "wow64", False))
    buf_len = 28 if is_wow else 48
    ptr_size = 4 if is_wow else 8
    regions: list[dict[str, Any]] = []
    address = 0
    while len(regions) < max_regions:
        buf = ctypes.create_string_buffer(buf_len)
        ret = k.VirtualQueryEx(reader._handle, ctypes.c_void_p(address),
                               buf, buf_len)
        if ret < (20 if is_wow else 32):
            break
        raw = buf.raw
        if is_wow:
            base = struct.unpack_from("<I", raw, 0)[0]
            alloc_base = struct.unpack_from("<I", raw, 4)[0]
            alloc_protect = struct.unpack_from("<I", raw, 8)[0]
            region_size = struct.unpack_from("<I", raw, 12)[0]
            state = struct.unpack_from("<I", raw, 16)[0]
            protect = struct.unpack_from("<I", raw, 20)[0]
            mtype = struct.unpack_from("<I", raw, 24)[0]
        else:
            base = struct.unpack_from("<Q", raw, 0)[0]
            alloc_base = struct.unpack_from("<Q", raw, 8)[0]
            alloc_protect = struct.unpack_from("<I", raw, 16)[0]
            region_size = struct.unpack_from("<Q", raw, 24)[0]
            state = struct.unpack_from("<I", raw, 32)[0]
            protect = struct.unpack_from("<I", raw, 36)[0]
            mtype = struct.unpack_from("<I", raw, 40)[0]
        if region_size <= 0:
            break
        regions.append({
            "base": int(base), "size": int(region_size),
            "allocation_base": int(alloc_base), "allocation_protect": int(alloc_protect),
            "state": int(state), "protect": int(protect), "type": int(mtype),
        })
        nxt = address + int(region_size)
        if nxt <= address:
            break
        address = nxt
    return regions


def is_interesting_region(region: dict[str, Any]) -> bool:
    if region.get("state") != MEM_COMMIT:
        return False
    protect = int(region.get("protect") or 0)
    if protect & PAGE_NOACCESS:
        return False
    return True


def is_suspicious_region(region: dict[str, Any]) -> bool:
    """Private executable/writable memory or guard pages are worth preserving."""
    if not is_interesting_region(region):
        return False
    protect = int(region.get("protect") or 0)
    base = protect & 0xFF
    mtype = int(region.get("type") or 0)
    if protect & PAGE_GUARD:
        return True
    if mtype == MEM_PRIVATE and base in EXECUTABLE_PROTECTIONS | {0x40, 0x80}:
        return True
    if mtype == MEM_PRIVATE and base in WRITABLE_PROTECTIONS:
        return True
    return False


def collect_memory_map(reader: Any) -> dict[str, Any]:
    regions = iter_memory_regions(reader)
    committed = [r for r in regions if is_interesting_region(r)]
    suspicious = [dict(r, suspicious=True, protect_name=memory_protect_name(
        int(r.get("protect") or 0))) for r in committed if is_suspicious_region(r)]
    return {
        "total_regions": len(regions),
        "committed_regions": len(committed),
        "suspicious_regions": len(suspicious),
        "regions": suspicious,
    }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dump_process_memory(pid: int, out_dir: str | os.PathLike[str], *,
                        max_total_bytes: int = 32 * 1024 * 1024,
                        max_region_bytes: int = 4 * 1024 * 1024,
                        max_regions: int = 128,
                        only_suspicious: bool = False,
                        include_images: bool = False,
                        reader: Any = None,
                        wow64: bool | None = None) -> dict[str, Any]:
    """Dump readable private/executable memory of a process before termination.

    Files are bounded in count and size so a huge process cannot exhaust disk.
    Every dumped region gets a SHA-256 in ``manifest.json``.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    started = time.time()
    manifest: dict[str, Any] = {
        "ok": True, "pid": int(pid), "started": started, "reason": "",
        "truncated": False, "regions": [], "total_bytes": 0,
        "peb_modules": [], "peb_findings": [], "errors": [],
    }
    try:
        import psutil  # local import; optional
        try:
            p = psutil.Process(int(pid))
            manifest["process"] = {
                "name": p.name(), "exe": p.exe() if p.exe() else "",
                "cmdline": p.cmdline(), "create_time": p.create_time(),
            }
        except Exception as exc:  # noqa: BLE001
            manifest["errors"].append(f"psutil: {type(exc).__name__}: {exc}")
    except Exception:  # noqa: BLE001
        pass
    pm = reader if isinstance(reader, ProcessMemory) else ProcessMemory(
        pid, reader=reader, wow64=wow64)
    try:
        if reader is not None and not isinstance(reader, ProcessMemory):
            # assume caller provides a reader with wow64 attribute or default 64-bit
            pass
        # PEB snapshot (optional; may fail on protected processes).
        try:
            peb_addr, is_wow = _query_peb_address(int(pid), wow64=wow64)
            mods = iter_peb_modules(pm, peb_address=peb_addr, is_wow64=is_wow)
            manifest["peb_modules"] = mods
            manifest["peb_findings"] = analyze_peb_modules(
                mods, exe_path=(manifest.get("process") or {}).get("exe") or None)
        except Exception as exc:  # noqa: BLE001
            manifest["errors"].append(f"peb: {type(exc).__name__}: {exc}")
        try:
            regions = iter_memory_regions(pm)
        except Exception as exc:  # noqa: BLE001
            manifest["errors"].append(f"regions: {type(exc).__name__}: {exc}")
            regions = []
        selected: list[dict[str, Any]] = []
        for r in regions:
            if not is_interesting_region(r):
                continue
            if not include_images and int(r.get("type") or 0) == MEM_IMAGE:
                continue
            if only_suspicious and not is_suspicious_region(r):
                continue
            selected.append(r)
        if len(selected) > max_regions:
            manifest["truncated"] = True
            selected = selected[:max_regions]
        written = 0
        for index, r in enumerate(selected):
            if written >= max_total_bytes:
                manifest["truncated"] = True
                break
            raw_size = int(r["size"])
            size = min(raw_size, max_region_bytes, max_total_bytes - written)
            if size <= 0:
                manifest["truncated"] = True
                break
            if size < raw_size:
                manifest["truncated"] = True
            try:
                data = pm.read(int(r["base"]), size)
            except Exception as exc:  # noqa: BLE001
                manifest["errors"].append(
                    f"read 0x{int(r['base']):x}+0x{size:x}: {type(exc).__name__}: {exc}")
                continue
            if not data:
                continue
            name = f"region_{index:04d}_{int(r['base']):016x}.bin"
            (out / name).write_bytes(data)
            item = {
                "file": name, "base": f"0x{int(r['base']):x}",
                "requested": size, "read": len(data),
                "sha256": _sha256_bytes(data),
                "protect": f"0x{int(r.get('protect') or 0):x}",
                "protect_name": memory_protect_name(int(r.get("protect") or 0)),
                "type": int(r.get("type") or 0),
                "suspicious": is_suspicious_region(r),
            }
            manifest["regions"].append(item)
            written += len(data)
        manifest["total_bytes"] = written
    except Exception as exc:  # noqa: BLE001
        manifest["ok"] = False
        manifest["errors"].append(f"{type(exc).__name__}: {exc}")
    finally:
        if not isinstance(reader, ProcessMemory) or reader is None:
            pass
        if isinstance(pm, ProcessMemory) and (reader is None or reader is pm):
            pm.close()
    manifest["finished"] = time.time()
    manifest_path = out / "manifest.json"
    try:
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2),
                                 encoding="utf-8")
        manifest["manifest_path"] = str(manifest_path)
    except Exception as exc:  # noqa: BLE001
        manifest["ok"] = False
        manifest["errors"].append(f"manifest write: {exc}")
    return manifest


def pre_termination_capture(pid: int, *,
                            out_dir: str | os.PathLike[str] | None = None,
                            reason: str = "",
                            max_total_bytes: int = 16 * 1024 * 1024,
                            only_suspicious: bool = True) -> dict[str, Any]:
    """Best-effort evidence capture invoked immediately before termination."""
    pid = int(pid)
    if out_dir is None:
        stamp = time.strftime("%Y%m%d_%H%M%S")
        out_dir = Path(DATA_DIR) / "forensics" / f"pid{pid}_{stamp}_{os.getpid()}"
    try:
        manifest = dump_process_memory(
            pid, out_dir, max_total_bytes=max_total_bytes,
            only_suspicious=only_suspicious)
        return {
            "ok": bool(manifest.get("ok")),
            "pid": pid, "reason": reason,
            "directory": str(out_dir),
            "manifest": manifest,
            "regions": len(manifest.get("regions") or []),
            "total_bytes": int(manifest.get("total_bytes") or 0),
            "peb_findings": manifest.get("peb_findings") or [],
            "errors": manifest.get("errors") or [],
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "pid": pid, "reason": reason,
                "directory": str(out_dir),
                "error": f"{type(exc).__name__}: {exc}"}

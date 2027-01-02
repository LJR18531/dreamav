"""Win32 用户态原语：目录变更、注册表变更、服务/任务处置、文件哈希。

全部用 ctypes 直接调 Win32，不引入第三方依赖（打包体积与稳定性优先）。

关键点（踩过的坑）：
- ``ReadDirectoryChangesW`` 想异步取消，目录句柄必须用 ``FILE_FLAG_OVERLAPPED``
  打开；否则带 OVERLAPPED 参数调用会变成同步阻塞，``stop()`` 关不掉线程。
- ``RegNotifyChangeKeyValue`` 是「一次性」通知：事件触发后要 ``ResetEvent`` 再
  arm 一次；多个键用 ``WaitForMultipleObjects`` 在一个线程里等，避免每键一线程。
- 订阅线程独占原生句柄，并等待异步读完成后才释放 OVERLAPPED 和缓冲区。
"""

from __future__ import annotations

import ctypes
import hashlib
import msvcrt
import os
import struct
import subprocess
import time
import uuid
import winreg
from collections.abc import Callable
from contextlib import ExitStack, contextmanager
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Any

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

# ---------------------------------------------------------------- 常量
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 258
WAIT_FAILED = 0xFFFFFFFF
ERROR_NOTIFY_ENUM_DIR = 1022
STATUS_PENDING = 0x103
ERROR_IO_PENDING = 997
ERROR_IO_INCOMPLETE = 996
ERROR_OPERATION_ABORTED = 995
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

FILE_LIST_DIRECTORY = 0x0001
FILE_SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_FLAG_OVERLAPPED = 0x40000000

FILE_NOTIFY_CHANGE_FILE_NAME = 0x00000001
FILE_NOTIFY_CHANGE_DIR_NAME = 0x00000002
FILE_NOTIFY_CHANGE_ATTRIBUTES = 0x00000004
FILE_NOTIFY_CHANGE_SIZE = 0x00000008
FILE_NOTIFY_CHANGE_LAST_WRITE = 0x00000010
FILE_NOTIFY_CHANGE_CREATION = 0x00000040

REG_NOTIFY_CHANGE_NAME = 0x00000001
REG_NOTIFY_CHANGE_ATTRIBUTES = 0x00000002
REG_NOTIFY_CHANGE_LAST_SET = 0x00000004
REG_NOTIFY_CHANGE_SECURITY = 0x00000008

KEY_READ = 0x20019
KEY_NOTIFY = 0x0010
KEY_SET_VALUE = 0x0002
KEY_ALL_ACCESS = 0xF003F
KEY_WOW64_64KEY = 0x0100
KEY_WOW64_32KEY = 0x0200

SC_MANAGER_CONNECT = 0x0001
SERVICE_QUERY_STATUS = 0x0004
SERVICE_STOP = 0x0020
SERVICE_DELETE = 0x10000
SERVICE_CONTROL_STOP = 0x00000001
SERVICE_RUNNING = 0x00000004

CREATE_NO_WINDOW = 0x08000000

HIVES: dict[str, int] = {
    "HKCR": 0x80000000,
    "HKCU": 0x80000001,
    "HKLM": 0x80000002,
    "HKU": 0x80000003,
    "HKCC": 0x80000005,
}


class OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_void_p),
        ("InternalHigh", ctypes.c_void_p),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]
kernel32.ReadDirectoryChangesW.restype = wintypes.BOOL
kernel32.ReadDirectoryChangesW.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(OVERLAPPED), ctypes.c_void_p,
]
kernel32.GetOverlappedResult.restype = wintypes.BOOL
kernel32.GetOverlappedResult.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(OVERLAPPED), ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
]
kernel32.CreateEventW.restype = wintypes.HANDLE
kernel32.CreateEventW.argtypes = [
    ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR,
]
kernel32.WaitForSingleObject.restype = wintypes.DWORD
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForMultipleObjects.restype = wintypes.DWORD
kernel32.WaitForMultipleObjects.argtypes = [
    wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE), wintypes.BOOL, wintypes.DWORD,
]
kernel32.ResetEvent.restype = wintypes.BOOL
kernel32.ResetEvent.argtypes = [wintypes.HANDLE]
kernel32.CancelIoEx.restype = wintypes.BOOL
kernel32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.SetEvent.restype = wintypes.BOOL
kernel32.SetEvent.argtypes = [wintypes.HANDLE]

advapi32.RegOpenKeyExW.restype = ctypes.c_long
advapi32.RegOpenKeyExW.argtypes = [
    ctypes.c_void_p, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
    ctypes.POINTER(ctypes.c_void_p),
]
advapi32.RegNotifyChangeKeyValue.restype = ctypes.c_long
advapi32.RegNotifyChangeKeyValue.argtypes = [
    ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, wintypes.HANDLE, wintypes.BOOL,
]
advapi32.RegCloseKey.restype = ctypes.c_long
advapi32.RegCloseKey.argtypes = [ctypes.c_void_p]


# ---------------------------------------------------------------- 基础工具
def last_error() -> int:
    return ctypes.get_last_error()


def close_handle(handle: Any) -> None:
    if handle:
        kernel32.CloseHandle(handle)


def create_event(manual_reset: bool = True) -> int:
    handle = kernel32.CreateEventW(None, bool(manual_reset), False, None)
    if not handle:
        raise OSError(f"CreateEventW 失败: {ctypes.WinError(ctypes.get_last_error())}")
    return int(handle)


def reset_event(handle: int) -> None:
    if handle:
        kernel32.ResetEvent(handle)


def cancel_io(handle: int, overlapped: Any) -> None:
    if handle:
        try:
            kernel32.CancelIoEx(handle, ctypes.byref(overlapped) if overlapped else None)
        except OSError:
            pass


def wait_handle(handle: int, timeout_ms: int) -> int:
    return int(kernel32.WaitForSingleObject(handle, int(timeout_ms)))


def wait_many(handles: list[int], timeout_ms: int) -> int:
    count = len(handles)
    if count == 0:
        time.sleep(max(0.0, timeout_ms / 1000.0))
        return WAIT_TIMEOUT
    array = (wintypes.HANDLE * count)(*[wintypes.HANDLE(int(h)) for h in handles])
    return int(kernel32.WaitForMultipleObjects(count, array, False, int(timeout_ms)))


# ---------------------------------------------------------------- 注册表
def split_reg_path(full: str) -> tuple[str, str]:
    """'HKLM\\Software\\Foo' -> ('HKLM', 'Software\\Foo')。"""
    text = str(full or "").strip().replace("/", "\\")
    hive, _, path = text.partition("\\")
    hive = hive.upper()
    path = path.lstrip("\\")
    if hive not in HIVES:
        raise ValueError(f"不支持的注册表根键: {full!r}")
    return hive, path


def open_reg_key(full: str, access: int = KEY_NOTIFY | KEY_WOW64_64KEY) -> tuple[int, int]:
    """返回 (hkey_handle, error_code)。error_code=0 表示成功。"""
    hive_name, path = split_reg_path(full)
    handle = ctypes.c_void_p()
    rc = advapi32.RegOpenKeyExW(
        ctypes.c_void_p(HIVES[hive_name]), path, 0, int(access), ctypes.byref(handle)
    )
    return int(handle.value or 0), int(rc)


def close_reg_key(handle: int) -> None:
    if handle:
        advapi32.RegCloseKey(ctypes.c_void_p(handle))


def notify_reg_key(handle: int, event: int, subtree: bool) -> int:
    """arm 一次注册表通知；返回 Win32 错误码（0=成功）。"""
    rc = advapi32.RegNotifyChangeKeyValue(
        ctypes.c_void_p(handle), bool(subtree),
        REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_SECURITY,
        wintypes.HANDLE(event), True,
    )
    return int(rc)


def _open_for_read(hive_name: str, path: str) -> Any:
    return winreg.OpenKey(HIVES[hive_name], path, 0, winreg.KEY_READ | KEY_WOW64_64KEY)


def read_reg_values(full: str, names: list[str] | tuple[str, ...] | None = None, *,
                    strict: bool = False) -> dict[str, tuple[int, Any]]:
    """读取键下值：names 为空 = 全部；键不存在返回空 dict。

    单个值超过 1 MiB 时跳过（安全设置不会有这种值，避免快照过大）。
    """
    hive_name, path = split_reg_path(full)
    out: dict[str, tuple[int, Any]] = {}
    try:
        with _open_for_read(hive_name, path) as key:
            stamp = winreg.QueryInfoKey(key) if strict else None
            total = 0
            index = 0
            while names is None or index < len(names):
                try:
                    if names is None:
                        name, value, vtype = winreg.EnumValue(key, index)
                    else:
                        name = names[index]
                        value, vtype = winreg.QueryValueEx(key, name)
                except OSError as exc:
                    if names is None and getattr(exc, "winerror", None) == 259:
                        break
                    if names is not None and getattr(exc, "winerror", None) == 2:
                        index += 1
                        continue
                    if strict:
                        raise
                    break
                index += 1
                size = sum(len(item) * 2 for item in value) if isinstance(value, list) else (
                    len(value) * 2 if isinstance(value, str) else
                    len(value) if isinstance(value, (bytes, bytearray)) else 8)
                if size > 1024 * 1024:
                    if strict:
                        raise OSError("注册表值超出快照上限")
                    continue
                total += size
                if len(out) >= 8192 or total > 4 * 1024 * 1024:
                    if strict:
                        raise OSError("注册表键超出快照上限")
                    break
                out[name] = (vtype, value)
            if strict and stamp != winreg.QueryInfoKey(key):
                raise OSError("读取期间注册表键发生变化")
    except OSError:
        if strict:
            raise
        return {}
    return out


def read_reg_subkeys(full: str, *, strict: bool = False) -> list[str]:
    hive_name, path = split_reg_path(full)
    out: list[str] = []
    try:
        with _open_for_read(hive_name, path) as key:
            stamp = winreg.QueryInfoKey(key) if strict else None
            while True:
                try:
                    name = winreg.EnumKey(key, len(out))
                except OSError as exc:
                    if strict and getattr(exc, "winerror", None) != 259:
                        raise
                    break
                if len(out) >= 4096:
                    if strict:
                        raise OSError("注册表子键数超出快照上限")
                    break
                out.append(name)
            if strict and stamp != winreg.QueryInfoKey(key):
                raise OSError("读取期间注册表子键列表发生变化")
    except OSError:
        if strict:
            raise
        return []
    return out


def reg_key_exists(full: str, *, strict: bool = False) -> bool:
    hive_name, path = split_reg_path(full)
    try:
        with _open_for_read(hive_name, path):
            return True
    except OSError as exc:
        if strict and getattr(exc, "winerror", None) not in (2, 3):
            raise
        return False


class WriteCancelled(OSError):
    pass


def restore_reg_value(full: str, name: str, expected: tuple[int, Any] | None,
                      replacement: tuple[int, Any] | None, *,
                      authorize_write: Callable[[], None] | None = None) -> tuple[bool, str]:
    hive_name, path = split_reg_path(full)

    def current(key: Any) -> tuple[int, Any] | None:
        try:
            data, vtype = winreg.QueryValueEx(key, name)
            return vtype, data
        except FileNotFoundError:
            return None

    try:
        access = winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE | KEY_WOW64_64KEY
        with winreg.OpenKey(HIVES[hive_name], path, 0, access) as key:
            if current(key) != expected:
                return False, "注册表值已由其他写入方修改，未回滚"
            if authorize_write is not None:
                authorize_write()
            if replacement is None:
                winreg.DeleteValue(key, name)
            else:
                vtype, data = replacement
                winreg.SetValueEx(key, name, 0, vtype, data)
            if current(key) != replacement:
                return False, "写入后无法确认值已恢复"
    except WriteCancelled:
        raise
    except OSError as exc:
        return False, str(exc)
    return True, ""


def write_reg_value(full: str, name: str, vtype: int, value: Any) -> tuple[bool, str]:
    """写/建值；键不存在时创建。返回 (ok, error)。"""
    hive_name, path = split_reg_path(full)
    try:
        key = winreg.CreateKeyEx(HIVES[hive_name], path, 0,
                                 winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY)
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"
    try:
        # REG_NONE 等特殊类型：写回原类型
        winreg.SetValueEx(key, str(name), 0, int(vtype), value)
        return True, ""
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        try:
            key.Close()
        except OSError:
            pass


def delete_reg_value(full: str, name: str) -> tuple[bool, str]:
    hive_name, path = split_reg_path(full)
    try:
        with winreg.OpenKey(HIVES[hive_name], path, 0,
                            winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
            winreg.DeleteValue(key, str(name))
        return True, ""
    except FileNotFoundError:
        return True, ""  # 已经不在了，视为成功
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"


def delete_reg_tree(full: str) -> tuple[bool, str]:
    """递归删除键（含所有子键/值）。需要 DELETE 权限。"""
    hive_name, path = split_reg_path(full)

    def _delete(root: int, sub: str) -> None:
        with winreg.OpenKey(root, sub, 0,
                            winreg.KEY_ALL_ACCESS | winreg.KEY_WOW64_64KEY) as key:
            index = 0
            children: list[str] = []
            while True:
                try:
                    children.append(winreg.EnumKey(key, index))
                except OSError:
                    break
                index += 1
        for child in children:
            _delete(root, sub + "\\" + child)
        winreg.DeleteKeyEx(root, sub, winreg.KEY_WOW64_64KEY, 0)

    try:
        _delete(HIVES[hive_name], path)
        return True, ""
    except FileNotFoundError:
        return True, ""
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"


# ---------------------------------------------------------------- 服务 / 计划任务
def run_hidden(args: list[str], timeout: float = 8.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()
    except subprocess.TimeoutExpired:
        return -1, "", f"命令超时: {' '.join(args)}"
    except OSError as exc:
        return -1, "", f"{type(exc).__name__}: {exc}"


def delete_service_windows(name: str) -> tuple[bool, str]:
    """停止（如正在运行）并删除服务；用 sc.exe，避免自己封装 SCM 的竞态。"""
    safe = str(name or "").strip()
    if not safe or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-" for ch in safe):
        return False, "服务名不合法"
    code, out, err = run_hidden(["sc.exe", "stop", safe], timeout=8.0)
    # 服务本来就没运行（1062）不算失败
    code2, out2, err2 = run_hidden(["sc.exe", "delete", safe], timeout=8.0)
    if code2 == 0:
        return True, (out2 or out).strip()
    return False, (err2 or err or out2 or out).strip()


def delete_scheduled_task(name: str) -> tuple[bool, str]:
    safe = str(name or "").strip().lstrip("\\")
    if not safe:
        return False, "任务名为空"
    code, out, err = run_hidden(["schtasks.exe", "/Delete", "/TN", safe, "/F"], timeout=10.0)
    if code == 0:
        return True, out
    return False, (err or out).strip()


# ---------------------------------------------------------------- 文件
_DIRECTORY_ACCESS = 0xA0  # FILE_TRAVERSE | FILE_READ_ATTRIBUTES
_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_DELETE = 0x10000
_SHARE_READ = 1
_SHARE_READ_WRITE = 3
_RUST_HANDLE_READ_MAX = 128 * 1024  # Rust 句柄读取上限；超过走单次 Python 文件流
_OPEN_REPARSE_POINT = 0x00200000
_REPARSE_POINT = 0x400
_DIRECTORY = 0x10
_NT_OPEN = 1
_NT_CREATE = 2
_NT_OPEN_IF = 3
_FILE_CASE_SENSITIVE_INFO = 23


class _FileInformation(ctypes.Structure):
    _fields_ = [("attributes", wintypes.DWORD), ("created", wintypes.FILETIME),
                ("accessed", wintypes.FILETIME), ("modified", wintypes.FILETIME),
                ("volume", wintypes.DWORD), ("size_high", wintypes.DWORD),
                ("size_low", wintypes.DWORD), ("links", wintypes.DWORD),
                ("index_high", wintypes.DWORD), ("index_low", wintypes.DWORD)]

    @property
    def identity(self) -> tuple[int, int, int]:
        return (self.volume, (self.index_high << 32) | self.index_low,
                (self.created.dwHighDateTime << 32) | self.created.dwLowDateTime)

    @property
    def size(self) -> int:
        return (self.size_high << 32) | self.size_low

    @property
    def mtime_ns(self) -> int:
        ticks = (self.modified.dwHighDateTime << 32) | self.modified.dwLowDateTime
        return (ticks - 116444736000000000) * 100


class _UnicodeString(ctypes.Structure):
    _fields_ = [("length", wintypes.USHORT), ("maximum_length", wintypes.USHORT),
                ("buffer", ctypes.c_void_p)]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [("length", wintypes.ULONG), ("root", wintypes.HANDLE),
                ("name", ctypes.POINTER(_UnicodeString)), ("attributes", wintypes.ULONG),
                ("security", ctypes.c_void_p), ("quality", ctypes.c_void_p)]


class _IoStatusBlock(ctypes.Structure):
    _fields_ = [("status_or_pointer", ctypes.c_void_p), ("information", ctypes.c_size_t)]


class _RenameInformation(ctypes.Structure):
    _fields_ = [("replace", wintypes.BOOLEAN), ("root", wintypes.HANDLE),
                ("name_length", wintypes.ULONG), ("name", wintypes.WCHAR * 1)]


@dataclass(frozen=True)
class PinnedDirectory:
    path: Path
    handle: int
    identity: tuple[int, int, int]


ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
ntdll.NtCreateFile.argtypes = [ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
                              ctypes.POINTER(_ObjectAttributes), ctypes.POINTER(_IoStatusBlock),
                              ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG, wintypes.ULONG,
                              wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG]
ntdll.NtCreateFile.restype = wintypes.LONG
ntdll.NtSetInformationFile.argtypes = [wintypes.HANDLE, ctypes.POINTER(_IoStatusBlock),
                                      ctypes.c_void_p, wintypes.ULONG, ctypes.c_int]
ntdll.NtSetInformationFile.restype = wintypes.LONG
ntdll.RtlNtStatusToDosError.argtypes = [wintypes.LONG]
ntdll.RtlNtStatusToDosError.restype = wintypes.ULONG
kernel32.DuplicateHandle.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE,
                                     ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
                                     wintypes.BOOL, wintypes.DWORD]
kernel32.DuplicateHandle.restype = wintypes.BOOL
kernel32.GetCurrentProcess.argtypes = []
kernel32.GetCurrentProcess.restype = wintypes.HANDLE
kernel32.GetVolumeInformationByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD,
                                                   ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                                   wintypes.LPWSTR, wintypes.DWORD]
kernel32.GetVolumeInformationByHandleW.restype = wintypes.BOOL
kernel32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(_FileInformation)]
kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
kernel32.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
kernel32.GetFileInformationByHandleEx.restype = wintypes.BOOL
kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
kernel32.GetDriveTypeW.restype = wintypes.UINT
kernel32.GetFileType.argtypes = [wintypes.HANDLE]
kernel32.GetFileType.restype = wintypes.DWORD
kernel32.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
kernel32.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
kernel32.QueryDosDeviceW.restype = wintypes.DWORD


def safe_file_path(path: str | Path) -> Path:
    path = Path(path)
    if (len(path.anchor) != 3 or path.anchor[1:] != ":\\" or not path.anchor[0].isascii()
            or not path.anchor[0].isalpha()):
        raise OSError(f"需要本地盘符的绝对路径：{path}")
    for part in path.parts[1:]:
        name = part.split(".", 1)[0].rstrip().upper()
        if (not part or part[-1] in " ." or any(ord(ch) < 32 or ch in ':<>"|?*' for ch in part)
                or name in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
                or len(name) == 4 and name[:3] in ("COM", "LPT") and name[3] in "123456789¹²³"):
            raise OSError(f"不支持路径组件：{part!r}")
    return path


def _named_file_information(handle: int, path: Path, directory: bool) -> _FileInformation:
    info = _FileInformation()
    if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
        raise ctypes.WinError(ctypes.get_last_error())
    # 常见路径小于 512 个宽字符：先用小缓冲，避免每次校验都清零 64 KiB。
    # 超长路径再按 API 返回的所需长度扩容一次，语义与固定 32768 缓冲一致。
    actual = ctypes.create_unicode_buffer(512)
    length = kernel32.GetFinalPathNameByHandleW(handle, actual, len(actual), 0)
    if length >= len(actual):
        actual = ctypes.create_unicode_buffer(length + 1)
        length = kernel32.GetFinalPathNameByHandleW(handle, actual, len(actual), 0)
    text = str(path)
    extended = "\\\\?\\UNC\\" + text[2:] if text.startswith("\\\\") else "\\\\?\\" + text
    if (kernel32.GetFileType(handle) != 1 or info.attributes & _REPARSE_POINT
            or bool(info.attributes & _DIRECTORY) != directory or not directory and info.links != 1
            or not 0 < length < len(actual)
            or actual.value.rstrip("\\").lower() != extended.rstrip("\\").lower()):
        raise OSError(f"拒绝链接、重解析点、路径别名或非普通对象：{path}")
    return info


def _check_handle(handle: int, path: Path, directory: bool) -> _FileInformation:
    info = _named_file_information(handle, path, directory)
    if directory:
        case_flags = wintypes.DWORD()
        if not kernel32.GetFileInformationByHandleEx(handle, _FILE_CASE_SENSITIVE_INFO, ctypes.byref(case_flags),
                                                     ctypes.sizeof(case_flags)):
            raise ctypes.WinError(ctypes.get_last_error())
        if case_flags.value:
            raise OSError(f"不支持区分大小写的目录：{path}")
    return info


def directory_identity(path: str | Path) -> tuple[int, int, int]:
    root = Path(path)
    handle = kernel32.CreateFileW(str(root), FILE_LIST_DIRECTORY | 0x80, FILE_SHARE_ALL, None,
                                  OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | _OPEN_REPARSE_POINT, None)
    if handle == INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return _check_handle(handle, root, True).identity
    finally:
        close_handle(handle)


@contextmanager
def _open_child(parent: PinnedDirectory, name: str, access: int, share: int, disposition: int,
                *, directory: bool = False):
    path = safe_file_path(parent.path / name)
    if path.parent != parent.path or path.name != name:
        raise OSError("只能打开当前目录中的直接子项")
    encoded = name.encode("utf-16-le")
    if len(encoded) > 510:
        raise OSError("文件名超过 NTFS 上限")
    text = ctypes.create_string_buffer(encoded, len(encoded) + 2)
    native_name = _UnicodeString(len(encoded), len(text), ctypes.addressof(text))
    # Relative opens keep the operation bound to the verified directory even if its DOS name changes.
    attrs = _ObjectAttributes(ctypes.sizeof(_ObjectAttributes), parent.handle, ctypes.pointer(native_name),
                              0x1040, None, None)  # OBJ_DONT_REPARSE | OBJ_CASE_INSENSITIVE
    status, handle = _IoStatusBlock(), wintypes.HANDLE()
    options = 0x20 | (1 if directory else 0x40 | _OPEN_REPARSE_POINT)
    result = ntdll.NtCreateFile(ctypes.byref(handle), access | 0x100000, ctypes.byref(attrs),
                                ctypes.byref(status), None, 0x80, share, disposition, options, None, 0)
    if result < 0:
        raise ctypes.WinError(ntdll.RtlNtStatusToDosError(result), descr=f"无法打开 {path}")
    try:
        yield handle.value, _check_handle(handle.value, path, directory)
    finally:
        close_handle(handle.value)


@contextmanager
def pinned_directory(path: str | Path, *, create: bool = False):
    path = safe_file_path(path)
    if kernel32.GetDriveTypeW(path.anchor) != 3:
        raise OSError(f"拒绝网络盘或非固定磁盘：{path}")
    root = Path(path.anchor)
    handle = kernel32.CreateFileW(str(root), _DIRECTORY_ACCESS, _SHARE_READ_WRITE, None,
                                  OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | _OPEN_REPARSE_POINT, None)
    if handle == INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error())
    with ExitStack() as stack:
        stack.callback(close_handle, handle)
        fs = ctypes.create_unicode_buffer(32)
        if not kernel32.GetVolumeInformationByHandleW(handle, None, 0, None, None, None, fs, len(fs)):
            raise ctypes.WinError(ctypes.get_last_error())
        if fs.value != "NTFS":
            raise OSError(f"只支持本地 NTFS：{path}")
        parent = PinnedDirectory(root, handle, _check_handle(handle, root, True).identity)
        for part in path.parts[1:]:
            parent = stack.enter_context(pinned_child(parent, part, create=create))
        yield parent


@contextmanager
def pinned_child(parent: PinnedDirectory, name: str, *, create: bool = False):
    disposition = _NT_OPEN_IF if create else _NT_OPEN
    with _open_child(parent, name, _DIRECTORY_ACCESS, _SHARE_READ_WRITE, disposition,
                     directory=True) as (handle, info):
        yield PinnedDirectory(parent.path / name, handle, info.identity)


@contextmanager
def pinned_parent(path: Path, root: Path, identity: tuple[int, int, int] | None):
    with ExitStack() as opened:
        parent = opened.enter_context(pinned_directory(root))
        if identity is not None and parent.identity != identity:
            raise OSError("监听根已被替换")
        for name in path.parent.relative_to(root).parts:
            parent = opened.enter_context(pinned_child(parent, name))
        yield parent


@contextmanager
def checked_file(parent: PinnedDirectory, name: str, *, write: bool = False,
                 create: bool = False, delete: bool = False):
    access = _GENERIC_READ | (_GENERIC_WRITE if write else 0) | (_DELETE if delete else 0)
    share = 0 if write or delete else _SHARE_READ
    with _open_child(parent, name, access, share, _NT_CREATE if create else _NT_OPEN) as opened:
        yield opened


@contextmanager
def verified_file(path: str | Path, *, share: int = _SHARE_READ):
    """Open a regular local file with verified final path and share-read handle.

    The returned handle rejects writes/deletes/replacements while held.  Path
    reparse points, hard links, aliases and non-disk objects are rejected so
    callers can safely hand the handle to Rust for a stable scan.
    """
    target = safe_file_path(path)
    raw = kernel32.CreateFileW(str(target), _GENERIC_READ, share, None, OPEN_EXISTING,
                               _OPEN_REPARSE_POINT, None)
    if not raw or raw == INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error())
    handle = int(raw)
    try:
        info = _check_handle(handle, target, False)
        yield handle, info
    finally:
        close_handle(handle)


@contextmanager
def file_stream(handle: int, *, write: bool = False):
    process, duplicate = kernel32.GetCurrentProcess(), wintypes.HANDLE()
    if not kernel32.DuplicateHandle(process, handle, process, ctypes.byref(duplicate), 0, False, 2):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(duplicate.value, os.O_BINARY | (os.O_RDWR if write else os.O_RDONLY))
    except OSError:
        close_handle(duplicate.value)
        raise
    try:
        stream = os.fdopen(fd, "r+b" if write else "rb")
    except OSError:
        os.close(fd)
        raise
    with stream:
        yield stream


def read_open_file(handle: int, limit: int) -> bytes:
    with file_stream(handle) as stream:
        stream.seek(0)
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise OSError("超过文件读取上限")
    return data


def read_verified_handle(handle: int, expected_size: int) -> bytes:
    """从已验证句柄读取精确长度内容；小文件优先走 Rust，失败时回退 Python 流。

    调用方已通过 ``checked_file`` / ``verified_file`` 校验并持有只共享读句柄，
    因此这里要求实际读取长度严格等于 ``expected_size``。Rust 路径不可用时
    保持原 ``read_open_file`` 的异常语义。Rust C ABI 需要经 ctypes 再拷贝一次
    到 Python bytes，因此仅在 <=128 KiB 的小文件上启用；更大文件继续用
    Python 文件流单次读取，避免多一次内存拷贝拖慢中等文件。
    """
    size = int(expected_size)
    if 0 < size <= _RUST_HANDLE_READ_MAX:
        try:
            from .. import rust_core

            data = rust_core.read_handle_bytes(handle, size)
        except Exception:  # noqa: BLE001 - 旧 DLL/桥异常回退 Python 读取
            data = None
        if isinstance(data, bytes) and len(data) == size:
            return data
    return read_open_file(handle, size)


def delete_open_file(handle: int) -> None:
    delete, status = wintypes.BOOLEAN(True), _IoStatusBlock()
    result = ntdll.NtSetInformationFile(handle, ctypes.byref(status), ctypes.byref(delete),
                                        ctypes.sizeof(delete), 13)
    if result < 0:
        raise ctypes.WinError(ntdll.RtlNtStatusToDosError(result))


def write_open_file(handle: int, content: bytes) -> None:
    with file_stream(handle, write=True) as stream:
        stream.seek(0)
        stream.write(content)
        stream.truncate()
        stream.flush()
        os.fsync(stream.fileno())


def atomic_file(parent: PinnedDirectory, name: str, content: bytes, *, replace: bool,
                authorize_write: Callable[[], None] | None = None) -> tuple[int, int, int]:
    path = safe_file_path(parent.path / name)
    if path.parent != parent.path or path.name != name:
        raise OSError("只能写入当前目录中的直接子项")
    encoded = name.encode("utf-16-le")
    if len(encoded) > 510:
        raise OSError("文件名超过 NTFS 上限")
    if authorize_write is not None:
        authorize_write()
    with checked_file(parent, f".dreamav-{uuid.uuid4().hex}.tmp", write=True, create=True, delete=True) as (handle, info):
        try:
            write_open_file(handle, content)
            if read_open_file(handle, len(content)) != content:
                raise OSError("暂存文件与待提交内容不一致")
            data = ctypes.create_string_buffer(ctypes.sizeof(_RenameInformation) + len(encoded))
            rename = _RenameInformation.from_buffer(data)
            rename.replace, rename.root, rename.name_length = replace, parent.handle, len(encoded)
            ctypes.memmove(ctypes.addressof(data) + _RenameInformation.name.offset, encoded, len(encoded))
            status = _IoStatusBlock()
            if authorize_write is not None:
                authorize_write()
            result = ntdll.NtSetInformationFile(handle, ctypes.byref(status), data, len(data), 10)
            if result < 0:
                raise ctypes.WinError(ntdll.RtlNtStatusToDosError(result))
        except OSError:
            delete_open_file(handle)
            raise
        return info.identity


def sha256_file(path: str | Path, max_bytes: int | None = None) -> str:
    digest = hashlib.sha256()
    read = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            read += len(chunk)
            if max_bytes is not None and read >= max_bytes:
                break
    return digest.hexdigest()


def file_signature(path: str | Path) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return int(st.st_size), int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9)))


def expand_env(text: str) -> str:
    return os.path.expandvars(os.path.expanduser(str(text or "")))


def norm_path(path: str | Path) -> str:
    """用于比较的规范路径（小写、去尾斜杠、不做 resolve 以免网络盘阻塞）。"""
    text = os.path.abspath(os.path.normpath(str(path)))
    return text.rstrip("\\/").lower()


_DOS_DEVICE_MAP: dict[str, str] | None = None


def _dos_device_map() -> dict[str, str]:
    global _DOS_DEVICE_MAP
    if _DOS_DEVICE_MAP is not None:
        return _DOS_DEVICE_MAP
    mapping: dict[str, str] = {}
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        drive = f"{letter}:"
        if not os.path.exists(drive + "\\"):
            continue
        buffer = ctypes.create_unicode_buffer(1024)
        if kernel32.QueryDosDeviceW(drive, buffer, len(buffer)):
            target = buffer.value.rstrip("\\").lower()
            if target:
                mapping[target] = drive
    _DOS_DEVICE_MAP = mapping
    return mapping


def nt_to_dos_path(path: str | Path) -> str:
    """把 ETW 的 ``\\Device\\HarddiskVolumeN\\...`` 转成 DOS 路径。

    转换失败时原样返回，调用方应再尝试 ``psutil.Process(pid).exe()``；
    不要把 NT 设备路径直接当成可扫描的文件路径。
    """
    text = str(path or "")
    if not text.lower().startswith("\\device\\"):
        return text
    lowered = text.lower()
    for device, drive in _dos_device_map().items():
        if lowered == device:
            return drive + "\\"
        if lowered.startswith(device + "\\"):
            return drive + text[len(device):]
    return text


# ---------------------------------------------------------------- 文件变更订阅
@dataclass(frozen=True)
class FileChange:
    root: str
    action: str  # added|removed|modified|renamed_old|renamed_new|overflow|burst
    path: str
    source: int = 0
    count: int = 0
    burst_counted: bool = False
    stabilized: bool = False


_ACTION_NAMES = {
    1: "added",
    2: "removed",
    3: "modified",
    4: "renamed_old",
    5: "renamed_new",
}


class DirChangeWatcher:
    """一个目录（可递归）的 ReadDirectoryChangesW 订阅线程。

    ``on_change`` 在订阅线程里调用，必须快速返回（只入队，不做扫描/IO）。
    ``on_error`` 用于把打开失败/读失败上报给核心，便于界面显示「降级」。
    """

    def __init__(self, root: str, on_change: Callable[[FileChange], None],
                 stop_event: Any, recursive: bool = True,
                 on_error: Callable[[str, str], None] | None = None,
                 expected_identity: tuple[int, int, int] | None = None, source: int = 0) -> None:
        self.root = str(root)
        self.expected_identity = expected_identity
        self.source = source
        self._on_change = on_change
        self._on_error = on_error
        self._stop = stop_event
        self._recursive = bool(recursive)
        self._thread: Any = None
        self._overlapped = OVERLAPPED()
        self._buffer = ctypes.create_string_buffer(64 * 1024)
        self.error = ""
        self.ready = __import__("threading").Event()
        self._closing = __import__("threading").Event()

    def start(self) -> DirChangeWatcher:
        import threading

        self._thread = threading.Thread(target=self._run, name=f"guard-file-{self.root[-24:]}",
                                        daemon=True)
        self._thread.start()
        return self

    def join(self, timeout: float = 2.0) -> None:
        if self._thread is not None and self._thread.ident is not None:
            self._thread.join(timeout=timeout)

    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def stop(self) -> None:
        self._closing.set()

    def _fail(self, message: str) -> None:
        self.error = message
        if self._on_error is not None:
            try:
                self._on_error(self.root, message)
            except Exception:
                pass

    def _run(self) -> None:
        handle = kernel32.CreateFileW(
            self.root, FILE_LIST_DIRECTORY | 0x80, FILE_SHARE_ALL, None, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | _OPEN_REPARSE_POINT | FILE_FLAG_OVERLAPPED, None,
        )
        if not handle or int(handle) == INVALID_HANDLE_VALUE:
            self._fail(f"打开目录失败: {ctypes.WinError(ctypes.get_last_error())}")
            return
        event = 0
        try:
            event = create_event(True)
        except OSError as exc:
            self._fail(str(exc))
            close_handle(handle)
            return
        pending = False
        try:
            root = Path(self.root)
            identity = _check_handle(handle, root, True).identity
            if self.expected_identity is not None and identity != self.expected_identity:
                self._fail("订阅打开前监听根已被替换")
                return
            self._overlapped.hEvent = event
            if not self._stop.is_set() and not self._closing.is_set():
                pending = self._issue(handle)
            if pending:
                self.ready.set()
            while pending and not self._stop.is_set() and not self._closing.is_set():
                rc = wait_handle(event, 200)
                if rc == WAIT_TIMEOUT:
                    continue
                if rc != WAIT_OBJECT_0:
                    self._fail(f"目录通知等待失败: {ctypes.WinError(ctypes.get_last_error())}")
                    break
                done = wintypes.DWORD()
                ok = kernel32.GetOverlappedResult(handle, ctypes.byref(self._overlapped),
                                                  ctypes.byref(done), False)
                err = 0 if ok else ctypes.get_last_error()
                if err not in (0, ERROR_NOTIFY_ENUM_DIR):
                    pending = self._overlapped.Internal == STATUS_PENDING
                    if err != ERROR_OPERATION_ABORTED or not (self._stop.is_set() or self._closing.is_set()):
                        self._fail(f"目录通知完成失败: {ctypes.WinError(err)}")
                    break
                pending = False
                if _named_file_information(handle, root, True).identity != identity:
                    self._fail("目录通知的句柄已不再对应原监听根")
                    break
                self._handle_event(0 if err else done.value)
                if self._stop.is_set() or self._closing.is_set():
                    break
                reset_event(event)
                pending = self._issue(handle)
        except Exception as exc:
            self._fail(f"目录通知线程失败: {exc}")
        finally:
            self.ready.clear()
            if pending:
                cancel_io(int(handle), self._overlapped)
                done = wintypes.DWORD()
                kernel32.GetOverlappedResult(handle, ctypes.byref(self._overlapped),
                                             ctypes.byref(done), True)
                if self._overlapped.Internal == STATUS_PENDING:
                    self._fail("目录通知取消后仍未完成，保留句柄与缓冲区")
                    while self._overlapped.Internal == STATUS_PENDING:
                        time.sleep(0.1)
            close_handle(handle)
            close_handle(event)

    def _issue(self, handle: Any) -> bool:
        ok = kernel32.ReadDirectoryChangesW(
            handle, self._buffer, len(self._buffer), bool(self._recursive),
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
            FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE |
            FILE_NOTIFY_CHANGE_CREATION,
            None, ctypes.byref(self._overlapped), None,
        )
        if ok:
            return True
        err = ctypes.get_last_error()
        if err == ERROR_IO_PENDING:
            return True
        self._fail(f"ReadDirectoryChangesW 失败: {ctypes.WinError(err)}")
        return False

    def _handle_event(self, count: int) -> None:
        if count == 0:
            self._on_change(FileChange(self.root, "overflow", self.root, self.source))
            return
        if not 0 < count <= len(self._buffer):
            raise ValueError("目录通知字节数超出缓冲区")
        data = self._buffer[:count]
        changes = []
        offset = 0
        header = struct.Struct("<III")
        while True:
            name_start = offset + header.size
            if name_start > count:
                raise ValueError("目录通知记录头不完整")
            next_offset, action, name_length = header.unpack_from(data, offset)
            name_end = name_start + name_length
            if not name_length or name_length % 2 or name_end > count:
                raise ValueError("目录通知文件名长度无效")
            name = data[name_start:name_end].decode("utf-16-le", errors="surrogatepass")
            parts = name.replace("/", "\\").split("\\")
            if action not in _ACTION_NAMES or "\x00" in name or ":" in name or any(
                    part in ("", ".", "..") for part in parts):
                raise ValueError("目录通知动作或相对路径无效")
            changes.append(FileChange(self.root, _ACTION_NAMES[action], os.path.join(self.root, name), self.source))
            if not next_offset:
                break
            if next_offset % 4 or next_offset < name_end - offset or offset + next_offset + header.size > count:
                raise ValueError("目录通知记录偏移无效")
            offset += next_offset
        for change in changes:
            if self._stop.is_set() or self._closing.is_set():
                break
            self._on_change(change)


class RegistryNotifyWatcher:
    """一组注册表键的变更通知线程（最多 60 个键/线程）。"""

    def __init__(self, watches: dict[str, RegistryWatchSpec],
                 on_change: Callable[[RegistryWatchSpec], None],
                 stop_event: Any, on_error: Callable[[str, str], None] | None = None) -> None:
        self.watches = dict(watches)
        self.coverage: dict[str, tuple[RegistryWatchSpec, str, str]] = {}
        self.error = ""
        self._on_change = on_change
        self._stop = stop_event
        self._on_error = on_error
        self._closing = __import__("threading").Event()
        self._thread: Any = None
        self._entries: dict[str, tuple[RegistryWatchSpec, int, int]] = {}

    def start(self) -> RegistryNotifyWatcher:
        import threading

        self._thread = threading.Thread(target=self._run, name="guard-registry-notify", daemon=True)
        self._thread.start()
        return self

    def join(self, timeout: float = 2.0) -> None:
        if self._thread is not None and self._thread.ident is not None:
            self._thread.join(timeout=timeout)

    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def stop(self) -> None:
        self._closing.set()

    def _run(self) -> None:
        try:
            self._listen()
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            if self._on_error is not None:
                self._on_error("registry", self.error)
        finally:
            self.coverage = {}
            for watch_id in list(self._entries):
                self._remove(watch_id)

    def _report_error(self, spec: RegistryWatchSpec, message: str) -> tuple[RegistryWatchSpec, str, str]:
        row = (spec, "error", message)
        previous = self.coverage.get(spec.id)
        if self._on_error is not None and (previous != row or previous[0] is not spec):
            self._on_error(spec.id, message)
        return row

    def _remove(self, watch_id: str) -> None:
        _, handle, event = self._entries.pop(watch_id)
        close_reg_key(handle)
        close_handle(event)

    def _reconcile(self, desired: dict[str, RegistryWatchSpec]) -> None:
        for watch_id, (spec, _, _) in tuple(self._entries.items()):
            if desired.get(watch_id) is not spec:
                self._remove(watch_id)
        coverage = {key: (row[0], "armed", "") for key, row in self._entries.items()}
        added = []
        for watch_id, spec in desired.items():
            if self._stop.is_set() or self._closing.is_set():
                break
            if watch_id in self._entries:
                continue
            handle, rc = open_reg_key(spec.key)
            if rc in (2, 3):
                coverage[watch_id] = (spec, "missing", "")
                continue
            if rc or not handle:
                coverage[watch_id] = self._report_error(spec, f"打开失败 rc={rc}")
                continue
            event = 0
            try:
                event = create_event(True)
                rc = notify_reg_key(handle, event, spec.subtree)
                if rc:
                    coverage[watch_id] = self._report_error(spec, f"通知订阅失败 rc={rc}")
                    continue
                self._entries[watch_id] = (spec, handle, event)
                coverage[watch_id] = (spec, "armed", "")
                added.append(spec)
            except OSError as exc:
                coverage[watch_id] = self._report_error(spec, str(exc))
            finally:
                if watch_id not in self._entries:
                    close_reg_key(handle)
                    close_handle(event)
        self.coverage = coverage
        for spec in added:
            if self.watches.get(spec.id) is spec and not self._closing.is_set():
                self._on_change(spec)

    def _listen(self) -> None:
        applied = None
        retry_at = 0.0
        while not self._stop.is_set() and not self._closing.is_set():
            desired = self.watches
            now = time.monotonic()
            if applied is not desired or now >= retry_at:
                self._reconcile(desired)
                applied = desired
                retry_at = now + 5.0
            if not self._entries:
                self._closing.wait(0.3)
                continue
            rows = tuple(self._entries.values())
            rc = wait_many([row[2] for row in rows], 300)
            if rc == WAIT_TIMEOUT:
                continue
            index = int(rc) - WAIT_OBJECT_0
            if not 0 <= index < len(rows):
                raise ctypes.WinError(ctypes.get_last_error())
            spec, handle, event = rows[index]
            if self._stop.is_set() or self._closing.is_set():
                break
            if self.watches.get(spec.id) is not spec:
                continue
            reset_event(event)
            rc = notify_reg_key(handle, event, spec.subtree)
            if rc:
                self._remove(spec.id)
                row = self._report_error(spec, f"通知重新订阅失败 rc={rc}")
                self.coverage = {**self.coverage, spec.id: row}
            self._on_change(spec)


@dataclass(frozen=True)
class RegistryWatchSpec:
    """注册表订阅规格（由 rules.RegTarget 转换而来）。"""

    id: str
    key: str
    subtree: bool = False
    values: tuple[str, ...] = ()
    subkeys: bool = False
    fields: tuple[str, ...] = ()
    kind: str = "hardening"
    label: str = ""
    severity: str = "medium"
    rule_id: str = ""
    value_pattern: str | None = None   # 只关心匹配的值名（用户值级规则）

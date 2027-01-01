"""用户态文件过滤器客户端，与 DreamAVFilter 的协议版本 10 同步。"""
from __future__ import annotations

import ctypes
import os
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import wintypes
from functools import lru_cache
from typing import Any

from .client import (
    INVALID_HANDLE_VALUE, OPEN_EXISTING, R0Error, _write_wide_array, dos_to_native_path,
)

FILTER_PORT = r"\DreamAVFilterPort"
STATUS_PORT = r"\DreamAVFilterStatusPort"
PROTECT_PORT = r"\DreamAVFilterProtectPort"
BACKUP_PORT = r"\DreamAVFilterBackupPort"
PROTOCOL_VERSION = 11
OP_OPEN = 1
OP_CLOSE = 2
OP_WRITE = 3
OP_DELETE = 4
OP_RENAME = 5
OP_TRUNCATE = 6
MESSAGE_EVENT = 1
MESSAGE_SCAN_REQUEST = 2
MESSAGE_BACKUP_REQUEST = 3
DECISION_ALLOW = 0
DECISION_BLOCK = 1
DECISION_ERROR = 2
CONTROL_SET_POLICY = 1
CONTROL_GET_STATUS = 2
CONTROL_SET_PROTECTED_ROOT = 3
CONTROL_RESET_POLICY = 4
CONTROL_ACCESS_BEGIN = 5
CONTROL_ACCESS_ADD_RULE = 6
CONTROL_ACCESS_ADD_PROCESS = 7
CONTROL_ACCESS_COMMIT = 8
CONTROL_ACCESS_STATUS = 9
CONTROL_ACCESS_CLEAR = 10
ACCESS_RULE_PATH_CHARS = 400
ACCESS_PROC_PATH_CHARS = 300
ACCESS_FLAG_DIRECTORY = 1
ACCESS_PERM_READ = 1
ACCESS_PERM_WRITE = 2
ACCESS_PERM_DELETE = 4
ACCESS_PERM_RENAME = 8
ACCESS_PERM_ALL = ACCESS_PERM_READ | ACCESS_PERM_WRITE | ACCESS_PERM_DELETE | ACCESS_PERM_RENAME
ACCESS_STATUS_SIZE = 80
DEFAULT_GATE_TIMEOUT_MS = 5000
MIN_GATE_TIMEOUT_MS = 250
MAX_GATE_TIMEOUT_MS = 10000
MAX_FILE_CHARS = 1024
MAX_PROCESS_CHARS = 1024
FILE_MESSAGE_SIZE = 4136
CONTROL_SIZE = 2080
FILTER_STATUS_SIZE = 252
THREAD_TERMINATE = 0x0001
FILE_READ_ATTRIBUTES = 0x0080
FILE_SHARE_READ_WRITE = 0x0003
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
VOLUME_NAME_NT = 0x00000002
DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
FILE_STANDARD_INFO = 1
SYNC_READ_INTERVAL = 0.25
HRESULT_OPERATION_ABORTED = -2147023901

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_fltlib = ctypes.WinDLL("fltlib", use_last_error=True)

_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL
_kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]
_kernel32.CreateFileW.restype = wintypes.HANDLE
_kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
_kernel32.GetDriveTypeW.restype = wintypes.UINT
_kernel32.GetSystemWindowsDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
_kernel32.GetSystemWindowsDirectoryW.restype = wintypes.UINT
_kernel32.GetFinalPathNameByHandleW.argtypes = [
    wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
]
_kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
_kernel32.GetFileInformationByHandleEx.argtypes = [
    wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
]
_kernel32.GetFileInformationByHandleEx.restype = wintypes.BOOL
_kernel32.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
_kernel32.QueryDosDeviceW.restype = wintypes.DWORD
_kernel32.FindFirstVolumeW.argtypes = [wintypes.LPWSTR, wintypes.DWORD]
_kernel32.FindFirstVolumeW.restype = wintypes.HANDLE
_kernel32.FindNextVolumeW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD]
_kernel32.FindNextVolumeW.restype = wintypes.BOOL
_kernel32.FindVolumeClose.argtypes = [wintypes.HANDLE]
_kernel32.FindVolumeClose.restype = wintypes.BOOL
_fltlib.FilterConnectCommunicationPort.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPCVOID, wintypes.WORD,
    wintypes.LPVOID, ctypes.POINTER(wintypes.HANDLE),
]
_kernel32.CreateEventW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL,
                                    wintypes.LPCWSTR]
_kernel32.CreateEventW.restype = wintypes.HANDLE
_kernel32.CancelSynchronousIo.argtypes = [wintypes.HANDLE]
_kernel32.CancelSynchronousIo.restype = wintypes.BOOL
_kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel32.OpenThread.restype = wintypes.HANDLE
_kernel32.GetCurrentThreadId.restype = wintypes.DWORD
_fltlib.FilterConnectCommunicationPort.restype = ctypes.c_long
_fltlib.FilterGetMessage.argtypes = [
    wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, wintypes.LPVOID,
]
_fltlib.FilterGetMessage.restype = ctypes.c_long
_fltlib.FilterReplyMessage.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD]
_fltlib.FilterReplyMessage.restype = ctypes.c_long
_fltlib.FilterSendMessage.argtypes = [
    wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, wintypes.LPVOID,
    wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
]
_fltlib.FilterSendMessage.restype = ctypes.c_long


class _FileStandardInfo(ctypes.Structure):
    _fields_ = [
        ("allocation_size", ctypes.c_longlong), ("end_of_file", ctypes.c_longlong),
        ("number_of_links", wintypes.DWORD), ("delete_pending", wintypes.BOOLEAN),
        ("directory", wintypes.BOOLEAN),
    ]


class _FilterMessageHeader(ctypes.Structure):
    _fields_ = [("reply_length", wintypes.ULONG), ("message_id", ctypes.c_ulonglong)]


class _FileMessage(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.ULONG), ("version", wintypes.ULONG),
        ("message_type", wintypes.ULONG), ("request_id", wintypes.ULONG),
        ("operation", wintypes.ULONG), ("process_id", wintypes.ULONG),
        ("desired_access", wintypes.ULONG), ("create_options", wintypes.ULONG),
        ("path_chars", wintypes.ULONG), ("process_chars", wintypes.ULONG),
        ("path", wintypes.WCHAR * MAX_FILE_CHARS),
        ("process_path", wintypes.WCHAR * MAX_PROCESS_CHARS),
    ]


class _ScanReply(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.ULONG), ("version", wintypes.ULONG),
        ("request_id", wintypes.ULONG), ("decision", wintypes.ULONG),
    ]


class _ReplyHeader(ctypes.Structure):
    _fields_ = [("status", ctypes.c_long), ("message_id", ctypes.c_ulonglong)]


class _ReplyPacket(ctypes.Structure):
    _fields_ = [("header", _ReplyHeader), ("reply", _ScanReply)]


class _Control(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.ULONG), ("version", wintypes.ULONG),
        ("command", wintypes.ULONG), ("gate_enabled", wintypes.ULONG),
        ("fail_closed", wintypes.ULONG), ("timeout_ms", wintypes.ULONG),
        ("test_mode", wintypes.ULONG), ("path_chars", wintypes.ULONG),
        ("path", wintypes.WCHAR * MAX_FILE_CHARS),
    ]


class _FilterStatus(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.ULONG), ("version", wintypes.ULONG),
        ("connected", wintypes.ULONG), ("gate_enabled", wintypes.ULONG),
        ("fail_closed", wintypes.ULONG), ("timeout_ms", wintypes.ULONG),
        ("test_mode", wintypes.ULONG), ("generation", wintypes.ULONG),
        ("protected_root_enabled", wintypes.ULONG),
        ("protected_writes_blocked", wintypes.ULONG),
        ("protected_name_errors", wintypes.ULONG),
        ("allowed", wintypes.ULONG), ("blocked", wintypes.ULONG),
        ("timeouts", wintypes.ULONG), ("invalid_replies", wintypes.ULONG),
        ("send_errors", wintypes.ULONG), ("name_errors", wintypes.ULONG),
        ("dropped_events", wintypes.ULONG), ("disconnects", wintypes.ULONG),
        ("fallback_allowed", wintypes.ULONG), ("fallback_blocked", wintypes.ULONG),
        ("broker_errors", wintypes.ULONG), ("busy", wintypes.ULONG),
        ("last_status", ctypes.c_long), ("last_request_id", wintypes.ULONG),
        ("event_build_errors", wintypes.ULONG),
        ("event_send_errors", wintypes.ULONG),
        ("last_event_status", ctypes.c_long),
        ("open_sent", wintypes.ULONG),
        ("close_sent", wintypes.ULONG),
        ("open_build_errors", wintypes.ULONG),
        ("close_build_errors", wintypes.ULONG),
        ("open_send_errors", wintypes.ULONG),
        ("close_send_errors", wintypes.ULONG),
        ("last_open_status", ctypes.c_long),
        ("last_close_status", ctypes.c_long),
        ("event_calls_open", wintypes.ULONG),
        ("event_calls_close", wintypes.ULONG),
        ("open_skipped_irql", wintypes.ULONG),
        ("open_skipped_security", wintypes.ULONG),
        ("open_skipped_broker", wintypes.ULONG),
        ("broker_pid", wintypes.ULONG),
        ("open_skipped_no_broker", wintypes.ULONG),
        ("open_skipped_self", wintypes.ULONG),
        ("open_built", wintypes.ULONG),
        ("open_interesting", wintypes.ULONG),
        ("open_not_interesting", wintypes.ULONG),
        ("last_open_ext_chars", wintypes.USHORT),
        ("last_open_ext", wintypes.WCHAR * 16),
        ("last_reply_length", wintypes.ULONG),
        ("last_reply_size", wintypes.ULONG),
        ("last_reply_version", wintypes.ULONG),
        ("last_reply_request_id", wintypes.ULONG),
        ("last_reply_decision", wintypes.ULONG),
        ("last_reply_message_status", wintypes.ULONG),
        ("last_reply_status", ctypes.c_long),
    ]


class _AccessStatus(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.ULONG), ("version", wintypes.ULONG),
        ("controller_connected", wintypes.ULONG),
        ("controller_pid", wintypes.ULONG),
        ("enabled", wintypes.ULONG), ("generation", wintypes.ULONG),
        ("rule_count", wintypes.ULONG), ("process_count", wintypes.ULONG),
        ("blocked_open", wintypes.ULONG), ("blocked_read", wintypes.ULONG),
        ("blocked_write", wintypes.ULONG), ("blocked_set_info", wintypes.ULONG),
        ("blocked_query", wintypes.ULONG), ("blocked_directory", wintypes.ULONG),
        ("allowed_open", wintypes.ULONG), ("allowed_read", wintypes.ULONG),
        ("allowed_write", wintypes.ULONG), ("name_errors", wintypes.ULONG),
        ("process_path_errors", wintypes.ULONG), ("reserved", ctypes.c_long),
    ]


if (ctypes.sizeof(_Control) != CONTROL_SIZE or
        ctypes.sizeof(_FilterStatus) != FILTER_STATUS_SIZE or
        ctypes.sizeof(_AccessStatus) != ACCESS_STATUS_SIZE):
    raise RuntimeError("过滤器协议结构布局与内核头文件不匹配")


class FilterError(R0Error):
    pass


def _hresult(error: int) -> str:
    return f"HRESULT=0x{error & 0xFFFFFFFF:08X}"


def _query_device_name(name: str) -> str | None:
    buffer = ctypes.create_unicode_buffer(1024)
    if not _kernel32.QueryDosDeviceW(name, buffer, len(buffer)):
        return None
    return buffer.value.rstrip("\\")


@lru_cache(maxsize=1)
def _device_mounts() -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        drive = f"{letter}:"
        native = _query_device_name(drive)
        if native and native.lower().startswith("\\device\\"):
            pairs.append((native.lower(), drive))

    volume_name = ctypes.create_unicode_buffer(1024)
    volume = _kernel32.FindFirstVolumeW(volume_name, len(volume_name))
    invalid_handle = ctypes.c_void_p(-1).value
    if volume and ctypes.cast(volume, ctypes.c_void_p).value != invalid_handle:
        try:
            while True:
                name = volume_name.value
                device = _query_device_name(name[4:].rstrip("\\")) if name.startswith("\\\\?\\") else None
                if device and device.lower().startswith("\\device\\"):
                    pairs.append((device.lower(), name))
                if not _kernel32.FindNextVolumeW(volume, volume_name, len(volume_name)):
                    break
        finally:
            _kernel32.FindVolumeClose(volume)

    pairs.sort(key=lambda pair: len(pair[0]), reverse=True)
    return tuple(pairs)


def native_to_dos_path(path: str) -> str:
    """将设备路径映射到盘符、卷 GUID 或 UNC 路径。"""
    text = str(path or "")
    if not text:
        raise FilterError("过滤器没有提供文件路径")
    if len(text) >= 2 and text[1] == ":":
        return text
    low = text.lower()
    mup = "\\device\\mup\\"
    if low.startswith(mup):
        return "\\\\" + text[len(mup):]
    for native, mount in _device_mounts():
        if low == native or low.startswith(native + "\\"):
            return mount.rstrip("\\") + text[len(native):]
    raise FilterError(f"无法映射过滤器路径: {text}")


@contextmanager
def _open_protected_directory(path: str) -> Iterator[str]:
    if not path or "\x00" in path:
        raise ValueError("目录路径为空或包含 NUL")
    path = os.path.normpath(path)
    drive, tail = os.path.splitdrive(path)
    if (len(drive) != 2 or drive[1] != ":" or not tail.startswith("\\") or
            tail == "\\" or ":" in tail or
            _kernel32.GetDriveTypeW(drive + "\\") not in (DRIVE_FIXED, DRIVE_REMOVABLE)):
        raise ValueError("请选择本地盘符下的子目录，不能选择卷根目录或网络路径")
    expected = dos_to_native_path(path)
    handle = _kernel32.CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ_WRITE,
                                   None, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, None)
    if handle == INVALID_HANDLE_VALUE:
        error = ctypes.get_last_error()
        raise FilterError(f"无法打开所选目录: {ctypes.FormatError(error).strip()}", error)
    try:
        info = _FileStandardInfo()
        if not _kernel32.GetFileInformationByHandleEx(
                handle, FILE_STANDARD_INFO, ctypes.byref(info), ctypes.sizeof(info)):
            error = ctypes.get_last_error()
            raise FilterError(f"无法读取目录属性: {ctypes.FormatError(error).strip()}", error)
        if not info.directory or info.delete_pending:
            raise ValueError("所选路径不是可用目录")
        buffer = ctypes.create_unicode_buffer(MAX_FILE_CHARS)
        length = _kernel32.GetFinalPathNameByHandleW(handle, buffer, len(buffer), VOLUME_NAME_NT)
        if length == 0:
            error = ctypes.get_last_error()
            raise FilterError(f"无法解析所选目录: {ctypes.FormatError(error).strip()}", error)
        if length >= len(buffer):
            raise ValueError("所选目录的实际路径过长")
        native = buffer.value.rstrip("\\")
        if os.path.normcase(native) != os.path.normcase(expected):
            raise ValueError("请选择目录的实际位置，不使用链接、挂载点或路径别名")
        yield native
    finally:
        _kernel32.CloseHandle(handle)


def _message_dict(raw: _FileMessage) -> dict[str, Any]:
    native = str(raw.path or "")
    try:
        path = native_to_dos_path(native)
        path_error = ""
    except FilterError as exc:
        path = ""
        path_error = str(exc)
    if raw.message_type == MESSAGE_SCAN_REQUEST:
        message_type, operation = "scan", "scan"
    elif raw.message_type == MESSAGE_BACKUP_REQUEST:
        message_type = "backup"
        operation = {
            OP_WRITE: "write", OP_DELETE: "delete",
            OP_RENAME: "rename", OP_TRUNCATE: "truncate",
        }.get(int(raw.operation), "write")
    else:
        message_type = "event"
        operation = "open" if raw.operation == OP_OPEN else "close"
    return {
        "message_type": message_type,
        "request_id": int(raw.request_id),
        "operation": operation,
        "process_id": int(raw.process_id),
        "desired_access": int(raw.desired_access),
        "create_options": int(raw.create_options),
        "native_path": native,
        "path": path,
        "path_error": path_error,
        "process_path": str(raw.process_path or ""),
    }


class FilterClient:
    """过滤器通信端口客户端；文件事件端口需要管理员权限。"""

    def __init__(self, port_name: str = FILTER_PORT) -> None:
        self.port_name = port_name
        self._handle: int | None = None
        self._closing = threading.Event()
        self._read_lock = threading.Lock()
        self._handle_lock = threading.Lock()
        self._reader_thread_id: int | None = None

    @property
    def connected(self) -> bool:
        with self._handle_lock:
            return self._handle is not None

    def open(self) -> "FilterClient":
        with self._read_lock:
            with self._handle_lock:
                if self._handle is not None:
                    return self
                handle = wintypes.HANDLE()
                hr = _fltlib.FilterConnectCommunicationPort(
                    self.port_name, 1, None, 0, None, ctypes.byref(handle),
                )
                if hr < 0:
                    raise FilterError(f"连接 {self.port_name} 失败: {_hresult(hr)}", hr)
                self._handle = handle
                self._closing.clear()
                self._reader_thread_id = None
                return self

    def request_stop(self) -> None:
        self._closing.set()

    def cancel_read(self) -> None:
        with self._handle_lock:
            thread_id = self._reader_thread_id
        if thread_id is None:
            return
        thread = _kernel32.OpenThread(THREAD_TERMINATE, False, thread_id)
        if thread:
            try:
                _kernel32.CancelSynchronousIo(thread)
            finally:
                _kernel32.CloseHandle(thread)

    def close(self) -> None:
        self.request_stop()
        self.cancel_read()
        with self._read_lock:
            with self._handle_lock:
                if self._handle is not None:
                    if not _kernel32.CloseHandle(self._handle):
                        raise FilterError(
                            f"关闭过滤器端口失败: {_hresult(ctypes.get_last_error())}"
                        )
                    self._handle = None
                self._reader_thread_id = None

    def __enter__(self) -> "FilterClient":
        return self.open()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def read_message(self, timeout: float | None = None) -> tuple[int, dict[str, Any]]:
        with self._read_lock:
            if self._handle is None or self._closing.is_set():
                raise FilterError("DreamAVFilter 端口未连接")
            handle = self._handle
            reader = _kernel32.OpenThread(
                THREAD_TERMINATE, False, int(_kernel32.GetCurrentThreadId()),
            )
            if not reader:
                error = ctypes.get_last_error()
                raise FilterError(f"打开消息读取线程失败: {_hresult(error)}", error)
            with self._handle_lock:
                if self._closing.is_set() or self._handle != handle:
                    _kernel32.CloseHandle(reader)
                    raise FilterError("DreamAVFilter 端口未连接")
                self._reader_thread_id = int(_kernel32.GetCurrentThreadId())
            cancel_watch = threading.Event()
            deadline = time.monotonic() + timeout if timeout is not None else None

            def cancel_after_timeout() -> None:
                while not cancel_watch.is_set():
                    timed_out = deadline is not None and time.monotonic() >= deadline
                    if self._closing.is_set() or timed_out:
                        _kernel32.CancelSynchronousIo(reader)
                        cancel_watch.wait(SYNC_READ_INTERVAL)
                    else:
                        wait = SYNC_READ_INTERVAL
                        if deadline is not None:
                            wait = min(wait, max(0.0, deadline - time.monotonic()))
                        cancel_watch.wait(wait)

            watcher = threading.Thread(target=cancel_after_timeout, daemon=True)
            watcher.start()
            try:
                size = ctypes.sizeof(_FilterMessageHeader) + ctypes.sizeof(_FileMessage)
                buffer = ctypes.create_string_buffer(size)
                header = ctypes.cast(buffer, ctypes.POINTER(_FilterMessageHeader)).contents
                header.reply_length = ctypes.sizeof(_ReplyPacket)
                hr = _fltlib.FilterGetMessage(handle, buffer, size, None)
                if hr < 0:
                    if self._closing.is_set():
                        raise FilterError("过滤器消息读取已取消")
                    if hr == HRESULT_OPERATION_ABORTED or (
                        deadline is not None and time.monotonic() >= deadline
                    ):
                        raise TimeoutError("等待过滤器消息超时")
                    raise FilterError(f"FilterGetMessage 失败: {_hresult(hr)}", hr)
                if self._closing.is_set():
                    raise FilterError("过滤器消息读取已取消")
                body = ctypes.cast(ctypes.byref(buffer, ctypes.sizeof(_FilterMessageHeader)),
                                   ctypes.POINTER(_FileMessage)).contents
                if body.size != FILE_MESSAGE_SIZE or body.version != PROTOCOL_VERSION:
                    raise FilterError(
                        f"不支持的过滤器消息: size={body.size} version={body.version}"
                    )
                if body.path_chars >= MAX_FILE_CHARS or body.process_chars >= MAX_PROCESS_CHARS:
                    raise FilterError("过滤器消息中的路径长度无效")
                return int(header.message_id), _message_dict(body)
            finally:
                cancel_watch.set()
                watcher.join()
                _kernel32.CloseHandle(reader)
                with self._handle_lock:
                    self._reader_thread_id = None

    def read_event(self, timeout: float | None = None) -> dict[str, Any]:
        """读取一条文件事件；``timeout`` 秒内没有事件时抛 ``TimeoutError``。

        ``timeout`` 为 ``None`` 时沿用阻塞语义，仅适合已有明确事件来源的场景。
        """
        _message_id, event = self.read_message(timeout=timeout)
        return event

    def reply_scan(self, message_id: int, request_id: int, decision: int) -> None:
        packet = _ReplyPacket()
        packet.header.status = 0
        packet.header.message_id = int(message_id)
        packet.reply.size = ctypes.sizeof(_ScanReply)
        packet.reply.version = PROTOCOL_VERSION
        packet.reply.request_id = int(request_id)
        packet.reply.decision = int(decision)
        with self._handle_lock:
            if self._handle is None:
                raise FilterError("DreamAVFilter 端口未连接")
            hr = _fltlib.FilterReplyMessage(self._handle, ctypes.byref(packet),
                                            ctypes.sizeof(packet))
        if hr < 0:
            raise FilterError(f"FilterReplyMessage 失败: {_hresult(hr)}", hr)

    @staticmethod
    def _control(command: int, path: str = "") -> _Control:
        if "\x00" in path:
            raise ValueError("路径不能包含 NUL")
        control = _Control()
        control.size = ctypes.sizeof(_Control)
        control.version = PROTOCOL_VERSION
        control.command = command
        control.path_chars = _write_wide_array(
            ctypes.addressof(control) + _Control.path.offset, path, MAX_FILE_CHARS,
        )
        return control

    def _send_control(self, control: _Control, *, enables_policy: bool = False) -> None:
        returned = wintypes.DWORD(0)
        with self._handle_lock:
            if self._handle is None or (self._closing.is_set() and enables_policy):
                raise FilterError("DreamAVFilter 端口未连接")
            hr = _fltlib.FilterSendMessage(
                self._handle, ctypes.byref(control), ctypes.sizeof(control),
                None, 0, ctypes.byref(returned),
            )
        if hr < 0:
            raise FilterError(f"过滤器控制命令 {control.command} 失败: {_hresult(hr)}", hr)

    def set_policy(self, gate_enabled: bool, fail_closed: bool = False,
                   timeout_ms: int = DEFAULT_GATE_TIMEOUT_MS,
                   native_test_path: str = "") -> None:
        timeout_ms = int(timeout_ms)
        if not MIN_GATE_TIMEOUT_MS <= timeout_ms <= MAX_GATE_TIMEOUT_MS:
            raise ValueError(f"门控超时必须为 {MIN_GATE_TIMEOUT_MS}-{MAX_GATE_TIMEOUT_MS} ms")
        if native_test_path and (not gate_enabled or fail_closed):
            raise ValueError("定向拒绝自检要求 gate 开启并使用 fail-open")
        control = self._control(CONTROL_SET_POLICY, native_test_path)
        control.gate_enabled = int(bool(gate_enabled))
        control.fail_closed = int(bool(fail_closed))
        control.timeout_ms = timeout_ms
        control.test_mode = int(bool(native_test_path))
        self._send_control(control, enables_policy=gate_enabled)

    def set_protected_root(self, path: str = "") -> None:
        if not path:
            self._send_control(self._control(CONTROL_SET_PROTECTED_ROOT))
            return
        with _open_protected_directory(path) as native_path:
            self._send_control(self._control(CONTROL_SET_PROTECTED_ROOT, native_path),
                               enables_policy=True)

    # ---------------------------------------------- 高级文件保护（Protect 端口）
    def access_begin(self) -> None:
        self._send_control(self._control(CONTROL_ACCESS_BEGIN))

    def access_add_rule(self, native_path: str, *, directory: bool) -> None:
        if not native_path or len(native_path) > ACCESS_RULE_PATH_CHARS:
            raise ValueError(f"受保护路径长度必须为 1-{ACCESS_RULE_PATH_CHARS} 个字符")
        control = self._control(CONTROL_ACCESS_ADD_RULE, native_path)
        control.gate_enabled = ACCESS_FLAG_DIRECTORY if directory else 0
        self._send_control(control)

    def access_add_process(self, rule_index: int, native_process: str, *,
                           permissions: int) -> None:
        if int(rule_index) < 0 or int(rule_index) > 0xFFFFFFFF:
            raise ValueError("规则序号超出范围")
        if not native_process or len(native_process) > ACCESS_PROC_PATH_CHARS:
            raise ValueError(f"程序路径长度必须为 1-{ACCESS_PROC_PATH_CHARS} 个字符")
        mask = int(permissions)
        if mask == 0 or (mask & ~ACCESS_PERM_ALL) != 0:
            raise ValueError("授权权限位无效（支持读取/修改/删除/重命名任意组合）")
        control = self._control(CONTROL_ACCESS_ADD_PROCESS, native_process)
        control.gate_enabled = int(rule_index)
        control.fail_closed = mask
        self._send_control(control)

    def access_commit(self) -> None:
        self._send_control(self._control(CONTROL_ACCESS_COMMIT))

    def access_clear(self) -> None:
        self._send_control(self._control(CONTROL_ACCESS_CLEAR))

    def access_status(self) -> dict[str, Any]:
        control = self._control(CONTROL_ACCESS_STATUS)
        result = _AccessStatus()
        returned = wintypes.DWORD(0)
        with self._handle_lock:
            if self._handle is None or self._closing.is_set():
                raise FilterError("DreamAVFilter 保护端口未连接")
            hr = _fltlib.FilterSendMessage(
                self._handle, ctypes.byref(control), ctypes.sizeof(control),
                ctypes.byref(result), ctypes.sizeof(result), ctypes.byref(returned),
            )
        if hr < 0:
            raise FilterError(f"读取高级文件保护状态失败: {_hresult(hr)}", hr)
        if returned.value != ctypes.sizeof(result) or result.size != ctypes.sizeof(result) \
                or result.version != PROTOCOL_VERSION:
            raise FilterError("高级文件保护状态消息布局不匹配")
        data: dict[str, Any] = {}
        for name, *_ in result._fields_:
            data[name] = int(getattr(result, name))
        return data

    def reset_policy(self) -> None:
        self._send_control(self._control(CONTROL_RESET_POLICY))

    def status(self) -> dict[str, Any]:
        control = self._control(CONTROL_GET_STATUS)
        result = _FilterStatus()
        returned = wintypes.DWORD(0)
        with self._handle_lock:
            if self._handle is None or self._closing.is_set():
                raise FilterError("DreamAVFilter 状态端口未连接")
            hr = _fltlib.FilterSendMessage(
                self._handle, ctypes.byref(control), ctypes.sizeof(control),
                ctypes.byref(result), ctypes.sizeof(result), ctypes.byref(returned),
            )
        if hr < 0:
            raise FilterError(f"读取过滤器状态失败: {_hresult(hr)}", hr)
        if returned.value != ctypes.sizeof(result) or result.size != ctypes.sizeof(result) \
                or result.version != PROTOCOL_VERSION:
            raise FilterError("过滤器状态消息布局不匹配")
        data: dict[str, Any] = {}
        for name, *_ in result._fields_:
            value = getattr(result, name)
            if isinstance(value, str):
                data[name] = value.split("\x00")[0]
            elif isinstance(value, ctypes.Array):
                data[name] = "".join(str(char) for char in value).split("\x00")[0]
            else:
                data[name] = int(value)
        return data


def probe_filter(port_name: str = FILTER_PORT) -> dict[str, Any]:
    client = FilterClient(port_name)
    try:
        client.open()
        return {"available": True, "port": port_name}
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "port": port_name,
                "error": f"{type(exc).__name__}: {exc}"}
    finally:
        client.close()


def reset_filter_policy() -> None:
    with FilterClient(STATUS_PORT) as client:
        client.reset_policy()


def filter_status() -> dict[str, Any]:
    client = FilterClient(STATUS_PORT)
    try:
        client.open()
        return {"available": True, **client.status()}
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "error": f"{type(exc).__name__}: {exc}"}
    finally:
        client.close()


def wait_for_filter(timeout: float = 2.0, port_name: str = FILTER_PORT) -> dict[str, Any]:
    deadline = time.monotonic() + max(0.0, timeout)
    last = probe_filter(port_name)
    while not last.get("available") and time.monotonic() < deadline:
        time.sleep(0.1)
        last = probe_filter(port_name)
    return last

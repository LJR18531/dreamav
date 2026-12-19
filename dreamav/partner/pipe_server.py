"""Windows named-pipe listener for the DreamAV Partner Loader.

The pipe is created with SDDL ``D:P(A;;GA;;;SY)(A;;GA;;;BA)`` so only SYSTEM
and Administrators can connect.  Each accepted connection runs the shared
handshake/server loop in ``server.serve_stream`` on its own thread.
"""
from __future__ import annotations

import ctypes
import msvcrt
import os
import threading
import time
from ctypes import wintypes
from typing import Any, Callable

from ..ipc import protocol as p

PIPE_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
PIPE_ACCESS_DUPLEX = 0x00000003
PIPE_TYPE_BYTE = 0x00000000
PIPE_READMODE_BYTE = 0x00000000
PIPE_WAIT = 0x00000000
PIPE_UNLIMITED_INSTANCES = 255
ERROR_PIPE_CONNECTED = 535
BUFFER_SIZE = 64 * 1024
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL)]


if os.name == "nt":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel32.CreateNamedPipeW.restype = wintypes.HANDLE
    _kernel32.CreateNamedPipeW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
    ]
    _kernel32.ConnectNamedPipe.restype = wintypes.BOOL
    _kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    _kernel32.DisconnectNamedPipe.restype = wintypes.BOOL
    _kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.GetNamedPipeClientProcessId.restype = wintypes.BOOL
    _kernel32.GetNamedPipeClientProcessId.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG),
    ]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]


def _make_security_attributes(sddl: str) -> tuple[_SECURITY_ATTRIBUTES, ctypes.c_void_p]:
    descriptor = ctypes.c_void_p()
    size = wintypes.ULONG()
    if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(descriptor), ctypes.byref(size)):
        raise OSError(ctypes.get_last_error(), "ConvertStringSecurityDescriptorToSecurityDescriptorW failed")
    sa = _SECURITY_ATTRIBUTES()
    sa.nLength = ctypes.sizeof(_SECURITY_ATTRIBUTES)
    sa.lpSecurityDescriptor = descriptor
    sa.bInheritHandle = False
    return sa, descriptor


class WindowsPipeServer:
    """Blocking accept loop; run ``serve_forever`` in a dedicated thread."""

    def __init__(self, pipe_name: str, handler: Callable[[Any, int | None], None],
                 *, sddl: str = PIPE_SDDL, max_instances: int = 16) -> None:
        if os.name != "nt":
            raise RuntimeError("WindowsPipeServer requires Windows")
        self.pipe_name = pipe_name
        self.handler = handler
        self.sddl = sddl
        self.max_instances = int(max_instances)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self._streams: set[Any] = set()

    def _create_instance(self) -> int:
        sa, descriptor = _make_security_attributes(self.sddl)
        try:
            handle = _kernel32.CreateNamedPipeW(
                self.pipe_name, PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                self.max_instances, BUFFER_SIZE, BUFFER_SIZE, 0, ctypes.byref(sa))
        finally:
            _kernel32.LocalFree(descriptor)
        if handle == INVALID_HANDLE_VALUE or not handle:
            raise OSError(ctypes.get_last_error(), f"CreateNamedPipeW({self.pipe_name}) failed")
        return int(handle)

    @staticmethod
    def _client_pid(handle: int) -> int | None:
        pid = wintypes.ULONG(0)
        if _kernel32.GetNamedPipeClientProcessId(handle, ctypes.byref(pid)):
            return int(pid.value) or None
        return None

    @staticmethod
    def _wrap(handle: int) -> Any:
        fd = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
        return os.fdopen(fd, "r+b", buffering=0)

    def _run_handler(self, stream: Any, client_pid: int | None) -> None:
        with self._lock:
            self._streams.add(stream)
        try:
            self.handler(stream, client_pid)
        finally:
            with self._lock:
                self._streams.discard(stream)
            try:
                stream.close()
            except Exception:  # noqa: BLE001
                pass

    def serve_forever(self) -> None:
        self._stop.clear()
        while not self._stop.is_set():
            try:
                handle = self._create_instance()
            except OSError:
                if self._stop.is_set():
                    break
                time.sleep(0.2)
                continue
            try:
                connected = _kernel32.ConnectNamedPipe(handle, None)
                err = ctypes.get_last_error() if not connected else 0
                if not connected and err != ERROR_PIPE_CONNECTED:
                    _kernel32.CloseHandle(handle)
                    if self._stop.is_set():
                        break
                    time.sleep(0.1)
                    continue
                if self._stop.is_set():
                    _kernel32.DisconnectNamedPipe(handle)
                    _kernel32.CloseHandle(handle)
                    break
                pid = self._client_pid(handle)
                try:
                    stream = self._wrap(handle)
                except OSError:
                    _kernel32.DisconnectNamedPipe(handle)
                    _kernel32.CloseHandle(handle)
                    continue
            except Exception:  # noqa: BLE001
                try:
                    _kernel32.CloseHandle(handle)
                except Exception:  # noqa: BLE001
                    pass
                continue
            thread = threading.Thread(target=self._run_handler, args=(stream, pid),
                                      daemon=True, name=f"dreamav-partner-{pid}")
            with self._lock:
                self._threads = [item for item in self._threads if item.is_alive()]
                self._threads.append(thread)
            thread.start()

    def stop(self, close_clients: bool = True) -> None:
        self._stop.set()
        if close_clients:
            with self._lock:
                streams = list(self._streams)
            for stream in streams:
                try:
                    stream.close()
                except Exception:  # noqa: BLE001 - already closed streams are fine
                    pass
        # Break a blocking ConnectNamedPipe by connecting as a dummy client.
        try:
            with open(self.pipe_name, "r+b", buffering=0):
                pass
        except OSError:
            pass

    def join(self, timeout: float | None = None) -> None:
        with self._lock:
            threads = list(self._threads)
        for thread in threads:
            thread.join(timeout=timeout)
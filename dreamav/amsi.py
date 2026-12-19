"""AMSI Provider 用户态 broker。

AMSI Provider DLL（原生 COM）在脚本宿主执行前把内容通过命名管道送到这里；
broker 调用 DreamAV 引擎扫描并回传 ``DETECTED``/``NOT_DETECTED``。这样 PowerShell/
WSH/Office VBA 的内存脚本不再只能等文件落地后才检查。

边界：
- 这是**用户态** AMSI Provider，不是 PPL；Provider DLL 需要注册到 HKLM，通常需要
  管理员权限。DLL 的签名/加载策略由 Windows AMSI 决定，本模块不伪造“已注册”。
- 管道协议有长度上限、版本号、超时；broker 不可用时 Provider 返回 NOT_DETECTED
  （fail-open），不能把“扫描失败”伪装成安全，也不能让脚本宿主永久卡死。
- 只有高置信证据才返回 DETECTED：verdict=malicious、high/critical YARA，或脚本
  检测链命中高危单一信号/组合（如 AMSI 绕过、shellcode、破坏卷影、下载+执行链）。
  普通 suspicious 仍只记录，避免把启发式误报变成脚本执行阻断。
"""

from __future__ import annotations

import ctypes
import hashlib
import logging
import os
import struct
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from ctypes import wintypes as win
from typing import Any, Callable

log = logging.getLogger(__name__)

DEFAULT_PIPE = r"\\.\pipe\DreamAVAMSI"
MAGIC_REQUEST = b"DAM1"
MAGIC_RESPONSE = b"DAMR"
PROTOCOL_VERSION = 1
MAX_CONTENT_BYTES = 8 * 1024 * 1024
MAX_NAME_BYTES = 1024
SCAN_TIMEOUT_S = 5.0
MAX_CLIENTS = 16
CLIENT_READ_TIMEOUT_S = 8.0
CACHE_MAX_ENTRIES = 512
CACHE_TTL_S = 300.0
SCAN_WORKERS = 8

STATUS_NOT_DETECTED = 0
STATUS_DETECTED = 1
STATUS_ERROR = 2

REQUEST = struct.Struct("<4sIII")
RESPONSE = struct.Struct("<4sIIII")

# 仅允许本机 SYSTEM/管理员完全控制，已认证本机用户读写；管道同时带
# PIPE_REJECT_REMOTE_CLIENTS，避免远程 SMB 命名管道暴露给外部主机。
PIPE_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019f;;;AU)"
SDDL_REVISION_1 = 1

# 脚本检测链里几乎不会出现在正常脚本中的高置信信号：单独命中即可阻断。
AMSI_CRITICAL_SIGNALS = frozenset({
    "ps_amsi_bypass",
    "ps_marshal_shellcode",
    "obf_base64_pe",
    "destroy_shadow_copies",
    "destroy_boot_config",
    "destroy_system_folder",
    "email_worm_outlook",
})
# 高置信组合：下载并执行（隐藏窗口）是典型恶意下载器，不需要等综合分过 0.5。
AMSI_SIGNAL_COMBOS = (
    frozenset({"ps_download", "ps_iex"}),
    frozenset({"ps_iex", "ps_encoded_command"}),
    frozenset({"ps_amsi_bypass", "ps_defender_exclusion"}),
    frozenset({"destroy_shadow_copies", "destroy_disk_format"}),
    frozenset({"defense_wevtutil_clear", "defense_av_disable"}),
)
AMSI_SCRIPT_BLOCK_SCORE = 0.50


def _printable_ratio(text: str) -> float:
    sample = text[:8192]
    if not sample:
        return 0.0
    printable = sum(1 for char in sample if char in "\r\n\t" or char.isprintable())
    return printable / len(sample)


def normalise_script_bytes(data: bytes) -> tuple[bytes, str]:
    """把 AMSI 脚本内容统一成 UTF-8，返回 ``(内容, 编码标签)``。

    PowerShell/WSH 通过 AMSI 送来的脚本经常是 UTF-16LE（无 BOM）；如果直接
    把原始字节交给 YARA，ASCII 字符串规则不会命中。这里只在文本特征足够强时
    解码，PE/二进制内容保持原样，避免把二进制误当文本。
    """
    raw = bytes(data or b"")
    if not raw:
        return b"", "empty"
    if raw.startswith(b"\xff\xfe"):
        try:
            text = raw[2:].decode("utf-16-le")
        except UnicodeDecodeError:
            return raw, "binary"
        return text.encode("utf-8"), "utf-16-le-bom"
    if raw.startswith(b"\xfe\xff"):
        try:
            text = raw[2:].decode("utf-16-be")
        except UnicodeDecodeError:
            return raw, "binary"
        return text.encode("utf-8"), "utf-16-be-bom"
    if len(raw) >= 16 and len(raw) % 2 == 0:
        sample = raw[:8192]
        even = sample[0::2]
        odd = sample[1::2]
        even_zeros = sum(1 for value in even if value == 0) / len(even)
        odd_zeros = sum(1 for value in odd if value == 0) / len(odd)
        codec = ""
        if odd_zeros - even_zeros >= 0.25:
            codec = "utf-16-le"
        elif even_zeros - odd_zeros >= 0.25:
            codec = "utf-16-be"
        if codec:
            try:
                text = raw.decode(codec)
            except UnicodeDecodeError:
                return raw, "binary"
            if _printable_ratio(text) >= 0.9:
                return text.encode("utf-8"), codec
    return raw, "utf-8"


PIPE_ACCESS_DUPLEX = 0x00000003
PIPE_TYPE_BYTE = 0x00000000
PIPE_READMODE_BYTE = 0x00000000
PIPE_WAIT = 0x00000000
PIPE_UNLIMITED_INSTANCES = 255
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_PIPE_CONNECTED = 535
ERROR_NO_DATA = 232
ERROR_BROKEN_PIPE = 109
ERROR_PIPE_NOT_CONNECTED = 233


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", win.DWORD),
        ("lpSecurityDescriptor", win.LPVOID),
        ("bInheritHandle", win.BOOL),
    ]


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_kernel32.CreateNamedPipeW.argtypes = [
    win.LPCWSTR, win.DWORD, win.DWORD, win.DWORD, win.DWORD,
    win.DWORD, win.DWORD, win.LPVOID,
]
_kernel32.CreateNamedPipeW.restype = win.HANDLE
_kernel32.ConnectNamedPipe.argtypes = [win.HANDLE, win.LPVOID]
_kernel32.ConnectNamedPipe.restype = win.BOOL
_kernel32.DisconnectNamedPipe.argtypes = [win.HANDLE]
_kernel32.DisconnectNamedPipe.restype = win.BOOL
_kernel32.ReadFile.argtypes = [win.HANDLE, win.LPVOID, win.DWORD,
                               ctypes.POINTER(win.DWORD), win.LPVOID]
_kernel32.ReadFile.restype = win.BOOL
_kernel32.WriteFile.argtypes = [win.HANDLE, win.LPCVOID, win.DWORD,
                                ctypes.POINTER(win.DWORD), win.LPVOID]
_kernel32.WriteFile.restype = win.BOOL
_kernel32.PeekNamedPipe.argtypes = [
    win.HANDLE, win.LPVOID, win.DWORD, ctypes.POINTER(win.DWORD),
    ctypes.POINTER(win.DWORD), ctypes.POINTER(win.DWORD),
]
_kernel32.PeekNamedPipe.restype = win.BOOL
_kernel32.FlushFileBuffers.argtypes = [win.HANDLE]
_kernel32.FlushFileBuffers.restype = win.BOOL
_kernel32.CloseHandle.argtypes = [win.HANDLE]
_kernel32.CloseHandle.restype = win.BOOL
_kernel32.LocalFree.argtypes = [win.LPVOID]
_kernel32.LocalFree.restype = win.LPVOID
_kernel32.CreateFileW.argtypes = [
    win.LPCWSTR, win.DWORD, win.DWORD, win.LPVOID,
    win.DWORD, win.DWORD, win.HANDLE,
]
_kernel32.CreateFileW.restype = win.HANDLE
_kernel32.WaitNamedPipeW.argtypes = [win.LPCWSTR, win.DWORD]
_kernel32.WaitNamedPipeW.restype = win.BOOL
_kernel32.CancelIoEx.argtypes = [win.HANDLE, ctypes.c_void_p]
_kernel32.CancelIoEx.restype = win.BOOL
_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    win.LPCWSTR, win.DWORD, ctypes.POINTER(win.LPVOID), ctypes.POINTER(win.ULONG),
]
_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = win.BOOL

Scanner = Callable[[bytes, str], tuple[int, float, str]]


def _create_pipe_instance(pipe_name: str) -> tuple[int, int]:
    """创建单个管道实例并返回 ``(handle, last_error)``。

    带 ``PIPE_REJECT_REMOTE_CLIENTS`` 与受限 DACL；SDDL 转换失败时仍保留
    拒绝远程标志并退回默认 DACL，不让安全描述符初始化失败导致防护不可用。
    """
    open_mode = PIPE_ACCESS_DUPLEX
    # PIPE_REJECT_REMOTE_CLIENTS 属于 dwPipeMode（不是 dwOpenMode）。
    pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
    sd = win.LPVOID()
    if _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PIPE_SDDL, SDDL_REVISION_1, ctypes.byref(sd), None):
        try:
            sa = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), sd, False)
            handle = _kernel32.CreateNamedPipeW(
                pipe_name, open_mode, pipe_mode, PIPE_UNLIMITED_INSTANCES,
                64 * 1024, 64 * 1024, 0, ctypes.byref(sa))
            error = ctypes.get_last_error() if (
                handle == INVALID_HANDLE_VALUE or not handle) else 0
            return handle, error
        finally:
            if sd.value:
                _kernel32.LocalFree(sd)
    handle = _kernel32.CreateNamedPipeW(
        pipe_name, open_mode, pipe_mode, PIPE_UNLIMITED_INSTANCES,
        64 * 1024, 64 * 1024, 0, None)
    error = ctypes.get_last_error() if (handle == INVALID_HANDLE_VALUE or not handle) else 0
    return handle, error


def _read_exact(handle: int, size: int, deadline: float | None = None) -> bytes:
    data = bytearray()
    while len(data) < size:
        want = size - len(data)
        if deadline is not None:
            while True:
                available = win.DWORD()
                if not _kernel32.PeekNamedPipe(handle, None, 0, None,
                                              ctypes.byref(available), None):
                    error = ctypes.get_last_error()
                    if error in (ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED, ERROR_NO_DATA):
                        raise EOFError("AMSI pipe closed")
                    raise OSError(error, "AMSI pipe PeekNamedPipe failed")
                if available.value > 0:
                    want = min(want, int(available.value))
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError("AMSI pipe read timeout")
                time.sleep(0.005)
        chunk = ctypes.create_string_buffer(want)
        read = win.DWORD()
        if not _kernel32.ReadFile(handle, chunk, len(chunk), ctypes.byref(read), None):
            raise OSError(ctypes.get_last_error(), "AMSI pipe ReadFile failed")
        if read.value == 0:
            raise EOFError("AMSI pipe closed")
        data.extend(chunk.raw[: read.value])
    return bytes(data)


def _write_exact(handle: int, data: bytes) -> None:
    offset = 0
    while offset < len(data):
        chunk = ctypes.create_string_buffer(data[offset:])
        written = win.DWORD()
        if not _kernel32.WriteFile(handle, chunk, len(data) - offset,
                                   ctypes.byref(written), None):
            raise OSError(ctypes.get_last_error(), "AMSI pipe WriteFile failed")
        if written.value == 0:
            raise OSError("AMSI pipe wrote zero bytes")
        offset += written.value


def encode_request(content: bytes, name: str = "") -> bytes:
    content = bytes(content or b"")[:MAX_CONTENT_BYTES]
    name_bytes = str(name or "").encode("utf-8", "replace")[:MAX_NAME_BYTES]
    return REQUEST.pack(MAGIC_REQUEST, PROTOCOL_VERSION,
                        len(content), len(name_bytes)) + content + name_bytes


def decode_response(data: bytes) -> dict[str, Any]:
    if len(data) < RESPONSE.size:
        raise ValueError("AMSI response too short")
    magic, version, status, score_milli, reason_len = RESPONSE.unpack_from(data)
    if magic != MAGIC_RESPONSE or version != PROTOCOL_VERSION:
        raise ValueError("AMSI response protocol mismatch")
    if reason_len > len(data) - RESPONSE.size:
        raise ValueError("AMSI response reason length invalid")
    reason = data[RESPONSE.size: RESPONSE.size + reason_len].decode("utf-8", "replace")
    return {"status": int(status), "score": int(score_milli) / 1000.0,
            "reason": reason, "detected": int(status) == STATUS_DETECTED}


def encode_response(status: int, score: float = 0.0, reason: str = "") -> bytes:
    reason_bytes = str(reason or "").encode("utf-8", "replace")[:4096]
    score_milli = max(0, min(1000, int(round(float(score or 0.0) * 1000))))
    return RESPONSE.pack(MAGIC_RESPONSE, PROTOCOL_VERSION,
                         int(status), score_milli, len(reason_bytes)) + reason_bytes


class AmsiBroker:
    """命名管道服务；``scanner`` 可注入，便于离线测试。

    每个连接由独立线程处理（各自一个管道实例），扫描交给有界线程池，因此
    一个慢客户端或半包连接不会阻塞其他 PowerShell 请求。连接数超过
    ``max_clients`` 时立即回 ERROR（fail-open，不阻断宿主），不会无限堆积。
    """

    def __init__(self, pipe_name: str = DEFAULT_PIPE, scanner: Scanner | None = None,
                 *, timeout_s: float = SCAN_TIMEOUT_S,
                 on_event: Callable[[dict[str, Any]], None] | None = None,
                 max_clients: int = MAX_CLIENTS,
                 scan_workers: int = SCAN_WORKERS,
                 client_timeout_s: float = CLIENT_READ_TIMEOUT_S,
                 cache_size: int = CACHE_MAX_ENTRIES,
                 cache_ttl_s: float = CACHE_TTL_S) -> None:
        self.pipe_name = str(pipe_name)
        self.scanner = scanner or (lambda _data, _name: (STATUS_NOT_DETECTED, 0.0, "未配置扫描器"))
        self.timeout_s = max(0.2, float(timeout_s))
        self._on_event = on_event
        self._max_clients = max(1, int(max_clients))
        self._scan_workers = max(1, int(scan_workers))
        self._client_timeout_s = max(0.1, float(client_timeout_s))
        self._cache_size = max(0, int(cache_size))
        self._cache_ttl_s = max(1.0, float(cache_ttl_s))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._server_handle: int | None = None
        self._lock = threading.RLock()
        self._executor: ThreadPoolExecutor | None = None
        self._counts: dict[str, int] = {
            "connections": 0, "scans": 0, "detected": 0, "errors": 0,
            "cache_hits": 0, "cache_misses": 0, "rejected": 0,
        }
        self._cache: OrderedDict[tuple[str, str], tuple[float, tuple[int, float, str]]] = OrderedDict()
        self._active_clients = 0
        self._active_handles: set[int] = set()
        self._active_threads: set[threading.Thread] = set()
        self._last_error = ""
        self._last_hit: dict[str, Any] | None = None
        self._started_at = 0.0

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def start(self) -> "AmsiBroker":
        with self._lock:
            if self.running:
                return self
            self._stop.clear()
            self._last_error = ""
            self._started_at = time.time()
            self._cache.clear()
            if self._executor is None:
                self._executor = ThreadPoolExecutor(
                    max_workers=self._scan_workers, thread_name_prefix="amsi-scan")
            self._thread = threading.Thread(target=self._loop, name="amsi-broker", daemon=True)
            self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        # A synchronous ConnectNamedPipe cannot be unblocked reliably by closing
        # the handle from another thread (observed deadlock on Windows 11).
        # Connect a throwaway client instead: the listener wakes, sees _stop, and
        # exits its loop; then the handle is closed by the worker itself.
        if self.running:
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                probe = _kernel32.CreateFileW(
                    self.pipe_name, GENERIC_READ | GENERIC_WRITE, 0, None,
                    OPEN_EXISTING, 0, None)
                if probe != INVALID_HANDLE_VALUE and probe:
                    _kernel32.CloseHandle(probe)
                    break
                time.sleep(0.01)
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=2.0)
            if thread.is_alive():
                with self._lock:
                    handle = self._server_handle
                if handle is not None:
                    try:
                        _kernel32.CancelIoEx(handle, None)
                    except Exception:  # noqa: BLE001
                        pass
                thread.join(timeout=1.0)
        # 唤醒并回收仍在等半包/慢响应的客户端线程（上限 1 秒，不阻塞关闭）。
        with self._lock:
            handles = list(self._active_handles)
            workers = list(self._active_threads)
        for handle in handles:
            try:
                _kernel32.CancelIoEx(handle, None)
            except Exception:  # noqa: BLE001
                pass
        deadline = time.monotonic() + 1.0
        for worker in workers:
            worker.join(timeout=max(0.0, deadline - time.monotonic()))
        with self._lock:
            executor, self._executor = self._executor, None
            self._cache.clear()
        if executor is not None:
            try:
                executor.shutdown(wait=False, cancel_futures=True)
            except TypeError:  # 兼容旧 Python
                executor.shutdown(wait=False)

    def _emit(self, action: str, **extra: Any) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event({"kind": "amsi", "action": action, **extra})
        except Exception:  # noqa: BLE001
            log.debug("AMSI 事件回调失败", exc_info=True)

    def _loop(self) -> None:
        while not self._stop.is_set():
            handle, error = _create_pipe_instance(self.pipe_name)
            if handle == INVALID_HANDLE_VALUE or not handle:
                self._last_error = f"CreateNamedPipeW 失败：{error}"
                self._emit("error", error=self._last_error)
                self._stop.wait(1.0)
                continue
            with self._lock:
                self._server_handle = handle
            handed_off = False
            try:
                if not _kernel32.ConnectNamedPipe(handle, None):
                    error = ctypes.get_last_error()
                    if error not in (ERROR_PIPE_CONNECTED, ERROR_NO_DATA):
                        raise OSError(error, "ConnectNamedPipe 失败")
                if self._stop.is_set():
                    break
                with self._lock:
                    busy = self._active_clients >= self._max_clients
                if busy:
                    with self._lock:
                        self._counts["rejected"] += 1
                    self._reject_connection(handle)
                    continue
                with self._lock:
                    self._server_handle = None
                    self._active_clients += 1
                    self._counts["connections"] += 1
                    self._active_handles.add(handle)
                    worker = threading.Thread(
                        target=self._client_thread, args=(handle,),
                        name="amsi-client", daemon=True)
                    self._active_threads.add(worker)
                worker.start()
                handed_off = True
            except Exception as exc:  # noqa: BLE001
                self._last_error = f"{type(exc).__name__}: {exc}"
                if not self._stop.is_set():
                    self._emit("error", error=self._last_error)
            finally:
                if not handed_off:
                    with self._lock:
                        if self._server_handle == handle:
                            self._server_handle = None
                    try:
                        _kernel32.DisconnectNamedPipe(handle)
                    except Exception:  # noqa: BLE001
                        pass
                    try:
                        _kernel32.CloseHandle(handle)
                    except Exception:  # noqa: BLE001
                        pass

    def _reject_connection(self, handle: int) -> None:
        try:
            _write_exact(handle, encode_response(
                STATUS_ERROR, 0.0, "AMSI broker 繁忙（连接数已满），未阻断"))
            _kernel32.FlushFileBuffers(handle)
        except Exception:  # noqa: BLE001
            pass

    def _client_thread(self, handle: int) -> None:
        try:
            self._serve_client(handle)
        except TimeoutError as exc:
            self._last_error = str(exc)
            if not self._stop.is_set():
                self._emit("error", error="AMSI 客户端读取超时（已断开）")
        except Exception as exc:  # noqa: BLE001
            self._last_error = f"{type(exc).__name__}: {exc}"
            if not self._stop.is_set():
                self._emit("error", error=self._last_error)
        finally:
            with self._lock:
                self._active_handles.discard(handle)
                self._active_threads.discard(threading.current_thread())
                self._active_clients = max(0, self._active_clients - 1)
            try:
                _kernel32.DisconnectNamedPipe(handle)
            except Exception:  # noqa: BLE001
                pass
            try:
                _kernel32.CloseHandle(handle)
            except Exception:  # noqa: BLE001
                pass

    def _serve_client(self, handle: int) -> None:
        deadline = time.monotonic() + self._client_timeout_s
        header = _read_exact(handle, REQUEST.size, deadline)
        magic, version, content_len, name_len = REQUEST.unpack(header)
        if magic != MAGIC_REQUEST or version != PROTOCOL_VERSION:
            raise ValueError("AMSI 请求协议不匹配")
        if content_len > MAX_CONTENT_BYTES or name_len > MAX_NAME_BYTES:
            raise ValueError("AMSI 请求长度超过上限")
        content = _read_exact(handle, content_len, deadline) if content_len else b""
        name = (_read_exact(handle, name_len, deadline) if name_len else b"").decode(
            "utf-8", "replace")
        status, score, reason = self._scan(content, name)
        _write_exact(handle, encode_response(status, score, reason))
        try:
            _kernel32.FlushFileBuffers(handle)
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------ 结果缓存
    @staticmethod
    def _cache_key(content: bytes, name: str) -> tuple[str, str]:
        digest = hashlib.sha256(content).hexdigest()
        return digest, name.lower()[:260]

    def _cache_get(self, key: tuple[str, str]) -> tuple[int, float, str] | None:
        if self._cache_size <= 0:
            return None
        now = time.monotonic()
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return None
            expires, value = entry
            if expires <= now:
                self._cache.pop(key, None)
                return None
            self._cache.move_to_end(key)
            return value

    def _cache_put(self, key: tuple[str, str], value: tuple[int, float, str]) -> None:
        if self._cache_size <= 0:
            return
        if value[0] not in (STATUS_NOT_DETECTED, STATUS_DETECTED):
            return
        with self._lock:
            self._cache.pop(key, None)
            self._cache[key] = (time.monotonic() + self._cache_ttl_s, value)
            while len(self._cache) > self._cache_size:
                self._cache.popitem(last=False)

    def _scan(self, content: bytes, name: str) -> tuple[int, float, str]:
        with self._lock:
            self._counts["scans"] += 1
        key = self._cache_key(content, name)
        cached = self._cache_get(key)
        if cached is not None:
            status, score, reason = cached
            with self._lock:
                self._counts["cache_hits"] += 1
                if status == STATUS_DETECTED:
                    self._counts["detected"] += 1
            if status == STATUS_DETECTED:
                self._record_hit(name, score, reason, cached=True)
            self._emit("scan", name=name[:200], status=status,
                       score=round(float(score or 0.0), 4),
                       bytes=len(content), reason=str(reason or "")[:300],
                       cached=True)
            return status, float(score or 0.0), str(reason or "")
        with self._lock:
            self._counts["cache_misses"] += 1
            executor = self._executor
        if executor is None:
            with self._lock:
                self._counts["errors"] += 1
            return STATUS_ERROR, 0.0, "AMSI broker 未启动"
        try:
            future = executor.submit(self.scanner, content, name)
            status, score, reason = future.result(timeout=self.timeout_s)
            status = int(status)
            if status not in (STATUS_NOT_DETECTED, STATUS_DETECTED, STATUS_ERROR):
                raise ValueError("AMSI scanner 返回了未知状态")
            result = (status, float(score or 0.0), str(reason or ""))
            self._cache_put(key, result)
            if status == STATUS_DETECTED:
                with self._lock:
                    self._counts["detected"] += 1
                self._record_hit(name, result[1], result[2], cached=False)
            self._emit("scan", name=name[:200], status=status,
                       score=round(float(result[1]), 4),
                       bytes=len(content), reason=str(result[2])[:300],
                       cached=False)
            return result
        except FutureTimeout:
            try:
                future.cancel()
            except Exception:  # noqa: BLE001
                pass
            with self._lock:
                self._counts["errors"] += 1
                self._last_error = "AMSI 扫描超时"
            return STATUS_ERROR, 0.0, "AMSI 扫描超时，未阻断"
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._counts["errors"] += 1
                self._last_error = f"{type(exc).__name__}: {exc}"
            return STATUS_ERROR, 0.0, f"{type(exc).__name__}: {exc}"

    def _record_hit(self, name: str, score: float, reason: str, *, cached: bool) -> None:
        # 只保留风险特征/元数据，不保存脚本正文。
        self._last_hit = {
            "at": time.time(),
            "name": str(name or "")[:200],
            "score": round(float(score or 0.0), 4),
            "reason": str(reason or "")[:300],
            "cached": bool(cached),
        }

    def scan(self, content: bytes, name: str = "") -> tuple[int, float, str]:
        """直接调用扫描器（测试/诊断用，不经过管道）。"""
        return self._scan(bytes(content or b""), str(name or ""))

    def status(self) -> dict[str, Any]:
        with self._lock:
            counts = dict(self._counts)
            cache_entries = len(self._cache)
            active = self._active_clients
            last_hit = dict(self._last_hit) if self._last_hit else None
        return {"running": self.running, "pipe": self.pipe_name,
                "counts": counts, "last_error": self._last_error,
                "started_at": self._started_at,
                "timeout_s": self.timeout_s,
                "max_content_bytes": MAX_CONTENT_BYTES,
                "max_clients": self._max_clients,
                "active_clients": active,
                "scan_workers": self._scan_workers,
                "cache_entries": cache_entries,
                "cache_size": self._cache_size,
                "cache_ttl_s": self._cache_ttl_s,
                "last_hit": last_hit,
                "remote_clients_rejected": True}


def engine_scanner(engine_factory: Callable[[], Any], *,
                   block_yara_severity: str | None = "high") -> Scanner:
    """把 ScanEngine 包成 AMSI scanner。

    - ``malicious``：DETECTED；
    - ``suspicious``/``clean`` 但带 high/critical YARA 命中：DETECTED（脚本内容
      不是 PE，YARA 是这里的主要高信号证据；可通过 ``block_yara_severity=None``
      关闭）；
    - 脚本检测链命中高置信信号/组合（AMSI 绕过、shellcode、破坏卷影、
      下载+执行等）：DETECTED；
    - 其他 suspicious/clean：NOT_DETECTED；引擎错误/超时：ERROR（不阻断）。
    """
    from .rules.yara_engine import SEVERITY_ORDER

    threshold = SEVERITY_ORDER.get(str(block_yara_severity or "").lower(), 99)

    def _script_details(result: Any, payload: bytes, name: str) -> tuple[float, list[str], str]:
        info = getattr(result, "script", None)
        if not isinstance(info, dict):
            # 兼容引擎未返回 script 字段（如单测 FakeResult / 脚本图层关闭）。
            try:
                from .scan.scripts import SCRIPT_EXTENSIONS, analyze as script_analyze
                label = name or "amsi"
                suffix = os.path.splitext(label)[1].lower()
                if suffix not in SCRIPT_EXTENSIONS:
                    label = f"{label}.ps1"
                sres = script_analyze(payload, label)
                if sres is not None and sres.applicable:
                    info = {"score": float(sres.score),
                            "signals": list(sres.signals[:8]),
                            "kind": sres.kind}
                else:
                    info = None
            except Exception:  # noqa: BLE001
                info = None
        if not isinstance(info, dict):
            return 0.0, [], ""
        score = float(info.get("score") or 0.0)
        signals = [str(item) for item in (info.get("signals") or [])]
        return score, signals, str(info.get("kind") or "")

    def scan(data: bytes, name: str) -> tuple[int, float, str]:
        engine = engine_factory()
        if engine is None:
            return STATUS_ERROR, 0.0, "扫描引擎不可用"
        payload, encoding = normalise_script_bytes(data)
        suffix = f"（{encoding}→UTF-8）" if encoding.startswith("utf-16") else ""
        result = engine.scan_bytes(
            payload, label=f"amsi://{name or 'script'}", detached=True)
        verdict = getattr(getattr(result, "verdict", None), "value", "error")
        score = float(getattr(result, "score", 0.0) or 0.0)
        reasons = list(getattr(result, "reasons", []) or [])
        if verdict == "malicious":
            return STATUS_DETECTED, score, f"DreamAV 判恶意{suffix}：{'; '.join(reasons[:2])}"
        if verdict == "error":
            return STATUS_ERROR, score, "DreamAV 引擎错误，未阻断"
        if block_yara_severity is not None:
            hits = [hit for hit in (getattr(result, "yara_hits", []) or [])
                    if SEVERITY_ORDER.get(str(hit.get("severity", "")).lower(), 0) >= threshold]
            if hits:
                names = ", ".join(str(hit.get("rule") or "?") for hit in hits[:3])
                return STATUS_DETECTED, score, f"YARA 高危证据{suffix}：{names}"
        script_score, signals, kind = _script_details(result, payload, name)
        signal_set = set(signals)
        critical = sorted(signal_set & AMSI_CRITICAL_SIGNALS)
        combo: list[str] = []
        if not critical:
            for required in AMSI_SIGNAL_COMBOS:
                if required <= signal_set:
                    combo = sorted(required)
                    break
        if critical or combo or (script_score >= AMSI_SCRIPT_BLOCK_SCORE and len(signals) >= 2):
            hits = critical or combo or signals[:6]
            score = max(score, script_score)
            kind_label = f"[{kind}]" if kind else ""
            return (STATUS_DETECTED, score,
                    f"AMSI 脚本高危行为链{kind_label}{suffix}：{', '.join(hits[:6])}"
                    f"（评分 {script_score:.2f}）")
        return STATUS_NOT_DETECTED, score, f"DreamAV 判 {verdict}{suffix}，未阻断"
    return scan


# ---------------------------------------------------------------- client（测试/诊断）
def scan_via_pipe(content: bytes, name: str = "", pipe_name: str = DEFAULT_PIPE,
                  timeout_ms: int = 5000) -> dict[str, Any]:
    """通过命名管道请求 broker；供测试和 CLI 诊断使用。"""
    deadline = time.monotonic() + max(0.1, int(timeout_ms) / 1000.0)
    handle = INVALID_HANDLE_VALUE
    last_error = 0
    while time.monotonic() < deadline:
        # broker 会不断创建新实例；ERROR_FILE_NOT_FOUND/PIPE_BUSY 是正常竞态。
        remaining_ms = max(1, min(200, int((deadline - time.monotonic()) * 1000)))
        if _kernel32.WaitNamedPipeW(pipe_name, remaining_ms):
            handle = _kernel32.CreateFileW(
                pipe_name, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, 0, None)
            if handle != INVALID_HANDLE_VALUE and handle:
                break
            last_error = ctypes.get_last_error()
        else:
            last_error = ctypes.get_last_error()
        if last_error not in (2, 231, 109):
            break
        time.sleep(0.02)
    if handle == INVALID_HANDLE_VALUE or not handle:
        raise OSError(last_error or ctypes.get_last_error(), "AMSI broker 管道不可用")
    try:
        _write_exact(handle, encode_request(content, name))
        header = _read_exact(handle, RESPONSE.size, deadline)
        magic, version, status, score_milli, reason_len = RESPONSE.unpack(header)
        if magic != MAGIC_RESPONSE or version != PROTOCOL_VERSION:
            raise ValueError("AMSI broker 响应协议不匹配")
        if reason_len > 4096:
            raise ValueError("AMSI broker 响应长度异常")
        body = _read_exact(handle, reason_len, deadline) if reason_len else b""
        return {"status": int(status), "score": score_milli / 1000.0,
                "reason": body.decode("utf-8", "replace"),
                "detected": int(status) == STATUS_DETECTED}
    finally:
        _kernel32.CloseHandle(handle)
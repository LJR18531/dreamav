"""AMSI Provider 用户态 broker。

AMSI Provider DLL（原生 COM）在脚本宿主执行前把内容通过命名管道送到这里；
broker 调用 DreamAV 引擎扫描并回传 ``DETECTED``/``NOT_DETECTED``。这样 PowerShell/
WSH/Office VBA 的内存脚本不再只能等文件落地后才检查。

边界：
- 这是**用户态** AMSI Provider，不是 PPL；Provider DLL 需要注册到 HKLM，通常需要
  管理员权限。DLL 的签名/加载策略由 Windows AMSI 决定，本模块不伪造“已注册”。
- 管道协议有长度上限、版本号、超时；broker 不可用时 Provider 应返回 NOT_DETECTED，
  不能把“扫描失败”伪装成安全，也不能让脚本宿主永久卡死。
- 只有 verdict=malicious 才返回 DETECTED；suspicious 只记录，避免把启发式误报
  变成脚本执行阻断。
"""

from __future__ import annotations

import ctypes
import logging
import struct
import threading
import time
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

STATUS_NOT_DETECTED = 0
STATUS_DETECTED = 1
STATUS_ERROR = 2

REQUEST = struct.Struct("<4sIII")
RESPONSE = struct.Struct("<4sIIII")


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
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_PIPE_CONNECTED = 535
ERROR_NO_DATA = 232

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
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
_kernel32.FlushFileBuffers.argtypes = [win.HANDLE]
_kernel32.FlushFileBuffers.restype = win.BOOL
_kernel32.CloseHandle.argtypes = [win.HANDLE]
_kernel32.CloseHandle.restype = win.BOOL
_kernel32.CreateFileW.argtypes = [
    win.LPCWSTR, win.DWORD, win.DWORD, win.LPVOID,
    win.DWORD, win.DWORD, win.HANDLE,
]
_kernel32.CreateFileW.restype = win.HANDLE
_kernel32.WaitNamedPipeW.argtypes = [win.LPCWSTR, win.DWORD]
_kernel32.WaitNamedPipeW.restype = win.BOOL
_kernel32.CancelIoEx.argtypes = [win.HANDLE, ctypes.c_void_p]
_kernel32.CancelIoEx.restype = win.BOOL

Scanner = Callable[[bytes, str], tuple[int, float, str]]


def _read_exact(handle: int, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = ctypes.create_string_buffer(size - len(data))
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
    """命名管道服务；``scanner`` 可注入，便于离线测试。"""

    def __init__(self, pipe_name: str = DEFAULT_PIPE, scanner: Scanner | None = None,
                 *, timeout_s: float = SCAN_TIMEOUT_S,
                 on_event: Callable[[dict[str, Any]], None] | None = None) -> None:
        self.pipe_name = str(pipe_name)
        self.scanner = scanner or (lambda _data, _name: (STATUS_NOT_DETECTED, 0.0, "未配置扫描器"))
        self.timeout_s = max(0.2, float(timeout_s))
        self._on_event = on_event
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._server_handle: int | None = None
        self._lock = threading.RLock()
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="amsi-scan")
        self._counts = {"connections": 0, "scans": 0, "detected": 0, "errors": 0}
        self._last_error = ""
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
            self._thread = threading.Thread(target=self._loop, name="amsi-broker", daemon=True)
            self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        # A synchronous ConnectNamedPipe cannot be unblocked reliably by closing
        # the handle from another thread (observed deadlock on Windows 11).
        # Connect a throwaway client instead: the server wakes, sees _stop, and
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
        try:
            self._executor.shutdown(wait=False, cancel_futures=True)
        except TypeError:  # 兼容旧 Python
            self._executor.shutdown(wait=False)

    def _emit(self, action: str, **extra: Any) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event({"kind": "amsi", "action": action, **extra})
        except Exception:  # noqa: BLE001
            log.debug("AMSI 事件回调失败", exc_info=True)

    def _loop(self) -> None:
        while not self._stop.is_set():
            handle = _kernel32.CreateNamedPipeW(
                self.pipe_name, PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES, 64 * 1024, 64 * 1024, 0, None)
            if handle == INVALID_HANDLE_VALUE or not handle:
                self._last_error = f"CreateNamedPipeW 失败：{ctypes.get_last_error()}"
                self._emit("error", error=self._last_error)
                self._stop.wait(1.0)
                continue
            with self._lock:
                self._server_handle = handle
            try:
                if not _kernel32.ConnectNamedPipe(handle, None):
                    error = ctypes.get_last_error()
                    if error not in (ERROR_PIPE_CONNECTED, ERROR_NO_DATA):
                        raise OSError(error, "ConnectNamedPipe 失败")
                if self._stop.is_set():
                    break
                with self._lock:
                    self._counts["connections"] += 1
                self._serve_client(handle)
            except Exception as exc:  # noqa: BLE001
                self._last_error = f"{type(exc).__name__}: {exc}"
                if not self._stop.is_set():
                    self._emit("error", error=self._last_error)
            finally:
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

    def _serve_client(self, handle: int) -> None:
        header = _read_exact(handle, REQUEST.size)
        magic, version, content_len, name_len = REQUEST.unpack(header)
        if magic != MAGIC_REQUEST or version != PROTOCOL_VERSION:
            raise ValueError("AMSI 请求协议不匹配")
        if content_len > MAX_CONTENT_BYTES or name_len > MAX_NAME_BYTES:
            raise ValueError("AMSI 请求长度超过上限")
        content = _read_exact(handle, content_len)
        name = _read_exact(handle, name_len).decode("utf-8", "replace")
        status, score, reason = self._scan(content, name)
        _write_exact(handle, encode_response(status, score, reason))
        try:
            _kernel32.FlushFileBuffers(handle)
        except Exception:  # noqa: BLE001
            pass

    def _scan(self, content: bytes, name: str) -> tuple[int, float, str]:
        with self._lock:
            self._counts["scans"] += 1
        try:
            future = self._executor.submit(self.scanner, content, name)
            status, score, reason = future.result(timeout=self.timeout_s)
            status = int(status)
            if status not in (STATUS_NOT_DETECTED, STATUS_DETECTED, STATUS_ERROR):
                raise ValueError("AMSI scanner 返回了未知状态")
            if status == STATUS_DETECTED:
                with self._lock:
                    self._counts["detected"] += 1
            self._emit("scan", name=name[:200], status=status,
                       score=round(float(score or 0.0), 4),
                       bytes=len(content), reason=str(reason or "")[:300])
            return status, float(score or 0.0), str(reason or "")
        except FutureTimeout:
            with self._lock:
                self._counts["errors"] += 1
            return STATUS_ERROR, 0.0, "AMSI 扫描超时，未阻断"
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._counts["errors"] += 1
            return STATUS_ERROR, 0.0, f"{type(exc).__name__}: {exc}"

    def scan(self, content: bytes, name: str = "") -> tuple[int, float, str]:
        """直接调用扫描器（测试/诊断用，不经过管道）。"""
        return self._scan(bytes(content or b""), str(name or ""))

    def status(self) -> dict[str, Any]:
        with self._lock:
            counts = dict(self._counts)
        return {"running": self.running, "pipe": self.pipe_name,
                "counts": counts, "last_error": self._last_error,
                "started_at": self._started_at,
                "timeout_s": self.timeout_s,
                "max_content_bytes": MAX_CONTENT_BYTES}


def engine_scanner(engine_factory: Callable[[], Any], *,
                   block_yara_severity: str | None = "high") -> Scanner:
    """把 ScanEngine 包成 AMSI scanner。

    - ``malicious``：DETECTED；
    - ``suspicious``/``clean`` 但带 high/critical YARA 命中：DETECTED（脚本内容
      不是 PE，YARA 是这里的主要高信号证据；可通过 ``block_yara_severity=None`` 关闭）；
    - 其他 suspicious/clean：NOT_DETECTED；引擎错误/超时：ERROR（不阻断）。
    """
    from .rules.yara_engine import SEVERITY_ORDER

    threshold = SEVERITY_ORDER.get(str(block_yara_severity or "").lower(), 99)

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
        # broker 在两次请求之间会重建实例；ERROR_FILE_NOT_FOUND/PIPE_BUSY 是正常竞态。
        if _kernel32.WaitNamedPipeW(pipe_name, 200):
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
        header = _read_exact(handle, RESPONSE.size)
        magic, version, status, score_milli, reason_len = RESPONSE.unpack(header)
        if magic != MAGIC_RESPONSE or version != PROTOCOL_VERSION:
            raise ValueError("AMSI broker 响应协议不匹配")
        if reason_len > 4096:
            raise ValueError("AMSI broker 响应长度异常")
        body = _read_exact(handle, reason_len)
        return {"status": int(status), "score": score_milli / 1000.0,
                "reason": body.decode("utf-8", "replace"),
                "detected": int(status) == STATUS_DETECTED}
    finally:
        _kernel32.CloseHandle(handle)

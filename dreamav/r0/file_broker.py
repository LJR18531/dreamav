"""DreamAVFilter 文件事件 broker；门控默认关闭。"""
from __future__ import annotations

import os
import queue
import threading
import time
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

from ..config import DATA_DIR, PROJECT_ROOT
from ..guard.audit import AuditLog
from ..trust.store import TrustStore, sha256_file
from .client import dos_to_native_path
from .filter_client import (
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_ERROR,
    DEFAULT_GATE_TIMEOUT_MS,
    FilterClient,
    FilterError,
    MAX_GATE_TIMEOUT_MS,
    MIN_GATE_TIMEOUT_MS,
    reset_filter_policy,
)

EXECUTABLE_EXT = {".exe", ".dll", ".sys", ".scr", ".com", ".ps1", ".bat",
                  ".cmd", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta",
                  ".lnk", ".msi"}


class FileScanBroker:
    """Single-reader broker with bounded gate-decision caching."""

    def __init__(
        self,
        engine_factory: Callable[[], Any],
        *,
        client: FilterClient | None = None,
        trust_store: TrustStore | None = None,
        audit_path: Path | str | None = None,
        include_system: bool = False,
        gate: bool = False,
        fail_closed: bool = False,
        on_result: Callable[[dict[str, Any]], None] | None = None,
        dedupe_seconds: float = 8.0,
        cache_ttl_seconds: float = 60.0,
        cache_capacity: int = 4096,
        gate_timeout_seconds: float = DEFAULT_GATE_TIMEOUT_MS / 1000,
        suspicious_policy: str = "block",
        deny_all: bool = False,
        deny_all_path: str = "",
        fast_scan_threshold: int = 16 * 1024 * 1024,
    ) -> None:
        self._engine_factory = engine_factory
        self._engine: Any = None
        self._engine_lock = threading.RLock()
        self._client = client
        self._owns_client = client is None
        self._client_lock = threading.Lock()
        self._root_lock = threading.Lock()
        self._protected_root = ""
        self._trust = trust_store or TrustStore()
        self._audit = AuditLog(audit_path or (Path(DATA_DIR) / "logs" / "r0_files.jsonl"),
                               persist_mode="important", max_bytes=16 * 1024 * 1024)
        self.include_system = bool(include_system)
        # 路径过滤发生在每次门控请求与文件事件上；DATA_DIR/安装目录/系统目录
        # 在进程生命周期内不变，启动时归一化一次，避免逐事件重复 abspath/normcase。
        self._data_prefix = os.path.normcase(os.path.abspath(str(DATA_DIR))) + os.sep
        self._root_prefix = os.path.normcase(os.path.abspath(str(PROJECT_ROOT))) + os.sep
        self._windows_prefix = os.path.normcase(os.path.abspath(
            os.environ.get("SystemRoot") or r"C:\Windows")) + os.sep
        self.gate = bool(gate)
        self.fail_closed = bool(fail_closed)
        self.on_result = on_result
        self.dedupe_seconds = max(0.0, float(dedupe_seconds))
        self.cache_ttl_seconds = max(0.0, float(cache_ttl_seconds))
        self.cache_capacity = max(1, int(cache_capacity))
        self.gate_timeout_ms = min(MAX_GATE_TIMEOUT_MS, max(
            MIN_GATE_TIMEOUT_MS, round(float(gate_timeout_seconds) * 1000)))
        if suspicious_policy not in {"allow", "block"}:
            raise ValueError("suspicious_policy 必须为 allow 或 block")
        self.suspicious_policy = suspicious_policy
        self.deny_all = bool(deny_all)
        self.deny_all_path = os.path.abspath(deny_all_path) if deny_all_path else ""
        self.fast_scan_threshold = max(0, int(fast_scan_threshold))
        if self.deny_all and (not self.gate or not self.deny_all_path or self.fail_closed):
            raise ValueError("--deny-all 需要 gate、精确测试文件路径，并使用 fail-open")

        self._stop = threading.Event()
        self._stopping = threading.Event()
        self._stop_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._event_queue: "queue.Queue[dict[str, Any]] | None" = None
        self._worker: threading.Thread | None = None
        self._lock = threading.RLock()
        self._seen: dict[tuple[str, int, int], float] = {}
        self._decision_cache: OrderedDict[tuple[int, int, int, int],
                                          tuple[float, dict[str, Any]]] = OrderedDict()
        self._trusted_denials: OrderedDict[str, None] = OrderedDict()
        self._trusted_rescan_pending: set[tuple[int, int, int, int]] = set()
        self._trusted_rescan_last: dict[tuple[int, int, int, int], float] = {}
        self._trusted_rescan_pool: ThreadPoolExecutor | None = None
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=500)
        self._started = 0.0
        self._warmup_ms: float | None = None
        self._warmup_error = ""
        self._last_error = ""
        self._counts = {"events": 0, "scanned": 0, "skipped": 0,
                        "trusted": 0, "malicious": 0, "suspicious": 0,
                        "blocked": 0, "allowed": 0, "errors": 0,
                        "cache_hits": 0, "cache_misses": 0,
                        "queue_dropped": 0,
                        "rust_fast_scans": 0, "rust_fast_clean": 0,
                        "rust_fast_malicious": 0, "rust_deep_scans": 0,
                        "rust_fast_errors": 0}

    @property
    def running(self) -> bool:
        return bool(self._started) and self._thread is not None and self._thread.is_alive()

    def start(self) -> dict[str, Any]:
        if self.running:
            return {"ok": True, "status": self.status()}
        if self._stopping.is_set():
            return {"ok": False, "error": "R0 broker 仍在停止中", "status": self.status()}
        self._stop.clear()
        if self._trusted_rescan_pool is None:
            self._trusted_rescan_pool = ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="r0-trust-rescan")
        try:
            started = time.perf_counter()
            engine = self._engine_get()
            if getattr(engine, "_cnn_wanted", False) and getattr(engine, "_cnn_present", False):
                engine._load_cnn()
            self._warmup_ms = round((time.perf_counter() - started) * 1000, 2)
            if getattr(engine, "_cnn_wanted", False) and getattr(engine, "_cnn_present", False) \
                    and getattr(engine, "cnn", None) is None:
                self._warmup_error = "CNN 权重存在但预热未完成；扫描结果仍按引擎实际 verdict 处理"
            self._audit.reopen()
            if self._client is None:
                self._client = FilterClient().open()
            native_test_path = dos_to_native_path(self.deny_all_path) if self.deny_all else ""
            with self._client_lock:
                self._client.set_policy(self.gate, self.fail_closed,
                                        self.gate_timeout_ms, native_test_path)
            self._started = time.time()
            self._event_queue = queue.Queue(maxsize=2048)
            self._thread = threading.Thread(target=self._run, name="r0-file-broker", daemon=True)
            self._thread.start()
            self._worker = threading.Thread(target=self._event_worker,
                                            name="r0-file-scan", daemon=True)
            self._worker.start()
            return {"ok": True, "status": self.status()}
        except Exception as exc:  # noqa: BLE001
            self._last_error = f"{type(exc).__name__}: {exc}"
            with self._client_lock:
                if self._client is not None:
                    try:
                        self._client.close()
                    except Exception:
                        pass
            if self._owns_client:
                self._client = None
            return {"ok": False, "error": self._last_error, "status": self.status()}

    def stop(self) -> dict[str, Any]:
        if not self._stop_lock.acquire(blocking=False):
            return {"ok": False, "error": "R0 broker 正在停止", "status": self.status()}
        self._stopping.set()
        self._stop.set()
        try:
            warning = ""
            with self._client_lock:
                client = self._client
                if client is not None and client.connected:
                    client.request_stop()
                    client.cancel_read()
                    try:
                        reset_filter_policy()
                    except Exception:  # noqa: BLE001
                        try:
                            client.reset_policy()
                        except Exception as exc:  # noqa: BLE001
                            warning = f"无法确认文件策略已清除：{type(exc).__name__}: {exc}"
                    try:
                        client.close()
                    except Exception as exc:  # noqa: BLE001
                        self._last_error = f"关闭过滤器连接失败: {type(exc).__name__}: {exc}"
                        return {"ok": False, "error": self._last_error,
                                "status": self.status()}
                self._protected_root = ""
                self.gate = False
                if self._owns_client:
                    self._client = None
            thread = self._thread
            if thread is not None:
                thread.join(timeout=max(10.0, self.gate_timeout_ms / 1000 + 2.0))
                if thread.is_alive():
                    self._last_error = warning or "broker 接收线程未能及时停止"
                    return {"ok": False, "error": self._last_error, "status": self.status()}
            worker = self._worker
            if worker is not None:
                worker.join(timeout=20.0)
                if worker.is_alive():
                    self._last_error = warning or "broker 扫描线程未能及时停止"
                    return {"ok": False, "error": self._last_error, "status": self.status()}
                self._worker = None
            self._event_queue = None
            self._last_error = warning
            self._thread = None
            pool = self._trusted_rescan_pool
            if pool is not None:
                pool.shutdown(wait=False, cancel_futures=True)
                self._trusted_rescan_pool = None
            self._audit.close()
            self._started = 0.0
            self._stopping.clear()
            return {"ok": True, "warning": warning, "status": self.status()}
        finally:
            self._stopping.clear()
            self._stop_lock.release()

    def set_gate(self, enabled: bool) -> dict[str, Any]:
        enabled = bool(enabled)
        with self._client_lock:
            client = self._client
            if client is None or not self.running or self._stop.is_set():
                return {"ok": False, "error": "R0 broker 未运行或过滤器未连接"}
            try:
                client.set_policy(enabled, False, self.gate_timeout_ms)
            except Exception as exc:  # noqa: BLE001
                self._record_error("set-policy", exc)
                return {"ok": False, "error": self._last_error}
            self.gate = enabled
        return {"ok": True, "status": self.status()}

    def set_protected_root(self, choose_path: Callable[[], str] | None = None) -> dict[str, Any]:
        if not self._root_lock.acquire(blocking=False):
            return {"ok": False, "error": "目录选择尚未结束"}
        try:
            with self._client_lock:
                client = self._client
                if client is None or not client.connected or not self.running or self._stop.is_set():
                    return {"ok": False, "error": "请先连接 R0 broker"}
            path = choose_path() if choose_path is not None else ""
            if choose_path is not None and not path:
                return {"ok": True, "cancelled": True}
            with self._client_lock:
                if self._client is not client or not self.running or self._stop.is_set():
                    return {"ok": False, "error": "broker 连接已变化，请重新选择目录"}
                client.set_protected_root(path)
                self._protected_root = path
                self._last_error = ""
            return {"ok": True}
        except (FilterError, OSError, ValueError) as exc:
            self._record_error("set-protected-root", exc)
            return {"ok": False, "error": str(exc)}
        finally:
            self._root_lock.release()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                client = self._client
                if client is None:
                    raise FilterError("过滤器端口未连接")
                message_id, event = client.read_message(timeout=0.5)
            except Exception as exc:  # noqa: BLE001
                if self._stop.is_set():
                    break
                if isinstance(exc, TimeoutError):
                    continue
                self._record_error("message-read", exc)
                if not self._owns_client:
                    time.sleep(0.5)
                    continue
                self._reconnect()
                continue
            try:
                if event.get("message_type") == "scan":
                    self.handle_scan_request(message_id, event)
                else:
                    self._enqueue_event(event)
            except Exception as exc:  # noqa: BLE001
                self._record_error("event", exc, path=str(event.get("path") or ""))

    def _enqueue_event(self, event: dict[str, Any]) -> None:
        if not self._reserve_event(event):
            return
        pending = self._event_queue
        if pending is None:
            self.scan_event(event, reserved=True)
            return
        try:
            pending.put_nowait(event)
        except queue.Full:
            with self._lock:
                self._counts["queue_dropped"] = self._counts.get("queue_dropped", 0) + 1

    def _event_worker(self) -> None:
        while not self._stop.is_set():
            pending = self._event_queue
            if pending is None:
                return
            try:
                event = pending.get(timeout=0.5)
            except queue.Empty:
                continue
            if event is None:
                return
            try:
                self.scan_event(event, reserved=True)
            except Exception as exc:  # noqa: BLE001
                self._record_error("event", exc, path=str(event.get("path") or ""))

    def _reconnect(self) -> None:
        while not self._stop.is_set():
            try:
                with self._client_lock:
                    if self._stop.is_set():
                        return
                    if self._client is not None:
                        self._client.close()
                        self._client = None
                    self._protected_root = ""
                    client = FilterClient().open()
                    try:
                        client.set_policy(self.gate, self.fail_closed, self.gate_timeout_ms,
                                          dos_to_native_path(self.deny_all_path)
                                          if self.deny_all else "")
                    except Exception:
                        self._client = client
                        client.close()
                        self._client = None
                        raise
                    self._client = client
                self._last_error = ""
                self._emit({"kind": "file", "action": "allowed", "source": "r0-gate",
                            "verdict": "info", "decision": "allow",
                            "detail": "过滤器端口已重新连接；目录保护需重新选择"})
                return
            except Exception as exc:  # noqa: BLE001
                self._last_error = f"重连失败: {type(exc).__name__}: {exc}"
                self._stop.wait(0.5)

    def handle_scan_request(self, message_id: int, event: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._counts["events"] += 1
        path = str(event.get("path") or "")
        request_id = int(event.get("request_id") or 0)
        if self.deny_all:
            decision = DECISION_BLOCK if self._is_test_target(event) else DECISION_ERROR
            return self._finish_gate(message_id, request_id, path, event, decision,
                                     "deny-all-test", "定向门控自检：仅拒绝指定测试文件")
        path_error = str(event.get("path_error") or "")
        if path_error:
            return self._finish_gate(message_id, request_id, path, event, DECISION_ERROR,
                                     "path-mapping", path_error)
        reason = self._skip_path(path)
        if reason:
            with self._lock:
                self._counts["skipped"] += 1
            return self._finish_gate(message_id, request_id, path, event, DECISION_ALLOW,
                                     "skipped", reason)

        identity: tuple[int, int, int, int] | None = None
        try:
            identity = self._file_identity(path)
        except OSError as exc:
            if self._is_missing_error(exc):
                return self._finish_missing_gate(message_id, request_id, path, event,
                                                 "file-identity", exc)
            return self._finish_gate(message_id, request_id, path, event, DECISION_ERROR,
                                     "file-identity", f"无法读取文件身份: {type(exc).__name__}: {exc}")
        cached = self._cache_get(identity)
        if cached is not None and not cached.get("trusted"):
            with self._lock:
                self._counts["cache_hits"] += 1
            entry = {**cached, "path": path, "native_path": event.get("native_path", ""),
                     "process_id": event.get("process_id"),
                     "process_path": event.get("process_path", ""), "cache_hit": True}
            return self._finish_gate(message_id, request_id, path, event,
                                     DECISION_BLOCK if entry["decision"] == "block"
                                     else DECISION_ALLOW, entry["verdict"], "缓存命中", entry=entry)
        with self._lock:
            self._counts["cache_misses"] += 1

        large = self.fast_scan_threshold > 0 and int(identity[2]) > self.fast_scan_threshold
        rust_raw: dict[str, Any] | None = None
        if large:
            # 大文件只读一遍：Rust realtime_scan 流式校验整文件 SHA-256，
            # 直接拿它的哈希继续信任判定，避免 Python hashlib 再完整读一遍。
            rust_raw = self._run_rust_large_scan(path, identity)
        try:
            digest = rust_raw["sha256"] if rust_raw is not None else sha256_file(path)
            if self._file_identity(path) != identity:
                raise OSError("计算 SHA256 期间文件身份或元数据发生变化")
        except Exception as exc:  # noqa: BLE001
            if self._is_missing_error(exc):
                return self._finish_missing_gate(message_id, request_id, path, event,
                                                 "hash", exc)
            return self._finish_gate(message_id, request_id, path, event, DECISION_ERROR,
                                     "hash", f"无法计算 SHA256: {type(exc).__name__}: {exc}")
        trusted = self._trust.is_trusted_path(path, digest)
        if trusted and digest.casefold() in self._trusted_denials:
            return self._finish_gate(message_id, request_id, path, event, DECISION_BLOCK,
                                     "trusted-rescan-block", "可信哈希的后台复扫曾发现威胁")
        if trusted:
            entry = {"kind": "file", "action": "allowed", "source": "r0-gate",
                     "path": path, "sha256": digest, "size": identity[2],
                     "verdict": "trusted-hash", "decision": "allow", "trusted": True,
                     "process_id": event.get("process_id"), "native_path": event.get("native_path", "")}
            self._cache_put(identity, entry)
            with self._lock:
                self._counts["trusted"] += 1
            self._reply_scan(message_id, request_id, DECISION_ALLOW)
            self._schedule_trusted_rescan(identity, path, event)
            self._emit(entry)
            return entry

        entry, error = self._scan_gate(path, digest, event, identity,
                                       rust_raw=rust_raw, rust_attempted=large)
        if error:
            decision = DECISION_ERROR
            return self._finish_gate(message_id, request_id, path, event, decision,
                                     "engine", error, entry=entry)
        verdict = str(entry.get("verdict") or "unknown")
        if verdict == "malicious" or (verdict == "suspicious" and self.suspicious_policy == "block"):
            decision = DECISION_BLOCK
        elif verdict == "clean" and entry.get("sha256"):
            decision = DECISION_ALLOW
        elif verdict == "suspicious":
            decision = DECISION_ALLOW
        else:
            decision = DECISION_ERROR
        entry["decision"] = "block" if decision == DECISION_BLOCK else (
            "allow" if decision == DECISION_ALLOW else "error")
        entry["action"] = "blocked" if decision == DECISION_BLOCK else (
            "allowed" if decision == DECISION_ALLOW else "error")
        if decision != DECISION_ERROR:
            try:
                unchanged = self._file_identity(path) == identity
            except OSError:
                unchanged = False
            if unchanged:
                self._cache_put(identity, entry)
        with self._lock:
            self._counts["scanned"] += 1
            if verdict == "malicious":
                self._counts["malicious"] += 1
            elif verdict == "suspicious":
                self._counts["suspicious"] += 1
        return self._finish_gate(message_id, request_id, path, event, decision,
                                 verdict, "引擎判定", entry=entry)

    @staticmethod
    def _is_missing_error(exc: BaseException) -> bool:
        """文件在门控/扫描前已被删除或改名（Windows 错误 2/3 或 FileNotFoundError）。"""
        if isinstance(exc, FileNotFoundError):
            return True
        return isinstance(exc, OSError) and getattr(exc, "winerror", None) in (2, 3)

    def _finish_missing_gate(self, message_id: int, request_id: int, path: str,
                             event: dict[str, Any], stage: str,
                             exc: BaseException) -> dict[str, Any]:
        detail = f"文件在扫描前已消失（{stage}），跳过扫描: {type(exc).__name__}: {exc}"
        if not self.fail_closed:
            with self._lock:
                self._counts["skipped"] += 1
            return self._finish_gate(message_id, request_id, path, event,
                                     DECISION_ALLOW, "missing", detail)
        return self._finish_gate(message_id, request_id, path, event,
                                 DECISION_ERROR, f"{stage}-missing", detail)

    def _finish_gate(self, message_id: int, request_id: int, path: str,
                     event: dict[str, Any], decision: int, verdict: str, detail: str,
                     entry: dict[str, Any] | None = None) -> dict[str, Any]:
        if entry is None:
            label = "block" if decision == DECISION_BLOCK else (
                "allow" if decision == DECISION_ALLOW else
                ("block" if self.fail_closed else "allow"))
            entry = {"kind": "file", "action": "blocked" if label == "block" else (
                         "allowed" if label == "allow" else "error"),
                     "source": "r0-gate", "path": path,
                     "native_path": event.get("native_path", ""),
                     "process_id": event.get("process_id"),
                     "process_path": event.get("process_path", ""),
                     "verdict": verdict, "decision": label, "detail": detail}
        if decision == DECISION_ERROR:
            entry["fallback"] = "block" if self.fail_closed else "allow"
            entry["decision"] = entry["fallback"]
            entry["action"] = "blocked" if self.fail_closed else "allowed"
            entry["verdict"] = "error"
            entry["error"] = detail
            entry["detail"] = detail
            self._last_error = detail
        else:
            entry["decision"] = "block" if decision == DECISION_BLOCK else "allow"
            entry["action"] = "blocked" if decision == DECISION_BLOCK else "allowed"
        with self._lock:
            if decision == DECISION_ERROR:
                self._counts["errors"] += 1
            self._counts["blocked" if entry["decision"] == "block" else "allowed"] += 1
        self._reply_scan(message_id, request_id, decision)
        self._emit(entry)
        return entry

    def _is_test_target(self, event: dict[str, Any]) -> bool:
        try:
            target = dos_to_native_path(self.deny_all_path).casefold()
        except (OSError, ValueError):
            return False
        return str(event.get("native_path") or "").casefold() == target

    @staticmethod
    def _file_identity(path: str) -> tuple[int, int, int, int]:
        stat = os.stat(path)
        volume = int(getattr(stat, "st_dev", 0))
        file_id = int(getattr(stat, "st_ino", 0))
        if volume == 0 or file_id == 0:
            raise OSError("文件系统未提供可靠的卷或文件 ID")
        return (volume, file_id, int(stat.st_size),
                int(getattr(stat, "st_mtime_ns", int(stat.st_mtime * 1_000_000_000))))

    def _cache_get(self, identity: tuple[int, int, int, int]) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._lock:
            value = self._decision_cache.get(identity)
            if value is None:
                return None
            expires, entry = value
            if expires <= now:
                self._decision_cache.pop(identity, None)
                return None
            self._decision_cache.move_to_end(identity)
            return dict(entry)

    def _cache_put(self, identity: tuple[int, int, int, int], entry: dict[str, Any]) -> None:
        if self.cache_ttl_seconds <= 0:
            return
        with self._lock:
            self._decision_cache[identity] = (time.monotonic() + self.cache_ttl_seconds,
                                               dict(entry))
            self._decision_cache.move_to_end(identity)
            while len(self._decision_cache) > self.cache_capacity:
                self._decision_cache.popitem(last=False)

    @staticmethod
    def _win_identity_matches(identity: tuple[int, int, int, int], info: Any) -> bool:
        """对比 os.stat 身份与 Win32 句柄身份。

        CPython 在 Windows 的 ``st_dev`` 编码与 ``GetFileInformationByHandle`` 的
        卷序列号不同，但 ``st_ino``/大小/mtime_ns 一致，因此这里核验后三项。
        """
        index = (int(info.index_high) << 32) | int(info.index_low)
        return (int(identity[1]) == index and int(identity[2]) == int(info.size)
                and int(identity[3]) == int(info.mtime_ns))

    def _run_rust_large_scan(self, path: str,
                             identity: tuple[int, int, int, int]) -> dict[str, Any] | None:
        """运行一次大文件 Rust 快扫，校验大小/文件身份后返回规范化原始结果。"""
        if self.fast_scan_threshold <= 0 or int(identity[2]) <= self.fast_scan_threshold:
            return None
        try:
            from .. import rust_core

            if not rust_core.available():
                return None
            started = time.perf_counter()
            result: Any = None
            # 优先在已验证的只共享读句柄上执行 Rust 快扫：既不再按路径重开文件，
            # 也在扫描期间阻止写入/替换/删除。已验证文件拒绝非 NTFS、重解析点与
            # 硬链接；旧 DLL 或句柄不可用时保持原路径扫描回退。
            try:
                from ..guard.winapi import verified_file

                with verified_file(path) as (handle, info):
                    if self._win_identity_matches(identity, info):
                        result = rust_core.realtime_scan_handle(
                            handle, path, expected_size=info.size)
            except Exception:  # noqa: BLE001 - 回退原路径扫描
                result = None
            if not isinstance(result, dict):
                result = rust_core.realtime_scan(path)
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._counts["rust_fast_errors"] += 1
            self._last_error = f"Rust 实时快扫失败，回退完整扫描: {type(exc).__name__}: {exc}"
            return None
        if not isinstance(result, dict):
            return None
        try:
            size = int(result.get("size") or 0)
            sha = str(result.get("sha256") or "")
            recommended = str(result.get("recommended") or "")
            needs_deep = bool(result.get("needs_deep_scan"))
            flags = [str(item) for item in (result.get("risk_flags") or [])]
            prefix = int(result.get("analyzed_prefix_bytes") or 0)
            version = str(result.get("version") or "")
            infection = result.get("pe_infection") if isinstance(result.get("pe_infection"), dict) else {}
        except Exception:  # noqa: BLE001
            with self._lock:
                self._counts["rust_fast_errors"] += 1
            return None
        if size != int(identity[2]) or not sha:
            with self._lock:
                self._counts["rust_fast_errors"] += 1
            return None
        try:
            if self._file_identity(path) != identity:
                return None
        except OSError:
            return None
        return {
            "sha256": sha.casefold(), "size": size, "recommended": recommended,
            "needs_deep": needs_deep, "flags": flags, "prefix": prefix,
            "version": version, "infection": infection,
            "elapsed_ms": elapsed_ms,
            "fast_path_limit_hit": bool(result.get("fast_path_limit_hit")),
        }

    def _rust_large_scan(self, path: str, digest: str,
                         identity: tuple[int, int, int, int],
                         raw: dict[str, Any] | None = None) -> tuple[dict[str, Any] | None, bool]:
        """大文件 Rust 实时快扫：返回 (entry, deep_needed)。

        只对超过 ``fast_scan_threshold`` 的文件启用；Rust 流式校验整文件
        SHA-256 后只分析 4MB 前缀/64KB 尾部特征与 PE 资源节感染快速判据。
        - 命中可确认感染 / 强风险：返回 malicious 条目，直接阻断；
        - 建议深扫：返回 (None, True)，由完整引擎接管；
        - 无强信号：返回 clean 条目与完整哈希，避免把数百 MB 数据整块喂给 YARA。
        Rust 缺失或校验不一致时返回 (None, False)，自动回退完整引擎。
        """
        if raw is None:
            raw = self._run_rust_large_scan(path, identity)
            if raw is None:
                return None, False
        if raw["size"] != int(identity[2]) or raw["sha256"] != digest.casefold():
            with self._lock:
                self._counts["rust_fast_errors"] += 1
            return None, False
        size = raw["size"]
        sha = raw["sha256"]
        recommended = raw["recommended"]
        needs_deep = raw["needs_deep"]
        flags = raw["flags"]
        prefix = raw["prefix"]
        version = raw["version"]
        infection = raw["infection"]
        elapsed_ms = raw["elapsed_ms"]
        with self._lock:
            self._counts["rust_fast_scans"] += 1
        base = {
            "path": path, "sha256": sha, "size": size, "trusted": False,
            "fast_path": "rust-realtime", "rust_version": version,
            "rust_elapsed_ms": elapsed_ms, "rust_risk_flags": flags[:8],
            "analyzed_prefix_bytes": prefix,
            "fast_path_limit_hit": raw["fast_path_limit_hit"],
        }
        if recommended == "malicious" and bool(infection.get("detected")):
            reasons = [f"Rust 实时快扫：PE 感染型快速判据命中（变种 {str(infection.get('variant') or '?')}，未将整文件送入 YARA）"]
            reason_text = str(infection.get("reason") or "").strip()
            if reason_text:
                reasons.append(reason_text)
            if flags:
                reasons.append("Rust 快扫风险标记：" + ", ".join(flags[:6]))
            with self._lock:
                self._counts["rust_fast_malicious"] += 1
            entry = {**base, "verdict": "malicious", "score": 0.97,
                     "reasons": reasons[:6], "verdict_source": "rust-realtime-quick"}
            return entry, False
        # 只有明确的 fast_clean 才能直接放行；deep_scan、needs_deep 或
        # malicious 但缺少可确认感染证据的异常组合一律交完整引擎深扫。
        if recommended != "fast_clean" or needs_deep:
            with self._lock:
                self._counts["rust_deep_scans"] += 1
            return None, True
        size_mb = size / (1024.0 * 1024.0)
        prefix_mb = prefix / (1024.0 * 1024.0)
        reasons = [f"Rust 实时快扫：整文件 {size_mb:.1f}MB 已流式校验 SHA-256，并分析前 {prefix_mb:.1f}MB 头部/尾部特征，未命中需深扫的感染或高风险信号"]
        if flags:
            reasons.append("Rust 快扫标记（仅记录）：" + ", ".join(flags[:6]))
        with self._lock:
            self._counts["rust_fast_clean"] += 1
        entry = {**base, "verdict": "clean", "score": 0.0,
                 "reasons": reasons[:4], "verdict_source": "rust-realtime-fast-clean"}
        return entry, False

    def _scan_gate(self, path: str, digest: str, event: dict[str, Any],
                   identity: tuple[int, int, int, int], *,
                   rust_raw: dict[str, Any] | None = None,
                   rust_attempted: bool = False) -> tuple[dict[str, Any], str]:
        try:
            if rust_attempted:
                fast_entry, _deep = self._rust_large_scan(
                    path, digest, identity, raw=rust_raw) if rust_raw is not None else (None, False)
            else:
                fast_entry, _deep = self._rust_large_scan(path, digest, identity)
            if fast_entry is not None:
                fast_entry.update({
                    "source": "r0-gate",
                    "native_path": event.get("native_path", ""),
                    "process_id": event.get("process_id"),
                    "process_path": event.get("process_path", ""),
                })
                return fast_entry, ""
            with self._engine_lock:
                result = self._engine_get().scan_file(path)
            verdict = getattr(getattr(result, "verdict", None), "value", "unknown")
            result_digest = str(getattr(result, "sha256", "") or "")
            if not result_digest or result_digest.casefold() != digest.casefold():
                raise RuntimeError("引擎未返回与扫描前哈希一致的完整 SHA256")
            if self._file_identity(path) != identity:
                raise RuntimeError("扫描期间文件身份或元数据发生变化")
            entry = {"kind": "file", "source": "r0-gate", "path": path,
                     "native_path": event.get("native_path", ""),
                     "process_id": event.get("process_id"),
                     "process_path": event.get("process_path", ""),
                     "sha256": result_digest, "size": int(getattr(result, "size", 0) or 0),
                     "verdict": verdict, "score": float(getattr(result, "score", 0.0) or 0.0),
                     "trusted": False, "reasons": list(getattr(result, "reasons", []) or [])[:6]}
            return entry, ""
        except Exception as exc:  # noqa: BLE001
            return {"kind": "file", "source": "r0-gate", "path": path,
                    "native_path": event.get("native_path", ""),
                    "process_id": event.get("process_id")}, \
                f"{type(exc).__name__}: {exc}"

    def _schedule_trusted_rescan(self, identity: tuple[int, int, int, int], path: str,
                                 event: dict[str, Any]) -> None:
        now = time.monotonic()
        with self._lock:
            # 长期运行时可信文件会不断累积身份；定期淘汰超过复扫冷却期的
            # 旧记录，避免 _trusted_rescan_last 无界增长。
            if len(self._trusted_rescan_last) > max(4096, self.cache_capacity * 2):
                cutoff = now - max(self.cache_ttl_seconds, 60.0)
                self._trusted_rescan_last = {
                    key: stamp for key, stamp in self._trusted_rescan_last.items()
                    if stamp >= cutoff
                }
            if identity in self._trusted_rescan_pending or \
                    now - self._trusted_rescan_last.get(identity, 0.0) < self.cache_ttl_seconds:
                return
            self._trusted_rescan_pending.add(identity)
            self._trusted_rescan_last[identity] = now
        pool = self._trusted_rescan_pool
        if pool is None:
            with self._lock:
                self._trusted_rescan_pending.discard(identity)
            return
        try:
            pool.submit(self._trusted_rescan, identity, path, dict(event))
        except RuntimeError as exc:
            with self._lock:
                self._trusted_rescan_pending.discard(identity)
            self._record_error("trusted-rescan-submit", exc, path=path)

    def _trusted_rescan(self, identity: tuple[int, int, int, int], path: str,
                        event: dict[str, Any]) -> None:
        try:
            large = self.fast_scan_threshold > 0 and int(identity[2]) > self.fast_scan_threshold
            # 大文件只读一遍：Rust 流式哈希结果直接用进门控深扫，避免先
            # Python sha256_file 读完整文件、随后 Rust 又读第二遍。
            rust_raw = self._run_rust_large_scan(path, identity) if large else None
            digest = rust_raw["sha256"] if rust_raw is not None else sha256_file(path)
            entry, error = self._scan_gate(
                path, digest, event, identity, rust_raw=rust_raw, rust_attempted=large,
            )
            if error:
                with self._lock:
                    cached = self._decision_cache.get(identity)
                    if cached is not None and cached[1].get("trusted"):
                        self._decision_cache.pop(identity, None)
                self._record_error("trusted-rescan", error, path=path)
            else:
                with self._lock:
                    cached = self._decision_cache.get(identity)
                    if cached is not None and cached[1].get("trusted"):
                        if entry.get("verdict") == "malicious" or (
                            entry.get("verdict") == "suspicious" and
                            self.suspicious_policy == "block"
                        ):
                            digest_key = digest.casefold()
                            self._trusted_denials[digest_key] = None
                            self._trusted_denials.move_to_end(digest_key)
                            while len(self._trusted_denials) > self.cache_capacity:
                                self._trusted_denials.popitem(last=False)
                            self._decision_cache.pop(identity, None)
                        else:
                            entry["trusted"] = True
                            entry["decision"] = "allow"
                            self._decision_cache[identity] = (cached[0], dict(entry))
                entry["action"] = "scanned"
                entry["trusted_rescan"] = True
                self._emit(entry)
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                cached = self._decision_cache.get(identity)
                if cached is not None and cached[1].get("trusted"):
                    self._decision_cache.pop(identity, None)
            self._record_error("trusted-rescan", exc, path=path)
        finally:
            with self._lock:
                self._trusted_rescan_pending.discard(identity)

    def _reply_scan(self, message_id: int, request_id: int, decision: int) -> None:
        with self._client_lock:
            client = self._client
            if client is None:
                self._record_error("reply", "过滤器客户端不存在")
                return
            try:
                client.reply_scan(message_id, request_id, decision)
            except Exception as exc:  # noqa: BLE001
                self._record_error("reply", exc)

    def _engine_get(self) -> Any:
        with self._engine_lock:
            if self._engine is None:
                self._engine = self._engine_factory()
            return self._engine

    def _skip_path(self, path: str) -> str:
        if not path:
            return "过滤器未提供可扫描路径"
        if os.path.splitext(path)[1].lower() not in EXECUTABLE_EXT:
            return "过滤器执行请求不在已配置的文件类型范围内"
        norm = os.path.normcase(os.path.abspath(path))
        if norm == self._data_prefix[:-1] or norm.startswith(self._data_prefix):
            return "DreamAV 数据目录"
        if norm == self._root_prefix[:-1] or norm.startswith(self._root_prefix):
            return "DreamAV 安装目录"
        if not self.include_system and norm.startswith(self._windows_prefix):
            return "系统目录（默认不扫，避免噪声）"
        return ""

    def _event_signature(self, path: str) -> tuple[str, int, int] | None:
        try:
            stat = os.stat(path)
        except OSError:
            return None
        return (os.path.normcase(os.path.abspath(path)), int(stat.st_size),
                int(getattr(stat, "st_mtime_ns", int(stat.st_mtime * 1e9))))

    def _reserve_event(self, event: dict[str, Any]) -> bool:
        """Cheap reader-side filter so slow scans cannot fill the queue."""
        path = str(event.get("path") or "")
        if event.get("path_error") or not path:
            return True
        if self._skip_path(path):
            with self._lock:
                self._counts["skipped"] += 1
            return False
        signature = self._event_signature(path)
        if signature is None:
            return True
        now = time.time()
        with self._lock:
            previous = self._seen.get(signature, 0.0)
            if previous and now - previous < self.dedupe_seconds:
                self._counts["skipped"] += 1
                return False
            self._seen[signature] = now
            if len(self._seen) > 4096:
                cutoff = now - 60
                self._seen = {key: stamp for key, stamp in self._seen.items()
                              if stamp >= cutoff}
        return True

    def scan_event(self, event: dict[str, Any], *,
                   reserved: bool = False) -> dict[str, Any] | None:
        with self._lock:
            self._counts["events"] += 1
        path = str(event.get("path") or "")
        if event.get("path_error") or not path:
            self._record_error("event-path", str(event.get("path_error") or "过滤器没有提供可扫描路径"),
                               path=str(event.get("native_path") or ""))
            return None
        if not reserved:
            reason = self._skip_path(path)
            if reason:
                with self._lock:
                    self._counts["skipped"] += 1
                return None
        try:
            try:
                stat = os.stat(path)
            except OSError as exc:
                if self._is_missing_error(exc):
                    with self._lock:
                        self._counts["skipped"] += 1
                    return None
                raise
            if not reserved:
                signature = (os.path.normcase(os.path.abspath(path)), int(stat.st_size),
                             int(getattr(stat, "st_mtime_ns", int(stat.st_mtime * 1e9))))
                now = time.time()
                with self._lock:
                    previous = self._seen.get(signature, 0.0)
                    if previous and now - previous < self.dedupe_seconds:
                        self._counts["skipped"] += 1
                        return None
                    self._seen[signature] = now
                    if len(self._seen) > 4096:
                        cutoff = now - 60
                        self._seen = {key: stamp for key, stamp in self._seen.items()
                                      if stamp >= cutoff}
            identity: tuple[int, int, int, int] | None = None
            try:
                identity = self._file_identity(path)
            except OSError:
                identity = None
            rust_raw: dict[str, Any] | None = None
            if identity is not None:
                rust_raw = self._run_rust_large_scan(path, identity)
            digest = rust_raw["sha256"] if rust_raw is not None else sha256_file(path)
            trusted = self._trust.is_trusted_path(path, digest)
            if identity is not None and rust_raw is not None:
                fast_entry, _deep = self._rust_large_scan(
                    path, digest, identity, raw=rust_raw)
                if fast_entry is not None:
                    verdict = str(fast_entry.get("verdict") or "clean")
                    entry = {
                        **fast_entry,
                        "kind": "file", "action": "scanned", "source": "r0-filter",
                        "native_path": event.get("native_path", ""),
                        "operation": event.get("operation", ""),
                        "process_id": event.get("process_id"),
                        "process_path": event.get("process_path", ""),
                        "trusted": trusted,
                        "reasons": list(fast_entry.get("reasons") or [])[:6],
                    }
                    with self._lock:
                        self._counts["scanned"] += 1
                        if trusted:
                            self._counts["trusted"] += 1
                        if verdict == "malicious":
                            self._counts["malicious"] += 1
                        elif verdict == "suspicious":
                            self._counts["suspicious"] += 1
                    self._emit(entry)
                    return entry
            with self._engine_lock:
                result = self._engine_get().scan_file(path)
            result_digest = str(getattr(result, "sha256", "") or "")
            verdict = getattr(getattr(result, "verdict", None), "value", "unknown")
            if not result_digest or result_digest.casefold() != digest.casefold():
                raise RuntimeError("引擎未返回与扫描前哈希一致的完整 SHA256")
            entry = {"kind": "file", "action": "scanned", "source": "r0-filter",
                     "path": path, "native_path": event.get("native_path", ""),
                     "operation": event.get("operation", ""),
                     "process_id": event.get("process_id"),
                     "process_path": event.get("process_path", ""),
                     "sha256": result_digest, "size": int(getattr(result, "size", 0) or stat.st_size),
                     "verdict": verdict, "score": float(getattr(result, "score", 0.0) or 0.0),
                     "trusted": trusted,
                     "reasons": list(getattr(result, "reasons", []) or [])[:6]}
            with self._lock:
                self._counts["scanned"] += 1
                if trusted:
                    self._counts["trusted"] += 1
                if verdict == "malicious":
                    self._counts["malicious"] += 1
                elif verdict == "suspicious":
                    self._counts["suspicious"] += 1
            self._emit(entry)
            return entry
        except Exception as exc:  # noqa: BLE001
            if self._is_missing_error(exc):
                with self._lock:
                    self._counts["skipped"] += 1
                return None
            self._record_error("event-scan", exc, path=path)
            return None

    def _emit(self, entry: dict[str, Any]) -> None:
        entry.setdefault("time", time.strftime("%Y-%m-%d %H:%M:%S"))
        with self._lock:
            self._recent_events.append(dict(entry))
        self._audit.emit(entry)
        if self.on_result is not None:
            try:
                self.on_result(entry)
            except Exception as exc:  # noqa: BLE001
                self._last_error = f"result callback: {type(exc).__name__}: {exc}"

    def _record_error(self, source: str, error: Exception | str, path: str = "") -> None:
        text = f"{type(error).__name__}: {error}" if isinstance(error, Exception) else str(error)
        self._last_error = text
        with self._lock:
            self._counts["errors"] += 1
        self._emit({"kind": "file", "action": "error", "source": "r0-gate",
                    "stage": source, "path": path, "verdict": "error", "error": text})

    def status(self) -> dict[str, Any]:
        with self._lock:
            counts = dict(self._counts)
            seen = len(self._seen)
            cache_entries = len(self._decision_cache)
            recent = list(self._recent_events)[-50:]
            connected = bool(self._client and self._client.connected)
        return {
            "running": self.running,
            "stopping": self._stopping.is_set(),
            "stop_available": not self._stop_lock.locked() and bool(
                self._client is not None or self._thread is not None or self._started
            ),
            "connected": connected,
            "gate_requested": self.gate,
            "selected_protected_root": self._protected_root,
            "fail_closed": self.fail_closed,
            "gate_timeout_ms": self.gate_timeout_ms,
            "deny_all_test": self.deny_all,
            "started": self._started,
            "warmup_ms": self._warmup_ms,
            "warmup_error": self._warmup_error,
            "include_system": self.include_system,
            "fast_scan_threshold_bytes": self.fast_scan_threshold,
            "counts": counts,
            "dedupe_entries": seen,
            "cache_entries": cache_entries,
            "cache_capacity": self.cache_capacity,
            "last_error": self._last_error,
            "recent_events": recent,
            "scan_queue": self._event_queue.qsize() if self._event_queue is not None else 0,
            "trust": self._trust.describe(),
            "audit": self._audit.status(),
        }


def default_engine() -> Any:
    """Create the configured real scan engine for the R0 broker."""
    from ..config import load_config
    from ..scan.engine import ScanEngine

    return ScanEngine(load_config(), use_cnn=True, use_yara=True, use_enzyme=True)

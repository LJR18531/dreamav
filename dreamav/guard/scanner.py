"""主动防御扫描服务：携带规则代次的有界优先级队列，判定缓存由扫描引擎按内容管理。"""

from __future__ import annotations

import queue
import stat
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from ..scan.verdict import ScanResult, Verdict
from .winapi import (
    checked_file,
    norm_path,
    pinned_parent,
    read_open_file,  # noqa: F401 - 测试通过 monkeypatch 注入该模块属性
    read_verified_handle,
    safe_file_path,
)

PRIORITY = {"process": 0, "autostart": 1, "service": 1, "task": 1,
            "startup": 2, "file": 3, "baseline": 4, "overflow": 5}


@dataclass(order=True, frozen=True)
class ScanTask:
    priority: int
    seq: int
    path: str = field(compare=False)
    kind: str = field(compare=False)
    generation: int = field(compare=False)
    extra: dict[str, Any] = field(compare=False, default_factory=dict)
    enqueued_at: float = field(compare=False, default_factory=time.perf_counter)
    file_identity: tuple[int, int, int] | None = field(compare=False, default=None)
    parent_identity: tuple[int, int, int] | None = field(compare=False, default=None)

    @property
    def subject(self) -> tuple[str, ...]:
        entry = self.extra.get("entry", {})
        return (self.kind, norm_path(self.path), str(entry.get("kind", "")),
                str(entry.get("key", "")).lower(), str(entry.get("name", "")).lower(),
                str(entry.get("command", "")), str(entry.get("value_type", "")),
                str(self.extra.get("service") or self.extra.get("task") or "").lower(),
                str(self.extra.get("pid", "")), str(self.extra.get("command", "")),
                str(self.extra.get("arguments", "")), str(self.extra.get("object_config", "")))

    @property
    def queue_key(self) -> tuple:
        return (self.generation, self.subject, self.extra.get("source"), self.extra.get("file_change"),
                self.extra.get("root_identity"), self.extra.get("overflow_parent"))


class ScanService:
    def __init__(self, engine_factory: Callable[[], Any],
                 on_result: Callable[[ScanTask, ScanResult], None],
                 max_file_bytes: int = 64 * 1024 * 1024,
                 queue_size: int = 2048,
                 on_missing: Callable[[ScanTask], None] | None = None,
                 on_error: Callable[[str, str], None] | None = None,
                 should_scan: Callable[[ScanTask], bool] | None = None) -> None:
        self._engine_factory = engine_factory
        self._on_result = on_result
        self._on_missing = on_missing
        self._on_error = on_error
        self._should_scan = should_scan
        self.max_file_bytes = int(max_file_bytes)
        self.queue_size = max(16, int(queue_size))
        self._queue: queue.PriorityQueue[ScanTask] = queue.PriorityQueue(self.queue_size)
        self._pending: set[tuple] = set()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._engine: Any = None
        self._engine_error = ""
        self._engine_ready = False
        self._engine_lock = threading.Lock()
        self._seq = 0
        self._counts = {"scanned": 0, "cache_hits": 0, "missing": 0, "errors": 0,
                        "skipped": 0, "queue_full": 0, "deduped": 0}
        self._scan_ms: deque[float] = deque(maxlen=100)
        self._latency_ms: deque[float] = deque(maxlen=200)
        self._max_latency = 0.0

    # ------------------------------------------------------------ 生命周期
    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def start(self) -> ScanService:
        if self.running:
            return self
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="guard-scan", daemon=True)
        self._thread.start()
        return self

    def stop(self, timeout: float = 5.0) -> None:
        with self._lock:
            self._stop.set()
        self.discard_pending()
        if self._thread is not None and self._thread.ident is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=timeout)

    def discard_pending(self) -> None:
        with self._lock:
            while True:
                try:
                    task = self._queue.get_nowait()
                except queue.Empty:
                    return
                self._pending.discard(task.queue_key)
                self._counts["skipped"] += 1

    def join(self, timeout: float = 5.0) -> None:
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    # ------------------------------------------------------------ 提交
    def submit(self, path: str | Path, kind: str = "file",
               extra: dict[str, Any] | None = None, *, generation: int = 0) -> bool:
        with self._lock:
            if self._stop.is_set():
                return False
            self._seq += 1
            payload = dict(extra or {})
            priority = PRIORITY[kind]
            requested = payload.get("scan_priority")
            if requested is not None:
                try:
                    priority = max(0, min(9, int(requested)))
                except (TypeError, ValueError):
                    pass
            task = ScanTask(priority, self._seq, str(path), kind, generation, payload)
            key = task.queue_key
            if key in self._pending:
                self._counts["deduped"] += 1
                return False
            try:
                self._queue.put_nowait(task)
            except queue.Full:
                self._counts["queue_full"] += 1
                return False
            self._pending.add(key)
            return True

    @property
    def queue_depth(self) -> int:
        return self._queue.qsize()

    # ------------------------------------------------------------ 工作线程
    def engine(self) -> Any:
        """供 AMSI broker 等同步扫描入口复用同一引擎实例（线程安全预热）。"""
        return self._ensure_engine()

    def _ensure_engine(self) -> Any:
        if self._engine is not None:
            return self._engine
        with self._engine_lock:
            if self._engine is not None:
                return self._engine
            if self._engine_error:
                raise RuntimeError(self._engine_error)
            try:
                self._engine = self._engine_factory()
                self._engine_ready = True
            except Exception as exc:
                self._engine_error = f"{type(exc).__name__}: {exc}"
                if self._on_error is not None:
                    self._on_error("engine", self._engine_error)
                raise
        return self._engine

    def warm_up(self) -> None:
        """在后台线程里预加载引擎；失败不阻塞监控。"""
        try:
            self._ensure_engine()
        except Exception:
            pass

    def _run(self) -> None:
        while True:
            if self._stop.is_set():
                return
            try:
                task = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            with self._lock:
                self._pending.discard(task.queue_key)
            self._process(task)

    def _process(self, task: ScanTask) -> None:
        path = Path(task.path)
        size = 0
        started = time.perf_counter()
        try:
            if self._stop.is_set() or (self._should_scan is not None and not self._should_scan(task)):
                with self._lock:
                    self._counts["skipped"] += 1
                return
            if "watch_root" in task.extra or task.kind in ("startup", "autostart", "service", "task"):
                task, result = self._scan_snapshot(task)
            else:
                info = path.stat()
                size = info.st_size
                if not stat.S_ISREG(info.st_mode) or not 0 < size <= self.max_file_bytes:
                    result = None
                else:
                    heuristic_source = task.extra.get("heuristic_source")
                    engine = self._ensure_engine()
                    if heuristic_source:
                        try:
                            result = engine.scan_file(task.path, source=heuristic_source)
                        except TypeError:
                            result = engine.scan_file(task.path)
                    else:
                        result = engine.scan_file(task.path)
                    after = path.stat()
                    if (info.st_dev, info.st_ino, size, info.st_mtime_ns) != (
                            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
                        raise OSError("扫描期间文件已变化")
        except FileNotFoundError:
            with self._lock:
                self._counts["missing"] += 1
            if self._on_missing is not None:
                self._on_missing(task)
            return
        except Exception as exc:
            result = ScanResult(task.path, "", size, Verdict.ERROR, 0.0,
                                error=f"{type(exc).__name__}: {exc}")
        elapsed = (time.perf_counter() - started) * 1000.0
        with self._lock:
            if result is None or self._stop.is_set():
                self._counts["skipped"] += 1
                return
            self._counts["errors" if result.verdict is Verdict.ERROR else "scanned"] += 1
            self._counts["cache_hits"] += int(result.cached)
            self._scan_ms.append(elapsed)
            self._max_latency = max(self._max_latency, elapsed)
        self._latency(task)
        self._deliver(task, result)

    def _scan_snapshot(self, task: ScanTask) -> tuple[ScanTask, ScanResult | None]:
        path = safe_file_path(task.path)
        root = Path(task.extra["watch_root"]) if "watch_root" in task.extra else path.parent
        data = b""
        with pinned_parent(path, root, task.extra.get("root_identity")) as parent:
            expected_parent = task.extra.get("overflow_parent")
            if expected_parent is not None and parent.identity != expected_parent:
                raise OSError("补扫文件的父目录已更换")
            with checked_file(parent, path.name) as (handle, info):
                if not 0 < info.size <= self.max_file_bytes:
                    return task, None
                engine_hint = self._engine if self._engine_ready else None
                threshold = int(getattr(engine_hint, "fast_scan_threshold", 0) or 0)
                fast_large = bool(
                    threshold > 0 and info.size > threshold
                    and callable(getattr(engine_hint, "fast_scan_file", None)))
                task = replace(task, file_identity=info.identity, parent_identity=parent.identity)
                if fast_large:
                    if self._stop.is_set() or (
                            self._should_scan is not None and not self._should_scan(task)):
                        return task, None
                    engine = self._ensure_engine()
                    fast_scan = getattr(engine, "fast_scan_file", None)
                    if callable(fast_scan):
                        # 句柄保持打开且仅共享读：Rust 直接扫描已验证句柄，
                        # 扫描期间其他进程无法写入/替换该文件，消除按路径重开的竞态。
                        # 外层 parent（目录句柄，无 FILE_SHARE_DELETE）与 checked_file
                        # 句柄在 fast_scan 期间一直持有，已阻止父目录/文件被重命名或
                        # 替换，无需在扫描后再按路径重新固定父目录校验一次。
                        try:
                            result = fast_scan(task.path, handle=handle, size=info.size)
                        except TypeError:
                            result = fast_scan(task.path)
                        return task, result
                if self._stop.is_set() or (
                        self._should_scan is not None and not self._should_scan(task)):
                    return task, None
                data = read_verified_handle(handle, info.size)
                if len(data) != info.size:
                    raise OSError("读取期间文件大小已变化")
        engine = self._ensure_engine()
        heuristic_source = task.extra.get("heuristic_source")
        if heuristic_source:
            try:
                return task, engine.scan_bytes(
                    data, label=task.path, detached=True, source=heuristic_source)
            except TypeError:
                pass
        return task, engine.scan_bytes(data, label=task.path, detached=True)

    def _latency(self, task: ScanTask) -> None:
        latency = (time.perf_counter() - task.enqueued_at) * 1000.0
        with self._lock:
            self._latency_ms.append(latency)

    def _deliver(self, task: ScanTask, result: ScanResult) -> None:
        try:
            self._on_result(task, result)
        except Exception as exc:
            if self._on_error is not None:
                try:
                    self._on_error("result", f"{type(exc).__name__}: {exc}")
                except Exception:
                    pass

    # ------------------------------------------------------------ 状态
    def engine_status(self) -> dict[str, Any] | None:
        """当前扫描引擎的附加状态（实时文件扫描包装层用它汇报 HVM/快速通道统计）。"""
        engine = self._engine if self._engine_ready else None
        if engine is None:
            return None
        fn = getattr(engine, "status", None)
        if not callable(fn):
            return None
        try:
            value = fn()
        except Exception as exc:  # noqa: BLE001
            return {"error": f"{type(exc).__name__}: {exc}"}
        return value if isinstance(value, dict) else None

    def status(self) -> dict[str, Any]:
        with self._lock:
            counts = dict(self._counts)
            scan_ms = list(self._scan_ms)
            latency_ms = list(self._latency_ms)
            max_latency = self._max_latency
        avg_scan = round(sum(scan_ms) / len(scan_ms), 1) if scan_ms else 0.0
        avg_latency = round(sum(latency_ms) / len(latency_ms), 1) if latency_ms else 0.0
        return {
            "running": self.running,
            "queue": self.queue_depth,
            "engine_ready": self._engine_ready,
            "engine_error": self._engine_error,
            "avg_scan_ms": avg_scan,
            "avg_latency_ms": avg_latency,
            "max_scan_ms": round(max_latency, 1),
            "counts": counts,
        }

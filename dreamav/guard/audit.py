"""主动防御事件审计：内存环形缓冲 + 异步批量 JSONL。

为什么改成异步批量：
- 事件来自文件/进程/注册表多个线程；逐条 ``write+flush`` 会把磁盘/系统调用延迟
  带进事件处理线程，事件风暴时尤其明显；
- 审计只需要「最终落盘、崩溃最多丢最后 0.5 秒」，不需要每条同步刷盘；
- 队列有界（默认 4096 条），满了丢日志但**不阻塞监控**，环形缓冲仍保留全部事件供
  界面实时查看。

持久化过滤（默认 ``important``）：
- 只把「检测/处置/弹窗/自启动/注册表/服务/任务/受保护文件」写入磁盘；
- 干净的“新进程已观察”只进内存环，不写盘（避免浏览器/安装器每次启动刷一行）。
- ``all`` 写全部；``off`` 不写盘。可用 CLI ``--log-events`` / 设置 ``audit_mode`` 改。
"""

from __future__ import annotations

import json
import os
import queue
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

MAX_EVENTS = 500
DEFAULT_MAX_BYTES = 20 * 1024 * 1024
DEFAULT_QUEUE = 4096
PERSIST_MODES = ("important", "all", "off")

# 这些动作本身代表“发生了安全相关处置/决策”，必须落盘
_IMPORTANT_ACTIONS = {
    "quarantined", "partial", "suspended", "terminated", "removed", "restored",
    "blocked", "failed", "allowed", "ask", "started", "stopped", "error",
    "overflow", "monitoring", "prompt", "auto", "decided", "timeout", "remembered", "cancelled",
}
_PROCESS_NOISE = {"observed"}


class AuditLog:
    def __init__(self, path: Path | str | None, max_events: int = MAX_EVENTS,
                 max_bytes: int = DEFAULT_MAX_BYTES, persist_mode: str = "important",
                 queue_size: int = DEFAULT_QUEUE) -> None:
        self.path = Path(path) if path else None
        self.max_bytes = int(max_bytes)
        self._events: deque[dict[str, Any]] = deque(maxlen=max(10, int(max_events)))
        self._lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._handle: Any = None
        self._size = 0
        self._closed = False
        self._written = 0
        self._write_errors = 0
        self._dropped = 0
        self._filtered = 0
        self._pending = 0
        self._persist_mode = persist_mode if persist_mode in PERSIST_MODES else "important"
        self._queue: "queue.Queue[dict[str, Any]]" = queue.Queue(maxsize=max(64, int(queue_size)))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_flush = 0.0

    # ------------------------------------------------------------ 过滤/写入
    def _should_persist(self, event: dict[str, Any], persist: bool) -> bool:
        if not persist or self.path is None or self._persist_mode == "off":
            return False
        if self._persist_mode == "all":
            return True
        # 系统生命周期事件（本体启动/退出原因、进程创建、驱动加载、防火墙变更）
        # 是审计证据，不随 audit_mode=important 的噪声过滤被丢弃。
        if event.get("persist") is True or event.get("source") == "lifecycle":
            return True
        kind = str(event.get("kind") or "")
        action = str(event.get("action") or "")
        verdict = str(event.get("verdict") or "info")
        if action in _IMPORTANT_ACTIONS:
            return True
        if verdict in ("malicious", "suspicious", "error", "high", "critical"):
            return True
        # 干净进程的“observed”是噪声；文件/注册表/自启动/服务/任务的观察要留
        if kind == "process" and action in _PROCESS_NOISE and verdict in ("clean", "info", "unknown"):
            return False
        # ETW-TI/correlation 的跨进程访问即使处置动作仍为 observed 也必须留盘；
        # 注入链告警不能因为 verdict 未升级或 action 命名而被 important 模式过滤。
        if kind in ("threat", "memory", "autostart", "service", "task", "registry",
                    "browser", "self", "file", "install", "driver", "firewall"):
            return True
        return False

    def emit(self, event: dict[str, Any], mode: str = "", persist: bool = True) -> dict[str, Any]:
        event = dict(event)
        event.setdefault("ts", time.time())
        event.setdefault("time", time.strftime("%Y-%m-%d %H:%M:%S"))
        if mode:
            event.setdefault("mode", mode)
        with self._lock:
            self._events.append(event)
            if not self._should_persist(event, persist):
                self._filtered += 1
                return event
            if self._closed:
                self._dropped += 1
                return event
            try:
                self._queue.put_nowait(event)
                self._pending += 1
            except queue.Full:
                self._dropped += 1
                return event
            if self._thread is None or not self._thread.is_alive():
                # 在锁内 start，避免两个事件线程同时看到 None 各起一个写线程
                self._thread = threading.Thread(target=self._run, name="guard-audit", daemon=True)
                self._thread.start()
        return event

    def _run(self) -> None:
        while True:
            try:
                first = self._queue.get(timeout=0.5)
            except queue.Empty:
                with self._lock:
                    if time.monotonic() - self._last_flush >= 0.5:
                        self._flush_locked()
                if self._stop.is_set():
                    break
                continue
            batch = [first]
            while len(batch) < 256:
                try:
                    batch.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            self._write_batch(batch)
            with self._lock:
                self._pending = max(0, self._pending - len(batch))
            if self._stop.is_set() and self._queue.empty():
                break
        # close() 前把剩余事件写完
        while True:
            try:
                rest = [self._queue.get_nowait()]
            except queue.Empty:
                break
            while len(rest) < 256:
                try:
                    rest.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            self._write_batch(rest)
            with self._lock:
                self._pending = max(0, self._pending - len(rest))
        with self._lock:
            self._flush_locked()
            if self._handle is not None:
                try:
                    self._handle.close()
                except OSError:
                    self._write_errors += 1
                self._handle = None
            self._thread = None

    def _write_batch(self, batch: list[dict[str, Any]]) -> None:
        if not batch or self.path is None:
            return
        lines: list[str] = []
        for event in batch:
            try:
                lines.append(json.dumps(event, ensure_ascii=False, default=str))
            except (TypeError, ValueError):
                lines.append(json.dumps({k: str(v) for k, v in event.items()}, ensure_ascii=False))
        with self._lock:
            try:
                if self._handle is None:
                    self.path.parent.mkdir(parents=True, exist_ok=True)
                    self._handle = self.path.open("a", encoding="utf-8")
                    try:
                        self._size = self.path.stat().st_size
                    except OSError:
                        self._size = 0
                payload = "\n".join(lines) + "\n"
                self._handle.write(payload)
                self._size += len(payload.encode("utf-8", "replace"))
                now = time.monotonic()
                # 每 0.5s 或 128 条 flush 一次；不是每条都刷盘
                if len(lines) >= 128 or now - self._last_flush >= 0.5:
                    self._handle.flush()
                    self._last_flush = now
                self._written += len(lines)
                if self._size >= self.max_bytes:
                    self._rotate_locked()
            except (OSError, UnicodeError):
                self._write_errors += 1
                self._dropped += len(lines)
                if self._handle is not None:
                    try:
                        self._handle.close()
                    except OSError:
                        self._write_errors += 1
                    self._handle = None

    def _flush_locked(self) -> None:
        if self._handle is None:
            return
        try:
            self._handle.flush()
            self._last_flush = time.monotonic()
        except OSError:
            self._write_errors += 1

    def _rotate_locked(self) -> None:
        self._flush_locked()
        if self._handle is not None:
            try:
                self._handle.close()
            except OSError:
                pass
            self._handle = None
        if self.path is None:
            return
        try:
            backup = self.path.with_suffix(self.path.suffix + ".1")
            if self.path.exists():
                os.replace(self.path, backup)
            # 轮转后保留一个空文件，界面/用户仍能看到当前日志路径
            try:
                self.path.touch()
            except OSError:
                pass
            self._size = 0
        except OSError:
            self._write_errors += 1

    def reopen(self) -> None:
        with self._lifecycle_lock, self._lock:
            if not self._closed:
                return
            thread = self._thread
            if thread is not None and thread.is_alive():
                raise RuntimeError("审计日志写线程仍在退出，不能并发 reopen")
            self._closed = False
            self._stop.clear()
            self._thread = None

    def close(self) -> bool:
        with self._lifecycle_lock:
            return self._close_writer()

    def _close_writer(self) -> bool:
        with self._lock:
            self._closed = True
            self._stop.set()
            thread = self._thread
        if thread is not None and thread.ident is not None:
            thread.join(timeout=3.0)
            if thread.is_alive():
                return False
        with self._lock:
            self._flush_locked()
            if self._handle is not None:
                try:
                    self._handle.close()
                except OSError:
                    self._write_errors += 1
                self._handle = None
            self._thread = None
        return True

    # ------------------------------------------------------------ 读取
    def events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._events)
        return items[-max(1, int(limit)):]

    def clear(self) -> dict[str, Any]:
        with self._lock:
            self._events.clear()
        return {"ok": True}

    def clear_persisted(self) -> int:
        """清空当前审计文件与 .1 轮转备份，不中断写入线程。

        先关闭写句柄再截断，避免 Windows 下已打开句柄与文件大小状态不一致导致
        下一次轮转把空文件搬成 .1 或旧内容残留；写入线程随后按需自动重新打开文件。
        返回释放的字节数。
        """
        if self.path is None:
            return 0
        with self._lifecycle_lock, self._lock:
            freed = 0
            if self._handle is not None:
                try:
                    self._handle.flush()
                except OSError:
                    pass
                try:
                    self._handle.close()
                except OSError:
                    pass
                self._handle = None
            for candidate in (self.path, self.path.with_suffix(self.path.suffix + ".1")):
                try:
                    if candidate.is_file():
                        freed += int(candidate.stat().st_size)
                        with candidate.open("r+b") as handle:
                            handle.truncate(0)
                except OSError:
                    self._write_errors += 1
            self._size = 0
            self._written = 0
            self._last_flush = 0.0
            return freed

    @property
    def total(self) -> int:
        return self._written

    def status(self) -> dict[str, Any]:
        with self._lock:
            size = self._size
            written = self._written
            errors = self._write_errors
            dropped = self._dropped
            filtered = self._filtered
            pending = self._pending
            mode = self._persist_mode
        return {
            "log_path": str(self.path) if self.path else "",
            "log_size": size,
            "log_lines": written,
            "log_errors": errors,
            "log_dropped": dropped,
            "log_filtered": filtered,
            "log_pending": pending,
            "log_mode": mode,
        }

"""Rust 原生实时文件监控 sidecar 客户端。

职责划分：
- ``dreamav-realtime``（Rust）用原生 overlapped ``ReadDirectoryChangesW``
  统一监听最多 60 个根目录，并在 Rust 内完成忽略前缀/扩展名过滤、
  勒索批量改写聚合、文件写入去抖与稳定检查；
- 只有敏感路径（诱饵/受保护目标/启动项/用户规则）、稳定候选文件、
  勒索突发与通知溢出才通过 JSON 行协议送到 Python；
- sidecar 缺失、启动失败或意外退出时由 ``FileWatcherManager`` 自动回退
  到原有 Python RDCW / 轮询实现，不阻断主动防御启动。
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .winapi import FileChange

__all__ = ["RustFileRootWatcher", "RustRealtimeSidecar"]


class RustRealtimeError(RuntimeError):
    pass


class RustRealtimeSidecar:
    """管理一个 ``dreamav-realtime`` 子进程及其 JSON 行协议。"""

    def __init__(
        self,
        executable: Path | str,
        on_change: Callable[[FileChange], None],
        *,
        on_root_error: Callable[[str, int, str], None] | None = None,
        on_exit: Callable[[str], None] | None = None,
    ) -> None:
        self.executable = Path(executable)
        self._on_change = on_change
        self._on_root_error = on_root_error
        self._on_exit = on_exit
        self._proc: subprocess.Popen[str] | None = None
        self._reader: threading.Thread | None = None
        self._stderr_reader: threading.Thread | None = None
        self._write_lock = threading.Lock()
        self._response_lock = threading.Lock()
        self._responses: dict[int, tuple[threading.Event, dict[str, Any]]] = {}
        self._next_id = 0
        self._stopping = False
        self._alive = False
        self._error = ""
        self.backend = "rust-rdcw"
        self.version = ""
        self._stderr_tail: deque[str] = deque(maxlen=20)
        self._last_status: dict[str, Any] = {}
        self.event_batching = False

    # ------------------------------------------------------------ 生命周期
    def alive(self) -> bool:
        proc = self._proc
        return bool(self._alive and proc is not None and proc.poll() is None)

    def error(self) -> str:
        return self._error

    def start(self) -> None:
        if self.alive():
            return
        if os.name != "nt":
            raise RustRealtimeError("Rust 实时监控仅支持 Windows")
        if not self.executable.is_file():
            raise RustRealtimeError(f"未找到 Rust 实时监控程序: {self.executable}")
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.Popen(
                [str(self.executable)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace", bufsize=1,
                creationflags=flags,
            )
        except OSError as exc:
            raise RustRealtimeError(f"启动 Rust 实时监控失败: {exc}") from exc
        self._proc = proc
        self._alive = True
        self._error = ""
        self._stopping = False
        self._stderr_tail.clear()
        self._reader = threading.Thread(
            target=self._reader_loop, args=(proc,),
            name="guard-rust-watch-reader", daemon=True)
        self._stderr_reader = threading.Thread(
            target=self._stderr_loop, args=(proc,),
            name="guard-rust-watch-stderr", daemon=True)
        self._reader.start()
        self._stderr_reader.start()

    def _stderr_loop(self, proc: subprocess.Popen[str] | None = None) -> None:
        proc = proc if proc is not None else self._proc
        if proc is None or proc.stderr is None:
            return
        try:
            for line in proc.stderr:
                if self._proc is not proc:
                    return
                text = str(line or "").strip()
                if text:
                    self._stderr_tail.append(text[:300])
        except Exception:  # noqa: BLE001
            pass

    def _reader_loop(self, proc: subprocess.Popen[str] | None = None) -> None:
        proc = proc if proc is not None else self._proc
        if proc is None or proc.stdout is None:
            return
        try:
            for raw in proc.stdout:
                if self._proc is not proc:
                    return
                line = str(raw or "").strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(message, dict):
                    self._dispatch(message)
        except Exception as exc:  # noqa: BLE001
            if self._proc is proc and not self._stopping:
                self._error = f"Rust 实时监控读取输出失败: {type(exc).__name__}: {exc}"
        finally:
            self._mark_dead(proc)

    def _dispatch(self, message: dict[str, Any]) -> None:
        kind = str(message.get("type") or "")
        if kind == "hello":
            self.backend = str(message.get("backend") or self.backend)
            self.version = str(message.get("version") or "")
            self.event_batching = bool(message.get("event_batching"))
            return
        if kind == "events":
            # 新版 Rust sidecar 把同一批目录通知合并成一行 {"type":"events","items":[...]}，
            # 逐项分发以保持回调顺序与单事件语义完全一致。
            items = message.get("items")
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        self._dispatch(item)
            return
        if kind in ("configured", "status", "stopped"):
            if kind == "status" and isinstance(message.get("status"), dict):
                self._last_status = dict(message["status"])
            request_id = message.get("id")
            if isinstance(request_id, int):
                with self._response_lock:
                    slot = self._responses.get(request_id)
                if slot is not None:
                    slot[1].update(message)
                    slot[0].set()
            return
        if kind in ("event", "burst", "overflow"):
            self._handle_watch_event(message)
            return
        if kind == "error":
            text = str(message.get("message") or "Rust 实时监控错误")
            request_id = message.get("id")
            if isinstance(request_id, int):
                with self._response_lock:
                    slot = self._responses.get(request_id)
                if slot is not None:
                    slot[1].update(message)
                    slot[0].set()
                return
            root = str(message.get("root") or "")
            if root and self._on_root_error is not None:
                try:
                    self._on_root_error(root, int(message.get("source") or 0), text)
                except Exception:  # noqa: BLE001
                    pass
            else:
                self._error = text

    def _handle_watch_event(self, message: dict[str, Any]) -> None:
        kind = str(message.get("type") or "")
        root = str(message.get("root") or "")
        source = int(message.get("source") or 0)
        path = str(message.get("path") or "")
        if not root:
            return
        if kind == "burst":
            change = FileChange(
                root, "burst", path or root, source,
                count=int(message.get("count") or 0),
                burst_counted=True,
            )
        elif kind == "overflow":
            change = FileChange(root, "overflow", root, source, burst_counted=True)
        else:
            action = str(message.get("action") or "modified")
            sensitive = bool(message.get("sensitive"))
            change = FileChange(
                root, action, path, source,
                burst_counted=not sensitive,
                stabilized=bool(message.get("stabilized")),
            )
        try:
            self._on_change(change)
        except Exception:  # noqa: BLE001 - 回调失败不能终止读取线程
            pass

    def _fail_pending(self, message: str) -> None:
        with self._response_lock:
            slots = list(self._responses.values())
            self._responses.clear()
        for event, data in slots:
            data.setdefault("error", message)
            event.set()

    def _mark_dead(self, proc: subprocess.Popen[str] | None = None) -> None:
        current = proc if proc is not None else self._proc
        # 旧 reader 线程退出时不能误伤已经重启的新进程（_proc 已指向新对象）。
        if current is None or self._proc is not current:
            return
        was_alive = self._alive
        self._alive = False
        code = current.poll()
        if not self._stopping:
            tail = " / ".join(self._stderr_tail)[-300:]
            reason = self._error or (
                f"Rust 实时监控进程已退出（code={code}）" + (f"：{tail}" if tail else ""))
            self._error = reason
            if was_alive and self._on_exit is not None:
                try:
                    self._on_exit(reason)
                except Exception:  # noqa: BLE001
                    pass
        self._fail_pending(self._error or "Rust 实时监控进程已退出")

    # ------------------------------------------------------------ 协议命令
    def _write(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        with self._write_lock:
            proc = self._proc
            if not self._alive or proc is None or proc.poll() is not None or proc.stdin is None:
                raise RustRealtimeError(self._error or "Rust 实时监控进程未运行")
            try:
                proc.stdin.write(line + "\n")
                proc.stdin.flush()
            except (OSError, ValueError) as exc:
                raise RustRealtimeError(f"写入 Rust 实时监控失败: {exc}") from exc

    def _request(self, payload: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        with self._response_lock:
            self._next_id += 1
            request_id = self._next_id
            event = threading.Event()
            slot = (event, {})
            self._responses[request_id] = slot
        payload = {**payload, "id": request_id}
        try:
            self._write(payload)
        except Exception:
            with self._response_lock:
                self._responses.pop(request_id, None)
            raise
        if not event.wait(max(0.05, float(timeout))):
            with self._response_lock:
                self._responses.pop(request_id, None)
            raise RustRealtimeError(f"Rust 实时监控响应超时（{payload.get('cmd')}）")
        return dict(slot[1])

    def configure(
        self,
        roots: list[dict[str, Any]],
        policy: dict[str, Any],
        *,
        timeout: float = 6.0,
    ) -> dict[str, Any]:
        if not self.alive():
            self.start()
        response = self._request(
            {"cmd": "configure", "roots": roots, "policy": policy}, timeout=timeout)
        if response.get("error"):
            raise RustRealtimeError(str(response["error"]))
        if response.get("type") != "configured" or not response.get("ok"):
            raise RustRealtimeError("Rust 实时监控配置未确认")
        return response

    def status(self, *, timeout: float = 0.6) -> dict[str, Any]:
        if not self.alive():
            return {
                "alive": False, "backend": self.backend, "version": self.version,
                "event_batching": self.event_batching,
                "error": self._error, "last": dict(self._last_status),
            }
        try:
            response = self._request({"cmd": "status"}, timeout=timeout)
            data = response.get("status")
            if isinstance(data, dict):
                self._last_status = dict(data)
                return {"alive": True, "backend": self.backend,
                        "version": self.version, "event_batching": self.event_batching,
                        "error": self._error, **data}
        except Exception as exc:  # noqa: BLE001
            return {"alive": self.alive(), "backend": self.backend,
                    "version": self.version, "event_batching": self.event_batching,
                    "error": str(exc), "last": dict(self._last_status)}
        return {"alive": True, "backend": self.backend, "version": self.version,
                "event_batching": self.event_batching,
                "error": self._error, "last": dict(self._last_status)}

    def stop(self, timeout: float = 1.5) -> None:
        proc = self._proc
        self._stopping = True
        if proc is None:
            self._alive = False
            return
        if proc.poll() is None:
            try:
                self._request({"cmd": "stop"}, timeout=min(0.8, timeout))
            except Exception:  # noqa: BLE001
                pass
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except Exception:  # noqa: BLE001
                pass
            try:
                proc.wait(timeout=max(0.2, timeout))
            except subprocess.TimeoutExpired:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.0)
                except Exception:  # noqa: BLE001
                    try:
                        proc.kill()
                    except Exception:  # noqa: BLE001
                        pass
        self._alive = False
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except Exception:  # noqa: BLE001
                pass
        self._proc = None
        # 回收读取线程，避免频繁重启 sidecar 时累积旧线程；若 stop 是从
        # 回调线程（reader 自身）触发，则跳过 join 防止自锁。
        current = threading.current_thread()
        for thread in (self._reader, self._stderr_reader):
            if thread is not None and thread is not current and thread.is_alive():
                thread.join(timeout=0.5)
        self._reader = None
        self._stderr_reader = None
        self._fail_pending("Rust 实时监控已停止")


class RustFileRootWatcher:
    """一个由 Rust sidecar 覆盖的监听根，暴露与 DirChangeWatcher 相同的最小接口。"""

    def __init__(self, root: str, recursive: bool, source: int, sidecar: RustRealtimeSidecar) -> None:
        self.root = str(root)
        self.recursive = bool(recursive)
        self.source = int(source)
        self._sidecar = sidecar
        self._detached = False
        self.error = ""
        self.ready = threading.Event()
        self.ready.set()

    def alive(self) -> bool:
        if self._detached:
            return False
        if self.error:
            return False
        return self._sidecar.alive()

    def stop(self) -> None:
        self._detached = True
        self.ready.clear()

    def join(self, timeout: float = 0.0) -> None:
        return None

    def fail(self, message: str) -> None:
        self.error = str(message or "Rust 实时监控根不可用")
        self.ready.clear()
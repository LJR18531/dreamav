"""常驻 Enzyme/VM 拆解 worker。

背景：``ScanEngine._emu_isolated`` 原来每遇到一个加壳/安装包样本就 spawn 一个
Python 子进程。Windows 上 spawn + import torch/lightgbm/unicorn 的启动成本通常
0.5–2s；连续扫描多个壳样本时，这部分比拆包本身还贵。

这里复用同一个子进程，通过 Pipe 连续处理请求。原生崩溃（unicorn access
violation）只会结束常驻进程，父进程检测到后关闭并在下一次请求时重启；调用方
失败后仍可回退到原来的一次性 spawn 路径，不改变安全边界。
"""

from __future__ import annotations

import atexit
import multiprocessing as mp
import threading
import time
from collections.abc import Callable
from typing import Any

from .emu_worker import run_worker_loop

_WARM_LOCK = threading.RLock()
_WARM: WarmEmuWorker | None = None


class WarmEmuWorker:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._proc: Any = None
        self._conn: Any = None
        self._closed = False
        self.starts = 0
        self.requests = 0
        self.last_error = ""

    @property
    def pid(self) -> int | None:
        proc = self._proc
        try:
            return int(proc.pid) if proc is not None and proc.is_alive() else None
        except Exception:  # noqa: BLE001
            return None

    def _start(self) -> None:
        ctx = mp.get_context("spawn")
        parent, child = ctx.Pipe(duplex=True)
        proc = ctx.Process(target=run_worker_loop, args=(child,), daemon=True,
                           name="dreamav-emu-warm")
        proc.start()
        try:
            child.close()
        except Exception:  # noqa: BLE001
            pass
        self._proc = proc
        self._conn = parent
        self.starts += 1

    def _reset(self) -> None:
        proc, conn = self._proc, self._conn
        self._proc = None
        self._conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass
        if proc is not None:
            try:
                if proc.is_alive():
                    proc.terminate()
                proc.join(2.0)
            except Exception:  # noqa: BLE001
                pass

    def warm(self, timeout: float = 20.0) -> bool:
        """预启动常驻 worker 并等待其完成重模块导入。"""
        with self._lock:
            if self._closed:
                return False
            try:
                if self._proc is None or not self._proc.is_alive():
                    self._reset()
                    self._start()
                self._conn.send({"warmup": True})
                deadline = time.monotonic() + max(1.0, float(timeout))
                while time.monotonic() < deadline:
                    try:
                        if self._conn.poll(min(0.2, max(0.01, deadline - time.monotonic()))):
                            payload = self._conn.recv()
                            if isinstance(payload, dict) and payload.get("ready"):
                                return True
                            self.last_error = "worker warmup 失败: " + str(payload)
                            self._reset()
                            return False
                    except (EOFError, BrokenPipeError, OSError) as exc:
                        self.last_error = f"{type(exc).__name__}: {exc}"
                        self._reset()
                        return False
                    if not self._proc.is_alive():
                        self.last_error = f"worker 在 warmup 时提前退出（exit {self._proc.exitcode}）"
                        self._reset()
                        return False
                self.last_error = f"worker warmup 超时（{timeout:g}s）"
                self._reset()
                return False
            except Exception as exc:  # noqa: BLE001 - 预热失败不影响按需启动
                self.last_error = f"{type(exc).__name__}: {exc}"
                self._reset()
                return False

    def request(
        self, path: str, options: dict[str, Any], timeout: float,
        *, cancel_check: Callable[[], bool] | None = None,
    ) -> dict[str, Any] | None:
        """串行发一个拆解请求；失败/超时返回 None，由调用方回退一次性路径。

        ``cancel_check`` 为真时立刻终止常驻 worker（正在跑的安装包拆解/模拟
        无法协作中断，只能结束子进程），并返回 None；调用方据此区分取消/失败。
        """
        with self._lock:
            if self._closed:
                return None
            try:
                if self._proc is None or not self._proc.is_alive():
                    self._reset()
                    self._start()
                self.requests += 1
                self._conn.send({"path": str(path), "options": dict(options)})
                deadline = time.monotonic() + max(1.0, float(timeout))
                while time.monotonic() < deadline:
                    if cancel_check is not None and cancel_check():
                        self.last_error = "worker 请求已取消"
                        self._reset()
                        return None
                    try:
                        if self._conn.poll(min(0.2, max(0.01, deadline - time.monotonic()))):
                            payload = self._conn.recv()
                            if isinstance(payload, dict):
                                return payload
                            self.last_error = "worker 返回了非字典 payload"
                            self._reset()
                            return None
                    except (EOFError, BrokenPipeError, OSError) as exc:
                        self.last_error = f"{type(exc).__name__}: {exc}"
                        self._reset()
                        return None
                    if not self._proc.is_alive():
                        self.last_error = f"worker 提前退出（exit {self._proc.exitcode}）"
                        self._reset()
                        return None
                self.last_error = f"worker 超时（{timeout:g}s）"
                self._reset()
                return None
            except Exception as exc:  # noqa: BLE001 - 常驻失败必须能回退
                self.last_error = f"{type(exc).__name__}: {exc}"
                self._reset()
                return None

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.send(None)
                except Exception:  # noqa: BLE001
                    pass
            self._reset()
            self._closed = True

    def status(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "alive": self.pid is not None,
            "starts": self.starts,
            "requests": self.requests,
            "last_error": self.last_error,
        }


def get_warm_worker() -> WarmEmuWorker:
    global _WARM
    with _WARM_LOCK:
        if _WARM is None:
            _WARM = WarmEmuWorker()
        return _WARM


def close_warm_worker() -> None:
    global _WARM
    with _WARM_LOCK:
        worker, _WARM = _WARM, None
    if worker is not None:
        worker.close()


atexit.register(close_warm_worker)

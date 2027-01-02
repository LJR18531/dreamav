"""三路监控的运行时封装：文件（RDCW + 轮询降级）、注册表、进程。

性能取舍：
- 文件：默认 ``ReadDirectoryChangesW`` 阻塞等待，空闲 CPU≈0；打开失败/运行中失效
  才降级为 1.5s 轮询（只对降级的根目录）。
- 注册表：一个线程用 ``WaitForMultipleObjects`` 等最多 60 个键，无轮询。
- 进程：``psutil`` 只取 pid 列表（一次 NtQuerySystemInformation），新 pid 才解析
  exe/name；间隔默认 1.0s，比全量取 name/exe 快一个数量级。
"""

from __future__ import annotations

import json
import ntpath
import os
import stat
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

try:
    import psutil  # type: ignore[import-untyped]
except Exception:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

from . import winapi
from .rust_watcher import RustFileRootWatcher, RustRealtimeSidecar
from .winapi import FileChange, RegistryWatchSpec

MAX_POLL_FILES = 20000


class PollingDirWatcher:
    """RDCW 不可用时的降级方案：快照差量（只在降级根目录跑）。"""

    def __init__(self, root: str, on_change: Callable[[FileChange], None],
                 stop_event: threading.Event, *, recursive: bool, interval: float = 1.5,
                 expected_identity: tuple[int, int, int], source: int) -> None:
        self.root = root
        self.source = source
        self._expected_identity = expected_identity
        self._on_change = on_change
        self._stop = stop_event
        self._recursive = recursive
        self.interval = max(0.5, float(interval))
        self._thread: threading.Thread | None = None
        self.error = ""
        self.ready = threading.Event()
        self._closing = threading.Event()

    def start(self) -> PollingDirWatcher:
        self._thread = threading.Thread(target=self._run, name=f"guard-poll-{self.root[-20:]}",
                                        daemon=True)
        self._thread.start()
        return self

    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def stop(self) -> None:
        self._closing.set()

    def join(self, timeout: float) -> None:
        if self._thread is not None and self._thread.ident is not None:
            self._thread.join(timeout=timeout)

    def _snapshot(self) -> dict[str, tuple[int, int, int]] | None:
        if winapi.directory_identity(self.root) != self._expected_identity:
            raise OSError("轮询前监听根已被替换")
        directories = [self.root]
        files = {}
        seen = 0
        while directories:
            path = directories.pop()
            info = os.lstat(path)
            if not stat.S_ISDIR(info.st_mode) or info.st_file_attributes & 0x400:
                raise OSError(f"轮询目录不是普通目录：{path}")
            with os.scandir(path) as entries:
                for entry in entries:
                    if self._stop.is_set() or self._closing.is_set():
                        return None
                    seen += 1
                    if seen > MAX_POLL_FILES:
                        raise OSError(f"轮询快照超过 {MAX_POLL_FILES} 个目录项")
                    info = entry.stat(follow_symlinks=False)
                    if info.st_file_attributes & 0x400:
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        if self._recursive:
                            directories.append(entry.path)
                    elif stat.S_ISREG(info.st_mode):
                        files[entry.path] = (info.st_ino, info.st_size, info.st_mtime_ns)
        if winapi.directory_identity(self.root) != self._expected_identity:
            raise OSError("轮询时监听根已被替换")
        return files

    def _run(self) -> None:
        previous = None
        while not self._stop.is_set() and not self._closing.is_set():
            try:
                current = self._snapshot()
            except OSError as exc:
                self.error = str(exc)
                self.ready.clear()
            else:
                if current is None:
                    break
                self.error = ""
                self.ready.set()
                if previous is not None:
                    for path, signature in current.items():
                        if self._stop.is_set() or self._closing.is_set():
                            return
                        if previous.get(path) != signature:
                            action = "modified" if path in previous else "added"
                            self._on_change(FileChange(self.root, action, path, self.source))
                    for path in previous.keys() - current.keys():
                        if self._stop.is_set() or self._closing.is_set():
                            return
                        self._on_change(FileChange(self.root, "removed", path, self.source))
                previous = current
            if self._closing.wait(self.interval):
                break


class FileWatcherManager:
    def __init__(self, on_change: Callable[[FileChange], None], stop_event: threading.Event,
                 on_error: Callable[[str, str], None] | None = None, *,
                 rust_backend: bool = True,
                 rust_executable: Path | str | None = None) -> None:
        self._on_change = on_change
        self._stop = stop_event
        self._on_error = on_error
        self._specs: dict[str, bool] = {}
        self._watchers: dict[str, Any] = {}
        self._pollers: dict[str, PollingDirWatcher] = {}
        self._retiring: list[Any] = []
        self._identities: dict[str, tuple[int, int, int]] = {}
        self._sources: dict[str, int] = {}
        self._next_source = 1
        self.skipped: list[dict[str, str]] = []
        self.degraded: dict[str, str] = {}
        self.unavailable: dict[str, str] = {}
        self._rust_enabled = bool(rust_backend) and os.name == "nt"
        self._rust_executable = Path(rust_executable) if rust_executable else None
        self._rust_policy: dict[str, Any] = {}
        self._rust_sidecar: RustRealtimeSidecar | None = None
        self._rust_config_key: tuple[Any, ...] | None = None
        self._rust_fallback = ""

    def configure(self, roots: list[tuple[str, bool]], *,
                  policy: dict[str, Any] | None = None) -> None:
        if policy is not None:
            self._rust_policy = dict(policy)
        self._rust_fallback = ""
        specs: dict[str, bool] = {}
        skipped = []
        for raw, recursive in roots:
            path = os.path.abspath(os.path.normpath(str(raw)))
            _, tail = os.path.splitdrive(path)
            if not tail.strip("\\/"):
                skipped.append({"path": path, "reason": "拒绝监控盘符根目录（性能保护）"})
                continue
            key = winapi.norm_path(path)
            specs[key] = specs.get(key, False) or bool(recursive)
        for path, recursive in self._specs.items():
            if specs.get(path) == recursive:
                continue
            for watchers in (self._watchers, self._pollers):
                watcher = watchers.pop(path, None)
                if watcher is not None:
                    watcher.stop()
                    self._retiring.append(watcher)
            self.degraded.pop(path, None)
            self.unavailable.pop(path, None)
            self._identities.pop(path, None)
            self._sources.pop(path, None)
        self._specs = dict(sorted(specs.items(), key=lambda item: (len(item[0]), item[0])))
        self.skipped = skipped
        self._reap()

    def _reap(self) -> None:
        self._retiring = [watcher for watcher in self._retiring if watcher.alive()]

    def _check_root(self, path: str) -> tuple[int, int, int] | None:
        try:
            identity = winapi.directory_identity(path)
        except OSError as exc:
            self.unavailable[path] = str(exc)
            return None
        self.unavailable.pop(path, None)
        return identity

    def _source_for(self, path: str) -> int:
        source = self._sources.get(path)
        if source is None:
            source = self._next_source
            self._next_source += 1
            self._sources[path] = source
        return source

    def _stop_rust_backend(self) -> None:
        sidecar = self._rust_sidecar
        self._rust_sidecar = None
        self._rust_config_key = None
        for path, watcher in list(self._watchers.items()):
            if isinstance(watcher, RustFileRootWatcher):
                watcher.stop()
                self._watchers.pop(path, None)
        self._retiring = [w for w in self._retiring if not isinstance(w, RustFileRootWatcher)]
        if sidecar is not None:
            try:
                sidecar.stop(timeout=1.5)
            except Exception:  # noqa: BLE001
                pass

    def _on_rust_root_error(
        self, root: str, source: int, message: str, *,
        origin: RustRealtimeSidecar | None = None,
    ) -> None:
        if origin is not None and origin is not self._rust_sidecar:
            return
        key = winapi.norm_path(root)
        watcher = self._watchers.get(key)
        if isinstance(watcher, RustFileRootWatcher):
            # 只标记根失败；下一次 health_check 会摘除并走 _mark_degraded 上报一次，
            # 避免此处和 _mark_degraded 重复触发 on_error。
            watcher.fail(message)
            return
        if self._on_error is not None:
            try:
                self._on_error(key, message)
            except Exception:  # noqa: BLE001
                pass

    def _on_rust_exit(self, message: str, *,
                      source: RustRealtimeSidecar | None = None) -> None:
        # 旧 sidecar 的退出回调迟到时，不能把已经切换/重启的新 sidecar 标成失败。
        if source is not None and source is not self._rust_sidecar:
            return
        self._rust_fallback = message
        for key, watcher in list(self._watchers.items()):
            if isinstance(watcher, RustFileRootWatcher):
                watcher.fail(message)

    def _start_rust_backend(self) -> set[str]:
        handled: set[str] = set()
        if not self._rust_enabled or not self._specs or self._stop.is_set() or self._rust_fallback:
            return handled
        executable = self._rust_executable
        if executable is None:
            try:
                from .. import rust_core

                executable = rust_core.realtime_watcher_path()
            except Exception:  # noqa: BLE001
                executable = None
            if executable is not None:
                self._rust_executable = executable
        if executable is None:
            self._rust_fallback = "未找到 dreamav-realtime，回退 Python 文件监控"
            return handled
        candidates: list[tuple[str, bool, int, tuple[int, int, int]]] = []
        for path, recursive in self._specs.items():
            if path in self.degraded:
                continue
            existing = self._watchers.get(path)
            identity = self._identities.get(path)
            if isinstance(existing, RustFileRootWatcher) and identity is not None:
                candidates.append((path, recursive, existing.source, identity))
                continue
            identity = self._check_root(path)
            if identity is None:
                continue
            candidates.append((path, recursive, self._source_for(path), identity))
        if not candidates:
            return handled
        policy_text = json.dumps(self._rust_policy, sort_keys=True, ensure_ascii=False,
                                 separators=(",", ":"))
        config_key = (
            str(executable), policy_text,
            tuple((path, recursive, source, identity) for path, recursive, source, identity in candidates),
        )
        if self._rust_sidecar is not None and self._rust_sidecar.alive() and self._rust_config_key == config_key:
            for path, recursive, source, identity in candidates:
                watcher = self._watchers.get(path)
                if not isinstance(watcher, RustFileRootWatcher):
                    watcher = RustFileRootWatcher(path, recursive, source, self._rust_sidecar)
                    self._watchers[path] = watcher
                self._identities[path] = identity
                handled.add(path)
            return handled
        if self._rust_sidecar is not None or any(
                isinstance(watcher, RustFileRootWatcher) for watcher in self._watchers.values()):
            self._stop_rust_backend()
        sidecar_box: list[RustRealtimeSidecar] = []

        def _rust_exit(message: str) -> None:
            self._on_rust_exit(message, source=sidecar_box[0] if sidecar_box else None)

        def _rust_root_error(root: str, source: int, message: str) -> None:
            self._on_rust_root_error(
                root, source, message, origin=sidecar_box[0] if sidecar_box else None)

        sidecar = RustRealtimeSidecar(
            executable, self._on_change,
            on_root_error=_rust_root_error,
            on_exit=_rust_exit,
        )
        sidecar_box.append(sidecar)
        roots_payload = [
            {"path": path, "recursive": recursive, "source": source}
            for path, recursive, source, _ in candidates
        ]
        try:
            response = sidecar.configure(roots_payload, self._rust_policy, timeout=6.0)
        except Exception as exc:  # noqa: BLE001
            try:
                sidecar.stop(timeout=1.0)
            except Exception:  # noqa: BLE001
                pass
            self._rust_fallback = f"Rust 实时监控启动失败，回退 Python 文件监控：{exc}"
            return handled
        ready_paths = {
            winapi.norm_path(str(item.get("path") or ""))
            for item in (response.get("roots") or []) if isinstance(item, dict)
        }
        root_errors: dict[str, str] = {}
        for item in (response.get("errors") or []):
            if isinstance(item, dict):
                key = winapi.norm_path(str(item.get("path") or ""))
                if key:
                    root_errors[key] = str(item.get("message") or "Rust 实时监控打开根失败")
        for path, recursive, source, identity in candidates:
            if path in root_errors:
                self._mark_degraded(path, root_errors[path])
                continue
            if path not in ready_paths:
                self._mark_degraded(path, "Rust 实时监控未确认该根目录")
                continue
            self._watchers[path] = RustFileRootWatcher(path, recursive, source, sidecar)
            self._identities[path] = identity
            handled.add(path)
        if not handled:
            try:
                sidecar.stop(timeout=1.0)
            except Exception:  # noqa: BLE001
                pass
            self._rust_fallback = "Rust 实时监控未能打开任何监听根，回退 Python 文件监控"
            return handled
        self._rust_sidecar = sidecar
        self._rust_config_key = config_key
        return handled

    def start(self) -> None:
        self._reap()
        self._start_rust_backend()
        retiring = {watcher.root for watcher in self._retiring}
        for path, recursive in self._specs.items():
            if self._stop.is_set():
                return
            if path in self._watchers or path in self._pollers or path in retiring:
                continue
            identity = self._check_root(path)
            if identity is None:
                continue
            source = self._source_for(path)
            if path in self.degraded:
                self._pollers[path] = PollingDirWatcher(
                    path, self._on_change, self._stop, recursive=recursive,
                    expected_identity=identity, source=source).start()
            else:
                self._watchers[path] = winapi.DirChangeWatcher(
                    path, self._on_change, self._stop, recursive=recursive,
                    expected_identity=identity, source=source).start()
            self._identities[path] = identity

    def _mark_degraded(self, path: str, message: str) -> None:
        self.degraded[path] = message
        if self._on_error is not None:
            try:
                self._on_error(path, message)
            except Exception:
                pass

    def health_check(self) -> None:
        for watchers in (self._watchers, self._pollers):
            for path, watcher in tuple(watchers.items()):
                identity = self._check_root(path)
                if identity is None or identity != self._identities.get(path):
                    self.degraded.pop(path, None)
                elif watchers is self._watchers and (watcher.error or not watcher.alive()):
                    self._mark_degraded(path, watcher.error or "订阅线程已退出")
                elif watcher.alive():
                    continue
                watcher.stop()
                self._retiring.append(watchers.pop(path))
                self._identities.pop(path, None)
        self.start()

    def stop(self) -> bool:
        self._retiring.extend(self._watchers.values())
        self._retiring.extend(self._pollers.values())
        self._watchers.clear()
        self._pollers.clear()
        self._identities.clear()
        sidecar = self._rust_sidecar
        self._rust_sidecar = None
        self._rust_config_key = None
        for watcher in self._retiring:
            watcher.stop()
        if sidecar is not None:
            try:
                sidecar.stop(timeout=1.5)
            except Exception:  # noqa: BLE001
                pass
        deadline = time.monotonic() + 1.5
        for watcher in self._retiring:
            watcher.join(max(0.0, deadline - time.monotonic()))
        self._reap()
        return not self._retiring

    def source_identity(self, change: FileChange) -> tuple[int, int, int] | None:
        root = winapi.norm_path(change.root)
        watcher = self._watchers.get(root) or self._pollers.get(root)
        if watcher is None or change.source != watcher.source:
            return None
        path = winapi.norm_path(change.path)
        if change.action == "overflow":
            if path != root:
                return None
        elif not path.startswith(root + "\\") or (
                not self._specs[root] and os.path.dirname(path) != root):
            return None
        return self._identities[root]

    def accepts(self, change: FileChange) -> bool:
        identity = self.source_identity(change)
        if identity is None:
            return False
        root = winapi.norm_path(change.root)
        if self._check_root(root) != identity:
            self.unavailable.setdefault(root, "监听根已被替换，等待重订阅")
            return False
        return True

    def root_identity(self, root: str) -> tuple[int, int, int] | None:
        return self._identities.get(winapi.norm_path(root))

    def recursive(self, root: str) -> bool:
        return self._specs.get(winapi.norm_path(root), False)

    def status(self) -> dict[str, Any]:
        roots = []
        unavailable = dict(self.unavailable)
        retiring = {watcher.root for watcher in self._retiring if watcher.alive()}
        rust_active = False
        for path, recursive in self._specs.items():
            watcher = self._watchers.get(path) or self._pollers.get(path)
            backend = "python"
            if watcher is not None:
                mode = "rdcw" if path in self._watchers else "polling"
                alive, error = watcher.alive(), watcher.error
                ready = alive and watcher.ready.is_set() and not error
                if isinstance(watcher, RustFileRootWatcher):
                    backend = "rust"
                    rust_active = rust_active or alive
                if error or not alive:
                    unavailable[path] = error or "订阅线程已退出"
            else:
                mode = "unavailable" if path in unavailable else "retiring" if path in retiring else "pending"
                alive = ready = False
            roots.append({"path": path, "recursive": recursive, "mode": mode,
                          "backend": backend, "alive": alive, "ready": ready})
        sidecar = self._rust_sidecar
        rust_info: dict[str, Any] = {
            "enabled": self._rust_enabled,
            "backend": "rust-rdcw" if rust_active else "python",
            "error": self._rust_fallback,
        }
        if sidecar is not None:
            try:
                rust_info.update(sidecar.status(timeout=0.5))
            except Exception as exc:  # noqa: BLE001
                rust_info["error"] = str(exc) or self._rust_fallback
        return {"roots": roots, "skipped": list(self.skipped),
                "degraded": dict(self.degraded), "unavailable": unavailable,
                "backend": "rust-rdcw" if rust_active else "python",
                "rust": rust_info,
                "retiring": len(retiring)}


class ProcessWatcher:
    """进程启动监控：优先实时 ETW，失败/退出时回退 psutil 轮询。

    ``etw_mode``：
    - ``off``：只用 psutil（默认，保持旧行为）；
    - ``auto``：管理员且 sidecar 存在时才试 ETW（推荐）；
    - ``on``：显式尝试 ETW，失败仍回退，但会把错误上报。
    """

    def __init__(self, on_process: Callable[[str, int, str, str], None], stop_event: threading.Event,
                 interval: float = 1.0, include_system: bool = False,
                 exclude_paths: list[str] | None = None,
                 on_error: Callable[[str], None] | None = None, *,
                 on_behavior: Callable[[str, int, str, str, int, str], None] | None = None,
                 etw_mode: str = "off", etw_executable: Path | str | None = None,
                 sidecar_factory: Callable[..., Any] | None = None) -> None:
        self._on_process = on_process
        self._on_behavior = on_behavior
        self._stop = stop_event
        self.interval = max(0.3, float(interval))
        self.include_system = bool(include_system)
        self._windows = winapi.norm_path(os.environ.get("SystemRoot") or r"C:\Windows")
        self._exclude = [winapi.norm_path(item) for item in (exclude_paths or []) if item]
        self._on_error = on_error
        mode = str(etw_mode or "off").lower()
        self.etw_mode = mode if mode in ("auto", "on", "off") else "off"
        self._etw_executable = Path(etw_executable) if etw_executable else None
        self._sidecar_factory = sidecar_factory
        self._sidecar: Any | None = None
        self.backend = "poll"
        self.etw_events = 0
        self.etw_error = ""
        self._thread: threading.Thread | None = None
        self._known: set[int] = set()
        self._self_pid = os.getpid()
        self.scans = 0
        self.last_scan_ms = 0.0
        self.max_scan_ms = 0.0
        self.error = ""
        self.available = psutil is not None

    def snapshot_baseline(self) -> None:
        if psutil is None:
            return
        try:
            self._known = set(psutil.pids())
        except Exception as exc:  # noqa: BLE001
            self.error = f"{type(exc).__name__}: {exc}"
            self._known = set()

    def _note_etw_error(self, message: str) -> None:
        text = str(message or "").strip()
        if text and not self.etw_error:
            self.etw_error = text
        if text and self._on_error is not None:
            try:
                self._on_error(f"ETW 进程源不可用，回退 psutil 轮询：{text}")
            except Exception:  # noqa: BLE001
                pass

    def _try_start_etw(self) -> bool:
        if self.etw_mode == "off":
            return False
        if self._sidecar_factory is None:
            try:
                from .. import etw_sidecar
            except Exception as exc:  # noqa: BLE001
                self._note_etw_error(f"{type(exc).__name__}: {exc}")
                return False
            if not etw_sidecar.available():
                return False
            if self.etw_mode == "auto" and not etw_sidecar.is_admin():
                return False
            factory = etw_sidecar.LiveSidecar
            executable = self._etw_executable or etw_sidecar.sidecar_path()
        else:
            factory = self._sidecar_factory
            executable = self._etw_executable
        try:
            sidecar = factory(
                self._on_etw_event,
                on_error=self._note_etw_error,
                executable=executable,
                keywords="0x10",
                startup_timeout=2.0,
            )
            if sidecar.start():
                self._sidecar = sidecar
                self.backend = "etw"
                return True
            status = sidecar.status() if hasattr(sidecar, "status") else {}
            self.etw_error = str(status.get("error") or "ETW sidecar 启动失败")
        except Exception as exc:  # noqa: BLE001 - sidecar 启动不能拖垮 Guard
            self.etw_error = f"{type(exc).__name__}: {exc}"
        self._note_etw_error(self.etw_error)
        return False

    def start(self) -> ProcessWatcher:
        if self._try_start_etw():
            self._thread = threading.Thread(target=self._watch_etw, name="guard-process-etw", daemon=True)
        else:
            self.backend = "poll"
            self.snapshot_baseline()
            self._thread = threading.Thread(target=self._run_poll, name="guard-process", daemon=True)
        self._thread.start()
        return self

    def _watch_etw(self) -> None:
        try:
            while not self._stop.wait(0.25):
                sidecar = self._sidecar
                if sidecar is None:
                    break
                if not sidecar.alive():
                    status = sidecar.status() if hasattr(sidecar, "status") else {}
                    message = str(status.get("error") or "ETW sidecar 已退出")
                    self.etw_error = message
                    self._note_etw_error(message)
                    self.backend = "poll"
                    self.snapshot_baseline()
                    self._run_poll()
                    return
        finally:
            sidecar = self._sidecar
            if sidecar is not None:
                try:
                    sidecar.stop(timeout=2.0)
                except Exception:  # noqa: BLE001 - 停止阶段不能抛
                    pass

    def _run_poll(self) -> None:
        if psutil is None:
            return
        while not self._stop.wait(self.interval):
            started = time.perf_counter()
            try:
                # psutil.pids() 只取一次进程列表；process_iter 会为每个进程创建对象，
                # 实测 1s 轮询时前者 CPU 低一个数量级。
                current = set(psutil.pids())
            except Exception as exc:  # noqa: BLE001
                self.error = f"{type(exc).__name__}: {exc}"
                self._sleep_rest(started)
                continue
            new_pids = current - self._known
            self._known = current
            for pid in new_pids:
                if pid in (self._self_pid, 0, 4):
                    continue
                try:
                    proc = psutil.Process(pid)
                    exe = str(proc.exe() or "")
                    name = str(proc.name() or "")
                    try:
                        cmdline = " ".join(str(part) for part in (proc.cmdline() or []))[:2000]
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        cmdline = ""
                    parent_pid, parent_name = 0, ""
                    try:
                        parent = proc.parent()
                        if parent is not None:
                            parent_pid = int(parent.pid)
                            parent_name = str(parent.name() or "")
                    except (psutil.NoSuchProcess, psutil.AccessDenied,
                            psutil.ZombieProcess):
                        pass
                except (psutil.NoSuchProcess, psutil.AccessDenied):  # type: ignore[attr-defined]
                    continue
                if not exe:
                    continue
                self._emit_process(exe, pid, name, cmdline, parent_pid, parent_name)
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self.scans += 1
            self.last_scan_ms = round(elapsed_ms, 2)
            self.max_scan_ms = max(self.max_scan_ms, elapsed_ms)
            self._sleep_rest(started)

    def _emit_process(self, exe: str, pid: int, name: str, cmdline: str,
                      parent_pid: int = 0, parent_name: str = "") -> None:
        # 行为链必须看到 System32 子进程（powershell/cmd），否则 Office/浏览器
        # 拉起 shell 的规则永远不会触发；扫描回调仍按 include_system 过滤。
        if self._on_behavior is not None:
            try:
                self._on_behavior(exe, pid, name, cmdline, parent_pid, parent_name)
            except Exception as exc:  # noqa: BLE001
                if self._on_error is not None:
                    self._on_error(f"行为链回调失败: {type(exc).__name__}: {exc}")
        norm = winapi.norm_path(exe)
        if not self.include_system and norm.startswith(self._windows + "\\"):
            return
        if any(norm == item or norm.startswith(item + "\\") for item in self._exclude):
            return
        if self._stop.is_set():
            return
        self._on_process(exe, pid, name, cmdline)

    def _on_etw_event(self, event: dict[str, Any]) -> None:
        # Kernel-Process #1 = ProcessStart。顶层 process_id 是事件发布者，
        # 新进程 PID 在 fields["ProcessID"]，不要把两者混用。
        if str(event.get("event_id", "")) != "1":
            return
        fields = event.get("fields") or {}
        try:
            pid = int(fields.get("ProcessID") or 0)
        except (TypeError, ValueError):
            return
        if pid in (self._self_pid, 0, 4):
            return
        nt_image = str(fields.get("ImageName") or "")
        proc = None
        if psutil is not None:
            try:
                proc = psutil.Process(pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                proc = None
        exe = ""
        if proc is not None:
            try:
                exe = str(proc.exe() or "")
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                exe = ""
        if not exe and nt_image:
            exe = winapi.nt_to_dos_path(nt_image)
        if not exe or exe.startswith("\\Device\\"):
            return
        name = ntpath.basename(exe) or ntpath.basename(nt_image)
        cmdline, parent_pid, parent_name = "", 0, ""
        if proc is not None:
            try:
                cmdline = " ".join(str(part) for part in (proc.cmdline() or []))[:2000]
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                cmdline = ""
            try:
                parent = proc.parent()
                if parent is not None:
                    parent_pid = int(parent.pid)
                    parent_name = str(parent.name() or "")
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
        if not parent_pid:
            try:
                parent_pid = int(fields.get("ParentProcessID") or 0)
            except (TypeError, ValueError):
                parent_pid = 0
        self.etw_events += 1
        self._emit_process(exe, pid, name, cmdline, parent_pid, parent_name)

    def _sleep_rest(self, started: float) -> None:
        elapsed = time.perf_counter() - started
        remaining = max(0.0, self.interval - elapsed)
        if remaining:
            self._stop.wait(remaining)

    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def stop(self) -> None:
        self._stop.set()
        sidecar = self._sidecar
        if sidecar is not None:
            try:
                sidecar.stop(timeout=2.0)
            except Exception:  # noqa: BLE001
                pass

    def join(self, timeout: float = 2.0) -> None:
        if self._thread is not None and self._thread.ident is not None:
            self._thread.join(timeout=timeout)

    def status(self) -> dict[str, Any]:
        etw_status = self._sidecar.status() if self._sidecar is not None else {}
        return {"available": self.available, "alive": self.alive(), "interval": self.interval,
                "include_system": self.include_system, "scans": self.scans,
                "last_scan_ms": self.last_scan_ms, "max_scan_ms": round(self.max_scan_ms, 2),
                "error": self.error, "backend": self.backend, "etw_mode": self.etw_mode,
                "etw_events": self.etw_events, "etw_error": self.etw_error,
                "etw": etw_status}


class RegistryWatchManager:
    """注册表订阅管理器：按 60 个键/线程分组，避免 WaitForMultipleObjects 上限。"""

    MAX_HANDLES = 60

    def __init__(self, on_change: Callable[[RegistryWatchSpec], None], stop_event: threading.Event,
                 on_error: Callable[[str, str], None] | None = None) -> None:
        self._on_change = on_change
        self._stop = stop_event
        self._on_error = on_error
        self._watchers: list[winapi.RegistryNotifyWatcher] = []
        self._retiring: list[winapi.RegistryNotifyWatcher] = []
        self._specs: dict[str, RegistryWatchSpec] = {}

    def configure(self, specs: dict[str, RegistryWatchSpec]) -> None:
        self._specs = specs
        self._retiring = [watcher for watcher in self._retiring if watcher.alive()]
        if self._stop.is_set():
            return
        retiring_ids = {key for watcher in self._retiring for key in watcher.watches}
        remaining = {key: spec for key, spec in specs.items() if key not in retiring_ids}
        groups = []
        for watcher in self._watchers:
            if not watcher.alive():
                continue
            assigned = {key: remaining.pop(key) for key in watcher.watches if key in remaining}
            groups.append((watcher, assigned))
        for watcher, assigned in groups:
            while remaining and len(assigned) < self.MAX_HANDLES:
                key, spec = remaining.popitem()
                assigned[key] = spec
            if assigned:
                watcher.watches = assigned
            else:
                watcher.stop()
                self._retiring.append(watcher)
        self._watchers = [watcher for watcher, assigned in groups if assigned]
        while remaining:
            chunk = dict(remaining.popitem() for _ in range(min(len(remaining), self.MAX_HANDLES)))
            watcher = winapi.RegistryNotifyWatcher(chunk, self._on_change, self._stop, self._on_error)
            self._watchers.append(watcher)
            watcher.start()

    def stop(self) -> bool:
        self._retiring.extend(self._watchers)
        self._watchers.clear()
        for watcher in self._retiring:
            watcher.stop()
        deadline = time.monotonic() + 1.5
        for watcher in self._retiring:
            watcher.join(max(0.0, deadline - time.monotonic()))
        self._retiring = [watcher for watcher in self._retiring if watcher.alive()]
        return not self._retiring

    def status(self) -> dict[str, Any]:
        armed, missing = set(), set()
        errors = {}
        for watcher in self._watchers:
            if not watcher.alive():
                errors.update({key: watcher.error or "订阅线程已退出"
                               for key, spec in watcher.watches.items() if self._specs.get(key) is spec})
                continue
            for key, (spec, state, error) in watcher.coverage.items():
                if self._specs.get(key) is not spec:
                    continue
                if state == "armed":
                    armed.add(key)
                elif state == "missing":
                    missing.add(key)
                else:
                    errors[key] = error
        return {"keys": len(self._specs), "active": len(armed), "armed": len(armed),
                "missing": len(missing), "pending": len(self._specs) - len(armed | missing | errors.keys()),
                "errors": errors, "threads": sum(watcher.alive() for watcher in self._watchers),
                "retiring": sum(watcher.alive() for watcher in self._retiring)}

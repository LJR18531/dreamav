"""Kernel callback telemetry bridge for the advanced defence center.

Consumes the real DreamAVKernel 0.17.0 process command-line callback queue
(`PsSetCreateProcessNotifyRoutineEx`) and system-mode image load events
(`PsSetLoadImageNotifyRoutine`, delivered through the shared R0 batch) and
feeds them into the same policy stores used by the advanced centre:

* process creation + command line -> ``SoftwareInstallGuard`` and bundle
  topology when an installer launches child processes;
* system-mode ``.sys`` image load -> ``DriverControl`` first-load audit;
* kernel-blocked process creation -> execution audit records.

The bridge never invents events: if the kernel driver is old, absent, or
unprivileged, ``poll_once`` returns a structured ``ok=False`` result and Guard
keeps running with its existing user-mode sources.
"""
from __future__ import annotations

import ctypes
import os
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from .protection_policies import detect_installer

_INSTALLER_TRACK_TTL_S = 30 * 60.0
_MAX_SEEN_IMAGES = 2048
_IMAGE_DEDUPE_S = 30.0
_MAX_RECENT_ROWS = 80


def _strip_quotes(value: Any) -> str:
    return str(value or "").strip().strip('"')


class KernelTelemetryBridge:
    """Translate real kernel callback records into advanced-centre policies."""

    def __init__(self, center: Any, *, client_factory: Callable[[], Any] | None = None,
                 clock: Callable[[], float] | None = None) -> None:
        self.center = center
        self._client_factory = client_factory
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self._emit_callback: Callable[[dict[str, Any]], Any] | None = None
        self._started_at = float(self._clock())
        self._stats: dict[str, int] = {
            "polls": 0,
            "process_events": 0,
            "process_created": 0,
            "process_exited": 0,
            "process_blocked": 0,
            "installer_events": 0,
            "driver_events": 0,
            "driver_images_seen": 0,
            "topology_events": 0,
            "emitted": 0,
            "errors": 0,
        }
        self._last_poll_at = 0.0
        self._last_error = ""
        self._last_ok = False
        self._driver_version = 0
        self._driver_version_text = ""
        self._command_line_supported: bool | None = None
        self._seen_images: OrderedDict[str, float] = OrderedDict()
        self._installers: dict[int, dict[str, Any]] = {}
        self._recent: list[dict[str, Any]] = []
        self._dos_map: list[tuple[str, str]] | None = None

    # ------------------------------------------------------------ 接线与状态
    def set_event_callback(self, callback: Callable[[dict[str, Any]], Any] | None) -> None:
        self._emit_callback = callback

    def status(self) -> dict[str, Any]:
        with self._lock:
            stats = dict(self._stats)
            return {
                "ok": True,
                "mode": "kernel_callback",
                "attached": bool(self._last_ok),
                "driver_version": int(self._driver_version),
                "driver_version_text": self._driver_version_text,
                "command_line_supported": bool(self._command_line_supported),
                "started_at": self._started_at,
                "last_poll_at": self._last_poll_at,
                "last_error": self._last_error,
                "stats": stats,
                "active_installers": [
                    {"pid": pid, "name": row.get("root"), "path": row.get("root_path")}
                    for pid, row in self._installers.items()
                    if float(row.get("expires") or 0) > float(self._clock())
                ],
                "recent": list(self._recent[-20:]),
            }

    def clear_events(self) -> dict[str, Any]:
        with self._lock:
            self._recent.clear()
            self._seen_images.clear()
            self._installers.clear()
        return {"ok": True, "cleared": True}

    # ------------------------------------------------------------ 路径工具
    def _build_dos_map(self) -> list[tuple[str, str]]:
        if os.name != "nt":
            return []
        pairs: list[tuple[str, str]] = []
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            query = kernel32.QueryDosDeviceW
            query.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
            query.restype = ctypes.c_uint32
            for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
                drive = f"{letter}:"
                buffer = ctypes.create_unicode_buffer(1024)
                length = query(drive, buffer, len(buffer))
                if length:
                    device = buffer.value.rstrip("\\").lower()
                    if device:
                        pairs.append((device, drive))
        except Exception:  # noqa: BLE001 - 映射失败时仅做前缀清理
            pairs = []
        pairs.sort(key=lambda item: len(item[0]), reverse=True)
        return pairs

    def normalize_path(self, path: Any) -> str:
        """Convert kernel ``\\??\\`` / ``\\SystemRoot`` / device paths to DOS paths."""
        text = _strip_quotes(path)
        if not text:
            return ""
        lower = text.lower()
        if lower.startswith("\\??\\"):
            text = text[4:]
            lower = text.lower()
        if lower.startswith("\\systemroot\\"):
            root = os.environ.get("SystemRoot") or r"C:\Windows"
            text = root.rstrip("\\") + "\\" + text[len("\\systemroot\\"):]
            lower = text.lower()
        elif lower.startswith("system32\\"):
            root = os.environ.get("SystemRoot") or r"C:\Windows"
            text = root.rstrip("\\") + "\\" + text
            lower = text.lower()
        if lower.startswith("\\device\\"):
            if self._dos_map is None:
                self._dos_map = self._build_dos_map()
            for device, drive in self._dos_map:
                if lower == device or lower.startswith(device + "\\"):
                    text = drive + text[len(device):]
                    break
        return text

    # ------------------------------------------------------------ 事件发布
    def _publish(self, kind: str, action: str, path: str, verdict: str,
                 detail: str, **extra: Any) -> dict[str, Any]:
        record = {
            "kind": kind, "action": action, "path": path, "verdict": verdict,
            "score": 0.0, "detail": detail, "source": "kernel_callback",
            **extra,
        }
        self._recent.append({
            "time": float(self._clock()), "kind": kind, "action": action,
            "path": path, "verdict": verdict, "detail": detail,
        })
        if len(self._recent) > _MAX_RECENT_ROWS:
            del self._recent[:-_MAX_RECENT_ROWS]
        callback = self._emit_callback
        if callable(callback):
            try:
                callback(record)
                self._stats["emitted"] += 1
                return record
            except Exception as exc:  # noqa: BLE001 - 回调失败回退中心日志
                self._last_error = f"事件回调: {type(exc).__name__}: {exc}"
                self._stats["errors"] += 1
        try:
            self.center.observe_guard_event(record)
            self._stats["emitted"] += 1
        except Exception as exc:  # noqa: BLE001
            self._last_error = f"中心日志: {type(exc).__name__}: {exc}"
            self._stats["errors"] += 1
        return record

    # ------------------------------------------------------------ 进程回调
    def _handle_process_event(self, raw: dict[str, Any], now: float) -> None:
        stats = self._stats
        stats["process_events"] += 1
        pid = int(raw.get("process_id") or 0)
        if raw.get("exited"):
            stats["process_exited"] += 1
            self._installers.pop(pid, None)
            return
        stats["process_created"] += 1
        # A new creation invalidates a stale identity even if the exit event
        # was lost or this particular creation was vetoed.
        self._installers.pop(pid, None)
        raw_path = str(raw.get("process_path") or "")
        path = self.normalize_path(raw_path)
        command_line = str(raw.get("command_line") or "")
        parent_pid = int(raw.get("parent_process_id") or 0)
        action = str(raw.get("action") or "observed").lower()
        if action == "blocked":
            stats["process_blocked"] += 1
            # 被内核阻断的进程没有运行，不能作为安装器父进程进入拓扑跟踪；
            # 无论它是否像安装器都统一记录一条 kernel_blocked 审计，避免漏记。
            self._publish(
                "execution", "kernel_blocked", path, "suspicious",
                "内核进程创建回调已阻止进程执行",
                pid=pid, parent_pid=parent_pid, command_line=command_line[:2048],
                backend="dreamav-kernel-process-callback",
            )
            return
        base = os.path.basename(path.replace("/", "\\")) or path

        # 1) 父进程为已识别安装程序：记录真实内核回调拓扑（进程创建边）。
        parent = self._installers.get(parent_pid) if pid > 0 and parent_pid > 0 else None
        if parent is not None and now >= float(parent.get("expires") or 0):
            self._installers.pop(parent_pid, None)
            parent = None
        if parent is not None and parent_pid != pid:
            try:
                self.center.install.record_install_action(
                    str(parent.get("root") or ""), base, "process_create",
                    target=path, root_path=str(parent.get("root_path") or ""),
                    child_path=path, timestamp=now,
                )
                stats["topology_events"] += 1
            except Exception as exc:  # noqa: BLE001
                self._last_error = f"安装拓扑: {type(exc).__name__}: {exc}"
                stats["errors"] += 1

        # 2) 安装检测优先使用纯函数，避免对每个进程读写状态文件。
        try:
            info = detect_installer(path, command_line)
        except Exception:  # noqa: BLE001 - 检测失败按非安装程序继续
            info = {"is_installer": False}
        if info.get("is_installer"):
            try:
                result = self.center.install.evaluate(
                    path, command_line, process_path=path,
                    source="kernel_process_callback",
                )
                decision = str(result.get("decision") or "ignore")
                if decision != "ignore":
                    stats["installer_events"] += 1
                    if pid > 0:
                        self._installers[pid] = {
                            "root": result.get("name") or base,
                            "root_path": path,
                            "pid": pid,
                            "expires": now + _INSTALLER_TRACK_TTL_S,
                        }
                    verdict = "high" if decision in ("block", "ask") else (
                        "medium" if decision == "notify" else "info")
                    action_name = "install_policy_match" if decision == "block" else (
                        "install_pending" if decision == "ask" else "install_detected")
                    self._publish(
                        "install", action_name, path, verdict,
                        f"内核进程回调检测到软件安装：{result.get('name') or base}"
                        f"（{result.get('kind') or 'installer'}，策略 {decision}，创建后审计，未执行拦截）",
                        enforced=False, phase="post_create",
                        pid=pid, parent_pid=parent_pid, command_line=command_line[:2048],
                        decision=decision, install_kind=result.get("kind") or "",
                        silent=bool(result.get("silent")),
                        install_event_id=str(result.get("id") or ""),
                        backend="dreamav-kernel-process-callback",
                    )
            except Exception as exc:  # noqa: BLE001
                self._last_error = f"安装评估: {type(exc).__name__}: {exc}"
                stats["errors"] += 1

    # ------------------------------------------------------------ 映像回调
    def _handle_image_event(self, raw: dict[str, Any], now: float) -> None:
        raw_path = str(raw.get("image_path") or raw.get("image") or "")
        path = self.normalize_path(raw_path)
        if not path.lower().endswith(".sys"):
            return
        stats = self._stats
        stats["driver_images_seen"] += 1
        key = os.path.normcase(path)
        with self._lock:
            last = self._seen_images.get(key)
            if last is not None and 0 <= now - last < _IMAGE_DEDUPE_S:
                self._seen_images.move_to_end(key)
                return
            self._seen_images[key] = now
            if len(self._seen_images) > _MAX_SEEN_IMAGES:
                self._seen_images.popitem(last=False)
        try:
            from ..scan.file_meta import file_version
            version = str(file_version(path) or "")
        except Exception:  # noqa: BLE001 - 版本读取失败不影响驱动控制
            version = ""
        try:
            result = self.center.driver.evaluate(
                path, initiator="kernel:image-load", version=version, known=None, now=now)
        except Exception as exc:  # noqa: BLE001
            self._last_error = f"驱动评估: {type(exc).__name__}: {exc}"
            stats["errors"] += 1
            with self._lock:
                if self._seen_images.get(key) == now:
                    self._seen_images.pop(key, None)
            return
        decision = str(result.get("decision") or "")
        if decision in ("allow", "ignore") and not result.get("first_load"):
            return
        stats["driver_events"] += 1
        verdict = "high" if decision == "block" else (
            "medium" if decision in ("ask", "notify") else "info")
        action_name = {
            "block": "driver_load_policy_match",
            "ask": "driver_load_ask",
            "notify": "driver_load_notify",
            "audit": "driver_first_load",
        }.get(decision, "driver_load_event")
        self._publish(
            "driver", action_name, path, verdict,
            ("已加载的映像命中阻断策略；此回调仅审计，不代表已拦截。" if decision == "block"
             else str(result.get("detail") or result.get("reason") or "内核映像加载回调")),
            enforced=False, phase="post_load",
            decision=decision, reason=str(result.get("reason") or ""),
            first_load=bool(result.get("first_load")),
            version=str(result.get("version") or version),
            sha256=str(result.get("sha256") or ""),
            driver_name=os.path.basename(path), image_time=raw.get("time"),
            backend="dreamav-kernel-image-callback",
        )

    # ------------------------------------------------------------ 轮询
    def poll_once(self, client: Any = None, *, images: list[dict[str, Any]] | None = None,
                  limit: int = 128) -> dict[str, Any]:
        """Drain one batch of kernel callback telemetry and apply policies.

        ``images`` allows Guard's existing R0 telemetry loop to hand over the
        system-mode image events it already drained, avoiding a second consumer
        racing on the same kernel queue. When ``client`` is omitted the bridge
        opens the R0 control device itself for the process callback queue.
        """
        owned = False
        now = float(self._clock())
        summary: dict[str, Any] = {"ok": False, "process_events": 0, "driver_events": 0,
                                   "emitted": 0, "error": ""}
        with self._lock:
            stats = self._stats
        try:
            if client is None:
                if self._client_factory is not None:
                    client = self._client_factory()
                else:
                    from ..r0.client import R0Client
                    client = R0Client().open()
                    owned = True
            if client is None:
                raise RuntimeError("内核控制设备不可用")
            self._update_version(client)
            raw_processes: list[dict[str, Any]] = []
            drain = getattr(client, "drain_process_events", None)
            if callable(drain):
                raw_processes = drain(limit) or []
            else:
                raise RuntimeError("当前内核驱动不支持进程命令行遥测（需要 0.17.0+）")
            for raw in raw_processes:
                if isinstance(raw, dict):
                    self._handle_process_event(raw, now)
            if images:
                for raw in images:
                    if isinstance(raw, dict):
                        self._handle_image_event(raw, now)
            with self._lock:
                stats["polls"] += 1
                self._last_poll_at = now
                self._last_ok = True
                self._last_error = ""
                summary.update({
                    "ok": True,
                    "process_events": len(raw_processes),
                    "driver_events": stats["driver_events"],
                    "emitted": stats["emitted"],
                    "driver_version": self._driver_version,
                    "driver_version_text": self._driver_version_text,
                    "command_line_supported": bool(self._command_line_supported),
                })
            return summary
        except Exception as exc:  # noqa: BLE001 - 无驱动/旧驱动不能中断 Guard
            message = f"{type(exc).__name__}: {exc}"
            with self._lock:
                self._last_ok = False
                self._last_error = message
            summary["error"] = message
            return summary
        finally:
            if owned and client is not None:
                try:
                    client.close()
                except Exception:  # noqa: BLE001
                    pass

    def _update_version(self, client: Any) -> None:
        version_fn = getattr(client, "version", None)
        if not callable(version_fn):
            return
        try:
            info = version_fn()
        except Exception:  # noqa: BLE001 - 版本读取失败不阻塞队列读取
            return
        if not isinstance(info, dict):
            return
        self._driver_version = int(info.get("driver_version") or 0)
        self._driver_version_text = str(info.get("driver_version_text") or "")
        supported = info.get("process_command_line")
        if supported is not None:
            self._command_line_supported = bool(supported)

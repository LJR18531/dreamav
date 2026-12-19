"""Main-process controller for the isolated WESP worker."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import uuid
from typing import Any

from ..config import PROJECT_ROOT, load_config
from ..elevation import is_admin
from ..guard.rules import RuleSet, match_command_rule
from .defense import catalog_summary, evaluate_event
from .probe import probe


class WespMonitor:
    def __init__(self, rules: RuleSet) -> None:
        self._lock = threading.RLock()
        self._lifecycle_lock = threading.Lock()
        self._rules = rules
        self._worker_stopped = False
        self._dedupe_seconds = 0.0
        self._seen_commands: dict[tuple, float] = {}
        self._process: subprocess.Popen[str] | None = None
        self._reader: threading.Thread | None = None
        self._events: list[dict[str, Any]] = []
        self._state = "stopped"
        self._error = ""
        self._callback_errors = 0
        self._callback_error = ""
        self._started_at = 0.0
        self._max_events = 1000
        self._event_callback: Any = None
        self._subscriptions: dict[int, dict] = {}
        self._metrics: dict = {}
        self._defense_rules = True
        self._active_block = False

    def status(self) -> dict[str, Any]:
        with self._lock:
            running = self._process is not None and self._process.poll() is None
            probe_info = probe(False)
            probe_error = str(probe_info.get("error") or "")
            return {
                "ok": True,
                **probe_info,
                "state": self._state,
                "running": running,
                "events": len(self._events),
                "last_event": self._events[-1] if self._events else None,
                "started_at": self._started_at,
                "error": self._error or probe_error,
                "subscriptions": list(self._subscriptions.values()),
                "metrics": self._metrics,
                "callback_errors": self._callback_errors,
                "callback_error": self._callback_error,
                "policy": {"generation": self._rules.snapshot[0], "error": self._rules.source_error()},
                "defense": {**catalog_summary(), "enabled": self._defense_rules,
                            "active_block": self._active_block},
                "admin": bool(is_admin()),
            }

    def set_callback(self, callback: Any) -> None:
        with self._lock:
            self._event_callback = callback

    def events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events[-max(1, min(1000, int(limit))):])

    def start(self, duration: float = 0.0, event_callback: Any = None, *,
              defense_rules: bool | None = None, active_block: bool | None = None,
              file_events: bool | None = None, all_events: bool | None = None,
              dedupe_seconds: float | None = None,
              scan_strength: str | None = None) -> dict[str, Any]:
        with self._lifecycle_lock:
            return self._start(duration, event_callback, defense_rules=defense_rules,
                               active_block=active_block, file_events=file_events,
                               all_events=all_events, dedupe_seconds=dedupe_seconds,
                               scan_strength=scan_strength)

    def _start(self, duration: float, event_callback: Any, *,
               defense_rules: bool | None = None, active_block: bool | None = None,
               file_events: bool | None = None, all_events: bool | None = None,
               dedupe_seconds: float | None = None,
               scan_strength: str | None = None) -> dict[str, Any]:
        probe_info = probe(False)
        os_below_win11 = bool(probe_info.get("os_below_windows_11")) or (
            probe_info.get("os_supported") is False and
            str(probe_info.get("reason") or "") == "wesp_requires_windows_11")
        if os_below_win11 or str(probe_info.get("reason") or "") == "wesp_requires_windows_11":
            return {
                "ok": False,
                "state": "unsupported",
                "reason": "wesp_requires_windows_11",
                "error": str(probe_info.get("error") or
                             "当前系统低于 Windows 11，WESP 不可用；"
                             "WESP 仅支持 Windows 11 25H2/26H2 预览版（26200.9818/26300.9818+）"),
            }
        if str(probe_info.get("reason") or "") in (
                "wesp_runtime_missing", "wesp_preview_build_required"):
            return {
                "ok": False,
                "state": "unsupported",
                "reason": str(probe_info.get("reason")),
                "error": str(probe_info.get("error") or "WESP 当前不可用"),
            }
        if not is_admin():
            return {"ok": False, "error": "WESP 需要管理员权限；当前为普通用户"}
        with self._lock:
            if self._process is not None and self._process.poll() is None:
                if self._state in ("stopping", "error"):
                    return {"ok": False, "state": self._state, "error": self._error or "WESP 尚未停止"}
                self._event_callback = event_callback
                return {"ok": True, "state": self._state, "message": "WESP 已在运行"}
            if self._reader is not None and self._reader.is_alive():
                return {"ok": False, "state": "stopping", "error": "上一轮 WESP 事件处理尚未退出"}
            if self._process is not None and not self._worker_stopped:
                return {"ok": False, "state": "error", "error": self._error or "上一轮 WESP 未确认清理完成"}
            cfg = load_config()
            changed = False
            client_guid = str(cfg.get("wesp.client_guid", "") or "").strip()
            if not client_guid:
                client_guid = str(uuid.uuid4())
                cfg.set("wesp.client_guid", client_guid)
                changed = True
            altitude = str(cfg.get("wesp.altitude", "") or "").strip()
            if not altitude:
                digest = hashlib.sha256(client_guid.encode("ascii", "ignore")).hexdigest()
                altitude = f"385000.{int(digest[:8], 16) % 100000:05d}"
                cfg.set("wesp.altitude", altitude)
                changed = True
            if changed:
                cfg.save()
            if dedupe_seconds is None:
                dedupe_seconds = min(60.0, max(0.0, float(cfg.get("wesp.dedupe_seconds", 2))))
            else:
                dedupe_seconds = min(60.0, max(0.0, float(dedupe_seconds)))
            strength = str(scan_strength or cfg.get("wesp.scan_strength", "deep")).strip().lower()
            if strength not in ("fast", "balanced", "deep", "all"):
                strength = "deep"
            if all_events is None:
                all_events = bool(cfg.get("wesp.all_events", True))
            if file_events is None:
                file_events = bool(cfg.get("wesp.file_events", False))
            args = ["--client-guid", client_guid,
                    "--name", "DreamAV Endpoint Client",
                    "--altitude", altitude,
                    "--duration", str(max(0.0, float(duration or 0.0))),
                    "--control-stdin",
                    "--dedupe-seconds", str(dedupe_seconds),
                    "--scan-strength", strength]
            if all_events:
                args.append("--all-events")
            if file_events:
                args.append("--file-events")
            if defense_rules is None:
                defense_rules = bool(cfg.get("wesp.defense_rules", True))
            if active_block is None:
                active_block = bool(cfg.get("wesp.active_block", False))
            if not defense_rules:
                args.append("--no-defense-rules")
            if active_block:
                args.append("--active-block")
            if getattr(sys, "frozen", False):
                command = [sys.executable, "--wesp-worker", *args]
            else:
                command = [sys.executable, "-m", "dreamav.wesp.worker", *args]
            env = dict(os.environ)
            env["PYTHONPATH"] = str(PROJECT_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
            env["PYTHONIOENCODING"] = "utf-8"
            try:
                process = subprocess.Popen(
                    command, cwd=str(PROJECT_ROOT), env=env,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    text=True, encoding="utf-8", errors="replace",
                )
            except OSError as exc:
                return {"ok": False, "error": f"启动 WESP worker 失败: {exc}"}
            self._process = process
            self._state = "starting"
            self._error = ""
            self._events.clear()
            self._subscriptions.clear()
            self._metrics = {}
            self._callback_errors = 0
            self._callback_error = ""
            self._worker_stopped = False
            self._defense_rules = defense_rules
            self._active_block = active_block
            self._dedupe_seconds = dedupe_seconds
            self._seen_commands.clear()
            self._event_callback = event_callback
            self._started_at = time.time()
            self._reader = threading.Thread(target=self._read_loop, args=(process,),
                                            name="wesp-reader", daemon=True)
            self._reader.start()
            return {"ok": True, "state": "starting", "client": client_guid}

    def _read_loop(self, process: subprocess.Popen[str]) -> None:
        assert process.stdout is not None
        try:
            for line in process.stdout:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(item, dict):
                    continue
                callback = None
                with self._lock:
                    if process is not self._process:
                        break
                    if item.get("type") == "status":
                        state = item.get("state")
                        if state == "stopped":
                            self._worker_stopped = True
                        elif self._state not in ("stopping", "error"):
                            self._state = str(state or self._state)
                    elif item.get("type") == "subscription":
                        self._subscriptions[item["event_type"]] = item
                    elif item.get("type") == "metrics":
                        self._metrics = item
                    elif item.get("type") == "event":
                        generation, policy = self._rules.snapshot
                        if item.get("event") == "process_create":
                            rule = match_command_rule(str(item.get("command_line") or "")[:32768],
                                                      policy.disabled)
                            if rule is not None:
                                key = (generation, rule.id, item.get("pid"), item.get("image"),
                                       item.get("command_line"))
                                now = time.monotonic()
                                last = self._seen_commands.get(key)
                                if last is not None and now - last < self._dedupe_seconds:
                                    continue
                                if self._dedupe_seconds:
                                    if len(self._seen_commands) >= 512:
                                        del self._seen_commands[next(iter(self._seen_commands))]
                                    self._seen_commands[key] = now
                                item.update(rule=rule.id, rule_label=rule.label, severity=rule.severity,
                                            policy_generation=generation)
                        if self._defense_rules:
                            matches = evaluate_event(item)
                            if matches:
                                top = matches[0]
                                item["defense_matches"] = matches
                                if not item.get("rule"):
                                    item.update(
                                        rule=top["id"], rule_label=top["label"],
                                        severity=top["severity"], verdict=top["verdict"],
                                        rule_description=top["description"],
                                        mitre=top["mitre"], action_hint=top["action_hint"],
                                        policy_generation=generation)
                        self._events.append(item)
                        if len(self._events) > self._max_events:
                            del self._events[:-self._max_events]
                        callback = self._event_callback
                    elif item.get("type") == "error":
                        self._error = str(item.get("error") or "WESP error")
                        self._state = "error"
                if callback is not None:
                    try:
                        callback(item)
                    except Exception as exc:
                        with self._lock:
                            self._callback_errors += 1
                            self._callback_error = f"{type(exc).__name__}: {exc}"[:1000]
        finally:
            process.stdout.close()
            try:
                exit_code = process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                exit_code = None
            with self._lock:
                if process is self._process:
                    if process.stdin is not None:
                        process.stdin.close()
                    if exit_code is None:
                        self._state = "error"
                        self._error = self._error or "WESP 输出已关闭，但进程未退出"
                    elif exit_code or not self._worker_stopped:
                        self._state = "error"
                        self._error = self._error or (f"WESP worker 退出码 {exit_code}" if exit_code
                                                       else "WESP worker 未确认清理完成")
                    elif self._state != "error":
                        self._state = "stopped"

    def stop(self) -> dict[str, Any]:
        with self._lifecycle_lock:
            return self._stop()

    def _stop(self) -> dict[str, Any]:
        with self._lock:
            process = self._process
            reader = self._reader
            if process is None:
                return {"ok": True, "state": "stopped"}
            if process.poll() is None and self._state != "error":
                self._state = "stopping"
            self._event_callback = None
            if process.stdin is not None and not process.stdin.closed:
                process.stdin.close()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            return {"ok": False, "state": "stopping", "error": "WESP 尚未完成队列清理，未强制终止"}
        if reader is not None:
            if reader is not threading.current_thread():
                reader.join(timeout=2)
            if reader.is_alive():
                return {"ok": False, "state": "stopping", "error": "WESP 事件处理尚未退出"}
        with self._lock:
            if not self._worker_stopped:
                return {"ok": False, "state": "error", "error": self._error or "WESP 未确认清理完成"}
            self._process = self._reader = None
            self._state = "stopped"
            return {"ok": True, "state": "stopped", "worker_error": self._error}

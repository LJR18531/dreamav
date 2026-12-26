from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from dreamav.guard import kernel_memory
from dreamav.guard.core import Guard
from dreamav.guard.memory_protect import MemoryPolicy, MemoryProtectionMonitor


def _guard(tmp_path: Path) -> Guard:
    return Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }, data_dir=tmp_path / "data")


def test_kernel_scan_unavailable_is_explicit(monkeypatch: Any) -> None:
    kernel_memory._status_cache.clear()
    monkeypatch.setattr(
        kernel_memory, "r0_probe",
        lambda: {"available": False, "error": "driver missing"})
    status = kernel_memory.kernel_status(refresh=True)
    assert status["available"] is False
    assert "driver missing" in status["error"]
    result = kernel_memory.kernel_scan()
    assert result["ok"] is False
    assert result["backend"] == "kernel"
    assert result["findings"] == []
    assert "driver missing" in result["error"]
    kernel_memory._status_cache.clear()


def test_scan_with_fallback_marks_user_backend(monkeypatch: Any) -> None:
    monkeypatch.setattr(
        kernel_memory, "kernel_status",
        lambda **_kwargs: {"available": False, "error": "driver missing"})
    calls: list[dict[str, Any]] = []

    def fake_scan(**kwargs: Any) -> dict[str, Any]:
        calls.append(dict(kwargs))
        return {"ok": True, "findings": [], "scanned_processes": 0}

    monkeypatch.setattr("dreamav.scan.memory.scan", fake_scan)
    result = kernel_memory.scan_with_fallback(deep=True, max_processes=8)
    assert result["backend"] == "user"
    assert result["fallback_reason"] == "driver missing"
    assert calls == [{"deep": True, "max_processes": 8}]


def test_memory_monitor_records_kernel_backend() -> None:
    monitor = MemoryProtectionMonitor(
        MemoryPolicy(enabled=True, sensitivity="medium", action="record"),
        lambda _item, _result: None,
        threading.Event(),
        scan_fn=lambda **_kwargs: {
            "ok": True, "backend": "kernel",
            "kernel": {"available": True, "driver_version_text": "0.13.8"},
            "findings": [],
        },
    )
    monitor.scan_once()
    status = monitor.status()
    assert status["backend"] == "kernel"
    assert status["kernel"]["driver_version_text"] == "0.13.8"


def test_guard_memory_kernel_clear_uses_driver(tmp_path: Path, monkeypatch: Any) -> None:
    from dreamav.guard import core

    guard = _guard(tmp_path)
    guard.memory_policy = MemoryPolicy(
        enabled=True, sensitivity="high", action="auto", quarantine_backup=False)
    calls: list[tuple[int, int]] = []
    monkeypatch.setattr(
        core, "kernel_terminate",
        lambda pid, *, create_time=0: (
            calls.append((int(pid), int(create_time))) or {
                "ok": True, "terminated": True, "ntstatus": 0, "backend": "kernel"}))
    events: list[dict[str, Any]] = []
    monkeypatch.setattr(
        guard, "_emit",
        lambda *args, **kwargs: events.append({"args": args, **kwargs}) or kwargs)

    guard._clear_memory_threat({
        "pid": 4321, "name": "victim.exe", "path": "",
        "address": 0x10000000, "signature": "MZ/PE in private executable memory",
        "confidence": "high", "note": "test", "backend": "kernel",
        "create_time": 133000000000000000,
    }, layer="auto")

    assert calls == [(4321, 133000000000000000)]
    assert events and events[0]["backend"] == "内核驱动"
    assert events[0]["args"][1] == "cleared"


def test_guard_kernel_memory_clear_rejects_missing_create_time(
        tmp_path: Path, monkeypatch: Any) -> None:
    from dreamav.guard import core

    guard = _guard(tmp_path)
    guard.memory_policy = MemoryPolicy(
        enabled=True, sensitivity="high", action="auto", quarantine_backup=False)
    calls: list[int] = []
    monkeypatch.setattr(core, "kernel_terminate", lambda *_a, **_k: calls.append(1))
    monkeypatch.setattr("dreamav.guard.core.psutil", None)
    guard._clear_memory_threat({
        "pid": 4321, "name": "victim.exe", "path": "",
        "address": 0x10000000, "signature": "MZ/PE in private executable memory",
        "confidence": "high", "note": "test", "backend": "kernel",
        "create_time": 0,
    }, layer="auto")
    assert calls == []


def test_self_ppl_ui_and_api_are_wired() -> None:
    from dreamav.gui_web import server

    assert "r0_self_protection_status" in server._R0_READS
    assert "r0_self_protection_set" in server._R0_WRITES
    root = Path(__file__).resolve().parent.parent
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(
        encoding="utf-8")
    js = (root / "dreamav" / "gui_web" / "webui" / "app.js").read_text(
        encoding="utf-8")
    for element_id in ("self-ppl-card", "self-ppl-badge", "self-ppl-enable",
                       "self-ppl-disable", "self-ppl-refresh"):
        assert f'id="{element_id}"' in html
    assert "PPL" in html and "EPROCESS" in html
    assert "r0_self_protection_set" in js
    assert "r0_self_protection_status" in js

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


def test_kernel_process_rows_include_critical_system_processes(monkeypatch: Any) -> None:
    class FakeProcess:
        def __init__(self, pid: int, name: str) -> None:
            self.info = {"pid": pid, "name": name}

    import os
    self_pid = os.getpid()
    rows = [
        FakeProcess(4, "System"),
        FakeProcess(600, "lsass.exe"),
        FakeProcess(700, "winlogon.exe"),
        FakeProcess(800, "chrome.exe"),
        FakeProcess(self_pid, "python.exe"),
        FakeProcess(100, "Registry"),
    ]

    class FakePsutil:
        @staticmethod
        def process_iter(_fields: Any) -> list[FakeProcess]:
            return rows

    monkeypatch.setattr(kernel_memory, "psutil", FakePsutil)
    selected, skipped = kernel_memory._process_rows(False, 0)
    names = [item.info["name"] for item in selected]
    assert names == ["lsass.exe", "winlogon.exe"]
    # Registry pseudo process and dynamic JIT host (System pid 4 is filtered by pid).
    assert skipped == 2
    all_rows, all_skipped = kernel_memory._process_rows(True, 0)
    assert all_skipped == 0
    assert len(all_rows) == 4


def test_memory_guard_status_and_set_use_driver_capability(monkeypatch: Any) -> None:
    kernel_memory._status_cache.clear()
    kernel_memory._guard_cache.clear()
    monkeypatch.setattr(
        kernel_memory, "kernel_status",
        lambda **_kwargs: {"available": True, "memory_guard": False})
    old = kernel_memory.memory_guard_status(refresh=True)
    assert old["ok"] is False and old["supported"] is False
    assert "版本过旧" in old["error"]
    old_set = kernel_memory.set_memory_guard("block")
    assert old_set["ok"] is False and old_set["supported"] is False

    monkeypatch.setattr(
        kernel_memory, "kernel_status",
        lambda **_kwargs: {"available": True, "memory_guard": True})

    class FakeClient:
        state = {"mode": "disabled"}

        def __enter__(self) -> "FakeClient":
            return self

        def __exit__(self, *_exc: Any) -> None:
            return None

        def memory_guard_status(self) -> dict[str, Any]:
            mode = self.state["mode"]
            return {
                "ok": True, "mode": mode,
                "mode_id": {"disabled": 0, "monitor": 1, "block": 2}[mode],
                "enabled": mode != "disabled", "active": mode != "disabled",
                "observed": 3 if mode != "disabled" else 0,
                "reduced": 2 if mode == "block" else 0,
                "enable_pid": 1 if mode != "disabled" else 0,
            }

        def set_memory_guard(self, mode: str) -> dict[str, Any]:
            self.state["mode"] = mode
            return {**self.memory_guard_status(), "error": ""}

    monkeypatch.setattr(kernel_memory, "R0Client", FakeClient)
    live = kernel_memory.memory_guard_status(refresh=True)
    assert live["ok"] is True and live["mode"] == "disabled"
    applied = kernel_memory.set_memory_guard("block")
    assert applied["ok"] is True and applied["mode"] == "block"
    assert applied["reduced"] == 2
    invalid = kernel_memory.set_memory_guard("nope")
    assert invalid["ok"] is False
    kernel_memory._guard_cache.clear()


def test_kernel_scan_passes_include_mapped_to_driver(monkeypatch: Any) -> None:
    class FakeClient:
        def __init__(self) -> None:
            self.calls: list[tuple[int, bool, bool]] = []

        def __enter__(self) -> "FakeClient":
            return self

        def __exit__(self, *_exc: Any) -> None:
            return None

        def scan_process_memory(self, pid: int, *, deep: bool,
                                include_mapped: bool, **_kwargs: Any) -> dict[str, Any]:
            self.calls.append((pid, deep, include_mapped))
            return {
                "ok": True, "findings": [], "denied": False, "create_time": 7,
                "scanned_regions": 1, "read_bytes": 128, "flags": 0,
                "ntstatus": 0,
            }

    class FakeProcess:
        info = {"pid": 600, "name": "lsass.exe"}

    fake = FakeClient()
    monkeypatch.setattr(kernel_memory, "kernel_status",
                        lambda **_kwargs: {"available": True, "memory_scanner": True})
    monkeypatch.setattr(kernel_memory, "R0Client", lambda *_a, **_k: fake)
    monkeypatch.setattr(kernel_memory, "_process_rows",
                        lambda include_system, max_processes: ([FakeProcess()], 0))
    monkeypatch.setattr(kernel_memory, "_meta_fallback",
                        lambda pid: ("lsass.exe", r"C:\Windows\System32\lsass.exe", 7))
    result = kernel_memory.kernel_scan(deep=True, include_mapped=True)
    assert result["ok"] is True
    assert fake.calls and fake.calls[0][0] == 600
    assert fake.calls[0][1] is True and fake.calls[0][2] is True
    assert "扫描器 v3" in result["note"] and "嵌入 PE" in result["note"]

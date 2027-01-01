from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from dreamav.guard import memory_protect
from dreamav.guard.core import Guard


def _finding(**overrides: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "pid": 4242, "name": "victim.exe", "path": r"C:\Temp\victim.exe",
        "address": 0x10000000, "size": 4096, "protection": "RWX",
        "signature": "MZ/PE in private executable memory",
        "confidence": "high", "note": "test finding",
    }
    item.update(overrides)
    return item


def test_memory_policy_normalizes_invalid_values() -> None:
    policy = memory_protect.MemoryPolicy.from_settings({
        "memory_protection": "yes",
        "memory_sensitivity": "HIGH",
        "memory_action": "bad",
        "memory_quarantine": "0",
    })
    assert policy.enabled is True
    assert policy.sensitivity == "high"
    assert policy.action == "record"
    assert policy.quarantine_backup is False
    assert policy.deep is True
    assert policy.interval == 45.0


def test_memory_configure_is_exposed_to_web_api() -> None:
    from dreamav.gui_web import server

    assert "guard_memory_configure" in server._ALLOWED
    assert "guard_memory_configure" in server._GUARD_WRITES


def test_memory_panel_has_all_policy_controls() -> None:
    root = Path(__file__).resolve().parent.parent
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    for element_id in ("memory-enabled", "memory-sensitivity", "memory-action",
                       "memory-quarantine", "memory-save", "memory-scan",
                       "memory-backend"):
        assert f'id="{element_id}"' in html
    for text in ("仅记录", "弹窗提示终端自主选择", "自动处理",
                 "将病毒文件备份至隔离区", "病毒防御 · 内存防护", "内核驱动"):
        assert text in html
    js = (root / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    assert "guard_memory_configure" in js
    assert "memory_protection" in js


def test_memory_monitor_deduplicates_and_reports() -> None:
    calls: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    def scan_fn(**_kwargs: Any) -> dict[str, Any]:
        calls.append(_kwargs)
        return {"ok": True, "findings": [_finding()], "scanned_processes": 1}

    monitor = memory_protect.MemoryProtectionMonitor(
        memory_protect.MemoryPolicy(enabled=True, sensitivity="low", action="record"),
        lambda item, _result: findings.append(item),
        threading.Event(),
        scan_fn=scan_fn,
    )
    first = monitor.scan_once()
    second = monitor.scan_once()
    assert first["ok"] is True
    assert len(first["findings"]) == 1
    assert second["findings"] == []
    assert len(findings) == 1
    assert calls[0]["deep"] is False
    assert calls[0]["max_processes"] == 64
    assert monitor.status()["findings"] == 1
    assert monitor.status()["scans"] == 2


def test_memory_monitor_records_scan_error() -> None:
    errors: list[str] = []

    def scan_fn(**_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("boom")

    monitor = memory_protect.MemoryProtectionMonitor(
        memory_protect.MemoryPolicy(enabled=True, sensitivity="medium"),
        lambda _item, _result: None,
        threading.Event(),
        scan_fn=scan_fn,
        on_error=errors.append,
    )
    result = monitor.scan_once()
    assert result["ok"] is False
    assert "boom" in result["error"]
    assert errors and "boom" in errors[0]


def test_guard_configure_memory_updates_policy(tmp_path: Path) -> None:
    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }, data_dir=tmp_path / "data")
    result = guard.configure_memory({
        "enabled": True, "sensitivity": "high", "action": "prompt",
        "quarantine_backup": False,
    })
    assert result["ok"] is True
    status = guard.memory_status()
    assert status["enabled"] is True
    assert status["sensitivity"] == "high"
    assert status["action"] == "prompt"
    assert status["quarantine_backup"] is False
    bad = guard.configure_memory({"sensitivity": "extreme"})
    assert bad["ok"] is False
    reloaded = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }, data_dir=tmp_path / "data")
    assert reloaded.memory_policy.enabled is True
    assert reloaded.memory_policy.sensitivity == "high"
    assert reloaded.memory_policy.action == "prompt"
    assert reloaded.memory_policy.quarantine_backup is False


def test_guard_memory_record_and_auto_paths(tmp_path: Path, monkeypatch: Any) -> None:
    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
        "memory_protection": True, "memory_action": "record",
    }, data_dir=tmp_path / "data")
    events: list[dict[str, Any]] = []
    monkeypatch.setattr(guard, "_emit",
                        lambda *args, **kwargs: events.append({"args": args, **kwargs}) or kwargs)
    guard._on_memory_finding(_finding())
    assert events and events[0]["args"][0] == "memory"
    assert events[0]["args"][1] == "observed"
    assert guard.memory_status()["counts"]["events"] == 1

    guard.memory_policy = memory_protect.MemoryPolicy(
        enabled=True, sensitivity="high", action="auto", quarantine_backup=False)
    cleared: list[dict[str, Any]] = []
    monkeypatch.setattr(guard, "_clear_memory_threat",
                        lambda finding, **kwargs: cleared.append({**finding, **kwargs}))
    guard._on_memory_finding(_finding(pid=5555, address=0x20000000))
    assert cleared and cleared[0]["pid"] == 5555
    assert cleared[0]["layer"] == "auto"


def test_guard_memory_clear_terminates_and_backs_up(tmp_path: Path, monkeypatch: Any) -> None:
    from dreamav.guard import core

    victim = tmp_path / "victim.exe"
    victim.write_bytes(b"MZ" + b"x" * 128)
    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }, data_dir=tmp_path / "data")
    guard.memory_policy = memory_protect.MemoryPolicy(
        enabled=True, sensitivity="high", action="auto", quarantine_backup=True)
    terminated: list[bool] = []

    class FakeProcess:
        def terminate(self) -> None:
            terminated.append(True)

        def wait(self, timeout: float | None = None) -> None:
            return None

    if core.psutil is not None:
        monkeypatch.setattr(core.psutil, "Process", lambda _pid: FakeProcess())
    events: list[dict[str, Any]] = []
    monkeypatch.setattr(guard, "_emit",
                        lambda *args, **kwargs: events.append({"args": args, **kwargs}) or kwargs)
    guard._clear_memory_threat(_finding(path=str(victim)), layer="auto")
    assert terminated == [True]
    assert events and events[0]["args"][1] == "cleared"
    assert events[0]["quarantine"] == "quarantined"
    assert guard.memory_status()["counts"]["cleared"] == 1
    assert guard.memory_status()["counts"]["quarantined"] == 1


def test_memory_policy_guard_mode_normalizes_and_roundtrips(tmp_path: Path) -> None:
    policy = memory_protect.MemoryPolicy.from_settings({
        "memory_protection": True,
        "memory_guard_mode": "BLOCK",
    })
    assert policy.guard_mode == "block"
    assert policy.to_dict()["guard_mode"] == "block"
    off = memory_protect.MemoryPolicy.from_settings({"guard_mode": "off"})
    assert off.guard_mode == "disabled"
    bad = memory_protect.MemoryPolicy.from_settings({"memory_guard_mode": "yolo"})
    assert bad.guard_mode == "disabled"

    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }, data_dir=tmp_path / "data")
    result = guard.configure_memory({"enabled": True, "guard_mode": "monitor"})
    assert result["ok"] is True
    reloaded = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }, data_dir=tmp_path / "data")
    assert reloaded.memory_policy.guard_mode == "monitor"


def test_memory_guard_ui_controls_are_wired() -> None:
    root = Path(__file__).resolve().parent.parent
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    assert 'id="memory-guard-mode"' in html
    assert 'id="memory-guard-status"' in html
    assert "内核内存写入守卫" in html
    js = (root / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    assert "guard_mode" in js
    assert "memory_guard_mode" in js
    assert "memory-guard-status" in js


def test_memory_monitor_dedupe_includes_create_time() -> None:
    findings: list[dict[str, Any]] = []
    pid = 4242
    signature = "MZ/PE in private executable memory"
    address = 0x10000000
    payload: dict[str, Any] = {}

    def scan_fn(**_kwargs: Any) -> dict[str, Any]:
        item = _finding(pid=pid, address=address, signature=signature)
        item.update(payload)
        return {"ok": True, "findings": [item], "scanned_processes": 1}

    monitor = memory_protect.MemoryProtectionMonitor(
        memory_protect.MemoryPolicy(enabled=True, sensitivity="low", action="record"),
        lambda item, _result: findings.append(item),
        threading.Event(),
        scan_fn=scan_fn,
    )
    payload["create_time"] = 100
    assert len(monitor.scan_once()["findings"]) == 1
    # Same PID/address/signature and create_time is deduplicated.
    assert monitor.scan_once()["findings"] == []
    # PID reuse changes create_time, so a new process finding must surface.
    payload["create_time"] = 200
    assert len(monitor.scan_once()["findings"]) == 1
    assert len(findings) == 2


def test_memory_monitor_event_fast_lane_targets_new_process(
        monkeypatch: Any) -> None:
    snapshots = [{100}, {100}, {100, 4321}]
    called = threading.Event()
    calls: list[dict[str, Any]] = []

    def snapshot() -> set[int]:
        if len(snapshots) > 1:
            return snapshots.pop(0)
        return set(snapshots[0])

    def scan_fn(**kwargs: Any) -> dict[str, Any]:
        calls.append(dict(kwargs))
        if kwargs.get("target_pids"):
            called.set()
        return {"ok": True, "findings": [], "scanned_processes": 1}

    monkeypatch.setattr(memory_protect, "_pid_snapshot", snapshot)
    monitor = memory_protect.MemoryProtectionMonitor(
        memory_protect.MemoryPolicy(
            enabled=True, sensitivity="medium", action="record",
            event_driven=True),
        lambda _item, _result: None,
        threading.Event(),
        scan_fn=scan_fn,
        event_interval=0.05,
    )
    monitor.start()
    try:
        assert called.wait(2.0), calls
        targeted = [call for call in calls if call.get("target_pids")]
        assert targeted, calls
        assert targeted[0]["target_pids"] == [4321]
        assert targeted[0]["deep"] is True
        assert targeted[0]["max_processes"] == 1
        assert monitor.status()["fast_scans"] >= 1
    finally:
        monitor.stop(2.0)


def test_guard_configure_memory_applies_kernel_memory_guard(tmp_path: Path, monkeypatch: Any) -> None:
    from dreamav.guard import core

    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }, data_dir=tmp_path / "data")
    monkeypatch.setattr(type(guard), "running", property(lambda _self: True))
    monkeypatch.setattr(guard, "_start_memory_monitor", lambda: None)
    calls: list[str] = []

    def fake_set(mode: str) -> dict[str, Any]:
        calls.append(mode)
        return {
            "ok": True, "available": True, "supported": True,
            "mode": mode, "mode_id": 0, "enabled": mode != "disabled",
            "active": mode != "disabled", "observed": 0, "reduced": 0,
            "enable_pid": 1 if mode != "disabled" else 0, "error": "",
        }

    monkeypatch.setattr(core, "set_memory_guard", fake_set)
    result = guard.configure_memory({"enabled": True, "guard_mode": "monitor"})
    assert result["ok"] is True
    assert calls == ["monitor"]
    assert result["memory"]["memory_guard"]["mode"] == "monitor"
    result = guard.configure_memory({"enabled": True, "guard_mode": "block"})
    assert result["ok"] is True
    assert calls[-1] == "block"
    result = guard.configure_memory({"enabled": False, "guard_mode": "block"})
    assert result["ok"] is True
    assert calls[-1] == "disabled"
    assert guard.memory_status()["memory_guard"]["mode"] == "disabled"
    bad = guard.configure_memory({"enabled": True, "guard_mode": "yolo"})
    assert bad["ok"] is False and "guard" in bad["error"] or "模式" in bad["error"]


from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from dreamav.guard import threat_intel


def _remote_event(event_id: str, **fields: str) -> dict[str, Any]:
    payload = {
        "CallingProcessId": "4242",
        "CallingProcessCreateTime": "2026-12-12T12:00:00.000000000Z",
        "TargetProcessId": "99",
        "TargetProcessCreateTime": "2026-12-12T11:00:00.000000000Z",
        "BaseAddress": "0x7FF600000000",
        "RegionSize": "0x1000",
        "ProtectionMask": "64",
    }
    payload.update(fields)
    return {
        "provider": "Microsoft-Windows-Threat-Intelligence",
        "event_id": event_id,
        "time": "2026-12-12T12:00:01.000000000Z",
        "process_id": "4242",
        "fields": payload,
    }


def test_remote_write_maps_to_high_confidence_hit() -> None:
    hit = threat_intel.evaluate(_remote_event("14"))
    assert hit is not None
    assert hit["operation"] == "remote_write"
    assert hit["severity"] == "high"
    assert hit["score"] >= 85
    assert hit["calling_pid"] == 4242
    assert hit["target_pid"] == 99
    assert "0x7FF600000000" in hit["note"]


def test_remote_read_is_medium() -> None:
    hit = threat_intel.evaluate(_remote_event("13"))
    assert hit is not None
    assert hit["operation"] == "remote_read"
    assert hit["severity"] == "medium"


def test_local_events_are_ignored() -> None:
    for event_id in ("6", "7", "8", "12", "15", "17"):
        assert threat_intel.evaluate(_remote_event(event_id)) is None


def test_same_process_remote_event_is_ignored() -> None:
    event = _remote_event("1", TargetProcessId="4242")
    assert threat_intel.evaluate(event) is None


def test_unknown_provider_and_event_are_ignored() -> None:
    event = _remote_event("14")
    event["provider"] = "Microsoft-Windows-Kernel-Process"
    assert threat_intel.evaluate(event) is None
    assert threat_intel.evaluate(_remote_event("999")) is None


class _FakeSidecar:
    def __init__(self, on_event: Any, **kwargs: Any) -> None:
        self.on_event = on_event
        self.kwargs = kwargs
        self.started = False
        self.stopped = False

    def start(self) -> bool:
        self.started = True
        return True

    def alive(self) -> bool:
        return self.started and not self.stopped

    def stop(self, timeout: float = 3.0) -> None:
        self.stopped = True

    def status(self) -> dict[str, Any]:
        return {"running": self.alive(), "error": ""}


def test_watcher_uses_etw_ti_and_reports_hits() -> None:
    created: list[_FakeSidecar] = []

    def factory(on_event: Any, **kwargs: Any) -> _FakeSidecar:
        sidecar = _FakeSidecar(on_event, **kwargs)
        created.append(sidecar)
        return sidecar

    hits: list[dict[str, Any]] = []
    watcher = threat_intel.ThreatIntelWatcher(hits.append, sidecar_factory=factory)
    assert watcher.start() is True
    sidecar = created[0]
    assert sidecar.kwargs["provider"] == "etw-ti"
    assert sidecar.kwargs["self_ppl"] is True
    assert sidecar.kwargs["keywords"] == "0xAFCCC"
    assert sidecar.kwargs["enable_vm_logging"] is True

    sidecar.on_event(_remote_event("14"))
    sidecar.on_event(_remote_event("6"))
    assert len(hits) == 1
    status = watcher.status()
    assert status["events"] == 2
    assert status["hits"] == 1
    assert status["unknown_events"] == 1
    assert status["running"] is True
    watcher.stop()
    assert status["provider"] == "Microsoft-Windows-Threat-Intelligence"


def test_guard_threat_status_defaults_off(tmp_path: Path) -> None:
    from dreamav.guard.core import Guard

    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }, data_dir=tmp_path / "data")
    status = guard.threat_intel_status()
    assert status["mode"] == "off"
    assert status["enabled"] is False
    assert status["active"] is False
    assert status["events"] == 0


def test_guard_accepts_etw_ti_mode(tmp_path: Path) -> None:
    from dreamav.guard.core import Guard

    guard = Guard({"etw_ti": "off", "file": False, "process": False,
                   "autostart": False, "registry": False, "services": False,
                   "tasks": False, "browser": False, "hardening": "off",
                   "self_protection": False},
                  data_dir=tmp_path / "data")
    assert guard.etw_ti == "off"
    guard.etw_ti = "auto"
    assert guard.threat_intel_status()["enabled"] is True


def test_guard_rate_limits_threat_alerts(tmp_path: Path) -> None:
    from dreamav.guard.core import Guard

    guard = Guard({"etw_ti": "off", "file": False, "process": False,
                   "autostart": False, "registry": False, "services": False,
                   "tasks": False, "browser": False, "hardening": "off",
                   "self_protection": False},
                  data_dir=tmp_path / "data")
    for pid in range(1, 71):
        guard._on_threat_intel({
            "operation": "remote_write", "severity": "high", "score": 90.0,
            "note": "test", "calling_pid": 1000 + pid, "target_pid": 2000 + pid,
            "event_id": "14",
        })
    status = guard.threat_intel_status()
    assert status["events"] == 60
    assert status["suppressed"] == 10


def test_guard_emits_correlated_injection_event(tmp_path: Path) -> None:
    from dreamav.guard.core import Guard

    guard = Guard({"etw_ti": "off", "file": False, "process": False,
                   "autostart": False, "registry": False, "services": False,
                   "tasks": False, "browser": False, "hardening": "off",
                   "self_protection": False},
                  data_dir=tmp_path / "data")

    def hit(operation: str) -> dict[str, object]:
        return {
            "operation": operation, "severity": "high", "score": 80.0,
            "note": operation, "calling_pid": 111, "target_pid": 222,
            "calling_process": "injector.exe", "target_process": "victim.exe",
            "event_id": "14",
        }

    guard._on_threat_intel(hit("remote_alloc"))
    guard._on_threat_intel(hit("remote_write"))
    events = guard.events()
    matched = [event for event in events if event.get("correlation") == "corr.injection_stage"]
    assert len(matched) == 1
    assert matched[0]["kind"] == "threat"
    assert matched[0]["target_pid"] == 222
    assert guard.status()["counts"]["correlation_events"] == 1

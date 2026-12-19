"""WebApi 的 AMSI broker 启停与扫描接线。"""

from __future__ import annotations

import uuid

from dreamav.amsi import scan_via_pipe
from dreamav.gui_web import api as api_mod


class FakeResult:
    verdict = type("V", (), {"value": "malicious"})()
    score = 0.99
    reasons = ["fake malicious"]


class FakeEngine:
    def scan_bytes(self, data, label, detached):
        assert detached is True
        assert label.startswith("amsi://")
        return FakeResult()


def test_amsi_api_starts_scans_and_stops(monkeypatch) -> None:
    api = api_mod.WebApi()
    monkeypatch.setattr(api, "_guard_engine", lambda: FakeEngine())
    pipe = rf"\\.\pipe\DreamAVAMSI-api-{uuid.uuid4().hex}"
    try:
        started = api.amsi_start(pipe)
        assert started["ok"] is True
        assert started["running"] is True
        assert "cache_entries" in started
        result = scan_via_pipe(b"evil script", "test.ps1", pipe_name=pipe)
        assert result["detected"] is True
        assert api.amsi_status()["running"] is True
    finally:
        stopped = api.amsi_stop()
        assert stopped["ok"] is True
    assert api.amsi_status()["running"] is False


def test_amsi_detection_writes_guard_audit_without_script_body() -> None:
    class FakeGuard:
        running = True

        def __init__(self) -> None:
            self.events: list[tuple] = []

        def record_external_event(self, kind, action, path, verdict, score, detail, **extra):
            self.events.append((kind, action, path, verdict, score, detail, extra))

    api = api_mod.WebApi()
    guard = FakeGuard()
    api._guard = guard
    try:
        api._on_amsi_event({"action": "scan", "status": 1, "name": "payload.ps1",
                            "score": 0.91, "reason": "AMSI 脚本高危行为链：ps_amsi_bypass",
                            "cached": False})
        api._on_amsi_event({"action": "scan", "status": 2, "name": "broken.ps1",
                            "score": 0.0, "reason": "AMSI 扫描超时", "cached": False})
        api._on_amsi_event({"action": "scan", "status": 0, "name": "clean.ps1",
                            "score": 0.0, "reason": "clean", "cached": False})
        api._on_amsi_event({"action": "error", "error": "pipe failure"})
    finally:
        api._guard = None
    assert len(guard.events) == 2
    kind, action, path, verdict, score, detail, extra = guard.events[0]
    assert (kind, action, path, verdict) == ("process", "amsi_blocked", "payload.ps1", "malicious")
    assert extra.get("backend") == "amsi"
    assert "ps_amsi_bypass" in detail
    assert guard.events[1][1] == "amsi_error"
    assert guard.events[1][3] == "error"

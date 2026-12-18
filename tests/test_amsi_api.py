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
        result = scan_via_pipe(b"evil script", "test.ps1", pipe_name=pipe)
        assert result["detected"] is True
        assert api.amsi_status()["running"] is True
    finally:
        stopped = api.amsi_stop()
        assert stopped["ok"] is True
    assert api.amsi_status()["running"] is False

from __future__ import annotations

from dreamav.gui_web.api import WebApi


def test_removable_drives_exposes_auto_scan_flag() -> None:
    api = WebApi()
    status = api.removable_drives()
    assert status["ok"] is True
    assert "auto_scan" in status


def test_removable_arrival_starts_fast_scan_when_enabled() -> None:
    api = WebApi()
    api._removable_auto = True
    calls = []

    def fake_start(payload):
        calls.append(payload)
        return {"ok": True}

    api.start_scan = fake_start  # type: ignore[method-assign]
    api._on_removable_event({"action": "arrived", "drive": "Z:\\"})
    assert calls and calls[0]["targets"] == ["Z:\\"]
    assert calls[0]["options"]["profile"] == "fast"
    assert calls[0]["options"]["show_all"] is False


def test_removable_arrival_queues_when_scan_running() -> None:
    api = WebApi()
    api._removable_auto = True
    api._progress["running"] = True
    api._on_removable_event({"action": "arrived", "drive": "Y:\\"})
    assert api._removable_pending == ["Y:\\"]
    api._progress["running"] = False

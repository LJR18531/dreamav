from __future__ import annotations

from pathlib import Path

from dreamav.gui_web.api import WebApi
from dreamav.scan import history as scan_history
from dreamav.scan import schedule as scan_schedule


def test_webapi_schedule_endpoints(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(scan_schedule, "SCHEDULE_FILE", tmp_path / "schedules.json")
    monkeypatch.setattr(scan_history, "HISTORY_FILE", tmp_path / "history.json")
    api = WebApi()

    added = api.schedule_add({
        "name": "API 计划", "kind": "daily", "time": "23:59", "mode": "quick",
    })
    assert added["ok"] is True
    item = added["item"]
    data = api.scan_schedules()
    assert data["ok"] is True
    assert any(row["id"] == item["id"] for row in data["schedules"])
    assert data["note"]

    toggled = api.schedule_toggle(item["id"], False)
    assert toggled["ok"] is True and toggled["item"]["enabled"] is False
    assert api.schedule_remove(item["id"])["ok"] is True
    assert api.scan_schedules()["schedules"] == []


def test_webapi_history_endpoints(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(scan_history, "HISTORY_FILE", tmp_path / "history.json")
    api = WebApi()
    scan_history.append({"finished_ts": 1.0, "stats": {"scanned": 3, "malicious": 1}})
    data = api.scan_history(10)
    assert data["ok"] is True
    assert data["summary"]["runs"] == 1
    assert data["summary"]["threats"] == 1
    assert api.scan_history_clear()["removed"] == 1
    assert api.scan_history(10)["items"] == []

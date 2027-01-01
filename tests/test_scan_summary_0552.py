from __future__ import annotations

from dreamav.gui_web.api import WebApi


def test_scan_running_exposes_spec_for_adopted_scans(tmp_path) -> None:
    api = WebApi(tmp_path)
    api._progress = {"running": True, "done": 3, "total": 10, "threats": 0}
    api._scan_mode = "custom"
    api._scan_profile = "deep"
    api._scan_requested_targets = [r"D:\Samples"]
    api._scan_requested_categories = ["services"]
    api._scan_categories = [
        {"id": "services", "label": "系统服务", "count": 12, "note": ""},
    ]
    api._scan_source = "schedule"
    data = api.scan_running()
    assert data["running"] is True
    assert data["source"] == "schedule"
    assert data["auto_removable"] is False
    assert data["spec"] == {
        "mode": "custom",
        "intensity": "deep",
        "targets": [r"D:\Samples"],
        "categories": [{"id": "services", "label": "系统服务", "count": 12}],
    }


def test_scan_running_spec_is_empty_snapshot_when_no_categories(tmp_path) -> None:
    api = WebApi(tmp_path)
    api._scan_categories = []
    api._scan_requested_targets = []
    data = api.scan_running()
    assert data["spec"]["targets"] == []
    assert data["spec"]["categories"] == []
    assert data["spec"]["mode"] == "quick"
    assert data["spec"]["intensity"] == "fast"
from __future__ import annotations

from pathlib import Path

import pytest

from dreamav.gui_web.api import WebApi
from dreamav.scan import history as scan_history
from dreamav.scan import plans as scan_plans
from dreamav.scan import schedule as scan_schedule


@pytest.fixture
def isolated(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(scan_plans, "PLANS_FILE", tmp_path / "scan_plans.json")
    monkeypatch.setattr(scan_schedule, "SCHEDULE_FILE", tmp_path / "schedules.json")
    monkeypatch.setattr(scan_history, "HISTORY_FILE", tmp_path / "history.json")
    probe = tmp_path / "probe.bin"
    probe.write_bytes(b"DreamAV 0.53 plan schedule probe\n" * 4)
    return tmp_path, probe


def _save_plan(probe: Path, **overrides):
    payload = {
        "name": "每日深扫方案",
        "mode": "custom",
        "targets": [str(probe)],
        "categories": [],
        "engines": ["tree", "hashes"],
        "depth": 2,
        "intensity": "custom",
        "profile": "fast",
        "show_all": True,
    }
    payload.update(overrides)
    return scan_plans.save(payload)


def test_schedule_add_with_plan_and_missing_plan(isolated) -> None:
    _tmp, probe = isolated
    plan = _save_plan(probe)
    item = scan_schedule.add({
        "name": "按方案跑", "kind": "daily", "time": "06:30",
        "plan_id": plan["id"], "mode": "custom", "targets": [],
    })
    assert item["plan_id"] == plan["id"]
    assert item["plan_name"] == "每日深扫方案"
    assert item["mode"] == "custom"
    assert item["targets"] == []
    assert item["plan_missing"] is False
    listed = scan_schedule.list_items()
    assert len(listed) == 1 and listed[0]["plan_missing"] is False
    assert listed[0]["plan_name"] == "每日深扫方案"

    with pytest.raises(ValueError, match="扫描方案不存在"):
        scan_schedule.add({
            "name": "未知方案", "time": "07:00", "plan_id": "missing123",
        })

    # 方案删除后计划保留，name 快照保留并标记缺失。
    assert scan_plans.remove(plan["id"]) is True
    after = scan_schedule.list_items()
    assert len(after) == 1
    assert after[0]["plan_missing"] is True
    assert after[0]["plan_name"] == "每日深扫方案"


def test_webapi_scan_schedules_includes_plans_and_binding_status(isolated) -> None:
    _tmp, probe = isolated
    plan = _save_plan(probe)
    api = WebApi()
    added = api.schedule_add({
        "name": "方案计划", "kind": "weekly", "time": "09:15",
        "weekdays": [0, 2, 4], "plan_id": plan["id"],
    })
    assert added["ok"] is True
    data = api.scan_schedules()
    assert data["ok"] is True
    assert [row["id"] for row in data["plans"]] == [plan["id"]]
    row = data["schedules"][0]
    assert row["plan_id"] == plan["id"] and row["plan_missing"] is False
    assert row["plan"]["name"] == "每日深扫方案"
    assert row["plan"]["depth"] == 2

    assert api.scan_plans_delete(plan["id"])["ok"] is True
    data2 = api.scan_schedules()
    row2 = data2["schedules"][0]
    assert row2["plan_id"] == plan["id"] and row2["plan_missing"] is True
    assert row2["plan"] is None and row2["plan_name"] == "每日深扫方案"
    assert data2["plans"] == []


def test_schedule_payload_plan_custom_exact_fields(isolated) -> None:
    tmp, probe = isolated
    missing = tmp / "gone" / "removed.exe"
    plan = _save_plan(
        probe, targets=[str(probe), str(missing)], categories=["services"],
        engines=["hashes", "tree", "yara"], depth=3, profile="ultra",
        show_all=False, intensity="custom",
    )
    api = WebApi()
    item = api.schedule_add({
        "name": "方案计划", "time": "10:00", "plan_id": plan["id"],
    })["item"]
    payload = api._schedule_payload(item)
    assert payload == {
        "mode": "custom",
        "targets": [str(probe)],
        "categories": ["services"],
        "options": {
            "engines": plan["engines"],
            "depth": 3,
            "profile": "ultra",
            "show_all": False,
        },
        "_scheduled": True,
        "_schedule_id": item["id"],
    }
    assert payload["options"]["engines"] == ["tree", "yara", "hashes"]


def test_schedule_payload_missing_plan_and_missing_targets(isolated) -> None:
    tmp, _probe = isolated
    api = WebApi()
    plan = scan_plans.save({
        "name": "已失效路径", "mode": "custom",
        "targets": [str(tmp / "does_not_exist_053")], "engines": ["hashes"],
        "depth": 0, "intensity": "custom", "profile": "fast",
    })
    item = api.schedule_add({"name": "坏路径", "time": "11:00", "plan_id": plan["id"]})["item"]
    assert api._schedule_payload(item) is None
    assert "没有可用的扫描目标" in api._schedule_payload_error(item)

    scan_plans.remove(plan["id"])
    missing_item = api.scan_schedules()["schedules"][0]
    assert api._schedule_payload(missing_item) is None
    assert "已删除" in api._schedule_payload_error(missing_item)

    run = api.schedule_run_now(item["id"])
    assert run["ok"] is False and "已删除" in run["error"]


def test_schedule_payload_quick_and_full_plan(isolated, monkeypatch) -> None:
    _tmp, probe = isolated
    api = WebApi()
    monkeypatch.setattr(api, "quick_targets", lambda: [str(probe)])
    monkeypatch.setattr(api, "list_drives", lambda: ["C:\\", "D:\\"])
    quick = _save_plan(
        probe, name="快速方案", mode="quick", targets=[], categories=[],
        engines=["hashes"], depth=0, intensity="fast", profile="fast", show_all=False,
    )
    full = _save_plan(
        probe, name="全盘方案", mode="full", targets=[], categories=[],
        engines=["tree"], depth=1, intensity="deep", profile="deep", show_all=True,
    )
    items = {row["plan_id"]: row for row in (
        api.schedule_add({"name": "快速", "time": "12:00", "plan_id": quick["id"]})["item"],
        api.schedule_add({"name": "全盘", "time": "13:00", "plan_id": full["id"]})["item"],
    )}
    quick_payload = api._schedule_payload(items[quick["id"]])
    assert quick_payload["mode"] == "quick"
    assert quick_payload["targets"] == [str(probe)] and quick_payload["categories"] == []
    assert quick_payload["options"] == {
        "engines": ["hashes"], "depth": 0, "profile": "fast", "show_all": False,
    }
    full_payload = api._schedule_payload(items[full["id"]])
    assert full_payload["mode"] == "full"
    assert full_payload["targets"] == ["C:\\", "D:\\"] and full_payload["categories"] == []
    assert full_payload["options"] == {
        "engines": ["tree"], "depth": 1, "profile": "deep", "show_all": True,
    }


def test_schedule_run_now_uses_plan_payload_and_marks_run(isolated, monkeypatch) -> None:
    _tmp, probe = isolated
    plan = _save_plan(probe)
    api = WebApi()
    item = api.schedule_add({
        "name": "立即套用方案", "time": "14:00", "plan_id": plan["id"],
    })["item"]
    captured: list[dict] = []

    def fake_start(payload: dict) -> dict:
        captured.append(payload)
        return {"ok": True}

    monkeypatch.setattr(api, "start_scan", fake_start)
    response = api.schedule_run_now(item["id"])
    assert response["ok"] is True and len(captured) == 1
    payload = captured[0]
    assert payload["mode"] == "custom" and payload["targets"] == [str(probe)]
    assert payload["options"] == {
        "engines": plan["engines"], "depth": 2, "profile": "fast", "show_all": True,
    }
    assert payload["_scheduled"] is True and payload["_schedule_id"] == item["id"]
    marked = scan_schedule.list_items()[0]
    assert marked["runs"] == 1 and marked["last_result"] == "ok"


def test_legacy_schedule_without_plan_still_works(isolated, monkeypatch) -> None:
    _tmp, probe = isolated
    api = WebApi()
    monkeypatch.setattr(api, "quick_targets", lambda: [str(probe)])
    added = api.schedule_add({
        "name": "旧式快速", "kind": "daily", "time": "15:00", "mode": "quick",
    })
    item = added["item"]
    assert item["plan_id"] == "" and item["plan_missing"] is False
    payload = api._schedule_payload(item)
    assert payload["mode"] == "quick" and payload["targets"] == [str(probe)]
    assert payload["options"] == {"profile": "fast", "show_all": False}
    custom = api.schedule_add({
        "name": "旧式目录", "time": "16:00", "mode": "custom", "targets": [str(probe)],
    })["item"]
    custom_payload = api._schedule_payload(custom)
    assert custom_payload["targets"] == [str(probe)]
    assert custom_payload["options"] == {"profile": "deep", "show_all": False}
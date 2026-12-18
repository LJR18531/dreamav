from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

from dreamav.scan import history as scan_history
from dreamav.scan import schedule as scan_schedule


def test_schedule_add_due_and_next(tmp_path: Path) -> None:
    path = tmp_path / "schedules.json"
    item = scan_schedule.add({
        "name": "每日快速扫描", "kind": "daily", "time": "09:30", "mode": "quick",
    }, path)
    assert item["time"] == "09:30"
    assert item["enabled"] is True
    assert item["next_run"]

    # 以 add() 实际落盘的 next_run 为基准，避免跨午夜运行时测试假设失效。
    scheduled = datetime.strptime(item["next_run"], "%Y-%m-%d %H:%M:%S")
    now = scheduled - timedelta(minutes=1)
    assert scan_schedule.due(now, path) == []
    later = scheduled + timedelta(minutes=1)
    due = scan_schedule.due(later, path)
    assert len(due) == 1 and due[0]["id"] == item["id"]

    marked = scan_schedule.mark_run(item["id"], ok=True, file_path=path, now=later)
    assert marked and marked["runs"] == 1 and marked["last_result"] == "ok"
    assert scan_schedule.due(later, path) == []


def test_schedule_weekly_only_selected_day(tmp_path: Path) -> None:
    path = tmp_path / "schedules.json"
    # 周三 08:00：取一个周三之前的时间，下一次应是周三。
    item = scan_schedule.add({
        "name": "每周全盘", "kind": "weekly", "time": "08:00", "mode": "full",
        "weekdays": [2],
    }, path)
    now = datetime(2026, 11, 23, 12, 0, 0)  # 周一
    nxt = scan_schedule.compute_next(item, now)
    assert nxt is not None
    assert nxt.weekday() == 2 and nxt.hour == 8 and nxt.minute == 0


def test_schedule_custom_targets(tmp_path: Path) -> None:
    path = tmp_path / "schedules.json"
    item = scan_schedule.add({
        "name": "只扫下载目录", "kind": "daily", "time": "23:30", "mode": "custom",
        "targets": [r"C:\Users\me\Downloads"],
    }, path)
    assert item["mode"] == "custom"
    assert item["targets"] == [r"C:\Users\me\Downloads"]
    try:
        scan_schedule.add({"name": "空自定义", "time": "10:00", "mode": "custom"}, path)
    except ValueError as exc:
        assert "至少" in str(exc)
    else:
        raise AssertionError("空自定义目标应被拒绝")


def test_schedule_disable_and_remove(tmp_path: Path) -> None:
    path = tmp_path / "schedules.json"
    item = scan_schedule.add({"name": "x", "time": "10:00"}, path)
    disabled = scan_schedule.set_enabled(item["id"], False, path)
    assert disabled and disabled["enabled"] is False
    assert scan_schedule.due(datetime.now() + timedelta(days=1), path) == []
    assert scan_schedule.remove(item["id"], path) is True
    assert scan_schedule.list_items(path) == []


def test_history_is_atomic_and_capped(tmp_path: Path) -> None:
    path = tmp_path / "scan_history.json"
    first = scan_history.append({
        "finished_ts": 100.0, "finished_at": "2026-01-01 00:00:00",
        "duration_s": 2.5, "stats": {"scanned": 10, "malicious": 1},
    }, path)
    second = scan_history.append({
        "finished_ts": 200.0, "finished_at": "2026-01-02 00:00:00",
        "duration_s": 1.5, "stats": {"scanned": 5, "suspicious": 2},
    }, path)
    items = scan_history.load(10, path)
    assert [row["id"] for row in items] == [second["id"], first["id"]]
    summary = scan_history.summary(items)
    assert summary["runs"] == 2
    assert summary["scanned"] == 15
    assert summary["threats"] == 3
    assert summary["avg_duration_s"] == 2.0
    assert scan_history.clear(path) == 2
    assert scan_history.load(10, path) == []

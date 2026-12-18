from __future__ import annotations

from dreamav.scan.removable import RemovableWatcher, drive_for_path, eject_drive


def test_removable_watcher_emits_arrival_and_removal() -> None:
    drives: list[dict] = []
    events: list[dict] = []
    watcher = RemovableWatcher(events.append, interval=1.0, provider=lambda: list(drives))
    assert watcher.poll_once() == []  # 基线为空
    drives.append({"drive": "E:\\", "letter": "E", "label": "USB",
                   "free_gb": 1.0, "total_gb": 2.0})
    arrived = watcher.poll_once()
    assert len(arrived) == 1 and arrived[0]["action"] == "arrived"
    assert events and events[0]["drive"] == "E:\\"
    assert watcher.poll_once() == []  # 同一盘不重复提示
    drives.clear()
    removed = watcher.poll_once()
    assert len(removed) == 1 and removed[0]["action"] == "removed"
    assert watcher.status()["events"] == 2


def test_drive_for_path_windows_style() -> None:
    assert drive_for_path(r"C:\Windows\notepad.exe").upper() == "C:\\"


def test_eject_rejects_non_removable_drive() -> None:
    result = eject_drive("C:\\")
    assert result["ok"] is False
    assert "可移动盘" in result["error"] or "盘符" in result["error"]

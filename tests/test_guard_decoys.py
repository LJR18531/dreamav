from __future__ import annotations

from pathlib import Path

from dreamav.guard.core import Guard
from dreamav.guard.decoys import DecoyManager
from dreamav.guard.winapi import FileChange


def test_decoy_manager_install_repair_remove(tmp_path: Path) -> None:
    manager = DecoyManager(tmp_path / "guard" / "decoys.json", tmp_path / "decoys")
    status = manager.install(3)
    assert status["enabled"] is True
    assert status["count"] == 3
    assert status["missing"] == 0 and status["changed"] == 0
    paths = [Path(item["path"]) for item in status["files"]]
    assert all(path.is_file() for path in paths)
    assert manager.matches(paths[0])

    paths[0].write_text("encrypted!", encoding="utf-8")
    changed = manager.status()
    assert changed["changed"] == 1
    repaired = manager.repair()
    assert repaired["changed"] == 0

    removed = manager.remove()
    assert removed["enabled"] is False
    assert not any(path.exists() for path in paths)


def test_guard_emits_critical_when_decoy_touched(tmp_path: Path) -> None:
    guard = Guard(
        {"dirs": [], "decoys": True, "decoy_dir": str(tmp_path / "decoys"),
         "baseline_scan": False, "watch_process": False, "watch_registry": False,
         "watch_services": False, "watch_tasks": False, "watch_browser": False},
        data_dir=tmp_path / "data",
    )
    guard.decoys_enabled = True
    guard.decoys.install(2)
    target = Path(guard.decoys.status()["files"][0]["path"])
    guard._handle_file_change(FileChange(str(target.parent), "modified", str(target)))
    events = guard.events(20)
    assert any(event.get("rule") == "ransomware.decoy"
               and event.get("verdict") == "critical" for event in events)

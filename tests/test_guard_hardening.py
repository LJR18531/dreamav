"""系统加固：受保护目录新增可执行文件的落盘后隔离。"""

from __future__ import annotations

from dreamav.guard.core import Guard
from dreamav.guard.protect import FileTarget


def _target(directory, action: str = "block_new") -> FileTarget:
    return FileTarget(path=str(directory), kind="dir", action=action,
                      category="系统加固", severity="high",
                      rule_id="test.protected_dir", label="测试受保护目录")


def test_block_new_quarantines_new_executable(tmp_path) -> None:
    guard = Guard({"mode": "protect", "hardening": "restore"}, data_dir=tmp_path)
    directory = tmp_path / "Protected"
    directory.mkdir()
    sample = directory / "dropper.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 512)
    try:
        assert guard._auto_file_action(_target(directory)) is True
        guard._quarantine_protected_new(str(sample), _target(directory))
        assert not sample.exists()
        event = next(item for item in guard.events()
                     if item.get("rule") == "test.protected_dir")
        assert event["action"] == "quarantined"
        assert guard.status()["counts"]["quarantined"] == 1
    finally:
        guard.stop()


def test_block_new_leaves_data_files_alone(tmp_path) -> None:
    guard = Guard({"mode": "protect", "hardening": "restore"}, data_dir=tmp_path)
    directory = tmp_path / "Protected"
    directory.mkdir()
    sample = directory / "notes.txt"
    sample.write_text("hello", encoding="utf-8")
    try:
        guard._quarantine_protected_new(str(sample), _target(directory))
        assert sample.exists()
        event = next(item for item in guard.events()
                     if item.get("rule") == "test.protected_dir")
        assert event["action"] == "observed"
    finally:
        guard.stop()


def test_block_new_is_alert_only_in_monitor_mode(tmp_path) -> None:
    guard = Guard({"mode": "monitor", "hardening": "restore"}, data_dir=tmp_path)
    try:
        assert guard._auto_file_action(_target(tmp_path)) is False
    finally:
        guard.stop()


def test_block_new_requires_restore_hardening(tmp_path) -> None:
    guard = Guard({"mode": "protect", "hardening": "alert"}, data_dir=tmp_path)
    try:
        assert guard._auto_file_action(_target(tmp_path)) is False
    finally:
        guard.stop()

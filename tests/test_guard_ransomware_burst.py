"""R3 勒索行为规则：短窗口批量改写只发一次 critical 告警，不自动处置。"""
from __future__ import annotations

from pathlib import Path

from dreamav.guard import Guard


def _guard(**options) -> Guard:
    return Guard({"mode": "monitor", "file": True, "autostart": False,
                  "process": False, "registry": False, "services": False,
                  "tasks": False, "browser": False, "self_protection": False,
                  **options}, engine_factory=lambda: None)


def test_ransomware_burst_alerts_once(tmp_path: Path) -> None:
    guard = _guard(ransomware_threshold=3, ransomware_window=10,
                   ransomware_cooldown=60)
    try:
        for index in range(5):
            guard._observe_file_burst(str(tmp_path / f"doc{index}.docx"), str(tmp_path))
        events = [event for event in guard.events() if event.get("rule") == "ransomware.burst"]
        assert len(events) == 1
        assert events[0]["verdict"] == "critical"
        assert "疑似勒索" in events[0]["detail"]
        # 冷却窗口内继续写入不会刷屏
        for index in range(5, 10):
            guard._observe_file_burst(str(tmp_path / f"doc{index}.docx"), str(tmp_path))
        assert len([event for event in guard.events()
                    if event.get("rule") == "ransomware.burst"]) == 1
    finally:
        guard.stop()


def test_ransomware_burst_ignores_non_data_and_below_threshold(tmp_path: Path) -> None:
    guard = _guard(ransomware_threshold=5, ransomware_window=10)
    try:
        for index in range(8):
            guard._observe_file_burst(str(tmp_path / f"cache{index}.tmp"), str(tmp_path))
        for index in range(3):
            guard._observe_file_burst(str(tmp_path / f"doc{index}.pdf"), str(tmp_path))
        assert not [event for event in guard.events()
                    if event.get("rule") == "ransomware.burst"]
    finally:
        guard.stop()

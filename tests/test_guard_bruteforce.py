"""Guard 集成：暴破事件落地、封禁回调与状态。"""

from __future__ import annotations

import time

from dreamav.guard.core import Guard
from dreamav.network import wfp


def test_bruteforce_detection_becomes_network_event(tmp_path) -> None:
    guard = Guard({"bruteforce_defense": True}, data_dir=tmp_path)
    try:
        guard._on_bruteforce_event({
            "rule": "bruteforce.detected", "ip": "198.51.100.7", "count": 6,
            "protocol": "RDP", "window_s": 300, "threshold": 5,
            "severity": "high", "verdict": "suspicious",
            "detail": "198.51.100.7 在 300 秒内失败登录 6 次（RDP）",
            "blocked": False, "block_error": "",
        })
        event = next(item for item in guard.events()
                     if item.get("rule") == "bruteforce.detected")
        assert event["kind"] == "network"
        assert event["source"] == "bruteforce"
        assert event["ip"] == "198.51.100.7"
        assert event["protocol"] == "RDP"
        assert guard.status()["counts"]["bruteforce_events"] == 1
    finally:
        guard.stop()


def test_unblock_remote_ip_uses_stored_rule(tmp_path, monkeypatch) -> None:
    removed: list[str] = []

    def fake_unblock(name: str):
        removed.append(name)
        return {"ok": True}

    monkeypatch.setattr(wfp, "unblock", fake_unblock)
    guard = Guard({"bruteforce_defense": True, "bruteforce_block": True},
                  data_dir=tmp_path)
    try:
        guard._ip_blocks["198.51.100.7"] = (time.monotonic() + 60,
                                            "DreamAV-WFP-Lateral-198.51.100.7-1")
        result = guard._unblock_remote_ip("198.51.100.7")
        assert result["ok"] is True
        assert removed == ["DreamAV-WFP-Lateral-198.51.100.7-1"]
        assert "198.51.100.7" not in guard._ip_blocks
        # 重复解封是幂等的
        assert guard._unblock_remote_ip("198.51.100.7")["skipped"] is True
    finally:
        guard.stop()


class FakeBruteMonitor:
    def status(self):
        return {"events": 9, "ignored": 2, "detections": 1,
                "blocked_ips": [], "errors": 0, "error": ""}


def test_bruteforce_status_shape(tmp_path) -> None:
    guard = Guard({"bruteforce_defense": True, "bruteforce_block": True,
                   "bruteforce_threshold": 7}, data_dir=tmp_path)
    try:
        status = guard.status()["bruteforce"]
        assert status["enabled"] is True
        assert status["active"] is False
        assert status["threshold"] == 7
        guard._bruteforce_monitor = FakeBruteMonitor()
        status = guard.status()["bruteforce"]
        assert status["active"] is True
        assert status["detections"] == 1
        assert guard.status()["modules"]["bruteforce"] is True
    finally:
        guard.stop()

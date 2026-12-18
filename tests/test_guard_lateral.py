"""Guard 集成：横向渗透事件落地、临时封禁与状态。"""

from __future__ import annotations

from dreamav.guard.core import Guard
from dreamav.network import wfp_backend


def test_lateral_detection_becomes_network_event(tmp_path) -> None:
    guard = Guard({"lateral_defense": True}, data_dir=tmp_path)
    try:
        guard._on_lateral_event({
            "kind": "lateral", "action": "observed",
            "rule": "lateral.remote_service_install",
            "label": "远程共享 + 服务安装", "verdict": "critical", "score": 90,
            "technique": "T1021.002", "detail": "192.0.2.10 访问 C$ 后安装服务",
            "ip": "192.0.2.10", "event_id": 7045, "user": "alice",
            "service": "evil", "image": r"C:\Users\alice\AppData\evil.exe",
            "blocked": False,
        })
        event = next(item for item in guard.events()
                     if item.get("rule") == "lateral.remote_service_install")
        assert event["kind"] == "network"
        assert event["verdict"] == "critical"
        assert event["source"] == "lateral"
        assert event["ip"] == "192.0.2.10"
        assert guard.status()["counts"]["lateral_events"] == 1
    finally:
        guard.stop()


def test_block_and_release_remote_ip(tmp_path, monkeypatch) -> None:
    calls: list[dict] = []
    removed: list[str] = []

    def fake_block(**kwargs):
        calls.append(kwargs)
        return {"ok": True, "backend": "dreamav-wfp-callout",
                "rule": {"key": "callout:42",
                         "DisplayName": "DreamAV-WFP-Lateral-192.0.2.9-1"}}

    def fake_unblock(name: str):
        removed.append(name)
        return {"ok": True}

    monkeypatch.setattr(wfp_backend, "block", fake_block)
    monkeypatch.setattr(wfp_backend, "unblock", fake_unblock)
    guard = Guard({"lateral_defense": True, "lateral_block": True,
                   "lateral_block_s": 600}, data_dir=tmp_path)
    try:
        result = guard._block_remote_ip("192.0.2.9")
        assert result["ok"] is True
        assert calls and calls[0]["remote_address"] == "192.0.2.9"
        assert calls[0]["direction"] == "Inbound"
        assert "192.0.2.9" in guard._ip_blocks
        assert guard._ip_blocks["192.0.2.9"][1] == "callout:42"
        blocked = next(item for item in guard.events() if item.get("action") == "blocked")
        assert blocked["backend"] == "dreamav-wfp-callout"
        assert blocked["block_key"] == "callout:42"
        released = guard._release_ip_blocks(force=True)
        assert released == ["192.0.2.9"]
        assert removed == ["callout:42"]
        assert "192.0.2.9" not in guard._ip_blocks
    finally:
        guard.stop()


class FakeLateralMonitor:
    def status(self):
        return {"events": 3, "detections": 1, "by_rule": {},
                "blocked_ips": [], "errors": 0, "error": ""}


def test_lateral_status_requires_start(tmp_path) -> None:
    guard = Guard({"lateral_defense": True}, data_dir=tmp_path)
    try:
        status = guard.status()["lateral"]
        assert status["enabled"] is True
        assert status["active"] is False
    finally:
        guard.stop()


def test_lateral_status_active_with_monitor(tmp_path) -> None:
    guard = Guard({"lateral_defense": True}, data_dir=tmp_path)
    guard._lateral_monitor = FakeLateralMonitor()
    try:
        status = guard.status()["lateral"]
        assert status["active"] is True
        assert status["events"] == 3
        assert guard.status()["modules"]["lateral"] is True
    finally:
        guard.stop()

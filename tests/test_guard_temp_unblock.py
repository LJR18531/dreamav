"""Guard 临时 IP 封禁的手动解除：后端确认、状态清理、失败保留与受保护 UI 入口。"""
from __future__ import annotations

import threading
import time
from pathlib import Path
from types import SimpleNamespace

from dreamav.guard.bruteforce import BruteForceMonitor
from dreamav.guard.core import Guard
from dreamav.guard.lateral import LateralMonitor
from dreamav.gui_web.api import WebApi
from dreamav.network import wfp_backend


class FakeMonitor:
    def __init__(self) -> None:
        self.forgotten: list[str] = []

    def forget_block(self, ip: str) -> bool:
        self.forgotten.append(ip)
        return True


def test_manual_release_success_clears_backend_guard_tracker_and_monitors(tmp_path: Path, monkeypatch) -> None:
    removed: list[str] = []

    def fake_unblock(name: str):
        removed.append(name)
        return {"ok": True}

    monkeypatch.setattr(wfp_backend, "unblock", fake_unblock)
    guard = Guard({}, data_dir=tmp_path)
    try:
        guard._ip_blocks["192.0.2.9"] = (time.monotonic() + 600, "callout:42", "dreamav-wfp-callout")
        lateral, brute = FakeMonitor(), FakeMonitor()
        guard._lateral_monitor = lateral
        guard._bruteforce_monitor = brute
        result = guard.release_temporary_block("192.0.2.9")
        assert result["ok"] is True and result["backend"] == "dreamav-wfp-callout"
        assert result["rule_key"] == "callout:42"
        assert removed == ["callout:42"] and "192.0.2.9" not in guard._ip_blocks
        assert lateral.forgotten == ["192.0.2.9"] and brute.forgotten == ["192.0.2.9"]
        event = next(item for item in guard.events() if item.get("rule") == "manual.release_temp_block")
        assert event["kind"] == "network" and event["action"] == "unblocked" and event["path"] == "192.0.2.9"
        assert "用户手动解除" in event["detail"] and "再次触发规则可能重新封禁" in event["detail"]
        # 重复解除是明确失败且不再调用后端：不会误删后来重新建立的同名规则。
        repeated = guard.release_temporary_block("192.0.2.9")
        assert repeated["ok"] is False and "没有由主动防御记录" in repeated["error"]
        assert removed == ["callout:42"]
        assert guard.release_temporary_block("not-an-ip")["ok"] is False
    finally:
        guard.stop()


def test_manual_release_failure_keeps_tracking_and_canonicalizes_ipv6(tmp_path: Path, monkeypatch) -> None:
    responses = [{"ok": False, "error": "后端拒绝"}, {"ok": True}]
    removed: list[str] = []

    def fake_unblock(name: str):
        removed.append(name)
        return responses.pop(0)

    monkeypatch.setattr(wfp_backend, "unblock", fake_unblock)
    guard = Guard({}, data_dir=tmp_path)
    try:
        guard._ip_blocks["2001:db8::1"] = (time.monotonic() + 600, "wfp:ipv6", "firewall")
        failed = guard.release_temporary_block("2001:0db8:0:0:0:0:0:1")
        assert failed["ok"] is False and "后端拒绝" in failed["error"]
        assert "2001:db8::1" in guard._ip_blocks  # 后端失败保留到到期回收重试
        assert not [item for item in guard.events() if item.get("rule") == "manual.release_temp_block"]
        released = guard.release_temporary_block("2001:db8:0:0::1")
        assert released["ok"] is True and released["ip"] == "2001:db8::1"
        assert "2001:db8::1" not in guard._ip_blocks and removed == ["wfp:ipv6", "wfp:ipv6"]
    finally:
        guard.stop()


def test_monitor_forget_block_clears_state_without_backend_calls() -> None:
    brute = SimpleNamespace(
        _lock=threading.RLock(), _blocks={"192.0.2.1": {"blocked": True}},
        _hits={("192.0.2.1", "RDP"): [1.0]}, _alerted={("192.0.2.1", "RDP")})
    brute._forget_ip = lambda name: BruteForceMonitor._forget_ip(brute, name)
    assert BruteForceMonitor.forget_block(brute, "192.0.2.1") is True
    assert brute._blocks == {} and brute._hits == {} and brute._alerted == set()
    assert BruteForceMonitor.forget_block(brute, "192.0.2.1") is False
    lateral = SimpleNamespace(_lock=threading.RLock(), _blocked={"192.0.2.2": 99.0})
    assert LateralMonitor.forget_block(lateral, "192.0.2.2") is True
    assert lateral._blocked == {} and LateralMonitor.forget_block(lateral, "192.0.2.2") is False


def test_release_api_is_guarded_and_ui_only_shows_button_for_active_guarded_ip(tmp_path: Path) -> None:
    from dreamav.gui_web import server

    class FakeGuard:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def release_temporary_block(self, ip: str):
            self.calls.append(ip)
            return {"ok": True, "ip": ip}

    api = WebApi(project_root=tmp_path)
    assert api.guard_release_temp_block("192.0.2.9")["ok"] is False  # Guard 未启动
    fake = FakeGuard()
    api._guard = fake
    assert api.guard_release_temp_block("192.0.2.9")["ok"] is True
    assert fake.calls == ["192.0.2.9"]
    for name in ("guard_release_temp_block",):
        assert name in server._ALLOWED and name in server._GUARD_WRITES
        assert name in server._ACCESS_PROTECTED
    root = Path(__file__).resolve().parent.parent
    js = (root / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    for token in (
        "'guard_release_temp_block'",
        "function activeTemporaryBlockIps()",
        "status.lateral && status.lateral.blocked_ips",
        "status.bruteforce && status.bruteforce.blocked_ips",
        "event.kind === 'network' && event.action === 'blocked' && event.ip",
        "activeBlockIps.has(String(event.ip))",
        "data-release-temp-ip",
        "async function releaseGuardTempBlock(ip)",
        "仅影响 Guard 记录的临时封禁，不影响手工 WFP/网络控制规则",
        "callApi('guard_release_temp_block', ip)",
        "await loadGuard()",
    ):
        assert token in js
    # 只有当前状态里仍活跃的 IP 才显示按钮，历史 blocked 日志不会误显示为可解除。
    assert "const activeBlockIps = activeTemporaryBlockIps();" in js
    assert "&& activeBlockIps.has(String(event.ip))" in js

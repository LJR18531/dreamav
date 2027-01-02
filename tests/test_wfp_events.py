from __future__ import annotations

from dreamav.guard.wfp_events import WfpEventTracker


def _event(sequence: int = 1, *, rule_id: int = 42, direction: str = "outbound",
           process_id: int = 100, remote: str = "203.0.113.9",
           remote_port: int = 443, policy: bool = False,
           app_id: str = r"C:\Temp\bad.exe", rule_flags: int = 0,
           lease: bool = False) -> dict:
    return {
        "sequence": sequence, "rule_id": rule_id, "direction": direction,
        "action": "BLOCK", "family": 4, "protocol": "TCP",
        "local_address": "127.0.0.1", "local_port": 50000,
        "remote_address": remote, "remote_port": remote_port,
        "process_id": process_id, "app_id": app_id,
        "rule_flags": rule_flags | (0x40 if lease else 0), "rule_network_policy": policy,
        "rule_lease": lease,
        "rule_match_all": policy, "rule_prefixed": False,
    }


def test_tracker_advances_cursor_and_detects_overwritten_gap() -> None:
    tracker = WfpEventTracker()
    tracker.cursor = 5
    emitted, lost = tracker.accept_batch({
        "events": [_event(10), _event(11, rule_id=43)],
        "oldest_sequence": 10, "next_sequence": 12, "dropped": 4,
    }, now=100.0)
    assert lost == 4
    assert tracker.cursor == 11
    assert [item[0]["sequence"] for item in emitted] == [10, 11]

    # 无事件但 NextSequence 已推进：说明未读事件已被环形缓冲覆盖。
    emitted, lost = tracker.accept_batch({
        "events": [], "oldest_sequence": 20, "next_sequence": 25,
    }, now=101.0)
    assert emitted == []
    assert lost == 13
    assert tracker.cursor == 24


def test_tracker_dedupes_repeated_blocks_within_window() -> None:
    tracker = WfpEventTracker(dedupe_window=15.0)
    first, lost = tracker.accept_batch({
        "events": [_event(1)], "oldest_sequence": 1, "next_sequence": 2,
    }, now=0.0)
    assert lost == 0 and len(first) == 1 and first[0][1] == 1

    second, _ = tracker.accept_batch({
        "events": [_event(2), _event(3, remote="198.51.100.7")],
        "oldest_sequence": 1, "next_sequence": 4,
    }, now=1.0)
    assert [item[0]["sequence"] for item in second] == [3]

    later, _ = tracker.accept_batch({
        "events": [_event(4)], "oldest_sequence": 1, "next_sequence": 5,
    }, now=20.0)
    assert len(later) == 1
    assert later[0][1] == 2  # 前一次窗口内被合并的 1 条 + 本次
    assert tracker.cursor == 4


def test_tracker_does_not_report_history_as_lost_on_fresh_start() -> None:
    tracker = WfpEventTracker()
    emitted, lost = tracker.accept_batch({
        "events": [_event(10), _event(11, rule_id=43)], "oldest_sequence": 10,
        "next_sequence": 12,
    }, now=1.0)
    assert lost == 0
    assert [item[0]["sequence"] for item in emitted] == [10, 11]
    assert tracker.cursor == 11

    tracker = WfpEventTracker()
    emitted, lost = tracker.accept_batch({
        "events": [], "oldest_sequence": 20, "next_sequence": 25,
    }, now=1.0)
    assert emitted == [] and lost == 0 and tracker.cursor == 24


def test_tracker_resets_after_driver_reload_and_skips_old_sequence() -> None:
    tracker = WfpEventTracker()
    tracker.cursor = 100
    emitted, lost = tracker.accept_batch({
        "events": [], "oldest_sequence": 1, "next_sequence": 1,
    }, now=1.0)
    assert emitted == [] and lost == 0 and tracker.cursor == 0
    emitted, _ = tracker.accept_batch({
        "events": [_event(1), _event(0)], "oldest_sequence": 1, "next_sequence": 2,
    }, now=2.0)
    assert [item[0]["sequence"] for item in emitted] == [1]
    assert tracker.cursor == 1


def test_format_audit_maps_policy_verdicts_and_scenario_signals() -> None:
    outbound = WfpEventTracker.format_audit(_event(7, app_id=r"C:\Temp\bad.exe"), 2)
    assert outbound["kind"] == "network" and outbound["action"] == "wfp_blocked"
    assert outbound["verdict"] == "high"
    assert outbound["signal"] == "network.wfp_outbound_blocked"
    assert outbound["path"] == r"C:\Temp\bad.exe"
    assert "出站" in outbound["detail"] and "2 次" in outbound["detail"]
    assert outbound["extra"]["remote_address"] == "203.0.113.9"
    assert outbound["extra"]["backend"] == "dreamav-wfp"
    assert outbound["signal_payload"]["name"] == "bad.exe"
    assert outbound["signal_payload"]["remote"] == "203.0.113.9"

    policy_in = WfpEventTracker.format_audit(
        _event(8, direction="inbound", policy=True, remote="198.51.100.2",
               app_id=""))
    assert policy_in["verdict"] == "info"
    assert policy_in["signal"] == "network.wfp_policy_inbound_blocked"
    assert policy_in["path"] == ""

    guard_in = WfpEventTracker.format_audit(
        _event(9, direction="inbound", policy=False, remote="198.51.100.2"))
    assert guard_in["verdict"] == "high"
    assert guard_in["signal"] == "network.wfp_inbound_blocked"

    policy_out = WfpEventTracker.format_audit(_event(10, policy=True))
    assert policy_out["verdict"] == "suspicious"
    assert policy_out["signal"] == "network.wfp_policy_outbound_blocked"


def test_url_filter_audit_preserves_domain_without_fabricating_process_path() -> None:
    event = _event(app_id="cdn.example.org", rule_id=0x120, policy=True)
    event.update(url_filter=True, url_kind="tls", url_domain="cdn.example.org")
    record = WfpEventTracker.format_audit(event)
    assert record["path"] == ""
    assert record["extra"]["url_filter"] is True
    assert record["extra"]["url_kind"] == "tls"
    assert record["extra"]["url_domain"] == "cdn.example.org"
    assert record["signal_payload"]["exe"] == ""
    assert record["signal_payload"]["url_domain"] == "cdn.example.org"
    assert "cdn.example.org" in record["detail"]


def test_format_audit_marks_kernel_containment_lease_blocks() -> None:
    lease = WfpEventTracker.format_audit(
        _event(12, rule_id=0x4E450001, lease=True, remote="198.51.100.8"), 1)
    assert lease["verdict"] == "high"
    assert lease["signal"] == "network.wfp_outbound_blocked"
    assert lease["extra"]["containment_lease"] is True
    assert lease["extra"]["lease_id"] == 0x4E450001
    assert "隔离租约" in lease["detail"] and f"#{0x4E450001}" in lease["detail"]
    assert lease["signal_payload"]["source"] == "wfp_lease"
    assert lease["signal_payload"]["lease_id"] == 0x4E450001
    assert lease["extra"]["flow_evicted"] is False
    raw = _event(15, rule_id=0x4E450002, lease=True, remote="198.51.100.9")
    raw["flow_evicted"] = True
    raw["flags"] = 4
    evicted = WfpEventTracker.format_audit(raw, 1)
    assert evicted["extra"]["flow_evicted"] is True
    assert evicted["signal_payload"]["flow_evicted"] is True
    assert "追断已建立连接" in evicted["detail"]
    normal = WfpEventTracker.format_audit(_event(13, rule_id=77))
    assert normal["extra"]["containment_lease"] is False
    assert normal["signal_payload"]["source"] == "wfp_rule"


def test_guard_record_wfp_event_emits_audit_and_scenario_signal() -> None:
    from dreamav.guard.core import Guard

    class Sink:
        def __init__(self) -> None:
            self.audits: list[dict] = []
            self.signals: list[tuple[str, str, dict]] = []

        def _emit(self, kind, action, path="", verdict="info", score=0.0,
                  detail="", **extra):
            self.audits.append({"kind": kind, "action": action, "path": path,
                                "verdict": verdict, "detail": detail, **extra})

        def observe_external_signal(self, channel, signal, **payload):
            self.signals.append((channel, signal, payload))
            return False

    sink = Sink()
    Guard._record_wfp_event(sink, _event(11), 3)
    assert len(sink.audits) == 1
    audit = sink.audits[0]
    assert audit["action"] == "wfp_blocked"
    assert audit["verdict"] == "high"
    assert audit["backend"] == "dreamav-wfp"
    assert audit["occurrences"] == 3
    assert sink.signals[0][0:2] == ("network", "network.wfp_outbound_blocked")
    assert sink.signals[0][2]["remote"] == "203.0.113.9"

from __future__ import annotations

import struct

import pytest

from dreamav.guard.wfp_events import WfpEventTracker
from dreamav.network import wfp_backend
from dreamav.network import wfp_client as abi


def _egress_status_row(*, active: bool = True, mode: int = abi.EGRESS_MODE_MONITOR,
                       flags: int = 0, window: int = 10, conn: int = 64,
                       target: int = 12, cooldown: int = 30, pids: tuple[int, ...] = (),
                       tracked: int = 1, active_brakes: int = 0, trip_events: int = 0,
                       created: int = 133000000000000000,
                       updated: int | None = None, observed: int = 3, trips: int = 0,
                       brakes: int = 0, blocked: int = 0, evicted: int = 0,
                       failed: int = 0, dropped: int = 0, name: str = "Guard",
                       reserved: int = 0, reserved2: int = 0,
                       size: int = 512, abi_version: int = abi.ABI) -> bytes:
    if not active:
        mode = 0
        flags = window = conn = target = cooldown = 0
        pids = ()
        tracked = active_brakes = trip_events = 0
        created = updated = observed = trips = brakes = blocked = evicted = 0
        failed = dropped = 0
        name = ""
    if updated is None:
        updated = created
    padded = list(pids) + [0] * (abi.MAX_EGRESS_ALLOW_PIDS - len(pids))
    label = name.encode("utf-16-le").ljust(128, b"\x00")
    return abi.EGRESS_STATUS.pack(
        size, abi_version, mode, flags, window, conn, target, cooldown, len(pids),
        tracked, active_brakes, trip_events, created, updated, observed, trips, brakes,
        blocked, evicted, failed, dropped, *padded, label, reserved, reserved2)


def test_abi_layout_and_decode_egress_status() -> None:
    assert abi.EGRESS_CONFIG.size == 424
    assert abi.EGRESS_STATUS.size == 512
    assert abi.SET_EGRESS_GUARD == 0x12A03C
    assert abi.GET_EGRESS_GUARD == 0x126040
    assert abi.CLEAR_EGRESS_GUARD == 0x12A044

    inactive = abi._decode_egress_status(_egress_status_row(active=False))
    assert inactive["active"] is False and inactive["mode"] == "off"
    assert inactive["allow_process_ids"] == [] and inactive["created"] == ""

    active = abi._decode_egress_status(_egress_status_row(
        mode=abi.EGRESS_MODE_BRAKE, flags=abi.EGRESS_FLAG_EVICT, window=20,
        conn=128, target=8, cooldown=45, pids=(4, 100), tracked=2,
        active_brakes=1, trip_events=3, observed=99, trips=2, brakes=1,
        blocked=7, evicted=2, failed=1, dropped=0, name="出口守卫"))
    assert active["active"] is True and active["mode"] == "brake"
    assert active["evict"] is True and active["window_seconds"] == 20
    assert active["connection_threshold"] == 128 and active["target_threshold"] == 8
    assert active["cooldown_seconds"] == 45
    assert active["allow_process_ids"] == [4, 100]
    assert active["name"] == "出口守卫"
    assert active["observed_outbound"] == 99 and active["trips"] == 2
    assert active["brakes"] == 1 and active["blocked"] == 7
    assert active["evicted"] == 2 and active["failed"] == 1
    assert active["created_unix"] > 0 and active["updated_unix"] == active["created_unix"]

    bad_rows = (
        _egress_status_row()[:-1],
        _egress_status_row(size=511),
        _egress_status_row(abi_version=1),
        _egress_status_row(mode=3),
        _egress_status_row(flags=2),
        _egress_status_row(window=0),
        _egress_status_row(window=61),
        _egress_status_row(conn=0),
        _egress_status_row(conn=4097),
        _egress_status_row(target=0),
        _egress_status_row(target=17),
        _egress_status_row(mode=abi.EGRESS_MODE_BRAKE, cooldown=0),
        _egress_status_row(cooldown=3601),
        _egress_status_row(tracked=65),
        _egress_status_row(tracked=1, active_brakes=2),
        _egress_status_row(pids=(0,)),
        _egress_status_row(pids=(4, 4)),
        _egress_status_row(pids=(100,), reserved=1),
        _egress_status_row(active=False, reserved2=1),
        _egress_status_row(created=0),
        _egress_status_row(created=200, updated=100),
    )
    for raw in bad_rows:
        with pytest.raises(OSError):
            abi._decode_egress_status(raw)


class _FakeClient(abi.WfpClient):
    def __init__(self, *, mutate: str = "") -> None:
        super().__init__(write=True)
        self.calls: list[tuple[int, bytes, int]] = []
        self.config: dict | None = None
        self.mutate = mutate

    def _current_row(self) -> bytes:
        if self.config is None:
            return _egress_status_row(active=False)
        cfg = dict(self.config)
        if self.mutate == "window":
            cfg["window"] = int(cfg["window"]) + 1
        return _egress_status_row(**cfg)

    def ioctl(self, code: int, data: bytes, capacity: int = 0) -> bytes:
        self.calls.append((code, data, capacity))
        if code == abi.GET_VERSION:
            return abi.VERSION.pack(
                abi.VERSION.size, abi.ABI, 0x00010600, abi.MAX_RULES,
                abi.READY | abi.CAP_POLICY | abi.CAP_EVENTS | abi.CAP_LEASES |
                abi.CAP_FLOW_EVICT | abi.CAP_LOCKDOWN | abi.CAP_EGRESS_GUARD, 0)
        if code == abi.SET_EGRESS_GUARD:
            assert capacity == 512
            (size, version, mode, flags, window, conn, target, cooldown,
             allow_count, reserved) = struct.unpack_from("<10I", data, 0)
            assert (size, version, reserved) == (424, abi.ABI, 0)
            pids = struct.unpack_from("<32Q", data, 40)
            assert not any(pids[allow_count:])
            label = data[40 + 256:40 + 256 + 128].decode("utf-16-le").split("\x00", 1)[0]
            if mode == 0:
                self.config = None
            else:
                self.config = {
                    "mode": mode, "flags": flags, "window": window, "conn": conn,
                    "target": target, "cooldown": cooldown,
                    "pids": tuple(pids[:allow_count]), "name": label,
                }
            return self._current_row()
        if code == abi.GET_EGRESS_GUARD:
            assert capacity == 512
            return self._current_row()
        if code == abi.CLEAR_EGRESS_GUARD:
            self.config = None
            return b""
        raise AssertionError(code)


def test_client_egress_guard_roundtrip_and_validation() -> None:
    client = _FakeClient()
    version = client.version()
    caps = version["capabilities"]
    assert version["version"] == "1.6.0"
    assert caps["egress_guard"] is True
    assert caps["egress_guard_buckets"] == abi.MAX_EGRESS_PROCESSES
    assert caps["egress_guard_allow_pids"] == abi.MAX_EGRESS_ALLOW_PIDS
    assert caps["egress_guard_evict"] is True

    status = client.set_egress_guard(
        mode="brake", window_seconds=5, connection_threshold=12,
        target_threshold=4, cooldown_seconds=20, allow_process_ids=[4, 100],
        evict=True, name="出口守卫")
    assert status["active"] is True and status["mode"] == "brake"
    assert status["evict"] is True and status["window_seconds"] == 5
    assert status["connection_threshold"] == 12 and status["target_threshold"] == 4
    assert status["cooldown_seconds"] == 20
    assert status["allow_process_ids"] == [4, 100]
    assert status["name"] == "出口守卫"
    assert client.calls[-1][0] == abi.SET_EGRESS_GUARD
    assert client.calls[-1][2] == 512
    assert client.egress_guard()["mode"] == "brake"
    client.clear_egress_guard()
    assert client.calls[-1][0] == abi.CLEAR_EGRESS_GUARD
    assert client.egress_guard()["active"] is False
    client.set_egress_guard(mode="monitor", window_seconds=10,
                            connection_threshold=64, target_threshold=12,
                            cooldown_seconds=0)
    assert client.egress_guard()["mode"] == "monitor"
    off = client.set_egress_guard(mode="off")
    assert off["active"] is False
    assert client.calls[-2][0] == abi.CLEAR_EGRESS_GUARD
    assert client.calls[-1][0] == abi.GET_EGRESS_GUARD

    for kwargs in (
        {"mode": "deny"}, {"mode": 1}, {"window_seconds": 0},
        {"window_seconds": 61}, {"window_seconds": True},
        {"connection_threshold": 0}, {"connection_threshold": 4097},
        {"target_threshold": 0}, {"target_threshold": 17},
        {"mode": "brake", "cooldown_seconds": 0}, {"cooldown_seconds": 3601},
        {"evict": 1}, {"allow_process_ids": "4"},
        {"allow_process_ids": [0]}, {"allow_process_ids": [4, 4]},
        {"allow_process_ids": list(range(1, 34))},
        {"name": "bad\x00name"}, {"name": "x" * 64}, {"name": 5},
    ):
        with pytest.raises(ValueError):
            client.set_egress_guard(**kwargs)  # type: ignore[arg-type]
    with pytest.raises(OSError):
        _FakeClient(mutate="window").set_egress_guard()


def test_backend_egress_guard_enable_status_release_and_validation(monkeypatch) -> None:
    state = {"active": False}

    class BackendClient:
        def __init__(self, *, write: bool = False) -> None:
            self.write = write

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return None

        def version(self) -> dict:
            return {"ready": True, "engine_status": "0x00000000", "version": "1.6.0",
                    "capabilities": {"default_deny": True, "cidr": True, "events": True,
                                     "leases": True, "flow_eviction": True,
                                     "lockdown": True, "egress_guard": True}}

        def set_egress_guard(self, **kwargs) -> dict:
            assert kwargs["name"] == "Egress-Velocity-Guard"
            assert kwargs["mode"] == "brake" and kwargs["evict"] is True
            assert kwargs["allow_process_ids"] == [4, 100]
            state["active"] = True
            return abi._decode_egress_status(_egress_status_row(
                mode=abi.EGRESS_MODE_BRAKE, flags=abi.EGRESS_FLAG_EVICT,
                window=kwargs["window_seconds"],
                conn=kwargs["connection_threshold"],
                target=kwargs["target_threshold"],
                cooldown=kwargs["cooldown_seconds"],
                pids=tuple(kwargs["allow_process_ids"]),
                name=kwargs["name"]))

        def egress_guard(self) -> dict:
            return abi._decode_egress_status(_egress_status_row(active=state["active"]))

        def clear_egress_guard(self) -> None:
            state["active"] = False

    monkeypatch.setattr(wfp_backend.abi, "WfpClient", BackendClient)
    enabled = wfp_backend.enable_egress_guard(
        mode="brake", window_seconds=15, connection_threshold=20,
        target_threshold=5, cooldown_seconds=30, allow_process_ids=[4, 100],
        evict=True)
    assert enabled["ok"] is True and enabled["mode"] == "kernel_egress_guard"
    assert enabled["egress_guard"]["active"] is True
    assert enabled["egress_guard"]["mode"] == "brake"
    assert wfp_backend.egress_guard_status()["egress_guard"]["active"] is True
    off = wfp_backend.enable_egress_guard(mode="off")
    assert off["ok"] is True and off["released"] is True
    assert off["egress_guard"]["active"] is False
    assert wfp_backend.release_egress_guard()["released"] is True

    assert wfp_backend.enable_egress_guard(mode="deny")["ok"] is False
    assert wfp_backend.enable_egress_guard(window_seconds=0)["ok"] is False
    assert wfp_backend.enable_egress_guard(window_seconds=61)["ok"] is False
    assert wfp_backend.enable_egress_guard(connection_threshold=0)["ok"] is False
    assert wfp_backend.enable_egress_guard(connection_threshold=4097)["ok"] is False
    assert wfp_backend.enable_egress_guard(target_threshold=0)["ok"] is False
    assert wfp_backend.enable_egress_guard(target_threshold=17)["ok"] is False
    assert wfp_backend.enable_egress_guard(mode="brake", cooldown_seconds=0)["ok"] is False
    assert wfp_backend.enable_egress_guard(cooldown_seconds=3601)["ok"] is False
    assert wfp_backend.enable_egress_guard(evict=1)["ok"] is False
    assert wfp_backend.enable_egress_guard(allow_process_ids="4")["ok"] is False
    assert wfp_backend.enable_egress_guard(allow_process_ids=[0])["ok"] is False
    assert wfp_backend.enable_egress_guard(allow_process_ids=[4, 4])["ok"] is False
    assert wfp_backend.enable_egress_guard(allow_process_ids=list(range(1, 34)))["ok"] is False
    assert wfp_backend.enable_egress_guard(name="bad\x00name")["ok"] is False
    assert wfp_backend.enable_egress_guard(name="x" * 64)["ok"] is False


def test_backend_egress_guard_rejects_old_driver(monkeypatch) -> None:
    class OldClient:
        def __init__(self, *, write: bool = False) -> None:
            self.write = write

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return None

        def version(self) -> dict:
            return {"ready": True, "engine_status": "0x00000000", "version": "1.5.0",
                    "capabilities": {"lockdown": True, "egress_guard": False}}

        def egress_guard(self):
            raise AssertionError("must not call")

        def set_egress_guard(self, **_kwargs):
            raise AssertionError("must not call")

        def clear_egress_guard(self):
            raise AssertionError("must not call")

    monkeypatch.setattr(wfp_backend.abi, "WfpClient", OldClient)
    for result in (wfp_backend.egress_guard_status(),
                   wfp_backend.enable_egress_guard(),
                   wfp_backend.release_egress_guard()):
        assert result["ok"] is False and result["unsupported"] is True
        assert "1.6.0" in result["error"]


def _velocity_event(*, action: str = "block", flags: int = abi.EVENT_FLAG_VELOCITY,
                    rule_flags: int = abi.ENABLED | abi.RULE_FLAG_VELOCITY) -> dict:
    raw = abi.EVENT.pack(
        abi.EVENT.size, abi.VELOCITY_ID, flags, abi.DIRECTIONS["outbound"], 2, 4,
        abi.PROTOCOLS["TCP"], 17, 133000000000000000, 100,
        bytes([127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        bytes([203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        50000, 443, 0, 0, b"\x00" * 128, rule_flags)
    event = abi.decode_event(raw)
    event["action"] = action
    return event


def test_velocity_event_audit_and_scenario_integration() -> None:
    monitor = WfpEventTracker.format_audit(_velocity_event(action="permit"))
    assert monitor["action"] == "wfp_velocity"
    assert monitor["verdict"] == "suspicious"
    assert monitor["signal"] == "network.wfp_egress_velocity"
    assert monitor["extra"]["egress_velocity"] is True
    assert monitor["extra"]["velocity_monitor"] is True
    assert monitor["extra"]["velocity_id"] == abi.VELOCITY_ID
    assert monitor["signal_payload"]["source"] == "wfp_velocity"
    assert "仅告警，未阻断" in monitor["detail"]
    assert f"出口守卫 #{abi.VELOCITY_ID}" in monitor["detail"]

    brake = WfpEventTracker.format_audit(_velocity_event(action="block"))
    assert brake["action"] == "wfp_blocked"
    assert brake["verdict"] == "high"
    assert brake["signal"] == "network.wfp_outbound_blocked"
    assert brake["extra"]["velocity_monitor"] is False
    assert brake["signal_payload"]["source"] == "wfp_velocity"
    assert "出口速度守卫刹车阻断" in brake["detail"]

    evicted = WfpEventTracker.format_audit(_velocity_event(
        action="block", flags=abi.EVENT_FLAG_VELOCITY | abi.EVENT_FLAG_FLOW_EVICTED))
    assert evicted["extra"]["flow_evicted"] is True
    assert evicted["signal_payload"]["flow_evicted"] is True
    assert "刹车追断已建立连接" in evicted["detail"]

    from dreamav.guard.correlator import BehaviorCorrelator

    hits = []
    correlator = BehaviorCorrelator(hits.append)
    assert correlator.observe_signal(
        "network", monitor["signal"], **monitor["signal_payload"]) is False
    assert correlator.observe_signal(
        "file", "malicious", path=r"C:\Temp\evil.exe", detail="AMSI 命中") is True
    assert hits[-1].rule_id == "scenario.egress_velocity_chain"

    hits = []
    correlator = BehaviorCorrelator(hits.append)
    assert correlator.observe_signal(
        "network", brake["signal"], **brake["signal_payload"]) is False
    assert correlator.observe_signal(
        "file", "malicious", path=r"C:\Temp\evil.exe", detail="AMSI 命中") is True
    assert hits[-1].rule_id == "scenario.network_c2_chain"

    blocked_http = WfpEventTracker.format_audit({
        "action": "BLOCK", "direction": "outbound", "http_exploit": True,
        "http_exploit_rule": "CVE-test", "url_filter": True,
        "url_kind": "http_exploit", "url_domain": "CVE-test",
        "app_id": "CVE-test", "protocol": "TCP", "rule_id": 17,
        "remote_address": "203.0.113.10", "remote_port": 80,
    })
    permitted_http = WfpEventTracker.format_audit({
        "action": "PERMIT", "direction": "outbound", "http_exploit": True,
        "http_exploit_rule": "CVE-test", "url_filter": True,
        "url_kind": "http_exploit", "url_domain": "CVE-test",
        "app_id": "CVE-test", "protocol": "TCP", "rule_id": 17,
        "remote_address": "203.0.113.10", "remote_port": 80,
    })
    assert blocked_http["signal"] == "network.wfp_http_exploit_blocked"
    assert permitted_http["signal"] == "network.wfp_observed"
    assert permitted_http["action"] == "wfp_observed"
    assert permitted_http["verdict"] == "info"
    assert permitted_http["extra"]["http_exploit_rule"] == "CVE-test"
    assert permitted_http["extra"]["http_exploit_blocked"] is False
    assert permitted_http["path"] == ""
    unknown_http = WfpEventTracker.format_audit({
        "action": "UNKNOWN", "direction": "outbound", "http_exploit": True,
        "http_exploit_rule": "CVE-test", "url_filter": True,
        "url_kind": "http_exploit", "url_domain": "CVE-test", "app_id": "CVE-test",
    })
    assert unknown_http["signal"] == "network.wfp_observed"
    assert unknown_http["verdict"] == "info"
    assert unknown_http["extra"]["http_exploit"] is True
    assert unknown_http["extra"]["http_exploit_blocked"] is False
    assert unknown_http["extra"]["enforced"] is False
    evicted_unknown_http = WfpEventTracker.format_audit({
        "action": "UNKNOWN", "direction": "outbound", "http_exploit": True,
        "http_exploit_rule": "CVE-test", "flow_evicted": True,
        "url_filter": True, "url_kind": "http_exploit", "url_domain": "CVE-test",
    })
    assert evicted_unknown_http["signal"] == "network.wfp_observed"
    assert evicted_unknown_http["extra"]["enforced"] is False

    hits = []
    correlator = BehaviorCorrelator(hits.append)
    assert correlator.observe_signal(
        "network", blocked_http["signal"], **blocked_http["signal_payload"]) is False
    assert correlator.observe_signal(
        "file", "malicious", path=r"C:\Temp\http-drop.exe") is True
    assert hits[-1].rule_id == "scenario.network_c2_chain"

    hits = []
    correlator = BehaviorCorrelator(hits.append)
    assert correlator.observe_signal(
        "network", permitted_http["signal"], **permitted_http["signal_payload"]) is False
    assert correlator.observe_signal(
        "file", "malicious", path=r"C:\Temp\http-drop.exe") is False
    assert not hits

from __future__ import annotations

import struct

import pytest

from dreamav.guard.wfp_events import WfpEventTracker
from dreamav.network import wfp_backend
from dreamav.network import wfp_client as abi


def _source_slots(sources: tuple[str, ...]) -> tuple[tuple[int, bytes, int], ...]:
    slots = []
    for source in sources:
        family, packed, reserved, _ = abi._sweep_source_parts(source)
        slots.append((family, packed, reserved))
    while len(slots) < abi.MAX_SWEEP_ALLOW_SOURCES:
        slots.append((0, b"\x00" * 16, 0))
    return tuple(slots)


def _sweep_status_row(*, active: bool = True, mode: int = abi.SWEEP_MODE_MONITOR,
                      flags: int = 0, window: int = 10, conn: int = 64,
                      ports: int = 12, cooldown: int = 60,
                      sources: tuple[str, ...] = (), tracked: int = 1,
                      active_brakes: int = 0, trip_events: int = 0,
                      created: int = 133000000000000000,
                      updated: int | None = None, observed: int = 3, trips: int = 0,
                      brakes: int = 0, blocked: int = 0, evicted: int = 0,
                      failed: int = 0, dropped: int = 0, name: str = "Sweep",
                      reserved: int = 0, reserved2: int = 0,
                      size: int = 448, abi_version: int = abi.ABI,
                      slots_override: tuple[tuple[int, bytes, int], ...] | None = None) -> bytes:
    if not active:
        mode = 0
        flags = window = conn = ports = cooldown = 0
        sources = ()
        tracked = active_brakes = trip_events = 0
        created = updated = observed = trips = brakes = blocked = evicted = 0
        failed = dropped = 0
        name = ""
    if updated is None:
        updated = created
    slots = slots_override if slots_override is not None else _source_slots(sources)
    flat: list[object] = []
    for slot in slots:
        flat.extend(slot)
    label = name.encode("utf-16-le").ljust(128, b"\x00")
    return abi.SWEEP_STATUS.pack(
        size, abi_version, mode, flags, window, conn, ports, cooldown, len(sources),
        tracked, active_brakes, trip_events, created, updated, observed, trips, brakes,
        blocked, evicted, failed, dropped, *flat, label, reserved, reserved2)


def test_abi_layout_and_decode_sweep_status() -> None:
    assert abi.SWEEP_SOURCE.size == 24
    assert abi.SWEEP_CONFIG.size == 360
    assert abi.SWEEP_STATUS.size == 448
    assert abi.SET_SWEEP_GUARD == 0x12A048
    assert abi.GET_SWEEP_GUARD == 0x12604C
    assert abi.CLEAR_SWEEP_GUARD == 0x12A050

    inactive = abi._decode_sweep_status(_sweep_status_row(active=False))
    assert inactive["active"] is False and inactive["mode"] == "off"
    assert inactive["allow_sources"] == [] and inactive["created"] == ""
    dirty_off = bytearray(_sweep_status_row(active=False))
    dirty_off[312] = ord("X")
    with pytest.raises(OSError):
        abi._decode_sweep_status(bytes(dirty_off))

    active = abi._decode_sweep_status(_sweep_status_row(
        mode=abi.SWEEP_MODE_BRAKE, flags=abi.SWEEP_FLAG_EVICT, window=20,
        conn=128, ports=8, cooldown=45, sources=("203.0.113.5", "2001:db8::1"),
        tracked=2, active_brakes=1, trip_events=3, observed=99, trips=2,
        brakes=1, blocked=7, evicted=2, failed=1, dropped=0, name="入站守卫"))
    assert active["active"] is True and active["mode"] == "brake"
    assert active["evict"] is True and active["window_seconds"] == 20
    assert active["connection_threshold"] == 128 and active["port_threshold"] == 8
    assert active["cooldown_seconds"] == 45
    assert active["allow_sources"] == ["203.0.113.5", "2001:db8::1"]
    assert active["name"] == "入站守卫"
    assert active["observed_inbound"] == 99 and active["trips"] == 2
    assert active["brakes"] == 1 and active["blocked"] == 7
    assert active["evicted"] == 2 and active["failed"] == 1
    assert active["created_unix"] > 0 and active["updated_unix"] == active["created_unix"]

    bad_rows = (
        _sweep_status_row()[:-1],
        _sweep_status_row(size=447),
        _sweep_status_row(abi_version=1),
        _sweep_status_row(mode=3),
        _sweep_status_row(flags=2),
        _sweep_status_row(window=0),
        _sweep_status_row(window=61),
        _sweep_status_row(conn=0),
        _sweep_status_row(conn=4097),
        _sweep_status_row(ports=0),
        _sweep_status_row(ports=17),
        _sweep_status_row(mode=abi.SWEEP_MODE_BRAKE, cooldown=0),
        _sweep_status_row(cooldown=3601),
        _sweep_status_row(tracked=65),
        _sweep_status_row(tracked=1, active_brakes=2),
        _sweep_status_row(sources=("203.0.113.5",),
                          slots_override=((4, b"\x00" * 16, 0),) + ((0, b"\x00" * 16, 0),) * 7),
        _sweep_status_row(sources=("203.0.113.5", "203.0.113.5")),
        _sweep_status_row(sources=("203.0.113.5",), reserved=1),
        _sweep_status_row(active=False, reserved2=1),
        _sweep_status_row(created=0),
        _sweep_status_row(created=200, updated=100),
        _sweep_status_row(slots_override=((0, b"x" + b"\x00" * 15, 0),) + ((0, b"\x00" * 16, 0),) * 7),
        _sweep_status_row(sources=("203.0.113.5",),
                          slots_override=((4, bytes([203, 0, 113, 5, 1]) + b"\x00" * 11, 0),)
                          + ((0, b"\x00" * 16, 0),) * 7),
        _sweep_status_row(sources=("203.0.113.5",),
                          slots_override=((4, bytes([203, 0, 113, 5]) + b"\x00" * 12, 1),)
                          + ((0, b"\x00" * 16, 0),) * 7),
        _sweep_status_row(sources=("224.0.0.1",),
                          slots_override=((4, bytes([224, 0, 0, 1]) + b"\x00" * 12, 0),)
                          + ((0, b"\x00" * 16, 0),) * 7),
        _sweep_status_row(sources=("255.255.255.255",),
                          slots_override=((4, b"\xff" * 4 + b"\x00" * 12, 0),)
                          + ((0, b"\x00" * 16, 0),) * 7),
        _sweep_status_row(sources=("::ffff:203.0.113.5",),
                          slots_override=((6, b"\x00" * 10 + b"\xff\xff" + bytes([203, 0, 113, 5]), 0),)
                          + ((0, b"\x00" * 16, 0),) * 7),
    )
    for raw in bad_rows:
        with pytest.raises(OSError):
            abi._decode_sweep_status(raw)


class _FakeClient(abi.WfpClient):
    def __init__(self, *, mutate: str = "", capability: int = abi.CAP_SWEEP_GUARD,
                 version: int = 0x00010700) -> None:
        super().__init__(write=True)
        self.calls: list[tuple[int, bytes, int]] = []
        self.config: dict | None = None
        self.mutate = mutate
        self.capability = capability
        self.driver_version = version

    def _current_row(self) -> bytes:
        if self.config is None:
            return _sweep_status_row(active=False)
        cfg = dict(self.config)
        if self.mutate == "ports":
            cfg["ports"] = int(cfg["ports"]) + 1
        if self.mutate == "name":
            cfg["name"] = "Other"
        return _sweep_status_row(**cfg)

    def ioctl(self, code: int, data: bytes, capacity: int = 0) -> bytes:
        self.calls.append((code, data, capacity))
        if code == abi.GET_VERSION:
            return abi.VERSION.pack(
                abi.VERSION.size, abi.ABI, self.driver_version, abi.MAX_RULES,
                abi.READY | abi.CAP_POLICY | abi.CAP_EVENTS | abi.CAP_LEASES |
                abi.CAP_FLOW_EVICT | abi.CAP_LOCKDOWN | abi.CAP_EGRESS_GUARD |
                self.capability, 0)
        if code == abi.SET_SWEEP_GUARD:
            assert capacity == 448
            (size, version, mode, flags, window, conn, ports, cooldown,
             allow_count, reserved) = struct.unpack_from("<10I", data, 0)
            assert (size, version, reserved) == (360, abi.ABI, 0)
            slots = [abi.SWEEP_SOURCE.unpack_from(data, 40 + 24 * i) for i in range(8)]
            assert all(slot == (0, b"\x00" * 16, 0) for slot in slots[allow_count:])
            label = data[232:360].decode("utf-16-le").split("\x00", 1)[0]
            if mode == 0:
                self.config = None
            else:
                sources = []
                for family, address, slot_reserved in slots[:allow_count]:
                    sources.append(abi._sweep_source_text(family, address, slot_reserved))
                self.config = {
                    "mode": mode, "flags": flags, "window": window, "conn": conn,
                    "ports": ports, "cooldown": cooldown,
                    "sources": tuple(sources), "name": label,
                }
            return self._current_row()
        if code == abi.GET_SWEEP_GUARD:
            assert capacity == 448
            return self._current_row()
        if code == abi.CLEAR_SWEEP_GUARD:
            self.config = None
            return b""
        raise AssertionError(code)


def test_client_sweep_guard_roundtrip_and_validation() -> None:
    client = _FakeClient()
    version = client.version()
    caps = version["capabilities"]
    assert version["version"] == "1.7.0"
    assert caps["sweep_guard"] is True
    assert caps["sweep_guard_sources"] == abi.MAX_SWEEP_SOURCES
    assert caps["sweep_guard_allow_sources"] == abi.MAX_SWEEP_ALLOW_SOURCES
    assert caps["sweep_guard_ports"] == abi.MAX_SWEEP_PORTS
    assert caps["sweep_guard_evict"] is True

    status = client.set_sweep_guard(
        mode="brake", window_seconds=5, connection_threshold=12,
        port_threshold=4, cooldown_seconds=20,
        allow_sources=["203.0.113.5", "::ffff:198.51.100.7", "2001:db8::1"],
        evict=True, name="入站守卫")
    assert status["active"] is True and status["mode"] == "brake"
    assert status["evict"] is True and status["window_seconds"] == 5
    assert status["connection_threshold"] == 12 and status["port_threshold"] == 4
    assert status["cooldown_seconds"] == 20
    assert status["allow_sources"] == ["203.0.113.5", "198.51.100.7", "2001:db8::1"]
    assert status["name"] == "入站守卫"
    assert client.calls[-1][0] == abi.SET_SWEEP_GUARD
    assert client.calls[-1][2] == 448
    assert client.sweep_guard()["mode"] == "brake"
    client.clear_sweep_guard()
    assert client.calls[-1][0] == abi.CLEAR_SWEEP_GUARD
    assert client.sweep_guard()["active"] is False
    client.set_sweep_guard(mode="monitor", window_seconds=10,
                           connection_threshold=64, port_threshold=12,
                           cooldown_seconds=0)
    assert client.sweep_guard()["mode"] == "monitor"
    off = client.set_sweep_guard(mode="off")
    assert off["active"] is False
    assert client.calls[-2][0] == abi.CLEAR_SWEEP_GUARD
    assert client.calls[-1][0] == abi.GET_SWEEP_GUARD

    for kwargs in (
        {"mode": "deny"}, {"mode": 1}, {"window_seconds": 0},
        {"window_seconds": 61}, {"window_seconds": True},
        {"connection_threshold": 0}, {"connection_threshold": 4097},
        {"port_threshold": 0}, {"port_threshold": 17},
        {"mode": "brake", "cooldown_seconds": 0}, {"cooldown_seconds": 3601},
        {"evict": 1}, {"allow_sources": "203.0.113.5"},
        {"allow_sources": ["bad"]}, {"allow_sources": ["0.0.0.0"]},
        {"allow_sources": ["::"]}, {"allow_sources": ["224.0.0.1"]},
        {"allow_sources": ["255.255.255.255"]}, {"allow_sources": ["ff02::1"]},
        {"allow_sources": ["203.0.113.5/32"]},
        {"allow_sources": ["fe80::1%eth0"]},
        {"allow_sources": ["203.0.113.5", "::ffff:203.0.113.5"]},
        {"allow_sources": [f"203.0.113.{i}" for i in range(1, 10)]},
        {"name": "bad\x00name"}, {"name": "x" * 64}, {"name": "😀" * 32},
        {"name": "\ud800"}, {"name": 5},
    ):
        with pytest.raises(ValueError):
            client.set_sweep_guard(**kwargs)  # type: ignore[arg-type]
    for mutate in ("ports", "name"):
        with pytest.raises(OSError):
            _FakeClient(mutate=mutate).set_sweep_guard()


def test_backend_sweep_guard_enable_status_release_and_validation(monkeypatch) -> None:
    state = {"active": False}

    class BackendClient:
        def __init__(self, *, write: bool = False) -> None:
            self.write = write

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return None

        def version(self) -> dict:
            return {"ready": True, "engine_status": "0x00000000", "version": "1.7.0",
                    "capabilities": {"lockdown": True, "egress_guard": True,
                                     "sweep_guard": True}}

        def set_sweep_guard(self, **kwargs) -> dict:
            assert kwargs["name"] == "Inbound-Sweep-Guard"
            assert kwargs["mode"] == "brake" and kwargs["evict"] is True
            assert kwargs["allow_sources"] == ["203.0.113.5", "2001:db8::1"]
            state["active"] = True
            return abi._decode_sweep_status(_sweep_status_row(
                mode=abi.SWEEP_MODE_BRAKE, flags=abi.SWEEP_FLAG_EVICT,
                window=kwargs["window_seconds"],
                conn=kwargs["connection_threshold"],
                ports=kwargs["port_threshold"],
                cooldown=kwargs["cooldown_seconds"],
                sources=tuple(kwargs["allow_sources"]),
                name=kwargs["name"]))

        def sweep_guard(self) -> dict:
            return abi._decode_sweep_status(_sweep_status_row(active=state["active"]))

        def clear_sweep_guard(self) -> None:
            state["active"] = False

    monkeypatch.setattr(wfp_backend.abi, "WfpClient", BackendClient)
    enabled = wfp_backend.enable_sweep_guard(
        mode="brake", window_seconds=15, connection_threshold=20,
        port_threshold=5, cooldown_seconds=30,
        allow_sources=["203.0.113.5", "2001:db8::1"], evict=True)
    assert enabled["ok"] is True and enabled["mode"] == "kernel_sweep_guard"
    assert enabled["sweep_guard"]["active"] is True
    assert enabled["sweep_guard"]["mode"] == "brake"
    assert wfp_backend.sweep_guard_status()["sweep_guard"]["active"] is True
    off = wfp_backend.enable_sweep_guard(mode="off")
    assert off["ok"] is True and off["released"] is True
    assert off["sweep_guard"]["active"] is False
    assert wfp_backend.release_sweep_guard()["released"] is True

    assert wfp_backend.enable_sweep_guard(mode="deny")["ok"] is False
    assert wfp_backend.enable_sweep_guard(window_seconds=0)["ok"] is False
    assert wfp_backend.enable_sweep_guard(window_seconds=61)["ok"] is False
    assert wfp_backend.enable_sweep_guard(connection_threshold=0)["ok"] is False
    assert wfp_backend.enable_sweep_guard(connection_threshold=4097)["ok"] is False
    assert wfp_backend.enable_sweep_guard(port_threshold=0)["ok"] is False
    assert wfp_backend.enable_sweep_guard(port_threshold=17)["ok"] is False
    assert wfp_backend.enable_sweep_guard(mode="brake", cooldown_seconds=0)["ok"] is False
    assert wfp_backend.enable_sweep_guard(cooldown_seconds=3601)["ok"] is False
    assert wfp_backend.enable_sweep_guard(evict=1)["ok"] is False
    assert wfp_backend.enable_sweep_guard(allow_sources="203.0.113.5")["ok"] is False
    assert wfp_backend.enable_sweep_guard(allow_sources=["0.0.0.0"])["ok"] is False
    assert wfp_backend.enable_sweep_guard(allow_sources=["224.0.0.1"])["ok"] is False
    assert wfp_backend.enable_sweep_guard(allow_sources=["255.255.255.255"])["ok"] is False
    assert wfp_backend.enable_sweep_guard(allow_sources=["ff02::1"])["ok"] is False
    assert wfp_backend.enable_sweep_guard(
        allow_sources=["203.0.113.5", "::ffff:203.0.113.5"])["ok"] is False
    assert wfp_backend.enable_sweep_guard(
        allow_sources=[f"203.0.113.{i}" for i in range(1, 10)])["ok"] is False
    assert wfp_backend.enable_sweep_guard(name="bad\x00name")["ok"] is False
    assert wfp_backend.enable_sweep_guard(name="x" * 64)["ok"] is False
    assert wfp_backend.enable_sweep_guard(name="😀" * 32)["ok"] is False
    assert wfp_backend.enable_sweep_guard(name="\ud800")["ok"] is False
    assert wfp_backend.enable_egress_guard(name="\ud800")["ok"] is False
    assert wfp_backend.enable_lockdown(0, [4], "\ud800")["ok"] is False


def test_backend_sweep_guard_rejects_old_driver(monkeypatch) -> None:
    class OldClient:
        def __init__(self, *, write: bool = False) -> None:
            self.write = write

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return None

        def version(self) -> dict:
            return {"ready": True, "engine_status": "0x00000000", "version": "1.6.0",
                    "capabilities": {"lockdown": True, "egress_guard": True,
                                     "sweep_guard": False}}

        def sweep_guard(self):
            raise AssertionError("must not call")

        def set_sweep_guard(self, **_kwargs):
            raise AssertionError("must not call")

        def clear_sweep_guard(self):
            raise AssertionError("must not call")

    monkeypatch.setattr(wfp_backend.abi, "WfpClient", OldClient)
    for result in (wfp_backend.sweep_guard_status(),
                   wfp_backend.enable_sweep_guard(),
                   wfp_backend.release_sweep_guard()):
        assert result["ok"] is False and result["unsupported"] is True
        assert "1.7.0" in result["error"]


def _sweep_event(*, action: str = "block", flags: int = abi.EVENT_FLAG_SWEEP,
                 rule_flags: int = abi.ENABLED | abi.RULE_FLAG_SWEEP) -> dict:
    raw = abi.EVENT.pack(
        abi.EVENT.size, abi.SWEEP_ID, flags, abi.DIRECTIONS["inbound"], 2, 4,
        abi.PROTOCOLS["TCP"], 23, 133000000000000000, 4,
        bytes([192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        bytes([203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        3389, 51234, 0, 0, b"\x00" * 128, rule_flags)
    event = abi.decode_event(raw)
    event["action"] = action
    return event


def test_sweep_event_audit_and_scenario_integration() -> None:
    assert abi.decode_event(abi.EVENT.pack(
        abi.EVENT.size, abi.SWEEP_ID, abi.EVENT_FLAG_SWEEP, abi.DIRECTIONS["inbound"],
        1, 4, abi.PROTOCOLS["TCP"], 1, 133000000000000000, 0,
        b"\x00" * 16, bytes([203, 0, 113, 9]) + b"\x00" * 12, 80, 1, 0, 0,
        b"\x00" * 128, abi.ENABLED | abi.RULE_FLAG_SWEEP))["sweep"] is True

    monitor = WfpEventTracker.format_audit(_sweep_event(action="permit"))
    assert monitor["action"] == "wfp_inbound_sweep"
    assert monitor["verdict"] == "suspicious"
    assert monitor["signal"] == "network.wfp_inbound_sweep"
    assert monitor["extra"]["inbound_sweep"] is True
    assert monitor["extra"]["sweep_monitor"] is True
    assert monitor["extra"]["sweep_id"] == abi.SWEEP_ID
    assert monitor["extra"]["rule"] == f"wfp.sweep.{abi.SWEEP_ID}"
    assert monitor["signal_payload"]["source"] == "wfp_sweep"
    assert "仅告警，未阻断" in monitor["detail"]
    assert f"入站守卫 #{abi.SWEEP_ID}" in monitor["detail"]

    brake = WfpEventTracker.format_audit(_sweep_event(action="block"))
    assert brake["action"] == "wfp_blocked"
    assert brake["verdict"] == "high"
    assert brake["signal"] == "network.wfp_inbound_blocked"
    assert brake["extra"]["sweep_monitor"] is False
    assert brake["signal_payload"]["source"] == "wfp_sweep"
    assert "入站扫描守卫刹车阻断" in brake["detail"]

    evicted = WfpEventTracker.format_audit(_sweep_event(
        action="block", flags=abi.EVENT_FLAG_SWEEP | abi.EVENT_FLAG_FLOW_EVICTED))
    assert evicted["extra"]["flow_evicted"] is True
    assert evicted["signal_payload"]["flow_evicted"] is True
    assert "刹车追断已建立连接" in evicted["detail"]

    from dreamav.guard.correlator import BehaviorCorrelator

    for audit in (monitor, brake):
        hits = []
        correlator = BehaviorCorrelator(hits.append)
        assert correlator.observe_signal(
            "network", audit["signal"], **audit["signal_payload"]) is False
        assert correlator.observe_signal(
            "file", "malicious", path=r"C:\Temp\scanner.exe", detail="AMSI 命中") is True
        assert hits[-1].rule_id == "scenario.inbound_sweep_chain"
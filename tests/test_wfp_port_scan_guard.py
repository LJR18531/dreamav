from __future__ import annotations

import struct
from pathlib import Path

import pytest

from dreamav.guard.wfp_events import WfpEventTracker
from dreamav.network import wfp_backend
from dreamav.network import wfp_client as abi


def _scan_status_row(*, active: bool = True, mode: int = abi.PORT_SCAN_MODE_MONITOR,
                     flags: int = 0, window: int = 10, hosts: int = 8,
                     ports: int = 16, cooldown: int = 60,
                     pids: tuple[int, ...] = (), tracked: int = 1,
                     active_brakes: int = 0, trip_events: int = 0,
                     created: int = 133000000000000000,
                     updated: int | None = None, observed: int = 3, trips: int = 0,
                     brakes: int = 0, blocked: int = 0, evicted: int = 0,
                     failed: int = 0, dropped: int = 0, name: str = "Scan",
                     reserved: int = 0, reserved2: int = 0,
                     size: int = 384, abi_version: int = abi.ABI) -> bytes:
    if not active:
        mode = 0
        flags = window = hosts = ports = cooldown = 0
        pids = ()
        tracked = active_brakes = trip_events = 0
        created = updated = observed = trips = brakes = blocked = evicted = 0
        failed = dropped = 0
        name = ""
    if updated is None:
        updated = created
    padded = list(pids) + [0] * (abi.MAX_PORT_SCAN_ALLOW_PIDS - len(pids))
    label = name.encode("utf-16-le").ljust(128, b"\x00")
    return abi.PORT_SCAN_STATUS.pack(
        size, abi_version, mode, flags, window, hosts, ports, cooldown, len(pids),
        tracked, active_brakes, trip_events, created, updated, observed, trips, brakes,
        blocked, evicted, failed, dropped, *padded, label, reserved, reserved2)


def test_abi_layout_and_decode_port_scan_status() -> None:
    assert abi.PORT_SCAN_CONFIG.size == 296
    assert abi.PORT_SCAN_STATUS.size == 384
    assert abi.SET_PORT_SCAN_GUARD == 0x12A054
    assert abi.GET_PORT_SCAN_GUARD == 0x126058
    assert abi.CLEAR_PORT_SCAN_GUARD == 0x12A05C

    inactive = abi._decode_port_scan_status(_scan_status_row(active=False))
    assert inactive["active"] is False and inactive["mode"] == "off"
    assert inactive["allow_process_ids"] == [] and inactive["created"] == ""
    dirty_off = bytearray(_scan_status_row(active=False))
    dirty_off[248] = ord("X")
    with pytest.raises(OSError):
        abi._decode_port_scan_status(bytes(dirty_off))

    active = abi._decode_port_scan_status(_scan_status_row(
        mode=abi.PORT_SCAN_MODE_BRAKE, flags=abi.PORT_SCAN_FLAG_EVICT, window=20,
        hosts=6, ports=12, cooldown=45, pids=(4, 100), tracked=2, active_brakes=1,
        trip_events=3, observed=99, trips=2, brakes=1, blocked=7, evicted=2,
        failed=1, dropped=0, name="端口扫描守卫"))
    assert active["active"] is True and active["mode"] == "brake"
    assert active["evict"] is True and active["window_seconds"] == 20
    assert active["host_threshold"] == 6 and active["port_threshold"] == 12
    assert active["cooldown_seconds"] == 45
    assert active["allow_process_ids"] == [4, 100]
    assert active["name"] == "端口扫描守卫"
    assert active["observed_outbound"] == 99 and active["trips"] == 2
    assert active["brakes"] == 1 and active["blocked"] == 7
    assert active["evicted"] == 2 and active["failed"] == 1
    assert active["created_unix"] > 0 and active["updated_unix"] == active["created_unix"]

    too_many_allow = bytearray(_scan_status_row(active=True))
    struct.pack_into("<I", too_many_allow, 32, abi.MAX_PORT_SCAN_ALLOW_PIDS + 1)
    bad_rows = (
        _scan_status_row()[:-1],
        _scan_status_row(size=383),
        _scan_status_row(abi_version=1),
        _scan_status_row(mode=3),
        _scan_status_row(flags=2),
        _scan_status_row(window=0),
        _scan_status_row(window=61),
        _scan_status_row(hosts=0),
        _scan_status_row(hosts=17),
        _scan_status_row(ports=0),
        _scan_status_row(ports=33),
        _scan_status_row(mode=abi.PORT_SCAN_MODE_BRAKE, cooldown=0),
        _scan_status_row(cooldown=3601),
        _scan_status_row(tracked=65),
        _scan_status_row(tracked=1, active_brakes=2),
        _scan_status_row(pids=(4, 4)),
        _scan_status_row(pids=(0,)),
        _scan_status_row(pids=(1 << 32,)),
        _scan_status_row(reserved=1),
        _scan_status_row(active=False, reserved2=1),
        _scan_status_row(created=0),
        _scan_status_row(created=200, updated=100),
        bytes(too_many_allow),
    )
    for raw in bad_rows:
        with pytest.raises(OSError):
            abi._decode_port_scan_status(raw)


class _FakeClient(abi.WfpClient):
    def __init__(self, *, mutate: str = "", capability: int = abi.CAP_PORT_SCAN_GUARD,
                 version: int = 0x00010800) -> None:
        super().__init__(write=True)
        self.calls: list[tuple[int, bytes, int]] = []
        self.config: dict | None = None
        self.mutate = mutate
        self.capability = capability
        self.driver_version = version

    def _current_row(self) -> bytes:
        if self.config is None:
            return _scan_status_row(active=False)
        cfg = dict(self.config)
        if self.mutate == "ports":
            cfg["ports"] = int(cfg["ports"]) + 1
        if self.mutate == "name":
            cfg["name"] = "Other"
        if self.mutate == "flags":
            cfg["flags"] = int(cfg["flags"]) ^ 1
        if self.mutate == "pids":
            cfg["pids"] = tuple(cfg["pids"]) + (999,)
        return _scan_status_row(**cfg)

    def ioctl(self, code: int, data: bytes, capacity: int = 0) -> bytes:
        self.calls.append((code, data, capacity))
        if code == abi.GET_VERSION:
            return abi.VERSION.pack(
                abi.VERSION.size, abi.ABI, self.driver_version, abi.MAX_RULES,
                abi.READY | abi.CAP_POLICY | abi.CAP_EVENTS | abi.CAP_LEASES |
                abi.CAP_FLOW_EVICT | abi.CAP_LOCKDOWN | abi.CAP_EGRESS_GUARD |
                abi.CAP_SWEEP_GUARD | self.capability, 0)
        if code == abi.SET_PORT_SCAN_GUARD:
            assert capacity == 384
            (size, version, mode, flags, window, hosts, ports, cooldown,
             allow_count, reserved) = struct.unpack_from("<10I", data, 0)
            assert (size, version, reserved) == (296, abi.ABI, 0)
            pids = struct.unpack_from("<16Q", data, 40)
            assert all(pid == 0 for pid in pids[allow_count:])
            label = data[168:296].decode("utf-16-le").split("\x00", 1)[0]
            if mode == 0:
                self.config = None
            else:
                self.config = {
                    "active": True, "mode": mode, "flags": flags, "window": window,
                    "hosts": hosts, "ports": ports, "cooldown": cooldown,
                    "pids": tuple(pids[:allow_count]), "name": label,
                }
            return self._current_row()
        if code == abi.GET_PORT_SCAN_GUARD:
            assert capacity == 384
            return self._current_row()
        if code == abi.CLEAR_PORT_SCAN_GUARD:
            self.config = None
            return b""
        raise AssertionError(code)


def test_client_port_scan_guard_roundtrip_and_validation() -> None:
    client = _FakeClient()
    version = client.version()
    caps = version["capabilities"]
    assert version["version"] == "1.8.0"
    assert caps["port_scan_guard"] is True
    assert caps["port_scan_guard_processes"] == abi.MAX_PORT_SCAN_PROCESSES
    assert caps["port_scan_guard_allow_pids"] == abi.MAX_PORT_SCAN_ALLOW_PIDS
    assert caps["port_scan_guard_hosts"] == abi.MAX_PORT_SCAN_HOSTS
    assert caps["port_scan_guard_ports"] == abi.MAX_PORT_SCAN_PORTS
    assert caps["port_scan_guard_evict"] is True

    status = client.set_port_scan_guard(
        mode="brake", window_seconds=5, host_threshold=6, port_threshold=12,
        cooldown_seconds=20, allow_process_ids=[4, 100, 200], evict=True,
        name="端口扫描守卫")
    assert status["active"] is True and status["mode"] == "brake"
    assert status["evict"] is True and status["window_seconds"] == 5
    assert status["host_threshold"] == 6 and status["port_threshold"] == 12
    assert status["cooldown_seconds"] == 20
    assert status["allow_process_ids"] == [4, 100, 200]
    assert status["name"] == "端口扫描守卫"
    assert client.calls[-1][0] == abi.SET_PORT_SCAN_GUARD
    assert client.calls[-1][2] == 384
    assert client.port_scan_guard()["mode"] == "brake"
    client.clear_port_scan_guard()
    assert client.calls[-1][0] == abi.CLEAR_PORT_SCAN_GUARD
    assert client.port_scan_guard()["active"] is False
    client.set_port_scan_guard(mode="monitor", window_seconds=10,
                               host_threshold=8, port_threshold=16,
                               cooldown_seconds=0)
    assert client.port_scan_guard()["mode"] == "monitor"
    off = client.set_port_scan_guard(mode="off")
    assert off["active"] is False
    assert client.calls[-2][0] == abi.CLEAR_PORT_SCAN_GUARD
    assert client.calls[-1][0] == abi.GET_PORT_SCAN_GUARD

    for kwargs in (
        {"mode": "deny"}, {"mode": 1}, {"window_seconds": 0},
        {"window_seconds": 61}, {"window_seconds": True},
        {"host_threshold": 0}, {"host_threshold": 17},
        {"host_threshold": True}, {"port_threshold": 0}, {"port_threshold": 33},
        {"port_threshold": True}, {"mode": "brake", "cooldown_seconds": 0},
        {"cooldown_seconds": 3601}, {"evict": 1},
        {"allow_process_ids": "4"}, {"allow_process_ids": [0]},
        {"allow_process_ids": [4, 4]},
        {"allow_process_ids": list(range(1, 18))},
        {"name": "bad\x00name"}, {"name": "x" * 64}, {"name": "😀" * 32},
        {"name": "\ud800"}, {"name": 5},
    ):
        with pytest.raises(ValueError):
            client.set_port_scan_guard(**kwargs)  # type: ignore[arg-type]
    for mutate in ("ports", "name", "flags", "pids"):
        with pytest.raises(OSError):
            _FakeClient(mutate=mutate).set_port_scan_guard()


def test_backend_port_scan_guard_enable_status_release_and_validation(monkeypatch) -> None:
    state = {"active": False}

    class BackendClient:
        def __init__(self, *, write: bool = False) -> None:
            self.write = write

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return None

        def version(self) -> dict:
            return {"ready": True, "engine_status": "0x00000000", "version": "1.8.0",
                    "capabilities": {"lockdown": True, "egress_guard": True,
                                     "sweep_guard": True, "port_scan_guard": True}}

        def set_port_scan_guard(self, **kwargs) -> dict:
            assert kwargs["name"] == "Port-Scan-Guard"
            assert kwargs["mode"] == "brake" and kwargs["evict"] is True
            assert kwargs["allow_process_ids"] == [4, 100]
            state["active"] = True
            return abi._decode_port_scan_status(_scan_status_row(
                active=True, mode=abi.PORT_SCAN_MODE_BRAKE,
                flags=abi.PORT_SCAN_FLAG_EVICT,
                window=kwargs["window_seconds"], hosts=kwargs["host_threshold"],
                ports=kwargs["port_threshold"],
                cooldown=kwargs["cooldown_seconds"],
                pids=tuple(kwargs["allow_process_ids"]), name=kwargs["name"]))

        def port_scan_guard(self) -> dict:
            return abi._decode_port_scan_status(_scan_status_row(active=state["active"]))

        def clear_port_scan_guard(self) -> None:
            state["active"] = False

    monkeypatch.setattr(wfp_backend.abi, "WfpClient", BackendClient)
    enabled = wfp_backend.enable_port_scan_guard(
        mode="brake", window_seconds=15, host_threshold=5, port_threshold=9,
        cooldown_seconds=30, allow_process_ids=[4, 100], evict=True)
    assert enabled["ok"] is True and enabled["mode"] == "kernel_port_scan_guard"
    assert enabled["port_scan_guard"]["active"] is True
    assert enabled["port_scan_guard"]["mode"] == "brake"
    assert wfp_backend.port_scan_guard_status()["port_scan_guard"]["active"] is True
    off = wfp_backend.enable_port_scan_guard(mode="off")
    assert off["ok"] is True and off["released"] is True
    assert off["port_scan_guard"]["active"] is False
    assert wfp_backend.release_port_scan_guard()["released"] is True

    assert wfp_backend.enable_port_scan_guard(mode="deny")["ok"] is False
    assert wfp_backend.enable_port_scan_guard(window_seconds=0)["ok"] is False
    assert wfp_backend.enable_port_scan_guard(window_seconds=61)["ok"] is False
    assert wfp_backend.enable_port_scan_guard(host_threshold=0)["ok"] is False
    assert wfp_backend.enable_port_scan_guard(host_threshold=17)["ok"] is False
    assert wfp_backend.enable_port_scan_guard(port_threshold=0)["ok"] is False
    assert wfp_backend.enable_port_scan_guard(port_threshold=33)["ok"] is False
    assert wfp_backend.enable_port_scan_guard(mode="brake", cooldown_seconds=0)["ok"] is False
    assert wfp_backend.enable_port_scan_guard(cooldown_seconds=3601)["ok"] is False
    assert wfp_backend.enable_port_scan_guard(evict=1)["ok"] is False
    assert wfp_backend.enable_port_scan_guard(allow_process_ids="4")["ok"] is False
    assert wfp_backend.enable_port_scan_guard(allow_process_ids=[0])["ok"] is False
    assert wfp_backend.enable_port_scan_guard(allow_process_ids=[4, 4])["ok"] is False
    assert wfp_backend.enable_port_scan_guard(
        allow_process_ids=list(range(1, 18)))["ok"] is False
    assert wfp_backend.enable_port_scan_guard(name="bad\x00name")["ok"] is False
    assert wfp_backend.enable_port_scan_guard(name="x" * 64)["ok"] is False
    assert wfp_backend.enable_port_scan_guard(name="😀" * 32)["ok"] is False
    assert wfp_backend.enable_port_scan_guard(name="\ud800")["ok"] is False


def test_backend_port_scan_guard_rejects_old_driver(monkeypatch) -> None:
    class OldClient:
        def __init__(self, *, write: bool = False) -> None:
            self.write = write

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return None

        def version(self) -> dict:
            return {"ready": True, "engine_status": "0x00000000", "version": "1.7.0",
                    "capabilities": {"lockdown": True, "egress_guard": True,
                                     "sweep_guard": True, "port_scan_guard": False}}

        def port_scan_guard(self):
            raise AssertionError("must not call")

        def set_port_scan_guard(self, **_kwargs):
            raise AssertionError("must not call")

        def clear_port_scan_guard(self):
            raise AssertionError("must not call")

    monkeypatch.setattr(wfp_backend.abi, "WfpClient", OldClient)
    for result in (wfp_backend.port_scan_guard_status(),
                   wfp_backend.enable_port_scan_guard(),
                   wfp_backend.release_port_scan_guard()):
        assert result["ok"] is False and result["unsupported"] is True
        assert "1.8.0" in result["error"]


def _port_scan_event(*, action: str = "block",
                     flags: int = abi.EVENT_FLAG_PORT_SCAN,
                     rule_flags: int = abi.ENABLED | abi.RULE_FLAG_PORT_SCAN) -> dict:
    raw = abi.EVENT.pack(
        abi.EVENT.size, abi.PORT_SCAN_ID, flags, abi.DIRECTIONS["outbound"], 2, 4,
        abi.PROTOCOLS["TCP"], 41, 133000000000000000, 4,
        bytes([192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        bytes([203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        51234, 445, 0, 0, b"\x00" * 128, rule_flags)
    event = abi.decode_event(raw)
    event["action"] = action
    return event


def test_port_scan_event_audit_and_scenario_integration() -> None:
    decoded = abi.decode_event(abi.EVENT.pack(
        abi.EVENT.size, abi.PORT_SCAN_ID, abi.EVENT_FLAG_PORT_SCAN,
        abi.DIRECTIONS["outbound"], 1, 4, abi.PROTOCOLS["TCP"], 1,
        133000000000000000, 0, b"\x00" * 16,
        bytes([203, 0, 113, 9]) + b"\x00" * 12, 51234, 22, 0, 0,
        b"\x00" * 128, abi.ENABLED | abi.RULE_FLAG_PORT_SCAN))
    assert decoded["port_scan"] is True and decoded["rule_port_scan"] is True
    assert decoded["velocity"] is False and decoded["sweep"] is False

    monitor = WfpEventTracker.format_audit(_port_scan_event(action="permit"))
    assert monitor["action"] == "wfp_outbound_scan"
    assert monitor["verdict"] == "suspicious"
    assert monitor["signal"] == "network.wfp_outbound_scan"
    assert monitor["extra"]["outbound_port_scan"] is True
    assert monitor["extra"]["port_scan_monitor"] is True
    assert monitor["extra"]["port_scan_id"] == abi.PORT_SCAN_ID
    assert monitor["extra"]["rule"] == f"wfp.port_scan.{abi.PORT_SCAN_ID}"
    assert monitor["signal_payload"]["source"] == "wfp_port_scan"
    assert "仅告警，未阻断" in monitor["detail"]
    assert f"端口扫描守卫 #{abi.PORT_SCAN_ID}" in monitor["detail"]

    brake = WfpEventTracker.format_audit(_port_scan_event(action="block"))
    assert brake["action"] == "wfp_blocked"
    assert brake["verdict"] == "high"
    assert brake["signal"] == "network.wfp_outbound_port_scan_blocked"
    assert brake["extra"]["port_scan_monitor"] is False
    assert brake["signal_payload"]["source"] == "wfp_port_scan"
    assert "出站端口扫描守卫刹车阻断" in brake["detail"]

    evicted = WfpEventTracker.format_audit(_port_scan_event(
        action="block", flags=abi.EVENT_FLAG_PORT_SCAN | abi.EVENT_FLAG_FLOW_EVICTED))
    assert evicted["extra"]["flow_evicted"] is True
    assert evicted["signal_payload"]["flow_evicted"] is True
    assert "出站端口扫描守卫刹车追断已建立连接" in evicted["detail"]

    from dreamav.guard.correlator import BehaviorCorrelator

    for audit in (monitor, brake, evicted):
        hits = []
        correlator = BehaviorCorrelator(hits.append)
        assert correlator.observe_signal(
            "network", audit["signal"], **audit["signal_payload"]) is False
        assert correlator.observe_signal(
            "file", "malicious", path=r"C:\Temp\scanner.exe", detail="AMSI 命中") is True
        assert hits[-1].rule_id == "scenario.outbound_scan_chain"


def test_driver_source_wires_port_scan_guard_hot_path() -> None:
    root = Path(__file__).resolve().parents[1] / "driver" / "DreamAVWfp"
    header = (root / "dreamav_wfp_abi.h").read_text(encoding="utf-8")
    source = (root / "Driver.c").read_text(encoding="utf-8")
    version_line = next(line for line in header.splitlines()
                        if line.startswith("#define DREAMAV_WFP_DRIVER_VERSION "))
    version = int(version_line.split()[-1].rstrip("uU"), 16)
    assert version >= 0x00010800
    assert "DREAMAV_WFP_CAP_PORT_SCAN_GUARD 256u" in header
    assert "DREAMAV_WFP_SET_PORT_SCAN_GUARD" in header
    assert "DREAMAV_WFP_PORT_SCAN_GUARD_CONFIG" in header
    assert "PortScanGuardEvaluate(pid, hostFamily, hostAddress, remotePort" in source
    assert "PortScanRemovePid(pid);" in source
    assert "DREAMAV_WFP_CAP_PORT_SCAN_GUARD" in source
    assert "EvictFlowsForPid(pid, decision.Epoch, FALSE)" in source
    assert "EvictFlowsForPid(pid, scan.Epoch, TRUE)" in source
from __future__ import annotations

import ipaddress
import struct
from datetime import datetime, timezone

import pytest

from dreamav.network import wfp_client as abi
from dreamav.network import wfp_backend


def _event_row(*, sequence: int = 1, rule_id: int = 0x1234, direction: int = 0,
               action: int = 2, family: int = 4, protocol: int = 6,
               process_id: int = 4321, local: bytes = b"\x7f\x00\x00\x01",
               remote: bytes = b"\xcb\x00\x71\x05", local_port: int = 50000,
               remote_port: int = 443, app: bytes = b"",
               flags: int = 0, rule_flags: int = abi.ENABLED | abi.REMOTE_ADDRESS,
               time_filetime: int = 133000000000000000) -> bytes:
    local_bytes = local.ljust(16, b"\x00")
    remote_bytes = remote.ljust(16, b"\x00")
    app_bytes = app[:abi.EVENT_APP_ID_BYTES].ljust(abi.EVENT_APP_ID_BYTES, b"\x00")
    return abi.EVENT.pack(
        abi.EVENT.size, rule_id, flags, direction, action, family, protocol,
        sequence, time_filetime, process_id, local_bytes, remote_bytes,
        local_port, remote_port, len(app), len(app), app_bytes, rule_flags)


def test_event_struct_layout_matches_driver_abi() -> None:
    assert abi.EVENT.size == 216
    assert abi.EVENT_HEADER.size == 48
    assert abi.EVENT_QUERY.size == 24
    assert abi.GET_EVENTS == 0x126014
    assert abi.CLEAR_EVENTS == 0x12A018
    assert abi.LEASE_CREATE.size == 1200
    assert abi.LEASE_CONTROL.size == 16
    assert abi.LEASE_RESPONSE.size == 32
    assert abi.LEASE_HEADER.size == 24
    assert abi.LEASE_INFO.size == 320
    assert abi.CONTAIN_LEASE == 0x12A01C
    assert abi.GET_LEASES == 0x126020
    assert abi.RELEASE_LEASE == 0x12A024
    assert abi.RENEW_LEASE == 0x12A028
    assert abi.GET_FLOW_STATS == 0x12602C
    assert abi.FLOW_STATS.size == 56
    assert abi.MAX_TRACKED_FLOWS == 256
    assert abi.CAP_FLOW_EVICT == 16
    assert abi.EVENT_FLAG_FLOW_EVICTED == 4
    assert abi.MAX_LEASES == 32
    assert abi.LEASE_TTL_MAX == 86400
    assert abi.RULE_FLAG_LEASE == 0x40
    assert abi.CAP_LOCKDOWN == 32
    assert abi.EVENT_FLAG_LOCKDOWN == 8
    assert abi.RULE_FLAG_LOCKDOWN == 0x80
    assert abi.LOCKDOWN_CREATE.size == 208
    assert abi.LOCKDOWN_STATUS.size == 256
    assert abi.SET_LOCKDOWN == 0x12A030
    assert abi.GET_LOCKDOWN == 0x126034
    assert abi.CLEAR_LOCKDOWN == 0x12A038
    assert abi.MAX_LOCKDOWN_ALLOW_PIDS == 8
    assert abi.CAP_EGRESS_GUARD == 64
    assert abi.CAP_SWEEP_GUARD == 128
    assert abi.EVENT_FLAG_VELOCITY == 16
    assert abi.EVENT_FLAG_SWEEP == 32
    assert abi.RULE_FLAG_VELOCITY == 0x100
    assert abi.RULE_FLAG_SWEEP == 0x200
    assert abi.VELOCITY_ID == 0x4E480000
    assert abi.SWEEP_ID == 0x4E490000


def test_decode_event_formats_ipv4_ipv6_appid_and_time() -> None:
    app = r"C:\Users\x\AppData\Local\Temp\bad.exe".encode("utf-16-le")
    raw = _event_row(sequence=7, app=app, flags=abi.EVENT_FLAG_LOOPBACK,
                     rule_flags=abi.ENABLED | abi.REMOTE_ADDRESS | abi.NETWORK_POLICY,
                     time_filetime=133000000000000000)
    event = abi.decode_event(raw)
    assert event["sequence"] == 7
    assert event["direction"] == "outbound"
    assert event["action"] == "BLOCK"
    assert event["protocol"] == "TCP"
    assert event["family"] == 4
    assert event["local_address"] == "127.0.0.1"
    assert event["remote_address"] == "203.0.113.5"
    assert (event["local_port"], event["remote_port"]) == (50000, 443)
    assert event["process_id"] == 4321
    assert event["loopback"] is True
    assert event["app_id"] == r"C:\Users\x\AppData\Local\Temp\bad.exe"
    assert event["rule_network_policy"] is True
    expected = (133000000000000000 - abi.FILETIME_EPOCH_DELTA) / 10_000_000
    assert event["time_unix"] == pytest.approx(expected)
    assert event["time"] == datetime.fromtimestamp(expected, tz=timezone.utc).isoformat()

    v6 = ipaddress.IPv6Address("2001:db8::1").packed
    v6_remote = ipaddress.IPv6Address("2001:db8::2").packed
    event6 = abi.decode_event(_event_row(family=6, local=v6, remote=v6_remote,
                                         flags=abi.EVENT_FLAG_V4_MAPPED,
                                         app=b"\x00\x01\xff\xfe"))
    assert event6["local_address"] == "2001:db8::1"
    assert event6["remote_address"] == "2001:db8::2"
    assert event6["ipv4_mapped"] is True
    assert event6["app_id"].startswith("0x0001fffe")
    assert event6["rule_lease"] is False

    lease_event = abi.decode_event(_event_row(
        rule_flags=abi.ENABLED | abi.RULE_FLAG_LEASE, rule_id=abi.LEASE_ID_START))
    assert lease_event["rule_lease"] is True
    assert lease_event["rule_network_policy"] is False
    assert lease_event["flow_evicted"] is False

    evicted_event = abi.decode_event(_event_row(
        rule_flags=abi.ENABLED | abi.RULE_FLAG_LEASE, rule_id=abi.LEASE_ID_START,
        flags=abi.EVENT_FLAG_FLOW_EVICTED))
    assert evicted_event["flow_evicted"] is True
    assert evicted_event["rule_lease"] is True


def test_decode_event_rejects_corrupt_record() -> None:
    with pytest.raises(OSError):
        abi.decode_event(b"\x00" * 8)
    bad = bytearray(_event_row())
    struct.pack_into("<I", bad, 0, 123)
    with pytest.raises(OSError):
        abi.decode_event(bytes(bad))


class _FakeDevice:
    def __init__(self, response: bytes) -> None:
        self.response = response
        self.calls: list[tuple[int, bytes, int]] = []

    def ioctl(self, code: int, data: bytes, capacity: int = 0) -> bytes:
        self.calls.append((code, data, capacity))
        return self.response


def test_client_events_parses_header_and_validates_cursor() -> None:
    events = [_event_row(sequence=1), _event_row(sequence=2, rule_id=0x99)]
    header = abi.EVENT_HEADER.pack(
        abi.EVENT_HEADER.size, abi.ABI, len(events), abi.MAX_EVENTS,
        1, 3, 1, 4)
    client = _FakeDevice(header + b"".join(events))
    result = abi.WfpClient.events(client, after_sequence=0, max_count=8)
    code, data, capacity = client.calls[0]
    assert code == abi.GET_EVENTS
    assert capacity == abi.EVENT_HEADER.size + abi.MAX_EVENTS * abi.EVENT.size
    size, version, after, limit, reserved = abi.EVENT_QUERY.unpack(data)
    assert (size, version, after, limit, reserved) == (
        abi.EVENT_QUERY.size, abi.ABI, 0, 8, 0)
    assert result["count"] == 2
    assert result["next_sequence"] == 3
    assert result["dropped"] == 4
    assert [item["sequence"] for item in result["events"]] == [1, 2]

    # 响应中的事件序列必须严格递增且大于 AfterSequence
    bad_header = abi.EVENT_HEADER.pack(
        abi.EVENT_HEADER.size, abi.ABI, 2, abi.MAX_EVENTS, 0, 3, 1, 0)
    bad_client = _FakeDevice(bad_header + _event_row(sequence=0) + _event_row(sequence=2))
    with pytest.raises(OSError):
        abi.WfpClient.events(bad_client, after_sequence=0)
    with pytest.raises(ValueError):
        abi.WfpClient.events(client, max_count=abi.MAX_EVENTS + 1)


def test_client_version_reports_events_capability_and_clear_events() -> None:
    class VersionClient(abi.WfpClient):
        def __init__(self, flags: int) -> None:
            super().__init__()
            self.flags = flags
            self.calls: list[tuple[int, bytes]] = []

        def ioctl(self, code: int, data: bytes, capacity: int = 0) -> bytes:
            self.calls.append((code, data))
            if code == abi.GET_VERSION:
                return abi.VERSION.pack(
                    abi.VERSION.size, abi.ABI, 0x00010201, abi.MAX_RULES,
                    self.flags, 0)
            if code == abi.CLEAR_EVENTS:
                return b""
            raise AssertionError(code)

    client = VersionClient(abi.READY | abi.CAP_POLICY | abi.CAP_EVENTS)
    version = client.version()
    assert version["version"] == "1.2.1"
    assert version["capabilities"] == {
        "default_deny": True, "cidr": True, "events": True,
        "event_capacity": abi.MAX_EVENTS, "leases": False,
        "lease_capacity": 0, "lease_ttl_max": 0,
        "flow_eviction": False, "flow_capacity": 0,
        "lockdown": False, "lockdown_allow_pids": 0,
        "egress_guard": False, "egress_guard_buckets": 0,
        "egress_guard_allow_pids": 0, "egress_guard_evict": False,
        "sweep_guard": False, "sweep_guard_sources": 0,
        "sweep_guard_allow_sources": 0, "sweep_guard_ports": 0,
        "sweep_guard_evict": False,
        "port_scan_guard": False, "port_scan_guard_processes": 0,
        "port_scan_guard_allow_pids": 0, "port_scan_guard_hosts": 0,
        "port_scan_guard_ports": 0, "port_scan_guard_evict": False,
        "packet_filter": False, "policy_eviction": False,
        "loopback_policy": False,
        "url_filter": False, "url_domains": 0,
    }
    client.clear_events()
    assert client.calls[-1] == (abi.CLEAR_EVENTS, abi.REQUEST.pack(abi.REQUEST.size, abi.ABI))
    with pytest.raises(OSError):
        VersionClient(abi.READY | 4096).version()

    lease_client = VersionClient(abi.READY | abi.CAP_POLICY | abi.CAP_EVENTS | abi.CAP_LEASES)
    lease_version = lease_client.version()
    assert lease_version["capabilities"]["leases"] is True
    assert lease_version["capabilities"]["lease_capacity"] == abi.MAX_LEASES
    assert lease_version["capabilities"]["lease_ttl_max"] == abi.LEASE_TTL_MAX

    flow_client = VersionClient(abi.READY | abi.CAP_POLICY | abi.CAP_EVENTS |
                                abi.CAP_LEASES | abi.CAP_FLOW_EVICT)
    flow_version = flow_client.version()
    assert flow_version["capabilities"]["flow_eviction"] is True
    assert flow_version["capabilities"]["flow_capacity"] == abi.MAX_TRACKED_FLOWS


class _MemoryClient:
    """In-memory stand-in for wfp_backend tests (no Windows device access)."""

    generations = 10
    rows: list[bytes] = []

    def __init__(self, *, write: bool = False) -> None:
        self.write = write
        self._rows = list(type(self).rows)
        self._generation = type(self).generations

    def __enter__(self) -> _MemoryClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def version(self) -> dict:
        return {"ready": True, "engine_status": "0x00000000", "version": "1.2.1",
                "capabilities": {"default_deny": True, "cidr": True, "events": True}}

    def rules(self) -> tuple[int, list[bytes]]:
        return self._generation, list(self._rows)

    def set_rules(self, rows: list[bytes], generation: int) -> None:
        if generation != self._generation:
            error = OSError("revision mismatch")
            error.winerror = abi.ERROR_REVISION_MISMATCH
            raise error
        type(self).rows = list(rows)
        type(self).generations += 1
        self._generation = type(self).generations
        self._rows = list(rows)

    def events(self, after_sequence: int = 0, max_count: int = 0) -> dict:
        return {"events": [], "count": 0, "capacity": abi.MAX_EVENTS,
                "first_sequence": 0, "next_sequence": 1,
                "oldest_sequence": 1, "dropped": 0}

    def clear_events(self) -> None:
        return None


def test_backend_contain_process_adds_atomic_bidirectional_rules(monkeypatch) -> None:
    _MemoryClient.rows = []
    _MemoryClient.generations = 10
    monkeypatch.setattr(wfp_backend.abi, "WfpClient", _MemoryClient)
    monkeypatch.setattr(wfp_backend.abi, "driver_status", lambda: {"ready": True})
    result = wfp_backend.contain_process(process_id=4321, direction="both",
                                          name="Contain-PID")
    assert result["ok"] is True
    assert len(result["keys"]) == 2
    assert len(_MemoryClient.rows) == 2
    decoded = [abi.RULE.unpack(row) for row in _MemoryClient.rows]
    assert {parts[11] for parts in decoded} == {0, 1}  # Direction outbound/inbound
    assert all(parts[4] == 4321 for parts in decoded)  # ProcessId
    assert all(parts[12] == abi.ACTIONS["BLOCK"] for parts in decoded)
    assert all(parts[2] == 0x7FFFFFFF for parts in decoded)  # Priority
    assert all(not abi.NETWORK_ID_START <= parts[1] < abi.NETWORK_ID_LIMIT for parts in decoded)

    removed = wfp_backend.unblock(result["keys"][0])
    assert removed["ok"] is True
    assert len(_MemoryClient.rows) == 1

    invalid = wfp_backend.contain_process()
    assert invalid["ok"] is False
    assert wfp_backend.contain_process(process_id=1, direction="sideways")["ok"] is False


def test_backend_contain_process_supports_program_and_refuses_without_driver(monkeypatch) -> None:
    _MemoryClient.rows = []
    _MemoryClient.generations = 10
    monkeypatch.setattr(wfp_backend.abi, "WfpClient", _MemoryClient)
    monkeypatch.setattr(wfp_backend.abi, "driver_status", lambda: {"ready": True})
    monkeypatch.setattr(wfp_backend.abi, "application_id", lambda _path: b"APPID")
    result = wfp_backend.contain_process(program=r"C:\Temp\bad.exe", direction="outbound")
    assert result["ok"] is True
    assert len(result["keys"]) == 1
    parts = abi.RULE.unpack(_MemoryClient.rows[0])
    assert parts[13] == len(b"APPID")  # AppIdBytes
    assert parts[11] == 0
    assert result["rules"][0]["managed_by"] == "wfp-guard"

    monkeypatch.setattr(wfp_backend.abi, "driver_status", lambda: {"ready": False})
    assert wfp_backend.contain_process(process_id=9)["ok"] is False


def test_backend_events_reports_old_driver_and_success(monkeypatch) -> None:
    class OldClient(_MemoryClient):
        def version(self) -> dict:
            return {"ready": True, "engine_status": "0x00000000", "version": "1.2.0",
                    "capabilities": {"default_deny": True, "cidr": True, "events": False}}

    monkeypatch.setattr(wfp_backend.abi, "WfpClient", OldClient)
    result = wfp_backend.events()
    assert result["ok"] is False
    assert result["unsupported"] is True

    monkeypatch.setattr(wfp_backend.abi, "WfpClient", _MemoryClient)
    result = wfp_backend.events()
    assert result["ok"] is True
    assert result["backend"] == "dreamav-wfp-callout"
    assert result["events"] == []
    assert wfp_backend.clear_events()["ok"] is True


def _lease_info_row(*, lease_id: int = abi.LEASE_ID_START, flags: int = abi.LEASE_BOTH,
                    pid: int = 4321, app: bytes = b"", name: str = "Contain-PID",
                    created: int = 133000000000000000,
                    expires: int = 133000000010000000,
                    matches: int = 3) -> bytes:
    app_prefix = app[:abi.LEASE_APP_ID_BYTES].ljust(abi.LEASE_APP_ID_BYTES, b"\x00")
    label = name.encode("utf-16-le").ljust(128, b"\x00")
    return abi.LEASE_INFO.pack(
        abi.LEASE_INFO.size, lease_id, flags, len(app[:abi.LEASE_APP_ID_BYTES]), pid,
        created, expires, matches, created, len(app), 0, app_prefix, label)


def test_client_contain_lease_packs_request_and_validates_response() -> None:
    response = abi.LEASE_RESPONSE.pack(
        abi.LEASE_RESPONSE.size, abi.ABI, abi.LEASE_ID_START, abi.LEASE_BOTH,
        133000000000000000, 133000000000100000)
    device = _FakeDevice(response)
    result = abi.WfpClient.contain_lease(
        device, process_id=4321, app_id=b"APPID", flags=abi.LEASE_BOTH,
        ttl_seconds=10, name="Contain")
    code, data, capacity = device.calls[0]
    assert code == abi.CONTAIN_LEASE and capacity == abi.LEASE_RESPONSE.size
    size, version, pid, flags, ttl, app_len, reserved, app_raw, name_raw = \
        abi.LEASE_CREATE.unpack(data)
    assert (size, version, pid, flags, ttl, app_len, reserved) == (
        abi.LEASE_CREATE.size, abi.ABI, 4321, abi.LEASE_BOTH, 10, 5, 0)
    assert app_raw[:5] == b"APPID" and set(app_raw[5:]) == {0}
    assert name_raw.decode("utf-16-le").rstrip("\x00") == "Contain"
    assert result["lease_id"] == abi.LEASE_ID_START
    assert result["direction"] == "both" and result["outbound"] and result["inbound"]

    with pytest.raises(ValueError):
        abi.WfpClient.contain_lease(device)
    with pytest.raises(ValueError):
        abi.WfpClient.contain_lease(device, process_id=1, ttl_seconds=abi.LEASE_TTL_MAX + 1)
    with pytest.raises(ValueError):
        abi.WfpClient.contain_lease(device, process_id=1, name="x" * 64)
    with pytest.raises(ValueError):
        abi.WfpClient.contain_lease(device, process_id=1, flags=9)
    bad = _FakeDevice(abi.LEASE_RESPONSE.pack(
        abi.LEASE_RESPONSE.size, abi.ABI, abi.LEASE_ID_START, abi.LEASE_OUTBOUND,
        133000000000000000, 0))
    with pytest.raises(OSError):
        abi.WfpClient.contain_lease(bad, process_id=1, flags=abi.LEASE_BOTH)


def test_decode_lease_and_client_list_renew_release() -> None:
    row = _lease_info_row(app=b"APPID", pid=0)
    lease = abi.decode_lease(row)
    assert lease["lease_id"] == abi.LEASE_ID_START
    assert lease["direction"] == "both" and lease["process_id"] == 0
    assert lease["app_id"] == "0x4150504944"
    assert lease["app_id_bytes"] == 5 and lease["app_id_total"] == 5
    assert lease["matches"] == 3 and lease["name"] == "Contain-PID"
    assert lease["expires_filetime"] == 133000000010000000

    header = abi.LEASE_HEADER.pack(
        abi.LEASE_HEADER.size, abi.ABI, 1, abi.MAX_LEASES, abi.LEASE_ID_START + 1)
    client = _FakeDevice(header + row)
    listed = abi.WfpClient.leases(client)
    code, data, capacity = client.calls[0]
    assert code == abi.GET_LEASES and capacity == abi.LEASE_HEADER.size + abi.MAX_LEASES * abi.LEASE_INFO.size
    assert data == abi.REQUEST.pack(abi.REQUEST.size, abi.ABI)
    assert listed["count"] == 1 and listed["leases"][0]["lease_id"] == abi.LEASE_ID_START

    duplicate = _FakeDevice(abi.LEASE_HEADER.pack(
        abi.LEASE_HEADER.size, abi.ABI, 2, abi.MAX_LEASES, abi.LEASE_ID_START + 2) + row + row)
    with pytest.raises(OSError):
        abi.WfpClient.leases(duplicate)

    bad = bytearray(row)
    struct.pack_into("<I", bad, 8, 9)  # invalid direction mask
    with pytest.raises(OSError):
        abi.decode_lease(bytes(bad))
    struct.pack_into("<I", bad, 8, abi.LEASE_BOTH)
    struct.pack_into("<I", bad, 12, abi.LEASE_APP_ID_BYTES + 1)
    with pytest.raises(OSError):
        abi.decode_lease(bytes(bad))

    release_device = _FakeDevice(b"")
    abi.WfpClient.release_lease(release_device, abi.LEASE_ID_START)
    assert release_device.calls[0][0] == abi.RELEASE_LEASE
    assert release_device.calls[0][1] == abi.LEASE_CONTROL.pack(
        abi.LEASE_CONTROL.size, abi.ABI, abi.LEASE_ID_START, 0)

    renewed_row = _lease_info_row(expires=133000000020000000, matches=1)
    assert abi.decode_lease(renewed_row)["expires_filetime"] == 133000000020000000
    renew_device = _FakeDevice(abi.LEASE_RESPONSE.pack(
        abi.LEASE_RESPONSE.size, abi.ABI, abi.LEASE_ID_START, abi.LEASE_BOTH,
        133000000000000000, 133000000020000000))
    renewed = abi.WfpClient.renew_lease(renew_device, abi.LEASE_ID_START, 20)
    assert renew_device.calls[0][0] == abi.RENEW_LEASE
    assert renewed["expires_filetime"] == 133000000020000000
    with pytest.raises(ValueError):
        abi.WfpClient.renew_lease(renew_device, abi.LEASE_ID_START, 0)
    mismatch = _FakeDevice(abi.LEASE_RESPONSE.pack(
        abi.LEASE_RESPONSE.size, abi.ABI, abi.LEASE_ID_START + 1, abi.LEASE_BOTH,
        133000000000000000, 133000000020000000))
    with pytest.raises(OSError):
        abi.WfpClient.renew_lease(mismatch, abi.LEASE_ID_START, 20)


def test_client_flow_stats_validates_layout_and_bounds() -> None:
    raw = abi.FLOW_STATS.pack(
        abi.FLOW_STATS.size, abi.ABI, abi.MAX_TRACKED_FLOWS, 7,
        100, 20, 3, 1, 2)
    device = _FakeDevice(raw)
    stats = abi.WfpClient.flow_stats(device)
    code, data, capacity = device.calls[0]
    assert code == abi.GET_FLOW_STATS
    assert data == abi.REQUEST.pack(abi.REQUEST.size, abi.ABI)
    assert capacity == abi.FLOW_STATS.size
    assert stats == {"capacity": abi.MAX_TRACKED_FLOWS, "tracked": 7,
                     "observed": 100, "tracked_total": 20, "evicted": 3,
                     "failed": 1, "dropped": 2}
    bad_tracked = abi.FLOW_STATS.pack(
        abi.FLOW_STATS.size, abi.ABI, abi.MAX_TRACKED_FLOWS,
        abi.MAX_TRACKED_FLOWS + 1, 0, 0, 0, 0, 0)
    with pytest.raises(OSError):
        abi.WfpClient.flow_stats(_FakeDevice(bad_tracked))
    bad_capacity = abi.FLOW_STATS.pack(
        abi.FLOW_STATS.size, abi.ABI, abi.MAX_TRACKED_FLOWS - 1, 0, 0, 0, 0, 0, 0)
    with pytest.raises(OSError):
        abi.WfpClient.flow_stats(_FakeDevice(bad_capacity))


class _LeaseMemoryClient:
    leases_by_id: dict[int, dict] = {}
    next_id = abi.LEASE_ID_START

    def __init__(self, *, write: bool = False) -> None:
        self.write = write

    def __enter__(self) -> _LeaseMemoryClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def version(self) -> dict:
        return {"ready": True, "engine_status": "0x00000000", "version": "1.4.0",
                "capabilities": {"default_deny": True, "cidr": True, "events": True,
                                 "leases": True, "lease_capacity": abi.MAX_LEASES,
                                 "lease_ttl_max": abi.LEASE_TTL_MAX,
                                 "flow_eviction": True,
                                 "flow_capacity": abi.MAX_TRACKED_FLOWS}}

    def contain_lease(self, process_id: int = 0, app_id: bytes = b"", flags: int = 3,
                      ttl_seconds: int = 0, name: str = "") -> dict:
        lease_id = type(self).next_id
        type(self).next_id += 1
        record = {"lease_id": lease_id, "flags": flags, "direction": "both" if flags == 3 else
                  ("outbound" if flags == 1 else "inbound"),
                  "outbound": bool(flags & 1), "inbound": bool(flags & 2),
                  "process_id": process_id, "app_id": app_id.hex(), "name": name,
                  "ttl_seconds": ttl_seconds, "matches": 0,
                  "created_filetime": 133000000000000000,
                  "expires_filetime": 133000000010000000 if ttl_seconds else 0,
                  "expires": "2026-12-19T00:00:01+00:00" if ttl_seconds else ""}
        type(self).leases_by_id[lease_id] = record
        return record

    def leases(self) -> dict:
        rows = list(type(self).leases_by_id.values())
        return {"leases": rows, "count": len(rows), "capacity": abi.MAX_LEASES,
                "next_lease_id": type(self).next_id}

    def release_lease(self, lease_id: int) -> None:
        if lease_id not in type(self).leases_by_id:
            raise OSError("lease not found")
        del type(self).leases_by_id[lease_id]

    def renew_lease(self, lease_id: int, ttl_seconds: int) -> dict:
        if lease_id not in type(self).leases_by_id:
            raise OSError("lease not found")
        record = type(self).leases_by_id[lease_id]
        record["expires_filetime"] = 133000000000000000 + ttl_seconds * 10_000_000
        record["expires"] = "2026-12-19T00:00:10+00:00"
        return dict(record)


def test_backend_contain_process_uses_kernel_lease_and_lifecycle(monkeypatch) -> None:
    _LeaseMemoryClient.leases_by_id = {}
    _LeaseMemoryClient.next_id = abi.LEASE_ID_START
    monkeypatch.setattr(wfp_backend.abi, "WfpClient", _LeaseMemoryClient)
    monkeypatch.setattr(wfp_backend.abi, "driver_status", lambda: {"ready": True})
    monkeypatch.setattr(wfp_backend.abi, "application_id", lambda _path: b"APPID")

    result = wfp_backend.contain_process(process_id=4321, direction="both",
                                          name="Contain-PID", ttl_seconds=60)
    assert result["ok"] is True and result["mode"] == "lease"
    assert result["flow_eviction"] is True
    lease_id = result["lease"]["lease_id"]
    assert result["keys"] == [f"lease:{lease_id}"]
    assert result["rules"][0]["lease"] is True and result["rules"][0]["ttl_seconds"] == 60
    assert result["rules"][0]["managed_by"] == "wfp-guard"
    assert _LeaseMemoryClient.leases_by_id[lease_id]["ttl_seconds"] == 60

    listed = wfp_backend.leases()
    assert listed["ok"] is True and listed["count"] == 1
    assert listed["leases"][0]["lease_id"] == lease_id

    renewed = wfp_backend.renew_lease(lease_id, 120)
    assert renewed["ok"] is True
    assert renewed["lease"]["expires_filetime"] == 133000000000000000 + 120 * 10_000_000

    released = wfp_backend.unblock(f"lease:{lease_id}")
    assert released["ok"] is True and released["removed"] == f"lease:{lease_id}"
    assert wfp_backend.leases()["count"] == 0
    assert wfp_backend.release_lease(lease_id)["ok"] is False
    assert wfp_backend.contain_process(process_id=1, ttl_seconds=-1)["ok"] is False
    assert wfp_backend.renew_lease(lease_id, 0)["ok"] is False

    app_lease = wfp_backend.contain_process(program=r"C:\Temp\bad.exe", direction="inbound")
    assert app_lease["ok"] is True and app_lease["lease"]["flags"] == abi.LEASE_INBOUND
    assert _LeaseMemoryClient.leases_by_id[app_lease["lease"]["lease_id"]]["app_id"] == b"APPID".hex()


def test_backend_ttl_contain_refuses_legacy_driver_without_installing_permanent_rule(monkeypatch) -> None:
    _MemoryClient.rows = []
    _MemoryClient.generations = 10
    monkeypatch.setattr(wfp_backend.abi, "WfpClient", _MemoryClient)
    monkeypatch.setattr(wfp_backend.abi, "driver_status", lambda: {"ready": True})
    result = wfp_backend.contain_process(process_id=9, ttl_seconds=30)
    assert result["ok"] is False and result.get("unsupported") is True
    assert _MemoryClient.rows == []

    class OldClient(_MemoryClient):
        def version(self) -> dict:
            return {"ready": True, "engine_status": "0x00000000", "version": "1.2.1",
                    "capabilities": {"default_deny": True, "cidr": True, "events": True,
                                     "leases": False}}

    monkeypatch.setattr(wfp_backend.abi, "WfpClient", OldClient)
    assert wfp_backend.leases()["unsupported"] is True
    assert wfp_backend.release_lease(abi.LEASE_ID_START)["unsupported"] is True
    assert wfp_backend.renew_lease(abi.LEASE_ID_START, 10)["unsupported"] is True
    assert wfp_backend.flow_stats()["unsupported"] is True
    assert wfp_backend.lockdown_status()["unsupported"] is True
    assert wfp_backend.enable_lockdown()["unsupported"] is True
    assert wfp_backend.release_lockdown()["unsupported"] is True


def _lockdown_status_row(*, active: int = 1, pids: tuple[int, ...] = (),
                          created: int = 133000000000000000,
                          expires: int = 0, blocked: int = 0, evicted: int = 0,
                          failed: int = 0, name: str = "Lockdown") -> bytes:
    padded = list(pids) + [0] * (abi.MAX_LOCKDOWN_ALLOW_PIDS - len(pids))
    label = name.encode("utf-16-le")[:127].ljust(128, b"\x00")
    return abi.LOCKDOWN_STATUS.pack(
        abi.LOCKDOWN_STATUS.size, abi.ABI, active, len(pids), 0,
        created if active else 0, expires if active else 0,
        blocked, evicted, failed, *padded, label)


def test_client_lockdown_abi_and_validation() -> None:
    raw = _lockdown_status_row(pids=(4, 100), expires=133000000010000000,
                               blocked=7, evicted=2, failed=1, name="应急锁定")
    decoded = abi._decode_lockdown_status(raw)
    assert decoded["active"] is True
    assert decoded["allow_count"] == 2
    assert decoded["allow_process_ids"][:2] == [4, 100]
    assert decoded["blocked"] == 7 and decoded["evicted"] == 2 and decoded["failed"] == 1
    assert decoded["name"] == "应急锁定"
    assert decoded["expires_unix"] > decoded["created_unix"]
    idle = abi._decode_lockdown_status(_lockdown_status_row(active=0, pids=()))
    assert idle["active"] is False and idle["allow_process_ids"] == [] and idle["name"] == ""
    with pytest.raises(OSError):
        abi._decode_lockdown_status(raw[:-1])
    with pytest.raises(OSError):
        abi._decode_lockdown_status(_lockdown_status_row(active=0, pids=(4,)))
    with pytest.raises(OSError):
        abi._decode_lockdown_status(_lockdown_status_row(expires=132000000000000000))

    class LockdownClient(abi.WfpClient):
        def __init__(self) -> None:
            super().__init__(write=True)
            self.calls: list[tuple[int, bytes, int]] = []
            self.active = False

        def ioctl(self, code: int, data: bytes, capacity: int = 0) -> bytes:
            self.calls.append((code, data, capacity))
            if code == abi.GET_VERSION:
                return abi.VERSION.pack(
                    abi.VERSION.size, abi.ABI, 0x00010700, abi.MAX_RULES,
                    abi.READY | abi.CAP_POLICY | abi.CAP_EVENTS | abi.CAP_LEASES |
                    abi.CAP_FLOW_EVICT | abi.CAP_LOCKDOWN | abi.CAP_EGRESS_GUARD |
                    abi.CAP_SWEEP_GUARD, 0)
            if code == abi.SET_LOCKDOWN:
                size, abi_ver, ttl, count = struct.unpack_from("<IIII", data, 0)
                assert (size, abi_ver, ttl, count) == (208, abi.ABI, 30, 2)
                self.active = True
                return _lockdown_status_row(pids=(4, 100), expires=133000000030000000)
            if code == abi.GET_LOCKDOWN:
                return (_lockdown_status_row(pids=(4, 100), expires=133000000030000000)
                        if self.active else _lockdown_status_row(active=0, pids=()))
            if code == abi.CLEAR_LOCKDOWN:
                self.active = False
                return b""
            raise AssertionError(code)

    client = LockdownClient()
    version = client.version()
    assert version["capabilities"]["lockdown"] is True
    assert version["capabilities"]["lockdown_allow_pids"] == abi.MAX_LOCKDOWN_ALLOW_PIDS
    status = client.set_lockdown(30, [4, 100], "应急锁定")
    assert status["active"] is True and status["allow_process_ids"][:2] == [4, 100]
    assert client.calls[-1][0] == abi.SET_LOCKDOWN and client.calls[-1][2] == 256
    assert client.lockdown()["active"] is True
    client.clear_lockdown()
    assert client.calls[-1][0] == abi.CLEAR_LOCKDOWN
    assert client.lockdown()["active"] is False
    with pytest.raises(ValueError):
        client.set_lockdown(0, [0], "")
    with pytest.raises(ValueError):
        client.set_lockdown(86401, [], "")
    with pytest.raises(ValueError):
        client.set_lockdown(0, [4, 4], "")
    with pytest.raises(ValueError):
        client.set_lockdown(0, list(range(1, 10)), "")


def test_decode_event_and_tracker_mark_lockdown() -> None:
    from dreamav.guard.wfp_events import WfpEventTracker

    raw = _event_row(sequence=9, rule_id=abi.LOCKDOWN_ID, flags=abi.EVENT_FLAG_LOCKDOWN,
                     rule_flags=abi.ENABLED | abi.REMOTE_ADDRESS | abi.RULE_FLAG_LOCKDOWN)
    event = abi.decode_event(raw)
    assert event["lockdown"] is True and event["rule_lockdown"] is True
    audit = WfpEventTracker.format_audit(event)
    assert audit["extra"]["network_lockdown"] is True
    assert audit["extra"]["lockdown_id"] == abi.LOCKDOWN_ID
    assert audit["verdict"] == "info"
    assert audit["signal_payload"]["source"] == "wfp_lockdown"
    assert "应急网络锁定阻断" in audit["detail"]


def test_backend_lockdown_enable_status_release_and_validation(monkeypatch) -> None:
    class LockdownBackendClient:
        def __init__(self, *, write: bool = False) -> None:
            self.write = write

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return None

        def version(self) -> dict:
            return {"ready": True, "engine_status": "0x00000000", "version": "1.5.0",
                    "capabilities": {"default_deny": True, "cidr": True, "events": True,
                                     "leases": True, "lease_capacity": abi.MAX_LEASES,
                                     "lease_ttl_max": abi.LEASE_TTL_MAX,
                                     "flow_eviction": True, "flow_capacity": 256,
                                     "lockdown": True, "lockdown_allow_pids": 8}}

        def set_lockdown(self, ttl_seconds: int = 0, allow_process_ids=(), name: str = "") -> dict:
            assert name == "Lockdown"
            return abi._decode_lockdown_status(_lockdown_status_row(
                pids=tuple(allow_process_ids), name=name))

        def lockdown(self) -> dict:
            return abi._decode_lockdown_status(_lockdown_status_row(active=0, pids=()))

        def clear_lockdown(self) -> None:
            return None

    monkeypatch.setattr(wfp_backend.abi, "WfpClient", LockdownBackendClient)
    enabled = wfp_backend.enable_lockdown(60, [4, 100], "Lockdown")
    assert enabled["ok"] is True and enabled["mode"] == "kernel_lockdown"
    assert enabled["lockdown"]["active"] is True
    assert enabled["lockdown"]["allow_process_ids"][:2] == [4, 100]
    status = wfp_backend.lockdown_status()
    assert status["ok"] is True and status["lockdown"]["active"] is False
    released = wfp_backend.release_lockdown()
    assert released["ok"] is True and released["released"] is True
    assert wfp_backend.enable_lockdown(-1)["ok"] is False
    assert wfp_backend.enable_lockdown(0, ["4"])["ok"] is False
    assert wfp_backend.enable_lockdown(0, [4, 4])["ok"] is False
    assert wfp_backend.enable_lockdown(0, list(range(1, 10)))["ok"] is False
    assert wfp_backend.enable_lockdown(0, [4], "bad\x00name")["ok"] is False
    assert wfp_backend.enable_lockdown(0, [4], "x" * 64)["ok"] is False
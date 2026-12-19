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
        "event_capacity": abi.MAX_EVENTS,
    }
    client.clear_events()
    assert client.calls[-1] == (abi.CLEAR_EVENTS, abi.REQUEST.pack(abi.REQUEST.size, abi.ABI))
    with pytest.raises(OSError):
        VersionClient(abi.READY | 8).version()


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
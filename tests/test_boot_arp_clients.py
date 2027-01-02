"""Wire-layout and validation tests for the BootGuard / DreamAVArp clients."""
from __future__ import annotations

import ctypes
import re
from pathlib import Path

import pytest

from dreamav.network import arp_client as ac
from dreamav.r0 import client as rc


def test_win32_abi_struct_sizes_match_driver_headers():
    assert ctypes.sizeof(ac._Binding) == 16
    assert ctypes.sizeof(ac._Config) == 288
    assert ctypes.sizeof(ac._Status) == 72
    assert ac._Status.driver_version.offset == 52
    assert ctypes.sizeof(ac._Event) == 56
    assert ctypes.sizeof(rc._BootGuardInput) == 48
    assert ctypes.sizeof(rc._BootGuardStatus) == 84
    assert ctypes.sizeof(rc._BootEvent) == 56
    root = Path(__file__).resolve().parents[1] / "driver"
    for header, name, expected in (
        ("DreamAVKernel/Protocol.h", "DREAMAV_DRIVER_VERSION", rc.DRIVER_VERSION),
        ("DreamAVArp/dreamav_arp_abi.h", "DREAMAV_ARP_DRIVER_VERSION", ac.DRIVER_VERSION),
    ):
        text = (root / header).read_text(encoding="utf-8")
        match = re.search(rf"^#define {name}\s+(0x[0-9A-Fa-f]+)u", text, re.MULTILINE)
        assert match and int(match[1], 16) == expected


def test_arp_client_normalizers_reject_bad_inputs():
    assert ac._ip_text(ac._ip_bytes("192.168.1.1", "ip")) == "192.168.1.1"
    assert ac._mac_text(ac._mac_bytes("AA-BB-CC-DD-EE-FF", "mac")) == "aa:bb:cc:dd:ee:ff"
    assert ac._flags_value(["learn_gateway", "allow_unicast_only"]) == 3
    assert ac._reasons_value(None) == ac.DEFAULT_BLOCK_REASONS
    assert ac._reasons_value(["duplicate_claim"]) == ac.REASON_DUPLICATE_CLAIM
    assert ac._reasons_text(ac.REASON_GATEWAY_MISMATCH | ac.REASON_INVALID_SENDER) == [
        "gateway_mismatch", "invalid_sender"]
    with pytest.raises(ValueError):
        ac._ip_bytes("999.1.1.1", "ip")
    with pytest.raises(ValueError):
        ac._mac_bytes("aa:bb:cc", "mac")
    with pytest.raises(ValueError):
        ac._flags_value(["unknown"])
    with pytest.raises(ValueError):
        ac._reasons_value(["unknown"])
    with pytest.raises(ValueError):
        ac._mode_value("blocked")


def test_arp_probe_absent_driver_is_graceful(monkeypatch):
    def missing(self):
        raise ac.ArpError("missing device", 2)

    monkeypatch.setattr(ac.ArpClient, "open", missing)
    result = ac.probe()
    assert result["available"] is False and result["error"]


@pytest.mark.parametrize("abi,version", [(1, 0), (1, 0x10000), (2, 0x10100), (1, 0x10200)])
def test_arp_refuses_unknown_build_before_write(monkeypatch, abi, version):
    client = ac.ArpClient()
    calls = []

    def fake(code, *_args, **_kwargs):
        calls.append(code)
        return bytes(ac._Status(version=abi, driver_version=version))

    monkeypatch.setattr(client, "_ioctl", fake)
    for mode in ("monitor", "block"):
        with pytest.raises(ac.ArpError, match="1.1.0"):
            client.set_config(mode=mode)
    assert calls == [ac.IOCTL_GET_STATUS] * 2
    if abi == 1:
        assert not client.set_config(mode="off")["ready"]
        assert not client.clear()["ready"]
        assert calls[-2:] == [ac.IOCTL_SET_CONFIG, ac.IOCTL_CLEAR]


def test_arp_config_checks_same_handle_then_writes(monkeypatch):
    client = ac.ArpClient()
    calls = []

    def fake(code, input_obj=None, output_size=0):
        calls.append(code)
        assert output_size == 72
        if input_obj is not None:
            assert input_obj.mode == ac.MODE_MONITOR and input_obj.version == 1
        return bytes(ac._Status(version=1, driver_version=0x10100, mode=ac.MODE_MONITOR))

    monkeypatch.setattr(client, "_ioctl", fake)
    status = client.set_config(mode="monitor")
    assert status["ready"] and status["driver_version"] == 0x10100
    assert status["version"] == 1 and status["mode"] == "monitor"
    assert calls == [ac.IOCTL_GET_STATUS, ac.IOCTL_SET_CONFIG]


def test_boot_hold_prevents_writes_but_allows_diagnostics_and_disable(monkeypatch):
    client = rc.R0Client()
    calls = []

    def fake(code, input_obj=None, output_size=0):
        calls.append(code)
        if code == rc.IOCTL_SET_BOOT_GUARD:
            assert input_obj.mode == rc.BOOT_MODE_OFF
        return bytes(rc._BootGuardStatus(last_error=0xC00000BB))

    monkeypatch.setattr(client, "_ioctl", fake)
    for mode in ("monitor", "block", 1, 2):
        with pytest.raises(rc.R0Error, match="磁盘过滤") as caught:
            client.set_boot_guard(mode)
        assert caught.value.winerror == 50
    assert calls == []
    for state in (client.boot_guard_status(), client.set_boot_guard("off"), client.clear_boot_guard()):
        assert not state["can_enable"] and not state["active"]
        assert state["last_error"] == 0xC00000BB and state["disabled_reason"]
    assert calls == [rc.IOCTL_GET_BOOT_GUARD, rc.IOCTL_SET_BOOT_GUARD, rc.IOCTL_CLEAR_BOOT_GUARD]


def test_arp_config_validation_rules():
    zero_ip = b"\x00\x00\x00\x00"
    gw_ip = ac._ip_bytes("192.168.1.1", "gateway_ip")
    gw_mac = ac._mac_bytes("aa:bb:cc:dd:ee:ff", "gateway_mac")
    host_ip = ac._ip_bytes("192.168.1.10", "ip")
    host_mac = ac._mac_bytes("12:22:33:44:55:66", "mac")
    ac.validate_config_rules(zero_ip, b"\x00" * 6, 0, [])
    ac.validate_config_rules(gw_ip, gw_mac, 0, [(host_ip, host_mac, 0)])
    ac.validate_config_rules(gw_ip, b"\x00" * 6, ac.FLAG_LEARN_GATEWAY, [])
    ac.validate_config_rules(zero_ip, b"\x00" * 6, ac.FLAG_ALLOW_UNICAST_ONLY, [])
    bad_cases = [
        (zero_ip, b"\x00" * 6, ac.FLAG_LEARN_GATEWAY, []),
        (gw_ip, ac._mac_bytes("01:00:5e:00:00:01", "gateway_mac"), 0, []),
        (zero_ip, gw_mac, 0, []),
        (gw_ip, b"\x00" * 6, 0, []),
        (gw_ip, gw_mac, 0, [(zero_ip, host_mac, 0)]),
        (gw_ip, gw_mac, 0, [(host_ip, b"\x00" * 6, 0)]),
        (gw_ip, gw_mac, 0, [(host_ip, ac._mac_bytes("33:33:00:00:00:01", "mac"), 0)]),
        (gw_ip, gw_mac, 0, [(host_ip, host_mac, 1)]),
        (gw_ip, gw_mac, 0, [(gw_ip, host_mac, 0)]),
        (gw_ip, gw_mac, 0, [(host_ip, host_mac, 0), (host_ip, host_mac, 0)]),
    ]
    for args in bad_cases:
        with pytest.raises(ValueError):
            ac.validate_config_rules(*args)
    # Invalid snapshots are rejected client-side before any IOCTL is issued.
    with pytest.raises(ValueError):
        ac.ArpClient().set_config(
            mode="block", flags=["learn_gateway"],
            bindings=[{"ip": "192.168.1.10", "mac": "12:22:33:44:55:66"}])
    with pytest.raises(ValueError):
        ac.ArpClient().set_config(
            mode="block", gateway_ip="192.168.1.1", gateway_mac="aa:bb:cc:dd:ee:ff",
            bindings=[{"ip": "192.168.1.10", "mac": "12:22:33:44:55:66", "flags": 1}])


def test_short_driver_reply_decoding_is_rejected():
    with pytest.raises(ac.ArpError):
        ac.ArpClient._decode(b"\x00" * 4, ac._Status, "status")
    with pytest.raises(ac.ArpError):
        ac.ArpClient._decode(b"\x00" * 4, ac._Event, "event")
    with pytest.raises(rc.R0Error):
        rc.R0Client._decode_boot_struct(b"\x00" * 4, rc._BootGuardStatus, "状态")
    with pytest.raises(rc.R0Error):
        rc.R0Client._decode_boot_struct(b"\x00" * 4, rc._BootEvent, "事件")
    value = ac.ArpClient._decode(b"\x00" * ctypes.sizeof(ac._Status),
                                 ac._Status, "status")
    assert int(value.mode) == ac.MODE_OFF
    event = rc.R0Client._decode_boot_struct(b"\x00" * ctypes.sizeof(rc._BootEvent),
                                            rc._BootEvent, "事件")
    assert int(event.operation) == 0


def test_r0_boot_guard_validation_helpers():
    c = rc.R0Client.__new__(rc.R0Client)
    assert c._boot_mode_value("BLOCK") == 2
    assert c._boot_mode_value("monitor") == 1
    assert c._boot_mode_value(0) == 0
    with pytest.raises(ValueError):
        c._boot_mode_value(True)
    with pytest.raises(ValueError):
        c._boot_mode_value("warp")
    sample = rc._BootGuardInput()
    assert sample.mode == 0 and sample.flags == 0 and sample.allow_count == 0
    event = rc._BootEvent()
    event.time = 123
    event.disk_index = 2
    event.operation = 2
    event.process_id = 55
    event.blocked = 1
    event.data_length = 16
    event.offset = 510
    event.length = 16
    row = rc.R0Client._boot_event_dict(event)
    assert row["operation_name"] == "partition_table"
    assert row["blocked"] is True and row["offset"] == 510

"""Wire-layout and validation tests for the BootGuard / DreamAVArp clients."""
from __future__ import annotations

import ctypes

import pytest

from dreamav.network import arp_client as ac
from dreamav.r0 import client as rc


def test_win32_abi_struct_sizes_match_driver_headers():
    assert ctypes.sizeof(ac._Binding) == 16
    assert ctypes.sizeof(ac._Config) == 288
    assert ctypes.sizeof(ac._Status) == 72
    assert ctypes.sizeof(ac._Event) == 56
    assert ctypes.sizeof(rc._BootGuardInput) == 48
    assert ctypes.sizeof(rc._BootGuardStatus) == 84
    assert ctypes.sizeof(rc._BootEvent) == 56
    assert rc.DRIVER_VERSION == 0x00001000
    assert ac.DRIVER_VERSION == 0x00010000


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


def test_arp_probe_absent_driver_is_graceful():
    result = ac.probe(r"\\\\.\\DreamAVArpDefinitelyMissing")
    assert result["available"] is False and result["error"]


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

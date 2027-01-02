"""WFP network-boundary upgrade regressions (1.9.0 packet filter / flow eviction / dynamic follow)."""
from __future__ import annotations

import ipaddress

import pytest

from dreamav import network_control
from dreamav.network import wfp_client as abi
from dreamav.network.wfp_policy import (
    WfpPolicyBackend,
    build_netctl_rows,
    system_local_subnets,
)
from dreamav.network_control import NetworkControl, build_plan

APP = r"C:\Program Files\Example\client.exe"


class BoundaryDevice:
    def __init__(self):
        self.rows = []
        self.generation = 10
        self.before_write = None
        self.writes = 0

    def open(self, *, write=False):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def version(self):
        return {"loaded": True, "ready": True, "abi": 2, "version": "1.9.0",
                "capabilities": {"default_deny": True, "packet_filter": True,
                                 "policy_eviction": True, "loopback_policy": True}}

    def driver_status(self):
        return self.version()

    def rules(self):
        return self.generation, list(self.rows)

    def set_rules(self, rows, generation):
        if self.before_write:
            hook, self.before_write = self.before_write, None
            hook()
        if self.generation != generation:
            error = OSError("generation changed")
            error.winerror = abi.ERROR_REVISION_MISMATCH
            raise error
        abi.table_request(rows, generation)
        self.writes += 1
        self.generation += 1
        self.rows = list(rows)


class FakeFirewall:
    def status(self):
        return {"ok": False, "error": "unused"}

    def restore(self, *_):
        return {"ok": True, "warnings": []}


@pytest.fixture(autouse=True)
def isolated_audit_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(network_control, "DATA_DIR", tmp_path)


def _backend(device, subnets=None):
    return WfpPolicyBackend(client_factory=device.open, status_func=device.driver_status,
                            subnet_provider=(lambda: list(subnets)) if subnets is not None else None)


def _networks(rows):
    values = set()
    for row in rows:
        parts = abi.RULE.unpack(row)
        if not (parts[3] & abi.REMOTE_ADDRESS):
            continue
        raw = parts[6]
        prefix = ((parts[14] >> 8) & 0xff) if (parts[3] & abi.PREFIXED) else (32 if parts[9] == 4 else 128)
        address = ipaddress.ip_address(raw[:4] if parts[9] == 4 else raw[:16])
        values.add(f"{ipaddress.ip_network(f'{address}/{prefix}', strict=False)}")
    return values


def test_unconstrained_protocol_emits_any_and_packet_default_only_without_program_permit(monkeypatch):
    monkeypatch.setattr(abi, "application_id", lambda path: b"appid")
    plan = build_plan({"mode": "blocked"})
    rows, entries = build_netctl_rows(plan, local_subnets=[])
    unpacked = [abi.RULE.unpack(row) for row in rows]
    assert len(rows) == 2
    assert all(r[10] == abi.PROTOCOLS["ANY"] for r in unpacked)
    assert all(r[3] & abi.MATCH_ALL and r[3] & abi.PACKET_DEFAULT for r in unpacked)
    assert all(e.get("packet_default") for e in entries)

    whitelist = build_plan({"mode": "whitelist", "allow_programs": [APP]}, resolver=lambda *a: [])
    wl_rows, _ = build_netctl_rows(whitelist)
    defaults = [abi.RULE.unpack(row) for row in wl_rows if abi.RULE.unpack(row)[3] & abi.MATCH_ALL]
    assert len(defaults) == 1 and defaults[0][10] == abi.PROTOCOLS["ANY"]
    assert not (defaults[0][3] & abi.PACKET_DEFAULT)

    port_only = build_plan({"mode": "whitelist", "allow_ports": ["TCP:443"]})
    po_rows, _ = build_netctl_rows(port_only)
    po_default = next(abi.RULE.unpack(row) for row in po_rows
                      if abi.RULE.unpack(row)[3] & abi.MATCH_ALL)
    assert po_default[3] & abi.PACKET_DEFAULT


def test_explicit_block_all_keeps_per_packet_default_without_program_permit(monkeypatch):
    monkeypatch.setattr(abi, "application_id", lambda path: b"appid")
    block_all = {"name": "DreamAV-NetCtl-Block-All", "direction": "outbound",
                 "action": "Block", "program": "", "remote_address": "",
                 "protocol": "ANY", "local_port": 0, "remote_port": 0, "family": 0}
    rows, _ = build_netctl_rows({"rules": [block_all], "default_deny": ["outbound"]})
    assert len(rows) == 1
    parts = abi.RULE.unpack(rows[0])
    assert parts[3] & abi.MATCH_ALL and parts[3] & abi.PACKET_DEFAULT
    assert parts[10] == abi.PROTOCOLS["ANY"]

    allow = {"name": "DreamAV-NetCtl-Allow-App", "direction": "outbound",
             "action": "Allow", "program": APP, "remote_address": "",
             "protocol": "ANY", "local_port": 0, "remote_port": 0, "family": 0}
    rows, _ = build_netctl_rows({"rules": [block_all, allow], "default_deny": ["outbound"]})
    default = next(abi.RULE.unpack(row) for row in rows
                   if abi.RULE.unpack(row)[3] & abi.MATCH_ALL)
    assert not (default[3] & abi.PACKET_DEFAULT)


def test_packet_default_and_arbitrary_protocol_abi_validation():
    any_rule = abi.pack_rule(abi.NETWORK_ID_START + 1, match_all=True, protocol="ANY",
                             network_policy=True, packet_default=True)
    parts = abi.RULE.unpack(any_rule)
    assert parts[3] & abi.MATCH_ALL and parts[3] & abi.PACKET_DEFAULT
    assert parts[10] == 0
    icmp = abi.pack_rule(abi.NETWORK_ID_START + 2, protocol="ICMP", remote_address="203.0.113.9",
                         action="BLOCK", network_policy=True)
    assert abi.RULE.unpack(icmp)[10] == 1
    gre = abi.pack_rule(abi.NETWORK_ID_START + 3, protocol=47, remote_address="203.0.113.9",
                        action="BLOCK", network_policy=True)
    assert abi.RULE.unpack(gre)[10] == 47
    with pytest.raises(ValueError):
        abi.pack_rule(7, protocol="GRE", remote_address="203.0.113.9")  # guard stays TCP/UDP
    with pytest.raises(ValueError):
        abi.pack_rule(abi.NETWORK_ID_START + 4, protocol="GRE", remote_port=80,
                      network_policy=True)  # port rules require TCP/UDP
    with pytest.raises(ValueError):
        abi.pack_rule(abi.NETWORK_ID_START + 5, remote_address="203.0.113.9",
                      network_policy=True, packet_default=True)  # only match_all default deny


def test_old_driver_missing_packet_or_evict_capability_is_rejected():
    device = BoundaryDevice()
    device.version = lambda: {"loaded": True, "ready": True, "abi": 2, "version": "1.8.0",
                              "capabilities": {"default_deny": True, "packet_filter": False,
                                               "policy_eviction": False, "loopback_policy": False}}
    device.driver_status = device.version
    result = _backend(device).apply(build_plan({"mode": "blocked"}))
    assert not result["ok"]
    assert "packet_filter" in result["error"] and "policy_eviction" in result["error"]
    assert device.writes == 0


def test_lan_only_follows_interface_subnet_changes_automatically(tmp_path):
    device = BoundaryDevice()
    subnets = ["192.168.1.0/24"]
    control = NetworkControl(tmp_path / "lan-state.json", backend=FakeFirewall(),
                             wfp_backend=_backend(device, subnets), resolver=lambda *a: [],
                             monitor_interval=0.05, dns_refresh_seconds=0.05)
    try:
        result = control.apply({"mode": "lan_only"})
        assert result["ok"] and device.writes == 1
        assert "192.168.1.0/24" in _networks(device.rows)

        subnets[:] = ["10.8.0.0/16"]
        tick = control._monitor_tick(force_dns=False)
        assert tick["ok"] and tick["changed"], tick
        assert device.writes == 2
        networks = _networks(device.rows)
        assert "10.8.0.0/16" in networks and "192.168.1.0/24" not in networks
        assert control.status()["dynamic"]["applies"] == 1
        assert control.status()["wfp_enforced"]
        # Unchanged tick must not rewrite the driver.
        again = control._monitor_tick(force_dns=False)
        assert again["ok"] and not again["changed"]
        assert device.writes == 2
    finally:
        control.stop_monitor()


def test_blocked_domain_follows_dns_and_keeps_last_good_on_failure(tmp_path):
    device = BoundaryDevice()
    answers = {"value": ["203.0.113.10"], "fail": False}

    def resolver(host, *_):
        assert host == "cdn.example.com"
        if answers["fail"]:
            raise OSError("dns down")
        return [(2, 1, 6, "", (answers["value"][0], 0))]

    control = NetworkControl(tmp_path / "dns-state.json", backend=FakeFirewall(),
                             wfp_backend=_backend(device, []), resolver=resolver,
                             monitor_interval=0.05, dns_refresh_seconds=0.05)
    try:
        result = control.apply({"mode": "normal", "block_addresses": ["cdn.example.com"]})
        assert result["ok"]
        before = _networks(device.rows)
        assert "203.0.113.10/32" in before

        answers["value"] = ["203.0.113.20"]
        tick = control._monitor_tick(force_dns=True)
        assert tick["ok"] and tick["changed"], tick
        after = _networks(device.rows)
        assert "203.0.113.20/32" in after and "203.0.113.10/32" not in after

        answers["fail"] = True
        tick = control._monitor_tick(force_dns=True)
        assert not tick["ok"] and not tick["changed"]
        assert _networks(device.rows) == after  # fail closed: keep last known-good rows
        assert "域名解析失败" in control.status()["dynamic"]["last_error"]
    finally:
        control.stop_monitor()


def test_monitor_thread_starts_and_stops_and_system_subnets_are_loopback_free(tmp_path):
    device = BoundaryDevice()
    control = NetworkControl(tmp_path / "thread-state.json", backend=FakeFirewall(),
                             wfp_backend=_backend(device, []), resolver=lambda *a: [],
                             monitor_interval=0.05, dns_refresh_seconds=1.0)
    started = control.start_monitor()
    assert started["ok"] and started["running"]
    assert control.stop_monitor()["ok"]
    subnets = system_local_subnets()
    assert isinstance(subnets, list)
    assert all(not item.startswith("127.") and item != "::1/128" for item in subnets)

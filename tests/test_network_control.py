"""Network-panel regressions with an in-memory WFP device and no OS writes."""
from __future__ import annotations

import json

import pytest

from dreamav import network_control
from dreamav.network import wfp_backend, wfp_cli
from dreamav.network import wfp_client as abi
from dreamav.network.wfp_policy import WfpPolicyBackend, build_netctl_rows
from dreamav.network_control import (
    NetworkControl,
    NetworkControlError,
    build_plan,
    build_restore_script,
)

APP = r"C:\Program Files\Example\client.exe"
GUARD = abi.pack_rule(7, remote_address="198.51.100.12")
PROFILE = {"name": "Domain", "enabled": False, "default_outbound": "Allow", "default_inbound": "Block"}


class FakeDevice:
    def __init__(self):
        self.rows = [GUARD]
        self.generation = 10
        self.ready = True
        self.capable = True
        self.before_write = None
        self.writes = 0
        self.open_count = 0

    def open(self, *, write=False):
        self.open_count += 1
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def version(self):
        capabilities = {"default_deny": self.capable,
                        "packet_filter": self.capable,
                        "policy_eviction": self.capable,
                        "loopback_policy": self.capable}
        return {"loaded": True, "ready": self.ready, "abi": 2,
                "version": "1.9.0" if self.capable else "1.1.0",
                "capabilities": capabilities}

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
    def __init__(self):
        self.calls = []
        self.error = None

    def status(self):
        return {"ok": False, "error": "Firewall diagnostic unavailable"}

    def restore(self, originals, disabled):
        self.calls.append((originals, disabled))
        if self.error:
            raise self.error
        return {"ok": True, "warnings": []}


@pytest.fixture
def device():
    return FakeDevice()


@pytest.fixture(autouse=True)
def isolated_audit_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(network_control, "DATA_DIR", tmp_path)


def make_wfp(device, **kwargs):
    return WfpPolicyBackend(client_factory=device.open, status_func=device.driver_status,
                            **kwargs)


def test_driver_status(device):
    assert device.driver_status()["capabilities"]["default_deny"]


@pytest.mark.parametrize("mode,deny", [
    ("normal", set()), ("outbound_only", {"inbound"}),
    ("inbound_only", {"outbound"}), ("lan_only", {"outbound", "inbound"}),
    ("whitelist", {"outbound"}), ("blocked", {"outbound", "inbound"}),
])
def test_all_modes_compile_to_owned_wfp_rules(device, monkeypatch, mode, deny):
    monkeypatch.setattr(abi, "application_id", lambda path: b"appid")
    policy = {"mode": mode, "allow_programs": [APP] if mode == "whitelist" else []}
    plan = build_plan(policy, resolver=lambda *args: [])
    wfp = make_wfp(device, subnet_provider=lambda: ["192.168.1.0/24", "::/0"])
    preview = wfp.preview(plan)
    assert preview["ok"]
    rows, entries = build_netctl_rows(plan, local_subnets=["192.168.1.0/24"])
    assert len(rows) == preview["rule_count"]
    assert len(entries) == len(rows)
    owned = [row for row in device.rows if abi.RULE.unpack(row)[3] & abi.NETWORK_POLICY]
    assert owned == []
    assert deny == set(plan["default_deny"])


def test_wfp_translation_covers_cidrs_match_all_dns_dhcp_and_v6(monkeypatch):
    monkeypatch.setattr(abi, "application_id", lambda path: b"appid")
    plan = build_plan({"mode": "whitelist", "allow_programs": [APP],
                       "allow_addresses": ["10.1.2.3/16", "2001:db8::1/64"],
                       "allow_ports": ["UDP:5353"], "allow_dns": True, "allow_dhcp": True},
                      resolver=lambda *args: [])
    rows, entries = build_netctl_rows(plan)
    unpacked = [abi.RULE.unpack(row) for row in rows]
    assert any(r[9] == 4 and r[14] & 0xff00 == 16 << 8 for r in unpacked)
    assert any(r[9] == 6 and r[14] & 0xff00 == 64 << 8 for r in unpacked)
    assert any(r[3] & abi.MATCH_ALL and r[12] == abi.ACTIONS["BLOCK"] for r in unpacked)
    assert {(r[11], r[10]) for r in unpacked if r[3] & abi.MATCH_ALL} == {
        (abi.DIRECTIONS["outbound"], abi.PROTOCOLS["ANY"]),
    }
    # allow_programs makes default-deny app-aware: it must not be enforced by
    # the packet layer where no PID/AppId context exists.
    assert all(not (r[3] & abi.PACKET_DEFAULT) for r in unpacked if r[3] & abi.MATCH_ALL)
    assert any(r[11] == abi.DIRECTIONS["outbound"] and r[8] == 53 for r in unpacked)
    assert any(r[9] == 4 and r[8] == 67 and r[7] == 68 for r in unpacked)
    assert any(r[9] == 6 and r[8] == 547 and r[7] == 546 for r in unpacked)
    lan_plan = build_plan({"mode": "lan_only", "allow_dhcp": True})
    lan_rows, _ = build_netctl_rows(lan_plan, local_subnets=["192.168.1.0/24"])
    lan_unpacked = [abi.RULE.unpack(row) for row in lan_rows]
    assert any(r[11] == abi.DIRECTIONS["inbound"] and r[9] == 4 and r[7] == 68 and r[8] == 67
               for r in lan_unpacked)
    assert any(r[11] == abi.DIRECTIONS["inbound"] and r[9] == 6 and r[7] == 546 and r[8] == 547
               for r in lan_unpacked)
    assert all(r[3] & abi.NETWORK_POLICY for r in unpacked)
    assert len(entries) == len(rows)


def test_rule_abi_validates_prefix_zero_matchall_and_network_ownership():
    zero = abi.pack_rule(abi.NETWORK_ID_START, remote_address="0.0.0.0/0",
                         action="PERMIT", network_policy=True)
    assert abi.RULE.unpack(zero)[3] & abi.PREFIXED
    assert abi.RULE.unpack(zero)[14] & 0xff00 == 0
    with pytest.raises(ValueError, match="端口规则"):
        abi.pack_rule(abi.NETWORK_ID_START, remote_port=53, action="PERMIT", network_policy=True)
    with pytest.raises(ValueError, match="编号"):
        abi.pack_rule(4, remote_address="192.0.2.1", action="PERMIT", network_policy=True)
    with pytest.raises(ValueError, match="MATCH_ALL|默认阻止"):
        abi.pack_rule(abi.NETWORK_ID_START, action="PERMIT", match_all=True, network_policy=True)


def test_wfp_apply_preserves_guard_and_status_verifies_fingerprint(device, monkeypatch, tmp_path):
    monkeypatch.setattr(abi, "application_id", lambda path: b"appid")
    firewall = FakeFirewall()
    backend = make_wfp(device)
    control = NetworkControl(tmp_path / "state.json", backend=firewall, wfp_backend=backend,
                             resolver=lambda *args: [])
    result = control.apply({"mode": "outbound_only"})
    assert result["ok"] and result["wfp_enforced"]
    assert result["wfp"]["network_rule_count"] == 1
    assert GUARD in device.rows
    assert not firewall.calls
    assert not hasattr(firewall, "_rules")
    status = control.status()
    assert status["wfp_enforced"] and not status["degraded"]
    assert not status["firewall"]["ok"]  # Firewall read failure must not undo WFP enforcement.


def test_old_driver_is_rejected_without_writing(device, monkeypatch):
    device.capable = False
    backend = make_wfp(device)
    assert not backend.apply(build_plan({"mode": "blocked"})) ["ok"]
    assert device.writes == 0 and device.rows == [GUARD]


def test_guard_clear_and_remove_preserve_panel_rules(device, monkeypatch):
    monkeypatch.setattr(wfp_backend.abi, "WfpClient", device.open)
    backend = make_wfp(device)
    plan = build_plan({"mode": "blocked"})
    assert backend.apply(plan)["ok"]
    netctl = [row for row in device.rows if abi.RULE.unpack(row)[3] & abi.NETWORK_POLICY]
    removed = wfp_backend.clear("dreamav-wfp-callout")
    assert removed["ok"] and removed["preserved_network_control"] == len(netctl)
    assert netctl == [row for row in device.rows if abi.RULE.unpack(row)[3] & abi.NETWORK_POLICY]
    key = f"callout:{abi.RULE.unpack(netctl[0])[1]}"
    assert not wfp_backend.unblock(key)["ok"]
    assert backend.restore()["ok"]
    assert device.rows == []


def test_network_cli_cannot_overwrite_or_clear_panel_policy(device, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(abi, "WfpClient", device.open)
    plan = build_plan({"mode": "blocked"})
    assert make_wfp(device).apply(plan)["ok"]
    before = list(device.rows)
    path = tmp_path / "rules.json"
    path.write_text(json.dumps([{"rule_id": abi.NETWORK_ID_START, "remote_address": "192.0.2.1",
                                 "action": "PERMIT", "network_policy": True}]))
    assert wfp_cli.main(["set-rules", str(path)]) == 1
    assert device.rows == before
    assert wfp_cli.main(["clear"]) == 0
    assert device.rows == [row for row in before if abi.RULE.unpack(row)[3] & abi.NETWORK_POLICY]


def test_owned_policy_updates_retry_cas_and_keep_concurrent_guard_rule(device):
    backend = make_wfp(device)
    plan = build_plan({"mode": "outbound_only"})

    def concurrent_guard_update():
        device.generation += 1
        device.rows.append(abi.pack_rule(8, remote_address="203.0.113.9"))

    device.before_write = concurrent_guard_update
    result = backend.apply(plan)
    assert result["ok"]
    assert {abi.RULE.unpack(row)[1] for row in device.rows} >= {7, 8}


def test_unrelated_generation_cas_conflict_is_reported_without_overwrite(device):
    backend = make_wfp(device)
    plan = build_plan({"mode": "outbound_only"})
    fingerprint = backend.apply(plan)["fingerprint"]
    device.rows = [GUARD]
    device.generation += 1
    assert backend.rollback({"fingerprint": fingerprint, "_previous_owned": []})["ok"]
    assert device.rows == [GUARD]


def test_disable_cleans_orphan_panel_rows_when_state_is_inactive(device, tmp_path):
    backend = make_wfp(device)
    rows, _ = build_netctl_rows(build_plan({"mode": "blocked"}))
    device.rows.extend(rows)
    control = NetworkControl(tmp_path / "state.json", backend=FakeFirewall(), wfp_backend=backend)
    result = control.disable()
    assert result["ok"] and result["wfp_removed"] == len(rows)
    assert device.rows == [GUARD]


def test_apply_rolls_back_wfp_if_state_save_fails(device, monkeypatch, tmp_path):
    monkeypatch.setattr(abi, "application_id", lambda path: b"appid")
    control = NetworkControl(tmp_path / "state.json", backend=FakeFirewall(), wfp_backend=make_wfp(device))
    monkeypatch.setattr(control, "_save", lambda state: (_ for _ in ()).throw(OSError("read only")))
    result = control.apply({"mode": "outbound_only"})
    assert not result["ok"] and "read only" in result["error"]
    assert device.rows == [GUARD]


def test_legacy_firewall_strategy_must_be_explicitly_restored(device, tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"active": True, "policy": {"mode": "blocked"},
                                "original_profiles": [PROFILE], "backend": "windows-firewall"}))
    firewall = FakeFirewall()
    control = NetworkControl(path, backend=firewall, wfp_backend=make_wfp(device))
    assert control.status()["legacy_firewall"]
    assert not control.apply({"mode": "outbound_only"})["ok"]
    assert not control.reconcile()["reconciled"]
    result = control.disable(force=True)
    assert result["ok"] and not result["active"]
    assert firewall.calls and not device.rows[1:]


def test_restore_attempts_wfp_cleanup_when_firewall_restore_throws(device, tmp_path):
    backend = make_wfp(device)
    assert backend.apply(build_plan({"mode": "blocked"}))["ok"]
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"active": True, "policy": {"mode": "blocked"},
                                "original_profiles": [PROFILE], "backend": "windows-firewall"}))
    firewall = FakeFirewall()
    firewall.error = OSError("firewall denied")
    control = NetworkControl(path, backend=firewall, wfp_backend=backend)
    result = control.disable(force=True)
    assert not result["ok"] and "firewall denied" in result["error"]
    assert device.rows == [GUARD]


def test_status_and_reconcile_reject_missing_or_changed_policy_without_overwrite(device, tmp_path):
    path = tmp_path / "state.json"
    backend = make_wfp(device)
    result = NetworkControl(path, backend=FakeFirewall(), wfp_backend=backend).apply({"mode": "blocked"})
    assert result["ok"]
    control = NetworkControl(path, backend=FakeFirewall(), wfp_backend=backend)
    device.rows = [GUARD]
    assert control.status()["degraded"]
    reconcile = control.reconcile()
    assert reconcile["ok"] and reconcile["reconciled"]
    assert GUARD in device.rows


def test_restore_script_uses_persistent_store_and_strict_backup_validation():
    script = build_restore_script([PROFILE], [{"instance_id": "old-allow"}])
    assert "-PolicyStore PersistentStore" in script
    assert "Remove-NetFirewallRule -ErrorAction Stop" in script
    assert "-DefaultOutboundAction $p.default_outbound" in script
    with pytest.raises(NetworkControlError):
        build_restore_script([{**PROFILE, "name": "Invalid"}], [])
    with pytest.raises(NetworkControlError):
        build_restore_script([PROFILE], [{"instance_id": 3}])


def test_wildcard_subnets_are_not_added_to_lan_mode():
    from dreamav.network.wfp_policy import _subnet_list

    assert _subnet_list(["0.0.0.0/0", "::/0", "192.168.1.0/24"]) == ["192.168.1.0/24"]


def test_corrupt_state_is_not_treated_as_a_fresh_install(tmp_path):
    path = tmp_path / "state.json"
    path.write_text("{broken", encoding="utf-8")
    control = NetworkControl(path, backend=FakeFirewall(), wfp_backend=make_wfp(FakeDevice()))
    with pytest.raises(NetworkControlError):
        control.status()


def test_default_policy_includes_blocklists():
    from dreamav.network_control import default_policy

    policy = default_policy()
    assert policy["block_addresses"] == []
    assert policy["block_ports"] == []


def test_blocklists_validate_normalize_and_reject_bad_values():
    from dreamav.network_control import validate_policy

    checked = validate_policy({
        "mode": "normal",
        "block_addresses": "203.0.113.10, 198.51.100.0/24\nMalware.Example.COM",
        "block_ports": "TCP:445; udp:1900",
    })
    assert checked["block_addresses"] == ["203.0.113.10", "198.51.100.0/24", "malware.example.com"]
    assert checked["block_ports"] == ["TCP:445", "UDP:1900"]
    with pytest.raises(NetworkControlError):
        validate_policy({"mode": "normal", "block_addresses": ["not a host!"]})
    with pytest.raises(NetworkControlError):
        validate_policy({"mode": "normal", "block_ports": ["445"]})


def test_block_addresses_resolve_domains_and_compile_to_wfp_block_rules(monkeypatch):
    monkeypatch.setattr(abi, "application_id", lambda path: b"appid")

    def resolver(host, *_):
        assert host == "malware.example.com"
        return [(2, 1, 6, "", ("203.0.113.77", 0))]

    plan = build_plan({
        "mode": "normal",
        "block_addresses": ["203.0.113.10", "198.51.100.0/24", "malware.example.com"],
        "block_ports": ["TCP:445", "UDP:1900"],
    }, resolver=resolver)
    assert plan["resolved_block_addresses"] == ["203.0.113.10/32", "198.51.100.0/24", "203.0.113.77"]
    rules = plan["rules"]
    out_addresses = [r for r in rules if "BlockAddress" in r["name"] and r["direction"] == "Outbound"]
    in_addresses = [r for r in rules if "BlockAddress" in r["name"] and r["direction"] == "Inbound"]
    assert [r["remote_address"] for r in out_addresses] == ["203.0.113.10/32", "198.51.100.0/24", "203.0.113.77"]
    assert [r["remote_address"] for r in in_addresses] == ["203.0.113.10/32", "198.51.100.0/24", "203.0.113.77"]
    assert all(r["action"] == "Block" for r in out_addresses + in_addresses)
    port_out = {r["protocol"]: r for r in rules if "BlockPort" in r["name"] and r["direction"] == "Outbound"}
    port_in = {r["protocol"]: r for r in rules if "BlockPort" in r["name"] and r["direction"] == "Inbound"}
    assert port_out["TCP"]["remote_port"] == "445" and "local_port" not in port_out["TCP"]
    assert port_in["TCP"]["local_port"] == "445" and "remote_port" not in port_in["TCP"]
    assert port_out["UDP"]["remote_port"] == "1900" and port_in["UDP"]["local_port"] == "1900"
    rows, entries = build_netctl_rows(plan)
    # Address-only rules stay protocol ANY (one rule, all IP protocols); they
    # are no longer expanded into TCP + UDP pairs.
    assert len(rows) == len(rules)
    unpacked = [abi.RULE.unpack(row) for row in rows]
    assert any(r[12] == abi.ACTIONS["BLOCK"] and r[3] & abi.REMOTE_ADDRESS and
               r[10] == abi.PROTOCOLS["ANY"] for r in unpacked)
    assert any(r[12] == abi.ACTIONS["BLOCK"] and r[3] & abi.REMOTE_ADDRESS for r in unpacked)
    assert any(r[12] == abi.ACTIONS["BLOCK"] and r[11] == abi.DIRECTIONS["outbound"] and r[8] == 445
               for r in unpacked)
    assert any(r[12] == abi.ACTIONS["BLOCK"] and r[11] == abi.DIRECTIONS["inbound"] and r[7] == 445
               for r in unpacked)


@pytest.mark.parametrize("mode", ["normal", "outbound_only", "inbound_only", "lan_only", "blocked", "whitelist"])
def test_blocklists_apply_in_every_mode(mode):
    policy = {"mode": mode, "block_addresses": ["203.0.113.10"], "block_ports": ["TCP:445"]}
    if mode == "whitelist":
        policy["allow_programs"] = [APP]
    plan = build_plan(policy, resolver=lambda *args: [])
    out = [r for r in plan["rules"] if r["action"] == "Block" and r["direction"] == "Outbound"]
    inbound = [r for r in plan["rules"] if r["action"] == "Block" and r["direction"] == "Inbound"]
    assert any(r.get("remote_address") == "203.0.113.10/32" for r in out)
    assert any(r.get("protocol") == "TCP" and r.get("remote_port") == "445" for r in out)
    assert any(r.get("remote_address") == "203.0.113.10/32" for r in inbound)
    assert any(r.get("protocol") == "TCP" and r.get("local_port") == "445" for r in inbound)


def test_blocklist_warnings_cover_unresolved_domains_and_slash_zero():
    plan = build_plan({"mode": "normal", "block_addresses": ["0.0.0.0/0", "missing.invalid"]},
                      resolver=lambda *args: [])
    assert any("黑名单包含 /0" in warning for warning in plan["warnings"])
    assert any("missing.invalid" in warning for warning in plan["warnings"])

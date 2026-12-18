"""Network-panel regressions with an in-memory WFP device and no OS writes."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from dreamav import network_control
from dreamav.network import wfp_backend, wfp_cli, wfp_client as abi
from dreamav.network.wfp_policy import WfpPolicyBackend, build_netctl_rows, split_owned
from dreamav.network_control import NetworkControl, NetworkControlError, build_plan, build_restore_script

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
        return {"loaded": True, "ready": self.ready, "abi": 2,
                "version": "1.2.0" if self.capable else "1.1.0",
                "capabilities": {"default_deny": self.capable}}

    def driver_status(self):
        return {**self.version(), "capabilities": {"default_deny": self.capable}}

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
    assert any(r[11] == abi.DIRECTIONS["outbound"] and r[8] == 53 for r in unpacked)
    assert any(r[9] == 4 and r[8] == 67 and r[7] == 68 for r in unpacked)
    assert any(r[9] == 6 and r[8] == 547 and r[7] == 546 for r in unpacked)
    assert all(r[3] & abi.NETWORK_POLICY for r in unpacked)
    assert len(entries) == len(rows)


def test_rule_abi_validates_prefix_zero_matchall_and_network_ownership():
    zero = abi.pack_rule(abi.NETWORK_ID_START, remote_address="0.0.0.0/0",
                         action="PERMIT", network_policy=True)
    assert abi.RULE.unpack(zero)[3] & abi.PREFIXED
    assert abi.RULE.unpack(zero)[14] >> 8 == 0
    with pytest.raises(ValueError, match="端口规则"):
        abi.pack_rule(abi.NETWORK_ID_START, remote_port=53, action="PERMIT", network_policy=True)
    with pytest.raises(ValueError, match="编号"):
        abi.pack_rule(4, remote_address="192.0.2.1", action="PERMIT", network_policy=True)
    with pytest.raises(ValueError, match="MATCH_ALL|默认阻止"):
        abi.pack_rule(abi.NETWORK_ID_START, action="PERMIT", match_all=True, network_policy=True)


def test_wfp_apply_preserves_guard_and_status_verifies_fingerprint(device, monkeypatch):
    monkeypatch.setattr(abi, "application_id", lambda path: b"appid")
    firewall = FakeFirewall()
    backend = make_wfp(device)
    control = NetworkControl("state.json", backend=firewall, wfp_backend=backend,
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

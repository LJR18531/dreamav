"""In-memory snapshots and temporary JSON only; no ports, WFP or lookups."""
import os
from types import SimpleNamespace

import pytest

from dreamav.partner import features as f


def _manager(tmp_path, monkeypatch, network):
    if network:
        adapter = f.MockNetworkAdapter()
        # Do not even resolve a host or a program to construct the test plan.
        monkeypatch.setattr(adapter, "preview", lambda policy: {"ok": True, "rule_count": 2})
        mgr = f.NetworkPolicyManager(tmp_path, adapter)
        merged = dict(active=True, policy={"mode": "normal"}, layer_count=1)
        monkeypatch.setattr(mgr, "_merge_layers", lambda: merged)
    else:
        adapter = f.MockFileProtectAdapter()
        mgr = f.FileProtectManager(tmp_path, adapter)
        rules = [{"native_path": "fake1"}, {"native_path": "fake2"}]
        monkeypatch.setattr(mgr, "compile_effective", lambda: rules)
    assert mgr.reapply()["applied"] is True
    assert mgr.status("peer")["applied"] is True
    return mgr, adapter


@pytest.mark.parametrize("network", [False, True])
@pytest.mark.parametrize("change", [dict(available=False), dict(connected=False), dict(applied=False),
                                    dict(active=False), dict(conflict=True), dict(degraded=True),
                                    dict(rule_count=3), dict(rule_count=True), dict(policy_signature="wrong"),
                                    dict(error="disconnected"), None])
def test_ignore_cached_success_on_drift(tmp_path, monkeypatch, network, change):
    mgr, adapter = _manager(tmp_path, monkeypatch, network)
    good = adapter.status

    def drift():
        if change is None:
            raise OSError("lost")
        return {**good(), **change}

    monkeypatch.setattr(adapter, "status", drift)
    result = mgr.status("peer")
    assert not result["applied"] and not result["adapter"]["applied"]
    assert "policy_signature" not in result["adapter"]
    monkeypatch.setattr(adapter, "status", good)
    assert mgr.status("peer")["applied"] and adapter.apply_calls == 1


@pytest.mark.parametrize("network", [False, True])
def test_failed_retry_invalidates_old_success_but_retains_cleanup(tmp_path, monkeypatch, network):
    mgr, adapter = _manager(tmp_path, monkeypatch, network)
    monkeypatch.setattr(adapter, "apply", lambda policy: {"ok": True, "applied": False})
    assert not mgr.reapply()["ok"] and not mgr.status("peer")["applied"]
    assert not mgr._runtime()["applied"] and mgr._runtime()["cleanup_pending"]
    if network:
        monkeypatch.setattr(mgr, "_merge_layers", lambda: {"active": False})
        assert mgr.reapply()["disabled"] and adapter.disable_calls == 1
    else:
        monkeypatch.setattr(mgr, "compile_effective", lambda: [])
        assert mgr.reapply()["cleared"] and adapter.clear_calls == 1
    assert not mgr._runtime()["cleanup_pending"]


def test_wfp_requires_live_rows_not_just_an_active_policy(tmp_path, monkeypatch):
    mgr, adapter = _manager(tmp_path, monkeypatch, True)
    good = adapter.status()
    monkeypatch.setattr(adapter, "status", lambda: {**good, "active": True, "wfp_enforced": False})
    assert not mgr.status("peer")["applied"] and not mgr.reapply()["applied"]
    snapshot = dict(ok=True, active=True, wfp_enforced=True, rule_count=2,
                    wfp=dict(available=True, owned_rule_count=2, expected_rule_count=2))
    assert f.RealNetworkAdapter._enforced(snapshot)
    for change in (dict(wfp_enforced=False), dict(rule_count=1), dict(degraded=True)):
        assert not f.RealNetworkAdapter._enforced({**snapshot, **change})


def test_filter_status_does_not_acquire_port_and_requires_matching_generation(monkeypatch):
    adapter = f.RealFileProtectAdapter()
    monkeypatch.setattr(adapter, "_ensure_client", lambda: pytest.fail("exclusive port"))
    assert not adapter.status()["available"]
    raw = dict(enabled=1, controller_connected=1, controller_pid=os.getpid(), generation=9,
               rule_count=1, process_count=0)
    fake = SimpleNamespace(access_begin=lambda: None, access_add_rule=lambda *a, **k: None,
                           access_commit=lambda: None, access_status=lambda: dict(raw))
    adapter._client = fake
    monkeypatch.setattr(adapter, "_ensure_client", lambda: fake)
    assert adapter.apply([{"native_path": "fake"}])["applied"]
    for field in raw:
        raw[field] += 1
        assert not adapter.status()["applied"]
        raw[field] -= 1
        assert adapter.status()["applied"]

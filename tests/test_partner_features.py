from __future__ import annotations

import json
import os
import time

import pytest

from dreamav.ipc import protocol as p
from dreamav.partner import builtins as builtin_rules_mod
from dreamav.partner.backend import MockBackend
from dreamav.partner.config import PeerRegistry
from dreamav.partner.engine import validate_rule_for_loader
from dreamav.partner.features import (FileProtectManager, MockFileProtectAdapter,
                                      MockNetworkAdapter, NetworkPolicyManager,
                                      RealNetworkAdapter, load_builtin_policy)
from dreamav.partner.protect import ProcessProtectionManager
from dreamav.partner.rules import RuleStore
from dreamav.partner.service import LoaderService

SECRET_A = "aa" * 32
SECRET_B = "bb" * 32
PEER_A = "partner.alpha"
PEER_B = "partner.beta"
ALL_FEATURE_PERMISSIONS = [
    "system.read", "events.read", "events.publish", "rules.read", "rules.simulate",
    "rules.write", "response.request", "protection.read", "protection.write",
    "ppl.read", "ppl.write",
    "driver.read", "driver.write",
    "file_protect.read", "file_protect.write", "network.read", "network.write",
]


def _write_peers(path, *, a_permissions=None, b_permissions=None):
    rows = [
        {"peer_id": PEER_A, "name": "Alpha", "secret_hex": SECRET_A, "enabled": True,
         "permissions": list(ALL_FEATURE_PERMISSIONS if a_permissions is None else a_permissions)},
        {"peer_id": PEER_B, "name": "Beta", "secret_hex": SECRET_B, "enabled": True,
         "permissions": list(ALL_FEATURE_PERMISSIONS if b_permissions is None else b_permissions)},
    ]
    path.write_text(json.dumps({"schema": "dreamav.peers.v1", "peers": rows}),
                    encoding="utf-8")
    return PeerRegistry(path)


def _make_service(tmp_path, *, a_permissions=None, b_permissions=None, backend=None,
                  protection_manager=None, file_adapter=None, network_adapter=None,
                  builtin_policy=None):
    registry = _write_peers(tmp_path / "peers.json", a_permissions=a_permissions,
                            b_permissions=b_permissions)
    store = RuleStore(tmp_path / "rules")
    backend = backend if backend is not None else MockBackend()
    service = LoaderService(
        registry, store, backend, audit_path=tmp_path / "logs" / "audit.jsonl",
        feature_dir=tmp_path / "features", builtin_policy=builtin_policy,
        protection_manager=protection_manager, file_adapter=file_adapter,
        network_adapter=network_adapter)
    return service, registry, backend


def _rule(rule_id, *, enforcement="alert", events=None, condition=None, severity="high"):
    return {
        "schema": "dreamav.rule.v1", "id": rule_id, "title": "feature test",
        "severity": severity, "action_hint": "alert",
        "events": events or ["process_create"],
        "condition": condition or {"field": "subject.image", "op": "iequals",
                                   "value": r"C:\Temp\none.exe"},
        "enforcement": enforcement, "enabled": True,
    }


def _event(image=r"C:\Users\Public\payload.exe", pid=6000, event="process_create",
           category="process", action="observed", **extra):
    ctx = {"event": event, "source": "r0", "category": category, "action": action,
           "subject": {"pid": pid, "parent_pid": 100, "image": image},
           "object": {}, "labels": []}
    ctx.update(extra)
    return ctx


def _process_event(pid, image=r"C:\Temp\none.exe", **extra):
    ctx = _event(image=image, pid=pid, **extra)
    ctx["subject"]["create_time"] = 0
    return ctx


class _FakeLookups:
    def __init__(self, images, times=None):
        self.images = dict(images)
        self.times = dict(times or {})

    def image(self, pid):
        return self.images.get(pid)

    def create_time(self, pid):
        return self.times.get(pid)


def _protection_manager(tmp_path, backend, lookups, *, current_pid=999999):
    return ProcessProtectionManager(
        backend, tmp_path / "features" / "protection.json",
        image_lookup=lookups.image, create_time_lookup=lookups.create_time,
        current_pid=current_pid)


def _protected_file(path, content=b"MZ"):
    path.write_bytes(content)
    return str(path)


# ---------------------------------------------------------------------------
# Built-in rules + custom rules coexistence
# ---------------------------------------------------------------------------
def test_builtin_rules_reserved_namespace_and_cannot_be_weakened(tmp_path):
    service, registry, backend = _make_service(tmp_path)
    peer_a = registry.get(PEER_A)
    assert peer_a is not None
    listed = service.handle_request(peer_a, "rules.builtins", {})
    assert listed["immutable"] is True and listed["source"] == "builtin"
    ids = [rule["id"] for rule in listed["rules"]]
    assert "builtin.process.public_execution" in ids
    assert all(item.startswith("builtin.") for item in ids)
    assert all(rule["immutable"] is True for rule in listed["rules"])

    # Reserved namespace can never be created, validated or mutated by a partner.
    with pytest.raises(p.ProtocolError) as excinfo:
        validate_rule_for_loader(_rule("builtin.evil"))
    assert excinfo.value.code == p.ERR_RULE_INVALID
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "rules.create", {"rule": _rule("builtin.evil")})
    assert excinfo.value.code == p.ERR_RULE_INVALID
    for method, params in (
        ("rules.get", {"rule_id": "builtin.process.public_execution"}),
        ("rules.update", {"rule_id": "builtin.process.public_execution",
                          "rule": _rule("builtin.process.public_execution")}),
        ("rules.delete", {"rule_id": "builtin.process.public_execution"}),
        ("rules.set_enabled", {"rule_id": "builtin.process.public_execution",
                               "enabled": False}),
    ):
        with pytest.raises(p.ProtocolError) as excinfo:
            service.handle_request(peer_a, method, params)
        assert excinfo.value.code == p.ERR_FORBIDDEN

    # A weak custom rule cannot weaken a matching built-in alert.
    service.handle_request(peer_a, "rules.create", {"rule": _rule(
        "partner.alpha.public", enforcement="record",
        condition={"field": "subject.image", "op": "icontains", "value": r"\Users\Public"})})
    backend.push_event(_event())
    polled = service.handle_request(peer_a, "events.poll", {"since_seq": 0})
    row = polled["events"][0]
    event = row["event"]
    assert "builtin.process.public_execution" in event["object"]["matched_rules"]
    assert "partner.alpha.public" in event["object"]["matched_rules"]
    assert event["object"]["enforcement"] == "alert"
    assert "dreamav-builtin" in event["labels"]
    assert event["action"] == "alerted"

    # A stronger custom terminate rule wins without the built-in rule being touched.
    service.handle_request(peer_a, "rules.create", {"rule": _rule(
        "partner.alpha.kill", enforcement="terminate",
        condition={"field": "subject.image", "op": "icontains", "value": r"\Users\Public"})})
    backend.push_event(_event(pid=6001))
    polled = service.handle_request(peer_a, "events.poll", {"since_seq": 1})
    event = polled["events"][0]["event"]
    assert event["object"]["enforcement"] == "terminate"
    assert event["action"] == "terminated"
    assert backend.terminated == [{"process_id": 6001, "create_time": 0}]
    # Built-in alert still matched alongside the custom rule.
    assert "builtin.process.public_execution" in event["object"]["matched_rules"]

    # Evaluate/simulate can include built-ins on demand and select one by id.
    evaluated = service.handle_request(peer_a, "rules.evaluate", {
        "events": [_event(image=r"C:\Users\Public\a.exe"), _process_event(77)],
        "include_builtin": True})
    assert evaluated["results"][0]["matched"] is True
    assert any(m["rule_id"] == "builtin.process.public_execution"
               for m in evaluated["results"][0]["matches"])
    sim = service.handle_request(peer_a, "rules.simulate", {
        "rule_id": "builtin.process.public_execution", "event": _event()})
    assert sim["matched"] is True
    with pytest.raises(p.ProtocolError):
        service.handle_request(peer_a, "rules.evaluate", {
            "events": [_event()], "include_builtin": "yes"})


def test_expanded_builtin_rules_and_parent_image_rule_in_service(tmp_path):
    service, registry, backend = _make_service(tmp_path)
    peer_a = registry.get(PEER_A)
    context = {
        "event": "process_create", "source": "wesp", "category": "process",
        "action": "observed",
        "subject": {"pid": 7001, "parent_pid": 100,
                    "image": r"C:\Windows\System32\cmd.exe",
                    "parent_image": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"},
        "object": {}, "labels": [],
    }
    backend.push_event(context)
    polled = service.handle_request(peer_a, "events.poll", {"since_seq": 0})
    event = polled["events"][0]["event"]
    assert "builtin.process.office_shell" in event["object"]["matched_rules"]
    assert event["action"] == "alerted"
    assert "dreamav-builtin" in event["labels"]
    # Event-indexed built-in evaluation only sees rules declared for this event.
    assert all("process_create" in rule["events"]
               for rule in service._builtin_rules_by_event["process_create"])

    service.handle_request(peer_a, "rules.create", {"rule": _rule(
        "partner.alpha.parent_chain", events=["process_create"],
        condition={"all": [
            {"field": "subject.parent_image", "op": "iregex",
             "value": r"\\winword\.exe$"},
            {"field": "subject.image", "op": "iregex", "value": r"\\cmd\.exe$"},
        ]})})
    sim = service.handle_request(peer_a, "rules.simulate", {
        "rule_id": "partner.alpha.parent_chain", "event": context})
    assert sim["matched"] is True
    sim_benign = service.handle_request(peer_a, "rules.simulate", {
        "rule_id": "partner.alpha.parent_chain",
        "event": {**context, "subject": {"image": r"C:\Windows\System32\cmd.exe",
                                         "parent_image": r"C:\Windows\explorer.exe"}}})
    assert sim_benign["matched"] is False


def test_multi_peer_rules_and_builtin_share_one_action_and_stay_isolated(tmp_path):
    service, registry, backend = _make_service(tmp_path)
    peer_a = registry.get(PEER_A)
    peer_b = registry.get(PEER_B)
    condition = {"field": "subject.image", "op": "iequals",
                 "value": r"C:\Users\Public\shared.exe"}
    for peer, rule_id in ((peer_a, "partner.alpha.kill"), (peer_b, "partner.beta.kill")):
        service.handle_request(peer, "rules.create", {
            "rule": _rule(rule_id, enforcement="terminate", condition=condition)})
    backend.push_event(_event(image=r"C:\Users\Public\shared.exe", pid=7000))
    poll_a = service.handle_request(peer_a, "events.poll", {"since_seq": 0})
    poll_b = service.handle_request(peer_b, "events.poll", {"since_seq": 0})
    assert len(backend.terminated) == 1
    event_a = poll_a["events"][0]["event"]
    event_b = poll_b["events"][0]["event"]
    assert event_a["action"] == event_b["action"] == "terminated"
    assert "partner.alpha.kill" in event_a["object"]["matched_rules"]
    assert "partner.beta.kill" not in event_a["object"]["matched_rules"]
    assert "partner.beta.kill" in event_b["object"]["matched_rules"]
    assert "partner.alpha.kill" not in event_b["object"]["matched_rules"]
    assert "builtin.process.public_execution" in event_a["object"]["matched_rules"]


def test_background_poller_enforces_builtin_and_custom_without_events_poll(tmp_path):
    service, registry, backend = _make_service(tmp_path)
    peer_a = registry.get(PEER_A)
    service.handle_request(peer_a, "rules.create", {"rule": _rule(
        "partner.alpha.bg", enforcement="terminate",
        condition={"field": "subject.image", "op": "icontains", "value": r"\Users\Public"})})
    backend.push_event(_event(pid=7100))
    assert service.start_background_poll(0.05) is True
    deadline = time.time() + 3.0
    while time.time() < deadline and not backend.terminated:
        time.sleep(0.02)
    assert backend.terminated == [{"process_id": 7100, "create_time": 0}]
    polled = service.handle_request(peer_a, "events.poll", {"since_seq": 0})
    assert len(polled["events"]) == 1
    assert polled["events"][0]["event"]["action"] == "terminated"
    status = service.handle_request(peer_a, "driver.status", {})
    assert status["background_poll"]["running"] is True
    service.close()
    assert service._background_thread is None


# ---------------------------------------------------------------------------
# Process self-protection declarations
# ---------------------------------------------------------------------------
def test_process_protection_declare_share_unprotect_and_isolation(tmp_path):
    backend = MockBackend()
    lookups = _FakeLookups({111: r"C:\Apps\agent.exe", 222: r"C:\Apps\other.exe",
                            888: r"C:\Apps\builtin.exe"},
                           {111: 100, 222: 200, 888: 300})
    manager = _protection_manager(tmp_path, backend, lookups, current_pid=999)
    service, registry, _ = _make_service(tmp_path, backend=backend,
                                         protection_manager=manager)
    peer_a = registry.get(PEER_A)
    peer_b = registry.get(PEER_B)

    result = service.handle_request(peer_a, "protection.protect_process", {
        "process_id": 111, "image": r"C:\Apps\agent.exe", "create_time": 100,
        "label": "agent"})
    assert result["entry"]["owner_kind"] == "partner"
    assert result["entry"]["owner"] == "self"
    assert result["already_protected"] is False
    assert backend.protected_pids == [111]
    assert backend.protection_mode == "enabled"

    # Second peer shares the underlying kernel entry instead of conflicting.
    shared = service.handle_request(peer_b, "protection.protect_process", {
        "process_id": 111})
    assert shared["shared"] is True and shared["entry"]["owner"] == "self"
    assert backend.protected_pids == [111]

    # PID reuse / wrong image / wrong creation time / forbidden PIDs.
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "protection.protect_process", {
            "process_id": 111, "image": r"C:\Apps\other.exe"})
    assert excinfo.value.code == p.ERR_CONFLICT
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "protection.protect_process", {
            "process_id": 111, "create_time": 999})
    assert excinfo.value.code == p.ERR_CONFLICT
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "protection.protect_process", {"process_id": 333})
    assert excinfo.value.code == p.ERR_INVALID_PARAMS
    for forbidden in (4, 999):
        with pytest.raises(p.ProtocolError) as excinfo:
            service.handle_request(peer_a, "protection.protect_process",
                                   {"process_id": forbidden})
        assert excinfo.value.code == p.ERR_FORBIDDEN

    # Builtin declarations are visible but immutable.
    builtin = service.protection.add_builtin(888, image=r"C:\Apps\builtin.exe",
                                             create_time=300, label="builtin")
    assert builtin["entry"]["owner_kind"] == "builtin"
    listed = service.handle_request(peer_a, "protection.list", {})
    kinds = {entry["process_id"]: entry["owner_kind"] for entry in listed["entries"]}
    assert kinds[888] == "builtin" and kinds[111] == "partner"
    assert all(entry["process_id"] != 222 for entry in listed["entries"])
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "protection.unprotect_process",
                               {"process_id": 888})
    assert excinfo.value.code == p.ERR_FORBIDDEN

    # Shared declaration survives until the last owner withdraws.
    removed = service.handle_request(peer_a, "protection.unprotect_process",
                                     {"process_id": 111})
    assert removed["removed"] is True and removed["driver_removed"] is False
    assert removed["shared_with_other_owners"] is True
    assert 111 in backend.protected_pids
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "protection.unprotect_process",
                               {"process_id": 111})
    assert excinfo.value.code == p.ERR_NOT_FOUND
    removed_b = service.handle_request(peer_b, "protection.unprotect_process",
                                       {"process_id": 111})
    assert removed_b["driver_removed"] is True
    assert 111 not in backend.protected_pids

    # Peer isolation: own declarations only, no other peer's entries.
    service.handle_request(peer_a, "protection.protect_process", {"process_id": 222})
    status_b = service.handle_request(peer_b, "protection.status", {})
    assert all(entry["process_id"] != 222 for entry in status_b["entries"])
    assert "protected_pids" not in status_b["backend"]
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_b, "protection.unprotect_process",
                               {"process_id": 222})
    assert excinfo.value.code == p.ERR_NOT_FOUND


def test_process_protection_persistence_restore_prunes_reused_pid(tmp_path):
    lookups = _FakeLookups({111: r"C:\Apps\agent.exe"}, {111: 100})
    backend1 = MockBackend()
    manager = _protection_manager(tmp_path, backend1, lookups)
    manager.protect(PEER_A, 111)
    assert backend1.protected_pids == [111]

    # Restart with a new backend: live matching PID is re-applied.
    backend2 = MockBackend()
    manager2 = _protection_manager(tmp_path, backend2, lookups)
    report = manager2.restore()
    assert report["ok"] is True and report["applied"] == [111]
    assert backend2.protected_pids == [111]

    # PID reuse: same PID now belongs to another image/creation time -> pruned.
    reused = _FakeLookups({111: r"C:\Other\reused.exe"}, {111: 200})
    backend3 = MockBackend()
    manager3 = _protection_manager(tmp_path, backend3, reused)
    report3 = manager3.restore()
    assert report3["pruned"] and report3["applied"] == []
    assert backend3.protected_pids == []


def test_protection_dispatch_permissions_and_start_features(tmp_path):
    backend = MockBackend()
    lookups = _FakeLookups({111: r"C:\Apps\agent.exe", 999: r"C:\Apps\loader.exe"},
                           {111: 100, 999: 500})
    manager = _protection_manager(tmp_path, backend, lookups, current_pid=999)
    policy = {**builtin_policy_skeleton(), "protected_processes": [
        {"process_id": 111, "image": r"C:\Apps\agent.exe", "create_time": 100,
         "label": "builtin agent"}]}
    service, registry, _ = _make_service(
        tmp_path, backend=backend, protection_manager=manager, builtin_policy=policy,
        a_permissions=["system.read"], b_permissions=["protection.read"])
    peer_a = registry.get(PEER_A)
    peer_b = registry.get(PEER_B)
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "protection.status", {})
    assert excinfo.value.code == p.ERR_FORBIDDEN
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_b, "protection.protect_process", {"process_id": 111})
    assert excinfo.value.code == p.ERR_FORBIDDEN
    report = service.start_features(loader_pid=999, self_protect=True,
                                    background_poll_interval=None)
    assert report["ok"] is True
    assert report["loader_protection"]["entry"]["owner_kind"] == "loader"
    assert len(report["builtin_protection"]) == 1
    assert 111 in backend.protected_pids and 999 in backend.protected_pids
    status = service.handle_request(peer_b, "protection.status", {})
    kinds = {entry["process_id"]: entry["owner_kind"] for entry in status["entries"]}
    assert kinds == {111: "builtin", 999: "loader"}


# ---------------------------------------------------------------------------
# Advanced file protection layers
# ---------------------------------------------------------------------------
def builtin_policy_skeleton():
    return {"schema": "dreamav.partner.builtin.v1",
            "file_protect": {"enabled": False, "items": []},
            "network": {"enabled": False, "policy": None},
            "protected_processes": []}


def _make_file_fixture(tmp_path):
    protected_builtin = tmp_path / "builtin_protected"
    protected_builtin.mkdir()
    (protected_builtin / "secret.txt").write_text("builtin", encoding="utf-8")
    partner_dir = tmp_path / "partner_protected"
    partner_dir.mkdir()
    (partner_dir / "data.txt").write_text("partner", encoding="utf-8")
    proc_a = _protected_file(tmp_path / "proc_a.exe")
    proc_b = _protected_file(tmp_path / "proc_b.exe")
    return protected_builtin, partner_dir, proc_a, proc_b


def test_file_protection_builtin_and_partner_layers_merge_without_conflict(tmp_path):
    builtin_dir, partner_dir, proc_a, proc_b = _make_file_fixture(tmp_path)
    policy = builtin_policy_skeleton()
    policy["file_protect"] = {"enabled": True, "items": [{
        "path": str(builtin_dir), "kind": "directory", "label": "builtin protected",
        "processes": [{"path": proc_a, "permissions": ["read"]}]}]}
    adapter = MockFileProtectAdapter()
    service, registry, _ = _make_service(
        tmp_path, builtin_policy=policy, file_adapter=adapter)
    peer_a = registry.get(PEER_A)
    peer_b = registry.get(PEER_B)
    service.start_features(background_poll_interval=None)

    status = service.handle_request(peer_a, "file_protect.status", {})
    assert status["builtin"]["enabled"] is True
    assert len(status["builtin"]["items"]) == 1
    assert adapter.applied is True and len(adapter.applied_rules) == 1

    # Built-in path cannot be redefined, granted or removed by a partner.
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "file_protect.add_path", {
            "path": str(builtin_dir), "kind": "directory"})
    assert excinfo.value.code == p.ERR_CONFLICT
    builtin_id = status["builtin"]["items"][0]["id"]
    for method, params in (
        ("file_protect.remove_path", {"item_id": builtin_id}),
        ("file_protect.grant", {"item_id": builtin_id, "process_path": proc_b,
                                "permissions": ["read"]}),
        ("file_protect.revoke", {"item_id": builtin_id, "process_path": proc_a}),
    ):
        with pytest.raises(p.ProtocolError) as excinfo:
            service.handle_request(peer_a, method, params)
        assert excinfo.value.code == p.ERR_FORBIDDEN

    # Partner adds its own path and grants rights.
    added_a = service.handle_request(peer_a, "file_protect.add_path", {
        "path": str(partner_dir), "kind": "directory", "label": "alpha"})
    item_a = added_a["item"]["id"]
    granted = service.handle_request(peer_a, "file_protect.grant", {
        "item_id": item_a, "process_path": proc_b, "permissions": ["read", "write"]})
    assert granted["process"]["permission_bits"] == 3
    assert len(adapter.applied_rules) == 2
    by_path = {rule["path"].lower(): rule for rule in adapter.applied_rules}
    assert os.path.normcase(str(partner_dir)) in by_path or any(
        os.path.normcase(rule["path"]) == os.path.normcase(str(partner_dir))
        for rule in adapter.applied_rules)
    partner_rule = next(rule for rule in adapter.applied_rules
                        if os.path.normcase(rule["path"]) == os.path.normcase(str(partner_dir)))
    assert partner_rule["processes"][0]["permission_bits"] == 3

    # Peer B protects the same path; grants union, removal by one keeps it alive.
    added_b = service.handle_request(peer_b, "file_protect.add_path", {
        "path": str(partner_dir), "kind": "directory", "label": "beta"})
    item_b = added_b["item"]["id"]
    service.handle_request(peer_b, "file_protect.grant", {
        "item_id": item_b, "process_path": proc_b, "permissions": "delete"})
    merged_rule = next(rule for rule in adapter.applied_rules
                       if os.path.normcase(rule["path"]) == os.path.normcase(str(partner_dir)))
    assert merged_rule["processes"][0]["permission_bits"] == 3 | 4
    # A only sees builtin + its own layer, B only sees builtin + its own layer.
    status_b = service.handle_request(peer_b, "file_protect.status", {})
    assert [item["label"] for item in status_b["peer_layer"]["items"]] == ["beta"]
    assert all(item["label"] != "alpha" for item in status_b["peer_layer"]["items"])
    removed_a = service.handle_request(peer_a, "file_protect.remove_path",
                                       {"item_id": item_a})
    assert removed_a["apply"]["applied"] is True
    remaining = [os.path.normcase(rule["path"]) for rule in adapter.applied_rules]
    assert os.path.normcase(str(partner_dir)) in remaining

    # Disabling B's layer removes the partner path but keeps the builtin rule.
    disabled = service.handle_request(peer_b, "file_protect.set_enabled", {"enabled": False})
    assert disabled["apply"]["applied"] is True
    assert len(adapter.applied_rules) == 1
    assert os.path.normcase(adapter.applied_rules[0]["path"]) == \
        os.path.normcase(str(builtin_dir))


def test_file_protection_degraded_adapter_persists_and_reapply(tmp_path):
    builtin_dir, partner_dir, proc_a, proc_b = _make_file_fixture(tmp_path)
    target_file = partner_dir / "data.txt"
    adapter = MockFileProtectAdapter()
    adapter.fail_error = "cannot connect DreamAVFilter protect port"
    adapter.fail_conflict = True
    service, registry, _ = _make_service(tmp_path, file_adapter=adapter)
    peer_a = registry.get(PEER_A)
    added = service.handle_request(peer_a, "file_protect.add_path", {
        "path": str(target_file), "kind": "file"})
    assert added["apply"]["ok"] is False
    assert added["apply"]["applied"] is False
    assert added["apply"]["conflict"] is True
    assert "cannot connect" in added["apply"]["apply_error"]
    status = service.handle_request(peer_a, "file_protect.status", {})
    assert status["peer_layer"]["items"][0]["id"] == added["item"]["id"]
    assert status["applied"] is False
    adapter.fail_error = ""
    adapter.fail_conflict = False
    reapplied = service.handle_request(peer_a, "file_protect.reapply", {})
    assert reapplied["ok"] is True and reapplied["applied"] is True
    assert len(adapter.applied_rules) == 1


def test_builtin_policy_file_validation(tmp_path):
    protected = tmp_path / "data"
    protected.mkdir()
    exe = tmp_path / "tool.exe"
    exe.write_bytes(b"MZ")
    path = tmp_path / "builtin_policy.json"
    path.write_text(json.dumps({
        "schema": "dreamav.partner.builtin.v1",
        "file_protect": {"enabled": True, "items": [{
            "path": str(protected), "kind": "directory",
            "processes": [{"path": str(exe), "permissions": ["read"]}]}]},
        "network": {"enabled": False, "policy": None},
        "protected_processes": [{"process_id": 123, "image": str(exe)}],
    }), encoding="utf-8")
    loaded = load_builtin_policy(path)
    assert loaded["file_protect"]["enabled"] is True
    assert loaded["protected_processes"][0]["process_id"] == 123
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema": "wrong"}), encoding="utf-8")
    with pytest.raises(ValueError):
        load_builtin_policy(bad)


# ---------------------------------------------------------------------------
# Network-control layers
# ---------------------------------------------------------------------------
def test_network_layers_mode_conflicts_and_block_wins(tmp_path):
    builtin_dir, partner_dir, proc_a, proc_b = _make_file_fixture(tmp_path)
    policy = builtin_policy_skeleton()
    policy["network"] = {"enabled": True, "policy": {
        "mode": "normal", "block_addresses": ["10.0.0.1"],
        "block_programs": [proc_a]}}
    adapter = MockNetworkAdapter()
    service, registry, _ = _make_service(
        tmp_path, builtin_policy=policy, network_adapter=adapter)
    peer_a = registry.get(PEER_A)
    peer_b = registry.get(PEER_B)

    status = service.handle_request(peer_a, "network.status", {})
    assert status["builtin"]["enabled"] is True
    assert status["peer_layer"]["configured"] is False

    result_a = service.handle_request(peer_a, "network.set_policy", {
        "policy": {"mode": "normal",
                   "allow_addresses": ["10.0.0.1", "1.1.1.1"],
                   "allow_programs": [proc_a, proc_b]}})
    assert result_a["apply"]["ok"] is True
    assert result_a["apply"]["applied"] is True
    applied = adapter.applied_policy
    assert applied is not None
    assert "10.0.0.1" not in applied["allow_addresses"]
    assert "1.1.1.1" in applied["allow_addresses"]
    assert "10.0.0.1" in applied["block_addresses"]
    assert proc_a not in applied["allow_programs"]
    assert proc_a in applied["block_programs"]
    assert result_a["apply"]["effective"]["conflicts"] == [
        {"type": "program", "value": proc_a, "resolution": "block_wins"},
        {"type": "address", "value": "10.0.0.1", "resolution": "block_wins"},
    ]

    # B cannot set a conflicting non-normal mode while another layer holds one...
    # (A is still normal here, so let B switch first and then reject A's whitelist.)
    switched = service.handle_request(peer_b, "network.set_policy", {
        "policy": {"mode": "blocked", "block_addresses": ["2.2.2.2"]}})
    assert switched["apply"]["effective"]["mode"] == "blocked"
    # Adding deny lists while normal does not conflict with the builtin layer.
    result_b = service.handle_request(peer_a, "network.set_policy", {
        "policy": {"mode": "normal", "block_addresses": ["2.2.2.2"]}})
    assert result_b["apply"]["ok"] is True
    assert "2.2.2.2" in adapter.applied_policy["block_addresses"]
    assert adapter.applied_policy["mode"] == "blocked"
    # Now A trying whitelist must fail with ERR_CONFLICT.
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "network.set_policy", {
            "policy": {"mode": "whitelist", "allow_addresses": ["8.8.8.8"]}})
    assert excinfo.value.code == p.ERR_CONFLICT
    assert adapter.applied_policy["mode"] == "blocked"
    # B status never exposes A's layer or raw merged policy.
    status_b = service.handle_request(peer_b, "network.status", {})
    assert status_b["peer_layer"]["policy"]["mode"] == "blocked"
    assert "allow_addresses" in status_b["peer_layer"]["policy"]
    assert "1.1.1.1" not in json.dumps(status_b, ensure_ascii=False)

    # Clearing B returns to normal mode with builtin deny lists still present.
    cleared = service.handle_request(peer_b, "network.clear", {})
    assert cleared["cleared"] is True
    assert cleared["apply"]["effective"]["mode"] == "normal"
    assert "10.0.0.1" in adapter.applied_policy["block_addresses"]

    # Preview does not persist or apply.
    before = json.dumps(adapter.applied_policy, sort_keys=True)
    preview = service.handle_request(peer_a, "network.preview", {
        "policy": {"mode": "normal", "block_ports": ["TCP:4444"]}})
    assert preview["active"] is True and preview["plan"]["rule_count"] > 0
    assert json.dumps(adapter.applied_policy, sort_keys=True) == before
    assert "TCP:4444" not in json.dumps(
        service.handle_request(peer_a, "network.status", {})["peer_layer"], ensure_ascii=False)


def test_network_builtin_mode_conflict_and_external_conflict(tmp_path, monkeypatch):
    policy = builtin_policy_skeleton()
    policy["network"] = {"enabled": True, "policy": {
        "mode": "whitelist", "allow_addresses": ["9.9.9.9"]}}
    adapter = MockNetworkAdapter()
    service, registry, _ = _make_service(
        tmp_path, builtin_policy=policy, network_adapter=adapter)
    peer_a = registry.get(PEER_A)
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "network.set_policy", {
            "policy": {"mode": "blocked"}})
    assert excinfo.value.code == p.ERR_CONFLICT
    # A normal-mode partner layer cannot weaken the builtin whitelist mode.
    ok = service.handle_request(peer_a, "network.set_policy", {
        "policy": {"mode": "normal", "block_addresses": ["4.4.4.4"]}})
    assert ok["apply"]["effective"]["mode"] == "whitelist"
    assert adapter.applied_policy["mode"] == "whitelist"
    assert "9.9.9.9" in adapter.applied_policy["allow_addresses"]
    assert "4.4.4.4" in adapter.applied_policy["block_addresses"]

    # Real adapter refuses to overwrite an active main-app network policy.
    import dreamav.config as config_mod
    fake_data = tmp_path / "main_data"
    (fake_data / "security").mkdir(parents=True)
    (fake_data / "security" / "network_policy.json").write_text(
        json.dumps({"version": 2, "active": True,
                    "policy": {"mode": "normal"}, "backend": "dreamav-wfp-callout"}),
        encoding="utf-8")
    monkeypatch.setattr(config_mod, "DATA_DIR", fake_data)
    real = RealNetworkAdapter(tmp_path / "features" / "network_control.json")
    conflict = real.apply({"mode": "normal"})
    assert conflict["ok"] is False and conflict["conflict"] is True
    assert "main network control" in conflict["error"]


def test_network_permissions_and_degraded_apply(tmp_path):
    adapter = MockNetworkAdapter()
    adapter.fail_error = "DreamAVWfp not ready"
    service, registry, _ = _make_service(
        tmp_path, network_adapter=adapter, a_permissions=["network.read"],
        b_permissions=["network.read", "network.write"])
    peer_a = registry.get(PEER_A)
    peer_b = registry.get(PEER_B)
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "network.set_policy", {"policy": {"mode": "normal"}})
    assert excinfo.value.code == p.ERR_FORBIDDEN
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "network.reapply", {})
    assert excinfo.value.code == p.ERR_FORBIDDEN
    degraded = service.handle_request(peer_b, "network.set_policy", {
        "policy": {"mode": "normal", "block_addresses": ["3.3.3.3"]}})
    assert degraded["apply"]["ok"] is False and degraded["apply"]["applied"] is False
    assert "DreamAVWfp" in degraded["apply"]["apply_error"]
    status = service.handle_request(peer_b, "network.status", {})
    assert status["peer_layer"]["enabled"] is True
    assert status["applied"] is False
    adapter.fail_error = ""
    reapplied = service.handle_request(peer_b, "network.reapply", {})
    assert reapplied["ok"] is True and reapplied["applied"] is True
    assert adapter.applied_policy["block_addresses"] == ["3.3.3.3"]


def test_capabilities_permissions_and_default_least_privilege(tmp_path):
    for permission in ("protection.read", "protection.write", "ppl.read", "ppl.write",
                       "driver.read", "driver.write",
                       "file_protect.read", "file_protect.write", "network.read",
                       "network.write"):
        assert permission in p.PERMISSIONS
    service, registry, backend = _make_service(tmp_path)
    peer_a = registry.get(PEER_A)
    caps = service.handle_request(peer_a, "system.capabilities", {})
    for method in ("rules.builtins", "protection.protect_process",
                   "protection.ppl_status", "protection.set_ppl",
                   "protection.clear_ppl", "drivers.catalog", "drivers.status",
                   "drivers.invoke",
                   "file_protect.add_path", "network.set_policy", "network.clear"):
        assert method in caps["methods"]
    assert caps["builtin_rules"]["count"] == len(builtin_rules_mod.builtin_rules())
    assert caps["features"]["builtin_plus_custom_rules"] is True
    assert caps["features"]["ppl_like_protection"] is True
    assert caps["features"]["all_drivers_callable"] is True
    assert caps["features"]["drivers"] == ["kernel", "filter", "wfp", "guard"]
    assert "ppl_like" in caps["conflict_policy"]
    assert "drivers" in caps["conflict_policy"]
    assert caps["conflict_policy"]["rule_id_namespace"].startswith("builtin.")
    # Default permissions (peers.json without permissions) stay conservative.
    from dreamav.partner.config import DEFAULT_PERMISSIONS
    default_cfg = tmp_path / "default_peers.json"
    default_cfg.write_text(json.dumps({"schema": "dreamav.peers.v1", "peers": [{
        "peer_id": "partner.default", "secret_hex": SECRET_A}]}), encoding="utf-8")
    default_peer = PeerRegistry(default_cfg).get("partner.default")
    assert default_peer is not None
    assert default_peer.permissions == frozenset(DEFAULT_PERMISSIONS)
    for permission in ("protection.write", "ppl.read", "ppl.write", "driver.read",
                       "driver.write", "file_protect.write", "network.write",
                       "rules.write", "response.request"):
        assert permission not in default_peer.permissions


def test_file_protection_permissions_and_validation(tmp_path):
    builtin_dir, partner_dir, proc_a, proc_b = _make_file_fixture(tmp_path)
    target_file = partner_dir / "data.txt"
    adapter = MockFileProtectAdapter()
    service, registry, _ = _make_service(
        tmp_path, file_adapter=adapter, a_permissions=["file_protect.read"],
        b_permissions=["file_protect.read", "file_protect.write"])
    peer_a = registry.get(PEER_A)
    peer_b = registry.get(PEER_B)
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "file_protect.add_path", {
            "path": str(target_file), "kind": "file"})
    assert excinfo.value.code == p.ERR_FORBIDDEN
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "file_protect.reapply", {})
    assert excinfo.value.code == p.ERR_FORBIDDEN
    # Kind mismatch and non-existent paths are rejected as invalid params.
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_b, "file_protect.add_path", {
            "path": str(target_file), "kind": "directory"})
    assert excinfo.value.code == p.ERR_INVALID_PARAMS
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_b, "file_protect.add_path", {
            "path": str(tmp_path / "does-not-exist")})
    assert excinfo.value.code == p.ERR_INVALID_PARAMS


# ---------------------------------------------------------------------------
# Experimental PPL-like process protection (partner layered)
# ---------------------------------------------------------------------------
def test_ppl_set_shared_clear_unprotect_and_status(tmp_path):
    backend = MockBackend()
    lookups = _FakeLookups({222: r"C:\Apps\ppl.exe", 333: r"C:\Apps\other.exe"},
                           {222: 10, 333: 20})
    manager = _protection_manager(tmp_path, backend, lookups)
    service, registry, _ = _make_service(
        tmp_path, backend=backend, protection_manager=manager)
    peer_a = registry.get(PEER_A)
    peer_b = registry.get(PEER_B)

    result = service.handle_request(peer_a, "protection.set_ppl", {
        "process_id": 222, "image": r"C:\Apps\ppl.exe", "create_time": 10,
        "label": "alpha ppl"})
    assert result["entry"]["ppl"] == "antimalware"
    assert result["entry"]["owner"] == "self"
    assert result["ppl"]["already_present"] is False
    assert result["ppl"]["shared"] is False
    assert result["ppl"]["backend"]["protection_hex"] == "0x31"
    assert 222 in backend.protected_pids and 222 in backend.ppl_entries

    # Idempotent repeat by the same peer keeps one declaration and one driver slot.
    repeat = service.handle_request(peer_a, "protection.set_ppl", {"process_id": 222})
    assert repeat["ppl"]["already_present"] is True
    assert len(backend.ppl_entries) == 1

    status_a = service.handle_request(peer_a, "protection.ppl_status", {})
    assert status_a["supported"] is True
    assert status_a["levels"] == ["antimalware"]
    assert status_a["max_ppl_processes"] == 16
    assert "not a Microsoft PPL/ELAM" in status_a["note"]
    row = status_a["entries"][0]
    assert row["process_id"] == 222 and row["ppl"] == "antimalware"
    assert row["ppl_supported"] is True and row["ppl_applied"] is True
    assert row["ppl_tracked"] is True
    assert row["protection_hex"] == "0x31"
    assert row["signature_level"] == 7 and row["section_signature_level"] == 7

    # Peer B shares the same PID: declaration and PPL reference are both shared.
    shared = service.handle_request(peer_b, "protection.set_ppl", {
        "process_id": 222, "image": r"C:\Apps\ppl.exe", "create_time": 10})
    assert shared["shared"] is True
    assert shared["ppl"]["already_present"] is True
    assert shared["ppl"]["shared"] is True
    status_b = service.handle_request(peer_b, "protection.ppl_status", {})
    assert status_b["count"] == 1 and status_b["entries"][0]["owner"] == "self"

    # A revokes its PPL declaration; B still holds it so driver state stays applied.
    cleared_a = service.handle_request(peer_a, "protection.clear_ppl",
                                       {"process_id": 222})
    assert cleared_a["cleared"] is True
    assert cleared_a["driver_cleared"] is False
    assert cleared_a["shared_with_other_owners"] is True
    assert cleared_a["entry"]["ppl"] == ""
    assert 222 in backend.ppl_entries
    assert 222 in backend.protected_pids  # normal protection declaration remains

    # B revokes the last PPL declaration; driver bytes are restored, normal stays.
    cleared_b = service.handle_request(peer_b, "protection.clear_ppl",
                                       {"process_id": 222})
    assert cleared_b["cleared"] is True
    assert cleared_b["driver_cleared"] is True
    assert 222 not in backend.ppl_entries
    assert 222 in backend.protected_pids
    again = service.handle_request(peer_b, "protection.clear_ppl",
                                   {"process_id": 222})
    assert again["cleared"] is False and again["already_clear"] is True

    # Setting PPL again and unprotecting B clears B's PPL layer; A still holds
    # the shared normal protection until A also unprotects.
    service.handle_request(peer_b, "protection.set_ppl", {"process_id": 222})
    removed = service.handle_request(peer_b, "protection.unprotect_process",
                                     {"process_id": 222})
    assert removed["removed"] is True and removed["ppl_cleared"] is True
    assert removed["shared_with_other_owners"] is True
    assert 222 not in backend.ppl_entries and 222 in backend.protected_pids
    removed_a = service.handle_request(peer_a, "protection.unprotect_process",
                                       {"process_id": 222})
    assert removed_a["removed"] is True and removed_a["shared_with_other_owners"] is False
    assert 222 not in backend.ppl_entries and 222 not in backend.protected_pids

    # Clearing an unknown declaration is ERR_NOT_FOUND.
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_b, "protection.clear_ppl", {"process_id": 333})
    assert excinfo.value.code == p.ERR_NOT_FOUND


def test_ppl_permissions_validation_and_error_mapping(tmp_path, monkeypatch):
    backend = MockBackend()
    lookups = _FakeLookups({444: r"C:\Apps\tool.exe"}, {444: 30})
    manager = _protection_manager(tmp_path, backend, lookups)
    service, registry, _ = _make_service(
        tmp_path, backend=backend, protection_manager=manager,
        a_permissions=["ppl.read"], b_permissions=["ppl.read", "ppl.write",
                                                   "protection.read"])
    peer_a = registry.get(PEER_A)
    peer_b = registry.get(PEER_B)

    # Read permission cannot write; write permission can read ppl_status.
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "protection.set_ppl", {"process_id": 444})
    assert excinfo.value.code == p.ERR_FORBIDDEN
    assert service.handle_request(peer_a, "protection.ppl_status", {})["count"] == 0
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "protection.clear_ppl", {"process_id": 444})
    assert excinfo.value.code == p.ERR_FORBIDDEN

    # Invalid parameters are rejected before any backend state is created.
    for params in ({"process_id": 444, "level": "light"},
                   {"process_id": 0}, {"process_id": True}):
        with pytest.raises(p.ProtocolError) as excinfo:
            service.handle_request(peer_b, "protection.set_ppl", params)
        assert excinfo.value.code == p.ERR_INVALID_PARAMS
    assert backend.protected_pids == [] and backend.ppl_entries == {}

    # Unsupported driver/backend surfaces a non-retryable ppl_unsupported error.
    backend.ppl_supported = False
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_b, "protection.set_ppl", {"process_id": 444})
    assert excinfo.value.code == p.ERR_BACKEND_UNAVAILABLE
    assert excinfo.value.retryable is False
    assert excinfo.value.details["reason"] == "ppl_unsupported"
    assert service.handle_request(peer_b, "protection.ppl_status", {})["supported"] is False
    # Rollback removed the newly-created normal declaration on failure.
    assert backend.protected_pids == []
    backend.ppl_supported = True

    original_set = backend.set_process_ppl
    for reason, code, expected in (
        ("forbidden", 3, p.ERR_FORBIDDEN),
        ("already_protected", 4, p.ERR_CONFLICT),
        ("quota", 5, p.ERR_PAYLOAD_TOO_LARGE),
        ("invalid", 2, p.ERR_INVALID_PARAMS),
        ("busy", 6, p.ERR_BACKEND_UNAVAILABLE),
    ):
        def fake_set(pid, level="antimalware", confirmed=True, *,
                     _reason=reason, _code=code):
            return {"ok": False, "backend": "mock", "process_id": pid,
                    "supported": True, "applied": False, "tracked": False,
                    "ntstatus": 0xC0000001, "reason_code": _code,
                    "reason": _reason, "error": f"mock {_reason}"}
        monkeypatch.setattr(backend, "set_process_ppl", fake_set)
        with pytest.raises(p.ProtocolError) as excinfo:
            service.handle_request(peer_b, "protection.set_ppl", {"process_id": 444})
        assert excinfo.value.code == expected
        assert backend.protected_pids == [] and backend.ppl_entries == {}
    monkeypatch.setattr(backend, "set_process_ppl", original_set)

    # Manager-side quota: 16 unique PPL PIDs; the 17th is rejected and rolled back.
    backend.max_ppl_processes = 64
    many = {pid: rf"C:\Apps\ppl{pid}.exe" for pid in range(1001, 1018)}
    manager._image_lookup = lambda pid: many.get(pid)
    manager._create_time_lookup = lambda pid: pid if pid in many else None
    for pid in range(1001, 1017):
        service.handle_request(peer_b, "protection.set_ppl", {"process_id": pid})
    assert len(backend.ppl_entries) == 16
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_b, "protection.set_ppl", {"process_id": 1017})
    assert excinfo.value.code == p.ERR_PAYLOAD_TOO_LARGE
    assert 1017 not in backend.ppl_entries and 1017 not in backend.protected_pids


def test_ppl_builtin_policy_restore_and_immutability(tmp_path):
    backend = MockBackend()
    lookups = _FakeLookups({555: r"C:\Apps\agent.exe", 556: r"C:\Apps\other.exe"},
                           {555: 40, 556: 50})
    manager = _protection_manager(tmp_path, backend, lookups)
    policy = {**builtin_policy_skeleton(), "protected_processes": [
        {"process_id": 555, "image": r"C:\Apps\agent.exe", "create_time": 40,
         "label": "builtin ppl", "ppl": "antimalware"}]}
    service, registry, _ = _make_service(
        tmp_path, backend=backend, protection_manager=manager, builtin_policy=policy)
    peer_a = registry.get(PEER_A)
    report = service.start_features(background_poll_interval=None)
    assert report["ok"] is True
    assert report["builtin_protection"][0]["ppl"]["level"] == "antimalware"
    assert report["builtin_protection"][0]["entry"]["ppl"] == "antimalware"
    assert 555 in backend.protected_pids and 555 in backend.ppl_entries
    status = service.handle_request(peer_a, "protection.ppl_status", {})
    assert status["entries"][0]["owner_kind"] == "builtin"
    assert status["entries"][0]["ppl"] == "antimalware"
    # Built-in PPL declaration cannot be removed by a partner.
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "protection.clear_ppl", {"process_id": 555})
    assert excinfo.value.code == p.ERR_FORBIDDEN
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "protection.unprotect_process", {"process_id": 555})
    assert excinfo.value.code == p.ERR_FORBIDDEN

    # Restart simulation: driver state lost, manager restore re-applies builtin PPL.
    backend.ppl_entries.clear()
    restore = manager.restore()
    assert restore["ok"] is True and restore["ppl_applied"] == [555]
    assert 555 in backend.ppl_entries

    # Restore reports failure and marks report not ok when backend rejects PPL.
    backend.ppl_entries.clear()
    backend.ppl_supported = False
    failed = manager.restore()
    assert failed["ok"] is False and failed["ppl_failed"][0]["process_id"] == 555

    # Startup surfaces a builtin PPL failure without dropping normal protection.
    backend2 = MockBackend()
    backend2.fail_ppl = True
    (tmp_path / "second").mkdir()
    lookups2 = _FakeLookups({556: r"C:\Apps\other.exe"}, {556: 50})
    manager2 = _protection_manager(tmp_path / "second", backend2, lookups2)
    policy2 = {**builtin_policy_skeleton(), "protected_processes": [
        {"process_id": 556, "image": r"C:\Apps\other.exe", "create_time": 50,
         "ppl": "antimalware"}]}
    service2, _, _ = _make_service(
        tmp_path / "second", backend=backend2, protection_manager=manager2,
        builtin_policy=policy2)
    report2 = service2.start_features(background_poll_interval=None)
    assert report2["ok"] is False
    assert any(err["stage"] == "builtin_ppl" for err in report2["errors"])
    assert report2["builtin_protection"][0]["entry"]["ppl"] == ""
    assert 556 in backend2.protected_pids and 556 not in backend2.ppl_entries

    # Invalid builtin PPL level is rejected at policy load time.
    bad = tmp_path / "bad_builtin_ppl.json"
    bad.write_text(json.dumps({
        "schema": "dreamav.partner.builtin.v1",
        "protected_processes": [{"process_id": 1, "image": "x.exe", "ppl": "light"}],
    }), encoding="utf-8")
    with pytest.raises(ValueError):
        load_builtin_policy(bad)
    good = tmp_path / "good_builtin_ppl.json"
    good.write_text(json.dumps({
        "schema": "dreamav.partner.builtin.v1",
        "protected_processes": [{"process_id": 1, "image": "x.exe", "ppl": "antimalware"}],
    }), encoding="utf-8")
    assert load_builtin_policy(good)["protected_processes"][0]["ppl"] == "antimalware"
from __future__ import annotations

import json
import os

import pytest

from dreamav.ipc import protocol as p
from dreamav.partner import templates
from dreamav.partner.backend import MockBackend
from dreamav.partner.config import PeerRegistry
from dreamav.partner.engine import (VelocityEngine, compile_path_match,
                                    evaluate_rule, evaluate_rule_detail,
                                    match_path_extended, validate_rule_for_loader)
from dreamav.partner.rules import RuleStore
from dreamav.partner.service import LoaderService

SECRET = "cc" * 32
PEER_ID = "partner.gamma"


def _ctx(event="file_write", *, pid=1234, image=r"C:\Temp\evil.exe",
         path=r"D:\Docs\report.docx", **object_extra):
    return {
        "event": event, "source": "r0", "category": "file",
        "action": "observed",
        "subject": {"pid": pid, "image": image},
        "object": {"path": path, **object_extra},
    }


def _rule(**updates):
    rule = {
        "schema": "dreamav.rule.v1", "id": "partner.gamma.rule",
        "title": "test", "severity": "high", "action_hint": "alert",
        "events": ["file_write"],
        "condition": {"field": "object.path", "op": "path_match",
                      "value": r"D:\Docs>"},
        "enforcement": "alert", "enabled": True,
    }
    rule.update(updates)
    return rule


def _service(tmp_path):
    config = tmp_path / "peers.json"
    config.write_text(json.dumps({
        "schema": "dreamav.peers.v1",
        "peers": [{
            "peer_id": PEER_ID, "name": "Gamma", "secret_hex": SECRET,
            "enabled": True,
            "permissions": ["system.read", "events.read", "events.publish",
                            "rules.read", "rules.simulate", "rules.write",
                            "response.request"],
        }],
    }), encoding="utf-8")
    registry = PeerRegistry(config)
    store = RuleStore(tmp_path / "rules")
    backend = MockBackend()
    service = LoaderService(registry, store, backend,
                            audit_path=tmp_path / "logs" / "audit.jsonl")
    peer = registry.get(PEER_ID)
    assert peer is not None
    return service, peer, store, backend


def test_path_match_extended_semantics():
    assert match_path_extended(r"C:\Docs>", r"C:\Docs")
    assert match_path_extended(r"C:\Docs>", r"c:\docs\sub\report.docx")
    assert match_path_extended(r"C:\Docs>", r"C:\DOCS\a\b\c")
    assert not match_path_extended(r"C:\Docs>", r"C:\Docs2\report.docx")
    assert match_path_extended(r"C:\Docs\<.docx", r"C:\Docs\report.docx")
    assert match_path_extended(r"C:\Docs\<.docx", r"C:\Docs\.docx")
    assert not match_path_extended(r"C:\Docs\<.docx", r"C:\Docs\sub\report.docx")
    assert match_path_extended(r"C:\Data\file?.txt", r"C:\Data\file1.txt")
    assert not match_path_extended(r"C:\Data\file?.txt", r"C:\Data\file10.txt")
    assert match_path_extended(r"C:\Data\*.log", r"C:\Data\sub\a.log")
    root = os.environ.get("SystemRoot", r"C:\Windows")
    assert match_path_extended(r"$(SystemRoot)\System32\*.exe",
                               root + r"\System32\cmd.exe")
    assert match_path_extended(r"$(systemroot)\system32\<",
                               root.lower() + r"\system32\whoami.exe")
    assert not match_path_extended(r"$(SystemRoot)\System32\<",
                                   root + r"\System32\sub\x.exe")
    assert match_path_extended(r"D:/Docs/", r"d:\docs")
    assert compile_path_match("") is None
    assert match_path_extended(r"C:\Docs>", "") is False
    assert match_path_extended(r"C:\Docs>", None) is False


def test_protocol_path_match_and_velocity_validation():
    validated = p.validate_rule(_rule(
        priority=7,
        velocity={"window_s": 5, "threshold": 3, "mode": "distinct_targets",
                  "target_field": "object.path",
                  "actor_fields": ["subject.pid", "subject.image"],
                  "sustain_window_s": 60, "sustain_threshold": 20,
                  "cooldown_s": 30}))
    assert validated["priority"] == 7

    for bad_value in (r"$(USERNAME)\x", r"$(SystemRoot\x", "", "x" * 513, "a\nb"):
        with pytest.raises(p.ProtocolError) as excinfo:
            validate_rule_for_loader(_rule(condition={
                "field": "object.path", "op": "path_match", "value": bad_value}))
        assert excinfo.value.code == p.ERR_RULE_INVALID

    bad_velocities = [
        {"window_s": 0, "threshold": 2},
        {"window_s": 5, "threshold": 0},
        {"window_s": 5, "threshold": True},
        {"window_s": 5, "threshold": 2, "mode": "other"},
        {"window_s": 5, "threshold": 2, "unknown": 1},
        {"window_s": 5, "threshold": 2, "target_field": "event"},
        {"window_s": 5, "threshold": 2, "actor_fields": []},
        {"window_s": 5, "threshold": 2, "actor_fields": ["labels"]},
        {"window_s": 5, "threshold": 2, "sustain_window_s": 3, "sustain_threshold": 5},
        {"window_s": 5, "threshold": 5, "sustain_window_s": 60, "sustain_threshold": 4},
        {"window_s": 5, "threshold": 5, "sustain_threshold": 10},
        {"window_s": 5, "threshold": 2, "cooldown_s": -1},
        "fast",
    ]
    for bad in bad_velocities:
        with pytest.raises(p.ProtocolError) as excinfo:
            validate_rule_for_loader(_rule(velocity=bad))
        assert excinfo.value.code == p.ERR_RULE_INVALID

    for bad_priority in ("high", True, 3.5, p.RULE_PRIORITY_LIMIT + 1):
        with pytest.raises(p.ProtocolError):
            validate_rule_for_loader(_rule(priority=bad_priority))


def _velocity_rule(**velocity):
    return _rule(id="partner.gamma.velocity",
                 condition={"field": "event", "op": "exists", "value": True},
                 velocity=velocity)


def test_velocity_distinct_targets_cooldown_and_actor_isolation():
    rule = _velocity_rule(window_s=5, threshold=3, mode="distinct_targets",
                          target_field="object.path", actor_fields=["subject.pid"],
                          cooldown_s=10)
    tracker = VelocityEngine()
    # Repeating the same target never trips distinct-target counting.
    for index in range(5):
        assert evaluate_rule(rule, _ctx(pid=1, path=r"D:\Docs\same.docx"),
                             velocity=tracker, scope="s", now=float(index) * 0.1) is False
    assert evaluate_rule(rule, _ctx(pid=1, path=r"D:\Docs\b.docx"),
                         velocity=tracker, scope="s", now=1.0) is False
    matched, detail = evaluate_rule_detail(
        rule, _ctx(pid=1, path=r"D:\Docs\c.docx"), velocity=tracker, scope="s", now=2.0)
    assert matched is True
    assert detail["reason"] == "burst" and detail["distinct"] == 3
    # Cooldown latch keeps matching even for a brand new target/epoch.
    matched, detail = evaluate_rule_detail(
        rule, _ctx(pid=1, path=r"D:\Docs\d.docx"), velocity=tracker, scope="s", now=3.0)
    assert matched is True and detail["reason"] == "cooldown"
    # Different actor bucket accumulated independently and is not triggered yet.
    assert evaluate_rule(rule, _ctx(pid=2, path=r"D:\Docs\x.docx"),
                         velocity=tracker, scope="s", now=3.0) is False
    # After cooldown, counters start clean.
    assert evaluate_rule(rule, _ctx(pid=1, path=r"D:\Docs\e.docx"),
                         velocity=tracker, scope="s", now=12.1) is False
    assert evaluate_rule(rule, _ctx(pid=1, path=r"D:\Docs\f.docx"),
                         velocity=tracker, scope="s", now=12.2) is False
    matched, detail = evaluate_rule_detail(
        rule, _ctx(pid=1, path=r"D:\Docs\g.docx"), velocity=tracker, scope="s", now=12.3)
    assert matched is True and detail["reason"] == "burst"


def test_velocity_window_expiry_sustain_count_and_bounds():
    # Short-window expiry: events at t=0 expire when now-window_s >= 5.
    rule = _velocity_rule(window_s=5, threshold=2, mode="distinct_targets",
                          target_field="object.path", actor_fields=["subject.pid"])
    tracker = VelocityEngine()
    assert evaluate_rule(rule, _ctx(pid=1, path=r"D:\Docs\a"), velocity=tracker,
                         scope="s", now=0.0) is False
    assert evaluate_rule(rule, _ctx(pid=1, path=r"D:\Docs\b"), velocity=tracker,
                         scope="s", now=6.0) is False
    assert evaluate_rule(rule, _ctx(pid=1, path=r"D:\Docs\c"), velocity=tracker,
                         scope="s", now=6.0) is True

    # Long sustain window catches low-and-slow below the short burst threshold.
    sustain = _velocity_rule(window_s=2, threshold=5, mode="distinct_targets",
                             target_field="object.path", actor_fields=["subject.pid"],
                             sustain_window_s=10, sustain_threshold=4, cooldown_s=5)
    tracker = VelocityEngine()
    nows = [0.0, 1.0, 2.5, 4.0]
    paths = ["a", "b", "c", "d"]
    results = [evaluate_rule(sustain, _ctx(pid=7, path="D:\\Docs\\" + name),
                             velocity=tracker, scope="s", now=ts)
               for ts, name in zip(nows, paths)]
    assert results == [False, False, False, True]
    matched, detail = evaluate_rule_detail(
        sustain, _ctx(pid=7, path=r"D:\Docs\e"), velocity=tracker, scope="s", now=4.5)
    assert matched is True and detail["reason"] == "cooldown"

    # Count mode counts raw repeats, including the same target.
    count_rule = _velocity_rule(window_s=5, threshold=2, mode="count",
                                target_field="object.path", actor_fields=["subject.pid"])
    tracker = VelocityEngine()
    assert evaluate_rule(count_rule, _ctx(pid=9, path=r"D:\Docs\a"),
                         velocity=tracker, scope="s", now=0.0) is False
    matched, detail = evaluate_rule_detail(
        count_rule, _ctx(pid=9, path=r"D:\Docs\a"), velocity=tracker, scope="s", now=0.1)
    assert matched is True and detail["mode"] == "count" and detail["short"] == 2

    # Bounded bucket table evicts old actors instead of growing without bound.
    bounded = VelocityEngine(max_buckets=16)
    for pid in range(40):
        evaluate_rule(count_rule, _ctx(pid=pid, path=r"D:\Docs\a"),
                      velocity=bounded, scope="s", now=0.0)
    stats = bounded.stats()
    assert stats["buckets"] <= 16 and stats["evictions"] >= 1
    assert bounded.reset(scope="s") == stats["buckets"]
    assert bounded.stats()["buckets"] == 0


def test_template_catalog_groups_and_errors():
    catalog = templates.list_templates()
    ids = {item["id"] for item in catalog}
    assert {"doc_shield", "privacy_shield", "process_guard", "autorun_lock",
            "script_chain_guard", "ransom_burst", "velocity_guard"} <= ids
    assert all(item["schema"] == templates.TEMPLATE_SCHEMA for item in catalog)
    assert all("_builder" not in item for item in catalog)

    groups = {
        "docs": [r"D:\Work>", r"D:\Contracts>"],
        "writers": [r"C:\Program Files\Office\WINWORD.EXE"],
    }
    rule = templates.instantiate_template(
        "doc_shield", {
            "protected": {"$group": "docs"},
            "trusted": [{"$group": "writers"}],
        }, groups=groups, rule_id="partner.gamma.doc")
    assert rule["id"] == "partner.gamma.doc"
    assert rule["template"]["id"] == "doc_shield"
    assert rule["enforcement"] == "block"
    assert evaluate_rule(rule, _ctx(path=r"D:\Work\a.docx",
                                    image=r"C:\Temp\evil.exe")) is True
    assert evaluate_rule(rule, _ctx(path=r"D:\Contracts\b.docx",
                                    image=r"C:\Windows\explorer.exe")) is True
    assert evaluate_rule(rule, _ctx(
        path=r"D:\Work\a.docx",
        image=r"C:\Program Files\Office\WINWORD.EXE")) is False
    assert evaluate_rule(rule, _ctx(path=r"D:\Work2\a.docx",
                                    image=r"C:\Temp\evil.exe")) is False

    with pytest.raises(p.ProtocolError) as excinfo:
        templates.instantiate_template("doc_shield", {"protected": {"$group": "missing"}})
    assert excinfo.value.code == p.ERR_RULE_INVALID
    with pytest.raises(p.ProtocolError) as excinfo:
        templates.instantiate_template("doc_shield", {"protected": ["D:\\x"], "bogus": 1})
    assert excinfo.value.code == p.ERR_RULE_INVALID
    with pytest.raises(p.ProtocolError) as excinfo:
        templates.instantiate_template("privacy_shield", {})
    assert excinfo.value.code == p.ERR_RULE_INVALID
    with pytest.raises(p.ProtocolError) as excinfo:
        templates.instantiate_template("does_not_exist", {})
    assert excinfo.value.code == p.ERR_NOT_FOUND


def test_templates_behavior_and_velocity_instantiate():
    privacy = templates.instantiate_template("privacy_shield", {
        "protected": [r"D:\Private>"],
        "trusted_readers": [r"C:\Program Files\SevenZip\7zFM.exe"],
    }, rule_id="partner.gamma.privacy")
    read_ctx = _ctx("file_read", path=r"D:\Private\notes.txt")
    assert evaluate_rule(privacy, read_ctx) is True
    assert evaluate_rule(privacy, {**read_ctx, "subject": {
        "pid": 1, "image": r"C:\Program Files\SevenZip\7zFM.exe"}}) is False
    assert evaluate_rule(privacy, _ctx("file_read", path=r"D:\Private2\notes.txt")) is False

    guard = templates.instantiate_template("process_guard", {
        "protected": [r"C:\Program Files\DreamAV\DreamAVGuard.exe"],
        "trusted": [r"C:\Windows\System32\services.exe"],
    }, rule_id="partner.gamma.guard")
    terminate_ctx = {
        "event": "process_terminate", "source": "r0", "category": "process",
        "subject": {"pid": 42, "image": r"C:\Program Files\DreamAV\DreamAVGuard.exe"},
        "object": {},
    }
    assert evaluate_rule(guard, terminate_ctx) is True
    access_ctx = {
        "event": "thread_create", "source": "wesp", "category": "thread",
        "subject": {"pid": 10, "image": r"C:\Temp\injector.exe"},
        "object": {"target_image": r"C:\Program Files\DreamAV\DreamAVGuard.exe"},
    }
    assert evaluate_rule(guard, access_ctx) is True
    assert evaluate_rule(guard, {**access_ctx, "subject": {
        "pid": 10, "image": r"C:\Windows\System32\services.exe"}}) is False

    autorun = templates.instantiate_template("autorun_lock", {
        "keys": [r"*\CurrentVersion\Run>", r"*\CurrentVersion\RunOnce>"],
        "trusted": [r"C:\Windows\System32\msiexec.exe"],
    }, rule_id="partner.gamma.autorun")
    reg_ctx = _ctx("reg_set_value", path="",
                   registry_path=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Updater",
                   value_name="Updater")
    assert evaluate_rule(autorun, reg_ctx) is True
    assert evaluate_rule(autorun, {**reg_ctx, "subject": {
        "pid": 1, "image": r"C:\Windows\System32\msiexec.exe"}}) is False
    assert evaluate_rule(autorun, _ctx("reg_set_value", path="",
                                       registry_path=r"HKLM\Software\Other\Key")) is False

    chain = templates.instantiate_template("script_chain_guard", {
        "parents": [r"C:\Program Files\Microsoft Office>", r"C:\Program Files (x86)\Microsoft>"],
        "children": [r"$(SystemRoot)\System32\WindowsPowerShell>"],
    }, rule_id="partner.gamma.chain")
    root = os.environ.get("SystemRoot", r"C:\Windows")
    chain_ctx = _ctx("process_create",
                     image=root + r"\System32\WindowsPowerShell\v1.0\powershell.exe")
    chain_ctx["subject"]["parent_image"] = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
    assert evaluate_rule(chain, chain_ctx) is True
    chain_ctx["subject"]["parent_image"] = r"C:\Windows\explorer.exe"
    assert evaluate_rule(chain, chain_ctx) is False

    burst = templates.instantiate_template("ransom_burst", {
        "paths": {"$group": "docs"},
        "window_s": 5, "threshold": 3, "cooldown_s": 10,
    }, groups={"docs": [r"D:\Work>"]}, rule_id="partner.gamma.burst")
    assert burst["velocity"]["threshold"] == 3
    tracker = VelocityEngine()
    events = [_ctx(path=rf"D:\Work\{index}.docx", pid=555) for index in range(3)]
    results = [evaluate_rule(burst, ctx, velocity=tracker, scope="t", now=float(i))
               for i, ctx in enumerate(events)]
    assert results == [False, False, True]
    assert evaluate_rule(burst, _ctx(path=r"D:\Other\x.docx", pid=555),
                         velocity=tracker, scope="t", now=0.5) is False

    generic = templates.instantiate_template("velocity_guard", {
        "events": ["ob_create_handle"],
        "mode": "count", "window_s": 3, "threshold": 2,
        "target_field": "object.target_pid",
        "actor_fields": ["subject.pid"],
        "condition": {"field": "object.target_image", "op": "path_match",
                      "value": r"$(SystemRoot)\System32\lsass.exe"},
    }, rule_id="partner.gamma.generic")
    root = os.environ.get("SystemRoot", r"C:\Windows")
    handle_ctx = {
        "event": "ob_create_handle", "source": "wesp", "category": "handle",
        "subject": {"pid": 77, "image": r"C:\Temp\evil.exe"},
        "object": {"target_image": root + r"\System32\lsass.exe",
                   "target_pid": 600},
    }
    tracker = VelocityEngine()
    assert evaluate_rule(generic, handle_ctx, velocity=tracker, scope="g", now=0.0) is False
    matched, detail = evaluate_rule_detail(generic, handle_ctx, velocity=tracker,
                                           scope="g", now=0.1)
    assert matched is True and detail["mode"] == "count"
    assert evaluate_rule(generic, {**handle_ctx, "object": {
        "target_image": root + r"\System32\notepad.exe", "target_pid": 1}},
        velocity=tracker, scope="g", now=0.2) is False


def test_service_template_velocity_and_priority_integration(tmp_path):
    service, peer, store, backend = _service(tmp_path)

    caps = service.handle_request(peer, "system.capabilities", {})
    assert "rules.templates" in caps["methods"]
    assert "rules.instantiate" in caps["methods"]
    assert caps["features"]["rule_templates"] is True
    assert caps["features"]["velocity_rules"] is True
    assert caps["features"]["path_match"] is True
    assert "path_match" in caps["rule_extensions"]["operators"]
    assert caps["rule_templates"]["count"] == len(templates.list_templates())

    listed = service.handle_request(peer, "rules.templates", {})
    assert listed["count"] == len(templates.list_templates())
    vstats = service.handle_request(peer, "rules.velocity_stats", {})
    assert set(vstats["velocity"]) == {"buckets", "max_buckets", "triggers", "evictions"}
    one = service.handle_request(peer, "rules.templates", {"template_id": "doc_shield"})
    assert one["template"]["id"] == "doc_shield"
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer, "rules.templates", {"template_id": "nope"})
    assert excinfo.value.code == p.ERR_NOT_FOUND

    preview = service.handle_request(peer, "rules.instantiate", {
        "template": "doc_shield",
        "rule_id": "partner.gamma.docs",
        "params": {"protected": {"$group": "docs"}},
        "groups": {"docs": [r"D:\Work>"]},
        "title": "工作文档保护",
    })
    assert preview["created"] is False
    assert preview["rule"]["id"] == "partner.gamma.docs"
    assert store.list_rules(PEER_ID) == []

    created = service.handle_request(peer, "rules.instantiate", {
        "template": "doc_shield", "create": True,
        "rule_id": "partner.gamma.docs",
        "params": {"protected": {"$group": "docs"}},
        "groups": {"docs": [r"D:\Work>"]},
    })
    assert created["created"] is True
    assert created["rule"]["id"] == "partner.gamma.docs"
    assert [row["id"] for row in store.list_rules(PEER_ID)] == ["partner.gamma.docs"]

    # Batch evaluate accumulates velocity across events using a fresh tracker.
    burst = service.handle_request(peer, "rules.instantiate", {
        "template": "ransom_burst", "create": True,
        "rule_id": "partner.gamma.burst",
        "params": {"threshold": 3, "window_s": 5, "cooldown_s": 30},
    })
    assert burst["rule"]["velocity"]["threshold"] == 3
    events = [_ctx(path=rf"D:\Docs\f{index}.docx", pid=888) for index in range(3)]
    simulated = service.handle_request(peer, "rules.evaluate", {
        "rule_id": "partner.gamma.burst", "events": events})
    matched = [row["matched"] for row in simulated["results"]]
    assert matched == [False, False, True]
    assert simulated["results"][2]["matches"][0]["velocity"]["reason"] == "burst"

    # Priority ordering in evaluate results.
    for rule_id, priority in (("partner.gamma.low", 1), ("partner.gamma.high", 50)):
        service.handle_request(peer, "rules.create", {"rule": _rule(
            id=rule_id, priority=priority)})
    evaluated = service.handle_request(peer, "rules.evaluate", {
        "event": _ctx(path=r"D:\Docs\a.docx")})
    rows = evaluated["results"][0]["matches"]
    assert [row["rule_id"] for row in rows[:2]] == ["partner.gamma.high",
                                                    "partner.gamma.low"]
    for rule_id in ("partner.gamma.low", "partner.gamma.high"):
        service.handle_request(peer, "rules.delete", {"rule_id": rule_id})

    # Runtime polling feeds the persistent velocity tracker and emits one alert
    # only on the event that crosses the threshold.
    backend.push_event(_ctx(path=r"D:\Docs\live1.docx", pid=999))
    backend.push_event(_ctx(path=r"D:\Docs\live2.docx", pid=999))
    backend.push_event(_ctx(path=r"D:\Docs\live3.docx", pid=999))
    polled = service.handle_request(peer, "events.poll", {"since_seq": 0})
    assert polled["backend_poll"]["processed"] == 3
    alerts = [row["event"] for row in polled["events"]]
    assert len(alerts) == 1
    assert "partner.gamma.burst" in alerts[0]["object"]["matched_rules"]
    assert alerts[0]["object"]["enforcement"] == "alert"

    # Deleting a rule clears its velocity state.
    service.handle_request(peer, "rules.delete", {"rule_id": "partner.gamma.burst"})
    assert service._velocity.stats()["buckets"] == 0  # noqa: SLF001
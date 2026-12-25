"""Active-defence rule vocabulary and normalisation tests for the Partner Loader.

The loader ships **no** built-in rules; every rule below is authored by a peer
through the same public ``dreamav.rule.v1`` schema that integration partners
use.  These tests pin parent-process ancestry (``subject.parent_image``),
thread identity (``object.thread_id``), normalisation paths, reserved namespace
handling and conservative benign behaviour.
"""
from __future__ import annotations

import pytest

from dreamav.ipc import protocol as p
from dreamav.partner import builtins as b
from dreamav.partner.backend import normalize_raw_event
from dreamav.partner.engine import (RESERVED_RULE_PREFIX, evaluate_rule,
                                    validate_rule_for_loader)
from dreamav.partner.wesp_runtime import wesp_event_context


def _ctx(event: str, *, subject=None, obj=None, source="wesp"):
    return {"event": event, "source": source, "category": "process",
            "action": "observed", "subject": dict(subject or {}),
            "object": dict(obj or {})}


def test_loader_ships_zero_builtin_rules_and_keeps_reserved_namespace():
    assert b.BUILTIN_PREFIX == RESERVED_RULE_PREFIX == "builtin."
    assert b.builtin_rules() == []
    assert b.public_builtin_rules() == []
    assert b.builtin_rules_by_event([]) == {}
    # Caller mutation of the returned empty catalog cannot introduce rules.
    mutated = b.builtin_rules()
    mutated.append({"id": "builtin.fake"})
    assert b.builtin_rules() == []


def test_rule_fields_cover_parent_image_and_thread_id():
    assert "subject.parent_image" in p.RULE_FIELD_PATHS
    assert "object.thread_id" in p.RULE_FIELD_PATHS

    parent_rule = validate_rule_for_loader({
        "schema": "dreamav.rule.v1", "id": "partner.alpha.parent_rule",
        "title": "parent chain", "severity": "high", "action_hint": "alert",
        "events": ["process_create"],
        "condition": {"all": [
            {"field": "subject.parent_image", "op": "iregex",
             "value": r"\\(?:winword|excel)\.exe$"},
            {"field": "subject.image", "op": "iregex",
             "value": r"\\cmd\.exe$"},
        ]},
    })
    assert evaluate_rule(parent_rule, _ctx(
        "process_create",
        subject={"image": r"C:\Windows\System32\cmd.exe",
                 "parent_image": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"},
    )) is True
    assert evaluate_rule(parent_rule, _ctx(
        "process_create",
        subject={"image": r"C:\Windows\System32\cmd.exe",
                 "parent_image": r"C:\Windows\explorer.exe"},
    )) is False

    thread_rule = validate_rule_for_loader({
        "schema": "dreamav.rule.v1", "id": "partner.alpha.thread_rule",
        "title": "thread id", "severity": "medium", "action_hint": "alert",
        "events": ["thread_create"],
        "condition": {"field": "object.thread_id", "op": "gt", "value": 0},
    })
    assert evaluate_rule(thread_rule, _ctx("thread_create", obj={"thread_id": 4321})) is True
    assert evaluate_rule(thread_rule, _ctx("thread_create", obj={"thread_id": 0})) is False


def test_reserved_namespace_cannot_be_authored_by_partner():
    for rule_id in ("builtin.evil", "builtin.process.shell"):
        with pytest.raises(p.ProtocolError) as excinfo:
            validate_rule_for_loader({
                "schema": "dreamav.rule.v1", "id": rule_id,
                "title": "reserved", "severity": "high", "action_hint": "alert",
                "events": ["process_create"],
                "condition": {"field": "subject.image", "op": "icontains",
                              "value": "\\Temp\\"},
            })
        assert excinfo.value.code == p.ERR_RULE_INVALID


def test_partner_authored_rule_matches_and_ignores_benign_lookalikes():
    office_shell = validate_rule_for_loader({
        "schema": "dreamav.rule.v1", "id": "partner.alpha.office_shell",
        "title": "Office spawning shell", "severity": "high",
        "action_hint": "alert", "enforcement": "alert",
        "events": ["process_create"],
        "condition": {"all": [
            {"field": "subject.parent_image", "op": "iregex",
             "value": r"\\winword\.exe$"},
            {"field": "subject.image", "op": "iregex",
             "value": r"\\(?:cmd|powershell)\.exe$"},
        ]},
    })
    positive = _ctx(
        "process_create",
        subject={"image": r"C:\Windows\System32\cmd.exe",
                 "parent_image": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"},
    )
    assert evaluate_rule(office_shell, positive) is True

    benign = [
        _ctx("process_create", subject={
            "image": r"C:\Windows\System32\cmd.exe",
            "parent_image": r"C:\Windows\explorer.exe",
            "command_line": "cmd.exe /c dir"}),
        _ctx("process_create", subject={
            "image": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            "parent_image": r"C:\Windows\explorer.exe",
            "command_line": '"WINWORD.EXE" /n'}),
        _ctx("process_create", subject={
            "image": r"C:\Windows\System32\notepad.exe",
            "parent_image": r"C:\Windows\explorer.exe"}),
    ]
    assert all(evaluate_rule(office_shell, ctx) is False for ctx in benign)


def test_r0_and_wesp_context_feed_parent_image_and_thread_id():
    normalized = normalize_raw_event({
        "type": "process", "action": "observed", "process_id": 42,
        "parent_process_id": 7, "process_path": r"C:\Windows\System32\cmd.exe",
        "parent_image": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
        "command_line": "cmd.exe /c whoami", "time": 1, "time_iso": "",
    })
    assert normalized is not None
    assert normalized["subject"]["parent_image"].endswith("WINWORD.EXE")
    assert normalized["subject"]["command_line"] == "cmd.exe /c whoami"

    parent_rule = validate_rule_for_loader({
        "schema": "dreamav.rule.v1", "id": "partner.alpha.parent_only",
        "title": "Office parent", "severity": "high", "action_hint": "alert",
        "events": ["process_create"],
        "condition": {"field": "subject.parent_image", "op": "iregex",
                      "value": r"\\winword\.exe$"},
    })
    assert evaluate_rule(parent_rule, normalized) is True

    thread_event = normalize_raw_event({
        "type": "thread", "action": "observed", "process_id": 42,
        "process_path": r"C:\Windows\System32\notepad.exe", "thread_id": 99,
    })
    assert thread_event is not None and thread_event["object"]["thread_id"] == 99

    wesp_ctx = wesp_event_context({
        "event": "process_create", "pid": 43, "image": r"C:\Windows\System32\powershell.exe",
        "parent_image": r"C:\Program Files\Adobe\Acrobat DC\Acrobat\Acrobat.exe",
        "command_line": "powershell.exe -NoProfile -Command Get-Process",
    })
    assert wesp_ctx["subject"]["parent_image"].endswith("Acrobat.exe")
    reader_rule = validate_rule_for_loader({
        "schema": "dreamav.rule.v1", "id": "partner.alpha.reader_shell",
        "title": "Reader spawning PowerShell", "severity": "high",
        "action_hint": "alert", "events": ["process_create"],
        "condition": {"all": [
            {"field": "subject.parent_image", "op": "iregex",
             "value": r"\\acrobat\.exe$"},
            {"field": "subject.image", "op": "iregex",
             "value": r"\\powershell\.exe$"},
        ]},
    })
    assert evaluate_rule(reader_rule, wesp_ctx) is True

    wesp_thread = wesp_event_context({
        "event": "thread_create", "pid": 44, "thread_id": 55,
        "image": r"C:\Windows\System32\notepad.exe", "remote": False, "flags": 0,
    })
    assert wesp_thread["object"]["thread_id"] == 55
    assert wesp_thread["object"]["remote"] is False
    remote_rule = validate_rule_for_loader({
        "schema": "dreamav.rule.v1", "id": "partner.alpha.remote_thread",
        "title": "Remote thread", "severity": "high", "action_hint": "alert",
        "events": ["thread_create"],
        "condition": {"all": [
            {"field": "object.thread_id", "op": "gt", "value": 0},
            {"field": "object.remote", "op": "equals", "value": True},
        ]},
    })
    assert evaluate_rule(remote_rule, wesp_thread) is False
    wesp_remote = wesp_event_context({
        "event": "thread_create", "pid": 44, "thread_id": 56,
        "image": r"C:\Windows\System32\notepad.exe", "remote": True, "flags": 1,
    })
    assert evaluate_rule(remote_rule, wesp_remote) is True
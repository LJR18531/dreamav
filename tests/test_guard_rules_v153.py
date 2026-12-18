"""V15.3 规则可靠性：动作/目标约束、确定性优先级、值级注册表规则。"""
from __future__ import annotations

import json
import os
from pathlib import Path

from dreamav.guard import core
from dreamav.guard.expectations import assess_registry_change
from dreamav.guard.rules import REG_TARGETS, RuleSet, rule_validation_error
from dreamav.guard.winapi import RegistryWatchSpec


def _change(kind: str, name: str, new=None) -> dict:
    item = {"change": kind, "name": name}
    if new is not None:
        item["new"] = (1, new)
    return item


def test_rule_actions_are_target_specific(tmp_path: Path) -> None:
    rules = RuleSet(tmp_path / "rules.json", tmp_path, tmp_path / "data")
    assert "不支持动作" in rule_validation_error("file", "block_new", r"C:\drop\x.exe")
    assert "不支持动作" in rule_validation_error("process", "quarantine", r"C:\x.exe")
    assert "不支持动作" in rule_validation_error("registry", "terminate", r"HKCU\Software\X")
    rejected, error = rules.add_rule("错误组合", "file", str(tmp_path / "x.exe"), "block_new")
    assert rejected is None and "不支持动作" in error
    accepted, error = rules.add_rule("隔离", "file", str(tmp_path / "x.exe"), "quarantine")
    assert accepted is not None, error
    assert rules.user_rules[0].action == "quarantine"


def test_invalid_persisted_rule_is_not_loaded(tmp_path: Path) -> None:
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({
        "version": 1,
        "rules": [{
            "id": "bad", "name": "旧文件动作", "target": "file",
            "pattern": r"C:\Temp\x.exe", "action": "restore",
        }],
    }), encoding="utf-8")
    rules = RuleSet(path, tmp_path, tmp_path / "data")
    assert rules.user_rules == []
    assert "旧文件动作" in rules.load_error and "不支持动作" in rules.load_error


def test_specific_rule_beats_broad_rule(tmp_path: Path) -> None:
    rules = RuleSet(tmp_path / "rules.json", tmp_path, tmp_path / "data")
    broad, error = rules.add_rule("整个目录只告警", "file", str(tmp_path / "drop" / "*"), "alert")
    assert broad is not None, error
    narrow, error = rules.add_rule("恶意子目录隔离", "file",
                                   str(tmp_path / "drop" / "bad" / "*.exe"), "quarantine")
    assert narrow is not None, error
    matched = rules.match_file_rule(tmp_path / "drop" / "bad" / "sample.exe")
    assert matched is not None and matched.id == narrow.id

    trust, error = rules.add_rule("信任整个目录", "file", str(tmp_path / "drop" / "*"), "allow")
    assert trust is not None, error
    # 更具体的阻断必须压过更宽的信任；信任只在同具体程度时优先。
    assert rules.match_file_rule(tmp_path / "drop" / "bad" / "sample.exe").id == narrow.id
    tested = rules.test_rule("file", str(tmp_path / "drop" / "bad" / "sample.exe"))
    assert tested["effective"]["id"] == narrow.id
    assert any("更具体的规则覆盖了更宽的信任规则" in item for item in tested["warnings"])
    assert rules.find_rule(trust.id).hits == 0
    assert rules.find_rule(narrow.id).hits == 2
    assert narrow.hits == 0


def test_rule_reload_is_atomic(tmp_path: Path) -> None:
    path = tmp_path / "rules.json"
    rules = RuleSet(path, tmp_path, tmp_path / "data")
    rule, error = rules.add_rule("observe", "process", str(tmp_path / "app.exe"), "alert")
    assert rule is not None, error
    saved = path.read_bytes()
    active = rules.snapshot
    assert not rules.load()
    path.write_text('{"version":1,"version":1}', encoding="utf-8")
    assert not rules.load()
    assert rules.load_error and rules.snapshot is active
    assert not rules.remove_rule(rule.id)[0]
    path.write_bytes(saved)
    assert not rules.load()
    assert not rules.load_error and rules.snapshot is active
    assert rules.remove_rule(rule.id)[0]
    assert not rules.user_rules and rules.snapshot[0] == active[0] + 1


def test_explicit_reload_checks_content_with_unchanged_timestamp(tmp_path: Path) -> None:
    path = tmp_path / "rules.json"
    path.write_text('{"version":1,"disabled":["file.hosts"]}', encoding="utf-8")
    rules = RuleSet(path, tmp_path, tmp_path / "data")
    old = rules.snapshot
    info = path.stat()
    path.write_text('{"version":1,"disabled":["file.other"]}', encoding="utf-8")
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
    assert not rules.source_error() and rules.verify_source()
    assert not rules.set_enabled("file.hosts", True)[0]
    assert rules.snapshot is old and b"file.other" in path.read_bytes()
    assert rules.load()
    assert rules.snapshot[0] == old[0] + 1 and rules.disabled == {"file.other"}
    assert not rules.verify_source()


def test_rule_test_reports_value_level_limitation(tmp_path: Path) -> None:
    rules = RuleSet(tmp_path / "rules.json", tmp_path, tmp_path / "data")
    rule, error = rules.add_rule("值保护", "registry", r"HKCU\Software\Demo|Value", "restore")
    assert rule is not None, error
    tested = rules.test_rule("registry", r"HKCU\Software\Demo")
    assert tested["effective"] is None
    assert any("没有 |ValueName" in item for item in tested["warnings"])
    matched = rules.test_rule("registry", r"HKCU\Software\Demo|Value")
    assert matched["effective"]["id"] == rule.id


def test_value_specific_registry_target_and_diff(tmp_path: Path) -> None:
    rules = RuleSet(tmp_path / "rules.json", tmp_path, tmp_path / "data")
    rule, error = rules.add_rule("只保护 Wanted", "registry",
                                 r"HKCU\Software\Demo|Wanted", "restore")
    assert rule is not None, error
    target = next(item for item in rules.enabled_reg_targets() if item.id == rule.id)
    assert target.value_pattern == "Wanted"
    spec = RegistryWatchSpec(id=target.id, key=target.key, kind="protected",
                             rule_id=target.id, value_pattern=target.value_pattern)
    old = {"exists": True, "values": {"Wanted": (1, "good"), "Other": (1, "a")}, "subkeys": {}}
    new = {"exists": True, "values": {"Wanted": (1, "bad"), "Other": (1, "b")}, "subkeys": {}}
    changes = core.Guard._reg_diff(spec, old, new)
    assert [item["name"] for item in changes] == ["Wanted"]
    assert changes[0]["new"][1] == "bad"


def test_new_persistence_targets_and_semantics() -> None:
    ids = {item.id for item in REG_TARGETS}
    assert {"appcert", "winlogon_notify", "print_monitors", "time_providers",
            "shell_service", "netsh_helpers", "run_policy.hklm", "run_policy.hkcu",
            "runservices.hklm", "runservicesonce.hklm", "runservices.wow",
            "bho", "bho.hkcu", "bho.wow", "active_setup", "shellexecute_hooks",
            "shared_task_scheduler", "logon_script", "logon_scripts", "gpo_scripts",
            "winload.hkcu", "winload.hklm", "uac", "credential_providers"} <= ids
    assert assess_registry_change("appcert", _change("value_added", "x", r"C:\evil.dll")).severity == "critical"
    assert assess_registry_change("appcert", _change("value_deleted", "x")).benign
    assert assess_registry_change("netsh_helpers", _change("value_added", "x", r"C:\evil.dll")).severity == "critical"
    assert assess_registry_change("shell_service", _change("value_modified", "x", "clsid")).severity == "high"
    assert assess_registry_change("winlogon_notify", _change("subkey_added", "evil")).severity == "critical"
    assert assess_registry_change("uac", _change("value_modified", "EnableLUA", 1)).benign
    assert assess_registry_change("uac", _change("value_modified", "EnableLUA", 0)).severity == "critical"
    assert assess_registry_change("uac", _change("value_modified", "LocalAccountTokenFilterPolicy", 1)).severity == "high"
    assert assess_registry_change("credential_providers", _change("subkey_added", "evil")).severity == "high"
    assert assess_registry_change("bho", _change("subkey_added", "{CLSID}")).severity == "high"
    assert assess_registry_change("bho.hkcu", _change("subkey_added", "{CLSID}")).severity == "high"
    assert assess_registry_change("active_setup", _change("subkey_added", "{GUID}")).severity in ("high", "critical", "medium")
    assert assess_registry_change("shellexecute_hooks",
                                  _change("value_added", "{CLSID}", r"C:\evil.dll")).severity in ("high", "critical", "medium")
    assert assess_registry_change("logon_script",
                                  _change("value_added", "UserInitMprLogonScript",
                                          r"C:\evil.exe")).severity in ("high", "critical", "medium")
    assert assess_registry_change("runservices.hklm",
                                  _change("value_added", "svc", r"C:\evil.exe")).severity in ("high", "critical", "medium")
    assert assess_registry_change("winlogon", _change("value_modified", "GinaDLL", r"C:\evil.dll")).severity == "critical"
    user_dll = str(Path.home() / "AppData" / "Local" / "Temp" / "evil.dll")
    assert assess_registry_change(
        "print_monitors", {"change": "field_modified", "field": "Driver", "new": (1, user_dll)}
    ).severity == "critical"

"""规则分层（silent / prompt / trust）回归测试。"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock

from dreamav.guard import Guard, winapi
from dreamav.guard.rules import RuleSet


def _make_guard(tmp_path: Path, **options) -> Guard:
    settings = {
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False, "hardening": "off",
        "self_protection": False, "baseline_scan": False, "mode": "protect",
        "ask": False,
    }
    settings.update(options)
    return Guard(settings, engine_factory=lambda: None, data_dir=tmp_path / "data")


def test_default_layer_inference(tmp_path: Path) -> None:
    rules = RuleSet(tmp_path / "rules.json", tmp_path, tmp_path / "data")
    user, error = rules.add_rule("用户告警", "file", str(tmp_path / "user.exe"), "alert")
    assert user is not None, error
    assert user.layer == ""
    assert user.resolved_layer() == "prompt"

    allow, error = rules.add_rule("用户信任", "file", str(tmp_path / "trust.exe"), "allow")
    assert allow is not None, error
    # 旧规则/未显式分层：按“其余 → prompt”推断；Guard 仍按 allow 动作直接放行。
    assert allow.resolved_layer() == "prompt"

    builtin = {rule.id: rule for rule in rules.builtin_rules()}
    assert builtin["file.self.config"].resolved_layer() == "silent"
    assert builtin["reg.run.hkcu"].resolved_layer() == "silent"
    assert builtin["cmd.schtasks_create"].resolved_layer() == "prompt"


def test_explicit_layer_persists_and_searches(tmp_path: Path) -> None:
    path = tmp_path / "rules.json"
    rules = RuleSet(path, tmp_path, tmp_path / "data")
    for layer in ("silent", "prompt", "trust"):
        rule, error = rules.add_rule(
            f"分层-{layer}", "file", str(tmp_path / layer / "*.exe"), "alert", layer=layer)
        assert rule is not None, error
        assert rule.resolved_layer() == layer
    trust_user = rules.search_rules("layer:trust source:user")
    assert len(trust_user) == 1 and trust_user[0].name == "分层-trust"
    silent_user = rules.search_rules(layer="silent", source="user")
    assert [rule.name for rule in silent_user] == ["分层-silent"]

    reloaded = RuleSet(path, tmp_path, tmp_path / "data")
    layers = {rule.name: rule.resolved_layer() for rule in reloaded.user_rules}
    assert layers == {"分层-silent": "silent", "分层-prompt": "prompt", "分层-trust": "trust"}
    assert reloaded.warnings == []


def test_rule_pack_preserves_layer_and_accepts_old_pack(tmp_path: Path) -> None:
    source = RuleSet(tmp_path / "source.json", tmp_path, tmp_path / "data")
    for layer in ("silent", "prompt", "trust"):
        added, error = source.add_rule(
            f"pack-{layer}", "file", str(tmp_path / layer / "*.exe"), "alert", layer=layer)
        assert added is not None, error
    pack = source.export_pack()
    exported = {item["name"]: item["layer"] for item in pack["rules"]}
    assert exported == {"pack-silent": "silent", "pack-prompt": "prompt", "pack-trust": "trust"}

    target = RuleSet(tmp_path / "target.json", tmp_path, tmp_path / "data")
    preview, error = target.preview_pack(pack)
    assert error == ""
    assert preview["by_layer"] == {"silent": 1, "prompt": 1, "trust": 1}
    result, error = target.import_pack(pack, apply=True)
    assert error == "", result
    assert result["added"] == 3
    layers = {rule.name: rule.layer for rule in target.user_rules}
    assert layers == {"pack-silent": "silent", "pack-prompt": "prompt", "pack-trust": "trust"}

    # 旧规则包没有 layer 字段：导入后 layer 为空，行为回退到默认推断（prompt）。
    old_pack = {
        "schema": "dreamav.rulepack", "version": 1,
        "rules": [{"id": "user-old", "name": "旧规则", "target": "file",
                   "pattern": str(tmp_path / "old.exe"), "action": "alert"}],
    }
    old_preview, error = target.preview_pack(old_pack)
    assert error == "" and old_preview["warnings"] == []
    assert old_preview["rules"][0]["layer"] == ""
    assert target._compile_pack(old_pack)[0][0].resolved_layer() == "prompt"


def test_unknown_layer_falls_back_to_prompt_with_warning(tmp_path: Path) -> None:
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({
        "version": 1,
        "rules": [{
            "id": "user-badlayer", "name": "未知分层", "target": "file",
            "pattern": str(tmp_path / "bad.exe"), "action": "alert",
            "layer": "wat", "enabled": True,
        }],
        "protected": [], "disabled": [],
    }), encoding="utf-8")
    rules = RuleSet(path, tmp_path, tmp_path / "data")
    assert rules.load_error == ""
    rule = rules.user_rules[0]
    assert rule.layer == "prompt"
    assert rule.resolved_layer() == "prompt"
    assert any("未知 layer" in message and "wat" in message for message in rules.warnings)

    # 规则包里的未知 layer 同样回退 prompt 并在预览里给 warning。
    pack = {
        "schema": "dreamav.rulepack", "version": 1,
        "rules": [{"id": "user-pack-bad", "name": "包内坏层", "target": "file",
                   "pattern": str(tmp_path / "bad2.exe"), "action": "alert",
                   "layer": "unknown"}],
    }
    preview, error = rules.preview_pack(pack)
    assert error == ""
    assert preview["rules"][0]["layer"] == "prompt"
    assert preview["warnings"] and "unknown" in preview["warnings"][0]


def test_add_rule_rejects_unknown_layer(tmp_path: Path) -> None:
    rules = RuleSet(tmp_path / "rules.json", tmp_path, tmp_path / "data")
    rule, error = rules.add_rule("坏层", "file", str(tmp_path / "x.exe"), "alert", layer="wat")
    assert rule is None and "layer" in error


def test_guard_prompt_silent_and_trust_layers(tmp_path: Path) -> None:
    guard = _make_guard(tmp_path, ask=True)
    manager = Mock()
    manager.ask.return_value = {"status": "pending", "id": "p-1",
                                "prompt": {"id": "p-1"}}
    manager.cancel_all.return_value = 0
    guard._prompts = manager
    drop = tmp_path / "drop"
    drop.mkdir()
    change = winapi.FileChange(str(drop), "added", str(drop / "evil.exe"))
    try:
        added = guard.add_rule("询问隔离", "file", str(drop / "*.exe"), "quarantine",
                               layer="prompt")
        assert added["ok"], added
        rule = guard.rules.find_rule(added["rule"]["id"])
        assert guard._handle_user_file_rule(change, rule) is True
        manager.ask.assert_called_once()
        kwargs = manager.ask.call_args.kwargs
        assert kwargs["kind"] == "file"
        assert kwargs["subject"] == str(drop / "evil.exe")
        assert {item["action"] for item in kwargs["options"]} == {"quarantine", "allow"}
        assert any(event.get("action") == "ask" for event in guard.events(10))

        manager.reset_mock()
        manager.ask.return_value = {"status": "pending", "id": "p-2",
                                    "prompt": {"id": "p-2"}}
        silent = guard.add_rule("静默隔离", "file", str(drop / "silent.exe"),
                                "quarantine", layer="silent")
        assert silent["ok"], silent
        silent_rule = guard.rules.find_rule(silent["rule"]["id"])
        guard._handle_user_file_rule(
            winapi.FileChange(str(drop), "added", str(drop / "silent.exe")), silent_rule)
        manager.ask.assert_not_called()

        trust = guard.add_rule("信任层", "file", str(drop / "trust.exe"), "quarantine",
                               layer="trust")
        assert trust["ok"], trust
        trust_rule = guard.rules.find_rule(trust["rule"]["id"])
        guard._handle_user_file_rule(
            winapi.FileChange(str(drop), "added", str(drop / "trust.exe")), trust_rule)
        allowed = [event for event in guard.events(20)
                   if event.get("action") == "allowed" and "trust" in str(event.get("detail"))]
        assert allowed, guard.events(20)
        manager.ask.assert_not_called()
    finally:
        guard.stop()


def test_guard_process_prompt_layer_asks_before_terminate(tmp_path: Path, monkeypatch) -> None:
    guard = _make_guard(tmp_path, ask=True)
    manager = Mock()
    manager.ask.return_value = {"status": "pending", "id": "p-proc",
                                "prompt": {"id": "p-proc"}}
    manager.cancel_all.return_value = 0
    guard._prompts = manager
    exe = tmp_path / "evil.exe"
    process = Mock()
    process.create_time.return_value = 1234.5
    process.exe.return_value = str(exe)
    monkeypatch.setattr("dreamav.guard.core.psutil.Process", lambda pid: process)
    added = guard.add_rule("终止询问", "process", str(exe), "terminate", layer="prompt")
    assert added["ok"], added
    guard._on_process(str(exe), 424242, "evil.exe", "")
    manager.ask.assert_called_once()
    kwargs = manager.ask.call_args.kwargs
    assert kwargs["kind"] == "process" and kwargs["subject"] == str(exe)
    assert kwargs["default"] == "allow"
    assert {item["action"] for item in kwargs["options"]} == {"terminate", "allow"}
    assert any(event.get("kind") == "process" and event.get("action") == "ask"
               for event in guard.events(10))


def test_guard_process_prompt_layer_rejects_pid_image_mismatch(
        tmp_path: Path, monkeypatch) -> None:
    guard = _make_guard(tmp_path, ask=True)
    manager = Mock()
    guard._prompts = manager
    exe = tmp_path / "evil.exe"
    process = Mock()
    process.create_time.return_value = 1234.5
    process.exe.return_value = str(tmp_path / "different.exe")
    monkeypatch.setattr("dreamav.guard.core.psutil.Process", lambda pid: process)
    added = guard.add_rule("进程身份保护", "process", str(exe), "terminate", layer="prompt")
    assert added["ok"], added

    guard._on_process(str(exe), 424242, "evil.exe", "")

    manager.ask.assert_not_called()


def test_rules_view_exposes_effective_layer_and_warnings(tmp_path: Path) -> None:
    guard = _make_guard(tmp_path)
    added = guard.add_rule("显式静默", "file", str(tmp_path / "x.exe"), "alert",
                           layer="silent")
    assert added["ok"], added
    view = guard.rules_view()
    user = [item for item in view["rules"] if item["id"] == added["rule"]["id"]]
    assert user and user[0]["layer"] == "silent" and user[0]["layer_effective"] == "silent"
    builtin = [item for item in view["rules"] if item["id"] == "file.self.config"]
    assert builtin and builtin[0]["layer_effective"] == "silent"

"""规则通知方式：默认/折叠/仅记录，不改变检测、处置或审计落盘。"""
from __future__ import annotations

import json
from pathlib import Path

from dreamav.guard import Guard
from dreamav.guard.rules import RuleSet
from dreamav.gui_web.api import WebApi


def _rules(tmp_path: Path) -> RuleSet:
    return RuleSet(tmp_path / "rules.json", tmp_path, tmp_path / "data")


def test_notification_mode_persists_validates_and_only_edit_keeps_hit_stats(tmp_path: Path) -> None:
    rules = _rules(tmp_path)
    rule, error = rules.add_rule("仅记录规则", "file", str(tmp_path / "a.exe"), "alert",
                                 notify_mode="log_only")
    assert rule is not None and not error and rule.notify_mode == "log_only"
    assert rules.match_file_rule(tmp_path / "a.exe") is not None
    assert rules.user_rules[0].hits == 1
    updated, error = rules.update_rule(rule.id, notify_mode="fold")
    assert updated is not None and not error and updated.notify_mode == "fold"
    assert updated.revision == 2 and updated.hits == 1  # 只改通知方式不清零命中语义统计
    reloaded = _rules(tmp_path).user_rules[0]
    assert reloaded.notify_mode == "fold" and reloaded.hits == 1
    assert rules.add_rule("bad", "file", str(tmp_path / "b.exe"), "alert",
                          notify_mode="loud")[0] is None
    assert rules.update_rule(rule.id, notify_mode="loud")[0] is None
    # 旧策略文件无该字段时向后兼容为 default。
    path = tmp_path / "legacy.json"
    path.write_text(json.dumps({"version": 1, "rules": [{
        "id": "legacy-rule", "name": "旧规则", "target": "file",
        "pattern": str(tmp_path / "legacy.exe"), "action": "alert",
    }], "protected": [], "disabled": []}), encoding="utf-8")
    legacy = RuleSet(path, tmp_path, tmp_path / "data")
    assert legacy.user_rules[0].notify_mode == "default"


def test_guard_event_carries_rule_notification_posture_and_keeps_audit_semantics(tmp_path: Path) -> None:
    rules = _rules(tmp_path)
    guard = Guard({"mode": "monitor", "file": False, "autostart": False, "process": False,
                   "registry": False, "services": False, "tasks": False, "browser": False,
                   "self_protection": False}, data_dir=tmp_path / "guard-data", rules=rules)
    try:
        added = guard.add_rule("来源软件告警", "file", str(tmp_path / "rogue.dat"), "alert",
                               note="同一来源软件刷屏", notify_mode="log_only")
        assert added["ok"] and added["rule"]["notify_mode"] == "log_only"
        rule_id = added["rule"]["id"]
        event = guard._emit("file", "observed", str(tmp_path / "rogue.dat"), "high",
                            detail="命中规则", rule=rule_id)
        assert event["notify_mode"] == "log_only"
        assert event in guard.events()  # 仅记录=不弹通知，不是丢弃事件/日志
        assert guard._counts["events"] >= 1
        changed = guard.update_rule(rule_id, notify_mode="fold")
        assert changed["ok"] and changed["rule"]["notify_mode"] == "fold"
        event2 = guard._emit("file", "observed", str(tmp_path / "rogue.dat"), "high",
                             detail="命中规则", rule=rule_id)
        assert event2["notify_mode"] == "fold"
        # 非规则事件默认通知，未知规则也不会阻断事件产生。
        assert guard._emit("system", "error", "", "error", detail="x")["notify_mode"] == "default"
        assert guard._emit("file", "observed", "x", "high", rule="missing-rule")["notify_mode"] == "default"
    finally:
        guard.stop()


def test_api_rule_add_and_update_expose_notify_mode(tmp_path: Path) -> None:
    api = WebApi(project_root=tmp_path)
    api._guard_ruleset = _rules(tmp_path)
    added = api.guard_rule_add("防刷屏", "file", str(tmp_path / "noisy.tmp"), "alert",
                               "medium", "备注", "", "log_only")
    assert added["ok"] and added["rule"]["notify_mode"] == "log_only"
    rule_id = added["rule"]["id"]
    changed = api.guard_rule_update(rule_id, {"notify_mode": "fold"})
    assert changed["ok"] and changed["rule"]["notify_mode"] == "fold"
    assert api.guard_rule_update(rule_id, {"notify_mode": "loud"})["ok"] is False
    listed = api.guard_rules_search("防刷屏")
    assert listed["ok"] and listed["rules"][0]["notify_mode"] == "fold"


def test_ai_proposal_can_set_notification_mode_but_still_requires_confirmation(tmp_path: Path) -> None:
    from dreamav.guard.ai_rules import AIProviderConfig, AiRuleAdvisor

    rules = _rules(tmp_path)
    config = AIProviderConfig(provider="ollama", endpoint="http://127.0.0.1:11434/api/chat",
                              model="demo")
    content = json.dumps({"summary": "降噪", "proposals": [{
        "op": "add", "reason": "该规则来自频繁刷新的软件，只需要留日志",
        "rule": {"name": "只记录来源告警", "target": "file",
                 "pattern": str(tmp_path / "noisy.log"), "action": "alert",
                 "severity": "medium", "notify_mode": "log_only", "enabled": True},
    }]}, ensure_ascii=False)
    advisor = AiRuleAdvisor(rules, record_path=tmp_path / "proposals.json",
                            audit_path=tmp_path / "audit.jsonl",
                            config_loader=lambda: config,
                            completion=lambda _cfg, _messages: content)
    record = advisor.propose("把这条规则改成仅记录")["created"][0]
    assert record["rule"]["notify_mode"] == "log_only"
    assert rules.user_rules == []
    assert advisor.confirm(record["id"], record["digest"], confirm=True)["ok"]
    saved = rules.user_rules[0]
    assert saved.notify_mode == "log_only" and saved.provenance == "ai"
    # 非法通知方式整批拒绝，不能写入半条提案。
    bad = json.dumps({"summary": "", "proposals": [{
        "op": "add", "reason": "x",
        "rule": {"name": "bad", "target": "file", "pattern": str(tmp_path / "bad.exe"),
                 "action": "alert", "notify_mode": "loud"},
    }]})
    advisor._completion = lambda _cfg, _messages: bad  # type: ignore[method-assign]
    try:
        advisor.propose("非法通知方式")
        raise AssertionError("invalid notify_mode should have been rejected")
    except ValueError:
        pass


def test_notification_ui_exposes_modes_and_grouped_buckets() -> None:
    root = Path(__file__).resolve().parent.parent
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (root / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    for token in ('id="guard-rule-notify"', 'value="fold"', 'value="log_only"'):
        assert token in html
    for token in ("event.notify_mode === 'log_only'", "guardWarningBuckets", "groupKey",
                  "notifyMode: event.notify_mode || 'default'", "已折叠", "5000",
                  "guard_rule_add', name, target, pattern, action, severity, note, layer, notifyMode"):
        assert token in js
    assert "guardWarningPending" not in js and "guardWarningTimer" not in js
    assert "notify_mode: notifyMode" in js


def test_guard_event_log_search_and_inline_rule_actions_are_wired(tmp_path: Path) -> None:
    from dreamav.gui_web import server

    # 日志快速处置复用受保护的规则编辑 API：仅记录/折叠不改检测，停用需确认。
    api = WebApi(project_root=tmp_path)
    api._guard_ruleset = _rules(tmp_path)
    added = api.guard_rule_add("刷屏来源规则", "file", str(tmp_path / "spam.log"), "alert",
                               "high", "来自日志的快捷处置测试")
    assert added["ok"]
    rule_id = added["rule"]["id"]
    for mode in ("log_only", "fold", "default"):
        changed = api.guard_rule_update(rule_id, {"notify_mode": mode})
        assert changed["ok"] and changed["rule"]["notify_mode"] == mode
        assert changed["rule"]["enabled"] is True and changed["rule"]["action"] == "alert"
    disabled = api.guard_rule_update(rule_id, {"enabled": False})
    assert disabled["ok"] and disabled["rule"]["enabled"] is False
    assert api._ruleset().match_file_rule(tmp_path / "spam.log") is None
    for name in ("guard_rule_update", "guard_events", "guard_clear_events"):
        assert name in server._ALLOWED
    for name in ("guard_rule_update", "guard_clear_events"):
        assert name in server._GUARD_WRITES

    root = Path(__file__).resolve().parent.parent
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (root / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    css = (root / "dreamav" / "gui_web" / "webui" / "style.css").read_text(encoding="utf-8")
    for token in ('id="guard-event-search"', 'id="guard-event-count"', '搜索应用名 / PID / 地址 / 规则 / 路径'):
        assert token in html
    for token in (
        "const terms = query.split(/\\s+/).filter(Boolean)",
        "haystack = JSON.stringify(event).toLowerCase()",
        "terms.every((term) => haystack.includes(term))",
        'data-rule-quick="log_only"', 'data-rule-quick="fold"', 'data-rule-quick="default"',
        'data-rule-quick="disable"', "quickGuardRuleAction", "state.guardEvents =",
        "event.rule && item.source === 'user'",
        "callApi('guard_rule_update', ruleId, fields)",
        "停用「${rule.name || rule.id}」后，后续命中将不再检测、告警或处置",
        "此规则已设为仅记录：检测/处置不变",
        "#guard-event-search')?.addEventListener('input'",
    ):
        assert token in js
    # 日志内只对自定义规则展示快捷处置；内置规则不会被此入口更新。
    assert "item.id === event.rule && item.source === 'user'" in js
    assert "const rule = (state.guardRules || []).find((item) => item.id === event.rule && item.source === 'user');" in js
    assert ".guard-event .g-rule-actions" in css and ".guard-event .g-rule-disable" in css

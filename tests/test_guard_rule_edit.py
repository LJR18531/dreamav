"""用户规则编辑、来源治理字段和 UI 接线的回归测试。"""
from __future__ import annotations

from pathlib import Path

from dreamav.guard.rules import RuleSet


def _rules(tmp_path: Path) -> RuleSet:
    return RuleSet(tmp_path / "rules.json", tmp_path, tmp_path / "data")


def _add(rules: RuleSet, tmp_path: Path, name: str = "可编辑") -> object:
    rule, error = rules.add_rule(name, "file", str(tmp_path / "a.exe"), "alert",
                                 severity="medium", note="手动添加")
    assert rule is not None and not error
    return rule


def test_update_rule_persists_metadata_and_revision(tmp_path: Path) -> None:
    rules = _rules(tmp_path)
    original = _add(rules, tmp_path)
    updated, error = rules.update_rule(original.id, name="改名", note="新备注",
                                       severity="high", category="测试分类",
                                       layer="silent", enabled=False)
    assert updated is not None and not error
    assert updated.id == original.id and updated.source == "user"
    assert updated.provenance == "manual" and updated.revision == 2
    assert updated.created == original.created
    assert updated.layer == "silent" and updated.enabled is False
    reloaded = _rules(tmp_path).user_rules[0]
    assert reloaded.name == "改名" and reloaded.note == "新备注"
    assert reloaded.severity == "high" and reloaded.category == "测试分类"
    assert reloaded.provenance == "manual" and reloaded.revision == 2


def test_update_rejects_builtin_duplicates_and_invalid_fields(tmp_path: Path) -> None:
    rules = _rules(tmp_path)
    first = _add(rules, tmp_path, "第一")
    second, error = rules.add_rule("第二", "file", str(tmp_path / "b.exe"), "alert")
    assert second is not None and not error
    builtin = rules.builtin_rules()[0]
    assert rules.update_rule(builtin.id, note="不允许")[0] is None
    with_duplicate = rules.update_rule(second.id, pattern=str(tmp_path / "a.exe"))
    assert with_duplicate[0] is None and "已存在" in with_duplicate[1]
    assert rules.update_rule(first.id, layer="purple")[0] is None
    assert rules.update_rule(first.id, target="kernel")[0] is None
    assert rules.update_rule(first.id, enabled="yes")[0] is None  # type: ignore[arg-type]
    assert rules.update_rule(first.id, note="x" * 201)[0] is None
    assert rules.update_rule("missing", note="x")[0] is None
    assert _rules(tmp_path).user_rules[0].note == "手动添加"


def test_toggle_imported_rule_preserves_provenance_and_increments_revision(tmp_path: Path) -> None:
    rules = _rules(tmp_path)
    imported, error = rules.import_pack({
        "schema": "dreamav.rulepack", "version": 1,
        "rules": [{"id": "pack.demo", "name": "导入规则", "target": "process",
                   "pattern": "demo.exe", "action": "alert"}],
    }, apply=True)
    assert error == "" and imported["added"] == 1
    rule = rules.user_rules[0]
    assert rule.provenance == "import" and rule.enabled is False and rule.revision == 1
    ok, error = rules.set_enabled("pack.demo", True)
    assert ok and not error
    reloaded = _rules(tmp_path).user_rules[0]
    assert reloaded.enabled is True and reloaded.provenance == "import"
    assert reloaded.revision == 2


def test_guard_update_refreshes_policy_without_running_watchers(tmp_path: Path) -> None:
    from dreamav.guard import Guard

    rules = _rules(tmp_path)
    original = _add(rules, tmp_path)
    guard = Guard({}, data_dir=tmp_path / "guard-data", rules=rules)
    result = guard.update_rule(original.id, note="由 Guard 更新")
    assert result["ok"] is True and result["rule"]["note"] == "由 Guard 更新"
    assert rules.user_rules[0].note == "由 Guard 更新"


def test_ai_governance_ui_is_wired_without_auto_confirm() -> None:
    root = Path(__file__).resolve().parent.parent / "dreamav" / "gui_web" / "webui"
    html = (root / "index.html").read_text(encoding="utf-8")
    js = (root / "ai_rules.js").read_text(encoding="utf-8")
    app = (root / "app.js").read_text(encoding="utf-8")
    for token in ("ai-rules-card", "ai-rules-request", "ai-rules-propose",
                  "ai-rules-confirm".replace("confirm", "pending-count"),
                  "ai-config-save", "guard-rule-note", "guard-rule-cancel",
                  'src="ai_rules.js"'):
        assert token in html
    assert "window.confirm(" in js and "ai_rules_confirm" in js
    assert "guard_rule_update" in app and "data-rule-edit" in app
    # 不能存在页面加载后自动确认/自动应用提案的调用。
    assert "ai_rules_confirm', row.id, row.digest, false" not in js
    assert "ai_rules_confirm" in js

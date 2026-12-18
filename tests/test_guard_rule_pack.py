"""规则包导出/预览/导入。"""
from __future__ import annotations

from pathlib import Path

from dreamav.guard.rules import RuleSet


def _ruleset(tmp_path: Path) -> RuleSet:
    return RuleSet(tmp_path / "rules.json", tmp_path, tmp_path / "data")


def _pack() -> dict:
    return {
        "schema": "dreamav.rulepack",
        "version": 1,
        "rules": [
            {
                "id": "pack.demo.one",
                "name": "演示进程规则",
                "target": "process",
                "pattern": r"C:\Temp\demo-tool.exe",
                "action": "alert",
                "severity": "high",
                "category": "导入规则",
                "note": "测试用",
            },
            {
                "id": "pack.demo.two",
                "name": "演示文件规则",
                "target": "file",
                "pattern": r"C:\Temp\demo-evil.exe",
                "action": "quarantine",
                "severity": "critical",
            },
        ],
    }


def test_export_pack_contains_user_rules(tmp_path: Path) -> None:
    rules = _ruleset(tmp_path)
    rule, error = rules.add_rule("自定义", "file", str(tmp_path / "a.exe"), "alert")
    assert rule is not None, error
    pack = rules.export_pack()
    assert pack["schema"] == "dreamav.rulepack"
    assert pack["version"] == 1
    assert [item["id"] for item in pack["rules"]] == [rule.id]


def test_preview_pack_does_not_write(tmp_path: Path) -> None:
    rules = _ruleset(tmp_path)
    before = rules.path.read_bytes() if rules.path.exists() else None
    preview, error = rules.preview_pack(_pack())
    assert error == ""
    assert preview["count"] == 2
    assert preview["by_target"] == {"process": 1, "file": 1}
    after = rules.path.read_bytes() if rules.path.exists() else None
    assert before == after
    assert rules.user_rules == []


def test_import_pack_adds_disabled_rules(tmp_path: Path) -> None:
    rules = _ruleset(tmp_path)
    result, error = rules.import_pack(_pack(), apply=True)
    assert error == ""
    assert result["added"] == 2
    imported = {rule.id: rule for rule in rules.user_rules}
    assert set(imported) == {"pack.demo.one", "pack.demo.two"}
    assert all(rule.enabled is False for rule in imported.values())


def test_import_pack_skips_id_conflicts(tmp_path: Path) -> None:
    rules = _ruleset(tmp_path)
    rule, error = rules.add_rule("已有", "file", str(tmp_path / "a.exe"), "alert")
    assert rule is not None, error
    pack = _pack()
    pack["rules"][1]["id"] = rule.id
    preview, _ = rules.preview_pack(pack)
    assert preview["conflict_count"] == 1
    result, error = rules.import_pack(pack, apply=True)
    assert error == ""
    assert result["added"] == 1
    assert result["skipped"] == 1


def test_reject_bad_packs(tmp_path: Path) -> None:
    rules = _ruleset(tmp_path)
    for bad in (
        None,
        {"schema": "other", "version": 1, "rules": []},
        {"schema": "dreamav.rulepack", "version": 9, "rules": []},
        {"schema": "dreamav.rulepack", "version": 1, "rules": [
            {"id": "cmd.reserved", "name": "x", "target": "command",
             "pattern": "x", "action": "alert"}]},
        {"schema": "dreamav.rulepack", "version": 1, "rules": [
            {"id": "a", "name": "x", "target": "file", "pattern": "",
             "action": "alert"}]},
    ):
        preview, error = rules.preview_pack(bad)
        assert error, bad
        assert preview == {}

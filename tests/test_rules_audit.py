"""YARA 规则审计/优化检查测试。"""

from __future__ import annotations

from pathlib import Path

from dreamav.rules.audit import audit, audit_file


def test_audit_good_rule(tmp_path: Path) -> None:
    rule = tmp_path / "good.yar"
    rule.write_text(
        'rule GoodThing {\n'
        '  meta:\n    description = "x"\n    severity = "high"\n'
        '  strings:\n    $a = "Hello"\n'
        '  condition:\n    uint16(0) == 0x5A4D and $a\n}\n', encoding="utf-8")
    report = audit_file(rule)
    assert report["compile_ok"] is True
    assert report["rules"] == 1
    assert report["mz_gated"] is True
    assert report["issues"] == []


def test_audit_flags_metadata_and_open_regex(tmp_path: Path) -> None:
    rule = tmp_path / "bad.yar"
    rule.write_text(
        'rule BadThing {\n'
        '  strings:\n    $a = /abc{10,}/\n'
        '  condition:\n    $a\n}\n', encoding="utf-8")
    report = audit_file(rule)
    messages = " ".join(item["message"] for item in report["issues"])
    assert "severity" in messages
    assert "description" in messages
    assert "开放上界" in messages


def test_audit_flags_unreferenced_string_but_not_of_them(tmp_path: Path) -> None:
    unused = tmp_path / "unused.yar"
    unused.write_text(
        'rule UnusedString {\n'
        '  meta:\n    description = "x"\n    severity = "low"\n'
        '  strings:\n    $a = "used"\n    $b = "never-used"\n'
        '  condition:\n    $a\n}\n', encoding="utf-8")
    report = audit_file(unused)
    messages = " ".join(item["message"] for item in report["issues"])
    assert "$b" in messages

    grouped = tmp_path / "grouped.yar"
    grouped.write_text(
        'rule GroupedStrings {\n'
        '  meta:\n    description = "x"\n    severity = "low"\n'
        '  strings:\n    $a = "a"\n    $b = "b"\n'
        '  condition:\n    2 of them\n}\n', encoding="utf-8")
    assert not any("未引用" in item["message"]
                   for item in audit_file(grouped)["issues"])


def test_audit_duplicate_names_across_files(tmp_path: Path) -> None:
    for name in ("a.yar", "b.yar"):
        (tmp_path / name).write_text(
            'rule Duplicated {\n'
            '  meta:\n    description = "x"\n    severity = "low"\n'
            '  condition:\n    true\n}\n', encoding="utf-8")
    report = audit(tmp_path)
    assert report["files"] == 2
    assert any("重名" in item["message"] for item in report["issues"])
    assert report["warnings"] >= 1


def test_audit_reports_compile_error(tmp_path: Path) -> None:
    rule = tmp_path / "broken.yar"
    rule.write_text("rule Broken { strings: $a = }", encoding="utf-8")
    report = audit(tmp_path)
    assert report["ok"] is False
    assert report["errors"] >= 1

"""R3 规则搜索与新增高信号规则。"""
from __future__ import annotations

from pathlib import Path

from dreamav.guard.rules import RuleSet, match_command_rule


def _ruleset(tmp_path: Path) -> RuleSet:
    return RuleSet(None, tmp_path, tmp_path)


def test_search_by_text_and_target(tmp_path: Path) -> None:
    rules = _ruleset(tmp_path)
    rows = rules.search_rules("target:command", limit=500)
    assert rows
    assert all(row.target == "command" for row in rows)
    assert any(row.id == "cmd.lsass_dump" for row in rows)


def test_search_by_severity_and_enabled(tmp_path: Path) -> None:
    rules = _ruleset(tmp_path)
    critical = rules.search_rules("severity:critical", limit=500)
    assert critical
    assert all(row.severity == "critical" for row in critical)
    assert rules.search_rules("enabled:false", limit=500) == []


def test_search_matches_name_pattern_and_note(tmp_path: Path) -> None:
    rules = _ruleset(tmp_path)
    assert any(row.id == "cmd.powershell_encoded"
               for row in rules.search_rules("PowerShell 编码", limit=20))
    assert any(row.id == "cmd.lsass_dump"
               for row in rules.search_rules("lsass", limit=20))


def test_new_high_signal_command_rules() -> None:
    samples = {
        r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 123 C:\temp\lsass.dmp full":
            "cmd.lsass_dump",
        r"reg save HKLM\SAM C:\temp\sam.hiv": "cmd.credential_hive_dump",
        r"reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /d 0":
            "cmd.uac_disable",
        r"wmic /namespace:\\root\subscription path __EventFilter": "cmd.wmi_subscription",
        r"psexec.exe \\server cmd.exe /c whoami": "cmd.psexec_remote",
    }
    for command, rule_id in samples.items():
        rule = match_command_rule(command)
        assert rule is not None, command
        assert rule.id == rule_id, (command, rule.id)

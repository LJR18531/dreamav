"""R3 父子链行为规则：规则匹配、事件与可选处置。"""

from __future__ import annotations

from types import SimpleNamespace

from dreamav.guard import core as core_mod
from dreamav.guard.behavior import (
    BEHAVIOR_RULES,
    match_process_behaviors,
)
from dreamav.guard.core import Guard


def test_behavior_rules_match_high_signal_chains() -> None:
    cases = {
        (r"C:\Program Files\Microsoft Office\WINWORD.EXE", "powershell.exe"):
            "behavior.office_shell",
        (r"C:\Program Files\Google\Chrome\chrome.exe", "cmd.exe"):
            "behavior.browser_shell",
        (r"C:\Program Files\7-Zip\7zFM.exe", "wscript.exe"):
            "behavior.archive_shell",
        (r"C:\Windows\System32\wscript.exe", "powershell.exe"):
            "behavior.script_host_shell",
        (r"C:\Windows\System32\services.exe", "cmd.exe"):
            "behavior.system_host_shell",
        (r"C:\Windows\System32\lsass.exe", "rundll32.exe"):
            "behavior.lsass_shell",
        (r"C:\Windows\System32\winlogon.exe", "mshta.exe"):
            "behavior.winlogon_shell",
    }
    for (parent, child), rule_id in cases.items():
        hits = match_process_behaviors(parent, child)
        assert rule_id in {item.id for item in hits}, (parent, child)


def test_behavior_rules_do_not_match_normal_parents() -> None:
    assert match_process_behaviors("explorer.exe", "cmd.exe") == []
    assert match_process_behaviors("winword.exe", "notepad.exe") == []
    assert match_process_behaviors("chrome.exe", "notepad.exe") == []
    assert match_process_behaviors("", "cmd.exe") == []
    assert len({rule.id for rule in BEHAVIOR_RULES}) == len(BEHAVIOR_RULES)


def test_user_writable_child_path_rule_needs_child_path() -> None:
    hits = match_process_behaviors(
        "WINWORD.EXE", "update.exe",
        child_path=r"C:\Users\alice\AppData\Local\Temp\update.exe")
    assert "behavior.userdir_child" in {rule.id for rule in hits}
    assert match_process_behaviors("WINWORD.EXE", "update.exe") == []
    clean = match_process_behaviors(
        "WINWORD.EXE", "update.exe", child_path=r"C:\Program Files\App\update.exe")
    assert "behavior.userdir_child" not in {rule.id for rule in clean}


def test_guard_emits_behavior_event(tmp_path) -> None:
    guard = Guard({"mode": "monitor", "behavior_rules": True}, data_dir=tmp_path)
    try:
        guard._on_process_behavior(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            424242, "powershell.exe", "-NoP -enc SQBFAFgA",
            parent_pid=111, parent_name="WINWORD.EXE",
        )
        events = guard.events()
        hit = next(event for event in events
                   if event.get("rule") == "behavior.office_shell")
        assert hit["action"] == "observed"
        assert hit["parent"] == "WINWORD.EXE"
        assert hit["parent_pid"] == 111
        assert guard.behavior_status()["events"] == 1
    finally:
        guard.stop()


def test_guard_can_suspend_behavior_child_when_explicitly_enabled(
        tmp_path, monkeypatch) -> None:
    class FakeProcess:
        def __init__(self, pid: int) -> None:
            self.pid = pid
            self.suspended = False
            self.terminated = False

        def suspend(self) -> None:
            self.suspended = True

        def terminate(self) -> None:
            self.terminated = True

    fake_proc = FakeProcess(4242)
    monkeypatch.setattr(core_mod, "psutil", SimpleNamespace(Process=lambda _pid: fake_proc))
    guard = Guard({
        "mode": "protect",
        "behavior_rules": True,
        "behavior_action": "suspend",
    }, data_dir=tmp_path)
    try:
        guard._on_process_behavior(
            r"C:\Windows\System32\cmd.exe", 4242, "cmd.exe", "/c whoami",
            parent_pid=99, parent_name="WINWORD.EXE",
        )
        assert fake_proc.suspended is True
        assert fake_proc.terminated is False
        assert guard.status()["counts"]["suspended"] == 1
        assert any(event.get("action") == "suspended"
                   and event.get("rule") == "behavior.office_shell"
                   for event in guard.events())
    finally:
        guard.stop()

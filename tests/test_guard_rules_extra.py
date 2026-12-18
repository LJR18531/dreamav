from __future__ import annotations

from dreamav.guard.rules import match_command_rule


def _id(command: str) -> str:
    rule = match_command_rule(command)
    return rule.id if rule is not None else ""


def test_extra_rules_positive() -> None:
    cases = {
        "fsutil usn deletejournal /d C:": "cmd.fsutil_usn_delete",
        "cipher.exe /w C:\\": "cmd.cipher_wipe",
        "icacls C:\\Windows\\System32 /deny Everyone:(OI)(CI)F": "cmd.icacls_system_acl",
        "takeown /f C:\\Windows\\System32\\cmd.exe": "cmd.takeown_system",
        "reg delete HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender /f": "cmd.defender_reg_delete",
        "netsh interface portproxy add v4tov4 listenport=8080 connectaddress=1.2.3.4": "cmd.portproxy",
        "reg add HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList /v hidden /d 0": "cmd.hidden_user",
        "net localgroup administrators evil /add": "cmd.localgroup_admin",
        "wmic /node:192.168.1.9 process call create cmd.exe": "cmd.wmic_remote",
    }
    for command, expected in cases.items():
        assert _id(command) == expected, (command, _id(command))


def test_extra_rules_benign_negative() -> None:
    for command in (
        "fsutil volume diskfree C:",
        "cipher /e C:\\Users\\me\\secret.txt",
        "icacls C:\\Users\\me\\file.txt /grant me:F",
        "takeown /f C:\\Users\\me\\file.txt",
        "reg add HKCU\\Software\\Test /v x /d y",
        "reg query HKLM\\SOFTWARE\\Microsoft\\Windows Defender",
        "netsh interface portproxy show all",
        "net localgroup administrators",
        "wmic process get name",
    ):
        assert _id(command) not in {
            "cmd.fsutil_usn_delete", "cmd.cipher_wipe", "cmd.icacls_system_acl",
            "cmd.takeown_system", "cmd.defender_reg_delete", "cmd.portproxy",
            "cmd.hidden_user", "cmd.localgroup_admin", "cmd.wmic_remote",
        }, command

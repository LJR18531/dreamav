"""敏感动作规则与可选阻断：默认只告警，protect + sensitive_action=block 才终止。"""

from __future__ import annotations

from dreamav.guard import core as guard_core
from dreamav.guard.core import Guard
from dreamav.guard.rules import (
    COMMAND_RULES,
    SENSITIVE_ACTION_RULES,
    match_command_rule,
    match_sensitive_command_rule,
)


SENSITIVE_CASES = {
    "cmd.bootsect_write": r"bootsect.exe /nt60 SYS /mbr",
    "cmd.format_drive": r"format C: /q /y",
    "cmd.diskpart_script": r"diskpart /s C:\Temp\wipe.txt",
    "cmd.diskpart_inline_wipe": r'cmd /c "echo select disk 0 && echo clean | diskpart"',
    "cmd.bootrec_repair": r"bootrec /fixmbr",
    "cmd.bcdboot_rewrite": r"bcdboot C:\Windows /s S: /f UEFI",
    "cmd.disk_wipe_powershell": (
        r'powershell -c "Clear-Disk -Number 1 -RemoveData -Confirm:$false"'),
    "cmd.raw_disk_write": (
        r"dd.exe if=image.raw of=\\.\PhysicalDrive0 bs=512"),
    "cmd.physicaldrive_open": (
        r"powershell -c [IO.File]::Open('\\.\PhysicalDrive0','Open','Write')"),
    "cmd.mountvol_delete": r"mountvol D: /D",
    "cmd.mountvol_mount_efi": r"mountvol X: /S",
    "cmd.volume_dismount": r"Dismount-Volume -DriveLetter D",
    "cmd.net_user_password": r"net user alice P@ssw0rd",
    "cmd.net_accounts_policy": r"net accounts /minpwlen:12",
    "cmd.bypass_password_change": r"net accounts /minpwlen:0",
    "cmd.reagentc_disable": r"reagentc /disable",
    "cmd.computerrestore_disable": r'Disable-ComputerRestore -Drive "C:\"',
    # 0.36.0 提升为敏感动作的破坏/反取证规则
    "cmd.wevtutil_clear": r"wevtutil.exe cl Security",
    "cmd.fsutil_usn_delete": r"fsutil usn deletejournal /d C:",
    "cmd.cipher_wipe": r"cipher /w:C:\Temp\wipe",
    "cmd.icacls_system_acl": r"icacls C:\Windows\System32\drivers /deny Everyone:F",
    "cmd.takeown_system": r"takeown /f C:\Windows\System32\drivers\foo.sys",
    "cmd.auditpol_clear": r"auditpol /clear /y",
    "cmd.schtasks_security_task": (
        r'schtasks /delete /tn "\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan" /f'),
    "cmd.vssadmin_shadowstorage_shrink": (
        r"vssadmin resize shadowstorage /for=C: /on=C: /maxsize=1%"),
    # 0.36.0 新增规则
    "cmd.bitlocker_protector_delete": r"manage-bde -protectors -delete C: -RecoveryPassword",
    "cmd.bitlocker_disable": r"manage-bde.exe -off C:",
    "cmd.fsutil_setzerodata": r"fsutil file setzerodata offset=0 length=4096 C:\secret.bin",
    "cmd.eventlog_disable": r"wevtutil sl Security /e:false",
}


def test_sensitive_rule_ids_exist_and_all_match() -> None:
    ids = {rule.id for rule in COMMAND_RULES}
    assert SENSITIVE_ACTION_RULES <= ids
    for rule_id, command in SENSITIVE_CASES.items():
        rule = match_command_rule(command)
        assert rule is not None and rule.id == rule_id, (command, rule and rule.id)
        sensitive = match_sensitive_command_rule(command)
        assert sensitive is not None and sensitive.id == rule_id


def test_sensitive_rules_have_benign_controls() -> None:
    for command in (
        r"bootsect /?", r"bootrec /?", r"bcdboot /?", r"diskpart", r"Get-Volume",
        r"net user alice", r"net user alice /active:yes",
        r"vssadmin list shadows", r"format --help", r"mountvol /?", r"net accounts",
        r"Get-Partition -DriveLetter D",
        r"manage-bde -status C:", r"manage-bde -protectors -get C:",
        r"fsutil usn queryjournal C:", r"fsutil file queryextents C:\x",
        r"cipher /?", r"wevtutil qe Security /c:1 /f:text",
        r"wevtutil sl Security /e:true", r"sc query eventlog",
        r"auditpol /get /category:*", r"takeown /?", r"icacls C:\Temp /grant Users:F",
        r"schtasks /query /tn \Microsoft\Windows\Windows Defender",
    ):
        matched = match_command_rule(command)
        assert matched is None, (command, matched and matched.id)


class FakeProcess:
    def __init__(self, exe: str) -> None:
        self._exe = exe
        self.terminated = False

    def exe(self) -> str:
        return self._exe

    def terminate(self) -> None:
        self.terminated = True


class FakePsutil:
    def __init__(self, exe: str) -> None:
        self.process = FakeProcess(exe)

    def Process(self, pid: int) -> FakeProcess:
        self.processed_pid = pid
        return self.process


def test_sensitive_action_default_alert_does_not_terminate(tmp_path, monkeypatch) -> None:
    fake = FakePsutil(r"C:\Tools\format.exe")
    monkeypatch.setattr(guard_core, "psutil", fake)
    guard = Guard({"mode": "protect", "watch_process": False}, data_dir=tmp_path)
    try:
        guard._on_process(r"C:\Tools\format.exe", 4242, "format.exe", r"format C: /q /y")
        assert fake.process.terminated is False
        status = guard.status()["sensitive_action"]
        assert status["action"] == "alert"
        assert status["active"] is False
        assert status["events"] == 1
        assert status["blocked"] == 0
        assert any(item.get("rule") == "cmd.format_drive"
                   and item.get("action") == "observed" for item in guard.events())
    finally:
        guard.stop()


def test_sensitive_action_block_terminates_caller_in_protect(tmp_path, monkeypatch) -> None:
    fake = FakePsutil(r"C:\Tools\format.exe")
    monkeypatch.setattr(guard_core, "psutil", fake)
    guard = Guard({"mode": "protect", "sensitive_action": "block"}, data_dir=tmp_path)
    try:
        guard._on_process(r"C:\Tools\format.exe", 4242, "format.exe", r"format C: /q /y")
        assert fake.process.terminated is True
        assert fake.processed_pid == 4242
        status = guard.status()["sensitive_action"]
        assert status["active"] is True
        assert status["events"] == 1
        assert status["blocked"] == 1
        events = guard.events()
        blocked = [item for item in events if item.get("action") == "blocked"]
        assert len(blocked) == 1
        assert blocked[0]["rule"] == "cmd.format_drive"
        assert "不是执行前拦截" in blocked[0]["detail"]
        assert guard.status()["modules"]["sensitive_action"] is True
    finally:
        guard.stop()


def test_sensitive_action_block_requires_protect_mode(tmp_path, monkeypatch) -> None:
    fake = FakePsutil(r"C:\Tools\format.exe")
    monkeypatch.setattr(guard_core, "psutil", fake)
    guard = Guard({"mode": "monitor", "sensitive_action": "block"}, data_dir=tmp_path)
    try:
        guard._on_process(r"C:\Tools\format.exe", 4242, "format.exe", r"format C: /q /y")
        assert fake.process.terminated is False
        assert guard.status()["sensitive_action"]["active"] is False
    finally:
        guard.stop()


def test_sensitive_action_fails_safe_on_pid_reuse(tmp_path, monkeypatch) -> None:
    fake = FakePsutil(r"C:\Windows\System32\notepad.exe")
    monkeypatch.setattr(guard_core, "psutil", fake)
    guard = Guard({"mode": "protect", "sensitive_action": "block"}, data_dir=tmp_path)
    try:
        guard._on_process(r"C:\Tools\format.exe", 4242, "format.exe", r"format C: /q /y")
        assert fake.process.terminated is False
        failed = [item for item in guard.events()
                  if item.get("action") == "failed" and item.get("rule") == "cmd.format_drive"]
        assert failed and "PID 复用" in failed[0]["detail"]
        assert guard.status()["sensitive_action"]["blocked"] == 0
    finally:
        guard.stop()

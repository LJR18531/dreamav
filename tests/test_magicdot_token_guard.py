from __future__ import annotations

import os

import pytest

from dreamav import magicdot
from dreamav.guard import token_guard


# ---------------------------------------------------------------------------
# MagicDot path alias detection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", [
    r"C:\Users\x\yawataa_magicdot.txt.",
    r"C:\Users\x\exp_dot.\mimikatz.exe",
    r"C:\Windows.\System32\svchost.exe",
    r"C:\Users\x\hidden \loader.exe",
    r"\??\C:\Windows.\System32\cmd.exe",
    r"\\?\C:\Users\x\dir .\tool.exe",
    r"relative_dir.\payload.exe",
])
def test_magicdot_detects_trailing_dot_or_space_components(path: str) -> None:
    assert magicdot.is_magicdot_path(path) is True
    assert magicdot.find_magicdot_components(path)


@pytest.mark.parametrize("path", [
    r"C:\Windows\System32\svchost.exe",
    r"C:\Program Files\DreamAV\DreamAV.exe",
    r"\\?\C:\Windows\System32\cmd.exe",
    r"C:\Users\x\Documents\report.final.pdf",
    r"C:\Users\x\.hidden\file.txt",
    "C:\\Windows\\",
    "",
])
def test_magicdot_does_not_flag_normal_paths(path: str) -> None:
    assert magicdot.is_magicdot_path(path) is False


def test_magicdot_canonical_alias_and_nt_prefix() -> None:
    alias = magicdot.canonical_alias(r"C:\Windows.\System32\svchost.exe")
    assert alias == r"c:\windows\system32\svchost.exe"
    assert magicdot.canonical_alias(r"C:\Users\x\name. ") == r"c:\users\x\name"
    assert magicdot.has_nt_device_prefix(r"\??\C:\Windows\System32\cmd.exe")
    assert not magicdot.has_nt_device_prefix(r"\\?\C:\Windows\System32\cmd.exe")


def test_magicdot_commandline_paths_only_flag_path_like_tokens() -> None:
    hits = magicdot.commandline_findings(
        r'cmd /c "C:\Users\x\exp_dot.\loader.exe" -run')
    assert hits and hits[0]["rule"] == "magicdot.commandline"
    assert hits[0]["components"][0]["component"] == "exp_dot."
    assert hits[0]["components"][0]["kind"] == "dot"
    assert not magicdot.commandline_findings(r"powershell -c Write-Output wait...")
    assert not magicdot.commandline_findings(r"app.exe --profile=C:\Data\profile.json")


def test_magicdot_process_findings_masquerade_and_nt_prefix() -> None:
    normal = magicdot.process_findings({
        "pid": 100, "name": "svchost.exe",
        "exe": r"C:\Windows\System32\svchost.exe", "cmdline": "svchost.exe -k netsvcs",
    })
    assert normal == []

    hidden = magicdot.process_findings({
        "pid": 101, "name": "svchost.exe",
        "exe": r"C:\Windows.\System32\svchost.exe",
        "cmdline": r"C:\Windows.\System32\svchost.exe -k netsvcs",
    })
    rules = {row["rule"] for row in hidden}
    assert "magicdot.image_path" in rules
    assert "magicdot.commandline" in rules
    assert all(row["pid"] == 101 for row in hidden)

    nt_image = magicdot.process_findings({
        "pid": 102, "name": "cmd.exe",
        "exe": r"\??\C:\Windows\System32\cmd.exe", "cmdline": "",
    })
    assert nt_image and nt_image[0]["severity"] == "critical"
    assert nt_image[0]["rule"] == "magicdot.nt_device_image"

    masquerade = magicdot.process_findings({
        "pid": 103, "name": "lsass.exe",
        "exe": r"C:\Users\Public\lsass.exe", "cmdline": "lsass.exe",
    })
    assert any(row["rule"] == "magicdot.system_process_masquerade" for row in masquerade)


def test_magicdot_collect_process_findings_with_injected_rows() -> None:
    rows = [
        {"pid": 4, "name": "System", "exe": "", "cmdline": ""},
        {"pid": 200, "name": "app.exe", "exe": r"C:\Program Files\App\app.exe", "cmdline": ""},
        {"pid": 201, "name": "loader.exe", "exe": r"C:\Temp\hidden.\loader.exe", "cmdline": ""},
    ]
    result = magicdot.collect_process_findings(rows)
    assert result["checked"] == 2
    assert result["errors"] == 0
    assert [row["pid"] for row in result["findings"]] == [201]


# ---------------------------------------------------------------------------
# Ring3 token blinding baseline guard
# ---------------------------------------------------------------------------


def _snap(integrity: int, enabled: list[str], privileges: list[str] | None = None,
          elevated: bool = True, pid: int = 123) -> dict:
    privs = privileges if privileges is not None else list(enabled)
    names = {0x0: "Untrusted", 0x1000: "Low", 0x2000: "Medium", 0x3000: "High",
             0x4000: "System"}
    return {
        "ok": True, "pid": pid, "integrity_rid": integrity,
        "integrity": names.get(integrity, hex(integrity)), "elevated": elevated,
        "privileges": sorted(privs), "enabled": sorted(enabled),
        "privilege_count": len(privs), "enabled_count": len(enabled), "error": "",
    }


def test_token_compare_detects_integrity_downgrade() -> None:
    before = _snap(0x3000, ["sedebugprivilege", "sebackupprivilege"])
    after = _snap(0x1000, ["sedebugprivilege", "sebackupprivilege"])
    finding = token_guard.compare_token_snapshots(before, after)
    assert finding is not None
    assert finding["type"] == "token_tamper"
    assert finding["severity"] == "critical"
    assert "完整性级别" in finding["reason"]


def test_token_compare_detects_disable_all_privileges() -> None:
    before = _snap(0x3000, ["sedebugprivilege", "sebackupprivilege", "seloaddriverprivilege"])
    after = _snap(0x3000, [])
    finding = token_guard.compare_token_snapshots(before, after)
    assert finding is not None
    assert "清空" in finding["reason"]
    assert finding["before"]["enabled_count"] == 3
    assert finding["after"]["enabled_count"] == 0


def test_token_compare_detects_critical_privilege_removed() -> None:
    before = _snap(0x3000, ["sedebugprivilege", "sebackupprivilege", "sechangenotifyprivilege"])
    after = _snap(0x3000, ["sechangenotifyprivilege"], privileges=["sechangenotifyprivilege"])
    finding = token_guard.compare_token_snapshots(before, after)
    assert finding is not None
    assert "关键特权" in finding["reason"]


def test_token_compare_ignores_stable_or_benign_low_integrity_snapshot() -> None:
    snap = _snap(0x1000, ["sechangenotifyprivilege"], elevated=False)
    assert token_guard.compare_token_snapshots(snap, snap) is None
    disabled_not_critical = _snap(0x3000, ["sechangenotifyprivilege"])
    after = _snap(0x3000, [])
    # Only one non-critical enabled privilege disabled: not "disable all" mass drop.
    assert token_guard.compare_token_snapshots(disabled_not_critical, after) is None


def test_token_snapshot_live_windows() -> None:
    if os.name != "nt":
        pytest.skip("Windows-only token snapshot test")
    snap = token_guard.read_token_snapshot()
    assert snap["ok"] is True, snap
    assert snap["integrity_rid"] >= 0
    assert snap["integrity"]
    assert isinstance(snap["privileges"], list)
    assert isinstance(snap["enabled"], list)
    # A second read of the same unchanged process must not look like tampering.
    assert token_guard.compare_token_snapshots(snap, token_guard.read_token_snapshot()) is None


def test_token_baseline_guard_detects_stripping_and_recovers_errors() -> None:
    baseline = _snap(0x3000, ["sedebugprivilege", "sebackupprivilege"])
    tampered = _snap(0x1000, [])
    reads = [baseline, tampered]
    guard = token_guard.TokenBaselineGuard(
        pids=[4242], include_self=False, discover_names=False,
        reader=lambda _pid: reads.pop(0) if reads else tampered,
    )
    assert guard.capture_baseline() == 1
    findings = guard.check_once()
    assert len(findings) == 1
    assert findings[0]["type"] == "token_tamper"
    assert findings[0]["pid"] == 4242
    status = guard.status()
    assert status["checks"] == 1
    assert status["findings"] == 1
    assert status["tracked"] == 1


def test_token_baseline_guard_skips_unreadable_token() -> None:
    guard = token_guard.TokenBaselineGuard(
        pids=[999], include_self=False, discover_names=False,
        reader=lambda pid: {"ok": False, "pid": pid, "error": "access denied"},
    )
    assert guard.capture_baseline() == 0
    assert guard.check_once() == []
    assert guard.status()["errors"] >= 1

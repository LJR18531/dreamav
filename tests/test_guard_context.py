"""规则可靠性/准确性：上下文、语义加固、allow 优先、规则测试与直接处置。"""
from __future__ import annotations

import hashlib
import os
import sys
import time
from pathlib import Path

import pytest

from dreamav.guard import Guard
from dreamav.guard.context import assess, is_user_writable, motw_zone
from dreamav.guard.expectations import assess_registry_change
from dreamav.guard.rules import RuleSet
from dreamav.scan.verdict import ScanResult, Verdict


class FakeEngine:
    def __init__(self, verdict=Verdict.CLEAN):
        self.verdict = verdict
        self.scanned: list[str] = []

    def scan_file(self, path):
        return self.scan_bytes(Path(path).read_bytes(), label=str(path), detached=False)

    def scan_bytes(self, data, *, label, detached):
        self.scanned.append(label)
        return ScanResult(label, hashlib.sha256(data).hexdigest(), len(data), self.verdict, 0.1,
                          reasons=["fake"])


def wait(pred, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        value = pred()
        if value:
            return value
        time.sleep(0.08)
    return None


def test_context_system_vs_user_path(tmp_path: Path) -> None:
    system = Path(os.environ.get("SystemRoot") or r"C:\Windows") / "System32" / "notepad.exe"
    if system.exists():
        info = assess(str(system))
        assert info.signed in ("system", "trusted")
        assert info.severity in ("low", "medium", "info")
        assert info.system_path
    temp = tmp_path / "unsigned.exe"
    temp.write_bytes(b"MZ" + b"\x00" * 128)
    info = assess(str(temp))
    assert info.signed in ("unsigned", "invalid")
    assert info.user_writable
    assert info.severity in ("medium", "high", "critical")


def test_context_script_and_motw(tmp_path: Path) -> None:
    script = tmp_path / "run.ps1"
    script.write_text("Write-Host hi\n", encoding="utf-8")
    info = assess(str(script))
    assert info.script
    assert info.risk >= 2
    try:
        with open(f"{script}:Zone.Identifier", "w", encoding="utf-8") as fh:
            fh.write("[ZoneTransfer]\r\nZoneId=3\r\n")
        assert motw_zone(str(script)) == 3
        assert assess(str(script)).motw_zone == 3
    except OSError:
        pytest.skip("当前文件系统不支持 ADS")


def _change(kind: str, name: str, new, old=None) -> dict:
    item = {"change": kind, "name": name}
    if new is not None:
        item["new"] = (1, new)
    if old is not None:
        item["old"] = (1, old)
    return item


def test_registry_expectations() -> None:
    safe = assess_registry_change("winlogon", _change("value_modified", "Shell", "explorer.exe"))
    assert safe.benign and safe.severity == "info"
    bad = assess_registry_change("winlogon", _change("value_modified", "Shell", r"C:\Temp\evil.exe"))
    assert not bad.benign and bad.severity == "critical"
    fake = assess_registry_change("winlogon", _change("value_modified", "Shell", r"C:\Temp\explorer.exe"))
    assert not fake.benign and fake.severity == "critical"
    fake_user = assess_registry_change("winlogon", _change("value_modified", "Userinit", r"C:\Temp\userinit.exe"))
    assert not fake_user.benign and fake_user.severity == "critical"
    assert assess_registry_change("appinit", _change("value_modified", "AppInit_DLLs", "" )).benign
    assert assess_registry_change("appinit", _change("value_modified", "AppInit_DLLs", r"C:\a.dll")).severity == "critical"
    assert assess_registry_change("defender_policy", _change("value_added", "DisableAntiSpyware", 0)).benign
    assert assess_registry_change("defender_policy", _change("value_added", "DisableAntiSpyware", 1)).severity == "critical"
    assert assess_registry_change("firewall", _change("value_modified", "EnableFirewall", 1)).benign
    assert assess_registry_change("firewall", _change("value_modified", "EnableFirewall", 0)).severity == "critical"
    assert assess_registry_change("internet_settings", _change("value_modified", "ProxyServer", "127.0.0.1:8080")).severity == "low"
    assert assess_registry_change("internet_settings", _change("value_modified", "ProxyServer", "1.2.3.4:8080")).severity == "high"


def test_allow_priority_and_rule_test(tmp_path: Path) -> None:
    rules = RuleSet(tmp_path / "rules.json", tmp_path, tmp_path / "data")
    allow, error = rules.add_rule("信任临时目录", "file", str(tmp_path / "temp" / "*"), "allow")
    assert allow is not None, error
    alert, error = rules.add_rule("关注临时目录", "file", str(tmp_path / "temp" / "*"), "alert")
    assert alert is not None, error
    assert rules.match_file_rule(tmp_path / "temp" / "x.exe").action == "allow"
    result = rules.test_rule("file", str(tmp_path / "temp" / "x.exe"))
    assert len(result["matches"]) == 2
    duplicate, error = rules.add_rule("重复", "file", str(tmp_path / "temp" / "*"), "allow")
    assert duplicate is None and "已存在" in error


def test_file_allow_rule_skips_engine(tmp_path: Path) -> None:
    drop = tmp_path / "drop"
    drop.mkdir()
    engine = FakeEngine(Verdict.MALICIOUS)
    guard = Guard({
        "file": True, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False, "hardening": "off",
        "self_protection": False, "dirs": [str(drop)], "mode": "protect",
        "baseline_scan": False,
    }, engine_factory=lambda: engine, data_dir=tmp_path / "data")
    allowed = guard.add_rule("信任", "file", str(drop / "*"), "allow")
    assert allowed["ok"], allowed
    assert guard.start()["ok"]
    try:
        sample = drop / "known-good.exe"
        sample.write_bytes(b"MZ" + b"\x00" * 64)
        event = wait(lambda: next((e for e in guard.events(80)
                                   if e.get("action") == "allowed"
                                   and "known-good.exe" in e.get("path", "")), None))
        assert event is not None, guard.events(80)
        assert sample.exists()
        assert engine.scanned == []
    finally:
        guard.stop()


def test_file_quarantine_rule_without_engine(tmp_path: Path) -> None:
    drop = tmp_path / "drop"
    drop.mkdir()
    engine = FakeEngine(Verdict.CLEAN)
    guard = Guard({
        "file": True, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False, "hardening": "off",
        "self_protection": False, "dirs": [str(drop)], "mode": "protect",
        "baseline_scan": False,
    }, engine_factory=lambda: engine, data_dir=tmp_path / "data")
    added = guard.add_rule("禁止投放", "file", str(drop / "*.exe"), "quarantine")
    assert added["ok"], added
    assert guard.start()["ok"]
    try:
        sample = drop / "blocked.exe"
        sample.write_bytes(b"MZ" + b"\x00" * 64)
        assert wait(lambda: not sample.exists(), timeout=6)
        assert engine.scanned == []
        assert any(e.get("action") == "quarantined" for e in guard.events(80))
    finally:
        guard.stop()


def test_autostart_context_severity(tmp_path: Path) -> None:
    guard = Guard({
        "file": False, "autostart": True, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }, engine_factory=lambda: FakeEngine(), data_dir=tmp_path / "data")
    spec = type("Spec", (), {
        "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        "rule_id": "reg.run.hkcu", "kind": "autostart", "id": "run.hkcu",
    })()
    temp = tmp_path / "unsigned.exe"
    temp.write_bytes(b"MZ" + b"\x00" * 64)
    guard._handle_autostart_value(spec, _change("value_added", "Bad", str(temp)))
    events = [e for e in guard.events(20) if e.get("kind") == "autostart"]
    assert events and events[-1].get("severity") in ("high", "critical")
    assert "unsigned" in str(events[-1].get("entry", {}).get("risk", {}).get("signed"))


def test_service_context_and_benign_registry(tmp_path: Path) -> None:
    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "restore", "self_protection": False, "mode": "protect",
        "baseline_scan": False,
    }, engine_factory=lambda: FakeEngine(), data_dir=tmp_path / "data")
    image = tmp_path / "unsigned.exe"
    image.write_bytes(b"MZ" + b"\x00" * 64)
    spec = type("Spec", (), {
        "key": r"HKLM\SYSTEM\CurrentControlSet\Services",
        "rule_id": "reg.services", "kind": "service", "id": "services",
    })()
    change = {"change": "subkey_added", "name": "TestSvc", "new": {
        "ImagePath": (1, f'"{image}"'), "Type": (4, 16), "Start": (4, 3),
    }}
    guard._handle_service_change(spec, change)
    events = [e for e in guard.events(20) if e.get("kind") == "service"]
    assert events and events[-1].get("severity") in ("high", "critical", "medium")
    assert "unsigned" in str(events[-1].get("risk", {}).get("signed"))

    winlogon_spec = type("Spec", (), {
        "key": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "rule_id": "reg.winlogon", "kind": "hardening", "id": "winlogon",
        "label": "Winlogon",
    })()
    target = type("Target", (), {"id": "winlogon", "severity": "critical"})()
    before = len(guard.events(100))
    guard._apply_registry_guard(
        winlogon_spec, target,
        {"change": "value_modified", "name": "Shell", "new": (1, "explorer.exe")},
        {}, {})
    new_events = guard.events(100)[before:]
    assert new_events
    assert not any(e.get("action") == "restored" for e in new_events)
    assert new_events[-1].get("severity") == "info"


def test_registry_allow_suppresses_restore(tmp_path: Path) -> None:
    import winreg
    import uuid

    key_name = f"Software\\DreamAVGuardAllow_{uuid.uuid4().hex[:8]}"
    full = "HKCU\\" + key_name
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_name) as handle:
        winreg.SetValueEx(handle, "Value", 0, winreg.REG_SZ, "good")
    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": True,
        "services": False, "tasks": False, "browser": False, "hardening": "off",
        "hardening_enabled": False, "self_protection": False, "mode": "protect",
        "baseline_scan": False,
    }, engine_factory=lambda: FakeEngine(), data_dir=tmp_path / "data")
    try:
        assert guard.add_rule("保护", "registry", full + r"\*", "restore")["ok"]
        assert guard.add_rule("信任", "registry", full + r"\*", "allow")["ok"]
        assert guard.start()["ok"]
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_name, 0, winreg.KEY_SET_VALUE) as handle:
            winreg.SetValueEx(handle, "Value", 0, winreg.REG_SZ, "bad")
        event = wait(lambda: next((e for e in guard.events(80)
                                   if e.get("action") == "allowed"
                                   and "DreamAVGuardAllow" in str(e.get("path"))), None))
        assert event is not None, guard.events(80)
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_name) as handle:
            assert winreg.QueryValueEx(handle, "Value")[0] == "bad"
    finally:
        guard.stop()
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_name)
        except OSError:
            pass

"""0.73.0 新防护项目：LSA/凭据提供程序/打印驱动持久化巡检；系统安全基线巡检与加固建议。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from dreamav.scan import baseline_guard, persistence_guard


def _system_path(*parts: str) -> str:
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(root, *parts)


def _uw_path(name: str = "evil.dll") -> str:
    base = os.environ.get("LOCALAPPDATA") or r"C:\Users\Public"
    return os.path.join(base, "DreamAVTestVendor", name)


def test_persistence_lsa_packages_allow_known_and_flag_custom() -> None:
    known = persistence_guard.analyze_lsa_package({
        "kind": "lsa_package", "category": "Authentication Packages", "package": "SshdPinAuthLsa"})
    assert known["severity"] == "none" and known["risky"] is False
    assert persistence_guard.analyze_lsa_package({
        "kind": "lsa_package", "category": "Notification Packages", "package": "scecli"})["severity"] == "none"

    empty = persistence_guard.analyze_lsa_package({
        "kind": "lsa_package", "category": "Security Packages", "package": '""'})
    assert empty["severity"] == "invalid" and empty["invalid"] is True

    custom_filter = persistence_guard.analyze_lsa_package({
        "kind": "lsa_package", "category": "Notification Packages", "package": "EvilPwdFilter"})
    assert custom_filter["severity"] == "high"
    assert "custom_notification_package" in custom_filter["issues"]

    unknown_auth = persistence_guard.analyze_lsa_package({
        "kind": "lsa_package", "category": "Security Packages", "package": "VendorSsp"})
    assert unknown_auth["severity"] == "medium" and "unknown_lsa_package" in unknown_auth["issues"]

    writable = persistence_guard.analyze_lsa_package({
        "kind": "lsa_package", "category": "Authentication Packages",
        "package": _uw_path("evil.dll"), "exists": True})
    assert writable["severity"] == "critical" and "user_writable_lsa_package" in writable["issues"]

    remote = persistence_guard.analyze_lsa_package({
        "kind": "lsa_package", "category": "Security Packages", "package": r"\\server\share\evil.dll"})
    assert remote["severity"] == "high" and "remote_lsa_package" in remote["issues"]

    non_system = persistence_guard.analyze_lsa_package({
        "kind": "lsa_package", "category": "Security Packages",
        "package": r"C:\Program Files\Vendor\vendor-ssp.dll", "exists": True})
    assert non_system["severity"] == "high" and "non_system_lsa_package" in non_system["issues"]

    missing = persistence_guard.analyze_lsa_package({
        "kind": "lsa_package", "category": "Security Packages",
        "package": _system_path("System32", "missing-lsa.dll"), "exists": False})
    assert missing["severity"] == "low" and missing["risky"] is False


def test_persistence_credential_provider_and_print_driver() -> None:
    ok_cred = persistence_guard.analyze_credential_provider({
        "kind": "credential_provider", "clsid": "{11111111-1111-1111-1111-111111111111}",
        "dll": _system_path("System32", "credprovs.dll"), "exists": True})
    assert ok_cred["severity"] == "none" and ok_cred["system_dll"] is True

    bad_cred = persistence_guard.analyze_credential_provider({
        "kind": "credential_provider", "clsid": "{22222222-2222-2222-2222-222222222222}",
        "dll": _uw_path("credprov.dll"), "exists": True})
    assert bad_cred["severity"] == "critical" and "user_writable_credential_provider" in bad_cred["issues"]

    remote_cred = persistence_guard.analyze_credential_provider({
        "kind": "credential_provider", "clsid": "{33333333-3333-3333-3333-333333333333}",
        "dll": r"\\server\share\credprov.dll"})
    assert remote_cred["severity"] == "high" and "remote_credential_provider" in remote_cred["issues"]

    script_cred = persistence_guard.analyze_credential_provider({
        "kind": "credential_provider", "clsid": "{44444444-4444-4444-4444-444444444444}",
        "dll": 'powershell.exe -Enc AAAA'})
    assert script_cred["severity"] == "high" and "suspicious_credential_provider" in script_cred["issues"]

    third_cred = persistence_guard.analyze_credential_provider({
        "kind": "credential_provider", "clsid": "{55555555-5555-5555-5555-555555555555}",
        "dll": r"C:\Program Files\Vendor\fingerprint.dll", "exists": True})
    assert third_cred["severity"] == "medium" and "non_system_credential_provider" in third_cred["issues"]

    missing_cred = persistence_guard.analyze_credential_provider({
        "kind": "credential_provider", "clsid": "{66666666-6666-6666-6666-666666666666}",
        "dll": _system_path("System32", "missing-credprov.dll"), "exists": False})
    assert missing_cred["severity"] == "low" and "credential_provider_dll_missing" in missing_cred["issues"]
    assert persistence_guard.analyze_credential_provider({"clsid": "{x}", "dll": ""})["severity"] == "invalid"

    monitor_ok = persistence_guard.analyze_print_driver({
        "kind": "print_monitor", "name": "Local Port",
        "driver": _system_path("System32", "localspl.dll"), "exists": True})
    assert monitor_ok["severity"] == "none"
    monitor_bad = persistence_guard.analyze_print_driver({
        "kind": "print_monitor", "name": "EvilMon", "driver": _uw_path("evilmon.dll"), "exists": True})
    assert monitor_bad["severity"] == "critical" and "user_writable_print_driver" in monitor_bad["issues"]
    processor = persistence_guard.analyze_print_driver({
        "kind": "print_processor", "name": "winprint", "environment": "Windows x64",
        "driver": "winprint.dll"})
    assert processor["target"].lower().endswith(os.path.join("System32", "spool", "prtprocs", "x64", "winprint.dll").lower())
    assert processor["severity"] in ("none", "low")
    processor_bad = persistence_guard.analyze_print_driver({
        "kind": "print_processor", "name": "EvilProc", "driver": r"\\server\share\evil.dll"})
    assert processor_bad["severity"] == "high" and "remote_print_driver" in processor_bad["issues"]
    assert persistence_guard.analyze_print_driver({"kind": "print_monitor", "name": "", "driver": ""})["severity"] == "invalid"
    assert persistence_guard.analyze_persistence_record({"kind": "other"})["severity"] == "invalid"


def test_persistence_audit_summary_and_real_enumeration() -> None:
    records = [
        {"kind": "lsa_package", "category": "Authentication Packages", "package": "msv1_0"},
        {"kind": "lsa_package", "category": "Notification Packages", "package": "EvilPwdFilter"},
        {"kind": "credential_provider", "clsid": "{1}", "dll": _uw_path("cp.dll"), "exists": True},
        {"kind": "print_monitor", "name": "M", "driver": ""},
    ]
    result = persistence_guard.audit_persistence(records, limit=10)
    assert result["ok"] is True and result["total"] == 4
    assert result["risky_count"] == 2 and result["invalid_count"] == 1 and result["clean_count"] == 1
    assert result["items"][0]["severity"] == "critical"
    with_clean = persistence_guard.audit_persistence(records, limit=10, include_clean=True)
    assert len(with_clean["items"]) == 4
    limited = persistence_guard.audit_persistence(records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    if os.name == "nt":
        enumerated = persistence_guard.enumerate_persistence()
        assert isinstance(enumerated, list) and enumerated
        assert any(row["kind"] == "lsa_package" for row in enumerated)
        assert any(row["kind"] == "credential_provider" for row in enumerated)


def test_baseline_uac_defender_smartscreen_firewall() -> None:
    def rec(kind: str, name: str, value: object, **extra: object) -> dict:
        row = {"kind": kind, "name": name, "value": value}
        row.update(extra)
        return row

    for row in (
        rec("uac", "EnableLUA", 0),
        rec("uac", "ConsentPromptBehaviorAdmin", 0),
        rec("uac", "LocalAccountTokenFilterPolicy", 1),
    ):
        out = baseline_guard.analyze_baseline_record(row)
        assert out["severity"] == "high" and out["risky"] is True and out["advice"], row
    assert baseline_guard.analyze_baseline_record(rec("uac", "PromptOnSecureDesktop", 0))["severity"] == "medium"
    assert baseline_guard.analyze_baseline_record(rec("uac", "ConsentPromptBehaviorAdmin", 4))["severity"] == "medium"
    assert baseline_guard.analyze_baseline_record(rec("uac", "EnableLUA", 1))["severity"] == "none"
    assert baseline_guard.analyze_baseline_record(rec("uac", "ConsentPromptBehaviorAdmin", 2))["severity"] == "none"
    assert baseline_guard.analyze_baseline_record(rec("uac", "UnknownValue", 1))["severity"] == "invalid"

    assert baseline_guard.analyze_baseline_record(rec("defender", "DisableAntiSpyware", 1))["severity"] == "high"
    assert baseline_guard.analyze_baseline_record(rec("defender", "DisableRealtimeMonitoring", 1))["severity"] == "high"
    assert baseline_guard.analyze_baseline_record(rec("defender", "DisableBehaviorMonitoring", 1))["severity"] == "medium"
    assert baseline_guard.analyze_baseline_record(rec("defender", "DisableArchiveScanning", 1))["severity"] == "low"
    assert baseline_guard.analyze_baseline_record(rec("defender", "DisableAntiSpyware", 0))["severity"] == "none"
    assert baseline_guard.analyze_baseline_record(rec("defender", "Whatever", 1))["severity"] == "invalid"

    assert baseline_guard.analyze_baseline_record(rec("smartscreen", "SmartScreenEnabled", "Off"))["severity"] == "high"
    assert baseline_guard.analyze_baseline_record(rec("smartscreen", "EnableSmartScreen", 0))["severity"] == "high"
    assert baseline_guard.analyze_baseline_record(rec("smartscreen", "SmartScreenEnabled", "Warn"))["severity"] == "none"

    public = baseline_guard.analyze_baseline_record(rec("firewall", "EnableFirewall", 0, profile="public"))
    standard = baseline_guard.analyze_baseline_record(rec("firewall", "EnableFirewall", 0, profile="standard"))
    domain = baseline_guard.analyze_baseline_record(rec("firewall", "EnableFirewall", 0, profile="domain"))
    assert public["severity"] == "high" and public["issues"] == ["firewall_public_disabled"]
    assert standard["severity"] == "high" and standard["issues"] == ["firewall_private_disabled"]
    assert domain["severity"] == "medium" and domain["issues"] == ["firewall_domain_disabled"]
    assert baseline_guard.analyze_baseline_record(rec("firewall", "EnableFirewall", 1, profile="public"))["severity"] == "none"
    assert baseline_guard.analyze_baseline_record(
        rec("firewall", "DefaultInboundAction", 0, profile="public"))["severity"] == "high"


def test_baseline_smb_rdp_powershell_lsa_and_summary() -> None:
    def rec(kind: str, name: str, value: object, **extra: object) -> dict:
        row = {"kind": kind, "name": name, "value": value}
        row.update(extra)
        return row

    assert baseline_guard.analyze_baseline_record(rec("smb1", "SMB1", 1))["severity"] == "high"
    assert baseline_guard.analyze_baseline_record(rec("smb1", "SMB1", 0))["severity"] == "none"
    assert baseline_guard.analyze_baseline_record(rec("smb1", "SMB1", "bad"))["severity"] == "invalid"

    rdp_no_nla = baseline_guard.analyze_baseline_record(rec("rdp", "fDenyTSConnections", 0, nla=0))
    assert rdp_no_nla["severity"] == "high" and "rdp_enabled_without_nla" in rdp_no_nla["issues"]
    rdp_nla = baseline_guard.analyze_baseline_record(rec("rdp", "fDenyTSConnections", 0, nla=1))
    assert rdp_nla["severity"] == "medium" and "rdp_enabled" in rdp_nla["issues"]
    assert baseline_guard.analyze_baseline_record(rec("rdp", "fDenyTSConnections", 1, nla=1))["severity"] == "none"
    assert baseline_guard.analyze_baseline_record(rec("rdp", "fDenyTSConnections", "x"))["severity"] == "invalid"

    bypass = baseline_guard.analyze_baseline_record(rec("powershell", "ExecutionPolicy", "Bypass"))
    assert bypass["severity"] == "medium" and "powershell_execution_policy_weak" in bypass["issues"]
    assert baseline_guard.analyze_baseline_record(rec("powershell", "ExecutionPolicy", "RemoteSigned"))["severity"] == "none"
    lsa_off = baseline_guard.analyze_baseline_record(rec("lsa_protection", "RunAsPPL", 0))
    assert lsa_off["severity"] == "low" and lsa_off["risky"] is False
    assert baseline_guard.analyze_baseline_record(rec("lsa_protection", "RunAsPPL", 1))["severity"] == "none"
    assert baseline_guard.analyze_baseline_record({"kind": "unknown"})["severity"] == "invalid"

    records = [
        rec("uac", "EnableLUA", 1),
        rec("uac", "ConsentPromptBehaviorAdmin", 0),
        rec("firewall", "EnableFirewall", 0, profile="public"),
        rec("rdp", "fDenyTSConnections", 0, nla=1),
        rec("lsa_protection", "RunAsPPL", 0),
        rec("uac", "UnknownValue", 1),
    ]
    result = baseline_guard.audit_baseline(records, limit=10)
    assert result["ok"] is True and result["total"] == 6
    assert result["risky_count"] == 3 and result["invalid_count"] == 1 and result["clean_count"] == 1
    assert result["items"][0]["severity"] == "high"
    assert len(baseline_guard.audit_baseline(records, limit=10, include_clean=True)["items"]) == 6
    limited = baseline_guard.audit_baseline(records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    if os.name == "nt":
        enumerated = baseline_guard.enumerate_baseline()
        assert isinstance(enumerated, list) and enumerated
        assert any(row["kind"] == "uac" for row in enumerated)


def test_persistence_baseline_api_cli_whitelist_and_ui(monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    from dreamav.cli import __main__ as cli
    from dreamav.gui_web import server
    from dreamav.gui_web.api import WebApi

    persist_records = [
        {"kind": "lsa_package", "category": "Notification Packages", "package": "EvilPwdFilter"},
        {"kind": "lsa_package", "category": "Authentication Packages", "package": "msv1_0"},
    ]
    baseline_records = [
        {"kind": "uac", "name": "EnableLUA", "value": 0},
        {"kind": "uac", "name": "EnableLUA", "value": 1},
    ]
    monkeypatch.setattr(persistence_guard, "enumerate_persistence", lambda: persist_records)
    monkeypatch.setattr(baseline_guard, "enumerate_baseline", lambda: baseline_records)
    assert "persistence_audit" in server._ALLOWED and "baseline_audit" in server._ALLOWED

    api = WebApi()
    persist = api.persistence_audit(limit=10)
    assert persist["ok"] is True and persist["risky_count"] == 1 and persist["items"][0]["severity"] == "high"
    baseline = api.baseline_audit(limit=10)
    assert baseline["ok"] is True and baseline["risky_count"] == 1 and baseline["items"][0]["kind"] == "uac"

    assert cli.cmd_persistence_audit(SimpleNamespace(limit=10, all=True, json=True)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["risky_count"] == 1 and payload["items"][0]["package"] == "EvilPwdFilter"
    assert cli.cmd_baseline_audit(SimpleNamespace(limit=10, all=True, json=True)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["risky_count"] == 1 and payload["items"][0]["advice"]

    parser = cli.build_parser()
    args = parser.parse_args(["persistence-audit", "--all", "--json", "--limit", "6"])
    assert args.func is cli.cmd_persistence_audit and args.limit == 6 and args.all
    args = parser.parse_args(["baseline-audit", "--all", "--json", "--limit", "8"])
    assert args.func is cli.cmd_baseline_audit and args.limit == 8 and args.all

    root = Path(__file__).resolve().parents[1] / "dreamav" / "gui_web" / "webui"
    html = (root / "index.html").read_text(encoding="utf-8")
    app = (root / "app.js").read_text(encoding="utf-8")
    for token in ('id="persist-audit-refresh"', 'id="persist-audit-list"',
                  'id="baseline-audit-refresh"', 'id="baseline-audit-list"'):
        assert token in html
    for token in ("callApi('persistence_audit'", "callApi('baseline_audit'",
                  "function loadPersistenceAudit", "function loadBaselineAudit",
                  "persist-audit-refresh", "baseline-audit-refresh", "item.advice"):
        assert token in app

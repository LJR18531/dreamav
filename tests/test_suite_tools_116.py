"""Rust 化回归：1.16 批次（Netlogon/LDAP 加固 + PowerShell 日志/执行策略体检）。"""
from __future__ import annotations

import sys
from pathlib import Path

from dreamav import rust_core
from dreamav.scan import netlogon_ldap_audit, powershell_policy_audit

_NEW_TOOLS = {"netlogon_ldap_audit", "powershell_policy_audit"}


def _netlogon_snapshot(**overrides):
    snapshot = {
        "ok": True,
        "netlogon_present": True,
        "netlogon": {
            "RequireSignOrSeal": 1, "SignSecureChannel": 1, "SealSecureChannel": 1,
            "RequireStrongKey": 1, "DisablePasswordChange": 0, "MaximumPasswordAge": 30,
        },
        "ntds_present": False,
        "ntds": {},
        "warnings": [],
        "generated_at": 1700000000.0,
    }
    snapshot.update(overrides)
    return snapshot


def _ps_product(sb=None, ml=None, tr=None, pe=None, **present_flags):
    out = {}
    for field, value in (("script_block_logging", sb), ("module_logging", ml),
                         ("transcription", tr), ("protected_event_logging", pe)):
        present = True if value is not None else bool(present_flags.get(field))
        out[field] = {"present": present, "value": value, "scope": "HKLM" if value is not None else ""}
    return out


def _ps_snapshot(win=None, core=None, execution_policy=None, **overrides):
    snapshot = {
        "ok": True,
        "products": {
            "WindowsPowerShell": win if win is not None else _ps_product(),
            "PowerShellCore": core if core is not None else _ps_product(),
        },
        "execution_policy": execution_policy if execution_policy is not None else {},
        "warnings": [],
        "generated_at": 1700000000.0,
    }
    snapshot.update(overrides)
    return snapshot


def _rust_and_python(snapshot, module, analyzer_name):
    live = getattr(module, analyzer_name)(snapshot)
    original = rust_core.tool_analyze
    rust_core.tool_analyze = lambda *a, **k: None
    try:
        py = getattr(module, analyzer_name)(snapshot)
    finally:
        rust_core.tool_analyze = original
    return live, py


def test_batch_116_tools_registered_and_delegate(monkeypatch):
    info = rust_core.tools_info(refresh=True)
    assert info["tool_count"] == 39
    assert _NEW_TOOLS <= set(info["tools"])
    calls = []

    def fake(tool, snapshot):
        calls.append((tool, isinstance(snapshot, dict)))
        return {"ok": True, "__rust_sentinel__": tool}

    monkeypatch.setattr(rust_core, "tool_analyze", fake)
    r1 = netlogon_ldap_audit.analyze_netlogon_ldap(_netlogon_snapshot())
    r2 = powershell_policy_audit.analyze_powershell_policy(_ps_snapshot())
    assert r1["__rust_sentinel__"] == "netlogon_ldap_audit"
    assert r2["__rust_sentinel__"] == "powershell_policy_audit"
    assert [c[0] for c in calls] == ["netlogon_ldap_audit", "powershell_policy_audit"]
    assert all(c[1] for c in calls)


def test_netlogon_ldap_rules_and_parity():
    clean = _netlogon_snapshot()
    live, py = _rust_and_python(clean, netlogon_ldap_audit, "analyze_netlogon_ldap")
    assert live == py and live["ok"] is True and live["status"] == "ok" and live["findings"] == []

    risk = _netlogon_snapshot(
        netlogon={"RequireSignOrSeal": 0, "SignSecureChannel": 0, "SealSecureChannel": 0,
                  "RequireStrongKey": 0, "DisablePasswordChange": 1, "MaximumPasswordAge": 90},
        ntds_present=True, ntds={}, warnings=["ctx warning"],
    )
    live, py = _rust_and_python(risk, netlogon_ldap_audit, "analyze_netlogon_ldap")
    assert live == py
    assert live["status"] == "warn" and live["high_count"] == 5 and live["medium_count"] == 3
    assert [f["code"] for f in live["findings"]] == [
        "ldap_signing_not_configured",
        "netlogon_password_change_disabled",
        "netlogon_require_sign_or_seal_disabled",
        "netlogon_sealing_disabled",
        "netlogon_signing_disabled",
        "ldap_channel_binding_not_configured",
        "netlogon_password_age_excessive",
        "netlogon_strong_key_not_required",
    ]

    explicit = _netlogon_snapshot(
        netlogon={"RequireSignOrSeal": "1", "SignSecureChannel": True, "SealSecureChannel": "0",
                  "RequireStrongKey": 2, "DisablePasswordChange": "false", "MaximumPasswordAge": "31"},
        ntds_present=True,
        ntds={"LDAPServerIntegrity": 1, "LdapEnforceChannelBinding": 0},
    )
    live, py = _rust_and_python(explicit, netlogon_ldap_audit, "analyze_netlogon_ldap")
    assert live == py
    assert [f["code"] for f in live["findings"]] == [
        "ldap_channel_binding_disabled", "ldap_signing_not_required",
        "netlogon_sealing_disabled", "netlogon_password_age_excessive",
    ]

    baseline = _netlogon_snapshot(
        ntds_present=True,
        ntds={"LDAPServerIntegrity": "2", "LdapEnforceChannelBinding": "2"},
    )
    live, py = _rust_and_python(baseline, netlogon_ldap_audit, "analyze_netlogon_ldap")
    assert live == py and live["findings"] == [] and live["status"] == "ok"

    only_binding = _netlogon_snapshot(
        ntds_present=True,
        ntds={"LDAPServerIntegrity": 2, "LdapEnforceChannelBinding": 1},
    )
    live, py = _rust_and_python(only_binding, netlogon_ldap_audit, "analyze_netlogon_ldap")
    assert live == py
    assert [f["code"] for f in live["findings"]] == ["ldap_channel_binding_when_supported"]

    # Non-DC machine with no NTDS key never warns about missing LDAP signing.
    for snapshot in ({"ok": True, "generated_at": 1.0},
                     _netlogon_snapshot(netlogon={}, ntds_present=False)):
        live, py = _rust_and_python(snapshot, netlogon_ldap_audit, "analyze_netlogon_ldap")
        assert live == py and live["findings"] == [] and live["status"] == "ok"


def test_netlogon_ldap_errors_and_collector(monkeypatch):
    err = netlogon_ldap_audit.analyze_netlogon_ldap(
        {"ok": False, "error": "denied", "warnings": ["w"]})
    assert err["ok"] is False and err["error"] == "denied"
    assert err["netlogon_present"] is False and err["ntds_present"] is False
    assert err["findings"] == [] and err["warnings"] == ["w"]
    empty_err = netlogon_ldap_audit.analyze_netlogon_ldap({"ok": False, "warnings": []})
    assert empty_err["error"] == "Netlogon/LDAP 快照读取失败"
    bad_type = netlogon_ldap_audit.analyze_netlogon_ldap("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]
    py_err = netlogon_ldap_audit._analyze_python({"ok": False, "error": "", "warnings": []})
    assert py_err == empty_err

    def boom():
        raise PermissionError("registry denied")

    failed = netlogon_ldap_audit.scan_netlogon_ldap(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = netlogon_ldap_audit.scan_netlogon_ldap(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    fake = _FakeWinreg({
        ("HKLM", netlogon_ldap_audit._NETLOGON_KEY): {
            "RequireSignOrSeal": 1, "SignSecureChannel": 1, "SealSecureChannel": 0,
            "RequireStrongKey": 1, "DisablePasswordChange": 0, "MaximumPasswordAge": 45,
            "ServiceDll": "ignored.dll",
        },
        ("HKLM", netlogon_ldap_audit._NTDS_KEY): {
            "LDAPServerIntegrity": 1, "LdapEnforceChannelBinding": 1,
        },
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = netlogon_ldap_audit._collect_netlogon_ldap()
    assert snap["ok"] is True
    assert snap["netlogon_present"] is True and snap["ntds_present"] is True
    assert "ServiceDll" not in snap["netlogon"]
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = netlogon_ldap_audit.analyze_netlogon_ldap(snap)
    assert {f["code"] for f in res["findings"]} == {
        "ldap_signing_not_required", "ldap_channel_binding_when_supported",
        "netlogon_sealing_disabled", "netlogon_password_age_excessive",
    }


def test_powershell_policy_rules_and_parity():
    clean = _ps_snapshot(execution_policy={"machine_policy": "RemoteSigned"})
    live, py = _rust_and_python(clean, powershell_policy_audit, "analyze_powershell_policy")
    assert live == py and live["ok"] is True and live["status"] == "ok" and live["findings"] == []
    assert live["execution_policy_effective"] == "RemoteSigned"
    assert live["execution_policy_source"] == "machine_policy"

    all_on = _ps_snapshot(win=_ps_product(1, 1, 1, 1), core=_ps_product(1, 1, 1, 1),
                          execution_policy={"machine_policy": "AllSigned"})
    live, py = _rust_and_python(all_on, powershell_policy_audit, "analyze_powershell_policy")
    assert live == py and live["findings"] == [] and live["status"] == "ok"

    disabled = _ps_snapshot(win=_ps_product(0, 0, 0, 0), core=_ps_product(1, 1, 1, 1),
                            execution_policy={"user_policy": "Bypass"})
    live, py = _rust_and_python(disabled, powershell_policy_audit, "analyze_powershell_policy")
    assert live == py
    assert live["status"] == "warn" and live["medium_count"] == 1 and live["low_count"] == 4
    assert [f["code"] for f in live["findings"]] == [
        "powershell_execution_policy_weak",
        "powershell_module_logging_disabled",
        "powershell_protected_event_logging_disabled",
        "powershell_script_block_logging_disabled",
        "powershell_transcription_disabled",
    ]

    partial = _ps_snapshot(win=_ps_product(None, 1, None, None),
                           execution_policy={"user": "Unrestricted", "machine": "Restricted"})
    live, py = _rust_and_python(partial, powershell_policy_audit, "analyze_powershell_policy")
    assert live == py
    assert [f["code"] for f in live["findings"]] == [
        "powershell_execution_policy_weak",
        "powershell_script_block_logging_not_configured",
    ]
    assert live["execution_policy_source"] == "user"

    invalid = _ps_snapshot(
        win=_ps_product("x", "2", True, False),
        core=_ps_product(module_logging=True),
        execution_policy={"machine": "Bogus"},
    )
    live, py = _rust_and_python(invalid, powershell_policy_audit, "analyze_powershell_policy")
    assert live == py
    assert {f["code"] for f in live["findings"]} == {
        "powershell_execution_policy_invalid",
        "powershell_module_logging_invalid",
        "powershell_protected_event_logging_disabled",
        "powershell_script_block_logging_invalid",
        "powershell_script_block_logging_not_configured",
    }

    empty = _ps_snapshot(execution_policy={})
    live, py = _rust_and_python(empty, powershell_policy_audit, "analyze_powershell_policy")
    assert live == py and live["findings"] == [] and live["status"] == "ok"
    for snapshot in ({"ok": True}, {"ok": True, "products": {}}):
        live, py = _rust_and_python(snapshot, powershell_policy_audit, "analyze_powershell_policy")
        assert live == py and live["findings"] == []


def test_powershell_policy_errors_and_collector(monkeypatch):
    err = powershell_policy_audit.analyze_powershell_policy(
        {"ok": False, "error": "denied", "warnings": ["w"]})
    assert err["ok"] is False and err["error"] == "denied"
    assert [row["product"] for row in err["products"]] == ["WindowsPowerShell", "PowerShellCore"]
    assert err["execution_policy_effective"] == "" and err["warnings"] == ["w"]
    empty_err = powershell_policy_audit._analyze_python(
        {"ok": False, "error": "", "warnings": []})
    assert empty_err["error"] == "PowerShell 策略快照读取失败"
    bad_type = powershell_policy_audit.analyze_powershell_policy("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = powershell_policy_audit.scan_powershell_policy(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = powershell_policy_audit.scan_powershell_policy(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    base = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell"
    fake = _FakeWinreg({
        ("HKLM", base + r"\ScriptBlockLogging"): {"EnableScriptBlockLogging": 1},
        ("HKCU", base + r"\ScriptBlockLogging"): {"EnableScriptBlockLogging": 0},
        ("HKLM", base + r"\Transcription"): {"EnableTranscription": 0},
        ("HKLM", base + r"\ExecutionPolicy"): {"ExecutionPolicy": "RemoteSigned"},
        ("HKCU", r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell"): {
            "ExecutionPolicy": "Restricted"},
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = powershell_policy_audit._collect_powershell_policy()
    assert snap["ok"] is True
    win = snap["products"]["WindowsPowerShell"]
    assert win["script_block_logging"] == {
        "present": True, "value": 1, "scope": "HKLM"}
    assert win["transcription"]["value"] == 0
    assert win["module_logging"] == {"present": False, "value": None, "scope": ""}
    assert snap["execution_policy"] == {
        "machine_policy": "RemoteSigned", "user_policy": "",
        "user": "Restricted", "machine": "",
    }
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = powershell_policy_audit.analyze_powershell_policy(snap)
    assert {f["code"] for f in res["findings"]} == {
        "powershell_transcription_disabled",
    }

    with monkeypatch.context() as m:
        m.setattr(powershell_policy_audit.os, "name", "posix")
        non_win = powershell_policy_audit._collect_powershell_policy()
    assert non_win["ok"] is False and "Windows" in non_win["error"]


def test_new_tools_static_wiring_and_suite(tmp_path, monkeypatch):
    from dreamav.guard import security_suite

    root = Path(__file__).resolve().parents[1]
    server = (root / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    api = (root / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    suite_src = (root / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (root / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    clarity = (root / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    for action in ("netlogon_ldap_scan", "powershell_policy_scan"):
        assert f'"{action}"' in server
        assert f"def {action}(" in api and f"def {action}(" in suite_src
    assert '"id": "netlogon_ldap"' in suite_src and '"id": "powershell_policy"' in suite_src
    for card in ("suite-netlogonldap-card", "suite-powershellpolicy-card"):
        assert card in html and card in clarity
    for func in ("renderNetlogonLdap", "scanNetlogonLdap", "bindNetlogonLdap",
                 "renderPowershellPolicy", "scanPowershellPolicy", "bindPowershellPolicy"):
        assert f"function {func}(" in js
    assert "suite-netlogonldap-scan" in html and "suite-netlogonldap-scan" in js
    assert "suite-powershellpolicy-scan" in html and "suite-powershellpolicy-scan" in js
    assert "bindNetlogonLdap();" in js and "bindPowershellPolicy();" in js
    assert "api('netlogon_ldap_scan')" in js and "api('powershell_policy_scan')" in js

    monkeypatch.setattr(netlogon_ldap_audit, "scan_netlogon_ldap",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    monkeypatch.setattr(powershell_policy_audit, "scan_powershell_policy",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    suite = security_suite.SecuritySuite(tmp_path / "suite")
    ids = {item["id"] for item in suite.status()["checklist"]}
    assert {"netlogon_ldap", "powershell_policy"} <= ids
    assert suite.netlogon_ldap_scan()["ok"] is True
    assert suite.powershell_policy_scan()["ok"] is True


class _FakeKey:
    def __init__(self, values):
        self.values = values

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeWinreg:
    KEY_READ = 0x20019
    KEY_WOW64_64KEY = 0x100
    HKEY_LOCAL_MACHINE = "HKLM"
    HKEY_CURRENT_USER = "HKCU"

    def __init__(self, keys):
        self.keys = keys
        self.opens = []

    def OpenKey(self, root, subkey, reserved, access):
        self.opens.append((root, subkey, access))
        if (root, subkey) in self.keys:
            return _FakeKey(self.keys[(root, subkey)])
        raise FileNotFoundError(subkey)

    def QueryValueEx(self, handle, name):
        if name in handle.values:
            return handle.values[name], 1
        raise FileNotFoundError(name)

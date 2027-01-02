"""Rust 化回归：1.21 批次（脚本宿主/文件关联体检 + 自动播放策略体检）。"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

from dreamav import rust_core
from dreamav.scan import autorun_policy_audit, script_host_audit

_NEW_TOOLS = {"script_host_audit", "autorun_policy_audit"}


def _sh_snapshot(wsh=None, extensions=None, **overrides):
    snapshot = {
        "ok": True,
        "wsh": wsh if wsh is not None else {},
        "extensions": extensions if extensions is not None else [],
        "warnings": [],
        "generated_at": 1700000000.0,
    }
    snapshot.update(overrides)
    return snapshot


def _au_snapshot(**overrides):
    snapshot = {
        "ok": True,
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


def test_batch_121_tools_registered_and_delegate(monkeypatch):
    info = rust_core.tools_info(refresh=True)
    assert info["tool_count"] == 39
    assert _NEW_TOOLS <= set(info["tools"])
    calls = []

    def fake(tool, snapshot):
        calls.append((tool, snapshot.get("sentinel") if isinstance(snapshot, dict) else None))
        return {"ok": True, "__rust_sentinel__": tool}

    monkeypatch.setattr(rust_core, "tool_analyze", fake)
    r1 = script_host_audit.analyze_script_host(_sh_snapshot(sentinel="sh"))
    r2 = autorun_policy_audit.analyze_autorun_policy(_au_snapshot(sentinel="au"))
    assert r1["__rust_sentinel__"] == "script_host_audit"
    assert r2["__rust_sentinel__"] == "autorun_policy_audit"
    assert calls == [("script_host_audit", "sh"), ("autorun_policy_audit", "au")]


def test_script_host_rules_ranges_and_parity():
    cases = [
        (_sh_snapshot(), "ok", []),
        (_sh_snapshot({"policy_hklm": 0, "local_hkcu": 1}), "ok", []),
        (_sh_snapshot({"policy_hklm": "bad"}), "ok", ["wsh_enabled_invalid_value"]),
        (_sh_snapshot({"local_hklm": True}), "ok", []),
        (_sh_snapshot(extensions=[{
            "ext": ".vbs", "progid": "VBSFile",
            "command": r"C:\Windows\System32\wscript.exe \"%1\" %*",
            "source": "machine"}]), "ok", []),
        (_sh_snapshot(extensions=[{
            "ext": ".vbs", "progid": "VBSFile",
            "command": r'"C:\Windows\System32\wscript.exe" "%1" %*',
            "source": "user"}]), "ok", []),
        (_sh_snapshot(extensions=[{
            "ext": ".hta", "progid": "HTAFile",
            "command": r"C:\Windows\System32\mshta.exe %1",
            "source": "machine"}]), "ok", []),
        (_sh_snapshot(extensions=[{
            "ext": ".js", "progid": "VSCode.js",
            "command": r'"C:\Program Files\Microsoft VS Code\Code.exe" "%1"',
            "source": "user"}]), "ok", ["script_assoc_host_mismatch"]),
        (_sh_snapshot(extensions=[{
            "ext": ".vbs", "progid": "Evil",
            "command": "powershell.exe -ExecutionPolicy Bypass -File x.ps1",
            "source": "user"}]), "warn", ["script_assoc_unsafe_host"]),
        (_sh_snapshot(extensions=[{
            "ext": ".vbs", "progid": "Evil",
            "command": r"C:\Users\Public\evil.exe %1",
            "source": "user"}]), "warn", ["script_assoc_unsafe_host"]),
        (_sh_snapshot(extensions=[{
            "ext": ".vbs", "progid": "Evil",
            "command": r"\\server\share\evil.exe %1",
            "source": "machine"}]), "warn", ["script_assoc_unsafe_host"]),
        (_sh_snapshot(extensions=[{
            "ext": ".vbs", "progid": "Evil",
            "command": "%TEMP%\\evil.exe %1",
            "source": "machine"}]), "warn", ["script_assoc_unsafe_host"]),
        (_sh_snapshot(extensions=[{
            "ext": ".hta", "progid": "Evil",
            "command": r"C:\Windows\System32\wscript.exe %1",
            "source": "machine"}]), "warn", ["script_assoc_unsafe_host"]),
        (_sh_snapshot(extensions=[
            "bad", None, {}, {"ext": "foo", "command": "powershell -c x"},
            {"ext": ".wf", "command": "powershell -c x"},
            {"ext": ".js", "progid": "Empty", "command": "", "source": "user"},
        ]), "ok", []),
    ]
    for snapshot, status, codes in cases:
        live, py = _rust_and_python(snapshot, script_host_audit, "analyze_script_host")
        assert live == py, snapshot
        assert live["status"] == status, snapshot
        assert [f["code"] for f in live["findings"]] == codes, snapshot
        assert live["finding_count"] == len(codes) == (
            live["high_count"] + live["medium_count"] + live["low_count"])

    snap = _sh_snapshot(
        {"local_hklm": 1, "local_hkcu": 1, "policy_hklm": 0, "policy_hkcu": 1},
        [
            {"ext": ".vbs", "progid": "VBSFile",
             "command": r"C:\Windows\System32\wscript.exe %1", "source": "machine"},
            {"ext": ".js", "progid": "VSCode.js",
             "command": r'"C:\Program Files\Microsoft VS Code\Code.exe" "%1"',
             "source": "user"},
            {"ext": ".hta", "progid": "Evil",
             "command": "powershell.exe -File evil.ps1", "source": "user"},
        ],
    )
    live, py = _rust_and_python(snap, script_host_audit, "analyze_script_host")
    assert live == py
    assert live["extension_count"] == 3 and live["command_count"] == 3
    assert live["user_override_count"] == 2 and live["wsh_disabled"] is True
    assert live["wsh_local_hklm"] == 1 and live["wsh_policy_hklm"] == 0
    assert live["high_count"] == 1 and live["low_count"] == 1
    assert "预期宿主：wscript.exe/cscript.exe" in live["findings"][1]["detail"]
    assert "只读体检" in live["note"]
    assert "编辑器" in script_host_audit._analyze_python(snap)["findings"][1]["advice"]

    many = [{"ext": ".vbs", "progid": "Evil", "command": "powershell -c x",
             "source": "user"} for _ in range(110)]
    live, py = _rust_and_python(_sh_snapshot(extensions=many),
                                script_host_audit, "analyze_script_host")
    assert live == py
    assert live["finding_count"] == 110 and len(live["findings"]) == 100
    assert live["high_count"] == 110 and live["extension_count"] == 110


def test_autorun_rules_priority_and_parity():
    cases = [
        (_au_snapshot(), "ok", ["autoplay_not_configured"]),
        (_au_snapshot(user_policy={"no_autorun": 1}), "ok", []),
        (_au_snapshot(user_policy={"no_drive_type_autorun": 0x95}), "ok", []),
        (_au_snapshot(machine_policy={"no_drive_type_autorun": 0x91}), "warn",
         ["autorun_removable_enabled", "autoplay_not_configured"]),
        (_au_snapshot(user_policy={"no_autorun": 0}), "warn",
         ["autorun_explicitly_enabled", "autoplay_not_configured"]),
        (_au_snapshot(modern_policy={"no_autoplay_for_non_volume": 1}), "ok", []),
        (_au_snapshot(modern_policy={"no_autoplay_for_non_volume": 0}), "warn",
         ["autoplay_nonvolume_enabled", "autoplay_not_configured"]),
        (_au_snapshot(user_handlers={"disable_autoplay": 1}), "ok", []),
        (_au_snapshot(machine_handlers={"disable_autoplay": 0}), "ok",
         ["autoplay_handler_not_disabled", "autoplay_not_configured"]),
        (_au_snapshot(user_policy={"no_drive_type_autorun": "bad"}), "ok",
         ["autoplay_not_configured", "autorun_policy_invalid_value"]),
        (_au_snapshot(user_policy={"no_drive_type_autorun": -1}), "ok",
         ["autoplay_not_configured", "autorun_policy_invalid_value"]),
        (_au_snapshot(user_policy={"no_autorun": 2}), "ok",
         ["autoplay_not_configured", "autorun_policy_invalid_value"]),
        (_au_snapshot(machine_policy={"no_autorun": "1"}), "ok", []),
    ]
    for snapshot, status, codes in cases:
        live, py = _rust_and_python(snapshot, autorun_policy_audit,
                                    "analyze_autorun_policy")
        assert live == py, snapshot
        assert live["status"] == status, snapshot
        assert [f["code"] for f in live["findings"]] == codes, snapshot
        assert live["finding_count"] == len(codes) == (
            live["high_count"] + live["medium_count"] + live["low_count"])

    snap = _au_snapshot(
        user_policy={"no_drive_type_autorun": 0x95, "no_autorun": 1},
        machine_policy={"no_drive_type_autorun": 0xFF, "no_autorun": 0},
        modern_policy={"no_autoplay_for_non_volume": 1},
        user_handlers={"disable_autoplay": 1},
        machine_handlers={"disable_autoplay": 0},
    )
    live, py = _rust_and_python(snap, autorun_policy_audit,
                                "analyze_autorun_policy")
    assert live == py
    assert live["no_drive_type_autorun"] == 0x95
    assert live["no_autorun"] == 1
    assert live["no_autoplay_for_non_volume"] == 1
    assert live["disable_autoplay"] == 1
    assert live["autorun_removable_disabled"] is True
    assert live["autoplay_policy_disabled"] is True
    # Machine NoAutorun=0 and machine handler=0 still produce explicit findings
    # in their layers, but user hardening fields report the effective values.
    assert [f["code"] for f in live["findings"]] == [
        "autorun_explicitly_enabled", "autoplay_handler_not_disabled"]
    assert live["medium_count"] == 1 and live["low_count"] == 1
    assert "只读体检" in live["note"]
    assert "NoAutorun" in autorun_policy_audit._NOTE


def test_new_tools_errors_collectors_and_non_windows(monkeypatch):
    err = script_host_audit.analyze_script_host(
        {"ok": False, "error": "", "warnings": "w", "generated_at": 3.5})
    assert err["ok"] is False and err["error"] == "Windows Script Host 体检快照读取失败"
    assert err["warnings"] == ["w"] and err["generated_at"] == 3.5
    assert err["extension_count"] == 0 and err["wsh_disabled"] is False
    bad = script_host_audit.analyze_script_host("bad")  # type: ignore[arg-type]
    assert bad["ok"] is False and "格式无效" in bad["error"]

    err = autorun_policy_audit.analyze_autorun_policy(
        {"ok": False, "error": "denied", "warnings": ["x"], "generated_at": 4.5})
    assert err["ok"] is False and err["error"] == "denied"
    assert err["warnings"] == ["x"] and err["generated_at"] == 4.5
    assert err["autoplay_policy_disabled"] is False
    empty_err = autorun_policy_audit._analyze_python(
        {"ok": False, "error": "", "warnings": []})
    assert empty_err["error"] == "自动播放策略体检快照读取失败"
    bad = autorun_policy_audit.analyze_autorun_policy("bad")  # type: ignore[arg-type]
    assert bad["ok"] is False and "格式无效" in bad["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = script_host_audit.scan_script_host(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = script_host_audit.scan_script_host(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]
    failed = autorun_policy_audit.scan_autorun_policy(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = autorun_policy_audit.scan_autorun_policy(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    fake = _FakeWinreg({
        ("HKCU", r"Software\Microsoft\Windows Script Host\Settings"): {"Enabled": 1},
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows Script Host\Settings"):
            {"Enabled": 0},
        ("HKCU", r"Software\Classes\.vbs"): {"": "VBSFile"},
        ("HKCU", r"Software\Classes\VBSFile\shell\open\command"):
            {"": "powershell.exe -File evil.ps1"},
        ("HKLM", r"SOFTWARE\Classes\.hta"): {"": "HTAFile"},
        ("HKLM", r"SOFTWARE\Classes\HTAFile\shell\open\command"):
            {"": r"C:\Windows\System32\mshta.exe %1"},
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = script_host_audit._collect_script_host()
    assert snap["ok"] is True
    assert snap["wsh"]["local_hkcu"] == 1 and snap["wsh"]["policy_hklm"] == 0
    entries = snap["extensions"]
    assert [e["ext"] for e in entries] == [".vbs", ".hta"]
    assert entries[0]["source"] == "user" and entries[1]["source"] == "machine"
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = script_host_audit.analyze_script_host(snap)
    assert res["ok"] is True and res["status"] == "warn"
    assert res["wsh_disabled"] is True and res["extension_count"] == 2
    assert res["command_count"] == 2 and res["user_override_count"] == 1
    assert res["high_count"] == 1 and res["low_count"] == 0
    assert res["findings"][0]["code"] == "script_assoc_unsafe_host"

    fake_au = _FakeWinreg({
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"):
            {"NoAutorun": 1},
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\Explorer"):
            {"NoAutoplayfornonVolume": 1},
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers"):
            {"DisableAutoplay": 1},
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake_au)
        snap = autorun_policy_audit._collect_autorun_policy()
    assert snap["ok"] is True and snap["warnings"] == []
    assert snap["user_policy"]["no_autorun"] == 1
    assert snap["machine_policy"]["no_autorun"] is None
    assert all(access & fake_au.KEY_WOW64_64KEY for _, _, access in fake_au.opens)
    res = autorun_policy_audit.analyze_autorun_policy(snap)
    assert res["ok"] is True and res["status"] == "ok"
    assert res["no_autorun"] == 1 and res["no_autoplay_for_non_volume"] == 1
    assert res["disable_autoplay"] == 1
    assert res["autorun_removable_disabled"] is True
    assert res["autoplay_policy_disabled"] is True and res["findings"] == []

    with monkeypatch.context() as m:
        m.setattr(script_host_audit.os, "name", "posix")
        non_win = script_host_audit._collect_script_host()
    assert non_win["ok"] is False and "Windows" in non_win["error"]
    with monkeypatch.context() as m:
        m.setattr(autorun_policy_audit.os, "name", "posix")
        non_win = autorun_policy_audit._collect_autorun_policy()
    assert non_win["ok"] is False and "Windows" in non_win["error"]


def test_existing_audit_python_fallbacks_match_rust_warnings_string():
    modules = [
        ("app_control_audit", "analyze_app_control"),
        ("attack_surface_audit", "analyze_attack_surface"),
        ("credential_security_audit", "analyze_credential_security"),
        ("defender_audit", "analyze_defender_config"),
        ("firewall_profile_audit", "analyze_firewall_profile"),
        ("name_resolution_audit", "analyze_name_resolution"),
        ("netlogon_ldap_audit", "analyze_netlogon_ldap"),
        ("network_discovery_audit", "analyze_network_discovery"),
        ("office_macro_audit", "analyze_office_macro"),
        ("powershell_policy_audit", "analyze_powershell_policy"),
        ("rdp_security_audit", "analyze_rdp_security"),
        ("remote_access_audit", "analyze_remote_access"),
        ("smartscreen_audit", "analyze_smartscreen"),
        ("smb_protocol_audit", "analyze_smb_protocol"),
        ("uac_security_audit", "analyze_uac_security"),
        ("winlogon_integrity_audit", "analyze_winlogon_integrity"),
    ]
    for mod_name, fn_name in modules:
        mod = importlib.import_module(f"dreamav.scan.{mod_name}")
        snapshot = {"ok": True, "warnings": "w"}
        live, py = _rust_and_python(snapshot, mod, fn_name)
        assert live == py, mod_name
        assert live["warnings"] == py["warnings"] == ["w"], mod_name


def test_new_tools_static_wiring_and_suite(tmp_path, monkeypatch):
    from dreamav.guard import security_suite

    root = Path(__file__).resolve().parents[1]
    server = (root / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    api = (root / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    suite_src = (root / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (root / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    clarity = (root / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    sh_src = (root / "dreamav/scan/script_host_audit.py").read_text(encoding="utf-8")
    au_src = (root / "dreamav/scan/autorun_policy_audit.py").read_text(encoding="utf-8")
    assert "script_host_audit" in sh_src and "def analyze_script_host(" in sh_src
    assert "autorun_policy_audit" in au_src and "def analyze_autorun_policy(" in au_src
    assert '"script_host_scan"' in server and '"autorun_policy_scan"' in server
    for name in ("script_host_scan", "autorun_policy_scan"):
        assert f"def {name}(" in api and f"def {name}(" in suite_src
    assert '"id": "script_host"' in suite_src and '"id": "autorun_policy"' in suite_src
    for card in ("suite-scripthost-card", "suite-autorunpolicy-card"):
        assert card in html and card in clarity
    for func in ("renderScriptHost", "scanScriptHost", "bindScriptHost",
                 "renderAutorunPolicy", "scanAutorunPolicy", "bindAutorunPolicy"):
        assert f"function {func}(" in js
    for control in ("suite-scripthost", "suite-autorunpolicy"):
        assert f"{control}-scan" in html and f"{control}-scan" in js
        assert f"{control}-card" in html
    assert "bindScriptHost();" in js and "bindAutorunPolicy();" in js
    assert "api('script_host_scan')" in js and "api('autorun_policy_scan')" in js

    monkeypatch.setattr(script_host_audit, "scan_script_host",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    monkeypatch.setattr(autorun_policy_audit, "scan_autorun_policy",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    suite = security_suite.SecuritySuite(tmp_path / "suite")
    ids = {item["id"] for item in suite.status()["checklist"]}
    assert "script_host" in ids and "autorun_policy" in ids
    assert len(suite.status()["checklist"]) == 50
    assert suite.script_host_scan()["ok"] is True
    assert suite.autorun_policy_scan()["ok"] is True


class _FakeHandle:
    def __init__(self, values, root, path):
        self.values = values
        self.root = root
        self.path = path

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
            return _FakeHandle(self.keys[(root, subkey)], root, subkey)
        raise FileNotFoundError(subkey)

    def QueryValueEx(self, handle, name):
        if name in handle.values:
            return handle.values[name], 1
        raise FileNotFoundError(name)

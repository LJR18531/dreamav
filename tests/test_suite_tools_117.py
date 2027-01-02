"""Rust 化回归：1.17 批次（Defender 攻击面缩减 + Winlogon 登录链完整性体检）。"""
from __future__ import annotations

import sys
from pathlib import Path

from dreamav import rust_core
from dreamav.scan import attack_surface_audit, winlogon_integrity_audit

_NEW_TOOLS = {"attack_surface_audit", "winlogon_integrity_audit"}


def _as_snapshot(cfa=None, np=None, asr=None, **overrides):
    snapshot = {
        "ok": True,
        "cfa": cfa if cfa is not None else {"policy": None, "local": None},
        "network_protection": np if np is not None else {"policy": None, "local": None},
        "asr": asr if asr is not None else {"present": False, "global": None, "rules": {}},
        "warnings": [],
        "generated_at": 1700000000.0,
    }
    snapshot.update(overrides)
    return snapshot


def _wl_snapshot(shell=None, userinit=None, notify=None, **overrides):
    snapshot = {
        "ok": True,
        "shell": "explorer.exe" if shell is None else shell,
        "userinit": r"C:\Windows\system32\userinit.exe," if userinit is None else userinit,
        "notify_subkeys": [] if notify is None else notify,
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


def test_batch_117_tools_registered_and_delegate(monkeypatch):
    info = rust_core.tools_info(refresh=True)
    assert info["tool_count"] == 39
    assert _NEW_TOOLS <= set(info["tools"])
    calls = []

    def fake(tool, snapshot):
        calls.append((tool, isinstance(snapshot, dict)))
        return {"ok": True, "__rust_sentinel__": tool}

    monkeypatch.setattr(rust_core, "tool_analyze", fake)
    r1 = attack_surface_audit.analyze_attack_surface(_as_snapshot())
    r2 = winlogon_integrity_audit.analyze_winlogon_integrity(_wl_snapshot())
    assert r1["__rust_sentinel__"] == "attack_surface_audit"
    assert r2["__rust_sentinel__"] == "winlogon_integrity_audit"
    assert [c[0] for c in calls] == ["attack_surface_audit", "winlogon_integrity_audit"]
    assert all(c[1] for c in calls)


def test_attack_surface_rules_and_parity():
    clean = _as_snapshot()
    live, py = _rust_and_python(clean, attack_surface_audit, "analyze_attack_surface")
    assert live == py and live["ok"] is True and live["status"] == "ok" and live["findings"] == []
    assert live["cfa_effective"] is None and live["network_protection_effective"] is None

    risk = _as_snapshot(
        cfa={"policy": 0, "local": 1},
        np={"policy": 2, "local": 1},
        asr={"present": True, "global": 0, "rules": {
            "GUID-A": 0, "GUID-B": 2, "GUID-C": 7, "GUID-D": 1, "GUID-E": "6"}},
        warnings=["ctx warning"],
    )
    live, py = _rust_and_python(risk, attack_surface_audit, "analyze_attack_surface")
    assert live == py
    assert live["status"] == "warn" and live["medium_count"] == 2 and live["low_count"] == 4
    assert live["cfa_source"] == "policy" and live["network_protection_source"] == "policy"
    assert live["asr_rule_count"] == 5 and live["asr_disabled_count"] == 1 and live["asr_audit_count"] == 1
    assert [f["code"] for f in live["findings"]] == [
        "asr_global_disabled", "cfa_disabled",
        "asr_rules_audit_only", "asr_rules_disabled", "asr_rules_invalid",
        "network_protection_audit_only",
    ]
    assert live["findings"][0]["severity"] == "medium"

    local = _as_snapshot(cfa={"policy": None, "local": "1"}, np={"policy": None, "local": "0"})
    live, py = _rust_and_python(local, attack_surface_audit, "analyze_attack_surface")
    assert live == py and live["cfa_effective"] == 1 and live["cfa_source"] == "local"
    assert [f["code"] for f in live["findings"]] == ["network_protection_disabled"]

    invalid = _as_snapshot(
        cfa={"policy": "x", "local": None},
        np={"policy": 9, "local": None},
        asr={"present": True, "global": "bad", "rules": {}},
    )
    live, py = _rust_and_python(invalid, attack_surface_audit, "analyze_attack_surface")
    assert live == py
    assert [f["code"] for f in live["findings"]] == [
        "asr_global_invalid_value", "asr_rules_not_configured",
        "cfa_invalid_value", "network_protection_unexpected_value",
    ]

    guard_ok = _as_snapshot(
        cfa={"policy": 1, "local": 0},
        np={"policy": 1, "local": 0},
        asr={"present": True, "global": 1, "rules": {"GUID-D": 1, "GUID-E": 6}},
    )
    live, py = _rust_and_python(guard_ok, attack_surface_audit, "analyze_attack_surface")
    assert live == py and live["findings"] == [] and live["status"] == "ok"

    for snapshot in ({"ok": True, "generated_at": 1.0},
                     _as_snapshot(asr={"present": False, "global": 0, "rules": {}})):
        live, py = _rust_and_python(snapshot, attack_surface_audit, "analyze_attack_surface")
        assert live == py and live["findings"] == [] and live["status"] == "ok"


def test_attack_surface_errors_and_collector(monkeypatch):
    err = attack_surface_audit.analyze_attack_surface({"ok": False, "error": "denied", "warnings": ["w"]})
    assert err["ok"] is False and err["error"] == "denied"
    assert err["findings"] == [] and err["warnings"] == ["w"]
    empty_err = attack_surface_audit._analyze_python({"ok": False, "error": "", "warnings": []})
    assert empty_err["error"] == "攻击面缩减快照读取失败"
    bad_type = attack_surface_audit.analyze_attack_surface("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = attack_surface_audit.scan_attack_surface(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = attack_surface_audit.scan_attack_surface(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    p = attack_surface_audit._EFG_POLICY
    l = attack_surface_audit._EFG_LOCAL
    fake = _FakeWinreg({
        ("HKLM", p + r"\Controlled Folder Access"): {"EnableControlledFolderAccess": 0},
        ("HKLM", l + r"\Network Protection"): {"EnableNetworkProtection": 1},
        ("HKLM", p + r"\ASR"): {"ExploitGuard_ASR_Rules": 1},
        ("HKLM", p + r"\ASR\Rules"): {"GUID-A": 1, "GUID-B": 0},
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = attack_surface_audit._collect_attack_surface()
    assert snap["ok"] is True
    assert snap["cfa"] == {"policy": 0, "local": None}
    assert snap["network_protection"] == {"policy": None, "local": 1}
    assert snap["asr"]["present"] is True and snap["asr"]["rules"] == {"GUID-A": 1, "GUID-B": 0}
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = attack_surface_audit.analyze_attack_surface(snap)
    assert {f["code"] for f in res["findings"]} == {"cfa_disabled", "asr_rules_disabled"}

    with monkeypatch.context() as m:
        m.setattr(attack_surface_audit.os, "name", "posix")
        non_win = attack_surface_audit._collect_attack_surface()
    assert non_win["ok"] is False and "Windows" in non_win["error"]


def test_winlogon_rules_and_parity():
    clean = _wl_snapshot()
    live, py = _rust_and_python(clean, winlogon_integrity_audit, "analyze_winlogon_integrity")
    assert live == py and live["ok"] is True and live["status"] == "ok" and live["findings"] == []
    assert live["shell_modified"] is False and live["userinit_modified"] is False

    quoted = _wl_snapshot(
        shell='"Explorer.EXE"',
        userinit=r'"C:\Windows\System32\userinit.exe",',
    )
    live, py = _rust_and_python(quoted, winlogon_integrity_audit, "analyze_winlogon_integrity")
    assert live == py and live["findings"] == [] and live["status"] == "ok"

    tampered = _wl_snapshot(
        shell=r"C:\Users\Public\evil.exe",
        userinit=r"C:\Windows\system32\userinit.exe, C:\Users\Public\payload.exe,",
        notify=["B", "A", "B", " "],
    )
    live, py = _rust_and_python(tampered, winlogon_integrity_audit, "analyze_winlogon_integrity")
    assert live == py
    assert live["status"] == "warn" and live["high_count"] == 3
    assert live["notify_subkeys"] == ["A", "B"] and live["notify_count"] == 2
    assert live["shell_modified"] is True and live["userinit_modified"] is True
    assert [f["code"] for f in live["findings"]] == [
        "winlogon_notify_present", "winlogon_shell_modified", "winlogon_userinit_modified",
    ]

    wrong_first = _wl_snapshot(shell="cmd.exe", userinit=r"C:\Windows\system32\notuser.exe, A")
    live, py = _rust_and_python(wrong_first, winlogon_integrity_audit, "analyze_winlogon_integrity")
    assert live == py and [f["code"] for f in live["findings"]] == [
        "winlogon_shell_modified", "winlogon_userinit_modified",
    ]

    for snapshot in ({"ok": True, "generated_at": 1.0},
                     _wl_snapshot(shell="", userinit="", notify=[])):
        live, py = _rust_and_python(snapshot, winlogon_integrity_audit, "analyze_winlogon_integrity")
        assert live == py and live["findings"] == [] and live["status"] == "ok"


def test_winlogon_errors_and_collector(monkeypatch):
    err = winlogon_integrity_audit.analyze_winlogon_integrity(
        {"ok": False, "error": "denied", "warnings": ["w"]})
    assert err["ok"] is False and err["error"] == "denied"
    assert err["findings"] == [] and err["warnings"] == ["w"]
    empty_err = winlogon_integrity_audit._analyze_python({"ok": False, "error": "", "warnings": []})
    assert empty_err["error"] == "Winlogon 快照读取失败"
    bad_type = winlogon_integrity_audit.analyze_winlogon_integrity("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = winlogon_integrity_audit.scan_winlogon_integrity(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = winlogon_integrity_audit.scan_winlogon_integrity(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    fake = _FakeWinreg({
        ("HKLM", winlogon_integrity_audit._WINLOGON_KEY): {
            "Shell": "explorer.exe",
            "Userinit": r'"C:\Windows\system32\userinit.exe",',
        },
    }, subkeys={
        ("HKLM", winlogon_integrity_audit._WINLOGON_KEY): {"Notify": ["LegacyDll"]},
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = winlogon_integrity_audit._collect_winlogon_integrity()
    assert snap["ok"] is True and snap["notify_subkeys"] == ["LegacyDll"]
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = winlogon_integrity_audit.analyze_winlogon_integrity(snap)
    assert {f["code"] for f in res["findings"]} == {"winlogon_notify_present"}

    with monkeypatch.context() as m:
        m.setattr(winlogon_integrity_audit.os, "name", "posix")
        non_win = winlogon_integrity_audit._collect_winlogon_integrity()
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
    for action in ("attack_surface_scan", "winlogon_integrity_scan"):
        assert f'"{action}"' in server
        assert f"def {action}(" in api and f"def {action}(" in suite_src
    assert '"id": "attack_surface"' in suite_src and '"id": "winlogon_integrity"' in suite_src
    for card in ("suite-attacksurface-card", "suite-winlogonintegrity-card"):
        assert card in html and card in clarity
    for func in ("renderAttackSurface", "scanAttackSurface", "bindAttackSurface",
                 "renderWinlogonIntegrity", "scanWinlogonIntegrity", "bindWinlogonIntegrity"):
        assert f"function {func}(" in js
    assert "suite-attacksurface-scan" in html and "suite-attacksurface-scan" in js
    assert "suite-winlogonintegrity-scan" in html and "suite-winlogonintegrity-scan" in js
    assert "bindAttackSurface();" in js and "bindWinlogonIntegrity();" in js
    assert "api('attack_surface_scan')" in js and "api('winlogon_integrity_scan')" in js

    monkeypatch.setattr(attack_surface_audit, "scan_attack_surface",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    monkeypatch.setattr(winlogon_integrity_audit, "scan_winlogon_integrity",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    suite = security_suite.SecuritySuite(tmp_path / "suite")
    ids = {item["id"] for item in suite.status()["checklist"]}
    assert {"attack_surface", "winlogon_integrity"} <= ids
    assert len(suite.status()["checklist"]) == 50
    assert suite.attack_surface_scan()["ok"] is True
    assert suite.winlogon_integrity_scan()["ok"] is True


class _FakeKey:
    def __init__(self, winreg, values, subkeys):
        self._winreg = winreg
        self.values = values
        self.subkeys = subkeys

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeWinreg:
    KEY_READ = 0x20019
    KEY_WOW64_64KEY = 0x100
    HKEY_LOCAL_MACHINE = "HKLM"

    def __init__(self, keys, subkeys=None):
        self.keys = keys
        self.subkeys = subkeys or {}
        self.opens = []

    def OpenKey(self, root, subkey, reserved, access):
        self.opens.append((root, subkey, access))
        if isinstance(root, _FakeKey):
            if subkey in root.subkeys:
                names = root.subkeys[subkey] or []
                return _FakeKey(self, {}, {name: None for name in names})
            raise FileNotFoundError(subkey)
        if (root, subkey) in self.keys:
            child_names = self.subkeys.get((root, subkey), {})
            return _FakeKey(self, dict(self.keys[(root, subkey)]),
                            dict(child_names))
        raise FileNotFoundError(subkey)

    def QueryValueEx(self, handle, name):
        if name in handle.values:
            return handle.values[name], 1
        raise FileNotFoundError(name)

    def EnumValue(self, handle, index):
        items = list(handle.values.items())
        if index >= len(items):
            raise OSError("no more values")
        name, value = items[index]
        return name, value, 1

    def EnumKey(self, handle, index):
        names = list(handle.subkeys.keys())
        if index >= len(names):
            raise OSError("no more subkeys")
        return names[index]

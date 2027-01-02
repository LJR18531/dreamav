"""Rust 化回归：1.20 批次（IFEO 劫持配置体检 + WinINET 代理/PAC 配置体检）。"""
from __future__ import annotations

import sys
from pathlib import Path

from dreamav import rust_core
from dreamav.scan import ifeo_security_audit, proxy_security_audit

_NEW_TOOLS = {"ifeo_security_audit", "proxy_security_audit"}


def _ifeo_snapshot(entries=None, **overrides):
    snapshot = {
        "ok": True,
        "entries": entries if entries is not None else [],
        "warnings": [],
        "generated_at": 1700000000.0,
    }
    snapshot.update(overrides)
    return snapshot


def _proxy_snapshot(policy_hklm=None, policy_hkcu=None, user=None, machine=None, **overrides):
    snapshot = {
        "ok": True,
        "policy_hklm": policy_hklm if policy_hklm is not None else {},
        "policy_hkcu": policy_hkcu if policy_hkcu is not None else {},
        "user": user if user is not None else {},
        "machine": machine if machine is not None else {},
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


def test_batch_120_tools_registered_and_delegate(monkeypatch):
    info = rust_core.tools_info(refresh=True)
    assert info["tool_count"] == 39
    assert _NEW_TOOLS <= set(info["tools"])
    calls = []

    def fake(tool, snapshot):
        calls.append((tool, snapshot.get("sentinel") if isinstance(snapshot, dict) else None))
        return {"ok": True, "__rust_sentinel__": tool}

    monkeypatch.setattr(rust_core, "tool_analyze", fake)
    r1 = ifeo_security_audit.analyze_ifeo_security(_ifeo_snapshot(sentinel="ifeo"))
    r2 = proxy_security_audit.analyze_proxy_security(_proxy_snapshot(sentinel="proxy"))
    assert r1["__rust_sentinel__"] == "ifeo_security_audit"
    assert r2["__rust_sentinel__"] == "proxy_security_audit"
    assert calls == [("ifeo_security_audit", "ifeo"), ("proxy_security_audit", "proxy")]


def test_ifeo_security_rules_and_parity():
    cases = [
        ([], "ok", []),
        ([{"view": "64", "exe": "lsass.exe", "debugger": r"C:\Windows\System32\cmd.exe /c x"}],
         "warn", ["ifeo_debugger_sensitive_target"]),
        ([{"view": "64", "exe": "foo.exe", "debugger": r"C:\Users\Public\dbg.exe"}],
         "warn", ["ifeo_debugger_unsafe_path"]),
        ([{"view": "64", "exe": "foo.exe", "debugger": r"%TEMP%\dbg.exe"}],
         "warn", ["ifeo_debugger_unsafe_path"]),
        ([{"view": "32", "exe": "foo.exe", "debugger": r"\\server\share\dbg.exe"}],
         "warn", ["ifeo_debugger_unsafe_path"]),
        ([{"view": "64", "exe": "foo.exe",
           "debugger": r'"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -c x'}],
         "warn", ["ifeo_debugger_interpreter"]),
        ([{"view": "64", "exe": "foo.exe", "debugger": r"C:\tools\dbg.exe"}],
         "ok", ["ifeo_debugger_configured"]),
        ([{"view": "64", "exe": "lsass.exe", "verifier_dlls": r"C:\Windows\System32\v.dll"}],
         "warn", ["ifeo_verifierdll_sensitive_target"]),
        ([{"view": "64", "exe": "foo.exe", "verifier_dlls": r"C:\Temp\v.dll"}],
         "warn", ["ifeo_verifierdll_unsafe_path"]),
        ([{"view": "64", "exe": "foo.exe", "verifier_dlls": "notdll.txt"}],
         "warn", ["ifeo_verifierdll_non_dll"]),
        ([{"view": "64", "exe": "foo.exe", "verifier_dlls": r"C:\tools\v.dll"}],
         "ok", ["ifeo_verifierdll_configured"]),
        ([{"view": "64", "exe": "lsass.exe", "monitor_process": r"C:\Windows\System32\m.exe"}],
         "warn", ["ifeo_silent_exit_sensitive_target"]),
        ([{"view": "64", "exe": "foo.exe", "monitor_process": r"C:\Users\Public\m.exe"}],
         "warn", ["ifeo_silent_exit_unsafe_path"]),
        ([{"view": "64", "exe": "foo.exe", "monitor_process": "cmd.exe /c x"}],
         "warn", ["ifeo_silent_exit_interpreter"]),
        ([{"view": "64", "exe": "foo.exe", "monitor_process": r"C:\tools\m.exe"}],
         "warn", ["ifeo_silent_exit_monitor_configured"]),
        ([{"view": "64", "exe": "foo.exe", "global_flags": "0x20"}],
         "ok", ["ifeo_global_flag_configured"]),
        ([{"view": "64", "exe": "foo.exe", "debugger": r"C:\tools\dbg.exe", "global_flags": "0x20"}],
         "ok", ["ifeo_debugger_configured"]),
        ([{"view": "64", "exe": "foo.exe", "global_flags": "0"}],
         "ok", []),
        ([{"view": "64", "exe": "", "debugger": r"C:\tools\dbg.exe"}],
         "ok", ["ifeo_debugger_configured"]),
        (["bad", None, {}, {"exe": ""}], "ok", []),
    ]
    for entries, status, codes in cases:
        snapshot = _ifeo_snapshot(entries)
        live, py = _rust_and_python(snapshot, ifeo_security_audit, "analyze_ifeo_security")
        assert live == py, snapshot
        assert live["status"] == status, snapshot
        assert [f["code"] for f in live["findings"]] == codes, snapshot
        assert live["finding_count"] == len(codes) == live["high_count"] + live["medium_count"] + live["low_count"]

    snap = _ifeo_snapshot([
        {"view": "64", "exe": "foo.exe", "debugger": r"C:\tools\dbg.exe",
         "verifier_dlls": r"C:\tools\v.dll", "global_flags": "0x20",
         "monitor_process": r"C:\tools\m.exe"},
        {"view": "32", "exe": "lsass.exe", "global_flags": "0x0"},
    ])
    live, py = _rust_and_python(snap, ifeo_security_audit, "analyze_ifeo_security")
    assert live == py
    assert live["entry_count"] == 2
    assert live["debugger_count"] == 1
    assert live["verifier_dll_count"] == 1
    assert live["silent_exit_count"] == 1
    assert live["global_flag_count"] == 1  # "0x0" is ignored
    assert live["high_count"] == 0 and live["medium_count"] == 1 and live["low_count"] == 2
    assert [f["code"] for f in live["findings"]] == [
        "ifeo_silent_exit_monitor_configured",
        "ifeo_debugger_configured",
        "ifeo_verifierdll_configured",
    ]
    assert "未命名映像" in ifeo_security_audit._analyze_python(
        _ifeo_snapshot([{"view": "64", "exe": "", "debugger": r"C:\tools\dbg.exe"}]))["findings"][0]["detail"]
    assert "64 位视图" in live["findings"][0]["detail"]
    assert "只读体检" in live["note"]

    # Findings preview is bounded to 100 while counts retain the full total.
    many = [{"view": "64", "exe": f"p{i}.exe", "debugger": r"C:\tools\dbg.exe"} for i in range(110)]
    live, py = _rust_and_python(_ifeo_snapshot(many), ifeo_security_audit, "analyze_ifeo_security")
    assert live == py
    assert live["finding_count"] == 110 and len(live["findings"]) == 100 and live["low_count"] == 110


def test_ifeo_security_errors_collector_and_non_windows(monkeypatch):
    err = ifeo_security_audit.analyze_ifeo_security(
        {"ok": False, "error": "denied", "warnings": ["w"], "generated_at": 12.5})
    assert err["ok"] is False and err["error"] == "denied"
    assert err["findings"] == [] and err["warnings"] == ["w"]
    assert err["generated_at"] == 12.5 and err["entry_count"] == 0
    empty_err = ifeo_security_audit._analyze_python({"ok": False, "error": "", "warnings": []})
    assert empty_err["error"] == "Image File Execution Options 体检快照读取失败"
    bad_type = ifeo_security_audit.analyze_ifeo_security("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = ifeo_security_audit.scan_ifeo_security(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = ifeo_security_audit.scan_ifeo_security(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    base64 = ifeo_security_audit._IFEO_KEY
    base32 = ifeo_security_audit._IFEO_WOW64_KEY
    fake = _FakeWinreg({
        ("HKLM", base64 + r"\lsass.exe"): {"VerifierDlls": r"C:\Windows\System32\v.dll"},
        ("HKLM", base64 + r"\foo.exe"): {
            "Debugger": r"C:\Windows\System32\cmd.exe /c evil", "GlobalFlag": "0x20"},
        ("HKLM", base64 + r"\foo.exe" + r"\SilentProcessExit"): {
            "MonitorProcess": r"C:\Temp\m.exe", "ReportingMode": "1"},
        ("HKLM", base32 + r"\bar.exe"): {"Debugger": r"C:\tools\dbg.exe"},
    }, subkeys={
        ("HKLM", base64): ["foo.exe", "lsass.exe", "SilentProcessExit"],
        ("HKLM", base32): ["bar.exe"],
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = ifeo_security_audit._collect_ifeo_security()
    assert snap["ok"] is True
    entries = snap["entries"]
    assert [(e["view"], e["exe"]) for e in entries] == [
        ("32", "bar.exe"), ("64", "foo.exe"), ("64", "lsass.exe")]
    assert entries[1]["monitor_process"] == r"C:\Temp\m.exe"
    assert entries[1]["reporting_mode"] == "1"
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = ifeo_security_audit.analyze_ifeo_security(snap)
    assert res["ok"] is True and res["status"] == "warn"
    assert res["entry_count"] == 3 and res["debugger_count"] == 2
    assert res["verifier_dll_count"] == 1 and res["silent_exit_count"] == 1
    assert res["high_count"] == 2 and res["medium_count"] == 1 and res["low_count"] == 1

    with monkeypatch.context() as m:
        m.setattr(ifeo_security_audit.os, "name", "posix")
        non_win = ifeo_security_audit._collect_ifeo_security()
    assert non_win["ok"] is False and "Windows" in non_win["error"]


def test_proxy_security_rules_and_parity():
    cases = [
        (_proxy_snapshot(), "ok", []),
        (_proxy_snapshot(policy_hklm={"auto_config_url": "https://corp.example/pac"}),
         "ok", []),
        (_proxy_snapshot(policy_hklm={"auto_config_url": "http://corp.example/pac"}),
         "ok", ["proxy_pac_unencrypted"]),
        (_proxy_snapshot(policy_hklm={"auto_config_url": "file:///C:/evil.pac"}),
         "warn", ["proxy_pac_local_path"]),
        (_proxy_snapshot(policy_hklm={"auto_config_url": r"C:\Temp\evil.pac"}),
         "warn", ["proxy_pac_local_path"]),
        (_proxy_snapshot(policy_hklm={"auto_config_url": r"\\server\share\evil.pac"}),
         "warn", ["proxy_pac_local_path"]),
        (_proxy_snapshot(policy_hklm={"auto_config_url": "//server/share/evil.pac"}),
         "warn", ["proxy_pac_local_path"]),
        (_proxy_snapshot(policy_hklm={"auto_config_url": "https://user:pass@corp.example/pac"}),
         "warn", ["proxy_pac_credentials"]),
        (_proxy_snapshot(policy_hklm={"auto_config_url": "ftp://corp.example/pac"}),
         "warn", ["proxy_pac_unsupported_scheme"]),
        (_proxy_snapshot(policy_hklm={"auto_config_url": "not a url"}),
         "warn", ["proxy_pac_invalid_url"]),
        (_proxy_snapshot(user={"auto_config_url": "https://user.example/pac"}),
         "warn", ["proxy_pac_unmanaged"]),
        (_proxy_snapshot(machine={"auto_config_url": "https://machine.example/pac"}),
         "warn", ["proxy_pac_unmanaged"]),
        (_proxy_snapshot(user={"proxy_enable": "bad"}),
         "ok", ["proxy_enable_invalid_value"]),
        (_proxy_snapshot(user={"proxy_enable": 1}),
         "ok", ["proxy_enabled_without_server"]),
        (_proxy_snapshot(user={"proxy_enable": 1, "proxy_server": "localhost:8080"}),
         "ok", ["proxy_loopback"]),
        (_proxy_snapshot(user={"proxy_enable": 1, "proxy_server": "[::1]:1080"}),
         "ok", ["proxy_loopback"]),
        (_proxy_snapshot(user={"proxy_enable": 1,
                               "proxy_server": "http=127.0.0.1:8080;https=proxy.corp:443"}),
         "ok", ["proxy_loopback"]),
        (_proxy_snapshot(user={"proxy_enable": 1, "proxy_server": "proxy.corp:8080"}),
         "ok", []),
        (_proxy_snapshot(policy_hklm={"auto_config_url": "https://corp.example/pac"},
                         user={"auto_config_url": "http://user.example/pac"}),
         "ok", []),
        (_proxy_snapshot(policy_hkcu={"proxy_enable": "1", "proxy_server": "localhost:80"}),
         "ok", ["proxy_loopback"]),
        (_proxy_snapshot(policy_hklm={"auto_config_url": "  "},
                         user={"auto_config_url": "file:///C:/evil.pac"}),
         "warn", ["proxy_pac_local_path"]),
        (_proxy_snapshot(user={"proxy_enable": True}),
         "ok", ["proxy_enabled_without_server"]),
        (_proxy_snapshot(user={"proxy_enable": False}),
         "ok", []),
    ]
    for snapshot, status, codes in cases:
        live, py = _rust_and_python(snapshot, proxy_security_audit, "analyze_proxy_security")
        assert live == py, snapshot
        assert live["status"] == status, snapshot
        assert [f["code"] for f in live["findings"]] == codes, snapshot
        assert live["finding_count"] == len(codes) == live["high_count"] + live["medium_count"] + live["low_count"]

    live, py = _rust_and_python(
        _proxy_snapshot(policy_hklm={"auto_config_url": "https://corp.example/pac"},
                        user={"proxy_enable": 1, "proxy_server": "127.0.0.1:8080"}),
        proxy_security_audit, "analyze_proxy_security")
    assert live == py
    assert live["auto_config_url_source"] == "policy_hklm"
    assert live["policy_controlled"] is True
    assert live["proxy_enable"] == 1 and live["proxy_server"] == "127.0.0.1:8080"
    assert [f["code"] for f in live["findings"]] == ["proxy_loopback"]

    live, py = _rust_and_python(
        _proxy_snapshot(user={"proxy_enable": "bad", "auto_detect": "1", "proxy_override": "<local>"}),
        proxy_security_audit, "analyze_proxy_security")
    assert live == py
    assert live["proxy_enable"] is None and live["auto_detect"] == 1
    assert live["proxy_override"] == "<local>"
    assert "只读体检" in live["note"]


def test_proxy_security_errors_collector_and_non_windows(monkeypatch):
    err = proxy_security_audit.analyze_proxy_security(
        {"ok": False, "error": "denied", "warnings": ["w"], "generated_at": 7.0})
    assert err["ok"] is False and err["error"] == "denied"
    assert err["findings"] == [] and err["warnings"] == ["w"]
    assert err["generated_at"] == 7.0 and err["policy_controlled"] is False
    empty_err = proxy_security_audit._analyze_python(
        {"ok": False, "error": "", "warnings": []})
    assert empty_err["error"] == "代理配置体检快照读取失败"
    bad_type = proxy_security_audit.analyze_proxy_security("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = proxy_security_audit.scan_proxy_security(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = proxy_security_audit.scan_proxy_security(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    fake = _FakeWinreg({
        ("HKLM", proxy_security_audit._POLICY_HKLM): {
            "AutoConfigURL": "https://corp.example/pac"},
        ("HKCU", proxy_security_audit._USER): {
            "ProxyEnable": 1, "ProxyServer": "127.0.0.1:8080",
            "AutoConfigURL": "http://user.example/pac"},
        ("HKLM", proxy_security_audit._MACHINE): {"ProxyEnable": 0},
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = proxy_security_audit._collect_proxy_security()
    assert snap["ok"] is True
    assert snap["policy_hklm"]["auto_config_url"] == "https://corp.example/pac"
    assert snap["user"]["proxy_enable"] == 1
    assert snap["machine"]["proxy_enable"] == 0
    assert snap["policy_hkcu"]["proxy_enable"] is None
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = proxy_security_audit.analyze_proxy_security(snap)
    assert res["ok"] is True and res["status"] == "ok"
    assert res["auto_config_url_source"] == "policy_hklm"
    assert res["policy_controlled"] is True
    assert [f["code"] for f in res["findings"]] == ["proxy_loopback"]

    with monkeypatch.context() as m:
        m.setattr(proxy_security_audit.os, "name", "posix")
        non_win = proxy_security_audit._collect_proxy_security()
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
    ifeo_src = (root / "dreamav/scan/ifeo_security_audit.py").read_text(encoding="utf-8")
    proxy_src = (root / "dreamav/scan/proxy_security_audit.py").read_text(encoding="utf-8")
    assert "ifeo_security_audit" in ifeo_src and "def analyze_ifeo_security(" in ifeo_src
    assert "proxy_security_audit" in proxy_src and "def analyze_proxy_security(" in proxy_src
    assert '"ifeo_security_scan"' in server and '"proxy_security_scan"' in server
    for name in ("ifeo_security_scan", "proxy_security_scan"):
        assert f"def {name}(" in api and f"def {name}(" in suite_src
    assert '"id": "ifeo_security"' in suite_src and '"id": "proxy_security"' in suite_src
    for card in ("suite-ifeosecurity-card", "suite-proxysecurity-card"):
        assert card in html and card in clarity
    for func in ("renderIfeoSecurity", "scanIfeoSecurity", "bindIfeoSecurity",
                 "renderProxySecurity", "scanProxySecurity", "bindProxySecurity"):
        assert f"function {func}(" in js
    assert "suite-ifeosecurity-scan" in html and "suite-ifeosecurity-scan" in js
    assert "suite-proxysecurity-scan" in html and "suite-proxysecurity-scan" in js
    assert "bindIfeoSecurity();" in js and "bindProxySecurity();" in js
    assert "api('ifeo_security_scan')" in js and "api('proxy_security_scan')" in js

    monkeypatch.setattr(ifeo_security_audit, "scan_ifeo_security",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    monkeypatch.setattr(proxy_security_audit, "scan_proxy_security",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    suite = security_suite.SecuritySuite(tmp_path / "suite")
    ids = {item["id"] for item in suite.status()["checklist"]}
    assert "ifeo_security" in ids and "proxy_security" in ids
    assert len(suite.status()["checklist"]) == 50
    assert suite.ifeo_security_scan()["ok"] is True
    assert suite.proxy_security_scan()["ok"] is True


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

    def __init__(self, keys, subkeys=None):
        self.keys = keys
        self.subkeys = subkeys or {}
        self.opens = []

    def OpenKey(self, root, subkey, reserved, access):
        self.opens.append((root, subkey, access))
        if (root, subkey) in self.keys:
            return _FakeHandle(self.keys[(root, subkey)], root, subkey)
        if (root, subkey) in self.subkeys:
            return _FakeHandle({}, root, subkey)
        raise FileNotFoundError(subkey)

    def QueryValueEx(self, handle, name):
        if name in handle.values:
            return handle.values[name], 1
        raise FileNotFoundError(name)

    def EnumKey(self, handle, index):
        names = self.subkeys.get((handle.root, handle.path), [])
        if 0 <= index < len(names):
            return names[index]
        raise OSError("no more data")

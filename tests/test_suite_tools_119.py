"""Rust 化回归：1.19 批次（名称解析安全体检 + 网络发现 / WebDAV 服务体检）。"""
from __future__ import annotations

import sys
from pathlib import Path

from dreamav import rust_core
from dreamav.scan import name_resolution_audit, network_discovery_audit

_NEW_TOOLS = {"name_resolution_audit", "network_discovery_audit"}


def _nr_snapshot(**overrides):
    snapshot = {
        "ok": True,
        "llmnr_policy": None,
        "mdns_value": None,
        "netbios_interfaces": [],
        "warnings": [],
        "generated_at": 1700000000.0,
    }
    snapshot.update(overrides)
    return snapshot


def _nd_snapshot(services=None, **overrides):
    snapshot = {
        "ok": True,
        "services": services if services is not None else {},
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


def test_batch_119_tools_registered_and_delegate(monkeypatch):
    info = rust_core.tools_info(refresh=True)
    assert info["tool_count"] == 39
    assert _NEW_TOOLS <= set(info["tools"])
    calls = []

    def fake(tool, snapshot):
        calls.append((tool, snapshot.get("sentinel") if isinstance(snapshot, dict) else None))
        return {"ok": True, "__rust_sentinel__": tool}

    monkeypatch.setattr(rust_core, "tool_analyze", fake)
    r1 = name_resolution_audit.analyze_name_resolution(_nr_snapshot(sentinel="nr"))
    r2 = network_discovery_audit.analyze_network_discovery(_nd_snapshot(sentinel="nd"))
    assert r1["__rust_sentinel__"] == "name_resolution_audit"
    assert r2["__rust_sentinel__"] == "network_discovery_audit"
    assert calls == [("name_resolution_audit", "nr"), ("network_discovery_audit", "nd")]


def test_name_resolution_rules_and_parity():
    cases = [
        (_nr_snapshot(), "ok", "not_configured", "not_configured", []),
        (_nr_snapshot(llmnr_policy=0), "ok", "disabled", "not_configured", []),
        (_nr_snapshot(llmnr_policy=1), "ok", "enabled", "not_configured", ["llmnr_enabled"]),
        (_nr_snapshot(llmnr_policy="0", mdns_value="1"), "ok", "disabled", "enabled", ["mdns_enabled"]),
        (_nr_snapshot(llmnr_policy="1", mdns_value=0), "ok", "enabled", "disabled", ["llmnr_enabled"]),
        (_nr_snapshot(llmnr_policy=2, mdns_value=9), "ok", "invalid", "invalid",
         ["llmnr_policy_invalid_value", "mdns_value_invalid_value"]),
        (_nr_snapshot(llmnr_policy="bad", mdns_value="  "), "ok", "invalid", "invalid",
         ["llmnr_policy_invalid_value", "mdns_value_invalid_value"]),
        (_nr_snapshot(llmnr_policy=True, mdns_value=False), "ok", "enabled", "disabled",
         ["llmnr_enabled"]),
        (_nr_snapshot(llmnr_policy=0.0, mdns_value=1.0), "ok", "disabled", "enabled",
         ["mdns_enabled"]),
        (_nr_snapshot(netbios_interfaces=[
            {"name": "Tcpip_1", "options": 1},
            {"name": "Tcpip_2", "options": 2},
            {"name": "Tcpip_3", "options": 0},
            {"name": "Tcpip_4", "options": None},
            {"name": "Tcpip_5"},
            {"name": "Tcpip_6", "options": 3},
            {"name": "Tcpip_7", "options": "bad"},
            {"name": "", "options": 1},
            "not-a-dict",
        ]), "ok", "not_configured", "not_configured",
         ["netbios_explicitly_enabled", "netbios_options_invalid_value"]),
        (_nr_snapshot(netbios_interfaces="bad"), "ok", "not_configured",
         "not_configured", []),
    ]
    for snapshot, status, llmnr_state, mdns_state, codes in cases:
        live, py = _rust_and_python(snapshot, name_resolution_audit, "analyze_name_resolution")
        assert live == py, snapshot
        assert live["status"] == status and live["llmnr_state"] == llmnr_state
        assert live["mdns_state"] == mdns_state
        assert {f["code"] for f in live["findings"]} == set(codes), snapshot
        assert len(live["findings"]) == len(codes), snapshot

    snap = _nr_snapshot(netbios_interfaces=[
        {"name": "Tcpip_1", "options": 1},
        {"name": "Tcpip_2", "options": 2},
        {"name": "Tcpip_3", "options": 0},
        {"name": "Tcpip_4", "options": None},
        {"name": "Tcpip_5", "options": 7},
    ])
    live, py = _rust_and_python(snap, name_resolution_audit, "analyze_name_resolution")
    assert live == py
    assert live["netbios_enabled_count"] == 1
    assert live["netbios_disabled_count"] == 1
    assert live["netbios_default_count"] == 2
    assert live["finding_count"] == 2 and live["low_count"] == 2
    assert live["status"] == "ok"  # low-only findings do not escalate status
    assert "只读体检" in live["note"]

    # More than 8 enabled/invalid interfaces must be truncated in the preview.
    many = _nr_snapshot(netbios_interfaces=[
        {"name": f"Tcpip_{i:02d}", "options": 1} for i in range(10)
    ] + [{"name": f"Bad_{i:02d}", "options": 9} for i in range(10)])
    live, py = _rust_and_python(many, name_resolution_audit, "analyze_name_resolution")
    assert live == py
    detail = {f["code"]: f["detail"] for f in live["findings"]}
    assert "有 10 个接口" in detail["netbios_explicitly_enabled"]
    assert "Tcpip_07、 等" not in detail["netbios_explicitly_enabled"]
    assert "Tcpip_07 等" in detail["netbios_explicitly_enabled"]
    assert "Bad_07 等" in detail["netbios_options_invalid_value"]


def test_name_resolution_errors_collector_and_non_windows(monkeypatch):
    err = name_resolution_audit.analyze_name_resolution(
        {"ok": False, "error": "denied", "warnings": ["w"], "generated_at": 12.5})
    assert err["ok"] is False and err["error"] == "denied"
    assert err["findings"] == [] and err["warnings"] == ["w"]
    assert err["generated_at"] == 12.5
    empty_err = name_resolution_audit._analyze_python({"ok": False, "error": "", "warnings": []})
    assert empty_err["error"] == "名称解析体检快照读取失败"
    bad_type = name_resolution_audit.analyze_name_resolution("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = name_resolution_audit.scan_name_resolution(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = name_resolution_audit.scan_name_resolution(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    fake = _FakeWinreg({
        ("HKLM", name_resolution_audit._POLICY_KEY): {"EnableMulticast": 1},
        ("HKLM", name_resolution_audit._DNSCACHE_KEY): {"EnableMdns": 0},
        ("HKLM", name_resolution_audit._NETBT_INTERFACES + r"\Tcpip_1"): {"NetbiosOptions": 1},
        ("HKLM", name_resolution_audit._NETBT_INTERFACES + r"\Tcpip_2"): {"NetbiosOptions": 2},
        ("HKLM", name_resolution_audit._NETBT_INTERFACES + r"\Tcpip_3"): {},
    }, subkeys={
        ("HKLM", name_resolution_audit._NETBT_INTERFACES): ["Tcpip_1", "Tcpip_2", "Tcpip_3"],
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = name_resolution_audit._collect_name_resolution()
    assert snap["ok"] is True
    assert snap["llmnr_policy"] == 1 and snap["mdns_value"] == 0
    assert [i["name"] for i in snap["netbios_interfaces"]] == ["Tcpip_1", "Tcpip_2", "Tcpip_3"]
    assert [i["options"] for i in snap["netbios_interfaces"]] == [1, 2, None]
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = name_resolution_audit.analyze_name_resolution(snap)
    assert res["ok"] is True and res["status"] == "ok"
    assert {f["code"] for f in res["findings"]} == {
        "llmnr_enabled", "netbios_explicitly_enabled"}

    with monkeypatch.context() as m:
        m.setattr(name_resolution_audit.os, "name", "posix")
        non_win = name_resolution_audit._collect_name_resolution()
    assert non_win["ok"] is False and "Windows" in non_win["error"]


def test_network_discovery_rules_and_parity():
    cases = [
        (_nd_snapshot(), "ok", "absent", None, [], []),
        (_nd_snapshot({"WebClient": 2}), "warn", "automatic", 2,
         ["webclient_automatic"], []),
        (_nd_snapshot({"WebClient": 3}), "ok", "manual", 3, [], []),
        (_nd_snapshot({"WebClient": 4}), "ok", "disabled", 4, [], []),
        (_nd_snapshot({"WebClient": None}), "ok", "absent", None, [], []),
        (_nd_snapshot({"WebClient": "bad"}), "ok", "invalid", None,
         ["webclient_start_unexpected"], []),
        (_nd_snapshot({"WebClient": 0}), "ok", "unexpected", 0,
         ["webclient_start_unexpected"], []),
        (_nd_snapshot({"WebClient": 1}), "ok", "unexpected", 1,
         ["webclient_start_unexpected"], []),
        (_nd_snapshot({"SSDPSRV": 2}), "ok", "absent", None,
         ["discovery_services_automatic"], ["SSDPSRV"]),
        (_nd_snapshot({"upnphost": 2, "FDResPub": 2, "fdPHost": 2}), "ok",
         "absent", None, ["discovery_services_automatic"],
         ["upnphost", "FDResPub", "fdPHost"]),
        (_nd_snapshot({"WebClient": 2, "SSDPSRV": 2, "upnphost": 2}), "warn",
         "automatic", 2,
         ["webclient_automatic", "discovery_services_automatic"],
         ["SSDPSRV", "upnphost"]),
        (_nd_snapshot({"WebClient": 3, "SSDPSRV": 3, "upnphost": 4, "FDResPub": 4}),
         "ok", "manual", 3, [], []),
        (_nd_snapshot({"SSDPSRV": "bad", "fdPHost": 1}), "ok", "absent", None,
         ["discovery_services_start_unexpected"], []),
        (_nd_snapshot({"WebClient": "3", "SSDPSRV": "4"}), "ok", "manual", 3, [], []),
        (_nd_snapshot(services="bad"), "ok", "absent", None, [], []),
    ]
    for snapshot, status, state, start, codes, auto in cases:
        live, py = _rust_and_python(
            snapshot, network_discovery_audit, "analyze_network_discovery")
        assert live == py, snapshot
        assert live["status"] == status and live["webclient_state"] == state
        assert live["webclient_start"] == start
        assert {f["code"] for f in live["findings"]} == set(codes), snapshot
        assert len(live["findings"]) == len(codes), snapshot
        assert live["discovery_auto_services"] == auto
        assert live["discovery_auto_count"] == len(auto)
        assert live["finding_count"] == len(codes)

    snap = _nd_snapshot({"WebClient": 2, "SSDPSRV": 2, "upnphost": 3,
                         "FDResPub": 4, "fdPHost": "bad"})
    live, py = _rust_and_python(snap, network_discovery_audit, "analyze_network_discovery")
    assert live == py
    assert live["status"] == "warn" and live["medium_count"] == 1 and live["low_count"] == 2
    assert live["ssdpsrv_start"] == 2 and live["upnphost_start"] == 3
    assert live["fdrespub_start"] == 4 and live["fdphost_start"] is None
    assert "只读体检" in live["note"]


def test_network_discovery_errors_collector_and_non_windows(monkeypatch):
    err = network_discovery_audit.analyze_network_discovery(
        {"ok": False, "error": "denied", "warnings": ["w"], "generated_at": 7.0})
    assert err["ok"] is False and err["error"] == "denied"
    assert err["findings"] == [] and err["warnings"] == ["w"]
    assert err["generated_at"] == 7.0
    empty_err = network_discovery_audit._analyze_python(
        {"ok": False, "error": "", "warnings": []})
    assert empty_err["error"] == "网络发现体检快照读取失败"
    bad_type = network_discovery_audit.analyze_network_discovery("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = network_discovery_audit.scan_network_discovery(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = network_discovery_audit.scan_network_discovery(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    fake = _FakeWinreg({
        ("HKLM", network_discovery_audit._SERVICES_KEY + r"\WebClient"): {"Start": 2},
        ("HKLM", network_discovery_audit._SERVICES_KEY + r"\SSDPSRV"): {"Start": 4},
        ("HKLM", network_discovery_audit._SERVICES_KEY + r"\upnphost"): {"Start": 3},
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = network_discovery_audit._collect_network_discovery()
    assert snap["ok"] is True
    assert snap["services"] == {"WebClient": 2, "SSDPSRV": 4, "upnphost": 3}
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = network_discovery_audit.analyze_network_discovery(snap)
    assert res["ok"] is True and res["status"] == "warn"
    assert [f["code"] for f in res["findings"]] == ["webclient_automatic"]

    with monkeypatch.context() as m:
        m.setattr(network_discovery_audit.os, "name", "posix")
        non_win = network_discovery_audit._collect_network_discovery()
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
    nr_src = (root / "dreamav/scan/name_resolution_audit.py").read_text(encoding="utf-8")
    nd_src = (root / "dreamav/scan/network_discovery_audit.py").read_text(encoding="utf-8")
    assert "name_resolution_audit" in nr_src and "def analyze_name_resolution(" in nr_src
    assert "network_discovery_audit" in nd_src and "def analyze_network_discovery(" in nd_src
    assert '"name_resolution_scan"' in server and '"network_discovery_scan"' in server
    for name in ("name_resolution_scan", "network_discovery_scan"):
        assert f"def {name}(" in api and f"def {name}(" in suite_src
    assert '"id": "name_resolution"' in suite_src and '"id": "network_discovery"' in suite_src
    for card in ("suite-nameresolution-card", "suite-networkdiscovery-card"):
        assert card in html and card in clarity
    for func in ("renderNameResolution", "scanNameResolution", "bindNameResolution",
                 "renderNetworkDiscovery", "scanNetworkDiscovery", "bindNetworkDiscovery"):
        assert f"function {func}(" in js
    assert "suite-nameresolution-scan" in html and "suite-nameresolution-scan" in js
    assert "suite-networkdiscovery-scan" in html and "suite-networkdiscovery-scan" in js
    assert "bindNameResolution();" in js and "bindNetworkDiscovery();" in js
    assert "api('name_resolution_scan')" in js and "api('network_discovery_scan')" in js

    monkeypatch.setattr(name_resolution_audit, "scan_name_resolution",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    monkeypatch.setattr(network_discovery_audit, "scan_network_discovery",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    suite = security_suite.SecuritySuite(tmp_path / "suite")
    ids = {item["id"] for item in suite.status()["checklist"]}
    assert "name_resolution" in ids and "network_discovery" in ids
    assert len(suite.status()["checklist"]) == 50
    assert suite.name_resolution_scan()["ok"] is True
    assert suite.network_discovery_scan()["ok"] is True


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

    def __init__(self, keys, subkeys=None):
        self.keys = keys
        self.subkeys = subkeys or {}
        self.opens = []

    def OpenKey(self, root, subkey, reserved, access):
        self.opens.append((root, subkey, access))
        if (root, subkey) in self.keys:
            return _FakeKey(self.keys[(root, subkey)])
        if (root, subkey) in self.subkeys:
            return _FakeKey({})
        raise FileNotFoundError(subkey)

    def QueryValueEx(self, handle, name):
        if name in handle.values:
            return handle.values[name], 1
        raise FileNotFoundError(name)

    def EnumKey(self, handle, index):
        names = self.subkeys.get(("HKLM", name_resolution_audit._NETBT_INTERFACES), [])
        if 0 <= index < len(names):
            return names[index]
        raise OSError("no more data")

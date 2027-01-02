"""Rust 化回归：1.15 批次（防火墙配置文件 + 远程访问服务）+ hosts 视图修复。"""
from __future__ import annotations

import sys
from pathlib import Path

from dreamav import rust_core
from dreamav.scan import (
    firewall_profile_audit,
    hosts_guard,
    remote_access_audit,
)

_NEW_TOOLS = {"firewall_profile_audit", "remote_access_audit"}


def _firewall_snapshot():
    return {
        "ok": True,
        "profiles": {
            "domain": {"local": {"EnableFirewall": 1, "DefaultInboundAction": 1,
                                 "DisableNotifications": 0}, "policy": {}},
            "private": {"local": {"EnableFirewall": 0}, "policy": {}},
            "public": {"local": {"EnableFirewall": 1, "DefaultInboundAction": 0,
                                 "DisableNotifications": 0},
                       "policy": {"DisableNotifications": 1}},
        },
        "warnings": ["fw warning"],
        "generated_at": 1700000000.0,
    }


def _remote_snapshot():
    return {
        "ok": True,
        "services": {
            "winrm": {"present": True, "start": 3},
            "remote_registry": {"present": True, "start": 4},
            "telnet": {"present": True, "start": 2},
            "sshd": {"present": True, "start": 2},
        },
        "wsman": {"accessible": True, "values": {
            "AllowUnencrypted": 1, "AuthBasic": "true"}},
        "warnings": ["ra warning"],
        "generated_at": 1700000000.0,
    }


def _tool_result(snapshot, analyzer):
    live = analyzer(snapshot)
    original = rust_core.tool_analyze
    rust_core.tool_analyze = lambda *a, **k: None
    try:
        py = analyzer(snapshot)
    finally:
        rust_core.tool_analyze = original
    return live, py


def test_batch_115_tools_registered_and_delegate(monkeypatch):
    info = rust_core.tools_info(refresh=True)
    assert info["tool_count"] == 39
    assert _NEW_TOOLS <= set(info["tools"])

    calls = []

    def fake(tool, snapshot):
        calls.append((tool, isinstance(snapshot, dict)))
        return {"ok": True, "__rust_sentinel__": tool}

    monkeypatch.setattr(rust_core, "tool_analyze", fake)
    r1 = firewall_profile_audit.analyze_firewall_profile(_firewall_snapshot())
    r2 = remote_access_audit.analyze_remote_access(_remote_snapshot())
    assert r1["__rust_sentinel__"] == "firewall_profile_audit"
    assert r2["__rust_sentinel__"] == "remote_access_audit"
    assert [c[0] for c in calls] == ["firewall_profile_audit", "remote_access_audit"]
    assert all(c[1] for c in calls)


def test_firewall_profile_cases_and_rust_python_parity():
    risk = _firewall_snapshot()
    live, py = _tool_result(risk, firewall_profile_audit.analyze_firewall_profile)
    assert live == py
    assert live["ok"] is True and live["status"] == "warn"
    assert live["high_count"] == 2 and live["low_count"] == 1
    assert [f["code"] for f in live["findings"]] == [
        "firewall_disabled_private",
        "firewall_inbound_allow_public",
        "firewall_notifications_disabled_public",
    ]
    rows = {row["profile"]: row for row in live["profiles"]}
    assert rows["domain"]["firewall_enabled"] == 1
    assert rows["private"]["firewall_enabled_source"] == "local"
    assert rows["public"]["notifications_disabled_source"] == "policy"

    # 组策略覆盖本地：策略禁用防火墙时高关注，且不再叠加通知告警；
    # 组策略启用时覆盖本地关闭，不误报。
    overridden, py2 = _tool_result({
        "ok": True,
        "profiles": {
            "domain": {"local": {"EnableFirewall": 1}, "policy": {"EnableFirewall": 0}},
            "private": {"local": {"EnableFirewall": 0}, "policy": {"EnableFirewall": 1}},
            "public": {"local": {"EnableFirewall": 1, "DisableNotifications": 1},
                       "policy": {"DefaultInboundAction": 0}},
        },
        "generated_at": 1.0,
    }, firewall_profile_audit.analyze_firewall_profile)
    assert overridden == py2
    assert {f["code"] for f in overridden["findings"]} == {
        "firewall_disabled_domain", "firewall_inbound_allow_public",
        "firewall_notifications_disabled_public",
    }
    assert overridden["profiles"][0]["firewall_enabled_source"] == "policy"
    assert overridden["profiles"][1]["firewall_enabled"] == 1

    # 全部未配置 / 显式安全值时不误报
    for snapshot in (
        {"ok": True, "generated_at": 1.0},
        {"ok": True, "profiles": {}, "generated_at": 1.0},
        {"ok": True, "profiles": {
            "domain": {"local": {"EnableFirewall": 1, "DefaultInboundAction": 1,
                                 "DisableNotifications": 0}},
            "private": {"local": {"EnableFirewall": 1, "DefaultInboundAction": 1,
                                  "DisableNotifications": 0}},
            "public": {"local": {"EnableFirewall": 1, "DefaultInboundAction": 1,
                                 "DisableNotifications": 0}},
        }, "generated_at": 1.0},
    ):
        clean, clean_py = _tool_result(snapshot, firewall_profile_audit.analyze_firewall_profile)
        assert clean == clean_py
        assert clean["ok"] is True and clean["status"] == "ok" and clean["findings"] == []


def test_firewall_profile_errors_and_collector(monkeypatch):
    err = firewall_profile_audit.analyze_firewall_profile(
        {"ok": False, "error": "denied", "warnings": ["w"]})
    assert err["ok"] is False and err["error"] == "denied"
    assert err["profiles"] == [] and err["findings"] == [] and err["warnings"] == ["w"]
    bad_type = firewall_profile_audit.analyze_firewall_profile("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = firewall_profile_audit.scan_firewall_profile(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = firewall_profile_audit.scan_firewall_profile(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    fake = _FakeWinreg({
        ("HKLM", firewall_profile_audit._LOCAL_BASE + r"\DomainProfile"): {
            "EnableFirewall": 1, "DefaultInboundAction": 1, "DisableNotifications": 0,
            "IgnoredValue": 9,
        },
        ("HKLM", firewall_profile_audit._LOCAL_BASE + r"\StandardProfile"): {
            "EnableFirewall": 0,
        },
        ("HKLM", firewall_profile_audit._POLICY_BASE + r"\PublicProfile"): {
            "EnableFirewall": 1, "DefaultInboundAction": 0,
        },
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = firewall_profile_audit._collect_firewall_profile()
    assert snap["ok"] is True
    assert snap["profiles"]["domain"]["local"]["EnableFirewall"] == 1
    assert snap["profiles"]["domain"]["local"]["AllowLocalIpsecPolicyMerge"] is None
    assert "IgnoredValue" not in snap["profiles"]["domain"]["local"]
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = firewall_profile_audit.analyze_firewall_profile(snap)
    assert {f["code"] for f in res["findings"]} == {
        "firewall_disabled_private", "firewall_inbound_allow_public",
    }


def test_remote_access_cases_and_rust_python_parity():
    risk = _remote_snapshot()
    live, py = _tool_result(risk, remote_access_audit.analyze_remote_access)
    assert live == py
    assert live["ok"] is True and live["status"] == "warn"
    assert live["winrm_start_label"] == "手动"
    assert live["telnet_start_label"] == "自动"
    assert live["winrm_allow_unencrypted"] is True and live["winrm_basic_auth"] is True
    assert live["high_count"] == 2 and live["medium_count"] == 2 and live["low_count"] == 1
    assert [f["code"] for f in live["findings"]] == [
        "telnet_service_enabled", "winrm_allow_unencrypted",
        "sshd_auto_start", "winrm_basic_auth", "winrm_manual_start",
    ]

    # WSMan 不可访问或未配置不告警；禁用服务正常；手动/自动正确分级
    for snapshot, expected in (
        ({"ok": True, "generated_at": 1.0}, []),
        ({"ok": True, "services": {
            "winrm": {"present": True, "start": 4},
            "remote_registry": {"present": True, "start": 4},
            "telnet": {"present": False, "start": None},
            "sshd": {"present": True, "start": 4},
        }, "wsman": {"accessible": False, "values": {"AllowUnencrypted": True}},
          "generated_at": 1.0}, []),
        ({"ok": True, "services": {
            "remote_registry": {"present": True, "start": 3},
            "sshd": {"present": True, "start": 3},
        }, "wsman": {"accessible": True,
                     "values": {"AllowUnencrypted": "false", "AuthBasic": "off"}},
          "generated_at": 1.0},
         ["remote_registry_manual_start", "sshd_manual_start"]),
        ({"ok": True, "services": {
            "winrm": {"present": True, "start": 2},
            "remote_registry": {"present": True, "start": 1},
        }, "wsman": {"accessible": True, "values": {"AuthBasic": 1}},
          "generated_at": 1.0},
         ["remote_registry_enabled", "winrm_basic_auth",
          "winrm_remote_service_enabled"]),
        ({"ok": True, "services": {"telnet": {"present": True, "start": None}},
          "generated_at": 1.0}, ["telnet_service_enabled"]),
    ):
        res, res_py = _tool_result(snapshot, remote_access_audit.analyze_remote_access)
        assert res == res_py
        assert [f["code"] for f in res["findings"]] == expected


def test_remote_access_errors_and_collector(monkeypatch):
    err = remote_access_audit.analyze_remote_access(
        {"ok": False, "error": "denied", "warnings": ["w"]})
    assert err["ok"] is False and err["error"] == "denied"
    assert err["winrm_present"] is False and err["findings"] == []
    bad_type = remote_access_audit.analyze_remote_access("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = remote_access_audit.scan_remote_access(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = remote_access_audit.scan_remote_access(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    fake = _FakeWinreg({
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\WinRM"): {"Start": 3},
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\RemoteRegistry"): {"Start": 4},
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\sshd"): {"Start": 2},
        ("HKLM", remote_access_audit._WSMAN_KEY): {"AllowUnencrypted": 0},
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = remote_access_audit._collect_remote_access()
    assert snap["ok"] is True
    assert snap["services"]["winrm"] == {"present": True, "start": 3}
    assert snap["services"]["telnet"] == {"present": False, "start": None}
    assert snap["wsman"] == {"accessible": True,
                             "values": {"AllowUnencrypted": 0, "AuthBasic": None}}
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = remote_access_audit.analyze_remote_access(snap)
    assert {f["code"] for f in res["findings"]} == {
        "winrm_manual_start", "sshd_auto_start",
    }

    with monkeypatch.context() as m:
        m.setattr(remote_access_audit.os, "name", "posix")
        non_win = remote_access_audit._collect_remote_access()
    assert non_win["ok"] is False and "Windows" in non_win["error"]


def test_hosts_guard_database_path_uses_64bit_view(monkeypatch):
    fake = _FakeWinreg({
        ("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"): {
            "DataBasePath": r"%SystemRoot%\System32\drivers\etc",
        },
    })
    with monkeypatch.context() as m:
        m.setattr(hosts_guard, "winreg", fake)
        m.setattr(hosts_guard.os, "name", "nt")
        value = hosts_guard._read_database_path()
    assert value == r"%SystemRoot%\System32\drivers\etc"
    assert fake.opens and all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)


def test_new_tools_static_wiring_and_suite(tmp_path, monkeypatch):
    from dreamav.guard import security_suite

    root = Path(__file__).resolve().parents[1]
    server = (root / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    api = (root / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    suite_src = (root / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (root / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    clarity = (root / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    for action in ("firewall_profile_scan", "remote_access_scan"):
        assert f'"{action}"' in server
        assert f"def {action}(" in api and f"def {action}(" in suite_src
    assert '"id": "firewall_profile"' in suite_src and '"id": "remote_access"' in suite_src
    for card in ("suite-firewallprofile-card", "suite-remoteaccess-card"):
        assert card in html and card in clarity
    for func in ("renderFirewallProfile", "scanFirewallProfile", "bindFirewallProfile",
                 "renderRemoteAccess", "scanRemoteAccess", "bindRemoteAccess"):
        assert f"function {func}(" in js
    assert "suite-firewallprofile-scan" in html and "suite-firewallprofile-scan" in js
    assert "suite-remoteaccess-scan" in html and "suite-remoteaccess-scan" in js
    assert "bindFirewallProfile();" in js and "bindRemoteAccess();" in js
    assert "api('firewall_profile_scan')" in js and "api('remote_access_scan')" in js

    monkeypatch.setattr(firewall_profile_audit, "scan_firewall_profile",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    monkeypatch.setattr(remote_access_audit, "scan_remote_access",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    suite = security_suite.SecuritySuite(tmp_path / "suite")
    ids = {item["id"] for item in suite.status()["checklist"]}
    assert {"firewall_profile", "remote_access"} <= ids
    assert suite.firewall_profile_scan()["ok"] is True
    assert suite.remote_access_scan()["ok"] is True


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

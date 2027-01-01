"""0.74.0 网络配置变更记录与变更者归因测试。"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from dreamav.scan import network_change_log as ncl


def _uw_path(name: str = "evil.dll") -> str:
    base = os.environ.get("LOCALAPPDATA") or r"C:\Users\Public"
    return os.path.join(base, "DreamAVTestVendor", name)


def _system_path(*parts: str) -> str:
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(root, *parts)


def _proxy(enable: int = 0, server: str = "", pac: str = "", auto: str = "", override: str = "") -> dict:
    return {"kind": "proxy", "proxy_enable": enable, "proxy_server": server,
            "auto_config_url": pac, "auto_detect": auto, "proxy_override": override,
            "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"}


def _lsp(dll: str | None = None, entries: tuple[str, ...] = ("000000000001",),
         names: tuple[str, ...] = ("MSAFD Tcpip",), catalog: str = "Catalog_Entries") -> dict:
    return {"kind": "lsp", "dll": dll or _system_path("System32", "mswsock.dll"),
            "entries": list(entries), "protocol_names": list(names), "catalog": catalog}


def _records(proxy: dict | None = None, lsps: list[dict] | None = None) -> list[dict]:
    return [proxy or _proxy(), *(lsps if lsps is not None else [_lsp()])]


def test_diff_proxy_and_pac_changes() -> None:
    prev = ncl.build_network_snapshot(_records(_proxy(0, "127.0.0.1:26561")), include_system_extras=False)
    external = _proxy(1, "proxy.example.com:8080", "http://pac.example.com/proxy.pac")
    curr = ncl.build_network_snapshot(_records(external), include_system_extras=False)
    changes = ncl.diff_snapshots(prev, curr)
    by_field = {row["field"]: row for row in changes}
    assert set(by_field) >= {"ProxyEnable", "ProxyServer", "AutoConfigURL"}
    assert by_field["ProxyEnable"]["category"] == "proxy"
    assert by_field["AutoConfigURL"]["category"] == "pac"
    assert by_field["AutoConfigURL"]["severity"] == "high"
    assert "→" in by_field["AutoConfigURL"]["summary"]

    local_pac = _proxy(0, "", "http://127.0.0.1:8080/proxy.pac")
    changes_local = ncl.diff_snapshots(prev, ncl.build_network_snapshot(_records(local_pac), include_system_extras=False))
    assert {row["field"]: row["severity"] for row in changes_local}["AutoConfigURL"] == "medium"

    disabled = _proxy(0, "", "")
    changes_off = ncl.diff_snapshots(curr, ncl.build_network_snapshot(_records(disabled), include_system_extras=False))
    fields = {row["field"]: row["severity"] for row in changes_off}
    assert fields["ProxyEnable"] == "low" and fields["AutoConfigURL"] == "low"

    socks = _proxy(1, "socks=127.0.0.1:1080")
    changes_socks = ncl.diff_snapshots(ncl.build_network_snapshot(_records(_proxy()), include_system_extras=False),
                                       ncl.build_network_snapshot(_records(socks), include_system_extras=False))
    assert {row["field"]: row["severity"] for row in changes_socks}["ProxyServer"] == "medium"
    assert ncl.diff_snapshots(curr, curr) == []


def test_diff_lsp_and_system_extras() -> None:
    base = ncl.build_network_snapshot(_records(_proxy(), [_lsp()]), include_system_extras=False)
    added = ncl.build_network_snapshot(
        _records(_proxy(), [_lsp(), _lsp(_uw_path("evil.dll"), ("000000000002",), ("Evil",))]),
        include_system_extras=False)
    changes = ncl.diff_snapshots(base, added)
    assert len(changes) == 1 and changes[0]["field"] == "lsp.added"
    assert changes[0]["severity"] == "critical" and "lsp" == changes[0]["category"]

    modified = ncl.build_network_snapshot(
        _records(_proxy(), [_lsp(entries=("000000000001", "000000000009"))]),
        include_system_extras=False)
    mod_changes = ncl.diff_snapshots(base, modified)
    assert mod_changes[0]["field"] == "lsp.modified" and "entries" in mod_changes[0]["new"]

    removed = ncl.build_network_snapshot(_records(_proxy(), []), include_system_extras=False)
    rem_changes = ncl.diff_snapshots(base, removed)
    assert rem_changes[0]["field"] == "lsp.removed" and rem_changes[0]["severity"] == "low"

    extras1 = {"dns": {"{IF1}": {"NameServer": "1.1.1.1"}}, "winhttp_hash": "aaa",
               "hosts": {"path": r"C:\Windows\System32\drivers\etc\hosts", "exists": True, "sha256": "old", "size": 10}}
    extras2 = {"dns": {"{IF1}": {"NameServer": "8.8.8.8"}}, "winhttp_hash": "bbb",
               "hosts": {"path": r"C:\Windows\System32\drivers\etc\hosts", "exists": True, "sha256": "new", "size": 20}}
    e1 = ncl.build_network_snapshot(_records(), include_system_extras=False, extras=extras1)
    e2 = ncl.build_network_snapshot(_records(), include_system_extras=False, extras=extras2)
    ex_changes = ncl.diff_snapshots(e1, e2)
    assert {row["category"] for row in ex_changes} == {"dns", "winhttp_proxy", "hosts_file"}
    assert all(row["severity"] == "medium" for row in ex_changes)


def test_record_snapshot_persists_history_and_recovers_corrupt_file(tmp_path: Path) -> None:
    store = tmp_path / "network_config_history.json"
    t0 = datetime(2026, 12, 31, 1, 0, 0, tzinfo=timezone.utc)
    base = _records(_proxy(0, "127.0.0.1:26561"), [_lsp()])

    first = ncl.record_network_snapshot(store, records=base, include_system_extras=False,
                                         lookup_actor=False, now=t0)
    assert first["ok"] is True and first["initialized"] is True
    assert first["changed"] is False and first["history_count"] == 0 and first["entry"] is None
    assert store.exists()

    same = ncl.record_network_snapshot(store, records=base, include_system_extras=False,
                                        lookup_actor=False, now=t0 + timedelta(minutes=1))
    assert same["initialized"] is False and same["changed"] is False
    assert ncl.network_change_history(store)["total"] == 0

    changed_records = _records(
        _proxy(1, "proxy.example.com:8080", "http://pac.example.com/proxy.pac"),
        [_lsp(), _lsp(_uw_path("evil.dll"), ("000000000002",), ("Evil",))])
    t1 = t0 + timedelta(minutes=5)
    second = ncl.record_network_snapshot(store, records=changed_records, include_system_extras=False,
                                          lookup_actor=False, now=t1)
    assert second["changed"] is True and second["changes_count"] >= 3
    entry = second["entry"]
    assert entry is not None and entry["risk_severity"] == "critical"
    assert entry["changed_by"]["attributed"] is False
    assert entry["changed_by"]["display"] == "未归因"
    assert "Security 4657" in entry["changed_by"]["note"]
    assert entry["observed_by"]
    assert entry["window_start"].startswith("2026-12-31T01:01:00")
    assert entry["detected_at"].startswith("2026-12-31T01:05:00")
    assert second["history_count"] == 1
    fields = {c["field"] for c in entry["changes"]}
    assert {"ProxyEnable", "AutoConfigURL", "lsp.added"} <= fields

    history = ncl.network_change_history(store)
    assert history["ok"] is True and history["total"] == 1 and history["initialized"] is True
    assert history["items"][0]["id"] == entry["id"]

    same2 = ncl.record_network_snapshot(store, records=changed_records, include_system_extras=False,
                                         lookup_actor=False, now=t1 + timedelta(minutes=1))
    assert same2["changed"] is False and ncl.network_change_history(store)["total"] == 1

    store.write_text("{not-json", encoding="utf-8")
    bad = ncl.network_change_history(store)
    assert bad["ok"] is True and bad["initialized"] is False and "无法读取" in bad["warning"]
    recovered = ncl.record_network_snapshot(store, records=base, include_system_extras=False,
                                             lookup_actor=False, now=t1 + timedelta(minutes=2))
    assert recovered["ok"] is True and recovered["initialized"] is True
    assert "重新建立基线" in recovered.get("warning", "")


def test_attribution_from_registry_audit_events(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = tmp_path / "history.json"
    t0 = datetime(2026, 12, 31, 2, 0, 0, tzinfo=timezone.utc)
    ncl.record_network_snapshot(store, records=_records(_proxy(0, "")), include_system_extras=False,
                                 lookup_actor=False, now=t0)
    fake_events = [{
        "source": "security_4657", "event_id": "4657", "time": "2026-12-31T02:04:00.000Z",
        "target": r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings",
        "value_name": "ProxyEnable", "old_value": "0", "new_value": "1",
        "account": r"CORP\alice", "process": r"C:\Tools\setproxy.exe", "pid": "0x1a2b",
    }]
    seen_windows: list[tuple[datetime, datetime]] = []

    def fake_collect(since: datetime, until: datetime) -> list[dict]:
        seen_windows.append((since, until))
        return fake_events

    monkeypatch.setattr(ncl, "collect_registry_audit_events", fake_collect)
    t1 = t0 + timedelta(minutes=5)
    result = ncl.record_network_snapshot(
        store, records=_records(_proxy(1, "127.0.0.1:26561")),
        include_system_extras=False, lookup_actor=True, now=t1)
    assert result["changed"] is True
    changed_by = result["entry"]["changed_by"]
    assert changed_by["attributed"] is True
    assert changed_by["accounts"] == [r"CORP\alice"]
    assert changed_by["processes"] == [r"C:\Tools\setproxy.exe"]
    assert changed_by["source"] == "security_4657"
    assert "CORP\\alice" in changed_by["display"] and "setproxy.exe" in changed_by["display"]
    assert changed_by["actors"][0]["value_name"] == "ProxyEnable"
    assert seen_windows and seen_windows[0][0] == t0

    # 不匹配当前变更字段/位置的事件不会被硬套到变更者上
    unmatched = [dict(fake_events[0], target=r"\REGISTRY\MACHINE\SYSTEM\OtherKey", value_name="OtherValue")]
    monkeypatch.setattr(ncl, "collect_registry_audit_events", lambda *_: unmatched)
    t2 = t1 + timedelta(minutes=5)
    result2 = ncl.record_network_snapshot(
        store, records=_records(_proxy(0, "")), include_system_extras=False,
        lookup_actor=True, now=t2)
    assert result2["changed"] is True and result2["entry"]["changed_by"]["attributed"] is False


def test_parse_audit_events_security_4657_and_sysmon_13() -> None:
    security_xml = """<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>4657</EventID><TimeCreated SystemTime="2026-12-31T02:04:00.000Z"/></System>
      <EventData>
        <Data Name="ObjectName">\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings</Data>
        <Data Name="ObjectValueName">AutoConfigURL</Data>
        <Data Name="OldValue"></Data><Data Name="NewValue">http://pac.example.com/a.pac</Data>
        <Data Name="ProcessId">0x1234</Data><Data Name="ProcessName">C:\\Windows\\System32\\rundll32.exe</Data>
        <Data Name="SubjectUserName">bob</Data><Data Name="SubjectDomainName">CORP</Data>
      </EventData></Event></Events>"""
    sec = ncl.parse_audit_events(security_xml, "security_4657")
    assert len(sec) == 1
    assert sec[0]["source"] == "security_4657" and sec[0]["value_name"] == "AutoConfigURL"
    assert sec[0]["account"] == r"CORP\bob" and sec[0]["process"].endswith("rundll32.exe")
    assert sec[0]["new_value"] == "http://pac.example.com/a.pac"

    sysmon_xml = """<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>13</EventID><TimeCreated SystemTime="2026-12-31T02:05:00.000Z"/></System>
      <EventData>
        <Data Name="ProcessId">4321</Data><Data Name="Image">C:\\Users\\Public\\tool.exe</Data>
        <Data Name="TargetObject">HKLM\\System\\CurrentControlSet\\Services\\WinSock2\\Parameters\\Protocol_Catalog9\\Catalog_Entries\\000000000002\\PackedCatalogItem</Data>
        <Data Name="Details">binary-data</Data><Data Name="User">NT AUTHORITY\\SYSTEM</Data>
      </EventData></Event></Events>"""
    sysmon = ncl.parse_audit_events(sysmon_xml, "sysmon_13")
    assert len(sysmon) == 1 and sysmon[0]["value_name"] == "PackedCatalogItem"
    assert sysmon[0]["account"] == r"NT AUTHORITY\SYSTEM" and sysmon[0]["process"].endswith("tool.exe")
    assert sysmon[0]["new_value"] == "binary-data"
    assert ncl.parse_audit_events("not xml", "security_4657") == []
    assert ncl.parse_audit_events("<Events/>", "security_4657") == []


def test_match_events_to_changes_filters_fields_and_handles_lsp() -> None:
    changes = [
        {"category": "pac", "field": "AutoConfigURL"},
        {"category": "lsp", "field": "lsp.added"},
    ]
    events = [
        {"source": "security_4657", "time": "t1", "account": "u1", "process": "p1", "pid": "1",
         "target": r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings",
         "value_name": "ProxyEnable"},
        {"source": "security_4657", "time": "t2", "account": "u2", "process": "p2", "pid": "2",
         "target": r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings",
         "value_name": "AutoConfigURL"},
        {"source": "sysmon_13", "time": "t3", "account": "u3", "process": "p3", "pid": "3",
         "target": r"HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries\000000000002\PackedCatalogItem",
         "value_name": "PackedCatalogItem"},
    ]
    matched = ncl.match_events_to_changes(events, changes)
    assert [e["account"] for e in matched] == ["u2", "u3"]
    summary = ncl.summarize_changed_by(matched)
    assert summary["attributed"] is True
    assert set(summary["accounts"]) == {"u2", "u3"}
    assert "Windows 安全日志 4657" in summary["source_label"] and "Sysmon" in summary["source_label"]
    assert ncl.summarize_changed_by([])["attributed"] is False


def test_network_change_api_cli_whitelist_and_ui(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                   capsys: pytest.CaptureFixture[str]) -> None:
    from dreamav.cli import __main__ as cli
    from dreamav.gui_web import server
    from dreamav.gui_web.api import WebApi
    from dreamav.scan import net_config_guard

    store = tmp_path / "api_history.json"
    state = {"records": _records(_proxy(0, "127.0.0.1:26561"), [_lsp()])}
    monkeypatch.setattr(ncl, "default_store_path", lambda: store)
    monkeypatch.setattr(ncl, "collect_registry_audit_events", lambda *_: [])
    monkeypatch.setattr(ncl, "_read_dns_registry", lambda: {})
    monkeypatch.setattr(ncl, "_read_winhttp_hash", lambda: "")
    monkeypatch.setattr(ncl, "_read_hosts_info", lambda: {"path": "", "exists": False, "sha256": "", "size": 0})
    monkeypatch.setattr(net_config_guard, "enumerate_network_settings", lambda: state["records"])

    assert "network_change_history" in server._ALLOWED
    api = WebApi()
    first = api.network_config_audit(limit=10, record=True)
    assert first["ok"] is True and first["change_record"]["ok"] is True
    assert first["change_record"]["initialized"] is True
    assert api.network_change_history()["total"] == 0

    state["records"] = _records(_proxy(1, "proxy.example.com:8080", "http://pac.example.com/p.pac"), [_lsp()])
    second = api.network_config_audit(limit=10, record=True)
    assert second["change_record"]["changed"] is True
    assert second["change_record"]["entry"]["changed_by"]["attributed"] is False
    history = api.network_change_history(limit=5)
    assert history["ok"] is True and history["total"] == 1 and history["items"][0]["changes"]

    parser = cli.build_parser()
    args = parser.parse_args(["net-config-audit", "--record", "--all", "--json", "--limit", "5"])
    assert args.func is cli.cmd_net_config_audit and args.record is True and args.limit == 5
    hargs = parser.parse_args(["net-config-history", "--json", "--limit", "3"])
    assert hargs.func is cli.cmd_net_config_history and hargs.limit == 3
    assert cli.cmd_net_config_audit(SimpleNamespace(limit=10, all=True, json=True, record=True)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["change_record"]["ok"] is True
    assert cli.cmd_net_config_history(SimpleNamespace(limit=10, json=True)) == 0
    hist_payload = json.loads(capsys.readouterr().out)
    assert hist_payload["ok"] is True and "items" in hist_payload

    root = Path(__file__).resolve().parents[1] / "dreamav" / "gui_web" / "webui"
    html = (root / "index.html").read_text(encoding="utf-8")
    app = (root / "app.js").read_text(encoding="utf-8")
    for token in ('id="netcfg-history-refresh"', 'id="netcfg-history-list"', 'id="netcfg-history-badge"'):
        assert token in html
    for token in ("callApi('network_config_audit', 200, false, true)",
                  "callApi('network_change_history'", "function loadNetcfgHistory",
                  "function renderNetcfgHistory", "netcfg-history-refresh", "未归因"):
        assert token in app

"""0.77.0 启动项风险巡检、浏览器策略/扩展巡检、代理环境变量审计与网关 ARP 留痕。"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from dreamav.scan import (
    browser_guard,
    net_config_guard,
    network_change_log,
    startup_risk_guard,
)

ROOT = Path(__file__).resolve().parents[1]


def _run_key(name: str, value: str, **extra):
    record = {"kind": "run_key", "name": name, "value": value,
              "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"}
    record.update(extra)
    return record


def test_startup_risk_script_host_encoded_and_hidden_rules() -> None:
    profile = os.environ.get("APPDATA") or r"C:\Users\Test\AppData\Roaming"
    user_vbs = os.path.join(profile, "DSH-Autostart", "start.vbs")
    high = startup_risk_guard.analyze_startup_record(_run_key(
        "DSH", f'"C:\\Windows\\System32\\wscript.exe" //B //Nologo "{user_vbs}"'))
    assert high["severity"] == "high"
    assert "suspicious_startup_script_host" in high["issues"]
    assert high["risky"] is True

    critical = startup_risk_guard.analyze_startup_record(_run_key(
        "PS", "powershell.exe -NoProfile -EncodedCommand SQBFAFgA"))
    assert critical["severity"] == "critical"
    assert "suspicious_startup_encoded_command" in critical["issues"]

    hidden = startup_risk_guard.analyze_startup_record(_run_key(
        "Hidden", f'"powershell.exe" -WindowStyle Hidden -File "{user_vbs}"', exists=True))
    assert hidden["severity"] == "high"
    assert "suspicious_startup_script_host" in hidden["issues"]

    # 普通程序自带 --hidden 参数（如迷雾通）不应被当成隐藏窗口命令。
    benign_hidden = startup_risk_guard.analyze_startup_record(_run_key(
        "Geph", r'"C:\Program Files (x86)\Geph\gephgui-wry.exe" --hidden', exists=True))
    assert benign_hidden["severity"] == "none"
    assert benign_hidden["risky"] is False


def test_startup_risk_staging_remote_script_folder_and_broken() -> None:
    temp = os.environ.get("TEMP") or r"C:\Users\Test\AppData\Local\Temp"
    staged = startup_risk_guard.analyze_startup_record(_run_key(
        "Drop", f'"{os.path.join(temp, "drop.exe")}"', exists=True))
    assert staged["severity"] == "high"
    assert "startup_staging_path" in staged["issues"]

    remote = startup_risk_guard.analyze_startup_record(_run_key(
        "Remote", "https://evil.example/payload.exe"))
    assert remote["severity"] == "high"
    assert "remote_startup_target" in remote["issues"]

    folder = startup_risk_guard.analyze_startup_record({
        "kind": "startup_folder", "name": "run.vbs",
        "value": r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\run.vbs",
        "location": r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
        "target": r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\run.vbs",
        "arguments": "", "resolved": True, "exists": True,
    })
    assert folder["severity"] == "high"
    assert "script_startup_file" in folder["issues"]

    broken = startup_risk_guard.analyze_startup_record(_run_key(
        "Gone", r"C:\Users\Test\AppData\Roaming\gone.exe", exists=False))
    assert broken["severity"] == "invalid" and broken["invalid"] is True
    assert broken["risky"] is False

    normal = startup_risk_guard.analyze_startup_record(_run_key(
        "Normal", r'"C:\Program Files\App\app.exe" --startup', exists=True))
    assert normal["severity"] == "none"

    unqualified = startup_risk_guard.analyze_startup_record(_run_key("Plain", "not-a-path"))
    assert unqualified["severity"] == "low"
    assert "unqualified_startup_target" in unqualified["issues"]
    assert unqualified["risky"] is False

    empty = startup_risk_guard.analyze_startup_record({"kind": "run_key", "name": "", "value": ""})
    assert empty["severity"] == "invalid"

    shell = startup_risk_guard.analyze_startup_record(_run_key(
        "Shell", f'cmd.exe /c "{os.path.join(os.environ.get("APPDATA") or temp, "run.bat")}"'))
    assert shell["severity"] == "high"


def test_startup_audit_filters_and_counts() -> None:
    records = [
        _run_key("Normal", r'"C:\Program Files\App\app.exe"', exists=True),
        _run_key("Gone", r"C:\Users\Test\AppData\Roaming\gone.exe", exists=False),
        _run_key("PS", "powershell.exe -EncodedCommand SQBFAFgA"),
    ]
    data = startup_risk_guard.audit_startup_items(records=records)
    assert data["ok"] is True
    assert data["total"] == 3
    assert data["risky_count"] == 1
    assert data["invalid_count"] == 1
    assert data["clean_count"] == 1
    assert [item["name"] for item in data["items"]] == ["PS", "Gone"]
    assert data["run_key_count"] == 3 and data["startup_folder_count"] == 0

    full = startup_risk_guard.audit_startup_items(records=records, include_clean=True)
    assert [item["name"] for item in full["items"]] == ["PS", "Gone", "Normal"]


def test_browser_policy_analysis() -> None:
    clean = browser_guard.analyze_browser_policy({
        "kind": "browser_policy", "browser": "Edge", "values": {}, "subkeys": {},
        "location": "未配置 Edge 策略注册表",
    })
    assert clean["severity"] == "none" and clean["risky"] is False

    homepage = browser_guard.analyze_browser_policy({
        "kind": "browser_policy", "browser": "Chrome",
        "values": {"HomepageLocation": "https://evil.example"},
    })
    assert homepage["severity"] == "medium"
    assert "browser_policy_homepage" in homepage["issues"]

    forced_ext = browser_guard.analyze_browser_policy({
        "kind": "browser_policy", "browser": "Edge",
        "values": {}, "subkeys": {"ExtensionInstallForcelist": [
            "abcdef;https://updates.evil.example/crx",
        ]},
    })
    assert forced_ext["severity"] == "high"
    assert "browser_policy_force_extension_external" in forced_ext["issues"]

    official = browser_guard.analyze_browser_policy({
        "kind": "browser_policy", "browser": "Edge",
        "values": {}, "subkeys": {"ExtensionInstallForcelist": [
            "abcdef;https://edge.microsoft.com/extensionwebstorebase/v1/crx",
        ]},
    })
    assert official["severity"] == "medium"
    assert "browser_policy_force_extension" in official["issues"]

    proxy = browser_guard.analyze_browser_policy({
        "kind": "browser_policy", "browser": "Chrome",
        "values": {"ProxyMode": "fixed_servers", "ProxyServer": "10.0.0.9:8080"},
    })
    assert proxy["severity"] == "high"
    assert "browser_policy_proxy" in proxy["issues"]

    doh = browser_guard.analyze_browser_policy({
        "kind": "browser_policy", "browser": "Chrome",
        "values": {"DnsOverHttpsMode": "secure", "DnsOverHttpsTemplates": "https://dns.example/dns-query"},
    })
    assert doh["severity"] == "medium"
    assert "browser_policy_doh" in doh["issues"]

    empty = browser_guard.analyze_browser_policy({"kind": "browser_policy"})
    assert empty["severity"] == "invalid" and empty["invalid"] is True


def test_browser_extension_analysis() -> None:
    official = browser_guard.analyze_browser_extension({
        "kind": "browser_extension", "browser": "Edge", "extension_id": "abc", "name": "Tampermonkey",
        "version": "5.5.1", "update_url": "https://edge.microsoft.com/extensionwebstorebase/v1/crx",
        "path": "abc_0", "location": 1, "state": 1, "profile": "Default",
        "location_path": r"C:\Users\Test\AppData\Local\Microsoft\Edge\User Data\Default\Preferences",
    })
    assert official["severity"] == "none" and official["risky"] is False

    external = browser_guard.analyze_browser_extension({
        "kind": "browser_extension", "browser": "Chrome", "extension_id": "ext1", "name": "Hijack",
        "update_url": "https://updates.evil.example/ext/crx", "location": 1, "state": 1,
    })
    assert external["severity"] == "high"
    assert "browser_extension_external_update" in external["issues"]

    unpacked = browser_guard.analyze_browser_extension({
        "kind": "browser_extension", "browser": "Chrome", "extension_id": "ext2", "name": "DevExt",
        "path": r"C:\Users\Test\Downloads\ext", "location": 4, "state": 1,
    })
    assert unpacked["severity"] == "medium"
    assert "browser_extension_unpacked" in unpacked["issues"]

    remote = browser_guard.analyze_browser_extension({
        "kind": "browser_extension", "browser": "Edge", "extension_id": "ext3", "name": "RemoteExt",
        "path": r"\\fileserver\share\ext", "location": 4, "state": 1,
    })
    assert remote["severity"] == "high"
    assert "browser_extension_remote_path" in remote["issues"]

    disabled = browser_guard.analyze_browser_extension({
        "kind": "browser_extension", "browser": "Chrome", "extension_id": "ext4", "name": "Disabled",
        "update_url": "https://updates.evil.example/ext", "state": 0, "location": 4,
    })
    assert disabled["severity"] == "none" and disabled["risky"] is False

    invalid = browser_guard.analyze_browser_extension({"kind": "browser_extension"})
    assert invalid["severity"] == "invalid"

    unknown = browser_guard.analyze_browser_record({"kind": "mystery"})
    assert unknown["severity"] == "invalid"


def test_browser_audit_counts_and_limit() -> None:
    records = [
        {"kind": "browser_policy", "browser": "Edge", "values": {}, "subkeys": {}},
        {"kind": "browser_policy", "browser": "Chrome",
         "values": {"HomepageLocation": "https://evil.example"}},
        {"kind": "browser_extension", "browser": "Edge", "extension_id": "abc", "name": "Good",
         "update_url": "https://edge.microsoft.com/extensionwebstorebase/v1/crx", "location": 1, "state": 1},
        {"kind": "browser_extension", "browser": "Chrome", "extension_id": "bad", "name": "Bad",
         "update_url": "https://updates.evil.example/x", "location": 1, "state": 1},
    ]
    data = browser_guard.audit_browser_settings(records=records)
    assert data["ok"] is True
    assert data["total"] == 4
    assert data["policy_count"] == 2 and data["extension_count"] == 2
    assert data["risky_count"] == 2
    assert data["clean_count"] == 2
    assert [item["name"] for item in data["items"]] == ["Bad", "Chrome"]

    limited = browser_guard.audit_browser_settings(records=records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True


def test_proxy_env_analysis_and_enumeration() -> None:
    clean = net_config_guard.analyze_proxy_env({"kind": "proxy_env", "entries": []})
    assert clean["severity"] == "none" and clean["risky"] is False

    local = net_config_guard.analyze_proxy_env({
        "kind": "proxy_env", "entries": [{"scope": "user", "name": "HTTP_PROXY", "value": "http://127.0.0.1:7890"}],
    })
    assert local["severity"] == "low" and "env_proxy_local" in local["issues"]
    assert local["risky"] is False

    socks = net_config_guard.analyze_proxy_env({
        "kind": "proxy_env", "entries": [{"scope": "user", "name": "ALL_PROXY", "value": "socks5://127.0.0.1:1080"}],
    })
    assert socks["severity"] == "medium" and "env_proxy_socks" in socks["issues"]

    external = net_config_guard.analyze_proxy_env({
        "kind": "proxy_env", "entries": [{"scope": "machine", "name": "HTTPS_PROXY", "value": "http://proxy.example.com:8080"}],
    })
    assert external["severity"] == "medium" and "env_proxy_external" in external["issues"]

    private = net_config_guard.analyze_proxy_env({
        "kind": "proxy_env", "entries": [{"scope": "user", "name": "HTTP_PROXY", "value": "10.0.0.5:3128"}],
    })
    assert private["severity"] == "medium" and "env_proxy_private" in private["issues"]

    malformed = net_config_guard.analyze_proxy_env({
        "kind": "proxy_env", "entries": [{"scope": "user", "name": "HTTP_PROXY", "value": "http://"}],
    })
    assert malformed["severity"] == "medium" and "env_proxy_malformed" in malformed["issues"]

    # 非代理环境变量即使混入也应忽略，避免误报。
    ignored = net_config_guard.analyze_proxy_env({
        "kind": "proxy_env", "values": {"FOO": "http://proxy.example.com:8080", "NO_PROXY": "localhost"},
    })
    assert ignored["severity"] == "none"

    if os.name == "nt":
        records = net_config_guard.enumerate_network_settings()
        kinds = [row.get("kind") for row in records]
        assert "proxy_env" in kinds
        assert kinds.count("proxy_env") == 1


def test_gateway_arp_snapshot_and_diff(tmp_path=None) -> None:
    snap = network_change_log.build_network_snapshot(
        records=[], include_system_extras=False,
        extras={"gateway_arp": [{
            "interface_index": "7", "interface_alias": "Ethernet",
            "gateway": "192.168.1.1", "mac": "AA-BB-CC-DD-EE-01",
        }]},
    )
    assert snap["gateway_arp"][0]["mac"] == "AA-BB-CC-DD-EE-01"

    prev = [{"interface_index": "7", "interface_alias": "Ethernet",
             "gateway": "192.168.1.1", "mac": "AA-BB-CC-DD-EE-01"}]
    changed = [{"interface_index": "7", "interface_alias": "Ethernet",
                "gateway": "192.168.1.1", "mac": "AA-BB-CC-DD-EE-02"}]
    diff = network_change_log._diff_gateway_arp(prev, changed)
    assert len(diff) == 1
    assert diff[0]["category"] == "gateway_arp" and diff[0]["severity"] == "high"
    assert "ARP 欺骗" in diff[0]["reason"]

    added = network_change_log._diff_gateway_arp(
        [], [{"interface_index": "8", "interface_alias": "WLAN",
              "gateway": "10.0.0.1", "mac": "11-22-33-44-55-66"}])
    assert added[0]["severity"] == "low"
    removed = network_change_log._diff_gateway_arp(prev, [])
    assert removed[0]["severity"] == "low"
    assert network_change_log._diff_gateway_arp(prev, list(prev)) == []


def test_gateway_arp_migration_and_routes_pair(monkeypatch) -> None:
    extras_a = {
        "dns": {}, "winhttp_hash": "", "hosts": {"path": "", "exists": False, "sha256": "", "size": 0},
        "nrpt": {}, "routes": [],
        "gateway_arp": [{"interface_index": "7", "interface_alias": "Ethernet",
                         "gateway": "192.168.1.1", "mac": "AA-BB-CC-DD-EE-01"}],
    }
    extras_b = dict(extras_a)
    extras_b["gateway_arp"] = [{"interface_index": "7", "interface_alias": "Ethernet",
                                "gateway": "192.168.1.1", "mac": "AA-BB-CC-DD-EE-02"}]
    prev = network_change_log.build_network_snapshot([], include_system_extras=False, extras=extras_a)
    curr = network_change_log.build_network_snapshot([], include_system_extras=False, extras=extras_b)
    changes = network_change_log.diff_snapshots(prev, curr)
    assert [c["category"] for c in changes] == ["gateway_arp"]
    assert changes[0]["severity"] == "high"

    # 0.76 旧基线没有 gateway_arp 键时应跳过，不产生“新增绑定”误报。
    old = dict(prev)
    old.pop("gateway_arp", None)
    assert network_change_log.diff_snapshots(old, curr) == []

    records = [
        {"kind": "default_route", "interface_index": "7", "interface_alias": "Ethernet",
         "next_hop": "192.168.1.1", "route_metric": 0, "interface_metric": 25},
        {"kind": "neighbor", "interface_index": "7", "interface_alias": "Ethernet",
         "ip": "192.168.1.1", "mac": "aa-bb-cc-dd-ee-01", "state": "reachable"},
        {"kind": "neighbor", "interface_index": "7", "interface_alias": "Ethernet",
         "ip": "192.168.1.55", "mac": "AA-BB-CC-DD-EE-55", "state": "reachable"},
    ]
    routes = network_change_log._routes_from_records(records)
    arp = network_change_log._gateway_arp_from_records(records)
    assert routes[0]["next_hop"] == "192.168.1.1" and routes[0]["effective_metric"] == 25
    assert arp == [{"interface_index": "7", "interface_alias": "Ethernet",
                    "gateway": "192.168.1.1", "mac": "AA-BB-CC-DD-EE-01"}]

    monkeypatch.setattr(network_change_log, "_read_dns_registry", lambda: {})
    monkeypatch.setattr(network_change_log, "_read_winhttp_hash", lambda: "")
    monkeypatch.setattr(network_change_log, "_read_hosts_info",
                        lambda: {"path": "", "exists": False, "sha256": "", "size": 0})
    monkeypatch.setattr(network_change_log, "_read_nrpt_snapshot", lambda: {})
    monkeypatch.setattr(network_change_log, "_read_route_snapshots", lambda: (routes, arp))
    snap2 = network_change_log.build_network_snapshot([], include_system_extras=True)
    assert snap2["routes"] == routes and snap2["gateway_arp"] == arp


def test_077_api_cli_ui_wiring() -> None:
    api_text = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8", errors="replace")
    assert "def startup_risk_audit(" in api_text and "def browser_audit(" in api_text
    server_text = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8", errors="replace")
    assert '"startup_risk_audit"' in server_text and '"browser_audit"' in server_text
    cli_text = (ROOT / "dreamav/cli/__main__.py").read_text(encoding="utf-8", errors="replace")
    assert '"startup-risk-audit"' in cli_text and '"browser-audit"' in cli_text
    assert "def cmd_startup_risk_audit(" in cli_text and "def cmd_browser_audit(" in cli_text
    html_text = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    for needle in ("startup-risk-badge", "startup-risk-refresh", "startup-risk-list",
                   "browser-audit-badge", "browser-audit-refresh", "browser-audit-list",
                   "代理环境变量", "网关 ARP"):
        assert needle in html_text
    js_text = (ROOT / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    for needle in ("renderStartupRiskAudit", "loadStartupRiskAudit", "renderBrowserAudit",
                   "loadBrowserAudit", "callApi('startup_risk_audit'", "callApi('browser_audit'",
                   "#startup-risk-refresh", "#browser-audit-refresh"):
        assert needle in js_text

"""0.76.0 网络劫持处理增强：DNS/NRPT/浏览器 DoH 只读巡检、IPv4 默认路由/ARP 网关只读巡检、
WinHTTP 代理审计与 NRPT/默认路由网络配置变更留痕。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dreamav.scan import (
    dns_guard,
    net_config_guard,
    network_change_log,
    network_route_guard,
)

ROOT = Path(__file__).resolve().parents[1]


def test_dns_interface_analysis_override_loopback_and_invalid() -> None:
    normal = dns_guard.analyze_dns_interface({
        "kind": "dns_interface", "family": "ipv4", "interface_id": "{a}",
        "name_server": "", "dhcp_name_server": "192.168.0.1 8.8.8.8", "enable_dhcp": 1,
    })
    assert normal["severity"] == "none" and normal["risky"] is False
    assert normal["servers"] == ["192.168.0.1", "8.8.8.8"]

    static_ok = dns_guard.analyze_dns_interface({
        "kind": "dns_interface", "family": "ipv4", "interface_id": "{s}",
        "name_server": "192.168.0.1,144.144.144.144", "dhcp_name_server": "", "enable_dhcp": False,
    })
    assert static_ok["severity"] == "none"

    override = dns_guard.analyze_dns_interface({
        "kind": "dns_interface", "family": "ipv4", "interface_id": "{b}",
        "name_server": "144.144.144.144,192.168.0.1",
        "dhcp_name_server": "114.114.114.114 218.30.19.40", "enable_dhcp": True,
    })
    assert override["severity"] == "low" and "dns_static_override" in override["issues"]
    assert override["risky"] is False

    loopback = dns_guard.analyze_dns_interface({
        "kind": "dns_interface", "family": "ipv4", "interface_id": "{c}",
        "name_server": "127.0.0.1", "dhcp_name_server": "", "enable_dhcp": False,
    })
    assert loopback["severity"] == "medium" and "loopback_dns_server" in loopback["issues"]

    malformed = dns_guard.analyze_dns_interface({
        "kind": "dns_interface", "family": "ipv6", "interface_id": "{d}",
        "name_server": "not-an-ip", "dhcp_name_server": "", "enable_dhcp": True,
    })
    assert malformed["severity"] == "medium" and "malformed_dns_server" in malformed["issues"]

    empty = dns_guard.analyze_dns_interface({"kind": "dns_interface", "interface_id": "{e}"})
    assert empty["severity"] == "invalid" and empty["invalid"] is True
    assert "empty_dns_interface" in empty["issues"]


def test_dns_global_and_policy_override() -> None:
    global_row = dns_guard.analyze_dns_global({"kind": "dns_global", "family": "ipv4", "value": "8.8.8.8"})
    assert global_row["severity"] == "high" and "global_dns_override" in global_row["issues"]
    assert global_row["risky"] is True
    global_loop = dns_guard.analyze_dns_global({"kind": "dns_global", "family": "ipv6", "value": "::1"})
    assert global_loop["severity"] == "high" and "loopback_dns_server" in global_loop["issues"]
    assert dns_guard.analyze_dns_global({"kind": "dns_global", "value": ""})["severity"] == "invalid"

    policy = dns_guard.analyze_dns_policy({"kind": "dns_policy", "name": "NameServers", "value": "10.0.0.53"})
    assert policy["severity"] == "high" and "dns_policy_override" in policy["issues"]
    assert dns_guard.analyze_dns_policy({"kind": "dns_policy", "name": "NameServers", "value": ""})["severity"] == "invalid"


def test_nrpt_rule_analysis_wildcard_sensitive_and_custom() -> None:
    wildcard = dns_guard.analyze_nrpt_rule({
        "kind": "nrpt_rule", "rule_id": "r1", "namespace": ".",
        "generic_dns_servers": "10.0.0.1", "config_options": 8,
    })
    assert wildcard["severity"] == "high" and "nrpt_wildcard_rule" in wildcard["issues"]

    sensitive = dns_guard.analyze_nrpt_rule({
        "kind": "nrpt_rule", "rule_id": "r2", "namespace": ".windowsupdate.com",
        "generic_dns_servers": "10.0.0.1", "config_options": 8,
    })
    assert sensitive["severity"] == "high" and "nrpt_sensitive_domain" in sensitive["issues"]

    custom = dns_guard.analyze_nrpt_rule({
        "kind": "nrpt_rule", "rule_id": "r3", "namespace": "corp.example.com",
        "generic_dns_servers": "10.0.0.53", "config_options": 8,
    })
    assert custom["severity"] == "medium" and "nrpt_custom_rule" in custom["issues"]
    assert custom["risky"] is True

    policy_only = dns_guard.analyze_nrpt_rule({
        "kind": "nrpt_rule", "rule_id": "r4", "namespace": "example.com",
        "generic_dns_servers": "", "config_options": 8,
    })
    assert policy_only["severity"] == "low" and "nrpt_policy_rule" in policy_only["issues"]
    assert policy_only["risky"] is False

    malformed = dns_guard.analyze_nrpt_rule({
        "kind": "nrpt_rule", "rule_id": "r5", "namespace": "corp.example.com",
        "generic_dns_servers": "bad-dns",
    })
    assert malformed["severity"] == "medium" and "malformed_nrpt_server" in malformed["issues"]
    assert dns_guard.analyze_nrpt_rule({"kind": "nrpt_rule", "rule_id": "r6", "namespace": ""})["severity"] == "invalid"


def test_browser_doh_analysis_automatic_and_secure() -> None:
    auto = dns_guard.analyze_browser_doh({
        "kind": "browser_doh", "browser": "Edge", "mode": "automatic",
        "templates": "https://chrome.cloudflare-dns.com/dns-query",
    })
    assert auto["severity"] == "low" and "browser_doh_automatic_external" in auto["issues"]
    assert auto["risky"] is False

    secure = dns_guard.analyze_browser_doh({
        "kind": "browser_doh", "browser": "Chrome", "mode": "secure",
        "templates": ["https://dns.example.com/dns-query"],
    })
    assert secure["severity"] == "medium" and "browser_doh_secure_external" in secure["issues"]
    assert secure["risky"] is True

    off = dns_guard.analyze_browser_doh({"kind": "browser_doh", "browser": "Edge", "mode": "off"})
    assert off["severity"] == "none"
    assert dns_guard.analyze_browser_doh({"kind": "browser_doh", "browser": "", "mode": ""})["severity"] == "invalid"


def test_dns_audit_summary_sorting_and_limits() -> None:
    records = [
        {"kind": "dns_interface", "family": "ipv4", "interface_id": "{a}",
         "name_server": "", "dhcp_name_server": "192.168.0.1", "enable_dhcp": 1},
        {"kind": "dns_global", "family": "ipv4", "value": "8.8.8.8"},
        {"kind": "nrpt_rule", "rule_id": "r4", "namespace": "example.com",
         "generic_dns_servers": "", "config_options": 8},
        {"kind": "browser_doh", "browser": "Edge", "mode": "automatic",
         "templates": "https://chrome.cloudflare-dns.com/dns-query"},
        {"kind": "mystery"},
    ]
    result = dns_guard.audit_dns_settings(records, limit=200)
    assert result["ok"] is True
    assert result["total"] == 5 and result["findings_count"] == 4
    assert result["risky_count"] == 1 and result["invalid_count"] == 1 and result["clean_count"] == 1
    assert result["interfaces_count"] == 1 and result["nrpt_count"] == 1 and result["browser_doh_count"] == 1
    assert result["items"][0]["severity"] == "high"
    assert any(row["severity"] == "invalid" and "unknown_kind" in row["issues"] for row in result["items"])

    all_rows = dns_guard.audit_dns_settings(records, include_clean=True)
    assert len(all_rows["items"]) == 5
    limited = dns_guard.audit_dns_settings(records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True


def test_winhttp_proxy_extraction_and_analysis() -> None:
    direct = net_config_guard.analyze_winhttp({
        "kind": "winhttp",
        "raw": bytes([0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    })
    assert direct["severity"] == "none" and "直连" in direct["risk_reason"]

    external = net_config_guard.analyze_winhttp({
        "kind": "winhttp", "raw": "http=proxy.example.com:8080".encode("utf-16-le"),
    })
    assert external["severity"] == "high" and "winhttp_external_proxy" in external["issues"]
    assert external["proxy_entries"][0]["host"] == "proxy.example.com"

    socks = net_config_guard.analyze_winhttp({
        "kind": "winhttp", "proxy_server": "socks=127.0.0.1:1080",
    })
    assert socks["severity"] == "high" and "winhttp_socks_proxy" in socks["issues"]

    local = net_config_guard.analyze_winhttp({
        "kind": "winhttp", "raw": b"http=127.0.0.1:8080",
    })
    assert local["severity"] == "medium" and "winhttp_local_proxy" in local["issues"]

    remote_pac = net_config_guard.analyze_winhttp({
        "kind": "winhttp", "raw": "https://pac.example.com/proxy.pac".encode("utf-16-le"),
    })
    assert remote_pac["severity"] == "high" and "winhttp_remote_pac" in remote_pac["issues"]

    user_pac = net_config_guard.analyze_winhttp({
        "kind": "winhttp", "auto_config_url": "file:///C:/Users/Public/evil.pac",
    })
    assert user_pac["severity"] == "high" and "winhttp_user_writable_pac" in user_pac["issues"]

    records = [
        {"kind": "proxy", "proxy_enable": 0, "proxy_server": "", "auto_config_url": ""},
        {"kind": "winhttp", "raw": b""},
        {"kind": "lsp", "dll": r"C:\Windows\System32\mswsock.dll", "catalog": "WinSock Catalogue Entries",
         "entries": ["0000000001"], "protocol_names": []},
    ]
    audit = net_config_guard.audit_network_settings(records, include_clean=True)
    assert audit["ok"] is True and audit["total"] == 3
    assert any(row["kind"] == "winhttp" for row in audit["items"])


def test_default_route_analysis_onlink_offsubnet_and_invalid() -> None:
    addresses = [{"kind": "interface_address", "interface_index": 21, "interface_alias": "以太网",
                  "ip": "192.168.0.18", "prefix_length": 24}]
    route = {"kind": "default_route", "next_hop": "192.168.0.1", "interface_index": 21,
             "interface_alias": "以太网", "route_metric": 0, "interface_metric": 25}
    ok = network_route_guard.analyze_default_route(route, addresses)
    assert ok["severity"] == "none" and ok["effective_metric"] == 25
    assert "本地子网内" in ok["risk_reason"]

    off = network_route_guard.analyze_default_route({**route, "next_hop": "192.168.1.1"}, addresses)
    assert off["severity"] == "medium" and "gateway_off_subnet" in off["issues"]

    loop = network_route_guard.analyze_default_route({**route, "next_hop": "127.0.0.1"}, addresses)
    assert loop["severity"] == "medium" and "suspicious_gateway" in loop["issues"]

    bad = network_route_guard.analyze_default_route({**route, "next_hop": "garbage"}, addresses)
    assert bad["severity"] == "invalid" and bad["invalid"] is True
    assert network_route_guard.analyze_default_route({**route, "next_hop": "::1"}, addresses)["severity"] == "invalid"


def test_arp_neighbor_gateway_conflict_static_and_mac_conflict() -> None:
    gateway = {"kind": "neighbor", "ip": "192.168.0.1", "mac": "80-2D-1A-70-53-BE",
               "state": "Reachable", "interface_index": 21, "interface_alias": "以太网"}
    other = {"kind": "neighbor", "ip": "192.168.0.99", "mac": "80-2D-1A-70-53-BE",
             "state": "Stale", "interface_index": 21, "interface_alias": "以太网"}
    ctx = {"gateways": {"idx:21": {"192.168.0.1"}}, "all_neighbors": [gateway, other]}
    spoof = network_route_guard.analyze_neighbor(gateway, ctx)
    assert spoof["severity"] == "medium" and "duplicate_gateway_mac" in spoof["issues"]
    assert spoof["is_gateway"] is True

    clean_ctx = {"gateways": {"idx:21": {"192.168.0.1"}}, "all_neighbors": [gateway]}
    clean = network_route_guard.analyze_neighbor(gateway, clean_ctx)
    assert clean["severity"] == "none" and "网关 ARP 正常" in clean["risk_reason"]

    static = network_route_guard.analyze_neighbor({**gateway, "state": "Permanent"}, clean_ctx)
    assert static["severity"] == "low" and "static_gateway_neighbor" in static["issues"]

    conflict_ctx = {
        "gateways": {},
        "all_neighbors": [
            {"kind": "neighbor", "ip": "192.168.0.50", "mac": "AA-BB-CC-DD-EE-01",
             "state": "Reachable", "interface_index": 21},
            {"kind": "neighbor", "ip": "192.168.0.50", "mac": "AA-BB-CC-DD-EE-02",
             "state": "Reachable", "interface_index": 9},
        ],
    }
    conflict = network_route_guard.analyze_neighbor(conflict_ctx["all_neighbors"][0], conflict_ctx)
    assert conflict["severity"] == "medium" and "neighbor_mac_conflict" in conflict["issues"]

    invalid_mac = network_route_guard.analyze_neighbor({**gateway, "mac": "FF-FF-FF-FF-FF-FF"}, ctx)
    assert invalid_mac["severity"] == "invalid"
    invalid_ip = network_route_guard.analyze_neighbor({**gateway, "ip": "224.0.0.251"}, ctx)
    assert invalid_ip["severity"] == "invalid"


def test_route_enumerator_json_normalize_audit_and_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    data = {
        "ok": True,
        "routes": {"DestinationPrefix": "0.0.0.0/0", "NextHop": "192.168.0.1", "InterfaceIndex": 21,
                   "InterfaceAlias": "以太网", "RouteMetric": 0, "InterfaceMetric": 25, "Protocol": "NetMgmt"},
        "addresses": [
            {"InterfaceIndex": 21, "InterfaceAlias": "以太网", "IPAddress": "192.168.0.18", "PrefixLength": 24},
            {"InterfaceIndex": 1, "InterfaceAlias": "Loopback", "IPAddress": "127.0.0.1", "PrefixLength": 8},
        ],
        "neighbors": [
            {"InterfaceIndex": 21, "InterfaceAlias": "以太网", "IPAddress": "192.168.0.1",
             "LinkLayerAddress": "80-2d-1a-70-53-be", "State": "Reachable"},
            {"InterfaceIndex": 21, "InterfaceAlias": "以太网", "IPAddress": "224.0.0.251",
             "LinkLayerAddress": "01-00-5E-00-00-FB", "State": "Permanent"},
            {"InterfaceIndex": 21, "InterfaceAlias": "以太网", "IPAddress": "192.168.0.255",
             "LinkLayerAddress": "FF-FF-FF-FF-FF-FF", "State": "Permanent"},
        ],
    }
    parsed = network_route_guard.parse_route_enumerator_output(json.dumps(data))
    assert len(parsed["routes"]) == 1 and len(parsed["addresses"]) == 2 and len(parsed["neighbors"]) == 3
    records = network_route_guard.normalize_route_records(parsed)
    assert sum(1 for r in records if r["kind"] == "default_route") == 1
    assert sum(1 for r in records if r["kind"] == "interface_address") == 1
    assert sum(1 for r in records if r["kind"] == "neighbor") == 1
    neighbor = next(r for r in records if r["kind"] == "neighbor")
    assert neighbor["mac"] == "80-2D-1A-70-53-BE"

    audit = network_route_guard.audit_network_routes(records, include_clean=True)
    assert audit["ok"] is True and audit["total"] == 3
    assert audit["routes_count"] == 1 and audit["neighbors_count"] == 1 and audit["addresses_count"] == 1
    assert audit["risky_count"] == 0 and audit["clean_count"] == 3 and audit["gateways_count"] == 1

    def boom() -> list[dict]:
        raise RuntimeError("powershell unavailable")

    monkeypatch.setattr(network_route_guard, "enumerate_network_routes", boom)
    failed = network_route_guard.audit_network_routes(None)
    assert failed["ok"] is False and "powershell unavailable" in failed["error"]


def test_network_change_log_nrpt_routes_migration_and_attribution() -> None:
    empty_hosts = {"path": "", "exists": False, "sha256": "", "size": 0}
    new_snap = network_change_log.build_network_snapshot(
        [], extras={
            "dns": {}, "winhttp_hash": "", "hosts": empty_hosts,
            "nrpt": {"r1": {"namespace": ".windowsupdate.com", "servers": "10.0.0.1", "config_options": "8"}},
            "routes": [{"interface_index": "21", "interface_alias": "以太网", "next_hop": "10.0.0.1",
                        "route_metric": 0, "interface_metric": 1, "effective_metric": 1}],
        })
    assert "nrpt" in new_snap and "routes" in new_snap

    # 旧版基线（0.74/0.75）缺少 nrpt/routes 键：首次升级不产生误报
    legacy = {"proxy": new_snap["proxy"], "lsp": {}, "dns": {}, "winhttp_hash": "",
              "hosts": empty_hosts}
    assert network_change_log.diff_snapshots(legacy, new_snap) == []

    old_snap = network_change_log.build_network_snapshot([], include_system_extras=False)
    changes = network_change_log.diff_snapshots(old_snap, new_snap)
    assert {c["category"] for c in changes} == {"nrpt", "route"}
    nrpt_change = next(c for c in changes if c["category"] == "nrpt")
    route_change = next(c for c in changes if c["category"] == "route")
    assert nrpt_change["severity"] == "high" and nrpt_change["field"] == "nrpt.added"
    assert route_change["severity"] == "medium" and route_change["field"] == "route.added"

    events = [
        {"source": "security_4657", "event_id": "4657", "time": "2026-12-31T01:00:00Z",
         "target": r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\r1",
         "value_name": "GenericDNSServers", "account": "A", "process": "P", "pid": "1"},
        {"source": "security_4657", "event_id": "4657", "time": "2026-12-31T01:00:01Z",
         "target": r"HKLM\SOFTWARE\Unrelated\Key", "value_name": "X", "account": "B", "process": "Q", "pid": "2"},
    ]
    matched = network_change_log.match_events_to_changes(events, changes)
    assert len(matched) == 1 and matched[0]["account"] == "A"

    # 移除 NRPT / 路由时也能留痕；恢复旧版无键基线样式的快照不报错
    removed = network_change_log.diff_snapshots(new_snap, old_snap)
    assert {c["category"] for c in removed} == {"nrpt", "route"}
    assert all(c["severity"] == "low" for c in removed)


def test_integration_wiring_for_dns_route_audits() -> None:
    api_text = (ROOT / "dreamav" / "gui_web" / "api.py").read_text(encoding="utf-8")
    server_text = (ROOT / "dreamav" / "gui_web" / "server.py").read_text(encoding="utf-8")
    cli_text = (ROOT / "dreamav" / "cli" / "__main__.py").read_text(encoding="utf-8")
    html_text = (ROOT / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js_text = (ROOT / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    assert "def dns_audit" in api_text and "def route_audit" in api_text
    for token in ('"dns_audit"', '"route_audit"'):
        assert token in server_text
    for token in ('"dns-audit"', '"route-audit"', "cmd_dns_audit", "cmd_route_audit"):
        assert token in cli_text
    for token in ('id="dns-audit-badge"', 'id="dns-audit-list"', 'id="dns-audit-refresh"',
                  'id="route-audit-badge"', 'id="route-audit-list"', 'id="route-audit-refresh"'):
        assert token in html_text
    for token in ("function renderDnsAudit", "function loadDnsAudit",
                  "function renderRouteAudit", "function loadRouteAudit",
                  "'#dns-audit-refresh'", "'#route-audit-refresh'"):
        assert token in js_text

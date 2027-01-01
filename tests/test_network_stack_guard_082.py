"""0.82.0 网络协议栈与网络提供程序只读巡检测试。"""

from __future__ import annotations

import sys
from pathlib import Path

from dreamav.scan import network_stack_guard as ng

ROOT = Path(__file__).resolve().parents[1]


def test_llmnr_mdns_rules() -> None:
    default_llmnr = ng.analyze_llmnr({"kind": "llmnr", "value": None})
    assert default_llmnr["severity"] == "medium"
    assert "llmnr_enabled_default" in default_llmnr["issues"]
    disabled_llmnr = ng.analyze_llmnr({"kind": "llmnr", "value": 0})
    assert disabled_llmnr["severity"] == "none"
    enabled_llmnr = ng.analyze_llmnr({"kind": "llmnr", "value": 1})
    assert enabled_llmnr["severity"] == "medium" and "llmnr_enabled" in enabled_llmnr["issues"]
    broken_llmnr = ng.analyze_llmnr({"kind": "llmnr", "value": "bad"})
    assert broken_llmnr["severity"] == "invalid"
    weird_llmnr = ng.analyze_llmnr({"kind": "llmnr", "value": 2})
    assert weird_llmnr["severity"] == "invalid"

    default_mdns = ng.analyze_mdns({"kind": "mdns", "value": None})
    assert default_mdns["severity"] == "low" and "mdns_enabled_default" in default_mdns["issues"]
    assert ng.analyze_mdns({"kind": "mdns", "value": 0})["severity"] == "none"
    assert ng.analyze_mdns({"kind": "mdns", "value": 1})["severity"] == "low"
    assert ng.analyze_mdns({"kind": "mdns", "value": None, "service_value": 0})["severity"] == "none"
    assert ng.analyze_mdns({"kind": "mdns", "value": None, "service_value": 1})["severity"] == "low"
    conflict_mdns = ng.analyze_mdns({"kind": "mdns", "value": 0, "service_value": 1})
    assert conflict_mdns["severity"] == "low"
    assert "conflict" not in " ".join(conflict_mdns["issues"])
    assert "冲突" in conflict_mdns["risk_reason"]
    assert ng.analyze_mdns({"kind": "mdns", "value": "x"})["severity"] == "invalid"
    assert ng.analyze_mdns({"kind": "mdns", "service_value": 2})["severity"] == "invalid"


def test_netbios_rules() -> None:
    assert ng.analyze_netbios({"kind": "netbios", "interfaces": []})["severity"] == "none"
    bad_record = ng.analyze_netbios({"kind": "netbios", "interfaces": "oops"})
    assert bad_record["severity"] == "invalid"
    assert "invalid_netbios_record" in bad_record["issues"]

    enabled = ng.analyze_netbios({"kind": "netbios", "interfaces": [
        {"name": "Tcpip_{A}", "value": 1}, {"name": "Tcpip_{B}", "value": 2}]})
    assert enabled["severity"] == "medium"
    assert "netbios_enabled" in enabled["issues"]
    assert enabled["interfaces"][0]["parsed"] == 1

    default = ng.analyze_netbios({"kind": "netbios", "interfaces": [
        {"name": "Tcpip_{A}", "value": 0}, {"name": "Tcpip_{B}", "value": None}]})
    assert default["severity"] == "low" and "netbios_default_dhcp" in default["issues"]

    disabled = ng.analyze_netbios({"kind": "netbios", "interfaces": [
        {"name": "Tcpip_{A}", "value": 2}]})
    assert disabled["severity"] == "none"

    malformed = ng.analyze_netbios({"kind": "netbios", "interfaces": [
        {"name": "Tcpip_{A}", "value": 7}]})
    assert malformed["severity"] == "invalid" and "netbios_invalid_value" in malformed["issues"]


def test_netbt_global_rules() -> None:
    normal = ng.analyze_netbt_global({"kind": "netbt_global"})
    assert normal["severity"] == "none"
    assert ng.analyze_netbt_global({"kind": "netbt_global", "enable_proxy": 0, "node_type": 8})["severity"] == "none"
    proxy = ng.analyze_netbt_global({"kind": "netbt_global", "enable_proxy": 1})
    assert proxy["severity"] == "medium" and "netbt_proxy_enabled" in proxy["issues"]
    broadcast = ng.analyze_netbt_global({"kind": "netbt_global", "node_type": 1})
    assert broadcast["severity"] == "low" and "netbt_broadcast_node" in broadcast["issues"]
    assert ng.analyze_netbt_global({"kind": "netbt_global", "node_type": 4})["severity"] == "low"
    assert ng.analyze_netbt_global({"kind": "netbt_global", "node_type": 2})["severity"] == "none"
    bad = ng.analyze_netbt_global({"kind": "netbt_global", "enable_proxy": "x", "node_type": 99})
    assert bad["severity"] == "invalid"
    assert "invalid_netbt_enable_proxy" in bad["issues"]
    assert "invalid_netbt_node_type" in bad["issues"]


def test_ipv6_transition_rules() -> None:
    default = ng.analyze_ipv6_transition({"kind": "ipv6_transition"})
    assert default["severity"] == "low" and "ipv6_transition_enabled" in default["issues"]
    assert default["disabled_components"] == 0

    all_tunnels = ng.analyze_ipv6_transition({"kind": "ipv6_transition", "disabled_components": 0x01})
    assert all_tunnels["severity"] == "none"

    specific = ng.analyze_ipv6_transition({"kind": "ipv6_transition", "disabled_components": 0x02 | 0x04 | 0x08})
    assert specific["severity"] == "none"

    partial = ng.analyze_ipv6_transition({"kind": "ipv6_transition", "disabled_components": 0x02})
    assert partial["severity"] == "low"
    assert "禁用：ISATAP/Teredo 仍允许启用" in partial["risk_reason"]
    assert "未检测到 Teredo/6to4/ISATAP 独立服务注册项" in partial["risk_reason"]

    auto = ng.analyze_ipv6_transition({"kind": "ipv6_transition", "disabled_components": 0,
                                       "services": {"Teredo": 2, "6to4": 4, "ISATAP": 4}})
    assert auto["severity"] == "medium" and "ipv6_transition_auto_service" in auto["issues"]
    disabled_auto = ng.analyze_ipv6_transition({"kind": "ipv6_transition", "disabled_components": 0x08,
                                                "services": {"Teredo": 2}})
    assert disabled_auto["severity"] == "low"
    assert "ipv6_transition_auto_service" not in disabled_auto["issues"]

    assert ng.analyze_ipv6_transition({"kind": "ipv6_transition", "disabled_components": "bad"})["severity"] == "invalid"
    assert ng.analyze_ipv6_transition({"kind": "ipv6_transition", "disabled_components": -1})["severity"] == "invalid"


def test_network_provider_rules() -> None:
    good = ng.analyze_network_provider({
        "kind": "network_provider", "name": "LanmanWorkstation",
        "path": r"%SystemRoot%\System32\ntlanman.dll", "exists": True})
    assert good["severity"] == "none" and good["exists"] is True

    custom = ng.analyze_network_provider({
        "kind": "network_provider", "name": "ContosoProvider",
        "path": r"C:\Program Files\Contoso\np.dll", "exists": True})
    assert custom["severity"] == "medium"
    assert "provider_non_builtin" in custom["issues"]

    user = ng.analyze_network_provider({
        "kind": "network_provider", "name": "EvilProvider",
        "path": r"C:\Users\Somebody\evil.dll", "exists": True})
    assert user["severity"] == "critical" and "provider_user_writable" in user["issues"]

    remote = ng.analyze_network_provider({
        "kind": "network_provider", "name": "LanmanWorkstation",
        "path": r"\\fileserver\share\np.dll", "exists": True})
    assert remote["severity"] == "high" and "provider_remote_path" in remote["issues"]

    missing = ng.analyze_network_provider({
        "kind": "network_provider", "name": "LanmanWorkstation",
        "path": r"%SystemRoot%\System32\ntlanman.dll", "exists": False})
    assert missing["severity"] == "low" and "provider_missing_file" in missing["issues"]

    user_missing = ng.analyze_network_provider({
        "kind": "network_provider", "name": "X", "path": r"C:\Users\Public\x.dll", "exists": False})
    assert user_missing["severity"] == "medium"
    assert "provider_missing_user_path" in user_missing["issues"]

    script = ng.analyze_network_provider({
        "kind": "network_provider", "name": "LanmanWorkstation",
        "path": r"C:\Windows\System32\powershell.exe -w hidden", "exists": True})
    assert script["severity"] == "high" and "provider_script_or_executable" in script["issues"]

    bad_name = ng.analyze_network_provider({"kind": "network_provider", "name": "", "path": "x.dll"})
    assert bad_name["severity"] == "invalid" and "empty_provider_name" in bad_name["issues"]
    bad_path = ng.analyze_network_provider({"kind": "network_provider", "name": "A", "path": ""})
    assert bad_path["severity"] == "invalid" and "empty_provider_path" in bad_path["issues"]


def test_netsh_helper_rules(tmp_path: Path) -> None:
    resolved64 = ng.resolve_netsh_helper_path("ifmon.dll", "64")
    assert resolved64["path"].lower().endswith(r"\system32\ifmon.dll")
    resolved32 = ng.resolve_netsh_helper_path("ifmon.dll", "32")
    if Path(ng._system32_view("32")).name.lower() == "syswow64":
        assert resolved32["path"].lower().endswith(r"\syswow64\ifmon.dll")
    relative = ng.resolve_netsh_helper_path(r"..\evil.dll", "64")
    assert relative["path"].lower().endswith(r"\windows\evil.dll")
    assert ng.resolve_netsh_helper_path(r"\\host\share\evil.dll", "64")["remote_path"] is True

    good = ng.analyze_netsh_helper({"kind": "netsh_helper", "name": "ifmon", "value": "ifmon.dll"})
    if good["exists"] is True:
        assert good["severity"] == "none"

    eviltmp = tmp_path / "evil.dll"
    eviltmp.write_bytes(b"MZ")
    staging = ng.analyze_netsh_helper({
        "kind": "netsh_helper", "name": "evil", "value": str(eviltmp), "exists": True})
    assert staging["severity"] == "critical" and "helper_staging_path" in staging["issues"]

    remote = ng.analyze_netsh_helper({
        "kind": "netsh_helper", "name": "evil", "value": r"\\host\share\evil.dll"})
    assert remote["severity"] == "high" and "helper_remote_path" in remote["issues"]

    script = ng.analyze_netsh_helper({
        "kind": "netsh_helper", "name": "evil",
        "value": r"C:\Windows\System32\powershell.exe -w hidden", "exists": True})
    assert script["severity"] == "high"
    assert "helper_script_or_executable" in script["issues"]

    outside = ng.analyze_netsh_helper({
        "kind": "netsh_helper", "name": "thirdparty",
        "value": r"C:\Program Files\Contoso\nsh.dll", "exists": True})
    assert outside["severity"] == "medium" and "helper_outside_system32" in outside["issues"]

    missing = ng.analyze_netsh_helper({
        "kind": "netsh_helper", "name": "stale",
        "value": r"%SystemRoot%\System32\nope_missing_123.dll", "exists": False})
    assert missing["severity"] == "low" and "helper_missing_file" in missing["issues"]

    empty_name = ng.analyze_netsh_helper({"kind": "netsh_helper", "name": "", "value": ""})
    assert empty_name["severity"] == "invalid" and "empty_helper_name" in empty_name["issues"]
    empty_path = ng.analyze_netsh_helper({"kind": "netsh_helper", "name": "x", "value": ""})
    assert empty_path["severity"] == "invalid" and "empty_helper_path" in empty_path["issues"]


def test_audit_counts_filtering_and_unknown() -> None:
    records = [
        {"kind": "llmnr", "value": None},
        {"kind": "mdns", "value": 0},
        {"kind": "netbios", "interfaces": [{"name": "if1", "value": 1}]},
        {"kind": "network_provider", "name": "LanmanWorkstation",
         "path": r"%SystemRoot%\System32\ntlanman.dll", "exists": True},
        {"kind": "netsh_helper", "name": "bad", "value": "", "exists": False},
        {"kind": "weird", "name": "X"},
    ]
    data = ng.audit_network_stack(records=records)
    assert data["ok"] is True and data["total"] == 6
    assert data["risky_count"] == 2 and data["invalid_count"] == 2 and data["clean_count"] == 2
    assert data["low_count"] == 0
    assert [item["severity"] for item in data["items"]] == ["medium", "medium", "invalid", "invalid"]
    assert data["kind_counts"]["llmnr"] == 1
    assert "不修改注册表" in data["note"]
    assert "不发起网络请求" in data["note"]

    full = ng.audit_network_stack(records=records, include_clean=True)
    assert len(full["items"]) == 6
    limited = ng.audit_network_stack(records=records, limit=1)
    assert len(limited["items"]) == 1 and limited["truncated"] is True


def test_network_stack_real_readonly() -> None:
    if sys.platform != "win32":
        return
    records = ng.enumerate_network_stack_records()
    assert len(records) >= 20
    kinds = {item["kind"] for item in records}
    assert kinds == set(ng.KIND_LABELS)
    data = ng.audit_network_stack(include_clean=True)
    assert data["ok"] is True and data["total"] == len(records)
    assert data["kind_counts"].get("llmnr") == 1
    assert data["kind_counts"].get("netbios") == 1
    assert data["kind_counts"].get("network_provider", 0) >= 1
    assert data["kind_counts"].get("netsh_helper", 0) >= 10


def test_network_stack_082_wiring() -> None:
    api_text = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8", errors="replace")
    assert "def network_stack_audit(" in api_text
    server_text = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8", errors="replace")
    assert '"network_stack_audit"' in server_text
    cli_text = (ROOT / "dreamav/cli/__main__.py").read_text(encoding="utf-8", errors="replace")
    assert '"network-stack-audit"' in cli_text and "def cmd_network_stack_audit(" in cli_text
    html_text = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    for needle in ("network-stack-audit-badge", "network-stack-audit-refresh",
                   "network-stack-audit-summary", "network-stack-audit-list",
                   "网络协议栈与网络提供程序"):
        assert needle in html_text
    js_text = (ROOT / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    for needle in ("renderNetworkStackAudit", "loadNetworkStackAudit",
                   "callApi('network_stack_audit'", "#network-stack-audit-refresh"):
        assert needle in js_text

"""0.78.0 新增：COM 服务器注册劫持巡检、防火墙入站规则与 PortProxy 端口转发巡检；
以及网络配置/浏览器策略/启动项巡检的输入容错与边界修复回归。"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from dreamav.scan import (
    browser_guard,
    com_hijack_guard,
    firewall_guard,
    net_config_guard,
    startup_risk_guard,
)

ROOT = Path(__file__).resolve().parents[1]
CLSID = "{11111111-2222-3333-4444-555555555555}"
SYSTEM_ROOT = os.environ.get("SystemRoot") or r"C:\Windows"
SYSTEM_DLL = os.path.join(SYSTEM_ROOT, "System32", "ole32.dll")
OFFICE_EXE = r"C:\Program Files\Microsoft Office\Root\Office16\EXCEL.EXE"


def _profile() -> str:
    return os.environ.get("APPDATA") or os.environ.get("USERPROFILE") or r"C:\Users\Test\AppData\Roaming"


def _temp_path(name: str = "evil.dll") -> str:
    temp = os.environ.get("TEMP") or os.path.join(SYSTEM_ROOT, "Temp")
    return os.path.join(temp, name)


def _com(**extra):
    record = {"kind": "com_server", "clsid": CLSID, "hive": "HKCU",
              "server_type": "InprocServer32", "server": SYSTEM_DLL}
    record.update(extra)
    return record


def _rule(body: str) -> dict:
    return {"kind": "firewall_rule", "rule_id": "TestRule",
            "raw": "v2.33|" + body + "|"}


# ------------------------------------------------------------------ COM hijack
def test_com_server_parse_variants() -> None:
    quoted = com_hijack_guard.parse_com_server('"C:\\Program Files\\App\\app.exe" -Embedding', "LocalServer32")
    assert quoted["target"] == r"C:\Program Files\App\app.exe"
    assert quoted["arguments"] == "-Embedding"
    assert quoted["remote"] is False

    bare = com_hijack_guard.parse_com_server("mscoree.dll", "InprocServer32")
    assert bare["target"].lower().endswith(r"\system32\mscoree.dll")
    assert bare["system_relative"] is True

    system_root = com_hijack_guard.parse_com_server(r"\SystemRoot\System32\shell32.dll", "InprocServer32")
    assert system_root["target"].lower().startswith(SYSTEM_ROOT.lower())
    assert system_root["remote"] is False

    unc = com_hijack_guard.parse_com_server(r"\\?\UNC\fileserver\share\evil.dll", "InprocServer32")
    assert unc["remote"] is True and unc["target"].startswith(r"\\fileserver\share")

    assert com_hijack_guard.parse_com_server("", "InprocServer32")["malformed"]
    assert com_hijack_guard.parse_com_server('"C:\\Program Files\\unclosed', "InprocServer32")["malformed"]


def test_com_hijack_rules() -> None:
    profile = _profile()
    user_dll = os.path.join(profile, "Evil", "evil.dll")

    # HKCU 覆盖 HKLM 系统路径且指向用户可写目录 → high
    hijack = com_hijack_guard.analyze_com_server(_com(server=user_dll, hklm_server=SYSTEM_DLL, exists=True))
    assert hijack["severity"] == "high" and "com_clsid_hijack" in hijack["issues"]
    assert hijack["risky"] is True and hijack["shadows_hklm"] is True

    # 暂存目录 → critical
    staged = com_hijack_guard.analyze_com_server(_com(server=_temp_path(), exists=True))
    assert staged["severity"] == "critical" and "staging_com_server" in staged["issues"]

    # UNC 远程路径 → high
    remote = com_hijack_guard.analyze_com_server(_com(server=r"\\fileserver\share\evil.dll"))
    assert remote["severity"] == "high" and "remote_com_server" in remote["issues"]

    # 脚本宿主 + 编码命令 → critical；普通脚本宿主 → high
    encoded = com_hijack_guard.analyze_com_server(_com(
        server_type="LocalServer32", server="powershell.exe -NoP -EncodedCommand SQBFAFgA"))
    assert encoded["severity"] == "critical" and "suspicious_com_server_command" in encoded["issues"]
    script = com_hijack_guard.analyze_com_server(_com(
        server_type="LocalServer32", server="wscript.exe //B C:\\Users\\Test\\run.vbs"))
    assert script["severity"] == "high" and "script_host_com_server" in script["issues"]

    # 与 HKLM 一致 → 正常
    same = com_hijack_guard.analyze_com_server(_com(server=SYSTEM_DLL, hklm_server=SYSTEM_DLL))
    assert same["severity"] == "none" and same["risky"] is False and same["same_as_hklm"] is True

    # HKCU 私有（无 HKLM）且用户目录文件存在 → 正常；位于暂存目录仍 critical
    private = com_hijack_guard.analyze_com_server(_com(server=user_dll, exists=True))
    assert private["severity"] == "none" and private["risky"] is False
    assert "当前用户私有 COM 注册" in private["reasons"][0]
    private_staged = com_hijack_guard.analyze_com_server(_com(server=_temp_path(), exists=True))
    assert private_staged["severity"] == "critical"

    # HKCU 私有文件不存在 → invalid；HKLM 用户可写 → high
    missing = com_hijack_guard.analyze_com_server(_com(server=user_dll, exists=False))
    assert missing["severity"] == "invalid" and missing["invalid"] is True
    hklm = com_hijack_guard.analyze_com_server(_com(hive="HKLM", server=user_dll, exists=True))
    assert hklm["severity"] == "high" and "hklm_user_writable_com_server" in hklm["issues"]
    assert hklm["shadows_hklm"] is False

    # HKCU 覆盖 HKLM 第三方程序（如办公套件兼容接管）→ medium；两边都在用户目录 → low
    third_party = com_hijack_guard.analyze_com_server(_com(
        server=user_dll, hklm_server=OFFICE_EXE, exists=True))
    assert third_party["severity"] == "medium" and "com_clsid_hijack" in third_party["issues"]
    both_user = com_hijack_guard.analyze_com_server(_com(
        server=os.path.join(profile, "New", "app.exe"),
        hklm_server=os.path.join(profile, "Old", "app.exe"), exists=True))
    assert both_user["severity"] == "low" and "hkcu_overrides_hklm_user_path" in both_user["issues"]

    # 输入校验/边界
    empty = com_hijack_guard.analyze_com_server({"kind": "com_server"})
    assert empty["severity"] == "invalid"
    bad_type = com_hijack_guard.analyze_com_server(_com(server_type="Unknown32"))
    assert bad_type["severity"] == "invalid"
    unknown = com_hijack_guard.analyze_com_record({"kind": "mystery"})
    assert unknown["severity"] == "invalid"
    with pytest.raises(TypeError):
        com_hijack_guard.analyze_com_server("not-a-dict")  # type: ignore[arg-type]


def test_com_audit_counts_limit_and_skipped() -> None:
    profile = _profile()
    records = [
        _com(clsid="{00000000-0000-0000-0000-000000000001}", server=SYSTEM_DLL, hklm_server=SYSTEM_DLL),
        _com(clsid="{00000000-0000-0000-0000-000000000002}",
             server=os.path.join(profile, "Evil", "evil.dll"), hklm_server=SYSTEM_DLL, exists=True),
        _com(clsid="{00000000-0000-0000-0000-000000000003}", server=_temp_path(), exists=True),
        _com(clsid="{00000000-0000-0000-0000-000000000004}", server=""),
        "not-a-dict",
        {"kind": "mystery"},
    ]
    data = com_hijack_guard.audit_com_hijacks(records=records)
    assert data["ok"] is True
    assert data["total"] == 5 and data["skipped_count"] == 1
    assert data["risky_count"] == 2 and data["invalid_count"] == 2 and data["clean_count"] == 1
    assert data["com_server_count"] == 4
    assert [item["severity"] for item in data["items"]][:2] == ["critical", "high"]
    assert [item["severity"] for item in data["items"]].count("invalid") == 2

    limited = com_hijack_guard.audit_com_hijacks(records=records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    bad_limit = com_hijack_guard.audit_com_hijacks(records=records, limit="bad")  # type: ignore[arg-type]
    assert bad_limit["ok"] is True
    assert com_hijack_guard.audit_com_hijacks(records=records, limit=0)["items"]


def test_com_audit_enumeration_real_machine() -> None:
    if os.name != "nt":
        pytest.skip("Windows only")
    servers = com_hijack_guard.enumerate_com_servers()
    assert isinstance(servers, list)
    for row in servers[:10]:
        assert row["kind"] == "com_server"
        assert row["hive"] == "HKCU"
        assert row["clsid"].startswith("{") and row["clsid"].endswith("}")
        assert isinstance(row["clsids"], list) and row["clsid"] in row["clsids"]
    data = com_hijack_guard.audit_com_hijacks(limit=20)
    assert data["ok"] is True and data["total"] == len(servers)
    assert data["total"] == data["risky_count"] + data["invalid_count"] + data["clean_count"] + \
        data["by_severity"].get("low", 0)
    assert len(data["items"]) <= 20


# ------------------------------------------------------------------ firewall rules
def test_parse_endpoint_validation() -> None:
    for raw, host, port in (
        ("0.0.0.0/80", "0.0.0.0", 80),
        ("127.0.0.1:8080", "127.0.0.1", 8080),
        ("192.168.1.10\\3389", "192.168.1.10", 3389),
        ("[::1]:443", "::1", 443),
        ("* 22", "*", 22),
        ("::1:3389", "::1", 3389),
    ):
        parsed = firewall_guard.parse_endpoint(raw)
        assert parsed["malformed"] == "", raw
        assert parsed["host"] == host and parsed["port"] == port
    for bad in ("", "1.2.3.4", "1.2.3.4:0", "1.2.3.4:70000", "1.2.3.4:abc",
                "[::1", "[::1]:notaport", "host name:80"):
        assert firewall_guard.parse_endpoint(bad)["malformed"], bad


def test_portproxy_rules() -> None:
    exposed = firewall_guard.analyze_portproxy({
        "kind": "portproxy", "protocol": "tcp", "direction": "v4tov4",
        "listen": "0.0.0.0/8080", "connect": "10.0.0.5/3389",
    })
    assert exposed["severity"] == "high" and exposed["risky"] is True
    for issue in ("portproxy_configured", "portproxy_exposed_listener",
                  "portproxy_lan_target", "portproxy_high_risk_port"):
        assert issue in exposed["issues"]
    assert "advice" in exposed

    external = firewall_guard.analyze_portproxy({
        "listen": "0.0.0.0/9000", "connect": "8.8.8.8/9000",
    })
    assert external["severity"] == "high" and "portproxy_external_target" in external["issues"]

    loopback = firewall_guard.analyze_portproxy({
        "listen": "127.0.0.1:8080", "connect": "127.0.0.1:80",
    })
    assert loopback["severity"] == "medium" and loopback["risky"] is True
    assert "portproxy_exposed_listener" not in loopback["issues"]

    invalid = firewall_guard.analyze_portproxy({"listen": "127.0.0.1", "connect": "127.0.0.1:80"})
    assert invalid["severity"] == "invalid" and invalid["invalid"] is True
    unknown = firewall_guard.analyze_portproxy({"direction": "v9tov9", "listen": "1.2.3.4:80",
                                                "connect": "1.2.3.4:81"})
    assert unknown["severity"] == "invalid"
    with pytest.raises(TypeError):
        firewall_guard.analyze_portproxy([])  # type: ignore[arg-type]


def test_parse_firewall_rule_schema() -> None:
    info = firewall_guard.parse_firewall_rule(
        "v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Private|Profile=Public|"
        "Protocol=17|LPort2_10=59091-59101|RA4=LocalSubnet|RA6=LocalSubnet|"
        "App=%SystemRoot%\\System32\\svchost.exe|Svc=SharedAccess|PFN=Microsoft.Test_8wekyb3d8bbwe|"
        "Edge=TRUE|Name=@FirewallAPI.dll,-100", "RuleId")
    assert info["action"] == "allow" and info["active"] is True and info["direction"] == "in"
    assert info["profiles"] == ["Private", "Public"]
    assert info["local_ports_raw"] == "59091-59101"
    assert info["remote_addresses"] == ["LocalSubnet", "LocalSubnet"]
    assert info["service"] == "SharedAccess" and info["edge"] is True
    assert info["package"].startswith("Microsoft.Test_")
    assert info["display_name"] == "@FirewallAPI.dll,-100"

    ports, tokens = firewall_guard._parse_port_tokens("80,443,8000-8002,3389,RPC")
    assert {80, 443, 8000, 8001, 8002, 3389}.issubset(ports)
    assert "RPC" in tokens
    assert firewall_guard.parse_firewall_rule("")["malformed"]
    assert firewall_guard.parse_firewall_rule("garbage")["malformed"]


def test_firewall_analyze_rules() -> None:
    local_app = os.path.join(os.environ.get("LOCALAPPDATA") or _profile(), "App", "app.exe")
    temp_app = _temp_path("drop.exe")

    staged = firewall_guard.analyze_firewall_rule(_rule(
        f"Action=Allow|Active=TRUE|Dir=In|Profile=Private|App={temp_app}|Name=Staged"))
    assert staged["severity"] == "high" and "staging_inbound_app" in staged["issues"]

    remote = firewall_guard.analyze_firewall_rule(_rule(
        r"Action=Allow|Active=TRUE|Dir=In|App=\\fileserver\share\evil.exe|Name=Remote"))
    assert remote["severity"] == "high" and "remote_inbound_app" in remote["issues"]

    script = firewall_guard.analyze_firewall_rule(_rule(
        "Action=Allow|Active=TRUE|Dir=In|App=wscript.exe|LPort=4444|Name=Script"))
    assert script["severity"] == "high" and "script_host_inbound_app" in script["issues"]

    normal_user = firewall_guard.analyze_firewall_rule(_rule(
        f"Action=Allow|Active=TRUE|Dir=In|Profile=Private|App={local_app}|Name=UserApp"))
    assert normal_user["severity"] == "none" and normal_user["risky"] is False

    risky_user = firewall_guard.analyze_firewall_rule(_rule(
        f"Action=Allow|Active=TRUE|Dir=In|App={local_app}|LPort=445|Name=UserSMB"))
    assert risky_user["severity"] == "high" and "high_risk_port_user_app" in risky_user["issues"]

    exposed = firewall_guard.analyze_firewall_rule(_rule(
        "Action=Allow|Active=TRUE|Dir=In|Profile=Private|LPort=445|App=System|Name=SMB"))
    assert exposed["severity"] == "medium" and "sensitive_port_exposed" in exposed["issues"]
    assert exposed["high_risk_ports"] == [445] and exposed["any_remote"] is True

    local_subnet = firewall_guard.analyze_firewall_rule(_rule(
        "Action=Allow|Active=TRUE|Dir=In|Profile=Private|LPort=445|RA4=LocalSubnet|App=System|Name=SMBLocal"))
    assert local_subnet["severity"] == "none" and local_subnet["any_remote"] is False

    edge = firewall_guard.analyze_firewall_rule(_rule(
        "Action=Allow|Active=TRUE|Dir=In|App=System|LPort=3389|Edge=TRUE|Name=RDP"))
    assert edge["severity"] == "high" and "edge_traversal_exposed" in edge["issues"]

    unrestricted = firewall_guard.analyze_firewall_rule(_rule(
        "Action=Allow|Active=TRUE|Dir=In|Profile=Private|Name=OpenAll"))
    assert unrestricted["severity"] == "high" and "unrestricted_inbound_rule" in unrestricted["issues"]

    any_app_port = firewall_guard.analyze_firewall_rule(_rule(
        "Action=Allow|Active=TRUE|Dir=In|Profile=Private|LPort2_10=59091-59101|Name=AnyAppRange"))
    assert any_app_port["severity"] == "low" and "open_port_any_app" in any_app_port["issues"]

    package = firewall_guard.analyze_firewall_rule(_rule(
        "Action=Allow|Active=TRUE|Dir=In|Profile=Private|PFN=Microsoft.WindowsApp_8wekyb3d8bbwe|Name=Packaged"))
    assert package["severity"] == "none"

    for body in ("Action=Block|Active=TRUE|Dir=In|LPort=445|Name=Blocked",
                 "Action=Allow|Active=FALSE|Dir=In|LPort=445|Name=Disabled",
                 "Action=Allow|Active=TRUE|Dir=Out|App=System|Name=Out"):
        row = firewall_guard.analyze_firewall_rule(_rule(body))
        assert row["severity"] == "none", body

    malformed = firewall_guard.analyze_firewall_rule({"kind": "firewall_rule", "rule_id": "Bad", "raw": "garbage"})
    assert malformed["severity"] == "invalid" and malformed["invalid"] is True

    # 结构化字段（无 raw）也可分析
    structured = firewall_guard.analyze_firewall_rule({
        "kind": "firewall_rule", "rule_id": "Structured", "action": "allow", "active": True,
        "direction": "in", "local_ports": "3389", "app": "System",
        "remote_addresses": ["*"], "profiles": ["Public"],
    })
    assert structured["severity"] == "medium" and "sensitive_port_exposed" in structured["issues"]

    unknown = firewall_guard.analyze_firewall_record({"kind": "mystery"})
    assert unknown["severity"] == "invalid"


def test_firewall_audit_counts_limit_and_real_machine() -> None:
    records = [
        _rule("Action=Allow|Active=TRUE|Dir=In|Profile=Private|LPort=445|App=System|Name=SMB"),
        _rule("Action=Allow|Active=TRUE|Dir=In|App=wscript.exe|Name=Script"),
        _rule("Action=Block|Active=TRUE|Dir=In|LPort=445|Name=Blocked"),
        {"kind": "portproxy", "listen": "0.0.0.0/8080", "connect": "127.0.0.1/80"},
        {"kind": "portproxy", "listen": "", "connect": ""},
        {"kind": "mystery"},
        42,
    ]
    data = firewall_guard.audit_firewall_settings(records=records)
    assert data["ok"] is True
    assert data["total"] == 6 and data["skipped_count"] == 1
    assert data["rule_count"] == 3 and data["portproxy_count"] == 2
    assert data["active_inbound_allow_count"] == 2
    assert data["risky_count"] == 3 and data["invalid_count"] == 2 and data["clean_count"] == 1
    assert [item["severity"] for item in data["items"]][:2] == ["high", "high"]
    limited = firewall_guard.audit_firewall_settings(records=records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True

    if os.name == "nt":
        real = firewall_guard.audit_firewall_settings(limit=30)
        assert real["ok"] is True
        assert real["total"] == real["rule_count"] + real["portproxy_count"]
        assert real["total"] == real["risky_count"] + real["invalid_count"] + real["clean_count"] + \
            real["by_severity"].get("low", 0)
        assert real["active_inbound_allow_count"] >= 0
        assert len(real["items"]) <= 30
        assert all(item["kind"] in ("firewall_rule", "portproxy") for item in real["items"])


# ------------------------------------------------------------------ hardening regressions
def test_net_config_malformed_urls_do_not_drop_records() -> None:
    proxy = net_config_guard.analyze_proxy({"proxy_enable": 1, "proxy_server": "http://[::1"})
    assert proxy["severity"] == "medium" and "malformed_proxy_server" in proxy["issues"]
    mixed = net_config_guard.analyze_proxy({"proxy_enable": 1, "proxy_server": "http=127.0.0.1:8080;https://[::1"})
    assert "malformed_proxy_server" in mixed["issues"] and "local_proxy_enabled" in mixed["issues"]

    pac = net_config_guard.analyze_proxy({"auto_config_url": "http://[::1"})
    assert pac["severity"] == "medium" and "malformed_pac_url" in pac["issues"]
    pac_file = net_config_guard.analyze_proxy({"auto_config_url": "file://[::1"})
    assert "malformed_pac_url" in pac_file["issues"]

    env = net_config_guard.analyze_proxy_env({
        "entries": [{"scope": "user", "name": "HTTP_PROXY", "value": "http://[::1"}],
    })
    assert env["severity"] == "medium" and "env_proxy_malformed" in env["issues"]
    # 记录不能被 audit 静默丢弃
    audited = net_config_guard.audit_network_settings(
        records=[{"kind": "proxy_env", "entries": [
            {"scope": "user", "name": "HTTP_PROXY", "value": "http://[::1"}]}], include_clean=True)
    assert audited["ok"] is True and audited["total"] == 1
    assert audited["items"][0]["severity"] == "medium"

    winhttp = net_config_guard.analyze_winhttp({"raw": "http://[::1"})
    assert "winhttp_malformed_pac" in winhttp["issues"]
    bad_type = net_config_guard.analyze_winhttp({"raw": ["not-bytes"]})
    assert bad_type["severity"] == "invalid" and "malformed_winhttp_value" in bad_type["issues"]


def test_browser_policy_and_extension_input_hardening() -> None:
    assert browser_guard.analyze_browser_policy({
        "browser": "Edge", "values": {"ProxyMode": "direct", "ProxyServer": "127.0.0.1:8080"},
    })["severity"] == "none"
    assert browser_guard.analyze_browser_policy({
        "browser": "Edge", "values": {"ProxyMode": "system", "ProxyPacUrl": "https://evil.example/p.pac"},
    })["severity"] == "none"
    assert browser_guard.analyze_browser_policy({
        "browser": "Chrome", "values": {"DnsOverHttpsMode": "off",
                                        "DnsOverHttpsTemplates": "https://dns.example/dns-query"},
    })["severity"] == "none"
    # 非 direct/system 模式下的遗留代理或模板仍按可疑处理
    assert browser_guard.analyze_browser_policy({
        "browser": "Edge", "values": {"ProxyMode": "fixed_servers", "ProxyServer": "10.0.0.9:8080"},
    })["severity"] == "high"

    bad_values = browser_guard.analyze_browser_policy({"browser": "Edge", "values": ["not", "dict"]})
    assert bad_values["severity"] == "invalid" and "invalid_browser_policy_fields" in bad_values["issues"]
    bad_subkeys = browser_guard.analyze_browser_policy({"browser": "Edge", "values": {}, "subkeys": "oops"})
    assert bad_subkeys["severity"] == "invalid"

    disabled_reasons = browser_guard.analyze_browser_extension({
        "kind": "browser_extension", "browser": "Chrome", "extension_id": "ext", "name": "Suspended",
        "update_url": "https://updates.evil.example/ext", "state": 1,
        "disable_reasons": [1], "location": 4, "path": "ext",
    })
    assert disabled_reasons["severity"] == "none" and disabled_reasons["risky"] is False


def test_startup_risk_unexpanded_env_and_public_root(monkeypatch) -> None:
    declared = startup_risk_guard.analyze_startup_record({
        "kind": "run_key", "name": "Env", "value": r"%DREAMAV_UNSET_VAR%\app.exe",
        "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
    })
    # 未展开的环境变量不应被误判为“目标不存在”的失效项
    assert declared["exists"] is None
    assert declared["severity"] != "invalid"

    public_dir = r"C:\Users\Public\Drop"
    monkeypatch.setenv("PUBLIC", public_dir)
    staged = startup_risk_guard.analyze_startup_record({
        "kind": "run_key", "name": "Pub", "value": os.path.join(public_dir, "evil.exe"),
        "exists": True,
    })
    assert staged["severity"] == "high" and "startup_staging_path" in staged["issues"]


def test_078_com_firewall_api_cli_ui_wiring() -> None:
    api_text = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8", errors="replace")
    assert "def com_hijack_audit(" in api_text and "def firewall_audit(" in api_text
    server_text = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8", errors="replace")
    assert '"com_hijack_audit"' in server_text and '"firewall_audit"' in server_text
    cli_text = (ROOT / "dreamav/cli/__main__.py").read_text(encoding="utf-8", errors="replace")
    for needle in ('"com-audit"', '"firewall-audit"', "def cmd_com_audit(", "def cmd_firewall_audit("):
        assert needle in cli_text
    html_text = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    for needle in ("com-audit-badge", "com-audit-refresh", "com-audit-list",
                   "fw-audit-badge", "fw-audit-refresh", "fw-audit-list",
                   "COM 服务器劫持", "防火墙与端口转发"):
        assert needle in html_text
    js_text = (ROOT / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    for needle in ("renderComAudit", "loadComAudit", "renderFirewallAudit", "loadFirewallAudit",
                   "callApi('com_hijack_audit'", "callApi('firewall_audit'",
                   "#com-audit-refresh", "#fw-audit-refresh"):
        assert needle in js_text

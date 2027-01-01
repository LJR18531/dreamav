"""0.94 网络小工具测试：DHCP 租约/服务器探测与网络体检/可确认修复。"""
from __future__ import annotations

import socket
import struct
from pathlib import Path

import pytest

from dreamav.scan import dhcp_guard as dg
from dreamav.scan import network_doctor as nd


# ---------------------------------------------------------------- DHCP 报文工具

def _option(code: int, payload: bytes) -> bytes:
    return bytes([code, len(payload)]) + payload


def make_offer(server: str = "192.168.1.1", offered: str = "192.168.1.50",
               mask: str = "255.255.255.0", routers: tuple[str, ...] = ("192.168.1.1",),
               dns: tuple[str, ...] = ("192.168.1.1",), lease: int = 3600,
               xid: int = 0x12345678, msg_type: int = 2) -> bytes:
    pkt = bytearray(240)
    pkt[0] = 2 if msg_type == 2 else 1
    pkt[1] = 1
    pkt[2] = 6
    struct.pack_into("!I", pkt, 4, xid)
    pkt[16:20] = socket.inet_aton(offered)
    pkt[20:24] = socket.inet_aton(server)
    pkt[28:34] = bytes.fromhex("AABBCCDDEEFF")
    pkt[236:240] = b"\x63\x82\x53\x63"
    opts = bytearray()
    opts += _option(53, bytes([msg_type]))
    opts += _option(54, socket.inet_aton(server))
    opts += _option(1, socket.inet_aton(mask))
    if routers:
        opts += _option(3, b"".join(socket.inet_aton(r) for r in routers))
    if dns:
        opts += _option(6, b"".join(socket.inet_aton(d) for d in dns))
    opts += _option(51, struct.pack("!I", lease))
    opts += b"\xff"
    pkt += opts
    return bytes(pkt)


def base_record(**overrides):
    rec = {
        "interface_alias": "以太网",
        "guid": "00000000-0000-0000-0000-000000000001",
        "interface_index": 7,
        "mac": "00-11-22-33-44-55",
        "ip": ["192.168.1.20"],
        "subnet_mask": ["255.255.255.0"],
        "gateway": ["192.168.1.1"],
        "dns": ["192.168.1.1"],
        "dhcp_enabled": True,
        "dhcp_server": "192.168.1.1",
        "lease_expires": "2030-01-01T00:00:00Z",
        "ip_enabled": True,
    }
    rec.update(overrides)
    return rec


def empty_doctor(**overrides):
    data = dict(
        routes={
            "ok": True,
            "routes_count": 1,
            "items": [
                {"kind": "interface_address", "ip": "192.168.1.20", "prefix_length": 24, "severity": "none"},
                {"kind": "default_route", "next_hop": "192.168.1.1", "severity": "none"},
            ],
        },
        dns={"ok": True, "items": []},
        hosts={"ok": True, "severity": "none", "reasons": []},
        config={"ok": True, "items": []},
        stack={"ok": True, "items": []},
        dhcp={"ok": True, "items": [], "dhcp_enabled_count": 1, "servers": ["192.168.1.1"]},
        services=[{"name": "Dhcp", "start": 2}, {"name": "Dnscache", "start": 2}],
    )
    data.update(overrides)
    return data


# ---------------------------------------------------------------- DHCP 报文解析

def test_build_discover_and_parse_offer() -> None:
    pkt, xid = dg.build_dhcp_discover("AA:BB:CC:DD:EE:FF")
    assert len(pkt) >= 300 and pkt[0] == 1 and xid > 0
    assert pkt[236:240] == b"\x63\x82\x53\x63"
    assert dg.parse_dhcp_offer(pkt) is None  # DISCOVER 不是 OFFER

    offer_pkt = make_offer(xid=xid)
    offer = dg.parse_dhcp_offer(offer_pkt, expected_xid=xid)
    assert offer is not None
    assert offer["server_id"] == "192.168.1.1"
    assert offer["offered_ip"] == "192.168.1.50"
    assert offer["subnet_mask"] == "255.255.255.0"
    assert offer["router"] == ["192.168.1.1"]
    assert offer["dns"] == ["192.168.1.1"]
    assert offer["lease_time"] == 3600
    assert offer["client_mac"] == "AA-BB-CC-DD-EE-FF"
    # xid 不匹配、报文损坏、非 OFFER 都应忽略
    assert dg.parse_dhcp_offer(offer_pkt, expected_xid=xid + 1) is None
    assert dg.parse_dhcp_offer(offer_pkt[:200]) is None
    assert dg.parse_dhcp_offer(make_offer(msg_type=5), expected_xid=xid) is None
    with pytest.raises(ValueError):
        dg.build_dhcp_discover("not-a-mac")


def test_mask_to_prefix() -> None:
    assert dg.mask_to_prefix("255.255.255.0") == 24
    assert dg.mask_to_prefix("255.255.0.0") == 16
    assert dg.mask_to_prefix("255.0.255.0") == -1
    assert dg.mask_to_prefix("bad") == -1
    assert dg.mask_to_prefix("") == -1


# ---------------------------------------------------------------- 租约分析

def test_lease_analysis_normal_and_apipa() -> None:
    now = 1_700_000_000.0
    normal = dg.analyze_lease(base_record(), now=now)
    assert normal["severity"] == "none" and normal["risky"] is False
    assert normal["dhcp_server"] == "192.168.1.1"

    apipa = dg.analyze_lease(base_record(ip=["169.254.10.20"], gateway=[], dhcp_server="",
                                         lease_expires=""), now=now)
    assert apipa["severity"] == "high" and "apipa_no_lease" in apipa["issues"]
    assert apipa["risky"] is True

    static = dg.analyze_lease(base_record(dhcp_enabled=False, dhcp_server="", gateway=["192.168.1.1"]), now=now)
    assert static["severity"] == "none"
    assert "静态" in static["value"]


def test_lease_anomalies_low_false_positive() -> None:
    now = 1_700_000_000.0
    # 有效地址但未读取到服务器：仅低等级提示，不算风险
    unknown = dg.analyze_lease(base_record(dhcp_server=""), now=now)
    assert unknown["severity"] == "low" and "dhcp_server_unknown" in unknown["issues"]
    assert unknown["risky"] is False

    invalid = dg.analyze_lease(base_record(dhcp_server="not-an-ip"), now=now)
    assert invalid["severity"] == "medium" and "invalid_dhcp_server" in invalid["issues"]

    loopback = dg.analyze_lease(base_record(dhcp_server="127.0.0.1"), now=now)
    assert loopback["severity"] == "high" and "suspicious_dhcp_server" in loopback["issues"]

    off_subnet = dg.analyze_lease(base_record(dhcp_server="10.0.0.1"), now=now)
    assert off_subnet["severity"] == "low" and off_subnet["risky"] is False
    assert "dhcp_server_off_subnet" in off_subnet["issues"]

    expired = dg.analyze_lease(base_record(lease_expires="2020-01-01T00:00:00Z"), now=now)
    assert expired["severity"] == "medium" and "dhcp_lease_expired" in expired["issues"]

    # 无效地址 + 有效地址并存不应误报 APIPA（每个地址都带有各自掩码）
    mixed = dg.analyze_lease(base_record(ip=["169.254.1.2", "192.168.1.20"],
                                         subnet_mask=["255.255.255.0", "255.255.255.0"]), now=now)
    assert mixed["severity"] == "none"

    malformed = dg.analyze_lease(base_record(dhcp_enabled="maybe"), now=now)
    assert malformed["severity"] == "invalid" and malformed["invalid"] is True


# ---------------------------------------------------------------- 应答分析

def test_offer_analysis_and_multi_server_detection() -> None:
    good = make_offer()
    parsed = dg.parse_dhcp_offer(good)
    row = dg.analyze_offer(parsed)
    assert row["severity"] == "none"

    bad_gw = dg.parse_dhcp_offer(make_offer(routers=("10.0.0.1",)))
    row = dg.analyze_offer(bad_gw)
    assert row["severity"] == "high" and "offer_gateway_off_subnet" in row["issues"]

    router_self = dg.parse_dhcp_offer(make_offer(offered="192.168.1.10", routers=("192.168.1.10",)))
    row = dg.analyze_offer(router_self)
    assert row["severity"] == "high" and "offer_router_is_client_ip" in row["issues"]

    relay_server = dg.parse_dhcp_offer(make_offer(server="10.0.0.5"))
    row = dg.analyze_offer(relay_server)
    assert row["severity"] == "low" and row["risky"] is False

    # 两个服务器提供相同网关/掩码/DNS（不同地址池）→ medium，不误报为严重冲突
    o1 = dg.parse_dhcp_offer(make_offer(server="192.168.1.1", offered="192.168.1.50"))
    o2 = dg.parse_dhcp_offer(make_offer(server="192.168.1.2", offered="192.168.1.60"))
    res = dg.analyze_offers([o1, o2])
    ann = [r for r in res["items"] if r["kind"] == "dhcp_announcement" and r["issues"]]
    assert ann and ann[0]["severity"] == "medium" and "multiple_dhcp_servers" in ann[0]["issues"]
    assert res["servers"] == ["192.168.1.1", "192.168.1.2"]

    # 网关不同 → high 冲突
    o3 = dg.parse_dhcp_offer(make_offer(server="192.168.1.99", offered="192.168.1.70",
                                        routers=("192.168.1.99",)))
    res = dg.analyze_offers([o1, o3])
    ann = [r for r in res["items"] if "multiple_dhcp_servers_conflict" in r["issues"]]
    assert ann and ann[0]["severity"] == "high"

    # 基线内服务器正常，新服务器提示 medium
    res = dg.analyze_offers([raw for raw in [good, make_offer(xid=0x22334455, server="192.168.1.2",
                                                               offered="192.168.1.60")]],
                            baseline=["192.168.1.1"])
    new_rows = [r for r in res["items"] if "new_dhcp_server" in r["issues"]]
    assert new_rows and new_rows[0]["severity"] == "medium"
    assert new_rows[0]["servers"] == ["192.168.1.2"]

    # 原始字节应答也能直接分析
    res_raw = dg.analyze_offers([good])
    assert res_raw["offers_count"] == 1 and res_raw["servers"] == ["192.168.1.1"]


def test_audit_dhcp_active_probe_with_mock_and_error() -> None:
    rec = base_record()
    offer = dg.parse_dhcp_offer(make_offer())
    probe = lambda timeout: {"ok": True, "probe_sent": True, "offers": [offer]}
    res = dg.audit_dhcp(records=[rec], active=True, probe_func=probe, now=1_700_000_000.0)
    assert res["ok"] is True and res["probe_sent"] is True
    assert res["servers"] == ["192.168.1.1"]
    assert res["interfaces_count"] == 1 and res["dhcp_enabled_count"] == 1

    fail = lambda timeout: {"ok": False, "error": "bind failed", "offers": []}
    res = dg.audit_dhcp(records=[rec], active=True, probe_func=fail, now=1_700_000_000.0)
    assert res["ok"] is True and res["probe_error"] == "bind failed"
    assert res["probe_sent"] is False and res["offers"] == []

    # 离线：不触发探测
    called = []
    res = dg.audit_dhcp(records=[rec], active=False, probe_func=lambda timeout: called.append(1) or {},
                        now=1_700_000_000.0)
    assert called == [] and res["probe_sent"] is False


def test_dhcp_enumerator_and_trusted_baseline(tmp_path: Path) -> None:
    parsed = dg.parse_dhcp_enumerator_output('{"ok": true, "interfaces": {"interface_alias": "WLAN", "ip": ["10.0.0.5"]}}')
    assert len(parsed) == 1 and parsed[0]["interface_alias"] == "WLAN"
    with pytest.raises(RuntimeError):
        dg.parse_dhcp_enumerator_output("not json")

    path = tmp_path / "trusted.json"
    saved = dg.save_trusted_servers(path, ["192.168.1.1", "192.168.1.1", "127.0.0.1", "bad"])
    assert saved["ok"] is True and saved["servers"] == ["192.168.1.1"]
    assert dg.load_trusted_servers(path) == ["192.168.1.1"]
    assert dg.load_trusted_servers(tmp_path / "missing.json") == []
    assert dg.save_trusted_servers(path, ["127.0.0.1"])["ok"] is False


# ---------------------------------------------------------------- 网络体检

def test_network_doctor_healthy_and_basic_checks() -> None:
    res = nd.diagnose_network(**empty_doctor())
    assert res["ok"] is True and res["status"] == "ok"
    assert res["errors"] == 0 and res["warnings"] == 0
    ids = {c["id"] for c in res["checks"]}
    assert {"ipv4_address", "dhcp_lease", "default_gateway", "dns_config",
            "proxy_stack", "hosts", "network_stack", "dhcp_service", "dns_service"} <= ids
    actions = {a["id"]: a for a in res["actions"]}
    assert set(actions) == {"flush_dns", "renew_dhcp", "reset_proxy"}
    assert all(a["confirmation_required"] for a in actions.values())


def test_network_doctor_detects_outage_and_actions() -> None:
    routes = {
        "ok": True,
        "routes_count": 0,
        "items": [{"kind": "interface_address", "ip": "169.254.12.34", "prefix_length": 16, "severity": "none"}],
    }
    dhcp = {"ok": True, "dhcp_enabled_count": 1, "servers": [],
            "items": [{"kind": "interface_lease", "name": "以太网", "severity": "high",
                       "issues": ["apipa_no_lease"], "risk_reason": "仅获取到 APIPA 地址"}]}
    services = [{"name": "Dhcp", "start": 4}, {"name": "Dnscache", "start": 4},
                {"name": "NlaSvc", "start": 2}]
    res = nd.diagnose_network(**empty_doctor(routes=routes, dhcp=dhcp, services=services))
    assert res["status"] == "error" and res["errors"] >= 3
    by_id = {c["id"]: c for c in res["checks"]}
    assert by_id["ipv4_address"]["status"] == "error"
    assert by_id["dhcp_lease"]["status"] == "error"
    assert by_id["dhcp_service"]["status"] == "error"
    assert by_id["dns_service"]["status"] == "error"
    assert by_id["default_gateway"]["status"] == "warn"
    actions = {a["id"]: a for a in res["actions"]}
    assert actions["renew_dhcp"]["recommended"] is True
    assert actions["flush_dns"]["recommended"] is True

    # 没有 IPv4 地址时直接报错
    empty_routes = {"ok": True, "routes_count": 0, "items": []}
    res2 = nd.diagnose_network(**empty_doctor(routes=empty_routes))
    assert {c["id"]: c for c in res2["checks"]}["ipv4_address"]["status"] == "error"


def test_network_doctor_security_findings_and_proxy_action() -> None:
    config = {"ok": True, "items": [
        {"kind": "proxy", "kind_label": "系统代理/PAC 设置", "name": "PAC 自动配置",
         "severity": "medium", "risk_reason": "PAC 指向外部地址"},
    ]}
    stack = {"ok": True, "items": [
        {"kind": "netsh_helper", "severity": "high", "name": "可疑 helper", "risk_reason": "用户可写目录 DLL"},
    ]}
    hosts = {"ok": True, "severity": "critical", "reasons": ["敏感域名被重定向"]}
    res = nd.diagnose_network(**empty_doctor(config=config, stack=stack, hosts=hosts))
    by_id = {c["id"]: c for c in res["checks"]}
    assert by_id["proxy_stack"]["status"] == "warn"
    assert by_id["network_stack"]["status"] == "error"
    assert by_id["hosts"]["status"] == "error"
    actions = {a["id"]: a for a in res["actions"]}
    assert actions["reset_proxy"]["recommended"] is True
    assert actions["flush_dns"]["recommended"] is True
    assert res["security_findings_count"] >= 3
    assert any(f["source"] == "net_config_guard" for f in res["security_findings"])

    # 主动 DHCP 高危应答进入体检结果
    dhcp_active = {"ok": True, "dhcp_enabled_count": 1, "items": [
        {"kind": "dhcp_announcement", "severity": "high", "name": "发现 2 个 DHCP 服务器",
         "risk_reason": "多个服务器提供冲突配置"},
    ]}
    res = nd.diagnose_network(**empty_doctor(dhcp=dhcp_active))
    assert {c["id"]: c for c in res["checks"]}["dhcp_lease"]["status"] == "error"


# ---------------------------------------------------------------- 修复动作

def test_network_repair_requires_explicit_confirmation() -> None:
    res = nd.repair_network("flush_dns")
    assert res["ok"] is False and res["confirmation_required"] is True
    assert res["executed"] is False
    # 字符串 "true" / "false" 等非布尔值不得触发执行
    res = nd.repair_network("flush_dns", confirm="true", runner=lambda cmd, timeout: {"code": 0, "stdout": "x"})
    assert res["ok"] is False and res["executed"] is False
    res = nd.repair_network("unknown_action", confirm=True)
    assert res["ok"] is False


def test_network_repair_flush_and_renew_with_injected_runner() -> None:
    calls = []

    def runner(cmd, timeout):
        calls.append((cmd, timeout))
        return {"code": 0, "stdout": "已刷新 DNS 解析缓存。", "stderr": ""}

    res = nd.repair_network("flush_dns", confirm=True, runner=runner)
    assert res["ok"] is True and res["executed"] is True
    assert res["command"] == ["ipconfig", "/flushdns"]
    assert calls[0][0] == ["ipconfig", "/flushdns"] and calls[0][1] == 15.0

    res = nd.repair_network("renew_dhcp", confirm=True, adapter="WLAN", runner=runner)
    assert res["ok"] is True and res["command"] == ["ipconfig", "/renew", "WLAN"]
    assert calls[1][0] == ["ipconfig", "/renew", "WLAN"]

    # 适配器名非法直接拒绝，不调用执行器
    bad = nd.repair_network("renew_dhcp", confirm=True, adapter="WLAN\n/p", runner=runner)
    assert bad["ok"] is False and len(calls) == 2

    # 超时/非零退出码如实返回失败
    timeout_res = nd.repair_network("flush_dns", confirm=True,
                                    runner=lambda cmd, timeout: {"code": 0, "stdout": "", "timed_out": True})
    assert timeout_res["ok"] is False and timeout_res["timed_out"] is True
    fail_res = nd.repair_network("flush_dns", confirm=True,
                                 runner=lambda cmd, timeout: {"code": 1, "stdout": "", "stderr": "denied"})
    assert fail_res["ok"] is False and fail_res["error"] == "denied"

    # 元组返回格式兼容
    tuple_res = nd.repair_network("flush_dns", confirm=True,
                                  runner=lambda cmd, timeout: (0, "ok", ""))
    assert tuple_res["ok"] is True and tuple_res["stdout"] == "ok"


def test_network_repair_reset_proxy_backup_gate() -> None:
    res = nd.repair_network("reset_proxy", confirm=True)
    assert res["ok"] is False and res["executed"] is False
    assert "备份目录" in res["error"]

    seen = {}

    def fake_reset(backup_dir):
        seen["backup_dir"] = str(backup_dir)
        return {"ok": True, "executed": True, "backup_path": str(Path(backup_dir) / "proxy_backup.json"),
                "deleted": ["ProxyServer", "AutoConfigURL"]}

    res = nd.repair_network("reset_proxy", confirm=True, backup_dir="/tmp/backup", proxy_reset_func=fake_reset)
    assert res["ok"] is True and res["executed"] is True
    assert seen["backup_dir"] == "/tmp/backup"
    assert res["action"] == "reset_proxy"

    bad = nd.repair_network("reset_proxy", confirm=True, backup_dir="/tmp/backup",
                            proxy_reset_func=lambda d: {"ok": False, "error": "boom"})
    assert bad["ok"] is False and bad["executed"] is False

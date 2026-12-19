from __future__ import annotations

import json

import pytest

from dreamav.ipc import protocol as p
from dreamav.partner.backend import MockBackend
from dreamav.partner.config import PeerRegistry
from dreamav.partner.drivers import RealDriverGateway, _decode_wfp_rule
from dreamav.partner.rules import RuleStore
from dreamav.partner.service import LoaderService

SECRET_A = "aa" * 32
SECRET_B = "bb" * 32
PEER_A = "partner.alpha"
PEER_B = "partner.beta"
ALL_DRIVER_PERMISSIONS = ["system.read", "events.read", "driver.read", "driver.write"]


def _write_peers(path, *, a_permissions=None, b_permissions=None):
    rows = [
        {"peer_id": PEER_A, "name": "Alpha", "secret_hex": SECRET_A, "enabled": True,
         "permissions": list(ALL_DRIVER_PERMISSIONS if a_permissions is None else a_permissions)},
        {"peer_id": PEER_B, "name": "Beta", "secret_hex": SECRET_B, "enabled": True,
         "permissions": list(ALL_DRIVER_PERMISSIONS if b_permissions is None else b_permissions)},
    ]
    path.write_text(json.dumps({"schema": "dreamav.peers.v1", "peers": rows}),
                    encoding="utf-8")
    return PeerRegistry(path)


def _make_service(tmp_path, *, a_permissions=None, b_permissions=None, backend=None):
    registry = _write_peers(tmp_path / "peers.json", a_permissions=a_permissions,
                            b_permissions=b_permissions)
    store = RuleStore(tmp_path / "rules")
    backend = backend if backend is not None else MockBackend()
    service = LoaderService(
        registry, store, backend, audit_path=tmp_path / "logs" / "audit.jsonl",
        feature_dir=tmp_path / "features")
    return service, registry, backend


def _invoke(service, peer, driver, action, params=None):
    return service.handle_request(peer, "drivers.invoke", {
        "driver": driver, "action": action, "params": {} if params is None else params})


def _expect(exc_info, code):
    assert exc_info.value.code == code
    return exc_info.value


def test_drivers_catalog_and_status_report_all_four_drivers(tmp_path):
    service, registry, backend = _make_service(tmp_path)
    peer = registry.get(PEER_A)

    catalog = service.handle_request(peer, "drivers.catalog", {})
    assert catalog["catalog_version"] == 1
    assert catalog["driver_order"] == ["kernel", "filter", "wfp", "guard"]
    assert set(catalog["drivers"]) == {"kernel", "filter", "wfp", "guard"}
    assert catalog["permissions"] == {"read": "driver.read", "write": "driver.write",
                                      "events": "events.read"}
    kernel_actions = catalog["drivers"]["kernel"]["actions"]
    for action in ("status", "protection_status", "self_protection_status",
                   "driver_policy", "memory_status", "scan_memory",
                   "image_audit_status", "thread_audit_status", "drain_thread_events"):
        assert action in kernel_actions
    assert kernel_actions["drain_thread_events"]["permission"] == "events.read"
    assert set(catalog["drivers"]["filter"]["actions"]) == {"status"}
    assert set(catalog["drivers"]["wfp"]["actions"]) == {"status", "stats", "rules"}
    guard_actions = catalog["drivers"]["guard"]["actions"]
    assert set(guard_actions) == {"status", "set_policy", "reset"}
    assert guard_actions["status"]["permission"] == "driver.read"
    assert guard_actions["set_policy"]["permission"] == "driver.write"

    status = service.handle_request(peer, "drivers.status", {})
    assert status["all_available"] is True
    assert status["available"] == ["kernel", "filter", "wfp", "guard"]
    drivers = status["drivers"]
    assert drivers["kernel"]["available"] is True
    assert drivers["kernel"]["component"] == "dreamav-kernel"
    assert drivers["filter"]["available"] is True
    assert drivers["filter"]["port"] == r"\DreamAVFilterStatusPort"
    assert drivers["wfp"]["available"] is True and drivers["wfp"]["ready"] is True
    assert drivers["guard"]["available"] is True
    assert drivers["guard"]["file_mode"] == "allow"
    assert drivers["guard"]["owner"] is False

    # Unavailable drivers are reported per driver instead of failing the request.
    service.drivers.filter_available = False
    service.drivers.wfp_available = False
    service.drivers.guard_available = False
    backend.available = False
    degraded = service.handle_request(peer, "drivers.status", {})
    assert degraded["all_available"] is False
    assert degraded["available"] == []
    for name in ("kernel", "filter", "wfp", "guard"):
        assert degraded["drivers"][name]["available"] is False
        assert degraded["drivers"][name]["error"]


def test_drivers_invoke_kernel_actions_and_validation(tmp_path):
    service, registry, backend = _make_service(tmp_path)
    peer = registry.get(PEER_A)

    status = _invoke(service, peer, "kernel", "status")
    assert status["ok"] is True and status["driver"] == "kernel"
    assert status["permission"] == "driver.read"
    assert status["result"]["available"] is True
    assert status["result"]["component"] == "dreamav-kernel"

    protection = _invoke(service, peer, "kernel", "protection_status")
    assert protection["result"]["enabled"] is False
    self_status = _invoke(service, peer, "kernel", "self_protection_status")
    assert self_status["result"]["active"] is False
    backend.self_protection = True
    assert _invoke(service, peer, "kernel", "self_protection_status")["result"]["active"] is True

    policy = _invoke(service, peer, "kernel", "driver_policy")["result"]
    assert policy["ok"] is True and policy["max_rules"] == 64
    memory = _invoke(service, peer, "kernel", "memory_status")["result"]
    assert memory["available"] is True and memory["max_regions"] == 8192
    image_audit = _invoke(service, peer, "kernel", "image_audit_status")["result"]
    assert image_audit["callback_registered"] is True
    thread_audit = _invoke(service, peer, "kernel", "thread_audit_status")["result"]
    assert thread_audit["callback_registered"] is True

    bad_scan_params = [
        {}, {"process_id": 0}, {"process_id": -1}, {"process_id": True},
        {"process_id": 0x100000000}, {"process_id": "123"},
        {"process_id": 123, "deep": "yes"},
        {"process_id": 123, "include_mapped": 1},
        {"process_id": 123, "max_regions": 0},
        {"process_id": 123, "max_regions": 8193},
        {"process_id": 123, "max_findings": 0},
        {"process_id": 123, "max_findings": 17},
    ]
    for params in bad_scan_params:
        with pytest.raises(p.ProtocolError) as excinfo:
            _invoke(service, peer, "kernel", "scan_memory", params)
        assert _expect(excinfo, p.ERR_INVALID_PARAMS).message

    scan = _invoke(service, peer, "kernel", "scan_memory", {
        "process_id": 1234, "deep": True, "include_mapped": True,
        "max_regions": 100, "max_findings": 4})
    assert scan["ok"] is True
    assert scan["result"]["process_id"] == 1234 and scan["result"]["findings"] == []
    assert scan["result"]["deep"] is True and scan["result"]["include_mapped"] is True
    assert scan["result"]["max_regions"] == 100 and scan["result"]["max_findings"] == 4

    backend.mock_thread_events = [
        {"process_id": 1, "thread_id": 10, "event": "created"},
        {"process_id": 1, "thread_id": 11, "event": "exited"},
        {"process_id": 2, "thread_id": 20, "event": "created"},
    ]
    first = _invoke(service, peer, "kernel", "drain_thread_events", {"limit": 1})
    assert first["ok"] is True and first["result"]["count"] == 1
    assert first["result"]["events"][0]["thread_id"] == 10
    rest = _invoke(service, peer, "kernel", "drain_thread_events")
    assert rest["result"]["count"] == 2 and rest["result"]["events"][0]["thread_id"] == 11
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "kernel", "drain_thread_events", {"limit": 65})
    _expect(excinfo, p.ERR_INVALID_PARAMS)

    backend.available = False
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "kernel", "status")
    err = _expect(excinfo, p.ERR_BACKEND_UNAVAILABLE)
    assert err.details["driver"] == "kernel" and err.details["action"] == "status"


def test_drivers_invoke_filter_wfp_and_guard(tmp_path):
    service, registry, _backend = _make_service(tmp_path)
    peer = registry.get(PEER_A)

    filt = _invoke(service, peer, "filter", "status")
    assert filt["ok"] is True and filt["result"]["available"] is True
    assert filt["result"]["port"] == r"\DreamAVFilterStatusPort"
    assert filt["result"]["gate_enabled"] == 0
    service.drivers.filter_available = False
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "filter", "status")
    _expect(excinfo, p.ERR_BACKEND_UNAVAILABLE)
    service.drivers.filter_available = True

    service.drivers.mock_wfp_rules = [{"rule_id": 7, "action": "BLOCK"}]
    wfp_status = _invoke(service, peer, "wfp", "status")["result"]
    assert wfp_status["available"] is True and wfp_status["rule_count"] == 1
    wfp_stats = _invoke(service, peer, "wfp", "stats")["result"]
    assert wfp_stats["ok"] is True and wfp_stats["rule_count"] == 1
    wfp_rules = _invoke(service, peer, "wfp", "rules")["result"]
    assert wfp_rules["count"] == 1 and wfp_rules["rules"][0]["rule_id"] == 7
    service.drivers.wfp_ready = False
    assert _invoke(service, peer, "wfp", "status")["result"]["ready"] is False
    for action in ("stats", "rules"):
        with pytest.raises(p.ProtocolError) as excinfo:
            _invoke(service, peer, "wfp", action)
        _expect(excinfo, p.ERR_BACKEND_UNAVAILABLE)
    service.drivers.wfp_ready = True

    guard = _invoke(service, peer, "guard", "status")["result"]
    assert guard["file_mode"] == "allow" and guard["registry_mode"] == "allow"
    assert guard["process_mode"] == "allow" and guard["owner"] is False

    bad_guard_params = [
        {"file_mode": "allow", "registry_mode": "allow", "process_mode": "block"},
        {"file_mode": "allow", "registry_mode": "allow", "process_mode": "allow",
         "image": "agent.exe"},
        {"file_mode": "allow", "registry_mode": "allow", "process_mode": "block",
         "image": r"..\agent.exe"},
        {"file_mode": "allow", "registry_mode": "allow", "process_mode": "block",
         "image": r"C:\agent.exe"},
        {"file_mode": "managed", "registry_mode": "allow", "process_mode": "allow"},
        {"file_mode": "allow", "registry_mode": "allow", "process_mode": "block",
         "image": "agent.exe", "sha256": "xyz"},
        {"file_mode": "allow", "registry_mode": "allow", "process_mode": "block",
         "image": "agent.exe", "signer": "abc"},
        {"file_mode": "allow", "registry_mode": "allow", "process_mode": "allow",
         "sha256": "a" * 64},
        {"file_mode": "allow", "registry_mode": "audit", "process_mode": "allow",
         "image": "agent.exe"},
    ]
    for params in bad_guard_params:
        with pytest.raises(p.ProtocolError) as excinfo:
            _invoke(service, peer, "guard", "set_policy", params)
        _expect(excinfo, p.ERR_INVALID_PARAMS)

    applied = _invoke(service, peer, "guard", "set_policy", {
        "file_mode": "audit", "registry_mode": "block", "process_mode": "block",
        "image": "agent.exe", "sha256": "AA" * 32, "signer": "ab" * 20})
    assert applied["ok"] is True
    result = applied["result"]
    assert result["owner"] is True
    assert result["policy"]["file_mode"] == "audit"
    assert result["policy"]["sha256"] == "aa" * 32
    assert result["policy"]["signer"] == "AB" * 20
    assert result["status"]["file_mode"] == "audit"
    assert result["status"]["registry_mode"] == "block"
    assert result["status"]["process_mode"] == "block"
    assert result["status"]["owner"] is True

    service.drivers.guard_busy = True
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "guard", "set_policy", {
            "file_mode": "audit", "registry_mode": "allow", "process_mode": "allow"})
    busy = _expect(excinfo, p.ERR_CONFLICT)
    assert busy.details["reason"] == "driver_busy"
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "guard", "reset")
    _expect(excinfo, p.ERR_CONFLICT)
    service.drivers.guard_busy = False

    reset = _invoke(service, peer, "guard", "reset")["result"]
    assert reset["ok"] is True and reset["changed"] is True and reset["owner"] is False
    assert reset["status"]["file_mode"] == "allow"
    assert reset["status"]["registry_mode"] == "allow"
    assert reset["status"]["process_mode"] == "allow"
    again = _invoke(service, peer, "guard", "reset")["result"]
    assert again["changed"] is False

    service.drivers.guard_available = False
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "guard", "status")
    _expect(excinfo, p.ERR_BACKEND_UNAVAILABLE)
    status = service.handle_request(peer, "drivers.status", {})
    assert status["drivers"]["guard"]["available"] is False


def test_drivers_permissions_and_invoke_validation(tmp_path):
    service, registry, _backend = _make_service(
        tmp_path, a_permissions=["driver.read"], b_permissions=["driver.write"])
    peer_a = registry.get(PEER_A)
    peer_b = registry.get(PEER_B)

    assert service.handle_request(peer_a, "drivers.catalog", {})["drivers"]
    assert service.handle_request(peer_a, "drivers.status", {})["drivers"]
    assert _invoke(service, peer_a, "guard", "status")["ok"] is True
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer_a, "guard", "set_policy", {"file_mode": "allow",
                                                         "registry_mode": "allow",
                                                         "process_mode": "allow"})
    _expect(excinfo, p.ERR_FORBIDDEN)
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer_a, "kernel", "drain_thread_events")
    _expect(excinfo, p.ERR_FORBIDDEN)

    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_b, "drivers.catalog", {})
    _expect(excinfo, p.ERR_FORBIDDEN)
    allowed = _invoke(service, peer_b, "guard", "set_policy", {
        "file_mode": "allow", "registry_mode": "allow", "process_mode": "allow"})
    assert allowed["ok"] is True
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer_b, "kernel", "scan_memory", {"process_id": 1})
    _expect(excinfo, p.ERR_FORBIDDEN)

    for payload in (
        {},
        {"driver": "unknown", "action": "status"},
        {"driver": "kernel", "action": "unknown"},
        {"driver": "kernel", "action": "status", "params": []},
        {"driver": 123, "action": "status"},
    ):
        with pytest.raises(p.ProtocolError) as excinfo:
            service.handle_request(peer_a, "drivers.invoke", payload)
        _expect(excinfo, p.ERR_INVALID_PARAMS)

    # Permission is checked before parameter shape for a write action.
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "drivers.invoke", {
            "driver": "guard", "action": "set_policy", "params": "bad"})
    _expect(excinfo, p.ERR_FORBIDDEN)
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_b, "drivers.invoke", {
            "driver": "guard", "action": "set_policy", "params": "bad"})
    _expect(excinfo, p.ERR_INVALID_PARAMS)


def test_wfp_rule_decoder_and_real_gateway_is_importable():
    from dreamav.network import wfp_client as wfp

    row = wfp.pack_rule(7, direction="outbound", protocol="TCP",
                        remote_address="203.0.113.0/24", remote_port=443,
                        action="BLOCK", name="测试规则", enabled=True)
    decoded = _decode_wfp_rule(row)
    assert decoded["rule_id"] == 7
    assert decoded["enabled"] is True
    assert decoded["action"] == "BLOCK"
    assert decoded["protocol"] == "TCP"
    assert decoded["direction"] == "outbound"
    assert decoded["remote_address"] == "203.0.113.0/24"
    assert decoded["remote_port"] == 443
    assert decoded["name"] == "测试规则"
    assert decoded["managed_by"] == "wfp"

    netctl = wfp.pack_rule(wfp.NETWORK_ID_START + 3, action="PERMIT",
                           remote_address="198.51.100.10", protocol="TCP",
                           network_policy=True, enabled=False)
    decoded_netctl = _decode_wfp_rule(netctl)
    assert decoded_netctl["rule_id"] == wfp.NETWORK_ID_START + 3
    assert decoded_netctl["network_policy"] is True
    assert decoded_netctl["managed_by"] == "network-control"
    assert decoded_netctl["enabled"] is False

    # The real gateway must be importable/constructible and never throw from status().
    gateway = RealDriverGateway(MockBackend())
    status = gateway.status()
    assert set(status["drivers"]) == {"kernel", "filter", "wfp", "guard"}
    assert status["drivers"]["kernel"]["available"] is True
    gateway.close()
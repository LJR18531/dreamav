from __future__ import annotations

import json
import threading
import time

import pytest

from dreamav.ipc import protocol as p
from dreamav.partner.backend import MockBackend
from dreamav.partner.config import PeerRegistry
from dreamav.partner.drivers import RealDriverGateway, _decode_wfp_rule
from dreamav.partner.rules import RuleStore
from dreamav.partner.service import LoaderService
from dreamav.partner.wesp_runtime import WespRuntime

SECRET_A = "aa" * 32
SECRET_B = "bb" * 32
PEER_A = "partner.alpha"
PEER_B = "partner.beta"
ALL_DRIVER_PERMISSIONS = [
    "system.read", "events.read", "driver.read", "driver.write",
    "protection.read", "protection.write", "ppl.read", "ppl.write",
    "file_protect.read", "file_protect.write",
]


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


def _make_service(tmp_path, *, a_permissions=None, b_permissions=None, backend=None,
                  protection_manager=None):
    registry = _write_peers(tmp_path / "peers.json", a_permissions=a_permissions,
                            b_permissions=b_permissions)
    store = RuleStore(tmp_path / "rules")
    backend = backend if backend is not None else MockBackend()
    service = LoaderService(
        registry, store, backend, audit_path=tmp_path / "logs" / "audit.jsonl",
        feature_dir=tmp_path / "features", protection_manager=protection_manager)
    return service, registry, backend


class _FakeLookups:
    def __init__(self, images, times):
        self._images = images
        self._times = times

    def image(self, pid):
        return self._images.get(pid)

    def create_time(self, pid):
        return self._times.get(pid)


def _invoke(service, peer, driver, action, params=None):
    return service.handle_request(peer, "drivers.invoke", {
        "driver": driver, "action": action, "params": {} if params is None else params})


def _expect(exc_info, code):
    assert exc_info.value.code == code
    return exc_info.value


def test_drivers_catalog_and_status_report_all_drivers(tmp_path):
    service, registry, backend = _make_service(tmp_path)
    peer = registry.get(PEER_A)

    catalog = service.handle_request(peer, "drivers.catalog", {})
    assert catalog["catalog_version"] == 8
    assert catalog["driver_order"] == ["kernel", "filter", "wfp", "arp", "guard", "wesp", "api_guard"]
    assert set(catalog["drivers"]) == {"kernel", "filter", "wfp", "arp", "guard", "wesp", "api_guard"}
    assert catalog["permissions"] == {
        "read": "driver.read", "write": "driver.write", "events": "events.read",
        "protection": "protection.read / protection.write",
        "ppl": "ppl.read / ppl.write", "file_protect": "file_protect.write",
        "wesp": "driver.read / driver.write",
        "arp": "driver.read / driver.write / events.read",
        "api_guard": "driver.read / driver.write / events.read",
    }
    kernel_actions = catalog["drivers"]["kernel"]["actions"]
    for action in ("status", "version", "driver_status", "protection_status",
                   "self_protection_status", "legacy_self_protection_status",
                   "driver_policy", "memory_status", "scan_memory",
                   "image_audit_status", "thread_audit_status", "drain_thread_events",
                   "handle_audit_status", "drain_handle_events", "clear_handle_events",
                   "thread_guard_status", "set_thread_guard",
                   "drain_events", "drain_image_events", "clear_events",
                   "get_process_ppl", "terminate_process", "terminate_thread",
                   "add_process", "clear_processes", "add_key", "clear_keys",
                   "add_allow_process", "clear_allow_processes", "set_mode",
                   "set_protection_mode", "set_kernel_self_protection",
                   "set_self_protection", "set_driver_policy", "set_driver_hashes",
                   "clear_driver_hashes", "protect_process", "unprotect_process",
                   "set_ppl", "clear_ppl", "ppl_status",
                   "boot_guard_status", "set_boot_guard", "clear_boot_guard",
                   "boot_guard_events", "clear_boot_guard_events"):
        assert action in kernel_actions
    assert kernel_actions["drain_thread_events"]["permission"] == "events.read"
    assert kernel_actions["drain_handle_events"]["permission"] == "events.read"
    assert kernel_actions["clear_handle_events"]["permission"] == "driver.write"
    assert kernel_actions["set_thread_guard"]["permission"] == "driver.write"
    assert kernel_actions["handle_audit_status"]["permission"] == "driver.read"
    assert kernel_actions["thread_guard_status"]["permission"] == "driver.read"
    assert kernel_actions["terminate_process"]["permission"] == "driver.write"
    assert kernel_actions["protect_process"]["permission"] == "protection.write"
    assert kernel_actions["set_ppl"]["permission"] == "ppl.write"
    assert kernel_actions["ppl_status"]["permission"] == "ppl.read"
    assert set(catalog["drivers"]["filter"]["actions"]) == {
        "status", "access_status", "access_reapply", "access_clear"}
    assert set(catalog["drivers"]["wfp"]["actions"]) == {
        "status", "stats", "rules", "version", "rule_add", "rule_delete",
        "rules_apply", "rules_clear", "clear_rules",
        "lockdown_status", "lockdown_enable", "lockdown_release",
        "egress_guard_status", "egress_guard_enable", "egress_guard_clear",
        "sweep_guard_status", "sweep_guard_enable", "sweep_guard_clear",
        "port_scan_guard_status", "port_scan_guard_enable", "port_scan_guard_clear"}
    assert catalog["drivers"]["wfp"]["actions"]["rule_add"]["permission"] == "driver.write"
    assert catalog["drivers"]["wfp"]["actions"]["port_scan_guard_status"]["permission"] == "driver.read"
    assert catalog["drivers"]["wfp"]["actions"]["port_scan_guard_enable"]["permission"] == "driver.write"
    assert catalog["drivers"]["wfp"]["actions"]["port_scan_guard_clear"]["permission"] == "driver.write"
    assert catalog["drivers"]["wfp"]["actions"]["lockdown_status"]["permission"] == "driver.read"
    assert catalog["drivers"]["wfp"]["actions"]["lockdown_enable"]["permission"] == "driver.write"
    assert catalog["drivers"]["wfp"]["actions"]["lockdown_release"]["permission"] == "driver.write"
    assert catalog["drivers"]["wfp"]["actions"]["egress_guard_status"]["permission"] == "driver.read"
    assert catalog["drivers"]["wfp"]["actions"]["egress_guard_enable"]["permission"] == "driver.write"
    assert catalog["drivers"]["wfp"]["actions"]["egress_guard_clear"]["permission"] == "driver.write"
    assert catalog["drivers"]["wfp"]["actions"]["sweep_guard_status"]["permission"] == "driver.read"
    assert catalog["drivers"]["wfp"]["actions"]["sweep_guard_enable"]["permission"] == "driver.write"
    assert catalog["drivers"]["wfp"]["actions"]["sweep_guard_clear"]["permission"] == "driver.write"
    assert set(catalog["drivers"]["arp"]["actions"]) == {
        "status", "set_config", "clear", "events", "clear_events"}
    arp_actions = catalog["drivers"]["arp"]["actions"]
    assert arp_actions["status"]["permission"] == "driver.read"
    assert arp_actions["set_config"]["permission"] == "driver.write"
    assert arp_actions["clear"]["permission"] == "driver.write"
    assert arp_actions["events"]["permission"] == "events.read"
    assert arp_actions["clear_events"]["permission"] == "driver.write"
    guard_actions = catalog["drivers"]["guard"]["actions"]
    assert set(guard_actions) == {"status", "set_policy", "reset"}
    assert guard_actions["status"]["permission"] == "driver.read"
    assert guard_actions["set_policy"]["permission"] == "driver.write"
    wesp_actions = catalog["drivers"]["wesp"]["actions"]
    assert set(wesp_actions) == {
        "status", "probe", "exports", "tagging_status", "rules", "native_rules",
        "rules_evaluate", "schema", "start", "stop", "events", "clear_events", "metrics"}
    assert wesp_actions["start"]["permission"] == "driver.write"
    assert wesp_actions["rules_evaluate"]["permission"] == "driver.read"
    assert wesp_actions["schema"]["permission"] == "driver.read"
    assert wesp_actions["clear_events"]["permission"] == "driver.write"

    status = service.handle_request(peer, "drivers.status", {})
    assert status["all_available"] is True
    assert status["available"] == ["kernel", "filter", "wfp", "arp", "guard", "wesp", "api_guard"]
    drivers = status["drivers"]
    assert drivers["kernel"]["available"] is True
    assert drivers["kernel"]["component"] == "dreamav-kernel"
    assert drivers["filter"]["available"] is True
    assert drivers["filter"]["port"] == r"\DreamAVFilterStatusPort"
    assert drivers["wfp"]["available"] is True and drivers["wfp"]["ready"] is True
    assert drivers["arp"]["available"] is True
    assert drivers["arp"]["mode"] == "off"
    assert drivers["guard"]["available"] is True
    assert drivers["guard"]["file_mode"] == "allow"
    assert drivers["guard"]["owner"] is False
    assert drivers["wesp"]["available"] is True
    assert drivers["wesp"]["backend"] == "dreamav-wesp"
    assert drivers["api_guard"]["available"] is True
    assert drivers["api_guard"]["mode"] == "monitor"

    # Unavailable drivers are reported per driver instead of failing the request.
    service.drivers.filter_available = False
    service.drivers.wfp_available = False
    service.drivers.arp_available = False
    service.drivers.guard_available = False
    service.drivers.api_guard_available = False
    backend.available = False
    degraded = service.handle_request(peer, "drivers.status", {})
    assert degraded["all_available"] is False
    assert degraded["available"] == ["wesp"]
    for name in ("kernel", "filter", "wfp", "arp", "guard", "api_guard"):
        assert degraded["drivers"][name]["available"] is False
        assert degraded["drivers"][name]["error"]
    assert degraded["drivers"]["wesp"]["available"] is True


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
    assert set(status["drivers"]) == {"kernel", "filter", "wfp", "arp", "guard", "wesp", "api_guard"}
    assert status["drivers"]["kernel"]["available"] is True
    gateway.close()


def test_kernel_driver_full_action_surface_and_guards(tmp_path):
    from dreamav.partner.protect import ProcessProtectionManager

    backend = MockBackend()
    lookups = _FakeLookups({321: r"C:\Apps\agent.exe"}, {321: 7})
    manager = ProcessProtectionManager(
        backend, tmp_path / "features" / "protection.json",
        image_lookup=lookups.image, create_time_lookup=lookups.create_time,
        current_pid=9999)
    service, registry, _ = _make_service(
        tmp_path, backend=backend, protection_manager=manager)
    peer = registry.get(PEER_A)

    assert _invoke(service, peer, "kernel", "version")["result"]["ok"] is True
    driver_status = _invoke(service, peer, "kernel", "driver_status")["result"]
    assert driver_status["ok"] is True and driver_status["mode"] == "monitor"
    legacy_status = _invoke(service, peer, "kernel", "legacy_self_protection_status")["result"]
    assert legacy_status["ok"] is True and legacy_status["applied"] is False

    # Protection actions delegate to the manager (shared reference counting).
    protected = _invoke(service, peer, "kernel", "protect_process", {
        "process_id": 321, "image": r"C:\Apps\agent.exe", "create_time": 7,
        "label": "kernel action"})
    assert protected["ok"] is True
    assert protected["result"]["entry"]["owner_kind"] == "partner"
    assert 321 in backend.protected_pids
    assert _invoke(service, peer, "kernel", "ppl_status")["result"]["supported"] is True
    ppl = _invoke(service, peer, "kernel", "set_ppl", {"process_id": 321})
    assert ppl["ok"] is True and ppl["result"]["ppl"]["level"] == "antimalware"
    ppl_read = _invoke(service, peer, "kernel", "get_process_ppl", {
        "process_id": 321})["result"]
    assert ppl_read["ok"] is True and ppl_read["applied"] is True
    assert ppl_read["tracked"] is True
    cleared = _invoke(service, peer, "kernel", "clear_ppl", {"process_id": 321})
    assert cleared["ok"] is True and cleared["result"]["cleared"] is True

    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "kernel", "set_protection_mode", {"mode": "disabled"})
    conflict = _expect(excinfo, p.ERR_CONFLICT)
    assert conflict.details["reason"] == "protected_processes_active"

    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "kernel", "terminate_process", {"process_id": 321})
    _expect(excinfo, p.ERR_FORBIDDEN)
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "kernel", "terminate_process", {"process_id": 4})
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    terminated = _invoke(service, peer, "kernel", "terminate_process", {
        "process_id": 555, "create_time": 3})
    assert terminated["ok"] is True and terminated["result"]["terminated"] is True
    thread = _invoke(service, peer, "kernel", "terminate_thread", {
        "process_id": 555, "thread_id": 888})
    assert thread["ok"] is False and thread["result"]["ok"] is False
    assert thread["result"]["ntstatus"] == 0xC00000BB

    unprotected = _invoke(service, peer, "kernel", "unprotect_process", {
        "process_id": 321})
    assert unprotected["ok"] is True and unprotected["result"]["removed"] is True
    assert 321 not in backend.protected_pids
    assert _invoke(service, peer, "kernel", "set_protection_mode", {
        "mode": "disabled"})["ok"] is True

    # Kernel self-protection anchor cannot be disabled via the gateway.
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "kernel", "set_kernel_self_protection", {"enabled": False})
    forbidden = _expect(excinfo, p.ERR_FORBIDDEN)
    assert forbidden.details["reason"] == "loader_self_protection_immutable"
    enabled = _invoke(service, peer, "kernel", "set_kernel_self_protection", {
        "enabled": True})
    assert enabled["ok"] is True and backend.self_protection is True
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "kernel", "set_protection_mode", {"mode": "disabled"})
    conflict = _expect(excinfo, p.ERR_CONFLICT)
    assert conflict.details["reason"] == "loader_self_protection_active"

    legacy = _invoke(service, peer, "kernel", "set_self_protection", {
        "enabled": True, "confirm": True})
    assert legacy["ok"] is False and legacy["result"]["ntstatus"] == 0xC00000BB

    # Kernel block lists and registry keys.
    assert _invoke(service, peer, "kernel", "add_process", {
        "path": r"C:\Malware\bad.exe"})["ok"] is True
    assert r"C:\Malware\bad.exe" in backend.applied_process_blocks
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "kernel", "clear_processes")
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    service._applied_process.add(r"C:\Managed\bad.exe")
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "kernel", "clear_processes", {"confirm": True})
    conflict = _expect(excinfo, p.ERR_CONFLICT)
    assert conflict.details["reason"] == "managed_kernel_blocks"
    service._applied_process.clear()
    cleared_processes = _invoke(service, peer, "kernel", "clear_processes", {
        "confirm": True})
    assert cleared_processes["ok"] is True and backend.applied_process_blocks == []

    assert _invoke(service, peer, "kernel", "add_key", {
        "key": r"HKCU\Software\Test", "subtree": True, "value": "x"})["ok"] is True
    service._applied_registry.add((r"HKCU\Software\Test", True))
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "kernel", "clear_keys", {"confirm": True})
    _expect(excinfo, p.ERR_CONFLICT)
    service._applied_registry.clear()
    assert _invoke(service, peer, "kernel", "clear_keys", {
        "confirm": True})["ok"] is True
    assert backend.mock_keys == []

    assert _invoke(service, peer, "kernel", "add_allow_process", {
        "path": r"C:\Apps\trusted.exe"})["ok"] is True
    assert _invoke(service, peer, "kernel", "clear_allow_processes", {
        "confirm": True})["ok"] is True
    assert backend.allow_processes == []

    assert _invoke(service, peer, "kernel", "set_mode", {"mode": "block"})["ok"] is True
    assert backend.mode == "block"
    policy = _invoke(service, peer, "kernel", "set_driver_policy", {
        "block_names": ["evil.sys"], "allow_names": ["good.sys"], "enabled": True})
    assert policy["result"]["block_count"] == 1 and policy["result"]["allow_count"] == 1
    hashes = _invoke(service, peer, "kernel", "set_driver_hashes", {
        "hashes": ["ab" * 32]})
    assert hashes["result"]["hash_count"] == 1
    cleared_hashes = _invoke(service, peer, "kernel", "clear_driver_hashes")
    assert cleared_hashes["result"]["hash_count"] == 0
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "kernel", "set_driver_hashes", {"hashes": ["xyz"]})
    _expect(excinfo, p.ERR_INVALID_PARAMS)

    # Event queues.
    backend.events = [{
        "event": "process_create", "source": "r0", "category": "process",
        "action": "observed", "subject": {"pid": 1, "image": r"C:\x.exe"}}]
    drained = _invoke(service, peer, "kernel", "drain_events", {"limit": 10})
    assert drained["ok"] is True and drained["result"]["count"] == 1
    assert backend.events == []
    backend.mock_image_events = [{"image_path": r"C:\x.dll", "process_id": 1}]
    drained_image = _invoke(service, peer, "kernel", "drain_image_events", {"limit": 10})
    assert drained_image["ok"] is True and drained_image["result"]["count"] == 1
    backend.events = [{"event": "process_create"}]
    assert _invoke(service, peer, "kernel", "clear_events", {
        "confirm": True})["result"]["cleared"] == 1
    service.close()
    assert backend.self_protection is False


def test_wfp_partner_partition_and_filter_access_actions(tmp_path):
    service, registry, _backend = _make_service(tmp_path)
    peer = registry.get(PEER_A)

    # External/network-control rows must survive partner partition writes.
    service.drivers.mock_wfp_rules = [{"rule_id": 7, "action": "BLOCK"}]
    version = _invoke(service, peer, "wfp", "version")["result"]
    assert version["ok"] is True and version["ready"] is True

    applied = _invoke(service, peer, "wfp", "rules_apply", {"rules": [{
        "remote_address": "203.0.113.0/24", "remote_port": 443,
        "protocol": "TCP", "action": "BLOCK", "name": "partner"}]})
    assert applied["ok"] is True and applied["result"]["partner_count"] == 1
    assert applied["result"]["count"] == 2
    partner_id = applied["result"]["rules"][0]["rule_id"]
    assert partner_id == 0x4E440000
    assert any(rule["rule_id"] == 7 for rule in service.drivers.mock_wfp_rules)

    added = _invoke(service, peer, "wfp", "rule_add", {"rule": {
        "protocol": "UDP", "remote_port": 53, "action": "BLOCK"}})
    assert added["ok"] is True and added["result"]["rule"]["rule_id"] == 0x4E440001
    assert added["result"]["partner_count"] == 2
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wfp", "rule_add", {
            "rule_id": 0x4E440000,
            "rule": {"protocol": "UDP", "remote_port": 53, "action": "BLOCK"}})
    _expect(excinfo, p.ERR_CONFLICT)
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wfp", "rule_add", {"rule": {
            "protocol": "UDP", "remote_port": 53, "action": "BLOCK",
            "unknown": 1}})
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wfp", "rule_add", {
            "rule_id": 7, "rule": {"protocol": "UDP", "remote_port": 53,
                                   "action": "BLOCK"}})
    _expect(excinfo, p.ERR_INVALID_PARAMS)

    deleted = _invoke(service, peer, "wfp", "rule_delete", {
        "rule_id": 0x4E440001})
    assert deleted["ok"] is True and deleted["result"]["partner_count"] == 1
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wfp", "rule_delete", {"rule_id": 0x4E440001})
    _expect(excinfo, p.ERR_NOT_FOUND)

    rules = _invoke(service, peer, "wfp", "rules")["result"]
    assert rules["count"] == 2 and rules["generation"] >= 4
    cleared_partner = _invoke(service, peer, "wfp", "rules_clear")
    assert cleared_partner["ok"] is True and cleared_partner["result"]["partner_count"] == 0
    assert cleared_partner["result"]["count"] == 1

    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wfp", "clear_rules")
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wfp", "clear_rules", {"confirm": True})
    conflict = _expect(excinfo, p.ERR_CONFLICT)
    assert conflict.details["reason"] == "external_wfp_rules_active"
    service.drivers.mock_wfp_rules = []
    cleared = _invoke(service, peer, "wfp", "clear_rules", {"confirm": True})
    assert cleared["ok"] is True and cleared["result"]["count"] == 0

    # Filter access actions map to file_protect manager and refuse clearing
    # while effective file-protection rules exist.
    access = _invoke(service, peer, "filter", "access_status")["result"]
    assert access["ok"] is True and access["available"] is True
    assert access["applied"] is False
    target = tmp_path / "protected"
    target.mkdir()
    added_path = service.handle_request(peer, "file_protect.add_path", {
        "path": str(target), "kind": "directory"})
    assert added_path["apply"]["applied"] is True
    reapplied = _invoke(service, peer, "filter", "access_reapply")["result"]
    assert reapplied["ok"] is True and reapplied["applied"] is True
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "filter", "access_clear")
    conflict = _expect(excinfo, p.ERR_CONFLICT)
    assert conflict.details["reason"] == "file_protect_rules_active"
    item_id = added_path["item"]["id"]
    service.handle_request(peer, "file_protect.remove_path", {"item_id": item_id})
    reapply = _invoke(service, peer, "filter", "access_reapply")["result"]
    assert reapply["ok"] is True and reapply["applied"] is False
    cleared_access = _invoke(service, peer, "filter", "access_clear")["result"]
    assert cleared_access["ok"] is True and cleared_access["cleared"] is True


def test_loader_self_protection_lifecycle_and_background_poll(tmp_path):
    import time

    from dreamav.partner.protect import ProcessProtectionManager

    backend = MockBackend()
    lookups = _FakeLookups({777: r"C:\Apps\loader.exe"}, {777: 500})
    manager = ProcessProtectionManager(
        backend, tmp_path / "features" / "protection.json",
        image_lookup=lookups.image, create_time_lookup=lookups.create_time,
        current_pid=777)
    service, registry, _ = _make_service(
        tmp_path, backend=backend, protection_manager=manager)
    peer = registry.get(PEER_A)

    report = service.start_features(loader_pid=777, self_protect=True,
                                    background_poll_interval=None)
    assert report["ok"] is True
    assert report["loader_self_protection"]["ok"] is True
    assert report["loader_protection"]["entry"]["owner_kind"] == "loader"
    assert backend.self_protection is True and 777 in backend.protected_pids

    backend.events = [{
        "event": "process_create", "source": "r0", "category": "process",
        "action": "observed", "subject": {"pid": 1, "image": r"C:\x.exe"}}]
    # Background poll must pick the queued event up immediately on start, not
    # after a full interval.
    assert service.start_background_poll(0.5) is True
    deadline = time.time() + 1.0
    while time.time() < deadline and backend.events:
        time.sleep(0.01)
    assert backend.events == []
    assert service._background_last["processed"] >= 1
    service.stop_background_poll()

    service.close()
    assert backend.self_protection is False
    assert 777 not in backend.protected_pids
    assert all(entry["owner"] != "loader" for entry in service.protection.snapshot())
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer, "session.ping", {})
    _expect(excinfo, p.ERR_BACKEND_UNAVAILABLE)
    service.close()  # idempotent

    # Self-protect PPL failure surfaces a loader_ppl stage error (fail-closed
    # for the CLI) without crashing start_features.
    backend2 = MockBackend()
    backend2.ppl_supported = False
    lookups2 = _FakeLookups({777: r"C:\Apps\loader.exe"}, {777: 500})
    (tmp_path / "second").mkdir()
    manager2 = ProcessProtectionManager(
        backend2, tmp_path / "second" / "features" / "protection.json",
        image_lookup=lookups2.image, create_time_lookup=lookups2.create_time,
        current_pid=777)
    service2, _, _ = _make_service(
        tmp_path / "second", backend=backend2, protection_manager=manager2)
    report2 = service2.start_features(loader_pid=777, self_protect=True,
                                      self_protect_ppl=True,
                                      background_poll_interval=None)
    assert any(err["stage"] == "loader_ppl" for err in report2["errors"])
    service2.close()


def test_wesp_driver_full_surface_events_and_partner_rules(tmp_path):
    service, registry, backend = _make_service(
        tmp_path, b_permissions=["system.read", "events.read", "driver.read"])
    peer = registry.get(PEER_A)
    read_only_peer = registry.get(PEER_B)

    status = _invoke(service, peer, "wesp", "status")["result"]
    assert status["ok"] is True and status["mock"] is True
    assert status["running"] is False and status["state"] == "stopped"
    probe = _invoke(service, peer, "wesp", "probe")["result"]
    assert probe["ok"] is True and probe["installed"] is True and probe["loadable"] is True
    exports = _invoke(service, peer, "wesp", "exports")["result"]
    assert exports["ok"] is True and exports["missing"] == []
    tagging = _invoke(service, peer, "wesp", "tagging_status", {
        "image_path": r"C:\Apps\agent.exe"})["result"]
    assert tagging["ok"] is True and tagging["ready"] is True
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wesp", "tagging_status", {"image_path": ""})
    _expect(excinfo, p.ERR_INVALID_PARAMS)

    rules = _invoke(service, peer, "wesp", "rules")["result"]
    assert rules["ok"] is True and rules["rule_count"] > 0
    assert any(row["id"].startswith("wesp.process.") for row in rules["rules"])
    assert "events_covered" in rules["summary"]
    native = _invoke(service, peer, "wesp", "native_rules")["result"]
    assert native["ok"] is True and native["count"] > 0
    filtered = _invoke(service, peer, "wesp", "native_rules", {
        "event_type": 1000})["result"]
    assert filtered["count"] == native["count"]
    assert all(row["event_type"] == 1000 for row in filtered["rules"])
    empty_native = _invoke(service, peer, "wesp", "native_rules", {
        "event_type": 9999})["result"]
    assert empty_native["count"] == 0
    schema = _invoke(service, peer, "wesp", "schema")["result"]
    assert schema["ok"] is True and schema["schema_version"] == 1
    assert schema["event_count"] == 46 and len(schema["events"]) == 46
    assert schema["rule_count"] == rules["rule_count"]
    assert schema["native_rule_count"] == native["count"]
    assert schema["scan_strengths"] == ["fast", "balanced", "deep", "all"]
    assert 1000 in schema["native_block_event_types"]
    assert any(bit["name"] == "block" for bit in schema["capabilities"])
    process_event = next(row for row in schema["events"] if row["name"] == "process_create")
    assert process_event["code"] == 1000 and process_event["category"] == "process"
    assert "wesp.process.credential_dump_command" in process_event["covered_by"]
    assert process_event["native_block_supported"] is True
    assert schema["limits"]["event_buffer_max"] == 5000
    assert schema["limits"]["ingest_queue_max"] == 4096

    evaluated = _invoke(service, peer, "wesp", "rules_evaluate", {"event": {
        "event": "process_create", "event_type": 1000, "pid": 123,
        "image": r"C:\Users\Public\svchost.exe",
        "command_line": "svchost.exe -k netsvcs"}})["result"]
    assert evaluated["ok"] is True and evaluated["count"] >= 1
    assert evaluated["primary_match"]["id"].startswith("wesp.process.")
    dump = _invoke(service, peer, "wesp", "rules_evaluate", {"event": {
        "event": "process_create", "event_type": 1000, "pid": 124,
        "image": r"C:\Tools\procdump64.exe",
        "command_line": r"procdump64.exe -ma -accepteula 640 C:\Temp\lsass.dmp"}})["result"]
    assert dump["primary_match"]["id"] == "wesp.process.credential_dump_command"
    assert dump["primary_match"]["severity"] == "critical"
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wesp", "rules_evaluate", {"event": {"event": ""}})
    _expect(excinfo, p.ERR_INVALID_PARAMS)

    # Write actions require driver.write.
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, read_only_peer, "wesp", "start")
    forbidden = _expect(excinfo, p.ERR_FORBIDDEN)
    assert forbidden.details["required_permission"] == "driver.write"

    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wesp", "start", {"scan_strength": "quick"})
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    started = _invoke(service, peer, "wesp", "start", {
        "defense_rules": True, "active_block": True, "file_events": True,
        "all_events": True, "dedupe_seconds": 1, "scan_strength": "all"})
    assert started["ok"] is True and started["result"]["running"] is True
    assert started["result"]["state"] == "monitoring"
    again = _invoke(service, peer, "wesp", "start")
    assert again["ok"] is True and again["result"]["already_running"] is True

    # Partner dreamav.rule.v1 rules receive normalized WESP events.
    rule = {
        "schema": "dreamav.rule.v1", "id": "partner.wesp.matched",
        "title": "WESP event rule", "severity": "high", "action_hint": "alert",
        "events": ["process_create"], "enforcement": "alert", "enabled": True,
        "condition": {"field": "subject.image", "op": "iequals",
                      "value": r"C:\Users\Public\wesp-bad.exe"},
    }
    service.rules.create_rule(PEER_A, rule)
    runtime = service.drivers._wesp
    seq = runtime.inject_event({
        "event": "process_create", "event_type": 1000, "pid": 4321,
        "parent_pid": 100, "image": r"C:\Users\Public\wesp-bad.exe",
        "command_line": r"C:\Users\Public\wesp-bad.exe --run"})
    assert seq >= 1
    polled = service.handle_request(peer, "events.poll", {"since_seq": 0})
    assert len(polled["events"]) == 1
    matched = polled["events"][0]["event"]
    assert "partner.wesp.matched" in matched["object"]["matched_rules"]
    assert "source:wesp" in matched["labels"]
    assert matched["subject"]["image"] == r"C:\Users\Public\wesp-bad.exe"

    events = _invoke(service, peer, "wesp", "events", {"limit": 10})["result"]
    assert events["ok"] is True and events["count"] == 1
    assert events["events"][0]["event"]["event"] == "process_create"
    assert events["events"][0]["category"] == "process"
    assert events["events"][0]["matched"] is False  # raw event carries no WESP defense annotation
    drained = _invoke(service, peer, "wesp", "events", {
        "limit": 10, "drain": True})["result"]
    assert drained["count"] == 1 and drained["remaining"] == 0

    # Event buffer filters (event/category/matched_only/since_seq) and filtered drain.
    first_seq = runtime.inject_event({
        "event": "process_create", "event_type": 1000, "pid": 4322,
        "image": r"C:\Users\Public\wesp-bad.exe", "command_line": "wesp-bad.exe"})
    second_seq = runtime.inject_event({
        "event": "thread_create", "event_type": 1, "pid": 4321,
        "target_pid": 4322, "remote": True})
    third_seq = runtime.inject_event({
        "event": "file_create", "event_type": 2000, "pid": 4323,
        "path": r"C:\Users\Public\dropped.exe",
        "defense_matches": [{"id": "wesp.file.user_writable_drop", "severity": "high"}]})
    assert first_seq < second_seq < third_seq
    by_event = _invoke(service, peer, "wesp", "events", {
        "event": "process_create"})["result"]
    assert by_event["count"] == 1 and by_event["events"][0]["seq"] == first_seq
    by_category = _invoke(service, peer, "wesp", "events", {
        "category": "thread"})["result"]
    assert by_category["count"] == 1 and by_category["events"][0]["seq"] == second_seq
    matched_only = _invoke(service, peer, "wesp", "events", {
        "matched_only": True})["result"]
    assert matched_only["count"] == 1
    assert matched_only["events"][0]["seq"] == third_seq
    assert matched_only["events"][0]["matched"] is True
    since = _invoke(service, peer, "wesp", "events", {"since_seq": first_seq})["result"]
    assert since["count"] == 2
    assert [row["seq"] for row in since["events"]] == [second_seq, third_seq]
    filtered_drain = _invoke(service, peer, "wesp", "events", {
        "event": "thread_create", "drain": True})["result"]
    assert filtered_drain["count"] == 1 and filtered_drain["remaining"] == 2
    left = _invoke(service, peer, "wesp", "events", {"limit": 10})["result"]
    assert left["count"] == 2
    assert [row["seq"] for row in left["events"]] == [first_seq, third_seq]
    for bad_params in ({"event": ""}, {"category": 3}, {"since_seq": -1},
                       {"matched_only": "yes"}):
        with pytest.raises(p.ProtocolError) as excinfo:
            _invoke(service, peer, "wesp", "events", bad_params)
        _expect(excinfo, p.ERR_INVALID_PARAMS)

    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wesp", "clear_events")
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    cleared = _invoke(service, peer, "wesp", "clear_events", {"confirm": True})
    assert cleared["result"]["cleared"] == 2

    metrics = _invoke(service, peer, "wesp", "metrics")["result"]
    assert metrics["ok"] is True and metrics["events"] == 0
    assert metrics["ingest_processed"] >= 4 and metrics["ingest_errors"] == 0
    assert metrics["ingest_queue"] == 0 and metrics["buffer_events"] == 0
    stopped = _invoke(service, peer, "wesp", "stop")
    assert stopped["ok"] is True and stopped["result"]["state"] == "stopped"
    assert _invoke(service, peer, "wesp", "status")["result"]["running"] is False

    # Normalized context shape is stable for rule matching.
    from dreamav.partner.wesp_runtime import wesp_event_context
    ctx = wesp_event_context({
        "event": "reg_set_value", "event_type": 7003, "pid": 9,
        "path": r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "value_name": "evil"})
    assert ctx["category"] == "registry" and ctx["source"] == "wesp"
    assert ctx["object"]["registry_path"].endswith("Run")
    assert ctx["object"]["value_name"] == "evil"
    service.close()
    assert service.drivers._wesp.mock is True


def test_wesp_runtime_async_ingest_is_nonblocking_and_handles_errors(tmp_path):
    class BlockingService:
        feature_dir = tmp_path

        def __init__(self):
            self.entered = threading.Event()
            self.gate = threading.Event()
            self.contexts = []

        def ingest_wesp_event(self, context):
            self.entered.set()
            self.gate.wait(3.0)
            self.contexts.append(context)

    blocking = BlockingService()
    runtime = WespRuntime(blocking, mock=True)
    runtime.start({"active_block": True})
    first = runtime.inject_event({
        "event": "process_create", "event_type": 1000, "pid": 1,
        "image": r"C:\Users\Public\slow.exe"}, wait=False)
    assert first == 1
    assert blocking.entered.wait(2.0)
    # Rule evaluation is blocked in the service, but buffer/status/metrics stay responsive.
    assert runtime.status()["running"] is True
    assert runtime.events({"limit": 10})["count"] == 1
    assert runtime.metrics()["ingest_processed"] == 0
    blocking.gate.set()
    second = runtime.inject_event({
        "event": "process_create", "event_type": 1000, "pid": 2,
        "image": r"C:\Users\Public\next.exe"})
    assert second == 2
    metrics = runtime.metrics()
    assert metrics["ingest_processed"] == 2 and metrics["ingest_errors"] == 0
    assert len(blocking.contexts) == 2
    assert blocking.contexts[0]["subject"]["image"] == r"C:\Users\Public\slow.exe"
    runtime.close()
    assert runtime.inject_event({"event": "thread_create", "event_type": 1}) == 0

    class FailingService:
        feature_dir = tmp_path

        def ingest_wesp_event(self, context):
            raise RuntimeError("rule engine exploded")

    failing = WespRuntime(FailingService(), mock=True)
    seq = failing.inject_event({
        "event": "process_create", "event_type": 1000, "pid": 3,
        "image": r"C:\Users\Public\boom.exe"})
    assert seq == 1
    state = failing.metrics()
    assert state["ingest_processed"] == 1 and state["ingest_errors"] == 1
    assert "RuntimeError: rule engine exploded" in state["ingest_last_error"]
    assert state["events"] == 1  # raw event still buffered for diagnostics
    failing.close()


def test_wesp_runtime_restarts_monitor_when_options_change(tmp_path, monkeypatch):
    class FakeMonitor:
        def __init__(self):
            self.state = "stopped"
            self.calls = []
            self.stop_calls = 0

        def status(self):
            return {"state": self.state, "running": self.state == "monitoring"}

        def start(self, duration, event_callback=None, **kwargs):
            self.calls.append({"duration": duration, **kwargs})
            if self.state in ("starting", "monitoring", "degraded"):
                return {"ok": True, "state": self.state, "already_running": True}
            self.state = "monitoring"
            return {"ok": True, "state": "monitoring", "running": True, "client": "fake"}

        def stop(self):
            self.stop_calls += 1
            self.state = "stopped"
            return {"ok": True, "state": "stopped", "stopped": True}

    class Service:
        feature_dir = tmp_path

        def ingest_wesp_event(self, context):
            return None

    fake = FakeMonitor()
    runtime = WespRuntime(Service(), mock=False)

    def _fake_ensure_monitor():
        runtime._monitor = fake
        return fake

    monkeypatch.setattr(runtime, "_ensure_monitor", _fake_ensure_monitor)

    first = runtime.start({"defense_rules": True, "active_block": False})
    assert first["ok"] is True and first["restarted"] is False
    assert runtime.start({"defense_rules": True, "active_block": False})["already_running"] is True
    assert fake.stop_calls == 0 and len(fake.calls) == 2
    runtime.inject_event({"event": "thread_create", "event_type": 1, "pid": 1})
    assert runtime.events({"limit": 10})["count"] == 1

    changed = runtime.start({"defense_rules": True, "active_block": True})
    assert changed["ok"] is True and changed["restarted"] is True
    assert fake.stop_calls == 1 and len(fake.calls) == 3
    assert fake.calls[-1]["active_block"] is True
    status = runtime.status()
    assert status["running"] is True and status["options"]["active_block"] is True
    # Fresh start resets buffer/seq.
    assert runtime.events({"limit": 10})["count"] == 0
    assert runtime.inject_event({"event": "thread_create", "event_type": 1, "pid": 2}) == 1
    stopped = runtime.stop()
    assert stopped["ok"] is True and fake.stop_calls == 2
    assert runtime.status()["options"] == {}
    runtime.close()


def test_wesp_runtime_below_windows_11_returns_unsupported_reason(tmp_path):
    class FakeMonitor:
        def status(self):
            return {"state": "stopped", "running": False}

        def start(self, duration, event_callback=None, **kwargs):
            return {"ok": False, "state": "unsupported",
                    "reason": "wesp_requires_windows_11",
                    "error": "当前系统低于 Windows 11，WESP 不可用"}

        def stop(self):
            return {"ok": True, "state": "stopped"}

    class Service:
        feature_dir = tmp_path

    runtime = WespRuntime(Service(), mock=False)
    fake = FakeMonitor()
    runtime._monitor = fake
    with pytest.raises(p.ProtocolError) as excinfo:
        runtime.start({})
    err = excinfo.value
    assert err.code == p.ERR_BACKEND_UNAVAILABLE
    assert err.retryable is False
    assert err.details["reason"] == "wesp_requires_windows_11"
    assert "低于 Windows 11" in err.message
    probe = WespRuntime(Service(), mock=True).probe()
    assert probe["os_supported"] is True and probe["requires_windows_11"] is True


def test_rule_store_enabled_rules_cache_invalidation(tmp_path):
    store = RuleStore(tmp_path / "rules")
    rule = {
        "schema": "dreamav.rule.v1", "id": "partner.cache.one",
        "title": "cache test rule", "enabled": True, "severity": "high",
        "action_hint": "alert", "enforcement": "alert",
        "events": ["process_create"],
        "condition": {"field": "subject.image", "op": "iequals",
                      "value": r"C:\Temp\none.exe"},
    }
    created = store.create_rule(PEER_A, rule)
    first = store.enabled_rules(PEER_A)
    assert len(first) == 1 and first[0]["id"] == "partner.cache.one"
    assert store.enabled_rules(PEER_A) is first
    store.set_enabled(PEER_A, created["id"], False)
    updated = store.enabled_rules(PEER_A)
    assert updated == ()


def test_drivers_handle_audit_thread_guard_and_wfp_lockdown(tmp_path):
    service, registry, backend = _make_service(tmp_path)
    peer = registry.get(PEER_A)

    handle_status = _invoke(service, peer, "kernel", "handle_audit_status")["result"]
    assert handle_status["ok"] is True and handle_status["max_events"] == 256
    assert _invoke(service, peer, "kernel", "thread_guard_status")["result"]["enabled"] is False
    backend.mock_handle_events = [
        {"caller_process_id": 10, "target_process_id": 20, "operation": "create"},
        {"caller_process_id": 11, "target_process_id": 21, "operation": "duplicate"},
    ]
    backend.mock_handle_total_reduced = 2
    assert _invoke(service, peer, "kernel", "handle_audit_status")["result"]["queued_events"] == 2
    first = _invoke(service, peer, "kernel", "drain_handle_events", {"limit": 1})["result"]
    assert first["count"] == 1 and first["events"][0]["caller_process_id"] == 10
    rest = _invoke(service, peer, "kernel", "drain_handle_events")["result"]
    assert rest["count"] == 1 and rest["events"][0]["operation"] == "duplicate"
    for bad in ({"limit": 0}, {"limit": 65}, {"limit": True}):
        with pytest.raises(p.ProtocolError) as excinfo:
            _invoke(service, peer, "kernel", "drain_handle_events", bad)
        _expect(excinfo, p.ERR_INVALID_PARAMS)
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "kernel", "clear_handle_events")
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    assert _invoke(service, peer, "kernel", "clear_handle_events",
                   {"confirm": True})["ok"] is True
    assert _invoke(service, peer, "kernel", "handle_audit_status")["result"]["queued_events"] == 0

    enabled = _invoke(service, peer, "kernel", "set_thread_guard", {"enabled": True})
    assert enabled["ok"] is True and enabled["result"]["enabled"] is True
    assert _invoke(service, peer, "kernel", "thread_guard_status")["result"]["enabled"] is True
    disabled = _invoke(service, peer, "kernel", "set_thread_guard", {"enabled": False})
    assert disabled["result"]["enabled"] is False
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "kernel", "set_thread_guard", {"enabled": 1})
    _expect(excinfo, p.ERR_INVALID_PARAMS)

    wfp_version = _invoke(service, peer, "wfp", "version")["result"]
    assert wfp_version["version"] == "1.8.0"
    assert wfp_version["capabilities"]["lockdown"] is True
    assert wfp_version["capabilities"]["egress_guard"] is True
    assert wfp_version["capabilities"]["sweep_guard"] is True
    assert wfp_version["capabilities"]["port_scan_guard"] is True
    status = _invoke(service, peer, "wfp", "lockdown_status")["result"]
    assert status["ok"] is True and status["lockdown"]["active"] is False
    locked = _invoke(service, peer, "wfp", "lockdown_enable", {
        "ttl_seconds": 120, "allow_process_ids": [4, 100], "name": "应急锁定"})
    assert locked["ok"] is True
    state = locked["result"]["lockdown"]
    assert state["active"] is True and state["name"] == "应急锁定"
    assert state["allow_process_ids"][:2] == [4, 100]
    assert _invoke(service, peer, "wfp", "lockdown_status")["result"]["lockdown"]["active"] is True
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wfp", "lockdown_release")
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    released = _invoke(service, peer, "wfp", "lockdown_release", {"confirm": True})["result"]
    assert released["released"] is True and released["lockdown"]["active"] is False
    for bad in (
        {"ttl_seconds": -1}, {"ttl_seconds": 86401}, {"ttl_seconds": True},
        {"allow_process_ids": "4"}, {"allow_process_ids": [0]},
        {"allow_process_ids": [4, 4]}, {"allow_process_ids": list(range(1, 10))},
        {"allow_process_ids": [True]}, {"name": "bad\x00name"}, {"name": "x" * 64},
        {"name": 5},
    ):
        with pytest.raises(p.ProtocolError) as excinfo:
            _invoke(service, peer, "wfp", "lockdown_enable", bad)
        _expect(excinfo, p.ERR_INVALID_PARAMS)

    egress_off = _invoke(service, peer, "wfp", "egress_guard_status")["result"]
    assert egress_off["ok"] is True and egress_off["egress_guard"]["active"] is False
    egress = _invoke(service, peer, "wfp", "egress_guard_enable", {
        "mode": "monitor", "window_seconds": 5, "connection_threshold": 8,
        "target_threshold": 4, "cooldown_seconds": 0,
        "allow_process_ids": [4, 100], "name": "出口守卫"})["result"]
    state = egress["egress_guard"]
    assert state["active"] is True and state["mode"] == "monitor"
    assert state["window_seconds"] == 5 and state["connection_threshold"] == 8
    assert state["target_threshold"] == 4 and state["allow_process_ids"] == [4, 100]
    assert state["name"] == "出口守卫"
    brake = _invoke(service, peer, "wfp", "egress_guard_enable", {
        "mode": "brake", "window_seconds": 20, "cooldown_seconds": 45,
        "evict": True})["result"]["egress_guard"]
    assert brake["mode"] == "brake" and brake["evict"] is True
    assert brake["cooldown_seconds"] == 45 and brake["flags"] == 1
    assert _invoke(service, peer, "wfp", "egress_guard_status")[
        "result"]["egress_guard"]["mode"] == "brake"
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wfp", "egress_guard_clear")
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    cleared = _invoke(service, peer, "wfp", "egress_guard_clear",
                      {"confirm": True})["result"]
    assert cleared["released"] is True and cleared["egress_guard"]["active"] is False
    off = _invoke(service, peer, "wfp", "egress_guard_enable",
                  {"mode": "off"})["result"]
    assert off["released"] is True and off["egress_guard"]["active"] is False
    for bad in (
        {"mode": "deny"}, {"mode": 1}, {"window_seconds": 0},
        {"window_seconds": 61}, {"connection_threshold": 0},
        {"connection_threshold": 4097}, {"target_threshold": 0},
        {"target_threshold": 17}, {"mode": "brake", "cooldown_seconds": 0},
        {"cooldown_seconds": 3601}, {"evict": 1}, {"allow_process_ids": "4"},
        {"allow_process_ids": [0]}, {"allow_process_ids": [4, 4]},
        {"allow_process_ids": list(range(1, 34))}, {"name": "bad\x00name"},
        {"name": "x" * 64}, {"name": 5},
    ):
        with pytest.raises(p.ProtocolError) as excinfo:
            _invoke(service, peer, "wfp", "egress_guard_enable", bad)
        _expect(excinfo, p.ERR_INVALID_PARAMS)

    sweep_off = _invoke(service, peer, "wfp", "sweep_guard_status")["result"]
    assert sweep_off["ok"] is True and sweep_off["sweep_guard"]["active"] is False
    sweep = _invoke(service, peer, "wfp", "sweep_guard_enable", {
        "mode": "monitor", "window_seconds": 6, "connection_threshold": 9,
        "port_threshold": 3, "cooldown_seconds": 0,
        "allow_sources": ["203.0.113.5", "::ffff:198.51.100.7"], "name": "入站守卫"})["result"]
    state = sweep["sweep_guard"]
    assert state["active"] is True and state["mode"] == "monitor"
    assert state["window_seconds"] == 6 and state["connection_threshold"] == 9
    assert state["port_threshold"] == 3
    assert state["allow_sources"] == ["203.0.113.5", "198.51.100.7"]
    assert state["name"] == "入站守卫"
    sweep_brake = _invoke(service, peer, "wfp", "sweep_guard_enable", {
        "mode": "brake", "window_seconds": 20, "cooldown_seconds": 45,
        "allow_sources": ["2001:db8::1"], "evict": True})["result"]["sweep_guard"]
    assert sweep_brake["mode"] == "brake" and sweep_brake["evict"] is True
    assert sweep_brake["cooldown_seconds"] == 45 and sweep_brake["flags"] == 1
    assert _invoke(service, peer, "wfp", "sweep_guard_status")[
        "result"]["sweep_guard"]["mode"] == "brake"
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wfp", "sweep_guard_clear")
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    sweep_cleared = _invoke(service, peer, "wfp", "sweep_guard_clear",
                            {"confirm": True})["result"]
    assert sweep_cleared["released"] is True and sweep_cleared["sweep_guard"]["active"] is False
    sweep_off = _invoke(service, peer, "wfp", "sweep_guard_enable",
                        {"mode": "off"})["result"]
    assert sweep_off["released"] is True and sweep_off["sweep_guard"]["active"] is False
    for bad in (
        {"mode": "deny"}, {"mode": 1}, {"window_seconds": 0},
        {"window_seconds": 61}, {"connection_threshold": 0},
        {"connection_threshold": 4097}, {"port_threshold": 0},
        {"port_threshold": 17}, {"mode": "brake", "cooldown_seconds": 0},
        {"cooldown_seconds": 3601}, {"evict": 1}, {"allow_sources": "203.0.113.5"},
        {"allow_sources": [0]}, {"allow_sources": ["bad"]},
        {"allow_sources": ["203.0.113.5", "::ffff:203.0.113.5"]},
        {"allow_sources": ["0.0.0.0"]}, {"allow_sources": ["224.0.0.1"]},
        {"allow_sources": ["255.255.255.255"]}, {"allow_sources": ["ff02::1"]},
        {"allow_sources": [f"203.0.113.{i}" for i in range(1, 10)]},
        {"name": "bad\x00name"}, {"name": "x" * 64},
        {"name": "😀" * 32}, {"name": "\ud800"}, {"name": 5},
    ):
        with pytest.raises(p.ProtocolError) as excinfo:
            _invoke(service, peer, "wfp", "sweep_guard_enable", bad)
        _expect(excinfo, p.ERR_INVALID_PARAMS)

    scan_off = _invoke(service, peer, "wfp", "port_scan_guard_status")["result"]
    assert scan_off["ok"] is True and scan_off["port_scan_guard"]["active"] is False
    scan = _invoke(service, peer, "wfp", "port_scan_guard_enable", {
        "mode": "monitor", "window_seconds": 7, "host_threshold": 5,
        "port_threshold": 11, "cooldown_seconds": 0,
        "allow_process_ids": [4, 100], "name": "端口扫描守卫"})["result"]
    state = scan["port_scan_guard"]
    assert state["active"] is True and state["mode"] == "monitor"
    assert state["window_seconds"] == 7 and state["host_threshold"] == 5
    assert state["port_threshold"] == 11 and state["allow_process_ids"] == [4, 100]
    assert state["name"] == "端口扫描守卫"
    scan_brake = _invoke(service, peer, "wfp", "port_scan_guard_enable", {
        "mode": "brake", "window_seconds": 20, "cooldown_seconds": 45,
        "evict": True})["result"]["port_scan_guard"]
    assert scan_brake["mode"] == "brake" and scan_brake["evict"] is True
    assert scan_brake["cooldown_seconds"] == 45 and scan_brake["flags"] == 1
    assert _invoke(service, peer, "wfp", "port_scan_guard_status")[
        "result"]["port_scan_guard"]["mode"] == "brake"
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(service, peer, "wfp", "port_scan_guard_clear")
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    scan_cleared = _invoke(service, peer, "wfp", "port_scan_guard_clear",
                           {"confirm": True})["result"]
    assert scan_cleared["released"] is True and scan_cleared["port_scan_guard"]["active"] is False
    scan_off = _invoke(service, peer, "wfp", "port_scan_guard_enable",
                       {"mode": "off"})["result"]
    assert scan_off["released"] is True and scan_off["port_scan_guard"]["active"] is False
    for bad in (
        {"mode": "deny"}, {"mode": 1}, {"window_seconds": 0},
        {"window_seconds": 61}, {"host_threshold": 0}, {"host_threshold": 17},
        {"port_threshold": 0}, {"port_threshold": 33},
        {"mode": "brake", "cooldown_seconds": 0}, {"cooldown_seconds": 3601},
        {"evict": 1}, {"allow_process_ids": "4"}, {"allow_process_ids": [0]},
        {"allow_process_ids": [4, 4]},
        {"allow_process_ids": list(range(1, 18))},
        {"name": "bad\x00name"}, {"name": "x" * 64},
        {"name": "😀" * 32}, {"name": "\ud800"}, {"name": 5},
    ):
        with pytest.raises(p.ProtocolError) as excinfo:
            _invoke(service, peer, "wfp", "port_scan_guard_enable", bad)
        _expect(excinfo, p.ERR_INVALID_PARAMS)

    service.drivers.wfp_ready = False
    for action, params in (("lockdown_status", {}), ("lockdown_enable", {}),
                           ("lockdown_release", {"confirm": True}),
                           ("egress_guard_status", {}), ("egress_guard_enable", {}),
                           ("egress_guard_clear", {"confirm": True}),
                           ("sweep_guard_status", {}), ("sweep_guard_enable", {}),
                           ("sweep_guard_clear", {"confirm": True}),
                           ("port_scan_guard_status", {}),
                           ("port_scan_guard_enable", {}),
                           ("port_scan_guard_clear", {"confirm": True})):
        with pytest.raises(p.ProtocolError) as excinfo:
            _invoke(service, peer, "wfp", action, params)
        _expect(excinfo, p.ERR_BACKEND_UNAVAILABLE)
    service.drivers.wfp_ready = True

    # Read-only actions stay read-only when the partner lacks driver.write.
    ro_dir = tmp_path / "readonly-peer"
    ro_dir.mkdir()
    ro_service, ro_registry, _ = _make_service(
        ro_dir, b_permissions=["driver.read", "events.read"])
    readonly_peer = ro_registry.get(PEER_B)
    assert _invoke(ro_service, readonly_peer, "kernel", "handle_audit_status")["ok"] is True
    assert _invoke(ro_service, readonly_peer, "kernel", "thread_guard_status")["ok"] is True
    assert _invoke(ro_service, readonly_peer, "wfp", "lockdown_status")["ok"] is True
    assert _invoke(ro_service, readonly_peer, "wfp", "egress_guard_status")["ok"] is True
    assert _invoke(ro_service, readonly_peer, "wfp", "sweep_guard_status")["ok"] is True
    assert _invoke(ro_service, readonly_peer, "wfp", "port_scan_guard_status")["ok"] is True
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(ro_service, readonly_peer, "wfp", "lockdown_enable", {})
    _expect(excinfo, p.ERR_FORBIDDEN)
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(ro_service, readonly_peer, "wfp", "egress_guard_enable", {})
    _expect(excinfo, p.ERR_FORBIDDEN)
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(ro_service, readonly_peer, "wfp", "egress_guard_clear", {"confirm": True})
    _expect(excinfo, p.ERR_FORBIDDEN)
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(ro_service, readonly_peer, "wfp", "sweep_guard_enable", {})
    _expect(excinfo, p.ERR_FORBIDDEN)
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(ro_service, readonly_peer, "wfp", "sweep_guard_clear", {"confirm": True})
    _expect(excinfo, p.ERR_FORBIDDEN)
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(ro_service, readonly_peer, "wfp", "port_scan_guard_enable", {})
    _expect(excinfo, p.ERR_FORBIDDEN)
    with pytest.raises(p.ProtocolError) as excinfo:
        _invoke(ro_service, readonly_peer, "wfp", "port_scan_guard_clear", {"confirm": True})
    _expect(excinfo, p.ERR_FORBIDDEN)


def test_boot_guard_and_arp_mock_actions_and_confirmation(tmp_path):
    service, registry, _ = _make_service(tmp_path)
    peer = registry.get(PEER_A)

    def res(driver, action, params=None):
        return _invoke(service, peer, driver, action, params)["result"]

    boot = res("kernel", "boot_guard_status", {})
    assert boot["mode"] == "off" and boot["active"] is False
    skipped = res("kernel", "set_boot_guard", {
        "mode": "block", "protected_bytes": 2097152, "allow_pids": [1234]})
    assert skipped["mode"] == "block" and skipped["active"] is True
    assert skipped["protected_bytes"] == 2097152 and skipped["allow_pids"] == [1234]
    events = res("kernel", "boot_guard_events", {"limit": 8})
    assert events["events"] == [] and events["count"] == 0
    with pytest.raises(p.ProtocolError) as excinfo:
        res("kernel", "set_boot_guard", {"mode": "off"})
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    off = res("kernel", "set_boot_guard",
                  {"mode": "off", "confirm": True})
    assert off["mode"] == "off" and off["active"] is False
    with pytest.raises(p.ProtocolError) as excinfo:
        res("kernel", "clear_boot_guard", {})
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    cleared = res("kernel", "clear_boot_guard", {"confirm": True})
    assert cleared["mode"] == "off"
    for bad in ({"mode": "block", "protected_bytes": 128},
                {"mode": "block", "allow_pids": [1, 2, 3, 4, 5, 6, 7, 8, 9]},
                {"mode": "warp"}):
        with pytest.raises(p.ProtocolError) as excinfo:
            res("kernel", "set_boot_guard", bad)
        _expect(excinfo, p.ERR_INVALID_PARAMS)
    with pytest.raises(p.ProtocolError) as excinfo:
        res("kernel", "clear_boot_guard_events", {})
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    assert res("kernel", "clear_boot_guard_events", {"confirm": True})["ok"] is True

    status = res("arp", "status", {})
    assert status["mode"] == "off" and status["active"] is False
    configured = res("arp", "set_config", {
        "mode": "block",
        "flags": ["learn_gateway"],
        "block_reasons": ["gateway_mismatch", "duplicate_claim"],
        "window_seconds": 60,
        "gateway_ip": "192.168.1.1",
        "gateway_mac": "aa:bb:cc:dd:ee:ff",
        "bindings": [{"ip": "192.168.1.10", "mac": "12:22:33:44:55:66"}],
    })
    assert configured["mode"] == "block" and configured["active"] is True
    assert configured["binding_count"] == 1
    assert configured["flag_names"] == ["learn_gateway"]
    assert configured["block_reason_names"] == ["gateway_mismatch", "duplicate_claim"]
    assert configured["gateway_ip"] == "192.168.1.1"
    assert configured["gateway_mac"] == "aa:bb:cc:dd:ee:ff"
    events = res("arp", "events", {"limit": 16})
    assert events["events"] == [] and events["count"] == 0
    with pytest.raises(p.ProtocolError) as excinfo:
        res("arp", "set_config", {"mode": "off"})
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    with pytest.raises(p.ProtocolError) as excinfo:
        res("arp", "clear", {})
    _expect(excinfo, p.ERR_INVALID_PARAMS)
    cleared_arp = res("arp", "clear", {"confirm": True})
    assert cleared_arp["mode"] == "off" and cleared_arp["binding_count"] == 0
    for bad in (
        {"mode": "block", "window_seconds": 2},
        {"mode": "block", "gateway_ip": "not-an-ip"},
        {"mode": "block", "bindings": [{"ip": "0.0.0.0", "mac": "aa:bb:cc:dd:ee:ff"}]},
        {"mode": "block", "bindings": [{"ip": "192.168.1.2", "mac": "nope"}]},
        {"mode": "block", "flags": ["bogus"]},
        {"mode": "block", "block_reasons": ["bogus"]},
    ):
        with pytest.raises(p.ProtocolError) as excinfo:
            res("arp", "set_config", bad)
        _expect(excinfo, p.ERR_INVALID_PARAMS)
    with pytest.raises(p.ProtocolError) as excinfo:
        res("arp", "clear_events", {})
    _expect(excinfo, p.ERR_INVALID_PARAMS)


def test_boot_guard_and_arp_events_feed_partner_rules(tmp_path):
    service, registry, backend = _make_service(tmp_path)
    peer = registry.get(PEER_A)
    service.rules.create_rule(PEER_A, {
        "schema": "dreamav.rule.v1", "id": "partner.alpha.boot_write",
        "title": "Boot protected-region write", "severity": "critical",
        "action_hint": "alert", "enforcement": "alert",
        "events": ["boot_raw_write"], "enabled": True,
        "condition": {"field": "object.length", "op": "gt", "value": 0},
    })
    service.rules.create_rule(PEER_A, {
        "schema": "dreamav.rule.v1", "id": "partner.alpha.arp_gateway",
        "title": "ARP gateway mismatch", "severity": "high",
        "action_hint": "alert", "enforcement": "alert",
        "events": ["arp_guard_event"], "enabled": True,
        "condition": {"field": "object.sender_ip", "op": "equals",
                      "value": "10.0.0.66"},
    })
    backend.mock_boot_events.append({
        "time": 111, "disk_index": 0, "operation": 1,
        "operation_name": "raw_write", "process_id": 4242, "blocked": 1,
        "data_length": 512, "offset": 0, "length": 512,
    })
    boot = _invoke(service, peer, "kernel", "boot_guard_events", {"limit": 8})["result"]
    assert boot["count"] == 1 and boot["evaluated"] == 1
    service.drivers.mock_arp_events.append({
        "time": 222, "interface_index": 7, "direction": "inbound",
        "operation": "reply", "reasons": 1, "reason_names": ["gateway_mismatch"],
        "blocked": True, "sender_mac": "12:22:33:44:55:66", "sender_ip": "10.0.0.66",
        "target_mac": "aa:bb:cc:dd:ee:ff", "target_ip": "10.0.0.1",
    })
    arp = _invoke(service, peer, "arp", "events", {"limit": 8})["result"]
    assert arp["count"] == 1 and arp["evaluated"] == 1
    polled = service.handle_request(peer, "events.poll", {"since_seq": 0})
    assert len(polled["events"]) == 2
    by_rule = {}
    for row in polled["events"]:
        alert = row["event"]
        for rule_id in alert["object"]["matched_rules"]:
            by_rule[rule_id] = alert
    boot_alert = by_rule["partner.alpha.boot_write"]
    assert boot_alert["category"] == "volume" and boot_alert["action"] == "alerted"
    assert boot_alert["object"]["source_event"] == "boot_raw_write"
    assert boot_alert["object"]["event_data"]["disk_index"] == 0
    assert boot_alert["object"]["event_data"]["length"] == 512
    assert boot_alert["subject"]["pid"] == 4242
    arp_alert = by_rule["partner.alpha.arp_gateway"]
    assert arp_alert["category"] == "network" and arp_alert["action"] == "alerted"
    assert arp_alert["object"]["event_data"]["gateway_mismatch"] is True
    assert arp_alert["object"]["event_data"]["sender_ip"] == "10.0.0.66"
    assert arp_alert["subject"]["ip"] == "10.0.0.66"


def _seed_guard_events(backend, service):
    backend.mock_boot_events.append({
        "time": 111, "disk_index": 1, "operation": 2,
        "operation_name": "partition_table", "process_id": 777, "blocked": 1,
        "data_length": 4096, "offset": 446, "length": 66,
    })
    service.drivers.mock_arp_events.append({
        "time": 222, "interface_index": 3, "direction": "inbound",
        "operation": "reply", "reasons": 1, "reason_names": ["gateway_mismatch"],
        "blocked": True, "sender_mac": "12:22:33:44:55:66", "sender_ip": "10.0.0.66",
        "target_mac": "aa:bb:cc:dd:ee:ff", "target_ip": "10.0.0.1",
    })


def _create_guard_rules(service):
    for rule in (
        {"schema": "dreamav.rule.v1", "id": "partner.alpha.boot_bg",
         "title": "Boot background rule", "severity": "critical",
         "action_hint": "alert", "enforcement": "alert",
         "events": ["boot_partition_table"], "enabled": True,
         "condition": {"field": "object.offset", "op": "gt", "value": 0}},
        {"schema": "dreamav.rule.v1", "id": "partner.alpha.arp_bg",
         "title": "ARP background rule", "severity": "high",
         "action_hint": "alert", "enforcement": "alert",
         "events": ["arp_guard_event"], "enabled": True,
         "condition": {"field": "object.gateway_mismatch", "op": "equals",
                       "value": True}},
    ):
        service.rules.create_rule(PEER_A, rule)


def test_events_poll_drains_boot_guard_and_arp_events(tmp_path):
    service, registry, backend = _make_service(tmp_path)
    peer = registry.get(PEER_A)
    _create_guard_rules(service)
    _seed_guard_events(backend, service)
    polled = service.handle_request(peer, "events.poll", {"since_seq": 0})
    assert len(polled["events"]) == 2
    matched = {row["event"]["object"]["matched_rules"][0] for row in polled["events"]}
    assert matched == {"partner.alpha.boot_bg", "partner.alpha.arp_bg"}
    guard = service.handle_request(peer, "driver.status", {})["last_guard_poll"]
    assert guard["ok"] is True and guard["processed"] == 2
    assert guard["boot_guard"]["processed"] == 1 and guard["arp"]["processed"] == 1
    caps = service.handle_request(peer, "system.capabilities", {})["features"]
    assert caps["boot_guard"] is True and caps["arp_guard"] is True
    assert caps["guard_event_rules"] is True and caps["guard_event_background_poll"] is True


def test_background_poll_drains_guard_events_without_manual_invoke(tmp_path):
    service, registry, backend = _make_service(tmp_path)
    peer = registry.get(PEER_A)
    _create_guard_rules(service)
    _seed_guard_events(backend, service)
    assert service.start_background_poll(0.02) is True
    try:
        deadline = time.time() + 3.0
        while time.time() < deadline and (
                backend.mock_boot_events or service.drivers.mock_arp_events):
            time.sleep(0.02)
        assert backend.mock_boot_events == []
        assert service.drivers.mock_arp_events == []
        polled = service.handle_request(peer, "events.poll", {"since_seq": 0})
        alerts = [row["event"] for row in polled["events"]]
        assert len(alerts) == 2
        assert {alert["object"]["matched_rules"][0] for alert in alerts} == {
            "partner.alpha.boot_bg", "partner.alpha.arp_bg"}
        assert backend.mock_boot_events == []
        assert service.drivers.mock_arp_events == []
        status = service.handle_request(peer, "driver.status", {})
        assert status["background_poll"]["running"] is True
        assert "last_guard_poll" in status["background_poll"]
    finally:
        service.stop_background_poll()
        service.close()


def test_mock_boot_guard_matches_driver_rounding_and_off_reset(tmp_path):
    service, registry, _backend = _make_service(tmp_path)
    peer = registry.get(PEER_A)
    res = _invoke(service, peer, "kernel", "set_boot_guard", {
        "mode": "monitor", "protected_bytes": 600, "allow_pids": [1234, 1234]})["result"]
    assert res["protected_bytes"] == 1024 and res["allow_count"] == 1
    res = _invoke(service, peer, "kernel", "set_boot_guard", {
        "mode": "off", "confirm": True, "protected_bytes": 4096,
        "allow_pids": [1234]})["result"]
    assert res["mode"] == "off" and res["protected_bytes"] == 1024 * 1024
    assert res["allow_count"] == 0 and res["allow_pids"] == []

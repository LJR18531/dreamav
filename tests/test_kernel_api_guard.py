"""DreamAVApiGuard (kernel API interception driver) ABI, client and loader tests.

No kernel driver is loaded by these tests: they cover ABI layout, rule/path
normalization, event decoding, partner-loader MockDriverGateway integration,
permissions, catalog/status wiring and onboarding integration.
"""
from __future__ import annotations

import ctypes
import json
import os
import subprocess

import pytest

from dreamav.ipc import protocol as p
from dreamav.partner.backend import MockBackend, normalize_api_guard_event
from dreamav.partner.config import PeerRegistry
from dreamav.partner.drivers import RealDriverGateway
from dreamav.partner.rules import RuleStore
from dreamav.partner.service import LoaderService
from dreamav.r0 import api_guard_client as ag

SECRET_A = "aa" * 32
PEER_A = "partner.alpha"
ALL_PERMISSIONS = [
    "system.read", "events.read", "driver.read", "driver.write",
    "protection.read", "protection.write", "ppl.read", "ppl.write",
    "file_protect.read", "file_protect.write",
]


def _make_service(tmp_path, permissions=None):
    rows = [{"peer_id": PEER_A, "name": "Alpha", "secret_hex": SECRET_A,
             "enabled": True, "permissions": list(permissions or ALL_PERMISSIONS)}]
    path = tmp_path / "peers.json"
    path.write_text(json.dumps({"schema": "dreamav.peers.v1", "peers": rows}),
                    encoding="utf-8")
    registry = PeerRegistry(path)
    service = LoaderService(registry, RuleStore(tmp_path / "rules"), MockBackend(),
                            audit_path=tmp_path / "logs" / "audit.jsonl",
                            feature_dir=tmp_path / "features")
    return service, registry.get(PEER_A)


def _invoke(service, peer, driver, action, params=None):
    return service.handle_request(peer, "drivers.invoke", {
        "driver": driver, "action": action, "params": {} if params is None else params})


def test_abi_struct_sizes_offsets_and_ioctl_codes():
    assert ctypes.sizeof(ag._Version) == 32
    assert ctypes.sizeof(ag._Status) == 88
    assert ctypes.sizeof(ag._Rule) == 1320
    assert ctypes.sizeof(ag._SetRulesInput) == 675848
    assert ctypes.sizeof(ag._GetRulesOutput) == 675848
    assert ctypes.sizeof(ag._ModeInput) == 8
    assert ctypes.sizeof(ag._AnchorInput) == 8
    assert ctypes.sizeof(ag._Event) == 1608
    assert ctypes.sizeof(ag._EventsInput) == 8
    assert ctypes.sizeof(ag._EventsOutput) == 25736
    assert ctypes.sizeof(ag._OwnerInput) == 8
    assert ag._Version.max_owners.offset == 24
    assert ag._Version.events_per_owner.offset == 28
    assert ag._Rule.owner_id.offset == 20
    assert ag._Status.block_owner_mask.offset == 84
    assert ag._Rule.caller.offset == 24
    assert ag._Rule.target.offset == 544
    assert ag._Rule.value.offset == 1064
    assert ag._Event.caller.offset == 48
    assert ag._Event.target.offset == 568
    assert ag._Event.extra.offset == 1088
    assert ag.MAX_OWNERS == 2 and ag.EVENTS_PER_OWNER == 64
    assert ag.OWNER_SYSTEM == 0 and ag.OWNER_PARTNER == 1
    assert ag.MAX_RULES == 512 and ag.RESERVED_RULES == 32
    assert ag.MAX_OWNER_RULES == 480 and ag.MAX_RULES - ag.MAX_OWNER_RULES == 32
    assert ag.ABI_VERSION == 1 and ag.DRIVER_VERSION == 0x00010801
    assert ag.DRIVER_VERSION_TEXT == "1.8.1"
    assert ag.REG_OP_ALL == 0x7FF
    assert ag.REG_OP_NAMES[ag.REG_OP_LOAD_KEY] == "load_key"
    assert ag.REG_OP_NAMES[ag.REG_OP_UNLOAD_KEY] == "unload_key"
    assert ag.REG_OP_NAMES[ag.REG_OP_REPLACE_KEY] == "replace_key"
    assert ag.REG_OP_NAMES[ag.REG_OP_SAVE_KEY] == "save_key"
    assert ag.REG_OP_NAMES[ag.REG_OP_QUERY_KEY] == "query_key"
    assert ag.REG_OP_NAMES[ag.REG_OP_QUERY_VALUE] == "query_value"
    assert ag.REG_OP_NAMES[ag.REG_OP_ENUMERATE_KEY] == "enumerate_key"
    assert ag.REG_OP_NAMES[ag.REG_OP_ENUMERATE_VALUE] == "enumerate_value"
    assert ag.REG_OP_NAMES[ag.REG_OP_OPEN_KEY] == "open_key"
    assert ag.REG_OP_NAMES[ag.REG_OP_SET_INFORMATION_KEY] == "set_information_key"
    assert ag.REG_OP_NAMES[ag.REG_OP_QUERY_SECURITY] == "query_security"
    assert ag.REG_OP_QUERY_MASK == 0x7800
    assert ag.REG_OP_OPEN_KEY == 0x8000
    assert ag.REG_OP_SET_INFORMATION_KEY == 0x10000
    assert ag.REG_OP_QUERY_SECURITY == 0x20000
    assert ag.REG_OP_READ_AUDIT_MASK == 0x2F800
    assert ag.REG_OP_VALID_MASK == 0x3FFFF
    assert ag.REG_OP_VALUES["queries"] == ag.REG_OP_QUERY_MASK
    assert ag.REG_OP_VALUES["query_all"] == ag.REG_OP_QUERY_MASK
    assert ag.REG_OP_VALUES["read_all"] == ag.REG_OP_READ_AUDIT_MASK
    assert ag.REG_OP_VALUES["all"] == ag.REG_OP_ALL


def test_rule_normalization_registry_query_ops_are_opt_in():
    normalized = ag.normalize_rules([
        {"type": "registry", "action": "monitor", "target": r"HKLM\SECURITY\Policy\Secrets*",
         "value": "*", "operations": ["query_value", "enumerate_value"]},
        {"type": "registry", "action": "monitor", "target": r"HKLM\SAM*",
         "operations": ["queries"]},
        {"type": "registry", "action": "monitor", "target": r"HKLM\Software\Test"},
        {"type": "registry", "action": "monitor", "target": r"HKLM\Software\Test2",
         "operations": ["all"]},
    ])
    assert normalized[0]["operations"] == (
        ag.REG_OP_QUERY_VALUE | ag.REG_OP_ENUMERATE_VALUE)
    assert normalized[1]["operations"] == ag.REG_OP_QUERY_MASK
    # 缺省/空/all 仍只表示写入与生命周期，读热路径不会被隐式打开。
    assert normalized[2]["operations"] == ag.REG_OP_ALL
    assert normalized[3]["operations"] == ag.REG_OP_ALL
    assert not normalized[2]["operations"] & ag.REG_OP_QUERY_MASK
    with pytest.raises(ValueError, match="unknown operation"):
        ag.normalize_rule({"type": "registry", "target": r"HKLM\SAM",
                           "operations": ["read_key"]})
    with pytest.raises(ValueError, match="unknown bits"):
        ag.normalize_rule({"type": "registry", "target": r"HKLM\SAM",
                           "operations": 0x40000})


def test_rule_normalization_registry_170_new_ops():
    normalized = ag.normalize_rules([
        {"type": "registry", "action": "block", "target": r"HKLM\SAM*",
         "value": "*", "operations": ["set_information_key"]},
        {"type": "registry", "action": "monitor", "target": r"HKLM\SAM*",
         "value": "*", "operations": ["open_key", "query_security"]},
        {"type": "registry", "action": "monitor", "target": r"HKLM\SAM*",
         "value": "*", "operations": ["read_all"]},
        {"type": "registry", "action": "monitor", "target": r"HKLM\SAM",
         "value": "*", "operations": ["all"]},
    ])
    assert normalized[0]["operations"] == ag.REG_OP_SET_INFORMATION_KEY
    assert normalized[1]["operations"] == (
        ag.REG_OP_OPEN_KEY | ag.REG_OP_QUERY_SECURITY)
    assert normalized[2]["operations"] == ag.REG_OP_READ_AUDIT_MASK
    # "all" stays 0x7FF: neither new read-audit nor metadata-write bits.
    assert normalized[3]["operations"] == ag.REG_OP_ALL
    assert not normalized[3]["operations"] & ag.REG_OP_SET_INFORMATION_KEY
    assert not normalized[3]["operations"] & ag.REG_OP_OPEN_KEY
    assert not normalized[3]["operations"] & ag.REG_OP_QUERY_SECURITY


def test_rule_normalization_registry_hive_lifecycle_ops():
    normalized = ag.normalize_rules([
        {"type": "registry", "action": "block", "target": r"HKLM\SAM*",
         "value": "*", "operations": ["save_key", "replace_key"]},
        {"type": "registry", "action": "block", "target": r"\Registry\*",
         "value": r"*\Temp\*", "operations": ["load_key", "unload_key", "restore"]},
    ])
    assert normalized[0]["target"] == r"\Registry\Machine\SAM*"
    assert normalized[0]["operations"] == ag.REG_OP_SAVE_KEY | ag.REG_OP_REPLACE_KEY
    assert normalized[1]["target"] == r"\Registry\*"
    assert normalized[1]["operations"] == (
        ag.REG_OP_LOAD_KEY | ag.REG_OP_UNLOAD_KEY | ag.REG_OP_RESTORE)
    with pytest.raises(ValueError, match="unknown operation"):
        ag.normalize_rule({"type": "registry", "target": r"HKLM\SAM",
                           "operations": ["export_key"]})
    assert ag.CB_ALL == 0x3F
    assert ag.MAX_RULES == 512 and ag.MAX_OWNER_RULES == 480
    # CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, 0x880+n, METHOD_BUFFERED=0, access)
    assert ag.IOCTL_GET_VERSION == 0x226200
    assert ag.IOCTL_GET_STATUS == 0x226204
    assert ag.IOCTL_SET_MODE == 0x22E208
    assert ag.IOCTL_SET_RULES == 0x22E20C
    assert ag.IOCTL_GET_RULES == 0x22E210  # 1.1.0: requires RW access
    assert ag.IOCTL_CLEAR_RULES == 0x22E214
    assert ag.IOCTL_GET_EVENTS == 0x22E218
    assert ag.IOCTL_CLEAR_EVENTS == 0x22E21C
    assert ag.IOCTL_SET_ANCHOR == 0x22E220


def test_rule_normalization_dos_registry_and_process_create(monkeypatch):
    monkeypatch.setattr(ag, "_DRIVE_CACHE", {r"C:": r"\Device\HarddiskVolume3"})
    monkeypatch.setattr(ag, "_DRIVE_REVERSE_CACHE", None)
    monkeypatch.setattr(ag, "current_user_sid", lambda: "S-1-5-21-1-2-3-1001")

    normalized = ag.normalize_rules([
        {"type": "process_access", "action": "block",
         "caller": r"C:\Windows\System32\cmd.exe", "target": r"C:\Windows\System32\powershell.exe",
         "operations": ["create", "duplicate"]},
        {"type": "registry", "action": "block", "caller": "*",
         "target": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
         "value": "Updater", "operations": ["set_value", "delete_value"]},
        {"type": "process_create", "action": "monitor", "caller": "cmd.exe",
         "target": "powershell.exe", "value": "* -enc *"},
        {"type": "registry", "action": "monitor", "caller": "reg.exe",
         "target": r"HKCU\Software\Test"},
    ])
    assert len(normalized) == 4
    first = normalized[0]
    assert first["type"] == ag.RULE_PROCESS_ACCESS
    assert first["caller"] == r"\Device\HarddiskVolume3\Windows\System32\cmd.exe"
    assert first["target"] == r"\Device\HarddiskVolume3\Windows\System32\powershell.exe"
    assert first["operations"] == ag.PROC_OP_ALL
    assert first["value"] == "" and first["access_mask"] == 0

    second = normalized[1]
    assert second["target"] == (
        r"\Registry\Machine\Software\Microsoft\Windows\CurrentVersion\Run")
    assert second["operations"] == ag.REG_OP_SET_VALUE | ag.REG_OP_DELETE_VALUE
    assert second["value"] == "Updater"

    third = normalized[2]
    assert third["caller"] == "cmd.exe" and third["target"] == "powershell.exe"
    assert third["value"] == "* -enc *" and third["operations"] == 0

    fourth = normalized[3]
    assert fourth["target"] == r"\Registry\User\S-1-5-21-1-2-3-1001\Software\Test"
    assert fourth["operations"] == ag.REG_OP_ALL


def test_native_paths_are_preserved_and_value_limits_enforced():
    normalized = ag.normalize_rule({
        "type": 1, "action": 2, "caller": r"\Device\HarddiskVolume3\Windows\explorer.exe",
        "target": r"\Device\HarddiskVolume3\Windows\System32\*.exe",
        "access_mask": 0x1FFB,
    })
    assert normalized["caller"].startswith("\\Device\\")
    assert normalized["target"].endswith(r"\Windows\System32\*.exe")
    assert normalized["access_mask"] == 0x1FFB

    with pytest.raises(ValueError, match="at most 512"):
        ag.normalize_rules([{"type": "process_create", "target": "x.exe"}]
                           * (ag.MAX_RULES + 1))
    # The wire structure allows 512 rows (shared pool), while the driver caps
    # one tenant at 480; the client normalizer accepts the full wire capacity
    # and capacity exhaustion is decided by the kernel's owner-reserved quota.
    assert len(ag.normalize_rules([{"type": "process_create", "target": "x.exe"}]
                                  * ag.MAX_OWNER_RULES)) == ag.MAX_OWNER_RULES
    with pytest.raises(ValueError, match="target is required"):
        ag.normalize_rule({"type": "process_create", "target": "  "})
    with pytest.raises(ValueError, match="unknown fields"):
        ag.normalize_rule({"type": "process_create", "target": "x.exe", "bogus": 1})
    with pytest.raises(ValueError, match="unknown bits"):
        ag.normalize_rule({"type": "process_access", "target": "x.exe",
                           "operations": 0x8})
    with pytest.raises(ValueError, match="access_mask"):
        ag.normalize_rule({"type": "process_access", "target": "x.exe",
                           "access_mask": 0xFFFFFFFF})
    with pytest.raises(ValueError, match="must be 0 for registry"):
        ag.normalize_rule({"type": "registry", "target": "HKLM\\Software\\X",
                           "access_mask": 0x20})
    with pytest.raises(ValueError, match="must be 0 for process_create"):
        ag.normalize_rule({"type": "process_create", "target": "x.exe",
                           "operations": 0x3})
    with pytest.raises(ValueError, match="exceeds"):
        ag.normalize_rule({"type": "process_create", "target": "x" * 260})
    with pytest.raises(ValueError, match="exceeds"):
        ag.normalize_rule({"type": "process_create", "target": "x.exe",
                           "value": "y" * 128})
    with pytest.raises(ValueError, match="NUL"):
        ag.normalize_rule({"type": "process_create", "target": "x.exe",
                           "value": "a\x00b"})


def test_wide_array_roundtrip_and_event_decoding(monkeypatch):
    monkeypatch.setattr(ag, "_DRIVE_REVERSE_CACHE",
                        {r"\device\harddiskvolume3": "C:"})
    rule = ag._Rule()
    ag._write_wide_array(rule, "caller", r"\Device\HarddiskVolume3\Windows\cmd.exe", 260)
    ag._write_wide_array(rule, "target", r"HKLM\Software\Test", 260)
    ag._write_wide_array(rule, "value", "ValueName", 128)
    assert str(rule.caller) == r"\Device\HarddiskVolume3\Windows\cmd.exe"
    assert str(rule.target) == r"HKLM\Software\Test"
    assert str(rule.value) == "ValueName"

    event = ag._Event()
    event.timestamp = 0
    event.type = ag.RULE_REGISTRY
    event.action = ag.ACTION_BLOCK
    event.operation = ag.REG_OP_SET_VALUE
    event.rule_index = 2
    event.caller_pid = 1234
    event.result_status = ag.STATUS_ACCESS_DENIED
    event.flags = 0
    ag._write_wide_array(event, "caller", r"\Device\HarddiskVolume3\Windows\cmd.exe", 260)
    ag._write_wide_array(event, "target", r"\Registry\Machine\Software\Test", 260)
    ag._write_wide_array(event, "extra", "Updater", 260)
    decoded = ag._event_to_dict(event)
    assert decoded["type"] == "registry" and decoded["action"] == "block"
    assert decoded["blocked"] is True and decoded["result_status_hex"] == "0xC0000022"
    assert decoded["flag_names"] == []

    # Legacy registry callbacks can report a shared denial status to a
    # monitor-only owner; WOULD_BLOCK means this owner did not enforce it.
    event.flags = ag.EVENT_FLAG_WOULD_BLOCK
    shared_denial = ag._event_to_dict(event)
    assert shared_denial["result_status_hex"] == "0xC0000022"
    assert shared_denial["blocked"] is False
    assert shared_denial["flag_names"] == ["would_block"]

    event.result_status = 0
    monitored = ag._event_to_dict(event)
    assert monitored["blocked"] is False
    assert monitored["flag_names"] == ["would_block"]
    assert decoded["caller"] == r"C:\Windows\cmd.exe"
    assert decoded["target"] == r"HKLM\Software\Test"
    assert decoded["caller_native"] == r"\Device\HarddiskVolume3\Windows\cmd.exe"
    assert decoded["target_native"] == r"\Registry\Machine\Software\Test"
    assert decoded["extra"] == "Updater"
    assert decoded["operation_names"] == ["set_value"]
    assert decoded["unix_ms"] == -11644473600000

    process_event = ag._Event()
    process_event.type = ag.RULE_PROCESS_ACCESS
    process_event.operation = ag.PROC_OP_ALL
    process_event.flags = ag.EVENT_FLAG_THREAD_TARGET | ag.EVENT_FLAG_DUPLICATE
    decoded_pa = ag._event_to_dict(process_event)
    assert decoded_pa["operation_names"] == ["create", "duplicate"]
    assert decoded_pa["flag_names"] == ["thread_target", "duplicate"]


def test_mock_gateway_catalog_actions_and_validation(tmp_path):
    service, peer = _make_service(tmp_path)
    catalog = service.handle_request(peer, "drivers.catalog", {})
    assert "api_guard" in catalog["driver_order"]
    actions = catalog["drivers"]["api_guard"]["actions"]
    assert actions["status"]["permission"] == "driver.read"
    assert actions["version"]["permission"] == "driver.read"
    assert actions["get_rules"]["permission"] == "driver.read"
    assert actions["set_mode"]["permission"] == "driver.write"
    assert actions["set_rules"]["permission"] == "driver.write"
    assert actions["clear_rules"]["permission"] == "driver.write"
    assert actions["events"]["permission"] == "events.read"
    assert actions["clear_events"]["permission"] == "driver.write"
    assert actions["set_anchor"]["permission"] == "driver.write"
    assert actions["rules"]["permission"] == "driver.read"

    status = service.handle_request(peer, "drivers.status", {})
    assert status["drivers"]["api_guard"]["available"] is True
    assert status["drivers"]["api_guard"]["mock"] is True
    assert status["drivers"]["api_guard"]["mode"] == "monitor"
    assert status["drivers"]["api_guard"]["callback_mask"] == 0x3F
    assert "api_guard" in status["available"]

    version = _invoke(service, peer, "api_guard", "version")
    assert version["ok"] is True
    assert version["result"]["max_rules"] == 512
    assert version["result"]["max_owner_rules"] == 480
    assert version["result"]["reserved_rules"] == 32
    assert version["result"]["max_owners"] == 2
    assert version["result"]["events_per_owner"] == 64
    assert version["result"]["tenant_ready"] is True
    assert version["result"]["callback_names"] == [
        "process_handle", "thread_handle", "registry", "process_create",
        "image_load", "thread_create"]

    blocked = _invoke(service, peer, "api_guard", "set_mode", {"mode": "block"})
    assert blocked["result"]["mode"] == "block"
    with pytest.raises(p.ProtocolError):
        _invoke(service, peer, "api_guard", "set_mode", {"mode": "off"})


def test_mock_gateway_rules_events_anchor_and_permissions(tmp_path):
    service, peer = _make_service(tmp_path)
    rules = [
        {"type": "process_access", "action": "block", "caller": "*",
         "target": "lsass.exe", "operations": ["create"]},
        {"type": "registry", "action": "monitor", "caller": "cmd.exe",
         "target": r"HKLM\Software\Test\Run", "value": "Abc",
         "operations": "set_value"},
        {"type": "process_create", "action": "block", "caller": "*",
         "target": "powershell.exe", "value": "* -enc *"},
    ]
    result = _invoke(service, peer, "api_guard", "set_rules", {"rules": rules})
    assert result["ok"] is True
    assert result["result"]["rule_count"] == 3
    assert result["result"]["process_rule_count"] == 1
    assert result["result"]["registry_rule_count"] == 1
    assert result["result"]["process_create_rule_count"] == 1
    assert result["result"]["rule_generation"] == 1

    got = _invoke(service, peer, "api_guard", "get_rules")["result"]
    assert got["count"] == 3 and got["generation"] == 1
    assert got["rules"][0]["operations"] == ag.PROC_OP_CREATE
    assert got["rules"][0]["operation_names"] == ["create"]
    assert got["rules"][1]["target"] == r"\Registry\Machine\Software\Test\Run"
    assert got["rules"][1]["operation_names"] == ["set_value"]
    assert _invoke(service, peer, "api_guard", "rules")["result"]["count"] == 3

    with pytest.raises(p.ProtocolError):
        _invoke(service, peer, "api_guard", "set_rules", {"rules": "bad"})
    with pytest.raises(p.ProtocolError):
        _invoke(service, peer, "api_guard", "set_rules", {})

    events = [
        {"type": "process_access", "action": "block", "blocked": True,
         "caller": "a.exe", "target": "lsass.exe"},
        {"type": "registry", "action": "monitor", "blocked": False,
         "caller": "cmd.exe", "target": "HKLM\\Software\\Test"},
    ]
    service.drivers.mock_api_guard_events.extend(events)
    drained = _invoke(service, peer, "api_guard", "events", {"limit": 1})["result"]
    assert drained["count"] == 1 and drained["events"][0]["target"] == "lsass.exe"
    drained = _invoke(service, peer, "api_guard", "events", {"limit": 16})["result"]
    assert drained["count"] == 1 and drained["events"][0]["type"] == "registry"
    with pytest.raises(p.ProtocolError):
        _invoke(service, peer, "api_guard", "events", {"limit": 0})

    with pytest.raises(p.ProtocolError):
        _invoke(service, peer, "api_guard", "clear_rules")
    cleared_rules = _invoke(service, peer, "api_guard", "clear_rules",
                            {"confirm": True})["result"]
    assert cleared_rules["rule_count"] == 0 and cleared_rules["rule_generation"] == 2
    with pytest.raises(p.ProtocolError):
        _invoke(service, peer, "api_guard", "clear_events")
    _invoke(service, peer, "api_guard", "clear_events", {"confirm": True})
    assert service.drivers.mock_api_guard_events == []

    # The anchor is self-protection: after binding to the loader PID the
    # loader can still operate; after binding to another PID only that PID may
    # mutate rules/mode/anchor or consume events.
    anchor = _invoke(service, peer, "api_guard", "set_anchor")["result"]
    assert anchor["anchor_pid"] == os.getpid()
    assert _invoke(service, peer, "api_guard", "set_mode",
                   {"mode": "monitor"})["result"]["anchor_pid"] == os.getpid()
    explicit = _invoke(service, peer, "api_guard", "set_anchor",
                       {"process_id": 4321})["result"]
    assert explicit["anchor_pid"] == 4321
    for action, params in (
            ("set_mode", {"mode": "block"}),
            ("set_rules", {"rules": []}),
            ("clear_rules", {"confirm": True}),
            ("events", {"limit": 1}),
            ("clear_events", {"confirm": True}),
            ("set_anchor", {"process_id": 0})):
        with pytest.raises(p.ProtocolError) as exc_info:
            _invoke(service, peer, "api_guard", action, params)
        assert exc_info.value.code == p.ERR_FORBIDDEN
    # Direct state inspection (status/get_rules) remains available for diagnostics.
    assert _invoke(service, peer, "api_guard", "status")["ok"] is True
    assert _invoke(service, peer, "api_guard", "get_rules")["ok"] is True
    service.drivers.mock_api_guard_anchor_pid = 0
    cleared = _invoke(service, peer, "api_guard", "set_anchor",
                      {"process_id": 0})["result"]
    assert cleared["anchor_pid"] == 0
    with pytest.raises(p.ProtocolError):
        _invoke(service, peer, "api_guard", "set_anchor", {"process_id": True})

    service.drivers.api_guard_available = False
    status = service.handle_request(peer, "drivers.status", {})
    assert status["drivers"]["api_guard"]["available"] is False
    with pytest.raises(p.ProtocolError):
        _invoke(service, peer, "api_guard", "status")

    readonly_dir = tmp_path / "readonly"
    readonly_dir.mkdir()
    readonly_service, readonly_peer = _make_service(
        readonly_dir, permissions=["system.read", "driver.read"])
    with pytest.raises(p.ProtocolError):
        _invoke(readonly_service, readonly_peer, "api_guard", "set_mode",
                {"mode": "block"})
    assert _invoke(readonly_service, readonly_peer, "api_guard", "status")["ok"] is True


def test_real_gateway_reports_api_guard_unavailable_without_raising(monkeypatch):
    def _unavailable(*_args, **_kwargs):
        raise ag.ApiGuardError("device unavailable", winerror=2)

    monkeypatch.setattr(ag.ApiGuardClient, "open", _unavailable)
    monkeypatch.setattr(ag, "probe", lambda *_args, **_kwargs: {"available": False})
    gateway = RealDriverGateway(MockBackend())
    status = gateway.status()
    assert "api_guard" in status["drivers"]
    entry = status["drivers"]["api_guard"]
    assert entry["available"] is False
    assert "api_guard" not in status["available"]


def _api_snapshot():
    common = dict(abi_version=1, driver_version_code=0x10801, driver_version="1.8.1", callback_mask=63)
    return dict(**common, available=True, enabled=True, mode="monitor", rule_count=2,
                callback_names=list(ag.CB_NAMES.values()), scope="tenant", owner_id=ag.OWNER_PARTNER,
                version=dict(**common, max_rules=512, max_events=128, event_batch=16,
                             max_owners=2, events_per_owner=64))


def test_real_gateway_uses_partner_tenant_and_rejects_legacy_or_full_pool(monkeypatch):
    class LegacyClient:
        instances = []

        def __init__(self, *args, **kwargs):
            self.owner_id = kwargs.get("owner_id")
            self.closed = False
            self.opened = False
            LegacyClient.instances.append(self)

        def open(self, fallback_read_only=True):
            self.opened = True
            return self

        def close(self):
            self.closed = True

        def version(self):
            return {"driver_version": "1.1.0", "max_owners": 1,
                    "events_per_owner": 128, "max_rules": 32}

    monkeypatch.setattr(ag, "probe", lambda owner_id=None: {
        "available": True, "driver_version": "1.1.0", "abi_version": 1,
        "version": {"driver_version": "1.1.0", "max_owners": 1,
                    "events_per_owner": 128, "max_rules": 32},
        "mode": "monitor", "rule_count": 0,
    })
    gateway = RealDriverGateway(MockBackend())
    with pytest.raises(p.ProtocolError) as status_err:
        gateway.invoke("api_guard", "status", {})
    assert status_err.value.code == p.ERR_CONFLICT
    assert status_err.value.details["reason"] == "driver_version_conflict"

    monkeypatch.setattr(ag, "ApiGuardClient", LegacyClient)
    legacy = gateway.invoke("api_guard", "version", {})["result"]
    assert legacy["tenant"] == "partner" and legacy["tenant_ready"] is False
    with pytest.raises(p.ProtocolError) as tenant_err:
        gateway.invoke("api_guard", "set_mode", {"mode": "block"})
    assert tenant_err.value.code == p.ERR_CONFLICT
    assert tenant_err.value.details["reason"] == "driver_version_conflict"
    assert LegacyClient.instances[-1].owner_id == ag.OWNER_PARTNER
    assert LegacyClient.instances[-1].closed is True

    class FullPoolClient(LegacyClient):
        def version(self):
            return _api_snapshot()["version"]

        def status(self):
            return _api_snapshot()

        def set_rules(self, rules):
            raise ag.ApiGuardError("insufficient resources", winerror=1450)

    monkeypatch.setattr(ag, "ApiGuardClient", FullPoolClient)
    with pytest.raises(p.ProtocolError) as full_err:
        gateway.invoke("api_guard", "set_rules", {"rules": []})
    assert full_err.value.code == p.ERR_CONFLICT
    assert full_err.value.details["reason"] == "rule_capacity_exhausted"
    assert FullPoolClient.instances[-1].owner_id == ag.OWNER_PARTNER
    assert FullPoolClient.instances[-1].closed is True

    for change in ({"callback_mask": 31}, {"scope": "global"}, {"owner_id": ag.OWNER_SYSTEM}):
        class WrongStatusClient(FullPoolClient):
            def status(self):
                return {**_api_snapshot(), **change}

            def set_mode(self, mode):
                pytest.fail("must not write to an unverified tenant")

        monkeypatch.setattr(ag, "ApiGuardClient", WrongStatusClient)
        monkeypatch.setattr(ag, "probe", lambda owner_id=None: {**_api_snapshot(), **change})
        for action in ("status", "set_mode"):
            with pytest.raises(p.ProtocolError) as error:
                gateway.invoke("api_guard", action, {} if action == "status" else {"mode": "block"})
            assert error.value.details["reason"] == "driver_not_ready"
        assert WrongStatusClient.instances[-1].closed

    # A multi-tenant 1.7.x driver with only a 256-slot pool is rejected before
    # any state is touched, so the client cannot send a 512-slot structure to
    # an incompatible driver.
    class OldCapacityClient(LegacyClient):
        def version(self):
            return {"driver_version": "1.7.3", "max_owners": 2,
                    "events_per_owner": 64, "max_rules": 256}

    monkeypatch.setattr(ag, "ApiGuardClient", OldCapacityClient)
    monkeypatch.setattr(ag, "probe", lambda owner_id=None: {
        "available": True, "driver_version": "1.7.3", "abi_version": 1,
        "version": {"driver_version": "1.7.3", "max_owners": 2,
                    "events_per_owner": 64, "max_rules": 256},
        "mode": "monitor", "rule_count": 0,
    })
    with pytest.raises(p.ProtocolError) as cap_err:
        gateway.invoke("api_guard", "status", {})
    assert cap_err.value.code == p.ERR_CONFLICT
    assert cap_err.value.details["reason"] == "driver_version_conflict"
    assert cap_err.value.details["required_max_rules"] == 512
    with pytest.raises(p.ProtocolError) as cap_tenant_err:
        gateway.invoke("api_guard", "set_mode", {"mode": "block"})
    assert cap_tenant_err.value.code == p.ERR_CONFLICT
    assert cap_tenant_err.value.details["max_rules"] == 256


def test_onboarding_probes_and_installs_api_guard(tmp_path, monkeypatch):
    from dreamav import onboarding
    from dreamav.network import arp_client, wfp_client
    from dreamav.r0 import client as r0_client
    from dreamav.r0 import filter_client

    monkeypatch.setattr(onboarding, "is_admin", lambda: True)
    monkeypatch.setattr(onboarding, "_powershell", lambda: "mock-powershell")
    monkeypatch.setattr(r0_client, "probe", lambda *a, **k: {
        "available": True, "protocol_version": 1, "driver_version": 0x1401, "read_only": False,
        "callbacks": dict(object=True, process=True, image=True, thread=True)})
    monkeypatch.setattr(wfp_client, "driver_status", lambda: {
        "loaded": True, "ready": True, "version": "1.2.0", "abi": 2,
        "capabilities": {"default_deny": True}})
    monkeypatch.setattr(filter_client, "probe_filter", lambda *a, **k: pytest.fail("exclusive port"))
    monkeypatch.setattr(filter_client, "filter_status", lambda: {
        "available": True, "version": 11, "connected": 1, "gate_enabled": 1, "broker_pid": 123})
    monkeypatch.setattr(arp_client, "probe", lambda *a, **k: {
        "available": True, "version": 1, "driver_version": 0x10100,
        "active": True, "mode": "monitor", "attached_interfaces": 2})
    monkeypatch.setattr(ag, "probe", _api_snapshot)
    status = onboarding.probe_setup()
    assert status["ready"] is True
    assert status["components"]["api_guard"]["ready"] is True
    assert status["components"]["api_guard"]["rule_count"] == 2
    assert status["components"]["api_guard"]["callback_names"] == list(ag.CB_NAMES.values())
    assert status["partner_ready"] is True
    assert onboarding.INSTALL_SCRIPTS["api_guard"][0] == "install-api-guard.ps1"
    assert "api_guard" in onboarding.PARTNER_COMPONENTS
    assert "api_guard" in onboarding.COMPONENT_LABELS

    monkeypatch.setattr(onboarding, "is_admin", lambda: True)
    monkeypatch.setattr(onboarding, "probe_setup", lambda root=None: {
        "ok": True, "admin": True, "root": "x", "missing": [], "ready": True, "error": "",
        "components": {name: {"installed": True, "ready": True, "error": ""}
                       for name in onboarding.PARTNER_COMPONENTS},
    })
    calls = []

    def runner(command, timeout):
        calls.append(list(command))
        return subprocess.CompletedProcess(command, 0, "installed ok", "")

    result = onboarding.install_drivers(["api_guard"], data_dir=tmp_path, runner=runner)
    assert result["ok"] is True
    assert len(calls) == 1
    joined = " ".join(calls[0])
    assert "install-api-guard.ps1" in joined
    assert "-Start" in calls[0] and "-TrustTestCertificate" in calls[0]
    marker = onboarding.load_marker(tmp_path)
    assert marker["components"]["api_guard"] is True


def test_normalize_api_guard_events_for_rule_engine():
    registry = {
        "unix_ms": 1700000000123, "type": "registry", "type_code": ag.RULE_REGISTRY,
        "action": "block", "action_code": ag.ACTION_BLOCK, "operation": ag.REG_OP_SET_VALUE,
        "operation_names": ["set_value"], "rule_index": 3, "caller_pid": 111,
        "target_pid": 0, "original_access": 0, "applied_access": 0,
        "result_status": ag.STATUS_ACCESS_DENIED, "result_status_hex": "0xC0000022",
        "blocked": True, "flags": 0, "flag_names": [],
        "caller": r"C:\Windows\System32\cmd.exe", "target": r"HKLM\Software\Test",
        "extra": "Updater", "caller_native": r"\Device\HarddiskVolume3\Windows\System32\cmd.exe",
        "target_native": r"\Registry\Machine\Software\Test",
    }
    context = normalize_api_guard_event(registry)
    assert context is not None
    assert context["event"] == "api_guard_event"
    assert context["source"] == "dreamav-api-guard-kernel"
    assert context["category"] == "registry"
    assert context["action"] == "blocked"
    assert context["time"] == 1700000000123
    assert context["subject"] == {"pid": 111, "image": r"C:\Windows\System32\cmd.exe"}
    obj = context["object"]
    assert obj["type"] == "registry"
    assert obj["registry_path"] == r"HKLM\Software\Test"
    assert obj["path"] == r"HKLM\Software\Test"
    assert obj["value_name"] == "Updater"
    assert obj["operation_name"] == "set_value"
    assert obj["rule_index"] == 3 and obj["rule_action"] == "block"
    assert obj["blocked"] is True and obj["would_block"] is False
    assert "guard:api_guard" in context["labels"]

    monitor_registry = normalize_api_guard_event({
        **registry,
        "blocked": True,
        "flags": ag.EVENT_FLAG_WOULD_BLOCK,
        "flag_names": ["would_block"],
    })
    assert monitor_registry is not None
    assert monitor_registry["action"] == "would_block"
    assert monitor_registry["object"]["blocked"] is False
    assert monitor_registry["object"]["would_block"] is True

    explicit_monitor = normalize_api_guard_event({
        **registry, "action": "monitor", "blocked": True,
        "flags": 0, "flag_names": [],
    })
    assert explicit_monitor is not None
    assert explicit_monitor["action"] == "observed"
    assert explicit_monitor["object"]["blocked"] is False

    monitor = normalize_api_guard_event({
        "unix_ms": 5, "type": "process_access", "type_code": ag.RULE_PROCESS_ACCESS,
        "action": "block", "operation": ag.PROC_OP_CREATE | ag.PROC_OP_DUPLICATE,
        "operation_names": ["create", "duplicate"], "rule_index": 1,
        "caller_pid": 200, "target_pid": 300, "result_status": 0, "blocked": False,
        "flags": ag.EVENT_FLAG_WOULD_BLOCK | ag.EVENT_FLAG_THREAD_TARGET,
        "flag_names": ["would_block", "thread_target"],
        "caller": r"C:\a.exe", "target": r"C:\lsass.exe", "extra": "",
    })
    assert monitor is not None
    assert monitor["category"] == "process" and monitor["action"] == "would_block"
    assert monitor["object"]["target_pid"] == 300
    assert monitor["object"]["target_image"] == r"C:\lsass.exe"
    assert monitor["object"]["thread_target"] is True
    assert monitor["object"]["duplicate"] is False
    assert monitor["object"]["would_block"] is True

    create = normalize_api_guard_event({
        "unix_ms": 9, "type": "process_create", "type_code": ag.RULE_PROCESS_CREATE,
        "action": "block", "operation": 0, "rule_index": 2,
        "caller_pid": 500, "target_pid": 600,
        "result_status": ag.STATUS_ACCESS_DENIED, "blocked": True,
        "flags": 0, "flag_names": [], "caller": r"C:\a.exe",
        "target": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "extra": r"powershell.exe -enc AAAA",
    })
    assert create is not None
    assert create["category"] == "process" and create["action"] == "blocked"
    assert create["object"]["target_pid"] == 600
    assert create["object"]["command_line"] == r"powershell.exe -enc AAAA"

    image = normalize_api_guard_event({
        "unix_ms": 10, "type": "kernel_image", "type_code": ag.RULE_KERNEL_IMAGE,
        "action": "monitor", "operation": ag.IMAGE_OP_LOAD, "rule_index": 4,
        "caller_pid": 700, "target_pid": 0, "result_status": 0, "blocked": False,
        "flags": 0, "flag_names": [], "caller": r"C:\Windows\System32\services.exe",
        "target": r"\SystemRoot\Temp\evil.sys", "extra": "kernel",
    })
    assert image is not None
    assert image["category"] == "driver" and image["action"] == "observed"
    assert image["object"]["type"] == "kernel_image"
    assert image["object"]["driver_path"] == r"\SystemRoot\Temp\evil.sys"
    assert image["object"]["image_kind"] == "kernel"
    assert image["object"]["operation_names"] == ["load"]

    thread = normalize_api_guard_event({
        "unix_ms": 11, "type": "thread_create", "type_code": ag.RULE_THREAD_CREATE,
        "action": "monitor", "operation": ag.THREAD_OP_CREATE, "rule_index": 5,
        "caller_pid": 800, "target_pid": 500, "result_status": 0, "blocked": False,
        "flags": 0, "flag_names": [], "caller": r"C:\Users\Public\dropper.exe",
        "target": r"C:\Windows\System32\lsass.exe", "extra": "7788",
    })
    assert thread is not None
    assert thread["category"] == "process" and thread["action"] == "observed"
    assert thread["object"]["type"] == "thread_create"
    assert thread["object"]["thread_id"] == 7788
    assert thread["object"]["target_image"].endswith("lsass.exe")
    assert thread["object"]["operation_names"] == ["create"]

    assert normalize_api_guard_event({"event": "arp_guard_event"}) is None
    assert normalize_api_guard_event({"type": "unknown", "caller_pid": 1}) is None


def test_mock_gateway_accepts_kernel_hook_rules_and_template_types(tmp_path):
    service, peer = _make_service(tmp_path)
    payload = {"rules": [
        {"type": "kernel_image", "action": "monitor", "caller": "*",
         "target": r"*\Temp\*", "value": "kernel", "operations": ["load"]},
        {"type": "thread_create", "action": "monitor", "caller": r"*\Public\*",
         "target": "*", "operations": ["create"]},
    ]}
    result = _invoke(service, peer, "api_guard", "set_rules", payload)
    assert result["ok"] is True
    views = _invoke(service, peer, "api_guard", "get_rules")["result"]["rules"]
    assert [v["type"] for v in views] == ["kernel_image", "thread_create"]
    assert views[0]["operation_names"] == ["load"]
    assert views[1]["operation_names"] == ["create"]
    with pytest.raises(p.ProtocolError):
        _invoke(service, peer, "api_guard", "set_rules", {"rules": [
            {"type": "thread_create", "action": "block", "target": "*"}]})

    from dreamav.partner import templates
    rule = templates.instantiate_template(
        "kernel_api_guard", {"types": ["kernel_image", "thread_create"]})
    text = repr(rule)
    assert "kernel_image" in text and "thread_create" in text
    template = templates.get_template("kernel_api_guard")
    assert "kernel_image" in template["parameters"]["types"]["choices"]
    assert "thread_create" in template["parameters"]["types"]["choices"]


def test_api_guard_events_flow_into_partner_rules_and_background_poll(tmp_path):
    service, peer = _make_service(tmp_path)
    service.rules.create_rule(PEER_A, {
        "schema": "dreamav.rule.v1", "id": "partner.alpha.kernel_api_reg",
        "title": "Kernel registry interception", "severity": "high",
        "action_hint": "alert", "enforcement": "alert",
        "events": ["api_guard_event"], "enabled": True,
        "condition": {"all": [
            {"field": "object.type", "op": "equals", "value": "registry"},
            {"field": "object.blocked", "op": "equals", "value": True},
            {"field": "object.registry_path", "op": "path_match",
             "value": r"HKLM\Software\Test*"},
        ]},
    })
    service.drivers.mock_api_guard_events.append({
        "unix_ms": 1700000000456, "type": "registry", "type_code": ag.RULE_REGISTRY,
        "action": "block", "operation": ag.REG_OP_SET_VALUE,
        "operation_names": ["set_value"], "rule_index": 0,
        "caller_pid": 777, "target_pid": 0, "result_status": ag.STATUS_ACCESS_DENIED,
        "result_status_hex": "0xC0000022", "blocked": True, "flags": 0,
        "flag_names": [], "caller": r"C:\Windows\System32\cmd.exe",
        "target": r"HKLM\Software\Test\Run", "extra": "Updater",
        "caller_native": r"\Device\HarddiskVolume3\Windows\System32\cmd.exe",
        "target_native": r"\Registry\Machine\Software\Test\Run",
    })
    polled = service.handle_request(peer, "events.poll", {"since_seq": 0})
    assert len(polled["events"]) == 1
    alert = polled["events"][0]["event"]
    assert alert["object"]["matched_rules"] == ["partner.alpha.kernel_api_reg"]
    assert alert["object"]["source_event"] == "api_guard_event"
    assert alert["category"] == "registry"
    assert alert["subject"]["pid"] == 777
    assert alert["object"]["event_data"]["registry_path"] == r"HKLM\Software\Test\Run"
    assert alert["object"]["event_data"]["value_name"] == "Updater"
    assert alert["object"]["event_data"]["blocked"] is True
    guard = service.handle_request(peer, "driver.status", {})["last_guard_poll"]
    assert guard["ok"] is True and guard["processed"] == 1
    assert guard["api_guard"] == {"ok": True, "processed": 1, "available": True,
                                  "error": ""}
    caps = service.handle_request(peer, "system.capabilities", {})["features"]
    assert caps["kernel_api_guard_events_in_rules"] is True
    assert caps["kernel_api_guard_background_poll"] is True


def test_api_guard_manual_events_invoke_evaluates_partner_rules(tmp_path):
    service, peer = _make_service(tmp_path)
    service.rules.create_rule(PEER_A, {
        "schema": "dreamav.rule.v1", "id": "partner.alpha.manual_api_guard",
        "title": "Manual API Guard event", "severity": "high",
        "action_hint": "alert", "enforcement": "alert",
        "events": ["api_guard_event"], "enabled": True,
        "condition": {"all": [
            {"field": "object.type", "op": "equals", "value": "registry"},
            {"field": "object.blocked", "op": "equals", "value": True},
            {"field": "object.registry_path", "op": "path_match",
             "value": r"HKLM\Software\Manual*"},
        ]},
    })
    service.drivers.mock_api_guard_events.append({
        "unix_ms": 1700000000789, "type": "registry", "type_code": ag.RULE_REGISTRY,
        "action": "block", "operation": ag.REG_OP_SET_VALUE,
        "operation_names": ["set_value"], "rule_index": 0,
        "caller_pid": 919, "target_pid": 0,
        "result_status": ag.STATUS_ACCESS_DENIED,
        "blocked": True, "flags": 0, "flag_names": [],
        "caller": r"C:\Temp\manual.exe",
        "target": r"HKLM\Software\Manual\Run", "extra": "Payload",
    })

    result = _invoke(service, peer, "api_guard", "events", {"limit": 4})["result"]
    assert result["count"] == 1
    assert result["evaluated"] == 1
    alerts = service.handle_request(peer, "events.poll", {"since_seq": 0})["events"]
    assert len(alerts) == 1
    alert = alerts[0]["event"]
    assert alert["object"]["matched_rules"] == ["partner.alpha.manual_api_guard"]
    assert alert["object"]["source_event"] == "api_guard_event"
    assert alert["subject"]["pid"] == 919
    second_result = _invoke(service, peer, "api_guard", "events", {"limit": 4})["result"]
    assert second_result["count"] == 0
    assert second_result["evaluated"] == 0


def test_api_guard_unavailable_driver_does_not_fail_guard_poll(tmp_path):
    service, peer = _make_service(tmp_path)
    service.drivers.api_guard_available = False
    service.handle_request(peer, "events.poll", {"since_seq": 0})
    status = service.handle_request(peer, "driver.status", {})
    assert status["last_guard_poll"]["ok"] is True
    assert status["last_guard_poll"]["api_guard"]["ok"] is True
    assert status["last_guard_poll"]["api_guard"]["available"] is False
    assert status["last_guard_poll"]["api_guard"]["processed"] == 0


def test_kernel_api_guard_template_instantiates():
    from dreamav.partner.templates import instantiate_template, list_templates
    assert any(row["id"] == "kernel_api_guard" for row in list_templates())
    rule = instantiate_template("kernel_api_guard", {
        "types": ["registry", "process_create"],
        "callers": [r"*cmd.exe"],
        "targets": [r"HKLM\Software\*", r"*powershell.exe"],
        "only_blocked": True,
    })
    assert rule["events"] == ["api_guard_event"]
    assert rule["schema"] == "dreamav.rule.v1"
    condition = rule["condition"]
    dumped = json.dumps(condition)
    assert '"object.type"' in dumped and '"object.blocked"' in dumped
    assert "HKLM\\\\Software\\\\*" in dumped
    with pytest.raises(p.ProtocolError):
        instantiate_template("kernel_api_guard", {"types": ["bogus"]})
    with pytest.raises(p.ProtocolError):
        instantiate_template("kernel_api_guard", {"only_blocked": "yes"})


def test_driver_sources_use_documented_callbacks_only():
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / "driver" / "DreamAVApiGuard"
    for name in ("Protocol.h", "Driver.h", "Driver.c", "Intercept.c",
                 "DreamAVApiGuard.inf", "DreamAVApiGuard.vcxproj"):
        assert (root / name).is_file(), name
    source = (root / "Driver.c").read_text(encoding="utf-8") + "\n" + \
        (root / "Intercept.c").read_text(encoding="utf-8")
    # 1.8.1: shared 512-entry pool, 480 per owner with 32 reserved slots.
    assert "#define DREAMAV_APIG_DRIVER_VERSION 0x00010801u" in (
        root / "Protocol.h").read_text(encoding="utf-8")
    protocol_src = (root / "Protocol.h").read_text(encoding="utf-8")
    assert "#define DREAMAV_APIG_MAX_RULES 512u" in protocol_src
    assert "#define DREAMAV_APIG_RESERVED_RULES 32u" in protocol_src
    assert "DREAMAV_APIG_MAX_OWNER_RULES" in protocol_src
    driver_src = (root / "Driver.c").read_text(encoding="utf-8")
    assert "Input->Count > DREAMAV_APIG_MAX_OWNER_RULES" in driver_src
    assert "otherCount + Input->Count > DREAMAV_APIG_MAX_RULES" in driver_src
    assert "C_ASSERT(sizeof(DREAMAV_APIG_SET_RULES_INPUT) == 675848)" in driver_src
    # 1.8.1: tenant compaction copies overlapping ranges with RtlMoveMemory.
    assert driver_src.count("RtlMoveMemory(&g_ApigRules[writeIndex]") == 2
    assert "RtlCopyMemory(&g_ApigRules[writeIndex], &g_ApigRules[" not in driver_src
    # 1.7.3: one-way wildcard separator matching: a rule '\' also matches
    # text '/', while a rule '/' keeps matching only a real forward slash.
    assert "Left == L'\\\\' && Right == L'/'" in driver_src
    assert "Left == L'/' && Right == L'\\\\'" not in driver_src
    # 1.7.2: full-length command-line matching (no 260-char truncation bypass).
    assert "CommandLine->Length / sizeof(WCHAR)" in driver_src
    assert "ApigMatchTextPatternLength(rule->Value, commandLine" in driver_src
    assert "ApigFindProcessCreateRule(owner, callerPath, imagePath,\n" in source
    assert "CreateInfo->CommandLine," in source
    # 1.7.1: rule lookup skips rules whose access mask cannot intersect the
    # requested access, so a non-matching narrow rule never shadows a later
    # rule in the same tenant.
    assert "effectiveMask == 0 || (effectiveMask & DesiredAccess) == 0" in driver_src
    assert "*desiredAccess, &ruleIndex, &ruleAction, &ruleMask" in source
    for token in ("ObRegisterCallbacks", "CmRegisterCallbackEx",
                  "PsSetCreateProcessNotifyRoutineEx"):
        assert token in source
    code = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    code = re.sub(r"//[^\n]*", "", code)
    for forbidden in ("KeServiceDescriptorTable", "KiServiceTable",
                      "SSDT", "MmCopyVirtualMemory"):
        assert forbidden not in code
    assert (root.parent / "build-api-guard.ps1").is_file()
    assert (root.parent / "install-api-guard.ps1").is_file()

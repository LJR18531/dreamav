from __future__ import annotations

import json
from typing import Any

import pytest

from dreamav.api_guard import (
    API_CALL_EVENT,
    ApiBehaviorGuard,
    ApiEventError,
    normalize_api_call,
)
from dreamav.guard import threat_intel
from dreamav.guard.api_defense import ApiDefenseManager
from dreamav.ipc import protocol as p
from dreamav.partner.backend import MockBackend
from dreamav.partner.config import PeerRegistry
from dreamav.partner.protect import ProcessProtectionManager
from dreamav.partner.rules import RuleStore
from dreamav.partner.service import LoaderService
from dreamav.partner.templates import instantiate_template

SECRET_A = "aa" * 32
SECRET_B = "bb" * 32
PEER_A = "partner.alpha"
PEER_B = "partner.beta"
ALL_PERMS = [
    "system.read", "events.read", "events.publish", "rules.read", "rules.simulate",
    "rules.write", "response.request", "protection.read", "protection.write",
    "ppl.read", "ppl.write", "driver.read", "driver.write",
    "file_protect.read", "file_protect.write", "network.read", "network.write",
]


def _ti(event_id: str, **fields: str) -> dict[str, Any]:
    payload = {
        "CallingProcessId": "4242",
        "CallingProcessCreateTime": "2026-12-12T12:00:00.000000000Z",
        "TargetProcessId": "99",
        "TargetProcessCreateTime": "2026-12-12T11:00:00.000000000Z",
        "BaseAddress": "0x7FF600000000",
        "RegionSize": "0x1000",
        "ProtectionMask": "64",
    }
    payload.update(fields)
    return {
        "provider": threat_intel.PROVIDER_NAME,
        "event_id": event_id,
        "time": "2026-12-12T12:00:01.000000000Z",
        "process_id": "4242",
        "fields": payload,
    }


def _api(name: str, *, pid: int = 1000, target: int = 2000, **extra: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "api": name,
        "pid": pid,
        "create_time": 10,
        "target_pid": target,
        "image": r"C:\Users\Public\dropper.exe",
        "target_image": r"C:\Windows\System32\victim.exe",
    }
    event.update(extra)
    return event


def _write_peers(path, *, a_permissions=None, b_permissions=None):
    rows = [
        {"peer_id": PEER_A, "name": "Alpha", "secret_hex": SECRET_A, "enabled": True,
         "permissions": list(ALL_PERMS if a_permissions is None else a_permissions)},
        {"peer_id": PEER_B, "name": "Beta", "secret_hex": SECRET_B, "enabled": True,
         "permissions": list(ALL_PERMS if b_permissions is None else b_permissions)},
    ]
    path.write_text(json.dumps({"schema": "dreamav.peers.v1", "peers": rows}),
                    encoding="utf-8")
    return PeerRegistry(path)


def _service(tmp_path, *, a_permissions=None, b_permissions=None, backend=None):
    registry = _write_peers(tmp_path / "peers.json",
                            a_permissions=a_permissions, b_permissions=b_permissions)
    store = RuleStore(tmp_path / "rules")
    backend = backend if backend is not None else MockBackend()
    service = LoaderService(
        registry, store, backend, audit_path=tmp_path / "logs" / "audit.jsonl",
        feature_dir=tmp_path / "features")
    return service, registry, backend


class _FakeLookups:
    def __init__(self, images: dict[int, str]) -> None:
        self.images = dict(images)

    def image(self, pid: int):
        return self.images.get(pid)

    def create_time(self, pid: int):
        return 1 if pid in self.images else None


def _service_with_protection(tmp_path, images: dict[int, str]):
    registry = _write_peers(tmp_path / "peers.json")
    store = RuleStore(tmp_path / "rules")
    backend = MockBackend()
    lookups = _FakeLookups(images)
    protection = ProcessProtectionManager(
        backend, tmp_path / "features" / "protection.json",
        image_lookup=lookups.image, create_time_lookup=lookups.create_time,
        current_pid=999999)
    service = LoaderService(
        registry, store, backend, audit_path=tmp_path / "logs" / "audit.jsonl",
        feature_dir=tmp_path / "features", protection_manager=protection)
    return service, registry, backend


def _create_rule(service, peer, rule):
    return service.handle_request(peer, "rules.create", {"rule": rule})


# ---------------------------------------------------------------------------
# Normalization


def test_normalize_etw_ti_remote_write_and_filetime_conversion():
    ctx = normalize_api_call(_ti("14"))
    assert ctx["event"] == API_CALL_EVENT
    assert ctx["api"]["name"] == "NtWriteVirtualMemory"
    assert ctx["api"]["operation"] == "write"
    assert ctx["api"]["protection_executable"] is True
    assert ctx["api"]["protection_writable"] is True
    assert ctx["subject"]["pid"] == 4242
    assert ctx["subject"]["create_time"] > 0  # ISO-8601 converted to FILETIME
    assert ctx["object"]["target_pid"] == 99
    assert ctx["object"]["remote"] is True
    assert ctx["object"]["synchronous"] is False  # post-call telemetry
    assert ctx["category"] == "memory"
    assert "rwx" in ctx["labels"]


def test_normalize_threat_intel_hit_and_kernel_caller_flag():
    hit = threat_intel.evaluate(_ti("24"))  # remote APC kernel caller
    assert hit is not None
    ctx = normalize_api_call(hit)
    assert ctx["api"]["name"] == "NtQueueApcThread"
    assert ctx["api"]["operation"] == "apc"
    assert ctx["subject"]["kernel_caller"] is True
    assert ctx["category"] == "thread"
    assert ctx["object"]["remote"] is True


def test_normalize_local_etw_ti_event_is_marked_local():
    ctx = normalize_api_call(_ti("6", TargetProcessId="4242"))
    assert ctx["api"]["operation"] == "local"
    assert ctx["object"]["remote"] is False


def test_normalize_api_hook_and_aliases():
    ctx = normalize_api_call(_api("WriteProcessMemory", synchronous=True,
                                  desired_access=0x20))
    assert ctx["api"]["name"] == "WriteProcessMemory"
    assert ctx["api"]["operation"] == "write"
    assert ctx["object"]["remote"] is True
    assert ctx["object"]["synchronous"] is True
    assert ctx["object"]["desired_access"] == 0x20
    assert ctx["action"] == "api_call"


@pytest.mark.parametrize("api_name,canonical", [
    ("NtQueryKey", "NtQueryKey"),
    ("NtQueryValueKey", "NtQueryValueKey"),
    ("NtEnumerateKey", "NtEnumerateKey"),
    ("NtEnumerateValueKey", "NtEnumerateValueKey"),
    ("RegQueryValueExW", "RegQueryValueExW"),
    ("RegQueryValueExA", "RegQueryValueExA"),
    ("RegEnumKeyExW", "RegEnumKeyExW"),
    ("RegEnumValueW", "RegEnumValueW"),
    ("RegQueryInfoKeyW", "RegQueryInfoKeyW"),
])
def test_normalize_registry_query_aliases(api_name, canonical):
    ctx = normalize_api_call(_api(
        api_name, registry_path=r"HKLM\SECURITY\Policy\Secrets", value_name="Default"))
    assert ctx["api"]["name"] == canonical
    assert ctx["api"]["operation"] == "registry_query"
    assert ctx["api"]["family"] == "registry"
    assert ctx["object"]["registry_path"] == r"HKLM\SECURITY\Policy\Secrets"
    assert ctx["object"]["value_name"] == "Default"


def test_normalize_same_pid_is_not_remote():
    ctx = normalize_api_call(_api("NtWriteVirtualMemory", pid=100, target=100))
    assert ctx["object"]["remote"] is False


def test_normalize_rejects_invalid_inputs():
    bad = [
        "not-a-dict",
        {"pid": 1, "target_pid": 2},
        {"api": "VirtualAllocEx", "pid": 0, "target_pid": 2},
        {"api": "VirtualAllocEx", "pid": -1, "target_pid": 2},
        {"api": "VirtualAllocEx", "pid": 1, "target_pid": 2, "operation": "local"},
        {"provider": threat_intel.PROVIDER_NAME, "event_id": "999", "fields": {}},
        {"api": "bad name!", "pid": 1, "target_pid": 2},
    ]
    for row in bad:
        with pytest.raises(ApiEventError):
            normalize_api_call(row)


# ---------------------------------------------------------------------------
# Sequence engine


def test_remote_injection_chain_monitor_vs_protect_sync():
    monitor = ApiBehaviorGuard({"mode": "monitor"})
    monitor.ingest(_api("VirtualAllocEx", protection=0x40, size=0x1000))
    monitor.ingest(_api("WriteProcessMemory", size=0x200))
    result = monitor.ingest(_api("CreateRemoteThread"))
    assert result["ok"] is True
    detectors = {row["detector"] for row in result["findings"]}
    assert "remote_injection" in detectors
    assert result["decision"]["action"] == "alert"
    assert result["decision"]["block"] is False
    assert result["deduplicated"] is False

    protect = ApiBehaviorGuard({"mode": "protect"})
    protect.ingest(_api("NtAllocateVirtualMemory", protection=0x40, synchronous=True))
    protect.ingest(_api("NtWriteVirtualMemory", synchronous=True))
    result = protect.ingest(_api("NtCreateThreadEx", synchronous=True))
    assert result["decision"]["action"] == "block"
    assert result["decision"]["block"] is True
    assert result["decision"]["detector"] == "remote_injection"


def test_post_call_telemetry_cannot_block_but_can_recommend_terminate():
    guard = ApiBehaviorGuard({"mode": "protect", "auto_terminate": True})
    guard.ingest(_api("WriteProcessMemory", synchronous=False))
    result = guard.ingest(_api("QueueUserAPC", synchronous=False))
    assert result["decision"]["action"] == "terminate"
    assert result["decision"]["block"] is False
    assert result["decision"]["terminate"] is True


def test_cooldown_dedup_suppresses_alert_but_keeps_block_decision():
    guard = ApiBehaviorGuard({"mode": "protect", "window_s": 15, "cooldown_s": 60})
    guard.ingest(_api("WriteProcessMemory", synchronous=True), now=100.0)
    first = guard.ingest(_api("QueueUserAPC", synchronous=True), now=101.0)
    assert first["findings"] and first["decision"]["block"] is True
    second = guard.ingest(_api("QueueUserAPC", synchronous=True), now=102.0)
    assert second["findings"] == []
    assert second["deduplicated"] is True
    assert second["decision"]["block"] is True
    later = guard.ingest(_api("QueueUserAPC", synchronous=True), now=199.0)
    assert not later["findings"]
    renewed = guard.ingest(_api("WriteProcessMemory", synchronous=True), now=199.5)
    assert renewed["findings"]
    again = guard.ingest(_api("QueueUserAPC", synchronous=True), now=200.0)
    assert not again["findings"] and again["deduplicated"] is True
    status = guard.status()
    assert status["stats"]["suppressed_cooldown"] >= 1


def test_window_prunes_old_events_before_detection():
    guard = ApiBehaviorGuard({"window_s": 5})
    guard.ingest(_api("WriteProcessMemory"), now=10.0)
    result = guard.ingest(_api("CreateRemoteThread"), now=90.0)
    assert not any(row["detector"] == "remote_injection" for row in result["findings"])


def test_thread_hijack_and_process_hollowing_chains():
    guard = ApiBehaviorGuard({"window_s": 20})
    guard.ingest(_api("SuspendProcess"), now=1.0)
    guard.ingest(_api("NtUnmapViewOfSection"), now=2.0)
    guard.ingest(_api("WriteProcessMemory"), now=3.0)
    result = guard.ingest(_api("SetThreadContext"), now=4.0)
    detectors = {row["detector"] for row in result["findings"]}
    assert {"process_hollowing", "thread_hijack"} <= detectors
    assert result["decision"]["severity"] == "critical"


def test_credential_access_requires_lsass_and_suspicious_access():
    guard = ApiBehaviorGuard()
    benign = guard.ingest(_api("OpenProcess", desired_access=0x1000,
                               target_image=r"C:\Windows\System32\lsass.exe"))
    assert not benign["findings"]
    suspicious = guard.ingest(_api("OpenProcess", pid=5555, desired_access=0x1010,
                                   target_image=r"C:\Windows\System32\lsass.exe"))
    assert [row["detector"] for row in suspicious["findings"]] == ["credential_access"]
    assert suspicious["decision"]["severity"] == "critical"
    read = guard.ingest(_api("ReadProcessMemory", pid=6666, target_pid=777,
                             target_image=r"C:\Windows\System32\lsass.exe"))
    assert [row["detector"] for row in read["findings"]] == ["credential_access"]


def test_exec_memory_detects_remote_rwx_write_without_exec_trigger():
    guard = ApiBehaviorGuard({"mode": "protect"})
    guard.ingest(_api("VirtualAllocEx", protection=0x40, synchronous=True))
    result = guard.ingest(_api("WriteProcessMemory", protection=0x40, synchronous=True))
    assert [row["detector"] for row in result["findings"]] == ["exec_memory"]
    assert result["decision"]["action"] == "block"


def test_allowlists_and_local_calls_do_not_raise_findings():
    guard = ApiBehaviorGuard({"allow_pids": [1000], "allow_images": ["*\\windows\\*"]})
    guard.ingest(_api("WriteProcessMemory"))
    result = guard.ingest(_api("QueueUserAPC"))
    assert not result["findings"]
    assert result["decision"]["action"] == "allow"
    trusted = ApiBehaviorGuard({"allow_images": [r"*\system32\*"]})
    trusted.ingest(_api("WriteProcessMemory", pid=2222,
                        image=r"C:\Windows\System32\trusted.exe"))
    res = trusted.ingest(_api("QueueUserAPC", pid=2222,
                              image=r"C:\Windows\System32\trusted.exe"))
    assert not res["findings"]
    local = ApiBehaviorGuard().ingest(_api("WriteProcessMemory", target=1000))
    assert not local["findings"]


def test_kernel_caller_requires_explicit_opt_in():
    guard = ApiBehaviorGuard()
    guard.ingest(_api("WriteProcessMemory", kernel_caller=True))
    result = guard.ingest(_api("QueueUserAPC", kernel_caller=True))
    assert not result["findings"]
    opted = ApiBehaviorGuard({"allow_kernel_callers": True})
    opted.ingest(_api("WriteProcessMemory", kernel_caller=True))
    result = opted.ingest(_api("QueueUserAPC", kernel_caller=True))
    assert any(row["detector"] == "remote_injection" for row in result["findings"])


def test_configure_is_atomic_on_invalid_patch_and_bounded():
    guard = ApiBehaviorGuard({"mode": "monitor", "window_s": 10})
    with pytest.raises(ValueError):
        guard.configure({"mode": "protect", "window_s": 99999})
    assert guard.policy()["mode"] == "monitor"
    assert guard.policy()["window_s"] == 10.0
    for bad in ({"detectors": []}, {"detectors": ["nope"]}, {"allow_pids": [0]},
                {"credential_targets": []}, {"unknown": 1}):
        with pytest.raises(ValueError):
            guard.configure(bad)


def test_ingest_invalid_event_returns_error_without_raising():
    guard = ApiBehaviorGuard()
    result = guard.ingest({"api": "VirtualAllocEx"})
    assert result["ok"] is False
    assert result["decision"]["action"] == "allow"
    assert guard.status()["stats"]["invalid"] == 1


def test_event_for_produces_valid_dreamav_event():
    guard = ApiBehaviorGuard()
    guard.ingest(_api("WriteProcessMemory"))
    result = guard.ingest(_api("CreateRemoteThread"))
    event = guard.event_for(result)
    assert event is not None
    p.validate_event(event)
    assert event["event"] == "api_call"
    assert event["severity"] == "critical"
    assert event["verdict"] == "malicious"
    assert event["object"]["api"] == "CreateRemoteThread"
    assert event["object"]["detector"] == "remote_injection"


def test_event_for_rust_python_parity_and_manual_finding():
    backends = ["python"]
    if "rust" in _guard_backends():
        backends.append("rust")
    events: dict[str, dict[str, Any]] = {}
    for backend in backends:
        guard = ApiBehaviorGuard(backend=backend)
        try:
            guard.ingest(_api("WriteProcessMemory"))
            result = guard.ingest(_api("CreateRemoteThread"))
            event = guard.event_for(result)
            assert event is not None
            p.validate_event(event)
            events[backend] = event
            manual = guard.event_for(
                result, {"detector": "manual", "severity": "low", "reason": "test"})
            assert manual is not None
            assert manual["object"]["detector"] == "manual"
            assert manual["object"]["api"] == "CreateRemoteThread"
            assert manual["verdict"] == "suspicious"
            assert "detector:manual" in manual["labels"]
            assert "dreamav-api-guard" in manual["labels"]
            assert guard.event_for({"event": result["event"], "findings": []}) is None
        finally:
            guard.close()
    if len(events) == 2:
        left, right = dict(events["python"]), dict(events["rust"])
        left.pop("ts")
        right.pop("ts")
        assert left == right


def test_api_defense_manager_emits_events_from_etw_ti_hits():
    emitted: list[dict[str, Any]] = []
    manager = ApiDefenseManager(on_event=emitted.append)
    first = manager.ingest_event(_ti("1", ProtectionMask="4"))
    assert first["ok"] is True and not first["events"]
    second = manager.ingest_event(_ti("14", ProtectionMask="4"))
    assert second["ok"] is True and not second["events"]
    third = manager.ingest_event(_ti("4"))
    assert third["ok"] is True
    assert third["decision"]["action"] == "alert"
    assert third["events"] and len(emitted) == 1
    p.validate_event(emitted[0])
    assert emitted[0]["object"]["detector"] == "remote_injection"
    status = manager.status()
    assert status["stats"]["events"] == 3
    assert status["stats"]["findings"] >= 1
    assert status["stats"]["events_emitted"] == 1


def test_api_defense_manager_hook_sync_block_and_disable():
    manager = ApiDefenseManager({"mode": "protect"})
    manager.ingest_event(_api("WriteProcessMemory"))
    result = manager.handle_api_call(_api("QueueUserAPC"))
    assert result["decision"]["block"] is True
    assert result["decision"]["action"] == "block"
    manager.configure({"enabled": False})
    off = manager.ingest_event(_api("QueueUserAPC"))
    assert off["ignored"] is True
    assert off["decision"]["action"] == "allow"


class _FakeSidecar:
    instances: list["_FakeSidecar"] = []

    def __init__(self, on_event: Any, **kwargs: Any) -> None:
        self.on_event = on_event
        self.kwargs = kwargs
        self.started = False
        self.stopped = 0
        _FakeSidecar.instances.append(self)

    def start(self) -> bool:
        self.started = True
        return True

    def alive(self) -> bool:
        return self.started and not self.stopped

    def stop(self, timeout: float = 3.0) -> None:
        self.stopped += 1

    def status(self) -> dict[str, Any]:
        return {"running": self.alive(), "error": ""}


def test_watcher_double_start_does_not_leak_sidecar_and_manager_wires_it():
    _FakeSidecar.instances.clear()
    watcher = threat_intel.ThreatIntelWatcher(lambda hit: None,
                                              sidecar_factory=_FakeSidecar)
    assert watcher.start() is True
    assert watcher.start() is True
    assert len(_FakeSidecar.instances) == 1
    watcher.stop()
    assert _FakeSidecar.instances[0].stopped == 1

    _FakeSidecar.instances.clear()
    manager = ApiDefenseManager()
    assert manager.start_watcher(sidecar_factory=_FakeSidecar) is True
    sidecar = _FakeSidecar.instances[0]
    sidecar.on_event(_ti("1"))
    sidecar.on_event(_ti("14"))
    sidecar.on_event(_ti("4"))
    status = manager.status()
    assert status["stats"]["watcher_hits"] == 3
    assert status["stats"]["findings"] >= 1
    assert status["watcher"]["running"] is True
    manager.stop_watcher()
    assert manager.status()["watcher"]["running"] is False


# ---------------------------------------------------------------------------
# Partner loader API-level gateway


def _write_rule(service, peer, rule):
    return service.handle_request(peer, "rules.create", {"rule": rule})


def test_partner_api_guard_requires_confirm_for_protect_mode(tmp_path):
    service, registry, _ = _service(tmp_path)
    peer = registry.get(PEER_A)
    assert service.handle_request(peer, "api_guard.status", {})["mode"] == "monitor"
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer, "api_guard.set_policy", {"mode": "protect"})
    assert excinfo.value.code == p.ERR_APPROVAL_REQUIRED
    result = service.handle_request(peer, "api_guard.set_policy",
                                    {"mode": "protect", "confirm": True})
    assert result["mode"] == "protect"
    assert result["builtin_rules"] is False


def test_partner_api_guard_permissions(tmp_path):
    service, registry, _ = _service(
        tmp_path, a_permissions=["events.publish"],
        b_permissions=["protection.read"])
    peer_a = registry.get(PEER_A)
    peer_b = registry.get(PEER_B)
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_a, "api_guard.status", {})
    assert excinfo.value.code == p.ERR_FORBIDDEN
    assert service.handle_request(peer_b, "api_guard.status", {})["mode"] == "monitor"
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer_b, "api_guard.evaluate", {"event": _api("WriteProcessMemory")})
    assert excinfo.value.code == p.ERR_FORBIDDEN


def test_partner_api_guard_zero_builtin_rules_allows_by_default(tmp_path):
    service, registry, backend = _service(tmp_path)
    peer = registry.get(PEER_A)
    result = service.handle_request(peer, "api_guard.evaluate",
                                    {"event": _api("WriteProcessMemory")})
    assert result["matched"] is False
    assert result["decision"]["action"] == "allow"
    assert result["decision"]["block"] is False
    assert backend.terminated == []
    assert service.handle_request(peer, "alerts.list", {})["events"] == []


def test_partner_api_guard_template_sync_block_and_post_call(tmp_path):
    service, registry, backend = _service(tmp_path)
    peer = registry.get(PEER_A)
    rule = instantiate_template(
        "api_call_guard",
        {"operations": ["write", "thread_create"], "apis": ["NtWrite*", "NtCreateThreadEx"]},
        enforcement="block", rule_id="partner.alpha.api_block")
    _write_rule(service, peer, rule)
    event = {"api": "NtWriteVirtualMemory", "pid": 4321, "create_time": 77,
             "target_pid": 99, "synchronous": True}
    res = service.handle_request(peer, "api_guard.evaluate", {"event": event})
    assert res["matched"] is True
    assert res["decision"]["action"] == "alert"  # still monitor mode
    assert res["decision"]["block"] is False
    assert res["decision"]["matched_rules"] == ["partner.alpha.api_block"]
    assert service.handle_request(peer, "alerts.list", {})["events"]

    # Protect mode still refuses to block post-call telemetry.
    service.handle_request(peer, "api_guard.set_policy", {"mode": "protect", "confirm": True})
    post = service.handle_request(
        peer, "api_guard.evaluate",
        {"event": {"api": "NtCreateThreadEx", "pid": 4321, "target_pid": 99,
                   "synchronous": False}})
    assert post["decision"]["action"] == "alert"
    assert post["decision"]["block"] is False
    assert post["decision"]["reason"] == "post_call_event_cannot_block"

    # Synchronous query receives block=true so the caller hook can deny the API.
    sync = service.handle_request(
        peer, "api_guard.evaluate",
        {"event": {"api": "NtWriteVirtualMemory", "pid": 4321, "target_pid": 99,
                   "synchronous": True}})
    assert sync["decision"]["action"] == "block"
    assert sync["decision"]["block"] is True
    assert sync["decision"]["action_result"]["enforced_by"] == "api_guard_caller"
    stats = service.handle_request(peer, "api_guard.status", {})["stats"]
    assert stats["blocked"] >= 1
    assert stats["alerted"] >= 2
    assert backend.terminated == []


def test_partner_api_guard_terminate_actor_in_protect_mode_with_safety(tmp_path):
    service, registry, backend = _service_with_protection(tmp_path, {999: r"C:\Protected\app.exe"})
    peer = registry.get(PEER_A)
    rule = instantiate_template(
        "api_call_guard", {"operations": ["apc"], "apis": ["NtQueueApcThread"]},
        enforcement="terminate", rule_id="partner.alpha.api_kill")
    _write_rule(service, peer, rule)
    service.handle_request(peer, "api_guard.set_policy", {"mode": "protect", "confirm": True})
    res = service.handle_request(
        peer, "api_guard.evaluate",
        {"event": {"api": "NtQueueApcThread", "pid": 5555, "create_time": 123,
                   "target_pid": 99, "synchronous": False}})
    assert res["decision"]["action"] == "terminate"
    assert res["decision"]["terminate"] is True
    assert backend.terminated[-1] == {"process_id": 5555, "create_time": 123}
    assert res["alerts_queued"] == 1

    # System and declared protected processes must never be terminated.
    for protected_pid in (4, 999):
        if protected_pid == 999:
            service.handle_request(peer, "protection.protect_process",
                                   {"process_id": 999, "image": r"C:\Protected\app.exe"})
        res = service.handle_request(
            peer, "api_guard.evaluate",
            {"event": {"api": "NtQueueApcThread", "pid": protected_pid,
                       "target_pid": 99}})
        assert res["decision"]["action"] == "terminate"
        assert res["decision"]["action_result"]["terminated"] is False
        assert "refusing to terminate" in res["decision"]["action_result"]["error"]
    assert all(row["process_id"] != 999 for row in backend.terminated)
    assert all(row["process_id"] != 4 for row in backend.terminated)


def test_partner_process_rule_cannot_terminate_declared_protected_process(tmp_path):
    service, registry, backend = _service_with_protection(tmp_path, {8080: r"C:\Protected\app.exe"})
    peer = registry.get(PEER_A)
    service.handle_request(peer, "protection.protect_process",
                           {"process_id": 8080, "image": r"C:\Protected\app.exe"})
    rule = {
        "schema": "dreamav.rule.v1", "id": "partner.alpha.kill_proc",
        "title": "no kill protected", "severity": "high", "action_hint": "alert",
        "events": ["process_create"],
        "condition": {"field": "subject.pid", "op": "equals", "value": 8080},
        "enforcement": "terminate", "enabled": True,
    }
    _write_rule(service, peer, rule)
    backend.push_event({
        "event": "process_create", "source": "r0", "category": "process",
        "action": "observed", "subject": {"pid": 8080, "create_time": 5,
                                          "image": r"C:\Protected\app.exe"},
        "object": {}, "labels": [],
    })
    service.handle_request(peer, "events.poll", {"max_events": 10})
    assert backend.terminated == []
    events = service.handle_request(peer, "events.poll", {"max_events": 10})["events"]
    assert events
    assert events[-1]["event"]["object"]["action_result"]["terminated"] is False


def test_partner_api_guard_peer_isolation_and_protected_process(tmp_path):
    service, registry, backend = _service(
        tmp_path, a_permissions=["events.publish", "events.read"],
        b_permissions=["rules.write", "rules.read", "response.request",
                       "protection.read", "protection.write", "events.read"])
    peer_a = registry.get(PEER_A)
    peer_b = registry.get(PEER_B)
    rule = instantiate_template(
        "api_call_guard", {"operations": ["write"], "apis": ["NtWriteVirtualMemory"]},
        enforcement="block", rule_id="partner.beta.api_block")
    _write_rule(service, peer_b, rule)
    service.handle_request(peer_b, "api_guard.set_policy",
                           {"mode": "protect", "confirm": True})
    res = service.handle_request(
        peer_a, "api_guard.evaluate",
        {"event": _api("NtWriteVirtualMemory", synchronous=True)})
    # Beta's rule drives the decision, but Alpha never sees Beta's rule id.
    assert res["decision"]["action"] == "block"
    assert res["decision"]["matched_rules"] == []
    assert res["rules"] == []
    # Alert is queued to the rule owner (Beta), not leaked to Alpha.
    assert service.handle_request(peer_a, "alerts.list", {})["events"] == []
    beta_alerts = service.handle_request(peer_b, "alerts.list", {})["events"]
    assert beta_alerts
    assert beta_alerts[-1]["event"]["object"]["matched_rules"] == ["partner.beta.api_block"]


def test_partner_api_guard_disabled_and_invalid_event(tmp_path):
    service, registry, _ = _service(tmp_path)
    peer = registry.get(PEER_A)
    service.handle_request(peer, "api_guard.set_policy", {"enabled": False})
    res = service.handle_request(peer, "api_guard.evaluate",
                                 {"event": _api("WriteProcessMemory")})
    assert res["enabled"] is False
    assert res["decision"]["action"] == "allow"
    assert res["decision"]["reason"] == "api_guard_disabled"
    service.handle_request(peer, "api_guard.set_policy", {"enabled": True})
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer, "api_guard.evaluate", {"event": {"api": "bad name!"}})
    assert excinfo.value.code == p.ERR_INVALID_PARAMS
    with pytest.raises(p.ProtocolError):
        service.handle_request(peer, "api_guard.evaluate", {"event": _api("QueueUserAPC"),
                                                            "synchronous": "yes"})


def test_partner_api_guard_capabilities_and_template_listing(tmp_path):
    service, registry, _ = _service(tmp_path)
    peer = registry.get(PEER_A)
    caps = service.handle_request(peer, "system.capabilities", {})
    assert "api_guard.evaluate" in caps["methods"]
    assert caps["features"]["api_guard"] is True
    assert caps["features"]["api_guard_synchronous_block"] is True
    assert caps["features"]["api_guard_terminate"] is True
    templates = service.handle_request(peer, "rules.templates", {})["templates"]
    ids = {row["id"] for row in templates}
    assert "api_call_guard" in ids
    detail = service.handle_request(peer, "rules.templates",
                                    {"template_id": "api_call_guard"})
    assert detail["template"]["events"] == ["api_call"]
    rule = instantiate_template(
        "api_call_guard", {"operations": ["write"], "apis": ["NtWriteVirtualMemory"]},
        rule_id="partner.alpha.template_rule")
    assert rule["condition"]["all"][0] == {"field": "event", "op": "equals",
                                          "value": "api_call"}
    for field in ("api.name", "api.operation", "object.remote", "object.synchronous"):
        assert field in p.RULE_FIELD_PATHS


# ---------------------------------------------------------------------------
# Regression guards for audit fixes


def test_normalize_etw_caller_type_only_treats_kernel_values_as_kernel():
    user_ctx = normalize_api_call(_ti("14", CallerType="User"))
    assert user_ctx["subject"]["kernel_caller"] is False
    guard = ApiBehaviorGuard({"window_s": 15})
    guard.ingest(_ti("1", ProtectionMask="4", CallerType="User"))
    hit = guard.ingest(_ti("4", CallerType="User"))
    assert hit["ok"] is True and hit["findings"]
    kernel_ctx = normalize_api_call(_ti("4", CallerType="Kernel"))
    assert kernel_ctx["subject"]["kernel_caller"] is True
    kernel_guard = ApiBehaviorGuard({"window_s": 15})
    kernel_guard.ingest(_ti("1", ProtectionMask="4", CallerType="Kernel"))
    suppressed = kernel_guard.ingest(_ti("4", CallerType="Kernel"))
    assert suppressed["findings"] == []
    assert kernel_guard.status()["stats"]["allowlisted"] == 2
    with pytest.raises(ApiEventError):
        normalize_api_call(_api("NtWriteVirtualMemory", synchronous="false"))
    with pytest.raises(ApiEventError):
        normalize_api_call(_api("NtWriteVirtualMemory", kernel_caller="yes"))


def test_desired_access_survives_threat_intel_normalization():
    raw = _ti("13", DesiredAccess="0x1A")
    hit = threat_intel.evaluate(raw)
    assert hit is not None and hit["desired_access"]
    ctx = normalize_api_call(hit)
    assert ctx["object"]["desired_access"] == 0x1A


def test_response_request_refuses_declared_protected_and_loader_pid(tmp_path):
    service, registry, backend = _service_with_protection(tmp_path, {999: r"C:\Protected\app.exe"})
    peer = registry.get(PEER_A)
    protected = service.handle_request(peer, "protection.protect_process", {
        "process_id": 999, "image": r"C:\Protected\app.exe"})
    assert protected.get("entry", {}).get("process_id") == 999 or protected.get("applied") is True
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer, "response.request", {
            "action": "terminate_process", "process_id": 999, "reason": "test"})
    assert excinfo.value.code == p.ERR_FORBIDDEN
    assert backend.terminated == []

    service._loader_self_pid = 777
    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer, "response.request", {
            "action": "terminate_process", "process_id": 777, "reason": "test"})
    assert excinfo.value.code == p.ERR_INVALID_PARAMS
    assert backend.terminated == []

    with pytest.raises(p.ProtocolError) as excinfo:
        service.handle_request(peer, "drivers.invoke", {
            "driver": "kernel", "action": "terminate_process",
            "params": {"process_id": 999}})
    assert excinfo.value.code == p.ERR_FORBIDDEN
    assert backend.terminated == []

# ---------------------------------------------------------------------------
# Rust-backend / Python-fallback parity and new defensive coverage


def _guard_backends():
    backends = ["python"]
    try:
        probe = ApiBehaviorGuard(backend="rust")
        probe.close()
        backends.append("rust")
    except Exception:  # noqa: BLE001 - CI may not have a built Rust DLL
        pass
    return backends


@pytest.mark.parametrize("backend", _guard_backends())
def test_api_guard_new_detectors_and_remote_injection_precision(backend):
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        lsass = r"C:\Windows\System32\lsass.exe"
        guard.ingest(_api("OpenProcessToken", pid=1111, target=2222,
                          target_image=lsass, create_time=111, target_create_time=222))
        token_hit = guard.ingest(_api("CreateProcessWithTokenW", pid=1111, target=2222,
                                      target_image=lsass, create_time=111,
                                      target_create_time=222))
        assert {row["detector"] for row in token_hit["findings"]} == {"token_abuse"}
        assert token_hit["decision"]["severity"] == "critical"

        hook = guard.ingest(_api("SetWindowsHookExW", pid=3333, target=0, hook_id=13,
                                 thread_id=0, module=r"C:\Users\Public\hook.dll",
                                 synchronous=True))
        assert [row["detector"] for row in hook["findings"]] == ["global_hook"]
        assert hook["decision"]["action"] == "block"
        benign_hook = guard.ingest(_api("SetWindowsHookExW", pid=4444, target=0,
                                        hook_id=5, thread_id=0,
                                        module=r"C:\Windows\System32\user32.dll"))
        assert not benign_hook["findings"]

        shadow = guard.ingest(_api("CreateProcessW", pid=5555, target=0,
                                   command_line="vssadmin delete shadows /all /quiet"))
        assert [row["detector"] for row in shadow["findings"]] == ["shadow_copy_abuse"]
        assert shadow["decision"]["severity"] == "critical"

        readonly = ApiBehaviorGuard({"window_s": 20}, backend=backend)
        readonly.ingest(_api("VirtualProtectEx", pid=6666, target=7777,
                             protection=0x02, synchronous=True))
        armed = readonly.ingest(_api("QueueUserAPC", pid=6666, target=7777,
                                     synchronous=True))
        assert "remote_injection" not in {row["detector"] for row in armed["findings"]}
    finally:
        guard.close()


@pytest.mark.parametrize("backend", _guard_backends())
def test_api_guard_token_privilege_abuse_detector(backend):
    winlogon = r"C:\Windows\System32\winlogon.exe"
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        result = guard.ingest(_api(
            "AdjustTokenPrivileges", pid=1111, target=2222, target_image=winlogon,
            privilege_mask=1, privilege_count=1, disable_all=False, synchronous=True))
        assert [row["detector"] for row in result["findings"]] == [
            "token_privilege_abuse"]
        assert result["decision"]["action"] == "block"
        assert result["decision"]["severity"] == "critical"
        assert result["event"]["object"]["privilege_mask"] == 1
        assert result["event"]["object"]["privilege_count"] == 1
        assert result["event"]["object"]["disable_all"] is False

        benign = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        disabled = benign.ingest(_api(
            "AdjustTokenPrivileges", pid=1111, target=2222, target_image=winlogon,
            privilege_mask=1, privilege_count=1, disable_all=True, synchronous=True))
        assert not disabled["findings"]
        zero = benign.ingest(_api(
            "NtAdjustPrivilegesToken", pid=1111, target=2223, target_image=winlogon,
            privilege_mask=0, privilege_count=0, disable_all=False, synchronous=True))
        assert not zero["findings"]
        benign.close()

        info = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        info_hit = info.ingest(_api(
            "SetTokenInformation", pid=1111, target=2222, target_image=winlogon,
            token_information_class=25, synchronous=True))
        assert [row["detector"] for row in info_hit["findings"]] == [
            "token_privilege_abuse"]
        assert info_hit["decision"]["action"] == "block"
        assert info_hit["event"]["object"]["token_information_class"] == 25
        info.close()
    finally:
        guard.close()


@pytest.mark.parametrize("backend", _guard_backends())
def test_api_guard_named_pipe_abuse_detector(backend):
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        tool = guard.ingest(_api(
            "CreateFileW", pid=1200, target=0, remote=False,
            image=r"C:\Windows\System32\cmd.exe",
            pipe_name=r"\\.\pipe\msagent_1234", synchronous=True))
        assert [row["detector"] for row in tool["findings"]] == ["named_pipe_abuse"]
        assert tool["decision"]["action"] == "block"
        assert tool["decision"]["severity"] == "critical"
        assert tool["event"]["object"]["pipe_name"] == r"\\.\pipe\msagent_1234"
        assert tool["event"]["api"]["name"] == "CreateFileW"
        assert tool["event"]["api"]["operation"] == "pipe_open"

        nt_alias = guard.ingest(_api(
            "NtCreateFile", pid=1201, target=0, remote=False,
            image=r"C:\Windows\System32\cmd.exe",
            pipe_name=r"\??\pipe\msagent_5678", synchronous=True))
        assert [row["detector"] for row in nt_alias["findings"]] == ["named_pipe_abuse"]
        assert nt_alias["event"]["object"]["pipe_name"] == r"\\.\pipe\msagent_5678"

        normal = guard.ingest(_api(
            "CreateFileW", pid=1202, target=0, remote=False,
            image=r"C:\Program Files\Vendor\app.exe",
            pipe_name=r"\\.\pipe\spoolss", synchronous=True))
        assert not normal["findings"]

        benign = guard.ingest(_api(
            "CreateFileW", pid=1203, target=0, remote=False,
            image=r"C:\Windows\System32\svchost.exe",
            pipe_name=r"\\.\pipe\chrome_sandbox_1", synchronous=True))
        assert not benign["findings"]
    finally:
        guard.close()

    forged = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        created = forged.ingest(_api(
            "CreateNamedPipeW", pid=1210, target=0, remote=False,
            image=r"C:\Users\Public\drop.exe",
            pipe_name=r"\\.\pipe\lsass", synchronous=True))
        assert [row["detector"] for row in created["findings"]] == ["named_pipe_abuse"]
        assert created["decision"]["action"] == "block"
        assert created["decision"]["severity"] == "critical"
        assert created["event"]["api"]["operation"] == "pipe_create"

        opened = forged.ingest(_api(
            "CreateFileW", pid=1211, target=0, remote=False,
            image=r"C:\Users\Public\drop.exe",
            pipe_name=r"\\?\pipe\lsarpc", synchronous=True))
        assert [row["detector"] for row in opened["findings"]] == ["named_pipe_abuse"]
        assert opened["findings"][0]["severity"] == "high"
        assert opened["decision"]["action"] == "block"
        assert opened["event"]["object"]["pipe_name"] == r"\\.\pipe\lsarpc"
    finally:
        forged.close()


@pytest.mark.parametrize("backend", _guard_backends())
def test_registry_query_reads_are_benign(backend):
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        result = guard.ingest(_api(
            "NtQueryValueKey", pid=1600, target=1600,
            image=r"C:\Program Files\Vendor\app.exe",
            registry_path=r"HKLM\SOFTWARE\Vendor\App", value_name="Default",
            synchronous=True))
        assert not result["findings"]
        assert result["event"]["api"]["operation"] == "registry_query"
        assert result["decision"]["action"] != "block"
    finally:
        guard.close()


@pytest.mark.parametrize("backend", _guard_backends())
@pytest.mark.parametrize("api_name,expected_operation", [
    ("NtOpenKey", "registry_query"),
    ("NtOpenKeyEx", "registry_query"),
    ("NtQuerySecurityObject", "registry_query"),
    ("RegGetKeySecurity", "registry_query"),
    ("RegOpenKeyExW", "registry_query"),
    ("RegOpenKeyW", "registry_query"),
])
def test_registry_open_and_security_reads_are_benign(
        backend, api_name, expected_operation):
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        result = guard.ingest(_api(
            api_name, pid=1601, target=1601,
            image=r"C:\Program Files\Vendor\app.exe",
            registry_path=r"HKLM\SOFTWARE\Vendor\App", desired_access=0x20019,
            synchronous=True))
        assert not result["findings"], (api_name, result)
        assert result["event"]["api"]["operation"] == expected_operation
        assert result["decision"]["action"] != "block"
    finally:
        guard.close()


@pytest.mark.parametrize("backend", _guard_backends())
def test_registry_set_information_key_maps_to_registry_set(backend):
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        result = guard.ingest(_api(
            "NtSetInformationKey", pid=1602, target=1602,
            image=r"C:\Program Files\Vendor\app.exe",
            registry_path=r"HKLM\SOFTWARE\Vendor\App",
            synchronous=True))
        assert not result["findings"], result
        assert result["event"]["api"]["operation"] == "registry_set"
        assert result["decision"]["action"] != "block"
    finally:
        guard.close()


@pytest.mark.parametrize("backend", _guard_backends())
def test_api_guard_process_termination_driver_load_and_registry_delete_detectors(backend):
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        killed = guard.ingest(_api(
            "TerminateProcess", pid=1300, target=2000,
            image=r"C:\Users\Public\drop.exe",
            target_image=r"C:\Windows\System32\lsass.exe", synchronous=True))
        assert [row["detector"] for row in killed["findings"]] == [
            "process_termination_abuse"]
        assert killed["decision"]["action"] == "block"
        assert killed["decision"]["severity"] == "critical"
        assert killed["event"]["api"]["operation"] == "process_terminate"

        nt_killed = guard.ingest(_api(
            "NtTerminateProcess", pid=1301, target=2001,
            image=r"C:\Users\Public\drop.exe",
            target_image=r"C:\Program Files\Windows Defender\MsMpEng.exe",
            synchronous=True))
        assert [row["detector"] for row in nt_killed["findings"]] == [
            "process_termination_abuse"]

        benign_target = guard.ingest(_api(
            "TerminateProcess", pid=1302, target=2002,
            image=r"C:\Users\Public\drop.exe",
            target_image=r"C:\Windows\System32\notepad.exe", synchronous=True))
        assert not benign_target["findings"]

        trusted_controller = guard.ingest(_api(
            "TerminateProcess", pid=1303, target=2003,
            image=r"C:\Windows\System32\services.exe",
            target_image=r"C:\Program Files\Windows Defender\MsMpEng.exe",
            synchronous=True))
        assert not trusted_controller["findings"]

        loaded = guard.ingest(_api(
            "NtLoadDriver", pid=1400, target=0,
            image=r"C:\Windows\System32\svchost.exe",
            driver_service="evil",
            driver_path=r"C:\Users\Public\evil.sys", synchronous=True))
        assert [row["detector"] for row in loaded["findings"]] == ["driver_load_abuse"]
        assert loaded["decision"]["action"] == "block"
        assert loaded["decision"]["severity"] == "critical"
        assert loaded["event"]["api"]["operation"] == "driver_load"
        assert loaded["event"]["object"]["driver_path"] == r"C:\Users\Public\evil.sys"
        assert loaded["event"]["object"]["driver_service"] == "evil"

        legit_driver = guard.ingest(_api(
            "NtLoadDriver", pid=1401, target=0,
            image=r"C:\Windows\System32\svchost.exe",
            driver_service="disk",
            driver_path=r"C:\Windows\System32\drivers\disk.sys", synchronous=True))
        assert not legit_driver["findings"]

        suspicious_loader = guard.ingest(_api(
            "NtLoadDriver", pid=1402, target=0,
            image=r"C:\Users\Public\drop.exe",
            driver_service="disk",
            driver_path=r"C:\Windows\System32\drivers\disk.sys", synchronous=True))
        assert [row["detector"] for row in suspicious_loader["findings"]] == [
            "driver_load_abuse"]

        deleted = guard.ingest(_api(
            "RegDeleteValueW", pid=1500, target=1500,
            image=r"C:\Users\Public\drop.exe",
            registry_path=r"HKLM\SYSTEM\CurrentControlSet\Services\WinDefend",
            value_name="Start", synchronous=True))
        assert [row["detector"] for row in deleted["findings"]] == ["defense_tamper"]
        assert deleted["decision"]["action"] == "block"
        assert deleted["event"]["api"]["operation"] == "registry_delete"
        assert deleted["event"]["object"]["registry_path"] == (
            r"HKLM\SYSTEM\CurrentControlSet\Services\WinDefend")

        deleted_nt = guard.ingest(_api(
            "NtDeleteValueKey", pid=1501, target=1501,
            image=r"C:\Users\Public\drop.exe",
            registry_path=r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            value_name="RunAsPPL", synchronous=True))
        assert [row["detector"] for row in deleted_nt["findings"]] == ["defense_tamper"]

        benign_delete = guard.ingest(_api(
            "RegDeleteKeyW", pid=1502, target=1502,
            image=r"C:\Program Files\Vendor\app.exe",
            registry_path=r"HKCU\Software\Vendor\App", synchronous=True))
        assert not benign_delete["findings"]
    finally:
        guard.close()


@pytest.mark.parametrize("backend", _guard_backends())
def test_api_guard_policy_normalization_globs_cooldown_and_prune(backend):
    trusted = ApiBehaviorGuard({"allow_images": ["C:/Windows/System32/*"]}, backend=backend)
    assert trusted.policy()["allow_images"] == ["c:\\windows\\system32\\*"]
    trusted.ingest(_api("WriteProcessMemory", pid=7100, target=7101,
                        image=r"C:\Windows\System32\app.exe"))
    allowed = trusted.ingest(_api("QueueUserAPC", pid=7100, target=7101,
                                  image=r"C:\Windows\System32\app.exe"))
    assert not allowed["findings"]

    guard = ApiBehaviorGuard({"window_s": 60, "cooldown_s": 60, "mode": "protect"},
                             backend=backend)
    guard.configure({"credential_targets": ["lsass*.exe"],
                     "privileged_targets": ["ls*.exe"]})
    cred = guard.ingest(_api("OpenProcess", pid=7001, target=7002,
                             desired_access=0x1010,
                             target_image=r"C:\Windows\System32\lsass.exe"))
    assert [row["detector"] for row in cred["findings"]] == ["credential_access"]

    reused = ApiBehaviorGuard({"window_s": 60, "cooldown_s": 60}, backend=backend)
    reused.ingest(_api("WriteProcessMemory", pid=8001, target=8002,
                       target_create_time=111), now=100.0)
    first = reused.ingest(_api("QueueUserAPC", pid=8001, target=8002,
                               target_create_time=111), now=101.0)
    assert first["findings"]
    new_process = reused.ingest(_api("QueueUserAPC", pid=8001, target=8002,
                                     target_create_time=222), now=102.0)
    assert new_process["findings"] and not new_process["deduplicated"]

    out_of_order = ApiBehaviorGuard({"window_s": 5}, backend=backend)
    out_of_order.ingest(_api("CreateRemoteThread", pid=9001, target=9002), now=100.0)
    out_of_order.ingest(_api("WriteProcessMemory", pid=9001, target=9002), now=10.0)
    result = out_of_order.ingest(_api("CreateRemoteThread", pid=9001, target=9002),
                                 now=20.0)
    assert "remote_injection" not in {row["detector"] for row in result["findings"]}


def test_api_guard_exact_filetime_and_numeric_address():
    base = normalize_api_call(_ti(
        "14", CallingProcessCreateTime="2026-12-12T12:00:00.000000000Z"))
    precise = normalize_api_call(_ti(
        "14", CallingProcessCreateTime="2026-12-12T12:00:00.698681300Z"))
    assert precise["subject"]["create_time"] - base["subject"]["create_time"] == 6_986_813
    numeric = normalize_api_call(_api("OpenProcess", address=0x7FF600001234))
    assert numeric["object"]["address"] == "0x7FF600001234"
    etw_numeric = normalize_api_call(_ti("14", BaseAddress=0x7FF600001234))
    assert etw_numeric["object"]["address"] == "0x7FF600001234"


def test_api_guard_reports_backend_and_rust_parity():
    assert ApiBehaviorGuard().status()["backend"] in ("rust", "python")
    if "rust" not in _guard_backends():
        pytest.skip("Rust dreamav-core DLL not built")
    py_guard = ApiBehaviorGuard({"mode": "protect"}, backend="python")
    rust_guard = ApiBehaviorGuard({"mode": "protect"}, backend="rust")
    events = [
        _api("VirtualAllocEx", pid=1000, target=2000, protection=0x40, synchronous=True),
        _api("WriteProcessMemory", pid=1000, target=2000, synchronous=True),
        _api("CreateRemoteThread", pid=1000, target=2000, synchronous=True),
        _api("OpenProcessToken", pid=1111, target=2222,
             target_image=r"C:\Windows\System32\lsass.exe"),
        _api("CreateProcessWithTokenW", pid=1111, target=2222,
             target_image=r"C:\Windows\System32\lsass.exe"),
        _api("SetWindowsHookExW", pid=3333, target=0, hook_id=13, thread_id=0,
             module=r"C:\Users\Public\hook.dll", synchronous=True),
        _api("CreateProcessW", pid=5555, target=0,
             command_line="bcdedit /set recoveryenabled no"),
    ]
    for event in events:
        py_res = py_guard.ingest(event, now=100.0)
        rust_res = rust_guard.ingest(event, now=100.0)
        assert [row["detector"] for row in py_res["findings"]] == \
            [row["detector"] for row in rust_res["findings"]]
        assert py_res["decision"] == rust_res["decision"]
        assert py_res["sequence"] == rust_res["sequence"]
    assert py_guard.status()["stats"]["findings"] == rust_guard.status()["stats"]["findings"]
    rust_guard.close()


def test_partner_api_guard_sync_block_survives_terminate_refusal(tmp_path):
    service, registry, backend = _service_with_protection(
        tmp_path, {999: r"C:\Protected\app.exe"})
    peer_a = registry.get(PEER_A)
    peer_b = registry.get(PEER_B)
    for peer, enforcement, rule_id in (
            (peer_a, "block", "partner.alpha.api_block"),
            (peer_b, "terminate", "partner.beta.api_kill")):
        rule = instantiate_template(
            "api_call_guard",
            {"operations": ["write"], "apis": ["NtWriteVirtualMemory"]},
            enforcement=enforcement, rule_id=rule_id)
        _write_rule(service, peer, rule)
    service.handle_request(peer_a, "protection.protect_process",
                           {"process_id": 999, "image": r"C:\Protected\app.exe"})
    service.handle_request(peer_a, "api_guard.set_policy",
                           {"mode": "protect", "confirm": True})
    res = service.handle_request(peer_a, "api_guard.evaluate", {
        "event": {"api": "NtWriteVirtualMemory", "pid": 999, "create_time": 123,
                  "target_pid": 99, "synchronous": True}})
    assert res["decision"]["terminate"] is True
    assert res["decision"]["block"] is True
    assert res["decision"]["action_result"].get("block") is True
    assert res["decision"]["action_result"].get("terminated") is False
    assert res["decision"]["action_result"].get("block_enforced_by") == "api_guard_caller"
    assert backend.terminated == []


def test_partner_api_template_covers_new_operations_and_fields(tmp_path):
    service, registry, _ = _service(tmp_path)
    peer = registry.get(PEER_A)
    rule = instantiate_template(
        "api_call_guard",
        {"operations": ["token", "token_use", "process_create", "registry_set", "service",
                        "registry_delete", "process_terminate", "driver_load"],
         "apis": ["CreateProcessWithTokenW", "CreateProcessW", "RegSetValueExW"],
         "remote_only": False},
        enforcement="alert", rule_id="partner.alpha.api_extended")
    assert "api_call" in rule["events"]
    for field in ("subject.kernel_caller", "object.command_line", "object.hook_id",
                  "object.thread_id", "object.module", "object.registry_path",
                  "object.value_data", "object.service_binary",
                  "object.creation_flags", "object.section_handle", "object.parent_pid",
                  "object.pipe_name",
                  "object.privilege_mask", "object.privilege_count",
                  "object.disable_all", "object.token_information_class",
                  "object.driver_path", "object.driver_service"):
        assert field in p.RULE_FIELD_PATHS
    caps = service.handle_request(peer, "system.capabilities", {})
    assert "api_guard.evaluate" in caps["methods"]
    targeted = instantiate_template(
        "api_call_guard",
        {"operations": ["write"], "apis": ["WriteProcessMemory"],
         "targets": [r"*\cmd.exe", r"*\lsass.exe"]},
        enforcement="block", rule_id="partner.alpha.api_targeted")
    target_conditions = [part for part in targeted["condition"]["all"]
                         if isinstance(part, dict) and "any" in part
                         and any(row.get("field") == "object.target_image"
                                 for row in part["any"])]
    assert target_conditions and target_conditions[0]["any"][0] == {
        "field": "object.target_image", "op": "path_match", "value": r"*\cmd.exe"}

    pipe_rule = instantiate_template(
        "api_call_guard",
        {"operations": ["pipe_open", "pipe_create"],
         "pipes": ["msagent_*", r"*\spoolss"]},
        enforcement="block", rule_id="partner.alpha.api_pipe")
    pipe_parts = pipe_rule["condition"]["all"]
    assert not any(part.get("field") == "object.remote" for part in pipe_parts)
    pipe_conditions = [part for part in pipe_parts
                       if isinstance(part, dict) and "any" in part
                       and any(row.get("field") == "object.pipe_name"
                               for row in part["any"])]
    assert pipe_conditions
    assert [row["value"] for row in pipe_conditions[0]["any"]] == [
        r"\\.\pipe\msagent_*", r"*\spoolss"]

    driver_rule = instantiate_template(
        "api_call_guard",
        {"operations": ["driver_load"], "drivers": ["evil.sys", r"*\Temp\*.sys"]},
        enforcement="block", rule_id="partner.alpha.api_driver")
    driver_parts = driver_rule["condition"]["all"]
    assert not any(part.get("field") == "object.remote" for part in driver_parts)
    driver_conditions = [part for part in driver_parts
                         if isinstance(part, dict) and "any" in part
                         and any(row.get("field") == "object.driver_path"
                                 for row in part["any"])]
    assert driver_conditions
    assert [row["value"] for row in driver_conditions[0]["any"]] == [
        r"*\evil.sys", r"*\Temp\*.sys"]


def test_api_guard_persistence_defense_tamper_and_token_parity():
    cases = [
        ("cred_token",
         {"api": "OpenProcessToken", "pid": 1111, "create_time": 10,
          "target_pid": 2222, "image": r"C:\Users\Public\dropper.exe",
          "target_image": r"C:\Windows\System32\lsass.exe", "synchronous": True},
         ["credential_access"]),
        ("persist_run",
         {"api": "RegSetValueExW", "pid": 1111, "create_time": 10, "target_pid": 1111,
          "image": r"C:\Users\Public\dropper.exe",
          "registry_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
          "value_name": "Updater",
          "value_data": r"C:\Users\Public\AppData\Local\Temp\evil.exe",
          "synchronous": True},
         ["persistence_abuse"]),
        ("persist_service",
         {"api": "RegSetValueExW", "pid": 1111, "create_time": 10, "target_pid": 1111,
          "image": r"C:\Users\Public\dropper.exe",
          "registry_path": r"HKLM\SYSTEM\CurrentControlSet\Services\EvilSvc",
          "value_name": "ImagePath", "value_data": r"C:\Windows\Temp\svc.exe",
          "synchronous": True},
         ["persistence_abuse"]),
        ("tamper_defender",
         {"api": "RegSetValueExW", "pid": 1111, "create_time": 10, "target_pid": 1111,
          "image": r"C:\Users\Public\dropper.exe",
          "registry_path": r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender",
          "value_name": "DisableAntiSpyware", "value_data": "1", "synchronous": True},
         ["defense_tamper"]),
        ("tamper_sc",
         {"api": "CreateProcessW", "pid": 1111, "create_time": 10, "target_pid": 0,
          "image": r"C:\Users\Public\dropper.exe",
          "command_line": "cmd /c sc stop WinDefend", "synchronous": True},
         ["defense_tamper"]),
        ("tamper_ps",
         {"api": "CreateProcessW", "pid": 1111, "create_time": 10, "target_pid": 0,
          "image": r"C:\Users\Public\dropper.exe",
          "command_line": "powershell -NoProfile -Command "
                          "Set-MpPreference -DisableRealtimeMonitoring $true",
          "synchronous": True},
         ["defense_tamper"]),
        ("boot_write_efi",
         {"api": "CreateFileW", "operation": "file_write",
          "pid": 1111, "create_time": 10, "target_pid": 1111,
          "image": r"C:\Users\Public\dropper.exe",
          "file_path": r"C:\EFI\Boot\bootx64.efi", "desired_access": 0x40000000,
          "synchronous": True},
         ["file_tamper_abuse"]),
        ("boot_write_bcd",
         {"api": "CreateFileW", "operation": "file_write",
          "pid": 1111, "create_time": 10, "target_pid": 1111,
          "image": r"C:\Users\Public\dropper.exe",
          "file_path": r"C:\Boot\BCD", "desired_access": 0x40000000,
          "synchronous": True},
         ["file_tamper_abuse"]),
        ("tamper_trustedinstaller_service",
         {"api": "ChangeServiceConfigW", "pid": 1111, "create_time": 10, "target_pid": 1111,
          "image": r"C:\Users\Public\dropper.exe",
          "service_name": "TrustedInstaller", "service_action": "config",
          "synchronous": True},
         ["defense_tamper"]),
        ("tamper_trustedinstaller_registry",
         {"api": "RegSetValueExW", "pid": 1111, "create_time": 10, "target_pid": 1111,
          "image": r"C:\Users\Public\dropper.exe",
          "registry_path": r"HKLM\SYSTEM\CurrentControlSet\Services\TrustedInstaller",
          "value_name": "Start", "value_data": "2", "synchronous": True},
         ["defense_tamper"]),
        ("firmware_secure_boot",
         {"api": "SetFirmwareEnvironmentVariableW", "pid": 1111, "create_time": 10,
          "target_pid": 1111, "image": r"C:\Users\Public\dropper.exe",
          "value_name": "SecureBoot",
          "registry_path": "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}",
          "value_data": "size=1", "synchronous": True},
         ["defense_tamper"]),
    ]
    backends = ["python"]
    if "rust" in _guard_backends():
        backends.append("rust")
    for name, event, expected in cases:
        for backend in backends:
            guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
            try:
                res = guard.ingest(event, now=100.0)
            finally:
                close = getattr(guard, "close", None)
                if callable(close):
                    close()
            assert [row["detector"] for row in res["findings"]] == expected, (
                name, backend, res)
            assert res["decision"]["action"] == "block", (name, backend, res)
            assert res["decision"]["block"] is True
    benign = [
        {"api": "RegSetValueExW", "pid": 1111, "create_time": 10, "target_pid": 1111,
         "image": r"C:\Users\Public\dropper.exe",
         "registry_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
         "value_name": "OneDrive",
         "value_data": r"C:\Program Files\Microsoft OneDrive\OneDrive.exe /background",
         "synchronous": True},
        {"api": "RegSetValueExW", "pid": 1111, "create_time": 10, "target_pid": 1111,
         "image": r"C:\Users\Public\dropper.exe",
         "registry_path": r"HKCU\Software\Vendor\App",
         "value_name": "Theme", "value_data": "dark", "synchronous": True},
        {"api": "CreateFileW", "operation": "file_write",
         "pid": 1111, "create_time": 10, "target_pid": 1111,
         "image": r"C:\Windows\servicing\TrustedInstaller.exe",
         "file_path": r"C:\EFI\Microsoft\Boot\bootmgfw.efi", "desired_access": 0x40000000,
         "synchronous": True},
        {"api": "ChangeServiceConfigW", "pid": 1111, "create_time": 10, "target_pid": 1111,
         "image": r"C:\Windows\servicing\TrustedInstaller.exe",
         "service_name": "TrustedInstaller", "service_action": "config",
         "synchronous": True},
        {"api": "SetFirmwareEnvironmentVariableW", "pid": 1111, "create_time": 10,
         "target_pid": 1111, "image": r"C:\Windows\System32\svchost.exe",
         "value_name": "SecureBoot",
         "registry_path": "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}",
         "value_data": "size=1", "synchronous": True},
    ]
    for event in benign:
        for backend in backends:
            guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
            try:
                res = guard.ingest(event, now=100.0)
            finally:
                close = getattr(guard, "close", None)
                if callable(close):
                    close()
            assert res["findings"] == [], (backend, res)
            assert res["decision"]["action"] == "allow"


def test_api_guard_uac_scheduled_task_com_hijack_parity():
    cases = [
        ("uac_ms_settings",
         {"api": "RegSetValueExW", "pid": 1201, "create_time": 10, "target_pid": 1201,
          "image": r"C:\Users\Public\dropper.exe",
          "registry_path": r"HKCU\Software\Classes\ms-settings\Shell\Open\command",
          "value_name": "", "value_data": "cmd.exe /c powershell -enc SQBFAFgA",
          "synchronous": True},
         ["uac_bypass"], "critical"),
        ("uac_delegate",
         {"api": "NtSetValueKey", "pid": 1202, "create_time": 10, "target_pid": 1202,
          "image": r"C:\Users\Public\dropper.exe",
          "registry_path": r"HKCU\Software\Classes\ms-settings\Shell\Open\command",
          "value_name": "DelegateExecute", "value_data": "", "synchronous": True},
         ["uac_bypass"], "critical"),
        ("uac_runas",
         {"api": "RegSetValueExW", "pid": 1203, "create_time": 10, "target_pid": 1203,
          "image": r"C:\Users\Public\dropper.exe",
          "registry_path": r"HKCU\Software\Classes\exefile\shell\runas\command",
          "value_name": "", "value_data": r"C:\Windows\System32\cmd.exe /c calc",
          "synchronous": True},
         ["uac_bypass"], "critical"),
        ("task_schtasks_encoded",
         {"api": "CreateProcessW", "pid": 1301, "create_time": 10, "target_pid": 0,
          "image": r"C:\Users\Public\dropper.exe",
          "command_line": 'schtasks.exe /create /tn Updater /tr "powershell.exe '
                          '-EncodedCommand SQBFAFgA" /sc onlogon',
          "synchronous": True},
         ["scheduled_task_abuse"], "critical"),
        ("task_schtasks_public",
         {"api": "CreateProcessW", "pid": 1302, "create_time": 10, "target_pid": 0,
          "image": r"C:\Users\Public\dropper.exe",
          "command_line": 'schtasks /create /tn Updater /tr "C:\\Users\\Public\\evil.exe" '
                          "/sc daily",
          "synchronous": True},
         ["scheduled_task_abuse"], "high"),
        ("task_register_ps",
         {"api": "CreateProcessW", "pid": 1303, "create_time": 10, "target_pid": 0,
          "image": r"C:\Users\Public\dropper.exe",
          "command_line": "powershell.exe -NoProfile -Command "
                          "Register-ScheduledTask -TaskName X -Action "
                          "(New-ScheduledTaskAction -Execute 'C:\\Users\\Public\\evil.exe')",
          "synchronous": True},
         ["scheduled_task_abuse"], "high"),
        ("com_inproc",
         {"api": "RegSetValueExW", "pid": 1401, "create_time": 10, "target_pid": 1401,
          "image": r"C:\Users\Public\dropper.exe",
          "registry_path": r"HKCU\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}\InprocServer32",
          "value_name": "", "value_data": r"C:\Users\Public\evil.dll",
          "synchronous": True},
         ["com_hijack"], "critical"),
        ("com_localserver",
         {"api": "RegSetValueExW", "pid": 1402, "create_time": 10, "target_pid": 1402,
          "image": r"C:\Users\Public\dropper.exe",
          "registry_path": r"HKCU\Software\Classes\CLSID\{22222222-2222-2222-2222-222222222222}\LocalServer32",
          "value_name": "", "value_data": r"C:\Temp\evil.exe -Embedding",
          "synchronous": True},
         ["com_hijack"], "high"),
    ]
    benign = [
        {"api": "RegSetValueExW", "pid": 1501, "create_time": 10, "target_pid": 1501,
         "image": r"C:\Users\Public\dropper.exe",
         "registry_path": r"HKCU\Software\Classes\exefile\shell\runas\command",
         "value_name": "", "value_data": '"%1" %*', "synchronous": True},
        {"api": "CreateProcessW", "pid": 1502, "create_time": 10, "target_pid": 0,
         "image": r"C:\Users\Public\dropper.exe",
         "command_line": 'schtasks /create /tn Backup /tr "C:\\Program Files\\Backup\\backup.exe" '
                         "/sc daily",
         "synchronous": True},
        {"api": "RegSetValueExW", "pid": 1503, "create_time": 10, "target_pid": 1503,
         "image": r"C:\Users\Public\dropper.exe",
         "registry_path": r"HKCU\Software\Classes\CLSID\{33333333-3333-3333-3333-333333333333}\InprocServer32",
         "value_name": "", "value_data": r"C:\Program Files\Vendor\app.dll",
         "synchronous": True},
    ]
    backends = ["python"]
    if "rust" in _guard_backends():
        backends.append("rust")
    for name, event, expected, severity in cases:
        for backend in backends:
            guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
            try:
                res = guard.ingest(event, now=100.0)
            finally:
                close = getattr(guard, "close", None)
                if callable(close):
                    close()
            assert [row["detector"] for row in res["findings"]] == expected, (
                name, backend, res)
            assert res["findings"][0]["severity"] == severity, (name, backend, res)
            assert res["decision"]["action"] == "block", (name, backend, res)
            assert res["decision"]["block"] is True
    for event in benign:
        for backend in backends:
            guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
            try:
                res = guard.ingest(event, now=100.0)
            finally:
                close = getattr(guard, "close", None)
                if callable(close):
                    close()
            assert res["findings"] == [], (backend, res)
            assert res["decision"]["action"] == "allow"


def test_api_guard_kernel_registry_event_detectors_rust_python_parity():
    base = {"api": "NtSetValueKey", "pid": 1600, "image": r"C:\Users\Public\x.exe",
            "source": "dreamav-api-guard-kernel", "synchronous": False,
            "blocked": False, "value_name": "", "value_data": ""}
    cases = [
        (dict(registry_path=r"HKCU\Software\Classes\ms-settings\Shell\Open\command"),
         "uac_bypass", "critical"),
        (dict(registry_path=r"HKCU\Software\Classes\mscfile\Shell\Open\command"),
         "uac_bypass", "critical"),
        (dict(registry_path=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
              value_name="Shell"), "persistence_abuse", "high"),
        (dict(registry_path=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe",
              value_name="Debugger"), "persistence_abuse", "critical"),
        (dict(registry_path=r"HKCU\Software\Classes\CLSID\{44444444-4444-4444-4444-444444444444}\InprocServer32"),
         "com_hijack", "high"),
        (dict(registry_path=r"HKLM\SYSTEM\CurrentControlSet\Services\evil", value_name="ImagePath"),
         "persistence_abuse", "high"),
    ]
    backends = ["python"]
    if "rust" in _guard_backends():
        backends.append("rust")
    for fields, detector, severity in cases:
        event = dict(base, **fields)
        for backend in backends:
            guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
            try:
                res = guard.ingest(event, now=100.0)
            finally:
                close = getattr(guard, "close", None)
                if callable(close):
                    close()
            assert [row["detector"] for row in res["findings"]] == [detector], (
                detector, backend, res)
            assert res["findings"][0]["severity"] == severity, (detector, backend, res)
    # Without the kernel source marker and without value_data the same registry
    # write must not be heuristically flagged (user-mode hook carries data).
    plain = dict(base, registry_path=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                 value_name="Shell")
    plain.pop("source")
    for backend in backends:
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(plain, now=100.0)
        finally:
            close = getattr(guard, "close", None)
            if callable(close):
                close()
        assert res["findings"] == [], (backend, res)


def test_api_guard_extended_operations_normalize_parity():
    from dreamav import rust_core

    raw = _api(
        "CreateFileW", pid=1901, target=1901,
        operation="device_open",
        file_path=r"\\.\PhysicalDrive0",
        desired_access=0xC0000000,
        synchronous=False,
    )
    py_ctx = normalize_api_call(raw)
    assert py_ctx["api"]["name"] == "CreateFileW"
    assert py_ctx["api"]["operation"] == "device_open"
    assert py_ctx["object"]["file_path"] == r"\\.\PhysicalDrive0"
    assert py_ctx["object"]["desired_access"] == 0xC0000000
    if rust_core.available():
        rust_ctx = rust_core.call("apiguard.normalize", event=raw)
        assert rust_ctx == py_ctx
    # Explicit operation override is only accepted for multi-operation APIs.
    with pytest.raises(ApiEventError):
        normalize_api_call(_api("WriteProcessMemory", operation="device_open"))
    # Newly added structured object fields survive normalization on both backends.
    registry_raw = _api(
        "RegRestoreKeyW", pid=1902, target=1902,
        operation="registry_set",
        registry_path=r"HKLM\SYSTEM\CurrentControlSet\Services\WdNisSvc",
        registry_target="",
        file_path=r"C:\Users\Public\evil.hiv",
        service_action="config",
        service_control=0,
        ioctl_code=0x0007C100,
        information_class=17,
        information_value=0x7FF600001234,
        url="http://example.invalid/payload.exe",
        network_host="example.invalid",
        network_port=8443,
        user_name="probe",
        synchronous=False,
    )
    reg_ctx = normalize_api_call(registry_raw)
    obj = reg_ctx["object"]
    assert obj["file_path"] == r"C:\Users\Public\evil.hiv"
    assert obj["ioctl_code"] == 0x0007C100
    assert obj["information_class"] == 17
    assert obj["information_value"] == 0x7FF600001234
    assert obj["network_port"] == 8443
    assert obj["service_action"] == "config"
    assert obj["user_name"] == "probe"
    if rust_core.available():
        assert rust_core.call("apiguard.normalize", event=registry_raw) == reg_ctx
    disk_raw_write = _api(
        "WriteFile", pid=1903, target=1903,
        operation="device_write",
        file_path=r"\\.\PhysicalDrive0",
        size=65536,
        synchronous=False,
    )
    write_ctx = normalize_api_call(disk_raw_write)
    assert write_ctx["api"]["name"] == "WriteFile"
    assert write_ctx["api"]["operation"] == "device_write"
    assert write_ctx["object"]["file_path"] == r"\\.\PhysicalDrive0"
    assert write_ctx["object"]["size"] == 65536
    if rust_core.available():
        assert rust_core.call("apiguard.normalize", event=disk_raw_write) == write_ctx


def test_api_guard_extended_api_detectors_rust_python_parity():
    cases = [
        ("file_delete_critical", {
            "api": "DeleteFileW", "pid": 2101, "create_time": 10, "target_pid": 2101,
            "image": r"C:\Users\Public\dropper.exe", "operation": "file_delete",
            "file_path": r"C:\Windows\System32\drivers\evil.sys", "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("file_move_system", {
            "api": "MoveFileExW", "pid": 2102, "create_time": 10, "target_pid": 2102,
            "image": r"C:\Users\Public\dropper.exe", "operation": "file_move",
            "file_path": r"C:\Windows\System32\kernel32.dll",
            "file_target": r"C:\Users\Public\k.dll", "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("raw_disk_open", {
            "api": "CreateFileW", "pid": 2103, "create_time": 10, "target_pid": 2103,
            "image": r"C:\Users\Public\dropper.exe", "operation": "device_open",
            "file_path": r"\\.\PhysicalDrive0", "desired_access": 0xC0000000,
            "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("disk_ioctl", {
            "api": "DeviceIoControl", "pid": 2104, "create_time": 10, "target_pid": 2104,
            "image": r"C:\Users\Public\dropper.exe", "operation": "device_control",
            "ioctl_code": 0x0007C100, "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("volume_lock_fsctl", {
            "api": "NtFsControlFile", "pid": 2121, "create_time": 10, "target_pid": 2121,
            "image": r"C:\Users\Public\dropper.exe", "operation": "device_control",
            "ioctl_code": 0x00090018, "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("volume_dismount_fsctl", {
            "api": "NtFsControlFile", "pid": 2122, "create_time": 10, "target_pid": 2122,
            "image": r"C:\Users\Public\dropper.exe", "operation": "device_control",
            "ioctl_code": 0x00090020, "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("raw_disk_write", {
            "api": "WriteFile", "pid": 2114, "create_time": 10, "target_pid": 2114,
            "image": r"C:\Users\Public\dropper.exe", "operation": "device_write",
            "file_path": r"\\.\PhysicalDrive0", "size": 65536, "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("raw_disk_gather_write", {
            "api": "NtWriteFileGather", "pid": 2120, "create_time": 10, "target_pid": 2120,
            "image": r"C:\Users\Public\dropper.exe", "operation": "device_write",
            "file_path": r"\\.\PhysicalDrive0", "size": 4096, "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("raw_drive_open", {
            "api": "CreateFileW", "pid": 2115, "create_time": 10, "target_pid": 2115,
            "image": r"C:\Users\Public\dropper.exe", "operation": "device_open",
            "file_path": r"\\.\C:", "desired_access": 0xC0000002,
            "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("raw_drive_write", {
            "api": "WriteFile", "pid": 2116, "create_time": 10, "target_pid": 2116,
            "image": r"C:\Users\Public\dropper.exe", "operation": "device_write",
            "file_path": r"\\.\C:", "size": 512, "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("raw_drive_section_write", {
            "api": "NtCreateSection", "pid": 2117, "create_time": 10, "target_pid": 2117,
            "image": r"C:\Users\Public\dropper.exe", "operation": "section",
            "file_path": r"\\.\C:", "protection": 4, "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("raw_drive_section_ex_write", {
            "api": "NtCreateSectionEx", "pid": 2117, "create_time": 10, "target_pid": 2117,
            "image": r"C:\Users\Public\dropper.exe", "operation": "section",
            "file_path": r"\\.\C:", "protection": 4, "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("raw_nt_disk_open", {
            "api": "CreateFileW", "pid": 2118, "create_time": 10, "target_pid": 2118,
            "image": r"C:\Users\Public\dropper.exe", "operation": "device_open",
            "file_path": r"\\.\Harddisk0\DR0", "desired_access": 0xC0000002,
            "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("raw_nt_partition_open", {
            "api": "NtOpenFile", "pid": 2119, "create_time": 10, "target_pid": 2119,
            "image": r"C:\Users\Public\dropper.exe", "operation": "device_open",
            "file_path": r"\Device\Harddisk0\Partition1", "desired_access": 0xC0000002,
            "synchronous": True,
        }, "file_tamper_abuse", "critical"),
        ("dll_sideload", {
            "api": "LdrLoadDll", "pid": 2105, "create_time": 10, "target_pid": 2105,
            "image": r"C:\Windows\System32\trusted.exe", "operation": "module_load",
            "module": r"C:\Users\Public\version.dll", "synchronous": True,
        }, "dll_side_load_abuse", "critical"),
        ("thread_hide", {
            "api": "NtSetInformationThread", "pid": 2106, "create_time": 10, "target_pid": 2106,
            "image": r"C:\Users\Public\dropper.exe", "operation": "defense_evasion",
            "information_class": 17, "synchronous": False,
        }, "evasion_abuse", "high"),
        ("break_on_termination", {
            "api": "NtSetInformationProcess", "pid": 2107, "create_time": 10, "target_pid": 2107,
            "image": r"C:\Users\Public\dropper.exe", "operation": "defense_evasion",
            "information_class": 29, "synchronous": False,
        }, "evasion_abuse", "high"),
        ("download_lolbin", {
            "api": "URLDownloadToFileW", "pid": 2108, "create_time": 10, "target_pid": 2108,
            "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "operation": "network_download", "url": "http://example.invalid/x.exe",
            "file_path": r"C:\Users\Public\x.exe", "synchronous": True,
        }, "network_download_abuse", "critical"),
        ("connect_odd_port", {
            "api": "WinHttpConnect", "pid": 2109, "create_time": 10, "target_pid": 2109,
            "image": r"C:\Users\Public\dropper.exe", "operation": "network_connect",
            "network_host": "example.invalid", "network_port": 4444, "synchronous": True,
        }, "network_download_abuse", "high"),
        ("security_service_stop", {
            "api": "ControlService", "pid": 2110, "create_time": 10, "target_pid": 2110,
            "image": r"C:\Users\Public\dropper.exe", "operation": "service",
            "service_name": "windefend", "service_action": "control",
            "service_control": 1, "synchronous": True,
        }, "defense_tamper", "critical"),
        ("security_driver_unload", {
            "api": "NtUnloadDriver", "pid": 2111, "create_time": 10, "target_pid": 2111,
            "image": r"C:\Users\Public\dropper.exe", "operation": "driver_unload",
            "driver_service": "wdfilter", "synchronous": True,
        }, "defense_tamper", "critical"),
        ("security_hive_restore", {
            "api": "RegRestoreKeyW", "pid": 2112, "create_time": 10, "target_pid": 2112,
            "image": r"C:\Users\Public\dropper.exe", "operation": "registry_set",
            "registry_path": r"HKLM\SYSTEM\CurrentControlSet\Services\WdNisSvc",
            "file_path": r"C:\Users\Public\evil.hiv", "synchronous": True,
        }, "defense_tamper", "critical"),
        ("dpapi_decrypt", {
            "api": "CryptUnprotectData", "pid": 2113, "create_time": 10, "target_pid": 2113,
            "image": r"C:\Users\Public\dropper.exe", "operation": "dpapi_decrypt",
            "synchronous": True,
        }, "credential_access", "high"),
    ]
    benign = [
        {"api": "DeleteFileW", "pid": 2201, "create_time": 10, "target_pid": 2201,
         "image": r"C:\Program Files\App\cleanup.exe", "operation": "file_delete",
         "file_path": r"C:\Windows\Temp\app.tmp", "synchronous": True},
        {"api": "CreateFileW", "pid": 2202, "create_time": 10, "target_pid": 2202,
         "image": r"C:\Windows\System32\svchost.exe", "operation": "device_open",
         "file_path": r"\\.\PhysicalDrive0", "desired_access": 0, "synchronous": True},
        {"api": "WriteFile", "pid": 2208, "create_time": 10, "target_pid": 2208,
         "image": r"C:\Windows\System32\svchost.exe", "operation": "device_write",
         "file_path": r"\\.\PhysicalDrive0", "size": 512, "synchronous": True},
        {"api": "NtSetInformationThread", "pid": 2203, "create_time": 10, "target_pid": 2203,
         "image": r"C:\Windows\System32\svchost.exe", "operation": "defense_evasion",
         "information_class": 17, "synchronous": False},
        {"api": "ControlService", "pid": 2204, "create_time": 10, "target_pid": 2204,
         "image": r"C:\Windows\System32\services.exe", "operation": "service",
         "service_name": "windefend", "service_action": "start", "synchronous": True},
        {"api": "NtUnloadDriver", "pid": 2205, "create_time": 10, "target_pid": 2205,
         "image": r"C:\Windows\System32\svchost.exe", "operation": "driver_unload",
         "driver_service": "myvpn", "synchronous": True},
        {"api": "URLDownloadToFileW", "pid": 2206, "create_time": 10, "target_pid": 2206,
         "image": r"C:\Program Files\Browser\browser.exe", "operation": "network_download",
         "url": "https://example.invalid/setup.exe",
         "file_path": r"C:\Users\Public\setup.exe", "synchronous": True},
        {"api": "CryptUnprotectData", "pid": 2207, "create_time": 10, "target_pid": 2207,
         "image": r"C:\Windows\System32\svchost.exe", "operation": "dpapi_decrypt",
         "synchronous": True},
        {"api": "NtCreateSection", "pid": 2209, "create_time": 10, "target_pid": 2210,
         "image": r"C:\Users\Public\dropper.exe", "operation": "section",
         "file_path": r"\Device\HarddiskVolume3\Windows\System32\app.dll",
         "protection": 4, "synchronous": True},
        {"api": "WriteFile", "pid": 2211, "create_time": 10, "target_pid": 2211,
         "image": r"C:\Users\Public\dropper.exe", "operation": "device_write",
         "file_path": r"\Device\HarddiskVolume3\Windows\System32\kernel32.dll",
         "size": 512, "synchronous": True},
        {"api": "NtCreateSection", "pid": 2212, "create_time": 10, "target_pid": 2212,
         "image": r"C:\Windows\System32\svchost.exe", "operation": "section",
         "file_path": r"\\.\C:", "protection": 4, "synchronous": True},
    ]
    backends = ["python"]
    if "rust" in _guard_backends():
        backends.append("rust")
    for name, event, detector, severity in cases:
        for backend in backends:
            guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
            try:
                res = guard.ingest(event, now=100.0)
            finally:
                close = getattr(guard, "close", None)
                if callable(close):
                    close()
            assert [row["detector"] for row in res["findings"]] == [detector], (
                name, backend, res)
            assert res["findings"][0]["severity"] == severity, (name, backend, res)
    for event in benign:
        for backend in backends:
            guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
            try:
                res = guard.ingest(event, now=100.0)
            finally:
                close = getattr(guard, "close", None)
                if callable(close):
                    close()
            assert res["findings"] == [], (backend, event["api"], res)


@pytest.mark.parametrize("api_name, canonical", [
    ("LoadLibraryA", "LoadLibraryA"),
    ("LoadLibraryW", "LoadLibraryW"),
    ("LoadLibraryExA", "LoadLibraryExA"),
    ("LoadLibraryExW", "LoadLibraryExW"),
    ("LoadPackagedLibrary", "LoadPackagedLibrary"),
])
def test_load_library_aliases_normalize_to_module_load(api_name, canonical):
    ctx = normalize_api_call(_api(
        api_name, module=r"C:\Users\Public\version.dll"))
    assert ctx["api"]["name"] == canonical
    assert ctx["api"]["operation"] == "module_load"
    assert ctx["api"]["family"] == "module"
    assert ctx["object"]["module"] == r"C:\Users\Public\version.dll"


def test_dll_sideload_detector_covers_hijack_relative_unc_and_recycle_paths():
    cases = [
        ("expanded_name_programdata", "LoadLibraryW",
         r"C:\Windows\System32\trusted.exe", r"C:\ProgramData\wintrust.dll",
         "critical", "DLL 侧加载（已知可劫持模块名）"),
        ("relative_known_dll", "LoadLibraryExW",
         r"C:\Windows\System32\trusted.exe", r".\version.dll",
         "critical", "DLL 劫持（相对路径加载已知可劫持模块）"),
        ("parent_traversal_known_dll", "LoadLibraryW",
         r"C:\Program Files\App\app.exe", r"..\..\version.dll",
         "critical", "DLL 劫持（相对路径加载已知可劫持模块）"),
        ("unc_known_dll_untrusted", "LdrLoadDll",
         r"C:\Users\Bob\Downloads\app.exe", r"\\fileserver\share\version.dll",
         "high", "DLL 侧加载（已知可劫持模块名）"),
        ("recycle_bin_trusted", "LoadLibraryW",
         r"C:\Windows\System32\trusted.exe", r"C:\$Recycle.Bin\S-1-5\evil.dll",
         "critical", "可信进程从可疑目录加载 DLL"),
        ("recycler_trusted", "LoadLibraryW",
         r"C:\Windows\System32\trusted.exe", r"C:\RECYCLER\evil.dll",
         "critical", "可信进程从可疑目录加载 DLL"),
    ]
    for name, api_name, caller, module, severity, title in cases:
        for backend in _guard_backends():
            guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
            try:
                res = guard.ingest(_api(
                    api_name, pid=3001, target=3001, image=caller,
                    module=module, synchronous=True), now=100.0)
            finally:
                guard.close()
            assert [row["detector"] for row in res["findings"]] == ["dll_side_load_abuse"], (
                name, backend, res)
            assert res["findings"][0]["severity"] == severity, (name, backend, res)
            assert res["findings"][0]["title"] == title, (name, backend, res)
            assert res["decision"]["action"] == "block"
    benign = [
        ("system_path", "LoadLibraryW", r"C:\Windows\System32\trusted.exe",
         r"C:\Windows\System32\version.dll"),
        ("bare_name", "LoadLibraryW", r"C:\Windows\System32\trusted.exe", "version.dll"),
        ("relative_unknown_trusted", "LoadLibraryExW",
         r"C:\Windows\System32\trusted.exe", r".\plugin.dll"),
        ("program_files_unknown", "LdrLoadDll",
         r"C:\Windows\System32\trusted.exe", r"C:\Program Files\App\plugin.dll"),
    ]
    for name, api_name, caller, module in benign:
        for backend in _guard_backends():
            guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
            try:
                res = guard.ingest(_api(
                    api_name, pid=3002, target=3002, image=caller,
                    module=module, synchronous=True), now=100.0)
            finally:
                guard.close()
            assert res["findings"] == [], (name, backend, res)


@pytest.mark.parametrize("backend", _guard_backends())
def test_set_default_dll_directories_zero_blocked_only_for_untrusted_caller(backend):
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        res = guard.ingest(_api(
            "SetDefaultDllDirectories", pid=3003, target=3003,
            image=r"C:\Users\Public\dropper.exe", desired_access=0,
            synchronous=True), now=100.0)
    finally:
        guard.close()
    assert [row["detector"] for row in res["findings"]] == ["dll_side_load_abuse"], res
    assert res["findings"][0]["severity"] == "high"
    assert res["findings"][0]["title"] == "DLL 安全搜索顺序被降级"
    assert res["decision"]["action"] == "block"
    benign = [
        ("trusted_caller", r"C:\Windows\System32\regsvr32.exe", 0),
        ("safe_flags", r"C:\Users\Public\dropper.exe", 0x1000),
    ]
    for name, caller, flags in benign:
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(_api(
                "SetDefaultDllDirectories", pid=3004, target=3004,
                image=caller, desired_access=flags, synchronous=True), now=100.0)
        finally:
            guard.close()
        assert res["findings"] == [], (name, backend, res)


@pytest.mark.parametrize("backend", _guard_backends())
def test_low_risk_hook_id_with_suspicious_module_is_blocked(backend):
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        res = guard.ingest(_api(
            "SetWindowsHookExW", pid=3333, target=0, hook_id=4, thread_id=0,
            module=r"C:\Users\Public\version.dll", synchronous=True), now=100.0)
    finally:
        guard.close()
    assert [row["detector"] for row in res["findings"]] == ["global_hook"]
    assert res["findings"][0]["severity"] == "high"
    assert res["findings"][0]["title"] == "全局钩子从可疑路径加载模块"
    assert res["decision"]["action"] == "block"


@pytest.mark.parametrize("backend", _guard_backends())
def test_process_hollowing_detects_section_mapping_without_write(backend):
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        guard.ingest(_api("SuspendProcess", pid=5101, target=5102), now=1.0)
        guard.ingest(_api(
            "NtMapViewOfSection", pid=5101, target=5102, protection=0x20,
            synchronous=True), now=2.0)
        res = guard.ingest(_api(
            "SetThreadContext", pid=5101, target=5102, synchronous=True), now=3.0)
    finally:
        guard.close()
    detectors = {row["detector"] for row in res["findings"]}
    assert "process_hollowing" in detectors
    assert res["decision"]["action"] == "block"


@pytest.mark.parametrize("api_name, canonical", [
    ("SetDllDirectoryA", "SetDllDirectoryA"),
    ("SetDllDirectoryW", "SetDllDirectoryW"),
    ("AddDllDirectory", "AddDllDirectory"),
])
def test_dll_search_path_aliases_normalize_to_module_load(api_name, canonical):
    ctx = normalize_api_call(_api(api_name, module=r"C:\Users\Public\plugins"))
    assert ctx["api"]["name"] == canonical
    assert ctx["api"]["operation"] == "module_load"
    assert ctx["api"]["family"] == "module"
    assert ctx["object"]["module"] == r"C:\Users\Public\plugins"


@pytest.mark.parametrize("backend", _guard_backends())
def test_dll_search_path_hijack_detection_and_benign_controls(backend):
    cases = [
        ("set_public", "SetDllDirectoryW", r"C:\Users\Public\dropper.exe",
         r"C:\Users\Public\plugins", "high"),
        ("set_temp_trusted", "SetDllDirectoryW", r"C:\Windows\System32\trusted.exe",
         r"C:\Temp\plugins", "critical"),
        ("set_unc", "SetDllDirectoryA", r"C:\ProgramData\App\app.exe",
         r"\\fileserver\share\plugins", "high"),
        ("add_public_trusted", "AddDllDirectory", r"C:\Windows\System32\trusted.exe",
         r"C:\Users\Public\plugins\\", "critical"),
        ("add_local_temp", "AddDllDirectory", r"C:\Users\Bob\AppData\Local\Temp\x.exe",
         r"C:\Users\Bob\AppData\Local\Temp\plugins", "high"),
        ("set_parent_traversal", "SetDllDirectoryW", r"C:\Windows\System32\trusted.exe",
         r"..\plugins", "critical"),
        ("add_drive_relative", "AddDllDirectory", r"C:\Windows\System32\trusted.exe",
         r"C:plugins", "critical"),
    ]
    for name, api_name, caller, path, severity in cases:
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(_api(
                api_name, pid=3101, target=3101, image=caller, module=path,
                synchronous=True), now=100.0)
        finally:
            guard.close()
        assert [row["detector"] for row in res["findings"]] == ["dll_side_load_abuse"], (
            name, backend, res)
        assert res["findings"][0]["severity"] == severity, (name, backend, res)
        assert res["findings"][0]["title"] == "DLL 搜索路径被设为可疑目录"
        assert res["decision"]["action"] == "block"
    benign = [
        ("restore_default", "SetDllDirectoryW", r"C:\Windows\System32\trusted.exe", ""),
        ("system_plugins", "SetDllDirectoryW", r"C:\Windows\System32\trusted.exe",
         r"C:\Windows\System32\plugins"),
        ("program_files_plugins", "SetDllDirectoryA", r"C:\Users\Public\dropper.exe",
         r"C:\Program Files\App\plugins"),
        ("program_files_add", "AddDllDirectory", r"C:\Program Files\App\app.exe",
         r"C:\Program Files\App\plugins"),
    ]
    for name, api_name, caller, path in benign:
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(_api(
                api_name, pid=3102, target=3102, image=caller, module=path,
                synchronous=True), now=100.0)
        finally:
            guard.close()
        assert res["findings"] == [], (name, backend, res)


@pytest.mark.parametrize("backend", _guard_backends())
def test_dll_plant_write_detection_and_trusted_controls(backend):
    cases = [
        ("system_dll_from_public", r"C:\Users\Public\dropper.exe",
         r"C:\Windows\System32\version.dll", "critical",
         "系统目录 DLL 被写入（DLL 植入/劫持）"),
        ("system_dll_from_program_files", r"C:\Program Files\App\app.exe",
         r"C:\Windows\System32\version.dll", "high",
         "系统目录 DLL 被写入（DLL 植入/劫持）"),
        ("program_dll_from_public", r"C:\Users\Public\dropper.exe",
         r"C:\Program Files\App\plugin.ocx", "high",
         "程序目录 DLL 被可疑进程写入（DLL 植入）"),
    ]
    for name, caller, target, severity, title in cases:
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(_api(
                "CreateFileW", pid=3201, target=3201, image=caller,
                operation="file_write", file_path=target,
                desired_access=0x40000000, synchronous=True), now=100.0)
        finally:
            guard.close()
        assert [row["detector"] for row in res["findings"]] == ["file_tamper_abuse"], (
            name, backend, res)
        assert res["findings"][0]["severity"] == severity, (name, backend, res)
        assert res["findings"][0]["title"] == title
        assert res["decision"]["action"] == "block"
    benign = [
        ("windows_servicing", r"C:\Windows\System32\servicing.exe",
         r"C:\Windows\System32\version.dll"),
        ("app_updates_own_dll", r"C:\Program Files\App\app.exe",
         r"C:\Program Files\App\plugin.dll"),
        ("non_module_write", r"C:\Users\Public\dropper.exe",
         r"C:\Program Files\App\readme.txt"),
        ("user_dir_dll", r"C:\Users\Public\dropper.exe",
         r"C:\Users\Public\plugin.dll"),
    ]
    for name, caller, target in benign:
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(_api(
                "CreateFileW", pid=3202, target=3202, image=caller,
                operation="file_write", file_path=target,
                desired_access=0x40000000, synchronous=True), now=100.0)
        finally:
            guard.close()
        assert res["findings"] == [], (name, backend, res)


@pytest.mark.parametrize("backend", _guard_backends())
def test_sensitive_process_remote_execution_blocked_without_memory_write(backend):
    cases = [
        ("lsass_thread", "CreateRemoteThread", r"C:\Windows\System32\lsass.exe"),
        ("lsass_apc", "QueueUserAPC", r"C:\Windows\System32\lsass.exe"),
        ("explorer_context", "SetThreadContext", r"C:\Windows\explorer.exe"),
        ("dreamav_thread", "CreateRemoteThread", r"C:\Program Files\DreamAV\DreamAV.exe"),
    ]
    for name, api_name, target_image in cases:
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(_api(
                api_name, pid=5301, target=5302, target_image=target_image,
                synchronous=True), now=100.0)
        finally:
            guard.close()
        assert [row["detector"] for row in res["findings"]] == ["remote_injection"], (
            name, backend, res)
        assert res["findings"][0]["severity"] == "critical"
        assert res["findings"][0]["title"] == "向关键进程执行远程注入"
        assert res["decision"]["action"] == "block"
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        benign = guard.ingest(_api(
            "CreateRemoteThread", pid=5303, target=5304,
            image=r"C:\Windows\System32\trusted.exe",
            target_image=r"C:\Windows\System32\victim.exe",
            synchronous=True), now=100.0)
    finally:
        guard.close()
    assert benign["findings"] == []


@pytest.mark.parametrize("backend", _guard_backends())
def test_knowndlls_registry_tamper_and_delete_blocked(backend):
    key = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs"
    cases = [
        ("set_public", "RegSetValueExW", r"C:\Users\Public\dropper.exe",
         "registry_set", "KnownDlls 劫持配置被篡改"),
        ("delete_public", "RegDeleteValueW", r"C:\Users\Public\dropper.exe",
         "registry_delete", "KnownDlls 劫持配置被删除"),
        ("delete_programdata", "RegDeleteKeyW", r"C:\ProgramData\dropper.exe",
         "registry_delete", "KnownDlls 劫持配置被删除"),
    ]
    for name, api_name, caller, operation, title in cases:
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(_api(
                api_name, pid=5401, target=5401, image=caller,
                operation=operation, registry_path=key + r"\version",
                value_name="version", value_data=r"C:\Users\Public\fake.dll",
                synchronous=True), now=100.0)
        finally:
            guard.close()
        assert [row["detector"] for row in res["findings"]] == ["defense_tamper"], (
            name, backend, res)
        assert res["findings"][0]["severity"] == "critical"
        assert res["findings"][0]["title"] == title
        assert res["decision"]["action"] == "block"
    for api_name, operation in (("RegSetValueExW", "registry_set"),
                                ("RegDeleteValueW", "registry_delete")):
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(_api(
                api_name, pid=5402, target=5402,
                image=r"C:\Windows\System32\services.exe",
                operation=operation, registry_path=key,
                value_name="version", synchronous=True), now=100.0)
        finally:
            guard.close()
        assert res["findings"] == [], (api_name, backend, res)


@pytest.mark.parametrize("backend", _guard_backends())
def test_repeated_remote_apc_injection_without_memory_write(backend):
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        first = guard.ingest(_api(
            "QueueUserAPC", pid=5501, target=5502, synchronous=True), now=1.0)
        second = guard.ingest(_api(
            "QueueUserAPC", pid=5501, target=5502, synchronous=True), now=2.0)
    finally:
        guard.close()
    assert first["findings"] == []
    assert [row["detector"] for row in second["findings"]] == ["remote_injection"]
    assert second["findings"][0]["severity"] == "high"
    assert second["findings"][0]["title"] == "跨进程 APC 队列注入"
    assert second["decision"]["action"] == "block"
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        guard.ingest(_api("QueueUserAPC", pid=5503, target=5504, synchronous=True), now=1.0)
        trusted = guard.ingest(_api(
            "QueueUserAPC", pid=5503, target=5504,
            image=r"C:\Windows\System32\trusted.exe", synchronous=True), now=2.0)
    finally:
        guard.close()
    assert trusted["findings"] == []


@pytest.mark.parametrize("backend", _guard_backends())
def test_process_creation_from_section_handle_detected(backend):
    ctx = normalize_api_call(_api("NtCreateProcessEx", section=0x1430))
    assert ctx["api"]["name"] == "NtCreateProcessEx"
    assert ctx["api"]["operation"] == "process_create"
    assert ctx["object"]["section_handle"] == 0x1430
    for api_name, caller in (
        ("NtCreateProcessEx", r"C:\Users\Public\dropper.exe"),
        ("NtCreateProcess", r"C:\ProgramData\dropper.exe"),
    ):
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(_api(
                api_name, pid=5601, target=5602, image=caller,
                section_handle=0x1430, synchronous=True), now=100.0)
        finally:
            guard.close()
        assert [row["detector"] for row in res["findings"]] == ["process_hollowing"], (
            api_name, backend, res)
        assert res["findings"][0]["severity"] == "critical"
        assert res["findings"][0]["title"] == "从内存节区直接创建进程（进程幽灵/替身注入）"
        assert res["decision"]["action"] == "block"
    benign_cases = [
        (r"C:\Windows\System32\smss.exe", 0x1430),
        (r"C:\Program Files\App\app.exe", 0),
        (r"C:\Users\Public\dropper.exe", 0),
    ]
    for caller, section_handle in benign_cases:
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(_api(
                "NtCreateProcessEx", pid=5603, target=5603, image=caller,
                section_handle=section_handle, synchronous=True), now=100.0)
        finally:
            guard.close()
        assert res["findings"] == [], (caller, section_handle, backend, res)


@pytest.mark.parametrize("backend", _guard_backends())
def test_process_reflection_injection_and_alert_resume_chain(backend):
    ctx = normalize_api_call(_api("RtlCreateProcessReflection"))
    assert ctx["api"]["name"] == "RtlCreateProcessReflection"
    assert ctx["api"]["operation"] == "process_create"
    for caller, severity in (
        (r"C:\Users\Public\dropper.exe", "critical"),
        (r"C:\Tools\worker.exe", "high"),
    ):
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(_api(
                "RtlCreateProcessReflection", pid=5651, target=5651, image=caller,
                synchronous=True), now=100.0)
        finally:
            guard.close()
        assert [row["detector"] for row in res["findings"]] == ["process_hollowing"], (
            caller, backend, res)
        assert res["findings"][0]["severity"] == severity
        assert res["findings"][0]["title"] == "进程反射克隆执行代码（Process Reflection 注入）"
        assert res["decision"]["action"] == "block"
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        trusted = guard.ingest(_api(
            "RtlCreateProcessReflection", pid=5652, target=5652,
            image=r"C:\Windows\System32\WerFault.exe", synchronous=True), now=100.0)
    finally:
        guard.close()
    assert trusted["findings"] == [], (backend, trusted)
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        guard.ingest(_api(
            "NtSuspendThread", pid=5653, target=5654, synchronous=True), now=1.0)
        guard.ingest(_api(
            "NtWriteVirtualMemory", pid=5653, target=5654, size=16,
            synchronous=True), now=2.0)
        resumed = guard.ingest(_api(
            "NtAlertResumeThread", pid=5653, target=5654, synchronous=True), now=3.0)
    finally:
        guard.close()
    assert [row["detector"] for row in resumed["findings"]] == ["process_hollowing"], (
        backend, resumed)
    assert resumed["findings"][0]["severity"] == "critical"
    assert resumed["decision"]["action"] == "block"


@pytest.mark.parametrize("backend", _guard_backends())
def test_module_delete_move_detection_and_trusted_controls(backend):
    cases = [
        ("system_dll_delete_public", "DeleteFileW", r"C:\Users\Public\dropper.exe",
         "file_delete", r"C:\Windows\System32\version.dll", None,
         "critical", "系统目录 DLL 被删除或移动（DLL 劫持准备）"),
        ("system_dll_move_programdata", "MoveFileExW", r"C:\ProgramData\dropper.exe",
         "file_move", r"C:\Windows\SysWOW64\version.dll",
         r"C:\ProgramData\version.dll",
         "critical", "系统目录 DLL 被删除或移动（DLL 劫持准备）"),
        ("system_dll_delete_program_files", "DeleteFileW",
         r"C:\Program Files\Vendor\App\app.exe", "file_delete",
         r"C:\Windows\System32\version.dll", None,
         "high", "系统目录 DLL 被删除或移动（DLL 劫持准备）"),
        ("program_dll_delete_public", "DeleteFileW", r"C:\Users\Public\dropper.exe",
         "file_delete", r"C:\Program Files\App\plugin.dll", None,
         "high", "程序目录 DLL 被删除或移动（DLL 劫持准备）"),
        ("program_dll_move_public", "MoveFileExW", r"C:\Users\Public\dropper.exe",
         "file_move", r"C:\Program Files (x86)\App\plugin.ocx",
         r"C:\Users\Public\plugin.ocx",
         "high", "程序目录 DLL 被删除或移动（DLL 劫持准备）"),
    ]
    for name, api_name, caller, operation, path, target, severity, title in cases:
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            extra = {"file_path": path}
            if target is not None:
                extra["file_target"] = target
            res = guard.ingest(_api(
                api_name, pid=5701, target=5701, image=caller,
                operation=operation, synchronous=True, **extra), now=100.0)
        finally:
            guard.close()
        assert [row["detector"] for row in res["findings"]] == ["file_tamper_abuse"], (
            name, backend, res)
        assert res["findings"][0]["severity"] == severity, (name, backend, res)
        assert res["findings"][0]["title"] == title, (name, backend, res)
        assert res["decision"]["action"] == "block"
    benign_cases = [
        ("windows_service", "DeleteFileW", r"C:\Windows\System32\servicing.exe",
         "file_delete", r"C:\Windows\System32\version.dll", None),
        ("program_files_self_update", "DeleteFileW", r"C:\Program Files\App\app.exe",
         "file_delete", r"C:\Program Files\App\plugin.dll", None),
        ("program_files_self_move", "MoveFileExW", r"C:\Program Files\App\app.exe",
         "file_move", r"C:\Program Files\App\plugin.dll",
         r"C:\Program Files\App\plugin.bak"),
        ("public_non_module", "DeleteFileW", r"C:\Users\Public\dropper.exe",
         "file_delete", r"C:\Program Files\App\readme.txt", None),
    ]
    for name, api_name, caller, operation, path, target in benign_cases:
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            extra = {"file_path": path}
            if target is not None:
                extra["file_target"] = target
            res = guard.ingest(_api(
                api_name, pid=5702, target=5702, image=caller,
                operation=operation, synchronous=True, **extra), now=100.0)
        finally:
            guard.close()
        assert res["findings"] == [], (name, backend, res)


@pytest.mark.parametrize("backend", _guard_backends())
def test_module_link_creation_detection_and_trusted_controls(backend):
    ctx = normalize_api_call(_api(
        "CreateHardLinkW", file_path=r"C:\Windows\System32\version.dll",
        file_target=r"C:\Users\Public\fake.dll"))
    assert ctx["api"]["name"] == "CreateHardLinkW"
    assert ctx["api"]["operation"] == "file_write"
    assert ctx["object"]["file_path"] == r"C:\Windows\System32\version.dll"
    assert ctx["object"]["file_target"] == r"C:\Users\Public\fake.dll"
    cases = [
        ("hardlink_system_public", "CreateHardLinkW", r"C:\Users\Public\dropper.exe",
         r"C:\Windows\System32\version.dll", r"C:\Users\Public\fake.dll",
         "critical", "系统目录 DLL 被链接植入（DLL 劫持）"),
        ("symlink_system_programdata", "CreateSymbolicLinkW",
         r"C:\ProgramData\dropper.exe", r"C:\Windows\SysWOW64\version.dll",
         r"C:\ProgramData\fake.dll",
         "critical", "系统目录 DLL 被链接植入（DLL 劫持）"),
        ("symlink_program_public", "CreateSymbolicLinkA", r"C:\Users\Public\dropper.exe",
         r"C:\Program Files\App\plugin.dll", r"C:\Users\Public\fake.dll",
         "high", "程序目录 DLL 被可疑进程链接植入（DLL 劫持）"),
        ("hardlink_program_public", "CreateHardLinkA", r"C:\Users\Public\dropper.exe",
         r"C:\Program Files (x86)\App\plugin.ocx", r"C:\Users\Public\fake.ocx",
         "high", "程序目录 DLL 被可疑进程链接植入（DLL 劫持）"),
    ]
    for name, api_name, caller, path, target, severity, title in cases:
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(_api(
                api_name, pid=5801, target=5801, image=caller,
                file_path=path, file_target=target, synchronous=True), now=100.0)
        finally:
            guard.close()
        assert [row["detector"] for row in res["findings"]] == ["file_tamper_abuse"], (
            name, backend, res)
        assert res["findings"][0]["severity"] == severity, (name, backend, res)
        assert res["findings"][0]["title"] == title, (name, backend, res)
        assert res["decision"]["action"] == "block"
    benign_cases = [
        ("windows_service", "CreateHardLinkW", r"C:\Windows\System32\trusted.exe",
         r"C:\Windows\System32\version.dll", r"C:\Users\Public\fake.dll"),
        ("program_files_self", "CreateSymbolicLinkW", r"C:\Program Files\App\app.exe",
         r"C:\Program Files\App\plugin.dll", r"C:\Program Files\App\real.dll"),
        ("public_user_dir", "CreateHardLinkW", r"C:\Users\Public\dropper.exe",
         r"C:\Users\Public\plugin.dll", r"C:\Users\Public\real.dll"),
    ]
    for name, api_name, caller, path, target in benign_cases:
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            res = guard.ingest(_api(
                api_name, pid=5802, target=5802, image=caller,
                file_path=path, file_target=target, synchronous=True), now=100.0)
        finally:
            guard.close()
        assert res["findings"] == [], (name, backend, res)


@pytest.mark.parametrize("api_name,canonical,operation", [
    ("QueueUserAPC2", "QueueUserAPC2", "apc"),
    ("NtQueueApcThreadEx", "NtQueueApcThreadEx", "apc"),
    ("NtQueueApcThreadEx2", "NtQueueApcThreadEx2", "apc"),
    ("NtCreateThread", "NtCreateThread", "thread_create"),
    ("NtAllocateVirtualMemoryEx", "NtAllocateVirtualMemoryEx", "alloc"),
    ("NtMapViewOfSectionEx", "NtMapViewOfSectionEx", "mapview"),
    ("ZwMapViewOfSectionEx", "NtMapViewOfSectionEx", "mapview"),
    ("NtUnmapViewOfSectionEx", "NtUnmapViewOfSectionEx", "unmap"),
    ("ZwUnmapViewOfSectionEx", "NtUnmapViewOfSectionEx", "unmap"),
    ("Wow64SuspendThread", "Wow64SuspendThread", "suspend"),
    ("NtAlertResumeThread", "NtAlertResumeThread", "resume"),
    ("RtlCreateProcessReflection", "RtlCreateProcessReflection", "process_create"),
])
def test_modern_injection_api_aliases_normalize(api_name, canonical, operation):
    from dreamav import rust_core
    ctx = normalize_api_call(_api(api_name, protection=0x40, size=0x1000))
    assert ctx["api"]["name"] == canonical
    assert ctx["api"]["operation"] == operation
    if rust_core.available():
        assert rust_core.call("apiguard.normalize", event=_api(
            api_name, protection=0x40, size=0x1000)) == ctx


@pytest.mark.parametrize("backend", _guard_backends())
def test_modern_injection_api_chain_and_apc_aliases_detected(backend):
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        first = guard.ingest(_api(
            "NtAllocateVirtualMemoryEx", pid=5901, target=5902,
            protection=0x40, size=0x1000, synchronous=True), now=1.0)
        second = guard.ingest(_api(
            "NtCreateThreadEx", pid=5901, target=5902, synchronous=True), now=2.0)
    finally:
        guard.close()
    assert first["findings"] == []
    detectors = [row["detector"] for row in second["findings"]]
    assert "remote_injection" in detectors, (backend, second)
    injection = next(row for row in second["findings"]
                     if row["detector"] == "remote_injection")
    assert injection["severity"] == "high"
    for base_pid, api_name in enumerate(
            ("QueueUserAPC2", "NtQueueApcThreadEx", "NtQueueApcThreadEx2"), start=5910):
        guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
        try:
            one = guard.ingest(_api(
                api_name, pid=base_pid, target=5999, synchronous=True), now=1.0)
            two = guard.ingest(_api(
                api_name, pid=base_pid, target=5999, synchronous=True), now=2.0)
        finally:
            guard.close()
        assert one["findings"] == [], (api_name, backend, one)
        assert [row["detector"] for row in two["findings"]] == ["remote_injection"], (
            api_name, backend, two)
        assert two["findings"][0]["title"] == "跨进程 APC 队列注入"
    guard = ApiBehaviorGuard({"mode": "protect"}, backend=backend)
    try:
        map1 = guard.ingest(_api(
            "NtMapViewOfSectionEx", pid=5930, target=5931,
            protection=0x40, size=0x1000, synchronous=True), now=1.0)
        map2 = guard.ingest(_api(
            "NtQueueApcThreadEx2", pid=5930, target=5931, synchronous=True), now=2.0)
    finally:
        guard.close()
    assert map1["findings"] == []
    assert "remote_injection" in [row["detector"] for row in map2["findings"]]


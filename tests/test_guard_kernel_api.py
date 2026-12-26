"""Unit tests for main-program direct DreamAVApiGuard system-tenant integration."""
from __future__ import annotations

import os

import pytest

from dreamav.guard.api_defense import ApiDefenseManager
from dreamav.guard.kernel_api_guard import (
    KernelApiGuardService,
    builtin_rule_summaries,
    builtin_system_rules,
    kernel_event_audit,
    kernel_event_to_api_call,
)
from dreamav.ipc import protocol as p
from dreamav.r0 import api_guard_client as ag


class FakeError(Exception):
    def __init__(self, message: str = "fake error", winerror: int | None = None):
        super().__init__(message)
        self.winerror = winerror


class FakeApiGuardClient:
    """In-memory single-tenant fake for exercising KernelApiGuardService."""

    def __init__(self, *, version=None, anchor_pid: int = 0,
                 fail_open: int | None = None, fail_set_rules: int | None = None):
        self.version_info = {
            "abi_version": 1, "driver_version": "1.3.0", "max_rules": 256,
            "max_events": 128, "event_batch": 16, "callback_mask": 0xF,
            "max_owners": 2, "events_per_owner": 64,
        }
        if version:
            self.version_info.update(version)
        self.anchor_pid = anchor_pid
        self.fail_open = fail_open
        self.fail_set_rules = fail_set_rules
        self.opened = False
        self.closed = False
        self.open_fallback = None
        self.mode = "monitor"
        self.rules: list[dict] = []
        self.rules_generation = 0
        self.events: list[dict] = []
        self.calls: list[str] = []
        self.checks = {"process_access": 0, "registry": 0, "process_create": 0}
        self.blocked_counts = {"process_access": 0, "registry": 0, "process_create": 0}

    def open(self, fallback_read_only: bool = True):
        self.calls.append("open")
        self.open_fallback = fallback_read_only
        if self.fail_open is not None:
            raise FakeError("open denied", winerror=self.fail_open)
        self.opened = True
        return self

    def close(self):
        self.calls.append("close")
        self.closed = True

    def version(self):
        self.calls.append("version")
        return dict(self.version_info)

    def status(self, owner_id=ag.OWNER_SYSTEM):
        self.calls.append("status")
        blocked = self.blocked_counts
        return {
            "abi_version": 1, "driver_version": self.version_info["driver_version"],
            "enabled": True, "mode": self.mode, "mode_code": ag.MODE_VALUES[self.mode],
            "rule_count": len(self.rules), "rule_generation": self.rules_generation,
            "process_rule_count": sum(1 for r in self.rules if r.get("type") == ag.RULE_PROCESS_ACCESS),
            "registry_rule_count": sum(1 for r in self.rules if r.get("type") == ag.RULE_REGISTRY),
            "process_create_rule_count": sum(
                1 for r in self.rules if r.get("type") == ag.RULE_PROCESS_CREATE),
            "event_count": len(self.events), "event_capacity": 64,
            "event_dropped": 0,
            "process_access_checks": self.checks["process_access"],
            "process_access_blocked": blocked["process_access"],
            "registry_checks": self.checks["registry"], "registry_blocked": blocked["registry"],
            "process_create_checks": self.checks["process_create"],
            "process_create_blocked": blocked["process_create"],
            "callback_mask": 0xF, "callback_names": [
                "process_handle", "thread_handle", "registry", "process_create"],
            "anchor_pid": self.anchor_pid,
            "last_error": 0, "block_owner_mask": 1 if self.mode == "block" else 0,
            "block_owner_mask_hex": "0x00000001" if self.mode == "block" else "0x00000000",
            "block_owner_names": ["system"] if self.mode == "block" else [],
            "owner_id": ag.OWNER_SYSTEM, "owner": "system", "scope": "tenant",
        }

    def set_rules(self, rules):
        self.calls.append("set_rules")
        if self.fail_set_rules is not None:
            raise FakeError("insufficient resources", winerror=self.fail_set_rules)
        self.rules = ag.normalize_rules(rules)
        for row in self.rules:
            row["owner_id"] = ag.OWNER_SYSTEM
        self.rules_generation += 1
        return self.status()

    def set_mode(self, mode):
        self.calls.append(f"set_mode:{mode}")
        from dreamav.r0.api_guard_client import MODE_VALUES

        if mode not in MODE_VALUES:
            raise ValueError("mode must be monitor or block")
        self.mode = mode
        return self.status()

    def clear_rules(self):
        self.calls.append("clear_rules")
        self.rules = []
        self.rules_generation += 1
        return self.status()

    def clear_events(self):
        self.calls.append("clear_events")
        self.events.clear()
        return self.status()

    def set_anchor(self, process_id=0):
        self.calls.append(f"set_anchor:{process_id}")
        self.anchor_pid = int(process_id)
        return self.status()

    def get_events(self, limit=16):
        self.calls.append(f"get_events:{limit}")
        rows = self.events[:max(0, int(limit))]
        del self.events[:len(rows)]
        for row in rows:
            etype = str(row.get("type") or "")
            if etype in self.checks:
                self.checks[etype] += 1
                if row.get("blocked"):
                    self.blocked_counts[etype] += 1
        return {"events": rows, "count": len(rows), "dropped": 0}


def _kernel_registry_event(**overrides):
    row = {
        "unix_ms": 1700000000000, "time": "2023-11-14T22:13:20Z",
        "type": "registry", "type_code": ag.RULE_REGISTRY,
        "action": "block", "action_code": ag.ACTION_BLOCK,
        "operation": ag.REG_OP_SET_VALUE, "operation_names": ["set_value"],
        "rule_index": 9, "owner_id": 0, "owner": "system",
        "caller_pid": 4321, "target_pid": 0,
        "original_access": 0, "applied_access": 0,
        "result_status": ag.STATUS_ACCESS_DENIED, "blocked": True,
        "flags": 0, "flag_names": [],
        "caller": r"C:\Users\Public\dropper.exe",
        "target": r"HKCU\Software\Classes\ms-settings\Shell\Open\command",
        "extra": "", "caller_native": "", "target_native": "",
    }
    row.update(overrides)
    return row


def _kernel_process_event(**overrides):
    row = {
        "unix_ms": 1700000000000, "time": "2023-11-14T22:13:20Z",
        "type": "process_access", "type_code": ag.RULE_PROCESS_ACCESS,
        "action": "block", "action_code": ag.ACTION_BLOCK,
        "operation": ag.PROC_OP_CREATE, "operation_names": ["create"],
        "rule_index": 0, "owner_id": 0, "owner": "system",
        "caller_pid": 4321, "target_pid": 500,
        "original_access": 0x1010, "applied_access": 0,
        "result_status": ag.STATUS_ACCESS_DENIED, "blocked": True,
        "flags": 0, "flag_names": [],
        "caller": r"C:\Windows\System32\cmd.exe",
        "target": r"C:\Windows\System32\lsass.exe",
        "extra": "", "caller_native": "", "target_native": "",
    }
    row.update(overrides)
    return row


def test_builtin_rules_are_bounded_low_noise_and_normalizable():
    from collections import Counter

    rules = builtin_system_rules()
    assert len(rules) == len(builtin_rule_summaries()) == 224
    assert sum(1 for r in rules if r["action"] == "block") == 45
    counts = Counter((r["type"], r["action"]) for r in rules)
    assert counts[("process_access", "block")] == 2
    assert counts[("registry", "block")] == 6
    assert counts[("process_create", "block")] == 37
    assert counts[("process_access", "monitor")] == 24
    assert counts[("registry", "monitor")] == 108
    assert counts[("process_create", "monitor")] == 47
    normalized = ag.normalize_rules(rules)
    assert len(normalized) == 224
    signatures = {
        (r["type"], r["action"], r["caller"], r["target"], r["value"],
         r.get("operations"), r.get("access_mask"))
        for r in normalized
    }
    assert len(signatures) == 224
    # block rules stay ahead of monitor rules within each type so narrow blocks
    # are never shadowed by broader monitor rules of the same type.
    for rule_type in ("process_access", "registry", "process_create"):
        indices = [i for i, r in enumerate(rules) if r["type"] == rule_type]
        block_indices = [i for i in indices if rules[i]["action"] == "block"]
        monitor_indices = [i for i in indices if rules[i]["action"] == "monitor"]
        assert block_indices and monitor_indices
        assert max(block_indices) < min(monitor_indices)
    # Each block rule is a high-confidence single-action target.
    blocked_targets = {str(r["target"]).lower() for r in rules if r["action"] == "block"}
    assert "lsass.exe" in blocked_targets
    assert any("image file execution options" in t.lower() for t in blocked_targets)
    assert any(t.endswith(r"\ms-settings\shell\open\command") for t in blocked_targets)
    assert any(t.endswith(r"\mscfile\shell\open\command") for t in blocked_targets)
    assert sum(1 for r in rules if r["action"] == "block"
               and str(r["target"]).lower() == "schtasks.exe") == 2
    assert "vssadmin.exe" in blocked_targets
    # Registry value rules must target the value's owning key (no stray trailing \*),
    # otherwise driver wildcard matching never sees Run/Winlogon/Lsa writes.
    targets = {str(r["target"]) for r in rules}
    assert r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa*" in targets
    assert r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender*" in targets
    assert r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run*" in targets
    assert r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run*" in targets
    assert r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" in targets
    assert r"HKLM\SYSTEM\CurrentControlSet\Services\*" in targets
    assert r"HKCU\Software\Classes\CLSID\*\*Server32" in targets
    # Defensive copy: caller mutations never leak into module state.
    rules[0]["target"] = "tampered.exe"
    assert builtin_system_rules()[0]["target"] == "lsass.exe"


def test_service_start_claims_system_tenant_and_uploads_builtin_rules():
    fake = FakeApiGuardClient()
    service = KernelApiGuardService(client_factory=lambda: fake)
    status = service.start(start_thread=False, mode="monitor", poll_interval=0.1)
    assert status["owned"] is True and status["running"] is False
    assert status["tenant"] == "system" and status["owner_id"] == 0
    assert fake.open_fallback is False
    assert fake.anchor_pid == os.getpid()
    assert fake.mode == "monitor"
    assert len(fake.rules) == 224
    assert fake.rules[0]["owner_id"] == ag.OWNER_SYSTEM
    assert status["builtin_rule_count"] == 224
    assert status["rule_count"] == 224
    assert status["events_per_owner"] == 64
    assert status["callback_mask"] == 0xF
    # start must drain stale events of its own tenant only after uploading rules.
    assert fake.calls.index("set_anchor:%d" % os.getpid()) < fake.calls.index("set_rules")
    assert fake.calls.index("set_rules") < fake.calls.index("clear_events")


def test_service_refuses_existing_other_anchor_without_mutating():
    fake = FakeApiGuardClient(anchor_pid=99999)
    service = KernelApiGuardService(client_factory=lambda: fake)
    status = service.start(start_thread=False)
    assert status["owned"] is False and status["compatible"] is True
    assert "system_tenant_anchored_by_other_pid:99999" == status["conflict"]
    for forbidden in ("set_rules", "clear_rules", "clear_events"):
        assert forbidden not in fake.calls
    assert not any(c.startswith("set_mode") or c.startswith("set_anchor") for c in fake.calls)
    assert fake.closed is True


def test_service_rejects_legacy_single_tenant_driver():
    fake = FakeApiGuardClient(version={"driver_version": "1.1.0", "max_owners": 1,
                                        "events_per_owner": 128})
    service = KernelApiGuardService(client_factory=lambda: fake)
    status = service.start(start_thread=False)
    assert status["owned"] is False and status["compatible"] is False
    assert status["conflict"] == "driver_version_not_multi_tenant"
    assert "1.1.0" in status["last_error"]
    assert "set_rules" not in fake.calls and fake.closed is True


def test_service_open_denied_reports_not_admin_or_unavailable():
    fake = FakeApiGuardClient(fail_open=ag.ERROR_ACCESS_DENIED)
    service = KernelApiGuardService(client_factory=lambda: fake)
    status = service.start(start_thread=False)
    assert status["available"] is False and status["owned"] is False
    assert status["conflict"] == "driver_not_available_or_not_admin"
    assert "open denied" in status["last_error"]
    assert fake.closed is True


def test_service_capacity_conflict_rolls_back_only_own_tenant():
    fake = FakeApiGuardClient(fail_set_rules=1450)
    service = KernelApiGuardService(client_factory=lambda: fake)
    status = service.start(start_thread=False, mode="block")
    assert status["owned"] is False
    assert status["conflict"] == "shared_rule_capacity_exhausted"
    # Rollback is scoped to this client (owner 0) and never touches partner state.
    assert "set_rules" in fake.calls
    assert "set_mode:monitor" in fake.calls
    assert "clear_rules" in fake.calls
    assert "clear_events" in fake.calls
    assert "set_anchor:0" in fake.calls
    assert fake.closed is True


def test_service_poll_mode_refresh_rules_and_stop_cleanup():
    fake = FakeApiGuardClient()
    service = KernelApiGuardService(client_factory=lambda: fake)
    assert service.start(mode="monitor", poll_interval=0.1, start_thread=False)["owned"]
    fake.events.extend([
        _kernel_process_event(),
        _kernel_process_event(type="registry", target="HKLM\\Software\\Test",
                              extra="Val", action="monitor", blocked=False,
                              result_status=0),
    ])
    events = service.poll_once()
    assert len(events) == 2 and events[0]["type"] == "process_access"
    status = service.status()
    assert status["stats"]["events"] == 2 and status["stats"]["polls"] == 1
    assert status["event_dropped"] == 0
    assert status["blocked_total"] == 1
    assert service.apply_mode("block")["mode"] == "block"
    assert fake.mode == "block"
    custom = [{"type": "registry", "action": "monitor", "caller": "*",
               "target": r"HKCU\Software\Custom", "operations": ["set_value"]}]
    refreshed = service.refresh_rules(custom)
    assert refreshed["rule_count"] == 1 and refreshed["builtin_rule_count"] == 1
    assert fake.rules[0]["target"].lower().startswith("\\registry\\user\\")
    stopped = service.stop()
    assert stopped["owned"] is False and stopped["running"] is False
    assert fake.mode == "monitor" and fake.rules == [] and fake.anchor_pid == 0
    assert fake.closed is True
    assert service.poll_once() == []
    # Calling stop again is safe and must not touch the fake client again.
    count = len(fake.calls)
    service.stop()
    assert len(fake.calls) == count


def test_kernel_event_mapping_and_audit_event_validate():
    raw = _kernel_process_event()
    api = kernel_event_to_api_call(raw)
    assert api["source"] == "dreamav-api-guard-kernel"
    assert api["api"] == "NtOpenProcess"
    assert api["pid"] == 4321 and api["target_pid"] == 500
    assert api["target_image"].endswith("lsass.exe")
    assert api["desired_access"] == 0x1010 and api["blocked"] is True
    assert api["object"]["kernel_guard_owner"] == "system"
    audit = kernel_event_audit(raw)
    p.validate_event(audit)
    assert audit["action"] == "kernel_api_guard_blocked"
    assert audit["severity"] == "high" and audit["verdict"] == "malicious"
    assert audit["source"] == "dreamav-api-guard-kernel"
    assert "guard:kernel_api_guard:system" in audit["labels"]
    assert audit["object"]["blocked"] is True

    would = _kernel_process_event(blocked=False, result_status=0,
                                  applied_access=0x1010, flags=ag.EVENT_FLAG_WOULD_BLOCK << 8,
                                  flag_names=["would_block"])
    audit_would = kernel_event_audit(would)
    assert audit_would["action"] == "kernel_api_guard_would_block"
    assert audit_would["verdict"] == "suspicious"
    api_would = kernel_event_to_api_call(would)
    assert api_would["blocked"] is False and api_would["desired_access"] == 0x1010

    registry = kernel_event_to_api_call(_kernel_process_event(
        type="registry", action="monitor", owner_id=1, owner="partner",
        target="HKLM\\Software\\Run", extra="Evil", blocked=False))
    assert registry["api"] == "NtSetValueKey"
    assert registry["registry_path"] == "HKLM\\Software\\Run"
    assert registry["value_name"] == "Evil"
    assert registry["object"]["kernel_guard_owner_id"] == 1
    create = kernel_event_to_api_call(_kernel_process_event(
        type="process_create", extra="powershell.exe -enc AAAA"))
    assert create["api"] == "NtCreateUserProcess"
    assert create["command_line"] == "powershell.exe -enc AAAA"
    assert kernel_event_to_api_call({"type": "unknown"}) is None


def test_manager_auto_mode_tracks_guard_mode_and_ingests_kernel_events():
    fake = FakeApiGuardClient()
    emitted: list[dict] = []
    manager = ApiDefenseManager(
        {"mode": "monitor", "kernel_guard_poll_interval": 0.1},
        on_event=emitted.append, kernel_client_factory=lambda: fake)
    status = manager.start_kernel_guard()
    assert status["owned"] is True
    assert fake.mode == "monitor"
    assert status["anchor_pid"] == os.getpid()
    assert manager.status()["kernel_policy"] == {
        "enabled": True, "mode": "auto", "effective_mode": "monitor",
        "anchor": True, "builtin_rules": True, "poll_interval": 0.1,
    }

    # auto: guard protect -> driver block; explicit override respected.
    manager.configure({"mode": "protect"})
    assert fake.mode == "block"
    assert manager.status()["kernel_policy"]["effective_mode"] == "block"
    manager.configure({"kernel_guard_mode": "monitor"})
    assert fake.mode == "monitor"
    assert manager.kernel_guard_status()["requested_mode"] == "monitor"
    assert manager.kernel_guard_status()["mode"] == "monitor"
    manager.set_kernel_guard_mode("block")
    assert fake.mode == "block"
    # Custom system-tenant rules survive mode synchronization.
    custom = [{"type": "registry", "action": "monitor", "caller": "*",
               "target": r"HKCU\Software\MainCustom", "operations": ["set_value"]}]
    manager.refresh_kernel_rules(custom)
    assert len(fake.rules) == 1 and manager.status()["kernel_policy"]["builtin_rules"] is False
    manager.set_kernel_guard_mode("auto")
    assert fake.mode == "block" and len(fake.rules) == 1
    # Explicit builtin toggle re-installs DreamAV's 224 built-in system rules.
    manager.configure({"kernel_guard_builtin_rules": True})
    assert len(fake.rules) == 224 and manager.status()["kernel_policy"]["builtin_rules"] is True
    with pytest.raises(ValueError):
        manager.configure({"kernel_guard_mode": "off"})
    with pytest.raises(ValueError):
        manager.configure({"kernel_guard_poll_interval": 0.01})
    with pytest.raises(ValueError):
        manager.configure({"kernel_guard_enabled": "yes"})

    # Kernel credential access event flows into behavior chain + audit event.
    result = manager.ingest_kernel_event(_kernel_process_event())
    assert result["ok"] is True
    assert result["events"], "kernel event should trigger credential_access finding"
    assert result["events"][0]["event"] == "api_call"
    assert result["events"][0]["subject"]["pid"] == 4321
    assert result["events"][0]["object"]["api"] == "NtOpenProcess"
    assert result["audit"]["event"] == "kernel_api_guard_event"
    assert result["audit"]["action"] == "kernel_api_guard_blocked"
    assert any(e.get("event") == "api_call" for e in emitted)
    assert any(e.get("event") == "kernel_api_guard_event" for e in emitted)
    # Invalid event is counted, never raises.
    bad = manager.ingest_kernel_event({"type": "nope"})
    assert bad["ok"] is False
    assert manager.status()["stats"]["kernel_invalid"] == 1

    # Disabling kernel guard stops session and releases tenant 0 only.
    manager.configure({"kernel_guard_enabled": False})
    stopped = manager.kernel_guard_status()
    assert stopped["owned"] is False and stopped["running"] is False
    assert fake.mode == "monitor" and fake.rules == [] and fake.anchor_pid == 0
    assert manager.start_kernel_guard()["owned"] is False


def test_kernel_registry_and_process_events_close_behavior_chain_loop():
    fake = FakeApiGuardClient()
    manager = ApiDefenseManager(
        {"mode": "monitor", "kernel_guard_poll_interval": 0.1},
        kernel_client_factory=lambda: fake)
    cases = [
        (_kernel_registry_event(), "uac_bypass"),
        (_kernel_registry_event(
            type="registry", action="monitor", blocked=False, result_status=0,
            target=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            extra="Shell"), "persistence_abuse"),
        (_kernel_registry_event(
            type="registry", action="monitor", blocked=False, result_status=0,
            target=r"HKCU\Software\Classes\CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32",
            extra="(Default)"), "com_hijack"),
        (_kernel_registry_event(
            type="registry", action="monitor", blocked=False, result_status=0,
            target=r"HKLM\SYSTEM\CurrentControlSet\Services\EvilSvc",
            extra="ImagePath"), "persistence_abuse"),
        (_kernel_registry_event(
            type="registry", action="block", blocked=True,
            target=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe",
            extra="Debugger"), "persistence_abuse"),
        (_kernel_process_event(
            type="process_create", action="block",
            target=r"C:\Windows\System32\schtasks.exe",
            extra='schtasks.exe /create /tn X /tr "powershell.exe -EncodedCommand AAAA"'),
         "scheduled_task_abuse"),
    ]
    for index, (row, expected_detector) in enumerate(cases):
        row["caller_pid"] = 4300 + index  # avoid same-process cooldown dedupe
        result = manager.ingest_kernel_event(row)
        assert result["ok"] is True, row
        assert result["audit"]["event"] == "kernel_api_guard_event"
        detectors = {e.get("object", {}).get("detector")
                     for e in result["events"] if e.get("event") == "api_call"}
        assert expected_detector in detectors, (expected_detector, result["events"])
    stats = manager.status()["stats"]
    assert stats["kernel_events"] == len(cases)
    assert stats["kernel_findings"] >= len(cases)
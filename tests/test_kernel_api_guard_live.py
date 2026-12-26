"""Live kernel-mode validation for DreamAVApiGuard on a test-signed Windows host.

These tests touch the real ``\\\\.\\DreamAVApiGuard`` device and are skipped by
default.  Enable them only on an isolated test machine with the driver already
installed/loaded, from an **elevated** process::

    $env:DREAMAV_LIVE_API_GUARD = '1'
    python -m pytest tests/test_kernel_api_guard_live.py -q

The suite uses dedicated, self-cleaning artifacts only (one temporary HKCU key,
a private ``cmd.exe`` child, and a marker-scoped Python subprocess).  Rules are
cleared and the driver returned to monitor mode after every test.
"""
from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import time
import winreg
from ctypes import wintypes
from pathlib import Path

import pytest

if os.environ.get("DREAMAV_LIVE_API_GUARD") != "1":
    pytest.skip("set DREAMAV_LIVE_API_GUARD=1 to run live DreamAVApiGuard tests",
                allow_module_level=True)

from dreamav.r0 import api_guard_client as ag  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
PROCESS_TERMINATE = 0x0001
SYNCHRONIZE = 0x00100000
CREATE_NO_WINDOW = 0x08000000
WAIT_TIMEOUT = 0x00000102
STILL_ACTIVE = 259

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
_kernel32.TerminateProcess.restype = wintypes.BOOL
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL
_kernel32.GetCurrentProcess.restype = wintypes.HANDLE
_kernel32.DuplicateHandle.argtypes = [
    wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE,
    ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, wintypes.BOOL, wintypes.DWORD,
]
_kernel32.DuplicateHandle.restype = wintypes.BOOL


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _is_admin(), reason="live driver tests require elevation")


@pytest.fixture(scope="module")
def client():
    probe = ag.probe()
    if not probe.get("available"):
        pytest.fail(f"DreamAVApiGuard is not available: {probe.get('error')}")
    assert probe["driver_version"] == ag.DRIVER_VERSION_TEXT
    assert probe["version"]["callback_mask"] == 0xF, (
        "all four kernel callbacks must register (process/thread handle, registry, process create)"
    )
    cli = ag.ApiGuardClient()
    cli.open()
    try:
        yield cli
    finally:
        try:
            cli.set_anchor(0)
        except ag.ApiGuardError:
            pass
        try:
            cli.set_mode("monitor")
            cli.set_rules([])
            cli.clear_events()
        except ag.ApiGuardError:
            pass
        cli.close()


@pytest.fixture(autouse=True)
def clean_state(client):
    client.set_anchor(0)
    client.set_mode("monitor")
    client.set_rules([])
    client.clear_events()
    yield
    try:
        client.set_anchor(0)
        client.set_mode("monitor")
        client.set_rules([])
        client.clear_events()
    except ag.ApiGuardError:
        pass


def _drain(client: ag.ApiGuardClient, *, max_events: int = 128) -> list[dict]:
    events: list[dict] = []
    while len(events) < max_events:
        batch = client.get_events(min(ag.EVENT_BATCH, max_events - len(events)))
        rows = batch.get("events") or []
        events.extend(rows)
        if len(rows) < ag.EVENT_BATCH:
            break
    return events


def _open_process(pid: int, access: int) -> tuple[int, int]:
    handle = _kernel32.OpenProcess(access, False, pid)
    if not handle:
        return 0, ctypes.get_last_error()
    return int(handle), 0


def _spawn_ping_child() -> subprocess.Popen:
    child = subprocess.Popen(
        ["cmd.exe", "/c", "ping", "-n", "120", "127.0.0.1"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=CREATE_NO_WINDOW,
    )
    time.sleep(0.2)
    assert child.poll() is None, "helper cmd.exe child exited unexpectedly"
    return child


def _kill_helper(child: subprocess.Popen) -> None:
    subprocess.run(["taskkill.exe", "/F", "/T", "/PID", str(child.pid)],
                   capture_output=True, timeout=15)
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def test_live_version_and_callbacks(client):
    status = client.status()
    assert status["enabled"] is True
    assert status["mode"] == "monitor"
    assert status["callback_mask"] == 0xF
    assert set(status["callback_names"]) == {
        "process_handle", "thread_handle", "registry", "process_create"}
    assert status["anchor_pid"] == 0
    version = client.version()
    assert version["abi_version"] == ag.ABI_VERSION
    assert version["driver_version"] == ag.DRIVER_VERSION_TEXT
    assert version["max_rules"] == ag.MAX_RULES
    assert version["max_events"] == ag.MAX_EVENTS
    assert version["event_batch"] == ag.EVENT_BATCH
    assert version["max_owners"] == ag.MAX_OWNERS
    assert version["events_per_owner"] == ag.EVENTS_PER_OWNER


def test_live_registry_block_and_monitor_events(client):
    key_sub = rf"Software\DreamAVApiGuardLive_{os.getpid()}"
    key_path = rf"HKCU\{key_sub}"
    winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, key_sub, 0, winreg.KEY_SET_VALUE)
    rule = {
        "type": "registry", "action": "block",
        "caller": os.path.basename(sys.executable),
        "target": key_path, "value": "LiveValue",
        "operations": ["set_value"],
    }
    try:
        status = client.set_rules([rule])
        assert status["rule_count"] == 1
        assert status["registry_rule_count"] == 1
        stored = client.get_rules()
        assert stored["count"] == 1
        assert stored["rules"][0]["type"] == "registry"
        assert stored["rules"][0]["target"].lower().startswith("\\registry\\user\\s-1-")

        # Monitor mode: the write succeeds and a would_block event is recorded.
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_sub, 0,
                            winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "LiveValue", 0, winreg.REG_SZ, "monitor-ok")
        events = _drain(client)
        matches = [e for e in events
                   if e["type"] == "registry" and "DreamAVApiGuardLive_" in e["target"]]
        assert len(matches) == 1, events
        event = matches[0]
        assert event["action"] == "block"
        assert event["operation_names"] == ["set_value"]
        assert event["blocked"] is False
        assert event["result_status"] == 0
        assert "would_block" in event["flag_names"]
        assert event["caller_pid"] == os.getpid()
        assert event["caller"].lower().endswith(os.path.basename(sys.executable).lower())
        assert event["extra"] == "LiveValue"
        assert event["target_native"].lower().startswith("\\registry\\user\\")

        # Block mode: the matched value is denied, other values still pass.
        client.set_mode("block")
        client.clear_events()
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_sub, 0,
                            winreg.KEY_SET_VALUE) as key:
            with pytest.raises(PermissionError) as denied:
                winreg.SetValueEx(key, "LiveValue", 0, winreg.REG_SZ, "blocked")
            assert denied.value.winerror == 5
            winreg.SetValueEx(key, "OtherValue", 0, winreg.REG_SZ, "allowed")
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_sub, 0,
                            winreg.KEY_QUERY_VALUE) as key:
            assert winreg.QueryValueEx(key, "LiveValue")[0] == "monitor-ok"
            assert winreg.QueryValueEx(key, "OtherValue")[0] == "allowed"
        events = _drain(client)
        matches = [e for e in events
                   if e["type"] == "registry" and e["extra"] == "LiveValue"]
        assert len(matches) == 1, events
        event = matches[0]
        assert event["blocked"] is True
        assert event["result_status_hex"] == "0xC0000022"
        assert "would_block" not in event["flag_names"]
        assert event["applied_access"] == 0
        assert not any(e["extra"] == "OtherValue" for e in events)
        status = client.status()
        assert status["registry_checks"] >= 2
        assert status["registry_blocked"] >= 1
    finally:
        for name in ("LiveValue", "OtherValue"):
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_sub, 0,
                                    winreg.KEY_SET_VALUE) as key:
                    winreg.DeleteValue(key, name)
            except OSError:
                pass
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_sub)
        except OSError:
            pass


def test_live_process_handle_strip_monitor_and_block(client):
    child = _spawn_ping_child()
    try:
        rule = {
            "type": "process_access", "action": "block",
            "caller": os.path.basename(sys.executable), "target": "cmd.exe",
            "operations": ["create"], "access_mask": 0,
        }
        status = client.set_rules([rule])
        assert status["process_rule_count"] == 1

        # Monitor mode: full access survives, event carries would_block.
        handle, err = _open_process(child.pid, PROCESS_TERMINATE | SYNCHRONIZE)
        assert handle, ctypes.FormatError(err)
        _kernel32.CloseHandle(handle)
        events = _drain(client)
        matches = [e for e in events
                   if e["type"] == "process_access" and e["caller_pid"] == os.getpid()]
        assert len(matches) == 1, events
        event = matches[0]
        assert event["target_pid"] == child.pid
        assert event["target"].lower().endswith("cmd.exe")
        assert event["operation_names"] == ["create"]
        assert event["original_access"] & PROCESS_TERMINATE
        assert event["applied_access"] == event["original_access"]
        assert event["blocked"] is False
        assert "would_block" in event["flag_names"]
        assert "duplicate" not in event["flag_names"]
        assert "thread_target" not in event["flag_names"]

        # Block mode: PROCESS_TERMINATE is stripped; SYNCHRONIZE survives so
        # OpenProcess still returns a handle, but TerminateProcess is denied.
        client.set_mode("block")
        client.clear_events()
        handle, err = _open_process(child.pid, PROCESS_TERMINATE | SYNCHRONIZE)
        assert handle, ctypes.FormatError(err)
        try:
            ok = _kernel32.TerminateProcess(handle, 1)
            assert not ok
            assert ctypes.get_last_error() == 5
        finally:
            _kernel32.CloseHandle(handle)
        events = _drain(client)
        matches = [e for e in events
                   if e["type"] == "process_access" and e["caller_pid"] == os.getpid()]
        assert len(matches) == 1, events
        event = matches[0]
        assert event["blocked"] is True
        assert event["result_status_hex"] == "0xC0000022"
        assert event["original_access"] & PROCESS_TERMINATE
        assert not (event["applied_access"] & PROCESS_TERMINATE)
        assert event["applied_access"] & SYNCHRONIZE
        status = client.status()
        assert status["process_access_checks"] >= 2
        assert status["process_access_blocked"] >= 1
    finally:
        _kill_helper(child)


def test_live_duplicate_handle_callback_monitor(client):
    child = _spawn_ping_child()
    source, err = _open_process(child.pid, PROCESS_TERMINATE | SYNCHRONIZE)
    assert source, ctypes.FormatError(err)
    try:
        rule = {
            "type": "process_access", "action": "block",
            "caller": os.path.basename(sys.executable), "target": "cmd.exe",
            "operations": ["duplicate"], "access_mask": 0,
        }
        client.set_rules([rule])
        client.clear_events()
        duplicate = wintypes.HANDLE()
        ok = _kernel32.DuplicateHandle(
            _kernel32.GetCurrentProcess(), wintypes.HANDLE(source),
            _kernel32.GetCurrentProcess(), ctypes.byref(duplicate),
            PROCESS_TERMINATE | SYNCHRONIZE, False, 0)
        assert ok, ctypes.FormatError(ctypes.get_last_error())
        _kernel32.CloseHandle(duplicate)
        events = _drain(client)
        matches = [e for e in events
                   if e["type"] == "process_access" and e["caller_pid"] == os.getpid()]
        assert len(matches) == 1, events
        event = matches[0]
        assert event["operation_names"] == ["duplicate"]
        assert "duplicate" in event["flag_names"]
        assert "would_block" in event["flag_names"]
        assert event["target_pid"] == child.pid
    finally:
        _kernel32.CloseHandle(source)
        _kill_helper(child)


def test_live_process_create_monitor_and_block(client):
    marker = "DREAMAV_APIG_LIVE_CREATE"
    command = [sys.executable, "-c", f"print('{marker}')"]
    rule = {
        "type": "process_create", "action": "block",
        "caller": os.path.basename(sys.executable),
        "target": sys.executable,
        "value": f"*{marker}*",
    }
    status = client.set_rules([rule])
    assert status["process_create_rule_count"] == 1

    # Monitor mode: child runs and a would_block process_create event is logged.
    client.clear_events()
    completed = subprocess.run(command, capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr
    assert marker in completed.stdout
    events = _drain(client)
    matches = [e for e in events
               if e["type"] == "process_create" and marker in e["extra"]]
    assert matches, f"no process_create event observed; events={events}"
    for event in matches:
        assert event["action"] == "block"
        assert event["blocked"] is False
        assert event["result_status"] == 0
        assert "would_block" in event["flag_names"]
        assert event["caller_pid"] == os.getpid()
        assert event["target_pid"] > 0
        assert event["target"].lower().endswith("python.exe")
        assert event["target_native"].lower().endswith("python.exe")

    # Block mode: process creation fails with access denied and event is blocked.
    client.set_mode("block")
    client.clear_events()
    with pytest.raises(OSError) as denied:
        subprocess.run(command, capture_output=True, text=True, timeout=60)
    assert getattr(denied.value, "winerror", None) == 5
    events = _drain(client)
    matches = [e for e in events
               if e["type"] == "process_create" and marker in e["extra"]]
    assert len(matches) >= 1, events
    event = matches[0]
    assert event["blocked"] is True
    assert event["result_status_hex"] == "0xC0000022"
    assert "would_block" not in event["flag_names"]
    assert event["target"].lower().endswith("python.exe")
    status = client.status()
    assert status["process_create_checks"] >= 1
    assert status["process_create_blocked"] >= 1


def test_live_process_create_full_windows_path_rule(client):
    marker = "DREAMAV_APIG_LIVE_SYS_MARKER"
    rule = {
        "type": "process_create", "action": "block",
        "caller": os.path.basename(sys.executable),
        "target": r"C:\Windows\System32\cmd.exe",
        "value": f"*{marker}*",
    }
    client.set_rules([rule])
    client.clear_events()
    completed = subprocess.run(
        ["cmd.exe", "/c", "echo", marker],
        capture_output=True, text=True, timeout=30, creationflags=CREATE_NO_WINDOW)
    assert completed.returncode == 0
    assert marker in completed.stdout
    events = _drain(client)
    matches = [e for e in events
               if e["type"] == "process_create" and marker in e["extra"]]
    assert matches, f"full path C:\\Windows\\System32\\cmd.exe rule missed; events={events}"
    assert matches[0]["target"].lower().endswith(r"\windows\system32\cmd.exe")


def test_live_anchor_protects_mutations_but_allows_diagnostics(client):
    client.set_mode("block")
    client.set_rules([{
        "type": "registry", "action": "monitor", "caller": "*",
        "target": r"HKCU\Software\DreamAVApiGuardAnchorUnused",
        "operations": ["set_value"],
    }])
    client.set_anchor(os.getpid())
    try:
        script = r"""
import json, os, sys
from dreamav.r0 import api_guard_client as ag
parent = int(sys.argv[1])
cli = ag.ApiGuardClient()
cli.open()
result = {"status": cli.status(), "version": cli.version()["driver_version"],
          "rules": cli.get_rules()["count"], "denied": {}}
for name, call in [
    ("set_mode", lambda: cli.set_mode("monitor")),
    ("set_rules", lambda: cli.set_rules([])),
    ("clear_rules", lambda: cli.clear_rules()),
    ("get_events", lambda: cli.get_events(1)),
    ("clear_events", lambda: cli.clear_events()),
    ("set_anchor", lambda: cli.set_anchor(0)),
]:
    try:
        call()
        result["denied"][name] = None
    except ag.ApiGuardError as exc:
        result["denied"][name] = exc.winerror
cli.close()
print(json.dumps(result))
"""
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        child = subprocess.run(
            [sys.executable, "-c", script, str(os.getpid())],
            capture_output=True, text=True, timeout=60, cwd=str(REPO_ROOT), env=env,
        )
        assert child.returncode == 0, child.stderr
        payload = json.loads(child.stdout.strip().splitlines()[-1])
        assert payload["status"]["anchor_pid"] == os.getpid()
        assert payload["status"]["mode"] == "block"
        assert payload["status"]["rule_count"] == 1
        assert payload["version"] == ag.DRIVER_VERSION_TEXT
        assert payload["rules"] == 1  # admin diagnostics remain readable
        assert payload["denied"] == {
            "set_mode": 5, "set_rules": 5, "clear_rules": 5,
            "get_events": 5, "clear_events": 5, "set_anchor": 5,
        }
        status = client.status()
        assert status["mode"] == "block"
        assert status["rule_count"] == 1
    finally:
        client.set_anchor(0)
    assert client.status()["anchor_pid"] == 0
    client.set_mode("monitor")
    client.clear_rules()


def test_live_partner_driver_gateway_roundtrip(client):
    from dreamav.ipc import protocol as p
    from dreamav.partner.drivers import RealDriverGateway

    gateway = RealDriverGateway(None)
    try:
        envelope = gateway.invoke("api_guard", "status", {})
        assert envelope["ok"] is True and envelope["driver"] == "api_guard"
        status = envelope["result"]
        assert status["available"] is True
        assert status["driver_version"] == ag.DRIVER_VERSION_TEXT
        assert status["tenant"] == "partner"
        assert status["owner_id"] == ag.OWNER_PARTNER
        assert status["callback_mask"] == 0xF
        version = gateway.invoke("api_guard", "version", {})["result"]
        assert version["backend"] == "dreamav-api-guard"
        assert version["driver_version"] == ag.DRIVER_VERSION_TEXT
        assert version["tenant_ready"] is True
        assert version["max_owners"] == ag.MAX_OWNERS
        assert gateway.invoke("api_guard", "set_mode", {"mode": "block"})["result"]["mode"] == "block"
        rules = [{
            "type": "process_access", "action": "monitor", "caller": "*",
            "target": "definitely-not-running.exe", "operations": ["create"],
        }]
        set_result = gateway.invoke("api_guard", "set_rules", {"rules": rules})["result"]
        assert set_result["rule_count"] == 1
        got = gateway.invoke("api_guard", "get_rules", {})["result"]
        assert got["count"] == 1
        assert got["owner_id"] == ag.OWNER_PARTNER
        assert got["rules"][0]["owner_id"] == ag.OWNER_PARTNER
        assert got["rules"][0]["target"].lower().endswith("definitely-not-running.exe")
        events = gateway.invoke("api_guard", "events", {"limit": 16})["result"]
        assert events["backend"] == "dreamav-api-guard" and events["count"] == 0
        cleared = gateway.invoke("api_guard", "clear_events", {"confirm": True})["result"]
        assert cleared["event_count"] == 0
        cleared = gateway.invoke("api_guard", "clear_rules", {"confirm": True})["result"]
        assert cleared["rule_count"] == 0
        assert gateway.invoke("api_guard", "set_mode", {"mode": "monitor"})["result"]["mode"] == "monitor"
        with pytest.raises(p.ProtocolError):
            gateway.invoke("api_guard", "clear_rules", {})
        with pytest.raises(p.ProtocolError) as bad:
            gateway.invoke("api_guard", "set_rules", {"rules": [{"type": "registry"}]})
        assert bad.value.code == p.ERR_INVALID_PARAMS
    finally:
        gateway.close()


def test_live_multi_tenant_isolation_and_shared_capacity():
    """System tenant (DreamAV main app) and partner tenant never clobber each other."""
    system = ag.ApiGuardClient(owner_id=ag.OWNER_SYSTEM)
    partner = ag.ApiGuardClient(owner_id=ag.OWNER_PARTNER)
    system.open()
    partner.open()
    try:
        for cli in (system, partner):
            try:
                cli.set_anchor(0)
            except ag.ApiGuardError:
                pass
            cli.set_mode("monitor")
            cli.clear_rules()
            cli.clear_events()
        sys_rule = {"type": "registry", "action": "monitor", "caller": "*",
                    "target": r"HKCU\Software\DreamAVApiGuardTenantSystem",
                    "operations": ["set_value"]}
        partner_rule = {"type": "registry", "action": "monitor", "caller": "*",
                        "target": r"HKCU\Software\DreamAVApiGuardTenantPartner",
                        "operations": ["set_value"]}
        system.set_rules([sys_rule])
        partner.set_rules([partner_rule])
        assert system.status()["rule_count"] == 1
        assert partner.status()["rule_count"] == 1
        # Global aggregate sees both rules.
        assert system.status(owner_id=None)["rule_count"] == 2
        system_rules = system.get_rules()
        partner_rules = partner.get_rules()
        assert system_rules["count"] == 1 and partner_rules["count"] == 1
        assert system_rules["rules"][0]["owner_id"] == ag.OWNER_SYSTEM
        assert partner_rules["rules"][0]["owner_id"] == ag.OWNER_PARTNER
        assert system_rules["rules"][0]["index"] == 0
        assert partner_rules["rules"][0]["index"] == 0
        # Independent modes.
        system.set_mode("block")
        assert system.status()["mode"] == "block"
        assert partner.status()["mode"] == "monitor"
        # Independent anchors: anchoring partner does not anchor system.
        system.set_anchor(os.getpid())
        partner.set_anchor(os.getpid())
        assert system.status()["anchor_pid"] == os.getpid()
        assert partner.status()["anchor_pid"] == os.getpid()
        # Replacing partner rules keeps system rules; clearing partner keeps system.
        partner.set_rules([])
        assert system.get_rules()["count"] == 1
        assert partner.get_rules()["count"] == 0
        partner.set_rules([partner_rule])
        partner.clear_rules()
        assert system.get_rules()["count"] == 1
        assert partner.get_rules()["count"] == 0
        assert system.status(owner_id=None)["rule_count"] == 1
        # Shared 256-rule pool: 3 system + 253 partner fits; 254 partner fails without
        # touching system or existing partner rules.
        system.set_rules([sys_rule] + [
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": rf"HKCU\Software\DreamAVApiGuardCap{i}",
             "operations": ["set_value"]} for i in range(2)])
        partner.set_rules([
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": rf"HKCU\Software\DreamAVApiGuardP{i}",
             "operations": ["set_value"]} for i in range(ag.MAX_RULES - 3)])
        assert system.status(owner_id=None)["rule_count"] == ag.MAX_RULES
        with pytest.raises(ag.ApiGuardError):
            partner.set_rules([
                {"type": "registry", "action": "monitor", "caller": "*",
                 "target": rf"HKCU\Software\DreamAVApiGuardQ{i}",
                 "operations": ["set_value"]} for i in range(ag.MAX_RULES - 2)])
        assert system.get_rules()["count"] == 3
        assert partner.get_rules()["count"] == ag.MAX_RULES - 3
        assert system.status(owner_id=None)["rule_count"] == ag.MAX_RULES
        # Events carry owner in flags; each tenant drains only its own ring.
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER,
                               r"Software\DreamAVApiGuardTenantSystem", 0,
                               winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "V", 0, winreg.REG_SZ, "x")
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER,
                             r"Software\DreamAVApiGuardTenantSystem")
        except OSError:
            pass
        sys_events = _drain(system)
        partner_events = _drain(partner)
        assert any("DreamAVApiGuardTenantSystem" in e["target"] and e["owner"] == "system"
                   and e["owner_id"] == 0 for e in sys_events), sys_events
        assert all(e["owner"] == "partner" for e in partner_events), partner_events
        system.clear_events()
        partner.clear_events()
        # Global status aggregates block owner mask.
        assert system.status(owner_id=None)["block_owner_mask"] & 1
    finally:
        for cli in (system, partner):
            try:
                cli.set_mode("monitor")
                cli.clear_rules()
                cli.clear_events()
                cli.set_anchor(0)
            except ag.ApiGuardError:
                pass
            cli.close()
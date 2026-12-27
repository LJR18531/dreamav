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
import shutil
import subprocess
import sys
import tempfile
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
_kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
_kernel32.GetModuleHandleW.restype = wintypes.HMODULE
_kernel32.GetProcAddress.argtypes = [wintypes.HMODULE, wintypes.LPCSTR]
_kernel32.GetProcAddress.restype = ctypes.c_void_p
_kernel32.CreateRemoteThread.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
    ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
]
_kernel32.GetSystemTimeAsFileTime.argtypes = [
    ctypes.POINTER(wintypes.FILETIME),
]
_kernel32.GetSystemTimeAsFileTime.restype = None
_kernel32.CreateRemoteThread.restype = wintypes.HANDLE

_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_advapi32.RegCreateKeyExW.argtypes = [
    wintypes.HKEY, wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPWSTR,
    wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
    ctypes.POINTER(wintypes.HKEY), ctypes.POINTER(wintypes.DWORD),
]
_advapi32.RegCreateKeyExW.restype = wintypes.LONG
_advapi32.RegOpenKeyExW.argtypes = [
    wintypes.HKEY, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
    ctypes.POINTER(wintypes.HKEY),
]
_advapi32.RegOpenKeyExW.restype = wintypes.LONG
_advapi32.RegOpenKeyW.argtypes = [
    wintypes.HKEY, wintypes.LPCWSTR, ctypes.POINTER(wintypes.HKEY),
]
_advapi32.RegOpenKeyW.restype = wintypes.LONG
_advapi32.RegGetKeySecurity.argtypes = [
    wintypes.HKEY, wintypes.DWORD, ctypes.c_void_p,
    ctypes.POINTER(wintypes.DWORD),
]
_advapi32.RegGetKeySecurity.restype = wintypes.LONG
_ntdll = ctypes.WinDLL("ntdll")
_ntdll.NtSetInformationKey.argtypes = [
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG,
]
_ntdll.NtSetInformationKey.restype = wintypes.LONG
_advapi32.RegCloseKey.argtypes = [wintypes.HKEY]
_advapi32.RegCloseKey.restype = wintypes.LONG
_advapi32.RegDeleteTreeW.argtypes = [wintypes.HKEY, wintypes.LPCWSTR]
_advapi32.RegDeleteTreeW.restype = wintypes.LONG
_advapi32.RegSaveKeyW.argtypes = [wintypes.HKEY, wintypes.LPCWSTR, ctypes.c_void_p]
_advapi32.RegSaveKeyW.restype = wintypes.LONG
_advapi32.RegLoadKeyW.argtypes = [wintypes.HKEY, wintypes.LPCWSTR, wintypes.LPCWSTR]
_advapi32.RegLoadKeyW.restype = wintypes.LONG
_advapi32.RegUnLoadKeyW.argtypes = [wintypes.HKEY, wintypes.LPCWSTR]
_advapi32.RegUnLoadKeyW.restype = wintypes.LONG
_advapi32.RegReplaceKeyW.argtypes = [
    wintypes.HKEY, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
]
_advapi32.RegReplaceKeyW.restype = wintypes.LONG
_advapi32.RegRenameKey.argtypes = [wintypes.HKEY, wintypes.LPCWSTR, wintypes.LPCWSTR]
_advapi32.RegRenameKey.restype = wintypes.LONG
_advapi32.RegRestoreKeyW.argtypes = [wintypes.HKEY, wintypes.LPCWSTR, wintypes.DWORD]
_advapi32.RegRestoreKeyW.restype = wintypes.LONG
_advapi32.OpenProcessToken.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
]
_advapi32.OpenProcessToken.restype = wintypes.BOOL
_advapi32.LookupPrivilegeValueW.argtypes = [
    wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p,
]
_advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL
_advapi32.AdjustTokenPrivileges.argtypes = [
    wintypes.HANDLE, wintypes.BOOL, ctypes.c_void_p, wintypes.DWORD,
    ctypes.c_void_p, ctypes.c_void_p,
]
_advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL

HKEY_CURRENT_USER = 0x80000001
HKEY_LOCAL_MACHINE = 0x80000002
KEY_ALL_ACCESS = 0x000F003F
KEY_READ = 0x00020019
DACL_SECURITY_INFORMATION = 0x00000004
ERROR_ACCESS_DENIED = 5
ERROR_SUCCESS = 0
STATUS_ACCESS_DENIED_CODE = 0xC0000022


class _LUID(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]


class _LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", _LUID), ("Attributes", wintypes.DWORD)]


class _TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wintypes.DWORD),
                ("Privileges", _LUID_AND_ATTRIBUTES * 1)]


def _enable_privilege(name: str) -> bool:
    token = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(
            _kernel32.GetCurrentProcess(), 0x0008 | 0x0020, ctypes.byref(token)):
        return False
    try:
        luid = _LUID()
        if not _advapi32.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
            return False
        privileges = _TOKEN_PRIVILEGES()
        privileges.PrivilegeCount = 1
        privileges.Privileges[0].Luid = luid
        privileges.Privileges[0].Attributes = 0x2  # SE_PRIVILEGE_ENABLED
        ctypes.set_last_error(0)
        ok = _advapi32.AdjustTokenPrivileges(
            token, False, ctypes.byref(privileges), 0, None, None)
        return bool(ok) and ctypes.get_last_error() == 0
    finally:
        _kernel32.CloseHandle(token)


def _reg_create_key(root: int, subkey: str) -> int:
    handle = wintypes.HKEY()
    disposition = wintypes.DWORD()
    rc = _advapi32.RegCreateKeyExW(
        root, subkey, 0, None, 0, KEY_ALL_ACCESS, None,
        ctypes.byref(handle), ctypes.byref(disposition))
    assert rc == ERROR_SUCCESS, f"RegCreateKeyExW({subkey}) failed: {rc}"
    return int(handle.value)


def _reg_open_key(root: int, subkey: str) -> int:
    handle = wintypes.HKEY()
    rc = _advapi32.RegOpenKeyExW(root, subkey, 0, KEY_ALL_ACCESS, ctypes.byref(handle))
    assert rc == ERROR_SUCCESS, f"RegOpenKeyExW({subkey}) failed: {rc}"
    return int(handle.value)


def _reg_close_key(handle: int) -> None:
    _advapi32.RegCloseKey(wintypes.HKEY(handle))


def _reg_save_key(root: int, subkey: str, hive_path: str) -> int:
    handle = _reg_open_key(root, subkey)
    try:
        return int(_advapi32.RegSaveKeyW(handle, hive_path, None))
    finally:
        _reg_close_key(handle)


def _reg_load_key(mount_subkey: str, hive_path: str) -> int:
    return int(_advapi32.RegLoadKeyW(HKEY_LOCAL_MACHINE, mount_subkey, hive_path))


def _reg_unload_key(mount_subkey: str) -> int:
    return int(_advapi32.RegUnLoadKeyW(HKEY_LOCAL_MACHINE, mount_subkey))


def _reg_replace_key(mount_subkey: str, new_path: str, backup_path: str) -> int:
    return int(_advapi32.RegReplaceKeyW(
        HKEY_LOCAL_MACHINE, mount_subkey, new_path, backup_path))


def _reg_rename_key(root: int, subkey: str, new_name: str) -> int:
    return int(_advapi32.RegRenameKey(root, subkey, new_name))


def _reg_restore_key(root: int, subkey: str, hive_path: str) -> int:
    handle = _reg_open_key(root, subkey)
    try:
        return int(_advapi32.RegRestoreKeyW(handle, hive_path, 0))
    finally:
        _reg_close_key(handle)


def _reg_open_key_ex_raw(root: int, subkey: str, access: int = KEY_READ) -> int:
    handle = wintypes.HKEY()
    return int(_advapi32.RegOpenKeyExW(
        root, subkey, 0, access, ctypes.byref(handle)))


def _reg_open_key_legacy_raw(root: int, subkey: str) -> tuple[int, int]:
    handle = wintypes.HKEY()
    rc = int(_advapi32.RegOpenKeyW(root, subkey, ctypes.byref(handle)))
    return rc, int(handle.value)


def _reg_set_key_write_time(handle: int) -> int:
    now = wintypes.FILETIME()
    _kernel32.GetSystemTimeAsFileTime(ctypes.byref(now))
    value = ctypes.c_longlong(
        (int(now.dwHighDateTime) << 32) | int(now.dwLowDateTime))
    return int(_ntdll.NtSetInformationKey(
        wintypes.HANDLE(handle), 0, ctypes.byref(value), 8)) & 0xFFFFFFFF


def _reg_get_key_security(handle: int) -> int:
    size = wintypes.DWORD(4096)
    buffer = ctypes.create_string_buffer(4096)
    return int(_advapi32.RegGetKeySecurity(
        wintypes.HKEY(handle), DACL_SECURITY_INFORMATION, buffer,
        ctypes.byref(size)))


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
    assert probe["version"]["callback_mask"] == ag.CB_ALL, (
        "all six kernel callbacks must register (process/thread handle, registry, "
        "process create, image load, thread create)"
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
    assert status["callback_mask"] == ag.CB_ALL
    assert set(status["callback_names"]) == {
        "process_handle", "thread_handle", "registry", "process_create",
        "image_load", "thread_create"}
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


def test_live_registry_hive_save_load_unload_and_block(client):
    """1.5.0: real RegSaveKey / RegLoadKey / RegUnLoadKey kernel hook events."""
    assert _enable_privilege("SeBackupPrivilege"), "SeBackupPrivilege unavailable"
    assert _enable_privilege("SeRestorePrivilege"), "SeRestorePrivilege unavailable"
    pid = os.getpid()
    key_sub = rf"Software\DreamAVApiGuardHive_{pid}"
    mount_sub = f"DreamAVApiGuardHiveMount_{pid}"
    mount_block = f"DreamAVApiGuardHiveBlock_{pid}"
    hive_dir = Path(tempfile.mkdtemp(prefix="dreamav_hive_"))
    hive_a = hive_dir / "a.hiv"
    hive_b = hive_dir / "b.hiv"
    hive_block = hive_dir / "block.hiv"
    mounted = False
    try:
        handle = _reg_create_key(HKEY_CURRENT_USER, key_sub)
        _reg_close_key(handle)
        rc = _reg_save_key(HKEY_CURRENT_USER, key_sub, str(hive_a))
        assert rc == ERROR_SUCCESS, f"baseline RegSaveKeyW failed: {rc}"

        rules = [
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": rf"HKCU\{key_sub}", "value": "*",
             "operations": ["save_key"]},
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": rf"HKLM\{mount_sub}", "value": "*",
             "operations": ["load_key"]},
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": r"\Registry\Machine*", "value": "",
             "operations": ["unload_key"]},
        ]
        status = client.set_rules(rules)
        assert status["registry_rule_count"] == 3

        rc = _reg_save_key(HKEY_CURRENT_USER, key_sub, str(hive_b))
        assert rc == ERROR_SUCCESS, f"monitored RegSaveKeyW failed: {rc}"
        events = _drain(client)
        save_events = [e for e in events if e["type"] == "registry"
                       and "save_key" in e["operation_names"]]
        assert len(save_events) == 1, events
        save_event = save_events[0]
        assert save_event["action"] == "monitor"
        assert save_event["blocked"] is False
        assert "would_block" not in save_event["flag_names"]
        assert "DreamAVApiGuardHive_" in save_event["target"]
        assert "b.hiv" in save_event["extra"].lower()
        assert save_event["caller_pid"] == os.getpid()

        client.clear_events()
        rc = _reg_load_key(mount_sub, str(hive_a))
        assert rc == ERROR_SUCCESS, f"monitored RegLoadKeyW failed: {rc}"
        mounted = True
        events = _drain(client)
        load_events = [e for e in events if e["type"] == "registry"
                       and "load_key" in e["operation_names"]]
        assert len(load_events) == 1, events
        load_event = load_events[0]
        assert load_event["action"] == "monitor"
        assert mount_sub.lower() in load_event["target"].lower()
        assert "a.hiv" in load_event["extra"].lower()
        assert load_event["caller_pid"] == os.getpid()

        client.clear_events()
        rc = _reg_unload_key(mount_sub)
        assert rc == ERROR_SUCCESS, f"monitored RegUnLoadKeyW failed: {rc}"
        mounted = False
        events = _drain(client)
        unload_events = [e for e in events if e["type"] == "registry"
                         and "unload_key" in e["operation_names"]]
        assert len(unload_events) == 1, events
        assert unload_events[0]["action"] == "monitor"

        client.set_rules([
            {"type": "registry", "action": "block", "caller": "*",
             "target": rf"HKCU\{key_sub}", "value": "*",
             "operations": ["save_key"]},
            {"type": "registry", "action": "block", "caller": "*",
             "target": rf"HKLM\{mount_block}", "value": "*",
             "operations": ["load_key"]},
        ])
        client.set_mode("block")
        client.clear_events()
        rc_save = _reg_save_key(HKEY_CURRENT_USER, key_sub, str(hive_block))
        rc_load = _reg_load_key(mount_block, str(hive_a))
        assert rc_save == ERROR_ACCESS_DENIED, f"blocked RegSaveKeyW rc={rc_save}"
        assert rc_load == ERROR_ACCESS_DENIED, f"blocked RegLoadKeyW rc={rc_load}"
        events = _drain(client)
        blocked_save = [e for e in events if e["type"] == "registry"
                        and "save_key" in e["operation_names"] and e["blocked"]]
        blocked_load = [e for e in events if e["type"] == "registry"
                        and "load_key" in e["operation_names"] and e["blocked"]]
        assert len(blocked_save) == 1 and len(blocked_load) == 1, events
        assert blocked_save[0]["result_status_hex"] == "0xC0000022"
        assert blocked_load[0]["result_status_hex"] == "0xC0000022"
        assert "block.hiv" in blocked_save[0]["extra"].lower()
        # NtSaveKey opens its destination handle before the pre-notify callback;
        # a blocked save may leave an empty placeholder but must write no hive data.
        if hive_block.exists():
            assert hive_block.stat().st_size == 0
        status = client.status()
        assert status["registry_checks"] >= 5
        assert status["registry_blocked"] >= 2
    finally:
        if mounted:
            try:
                _reg_unload_key(mount_sub)
            except Exception:
                pass
        try:
            _reg_unload_key(mount_block)
        except Exception:
            pass
        _advapi32.RegDeleteTreeW(HKEY_CURRENT_USER, key_sub)
        shutil.rmtree(hive_dir, ignore_errors=True)


def test_live_registry_hive_replace_monitor_and_block(client):
    """1.5.0: real RegReplaceKey kernel hook monitor/block on a private test hive."""
    assert _enable_privilege("SeBackupPrivilege"), "SeBackupPrivilege unavailable"
    assert _enable_privilege("SeRestorePrivilege"), "SeRestorePrivilege unavailable"
    pid = os.getpid()
    key_sub = rf"Software\DreamAVApiGuardReplace_{pid}"
    mount_sub = f"DreamAVApiGuardReplaceMount_{pid}"
    hive_dir = Path(tempfile.mkdtemp(prefix="dreamav_replace_"))
    hive_a = hive_dir / "a.hiv"
    hive_b = hive_dir / "b.hiv"
    hive_c = hive_dir / "c.hiv"
    hive_d = hive_dir / "d.hiv"
    backup = hive_dir / "backup.hiv"
    backup_block = hive_dir / "backup_block.hiv"
    mounted = False
    try:
        handle = _reg_create_key(HKEY_CURRENT_USER, key_sub)
        _reg_close_key(handle)
        for hive_file in (hive_a, hive_b, hive_c, hive_d):
            assert _reg_save_key(HKEY_CURRENT_USER, key_sub, str(hive_file)) == ERROR_SUCCESS

        assert _reg_load_key(mount_sub, str(hive_a)) == ERROR_SUCCESS
        mounted = True
        client.set_rules([
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": rf"HKLM\{mount_sub}", "value": "*",
             "operations": ["replace_key"]},
        ])
        client.clear_events()
        rc = _reg_replace_key(mount_sub, str(hive_b), str(backup))
        assert rc == ERROR_SUCCESS, f"monitored RegReplaceKeyW failed: {rc}"
        events = _drain(client)
        replace_events = [e for e in events if e["type"] == "registry"
                          and "replace_key" in e["operation_names"]]
        assert len(replace_events) == 1, events
        replace_event = replace_events[0]
        assert replace_event["action"] == "monitor"
        assert replace_event["caller_pid"] == os.getpid()
        assert mount_sub.lower() in replace_event["target"].lower()
        assert "b.hiv" in replace_event["extra"].lower()
        assert backup.exists() and backup.stat().st_size > 0

        assert _reg_unload_key(mount_sub) == ERROR_SUCCESS
        mounted = False

        client.set_rules([
            {"type": "registry", "action": "block", "caller": "*",
             "target": rf"HKLM\{mount_sub}", "value": "*",
             "operations": ["replace_key"]},
        ])
        client.set_mode("block")
        client.clear_events()
        assert _reg_load_key(mount_sub, str(hive_c)) == ERROR_SUCCESS
        mounted = True
        rc = _reg_replace_key(mount_sub, str(hive_d), str(backup_block))
        assert rc == ERROR_ACCESS_DENIED, f"blocked RegReplaceKeyW rc={rc}"
        events = _drain(client)
        blocked = [e for e in events if e["type"] == "registry"
                   and "replace_key" in e["operation_names"] and e["blocked"]]
        assert len(blocked) == 1, events
        assert blocked[0]["result_status_hex"] == "0xC0000022"
        assert "d.hiv" in blocked[0]["extra"].lower()
        assert _reg_unload_key(mount_sub) == ERROR_SUCCESS
        mounted = False
    finally:
        if mounted:
            try:
                _reg_unload_key(mount_sub)
            except Exception:
                pass
        _advapi32.RegDeleteTreeW(HKEY_CURRENT_USER, key_sub)
        shutil.rmtree(hive_dir, ignore_errors=True)


def test_live_registry_rename_and_restore_extra_fields(client):
    """1.5.0: RegRenameKey reports NewName; RegRestoreKey resolves the hive path."""
    assert _enable_privilege("SeBackupPrivilege"), "SeBackupPrivilege unavailable"
    assert _enable_privilege("SeRestorePrivilege"), "SeRestorePrivilege unavailable"
    pid = os.getpid()
    rename_parent = rf"Software\DreamAVApiGuardRename_{pid}"
    old_sub = rf"{rename_parent}\OldKey"
    new_leaf = "NewKey"
    new_sub = rf"{rename_parent}\{new_leaf}"
    restore_sub = rf"Software\DreamAVApiGuardRestore_{pid}"
    hive_dir = Path(tempfile.mkdtemp(prefix="dreamav_rename_restore_"))
    restore_hive = hive_dir / "restore.hiv"
    try:
        handle = _reg_create_key(HKEY_CURRENT_USER, old_sub)
        _reg_close_key(handle)
        handle = _reg_create_key(HKEY_CURRENT_USER, restore_sub)
        _reg_close_key(handle)
        assert _reg_save_key(HKEY_CURRENT_USER, restore_sub,
                             str(restore_hive)) == ERROR_SUCCESS

        client.set_rules([
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": rf"HKCU\{old_sub}", "value": "*",
             "operations": ["rename_key"]},
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": rf"HKCU\{restore_sub}", "value": "*",
             "operations": ["restore"]},
        ])
        client.clear_events()

        rc = _reg_rename_key(HKEY_CURRENT_USER, old_sub, new_leaf)
        assert rc == ERROR_SUCCESS, f"monitored RegRenameKeyW failed: {rc}"
        events = _drain(client)
        rename_events = [e for e in events if e["type"] == "registry"
                         and "rename_key" in e["operation_names"]]
        assert len(rename_events) == 1, events
        rename_event = rename_events[0]
        assert rename_event["action"] == "monitor"
        assert old_sub.lower() in rename_event["target"].lower()
        assert rename_event["extra"] == new_leaf
        assert rename_event["caller_pid"] == os.getpid()

        rc = _reg_restore_key(HKEY_CURRENT_USER, restore_sub, str(restore_hive))
        assert rc == ERROR_SUCCESS, f"monitored RegRestoreKeyW failed: {rc}"
        events = _drain(client)
        restore_events = [e for e in events if e["type"] == "registry"
                          and "restore" in e["operation_names"]]
        assert len(restore_events) == 1, events
        restore_event = restore_events[0]
        assert restore_event["action"] == "monitor"
        assert restore_sub.lower() in restore_event["target"].lower()
        assert "restore.hiv" in restore_event["extra"].lower()
        assert restore_event["caller_pid"] == os.getpid()
    finally:
        for sub in (old_sub, new_sub, restore_sub):
            _advapi32.RegDeleteTreeW(HKEY_CURRENT_USER, sub)
        _advapi32.RegDeleteTreeW(HKEY_CURRENT_USER, rename_parent)
        shutil.rmtree(hive_dir, ignore_errors=True)


def test_live_registry_query_enumerate_monitor_and_block(client):
    """1.6.0: opt-in RegNtPreQueryKey/QueryValueKey/EnumerateKey/ValueKey hooks."""
    pid = os.getpid()
    key_sub = rf"Software\DreamAVApiGuardQuery_{pid}"
    key_path = rf"HKCU\{key_sub}"
    key_handle = _reg_create_key(HKEY_CURRENT_USER, key_sub)
    _reg_close_key(key_handle)
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_sub, 0, winreg.KEY_ALL_ACCESS) as key:
        winreg.SetValueEx(key, "QueryValue", 0, winreg.REG_SZ, "secret")
        winreg.SetValueEx(key, "OtherValue", 0, winreg.REG_SZ, "allowed")
        with winreg.CreateKeyEx(key, "ChildKey", 0, winreg.KEY_ALL_ACCESS):
            pass
    try:
        # A write-only "all" rule must NOT capture registry reads (0x7FF is
        # write/lifecycle only); query hooks stay opt-in via explicit bits.
        client.set_rules([{
            "type": "registry", "action": "monitor", "caller": "*",
            "target": key_path, "value": "*", "operations": ["all"],
        }])
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_sub, 0, winreg.KEY_READ) as key:
            assert winreg.QueryValueEx(key, "QueryValue")[0] == "secret"
            winreg.QueryInfoKey(key)
            winreg.EnumKey(key, 0)
            winreg.EnumValue(key, 0)
        events = _drain(client)
        assert not any(
            e["type"] == "registry" and key_sub.lower() in e["target"].lower()
            for e in events), events

        rules = [
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": key_path, "value": "*", "operations": ["query_key"]},
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": key_path, "value": "QueryValue",
             "operations": ["query_value"]},
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": key_path, "value": "*", "operations": ["enumerate_key"]},
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": key_path, "value": "*", "operations": ["enumerate_value"]},
        ]
        status = client.set_rules(rules)
        assert status["registry_rule_count"] == 4
        client.clear_events()

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_sub, 0, winreg.KEY_READ) as key:
            assert winreg.QueryValueEx(key, "QueryValue")[0] == "secret"
            assert winreg.QueryValueEx(key, "OtherValue")[0] == "allowed"
            winreg.QueryInfoKey(key)
            assert winreg.EnumKey(key, 0) == "ChildKey"
            winreg.EnumValue(key, 0)
        events = _drain(client)
        for op_name, extra in (
            ("query_key", ""), ("query_value", "QueryValue"),
            ("enumerate_key", ""), ("enumerate_value", ""),
        ):
            matches = [
                e for e in events
                if e["type"] == "registry" and op_name in e["operation_names"]
                and key_sub.lower() in e["target"].lower()
            ]
            assert matches, (op_name, events)
            event = matches[0]
            assert event["action"] == "monitor"
            assert event["blocked"] is False
            assert "would_block" not in event["flag_names"]
            assert event["caller_pid"] == pid
            assert event["extra"] == extra, (op_name, event)
        status = client.status()
        assert status["registry_checks"] >= 4

        # Block mode: each read operation is denied independently.  Python's
        # winreg.EnumValue also calls RegQueryInfoKey internally, so blocking
        # query_key and enumerate_value together would deny the helper before
        # it ever reaches RegEnumValue; isolate each block rule instead.
        block_cases = [
            ("query_key", {"value": "*"}, lambda key: winreg.QueryInfoKey(key)),
            ("query_value", {"value": "QueryValue"},
             lambda key: winreg.QueryValueEx(key, "QueryValue")),
            ("enumerate_key", {"value": "*"}, lambda key: winreg.EnumKey(key, 0)),
            ("enumerate_value", {"value": "*"}, lambda key: winreg.EnumValue(key, 0)),
        ]
        for op_name, extra_rule, action in block_cases:
            client.set_rules([{
                "type": "registry", "action": "block", "caller": "*",
                "target": key_path, "operations": [op_name], **extra_rule,
            }])
            client.set_mode("block")
            client.clear_events()
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_sub, 0,
                                winreg.KEY_READ) as key:
                with pytest.raises(PermissionError) as denied:
                    action(key)
                assert denied.value.winerror == 5
                if op_name == "query_value":
                    # Other value names are not matched and remain readable.
                    assert winreg.QueryValueEx(key, "OtherValue")[0] == "allowed"
            events = _drain(client)
            blocked = [
                e for e in events
                if e["type"] == "registry" and op_name in e["operation_names"]
                and e["blocked"] and key_sub.lower() in e["target"].lower()
            ]
            assert blocked, (op_name, events)
            assert blocked[0]["result_status_hex"] == "0xC0000022"
        status = client.status()
        assert status["registry_blocked"] >= 4
    finally:
        _advapi32.RegDeleteTreeW(HKEY_CURRENT_USER, key_sub)


def test_live_registry_170_open_metadata_security_monitor_and_block(client):
    """1.7.0: RegNtPreOpenKey/OpenKeyEx/SetInformationKey/QueryKeySecurity hooks."""
    pid = os.getpid()
    key_sub = rf"Software\DreamAVApiGuardMeta_{pid}"
    key_path = rf"HKCU\{key_sub}"
    handle = _reg_create_key(HKEY_CURRENT_USER, key_sub)
    assert _reg_set_key_write_time(handle) == 0
    _reg_close_key(handle)
    try:
        # "all" remains 0x7FF: it must not capture open/metadata/security hooks.
        client.set_rules([{
            "type": "registry", "action": "monitor", "caller": "*",
            "target": key_path, "value": "*", "operations": ["all"],
        }])
        handle = _reg_open_key(HKEY_CURRENT_USER, key_sub)
        assert _reg_set_key_write_time(handle) == 0
        assert _reg_get_key_security(handle) == 0
        _reg_close_key(handle)
        events = _drain(client)
        assert not any(
            e["type"] == "registry" and key_sub.lower() in e["target"].lower()
            for e in events), events

        rules = [
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": key_path, "value": "*", "operations": ["open_key"]},
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": key_path, "value": "*",
             "operations": ["set_information_key"]},
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": key_path, "value": "*", "operations": ["query_security"]},
        ]
        status = client.set_rules(rules)
        assert status["registry_rule_count"] == 3
        client.clear_events()

        # Both RegOpenKeyW and RegOpenKeyExW routes must surface open_key.
        rc, legacy = _reg_open_key_legacy_raw(HKEY_CURRENT_USER, key_sub)
        assert rc == ERROR_SUCCESS
        if legacy:
            _reg_close_key(legacy)
        legacy_events = _drain(client)
        legacy_open = [
            e for e in legacy_events if e["type"] == "registry"
            and "open_key" in e["operation_names"]
            and key_sub.lower() in e["target"].lower()
        ]
        assert legacy_open, legacy_events

        handle = _reg_open_key(HKEY_CURRENT_USER, key_sub)
        ex_events = _drain(client)
        ex_open = [
            e for e in ex_events if e["type"] == "registry"
            and "open_key" in e["operation_names"]
            and key_sub.lower() in e["target"].lower()
        ]
        assert ex_open, ex_events
        assert ex_open[0]["original_access"] == KEY_ALL_ACCESS
        assert ex_open[0]["applied_access"] == KEY_ALL_ACCESS
        assert ex_open[0]["blocked"] is False

        assert _reg_set_key_write_time(handle) == 0
        assert _reg_get_key_security(handle) == 0
        _reg_close_key(handle)
        events = _drain(client)
        for op_name in ("set_information_key", "query_security"):
            matches = [
                e for e in events
                if e["type"] == "registry" and op_name in e["operation_names"]
                and key_sub.lower() in e["target"].lower()
            ]
            assert matches, (op_name, events)
            event = matches[0]
            assert event["action"] == "monitor" and event["blocked"] is False
            assert "would_block" not in event["flag_names"]
            assert event["caller_pid"] == pid
            assert event["extra"] == ""
            assert event["original_access"] == 0
            assert event["applied_access"] == 0

        # Block open_key: desired access is reported, applied becomes 0.
        client.set_rules([{
            "type": "registry", "action": "block", "caller": "*",
            "target": key_path, "value": "*", "operations": ["open_key"],
        }])
        client.set_mode("block")
        client.clear_events()
        rc = _reg_open_key_ex_raw(HKEY_CURRENT_USER, key_sub, KEY_READ)
        assert rc == ERROR_ACCESS_DENIED
        events = _drain(client)
        blocked = [
            e for e in events if e["type"] == "registry"
            and "open_key" in e["operation_names"] and e["blocked"]
            and key_sub.lower() in e["target"].lower()
        ]
        assert blocked, events
        assert blocked[0]["original_access"] == KEY_READ
        assert blocked[0]["applied_access"] == 0
        assert blocked[0]["result_status_hex"] == "0xC0000022"

        # Block NtSetInformationKey: open before the rule, then metadata write fails.
        client.set_mode("monitor")
        client.set_rules([])
        handle = _reg_open_key(HKEY_CURRENT_USER, key_sub)
        client.set_rules([{
            "type": "registry", "action": "block", "caller": "*",
            "target": key_path, "value": "*",
            "operations": ["set_information_key"],
        }])
        client.set_mode("block")
        client.clear_events()
        assert _reg_set_key_write_time(handle) == STATUS_ACCESS_DENIED_CODE
        _reg_close_key(handle)
        events = _drain(client)
        blocked = [
            e for e in events if e["type"] == "registry"
            and "set_information_key" in e["operation_names"] and e["blocked"]
            and key_sub.lower() in e["target"].lower()
        ]
        assert blocked, events
        assert blocked[0]["result_status_hex"] == "0xC0000022"

        # Block NtQueryKeySecurity: security-descriptor read fails.
        handle = _reg_open_key(HKEY_CURRENT_USER, key_sub)
        client.set_rules([{
            "type": "registry", "action": "block", "caller": "*",
            "target": key_path, "value": "*", "operations": ["query_security"],
        }])
        client.clear_events()
        assert _reg_get_key_security(handle) == ERROR_ACCESS_DENIED
        _reg_close_key(handle)
        events = _drain(client)
        blocked = [
            e for e in events if e["type"] == "registry"
            and "query_security" in e["operation_names"] and e["blocked"]
            and key_sub.lower() in e["target"].lower()
        ]
        assert blocked, events
        assert blocked[0]["result_status_hex"] == "0xC0000022"
    finally:
        try:
            client.set_mode("monitor")
            client.set_rules([])
        except Exception:
            pass
        _advapi32.RegDeleteTreeW(HKEY_CURRENT_USER, key_sub)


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


def test_live_kernel_image_hook_monitor_only(client):
    temp_dir = Path(tempfile.mkdtemp(prefix="DreamAVApigLiveImage_"))
    dll_name = f"DreamAVApigLiveImage_{os.getpid()}.dll"
    dll_path = temp_dir / dll_name
    shutil.copyfile(Path(os.environ.get("SystemRoot", r"C:\Windows"))
                    / "System32" / "version.dll", dll_path)
    try:
        invalid = {"type": "kernel_image", "action": "block", "caller": "*",
                   "target": f"*{dll_name}", "value": "user", "operations": ["load"]}
        with pytest.raises((ValueError, ag.ApiGuardError)):
            client.set_rules([invalid])
        rule = {"type": "kernel_image", "action": "monitor", "caller": "*python.exe",
                "target": f"*{dll_name}", "value": "user", "operations": ["load"]}
        status = client.set_rules([rule])
        assert status["rule_count"] == 1
        stored = client.get_rules()
        assert stored["count"] == 1
        assert stored["rules"][0]["type"] == "kernel_image"
        assert stored["rules"][0]["operation_names"] == ["load"]
        client.clear_events()

        module = ctypes.WinDLL(str(dll_path))
        events = _drain(client)
        matches = [e for e in events
                   if e["type"] == "kernel_image" and dll_name.lower() in e["target"].lower()]
        assert len(matches) == 1, events
        event = matches[0]
        assert event["action"] == "monitor"
        assert event["operation_names"] == ["load"]
        assert event["blocked"] is False
        assert event["caller_pid"] == os.getpid()
        assert event["target_pid"] == os.getpid()
        assert event["extra"] == "user"
        assert event["target"].lower().endswith(dll_name.lower())
        status = client.status()
        assert status["rule_generation"] >= 1
        del module
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_live_thread_create_hook_remote_thread(client):
    child = _spawn_ping_child()
    try:
        invalid = {"type": "thread_create", "action": "block",
                   "caller": "*python.exe", "target": "cmd.exe", "operations": ["create"]}
        with pytest.raises((ValueError, ag.ApiGuardError)):
            client.set_rules([invalid])
        rule = {"type": "thread_create", "action": "monitor",
                "caller": "*python.exe", "target": "cmd.exe", "operations": ["create"]}
        status = client.set_rules([rule])
        assert status["rule_count"] == 1
        stored = client.get_rules()
        assert stored["count"] == 1
        assert stored["rules"][0]["type"] == "thread_create"
        assert stored["rules"][0]["operation_names"] == ["create"]
        client.clear_events()

        process = _kernel32.OpenProcess(
            0x0002 | 0x0400 | SYNCHRONIZE, False, child.pid)  # CREATE_THREAD|QUERY_INFO
        assert process, ctypes.FormatError(ctypes.get_last_error())
        try:
            kernel32 = _kernel32.GetModuleHandleW("kernel32.dll")
            sleep_address = _kernel32.GetProcAddress(kernel32, b"Sleep")
            assert sleep_address
            thread_id = wintypes.DWORD()
            thread = _kernel32.CreateRemoteThread(
                wintypes.HANDLE(process), None, 0, ctypes.c_void_p(sleep_address),
                ctypes.c_void_p(500), 0, ctypes.byref(thread_id))
            assert thread, ctypes.FormatError(ctypes.get_last_error())
            time.sleep(0.15)
            events = _drain(client)
            matches = [e for e in events
                       if e["type"] == "thread_create" and e["target_pid"] == child.pid]
            assert len(matches) == 1, events
            event = matches[0]
            assert event["action"] == "monitor"
            assert event["operation_names"] == ["create"]
            assert event["blocked"] is False
            assert event["caller_pid"] == os.getpid()
            assert event["extra"] == str(thread_id.value)
            assert event["target"].lower().endswith("cmd.exe")
            _kernel32.CloseHandle(thread)
        finally:
            _kernel32.CloseHandle(process)
    finally:
        _kill_helper(child)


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
        assert status["callback_mask"] == ag.CB_ALL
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
        # 1.8.0 shared 512-rule pool with a 480-rule per-tenant limit and 32 slots
        # reserved for the other owner.  3 system + 480 partner = 483 fits;
        # 481 partner is denied by the per-owner cap without touching state.
        system.set_rules([sys_rule] + [
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": rf"HKCU\Software\DreamAVApiGuardCap{i}",
             "operations": ["set_value"]} for i in range(2)])
        partner.set_rules([
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": rf"HKCU\Software\DreamAVApiGuardP{i}",
             "operations": ["set_value"]} for i in range(ag.MAX_OWNER_RULES)])
        assert system.status(owner_id=None)["rule_count"] == 3
        assert partner.get_rules()["count"] == ag.MAX_OWNER_RULES
        with pytest.raises(ag.ApiGuardError):
            partner.set_rules([
                {"type": "registry", "action": "monitor", "caller": "*",
                 "target": rf"HKCU\Software\DreamAVApiGuardQ{i}",
                 "operations": ["set_value"]} for i in range(ag.MAX_OWNER_RULES + 1)])
        assert system.get_rules()["count"] == 3
        assert partner.get_rules()["count"] == ag.MAX_OWNER_RULES
        # Total-pool exhaustion: 33 system + 479 partner = 512 fits; one more
        # rule on either tenant exceeds the shared pool and is rejected.
        partner.set_rules([
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": rf"HKCU\Software\DreamAVApiGuardR{i}",
             "operations": ["set_value"]} for i in range(ag.MAX_OWNER_RULES - 1)])
        system.set_rules([sys_rule] + [
            {"type": "registry", "action": "monitor", "caller": "*",
             "target": rf"HKCU\Software\DreamAVApiGuardCap{i}",
             "operations": ["set_value"]} for i in range(32)])
        assert system.get_rules()["count"] == 33
        assert partner.get_rules()["count"] == ag.MAX_OWNER_RULES - 1
        assert system.status(owner_id=None)["rule_count"] == ag.MAX_RULES
        with pytest.raises(ag.ApiGuardError):
            partner.set_rules([
                {"type": "registry", "action": "monitor", "caller": "*",
                 "target": rf"HKCU\Software\DreamAVApiGuardS{i}",
                 "operations": ["set_value"]} for i in range(ag.MAX_OWNER_RULES)])
        with pytest.raises(ag.ApiGuardError):
            system.set_rules([sys_rule] + [
                {"type": "registry", "action": "monitor", "caller": "*",
                 "target": rf"HKCU\Software\DreamAVApiGuardCap{i}",
                 "operations": ["set_value"]} for i in range(33)])
        assert system.get_rules()["count"] == 33
        assert partner.get_rules()["count"] == ag.MAX_OWNER_RULES - 1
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
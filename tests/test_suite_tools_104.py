"""Rust 化回归：1.00-1.03 批次 12 个只读体检小工具全部优先走 Rust 引擎。"""
from __future__ import annotations

from dreamav import rust_core
from dreamav.scan import (
    clock_sync_audit,
    connection_audit,
    eventlog_audit,
    exploit_mitigation_audit,
    installer_update_audit,
    local_account_audit,
    platform_security_audit,
    print_security_audit,
    recovery_readiness_audit,
    tls_security_audit,
    usb_storage_audit,
    wifi_security_audit,
)

_RUST_TOOLS = {
    "clock_sync", "platform_security", "usb_storage", "local_account",
    "connection_audit", "eventlog", "tls_security", "print_security",
    "recovery_readiness", "wifi_security", "installer_update", "exploit_mitigation",
    "path_env_audit", "service_audit", "port_exposure", "defender_audit",
    "uninstall_leftover", "disk_health", "cert_health",
    "rdp_security_audit", "office_macro_audit",
    "credential_security_audit", "app_control_audit",
    "uac_security_audit", "smb_protocol_audit",
    "firewall_profile_audit", "remote_access_audit",
    "netlogon_ldap_audit", "powershell_policy_audit",
    "attack_surface_audit", "winlogon_integrity_audit",
    "crash_doctor_audit", "smartscreen_audit",
    "name_resolution_audit", "network_discovery_audit",
    "ifeo_security_audit", "proxy_security_audit",
    "script_host_audit", "autorun_policy_audit",
}


def _clock_snapshot():
    return {
        "ok": True, "w32time_present": True, "parameters_present": True, "start": 3,
        "type": "Ntp", "ntp_server": "time.windows.com,0x9 time.windows.com,0x9 bad server!",
        "timezone_key_name": "China Standard Time", "standard_name": "@tzres.dll,-10",
        "daylight_disabled": 1, "max_pos_phase_correction": 3600,
        "max_neg_phase_correction": 3600, "warnings": ["w1", "", "w2"],
    }


def _platform_snapshot():
    return {
        "ok": True, "secure_boot_enabled": 0, "vbs_enabled": 0, "hvci_enabled": 0,
        "credential_guard_enabled": 1, "lsa_ppl": 0, "manufacturer": "Test",
        "product": "Board", "bios_version": "1.0", "bios_date": "2026-01-01", "warnings": [],
    }


def _usb_snapshot():
    return {
        "ok": True,
        "devices": [
            {"class_key": "Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.0", "serial": "A1",
             "friendly_name": "USB Disk", "service": "USBSTOR"},
            {"class_key": "Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.0", "serial": "a1",
             "friendly_name": "dup"},
            {"class_key": "Disk&Ven_Bad&Prod_X", "serial": "B2", "service": "EvilSvc"},
        ],
        "write_protect_present": True, "write_protect": 0,
        "removable_policies": {"Deny_Write": 1, "Deny_All": 0},
        "nodrive_type_autorun": 1, "no_autorun": 1,
    }


def _local_account_snapshot():
    return {
        "ok": True,
        "users": [
            {"Name": "Administrator", "SID": "S-1-5-21-1-500", "Enabled": True,
             "PasswordRequired": True},
            {"Name": "Guest", "SID": "S-1-5-21-1-501", "Enabled": True},
            {"Name": "alice", "SID": "S-1-5-21-1-1001", "Enabled": True,
             "PasswordRequired": False},
            {"Name": "DefaultAccount", "SID": "S-1-5-21-1-503", "Enabled": True,
             "PasswordRequired": False},
            {"Name": "Administrator", "SID": "S-1-5-21-1-1002", "Enabled": True,
             "PasswordRequired": True},
        ],
        "admin_members": [{"Name": "Administrator", "SID": "S-1-5-21-1-500"},
                          {"Name": "alice", "SID": "S-1-5-21-1-1001"}],
        "warnings": ["warn"],
    }


def _connection_snapshot():
    return {
        "ok": True,
        "connections": [
            {"proto": "tcp", "local_address": "127.0.0.1", "local_port": 5000,
             "remote_address": "127.0.0.1", "remote_port": 5001, "pid": 10},
            {"proto": "tcp", "local_address": "10.0.0.5", "local_port": 5000,
             "remote_address": "8.8.8.8", "remote_port": 443, "pid": 20},
            {"proto": "tcp", "local_address": "10.0.0.5", "local_port": 5001,
             "remote_address": "[::1]", "remote_port": 80, "pid": 20},
            {"proto": "udp", "local_address": "1.2.3.4", "local_port": 53,
             "remote_address": "8.8.8.8", "remote_port": 53, "pid": 20},
            {"proto": "tcp", "local_address": "10.0.0.5", "local_port": 5002,
             "remote_address": "1.1.1.1", "remote_port": 0, "pid": 20},
            {"proto": "tcp", "local_address": "10.0.0.5", "local_port": 5000,
             "remote_address": "8.8.8.8", "remote_port": 443, "pid": 20},
        ],
        "paths": {20: r"C:\Users\Alice\Downloads\dropper.exe"},
        "env": {"USERPROFILE": r"C:\Users\Alice", "LOCALAPPDATA": r"C:\Users\Alice\AppData\Local",
                "SYSTEMROOT": r"C:\Windows", "PUBLIC": r"C:\Users\Public",
                "TEMP": r"C:\Users\Alice\AppData\Local\Temp"},
    }


def _eventlog_snapshot():
    return {
        "ok": True, "service_present": True, "service_start": 2,
        "logs": [
            {"name": "Application", "enabled": True, "max_size": 20 * 1024 * 1024,
             "file_size": 1024, "record_count": 10, "mode": "Circular"},
            {"name": "System", "enabled": False, "max_size": 1024 * 1024},
            {"name": "Security", "enabled": True, "max_size": 4 * 1024 * 1024},
        ],
        "cleared_events": [
            {"log": "Security", "id": 1102, "time": "2026-12-31T10:00:00"},
            {"log": "System", "id": 104, "time": "2026-12-30T10:00:00"},
        ],
        "warnings": ["warn。。dedup"],
    }


def _tls_snapshot():
    return {
        "ok": True,
        "protocols": [
            {"protocol": "SSL 3.0", "name": "SSL 3.0", "side": "client", "enabled": 1,
             "disabled_by_default": 0},
            {"protocol": "TLS 1.2", "side": "server", "enabled": 0},
            {"protocol": "TLS 1.3", "side": "client", "enabled": "bad"},
        ],
        "dotnet": [
            {"view": "64", "runtime": "v4.0.30319", "sch_use_strong_crypto": 0,
             "system_default_tls_versions": 1},
            {"view": "32", "runtime": "v2.0.50727", "sch_use_strong_crypto": 1,
             "system_default_tls_versions": 1},
        ],
        "protocols_present": True,
        "warnings": ["w"],
    }


def _print_snapshot():
    return {
        "ok": True, "spooler_present": True, "spooler_start": 2,
        "rpc_privacy_enabled": 0, "restrict_driver_installation_to_admins": 0,
        "no_warning_no_elevation_on_install": 1, "update_prompt_settings": 1,
        "disable_web_pnp_download": 0, "warnings": [],
    }


def _recovery_snapshot():
    return {
        "ok": True, "vss_present": True, "vss_start": 4, "swprv_present": True,
        "swprv_start": 3, "system_restore_disable_sr": 1, "policy_disable_sr": 0,
        "policy_disable_config": 1, "winre_reagent_present": False,
        "winre_wim_present": True, "warnings": ["warn"],
    }


def _wifi_snapshot():
    return {
        "ok": True, "truncated": False, "file_count": 4,
        "profiles": [
            {"ssid": "OpenCafe", "authentication": "open", "encryption": "none",
             "connection_mode": "auto", "use_one_x": False},
            {"ssid": "OpenCafe", "authentication": "open", "encryption": "none",
             "connection_mode": "auto", "use_one_x": False},
            {"ssid": "OldWEP", "authentication": "WEP", "encryption": "WEP",
             "connection_mode": "manual"},
            {"ssid": "Home", "authentication": "WPA2-Personal", "encryption": "AES",
             "connection_mode": "auto"},
        ],
        "warnings": ["warn"],
    }


def _installer_snapshot():
    return {
        "ok": True, "hklm_installer_present": True, "hkcu_installer_present": True,
        "always_install_elevated_hklm": 0, "always_install_elevated_hkcu": 0,
        "enable_user_control": 0, "wu_policy_present": True, "au_policy_present": True,
        "wu_server": "https://svc:secret@wsus.corp.local:8531/SimpleAuthWebService",
        "wu_status_server": "http://wsus.corp.local:8531/status",
        "use_wu_server": 1, "disable_wu_access": 0, "no_auto_update": 1,
        "do_not_connect_internet_locations": 1, "au_options": 4,
        "warnings": [],
    }


def _exploit_snapshot():
    return {
        "ok": True, "available": True,
        "items": [{"key": "dep", "state": "off"}, {"Key": "sehop", "Value": "Disabled"},
                  {"key": "cfg", "state": "on"}, {"key": "unknown", "state": "weird"}],
        "warnings": ["w"],
    }


def test_rust_core_advertises_readonly_tools_engine() -> None:
    assert rust_core.tools_available() is True
    info = rust_core.tools_info(refresh=True)
    assert info["engine"] == "rust" and info["backend"] == "rust"
    assert info["read_only"] is True
    assert set(info["tools"]) == _RUST_TOOLS
    assert info["tool_count"] == 39
    assert "tools.analyze" in info["ops"]
    status = rust_core.status()
    assert status["available"] is True and status["tools"]["backend"] == "rust"


def test_all_twelve_analyze_entries_delegate_to_rust(monkeypatch) -> None:
    sentinel = {"__rust_sentinel__": True}
    calls = []

    def fake(tool, snapshot):
        calls.append((tool, isinstance(snapshot, dict)))
        return dict(sentinel)

    monkeypatch.setattr(rust_core, "tool_analyze", fake)
    entries = [
        ("clock_sync", lambda: clock_sync_audit.analyze_clock_sync({})),
        ("platform_security", lambda: platform_security_audit.analyze_platform_security({})),
        ("usb_storage", lambda: usb_storage_audit.analyze_usb_storage({})),
        ("local_account", lambda: local_account_audit.analyze_local_accounts({})),
        ("connection_audit", lambda: connection_audit.analyze_connections([], env={})),
        ("eventlog", lambda: eventlog_audit.analyze_eventlog_audit({})),
        ("tls_security", lambda: tls_security_audit.analyze_tls_security({})),
        ("print_security", lambda: print_security_audit.analyze_print_security({})),
        ("recovery_readiness", lambda: recovery_readiness_audit.analyze_recovery_readiness({})),
        ("wifi_security", lambda: wifi_security_audit.analyze_wifi_security({})),
        ("installer_update", lambda: installer_update_audit.analyze_installer_update({})),
        ("exploit_mitigation", lambda: exploit_mitigation_audit.analyze_exploit_mitigations({})),
    ]
    for name, call in entries:
        result = call()
        assert result == sentinel, name
        assert calls[-1] == (name, True), name
    assert [c[0] for c in calls] == [e[0] for e in entries]


def test_rust_and_python_fallback_results_are_identical(monkeypatch) -> None:
    # 1) 先走真实 Rust 结果。
    live = {
        "clock_sync": clock_sync_audit.analyze_clock_sync(_clock_snapshot()),
        "platform_security": platform_security_audit.analyze_platform_security(_platform_snapshot()),
        "usb_storage": usb_storage_audit.analyze_usb_storage(_usb_snapshot()),
        "local_account": local_account_audit.analyze_local_accounts(_local_account_snapshot()),
        "connection_audit": connection_audit.analyze_connections(
            _connection_snapshot()["connections"],
            path_resolver=lambda pid: _connection_snapshot()["paths"].get(pid, ""),
            env=_connection_snapshot()["env"],
        ),
        "eventlog": eventlog_audit.analyze_eventlog_audit(_eventlog_snapshot()),
        "tls_security": tls_security_audit.analyze_tls_security(_tls_snapshot()),
        "print_security": print_security_audit.analyze_print_security(_print_snapshot()),
        "recovery_readiness": recovery_readiness_audit.analyze_recovery_readiness(_recovery_snapshot()),
        "wifi_security": wifi_security_audit.analyze_wifi_security(_wifi_snapshot()),
        "installer_update": installer_update_audit.analyze_installer_update(_installer_snapshot()),
        "exploit_mitigation": exploit_mitigation_audit.analyze_exploit_mitigations(_exploit_snapshot()),
    }
    # 2) 禁用 Rust 委派，强制走 Python 回退，逐项比较。
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    py = {
        "clock_sync": clock_sync_audit.analyze_clock_sync(_clock_snapshot()),
        "platform_security": platform_security_audit.analyze_platform_security(_platform_snapshot()),
        "usb_storage": usb_storage_audit.analyze_usb_storage(_usb_snapshot()),
        "local_account": local_account_audit.analyze_local_accounts(_local_account_snapshot()),
        "connection_audit": connection_audit.analyze_connections(
            _connection_snapshot()["connections"],
            path_resolver=lambda pid: _connection_snapshot()["paths"].get(pid, ""),
            env=_connection_snapshot()["env"],
        ),
        "eventlog": eventlog_audit.analyze_eventlog_audit(_eventlog_snapshot()),
        "tls_security": tls_security_audit.analyze_tls_security(_tls_snapshot()),
        "print_security": print_security_audit.analyze_print_security(_print_snapshot()),
        "recovery_readiness": recovery_readiness_audit.analyze_recovery_readiness(_recovery_snapshot()),
        "wifi_security": wifi_security_audit.analyze_wifi_security(_wifi_snapshot()),
        "installer_update": installer_update_audit.analyze_installer_update(_installer_snapshot()),
        "exploit_mitigation": exploit_mitigation_audit.analyze_exploit_mitigations(_exploit_snapshot()),
    }
    for name in live:
        assert live[name] == py[name], f"Rust/Python mismatch: {name}\nRUST={live[name]}\nPY={py[name]}"


def test_rust_rejects_non_object_snapshots_with_same_user_message() -> None:
    # 非 dict 快照不会传入 Rust，由 Python 同语义回退返回固定错误。
    res = clock_sync_audit.analyze_clock_sync(None)  # type: ignore[arg-type]
    assert res["ok"] is False and "快照格式无效" in res["error"]
    res2 = exploit_mitigation_audit.analyze_exploit_mitigations("bad")  # type: ignore[arg-type]
    assert res2["ok"] is False and "快照格式无效" in res2["error"]

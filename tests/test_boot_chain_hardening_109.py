"""引导链/磁盘擦除防护回归（不启动驱动、不运行样本、不触发安全桌面）。"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from dreamav.api_guard import normalize_api_call
from dreamav.guard import api_rulepack as rp
from dreamav.guard import apiguard_rulepack as kernel_rp
from dreamav.guard.api_defense import ApiDefenseManager
from dreamav.guard.rules import (
    COMMAND_RULES,
    SENSITIVE_ACTION_RULES,
    match_command_rule,
    match_sensitive_command_rule,
)
from dreamav.r0 import api_guard_client as ag

PUBLIC_PAYLOAD = r"C:\Users\Public\dropper.exe"
TRUSTED_SERVICING = r"C:\Windows\servicing\TrustedInstaller.exe"


def _ctx(api: str, *, image: str = PUBLIC_PAYLOAD, **extra: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "api": api,
        "pid": 1000,
        "create_time": 10,
        "target_pid": 2000,
        "image": image,
        "target_image": r"C:\Windows\System32\victim.exe",
    }
    event.update(extra)
    return normalize_api_call(event)


def _matched(context: dict[str, Any]) -> set[str]:
    return {row["rule_id"] for row in rp.evaluate_builtin_api_rules(context, limit=128)}


def _block_rules() -> dict[str, dict[str, Any]]:
    return {rule["id"]: rule for rule in rp.BUILTIN_API_RULES}


def test_destructive_disk_ioctl_codes_match_windows_sdk() -> None:
    assert rp._DESTRUCTIVE_IOCTLS == {
        "set_partition_info": 0x0007C008,
        "set_drive_layout": 0x0007C010,
        "format_tracks": 0x0007C018,
        "format_tracks_ex": 0x0007C02C,
        "set_partition_info_ex": 0x0007C04C,
        "set_drive_layout_ex": 0x0007C054,
        "create_disk": 0x0007C058,
        "delete_drive_layout": 0x0007C100,
        "format_drive": 0x0007C3CC,
        "lock_volume": 0x00090018,
        "dismount_volume": 0x00090020,
    }
    assert 0x00070004 not in rp._DESTRUCTIVE_IOCTLS.values()
    ctx = _ctx(
        "DeviceIoControl",
        file_path=r"\\.\PhysicalDrive0",
        ioctl_code=0x0007C100,
    )
    matched = _matched(ctx)
    assert "dreamav.api.impact.ioctl_delete_drive_layout_untrusted" in matched
    assert "dreamav.api.impact.ioctl_destructive_any" in matched
    fs_ctx = _ctx("NtFsControlFile", operation="device_control", ioctl_code=0x00090018)
    fs_matched = _matched(fs_ctx)
    assert "dreamav.api.impact.ioctl_lock_volume_untrusted" in fs_matched
    assert "dreamav.api.impact.ioctl_destructive_any" in fs_matched
    trusted = _ctx(
        "DeviceIoControl",
        image=r"C:\Windows\System32\diskpart.exe",
        file_path=r"\\.\PhysicalDrive0",
        ioctl_code=0x0007C100,
    )
    assert "dreamav.api.impact.ioctl_delete_drive_layout_untrusted" not in _matched(trusted)


def test_efi_boot_chain_write_and_move_rules_are_blocking() -> None:
    enforcement = {rule["id"]: rule["enforcement"] for rule in rp.BUILTIN_API_RULES}
    cases = {
        r"C:\EFI\Microsoft\Boot\bootmgfw.efi": "write_efi_bootloader_bootmgfw",
        r"C:\EFI\Boot\bootx64.efi": "write_efi_bootloader_bootx64",
        r"C:\EFI\Boot\bootia32.efi": "write_efi_bootloader_bootia32",
        r"C:\Boot\BCD": "write_bcd_store_bios",
        r"C:\EFI\Microsoft\Boot\BCD": "write_bcd_store_efi",
        r"C:\Recovery\WindowsRE\WinRE.wim": "write_winre_image_recovery",
        r"C:\Windows\System32\winload.efi": "write_boot_kernel_winload_efi",
    }
    for path, suffix in cases.items():
        matched = _matched(
            _ctx("CreateFileW", operation="file_write", file_path=path, desired_access=0x40000000)
        )
        rule_id = f"dreamav.api.impact.{suffix}"
        assert rule_id in matched, (path, sorted(matched))
        assert enforcement[rule_id] == "block"

    move_ctx = _ctx(
        "MoveFileExW",
        file_path=r"C:\Users\Public\evil.efi",
        file_target=r"C:\EFI\Boot\bootx64.efi",
    )
    move_matched = _matched(move_ctx)
    assert "dreamav.api.impact.move_to_efi_bootloader_bootx64" in move_matched
    assert enforcement["dreamav.api.impact.move_to_efi_bootloader_bootx64"] == "block"

    # Windows servicing paths remain allowed to replace boot files.
    trusted = _matched(
        _ctx(
            "CreateFileW",
            image=TRUSTED_SERVICING,
            operation="file_write",
            file_path=r"C:\EFI\Microsoft\Boot\bootmgfw.efi",
            desired_access=0x40000000,
        )
    )
    assert not any(rule_id.startswith("dreamav.api.impact.write_efi_bootloader_")
                   for rule_id in trusted)


def test_mountvol_and_trustedinstaller_chain_rules() -> None:
    matched = _matched(_ctx("CreateProcessW", command_line=r"mountvol.exe X: /S"))
    assert "dreamav.api.impact.cmd_mountvol_mount_efi_suspicious" in matched
    assert "dreamav.api.discovery.cmd_mountvol_mount_efi" in matched

    trusted = _matched(
        _ctx(
            "CreateProcessW",
            image=r"C:\Windows\System32\cmd.exe",
            command_line=r"mountvol.exe X: /S",
        )
    )
    assert "dreamav.api.impact.cmd_mountvol_mount_efi_suspicious" not in trusted
    assert "dreamav.api.discovery.cmd_mountvol_mount_efi" in trusted

    service_ctx = _ctx(
        "ChangeServiceConfigW",
        image=r"D:\downloads\payload.exe",
        service_action="config",
        service_name="TrustedInstaller",
    )
    assert "dreamav.api.defense_tamper.service_config_trustedinstaller" in _matched(service_ctx)
    trusted_service = _matched(
        _ctx(
            "ChangeServiceConfigW",
            image=TRUSTED_SERVICING,
            service_action="config",
            service_name="TrustedInstaller",
        )
    )
    assert "dreamav.api.defense_tamper.service_config_trustedinstaller" not in trusted_service


def test_command_guard_mountvol_efi_mount_rule() -> None:
    assert len(COMMAND_RULES) == 139
    rule = match_command_rule(r"mountvol X: /S")
    assert rule is not None and rule.id == "cmd.mountvol_mount_efi"
    sensitive = match_sensitive_command_rule(r"mountvol X: /S")
    assert sensitive is not None and sensitive.id == "cmd.mountvol_mount_efi"
    assert "cmd.mountvol_mount_efi" in SENSITIVE_ACTION_RULES
    assert match_command_rule(r"mountvol /?") is None
    for rule_id, command in {
        "cmd.diskpart_inline_wipe": r'cmd /c "echo select disk 0 && echo clean | diskpart"',
        "cmd.bootrec_repair": r"bootrec /fixmbr",
        "cmd.bcdboot_rewrite": r"bcdboot C:\Windows /s S: /f UEFI",
    }.items():
        matched = match_command_rule(command)
        assert matched is not None and matched.id == rule_id, (command, matched)
        assert rule_id in SENSITIVE_ACTION_RULES
        assert match_sensitive_command_rule(command) is not None
    for benign in (r"bootrec /?", r"bcdboot /?", r"diskpart /?"):
        assert match_command_rule(benign) is None


def test_kernel_rulepack_covers_boot_wipers_within_budget() -> None:
    rules = list(kernel_rp.BUILTIN_SYSTEM_RULES)
    assert len(rules) == 436
    assert sum(1 for r in rules if r["action"] == "block") == 346
    triples = {
        (r["type"], r["action"], str(r["caller"]).lower(),
         str(r["target"]).lower(), str(r.get("value", "")).lower())
        for r in rules
    }
    for value_name in ("start", "imagepath"):
        assert (
            "registry", "block", "*",
            r"hklm\system\*controlset*\services\trustedinstaller", value_name,
        ) in triples
    assert (
        "registry", "block", "*",
        r"hklm\system\*controlset*\services\trustedinstaller", "",
    ) in triples
    assert next(
        r for r in rules
        if r["type"] == "registry" and r["action"] == "block"
        and r["target"].lower() == r"hklm\system\*controlset*\services\trustedinstaller"
        and str(r.get("value", "")) == ""
    )["operations"] == ["delete_key"]
    # Diskpart /s script paths are fused to *\users\* + *\temp\* plus UNC/URL
    # double-separator blocking; old per-directory rules are gone but every
    # previous staging path still matches under driver 1.7.3 semantics.
    for value in (r"* /s *\users\*", r"* /s *\temp\*", r"* /s *\\*"):
        assert ("process_create", "block", "*", "diskpart.exe", value) in triples
    for old_script_dir in ("downloads", r"users\public", "appdata"):
        assert (
            "process_create", "block", "*", "diskpart.exe",
            rf"* /s *\{old_script_dir}\*",
        ) not in triples
    # Caller-path rules are fused to *\users\* + *\temp\* for all six tools.
    trusted_callers = (r"c:\windows\system32\bootrec.exe",
                       r"c:\windows\system32\bcdboot.exe",
                       r"c:\windows\system32\bootsect.exe",
                       r"c:\windows\system32\diskpart.exe",
                       r"c:\windows\system32\mountvol.exe",
                       r"c:\windows\system32\netsh.exe")
    for caller in (r"*\users\*", r"*\temp\*"):
        assert ("process_create", "block", caller, "mountvol.exe", "* /s*") in triples
        assert ("process_create", "block", caller, "bootrec.exe", "*") in triples
        assert ("process_create", "block", caller, "bcdboot.exe", "*") in triples
        assert ("process_create", "block", caller, "diskpart.exe", "* /s *") in triples
        assert ("process_create", "block", caller, "bootsect.exe", "*") in triples
        assert ("process_create", "block", caller, "netsh.exe", "*interface*portproxy*add*") in triples
    import fnmatch
    for old_caller in (r"*\downloads\*", r"*\users\public\*", r"*\appdata\*"):
        assert ("process_create", "block", old_caller, "mountvol.exe", "* /s*") not in triples
        assert ("process_create", "block", old_caller, "bootrec.exe", "*") not in triples
        assert ("process_create", "block", old_caller, "bcdboot.exe", "*") not in triples
        assert ("process_create", "block", old_caller, "bootsect.exe", "*") not in triples
    for caller in trusted_callers:
        assert not any(
            fnmatch.fnmatchcase(caller.lower(), pattern.lower())
            for (typ, action, pattern, target, _value) in triples
            if typ == "process_create" and action == "block"
            and target in ("mountvol.exe", "bootrec.exe", "bcdboot.exe",
                           "bootsect.exe", "diskpart.exe", "netsh.exe")
            and pattern not in ("*",)
        ), caller
        # Explicit fused caller patterns never match trusted system images.
        for fused in (r"*\users\*", r"*\temp\*"):
            assert not fnmatch.fnmatchcase(caller.lower(), fused.lower()), (caller, fused)
    assert ("process_create", "block", "*", "bcdedit.exe", "* /delete *") in triples
    assert ("process_create", "block", "*", "bcdedit.exe", "*deletevalue*recoveryenabled*") in triples
    assert ("process_create", "block", "*", "bcdedit.exe", "*deletevalue*bootstatuspolicy*") in triples
    assert ("process_create", "block", "*", "bcdedit.exe", "* /deletevalue *") not in triples
    assert ("process_create", "block", "*", "wbadmin.exe", "*delete backup*") in triples
    assert ("process_create", "monitor", "*", "mountvol.exe", "*") in triples
    normalized = ag.normalize_rules(rules)
    assert len(normalized) == 436 <= ag.MAX_OWNER_RULES == 480
    assert ag.MAX_RULES - len(normalized) == 76


def test_api_rulepack_covers_boot_repair_tools_and_trustedinstaller_registry() -> None:
    cases = [
        (_ctx("CreateProcessW", command_line=r"bootrec.exe /fixmbr"),
         {"dreamav.api.impact.cmd_bootrec_repair_suspicious",
          "dreamav.api.impact.cmd_bootrec_repair"}),
        (_ctx("CreateProcessW", command_line=r"bcdboot C:\Windows /s S: /f UEFI"),
         {"dreamav.api.impact.cmd_bcdboot_rewrite_suspicious",
          "dreamav.api.impact.cmd_bcdboot_rewrite"}),
        (_ctx("CreateProcessW", command_line=r'cmd /c "echo select disk 0 && echo clean | diskpart"'),
         {"dreamav.api.impact.cmd_diskpart_inline_wipe_suspicious",
          "dreamav.api.impact.cmd_diskpart_inline_wipe"}),
    ]
    for ctx, expected in cases:
        matched = _matched(ctx)
        assert expected <= matched, (expected, sorted(matched))
    trusted_cmd = _matched(
        _ctx("CreateProcessW", image=r"C:\Windows\System32\bootrec.exe",
             command_line=r"bootrec /fixmbr")
    )
    assert "dreamav.api.impact.cmd_bootrec_repair" in trusted_cmd
    assert "dreamav.api.impact.cmd_bootrec_repair_suspicious" not in trusted_cmd
    registry_ctx = _ctx(
        "RegSetValueExW",
        registry_path=r"HKLM\SYSTEM\CurrentControlSet\Services\TrustedInstaller",
        value_name="Start", value_data="2",
    )
    assert "dreamav.api.defense_tamper.reg_trustedinstaller_service_tamper" in _matched(registry_ctx)
    trusted_registry = _matched(
        _ctx(
            "RegSetValueExW",
            image=TRUSTED_SERVICING,
            registry_path=r"HKLM\SYSTEM\CurrentControlSet\Services\TrustedInstaller",
            value_name="Start", value_data="2",
        )
    )
    assert "dreamav.api.defense_tamper.reg_trustedinstaller_service_tamper" not in trusted_registry


def test_uefi_firmware_variable_rules_and_native_hook() -> None:
    secure_ctx = _ctx(
        "SetFirmwareEnvironmentVariableW",
        value_name="SecureBoot",
        registry_path="{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}",
        value_data="size=1",
    )
    assert secure_ctx["api"]["operation"] == "firmware_set"
    matched = _matched(secure_ctx)
    assert "dreamav.api.defense_tamper.firmware_secure_boot_tamper" in matched
    assert "dreamav.api.defense_tamper.firmware_env_write_suspicious" in matched
    assert "dreamav.api.defense_tamper.firmware_env_write" in matched
    trusted = _matched(
        _ctx(
            "SetFirmwareEnvironmentVariableW",
            image=r"C:\Windows\System32\svchost.exe",
            value_name="SecureBoot",
            registry_path="{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}",
            value_data="size=1",
        )
    )
    assert "dreamav.api.defense_tamper.firmware_secure_boot_tamper" not in trusted
    assert "dreamav.api.defense_tamper.firmware_env_write" in trusted
    boot_slot = _matched(
        _ctx(
            "SetFirmwareEnvironmentVariableW",
            value_name="Boot0001",
            registry_path="{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}",
            value_data="size=8",
        )
    )
    assert "dreamav.api.defense_tamper.firmware_secure_boot_tamper" in boot_slot
    source = (
        Path(__file__).resolve().parents[1] / "native" / "api_hook" / "DreamAVApiHook.cpp"
    ).read_text(encoding="utf-8")
    for marker in (
        "SetFirmwareEnvironmentVariableW", "SetFirmwareEnvironmentVariableA",
        "BuildFirmwareEnvEvent", "Detour_SetFirmwareEnvironmentVariableW",
        "firmware_set",
    ):
        assert marker in source


def test_native_hook_source_has_correct_ioctl_and_efi_write_paths() -> None:
    source = (
        Path(__file__).resolve().parents[1] / "native" / "api_hook" / "DreamAVApiHook.cpp"
    ).read_text(encoding="utf-8")
    assert "0x00070004" not in source
    for code in ("0x0007C008", "0x0007C010", "0x0007C04C", "0x0007C054", "0x0007C100"):
        assert code in source
    assert "ExtractFilePathFromObjectAttributes" in source
    assert "NormalizeFilePathText" in source
    lower_source = source.lower()
    assert r'l"\\efi\\microsoft\\boot\\"' in lower_source
    assert r'l"\\efi\\boot\\"' in lower_source
    assert '"NtCreateFile", file_path' in source
    assert '"NtOpenFile", file_path' in source


def test_monitor_mode_hard_blocks_destructive_boot_and_disk_sync_calls() -> None:
    """默认 monitor 模式仍必须阻断同步调用中的不可逆启动链/磁盘破坏。"""
    manager = ApiDefenseManager({"kernel_guard_enabled": False})
    cases = [
        ({"api": "DeviceIoControl", "file_path": r"\\.\PhysicalDrive0",
          "ioctl_code": 0x0007C100},
         "dreamav.api.impact.ioctl_delete_drive_layout_untrusted"),
        ({"api": "CreateFileW", "operation": "file_write",
          "file_path": r"C:\EFI\Microsoft\Boot\bootmgfw.efi",
          "desired_access": 0x40000000},
         "dreamav.api.impact.write_efi_bootloader_bootmgfw"),
        ({"api": "WriteFile", "operation": "device_write",
          "file_path": r"\\.\PhysicalDrive0", "size": 65536},
         "dreamav.api.impact.device_rawdisk_write_data"),
        ({"api": "WriteFile", "operation": "device_write",
          "file_path": r"\\.\C:", "size": 512},
         "dreamav.api.impact.device_rawvolume_drive_write_data"),
        ({"api": "CreateFileW", "operation": "device_open",
          "file_path": r"\\.\C:", "desired_access": 0xC0000002},
         "dreamav.api.impact.device_rawvolume_drive_write"),
        ({"api": "NtCreateSection", "operation": "section",
          "file_path": r"\\.\C:", "protection": 4},
         "dreamav.api.impact.section_rawdisk_write"),
        ({"api": "NtFsControlFile", "operation": "device_control",
          "ioctl_code": 0x00090018},
         "dreamav.api.impact.ioctl_lock_volume_untrusted"),
        ({"api": "CreateProcessW", "command_line": r"mountvol.exe X: /S"},
         "dreamav.api.impact.cmd_mountvol_mount_efi_suspicious"),
    ]
    for extra, expected_rule in cases:
        event = {
            "api": extra.pop("api"),
            "pid": 1000,
            "create_time": 10,
            "target_pid": 2000,
            "image": PUBLIC_PAYLOAD,
            "target_image": r"C:\Windows\System32\victim.exe",
            **extra,
        }
        result = manager.handle_api_call(event)
        assert result["decision"]["action"] == "block", (expected_rule, result["decision"])
        assert result["decision"]["block"] is True
        assert result["decision"]["rule_id"] == expected_rule
        assert result["decision"]["enforce"] is True

    # Repeated synchronous calls within alert cooldown must still block:
    # cooldown/duplicate-finding dedup must not turn a destructive call into allow.
    repeat = manager.handle_api_call({
        "api": "DeviceIoControl", "pid": 2000, "create_time": 20,
        "target_pid": 0, "image": PUBLIC_PAYLOAD,
        "target_image": r"C:\Windows\System32\victim.exe",
        "file_path": r"\\.\PhysicalDrive0", "ioctl_code": 0x0007C100,
    })
    repeat2 = manager.handle_api_call({
        "api": "DeviceIoControl", "pid": 2000, "create_time": 20,
        "target_pid": 0, "image": PUBLIC_PAYLOAD,
        "target_image": r"C:\Windows\System32\victim.exe",
        "file_path": r"\\.\PhysicalDrive0", "ioctl_code": 0x0007C100,
    })
    assert repeat["decision"]["action"] == "block"
    assert repeat2["decision"]["action"] == "block"
    assert repeat2["decision"]["rule_id"] == "dreamav.api.impact.ioctl_delete_drive_layout_untrusted"

    # Async/ETW telemetry keeps its non-enforcing alert semantics.
    async_event = {
        "api": "DeviceIoControl", "pid": 1001, "create_time": 11,
        "target_pid": 0, "image": PUBLIC_PAYLOAD,
        "target_image": r"C:\Windows\System32\victim.exe",
        "file_path": r"\\.\PhysicalDrive0", "ioctl_code": 0x0007C100,
    }
    async_result = manager.ingest_event(async_event)
    assert async_result["decision"]["action"] == "alert"
    assert async_result["decision"]["block"] is False
    assert async_result["decision"]["enforce"] is False

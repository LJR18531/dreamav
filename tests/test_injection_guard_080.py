"""0.80.0 注入与崩溃调试配置只读巡检测试。"""

from __future__ import annotations

import ntpath
import os
import sys
from pathlib import Path

from dreamav.scan import categories as cats
from dreamav.scan import injection_guard as ig

ROOT = Path(__file__).resolve().parents[1]


def _temp(name: str = "evil.dll") -> str:
    return ntpath.join(os.environ.get("TEMP") or r"C:\Users\Test\AppData\Local\Temp", name)


def _local(name: str = r"Vendor\evil.dll") -> str:
    return ntpath.join(os.environ.get("LOCALAPPDATA") or r"C:\Users\Test\AppData\Local", name)


def _windows(name: str = r"System32\drivers\ok.sys") -> str:
    return ntpath.join(os.environ.get("SystemRoot") or r"C:\Windows", name)


def _program_data(name: str = r"Vendor\dumps") -> str:
    return ntpath.join(os.environ.get("ProgramData") or r"C:\ProgramData", name)


def test_appcert_dll_rules() -> None:
    off = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "Default", "value": "",
                                  "configured": False})
    assert off["severity"] == "none" and off["risky"] is False

    blank = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "Default", "value": "",
                                    "configured": True})
    assert blank["severity"] == "invalid" and "empty_appcert_dll" in blank["issues"]

    temp_yes = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "X",
                                       "value": _temp("x.dll"), "exists": True})
    assert temp_yes["severity"] == "critical" and "appcert_temp_dll" in temp_yes["issues"]
    temp_no = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "X",
                                      "value": _temp("x.dll"), "exists": False})
    assert temp_no["severity"] == "medium" and "appcert_stale_temp_path" in temp_no["issues"]

    user_yes = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "U",
                                       "value": _local(), "exists": True})
    assert user_yes["severity"] == "critical" and "appcert_user_writable_dll" in user_yes["issues"]
    user_no = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "U",
                                      "value": _local(), "exists": False})
    assert user_no["severity"] == "medium" and "appcert_stale_user_path" in user_no["issues"]

    remote = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "R",
                                     "value": r"\\server\share\x.dll"})
    assert remote["severity"] == "high" and "remote_appcert_dll" in remote["issues"]

    script = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "S",
                                     "value": r'"C:\Windows\System32\cmd.exe" /c x'})
    assert script["severity"] == "high" and "script_appcert_dll" in script["issues"]

    trusted_yes = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "T",
                                          "value": _windows(r"System32\x.dll"), "exists": True})
    assert trusted_yes["severity"] == "low" and "custom_appcert_dll" in trusted_yes["issues"]
    assert trusted_yes["risky"] is False
    trusted_no = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "T",
                                         "value": _windows(r"System32\x.dll"), "exists": False})
    assert trusted_no["severity"] == "low" and "appcert_dll_missing" in trusted_no["issues"]

    custom_yes = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "C",
                                         "value": r"D:\Tools\x.dll", "exists": True})
    assert custom_yes["severity"] == "medium" and "appcert_nonstandard_path" in custom_yes["issues"]
    custom_no = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "C",
                                        "value": r"D:\Tools\x.dll", "exists": False})
    assert custom_no["severity"] == "medium" and "appcert_stale_custom_path" in custom_no["issues"]

    bare = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "B", "value": "x.dll"})
    assert bare["severity"] == "low" and "unqualified_appcert_path" in bare["issues"]

    non_dll = ig.analyze_appcert_dll({"kind": "appcert_dll", "name": "N",
                                      "value": r"D:\Tools\x.exe", "exists": True})
    assert non_dll["severity"] == "medium" and "non_dll_appcert_entry" in non_dll["issues"]


def test_aedebug_rules() -> None:
    off = ig.analyze_aedebug({"kind": "aedebug", "name": "AeDebug", "value": "", "configured": False})
    assert off["severity"] == "none"

    default = ig.analyze_aedebug({
        "kind": "aedebug", "name": "AeDebug",
        "value": r'"C:\Windows\System32\vsjitdebugger.exe" -p %ld -e %ld -j 0x%p',
        "exists": True,
    })
    assert default["severity"] == "none" and default["risky"] is False

    blank = ig.analyze_aedebug({"kind": "aedebug", "name": "AeDebug", "value": "",
                                "configured": True})
    assert blank["severity"] == "invalid" and "empty_aedebug_debugger" in blank["issues"]

    temp_yes = ig.analyze_aedebug({"kind": "aedebug", "name": "T",
                                   "value": _temp("dbg.exe"), "exists": True})
    assert temp_yes["severity"] == "critical" and "aedebug_temp_debugger" in temp_yes["issues"]
    temp_no = ig.analyze_aedebug({"kind": "aedebug", "name": "T",
                                  "value": _temp("dbg.exe"), "exists": False})
    assert temp_no["severity"] == "medium" and "aedebug_stale_temp_path" in temp_no["issues"]

    user_yes = ig.analyze_aedebug({"kind": "aedebug", "name": "U",
                                   "value": _local("dbg.exe"), "exists": True})
    assert user_yes["severity"] == "high" and "aedebug_user_writable_debugger" in user_yes["issues"]
    user_no = ig.analyze_aedebug({"kind": "aedebug", "name": "U",
                                  "value": _local("dbg.exe"), "exists": False})
    assert user_no["severity"] == "medium" and "aedebug_stale_user_path" in user_no["issues"]

    remote = ig.analyze_aedebug({"kind": "aedebug", "name": "R",
                                 "value": r"\\host\share\dbg.exe"})
    assert remote["severity"] == "high" and "remote_aedebug_debugger" in remote["issues"]

    script = ig.analyze_aedebug({"kind": "aedebug", "name": "S",
                                 "value": r'"C:\Windows\System32\powershell.exe" -enc AAA'})
    assert script["severity"] == "high" and "script_aedebug_debugger" in script["issues"]

    custom_yes = ig.analyze_aedebug({"kind": "aedebug", "name": "C",
                                     "value": r"D:\Debug\dbg.exe", "exists": True})
    assert custom_yes["severity"] == "medium" and "aedebug_nonstandard_path" in custom_yes["issues"]
    custom_no = ig.analyze_aedebug({"kind": "aedebug", "name": "C",
                                    "value": r"D:\Debug\dbg.exe", "exists": False})
    assert custom_no["severity"] == "low" and "aedebug_missing_debugger" in custom_no["issues"]

    custom_trusted = ig.analyze_aedebug({"kind": "aedebug", "name": "CT",
                                         "value": r"C:\Program Files\Debug\mydebug.exe", "exists": True})
    assert custom_trusted["severity"] == "low" and "custom_aedebug_debugger" in custom_trusted["issues"]

    missing_default = ig.analyze_aedebug({"kind": "aedebug", "name": "M",
                                          "value": r"C:\Windows\System32\windbg.exe", "exists": False})
    assert missing_default["severity"] == "low" and "aedebug_missing_debugger" in missing_default["issues"]


def test_wer_localdump_rules() -> None:
    off = ig.analyze_wer_localdump({"kind": "wer_localdump", "name": "LocalDumps",
                                    "configured": False})
    assert off["severity"] == "none"

    blank = ig.analyze_wer_localdump({"kind": "wer_localdump", "name": "LocalDumps",
                                      "configured": True})
    assert blank["severity"] == "invalid" and "empty_wer_configuration" in blank["issues"]

    staging = ig.analyze_wer_localdump({"kind": "wer_localdump", "name": "LocalDumps 64",
                                        "scope": "global", "dump_folder": _temp("dumps"),
                                        "exists": False})
    assert staging["severity"] == "high" and "wer_dump_staging_folder" in staging["issues"]

    user = ig.analyze_wer_localdump({"kind": "wer_localdump", "name": "LocalDumps 64",
                                     "scope": "global", "dump_folder": _local("dumps"),
                                     "exists": True})
    assert user["severity"] == "high" and "wer_dump_user_writable_folder" in user["issues"]

    local_dumps = os.path.join(os.environ.get("LOCALAPPDATA") or r"C:\Users\Test\AppData\Local",
                               "CrashDumps")
    default_user = ig.analyze_wer_localdump({"kind": "wer_localdump", "name": "LocalDumps 64",
                                             "scope": "global", "dump_folder": local_dumps})
    assert default_user["severity"] == "low" and "wer_dump_user_crashdumps" in default_user["issues"]

    standard = ig.analyze_wer_localdump({
        "kind": "wer_localdump", "name": "LocalDumps 64", "scope": "global",
        "dump_folder": _program_data(r"Microsoft\Windows\WER\ReportArchive"),
    })
    assert standard["severity"] == "none"

    trusted_custom = ig.analyze_wer_localdump({
        "kind": "wer_localdump", "name": "LocalDumps 64", "scope": "global",
        "dump_folder": _program_data(r"Vendor\dumps"), "exists": True,
    })
    assert trusted_custom["severity"] == "low" and "custom_wer_dump_folder" in trusted_custom["issues"]

    custom = ig.analyze_wer_localdump({"kind": "wer_localdump", "name": "LocalDumps 64",
                                       "scope": "global", "dump_folder": r"D:\dumps",
                                       "exists": True})
    assert custom["severity"] == "medium" and "wer_dump_nonstandard_folder" in custom["issues"]

    remote = ig.analyze_wer_localdump({"kind": "wer_localdump", "name": "LocalDumps 64",
                                       "scope": "global", "dump_folder": r"\\host\share\dumps"})
    assert remote["severity"] == "high" and "remote_wer_dump_folder" in remote["issues"]

    no_folder = ig.analyze_wer_localdump({"kind": "wer_localdump", "name": "LocalDumps 64",
                                          "scope": "global", "dump_type": 2})
    assert no_folder["severity"] == "low" and "wer_localdump_without_folder" in no_folder["issues"]

    image_normal = ig.analyze_wer_localdump({
        "kind": "wer_localdump", "name": "LocalDumps · app.exe", "scope": "image",
        "image_name": "app.exe", "dump_folder": _local("x").replace("Vendor\\evil.dll", "Desktop"),
        "dump_type": 2,
    })
    assert image_normal["severity"] == "none"

    image_public = ig.analyze_wer_localdump({
        "kind": "wer_localdump", "name": "LocalDumps · app.exe", "scope": "image",
        "image_name": "app.exe", "dump_folder": r"C:\Users\Public\Documents\app\dumps",
    })
    assert image_public["severity"] == "low" and "wer_image_dump_public_folder" in image_public["issues"]

    sensitive = ig.analyze_wer_localdump({
        "kind": "wer_localdump", "name": "LocalDumps · lsass.exe", "scope": "image",
        "image_name": "lsass.exe", "dump_folder": r"C:\Users\Public\lsass_dumps",
    })
    assert sensitive["severity"] == "high" and "wer_dump_staging_folder" in sensitive["issues"]

    sensitive_user = ig.analyze_wer_localdump({
        "kind": "wer_localdump", "name": "LocalDumps · explorer.exe", "scope": "image",
        "image_name": "explorer.exe", "dump_folder": _local("Desktop"), "exists": True,
    })
    assert sensitive_user["severity"] == "high" and "wer_dump_user_writable_folder" in sensitive_user["issues"]

    image_remote = ig.analyze_wer_localdump({
        "kind": "wer_localdump", "name": "LocalDumps · app.exe", "scope": "image",
        "image_name": "app.exe", "dump_folder": r"\\host\share\dumps",
    })
    assert image_remote["severity"] == "high" and "remote_wer_dump_folder" in image_remote["issues"]


def test_boot_execute_rules() -> None:
    default = ig.analyze_boot_execute({"kind": "boot_execute", "name": "BootExecute",
                                       "value": "autocheck autochk *"})
    assert default["severity"] == "none" and default["risky"] is False

    off = ig.analyze_boot_execute({"kind": "boot_execute", "name": "BootExecute",
                                   "value": "", "configured": False})
    assert off["severity"] == "none"

    blank = ig.analyze_boot_execute({"kind": "boot_execute", "name": "BootExecute",
                                     "value": "", "configured": True})
    assert blank["severity"] == "invalid" and "empty_boot_execute" in blank["issues"]

    temp_yes = ig.analyze_boot_execute({"kind": "boot_execute", "name": "BootExecute",
                                        "value": _temp("boot.exe"), "exists": True})
    assert temp_yes["severity"] == "critical" and "boot_execute_temp_entry" in temp_yes["issues"]
    temp_no = ig.analyze_boot_execute({"kind": "boot_execute", "name": "BootExecute",
                                       "value": _temp("boot.exe"), "exists": False})
    assert temp_no["severity"] == "medium" and "boot_execute_stale_temp_path" in temp_no["issues"]

    user_yes = ig.analyze_boot_execute({"kind": "boot_execute", "name": "BootExecute",
                                        "value": _local("boot.exe"), "exists": True})
    assert user_yes["severity"] == "critical" and "boot_execute_user_writable_entry" in user_yes["issues"]

    remote = ig.analyze_boot_execute({"kind": "boot_execute", "name": "BootExecute",
                                      "value": r"\\host\share\boot.exe"})
    assert remote["severity"] == "high" and "remote_boot_execute_entry" in remote["issues"]

    script = ig.analyze_boot_execute({"kind": "boot_execute", "name": "BootExecute",
                                      "value": r'"C:\Windows\System32\cmd.exe" /c boot'})
    assert script["severity"] == "high" and "script_boot_execute_entry" in script["issues"]

    custom_yes = ig.analyze_boot_execute({"kind": "boot_execute", "name": "BootExecute",
                                          "value": r"D:\Boot\boot.exe", "exists": True})
    assert custom_yes["severity"] == "medium" and "boot_execute_nonstandard_path" in custom_yes["issues"]
    custom_no = ig.analyze_boot_execute({"kind": "boot_execute", "name": "BootExecute",
                                         "value": r"D:\Boot\boot.exe", "exists": False})
    assert custom_no["severity"] == "low" and "boot_execute_missing_entry" in custom_no["issues"]

    trusted_yes = ig.analyze_boot_execute({"kind": "boot_execute", "name": "BootExecute",
                                           "value": r"\SystemRoot\System32\customboot.exe",
                                           "exists": True})
    assert trusted_yes["severity"] == "low" and "custom_boot_execute_entry" in trusted_yes["issues"]
    trusted_no = ig.analyze_boot_execute({"kind": "boot_execute", "name": "BootExecute",
                                          "value": r"\SystemRoot\System32\missing.exe",
                                          "exists": False})
    assert trusted_no["severity"] == "low" and "boot_execute_missing_entry" in trusted_no["issues"]

    bare = ig.analyze_boot_execute({"kind": "boot_execute", "name": "BootExecute",
                                    "value": "suspicious.exe"})
    assert bare["severity"] == "low" and "unqualified_boot_entry" in bare["issues"]


def test_injection_audit_counts_and_filtering() -> None:
    records = [
        {"kind": "appcert_dll", "name": "Bad", "value": _temp("x.dll"), "exists": True},
        {"kind": "aedebug", "name": "Default", "value": r'"C:\Windows\System32\vsjitdebugger.exe"',
         "exists": True},
        {"kind": "wer_localdump", "name": "LocalDumps 64", "scope": "global",
         "dump_folder": _local("dumps"), "exists": True},
        {"kind": "boot_execute", "name": "BootExecute", "value": "autocheck autochk *"},
        {"kind": "aedebug", "name": "Broken", "value": "", "configured": True},
        {"kind": "boot_execute", "name": "BootExecute", "value": r"D:\Boot\boot.exe",
         "exists": False},
    ]
    data = ig.audit_injection_settings(records=records)
    assert data["ok"] is True
    assert data["total"] == 6
    assert data["risky_count"] == 2
    assert data["invalid_count"] == 1
    assert data["clean_count"] == 2
    assert data["by_severity"] == {"critical": 1, "high": 1, "invalid": 1, "low": 1, "none": 2}
    assert [item["severity"] for item in data["items"]] == ["critical", "high", "low", "invalid"]
    assert "不修改注册表" in data["note"]

    full = ig.audit_injection_settings(records=records, include_clean=True)
    assert len(full["items"]) == 6
    limited = ig.audit_injection_settings(records=records, limit=1)
    assert len(limited["items"]) == 1 and limited["truncated"] is True

    unknown = ig.analyze_injection_record({"kind": "nope", "name": "X"})
    assert unknown["severity"] == "invalid" and "unknown_kind" in unknown["issues"]


def test_injection_real_readonly_and_category_wiring() -> None:
    if sys.platform == "win32":
        data = ig.audit_injection_settings(include_clean=True)
        assert data["ok"] is True and data["total"] >= 5
        assert "AppCertDlls" in data["note"] and "AeDebug" in data["note"]
        assert all(isinstance(item.get("kind"), str) for item in data["items"])
        note = cats.resolve("autostart", force=True)["note"]
        assert "AeDebug" in note and "BootExecute" in note
        for path in cats._aedebug_paths():
            assert os.path.exists(path)


def test_injection_080_api_cli_ui_wiring() -> None:
    api_text = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8", errors="replace")
    assert "def injection_audit(" in api_text
    server_text = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8", errors="replace")
    assert '"injection_audit"' in server_text
    cli_text = (ROOT / "dreamav/cli/__main__.py").read_text(encoding="utf-8", errors="replace")
    assert '"injection-audit"' in cli_text and "def cmd_injection_audit(" in cli_text
    html_text = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    for needle in ("injection-audit-badge", "injection-audit-refresh",
                   "injection-audit-summary", "injection-audit-list", "注入与调试配置"):
        assert needle in html_text
    js_text = (ROOT / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    for needle in ("renderInjectionAudit", "loadInjectionAudit", "callApi('injection_audit'",
                   "#injection-audit-refresh"):
        assert needle in js_text

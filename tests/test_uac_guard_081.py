"""0.81.0 UAC 提权面与辅助功能程序只读巡检测试。"""

from __future__ import annotations

import ntpath
import os
import sys
from pathlib import Path

from dreamav.scan import uac_guard as ug

ROOT = Path(__file__).resolve().parents[1]
MS_GUID = "{4ed3a719-cea8-4bd9-910d-e252f997afc2}"


def _override(progid: str = "exefile", subkey: str = r"shell\open\command",
              command: str = "", delegate: str = "", *, hive: str = "HKCU",
              present: bool = True, expected_command: str | None = None,
              expected_delegate: str = "") -> dict:
    record = {
        "kind": "uac_class_override", "hive": hive, "progid": progid,
        "subkey": subkey, "present": present, "command": command, "delegate": delegate,
    }
    if expected_command is not None:
        record["expected_command"] = expected_command
    if expected_delegate:
        record["expected_delegate"] = expected_delegate
    return record


def test_uac_class_override_rules(tmp_path: Path) -> None:
    local_exe = tmp_path / "evil.exe"
    local_exe.write_bytes(b"MZ")

    absent = ug.analyze_uac_class_override(_override(present=False))
    assert absent["severity"] == "none"

    broken = ug.analyze_uac_class_override({
        "kind": "uac_class_override", "progid": "", "subkey": "shell\\open\\command"})
    assert broken["severity"] == "invalid" and "empty_uac_target" in broken["issues"]

    ms_raw = ug.analyze_uac_class_override(_override("ms-settings", command=f'"{local_exe}"'))
    assert ms_raw["severity"] == "critical"
    assert "uac_ms_settings_command" in ms_raw["issues"]
    assert "uac_temp_command" in ms_raw["issues"]

    ms_key = ug.analyze_uac_class_override(_override("ms-settings", delegate=MS_GUID))
    assert ms_key["severity"] == "medium" and "uac_ms_settings_override_key" in ms_key["issues"]

    ms_hklm = ug.analyze_uac_class_override(_override(
        "ms-settings", hive="HKLM", delegate=MS_GUID, expected_delegate=MS_GUID))
    assert ms_hklm["severity"] == "none"

    ms_bad_delegate = ug.analyze_uac_class_override(_override("ms-settings", delegate="{evil}"))
    assert ms_bad_delegate["severity"] == "high" and "uac_delegate_override" in ms_bad_delegate["issues"]

    default_ok = ug.analyze_uac_class_override(_override(
        "exefile", command=r'"%1" %*', expected_command=r'"%1" %*'))
    assert default_ok["severity"] == "none"

    temp_cmd = ug.analyze_uac_class_override(_override("exefile", command=f'"{local_exe}"'))
    assert temp_cmd["severity"] == "critical" and "uac_temp_command" in temp_cmd["issues"]

    remote = ug.analyze_uac_class_override(_override("exefile", command=r"\\host\share\evil.exe"))
    assert remote["severity"] == "critical" and "uac_remote_command" in remote["issues"]

    script = ug.analyze_uac_class_override(_override(
        "exefile", command=r"C:\Windows\System32\powershell.exe -w hidden -enc AAA"))
    assert script["severity"] == "high" and "suspicious_uac_shell_command" in script["issues"]
    assert "suspicious_uac_command" in script["issues"]

    custom_missing = ug.analyze_uac_class_override(_override("exefile", command=r"D:\Tools\evil.exe"))
    assert custom_missing["severity"] == "medium" and "uac_missing_custom_command" in custom_missing["issues"]

    trusted_modified = ug.analyze_uac_class_override(_override(
        "exefile", command=r"C:\Windows\System32\notepad.exe"))
    assert trusted_modified["severity"] == "medium" and "uac_class_override_modified" in trusted_modified["issues"]

    msc_default = ug.analyze_uac_class_override(_override(
        "mscfile", command=r'%SystemRoot%\system32\mmc.exe "%1" %*',
        expected_command=r'%SystemRoot%\system32\mmc.exe "%1" %*'))
    assert msc_default["severity"] == "none"

    delegate_bad = ug.analyze_uac_class_override(_override(
        "Folder", command=r"%SystemRoot%\Explorer.exe", delegate="{bad}",
        expected_command=r"%SystemRoot%\Explorer.exe",
        expected_delegate="{11dbb47c-a525-400b-9e80-a54615a090c0}"))
    assert delegate_bad["severity"] == "high" and "uac_delegate_override" in delegate_bad["issues"]

    empty_key = ug.analyze_uac_class_override(_override("exefile", command="", delegate=""))
    assert empty_key["severity"] == "medium" and "uac_empty_class_override" in empty_key["issues"]


def test_accessibility_binary_rules() -> None:
    good = ug.analyze_accessibility_binary({
        "kind": "accessibility_binary", "name": "sethc.exe", "exists": True,
        "catalog_ok": True, "company": "Microsoft Corporation",
        "original_filename": "sethc.exe.mui",
    })
    assert good["severity"] == "none" and good["risky"] is False

    renamed_cmd = ug.analyze_accessibility_binary({
        "kind": "accessibility_binary", "name": "sethc.exe", "exists": True,
        "catalog_ok": True, "company": "Microsoft Corporation", "original_filename": "cmd.exe",
    })
    assert renamed_cmd["severity"] == "high"
    assert "accessibility_identity_mismatch" in renamed_cmd["issues"]

    modified = ug.analyze_accessibility_binary({
        "kind": "accessibility_binary", "name": "utilman.exe", "exists": True,
        "catalog_ok": False, "company": "Microsoft Corporation", "original_filename": "utilman.exe",
    })
    assert modified["severity"] == "critical"
    assert "accessibility_binary_not_verified" in modified["issues"]

    fake_company = ug.analyze_accessibility_binary({
        "kind": "accessibility_binary", "name": "osk.exe", "exists": True,
        "catalog_ok": True, "company": "Evil Corp", "original_filename": "osk.exe",
    })
    assert fake_company["severity"] == "high"
    assert "accessibility_publisher_mismatch" in fake_company["issues"]

    missing = ug.analyze_accessibility_binary({
        "kind": "accessibility_binary", "name": "narrator.exe", "exists": False})
    assert missing["severity"] == "low" and "accessibility_binary_missing" in missing["issues"]

    displayswitch = ug.analyze_accessibility_binary({
        "kind": "accessibility_binary", "name": "DisplaySwitch.exe", "exists": True,
        "catalog_ok": True, "company": "Microsoft Corporation",
        "original_filename": "DisplaySwitch.exe.mui",
    })
    assert displayswitch["severity"] == "none"

    empty = ug.analyze_accessibility_binary({"kind": "accessibility_binary", "name": ""})
    assert empty["severity"] == "invalid" and "empty_accessibility_name" in empty["issues"]


def test_uac_audit_counts_and_filtering() -> None:
    records = [
        _override("ms-settings", command=r"C:\Users\Public\evil.exe"),
        _override("exefile", command=r'"%1" %*', expected_command=r'"%1" %*'),
        {"kind": "accessibility_binary", "name": "sethc.exe", "exists": True,
         "catalog_ok": True, "company": "Microsoft Corporation",
         "original_filename": "sethc.exe.mui"},
        {"kind": "accessibility_binary", "name": "utilman.exe", "exists": True,
         "catalog_ok": False, "company": "Microsoft Corporation",
         "original_filename": "utilman.exe"},
        _override("exefile", command="", delegate=""),
        _override("exefile", present=False),
    ]
    data = ug.audit_uac_hijacks(records=records)
    assert data["ok"] is True
    assert data["total"] == 6
    assert data["uac_override_count"] == 4 and data["accessibility_binary_count"] == 2
    assert data["risky_count"] == 3 and data["invalid_count"] == 0 and data["clean_count"] == 3
    assert [item["severity"] for item in data["items"]] == ["critical", "high", "medium"]
    assert "不修改注册表" in data["note"]

    full = ug.audit_uac_hijacks(records=records, include_clean=True)
    assert len(full["items"]) == 6
    limited = ug.audit_uac_hijacks(records=records, limit=1)
    assert len(limited["items"]) == 1 and limited["truncated"] is True

    unknown = ug.analyze_uac_record({"kind": "nope", "name": "X"})
    assert unknown["severity"] == "invalid" and "unknown_kind" in unknown["issues"]


def test_uac_real_readonly() -> None:
    if sys.platform != "win32":
        return
    records = ug.enumerate_uac_records()
    assert len(records) >= 24
    kinds = {item["kind"] for item in records}
    assert kinds == {"uac_class_override", "accessibility_binary"}
    data = ug.audit_uac_hijacks(include_clean=True)
    assert data["ok"] is True and data["total"] == len(records)
    assert data["uac_override_count"] >= 16
    assert data["accessibility_binary_count"] >= 8


def test_uac_081_api_cli_ui_wiring() -> None:
    api_text = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8", errors="replace")
    assert "def uac_audit(" in api_text
    server_text = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8", errors="replace")
    assert '"uac_audit"' in server_text
    cli_text = (ROOT / "dreamav/cli/__main__.py").read_text(encoding="utf-8", errors="replace")
    assert '"uac-audit"' in cli_text and "def cmd_uac_audit(" in cli_text
    html_text = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    for needle in ("uac-audit-badge", "uac-audit-refresh", "uac-audit-summary",
                   "uac-audit-list", "UAC 提权与辅助功能"):
        assert needle in html_text
    js_text = (ROOT / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    for needle in ("renderUacAudit", "loadUacAudit", "callApi('uac_audit'",
                   "#uac-audit-refresh"):
        assert needle in js_text

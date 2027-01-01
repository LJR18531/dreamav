"""应用兼容性垫片与兼容层只读巡检（appcompat_guard）测试。"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from dreamav.scan import appcompat_guard as g

ROOT = Path(__file__).resolve().parent.parent
PROFILE = os.environ.get("USERPROFILE") or r"C:\Users\Test"
GUID = "{22221111-1111-1111-1111-111111111111}"


# ------------------------------------------------------------------ InstalledSDB
def _sdb(**kw):
    record = {"kind": "installed_sdb", "hive": "HKLM", "guid": GUID,
              "database_path": rf"C:\Windows\AppPatch\CustomSDB\{GUID}.sdb", "exists": True}
    record.update(kw)
    return g.analyze_installed_sdb(record)


def test_installed_sdb_locations() -> None:
    assert _sdb()["severity"] == "none"
    staging = _sdb(database_path=os.path.join(PROFILE, "Downloads", "evil.sdb"), exists=True)
    assert staging["severity"] == "critical" and "sdb_staging_path" in staging["issues"]
    writable = _sdb(database_path=os.path.join(PROFILE, "AppData", "Roaming", "evil.sdb"), exists=True)
    assert writable["severity"] == "high" and "sdb_user_writable" in writable["issues"]
    remote = _sdb(database_path=r"\\srv\share\evil.sdb", exists=None)
    assert remote["severity"] == "high" and "sdb_remote_path" in remote["issues"]
    other = _sdb(database_path=r"D:\Tools\vendor.sdb", exists=True)
    assert other["severity"] == "low" and "sdb_nonstandard_dir" in other["issues"]
    missing = _sdb(database_path=r"C:\Windows\AppPatch\CustomSDB\gone.sdb", exists=False)
    assert missing["severity"] == "invalid" and "missing_sdb" in missing["issues"]
    risky_missing = _sdb(database_path=os.path.join(PROFILE, "AppData", "gone.sdb"), exists=False)
    assert risky_missing["severity"] == "high"
    assert any("当前不存在" in reason for reason in risky_missing["reasons"])
    empty = _sdb(database_path="")
    assert empty["severity"] == "invalid" and "empty_sdb_path" in empty["issues"]


# ------------------------------------------------------------------ Custom shim
def _custom(**kw):
    record = {
        "kind": "custom_shim",
        "hive": "HKLM",
        "exe_name": "iisexpress.exe",
        "sdb_ref": GUID + ".sdb",
        "sdb_path": rf"C:\Windows\AppPatch\CustomSDB\{GUID}.sdb",
        "sdb_exists": True,
        "location": rf"HKLM\{g.CUSTOM_SHIM_KEY}\iisexpress.exe",
    }
    record.update(kw)
    return g.analyze_custom_shim(record)


def test_extract_sdb_guid() -> None:
    assert g.extract_sdb_guid(GUID + ".sdb") == GUID.upper()
    assert g.extract_sdb_guid(GUID.lower()) == GUID.upper()
    assert g.extract_sdb_guid("not-a-guid") == ""


def test_custom_shim_hklm_and_hkcu() -> None:
    good = _custom()
    assert good["severity"] == "none" and good["sdb_guid"] == GUID.upper()
    sensitive = _custom(exe_name="lsass.exe")
    assert sensitive["severity"] == "medium" and "shim_targets_system_binary" in sensitive["issues"]
    unknown = _custom(sdb_ref="{AAAAAAAA-1111-2222-3333-444444444444}.sdb", sdb_path="")
    assert unknown["severity"] == "low" and "unknown_shim_database" in unknown["issues"]
    missing_db = _custom(sdb_path=r"C:\Windows\AppPatch\CustomSDB\gone.sdb", sdb_exists=False)
    assert missing_db["severity"] == "low" and "missing_shim_database" in missing_db["issues"]
    sdb_writable = _custom(sdb_path=os.path.join(PROFILE, "AppData", "evil.sdb"),
                           sdb_exists=True, exe_name="app.exe")
    assert sdb_writable["severity"] == "high" and "shim_sdb_user_writable" in sdb_writable["issues"]
    sdb_staging = _custom(sdb_path=os.path.join(PROFILE, "Downloads", "evil.sdb"),
                          sdb_exists=True, exe_name="app.exe")
    assert sdb_staging["severity"] == "critical" and "shim_sdb_staging_path" in sdb_staging["issues"]

    hkcu = _custom(hive="HKCU", exe_name="app.exe")
    assert hkcu["severity"] == "medium" and "hkcu_custom_shim" in hkcu["issues"]
    hkcu_sensitive = _custom(hive="HKCU", exe_name="explorer.exe")
    assert hkcu_sensitive["severity"] == "high" and "shim_targets_system_binary" in hkcu_sensitive["issues"]
    hkcu_unknown = _custom(hive="HKCU", exe_name="app.exe", sdb_ref="{BBBBBBBB-1111-2222-3333-444444444444}.sdb",
                           sdb_path="")
    assert hkcu_unknown["severity"] == "medium" and "unknown_shim_database" in hkcu_unknown["issues"]
    hkcu_missing = _custom(hive="HKCU", exe_name="app.exe",
                           sdb_path=r"C:\Windows\AppPatch\CustomSDB\gone.sdb", sdb_exists=False)
    assert hkcu_missing["severity"] == "medium" and "missing_shim_database" in hkcu_missing["issues"]
    hkcu_staging = _custom(hive="HKCU", exe_name="app.exe",
                           sdb_path=os.path.join(PROFILE, "Downloads", "evil.sdb"), sdb_exists=True)
    assert hkcu_staging["severity"] == "critical"
    empty = _custom(exe_name="", sdb_ref="")
    assert empty["severity"] == "invalid" and "empty_custom_shim" in empty["issues"]


# ------------------------------------------------------------------ compat layers
def _layer(**kw):
    record = {
        "kind": "compat_layer",
        "hive": "HKCU",
        "exe_path": r"C:\Program Files\App\app.exe",
        "layers": "~ HIGHDPIAWARE",
        "exists": True,
        "location": rf"HKCU\{g.COMPAT_LAYERS_KEY}\C:\Program Files\App\app.exe",
    }
    record.update(kw)
    return g.analyze_compat_layer(record)


def test_compat_layer_user_preferences_do_not_false_positive() -> None:
    plain = _layer()
    assert plain["severity"] == "none" and plain["issues"] == []
    trusted_runas = _layer(layers="RUNASADMIN", exe_path=r"C:\Program Files\App\app.exe")
    assert trusted_runas["severity"] == "none" and trusted_runas["runasadmin"] is True
    writable = _layer(layers="RUNASADMIN",
                      exe_path=os.path.join(PROFILE, "AppData", "Roaming", "app.exe"))
    assert writable["severity"] == "low" and "layer_user_writable" in writable["issues"]
    staging = _layer(layers="~ HIGHDPIAWARE",
                     exe_path=os.path.join(PROFILE, "Downloads", "tool.exe"), exists=False)
    assert staging["severity"] == "invalid"  # 目标不存在：残留设置为 invalid 而非风险


def test_compat_layer_risky_cases() -> None:
    remote = _layer(exe_path=r"\\srv\share\app.exe", layers="RUNASADMIN", exists=None)
    assert remote["severity"] == "medium" and "layer_remote_target" in remote["issues"]
    autoelevate = _layer(exe_path=r"C:\Windows\System32\fodhelper.exe", layers="RUNASADMIN")
    assert autoelevate["severity"] == "medium"
    assert "layer_runasadmin_autoelevate" in autoelevate["issues"]
    not_autoelevate = _layer(exe_path=r"C:\Windows\System32\notepad.exe", layers="RUNASADMIN")
    assert not_autoelevate["severity"] == "none"
    missing = _layer(exe_path=r"C:\Program Files\App\gone.exe", exists=False)
    assert missing["severity"] == "invalid" and "missing_layer_target" in missing["issues"]
    empty = _layer(layers="")
    assert empty["severity"] == "invalid" and "empty_compat_layer" in empty["issues"]


# ------------------------------------------------------------------ audit & wiring
def test_audit_counts_limit_and_unknown_kind() -> None:
    records = [
        {"kind": "installed_sdb", "guid": GUID, "database_path": rf"C:\Windows\AppPatch\CustomSDB\{GUID}.sdb",
         "exists": True},
        {"kind": "custom_shim", "hive": "HKCU", "exe_name": "app.exe", "sdb_ref": GUID + ".sdb",
         "sdb_path": rf"C:\Windows\AppPatch\CustomSDB\{GUID}.sdb", "sdb_exists": True},
        {"kind": "compat_layer", "exe_path": r"C:\Program Files\App\app.exe", "layers": "RUNASADMIN",
         "exists": True},
        {"kind": "compat_layer", "exe_path": r"\\srv\share\app.exe", "layers": "RUNASADMIN", "exists": None},
        {"kind": "installed_sdb", "guid": "{X}", "database_path": "", },
        {"kind": "unknown", "name": "x"},
        "not-a-dict",
    ]
    data = g.audit_appcompat(records=records, limit=10)
    assert data["ok"] is True
    assert data["total"] == 6 and data["skipped_count"] == 1
    assert data["sdb_count"] == 2 and data["custom_shim_count"] == 1 and data["compat_layer_count"] == 2
    assert data["risky_count"] == 2
    assert data["invalid_count"] == 2 and data["clean_count"] == 2
    assert data["by_severity"] == {"none": 2, "medium": 2, "invalid": 2}
    limited = g.audit_appcompat(records=records, limit=1)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    assert limited["items"][0]["severity"] == "medium"
    all_rows = g.audit_appcompat(records=records, limit=50, include_clean=True)
    assert len(all_rows["items"]) == 6
    json.dumps(data, ensure_ascii=False)


def test_enumerate_and_audit_real_machine() -> None:
    if os.name != "nt":
        pytest.skip("仅在 Windows 上枚举真实注册表")
    records = g.enumerate_appcompat()
    assert isinstance(records, list)
    data = g.audit_appcompat(limit=200)
    assert data["ok"] is True
    assert data["total"] == len(records)
    low_count = data["by_severity"].get("low", 0)
    assert data["total"] == data["risky_count"] + data["invalid_count"] + data["clean_count"] + low_count
    assert data["sdb_count"] + data["custom_shim_count"] + data["compat_layer_count"] == data["total"]
    assert data["skipped_count"] == 0
    for row in records:
        if row["kind"] == "custom_shim":
            assert "sdb_path" in row and "hklm_has_same" in row


def test_api_cli_ui_wiring() -> None:
    api = (ROOT / "dreamav" / "gui_web" / "api.py").read_text(encoding="utf-8")
    server = (ROOT / "dreamav" / "gui_web" / "server.py").read_text(encoding="utf-8")
    cli = (ROOT / "dreamav" / "cli" / "__main__.py").read_text(encoding="utf-8")
    html = (ROOT / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    assert "def appcompat_audit(self" in api
    assert "appcompat_guard.audit_appcompat" in api
    assert '"appcompat_audit"' in server
    assert "def cmd_appcompat_audit" in cli
    assert '"appcompat-audit"' in cli
    for element_id in ("ac-audit-badge", "ac-audit-refresh", "ac-audit-summary", "ac-audit-list"):
        assert f'id="{element_id}"' in html
    assert "function renderAppCompatAudit" in js
    assert "async function loadAppCompatAudit" in js
    assert "callApi('appcompat_audit'" in js
    assert "$('#ac-audit-refresh')" in js

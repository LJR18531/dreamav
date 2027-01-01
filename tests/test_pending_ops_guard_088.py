"""待重启文件操作（PendingFileRenameOperations）只读巡检（pending_ops_guard）测试。"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from dreamav.scan import pending_ops_guard as g

ROOT = Path(__file__).resolve().parent.parent
PROFILE = os.environ.get("USERPROFILE") or r"C:\Users\Test"


def _wrap(path: str) -> str:
    return "\\??\\" + path


# ------------------------------------------------------------------ path normalize / parse
def test_normalize_pending_path_prefixes() -> None:
    assert g.normalize_pending_path("*2\\??\\C:\\ProgramData\\a\\b")["target"] == r"C:\ProgramData\a\b"
    assert g.normalize_pending_path("\\??\\C:\\Windows\\System32\\a.dll")["target"] == r"C:\Windows\System32\a.dll"
    assert g.normalize_pending_path("\\\\?\\C:\\Temp\\a.tmp")["target"] == r"C:\Temp\a.tmp"
    sys_drv = g.normalize_pending_path("\\SystemRoot\\System32\\drivers\\a.sys")
    assert sys_drv["target"].lower().endswith(r"system32\drivers\a.sys")
    unc = g.normalize_pending_path("\\??\\UNC\\srv\\share\\x.exe")
    assert unc["remote_path"] is True and unc["target"].startswith("\\\\srv\\share")
    url = g.normalize_pending_path("http://evil/x.dll")
    assert url["remote_path"] is True
    bare = g.normalize_pending_path("foo.exe")
    assert bare["unqualified"] is True
    assert g.normalize_pending_path("")["target"] == ""


def test_split_pairs_and_records_from_value() -> None:
    items = [
        _wrap(r"C:\Temp\a.tmp"), "",
        _wrap(r"C:\Temp\a.tmp"), "",
        _wrap(r"C:\Windows\WinSxS\new.dll"), _wrap(r"C:\Windows\System32\new.dll"),
    ]
    records = g._records_from_value(items, "PendingFileRenameOperations")
    deletes = [r for r in records if r["kind"] == "pending_delete"]
    renames = [r for r in records if r["kind"] == "pending_rename"]
    assert len(deletes) == 1 and deletes[0]["count"] == 2 and deletes[0]["directory"] == r"C:\Temp"
    assert len(renames) == 1
    assert renames[0]["source"] == r"C:\Windows\WinSxS\new.dll"
    assert renames[0]["destination"] == r"C:\Windows\System32\new.dll"
    odd = g._records_from_value([_wrap(r"C:\Temp\only-src.tmp")], "PendingFileRenameOperations")
    assert any(r["kind"] == "pending_malformed" for r in odd)
    bad_type = g._records_from_value(123, "PendingFileRenameOperations")
    assert bad_type and bad_type[0]["kind"] == "pending_malformed"
    assert g._records_from_value([], "PendingFileRenameOperations") == []


# ------------------------------------------------------------------ delete analysis
def _delete(**kw):
    record = {"kind": "pending_delete", "directory": r"C:\ProgramData\Vendor\logs", "count": 5,
              "sample": "a.log", "location": r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations"}
    record.update(kw)
    return g.analyze_pending_delete(record)


def test_pending_delete_rules() -> None:
    normal = _delete()
    assert normal["severity"] == "none" and normal["issues"] == []
    huorong = _delete(directory=r"C:\ProgramData\Huorong\Sysdiag\PopupSnap\record\20261229", count=54)
    assert huorong["severity"] == "none"
    staging = _delete(directory=os.path.join(PROFILE, "AppData", "Local", "Temp"), count=3)
    assert staging["severity"] == "none"
    core = _delete(directory=r"C:\Windows\System32", count=1, sample="evil.dll")
    assert core["severity"] == "medium" and "pending_delete_system_core_dir" in core["issues"]
    drivers = _delete(directory=r"C:\Windows\System32\drivers", count=2)
    assert drivers["severity"] == "medium"
    sys_sub = _delete(directory=r"C:\Windows\Panther", count=1)
    assert sys_sub["severity"] == "low" and "pending_delete_system_dir" in sys_sub["issues"]
    missing = _delete(directory="")
    assert missing["severity"] == "invalid" and "missing_pending_directory" in missing["issues"]
    bad_count = _delete(count="not-a-number")
    assert bad_count["count"] == 0 and bad_count["severity"] == "none"


# ------------------------------------------------------------------ rename analysis
def _rename(source: str, destination: str, **kw):
    record = {"kind": "pending_rename", "source": source, "destination": destination,
              "location": r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations"}
    record.update(kw)
    return g.analyze_pending_rename(record)


def test_pending_rename_trusted_updates_are_clean() -> None:
    win_update = _rename(r"C:\Windows\WinSxS\amd64_x\new.dll", r"C:\Windows\System32\new.dll")
    assert win_update["severity"] == "none" and win_update["issues"] == []
    third_update = _rename(r"C:\ProgramData\Package Cache\app.exe", r"C:\Program Files\App\app.exe")
    assert third_update["severity"] == "none"


def test_pending_rename_risky_combinations() -> None:
    staged_to_core = _rename(r"C:\Windows\Temp\evil.dll", r"C:\Windows\System32\evil.dll")
    assert staged_to_core["severity"] == "high"
    assert "pending_rename_system_core" in staged_to_core["issues"]
    downloads_core = _rename(os.path.join(PROFILE, "Downloads", "evil.sys"),
                             r"C:\Windows\System32\drivers\evil.sys")
    assert downloads_core["severity"] == "high"
    sec_target = _rename(os.path.join(PROFILE, "AppData", "Local", "Temp", "msmpeng.exe"),
                         r"C:\ProgramData\Huorong\Sysdiag\bin\msmpeng.exe")
    assert sec_target["severity"] == "high"
    assert "pending_rename_security_target" in sec_target["issues"]
    to_program = _rename(r"C:\Windows\Temp\new.exe", r"C:\Program Files\App\new.exe")
    assert to_program["severity"] == "medium" and "pending_rename_from_writable" in to_program["issues"]
    within_user = _rename(os.path.join(PROFILE, "Downloads", "a.bin"),
                          os.path.join(PROFILE, "AppData", "Roaming", "a.bin"))
    assert within_user["severity"] == "low" and "pending_rename_writable" in within_user["issues"]
    remote_src = _rename(r"\\srv\share\payload.dll", r"C:\Program Files\App\payload.dll")
    assert remote_src["severity"] == "high" and "pending_rename_remote_source" in remote_src["issues"]
    remote_dst = _rename(r"C:\Windows\Temp\a.dll", r"\\srv\share\a.dll")
    assert remote_dst["severity"] == "high"
    to_writable = _rename(r"C:\Program Files\App\a.exe", r"C:\Windows\Temp\a.exe")
    assert to_writable["severity"] == "low" and "pending_rename_to_writable" in to_writable["issues"]
    empty = _rename("", r"C:\Windows\System32\a.dll")
    assert empty["severity"] == "invalid" and "empty_pending_rename" in empty["issues"]
    unqualified = _rename("foo.exe", r"C:\Windows\System32\foo.exe")
    assert unqualified["severity"] == "invalid" and "malformed_pending_target" in unqualified["issues"]


# ------------------------------------------------------------------ audit & wiring
def test_audit_counts_limit_and_unknown_kind() -> None:
    records = [
        {"kind": "pending_delete", "directory": os.path.join(PROFILE, "Downloads", "x"), "count": 2},
        {"kind": "pending_delete", "directory": r"C:\Windows\System32", "count": 1},
        {"kind": "pending_rename", "source": r"C:\Windows\WinSxS\a.dll",
         "destination": r"C:\Windows\System32\a.dll"},
        {"kind": "pending_rename", "source": r"C:\Windows\Temp\evil.dll",
         "destination": r"C:\Windows\System32\evil.dll"},
        {"kind": "pending_malformed", "detail": "1 个条目缺少成对路径"},
        {"kind": "unknown", "name": "x"},
        "not-a-dict",
    ]
    data = g.audit_pending_ops(records=records, limit=10)
    assert data["ok"] is True
    assert data["total"] == 6 and data["skipped_count"] == 1
    assert data["pending_delete_count"] == 2 and data["pending_rename_count"] == 2
    assert data["entry_count"] == 5
    assert data["risky_count"] == 2
    assert data["invalid_count"] == 2 and data["clean_count"] == 2
    assert data["by_severity"] == {"none": 2, "medium": 1, "high": 1, "invalid": 2}
    limited = g.audit_pending_ops(records=records, limit=1)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    assert limited["items"][0]["severity"] == "high"
    all_rows = g.audit_pending_ops(records=records, limit=50, include_clean=True)
    assert len(all_rows["items"]) == 6
    json.dumps(data, ensure_ascii=False)


def test_enumerate_and_audit_real_machine() -> None:
    if os.name != "nt":
        pytest.skip("仅在 Windows 上读取真实注册表")
    records = g.enumerate_pending_ops()
    assert isinstance(records, list)
    data = g.audit_pending_ops(limit=200)
    assert data["ok"] is True
    assert data["total"] == len(records)
    assert data["skipped_count"] == 0
    assert data["pending_delete_count"] + data["pending_rename_count"] <= data["total"]


def test_api_cli_ui_wiring() -> None:
    api = (ROOT / "dreamav" / "gui_web" / "api.py").read_text(encoding="utf-8")
    server = (ROOT / "dreamav" / "gui_web" / "server.py").read_text(encoding="utf-8")
    cli = (ROOT / "dreamav" / "cli" / "__main__.py").read_text(encoding="utf-8")
    html = (ROOT / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    assert "def pending_ops_audit(self" in api
    assert "pending_ops_guard.audit_pending_ops" in api
    assert '"pending_ops_audit"' in server
    assert "def cmd_pending_ops_audit" in cli
    assert '"pending-ops-audit"' in cli
    for element_id in ("po-audit-badge", "po-audit-refresh", "po-audit-summary", "po-audit-list"):
        assert html.count(f'id="{element_id}"') == 1
    assert "function renderPendingOpsAudit" in js
    assert "async function loadPendingOpsAudit" in js
    assert "callApi('pending_ops_audit'" in js
    assert "$('#po-audit-refresh')" in js

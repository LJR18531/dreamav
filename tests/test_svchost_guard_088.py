"""svchost 托管服务与 ServiceDll 只读巡检（svchost_guard）测试。"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from dreamav.scan import svchost_guard as g

ROOT = Path(__file__).resolve().parent.parent
PROFILE = os.environ.get("USERPROFILE") or r"C:\Users\Test"


# ------------------------------------------------------------------ ServiceDll
def _dll(**kw):
    record = {"kind": "service_dll", "service": "Appinfo",
              "service_dll": r"C:\Windows\System32\appinfo.dll", "exists": True,
              "location": r"HKLM\SYSTEM\CurrentControlSet\Services\Appinfo\Parameters\ServiceDll"}
    record.update(kw)
    return g.analyze_service_dll(record)


def test_service_dll_path_classification() -> None:
    good = _dll()
    assert good["severity"] == "none" and good["issues"] == []
    env_path = _dll(service_dll=r"%SystemRoot%\System32\appinfo.dll", exists=True)
    assert env_path["severity"] == "none"
    assert env_path["target"].lower().endswith("system32" + os.sep + "appinfo.dll")
    bare = _dll(service_dll="appinfo.dll", exists=True)
    assert bare["severity"] == "none"
    assert bare["target"].lower().endswith("system32" + os.sep + "appinfo.dll")
    staging = _dll(service_dll=os.path.join(PROFILE, "Downloads", "evil.dll"), exists=True)
    assert staging["severity"] == "critical" and "svchost_dll_staging_path" in staging["issues"]
    writable = _dll(service_dll=os.path.join(PROFILE, "AppData", "Roaming", "evil.dll"), exists=True)
    assert writable["severity"] == "high" and "svchost_dll_user_writable" in writable["issues"]
    remote = _dll(service_dll=r"\\srv\share\evil.dll", exists=None)
    assert remote["severity"] == "high" and "svchost_dll_remote_path" in remote["issues"]
    program_data = _dll(service_dll=r"C:\ProgramData\Vendor\svc.dll", exists=True)
    assert program_data["severity"] == "medium" and "svchost_dll_nonstandard_dir" in program_data["issues"]
    other = _dll(service_dll=r"D:\Tools\svc.dll", exists=True)
    assert other["severity"] == "medium" and "svchost_dll_nonstandard_dir" in other["issues"]
    third_party = _dll(service_dll=r"C:\Program Files\Vendor\svc.dll", exists=True)
    assert third_party["severity"] == "low" and "svchost_dll_third_party" in third_party["issues"]


def test_service_dll_non_dll_and_missing() -> None:
    not_dll = _dll(service_dll=r"C:\Windows\System32\evil.exe", exists=True)
    assert not_dll["severity"] == "medium" and "svchost_dll_not_dll" in not_dll["issues"]
    missing = _dll(service_dll=r"C:\Windows\System32\gone.dll", exists=False)
    assert missing["severity"] == "invalid" and "missing_service_dll" in missing["issues"]
    risky_missing = _dll(service_dll=os.path.join(PROFILE, "AppData", "gone.dll"), exists=False)
    assert risky_missing["severity"] == "high"
    assert any("当前不存在" in reason for reason in risky_missing["reasons"])
    empty = _dll(service="", service_dll="")
    assert empty["severity"] == "invalid" and "empty_service_dll" in empty["issues"]


# ------------------------------------------------------------------ svchost host / group
def _host(**kw):
    record = {"kind": "svchost_host", "service": "Appinfo", "group": "netsvcs",
              "image_path": r"%SystemRoot%\system32\svchost.exe -k netsvcs -p",
              "group_exists": True, "group_members": ["Appinfo", "Dhcp"],
              "location": r"HKLM\SYSTEM\CurrentControlSet\Services\Appinfo"}
    record.update(kw)
    return g.analyze_svchost_host(record)


def test_svchost_host_group_consistency() -> None:
    normal = _host()
    assert normal["severity"] == "none" and normal["template_service"] == "Appinfo"
    instance = _host(service="AarSvc_142ff7", group="AarSvcGroup", group_exists=True,
                     group_members=["AarSvc"])
    assert instance["severity"] == "none" and instance["template_service"] == "AarSvc"
    assert "按用户服务实例" in instance["reasons"][0]
    missing_group = _host(group="EvilGroup", group_exists=False, group_members=[])
    assert missing_group["severity"] == "medium"
    assert "svchost_group_missing" in missing_group["issues"]
    mismatch = _host(group_members=["Dhcp", "W32Time"])
    assert mismatch["severity"] == "medium"
    assert "svchost_group_mismatch" in mismatch["issues"]
    empty = _host(service="", group="")
    assert empty["severity"] == "invalid" and "missing_svchost_group" in empty["issues"]


def _member(**kw):
    record = {"kind": "svchost_member", "group": "netsvcs", "member": "Appinfo",
              "service_name": "Appinfo", "service_exists": True, "hosted": True,
              "image_path": r"%SystemRoot%\system32\svchost.exe -k netsvcs -p",
              "location": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost\netsvcs"}
    record.update(kw)
    return g.analyze_svchost_member(record)


def test_svchost_group_members() -> None:
    hosted = _member()
    assert hosted["severity"] == "none" and hosted["issues"] == []
    orphan = _member(member="LegacySvc", service_name="", service_exists=False, hosted=False, image_path="")
    assert orphan["severity"] == "none" and "未安装" in orphan["reasons"][0]
    non_hosted = _member(member="evil", service_name="evil", service_exists=True, hosted=False,
                         image_path=r"C:\Users\Test\AppData\evil.exe")
    assert non_hosted["severity"] == "medium"
    assert "svchost_group_non_hosted" in non_hosted["issues"]
    empty = _member(group="", member="")
    assert empty["severity"] == "invalid" and "empty_svchost_member" in empty["issues"]


# ------------------------------------------------------------------ audit & wiring
def test_audit_counts_limit_and_unknown_kind() -> None:
    records = [
        {"kind": "service_dll", "service": "Appinfo", "service_dll": r"C:\Windows\System32\appinfo.dll",
         "exists": True},
        {"kind": "service_dll", "service": "Evil", "service_dll": os.path.join(PROFILE, "AppData", "e.dll"),
         "exists": True},
        {"kind": "svchost_host", "service": "Appinfo", "group": "netsvcs", "group_exists": True,
         "group_members": ["Appinfo"]},
        {"kind": "svchost_host", "service": "Bad", "group": "NoSuchGroup", "group_exists": False,
         "group_members": []},
        {"kind": "svchost_member", "group": "netsvcs", "member": "Evil", "service_exists": True,
         "hosted": False, "image_path": r"C:\ev\evil.exe"},
        {"kind": "svchost_member", "group": "netsvcs", "member": "Old", "service_exists": False},
        {"kind": "unknown", "name": "x"},
        "not-a-dict",
    ]
    data = g.audit_svchost(records=records, limit=10)
    assert data["ok"] is True
    assert data["total"] == 7 and data["skipped_count"] == 1
    assert data["service_dll_count"] == 2 and data["svchost_host_count"] == 2
    assert data["svchost_member_count"] == 2
    assert data["risky_count"] == 3
    assert data["invalid_count"] == 1 and data["clean_count"] == 3
    assert data["by_severity"] == {"none": 3, "medium": 2, "invalid": 1, "high": 1}
    limited = g.audit_svchost(records=records, limit=1)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    assert limited["items"][0]["severity"] == "high"
    all_rows = g.audit_svchost(records=records, limit=50, include_clean=True)
    assert len(all_rows["items"]) == 7
    json.dumps(data, ensure_ascii=False)


def test_enumerate_and_audit_real_machine() -> None:
    if os.name != "nt":
        pytest.skip("仅在 Windows 上枚举真实注册表")
    records = g.enumerate_svchost()
    assert isinstance(records, list)
    assert records
    data = g.audit_svchost(limit=200)
    assert data["ok"] is True
    assert data["total"] == len(records)
    assert data["total"] == (data["service_dll_count"] + data["svchost_host_count"]
                             + data["svchost_member_count"])
    assert data["skipped_count"] == 0
    assert all(item["severity"] in ("critical", "high", "medium", "low", "invalid", "none")
               for item in data["items"])


def test_api_cli_ui_wiring() -> None:
    api = (ROOT / "dreamav" / "gui_web" / "api.py").read_text(encoding="utf-8")
    server = (ROOT / "dreamav" / "gui_web" / "server.py").read_text(encoding="utf-8")
    cli = (ROOT / "dreamav" / "cli" / "__main__.py").read_text(encoding="utf-8")
    html = (ROOT / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    assert "def svchost_audit(self" in api
    assert "svchost_guard.audit_svchost" in api
    assert '"svchost_audit"' in server
    assert "def cmd_svchost_audit" in cli
    assert '"svchost-audit"' in cli
    for element_id in ("sh-audit-badge", "sh-audit-refresh", "sh-audit-summary", "sh-audit-list"):
        assert html.count(f'id="{element_id}"') == 1
    assert "function renderSvchostAudit" in js
    assert "async function loadSvchostAudit" in js
    assert "callApi('svchost_audit'" in js
    assert "$('#sh-audit-refresh')" in js

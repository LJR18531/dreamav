"""0.79.0 内核/文件系统驱动服务只读巡检测试。"""

from __future__ import annotations

import ntpath
import os
from pathlib import Path

from dreamav.scan import driver_guard

ROOT = Path(__file__).resolve().parents[1]


def _system_root() -> str:
    return os.environ.get("SystemRoot") or r"C:\Windows"


def _local_appdata() -> str:
    return os.environ.get("LOCALAPPDATA") or r"C:\Users\Test\AppData\Local"


def _temp() -> str:
    return os.environ.get("TEMP") or r"C:\Users\Test\AppData\Local\Temp"


def _record(name: str = "TestDrv", image_path: str = "", *, service_type: int = 1,
            start: int = 3, exists: bool | None = None, **extra):
    record = {"kind": "driver_service", "name": name, "service_type": service_type,
              "start": start, "image_path": image_path}
    if exists is not None:
        record["exists"] = exists
    record.update(extra)
    return record


def test_driver_analyze_rules() -> None:
    temp_file = ntpath.join(_temp(), "evil_drv.sys")
    critical = driver_guard.analyze_driver_service(_record("TempDrv", temp_file, exists=True))
    assert critical["severity"] == "critical" and "driver_temp_image" in critical["issues"]
    assert critical["risky"] is True

    stale_temp = driver_guard.analyze_driver_service(_record("TempGone", temp_file, exists=False))
    assert stale_temp["severity"] == "medium" and "driver_stale_temp_path" in stale_temp["issues"]
    assert stale_temp["risky"] is True

    user_file = ntpath.join(_local_appdata(), "SomeVendor", "drv.sys")
    user = driver_guard.analyze_driver_service(_record("UserDrv", user_file, exists=True))
    assert user["severity"] == "high" and "driver_user_writable_image" in user["issues"]

    stale_user = driver_guard.analyze_driver_service(_record("UserGone", user_file, exists=False))
    assert stale_user["severity"] == "medium" and "driver_stale_user_path" in stale_user["issues"]

    remote = driver_guard.analyze_driver_service(_record("RemoteDrv", r"\\server\share\drv.sys"))
    assert remote["severity"] == "high" and "remote_driver_image" in remote["issues"]

    script = driver_guard.analyze_driver_service(_record(
        "ScriptDrv", r'"C:\Windows\System32\cmd.exe" /c echo x'))
    assert script["severity"] == "high" and "script_driver_image" in script["issues"]

    args = driver_guard.analyze_driver_service(_record(
        "ArgsDrv", r"C:\Windows\System32\drivers\foo.sys Debug=1", exists=True))
    assert args["severity"] == "high" and "driver_command_arguments" in args["issues"]

    custom = driver_guard.analyze_driver_service(_record("CustomDrv", r"D:\Tools\driver.sys", exists=True))
    assert custom["severity"] == "medium" and "driver_nonstandard_path" in custom["issues"]

    system_ok = driver_guard.analyze_driver_service(_record(
        "SysDrv", ntpath.join(_system_root(), "System32", "drivers", "foo.sys"), exists=True))
    assert system_ok["severity"] == "none" and system_ok["risky"] is False

    system_missing = driver_guard.analyze_driver_service(_record(
        "SysGone", ntpath.join(_system_root(), "System32", "drivers", "gone.sys"), exists=False))
    assert system_missing["severity"] == "low" and "driver_image_missing" in system_missing["issues"]
    assert system_missing["risky"] is False

    unqualified = driver_guard.analyze_driver_service(_record("BareDrv", "bare.sys"))
    assert unqualified["severity"] == "low" and "unqualified_driver_path" in unqualified["issues"]

    disabled = driver_guard.analyze_driver_service(_record(
        "DisabledDrv", r"\SystemRoot\System32\drivers\foo.sys", start=4, exists=True))
    assert disabled["severity"] == "low" and "disabled_driver_service" in disabled["issues"]

    builtin = driver_guard.analyze_driver_service(_record("Ntfs", "", service_type=2, start=3))
    assert builtin["severity"] == "none" and "Windows 内置驱动" in builtin["risk_reason"]

    missing_path = driver_guard.analyze_driver_service(_record("BrokenDrv", ""))
    assert missing_path["severity"] == "invalid" and "empty_driver_image" in missing_path["issues"]

    unknown_type = driver_guard.analyze_driver_service(_record("Svc", "x.sys", service_type=16))
    assert unknown_type["severity"] == "invalid" and "unknown_driver_type" in unknown_type["issues"]

    cdd = driver_guard.analyze_driver_service(_record(
        "CDD", r"\SystemRoot\System32\cdd.dll", exists=True))
    assert cdd["severity"] == "none" and cdd["risky"] is False

    prefixed = driver_guard.analyze_driver_service(_record(
        "Prefixed", r"\??\C:\Windows\Temp\prefixed.sys", exists=True))
    assert prefixed["severity"] == "critical" and "driver_temp_image" in prefixed["issues"]


def test_driver_audit_counts_and_ordering() -> None:
    temp_file = ntpath.join(_temp(), "a.sys")
    user_file = ntpath.join(_local_appdata(), "Vendor", "b.sys")
    records = [
        _record("A_Crit", temp_file, exists=True),
        _record("B_FsClean", r"\SystemRoot\System32\drivers\fs.sys", service_type=2, exists=True),
        _record("C_RecClean", r"\SystemRoot\System32\drivers\rec.sys", service_type=8, exists=True),
        _record("D_High", user_file, exists=True),
        _record("E_Invalid", ""),
        _record("F_MissingLow", r"C:\Windows\System32\drivers\missing.sys", exists=False),
        _record("G_DisabledLow", r"C:\Windows\System32\drivers\disabled.sys", start=4, exists=True),
    ]
    data = driver_guard.audit_driver_services(records=records)
    assert data["ok"] is True
    assert data["total"] == 7 and data["driver_count"] == 7
    assert data["kernel_driver_count"] == 5
    assert data["filesystem_driver_count"] == 1 and data["recognizer_driver_count"] == 1
    assert data["risky_count"] == 2 and data["invalid_count"] == 1 and data["clean_count"] == 2
    assert data["by_severity"] == {"critical": 1, "high": 1, "invalid": 1, "low": 2, "none": 2}
    assert [item["severity"] for item in data["items"]] == ["critical", "high", "low", "low", "invalid"]
    assert [item["name"] for item in data["items"][:2]] == ["A_Crit", "D_High"]
    assert "不加载或卸载驱动" in data["note"]

    full = driver_guard.audit_driver_services(records=records, include_clean=True)
    assert len(full["items"]) == 7
    no_low = driver_guard.audit_driver_services(records=records, include_low=False)
    assert [item["name"] for item in no_low["items"]] == ["A_Crit", "D_High", "E_Invalid"]
    limited = driver_guard.audit_driver_services(records=records, limit=2)
    assert len(limited["items"]) == 2 and limited["truncated"] is True


def test_driver_normalize_and_record_dispatch() -> None:
    root = driver_guard.normalize_driver_path(r"\SystemRoot\System32\drivers\x.sys")
    assert ntpath.normcase(root["path"]) == ntpath.normcase(
        ntpath.join(_system_root(), "System32", "drivers", "x.sys"))
    assert root["arguments"] == "" and root["remote_path"] is False

    pub = driver_guard.normalize_driver_path(r"\??\C:\Users\Public\x.sys")
    assert ntpath.normcase(pub["path"]) == ntpath.normcase(r"C:\Users\Public\x.sys")

    quoted = driver_guard.normalize_driver_path(r'"C:\Program Files\App\drv.sys" --flag')
    assert ntpath.normcase(quoted["path"]) == ntpath.normcase(r"C:\Program Files\App\drv.sys")
    assert quoted["arguments"] == "--flag"

    unc = driver_guard.normalize_driver_path(r"\\host\share\drv.sys")
    assert unc["remote_path"] is True

    unknown = driver_guard.analyze_driver_record({"kind": "other", "name": "X"})
    assert unknown["severity"] == "invalid" and "unknown_kind" in unknown["issues"]
    empty_name = driver_guard.analyze_driver_record({"kind": "driver_service", "name": ""})
    assert empty_name["severity"] == "invalid" and "empty_driver_name" in empty_name["issues"]


def test_driver_079_api_cli_ui_wiring() -> None:
    api_text = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8", errors="replace")
    assert "def driver_audit(" in api_text
    server_text = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8", errors="replace")
    assert '"driver_audit"' in server_text
    cli_text = (ROOT / "dreamav/cli/__main__.py").read_text(encoding="utf-8", errors="replace")
    assert '"driver-audit"' in cli_text and "def cmd_driver_audit(" in cli_text
    html_text = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    for needle in ("driver-audit-badge", "driver-audit-refresh", "driver-audit-list", "驱动服务"):
        assert needle in html_text
    js_text = (ROOT / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    for needle in ("renderDriverAudit", "loadDriverAudit", "callApi('driver_audit'",
                   "#driver-audit-refresh"):
        assert needle in js_text

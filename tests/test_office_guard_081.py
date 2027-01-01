"""DreamAV 0.81.0 Office 宏安全设置 / 受信任位置 / 加载项只读巡检（office_guard）回归测试。"""
from __future__ import annotations

import os

import pytest

from dreamav.scan import office_guard


@pytest.fixture
def iso_env(monkeypatch: pytest.MonkeyPatch, tmp_path):
    """隔离用户目录环境：避免 pytest tmp_path 落在真实 TEMP 下被误判为暂存目录。"""
    appdata = tmp_path / "appdata"; appdata.mkdir()
    local = tmp_path / "localappdata"; local.mkdir()
    systmp = tmp_path / "systmp"; systmp.mkdir()
    profile = tmp_path / "profile"; profile.mkdir()
    monkeypatch.setenv("APPDATA", str(appdata))
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setenv("TEMP", str(systmp))
    monkeypatch.setenv("TMP", str(systmp))
    monkeypatch.setenv("USERPROFILE", str(profile))
    return {"appdata": appdata, "localappdata": local, "systmp": systmp, "profile": profile}


def _setting(setting: str, value, app: str = "Word") -> dict:
    return {"kind": "office_setting", "app": app, "version": "16.0", "setting": setting,
            "value": value, "hive": "HKCU"}


def _location(path: str, **kw) -> dict:
    return {"kind": "office_trusted_location", "app": "Word", "version": "16.0",
            "path": path, **kw}


def _addin(**kw) -> dict:
    base = {"kind": "office_addin", "app": "Excel", "prog_id": "Vendor.Addin",
            "name": "Vendor Addin", "load_behavior": 3,
            "dll_path": r"C:\Program Files\Vendor\addin.dll", "exists": True}
    base.update(kw)
    return base


# ---------------------------------------------------------------- 宏安全设置
def test_vba_warnings_one_is_high() -> None:
    row = office_guard.analyze_office_setting(_setting("VBAWarnings", 1))
    assert row["severity"] == "high"
    assert "office_vba_enabled_no_prompt" in row["issues"]


def test_vba_warnings_two_three_four_are_safe() -> None:
    for value in (2, 3, 4):
        row = office_guard.analyze_office_setting(_setting("VBAWarnings", value))
        assert row["severity"] == "none", (value, row["severity"])
        assert row["risky"] is False


def test_vba_warnings_zero_or_unknown_is_low() -> None:
    zero = office_guard.analyze_office_setting(_setting("VBAWarnings", 0))
    assert zero["severity"] == "low"
    assert "office_vba_value_unknown" in zero["issues"]
    bad = office_guard.analyze_office_setting(_setting("VBAWarnings", "abc"))
    assert bad["severity"] == "low"
    assert "office_vba_value_invalid" in bad["issues"]


def test_access_vbom_and_internet_content() -> None:
    vbom = office_guard.analyze_office_setting(_setting("AccessVBOM", 1, app="Excel"))
    assert vbom["severity"] == "medium"
    assert "office_vbom_access_enabled" in vbom["issues"]
    safe = office_guard.analyze_office_setting(_setting("AccessVBOM", 0, app="Excel"))
    assert safe["severity"] == "none"
    internet = office_guard.analyze_office_setting(
        _setting("BlockContentExecutionFromInternet", 0))
    assert internet["severity"] == "medium"
    assert "office_internet_content_allowed" in internet["issues"]


def test_setting_invalid_cases() -> None:
    unknown = office_guard.analyze_office_setting(_setting("SomethingElse", 1))
    assert unknown["severity"] == "invalid"
    empty = office_guard.analyze_office_setting({"kind": "office_setting", "app": "Word"})
    assert empty["severity"] == "invalid"
    with pytest.raises(TypeError):
        office_guard.analyze_office_setting("not a dict")


# ---------------------------------------------------------------- 受信任位置
def test_trusted_location_remote_is_high() -> None:
    row = office_guard.analyze_trusted_location(_location(r"\\server\share\macros"))
    assert row["severity"] == "high"
    assert "trusted_location_remote" in row["issues"]


def test_trusted_location_drive_root_is_high() -> None:
    row = office_guard.analyze_trusted_location(_location("C:\\"))
    assert row["severity"] == "high"
    assert "trusted_location_broad" in row["issues"]


def test_trusted_location_staging_is_high(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setenv("TEMP", str(temp))
    monkeypatch.setenv("TMP", str(temp))
    row = office_guard.analyze_trusted_location(_location(str(temp / "macros")))
    assert row["severity"] == "high"
    assert "trusted_location_staging" in row["issues"]


def test_trusted_location_user_writable_subfolders_vs_plain(iso_env) -> None:
    appdata = iso_env["appdata"]
    sub = str(appdata / "SomeTool")
    high = office_guard.analyze_trusted_location(_location(sub, allow_subfolders=True))
    assert high["severity"] == "high"
    assert "trusted_location_user_writable_subfolders" in high["issues"]
    medium = office_guard.analyze_trusted_location(_location(sub, allow_subfolders=False))
    assert medium["severity"] == "medium"
    assert "trusted_location_user_writable" in medium["issues"]


def test_trusted_location_office_default_dirs_are_low(iso_env) -> None:
    appdata = iso_env["appdata"]
    for rel in ("Microsoft\\Templates", "Microsoft\\Word\\Startup", "Microsoft\\Excel\\XLSTART",
                "Microsoft\\AddIns"):
        row = office_guard.analyze_trusted_location(_location(str(appdata / rel)))
        assert row["severity"] == "low", (rel, row["severity"])


def test_trusted_location_program_files_is_clean() -> None:
    row = office_guard.analyze_trusted_location(
        _location(r"C:\Program Files\Microsoft Office\Root\Templates"))
    assert row["severity"] == "none"


def test_trusted_location_empty_and_unknown_kind() -> None:
    empty = office_guard.analyze_trusted_location(_location(""))
    assert empty["severity"] == "invalid"
    unknown = office_guard.analyze_office_record({"kind": "mystery", "name": "x"})
    assert unknown["severity"] == "invalid"


# ---------------------------------------------------------------- 加载项
def test_com_addin_user_writable_autoload_is_high(iso_env) -> None:
    row = office_guard.analyze_office_addin(_addin(
        dll_path=str(iso_env["appdata"] / "Roaming" / "Vendor" / "addin.dll")))
    assert row["severity"] == "high"
    assert "office_addin_user_writable" in row["issues"]


def test_com_addin_program_files_autoload_is_clean() -> None:
    row = office_guard.analyze_office_addin(_addin())
    assert row["severity"] == "none"


def test_com_addin_not_autoload_is_clean() -> None:
    row = office_guard.analyze_office_addin(_addin(load_behavior=2,
                                                   dll_path=r"C:\Users\Demo\AppData\Vendor\addin.dll"))
    assert row["severity"] == "none"


def test_com_addin_remote_or_script_host_is_critical() -> None:
    remote = office_guard.analyze_office_addin(_addin(dll_path=r"\\server\share\addin.dll", exists=True))
    assert remote["severity"] == "critical"
    assert "office_addin_remote" in remote["issues"]
    script = office_guard.analyze_office_addin(_addin(dll_path=r"C:\Windows\System32\powershell.exe"))
    assert script["severity"] == "critical"
    assert "office_addin_script_host" in script["issues"]


def test_com_addin_staging_is_high(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setenv("TEMP", str(temp))
    monkeypatch.setenv("TMP", str(temp))
    row = office_guard.analyze_office_addin(_addin(dll_path=str(temp / "addin.dll")))
    assert row["severity"] == "high"
    assert "office_addin_staging" in row["issues"]


def test_com_addin_unresolved_or_missing_is_invalid() -> None:
    unresolved = office_guard.analyze_office_addin(_addin(dll_path=""))
    assert unresolved["severity"] == "invalid"
    missing = office_guard.analyze_office_addin(_addin(exists=False))
    assert missing["severity"] == "invalid"


def test_vba_addin_file_is_medium_or_high(iso_env) -> None:
    appdata = iso_env["appdata"]
    startup = appdata / "Microsoft" / "Word" / "STARTUP"
    startup.mkdir(parents=True)
    macro = startup / "auto.dotm"
    macro.write_bytes(b"fake")
    medium = office_guard.analyze_office_addin({"kind": "office_addin", "vba_file": True,
                                                 "dll_path": str(macro), "name": "auto.dotm"})
    assert medium["severity"] == "medium"
    assert "office_vba_addin_startup" in medium["issues"]
    high = office_guard.analyze_office_addin({"kind": "office_addin", "vba_file": True,
                                              "dll_path": str(iso_env["systmp"] / "x.xlam"),
                                              "name": "x.xlam"})
    assert high["severity"] == "high"


# ---------------------------------------------------------------- 聚合
def test_audit_offline_counts_and_sort(iso_env) -> None:
    appdata = iso_env["appdata"]
    records = [
        _setting("VBAWarnings", 1, app="Excel"),
        _setting("VBAWarnings", 4, app="Word"),
        _location(r"\\server\share\macros"),
        _location(r"C:\Program Files\Microsoft Office\Root\Templates"),
        _addin(dll_path=str(appdata / "Vendor" / "addin.dll")),
        _addin(dll_path=r"C:\Program Files\Vendor\addin.dll"),
    ]
    data = office_guard.audit_office_settings(records)
    assert data["ok"] is True
    assert data["total"] == 6
    assert data["setting_count"] == 2
    assert data["trusted_location_count"] == 2
    assert data["addin_count"] == 2
    assert data["risky_count"] == 3  # high VBAWarnings + high remote location + high user addin
    assert data["clean_count"] == 3  # VBAWarnings=4 + Program Files location + Program Files addin
    assert data["items"][0]["severity"] == "high"
    assert all(item["severity"] != "none" for item in data["items"])
    full = office_guard.audit_office_settings(records, include_clean=True)
    assert len(full["items"]) == 6
    limited = office_guard.audit_office_settings(records, limit=2)
    assert len(limited["items"]) == 2 and limited["truncated"] is True


@pytest.mark.skipif(os.name != "nt", reason="仅 Windows 实机枚举 Office 注册表")
def test_real_machine_audit() -> None:
    data = office_guard.audit_office_settings(limit=500)
    assert data["ok"] is True
    assert data["total"] >= 0
    assert data["setting_count"] + data["trusted_location_count"] + data["addin_count"] == data["total"]
    for item in data["items"]:
        assert item["severity"] in ("critical", "high", "medium", "low", "invalid")
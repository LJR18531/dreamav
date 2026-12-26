"""隐私设备权限只读审计：有效允许推导、时间戳、观察项、API/UI 与只读边界。"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from dreamav.gui_web.api import WebApi
from dreamav.privacy import (
    audit_privacy,
    build_privacy_report,
    decode_desktop_key,
    filetime_to_unix,
    load_consent_store,
    normalize_permission,
)


def _ft(unix_seconds: float) -> int:
    return int((unix_seconds + 11_644_473_600) * 10_000_000)


def _raw_snapshot(now: float) -> dict:
    return {
        "platform": "windows", "supported": True,
        "capabilities": {
            "webcam": {
                "user_root": "Allow", "user_nonpackaged": "Allow",
                "machine_root": "Prompt", "machine_nonpackaged": None,
                "packaged": [
                    {"name": "Pkg.Camera", "value": "Allow", "start": _ft(now - 100), "stop": 0},
                    {"name": "Pkg.Prompt", "value": "Prompt", "start": 0, "stop": 0},
                    {"name": "Pkg.Inherit", "value": None, "start": _ft(now - 40 * 86400),
                     "stop": _ft(now - 40 * 86400 + 3)},
                    {"name": "Pkg.Deny", "value": "Deny", "start": 0, "stop": 0},
                ],
                "desktop": [
                    {"name": "C:#Program Files#App#cam.exe", "value": None,
                     "start": _ft(now - 3600), "stop": _ft(now - 3500)},
                    {"name": "C:#Denied#cam.exe", "value": "Deny",
                     "start": _ft(now - 30), "stop": _ft(now - 20)},
                ],
                "truncated": True, "errors": ["测试读取错误"],
            },
            "microphone": {
                "user_root": "Allow", "user_nonpackaged": "Deny",
                "machine_root": None, "machine_nonpackaged": None,
                "packaged": [{"name": "Pkg.Mic", "value": "", "start": 0, "stop": 0}],
                "desktop": [
                    {"name": "C:#Apps#mic.exe", "value": None, "start": 0, "stop": 0},
                    {"name": "C:#Apps#override.exe", "value": "Allow",
                     "start": _ft(now - 25 * 86400), "stop": _ft(now - 25 * 86400 + 10)},
                ],
                "truncated": False, "errors": [],
            },
            "location": {
                "user_root": "Prompt", "user_nonpackaged": "Prompt",
                "machine_root": None, "machine_nonpackaged": None,
                "packaged": [], "desktop": [], "truncated": False, "errors": [],
            },
        },
    }


def test_permission_normalization_timestamp_and_desktop_key_decoding() -> None:
    assert normalize_permission(" allow ") == "Allow"
    assert normalize_permission("DENY") == "Deny"
    assert normalize_permission("prompt") == "Prompt"
    assert normalize_permission("unexpected") == "Unknown"
    assert normalize_permission(None) is None and normalize_permission(1) is None
    assert filetime_to_unix(_ft(1.0)) == 1.0
    assert filetime_to_unix(0) == 0.0 and filetime_to_unix(True) == 0.0
    assert filetime_to_unix(-1) == 0.0
    assert filetime_to_unix(_ft(2_000_000_000.0), now=1_000_000_000.0) == 0.0
    assert decode_desktop_key("C:#Program Files#App#a.exe") == r"C:\Program Files\App\a.exe"
    assert "\x00" not in decode_desktop_key("X#a\x00b.exe")


def test_report_effective_permissions_counts_and_observations() -> None:
    now = 1_800_000_000.0
    report = build_privacy_report(_raw_snapshot(now), now=now)
    assert report["ok"] and report["supported"] and report["read_only"]
    caps = {item["id"]: item for item in report["capabilities"]}
    assert len(caps) == 12
    webcam = caps["webcam"]
    apps = {(app["name"], app["kind"]): app for app in webcam["apps"]}
    # 打包应用：显式值优先；缺失时继承用户总开关；旧使用记录不算近 30 天。
    assert apps[("Pkg.Camera", "packaged")]["effective"] == "Allow"
    assert apps[("Pkg.Camera", "packaged")]["in_use_hint"] is True
    assert apps[("Pkg.Prompt", "packaged")]["effective"] == "Prompt"
    assert apps[("Pkg.Inherit", "packaged")]["effective"] == "Allow"
    assert apps[("Pkg.Inherit", "packaged")]["recent_30d"] is False
    assert apps[(r"C:\Program Files\App\cam.exe", "desktop")]["effective"] == "Allow"
    assert apps[(r"C:\Program Files\App\cam.exe", "desktop")]["recent_30d"] is True
    assert apps[(r"C:\Denied\cam.exe", "desktop")]["effective"] == "Deny"
    assert apps[(r"C:\Denied\cam.exe", "desktop")]["recent_30d"] is False  # 非允许不计入近30天允许
    assert webcam["counts"] == {"Allow": 3, "Deny": 2, "Prompt": 1, "Unknown": 0}
    assert webcam["desktop_default"] == "Allow" and webcam["recent_allowed"] == 2
    assert webcam["truncated"] is True and webcam["errors"] == ["测试读取错误"]
    # 桌面应用被 NonPackaged 拒绝时继承 Deny；显式 Allow 可覆盖。
    mic = caps["microphone"]
    mic_apps = {(app["name"], app["kind"]): app for app in mic["apps"]}
    assert mic_apps[(r"C:\Apps\mic.exe", "desktop")]["effective"] == "Deny"
    assert mic_apps[(r"C:\Apps\override.exe", "desktop")]["effective"] == "Allow"
    # 打包应用缺失值继承用户总开关，而非桌面 NonPackaged 开关。
    assert mic_apps[("Pkg.Mic", "packaged")]["effective"] == "Allow"
    assert mic["counts"] == {"Allow": 2, "Deny": 1, "Prompt": 0, "Unknown": 0}
    assert mic["recent_allowed"] == 1
    assert report["summary"]["capabilities"] == 12
    assert report["summary"]["apps"] == 9
    assert report["summary"]["allowed_apps"] == 5
    assert report["summary"]["recent_allowed"] == 3
    obs_codes = {(item["capability"], item["code"]) for item in report["observations"]}
    assert ("webcam", "desktop_default_allow") in obs_codes
    assert ("webcam", "recent_allowed_apps") in obs_codes
    assert ("microphone", "recent_allowed_apps") in obs_codes
    # 不包含原始 FILETIME 整数或注册表内部子键分隔符。
    assert "C:#Program Files" not in str(report)
    # 所有应用按最近使用降序，便于优先核对近期使用过的应用。
    order = [app["last_used"] for app in webcam["apps"]]
    assert order == sorted(order, reverse=True)


def test_unsupported_platform_and_missing_registry_do_not_crash() -> None:
    report = build_privacy_report(None, now=1.0)
    assert report["ok"] and report["supported"] is False and report["read_only"] is True
    assert report["capabilities"] == [] and report["summary"]["apps"] == 0
    unsupported = {"platform": "linux", "supported": False, "error": "only windows"}
    assert build_privacy_report(unsupported)["note"] == "only windows"
    # 空 capabilities 也返回全部能力条目（全未知），不会编造允许。
    empty = build_privacy_report({"platform": "windows", "supported": True, "capabilities": {}}, now=2.0)
    assert len(empty["capabilities"]) == 12
    assert all(cap["apps"] == [] and cap["desktop_default"] == "Unknown" for cap in empty["capabilities"])
    assert empty["observations"] == []


@pytest.mark.skipif(os.name != "nt", reason="Windows ConsentStore only exists on Windows")
def test_real_registry_read_is_bounded_read_only_snapshot() -> None:
    raw = load_consent_store(max_apps=2)
    assert raw["platform"] == "windows" and raw["supported"] is True
    webcam = raw["capabilities"]["webcam"]
    assert webcam["user_root"] in ("Allow", "Deny", "Prompt", None)
    assert len(webcam["packaged"]) <= 2 and len(webcam["desktop"]) <= 2
    report = audit_privacy(max_apps=2)
    assert report["ok"] and report["supported"] and report["read_only"]
    assert report["summary"]["capabilities"] == 12
    assert report["summary"]["apps"] <= 48  # 12 能力 × (2 打包 + 2 桌面) 上限


def test_privacy_api_and_ui_static_wiring_and_no_registry_writes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from dreamav.gui_web import server
    import dreamav.privacy as privacy_module

    sample = {"ok": True, "supported": True, "read_only": True, "generated_at": 1.0,
              "capabilities": [], "summary": {"apps": 0}, "observations": [], "note": "sample"}
    monkeypatch.setattr(privacy_module, "audit_privacy", lambda **kwargs: sample)
    monkeypatch.setattr(privacy_module, "open_windows_privacy_settings",
                        lambda: {"ok": True, "uri": "ms-settings:privacy", "note": "sample"})
    api = WebApi(project_root=tmp_path)
    assert api.privacy_audit() == sample
    assert api.privacy_open_settings()["uri"] == "ms-settings:privacy"
    for name in ("privacy_audit", "privacy_open_settings"):
        assert name in server._ALLOWED
        assert name in server._GUARD_WRITES and name in server._ACCESS_PROTECTED
    root = Path(__file__).resolve().parent.parent
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    app = (root / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    js = (root / "dreamav" / "gui_web" / "webui" / "privacy.js").read_text(encoding="utf-8")
    css = (root / "dreamav" / "gui_web" / "webui" / "privacy.css").read_text(encoding="utf-8")
    for token in ('data-view="privacy"', 'id="privacy-refresh"', 'id="privacy-status"',
                  'id="privacy-summary"', 'id="privacy-caps"', 'src="privacy.js"',
                  'href="privacy.css"', 'data-panel="privacy"', '不会修改系统权限',
                  'id="privacy-open-settings"', '打开 Windows 隐私设置'):
        assert token in html
    assert "privacy: { title: '隐私权限'" in app and "'privacy_audit'" in app
    assert "'privacy_open_settings'" in app
    for token in ("privacy_audit", "renderCapability", "可能仍在使用", "每次询问",
                  "只读快照已更新", "未修改任何系统设置", "有效允许的应用", "escapeHtml",
                  "privacy_open_settings", "openSettings"):
        assert token in js
    assert ".privacy-cap-summary" in css
    # 只读保证：模块不能出现任何写入/删除/创建注册表调用的接口名。
    source = (root / "dreamav" / "privacy.py").read_text(encoding="utf-8")
    for forbidden in ("SetValue", "SetValueEx", "DeleteKey", "DeleteValue", "CreateKey", "CreateKeyEx"):
        assert f"winreg.{forbidden}" not in source
    assert "winreg.OpenKey" in source and "winreg.EnumKey" in source and "winreg.QueryValueEx" in source


def test_open_privacy_settings_uses_shell_uri_without_touching_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    import dreamav.privacy as privacy_module

    opened: list[str] = []
    if os.name == "nt":
        monkeypatch.setattr(privacy_module.os, "startfile", lambda uri: opened.append(uri), raising=False)
        result = privacy_module.open_windows_privacy_settings()
        assert result["ok"] is True and result["uri"] == "ms-settings:privacy"
        assert opened == ["ms-settings:privacy"]
        assert "系统界面" in result["note"]
    else:
        result = privacy_module.open_windows_privacy_settings()
        assert result["ok"] is False and opened == []
    source = (Path(__file__).resolve().parent.parent / "dreamav" / "privacy.py").read_text(encoding="utf-8")
    assert 'PRIVACY_SETTINGS_URI = "ms-settings:privacy"' in source
    for forbidden in ("winreg.SetValue", "winreg.SetValueEx", "winreg.DeleteKey", "winreg.CreateKey"):
        assert forbidden not in source

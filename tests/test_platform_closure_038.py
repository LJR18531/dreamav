"""0.38.0 平台闭环回归：场景多信号防抖、启动项降误报、驱动规则同步、网址桥接、零信任文件联动。"""
from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from dreamav.guard.core import Guard
from dreamav.guard.experience import ExperienceCenter


# ------------------------------------------------------------------ 场景识别
def test_scenario_multi_signal_and_collab_not_meeting(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "experience.json")
    # 协作软件普通窗口只算办公，不再误判为会议免打扰。
    office = exp.detect_scenario(foreground="Feishu.exe", window_title="飞书 - 产品群")
    assert office["scenario"] == "office" and office["auto_dnd"] is False
    # 同一协作软件出现会议标题时才判会议。
    meet = exp.detect_scenario(foreground="Feishu.exe", window_title="视频会议 - 飞书")
    assert meet["scenario"] == "meeting" and meet["auto_dnd"] is True
    assert any("会议窗口标题" in item for item in meet["evidence"])
    # 专用会议客户端前台直接判定。
    zoom = exp.detect_scenario(foreground="Zoom.exe", window_title="Zoom")
    assert zoom["scenario"] == "meeting"
    # 浏览器网页会议依靠窗口标题识别。
    web = exp.detect_scenario(foreground="chrome.exe", window_title="项目周会 - 视频会议 - Chrome")
    assert web["scenario"] == "meeting"
    # 浏览器普通页面 + 全屏不直接触发会议/游戏。
    full = exp.detect_scenario(foreground="chrome.exe", window_title="文档", fullscreen=True)
    assert full["scenario"] == "default" and full["fullscreen"] is True
    assert any("浏览器全屏" in item for item in full["evidence"])
    # 游戏平台商店页面不算游戏，进入游戏全屏才算。
    store = exp.detect_scenario(foreground="steam.exe", window_title="Steam 商店")
    assert store["scenario"] == "default"
    game = exp.detect_scenario(foreground="steam.exe", window_title="Counter-Strike 2",
                               fullscreen=True)
    assert game["scenario"] == "game" and game["confidence"] >= 0.95 and game["auto_dnd"] is True


def test_scenario_auto_polling_requires_confirmation(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "experience.json")
    exp.detect_scenario(foreground="explorer.exe", window_title="桌面")
    first = exp.detect_scenario(foreground="Teams.exe", window_title="Microsoft Teams", auto=True)
    assert first["scenario"] == "default" and first["changed"] is False
    assert first["candidate"] == "meeting" and first["pending_count"] == 1
    assert first["pending_required"] == 2
    status = exp.scenario_status()
    assert status["pending"] and status["pending"]["scenario"] == "meeting"
    second = exp.detect_scenario(foreground="Teams.exe", window_title="Microsoft Teams", auto=True)
    assert second["scenario"] == "meeting" and second["changed"] is True
    # 切走后同样防抖：第一次仍保持会议，第二次才回默认。
    third = exp.detect_scenario(foreground="explorer.exe", window_title="桌面", auto=True)
    assert third["scenario"] == "meeting" and third["candidate"] == "default"
    fourth = exp.detect_scenario(foreground="explorer.exe", window_title="桌面", auto=True)
    assert fourth["scenario"] == "default" and fourth["changed"] is True
    # 手工/API 检测不受防抖影响。
    manual = exp.detect_scenario(foreground="Zoom.exe", window_title="Zoom", auto=False)
    assert manual["scenario"] == "meeting" and manual["candidate"] == ""
    # 确认轮数可配置并限制范围。
    configured = exp.configure_scenario({"scenario_confirm_polls": 3})
    assert configured["ok"] is True
    exp.detect_scenario(foreground="explorer.exe", window_title="桌面", auto=False)
    a = exp.detect_scenario(foreground="Teams.exe", auto=True)
    b = exp.detect_scenario(foreground="Teams.exe", auto=True)
    c = exp.detect_scenario(foreground="Teams.exe", auto=True)
    assert a["pending_count"] == 1 and b["pending_count"] == 2
    assert a["scenario"] == "default" and b["scenario"] == "default"
    assert c["scenario"] == "meeting" and c["changed"] is True


# ------------------------------------------------------------------ 启动项降误报
def test_startup_scoring_reduces_false_positives() -> None:
    from dreamav.gui_web.ops import enrich_startup_items

    items = [
        {"id": "trusted_user", "name": "Updater", "command": r"C:\Users\a\AppData\Local\App\updater.exe",
         "path": r"C:\Users\a\AppData\Local\App\updater.exe", "exists": True, "enabled": True,
         "source": "HKCU Run", "trusted_publisher": True, "signature_status": "ok",
         "signature_verified": True, "user_writable": True},
        {"id": "verified_user", "name": "SignedApp", "command": r"C:\Users\a\App\app.exe",
         "path": r"C:\Users\a\App\app.exe", "exists": True, "enabled": True,
         "source": "HKCU Run", "trusted_publisher": False, "signature_status": "ok",
         "signature_verified": True, "user_writable": True},
        {"id": "programdata", "name": "ServiceTray", "command": r"C:\ProgramData\Vendor\tray.exe",
         "path": r"C:\ProgramData\Vendor\tray.exe", "exists": True, "enabled": True,
         "source": "HKLM Run", "trusted_publisher": True, "signature_status": "ok",
         "signature_verified": True, "user_writable": False},
        {"id": "lnk", "name": "Unresolved.lnk", "command": r"C:\Users\a\Startup\Unresolved.lnk",
         "path": r"C:\Users\a\Startup\Unresolved.lnk", "lnk_path": r"C:\Users\a\Startup\Unresolved.lnk",
         "resolved": False, "exists": True, "enabled": True, "source": "启动目录",
         "trusted_publisher": False, "signature_status": "unparsable", "user_writable": True},
    ]
    out = {x["id"]: x for x in enrich_startup_items(items)}
    assert out["trusted_user"]["risk_level"] == "none" and out["trusted_user"]["risk_score"] == 0
    assert out["trusted_user"]["trust_label"] == "可信发布者签名"
    assert out["verified_user"]["risk_level"] == "low" and out["verified_user"]["risk_score"] == 4
    assert out["verified_user"]["trust_label"] == "已签名（证书链有效）"
    assert out["programdata"]["risk_level"] == "none"
    assert "临时/下载目录" not in out["programdata"]["risk_tags"]
    assert out["lnk"]["risk_level"] == "low"
    assert "快捷方式未解析" in out["lnk"]["risk_tags"]


def test_lnk_target_resolution(tmp_path: Path) -> None:
    from dreamav.scan import startup

    assert startup._resolve_lnk(str(tmp_path / "missing.lnk")) == ("", "")
    if os.name != "nt":
        pytest.skip("Windows only")
    try:
        import pythoncom  # type: ignore[import-not-found]
        import win32com.client  # type: ignore[import-not-found]
    except Exception:
        pytest.skip("win32com unavailable")
    link = tmp_path / "demo.lnk"
    pythoncom.CoInitialize()
    shell = win32com.client.Dispatch("WScript.Shell")
    shortcut = shell.CreateShortcut(str(link))
    shortcut.TargetPath = r"C:\Windows\System32\notepad.exe"
    shortcut.Arguments = "--dreamav-test"
    shortcut.Save()
    shortcut = None
    shell = None
    pythoncom.CoUninitialize()
    target, args = startup._resolve_lnk(str(link))
    assert target.lower() == r"c:\windows\system32\notepad.exe"
    assert args == "--dreamav-test"


# ------------------------------------------------------------------ 驱动规则同步
class _FakeDriverControl:
    def __init__(self, status: dict) -> None:
        self._status = status

    def status(self) -> dict:
        return dict(self._status)


class _FakeDriverGuard:
    def __init__(self) -> None:
        self.enabled = False
        self.block_names: tuple[str, ...] = ()
        self.allow_names: tuple[str, ...] = ()
        self.hashes: tuple[bytes, ...] = ()
        self.applied: dict | None = None

    def set_lists(self, block_names=None, allow_names=None) -> None:
        if block_names is not None:
            self.block_names = tuple(sorted(block_names))
        if allow_names is not None:
            self.allow_names = tuple(sorted(allow_names))

    def apply(self) -> dict:
        self.applied = {"block": self.block_names, "allow": self.allow_names,
                        "hashes": [h.hex() for h in self.hashes]}
        return {"ok": True, "enabled": True, "block_count": len(self.block_names),
                "allow_count": len(self.allow_names), "hash_count": len(self.hashes)}


def test_driver_control_rules_sync_to_kernel(monkeypatch) -> None:
    from dreamav.guard import driver_blocklist

    monkeypatch.setattr(driver_blocklist, "hashes", lambda: ["ab" * 32, "ef" * 32])
    status = {
        "ok": True, "enabled": True,
        "rules": [
            {"enabled": True, "action": "block", "driver": r"C:\Drivers\evil.sys"},
            {"enabled": True, "action": "block", "driver": "cd" * 32},
            {"enabled": True, "action": "allow", "driver": "ignored.sys"},
            {"enabled": False, "action": "block", "driver": "disabled.sys"},
        ],
        "exceptions": [
            {"enabled": True, "match_type": "hash", "value": "ef" * 32},
            {"enabled": True, "match_type": "path",
             "value": r"C:\Windows\System32\drivers\allowedx.sys"},
            {"enabled": False, "match_type": "path", "value": r"C:\x\off.sys"},
        ],
    }
    guard = Guard.__new__(Guard)
    guard._advanced = SimpleNamespace(driver=_FakeDriverControl(status))
    guard._driver_guard = _FakeDriverGuard()
    guard._driver_block_names = ("bad.sys",)
    guard._driver_allow_names = ()
    guard._driver_blocklist = {}
    guard._driver_control_sync = {}
    res = guard.reapply_driver_policy()
    assert res["ok"] is True
    fake = guard._driver_guard
    assert fake.block_names == ("bad.sys", "evil.sys")
    assert fake.allow_names == ("allowedx.sys",)
    assert [h.hex() for h in fake.hashes] == ["ab" * 32, "cd" * 32]
    sync = guard._driver_control_sync
    assert sync["active"] is True and sync["rules"] == 2 and sync["exceptions"] == 2
    assert sync["kernel_hash_count"] == 2
    assert guard._driver_blocklist["control_sync"]["active"] is True

    # 关闭驱动控制总开关后，规则不再下发，只保留内置漏洞名单。
    guard._advanced = SimpleNamespace(driver=_FakeDriverControl({**status, "enabled": False}))
    res2 = guard.reapply_driver_policy()
    assert res2["sync"]["active"] is False
    assert fake.block_names == ("bad.sys",)
    assert fake.allow_names == ()
    # 总开关关闭时驱动控制例外不再覆盖内置漏洞驱动哈希名单。
    assert [h.hex() for h in fake.hashes] == ["ab" * 32, "ef" * 32]


# ------------------------------------------------------------------ 浏览器网址桥接
def test_url_lookup_bridge_uses_experience_classifier(tmp_path: Path, monkeypatch) -> None:
    from dreamav.gui_web.api import WebApi
    from dreamav.scan import url_library

    monkeypatch.setattr(url_library, "lookup_domain", lambda domain: None)
    api = WebApi()
    exp = ExperienceCenter(tmp_path / "experience.json")
    api._security_suite = SimpleNamespace(experience=exp)
    bad = api.url_lookup("steamcomunnity-login.example-steam.com",
                         "http://steamcomunnity-login.example-steam.com/")
    assert bad["ok"] is True and bad["block"] is True and bad["malicious"] is True
    assert bad["action"] == "browser_page_block"
    assert exp._state["stats"]["url_blocked"] >= 1
    safe = api.url_lookup("www.example.com", "https://www.example.com/docs")
    assert safe["ok"] is True and safe["block"] is False and safe["malicious"] is False
    # 旧域名库调用保持兼容。
    monkeypatch.setattr(url_library, "lookup_domain",
                        lambda domain: {"domain": "bad-one.com", "categories": "恶意"})
    lib = api.url_lookup("login.bad-one.com")
    assert lib["ok"] is True and lib["found"] is True and lib["block"] is True
    assert lib["item"]["domain"] == "bad-one.com"


# ------------------------------------------------------------------ 零信任文件联动
def test_zero_trust_file_check_records_without_claiming_block() -> None:
    seen: list[tuple[str, str]] = []

    class FakeZeroTrust:
        def check(self, process_path: str, target_path: str) -> dict:
            seen.append((process_path, target_path))
            return {"ok": True, "protected": True, "action": "ask",
                    "reason": "unsigned_write", "target": target_path}

    guard = Guard.__new__(Guard)
    guard._advanced = SimpleNamespace(zero_trust=FakeZeroTrust())
    res = guard._zero_trust_file_check(r"C:\Users\a\Documents\report.docx", "ransomware.decoy")
    assert seen == [("", r"C:\Users\a\Documents\report.docx")]
    assert res["protected"] is True
    assert res["trigger"] == "ransomware.decoy"
    assert res["attribution"] == "unknown"
    assert res["enforced"] is False


def test_browser_extension_passes_full_url_to_bridge() -> None:
    root = Path(__file__).resolve().parents[1]
    source = (root / "browser-extension" / "service-worker.js").read_text(encoding="utf-8")
    assert "/api/url_lookup?domain=" in source
    assert "&url=${encodeURIComponent(rawUrl)}" in source
    assert "data.block || data.found" in source
    manifest = (root / "browser-extension" / "manifest.json").read_text(encoding="utf-8")
    assert "火绒" not in manifest
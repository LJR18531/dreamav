from __future__ import annotations

from pathlib import Path

import pytest

from dreamav import guard as guard_pkg
from dreamav.guard.presets import (
    DEFAULT_PRESET,
    DEFENSE_PRESETS,
    get_preset,
    preset_ids,
    public_presets,
    resolve_guard_options,
)
from dreamav.guard.rules import RuleSet
from dreamav.gui_web import api as api_mod
from dreamav.gui_web.api import WebApi
from dreamav.onboarding import complete_guide, load_marker


class _FakeConfig:
    def __init__(self, values: dict | None = None) -> None:
        self.values = dict(values or {})
        self.saved = False

    def get(self, key: str, default=None):
        return self.values.get(key, default)

    def set(self, key: str, value) -> None:
        self.values[key] = value

    def save(self) -> None:
        self.saved = True


def test_presets_public_shape_and_defaults() -> None:
    assert preset_ids() == ("balanced", "strict", "monitor")
    assert DEFAULT_PRESET == "balanced"
    assert len(DEFENSE_PRESETS) == 3
    public = public_presets()
    assert [item["id"] for item in public] == ["balanced", "strict", "monitor"]
    balanced = public[0]
    assert balanced["recommended"] is True
    assert balanced["options"]["mode"] == "protect"
    assert balanced["options"]["hardening"] == "alert"
    assert balanced["options"]["behavior_action"] == "alert"
    assert public[1]["options"]["hardening"] == "restore"
    assert public[1]["options"]["behavior_action"] == "suspend"
    assert public[1]["options"]["sensitive_action"] == "block"
    assert public[2]["options"]["mode"] == "monitor"
    assert public[2]["options"]["r0_block"] is False
    assert get_preset("unknown")["id"] == "balanced"
    assert get_preset(None)["id"] == "balanced"


def test_resolve_guard_options_merges_preset_backend_and_explicit_overrides() -> None:
    resolved = resolve_guard_options(None, preset_id="balanced", backend="r0", r0_available=True)
    assert resolved["mode"] == "protect"
    assert resolved["preset"] == "balanced"
    assert resolved["r0_block"] is True
    assert resolved["r0_registry_block"] is True
    assert resolved["key_process_protection"] is True
    assert resolved["self_ppl"] is True

    # 仅监控档位不会因为选了 R0 就打开阻断类功能
    monitor = resolve_guard_options(None, preset_id="monitor", backend="r0", r0_available=True)
    assert monitor["mode"] == "monitor"
    assert monitor["r0_block"] is False
    assert monitor["key_process_protection"] is False

    # R0 不可用时保持档位默认值
    unavailable = resolve_guard_options(None, preset_id="strict", backend="r0", r0_available=False)
    assert unavailable["mode"] == "protect"
    assert unavailable["hardening"] == "restore"
    assert unavailable["r0_block"] is True  # strict 档位本身开启

    # 显式传入的字段优先（用户手动取消勾选也要尊重）
    explicit = resolve_guard_options(
        {"mode": "monitor", "r0_block": False, "file": False, "preset": "ignored"},
        preset_id="strict", backend="r0", r0_available=True)
    assert explicit["mode"] == "monitor"
    assert explicit["r0_block"] is False
    assert explicit["file"] is False
    assert explicit["hardening"] == "restore"
    assert explicit["preset"] == "strict"


def test_backend_get_returns_rich_status_and_presets(monkeypatch: pytest.MonkeyPatch) -> None:
    api = WebApi()
    cfg = _FakeConfig({"security.backend": "r0", "guard.preset": "strict"})
    monkeypatch.setattr(api_mod, "load_config", lambda: cfg)
    monkeypatch.setattr(api, "_wesp_overview", lambda: {
        "installed": True, "loadable": True, "admin": True, "test_mode": False,
        "ready": True, "available": True, "running": False, "state": "stopped",
        "windows": "10.0", "error": "", "events": 0,
    })
    monkeypatch.setattr(api, "_r0_status", lambda: {
        "available": True, "ready": True, "read_only": False, "driver_version_text": "0.20.1",
        "mode": "block", "error": "",
    })
    api._guard = None
    backend = api.backend_get()
    assert backend["ok"] is True
    assert backend["backend"] == "r0"
    assert backend["preset"] == "strict"
    assert backend["recommended"] == "r0"
    assert backend["effective"] == "none"
    assert backend["guard_running"] is False
    assert [item["id"] for item in backend["options"]] == ["wesp", "r0"]
    wesp_opt, r0_opt = backend["options"]
    assert wesp_opt["available"] is True and wesp_opt["tag"] == "微软平台"
    assert r0_opt["available"] is True and r0_opt["tag"] == "可阻断"
    assert len(backend["presets"]) == 3
    assert backend["presets"][0]["options"]["mode"] == "protect"
    assert backend["wesp"]["ready"] is True


def test_backend_set_persists_backend_and_preset(monkeypatch: pytest.MonkeyPatch) -> None:
    api = WebApi()
    cfg = _FakeConfig({"security.backend": "wesp", "guard.preset": "balanced"})
    monkeypatch.setattr(api_mod, "load_config", lambda: cfg)
    api._guard = None

    bad = api.backend_set("unknown")
    assert bad["ok"] is False and "backend" in bad["error"]
    bad_preset = api.backend_set("r0", "turbo")
    assert bad_preset["ok"] is False and "档位" in bad_preset["error"]

    result = api.backend_set("r0", "strict")
    assert result["ok"] is True
    assert result["backend"] == "r0"
    assert result["preset"] == "strict"
    assert result["restart_required"] is False
    assert cfg.values["security.backend"] == "r0"
    assert cfg.values["guard.preset"] == "strict"
    assert cfg.saved is True

    # 只切后端时保留已保存档位
    again = api.backend_set("wesp")
    assert again["ok"] is True and again["preset"] == "strict"
    assert cfg.values["security.backend"] == "wesp"


def test_backend_set_reports_restart_required_when_running(monkeypatch: pytest.MonkeyPatch) -> None:
    api = WebApi()
    cfg = _FakeConfig({"security.backend": "wesp"})
    monkeypatch.setattr(api_mod, "load_config", lambda: cfg)
    api._guard = type("G", (), {"running": True})()
    result = api.backend_set("r0", "balanced")
    assert result["ok"] is True
    assert result["restart_required"] is True
    assert "重新启动" in result["note"]


def _fake_guard_cls(captured: list[dict]):
    class FakeGuard:
        def __init__(self, options, engine_factory=None, rules=None):
            captured.append(dict(options))
            self.options = options
            self.running = False

        def start(self, cancel=None):
            self.running = True
            return {"ok": True, "running": True}

    return FakeGuard


def test_guard_start_applies_saved_preset_and_r0_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    api = WebApi()
    api._guard_ruleset = None
    cfg = _FakeConfig({"security.backend": "r0", "guard.preset": "balanced", "wesp.enabled": True})
    monkeypatch.setattr(api_mod, "load_config", lambda: cfg)
    monkeypatch.setattr(api, "_r0_status", lambda: {
        "available": True, "ready": True, "read_only": False, "driver_version_text": "0.20.1", "error": "",
    })
    monkeypatch.setattr(api, "_wesp_monitor", None)
    captured: list[dict] = []
    monkeypatch.setattr(guard_pkg, "Guard", _fake_guard_cls(captured))
    api._guard = None

    result = api.guard_start()
    assert result["ok"] is True
    assert result["backend"] == "r0"
    assert result["preset"] == "balanced"
    assert result["wesp"] is None
    assert captured and captured[0]["mode"] == "protect"
    assert captured[0]["r0_block"] is True
    assert captured[0]["r0_registry_block"] is True
    assert captured[0]["key_process_protection"] is True
    api._guard = None


def test_guard_start_with_explicit_preset_overrides_and_monitor_keeps_r0_off(monkeypatch: pytest.MonkeyPatch) -> None:
    api = WebApi()
    cfg = _FakeConfig({"security.backend": "r0", "guard.preset": "strict"})
    monkeypatch.setattr(api_mod, "load_config", lambda: cfg)
    monkeypatch.setattr(api, "_r0_status", lambda: {"available": True, "driver_version_text": "1.0", "error": ""})
    monkeypatch.setattr(api, "_wesp_monitor", None)
    captured: list[dict] = []
    monkeypatch.setattr(guard_pkg, "Guard", _fake_guard_cls(captured))
    api._guard = None

    result = api.guard_start({"preset": "monitor"})
    assert result["ok"] is True
    assert result["preset"] == "monitor"
    assert captured[0]["mode"] == "monitor"
    assert captured[0]["r0_block"] is False
    assert captured[0]["key_process_protection"] is False
    api._guard = None

    # 旧式部分参数调用不再被静默套用档位
    captured.clear()
    result = api.guard_start({"mode": "monitor", "file": True})
    assert result["ok"] is True
    assert captured[0]["mode"] == "monitor"
    assert "r0_block" not in captured[0]
    api._guard = None


def test_guard_start_wesp_backend_starts_wesp(monkeypatch: pytest.MonkeyPatch) -> None:
    api = WebApi()
    cfg = _FakeConfig({"security.backend": "wesp", "guard.preset": "balanced", "wesp.enabled": True})
    monkeypatch.setattr(api_mod, "load_config", lambda: cfg)
    monkeypatch.setattr(api, "_r0_status", lambda: {"available": False, "error": "not installed"})
    called: list[bool] = []
    monkeypatch.setattr(api, "wesp_start", lambda: (called.append(True) or {"ok": True, "state": "monitor"}))
    captured: list[dict] = []
    monkeypatch.setattr(guard_pkg, "Guard", _fake_guard_cls(captured))
    api._guard = None

    result = api.guard_start()
    assert result["ok"] is True
    assert result["backend"] == "wesp"
    assert result["wesp"] == {"ok": True, "state": "monitor"}
    assert called == [True]
    assert captured[0]["mode"] == "protect"
    api._guard = None


def test_guard_start_r0_unavailable_reports_fallback_note(monkeypatch: pytest.MonkeyPatch) -> None:
    api = WebApi()
    cfg = _FakeConfig({"security.backend": "r0", "guard.preset": "balanced"})
    monkeypatch.setattr(api_mod, "load_config", lambda: cfg)
    monkeypatch.setattr(api, "_r0_status", lambda: {"available": False, "error": "driver not loaded"})
    monkeypatch.setattr(api, "_wesp_monitor", None)
    captured: list[dict] = []
    monkeypatch.setattr(guard_pkg, "Guard", _fake_guard_cls(captured))
    api._guard = None

    result = api.guard_start()
    assert result["ok"] is True
    assert result["backend"] == "r0"
    assert "回退" in result["backend_note"] or "不可用" in result["backend_note"]
    api._guard = None


def test_wesp_file_event_hits_file_rule_and_skips_scan(tmp_path: Path) -> None:
    api = WebApi()
    seen: list[dict] = []
    rules = RuleSet(tmp_path / "rules.json", tmp_path, tmp_path)
    rule, error = rules.add_rule("保护重要文件", "file", r"C:\Temp\important.txt", "alert",
                                 severity="high")
    assert rule is not None and not error

    class FakeGuard:
        running = True

        def __init__(self, ruleset):
            self.rules = ruleset

        def record_external_event(self, kind, action, path="", verdict="info",
                                  score=0.0, detail="", **extra):
            seen.append({"kind": kind, "action": action, "path": path, "verdict": verdict,
                         "detail": detail, **extra})

        def scan_external_file(self, path, source="wesp"):
            raise AssertionError("命中文件规则后不应再走扫描")

    guard = FakeGuard(rules)
    api._on_wesp_event(guard, {
        "event": "file_create",
        "path": r"C:\Temp\important.txt",
        "image": r"C:\Temp\drop.exe",
    })
    assert seen and seen[0]["kind"] == "file"
    assert seen[0]["action"] == "wesp_file_rule"
    assert seen[0]["rule"] == rule.id
    assert seen[0]["verdict"] == "suspicious"
    assert seen[0]["backend"] == "wesp"


def test_complete_guide_records_backend_and_preset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    marker = complete_guide(tmp_path, backend="r0", preset="strict")
    assert marker["guide_version"] == 3
    assert marker["guide_backend"] == "r0"
    assert marker["guide_preset"] == "strict"
    assert marker["guide_completed_at"] > 0
    assert "guide_skipped_at" not in marker
    reloaded = load_marker(tmp_path)
    assert reloaded["guide_backend"] == "r0" and reloaded["guide_preset"] == "strict"

    skipped = complete_guide(tmp_path, skipped=True)
    assert "guide_skipped_at" in skipped
    assert skipped["guide_backend"] == "r0"  # 跳过不会覆盖之前记录

    import dreamav.onboarding as onboarding_mod

    captured: list[dict] = []

    def fake_complete_guide(data_dir=None, *, skipped=False, backend=None, preset=None):
        captured.append({"skipped": skipped, "backend": backend, "preset": preset})
        return {"ok": True}

    monkeypatch.setattr(onboarding_mod, "complete_guide", fake_complete_guide)
    api = WebApi()
    result = api.onboarding_guide_complete(False, "r0", "strict")
    assert result["ok"] is True
    assert captured == [{"skipped": False, "backend": "r0", "preset": "strict"}]
    api.onboarding_guide_complete(True, "", "")
    assert captured[-1] == {"skipped": True, "backend": None, "preset": None}

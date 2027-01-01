"""0.87.0 回归：可选绿豆 TTS、Rust 内置 API 规则评估器与主动防御无副作用自检。"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from dreamav.api_guard import normalize_api_call
from dreamav.guard import api_rulepack as rp
from dreamav.guard.ai_assistant import (
    AI_SCHEMA,
    DEFAULT_TTS_ASSET_BASE_URL,
    GuardAiAssistant,
    TTS_ENGINES,
    _clamp_loaded_config,
)
from dreamav.guard.api_defense import (
    ApiDefenseManager,
    run_api_defense_self_test,
)


def _ctx(api: str, *, image: str = r"C:\Users\Public\dropper.exe", **extra):
    raw = {
        "api": api, "pid": 1000, "create_time": 10,
        "image": image, "target_pid": 2000,
        "target_image": r"C:\Windows\System32\victim.exe",
    }
    raw.update(extra)
    return normalize_api_call(raw)


# --------------------------------------------------------------- TTS 配置与界面
def test_tts_config_defaults_catalog_and_validation(tmp_path: Path):
    path = tmp_path / "ai.json"
    ai = GuardAiAssistant(config_path=path)
    status = ai.status()
    cfg = status["config"]
    assert cfg["tts_enabled"] is False
    assert cfg["tts_engine"] == "lvdou"
    assert cfg["tts_asset_base_url"] == DEFAULT_TTS_ASSET_BASE_URL == ""
    assert cfg["tts_speed"] == 1.0
    assert cfg["tts_auto_read"] is True
    assert cfg["tts_max_chars"] == 600
    assert status["tts_engines"][0]["id"] == "lvdou"
    assert status["tts_engines"][0]["homepage"] == "https://github.com/di404/lvdou-tts"
    assert status["tts_engines"][0]["default_asset_base_url"] == ""
    assert status["tts_engines"][0]["local_assets"]["available"] is True
    assert status["tts_assets"]["available"] is True
    assert status["tts_assets"]["file_count"] == 4
    assert status["tts_assets"]["total_bytes"] == 128662
    assert status["tts_assets"]["missing"] == [] and status["tts_assets"]["invalid"] == []
    assert TTS_ENGINES[0]["asset_files"] == [
        "lvdou.wasm", "models/lvdou.lvd", "g2p.wasm", "models/g2p.zg2u",
    ]

    saved = ai.configure({
        "tts_enabled": True, "tts_auto_read": False, "tts_speed": 1.25,
        "tts_max_chars": 900, "tts_asset_base_url": "http://127.0.0.1:8137",
    })
    assert saved["ok"] is True, saved
    assert saved["config"]["tts_enabled"] is True
    assert saved["config"]["tts_auto_read"] is False
    assert saved["config"]["tts_speed"] == 1.25
    assert saved["config"]["tts_max_chars"] == 900
    assert saved["config"]["tts_asset_base_url"] == "http://127.0.0.1:8137/"
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["schema"] == AI_SCHEMA
    assert raw["tts_asset_base_url"] == "http://127.0.0.1:8137/"

    reloaded = GuardAiAssistant(config_path=path)
    assert reloaded.status()["config"]["tts_enabled"] is True
    assert reloaded.status()["config"]["tts_speed"] == 1.25

    for bad_url in ("javascript:alert(1)", "ftp://example.com/tts",
                    "https://user:pass@example.com/tts", "https://example.com/a b"):
        result = ai.configure({"tts_asset_base_url": bad_url})
        assert result["ok"] is False, bad_url
        assert "TTS" in result["error"] or "资源地址" in result["error"]
    assert ai.configure({"tts_speed": 9})["ok"] is False
    assert ai.configure({"tts_max_chars": 10})["ok"] is False
    assert ai.configure({"tts_engine": "unknown-engine"})["ok"] is False
    # 失败的配置不得覆盖已保存状态
    assert ai.status()["config"]["tts_asset_base_url"] == "http://127.0.0.1:8137/"
    # 空串是合法值：切回随程序内置的本地 lvdou/ 资源
    assert ai.configure({"tts_asset_base_url": ""})["ok"] is True
    assert ai.status()["config"]["tts_asset_base_url"] == ""
    # 0.87.0 旧默认官方 Pages 地址在加载旧配置时自动迁移为本地
    legacy = _clamp_loaded_config({
        "tts_asset_base_url": "https://di404.github.io/lvdou-tts/",
    })
    assert legacy["tts_asset_base_url"] == ""


def test_tts_loaded_config_is_clamped_against_corrupt_values():
    cfg = _clamp_loaded_config({
        "tts_enabled": "yes", "tts_auto_read": "off", "tts_engine": "evil",
        "tts_asset_base_url": "javascript:alert(1)", "tts_speed": 99,
        "tts_max_chars": -5,
    })
    assert cfg["tts_enabled"] is True
    assert cfg["tts_auto_read"] is False
    assert cfg["tts_engine"] == "lvdou"
    assert cfg["tts_asset_base_url"] == DEFAULT_TTS_ASSET_BASE_URL
    assert cfg["tts_speed"] == 1.0
    assert cfg["tts_max_chars"] == 600


def test_lvdou_tts_webui_wiring_static():
    root = Path(__file__).resolve().parents[1]
    webui = root / "dreamav/gui_web/webui"
    html = (webui / "index.html").read_text(encoding="utf-8")
    js = (webui / "app.js").read_text(encoding="utf-8")
    tts = (webui / "lvdou_tts.js").read_text(encoding="utf-8")
    api_py = (root / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    server_py = (root / "dreamav/gui_web/server.py").read_text(encoding="utf-8")

    for element_id in (
        "ai-tts-enabled", "ai-tts-auto-read", "ai-tts-speed",
        "ai-tts-max-chars", "ai-tts-asset-base", "ai-tts-test",
        "ai-tts-stop", "ai-tts-note", "api-defense-selftest-btn",
        "api-defense-selftest-result", "api-defense-recommend-btn",
    ):
        assert f'id="{element_id}"' in html, element_id
    assert "留空使用内置本地资源 lvdou/" in html
    assert "di404.github.io/lvdou-tts" not in html
    assert "di404.github.io/lvdou-tts" not in js
    assert html.index('<script src="lvdou_tts.js"></script>') < html.index('<script src="app.js"></script>')
    for token in (
        "DreamAvLvdouTts", "tts_plan", "tts_pitch", "tts_render", "tts_ptr",
        "g2p_convert", "mixdown", "lvdou.wasm", "g2p.wasm",
        "models/lvdou.lvd", "models/g2p.zg2u",
    ):
        assert token in tts, token
    for token in (
        "function aiTtsSpeak", "function testAiTts", "function stopAiTts",
        "function maybeAutoReadAiReply", "function runApiDefenseSelfTest",
        "function applyRecommendedApiDefensePolicy",
        "data-ai-speak", "api_defense_self_test", "tts_asset_base_url",
        "localBase", "no-cache",
    ):
        assert token in js or token in tts, token
    assert "def api_defense_self_test" in api_py
    assert '"api_defense_self_test"' in server_py


# ---------------------------------------------------- 主动防御规则 Rust 评估器
def test_rust_apirules_backend_loads_all_rules():
    status = rp.warmup(wait=True)
    assert status["state"] == "ready", status
    assert status["rule_count"] == len(rp.BUILTIN_API_RULES) >= 700
    assert rp.rust_backend_status()["state"] == "ready"


@pytest.mark.parametrize(
    ("api", "kwargs"),
    [
        ("WriteProcessMemory",
         {"target_image": r"C:\Windows\System32\lsass.exe", "desired_access": 0x1FFFFF}),
        ("CreateProcessW",
         {"command_line": "powershell.exe -NoP -EncodedCommand SQBFAFgA"}),
        ("RegSetValueExW",
         {"registry_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\x",
          "value_name": "x", "value_data": "powershell -enc SQBFAFgA"}),
        ("NtOpenProcess", {"image": r"C:\Program Files\Vendor\App\app.exe",
                           "target_image": r"C:\Program Files\Vendor\Client.exe"}),
        ("NtProtectVirtualMemory",
         {"target_image": r"C:\Windows\System32\victim.exe",
          "protection": 0x40, "size": 4096}),
    ],
)
def test_rust_apirules_matches_python_fallback(api, kwargs):
    rp.warmup(wait=True)
    context = _ctx(api, **kwargs)
    rust_matches = rp.evaluate_builtin_api_rules(context, limit=8)
    saved_state = rp._RUST_STATE
    try:
        rp._RUST_STATE = "disabled"
        python_matches = rp.evaluate_builtin_api_rules(context, limit=8)
    finally:
        rp._RUST_STATE = saved_state
    assert rust_matches == python_matches
    assert any(row["rule_id"] == "dreamav.api.memory_injection.remote_write_lsass"
               for row in rust_matches) is (api == "WriteProcessMemory")


def test_rust_apirules_path_wildcards_case_sorting_and_limit():
    rp.warmup(wait=True)
    base = {
        "event": "api_call",
        "api": {"name": "NtWriteVirtualMemory", "operation": "write", "remote": True},
        "subject": {"pid": 1, "image": r"C:\USERS\PUBLIC\tool.exe"},
        "object": {
            "target_pid": 4, "target_image": r"C:/Windows/System32/LSASS.EXE/",
            "remote": True, "synchronous": True,
        },
    }
    rust = rp.evaluate_builtin_api_rules(base, limit=2)
    saved_state = rp._RUST_STATE
    try:
        rp._RUST_STATE = "disabled"
        python = rp.evaluate_builtin_api_rules(base, limit=2)
    finally:
        rp._RUST_STATE = saved_state
    assert rust == python
    assert len(rust) == 2
    assert rust[0]["rule_id"] == "dreamav.api.memory_injection.remote_write_lsass"
    assert rust[0]["score"] >= rust[1]["score"]

    # 单级目录匹配与 Python 回退保持等价（< 与 > 通配符在 Rust 单测中覆盖）
    one_level = dict(base)
    one_level["subject"] = {"pid": 1, "image": r"C:\Windows\System32\cmd.exe"}
    one_level["object"] = dict(base["object"], target_image=r"C:\Windows\System32\victim.exe")
    saved_state = rp._RUST_STATE
    try:
        rp._RUST_STATE = "disabled"
        expected = rp.evaluate_builtin_api_rules(one_level)
    finally:
        rp._RUST_STATE = saved_state
    assert rp.evaluate_builtin_api_rules(one_level) == expected


# --------------------------------------------------------- 主动防御自检闭环
def test_api_defense_self_test_passes_without_touching_real_manager():
    manager = ApiDefenseManager(
        {"kernel_guard_enabled": False, "builtin_api_rules": True},
        kernel_client_factory=lambda: None,
    )
    try:
        before = manager.status()["stats"]
        result = run_api_defense_self_test({"mode": "monitor"})
        after = manager.status()["stats"]
        assert result["ok"] is True, result
        assert result["passed"] == result["total"] == 5
        assert result["failed"] == 0
        assert result["backend"] == "rust"
        ids = [case["id"] for case in result["cases"]]
        assert ids == [
            "rust_backend", "behavior_block", "rulepack_block",
            "benign_quiet", "scope_allow",
        ]
        assert all(case["passed"] for case in result["cases"])
        rulepack_case = next(case for case in result["cases"] if case["id"] == "rulepack_block")
        assert "远程写" in rulepack_case["detail"] or "remote_write_lsass" in rulepack_case["detail"]
        assert "Rust" in rulepack_case["detail"]
        assert before == after, "自检不应写入真实防护统计"
    finally:
        manager.close()


def test_web_api_and_server_allow_api_defense_self_test(monkeypatch: pytest.MonkeyPatch):
    import dreamav.gui_web.api as api_mod
    from dreamav.gui_web.server import _ACCESS_PROTECTED, _ALLOWED, _GUARD_WRITES

    assert "api_defense_self_test" in _ALLOWED
    assert "api_defense_self_test" not in _GUARD_WRITES
    assert "api_defense_self_test" not in _ACCESS_PROTECTED

    class MemoryConfig:
        def __init__(self):
            self.values = {}
        def get(self, key, default=None):
            return self.values.get(key, default)
        def set(self, key, value):
            self.values[key] = value
        def save(self):
            return True

    monkeypatch.setattr(api_mod, "load_config", lambda: MemoryConfig())
    web = object.__new__(api_mod.WebApi)
    web._guard = None
    response = web.api_defense_self_test()
    assert response["ok"] is True, response
    assert response["total"] == 5 and response["failed"] == 0
    assert "未加载驱动" in response["note"]

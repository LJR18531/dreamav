"""0.88.0 回归：绿豆 TTS 本地内置默认加载、Rust 规则直通加载与主动防御易用性。"""
from __future__ import annotations

import hashlib
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from dreamav.guard import ai_assistant as ai
from dreamav.guard import api_rulepack as rp
from dreamav.guard.api_defense import ApiDefenseManager, run_api_defense_self_test
from dreamav.gui_web import server as srv

ROOT = Path(__file__).resolve().parents[1]
WEBUI = ROOT / "dreamav" / "gui_web" / "webui"
LVDou = WEBUI / "lvdou"
EXPECTED_SHA256 = {
    "lvdou.wasm": "3DA94D0723A08AEB4FA9CB026F9C6D62A7B48EF4D90D1ACA4026A8AE74461C09",
    "g2p.wasm": "BC6378F6FFCF4235557E7277F86EC79E8EAE0169C06F4D73864E826B57C2C62A",
    "models/lvdou.lvd": "B7D9B5D5DAD1D80B877DC22A794DA64B4A0D1B809B554A6D5DFD866049E1A018",
    "models/g2p.zg2u": "59E8220039D0D700EECD64B282F7C0DD949EFDB1FF514EE8667D17DFCC5A1CBB",
}


def test_local_lvdou_assets_exist_with_expected_hashes():
    for rel, expected in EXPECTED_SHA256.items():
        path = LVDou / rel
        assert path.is_file(), rel
        data = path.read_bytes()
        assert hashlib.sha256(data).hexdigest().upper() == expected, rel
    readme = (LVDou / "README.txt").read_text(encoding="utf-8")
    assert "https://github.com/di404/lvdou-tts" in readme
    for rel, expected in EXPECTED_SHA256.items():
        assert rel.split("/")[-1] in readme
        assert expected in readme
    status = ai.local_tts_asset_status()
    assert status["available"] is True
    assert status["file_count"] == status["expected_count"] == 4
    assert status["total_bytes"] == 128662
    assert status["missing"] == [] and status["invalid"] == []


def test_tts_local_status_detects_partial_or_missing_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    old_payload = tmp_path / "broken"
    payload = old_payload / "lvdou"
    payload.mkdir(parents=True)
    (payload / "lvdou.wasm").write_bytes(b"truncated")
    (payload / "g2p.wasm").write_bytes(b"x" * 13067)
    (payload / "models").mkdir()
    (payload / "models" / "lvdou.lvd").write_bytes(b"x" * 89163)
    saved_cache = ai._LOCAL_TTS_STATUS_CACHE
    try:
        ai._LOCAL_TTS_STATUS_CACHE = None
        monkeypatch.setattr(ai, "TTS_LOCAL_ASSET_DIR", payload)
        status = ai.local_tts_asset_status()
        assert status["available"] is False
        # models/g2p.zg2u 缺失，lvdou.wasm 大小异常
        assert status["missing"] == ["models/g2p.zg2u"]
        assert status["invalid"] == ["lvdou.wasm"]
    finally:
        ai._LOCAL_TTS_STATUS_CACHE = saved_cache


def test_tts_default_local_empty_config_and_manual_remote_override(tmp_path: Path):
    path = tmp_path / "ai.json"
    assistant = ai.GuardAiAssistant(config_path=path)
    status = assistant.status()
    assert status["config"]["tts_asset_base_url"] == ""
    assert status["tts_assets"]["available"] is True
    assert status["tts_engines"][0]["local_assets"]["available"] is True
    saved = assistant.configure({"tts_enabled": True, "tts_asset_base_url": ""})
    assert saved["ok"] is True, saved
    assert saved["config"]["tts_asset_base_url"] == ""
    # 手动指定远程地址仍然允许（只接受 http/https）
    remote = assistant.configure({"tts_asset_base_url": "https://example.com/tts"})
    assert remote["ok"] is True
    assert remote["config"]["tts_asset_base_url"] == "https://example.com/tts/"
    # 加载旧 0.87.0 默认官方 Pages 配置时迁移到本地
    legacy = ai._clamp_loaded_config({
        "tts_asset_base_url": "https://di404.github.io/lvdou-tts/",
    })
    assert legacy["tts_asset_base_url"] == ""


def test_static_server_serves_local_lvdou_assets_with_wasm_mime():
    handler = type("LocalAssetHandler", (srv._Handler,), {
        "api": object(),
        "r0_session": "test-session",
        "r0_origin": "http://127.0.0.1",
        "r0_authority": "127.0.0.1",
        "confirmer": None,
    })
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        with urllib.request.urlopen(base + "/lvdou/lvdou.wasm", timeout=5) as response:
            assert response.status == 200
            assert response.headers.get_content_type() == "application/wasm"
            body = response.read()
            assert body == (LVDou / "lvdou.wasm").read_bytes()
        with urllib.request.urlopen(base + "/lvdou/models/lvdou.lvd", timeout=5) as response:
            assert response.status == 200
            assert response.read() == (LVDou / "models" / "lvdou.lvd").read_bytes()
        with urllib.request.urlopen(base + "/lvdou/g2p.wasm", timeout=5) as response:
            assert response.headers.get_content_type() == "application/wasm"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_rust_apirules_uses_direct_c_abi_loader(monkeypatch: pytest.MonkeyPatch):
    saved = {
        "state": rp._RUST_STATE,
        "error": rp._RUST_LAST_ERROR,
        "count": rp._RUST_RULE_COUNT,
        "warmup": rp._RUST_WARMUP_STARTED,
        "mode": rp._RUST_LOAD_MODE,
        "ms": rp._RUST_LOAD_MS,
    }
    from dreamav import rust_core

    real_call = rust_core.call

    def guarded_call(op: str, **fields):
        if op == "apirules.load":
            raise AssertionError("应优先走直通 C ABI，不应走通用 JSON apirules.load")
        return real_call(op, **fields)

    try:
        rp._RUST_STATE = "unloaded"
        rp._RUST_LOAD_MODE = ""
        rp._RUST_LOAD_MS = 0.0
        monkeypatch.setattr(rust_core, "call", guarded_call)
        assert rp._rust_ensure_loaded() is True
        status = rp.rust_backend_status()
        assert status["state"] == "ready"
        assert status["rule_count"] == len(rp.BUILTIN_API_RULES) == 825
        assert status["load_mode"] == "direct-c-abi"
        assert status["load_ms"] > 0
    finally:
        rp._RUST_STATE = saved["state"]
        rp._RUST_LAST_ERROR = saved["error"]
        rp._RUST_RULE_COUNT = saved["count"]
        rp._RUST_WARMUP_STARTED = saved["warmup"]
        rp._RUST_LOAD_MODE = saved["mode"]
        rp._RUST_LOAD_MS = saved["ms"]


def test_rust_apirules_falls_back_to_json_dispatch_for_old_dll(monkeypatch: pytest.MonkeyPatch):
    saved = {
        "state": rp._RUST_STATE,
        "error": rp._RUST_LAST_ERROR,
        "count": rp._RUST_RULE_COUNT,
        "warmup": rp._RUST_WARMUP_STARTED,
        "mode": rp._RUST_LOAD_MODE,
        "ms": rp._RUST_LOAD_MS,
    }
    from dreamav import rust_core

    calls = []

    def fake_call(op: str, **fields):
        calls.append(op)
        assert op == "apirules.load"
        return {"loaded": True, "count": len(fields["rules"])}

    try:
        rp._RUST_STATE = "unloaded"
        rp._RUST_LOAD_MODE = ""
        rp._RUST_LOAD_MS = 0.0
        monkeypatch.setattr(rust_core, "apirules_uses_direct_loader", lambda: False)
        monkeypatch.setattr(rust_core, "call", fake_call)
        assert rp._rust_ensure_loaded() is True
        status = rp.rust_backend_status()
        assert status["state"] == "ready"
        assert status["load_mode"] == "json-dispatch"
        assert status["rule_count"] == 825
        assert calls == ["apirules.load"]
    finally:
        rp._RUST_STATE = saved["state"]
        rp._RUST_LAST_ERROR = saved["error"]
        rp._RUST_RULE_COUNT = saved["count"]
        rp._RUST_WARMUP_STARTED = saved["warmup"]
        rp._RUST_LOAD_MODE = saved["mode"]
        rp._RUST_LOAD_MS = saved["ms"]


def test_api_defense_reports_evaluator_and_scope_allow_case():
    rp.warmup(wait=True)
    manager = ApiDefenseManager(
        {"kernel_guard_enabled": False, "builtin_api_rules": True},
        kernel_client_factory=lambda: None,
    )
    try:
        status = manager.status(include_kernel_rules=False)
        assert status["api_rules"]["evaluator"] == "rust"
        assert status["api_rules"]["count"] == len(rp.BUILTIN_API_RULES)
    finally:
        manager.close()
    result = run_api_defense_self_test()
    assert result["ok"] is True and result["passed"] == result["total"] == 5
    scope = next(case for case in result["cases"] if case["id"] == "scope_allow")
    assert scope["passed"] is True
    assert "白名单" in scope["detail"]
    assert "评估器 Rust" in next(
        case for case in result["cases"] if case["id"] == "rulepack_block")["detail"]


def test_ui_recommended_config_and_note_helpers_wired():
    html = (WEBUI / "index.html").read_text(encoding="utf-8")
    js = (WEBUI / "app.js").read_text(encoding="utf-8")
    assert 'id="api-defense-recommend-btn"' in html
    assert "function applyRecommendedApiDefensePolicy" in js
    assert "已填入推荐配置" in js
    assert "api-defense-recommend-btn" in js
    # 表单被修改（dirty）时轮询不再覆盖用户看到的提示
    assert "options.populate !== false || status.error" in js

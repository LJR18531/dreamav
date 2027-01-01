"""0.84.0 回归：Rust 文件规则预过滤、API 防御热路径缓存与策略设置闭环。"""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from dreamav import rust_core
from dreamav.guard import api_defense as api_defense_mod
from dreamav.guard.api_defense import ApiDefenseManager, build_api_defense_status
from dreamav.guard.core import Guard, _file_rule_watch_root
from dreamav.guard.rules import norm_pattern


def _ev(api: str, **extra):
    event = {
        "api": api, "pid": 1000, "create_time": 10,
        "image": r"C:\Users\Public\dropper.exe", "target_pid": 0,
        "synchronous": True,
    }
    event.update(extra)
    return event


def _fake_guard(*, rules=(), decoys_enabled=False):
    vault = SimpleNamespace(targets=[])
    decoys = SimpleNamespace(enabled=decoys_enabled, root=r"C:\Decoy", expected_paths=lambda: [])
    snapshot = (None, SimpleNamespace(rules=list(rules)))
    rules_obj = SimpleNamespace(path=None, snapshot=snapshot)
    fake = SimpleNamespace(
        vault=vault, decoys=decoys, decoys_enabled=decoys_enabled, rules=rules_obj,
        watch_autostart=False, data_dir=Path(__file__).resolve().parent.parent / "data",
        ransomware_burst=False, ransomware_window=1.0, ransomware_threshold=20,
        ransomware_cooldown=60.0, file_debounce=0.2, file_stable_age=0.2,
        max_file_bytes=64 * 1024 * 1024, _RANSOM_EXT=Guard._RANSOM_EXT,
    )
    return fake


def test_watch_policy_carries_rust_file_rule_patterns():
    builtin = SimpleNamespace(enabled=True, target="file",
                               pattern=r"C:\Windows\System32\drivers\etc\hosts")
    wildcard = SimpleNamespace(enabled=True, target="file", pattern=r"C:\Data\*.exe")
    fake = _fake_guard(rules=[builtin, wildcard])
    policy = Guard._realtime_watch_policy(fake)
    assert policy["emit_all"] is False
    assert norm_pattern(builtin.pattern) in policy["rule_patterns"]
    assert norm_pattern(wildcard.pattern) in policy["rule_patterns"]

    bracket = SimpleNamespace(enabled=True, target="file", pattern=r"C:\Data\file[0-9].txt")
    fake.rules = SimpleNamespace(path=None, snapshot=(None, SimpleNamespace(rules=[bracket])))
    fallback = Guard._realtime_watch_policy(fake)
    assert fallback["emit_all"] is True, "fnmatch 字符类必须回退全量转发以保持语义"
    assert fallback["rule_patterns"] == []


def test_file_rule_watch_root_exact_wildcard_and_unc(tmp_path: Path):
    exact = tmp_path / "protected" / "secret.dat"
    exact.parent.mkdir()
    assert Path(_file_rule_watch_root(str(exact))).resolve() == exact.parent.resolve()
    assert Path(_file_rule_watch_root(str(tmp_path / "*.secret"))).resolve() == tmp_path.resolve()
    assert _file_rule_watch_root(r"\\server\share\file.txt") is None


@pytest.mark.skipif(os.name != "nt", reason="Windows Rust 实时监控 sidecar")
def test_rust_sidecar_matches_custom_rule_paths_without_emit_all(tmp_path: Path):
    from dreamav.guard.watchers import FileWatcherManager

    if rust_core.realtime_watcher_path() is None:
        pytest.skip("未找到 dreamav-realtime sidecar")
    target = tmp_path / "guard.dat"
    other = tmp_path / "other.txt"
    changes = []
    errors = []
    lock = threading.Lock()
    stop = threading.Event()
    policy = {
        "debounce_ms": 40, "stable_age_ms": 40, "ransomware_threshold": 1000,
        "max_file_bytes": 64 * 1024 * 1024, "emit_all": False,
        "rule_patterns": [norm_pattern(str(target))],
    }
    def on_change(change):
        with lock:
            changes.append(change)

    mgr = FileWatcherManager(
        on_change, stop,
        lambda root, message: errors.append((root, message)))
    mgr.configure([(str(tmp_path), True)], policy=policy)
    mgr.start()
    try:
        target.write_text("x", encoding="utf-8")
        other.write_text("y", encoding="utf-8")
        time.sleep(0.25)
        target.unlink()
        other.unlink()
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            with lock:
                has_removed = any(c.action == "removed" and c.path.lower().endswith("guard.dat")
                                  for c in changes)
            if has_removed:
                break
            time.sleep(0.03)
        with lock:
            snapshot = list(changes)
        removed = [c for c in snapshot if c.action == "removed"]
        assert any(c.path.lower().endswith("guard.dat") for c in removed), snapshot
        assert not any(c.path.lower().endswith("other.txt") for c in removed), snapshot
        rust = mgr.status()["rust"]
        assert rust["counts"]["rule_matched_events"] >= 1, rust
        assert not errors, errors
    finally:
        stop.set()
        assert mgr.stop() is True


def test_api_defense_policy_cache_avoids_ffi_on_hot_path(monkeypatch: pytest.MonkeyPatch):
    manager = ApiDefenseManager({
        "kernel_guard_enabled": False, "builtin_api_rules": True,
        "auto_block_after_critical": True, "kill_chain_threshold": 3,
    })
    try:
        with monkeypatch.context() as patch:
            def forbid_policy():
                raise AssertionError("热路径不应重复调用 ApiBehaviorGuard.policy()")
            patch.setattr(manager._guard, "policy", forbid_policy)
            result = manager.ingest_event(_ev("NtOpenProcess", target_pid=4), now=10.0)
            assert result["ok"] is True
            status = manager.status()
            assert status["kill_chain"]["threshold"] == 3
            assert status["kernel_policy"]["effective_mode"] in ("monitor", "block")
            assert any(row["name"] == "debug_attach_abuse"
                       for row in status["detector_catalog"])
    finally:
        manager.close()


def test_api_defense_status_and_guard_configure(monkeypatch: pytest.MonkeyPatch):
    from dreamav.guard.api_defense import DEFAULT_API_DEFENSE_POLICY

    assert set(DEFAULT_API_DEFENSE_POLICY) >= {
        "mode", "block_detectors", "kill_chain_threshold", "allow_images",
    }
    preview = build_api_defense_status({"mode": "protect", "block_detectors": ["debug_attach_abuse"]})
    assert preview["active"] is False
    assert preview["guard"]["mode"] == "protect"
    assert preview["block_detectors"] == ["debug_attach_abuse"]
    assert len(preview["detector_catalog"]) >= 49

    guard = object.__new__(Guard)
    guard._api_defense_lock = threading.RLock()
    guard._api_defense = None
    guard._api_defense_error = ""
    guard.api_defense = False
    guard.mode = "monitor"
    guard.api_defense_kernel_guard = True
    guard.api_defense_mode = "auto"
    guard.api_defense_policy = {}
    configured = guard.api_defense_configure({
        "mode": "protect", "kernel_guard_enabled": False,
        "block_detectors": ["root_cert_install_abuse"], "kill_chain_threshold": 2,
        "kill_chain_window_s": 120, "allow_images": [r"C:\Tools\*.exe"],
    })
    assert configured["ok"] is True
    assert configured["active"] is False
    assert configured["guard"]["mode"] == "protect"
    assert configured["block_detectors"] == ["root_cert_install_abuse"]
    assert configured["kernel_policy"]["enabled"] is False
    assert guard.api_defense_policy["kill_chain_threshold"] == 2
    with pytest.raises(ValueError):
        guard.api_defense_configure({"mode": "invalid-mode"})
    with pytest.raises(ValueError):
        guard.api_defense_configure({"block_detectors": ["not_a_detector"]})
    assert guard.api_defense_policy["mode"] == "protect", "非法配置不得污染已保存策略"


def test_web_api_api_defense_status_configure_and_server_allowlist(monkeypatch: pytest.MonkeyPatch):
    import dreamav.gui_web.api as api_mod
    from dreamav.gui_web.server import _ACCESS_PROTECTED, _ALLOWED, _GUARD_WRITES

    assert "api_defense_status" in _ALLOWED and "api_defense_status" not in _GUARD_WRITES
    assert "api_defense_configure" in _ALLOWED
    assert "api_defense_configure" in _GUARD_WRITES
    assert "api_defense_configure" in _ACCESS_PROTECTED

    class MemoryConfig:
        def __init__(self):
            self.values = {}
        def get(self, key, default=None):
            return self.values.get(key, default)
        def set(self, key, value):
            self.values[key] = value
        def save(self):
            return True

    cfg = MemoryConfig()
    monkeypatch.setattr(api_mod, "load_config", lambda: cfg)
    web = object.__new__(api_mod.WebApi)
    web._guard = None
    initial = web.api_defense_status()
    assert initial["ok"] is True and initial["active"] is False
    assert initial["detector_catalog"]
    response = web.api_defense_configure({
        "mode": "protect", "block_detectors": ["credential_store_abuse", "debug_attach_abuse"],
        "kill_chain_threshold": 4, "kill_chain_window_s": 180,
        "allow_images": [r"C:\Program Files\Trusted\*.exe"],
    })
    assert response["ok"] is True, response
    assert response["block_detectors"] == ["credential_store_abuse", "debug_attach_abuse"]
    stored = cfg.get("api_defense.policy")
    assert stored["mode"] == "protect" and stored["kill_chain_threshold"] == 4
    bad = web.api_defense_configure({"block_detectors": ["not_a_detector"]})
    assert bad["ok"] is False and "block_detectors" in bad["error"]
    assert cfg.get("api_defense.policy")["mode"] == "protect"
    reloaded = web.api_defense_status()
    assert reloaded["guard"]["mode"] == "protect"
    assert reloaded["block_detectors"] == ["credential_store_abuse", "debug_attach_abuse"]


def test_webui_api_defense_controls_wired_static():
    root = Path(__file__).resolve().parents[1]
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (root / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    for element_id in ("api-defense-card", "api-defense-mode", "api-defense-kernel-mode",
                       "api-defense-detectors", "api-defense-allow-images",
                       "api-defense-save", "api-defense-refresh"):
        assert f'id="{element_id}"' in html, element_id
    for fn in ("renderApiDefenseStatus", "loadApiDefenseStatus",
               "readApiDefensePolicyForm", "saveApiDefensePolicy"):
        assert f"function {fn}" in js, fn
    assert "callApi('api_defense_configure'" in js
    assert "callApi('api_defense_status'" in js

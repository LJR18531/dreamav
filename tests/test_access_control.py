"""访问保护：DreamAV 自己的访问密码（安全桌面 / 页面内验证），不含 Windows 账户密码。"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from dreamav.access_control import (
    METHOD_PASSWORD,
    METHOD_WINDOWS,
    MIN_PASSWORD_LEN,
    TOKEN_TTL,
    AccessControl,
    AccessError,
)


def test_first_run_defaults_to_disabled(tmp_path) -> None:
    control = AccessControl(tmp_path / "access.json")
    status = control.status()
    assert status["ok"] is True
    assert status["enabled"] is False
    assert status["method"] == METHOD_WINDOWS
    assert status["has_password"] is False
    assert status["token_ttl_seconds"] == int(TOKEN_TTL)
    assert status["locked"] is False
    assert status["secure_desktop"]["uses_app_password"] is True
    assert "DreamAV" in status["secure_desktop"]["provider"]
    assert control.is_enabled() is False


def test_enable_requires_dreamav_password(tmp_path) -> None:
    control = AccessControl(tmp_path / "access.json")
    for method in (METHOD_WINDOWS, METHOD_PASSWORD):
        with pytest.raises(AccessError):
            control.configure(method=method, password=None, enabled=True)
        with pytest.raises(AccessError):
            control.configure(method=method, password="", enabled=True)
        with pytest.raises(AccessError):
            control.configure(method=method, password="12345", enabled=True)
        with pytest.raises(AccessError):
            control.configure(method=method, password="x" * (MIN_PASSWORD_LEN - 1), enabled=True)
        with pytest.raises(AccessError):
            control.configure(method=method, password="        ", enabled=True)
    status = control.configure(method=METHOD_WINDOWS, password="correct-horse")
    assert status["enabled"] is True
    assert status["has_password"] is True
    assert status["method"] == METHOD_WINDOWS
    assert control.is_enabled() is True


def test_secure_desktop_method_verifies_dreamav_password(tmp_path) -> None:
    control = AccessControl(tmp_path / "access.json")
    control.configure(method=METHOD_WINDOWS, password="correct-horse")
    wrong = control.verify_password("wrong-password")
    assert wrong["ok"] is False and "不正确" in wrong["error"] and "locked" not in wrong
    ok = control.verify_password("correct-horse")
    assert ok["ok"] is True
    assert ok["method"] == METHOD_WINDOWS
    token = ok["token"]
    assert token and len(token) >= 32
    assert control.verify_token(token) is True
    assert control.status()["locked"] is False


def test_password_method_verifies_same_dreamav_password(tmp_path) -> None:
    control = AccessControl(tmp_path / "access.json")
    control.configure(method=METHOD_PASSWORD, password="correct-horse")
    assert control.verify_password("correct-horse")["ok"] is True
    assert control.verify_password("nope-nope")["ok"] is False


def test_switching_method_keeps_dreamav_password(tmp_path) -> None:
    control = AccessControl(tmp_path / "access.json")
    control.configure(method=METHOD_PASSWORD, password="correct-horse")
    old_token = control.verify_password("correct-horse")["token"]
    status = control.configure(method=METHOD_WINDOWS, password=None)
    assert status["enabled"] is True
    assert status["has_password"] is True
    assert status["method"] == METHOD_WINDOWS
    assert control.verify_token(old_token) is False
    fresh = control.verify_password("correct-horse")
    assert fresh["ok"] is True and fresh["method"] == METHOD_WINDOWS


def test_legacy_windows_method_config_without_password_is_disabled(tmp_path) -> None:
    path = tmp_path / "access.json"
    path.write_text(json.dumps({"version": 1, "enabled": True, "method": METHOD_WINDOWS}),
                    encoding="utf-8")
    control = AccessControl(path)
    status = control.status()
    assert status["enabled"] is False
    assert status["method"] == METHOD_WINDOWS
    assert status["has_password"] is False
    assert control.is_enabled() is False
    assert control.verify_password("anything")["ok"] is False


def test_wrong_password_locks_after_failures(tmp_path) -> None:
    control = AccessControl(tmp_path / "access.json")
    control.configure(method=METHOD_WINDOWS, password="correct-horse")
    for _ in range(5):
        assert control.verify_password("wrong")["ok"] is False
    locked = control.verify_password("correct-horse")
    assert locked["ok"] is False and locked.get("locked") is True
    assert locked["retry_after"] >= 1
    assert control.status()["locked"] is True


def test_disable_clears_tokens_and_disables(tmp_path) -> None:
    control = AccessControl(tmp_path / "access.json")
    control.configure(method=METHOD_WINDOWS, password="correct-horse")
    token = control.verify_password("correct-horse")["token"]
    status = control.configure(method=METHOD_WINDOWS, enabled=False)
    assert status["enabled"] is False
    assert control.is_enabled() is False
    assert control.verify_token(token) is False
    assert control.verify_password("correct-horse")["ok"] is False


def test_persisted_hash_never_stores_plaintext(tmp_path) -> None:
    path = tmp_path / "access.json"
    control = AccessControl(path)
    control.configure(method=METHOD_WINDOWS, password="correct-horse")
    raw = path.read_text(encoding="utf-8")
    assert "correct-horse" not in raw
    document = json.loads(raw)
    password = document["password"]
    assert password["salt"] and password["hash"] and password["iterations"] >= 100_000
    reopened = AccessControl(path)
    assert reopened.status()["enabled"] is True
    assert reopened.verify_password("correct-horse")["ok"] is True


def test_reset_removes_password_and_tokens(tmp_path) -> None:
    path = tmp_path / "access.json"
    control = AccessControl(path)
    control.configure(method=METHOD_WINDOWS, password="correct-horse")
    token = control.verify_password("correct-horse")["token"]
    status = control.reset()
    assert status["enabled"] is False and status["has_password"] is False
    assert not path.exists()
    assert control.verify_token(token) is False


def test_invalid_method_rejected(tmp_path) -> None:
    control = AccessControl(tmp_path / "access.json")
    with pytest.raises(AccessError):
        control.configure(method="windows_password", password="correct-horse", enabled=True)
    assert control.is_enabled() is False


def test_protection_policy_shares_single_config(tmp_path: Path) -> None:
    path = tmp_path / "access.json"
    control = AccessControl(path)
    control.configure(method=METHOD_PASSWORD, password="correct-horse")
    assert control.protection_update({"enabled": True, "protect_trust": False},
                                     password="correct-horse")["ok"] is True
    assert control.requires_password_for("exit")["requires_password"] is True
    assert control.requires_password_for("trust")["requires_password"] is False
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["protection"]["enabled"] is True
    assert document["protection"]["protect_trust"] is False
    assert json.loads(path.read_text(encoding="utf-8"))["protection"]["uninstall_requires_password"] is True
    reopened = AccessControl(path)
    assert reopened.protection_status()["config"]["enabled"] is True
    assert reopened.requires_password_for("exit")["requires_password"] is True
    assert reopened.authorize("uninstall", password="correct-horse")["required"] is True
    assert reopened.reset()["protection"]["enabled"] is False
    assert not path.exists()


def test_protection_disabled_when_access_not_enabled(tmp_path: Path) -> None:
    control = AccessControl(tmp_path / "access.json")
    assert control.requires_password_for("exit")["requires_password"] is False
    assert control.authorize("exit", password="anything")["required"] is False
    assert control.authorize("uninstall")["required"] is False
    assert control.protection_update({"enabled": True}, password="anything")["ok"] is False


def test_legacy_password_guard_json_migrates(tmp_path: Path, monkeypatch) -> None:
    legacy = tmp_path / "password_guard.json"
    legacy.write_text(json.dumps({"enabled": True, "protect_trust": False,
                                  "uninstall_requires_password": False}), encoding="utf-8")
    monkeypatch.setattr("dreamav.access_control.DATA_DIR", tmp_path)
    control = AccessControl()
    config = control.protection_status()["config"]
    assert config["enabled"] is True
    assert config["protect_trust"] is False
    assert config["uninstall_requires_password"] is True
    assert legacy.exists()  # 旧文件保留不删，避免误删用户数据
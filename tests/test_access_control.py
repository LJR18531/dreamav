"""访问密码、锁定与 Windows 安全桌面验证（使用替身，不弹真实窗口）。"""
from __future__ import annotations

import json

import pytest

from dreamav import access_control
from dreamav.access_control import (
    AccessControl,
    AccessError,
    METHOD_PASSWORD,
    METHOD_WINDOWS,
)


def test_first_run_defaults_to_disabled(tmp_path) -> None:
    control = AccessControl(tmp_path / "access.json")
    status = control.status()
    assert status["enabled"] is False
    assert control.is_enabled() is False
    assert status["method"] == METHOD_WINDOWS
    assert status["secure_desktop"]["provider"].startswith("Microsoft CredUI")


def test_app_password_is_salted_hashed_and_never_written_plaintext(tmp_path) -> None:
    path = tmp_path / "access.json"
    control = AccessControl(path)
    assert control.configure(method=METHOD_PASSWORD, password="s3cret-pass")["enabled"] is True
    raw = path.read_text(encoding="utf-8")
    assert "s3cret-pass" not in raw
    data = json.loads(raw)
    assert data["method"] == METHOD_PASSWORD
    assert data["password"]["algo"] == "pbkdf2-sha256"
    assert data["password"]["iterations"] >= 300_000
    assert data["password"]["salt"] != data["password"]["hash"]
    # 同一密码两次生成不同盐值/哈希
    other = AccessControl(tmp_path / "other.json")
    other.configure(method=METHOD_PASSWORD, password="s3cret-pass")
    assert other._config["password"]["salt"] != control._config["password"]["salt"]


def test_short_password_rejected(tmp_path) -> None:
    control = AccessControl(tmp_path / "access.json")
    with pytest.raises(AccessError):
        control.configure(method=METHOD_PASSWORD, password="12345")
    with pytest.raises(AccessError):
        control.configure(method=METHOD_PASSWORD, password="      ")


def test_default_before_configure_rejects_enable_without_password(tmp_path) -> None:
    control = AccessControl(tmp_path / "access.json")
    with pytest.raises(AccessError):
        control.configure(method=METHOD_PASSWORD, password=None)
    with pytest.raises(AccessError):
        control.configure(method=METHOD_WINDOWS, password="whatever")
    # windows_secure 不需要本地密码
    assert control.configure(method=METHOD_WINDOWS)["enabled"] is True


def test_password_verification_token_and_revocation(tmp_path, monkeypatch) -> None:
    control = AccessControl(tmp_path / "access.json")
    control.configure(method=METHOD_PASSWORD, password="correct-horse")
    wrong = control.verify_password("wrong")
    assert wrong["ok"] is False and "token" not in wrong
    good = control.verify_password("correct-horse")
    assert good["ok"] is True and good["token"]
    assert control.verify_token(good["token"]) is True
    assert control.verify_token("not-a-token") is False
    control.revoke_all()
    assert control.verify_token(good["token"]) is False


def test_token_expires(tmp_path, monkeypatch) -> None:
    control = AccessControl(tmp_path / "access.json")
    control.configure(method=METHOD_PASSWORD, password="correct-horse")
    clock = [1000.0]
    monkeypatch.setattr(access_control.time, "monotonic", lambda: clock[0])
    token = control.verify_password("correct-horse")["token"]
    assert control.verify_token(token) is True
    clock[0] += access_control.TOKEN_TTL + 1
    assert control.verify_token(token) is False


def test_repeated_failures_lock_and_correct_password_waits(tmp_path, monkeypatch) -> None:
    control = AccessControl(tmp_path / "access.json")
    control.configure(method=METHOD_PASSWORD, password="correct-horse")
    clock = [500.0]
    monkeypatch.setattr(access_control.time, "monotonic", lambda: clock[0])
    for _ in range(5):
        result = control.verify_password("bad")
        assert result["ok"] is False
    locked = control.verify_password("correct-horse")
    assert locked["ok"] is False and locked.get("locked") is True
    assert locked["retry_after"] >= 1
    clock[0] += 31
    assert control.verify_password("correct-horse")["ok"] is True


def test_switching_to_windows_clears_local_hash(tmp_path) -> None:
    control = AccessControl(tmp_path / "access.json")
    control.configure(method=METHOD_PASSWORD, password="correct-horse")
    assert control.status()["has_password"] is True
    status = control.configure(method=METHOD_WINDOWS)
    assert status["method"] == METHOD_WINDOWS
    assert status["has_password"] is False
    assert "correct-horse" not in (tmp_path / "access.json").read_text(encoding="utf-8")


def test_windows_secure_prompt_is_used_and_mocked_credentials_not_exposed(tmp_path, monkeypatch) -> None:
    control = AccessControl(tmp_path / "access.json")
    control.configure(method=METHOD_WINDOWS)
    calls = []

    def fake_prompt(reason: str):
        calls.append(reason)
        return {"ok": True, "username": "alice", "domain": "PC", "password": "Windows-Pass-123"}

    monkeypatch.setattr(access_control, "_prompt_windows_credentials", fake_prompt)
    monkeypatch.setattr(access_control, "_logon_user_windows",
                        lambda user, domain, password: (password == "Windows-Pass-123", ""))
    result = control.verify_windows_secure("关闭主动防御")
    assert result["ok"] is True and result["token"]
    assert calls == ["关闭主动防御"]
    assert "Windows-Pass-123" not in json.dumps(result, ensure_ascii=False)
    assert "alice" not in json.dumps(result, ensure_ascii=False)
    assert control.verify_token(result["token"]) is True


def test_windows_secure_cancel_and_bad_password(tmp_path, monkeypatch) -> None:
    control = AccessControl(tmp_path / "access.json")
    control.configure(method=METHOD_WINDOWS)
    monkeypatch.setattr(access_control, "_prompt_windows_credentials",
                        lambda reason: {"ok": False, "cancelled": True, "error": "已取消验证"})
    cancelled = control.verify_windows_secure("退出")
    assert cancelled["ok"] is False and cancelled["cancelled"] is True

    monkeypatch.setattr(access_control, "_prompt_windows_credentials",
                        lambda reason: {"ok": True, "username": "alice", "domain": "PC",
                                        "password": "wrong"})
    monkeypatch.setattr(access_control, "_logon_user_windows",
                        lambda user, domain, password: (False, "Windows 凭据验证失败"))
    failed = control.verify_windows_secure("退出")
    assert failed["ok"] is False and "失败" in failed["error"]


def test_reset_removes_configuration(tmp_path) -> None:
    path = tmp_path / "access.json"
    control = AccessControl(path)
    control.configure(method=METHOD_PASSWORD, password="correct-horse")
    assert path.exists()
    status = control.reset()
    assert status["enabled"] is False
    assert not path.exists()
    assert control.is_enabled() is False


def test_disabled_control_rejects_verification(tmp_path) -> None:
    control = AccessControl(tmp_path / "access.json")
    assert control.verify_password("anything")["ok"] is False
    assert control.verify_windows_secure("退出")["ok"] is False

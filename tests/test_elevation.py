"""管理员权限（UAC）相关逻辑的回归：只测不弹窗的部分。"""
from __future__ import annotations

import os

from dreamav import elevation


def test_is_admin_returns_bool() -> None:
    assert isinstance(elevation.is_admin(), bool)


def test_self_invocation_source_mode_uses_module_entry() -> None:
    exe, params = elevation.self_invocation(["guard", "--mode", "protect"])
    assert exe  # 当前解释器
    assert "-m dreamav" in params
    assert "guard" in params and "--mode" in params and "protect" in params


def test_should_request_elevation_respects_tried_marker(monkeypatch) -> None:
    monkeypatch.setattr(elevation, "is_admin", lambda: False)
    monkeypatch.delenv(elevation.ELEVATION_TRIED_ENV, raising=False)
    assert elevation.should_request_elevation() is True
    monkeypatch.setenv(elevation.ELEVATION_TRIED_ENV, "1")
    assert elevation.should_request_elevation() is False
    monkeypatch.setattr(elevation, "is_admin", lambda: True)
    monkeypatch.delenv(elevation.ELEVATION_TRIED_ENV, raising=False)
    assert elevation.should_request_elevation() is False


def test_elevation_status_shape() -> None:
    status = elevation.elevation_status()
    assert set(status) == {"elevated", "note"}
    assert isinstance(status["note"], str) and status["note"]


def test_request_elevation_marks_tried(monkeypatch) -> None:
    """真正弹 UAC 会被取消/失败，这里只验证「尝试过」标记与返回值结构。"""
    calls = {}

    class _FakeShell:
        @staticmethod
        def ShellExecuteW(*args):
            calls["args"] = args
            return 5  # SE_ERR_ACCESSDENIED：用户取消/非交互会话

    class _FakeWindll:
        shell32 = _FakeShell()

    monkeypatch.setattr(elevation.ctypes, "windll", _FakeWindll)
    monkeypatch.delenv(elevation.ELEVATION_TRIED_ENV, raising=False)
    result = elevation.request_elevation([])
    assert result["ok"] is False and result["code"] == 5
    assert os.environ.get(elevation.ELEVATION_TRIED_ENV) == "1"
    assert calls["args"][1] == "runas"

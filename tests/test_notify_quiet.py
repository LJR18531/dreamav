"""通知免打扰环境线索：QUNS 映射、fail-open、只读 API 与前端仅静音警告接线。"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from dreamav.gui_web.api import WebApi
from dreamav.notify_quiet import (
    QUIET_STATES,
    classify_notification_state,
    query_notification_environment,
)


def test_quns_mapping_marks_fullscreen_game_presentation_quiet_but_normal_desktop_not() -> None:
    quiet_codes = {1, 2, 3, 4, 6, 7}
    for code, (state, label) in QUIET_STATES.items():
        result = classify_notification_state(code, "game.exe\n")
        assert result["ok"] is True and result["supported"] is True
        assert result["state_code"] == code and result["state"] == state and result["state_label"] == label
        assert result["quiet"] is (code in quiet_codes)
        assert result["foreground_process"] == "game.exe"  # 控制字符不进入显示/日志文本
    assert classify_notification_state(5)["state"] == "accepts_notifications"
    assert classify_notification_state(5)["quiet"] is False
    for bad in (-1, 0, 8, 99, None, True, "3", 3.0):
        result = classify_notification_state(bad)
        assert result["ok"] is True and result["supported"] is False
        assert result["quiet"] is False and result["state_code"] == -1 and result["state"] == "unknown"
    result = classify_notification_state(3, "x" * 500)
    assert len(result["foreground_process"]) == 120
    assert classify_notification_state(3, "a\r\nb\tc")["foreground_process"] == "abc"


@pytest.mark.skipif(os.name != "nt", reason="Windows SHQueryUserNotificationState only exists on Windows")
def test_real_windows_notification_environment_probe_is_read_only_and_fail_open() -> None:
    result = query_notification_environment()
    assert isinstance(result, dict) and isinstance(result["quiet"], bool)
    assert result["supported"] is True
    if result["ok"]:
        assert result["state_code"] in QUIET_STATES
        assert result["quiet"] is (result["state_code"] != 5)
        assert isinstance(result["foreground_process"], str)
    else:
        assert result["quiet"] is False and result["error"]


def test_notify_environment_api_and_ui_quiet_mode_are_wired(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from dreamav.gui_web import server
    import dreamav.notify_quiet as module

    sample = {"ok": True, "supported": True, "quiet": True, "state_code": 3,
              "state": "d3d_fullscreen", "state_label": "全屏 Direct3D 游戏/应用",
              "foreground_process": "game.exe", "checked_at": 1.0, "error": ""}
    monkeypatch.setattr(module, "query_notification_environment", lambda: sample)
    api = WebApi(project_root=tmp_path)
    assert api.notify_environment() == sample
    monkeypatch.setattr(module, "query_notification_environment",
                        lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    failed = api.notify_environment()
    assert failed["ok"] is False and failed["quiet"] is False and "boom" in failed["error"]
    assert "notify_environment" in server._ALLOWED
    assert "notify_environment" not in server._GUARD_WRITES
    # API 的异常兜底同样 fail-open。
    monkeypatch.setattr(api, "notify_environment", lambda: {"ok": False, "quiet": False})
    assert api.notify_environment()["quiet"] is False

    root = Path(__file__).resolve().parent.parent
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (root / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    css = (root / "dreamav" / "gui_web" / "webui" / "style.css").read_text(encoding="utf-8")
    for token in ('id="guard-quiet-mode"', 'value="auto"', 'value="manual"', 'value="off"',
                  'id="guard-quiet-status"', '全屏/游戏时仅记录', '手动免打扰',
                  '免打扰只抑制低优先级警告弹窗'):
        assert token in html
    for token in (
        "const GUARD_QUIET_KEY = 'dreamav.guardQuiet.v1'",
        "applyGuardQuietMode(savedQuietMode)",
        "localStorage.setItem(GUARD_QUIET_KEY, mode)",
        "await callApi('notify_environment')",
        "quietNow = Boolean(env && env.ok && env.supported && env.quiet)",
        "quietNow = false;  // 探测失败 fail-open",
        "if (quietNow && !guardQuietActive) clearPendingGuardWarnings(true)",
        "if (level === 'warning' && guardQuietActive)",
        "guardQuietSuppressed += 1",
        "clearPendingGuardWarnings(false)",
        "updateGuardQuietStatus()",
        "自动免打扰探测失败，当前按正常提醒",
        "待处置询问、恶意/隔离/阻断等紧急事件仍会提醒",
    ):
        assert token in js
    # 免打扰判断只跳过 warning 分支；urgent 分支仍在条件之前独立 dispatch。
    warning_pos = js.index("if (level === 'warning' && guardQuietActive)")
    urgent_pos = js.index("if (packet.level === 'urgent')")
    assert urgent_pos < warning_pos
    assert "guardWarningBuckets" in js and "notifyMode: event.notify_mode || 'default'" in js
    assert ".guard-quiet-select" in css and ".guard-quiet-status" in css

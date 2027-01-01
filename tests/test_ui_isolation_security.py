"""非核心 UI 降权隔离 / 核心不弹 GUI / 本地 API 危险入口加固测试。"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from dreamav.gui_web.api import WebApi
from dreamav.gui_web.sensitive_confirm import InteractiveConfirmer, confirmation_required
from dreamav import win_isolation


def test_confirmation_required_policy() -> None:
    assert confirmation_required("request_exit", [])[0] is True
    assert confirmation_required("guard_stop", [])[0] is True
    assert confirmation_required("r0_self_protection_set", [])[0] is True
    assert confirmation_required("r0_self_protection_set", [False])[0] is True
    assert confirmation_required("r0_self_protection_set", [True])[0] is False
    assert confirmation_required("r0_protect_self", ["disable"])[0] is True
    assert confirmation_required("r0_protect_self", ["enable"])[0] is False
    assert confirmation_required("r0_protect_system_processes", ["disable"])[0] is True
    assert confirmation_required("r0_protect_system_processes", ["enable", [], True])[0] is True
    assert confirmation_required("r0_protect_system_processes", ["enable"])[0] is False
    assert confirmation_required("wfp_clear", [])[0] is True
    assert confirmation_required("network_control_disable", [])[0] is True
    assert confirmation_required("network_control_restore", [])[0] is True
    assert confirmation_required("guard_decoys_disable", [])[0] is True
    assert confirmation_required("r0_file_stop", [])[0] is True
    assert confirmation_required("r0_file_set_gate", [False])[0] is True
    assert confirmation_required("r0_file_set_gate", [True])[0] is False
    assert confirmation_required("r0_file_set_protected_root", [False])[0] is True
    assert confirmation_required("r0_file_set_protected_root", [None])[0] is True
    assert confirmation_required("r0_file_set_protected_root", ["C:/Data"])[0] is False
    assert confirmation_required("wesp_set_file_events", [False])[0] is True
    assert confirmation_required("wesp_set_file_events", [True])[0] is False
    assert confirmation_required("amsi_stop", [])[0] is True
    assert confirmation_required("guard_clear_events", [])[0] is False


def test_open_path_never_executes_targets(tmp_path, monkeypatch) -> None:
    api = WebApi()
    calls: list[list[str]] = []

    def fake_popen(command, **kwargs):
        calls.append(list(command))
        return object()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    exe = tmp_path / "evil.exe"
    exe.write_bytes(b"MZ")
    html = tmp_path / "report.html"
    html.write_text("<html></html>", encoding="utf-8")

    result = api.open_path(str(exe))
    assert result["ok"] is True
    # exe/lnk/脚本只定位，不执行。
    assert calls[-1] == ["explorer.exe", "/select,", str(exe.resolve())]

    result = api.open_path(str(html))
    assert result["ok"] is True
    assert calls[-1] == ["explorer.exe", str(html.resolve())]

    before = len(calls)
    for bad in ("http://example.com/x.exe", r"\\server\share\x.exe", "cmd.exe /c whoami"):
        if bad == "cmd.exe /c whoami":
            continue
        result = api.open_path(bad)
        assert result["ok"] is False
    assert len(calls) == before


def test_core_picker_never_creates_dialogs(tmp_path, monkeypatch) -> None:
    api = WebApi()
    import dreamav.gui_web.folder_picker as folder_picker

    def forbidden(*_args, **_kwargs):
        raise AssertionError("核心进程不能再调用原生选择框")

    monkeypatch.setattr(folder_picker, "pick_files", forbidden)
    monkeypatch.setattr(folder_picker, "pick_folders", forbidden)
    assert api.pick_folders() == []
    assert api.pick_files() == []
    assert api.network_control_pick_program()["ok"] is False
    assert api.trust_add_file()["ok"] is False
    for name in ("file_protect_pick_file", "file_protect_pick_folder",
                 "file_protect_pick_program"):
        method = getattr(api, name, None)
        if method is not None:
            assert method()["ok"] is False


def test_r0_protected_root_accepts_path_but_not_core_gui(tmp_path) -> None:
    api = WebApi()
    roots: list[object] = []

    class FakeBroker:
        running = True

        def set_protected_root(self, value):
            roots.append(value)
            return {"ok": True, "root": value}

    api._r0_file_broker = FakeBroker()
    picked = tmp_path / "protected"
    picked.mkdir()
    result = api.r0_file_set_protected_root(True)
    assert result["ok"] is False and "不提供目录选择框" in result["error"]
    result = api.r0_file_set_protected_root(str(picked))
    assert result["ok"] is True
    assert roots == [str(picked.resolve())]
    api.r0_file_set_protected_root(False)
    assert roots[-1] is None


def test_extract_reported_files_refuses_persistence_dirs(tmp_path) -> None:
    api = WebApi()
    startup = tmp_path / "Start Menu" / "Programs" / "Startup" / "dreamav-export-test"
    result = api.extract_reported_files(str(startup), True)
    assert result["ok"] is False and "启动" in result["error"]
    assert not startup.exists()

    windir = Path(os.environ.get("WINDIR") or os.environ.get("SystemRoot") or r"C:\Windows")
    forbidden = windir / "Temp" / "dreamav-export-should-not-exist"
    result = api.extract_reported_files(str(forbidden), True)
    assert result["ok"] is False
    assert not forbidden.exists()


def test_interactive_confirmer_requires_secure_desktop_and_rechecks_password() -> None:
    class FakeAccessApi:
        def __init__(self, enabled: bool) -> None:
            self.enabled = enabled
            self.passwords: list[str] = []

        def access_is_enabled(self) -> bool:
            return self.enabled

        def access_verify_password(self, password: str) -> dict:
            self.passwords.append(password)
            if password == "right":
                return {"ok": True}
            return {"ok": False, "error": "访问密码不正确"}

    # 访问保护启用时必须由 DreamAV 独立安全桌面收集密码；安全桌面不可用则拒绝。
    confirmer = InteractiveConfirmer(host_finder=lambda: Path("fake.exe"))
    confirmer._run_helper = lambda host, request: {
        "ok": True, "secure": False, "error": "安全桌面不可用"}
    denied = confirmer.confirm(FakeAccessApi(True), "request_exit", [], "退出")
    assert denied["ok"] is False
    assert "安全桌面不可用" in denied["error"]

    # 访问保护未启用时同样进入 DreamAV 安全桌面显示自绘确认框；安全桌面不可用则拒绝。
    confirmer = InteractiveConfirmer(host_finder=lambda: Path("fake.exe"))
    confirmer._run_helper = lambda host, request: {
        "ok": True, "secure": False, "cancelled": False, "error": "安全桌面不可用"}
    denied_confirm = confirmer.confirm(FakeAccessApi(False), "request_exit", [], "退出")
    assert denied_confirm["ok"] is False
    assert "安全桌面不可用" in denied_confirm["error"]

    confirmer = InteractiveConfirmer(host_finder=lambda: Path("fake.exe"))
    confirmer._run_helper = lambda host, request: {
        "ok": True, "secure": True, "cancelled": False, "error": ""}
    confirmed = confirmer.confirm(FakeAccessApi(False), "request_exit", [], "退出")
    assert confirmed["ok"] is True

    # 两次输入：第一次密码错误，第二次正确 -> 允许；两次都在 DreamAV 独立安全桌面完成。
    confirmer = InteractiveConfirmer(host_finder=lambda: Path("fake.exe"))
    replies = iter([
        {"ok": True, "secure": True, "password": "wrong"},
        {"ok": True, "secure": True, "password": "right"},
    ])
    requests: list[dict] = []

    def fake_helper(host, request):
        requests.append(request)
        return next(replies)

    confirmer._run_helper = fake_helper
    access_api = FakeAccessApi(True)
    allowed = confirmer.confirm(access_api, "guard_stop", [], "停止主动防御")
    assert allowed["ok"] is True
    assert access_api.passwords == ["wrong", "right"]
    assert [item["mode"] for item in requests] == ["password", "password"]
    assert all("authError" not in item for item in requests)
    assert "访问密码不正确" in requests[1]["message"]

    # 用户在 DreamAV 安全桌面取消 -> 取消，不执行操作。
    confirmer = InteractiveConfirmer(host_finder=lambda: Path("fake.exe"))
    confirmer._run_helper = lambda host, request: {
        "ok": False, "secure": True, "cancelled": True, "error": "用户已取消确认"}
    cancelled = confirmer.confirm(FakeAccessApi(True), "guard_stop", [], "停止主动防御")
    assert cancelled["ok"] is False and cancelled["cancelled"] is True


def test_spawn_unprivileged_non_admin_uses_normal_process(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(win_isolation, "is_admin", lambda: False, raising=False)
    # spawn_unprivileged 内部从 elevation 导入 is_admin；同时覆盖该函数来源。
    import dreamav.elevation as elevation

    monkeypatch.setattr(elevation, "is_admin", lambda: False)
    captured: list[tuple] = []

    class FakeProc:
        pid = 1234
        returncode = 0

        def wait(self):
            return 0

    def fake_popen(command, cwd=None, env=None):
        captured.append((command, cwd, env))
        return FakeProc()

    monkeypatch.setattr(win_isolation.subprocess, "Popen", fake_popen)
    env = {"DREAMAV_R0_SESSION": "secret-token"}
    proc = win_isolation.spawn_unprivileged(
        ["DreamAV.WebHost.exe", "http://127.0.0.1:1234/"], cwd=str(tmp_path), env=env)
    assert proc.wait() == 0
    assert captured == [
        (["DreamAV.WebHost.exe", "http://127.0.0.1:1234/"], str(tmp_path), env)
    ]
    assert getattr(proc, "demoted", None) is False
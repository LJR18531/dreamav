"""GUI 退出握手：只有核心进程独立安全确认后才允许停掉核心防护。"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from dreamav import win_isolation
from dreamav.access_control import METHOD_PASSWORD, AccessControl
from dreamav.gui_web import app as gui_app
from dreamav.gui_web.api import WebApi
from dreamav.gui_web.sensitive_confirm import InteractiveConfirmer
from dreamav.gui_web.server import ApiServer


class FakeConfirmer:
    def __init__(self, approve: bool = True) -> None:
        self.approve = approve
        self.calls: list[tuple[str, list, str]] = []

    def confirm(self, api, action, args, reason):
        self.calls.append((action, list(args or []), reason))
        if self.approve:
            return {"ok": True, "cancelled": False, "error": ""}
        return {"ok": False, "cancelled": True, "error": "用户已取消确认"}


class Http:
    def __init__(self, server: ApiServer) -> None:
        self.server = server
        self.origin = server.url.rstrip("/")
        self.session = server._r0_session
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def post(self, name: str, *args, token: str | None = None, session: bool = True):
        headers = {"Content-Type": "application/json", "Origin": self.origin}
        if session:
            headers["X-DreamAV-R0-Session"] = self.session
        if token:
            headers["X-DreamAV-Auth"] = token
        req = urllib.request.Request(
            f"{self.server.url.rstrip('/')}/api/{name}",
            data=json.dumps({"args": list(args)}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with self.opener.open(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8") or "{}")


def _start(tmp_path, confirmer=None):
    api = WebApi()
    api._access = AccessControl(tmp_path / "access.json")
    server = ApiServer(api, confirmer=confirmer or FakeConfirmer())
    server.start()
    return api, server, Http(server)


def test_request_exit_requires_session_and_core_confirmation(tmp_path) -> None:
    api, server, http = _start(tmp_path)
    try:
        assert api.consume_exit_request() is False
        code, _data = http.post("request_exit", session=False)
        assert code == 403
        assert api.consume_exit_request() is False

        code, data = http.post("request_exit")
        assert code == 200 and data["ok"] is True
        assert server._confirmer.calls and server._confirmer.calls[-1][0] == "request_exit"
        assert api.consume_exit_request() is True
        assert api.consume_exit_request() is False
    finally:
        server.stop()


def test_request_exit_cancel_does_not_stop_core(tmp_path) -> None:
    confirmer = FakeConfirmer(approve=False)
    api, server, http = _start(tmp_path, confirmer)
    try:
        code, data = http.post("request_exit")
        assert code == 403 and data["ok"] is False and data.get("cancelled") is True
        assert api.consume_exit_request() is False
        assert confirmer.calls
    finally:
        server.stop()


def test_sensitive_action_fails_closed_without_confirmation_host(tmp_path) -> None:
    api = WebApi()
    api._access = AccessControl(tmp_path / "access.json")
    server = ApiServer(api, confirmer=InteractiveConfirmer(host_finder=lambda: None))
    server.start()
    http = Http(server)
    try:
        code, data = http.post("request_exit")
        assert code == 503 and data["ok"] is False
        assert api.consume_exit_request() is False
    finally:
        server.stop()


def test_access_protection_password_is_revalidated_by_core_confirmation(tmp_path) -> None:
    confirmer = FakeConfirmer(approve=True)
    api, server, http = _start(tmp_path, confirmer)
    try:
        code, data = http.post("access_configure", METHOD_PASSWORD, "correct-horse", True)
        assert code == 200 and data["ok"] is True

        # 退出/停防护不再依赖页面可缓存的访问令牌；即使不带 X-DreamAV-Auth，
        # 也交给核心侧确认器重新校验密码，而不是直接依据页面令牌放行。
        code, data = http.post("request_exit")
        assert code == 200 and data["ok"] is True
        assert confirmer.calls[-1][0] == "request_exit"
        assert api.consume_exit_request() is True
    finally:
        server.stop()


def test_only_protection_disabling_actions_need_confirmation(tmp_path) -> None:
    confirmer = FakeConfirmer(approve=True)
    api, server, http = _start(tmp_path, confirmer)
    try:
        # r0_self_protection_set 默认参数为 False，必须确认。
        code, data = http.post("r0_self_protection_set", False)
        assert code == 200
        assert confirmer.calls[-1][0] == "r0_self_protection_set"
        # 启用保护不需要二次确认。
        before = len(confirmer.calls)
        code, data = http.post("r0_self_protection_set", True)
        assert code == 200
        assert len(confirmer.calls) == before
    finally:
        server.stop()


def test_guard_stop_is_gated_by_core_confirmation(tmp_path) -> None:
    confirmer = FakeConfirmer(approve=False)
    api, server, http = _start(tmp_path, confirmer)
    try:
        code, data = http.post("guard_stop")
        assert code == 403 and data.get("cancelled") is True
        assert confirmer.calls and confirmer.calls[-1][0] == "guard_stop"
        assert api._guard is None
    finally:
        server.stop()


def _run_gui(tmp_path, monkeypatch, *, host_exit_code: int, confirm_exit: bool):
    host = tmp_path / "DreamAV.WebHost.exe"
    host.write_bytes(b"")
    monkeypatch.setattr(gui_app, "find_host", lambda: host)
    monkeypatch.setattr(gui_app, "setup_logging", lambda **kwargs: None)
    created: list[WebApi] = []
    spawned: list[dict] = []
    real_api = gui_app.WebApi

    def make_api():
        api = real_api()
        api._access = AccessControl(tmp_path / "access.json")
        created.append(api)
        return api

    opened: list[str] = []
    monkeypatch.setattr(gui_app, "WebApi", make_api)
    monkeypatch.setattr(win_isolation.webbrowser, "open", lambda url: opened.append(url) or True)
    monkeypatch.setattr(gui_app.time, "sleep", lambda _s: (_ for _ in ()).throw(KeyboardInterrupt()))

    class FakeHostProcess:
        def __init__(self, args, kwargs):
            self.args = args
            self.kwargs = kwargs
            spawned.append({"args": args, "kwargs": kwargs})

        def wait(self) -> int:
            if confirm_exit:
                created[-1].request_exit()
            return host_exit_code

    def fake_spawn(args, **kwargs):
        return FakeHostProcess(args, kwargs)

    monkeypatch.setattr(gui_app, "spawn_unprivileged", fake_spawn)
    code = gui_app.run()
    return code, opened, created[-1], spawned


def test_gui_keeps_guard_when_host_exits_without_confirmation(tmp_path, monkeypatch, capsys) -> None:
    """任务管理器结束 WebHost（exit 0 但无退出确认）不能让核心防护停止。"""
    code, opened, api, _spawned = _run_gui(
        tmp_path, monkeypatch, host_exit_code=0, confirm_exit=False)
    assert code == 0
    assert len(opened) == 1  # 回退默认浏览器继续运行，直到 Ctrl+C
    assert "未收到退出确认" in capsys.readouterr().out
    assert api.consume_exit_request() is False


def test_gui_exits_normally_after_confirmed_exit_request(tmp_path, monkeypatch) -> None:
    code, opened, api, _spawned = _run_gui(
        tmp_path, monkeypatch, host_exit_code=0, confirm_exit=True)
    assert code == 0
    assert opened == []  # 已确认退出：不再拉起浏览器
    assert api.consume_exit_request() is False  # 一次性标记已被消费


def test_ui_window_gets_session_via_env_not_command_line(tmp_path, monkeypatch) -> None:
    _code, _opened, _api, spawned = _run_gui(
        tmp_path, monkeypatch, host_exit_code=1, confirm_exit=False)
    assert spawned
    record = spawned[0]
    argv = record["args"]
    env = record["kwargs"]["env"]
    assert len(argv) == 2
    assert "#r0-session" not in argv[1]
    assert env["DREAMAV_R0_SESSION"]
    assert argv[1].endswith("/")
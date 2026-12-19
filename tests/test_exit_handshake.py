"""GUI 退出握手：只有用户确认退出并回调 request_exit 才允许停掉核心防护。"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from dreamav.access_control import AccessControl, METHOD_PASSWORD
from dreamav.gui_web import app as gui_app
from dreamav.gui_web.api import WebApi
from dreamav.gui_web.server import ApiServer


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


def _start(tmp_path):
    api = WebApi()
    api._access = AccessControl(tmp_path / "access.json")
    server = ApiServer(api)
    server.start()
    return api, server, Http(server)


def test_request_exit_requires_session_and_is_one_shot(tmp_path) -> None:
    api, server, http = _start(tmp_path)
    try:
        assert api.consume_exit_request() is False
        code, _data = http.post("request_exit", session=False)
        assert code == 403
        assert api.consume_exit_request() is False

        code, data = http.post("request_exit")
        assert code == 200 and data["ok"] is True
        assert api.consume_exit_request() is True
        assert api.consume_exit_request() is False
    finally:
        server.stop()


def test_request_exit_requires_access_token_when_protection_enabled(tmp_path) -> None:
    api, server, http = _start(tmp_path)
    try:
        code, data = http.post("access_configure", METHOD_PASSWORD, "correct-horse", True)
        assert code == 200 and data["ok"] is True

        code, data = http.post("request_exit")
        assert code == 403 and data.get("needs_auth") is True
        assert api.consume_exit_request() is False

        code, data = http.post("access_verify_password", "correct-horse")
        assert code == 200 and data["ok"] is True
        token = data["token"]
        code, data = http.post("request_exit", token=token)
        assert code == 200 and data["ok"] is True
        assert api.consume_exit_request() is True
    finally:
        server.stop()


def _run_gui(tmp_path, monkeypatch, *, host_exit_code: int, confirm_exit: bool):
    host = tmp_path / "DreamAV.WebHost.exe"
    host.write_bytes(b"")
    monkeypatch.setattr(gui_app, "find_host", lambda: host)
    monkeypatch.setattr(gui_app, "setup_logging", lambda **kwargs: None)
    created: list[WebApi] = []
    real_api = gui_app.WebApi

    def make_api():
        api = real_api()
        api._access = AccessControl(tmp_path / "access.json")
        created.append(api)
        return api

    opened: list[str] = []
    monkeypatch.setattr(gui_app, "WebApi", make_api)
    monkeypatch.setattr(gui_app.webbrowser, "open", lambda url: opened.append(url) or True)
    monkeypatch.setattr(gui_app.time, "sleep", lambda _s: (_ for _ in ()).throw(KeyboardInterrupt()))

    class FakeHostProcess:
        def __init__(self, args):
            self.args = args

        def wait(self) -> int:
            if confirm_exit:
                created[-1].request_exit()
            return host_exit_code

    monkeypatch.setattr(gui_app.subprocess, "Popen", lambda args: FakeHostProcess(args))
    code = gui_app.run()
    return code, opened, created[-1]


def test_gui_keeps_guard_when_host_exits_without_confirmation(tmp_path, monkeypatch, capsys) -> None:
    """任务管理器结束 WebHost（exit 0 但无退出确认）不能让核心防护停止。"""
    code, opened, api = _run_gui(tmp_path, monkeypatch, host_exit_code=0, confirm_exit=False)
    assert code == 0
    assert len(opened) == 1  # 回退默认浏览器继续运行，直到 Ctrl+C
    assert "未收到退出确认" in capsys.readouterr().out
    assert api.consume_exit_request() is False


def test_gui_exits_normally_after_confirmed_exit_request(tmp_path, monkeypatch) -> None:
    code, opened, api = _run_gui(tmp_path, monkeypatch, host_exit_code=0, confirm_exit=True)
    assert code == 0
    assert opened == []  # 已确认退出：不再拉起浏览器
    assert api.consume_exit_request() is False  # 一次性标记已被消费
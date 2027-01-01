"""Web API 授权：首次设置免旧密码；关键操作与网络控制必须带访问令牌。"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from dreamav.access_control import AccessControl, METHOD_PASSWORD
from dreamav.gui_web.api import WebApi
from dreamav.gui_web.server import ApiServer


class FakeNetworkControl:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def status(self):
        return {"ok": True, "active": False, "policy": {"mode": "normal"}, "firewall": {"ok": True}}

    def preview(self, policy):
        return {"ok": True, "plan": {"mode": policy.get("mode"), "rules": []}}

    def apply(self, policy):
        self.calls.append("apply")
        return {"ok": True, "active": True, "policy": policy, "firewall": {"ok": True}}

    def disable(self, **kwargs):
        self.calls.append("disable")
        return {"ok": True, "active": False, "policy": {"mode": "normal"}, "firewall": {"ok": True}}


class Http:
    def __init__(self, server: ApiServer, api: WebApi) -> None:
        self.server = server
        self.api = api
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


class ApproveConfirmer:
    """测试网络控制业务逻辑时模拟核心安全确认已通过。"""

    def confirm(self, api, action, args, reason):
        return {"ok": True, "cancelled": False, "error": ""}


def _make(tmp_path):
    api = WebApi()
    api._access = AccessControl(tmp_path / "access.json")
    fake_net = FakeNetworkControl()
    api._network_control = fake_net
    server = ApiServer(api, confirmer=ApproveConfirmer())
    server.start()
    return api, fake_net, server, Http(server, api)


def test_password_setup_required_for_critical_and_network_actions(tmp_path) -> None:
    api, fake_net, server, http = _make(tmp_path)
    try:
        code, status = http.post("access_status")
        assert code == 200 and status["enabled"] is False

        # 首次设置访问保护不需要旧密码，但必须带本地会话。
        code, data = http.post("access_configure", METHOD_PASSWORD, "correct-horse", True, session=False)
        assert code == 403
        code, data = http.post("access_configure", METHOD_PASSWORD, "correct-horse", True)
        assert code == 200 and data["ok"] is True and data["enabled"] is True

        # 已启用后，关键操作和网络控制无令牌 -> 403 needs_auth。
        code, data = http.post("guard_clear_events")
        assert code == 403 and data.get("needs_auth") is True
        code, data = http.post("network_control_apply", {"mode": "blocked"})
        assert code == 403 and data.get("needs_auth") is True
        assert fake_net.calls == []

        # 运行中读取状态不需要密码。
        code, data = http.post("network_control_status")
        assert code == 200 and data["ok"] is True
        code, data = http.post("network_control_preview", {"mode": "outbound_only"})
        assert code == 200 and data["plan"]["mode"] == "outbound_only"

        # 验证密码接口不需要旧令牌（否则无法拿到令牌）。
        code, data = http.post("access_verify_password", "wrong-password")
        assert code == 200 and data["ok"] is False
        code, data = http.post("access_verify_password", "correct-horse")
        assert code == 200 and data["ok"] is True
        token = data["token"]

        # 带令牌可执行关键操作和网络控制。
        code, data = http.post("guard_clear_events", token=token)
        assert code == 200
        code, data = http.post("network_control_apply", {"mode": "outbound_only"}, token=token)
        assert code == 200 and data["ok"] is True and fake_net.calls == ["apply"]

        # 修改访问保护也需要旧令牌；修改成功后旧令牌被撤销。
        code, data = http.post("access_configure", METHOD_PASSWORD, "new-password", True, token="bogus")
        assert code == 403 and data.get("needs_auth") is True
        code, data = http.post("access_configure", METHOD_PASSWORD, "new-password", True, token=token)
        assert code == 200 and data["ok"] is True
        code, data = http.post("network_control_disable", token=token)
        assert code == 403 and data.get("needs_auth") is True

        # 新密码可拿到新令牌，旧密码失效。
        code, data = http.post("access_verify_password", "correct-horse")
        assert code == 200 and data["ok"] is False
        code, data = http.post("access_verify_password", "new-password")
        assert code == 200 and data["ok"] is True
        code, data = http.post("network_control_disable", token=data["token"])
        assert code == 200 and data["ok"] is True
        assert fake_net.calls == ["apply", "disable"]
    finally:
        server.stop()


def test_access_disabled_allows_protected_actions_without_token(tmp_path) -> None:
    api, fake_net, server, http = _make(tmp_path)
    try:
        code, data = http.post("network_control_apply", {"mode": "blocked"})
        assert code == 200 and data["ok"] is True
        assert fake_net.calls == ["apply"]
    finally:
        server.stop()


def test_secure_desktop_method_uses_dreamav_password_not_windows_credentials(tmp_path) -> None:
    api, fake_net, server, http = _make(tmp_path)
    try:
        # 安全桌面验证同样必须设置 DreamAV 访问密码。
        code, data = http.post("access_configure", "windows_secure", "", True)
        assert code == 200 and data["ok"] is False
        code, status = http.post("access_status")
        assert code == 200 and status["enabled"] is False and status["has_password"] is False
        code, data = http.post("access_configure", "windows_secure", "dreamav-pass", True)
        assert code == 200 and data["ok"] is True and data["enabled"] is True
        assert data["method"] == "windows_secure"
        assert data["has_password"] is True

        # 密码由安全桌面输入后交由 access_verify_password 校验。
        code, data = http.post("access_verify_password", "wrong-pass")
        assert code == 200 and data["ok"] is False
        code, data = http.post("access_verify_password", "dreamav-pass")
        assert code == 200 and data["ok"] is True and data["token"]

        # 旧的 Windows 凭据验证接口已移除。
        code, data = http.post("access_verify_windows", "验证")
        assert code != 200
    finally:
        server.stop()


def test_network_control_pick_program_does_not_create_core_dialog(tmp_path, monkeypatch) -> None:
    api, fake_net, server, http = _make(tmp_path)
    try:
        import dreamav.gui_web.folder_picker as folder_picker

        def forbidden(*_args, **_kwargs):
            raise AssertionError("核心进程不能再打开原生选择框")

        monkeypatch.setattr(folder_picker, "pick_files", forbidden)
        code, data = http.post("network_control_pick_program")
        assert code == 200 and data["ok"] is False
        assert data["paths"] == []
        assert "桌面宿主" in data["error"]
    finally:
        server.stop()

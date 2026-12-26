"""真实本地 HTTP 服务冒烟：静态 UI、只读接口、受保护写入门禁与实际 JSON 调用。"""
from __future__ import annotations

import hashlib
import json
from email.message import EmailMessage
from http.client import HTTPConnection
from pathlib import Path
from typing import Any

import pytest

from dreamav.gui_web.api import WebApi
from dreamav.gui_web.server import ApiServer
from dreamav.scan.verdict import ScanResult, Verdict


class _FakeEngine:
    def scan_bytes(self, data: bytes, label: str = "", **kwargs: Any) -> ScanResult:
        assert kwargs.get("detached") is True
        return ScanResult(label, hashlib.sha256(data).hexdigest(), len(data), Verdict.CLEAN, 0.0, reasons=["clean"])


def _post(conn: HTTPConnection, port: int, session: str, name: str, args: list[Any] | None = None,
          *, with_session: bool = True, with_origin: bool = True,
          content_type: str = "application/json") -> tuple[int, dict[str, Any]]:
    headers = {"Content-Type": content_type}
    if with_session:
        headers["X-DreamAV-R0-Session"] = session
    if with_origin:
        headers["Origin"] = f"http://127.0.0.1:{port}"
    body = json.dumps({"args": args or []})
    conn.request("POST", f"/api/{name}", body=body.encode("utf-8"), headers=headers)
    response = conn.getresponse()
    raw = response.read()
    return response.status, json.loads(raw.decode("utf-8"))


def test_real_local_http_server_static_ui_read_only_protection_and_mail_api(tmp_path: Path,
                                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    from dreamav.scan import url_allowlist, url_library

    monkeypatch.setenv("DREAMAV_LOOKUP_PORT", "0")
    monkeypatch.setattr(url_allowlist, "match_domain", lambda host: None)
    monkeypatch.setattr(url_library, "lookup_domain", lambda host: None)
    api = WebApi(project_root=tmp_path)
    api.engine = _FakeEngine()
    server = ApiServer(api, host="127.0.0.1", port=0)
    server._thread.start()
    conn = HTTPConnection("127.0.0.1", server.port, timeout=15)
    try:
        # 真实静态资源：来自当前工作树 webui。
        conn.request("GET", "/")
        response = conn.getresponse()
        html = response.read().decode("utf-8")
        assert response.status == 200
        for token in ('id="mail-path"', 'id="vault-snapshot-card"', 'id="privacy-open-settings"',
                      'id="guard-quiet-mode"', 'id="guard-event-search"'):
            assert token in html
        # 只读环境探测不需要会话头（也不应写系统状态）。
        status, env = _post(conn, server.port, "", "notify_environment", with_session=False, with_origin=False)
        assert status == 200 and env["ok"] is True and isinstance(env["quiet"], bool)
        # 受保护的策略读取：缺少 Origin 或 session 必须 403；带有效本地会话 200。
        status, body = _post(conn, server.port, server._r0_session, "mail_capabilities", with_origin=False)
        assert status == 403 and body["ok"] is False
        status, body = _post(conn, server.port, server._r0_session, "mail_capabilities", with_session=False)
        assert status == 403 and body["ok"] is False
        status, caps = _post(conn, server.port, server._r0_session, "mail_capabilities")
        assert status == 200 and caps["ok"] and ".msg" in caps["supported_formats"]
        # 隐私只读审计通过真实 HTTP，不打开设置窗口。
        status, privacy = _post(conn, server.port, server._r0_session, "privacy_audit")
        assert status == 200 and privacy["ok"] and privacy["read_only"] is True
        if privacy.get("supported"):
            assert len(privacy["capabilities"]) == 12
            assert any(item["id"] == "webcam" for item in privacy["capabilities"])
        # 新增邮件扫描 API：真实请求体/响应，不触发网络。
        mail = EmailMessage()
        mail["Subject"] = "HTTP 冒烟"
        mail["From"] = "smoke@example.test"
        mail.set_content("正文 https://unknown.test/path")
        mail_path = tmp_path / "smoke.eml"
        mail_path.write_bytes(mail.as_bytes())
        status, report = _post(conn, server.port, server._r0_session, "mail_scan", [str(mail_path)])
        assert status == 200 and report["ok"] and report["url_count"] == 1
        assert report["urls"][0]["verdict"] == "unknown" and report["verdict"] == "clean"
        # MSG 能力也走同一 HTTP 端点：不存在文件返回明确错误 JSON，不 500。
        status, bad = _post(conn, server.port, server._r0_session, "mail_scan", [str(tmp_path / "missing.msg")])
        assert status == 200 and bad["ok"] is False and "不存在" in bad["error"]
        # 未启动 Guard 时受保护解封接口返回业务错误而路由本身有效。
        status, release = _post(conn, server.port, server._r0_session, "guard_release_temp_block", ["192.0.2.1"])
        assert status == 200 and release["ok"] is False and "主动防御未启动" in release["error"]
        # 保险库受保护只读状态与快照校验空路径。
        status, vault = _post(conn, server.port, server._r0_session, "user_vault_status")
        assert status == 200 and vault["ok"] and vault["initialized"] is False
        status, verify = _post(conn, server.port, server._r0_session, "user_vault_snapshot_verify", [""])
        assert status == 200 and verify["ok"] is False
        # 未知接口、错误 Content-Type/未认证请求不暴露任意方法。
        status, unknown = _post(conn, server.port, server._r0_session, "not_a_real_api")
        assert status == 400 and unknown["ok"] is False
        status, wrong_ct = _post(conn, server.port, server._r0_session, "mail_capabilities",
                                 content_type="text/plain")
        assert status == 400 and wrong_ct["ok"] is False
    finally:
        conn.close()
        server.stop()

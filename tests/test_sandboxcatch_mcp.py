from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from dreamav.sandboxcatch_mcp import (
    McpConfig,
    McpError,
    McpToolError,
    SandboxCatchMcp,
)


class _FakeMcpHandler(BaseHTTPRequestHandler):
    token = "test-token-0123456789abcdef"
    calls: list[dict] = []

    def log_message(self, fmt, *args):  # noqa: D401 - silence
        return

    def _send(self, status: int, payload: dict | None = None):
        body = b"" if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        if self.headers.get("Authorization") != f"Bearer {self.token}":
            self._send(401, {"jsonrpc": "2.0", "id": None,
                             "error": {"code": -32000, "message": "unauthorized"}})
            return
        length = int(self.headers.get("Content-Length") or 0)
        request = json.loads(self.rfile.read(length) or b"{}")
        self.calls.append(request)
        method = request.get("method")
        if method == "initialize":
            self._send(200, {"jsonrpc": "2.0", "id": request["id"],
                             "result": {"protocolVersion": "2025-03-26",
                                        "serverInfo": {"name": "sandboxcatch-mcp"}}})
        elif method == "notifications/initialized":
            self._send(202)
        elif method == "tools/list":
            self._send(200, {"jsonrpc": "2.0", "id": request["id"],
                             "result": {"tools": [
                                 {"name": "sandbox_status"}, {"name": "sandbox_start"},
                                 {"name": "ai_ask"}, {"name": "ai_poll"},
                             ]}})
        elif method == "tools/call":
            params = request.get("params") or {}
            name = params.get("name")
            args = params.get("arguments") or {}
            if name == "sandbox_status":
                value = {"running": False, "control_enabled": True, "mcp": {"running": True}}
            elif name == "sandbox_capabilities":
                value = {"modes": ["both"], "control_enabled": True}
            elif name == "ai_status":
                value = {"configured": True, "model": "fixture"}
            elif name == "sandbox_stop":
                self._send(200, {"jsonrpc": "2.0", "id": request["id"],
                                 "result": {"content": [{"type": "text",
                                            "text": "control disabled"}], "isError": True}})
                return
            elif name == "sandbox_start":
                value = {"ok": True, "status": {"running": True}}
            elif name in ("ai_ask", "ai_analyze_current"):
                value = {"ok": True, "job_id": "ai-1", "status": "queued"}
            elif name == "ai_poll":
                value = {"ok": True, "job_id": args.get("job_id"), "status": "completed",
                         "text": "answer", "error": ""}
            else:
                value = {"ok": False, "error": "unknown"}
            self._send(200, {"jsonrpc": "2.0", "id": request["id"],
                             "result": {"content": [{"type": "text",
                                        "text": json.dumps(value)}], "isError": False}})
        else:
            self._send(200, {"jsonrpc": "2.0", "id": request.get("id"),
                             "error": {"code": -32601, "message": "unknown"}})


class SandboxCatchMcpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeMcpHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def client(self, token=_FakeMcpHandler.token):
        return SandboxCatchMcp(McpConfig(
            endpoint=f"http://127.0.0.1:{self.port}/mcp", token=token,
            allow_control=True), timeout_s=5.0)

    def test_status_and_tools(self):
        client = self.client()
        status = client.status()
        self.assertEqual(status["running"], False)
        self.assertTrue(status["control_enabled"])
        tools = client.list_tools()
        self.assertEqual(tools[0]["name"], "sandbox_status")
        # initialize + initialized notification happen once, then tools/list.
        methods = [call.get("method") for call in _FakeMcpHandler.calls]
        self.assertIn("initialize", methods)
        self.assertIn("notifications/initialized", methods)

    def test_tool_error_is_visible(self):
        with self.assertRaises(McpToolError):
            self.client().stop()

    def test_ai_job(self):
        client = self.client()
        job = client.ai_ask("解释一下")
        self.assertEqual(job["job_id"], "ai-1")
        polled = client.ai_poll("ai-1")
        self.assertEqual(polled["status"], "completed")
        self.assertEqual(polled["text"], "answer")

    def test_missing_token_fails_before_network(self):
        client = self.client(token="")
        with self.assertRaises(McpError):
            client.status()

    def test_non_loopback_endpoint_is_rejected(self):
        client = SandboxCatchMcp(McpConfig(
            endpoint="http://example.com/mcp", token="x"), timeout_s=5.0)
        with self.assertRaises(McpError):
            client.status()

    def test_bad_token_is_http_error(self):
        with self.assertRaises(McpError):
            self.client(token="wrong-token").status()

    def test_webapi_shares_sandbox_ai_and_control(self):
        from dreamav.gui_web.api import WebApi

        config = McpConfig(endpoint=f"http://127.0.0.1:{self.port}/mcp",
                           token=_FakeMcpHandler.token, allow_control=True)
        api = WebApi()
        with patch("dreamav.gui_web.api.load_mcp_config", return_value=config):
            status = api.mcp_status()
            self.assertTrue(status["ok"], status.get("error"))
            self.assertFalse(status["status"]["running"])
            self.assertEqual(status["status"]["control_enabled"], True)
            started = api.mcp_start({"mode": "ring3"})
            self.assertTrue(started["ok"], started.get("error"))
            asked = api.mcp_ai({"question": "解释一下"})
            self.assertTrue(asked["ok"], asked.get("error"))
            self.assertEqual(asked["job"]["job_id"], "ai-1")
            polled = api.mcp_ai_poll("ai-1")
            self.assertEqual(polled["job"]["text"], "answer")


if __name__ == "__main__":
    unittest.main()

"""SandboxCatch MCP 客户端：让 DreamAV 共享沙箱控制与 AI 工具。

SandboxCatch GUI 里的 MCP 服务器默认关闭，启动后只监听 127.0.0.1，并要求
``Authorization: Bearer <token>``。本模块只做 JSON-RPC 调用，不执行样本；
控制工具（启动/停止/载入样本）是否可用由 SandboxCatch 端“允许 MCP 控制沙箱”
开关决定。

环境变量 ``SANDBOXCATCH_MCP_TOKEN`` 可覆盖配置文件中的 token，便于临时测试；
不要把 token 写进日志或仓库。
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from .config import load_config


class McpError(RuntimeError):
    """MCP 传输/协议错误。"""


class McpToolError(McpError):
    """工具在沙箱端返回 ``isError: true``。"""


@dataclass
class McpConfig:
    endpoint: str = "http://127.0.0.1:18765/mcp"
    token: str = ""
    allow_control: bool = False

    @property
    def configured(self) -> bool:
        return bool(self.endpoint and self.token)

    @property
    def endpoint_host(self) -> str:
        return urlparse(self.endpoint).hostname or ""


def load_mcp_config(config: Any | None = None) -> McpConfig:
    cfg = config or load_config()
    endpoint = str(cfg.get("sandbox.mcp_endpoint", "http://127.0.0.1:18765/mcp")).strip()
    token = str(cfg.get("sandbox.mcp_token", "")).strip()
    token = os.environ.get("SANDBOXCATCH_MCP_TOKEN", token).strip()
    allow_control = bool(cfg.get("sandbox.mcp_allow_control", False))
    return McpConfig(endpoint=endpoint, token=token, allow_control=allow_control)


def save_mcp_config(endpoint: str, token: str, allow_control: bool) -> None:
    """把连接参数写回项目 config.json；token 为空时不覆盖旧 token。"""
    endpoint = endpoint.strip()
    parsed = urlparse(endpoint)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("MCP 地址必须是完整的 http(s) URL")
    if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("MCP 地址只允许本机回环地址")
    cfg = load_config()
    cfg.data.setdefault("sandbox", {})
    cfg.data["sandbox"]["mcp_endpoint"] = endpoint
    if token.strip():
        cfg.data["sandbox"]["mcp_token"] = token.strip()
    cfg.data["sandbox"]["mcp_allow_control"] = bool(allow_control)
    cfg.save()


class SandboxCatchMcp:
    """最小 MCP Streamable HTTP 客户端（JSON-RPC 2.0，POST /mcp）。"""

    def __init__(self, config: McpConfig | None = None, *, timeout_s: float = 15.0) -> None:
        self.config = config or load_mcp_config()
        self.timeout_s = max(2.0, float(timeout_s))
        self._request_id = 0
        self._initialized = False

    # ------------------------------------------------------------------ HTTP
    def _post(self, payload: dict[str, Any], *, expect_json: bool = True) -> dict[str, Any]:
        if not self.config.token:
            raise McpError("尚未配置 SandboxCatch MCP token（SandboxCatch → AI → MCP 服务器设置）")
        host = self.config.endpoint_host
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise McpError("拒绝连接非本机 MCP 地址")
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(self.config.endpoint, data=body, method="POST")
        request.add_header("Content-Type", "application/json; charset=utf-8")
        request.add_header("Authorization", f"Bearer {self.config.token}")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_s) as response:  # noqa: S310
                raw = response.read()
        except urllib.error.HTTPError as exc:
            try:
                detail = exc.read().decode("utf-8", "replace")
            except Exception:  # pragma: no cover
                detail = ""
            raise McpError(f"MCP HTTP {exc.code}: {detail[:400]}") from exc
        except Exception as exc:  # noqa: BLE001 - 连接失败要变成可展示错误
            raise McpError(f"MCP 连接失败：{type(exc).__name__}: {exc}") from exc
        if not expect_json or not raw:
            return {}
        try:
            decoded = json.loads(raw.decode("utf-8", "replace"))
        except json.JSONDecodeError as exc:
            raise McpError(f"MCP 响应不是 JSON：{exc}") from exc
        if not isinstance(decoded, dict):
            raise McpError("MCP 响应不是 JSON 对象")
        if "error" in decoded:
            error = decoded.get("error") or {}
            raise McpError(str(error.get("message") or error))
        return decoded

    def _request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._request_id += 1
        payload = {"jsonrpc": "2.0", "id": self._request_id, "method": method}
        if params is not None:
            payload["params"] = params
        decoded = self._post(payload)
        result = decoded.get("result")
        if not isinstance(result, dict):
            raise McpError(f"MCP {method} 响应缺少 result 对象")
        return result

    def initialize(self) -> dict[str, Any]:
        if self._initialized:
            return {"ok": True}
        result = self._request("initialize", {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "dreamav", "version": "1.0"},
        })
        # 通知必须无 id；服务器返回 202 空 body，这是正常路径。
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"},
                   expect_json=False)
        self._initialized = True
        return result

    # ------------------------------------------------------------------ tools
    def list_tools(self) -> list[dict[str, Any]]:
        self.initialize()
        result = self._request("tools/list", {})
        tools = result.get("tools")
        return tools if isinstance(tools, list) else []

    def call_tool_text(self, name: str, arguments: dict[str, Any] | None = None) -> str:
        self.initialize()
        result = self._request("tools/call", {"name": name, "arguments": arguments or {}})
        content = result.get("content")
        if not isinstance(content, list):
            raise McpError(f"{name} 响应缺少 content")
        texts = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                texts.append(str(item.get("text") or ""))
        text = "\n".join(part for part in texts if part)
        if result.get("isError"):
            raise McpToolError(text or f"{name} 返回错误")
        return text

    def call_tool_json(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        text = self.call_tool_text(name, arguments)
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise McpError(f"{name} 返回的不是 JSON：{exc}") from exc

    # ------------------------------------------------------------------ convenience
    def status(self) -> dict[str, Any]:
        return self.call_tool_json("sandbox_status")

    def capabilities(self) -> dict[str, Any]:
        return self.call_tool_json("sandbox_capabilities")

    def result(self) -> dict[str, Any]:
        return self.call_tool_json("sandbox_result")

    def open_sample(self, path: str) -> dict[str, Any]:
        return self.call_tool_json("sandbox_open_sample", {"path": path})

    def start(self, **options: Any) -> dict[str, Any]:
        return self.call_tool_json("sandbox_start", options)

    def stop(self) -> dict[str, Any]:
        return self.call_tool_json("sandbox_stop")

    def ai_ask(self, question: str, report: str = "") -> dict[str, Any]:
        payload: dict[str, Any] = {"question": question}
        if report:
            payload["report"] = report
        return self.call_tool_json("ai_ask", payload)

    def ai_analyze_current(self, question: str = "") -> dict[str, Any]:
        payload = {"question": question} if question else {}
        return self.call_tool_json("ai_analyze_current", payload)

    def ai_poll(self, job_id: str) -> dict[str, Any]:
        return self.call_tool_json("ai_poll", {"job_id": job_id})

    def ai_cancel(self, job_id: str) -> dict[str, Any]:
        return self.call_tool_json("ai_cancel", {"job_id": job_id})

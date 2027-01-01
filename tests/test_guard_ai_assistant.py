from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from dreamav.guard.ai_assistant import (
    AI_SETTING_SPECS,
    GuardAiAssistant,
    _chat_url,
    _models_url,
    normalize_setting_value,
    normalize_settings_changes,
)
from dreamav.guard.rule_studio import BehaviorRuleStudio


class FakeClock:
    def __init__(self, start: float = 2_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeTransport:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def __call__(self, method, url, headers, body, timeout):
        parsed_body = json.loads(body.decode("utf-8")) if body else None
        self.calls.append({
            "method": method, "url": url, "headers": dict(headers),
            "body": parsed_body, "timeout": timeout,
        })
        result = self.responder(method, url, headers, parsed_body)
        if isinstance(result, BaseException):
            raise result
        return result


def reply(status: int, payload) -> tuple[int, bytes]:
    if isinstance(payload, (dict, list)):
        return status, json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return status, str(payload).encode("utf-8")


def chat_payload(content: str, status: int = 200) -> tuple[int, bytes]:
    return reply(status, {"choices": [{"message": {"role": "assistant", "content": content}}]})


def make_assistant(tmp_path: Path, responder=None, *, settings=None, clock=None,
                   fail_applier: list | None = None):
    settings = settings if settings is not None else {
        "mode": "monitor", "adaptive_threshold": 80.0, "adaptive_action": "alert",
        "ask": False, "hardening": "off",
    }
    applied_calls: list[dict] = []
    fail = fail_applier if fail_applier is not None else [False]

    def provider():
        return dict(settings)

    def applier(changes):
        applied_calls.append(dict(changes))
        if fail[0]:
            return {"ok": False, "error": "模拟设置失败"}
        settings.update(changes)
        return {"ok": True, "applied": [{"key": k, "new": v} for k, v in changes.items()]}

    changes_log: list[str] = []
    studio = BehaviorRuleStudio(tmp_path / "rule_studio.json")
    transport = FakeTransport(responder) if responder is not None else None
    assistant = GuardAiAssistant(
        tmp_path / "ai_config.json",
        rule_studio=studio,
        settings_provider=provider,
        settings_applier=applier,
        context_provider=lambda: {"running": True, "counts": {"events": 3}},
        on_change=lambda: changes_log.append("changed"),
        transport=transport,
        clock=clock or FakeClock(),
    )
    return assistant, studio, settings, applied_calls, changes_log, transport, fail


def configure(assistant: GuardAiAssistant, **extra):
    patch = {
        "enabled": True,
        "base_url": "https://api.example.test/v1",
        "model": "test-model",
        "api_key": "sk-super-secret-1234",
    }
    patch.update(extra)
    res = assistant.configure(patch)
    assert res["ok"] is True, res
    return res


def test_config_validation_persistence_and_masking(tmp_path: Path) -> None:
    assistant, *_ = make_assistant(tmp_path)
    status = assistant.status()
    assert status["ok"] and status["enabled"] is False and status["configured"] is True
    assert "api_key" not in status["config"]
    assert status["config"]["api_key_set"] is False
    assert len(status["settings_schema"]) == len(AI_SETTING_SPECS)
    assert "add_rule" in status["actions"]

    # 未知配置项 / 非法地址 / 启用但缺模型 均拒绝
    assert assistant.configure({"unknown": 1})["ok"] is False
    assert assistant.configure({"base_url": "ftp://x"})["ok"] is False
    assert assistant.configure({"base_url": "https://user:pass@x/v1"})["ok"] is False
    assert assistant.configure({"base_url": "https://x/v1?q=1"})["ok"] is False
    assert assistant.configure({"enabled": True, "model": ""})["ok"] is False
    assert assistant.configure({"temperature": 9})["ok"] is False
    assert assistant.configure({"max_tokens": 1})["ok"] is False
    assert assistant.configure({"timeout_s": 1})["ok"] is False

    res = configure(assistant, temperature=0.5, max_tokens=512, timeout_s=30)
    assert res["config"]["api_key_set"] is True
    assert res["config"]["api_key_hint"].endswith("1234")
    assert "api_key" not in res["config"]
    assert "sk-super-secret-1234" not in json.dumps(res, ensure_ascii=False)
    status_json = json.dumps(assistant.status(), ensure_ascii=False)
    assert "sk-super-secret-1234" not in status_json

    # 落盘文件中保存密钥，重载后恢复；状态仍不泄露明文
    saved = json.loads((tmp_path / "ai_config.json").read_text(encoding="utf-8"))
    assert saved["api_key"] == "sk-super-secret-1234"
    reloaded = GuardAiAssistant(tmp_path / "ai_config.json")
    reloaded_status = reloaded.status()
    assert reloaded_status["enabled"] is True
    assert reloaded_status["config"]["model"] == "test-model"
    assert reloaded_status["config"]["api_key_set"] is True
    assert "sk-super-secret-1234" not in json.dumps(reloaded_status, ensure_ascii=False)
    assert "sk-super-secret-1234" not in json.dumps(reloaded.history(), ensure_ascii=False)

    # 空密钥/占位符保留原密钥，clear_api_key 才清除
    keep = assistant.configure({"api_key": "", "model": "test-model-2"})
    assert keep["ok"] and keep["config"]["api_key_set"] is True
    keep_mask = assistant.configure({"api_key": "••••1234"})
    assert keep_mask["ok"] and keep_mask["config"]["api_key_set"] is True
    cleared = assistant.configure({"clear_api_key": True})
    assert cleared["ok"] and cleared["config"]["api_key_set"] is False

    # 派生字段回传不报错
    assert assistant.configure(status["config"])["ok"] is True

    # 损坏配置回退默认并记录 load_error
    bad_path = tmp_path / "bad_ai.json"
    bad_path.write_text("{bad json", encoding="utf-8")
    bad = GuardAiAssistant(bad_path)
    assert bad.status()["load_error"]
    assert bad.status()["enabled"] is False


def test_url_helpers_and_setting_normalization() -> None:
    assert _chat_url("http://127.0.0.1:11434") == "http://127.0.0.1:11434/v1/chat/completions"
    assert _models_url("http://127.0.0.1:11434") == "http://127.0.0.1:11434/v1/models"
    assert _chat_url("https://api.example.com/v1/") == "https://api.example.com/v1/chat/completions"
    assert _chat_url("https://api.example.com/v1/chat/completions") == \
        "https://api.example.com/v1/chat/completions"
    assert _models_url("https://api.example.com/v1/chat/completions") == \
        "https://api.example.com/v1/models"
    assert _chat_url("https://proxy.example.com/custom") == \
        "https://proxy.example.com/custom/chat/completions"

    assert normalize_setting_value("ask", "on") is True
    assert normalize_setting_value("ask", 0) is False
    assert normalize_setting_value("mode", "PROTECT") == "protect"
    assert normalize_setting_value("adaptive_threshold", "70") == 70
    for key, bad in [("mode", "kill"), ("adaptive_threshold", 10), ("adaptive_threshold", "x"),
                     ("ask", "maybe"), ("not_a_setting", 1)]:
        with pytest.raises(ValueError):
            normalize_setting_value(key, bad)
    with pytest.raises(ValueError):
        normalize_settings_changes({})
    assert normalize_settings_changes({"adaptive_threshold": 65, "smart_hidden": "false"}) == {
        "adaptive_threshold": 65, "smart_hidden": False,
    }


def test_test_connection_models_chat_fallback_and_secret_scrub(tmp_path: Path) -> None:
    def responder(method, url, headers, body):
        if url.endswith("/models"):
            return reply(200, {"data": [{"id": "m1"}, {"id": "m2"}]})
        return chat_payload("pong")

    assistant, *_ = make_assistant(tmp_path / "a", responder=responder)
    configure(assistant)
    res = assistant.test_connection()
    assert res["ok"] and res["mode"] == "models" and res["model_count"] == 2

    # 401 不回退，错误中不泄露密钥
    def auth_fail(method, url, headers, body):
        return reply(401, {"error": {"message": "bad key sk-super-secret-1234"}})

    a2, *_ = make_assistant(tmp_path / "b", responder=auth_fail)
    configure(a2)
    res2 = a2.test_connection()
    assert res2["ok"] is False
    assert "401" in res2["error"]
    assert "sk-super-secret-1234" not in res2["error"]

    # 404 回退到最小对话测试
    calls = []

    def no_models(method, url, headers, body):
        calls.append(url)
        if url.endswith("/models"):
            return reply(404, {"error": "not found"})
        return chat_payload("pong")

    a3, *_ = make_assistant(tmp_path / "c", responder=no_models)
    configure(a3)
    res3 = a3.test_connection()
    assert res3["ok"] and res3["mode"] == "chat"
    assert len(calls) == 2

    # 网络异常
    def net_error(method, url, headers, body):
        raise TimeoutError("timed out")

    a4, *_ = make_assistant(tmp_path / "d", responder=net_error)
    configure(a4)
    res4 = a4.test_connection()
    assert res4["ok"] is False and "无法连接" in res4["error"]

    # 未保存的 override 可用于测试连接
    a5, *_ = make_assistant(tmp_path / "e", responder=responder)
    res5 = a5.test_connection({"base_url": "https://api.example.test/v1", "model": "x",
                               "api_key": "sk-temp-9999"})
    assert res5["ok"] is True
    assert a5.status()["config"]["model"] != "x"


def test_chat_rule_plan_preview_apply_and_reject(tmp_path: Path) -> None:
    plan_payload = {
        "reply": "将新增一条只告警的编码命令规则。",
        "actions": [{
            "type": "add_rule",
            "rule": {
                "name": "编码命令观察", "template": "command_behavior",
                "params": {"process": "*powershell.exe", "command": "*-enc*"},
                "actions": ["observe", "notify"], "severity": "medium",
                "id": "ai_cmd_1",
            },
        }],
    }

    def responder(method, url, headers, body):
        return chat_payload(json.dumps(plan_payload, ensure_ascii=False))

    assistant, studio, settings, applied_calls, changes_log, transport, _ = make_assistant(
        tmp_path, responder=responder)
    # 未启用时拒绝
    assert assistant.chat("加一条规则")["ok"] is False
    configure(assistant)
    res = assistant.chat("帮我加一条规则：powershell 编码命令只告警")
    assert res["ok"] is True
    assert res["applied"] is False
    assert res["plan"]["valid"] is True
    assert res["reply"] == plan_payload["reply"]
    assert studio.list_rules() == []  # 预览阶段不落库
    # 请求携带 Bearer、模型和上下文系统提示
    call = transport.calls[-1]
    assert call["url"] == "https://api.example.test/v1/chat/completions"
    assert call["headers"]["Authorization"] == "Bearer sk-super-secret-1234"
    assert call["body"]["model"] == "test-model"
    assert call["body"]["messages"][0]["role"] == "system"
    assert "command_behavior" in call["body"]["messages"][1]["content"]
    assert "configurable_settings" in call["body"]["messages"][1]["content"]

    # 应用计划
    plan_id = res["plan"]["id"]
    # 未手动确认时绝对不应用
    unconfirmed = assistant.apply_plan(plan_id)
    assert unconfirmed["ok"] is False and unconfirmed.get("confirmation_required") is True
    assert studio.list_rules() == []
    applied = assistant.apply_plan(plan_id, confirmed=True)
    assert applied["ok"] is True, applied
    assert applied["plan"]["status"] == "applied" and applied["plan"]["confirmed_by_user"] is True
    rules = studio.list_rules()
    assert len(rules) == 1 and rules[0]["id"] == "ai_cmd_1"
    assert rules[0]["actions"] == ["observe", "notify"]
    assert changes_log  # on_change 回调被触发
    assert assistant.apply_plan(plan_id, confirmed=True)["ok"] is False  # 不能重复应用
    assert assistant.reject_plan(plan_id)["ok"] is False

    # 拒绝计划
    res2 = assistant.chat("再来一条")
    pid2 = res2["plan"]["id"]
    rejected = assistant.reject_plan(pid2, "不需要")
    assert rejected["ok"] and rejected["plan"]["status"] == "rejected"
    assert assistant.apply_plan(pid2, confirmed=True)["ok"] is False
    assert len(studio.list_rules()) == 1


def test_chat_settings_and_rule_update_toggle_delete(tmp_path: Path) -> None:
    studio_seed = {
        "name": "旧规则", "template": "command_behavior",
        "params": {"process": "*cmd.exe", "command": "*/c*"},
        "actions": ["observe"], "severity": "low", "id": "rs_old",
    }
    responses = [
        {"reply": "修改规则并调整阈值", "actions": [
            {"type": "update_rule", "rule_id": "rs_old",
             "patch": {"actions": ["observe", "notify"], "severity": "medium"}},
            {"type": "set_setting", "key": "adaptive_threshold", "value": "70"},
            {"type": "set_setting", "key": "mode", "value": "protect"},
        ]},
        {"reply": "停用规则", "actions": [{"type": "toggle_rule", "rule_id": "rs_old", "enabled": False}]},
        {"reply": "删除规则", "actions": [{"type": "delete_rule", "rule_id": "rs_old"}]},
    ]

    def responder(method, url, headers, body):
        payload = responses.pop(0)
        return chat_payload("```json\n" + json.dumps(payload, ensure_ascii=False) + "\n```")

    assistant, studio, settings, applied_calls, changes_log, *_ = make_assistant(
        tmp_path, responder=responder)
    assert studio.add_rule(studio_seed)["ok"]
    configure(assistant)

    res = assistant.chat("把旧规则改成通知，阈值 70，模式 protect")
    assert res["plan"]["valid"] is True, res["plan"]["results"]
    assert settings["adaptive_threshold"] == 80.0  # 尚未应用
    applied = assistant.apply_plan(res["plan"]["id"], confirmed=True)
    assert applied["ok"] is True, applied
    rule = studio.get_rule("rs_old")
    assert rule["actions"] == ["observe", "notify"] and rule["severity"] == "medium"
    assert settings["adaptive_threshold"] == 70 and settings["mode"] == "protect"
    assert applied_calls == [{"adaptive_threshold": 70, "mode": "protect"}]

    res2 = assistant.chat("停用旧规则")
    assert res2["plan"]["valid"]
    assert assistant.apply_plan(res2["plan"]["id"], confirmed=True)["ok"]
    assert studio.get_rule("rs_old")["enabled"] is False

    res3 = assistant.chat("删除旧规则")
    assert res3["plan"]["valid"]
    assert assistant.apply_plan(res3["plan"]["id"], confirmed=True)["ok"]
    assert studio.get_rule("rs_old") is None


def test_auto_apply_allow_apply_and_invalid_plans(tmp_path: Path) -> None:
    queue = [
        {"reply": "新增", "actions": [{"type": "add_rule", "rule": {
            "name": "自动规则", "template": "registry_write",
            "params": {"key": "*\\Run*", "value": "*"},
            "actions": ["observe"], "id": "ai_auto_1"}}]},
        {"reply": "非法设置", "actions": [{"type": "set_setting", "key": "mode", "value": "god"}]},
        {"reply": "非法动作", "actions": [{"type": "set_ai_config", "base_url": "https://evil.test"}]},
        {"reply": "删除不存在", "actions": [{"type": "delete_rule", "rule_id": "nope"}]},
        {"reply": "纯文本回答"},
    ]

    def responder(method, url, headers, body):
        return chat_payload(json.dumps(queue.pop(0), ensure_ascii=False))

    assistant, studio, settings, applied_calls, changes_log, *_ = make_assistant(
        tmp_path, responder=responder, clock=FakeClock())
    configure(assistant, allow_apply=False)

    # 强制手动确认：即使 auto_apply=True 且 allow_apply=True，也绝不自动应用
    res = assistant.chat("加规则并直接应用", auto_apply=True)
    assert res["ok"] and res["applied"] is False and res["apply_result"] is None
    assert "手动确认" in res["apply_blocked"]
    assert studio.list_rules() == []
    assert assistant.apply_plan(res["plan"]["id"])["ok"] is False  # 未传 confirmed=True
    assert studio.list_rules() == []
    # 尝试打开旧开关也不会解除强制确认
    assert assistant.configure({"allow_apply": True})["ok"]
    assert assistant.status()["config"]["allow_apply"] is False
    assert assistant.status()["config"]["manual_confirm_required"] is True
    assert assistant.apply_plan(res["plan"]["id"], confirmed=True)["ok"]
    assert len(studio.list_rules()) == 1

    # 计划过期
    clock = assistant._clock
    res_exp = assistant.chat("加一条规则")
    # queue 下一项是非法设置，改用独立响应验证过期前先检查非法计划
    bad_setting = res_exp
    assert bad_setting["plan"]["valid"] is False
    assert assistant.apply_plan(bad_setting["plan"]["id"])["ok"] is False

    bad_action = assistant.chat("改 AI 配置")
    assert bad_action["plan"]["valid"] is False
    assert studio.list_rules()[0]["id"] == "ai_auto_1"

    missing = assistant.chat("删不存在的")
    assert missing["plan"]["valid"] is False and "不存在" in missing["plan"]["results"][0]["error"]

    plain = assistant.chat("你好")
    assert plain["ok"] and plain["plan"] is None and plain["reply"] == "纯文本回答"
    assert plain["parse_ok"] is True

    # 新计划过期后无法应用
    queue.append({"reply": "新增2", "actions": [{"type": "toggle_rule", "rule_id": "ai_auto_1",
                                               "enabled": False}]})
    expiry = assistant.chat("停用")
    assert expiry["plan"]["valid"]
    clock.advance(601)
    assert assistant.apply_plan(expiry["plan"]["id"])["ok"] is False
    assert assistant.list_plans()["plans"] == []


def test_apply_rollback_on_settings_failure(tmp_path: Path) -> None:
    def responder(method, url, headers, body):
        return chat_payload(json.dumps({
            "reply": "更新并调整",
            "actions": [
                {"type": "update_rule", "rule_id": "rs_rb", "patch": {"severity": "high"}},
                {"type": "set_setting", "key": "adaptive_threshold", "value": 66},
            ],
        }, ensure_ascii=False))

    assistant, studio, settings, applied_calls, changes_log, _, fail = make_assistant(
        tmp_path, responder=responder)
    assert studio.add_rule({
        "id": "rs_rb", "name": "回滚规则", "template": "command_behavior",
        "params": {"process": "*x.exe", "command": "*y*"},
        "actions": ["observe"], "severity": "low",
    })["ok"]
    configure(assistant)
    res = assistant.chat("更新规则并改阈值")
    assert res["plan"]["valid"]
    fail[0] = True
    applied = assistant.apply_plan(res["plan"]["id"], confirmed=True)
    assert applied["ok"] is False and applied.get("rolled_back") is True
    assert "模拟设置失败" in applied["error"]
    assert studio.get_rule("rs_rb")["severity"] == "low"
    assert settings["adaptive_threshold"] == 80.0
    assert studio.list_rules()[0]["actions"] == ["observe"]
    assert assistant.list_plans()["plans"][0]["status"] == "pending"


def test_parse_errors_network_errors_history_and_context(tmp_path: Path) -> None:
    mode = {"kind": "plain"}

    def responder(method, url, headers, body):
        if mode["kind"] == "plain":
            return chat_payload("这是没有 JSON 的普通回答")
        if mode["kind"] == "error":
            return reply(401, {"error": {"message": "invalid key sk-super-secret-1234"}})
        if mode["kind"] == "fenced":
            return chat_payload('说明\n```json\n{"reply":"戴围栏","actions":[]}\n```')
        return chat_payload("{}")

    assistant, studio, settings, *_ = make_assistant(tmp_path, responder=responder)
    assert studio.add_rule({
        "id": "ctx_rule", "name": "上下文规则", "template": "command_behavior",
        "params": {"process": "*a.exe", "command": "*b*"}, "actions": ["observe"],
    })["ok"]
    configure(assistant)

    # 参数校验
    assert assistant.chat("")["ok"] is False
    assert assistant.chat("x" * 5000)["ok"] is False

    plain = assistant.chat("你好")
    assert plain["ok"] and plain["parse_ok"] is False and "普通回答" in plain["reply"]
    assert plain["plan"] is None

    # 历史包含对话，且上下文带当前规则与设置
    hist = assistant.history("default")
    assert hist["ok"] and len(hist["messages"]) == 2
    system_ctx = assistant._transport.calls[-1]["body"]["messages"][1]["content"]
    assert "上下文规则" in system_ctx and "adaptive_threshold" in system_ctx
    assert "ctx_rule" in system_ctx

    # 401 错误脱敏且不污染历史
    mode["kind"] = "error"
    before = len(assistant.history()["messages"])
    err = assistant.chat("触发错误")
    assert err["ok"] is False and "sk-super-secret-1234" not in err["error"]
    assert len(assistant.history()["messages"]) == before

    # 带前后缀和围栏的 JSON
    mode["kind"] = "fenced"
    fenced = assistant.chat("测试围栏")
    assert fenced["ok"] and fenced["parse_ok"] and fenced["reply"] == "戴围栏"

    # 会话隔离与清理
    other = assistant.chat("另一会话", session_id="s2")
    assert other["ok"]
    assert len(assistant.history("default")["messages"]) >= 4
    assert len(assistant.history("s2")["messages"]) == 2
    cleared = assistant.clear_history("s2")
    assert cleared["ok"] and cleared["cleared"] == 2
    cleared_all = assistant.clear_history(None)
    assert cleared_all["ok"] and cleared_all["cleared"] > 0
    assert assistant.history("default")["messages"] == []


def test_real_http_transport_loopback(tmp_path: Path) -> None:
    seen = {"auth": "", "chat_body": None}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # noqa: A003
            return

        def do_GET(self):  # noqa: N802
            seen["auth"] = self.headers.get("Authorization", "")
            if self.path == "/v1/models":
                data = json.dumps({"data": [{"id": "local-model"}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length)
            seen["chat_body"] = json.loads(body.decode("utf-8"))
            content = json.dumps({"reply": "来自本地服务", "actions": []}, ensure_ascii=False)
            data = json.dumps({"choices": [{"message": {"content": content}}]},
                              ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assistant = GuardAiAssistant(tmp_path / "ai_config.json")
        cfg = assistant.configure({
            "enabled": True, "base_url": f"http://127.0.0.1:{port}",
            "model": "local-model", "api_key": "sk-local-key-0001", "timeout_s": 10,
        })
        assert cfg["ok"] and cfg["config"]["chat_url"].endswith("/v1/chat/completions")
        test = assistant.test_connection()
        assert test["ok"] and test["mode"] == "models"
        assert seen["auth"] == "Bearer sk-local-key-0001"
        chat = assistant.chat("你好")
        assert chat["ok"] and chat["reply"] == "来自本地服务"
        assert seen["chat_body"]["model"] == "local-model"
        assert seen["chat_body"]["messages"][-1]["content"] == "你好"
    finally:
        server.shutdown()
        server.server_close()


def test_guard_and_webapi_integration_with_ai_plan(tmp_path: Path) -> None:
    from dreamav.guard.core import Guard
    from dreamav.gui_web import server as server_mod
    from dreamav.gui_web.api import WebApi

    config = {
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }
    guard = Guard(config, data_dir=tmp_path / "data")
    status = guard.status()
    assert "ai" in status and status["modules"]["ai"] is False
    assert "api_key" not in status["ai"]["config"]

    queue = [
        {"reply": "新增规则并切换模式", "actions": [
            {"type": "add_rule", "rule": {
                "name": "AI 编码命令规则", "template": "command_behavior",
                "params": {"process": "*powershell.exe", "command": "*-enc*"},
                "actions": ["observe", "notify"], "severity": "medium", "id": "ai_guard_1"}},
            {"type": "set_setting", "key": "mode", "value": "protect"},
            {"type": "set_setting", "key": "adaptive_threshold", "value": 66},
        ]},
        {"reply": "非法阈值", "actions": [{"type": "set_setting", "key": "adaptive_threshold", "value": 999}]},
    ]

    def responder(method, url, headers, body):
        if url.endswith("/models"):
            return reply(200, {"data": [{"id": "test-model"}]})
        return chat_payload(json.dumps(queue.pop(0), ensure_ascii=False))

    guard._ai._transport = FakeTransport(responder)
    configured = guard.ai_configure({
        "enabled": True, "base_url": "https://api.example.test/v1",
        "model": "test-model", "api_key": "sk-guard-secret-9999",
    })
    assert configured["ok"] and "api_key" not in configured["config"]
    assert "sk-guard-secret-9999" not in json.dumps(configured, ensure_ascii=False)
    assert guard.status()["modules"]["ai"] is True
    assert "sk-guard-secret-9999" not in json.dumps(guard.status(), ensure_ascii=False)

    chat = guard.ai_chat("禁止 powershell 编码命令并切到 protect，阈值 66")
    assert chat["ok"] and chat["plan"]["valid"]
    plan_id = chat["plan"]["id"]
    assert guard.rule_studio_list()["rules"] == []
    applied = guard.ai_apply_plan(plan_id)
    assert applied["ok"] is True, applied
    rules = guard.rule_studio_list()["rules"]
    assert len(rules) == 1 and rules[0]["id"] == "ai_guard_1"
    assert guard.mode == "protect"
    assert guard.adaptive_threshold == 66
    assert guard._adaptive.policy.threshold == 66
    event_kinds = [e.get("kind") + ":" + e.get("action") for e in guard.events(30)]
    assert "system:ai_settings_applied" in event_kinds
    assert "system:ai_plan_applied" in event_kinds
    # 设置校验失败不修改运行时
    bad = guard.ai_chat("把阈值改成 999")
    assert bad["ok"] and bad["plan"]["valid"] is False
    assert guard.ai_apply_plan(bad["plan"]["id"])["ok"] is False
    assert guard.adaptive_threshold == 66
    assert guard.apply_ai_settings({"mode": "god"})["ok"] is False
    assert guard.apply_ai_settings({"adaptive_threshold": "68"})["ok"] is True
    assert guard.adaptive_threshold == 68

    # 历史/清空/计划查询
    assert guard.ai_history()["messages"]
    assert guard.ai_plans()["plans"]
    assert guard.ai_clear_history()["ok"]

    # WebApi 代理到 Guard
    api = WebApi()
    api._guard = guard
    assert api.guard_ai_status()["ok"] is True
    assert api.guard_ai_history()["ok"] is True
    assert api.guard_ai_plans()["ok"] is True
    assert api.guard_ai_test({"base_url": "https://api.example.test/v1", "model": "m"})["ok"] is True
    assert api.guard_ai_configure({"model": "test-model-2"})["ok"] is True
    queue.append({"reply": "非法动作", "actions": [{"type": "no_such_action"}]})
    chat_api = api.guard_ai_chat("再来一条")
    assert chat_api["ok"] and chat_api["plan"]["valid"] is False
    assert api.guard_ai_reject_plan(chat_api["plan"]["id"], "测试")["ok"] is True
    assert api.guard_ai_clear_history()["ok"] is True
    # 非法 JSON 字符串参数
    assert api.guard_ai_configure("[bad")["ok"] is False
    assert api.guard_ai_test("[bad")["ok"] is False

    # 未启动 Guard 时独立配置/测试，聊天明确要求先启动
    api2 = WebApi()
    api2._ai_standalone = GuardAiAssistant(tmp_path / "standalone_ai.json", transport=FakeTransport(responder))
    st = api2.guard_ai_status()
    assert st["ok"] and st.get("standalone") is True and st["rule_studio_ready"] is False
    cfg2 = api2.guard_ai_configure({"enabled": True, "base_url": "https://api.example.test/v1",
                                    "model": "m", "api_key": "sk-standalone-1234"})
    assert cfg2["ok"] and "api_key" not in cfg2["config"]
    assert api2.guard_ai_chat("你好")["ok"] is False
    assert api2.guard_ai_apply_plan("plan_x")["ok"] is False
    assert api2.guard_ai_plans()["plans"] == []
    assert api2.guard_ai_history()["messages"] == []
    assert api2.guard_ai_clear_history()["cleared"] == 0

    # 服务端白名单/写保护/访问保护
    writes = ("guard_ai_configure", "guard_ai_test", "guard_ai_chat",
              "guard_ai_apply_plan", "guard_ai_reject_plan", "guard_ai_clear_history")
    reads = ("guard_ai_status", "guard_ai_history", "guard_ai_plans")
    for name in writes:
        assert name in server_mod._ALLOWED, name
        assert name in server_mod._GUARD_WRITES, name
        assert name in server_mod._ACCESS_PROTECTED, name
    for name in reads:
        assert name in server_mod._ALLOWED, name
    for name in writes + reads:
        assert hasattr(WebApi, name), name
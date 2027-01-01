from __future__ import annotations

import json
from pathlib import Path

from dreamav.guard.ai_assistant import AI_TOOL_NAMES, GuardAiAssistant
from dreamav.guard.rule_studio import BehaviorRuleStudio


class FakeClock:
    def __init__(self, start: float = 2_200_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class FakeTransport:
    def __init__(self, responder) -> None:
        self.responder = responder
        self.calls: list[dict] = []

    def __call__(self, method, url, headers, body, timeout):
        parsed = json.loads(body.decode("utf-8")) if body else None
        self.calls.append({"method": method, "url": url, "body": parsed})
        result = self.responder(method, url, headers, parsed)
        if isinstance(result, BaseException):
            raise result
        return result


def _reply(status: int, payload) -> tuple[int, bytes]:
    return status, json.dumps(payload, ensure_ascii=False).encode("utf-8")


def _content_payload(content: str, usage: dict | None = None) -> tuple[int, bytes]:
    payload = {"choices": [{"message": {"role": "assistant", "content": content}}]}
    if usage is not None:
        payload["usage"] = usage
    return _reply(200, payload)


def _tool_call_payload(calls: list[tuple[str, str, dict]], usage: dict | None = None) -> tuple[int, bytes]:
    payload = {"choices": [{"message": {
        "role": "assistant", "content": None,
        "tool_calls": [
            {"id": cid, "type": "function",
             "function": {"name": name, "arguments": json.dumps(args, ensure_ascii=False)}}
            for cid, name, args in calls
        ],
    }}]}
    if usage is not None:
        payload["usage"] = usage
    return _reply(200, payload)


def _proc_event(cmdline: str = "powershell -enc AAA", path: str = r"C:\Temp\powershell.exe") -> dict:
    return {
        "kind": "process", "action": "start", "path": path, "verdict": "info",
        "score": 0.0, "process_path": path, "cmdline": cmdline,
        "target": "", "pid": 1234,
    }


def _draft_rule(rule_id: str = "ai_draft_067", tests: list | None = None) -> dict:
    rule = {
        "id": rule_id, "name": "草稿编码命令规则", "template": "command_behavior",
        "params": {"process": "*powershell.exe", "command": "*-enc*"},
        "actions": ["observe", "notify"], "severity": "medium",
    }
    if tests is not None:
        rule["tests"] = tests
    return rule


def _default_tests() -> list[dict]:
    return [
        {"id": "pos", "name": "应命中", "expect_match": True, "event": _proc_event()},
        {"id": "neg", "name": "应不命中", "expect_match": False,
         "event": _proc_event(cmdline="powershell -NoProfile")},
    ]


def _make(tmp_path: Path, responder, *, sleep_records: list | None = None):
    studio = BehaviorRuleStudio(tmp_path / "rule_studio.json")
    settings = {"mode": "monitor", "adaptive_threshold": 60.0, "adaptive_action": "alert"}
    transport = FakeTransport(responder)
    sleeps = sleep_records if sleep_records is not None else []
    assistant = GuardAiAssistant(
        tmp_path / "ai_config.json",
        rule_studio=studio,
        settings_provider=lambda: dict(settings),
        settings_applier=lambda changes: (settings.update(changes), {"ok": True})[1],
        context_provider=lambda: {"running": True, "counts": {"events": 2}, "recent_events": []},
        transport=transport,
        clock=FakeClock(),
        sleep=lambda seconds: sleeps.append(seconds),
    )
    res = assistant.configure({
        "enabled": True, "base_url": "https://api.example.test/v1",
        "model": "test-model", "api_key": "sk-retry-secret-4321",
    })
    assert res["ok"] is True, res
    return assistant, studio, transport, settings, sleeps


def test_request_retry_on_transient_http_and_network_errors(tmp_path: Path) -> None:
    responses = [
        _reply(503, {"error": {"message": "upstream busy"}}),
        _reply(502, {"error": {"message": "bad gateway"}}),
        _content_payload(json.dumps({"reply": "重试后成功", "actions": []}, ensure_ascii=False)),
    ]
    sleeps: list[float] = []
    assistant, _, transport, _, _ = _make(
        tmp_path, lambda *a: responses.pop(0), sleep_records=sleeps)
    assert assistant.configure({"request_retries": 2})["ok"] is True
    res = assistant.chat("你好", session_id="retry1")
    assert res["ok"] is True, res
    assert res["reply"] == "重试后成功"
    assert len(transport.calls) == 3
    assert sleeps == [0.4, 0.8]
    assert res["stats"]["http_retries"] == 2 and res["stats"]["retry_successes"] == 1
    assert res["usage"] == {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

    # 400 业务错误不重试
    assistant2, _, transport2, _, sleeps2 = _make(
        tmp_path / "bad400", lambda *a: _reply(400, {"error": {"message": "bad model"}}))
    assert assistant2.configure({"request_retries": 3})["ok"] is True
    bad = assistant2.chat("你好", session_id="retry2")
    assert bad["ok"] is False and "HTTP 400" in bad["error"]
    # 首个带 tools 的 400 会触发一次工具回退（不带 tools 再试），不会触发网络重试
    assert len(transport2.calls) == 2 and sleeps2 == []
    assert "tools" in transport2.calls[0]["body"] and "tools" not in transport2.calls[1]["body"]
    assert assistant2.status()["stats"]["http_retries"] == 0

    # 网络异常同样有限重试，重试耗尽后返回清晰错误且不包含密钥
    calls = {"n": 0}

    def flaky(*a):
        calls["n"] += 1
        if calls["n"] == 1:
            return TimeoutError("timed out")
        return _content_payload(json.dumps({"reply": "网络恢复", "actions": []}, ensure_ascii=False))

    assistant3, _, transport3, _, sleeps3 = _make(tmp_path / "net", flaky)
    assert assistant3.configure({"request_retries": 1})["ok"] is True
    ok = assistant3.chat("你好", session_id="retry3")
    assert ok["ok"] is True and ok["reply"] == "网络恢复"
    assert len(transport3.calls) == 2 and sleeps3 == [0.4]

    assistant4, _, transport4, _, _ = _make(
        tmp_path / "down", lambda *a: OSError("connection refused"))
    assert assistant4.configure({"request_retries": 2})["ok"] is True
    down = assistant4.chat("你好", session_id="retry4")
    assert down["ok"] is False and "无法连接 AI 服务" in down["error"]
    assert len(transport4.calls) == 3
    assert "sk-retry-secret-4321" not in json.dumps(down, ensure_ascii=False)

    # 配置边界校验
    assert assistant4.configure({"request_retries": 9})["ok"] is False
    assert assistant4.configure({"request_retries": -1})["ok"] is False
    assert assistant4.configure({"request_retries": True})["ok"] is False
    assert assistant4.configure({"request_retries": 3})["config"]["request_retries"] == 3


def test_token_usage_is_aggregated_across_tool_rounds(tmp_path: Path) -> None:
    responses = [
        _tool_call_payload(
            [("u1", "list_rule_templates", {})],
            usage={"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
        ),
        _content_payload(
            json.dumps({"reply": "已查询模板", "actions": []}, ensure_ascii=False),
            usage={"prompt_tokens": 80, "completion_tokens": 30, "total_tokens": 110},
        ),
    ]
    assistant, _, transport, _, _ = _make(tmp_path, lambda *a: responses.pop(0))
    res = assistant.chat("有哪些模板", session_id="usage1")
    assert res["ok"] is True, res
    assert res["usage"] == {"prompt_tokens": 180, "completion_tokens": 50, "total_tokens": 230}
    assert len(transport.calls) == 2
    stats = assistant.status()["stats"]
    assert stats["prompt_tokens"] == 180
    assert stats["completion_tokens"] == 50
    assert stats["total_tokens"] == 230
    assert stats["last_usage"]["total_tokens"] == 230


def test_validate_rule_draft_run_rule_tests_and_plan_preview(tmp_path: Path) -> None:
    calls_round = [
        ("v1", "validate_rule_draft", {"rule": _draft_rule(tests=_default_tests())}),
        ("v2", "validate_rule_draft", {"rule": {"name": "坏草稿", "template": "no_such_tpl"}}),
        ("v3", "validate_rule_draft", {
            "rule": {"severity": "high"}, "replace_rule_id": "rs_saved_067"}),
        ("v4", "run_rule_tests", {"rule_id": "rs_saved_067"}),
        ("v5", "validate_rule_draft", {
            "rule": _draft_rule("x"), "replace_rule_id": "missing_rule"}),
    ]
    responses = [
        _tool_call_payload(calls_round),
        _content_payload(json.dumps({"reply": "草稿校验完成", "actions": []}, ensure_ascii=False)),
    ]
    assistant, studio, transport, _, _ = _make(tmp_path, lambda *a: responses.pop(0))
    saved = studio.add_rule(_draft_rule("rs_saved_067", tests=_default_tests()), save=False)
    assert saved["ok"] is True

    res = assistant.chat("校验候选规则并运行已有自测", session_id="draft1")
    assert res["ok"] is True, res
    assert [item["name"] for item in res["tool_trace"]] == [c[1] for c in calls_round]
    assert [item["ok"] for item in res["tool_trace"]] == [True, True, True, True, True]
    assert [item["summary"] for item in res["tool_trace"]] == [
        "草稿有效", "草稿无效", "草稿有效", "自测 2/2 通过", "草稿无效",
    ]
    tool_messages = [m for m in transport.calls[1]["body"]["messages"] if m.get("role") == "tool"]
    assert len(tool_messages) == 5
    valid = json.loads(tool_messages[0]["content"])
    assert valid["ok"] is True
    result = valid["result"]
    assert result["valid"] is True
    assert result["rule"]["id"] == "ai_draft_067"
    assert result["rule"]["template"] == "command_behavior"
    assert result["tests"]["total"] == 2 and result["tests"]["passed"] == 2
    assert result["tests"]["failed"] == 0 and result["tests"]["all_passed"] is True

    invalid = json.loads(tool_messages[1]["content"])
    assert invalid["ok"] is True
    assert invalid["result"]["valid"] is False
    assert "未知规则模板" in invalid["result"]["error"]

    updated = json.loads(tool_messages[2]["content"])
    assert updated["result"]["valid"] is True
    assert updated["result"]["rule"]["id"] == "rs_saved_067"
    assert updated["result"]["rule"]["severity"] == "high"
    assert updated["result"]["tests"]["passed"] == 2

    run = json.loads(tool_messages[3]["content"])
    assert run["ok"] is True
    assert run["result"]["all_passed"] is True
    assert run["result"]["total"] == 2 and run["result"]["passed"] == 2
    assert run["result"]["rule_results"][0]["rule_id"] == "rs_saved_067"

    missing = json.loads(tool_messages[4]["content"])
    assert missing["result"]["valid"] is False
    assert "规则不存在" in missing["result"]["error"]

    # 草稿校验与自测都不修改真实规则工作台
    assert [r["id"] for r in studio.list_rules()] == ["rs_saved_067"]
    assert studio.get_rule("rs_saved_067")["severity"] == "medium"

    # 计划预览也附带规则自测摘要
    plan_responses = [
        _content_payload(json.dumps({"reply": "新增带自测的规则", "actions": [
            {"type": "add_rule", "rule": _draft_rule("ai_plan_067", tests=_default_tests())},
        ]}, ensure_ascii=False)),
    ]
    assistant2, studio2, _, _, _ = _make(
        tmp_path / "plan", lambda *a: plan_responses.pop(0))
    plan_chat = assistant2.chat("加一条带自测的规则", session_id="plan1")
    assert plan_chat["ok"] and plan_chat["plan"]["valid"] is True
    row = plan_chat["plan"]["results"][0]
    assert row["tests"]["total"] == 2 and row["tests"]["passed"] == 2
    assert "自测 2/2 通过" in row["summary"]
    applied = assistant2.apply_plan(plan_chat["plan"]["id"], confirmed=True)
    assert applied["ok"] is True
    assert len(studio2.list_rules()) == 1
    assert studio2.run_rule_tests("ai_plan_067")["all_passed"] is True


def test_new_tools_are_declared_read_only(tmp_path: Path) -> None:
    assistant, _, _, _, _ = _make(
        tmp_path, lambda *a: _content_payload('{"reply":"ok","actions":[]}'))
    status = assistant.status()
    assert "validate_rule_draft" in status["tools"]
    assert "run_rule_tests" in status["tools"]
    assert len(status["tools"]) == len(AI_TOOL_NAMES) == 10
    assert status["config"]["request_retries"] == 1

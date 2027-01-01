from __future__ import annotations

import json
from pathlib import Path

from dreamav.guard.ai_assistant import AI_TOOL_NAMES, GuardAiAssistant
from dreamav.guard.rule_studio import BehaviorRuleStudio


class FakeClock:
    def __init__(self, start: float = 2_100_000.0) -> None:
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


def _tool_call_payload(calls: list[tuple[str, str, dict]]) -> tuple[int, bytes]:
    return _reply(200, {"choices": [{"message": {
        "role": "assistant", "content": None,
        "tool_calls": [
            {"id": cid, "type": "function",
             "function": {"name": name, "arguments": json.dumps(args, ensure_ascii=False)}}
            for cid, name, args in calls
        ],
    }}]})


def _content_payload(content: str) -> tuple[int, bytes]:
    return _reply(200, {"choices": [{"message": {"role": "assistant", "content": content}}]})


def _make(tmp_path: Path, responder, *, events_provider=None, extra_kwargs=None):
    studio = BehaviorRuleStudio(tmp_path / "rule_studio.json")
    settings = {"mode": "monitor", "adaptive_threshold": 60.0, "adaptive_action": "alert"}
    request_events: list[int] = []

    def provider(count: int):
        request_events.append(count)
        return events_provider(count) if events_provider else []

    transport = FakeTransport(responder)
    kwargs = dict(
        rule_studio=studio,
        settings_provider=lambda: dict(settings),
        settings_applier=lambda changes: (settings.update(changes), {"ok": True})[1],
        context_provider=lambda: {"running": True, "counts": {"events": 2}, "recent_events": []},
        events_provider=provider if events_provider is not None else None,
        transport=transport,
        clock=FakeClock(),
    )
    if extra_kwargs:
        kwargs.update(extra_kwargs)
    assistant = GuardAiAssistant(tmp_path / "ai_config.json", **kwargs)
    res = assistant.configure({
        "enabled": True, "base_url": "https://api.example.test/v1",
        "model": "test-model", "api_key": "sk-tool-secret-9876",
    })
    assert res["ok"] is True, res
    return assistant, studio, transport, request_events, settings


def test_tool_loop_reads_rules_and_events_with_structured_results(tmp_path: Path) -> None:
    added = None
    events = [
        {"kind": "behavior", "action": "observe", "path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         "verdict": "suspicious", "detail": "encoded command", "ts": 10},
        {"kind": "file", "action": "scan", "path": r"C:\Temp\a.txt", "verdict": "clean", "ts": 9},
        {"kind": "behavior", "action": "notify", "path": "cmd.exe /c powershell -enc AAA", "verdict": "suspicious", "ts": 8},
    ]
    responses = [
        _tool_call_payload([
            ("call_1", "list_rules", {"query": "编码"}),
            ("call_2", "get_recent_events", {"query": "powershell", "limit": 5}),
        ]),
        _content_payload(json.dumps({"reply": "已经查过规则和最近告警", "actions": []}, ensure_ascii=False)),
    ]

    assistant, studio, transport, request_events, _ = _make(
        tmp_path, lambda method, url, headers, body: responses.pop(0),
        events_provider=lambda count: events,
    )
    added = studio.add_rule({
        "id": "rule_tool_1", "name": "编码命令规则", "template": "command_behavior",
        "params": {"process": "*powershell.exe", "command": "*-enc*"},
        "actions": ["observe"], "severity": "low",
    }, save=False)
    assert added["ok"] is True and added["rule"]["id"] == "rule_tool_1"

    res = assistant.chat("帮我查一下编码规则和最近的 powershell 告警", session_id="s1")
    assert res["ok"] is True, res
    assert res["reply"] == "已经查过规则和最近告警"
    assert res["plan"] is None
    assert [item["name"] for item in res["tool_trace"]] == ["list_rules", "get_recent_events"]
    assert all(item["ok"] for item in res["tool_trace"])
    assert request_events and request_events[0] >= 15

    first = transport.calls[0]["body"]
    assert first["tool_choice"] == "auto"
    assert [tool["function"]["name"] for tool in first["tools"]] == list(AI_TOOL_NAMES)
    assert all(tool["function"]["parameters"].get("additionalProperties") is False for tool in first["tools"])

    second = transport.calls[1]["body"]
    # 第二轮仍在工具轮数预算内，因此继续携带工具定义；模型返回普通 JSON 终稿后结束
    assert second["tool_choice"] == "auto" and len(second["tools"]) == len(AI_TOOL_NAMES)
    tool_messages = [m for m in second["messages"] if m.get("role") == "tool"]
    assert len(tool_messages) == 2
    assert tool_messages[0]["tool_call_id"] == "call_1"
    rules_payload = json.loads(tool_messages[0]["content"])
    assert rules_payload["ok"] is True
    assert rules_payload["result"]["total"] == 1
    assert rules_payload["result"]["rules"][0]["id"] == "rule_tool_1"
    events_payload = json.loads(tool_messages[1]["content"])
    assert events_payload["ok"] is True
    assert events_payload["result"]["total"] == 2
    assert all("powershell" in json.dumps(ev).lower() for ev in events_payload["result"]["events"])

    # 工具消息会随同轮 assistant tool_calls 一起回传给模型
    assistant_msgs = [m for m in second["messages"] if m.get("role") == "assistant" and m.get("tool_calls")]
    assert len(assistant_msgs) == 1 and len(assistant_msgs[0]["tool_calls"]) == 2
    assert any(m.get("role") == "system" for m in second["messages"])

    stats = res["stats"]
    assert stats["tool_calls"] == 2 and stats["tool_errors"] == 0 and stats["tool_rounds"] == 1
    assert [item["name"] for item in stats["last_tools"]] == ["list_rules", "get_recent_events"]
    history = assistant.history("s1")
    assert [m["role"] for m in history["messages"]] == ["user", "assistant"]


def test_tool_details_lint_history_and_unknown_tool_are_safe(tmp_path: Path) -> None:
    first_round = [
        ("c1", "get_rule", {"rule_id": "rule_full_1"}),
        ("c2", "lint_rules", {}),
        ("c3", "get_rule_history", {"limit": 5}),
        ("c4", "get_guard_status", {}),
        ("c5", "get_setting_schema", {}),
        ("c6", "list_rule_templates", {}),
        ("c7", "no_such_tool", {"x": "sk-tool-secret-9876"}),
        ("c8", "get_rule", {"rule_id": "missing-rule"}),
    ]
    responses = [
        _tool_call_payload(first_round),
        _content_payload(json.dumps({"reply": "检查完成", "actions": []}, ensure_ascii=False)),
    ]
    assistant, studio, transport, _, _ = _make(tmp_path, lambda *a: responses.pop(0))
    rule = studio.add_rule({
        "id": "rule_full_1", "name": "完整规则", "template": "command_behavior",
        "params": {"process": "*cmd.exe", "command": "*whoami*"},
        "actions": ["observe", "notify"], "severity": "medium",
    }, save=False)
    assert rule["ok"] is True and rule["rule"]["id"] == "rule_full_1"

    res = assistant.chat("体检并看规则详情", session_id="s2")
    assert res["ok"] is True, res
    trace = res["tool_trace"]
    assert [item["name"] for item in trace] == [c[1] for c in first_round]
    assert [item["ok"] for item in trace] == [True, True, True, True, True, True, False, False]
    assert all(item["round"] == 1 for item in trace)
    assert "未知工具" in trace[6]["summary"]
    assert "规则不存在" in trace[7]["summary"]

    tool_messages = [m for m in transport.calls[1]["body"]["messages"] if m.get("role") == "tool"]
    assert len(tool_messages) == 8
    get_rule_payload = json.loads(tool_messages[0]["content"])
    assert get_rule_payload["ok"] and get_rule_payload["result"]["rule"]["id"] == "rule_full_1"
    assert "trust_count" in get_rule_payload["result"]["rule"]
    lint_payload = json.loads(tool_messages[1]["content"])
    assert lint_payload["ok"] and "counts" in lint_payload["result"] and "findings" in lint_payload["result"]
    history_payload = json.loads(tool_messages[2]["content"])
    assert history_payload["ok"]
    status_payload = json.loads(tool_messages[3]["content"])
    assert status_payload["ok"]
    assert status_payload["result"]["guard"]["running"] is True
    settings_payload = json.loads(tool_messages[4]["content"])
    assert settings_payload["result"]["settings"][0]["key"] == "mode"
    templates_payload = json.loads(tool_messages[5]["content"])
    assert templates_payload["result"]["templates"]
    unknown_payload = json.loads(tool_messages[6]["content"])
    assert unknown_payload["ok"] is False and "未知工具" in unknown_payload["error"]
    assert "sk-tool-secret-9876" not in tool_messages[6]["content"]
    # 模型永远看不到密钥，也不会被提供任何写入/执行类工具
    for call in transport.calls:
        assert "sk-tool-secret-9876" not in json.dumps(call["body"]["messages"][0], ensure_ascii=False)
        assert "sk-tool-secret-9876" not in json.dumps(call["body"]["messages"][1], ensure_ascii=False)
    # 即使模型把密钥片段塞进工具参数并触发工具错误，错误文本也会脱敏
    leak = assistant._execute_ai_tool("get_rule", {"rule_id": "sk-tool-secret-9876"})
    assert leak["ok"] is False
    assert "sk-tool-secret-9876" not in json.dumps(leak, ensure_ascii=False)
    assert "***" in leak["error"]


def test_tool_round_limit_and_unsupported_tools_fallback(tmp_path: Path) -> None:
    # 每轮都要求继续调工具时，最多执行 max_tool_rounds 轮，最后一轮必须不带 tools 并产出终稿
    def responder(method, url, headers, body):
        if "tools" in body:
            idx = len([1 for c in transport.calls if "tools" in c["body"]])
            return _tool_call_payload([(f"call_{idx}", "list_rule_templates", {})])
        return _content_payload(json.dumps({"reply": "已到轮数上限，直接回答", "actions": []}, ensure_ascii=False))

    transport = None
    studio = BehaviorRuleStudio(tmp_path / "rule_studio.json")
    transport = FakeTransport(responder)
    assistant = GuardAiAssistant(
        tmp_path / "ai_config.json", rule_studio=studio, transport=transport, clock=FakeClock(),
    )
    assert assistant.configure({
        "enabled": True, "base_url": "https://api.example.test/v1",
        "model": "test-model", "api_key": "sk-round-secret-1111",
        "max_tool_rounds": 2, "tool_calling": True,
    })["ok"]
    res = assistant.chat("一直调工具", session_id="s3")
    assert res["ok"] is True, res
    assert res["reply"] == "已到轮数上限，直接回答"
    assert len(res["tool_trace"]) == 2
    assert [item["round"] for item in res["tool_trace"]] == [1, 2]
    assert len(transport.calls) == 3
    assert "tools" in transport.calls[0]["body"] and "tools" in transport.calls[1]["body"]
    assert "tools" not in transport.calls[2]["body"]
    assert sum(1 for m in transport.calls[2]["body"]["messages"] if m.get("role") == "tool") == 2
    assert res["stats"]["tool_rounds"] == 2

    # 旧服务或本地网关不支持 tools 字段（首个带 tools 请求 400/404/422）时自动退回普通对话
    seen = []

    def legacy_responder(method, url, headers, body):
        seen.append(body)
        if "tools" in body:
            return _reply(400, {"error": {"message": "unknown field: tools"}})
        return _content_payload(json.dumps({"reply": "旧服务正常回答", "actions": []}, ensure_ascii=False))

    legacy_dir = tmp_path / "legacy"
    legacy_dir.mkdir(parents=True, exist_ok=True)
    assistant2, _, transport2, _, _ = _make(legacy_dir, legacy_responder)
    res2 = assistant2.chat("你好", session_id="s4")
    assert res2["ok"] is True, res2
    assert res2["reply"] == "旧服务正常回答"
    assert res2["tool_trace"] == []
    assert len(transport2.calls) == 2
    assert "tools" in transport2.calls[0]["body"]
    assert "tools" not in transport2.calls[1]["body"]
    # 回退成功不应计入错误
    assert res2["stats"]["errors"] == 0


def test_plan_apply_and_reject_notes_are_replayed(tmp_path: Path) -> None:
    queue = [
        {"reply": "新增规则", "actions": [{"type": "add_rule", "rule": {
            "id": "ai_note_rule", "name": "AI 备注规则", "template": "command_behavior",
            "params": {"process": "*cmd.exe", "command": "*whoami*"},
            "actions": ["observe"], "severity": "low",
        }}]},
        {"reply": "规则已经生效", "actions": []},
        {"reply": "再次生成", "actions": [{"type": "set_setting", "key": "adaptive_threshold", "value": 70}]},
        {"reply": "拒绝后回答", "actions": []},
    ]

    def responder(method, url, headers, body):
        return _content_payload(json.dumps(queue.pop(0), ensure_ascii=False))

    assistant, studio, transport, _, settings = _make(tmp_path, responder)
    first = assistant.chat("加一条规则", session_id="s5")
    plan_id = first["plan"]["id"]
    applied = assistant.apply_plan(plan_id, confirmed=True)
    assert applied["ok"] is True, applied
    assert "ai_note_rule" in [r["id"] for r in studio.list_rules()]

    second = assistant.chat("刚才的规则生效了吗", session_id="s5")
    assert second["ok"] is True
    second_messages = transport.calls[1]["body"]["messages"]
    notes = [m["content"] for m in second_messages if m.get("role") == "system" and "计划 " in m["content"]]
    assert notes and "已由用户确认并应用" in notes[0]
    assert "ai_note_rule" in notes[0] or "新增规则" in notes[0]

    third = assistant.chat("把阈值调高", session_id="s5")
    rejected = assistant.reject_plan(third["plan"]["id"], reason="先不动")
    assert rejected["ok"] is True
    assert settings["adaptive_threshold"] == 60.0
    fourth = assistant.chat("还有别的建议吗", session_id="s5")
    assert fourth["ok"] is True
    fourth_messages = transport.calls[3]["body"]["messages"]
    notes2 = [m["content"] for m in fourth_messages if m.get("role") == "system" and "计划 " in m["content"]]
    assert any("已被用户拒绝" in n and "先不动" in n for n in notes2)
    assert assistant.history("s5")["messages"][-1]["role"] == "assistant"


def test_configure_tool_fields_and_guard_core_events_provider(tmp_path: Path) -> None:
    from dreamav.guard.core import Guard

    config = {
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }
    guard = Guard(config, data_dir=tmp_path / "data")
    ai = guard._ai
    assert ai._events_provider is not None
    status = ai.status()
    assert status["tool_calling"] is True
    assert set(status["tools"]) == set(AI_TOOL_NAMES)
    assert status["config"]["tool_calling"] is True
    assert status["config"]["max_tool_rounds"] == 4

    # 非法轮数/开关类型被拒绝；0..8 夹取
    assert ai.configure({"max_tool_rounds": 99})["ok"] is False
    assert ai.configure({"tool_calling": "maybe"})["ok"] is False
    assert ai.configure({"max_tool_rounds": 8})["config"]["max_tool_rounds"] == 8
    assert ai.configure({"tool_calling": False})["config"]["tool_calling"] is False

    # Guard 核心提供的事件源会被 get_recent_events 工具消费和过滤
    fake_events = [
        {"kind": "behavior", "action": "observe", "path": "powershell.exe -enc AAA",
         "verdict": "suspicious", "severity": "medium", "detail": "encoded", "ts": 1},
        {"kind": "file", "action": "scan", "path": "C:/clean.txt",
         "verdict": "clean", "severity": "info", "detail": "", "ts": 2},
    ]
    guard.events = lambda count=0: list(fake_events)[:max(1, int(count))]
    payload = ai._execute_ai_tool("get_recent_events", {"query": "POWERSHELL", "limit": 5})
    assert payload["ok"] is True
    result = payload["result"]
    assert result["total"] == 1
    assert result["events"][0]["path"].startswith("powershell.exe")
    guard_payload = ai._execute_ai_tool("get_guard_status", {})
    assert guard_payload["ok"] is True
    assert guard_payload["result"]["guard"]["running"] in (True, False)
    assert len(guard_payload["result"]["settings"]) >= 14

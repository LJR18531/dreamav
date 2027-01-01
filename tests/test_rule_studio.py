from __future__ import annotations

import json
from pathlib import Path

import pytest

from dreamav.guard.rule_studio import (
    BehaviorRuleStudio,
    MAX_CANDIDATE_KINDS,
    MAX_EXPR_NODES,
    compile_expression,
    resolve_field,
)


class FakeClock:
    def __init__(self, start: float = 1_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _command_rule(**extra):
    rule = {
        "id": "rs_cmd",
        "name": "编码命令观察",
        "template": "command_behavior",
        "params": {"process": "*powershell.exe", "command": "*-enc*", "operator": "wildcard"},
        "actions": ["observe", "notify"],
        "severity": "medium",
    }
    rule.update(extra)
    return rule


def _proc_event(path: str = r"C:\Temp\powershell.exe", cmdline: str = "powershell -enc AAA"):
    return {
        "kind": "process", "action": "start", "path": path, "verdict": "info",
        "score": 0.0, "process_path": path, "cmdline": cmdline,
        "target": "", "pid": 1234,
    }


def test_templates_and_field_resolution(tmp_path: Path) -> None:
    studio = BehaviorRuleStudio(tmp_path / "rules.json")
    # 自定义模板 + 布尔组合 + 多种操作符
    added = studio.add_rule({
        "id": "rs_custom",
        "name": "组合条件",
        "template": "custom",
        "expression": {"all": [
            {"field": "event.kind", "op": "in", "value": ["file", "registry"]},
            {"any": [
                {"field": "file.ext", "op": "in", "value": [".dll", ".sys"]},
                {"field": "registry.key", "op": "contains", "value": "currentversion\\run"},
            ]},
            {"field": "event.score", "op": "between", "value": [0.2, 0.9]},
        ]},
        "actions": ["observe"],
    })
    assert added["ok"], added
    file_event = {"kind": "file", "action": "write", "target": r"C:\Temp\evil.DLL", "score": 0.5}
    assert studio.evaluate_event(file_event)["matched"] is True
    assert resolve_field(file_event, "file.name") == "evil.DLL"
    assert resolve_field(file_event, "file.ext") == ".dll"
    reg_event = {
        "kind": "registry", "action": "set", "target": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run|Updater",
        "score": 0.6,
    }
    assert resolve_field(reg_event, "registry.key").endswith("CurrentVersion\\Run")
    assert resolve_field(reg_event, "registry.value") == "Updater"
    assert studio.evaluate_event(reg_event)["matched"] is True
    assert studio.evaluate_event({"kind": "file", "action": "write", "target": "C:\\a.txt", "score": 0.5})["matched"] is False

    # 其余内置模板均可实例化
    for payload in [
        {"id": "t_reg", "name": "注册表", "template": "registry_write",
         "params": {"key": "*\\Run*", "value": "*"}, "actions": ["observe"]},
        {"id": "t_file", "name": "文件", "template": "file_drop",
         "params": {"path": "*\\Temp\\*", "extension": ".exe,.scr"}, "actions": ["observe", "notify"]},
        {"id": "t_net", "name": "网络", "template": "network_egress",
         "params": {"process": "*", "host": "*.example.*", "port": 443}, "actions": ["observe"]},
        {"id": "t_drv", "name": "驱动", "template": "driver_load",
         "params": {"path": "*.sys", "signer": "*"}, "actions": ["observe"]},
        {"id": "t_mem", "name": "内存", "template": "memory_event",
         "params": {"process": "*", "verdict": "malicious"}, "actions": ["observe"]},
    ]:
        assert studio.add_rule(payload)["ok"], payload
    assert len(studio.list_rules()) == 6
    assert len(studio.templates()) >= 7
    # 参数缺失应拒绝
    bad = studio.add_rule({"name": "坏规则", "template": "command_behavior", "params": {}})
    assert bad["ok"] is False and "command" in bad["error"]


def test_operators_and_boolean_groups(tmp_path: Path) -> None:
    studio = BehaviorRuleStudio(tmp_path / "rules.json")
    studio.add_rule({
        "id": "rs_ops", "name": "操作符", "template": "custom",
        "expression": {"all": [
            {"not": {"field": "process.name", "op": "regex", "value": r"^trusted\d+\.exe$"}},
            {"field": "network.host", "op": "ip_in", "value": ["10.0.0.0/8", "192.168.1.10-192.168.1.20"]},
            {"field": "event.severity", "op": "gt", "value": 2},
            {"field": "flags", "op": "bit_has", "value": 4},
            {"field": "process.cmdline", "op": "not_contains", "value": "--safe"},
        ]},
        "actions": ["observe"],
    })
    good = {"kind": "network", "process_name": "evil.exe", "network_host": "10.2.3.4",
            "severity": 3, "flags": 6, "cmdline": "evil --run"}
    assert studio.evaluate_event(good)["matched"] is True
    assert studio.evaluate_event({**good, "process_name": "trusted7.exe"})["matched"] is False
    assert studio.evaluate_event({**good, "cmdline": "evil --safe"})["matched"] is False
    assert studio.evaluate_event({**good, "network_host": "8.8.8.8"})["matched"] is False
    # 非数字比较应安全失败不抛异常
    assert studio.evaluate_event({**good, "severity": "high"})["matched"] is False


def test_action_precedence_and_trust_semantics(tmp_path: Path) -> None:
    clock = FakeClock()
    studio = BehaviorRuleStudio(tmp_path / "rules.json", clock=clock)
    studio.add_rule(_command_rule(actions=["terminate", "notify"], severity="high"))
    studio.add_rule({
        "id": "rs_deny", "name": "阻断优先", "template": "command_behavior",
        "params": {"process": "*powershell.exe", "command": "*-enc*"},
        "actions": ["deny", "observe"], "severity": "critical",
    })
    result = studio.evaluate_event(_proc_event())
    assert result["matched"] is True
    assert result["actions"] == ["observe", "notify", "terminate", "deny"]
    assert result["final_action"] == "deny"
    assert result["verdict"] == "malicious"
    assert result["severity"] == "critical"
    assert result["score"] >= 0.9

    # 作用域信任：完全跳过
    studio.add_rule(_command_rule(
        id="rs_trusted", name="带信任项",
        trust=[{"field": "process.path", "op": "wildcard", "value": r"C:\Windows\*"}],
    ))
    trusted_ev = _proc_event(path=r"C:\Windows\System32\powershell.exe")
    res = studio.evaluate_event(trusted_ev)
    assert "rs_trusted" not in res["rule_ids"]
    assert any(item["rule_id"] == "rs_trusted" for item in res["trust_overrides"])
    assert studio.status()["counts"]["trusted_overrides"] >= 1

    # 弱信任：不跳过但动作只保留 observe/notify
    studio.add_rule(_command_rule(
        id="rs_soft", name="弱信任", actions=["terminate", "notify"], trust_break=False,
        trust=[{"field": "process.path", "op": "wildcard", "value": r"C:\Soft\*"}],
    ))
    soft_res = studio.evaluate_event(_proc_event(path=r"C:\Soft\powershell.exe"))
    soft_match = next(m for m in soft_res["matches"] if m["rule_id"] == "rs_soft")
    assert soft_match["trusted"] is True
    assert soft_match["actions"] == ["notify"]

    # 过期信任不生效
    studio.add_rule(_command_rule(
        id="rs_expired", name="过期信任", actions=["ask"],
        trust=[{"field": "process.path", "op": "wildcard", "value": r"C:\Expired\*",
                "expires_at": clock.now + 10}],
    ))
    clock.advance(20)
    exp_res = studio.evaluate_event(_proc_event(path=r"C:\Expired\powershell.exe"))
    assert "rs_expired" in exp_res["rule_ids"]


def test_decision_cache_and_learning_trust(tmp_path: Path) -> None:
    clock = FakeClock()
    studio = BehaviorRuleStudio(tmp_path / "rules.json", clock=clock)
    studio.add_rule(_command_rule(actions=["ask", "notify"]))
    event = _proc_event()

    # 记住 allow 后规则命中被跳过，且缓存过期后恢复
    remembered = studio.remember_choice("rs_cmd", event, "allow", ttl_s=60)
    assert remembered["ok"] is True
    cached = studio.evaluate_event(event)
    assert cached["matched"] is False
    assert cached["cache_hits"] == 1
    assert any(x["reason"] == "cached_allow" for x in cached["trust_overrides"])
    clock.advance(61)
    assert studio.evaluate_event(event)["matched"] is True

    # deny 缓存把动作升级为 deny
    studio.remember_choice("rs_cmd", event, "deny", ttl_s=60)
    denied = studio.evaluate_event(event)
    assert denied["matched"] is True and denied["final_action"] == "deny"
    assert studio.clear_decisions()["cleared"] >= 1

    # 学习型信任：带过期时间，持久化并可删除
    learned = studio.remember_trust("rs_cmd", event, ttl_s=30, note="test")
    assert learned["ok"] is True and learned["entry"]["source"] == "learned"
    assert studio.evaluate_event(event)["matched"] is False
    trust_id = learned["entry"]["id"]
    assert studio.remove_trust("rs_cmd", trust_id)["ok"] is True
    assert studio.evaluate_event(event)["matched"] is True

    # remember_choice(..., add_trust=True) 同时写学习信任
    res = studio.remember_choice("rs_cmd", event, "allow", ttl_s=60, add_trust=True, note="学习")
    assert res["ok"] is True and res["trust_entry"] is not None
    loaded = BehaviorRuleStudio(tmp_path / "rules.json", clock=clock)
    rule = loaded.get_rule("rs_cmd")
    assert rule is not None and any(t.get("source") == "learned" for t in rule["trust"])


def test_import_export_merge_modes(tmp_path: Path) -> None:
    studio = BehaviorRuleStudio(tmp_path / "rules.json")
    base = _command_rule(
        trust=[{"field": "process.path", "op": "wildcard", "value": r"C:\A\*"}],
    )
    assert studio.add_rule(base)["ok"]
    bundle = {"schema": "dreamav.rule_studio/v1", "rules": [
        _command_rule(
            name="新名称",
            actions=["terminate"],
            trust=[{"field": "process.path", "op": "wildcard", "value": r"C:\B\*"},
                   {"field": "process.path", "op": "wildcard", "value": r"C:\A\*"}],
        ),
    ]}
    # keep_trust 保留旧信任列表，不采用导入的 B
    res = studio.import_rules(bundle, "keep_trust")
    assert res["ok"] and res["updated"] == 1
    rule = studio.get_rule("rs_cmd")
    assert rule["actions"] == ["terminate"] and rule["name"] == "新名称"
    values = [t["value"] for t in rule["trust"]]
    assert values == [r"C:\A\*"]

    # merge_trust 去重合并 B
    res = studio.import_rules(bundle, "merge_trust")
    assert res["ok"] and res["updated"] == 1
    rule = studio.get_rule("rs_cmd")
    values = [t["value"] for t in rule["trust"]]
    assert r"C:\A\*" in values and r"C:\B\*" in values
    assert values.count(r"C:\A\*") == 1

    # duplicate 生成副本且 id 不同
    res = studio.import_rules(bundle, "duplicate")
    assert res["ok"] and res["duplicated"] == 1
    ids = {r["id"] for r in studio.list_rules()}
    assert len(ids) == 2
    copy_rule = next(r for r in studio.list_rules() if r["id"] != "rs_cmd")
    assert "(副本)" in copy_rule["name"]

    # overwrite 覆盖规则并递增版本
    old_version = studio.get_rule("rs_cmd")["version"]
    res = studio.import_rules({"rules": [_command_rule(name="覆盖", actions=["notify"])]}, "overwrite")
    assert res["ok"] and res["updated"] == 1
    rule = studio.get_rule("rs_cmd")
    assert rule["name"] == "覆盖" and rule["actions"] == ["notify"] and rule["version"] == old_version + 1

    # 非法规则跳过，不影响其它
    res = studio.import_rules({"rules": [{"id": "bad", "name": "bad", "template": "custom", "expression": {"all": []}}]}, "duplicate")
    assert res["ok"] and res["skipped"] == 1 and res["errors"]
    exported = studio.export_rules(["rs_cmd"])
    assert exported["schema"] == "dreamav.rule_studio/v1"
    assert [r["id"] for r in exported["rules"]] == ["rs_cmd"]
    assert studio.import_rules({"rules": []}, "unknown")["ok"] is False


def test_lint_findings_and_simulation(tmp_path: Path) -> None:
    clock = FakeClock()
    studio = BehaviorRuleStudio(tmp_path / "rules.json", clock=clock)
    studio.add_rule({
        "id": "rs_broad", "name": "宽泛阻断", "template": "custom",
        "expression": {"field": "process.path", "op": "wildcard", "value": "*"},
        "actions": ["deny"], "folder": "测试",
    })
    studio.add_rule({
        "id": "rs_narrow", "name": "窄规则", "template": "custom",
        "expression": {"field": "process.path", "op": "wildcard", "value": r"C:\Temp\*.exe"},
        "actions": ["observe"], "folder": "测试",
    })
    studio.add_rule({
        "id": "rs_dup1", "name": "重复一", "template": "custom",
        "expression": {"field": "event.action", "op": "eq", "value": "write"},
        "actions": ["observe"],
    })
    studio.add_rule({
        "id": "rs_dup2", "name": "重复二", "template": "custom",
        "expression": {"field": "event.action", "op": "eq", "value": "write"},
        "actions": ["observe"],
    })
    studio.add_rule({
        "id": "rs_regex", "name": "复杂正则", "template": "custom",
        "expression": {"field": "process.cmdline", "op": "regex", "value": "(a+)+.*.*$"},
        "actions": ["observe"],
    })
    studio.add_rule({
        "id": "rs_exp", "name": "过期信任", "template": "custom",
        "expression": {"field": "event.kind", "op": "eq", "value": "process"},
        "actions": ["observe"],
        "trust": [{"field": "process.path", "op": "wildcard", "value": r"C:\Old\*",
                   "expires_at": clock.now - 1}],
    })
    lint = studio.lint()
    codes = {item["code"] for item in lint["findings"]}
    assert lint["ok"] is True  # 错误为 0；警告/提示不阻断
    assert {"broad_wildcard", "danger_without_trust", "shadowed_rule",
            "duplicate_rule", "complex_regex", "expired_trust"} <= codes
    assert lint["counts"]["warning"] >= 2

    # 关闭全量通配规则后再回放，核对模拟统计与命中规则
    assert studio.set_enabled("rs_broad", False)["ok"] is True
    event = {"kind": "process", "action": "start", "path": r"C:\Temp\a.exe",
             "process_path": r"C:\Temp\a.exe", "cmdline": "a.exe"}
    before = studio.status()["counts"]["evaluated"]
    sim = studio.simulate([event, {"kind": "network", "action": "connect", "path": "x"}])
    assert sim["ok"] and sim["events"] == 2 and sim["matched_events"] == 1
    assert sim["unmatched_events"] == 1
    assert sim["rule_hits"]["rs_narrow"]["hits"] == 1
    assert sim["rule_hits"]["rs_exp"]["hits"] == 1
    assert sim["details"][0]["final_action"] == "observe"
    assert sim["details"][1]["matched"] is False
    # 模拟不改变真实统计
    assert studio.status()["counts"]["evaluated"] == before


def test_explain_trace_and_exception_does_not_mutate(tmp_path: Path) -> None:
    studio = BehaviorRuleStudio(tmp_path / "rules.json")
    studio.add_rule(_command_rule())
    event = _proc_event()
    explained = studio.explain_event(event)
    assert explained["ok"] is True
    rule_info = explained["explain"][0]
    assert rule_info["status"] == "matched"
    trace = rule_info["expression_trace"]
    assert trace["logic"] == "all" and trace["passed"] is True
    assert all("field" in child and "actual" in child for child in trace["children"])
    assert studio.status()["counts"]["evaluated"] == 0
    assert studio.get_rule("rs_cmd")["hits"] == 0

    studio.add_rule(_command_rule(id="rs_tr", trust=[{"field": "process.path", "op": "wildcard", "value": "*"}]))
    exp = studio.explain_event(event)
    trusted = next(x for x in exp["explain"] if x["rule_id"] == "rs_tr")
    assert trusted["status"] == "trusted_override"
    assert studio.get_rule("rs_tr")["trust"][0]["hits"] == 0


def test_guard_rule_studio_integration_and_api(tmp_path: Path) -> None:
    from dreamav.guard.core import Guard
    from dreamav.gui_web import server as server_mod
    from dreamav.gui_web.api import WebApi

    config = {
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }
    guard = Guard(config, data_dir=tmp_path / "data")
    assert guard.status()["modules"]["rule_studio"] is True
    assert "rule_studio" in guard.status()
    added = guard.rule_studio_add_rule(_command_rule(actions=["observe", "notify"]))
    assert added["ok"] is True
    res = guard._emit(
        "process", "start", r"C:\Temp\powershell.exe", "info", 0.1,
        detail="rule studio integration", process_path=r"C:\Temp\powershell.exe",
        cmdline="powershell -enc AAA",
    )
    events = guard.events()
    assert events[-1]["kind"] == "process"
    assert events[-1]["ts"] == res["ts"]
    rule_events = [e for e in events if e.get("kind") == "rule_match"]
    assert rule_events and rule_events[-1]["rule_id"] == "rs_cmd"
    status = guard.status()
    assert status["counts"]["rule_matches"] >= 1
    assert status["rule_studio"]["rules"] == 1
    assert status["rule_studio"]["counts"]["matched_events"] == 1
    assert guard.rule_studio_status()["rules"] == 1
    assert guard.rule_studio_list()["rules"][0]["id"] == "rs_cmd"
    assert guard.rule_studio_lint()["rules"] == 1
    simulated = guard.rule_studio_simulate([_proc_event()])
    assert simulated["ok"] and simulated["matched_events"] == 1
    explain = guard.rule_studio_explain(_proc_event())
    assert explain["ok"] and explain["matched"] is True
    assert guard.rule_studio_set_enabled("rs_cmd", False)["ok"] is True
    assert guard._emit("process", "start", r"C:\Temp\powershell.exe", "info", 0.1,
                       process_path=r"C:\Temp\powershell.exe", cmdline="powershell -enc AAA")["kind"] == "process"
    assert guard.status()["rule_studio"]["counts"]["matched_events"] == 1

    # API 与白名单
    writes = ("guard_rule_studio_add", "guard_rule_studio_update", "guard_rule_studio_delete",
              "guard_rule_studio_toggle", "guard_rule_studio_import",
              "guard_rule_studio_remember_choice", "guard_rule_studio_remember_trust",
              "guard_rule_studio_remove_trust", "guard_rule_studio_clear_decisions")
    reads = ("guard_rule_studio_status", "guard_rule_studio_list", "guard_rule_studio_lint",
             "guard_rule_studio_simulate", "guard_rule_studio_explain", "guard_rule_studio_export")
    for name in writes:
        assert name in server_mod._ALLOWED and name in server_mod._GUARD_WRITES
        assert name in server_mod._ACCESS_PROTECTED
    for name in reads:
        assert name in server_mod._ALLOWED

    api = WebApi()
    api._guard = guard
    assert api.guard_rule_studio_status()["ok"] is True
    assert api.guard_rule_studio_list()["ok"] is True
    assert api.guard_rule_studio_lint()["ok"] is True
    assert api.guard_rule_studio_simulate([_proc_event()])["ok"] is True
    assert api.guard_rule_studio_explain(_proc_event())["ok"] is True
    assert api.guard_rule_studio_update("rs_cmd", {"actions": ["observe", "notify"]})["ok"] is True
    assert api.guard_rule_studio_toggle("rs_cmd", True)["ok"] is True
    assert api.guard_rule_studio_remember_trust("rs_cmd", _proc_event(), 60.0)["ok"] is True
    exported = api.guard_rule_studio_export()
    assert exported["ok"] and exported["rules"]
    assert api.guard_rule_studio_clear_decisions()["ok"] is True
    imported = api.guard_rule_studio_import(json.dumps({"rules": []}), "keep_trust")
    assert imported["ok"] is True
    assert api.guard_rule_studio_delete("rs_cmd")["ok"] is True
    # JSON 字符串解析失败应返回错误而不是抛异常
    assert api.guard_rule_studio_import("{bad", "keep_trust")["ok"] is False


def test_performance_prefilter_cache_and_hash_fields(tmp_path: Path) -> None:
    clock = FakeClock()
    studio = BehaviorRuleStudio(tmp_path / "rules.json", clock=clock)
    for index in range(30):
        assert studio.add_rule({
            "id": f"rs_file_{index}", "name": f"文件哈希 {index}", "template": "custom",
            "expression": {"all": [
                {"field": "event.kind", "op": "eq", "value": "file"},
                {"field": "process.sha256", "op": "eq", "value": f"{index:064x}"},
            ]},
            "actions": ["observe"],
        })["ok"]
        assert studio.add_rule({
            "id": f"rs_net_{index}", "name": f"网络连接 {index}", "template": "custom",
            "expression": {"field": "event.kind", "op": "in", "value": ["network"]},
            "actions": ["observe"],
        })["ok"]
    # any 分支中的 kind 不是必要条件，不能被预筛错误跳过
    assert studio.add_rule({
        "id": "rs_any_kind", "name": "任意分支", "template": "custom",
        "expression": {"any": [
            {"field": "event.kind", "op": "eq", "value": "never"},
            {"field": "process.name", "op": "eq", "value": "global.exe"},
        ]},
        "actions": ["observe"],
    })["ok"]
    assert studio.add_rule({
        "id": "rs_not_kind", "name": "注册表排除", "template": "custom",
        "expression": {"all": [
            {"field": "event.kind", "op": "eq", "value": "registry"},
            {"not": {"field": "process.name", "op": "eq", "value": "safe.exe"}},
        ]},
        "actions": ["observe"],
    })["ok"]
    assert studio.add_rule({
        "id": "rs_disabled", "name": "停用文件规则", "template": "custom", "enabled": False,
        "expression": {"all": [
            {"field": "event.kind", "op": "eq", "value": "file"},
            {"field": "process.sha256", "op": "eq", "value": "f" * 64},
        ]},
        "actions": ["observe"],
    })["ok"]

    file_event = {"kind": "file", "action": "write", "path": r"C:\Temp\a.exe",
                  "sha256": f"{3:064x}"}
    result = studio.evaluate_event(file_event)
    assert result["rule_ids"] == ["rs_file_3"]
    # 网络规则不应在文件事件中被求值
    assert studio.status()["performance"]["candidate_skips"] > 0

    any_result = studio.evaluate_event({"kind": "process", "action": "start", "process_name": "global.exe"})
    assert "rs_any_kind" in any_result["rule_ids"]
    reg_result = studio.evaluate_event({"kind": "registry", "action": "set", "process_name": "evil.exe"})
    assert reg_result["rule_ids"] == ["rs_not_kind"]
    none_result = studio.evaluate_event({"kind": "network", "action": "connect", "process_name": "bad.exe"})
    assert "rs_net_0" in none_result["rule_ids"]
    assert "rs_file_0" not in none_result["rule_ids"]

    assert resolve_field({"sha256": "abc"}, "process.sha256") == "abc"
    assert resolve_field({"file_sha256": "def"}, "file.sha256") == "def"

    perf = studio.status()["performance"]
    assert perf["compiled_rules"] == 63
    assert perf["enabled_rules"] == 62
    assert perf["cached_kinds"] >= 3

    # lint 缓存：重复调用/状态轮询不重复体检
    studio.lint()
    perf_before = studio.status()["performance"]
    studio.status()
    studio.lint()
    perf_after = studio.status()["performance"]
    assert perf_after["lint_computes"] == perf_before["lint_computes"]
    assert perf_after["lint_cache_hits"] >= perf_before["lint_cache_hits"] + 2

    # 规则变更使缓存失效
    assert studio.update_rule("rs_file_0", {"actions": ["observe", "notify"]})["ok"]
    studio.lint()
    assert studio.status()["performance"]["lint_computes"] == perf_after["lint_computes"] + 1

    # 信任到期后无需变更规则也能正确刷新体检结论
    assert studio.add_rule({
        "id": "rs_ttl", "name": "限时信任", "template": "custom",
        "expression": {"field": "event.kind", "op": "eq", "value": "file"},
        "actions": ["observe"],
        "trust": [{"field": "process.path", "op": "wildcard", "value": r"C:\Ok\*",
                   "expires_at": clock.now + 5}],
    })["ok"]
    assert not any(item["rule_id"] == "rs_ttl" and item["code"] == "expired_trust"
                   for item in studio.lint()["findings"])
    clock.advance(6)
    expired_lint = studio.lint()
    assert any(item["rule_id"] == "rs_ttl" and item["code"] == "expired_trust"
               for item in expired_lint["findings"])


def test_lint_conflict_and_contradiction_findings(tmp_path: Path) -> None:
    studio = BehaviorRuleStudio(tmp_path / "rules.json")
    studio.add_rule({
        "id": "rs_obs", "name": "观察写入", "template": "custom",
        "expression": {"field": "event.action", "op": "eq", "value": "write"},
        "actions": ["observe"],
    })
    studio.add_rule({
        "id": "rs_kill", "name": "终止写入", "template": "custom",
        "expression": {"field": "event.action", "op": "eq", "value": "write"},
        "actions": ["terminate"],
    })
    studio.add_rule({
        "id": "rs_kind_conflict", "name": "类型矛盾", "template": "custom",
        "expression": {"all": [
            {"field": "event.kind", "op": "eq", "value": "file"},
            {"field": "event.kind", "op": "eq", "value": "network"},
        ]},
        "actions": ["observe"],
    })
    studio.add_rule({
        "id": "rs_num_conflict", "name": "区间矛盾", "template": "custom",
        "expression": {"all": [
            {"field": "event.score", "op": "gt", "value": 5},
            {"field": "event.score", "op": "lt", "value": 3},
        ]},
        "actions": ["observe"],
    })
    studio.add_rule({
        "id": "rs_num_ok", "name": "边界可满足", "template": "custom",
        "expression": {"all": [
            {"field": "event.score", "op": "gte", "value": 5},
            {"field": "event.score", "op": "lte", "value": 5},
        ]},
        "actions": ["observe"],
    })
    studio.add_rule({
        "id": "rs_excl_conflict", "name": "排除矛盾", "template": "custom",
        "expression": {"all": [
            {"field": "event.action", "op": "eq", "value": "write"},
            {"field": "event.action", "op": "neq", "value": "write"},
        ]},
        "actions": ["observe"],
    })
    studio.add_rule({
        "id": "rs_ok", "name": "正常组合", "template": "custom",
        "expression": {"all": [
            {"field": "event.action", "op": "eq", "value": "write"},
            {"field": "event.action", "op": "neq", "value": "read"},
            {"field": "event.score", "op": "gt", "value": 1},
            {"field": "event.score", "op": "lt", "value": 5},
        ]},
        "actions": ["observe"],
    })
    lint = studio.lint()
    by_rule: dict[str, set[str]] = {}
    for item in lint["findings"]:
        by_rule.setdefault(item["rule_id"], set()).add(item["code"])
    assert "conflicting_rule" in by_rule.get("rs_kill", set())
    assert "duplicate_rule" not in by_rule.get("rs_kill", set())
    assert "contradictory_condition" in by_rule.get("rs_kind_conflict", set())
    assert "contradictory_condition" in by_rule.get("rs_num_conflict", set())
    assert "contradictory_condition" in by_rule.get("rs_excl_conflict", set())
    assert "contradictory_condition" not in by_rule.get("rs_num_ok", set())
    assert "contradictory_condition" not in by_rule.get("rs_ok", set())
    assert studio.evaluate_event({"kind": "file", "action": "write", "score": 4})["matched"] is True


def test_history_rollback_and_persistence(tmp_path: Path) -> None:
    clock = FakeClock()
    path = tmp_path / "rules.json"
    studio = BehaviorRuleStudio(path, clock=clock)
    event = _proc_event()
    base = _command_rule(actions=["observe"])
    assert studio.add_rule(base)["ok"]
    rev_add = studio.history()["entries"][0]["rev"]
    hash_initial = studio.policy_hash()
    assert studio.update_rule("rs_cmd", {"actions": ["deny", "notify"]})["ok"]
    rev_update = studio.history()["entries"][0]["rev"]
    hash_updated = studio.policy_hash()
    assert studio.set_enabled("rs_cmd", False)["ok"]
    rev_toggle = studio.history()["entries"][0]["rev"]
    learned = studio.remember_trust("rs_cmd", event, ttl_s=120, note="历史测试")
    assert learned["ok"]
    rev_trust = studio.history()["entries"][0]["rev"]
    assert studio.remove_trust("rs_cmd", learned["entry"]["id"])["ok"]
    rev_remove_trust = studio.history()["entries"][0]["rev"]
    hash_before_delete = studio.policy_hash()
    assert studio.delete_rule("rs_cmd")["ok"]
    rev_delete = studio.history()["entries"][0]["rev"]

    history = studio.history()
    assert history["total"] == 6
    assert [item["rev"] for item in history["entries"]] == [6, 5, 4, 3, 2, 1]
    assert [item["action"] for item in history["entries"][:2]] == ["delete", "update"]
    assert {item["rule_id"] for item in history["entries"]} == {"rs_cmd"}
    assert history["entries"][1]["summary"] == "移除作用域信任"
    snapshots = studio.history(limit=2, include_snapshots=True)["entries"]
    assert snapshots[0]["has_before"] is True and snapshots[0]["has_after"] is False

    # 回滚删除：恢复删除前的启用/动作/信任状态
    rolled = studio.rollback_revision(rev_delete)
    assert rolled["ok"] and rolled["restored"] is True
    restored = studio.get_rule("rs_cmd")
    assert restored is not None and restored["enabled"] is False
    assert restored["actions"] == ["notify", "deny"] and restored["trust"] == []
    assert studio.policy_hash() == hash_before_delete

    # 回滚启停：恢复启用，保留之后的动作内容
    assert studio.rollback_revision(rev_toggle)["ok"]
    assert studio.get_rule("rs_cmd")["enabled"] is True
    assert studio.get_rule("rs_cmd")["actions"] == ["notify", "deny"]

    # 回滚更新：动作回到初始观察，策略摘要回到初始值
    assert studio.rollback_revision(rev_update)["ok"]
    assert studio.get_rule("rs_cmd")["actions"] == ["observe"]
    assert studio.policy_hash() == hash_initial
    assert hash_updated != hash_initial

    # 回滚新增：移除规则；再回滚该回滚修订：重新加回
    assert studio.rollback_revision(rev_add)["ok"] is True
    assert studio.get_rule("rs_cmd") is None
    latest_rev = studio.history()["entries"][0]["rev"]
    assert studio.rollback_revision(latest_rev)["restored"] is True
    assert studio.get_rule("rs_cmd")["actions"] == ["observe"]
    assert studio.rollback_revision(99999)["ok"] is False

    # 重新加载后历史与规则均可恢复，仍可继续回滚
    loaded = BehaviorRuleStudio(path, clock=clock)
    assert loaded.get_rule("rs_cmd")["actions"] == ["observe"]
    loaded_history = loaded.history()
    assert loaded_history["total"] == history["total"] + 5
    assert loaded_history["entries"][0]["action"] == "rollback"
    assert loaded.rollback_revision(rev_add)["ok"] is True
    assert loaded.get_rule("rs_cmd") is None


def test_import_preview_dry_run(tmp_path: Path) -> None:
    path = tmp_path / "rules.json"
    studio = BehaviorRuleStudio(path)
    assert studio.add_rule(_command_rule(
        trust=[{"field": "process.path", "op": "wildcard", "value": r"C:\A\*"}],
    ))["ok"]
    before_file = path.read_text(encoding="utf-8")
    before_hash = studio.policy_hash()
    before_history = studio.history()["total"]
    bundle = {"rules": [
        _command_rule(name="预检改名", actions=["terminate"],
                      trust=[{"field": "process.path", "op": "wildcard", "value": r"C:\B\*"}]),
        {
            "id": "rs_preview_new", "name": "预检新增", "template": "custom",
            "expression": {"all": [
                {"field": "event.kind", "op": "eq", "value": "process"},
                {"field": "event.action", "op": "eq", "value": "start"},
            ]},
            "actions": ["observe"],
        },
    ]}
    preview = studio.preview_import(bundle, "keep_trust")
    assert preview["ok"] is True and preview["dry_run"] is True
    assert preview["added"] == 1 and preview["updated"] == 1
    assert preview["lint"]["counts"]["error"] == 0
    assert preview["policy_changed"] is True
    assert {item["action"] for item in preview["changes"]} == {"added", "updated"}
    updated_change = next(item for item in preview["changes"] if item["action"] == "updated")
    assert "actions" in updated_change["changed_fields"]
    # 预检不写入规则、文件、历史或策略摘要
    assert studio.get_rule("rs_cmd")["name"] == "编码命令观察"
    assert studio.get_rule("rs_cmd")["trust"][0]["value"] == r"C:\A\*"
    assert studio.get_rule("rs_preview_new") is None
    assert path.read_text(encoding="utf-8") == before_file
    assert studio.policy_hash() == before_hash
    assert studio.history()["total"] == before_history

    duplicate_preview = studio.preview_import(bundle, "duplicate")
    assert duplicate_preview["ok"] and duplicate_preview["duplicated"] == 1
    assert any(item["action"] == "duplicated" for item in duplicate_preview["changes"])
    assert studio.preview_import(bundle, "bad-mode")["ok"] is False
    assert studio.preview_import({"rules": "bad"}, "keep_trust")["ok"] is False

    actual = studio.import_rules(bundle, "keep_trust")
    assert actual["ok"] and actual["added"] == 1 and actual["updated"] == 1
    assert studio.policy_hash() == preview["policy_hash_after"]
    assert studio.history()["total"] == before_history + 2


def test_guard_rule_studio_upgrade_api_and_recent_replay(tmp_path: Path) -> None:
    from dreamav.guard.core import Guard
    from dreamav.gui_web import server as server_mod
    from dreamav.gui_web.api import WebApi

    config = {
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }
    guard = Guard(config, data_dir=tmp_path / "data")
    assert guard.rule_studio_add_rule(_command_rule(actions=["observe"]))["ok"]
    guard._emit(
        "process", "start", r"C:\Temp\powershell.exe", "info", 0.1,
        detail="recent replay sample", process_path=r"C:\Temp\powershell.exe",
        cmdline="powershell -enc AAA",
    )
    guard._emit("file", "write", r"C:\Temp\drop.exe", "info", 0.1, detail="unrelated")
    before_eval = guard.rule_studio_status()["counts"]["evaluated"]

    replay = guard.rule_studio_simulate_recent(100)
    assert replay["ok"] is True and replay["recent"] is True
    assert replay["events"] >= 2 and replay["source_events"] == replay["events"]
    assert replay["skipped_meta_events"] >= 1
    assert replay["rule_hits"]["rs_cmd"]["hits"] == 1
    assert guard.rule_studio_status()["counts"]["evaluated"] == before_eval

    history = guard.rule_studio_history(10)
    assert history["ok"] and history["entries"][0]["action"] == "add"
    rev_add = history["entries"][0]["rev"]
    preview = guard.rule_studio_preview_import({"rules": [{
        "id": "rs_api_new", "name": "接口预检", "template": "custom",
        "expression": {"field": "event.action", "op": "eq", "value": "stop"},
        "actions": ["observe"],
    }]}, "keep_trust")
    assert preview["ok"] and preview["added"] == 1 and preview["policy_changed"] is True
    assert len(guard.rule_studio_list()["rules"]) == 1

    assert "guard_rule_studio_rollback" in server_mod._ALLOWED
    assert "guard_rule_studio_rollback" in server_mod._GUARD_WRITES
    assert "guard_rule_studio_rollback" in server_mod._ACCESS_PROTECTED
    for name in ("guard_rule_studio_preview_import", "guard_rule_studio_history",
                 "guard_rule_studio_simulate_recent"):
        assert name in server_mod._ALLOWED

    api = WebApi()
    api._guard = guard
    assert api.guard_rule_studio_history(5)["ok"] is True
    assert api.guard_rule_studio_preview_import(json.dumps({"rules": []}), "keep_trust")["ok"] is True
    assert api.guard_rule_studio_simulate_recent(10)["ok"] is True
    assert api.guard_rule_studio_preview_import("{bad", "keep_trust")["ok"] is False
    rolled = api.guard_rule_studio_rollback(rev_add)
    assert rolled["ok"] is True and rolled["restored"] is False
    assert guard.rule_studio_list()["rules"] == []
    assert guard.status()["rule_studio"]["revision"] >= 2


def test_decision_cache_persistence_version_binding_and_allow_counter(tmp_path: Path) -> None:
    clock = FakeClock()
    path = tmp_path / "rules.json"
    studio = BehaviorRuleStudio(path, clock=clock)
    assert studio.add_rule(_command_rule(actions=["ask", "notify"]))["ok"]
    event = _proc_event()
    remembered = studio.remember_choice("rs_cmd", event, "allow", ttl_s=60)
    assert remembered["ok"] is True
    assert remembered["decision"]["rule_version"] == 1

    first = studio.evaluate_event(event)
    assert first["matched"] is False and first["cache_hits"] == 1
    assert studio.status()["counts"]["cache_hits"] == 1

    # 决策缓存应随磁盘持久化恢复，并继续按规则版本命中
    loaded = BehaviorRuleStudio(path, clock=clock)
    assert loaded.status()["decision_cache"] == 1
    again = loaded.evaluate_event(event)
    assert again["matched"] is False and again["cache_hits"] == 1

    # 规则版本变化后旧缓存立即失效，不得继续放行更新后的规则
    assert loaded.update_rule("rs_cmd", {"actions": ["ask"]})["ok"]
    after_update = loaded.evaluate_event(event)
    assert after_update["matched"] is True and after_update["cache_hits"] == 0
    assert loaded.status()["decision_cache"] == 0


def test_trust_refresh_dedup_and_invalid_expiry(tmp_path: Path) -> None:
    clock = FakeClock()
    studio = BehaviorRuleStudio(tmp_path / "rules.json", clock=clock)
    assert studio.add_rule(_command_rule(actions=["ask"]))["ok"]
    event = _proc_event()
    learned = studio.remember_trust("rs_cmd", event, ttl_s=30, note="短信任")
    assert learned["ok"] is True
    first_id = learned["entry"]["id"]
    assert learned["entry"]["expires_at"] == clock.now + 30

    clock.advance(31)
    assert studio.evaluate_event(event)["matched"] is True
    # 同签名过期项再次学习必须刷新有效期，而不是返回已失效旧项
    refreshed = studio.remember_trust("rs_cmd", event, ttl_s=120, note="刷新")
    assert refreshed["ok"] is True and refreshed.get("refreshed") is True
    assert refreshed["entry"]["id"] == first_id
    assert refreshed["entry"]["expires_at"] == clock.now + 120
    assert studio.evaluate_event(event)["matched"] is False

    # 永久（0）优先：改为永久后，再传有限 TTL 不应缩短有效期
    permanent = studio.remember_trust("rs_cmd", event, ttl_s=0)
    assert permanent["ok"] is True and permanent["entry"]["expires_at"] == 0.0
    later = studio.remember_trust("rs_cmd", event, ttl_s=10)
    assert later["ok"] is True and later["entry"]["expires_at"] == 0.0

    # 同一规则内重复签名的信任项规范化时合并为一条并取较晚有效期
    now = clock.now
    merged = studio.add_rule({
        "id": "rs_merge_trust", "name": "重复信任合并", "template": "custom",
        "expression": {"field": "event.kind", "op": "eq", "value": "process"},
        "actions": ["observe"],
        "trust": [
            {"field": "process.path", "op": "eq", "value": r"C:\A.exe", "expires_at": now + 10},
            {"field": "process.path", "op": "eq", "value": r"C:\A.exe", "expires_at": now + 50},
        ],
    })
    assert merged["ok"] is True
    assert len(merged["rule"]["trust"]) == 1
    assert merged["rule"]["trust"][0]["expires_at"] == now + 50

    # 非数字/非有限过期时间必须拒绝，不能静默变成永久信任
    for bad_expiry in ("not-a-number", float("nan"), float("inf")):
        bad = studio.add_rule({
            "id": f"rs_bad_{abs(hash(str(bad_expiry))) % 10000}",
            "name": "坏过期时间", "template": "custom",
            "expression": {"field": "event.kind", "op": "eq", "value": "process"},
            "actions": ["observe"],
            "trust": [{"field": "process.path", "op": "eq", "value": "x",
                       "expires_at": bad_expiry}],
        })
        assert bad["ok"] is False and "expires_at" in bad["error"]

    # remember_choice(add_trust=True) 同样刷新同签名过期项，并正确记录修改前快照
    studio.add_rule(_command_rule(
        id="rs_choice_trust", name="裁决学习信任", actions=["ask"],
        trust=[{"field": "process.path", "op": "eq", "value": event["process_path"],
                "expires_at": clock.now + 5}]))
    clock.advance(10)
    res = studio.remember_choice("rs_choice_trust", event, "allow", ttl_s=30, add_trust=True)
    assert res["ok"] is True and res.get("refreshed") is True
    assert res["trust_entry"]["expires_at"] == 0.0
    history_entry = studio.history(1, include_snapshots=True)["entries"][0]
    assert "trust" in history_entry["changed_fields"]
    assert history_entry["before"]["trust"][0]["expires_at"] == clock.now - 5
    outcome = studio.evaluate_event(event)
    assert "rs_choice_trust" not in outcome["rule_ids"]
    assert any(item["rule_id"] == "rs_choice_trust" and item["reason"] == "scoped_trust"
               for item in outcome["trust_overrides"])


def test_policy_hash_ignores_runtime_trust_stats_and_tracks_behavior_fields(tmp_path: Path) -> None:
    studio = BehaviorRuleStudio(tmp_path / "rules.json", clock=FakeClock())
    assert studio.add_rule(_command_rule(
        trust=[{"field": "process.path", "op": "wildcard", "value": r"C:\Safe\*"}]))["ok"]
    base_hash = studio.policy_hash()

    # 信任命中只更新运行统计，不得让策略摘要漂移
    trusted = studio.evaluate_event(_proc_event(path=r"C:\Safe\powershell.exe"))
    assert trusted["matched"] is False
    assert any(item["rule_id"] == "rs_cmd" for item in trusted["trust_overrides"])
    rule = studio.get_rule("rs_cmd")
    assert rule["trust"][0]["hits"] == 1
    assert studio.policy_hash() == base_hash

    # 影响通知/审计行为与信任语义的字段应纳入策略摘要
    assert studio.update_rule("rs_cmd", {"record_event": False})["ok"]
    after_record = studio.policy_hash()
    assert after_record != base_hash
    assert studio.update_rule("rs_cmd", {"notify_when_blocked": False})["ok"]
    assert studio.policy_hash() != after_record
    before_trust = studio.policy_hash()
    assert studio.remember_trust("rs_cmd", _proc_event(), ttl_s=30)["ok"]
    assert studio.policy_hash() != before_trust

    # 规则重建后复用的表达式缓存不得让信任条件继续写入旧条目对象
    trusted_again = studio.evaluate_event(_proc_event(path=r"C:\Safe\powershell.exe"))
    assert trusted_again["matched"] is False
    assert studio.get_rule("rs_cmd")["trust"][0]["hits"] == 2


def test_readonly_simulate_explain_do_not_mutate_decision_cache(tmp_path: Path) -> None:
    clock = FakeClock()
    studio = BehaviorRuleStudio(tmp_path / "rules.json", clock=clock)
    assert studio.add_rule(_command_rule(actions=["ask"]))["ok"]
    event = _proc_event()
    assert studio.remember_choice("rs_cmd", event, "allow", ttl_s=10)["ok"]
    clock.advance(20)

    sim = studio.simulate([event])
    assert sim["ok"] is True and sim["matched_events"] == 1
    assert sim["trusted_events"] == 0
    explained = studio.explain_event(event)
    assert explained["ok"] is True and explained["matched"] is True
    # 过期缓存只是被忽略，不应被只读回放/解释提前删除
    assert studio.clear_decisions()["cleared"] == 1
    assert studio.simulate({"kind": "process"})["ok"] is False
    assert [r["id"] for r in studio.export_rules("rs_cmd")["rules"]] == ["rs_cmd"]


def test_import_duplicate_resets_stats_and_merge_trust_refreshes_expiry(tmp_path: Path) -> None:
    clock = FakeClock()
    studio = BehaviorRuleStudio(tmp_path / "rules.json", clock=clock)
    original = _command_rule(trust=[{
        "field": "process.path", "op": "wildcard", "value": r"C:\A\*",
        "expires_at": clock.now + 10,
    }])
    assert studio.add_rule(original)["ok"]
    assert studio.evaluate_event(_proc_event())["matched"] is True
    assert studio.evaluate_event(_proc_event(path=r"C:\A\powershell.exe"))["matched"] is False
    current = studio.get_rule("rs_cmd")
    assert current["hits"] == 1 and current["trust"][0]["hits"] == 1

    duplicated = studio.import_rules({"rules": [current]}, "duplicate")
    assert duplicated["ok"] is True and duplicated["duplicated"] == 1
    copy_rule = next(r for r in studio.list_rules() if r["id"] != "rs_cmd")
    assert copy_rule["hits"] == 0 and copy_rule["last_hit"] == 0.0
    assert copy_rule["version"] == 1
    assert copy_rule["trust"][0]["hits"] == 0 and copy_rule["trust"][0]["last_used"] == 0.0

    # merge_trust 遇到同签名信任项应合并为较晚有效期，而非保留旧项丢弃新有效期
    refreshed = studio.import_rules({"rules": [_command_rule(trust=[{
        "field": "process.path", "op": "wildcard", "value": r"C:\A\*",
        "expires_at": clock.now + 500,
    }])]}, "merge_trust")
    assert refreshed["ok"] is True and refreshed["updated"] == 1
    updated = studio.get_rule("rs_cmd")
    assert len(updated["trust"]) == 1
    assert updated["trust"][0]["expires_at"] == clock.now + 500
    assert updated["trust"][0]["hits"] == 1


def test_expression_node_limit_corrupt_history_and_learning_edge_cases(tmp_path: Path) -> None:
    huge = {"all": [
        {"field": "event.action", "op": "eq", "value": f"a{i}"}
        for i in range(MAX_EXPR_NODES)
    ]}
    with pytest.raises(ValueError):
        compile_expression(huge)

    path = tmp_path / "rules.json"
    studio = BehaviorRuleStudio(path, clock=FakeClock())
    assert studio.add_rule(_command_rule(actions=["observe"]))["ok"]
    assert studio.update_rule("rs_cmd", {"actions": ["ask"]})["ok"]
    payload = json.loads(path.read_text(encoding="utf-8"))
    corrupt_rev = payload["history"][-1]["rev"]
    payload["history"][-1]["before"] = "corrupted-snapshot"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    # 损坏的历史快照条目应被跳过，绝不能被当成“规则此前不存在”而误删当前规则
    loaded = BehaviorRuleStudio(path, clock=FakeClock())
    assert loaded.history()["total"] == 1
    assert loaded.rollback_revision(corrupt_rev)["ok"] is False
    assert loaded.get_rule("rs_cmd")["actions"] == ["ask"]

    edge_path = tmp_path / "edge.json"
    edge = BehaviorRuleStudio(edge_path, clock=FakeClock())
    assert edge.add_rule(_command_rule(actions=["observe"]))["ok"]
    # 事件缺少可用于学习信任的标识时，不应写入空值信任项
    no_id_event = {"kind": "process", "action": "start"}
    res = edge.remember_choice("rs_cmd", no_id_event, "allow", ttl_s=30, add_trust=True)
    assert res["ok"] is True and res["trust_entry"] is None
    assert "trust_warning" in res
    assert edge.get_rule("rs_cmd")["trust"] == []
    # 非对象事件与非有限 TTL 应返回明确错误
    assert edge.remember_choice("rs_cmd", ["not", "dict"], "allow")["ok"] is False
    assert edge.remember_trust("rs_cmd", ["not", "dict"])["ok"] is False
    assert edge.remember_trust("rs_cmd", _proc_event(), ttl_s=float("nan"))["ok"] is False


def test_candidate_cache_lru_bound_and_recent_kind_retention(tmp_path: Path) -> None:
    studio = BehaviorRuleStudio(tmp_path / "rules.json", clock=FakeClock())
    for index in range(MAX_CANDIDATE_KINDS + 8):
        assert studio.add_rule({
            "id": f"rs_kind_{index}", "name": f"类型 {index}", "template": "custom",
            "expression": {"field": "event.kind", "op": "eq", "value": f"k{index}"},
            "actions": ["observe"],
        })["ok"]

    for index in range(MAX_CANDIDATE_KINDS + 8):
        result = studio.evaluate_event({"kind": f"k{index}", "action": "x"})
        assert result["rule_ids"] == [f"rs_kind_{index}"]
    assert len(studio._candidate_cache) == MAX_CANDIDATE_KINDS
    assert set(studio._candidate_cache) == {f"k{i}" for i in range(8, MAX_CANDIDATE_KINDS + 8)}

    # 命中旧类型会刷新其最近使用顺序，新增类型时淘汰最久未用而非清空全部
    assert studio.evaluate_event({"kind": "k8", "action": "x"})["rule_ids"] == ["rs_kind_8"]
    studio.evaluate_event({"kind": "k40", "action": "x"})
    assert len(studio._candidate_cache) == MAX_CANDIDATE_KINDS
    assert "k8" in studio._candidate_cache and "k40" in studio._candidate_cache
    assert "k9" not in studio._candidate_cache
    assert studio.status()["performance"]["cached_kinds"] == MAX_CANDIDATE_KINDS

    # 表达式变化必须使表达式编译缓存失效并重建候选类型索引
    assert studio.update_rule("rs_kind_0", {
        "expression": {"field": "event.kind", "op": "eq", "value": "changed"},
    })["ok"]
    assert "rs_kind_0" not in studio.evaluate_event({"kind": "k0", "action": "x"})["rule_ids"]
    assert studio.evaluate_event({"kind": "changed", "action": "x"})["rule_ids"] == ["rs_kind_0"]


def test_builtin_rule_packs_install_overwrite_and_selftest(tmp_path: Path) -> None:
    from dreamav.guard.rule_studio import RULE_PACKS

    studio = BehaviorRuleStudio(tmp_path / "rules.json", clock=FakeClock())
    packs = studio.rule_packs()
    assert packs["ok"] is True and packs["total"] == len(RULE_PACKS) >= 3
    total_rules = sum(pack["rule_count"] for pack in packs["packs"])
    assert total_rules >= 10
    assert all(pack["installed"] is False and pack["installed_count"] == 0 for pack in packs["packs"])
    # 内置包必须自带正反两类样例，保证“自测”有实际判别力
    for raw_pack in RULE_PACKS:
        assert raw_pack["rules"]
        for raw_rule in raw_pack["rules"]:
            tests = raw_rule.get("tests") or []
            assert len(tests) >= 2
            assert any(t["expect_match"] is True for t in tests)
            assert any(t["expect_match"] is False for t in tests)
            assert raw_rule["id"].startswith("pack_")

    # 默认不自动安装；安装后重复安装应跳过已有规则而非覆盖用户改动
    assert studio.list_rules() == []
    first = studio.install_pack("pack_script_behavior")
    assert first["ok"] is True and first["added"] == 4 and first["updated"] == 0
    assert first["skipped_existing"] == 0
    assert studio.update_rule("pack_ps_encoded_command", {"severity": "high"})["ok"]
    again = studio.install_pack("pack_script_behavior")
    assert again["ok"] is True and again["added"] == 0 and again["updated"] == 0
    assert again["skipped_existing"] == 4
    assert studio.get_rule("pack_ps_encoded_command")["severity"] == "high"
    assert studio.install_pack("pack_not_exists")["ok"] is False

    for raw_pack in RULE_PACKS:
        if raw_pack["id"] != "pack_script_behavior":
            assert studio.install_pack(raw_pack["id"])["ok"]
    assert len(studio.list_rules()) == total_rules
    status = studio.status()
    assert status["test_cases"] == sum(len(r.get("tests") or []) for r in studio.list_rules())
    assert status["rules_with_tests"] == total_rules

    # 只读自测：全部内置样例应通过，且不改变命中统计、策略摘要与决策缓存
    before_counts = dict(studio.status()["counts"])
    before_hash = studio.policy_hash()
    before_hashes = {r["id"]: r["hits"] for r in studio.list_rules()}
    result = studio.run_rule_tests()
    assert result["ok"] is True and result["all_passed"] is True
    assert result["failed"] == 0 and result["passed"] == result["total"] >= 20
    assert result["rules_with_tests"] == total_rules
    assert dict(studio.status()["counts"]) == before_counts
    assert studio.policy_hash() == before_hash
    assert {r["id"]: r["hits"] for r in studio.list_rules()} == before_hashes

    # 覆盖重装应恢复内置定义，同时保留已有信任项和命中统计
    target_id = "pack_ps_encoded_command"
    assert studio.remember_trust(target_id, _proc_event())["ok"]
    other_path_event = _proc_event(path=r"C:\Other\powershell.exe")
    assert studio.evaluate_event(other_path_event)["matched"] is True
    hits_before = studio.get_rule(target_id)["hits"]
    assert hits_before >= 1
    reinstalled = studio.install_pack("pack_script_behavior", overwrite=True)
    assert reinstalled["ok"] is True and reinstalled["updated"] == 4
    restored = studio.get_rule(target_id)
    assert restored["severity"] == "medium"
    assert restored["hits"] == hits_before
    assert len(restored["trust"]) == 1
    assert studio.run_rule_tests("pack_ps_encoded_command")["all_passed"] is True


def test_rule_tests_validation_policy_hash_and_version_isolation(tmp_path: Path) -> None:
    from dreamav.guard.rule_studio import MAX_TEST_EVENT_BYTES, MAX_TESTS_PER_RULE

    clock = FakeClock()
    studio = BehaviorRuleStudio(tmp_path / "rules.json", clock=clock)
    tests = [
        {"id": "pos", "name": "命中", "expect_match": True, "event": _proc_event()},
        {"id": "neg", "name": "不命中", "expect_match": "false", "event": _proc_event(cmdline="powershell -NoProfile")},
    ]
    assert studio.add_rule(_command_rule(actions=["ask"], tests=tests))["ok"]
    rule = studio.get_rule("rs_cmd")
    assert [t["id"] for t in rule["tests"]] == ["pos", "neg"]
    assert rule["tests"][1]["expect_match"] is False
    base_hash = studio.policy_hash()
    base_version = rule["version"]
    base_rev = studio.status()["revision"]

    # 非法用例必须整体拒绝且不产生修订
    bad_cases = [
        "not-a-list",
        [{"event": "not-dict"}],
        [{"id": "bad id!", "event": {"kind": "process"}}],
        [{"id": "dup", "event": {}}, {"id": "dup", "event": {}}],
        [{"event": {"bad": object()}}],
        [{"event": {"blob": "x" * (MAX_TEST_EVENT_BYTES + 1)}}],
        [{"event": {"n": float("nan")}}],
        [{"event": {}} for _ in range(MAX_TESTS_PER_RULE + 1)],
    ]
    for bad in bad_cases:
        res = studio.set_rule_tests("rs_cmd", bad)
        assert res["ok"] is False, bad
        assert studio.status()["revision"] == base_rev
    assert studio.set_rule_tests("missing", [])["ok"] is False
    assert [t["id"] for t in studio.get_rule("rs_cmd")["tests"]] == ["pos", "neg"]

    # 修改自测用例不改变策略摘要与规则版本；重复设置同一用例为无操作
    new_tests = [{"id": "only", "name": "仅命中", "event": _proc_event()}]
    res = studio.set_rule_tests("rs_cmd", new_tests)
    assert res["ok"] is True and res["test_count"] == 1
    assert studio.policy_hash() == base_hash
    assert studio.get_rule("rs_cmd")["version"] == base_version
    rev_after = studio.status()["revision"]
    assert rev_after == base_rev + 1
    unchanged = studio.set_rule_tests("rs_cmd", new_tests)
    assert unchanged["ok"] is True and unchanged["unchanged"] is True
    assert studio.status()["revision"] == rev_after

    # 普通字段更新保留已有用例；导出包含用例；回滚可恢复旧用例
    assert studio.update_rule("rs_cmd", {"severity": "high"})["ok"]
    assert [t["id"] for t in studio.get_rule("rs_cmd")["tests"]] == ["only"]
    exported = studio.export_rules("rs_cmd")
    assert exported["rules"][0]["tests"][0]["id"] == "only"
    assert studio.rollback_revision(rev_after)["ok"] is True
    assert [t["id"] for t in studio.get_rule("rs_cmd")["tests"]] == ["pos", "neg"]

    # 导入更新未携带 tests 时保留现有用例；携带 tests 时替换
    kept = studio.import_rules({"rules": [_command_rule(actions=["ask"])]}, "keep_trust")
    assert kept["ok"] is True and kept["updated"] == 1
    assert [t["id"] for t in studio.get_rule("rs_cmd")["tests"]] == ["pos", "neg"]
    replaced = studio.import_rules({"rules": [_command_rule(actions=["ask"], tests=new_tests)]}, "keep_trust")
    assert replaced["ok"] is True
    assert [t["id"] for t in studio.get_rule("rs_cmd")["tests"]] == ["only"]

    # 带阻断动作且缺少自测用例的规则给出提示；补充用例后提示消失
    assert studio.add_rule(_command_rule(id="rs_block", name="阻断规则", actions=["block"]))["ok"]
    codes = {(f["rule_id"], f["code"]) for f in studio.lint()["findings"]}
    assert ("rs_block", "untested_rule") in codes
    assert ("rs_cmd", "untested_rule") not in codes
    assert studio.set_rule_tests("rs_block", new_tests)["ok"]
    codes = {(f["rule_id"], f["code"]) for f in studio.lint()["findings"]}
    assert ("rs_block", "untested_rule") not in codes


def test_run_rule_tests_failure_reporting_and_readonly(tmp_path: Path) -> None:
    clock = FakeClock()
    studio = BehaviorRuleStudio(tmp_path / "rules.json", clock=clock)
    tests = [
        {"id": "pos", "name": "应命中", "expect_match": True, "event": _proc_event()},
        {"id": "neg", "name": "应不命中", "expect_match": False, "event": _proc_event(cmdline="powershell -NoProfile")},
    ]
    assert studio.add_rule(_command_rule(actions=["ask"], tests=tests))["ok"]
    assert studio.add_rule(_command_rule(
        id="rs_no_tests", name="无自测规则",
        params={"process": "*cmd.exe", "command": "*-enc*", "operator": "wildcard"}))["ok"]
    event = _proc_event()
    assert studio.remember_choice("rs_cmd", event, "allow", ttl_s=60)["ok"]
    assert studio.evaluate_event(event)["matched"] is False  # 被决策缓存放行

    # 修改表达式会按规则版本自动让旧裁决缓存失效；随后重新建立一个缓存验证自测只读性
    assert studio.update_rule("rs_cmd", {
        "template": "custom",
        "expression": {"field": "process.cmdline", "op": "contains", "value": "never-match-token"},
    })["ok"]
    assert studio.remember_choice("rs_cmd", event, "allow", ttl_s=60)["ok"]
    cache_before = studio.status()["decision_cache"]
    assert cache_before == 1
    hits_before = {r["id"]: r["hits"] for r in studio.list_rules()}
    res = studio.run_rule_tests()
    assert res["ok"] is True and res["all_passed"] is False
    assert res["failed"] == 1 and res["passed"] == 1
    assert res["rules_with_tests"] == 1  # 无自测用例的规则不参与
    detail = res["rule_results"][0]
    assert detail["rule_id"] == "rs_cmd" and detail["failed"] == 1
    failure = detail["failures"][0]
    assert failure["test_id"] == "pos"
    assert failure["expected_match"] is True and failure["actual_matched"] is False
    assert {r["id"]: r["hits"] for r in studio.list_rules()} == hits_before
    assert studio.status()["decision_cache"] == cache_before
    assert studio.clear_decisions()["cleared"] == 1

    single = studio.run_rule_tests("rs_no_tests")
    assert single["ok"] is True and single["total"] == 0 and single["all_passed"] is True
    assert studio.run_rule_tests("missing")["ok"] is False


def test_rule_packs_guard_api_and_whitelist_integration(tmp_path: Path) -> None:
    from dreamav.guard.core import Guard
    from dreamav.gui_web import server as server_mod
    from dreamav.gui_web.api import WebApi

    config = {
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }
    guard = Guard(config, data_dir=tmp_path / "data")
    api = WebApi()
    api._guard = guard

    for name in ("guard_rule_studio_packs", "guard_rule_studio_run_tests"):
        assert name in server_mod._ALLOWED
    for name in ("guard_rule_studio_install_pack", "guard_rule_studio_set_tests"):
        assert name in server_mod._ALLOWED
        assert name in server_mod._GUARD_WRITES
        assert name in server_mod._ACCESS_PROTECTED

    listed = api.guard_rule_studio_packs()
    assert listed["ok"] is True and listed["total"] >= 3
    assert len(api.guard_rule_studio_list()["rules"]) == 0
    installed = api.guard_rule_studio_install_pack("pack_network_memory", False)
    assert installed["ok"] is True and installed["pack_id"] == "pack_network_memory"
    assert installed["added"] == 2
    assert guard.rule_studio_status()["test_cases"] == 4
    assert guard.rule_studio_list()["rules"][0]["tests"]

    ran = api.guard_rule_studio_run_tests()
    assert ran["ok"] is True and ran["all_passed"] is True and ran["total"] == 4
    single = api.guard_rule_studio_run_tests("pack_memory_rwx_malicious")
    assert single["ok"] is True and single["total"] == 2 and single["all_passed"] is True

    tests_json = json.dumps([
        {"id": "p", "name": "命中", "expect_match": True,
         "event": {"kind": "memory", "verdict": "malicious", "new_protection": "PAGE_EXECUTE_READWRITE"}},
        {"id": "n", "name": "未命中", "expect_match": False,
         "event": {"kind": "memory", "verdict": "info", "new_protection": "PAGE_READONLY"}},
    ])
    updated = api.guard_rule_studio_set_tests("pack_memory_rwx_malicious", tests_json)
    assert updated["ok"] is True and updated["test_count"] == 2
    assert api.guard_rule_studio_set_tests("pack_memory_rwx_malicious", "{bad")["ok"] is False
    assert api.guard_rule_studio_run_tests("pack_memory_rwx_malicious")["all_passed"] is True
    # Guard 未启动时接口返回明确错误而不是抛出异常
    api._guard = None
    assert api.guard_rule_studio_packs()["ok"] is False
    assert api.guard_rule_studio_install_pack("pack_network_memory", False)["ok"] is False
    assert api.guard_rule_studio_set_tests("x", [])["ok"] is False
    assert api.guard_rule_studio_run_tests()["ok"] is False
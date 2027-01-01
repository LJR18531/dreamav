"""0.86.0：API 主动防御弹窗交互改进——处置记忆管理与撤销、重复弹窗静默、详情与审计增强。"""
from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any

import pytest

from dreamav.guard.core import Guard
from dreamav.guard.prompts import PromptManager


def _api_event(*, pid: int = 424242, image: str = r"C:\Users\Public\dropper.exe",
               detector: str = "wmi_abuse", severity: str = "critical",
               api: str = "CreateProcessW", blocked: bool = False,
               create_time: int = 10, score: Any = None,
               rule_title: str = "") -> dict[str, Any]:
    obj: dict[str, Any] = {
        "detector": detector,
        "reason": "主体通过进程创建 API 执行 WMI 本地进程创建或事件订阅命令：wmic process call create calc.exe",
        "api": api,
        "blocked": blocked,
        "target_pid": 0,
        "target_image": "",
    }
    if score is not None:
        obj["score"] = score
    if rule_title:
        obj["rule_title"] = rule_title
        obj["rule_id"] = detector
    return {
        "event": "api_call",
        "event_id": f"api-guard:{pid}:1:{detector}",
        "source": "dreamav-api-guard",
        "action": "api_call",
        "severity": severity,
        "verdict": "malicious",
        "labels": ["api-guard", f"detector:{detector}"],
        "subject": {"pid": pid, "image": image, "create_time": create_time},
        "object": obj,
    }


def _light_guard(tmp_path: Path, *, ask: bool = True, mode: str = "protect",
                 quiet_s: float = 30.0):
    guard = object.__new__(Guard)
    guard.ask = ask
    guard.mode = mode
    guard._stop = __import__("threading").Event()
    guard._state_lock = __import__("threading").Lock()
    guard._reconfig_lock = __import__("threading").RLock()
    guard._lock = __import__("threading").RLock()
    guard._started_at = time.time()
    guard._counts = {"blocked": 0, "terminated": 0, "events": 0}
    guard._api_prompt_deny = frozenset({
        "system", "registry", "memory compression", "smss.exe", "csrss.exe",
        "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
        "fontdrvhost.exe", "dwm.exe",
    })
    guard.api_prompt_quiet_s = quiet_s
    guard._api_prompt_quiet = {}
    guard._api_prompt_full_notice = 0.0
    events: list[dict[str, Any]] = []
    guard._emit = lambda kind, action, path="", verdict="info", score=0.0, detail="", **extra: (
        events.append({"kind": kind, "action": action, "path": path,
                       "verdict": verdict, "detail": detail, **extra})
    )
    guard._note_error = lambda scope, message: events.append(
        {"kind": "error", "scope": scope, "message": message})
    guard._prompts = PromptManager(
        tmp_path / "decisions.json", timeout=30.0,
        dispatch=lambda fn: fn(),
    )
    guard._terminated_calls: list[tuple[int, str]] = []
    guard._terminate_observed_process = lambda pid, name: (
        guard._terminated_calls.append((pid, name)) or (True, "")
    )
    return guard, events


def test_prompt_manager_remember_meta_persists_and_forgets(tmp_path: Path):
    path = tmp_path / "decisions.json"
    manager = PromptManager(path)
    meta = {"kind": "api", "detector": "wmi_abuse",
            "detector_label": "WMI 本地进程创建", "image": r"C:\Users\Public\a.exe"}
    assert manager.remember("key-a", "allow", meta=meta) is True
    # 旧调用方式（无 meta）保持兼容
    assert manager.remember("key-b", "block") is True
    rows = {row["key"]: row for row in manager.decisions()}
    assert rows["key-a"]["action"] == "allow"
    assert rows["key-a"]["meta"] == meta
    assert rows["key-b"]["meta"] == {}
    assert manager.remembered_action("key-a") == "allow"
    assert manager.remembered_action("missing") == ""

    # 重新加载后 meta 仍在
    reloaded = PromptManager(path)
    rows2 = {row["key"]: row for row in reloaded.decisions()}
    assert rows2["key-a"]["meta"] == meta
    assert reloaded.remembered_action("key-b") == "block"

    assert reloaded.forget("key-a") is True
    assert reloaded.forget("key-a") is False
    assert reloaded.remembered_action("key-a") == ""
    assert {row["key"] for row in PromptManager(path).decisions()} == {"key-b"}


def test_prompt_manager_meta_is_sanitized(tmp_path: Path):
    manager = PromptManager(tmp_path / "decisions.json")
    manager.remember("k", "allow", meta={
        "kind": "api", "detector": "walker", "nested": {"a": 1},
        "bytes": b"raw", 5: "bad-key", "long": "x" * 900,
    })
    meta = manager.decisions()[0]["meta"]
    assert meta["kind"] == "api"
    assert "nested" not in meta and "bytes" not in meta and "5" not in meta
    assert len(meta["long"]) <= 512


def _remember_key(image: str, detector: str) -> str:
    return hashlib.sha256(
        f"api-defense|{detector}|{image.lower()}".encode("utf-8", "replace")).hexdigest()


def test_guard_lists_and_forgets_remembered_api_decisions(tmp_path: Path):
    guard, events = _light_guard(tmp_path)
    image = r"C:\Users\Public\same.exe"
    guard._on_api_defense_event(_api_event(pid=5001, image=image))
    prompt = guard._prompts.pending()[0]
    assert guard.decide_prompt(prompt["id"], "allow", remember=True)["ok"] is True

    decisions = guard.api_prompt_decisions()
    assert len(decisions) == 1
    row = decisions[0]
    assert row["action"] == "allow" and row["action_label"] == "放行"
    assert row["detector"] == "wmi_abuse"
    assert row["label"] and row["label"] != "wmi_abuse"
    assert row["image"] == image
    assert row["key"] == _remember_key(image, "wmi_abuse")
    assert row["created_text"]

    # 错误键或非 API 记忆不可撤销
    assert guard.forget_api_prompt_decision("not-a-key")["ok"] is False
    guard._prompts.remember("other-key", "block")
    assert guard.forget_api_prompt_decision("other-key")["ok"] is False
    assert guard.api_prompt_decisions()[0]["key"] == row["key"]

    # 撤销后同一映像+检测器再次命中会重新弹窗
    assert guard.forget_api_prompt_decision(row["key"])["ok"] is True
    assert guard.forget_api_prompt_decision(row["key"])["ok"] is False
    assert guard.api_prompt_decisions() == []
    # 清空静默窗口，确保本次断言针对"忘记"而非静默
    guard._api_prompt_quiet.clear()
    events.clear()
    guard._on_api_defense_event(_api_event(pid=5001, image=image))
    assert len(guard._prompts.pending()) == 1


def test_guard_clear_api_prompt_decisions_keeps_other_decisions(tmp_path: Path):
    guard, _ = _light_guard(tmp_path)
    guard._prompts.remember("non-api", "allow")
    for detector, image in (("wmi_abuse", r"C:\Users\Public\a.exe"),
                            ("office_spawn_abuse", r"C:\Users\Public\b.exe")):
        meta = {"kind": "api", "detector": detector, "detector_label": detector,
                "image": image}
        assert guard._prompts.remember(_remember_key(image, detector), "block", meta=meta)

    assert len(guard.api_prompt_decisions()) == 2
    result = guard.clear_api_prompt_decisions()
    assert result == {"ok": True, "removed": 2}
    assert guard.api_prompt_decisions() == []
    assert guard._prompts.remembered_action("non-api") == "allow"
    assert guard.clear_api_prompt_decisions() == {"ok": True, "removed": 0}


def test_guard_api_decisions_available_when_stopped(tmp_path: Path):
    guard, _ = _light_guard(tmp_path)
    guard._prompts = None
    guard.data_dir = tmp_path
    path = tmp_path / "guard" / "decisions.json"
    persist = PromptManager(path)
    meta = {"kind": "api", "detector": "wmi_abuse",
            "detector_label": "WMI 本地进程创建", "image": r"C:\Users\Public\x.exe"}
    persist.remember(_remember_key(r"C:\Users\Public\x.exe", "wmi_abuse"), "block", meta=meta)
    persist.remember("other", "allow")

    rows = guard.api_prompt_decisions()
    assert len(rows) == 1 and rows[0]["action_label"] == "拦截"
    assert guard.forget_api_prompt_decision(rows[0]["key"])["ok"] is True
    assert guard.api_prompt_decisions() == []
    assert PromptManager(path).remembered_action("other") == "allow"


def test_quiet_window_suppresses_repeat_popup_for_same_process_detector(tmp_path: Path):
    guard, events = _light_guard(tmp_path, quiet_s=60.0)
    image = r"C:\Users\Public\dropper.exe"
    guard._on_api_defense_event(_api_event(pid=7001, image=image))
    prompt = guard._prompts.pending()[0]
    assert guard.decide_prompt(prompt["id"], "allow")["ok"] is True
    # 同进程同检测器再次命中：不再弹窗，但事件仍记录并计入抑制统计
    events.clear()
    guard._on_api_defense_event(_api_event(pid=7001, image=image))
    assert guard._prompts.pending() == []
    assert any(e["kind"] == "threat" for e in events)
    assert guard._counts.get("api_prompt_suppressed") == 1
    # 同进程不同检测器仍应询问
    guard._on_api_defense_event(_api_event(pid=7001, image=image, detector="office_spawn_abuse"))
    pending = guard._prompts.pending()
    assert len(pending) == 1 and pending[0]["kind"] == "api"
    assert guard.decide_prompt(pending[0]["id"], "allow")["ok"] is True
    # 不同创建时间（PID 复用）按新进程处理
    guard._on_api_defense_event(_api_event(pid=7001, image=image, create_time=99))
    assert len(guard._prompts.pending()) == 1
    assert guard.decide_prompt(guard._prompts.pending()[0]["id"], "allow")["ok"] is True
    # 不同进程同检测器仍需询问
    guard._on_api_defense_event(_api_event(pid=7002, image=image))
    assert len(guard._prompts.pending()) == 1


def test_quiet_window_zero_disables_suppression(tmp_path: Path):
    guard, _ = _light_guard(tmp_path, quiet_s=0.0)
    image = r"C:\Users\Public\dropper.exe"
    guard._on_api_defense_event(_api_event(pid=7101, image=image))
    assert guard.decide_prompt(guard._prompts.pending()[0]["id"], "allow")["ok"] is True
    guard._on_api_defense_event(_api_event(pid=7101, image=image))
    assert len(guard._prompts.pending()) == 1


def test_quiet_window_expiry_allows_prompt_again(tmp_path: Path):
    guard, _ = _light_guard(tmp_path, quiet_s=60.0)
    image = r"C:\Users\Public\dropper.exe"
    guard._on_api_defense_event(_api_event(pid=7201, image=image))
    assert guard.decide_prompt(guard._prompts.pending()[0]["id"], "block")["ok"] is True
    assert guard._api_prompt_quiet
    # 人为让静默窗口过期
    for key in list(guard._api_prompt_quiet):
        guard._api_prompt_quiet[key] = 0.0
    guard._on_api_defense_event(_api_event(pid=7201, image=image))
    assert len(guard._prompts.pending()) == 1


def test_remembered_choice_still_replays_audit_during_quiet_window(tmp_path: Path):
    guard, events = _light_guard(tmp_path, quiet_s=60.0)
    image = r"C:\Users\Public\remember.exe"
    guard._on_api_defense_event(_api_event(pid=7301, image=image))
    assert guard.decide_prompt(guard._prompts.pending()[0]["id"], "allow", remember=True)["ok"]
    for _ in range(2):
        events.clear()
        guard._on_api_defense_event(_api_event(pid=7301, image=image))
        assert guard._prompts.pending() == []
        allowed = [e for e in events if e["kind"] == "api" and e["action"] == "allowed"]
        assert len(allowed) == 1
        assert allowed[0].get("remembered") is False


def test_prompt_detail_includes_process_api_score_and_prompt_id(tmp_path: Path):
    guard, events = _light_guard(tmp_path, quiet_s=0.0)
    image = r"C:\Users\Public\dropper.exe"
    guard._on_api_defense_event(_api_event(pid=424242, image=image, score=94.0))
    pending = guard._prompts.pending()
    assert len(pending) == 1
    prompt = pending[0]
    assert prompt["kind"] == "api"
    assert "wmi_abuse" in prompt["detail"]
    assert image in prompt["detail"]
    assert "PID 424242" in prompt["detail"]
    assert "CreateProcessW" in prompt["detail"]
    assert "评分：94" in prompt["detail"]
    result = guard.decide_prompt(prompt["id"], "block", remember=False)
    assert result["ok"] is True
    blocked = [e for e in events if e["kind"] == "api" and e["action"] == "blocked"]
    assert blocked and blocked[0].get("prompt_id") == prompt["id"]
    assert blocked[0].get("remembered") is False

    # 放行路径同样带 prompt_id 与 remembered 标记
    guard._on_api_defense_event(_api_event(pid=424243, image=image))
    prompt2 = guard._prompts.pending()[0]
    assert guard.decide_prompt(prompt2["id"], "allow", remember=True)["ok"] is True
    allowed = [e for e in events if e["kind"] == "api" and e["action"] == "allowed"]
    assert allowed and allowed[-1].get("prompt_id") == prompt2["id"]
    assert allowed[-1].get("remembered") is True


def test_rule_detector_uses_rule_title_and_remember_meta(tmp_path: Path):
    guard, events = _light_guard(tmp_path)
    image = r"C:\Tools\loader.exe"
    guard._on_api_defense_event(_api_event(
        pid=8101, image=image, detector="api.rule.demo",
        rule_title="演示 API 规则", score=90.0))
    prompt = guard._prompts.pending()[0]
    assert "演示 API 规则" in prompt["title"]
    assert "api.rule.demo" in prompt["detail"]
    assert "评分：90" in prompt["detail"]
    assert guard.decide_prompt(prompt["id"], "allow", remember=True)["ok"] is True
    rows = guard.api_prompt_decisions()
    assert len(rows) == 1
    assert rows[0]["detector"] == "api.rule.demo"
    assert rows[0]["label"] == "演示 API 规则"
    remembered = [e for e in events if e["kind"] == "prompt" and e["action"] == "remembered"]
    assert remembered and remembered[-1].get("detector") == "api.rule.demo"
    # 规则命中同样可以从记忆列表撤销
    assert guard.forget_api_prompt_decision(rows[0]["key"])["ok"] is True
    assert guard.api_prompt_decisions() == []


def test_prompt_queue_full_emits_notice_and_keeps_pending(tmp_path: Path):
    guard, events = _light_guard(tmp_path)
    guard._prompts.max_pending = 1
    guard._on_api_defense_event(_api_event(pid=8201, image=r"C:\Users\Public\a.exe"))
    assert len(guard._prompts.pending()) == 1
    events.clear()
    guard._on_api_defense_event(_api_event(pid=8202, image=r"C:\Users\Public\b.exe"))
    assert len(guard._prompts.pending()) == 1
    notices = [e for e in events if e["kind"] == "prompt" and e["action"] == "queue_full"]
    assert len(notices) == 1
    assert "队列已满" in notices[0]["detail"]
    assert notices[0].get("pid") == 8202
    # 第二次队列满在 30 秒节流内不重复提示
    events.clear()
    guard._on_api_defense_event(_api_event(pid=8203, image=r"C:\Users\Public\c.exe"))
    assert [e for e in events if e["kind"] == "prompt" and e["action"] == "queue_full"] == []


def test_web_api_server_allowlist_and_ui_wiring():
    import dreamav.gui_web.api as api_mod
    from dreamav.gui_web.server import _ACCESS_PROTECTED, _ALLOWED, _GUARD_WRITES

    for name in ("guard_prompt_decisions", "guard_forget_prompt_decision",
                 "guard_clear_prompt_decisions"):
        assert name in _ALLOWED
        assert hasattr(api_mod.WebApi, name)
    assert "guard_prompt_decisions" not in _GUARD_WRITES
    assert "guard_prompt_decisions" not in _ACCESS_PROTECTED
    for name in ("guard_forget_prompt_decision", "guard_clear_prompt_decisions"):
        assert name in _GUARD_WRITES
        assert name in _ACCESS_PROTECTED

    root = Path(__file__).resolve().parents[1]
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (root / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    assert 'id="api-defense-decisions"' in html
    assert 'id="api-defense-decisions-summary"' in html
    assert 'id="api-defense-decisions-clear"' in html
    for name in ("guard_prompt_decisions", "guard_forget_prompt_decision",
                 "guard_clear_prompt_decisions"):
        assert f"callApi('{name}'" in js
    assert "function renderApiPromptDecisions" in js
    assert "function loadApiPromptDecisions" in js
    assert "function forgetApiPromptDecision" in js
    assert "function clearApiPromptDecisions" in js
    assert "data-forget-api-decision" in js

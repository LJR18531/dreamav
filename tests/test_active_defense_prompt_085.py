"""0.85.0：API 主动防御交互处置（弹窗拦截/放行）与真实执行回归。"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from dreamav.guard import core as guard_core
from dreamav.guard.core import Guard
from dreamav.guard.presets import DEFENSE_PRESETS, public_presets, resolve_guard_options
from dreamav.guard.prompts import PromptManager


def _api_event(*, pid: int = 424242, image: str = r"C:\Users\Public\dropper.exe",
               detector: str = "wmi_abuse", severity: str = "critical",
               api: str = "CreateProcessW", blocked: bool = False,
               create_time: int = 10) -> dict[str, Any]:
    return {
        "event": "api_call",
        "event_id": f"api-guard:{pid}:1:{detector}",
        "source": "dreamav-api-guard",
        "action": "api_blocked" if blocked else "api_call",
        "severity": severity,
        "verdict": "malicious",
        "labels": ["api-guard", f"detector:{detector}"],
        "subject": {"pid": pid, "image": image, "create_time": create_time},
        "object": {
            "detector": detector,
            "reason": "主体通过进程创建 API 执行 WMI 本地进程创建或事件订阅命令：wmic process call create calc.exe",
            "api": api,
            "blocked": blocked,
            "target_pid": 0,
            "target_image": "",
        },
    }


def _light_guard(tmp_path: Path, *, ask: bool = True, mode: str = "protect"):
    """构造仅具备 API 询问/处置所需字段的 Guard 实例，避免启动完整监控。"""
    guard = object.__new__(Guard)
    guard.ask = ask
    guard.mode = mode
    guard._stop = threading.Event()
    guard._state_lock = threading.Lock()
    guard._reconfig_lock = threading.RLock()
    guard._lock = threading.RLock()
    guard._started_at = time.time()
    guard._counts = {"blocked": 0, "terminated": 0, "events": 0}
    guard._api_prompt_deny = frozenset({
        "system", "registry", "memory compression", "smss.exe", "csrss.exe",
        "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
        "fontdrvhost.exe", "dwm.exe",
    })
    events: list[dict[str, Any]] = []
    prompts_events: list[tuple[str, dict[str, Any]]] = []
    guard._emit = lambda kind, action, path="", verdict="info", score=0.0, detail="", **extra: (
        events.append({"kind": kind, "action": action, "path": path,
                       "verdict": verdict, "detail": detail, **extra})
    )
    guard._note_error = lambda scope, message: events.append(
        {"kind": "error", "scope": scope, "message": message})
    guard._prompts = PromptManager(
        tmp_path / "decisions.json", timeout=30.0,
        dispatch=lambda fn: fn(),
        on_event=lambda name, payload: prompts_events.append((name, payload)),
    )
    guard._terminated_calls = []
    guard._terminate_observed_process = lambda pid, name: (
        guard._terminated_calls.append((pid, name)) or (True, "")
    )
    return guard, events, prompts_events


def test_presets_default_enable_api_defense_and_ask_popups():
    for preset in DEFENSE_PRESETS:
        assert preset["options"]["api_defense"] is True
    balanced = next(p for p in public_presets() if p["id"] == "balanced")
    strict = next(p for p in public_presets() if p["id"] == "strict")
    monitor = next(p for p in public_presets() if p["id"] == "monitor")
    assert balanced["options"]["ask"] is True
    assert strict["options"]["ask"] is True
    assert monitor["options"]["ask"] is False
    resolved = resolve_guard_options(None, preset_id="balanced", backend="wesp")
    assert resolved["api_defense"] is True
    assert resolved["ask"] is True
    assert resolved["mode"] == "protect"


def test_api_event_prompts_block_and_allow_actions(tmp_path: Path):
    guard, events, prompt_events = _light_guard(tmp_path, ask=True, mode="protect")
    guard._on_api_defense_event(_api_event(pid=424242, image=r"C:\Users\Public\dropper.exe"))
    pending = guard._prompts.pending()
    assert len(pending) == 1
    prompt = pending[0]
    assert prompt["kind"] == "api"
    assert "API 主动防御命中" in prompt["title"]
    assert [opt["action"] for opt in prompt["options"]] == ["block", "allow"]
    assert prompt["default"] == "allow"
    assert "wmi_abuse" in prompt["detail"]
    raw = [e for e in events if e["kind"] == "threat"]
    assert raw and raw[-1].get("prompt_id") == prompt["id"]
    assert raw[-1].get("prompt_pending") is True
    assert raw[-1].get("_skip_experience_notify") is True
    # 选择拦截 -> 结束目标进程并写审计事件
    result = guard.decide_prompt(prompt["id"], "block")
    assert result["ok"] is True, result
    assert guard._terminated_calls == [(424242, "dropper.exe")]
    blocked = [e for e in events if e["kind"] == "api" and e["action"] == "blocked"]
    assert len(blocked) == 1
    assert blocked[0]["terminated"] is True
    assert blocked[0]["pid"] == 424242
    assert blocked[0]["detector"] == "wmi_abuse"
    assert guard._counts["blocked"] == 1
    assert guard._prompts.pending() == []

    # 另一个进程选择放行 -> 不结束进程，记录 allowed 事件
    guard._on_api_defense_event(_api_event(pid=424243, image=r"C:\Users\Public\other.exe"))
    prompt2 = guard._prompts.pending()[0]
    result2 = guard.decide_prompt(prompt2["id"], "allow")
    assert result2["ok"] is True
    assert guard._terminated_calls == [(424242, "dropper.exe")]
    allowed = [e for e in events if e["kind"] == "api" and e["action"] == "allowed"]
    assert len(allowed) == 1
    assert allowed[0]["pid"] == 424243
    assert allowed[0]["detector"] == "wmi_abuse"


def test_api_event_prompt_respects_ask_mode_and_protected_processes(tmp_path: Path):
    guard, events, _ = _light_guard(tmp_path, ask=False, mode="protect")
    guard._on_api_defense_event(_api_event(pid=424242))
    assert guard._prompts.pending() == []
    assert any(e["kind"] == "threat" and "prompt_id" not in e for e in events)

    monitor, monitor_events, _ = _light_guard(tmp_path / "mon", ask=True, mode="monitor")
    monitor._on_api_defense_event(_api_event(pid=424242))
    assert monitor._prompts.pending() == []
    assert any(e["kind"] == "threat" for e in monitor_events)

    protected, protected_events, _ = _light_guard(tmp_path / "prot", ask=True, mode="protect")
    protected._on_api_defense_event(_api_event(pid=4, image=r"C:\Windows\System32\lsass.exe"))
    assert protected._prompts.pending() == []
    protected._on_api_defense_event(_api_event(pid=100, image=r"C:\Windows\System32\lsass.exe"))
    assert protected._prompts.pending() == []
    assert any(e["kind"] == "threat" for e in protected_events)


def test_api_prompt_remembers_decision_per_image_and_detector(tmp_path: Path):
    guard, events, _ = _light_guard(tmp_path, ask=True, mode="protect")
    guard._on_api_defense_event(_api_event(pid=5001, image=r"C:\Users\Public\same.exe"))
    prompt = guard._prompts.pending()[0]
    guard.decide_prompt(prompt["id"], "allow", remember=True)
    assert any(e["kind"] == "api" and e["action"] == "allowed" for e in events)
    assert any(e["kind"] == "prompt" and e["action"] == "remembered" for e in events)
    # 同一映像+检测器再次命中：不再弹窗，自动按记住的选择放行
    events.clear()
    guard._on_api_defense_event(_api_event(pid=5001, image=r"C:\Users\Public\same.exe"))
    assert guard._prompts.pending() == []
    assert any(e["kind"] == "api" and e["action"] == "allowed" for e in events)
    # 不同检测器仍需询问
    guard._on_api_defense_event(_api_event(
        pid=5001, image=r"C:\Users\Public\same.exe", detector="office_spawn_abuse"))
    assert len(guard._prompts.pending()) == 1


def test_api_prompt_block_falls_back_when_process_missing(tmp_path: Path):
    guard, events, _ = _light_guard(tmp_path, ask=True, mode="protect")
    guard._terminate_observed_process = lambda pid, name: (False, "进程不存在")
    guard._on_api_defense_event(_api_event(pid=6001))
    prompt = guard._prompts.pending()[0]
    guard.decide_prompt(prompt["id"], "block")
    failed = [e for e in events if e["kind"] == "api" and e["action"] == "failed"]
    assert failed and failed[0]["terminated"] is False
    assert "进程不存在" in failed[0]["detail"]
    assert guard._counts["blocked"] == 0


@pytest.mark.skipif(guard_core.psutil is None, reason="psutil 不可用")
def test_api_prompt_block_actually_terminates_real_process(tmp_path: Path):
    guard, events, _ = _light_guard(tmp_path, ask=True, mode="protect")
    guard._terminate_observed_process = (
        Guard._terminate_observed_process.__get__(guard, Guard))
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        # 用子进程真实名字（python.exe）作为期望进程名，模拟 API 事件中的调用方映像
        try:
            actual = guard_core.psutil.Process(child.pid).name()
        except Exception:
            pytest.skip("无法读取子进程名称")
        image = f"C:\\Tools\\{actual}"
        guard._on_api_defense_event(_api_event(pid=child.pid, image=image))
        prompt = guard._prompts.pending()[0]
        result = guard.decide_prompt(prompt["id"], "block")
        assert result["ok"] is True
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline and child.poll() is None:
            time.sleep(0.05)
        assert child.poll() is not None, "拦截应实际结束目标进程"
        assert any(e["kind"] == "api" and e["action"] == "blocked" and e.get("terminated")
                   for e in events)
        assert guard._counts["blocked"] == 1
        assert guard._counts["terminated"] == 1
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)


def test_ui_wiring_for_api_defense_and_prompt_popup():
    root = Path(__file__).resolve().parents[1]
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (root / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    assert 'id="guard-api-defense"' in html
    assert "api_defense: Boolean($('#guard-api-defense')" in js
    assert "setChk('#guard-api-defense'" in js
    assert "check('#guard-api-defense'" in js
    assert "api: 'API 防御'" in js
    assert "if (event && event.prompt_id && event.kind !== 'prompt') return '';" in js
    assert 'id="guard-ask"' in html

"""0.108.0 regression tests: Rust adaptive defense engine + Python fallback.

Covers:
- Rust backend activation and clean fallback to the original Python engine;
- full event/status/counter parity between Rust and Python across escalation,
  repeat suppression, cooldown suppression, actor attribution, decay/tick and
  release/release-removal transitions;
- policy hot update through the Guard-facing `engine.policy = ...` setter;
- reset, close and runtime-failure fallback semantics.
"""
from __future__ import annotations

import pytest

from dreamav import rust_core
from dreamav.guard.adaptive import AdaptiveDefenseEngine, AdaptivePolicy

pytestmark = pytest.mark.skipif(
    not (rust_core.available() and rust_core.adaptive_available()),
    reason="deployed dreamav_core.dll lacks the adaptive defense engine",
)


class Clock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _pair(clock: Clock) -> tuple[AdaptiveDefenseEngine, AdaptiveDefenseEngine, list, list]:
    rust_events: list = []
    py_events: list = []
    rust_engine = AdaptiveDefenseEngine(rust_events.append, clock=clock, use_rust=True)
    py_engine = AdaptiveDefenseEngine(py_events.append, clock=clock, use_rust=False)
    assert rust_engine.backend == "rust"
    assert py_engine.backend == "python"
    return rust_engine, py_engine, rust_events, py_events


def _assert_same_state(
    rust_engine: AdaptiveDefenseEngine,
    py_engine: AdaptiveDefenseEngine,
    rust_events: list,
    py_events: list,
) -> None:
    assert rust_engine.status() == py_engine.status()
    assert rust_events == py_events
    assert rust_engine.observed == py_engine.observed
    assert rust_engine.transitions == py_engine.transitions
    assert rust_engine.suppressed == py_engine.suppressed


def _signal(**overrides):
    payload = {
        "channel": "file",
        "action": "detected",
        "pid": 1234,
        "exe": r"C:\Temp\a.exe",
        "path": r"C:\Temp\a.exe",
        "name": "a.exe",
        "verdict": "high",
        "score": 0.8,
        "rule": "file.rule_a",
        "technique": "T1059",
        "detail": "命中测试规则",
    }
    payload.update(overrides)
    return payload


def test_adaptive_backend_and_fallback_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    assert rust_core.adaptive_available()
    clock = Clock()
    rust_engine, py_engine, rust_events, py_events = _pair(clock)
    try:
        rust_engine.observe(_signal())
        py_engine.observe(_signal())
        _assert_same_state(rust_engine, py_engine, rust_events, py_events)
        rust_engine.close()
        assert rust_engine.backend == "python"
        # Python backend remains functional after the Rust handle is destroyed.
        clock.now = 1001.0
        fallback_event = rust_engine.observe(_signal(rule="file.rule_b"))
        assert fallback_event is not None and fallback_event["phase"] == "opened"
        assert rust_engine.status()["observed"] == 1
    finally:
        rust_engine.close()
        py_engine.close()

    monkeypatch.setattr(rust_core, "adaptive_available", lambda: False)
    engine = AdaptiveDefenseEngine(clock=clock, use_rust=True)
    try:
        assert engine.backend == "python"
        assert engine.observe(_signal()) is not None
    finally:
        engine.close()


def test_rust_python_parity_escalation_tick_and_status() -> None:
    clock = Clock()
    rust_engine, py_engine, rust_events, py_events = _pair(clock)
    try:
        clock.now = 1000.0
        first = _signal(detail="长详情" + "x" * 320)
        rust_event = rust_engine.observe(first)
        py_event = py_engine.observe(first)
        assert rust_event == py_event
        assert rust_event is not None and rust_event["tier"] == "watch"
        assert rust_event["phase"] == "opened"
        assert len(rust_event["signals"][0]["detail"]) == 280
        _assert_same_state(rust_engine, py_engine, rust_events, py_events)

        clock.now = 1001.0
        second = _signal(
            verdict="critical", action="blocked", score=1.0,
            rule="file.rule_b", technique="T1562 T1059 T9999",
        )
        rust_event = rust_engine.observe(second)
        py_event = py_engine.observe(second)
        assert rust_event == py_event
        assert rust_event is not None
        assert rust_event["phase"] == "escalated"
        assert rust_event["tier"] == "lockdown"
        assert rust_event["techniques"] == ["T1059", "T1562", "T9999"]
        _assert_same_state(rust_engine, py_engine, rust_events, py_events)

        # Same key inside cooldown: suppressed without a new event.
        clock.now = 1002.0
        suppressed = _signal(
            verdict="critical", action="blocked", score=1.0,
            rule="file.rule_b", technique="T1562",
        )
        assert rust_engine.observe(suppressed) is None
        assert py_engine.observe(suppressed) is None
        assert rust_engine.suppressed == py_engine.suppressed == 1
        _assert_same_state(rust_engine, py_engine, rust_events, py_events)

        # Ignored and low-score signals never enter the ledger.
        ignored = _signal(action="allowed", verdict="critical", score=1.0)
        assert rust_engine.observe(ignored) is None
        assert py_engine.observe(ignored) is None
        low = {"channel": "file", "action": "detected", "verdict": "low", "score": 0.2}
        assert rust_engine.observe(low) is None
        assert py_engine.observe(low) is None
        _assert_same_state(rust_engine, py_engine, rust_events, py_events)

        # Actor profile backfill + another actor by PID basename + host path actor.
        clock.now = 1005.0
        other = _signal(
            pid=2222, exe=r"C:\Temp\B.EXE", path=r"C:\Temp\B.EXE",
            name="", rule="file.rule_c", technique="T1010",
        )
        host_path = _signal(
            pid=1, exe=r"C:/Temp/../Temp/Tool.EXE", path=r"C:/Temp/../Temp/Tool.EXE",
            name="", rule="file.rule_d", technique="T1020",
        )
        for payload in (other, host_path):
            clock.now += 1.0
            assert rust_engine.observe(payload) == py_engine.observe(payload)
        _assert_same_state(rust_engine, py_engine, rust_events, py_events)
        status = rust_engine.status()
        actors = {row["actor"] for row in status["actors"]}
        assert "pid:1234:a.exe" in actors
        assert "pid:2222:b.exe" in actors
        assert r"path:c:\temp\tool.exe" in actors

        clock.now = 1100.0
        assert rust_engine.tick() == py_engine.tick()
        _assert_same_state(rust_engine, py_engine, rust_events, py_events)

        clock.now = 3000.0
        assert rust_engine.tick() == py_engine.tick()
        _assert_same_state(rust_engine, py_engine, rust_events, py_events)
        assert rust_engine.status()["tracked"] == py_engine.status()["tracked"]
    finally:
        rust_engine.close()
        py_engine.close()


@pytest.mark.parametrize(
    "payload",
    [
        {"pid": 100, "exe": r"C:\Tools\Agent.exe", "create_time": "CREATED-1"},
        {"pid": 100, "exe": r"C:\Tools\Agent.exe"},
        {"pid": 100},
        {"pid": 1, "exe": r"C:\Windows\System32\SvcHost.EXE"},
        {"pid": 0, "path": r"D:\Data\../Data\Thing.exe"},
        {"pid": 0},
        {"name": "主机上的未知对象"},
    ],
)
def test_rust_python_parity_actor_keys(payload: dict) -> None:
    clock = Clock(2000.0)
    rust_engine, py_engine, rust_events, py_events = _pair(clock)
    try:
        signal = {
            "channel": "file",
            "action": "detected",
            "verdict": "high",
            "score": 0.8,
            "rule": "actor.rule",
            "technique": "T1059",
            "detail": "actor attribution",
        }
        signal.update(payload)
        assert rust_engine.observe(signal) == py_engine.observe(signal)
        assert rust_engine.observe({**signal, "rule": "actor.rule2"}) == py_engine.observe(
            {**signal, "rule": "actor.rule2"}
        )
        _assert_same_state(rust_engine, py_engine, rust_events, py_events)
        assert rust_engine.status()["actors"][0]["actor"] == py_engine.status()["actors"][0]["actor"]
    finally:
        rust_engine.close()
        py_engine.close()


def test_rust_python_parity_policy_update_reset_and_close() -> None:
    clock = Clock(5000.0)
    rust_engine, py_engine, rust_events, py_events = _pair(clock)
    try:
        clock.now = 5000.0
        assert rust_engine.observe(_signal()) == py_engine.observe(_signal())
        _assert_same_state(rust_engine, py_engine, rust_events, py_events)

        updated = AdaptivePolicy(
            threshold=60.0, half_life_s=30.0, recovery_quiet_s=10.0,
            cooldown_s=45.0, repeat_window_s=20.0,
            signal_retention_s=120.0, actor_ttl_s=600.0,
        ).normalized()
        rust_engine.policy = updated
        py_engine.policy = updated
        assert rust_engine.policy is updated
        assert rust_engine.status() == py_engine.status()
        assert rust_engine.status()["thresholds"]["watch_threshold"] == 27.0

        clock.now = 5030.0
        assert rust_engine.observe(_signal(rule="file.rule_new", verdict="critical", action="blocked", score=1.0)) == py_engine.observe(
            _signal(rule="file.rule_new", verdict="critical", action="blocked", score=1.0)
        )
        _assert_same_state(rust_engine, py_engine, rust_events, py_events)

        clock.now = 5200.0
        rust_engine.tick()
        py_engine.tick()
        _assert_same_state(rust_engine, py_engine, rust_events, py_events)

        assert rust_engine.reset() is None
        assert py_engine.reset() is None
        _assert_same_state(rust_engine, py_engine, rust_events, py_events)
        assert rust_engine.status()["tracked"] == 0
    finally:
        rust_engine.close()
        py_engine.close()


def test_adaptive_runtime_failure_falls_back_to_python(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = Clock(7000.0)
    engine = AdaptiveDefenseEngine(clock=clock, use_rust=True)
    original_call = rust_core.call

    def failing_call(op: str, **fields):
        if op.startswith("adaptive.observe"):
            raise RuntimeError("simulated native failure")
        return original_call(op, **fields)

    try:
        assert engine.backend == "rust"
        monkeypatch.setattr(rust_core, "call", failing_call)
        clock.now = 7000.0
        event = engine.observe(_signal())
        assert event is not None
        assert engine.backend == "python"
        assert engine.status()["observed"] == 1
    finally:
        monkeypatch.setattr(rust_core, "call", original_call)
        engine.close()

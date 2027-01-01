"""0.106.0 regression tests: Rust behavior correlator hot path.

Covers:
- Rust backend activation, `backend` property and handle lifecycle;
- full parity with the Python reference for ETW-TI chains, LSASS access,
  self-JIT filtering, lineage + command merge, every cross-source scenario
  family, dedupe/cooldown, window expiry and status counters;
- name resolver semantics for missing TI process names;
- bounded-state pruning parity with the Python reference;
- close()/destroy fallback to the Python implementation.
"""
from __future__ import annotations

import copy

import pytest

from dreamav import rust_core
from dreamav.guard.correlator import (
    SCENARIO_RULES,
    BehaviorCorrelator,
    CorrelationHit,
)

pytestmark = pytest.mark.skipif(
    not (rust_core.available() and rust_core.correlator_available()),
    reason="deployed dreamav_core.dll lacks the correlator engine",
)


class _Clock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _ti(operation: str, **overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "operation": operation,
        "calling_pid": 111,
        "target_pid": 222,
        "calling_process": "injector.exe",
        "target_process": "victim.exe",
        "note": operation,
    }
    payload.update(overrides)
    return payload


def _pair(names: dict[int, str] | None = None):
    rust_clock, py_clock = _Clock(), _Clock()
    rust_hits: list[CorrelationHit] = []
    py_hits: list[CorrelationHit] = []
    resolver = (lambda pid, _ct: (names or {}).get(pid, ""))
    rust = BehaviorCorrelator(
        rust_hits.append, clock=rust_clock, name_resolver=resolver, use_rust=True
    )
    python = BehaviorCorrelator(
        py_hits.append, clock=py_clock, name_resolver=resolver, use_rust=False
    )
    assert rust.backend == "rust"
    assert python.backend == "python"
    return rust, python, rust_clock, py_clock, rust_hits, py_hits


def _assert_same(
    rust: BehaviorCorrelator,
    python: BehaviorCorrelator,
    rust_hits: list[CorrelationHit],
    py_hits: list[CorrelationHit],
) -> None:
    assert [hit.to_dict() for hit in rust_hits] == [hit.to_dict() for hit in py_hits]
    rust_hits.clear()
    py_hits.clear()
    assert rust.status() == python.status()


def _scenario_signal_sequence():
    return [
        ("command", "cmd.vssadmin_shadow_delete", dict(
            pid=11, exe=r"C:\Temp\a.exe", name="a.exe", detail="删卷影")),
        ("ransomware", "ransomware.burst", dict(path=r"C:\Docs", detail="批量改写")),
        ("correlation", "corr.lsass_access", dict(
            pid=12, exe=r"C:\Temp\b.exe", name="b.exe", detail="LSASS")),
        ("command", "cmd.credential_hive_dump", dict(
            pid=13, exe=r"C:\Temp\b.exe", name="b.exe", detail="导出注册表")),
        ("command", "cmd.defender_disable", dict(pid=14, exe=r"C:\Temp\a.exe", detail="关闭")),
        ("command", "cmd.firewall_off", dict(pid=15, exe=r"C:\Temp\b.exe", detail="防火墙")),
        ("persistence", "service", dict(
            pid=16, exe=r"C:\Temp\svc.exe", detail="服务")),
        ("file", "malicious", dict(path=r"C:\Temp\svc.exe", detail="恶意")),
        ("command", "cmd.curl_download", dict(
            pid=17, exe=r"C:\Windows\System32\curl.exe", name="curl.exe", detail="下载")),
        ("behavior", "behavior.office_shell", dict(
            pid=18, exe=r"C:\Windows\System32\powershell.exe",
            name="powershell.exe", detail="Office")),
        ("bruteforce", "bruteforce.detected", dict(remote=" 10.0.0.5 ", detail="暴破")),
        ("lateral", "lateral.remote_service_install", dict(remote="10.0.0.6", detail="远程服务")),
        ("lateral", "lateral.remote_service_install", dict(remote="10.0.0.5", detail="远程服务")),
        ("amsi", "detected", dict(name="invoice.ps1", detail="AMSI")),
        ("behavior", "behavior.browser_shell", dict(
            pid=19, exe="chrome.exe", name="chrome.exe", detail="浏览器")),
        ("command", "cmd.defender_disable", dict(pid=20, exe="a.exe", detail="")),
        ("command", "cmd.wevtutil_clear", dict(pid=21, exe="b.exe", detail="")),
        ("network", "network.wfp_outbound_blocked", dict(
            pid=22, exe="x.exe", remote="203.0.113.9", detail="出站")),
        ("network", "network.wfp_egress_velocity", dict(
            pid=23, remote="203.0.113.10", detail="速度", severity="HIGH")),
        ("network", "network.wfp_inbound_sweep", dict(
            pid=24, remote="203.0.113.11", detail="扫描")),
        ("network", "network.wfp_outbound_scan", dict(
            pid=25, remote="203.0.113.12", detail="端口扫描")),
        ("wesp", "wesp.process.eventlog_tamper", dict(pid=26, exe="z.exe", detail="日志")),
        ("wesp", "wesp.process.recovery_or_defender_tamper", dict(
            pid=27, exe="z.exe", detail="恢复")),
        ("file", "malicious", dict(pid=0, path=r"C:\Temp\bad.exe", detail="恶意2")),
    ]


def test_correlator_rust_and_python_parity_all_chains() -> None:
    rust, python, rust_clock, py_clock, rust_hits, py_hits = _pair()
    try:
        ti_events = [
            _ti("remote_alloc"),
            _ti("remote_write"),
            _ti("remote_apc"),
            _ti("remote_write", calling_pid=111, target_pid=333, target_process="other.exe"),
            _ti("remote_read", calling_pid=111, target_pid=222,
                calling_create_time="1", target_create_time="2"),
            _ti("remote_read", calling_pid=111, target_pid=444,
                target_process="LSASS.EXE", calling_create_time="1", target_create_time="2"),
            _ti("remote_thread_context", calling_pid=555, target_pid=666,
                calling_process="a.exe", target_process="b.exe"),
            _ti("remote_alloc", calling_pid=777, target_pid=888,
                calling_process="msedge.exe", target_process="msedge.exe"),
            _ti("remote_write", calling_pid=777, target_pid=888,
                calling_process="msedge.exe", target_process="msedge.exe"),
            _ti("remote_write", calling_pid=777, target_pid=888,
                calling_process="msedge.exe", target_process="msedge.exe"),
        ]
        for index, event in enumerate(ti_events):
            if index == 2:
                rust_clock.now += 1.0
                py_clock.now += 1.0
            assert rust.observe_ti(copy.deepcopy(event)) == python.observe_ti(
                copy.deepcopy(event)
            )
            _assert_same(rust, python, rust_hits, py_hits)

        rust.observe_lineage(
            333, "WINWORD.EXE", "powershell.exe",
            "behavior.office_shell", "Office 拉起脚本宿主", "critical")
        python.observe_lineage(
            333, "WINWORD.EXE", "powershell.exe",
            "behavior.office_shell", "Office 拉起脚本宿主", "critical")
        for corr, args in (
            (rust, (333, "powershell.exe", r"C:\Windows\System32\powershell.exe",
                    "powershell -enc AAA", "cmd.powershell_encoded",
                    "PowerShell 编码命令", "high")),
            (python, (333, "powershell.exe", r"C:\Windows\System32\powershell.exe",
                      "powershell -enc AAA", "cmd.powershell_encoded",
                      "PowerShell 编码命令", "high")),
        ):
            corr.observe_process(*args)
        _assert_same(rust, python, rust_hits, py_hits)
        assert rust.detections == python.detections >= 1

        for channel, signal, kwargs in _scenario_signal_sequence():
            assert rust.observe_signal(channel, signal, **kwargs) == python.observe_signal(
                channel, signal, **kwargs)
            _assert_same(rust, python, rust_hits, py_hits)
        status = rust.status()
        assert status == python.status()
        assert status["scenario_rules"] == len(SCENARIO_RULES)
        assert status["scenario_detections"] >= 8
        assert status["scenario_hits"].get("scenario.ransomware_chain") == 1
        assert status["scenario_hits"].get("scenario.credential_theft_chain") == 1
        assert status["scenario_hits"].get("scenario.defense_evasion_chain") == 1
        assert status["scenario_hits"].get("scenario.lateral_movement_chain") == 1

        # repeat within cooldown -> suppressed; advance past cooldown -> emits again
        for corr in (rust, python):
            corr.observe_signal("command", "cmd.defender_disable", pid=20, exe="a.exe", detail="")
            corr.observe_signal("command", "cmd.wevtutil_clear", pid=21, exe="b.exe", detail="")
        _assert_same(rust, python, rust_hits, py_hits)
        assert rust.status()["scenario_suppressed"] >= 1
        detections_before = rust.status()["scenario_detections"]
        rust_clock.now += 200.0
        py_clock.now += 200.0
        for corr in (rust, python):
            corr.observe_signal("command", "cmd.defender_disable", pid=20, exe="a.exe", detail="")
            corr.observe_signal("command", "cmd.wevtutil_clear", pid=21, exe="b.exe", detail="")
        _assert_same(rust, python, rust_hits, py_hits)
        assert rust.status()["scenario_detections"] > detections_before

        # window expiry breaks pending chain in both implementations
        rust_clock.now += 5000.0
        py_clock.now += 5000.0
        for corr in (rust, python):
            assert corr.observe_signal(
                "command", "cmd.defender_disable", pid=30, exe="c.exe", detail="关闭") is False
            assert corr.observe_signal(
                "command", "cmd.firewall_off", pid=31, exe="d.exe", detail="防火墙") is True
        _assert_same(rust, python, rust_hits, py_hits)
    finally:
        rust.close()
        python.close()


def test_correlator_name_resolver_and_lsass_hit() -> None:
    rust, python, _, _, rust_hits, py_hits = _pair(names={222: "lsass.exe"})
    try:
        event = _ti("remote_read")
        event["target_process"] = ""
        for corr in (rust, python):
            assert corr.observe_ti(copy.deepcopy(event)) is True
        assert len(rust_hits) == len(py_hits) == 1
        assert rust_hits[0].rule_id == "corr.lsass_access"
        assert rust_hits[0].target_name == "lsass.exe"
        assert rust_hits[0].to_dict() == py_hits[0].to_dict()
        _assert_same(rust, python, rust_hits, py_hits)
    finally:
        rust.close()
        python.close()


def test_correlator_bounded_state_pruning_parity() -> None:
    keys = (
        "MAX_TI_SESSIONS", "MAX_PROCESSES", "MAX_DEDUPE", "MAX_SCENARIO_STATES",
    )
    old = tuple(getattr(BehaviorCorrelator, key) for key in keys)
    for key in keys:
        setattr(BehaviorCorrelator, key, 4)
    rust_clock, py_clock = _Clock(100.0), _Clock(100.0)
    rust_hits: list[CorrelationHit] = []
    py_hits: list[CorrelationHit] = []
    try:
        rust = BehaviorCorrelator(rust_hits.append, clock=rust_clock, use_rust=True)
        python = BehaviorCorrelator(py_hits.append, clock=py_clock, use_rust=False)
    finally:
        for key, value in zip(keys, old):
            setattr(BehaviorCorrelator, key, value)
    for corr in (rust, python):
        for key in keys:
            setattr(corr, key, 4)
    try:
        for index in range(6):
            rust_clock.now = py_clock.now = 100.0 + index * 10.0
            event = _ti(
                "remote_protect", calling_pid=100 + index, target_pid=200 + index,
                calling_create_time=str(index), target_create_time="x",
            )
            assert rust.observe_ti(copy.deepcopy(event)) == python.observe_ti(
                copy.deepcopy(event)
            )
        _assert_same(rust, python, rust_hits, py_hits)
        rust_clock.now = py_clock.now = 1000.0
        for corr in (rust, python):
            corr.observe_ti(_ti("remote_protect", calling_pid=999, target_pid=998))
        _assert_same(rust, python, rust_hits, py_hits)
        for index in range(5):
            rust_clock.now = py_clock.now = 10.0 + index
            for corr in (rust, python):
                corr.observe_process(500 + index, "p.exe", "x", "cmd")
        rust_clock.now = py_clock.now = 25.0
        for corr in (rust, python):
            corr.observe_process(777, "q.exe", "x", "cmd")
        _assert_same(rust, python, rust_hits, py_hits)
        for index in range(6):
            rust_clock.now = py_clock.now = 100.0 + index
            assert rust.observe_signal(
                "command", "cmd.defender_disable", pid=100 + index, exe="a.exe",
                detail=f"x{index}") == python.observe_signal(
                "command", "cmd.defender_disable", pid=100 + index, exe="a.exe",
                detail=f"x{index}")
        _assert_same(rust, python, rust_hits, py_hits)
    finally:
        rust.close()
        python.close()


def test_correlator_close_falls_back_to_python() -> None:
    clock = _Clock()
    hits: list[CorrelationHit] = []
    correlator = BehaviorCorrelator(hits.append, clock=clock, use_rust=True)
    assert correlator.backend == "rust"
    correlator.close()
    assert correlator.backend == "python"
    assert correlator.observe_signal(
        "command", "cmd.defender_disable", pid=1, exe="a.exe", detail="关闭") is False
    assert correlator.observe_signal(
        "command", "cmd.firewall_off", pid=2, exe="b.exe", detail="防火墙") is True
    assert len(hits) == 1
    assert hits[0].rule_id == "scenario.defense_evasion_chain"

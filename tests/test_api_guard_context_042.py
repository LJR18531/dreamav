from __future__ import annotations

from typing import Any

import pytest

from dreamav.api_guard import (
    CONTEXT_MAX_ENTRIES,
    DETECTORS,
    ApiBehaviorGuard,
    normalize_api_call,
)


def _available_backends() -> list[str]:
    backends = ["python"]
    try:
        guard = ApiBehaviorGuard(backend="rust")
    except Exception:  # noqa: BLE001
        return backends
    assert guard.backend == "rust"
    guard.close()
    backends.append("rust")
    return backends


BACKENDS = _available_backends()


def _ev(api: str, pid: int, *, ppid: int | None = None, target: int = 2000,
        **extra: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "api": api,
        "pid": pid,
        "create_time": 10000 + pid,
        "image": rf"C:\Users\Public\p{pid}.exe",
        "target_pid": target,
        "target_image": r"C:\Windows\System32\victim.exe",
        "synchronous": False,
    }
    if ppid is not None:
        event["ppid"] = ppid
    event.update(extra)
    return event


def _inject(guard: ApiBehaviorGuard, pid: int, *, ppid: int | None,
            target: int, now: float) -> dict[str, Any]:
    guard.ingest(_ev("WriteProcessMemory", pid, ppid=ppid, target=target), now=now)
    return guard.ingest(_ev("CreateRemoteThread", pid, ppid=ppid, target=target),
                        now=now + 0.5)


def test_normalize_accepts_ppid_and_defaults_zero():
    plain = normalize_api_call(_ev("WriteProcessMemory", 1000))
    assert plain["subject"]["ppid"] == 0
    with_ppid = normalize_api_call(_ev("WriteProcessMemory", 1000, ppid=777))
    assert with_ppid["subject"]["ppid"] == 777
    alias = normalize_api_call({
        "api": "WriteProcessMemory", "pid": 1000, "target_pid": 2000,
        "caller_parent_pid": 888,
    })
    assert alias["subject"]["ppid"] == 888
    bad = _ev("WriteProcessMemory", 1000, ppid=-1)
    with pytest.raises(Exception):
        normalize_api_call(bad)


def test_behavior_context_chain_defaults_and_validation():
    assert "behavior_context_chain" in DETECTORS
    for backend in BACKENDS:
        guard = ApiBehaviorGuard(backend=backend)
        assert "behavior_context_chain" in guard.policy()["detectors"]
        assert "behavior_context_chain" in guard.status()["stats"]["detector_counts"]
        with pytest.raises(ValueError):
            guard.configure({"detectors": ["behavior_context_chain", "no_such_detector"]})
        guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
def test_behavior_context_chain_propagation_decay_depth_and_ttl(backend: str):
    guard = ApiBehaviorGuard(backend=backend)
    guard.ingest(_ev("WriteProcessMemory", 1000, target=2000), now=10.0)
    parent_hit = guard.ingest(_ev("CreateRemoteThread", 1000, target=2000), now=10.5)
    assert {row["detector"] for row in parent_hit["findings"]} == {"remote_injection"}

    # 子进程首个事件无自身 finding，但仍建立继承上下文。
    quiet = guard.ingest(_ev("WriteProcessMemory", 3000, ppid=1000, target=2001), now=11.0)
    assert quiet["findings"] == []
    child_hit = guard.ingest(_ev("CreateRemoteThread", 3000, ppid=1000, target=2001),
                             now=11.5)
    detectors = [row["detector"] for row in child_hit["findings"]]
    assert detectors == ["remote_injection", "behavior_context_chain"]
    chain = child_hit["findings"][1]
    assert chain["severity"] == "critical"
    assert chain["score"] == 96.0
    assert chain["title"] == "子进程继承高风险行为上下文"
    assert chain["reason"] == (
        r"子进程 PID 3000（C:\Users\Public\p3000.exe，PPID 1000）继承了祖先 PID 1000 的"
        "高风险行为上下文（remote_injection；衰减后 62.4 分，继承深度 1），"
        "并在本次调用中触发 remote_injection（critical/96.0），构成二次执行链。")
    assert chain["operations"] == ["thread_create", "write"]
    assert chain["api_names"] == ["WriteProcessMemory", "CreateRemoteThread"]
    assert child_hit["decision"]["detector"] == "remote_injection"

    # 第二代 / 第三代继续衰减传播，但继承深度有界。
    grandchild = _inject(guard, 4000, ppid=3000, target=2002, now=12.0)
    grand_chain = [row for row in grandchild["findings"]
                   if row["detector"] == "behavior_context_chain"]
    assert len(grand_chain) == 1
    assert "衰减后 62.4 分，继承深度 2" in grand_chain[0]["reason"]
    assert "祖先 PID 1000" in grand_chain[0]["reason"]
    great = _inject(guard, 5000, ppid=4000, target=2003, now=13.0)
    great_chain = [row for row in great["findings"]
                   if row["detector"] == "behavior_context_chain"]
    assert len(great_chain) == 1
    assert "衰减后 62.4 分，继承深度 3" in great_chain[0]["reason"]
    capped = _inject(guard, 6000, ppid=5000, target=2004, now=14.0)
    assert [row["detector"] for row in capped["findings"]] == ["remote_injection"]

    counts = guard.status()["stats"]["detector_counts"]
    assert counts["behavior_context_chain"] == 3
    guard.close()

    # TTL 到期后上下文不再传播。
    expiring = ApiBehaviorGuard(backend=backend)
    expiring.ingest(_ev("WriteProcessMemory", 7000, target=2005), now=100.0)
    expiring.ingest(_ev("CreateRemoteThread", 7000, target=2005), now=100.5)
    expired_child = _inject(expiring, 7001, ppid=7000, target=2006, now=700.6)
    assert [row["detector"] for row in expired_child["findings"]] == ["remote_injection"]
    expiring.close()


@pytest.mark.parametrize("backend", BACKENDS)
def test_behavior_context_chain_requires_explicit_ppid_and_toggle(backend: str):
    # 无 ppid、ppid 指向自身、或显式关闭检测器时均不触发上下文链。
    for event_ppid in (None, 0, 1000, 4242):
        guard = ApiBehaviorGuard(backend=backend)
        guard.ingest(_ev("WriteProcessMemory", 1000, target=2000), now=10.0)
        guard.ingest(_ev("CreateRemoteThread", 1000, target=2000), now=10.5)
        rows = _inject(guard, 1000 if event_ppid == 1000 else 1001,
                       ppid=event_ppid, target=2001, now=11.0)["findings"]
        assert "behavior_context_chain" not in {row["detector"] for row in rows}
        guard.close()

    disabled = ApiBehaviorGuard({"detectors": [
        "remote_injection", "thread_hijack", "process_hollowing", "credential_access",
        "exec_memory", "token_abuse", "token_privilege_abuse", "global_hook",
        "shadow_copy_abuse", "persistence_abuse", "defense_tamper", "uac_bypass",
        "scheduled_task_abuse", "com_hijack", "named_pipe_abuse",
        "process_termination_abuse", "driver_load_abuse",
    ]}, backend=backend)
    disabled.ingest(_ev("WriteProcessMemory", 1100, target=2000), now=10.0)
    disabled.ingest(_ev("CreateRemoteThread", 1100, target=2000), now=10.5)
    rows = _inject(disabled, 1101, ppid=1100, target=2001, now=11.0)["findings"]
    assert [row["detector"] for row in rows] == ["remote_injection"]
    disabled.close()


@pytest.mark.parametrize("backend", BACKENDS)
def test_behavior_context_table_is_bounded_lru(backend: str):
    guard = ApiBehaviorGuard(backend=backend)
    first_pid = 9000
    last_pid = first_pid + CONTEXT_MAX_ENTRIES
    for index in range(CONTEXT_MAX_ENTRIES + 1):
        pid = first_pid + index
        guard.ingest(_ev("WriteProcessMemory", pid, target=8000), now=10.0)
        result = guard.ingest(_ev("CreateRemoteThread", pid, target=8000), now=10.5)
        assert [row["detector"] for row in result["findings"]] == ["remote_injection"]
    # 最早条目的父上下文已被 LRU 淘汰；最新条目仍可传播。
    evicted = _inject(guard, 9900, ppid=first_pid, target=8001, now=20.0)
    assert [row["detector"] for row in evicted["findings"]] == ["remote_injection"]
    retained = _inject(guard, 9901, ppid=last_pid, target=8002, now=21.0)
    assert [row["detector"] for row in retained["findings"]] == [
        "remote_injection", "behavior_context_chain"]
    guard.close()


def test_behavior_context_chain_rust_python_parity():
    if "rust" not in BACKENDS:
        pytest.skip("Rust dreamav-core DLL not built")
    py_guard = ApiBehaviorGuard(backend="python")
    rust_guard = ApiBehaviorGuard(backend="rust")
    events = [
        _ev("WriteProcessMemory", 1000, target=2000),
        _ev("CreateRemoteThread", 1000, target=2000),
        _ev("WriteProcessMemory", 3000, ppid=1000, target=2001),
        _ev("CreateRemoteThread", 3000, ppid=1000, target=2001),
        _ev("WriteProcessMemory", 4000, ppid=3000, target=2002),
        _ev("CreateRemoteThread", 4000, ppid=3000, target=2002),
        _ev("WriteProcessMemory", 9000, target=2003),
        _ev("CreateRemoteThread", 9000, target=2003),
        _ev("CreateProcessW", 9100, target=0,
            command_line="bcdedit /set recoveryenabled no"),
    ]
    for index, event in enumerate(events):
        py_res = py_guard.ingest(event, now=100.0 + index * 0.25)
        rust_res = rust_guard.ingest(event, now=100.0 + index * 0.25)
        assert py_res["ok"] is True and rust_res["ok"] is True
        assert py_res["event"] == rust_res["event"]
        assert py_res["findings"] == rust_res["findings"]
        assert py_res["decision"] == rust_res["decision"]
        assert py_res["sequence"] == rust_res["sequence"]
    py_status = py_guard.status()
    rust_status = rust_guard.status()
    assert py_status["stats"] == rust_status["stats"]
    assert py_status["detectors"] == rust_status["detectors"]
    py_guard.close()
    rust_guard.close()
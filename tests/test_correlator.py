"""行为关联引擎：TI 多步链 + 父子链/命令行合并。"""

from __future__ import annotations

from dreamav.guard.correlator import BehaviorCorrelator


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _ti(operation: str, **overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "operation": operation,
        "calling_pid": 111,
        "target_pid": 222,
        "calling_process": "injector.exe",
        "target_process": "victim.exe",
        "event_id": "14",
        "protection": "",
        "note": operation,
    }
    payload.update(overrides)
    return payload


def test_alloc_write_apc_becomes_injection_chain() -> None:
    hits: list[object] = []
    clock = _Clock()
    correlator = BehaviorCorrelator(hits.append, clock=clock)
    assert correlator.observe_ti(_ti("remote_alloc")) is False
    assert correlator.observe_ti(_ti("remote_write")) is True
    assert [hit.rule_id for hit in hits] == ["corr.injection_stage"]
    clock.now += 1.0
    assert correlator.observe_ti(_ti("remote_apc")) is True
    assert [hit.rule_id for hit in hits] == [
        "corr.injection_stage", "corr.injection_chain"]
    assert hits[-1].severity == "critical"
    assert "T1055" in hits[-1].technique


def test_lsass_access_resolves_name_and_emits_critical() -> None:
    hits: list[object] = []
    names = {222: "lsass.exe"}

    def resolver(pid: int, _create_time: str) -> str:
        return names.get(pid, "")

    correlator = BehaviorCorrelator(hits.append, name_resolver=resolver)
    hit = _ti("remote_read")
    hit["target_process"] = ""
    assert correlator.observe_ti(hit) is True
    assert hits[0].rule_id == "corr.lsass_access"
    assert hits[0].severity == "critical"
    assert hits[0].target_name == "lsass.exe"


def test_rwx_alloc_alone_is_not_composite() -> None:
    # 浏览器 JIT 会跨进程分配 RWX，单独一次不应升级为注入判定。
    hits: list[object] = []
    correlator = BehaviorCorrelator(hits.append)
    assert correlator.observe_ti(_ti("remote_protect", protection="0x40")) is False
    assert hits == []


def test_same_image_browser_jit_write_is_not_injection_stage() -> None:
    hits: list[object] = []
    correlator = BehaviorCorrelator(hits.append)
    browser = {"calling_process": "msedge.exe", "target_process": "msedge.exe"}
    assert correlator.observe_ti(_ti("remote_alloc", **browser)) is False
    assert correlator.observe_ti(_ti("remote_write", **browser)) is False
    assert hits == []


def test_single_remote_write_stays_individual_event() -> None:
    hits: list[object] = []
    correlator = BehaviorCorrelator(hits.append)
    assert correlator.observe_ti(_ti("remote_write")) is False
    assert hits == []


def test_lineage_and_command_rule_combine() -> None:
    hits: list[object] = []
    correlator = BehaviorCorrelator(hits.append)
    correlator.observe_lineage(
        333, "WINWORD.EXE", "powershell.exe",
        "behavior.office_shell", "Office 进程启动命令行/脚本宿主", "critical")
    correlator.observe_process(
        333, "powershell.exe", r"C:\Windows\System32\powershell.exe",
        "powershell -NoP -enc SQBFAFgA",
        "cmd.powershell_encoded", "PowerShell 编码命令", "high")
    assert [hit.rule_id for hit in hits] == ["corr.lineage_command"]
    assert hits[0].severity == "critical"
    assert "WINWORD.EXE" in hits[0].detail


def test_dedupe_suppresses_repeated_chain() -> None:
    hits: list[object] = []
    clock = _Clock()
    correlator = BehaviorCorrelator(hits.append, clock=clock)
    correlator.observe_ti(_ti("remote_alloc"))
    correlator.observe_ti(_ti("remote_write"))
    first = len(hits)
    clock.now += 1.0
    assert correlator.observe_ti(_ti("remote_write")) is True
    assert len(hits) == first
    assert correlator.status()["suppressed"] >= 1


def test_injection_evidence_does_not_cross_target_or_pid_instance() -> None:
    hits: list[object] = []
    correlator = BehaviorCorrelator(hits.append)
    alloc = _ti("remote_alloc", calling_create_time="100", target_create_time="200")
    assert correlator.observe_ti(alloc) is False
    assert correlator.observe_ti(_ti("remote_write", calling_create_time="100",
                                     target_create_time="201")) is False
    assert hits == []
    # A recycled caller PID with a different creation time starts a new session.
    assert correlator.observe_ti(_ti("remote_write", calling_create_time="101",
                                     target_create_time="200")) is False
    assert hits == []

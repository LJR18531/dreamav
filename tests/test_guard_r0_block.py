"""高置信判定联动 R0：只把不可信调用方加入精确进程阻止名单。"""

from __future__ import annotations

from types import SimpleNamespace

from dreamav.guard import core as core_mod
from dreamav.guard.core import Guard
from dreamav.guard.correlator import CorrelationHit
from dreamav.guard.trust import LEVEL_SYSTEM, LEVEL_UNTRUSTED, CallerTrust


class FakeR0:
    def __init__(self) -> None:
        self.added: list[str] = []
        self.mode = ""
        self.closed = False

    def add_process(self, path: str) -> None:
        self.added.append(path)

    def set_mode(self, mode: str) -> None:
        self.mode = mode

    def close(self) -> None:
        self.closed = True


class FakeProcess:
    def __init__(self, exe: str) -> None:
        self._exe = exe

    def exe(self) -> str:
        return self._exe

    def create_time(self) -> float:
        return 100.0

    def terminate(self) -> None:
        pass

    def suspend(self) -> None:
        pass


def _hit(caller_pid: int = 4242, *, rule_id: str = "corr.injection_chain",
         caller_time: str = "1970-01-01T00:01:40Z") -> CorrelationHit:
    return CorrelationHit(
        rule_id=rule_id, label="跨进程注入执行链", severity="critical",
        score=94.0, technique="T1055", detail="写入与执行信号关联",
        caller_pid=caller_pid, target_pid=1234, steps=("write", "apc"),
        caller_create_time=caller_time, target_create_time="1970-01-01T00:01:40Z",
    )


def test_correlation_blocks_untrusted_caller_via_r0(tmp_path, monkeypatch) -> None:
    exe = r"C:\Windows\System32\svch0st.exe"
    fake_r0 = FakeR0()
    monkeypatch.setattr(core_mod, "psutil",
                        SimpleNamespace(Process=lambda _pid: FakeProcess(exe)))
    monkeypatch.setattr(core_mod, "evaluate_caller", lambda _exe: CallerTrust(
        path=exe, level=LEVEL_UNTRUSTED,
        reason="系统目录文件未通过签名校验", signature="unsigned",
        in_windows=True, impostor=True))
    guard = Guard({"mode": "protect", "r0_block": True}, data_dir=tmp_path)
    guard._r0_client = fake_r0
    try:
        guard._on_correlation(_hit(rule_id="corr.injection_stage"))
        guard._on_correlation(_hit(caller_time="1970-01-01T00:01:39Z"))
        guard._on_correlation(_hit(caller_time=""))
        assert fake_r0.added == []
        guard._on_correlation(_hit())
        assert fake_r0.added == [exe]
        assert guard.status()["r0_block"]["count"] == 1
        assert any(item.get("action") == "r0_block" for item in guard.events())
        # 重复判定不重复下发
        guard._on_correlation(_hit())
        assert fake_r0.added == [exe]
    finally:
        guard._r0_client = None
        guard.stop()


def test_correlation_does_not_block_trusted_system_caller(tmp_path, monkeypatch) -> None:
    exe = r"C:\Windows\System32\lsass.exe"
    fake_r0 = FakeR0()
    monkeypatch.setattr(core_mod, "psutil",
                        SimpleNamespace(Process=lambda _pid: FakeProcess(exe)))
    monkeypatch.setattr(core_mod, "evaluate_caller", lambda _exe: CallerTrust(
        path=exe, level=LEVEL_SYSTEM, reason="catalog 签名", signature="catalog",
        in_windows=True))
    guard = Guard({"mode": "protect", "r0_block": True}, data_dir=tmp_path)
    guard._r0_client = fake_r0
    try:
        guard._on_correlation(_hit())
        assert fake_r0.added == []
    finally:
        guard._r0_client = None
        guard.stop()


def test_impostor_is_added_to_r0_even_without_auto_dispose(tmp_path, monkeypatch) -> None:
    exe = r"C:\Windows\System32\svch0st.exe"
    fake_r0 = FakeR0()
    monkeypatch.setattr(core_mod, "psutil",
                        SimpleNamespace(Process=lambda _pid: FakeProcess(exe)))
    monkeypatch.setattr(core_mod, "evaluate_caller", lambda _exe: CallerTrust(
        path=exe, level=LEVEL_UNTRUSTED,
        reason="系统目录改名伪装", signature="catalog", in_windows=True,
        impostor=True, renamed_from="rundll32.exe"))
    guard = Guard({"mode": "protect", "r0_block": True}, data_dir=tmp_path)
    guard._r0_client = fake_r0
    try:
        guard._check_process_trust(exe, 4242, "svch0st.exe", "")
        assert fake_r0.added == [exe]
        assert guard.status()["r0_block"]["count"] == 1
    finally:
        guard._r0_client = None
        guard.stop()


def test_r0_block_requires_opt_in(tmp_path) -> None:
    guard = Guard({"mode": "protect"}, data_dir=tmp_path)
    try:
        assert guard.r0_block is False
        assert guard._r0_block_image(r"C:\Windows\System32\x.exe") is False
        assert guard.status()["r0_block"]["active"] is False
    finally:
        guard.stop()

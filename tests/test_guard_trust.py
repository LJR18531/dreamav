"""调用方信任判定：系统目录不再自动可信，复制/改名进 System32 会被识别。"""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from dreamav.guard import core as core_mod
from dreamav.guard import trust as trust_mod
from dreamav.guard.correlator import CorrelationHit
from dreamav.guard.core import Guard
from dreamav.guard.trust import (
    LEVEL_PUBLISHER,
    LEVEL_SYSTEM,
    LEVEL_UNTRUSTED,
    CallerTrust,
    evaluate,
)


@pytest.fixture(autouse=True)
def _clean_cache():
    trust_mod._CACHE.clear()
    yield
    trust_mod._CACHE.clear()


@pytest.fixture()
def windows(tmp_path, monkeypatch):
    root = tmp_path / "Windows"
    (root / "System32").mkdir(parents=True)
    monkeypatch.setattr(trust_mod, "system_root", lambda: os.path.normcase(str(root)))
    monkeypatch.setattr(trust_mod, "is_user_writable", lambda _path: False)
    return root


def _fake_image(path) -> str:
    path.write_bytes(b"MZ" + b"\x00" * 128)
    return str(path)


def _signature(monkeypatch, kind: str, publisher: str = "") -> None:
    monkeypatch.setattr(trust_mod, "_signature_state",
                        lambda _path, _windows: (kind, publisher, ""))


def test_unsigned_program_in_system32_is_impostor(windows, monkeypatch) -> None:
    exe = windows / "System32" / "svch0st.exe"
    _signature(monkeypatch, "unsigned")
    trust = evaluate(_fake_image(exe))
    assert trust.level == LEVEL_UNTRUSTED
    assert trust.may_dispose is True
    assert trust.impostor is True
    assert "签名" in trust.reason


def test_catalog_signed_system_image_is_trusted(windows, monkeypatch) -> None:
    _signature(monkeypatch, "catalog", "Windows catalog")
    trust = evaluate(_fake_image(windows / "System32" / "sc.exe"))
    assert trust.level == LEVEL_SYSTEM
    assert trust.may_dispose is False
    assert trust.impostor is False


def test_microsoft_embedded_signature_in_system32_is_trusted(windows, monkeypatch) -> None:
    _signature(monkeypatch, "embedded", "Microsoft Windows")
    trust = evaluate(_fake_image(windows / "System32" / "notepad.exe"))
    assert trust.level == LEVEL_SYSTEM
    assert trust.may_dispose is False


def test_non_microsoft_signed_system_file_is_publisher_only(windows, monkeypatch) -> None:
    _signature(monkeypatch, "embedded", "Contoso Ltd")
    trust = evaluate(_fake_image(windows / "System32" / "vendor.dll"))
    assert trust.level == LEVEL_PUBLISHER
    assert trust.may_dispose is False
    assert trust.impostor is False


def test_signed_copy_in_windows_temp_is_untrusted(windows, monkeypatch) -> None:
    _signature(monkeypatch, "embedded", "Microsoft Windows")
    exe = windows / "Temp" / "setup.exe"
    exe.parent.mkdir()
    trust = evaluate(_fake_image(exe))
    assert trust.level == LEVEL_UNTRUSTED
    assert trust.may_dispose is True
    assert trust.impostor is True
    assert "可写" in trust.reason


def test_renamed_system_binary_is_impostor(windows, monkeypatch) -> None:
    _signature(monkeypatch, "catalog", "Windows catalog")
    monkeypatch.setattr(trust_mod, "_declared_original_name", lambda _path: "rundll32.exe")
    monkeypatch.setattr(trust_mod, "_declared_twin_exists", lambda _name: True)
    trust = evaluate(_fake_image(windows / "System32" / "svchostx.exe"))
    assert trust.impostor is True
    assert trust.level == LEVEL_UNTRUSTED
    assert trust.renamed_from == "rundll32.exe"
    assert "改名" in trust.reason


def test_renamed_but_original_absent_is_not_flagged(windows, monkeypatch) -> None:
    _signature(monkeypatch, "catalog", "Windows catalog")
    monkeypatch.setattr(trust_mod, "_declared_original_name", lambda _path: "legacy.dll")
    monkeypatch.setattr(trust_mod, "_declared_twin_exists", lambda _name: False)
    trust = evaluate(_fake_image(windows / "System32" / "real.dll"))
    assert trust.impostor is False
    assert trust.level == LEVEL_SYSTEM


def test_cache_is_keyed_by_file_identity(windows, monkeypatch) -> None:
    _signature(monkeypatch, "catalog", "Windows catalog")
    path = windows / "System32" / "cached.exe"
    _fake_image(path)
    first = evaluate(path)
    assert evaluate(path) is first
    stat = os.stat(path)
    os.utime(path, (stat.st_atime + 30, stat.st_mtime + 30))
    assert evaluate(path) is not first


def test_trust_report_returns_dict(windows, monkeypatch) -> None:
    _signature(monkeypatch, "unsigned")
    report = trust_mod.trust_report(_fake_image(windows / "System32" / "x.exe"))
    assert report["level"] == LEVEL_UNTRUSTED
    assert report["may_dispose"] is True
    assert report["impostor"] is True


# ---------------------------------------------------------------- Guard 集成
class FakeProcess:
    def __init__(self, pid: int, exe: str) -> None:
        self.pid = pid
        self._exe = exe
        self.suspended = False
        self.terminated = False

    def exe(self) -> str:
        return self._exe

    def suspend(self) -> None:
        self.suspended = True

    def terminate(self) -> None:
        self.terminated = True


def _hit(caller_pid: int = 4242) -> CorrelationHit:
    return CorrelationHit(
        rule_id="corr.injection_stage", label="跨进程注入准备（分配+写入）",
        severity="high", score=86.0, technique="T1055",
        detail="远程分配后写入内存", caller_pid=caller_pid, target_pid=1234,
        steps=("alloc", "write"),
    )


def test_correlation_disposes_untrusted_system_dir_caller(tmp_path, monkeypatch) -> None:
    exe = r"C:\Windows\System32\svch0st.exe"
    fake = FakeProcess(4242, exe)
    monkeypatch.setattr(core_mod, "psutil", SimpleNamespace(Process=lambda _pid: fake))
    monkeypatch.setattr(core_mod, "evaluate_caller", lambda _exe: CallerTrust(
        path=exe, level=LEVEL_UNTRUSTED, reason="系统目录文件未通过签名校验",
        signature="unsigned", in_windows=True, impostor=True))
    guard = Guard({"mode": "protect", "behavior_action": "terminate"}, data_dir=tmp_path)
    try:
        guard._act_on_correlation(_hit())
        assert fake.terminated is True
        assert fake.suspended is False
        assert guard.status()["counts"]["terminated"] == 1
        event = next(item for item in guard.events()
                     if item.get("correlation") == "corr.injection_stage")
        assert event["trust"] == LEVEL_UNTRUSTED
    finally:
        guard.stop()


def test_correlation_keeps_genuine_system_caller_alive(tmp_path, monkeypatch) -> None:
    exe = r"C:\Windows\System32\lsass.exe"
    fake = FakeProcess(4242, exe)
    monkeypatch.setattr(core_mod, "psutil", SimpleNamespace(Process=lambda _pid: fake))
    monkeypatch.setattr(core_mod, "evaluate_caller", lambda _exe: CallerTrust(
        path=exe, level=LEVEL_SYSTEM, reason="系统目录 + catalog 签名",
        signature="catalog", in_windows=True))
    guard = Guard({"mode": "protect", "behavior_action": "terminate"}, data_dir=tmp_path)
    try:
        guard._act_on_correlation(_hit())
        assert fake.terminated is False
        assert any("未自动处置" in str(item.get("detail"))
                   for item in guard.events())
    finally:
        guard.stop()


def test_impostor_process_is_reported_and_disposed(tmp_path, monkeypatch) -> None:
    exe = r"C:\Windows\System32\svch0st.exe"
    fake = FakeProcess(4242, exe)
    monkeypatch.setattr(core_mod, "psutil", SimpleNamespace(Process=lambda _pid: fake))
    monkeypatch.setattr(core_mod, "evaluate_caller", lambda _exe: CallerTrust(
        path=exe, level=LEVEL_UNTRUSTED, reason="系统目录文件改名伪装",
        signature="catalog", in_windows=True, impostor=True,
        renamed_from="rundll32.exe"))
    guard = Guard({"mode": "protect", "behavior_action": "terminate"}, data_dir=tmp_path)
    try:
        guard._check_process_trust(exe, 4242, "svch0st.exe", "")
        assert fake.terminated is True
        assert guard.status()["counts"]["impostor_events"] == 1
        event = next(item for item in guard.events()
                     if item.get("rule") == "behavior.system_dir_impostor")
        assert event["verdict"] == "critical"
        assert event["technique"] == "T1036.005"
    finally:
        guard.stop()


def test_impostor_alert_only_without_explicit_action(tmp_path, monkeypatch) -> None:
    exe = r"C:\Windows\System32\svch0st.exe"
    fake = FakeProcess(4242, exe)
    monkeypatch.setattr(core_mod, "psutil", SimpleNamespace(Process=lambda _pid: fake))
    monkeypatch.setattr(core_mod, "evaluate_caller", lambda _exe: CallerTrust(
        path=exe, level=LEVEL_UNTRUSTED, reason="系统目录文件未通过签名校验",
        signature="unsigned", in_windows=True, impostor=True))
    guard = Guard({"mode": "protect"}, data_dir=tmp_path)
    try:
        guard._check_process_trust(exe, 4242, "svch0st.exe", "")
        assert fake.terminated is False
        assert guard.status()["counts"]["impostor_events"] == 1
    finally:
        guard.stop()

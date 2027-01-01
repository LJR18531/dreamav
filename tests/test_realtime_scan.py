"""实时文件扫描（落地查杀 + 烛龙感染快速通道 + HVM + 感染 PE 自动清毒修复）回归测试。"""
from __future__ import annotations

import hashlib
import os
import shutil
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from dreamav.cobra.pe_infection import inspect_pe_infection
from dreamav.guard import Guard
from dreamav.guard.realtime_engine import RealtimeScanEngine
from dreamav.guard.protect import repair_infected_file
from dreamav.scan.verdict import ScanResult, Verdict

ISOLATION_SAMPLES = Path(r"D:\360安全浏览器下载\隔离_20261204_224707\隔离")
SAMPLE_NAME = "VC_redist.x64.exe"
SAMPLE_PATH = ISOLATION_SAMPLES / SAMPLE_NAME


def _need_sample() -> Path:
    if not SAMPLE_PATH.is_file():
        pytest.skip("本机隔离样本目录不存在")
    return SAMPLE_PATH


class FakeCleanEngine:
    """最小主扫描引擎：永远判安全，用来验证实时层的快速通道/烛龙/HVM。"""

    def __init__(self) -> None:
        self.calls = 0
        self.config = SimpleNamespace(suspicious_threshold=0.55)

    def scan_file(self, path: str | Path) -> ScanResult:
        return self.scan_bytes(Path(path).read_bytes(), label=str(path), detached=False)

    def scan_bytes(self, data: bytes, *, label: str, detached: bool = False, **_: Any) -> ScanResult:
        self.calls += 1
        return ScanResult(path=label, sha256=hashlib.sha256(data).hexdigest(), size=len(data),
                          verdict=Verdict.CLEAN, score=0.0, reasons=["fake-clean"])


class FakeMaliciousEngine(FakeCleanEngine):
    def scan_bytes(self, data: bytes, *, label: str, detached: bool = False, **_: Any) -> ScanResult:
        self.calls += 1
        return ScanResult(path=label, sha256=hashlib.sha256(data).hexdigest(), size=len(data),
                          verdict=Verdict.MALICIOUS, score=0.95, reasons=["fake-malicious"])


def wait_for(predicate, timeout: float = 15.0, interval: float = 0.08):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return None


def _same_path(event_path: Any, target: Path | str) -> bool:
    return os.path.normcase(str(event_path or "")) == os.path.normcase(str(target))


# ---------------------------------------------------------------- 实时扫描包装层
def test_realtime_fast_path_detects_and_marks_repairable() -> None:
    sample = _need_sample()
    base = FakeCleanEngine()
    engine = RealtimeScanEngine(lambda: base, hvm_enabled=False)
    result = engine.scan_file(sample)
    assert result.verdict is Verdict.MALICIOUS
    assert result.score >= 0.9
    assert result.detection and result.detection.startswith("Zhulong:")
    assert result.engines.get("cobra", 0.0) >= 0.9
    assert base.calls == 0  # 感染快速通道不等慢速主链
    rep = (result.cobra or {}).get("repair") or {}
    assert rep.get("available") is True and rep.get("strategy") == "repair-pe-infection"
    rt = result.factors.get("realtime") or {}
    assert rt.get("fast_path") == "pe_infection" and rt.get("infection_fast_path") is True
    status = engine.status()
    assert status["fast_path_hits"] == 1 and status["repair_candidates"] == 1
    assert status["scans"] == 1


def test_realtime_clean_pe_stays_clean_and_merges_cobra(tmp_path: Path) -> None:
    notepad = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "notepad.exe"
    if not notepad.is_file():
        pytest.skip("缺少系统 PE 样本")
    base = FakeCleanEngine()
    engine = RealtimeScanEngine(lambda: base, hvm_enabled=False)
    result = engine.scan_file(notepad)
    assert result.verdict is Verdict.CLEAN and base.calls == 1
    assert isinstance(result.cobra, dict) and result.cobra.get("engine") == "cobra"
    assert result.cobra.get("cores", {}).get("infection", {}).get("detected") is False
    rt = result.factors.get("realtime") or {}
    assert rt.get("fast_path") == "full_scan+cobra"
    assert (result.cobra.get("repair") or {}).get("available") is False


def test_realtime_hvm_runner_merges_infected_memory_candidate(tmp_path: Path, monkeypatch) -> None:
    sample = _need_sample()
    infected = sample.read_bytes()
    # 用一个“干净”的真实 PE 作为磁盘输入，HVM 内存候选才是感染体。
    notepad = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "notepad.exe"
    if not notepad.is_file():
        pytest.skip("缺少系统 PE 样本")
    disk_pe = notepad.read_bytes()
    import dreamav.cobra.dispatcher as disp
    from dreamav.cobra.dispatcher import CobraEngine

    monkeypatch.setattr(disp, "hvm_suspicion", lambda data, hint=None: (True, ["test strong packer"]))

    class HvmBase(FakeCleanEngine):
        def __init__(self) -> None:
            super().__init__()
            self.hvm_calls: list[tuple[bytes, str, dict, float]] = []

        def scan_bytes(self, data: bytes, *, label: str, detached: bool = False, **_: Any) -> ScanResult:
            self.calls += 1
            return ScanResult(path=label, sha256=hashlib.sha256(data).hexdigest(), size=len(data),
                              verdict=Verdict.CLEAN, score=0.0, reasons=["fake-clean"],
                              factors={"valid_pe": True})

        def _emu_isolated(self, blob: bytes, mode: str, options: dict, timeout: float,
                          **_kwargs) -> dict:
            self.hvm_calls.append((blob, mode, dict(options), timeout))
            return {"attempted": True, "candidates": [{"kind": "memory-image"}],
                    "_candidates": [SimpleNamespace(data=infected, kind="memory-image", note="oep")]}

    base = HvmBase()
    engine = RealtimeScanEngine(lambda: base, data_dir=tmp_path / "data", hvm_enabled=True, hvm_seconds=0.8)
    # 只替换烛龙实例的 DNA 路径（避免写默认数据目录），其余真实调度/HVM 逻辑不变。
    engine._cobra = CobraEngine(dna_path=tmp_path / "data" / "cobra" / "dna.json")
    result = engine.scan_bytes(disk_pe, label="packed.exe", detached=True)
    assert base.hvm_calls, "实时扫描必须把 HVM runner 交给烛龙"
    blob, mode, options, timeout = base.hvm_calls[0]
    assert blob == disk_pe and mode == "vm" and options["seconds"] == 0.8
    hvm = (result.cobra or {}).get("cores", {}).get("hvm", {})
    assert hvm.get("attempted") is True and hvm.get("candidate_count") == 1
    dna = (result.cobra or {}).get("cores", {}).get("dna", {})
    assert dna.get("candidate_infections"), "HVM 内存候选里的感染 PE 必须被复核出来"
    assert result.verdict is Verdict.MALICIOUS and result.score >= 0.9
    rt = result.factors.get("realtime") or {}
    assert rt.get("hvm_attempted") is True and rt.get("hvm_candidates") == 1
    assert engine.status()["hvm_runs"] == 1


def test_realtime_wrapper_keeps_base_malicious_and_existing_cobra() -> None:
    base = FakeMaliciousEngine()
    engine = RealtimeScanEngine(lambda: base, hvm_enabled=False)
    data = b"not-a-pe-" + b"A" * 256
    result = engine.scan_bytes(data, label="x.bin", detached=True)
    assert result.verdict is Verdict.MALICIOUS and result.score == 0.95
    assert not result.detection and "cobra" not in result.engines


# ---------------------------------------------------------------- Guard 集成
def _guard_config(tmp_path: Path, watch: Path, **extra: Any) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "file": True, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False, "hardening": "off",
        "self_protection": False, "dirs": [str(watch)], "mode": "protect",
        "baseline_scan": False,
    }
    cfg.update(extra)
    return cfg


def test_guard_auto_repairs_infected_pe_in_place(tmp_path: Path) -> None:
    sample = _need_sample()
    watch = tmp_path / "watch"
    watch.mkdir()
    original = sample.read_bytes()
    original_sha = hashlib.sha256(original).hexdigest()
    dst = watch / SAMPLE_NAME
    guard = Guard(_guard_config(tmp_path, watch), engine_factory=FakeCleanEngine,
                  data_dir=tmp_path / "data")
    assert guard.start()["ok"]
    try:
        dst.write_bytes(original)
        event = wait_for(lambda: next((e for e in guard.events(200)
                                       if _same_path(e.get("path"), dst)
                                       and e.get("action") in ("repaired", "quarantined", "failed")), None))
        assert event is not None, guard.events(20)
        assert event["action"] == "repaired", event
        assert event.get("repair", {}).get("applied") is True
        assert event.get("repair", {}).get("backup_quarantined") is True
        assert (event.get("realtime") or {}).get("fast_path") == "pe_infection"
        repaired = dst.read_bytes()
        assert hashlib.sha256(repaired).hexdigest() != original_sha
        assert inspect_pe_infection(repaired).get("detected") is False
        # 原件完整加密备份在隔离区，可解密还原
        assert guard.quarantine.read_bytes(original_sha) == original
        status = guard.status()
        assert status["counts"]["repaired"] == 1 and status["counts"]["quarantined"] == 0
        rt = status["realtime_scan"]
        assert rt["enabled"] is True and rt["hvm_enabled"] is True and rt["auto_repair"] is True
        assert rt["engine"]["fast_path_hits"] >= 1 and rt["engine"]["scans"] >= 1
        assert status["performance"]["pending_external"] == 0
    finally:
        guard.stop()


def test_guard_realtime_repair_disabled_quarantines_instead(tmp_path: Path) -> None:
    sample = _need_sample()
    watch = tmp_path / "watch"
    watch.mkdir()
    dst = watch / SAMPLE_NAME
    guard = Guard(_guard_config(tmp_path, watch, realtime_repair=False),
                  engine_factory=FakeCleanEngine, data_dir=tmp_path / "data")
    assert guard.start()["ok"]
    try:
        dst.write_bytes(sample.read_bytes())
        event = wait_for(lambda: next((e for e in guard.events(200)
                                       if _same_path(e.get("path"), dst)
                                       and e.get("action") in ("repaired", "quarantined", "failed")), None))
        assert event is not None and event["action"] == "quarantined", event
        assert not dst.exists()
        assert guard.status()["counts"]["repaired"] == 0
        assert guard.status()["realtime_scan"]["auto_repair"] is False
    finally:
        guard.stop()


def test_guard_realtime_scan_disabled_does_not_use_cobra_fast_path(tmp_path: Path) -> None:
    sample = _need_sample()
    watch = tmp_path / "watch"
    watch.mkdir()
    dst = watch / SAMPLE_NAME
    guard = Guard(_guard_config(tmp_path, watch, realtime_scan=False),
                  engine_factory=FakeCleanEngine, data_dir=tmp_path / "data")
    assert guard.start()["ok"]
    try:
        dst.write_bytes(sample.read_bytes())
        assert wait_for(lambda: guard.status()["counts"]["scanned"] >= 1) is not None
        time.sleep(0.4)
        assert dst.exists() and inspect_pe_infection(dst.read_bytes()).get("detected") is True
        assert guard.status()["counts"]["repaired"] == 0
        assert guard.status()["realtime_scan"]["enabled"] is False
    finally:
        guard.stop()


def test_action_options_put_repair_first_only_when_allowed() -> None:
    from dreamav.cobra.pe_infection import inspect_pe_infection

    sample = _need_sample()
    info = inspect_pe_infection(sample.read_bytes())
    result = ScanResult(path=str(sample), sha256="a" * 64, size=sample.stat().st_size,
                        verdict=Verdict.MALICIOUS, score=0.97, cobra={
                            "engine": "cobra",
                            "repair": {"available": bool(info.get("cleanable")),
                                       "strategy": "repair-pe-infection"},
                        })
    assert Guard._repair_available(result) is True
    assert Guard._repair_available(result, enabled=False) is False
    options = Guard._action_options("file", result, repair_allowed=True)
    assert options[0]["action"] == "repair"
    assert [item["action"] for item in options[1:]] == ["quarantine", "allow"]
    plain = Guard._action_options("file", result, repair_allowed=False)
    assert plain[0]["action"] == "quarantine" and all(item["action"] != "repair" for item in plain)
    assert Guard._action_options("autostart")[0]["action"] == "remove"


def test_wesp_external_file_waits_for_stability_then_quarantines(tmp_path: Path) -> None:
    watch = tmp_path / "watch"
    watch.mkdir()
    drop = tmp_path / "Downloads"  # 模拟用户下载目录（不在 Guard dirs 中）
    drop.mkdir()
    target = drop / "dropper.exe"
    guard = Guard(_guard_config(tmp_path, watch), engine_factory=FakeMaliciousEngine,
                  data_dir=tmp_path / "data")
    assert guard.start()["ok"]
    try:
        target.write_bytes(b"MZ" + b"A" * 2048)
        assert guard.scan_external_file(str(target), "wesp") is True
        time.sleep(0.12)
        target.write_bytes(b"MZ" + b"B" * 4096)  # 仍在写入：必须继续等待静默
        assert guard.status()["counts"]["scanned"] == 0, "写入尚未稳定就被提前扫描"
        events = wait_for(lambda: [e for e in guard.events(200) if _same_path(e.get("path"), target)
                                   and e.get("action") in ("quarantined", "failed", "allowed")])
        assert events and events[-1]["action"] == "quarantined"
        assert not target.exists()
        # 扩展名不在 WESP 落地关注列表中的文件不会被纳入实时处置
        other_file = tmp_path / "Downloads" / "note.txt"
        other_file.write_bytes(b"hello")
        assert guard.scan_external_file(str(other_file), "wesp") is False
    finally:
        guard.stop()


def test_repair_infected_file_refuses_changed_file(tmp_path: Path) -> None:
    sample = _need_sample()
    data = sample.read_bytes()
    target = tmp_path / SAMPLE_NAME
    target.write_bytes(data)
    from dreamav.scan.quarantine import Quarantine

    quarantine = Quarantine(tmp_path / "qdata")
    stale = ScanResult(path=str(target), sha256="0" * 64, size=len(data),
                       verdict=Verdict.MALICIOUS, score=0.97, reasons=["test"])
    status, detail, info = repair_infected_file(quarantine, target, stale, max_bytes=16 * 1024 * 1024)
    assert status == "failed" and info.get("applied") is False
    assert target.read_bytes() == data, "校验失败时不得覆盖原文件"
    assert "内容已变化" in detail or "未改动原文件" in detail
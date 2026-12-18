"""主动防御（R3）回归：命令解析、文件落地事件、进程事件、protect 处置。

用假引擎保证测试快且不依赖模型；真实引擎路径由 CLI / 界面冒烟覆盖。
"""
from __future__ import annotations

import hashlib
import subprocess
import sys
import time
from pathlib import Path

from dreamav.guard import Guard, parse_autostart_command
from dreamav.scan.verdict import ScanResult, Verdict


class FakeEngine:
    def __init__(self, verdict: Verdict = Verdict.MALICIOUS) -> None:
        self.verdict = verdict
        self.scanned: list[str] = []

    def scan_file(self, path: str | Path) -> ScanResult:
        return self.scan_bytes(Path(path).read_bytes(), label=str(path), detached=False)

    def scan_bytes(self, data: bytes, *, label: str, detached: bool) -> ScanResult:
        self.scanned.append(label)
        return ScanResult(
            path=label, sha256=hashlib.sha256(data).hexdigest(), size=len(data),
            verdict=self.verdict, score=0.95 if self.verdict is Verdict.MALICIOUS else 0.01,
            reasons=["fake engine"],
        )


def _wait(predicate, timeout: float = 20.0, interval: float = 0.2):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return None


def test_parse_autostart_command() -> None:
    assert parse_autostart_command(r'"C:\Windows\notepad.exe" /a') == r"C:\Windows\notepad.exe"
    assert parse_autostart_command(r"C:\Windows\notepad.exe") == r"C:\Windows\notepad.exe"
    assert parse_autostart_command(r"rundll32.exe foo.dll,Start") == "rundll32.exe"
    expanded = parse_autostart_command(r"%TEMP%\a.exe --x")
    assert expanded.endswith("a.exe") and "%TEMP%" not in expanded


def test_internal_emulation_temp_files_are_not_scanned(tmp_path: Path) -> None:
    g = Guard({"file": True, "autostart": False, "process": False,
               "dirs": [], "interval": 60},
              data_dir=tmp_path / "data")
    assert g._is_scan_ignored(str(tmp_path / "dreamav-emu-1jk4fmdf.bin"))
    assert g._is_scan_ignored(str(tmp_path / "dreamav-receptor-abc.tmp"))
    assert g._is_scan_ignored(str(tmp_path / "dreamav-enzyme" / "inner.bin"))
    assert g._is_scan_ignored(str(tmp_path / "dreamav-installer-x" / "inner.bin"))
    assert not g._is_scan_ignored(str(tmp_path / "payload.bin"))


def test_file_guard_emits_event(tmp_path: Path) -> None:
    g = Guard({"file": True, "autostart": False, "process": False,
               "dirs": [str(tmp_path)], "interval": 0.3,
               "hardening": "off", "self_protection": False, "baseline_scan": False},
              engine_factory=lambda: FakeEngine(), data_dir=tmp_path / "data")
    g.start()
    try:
        sample = tmp_path / "drop.exe"
        sample.write_bytes(b"MZ" + b"\x00" * 100)
        event = _wait(lambda: next((e for e in g.events(50)
                                    if e["kind"] == "file" and e["path"].endswith("drop.exe")), None))
        assert event is not None, g.events(50)
        assert event["verdict"] == "malicious"
        assert event["action"] == "observed"  # monitor 模式不处置
        assert sample.exists()
    finally:
        g.stop()


def test_protect_mode_quarantines(tmp_path: Path) -> None:
    g = Guard({"file": True, "autostart": False, "process": False,
               "dirs": [str(tmp_path / "drop")], "interval": 0.3, "mode": "protect",
               "hardening": "off", "self_protection": False, "baseline_scan": False},
              engine_factory=lambda: FakeEngine(), data_dir=tmp_path / "data")
    (tmp_path / "drop").mkdir()
    g.start()
    try:
        sample = tmp_path / "drop" / "evil.exe"
        sample.write_bytes(b"MZ" + b"\x00" * 100)
        event = _wait(lambda: next((e for e in g.events(50)
                                    if e["kind"] == "file" and e["action"] == "quarantined"), None))
        assert event is not None, g.events(50)
        assert not sample.exists(), "protect 模式应把恶意文件移入隔离区"
        assert (tmp_path / "data" / "quarantine").exists()
    finally:
        g.stop()


def test_process_guard_sees_new_process() -> None:
    g = Guard({"file": False, "autostart": False, "process": True,
               "dirs": [], "interval": 0.3,
               "hardening": "off", "self_protection": False, "baseline_scan": False},
              engine_factory=lambda: FakeEngine(Verdict.CLEAN))
    g.start()
    try:
        time.sleep(0.4)  # 让监控线程进入轮询（进程基线已在 start() 里抓）
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(3)"])
        try:
            event = _wait(lambda: next((e for e in g.events(200)
                                        if e["kind"] == "process" and e.get("pid") == child.pid), None),
                          timeout=20)
            assert event is not None, [e for e in g.events(200) if e["kind"] == "process"][:5]
            assert event["action"] == "observed"
        finally:
            child.kill()
    finally:
        g.stop()

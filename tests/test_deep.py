"""本地深入分析（沙箱式）结构回归：真的跑一次模拟，检查字段与诚实标注。"""
from __future__ import annotations

from pathlib import Path

import pytest

from dreamav.scan import deep

ROOT = Path(__file__).resolve().parent.parent


def _sample() -> Path | None:
    root = ROOT / "data" / "raw" / "wave7"
    if not root.exists():
        return None
    for candidate in sorted(root.rglob("*.exe")):
        try:
            if candidate.is_file() and candidate.stat().st_size < 2 * 1024 * 1024:
                return candidate
        except OSError:
            continue
    return None


def test_deep_analyze_structure() -> None:
    sample = _sample()
    if sample is None:
        pytest.skip("没有可用的样本文件")
    report = deep.analyze_file(sample, seconds=2.0, extra_budget={"max_insns": 2_000_000})
    assert report["ok"], report.get("error")
    assert len(report["sha256"]) == 64
    assert report["size"] > 0
    assert report["static"]["pe"]["available"] is True, report["static"]["pe"]
    assert report["limitations"], "必须带限制说明"
    behavior = report["behavior"]
    assert "emulated" in behavior
    assert behavior.get("error") or "stopped_reason" in behavior
    iocs = report["static"]["iocs"]
    assert "note" in iocs, "IOC 必须标注抽样口径"


def test_deep_rejects_missing_file(tmp_path: Path) -> None:
    report = deep.analyze_file(tmp_path / "not-there.bin")
    assert report["ok"] is False
    assert "不存在" in report["error"]


def test_receptor_worker_is_per_file_not_global_skip(tmp_path: Path) -> None:
    import os
    import platform

    if platform.system() != "Windows":
        pytest.skip("Receptor 只在 Windows PE 上测试")
    sample = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "notepad.exe"
    if not sample.is_file():
        pytest.skip("notepad.exe 不存在")
    first = deep.run_receptor_worker(sample, 2.0, timeout=20)
    second = deep.run_receptor_worker(sample, 2.0, timeout=20)
    assert "本次会话不再重试" not in str(first.get("error", ""))
    assert "本次会话不再重试" not in str(second.get("error", ""))
    assert first.get("emulated") or "error" in first
    assert second.get("emulated") or "error" in second


def test_receptor_preflight_rejects_non_pe(tmp_path: Path) -> None:
    p = tmp_path / "not-pe.bin"
    p.write_bytes(b"not a PE file" * 10)
    reason = deep._receptor_preflight(p)
    assert reason and "PE" in reason

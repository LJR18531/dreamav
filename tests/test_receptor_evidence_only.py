"""云镜（Receptor）默认只作证据、不单独抬分 的回归测试。

背景：旧的抬分分支 ``r_score >= 0.6 且 CLEAN → SUSPICIOUS`` 会让“强壳 + 入口点
一小段初始化代码（动态解析 API / 分配可执行内存 / CreateProcess / socket…）”
直接把 CLEAN 抬成可疑——实测普通软件也会被抬，等于“扫什么都涨可疑”。
现在默认 ``receptor.raise_verdict=false``：只记录行为证据与 engines["receptor"]，
判定/分数不动；显式打开 ``receptor.raise_verdict=true`` 才恢复旧行为。
"""
from __future__ import annotations

from pathlib import Path

import pytest

from dreamav.config import Config
from dreamav.scan.verdict import Verdict

NOTEPAD = Path(r"C:\Windows\System32\notepad.exe")


class _FakeReceptorResult:
    score = 0.93

    def to_dict(self) -> dict:
        return {
            "score": 0.93,
            "active_categories": ["packing_evasion", "execution"],
            "error": None,
        }


def _make_engine(raise_verdict: bool):
    from dreamav.scan.engine import ScanEngine

    cfg = Config()
    cfg.set("cache.enabled", False)
    cfg.set("receptor.isolate", False)
    cfg.set("receptor.raise_verdict", raise_verdict)
    engine = ScanEngine(cfg, engines=["packers", "receptor"])
    # 不走真实 PEiD：直接给一个强壳名，让 Receptor 门控（is_strong）放行
    engine._detect_packer = lambda data, factors: {"name": "VMProtect", "source": "test"}
    return engine


@pytest.mark.skipif(not NOTEPAD.exists(), reason="需要 Windows 系统文件")
def test_receptor_is_evidence_only_by_default(monkeypatch) -> None:
    import dreamav.scan.receptor as receptor_mod

    monkeypatch.setattr(receptor_mod, "analyze", lambda data, **kw: _FakeReceptorResult())
    engine = _make_engine(raise_verdict=False)

    res = engine.scan_file(NOTEPAD)

    assert res.verdict is Verdict.CLEAN
    assert res.score == 0.0
    assert res.engines.get("receptor") == pytest.approx(0.93)
    assert any("仅作证据" in str(r) and "不单独改变判定" in str(r) for r in res.reasons)
    assert not any("抬到可疑" in str(r) for r in res.reasons)


@pytest.mark.skipif(not NOTEPAD.exists(), reason="需要 Windows 系统文件")
def test_receptor_legacy_lift_needs_explicit_opt_in(monkeypatch) -> None:
    import dreamav.scan.receptor as receptor_mod

    monkeypatch.setattr(receptor_mod, "analyze", lambda data, **kw: _FakeReceptorResult())
    engine = _make_engine(raise_verdict=True)

    res = engine.scan_file(NOTEPAD)

    assert res.verdict is Verdict.SUSPICIOUS
    assert res.score >= 0.35
    assert any("抬到可疑" in str(r) for r in res.reasons)


def test_config_default_is_evidence_only() -> None:
    cfg = Config()
    assert cfg.get("receptor.raise_verdict") is False
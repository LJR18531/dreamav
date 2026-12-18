"""停止语义：引擎预热还没加载完，不能把「停止」判成失败。

真实故障：忙机器上跑 `dreamav guard --duration 1`，模型加载超过 2 秒停等窗口，
stop() 返回「尚未停止：guard-warmup」，CLI 退出码 1（全量测试并发跑时必现）。
预热是可选优化（daemon 线程，进程退出即结束），监控/扫描服务此时已经停了。
"""
from __future__ import annotations

import time
from pathlib import Path

from dreamav.guard import Guard
from dreamav.scan.verdict import ScanResult, Verdict


class _FakeEngine:
    def scan_file(self, path: str) -> ScanResult:
        return ScanResult(path=str(path), sha256="0" * 64, size=1, verdict=Verdict.CLEAN,
                          score=0.0, engines={}, reasons=[])

    def scan_bytes(self, data: bytes, label: str | None = None, **kwargs) -> ScanResult:
        return self.scan_file(label or "x")


def test_stop_succeeds_while_warmup_still_loading(tmp_path: Path) -> None:
    def slow_factory():
        time.sleep(3.0)  # 模拟忙机器上的 tree/CNN 加载
        return _FakeEngine()

    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False, "hardening": "off",
        "self_protection": False, "dirs": [str(tmp_path)], "mode": "monitor",
        "baseline_scan": False,
    }, engine_factory=slow_factory, data_dir=tmp_path / "data")
    started = guard.start()
    assert started["ok"], started
    time.sleep(0.2)
    stopped = guard.stop()
    assert stopped["ok"] is True, stopped
    assert not stopped.get("error")

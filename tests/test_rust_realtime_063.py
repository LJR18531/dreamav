"""0.63.0 实时热路径回归：目录固定免重复校验与 watcher 空文件计数。"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from dreamav import rust_core
from dreamav.guard import scanner as scanner_mod
from dreamav.guard import winapi
from dreamav.guard.scanner import ScanService, ScanTask
from dreamav.scan.verdict import ScanResult, Verdict


@pytest.mark.skipif(os.name != "nt", reason="Windows 句柄/目录固定")
def test_large_snapshot_fast_scan_pins_once_and_holds_handles(tmp_path: Path, monkeypatch):
    assert rust_core.available(), rust_core.load_error()
    target = tmp_path / "big.bin"
    target.write_bytes(b"1234" * (1024 * 1024))
    other = tmp_path / "other.bin"
    other.write_bytes(b"other")
    root_identity = winapi.directory_identity(tmp_path)

    real_pinned_parent = scanner_mod.pinned_parent
    calls = {"pinned_parent": 0}

    def counting_pinned_parent(*args, **kwargs):
        calls["pinned_parent"] += 1
        return real_pinned_parent(*args, **kwargs)

    monkeypatch.setattr(scanner_mod, "pinned_parent", counting_pinned_parent)

    class HandleEngine:
        fast_scan_threshold = 1024

        def __init__(self) -> None:
            self.blocked: list[str] = []

        def fast_scan_file(self, path, *, handle=None, size=None):
            assert handle and size == target.stat().st_size
            # 扫描期间父目录与文件句柄仍被持有，替换/重命名必须被 Windows 拒绝。
            for label, action in (
                ("replace", lambda: os.replace(other, target)),
                ("rename_file", lambda: os.rename(target, tmp_path / "moved.bin")),
                ("rename_parent", lambda: os.rename(tmp_path, tmp_path.parent / "moved-root")),
            ):
                try:
                    action()
                except OSError:
                    self.blocked.append(label)
                else:
                    raise AssertionError(f"句柄持有期间不应允许 {label}")
            return ScanResult(str(path), "a" * 64, int(size), Verdict.CLEAN, 0.0,
                              reasons=["Rust 句柄快扫"])

        def scan_bytes(self, *_args, **_kwargs):
            raise AssertionError("大文件不应读入 Python bytes")

    engine = HandleEngine()
    delivered = []
    service = ScanService(lambda: engine, lambda task, result: delivered.append((task, result)))
    service._engine = engine
    service._engine_ready = True
    task = ScanTask(
        priority=3, seq=1, path=str(target), kind="file", generation=1,
        extra={"watch_root": str(tmp_path), "root_identity": root_identity},
    )
    service._process(task)
    assert calls["pinned_parent"] == 1, "大文件快扫期间句柄已固定，不应再按路径重开父目录"
    assert sorted(engine.blocked) == ["rename_file", "rename_parent", "replace"]
    assert len(delivered) == 1 and delivered[0][1].verdict is Verdict.CLEAN
    # 扫描返回后句柄关闭，文件可正常重命名。
    moved = tmp_path / "after.bin"
    os.rename(target, moved)
    assert moved.exists()

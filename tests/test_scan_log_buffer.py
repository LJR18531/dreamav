"""扫描明细日志的缓冲写入与缓存命中热路径回归。

不加载模型：直接验证 ``_cached_result`` 的字符串快路径、日志批次落盘、
体积上限停写、句柄异常隔离，以及一次小规模扫描的端到端日志内容。
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from dreamav.gui_web import api as api_mod
from dreamav.scan.verdict import ScanResult, Verdict


def _cached(path: str, size: int = 12) -> ScanResult:
    return api_mod._cached_result(path, size, {"score": 0.02, "sha256": "a" * 64})


def _attach_log(api: api_mod.WebApi, path: Path, handle) -> None:
    api._scan_log = handle
    api._scan_log_path = path
    api._scan_log_buf = []
    api._scan_log_chars = 0
    api._scan_log_bytes = 0


def test_cached_result_accepts_str_without_path_roundtrip() -> None:
    path_text = r"C:\data\中文目录\a.bin"
    from_str = _cached(path_text)
    from_path = api_mod._cached_result(Path(path_text), 12, {"score": 0.02, "sha256": "a" * 64})
    assert from_str.path == path_text == from_path.path
    assert from_str.cached is True and from_path.cached is True
    assert from_str.verdict is Verdict.CLEAN
    assert from_str.reasons == [api_mod._CACHED_INDEX_REASON]


def test_scan_log_buffers_and_flushes_on_close(tmp_path: Path) -> None:
    path = tmp_path / "scan.jsonl"
    handle = open(path, "w", encoding="utf-8", newline="")
    api = api_mod.WebApi()
    _attach_log(api, path, handle)

    quoted = _cached('C:\\tmp\\中文"x".bin', 15)
    api._scan_log_write(quoted, cached=True)
    assert path.read_text(encoding="utf-8") == ""
    assert len(api._scan_log_buf) == 1

    odd = ScanResult(
        path=r"C:\te" + "st\\line\n.txt",
        sha256="",
        size=0,
        verdict=Verdict.SUSPICIOUS,
        score=0.5,
        reasons=['a"b', "中文", "third", "fourth", "fifth"],
    )
    api._scan_log_write(odd, cached=False)
    api._close_scan_log()
    assert api._scan_log is None and api._scan_log_buf == []

    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 2
    first, second = rows
    assert set(first) == {"ts", "path", "verdict", "score", "sha256", "size", "cached", "reasons"}
    assert first["path"] == 'C:\\tmp\\中文"x".bin'
    assert first["verdict"] == "clean" and first["cached"] is True
    assert first["score"] == 0.02 and first["size"] == 15
    assert first["sha256"] == "a" * 64
    assert first["reasons"] == [api_mod._CACHED_INDEX_REASON]
    assert isinstance(first["ts"], (int, float))

    assert second["path"] == odd.path
    assert second["verdict"] == "suspicious" and second["cached"] is False
    assert second["score"] == 0.5 and second["size"] == 0
    assert second["reasons"] == odd.reasons[:4]


def test_scan_log_auto_flushes_every_batch(tmp_path: Path) -> None:
    path = tmp_path / "batch.jsonl"
    handle = open(path, "w", encoding="utf-8", newline="")
    api = api_mod.WebApi()
    _attach_log(api, path, handle)

    for index in range(api_mod._SCAN_LOG_BATCH_LINES - 1):
        api._scan_log_write(_cached(rf"C:\tmp\f{index}.bin"), cached=True)
    assert len(api._scan_log_buf) == api_mod._SCAN_LOG_BATCH_LINES - 1
    assert api._scan_log_bytes == 0

    api._scan_log_write(_cached(r"C:\tmp\last.bin"), cached=True)
    assert api._scan_log_buf == []
    assert api._scan_log_bytes > 0
    api._close_scan_log()
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == api_mod._SCAN_LOG_BATCH_LINES


def test_scan_log_size_limit_stops_writing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "limit.jsonl"
    handle = open(path, "w", encoding="utf-8", newline="")
    api = api_mod.WebApi()
    _attach_log(api, path, handle)
    monkeypatch.setattr(api_mod, "_SCAN_LOG_LIMIT_BYTES", 10)

    api._scan_log_write(_cached(r"C:\tmp\limit.bin"), cached=True)
    api._scan_log_flush()
    assert api._scan_log is None
    assert handle.closed
    assert path.read_text(encoding="utf-8") == ""
    # 停止后继续写入不应抛异常，也不应重新启用日志。
    api._scan_log_write(_cached(r"C:\tmp\after.bin"), cached=True)
    api._close_scan_log()
    assert path.read_text(encoding="utf-8") == ""


def test_scan_log_write_failure_only_disables_log() -> None:
    class BrokenHandle:
        def __init__(self) -> None:
            self.closed = False

        def write(self, chunk: str) -> None:
            raise OSError("disk full")

        def close(self) -> None:
            self.closed = True

    api = api_mod.WebApi()
    handle = BrokenHandle()
    api._scan_log = handle
    api._scan_log_buf = []
    api._scan_log_chars = 0
    api._scan_log_bytes = 0
    api._scan_log_write(_cached(r"C:\tmp\broken.bin"), cached=True)
    api._scan_log_flush()  # 不抛异常，只停写并关闭句柄
    assert api._scan_log is None
    assert handle.closed is True
    assert api._scan_log_buf == []


class _FakeEngine:
    def __init__(self, *args, **kwargs) -> None:
        self.enzyme = None

    def describe(self) -> dict:
        return {"engines": [], "engine_selection": {}, "engine_summary": ""}

    def walk(self, root, recursive: bool | None = None):
        base = Path(root)
        if base.is_file():
            yield base
            return
        for path in sorted(base.iterdir()):
            if path.is_file():
                yield path
            elif recursive and path.is_dir():
                yield from self.walk(path, recursive=True)

    def scan_file(self, path) -> ScanResult:
        p = Path(path)
        return ScanResult(
            path=str(p), sha256="b" * 64, size=p.stat().st_size,
            verdict=Verdict.CLEAN, score=0.01, reasons=["fake engine"],
        )


def test_scan_end_flushes_log_and_resets_buffer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    for name in ("a.bin", "b.bin", "c.txt"):
        (root / name).write_bytes(b"x")
    log_path = tmp_path / "gui_scan_test.jsonl"
    handle = open(log_path, "w", encoding="utf-8", newline="")

    monkeypatch.setattr(api_mod, "ScanEngine", _FakeEngine)
    api = api_mod.WebApi()
    monkeypatch.setattr(api, "_record_scan_history", lambda *a, **k: None)
    monkeypatch.setattr(api, "_open_scan_log", lambda: (handle, log_path))
    started = api.start_scan({
        "mode": "custom", "targets": [str(root)],
        "options": {"profile": "ultra", "engines": ["tree"], "show_all": False},
    })
    assert started["ok"] is True, started
    deadline = time.time() + 15
    while api._progress.get("running") or (api._thread and api._thread.is_alive()):
        assert time.time() < deadline
        time.sleep(0.01)

    assert api._scan_log is None and api._scan_log_buf == []
    rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert sorted(Path(row["path"]).name for row in rows) == ["a.bin", "b.bin", "c.txt"]
    assert all(row["verdict"] == "clean" and row["cached"] is False for row in rows)
    assert all(row["reasons"] == ["fake engine"] for row in rows)

"""扫描流式化 / 强度预设 / 增量索引的回归测试。

不启动真实模型：API 层用假引擎，进程池路径直接替换 ``parallel`` 的内部函数，
这样测试只覆盖本次新增的调度与统计逻辑，不把模型加载时间算进用例。
"""
from __future__ import annotations

import time
import types
from pathlib import Path

import pytest

from dreamav.gui_web import api as api_mod
from dreamav.scan import parallel
from dreamav.scan.index import ScanIndex
from dreamav.scan.verdict import ScanResult, Verdict


class FakeEngine:
    """足够让 API 跑通的最小引擎：不加载模型，按文件名给判决。"""

    def __init__(self, *args, **kwargs):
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
        malicious = "bad" in p.name
        return ScanResult(
            path=str(p), sha256="b" * 64, size=p.stat().st_size,
            verdict=Verdict.MALICIOUS if malicious else Verdict.CLEAN,
            score=0.93 if malicious else 0.01, reasons=["fake engine"],
        )


def _wait_done(api: api_mod.WebApi, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not api._progress.get("running") and api._thread is not None:
            return
        time.sleep(0.02)
    raise AssertionError(f"扫描未在 {timeout}s 内结束: {api._progress}")


@pytest.fixture()
def api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> api_mod.WebApi:
    instance = api_mod.WebApi()
    monkeypatch.setattr(api_mod, "ScanEngine", FakeEngine)
    monkeypatch.setattr(instance, "_open_scan_log", lambda: (None, None))
    return instance


def _make_tree(tmp_path: Path) -> Path:
    root = tmp_path / "scan"
    root.mkdir()
    (root / "bad.exe").write_bytes(b"MZ" + b"\x00" * 32)
    (root / "clean-one.exe").write_bytes(b"MZ" + b"\x00" * 32)
    (root / "clean-two.txt").write_bytes(b"hello")
    return root


def test_api_lists_only_threats_but_counts_everything(api: api_mod.WebApi, tmp_path: Path) -> None:
    root = _make_tree(tmp_path)
    started = api.start_scan({
        "mode": "custom",
        "targets": [str(root)],
        "options": {"profile": "ultra", "engines": ["tree"], "show_all": False},
    })
    assert started["ok"] is True
    _wait_done(api)

    results = [event["payload"] for event in api._events if event.get("type") == "result"]
    assert [Path(item["path"]).name for item in results] == ["bad.exe"]
    done = [event for event in api._events if event.get("type") == "done"]
    assert done, "缺少 done 事件"
    stats = done[0]["stats"]
    assert stats["scanned"] == 3
    assert stats["malicious"] == 1 and stats["clean"] == 2
    assert done[0]["threats"] == 1
    assert done[0]["scanned"] == 3
    assert api._progress["total"] == 0  # 流式扫描不再预先枚举总数


def test_api_show_all_emits_clean_rows(api: api_mod.WebApi, tmp_path: Path) -> None:
    root = _make_tree(tmp_path)
    api.start_scan({
        "mode": "custom",
        "targets": [str(root)],
        "options": {"profile": "ultra", "engines": ["tree"], "show_all": True},
    })
    _wait_done(api)
    results = [Path(event["payload"]["path"]).name
               for event in api._events if event.get("type") == "result"]
    assert sorted(results) == ["bad.exe", "clean-one.exe", "clean-two.txt"]


def test_api_mode_defaults_to_ultra_for_custom(api: api_mod.WebApi, tmp_path: Path) -> None:
    root = _make_tree(tmp_path)
    api.start_scan({"mode": "custom", "targets": [str(root)],
                    "options": {"engines": ["tree"]}})
    _wait_done(api)
    assert api._scan_profile == "ultra"
    assert api._scan_depth == 4


def test_api_quick_mode_defaults_to_fast(api: api_mod.WebApi, tmp_path: Path) -> None:
    root = _make_tree(tmp_path)
    api.start_scan({"mode": "quick", "targets": [str(root)],
                    "options": {"engines": ["tree"]}})
    _wait_done(api)
    assert api._scan_profile == "fast"
    assert api._scan_depth == 0


def test_api_merges_categories_into_targets(api: api_mod.WebApi, tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    sample = tmp_path / "persist.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 16)
    import dreamav.scan.categories as cats

    def fake_resolve(category_id: str, *, force: bool = False) -> dict:
        return {"ok": True, "id": category_id, "label": "测试项目", "available": True,
                "paths": [str(sample)], "count": 1, "note": "fake"}

    monkeypatch.setattr(cats, "resolve", fake_resolve)
    started = api.start_scan({
        "mode": "custom", "targets": [], "categories": ["fake-category"],
        "options": {"profile": "ultra", "engines": ["tree"]},
    })
    assert started["ok"] is True
    _wait_done(api)
    done = [event for event in api._events if event.get("type") == "done"][0]
    assert done["scanned"] == 1
    assert done["categories"][0]["id"] == "fake-category"
    assert done["categories"][0]["label"] == "测试项目"
    assert api._scan_categories[0]["count"] == 1


def test_api_rejects_when_only_category_is_unavailable(api: api_mod.WebApi,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    import dreamav.scan.categories as cats

    monkeypatch.setattr(cats, "category_meta", lambda: [
        {"id": "boot", "label": "引导区", "available": False},
    ])
    started = api.start_scan({
        "mode": "custom", "targets": [], "categories": ["boot"],
        "options": {"profile": "ultra", "engines": ["tree"]},
    })
    assert started["ok"] is False
    assert "暂不可用" in started["error"]


def test_dedupe_targets_drops_nested(tmp_path: Path) -> None:
    root = tmp_path / "root"
    child = root / "child"
    child.mkdir(parents=True)
    kept = api_mod._dedupe_targets([child, root, child / "deep"])
    assert [str(p) for p in kept] == [str(root)]


def test_iter_target_files_has_no_cap(tmp_path: Path) -> None:
    root = tmp_path / "many"
    root.mkdir()
    for index in range(120):
        (root / f"f{index}.bin").write_bytes(b"x")
    engine = FakeEngine()
    files = list(api_mod._iter_target_files(engine, [root]))
    assert len(files) == 120  # 旧实现的 200000 上限不再参与；这里只验证不预先截断


def test_quick_shallow_only_scans_top_level(tmp_path: Path) -> None:
    root = tmp_path / "downloads"
    (root / "sub").mkdir(parents=True)
    (root / "top.exe").write_bytes(b"MZ")
    (root / "sub" / "deep.exe").write_bytes(b"MZ")
    engine = FakeEngine()
    shallow = list(api_mod._iter_target_files(engine, [root], quick_shallow=True))
    deep = list(api_mod._iter_target_files(engine, [root], quick_shallow=False))
    assert {p.name for p in shallow} == {"top.exe"}
    assert {p.name for p in deep} == {"top.exe", "deep.exe"}


# ---------------------------------------------------------------- scan_stream
def test_scan_stream_single_process_is_lazy(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(parallel, "_init_worker", lambda *a, **k: None)
    monkeypatch.setattr(parallel, "_scan_chunk", lambda chunk: [types.SimpleNamespace(path=p) for p in chunk])
    produced: list[str] = []

    def source():
        for index in range(10):
            produced.append(str(index))
            yield str(index)

    total = parallel.scan_stream(
        source(), project_root=".", processes=1, chunk_size=4,
        on_chunk=lambda chunk: seen.append([item.path for item in chunk]),
    )
    assert total == 10
    assert [len(chunk) for chunk in seen] == [4, 4, 2]
    assert produced == [str(i) for i in range(10)]


def test_scan_stream_stops_early(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(parallel, "_init_worker", lambda *a, **k: None)
    monkeypatch.setattr(parallel, "_scan_chunk", lambda chunk: [types.SimpleNamespace(path=p) for p in chunk])
    state = {"n": 0}

    def stop() -> bool:
        state["n"] += 1
        return state["n"] > 2

    total = parallel.scan_stream(
        (str(i) for i in range(100)), project_root=".", processes=1,
        chunk_size=2, stop=stop,
    )
    assert total < 100


# ---------------------------------------------------------------- 增量索引
def test_index_hit_and_miss_on_metadata(tmp_path: Path) -> None:
    index = ScanIndex(tmp_path / "idx.sqlite", "ns-1").open()
    try:
        file = tmp_path / "a.exe"
        file.write_bytes(b"MZ")
        stat = file.stat()
        index.remember(file, stat.st_size, stat.st_mtime_ns, "clean", 0.02, "c" * 64)
        index._flush()
        hit = index.lookup(file, stat.st_size, stat.st_mtime_ns)
        assert hit and hit["verdict"] == "clean"
        assert index.lookup(file, stat.st_size + 1, stat.st_mtime_ns) is None
        assert index.lookup(file, stat.st_size, stat.st_mtime_ns + 1) is None
    finally:
        index.close()


def test_index_never_remembers_malicious(tmp_path: Path) -> None:
    index = ScanIndex(tmp_path / "idx.sqlite", "ns-1").open()
    try:
        file = tmp_path / "b.exe"
        file.write_bytes(b"MZ")
        stat = file.stat()
        index.remember(file, stat.st_size, stat.st_mtime_ns, "malicious", 0.99, "d" * 64)
        index._flush()
        assert index.lookup(file, stat.st_size, stat.st_mtime_ns) is None
    finally:
        index.close()


def test_index_namespace_change_resets(tmp_path: Path) -> None:
    path = tmp_path / "idx.sqlite"
    file = tmp_path / "c.exe"
    file.write_bytes(b"MZ")
    stat = file.stat()

    first = ScanIndex(path, "ns-old").open()
    first.remember(file, stat.st_size, stat.st_mtime_ns, "clean", 0.0, "e" * 64)
    first.close()

    second = ScanIndex(path, "ns-new").open()
    try:
        assert second.lookup(file, stat.st_size, stat.st_mtime_ns) is None
    finally:
        second.close()

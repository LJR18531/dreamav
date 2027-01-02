from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from dreamav.config import PROJECT_ROOT
from dreamav.gui_web import api as api_mod
from dreamav.scan import exclusions
from dreamav.scan.engine import ScanEngine
from dreamav.scan.index import ScanIndex
from dreamav.scan.walker import WalkEntry, iter_files


class _Config:
    def get(self, key, default=None):
        return default


def _bare_engine() -> ScanEngine:
    engine = object.__new__(ScanEngine)
    engine.config = _Config()
    return engine


def test_walker_returns_metadata_without_python_stat_loop(tmp_path: Path) -> None:
    root = tmp_path / "root"
    (root / "a" / "b").mkdir(parents=True)
    one = root / "top.txt"
    two = root / "a" / "b" / "deep.exe"
    one.write_bytes(b"12345")
    two.write_bytes(b"MZ" + b"x" * 10)

    entries = list(iter_files(root))
    by_name = {Path(item.path).name: item for item in entries}
    assert set(by_name) == {"top.txt", "deep.exe"}
    assert isinstance(by_name["top.txt"], WalkEntry)
    assert by_name["top.txt"].size == 5
    assert by_name["top.txt"].mtime_ns == one.stat().st_mtime_ns
    assert by_name["deep.exe"].size == 12


def test_scan_engine_walk_entries_and_paths_agree(tmp_path: Path) -> None:
    root = tmp_path / "root"
    (root / "nested").mkdir(parents=True)
    (root / "one.bin").write_bytes(b"1")
    (root / "nested" / "two.bin").write_bytes(b"22")
    engine = _bare_engine()
    entries = list(engine.walk_entries(root))
    paths = list(engine.walk(root))
    assert {Path(item.path).name for item in entries} == {"one.bin", "two.bin"}
    assert {p.name for p in paths} == {"one.bin", "two.bin"}
    assert all(isinstance(p, Path) for p in paths)


def test_walker_respects_limit_recursion_and_explicit_file(tmp_path: Path) -> None:
    root = tmp_path / "root"
    (root / "sub").mkdir(parents=True)
    top = root / "top.bin"
    deep = root / "sub" / "deep.bin"
    top.write_bytes(b"1")
    deep.write_bytes(b"2" * 100)
    assert {Path(e.path).name for e in iter_files(root, recursive=False)} == {"top.bin"}
    assert {Path(e.path).name for e in iter_files(root)} == {"top.bin", "deep.bin"}
    assert {Path(e.path).name for e in iter_files(root, skip_over_bytes=10)} == {"top.bin"}
    # 显式文件目标兼容旧 walk 语义：不受 skip_over_bytes 影响。
    assert [e.path for e in iter_files(deep, skip_over_bytes=1)] == [str(deep)]
    assert list(iter_files(tmp_path / "missing")) == []


def test_walker_skips_directory_junction_or_symlink(tmp_path: Path) -> None:
    root = tmp_path / "root"
    target = tmp_path / "target"
    root.mkdir()
    target.mkdir()
    (root / "real.txt").write_bytes(b"x")
    (target / "linked.txt").write_bytes(b"y")
    link = root / "junction"
    if os.name == "nt":
        import subprocess as _sp

        proc = _sp.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(target)],
            capture_output=True, text=True,
        )
        if proc.returncode != 0:
            pytest.skip(f"无法创建 junction: {proc.stderr or proc.stdout}")
    else:
        try:
            os.symlink(target, link, target_is_directory=True)
        except OSError as exc:
            pytest.skip(f"无法创建 symlink: {exc}")
    found = {Path(e.path).name for e in iter_files(root)}
    assert found == {"real.txt"}


def test_exclusion_matcher_matches_reference_and_boundary(tmp_path: Path) -> None:
    skip = tmp_path / "skip"
    sibling = tmp_path / "skip-other"
    skip.mkdir()
    sibling.mkdir()
    child = skip / "child.txt"
    other = sibling / "keep.txt"
    child.write_bytes(b"x")
    other.write_bytes(b"x")
    items = [{"path": str(skip)}]
    matcher = exclusions.compile_matcher(items)
    for candidate in (skip, child, other, tmp_path / "missing.txt"):
        assert matcher.matches(candidate) == exclusions.is_excluded(candidate, items)
    assert matcher.matches(child)
    assert not matcher.matches(other)
    # 关键系统目录不能被手工排除文件绕过。
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    assert not exclusions.compile_matcher([{"path": str(system32)}]).matches(system32)


def test_target_entries_use_walk_entries_and_fallback(tmp_path: Path) -> None:
    class EntryEngine:
        def walk_entries(self, root, recursive=True):
            yield WalkEntry(str(root / "ghost.bin"), 7, 123456789)

        def walk(self, root, recursive=True):
            raise AssertionError("有 walk_entries 时不应走旧 walk")

    out = list(api_mod._iter_target_entries(EntryEngine(), [tmp_path]))
    assert out == [WalkEntry(str(tmp_path / "ghost.bin"), 7, 123456789)]

    class PathEngine:
        def walk(self, root, recursive=True):
            yield Path(root) / "one.txt"

    file = tmp_path / "one.txt"
    file.write_bytes(b"abc")
    fallback = list(api_mod._iter_target_entries(PathEngine(), [tmp_path]))
    assert len(fallback) == 1
    assert fallback[0].path == str(file)
    assert fallback[0].size == 3
    assert fallback[0].mtime_ns == file.stat().st_mtime_ns


def test_index_batch_lookup_hits_misses_and_counter(tmp_path: Path) -> None:
    index = ScanIndex(tmp_path / "idx.sqlite", "batch-ns").open()
    try:
        files = []
        for name in ("a.bin", "b.bin", "c.bin"):
            p = tmp_path / name
            p.write_bytes(b"MZ")
            st = p.stat()
            files.append((p, st.st_size, st.st_mtime_ns))
            if name != "c.bin":
                index.remember(p, st.st_size, st.st_mtime_ns, "clean", 0.01, name * 8)
        index._flush()
        entries = [
            (files[0][0], files[0][1], files[0][2]),
            (files[1][0], files[1][1] + 1, files[1][2]),  # size mismatch
            (files[2][0], files[2][1], files[2][2]),       # not in index
        ]
        hits = index.lookup_batch(entries)
        assert hits[0] and hits[0]["verdict"] == "clean" and hits[0]["sha256"] == "a.bin" * 8
        assert hits[1] is None
        assert hits[2] is None
        assert index.hits == 1 and index.misses == 2
        assert index.lookup_batch([]) == []
    finally:
        index.close()


def test_api_reuses_engine_for_identical_scan_and_invalidates_on_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[dict] = []

    class CountingEngine:
        def __init__(self, *args, **kwargs):
            created.append(kwargs)
            self.enzyme = None

        def describe(self):
            return {"engines": []}

        def walk_entries(self, root, recursive=True):
            yield WalkEntry(str(Path(root) / "clean.bin"), 2, 1)

        def scan_file(self, path):
            from dreamav.scan.verdict import ScanResult, Verdict

            return ScanResult(
                path=str(path), sha256="a" * 64, size=2,
                verdict=Verdict.CLEAN, score=0.01, reasons=[],
            )

    api = api_mod.WebApi()
    api._open_scan_log = lambda: (None, None)
    monkeypatch.setattr(api_mod, "ScanEngine", CountingEngine)
    root = tmp_path / "target"
    root.mkdir()
    (root / "clean.bin").write_bytes(b"MZ")
    payload = {
        "mode": "custom", "targets": [str(root)],
        "options": {"profile": "ultra", "engines": ["tree"]},
    }
    for _ in range(2):
        assert api.start_scan(payload)["ok"] is True
        deadline = time.time() + 10
        while api._progress.get("running") or (api._thread and api._thread.is_alive()):
            assert time.time() < deadline
            time.sleep(0.01)
    assert len(created) == 1
    changed = {
        "mode": "custom", "targets": [str(root)],
        "options": {"profile": "ultra", "engines": ["tree", "yara"]},
    }
    assert api.start_scan(changed)["ok"] is True
    deadline = time.time() + 10
    while api._progress.get("running") or (api._thread and api._thread.is_alive()):
        assert time.time() < deadline
        time.sleep(0.01)
    assert len(created) == 2


def test_rule_digest_entries_matches_legacy_order_and_namespace_changes(tmp_path: Path) -> None:
    from dreamav.scan import cache

    root = tmp_path / "rules"
    (root / "zeta").mkdir(parents=True)
    (root / "alpha").mkdir()
    one = root / "zeta" / "b.yar"
    two = root / "alpha" / "a.yar"
    three = root / "alpha" / "c.yara"
    one.write_bytes(b"rule b {}")
    two.write_bytes(b"rule a {}")
    three.write_bytes(b"rule c {}")
    legacy = (
        [(f.name, str(f.stat().st_size)) for f in sorted(root.rglob("*.yar"))]
        + [(f.name, str(f.stat().st_size)) for f in sorted(root.rglob("*.yara"))]
    )
    assert cache._rule_digest_entries(root) == legacy
    first = cache.namespace_for(_Config(), rules_dirs=[root])
    with one.open("ab") as handle:
        handle.write(b"\n")
    assert cache.namespace_for(_Config(), rules_dirs=[root]) != first


def test_importing_scan_engine_does_not_import_lightgbm() -> None:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    code = (
        "import sys; "
        f"sys.path.insert(0, {str(PROJECT_ROOT)!r}); "
        "import dreamav.scan.engine; "
        "assert 'lightgbm' not in sys.modules, 'engine import pulled lightgbm'; "
        "print('ok')"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                          timeout=60, env=env)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "ok" in proc.stdout


def test_rust_lgbm_booster_matches_lightgbm_reference() -> None:
    np = pytest.importorskip("numpy")
    from dreamav import rust_core
    from dreamav.models.booster_io import RustBooster, load_booster

    if not rust_core.lgbm_available():
        pytest.skip("当前部署的 Rust 核心尚未包含原生 LightGBM 推理")
    model_path = Path(PROJECT_ROOT) / "data/models/leakfree_v1_tree.txt"
    booster = load_booster(model_path)
    assert isinstance(booster, RustBooster)
    assert booster.num_feature() == 1653
    X = np.stack([
        np.zeros(1653, dtype=np.float32),
        (np.arange(1653, dtype=np.float32) - 826.0) / 100.0,
        np.ones(1653, dtype=np.float32),
    ]).astype(np.float32)
    got = np.asarray(booster.predict(X), dtype=np.float64)
    expected = np.array([0.05609765, 0.52701236, 0.54624845], dtype=np.float64)
    assert np.allclose(got, expected, atol=1e-6, rtol=0.0)
    # SHAP 解释按需回退到原生 LightGBM，接口保持可用。
    contrib = booster.predict(X[:1], pred_contrib=True)
    assert np.asarray(contrib).shape == (1, 1654)

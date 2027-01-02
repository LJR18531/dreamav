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


def _make_junction(link: Path, target: Path) -> None:
    if os.name == "nt":
        proc = subprocess.run(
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


def test_walker_prunes_excluded_subtree_and_counts_reparse(tmp_path: Path) -> None:
    root = tmp_path / "root"
    target = tmp_path / "target"
    (root / "skip" / "deep").mkdir(parents=True)
    target.mkdir()
    (root / "keep.txt").write_bytes(b"k")
    (root / "skip" / "deep" / "hidden.txt").write_bytes(b"h")
    (target / "linked.txt").write_bytes(b"l")
    _make_junction(root / "junction", target)
    matcher = exclusions.compile_matcher([{"path": str(root / "skip")}])
    stats: dict[str, int] = {}
    found = {Path(item.path).name for item in iter_files(root, matcher=matcher, stats=stats)}
    assert found == {"keep.txt"}
    assert stats["reparse_skipped"] == 1
    assert stats["reparse_dirs"] == 1
    assert stats["reparse_files"] == 0


def test_parallel_preload_materializes_temp_file_without_mutating_options(tmp_path: Path) -> None:
    from dreamav.scan import parallel

    raw = {
        "engines": ["tree"],
        "yara_preload": {"files": {"a.yar": [1, 2]}, "manifests": [], "digests": {}},
        "peid_preload": [("UPX", b"\x60\xe8", b"\xff\xff", True)],
    }
    opts, path = parallel._prepare_worker_options(raw)
    assert path and Path(path).is_file()
    try:
        assert "yara_preload" not in opts and "peid_preload" not in opts
        assert opts["preload_file"] == path
        loaded = parallel._load_preload_file(path)
        assert loaded["yara_preload"] == raw["yara_preload"]
        assert loaded["peid_preload"] == raw["peid_preload"]
        assert "yara_preload" in raw and "peid_preload" in raw
    finally:
        parallel._remove_preload_file(path)
    assert not Path(path).exists()
    # 没有预载数据时不创建临时文件。
    plain, none_path = parallel._prepare_worker_options({"engines": ["tree"]})
    assert none_path is None and plain == {"engines": ["tree"]}


def test_yara_preload_skips_rule_tree_scan_and_matches_normal_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dreamav.rules import yara_engine as ye_mod
    from dreamav.rules.yara_engine import YaraEngine

    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "demo_rule.yar").write_text(
        'rule demo_rule { strings: $a = "DREAMAV_PRELOAD_MARKER" condition: $a }',
        encoding="utf-8",
    )
    (rules / "dreamav_pack.json").write_text(
        '{"schema": 1, "name": "demo_pack", "default_severity": "low",'
        ' "rule_severity": {"demo_rule": "high"}}',
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    normal = YaraEngine([rules], cache_dir=cache_dir)
    normal.load()
    preload = normal.export_discovery()
    assert preload and preload["files"]

    monkeypatch.setattr(ye_mod, "scan_rule_tree", lambda *_a, **_k: (_ for _ in ()).throw(
        AssertionError("预载路径不应再次扫描规则树")
    ))
    worker = YaraEngine([rules], cache_dir=cache_dir, preload=preload)
    worker.load()
    assert worker.rule_files == normal.rule_files
    assert worker.cache_key == normal.cache_key
    assert worker.rule_count == normal.rule_count
    assert worker.pack_policies == normal.pack_policies
    assert worker.namespace_severity == normal.namespace_severity
    assert worker.namespace_rule_severity == normal.namespace_rule_severity
    assert worker.rule_digests_by_dir == normal.rule_digests_by_dir
    hits = worker.scan_bytes(b"xx DREAMAV_PRELOAD_MARKER yy")
    assert hits and hits[0].rule == "demo_rule"
    assert hits[0].severity == "high"


def test_peid_name_filter_parse_and_preload_equivalence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dreamav.packers import peid
    from dreamav.packers.peid import PACKER_NAME_PATTERN, PeidMatcher, load_signatures

    db = tmp_path / "userdb.txt"
    db.write_text(
        "[UPX v3]\nsignature = 60 E8 ?? 00\nep_only = true\n\n"
        "[PlainCompiler]\nsignature = 90 90\nep_only = true\n\n"
        "[VMProtect x]\nsignature = 68 00 00 00 00 C3\nep_only = false\n",
        encoding="utf-8",
    )
    every = load_signatures(db)
    filtered = load_signatures(db, name_filter=PACKER_NAME_PATTERN)
    assert [s.name for s in filtered] == [s.name for s in every if PACKER_NAME_PATTERN.search(s.name)]
    assert {s.name for s in filtered} == {"UPX v3", "VMProtect x"}

    direct = PeidMatcher(db_path=db, name_filter=PACKER_NAME_PATTERN)
    preload = direct.export_preload()
    monkeypatch.setattr(peid, "_cached_index", lambda *_a, **_k: (_ for _ in ()).throw(
        AssertionError("预载路径不应重新解析 userdb")
    ))
    worker = PeidMatcher(preload=preload)
    assert [s.name for s in worker.signatures] == [s.name for s in direct.signatures]
    sample = bytes.fromhex("60 E8 12 00 00 00 00") + b"XX" + b"\x68\x00\x00\x00\x00\xc3"
    assert worker.match_at(sample, 0) == direct.match_at(sample, 0)
    assert worker.match_at(sample, 0)[0].name == "UPX v3"
    assert [h.name for h in worker.scan(sample + b"\x00" * 5000)] == [
        h.name for h in direct.scan(sample + b"\x00" * 5000)
    ]


def test_security_log_tail_index_matches_max_across_rotation(tmp_path: Path) -> None:
    from dreamav.report.security_log import (
        SecurityEvent,
        SecurityLog,
        _tail_event_index,
    )

    path = tmp_path / "security.log"
    log = SecurityLog(path, max_bytes=1)
    for i in range(3):
        log.append(SecurityEvent(subject=f"event-\u4e2d{i}"))
    log.flush()
    # 触发轮转：当前文件只剩第 3 条，备份里是前两条；load 必须从两份文件取最大序号。
    log.append(SecurityEvent(subject="event-4"))
    log.flush()
    assert path.exists() and path.with_suffix(".log.1").exists()
    assert _tail_event_index(path) == 4
    assert _tail_event_index(path.with_suffix(".log.1")) == 3
    assert SecurityLog(path).load()._index == 4
    # 空文件/只有坏内容时退回 0。
    broken = tmp_path / "broken.log"
    broken.write_text("not an event\n【abc】broken\n", encoding="utf-8")
    assert _tail_event_index(broken) == 0
    assert _tail_event_index(tmp_path / "missing.log") == 0


def test_openset_load_defers_onnx_session_until_embed() -> None:
    np = pytest.importorskip("numpy")
    model_dir = Path(PROJECT_ROOT) / "data/models/openset/prod"
    if not (model_dir / "encoder.onnx").exists():
        pytest.skip("缺少 openset 模型产物")
    try:
        import onnxruntime  # noqa: F401
    except Exception:
        pytest.skip("当前环境未安装 onnxruntime")
    from dreamav.scan import openset

    gate = openset.load(model_dir)
    assert gate._onnx is None
    assert "按需" in gate.backend_label
    z = gate.embed(np.zeros((1, gate.feature_dim), dtype=np.float32))
    assert z.shape[0] == 1 and z.shape[1] > 0
    assert gate._onnx is not None

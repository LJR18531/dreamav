"""规则树并行扫描、增量索引命名空间与缓存命中键复用的回归测试。"""
from __future__ import annotations

import json
import os
import stat as stat_mod
import time
from pathlib import Path

import pytest

from dreamav.gui_web import api as api_mod
from dreamav.rules import tree_scan as tree_mod
from dreamav.scan import cache as cache_mod
from dreamav.scan import engine as engine_mod
from dreamav.scan.index import ScanIndex
from dreamav.scan.verdict import ScanResult, Verdict


def _legacy_scan(root: Path) -> tuple[dict[str, tuple[int, int]], set[str], list[tuple[str, str]]]:
    files: dict[str, tuple[int, int]] = {}
    manifests: set[str] = set()
    yar: list[tuple[tuple[str, ...], str, str]] = []
    yara: list[tuple[tuple[str, ...], str, str]] = []
    stack = [str(root)]
    while stack:
        directory = stack.pop()
        try:
            iterator = os.scandir(directory)
        except OSError:
            continue
        with iterator:
            for entry in iterator:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if tree_mod._is_reparse(st):
                    continue
                name = entry.name
                if stat_mod.S_ISDIR(st.st_mode):
                    stack.append(entry.path)
                    continue
                if not stat_mod.S_ISREG(st.st_mode):
                    continue
                if name == tree_mod.PACK_MANIFEST_NAME:
                    manifests.add(directory)
                low = name.lower()
                is_yar = low.endswith(".yar")
                if not is_yar and not low.endswith(".yara"):
                    continue
                size = int(st.st_size)
                files[entry.path] = (size, int(st.st_mtime_ns))
                key = tuple(part.lower() for part in Path(entry.path).parts)
                if is_yar:
                    yar.append((key, name, str(size)))
                else:
                    yara.append((key, name, str(size)))
    yar.sort(key=lambda item: item[0])
    yara.sort(key=lambda item: item[0])
    return dict(sorted(files.items())), manifests, [(n, s) for _, n, s in yar + yara]


def test_rule_tree_threaded_scan_matches_sequential(tmp_path: Path) -> None:
    root = tmp_path / "rules"
    (root / "pack_a" / "sub").mkdir(parents=True)
    (root / "pack_b").mkdir(parents=True)
    (root / "pack_a" / "sub" / "z.yar").write_text("rule z {}", encoding="utf-8")
    (root / "pack_a" / "a.yara").write_text("rule a {}", encoding="utf-8")
    (root / "pack_a" / "dreamav_pack.json").write_text("{}", encoding="utf-8")
    (root / "pack_b" / "B.YAR").write_text("rule b {}", encoding="utf-8")
    (root / "pack_b" / "ignore.txt").write_text("x", encoding="utf-8")
    (root / "pack_b" / "dreamav_pack.json").write_text("{}", encoding="utf-8")

    got = tree_mod.scan_rule_tree(root)
    files, manifests, digest = _legacy_scan(root)
    assert got.files == files
    assert got.manifests == manifests
    assert got.digest_entries == digest
    assert sorted(got.files) == sorted(files)


def test_scan_index_lookup_batch_accepts_prepared_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "a.bin"
    path.write_bytes(b"hello")
    st = path.stat()
    idx = ScanIndex(tmp_path / "idx.sqlite", "ns").open()
    idx.remember(str(path), st.st_size, st.st_mtime_ns, "clean", 0.01, "a" * 64)
    idx.close()

    warm = ScanIndex(tmp_path / "idx.sqlite", "ns").open()
    entry = (str(path), st.st_size, st.st_mtime_ns)
    key = ScanIndex.key(str(path))
    monkeypatch.setattr(
        ScanIndex, "key",
        staticmethod(lambda _p: (_ for _ in ()).throw(AssertionError("不应重复归一化"))),
    )
    hits = warm.lookup_batch([entry], keys=[key])
    assert hits and hits[0] is not None and hits[0]["verdict"] == "clean"
    assert hits[0]["score"] == pytest.approx(0.01)
    with pytest.raises(ValueError):
        warm.lookup_batch([entry], keys=[])
    warm.close()


def test_scan_index_namespace_prefers_engine_base(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Engine:
        config = object()

        def base_cache_namespace(self) -> str:
            return "BASE"

    monkeypatch.setattr(
        cache_mod, "namespace_for",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("不应重复计算")),
    )
    assert api_mod._scan_index_namespace(_Engine(), "tree,yara", 0) == (
        "BASE|engines=tree,yara|depth=0"
    )


def test_scan_index_namespace_falls_back_when_engine_lacks_base(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Engine:
        config = object()

    monkeypatch.setattr(cache_mod, "namespace_for", lambda *_a, **_k: "LEGACY")
    assert api_mod._scan_index_namespace(_Engine(), "", 2) == "LEGACY|engines=|depth=2"


def test_base_cache_namespace_caches_and_passes_rule_digests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Cfg:
        tree_model_path = tmp_path / "tree.bin"
        cnn_model_path = tmp_path / "cnn.onnx"
        tree_aux_model_path = None
        models_dir = tmp_path / "models"

        def get(self, key: str, default=None):
            if key == "stack.enabled":
                return False
            if key == "vision.model":
                return None
            return default

    rules_root = tmp_path / "rules"
    calls: list[dict] = []

    def fake_namespace(cfg, models=(), rules_dirs=(), *, rule_entries=None):
        calls.append({
            "models": list(models),
            "rules_dirs": list(rules_dirs),
            "rule_entries": dict(rule_entries or {}),
        })
        return "FULL_NS"

    monkeypatch.setattr(cache_mod, "namespace_for", fake_namespace)
    fake = object.__new__(engine_mod.ScanEngine)
    fake.config = _Cfg()
    fake._cache_namespace_base = None
    fake.yara = type("Y", (), {
        "rule_digests_by_dir": {rules_root: [("a.yar", "10")]},
    })()

    assert engine_mod.ScanEngine.base_cache_namespace(fake) == "FULL_NS"
    assert engine_mod.ScanEngine.base_cache_namespace(fake) == "FULL_NS"
    assert len(calls) == 1
    call = calls[0]
    assert any(str(p).endswith("tree.bin") for p in call["models"])
    assert any(str(p).endswith("cnn.onnx") for p in call["models"])
    expected_key = os.path.normcase(os.path.abspath(os.fspath(rules_root)))
    assert call["rule_entries"] == {expected_key: [("a.yar", "10")]}
    assert len(call["rules_dirs"]) >= 1


class _FakeEngine:
    def __init__(self, *args, **kwargs) -> None:
        self.enzyme = None

    def base_cache_namespace(self) -> str:
        return "KEY_REUSE_TEST_NS"

    def describe(self) -> dict:
        return {"engines": [], "engine_selection": {}, "engine_summary": ""}

    def walk(self, root, recursive: bool | None = None):
        base = Path(root)
        for p in sorted(base.iterdir()):
            if p.is_file():
                yield p

    def scan_file(self, path) -> ScanResult:
        p = Path(path)
        return ScanResult(
            path=str(p), sha256="b" * 64, size=p.stat().st_size,
            verdict=Verdict.CLEAN, score=0.01, reasons=["fake engine"],
        )


def test_cached_scan_normalizes_each_path_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    files = []
    for name in ("a.bin", "b.bin", "c.txt"):
        p = root / name
        p.write_bytes(b"x")
        files.append(p)

    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    monkeypatch.setattr(api_mod, "ScanEngine", _FakeEngine)
    monkeypatch.setattr("dreamav.config.CACHE_DIR", cache_dir)
    idx = ScanIndex(
        cache_dir / "scan_index.sqlite",
        "KEY_REUSE_TEST_NS|engines=tree|depth=0",
    ).open()
    for p in files:
        st = p.stat()
        idx.remember(str(p), st.st_size, st.st_mtime_ns, "clean", 0.01, "a" * 64)
    idx.close()

    log_path = tmp_path / "scan.jsonl"
    handle = open(log_path, "w", encoding="utf-8", newline="")
    api = api_mod.WebApi()
    monkeypatch.setattr(api, "_record_scan_history", lambda *a, **k: None)
    monkeypatch.setattr(api, "_open_scan_log", lambda: (handle, log_path))

    key_calls: list[str] = []
    original_key = ScanIndex.key

    def counting_key(path):
        key_calls.append(os.fspath(path))
        return original_key(path)

    monkeypatch.setattr(ScanIndex, "key", staticmethod(counting_key))
    started = api.start_scan({
        "mode": "custom", "targets": [str(root)],
        "options": {"profile": "fast", "engines": ["tree"], "show_all": False},
    })
    assert started["ok"] is True, started
    deadline = time.time() + 15
    while api._progress.get("running") or (api._thread and api._thread.is_alive()):
        assert time.time() < deadline
        time.sleep(0.01)

    assert len(key_calls) == len(files), key_calls
    rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == len(files)
    assert all(row["cached"] is True for row in rows)

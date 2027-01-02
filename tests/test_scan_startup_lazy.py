"""扫描准备阶段按需初始化回归：情报计数、启动画像正则、kNN 与可选后端导入。"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from dreamav.config import PROJECT_ROOT
from dreamav.intel.store import INTEL_DB, MANIFEST_FILE, IntelStore
from dreamav.rules.hashes import HashFilter


def test_autorun_summary_does_not_compile_regexes(monkeypatch: pytest.MonkeyPatch) -> None:
    if not INTEL_DB.is_file():
        pytest.skip("尚未生成 DreamAV 情报库")
    store = IntelStore(INTEL_DB)
    calls: list[str] = []
    monkeypatch.setattr(
        store, "_wildcard_regex",
        lambda pattern: calls.append(str(pattern)) or None,
    )
    summary = store.autorun_summary()
    assert summary["total"] > 1200
    assert calls == [], "只统计启动项画像时不应编译通配正则"

    # 真正做匹配时才按需编译，并且之后复用结果。
    assert store.lookup_autorun("dreamav-no-such-autorun-xyz") is None
    assert len(calls) >= 1200
    compiled = len(calls)
    assert store.lookup_autorun("dreamav-no-such-autorun-xyz") is None
    assert len(calls) == compiled


def test_scan_counts_reads_manifest_without_full_status(monkeypatch: pytest.MonkeyPatch) -> None:
    if not INTEL_DB.is_file() or not MANIFEST_FILE.is_file():
        pytest.skip("尚未生成 DreamAV 情报库或构建清单")

    def _unexpected_status(self, *args, **kwargs):
        raise AssertionError("引擎启动不应调用 IntelStore.status()")

    monkeypatch.setattr(IntelStore, "status", _unexpected_status)
    store = IntelStore(INTEL_DB)
    counts = store.scan_counts()
    assert counts["fingerprint_white"] > 0
    assert counts["fingerprint_black"] > 0
    assert counts["domains"] > 0
    assert counts["behavior_rules"] > 1000
    assert counts["autorun_profiles"] > 1200


def test_engine_init_skips_intel_summary_and_loads_knn_lazily(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not INTEL_DB.is_file() or not MANIFEST_FILE.is_file():
        pytest.skip("尚未生成 DreamAV 情报库或构建清单")
    from dreamav.config import load_config
    from dreamav.scan import neighbors
    from dreamav.scan.engine import ScanEngine

    def _unexpected_status(self, *args, **kwargs):
        raise AssertionError("引擎启动不应调用 IntelStore.status()")

    class _FakeKnn:
        def describe(self) -> dict[str, object]:
            return {"count": 3, "pca_dim": 2, "explained_variance": 0.9}

    calls: list[int] = []

    def _fake_load_index():
        calls.append(1)
        return _FakeKnn()

    monkeypatch.setattr(IntelStore, "status", _unexpected_status)
    monkeypatch.setattr(neighbors, "load_index", _fake_load_index)
    cfg = load_config()
    cfg.set("cache.enabled", False)
    engine = ScanEngine(cfg, engines=["hashes", "knn"])
    assert calls == [], "构造引擎时不应加载 kNN 索引"
    first = engine.knn
    assert isinstance(first, _FakeKnn)
    assert calls == [1]
    assert engine.knn is first
    assert calls == [1]


def test_hash_filter_from_files_keeps_normalized_sets(tmp_path) -> None:
    black = tmp_path / "black.txt"
    white = tmp_path / "white.txt"
    black.write_text("# comment\n\n" + "A" * 64 + " extra\n", encoding="utf-8")
    white.write_text("B" * 64 + "\n", encoding="utf-8")
    hf = HashFilter.from_files(black, white)
    assert hf.blacklist == {"a" * 64}
    assert hf.whitelist == {"b" * 64}
    assert hf.is_blacklisted("A" * 64)
    assert hf.is_whitelisted("B" * 64)


def test_optional_scan_backends_are_not_imported_eagerly() -> None:
    code = (
        "import sys\n"
        "import dreamav.scan.engine\n"
        "assert 'dreamav.scan.trusted_signers' not in sys.modules\n"
        "import dreamav.features.pe_features\n"
        "assert 'pefile' not in sys.modules\n"
        "import dreamav.scan.trusted_signers as ts\n"
        "assert ts._wintrust is None and ts._kernel32 is None\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(PROJECT_ROOT), env=env,
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr

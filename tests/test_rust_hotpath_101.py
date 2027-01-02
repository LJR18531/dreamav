from __future__ import annotations

import os
from pathlib import Path

import numpy as np
import pytest

from dreamav import rust_core
from dreamav.features import pe_features
from dreamav.features.pe_features import (
    SECTION_FEATURES,
    SECTIONS_MAX,
    PEFeatureExtractor,
    _Builder,
    _ExportSummary,
    _pe_info_view_rust,
    _pe_tables_summary_rust,
)

SYSTEM_PE_CANDIDATES = [
    Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "notepad.exe",
    Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "kernel32.dll",
    Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "advapi32.dll",
    Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "ntdll.dll",
    Path(os.environ.get("SystemRoot", r"C:\Windows")) / "SysWOW64" / "kernel32.dll",
]


def _require_new_abi() -> None:
    assert rust_core.pe_feature_tables_available(), "new DLL must expose pe_feature_tables"
    assert rust_core.pe_info_available()


def _system_pes() -> list[Path]:
    paths = [path for path in SYSTEM_PE_CANDIDATES if path.is_file()]
    if not paths:
        pytest.skip("no system PE fixtures available")
    return paths


def test_compact_feature_tables_matches_full_summary_fields():
    _require_new_abi()
    for path in _system_pes():
        data = path.read_bytes()
        view = _pe_info_view_rust(data)
        assert view is not None, path.name
        flat, size_of_headers, is64 = pe_features._pe_table_inputs(view)
        old = rust_core.pe_tables_summary(data, flat, size_of_headers, is64)
        new = rust_core.pe_feature_tables(data, flat, size_of_headers, is64)
        assert isinstance(old, dict) and isinstance(new, dict), path.name
        old_export = old["export"]
        compact = new["export_features"]
        assert compact["num_functions"] == old_export["num_functions"], path.name
        assert compact["num_names"] == old_export["num_names"], path.name
        assert compact["names_len"] == len(old_export["names"]), path.name
        assert compact["names_preview"] == old_export["names"][:20], path.name
        assert compact["no_name"] == old_export["no_name"], path.name
        assert compact["forwarders"] == old_export["forwarders"], path.name
        assert compact["dir_size"] == old_export["dir_size"], path.name
        assert compact["ordinals_unique"] == len(set(old_export["ordinals"])), path.name
        old_ord = old_export["ordinals"]
        expected_span = (max(old_ord) - min(old_ord)) if old_ord else 0
        assert compact["ordinal_span"] == expected_span, path.name
        old_names = old_export["names"]
        if old_names:
            assert compact["name_len_max"] == max(len(n) for n in old_names), path.name
            assert compact["name_len_sum"] == sum(len(n) for n in old_names), path.name
            joined = "".join(old_names).encode("latin-1", "ignore")
            counts = [0] * 256
            for byte in joined:
                counts[byte] += 1
            assert compact["name_byte_counts"] == counts, path.name
        else:
            assert compact["name_len_max"] == 0
            assert compact["name_len_sum"] == 0
        assert new["import_features"] == old["import_features"], path.name


def test_compact_export_extract_matches_legacy_summary_path(monkeypatch):
    _require_new_abi()
    extractor = PEFeatureExtractor()
    original = rust_core.pe_feature_tables
    for path in _system_pes():
        data = path.read_bytes()
        # Fast path uses the new compact export summary.
        fast = extractor.extract(data)
        # Simulate an old DLL without pe_feature_tables: falls back to the
        # full pe_tables_summary export list while everything else stays equal.
        monkeypatch.setattr(rust_core, "pe_feature_tables", lambda *a, **k: None)
        legacy = extractor.extract(data)
        monkeypatch.setattr(rust_core, "pe_feature_tables", original)
        assert fast.factors == legacy.factors, path.name
        assert np.array_equal(fast.vector, legacy.vector), path.name


def test_rust_section_features_match_python_section_loop(monkeypatch):
    _require_new_abi()
    extractor = PEFeatureExtractor()
    original_helper = pe_features._pe_info_view_rust

    def without_section_features(data: bytes):
        view = original_helper(data)
        if view is not None:
            view._section_features = None
        return view

    for path in _system_pes():
        data = path.read_bytes()
        view = _pe_info_view_rust(data)
        assert view is not None, path.name
        assert isinstance(view._section_features, dict), path.name
        assert len(view._section_features["values"]) == SECTIONS_MAX * SECTION_FEATURES
        fast = extractor.extract(data)
        monkeypatch.setattr(pe_features, "_pe_info_view_rust", without_section_features)
        legacy = extractor.extract(data)
        monkeypatch.setattr(pe_features, "_pe_info_view_rust", original_helper)
        assert fast.factors == legacy.factors, path.name
        assert np.array_equal(fast.vector, legacy.vector), path.name


def test_section_features_fast_block_matches_reference_on_factors(monkeypatch):
    _require_new_abi()
    extractor = PEFeatureExtractor()
    for path in _system_pes():
        data = path.read_bytes()
        view = _pe_info_view_rust(data)
        assert view is not None
        b_fast = _Builder(with_names=False)
        factors_fast: dict = {}
        extractor._fill_sections(b_fast, view, view.sections, factors_fast, data)
        assert b_fast.size == SECTIONS_MAX * SECTION_FEATURES
        # Disable the precomputed block so the original Python loop runs.
        view._section_features = None
        b_slow = _Builder(with_names=False)
        factors_slow: dict = {}
        extractor._fill_sections(b_slow, view, view.sections, factors_slow, data)
        assert b_slow.size == SECTIONS_MAX * SECTION_FEATURES
        assert factors_fast == factors_slow, path.name
        assert np.array_equal(
            np.asarray(b_fast.values[: b_fast.size], dtype=np.float32),
            np.asarray(b_slow.values[: b_slow.size], dtype=np.float32),
        ), path.name


def test_export_summary_rejects_incomplete_payload_and_falls_back(monkeypatch):
    _require_new_abi()
    data = _system_pes()[0].read_bytes()
    view = _pe_info_view_rust(data)
    assert view is not None
    flat, size_of_headers, is64 = pe_features._pe_table_inputs(view)
    assert isinstance(rust_core.pe_feature_tables(data, flat, size_of_headers, is64), dict)
    with pytest.raises(Exception):
        _ExportSummary({"num_functions": 1})
    # If the compact ABI returns a malformed payload, _pe_tables_summary_rust
    # must transparently fall back to pe_tables_summary instead of failing.
    original_compact = rust_core.pe_feature_tables
    monkeypatch.setattr(rust_core, "pe_feature_tables", lambda *a, **k: {"export_features": {}})
    result = _pe_tables_summary_rust(data, view)
    monkeypatch.setattr(rust_core, "pe_feature_tables", original_compact)
    assert result is not None
    export, summary = result
    assert isinstance(export, pe_features.ExportInfo)
    assert isinstance(summary, dict)

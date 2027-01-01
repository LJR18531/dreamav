"""0.90.0 Rustization regression tests: PE shared feature tail + entropy ranges.

Covers:
- Rust shared_features / entropy_ranges C-ABI availability and semantics;
- PE branch parity (vector + factors) against the full Python reference;
- mixed-case keyword regression fix (Python semantics ``kw in sample.lower()``);
- graceful fallback when an older DLL lacks the new symbols;
- single-argument ``_extract_python(data)`` monkeypatch compatibility.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from dreamav import rust_core
from dreamav.features import pe_features as pf
from dreamav.features.pe_features import FEATURE_DIM, PEFeatureExtractor
from dreamav.features.utils import entropy_array

MIXED_KEYWORDS = (
    b"CreateRemoteThread IsDebuggerPresent LoadLibrary GetProcAddress RSA Tor"
)
PE_SYSTEM_CANDIDATES = (
    Path(r"C:\Windows\System32\notepad.exe"),
    Path(r"C:\Windows\System32\kernel32.dll"),
    Path(r"C:\Windows\System32\advapi32.dll"),
)


def _pe_stub() -> bytes:
    payload = bytearray(0x100)
    payload[:2] = b"MZ"
    payload[0x3C:0x40] = (0x40).to_bytes(4, "little")
    payload[0x40:0x44] = b"PE\x00\x00"
    embedded = b"http://pe-shared.example\x01PowerShell\x01IsDebuggerPresent"
    payload[0x50:0x50 + len(embedded)] = embedded
    return bytes(payload)


def test_shared_features_and_entropy_ranges_available():
    if not rust_core.shared_features_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_pe_shared_features")
    assert rust_core.entropy_ranges_available()
    got = rust_core.shared_features(_pe_stub())
    assert got is not None
    raw, meta = got
    assert len(raw) == FEATURE_DIM * 4
    assert meta["dim"] == FEATURE_DIM
    assert meta["urls"] == 1
    mask = int(meta["keyword_mask"])
    # bit 1 = powershell, bit 39 = IsDebuggerPresent
    assert mask & (1 << 1)
    assert mask & (1 << 39)


def test_entropy_ranges_matches_python_entropy_array():
    if not rust_core.entropy_ranges_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_pe_entropy_ranges")
    data = b"AAAABCDE" + bytes(range(64)) * 4
    ranges = [(0, 4), (4, 4), (len(data) - 7, 100), (len(data) + 5, 10), (8, 0)]
    got = rust_core.entropy_ranges(data, ranges)
    assert got is not None and len(got) == len(ranges)
    for (start, length), value in zip(ranges, got):
        slice_bytes = data[start:start + max(0, length)] if start < len(data) else b""
        expected = entropy_array(slice_bytes)
        assert abs(value - expected) < 1e-12, (start, length, value, expected)
    assert rust_core.entropy_ranges(b"abc", []) == []


def test_mixed_case_keywords_match_python_reference():
    extractor = PEFeatureExtractor()
    for data in (MIXED_KEYWORDS, MIXED_KEYWORDS + b"\x00" + b"x" * 64, _pe_stub()):
        py_result = extractor._extract_python(data)
        rust_result = extractor.extract(data)
        assert rust_result.factors == py_result.factors
        assert np.array_equal(rust_result.vector, py_result.vector)
        keywords = rust_result.factors.get("keywords") or []
        assert "IsDebuggerPresent" in keywords
        for word in (
            b"CreateRemoteThread", b"GetProcAddress", b"LoadLibrary", b"RSA", b"Tor",
        ):
            if word in data:
                assert word.decode() in keywords


def test_pe_branch_uses_rust_shared_tail_with_exact_parity():
    if not rust_core.shared_features_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_pe_shared_features")
    extractor = PEFeatureExtractor()
    tested = 0
    for path in PE_SYSTEM_CANDIDATES:
        if not path.is_file():
            continue
        data = path.read_bytes()
        py_result = extractor._extract_python(data)
        rust_result = extractor.extract(data)
        assert rust_result.ok == py_result.ok == True  # noqa: E712
        assert rust_result.factors == py_result.factors, path.name
        assert np.array_equal(rust_result.vector, py_result.vector), path.name
        tested += 1
    if tested == 0:
        pytest.skip("no system PE fixture available")


def test_pe_branch_calls_rust_shared_and_falls_back_when_missing(monkeypatch: pytest.MonkeyPatch):
    extractor = PEFeatureExtractor()
    data = _pe_stub()
    expected = extractor._extract_python(data)
    real_python = extractor._extract_python
    seen: list[object] = []

    def wrapped(data_bytes: bytes, *, shared=None):
        seen.append(shared)
        return real_python(data_bytes, shared=shared)

    monkeypatch.setattr(extractor, "_extract_python", wrapped)
    if rust_core.shared_features_available():
        got = extractor.extract(data)
        assert seen and seen[0] is not None
        assert np.array_equal(got.vector, expected.vector)
        assert got.factors == expected.factors
    else:
        extractor.extract(data)
        assert len(seen) == 1 and seen[0] is None

    # Simulate an older DLL: shared helper returns None, Python path still exact.
    monkeypatch.setattr(rust_core, "shared_features", lambda _data: None)
    fallback = extractor.extract(data)
    assert seen[-1] is None
    assert np.array_equal(fallback.vector, expected.vector)
    assert fallback.factors == expected.factors


def test_pe_shared_falls_back_for_single_arg_extract_python_monkeypatch(
    monkeypatch: pytest.MonkeyPatch,
):
    extractor = PEFeatureExtractor()
    data = _pe_stub()
    real_python = extractor._extract_python
    calls: list[int] = []

    def single_arg(data_bytes: bytes):
        calls.append(1)
        return real_python(data_bytes)

    monkeypatch.setattr(extractor, "_extract_python", single_arg)
    got = extractor.extract(data)
    assert len(calls) == 1
    assert got.dim == FEATURE_DIM


def test_rust_core_shared_wrappers_fallback_without_symbols(monkeypatch: pytest.MonkeyPatch):
    saved = rust_core._functions
    fake = dict(saved)
    fake["pe_shared_features"] = None
    fake["pe_entropy_ranges"] = None
    try:
        monkeypatch.setattr(rust_core, "_functions", fake)
        assert rust_core.shared_features(b"abc") is None
        assert rust_core.shared_features_available() is False
        assert rust_core.entropy_ranges(b"abc", [(0, 1)]) is None
        assert rust_core.entropy_ranges_available() is False
    finally:
        rust_core._functions = saved


def test_python_reference_is_unchanged_when_rust_shared_disabled(monkeypatch: pytest.MonkeyPatch):
    extractor = PEFeatureExtractor()
    data = _pe_stub()
    real = extractor._extract_python(data)
    monkeypatch.setattr(rust_core, "shared_features", lambda _data: None)
    fallback = extractor.extract(data)
    assert np.array_equal(fallback.vector, real.vector)
    assert fallback.factors == real.factors

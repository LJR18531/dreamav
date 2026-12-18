"""ECSA tokenizer fast path must stay byte-identical to the pefile path."""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pefile
import pytest

from dreamav.features.pe_features import PEFeatureExtractor
from dreamav.features.tripleprism_features import (
    TriplePrism,
    _tokens_from_pe,
    available,
    extract_tokens_bytes,
)

_NOTEPAD = Path(r"C:\Windows\System32\notepad.exe")
_VERSION = Path(r"C:\Windows\System32\version.dll")


def test_bytes_tokenizer_matches_pefile_path() -> None:
    if not available():
        pytest.skip("tripleprism.dll 未随仓库提供")
    if not _NOTEPAD.is_file():
        pytest.skip("缺少系统 notepad.exe")
    data = _NOTEPAD.read_bytes()
    tp = TriplePrism()
    pe = pefile.PE(data=data, fast_load=True)
    old = _tokens_from_pe(pe, tp, 2 * 1024 * 1024, 256)
    new = extract_tokens_bytes(data, tp)
    assert np.array_equal(old, new)


def test_bytes_tokenizer_malformed_returns_zeros() -> None:
    if not available():
        pytest.skip("tripleprism.dll 未随仓库提供")
    tp = TriplePrism()
    assert np.array_equal(extract_tokens_bytes(b"MZ", tp), np.zeros(256, dtype=np.int16))


def test_export_factors_are_available_to_heuristics() -> None:
    if not _VERSION.is_file():
        pytest.skip("缺少系统 version.dll")
    factors = PEFeatureExtractor().extract_file(_VERSION).factors
    assert factors["is_dll"] is True
    assert "is_export_obfuscated" in factors

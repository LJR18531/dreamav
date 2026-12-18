"""Anvil-SAMS 原生后端回归：位图掩码语义、偏移换算与降级。

DLL 不存在时整组跳过——后端是可选的，缺了必须完全退回 pyahocorasick 路径。
"""
from __future__ import annotations

import pytest

from dreamav.scan import sams

pytestmark = pytest.mark.skipif(not sams.available(), reason="anvil-sams.dll 不可用")

TEXT = b"AAAA" + b"PK\x03\x04" + b"BBBB" + b"UPX0" + b"CCCC" + b"\x60\xe8\x00\x11QUJD"


def _matcher(patterns):
    return sams.MaskedMatcher(patterns)


def test_literal_positions() -> None:
    matcher = _matcher([(7, b"PK\x03\x04", b"\xff" * 4), (9, b"UPX0", b"\xff" * 4)])
    matches, total = matcher.search(TEXT)
    assert total >= 2
    positions = dict(matches)
    assert positions[7] == TEXT.index(b"PK\x03\x04")
    assert positions[9] == TEXT.index(b"UPX0")
    matcher.close()


def test_nibble_wildcard_and_full_wildcard() -> None:
    # 60 E8 ?? 11：第三个字节任意
    masked = (1, b"\x60\xe8\x00\x11", bytes([0xFF, 0xFF, 0x00, 0xFF]))
    # 任意两字节后跟 QUJD（等价于 ?? ?? QUJD）
    wild = (2, b"\x00\x00QUJD", bytes([0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF]))
    matcher = _matcher([masked, wild])
    matches, _total = matcher.search(TEXT)
    found = {pid: pos for pid, pos in matches}
    assert found[1] == TEXT.index(b"\x60\xe8\x00\x11")
    assert found[2] == TEXT.index(b"QUJD") - 2
    matcher.close()


def test_nibble_mask_matches_half_byte() -> None:
    # ?4：低半字节必须是 4
    matcher = _matcher([(3, b"\x14\x24", bytes([0x0F, 0x0F]))])
    matches, _ = matcher.search(b"xx\x15\x24yy")  # 0x15 低半字节 5 -> 不匹配
    assert matches == []
    matches, _ = matcher.search(b"xx\x24\x24yy")
    assert [pid for pid, _ in matches] == [3]
    matcher.close()


def test_empty_input_is_safe() -> None:
    matcher = _matcher([(1, b"MZ", b"\xff\xff")])
    assert matcher.search(b"") == ([], 0)
    matcher.close()


def test_capacity_truncation_and_overlapping_hits() -> None:
    matcher = _matcher([(4, b"AAA", b"\xff" * 3), (5, b"AA", b"\xff" * 2)])
    matches, total = matcher.search(b"AAAAA", capacity=1)
    assert total >= len(matches)
    assert len(matches) <= 1
    matcher.close()


def test_invalid_pattern_lengths_raise_without_leaking() -> None:
    for patterns in (
        [(1, b"AB", b"\xff")],
        [(1, b"", b"")],
        [(1.5, b"AB", b"\xff\xff")],
        [(1, b"AB", b"\xff\xff"), (1, b"CD", b"\xff\xff")],
        [(-1, b"AB", b"\xff\xff")],
    ):
        with pytest.raises(ValueError):
            _matcher(patterns)


def test_search_capacity_has_a_hard_bound() -> None:
    matcher = _matcher([(6, b"MZ", b"\xff\xff")])
    with pytest.raises(ValueError):
        matcher.search(b"MZ", capacity=sams._MAX_SEARCH_CAPACITY + 1)
    matcher.close()


def test_describe_reports_available() -> None:
    info = sams.describe()
    assert info["available"] is True


def test_arbitrary_mask_ignores_only_unselected_bits() -> None:
    matcher = _matcher([(8, b"\xa5Z", b"\xa5\xff")])
    try:
        assert matcher.search(b"\xffZ\x25Z\xa5Z") == ([(8, 0), (8, 4)], 2)
    finally:
        matcher.close()

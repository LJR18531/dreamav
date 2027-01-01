"""Anvil-SAMS 原生后端回归：位图掩码语义、偏移换算与降级。

DLL 不存在时整组跳过——后端是可选的，缺了必须完全退回 pyahocorasick 路径。
"""
from __future__ import annotations

import random
from concurrent.futures import ThreadPoolExecutor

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
    assert info["exports"] == list(sams._REQUIRED_EXPORTS)
    assert info["dll"]
    st = info["selftest"]
    assert st["ok"] is True and st["exact_ok"] is True and st["create_ex_ok"] is True
    assert st["exact_hits"] == 6 and st["nodes"] > 0 and st["memory_bytes"] > 0


def test_arbitrary_mask_ignores_only_unselected_bits() -> None:
    matcher = _matcher([(8, b"\xa5Z", b"\xa5\xff")])
    try:
        assert matcher.search(b"\xffZ\x25Z\xa5Z") == ([(8, 0), (8, 4)], 2)
    finally:
        matcher.close()


def test_exact_matcher_uses_native_trie_and_merge_outputs() -> None:
    matcher = sams.ExactMatcher([
        (1, b"abc"),
        (2, b"bc"),
        (3, b"c"),
        (4, b"abc"),
    ])
    try:
        assert isinstance(matcher, sams._BaseMatcher)
        matches, total = matcher.search(b"abc", capacity=8)
        assert total == 4
        assert sorted(matches) == [(1, 0), (2, 1), (3, 2), (4, 0)]
        assert matcher.pattern_count == 4
        assert matcher.nodes > 0 and matcher.memory_bytes > 0
        assert matcher.hot_rows == 0
    finally:
        matcher.close()
    # merge_outputs=False 是上游“仅终态自身输出”语义，仅显式选择时启用。
    raw = sams.ExactMatcher([(1, b"abc"), (2, b"bc"), (3, b"c")], merge_outputs=False)
    try:
        assert raw.search(b"abc") == ([(1, 0)], 1)
    finally:
        raw.close()


def test_literal_matcher_uses_exact_engine_and_context_manager() -> None:
    patterns = [(0, b"aa"), (1, b"aaaa"), (2, b"ba")]
    with sams.LiteralMatcher(patterns) as matcher:
        assert isinstance(matcher, sams.ExactMatcher)
        assert matcher.pattern_count == 3
        assert matcher.length_of(1) == 4
        matches, total = matcher.search(b"aaaabaa", capacity=64)
        assert total == 6
        assert sorted(matches) == [(0, 0), (0, 1), (0, 2), (0, 5), (1, 0), (2, 4)]
    assert matcher.search(b"aaaabaa") == ([], 0)
    with pytest.raises(ValueError):
        sams.LiteralMatcher([(0, b"")])


def test_exact_and_masked_sample_options_and_binary_nul() -> None:
    sample = b"AA\x00BB" * 8
    with sams.ExactMatcher([(1, b"A\x00B")], sample=sample, hot_rows=1) as exact:
        matches, total = exact.search(sample, capacity=16)
        assert total == 8
        assert all(pid == 1 for pid, _ in matches)
    with sams.MaskedMatcher([(2, b"\x00B", b"\xff\xff")], sample=sample, hot_rows=1) as masked:
        matches, total = masked.search(sample, capacity=16)
        assert total == 8
        assert all(pid == 2 for pid, _ in matches)
    for cls, pats in ((sams.ExactMatcher, [(1, b"AB")]),
                      (sams.MaskedMatcher, [(1, b"AB", b"\xff\xff")])):
        with pytest.raises(ValueError):
            cls(pats, sample="not-bytes")
        with pytest.raises(ValueError):
            cls(pats, hot_rows=-1)
        with pytest.raises(ValueError):
            cls(pats, hot_rows=2**32)


def test_exact_matcher_invalid_inputs() -> None:
    for patterns in (
        [(1, b"")],
        [(1.5, b"AB")],
        [(-1, b"AB")],
        [(1, b"AB"), (1, b"CD")],
        [(1, bytearray(b"AB"))],
    ):
        with pytest.raises(ValueError):
            sams.ExactMatcher(patterns)
    empty = sams.ExactMatcher([])
    assert empty.pattern_count == 0 and empty.search(b"anything") == ([], 0)
    empty.close()


def test_exact_matcher_create_ex_hot_rows_path() -> None:
    rng = random.Random(1)
    patterns = [(idx, bytes(rng.randrange(256) for _ in range(32))) for idx in range(2600)]
    sample = patterns[0][1] * 3000
    matcher = sams.ExactMatcher(patterns, sample=sample, hot_rows=256)
    try:
        assert matcher.nodes > 65536
        assert matcher.hot_rows > 0
        matches, total = matcher.search(patterns[0][1] * 2, capacity=16)
        assert total >= 2
        assert (0, 0) in matches and (0, 32) in matches
    finally:
        matcher.close()


def test_exact_matcher_concurrent_search_and_close() -> None:
    patterns = [(0, b"aaa"), (1, b"aaaa"), (2, b"ba"), (3, b"aa")]
    data = b"aaaabaa" * 50

    def expected() -> list[tuple[int, int]]:
        out: list[tuple[int, int]] = []
        for pid, literal in patterns:
            start = 0
            while True:
                pos = data.find(literal, start)
                if pos < 0:
                    break
                out.append((pid, pos))
                start = pos + 1
        return sorted(out)

    want = expected()
    with sams.ExactMatcher(patterns) as matcher:
        def worker() -> None:
            for _ in range(25):
                matches, total = matcher.search(data, capacity=10000)
                assert total == len(want)
                assert sorted(matches) == want

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda _: worker(), range(16)))
    assert matcher.search(data) == ([], 0)

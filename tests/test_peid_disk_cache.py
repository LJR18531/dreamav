"""PEiD 解析签名表跨进程派生缓存的回归测试（无 pickle，损坏自动回退）。"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from dreamav.packers import peid


def _write_db(path: Path) -> None:
    path.write_text(
        "[UPX v3]\nsignature = 60 E8 ?? 00\nep_only = true\n\n"
        "[PlainCompiler]\nsignature = 90 90\nep_only = true\n\n"
        "[VMProtect x]\nsignature = 68 00 00 00 00 C3\nep_only = false\n",
        encoding="utf-8",
    )


def _sig_tuples(matcher: peid.PeidMatcher):
    return [
        (s.name, s.pattern, s.mask, s.ep_only, s.length)
        for s in matcher.signatures
    ]


def test_peid_disk_cache_skips_reparse_after_cache_clear(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = tmp_path / "userdb.txt"
    _write_db(db)
    cache_dir = tmp_path / "peid-cache"
    peid.clear_index_cache()
    try:
        first = peid.PeidMatcher(db_path=db, cache_dir=cache_dir)
        expected = _sig_tuples(first)
        files = list(cache_dir.glob("peid-*.bin"))
        assert len(files) == 1 and files[0].stat().st_size > peid._SIG_CACHE_HEADER.size

        peid.clear_index_cache()
        monkeypatch.setattr(
            peid, "load_signatures",
            lambda *_a, **_k: (_ for _ in ()).throw(
                AssertionError("磁盘缓存命中时不应重新解析 userdb")
            ),
        )
        second = peid.PeidMatcher(db_path=db, cache_dir=cache_dir)
        assert _sig_tuples(second) == expected
    finally:
        peid.clear_index_cache()


def test_peid_disk_cache_corruption_falls_back_and_rewrites(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = tmp_path / "userdb.txt"
    _write_db(db)
    cache_dir = tmp_path / "peid-cache"
    peid.clear_index_cache()
    try:
        first = peid.PeidMatcher(db_path=db, cache_dir=cache_dir)
        cache_file = next(cache_dir.glob("peid-*.bin"))
        cache_file.write_bytes(b"truncated-or-garbage")

        peid.clear_index_cache()
        original_load = peid.load_signatures
        calls: list[int] = []

        def counting_load(*args, **kwargs):
            calls.append(1)
            return original_load(*args, **kwargs)

        monkeypatch.setattr(peid, "load_signatures", counting_load)
        second = peid.PeidMatcher(db_path=db, cache_dir=cache_dir)
        assert calls == [1]
        assert _sig_tuples(second) == _sig_tuples(first)
        assert cache_file.read_bytes().startswith(peid._SIG_CACHE_MAGIC)

        # 损坏内容不得被接受，即使 CRC 正确，截断/尾随字节也应拒绝。
        encoded = peid._encode_sig_cache(tuple(first.signatures))
        assert encoded is not None
        assert peid._decode_sig_cache(encoded) is not None
        assert peid._decode_sig_cache(encoded + b"x") is None
        assert peid._decode_sig_cache(encoded[:-1]) is None
        assert peid._decode_sig_cache(b"") is None
    finally:
        peid.clear_index_cache()


def test_peid_disk_cache_key_tracks_db_and_filter(tmp_path: Path) -> None:
    db = tmp_path / "userdb.txt"
    _write_db(db)
    cache_dir = tmp_path / "peid-cache"
    peid.clear_index_cache()
    try:
        peid.PeidMatcher(db_path=db, cache_dir=cache_dir)
        first_files = {p.name for p in cache_dir.glob("peid-*.bin")}
        assert len(first_files) == 1

        # 过滤器变化：必须使用不同缓存条目，不能复用未过滤/其他过滤器的结果。
        filtered = peid.PeidMatcher(
            db_path=db, name_filter=re.compile("UPX", re.IGNORECASE),
            cache_dir=cache_dir,
        )
        second_files = {p.name for p in cache_dir.glob("peid-*.bin")}
        assert len(second_files) == 2
        assert [s.name for s in filtered.signatures] == ["UPX v3"]

        # db 内容/修改时间变化同样产生新的缓存键。
        _write_db(db)
        db.write_text(
            db.read_text(encoding="utf-8") + "\n[Themida]\nsignature = E8 01\nep_only = true\n",
            encoding="utf-8",
        )
        updated = peid.PeidMatcher(db_path=db, cache_dir=cache_dir)
        assert any(s.name == "Themida" for s in updated.signatures)
        third_files = {p.name for p in cache_dir.glob("peid-*.bin")}
        assert len(third_files) == 3
    finally:
        peid.clear_index_cache()

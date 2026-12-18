"""误报回归：非 Windows 二进制不得进入 Windows 模型/YARA 硬阻断。"""
from __future__ import annotations

from pathlib import Path

from dreamav.rules.hashes import load_hashes
from dreamav.scan.engine import _looks_non_windows_binary


def test_macho_magics_are_non_windows():
    for magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe"):
        assert _looks_non_windows_binary(magic + b"\x00" * 64)


def test_elf_is_non_windows():
    assert _looks_non_windows_binary(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)


def test_pe_and_text_are_not_platform_mismatch():
    assert not _looks_non_windows_binary(b"MZ" + b"\x00" * 64)
    assert not _looks_non_windows_binary(b"plain text\n" + b"a" * 64)


def test_official_builder_hashes_are_whitelisted():
    wl = Path(__file__).resolve().parents[1] / "data" / "models" / "hash_whitelist.txt"
    text = wl.read_text(encoding="utf-8").lower()
    for sha in (
        "a7d22758f49b308a28926156e57638645d6e19ed943a04152b9604b735f97513",
        "88d309fe78144df536d2a14822aea2fb0464f2129b45c8adb71efa1d06ba40f9",
        "6ffe6aec319c655d038065ea7a0292ce2f4284b63c72cd47ddfd7351afca6937",
        "31fd52f8996986623cf52c3b4d0f7ac74a9dec63fc16c902cef673eed550c435",
        "abbf04d50a44a9612c027fc8072f6da67f5bcda2b826f1f852c9c24d7a1fcdff",
        "b96831eec5928384f0543d6b57c1f802952a0f2668e662882c0a785a2b52fb3b",
        "82cf8b08f4e568362da63c221ad6382b28c62a2ec58ace321dc5ae977e197f80",
    ):
        assert sha in text


def test_hash_whitelist_entries_are_full_sha256():
    wl = Path(__file__).resolve().parents[1] / "data" / "models" / "hash_whitelist.txt"
    hashes = load_hashes(wl)
    assert len(hashes) >= 6
    assert all(len(sha) == 64 for sha in hashes)

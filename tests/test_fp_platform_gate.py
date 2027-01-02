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
    # 官方构建器哈希基线随仓库版本化，避免测试依赖未纳入 git 的运行时白名单。
    baseline = Path(__file__).resolve().parent / "fixtures" / "official_builder_hashes.txt"
    official = load_hashes(baseline)
    assert len(official) == 7
    # 运行时白名单已初始化时，必须覆盖全部官方构建器哈希，防止误杀。
    wl = Path(__file__).resolve().parents[1] / "data" / "models" / "hash_whitelist.txt"
    if wl.exists():
        runtime = load_hashes(wl)
        assert official <= runtime


def test_hash_whitelist_entries_are_full_sha256():
    wl = Path(__file__).resolve().parents[1] / "data" / "models" / "hash_whitelist.txt"
    hashes = load_hashes(wl)
    assert len(hashes) >= 6
    assert all(len(sha) == 64 for sha in hashes)

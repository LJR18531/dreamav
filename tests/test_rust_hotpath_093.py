"""0.0.0.101（0.92 系列后续）回归：PE 元数据解析 Rust 热路径。

验证 Rust 原生解析的 PE 头 / 数据目录 / 节区表 / DEBUG PDB / 校验和与
pefile 参考路径逐项精确一致；非标准或畸形 PE 必须保守回退 pefile；旧 DLL
或 Rust 调用失败时回退路径保持可用。只做库级/提取器级测试，不启动 GUI、
常驻 Guard 或内核驱动。
"""

from __future__ import annotations

import random
from pathlib import Path

import numpy as np
import pefile
import pytest

import dreamav.features.pe_features as pe_features
from dreamav import rust_core
from dreamav.features.pe_features import (
    PEFeatureExtractor,
    _pe_info_view_rust,
    pe_checksum,
)

PE_SYSTEM_CANDIDATES = [
    Path(r"C:\Windows\System32\notepad.exe"),
    Path(r"C:\Windows\System32\kernel32.dll"),
    Path(r"C:\Windows\System32\advapi32.dll"),
    Path(r"C:\Windows\System32\ntdll.dll"),
    Path(r"C:\Windows\SysWOW64\kernel32.dll"),
]

_OPTIONAL_FIELDS = (
    "Magic", "MajorLinkerVersion", "MinorLinkerVersion", "SizeOfCode",
    "SizeOfInitializedData", "SizeOfUninitializedData", "AddressOfEntryPoint",
    "ImageBase", "SectionAlignment", "FileAlignment",
    "MajorOperatingSystemVersion", "MinorOperatingSystemVersion",
    "MajorImageVersion", "MinorImageVersion",
    "MajorSubsystemVersion", "MinorSubsystemVersion",
    "SizeOfImage", "SizeOfHeaders", "CheckSum", "Subsystem",
    "DllCharacteristics", "SizeOfStackReserve", "SizeOfHeapReserve",
    "NumberOfRvaAndSizes",
)


def _require_pe_info() -> None:
    if not rust_core.pe_info_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_pe_info_json")


def _legacy_extract(extractor: PEFeatureExtractor, data: bytes, monkeypatch):
    """Force the original pefile path (as if the Rust view were unavailable)."""
    with monkeypatch.context() as m:
        m.setattr(pe_features, "_pe_info_view_rust", lambda _data: None)
        return extractor.extract(data)


def _pefile_debug_pdb(pe: pefile.PE) -> str:
    for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
        entry = getattr(dbg, "entry", None)
        name = getattr(entry, "PdbFileName", b"") if entry else b""
        if name:
            return name.decode("utf-8", "ignore") if isinstance(name, bytes) else str(name)
    return ""


def test_rust_pe_info_view_matches_pefile_fields_and_features(monkeypatch):
    _require_pe_info()
    extractor = PEFeatureExtractor()
    tested = 0
    for path in PE_SYSTEM_CANDIDATES:
        if not path.is_file():
            continue
        data = path.read_bytes()
        info = rust_core.pe_info(data)
        assert isinstance(info, dict), path.name
        assert isinstance(info.get("file_header"), dict)
        assert isinstance(info.get("optional_header"), dict)
        assert isinstance(info.get("sections"), list)

        view = _pe_info_view_rust(data)
        assert view is not None, f"{path.name} should use the Rust PE view"
        assert isinstance(view._computed_checksum, int)
        assert view._computed_checksum == int(info["computed_checksum"])
        assert 0 <= view._computed_checksum

        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"]]
        )
        try:
            # FILE_HEADER / OPTIONAL_HEADER / DATA_DIRECTORY 逐字段对齐 pefile
            for field in ("Machine", "NumberOfSections", "TimeDateStamp", "Characteristics"):
                assert getattr(view.FILE_HEADER, field) == getattr(pe.FILE_HEADER, field), (path.name, field)
            for field in _OPTIONAL_FIELDS:
                assert getattr(view.OPTIONAL_HEADER, field) == getattr(pe.OPTIONAL_HEADER, field), (path.name, field)
            view_dirs = view.OPTIONAL_HEADER.DATA_DIRECTORY
            pe_dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
            assert len(view_dirs) == len(pe_dirs)
            for left, right in zip(view_dirs, pe_dirs):
                assert left.VirtualAddress == right.VirtualAddress
                assert left.Size == right.Size

            # 节区表逐字段对齐（含 raw pointer 对齐后的值）
            assert len(view.sections) == len(pe.sections)
            for left, right in zip(view.sections, pe.sections):
                for field in (
                    "Name", "Misc_VirtualSize", "VirtualAddress", "SizeOfRawData",
                    "PointerToRawData", "Characteristics",
                ):
                    assert getattr(left, field) == getattr(right, field), (path.name, field)
                assert left.get_PointerToRawData_adj() == right.get_PointerToRawData_adj()
                assert left.get_data() == right.get_data()

            # PDB 路径与 checksum 语义对齐
            assert view._computed_checksum == pe_checksum(data)
            assert view.DIRECTORY_ENTRY_DEBUG
            expected_pdb = _pefile_debug_pdb(pe)
            got_view_pdb = view.DIRECTORY_ENTRY_DEBUG[0].entry.PdbFileName.decode("utf-8", "ignore")
            assert got_view_pdb == expected_pdb
            assert bytes.fromhex(info["pdb_path_hex"]) == view.DIRECTORY_ENTRY_DEBUG[0].entry.PdbFileName
        finally:
            pe = None  # 不调用 close(): pefile close() 内部 gc.collect() 会拖慢测试

        # 特征向量与 factors 必须与 pefile 原路径完全一致
        new_result = extractor.extract(data)
        legacy_result = _legacy_extract(extractor, data, monkeypatch)
        assert new_result.ok == legacy_result.ok is True  # noqa: E712
        assert new_result.factors == legacy_result.factors, path.name
        assert np.array_equal(new_result.vector, legacy_result.vector), path.name
        tested += 1
    if tested == 0:
        pytest.skip("no system PE fixture available")


def test_nonstandard_or_malformed_pe_conservatively_falls_back(monkeypatch):
    _require_pe_info()
    source = Path(r"C:\Windows\System32\notepad.exe")
    if not source.is_file():
        pytest.skip("notepad.exe fixture not available")
    base = source.read_bytes()
    info = rust_core.pe_info(base)
    assert isinstance(info, dict)
    assert _pe_info_view_rust(base) is not None

    e_lfanew = int(info["e_lfanew"])
    is64 = bool(info["is_pe64"])
    opt_off = e_lfanew + 24
    dd_off = opt_off + (112 if is64 else 96)
    # 节区表偏移 = PE 签名 + 文件头 20 + SizeOfOptionalHeader
    size_of_optional = int.from_bytes(base[e_lfanew + 4 + 16:e_lfanew + 4 + 18], "little")
    sec_off = e_lfanew + 24 + size_of_optional
    debug_size_off = dd_off + 6 * 8 + 4

    def mutated(edit):
        buf = bytearray(base)
        edit(buf)
        return bytes(buf)

    def set_u32(buf, off, value):
        buf[off:off + 4] = int(value).to_bytes(4, "little")

    cases = {}
    # 1) DEBUG 目录 Size 巨大：pefile 会遍历全部条目并在首个不可读条目丢弃列表
    cases["oversized_debug_size"] = mutated(lambda b: set_u32(b, debug_size_off, 10_489_977))
    # 2) 节区 raw pointer 未按 0x200 对齐：pefile get_data 会对齐读取
    cases["unaligned_section_pointer"] = mutated(lambda b: set_u32(b, sec_off + 20, 0x210))
    # 3) 节区 VirtualAddress 倒序：pefile 会按 VirtualAddress 排序
    if int(info["file_header"]["number_of_sections"]) >= 2:
        second_va = int.from_bytes(base[sec_off + 40 + 12:sec_off + 40 + 16], "little")
        cases["out_of_order_section_va"] = mutated(
            lambda b: set_u32(b, sec_off + 12, second_va + 0x1000)
        )
    # 4) 全零节区头：pefile 在空节处截断节区列表
    cases["zero_section_header"] = mutated(lambda b: b.__setitem__(slice(sec_off, sec_off + 40), b"\x00" * 40))
    # 5) 截断到节区表中间
    header_end = e_lfanew + 24 + size_of_optional
    cases["truncated_section_table"] = base[: header_end + 20]

    extractor = PEFeatureExtractor()
    for name, data in cases.items():
        assert rust_core.pe_info(data) is None, name
        assert _pe_info_view_rust(data) is None, name
        new_result = extractor.extract(data)
        legacy_result = _legacy_extract(extractor, data, monkeypatch)
        assert new_result.factors == legacy_result.factors, name
        assert np.array_equal(new_result.vector, legacy_result.vector), name


def test_missing_or_failing_rust_pe_info_uses_pefile_fallback(monkeypatch):
    _require_pe_info()
    source = Path(r"C:\Windows\System32\notepad.exe")
    if not source.is_file():
        pytest.skip("notepad.exe fixture not available")
    data = source.read_bytes()
    extractor = PEFeatureExtractor()
    baseline = extractor.extract(data)

    def boom(_data):
        raise RuntimeError("simulated old DLL / bridge failure")

    for replacement in (lambda _data: None, boom):
        with monkeypatch.context() as m:
            m.setattr(rust_core, "pe_info", replacement)
            fallback = extractor.extract(data)
        assert fallback.factors == baseline.factors
        assert np.array_equal(fallback.vector, baseline.vector)


def test_mutation_fuzz_matches_pefile_fallback(monkeypatch):
    _require_pe_info()
    source = Path(r"C:\Windows\System32\notepad.exe")
    kernel32 = Path(r"C:\Windows\System32\kernel32.dll")
    if not source.is_file() or not kernel32.is_file():
        pytest.skip("system PE fixtures not available")
    bases = [source.read_bytes(), kernel32.read_bytes()]
    extractor = PEFeatureExtractor()
    rng = random.Random(20270101)
    for i in range(120):
        base = bases[i % len(bases)]
        size = min(len(base), rng.choice((0x400, 0x800, 0x2000, len(base))))
        buf = bytearray(base[:size])
        mode = i % 3
        if mode == 0:
            for _ in range(rng.randint(1, 6)):
                pos = rng.randrange(0, min(len(buf), 0x600))
                buf[pos] ^= 1 << rng.randrange(8)
        elif mode == 1:
            start = rng.randrange(0, min(len(buf), 0x400))
            n = rng.randint(1, 40)
            buf[start:start + n] = bytes(rng.randrange(256) for _ in range(n))
        else:
            buf = buf[: rng.randrange(0x40, len(buf) + 1)]
        data = bytes(buf)
        new_result = extractor.extract(data)
        legacy_result = _legacy_extract(extractor, data, monkeypatch)
        assert new_result.factors == legacy_result.factors, f"mutation {i} factors diverged"
        assert np.array_equal(new_result.vector, legacy_result.vector), f"mutation {i} vector diverged"

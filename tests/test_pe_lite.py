from __future__ import annotations

import struct
from pathlib import Path

import pytest

from dreamav.scan.pe_lite import PEHeaderError, parse_pe_file, parse_pe_header


def _minimal_pe() -> bytes:
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", data, 0x84, 0x8664)       # machine
    struct.pack_into("<H", data, 0x86, 1)            # sections
    struct.pack_into("<H", data, 0x94, 0xF0)         # optional size
    struct.pack_into("<H", data, 0x96, 0x22)         # characteristics
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B)          # PE32+
    struct.pack_into("<I", data, opt + 16, 0x1000)    # entrypoint
    struct.pack_into("<Q", data, opt + 24, 0x140000000)
    struct.pack_into("<I", data, opt + 56, 0x5000)
    struct.pack_into("<I", data, opt + 60, 0x400)
    struct.pack_into("<H", data, opt + 68, 3)
    sec = opt + 0xF0
    data[sec:sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<I", data, sec + 8, 0x100)
    struct.pack_into("<I", data, sec + 12, 0x1000)
    struct.pack_into("<I", data, sec + 16, 0x200)
    struct.pack_into("<I", data, sec + 20, 0x400)
    struct.pack_into("<I", data, sec + 36, 0x60000020)
    return bytes(data)


def test_parse_minimal_pe() -> None:
    info = parse_pe_header(_minimal_pe())
    assert info.is_64bit and info.is_dll is False
    assert info.entrypoint == 0x1000
    assert len(info.sections) == 1
    assert info.sections[0].name == ".text"
    assert info.sections[0].executable


def test_malformed_pe_never_reads_out_of_bounds() -> None:
    with pytest.raises(PEHeaderError):
        parse_pe_header(b"MZ" + b"\x00" * 10)
    data = bytearray(_minimal_pe())
    struct.pack_into("<I", data, 0x3C, 0x7FFFFFFF)
    with pytest.raises(PEHeaderError):
        parse_pe_header(bytes(data))
    data = bytearray(_minimal_pe())
    struct.pack_into("<H", data, 0x86, 500)
    with pytest.raises(PEHeaderError):
        parse_pe_header(bytes(data))


def test_parse_file(tmp_path: Path) -> None:
    p = tmp_path / "a.exe"
    p.write_bytes(_minimal_pe())
    assert parse_pe_file(p).entrypoint == 0x1000

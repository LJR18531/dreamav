"""烛龙 HVM 强壳门槛：对齐火绒 XSSE 可见的加壳器指纹。

只测试静态门槛（不执行模拟器），覆盖：
* WinUpack / UPack / ASProtect / MoleBox / NSPack / Packman 等节区名能触发 HVM；
* 普通未加壳 PE 不误触发；
* 纯 UPX 仍然交给第 2 层，不进入指令沙盘。
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.cobra.hvm import hvm_suspicion  # noqa: E402
from dreamav.packers.peid import PACKER_NAME_PATTERN  # noqa: E402
from dreamav.packers.vmunpack import vm_suspicion  # noqa: E402


def _minimal_pe(section_name: bytes = b".text", payload: bytes | None = None) -> bytes:
    file_align = 0x200
    sect_align = 0x1000
    size_headers = 0x200
    headers = bytearray(size_headers + file_align)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x40)
    off = 0x40
    headers[off : off + 4] = b"PE\x00\x00"
    off += 4
    struct.pack_into("<HHIIIHH", headers, off, 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)
    off += 20
    opt = struct.pack("<HBB", 0x10B, 14, 0)
    opt += struct.pack("<IIIIII", file_align, file_align, 0, 0x1000, 0x1000, 0x2000)
    opt += struct.pack("<III", 0x400000, sect_align, file_align)
    opt += struct.pack("<HHHHHH", 4, 0, 0, 0, 4, 0)
    opt += struct.pack("<IIII", 0, sect_align * 2, size_headers, 0)
    opt += struct.pack("<HH", 2, 0)
    opt += struct.pack("<IIII", 0x100000, 0x1000, 0x100000, 0x1000)
    opt += struct.pack("<II", 0, 16)
    opt += b"\x00" * (16 * 8)
    assert len(opt) == 224
    headers[off : off + 224] = opt
    off += 224
    body = payload if payload is not None else (b"\x55\x8b\xec\x33\xc0\x5d\xc3" + b"\x00" * 64)
    headers[size_headers : size_headers + file_align] = body[:file_align].ljust(file_align, b"\x00")
    headers[off : off + 8] = section_name.ljust(8, b"\x00")[:8]
    off += 8
    struct.pack_into(
        "<IIIIIIHHI",
        headers,
        off,
        file_align,
        sect_align,
        file_align,
        size_headers,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    return bytes(headers)


def test_huorong_packer_section_names_trigger_hvm() -> None:
    for name in (b".winupac", b".upack", b".aspr", b".molebox", b".nspack", b".packman"):
        suspect, reasons = vm_suspicion(_minimal_pe(name))
        assert suspect is True, (name, reasons)
        assert any("强壳节区名" in r for r in reasons), (name, reasons)


def test_cobra_hvm_gate_uses_same_packer_fingerprints() -> None:
    suspect, reasons = hvm_suspicion(_minimal_pe(b".winupac"))
    assert suspect is True
    assert any("强壳节区名" in r for r in reasons)


def test_plain_pe_does_not_trigger_hvm() -> None:
    suspect, reasons = vm_suspicion(_minimal_pe(b".text"))
    assert suspect is False
    assert reasons


def test_plain_upx_still_goes_to_layer2() -> None:
    suspect, reasons = vm_suspicion(_minimal_pe(b".upx"))
    assert suspect is False
    assert any("UPX" in r for r in reasons)


def test_packer_name_filter_accepts_huorong_observed_names() -> None:
    for text in ("WinUpack 0.39", "UPack 0.3", "ASProtect 1.23", "FSG 1.33",
                 "MoleBox 2.3", "NSPack 3.7", "Packman 1.0"):
        assert PACKER_NAME_PATTERN.search(text), text
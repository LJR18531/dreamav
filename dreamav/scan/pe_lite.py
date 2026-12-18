"""轻量、无分配的 PE 头解析器，用于 Tier 2 路由。

只读 DOS/NT/COFF/Optional/Section headers；不映射整文件、不解析导入表、
不信任 SizeOfRawData/VirtualSize。所有偏移先做边界检查；畸形 PE 抛
PEHeaderError，由调用方降级到 UNCERTAIN/树模型。
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

MAX_SECTIONS = 96
HEADER_READ = 8192
FULL_HEADER_READ = 65536


class PEHeaderError(ValueError):
    pass


@dataclass(frozen=True)
class SectionLite:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int
    characteristics: int

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & 0x20000000)

    @property
    def writable(self) -> bool:
        return bool(self.characteristics & 0x80000000)


@dataclass(frozen=True)
class PEHeaderLite:
    machine: int
    number_of_sections: int
    timestamp: int
    characteristics: int
    magic: int
    entrypoint: int
    image_base: int
    size_of_image: int
    size_of_headers: int
    subsystem: int
    dll_characteristics: int
    sections: tuple[SectionLite, ...] = field(default_factory=tuple)

    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & 0x2000)

    @property
    def is_64bit(self) -> bool:
        return self.magic == 0x20B


def _u16(data: bytes, off: int) -> int:
    if off < 0 or off + 2 > len(data): raise PEHeaderError("u16 out of bounds")
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    if off < 0 or off + 4 > len(data): raise PEHeaderError("u32 out of bounds")
    return struct.unpack_from("<I", data, off)[0]


def parse_pe_header(data: bytes) -> PEHeaderLite:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEHeaderError("not MZ")
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew < 0x40 or e_lfanew + 24 > len(data):
        raise PEHeaderError("bad e_lfanew")
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise PEHeaderError("bad PE signature")
    coff = e_lfanew + 4
    machine = _u16(data, coff)
    nsections = _u16(data, coff + 2)
    timestamp = _u32(data, coff + 4)
    size_optional = _u16(data, coff + 16)
    characteristics = _u16(data, coff + 18)
    if nsections > MAX_SECTIONS:
        raise PEHeaderError(f"too many sections: {nsections}")
    opt = coff + 20
    if size_optional < 2 or opt + size_optional > len(data):
        raise PEHeaderError("bad optional header size")
    magic = _u16(data, opt)
    if magic not in (0x10B, 0x20B):
        raise PEHeaderError("bad optional magic")
    # 固定偏移在 PE32/PE32+ 上都可用到 DllCharacteristics
    entrypoint = _u32(data, opt + 16)
    image_base = (_u32(data, opt + 28) if magic == 0x10B
                  else struct.unpack_from("<Q", data, opt + 24)[0])
    size_of_image = _u32(data, opt + 56)
    size_of_headers = _u32(data, opt + 60)
    subsystem = _u16(data, opt + 68)
    dll_characteristics = _u16(data, opt + 70)
    sec_off = opt + size_optional
    need = sec_off + nsections * 40
    if need > len(data):
        raise PEHeaderError("truncated section table")
    sections: list[SectionLite] = []
    for i in range(nsections):
        off = sec_off + i * 40
        raw_name = data[off:off + 8].split(b"\x00", 1)[0]
        name = raw_name.decode("latin1", "replace")
        sections.append(SectionLite(
            name=name,
            virtual_size=_u32(data, off + 8),
            virtual_address=_u32(data, off + 12),
            raw_size=_u32(data, off + 16),
            raw_offset=_u32(data, off + 20),
            characteristics=_u32(data, off + 36),
        ))
    return PEHeaderLite(
        machine=machine, number_of_sections=nsections, timestamp=timestamp,
        characteristics=characteristics, magic=magic, entrypoint=entrypoint,
        image_base=image_base, size_of_image=size_of_image,
        size_of_headers=size_of_headers, subsystem=subsystem,
        dll_characteristics=dll_characteristics, sections=tuple(sections),
    )


def parse_pe_file(path: str | Path, header_bytes: int = HEADER_READ) -> PEHeaderLite:
    n = max(0x40, min(int(header_bytes), HEADER_READ))
    with Path(path).open("rb") as fh:
        data = fh.read(n)
    try:
        return parse_pe_header(data)
    except PEHeaderError:
        # 极少数区段表超过 8KB：只在这种情况下多读一次，不拖慢普通路径。
        if n >= FULL_HEADER_READ:
            raise
        with Path(path).open("rb") as fh:
            data = fh.read(FULL_HEADER_READ)
        return parse_pe_header(data)

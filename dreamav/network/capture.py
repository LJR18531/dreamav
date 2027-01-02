"""Stream local capture files without loading a capture driver."""
from __future__ import annotations

import ipaddress
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO

_PCAP = {b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
         b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000)}
_SECTION = b"\x0a\x0d\x0d\x0a"
_MAX_BLOCK = 4 * 1024 * 1024


@dataclass(frozen=True)
class Frame:
    interface: tuple[int, int]
    link: int
    time: float
    data: bytes
    truncated: bool


@dataclass(frozen=True)
class Packet:
    scope: tuple[tuple[int, int], tuple[int, ...]]
    time: float
    src: tuple[str, int]
    dst: tuple[str, int]
    transport: str
    payload: bytes
    seq: int = 0
    flags: int = 0


class CaptureError(ValueError):
    pass


def _read(stream: BinaryIO, size: int, *, eof: bool = False) -> bytes:
    data = stream.read(size)
    if len(data) != size and (data or not eof):
        raise CaptureError("truncated capture file")
    return data


def read_frames(stream: BinaryIO) -> Iterator[Frame]:
    magic = _read(stream, 4)
    if magic == _SECTION:
        yield from _pcapng(stream, magic)
        return
    if magic not in _PCAP:
        raise CaptureError("expected a PCAP or PCAPNG file")
    endian, resolution = _PCAP[magic]
    major, minor, _, _, snaplen, link = struct.unpack(endian + "HHIIII", _read(stream, 20))
    if (major, minor) != (2, 4) or not snaplen:
        raise CaptureError("unsupported PCAP header")
    while header := _read(stream, 16, eof=True):
        sec, fraction, saved, original = struct.unpack(endian + "IIII", header)
        if fraction >= resolution or saved > min(original, snaplen, _MAX_BLOCK):
            raise CaptureError("invalid PCAP packet header")
        yield Frame((0, 0), link & 0xFFFF, sec + fraction / resolution,
                    _read(stream, saved), saved != original)


def _interface(body: bytes, endian: str) -> tuple[int, int, int, int]:
    if len(body) < 8:
        raise CaptureError("short PCAPNG interface")
    link, _, snaplen = struct.unpack_from(endian + "HHI", body)
    resolution, offset, i = 1_000_000, 0, 8
    seen = set()
    while i < len(body):
        if i + 4 > len(body):
            raise CaptureError("short PCAPNG interface option")
        kind, size = struct.unpack_from(endian + "HH", body, i)
        i += 4
        end = i + ((size + 3) & ~3)
        if end > len(body) or kind == 0 and (size or end != len(body)):
            raise CaptureError("invalid PCAPNG interface option size")
        if not kind:
            break
        if kind in (9, 14):
            if kind in seen or size != (1 if kind == 9 else 8):
                raise CaptureError("invalid PCAPNG timestamp option")
            seen.add(kind)
            if kind == 9:
                value = body[i]
                resolution = (2 if value & 128 else 10) ** (value & 127)
            else:
                offset = struct.unpack_from(endian + "q", body, i)[0]
        i = end
    return link, snaplen, resolution, offset


def _pcapng(stream: BinaryIO, kind_bytes: bytes) -> Iterator[Frame]:
    interfaces: list[tuple[int, int, int, int]] = []
    endian = "<"
    section = -1
    while kind_bytes:
        size_bytes = _read(stream, 4)
        bom = b""
        if kind_bytes == _SECTION:
            bom = _read(stream, 4)
            if bom not in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
                raise CaptureError("invalid PCAPNG byte order")
            endian = "<" if bom[0] == 0x4D else ">"
            interfaces.clear()
            section += 1
        size = struct.unpack(endian + "I", size_bytes)[0]
        if not (12 + len(bom) <= size <= _MAX_BLOCK) or size % 4:
            raise CaptureError("invalid PCAPNG block size")
        body = bom + _read(stream, size - 12 - len(bom))
        if _read(stream, 4) != size_bytes:
            raise CaptureError("PCAPNG block size mismatch")
        kind = struct.unpack(endian + "I", kind_bytes)[0]
        if bom:
            if len(body) < 16 or struct.unpack_from(endian + "HH", body, 4) != (1, 0):
                raise CaptureError("unsupported PCAPNG section")
        elif kind == 1:
            if len(interfaces) >= 256:
                raise CaptureError("PCAPNG interface limit")
            interfaces.append(_interface(body, endian))
        elif kind == 6:
            if len(body) < 20:
                raise CaptureError("short PCAPNG enhanced packet")
            iface, hi, lo, saved, original = struct.unpack_from(endian + "IIIII", body)
            if iface >= len(interfaces) or saved > original or 20 + ((saved + 3) & ~3) > len(body):
                raise CaptureError("invalid PCAPNG enhanced packet")
            link, snaplen, resolution, offset = interfaces[iface]
            if snaplen and saved > snaplen:
                raise CaptureError("PCAPNG packet exceeds interface snap length")
            yield Frame((section, iface), link, ((hi << 32) | lo) / resolution + offset,
                        body[20:20 + saved], saved != original)
        elif kind in (2, 3):
            raise CaptureError("PCAPNG requires Enhanced Packet Blocks")
        kind_bytes = _read(stream, 4, eof=True)


def decode_frame(frame: Frame) -> Packet | None:
    data = frame.data
    vlans: list[int] = []
    if frame.link == 1:
        if len(data) < 14:
            raise CaptureError("short Ethernet frame")
        kind = struct.unpack_from("!H", data, 12)[0]
        start = 14
        while kind in (0x8100, 0x88A8):
            if len(data) < start + 4 or len(vlans) >= 4:
                raise CaptureError("invalid Ethernet VLAN stack")
            tag, kind = struct.unpack_from("!HH", data, start)
            vlans.append(tag & 0xFFF)
            start += 4
        data = data[start:]
    elif frame.link in (101, 228, 229):
        if not data:
            raise CaptureError("empty raw IP packet")
        kind = {4: 0x0800, 6: 0x86DD}.get(data[0] >> 4)
        if frame.link in (228, 229) and kind != (0x0800 if frame.link == 228 else 0x86DD):
            raise CaptureError("incorrect raw IP version")
    else:
        raise CaptureError(f"unsupported capture link type {frame.link}")

    if kind == 0x0800:
        if len(data) < 20 or data[0] >> 4 != 4:
            raise CaptureError("invalid IPv4 header")
        i = (data[0] & 15) * 4
        end, fragments = struct.unpack_from("!H2xH", data, 2)
        if not 20 <= i <= end <= len(data):
            raise CaptureError("truncated or invalid IPv4 packet")
        if fragments & 0x3FFF:
            raise CaptureError("IP fragmentation is not reassembled")
        proto, src, dst = data[9], data[12:16], data[16:20]
    elif kind == 0x86DD:
        if len(data) < 40 or data[0] >> 4 != 6:
            raise CaptureError("invalid IPv6 header")
        length, proto = struct.unpack_from("!HB", data, 4)
        i, end = 40, 40 + length
        if end > len(data):
            raise CaptureError("truncated IPv6 packet")
        src, dst = data[8:24], data[24:40]
        for _ in range(8):
            if proto == 44:
                raise CaptureError("IP fragmentation is not reassembled")
            if proto not in (0, 43, 51, 60):
                break
            if i + 2 > end:
                raise CaptureError("short IPv6 extension header")
            next_proto, size = data[i:i + 2]
            i += (size + 2) * 4 if proto == 51 else (size + 1) * 8
            if i > end:
                raise CaptureError("invalid IPv6 extension length")
            proto = next_proto
        else:
            raise CaptureError("IPv6 extension header limit")
    else:
        return None

    scope = (frame.interface, tuple(vlans))
    if proto == 17:
        if end - i < 8:
            raise CaptureError("short UDP header")
        source, destination, length = struct.unpack_from("!HHH", data, i)
        if not 8 <= length <= end - i:
            raise CaptureError("invalid UDP length")
        if 53 not in (source, destination):
            return None
        transport, payload, seq, flags = "udp", data[i + 8:i + length], 0, 0
    elif proto == 6:
        if end - i < 20:
            raise CaptureError("short TCP header")
        source, destination, seq = struct.unpack_from("!HHI", data, i)
        start = i + (data[i + 12] >> 4) * 4
        if not i + 20 <= start <= end:
            raise CaptureError("invalid TCP header length")
        transport, payload, flags = "tcp", data[start:end], data[i + 13]
    else:
        return None
    return Packet(scope, frame.time, (str(ipaddress.ip_address(src)), source),
                  (str(ipaddress.ip_address(dst)), destination), transport, payload, seq, flags)

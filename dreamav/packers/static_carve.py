"""静态压缩流 carver：给 Enzyme 覆盖 aPLib / LZMA / zlib 系壳。

不是“按壳名写死”的配方，而是：

- 在 PE 的节区/overlay 里找候选压缩流；
- 用真实解码器（aPLib / LZMA raw/alone/xz / zlib）解压；
- 只有解压结果能重排成合法 PE（或本身是合法 PE）才收为候选。

这样可以覆盖一批没有专用静态配方的壳（部分 ASPack/PECompact/MPRESS/
kkrunchy/MEW/Upack 变体），但**不执行**任何样本指令。
"""

from __future__ import annotations

import hashlib
import lzma
import time
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable

from . import aplib as aplib_mod

MAX_OUTPUT = 32 * 1024 * 1024
MIN_PE_SIZE = 512
LZMA_PROPS = (0x5D, 0x6D, 0x00, 0x5E)
LZMA_DICT_SIZES = (1 << 16, 1 << 20, 1 << 21, 1 << 22, 1 << 23, 1 << 24, 1 << 26)


@dataclass
class CarvedCandidate:
    data: bytes
    kind: str
    note: str
    source: str
    metrics: dict[str, Any] = field(default_factory=dict)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "size": len(self.data),
            "sha256": self.sha256,
            "note": self.note,
            "source": self.source,
            **self.metrics,
        }


def _candidate_offsets(data: bytes, max_offsets: int = 1024) -> list[int]:
    """挑压缩流最可能出现的偏移：节区/overlay 起点 + 高熵区内 0x5D/0x6D。"""
    offsets: list[int] = [0]
    try:
        import pefile

        pe = pefile.PE(data=data, fast_load=True)
        try:
            for section in pe.sections[:32]:
                start = int(section.PointerToRawData)
                size = int(section.SizeOfRawData)
                if start < len(data):
                    offsets.append(start)
                    end = min(len(data), start + size, start + 2 * 1024 * 1024)
                    window = data[start:end]
                    for prop in LZMA_PROPS:
                        cursor = 0
                        while len(offsets) < max_offsets:
                            index = window.find(bytes((prop,)), cursor)
                            if index < 0:
                                break
                            offsets.append(start + index)
                            cursor = index + 1
            overlay_start = max(
                (int(section.PointerToRawData) + int(section.SizeOfRawData) for section in pe.sections),
                default=0,
            )
            if overlay_start < len(data):
                offsets.append(overlay_start)
        finally:
            pe.close()
    except Exception:
        pass
    # 去重、保序
    seen: set[int] = set()
    result: list[int] = []
    for offset in offsets:
        if 0 <= offset < len(data) and offset not in seen:
            seen.add(offset)
            result.append(offset)
            if len(result) >= max_offsets:
                break
    return result


def _normalize_pe(payload: bytes) -> bytes | None:
    """把解压出的 PE（文件或内存布局）变成可独立分析的 PE 文件。"""
    if len(payload) < MIN_PE_SIZE or payload[:2] != b"MZ":
        # 解压结果里可能带少量前缀，尝试找第一个完整 PE
        index = payload.find(b"MZ", 0, min(len(payload), 0x1000))
        if index < 0:
            return None
        payload = payload[index:]
    from ..emu.core import pe_image_size_from_blob, rebuild_file_image, valid_pe_blob

    try:
        if valid_pe_blob(payload):
            return payload
    except Exception:
        pass
    image_size = pe_image_size_from_blob(payload)
    if image_size is None or image_size < MIN_PE_SIZE:
        return None
    try:
        rebuilt = rebuild_file_image(payload)
    except Exception:
        rebuilt = None
    if rebuilt and valid_pe_blob(rebuilt):
        return rebuilt
    return None


def _try_lzma(data: bytes, offset: int, max_output: int) -> tuple[bytes, str] | None:
    """尝试 LZMA alone / raw / xz，返回 (payload, mode)。"""
    tail = data[offset:]
    if not tail:
        return None
    # 1) .lzma / LZMA alone（13 字节头：props + usize + stream）
    try:
        out = lzma.decompress(tail, format=lzma.FORMAT_ALONE)
        if 512 <= len(out) <= max_output and out[:2] == b"MZ":
            return out, "lzma-alone"
    except Exception:
        pass
    # 2) xz
    try:
        out = lzma.decompress(tail, format=lzma.FORMAT_XZ)
        if 512 <= len(out) <= max_output and out[:2] == b"MZ":
            return out, "xz"
    except Exception:
        pass
    # 3) raw LZMA1：兼容不同壳的头部布局
    #    - 1 字节 props + 流
    #    - 5 字节 props + 流（NSPack 风格）
    #    - MPRESS 的 2 字节（lp/pb + lc）+ 流
    def decode_raw(stream: bytes, prop: int, dict_size: int) -> bytes | None:
        lc = prop % 9
        remainder = prop // 9
        lp = remainder % 5
        pb = remainder // 5
        if pb > 4:
            return None
        filters = [{
            "id": lzma.FILTER_LZMA1,
            "dict_size": dict_size,
            "lc": lc,
            "lp": lp,
            "pb": pb,
        }]
        try:
            decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
            out = decompressor.decompress(stream, max_length=max_output)
            if 512 <= len(out) <= max_output and out[:2] == b"MZ":
                return out
        except Exception:
            return None
        return None

    def decode_m2(stream: bytes, first: int, second: int, dict_size: int) -> bytes | None:
        # MPRESS LZMA：byte0 低 4 位=lp、高 4 位=pb；byte1=lc
        lp = first & 0x0F
        pb = (first >> 4) & 0x0F
        lc = second
        if pb > 4 or lp > 4 or lc > 8:
            return None
        filters = [{
            "id": lzma.FILTER_LZMA1,
            "dict_size": dict_size,
            "lc": lc,
            "lp": lp,
            "pb": pb,
        }]
        try:
            decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
            out = decompressor.decompress(stream, max_length=max_output)
            if 512 <= len(out) <= max_output and out[:2] == b"MZ":
                return out
        except Exception:
            return None
        return None

    # 1 字节 / 5 字节 props + 流
    for header_len in (1, 2, 5):
        if offset + header_len >= len(data):
            continue
        for prop in (data[offset],):
            if prop > 224:
                continue
            for dict_size in LZMA_DICT_SIZES:
                out = decode_raw(data[offset + header_len:], prop, dict_size)
                if out is not None:
                    return out, f"lzma-raw:{header_len}byte-props,dict={dict_size}"
    # 2 字节 MPRESS props + 流
    if offset + 2 < len(data):
        first, second = data[offset], data[offset + 1]
        for dict_size in LZMA_DICT_SIZES:
            out = decode_m2(data[offset + 2:], first, second, dict_size)
            if out is not None:
                return out, f"lzma-mpress:props={first:02x}/{second:02x},dict={dict_size}"
    # 无头部 raw：直接尝试常见 props
    for prop in LZMA_PROPS:
        for dict_size in LZMA_DICT_SIZES:
            out = decode_raw(data[offset:], prop, dict_size)
            if out is not None:
                return out, f"lzma-raw:noheader,props=0x{prop:02x},dict={dict_size}"
    return None


def _try_zlib(data: bytes, offset: int, max_output: int) -> tuple[bytes, str] | None:
    for wbits in (15, -15, 31):
        try:
            out = zlib.decompressobj(wbits).decompress(data[offset:], max_output)
            if 512 <= len(out) <= max_output and out[:2] == b"MZ":
                return out, f"zlib:wbits={wbits}"
        except Exception:
            continue
    return None


def carve(
    data: bytes,
    *,
    max_seconds: float = 3.0,
    max_candidates: int = 4,
    max_offsets: int = 1024,
    include_aplib: bool = True,
) -> list[CarvedCandidate]:
    """只做静态解压的 carver；不执行、不映射目标。"""
    started = time.monotonic()
    candidates: list[CarvedCandidate] = []
    seen: set[str] = set()
    offsets = _candidate_offsets(data, max_offsets=max_offsets)

    def add(payload: bytes | None, kind: str, note: str, source: str) -> bool:
        if payload is None:
            return False
        normalized = _normalize_pe(payload)
        if normalized is None:
            return False
        digest = hashlib.sha256(normalized).hexdigest()
        if digest in seen:
            return False
        seen.add(digest)
        candidates.append(
            CarvedCandidate(
                data=normalized,
                kind=kind,
                note=note,
                source=source,
                metrics={
                    "carved_size": len(normalized),
                    "stream_size": len(payload),
                },
            )
        )
        return True

    # aPLib 优先：头部 'M' 的扫描器已有严格 PE 校验
    if include_aplib:
        try:
            payloads = aplib_mod.scan(
                data,
                max_seconds=min(2.0, max_seconds * 0.5),
                max_offsets=min(4096, max_offsets * 4),
                max_payloads=max_candidates,
            )
            for payload in payloads:
                blob = payload.data
                if payload.layout == "memory":
                    blob = _normalize_pe(blob) or blob
                add(
                    blob,
                    "static-aplib",
                    f"aPLib 静态流 @0x{payload.offset:x}（{payload.consumed}B）",
                    f"aplib@0x{payload.offset:x}",
                )
        except Exception:
            pass

    for offset in offsets:
        if len(candidates) >= max_candidates or time.monotonic() - started >= max_seconds:
            break
        result = _try_lzma(data, offset, MAX_OUTPUT)
        if result is not None:
            payload, mode = result
            add(payload, "static-lzma", f"LZMA 静态流 @0x{offset:x}（{mode}）", f"lzma@0x{offset:x}")
            if len(candidates) >= max_candidates:
                break
            continue
        result = _try_zlib(data, offset, MAX_OUTPUT)
        if result is not None:
            payload, mode = result
            add(payload, "static-zlib", f"zlib 静态流 @0x{offset:x}（{mode}）", f"zlib@0x{offset:x}")
    return candidates


__all__ = ["CarvedCandidate", "carve"]

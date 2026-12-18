"""NSPack 3.x / 1.x-2.x 静态解包（纯静态，不执行样本）。

深挖结论（2026-11-20，packers3）
--------------------------------
NSPack 的入口只是 stage1 装载器：它用 VirtualAlloc 把 stage2 解码器搬到堆上，
再把压缩数据解到镜像的「零文件数据节」（通常叫 ``.nsp0`` / ``rising0`` 等，
``SizeOfRawData=0`` 且 ``VirtualSize`` 很大），最后跳 OEP。真正压缩算法不是
aPLib，而是**标准 raw LZMA1**：

- 有 13 字节头（最常见）：``props(1) | dict_size(4) | csize(4) | usize(4)``，
  后面紧跟 raw LZMA 流（首字节 0x00，标准 LZMA range coder 初始字节），
  流通常一直延伸到文件末尾；
- 有些变体没有头：props/dict 硬编码在 stub 里（实测 props=0x5D、dict=0x200000），
  压缩流仍以 0x00 开头、结束于文件末尾；解压长度由流自身（end marker）决定。

OEP 恢复也不靠猜：stage1 stub 尾部有

    popal            ; 0x61
    popfd            ; 0x9D
    jmp rel32        ; 0xE9

编译期就把原始 OEP 写进了 rel32。用 ``pattern_va + 2 + 5 + rel32`` 还原绝对
地址，再减去 ImageBase 即 OEP RVA（11/11 与 unicorn 模拟结果逐字节一致）。

实现范围
--------
- 只做**静态解压 + 镜像重建**：找 <=2 个流、解压、写入目标节、回填 OEP、
  用 ``dreamav.emu.core.rebuild_file_image`` 重排成文件布局；
- 不执行任何样本字节，不依赖网络；单样本硬超时 ``max_seconds``；
- 解压块比目标节大时只写前 ``span`` 字节（尾部是 stub 的 fixup/reloc 表），
  在 warnings 里如实记录；
- 只处理 PE32/PE32+ 的真正 NSPack 布局；找不到流/OEP 就返回空（不伪造）。

与 ``generic.py`` 的关系：本模块是**独立兜底层**，不修改 generic 的任何行为；
调用方可在 hint 命中 NSPack 且通用模拟失败/超时时优先用这里的结果。
"""

from __future__ import annotations

import hashlib
import lzma
import time
from dataclasses import dataclass, field
from typing import Any

import pefile

# 压缩流最大解压上限（防垃圾流撑爆内存）
MAX_DECOMPRESSED = 16 * 1024 * 1024
# 有效压缩流的最小解压长度
MIN_DECOMPRESSED = 0x400
# stage1 末尾的 `popal; popfd; jmp rel32`
OEP_JUMP_PATTERN = bytes.fromhex("619de9")
# 无头变体的硬编码 LZMA 参数（实测 12/12 样本一致）
DEFAULT_PROPS = 0x5D  # lc=3, lp=0, pb=2
DEFAULT_DICT = 0x00200000
# 默认单样本硬超时（与通用层一致）
DEFAULT_MAX_SECONDS = 2.0


@dataclass
class NspackPayload:
    """静态解包出的候选（文件布局 PE + 恢复出的 OEP）。"""

    data: bytes
    oep_rva: int
    target_section: str
    target_rva: int
    stream_offset: int
    compressed_size: int
    decompressed_size: int
    method: str
    props: int
    dict_size: int
    warnings: list[str] = field(default_factory=list)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "nspack-static",
            "oep_rva": self.oep_rva,
            "target_section": self.target_section,
            "target_rva": self.target_rva,
            "stream_offset": self.stream_offset,
            "compressed_size": self.compressed_size,
            "decompressed_size": self.decompressed_size,
            "method": self.method,
            "props": self.props,
            "dict_size": self.dict_size,
            "size": len(self.data),
            "sha256": self.sha256,
            "warnings": self.warnings,
        }


# ---------------------------------------------------------------- PE 小工具


def _pe_info(data: bytes) -> dict[str, Any] | None:
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError:
        return None
    try:
        opt = pe.OPTIONAL_HEADER
        sections: list[dict[str, Any]] = []
        for section in pe.sections[:96]:
            raw_name = section.Name.rstrip(b"\x00")
            sections.append(
                {
                    "name": raw_name.decode("latin1", "replace"),
                    "raw_name": raw_name,
                    "va": int(section.VirtualAddress),
                    "vsize": int(section.Misc_VirtualSize),
                    "raw_ptr": int(section.PointerToRawData),
                    "raw_size": int(section.SizeOfRawData),
                    "executable": bool(int(section.Characteristics) & 0x20000000),
                    "code": bool(int(section.Characteristics) & 0x20),
                }
            )
        return {
            "image_base": int(opt.ImageBase),
            "image_size": int(opt.SizeOfImage),
            "size_of_headers": int(opt.SizeOfHeaders),
            "ep": int(opt.AddressOfEntryPoint),
            "sections": sections,
        }
    except Exception:  # noqa: BLE001
        return None
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass


def _lzma_filters(props: int, dict_size: int) -> list[dict[str, Any]] | None:
    if not (0 <= props < 225):
        return None
    lc, rest = props % 9, props // 9
    lp, pb = rest % 5, rest // 5
    if lp > 4 or pb > 4 or not (0x1000 <= dict_size <= 0x10000000):
        return None
    return [{"id": lzma.FILTER_LZMA1, "dict_size": int(dict_size),
             "lc": lc, "lp": lp, "pb": pb}]


def _decode(data: bytes, offset: int, filters: list[dict[str, Any]], cap: int) -> tuple[bytes, int, bool] | None:
    """解压并返回 (输出, 消耗的输入字节, 是否读到流结束)。"""
    try:
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
        out = decoder.decompress(data[offset:], max_length=cap)
        consumed = (len(data) - offset) - len(decoder.unused_data)
        return out, consumed, bool(decoder.eof)
    except Exception:  # noqa: BLE001 - 不是合法 LZMA 流
        return None


# ---------------------------------------------------------------- 流定位


def _find_header_stream(data: bytes, info: dict[str, Any]) -> dict[str, Any] | None:
    """找 13 字节自定义头（props/dict/csize/usize）的流；这是最稳的一类。"""
    for section in info["sections"]:
        if section["raw_size"] <= 0:
            continue
        start = section["raw_ptr"]
        end = min(len(data), start + section["raw_size"])
        for off in range(start, max(start, end - 16)):
            props = data[off]
            filters = _lzma_filters(props, int.from_bytes(data[off + 1:off + 5], "little"))
            if filters is None:
                continue
            dict_size = int.from_bytes(data[off + 1:off + 5], "little")
            csize = int.from_bytes(data[off + 5:off + 9], "little")
            usize = int.from_bytes(data[off + 9:off + 13], "little")
            if not (0x400 <= usize <= MAX_DECOMPRESSED) or csize < 0x100:
                continue
            if off + 13 + csize > len(data) or data[off + 13] != 0:
                continue
            result = _decode(data, off + 13, filters, usize + 1)
            if not result or len(result[0]) != usize:
                continue
            return {
                "stream_offset": off + 13,
                "header_offset": off,
                "compressed_size": csize,
                "decompressed_size": usize,
                "props": props,
                "dict_size": dict_size,
                "method": "lzma-header",
                "data": result[0],
            }
    return None


def _find_raw_streams(
    data: bytes,
    info: dict[str, Any],
    target: dict[str, Any],
    *,
    deadline: float,
    props: int = DEFAULT_PROPS,
    dict_size: int = DEFAULT_DICT,
) -> list[dict[str, Any]]:
    """无头变体：扫所有 ``data[off]==0`` 的偏移，要求流结束于文件/节末尾。"""
    filters = _lzma_filters(props, dict_size)
    if filters is None:
        return []
    span = max(target["vsize"], target["raw_size"])
    cap = min(max(span + 0x80000, 0x10000), MAX_DECOMPRESSED)
    found: list[dict[str, Any]] = []
    for section in info["sections"]:
        if section["raw_size"] <= 0:
            continue
        start = section["raw_ptr"]
        end = min(len(data), start + section["raw_size"])
        for off in range(start, end):
            if time.monotonic() > deadline:
                return found
            if data[off] != 0:
                continue
            result = _decode(data, off, filters, cap)
            if not result:
                continue
            out, consumed, ended = result
            if len(out) < MIN_DECOMPRESSED:
                continue
            # 结构约束：流必须吃到文件末尾或所在节末尾（NSPack 的流是最后一块数据）
            if off + consumed != len(data) and off + consumed != end:
                continue
            found.append(
                {
                    "stream_offset": off,
                    "compressed_size": consumed,
                    "decompressed_size": len(out),
                    "props": props,
                    "dict_size": dict_size,
                    "method": "lzma-raw",
                    "data": out,
                    "ended": ended,
                }
            )
    # 同一个流会被它后面的连续 0 字节重复命中（多解出几个字节），按输出长度取最大
    found.sort(key=lambda item: -item["decompressed_size"])
    deduped: list[dict[str, Any]] = []
    seen: set[int] = set()
    for item in found:
        if any(abs(item["stream_offset"] - other) < 0x100 for other in seen):
            continue
        seen.add(item["stream_offset"])
        deduped.append(item)
    return deduped


# ---------------------------------------------------------------- OEP / 重建


def _recover_oep(
    data: bytes, info: dict[str, Any], target_va: int, target_span: int
) -> tuple[int, int] | None:
    """从 stage1 尾部 `popal; popfd; jmp rel32` 还原 OEP。返回 (oep_rva, pattern_file_off)。"""
    lo = target_va
    hi = target_va + target_span
    for section in info["sections"]:
        if section["raw_size"] <= 0:
            continue
        start = section["raw_ptr"]
        end = min(len(data), start + section["raw_size"])
        pos = data.find(OEP_JUMP_PATTERN, start, end)
        while pos >= 0:
            pattern_va = info["image_base"] + section["va"] + (pos - start)
            jmp_va = pattern_va + 2  # `61 9d` 后面才是 e9
            rel = int.from_bytes(data[pos + 3:pos + 7], "little", signed=True)
            oep = ((jmp_va + 5 + rel) & 0xFFFFFFFF) - info["image_base"]
            if lo <= oep < hi:
                return oep, pos
            pos = data.find(OEP_JUMP_PATTERN, pos + 1, end)
    return None


def _build_image(
    data: bytes,
    info: dict[str, Any],
    target: dict[str, Any],
    block: bytes,
    oep_rva: int,
) -> tuple[bytes | None, list[str]]:
    warnings: list[str] = []
    size = info["image_size"]
    if size <= 0 or size > MAX_DECOMPRESSED:
        return None, ["SizeOfImage 不合理"]
    mapped = bytearray(size)
    header = min(info["size_of_headers"], len(data), size)
    mapped[:header] = data[:header]
    for section in info["sections"]:
        if section["raw_size"] <= 0 or section["va"] >= size:
            continue
        chunk = data[section["raw_ptr"]:min(len(data), section["raw_ptr"] + section["raw_size"])]
        room = size - section["va"]
        mapped[section["va"]:section["va"] + min(len(chunk), room)] = chunk[:room]
    span = max(target["vsize"], target["raw_size"])
    dest = target["va"]
    if dest >= size:
        return None, ["解压目标节越界"]
    write = min(len(block), span, size - dest)
    mapped[dest:dest + write] = block[:write]
    if len(block) > span:
        warnings.append(
            f"解压块 {len(block)}B 比目标节 {span}B 多 {len(block)-span}B（stub 的 fixup/reloc 表，未写入镜像）"
        )
    elif len(block) < span:
        warnings.append(f"目标节尾部 {span-len(block)}B 按 NSPack 语义零填充")
    try:
        e_lfanew = int.from_bytes(mapped[0x3C:0x40], "little")
        opt = e_lfanew + 24
        if not (0 < e_lfanew < 0x1000) or opt + 20 > len(mapped):
            return None, ["PE 头异常"]
        mapped = bytearray(mapped)
        mapped[opt + 16:opt + 20] = int(oep_rva).to_bytes(4, "little")
    except (IndexError, ValueError):
        return None, ["PE 头回填失败"]
    from ..emu.core import rebuild_file_image

    rebuilt = rebuild_file_image(bytes(mapped), oep_rva=oep_rva)
    if not rebuilt or rebuilt[:2] != b"MZ":
        return None, ["文件布局重排失败"]
    return rebuilt, warnings


# ---------------------------------------------------------------- 入口


def static_unpack(
    data: bytes,
    *,
    max_seconds: float = DEFAULT_MAX_SECONDS,
    max_payloads: int = 1,
) -> list[NspackPayload]:
    """NSPack 静态解包入口：返回候选（解不出就是空列表，绝不伪造）。

    纯静态：不加载、不执行样本。单样本硬超时 ``max_seconds``。
    """
    started = time.monotonic()
    deadline = started + max_seconds
    if not data or len(data) < 0x400 or data[:2] != b"MZ":
        return []
    info = _pe_info(data)
    if info is None:
        return []
    zero_sections = [
        section for section in info["sections"]
        if section["raw_size"] == 0 and section["vsize"] > 0
    ]
    if not zero_sections:
        return []
    zero_sections.sort(key=lambda section: -max(section["vsize"], section["raw_size"]))
    payloads: list[NspackPayload] = []
    tried: set[str] = set()
    for target in zero_sections[:2]:
        if time.monotonic() > deadline:
            break
        span = max(target["vsize"], target["raw_size"])
        oep_hit = _recover_oep(data, info, target["va"], span)
        if oep_hit is None:
            continue
        oep_rva = oep_hit[0]
        streams: list[dict[str, Any]] = []
        header_stream = _find_header_stream(data, info)
        if header_stream is not None:
            streams = [header_stream]
        else:
            streams = _find_raw_streams(data, info, target, deadline=deadline)
        for stream in streams:
            if time.monotonic() > deadline:
                break
            key = f"{stream['stream_offset']}:{stream['decompressed_size']}"
            if key in tried:
                continue
            tried.add(key)
            rebuilt, warnings = _build_image(data, info, target, stream["data"], oep_rva)
            if not rebuilt:
                continue
            payloads.append(
                NspackPayload(
                    data=rebuilt,
                    oep_rva=oep_rva,
                    target_section=target["name"],
                    target_rva=target["va"],
                    stream_offset=stream["stream_offset"],
                    compressed_size=stream["compressed_size"],
                    decompressed_size=stream["decompressed_size"],
                    method=stream["method"],
                    props=stream["props"],
                    dict_size=stream["dict_size"],
                    warnings=warnings,
                )
            )
            if len(payloads) >= max_payloads:
                return payloads
    return payloads


def looks_like_nspack(data: bytes, hint: str | None = None) -> bool:
    """轻量门槛：hint 命中 NSPack 或节名像 NSPack 的零-RAW 布局。"""
    text = str(hint or "").lower()
    if "nspack" in text or "npack" in text or "nsp" in text:
        return True
    info = _pe_info(data)
    if info is None:
        return False
    names = " ".join(section["raw_name"].decode("latin1", "replace").lower()
                     for section in info["sections"])
    if "nsp" in names:
        return True
    zero = [s for s in info["sections"] if s["raw_size"] == 0 and s["vsize"] >= 0x8000]
    return bool(zero) and any("nsp" in s["name"].lower() or s["name"] in ("", "rising0")
                              for s in info["sections"])


__all__ = ["NspackPayload", "looks_like_nspack", "static_unpack"]

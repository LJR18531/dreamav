"""aPLib 静态解压兜底（经典壳：FSG 2.0、部分 NSPack/手工加壳载荷）。

为什么需要静态兜底
------------------
`dreamav.packers.generic` 的 unicorn 模拟对 FSG 能解 11/12，但剩下的失败样本是
「模拟还没跑到 OEP 就崩/超时」；FSG 的压缩算法就是 aPLib（Jørgen Ibsen），压缩流
本身不依赖 CPU 环境，**可以直接扫出来解压**。静态路径不执行任何样本字节，只做
纯字节运算，因此比模拟快且确定。

格式（aPLib 1.x，与公开的 Kabopan/Public-Domain 参考实现一致）
--------------------------------------------------------------
- 压缩流是「MSB-first 位流 + 字节对齐的附带数据」交错；**第一个字节是字面量**
  （所以载荷以 ``MZ`` 开头时，压缩流的首字节一定是 ``'M'``）。
- 2-bit tag：``0`` 字面量、``10`` block、``110`` short block、``111`` single byte。
- block：先读变长 ``encoded_offset``、再读变长 ``length``；``encoded_offset==2`` &&
  上一条是字面量/single byte 时复用 ``last_offset``，否则
  ``last_offset = (encoded_offset-3)<<8 | next_byte``；长度按 offset 区间补 0/1/2。
- short block：一个字节 ``(offset<<1)|(length-2)``，``offset==0`` 表示流结束。
- single byte：4-bit offset，指向最近 1..15 字节；offset==0 输出一个 0。
- 变长数：最高位隐含，逐位读「值位 + 续位」。

实现选择
--------
- 只做**解压**，不做压缩；不依赖任何第三方库。
- 扫描策略：aPLib 流首字节 = 载荷首字节，因此只尝试数据里所有 ``b'M'`` 位置，
  解压后立即校验 ``MZ`` + PE 头；无效偏移在输出前几个字节就中止，代价极低。
- 输出可以是「内存镜像布局」（FSG 常见：节区只有 RVA、RawSize=0）或「文件布局」，
  上层用 :func:`looks_like_memory_image` / ``generic.rebuild_file_image`` 判断并重排。
- 单样本有硬超时（默认 2.0s）和输出上限（默认 16MB），绝不无限解压。

本模块是**严格静态**的：不加载、不执行、不映射样本到任何进程。
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any

import pefile

# aPLib 解压输出上限：经典壳的原始镜像很少超过 16MB，超过就放弃（防止垃圾流撑爆内存）
MAX_OUTPUT = 16 * 1024 * 1024
# 单个偏移候选最多解压多少字节（成功流会提前撞到 SizeOfImage 或结束标记）
DEFAULT_MAX_OUTPUT = 16 * 1024 * 1024
# 扫描时最多尝试多少个 'M' 偏移（大文件兜底）
DEFAULT_MAX_OFFSETS = 200_000
# 扫描硬超时（秒）
DEFAULT_MAX_SECONDS = 2.0
# 有效载荷的最小长度：比这还小的「PE」不足以是真实镜像
MIN_PAYLOAD = 0x2000
# 首字节必须是 'M'（MZ 的第一个字节）
_M = 0x4D
_Z = 0x5A

# 命中这些 hint 才值得跑 aPLib 扫描（避免对所有样本做无谓扫描）
APLIB_HINT_RE = None  # 延迟编译，避免 import re 的开销级联


class _EndOfStream(Exception):
    """位流/数据流读完。"""


class _BadStream(Exception):
    """非法回溯偏移（offset 超过已输出长度）。"""


@dataclass
class AplibPayload:
    """一个从固定偏移解压成功、并通过 PE 校验的 aPLib 载荷。"""

    data: bytes
    offset: int
    consumed: int
    layout: str  # "memory" / "file"
    oep_rva: int = 0
    image_base: int = 0
    image_size: int = 0
    sections: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "aplib",
            "offset": self.offset,
            "consumed": self.consumed,
            "size": len(self.data),
            "layout": self.layout,
            "oep_rva": self.oep_rva,
            "sha256": self.sha256,
            "warnings": self.warnings,
        }


def decompress(
    data: bytes,
    offset: int = 0,
    *,
    max_output: int = DEFAULT_MAX_OUTPUT,
    expect_mz: bool = False,
) -> tuple[bytes, int, bool] | None:
    """解压从 ``offset`` 开始的 aPLib 流。

    返回 ``(payload, consumed_bytes, terminated)``：
    - ``terminated=True`` 表示读到了 short-block 的结束标记；
    - ``False`` 表示撞到输出上限/EOS（载荷可能仍然完整，由上层按 PE 结构判断）；
    - 返回 ``None`` 表示这个偏移不是合法 aPLib 流（首字节不是 'M'、回溯越界等）。

    ``expect_mz=True`` 时做两个早退优化：首字节必须是 ``'M'``，且输出第二个
    字节必须是 ``'Z'``——扫描时 99% 的假偏移会在两三个字节内被淘汰。
    """
    n = len(data)
    if offset < 0 or offset >= n:
        return None
    if expect_mz and data[offset] != _M:
        return None
    pos = offset
    out = bytearray()

    def read_byte() -> int:
        nonlocal pos
        if pos >= n:
            raise _EndOfStream
        value = data[pos]
        pos += 1
        return value

    bitbuf = 0
    bitcount = 0

    def read_bit() -> int:
        nonlocal bitbuf, bitcount, pos
        if bitcount == 0:
            if pos >= n:
                raise _EndOfStream
            bitbuf = data[pos]
            pos += 1
            bitcount = 8
        bitcount -= 1
        return (bitbuf >> bitcount) & 1

    def read_var() -> int:
        """变长数（>=2）：1 隐含 + 值位 + 续位。"""
        value = 1
        value = (value << 1) + read_bit()
        while read_bit():
            value = (value << 1) + read_bit()
            if value > MAX_OUTPUT:  # 垃圾流会读出天文数字，立即放弃
                raise _BadStream
        return value

    def back_copy(distance: int, length: int) -> None:
        start = len(out) - distance
        if distance <= 0 or start < 0:
            raise _BadStream
        if length > max_output - len(out):
            raise _BadStream
        # 非重叠时一次切片拷贝；重叠时按 distance 分块倍增（LZ 常见的 RLE 语义）
        if distance >= length:
            out.extend(out[start:start + length])
        else:
            remaining = length
            while remaining > 0:
                chunk = min(distance, remaining)
                out.extend(out[len(out) - distance: len(out) - distance + chunk])
                remaining -= chunk

    try:
        # 第一个字节是字面量
        first = read_byte()
        if expect_mz and first != _M:
            return None
        out.append(first)
        pair = True
        last_offset = 0
        terminated = False
        while True:
            tag = 0
            while tag < 3 and read_bit():
                tag += 1
            if tag == 0:  # literal
                out.append(read_byte())
                pair = True
            elif tag == 1:  # block
                encoded = read_var() - 2
                if encoded == 0 and pair:
                    distance = last_offset
                    length = read_var()
                else:
                    if pair:
                        encoded -= 1
                    distance = encoded * 256 + read_byte()
                    length = read_var()
                    if distance < 0x80 or distance >= 0x7D00:
                        length += 2
                    elif distance >= 0x500:
                        length += 1
                last_offset = distance
                back_copy(distance, length)
                pair = False
            elif tag == 2:  # short block
                value = read_byte()
                if value <= 1:
                    terminated = True
                    break
                distance = value >> 1
                length = 2 + (value & 1)
                back_copy(distance, length)
                last_offset = distance
                pair = False
            else:  # single byte
                distance = 0
                for _ in range(4):
                    distance = (distance << 1) + read_bit()
                if distance:
                    back_copy(distance, 1)
                else:
                    out.append(0)
                pair = True
            if expect_mz and len(out) >= 2 and out[1] != _Z:
                return None
            if len(out) >= max_output:
                break
    except _EndOfStream:
        if not out:
            return None
    except _BadStream:
        return None
    if not out:
        return None
    if expect_mz and out[0] != _M:
        return None
    return bytes(out), pos - offset, terminated


def looks_like_memory_image(blob: bytes) -> bool:
    """载荷像「内存镜像布局」：节区有 RVA/VirtualSize，但没有文件原始数据指针。

    FSG 解压出来的是完整内存镜像（文件头 + 各节按 SectionAlignment 排布），
    需要 generic.rebuild_file_image 重排成文件布局；有的壳直接产出文件布局。
    """
    try:
        pe = pefile.PE(data=blob, fast_load=True)
    except pefile.PEFormatError:
        return False
    try:
        sections = list(pe.sections[:64])
        if not sections:
            return False
        raw_present = sum(1 for section in sections if int(section.SizeOfRawData) > 0)
        raw_zero = sum(1 for section in sections if int(section.SizeOfRawData) == 0)
        # 大多数节 RawSize=0（或 PointerToRawData 全都为 0）→ 内存镜像
        pointers_zero = all(int(section.PointerToRawData) == 0 for section in sections)
        return pointers_zero or raw_zero > raw_present
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass


def _parse_payload(blob: bytes) -> dict[str, Any] | None:
    """解析载荷 PE 头，返回 EP/ImageBase/SizeOfImage/节表；失败返回 None。"""
    try:
        pe = pefile.PE(data=blob, fast_load=True)
    except pefile.PEFormatError:
        return None
    try:
        opt = pe.OPTIONAL_HEADER
        sections = []
        for section in pe.sections[:96]:
            try:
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
            except Exception:  # noqa: BLE001
                continue
        return {
            "oep": int(opt.AddressOfEntryPoint),
            "image_base": int(opt.ImageBase),
            "image_size": int(opt.SizeOfImage),
            "size_of_headers": int(opt.SizeOfHeaders),
            "file_alignment": int(opt.FileAlignment),
            "section_alignment": int(opt.SectionAlignment),
            "sections": sections,
        }
    except Exception:  # noqa: BLE001
        return None
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass


def _payload_from_blob(blob: bytes, offset: int, consumed: int) -> AplibPayload | None:
    """把解压出的字节校验成 PE 载荷（不重排，只判断布局并返回元数据）。"""
    if len(blob) < MIN_PAYLOAD or blob[:2] != b"MZ":
        return None
    info = _parse_payload(blob)
    if info is None:
        return None
    if not (0x200 <= info["image_size"] <= MAX_OUTPUT):
        return None
    if info["size_of_headers"] <= 0 or info["size_of_headers"] > len(blob):
        return None
    sections = info["sections"]
    if not sections:
        return None
    # 节区跨度必须合理（防垃圾流碰巧凑出 PE 头）
    if any(section["va"] >= info["image_size"] for section in sections):
        return None
    layout = "memory" if looks_like_memory_image(blob) else "file"
    warnings: list[str] = []
    if len(blob) < info["image_size"] and layout == "memory":
        warnings.append(f"解压输出 {len(blob)}B < SizeOfImage {info['image_size']}B（镜像被截断）")
    return AplibPayload(
        data=blob,
        offset=offset,
        consumed=consumed,
        layout=layout,
        oep_rva=info["oep"],
        image_base=info["image_base"],
        image_size=info["image_size"],
        sections=sections,
        warnings=warnings,
    )


def scan(
    data: bytes,
    *,
    min_offset: int = 0,
    max_output: int = DEFAULT_MAX_OUTPUT,
    max_seconds: float = DEFAULT_MAX_SECONDS,
    max_offsets: int = DEFAULT_MAX_OFFSETS,
    max_payloads: int = 4,
) -> list[AplibPayload]:
    """只扫描 ``data`` 里所有 ``'M'`` 位置，尝试解压出合法 PE 载荷。

    这是**纯静态**扫描：不做任何执行/映射。扫描按偏移从小到大，命中一个载荷后
    继续找（去重 sha256），最多 ``max_payloads`` 个；超时/超次数立即停止。
    """
    started = time.monotonic()
    payloads: list[AplibPayload] = []
    seen: set[str] = set()
    tried = 0
    cursor = max(0, int(min_offset))
    n = len(data)
    while cursor < n:
        index = data.find(b"M", cursor)
        if index < 0:
            break
        cursor = index + 1
        tried += 1
        if tried > max_offsets:
            break
        if (tried & 0x3FF) == 0 and time.monotonic() - started >= max_seconds:
            break
        result = decompress(
            data,
            index,
            max_output=max_output,
            expect_mz=True,
        )
        if result is None:
            continue
        blob, consumed, _terminated = result
        payload = _payload_from_blob(blob, index, consumed)
        if payload is None:
            continue
        digest = payload.sha256
        if digest in seen:
            continue
        seen.add(digest)
        payloads.append(payload)
        if len(payloads) >= max_payloads:
            break
    return payloads


def looks_like_aplib_hint(hint: str | None) -> bool:
    """hint 是否属于「aPLib 系」壳（FSG / 部分 NSPack / 明确写 aPLib）。"""
    global APLIB_HINT_RE
    if not hint:
        return False
    if APLIB_HINT_RE is None:
        import re

        APLIB_HINT_RE = re.compile(r"fsg|nspack|npack|aplib|apack", re.IGNORECASE)
    return bool(APLIB_HINT_RE.search(str(hint)))


def unpack(
    data: bytes,
    hint: str | None = None,
    *,
    max_seconds: float = DEFAULT_MAX_SECONDS,
    max_output: int = DEFAULT_MAX_OUTPUT,
) -> list[AplibPayload]:
    """静态 aPLib 入口：hint 命中 aPLib 系壳时扫描并返回载荷列表。

    返回空列表 = 真没找到（不伪造）。调用方需自行判断 ``payload.layout``：
    ``memory`` 要先做内存镜像→文件布局重排，``file`` 可直接做候选。
    """
    if not data or len(data) < 0x200 or data[:2] != b"MZ":
        return []
    if hint is not None and not looks_like_aplib_hint(hint):
        return []
    return scan(data, max_seconds=max_seconds, max_output=max_output)


# ---------------------------------------------------------------- FSG 静态重建
#
# FSG 2.0 的特殊之处：aPLib 流解压出来的**不是完整镜像**，而是原程序「零文件数据
# 节」的内容（通常是 .text/.code）；FSG 入口 stub 的参数表把 dest/source/OEP 三个
# 绝对地址都写在文件里：
#     [dest_va][source_va] ... [getbit_va][func2][func3][oep_va] ...
# 找到 stub 里 getbit 例程的地址后，就能从参数表反推压缩流位置、解压目标节和
# 原始 OEP——这也是 FSG 静态路径能拿到与模拟**逐位一致 OEP** 的原因。
GETBIT_PATTERN = bytes.fromhex("02d275058a1646")  # add dl,dl / jne +5 / mov dl,[esi] / inc esi
FSG_MAX_DECOMPRESSED = 8 * 1024 * 1024


@dataclass
class StaticPEPayload:
    """静态 aPLib 重建出的候选（文件布局 PE + 恢复出的 OEP）。"""

    data: bytes
    oep_rva: int
    dest_section: str
    dest_rva: int
    stream_offset: int
    consumed: int
    decompressed_size: int
    oep_source: str
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "static-aplib",
            "oep_rva": self.oep_rva,
            "dest_section": self.dest_section,
            "dest_rva": self.dest_rva,
            "stream_offset": self.stream_offset,
            "consumed": self.consumed,
            "decompressed_size": self.decompressed_size,
            "oep_source": self.oep_source,
            "size": len(self.data),
            "sha256": hashlib.sha256(self.data).hexdigest(),
            "warnings": self.warnings,
        }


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
            "sections": sections,
        }
    except Exception:  # noqa: BLE001
        return None
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass


def _section_for_rva(sections: list[dict[str, Any]], rva: int) -> dict[str, Any] | None:
    for section in sections:
        span = max(section["vsize"], section["raw_size"])
        if section["va"] <= rva < section["va"] + span:
            return section
    return None


def _map_va_to_file(
    va: int, info: dict[str, Any], file_size: int
) -> int | None:
    rva = va - info["image_base"]
    if 0 <= rva < info["size_of_headers"] and rva < file_size:
        return rva
    for section in info["sections"]:
        span = max(section["vsize"], section["raw_size"])
        if section["va"] <= rva < section["va"] + span and section["raw_size"] > 0:
            offset = section["raw_ptr"] + (rva - section["va"])
            if 0 <= offset < file_size:
                return offset
    return None


def _fsg_parameter_tables(
    data: bytes, info: dict[str, Any]
) -> list[dict[str, int]]:
    """在 FSG stub 里找 getbit 例程，再从参数表反推 source/dest/OEP。

    表结构（实测 11/11 FSG 2.0 样本一致）：
    ``getbit_va`` 之前的第 8/7 个 dword 分别是 dest_va / source_va；
    ``getbit_va`` 之后第 3 个 dword 是 OEP 的绝对地址。
    """
    regions: list[tuple[int, int, int]] = [(0, min(info["size_of_headers"], len(data)), 0)]
    for section in info["sections"]:
        if section["raw_size"] > 0:
            start = section["raw_ptr"]
            end = min(len(data), start + section["raw_size"])
            if end > start:
                regions.append((start, end, section["va"] - start))
    getbit_addresses: list[int] = []
    for start, end, delta in regions:
        pos = data.find(GETBIT_PATTERN, start, end)
        while pos >= 0:
            getbit_addresses.append(info["image_base"] + pos + delta)
            pos = data.find(GETBIT_PATTERN, pos + 1, end)
    tables: list[dict[str, int]] = []
    for getbit_va in getbit_addresses:
        needle = getbit_va.to_bytes(4, "little")
        pos = data.find(needle)
        while pos >= 0:
            if pos >= 0x20 and pos + 0x10 <= len(data):
                dest_va = int.from_bytes(data[pos - 0x20:pos - 0x1C], "little")
                source_va = int.from_bytes(data[pos - 0x1C:pos - 0x18], "little")
                oep_va = int.from_bytes(data[pos + 0x0C:pos + 0x10], "little")
                low = info["image_base"]
                high = low + info["image_size"]
                if low < dest_va < high and low < source_va < high and low < oep_va < high:
                    tables.append(
                        {
                            "getbit_va": getbit_va,
                            "dest_va": dest_va,
                            "source_va": source_va,
                            "oep_va": oep_va,
                        }
                    )
            pos = data.find(needle, pos + 1)
    return tables


def _fsg_memory_image(
    data: bytes, info: dict[str, Any], dest_rva: int, blob: bytes
) -> bytes | None:
    """按原节表把 packed 文件摊成内存镜像，再把解压出的节内容写进去。"""
    size = info["image_size"]
    if size <= 0 or size > MAX_OUTPUT:
        return None
    mapped = bytearray(size)
    header = min(info["size_of_headers"], len(data), size)
    mapped[:header] = data[:header]
    for section in info["sections"]:
        if section["raw_size"] <= 0 or section["va"] >= size:
            continue
        end = min(len(data), section["raw_ptr"] + section["raw_size"])
        chunk = data[section["raw_ptr"]:end]
        if not chunk:
            continue
        room = size - section["va"]
        mapped[section["va"]:section["va"] + min(len(chunk), room)] = chunk[:room]
    write_end = min(size, dest_rva + len(blob))
    if dest_rva >= size or write_end <= dest_rva:
        return None
    mapped[dest_rva:write_end] = blob[: write_end - dest_rva]
    return bytes(mapped)


def fsg_static_unpack(
    data: bytes,
    *,
    max_seconds: float = DEFAULT_MAX_SECONDS,
    max_payloads: int = 2,
) -> list[StaticPEPayload]:
    """FSG 2.0 静态重建：找 aPLib 流 → 解压目标节 → 参数表恢复 OEP → 文件布局 PE。

    纯静态，不执行样本；找不到就返回空列表（不伪造）。单样本硬超时
    ``max_seconds``。返回的 ``oep_rva`` 来自 FSG 参数表，不是猜的。
    """
    started = time.monotonic()
    if not data or len(data) < 0x400 or data[:2] != b"MZ":
        return []
    info = _pe_info(data)
    if info is None:
        return []
    sections = info["sections"]
    if not sections:
        return []
    payloads: list[StaticPEPayload] = []
    seen: set[str] = set()
    warnings: list[str] = []
    tables = _fsg_parameter_tables(data, info)
    for table in tables:
        if time.monotonic() - started >= max_seconds:
            break
        source_off = _map_va_to_file(table["source_va"], info, len(data))
        if source_off is None:
            continue
        dest_rva = table["dest_va"] - info["image_base"]
        oep_rva = table["oep_va"] - info["image_base"]
        dest_section = _section_for_rva(sections, dest_rva)
        if dest_section is None:
            continue
        out = decompress(
            data,
            source_off,
            max_output=min(FSG_MAX_DECOMPRESSED, info["image_size"]),
            expect_mz=False,
        )
        if not out:
            continue
        blob, consumed, terminated = out
        if len(blob) < 0x100 or not terminated:
            continue
        mapped = _fsg_memory_image(data, info, dest_rva, blob)
        if mapped is None:
            continue
        # 用参数表里的 OEP 回填 PE 头，再按原节表重排成文件布局
        try:
            e_lfanew = int.from_bytes(mapped[0x3C:0x40], "little")
            opt = e_lfanew + 24
            if not (0 < e_lfanew < 0x1000) or opt + 20 > len(mapped):
                continue
            mapped = bytearray(mapped)
            mapped[opt + 16:opt + 20] = int(oep_rva).to_bytes(4, "little")
        except (IndexError, ValueError):
            continue
        try:
            from ..emu.core import rebuild_file_image

            rebuilt = rebuild_file_image(bytes(mapped), oep_rva=oep_rva)
        except Exception:  # noqa: BLE001
            rebuilt = None
        if not rebuilt or rebuilt[:2] != b"MZ" or _pe_info(rebuilt) is None:
            continue
        digest = hashlib.sha256(rebuilt).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        payloads.append(
            StaticPEPayload(
                data=rebuilt,
                oep_rva=oep_rva,
                dest_section=dest_section["name"],
                dest_rva=dest_rva,
                stream_offset=source_off,
                consumed=consumed,
                decompressed_size=len(blob),
                oep_source="fsg-param-table",
                warnings=list(warnings),
            )
        )
        if len(payloads) >= max_payloads:
            break
    return payloads


__all__ = [
    "DEFAULT_MAX_SECONDS",
    "MAX_OUTPUT",
    "AplibPayload",
    "StaticPEPayload",
    "decompress",
    "fsg_static_unpack",
    "looks_like_aplib_hint",
    "looks_like_memory_image",
    "scan",
    "unpack",
]


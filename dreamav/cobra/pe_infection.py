"""PE 感染型病毒清除与宿主修复。

覆盖两类 PE 感染形态，全部纯静态分析、永远只生成新副本，绝不修改原文件：

1. Sality 类代码劫持（``hook_section_restore``）：
   * 恢复被劫持的入口/SEH prolog/CRT 调用/导入 thunk/TLS 回调；
   * 清除注入在代码节空隙中的跳转桩、解码器与诱饵跳转，恢复原始填充字节；
   * 截断被病毒扩展的末节，恢复节名 / VirtualSize / SizeOfRawSize / SizeOfImage；
   * 当前覆盖 5 类 hook：``msvc_cookie_hook``、``seh_prolog_hook``、
     ``borland_heap_hook``、``import_thunk_hook``、``tls_callback_hook``。

2. 重定位节载荷扩展（``truncate_reloc_payload``，2026-12-26 新增）：
   * 变种 A：末节被重命名为 ``UPX1*``，``DataDirectory[5]`` 指向末节 VA，
     合法重定位块前缀之后追加高熵加密载荷；
   * 变种 B：末节被重命名为 ``UPX1*``，``DataDirectory[5]`` 被清零，
     载荷前仍保留合法重定位块前缀；
   * 变种 C：保持 ``.reloc`` 节名，把末节 RawSize 撑大并改为可写/可执行，
     原有合法重定位块之后植入加密载荷。
   该形态不改入口点；修复时顺序解析 ``.reloc`` 重定位块定位原始边界，
   保留合法块前缀，剥离载荷并恢复节名/只读属性/SizeOfImage/重定位目录/CheckSum；
   修复前必须严格确认载荷起始位于 FileAlignment 对齐边界，否则拒绝自动改写。

3. 资源节载荷扩展 / 同名节追加（2026-12-26 补充 D/E）：
   * 变种 D（``truncate_rsrc_payload``）：节数量/名称/属性不变，原有 ``.rsrc``
     被撑大并把加密载荷追加到文件尾；资源目录树声明的最大数据结束偏移与
     RawSize 之间留下 400KB~1500KB 的 slack，尾部高熵、头部低熵；
   * 变种 E（``remove_appended_rsrc_section``）：在文件尾追加一个同名 ``.rsrc``
     节（400KB~1500KB、属性含 IMAGE_SCN_MEM_WRITE），原节表和资源目录不变。
   修复时 D 按资源目录边界恢复 ``.rsrc`` RawSize/VirtualSize 并截断文件尾载荷；
   E 移除追加的同名节、恢复节数/SizeOfImage/CheckSum 并截断追加节 raw。

通用原则：不删除被感染宿主（签名系统文件用户无法简单删除），只还原宿主；
overlay 残尾按原样保留、被覆盖部分如实标注；所有修复结果在内存复检 6 项验证。
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import struct
from collections import Counter
from pathlib import Path
from typing import Any

from .object_id import pe_layout_info

# pefile / capstone 仅在需要完整 Python 复检/修复时才加载；普通干净 PE
# 走 Rust 预检热路径时不导入这两个重依赖，降低启动耗时与常驻内存。
pefile = None  # type: ignore
Cs = None  # type: ignore
CS_ARCH_X86 = CS_MODE_32 = CS_MODE_64 = 0  # type: ignore
_PY_DEPS_STATE: bool | None = None
_FORCE_PYTHON = os.environ.get("DREAMAV_PE_INFECTION_PYTHON", "").strip().lower() in (
    "1", "true", "yes", "on",
)


def _ensure_python_deps() -> bool:
    """延迟加载 pefile/capstone；缺失时返回 False 并保持原有降级语义。"""
    global pefile, Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, _PY_DEPS_STATE
    if _PY_DEPS_STATE is not None:
        return _PY_DEPS_STATE
    try:
        import pefile as _pefile  # type: ignore
    except Exception:  # pragma: no cover - 运行环境缺依赖
        _pefile = None
    try:
        from capstone import (  # type: ignore
            CS_ARCH_X86 as _cs_arch_x86,
            CS_MODE_32 as _cs_mode_32,
            CS_MODE_64 as _cs_mode_64,
            Cs as _Cs,
        )
    except Exception:  # pragma: no cover
        _Cs = None
        _cs_arch_x86 = _cs_mode_32 = _cs_mode_64 = 0
    pefile = _pefile
    Cs = _Cs
    CS_ARCH_X86 = _cs_arch_x86
    CS_MODE_32 = _cs_mode_32
    CS_MODE_64 = _cs_mode_64
    _PY_DEPS_STATE = bool(pefile is not None and Cs is not None)
    return _PY_DEPS_STATE

__all__ = [
    "inspect_pe_infection",
    "clean_pe_infection_copy",
    "repair_pe_infection_bytes",
]

_MAGIC_COOKIE_X86 = b"\xbf\x4e\xe6\x40\xbb"
_MAGIC_COOKIE_X64 = b"\x32\xa2\xdf\x2d\x99\x2b\x00\x00"
_HEAP_INIT_RE = re.compile(
    rb"\x33\xc0\x6a\x00\x39\x44\x24\x08\x68....\x0f\x94\xc0\x50\xff\x15....", re.S
)
_HEAP_CALL_RE = re.compile(rb"\x6a\x01\xe8....\x59\x85\xc0\x75.", re.S)
_SEH_CALL_RE = re.compile(rb"\x6a.\x68....\xe8....", re.S)
_TLS_CALLBACK_RE = re.compile(rb"\x55(?:\x8b\xec|\x89\xe5)\x8b\x45\x0c\x83\xf8\x03", re.S)

_HOOK_LABELS = {
    "msvc_cookie_hook": "MSVC 安全 Cookie 入口调用劫持",
    "seh_prolog_hook": "SEH prolog 入口调用劫持",
    "borland_heap_hook": "Borland/Delphi _heap_init 调用劫持",
    "import_thunk_hook": "导入 thunk 覆写劫持（_initterm）",
    "tls_callback_hook": "TLS 回调目录劫持",
}

_RELOC_SECTION_CHARS = 0x42000040
_RELOC_BLOCK_MIN = 8
_RELOC_BLOCK_MAX = 0x100000
_MIN_RELOC_SECTION_RAW = 64 * 1024
_MIN_UPX_PAYLOAD_RAW = 256 * 1024
_UEFI_SUBSYSTEMS = frozenset((10, 11, 12, 13))  # EFI 应用/引导驱动/运行时驱动/ROM，重定位格式不同
_IMAGE_SCN_MEM_WRITE = 0x80000000
_RSRC_SECTION_NAME = b".rsrc"
_RSRC_PAYLOAD_MIN = 400 * 1024
_RSRC_PAYLOAD_MAX = 1500 * 1024
_RSRC_HEAD_WINDOW = 4 * 1024
_RSRC_TAIL_WINDOW = 64 * 1024
_RSRC_HEAD_ENTROPY_MAX = 6.0
_RSRC_TAIL_ENTROPY_MIN = 7.0
_VARIANT_LABELS = {
    "A": "PE 感染型变种 A（UPX1 重命名末节 + 重定位目录指向末节）",
    "B": "PE 感染型变种 B（UPX1 重命名末节 + 重定位目录清零）",
    "C": "PE 感染型变种 C（.reloc 末节植入加密载荷）",
    "D": "PE 感染型变种 D（.rsrc 资源节尾部植入载荷）",
    "E": "PE 感染型变种 E（追加同名可写 .rsrc 节）",
}
_VARIANT_HOOK_TYPES = {
    "A": "reloc_payload_variant_a",
    "B": "reloc_payload_variant_b",
    "C": "reloc_payload_variant_c",
    "D": "rsrc_payload_variant_d",
    "E": "duplicate_rsrc_section_variant_e",
}
_RELOC_REPAIR_MODE = "truncate_reloc_payload"
_RSRC_REPAIR_MODE = "truncate_rsrc_payload"
_APPENDED_RSRC_REPAIR_MODE = "remove_appended_rsrc_section"
_HOOK_REPAIR_MODE = "hook_section_restore"
_VARIANT_VERIFY_KEYS = (
    "pe_valid",
    "reloc_prefix_preserved",
    "payload_removed",
    "infection_absent",
    "header_consistent",
    "checksum_valid",
)
_RSRC_PAYLOAD_VERIFY_KEYS = (
    "pe_valid",
    "resource_tree_preserved",
    "payload_removed",
    "infection_absent",
    "header_consistent",
    "checksum_valid",
)
_APPENDED_RSRC_VERIFY_KEYS = (
    "pe_valid",
    "original_sections_preserved",
    "payload_removed",
    "infection_absent",
    "header_consistent",
    "checksum_valid",
)
_VARIANT_VERIFY_KEYS_MAP = {
    "A": _VARIANT_VERIFY_KEYS,
    "B": _VARIANT_VERIFY_KEYS,
    "C": _VARIANT_VERIFY_KEYS,
    "D": _RSRC_PAYLOAD_VERIFY_KEYS,
    "E": _APPENDED_RSRC_VERIFY_KEYS,
}
_LEGACY_VERIFY_KEYS = (
    "pe_valid",
    "hook_restored",
    "injected_code_cleared",
    "infection_absent",
    "header_consistent",
    "checksum_valid",
)


def _align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return int(value)
    return (int(value) + alignment - 1) // alignment * alignment


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unique_path(out_dir: Path, stem: str, suffix: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    candidate = out_dir / f"{stem}.cleaned{suffix}"
    if not candidate.exists():
        return candidate
    for idx in range(2, 1000):
        candidate = out_dir / f"{stem}.cleaned.{idx}{suffix}"
        if not candidate.exists():
            return candidate
    return out_dir / f"{stem}.cleaned.{os.getpid()}{suffix}"


class _PE:
    """轻量 PE 视图：字节读写按 RVA 映射，优先使用 pefile 解析节/目录。"""

    def __init__(self, data: bytes) -> None:
        _ensure_python_deps()
        if pefile is None or Cs is None:
            raise ValueError("缺少 pefile/capstone 依赖")
        self.data = data
        self.pe = pefile.PE(data=data, fast_load=True)
        self.base = int(self.pe.OPTIONAL_HEADER.ImageBase)
        self.is64 = int(self.pe.FILE_HEADER.Machine) == 0x8664
        self.ep = int(self.pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        self.secs = list(self.pe.sections)
        self.last = self.secs[-1]
        self.md = Cs(CS_ARCH_X86, CS_MODE_64 if self.is64 else CS_MODE_32)
        self.md.detail = True
        self.pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
            ]
        )

    def sec_of(self, rva: int):
        for s in self.secs:
            if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
                return s
        return None

    def r2o(self, rva: int) -> int | None:
        s = self.sec_of(rva)
        if s is None:
            return None
        off = s.PointerToRawData + (rva - s.VirtualAddress)
        if 0 <= off < len(self.data):
            return off
        return None

    def read(self, rva: int, n: int) -> bytes:
        o = self.r2o(rva)
        if o is None:
            return b""
        return self.data[o:o + n]

    def code_secs(self):
        return [s for s in self.secs if int(s.Characteristics) & 0x20000000]

    def code_sec_of(self, rva: int):
        for s in self.code_secs():
            if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
                return s
        return None

    def disasm_one(self, rva: int):
        o = self.r2o(rva)
        if o is None:
            return None
        ins = list(self.md.disasm(self.data[o:o + 15], self.base + rva, count=1))
        return ins[0] if ins else None


def _covers_to(pe: _PE, start: int, end: int) -> bool:
    a = start
    for _ in range(40):
        if a == end:
            return True
        if a > end:
            return False
        ins = pe.disasm_one(a)
        if ins is None or ins.mnemonic in ("ret", "retf", "iret", "int3", "ud2"):
            return False
        a += ins.size
    return False


def _covers_magic(pe: _PE, start: int, magic_rva: int, magic_len: int) -> bool:
    a = start
    for _ in range(24):
        if a > magic_rva:
            return False
        ins = pe.disasm_one(a)
        if ins is None:
            return False
        # 不得跨越函数边界/填充：否则前一个函数的序言会穿过 int3/ret 误覆盖魔数，
        # 把系统文件中相邻的两个 __security_* 函数判成“入口被劫持”。
        if a != start and ins.mnemonic in ("ret", "retf", "iret", "int3", "ud2"):
            return False
        if a <= magic_rva < a + ins.size:
            return a + ins.size >= magic_rva + magic_len
        a += ins.size
    return False


def _find_cookie(pe: _PE) -> tuple[int, int] | None:
    """返回 (__security_init_cookie 函数起始 RVA, 魔数 RVA)。"""
    magic = _MAGIC_COOKIE_X64 if pe.is64 else _MAGIC_COOKIE_X86
    hits: list[tuple[int, int]] = []
    for s in pe.code_secs():
        if s is pe.last:
            continue
        raw = pe.data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
        for m in re.finditer(re.escape(magic), raw):
            mrva = s.VirtualAddress + m.start()
            cands: list[int] = []
            if pe.is64:
                # 先识别真实函数序言，再覆盖到魔数；不能把“魔数前 15 字节”当成函数起点：
                # 许多系统 PE 的 __security_init_cookie 函数头更长（如 notepad.exe 的
                # 48 89 5c 24 18 55 48 8b ec ...），硬编码 -15 会把正常入口调用误判成劫持。
                lo = max(s.VirtualAddress, mrva - 64)
                for st in range(lo, mrva):
                    bb = pe.read(st, 8)
                    if bb.startswith((
                        b"\x40\x53\x48\x83\xec", b"\x48\x89\x5c\x24", b"\x48\x83\xec",
                        b"\x48\x8b\xc4", b"\x40\x55\x48\x8b\xec", b"\x55\x48\x8b\xec",
                        b"\x40\x55\x48\x83\xec",
                    )):
                        if _covers_magic(pe, st, mrva, len(magic)):
                            cands.append(st)
                if not cands:
                    bb = pe.read(mrva - 15, 8)
                    if bb[:3] in (b"\x48\x83\xec", b"\x48\x89\x5c", b"\x40\x53\x48") or bb[:2] == b"\x40\x55":
                        if _covers_magic(pe, mrva - 15, mrva, len(magic)):
                            cands.append(mrva - 15)
            else:
                if mrva >= 8 and pe.read(mrva - 8, 2) == b"\x8b\x0d" and pe.read(mrva - 2, 2) == b"\x56\x57":
                    cands.append(mrva - 8)
                if mrva >= 7 and pe.read(mrva - 7, 1) == b"\xa1" and pe.read(mrva - 2, 2) == b"\x56\x57":
                    cands.append(mrva - 7)
                for st in range(max(s.VirtualAddress, mrva - 48), mrva):
                    bb = pe.read(st, 8)
                    if bb.startswith((b"\x8b\xff\x55\x8b\xec", b"\x55\x8b\xec")):
                        if _covers_to(pe, st, mrva):
                            if bb.startswith(b"\x55\x8b\xec") and st >= 2 and pe.read(st - 2, 2) == b"\x8b\xff":
                                if _covers_to(pe, st - 2, mrva):
                                    cands.append(st - 2)
                                    continue
                            cands.append(st)
            if not cands:
                continue
            # 多个候选时优先“前面是填充/上一条 ret”的功能边界，再取最早起点，
            # 避免把函数内部的相似字节当成函数头。
            padded = []
            for st in cands:
                prev = pe.read(st - 1, 1) if st > s.VirtualAddress else b"\x00"
                if prev in (b"\xcc", b"\x90", b"\xc3", b"\x00"):
                    padded.append(st)
            hits.append((min(padded or cands), mrva))
    if not hits:
        return None
    # 多数样本只有一处；若出现多处，取离入口/CRT 代码最近且位于代码节者
    hits.sort(key=lambda x: abs(x[0] - pe.ep))
    return hits[0]


def _entry_target_looks_cookie(pe: _PE, rva: int, magic: bytes) -> bool:
    """入口调用目标是否仍像 Cookie/正常初始化函数（而非注入桩/代码洞）。

    正常 MSVC 入口可能先调用其它初始化函数；有的工具链把
    ``__security_init_cookie`` 的函数头做得很长，``_find_cookie`` 也可能在
    同一二进制里看到多处魔数。真正被感染时入口调用会跳进注入桩（常见以
    ``E8/E9/jmp`` 开头、不在函数边界上，且附近没有 Cookie 魔数）。
    """
    if pe.code_sec_of(rva) is None:
        return False
    cur = rva
    for _ in range(3):  # 允许入口先 call 到一层跳板
        head = pe.read(cur, 6)
        if len(head) < 5:
            break
        if head[0] == 0xE9:
            cur = cur + 5 + struct.unpack_from("<i", head, 1)[0]
            if pe.code_sec_of(cur) is None:
                return False
            continue
        if head[0] == 0xE8 and pe.read(cur, 5) == pe.read(rva, 5) and cur != rva:
            break
        break
    if pe.code_sec_of(cur) is None:
        return False
    # 目标函数前后 192 字节内直接引用 Cookie 魔数（常见于真实
    # __security_init_cookie / __security_check_cookie 实现）。
    if magic in pe.read(cur, 192) or magic in pe.read(cur, 256):
        return True
    # 正常函数序言（或常见无帧初始化函数开头）不是注入桩。
    head = pe.read(rva, 8)
    if pe.is64:
        prologs = (
            b"\x48\x83\xec", b"\x48\x89", b"\x48\x8b", b"\x48\x8d", b"\x48\x81",
            b"\x40\x53", b"\x40\x55", b"\x40\x56", b"\x40\x57", b"\x4c\x89", b"\x4c\x8b",
            b"\x55\x48", b"\x53\x48", b"\x56\x48", b"\x57\x48", b"\x41\x54", b"\x41\x55",
            b"\x4c\x8d", b"\x48\xf7",
        )
    else:
        prologs = (
            b"\x8b\xff", b"\x55\x8b\xec", b"\x55\x89\xe5", b"\x53\x8b\xdc", b"\x53\x56",
            b"\x8b\x44\x24", b"\x8b\x4c\x24", b"\x83\xec", b"\x6a\x60\x68", b"\x56\x8b\xf1",
        )
    return any(head.startswith(p) for p in prologs)


def _import_iat_rvas(pe: _PE, name: str) -> list[int]:
    out: list[int] = []
    for ent in getattr(pe.pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        for imp in ent.imports:
            nm = imp.name.decode("latin1", "ignore") if imp.name else ""
            if nm == name:
                out.append(int(imp.address) - pe.base)
    return out


def _find_heap_init(pe: _PE) -> int | None:
    iats = set(_import_iat_rvas(pe, "HeapCreate"))
    if not iats:
        return None
    for s in pe.code_secs():
        if s is pe.last:
            continue
        raw = pe.data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
        for m in _HEAP_INIT_RE.finditer(raw):
            rva = s.VirtualAddress + m.start()
            iat_va = struct.unpack("<I", pe.read(rva + m.end() - m.start() - 4, 4))[0]
            if iat_va - pe.base in iats:
                return rva
    return None


def _find_seh_helper(pe: _PE) -> tuple[int | None, list[tuple[int, int]]]:
    counts: dict[int, int] = {}
    for s in pe.code_secs():
        if s is pe.last:
            continue
        raw = pe.data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
        for m in _SEH_CALL_RE.finditer(raw):
            rva = s.VirtualAddress + m.start()
            rel = struct.unpack("<i", raw[m.start() + 8:m.start() + 12])[0]
            tgt = rva + 12 + rel
            counts[tgt] = counts.get(tgt, 0) + 1
    if not counts:
        return None, []
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return ranked[0][0], ranked[:4]


def _tls_directory(pe: _PE) -> tuple[int, int] | None:
    try:
        dd = pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY[9]
        rva = int(dd.VirtualAddress)
        size = int(dd.Size)
    except Exception:
        return None
    if not rva or size < 24:
        return None
    return rva, size


def _find_tls_callback(pe: _PE) -> int | None:
    for s in pe.code_secs():
        if s is pe.last:
            continue
        raw = pe.data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
        for m in _TLS_CALLBACK_RE.finditer(raw):
            return s.VirtualAddress + m.start()
    return None


def _walk_stubs(pe: _PE, start: int, protected: set[int], max_insns: int = 4000):
    """从被劫持目标出发静态展开注入桩链，返回 (指令数, 合并范围, 是否截断)。"""
    todo = [start]
    visited: set[int] = set()
    ranges: list[tuple[int, int]] = []
    truncated = False
    cnt = 0
    while todo:
        if cnt >= max_insns:
            truncated = True
            break
        a = todo.pop()
        while cnt < max_insns:
            if a in protected or a in visited:
                break
            sec = pe.code_sec_of(a)
            if sec is None or sec is pe.last:
                break
            ins = pe.disasm_one(a)
            if ins is None:
                break
            sz = int(ins.size)
            m = ins.mnemonic
            op = ins.op_str
            ni = a + sz
            visited.add(a)
            ranges.append((a, ni))
            cnt += 1
            if m == "jmp":
                if op.startswith("0x"):
                    todo.append(int(op, 16) - pe.base)
                break
            if m.startswith("j") and m != "jmp":
                if op.startswith("0x"):
                    todo.append(int(op, 16) - pe.base)
                a = ni
            elif m == "call":
                if op.startswith("0x"):
                    todo.append(int(op, 16) - pe.base)
                a = ni
            elif m.startswith("ret") or m in ("int3", "hlt", "ud2"):
                break
            else:
                a = ni
        else:
            truncated = True
    ranges.sort()
    merged: list[list[int]] = []
    for a, b in ranges:
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return cnt, merged, truncated


def _section_repair_plan(pe: _PE) -> dict[str, Any] | None:
    """分析被扩展末节，计算原始节大小/名字/大小边界。"""
    last = pe.last
    last_va = int(last.VirtualAddress)
    last_raw = int(last.SizeOfRawData)
    if last_raw <= 0 or int(last.PointerToRawData) <= 0:
        return None
    fa = int(pe.pe.OPTIONAL_HEADER.FileAlignment) or 0x200
    sa = int(pe.pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
    hits: list[tuple[int, int, int]] = []  # (index, end_offset_in_section, dir_size)
    for idx, dd in enumerate(pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        if idx == 4:  # security 目录保存的是文件偏移，不是 RVA
            continue
        va = int(dd.VirtualAddress)
        size = int(dd.Size)
        if not va or not size:
            continue
        if last_va <= va < last_va + max(int(last.Misc_VirtualSize), last_raw):
            end = va - last_va + size
            if end > 0:
                hits.append((idx, end, size))
    if not hits:
        return None
    orig_vsize = max(end for _, end, _ in hits)
    orig_raw = _align_up(orig_vsize, fa)
    if orig_raw <= 0 or orig_raw >= last_raw:
        return None
    # 选择目录类型对应节名
    dir_type = max(hits, key=lambda x: x[1])[0]
    name_map = {5: ".reloc", 2: ".rsrc", 9: ".tls"}
    orig_name = name_map.get(dir_type)
    old_name = bytes(last.Name).rstrip(b"\x00").decode("latin1", "replace")
    old_end = int(last.PointerToRawData) + last_raw
    data_len = len(pe.data)
    tail_bytes = max(0, data_len - min(data_len, old_end))
    return {
        "section_index": len(pe.secs) - 1,
        "section_name_before": old_name,
        "section_name_after": orig_name or old_name,
        "old_raw_size": last_raw,
        "old_virtual_size": int(last.Misc_VirtualSize),
        "orig_raw_size": int(orig_raw),
        "orig_virtual_size": int(orig_vsize),
        "dir_index": int(dir_type),
        "truncated_bytes": int(last_raw - orig_raw),
        "overlay_tail_preserved_bytes": int(tail_bytes),
        "overlay_lost_bytes": int(last_raw - orig_raw) if tail_bytes > 0 else 0,
    }


def _raw_section_name(sec) -> bytes:
    return bytes(sec.Name).rstrip(b"\x00")


def _display_section_name(name: bytes | str) -> str:
    raw = name.encode("latin1", "replace") if isinstance(name, str) else bytes(name)
    raw = raw.rstrip(b"\x00")
    return "".join(chr(b) if 32 <= b < 127 else f"\\x{b:02x}" for b in raw)


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = float(len(data))
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _parse_reloc_blocks(raw: bytes) -> dict[str, int]:
    """顺序解析 IMAGE_BASE_RELOCATION 块，返回块数、合法前缀结束偏移与尾部非零字节数。"""
    n = len(raw)
    off = 0
    blocks = 0
    while off + 8 <= n:
        _page_rva, block_size = struct.unpack_from("<II", raw, off)
        if block_size < _RELOC_BLOCK_MIN or block_size > _RELOC_BLOCK_MAX or (block_size & 1):
            break
        if off + block_size > n:
            break
        off += block_size
        blocks += 1
    tail = raw[off:]
    return {
        "blocks": int(blocks),
        "end": int(off),
        "tail_nonzero": int(len(tail) - tail.count(b"\x00")),
    }


def _reloc_payload_evidence(raw: bytes, file_alignment: int) -> dict[str, Any] | None:
    """解析 .reloc 前缀并检查 FileAlignment 对齐边界后的非零载荷。

    合法大 .reloc（如大型显卡驱动数 MB）重定位块可连续解析到末尾、尾部仅零填充；
    只有重定位块结构提前中断且对齐边界后仍有大量非零数据时才具备感染证据。
    """
    if len(raw) < _RELOC_BLOCK_MIN:
        return None
    parsed = _parse_reloc_blocks(raw)
    if parsed["blocks"] < 1 or parsed["end"] < _RELOC_BLOCK_MIN:
        return None
    fa = int(file_alignment) or 0x200
    aligned_end = _align_up(parsed["end"], fa)
    out: dict[str, Any] = dict(parsed)
    out["aligned_end"] = int(aligned_end)
    if aligned_end <= 0 or aligned_end >= len(raw):
        out["padding_zero"] = False
        out["payload_nonzero"] = 0
        return out
    pad = raw[parsed["end"]:aligned_end]
    out["padding_zero"] = bool(pad.count(b"\x00") == len(pad))
    payload = raw[aligned_end:]
    out["payload_nonzero"] = int(len(payload) - payload.count(b"\x00"))
    return out


def _reloc_payload_repair_plan(
    pe: _PE, variant: str, evidence: dict[str, Any] | None = None
) -> dict[str, Any] | None:
    """计算“截断重定位节载荷”的修复计划；无法确认对齐载荷边界时返回 None。"""
    if not pe.secs:
        return None
    last = pe.last
    ptr = int(last.PointerToRawData)
    raw_size = int(last.SizeOfRawData)
    if ptr <= 0 or raw_size <= 0 or ptr + raw_size > len(pe.data):
        return None
    opt = pe.pe.OPTIONAL_HEADER
    fa = int(opt.FileAlignment) or 0x200
    raw = pe.data[ptr:ptr + raw_size]
    ev = evidence if evidence is not None else _reloc_payload_evidence(raw, fa)
    if not ev or int(ev.get("blocks") or 0) < 1:
        return None
    orig_vsize = int(ev.get("end") or 0)
    orig_raw = int(ev.get("aligned_end") or _align_up(orig_vsize, fa))
    if orig_vsize <= 0 or orig_raw <= 0 or orig_raw >= raw_size or orig_vsize > orig_raw:
        return None
    # 必须能确认载荷从 FileAlignment 对齐边界开始：合法重定位块与前缀对齐填充均为零，
    # 其后才是高熵载荷；若载荷侵入对齐填充区，任何截断都会误伤原始数据或残留载荷。
    if not ev.get("padding_zero") or int(ev.get("payload_nonzero") or 0) <= 1024:
        return None
    old_end = ptr + raw_size
    tail_bytes = max(0, len(pe.data) - old_end)
    dd5 = opt.DATA_DIRECTORY[5]
    dd5_rva = int(dd5.VirtualAddress)
    dd5_size = int(dd5.Size)
    if variant == "B":
        reloc_action = "restore"
        reloc_after = {"rva": int(last.VirtualAddress), "size": int(orig_vsize)}
    else:
        reloc_action = "keep"
        reloc_after = {"rva": int(dd5_rva), "size": int(dd5_size)}
    return {
        "section_index": len(pe.secs) - 1,
        "section_name_before": _display_section_name(last.Name),
        "section_name_after": ".reloc",
        "old_raw_size": int(raw_size),
        "old_virtual_size": int(last.Misc_VirtualSize),
        "orig_raw_size": int(orig_raw),
        "orig_virtual_size": int(orig_vsize),
        "dir_index": 5,
        "truncated_bytes": int(raw_size - orig_raw),
        "overlay_tail_preserved_bytes": int(tail_bytes),
        "overlay_lost_bytes": 0,
        "variant": variant,
        "repair_mode": _RELOC_REPAIR_MODE,
        "reloc_blocks": int(ev["blocks"]),
        "reloc_valid_end": int(orig_vsize),
        "payload_nonzero_bytes": int(ev["payload_nonzero"]),
        "characteristics_before": hex(int(last.Characteristics)),
        "characteristics_after": hex(_RELOC_SECTION_CHARS),
        "reloc_dir_before": {"rva": int(dd5_rva), "size": int(dd5_size)},
        "reloc_dir_action": reloc_action,
        "reloc_dir_after": reloc_after,
    }


def _inspect_reloc_payload_variant(pe: _PE) -> dict[str, Any] | None:
    """识别三个重定位节载荷扩展变种（A/B/C）并生成可修复性摘要。"""
    if not pe.secs:
        return None
    last = pe.last
    ptr = int(last.PointerToRawData)
    raw_size = int(last.SizeOfRawData)
    if ptr <= 0 or raw_size <= 0 or ptr + raw_size > len(pe.data):
        return None
    opt = pe.pe.OPTIONAL_HEADER
    fa = int(opt.FileAlignment) or 0x200
    dd5 = opt.DATA_DIRECTORY[5]
    dd5_rva = int(dd5.VirtualAddress)
    dd5_size = int(dd5.Size)
    name_raw = _raw_section_name(last)
    name_u = name_raw.upper()
    raw = pe.data[ptr:ptr + raw_size]
    variant = ""
    entropy = 0.0
    if name_u.startswith(b"UPX1"):
        if raw_size < _MIN_RELOC_SECTION_RAW:
            return None
        # 正常 UPX：通常有 UPX0 节且入口点落在末节解压器内；两者任一命中原样放行
        if any(_raw_section_name(s).upper().startswith(b"UPX0") for s in pe.secs):
            return None
        last_span = max(int(last.Misc_VirtualSize), raw_size)
        if int(last.VirtualAddress) <= int(pe.ep) < int(last.VirtualAddress) + last_span:
            return None
        entropy = _shannon_entropy(raw)
        if entropy < 7.0:
            return None
        if dd5_rva == int(last.VirtualAddress) and dd5_size > 0:
            variant = "A"
        elif dd5_rva == 0 and dd5_size == 0 and raw_size >= _MIN_UPX_PAYLOAD_RAW:
            variant = "B"
        else:
            return None
    elif name_raw.lower() == b".reloc":
        if raw_size < _MIN_RELOC_SECTION_RAW:
            return None
        if int(opt.Subsystem) in _UEFI_SUBSYSTEMS:
            return None
        ev = _reloc_payload_evidence(raw, fa)
        if not ev or int(ev.get("blocks") or 0) < 1 or int(ev.get("tail_nonzero") or 0) <= 1024:
            return None
        variant = "C"
        entropy = _shannon_entropy(raw)
    else:
        return None

    ev = _reloc_payload_evidence(raw, fa)
    plan = _reloc_payload_repair_plan(pe, variant, ev) if ev else None
    label = _VARIANT_LABELS[variant]
    if variant == "A":
        detail = (
            f"末节 {_display_section_name(last.Name)} raw {raw_size:,} 字节、熵 {entropy:.2f}，"
            f"重定位目录 0x{dd5_rva:X}/{dd5_size} 指向末节 VA"
        )
    elif variant == "B":
        detail = (
            f"末节 {_display_section_name(last.Name)} raw {raw_size:,} 字节、熵 {entropy:.2f}，"
            "重定位目录 RVA/Size 均清零"
        )
    else:
        detail = (
            f".reloc 重定位块在偏移 0x{int(ev['end']):X} 处中断，其后非零载荷 "
            f"{int(ev['tail_nonzero']):,} 字节（熵 {entropy:.2f}）"
        )
    reasons = [f"烛龙感染修复: {label}（{detail}）"]
    if plan is not None:
        reasons.append(
            f"保留合法重定位块 {plan['reloc_blocks']} 个（{plan['orig_virtual_size']} 字节），"
            f"可剥离载荷 {plan['truncated_bytes']:,} 字节并恢复 .reloc 节"
        )
    else:
        reasons.append("未能确认合法重定位块前缀与 FileAlignment 对齐载荷边界，已拒绝自动清毒；仅报告检出")
    if variant == "B" and plan is not None:
        reasons.append(
            f"修复时将重定位目录恢复为 0x{plan['reloc_dir_after']['rva']:X}/"
            f"{plan['reloc_dir_after']['size']}"
        )
    return {
        "detected": True,
        "cleanable": bool(plan is not None),
        "family": "PE 感染型病毒（重定位节载荷扩展）",
        "hook_type": _VARIANT_HOOK_TYPES[variant],
        "hook_label": label,
        "variant": variant,
        "variant_label": label,
        "repair_mode": _RELOC_REPAIR_MODE,
        "architecture": "x64" if pe.is64 else "x86",
        "repairs": [],
        "section_repair": plan,
        "reloc_blocks": int(ev["blocks"]) if ev else 0,
        "reloc_tail_nonzero": int(ev["tail_nonzero"]) if ev else 0,
        "reasons": reasons,
    }


def _rsrc_section_indices(pe: _PE) -> list[int]:
    return [
        i for i, sec in enumerate(pe.secs)
        if _raw_section_name(sec).lower() == _RSRC_SECTION_NAME
    ]


def _rsrc_tree_metrics(pe: _PE, sec) -> dict[str, Any] | None:
    """解析 .rsrc 资源目录树，返回叶子数据项与目录声明的最大结束偏移。"""
    try:
        root = getattr(pe.pe, "DIRECTORY_ENTRY_RESOURCE", None)
        if root is None:
            pe.pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
            )
            root = getattr(pe.pe, "DIRECTORY_ENTRY_RESOURCE", None)
    except Exception:
        return None
    if root is None:
        return None
    leaves: list[tuple[int, int]] = []
    try:
        def walk(directory, depth: int = 0) -> None:
            if depth > 12:
                raise ValueError("resource tree too deep")
            for entry in (getattr(directory, "entries", None) or []):
                sub = getattr(entry, "directory", None)
                if sub is not None:
                    walk(sub, depth + 1)
                else:
                    data_entry = getattr(entry, "data", None)
                    if data_entry is None:
                        continue
                    ds = data_entry.struct
                    leaves.append((int(ds.OffsetToData), int(ds.Size)))

        walk(root)
    except Exception:
        return None
    if not leaves:
        return None
    sec_va = int(sec.VirtualAddress)
    raw_size = int(sec.SizeOfRawData)
    sec_end = sec_va + raw_size
    rel_ends: list[int] = []
    for rva, size in leaves:
        if size <= 0 or rva < sec_va or rva + size > sec_end:
            return None
        rel_ends.append(int(rva + size - sec_va))
    try:
        dd2 = pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY[2]
        dd2_rva = int(dd2.VirtualAddress)
        dd2_size = int(dd2.Size)
    except Exception:
        return None
    if dd2_rva <= 0 or dd2_size <= 0 or not (sec_va <= dd2_rva < sec_end):
        return None
    dd2_end_rel = dd2_rva - sec_va + dd2_size
    if dd2_end_rel <= 0 or dd2_end_rel > raw_size:
        return None
    max_end = max(max(rel_ends), int(dd2_end_rel))
    if max_end <= 0 or max_end > raw_size:
        return None
    return {
        "leaf_count": int(len(leaves)),
        "max_end": int(max_end),
        "leaves": tuple(sorted(leaves)),
        "dd2_rva": int(dd2_rva),
        "dd2_size": int(dd2_size),
    }


def _rsrc_payload_repair_plan(
    pe: _PE, idx: int, metrics: dict[str, Any]
) -> dict[str, Any] | None:
    """计算变种 D 修复计划：恢复 .rsrc 资源节大小并截断文件尾载荷。"""
    if not (0 <= idx < len(pe.secs)):
        return None
    sec = pe.secs[idx]
    ptr = int(sec.PointerToRawData)
    raw_size = int(sec.SizeOfRawData)
    data_len = len(pe.data)
    if ptr <= 0 or raw_size <= 0 or ptr + raw_size > data_len:
        return None
    # 只有 .rsrc 的 raw 一直覆盖到文件尾，才能把尾部未覆盖区域确认为追加的载荷
    if ptr + raw_size != data_len:
        return None
    fa = int(pe.pe.OPTIONAL_HEADER.FileAlignment) or 0x200
    orig_vsize = int(metrics["max_end"])
    orig_raw = _align_up(orig_vsize, fa)
    if orig_vsize <= 0 or orig_raw <= 0 or orig_raw >= raw_size or orig_vsize > orig_raw:
        return None
    restored_rsrc_end = ptr + orig_raw
    other_ends: list[int] = []
    for j, other in enumerate(pe.secs):
        if j == idx:
            continue
        p = int(other.PointerToRawData)
        r = int(other.SizeOfRawData)
        if p > 0 and r > 0:
            end = p + r
            if end > data_len:
                return None
            # 恢复后的 .rsrc 原始 raw 不得与其它节 raw 重叠
            if p < restored_rsrc_end and end > ptr:
                return None
            other_ends.append(end)
    restored_end = max([restored_rsrc_end] + other_ends)
    # 若存在 Authenticode 安全目录（文件偏移），保留证书覆盖区；后续仅清目录并提示重签
    try:
        dd4 = pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        auth_off = int(dd4.VirtualAddress)
        auth_size = int(dd4.Size)
        if auth_off > 0 and auth_size > 0:
            if auth_off < ptr or auth_off + auth_size > data_len:
                return None
            restored_end = max(restored_end, auth_off + auth_size)
    except Exception:
        return None
    if restored_end < restored_rsrc_end or restored_end > data_len:
        return None
    payload_bytes = data_len - restored_end
    raw_diff = raw_size - orig_raw
    if payload_bytes <= 0 or raw_diff < payload_bytes:
        return None
    preserved_after_rsrc = raw_diff - payload_bytes
    return {
        "variant": "D",
        "repair_mode": _RSRC_REPAIR_MODE,
        "section_index": int(idx),
        "section_name_before": _display_section_name(sec.Name),
        "section_name_after": ".rsrc",
        "old_raw_size": int(raw_size),
        "old_virtual_size": int(sec.Misc_VirtualSize),
        "orig_raw_size": int(orig_raw),
        "orig_virtual_size": int(orig_vsize),
        "dir_index": 2,
        "truncated_bytes": int(raw_diff),
        "payload_removed_bytes": int(payload_bytes),
        "preserved_after_rsrc_bytes": int(preserved_after_rsrc),
        "inferred_file_end": int(restored_end),
        "restored_rsrc_end": int(restored_rsrc_end),
        "resource_leaves": int(metrics["leaf_count"]),
        "resource_tree_max_end": int(orig_vsize),
        "rsrc_slack_bytes": int(raw_size - orig_vsize),
        "resource_dir_before": {
            "rva": int(metrics["dd2_rva"]),
            "size": int(metrics["dd2_size"]),
        },
        "characteristics_before": hex(int(sec.Characteristics)),
        "characteristics_after": hex(int(sec.Characteristics)),
        "overlay_tail_preserved_bytes": 0,
        "overlay_lost_bytes": 0,
    }


def _inspect_resource_payload_variant(pe: _PE) -> dict[str, Any] | None:
    """识别变种 D：唯一 .rsrc 节被撑大，资源目录声明边界之后追加高熵载荷。"""
    if not pe.secs:
        return None
    rsrc_indices = _rsrc_section_indices(pe)
    if len(rsrc_indices) != 1:
        return None
    idx = rsrc_indices[0]
    sec = pe.secs[idx]
    ptr = int(sec.PointerToRawData)
    raw_size = int(sec.SizeOfRawData)
    if ptr <= 0 or raw_size < _RSRC_PAYLOAD_MIN or ptr + raw_size > len(pe.data):
        return None
    metrics = _rsrc_tree_metrics(pe, sec)
    if metrics is None:
        return None
    max_end = int(metrics["max_end"])
    slack = raw_size - max_end
    if not (_RSRC_PAYLOAD_MIN <= slack <= _RSRC_PAYLOAD_MAX):
        return None
    raw = pe.data[ptr:ptr + raw_size]
    head_entropy = _shannon_entropy(raw[:_RSRC_HEAD_WINDOW])
    tail_entropy = _shannon_entropy(raw[-_RSRC_TAIL_WINDOW:])
    if head_entropy > _RSRC_HEAD_ENTROPY_MAX or tail_entropy < _RSRC_TAIL_ENTROPY_MIN:
        return None
    plan = _rsrc_payload_repair_plan(pe, idx, metrics)
    label = _VARIANT_LABELS["D"]
    detail = (
        f".rsrc raw {raw_size:,} 字节，资源树 {metrics['leaf_count']} 项声明最大结束偏移 "
        f"0x{max_end:X}，slack {slack:,} 字节，头部4KB熵 {head_entropy:.2f}、"
        f"尾部64KB熵 {tail_entropy:.2f}"
    )
    reasons = [f"烛龙感染修复: {label}（{detail}）"]
    if plan is not None:
        reasons.append(
            f"可恢复 .rsrc raw {raw_size:,}→{plan['orig_raw_size']:,} 字节、"
            f"VirtualSize→{plan['orig_virtual_size']:,}，剥离文件尾载荷 "
            f"{plan['payload_removed_bytes']:,} 字节"
        )
        if plan["preserved_after_rsrc_bytes"]:
            reasons.append(
                f"恢复后 .rsrc 之后原节/保留区 {plan['preserved_after_rsrc_bytes']:,} 字节原样保留"
            )
    else:
        reasons.append(
            "资源节特征命中，但无法确认 .rsrc 覆盖文件尾且恢复边界安全，已拒绝自动清毒；仅报告检出"
        )
    return {
        "detected": True,
        "cleanable": bool(plan is not None),
        "family": "PE 感染型病毒（资源节载荷扩展）",
        "hook_type": _VARIANT_HOOK_TYPES["D"],
        "hook_label": label,
        "variant": "D",
        "variant_label": label,
        "repair_mode": _RSRC_REPAIR_MODE,
        "architecture": "x64" if pe.is64 else "x86",
        "repairs": [],
        "section_repair": plan,
        "resource_leaves": int(metrics["leaf_count"]),
        "resource_tree_max_end": int(max_end),
        "rsrc_slack_bytes": int(slack),
        "rsrc_head_entropy": round(head_entropy, 4),
        "rsrc_tail_entropy": round(tail_entropy, 4),
        "reasons": reasons,
    }


def _appended_rsrc_section_plan(
    pe: _PE, idx: int, entropy: float = 0.0
) -> dict[str, Any] | None:
    """计算变种 E 修复计划：确认末尾同名 .rsrc 节是独立追加的载荷节。"""
    if not (0 <= idx < len(pe.secs)) or idx != len(pe.secs) - 1:
        return None
    rsrc_indices = _rsrc_section_indices(pe)
    if len(rsrc_indices) < 2 or idx not in rsrc_indices:
        return None
    sec = pe.secs[idx]
    raw_size = int(sec.SizeOfRawData)
    chars = int(sec.Characteristics)
    candidates = [
        j for j in rsrc_indices
        if _RSRC_PAYLOAD_MIN <= int(pe.secs[j].SizeOfRawData) <= _RSRC_PAYLOAD_MAX
        and (int(pe.secs[j].Characteristics) & _IMAGE_SCN_MEM_WRITE)
    ]
    if candidates != [idx]:
        return None
    ptr = int(sec.PointerToRawData)
    data_len = len(pe.data)
    if ptr <= 0 or raw_size <= 0 or ptr + raw_size != data_len:
        return None
    max_other_end = 0
    max_other_va_end = 0
    for j, other in enumerate(pe.secs):
        if j == idx:
            continue
        p = int(other.PointerToRawData)
        r = int(other.SizeOfRawData)
        if p > 0 and r > 0:
            if p + r > data_len:
                return None
            max_other_end = max(max_other_end, p + r)
        va = int(other.VirtualAddress)
        span = max(int(other.Misc_VirtualSize), r, 1)
        max_other_va_end = max(max_other_va_end, va + span)
    if ptr < max_other_end:
        return None
    cand_va = int(sec.VirtualAddress)
    cand_span = max(int(sec.Misc_VirtualSize), raw_size)
    if cand_span <= 0 or cand_va < max_other_va_end:
        return None
    if cand_va <= int(pe.ep) < cand_va + cand_span:
        return None
    for di, dd in enumerate(pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        if di == 4:  # security 目录是文件偏移而非 RVA
            continue
        dd_va = int(dd.VirtualAddress)
        dd_size = int(dd.Size)
        if not dd_va or not dd_size:
            continue
        if dd_va < cand_va + cand_span and dd_va + dd_size > cand_va:
            return None
    try:
        pe_off = struct.unpack_from("<I", pe.data, 0x3C)[0]
        if pe.data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return None
        coff = pe_off + 4
        num_sections = struct.unpack_from("<H", pe.data, coff + 2)[0]
        opt_size = struct.unpack_from("<H", pe.data, coff + 16)[0]
        opt = coff + 20
        sec_table = opt + opt_size
        sh = sec_table + idx * 40
        size_headers = int(pe.pe.OPTIONAL_HEADER.SizeOfHeaders)
        if num_sections != len(pe.secs) or idx != num_sections - 1:
            return None
        if sh + 40 > len(pe.data) or sh + 40 > size_headers:
            return None
    except (struct.error, ValueError, IndexError):
        return None
    return {
        "variant": "E",
        "repair_mode": _APPENDED_RSRC_REPAIR_MODE,
        "section_index": int(idx),
        "section_name_before": _display_section_name(sec.Name),
        "section_name_after": "",
        "removed_section_name": ".rsrc",
        "old_raw_size": int(raw_size),
        "old_virtual_size": int(sec.Misc_VirtualSize),
        "orig_raw_size": 0,
        "orig_virtual_size": 0,
        "dir_index": None,
        "truncated_bytes": int(raw_size),
        "payload_removed_bytes": int(raw_size),
        "removed_file_bytes": int(raw_size),
        "inferred_file_end": int(ptr),
        "remaining_sections": int(num_sections - 1),
        "duplicate_rsrc_count": int(len(rsrc_indices)),
        "rsrc_entropy": round(float(entropy), 4),
        "characteristics_before": hex(chars),
        "characteristics_after": "",
        "rva": int(cand_va),
        "raw_pointer": int(ptr),
        "section_header_offset": int(sh),
        "overlay_tail_preserved_bytes": 0,
        "overlay_lost_bytes": 0,
    }


def _inspect_duplicate_rsrc_section_variant(pe: _PE) -> dict[str, Any] | None:
    """识别变种 E：节表中出现 2 个及以上 .rsrc，其中一个为大尺寸可写追加节。"""
    if not pe.secs:
        return None
    rsrc_indices = _rsrc_section_indices(pe)
    if len(rsrc_indices) < 2:
        return None
    candidates: list[int] = []
    for idx in rsrc_indices:
        sec = pe.secs[idx]
        raw_size = int(sec.SizeOfRawData)
        chars = int(sec.Characteristics)
        ptr = int(sec.PointerToRawData)
        if not (_RSRC_PAYLOAD_MIN <= raw_size <= _RSRC_PAYLOAD_MAX):
            continue
        if not (chars & _IMAGE_SCN_MEM_WRITE):
            continue
        if ptr <= 0 or ptr + raw_size > len(pe.data):
            continue
        candidates.append(idx)
    if not candidates:
        return None
    cand_idx = candidates[-1]
    sec = pe.secs[cand_idx]
    ptr = int(sec.PointerToRawData)
    raw_size = int(sec.SizeOfRawData)
    chars = int(sec.Characteristics)
    entropy = _shannon_entropy(pe.data[ptr:ptr + raw_size])
    plan = _appended_rsrc_section_plan(pe, cand_idx, entropy)
    orig_rsrc_idx = next((j for j in rsrc_indices if j != cand_idx), None)
    orig_metrics = (
        _rsrc_tree_metrics(pe, pe.secs[orig_rsrc_idx])
        if orig_rsrc_idx is not None else None
    )
    leaf_count = int(orig_metrics["leaf_count"]) if orig_metrics is not None else 0
    if plan is not None:
        if orig_metrics is not None:
            plan = dict(plan)
            plan["resource_leaves"] = leaf_count
        else:
            plan = None
    label = _VARIANT_LABELS["E"]
    detail = (
        f"节表含 {len(rsrc_indices)} 个同名 .rsrc；第 {cand_idx + 1} 节 raw {raw_size:,} 字节、"
        f"属性 0x{chars:08X}（含 IMAGE_SCN_MEM_WRITE）、熵 {entropy:.2f}"
    )
    reasons = [f"烛龙感染修复: {label}（{detail}）"]
    if plan is not None:
        reasons.append(
            f"追加 .rsrc 节位于节表末尾并紧接原文件尾，可移除该节并截断 "
            f"{plan['old_raw_size']:,} 字节，恢复 {plan['remaining_sections']} 个原始节"
        )
    else:
        reasons.append(
            "重复 .rsrc 节存在但无法确认其为文件尾独立追加（或存在多候选/目录引用），"
            "已拒绝自动清毒；仅报告检出"
        )
    return {
        "detected": True,
        "cleanable": bool(plan is not None),
        "family": "PE 感染型病毒（同名 .rsrc 节追加）",
        "hook_type": _VARIANT_HOOK_TYPES["E"],
        "hook_label": label,
        "variant": "E",
        "variant_label": label,
        "repair_mode": _APPENDED_RSRC_REPAIR_MODE,
        "architecture": "x64" if pe.is64 else "x86",
        "repairs": [],
        "section_repair": plan,
        "duplicate_rsrc_count": int(len(rsrc_indices)),
        "resource_leaves": int(leaf_count),
        "rsrc_raw_size": int(raw_size),
        "rsrc_entropy": round(entropy, 4),
        "reasons": reasons,
    }


def _detect_hook(pe: _PE) -> dict[str, Any] | None:
    b = pe.read(pe.ep, 32)
    if not b:
        return None
    repairs: list[dict[str, Any]] = []
    hook_type = ""

    # 1) MSVC 入口 __security_init_cookie call 劫持
    cookie = _find_cookie(pe)
    if cookie is not None:
        cookie_start = cookie[0]
        magic = _MAGIC_COOKIE_X64 if pe.is64 else _MAGIC_COOKIE_X86
        if pe.is64:
            if len(b) >= 14 and b[:3] == b"\x48\x83\xec" and b[4] == 0xE8:
                call_site = pe.ep + 4
                cur = call_site + 5 + struct.unpack_from("<i", b, 5)[0]
                # 双重校验：干净入口可能调用其它初始化函数（如 cscript），也可能
                # __security_init_cookie 函数头不在魔数前 15 字节；只有目标既不是
                # Cookie 函数本身、也不像正常函数序言时，才认定为入口被劫持。
                if cur != cookie_start and not _entry_target_looks_cookie(pe, cur, magic):
                    hook_type = "msvc_cookie_hook"
                    repairs.append({"type": "entry_call", "rva": call_site, "current": cur,
                                    "restored": cookie_start, "size": 5})
        else:
            if len(b) >= 10 and b[0] == 0xE8 and b[5] == 0xE9:
                call_site = pe.ep
                cur = call_site + 5 + struct.unpack_from("<i", b, 1)[0]
                if cur != cookie_start and not _entry_target_looks_cookie(pe, cur, magic):
                    hook_type = "msvc_cookie_hook"
                    repairs.append({"type": "entry_call", "rva": call_site, "current": cur,
                                    "restored": cookie_start, "size": 5})

    # 2) 入口 SEH prolog 助手 call 劫持（6a 60 68 imm32 e8 rel32）
    if not hook_type and not pe.is64 and b[:2] == b"\x6a\x60" and b[2] == 0x68 and b[7] == 0xE8:
        call_site = pe.ep + 7
        cur = pe.ep + 12 + struct.unpack_from("<i", b, 8)[0]
        helper, ranking = _find_seh_helper(pe)
        if helper is not None and helper != cur and ranking and ranking[0][1] >= 3:
            hook_type = "seh_prolog_hook"
            repairs.append({"type": "seh_prolog_call", "rva": call_site, "current": cur,
                            "restored": helper, "size": 5})

    # 3) Borland/Delphi _heap_init 调用劫持
    if not hook_type and not pe.is64:
        heap_init = _find_heap_init(pe)
        if heap_init is not None:
            for s in pe.code_secs():
                if s is pe.last:
                    continue
                raw = pe.data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
                for m in _HEAP_CALL_RE.finditer(raw):
                    call_site = s.VirtualAddress + m.start() + 2
                    cur = call_site + 5 + struct.unpack("<i", raw[m.start() + 3:m.start() + 7])[0]
                    if cur != heap_init and pe.code_sec_of(cur) is not None:
                        hook_type = "borland_heap_hook"
                        repairs.append({"type": "heap_init_call", "rva": call_site, "current": cur,
                                        "restored": heap_init, "size": 5})
                        break
                if hook_type:
                    break

    # 4) 导入 thunk 覆写（_initterm）
    if not hook_type:
        iats = _import_iat_rvas(pe, "_initterm")
        if iats:
            iat_rva = iats[0]
            for s in pe.code_secs():
                if s is pe.last:
                    continue
                raw = pe.data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
                for m in re.finditer(rb"\xe9....\x00", raw, re.S):
                    rva = s.VirtualAddress + m.start()
                    tgt = rva + 5 + struct.unpack("<i", raw[m.start() + 1:m.start() + 5])[0]
                    if pe.code_sec_of(tgt) is None:
                        continue
                    lo = max(0, m.start() - 32)
                    hi = min(len(raw), m.start() + 40)
                    if raw[lo:hi].count(b"\xff\x25") >= 2:
                        hook_type = "import_thunk_hook"
                        repairs.append({"type": "import_thunk", "rva": rva, "current": tgt,
                                        "restored": iat_rva, "size": 6,
                                        "iat_rva": iat_rva})
                        break
                if hook_type:
                    break

    # 5) TLS 回调目录劫持
    if not hook_type:
        tls = _tls_directory(pe)
        if tls is not None:
            tls_rva, tls_size = tls
            tls_raw = pe.read(tls_rva, 24)
            if len(tls_raw) >= 24:
                cb_va = struct.unpack_from("<I", tls_raw, 12)[0]
                cb_rva = cb_va - pe.base if cb_va else 0
                if cb_rva:
                    ptr_size = 8 if pe.is64 else 4
                    for idx in range(16):
                        slot_rva = cb_rva + idx * ptr_size
                        ptr_raw = pe.read(slot_rva, ptr_size)
                        if len(ptr_raw) < ptr_size:
                            break
                        ptr = int.from_bytes(ptr_raw, "little")
                        if ptr == 0:
                            break
                        cur = ptr - pe.base
                        cb_bytes = pe.read(cur, 16)
                        if len(cb_bytes) >= 6 and cb_bytes[0] == 0xE8 and cb_bytes[5] in (0xC2, 0xC3):
                            orig = _find_tls_callback(pe)
                            if orig is not None and orig != cur:
                                hook_type = "tls_callback_hook"
                                repairs.append({"type": "tls_callback", "rva": slot_rva, "current": cur,
                                                "restored": orig, "size": ptr_size, "slot_index": idx})
                                break

    if not hook_type or not repairs:
        return None
    protected = {int(r["restored"]) for r in repairs if r["type"] != "import_thunk"}
    if repairs[0]["type"] == "import_thunk":
        protected.add(int(repairs[0]["rva"]))
    walk_start = int(repairs[0]["current"])
    return {
        "hook_type": hook_type,
        "hook_label": _HOOK_LABELS.get(hook_type, hook_type),
        "architecture": "x64" if pe.is64 else "x86",
        "repairs": repairs,
        "protected": protected,
        "walk_start": walk_start,
    }


def _empty_infection_result() -> dict[str, Any]:
    return {
        "detected": False,
        "cleanable": False,
        "family": "PE 感染型病毒（代码劫持/节扩展）",
        "hook_type": "",
        "hook_label": "",
        "variant": "",
        "variant_label": "",
        "repair_mode": "",
        "architecture": "",
        "repairs": [],
        "section_repair": None,
        "reasons": [],
    }


def _rust_fast_infection_check(data: bytes) -> str | None:
    """返回 Rust 预检 action；不可用/异常时返回 None 由 Python 完整检查。"""
    try:
        from ..rust_core import pe_infection_check
    except Exception:  # noqa: BLE001 - 旧环境或导入异常全部回退
        return None
    try:
        result = pe_infection_check(data)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(result, dict):
        return None
    action = result.get("action")
    return action if isinstance(action, str) else None


def inspect_pe_infection(data: bytes) -> dict[str, Any]:
    """静态识别 PE 感染型代码劫持并给出可修复性（不写文件、不执行样本）。

    热路径：先调用 Rust ``dreamav_pe_infection_check`` 做保守静态预检，只有
    明确返回 ``clean`` 才直接结束，无需导入 pefile/Capstone；任何结构变种
    （A/B/C/D/E）、旧式入口/导入/TLS 劫持前置条件或解析不确定都交给下面的
    Python 完整检查，保证详细结果、修复计划与历史实现完全一致。
    """
    if not data:
        out = _empty_infection_result()
        out["reasons"] = ["缺少 PE/Capstone 解析环境"]
        return out
    if not _FORCE_PYTHON and _rust_fast_infection_check(data) == "clean":
        return _empty_infection_result()
    return _inspect_pe_infection_python(data)


def _inspect_pe_infection_python(data: bytes) -> dict[str, Any]:
    """Python 完整检查/修复计划回退路径（语义与历史实现保持一致）。"""
    out = _empty_infection_result()
    if not data or not _ensure_python_deps():
        out["reasons"] = ["缺少 PE/Capstone 解析环境"]
        return out
    layout = pe_layout_info(data)
    if layout is None:
        out["reasons"] = ["不是有效 PE"]
        return out
    try:
        pe = _PE(data)
    except Exception as exc:  # noqa: BLE001
        out["reasons"] = [f"PE 解析失败: {type(exc).__name__}"]
        return out
    hook = _detect_hook(pe)
    plan = _section_repair_plan(pe)
    # 新变种 A/B/C/D/E：不改入口点，走节载荷扩展/同名节追加识别。若已命中带可恢复末节边界的
    # Sality 入口/CRT/TLS 劫持（旧 47 样本形态），优先沿用旧修复链路，避免重复归类。
    if hook is None or plan is None:
        variant_info = _inspect_reloc_payload_variant(pe)
        if variant_info is None:
            variant_info = _inspect_resource_payload_variant(pe)
        if variant_info is None:
            variant_info = _inspect_duplicate_rsrc_section_variant(pe)
        if variant_info is not None:
            out.update(variant_info)
            return out
    if hook is None:
        return out
    if plan is None and hook.get("hook_type") in ("msvc_cookie_hook", "import_thunk_hook"):
        # 误报收窄：入口/导入启发式命中、但没有任何数据目录能指向被扩展末节时，
        # 常见于混淆/自研入口的合法 PE（如变种 B 宿主 codex-command-runner）或
        # 带 `_initterm` 导入表的普通 MSVC DLL（System32\vcamp120.dll）；
        # 真实 Sality 样本均存在可由数据目录恢复的末节边界。
        return out
    # 展开静态桩链，统计将被清除的注入代码
    cnt, ranges, truncated = _walk_stubs(pe, hook["walk_start"], set(hook["protected"]))
    out.update({
        "detected": True,
        "cleanable": bool(plan is not None),
        "hook_type": hook["hook_type"],
        "hook_label": hook["hook_label"],
        "repair_mode": _HOOK_REPAIR_MODE,
        "architecture": hook["architecture"],
        "repairs": [{k: v for k, v in r.items() if k != "protected"} for r in hook["repairs"]],
        "section_repair": plan,
        "stub_instruction_count": int(cnt),
        "stub_range_count": len(ranges),
        "stub_ranges": [[int(a), int(b)] for a, b in ranges],
        "stub_walk_truncated": bool(truncated),
    })
    details = []
    for r in hook["repairs"]:
        if r["type"] == "import_thunk":
            details.append(f"导入 thunk 0x{r['rva']:X} 被覆写并跳往 0x{r['current']:X}")
        elif r["type"] == "tls_callback":
            details.append(f"TLS 回调槽 0x{r['rva']:X} 被替换为包装函数 0x{r['current']:X}")
        elif r["type"] == "entry_call":
            details.append(f"入口调用 0x{r['rva']:X} 被改指 0x{r['current']:X}")
        else:
            details.append(f"CRT/SEH 调用 0x{r['rva']:X} 被改指 0x{r['current']:X}")
    out["reasons"] = [
        f"烛龙感染修复: {hook['hook_label']}（{'；'.join(details)}）",
        f"注入桩链 {cnt} 条指令 / {len(ranges)} 段；末节扩展 {plan['truncated_bytes'] if plan else 0} 字节可由 PE 目录恢复"
        if plan else f"注入桩链 {cnt} 条指令 / {len(ranges)} 段；未找到可恢复的末节边界",
    ]
    if plan and plan.get("overlay_tail_preserved_bytes"):
        out["reasons"].append(
            f"末节后保留 {plan['overlay_tail_preserved_bytes']} 字节 overlay 残尾；"
            f"被病毒体覆盖的 {plan.get('overlay_lost_bytes', 0)} 字节无法恢复"
        )
    if truncated:
        out["reasons"].append("静态桩链遍历达到上限，清理时可能仍残留未展开桩代码")
    return out


def _clean_injected_bytes(
    buf: bytearray, pe: _PE, ranges: list[list[int]]
) -> dict[str, Any]:
    """将注入桩范围恢复为原始填充：代码节内填 0xCC，超出 VirtualSize 的 raw slack 填 0x00。

    同时把紧邻的填充字节与指向填充区的 E9/EB 诱饵跳转一并清理，避免残留死代码。
    """
    cleared: list[list[int]] = []
    decoys = 0
    total_bytes = 0
    # 按代码节分别处理
    for sec in pe.code_secs():
        if sec is pe.last:
            continue
        sv = int(sec.VirtualAddress)
        vs = int(sec.Misc_VirtualSize)
        rs = int(sec.SizeOfRawData)
        sec_end = sv + rs
        vs_end = sv + max(vs, 0)
        sec_ranges = [r for r in ranges if sv <= r[0] < sec_end]
        if not sec_ranges:
            continue
        dirty_slack = any(r[0] >= vs_end for r in sec_ranges)
        if dirty_slack and rs > vs:
            # raw slack 本就不映射到内存，原始内容为 0；直接整体清零
            o = int(sec.PointerToRawData) + (vs_end - sv)
            n = sec_end - vs_end
            if o >= 0 and o + n <= len(buf):
                buf[o:o + n] = b"\x00" * n
                cleared.append([vs_end, sec_end])
                total_bytes += n
        in_vs = [r for r in sec_ranges if r[0] < vs_end]
        if not in_vs:
            continue
        # 合并落在 VirtualSize 内的范围
        in_vs.sort()
        merged: list[list[int]] = []
        for a, b in in_vs:
            b = min(b, vs_end)
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        range_set = set()
        for a, b in merged:
            for x in range(a, b):
                range_set.add(x)

        def _byte(rva: int) -> int | None:
            if not (sv <= rva < vs_end):
                return None
            o = pe.r2o(rva)
            return buf[o] if o is not None else None

        def _in_ranges(rva: int) -> bool:
            return rva in range_set

        def _is_pad(rva: int) -> bool:
            b = _byte(rva)
            return b in (0xCC, 0x90)

        def _decoy_len(rva: int) -> int | None:
            """识别指向填充/桩范围的短跳诱饵（E9 rel32 或 EB rel8）。"""
            b = _byte(rva)
            if b == 0xE9 and sv <= rva + 5 <= vs_end:
                rel = struct.unpack("<i", pe.read(rva + 1, 4))[0]
                tgt = rva + 5 + rel
                if sv <= tgt <= vs_end:
                    tb = _byte(tgt)
                    if _in_ranges(tgt) or tb in (0xCC, 0x90) or tb is None:
                        return 5
            if b == 0xEB and sv <= rva + 2 <= vs_end:
                rel8 = struct.unpack("<b", pe.read(rva + 1, 1))[0]
                tgt = rva + 2 + rel8
                if sv <= tgt <= vs_end:
                    tb = _byte(tgt)
                    if _in_ranges(tgt) or tb in (0xCC, 0x90) or tb is None:
                        return 2
            return None

        ranges_to_fill: list[tuple[int, int]] = []
        for a0, b0 in merged:
            left, right = a0, b0
            # 向右扩展：填充字节 / 其它范围 / 诱饵跳转
            guard = 0
            while right < vs_end and guard < 10000:
                guard += 1
                if _in_ranges(right):
                    right += 1
                    continue
                dlen = _decoy_len(right)
                if dlen:
                    decoys += 1
                    right += dlen
                    continue
                if _is_pad(right):
                    right += 1
                    continue
                break
            # 向左扩展
            guard = 0
            while left > sv and guard < 10000:
                guard += 1
                if _in_ranges(left - 1):
                    left -= 1
                    continue
                if _is_pad(left - 1):
                    left -= 1
                    continue
                # 诱饵跳转恰好结束于 left
                found = None
                for plen in (5, 2):
                    if _decoy_len(left - plen):
                        found = left - plen
                        break
                if found is not None:
                    decoys += 1
                    left = found
                    continue
                break
            ranges_to_fill.append((left, right))

        # 合并相邻填充区间后写入
        ranges_to_fill.sort()
        final_ranges: list[list[int]] = []
        for a, b in ranges_to_fill:
            if final_ranges and a <= final_ranges[-1][1]:
                final_ranges[-1][1] = max(final_ranges[-1][1], b)
            else:
                final_ranges.append([a, b])
        for a, b in final_ranges:
            o = pe.r2o(a)
            if o is None:
                continue
            n = b - a
            if o + n > len(buf):
                continue
            buf[o:o + n] = b"\xcc" * n
            cleared.append([a, b])
            total_bytes += n
    cleared.sort()
    return {"cleared_ranges": cleared, "cleared_bytes": total_bytes, "decoy_jumps": decoys}


def _apply_repairs(buf: bytearray, pe: _PE, repairs: list[dict[str, Any]]) -> None:
    for r in repairs:
        typ = r["type"]
        site = int(r["rva"])
        o = pe.r2o(site)
        if o is None:
            raise ValueError(f"修复位置无法映射到文件: 0x{site:X}")
        restored = int(r["restored"])
        if typ in ("entry_call", "seh_prolog_call", "heap_init_call"):
            rel = restored - (site + 5)
            buf[o:o + 5] = b"\xe8" + struct.pack("<i", rel)
        elif typ == "import_thunk":
            iat_rva = int(r["iat_rva"])
            if pe.is64:
                disp = iat_rva - (site + 6)
                buf[o:o + 6] = b"\xff\x25" + struct.pack("<i", disp)
            else:
                buf[o:o + 6] = b"\xff\x25" + struct.pack("<I", pe.base + iat_rva)
        elif typ == "tls_callback":
            size = int(r.get("size") or (8 if pe.is64 else 4))
            buf[o:o + size] = (pe.base + restored).to_bytes(size, "little")
        else:
            raise ValueError(f"未知修复类型: {typ}")


def _pe_checksum(data: bytes, checksum_offset: int) -> int:
    """标准 PE checksum（跳过 CheckSum 字段）。"""
    total = 0
    n = len(data)
    i = 0
    while i < n:
        if i == checksum_offset or i == checksum_offset + 2:
            i += 2
            continue
        if i + 1 < n:
            word = data[i] | (data[i + 1] << 8)
        else:
            word = data[i]
        total = (total + word) & 0xFFFFFFFF
        total = (total & 0xFFFF) + (total >> 16)
        i += 2
    total = (total & 0xFFFF) + (total >> 16)
    total += n
    return total & 0xFFFFFFFF


def _reloc_payload_fail(info: dict[str, Any], reason: str) -> tuple[None, dict[str, Any]]:
    return None, {
        "ok": False,
        "strategy": "repair-pe-infection",
        "variant": str(info.get("variant") or ""),
        "variant_label": str(info.get("variant_label") or ""),
        "repair_mode": _RELOC_REPAIR_MODE,
        "verification_required": list(_VARIANT_VERIFY_KEYS),
        "reason": reason,
        "reasons": [reason],
        "inspection": info,
    }


def _repair_reloc_payload_bytes(
    data: bytes, info: dict[str, Any]
) -> tuple[bytes | None, dict[str, Any]]:
    """纯函数：剥离重定位节尾部的加密载荷（变种 A/B/C），保留合法重定位前缀并还原宿主。"""
    plan = info.get("section_repair")
    variant = str(info.get("variant") or "")
    if not isinstance(plan, dict) or not plan:
        return _reloc_payload_fail(
            info,
            "检测到重定位节载荷扩展特征，但无法确认合法重定位块前缀与 FileAlignment 对齐载荷边界；已拒绝改写",
        )
    if variant not in _VARIANT_LABELS:
        variant = str(plan.get("variant") or "")
    if variant not in _VARIANT_LABELS or plan.get("repair_mode") != _RELOC_REPAIR_MODE:
        return _reloc_payload_fail(info, "重定位节载荷修复计划不完整，已拒绝改写")
    try:
        # 结构字段与原始边界在写入前全部从原始字节重新解析/核对
        pe = _PE(data)
    except Exception as exc:  # noqa: BLE001
        return _reloc_payload_fail(info, f"PE 复检解析失败: {type(exc).__name__}")
    last = pe.last
    old_ptr = int(last.PointerToRawData)
    old_raw = int(last.SizeOfRawData)
    old_end = old_ptr + old_raw
    old_vsize = int(last.Misc_VirtualSize)
    orig_raw = int(plan.get("orig_raw_size") or 0)
    orig_vsize = int(plan.get("orig_virtual_size") or 0)
    fa = int(pe.pe.OPTIONAL_HEADER.FileAlignment) or 0x200
    sa = int(pe.pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
    if old_ptr <= 0 or old_raw <= 0 or old_end > len(data):
        return _reloc_payload_fail(info, "末节边界异常，无法安全截断")
    if orig_raw <= 0 or orig_vsize <= 0 or orig_raw >= old_raw or orig_vsize > orig_raw:
        return _reloc_payload_fail(info, "原始重定位节边界异常，已拒绝改写")
    if old_ptr + orig_raw > len(data):
        return _reloc_payload_fail(info, "截断边界超出文件长度，已拒绝改写")

    raw = data[old_ptr:old_end]
    ev = _reloc_payload_evidence(raw, fa)
    if (
        ev is None
        or int(ev.get("blocks") or 0) < 1
        or int(ev.get("end") or 0) != orig_vsize
        or int(ev.get("aligned_end") or 0) != orig_raw
        or not ev.get("padding_zero")
        or int(ev.get("payload_nonzero") or 0) <= 1024
    ):
        return _reloc_payload_fail(info, "重定位块前缀/对齐载荷边界复检不一致，已拒绝改写")

    dd5 = pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    dd5_rva_before = int(dd5.VirtualAddress)
    dd5_size_before = int(dd5.Size)
    tail_data = bytes(data[old_end:]) if old_end < len(data) else b""
    tail_bytes = len(tail_data)
    new_data = bytearray(bytes(data[:old_ptr + orig_raw]) + tail_data)

    # ---- 修改 PE 头：节名/大小/只读属性/SizeOfImage/重定位目录/安全目录/校验和 ----
    try:
        pe_off = struct.unpack_from("<I", new_data, 0x3C)[0]
        if new_data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return _reloc_payload_fail(info, "PE 签名复检失败，已拒绝改写")
        coff = pe_off + 4
        num_sections = struct.unpack_from("<H", new_data, coff + 2)[0]
        opt_size = struct.unpack_from("<H", new_data, coff + 16)[0]
        opt = coff + 20
        sec_table = opt + opt_size
        sh = sec_table + (num_sections - 1) * 40
        if num_sections < 1 or sh + 40 > len(new_data):
            return _reloc_payload_fail(info, "节表边界异常，已拒绝改写")
        new_data[sh:sh + 8] = b".reloc\x00\x00"
        struct.pack_into("<I", new_data, sh + 8, orig_vsize)       # VirtualSize
        struct.pack_into("<I", new_data, sh + 16, orig_raw)        # SizeOfRawData
        struct.pack_into("<I", new_data, sh + 36, _RELOC_SECTION_CHARS)

        # SizeOfImage 重算（末节 VirtualSize 已恢复为合法重定位块结束偏移）
        sizes = [_align_up(int(pe.pe.OPTIONAL_HEADER.SizeOfHeaders), sa)]
        for idx, s in enumerate(pe.secs):
            vsize = orig_vsize if idx == len(pe.secs) - 1 else int(s.Misc_VirtualSize)
            sizes.append(_align_up(int(s.VirtualAddress) + max(vsize, 1), sa))
        struct.pack_into("<I", new_data, opt + 56, max(sizes))

        dd_base = opt + (112 if pe.is64 else 96)
        if dd_base + 16 * 8 > len(new_data):
            return _reloc_payload_fail(info, "可选头数据目录越界，已拒绝改写")
        reloc_action = str(plan.get("reloc_dir_action") or "keep")
        if reloc_action == "restore":
            # 变种 B 清空了重定位目录；合法重定位块仍在，恢复为指向末节 .reloc 的完整合法范围
            struct.pack_into("<II", new_data, dd_base + 5 * 8,
                             int(last.VirtualAddress), int(orig_vsize))
        auth_cleared = False
        sec_rva, sec_size = struct.unpack_from("<II", new_data, dd_base + 4 * 8)
        if sec_rva or sec_size:
            auth_cleared = True
            new_data[dd_base + 4 * 8:dd_base + 4 * 8 + 8] = b"\x00" * 8
        checksum_off = opt + 64
        struct.pack_into("<I", new_data, checksum_off, 0)
        new_data[checksum_off:checksum_off + 4] = b"\x00\x00\x00\x00"
        checksum = _pe_checksum(bytes(new_data), checksum_off)
        struct.pack_into("<I", new_data, checksum_off, checksum)
    except (struct.error, ValueError, IndexError) as exc:
        return _reloc_payload_fail(info, f"重写 PE 头失败: {type(exc).__name__}: {exc}")

    # ---- 内存复检：6 项验证（新形态使用专用键，防误判已修复宿主）----
    verification: dict[str, Any] = {key: False for key in _VARIANT_VERIFY_KEYS}
    try:
        out_pe = pefile.PE(data=bytes(new_data), fast_load=True)
        verification["pe_valid"] = True
        last_out = out_pe.sections[-1]
        out_sa = int(out_pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
        expected_img = max(
            [_align_up(int(out_pe.OPTIONAL_HEADER.SizeOfHeaders), out_sa)]
            + [_align_up(int(s.VirtualAddress) + max(int(s.Misc_VirtualSize), 1), out_sa)
               for s in out_pe.sections]
        )
        dd5_out = out_pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        if variant == "B":
            dd5_ok = bool(
                int(dd5_out.VirtualAddress) == int(last_out.VirtualAddress)
                and int(dd5_out.Size) == int(orig_vsize)
            )
        else:
            dd5_ok = bool(
                int(dd5_out.VirtualAddress) == dd5_rva_before
                and int(dd5_out.Size) == dd5_size_before
            )
        verification["header_consistent"] = bool(
            bytes(last_out.Name).rstrip(b"\x00") == b".reloc"
            and int(last_out.SizeOfRawData) == orig_raw
            and int(last_out.Misc_VirtualSize) == orig_vsize
            and int(last_out.Characteristics) == _RELOC_SECTION_CHARS
            and int(last_out.PointerToRawData) == old_ptr
            and int(out_pe.OPTIONAL_HEADER.SizeOfImage) == expected_img
            and len(out_pe.sections) == len(pe.secs)
            and int(out_pe.FILE_HEADER.NumberOfSections) == num_sections
            and dd5_ok
        )
        verification["checksum_valid"] = bool(out_pe.verify_checksum())

        out_raw = bytes(new_data[old_ptr:old_ptr + orig_raw])
        out_ev = _reloc_payload_evidence(out_raw, fa)
        prefix_same = bytes(new_data[old_ptr:old_ptr + orig_vsize]) == bytes(
            data[old_ptr:old_ptr + orig_vsize]
        )
        verification["reloc_prefix_preserved"] = bool(
            out_ev is not None
            and int(out_ev.get("blocks") or 0) == int(ev.get("blocks") or 0)
            and int(out_ev.get("end") or 0) == orig_vsize
            and prefix_same
            and int(out_ev.get("tail_nonzero") or 0) == 0
        )
        verification["payload_removed"] = bool(
            len(new_data) == old_ptr + orig_raw + tail_bytes
            and old_raw - orig_raw > 0
        )
        verification["infection_absent"] = not bool(inspect_pe_infection(bytes(new_data)).get("detected"))
    except Exception as exc:  # noqa: BLE001
        verification["error"] = f"{type(exc).__name__}: {exc}"

    ok = all(bool(verification.get(key)) for key in _VARIANT_VERIFY_KEYS)
    label = str(info.get("variant_label") or _VARIANT_LABELS.get(variant, "PE 感染型"))
    warnings: list[str] = []
    if tail_bytes:
        warnings.append(f"末节后保留未受损 overlay 残尾 {tail_bytes} 字节")
    if auth_cleared:
        warnings.append("原 Authenticode 安全目录位于被修改区域，已清零（宿主需重新签名）")
    if variant == "B":
        warnings.append(
            f"原重定位目录被清零，已恢复为 0x{int(last.VirtualAddress):X}/{int(orig_vsize)}"
        )
    reasons = [
        f"已剥离 {label} 的感染载荷：末节 raw {old_raw}→{orig_raw} 字节，移除 {old_raw - orig_raw} 字节",
        f"保留合法重定位块 {int(ev.get('blocks') or 0)} 个（{orig_vsize} 字节，逐字节未改动），"
        "恢复节名 .reloc / 只读属性 0x42000040，SizeOfImage 与 CheckSum 已重算",
    ]
    reasons.extend(warnings)
    section_repair = dict(plan)
    section_repair["section_name"] = ".reloc"
    if variant == "B":
        section_repair["reloc_dir_after"] = {
            "rva": int(last.VirtualAddress), "size": int(orig_vsize)
        }
    report = {
        "ok": bool(ok),
        "strategy": "repair-pe-infection",
        "family": str(info.get("family") or "PE 感染型病毒（重定位节载荷扩展）"),
        "variant": variant,
        "variant_label": label,
        "repair_mode": _RELOC_REPAIR_MODE,
        "hook_type": str(info.get("hook_type") or _VARIANT_HOOK_TYPES.get(variant, "")),
        "hook_label": label,
        "architecture": str(info.get("architecture") or ""),
        "repairs": [],
        "removed_bytes": int(len(data) - len(new_data)),
        "payload_removed_bytes": int(old_raw - orig_raw),
        "reloc_blocks_preserved": int(ev.get("blocks") or 0),
        "cleared_code_bytes": 0,
        "cleared_code_ranges": [],
        "decoy_jumps_removed": 0,
        "stub_instruction_count": 0,
        "section_repair": section_repair,
        "authenticode_cleared": bool(auth_cleared),
        "verification": verification,
        "verification_required": list(_VARIANT_VERIFY_KEYS),
        "warnings": warnings,
        "reasons": reasons,
        "_clean_bytes": bytes(new_data),
    }
    return bytes(new_data), report


def _structure_variant_fail(
    info: dict[str, Any], reason: str
) -> tuple[None, dict[str, Any]]:
    variant = str(info.get("variant") or "")
    if variant == "D":
        mode = _RSRC_REPAIR_MODE
        keys = _RSRC_PAYLOAD_VERIFY_KEYS
    elif variant == "E":
        mode = _APPENDED_RSRC_REPAIR_MODE
        keys = _APPENDED_RSRC_VERIFY_KEYS
    else:
        mode = _RELOC_REPAIR_MODE
        keys = _VARIANT_VERIFY_KEYS
    return None, {
        "ok": False,
        "strategy": "repair-pe-infection",
        "family": str(info.get("family") or "PE 感染型病毒"),
        "variant": variant,
        "variant_label": str(info.get("variant_label") or ""),
        "repair_mode": mode,
        "verification_required": list(keys),
        "reason": reason,
        "reasons": [reason],
        "inspection": info,
    }


def _repair_rsrc_payload_bytes(
    data: bytes, info: dict[str, Any]
) -> tuple[bytes | None, dict[str, Any]]:
    """纯函数：剥离变种 D 在 .rsrc 尾部追加的载荷并恢复资源节边界。"""
    plan_in = info.get("section_repair")
    if not isinstance(plan_in, dict) or not plan_in:
        return _structure_variant_fail(
            info,
            "检测到 .rsrc 资源节载荷扩展特征，但无法确认资源树边界与文件尾载荷范围；已拒绝改写",
        )
    try:
        pe = _PE(data)
        fresh = _inspect_resource_payload_variant(pe)
    except Exception as exc:  # noqa: BLE001
        return _structure_variant_fail(info, f"PE 复检解析失败: {type(exc).__name__}")
    if (
        not fresh
        or not fresh.get("cleanable")
        or not isinstance(fresh.get("section_repair"), dict)
    ):
        return _structure_variant_fail(
            info, ".rsrc 资源节载荷特征复检失败或边界不一致，已拒绝改写"
        )
    plan = fresh["section_repair"]
    for key in (
        "section_index", "old_raw_size", "old_virtual_size",
        "orig_raw_size", "orig_virtual_size", "payload_removed_bytes",
        "inferred_file_end",
    ):
        try:
            same = int(plan_in.get(key)) == int(plan.get(key))
        except (TypeError, ValueError):
            same = False
        if not same:
            return _structure_variant_fail(
                info, ".rsrc 修复计划与原始字节复检不一致，已拒绝改写"
            )
    idx = int(plan["section_index"])
    sec = pe.secs[idx]
    ptr = int(sec.PointerToRawData)
    old_raw = int(sec.SizeOfRawData)
    old_vs = int(sec.Misc_VirtualSize)
    orig_raw = int(plan["orig_raw_size"])
    orig_vs = int(plan["orig_virtual_size"])
    inferred_end = int(plan["inferred_file_end"])
    if (
        ptr <= 0 or old_raw <= 0 or ptr + old_raw != len(data)
        or orig_raw <= 0 or orig_raw >= old_raw
        or inferred_end < ptr + orig_raw or inferred_end > ptr + old_raw
    ):
        return _structure_variant_fail(info, ".rsrc 原始/恢复边界异常，已拒绝改写")

    new_data = bytearray(bytes(data[:inferred_end]))
    try:
        pe_off = struct.unpack_from("<I", new_data, 0x3C)[0]
        if new_data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return _structure_variant_fail(info, "PE 签名复检失败，已拒绝改写")
        coff = pe_off + 4
        num_sections = struct.unpack_from("<H", new_data, coff + 2)[0]
        opt_size = struct.unpack_from("<H", new_data, coff + 16)[0]
        opt = coff + 20
        sec_table = opt + opt_size
        sh = sec_table + idx * 40
        size_headers = int(pe.pe.OPTIONAL_HEADER.SizeOfHeaders)
        if (
            num_sections != len(pe.secs) or idx < 0 or idx >= num_sections
            or sh + 40 > len(new_data) or sh + 40 > size_headers
        ):
            return _structure_variant_fail(info, "节表边界异常，已拒绝改写")
        if new_data[sh:sh + 8].rstrip(b"\x00").lower() != b".rsrc":
            return _structure_variant_fail(info, ".rsrc 节名复检失败，已拒绝改写")
        struct.pack_into("<I", new_data, sh + 8, orig_vs)      # VirtualSize
        struct.pack_into("<I", new_data, sh + 16, orig_raw)    # SizeOfRawData

        sa = int(pe.pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
        sizes = [_align_up(size_headers, sa)]
        for j, other in enumerate(pe.secs):
            vsize = orig_vs if j == idx else int(other.Misc_VirtualSize)
            sizes.append(_align_up(int(other.VirtualAddress) + max(int(vsize), 1), sa))
        struct.pack_into("<I", new_data, opt + 56, max(sizes))  # SizeOfImage

        dd_base = opt + (112 if pe.is64 else 96)
        if dd_base + 16 * 8 > len(new_data):
            return _structure_variant_fail(info, "可选头数据目录越界，已拒绝改写")
        auth_cleared = False
        sec_rva, sec_size = struct.unpack_from("<II", new_data, dd_base + 4 * 8)
        if sec_rva or sec_size:
            auth_cleared = True
            new_data[dd_base + 4 * 8:dd_base + 4 * 8 + 8] = b"\x00" * 8
        checksum_off = opt + 64
        new_data[checksum_off:checksum_off + 4] = b"\x00\x00\x00\x00"
        checksum = _pe_checksum(bytes(new_data), checksum_off)
        struct.pack_into("<I", new_data, checksum_off, checksum)
    except (struct.error, ValueError, IndexError) as exc:
        return _structure_variant_fail(
            info, f"重写 PE 头失败: {type(exc).__name__}: {exc}"
        )

    verification: dict[str, Any] = {key: False for key in _RSRC_PAYLOAD_VERIFY_KEYS}
    try:
        out_pe = pefile.PE(data=bytes(new_data), fast_load=True)
        verification["pe_valid"] = True
        out_sections = list(out_pe.sections)
        out_sec = out_sections[idx]
        out_sa = int(out_pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
        expected_img = max(
            [_align_up(int(out_pe.OPTIONAL_HEADER.SizeOfHeaders), out_sa)]
            + [_align_up(int(s.VirtualAddress) + max(int(s.Misc_VirtualSize), 1), out_sa)
               for s in out_sections]
        )
        other_headers_same = True
        for j in range(num_sections):
            if j == idx:
                continue
            off = int(pe.secs[j].get_file_offset())
            if bytes(new_data[off:off + 40]) != bytes(data[off:off + 40]):
                other_headers_same = False
                break
        dd2_out = out_pe.OPTIONAL_HEADER.DATA_DIRECTORY[2]
        dd2_before = plan.get("resource_dir_before") or {}
        dd2_same = bool(
            int(dd2_out.VirtualAddress) == int(dd2_before.get("rva") or 0)
            and int(dd2_out.Size) == int(dd2_before.get("size") or 0)
        )
        out_metrics = None
        try:
            out_view = _PE(bytes(new_data))
            out_metrics = _rsrc_tree_metrics(out_view, out_view.secs[idx])
        except Exception:
            out_metrics = None
        verification["resource_tree_preserved"] = bool(
            out_metrics is not None
            and int(out_metrics["leaf_count"]) == int(plan["resource_leaves"])
            and int(out_metrics["max_end"]) == orig_vs
            and dd2_same
            and bytes(new_data[ptr:ptr + orig_raw]) == bytes(data[ptr:ptr + orig_raw])
        )
        verification["payload_removed"] = bool(
            len(new_data) == inferred_end
            and len(data) - len(new_data) == int(plan["payload_removed_bytes"]) > 0
            and int(out_sec.SizeOfRawData) == orig_raw
            and int(out_sec.Misc_VirtualSize) == orig_vs
        )
        verification["header_consistent"] = bool(
            bytes(out_sec.Name).rstrip(b"\x00").lower() == b".rsrc"
            and int(out_sec.PointerToRawData) == ptr
            and int(out_sec.SizeOfRawData) == orig_raw
            and int(out_sec.Misc_VirtualSize) == orig_vs
            and int(out_sec.Characteristics) == int(str(plan["characteristics_before"]), 16)
            and int(out_pe.FILE_HEADER.NumberOfSections) == num_sections
            and len(out_sections) == num_sections
            and int(out_pe.OPTIONAL_HEADER.SizeOfImage) == expected_img
            and other_headers_same
            and dd2_same
            and len(new_data) == inferred_end
        )
        verification["checksum_valid"] = bool(out_pe.verify_checksum())
        verification["infection_absent"] = not bool(
            inspect_pe_infection(bytes(new_data)).get("detected")
        )
    except Exception as exc:  # noqa: BLE001
        verification["error"] = f"{type(exc).__name__}: {exc}"

    ok = all(bool(verification.get(key)) for key in _RSRC_PAYLOAD_VERIFY_KEYS)
    label = str(info.get("variant_label") or _VARIANT_LABELS["D"])
    warnings: list[str] = []
    if auth_cleared:
        warnings.append("原 Authenticode 安全目录指向被修改区域，已清零（宿主需重新签名）")
    preserved_after = int(plan.get("preserved_after_rsrc_bytes") or 0)
    if preserved_after:
        warnings.append(
            f"扩展 .rsrc 与后续节 raw 存在重叠：已按原字节保留 {preserved_after:,} 字节；"
            "若原感染样本在生成时已覆盖该区域，重叠节原始内容无法恢复"
        )
    reasons = [
        f"已剥离 {label} 的 .rsrc 尾部载荷：文件 {len(data):,}→{len(new_data):,} 字节，"
        f"移除 {int(plan['payload_removed_bytes']):,} 字节",
        f".rsrc raw {old_raw:,}→{orig_raw:,}、VirtualSize {old_vs:,}→{orig_vs:,}，"
        f"保留资源目录声明的 {int(plan['resource_leaves'])} 个数据项（{orig_vs:,} 字节未改动），"
        "SizeOfImage 与 CheckSum 已重算",
    ]
    if preserved_after:
        reasons.append(
            f"恢复后 .rsrc 之后原节/保留区 {preserved_after:,} 字节已原样保留（不再被扩展的 .rsrc 覆盖）"
        )
    reasons.extend(warnings)
    section_repair = dict(plan)
    section_repair["section_name"] = ".rsrc"
    section_repair["removed_sections"] = 0
    section_repair["remaining_sections"] = int(num_sections)
    section_repair["new_raw_size"] = orig_raw
    section_repair["new_virtual_size"] = orig_vs
    report = {
        "ok": bool(ok),
        "strategy": "repair-pe-infection",
        "family": str(info.get("family") or "PE 感染型病毒（资源节载荷扩展）"),
        "variant": "D",
        "variant_label": label,
        "repair_mode": _RSRC_REPAIR_MODE,
        "hook_type": str(info.get("hook_type") or _VARIANT_HOOK_TYPES["D"]),
        "hook_label": label,
        "architecture": str(info.get("architecture") or ""),
        "repairs": [],
        "removed_bytes": int(len(data) - len(new_data)),
        "payload_removed_bytes": int(plan["payload_removed_bytes"]),
        "restored_rsrc_raw_size": int(orig_raw),
        "restored_rsrc_virtual_size": int(orig_vs),
        "resource_leaves_preserved": int(plan["resource_leaves"]),
        "preserved_after_rsrc_bytes": preserved_after,
        "reloc_blocks_preserved": 0,
        "removed_sections": 0,
        "remaining_sections": int(num_sections),
        "cleared_code_bytes": 0,
        "cleared_code_ranges": [],
        "decoy_jumps_removed": 0,
        "stub_instruction_count": 0,
        "section_repair": section_repair,
        "authenticode_cleared": bool(auth_cleared),
        "verification": verification,
        "verification_required": list(_RSRC_PAYLOAD_VERIFY_KEYS),
        "warnings": warnings,
        "reasons": reasons,
        "_clean_bytes": bytes(new_data),
    }
    return bytes(new_data), report


def _repair_appended_rsrc_section_bytes(
    data: bytes, info: dict[str, Any]
) -> tuple[bytes | None, dict[str, Any]]:
    """纯函数：移除变种 E 在文件尾追加的同名可写 .rsrc 节并恢复原节表。"""
    plan_in = info.get("section_repair")
    if not isinstance(plan_in, dict) or not plan_in:
        return _structure_variant_fail(
            info,
            "检测到重复 .rsrc 节特征，但无法确认追加节位于文件尾且可安全移除；已拒绝改写",
        )
    try:
        pe = _PE(data)
        fresh = _inspect_duplicate_rsrc_section_variant(pe)
    except Exception as exc:  # noqa: BLE001
        return _structure_variant_fail(info, f"PE 复检解析失败: {type(exc).__name__}")
    if (
        not fresh
        or not fresh.get("cleanable")
        or not isinstance(fresh.get("section_repair"), dict)
    ):
        return _structure_variant_fail(
            info, "重复 .rsrc 节特征复检失败或追加节边界不一致，已拒绝改写"
        )
    plan = fresh["section_repair"]
    for key in (
        "section_index", "old_raw_size", "old_virtual_size",
        "payload_removed_bytes", "inferred_file_end", "remaining_sections",
    ):
        try:
            same = int(plan_in.get(key)) == int(plan.get(key))
        except (TypeError, ValueError):
            same = False
        if not same:
            return _structure_variant_fail(
                info, "重复 .rsrc 节修复计划与原始字节复检不一致，已拒绝改写"
            )
    idx = int(plan["section_index"])
    sec = pe.secs[idx]
    ptr = int(sec.PointerToRawData)
    old_raw = int(sec.SizeOfRawData)
    if (
        idx != len(pe.secs) - 1 or ptr <= 0 or old_raw <= 0
        or ptr + old_raw != len(data)
        or int(plan["inferred_file_end"]) != ptr
    ):
        return _structure_variant_fail(info, "追加 .rsrc 节边界异常，已拒绝改写")

    new_data = bytearray(bytes(data[:ptr]))
    try:
        pe_off = struct.unpack_from("<I", new_data, 0x3C)[0]
        if new_data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return _structure_variant_fail(info, "PE 签名复检失败，已拒绝改写")
        coff = pe_off + 4
        num_sections = struct.unpack_from("<H", new_data, coff + 2)[0]
        opt_size = struct.unpack_from("<H", new_data, coff + 16)[0]
        opt = coff + 20
        sec_table = opt + opt_size
        sh = sec_table + idx * 40
        size_headers = int(pe.pe.OPTIONAL_HEADER.SizeOfHeaders)
        if (
            num_sections != len(pe.secs) or num_sections < 2
            or idx != num_sections - 1
            or sh + 40 > len(new_data) or sh + 40 > size_headers
            or ptr < size_headers
        ):
            return _structure_variant_fail(info, "节表边界异常，已拒绝改写")
        if new_data[sh:sh + 8].rstrip(b"\x00").lower() != b".rsrc":
            return _structure_variant_fail(info, "追加节名复检失败，已拒绝改写")
        new_data[sh:sh + 40] = b"\x00" * 40
        struct.pack_into("<H", new_data, coff + 2, num_sections - 1)

        sa = int(pe.pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
        sizes = [_align_up(size_headers, sa)]
        for other in pe.secs[:-1]:
            sizes.append(
                _align_up(
                    int(other.VirtualAddress) + max(int(other.Misc_VirtualSize), 1), sa
                )
            )
        struct.pack_into("<I", new_data, opt + 56, max(sizes))  # SizeOfImage

        dd_base = opt + (112 if pe.is64 else 96)
        if dd_base + 16 * 8 > len(new_data):
            return _structure_variant_fail(info, "可选头数据目录越界，已拒绝改写")
        auth_cleared = False
        sec_rva, sec_size = struct.unpack_from("<II", new_data, dd_base + 4 * 8)
        if sec_rva or sec_size:
            auth_cleared = True
            new_data[dd_base + 4 * 8:dd_base + 4 * 8 + 8] = b"\x00" * 8
        checksum_off = opt + 64
        new_data[checksum_off:checksum_off + 4] = b"\x00\x00\x00\x00"
        checksum = _pe_checksum(bytes(new_data), checksum_off)
        struct.pack_into("<I", new_data, checksum_off, checksum)
    except (struct.error, ValueError, IndexError) as exc:
        return _structure_variant_fail(
            info, f"重写 PE 头失败: {type(exc).__name__}: {exc}"
        )

    verification: dict[str, Any] = {key: False for key in _APPENDED_RSRC_VERIFY_KEYS}
    leaf_count_preserved = 0
    try:
        out_pe = pefile.PE(data=bytes(new_data), fast_load=True)
        verification["pe_valid"] = True
        out_sections = list(out_pe.sections)
        out_count = len(out_sections)
        out_sa = int(out_pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
        expected_img = max(
            [_align_up(int(out_pe.OPTIONAL_HEADER.SizeOfHeaders), out_sa)]
            + [_align_up(int(s.VirtualAddress) + max(int(s.Misc_VirtualSize), 1), out_sa)
               for s in out_sections]
        )
        headers_same = out_count == num_sections - 1
        if headers_same:
            for j in range(num_sections - 1):
                off = int(pe.secs[j].get_file_offset())
                if bytes(new_data[off:off + 40]) != bytes(data[off:off + 40]):
                    headers_same = False
                    break
        non_header_same = (
            bytes(new_data[size_headers:ptr]) == bytes(data[size_headers:ptr])
        )
        try:
            out_view = _PE(bytes(new_data))
            in_rsrc = _rsrc_section_indices(pe)
            out_rsrc = _rsrc_section_indices(out_view)
            in_metrics = _rsrc_tree_metrics(pe, pe.secs[in_rsrc[0]]) if in_rsrc else None
            out_metrics = (
                _rsrc_tree_metrics(out_view, out_view.secs[out_rsrc[0]])
                if out_rsrc else None
            )
        except Exception:
            in_metrics = out_metrics = None
        resource_same = bool(
            in_metrics is not None and out_metrics is not None
            and in_metrics["leaves"] == out_metrics["leaves"]
            and int(in_metrics["max_end"]) == int(out_metrics["max_end"])
        )
        if out_metrics is not None:
            leaf_count_preserved = int(out_metrics["leaf_count"])
        dd2_before = pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY[2]
        dd2_after = out_pe.OPTIONAL_HEADER.DATA_DIRECTORY[2]
        dd2_same = bool(
            int(dd2_before.VirtualAddress) == int(dd2_after.VirtualAddress)
            and int(dd2_before.Size) == int(dd2_after.Size)
        )
        verification["original_sections_preserved"] = bool(
            headers_same and non_header_same and resource_same
            and int(out_pe.OPTIONAL_HEADER.AddressOfEntryPoint) == int(pe.ep)
            and int(out_pe.FILE_HEADER.NumberOfSections) == num_sections - 1
            and dd2_same
        )
        verification["payload_removed"] = bool(
            len(new_data) == ptr
            and len(data) - len(new_data) == old_raw > 0
            and int(out_pe.FILE_HEADER.NumberOfSections) == num_sections - 1
            and bytes(new_data[sh:sh + 40]) == b"\x00" * 40
        )
        out_rsrc_names = [
            s for s in out_sections if _raw_section_name(s).lower() == _RSRC_SECTION_NAME
        ]
        verification["header_consistent"] = bool(
            out_count == num_sections - 1
            and int(out_pe.FILE_HEADER.NumberOfSections) == num_sections - 1
            and int(out_pe.OPTIONAL_HEADER.SizeOfImage) == expected_img
            and headers_same
            and len(out_rsrc_names) == 1
            and int(out_pe.OPTIONAL_HEADER.AddressOfEntryPoint) == int(pe.ep)
            and dd2_same
            and bytes(new_data[sh:sh + 40]) == b"\x00" * 40
            and len(new_data) == ptr
        )
        verification["checksum_valid"] = bool(out_pe.verify_checksum())
        verification["infection_absent"] = not bool(
            inspect_pe_infection(bytes(new_data)).get("detected")
        )
    except Exception as exc:  # noqa: BLE001
        verification["error"] = f"{type(exc).__name__}: {exc}"

    ok = all(bool(verification.get(key)) for key in _APPENDED_RSRC_VERIFY_KEYS)
    label = str(info.get("variant_label") or _VARIANT_LABELS["E"])
    warnings: list[str] = []
    if auth_cleared:
        warnings.append("原 Authenticode 安全目录位于被修改区域，已清零（宿主需重新签名）")
    reasons = [
        f"已移除 {label} 追加的同名可写 .rsrc 节：文件 {len(data):,}→{len(new_data):,} 字节，"
        f"移除 {old_raw:,} 字节",
        f"节数 {num_sections}→{num_sections - 1}，保留原 {num_sections - 1} 个节及资源目录 "
        f"{leaf_count_preserved} 个数据项（逐字节未改动），SizeOfImage 与 CheckSum 已重算",
    ]
    reasons.extend(warnings)
    section_repair = dict(plan)
    section_repair["section_name"] = ""
    section_repair["removed_section"] = ".rsrc"
    section_repair["removed_sections"] = 1
    section_repair["new_raw_size"] = 0
    section_repair["new_virtual_size"] = 0
    report = {
        "ok": bool(ok),
        "strategy": "repair-pe-infection",
        "family": str(info.get("family") or "PE 感染型病毒（同名 .rsrc 节追加）"),
        "variant": "E",
        "variant_label": label,
        "repair_mode": _APPENDED_RSRC_REPAIR_MODE,
        "hook_type": str(info.get("hook_type") or _VARIANT_HOOK_TYPES["E"]),
        "hook_label": label,
        "architecture": str(info.get("architecture") or ""),
        "repairs": [],
        "removed_bytes": int(len(data) - len(new_data)),
        "payload_removed_bytes": int(old_raw),
        "removed_section_name": ".rsrc",
        "removed_sections": 1,
        "remaining_sections": int(num_sections - 1),
        "duplicate_rsrc_count_before": int(plan.get("duplicate_rsrc_count") or 0),
        "duplicate_rsrc_count_after": 1,
        "resource_leaves_preserved": int(leaf_count_preserved),
        "reloc_blocks_preserved": 0,
        "cleared_code_bytes": 0,
        "cleared_code_ranges": [],
        "decoy_jumps_removed": 0,
        "stub_instruction_count": 0,
        "section_repair": section_repair,
        "authenticode_cleared": bool(auth_cleared),
        "verification": verification,
        "verification_required": list(_APPENDED_RSRC_VERIFY_KEYS),
        "warnings": warnings,
        "reasons": reasons,
        "_clean_bytes": bytes(new_data),
    }
    return bytes(new_data), report


def repair_pe_infection_bytes(data: bytes) -> tuple[bytes | None, dict[str, Any]]:
    """纯函数：返回 (清理后的字节, 报告)。无法确认感染时返回 (None, 报告)。"""
    info = inspect_pe_infection(data)
    if not info.get("detected"):
        return None, {"ok": False, "strategy": "repair-pe-infection",
                      "reason": "未发现可确认的 PE 感染型代码劫持，未做改写",
                      "reasons": info.get("reasons") or ["未发现 PE 感染特征"],
                      "inspection": info}
    variant = str(info.get("variant") or "")
    repair_mode = str(info.get("repair_mode") or "")
    if variant in ("A", "B", "C") or repair_mode == _RELOC_REPAIR_MODE:
        return _repair_reloc_payload_bytes(data, info)
    if variant == "D" or repair_mode == _RSRC_REPAIR_MODE:
        return _repair_rsrc_payload_bytes(data, info)
    if variant == "E" or repair_mode == _APPENDED_RSRC_REPAIR_MODE:
        return _repair_appended_rsrc_section_bytes(data, info)
    plan = info.get("section_repair")
    if not plan:
        return None, {"ok": False, "strategy": "repair-pe-infection",
                      "reason": "发现入口/导入劫持，但无法由数据目录确认末节原始边界；为避免破坏宿主已拒绝改写",
                      "reasons": ["无法确认被感染末节原始大小，已拒绝自动截断"],
                      "inspection": info}
    pe = _PE(data)
    hook = _detect_hook(pe)
    if hook is None:
        return None, {"ok": False, "strategy": "repair-pe-infection",
                      "reason": "感染特征复检失败", "reasons": ["感染特征复检失败"], "inspection": info}
    cnt, ranges, truncated = _walk_stubs(pe, hook["walk_start"], set(hook["protected"]))
    buf = bytearray(data)
    clean_info = _clean_injected_bytes(buf, pe, ranges)
    _apply_repairs(buf, pe, hook["repairs"])

    # ---- 截断被扩展的末节并拼接保留下来的 overlay 残尾 ----
    last = pe.last
    old_raw_size = int(last.SizeOfRawData)
    old_ptr = int(last.PointerToRawData)
    orig_raw = int(plan["orig_raw_size"])
    orig_vsize = int(plan["orig_virtual_size"])
    kept_end = old_ptr + orig_raw
    old_end = old_ptr + old_raw_size
    if kept_end > len(buf):
        return None, {"ok": False, "strategy": "repair-pe-infection",
                      "reason": "末节原始边界超出文件长度", "reasons": ["末节边界异常"]}
    tail = bytes(buf[old_end:]) if old_end < len(buf) else b""
    new_data = bytearray(bytes(buf[:kept_end]) + tail)

    # ---- 修改 PE 头 ----
    dos = new_data
    pe_off = struct.unpack_from("<I", dos, 0x3C)[0]
    coff = pe_off + 4
    num_sections = struct.unpack_from("<H", dos, coff + 2)[0]
    opt_size = struct.unpack_from("<H", dos, coff + 16)[0]
    opt = coff + 20
    sec_table = opt + opt_size
    sh = sec_table + (num_sections - 1) * 40
    new_name = str(plan["section_name_after"] or plan["section_name_before"]).encode("latin1", "replace")[:8]
    new_data[sh:sh + 8] = new_name.ljust(8, b"\x00")
    struct.pack_into("<I", new_data, sh + 8, orig_vsize)          # VirtualSize
    struct.pack_into("<I", new_data, sh + 16, orig_raw)           # SizeOfRawData

    # SizeOfImage 重算
    sa = int(pe.pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
    sizes = [int(pe.pe.OPTIONAL_HEADER.SizeOfHeaders)]
    for idx, s in enumerate(pe.secs):
        if idx == len(pe.secs) - 1:
            vsize = orig_vsize
        else:
            vsize = int(s.Misc_VirtualSize)
        sizes.append(_align_up(int(s.VirtualAddress) + max(vsize, 1), sa))
    struct.pack_into("<I", new_data, opt + 56, max(sizes))        # SizeOfImage

    # Authenticode 安全目录：宿主已被修改/截断，签名必然失效，清零
    dd_off = opt + (112 if pe.is64 else 96)
    auth_cleared = False
    if dd_off + 4 * 8 + 8 <= len(new_data):
        sec_dd = struct.unpack_from("<II", new_data, dd_off + 4 * 8)
        if sec_dd[0] or sec_dd[1]:
            auth_cleared = True
            new_data[dd_off + 32:dd_off + 40] = b"\x00" * 8

    # CheckSum 重算
    checksum_off = opt + 64
    struct.pack_into("<I", new_data, checksum_off, 0)
    new_data[checksum_off:checksum_off + 4] = b"\x00\x00\x00\x00"
    cs = _pe_checksum(bytes(new_data), checksum_off)
    struct.pack_into("<I", new_data, checksum_off, cs)

    # ---- 验证（在内存中复检）----
    verification: dict[str, Any] = {"pe_valid": False, "hook_restored": False,
                                    "injected_code_cleared": False, "infection_absent": False,
                                    "header_consistent": False, "checksum_valid": False}
    try:
        out_pe = pefile.PE(data=bytes(new_data), fast_load=True)
        out_pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
        ])
        verification["pe_valid"] = True
        # 头部一致性
        last_out = out_pe.sections[-1]
        out_sa = int(out_pe.OPTIONAL_HEADER.SectionAlignment) or 0x1000
        expected_img = max(
            [_align_up(int(out_pe.OPTIONAL_HEADER.SizeOfHeaders), out_sa)]
            + [_align_up(int(s.VirtualAddress) + max(int(s.Misc_VirtualSize), 1), out_sa)
               for s in out_pe.sections]
        )
        verification["header_consistent"] = bool(
            int(last_out.SizeOfRawData) == orig_raw
            and int(out_pe.OPTIONAL_HEADER.SizeOfImage) == expected_img
            and bytes(last_out.Name).rstrip(b"\x00") == new_name
        )
        verification["checksum_valid"] = bool(out_pe.verify_checksum())
        # 入口/hook 恢复校验
        out_pe_view = _PE(bytes(new_data))
        all_restored = True
        for r in hook["repairs"]:
            oo = out_pe_view.r2o(int(r["rva"]))
            if oo is None:
                all_restored = False
                break
            raw_now = bytes(new_data[oo:oo + int(r["size"])])
            typ = r["type"]
            restored = int(r["restored"])
            if typ in ("entry_call", "seh_prolog_call", "heap_init_call"):
                cur_now = int(r["rva"]) + 5 + struct.unpack_from("<i", raw_now, 1)[0]
                if cur_now != restored:
                    all_restored = False
                    break
            elif typ == "import_thunk":
                iat_rva = int(r["iat_rva"])
                if out_pe_view.is64:
                    tgt = int(r["rva"]) + 6 + struct.unpack_from("<i", raw_now, 2)[0]
                    if raw_now[:2] != b"\xff\x25" or tgt != iat_rva:
                        all_restored = False
                        break
                else:
                    if raw_now[:2] != b"\xff\x25" or struct.unpack_from("<I", raw_now, 2)[0] != out_pe_view.base + iat_rva:
                        all_restored = False
                        break
            elif typ == "tls_callback":
                size = int(r.get("size") or (8 if out_pe_view.is64 else 4))
                if int.from_bytes(raw_now, "little") != out_pe_view.base + restored:
                    all_restored = False
                    break
        verification["hook_restored"] = bool(all_restored)
        verification["injected_code_cleared"] = bool(clean_info["cleared_bytes"] > 0 or not ranges)
        verification["infection_absent"] = not bool(inspect_pe_infection(bytes(new_data)).get("detected"))
    except Exception as exc:  # noqa: BLE001
        verification["error"] = f"{type(exc).__name__}: {exc}"

    ok = all(bool(verification.get(k)) for k in (
        "pe_valid", "hook_restored", "injected_code_cleared", "infection_absent",
        "header_consistent", "checksum_valid",
    ))
    repairs_report = []
    for r in hook["repairs"]:
        item = {
            "type": r["type"],
            "rva": hex(int(r["rva"])),
            "current_target": hex(int(r["current"])),
            "restored_target": hex(int(r["restored"])),
        }
        if r["type"] == "import_thunk":
            item["restored_iat_rva"] = hex(int(r["iat_rva"]))
        repairs_report.append(item)
    warnings: list[str] = []
    if plan.get("overlay_tail_preserved_bytes"):
        warnings.append(
            f"overlay 前段（{plan.get('overlay_lost_bytes', 0)} 字节）已被病毒体覆盖，无法恢复；"
            f"保留未受损残尾 {plan['overlay_tail_preserved_bytes']} 字节，已随末节截断前移拼接"
        )
    if auth_cleared:
        warnings.append("原 Authenticode 安全目录位于被修改/截断区域，已清零（需重新签名）")
    if truncated:
        warnings.append("静态桩链遍历达到上限，建议复扫确认")
    removed_bytes = int(len(data) - len(new_data))
    reasons = [f"已修复 {hook['hook_label']}（{len(hook['repairs'])} 处调用/指针恢复）"]
    if clean_info["cleared_ranges"]:
        reasons.append(
            f"已清除 {len(clean_info['cleared_ranges'])} 段注入代码（{clean_info['cleared_bytes']} 字节，"
            f"含 {clean_info['decoy_jumps']} 个诱饵跳转），恢复代码节填充")
    else:
        reasons.append(
            "注入体位于被扩展的末节内（入口直接跳入该节病毒代码），已随末节截断整体清除，无需改写宿主代码填充")
    reasons.append(
        f"末节恢复为 {plan['section_name_after']}，raw {plan['old_raw_size']}→{orig_raw} 字节，"
        f"VirtualSize {plan['old_virtual_size']}→{orig_vsize}，SizeOfImage 已重算")
    if warnings:
        reasons.extend(warnings)
    report = {
        "ok": bool(ok),
        "strategy": "repair-pe-infection",
        "family": info.get("family", "PE 感染型病毒"),
        "variant": "",
        "variant_label": "",
        "repair_mode": _HOOK_REPAIR_MODE,
        "hook_type": hook["hook_type"],
        "hook_label": hook["hook_label"],
        "architecture": info.get("architecture", ""),
        "repairs": repairs_report,
        "removed_bytes": removed_bytes,
        "cleared_code_bytes": int(clean_info["cleared_bytes"]),
        "cleared_code_ranges": [[hex(a), hex(b)] for a, b in clean_info["cleared_ranges"]][:80],
        "decoy_jumps_removed": int(clean_info["decoy_jumps"]),
        "stub_instruction_count": int(cnt),
        "section_repair": {
            "section_name_before": plan["section_name_before"],
            "section_name_after": plan["section_name_after"],
            "old_raw_size": int(plan["old_raw_size"]),
            "new_raw_size": orig_raw,
            "old_virtual_size": int(plan["old_virtual_size"]),
            "new_virtual_size": orig_vsize,
            "truncated_bytes": int(plan["truncated_bytes"]),
            "overlay_tail_preserved_bytes": int(plan["overlay_tail_preserved_bytes"]),
            "overlay_lost_bytes": int(plan["overlay_lost_bytes"]),
            "section_name": plan["section_name_after"],
        },
        "authenticode_cleared": bool(auth_cleared),
        "verification": verification,
        "verification_required": list(_LEGACY_VERIFY_KEYS),
        "warnings": warnings,
        "reasons": reasons,
        "_clean_bytes": bytes(new_data),
    }
    return bytes(new_data), report


def clean_pe_infection_copy(
    data: bytes, name: str, out_dir: Path | str
) -> dict[str, Any]:
    """清除 PE 感染型病毒代码并还原宿主，生成可验证副本（永不改原文件）。"""
    cleaned, report = repair_pe_infection_bytes(data)
    if cleaned is None:
        return report
    report.pop("_clean_bytes", None)
    src_name = Path(str(name or "sample.exe"))
    suffix = src_name.suffix or ".exe"
    stem = src_name.stem or "sample"
    out_root = Path(out_dir)
    out_path = _unique_path(out_root, stem, suffix)
    tmp_path = out_path.with_name(f".{out_path.name}.tmp-{os.getpid()}")
    try:
        tmp_path.write_bytes(cleaned)
        os.replace(tmp_path, out_path)
    except Exception as exc:  # noqa: BLE001
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        return {"ok": False, "strategy": "repair-pe-infection",
                "reason": f"写出清毒副本失败: {type(exc).__name__}",
                "reasons": [f"写出清毒副本失败: {type(exc).__name__}"]}
    report.update({
        "output_path": str(out_path),
        "output_size": int(out_path.stat().st_size),
        "output_sha256": _sha256_bytes(cleaned),
        "source_sha256": _sha256_bytes(data),
        "source_unchanged": True,
    })
    if not report.get("ok"):
        report["reasons"] = list(report.get("reasons") or []) + ["清毒副本未通过完整性校验，请丢弃该副本"]
    return report
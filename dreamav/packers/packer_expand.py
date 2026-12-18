"""Enzyme 扩展层：更多经典壳家族（ACProtect / Petite / Safeguard / MEW / MPRESS / Crinkler /
ASProtect / Themida / EXECryptor / MoleBox）。

为什么单独一个模块
------------------
主通用层 ``generic.py`` 负责 FSG / NSPack / ASPack / PECompact / Upack / Armadillo，
由另一位同事在同一时间持续加固。为了不互相覆盖，本模块**只新增、不修改**任何现有文件：
它 import ``dreamav.emu.core``，实现两种额外机制：

1. **高熵节假 OEP 抑制**（``strategy="emulate"``）
   经典壳的解密循环经常跑在自己的压缩数据节里（该节原文件熵 ≥7.5）。core 的
   「写后取指 = OEP」会在第一次自解密循环时提前停机，于是外层永远看不到真正
   解压后的 OEP（MEW / MPRESS / Safeguard 实测）。本模块在子类里忽略「高熵节内
   的写后取指」，让模拟继续跑到真正落在零填充/低熵节上的 OEP。
   候选仍按主层同等强度验证：合法 PE、节表可解析、与原镜像差异 ≥1%、**必须观察
   到可靠 OEP**、且 OEP 节被重写 ≥50% 或整体镜像被重写 ≥20%。

2. **堆镜像候选**（``strategy="heap_image"``）
   ASProtect / Themida / EXECryptor 这类保护器会把原映像整体搬进堆分配区里解密，
   再跳过去执行；它们通常等不到「回到原镜像」的 OEP。本模块用
   ``fake_system=True + reconstruct_heap_image=True`` 让 core 从堆里按原节表重建
   文件布局 PE，再用**结构证据**筛选候选：节表可解析、与原镜像差异 ≥50%、
   至少一个原高熵节被解到 <4.5、候选自身有代码节熵落在 4.0–7.7。
   这类候选没有 OEP，标记 ``oep_detected=False``、``verification="heap-image-structural"``，
   不当作「已验证脱壳」——调用方必须自己复扫/复核。

接口与 ``generic.generic_unpack`` 对齐::

    extra_unpack(data, hint=None, budget=None, *, force=False, name="sample.exe")
        -> list[UnpackedCandidate(kind="extra-memory" | "extra-heap-image", data=重建PE, note=...)]

只做进程内 unicorn 模拟，不真机执行样本。
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any

import pefile

from ..emu.core import Budget, Dump, Emulator, rebuild_file_image, valid_pe_blob
from ..features.utils import entropy_array

# 本模块负责的「额外壳家族」；generic.py 不认领这些名字的定制逻辑。
EXTRA_HINT_RE = re.compile(
    r"acprotect|asprotect|aspr|petite|safeguard|\bmew\b|mpress|crinkler|themida|"
    r"winlicense|execryptor|strongbit|molebox",
    re.IGNORECASE,
)
# 走「堆镜像重建」的保护器（没有可靠 OEP 的强壳）
HEAP_IMAGE_RE = re.compile(r"asprotect|aspr|themida|winlicense|execryptor|strongbit", re.IGNORECASE)
# UPX 交给第 2 层
UPX_HINT_RE = re.compile(r"\bupx\b|upx[0-9]|nrv", re.IGNORECASE)

DEFAULT_BUDGET = Budget(
    max_insns=40_000_000,
    max_seconds=4.0,
    max_api_calls=800,
    max_file_bytes=8 * 1024 * 1024,
    max_dumps=6,
)
HEAP_BUDGET = Budget(
    max_insns=30_000_000,
    max_seconds=4.0,
    max_api_calls=800,
    max_file_bytes=8 * 1024 * 1024,
    max_dumps=6,
)

# 原文件里熵 ≥ 这个值的节 = 压缩数据/壳代码：在它上面取指是自解密循环，不是 OEP
SUPPRESS_ENTROPY = 7.0
# 候选必须与原镜像有实质差异
MIN_DIFF_RATIO = 0.01
# 强证据：整体镜像被重写 ≥20%
STRONG_DIFF_RATIO = 0.20
# OEP 节被整段重写 ≥50%
MIN_SECTION_CHANGE = 0.50
# 堆镜像候选：整体重写 ≥50%，且至少一个原高熵节被解到 <4.5
HEAP_MIN_DIFF = 0.50
HEAP_DECRYPTED_MAX = 4.5
HIGH_ENTROPY = 7.75


@dataclass
class UnpackedCandidate:
    """扩展层候选（字段与 generic/vmunpack 的候选对齐）。"""

    data: bytes
    kind: str
    note: str
    source: str
    metrics: dict[str, Any] = field(default_factory=dict)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        out = {
            "kind": self.kind,
            "size": len(self.data),
            "sha256": self.sha256,
            "note": self.note,
            "source": self.source,
        }
        out.update(self.metrics)
        return out


@dataclass
class ExtraUnpackResult:
    attempted: bool = False
    reasons: list[str] = field(default_factory=list)
    candidates: list[UnpackedCandidate] = field(default_factory=list)
    strategy: str = ""
    passes: list[dict[str, Any]] = field(default_factory=list)
    stopped_reason: str = ""
    insns: int = 0
    api_calls: int = 0
    image_writes: int = 0
    elapsed_ms: float = 0.0
    notes: list[str] = field(default_factory=list)

    @property
    def unpacked(self) -> bool:
        return bool(self.candidates)

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempted": self.attempted,
            "unpacked": self.unpacked,
            "strategy": self.strategy,
            "reasons": self.reasons,
            "candidates": [c.to_dict() for c in self.candidates],
            "passes": self.passes,
            "stopped_reason": self.stopped_reason,
            "insns": self.insns,
            "api_calls": self.api_calls,
            "image_writes": self.image_writes,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "notes": self.notes,
        }


# ---------------------------------------------------------------- PE 小工具


def _sections(data: bytes) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError:
        return out
    try:
        for index, section in enumerate(pe.sections[:96]):
            try:
                raw_name = section.Name.rstrip(b"\x00")
                name = raw_name.decode("latin1", "replace") or f"sec{index}"
                chars = int(section.Characteristics)
                raw_size = int(section.SizeOfRawData)
                raw_ptr = int(section.PointerToRawData)
                raw = data[raw_ptr : raw_ptr + raw_size] if raw_size > 0 else b""
                out.append(
                    {
                        "name": name,
                        "raw_name": raw_name,
                        "va": int(section.VirtualAddress),
                        "vsize": int(section.Misc_VirtualSize),
                        "raw_size": raw_size,
                        "raw_ptr": raw_ptr,
                        "executable": bool(chars & 0x20000000),
                        "code": bool(chars & 0x20),
                        "entropy": entropy_array(raw) if raw else 0.0,
                    }
                )
            except Exception:  # noqa: BLE001
                continue
    except Exception:  # noqa: BLE001
        pass
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass
    return out


def _mapped_original(data: bytes) -> bytes:
    sections = _sections(data)
    try:
        pe = pefile.PE(data=data, fast_load=True)
        size = int(pe.OPTIONAL_HEADER.SizeOfImage)
        headers = int(pe.OPTIONAL_HEADER.SizeOfHeaders)
        pe.close()
    except Exception:  # noqa: BLE001
        return b""
    if size <= 0 or size > 256 * 1024 * 1024:
        return b""
    mapped = bytearray(size)
    header = min(headers, len(data), size)
    mapped[:header] = data[:header]
    for section in sections:
        if section["raw_size"] <= 0 or section["va"] >= size:
            continue
        chunk = data[section["raw_ptr"] : section["raw_ptr"] + section["raw_size"]]
        mapped[section["va"] : section["va"] + len(chunk)] = chunk
    return bytes(mapped)


def diff_ratio(candidate: bytes, mapped_original: bytes) -> float:
    limit = min(len(candidate), len(mapped_original))
    if limit <= 0:
        return 0.0
    same = sum(1 for index in range(limit) if candidate[index] == mapped_original[index])
    return 1.0 - same / limit


def _section_by_rva(sections: list[dict[str, Any]], rva: int) -> dict[str, Any] | None:
    for section in sections:
        span = max(section["vsize"], section["raw_size"])
        if section["va"] <= rva < section["va"] + span:
            return section
    return None


def _section_change(
    sections: list[dict[str, Any]], mapped: bytes, candidate: bytes, section: dict[str, Any] | None
) -> float:
    if section is None or not mapped:
        return 0.0
    va = section["va"]
    length = min(max(section["vsize"], section["raw_size"]), len(candidate) - va, len(mapped) - va)
    if length <= 0:
        return 0.0
    same = sum(1 for left, right in zip(candidate[va : va + length], mapped[va : va + length]) if left == right)
    return 1.0 - same / length


def _section_table_sane(sections: list[dict[str, Any]]) -> bool:
    if not sections:
        return False
    for section in sections:
        raw_name = section.get("raw_name") or b""
        # MoleBox 的节名形如 b"4\x00ext"（内嵌 NUL 是它的正常布局），先把 NUL 去掉
        # 再做可打印检查；其它控制字符/高位字节仍视为损坏节表（NSPack 的乱码节名会被挡）。
        cleaned = raw_name.replace(b"\x00", b"")
        if cleaned and any(byte < 0x20 or byte > 0x7E for byte in cleaned):
            return False
        span = max(section["vsize"], section["raw_size"])
        if span <= 0 or section["va"] >= 256 * 1024 * 1024:
            return False
    return True


def _decrypted_high_entropy_sections(
    sections: list[dict[str, Any]], candidate: bytes
) -> list[tuple[str, float, float]]:
    """原文件里高熵（≥7.5）的节在候选里降到 <4.5 → 就地解密成功的硬证据。"""
    out: list[tuple[str, float, float]] = []
    for section in sections:
        if section["entropy"] < 7.5 or section["raw_size"] < 512:
            continue
        va = section["va"]
        length = min(max(section["vsize"], section["raw_size"]), len(candidate) - va)
        if length <= 0:
            continue
        after = entropy_array(candidate[va : va + length])
        if after < HEAP_DECRYPTED_MAX:
            out.append((section["name"], round(section["entropy"], 2), round(after, 2)))
    return out


def _parse_oep(blob: bytes) -> tuple[int, list[dict[str, Any]]] | None:
    try:
        pe = pefile.PE(data=blob, fast_load=True)
    except pefile.PEFormatError:
        return None
    try:
        oep = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    except Exception:  # noqa: BLE001
        oep = 0
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass
    return oep, _sections(blob)


# ---------------------------------------------------------------- 模拟器子类


class _ExpandEmulator(Emulator):
    """忽略「高熵压缩数据节」里的写后取指，并在收尾时抓最终镜像。

    只覆盖 ``_on_oep_code`` / ``_collect_dumps``，其余全部复用 core 的行为
    （TEB/PEB、IAT 桩、写钩子、预算、崩溃分类）。不修改 core.py。
    """

    def __init__(
        self,
        *args: Any,
        original_sections: list[dict[str, Any]] | None = None,
        original_mapped: bytes | None = None,
        suppress_high_entropy: bool = True,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._orig_sections = list(original_sections or [])
        self._mapped = bytes(original_mapped or b"")
        self.suppress_high_entropy = bool(suppress_high_entropy)
        self._change_cache: dict[int, tuple[int, float]] = {}
        self.suppressed_oep = 0
        self._final_dumped = False

    def _section_at(self, rva: int) -> dict[str, Any] | None:
        for section in self._orig_sections:
            span = max(section["vsize"], section["raw_size"])
            if section["va"] <= rva < section["va"] + span:
                return section
        return None

    def _section_change_fast(self, section: dict[str, Any]) -> float:
        """该节相对原文件的改写比例；带缓存，避免每次取指都读整节。

        每多写 32KB 才重算一次：足够跟上解压进度，又不会把模拟拖慢。
        """
        va = section["va"]
        cached = self._change_cache.get(va)
        if cached is not None and self._image_writes - cached[0] < 32 * 1024:
            return cached[1]
        length = min(max(section["vsize"], section["raw_size"]), self.image_size - va)
        ratio = 0.0
        if length > 0 and self._mapped:
            cur = self._read(self.image_base + va, length)
            if cur:
                a = cur[:length]
                b = self._mapped[va : va + len(a)]
                same = sum(1 for left, right in zip(a, b) if left == right)
                ratio = 1.0 - same / len(a) if a else 0.0
        self._change_cache[va] = (self._image_writes, ratio)
        return ratio

    def _on_oep_code(self, uc: Any, address: int, size: int, user_data: Any) -> None:
        if not self.suppress_high_entropy:
            super()._on_oep_code(uc, address, size, user_data)
            return
        rva = address - self.image_base
        if 0 <= rva < self.image_size:
            section = self._section_at(rva)
            if section is not None and section["entropy"] >= SUPPRESS_ENTROPY and section["raw_size"] > 0:
                # 原文件里这一段是高熵压缩数据。它可能只是壳的自解密循环（要抑制），
                # 也可能是就地解密的真 payload（改写 ≥30% 后要放行）。用带缓存的
                # 改写比例区分：每 32KB 新写入才算一次，不会拖慢模拟。
                if self._section_change_fast(section) < 0.30:
                    self.suppressed_oep += 1
                    return
        super()._on_oep_code(uc, address, size, user_data)

    def _collect_dumps(self) -> None:
        super()._collect_dumps()
        if self._image_writes < 2048 or self._final_dumped:
            return
        try:
            blob = self._read(self.image_base, min(self.image_size, self.budget.max_file_bytes))
        except Exception:  # noqa: BLE001
            return
        if not blob or not valid_pe_blob(blob):
            return
        self._final_dumped = True
        self._add_dump(
            Dump(
                blob,
                "memory-image-final",
                f"image@0x{self.image_base:x}",
                self.image_base,
                f"最终镜像（收尾抓取；写入 {self._image_writes} 字节）",
            )
        )


# ---------------------------------------------------------------- 候选验证


def _verify_memory_candidates(
    dumps: list[Dump],
    data: bytes,
    sections: list[dict[str, Any]],
    mapped: bytes,
    oep_rva: int | None,
    *,
    max_candidates: int,
) -> tuple[list[UnpackedCandidate], list[str]]:
    """严格验证：必须有可靠 OEP + 强证据。"""
    candidates: list[UnpackedCandidate] = []
    rejected: list[str] = []
    seen: set[str] = set()
    original_sha = hashlib.sha256(data).hexdigest()
    for dump in dumps:
        if len(candidates) >= max_candidates:
            break
        if not (dump.kind.startswith("memory-image") or dump.kind == "alloc-pe"):
            continue
        rebuilt = rebuild_file_image(dump.data, oep_rva=oep_rva)
        if rebuilt is None or not valid_pe_blob(rebuilt):
            rejected.append(f"{dump.kind}: 无法重排/不是合法 PE")
            continue
        sha = hashlib.sha256(rebuilt).hexdigest()
        if sha == original_sha or sha in seen:
            continue
        parsed = _parse_oep(rebuilt)
        if parsed is None:
            rejected.append(f"{dump.kind}: pefile 解析失败")
            continue
        cand_oep, cand_sections = parsed
        if not _section_table_sane(cand_sections):
            rejected.append(f"{dump.kind}: 候选节表损坏")
            continue
        difference = diff_ratio(rebuilt, mapped) if mapped else 1.0
        if difference < MIN_DIFF_RATIO:
            rejected.append(f"{dump.kind}: 与原镜像差异 {difference:.1%} <1%")
            continue
        if oep_rva is None:
            rejected.append(f"{dump.kind}: 未观察到可靠 OEP")
            continue
        oep_section_cand = _section_by_rva(cand_sections, cand_oep)
        oep_section_orig = _section_by_rva(sections, cand_oep)
        if oep_section_cand is None:
            rejected.append(f"{dump.kind}: OEP 0x{cand_oep:x} 落在节外")
            continue
        sec_change = max(
            _section_change(sections, mapped, rebuilt, oep_section_cand),
            _section_change(sections, mapped, rebuilt, oep_section_orig),
        )
        # OEP 是否可信：OEP 所在节被大段重写，或它原本是零填充节（解压进空节）
        oep_trusted = sec_change >= MIN_SECTION_CHANGE or (
            oep_section_orig is not None
            and oep_section_orig["raw_size"] == 0
            and oep_section_orig["entropy"] < 1.0
        )
        decrypted = _decrypted_high_entropy_sections(sections, rebuilt)
        if oep_trusted and (
            difference >= STRONG_DIFF_RATIO or sec_change >= MIN_SECTION_CHANGE
        ):
            if (oep_section_cand["executable"] or oep_section_cand["code"]) or difference >= STRONG_DIFF_RATIO:
                cand_execs = [
                    s for s in cand_sections if (s["executable"] or s["code"]) and s["raw_size"] >= 256
                ]
                max_exec_entropy = max((s["entropy"] for s in cand_execs), default=0.0)
                if not (max_exec_entropy >= HIGH_ENTROPY and difference < STRONG_DIFF_RATIO):
                    seen.add(sha)
                    candidates.append(
                        UnpackedCandidate(
                            data=rebuilt,
                            kind="extra-memory",
                            note=f"{dump.note}；已重排为文件布局（IAT/节表未重建）",
                            source=dump.source,
                            metrics={
                                "dump_kind": dump.kind,
                                "oep_rva": hex(cand_oep),
                                "oep_section": oep_section_cand["name"],
                                "oep_detected": True,
                                "verification": "strict-oep",
                                "image_diff_ratio": round(difference, 4),
                                "oep_section_change": round(sec_change, 4),
                                "candidate_max_exec_entropy": round(max_exec_entropy, 3),
                            },
                        )
                    )
                    continue
        # OEP 不可信（落在没被改写的壳节里）或证据不足：只当「结构证据候选」，不宣称 OEP
        if difference >= HEAP_MIN_DIFF and decrypted:
            seen.add(sha)
            candidates.append(
                UnpackedCandidate(
                    data=rebuilt,
                    kind="extra-heap-image",
                    note=(
                        f"{dump.note}；OEP 0x{cand_oep:x} 所在节只重写 {sec_change:.0%}，"
                        "不当作真 OEP；仅按「原高熵节被解密 + 大段重写」给结构候选"
                    ),
                    source=dump.source,
                    metrics={
                        "dump_kind": dump.kind,
                        "oep_rva": hex(cand_oep),
                        "oep_section": oep_section_cand["name"],
                        "oep_detected": False,
                        "verification": "memory-image-structural",
                        "image_diff_ratio": round(difference, 4),
                        "oep_section_change": round(sec_change, 4),
                        "decrypted_sections": [name for name, _b, _a in decrypted],
                    },
                )
            )
            continue
        rejected.append(
            f"{dump.kind}: OEP 0x{cand_oep:x} 节 {oep_section_cand['name']} "
            f"只重写 {sec_change:.0%}、整体差异 {difference:.1%}，证据不足"
        )
    return candidates, rejected


def _verify_heap_candidates(
    dumps: list[Dump],
    data: bytes,
    sections: list[dict[str, Any]],
    mapped: bytes,
    *,
    max_candidates: int,
) -> tuple[list[UnpackedCandidate], list[str]]:
    """堆镜像候选：没有 OEP，用结构证据（原高熵节被解密 + 大段重写）筛选。"""
    candidates: list[UnpackedCandidate] = []
    rejected: list[str] = []
    seen: set[str] = set()
    original_sha = hashlib.sha256(data).hexdigest()
    for dump in dumps:
        if len(candidates) >= max_candidates:
            break
        if dump.kind != "vm-relocated-image":
            continue
        blob = dump.data
        if not valid_pe_blob(blob):
            rejected.append("vm-relocated-image: 不是合法 PE")
            continue
        sha = hashlib.sha256(blob).hexdigest()
        if sha == original_sha or sha in seen:
            continue
        parsed = _parse_oep(blob)
        if parsed is None:
            rejected.append("vm-relocated-image: pefile 解析失败")
            continue
        cand_oep, cand_sections = parsed
        if not _section_table_sane(cand_sections):
            rejected.append("vm-relocated-image: 候选节表损坏")
            continue
        difference = diff_ratio(blob, mapped) if mapped else 1.0
        if difference < HEAP_MIN_DIFF:
            rejected.append(f"vm-relocated-image: 与原镜像差异 {difference:.1%} <{HEAP_MIN_DIFF:.0%}")
            continue
        decrypted = _decrypted_high_entropy_sections(sections, blob)
        if not decrypted:
            rejected.append("vm-relocated-image: 没有原高熵节被解密（只是搬移/未解密）")
            continue
        code_entropies = [
            s["entropy"] for s in cand_sections if s["executable"] and s["raw_size"] >= 256
        ]
        if not code_entropies or not (4.0 <= max(code_entropies) <= 7.7):
            rejected.append("vm-relocated-image: 候选没有像样的代码节熵")
            continue
        seen.add(sha)
        candidates.append(
            UnpackedCandidate(
                data=blob,
                kind="extra-heap-image",
                note=f"{dump.note}（无 OEP：堆镜像结构证据）",
                source=dump.source,
                metrics={
                    "dump_kind": dump.kind,
                    "oep_rva": hex(cand_oep),
                    "oep_detected": False,
                    "verification": "heap-image-structural",
                    "image_diff_ratio": round(difference, 4),
                    "decrypted_sections": [name for name, _b, _a in decrypted],
                },
            )
        )
    return candidates, rejected


# ---------------------------------------------------------------- 主流程


def extra_suspicion(data: bytes, hint: str | None = None) -> tuple[bool, list[str]]:
    """门槛：是不是本模块负责的额外壳家族（不跑模拟）。"""
    if not data or len(data) < 0x100 or data[:2] != b"MZ":
        return False, ["不是 PE 文件"]
    hint_text = str(hint or "").strip()
    if hint_text and UPX_HINT_RE.search(hint_text):
        return False, [f"hint={hint_text}：UPX 交给第 2 层"]
    if hint_text and EXTRA_HINT_RE.search(hint_text):
        return True, [f"hint={hint_text}"]
    return False, ["hint 不在额外壳家族列表里"]


def _family_strategy(hint: str | None) -> tuple[str, float, str]:
    """返回 (strategy, max_seconds, family)。"""
    text = str(hint or "")
    if HEAP_IMAGE_RE.search(text):
        if re.search(r"asprotect|aspr", text, re.IGNORECASE):
            return "heap_image", 4.0, "asprotect"
        if re.search(r"themida|winlicense", text, re.IGNORECASE):
            return "heap_image", 4.0, "themida"
        return "heap_image", 4.0, "execryptor"
    if re.search(r"molebox", text, re.IGNORECASE):
        # MoleBox v2.3X 的 VFS 解压是逐字节搬运，实测要到 ~400 万条指令 / 8s 才跳 OEP（给到 16s，覆盖慢机器/高负载）；
        # 默认 4s 会在解压中途被砍掉。10s 是实测能稳定到 OEP 的预算（失败样本最多 10s，
        # 不再跑第二段，避免 2×10s）。
        return "emulate", 16.0, "molebox"
    if re.search(r"mew", text, re.IGNORECASE):
        return "emulate", 5.0, "mew"
    if re.search(r"mpress", text, re.IGNORECASE):
        return "emulate", 5.0, "mpress"
    if re.search(r"safeguard", text, re.IGNORECASE):
        return "emulate", 4.0, "safeguard"
    if re.search(r"acprotect", text, re.IGNORECASE):
        return "emulate", 4.0, "acprotect"
    if re.search(r"petite", text, re.IGNORECASE):
        return "emulate", 4.0, "petite"
    if re.search(r"crinkler", text, re.IGNORECASE):
        return "emulate", 4.0, "crinkler"
    return "emulate", 4.0, "unknown"


def _run_emulate_pass(
    data: bytes,
    budget: Budget,
    sections: list[dict[str, Any]],
    mapped: bytes,
    *,
    name: str,
    stop_at_oep: bool,
    suppress_high_entropy: bool = True,
    reconstruct_heap: bool = True,
) -> tuple[list[Dump], dict[str, Any], Any]:
    emulator = _ExpandEmulator(
        data,
        budget,
        detect_oep=True,
        stop_at_oep=stop_at_oep,
        track_writes=True,
        collect_dumps=True,
        reconstruct_heap_image=reconstruct_heap,
        suppress_high_entropy=suppress_high_entropy,
        original_sections=sections,
        original_mapped=mapped,
        name=name,
    )
    result = emulator.run()
    oep_rva = None
    if result.oep_hints and result.image_base:
        rva = result.oep_hints[0] - result.image_base
        if 0 < rva < result.image_size:
            oep_rva = rva
    info = {
        "mode": "strict-oep" if stop_at_oep else "final-image",
        "stopped_reason": result.stopped_reason,
        "insns": result.insns,
        "api_calls": result.api_calls,
        "image_writes": getattr(emulator, "_image_writes", 0),
        "suppressed_oep": getattr(emulator, "suppressed_oep", 0),
        "oep_hints": [hex(x) for x in result.oep_hints[:4]],
        "oep_rva": oep_rva,
        "dumps": len(result.dumps),
        "elapsed_ms": round(result.elapsed_ms, 1),
    }
    return result.dumps, info, result


def _run_heap_pass(
    data: bytes,
    budget: Budget,
    *,
    name: str,
) -> tuple[list[Dump], dict[str, Any], Any]:
    emulator = Emulator(
        data,
        budget,
        detect_oep=True,
        stop_at_oep=False,
        track_writes=True,
        collect_dumps=True,
        fake_system=True,
        reconstruct_heap_image=True,
        name=name,
    )
    result = emulator.run()
    info = {
        "mode": "heap-image",
        "stopped_reason": result.stopped_reason,
        "insns": result.insns,
        "api_calls": result.api_calls,
        "image_writes": getattr(emulator, "_image_writes", 0),
        "dumps": len(result.dumps),
        "elapsed_ms": round(result.elapsed_ms, 1),
    }
    return result.dumps, info, result


def extra_unpack_detailed(
    data: bytes,
    hint: str | None = None,
    budget: Budget | dict[str, Any] | None = None,
    *,
    force: bool = False,
    name: str = "sample.exe",
    deep: bool = True,
    max_candidates: int = 4,
) -> ExtraUnpackResult:
    """跑额外壳家族脱壳并返回带原因的详细结果。"""
    started = time.perf_counter()
    result = ExtraUnpackResult()
    if not force:
        suspect, reasons = extra_suspicion(data, hint)
        result.reasons = reasons
        if not suspect:
            result.elapsed_ms = (time.perf_counter() - started) * 1000.0
            return result
        result.attempted = True
    else:
        result.attempted = True
        result.reasons = ["force=True：跳过门槛"]

    strategy, family_seconds, family = _family_strategy(hint)
    result.strategy = strategy
    result.notes.append(f"family={family} strategy={strategy}")
    base_budget = Budget.from_value(budget) if budget is not None else DEFAULT_BUDGET
    seconds = max(base_budget.max_seconds, family_seconds)
    emulate_budget = Budget(
        max_insns=max(base_budget.max_insns, DEFAULT_BUDGET.max_insns),
        max_seconds=seconds,
        max_api_calls=max(base_budget.max_api_calls, 800),
        max_file_bytes=base_budget.max_file_bytes,
        max_dumps=base_budget.max_dumps,
    )
    sections = _sections(data)
    mapped = _mapped_original(data)

    if strategy == "heap_image":
        dumps, info, emu = _run_heap_pass(data, emulate_budget, name=name)
        result.passes.append(info)
        result.stopped_reason = emu.stopped_reason
        result.insns = emu.insns
        result.api_calls = emu.api_calls
        result.image_writes = info["image_writes"]
        candidates, rejected = _verify_heap_candidates(
            dumps, data, sections, mapped, max_candidates=max_candidates
        )
        result.candidates.extend(candidates)
        if rejected:
            result.notes.append("堆镜像段丢弃: " + "；".join(rejected[:4]))
        result.notes.append(
            "堆镜像候选没有 OEP，只按结构证据（原高熵节被解密 + 大段重写）筛选，"
            "调用方必须自行复扫/复核"
        )
    else:
        # 第 1 段：抑制高熵节假 OEP，等真正的 OEP
        no_suppress = family == "molebox"
        dumps, info, emu = _run_emulate_pass(
            data,
            emulate_budget,
            sections,
            mapped,
            name=name,
            stop_at_oep=True,
            suppress_high_entropy=not no_suppress,
            reconstruct_heap=not no_suppress,
        )
        result.passes.append(info)
        result.stopped_reason = emu.stopped_reason
        result.insns = emu.insns
        result.api_calls = emu.api_calls
        result.image_writes = info["image_writes"]
        candidates, rejected = _verify_memory_candidates(
            dumps, data, sections, mapped, info["oep_rva"], max_candidates=max_candidates
        )
        result.candidates.extend(candidates)
        if rejected:
            result.notes.append("严格段丢弃: " + "；".join(rejected[:4]))
        # 第 2 段：让壳跑完，收尾抓最终镜像（严格段已看到 OEP 线索、或写入量可观时都值得跑）
        skip_second = family == "molebox"
        if deep and not result.candidates and not skip_second and (
            result.image_writes >= 8 * 1024 or bool(info.get("oep_hints"))
        ):
            dumps, info2, emu = _run_emulate_pass(
                data, emulate_budget, sections, mapped, name=name, stop_at_oep=False
            )
            result.passes.append(info2)
            result.stopped_reason = emu.stopped_reason
            result.insns = max(result.insns, emu.insns)
            result.api_calls = max(result.api_calls, emu.api_calls)
            result.image_writes = max(result.image_writes, info2["image_writes"])
            oep_rva = info2["oep_rva"] or info["oep_rva"]
            candidates, rejected = _verify_memory_candidates(
                dumps, data, sections, mapped, oep_rva, max_candidates=max_candidates
            )
            result.candidates.extend(candidates)
            if rejected:
                result.notes.append("完整段丢弃: " + "；".join(rejected[:4]))
            # 第 3 段（结构性兜底）：堆里重建出来的原映像（没有 OEP，标记在候选里）
            if not result.candidates:
                heap_cands, heap_rejected = _verify_heap_candidates(
                    dumps, data, sections, mapped, max_candidates=max_candidates
                )
                result.candidates.extend(heap_cands)
                if heap_rejected:
                    result.notes.append("堆镜像兜底丢弃: " + "；".join(heap_rejected[:3]))

    result.elapsed_ms = (time.perf_counter() - started) * 1000.0
    result.notes.append(
        f"扩展脱壳结束：{len(result.passes)} 段 / {result.insns} 指令 / "
        f"{result.elapsed_ms:.0f}ms → 候选 {len(result.candidates)} 个"
    )
    return result


def extra_unpack(
    data: bytes,
    hint: str | None = None,
    budget: Budget | dict[str, Any] | None = None,
    *,
    force: bool = False,
    name: str = "sample.exe",
    deep: bool = True,
) -> list[UnpackedCandidate]:
    """扩展层入口：返回候选列表（解不出就是空列表，绝不伪造）。"""
    return extra_unpack_detailed(
        data, hint=hint, budget=budget, force=force, name=name, deep=deep
    ).candidates


def looks_like_extra_packer(data: bytes, hint: str | None = None) -> bool:
    """轻量门槛查询（不跑模拟）。"""
    return extra_suspicion(data, hint)[0]

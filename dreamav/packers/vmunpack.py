"""Enzyme 第 3 层：VM / 强壳的内存脱壳（基于 unicorn 指令级模拟）。

与第 2 层（UPX 官方 ``-d``）的区别
----------------------------------
- 第 2 层只认识 UPX 及其兼容变体，靠外部工具；
- 第 3 层跑样本入口点的指令（进程内模拟），等壳把原始代码解到内存里、
  发生 **写后执行（write→execute）** 时，把内存镜像抓出来。

**门槛**：不是每个文件都值得模拟。只有「疑似 VM/强壳」才触发：壳名 hint、
VMProtect/Themida/Enigma 等节区名、入口点 PEiD 强壳签名、或可执行节区熵
≥ 7.2。普通未加壳样本、UPX（交给第 2 层）都不会进模拟器。

能力边界
--------
- 解出来的是**运行期内存镜像**（会重排成文件布局方便递归扫描），不是原始
  安装包里的文件；IAT/节表不会重建，壳搬家过的节区保持在内存里的位置；
- VMProtect/Themida 这类把代码虚拟化的壳，模拟器很可能在到达 OEP 前就
  崩溃/超预算；此时如实返回空候选 + `stopped_reason`，不伪造成功；
- 调用方（Enzyme 主引擎）只需消费 :func:`vm_unpack` 返回的候选列表；
  这里**不修改** enzyme.py。
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any

import pefile

from ..emu.core import Budget, Emulator, rebuild_file_image, valid_pe_blob
from ..features.pe_features import PACKER_SECTION_HINTS
from ..features.utils import entropy_array

# 只有这些「强壳」才值得开模拟器；UPX 走第 2 层，不进这里。
SUSPECT_HINT_RE = re.compile(
    r"vmprotect|vmp|themida|winlicense|enigma|obsidium|pelock|mpress|asprotect|aspr|"
    r"aspack|armadillo|pecompact|nspack|fsg1?\.?33|fsg|petite|kkrunchy|molebox|thinstall|"
    r"winupack|upack|packman|yoda|svkp|sdprotector|protector|packed|packer|加壳|壳",
    re.IGNORECASE,
)
UPX_HINT_RE = re.compile(r"\bupx\b|upx[0-9]|nrv|lzma", re.IGNORECASE)
STRONG_SECTION_RE = re.compile(
    r"^\.?(vmp\d?|themida|winlice|enigma\d?|obsidium|pelock|mpress\d?|aspack|"
    r"asprotect|aspr|petite|nsp\d?|nspack|fsg|kkrunchy|molebox|thinstall|"
    r"winupac|winupack|upack|packman|yoda|svkp|packed|\.?ndata)",
    re.IGNORECASE,
)

DEFAULT_BUDGET = Budget(
    max_insns=6_000_000,
    max_seconds=2.5,
    max_api_calls=800,
    max_file_bytes=8 * 1024 * 1024,
    max_dumps=4,
)

# VM 系壳（虚拟化/代码变形）走「假系统环境 + 堆镜像重建」路径
VM_FAMILY_RE = re.compile(
    r"vmprotect|vmp|themida|winlicense|enigma|obsidium|pelock|molebox|thinstall",
    re.IGNORECASE,
)


@dataclass
class UnpackedCandidate:
    """第 3 层解出来的候选载荷。字段与 enzyme.UnpackCandidate 对齐（不含 depth）。"""

    data: bytes
    kind: str
    note: str
    source: str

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
        }


@dataclass
class VmUnpackResult:
    """带原因的详细结果；`candidates` 是 :func:`vm_unpack` 的返回值。"""

    attempted: bool = False
    reasons: list[str] = field(default_factory=list)
    candidates: list[UnpackedCandidate] = field(default_factory=list)
    stopped_reason: str = ""
    arch: str = ""
    insns: int = 0
    api_calls: int = 0
    elapsed_ms: float = 0.0
    notes: list[str] = field(default_factory=list)
    api_names: list[str] = field(default_factory=list)
    image_writes: int = 0
    write_tracking: bool = False
    virtualized: bool = False
    no_native_candidate: bool = False
    behavior: dict[str, Any] = field(default_factory=dict)

    @property
    def unpacked(self) -> bool:
        return bool(self.candidates)

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempted": self.attempted,
            "unpacked": self.unpacked,
            "virtualized": self.virtualized,
            "no_native_candidate": self.no_native_candidate,
            "reasons": self.reasons,
            "candidates": [c.to_dict() for c in self.candidates],
            "stopped_reason": self.stopped_reason,
            "arch": self.arch,
            "insns": self.insns,
            "api_calls": self.api_calls,
            "api_names": self.api_names,
            "image_writes": self.image_writes,
            "write_tracking": self.write_tracking,
            "behavior": self.behavior,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "notes": self.notes,
        }


_PEID = None


def _peid_matcher():
    """惰性加载 PEiD 壳签名（只保留壳/保护器名字，过滤编译器指纹）。"""
    global _PEID
    if _PEID is None:
        try:
            from .peid import PACKER_NAME_PATTERN, PeidMatcher

            _PEID = PeidMatcher(name_filter=PACKER_NAME_PATTERN)
        except Exception:
            _PEID = False
    return _PEID or None


def _section_entropies(pe: pefile.PE) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for section in pe.sections:
        try:
            raw = section.get_data()
            name = section.Name.rstrip(b"\x00").decode("latin1", "replace")
            chars = int(section.Characteristics)
            out.append(
                {
                    "name": name,
                    "entropy": entropy_array(raw) if raw else 0.0,
                    "size": len(raw),
                    "executable": bool(chars & 0x20000000),
                    "writable": bool(chars & 0x80000000),
                }
            )
        except Exception:
            continue
    return out


def vm_suspicion(data: bytes, hint: str | None = None) -> tuple[bool, list[str]]:
    """判断是否值得开指令级模拟。返回 (是否可疑, 原因列表)。"""
    reasons: list[str] = []
    if not data or len(data) < 0x100 or data[:2] != b"MZ":
        return False, ["不是 PE 文件"]
    hint_text = str(hint or "").strip()
    if hint_text and UPX_HINT_RE.search(hint_text):
        return False, [f"hint={hint_text}：UPX 交给第 2 层，不进模拟器"]
    if hint_text and SUSPECT_HINT_RE.search(hint_text):
        reasons.append(f"hint={hint_text}")

    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError:
        return False, ["PE 解析失败"]
    sections = _section_entropies(pe)
    names = [s["name"] for s in sections]
    hints = [name for name in names if any(h in name.lower().encode() for h in PACKER_SECTION_HINTS)]
    strong = [name for name in names if STRONG_SECTION_RE.match(name)]
    if strong:
        reasons.append("强壳节区名: " + ", ".join(strong[:4]))
    elif hints:
        reasons.append("加壳节区名: " + ", ".join(hints[:4]))
    executable_high = [s for s in sections if s["executable"] and s["entropy"] >= 7.2 and s["size"] >= 256]
    if executable_high:
        reasons.append(
            "可执行节区高熵: "
            + ", ".join(f"{s['name']}={s['entropy']:.2f}" for s in executable_high[:3])
        )
    elif sections and max((s["entropy"] for s in sections), default=0.0) >= 7.5:
        reasons.append(f"节区最高熵 {max(s['entropy'] for s in sections):.2f}")

    # 入口点 PEiD 签名（只对强壳名感兴趣；UPX 已在下面单独排除）
    hits: list[str] = []
    try:
        from .peid import entry_point_offset

        matcher = _peid_matcher()
        ep = entry_point_offset(data)
        if matcher is not None and ep is not None:
            hits = [h.name for h in matcher.match_at(data, ep)]
            strong_hits = [name for name in hits if SUSPECT_HINT_RE.search(name) and "upx" not in name.lower()]
            if strong_hits:
                reasons.append("入口点签名: " + ", ".join(strong_hits[:3]))
    except Exception:
        pass

    # 纯 UPX：第 2 层有官方 -d，不值得再烧 2.5 秒模拟
    upx_only = bool(hints) and not strong and all(
        any(token in name.lower() for token in ("upx", "nrv", "lzma")) for name in hints
    )
    if upx_only and (not hits or all("upx" in name.lower() for name in hits)):
        return False, ["UPX 节区/签名：交给第 2 层，不进模拟器"]
    if not strong and hits and all("upx" in name.lower() for name in hits) and not any(
        r.startswith("hint=") for r in reasons
    ):
        return False, ["UPX 入口签名：交给第 2 层，不进模拟器"]

    return bool(reasons), reasons or ["无 VM/强壳迹象"]


def _is_vm_family(hint: str | None, reasons: list[str]) -> bool:
    """hint / 门槛原因里是否出现 VM 系壳（决定是否启用假系统环境）。"""
    text = " ".join([str(hint or "")] + [str(reason) for reason in (reasons or [])])
    return bool(VM_FAMILY_RE.search(text))


def _behavior_summary(events) -> dict[str, Any]:
    """把 AV 行为事件折叠成可读的通用摘要（完全虚拟化样本的唯一产出）。"""
    summary: dict[str, Any] = {
        "dialogs": [], "mutexes": [], "network": [], "files": [], "registry": [],
        "privilege": [], "modules": [], "antidebug": [],
    }
    for event in events:
        kind = str(event.get("type", ""))
        detail = str(event.get("detail", ""))[:300]
        if kind == "dialog":
            summary["dialogs"].append(detail)
        elif kind == "mutex":
            summary["mutexes"].append(detail)
        elif kind in ("network", "url", "dns"):
            summary["network"].append(detail)
        elif kind == "file":
            summary["files"].append(detail)
        elif kind in ("registry", "service"):
            summary["registry"].append(detail)
        elif kind == "privilege":
            summary["privilege"].append(detail)
        elif kind == "module":
            summary["modules"].append(detail)
        elif kind == "antidebug":
            summary["antidebug"].append(detail)
    for key, values in summary.items():
        seen: list[str] = []
        for value in values:
            if value and value not in seen:
                seen.append(value)
        summary[key] = seen[:20]
    return summary


def _candidate_is_meaningful(original: bytes, candidate: UnpackedCandidate) -> bool:
    """过滤「解出来还是原加壳镜像」的假 OEP 候选（通用质量门槛）。

    `memory-image` 候选来自 write→execute 处抓的内存镜像；自修改壳可能只改
    几十字节就触发误报。这里把它和原始文件的内存布局逐字节比较，要求至少
    有 2% 变化；vm-memory（堆重定位重建）由 core 的熵/变化率门槛把关。
    """
    if candidate.kind not in ("memory-image", "memory-image-partial"):
        return True
    threshold = 0.02 if candidate.kind == "memory-image" else 0.05
    try:
        original_pe = pefile.PE(data=original, fast_load=True)
        candidate_pe = pefile.PE(data=candidate.data, fast_load=True)
        try:
            size = min(int(original_pe.OPTIONAL_HEADER.SizeOfImage), len(candidate.data))
            mapped = bytearray(size)
            header_len = min(int(original_pe.OPTIONAL_HEADER.SizeOfHeaders), len(original))
            mapped[:header_len] = original[:header_len]
            for section in original_pe.sections:
                raw = section.get_data()
                start = int(section.VirtualAddress)
                mapped[start : start + len(raw)] = raw
            compared = changed = 0
            step = max(1, size // 200000)
            for index in range(0, size, step):
                left = mapped[index]
                right = candidate.data[index]
                compared += 1
                if left != right:
                    changed += 1
            return compared > 0 and changed / compared >= threshold
        finally:
            original_pe.close()
            candidate_pe.close()
    except Exception:
        return True


def _candidate_from_dump(dump, oep_rva: int | None) -> UnpackedCandidate | None:
    """把一个 dump 转成候选载荷：内存镜像重排成文件布局，提升递归扫描价值。"""
    blob = dump.data
    kind = dump.kind
    note = dump.note
    if kind == "vm-relocated-image":
        # 已经是按原节表重建好的文件布局 PE，不要再重排一次
        if not valid_pe_blob(blob):
            return None
        return UnpackedCandidate(data=blob, kind="vm-memory", note=note, source=dump.source)
    if kind.startswith("memory-image") or kind == "alloc-pe":
        rebuilt = rebuild_file_image(blob, oep_rva=oep_rva)
        if rebuilt is not None:
            if not valid_pe_blob(rebuilt):
                return None
            blob = rebuilt
            note = (
                f"{note}；已重排为文件布局（FileAlignment=SectionAlignment，"
                "IAT/节表未重建），EP 已修正为 OEP" if oep_rva else f"{note}；已重排为文件布局"
            )
            if kind == "memory-image-partial":
                kind = "memory-image-partial"
            else:
                kind = "memory-image"
        else:
            if not valid_pe_blob(blob):
                return None
    elif kind == "file-write":
        if not valid_pe_blob(blob):
            return None
    else:
        return None
    if len(blob) < 512:
        return None
    return UnpackedCandidate(data=blob, kind=kind, note=note, source=dump.source)


def vm_unpack_detailed(
    data: bytes,
    hint: str | None = None,
    budget: Budget | dict[str, Any] | None = None,
    *,
    force: bool = False,
    name: str = "sample.exe",
    max_candidates: int = 4,
) -> VmUnpackResult:
    """跑第 3 层并返回带原因的详细结果（供测试/报告用）。"""
    started = time.perf_counter()
    result = VmUnpackResult()
    if not force:
        suspect, reasons = vm_suspicion(data, hint)
        result.reasons = reasons
        if not suspect:
            result.elapsed_ms = (time.perf_counter() - started) * 1000.0
            return result
        result.attempted = True
    else:
        result.attempted = True
        result.reasons = ["force=True：跳过可疑度门槛"]

    vm_family = _is_vm_family(hint, result.reasons)
    base_budget = Budget.from_value(budget) if budget is not None else DEFAULT_BUDGET
    if vm_family:
        # VM 系壳需要更长的指令预算（实测 x86 VMProtect 1.70 约 5.5–7M 条），
        # 但不加写/取指钩子时 7M 只需 ~0.3–1s；预算仍受 max_seconds 约束。
        base_budget = Budget(
            max_insns=max(base_budget.max_insns, 12_000_000),
            max_seconds=max(base_budget.max_seconds, 2.5),
            max_api_calls=max(base_budget.max_api_calls, 800),
            max_file_bytes=base_budget.max_file_bytes,
            max_dumps=base_budget.max_dumps,
        )
        emulator = Emulator(
            data,
            base_budget,
            detect_oep=False,
            stop_at_oep=False,
            track_writes=False,
            collect_dumps=True,
            fake_system=True,
            reconstruct_heap_image=True,
            recover_faults=True,
            name=name,
        )
    else:
        emulator = Emulator(
            data,
            base_budget,
            detect_oep=True,
            stop_at_oep=True,
            track_writes=True,
            collect_dumps=True,
            oep_min_writes=None,
            name=name,
        )
    emu = emulator.run()
    result.stopped_reason = emu.stopped_reason
    result.arch = emu.arch
    result.insns = emu.insns
    result.api_calls = emu.api_calls
    result.api_names = emu.api_names[:30]
    result.image_writes = emu.image_writes
    result.write_tracking = emu.write_tracking
    result.behavior = _behavior_summary(emu.behavior_events)
    result.notes.extend(emu.notes)
    if vm_family:
        result.notes.append(
            f"VM 路径：假 kernel32 + PEB Ldr；原生代码执行 {emu.api_calls} 次 API，"
            f"候选来自堆中重定位镜像重建"
        )
    oep_rva = None
    if emu.oep_hints and emu.image_base:
        oep_rva = emu.oep_hints[0] - emu.image_base
        if not (0 < oep_rva < emu.image_size):
            oep_rva = None
    seen: set[str] = set()
    for dump in emu.dumps:
        if len(result.candidates) >= max_candidates:
            break
        candidate = _candidate_from_dump(
            dump,
            oep_rva=oep_rva if dump.kind.startswith("memory-image") else None,
        )
        if candidate is None or candidate.sha256 in seen:
            continue
        if candidate.sha256 == hashlib.sha256(data).hexdigest():
            continue
        if not _candidate_is_meaningful(data, candidate):
            result.notes.append(f"丢弃低置信候选 {candidate.kind}（与原加壳镜像几乎相同）")
            continue
        seen.add(candidate.sha256)
        result.candidates.append(candidate)
    if vm_family and not result.candidates and emu.insns >= 1_000_000:
        result.no_native_candidate = True
        result.notes.append(
            "未找到 native 候选：可能是完全虚拟化（VM 字节码）或加载器失败；"
            "本路径未追写，无法只凭 image_writes=0 断言"
        )
    result.elapsed_ms = (time.perf_counter() - started) * 1000.0
    result.notes.append(
        f"模拟结束: {emu.stopped_reason}（{emu.insns} 指令 / {emu.api_calls} API / "
        f"{emu.elapsed_ms:.0f}ms），候选 {len(result.candidates)} 个"
    )
    return result


def vm_unpack(
    data: bytes,
    hint: str | None = None,
    budget: Budget | dict[str, Any] | None = None,
    *,
    force: bool = False,
    name: str = "sample.exe",
) -> list[UnpackedCandidate]:
    """Enzyme 第 3 层入口：返回解出的候选载荷（解不出就是空列表）。

    只有「疑似 VM/强壳」才会真正模拟；`force=True` 仅供测试/人工复跑。
    """
    return vm_unpack_detailed(data, hint=hint, budget=budget, force=force, name=name).candidates


def looks_like_strong_packer(data: bytes, hint: str | None = None) -> bool:
    """轻量门槛查询（不跑模拟），供主引擎决定要不要调用第 3 层。"""
    return vm_suspicion(data, hint)[0]

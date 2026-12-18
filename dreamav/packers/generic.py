"""Enzyme 通用内存脱壳层：非 VM 的经典壳（FSG / NSPack / ASPack / PECompact / Upack / Armadillo）。

与第 3 层（``vmunpack``，VM/强壳）的分工
----------------------------------------
- ``vmunpack`` 面向「代码被虚拟化/搬进堆再执行」的壳（VMProtect/Themida），
  路径是假系统环境 + 堆镜像重建；
- 本模块面向「把原映像解压到内存 → 跳 OEP」的**经典壳**：FSG 2.0、NSPack、
  ASPack、PECompact、Upack、Armadillo(CopyMem) 等。它们的共同行为是：
  入口 stub 逐段解密/解压原节区 → 写进镜像或新分配区 → 跳过去执行。
  模拟器只需要在「写过的页上取指」时把镜像抓出来，再按原节表排成文件布局。

做法（不改 ``enzyme.py`` / ``engine.py``）
-----------------------------------------
1. 复用 :class:`dreamav.emu.core.Emulator`，但用比默认大得多的指令/时间预算；
2. 两段式执行：
   - **严格 OEP 段**：``stop_at_oep=True``，写后取指即停，候选最干净；
   - **完整段**：严格段没抓到东西时，让壳跑完（``stop_at_oep=False``），
     收尾时由子类强制抓「最终镜像」+ 扫描脏分配区里的完整 PE；
3. 候选过滤（防「假解包」）：必须是合法 PE、和原文件映射后的镜像至少差
   :data:`MIN_DIFF_RATIO` 的字节、解包目标节的内容必须真的变过
   （就地解密是熵下降、零填充节解压是熵上升），否则丢弃并如实记原因。
   压缩壳本来就是高熵，这一点能挡住「什么都没做就把原文件当候选」的假成功。
4. 只做**进程内指令级模拟**，绝不真机执行样本。

接口与 ``vmunpack`` 对齐::

    generic_unpack(data, hint=None, budget=None, *, force=False, name="sample.exe")
        -> list[UnpackedCandidate(kind="generic-memory", data=重建PE, note=...)]

调用方（Enzyme 主引擎）只需消费返回的候选列表；本模块不修改任何主引擎代码。
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any

import pefile

from ..emu.core import (
    HEAP_ARENA_SIZE,
    STACK_SIZE,
    Budget,
    Dump,
    Emulator,
    rebuild_file_image,
    valid_pe_blob,
)
from ..features.utils import entropy_array

# 经典壳（非 VM）名字：命中才值得开模拟器；VM 系交给 vmunpack。
GENERIC_HINT_RE = re.compile(
    r"fsg|nspack|npack|aspack|asprotect|pecompact|upack|armadillo|petite|\bmew\b|"
    r"kkrunchy|yoda|telock|t?elock|svkp|packman|neolite|morphine|pklite|exestealth|"
    r"shrink|safeguard|acprotect|crinkler|mpress|bobsoft|packed|packer|compress|"
    r"加壳|壳",
    re.IGNORECASE,
)
# UPX 有官方 -d（第 2 层），不进这里
UPX_HINT_RE = re.compile(r"\bupx\b|upx[0-9]|nrv", re.IGNORECASE)

# 默认预算：经典壳的入口 stub 通常是百万级指令内的解压循环（实测 FSG 几十万条，
# NSPack 3.x 在 block 级检测下约 1000–1500 万条，2–3 秒）。指令上限给足，
# 真正兜底的是 max_seconds（单段硬超时）。
DEFAULT_BUDGET = Budget(
    max_insns=20_000_000,
    max_seconds=1.5,
    max_api_calls=600,
    max_file_bytes=8 * 1024 * 1024,
    max_dumps=6,
)
DEEP_BUDGET = Budget(
    max_insns=60_000_000,
    max_seconds=3.5,
    max_api_calls=800,
    max_file_bytes=8 * 1024 * 1024,
    max_dumps=6,
)
# 解压循环特别长的壳：第一段就给 deep 预算，避免「1.5s 试一下 + 3.5s 再来」
# 白烧 1.5 秒（NSPack 实测要 2–3s 才跳 OEP）。
SLOW_SHELL_RE = re.compile(r"nspack|npack|aspack|pecompact|upack", re.IGNORECASE)
SLOW_BUDGET = Budget(
    max_insns=60_000_000,
    max_seconds=6.0,
    max_api_calls=800,
    max_file_bytes=8 * 1024 * 1024,
    max_dumps=6,
)
# 单样本墙钟上限（含所有模拟段，不含上层复扫）：超过就放弃后续段
SAMPLE_WALL_SECONDS = 7.5
# 第一段没解出时，只有这些「有希望」的信号才值得再跑一段完整模拟
RETRY_MIN_IMAGE_WRITES = 64 * 1024

# 候选必须与原镜像有实质差异，否则就是「把原文件当解包结果」
MIN_DIFF_RATIO = 0.01
# 解压完成判定的写入量下限（字节）：低于它不认为发生过解包
MIN_IMAGE_WRITES = 1024
# 解包目标节的内容必须真的变了（就地解密是熵下降，零填充节解压是熵上升）
MIN_ENTROPY_CHANGE = 0.15
# 整体字节差异超过这个比例时，目标节熵判据可以放宽（大段搬移型壳）
LARGE_DIFF_RATIO = 0.05
# 整体镜像被重写超过这个比例 → 视为强解包证据（即使 OEP 落在非代码节）
STRONG_DIFF_RATIO = 0.20
# OEP 所在节被整段重写的最小比例：真解包的 OEP 节内容会大不一样，
# 壳的自解密循环只改压缩数据节的几个百分点（Upack 实测 2–3%）
MIN_SECTION_CHANGE = 0.50
# 目标节熵仍然 ≥ 这个值、且和原值几乎一样 → 仍是密文，不算解包成功
HIGH_ENTROPY = 7.75


@dataclass
class UnpackedCandidate:
    """通用脱壳层解出来的候选载荷（字段与 ``vmunpack.UnpackedCandidate`` 对齐）。"""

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
class GenericUnpackResult:
    """带原因的详细结果；``candidates`` 就是 :func:`generic_unpack` 的返回值。"""

    attempted: bool = False
    reasons: list[str] = field(default_factory=list)
    candidates: list[UnpackedCandidate] = field(default_factory=list)
    stopped_reason: str = ""
    passes: list[dict[str, Any]] = field(default_factory=list)
    arch: str = ""
    insns: int = 0
    api_calls: int = 0
    elapsed_ms: float = 0.0
    image_writes: int = 0
    notes: list[str] = field(default_factory=list)
    api_names: list[str] = field(default_factory=list)

    @property
    def unpacked(self) -> bool:
        return bool(self.candidates)

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempted": self.attempted,
            "unpacked": self.unpacked,
            "reasons": self.reasons,
            "candidates": [c.to_dict() for c in self.candidates],
            "stopped_reason": self.stopped_reason,
            "passes": self.passes,
            "arch": self.arch,
            "insns": self.insns,
            "api_calls": self.api_calls,
            "api_names": self.api_names,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "image_writes": self.image_writes,
            "notes": self.notes,
        }


# ---------------------------------------------------------------- PE 小工具


def _sections(data: bytes) -> list[dict[str, Any]]:
    """按原节表读出节区元数据（名字/VA/vsize/文件偏移/权限/熵）。"""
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
                va = int(section.VirtualAddress)
                vsize = int(section.Misc_VirtualSize)
                raw_size = int(section.SizeOfRawData)
                raw_ptr = int(section.PointerToRawData)
                raw = data[raw_ptr : raw_ptr + raw_size] if raw_size > 0 else b""
                out.append(
                    {
                        "name": name,
                        "raw_name": raw_name,
                        "va": va,
                        "vsize": vsize,
                        "raw_ptr": raw_ptr,
                        "raw_size": raw_size,
                        "executable": bool(chars & 0x20000000),
                        # FSG 这类壳会把原节区的 MEM_EXECUTE 去掉只留 CNT_CODE，
                        # 按 PE 语义它仍然是代码节，统计「可执行节」时一起算。
                        "code": bool(chars & 0x20),
                        "writable": bool(chars & 0x80000000),
                        "entropy": entropy_array(raw) if raw else 0.0,
                    }
                )
            except Exception:  # noqa: BLE001 - 畸形节表不该让整条链路挂掉
                continue
    except Exception:  # noqa: BLE001
        pass
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass
    return out


def _image_base_and_size(data: bytes) -> tuple[int, int]:
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError:
        return 0, 0
    try:
        return int(pe.OPTIONAL_HEADER.ImageBase), int(pe.OPTIONAL_HEADER.SizeOfImage)
    except Exception:  # noqa: BLE001
        return 0, 0
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass


def _mapped_original(data: bytes) -> bytes:
    """把原文件按节表展开成内存布局，用于和候选做「是否真解包」的差异比较。"""
    image_base, image_size = _image_base_and_size(data)
    if image_size <= 0 or image_size > 256 * 1024 * 1024:
        return b""
    sections = _sections(data)
    try:
        pe = pefile.PE(data=data, fast_load=True)
        headers = int(pe.OPTIONAL_HEADER.SizeOfHeaders)
        pe.close()
    except Exception:  # noqa: BLE001
        return b""
    mapped = bytearray(image_size)
    header = min(headers, len(data), image_size)
    mapped[:header] = data[:header]
    for section in sections:
        if section["raw_size"] <= 0 or section["va"] >= image_size:
            continue
        end = min(len(data), section["raw_ptr"] + section["raw_size"])
        chunk = data[section["raw_ptr"] : end]
        mapped[section["va"] : section["va"] + len(chunk)] = chunk
    return bytes(mapped)


def diff_ratio(candidate: bytes, mapped_original: bytes) -> float:
    """候选 vs 原内存镜像的字节差异比例；越大越像「真解包」。"""
    limit = min(len(candidate), len(mapped_original))
    if limit <= 0:
        return 0.0
    same = sum(1 for index in range(limit) if candidate[index] == mapped_original[index])
    return 1.0 - same / limit


def oep_section(oep_rva: int, sections: list[dict[str, Any]]) -> str:
    """OEP RVA 落在原节表的哪个节；不在任何节里返回空串。"""
    for section in sections:
        start = section["va"]
        end = start + max(section["vsize"], section["raw_size"])
        if start <= oep_rva < end:
            return section["name"]
    return ""


def _section_entropy_change(
    sections: list[dict[str, Any]],
    mapped: bytes,
    candidate: bytes,
    oep_rva: int | None,
) -> tuple[str, float, float, float]:
    """解包目标节的熵变化（原内存镜像 → 候选）。

    目标节按优先级选：候选 OEP 所在节 → 候选 EP 所在节 → 原文件里熵最高的
    代码/可执行节。``before`` 取原内存镜像在该节 RVA 处的字节（FSG 这种
    ``SizeOfRawData=0`` 的节是 0 填充，熵 0；就地解密的壳是 7.8 的密文，
    熵会下降），``after`` 取候选同一 RVA 的字节。
    """
    if not sections:
        return "", 0.0, 0.0, 0.0
    parsed = _parse_candidate(candidate)
    cand_ep = parsed[0] if parsed else 0
    target: dict[str, Any] | None = None
    for probe in (oep_rva, cand_ep):
        if not probe:
            continue
        for section in sections:
            span = max(section["vsize"], section["raw_size"])
            if section["va"] <= probe < section["va"] + span:
                target = section
                break
        if target is not None:
            break
    if target is None:
        pool = [s for s in sections if (s["executable"] or s["code"])] or sections
        target = max(pool, key=lambda s: s["entropy"])
    va = target["va"]
    length = min(max(target["vsize"], target["raw_size"]), max(0, len(candidate) - va))
    if length <= 0:
        return target["name"], 0.0, 0.0, 0.0
    before_raw = mapped[va : va + length] if mapped else b""
    after_raw = candidate[va : va + length]
    before = entropy_array(before_raw) if before_raw else 0.0
    after = entropy_array(after_raw) if after_raw else 0.0
    return target["name"], float(before), float(after), float(after) - float(before)


def _section_table_sane(sections: list[dict[str, Any]]) -> bool:
    """候选节表是否可用。

    NSPack 这类壳会在内存里把原 PE 头连节表一起覆盖掉，``valid_pe_blob`` 只
    校验 SizeOfImage/头字段，仍会放过「节表全是随机字节」的镜像。这里按
    「节名必须是可打印 ASCII、范围合理」挡掉，避免把垃圾当解包结果。
    """
    if not sections:
        return False
    for section in sections:
        raw_name = section.get("raw_name") or b""
        if raw_name and any(byte < 0x20 or byte > 0x7E for byte in raw_name):
            return False
        span = max(section["vsize"], section["raw_size"])
        if span <= 0 or section["va"] >= 256 * 1024 * 1024:
            return False
    return True


def _section_change_ratio(
    sections: list[dict[str, Any]], mapped: bytes, candidate: bytes, target: dict[str, Any] | None
) -> float:
    """候选在指定节里与原内存镜像的字节差异比例（0–1）。

    这是区分「真跳到解出来的代码」和「壳的自解密循环在压缩数据节里执行」
    的关键：真解包的 OEP 节会被整段重写（差异接近 1.0），Upack 这种原地
    自解密 stub 只有几个百分点（实测）。
    """
    if target is None or not mapped:
        return 0.0
    va = target["va"]
    length = min(max(target["vsize"], target["raw_size"]), len(candidate) - va, len(mapped) - va)
    if length <= 0:
        return 0.0
    same = sum(1 for left, right in zip(candidate[va : va + length], mapped[va : va + length]) if left == right)
    return 1.0 - same / length


def _section_by_rva(sections: list[dict[str, Any]], rva: int) -> dict[str, Any] | None:
    for section in sections:
        span = max(section["vsize"], section["raw_size"])
        if section["va"] <= rva < section["va"] + span:
            return section
    return None


def _decrypted_sections(
    sections: list[dict[str, Any]], mapped: bytes, candidate: bytes
) -> list[tuple[str, float, float]]:
    """原文件里高熵（≥7.5）的节在候选里降到 <7.0 → 就地解密成功的硬证据。"""
    out: list[tuple[str, float, float]] = []
    for section in sections:
        if section["entropy"] < 7.5 or section["raw_size"] < 512:
            continue
        va = section["va"]
        length = min(max(section["vsize"], section["raw_size"]), len(candidate) - va)
        if length <= 0:
            continue
        after_raw = candidate[va : va + length]
        after = entropy_array(after_raw) if after_raw else 0.0
        if after < 7.0:
            out.append((section["name"], float(section["entropy"]), float(after)))
    return out


def _parse_candidate(data: bytes) -> tuple[int, list[dict[str, Any]]] | None:
    try:
        pe = pefile.PE(data=data, fast_load=True)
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
    return oep, _sections(data)


# ---------------------------------------------------------------- 模拟器子类


class _GenericEmulator(Emulator):
    """在收尾时强制抓「最终镜像」的模拟器。

    基类只在「观察到写后取指」时才 dump 完整镜像；经典壳经常在解压完成后用
    间接跳转（``push oep; ret`` / 寄存器 jmp）进入 OEP，写钩子/取指钩子可能
    因为节区权限或未建模的间接跳转错过它。这里让收尾时无条件检查镜像是否
    被大量写入，是就抓一份最终镜像交给上层过滤——**是否真解包由上层按
    熵/差异判定**，不在这里假装成功。
    """

    def __init__(
        self,
        *args: Any,
        min_image_writes: int = MIN_IMAGE_WRITES,
        probe_seh: bool = True,
        entry_override: int = 0,
        seh_info: dict[str, Any] | None = None,
        stop_on_seh_probe: bool = True,
        **kwargs: Any,
    ) -> None:
        # 注意：性能选项不在这里设默认值——由 _run_pass 的 fast=True 显式传入，
        # 保证 FSG/Armadillo 这类壳仍然走 core 的历史逐指令检测路径。
        super().__init__(*args, **kwargs)
        self.min_image_writes = int(min_image_writes)
        self._alloc_pe_cache: dict[int, tuple[int, int] | None] = {}
        self.seh_probe_enabled = bool(probe_seh)
        self.seh_hit: dict[str, Any] | None = None
        self._entry_override = int(entry_override or 0)
        self._seh_info = dict(seh_info or {})
        # Armadillo 的 handler 段依赖「入口 stub 继续跑」的旧行为，可关闭提前结束
        self.stop_on_seh_probe = bool(stop_on_seh_probe)

    # -- 极简 SEH：0 地址写探测 → 记录 handler，第二段从 handler 重新起跑 ----
    def _setup_unicorn(self) -> None:  # noqa: D401 - 覆盖基类钩子
        super()._setup_unicorn()
        uc = self._uc
        if uc is None:
            return
        if self.seh_probe_enabled:
            try:
                from unicorn import UC_HOOK_MEM_WRITE

                uc.hook_add(UC_HOOK_MEM_WRITE, self._on_probe_write)
            except Exception:  # noqa: BLE001 - 没有 SEH 支持也不该拖垮整条链路
                self.seh_probe_enabled = False
        if self._entry_override:
            try:
                self._start_at_handler(uc)
            except Exception:  # noqa: BLE001 - 起跑失败就当没解出来
                self._notes.append("SEH handler 起跑失败（假 CONTEXT/栈不兼容）")

    def _gpr(self, uc: Any, reg: int) -> int:
        try:
            return int(uc.reg_read(reg))
        except Exception:  # noqa: BLE001
            return 0

    def _seh_executable(self, address: int) -> bool:
        image_end = self.image_base + self.image_size
        heap_end = self._heap_base + HEAP_ARENA_SIZE
        return (
            self.image_base <= address < image_end
            or self._heap_base <= address < heap_end
        )

    def _on_probe_write(self, uc: Any, access: int, address: int, size: int, value: int, user_data: Any) -> None:
        """识别「往 0 地址写非栈指针」的 SEH 自解密探测，**只记录不改执行流**。

        PECompact / Armadillo 的入口 stub 用 `mov [0], ecx` 故意触发访问违例，
        在注册的 handler 里解密自己。unicorn 不做 SEH 分派，而 0 页又被 TEB
        占用，这一写会静默成功 → stub 继续执行未解密的垃圾字节后崩溃。

        为什么不在钩子里直接改 EIP 分派：unicorn 2.1.4 在内存钩子里改 PC /
        调 emu_stop 会直接把 Python 进程打崩（实测 access violation）。所以
        这里只把 handler 记下来，由上层再开一段模拟从 handler 起跑。
        """
        if not self.seh_probe_enabled or self.seh_hit is not None:
            return
        if address >= 0x100 or size != 4:
            return
        if self._stack_base <= value < self._stack_base + STACK_SIZE:
            return  # 合法的 mov fs:[0], esp / pop fs:[0]
        from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_ESP

        esp = self._gpr(uc, UC_X86_REG_ESP)
        record = esp
        handler = self._read_u32(record + 4) if record else 0
        if not self._seh_executable(handler):
            # 栈顶不是 SEH 记录：在栈顶附近找一对 (prev, handler)
            handler = 0
            for delta in range(0, 0x60, 4):
                candidate = self._read_u32(record + delta + 4) or 0
                if self._seh_executable(candidate):
                    record = record + delta
                    handler = candidate
                    break
        if not handler:
            return
        self.seh_hit = {
            "handler": handler,
            "record": record,
            "fault_eip": self._gpr(uc, UC_X86_REG_EIP),
            "probe_address": address,
            "probe_value": value,
        }
        self._notes.append(
            f"检测到 0 地址写探测（SEH 自解密 stub）→ handler 0x{handler:x}"
        )
        # 命中探测后本段就没意义了（未解密的 stub 继续跑只会崩）：不在内存钩子里
        # 直接 emu_stop（unicorn 2.1.4 会崩进程），只置停止标志，由执行循环在
        # 下一个 chunk 边界停下，把墙钟预算留给真正的 handler 段。
        if self.stop_on_seh_probe and not self._entry_override and not self._stop_requested:
            self._stop_requested = True
            self._stop_reason = "seh_probe"
            self._notes.append("SEH 探测命中，本段提前结束（预算留给 handler 段）")

    def _start_at_handler(self, uc: Any) -> None:
        """第二段模拟：按 Windows SEH 分派的样子从 handler 入口起跑。

        栈上是 `handler(pExcRec, pEstablisherFrame, pContext, pDispatchContext)`；
        handler 返回（而不是直接跳到 OEP）时返回到一个未映射地址，让模拟器
        如实以 exception 停下，绝不假装解包成功。
        """
        from unicorn.x86_const import (
            UC_X86_REG_EAX,
            UC_X86_REG_EBP,
            UC_X86_REG_EBX,
            UC_X86_REG_ECX,
            UC_X86_REG_EDI,
            UC_X86_REG_EDX,
            UC_X86_REG_EFLAGS,
            UC_X86_REG_EIP,
            UC_X86_REG_ESI,
            UC_X86_REG_ESP,
        )

        info = self._seh_info
        handler = int(info.get("handler") or self._entry_override)
        record = int(info.get("record") or 0)
        fault_eip = int(info.get("fault_eip") or self.entry)
        exc = self._alloc(0x100, 0x04)
        ctx = self._alloc(0x400, 0x04)
        exc_data = bytearray(0x100)
        exc_data[0:4] = (0xC0000005).to_bytes(4, "little")  # EXCEPTION_ACCESS_VIOLATION
        exc_data[0x0C:0x10] = (fault_eip & 0xFFFFFFFF).to_bytes(4, "little")
        exc_data[0x10:0x14] = (2).to_bytes(4, "little")
        exc_data[0x14:0x18] = (1).to_bytes(4, "little")  # 写操作
        exc_data[0x18:0x1C] = (int(info.get("probe_address") or 0) & 0xFFFFFFFF).to_bytes(4, "little")
        self._write_raw(uc, exc, bytes(exc_data))
        ctx_data = bytearray(0x2CC)
        ctx_data[0:4] = (0x10007).to_bytes(4, "little")  # CONTEXT_FULL
        for offset, reg in (
            (0x7C, UC_X86_REG_EDI),
            (0x80, UC_X86_REG_ESI),
            (0x84, UC_X86_REG_EBX),
            (0x88, UC_X86_REG_EDX),
            (0x8C, UC_X86_REG_ECX),
            (0x90, UC_X86_REG_EAX),
            (0x94, UC_X86_REG_EBP),
            (0x98, UC_X86_REG_EIP),
            (0xA0, UC_X86_REG_EFLAGS),
            (0xA4, UC_X86_REG_ESP),
        ):
            ctx_data[offset : offset + 4] = (self._gpr(uc, reg) & 0xFFFFFFFF).to_bytes(4, "little")
        ctx_data[0x9C:0xA0] = (0x1B).to_bytes(4, "little")  # SegCs
        ctx_data[0xA8:0xAC] = (0x23).to_bytes(4, "little")  # SegSs
        self._write_raw(uc, ctx, bytes(ctx_data))
        esp = self._gpr(uc, UC_X86_REG_ESP)
        sp = (esp - 0x20) & ~0xF
        for offset, value in (
            # handler 的典型手法：把故障指令改写成 `jmp 解密代码` 后返回。返回到
            # 故障地址，能让这个补丁真正生效（PECompact/Armadillo 实测都是这种
            # 「先 patch 再 ret」的 stub）；补丁不存在时会再次故障，模拟器如实停下。
            (0x00, fault_eip),
            (0x04, exc),
            (0x08, record),
            (0x0C, ctx),
            (0x10, 0),
        ):
            self._write_raw(uc, sp + offset, (value & 0xFFFFFFFF).to_bytes(4, "little"))
        self._write_u32(0, record)  # 修复被探测写覆盖的 SEH 链头
        uc.reg_write(UC_X86_REG_ESP, sp)
        uc.reg_write(UC_X86_REG_EIP, handler)
        self._notes.append(f"SEH 段：从 handler 0x{handler:x} 起跑（故障 EIP 0x{fault_eip:x}）")

    # -- 堆区「写后取指」收紧：自搬移的 stub 不是 OEP --------------------
    def _alloc_pe_layout(self, base: int, size: int) -> tuple[int, int] | None:
        """分配区里是否有完整 PE 头；返回 (pe_文件内偏移, SizeOfImage)。"""
        if base in self._alloc_pe_cache:
            return self._alloc_pe_cache[base]
        layout: tuple[int, int] | None = None
        try:
            blob = self._read(base, min(size, self.budget.max_file_bytes))
        except Exception:  # noqa: BLE001
            blob = None
        if blob:
            offset = self._find_pe_offset(blob)
            if offset is not None:
                pe_size = pe_image_size_from_blob(blob, offset)
                if pe_size is not None:
                    layout = (offset, pe_size)
        self._alloc_pe_cache[base] = layout
        return layout

    def _on_oep_code(self, uc: Any, address: int, size: int, user_data: Any) -> None:
        """基类把「堆里写过再执行」也当 OEP；但经典壳常把自己搬到 RWX 堆页
        再继续解压（NSPack/ASPack 实测第一跳就是这种自搬移 stub）。这类执行
        地址**没有 PE 头**，不是原始镜像的 OEP。只有分配区里确实存在完整
        PE 头、且执行地址落在该 PE 的镜像范围内，才交给基类判定。
        """
        heap_lo = self._heap_base
        heap_hi = self._heap_base + HEAP_ARENA_SIZE
        if heap_lo <= address < heap_hi:
            alloc = self._alloc_containing(address)
            if alloc is None:
                return
            base, size = alloc
            layout = self._alloc_pe_layout(base, size)
            if layout is None:
                return
            offset, pe_size = layout
            if not (base + offset <= address < base + offset + pe_size):
                return
        super()._on_oep_code(uc, address, size, user_data)

    def _collect_dumps(self) -> None:  # noqa: D401 - 覆盖基类钩子
        super()._collect_dumps()
        if self._image_writes < self.min_image_writes:
            return
        try:
            blob = self._read(self.image_base, min(self.image_size, self.budget.max_file_bytes))
        except Exception:  # noqa: BLE001 - 模拟内存已关闭/越界都当没有
            return
        if not blob or not valid_pe_blob(blob):
            return
        self._add_dump(
            Dump(
                blob,
                "memory-image-final",
                f"image@0x{self.image_base:x}",
                self.image_base,
                f"最终镜像（收尾抓取；镜像被写入 {self._image_writes} 字节）",
            )
        )


# ---------------------------------------------------------------- 主流程


def _run_pass(
    data: bytes,
    budget: Budget,
    *,
    name: str,
    stop_at_oep: bool,
    fake_system: bool = False,
    reconstruct_heap_image: bool = False,
    probe_seh: bool = True,
    entry_override: int = 0,
    seh_info: dict[str, Any] | None = None,
    fast: bool = False,
    stop_on_seh_probe: bool = True,
) -> tuple[list[Dump], dict[str, Any], Any]:
    hook_kwargs: dict[str, Any] = {}
    if fast:
        # 解压循环节区不挂逐块钩子 + 写钩子只覆盖镜像/堆：NSPack 实测 1.3→4.6M
        # 指令/秒，同样 3.5s 预算从 4.6M 提到 16M 指令，够跑完 300KB 解压。
        hook_kwargs = {
            "oep_hook": "block",
            "write_scope": "image_heap",
            "oep_skip_entry_section": True,
            "oep_skip_heap": True,
        }
    emulator = _GenericEmulator(
        data,
        budget,
        detect_oep=True,
        stop_at_oep=stop_at_oep,
        track_writes=True,
        collect_dumps=True,
        fake_system=fake_system,
        reconstruct_heap_image=reconstruct_heap_image,
        probe_seh=probe_seh,
        entry_override=entry_override,
        seh_info=seh_info,
        stop_on_seh_probe=stop_on_seh_probe,
        name=name,
        **hook_kwargs,
    )
    emu = emulator.run()
    oep_rva = None
    if emu.oep_hints and emu.image_base:
        candidate_rva = emu.oep_hints[0] - emu.image_base
        if 0 < candidate_rva < emu.image_size:
            oep_rva = candidate_rva
    mode = "seh-handler" if entry_override else ("strict-oep" if stop_at_oep else "full-run")
    info = {
        "mode": mode,
        "stopped_reason": emu.stopped_reason,
        "insns": emu.insns,
        "insns_lower_bound": bool(emu.insns_lower_bound),
        "api_calls": emu.api_calls,
        "image_writes": getattr(emulator, "_image_writes", 0),
        "oep_hints": [hex(x) for x in emu.oep_hints[:4]],
        "oep_rva": oep_rva,
        # 预算耗尽/崩溃时壳跑到哪里：用于把「超时未到 OEP」细分成
        # 「还在解压循环」/「已跳出到非代码区」。
        "last_eip": hex(emu.last_eip),
        "last_eip_in_image": bool(
            emu.image_base <= emu.last_eip < emu.image_base + emu.image_size
        ),
        "dumps": len(emu.dumps),
        "seh_hit": bool(getattr(emulator, "seh_hit", None)),
        "elapsed_ms": round(emu.elapsed_ms, 1),
        "notes": list(emu.notes)[:6],
    }
    # 调用方拿到的是 EmulationResult（不是 Emulator 实例），把 SEH 探测结果挂上去，
    # 供上层决定要不要再开一段从 handler 起跑的模拟。
    try:
        emu.seh_hit = getattr(emulator, "seh_hit", None)
    except Exception:  # noqa: BLE001 - EmulationResult 不允许挂属性也不影响主流程
        pass
    return emu.dumps, info, emu


def _section_table_matches(
    sections: list[dict[str, Any]], original: list[dict[str, Any]]
) -> bool:
    """候选节表是否就是原文件节表（名字/VA/跨度逐项相同）。

    NSPack 3.x 会把原节名改成随机字节（``D=n\\x140``），所以「节名必须是可打印
    ASCII」这条 sanity 检查会把真正解出来的镜像误杀。这里改成：只有**候选节表
    被覆盖成别的东西**（和原节表对不上）才判损坏。
    """
    if not sections or not original or len(sections) != len(original):
        return False
    for candidate, source in zip(sections, original):
        if (candidate.get("raw_name") or b"") != (source.get("raw_name") or b""):
            return False
        if candidate["va"] != source["va"]:
            return False
        if max(candidate["vsize"], candidate["raw_size"]) != max(
            source["vsize"], source["raw_size"]
        ):
            return False
    return True


def _candidates_from_dumps(
    dumps: list[Dump],
    data: bytes,
    sections: list[dict[str, Any]],
    mapped: bytes,
    oep_rva: int | None,
    *,
    max_candidates: int,
) -> tuple[list[UnpackedCandidate], list[str]]:
    """把 dump 过滤成候选；返回 (候选, 丢弃原因)。"""
    candidates: list[UnpackedCandidate] = []
    rejected: list[str] = []
    seen: set[str] = set()
    original_sha = hashlib.sha256(data).hexdigest()
    for dump in dumps:
        if len(candidates) >= max_candidates:
            break
        blob = dump.data
        kind = dump.kind
        note = dump.note
        if kind == "vm-relocated-image":
            # 模拟器已经从堆里按原节表重建好了文件布局 PE（与 vmunpack 同口径
            # 的 dump 类型），只需要校验，不再重排一次。
            if not valid_pe_blob(blob):
                rejected.append(f"{kind}: 堆镜像重建结果不是合法 PE")
                continue
        elif kind.startswith("memory-image") or kind == "alloc-pe":
            rebuilt = rebuild_file_image(blob, oep_rva=oep_rva)
            if rebuilt is None:
                rejected.append(f"{kind}: 无法按原节表重排成文件布局")
                continue
            if not valid_pe_blob(rebuilt):
                rejected.append(f"{kind}: 重排后不是合法 PE")
                continue
            blob = rebuilt
            note = f"{note}；已重排为文件布局（FileAlignment=SectionAlignment，IAT/节表未重建）"
        else:
            rejected.append(f"{dump.kind}: 不支持的 dump 类型")
            continue
        if len(blob) < 512:
            rejected.append(f"{kind}: 候选 <512 字节")
            continue
        sha = hashlib.sha256(blob).hexdigest()
        if sha == original_sha:
            rejected.append(f"{kind}: 与原文件相同（未解包）")
            continue
        if sha in seen:
            continue
        difference = diff_ratio(blob, mapped) if mapped else 1.0
        if mapped and difference < MIN_DIFF_RATIO:
            rejected.append(
                f"{kind}: 与原内存镜像仅差 {difference:.3%}（<{MIN_DIFF_RATIO:.0%}，未解包）"
            )
            continue
        parsed = _parse_candidate(blob)
        if parsed is None:
            rejected.append(f"{kind}: 重排后 pefile 解析失败")
            continue
        cand_oep, cand_sections = parsed
        if not _section_table_sane(cand_sections) and not _section_table_matches(
            cand_sections, sections
        ):
            rejected.append(f"{kind}: 候选节表损坏（节名/范围不合理，疑似 PE 头被覆盖）")
            continue
        target_section, before_entropy, after_entropy, change = _section_entropy_change(
            sections, mapped, blob, oep_rva
        )
        # 「真解包」判定：目标节内容确实变了。就地解密的壳是熵下降（7.8→6.x），
        # FSG 这种把代码解压进 SizeOfRawData=0 的零填充节是熵上升（0→6.x）。
        # 什么都没做时两个熵相同、整体差异也接近 0，必然被挡掉。
        if abs(change) < MIN_ENTROPY_CHANGE and difference < LARGE_DIFF_RATIO:
            rejected.append(
                f"{kind}: 目标节 {target_section} 熵 {before_entropy:.2f}→{after_entropy:.2f}"
                f" 基本没变（差异 {change:+.2f}），未解包"
            )
            continue
        if after_entropy >= HIGH_ENTROPY and after_entropy - before_entropy < 0.5:
            rejected.append(
                f"{kind}: 目标节 {target_section} 解包后仍高熵 {after_entropy:.2f}，疑似密文"
            )
            continue
        # OEP 必须落在候选的代码节；不落代码节时只接受「整体大段重写」这类硬证据，
        # 否则 .rsrc/.data 里随便一个写后取指都会被当成成功（Upack/Armadillo 实测）。
        oep_name = ""
        oep_in_code = False
        oep_section_obj: dict[str, Any] | None = None
        if oep_rva is not None:
            oep_section_obj = _section_by_rva(cand_sections, cand_oep)
            if oep_section_obj is not None:
                oep_name = oep_section_obj["name"]
                oep_in_code = bool(oep_section_obj["executable"] or oep_section_obj["code"])
        sec_change = _section_change_ratio(sections, mapped, blob, oep_section_obj)
        original_target = _section_by_rva(sections, cand_oep) if oep_rva is not None else None
        sec_change = max(
            sec_change,
            _section_change_ratio(sections, mapped, blob, original_target),
        )
        decrypted = _decrypted_sections(sections, mapped, blob)
        zero_filled = before_entropy < 1.0 and after_entropy >= 2.5
        # 强证据：整体镜像被大段重写，或者 OEP 所在节被整段重写（≥50%）。
        strong = difference >= STRONG_DIFF_RATIO or sec_change >= MIN_SECTION_CHANGE
        if oep_rva is None:
            rejected.append(f"{kind}: 未观察到写后取指（没有可靠 OEP），不产出候选")
            continue
        if not oep_in_code and not strong:
            rejected.append(
                f"{kind}: OEP 0x{cand_oep:x} 落在非代码节 {oep_name or '节外'}，"
                f"该节重写 {sec_change:.0%}、整体差异 {difference:.1%}，证据不足"
            )
            continue
        if not strong and not zero_filled:
            rejected.append(
                f"{kind}: OEP 节 {oep_name or target_section} 只重写了 {sec_change:.0%}"
                f"（<{MIN_SECTION_CHANGE:.0%}），像是壳的自解密循环而非真 OEP"
            )
            continue
        cand_execs = [s for s in cand_sections if (s["executable"] or s["code"]) and s["raw_size"] >= 256]
        cand_max_entropy = max((s["entropy"] for s in cand_execs), default=0.0)
        text_section = oep_section(cand_oep, cand_sections)
        seen.add(sha)
        candidates.append(
            UnpackedCandidate(
                data=blob,
                kind="generic-memory",
                note=note,
                source=dump.source,
                metrics={
                    "dump_kind": dump.kind,
                    "oep_rva": hex(cand_oep),
                    "oep_section": text_section,
                    "oep_code_section": oep_name,
                    "oep_in_code_section": oep_in_code,
                    "oep_detected": oep_rva is not None,
                    "oep_in_original_section": bool(oep_rva is not None and text_section),
                    "oep_section_change": round(sec_change, 4),
                    "zero_filled_target": bool(zero_filled),
                    "decrypted_sections": [name for name, _b, _a in decrypted],
                    "strong_evidence": strong,
                    "target_section": target_section,
                    "image_diff_ratio": round(difference, 4),
                    "entropy_before": round(before_entropy, 3),
                    "entropy_after": round(after_entropy, 3),
                    "entropy_change": round(change, 3),
                    "candidate_max_exec_entropy": round(cand_max_entropy, 3),
                },
            )
        )
    return candidates, rejected


def generic_suspicion(data: bytes, hint: str | None = None) -> tuple[bool, list[str]]:
    """轻量门槛：要不要为这个样本开通用模拟脱壳（不跑模拟）。"""
    if not data or len(data) < 0x100 or data[:2] != b"MZ":
        return False, ["不是 PE 文件"]
    hint_text = str(hint or "").strip()
    if hint_text and UPX_HINT_RE.search(hint_text):
        return False, [f"hint={hint_text}：UPX 交给第 2 层"]
    reasons: list[str] = []
    if hint_text and GENERIC_HINT_RE.search(hint_text):
        reasons.append(f"hint={hint_text}")
    sections = _sections(data)
    execs = [s for s in sections if s["executable"] and s["raw_size"] >= 256]
    if execs:
        top = max(execs, key=lambda s: s["entropy"])
        if top["entropy"] >= 7.1:
            reasons.append(f"可执行节高熵: {top['name']}={top['entropy']:.2f}")
        names = " ".join(s["name"].lower() for s in sections)
        if any(token in names for token in ("fsg", "nsp", "upx", "aspack", "pec", "upck", "armadillo")):
            reasons.append("壳节区名: " + ", ".join(s["name"] for s in sections[:4]))
    return bool(reasons), reasons or ["无经典壳迹象"]


def _fast_path_needed(data: bytes, hint: str | None = None) -> bool:
    """是否用「block 级 OEP 检测 + 限定写范围」的快速模拟路径。

    只对解压循环特别长的壳开启（NSPack/ASPack/Upack/PECompact）。FSG 这类
    stub 很短的壳保持原来的逐指令检测，避免 block 粒度改变 OEP 判定。
    除了 PEiD 提示，也看节区名（.nsp0/.aspack/.upck/.pec 等），这样主引擎
    即使没传 hint 也能走对路径。
    """
    text = str(hint or "")
    if SLOW_SHELL_RE.search(text):
        return True
    try:
        names = " ".join(section["name"].lower() for section in _sections(data))
    except Exception:  # noqa: BLE001
        return False
    return any(token in names for token in ("nsp", "aspack", "upck", "upack", ".pec"))


def _budget_with_seconds(budget: Budget, seconds: float) -> Budget:
    """按剩余墙钟时间收紧一段模拟的 max_seconds（硬超时兜底）。"""
    return Budget(
        max_insns=budget.max_insns,
        max_seconds=max(0.3, float(seconds)),
        max_api_calls=budget.max_api_calls,
        max_file_bytes=budget.max_file_bytes,
        max_dumps=budget.max_dumps,
    )


_FSG_HINT_RE = re.compile(r"fsg", re.IGNORECASE)


def _looks_like_fsg(data: bytes, hint: str | None) -> bool:
    """是否走 FSG 静态 aPLib 路径（hint 命中 FSG，或结构上就是 FSG 2.0）。

    结构判据（hint 缺失时用）：入口点落在 PE 头区（FSG stub 住在 header slack），
    且存在至少一个 ``SizeOfRawData=0`` 但 ``VirtualSize>0`` 的节（解压目标）。
    """
    if hint is not None:
        return bool(_FSG_HINT_RE.search(str(hint)))
    try:
        info = _image_base_and_size(data)
        if info[1] <= 0:
            return False
        pe = pefile.PE(data=data, fast_load=True)
        try:
            entry = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
            headers = int(pe.OPTIONAL_HEADER.SizeOfHeaders)
        finally:
            pe.close()
    except Exception:  # noqa: BLE001
        return False
    sections = _sections(data)
    return entry < headers and any(
        section["raw_size"] == 0 and section["vsize"] > 0 for section in sections
    )


def _static_aplib_candidates(
    data: bytes,
    hint: str | None,
    sections: list[dict[str, Any]],
    mapped: bytes,
    *,
    max_candidates: int,
    max_seconds: float = 2.0,
) -> tuple[list[UnpackedCandidate], dict[str, Any], list[str]] | None:
    """FSG 静态 aPLib 兜底：模拟之前先试纯静态重建（快、OEP 来自参数表）。

    返回 ``None`` 表示不适用；返回 ``(candidates, pass_info, notes)``，candidates
    为空表示跑了但没解出（调用方继续走模拟）。
    """
    if not _looks_like_fsg(data, hint):
        return None
    started = time.perf_counter()
    try:
        from . import aplib as aplib_mod

        payloads = aplib_mod.fsg_static_unpack(data, max_seconds=max_seconds)
    except Exception as exc:  # noqa: BLE001 - 静态兜底失败不应拖垮模拟路径
        return [], {
            "mode": "static-aplib",
            "stopped_reason": f"static_error:{type(exc).__name__}",
            "insns": 0,
            "api_calls": 0,
            "image_writes": 0,
            "oep_hints": [],
            "oep_rva": None,
            "last_eip": "0x0",
            "last_eip_in_image": False,
            "dumps": 0,
            "seh_hit": False,
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 1),
            "notes": [f"静态 aPLib 抛异常: {type(exc).__name__}: {exc}"],
        }, [f"静态 aPLib 异常: {type(exc).__name__}"]
    candidates: list[UnpackedCandidate] = []
    notes: list[str] = []
    rejected: list[str] = []
    original_sha = hashlib.sha256(data).hexdigest()
    seen: set[str] = set()
    for payload in payloads:
        blob = payload.data
        kind = "static-aplib"
        if len(blob) < 512:
            rejected.append(f"{kind}: 候选 <512 字节")
            continue
        sha = hashlib.sha256(blob).hexdigest()
        if sha == original_sha or sha in seen:
            continue
        seen.add(sha)
        difference = diff_ratio(blob, mapped) if mapped else 1.0
        if mapped and difference < MIN_DIFF_RATIO:
            rejected.append(f"{kind}: 与原内存镜像仅差 {difference:.3%}（未解包）")
            continue
        parsed = _parse_candidate(blob)
        if parsed is None:
            rejected.append(f"{kind}: 重排后 pefile 解析失败")
            continue
        cand_oep, cand_sections = parsed
        if cand_oep != int(payload.oep_rva):
            rejected.append(
                f"{kind}: 候选 EP 0x{cand_oep:x} 与静态恢复的 OEP 0x{payload.oep_rva:x} 不一致"
            )
            continue
        if not _section_table_sane(cand_sections) and not _section_table_matches(
            cand_sections, sections
        ):
            rejected.append(f"{kind}: 候选节表损坏（节名/范围不合理）")
            continue
        target_section, before_entropy, after_entropy, change = _section_entropy_change(
            sections, mapped, blob, payload.oep_rva
        )
        if abs(change) < MIN_ENTROPY_CHANGE and difference < LARGE_DIFF_RATIO:
            rejected.append(
                f"{kind}: 目标节 {target_section} 熵 {before_entropy:.2f}→{after_entropy:.2f} 基本没变"
            )
            continue
        if after_entropy >= HIGH_ENTROPY and after_entropy - before_entropy < 0.5:
            rejected.append(f"{kind}: 目标节解包后仍高熵 {after_entropy:.2f}，疑似密文")
            continue
        oep_name = ""
        oep_in_code = False
        oep_section_obj = _section_by_rva(cand_sections, cand_oep)
        if oep_section_obj is not None:
            oep_name = oep_section_obj["name"]
            oep_in_code = bool(oep_section_obj["executable"] or oep_section_obj["code"])
        sec_change = _section_change_ratio(sections, mapped, blob, oep_section_obj)
        original_target = _section_by_rva(sections, cand_oep)
        sec_change = max(
            sec_change,
            _section_change_ratio(sections, mapped, blob, original_target),
        )
        decrypted = _decrypted_sections(sections, mapped, blob)
        zero_filled = before_entropy < 1.0 and after_entropy >= 2.5
        strong = difference >= STRONG_DIFF_RATIO or sec_change >= MIN_SECTION_CHANGE
        if not oep_in_code and not strong:
            rejected.append(
                f"{kind}: OEP 0x{cand_oep:x} 落在非代码节 {oep_name or '节外'}，证据不足"
            )
            continue
        if not strong and not zero_filled:
            rejected.append(
                f"{kind}: OEP 节 {oep_name or target_section} 只重写了 {sec_change:.0%}，证据不足"
            )
            continue
        text_section = oep_section(cand_oep, cand_sections)
        candidates.append(
            UnpackedCandidate(
                data=blob,
                kind="generic-static-aplib",
                note=(
                    f"aPLib 静态解压：流@0x{payload.stream_offset:x} 压缩 {payload.consumed}B → "
                    f"{payload.decompressed_size}B，写入原节 {payload.dest_section}@0x{payload.dest_rva:x}；"
                    f"OEP 0x{payload.oep_rva:x} 来自 FSG 参数表（{payload.oep_source}），已重排为文件布局"
                ),
                source=f"static-aplib@0x{payload.stream_offset:x}",
                metrics={
                    "dump_kind": "static-aplib",
                    "oep_rva": hex(cand_oep),
                    "oep_section": text_section,
                    "oep_code_section": oep_name,
                    "oep_in_code_section": oep_in_code,
                    "oep_detected": True,
                    "oep_in_original_section": bool(text_section),
                    "oep_source": payload.oep_source,
                    "oep_section_change": round(sec_change, 4),
                    "zero_filled_target": bool(zero_filled),
                    "decrypted_sections": [name for name, _b, _a in decrypted],
                    "strong_evidence": strong,
                    "target_section": target_section,
                    "image_diff_ratio": round(difference, 4),
                    "entropy_before": round(before_entropy, 3),
                    "entropy_after": round(after_entropy, 3),
                    "entropy_change": round(change, 3),
                    "static_stream_offset": payload.stream_offset,
                    "static_compressed_size": payload.consumed,
                    "static_decompressed_size": payload.decompressed_size,
                    "static_dest_section": payload.dest_section,
                    "static_dest_rva": payload.dest_rva,
                    "verification": "static-aplib",
                },
            )
        )
        if len(candidates) >= max_candidates:
            break
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 1)
    info = {
        "mode": "static-aplib",
        "stopped_reason": "static",
        "insns": 0,
        "api_calls": 0,
        "image_writes": 0,
        "oep_hints": [c.metrics["oep_rva"] for c in candidates],
        "oep_rva": int(candidates[0].metrics["oep_rva"], 16) if candidates else None,
        "last_eip": "0x0",
        "last_eip_in_image": False,
        "dumps": len(candidates),
        "seh_hit": False,
        "elapsed_ms": elapsed_ms,
        "notes": [f"FSG 静态 aPLib：{len(payloads)} 个流，{len(candidates)} 个候选"],
    }
    if rejected:
        notes.append("静态 aPLib 丢弃: " + "；".join(rejected[:4]))
    return candidates, info, notes


_NS_PACK_HINT_RE = re.compile(r"nspack|npack|nsp", re.IGNORECASE)


def _static_nspack_candidates(
    data: bytes,
    hint: str | None,
    sections: list[dict[str, Any]],
    mapped: bytes,
    *,
    max_candidates: int,
    max_seconds: float = 1.5,
) -> tuple[list[UnpackedCandidate], dict[str, Any], list[str]] | None:
    """NSPack 静态 LZMA 兜底（LZMA1 raw + stage1 `jmp rel32` 恢复 OEP）。

    只在 hint 命中 NSPack 时启用；返回 ``None`` 表示不适用。候选 kind 仍是
    ``generic-memory``（与引擎现有候选口径一致），source/metrics 标 `static-nspack`
    便于报告区分。静态失败会回落到原有模拟路径，绝不伪造。
    """
    if not _NS_PACK_HINT_RE.search(str(hint or "")):
        return None
    started = time.perf_counter()
    try:
        from . import nspack as nspack_mod

        payloads = nspack_mod.static_unpack(data, max_seconds=max_seconds)
    except Exception as exc:  # noqa: BLE001 - 静态兜底失败不应拖垮模拟路径
        return [], {
            "mode": "static-nspack",
            "stopped_reason": f"static_error:{type(exc).__name__}",
            "insns": 0,
            "api_calls": 0,
            "image_writes": 0,
            "oep_hints": [],
            "oep_rva": None,
            "last_eip": "0x0",
            "last_eip_in_image": False,
            "dumps": 0,
            "seh_hit": False,
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 1),
            "notes": [f"静态 NSPack 抛异常: {type(exc).__name__}: {exc}"],
        }, [f"静态 NSPack 异常: {type(exc).__name__}"]
    candidates: list[UnpackedCandidate] = []
    notes: list[str] = []
    rejected: list[str] = []
    original_sha = hashlib.sha256(data).hexdigest()
    seen: set[str] = set()
    for payload in payloads:
        blob = payload.data
        kind = "static-nspack"
        if len(blob) < 512:
            rejected.append(f"{kind}: 候选 <512 字节")
            continue
        sha = hashlib.sha256(blob).hexdigest()
        if sha == original_sha or sha in seen:
            continue
        seen.add(sha)
        difference = diff_ratio(blob, mapped) if mapped else 1.0
        if mapped and difference < MIN_DIFF_RATIO:
            rejected.append(f"{kind}: 与原内存镜像仅差 {difference:.3%}（未解包）")
            continue
        parsed = _parse_candidate(blob)
        if parsed is None:
            rejected.append(f"{kind}: 重排后 pefile 解析失败")
            continue
        cand_oep, cand_sections = parsed
        if cand_oep != int(payload.oep_rva):
            rejected.append(
                f"{kind}: 候选 EP 0x{cand_oep:x} 与静态恢复的 OEP 0x{payload.oep_rva:x} 不一致"
            )
            continue
        if not _section_table_sane(cand_sections) and not _section_table_matches(
            cand_sections, sections
        ):
            rejected.append(f"{kind}: 候选节表损坏（节名/范围不合理）")
            continue
        target_section, before_entropy, after_entropy, change = _section_entropy_change(
            sections, mapped, blob, payload.oep_rva
        )
        if abs(change) < MIN_ENTROPY_CHANGE and difference < LARGE_DIFF_RATIO:
            rejected.append(
                f"{kind}: 目标节 {target_section} 熵 {before_entropy:.2f}→{after_entropy:.2f} 基本没变"
            )
            continue
        if after_entropy >= HIGH_ENTROPY and after_entropy - before_entropy < 0.5:
            rejected.append(f"{kind}: 目标节解包后仍高熵 {after_entropy:.2f}，疑似密文")
            continue
        oep_name = ""
        oep_in_code = False
        oep_section_obj = _section_by_rva(cand_sections, cand_oep)
        if oep_section_obj is not None:
            oep_name = oep_section_obj["name"]
            oep_in_code = bool(oep_section_obj["executable"] or oep_section_obj["code"])
        sec_change = _section_change_ratio(sections, mapped, blob, oep_section_obj)
        original_target = _section_by_rva(sections, cand_oep)
        sec_change = max(
            sec_change,
            _section_change_ratio(sections, mapped, blob, original_target),
        )
        decrypted = _decrypted_sections(sections, mapped, blob)
        zero_filled = before_entropy < 1.0 and after_entropy >= 2.5
        strong = difference >= STRONG_DIFF_RATIO or sec_change >= MIN_SECTION_CHANGE
        # NSPack 特有：目标节可能大部分是合法零填充（9e576504 解出 769KB 里 81.5% 是零），
        # 「节重写比例 ≥50%」会漏掉这种真解包。改为看**绝对改写字节数**：静态层已用
        # stage1 jmp rel32 验证 OEP、解压块 ≥64KB 且 OEP 节里 ≥64KB 与原镜像不同 → 强证据。
        # 只作用于 hint=nspack 的静态分支，不影响其它壳/其它路径。
        try:
            span_obj = max(oep_section_obj["vsize"], oep_section_obj["raw_size"]) if oep_section_obj else 0
            probe_len = min(span_obj, max(0, len(blob) - cand_oep), max(0, len(mapped) - cand_oep))
            changed_bytes = int(round(sec_change * probe_len))
        except Exception:  # noqa: BLE001
            changed_bytes = 0
        static_evidence = bool(
            oep_in_code
            and payload.decompressed_size >= 0x10000
            and changed_bytes >= 0x10000
        )
        strong = strong or static_evidence
        if not oep_in_code and not strong:
            rejected.append(
                f"{kind}: OEP 0x{cand_oep:x} 落在非代码节 {oep_name or '节外'}，证据不足"
            )
            continue
        if not strong and not zero_filled:
            rejected.append(
                f"{kind}: OEP 节 {oep_name or target_section} 只重写了 {sec_change:.0%}，证据不足"
            )
            continue
        text_section = oep_section(cand_oep, cand_sections)
        candidates.append(
            UnpackedCandidate(
                data=blob,
                kind="generic-memory",
                note=(
                    f"NSPack 静态 LZMA：流@0x{payload.stream_offset:x} 压缩 {payload.compressed_size}B → "
                    f"{payload.decompressed_size}B（{payload.method}），写入原节 "
                    f"{payload.target_section}@0x{payload.target_rva:x}；"
                    f"OEP 0x{payload.oep_rva:x} 来自 stage1 jmp rel32，已重排为文件布局"
                ),
                source=f"static-nspack@0x{payload.stream_offset:x}",
                metrics={
                    "dump_kind": "static-nspack",
                    "verification": "static-nspack",
                    "oep_rva": hex(cand_oep),
                    "oep_section": text_section,
                    "oep_code_section": oep_name,
                    "oep_in_code_section": oep_in_code,
                    "oep_detected": True,
                    "oep_in_original_section": bool(text_section),
                    "oep_source": "nspack-stage1-jmp-rel32",
                    "oep_section_change": round(sec_change, 4),
                    "zero_filled_target": bool(zero_filled),
                    "decrypted_sections": [name for name, _b, _a in decrypted],
                    "strong_evidence": strong,
                    "static_evidence": static_evidence,
                    "static_changed_bytes": changed_bytes,
                    "target_section": target_section,
                    "image_diff_ratio": round(difference, 4),
                    "entropy_before": round(before_entropy, 3),
                    "entropy_after": round(after_entropy, 3),
                    "entropy_change": round(change, 3),
                    "static_method": payload.method,
                    "static_stream_offset": payload.stream_offset,
                    "static_compressed_size": payload.compressed_size,
                    "static_decompressed_size": payload.decompressed_size,
                    "static_target_section": payload.target_section,
                    "static_target_rva": payload.target_rva,
                    "static_props": payload.props,
                    "static_dict_size": payload.dict_size,
                },
            )
        )
        if len(candidates) >= max_candidates:
            break
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 1)
    info = {
        "mode": "static-nspack",
        "stopped_reason": "static",
        "insns": 0,
        "api_calls": 0,
        "image_writes": 0,
        "oep_hints": [],
        "oep_rva": int(candidates[0].metrics["oep_rva"], 16) if candidates else None,
        "last_eip": "0x0",
        "last_eip_in_image": False,
        "dumps": len(candidates),
        "seh_hit": False,
        "elapsed_ms": elapsed_ms,
        "notes": [f"NSPack 静态 LZMA：{len(payloads)} 个流，{len(candidates)} 个候选"],
    }
    if rejected:
        notes.append("静态 NSPack 丢弃: " + "；".join(rejected[:4]))
    return candidates, info, notes


def generic_unpack_detailed(
    data: bytes,
    hint: str | None = None,
    budget: Budget | dict[str, Any] | None = None,
    *,
    force: bool = False,
    name: str = "sample.exe",
    deep: bool = True,
    probe_seh: bool = True,
    max_candidates: int = 4,
) -> GenericUnpackResult:
    """跑通用脱壳并返回带原因的详细结果（供 Enzyme 与测试/报告使用）。"""
    started = time.perf_counter()
    result = GenericUnpackResult()
    if not force:
        suspect, reasons = generic_suspicion(data, hint)
        result.reasons = reasons
        if not suspect:
            result.elapsed_ms = (time.perf_counter() - started) * 1000.0
            return result
        result.attempted = True
    else:
        result.attempted = True
        result.reasons = ["force=True：跳过可疑度门槛"]

    explicit_budget = budget is not None
    fast = _fast_path_needed(data, hint)
    # Armadillo 保留旧的 SEH 流程（入口 stub 不提前掐断、handler 段 3.5s）
    legacy_seh = 'armadillo' in str(hint or '').lower()
    if explicit_budget:
        base_budget = Budget.from_value(budget)
        deep_budget = Budget(
            max_insns=max(DEEP_BUDGET.max_insns, base_budget.max_insns * 3),
            max_seconds=max(DEEP_BUDGET.max_seconds, base_budget.max_seconds * 2),
            max_api_calls=max(DEEP_BUDGET.max_api_calls, base_budget.max_api_calls),
            max_file_bytes=base_budget.max_file_bytes,
            max_dumps=base_budget.max_dumps,
        )
    else:
        # NSPack 3.x 在 block 级检测下要 2–3s 才跳 OEP；只给 1.5s 会白跑一段。
        base_budget = SLOW_BUDGET if fast else DEFAULT_BUDGET
        deep_budget = DEEP_BUDGET
    sections = _sections(data)
    mapped = _mapped_original(data)

    def _time_left() -> float:
        return SAMPLE_WALL_SECONDS - (time.perf_counter() - started)

    # ---- 第 0 段：FSG 静态 aPLib（纯静态、OEP 来自参数表，比模拟快且确定）
    static_result = _static_aplib_candidates(
        data, hint, sections, mapped, max_candidates=max_candidates
    )
    if static_result is not None:
        static_candidates, static_info, static_notes = static_result
        result.passes.append(static_info)
        result.arch = static_info.pop("_arch", "x86")
        result.notes.extend(static_notes)
        if static_candidates:
            result.candidates.extend(static_candidates)
            result.stopped_reason = "static-aplib"
            result.elapsed_ms = (time.perf_counter() - started) * 1000.0
            result.notes.append(
                f"FSG 静态 aPLib 命中：{len(static_candidates)} 个候选 / "
                f"{result.elapsed_ms:.0f}ms（跳过模拟）"
            )
            return result

    # ---- 第 0.5 段：NSPack 静态 LZMA（LZMA1 raw + stage1 jmp rel32 恢复 OEP）
    if _NS_PACK_HINT_RE.search(str(hint or "")):
        nsp_result = _static_nspack_candidates(
            data,
            hint,
            sections,
            mapped,
            max_candidates=max_candidates,
            max_seconds=min(1.5, max(0.3, _time_left())),
        )
        if nsp_result is not None:
            nsp_candidates, nsp_info, nsp_notes = nsp_result
            result.passes.append(nsp_info)
            result.notes.extend(nsp_notes)
            if nsp_candidates:
                result.candidates.extend(nsp_candidates)
                result.arch = "x86"
                result.stopped_reason = "static-nspack"
                result.elapsed_ms = (time.perf_counter() - started) * 1000.0
                result.notes.append(
                    f"NSPack 静态 LZMA 命中：{len(nsp_candidates)} 个候选 / "
                    f"{result.elapsed_ms:.0f}ms（跳过模拟）"
                )
                return result

    # ---- 第 1 段：严格 OEP（写后取指即停，候选最干净）
    dumps, info, emu = _run_pass(
        data, base_budget, name=name, stop_at_oep=True, probe_seh=probe_seh, fast=fast,
        stop_on_seh_probe=not legacy_seh,
    )
    result.passes.append(info)
    result.stopped_reason = emu.stopped_reason
    result.arch = emu.arch
    result.insns = emu.insns
    result.api_calls = emu.api_calls
    result.image_writes = info["image_writes"]
    result.api_names = emu.api_names[:20]
    result.notes.extend(emu.notes)
    oep_rva = info["oep_rva"]
    candidates, rejected = _candidates_from_dumps(
        dumps, data, sections, mapped, oep_rva, max_candidates=max_candidates
    )
    result.candidates.extend(candidates)
    if rejected:
        result.notes.append("严格段丢弃: " + "；".join(rejected[:4]))

    # 第一段没解出时，只有「真发生过大量写入 / 已有 OEP 线索 / 命中 SEH 探测」
    # 才值得再烧一段模拟；纯早崩（Upack 60 条指令、ASPack 55 万条）直接收手。
    seh_hit = getattr(emu, "seh_hit", None)
    promising = (
        not fast
        or int(info.get("image_writes") or 0) >= RETRY_MIN_IMAGE_WRITES
        or bool(info.get("oep_hints"))
        or bool(seh_hit)
    )

    # ---- 第 1.5 段：SEH 自解密 stub（0 地址写探测）→ 从注册的 handler 重新起跑
    if deep and not result.candidates and seh_hit and _time_left() > 1.2:
        dumps, info, seh_emu = _run_pass(
            data,
            _budget_with_seconds(deep_budget, min(6.0 if fast else (3.5 if legacy_seh else 4.5), _time_left() - 0.3)),
            name=name,
            stop_at_oep=True,
            probe_seh=probe_seh,
            entry_override=int(seh_hit["handler"]),
            seh_info=seh_hit,
            fast=fast,
            stop_on_seh_probe=not legacy_seh,
        )
        result.passes.append(info)
        result.stopped_reason = seh_emu.stopped_reason
        result.insns = max(result.insns, seh_emu.insns)
        result.api_calls = max(result.api_calls, seh_emu.api_calls)
        result.image_writes = max(result.image_writes, info["image_writes"])
        result.api_names = list(dict.fromkeys(result.api_names + seh_emu.api_names[:20]))
        result.notes.extend(seh_emu.notes)
        candidates, rejected = _candidates_from_dumps(
            dumps, data, sections, mapped, info["oep_rva"], max_candidates=max_candidates
        )
        result.candidates.extend(candidates)
        if rejected:
            result.notes.append("SEH 段丢弃: " + "；".join(rejected[:4]))

    # ---- 第 2 段：让壳跑完，收尾抓最终镜像 / 脏分配区里的 PE / 堆中重定位镜像
    if deep and not result.candidates and promising and _time_left() > 1.2:
        dumps, info, emu = _run_pass(
            data,
            _budget_with_seconds(deep_budget, min(6.0 if fast else (3.5 if legacy_seh else 4.5), _time_left() - 0.3)),
            name=name,
            stop_at_oep=False,
            probe_seh=probe_seh,
            reconstruct_heap_image=True,
            fast=fast,
            stop_on_seh_probe=not legacy_seh,
        )
        result.passes.append(info)
        result.stopped_reason = emu.stopped_reason
        result.insns = max(result.insns, emu.insns)
        result.api_calls = max(result.api_calls, emu.api_calls)
        result.image_writes = max(result.image_writes, info["image_writes"])
        result.api_names = list(dict.fromkeys(result.api_names + emu.api_names[:20]))
        result.notes.extend(emu.notes)
        candidates, rejected = _candidates_from_dumps(
            dumps, data, sections, mapped, info["oep_rva"], max_candidates=max_candidates
        )
        result.candidates.extend(candidates)
        if rejected:
            result.notes.append("完整段丢弃: " + "；".join(rejected[:4]))

    result.elapsed_ms = (time.perf_counter() - started) * 1000.0
    result.notes.append(
        f"通用脱壳结束：{len(result.passes)} 段 / {result.insns} 指令 / "
        f"{result.api_calls} API / {result.elapsed_ms:.0f}ms → 候选 {len(result.candidates)} 个"
    )
    return result


def generic_unpack(
    data: bytes,
    hint: str | None = None,
    budget: Budget | dict[str, Any] | None = None,
    *,
    force: bool = False,
    name: str = "sample.exe",
    deep: bool = True,
) -> list[UnpackedCandidate]:
    """通用脱壳入口：返回解出的候选载荷（解不出就是空列表，绝不伪造）。"""
    return generic_unpack_detailed(
        data, hint=hint, budget=budget, force=force, name=name, deep=deep
    ).candidates


def looks_like_generic_packer(data: bytes, hint: str | None = None) -> bool:
    """轻量门槛查询（不跑模拟），供主引擎决定要不要调用本层。"""
    return generic_suspicion(data, hint)[0]







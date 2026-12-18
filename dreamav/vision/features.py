"""Bitremal 四路输入的提取器（纯 CPU、无外部依赖落盘）。

四路输入（V5，见 docs/V5_VISION_OPT.md）
---------------------------------------
1. **RawByte**：16384 字节窗口。优先从入口点（AddressOfEntryPoint 映射到文件
   偏移）开始取；不足 16384 字节时从文件头补齐，再不足补零。图像 reshape
   （8×64×64）由 RawByte 分支自己按 config 决定，提取器只负责 16384 字节窗口。
2. **AssemblyList**：capstone 反汇编可执行节，取最多 512 条指令；每个节最多
   送 64KB 给反汇编器（V5 上限，防止在超大 .text 上做无谓切片/解码），
   遇到非法指令即停止该节的解码。指令编码为 ``mnemonic|操作数形态`` 的稳定哈希
   （2048 词表，0 为 pad）。
3. **EntropyMap**：V5 只算 256KB（头 192KB + 尾 64KB，保留 overlay 信号），
   256 字节窗香农熵后重采样为 **512** 维并归一化到 [0,1]（熵 / 8）。
   V4 旧模型兼容：``legacy=True`` 时退回「前 1MB、1024 维、仅头部」。
4. **ImportTable**：导入表 512 维。DLL 名与 ``dll!func`` 名做稳定哈希落桶，
   计数取 log1p 后按最大值归一化；DLL/函数名哈希结果按字符串缓存（同名在
   不同样本间大量重复）。

V5 的性能改动（全部有本机实测，数字见 docs/V5_VISION_OPT.md）
- 反汇编只切片 ``min(节大小, 64KB)``：旧实现按整节大小切片，26MB 文件上光是
  两三次 ``bytes`` 拷贝就能到 200ms+；
- 熵图 1MB→256KB、1024→512 维，并用一次 ``np.bincount`` 完成逐窗字节计数
  （旧实现构造 1M 个 int64 + bincount(minlength=1M)，单次约 12ms）；
- DLL/函数名稳定哈希带缓存，避免对重复 API 名反复算 SHA256；
- :func:`extract_features` 支持复用主引擎已经解析好的 ``pe`` / ``imports``
  （可选参数），避免同一份 PE 被 pefile 解析两遍。V5 实测这只省 ~1ms，
  但接口保留给主引擎接线用，见 docs/V5_VISION_OPT.md §7。

设计约束
--------
- 所有编码必须**确定性**：不使用 Python 内置 ``hash()``（受 PYTHONHASHSEED 影响）。
- 畸形 / 非 PE 输入不抛异常：raw 退化为文件头窗口，asm 全 pad，熵照常计算，
  导入全零。畸形本身在其它引擎里是信号，这里不负责判定。
- 提取器只依赖 ``pefile`` / ``capstone`` / ``numpy``；不写任何明文样本到磁盘。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import numpy as np

try:  # capstone 在少数环境可能缺失，缺了就退化为全 pad
    import capstone

    CAPSTONE_AVAILABLE = True
except Exception:  # pragma: no cover
    capstone = None  # type: ignore
    CAPSTONE_AVAILABLE = False

try:
    import pefile

    PEFILE_AVAILABLE = True
except Exception:  # pragma: no cover
    pefile = None  # type: ignore
    PEFILE_AVAILABLE = False

from ..features.utils import looks_like_pe, stable_hash

# ------------------------------------------------------------------ 维度常量（V5）
RAW_BYTES = 16384
ASM_SEQ = 512
ASM_VOCAB = 2048  # 0 = pad，1..2047 = 哈希桶
ASM_MAX_SECTION_BYTES = 64 * 1024  # 每个可执行节最多送 64KB 给 capstone
ENTROPY_WINDOW = 256
ENTROPY_SCAN_BYTES = 256 * 1024  # V5：熵图总采样字节数
ENTROPY_HEAD_BYTES = 192 * 1024  # 其中头部
ENTROPY_TAIL_BYTES = 64 * 1024  # 其中尾部（保留 overlay 信号）
ENTROPY_DIM = 512
IMPORT_DIM = 512

# V4 兼容常量（加载旧模型 bitremal_v4.pt 时用）
LEGACY_ENTROPY_SCAN_BYTES = 1 << 20
LEGACY_ENTROPY_DIM = 1024

IMAGE_SCN_MEM_EXECUTE = 0x20000000
PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B

VISION_FEATURE_VERSION = "dreamav-vision-v2"


@dataclass
class VisionFeatures:
    """一个样本的四路输入。dtype 已按缓存需要压缩。"""

    raw: np.ndarray  # uint8 (RAW_BYTES,)
    asm: np.ndarray  # uint16 (ASM_SEQ,) 0..2047
    entropy: np.ndarray  # float32 (ENTROPY_DIM,) 0..1
    imports: np.ndarray  # float32 (IMPORT_DIM,) 0..1
    stats: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, np.ndarray]:
        return {"raw": self.raw, "asm": self.asm, "entropy": self.entropy, "imports": self.imports}


# ------------------------------------------------------------------ 工具
def _entry_offset(data: bytes, pe: Any) -> int:
    """PE 入口点（AddressOfEntryPoint）映射到文件偏移；无法映射返回 0。"""
    if pe is None:
        return 0
    try:
        rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        size_of_headers = int(getattr(pe.OPTIONAL_HEADER, "SizeOfHeaders", 0) or 0)
    except Exception:
        return 0
    if rva <= 0:
        return 0
    for sec in getattr(pe, "sections", []) or []:
        try:
            va = int(sec.VirtualAddress)
            vsize = int(sec.Misc_VirtualSize)
            rawsize = int(sec.SizeOfRawData)
            ptr = int(sec.PointerToRawData)
        except Exception:
            continue
        if va <= rva < va + max(vsize, rawsize):
            off = ptr + (rva - va)
            if 0 <= off < len(data):
                return off
    if rva < size_of_headers and rva < len(data):
        return rva
    return 0


def _raw_window(data: bytes, entry: int) -> np.ndarray:
    """入口点优先的 16384 字节窗口；不足时从文件头补，仍不足补零。"""
    out = np.zeros(RAW_BYTES, dtype=np.uint8)
    n = 0
    if entry > 0:
        chunk = data[entry : entry + RAW_BYTES]
        n = min(len(chunk), RAW_BYTES)
        if n:
            out[:n] = np.frombuffer(chunk[:n], dtype=np.uint8)
    if n < RAW_BYTES:
        m = min(len(data), RAW_BYTES - n)
        if m > 0:
            out[n : n + m] = np.frombuffer(data[:m], dtype=np.uint8)
    return out


# ------------------------------------------------------------------ 汇编
_TOKEN_CACHE: dict[str, int] = {}


def _operand_class(op: str) -> str:
    """把单个操作数压成形态字符：r=寄存器, m=内存, i=立即数, x=其它。"""
    s = op.strip()
    if not s:
        return "x"
    if "[" in s:  # 内存操作数可能带 "dword ptr " 前缀
        return "m"
    if s[0].isdigit() or s[0] == "-" or s.startswith("0x"):
        return "i"
    return "r"


def instruction_token(mnemonic: str, op_str: str) -> int:
    """``mnemonic + 操作数形态`` 的稳定哈希 → 1..2047（0 保留给 pad）。"""
    ops = [o for o in op_str.split(",")] if op_str else []
    shape = ",".join(_operand_class(o) for o in ops)
    key = f"{mnemonic.lower()}|{shape}"
    token = _TOKEN_CACHE.get(key)
    if token is None:
        token = stable_hash(key, ASM_VOCAB - 1) + 1
        _TOKEN_CACHE[key] = token
    return token


def _executable_sections(pe: Any, data: bytes) -> list[tuple[int, int, int]]:
    """返回 [(VirtualAddress, 文件偏移, 长度)]，按「含入口点者优先」排序。"""
    out: list[tuple[int, int, int]] = []
    if pe is None:
        return out
    try:
        entry_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    except Exception:
        entry_rva = 0
    for sec in getattr(pe, "sections", []) or []:
        try:
            chars = int(sec.Characteristics)
            if not (chars & IMAGE_SCN_MEM_EXECUTE):
                continue
            va = int(sec.VirtualAddress)
            start = int(sec.PointerToRawData)
            size = int(sec.SizeOfRawData)
        except Exception:
            continue
        start = max(0, start)
        size = min(size, len(data) - start)
        if size <= 0:
            continue
        out.append((va, start, size))
    out.sort(key=lambda item: (0 if item[0] <= entry_rva < item[0] + item[2] else 1, item[0]))
    return out


def disassemble_sequence(
    data: bytes,
    pe: Any,
    is64: bool,
    max_section_bytes: int = ASM_MAX_SECTION_BYTES,
) -> np.ndarray:
    """反汇编可执行节，最多 512 条指令，返回 uint16 词表 id（0=pad）。

    V5 限制：每个可执行节只把前 ``max_section_bytes`` 字节交给 capstone。
    512 条 x86 指令通常只有 2~4KB，64KB 对特征没有影响，但可以避免在超大
    .text 上做整节 ``bytes`` 切片（实测 26MB 文件上这是最大单点开销）。
    capstone 的 ``disasm`` 遇到非法指令会停止迭代，本项目**不开启 skipdata**：
    跳过数据字节会继续产出伪指令 token，改变 V4 语义且没有实测收益。
    """
    out = np.zeros(ASM_SEQ, dtype=np.uint16)
    if not CAPSTONE_AVAILABLE:
        return out
    sections = _executable_sections(pe, data)
    if not sections:
        return out
    try:
        entry_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    except Exception:
        entry_rva = 0
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if is64 else capstone.CS_MODE_32)
    md.detail = False
    count = 0
    for va, start, size in sections:
        offset = start
        if va <= entry_rva < va + size:
            offset = start + (entry_rva - va)
        take = min(size, max_section_bytes)
        code = data[offset : offset + take]
        if not code:
            continue
        try:
            for insn in md.disasm(code, offset):
                out[count] = instruction_token(insn.mnemonic, insn.op_str)
                count += 1
                if count >= ASM_SEQ:
                    break
        except Exception:  # capstone 在畸形字节上偶发异常
            continue
        if count >= ASM_SEQ:
            break
    return out


# ------------------------------------------------------------------ 熵
def _window_entropy(buf: np.ndarray, exact: bool = False) -> np.ndarray:
    """逐 256 字节窗口香农熵（0..8）。exact=True 走 V4 的 float64 公式。"""
    n_win = int(buf.size // ENTROPY_WINDOW)
    if n_win <= 0:
        return np.zeros(0, dtype=np.float64)
    windows = buf[: n_win * ENTROPY_WINDOW].reshape(n_win, ENTROPY_WINDOW)
    flat = windows.astype(np.intp) + (np.arange(n_win, dtype=np.intp) * ENTROPY_WINDOW)[:, None]
    counts = np.bincount(flat.ravel(), minlength=n_win * ENTROPY_WINDOW).reshape(n_win, ENTROPY_WINDOW)
    if exact:  # V4 兼容路径：保留原来的 float64 计算，保证旧模型分数可复现
        probs = counts.astype(np.float64) / float(ENTROPY_WINDOW)
        with np.errstate(divide="ignore", invalid="ignore"):
            logp = np.where(probs > 0, np.log2(probs), 0.0)
        return -(probs * logp).sum(axis=1)
    c = counts.astype(np.float32)
    logc = np.zeros_like(c)
    np.log2(c, out=logc, where=c > 0)
    # H = 8 - (1/256) * Σ c*log2(c)，与 -(Σ p log2 p) 恒等但只需一次乘加
    return (8.0 - (c * logc).sum(axis=1) / float(ENTROPY_WINDOW)).astype(np.float64)


def entropy_map(
    data: bytes,
    dim: int = ENTROPY_DIM,
    *,
    head_bytes: int = ENTROPY_HEAD_BYTES,
    tail_bytes: int = ENTROPY_TAIL_BYTES,
    legacy: bool = False,
) -> np.ndarray:
    """滑窗熵曲线重采样到 ``dim`` 维并归一化到 [0,1]。

    V5：头 192KB + 尾 64KB；V4 兼容：前 1MB、仅头部、1024 维。
    """
    exact = bool(legacy)
    if legacy:
        head_bytes, tail_bytes, dim = LEGACY_ENTROPY_SCAN_BYTES, 0, LEGACY_ENTROPY_DIM
    out = np.zeros(dim, dtype=np.float32)
    n = len(data)
    if n == 0:
        return out
    parts: list[np.ndarray] = []
    head_n = min(n, head_bytes)
    if head_n > 0:
        parts.append(np.frombuffer(data[:head_n], dtype=np.uint8))
    tail_start = max(head_n, n - tail_bytes) if tail_bytes > 0 else n
    if tail_start < n:
        parts.append(np.frombuffer(data[tail_start:], dtype=np.uint8))
    ents = [_window_entropy(buf, exact=exact) for buf in parts]
    ents = [e for e in ents if e.size]
    if not ents:
        return out
    ent = ents[0] if len(ents) == 1 else np.concatenate(ents)
    if ent.size == 1:
        resampled = np.full(dim, ent[0], dtype=np.float64)
    else:
        grid = np.linspace(0.0, ent.size - 1, dim)
        resampled = np.interp(grid, np.arange(ent.size, dtype=np.float64), ent)
    return np.clip(resampled / 8.0, 0.0, 1.0).astype(np.float32)


# ------------------------------------------------------------------ 导入表
_NAME_HASH_CACHE: dict[str, int] = {}
_NAME_HASH_CACHE_MAX = 200_000


def _name_bucket(key: str) -> int:
    """稳定哈希 + 字符串缓存（API 名在样本间大量重复）。"""
    value = _NAME_HASH_CACHE.get(key)
    if value is None:
        if len(_NAME_HASH_CACHE) >= _NAME_HASH_CACHE_MAX:  # 只防无界增长，正常远达不到
            _NAME_HASH_CACHE.clear()
        value = stable_hash(key, IMPORT_DIM)
        _NAME_HASH_CACHE[key] = value
    return value


def import_vector(data: bytes, pe: Any, imports: Any = None) -> np.ndarray:
    """导入表 512 维哈希桶（DLL 名 + dll!func），log1p 后按最大值归一化。

    ``imports`` 可选：主引擎如果已经调用过 ``parse_import_table``，直接传
    ``list[ImportInfo]`` 可以省掉重复解析（V5 实测 mean ~0.3ms / p95 ~1.7ms）。
    """
    out = np.zeros(IMPORT_DIM, dtype=np.float32)
    if pe is None and imports is None:
        return out
    if imports is None:
        try:
            from ..features.pe_features import parse_import_table

            imports = parse_import_table(data, pe)
        except Exception:
            return out
    counts = np.zeros(IMPORT_DIM, dtype=np.float64)
    for item in imports:
        dll = (item.dll or "").lower()
        if not dll:
            continue
        counts[_name_bucket("dll:" + dll)] += 1.0
        for func in item.functions:
            if not func:
                continue
            counts[_name_bucket(f"{dll}!{func.lower()}")] += 1.0
        if item.ordinals:
            counts[_name_bucket(f"{dll}!#ord")] += float(np.log1p(item.ordinals))
    if counts.max() <= 0:
        return out
    out = np.log1p(counts).astype(np.float32)
    out /= float(out.max())
    return out


# ------------------------------------------------------------------ 主入口
def extract_features(
    data: bytes,
    *,
    pe: Any = None,
    factors: dict[str, Any] | None = None,
    imports: Any = None,
    legacy: bool = False,
) -> VisionFeatures:
    """从原始字节提取四路输入。任何解析失败都退化为安全的全零/文件头形态。

    可选参数（给主引擎复用解析结果用，V5 新增）：

    ``pe``
        已经解析好的 ``pefile.PE``（``fast_load=True`` 即可）。主引擎的
        ``PEFeatureExtractor`` 已经解析过同一份字节时可以传进来，省一次
        pefile 解析。
    ``factors``
        ``PEFeatureExtractor.extract(data).factors`` 字典。只用其中的
        ``valid_pe`` / ``is_pe64`` 提示；不改变任何特征语义。
    ``imports``
        ``parse_import_table`` 的结果列表。传了就不再重复解析导入表。
    ``legacy``
        True 时按 V4 特征（熵图 1MB / 1024 维）提取，仅供加载旧模型
        ``bitremal_v4.pt`` 或复现 V4 指标使用。
    """
    stats: dict[str, Any] = {"size": len(data), "is_pe": False, "entry": 0, "asm_count": 0, "n_sections": 0}
    validity_hint = None if factors is None else factors.get("valid_pe")
    is64 = bool((factors or {}).get("is_pe64", True))
    if pe is None and PEFILE_AVAILABLE and (validity_hint if validity_hint is not None else looks_like_pe(data)):
        try:
            pe = pefile.PE(data=data, fast_load=True)
        except Exception:
            pe = None
    if pe is not None:
        try:
            magic = int(getattr(pe.OPTIONAL_HEADER, "Magic", PE32_PLUS_MAGIC))
            is64 = magic == PE32_PLUS_MAGIC
            stats["is_pe"] = True
            stats["n_sections"] = len(getattr(pe, "sections", []) or [])
        except Exception:
            pe = None
    elif validity_hint:
        stats["is_pe"] = True

    entry = _entry_offset(data, pe) if pe is not None else 0
    stats["entry"] = int(entry)
    raw = _raw_window(data, entry)
    asm = disassemble_sequence(data, pe, is64) if pe is not None else np.zeros(ASM_SEQ, dtype=np.uint16)
    stats["asm_count"] = int(np.count_nonzero(asm))
    ent = entropy_map(data, legacy=legacy)
    imp = import_vector(data, pe, imports=imports)
    # 注意：pefile.PE(data=...) 没有 mmap 句柄，不需要 close()；
    # pefile.close() 内部会强制 gc.collect()，逐样本调用会白白多 5ms/样本。
    pe = None
    return VisionFeatures(raw=raw, asm=asm, entropy=ent, imports=imp, stats=stats)


def feature_spec() -> dict[str, Any]:
    """供缓存 meta / 文档 / 推理端对齐的维度说明。"""
    return {
        "version": VISION_FEATURE_VERSION,
        "raw_bytes": RAW_BYTES,
        "asm_seq": ASM_SEQ,
        "asm_vocab": ASM_VOCAB,
        "asm_pad_id": 0,
        "asm_max_section_bytes": ASM_MAX_SECTION_BYTES,
        "entropy_dim": ENTROPY_DIM,
        "entropy_window": ENTROPY_WINDOW,
        "entropy_scan_bytes": ENTROPY_SCAN_BYTES,
        "entropy_head_bytes": ENTROPY_HEAD_BYTES,
        "entropy_tail_bytes": ENTROPY_TAIL_BYTES,
        "import_dim": IMPORT_DIM,
        "raw_policy": "entry_point_first_then_file_head",
    }

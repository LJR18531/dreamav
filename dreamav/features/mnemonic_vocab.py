"""TriplePrism mnemonic 词表与语义类别。

ID 必须与 TriplePrism 的 ``Mnemonics`` 枚举完全一致；这里从本地头文件生成一次，
并把结果缓存到 ``data/models/ecsa_v2_vocab.json``，推理时不依赖源码树。
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HEADER = ROOT / "data/external/TriplePrism-master/include/tripleprism/mnemonics.hpp"
VOCAB_JSON = ROOT / "data/models/ecsa_v2_vocab.json"

PAD_ID = 0
MASK_ID = 875
VOCAB_SIZE = 876
N_CATEGORIES = 12
CATEGORY_NAMES = (
    "invalid", "control", "stack", "data", "arith", "simd",
    "system", "crypto", "string", "cond", "fpu", "misc",
)

# 需要在通用规则之前判断的精确名字。
_CONTROL = {
    "CALL", "CALLF", "LCALL", "JMP", "JMPF", "LJMP", "JMPE", "RET", "RETF",
    "IRET", "IRETD", "IRETQ", "IRETW", "INT", "INT1", "INT3", "INTO",
    "SYSCALL", "SYSENTER", "SYSEXIT", "SYSRET", "UD0", "UD1", "UD2", "HLT",
    "XBEGIN", "XEND", "VMCALL", "VMLAUNCH", "VMRESUME", "RSM",
}
_STRING = {
    "MOVSB", "MOVSD", "MOVSQ", "MOVSW", "CMPSB", "CMPSD", "CMPSQ", "CMPSW",
    "STOSB", "STOSD", "STOSQ", "STOSW", "LODSB", "LODSD", "LODSQ", "LODSW",
    "SCASB", "SCASD", "SCASQ", "SCASW", "INSB", "INSD", "INSW",
    "OUTSB", "OUTSD", "OUTSW",
}
_SYSTEM = {
    "VERR", "VERW",
    "CLI", "STI", "CLD", "STD", "CPUID", "RDTSC", "RDTSCP", "RDMSR", "WRMSR",
    "RDPMC", "RDRAND", "RDSEED", "RDPID", "IN", "OUT", "LGDT", "LIDT", "LLDT",
    "LMSW", "CLTS", "INVD", "INVLPG", "WBINVD", "XSAVE", "XRSTOR", "XSAVEOPT",
    "XSAVEC", "XSAVES", "XRSTORS", "XSETBV", "XGETBV", "VMXON", "VMXOFF",
    "VMCLEAR", "VMPTRLD", "VMPTRST", "VMREAD", "VMWRITE", "MONITOR", "MWAIT",
    "MONITORX", "MWAITX", "SWAPGS", "RDFSBASE", "RDGSBASE", "WRFSBASE",
    "WRGSBASE", "LFENCE", "MFENCE", "SFENCE", "CLFLUSH", "CLFLUSHOPT", "CLWB",
    "GETSEC", "WAIT", "WBINVD", "ENDBR32", "ENDBR64", "PAUSE", "NOP",
}
_CRYPTO = {"AESENC", "AESENCLAST", "AESDEC", "AESDECLAST", "AESIMC",
           "AESKEYGENASSIST", "PCLMULQDQ", "VPCLMULQDQ", "CRC32",
           "VAESENC", "VAESENCLAST", "VAESDEC", "VAESDECLAST", "VAESIMC",
           "VAESKEYGENASSIST"}
_FPU = {"FPU", "MMX3DNOW", "EMMS", "FEMMS", "WAIT"}
_ARITH_PREFIX = (
    "ADD", "ADC", "SUB", "SBB", "MUL", "IMUL", "DIV", "IDIV", "INC", "DEC",
    "NEG", "CMP", "TEST", "AND", "OR", "XOR", "NOT", "SAL", "SAR", "SHL",
    "SHR", "ROL", "ROR", "RCL", "RCR", "BT", "BSF", "BSR", "BSWAP", "POPCNT",
    "LZCNT", "TZCNT", "BEXTR", "BLSI", "BLSMSK", "BLSR", "BZHI", "ANDN",
    "MULX", "PDEP", "PEXT", "RORX", "SARX", "SHLX", "SHRX", "XADD", "XCHG",
)
_DATA_PREFIX = ("MOV", "LEA", "LODS", "STOS", "CMPS", "SCAS", "INS", "OUTS",
                "PUSH", "POP", "ENTER", "LEAVE", "BOUND")
_SIMD_PREFIX = ("V", "P", "MOVD", "MOVQ", "MOVAP", "MOVUP", "MOVSS", "MOVSD",
                "ADDPS", "ADDPD", "ADDSS", "ADDSD", "SUBPS", "SUBPD", "SUBSS",
                "SUBSD", "MULPS", "MULPD", "MULSS", "MULSD", "DIVPS", "DIVPD",
                "DIVSS", "DIVSD", "MINPS", "MINPD", "MAXPS", "MAXPD", "SQRT",
                "RSQRT", "RCP", "CMPPS", "CMPPD", "CMPSS", "SHUF", "UNPCK",
                "PACK", "PADD", "PSUB", "PAND", "POR", "PXOR", "PCMP", "PMUL",
                "PSLL", "PSRL", "PSRA", "PSHUF", "PMOV", "PINS", "PEXTR",
                "PHADD", "PHSUB", "PABS", "MASKMOV", "BLEND", "PERM", "CVT",
                "ROUND", "DPPS", "DPPD", "MPSAD", "PALIGN", "PTEST", "EXTRACT",
                "INSERT", "LDDQU")


def parse_mnemonic_names(header: Path = HEADER) -> list[str]:
    text = header.read_text(encoding="utf-8")
    body = text.split("#define TRIPLEPRISM_MNEMONIC_LIST(X)", 1)[1]
    body = body.split("namespace tripleprism", 1)[0]
    names = re.findall(r"X\(([A-Z0-9_]+)\)", body)
    if len(names) < 875:
        raise RuntimeError(f"TriplePrism 词表解析失败: {len(names)}")
    return names[:875]


def category_for(name: str) -> int:
    if name == "INVALID":
        return 0
    if name == "POPCNT":
        return 4
    if name in _CRYPTO:
        return 7
    if name in _FPU:
        return 10
    if name in _CONTROL or name.startswith("J") or name.startswith("LOOP"):
        return 1
    if name.startswith("CMOV") or name.startswith("SET"):
        return 9
    if name in _STRING:
        return 8
    if name in _SYSTEM or name.startswith("PREFETCH"):
        return 6
    if name.startswith("PUSH") or name.startswith("POP") or name in {"ENTER", "LEAVE", "LEA"}:
        return 2
    if name.startswith("MOV") or name.startswith("LODS") or name.startswith("STOS"):
        return 3
    if name.startswith(_ARITH_PREFIX):
        return 4
    # SIMD/AVX 名字很多，放在通用整数指令之后判断，避免把 POPCNT 等误分。
    if name.startswith(_SIMD_PREFIX) or name.startswith("VCVT") or name.startswith("VPERM"):
        return 5
    if name.startswith("P") and not name.startswith(("PUSH", "POP", "PREFETCH")):
        return 5
    if name.startswith("V"):
        return 5
    return 11


def build_vocab() -> dict:
    names = parse_mnemonic_names()
    cats = [category_for(n) for n in names]
    cats.append(0)  # MASK_ID 的类别：invalid/unknown
    return {
        "vocab_size": VOCAB_SIZE,
        "pad_id": PAD_ID,
        "mask_id": MASK_ID,
        "names": names,
        "categories": cats,
        "category_names": list(CATEGORY_NAMES),
        "source": str(HEADER.relative_to(ROOT)),
    }


def normalize_tokens(T, mask_id: int = MASK_ID):
    """把序列内部的 0（解码失败/unknown）与尾部 padding 分开。

    TriplePrism 用 ``MN_INVALID=0`` 表示无法命名的字节；原缓存直接把它和
    padding 都当 0，导致内部空洞被 attention mask 掉。这里把“最后一个非零
    token 之前”的 0 改成 ``MASK_ID``，只让尾部 0 继续作为 padding。
    """
    import numpy as np

    arr = np.asarray(T, dtype=np.int16).copy()
    if arr.ndim != 2:
        raise ValueError("T 必须是 (N,L)")
    nz = arr != 0
    has = nz.any(axis=1)
    last = np.where(has, arr.shape[1] - 1 - np.argmax(nz[:, ::-1], axis=1), -1)
    pos = np.arange(arr.shape[1])[None, :]
    internal_zero = (arr == 0) & (pos <= last[:, None])
    arr[internal_zero] = mask_id
    return arr


def load_vocab(path: Path = VOCAB_JSON, build: bool = True) -> dict:
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    if not build:
        raise FileNotFoundError(path)
    data = build_vocab()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return data

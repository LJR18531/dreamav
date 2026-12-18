"""PE 结构序列 tokenizer：PE 字节 -> 固定 ``192 x 16`` 的 token 特征矩阵。

设计目标
--------
现有树模型看 1653 维手工特征、CNN 看原始字节；本模块提供**第三种视角**：
把 PE 的「结构事件」（节区 / 导入 / 分块字节统计 / 头部标量 / 数据目录）
排成一条定长 192 token 的序列，交给一个小型注意力模型学习 token 之间的
组合关系（例如「高熵可写节区 + 可疑导入 + 无证书」）。

约束（与仓库既有约定一致）
--------------------------
* **只在内存解析 PE**，绝不落地、绝不执行样本；
* 解析失败返回全零矩阵 + ``ok=False``，**不抛异常**，不中断整批抽取；
* 输出固定形状、固定 dtype（float16），数值全部裁剪到 [0, 1]，便于模型直接吃。

16 维布局
---------
token 0-15   节区（最多 16 个）::

    f0  Shannon 熵 / 8
    f1  log2(1 + 原始大小) / 32
    f2  log2(1 + 虚拟大小) / 32
    f3  可写 (MEM_WRITE)
    f4  可执行 (MEM_EXECUTE)
    f5  原始偏移 / 文件大小
    f6  填充率 = max(0, 虚拟大小 - 原始大小) / 虚拟大小
    f7  零字节率
    f8-f15  节区名 BLAKE2b-64 的 8 个字节 / 255

    （规范里「熵」与「熵/8」是同一个量的两种刻度；16 维上限下合并为 f0，
    把省出来的维度留给 8 维名字哈希。）

token 16-47  导入 DLL 名（最多 32 个）::

    f0-f7   DLL 名 BLAKE2b-64 的 8 个字节 / 255
    f8      log1p(该 DLL 的导入函数数) / 6
    f9      log1p(序号导入数) / 4
    f10     存在标志

token 48-79  导入函数名（最多 32 个）::

    f0-f7   函数名 BLAKE2b-64 的 8 个字节 / 255
    f8      存在标志
    f9      是否序号导入
    f10     所属 DLL 的序号 / 32

token 80-143 文件 4KB 窗口（最多 64 个；超过 64 个窗口时均匀抽样覆盖全文）::

    f0  窗口熵 / 8
    f1  可打印字节率（0x20-0x7e + \\t\\n\\r）
    f2  零字节率
    f3  高熵比例（窗口内 1KB 子块中熵 > 7.0 的占比）
    f4-f11  字节直方图 8 桶（每桶 32 个字节值）的占比
    f12 窗口字节数 / 文件大小
    f13 窗口序号 / 63
    f14 窗口起始偏移 / 文件大小
    f15 平均字节值 / 255

token 144-151 头部 8 个标量（每个 token 用 f0=值，f1=可用标志）::

    144 PE32+、145 节区数/96、146 子系统/16、147 DLL 特征位 popcount/16、
    148 时间戳异常（0/未来/1980 年前）、149 log2(1+大小)/32、
    150 校验和有效、151 是否 .NET

token 152-167 16 个数据目录（资源/重定位/调试/证书/...）::

    f0 存在、f1 log1p(大小)/32、f2 大小/文件大小

token 168-191 补零。
"""

from __future__ import annotations

import hashlib
import math
import time
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pefile

# ---------------------------------------------------------------- 常量
SEQ_LEN = 192
TOKEN_DIM = 16

N_SECTION_TOKENS = 16
SECTION_START = 0
DLL_START = 16
N_DLL_TOKENS = 32
FUNC_START = 48
N_FUNC_TOKENS = 32
WINDOW_START = 80
N_WINDOW_TOKENS = 64
WINDOW_BYTES = 4096
HEADER_START = 144
N_HEADER_TOKENS = 8
DIR_START = 152
N_DIR_TOKENS = 16
TRAILER_START = DIR_START + N_DIR_TOKENS  # 168，之后补零

# 单个样本最多读入的字节数。窗口只取前 64 个（最多 256KB），导入/节表都在
# 头部附近；64MB 已足够覆盖所有结构信息，同时避免 6 个进程各读几百 MB。
MAX_READ_BYTES = 64 * 1024 * 1024
# 节区熵只抽样前 64KB，避免对 286MB 样本做无意义的全量统计。
SECTION_SAMPLE_BYTES = 64 * 1024
# 导入目录大小超过该阈值时跳过（畸形样本可能声明巨大的导入表，拖垮 pefile）。
MAX_IMPORT_DIR_BYTES = 4 * 1024 * 1024
# 高熵判定阈值（bit/byte）。加密/压缩数据通常 > 7.0。
HIGH_ENTROPY_THRESHOLD = 7.0
HIGH_ENTROPY_BLOCK = 1024

DIRECTORY_NAMES = (
    "export",
    "import",
    "resource",
    "exception",
    "security",  # 即证书表（文件偏移而非 RVA）
    "basereloc",
    "debug",
    "architecture",
    "globalptr",
    "tls",
    "load_config",
    "bound_import",
    "iat",
    "delay_import",
    "com_descriptor",  # .NET
    "reserved",
)

_IMAGE_SCN_MEM_WRITE = 0x80000000
_IMAGE_SCN_MEM_EXECUTE = 0x20000000


@dataclass
class SeqTokenizeResult:
    """一次 tokenize 的真实结果（不抛异常，失败也返回合法形状）。"""

    tokens: np.ndarray
    ok: bool
    error: str = ""
    n_sections: int = 0
    n_dlls: int = 0
    n_funcs: int = 0
    n_windows: int = 0
    truncated: bool = False
    elapsed_ms: float = 0.0
    factors: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------- 基础工具
def zero_tokens() -> np.ndarray:
    """全零 token 矩阵（解析失败的兜底输出）。"""
    return np.zeros((SEQ_LEN, TOKEN_DIM), dtype=np.float16)


def _entropy_from_u8(arr: np.ndarray) -> float:
    """uint8 数组的 Shannon 熵（bit/byte，0..8）。"""
    if arr.size == 0:
        return 0.0
    counts = np.bincount(arr, minlength=256).astype(np.float64)
    counts = counts[counts > 0]
    p = counts / arr.size
    return float(-(p * np.log2(p)).sum())


def _u8(data: bytes) -> np.ndarray:
    return np.frombuffer(data, dtype=np.uint8)


def _hash_dims(name: bytes, dims: int = 8) -> np.ndarray:
    """名字 -> BLAKE2b-64 稳定哈希 -> dims 个 [0,1] 浮点。"""
    normalized = name.strip().lower()
    digest = hashlib.blake2b(normalized, digest_size=8).digest()
    return np.frombuffer(digest, dtype=np.uint8)[:dims].astype(np.float32) / 255.0


def _ratio(num: float, den: float) -> float:
    if den <= 0:
        return 0.0
    return float(min(max(num / den, 0.0), 1.0))


def _log_norm(value: float, bits: int = 32) -> float:
    """log2(1+value)/bits，把任意大小压到 [0,1]。"""
    if value <= 0:
        return 0.0
    return float(min(math.log2(1.0 + float(value)) / bits, 1.0))


def _popcount(value: int) -> int:
    return int(bin(int(value) & 0xFFFFFFFF).count("1"))


def _checksum_valid(data: bytes, pe: "pefile.PE") -> tuple[bool, str]:
    """用 numpy 快速复算 PE 校验和（零化 CheckSum 字段后按 16 位字求和）。

    与 ``pefile.PE.verify_checksum`` 的算法一致：32 位累加 + 两次进位折叠 +
    文件长度；这里向量化实现，避免对 64MB 文件做 1600 万次 Python 循环。
    """
    opt = pe.OPTIONAL_HEADER
    stored = int(getattr(opt, "CheckSum", 0) or 0)
    if stored == 0:
        return False, "checksum_zero"
    try:
        offset = int(opt.get_field_absolute_offset("CheckSum"))
    except Exception:
        return False, "no_checksum_field"
    if offset < 0 or offset + 4 > len(data):
        return False, "checksum_out_of_range"
    n_words = len(data) // 2
    if n_words == 0:
        return False, "empty"
    words = np.frombuffer(data[: n_words * 2], dtype="<u2").astype(np.uint64)
    total = int(words.sum())
    # 去掉 CheckSum 字段本身（4 字节 = 2 个 16 位字）
    cs_word = offset // 2
    if cs_word + 2 <= n_words and offset % 2 == 0:
        total -= int(words[cs_word]) + int(words[cs_word + 1])
    # 两次进位折叠，然后加文件长度
    for _ in range(2):
        total = (total & 0xFFFF) + (total >> 16)
    if len(data) % 2:
        total += data[-1]
    calc = (total + len(data)) & 0xFFFFFFFF
    return calc == stored, "ok" if calc == stored else "mismatch"


# ---------------------------------------------------------------- 各段填充
def _fill_sections(tokens: np.ndarray, pe: "pefile.PE", data: bytes, file_size: int) -> tuple[int, int]:
    sections = list(getattr(pe, "sections", []) or [])
    n = 0
    for i, sec in enumerate(sections[:N_SECTION_TOKENS]):
        try:
            raw_size = int(getattr(sec, "SizeOfRawData", 0) or 0)
            virt_size = int(getattr(sec, "Misc_VirtualSize", 0) or 0)
            raw_ptr = int(getattr(sec, "PointerToRawData", 0) or 0)
            chars = int(getattr(sec, "Characteristics", 0) or 0)
            name = bytes(getattr(sec, "Name", b""))
        except Exception:
            continue
        raw = data[raw_ptr : raw_ptr + min(raw_size, SECTION_SAMPLE_BYTES)] if raw_ptr < len(data) else b""
        ent = _entropy_from_u8(_u8(raw)) if raw else 0.0
        zero_ratio = float((_u8(raw) == 0).mean()) if raw else 0.0
        pad_ratio = _ratio(max(0, virt_size - raw_size), max(virt_size, 1))
        vec = np.zeros(TOKEN_DIM, dtype=np.float32)
        vec[0] = ent / 8.0
        vec[1] = _log_norm(raw_size)
        vec[2] = _log_norm(virt_size)
        vec[3] = 1.0 if chars & _IMAGE_SCN_MEM_WRITE else 0.0
        vec[4] = 1.0 if chars & _IMAGE_SCN_MEM_EXECUTE else 0.0
        vec[5] = _ratio(raw_ptr, file_size)
        vec[6] = pad_ratio
        vec[7] = zero_ratio
        vec[8:16] = _hash_dims(name, 8)
        tokens[SECTION_START + i] = vec.astype(np.float16)
        n += 1
    return n, len(sections)


def _fill_imports(
    tokens: np.ndarray, pe: "pefile.PE"
) -> tuple[int, int, int]:
    """填充 DLL / 函数 token，返回 (dll 数, 函数数, 目录声明数)。"""
    try:
        import_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        if int(getattr(import_dir, "Size", 0) or 0) > MAX_IMPORT_DIR_BYTES:
            return 0, 0, 0
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
    except Exception:
        pass
    entries = list(getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or [])
    flat: list[tuple[int, str, bool]] = []  # (dll 序号, 名字, 是否序号导入)
    n_dlls = 0
    for di, entry in enumerate(entries[:N_DLL_TOKENS]):
        try:
            dll_name = bytes(getattr(entry, "dll", b"") or b"")
            imports = list(getattr(entry, "imports", []) or [])
        except Exception:
            continue
        n_ord = sum(1 for imp in imports if getattr(imp, "name", None) is None)
        vec = np.zeros(TOKEN_DIM, dtype=np.float32)
        vec[0:8] = _hash_dims(dll_name, 8)
        vec[8] = min(math.log1p(len(imports)) / 6.0, 1.0)
        vec[9] = min(math.log1p(n_ord) / 4.0, 1.0)
        vec[10] = 1.0
        tokens[DLL_START + di] = vec.astype(np.float16)
        n_dlls += 1
        for imp in imports:
            if len(flat) >= N_FUNC_TOKENS:
                break
            name = getattr(imp, "name", None)
            if name:
                fname, ordinal = bytes(name), False
            else:
                ordinal_val = getattr(imp, "ordinal", 0) or 0
                fname, ordinal = f"ord_{ordinal_val}".encode("ascii", "ignore"), True
            flat.append((di, fname, ordinal))
        if len(flat) >= N_FUNC_TOKENS:
            break
    for fi, (di, fname, ordinal) in enumerate(flat[:N_FUNC_TOKENS]):
        vec = np.zeros(TOKEN_DIM, dtype=np.float32)
        vec[0:8] = _hash_dims(fname, 8)
        vec[8] = 1.0
        vec[9] = 1.0 if ordinal else 0.0
        vec[10] = _ratio(di, 32)
        tokens[FUNC_START + fi] = vec.astype(np.float16)
    return n_dlls, len(flat), len(entries)


def _fill_windows(tokens: np.ndarray, data: bytes, file_size: int) -> int:
    """按 4KB 切窗，最多 64 个；窗口数超过 64 时均匀抽样覆盖全文。"""
    total = len(data)
    if total == 0:
        return 0
    n_all = (total + WINDOW_BYTES - 1) // WINDOW_BYTES
    if n_all <= N_WINDOW_TOKENS:
        starts = [i * WINDOW_BYTES for i in range(n_all)]
    else:
        idx = np.linspace(0, n_all - 1, N_WINDOW_TOKENS).round().astype(int)
        starts = [int(i) * WINDOW_BYTES for i in idx]
    arr = _u8(data)
    for wi, start in enumerate(starts[:N_WINDOW_TOKENS]):
        chunk = arr[start : start + WINDOW_BYTES]
        if chunk.size == 0:
            continue
        ent = _entropy_from_u8(chunk)
        printable = float(
            np.count_nonzero(
                ((chunk >= 0x20) & (chunk <= 0x7E)) | (chunk == 0x09) | (chunk == 0x0A) | (chunk == 0x0D)
            )
        ) / chunk.size
        zero_ratio = float(np.count_nonzero(chunk == 0)) / chunk.size
        hist = np.bincount(chunk >> 5, minlength=8).astype(np.float32) / chunk.size
        # 高熵比例：1KB 子块里熵 > 阈值的占比
        n_blocks = 0
        n_high = 0
        for bs in range(0, chunk.size, HIGH_ENTROPY_BLOCK):
            block = chunk[bs : bs + HIGH_ENTROPY_BLOCK]
            if block.size < HIGH_ENTROPY_BLOCK // 4:
                continue
            n_blocks += 1
            if _entropy_from_u8(block) > HIGH_ENTROPY_THRESHOLD:
                n_high += 1
        vec = np.zeros(TOKEN_DIM, dtype=np.float32)
        vec[0] = ent / 8.0
        vec[1] = printable
        vec[2] = zero_ratio
        vec[3] = (n_high / n_blocks) if n_blocks else 0.0
        vec[4:12] = hist
        vec[12] = _ratio(chunk.size, file_size)
        vec[13] = _ratio(wi, max(N_WINDOW_TOKENS - 1, 1))
        vec[14] = _ratio(start, file_size)
        vec[15] = float(chunk.mean()) / 255.0
        tokens[WINDOW_START + wi] = vec.astype(np.float16)
    return min(len(starts), N_WINDOW_TOKENS)


def _fill_header(tokens: np.ndarray, pe: "pefile.PE", data: bytes, file_size: int) -> dict[str, Any]:
    opt = pe.OPTIONAL_HEADER
    fh = pe.FILE_HEADER
    is64 = int(getattr(opt, "Magic", 0) or 0) == 0x20B
    n_sections = int(getattr(fh, "NumberOfSections", 0) or 0)
    subsystem = int(getattr(opt, "Subsystem", 0) or 0)
    dll_chars = int(getattr(opt, "DllCharacteristics", 0) or 0)
    timestamp = int(getattr(fh, "TimeDateStamp", 0) or 0)
    now = time.time()
    ts_anomaly = 1.0 if (timestamp == 0 or timestamp > now + 86400 or timestamp < 315532800) else 0.0
    checksum_ok, checksum_note = _checksum_valid(data, pe)
    try:
        com = opt.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
        is_dotnet = 1.0 if int(getattr(com, "Size", 0) or 0) > 0 else 0.0
    except Exception:
        is_dotnet = 0.0
    values = (
        (1.0 if is64 else 0.0, 1.0),
        (min(n_sections / 96.0, 1.0), 1.0),
        (min(subsystem / 16.0, 1.0), 1.0),
        (min(_popcount(dll_chars) / 16.0, 1.0), 1.0),
        (ts_anomaly, _ratio(timestamp, 2**32)),
        (_log_norm(file_size), 1.0),
        (1.0 if checksum_ok else 0.0, 1.0),
        (is_dotnet, 1.0),
    )
    for i, (value, valid) in enumerate(values[:N_HEADER_TOKENS]):
        tokens[HEADER_START + i, 0] = np.float16(value)
        tokens[HEADER_START + i, 1] = np.float16(valid)
    return {
        "is64": bool(is64),
        "n_sections": n_sections,
        "subsystem": subsystem,
        "dll_characteristics": dll_chars,
        "timestamp": timestamp,
        "timestamp_anomaly": bool(ts_anomaly),
        "checksum_valid": bool(checksum_ok),
        "checksum_note": checksum_note,
        "is_dotnet": bool(is_dotnet),
    }


def _fill_directories(tokens: np.ndarray, pe: "pefile.PE", file_size: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    opt = pe.OPTIONAL_HEADER
    for i in range(N_DIR_TOKENS):
        try:
            d = opt.DATA_DIRECTORY[i]
            size = int(getattr(d, "Size", 0) or 0)
            addr = int(getattr(d, "VirtualAddress", 0) or 0)
        except Exception:
            size, addr = 0, 0
        exists = 1.0 if (size > 0 and addr > 0) else 0.0
        tokens[DIR_START + i, 0] = np.float16(exists)
        tokens[DIR_START + i, 1] = np.float16(_log_norm(size))
        tokens[DIR_START + i, 2] = np.float16(_ratio(size, file_size))
        out.append({"name": DIRECTORY_NAMES[i], "exists": bool(exists), "size": size})
    return out


# ---------------------------------------------------------------- 主入口
def tokenize_pe(data: bytes, declared_size: int | None = None) -> SeqTokenizeResult:
    """PE 字节 -> (192, 16) float16 token 矩阵。

    * 成功：``ok=True``；
    * 任何解析失败：``ok=False`` + 全零矩阵，``error`` 说明原因；
    * 永不抛异常（除非 base 层内存错误），可直接在批处理里逐条调用。
    """
    started = time.perf_counter()
    tokens = zero_tokens()
    file_size = int(declared_size) if declared_size and declared_size > 0 else len(data)
    try:
        if not data or len(data) < 0x40:
            return SeqTokenizeResult(tokens, False, "empty_or_too_short", elapsed_ms=(time.perf_counter() - started) * 1000)
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as exc:  # 畸形 PE / 截断文件 / pefile 内部错误
        return SeqTokenizeResult(
            tokens, False, f"{type(exc).__name__}: {exc}"[:200],
            elapsed_ms=(time.perf_counter() - started) * 1000,
        )
    try:
        n_sections, declared_sections = _fill_sections(tokens, pe, data, file_size)
        n_dlls, n_funcs, declared_dlls = _fill_imports(tokens, pe)
        n_windows = _fill_windows(tokens, data, file_size)
        header = _fill_header(tokens, pe, data, file_size)
        dirs = _fill_directories(tokens, pe, file_size)
        truncated = file_size > len(data)
        # 所有值裁剪到 [0,1]：异常 PE 的字段可能给出越界值
        np.clip(tokens, 0.0, 1.0, out=tokens)
        return SeqTokenizeResult(
            tokens=tokens,
            ok=True,
            error="",
            n_sections=n_sections,
            n_dlls=n_dlls,
            n_funcs=n_funcs,
            n_windows=n_windows,
            truncated=truncated,
            elapsed_ms=(time.perf_counter() - started) * 1000,
            factors={
                "header": header,
                "declared_sections": declared_sections,
                "declared_dlls": declared_dlls,
                "directories": dirs,
                "file_size": file_size,
                "read_bytes": len(data),
            },
        )
    except Exception as exc:  # 极端畸形结构兜底：结构解析失败但也算失败样本
        return SeqTokenizeResult(
            zero_tokens(), False, f"{type(exc).__name__}: {exc}"[:200],
            elapsed_ms=(time.perf_counter() - started) * 1000,
        )
    finally:
        try:
            pe.close()
        except Exception:
            pass


def layout() -> list[dict[str, Any]]:
    """token 区间说明（文档/测试用）。"""
    return [
        {"name": "sections", "start": SECTION_START, "end": DLL_START, "count": N_SECTION_TOKENS},
        {"name": "import_dlls", "start": DLL_START, "end": FUNC_START, "count": N_DLL_TOKENS},
        {"name": "import_funcs", "start": FUNC_START, "end": WINDOW_START, "count": N_FUNC_TOKENS},
        {"name": "byte_windows", "start": WINDOW_START, "end": HEADER_START, "count": N_WINDOW_TOKENS},
        {"name": "header_scalars", "start": HEADER_START, "end": DIR_START, "count": N_HEADER_TOKENS},
        {"name": "data_directories", "start": DIR_START, "end": TRAILER_START, "count": N_DIR_TOKENS},
        {"name": "padding", "start": TRAILER_START, "end": SEQ_LEN, "count": SEQ_LEN - TRAILER_START},
    ]

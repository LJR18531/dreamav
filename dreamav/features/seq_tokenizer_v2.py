"""PE 结构序列 tokenizer v2：192 × 33（32 特征 + 1 有效位）。

相对 v1 的变化（为 seq_attn v2 服务）：

1. **有效位**：每个 token 第 32 维是 ``valid``，模型不再把 padding 和真实零值
   混在一起；段/导入/窗口槽位为空时置 0。
2. **字节 n-gram 草图**：每个 4KB 字节窗口额外 16 维 3-gram 哈希桶计数，
   保留局部字节顺序信息（v1 只有熵/直方图等无序统计）。
3. **全局摘要 token**（位置 168）：整文件熵、overlay 比例、Rich header、证书、
   调试目录、节区/导入计数、W+X 节区比例、.NET、校验和、时间戳异常、
   DLL 标志、导出/TLS 标志，以及文件头 1KB 的 3-gram 草图。
4. 其余 0–167 的布局与 v1 完全一致，便于对照和复用可视化。

安全约束不变：只在内存解析，失败返回全零 + ``ok=False``，不抛异常。
"""

from __future__ import annotations

import hashlib
import math
import time
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pefile

SEQ_LEN = 192
FEATURE_DIM = 32
TOKEN_DIM = 33
VALID_INDEX = 32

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
SUMMARY_START = 168
N_SUMMARY_TOKENS = 1
TRAILER_START = SUMMARY_START + N_SUMMARY_TOKENS  # 169

MAX_READ_BYTES = 64 * 1024 * 1024
SECTION_SAMPLE_BYTES = 64 * 1024
MAX_IMPORT_DIR_BYTES = 4 * 1024 * 1024
HIGH_ENTROPY_THRESHOLD = 7.0
HIGH_ENTROPY_BLOCK = 1024

SEGMENT_NAMES = ("section", "dll", "func", "window", "header", "dir", "summary")
N_SEGMENTS = len(SEGMENT_NAMES)

DIRECTORY_NAMES = (
    "export", "import", "resource", "exception", "security", "basereloc",
    "debug", "architecture", "globalptr", "tls", "load_config", "bound_import",
    "iat", "delay_import", "com_descriptor", "reserved",
)

_IMAGE_SCN_MEM_WRITE = 0x80000000
_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_FILE_DLL = 0x2000


@dataclass
class SeqTokenizeResultV2:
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


def zero_tokens() -> np.ndarray:
    return np.zeros((SEQ_LEN, TOKEN_DIM), dtype=np.float16)


def segment_ids() -> np.ndarray:
    """每个位置的段 id；padding = -1。"""
    ids = np.full(SEQ_LEN, -1, dtype=np.int8)
    ids[SECTION_START : SECTION_START + N_SECTION_TOKENS] = 0
    ids[DLL_START : DLL_START + N_DLL_TOKENS] = 1
    ids[FUNC_START : FUNC_START + N_FUNC_TOKENS] = 2
    ids[WINDOW_START : WINDOW_START + N_WINDOW_TOKENS] = 3
    ids[HEADER_START : HEADER_START + N_HEADER_TOKENS] = 4
    ids[DIR_START : DIR_START + N_DIR_TOKENS] = 5
    ids[SUMMARY_START : SUMMARY_START + N_SUMMARY_TOKENS] = 6
    return ids


def within_positions() -> np.ndarray:
    """每个位置在所属段内的序号；padding = 0。"""
    pos = np.zeros(SEQ_LEN, dtype=np.int16)
    for start, n in (
        (SECTION_START, N_SECTION_TOKENS),
        (DLL_START, N_DLL_TOKENS),
        (FUNC_START, N_FUNC_TOKENS),
        (WINDOW_START, N_WINDOW_TOKENS),
        (HEADER_START, N_HEADER_TOKENS),
        (DIR_START, N_DIR_TOKENS),
        (SUMMARY_START, N_SUMMARY_TOKENS),
    ):
        pos[start : start + n] = np.arange(n, dtype=np.int16)
    return pos


def _entropy_from_u8(arr: np.ndarray) -> float:
    if arr.size == 0:
        return 0.0
    counts = np.bincount(arr, minlength=256).astype(np.float64)
    counts = counts[counts > 0]
    p = counts / arr.size
    return float(-(p * np.log2(p)).sum())


def _hash_dims(name: bytes, dims: int = 8) -> np.ndarray:
    normalized = name.strip().lower()
    digest = hashlib.blake2b(normalized, digest_size=8).digest()
    return np.frombuffer(digest, dtype=np.uint8)[:dims].astype(np.float32) / 255.0


def _ratio(num: float, den: float) -> float:
    if den <= 0:
        return 0.0
    return float(min(max(num / den, 0.0), 1.0))


def _log_norm(value: float, bits: int = 32) -> float:
    if value <= 0:
        return 0.0
    return float(min(math.log2(1.0 + float(value)) / bits, 1.0))


def _popcount(value: int) -> int:
    return int(bin(int(value) & 0xFFFFFFFF).count("1"))


def _trigram_sketch(data: bytes, bins: int = 16) -> np.ndarray:
    """3-gram 哈希桶计数（归一化），保留局部字节顺序。

    4KB 窗口内约 4k 个 trigram，纯 numpy 计算；bins=16 时每维约 0~0.2，
    适合作为 token 的额外 16 维。失败/过短返回全零。
    """
    out = np.zeros(bins, dtype=np.float32)
    n = len(data)
    if n < 3:
        return out
    a = np.frombuffer(data, dtype=np.uint8).astype(np.uint32)
    with np.errstate(over="ignore"):
        h = (a[:-2] * np.uint32(0x1F1F1F1F)) ^ (a[1:-1] * np.uint32(0x1F1F)) ^ a[2:]
        h ^= h >> np.uint32(13)
        h *= np.uint32(0x5BD1E995)
        h ^= h >> np.uint32(15)
    bucket = (h & np.uint32(bins - 1)).astype(np.int64)
    counts = np.bincount(bucket, minlength=bins).astype(np.float32)
    total = float(counts.sum())
    if total > 0:
        out = counts / total
    return out


def _checksum_valid(data: bytes, pe: "pefile.PE") -> tuple[bool, str]:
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
    cs_word = offset // 2
    if cs_word + 2 <= n_words and offset % 2 == 0:
        total -= int(words[cs_word]) + int(words[cs_word + 1])
    for _ in range(2):
        total = (total & 0xFFFF) + (total >> 16)
    if len(data) % 2:
        total += data[-1]
    calc = (total + len(data)) & 0xFFFFFFFF
    return calc == stored, "ok" if calc == stored else "mismatch"


def _rich_header_present(data: bytes) -> bool:
    head = data[: min(len(data), 0x1000)]
    idx = head.find(b"Rich")
    if idx < 0 or idx + 8 > len(head):
        return False
    # "Rich" 后 4 字节是 XOR key；前面应有 "DanS" 标记，弱校验即可
    return head.find(b"DanS", max(0, idx - 0x200), idx) >= 0


def _fill_sections(tokens, pe, data, file_size):
    sections = list(getattr(pe, "sections", []) or [])
    n = 0
    max_end = 0
    wx = 0
    high_ent = 0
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
        ent = _entropy_from_u8(np.frombuffer(raw, dtype=np.uint8)) if raw else 0.0
        zero_ratio = float((np.frombuffer(raw, dtype=np.uint8) == 0).mean()) if raw else 0.0
        pad_ratio = _ratio(max(0, virt_size - raw_size), max(virt_size, 1))
        vec = np.zeros(FEATURE_DIM, dtype=np.float32)
        vec[0] = ent / 8.0
        vec[1] = _log_norm(raw_size)
        vec[2] = _log_norm(virt_size)
        vec[3] = 1.0 if chars & _IMAGE_SCN_MEM_WRITE else 0.0
        vec[4] = 1.0 if chars & _IMAGE_SCN_MEM_EXECUTE else 0.0
        vec[5] = _ratio(raw_ptr, file_size)
        vec[6] = pad_ratio
        vec[7] = zero_ratio
        vec[8:16] = _hash_dims(name, 8)
        tokens[SECTION_START + i, :FEATURE_DIM] = vec.astype(np.float16)
        tokens[SECTION_START + i, VALID_INDEX] = 1.0
        max_end = max(max_end, raw_ptr + raw_size)
        if (chars & _IMAGE_SCN_MEM_WRITE) and (chars & _IMAGE_SCN_MEM_EXECUTE):
            wx += 1
        if ent > HIGH_ENTROPY_THRESHOLD:
            high_ent += 1
        n += 1
    return n, len(sections), max_end, wx, high_ent


def _fill_imports(tokens, pe):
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
    flat: list[tuple[int, str, bool]] = []
    n_dlls = 0
    for di, entry in enumerate(entries[:N_DLL_TOKENS]):
        try:
            dll_name = bytes(getattr(entry, "dll", b"") or b"")
            imports = list(getattr(entry, "imports", []) or [])
        except Exception:
            continue
        n_ord = sum(1 for imp in imports if getattr(imp, "name", None) is None)
        vec = np.zeros(FEATURE_DIM, dtype=np.float32)
        vec[0:8] = _hash_dims(dll_name, 8)
        vec[8] = min(math.log1p(len(imports)) / 6.0, 1.0)
        vec[9] = min(math.log1p(n_ord) / 4.0, 1.0)
        vec[10] = 1.0
        tokens[DLL_START + di, :FEATURE_DIM] = vec.astype(np.float16)
        tokens[DLL_START + di, VALID_INDEX] = 1.0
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
        # 不要在这里 break：函数 token 满了仍要继续填 DLL token（否则 6 个 DLL
        # 只出 5 个，且 n_dlls 语义错误）。
    for fi, (di, fname, ordinal) in enumerate(flat[:N_FUNC_TOKENS]):
        vec = np.zeros(FEATURE_DIM, dtype=np.float32)
        vec[0:8] = _hash_dims(fname, 8)
        vec[8] = 1.0
        vec[9] = 1.0 if ordinal else 0.0
        vec[10] = _ratio(di, 32)
        tokens[FUNC_START + fi, :FEATURE_DIM] = vec.astype(np.float16)
        tokens[FUNC_START + fi, VALID_INDEX] = 1.0
    return n_dlls, len(flat), len(entries)


def _fill_windows(tokens, data, file_size):
    total = len(data)
    if total == 0:
        return 0
    n_all = (total + WINDOW_BYTES - 1) // WINDOW_BYTES
    if n_all <= N_WINDOW_TOKENS:
        starts = [i * WINDOW_BYTES for i in range(n_all)]
    else:
        idx = np.linspace(0, n_all - 1, N_WINDOW_TOKENS).round().astype(int)
        starts = [int(i) * WINDOW_BYTES for i in idx]
    arr = np.frombuffer(data, dtype=np.uint8)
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
        n_blocks = 0
        n_high = 0
        for bs in range(0, chunk.size, HIGH_ENTROPY_BLOCK):
            block = chunk[bs : bs + HIGH_ENTROPY_BLOCK]
            if block.size < HIGH_ENTROPY_BLOCK // 4:
                continue
            n_blocks += 1
            if _entropy_from_u8(block) > HIGH_ENTROPY_THRESHOLD:
                n_high += 1
        vec = np.zeros(FEATURE_DIM, dtype=np.float32)
        vec[0] = ent / 8.0
        vec[1] = printable
        vec[2] = zero_ratio
        vec[3] = (n_high / n_blocks) if n_blocks else 0.0
        vec[4:12] = hist
        vec[12] = _ratio(chunk.size, file_size)
        vec[13] = _ratio(wi, max(N_WINDOW_TOKENS - 1, 1))
        vec[14] = _ratio(start, file_size)
        vec[15] = float(chunk.mean()) / 255.0
        vec[16:32] = _trigram_sketch(chunk.tobytes(), 16)
        tokens[WINDOW_START + wi, :FEATURE_DIM] = vec.astype(np.float16)
        tokens[WINDOW_START + wi, VALID_INDEX] = 1.0
    return min(len(starts), N_WINDOW_TOKENS)


def _fill_header(tokens, pe, data, file_size):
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
        tokens[HEADER_START + i, VALID_INDEX] = 1.0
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


def _fill_directories(tokens, pe, file_size):
    out = []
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
        tokens[DIR_START + i, VALID_INDEX] = 1.0
        out.append({"name": DIRECTORY_NAMES[i], "exists": bool(exists), "size": size})
    return out


def _fill_summary(tokens, pe, data, file_size, max_end, wx_sections, high_ent_sections, dirs):
    try:
        sample = data[: min(len(data), 65536)]
        if len(data) > 65536:
            sample += data[-min(len(data), 65536) :]
        entropy = _entropy_from_u8(np.frombuffer(sample, dtype=np.uint8)) / 8.0
    except Exception:
        entropy = 0.0
    overlay = _ratio(max(0, file_size - max_end), file_size)
    rich = 1.0 if _rich_header_present(data) else 0.0
    cert = 1.0 if dirs[4]["exists"] else 0.0
    debug = 1.0 if dirs[6]["exists"] else 0.0
    export = 1.0 if dirs[0]["exists"] else 0.0
    tls = 1.0 if dirs[9]["exists"] else 0.0
    n_sections = int(getattr(pe.FILE_HEADER, "NumberOfSections", 0) or 0)
    imports = 0
    try:
        imports = sum(len(getattr(e, "imports", []) or []) for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or [])
    except Exception:
        pass
    checksum_ok, _ = _checksum_valid(data, pe)
    ts = int(getattr(pe.FILE_HEADER, "TimeDateStamp", 0) or 0)
    now = time.time()
    ts_anomaly = 1.0 if (ts == 0 or ts > now + 86400 or ts < 315532800) else 0.0
    chars = int(getattr(pe.FILE_HEADER, "Characteristics", 0) or 0)
    try:
        com = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
        is_dotnet = 1.0 if int(getattr(com, "Size", 0) or 0) > 0 else 0.0
    except Exception:
        is_dotnet = 0.0
    vec = np.zeros(FEATURE_DIM, dtype=np.float32)
    vec[0] = entropy
    vec[1] = overlay
    vec[2] = _log_norm(file_size)
    vec[3] = rich
    vec[4] = cert
    vec[5] = debug
    vec[6] = _ratio(n_sections, 96)
    vec[7] = _ratio(imports, 256)
    vec[8] = _ratio(high_ent_sections, max(n_sections, 1))
    vec[9] = _ratio(wx_sections, max(n_sections, 1))
    vec[10] = is_dotnet
    vec[11] = 1.0 if checksum_ok else 0.0
    vec[12] = ts_anomaly
    vec[13] = 1.0 if chars & _IMAGE_FILE_DLL else 0.0
    vec[14] = export
    vec[15] = tls
    vec[16:32] = _trigram_sketch(data[:1024], 16)
    tokens[SUMMARY_START, :FEATURE_DIM] = vec.astype(np.float16)
    tokens[SUMMARY_START, VALID_INDEX] = 1.0
    np.clip(tokens, 0.0, 1.0, out=tokens)


def tokenize_pe(data: bytes, declared_size: int | None = None) -> SeqTokenizeResultV2:
    started = time.perf_counter()
    tokens = zero_tokens()
    file_size = int(declared_size) if declared_size and declared_size > 0 else len(data)
    try:
        if not data or len(data) < 0x40:
            return SeqTokenizeResultV2(tokens, False, "empty_or_too_short", elapsed_ms=(time.perf_counter() - started) * 1000)
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as exc:
        return SeqTokenizeResultV2(
            tokens, False, f"{type(exc).__name__}: {exc}"[:200],
            elapsed_ms=(time.perf_counter() - started) * 1000,
        )
    try:
        n_sections, declared_sections, max_end, wx, high_ent = _fill_sections(tokens, pe, data, file_size)
        n_dlls, n_funcs, declared_dlls = _fill_imports(tokens, pe)
        n_windows = _fill_windows(tokens, data, file_size)
        header = _fill_header(tokens, pe, data, file_size)
        dirs = _fill_directories(tokens, pe, file_size)
        _fill_summary(tokens, pe, data, file_size, max_end, wx, high_ent, dirs)
        truncated = file_size > len(data)
        np.clip(tokens, 0.0, 1.0, out=tokens)
        return SeqTokenizeResultV2(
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
    except Exception as exc:
        return SeqTokenizeResultV2(
            zero_tokens(), False, f"{type(exc).__name__}: {exc}"[:200],
            elapsed_ms=(time.perf_counter() - started) * 1000,
        )
    finally:
        try:
            pe.close()
        except Exception:
            pass


def layout() -> list[dict[str, Any]]:
    return [
        {"name": "sections", "start": SECTION_START, "end": DLL_START, "count": N_SECTION_TOKENS},
        {"name": "import_dlls", "start": DLL_START, "end": FUNC_START, "count": N_DLL_TOKENS},
        {"name": "import_funcs", "start": FUNC_START, "end": WINDOW_START, "count": N_FUNC_TOKENS},
        {"name": "byte_windows", "start": WINDOW_START, "end": HEADER_START, "count": N_WINDOW_TOKENS},
        {"name": "header_scalars", "start": HEADER_START, "end": DIR_START, "count": N_HEADER_TOKENS},
        {"name": "data_directories", "start": DIR_START, "end": SUMMARY_START, "count": N_DIR_TOKENS},
        {"name": "summary", "start": SUMMARY_START, "end": TRAILER_START, "count": N_SUMMARY_TOKENS},
        {"name": "padding", "start": TRAILER_START, "end": SEQ_LEN, "count": SEQ_LEN - TRAILER_START},
    ]

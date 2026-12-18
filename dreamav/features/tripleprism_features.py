"""TriplePrism mnemonic 特征：直方图/转移/控制流统计。

使用已构建的 tripleprism.dll；只读解析 PE，不执行样本。
"""
from __future__ import annotations

import ctypes
import math
import struct
from pathlib import Path

import numpy as np
import pefile

try:  # 发布包里 DREAMAV_ROOT 指向 exe 旁，不能用 __file__ 推 _internal
    from dreamav.config import PROJECT_ROOT as _ROOT
except Exception:  # pragma: no cover - 独立脚本/测试环境兜底
    _ROOT = Path(__file__).resolve().parents[2]

DLL = _ROOT / "data/external/TriplePrism-master/tripleprism.dll"
DIM = 875 + 128 + 10


def available() -> bool:
    return DLL.is_file()


class TriplePrism:
    def __init__(self, dll: Path = DLL) -> None:
        self.lib = ctypes.CDLL(str(dll))
        self.lib.TriplePrismDecodeX64.argtypes = [ctypes.c_void_p, ctypes.c_uint64,
                                                  ctypes.POINTER(ctypes.c_uint16), ctypes.c_int32]
        self.lib.TriplePrismDecodeX64.restype = ctypes.c_uint64
        self.lib.TriplePrismDecodeX86.argtypes = self.lib.TriplePrismDecodeX64.argtypes
        self.lib.TriplePrismDecodeX86.restype = ctypes.c_uint64

    def decode(self, data: bytes, x64: bool, limit: int = 200_000) -> np.ndarray:
        if not data:
            return np.empty(0, dtype=np.uint16)
        n = min(len(data), limit)
        buf = (ctypes.c_uint16 * n)()
        raw = ctypes.create_string_buffer(data)
        fn = self.lib.TriplePrismDecodeX64 if x64 else self.lib.TriplePrismDecodeX86
        got = int(fn(raw, len(data), buf, n))
        return np.ctypeslib.as_array(buf)[:got].copy()


def _tokens_from_pe(pe, tp: TriplePrism, max_section: int, max_tokens: int) -> np.ndarray:
    if pe is None:
        return np.zeros(max_tokens, dtype=np.int16)
    try:
        x64 = int(getattr(pe.FILE_HEADER, "Machine", 0)) == 0x8664
        parts = []
        got_total = 0
        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode("latin1", "ignore")
            flags = int(s.Characteristics)
            if not (flags & 0x20000000) and name.lower() not in (".text", "code"):
                continue
            need = max_tokens - got_total
            if need <= 0:
                break
            data = s.get_data()[:max_section]
            if not data:
                continue
            out = tp.decode(data, x64, limit=need)
            if len(out):
                parts.append(out)
                got_total += len(out)
        if not parts:
            return np.zeros(max_tokens, dtype=np.int16)
        seq = np.concatenate(parts)[:max_tokens]
        out = np.zeros(max_tokens, dtype=np.int16)
        out[:len(seq)] = seq
        return out
    finally:
        # ``pefile.close()`` 会调用一次全量 ``gc.collect()``（实测每个 PE
        # 100ms 以上）。路径场景需要它释放 mmap；bytes 场景由调用方走
        # ``_tokens_from_data``，不再创建 pefile 对象。
        pe.close()


def _iter_exec_sections(data: bytes, max_section: int) -> list[tuple[bytes, bytes]]:
    """只解析 PE 节区表，返回可执行节区的 (name, raw bytes)。

    ECSA 只需要代码节的前 2MB，不需要 pefile 的完整解析/重定位/导入表。
    这条路径避开 pefile 的 ``close() -> gc.collect()``，单文件可省 100ms 量级。
    解析失败一律返回空列表；调用方补零，绝不影响主判定。
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        return []
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data):
        return []
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return []
    coff = e_lfanew + 4
    num_sections = struct.unpack_from("<H", data, coff + 2)[0]
    size_optional = struct.unpack_from("<H", data, coff + 16)[0]
    section_table = coff + 20 + size_optional
    if section_table >= len(data):
        return []
    out: list[tuple[bytes, bytes]] = []
    for i in range(min(int(num_sections), 96)):
        off = section_table + i * 40
        if off + 40 > len(data):
            break
        name = data[off:off + 8].rstrip(b"\x00")
        raw_size, raw_ptr = struct.unpack_from("<II", data, off + 16)
        characteristics = struct.unpack_from("<I", data, off + 36)[0]
        if not (characteristics & 0x20000000) and name.lower() not in (b".text", b"code"):
            continue
        start = int(raw_ptr)
        end = min(len(data), start + int(raw_size), start + max_section)
        if start < end:
            out.append((name, data[start:end]))
    return out


def _tokens_from_data(data: bytes, tp: TriplePrism, max_section: int,
                      max_tokens: int) -> np.ndarray:
    """bytes-only ECSA tokenizer：不构造 pefile，避免每文件一次全量 GC。"""
    try:
        x64 = False
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        coff = e_lfanew + 4
        machine = struct.unpack_from("<H", data, coff)[0]
        x64 = machine == 0x8664
        parts: list[np.ndarray] = []
        got_total = 0
        for _name, section in _iter_exec_sections(data, max_section):
            need = max_tokens - got_total
            if need <= 0:
                break
            out = tp.decode(section, x64, limit=need)
            if len(out):
                parts.append(out)
                got_total += len(out)
        result = np.zeros(max_tokens, dtype=np.int16)
        if parts:
            seq = np.concatenate(parts)[:max_tokens]
            result[:len(seq)] = seq
        return result
    except Exception:
        return np.zeros(max_tokens, dtype=np.int16)


def extract_tokens(path: str | Path, tp: TriplePrism | None = None, max_section: int = 2 * 1024 * 1024,
                   max_tokens: int = 256) -> np.ndarray:
    """返回可执行节前 max_tokens 个 mnemonic id，用于 ECSA 序列模型。"""
    tp = tp or TriplePrism()
    pe = pefile.PE(str(path), fast_load=True)
    return _tokens_from_pe(pe, tp, max_section, max_tokens)


def extract_tokens_bytes(data: bytes, tp: TriplePrism | None = None,
                         max_section: int = 2 * 1024 * 1024,
                         max_tokens: int = 256) -> np.ndarray:
    """同 :func:`extract_tokens`，但直接吃内存字节，扫描链路不落临时文件。"""
    tp = tp or TriplePrism()
    return _tokens_from_data(bytes(data), tp, max_section, max_tokens)


def extract(path: str | Path, tp: TriplePrism | None = None, max_section: int = 4 * 1024 * 1024) -> np.ndarray:
    tp = tp or TriplePrism()
    pe = pefile.PE(str(path), fast_load=True)
    try:
        machine = int(getattr(pe.FILE_HEADER, "Machine", 0))
        x64 = machine == 0x8664
        ids = []
        total_bytes = 0
        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode("latin1", "ignore")
            flags = int(s.Characteristics)
            if not (flags & 0x20000000) and name.lower() not in (".text", "code"):
                continue
            data = s.get_data()[:max_section]
            if not data: continue
            out = tp.decode(data, x64)
            if len(out): ids.append(out)
            total_bytes += len(data)
        if not ids:
            return np.zeros(DIM, dtype=np.float32)
        seq = np.concatenate(ids).astype(np.int64)
        hist = np.bincount(seq[seq < 875], minlength=875).astype(np.float32)
        hist /= max(1.0, hist.sum())
        if len(seq) > 1:
            a = seq[:-1][seq[:-1] < 875]; b = seq[1:][seq[1:] < 875]
            k = min(len(a), len(b)); hashed = ((a[:k] * 131 + b[:k]) % 128)
            trans = np.bincount(hashed, minlength=128).astype(np.float32)
            trans /= max(1.0, trans.sum())
        else:
            trans = np.zeros(128, dtype=np.float32)
        stats = np.array([
            math.log1p(len(seq)), np.log1p(total_bytes), len(seq) / max(1, total_bytes),
            float((seq == 0).mean()), float(len(np.unique(seq))), float((seq == 14).sum() / max(1, len(seq))),
            float((seq == 15).sum() / max(1, len(seq))), float((seq == 13).sum() / max(1, len(seq))),
            0.0, 0.0,
        ], dtype=np.float32)
        return np.concatenate([hist, trans, stats]).astype(np.float32)
    finally:
        pe.close()

"""通用工具：熵、哈希、字符串提取、数值缩放。

这些函数同时被特征提取与扫描引擎复用。
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from typing import Iterable

import numpy as np

# ASCII 可打印字符串（长度 >= min_len）
_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{%d,}" % 4)
# UTF-16LE 字符串（每个字符后跟 \x00）
_WIDE_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

_ASCII_STR_RE_LEN4 = re.compile(rb"[\x20-\x7e]{4,}")
_WIDE_STR_RE_LEN4 = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def shannon_entropy(data: bytes) -> float:
    """香农熵（0-8 bit/byte）。空数据返回 0。"""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def entropy_array(data: bytes) -> float:
    """用 numpy 计算的香农熵（比 Counter 快，用于大文件）。"""
    if not data:
        return 0.0
    arr = np.frombuffer(data, dtype=np.uint8)
    counts = np.bincount(arr, minlength=256).astype(np.float64)
    probs = counts[counts > 0] / arr.size
    return float(-(probs * np.log2(probs)).sum())


def log1p_scaled(value: float, scale: float = 1.0) -> float:
    """log1p 压缩长尾，再线性缩放。"""
    return math.log1p(max(0.0, value)) * scale


def stable_hash(text: str, mod: int) -> int:
    """稳定哈希（跨进程、跨平台、跨语言一致），用于把字符串映射到固定维度桶。

    为什么用 SHA256 而不是 BLAKE2b：
    C# 运行时（.NET）内置 SHA256 但没有 BLAKE2b，双端实现必须用同一算法，
    否则训练（Python）与推理（C#）的桶分配会错位。SHA256 两边都是标准库，
    取前 8 字节按小端解释即可。

    注意：不使用 Python 内置 hash()，它受 PYTHONHASHSEED 影响。
    """
    digest = hashlib.sha256(text.encode("utf-8", "ignore")).digest()[:8]
    return int.from_bytes(digest, "little") % mod


def extract_ascii_strings(data: bytes, min_len: int = 4) -> list[str]:
    pattern = _ASCII_STR_RE if min_len == 4 else re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    return [m.group().decode("ascii", "ignore") for m in pattern.finditer(data)]


def extract_wide_strings(data: bytes, min_len: int = 4) -> list[str]:
    pattern = _WIDE_STR_RE if min_len == 4 else re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    out = []
    for m in pattern.finditer(data):
        try:
            out.append(m.group().decode("utf-16-le", "ignore"))
        except UnicodeDecodeError:  # pragma: no cover
            continue
    return out


def _runs(mask: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """返回布尔数组中所有「极大连续 True 段」的 (起点, 长度)。O(n) 且无 Python 循环。

    首尾补 0 后对 int8 数组做一次差分：差分 +1 的位置就是段起点，-1 的位置
    是段终点（开区间）。相比在原始数组上分别做 d==1 / d==-1 两次全量比较
    再单独处理首尾边界，少两次整数组比较与分支拼接；实测 4MB 样本单次
    ~16ms -> ~10.5ms，与旧实现逐位等价。
    """
    n = mask.size
    if n == 0:
        empty = np.empty(0, dtype=np.int64)
        return empty, empty
    m = mask.view(np.int8)
    d = np.empty(n + 2, dtype=np.int8)
    d[0] = 0
    d[1:-1] = m
    d[-1] = 0
    dd = np.diff(d)
    starts = np.flatnonzero(dd == 1)
    ends = np.flatnonzero(dd == -1)
    return starts, ends - starts


def _count_strings_regex(data: bytes) -> tuple[int, int, float, int, list[str]]:
    """原始实现（两遍正则）。保留用于等价性验证，扫描路径不再使用。"""
    ascii_matches = _ASCII_STR_RE_LEN4.findall(data)
    wide_matches = _WIDE_STR_RE_LEN4.findall(data)
    ascii_count = len(ascii_matches)
    wide_count = len(wide_matches)

    total_len = 0
    max_len = 0
    for match in ascii_matches:
        length = len(match)
        total_len += length
        if length > max_len:
            max_len = length
    for match in wide_matches:
        length = len(match) // 2
        total_len += length
        if length > max_len:
            max_len = length

    count = ascii_count + wide_count
    mean_len = total_len / count if count else 0.0
    ascii_strings = [m.decode("ascii", "ignore") for m in ascii_matches[:20000]]
    return ascii_count, wide_count, mean_len, max_len, ascii_strings


def count_strings(data: bytes) -> tuple[int, int, float, int, list[str]]:
    """统计字符串：返回 (ascii 个数, wide 个数, 平均长度, 最大长度, ascii 字符串列表)。

    与正则版本**逐位等价**，但快一个数量级：``[\\x20-\\x7e]{4,}`` 在最大连续
    可打印字节段上恰好匹配一次，整段长度就是匹配长度；wide 正则
    ``(?:[\\x20-\\x7e]\\x00){4,}`` 等价于「(可打印, 0x00) 字节对」的最大连续段，
    且两种起始对齐（偶/奇偏移）互斥。所以用 numpy 算游程即可，不必跑正则。

    实测（12 个系统 DLL，平均 1MB）：正则 35 ms/文件 → 游程 ~4 ms/文件，
    由 ``tools/verify_strings.py`` 在真实样本上逐个比对 5 元组完全相等。
    """
    n = data.__len__()
    if n < 64:  # 极短数据走正则，避免边界分支
        return _count_strings_regex(data)

    arr = np.frombuffer(data, dtype=np.uint8)
    # 无符号减法：printable = 0x20 <= b <= 0x7e；先减 0x20 再比较可省一次
    # 全数组比较与一次 & 运算（4MB 样本约 0.4ms）。
    printable = (arr - 0x20) < 0x5F

    a_starts, a_lens = _runs(printable)
    keep = a_lens >= 4
    a_starts = a_starts[keep]
    a_lens = a_lens[keep]
    ascii_count = int(a_starts.size)

    wide_count = 0
    wide_chars = 0
    wide_max = 0
    # (可打印, 0x00) 字节对：下标 i 表示从 i 开始的这对字节有效
    pair_mask = printable[:-1] & (arr[1:] == 0)
    for off in (0, 1):
        _, w_lens = _runs(pair_mask[off::2])
        w_lens = w_lens[w_lens >= 4]
        if w_lens.size:
            wide_count += int(w_lens.size)
            wide_chars += int(w_lens.sum())
            if int(w_lens.max()) > wide_max:
                wide_max = int(w_lens.max())

    total_len = int(a_lens.sum()) + wide_chars
    max_len = int(a_lens.max()) if a_lens.size else 0
    if wide_max > max_len:
        max_len = wide_max

    count = ascii_count + wide_count
    mean_len = total_len / count if count else 0.0
    ascii_strings = [
        data[int(a_starts[i]): int(a_starts[i] + a_lens[i])].decode("ascii", "ignore")
        for i in range(min(20000, ascii_count))
    ]
    return ascii_count, wide_count, mean_len, max_len, ascii_strings



def looks_like_pe(data: bytes) -> bool:
    """快速判断是否 PE：MZ 头 + e_lfanew 处有 PE\\0\\0 签名。"""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    offset = int.from_bytes(data[0x3C:0x40], "little")
    if offset + 4 > len(data):
        return False
    return data[offset : offset + 4] == b"PE\x00\x00"


def chunked(iterable: Iterable, size: int):
    """简单的分块迭代。"""
    batch: list = []
    for item in iterable:
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch

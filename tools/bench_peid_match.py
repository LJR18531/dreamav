#!/usr/bin/env python
"""PEiD 壳签名匹配算法基准：现状 pyahocorasick ⇄ Anvil-SAMS 混合自动机。

只读调用产品代码（不改 ``dreamav/``），在真实文件上测量：

1. ``PeidMatcher.scan``（现状：pyahocorasick 锚点 + 候选子集验证）；
2. 只做 A 类锚点定位、不做逐候选验证的变体（量化候选验证还剩多少成本；
   注意现状**已经**是「候选偏移 → 只验证命中该锚点的签名子集」）；
3. 纯 Python 复刻的 SAMS 混合自动机（前 4096 个 BFS 节点 256 宽稠密行、
   ≤2 出边 inline、>2 出边 256-bit 位图 + rank/select 紧凑目标、失败链继承
   位图 + 共享 anchor 行回退；命中列表必须与现状逐条一致）；
4. 可选：ctypes 调用 ``artifacts/anvil/build/anvil-sams.dll``（由
   ``artifacts/anvil/src_sams.cpp`` 编译，MINT + CODE 许可，仅本地评估，不入产品）。

同时测静态启发式链路的其它阶段：keyword_hits（latin-1 AC）、YARA（含
``packed.yar`` base64 正则与仅 packed 规则）、PE 特征提取、pefile 解析。

口径
----
* PEiD 与锚点变体使用产品配置 ``packers.scan_limit_bytes=131072``；窗口与
  ``_scan_indexed`` 相同（额外多扫 ``max_scan_sig_len-1`` 字节）。
* 每个变体对同一份 ``data`` 重复 ``--repeats`` 次取 **中位数**；纯 Python SAMS
  默认 1 次（``--sams-py-repeats``）、YARA/特征/pefile 默认 1 次（重试代价大）。
* 文件集：``C:\\Windows\\System32\\drivers`` 按 (size, name) 排序后等距抽
  ``--drivers-count`` 个 MZ 文件（覆盖小/中/大）；仓库大文件默认取
  release 目录下的 30~50MB 样本。所有路径/字节数写入 JSON。
* 机器负载不可控（同机可能有其它进程）：JSON 记录纯 Python CPU 忙等探针
  ``cpu_probe_ms``，不同时段的绝对数字不要直接横比。

用法
----
    .venv\\Scripts\\python.exe tools\\bench_peid_match.py --help
    .venv\\Scripts\\python.exe tools\\bench_peid_match.py
    .venv\\Scripts\\python.exe tools\\bench_peid_match.py --drivers-count 50 --no-repo
    .venv\\Scripts\\python.exe tools\\bench_peid_match.py --no-sams-dll --quick

DLL 可选。本机复现编译（Visual Studio 自带 MSVC；CMakeLists 里的 clang 参数不适用）：

    call "%DREAMAV_VS_ROOT%\\VC\\Auxiliary\\Build\\vcvars64.bat" && ^
        cl /nologo /LD /MT /O2 /std:c++20 /EHsc /DSAMS_EXPORTS /arch:AVX2 ^
        /I artifacts\\anvil\\include /Fo:artifacts\\anvil\\build\\ ^
        /Fe:artifacts\\anvil\\build\\anvil-sams.dll artifacts\\anvil\\src_sams.cpp

注意 ``/arch:AVX2`` 生成的 DLL 需要 AVX2 CPU；它只用于评估，不随产品分发。
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import platform
import statistics
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

LIMIT_DEFAULT = 131072
DEFAULT_DLL = ROOT / "artifacts" / "anvil" / "build" / "anvil-sams.dll"
DEFAULT_REPO_FILES = [
    ROOT / "release-0.14.3-r60" / "dist" / "DreamAV" / "DreamAV.exe",
    ROOT / "release-0.14.3-r60" / "dist" / "DreamAV" / "_internal" / "unicorn" / "lib" / "unicorn.lib",
    ROOT / "release-0.14.3-r60" / "dist" / "DreamAV" / "data" / "rules" / "url_blacklist.json",
]
PACKED_RULE = Path(r"E:\le\rules\packed.yar")


# --------------------------------------------------------------------------- 工具
def sha256_file(path: Path) -> str | None:
    try:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def cpu_probe_ms(iterations: int = 2_000_000) -> float:
    """纯 Python 忙等：同机争用越高，数值越大（与 V8_PERF 的口径一致）。"""
    t = time.perf_counter()
    x = 0
    for i in range(iterations):
        x += i
    return (time.perf_counter() - t) * 1000.0


def measure(fn: Callable[[], object], repeats: int) -> tuple[float, float, object]:
    """返回 (中位数 ms, 最小 ms, 最后一次返回值)。"""
    times: list[float] = []
    value: object = None
    for _ in range(max(1, repeats)):
        t = time.perf_counter()
        value = fn()
        times.append((time.perf_counter() - t) * 1000.0)
    return statistics.median(times), min(times), value


def pct(values: Sequence[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return ordered[idx]


def evenly_sample(records: Sequence, count: int) -> list:
    """按顺序等距抽样（覆盖小/中/大文件，而不是只取前 N 个）。"""
    if count >= len(records):
        return list(records)
    if count <= 1:
        return [records[len(records) // 2]]
    indices = sorted({int(round(i * (len(records) - 1) / (count - 1))) for i in range(count)})
    return [records[i] for i in indices]


# --------------------------------------------------------------------------- 纯 Python SAMS 复刻
ALPHABET = 256
ROOT_NODE = 0
FRONTIER_ROWS = 4096
TAG_ROW, TAG_INLINE, TAG_BITMAP = 0, 1, 2


class SamsPyMatcher:
    """Anvil-SAMS 表示法的纯 Python 复刻（只做字节→模式命中，顺序不保证）。

    表示法要点（与 ``artifacts/anvil/src_sams.cpp`` 对应）：

    * 每个节点 4×uint32 记录：``a``(anchor 行/目标基址或 inline 回退行)、
      ``b``、``c``、``aux``（低 2 位是 tag，inline 时高 24 位塞 1~2 个标签）；
    * 前 4096 个 BFS 节点（frontier，根 + 浅层高频节点）拥有 256×int32 稠密行；
      非 frontier 节点不建稠密行，而是共享失败链上某个 frontier 节点的行；
    * 非 frontier 节点存「相对共享行的差异」：256-bit 位图 = 本节点子字节集 |
      ``fail[node]`` 的差异位图（沿失败链继承）；位图 popcount ≤2 用 inline
      标签，>2 用 rank/select 紧凑目标数组；
    * 输出池按 BFS 展平，``merge`` 时把失败链上的输出并进每个节点（一次查表
      返回全部后缀模式命中）。
    """

    def __init__(self, patterns: Sequence[bytes], merge: bool = True) -> None:
        self.patterns = list(patterns)
        children: list[dict[int, int]] = [{}]
        depth = [0]
        own: list[list[int]] = [[]]
        for pid, pat in enumerate(self.patterns):
            state = ROOT_NODE
            for byte in pat:
                nxt = children[state].get(byte)
                if nxt is None:
                    nxt = len(children)
                    children[state][byte] = nxt
                    children.append({})
                    depth.append(depth[state] + 1)
                    own.append([])
                state = nxt
            own[state].append(pid)
        nodes = len(children)
        self.nodes = nodes
        self.children = children
        self.depth = depth

        order: list[int] = []
        queue = [ROOT_NODE]
        while queue:
            node = queue.pop(0)
            order.append(node)
            queue.extend(children[node].values())
        self.order = order
        self.frontier = min(len(order) + 1, FRONTIER_ROWS)
        frontier = self.frontier
        self.cut_depth = depth[order[min(frontier, len(order)) - 1]] if order else 0

        fail = [0] * nodes
        for node in order:
            for byte, child in children[node].items():
                if node == ROOT_NODE:
                    fail[child] = 0
                    continue
                back = fail[node]
                while back and byte not in children[back]:
                    back = fail[back]
                cand = children[back].get(byte, 0)
                fail[child] = cand if cand != child else 0
        self.fail = fail

        bfs_index = [0] * nodes
        for i, node in enumerate(order):
            bfs_index[node] = i + 1
        anchor = [0] * nodes
        for i in range(frontier):
            node = ROOT_NODE if i == 0 else order[i - 1]
            anchor[node] = i * ALPHABET
        for node in order:
            if bfs_index[node] >= frontier:
                anchor[node] = anchor[fail[node]]
        self.anchor = anchor

        bitmap_words: dict[int, tuple[int, int, int, int]] = {}
        rank_of = [0] * nodes
        for node in order:
            if bfs_index[node] < frontier:
                continue
            words = list(bitmap_words.get(fail[node], (0, 0, 0, 0)))
            for byte in children[node]:
                words[byte >> 6] |= 1 << (byte & 63)
            words_t = (words[0], words[1], words[2], words[3])
            bitmap_words[node] = words_t
            rank_of[node] = sum(w.bit_count() for w in words_t)
        self.bitmap_words = bitmap_words
        self.rank_of = rank_of

        compact_slots = sum(rank_of[n] for n in range(nodes) if bfs_index[n] >= frontier and rank_of[n] > 2)
        bitmap_nodes = sum(1 for n in range(nodes) if bfs_index[n] >= frontier and rank_of[n] > 2)
        self.compact_slots = compact_slots
        self.bitmap_nodes = bitmap_nodes
        targets = [0] * (frontier * ALPHABET + compact_slots)
        tag = bytearray(nodes)
        na = [0] * nodes
        nb = [0] * nodes
        nc = [0] * nodes
        aux = [0] * nodes
        for node in range(nodes):
            tag[node] = TAG_ROW
            na[node] = anchor[node]

        def step(state: int, byte: int) -> int:
            tag_s = tag[state]
            if tag_s == TAG_ROW:
                return targets[na[state] + byte]
            if tag_s == TAG_INLINE:
                aux_s = aux[state]
                if ((aux_s >> 2) & 0xFF) == byte:
                    return nb[state]
                if (aux_s & (1 << 18)) and ((aux_s >> 10) & 0xFF) == byte:
                    return nc[state]
                return targets[na[state] + byte]
            words = bitmap_words[state]
            word = byte >> 6
            bit = 1 << (byte & 63)
            if not (words[word] & bit):
                return targets[na[state] + byte]
            prefix = 0
            for w in range(word):
                prefix += words[w].bit_count()
            prefix += (words[word] & (bit - 1)).bit_count()
            return targets[nc[state] + prefix]

        slot_cursor = frontier * ALPHABET
        for node in order:
            if bfs_index[node] < frontier:
                base = anchor[node]
                if node == ROOT_NODE:
                    for byte in range(ALPHABET):
                        targets[base + byte] = ROOT_NODE
                else:
                    back = fail[node]
                    for byte in range(ALPHABET):
                        targets[base + byte] = step(back, byte)
                for byte, child in children[node].items():
                    targets[base + byte] = child
                continue
            rank = rank_of[node]
            if rank == 0:
                continue
            bits = bitmap_words[node]
            labels: list[int] = []
            values: list[int] = []
            back = fail[node]
            for word in range(4):
                live = bits[word]
                while live:
                    low = live & -live
                    byte = (word << 6) + (low.bit_length() - 1)
                    live ^= low
                    labels.append(byte)
                    child = children[node].get(byte)
                    values.append(child if child is not None else step(back, byte))
            if rank <= 2:
                tag[node] = TAG_INLINE
                na[node] = anchor[node]
                nb[node] = values[0]
                nc[node] = values[1] if len(values) > 1 else 0
                packed = TAG_INLINE | (labels[0] << 2)
                if len(values) > 1:
                    packed |= labels[1] << 10
                    packed |= 1 << 18
                aux[node] = packed
            else:
                tag[node] = TAG_BITMAP
                na[node] = anchor[node]
                nc[node] = slot_cursor
                for value in values:
                    targets[slot_cursor] = value
                    slot_cursor += 1
        self.targets = targets
        self.tag = tag
        self.na = na
        self.nb = nb
        self.nc = nc
        self.aux = aux

        outputs: list[list[int]] = [[] for _ in range(nodes)]
        for node in order:
            if merge and node != ROOT_NODE:
                outputs[node] = list(outputs[fail[node]]) + own[node]
            else:
                outputs[node] = list(own[node])
        self.outputs = outputs
        self.output_entries = sum(len(o) for o in outputs)

        # 按源码 MemoryBytes() 的公式推算（不含 vector 容量余量）
        self.memory_bytes = (
            nodes * 16
            + (frontier * ALPHABET + compact_slots) * 4
            + bitmap_nodes * 4 * 8
            + ((nodes + 63) // 64) * 8
            + nodes * 8
            + self.output_entries * 8
        )

    def scan_bytes(self, data: bytes) -> list[tuple[int, int]]:
        """返回 (pattern_id, 命中最后一个字节的下标)。"""
        state = ROOT_NODE
        out: list[tuple[int, int]] = []
        step = self._step
        outputs = self.outputs
        for i, byte in enumerate(data):
            state = step(state, byte)
            hit = outputs[state]
            if hit:
                for pid in hit:
                    out.append((pid, i))
        return out

    def _step(self, state: int, byte: int) -> int:
        tag = self.tag
        tag_s = tag[state]
        if tag_s == TAG_ROW:
            return self.targets[self.na[state] + byte]
        if tag_s == TAG_INLINE:
            aux = self.aux[state]
            if ((aux >> 2) & 0xFF) == byte:
                return self.nb[state]
            if (aux & (1 << 18)) and ((aux >> 10) & 0xFF) == byte:
                return self.nc[state]
            return self.targets[self.na[state] + byte]
        words = self.bitmap_words[state]
        word = byte >> 6
        bit = 1 << (byte & 63)
        if not (words[word] & bit):
            return self.targets[self.na[state] + byte]
        prefix = 0
        for w in range(word):
            prefix += words[w].bit_count()
        prefix += (words[word] & (bit - 1)).bit_count()
        return self.targets[self.nc[state] + prefix]


# --------------------------------------------------------------------------- 可选 DLL
class SamsMatch(ctypes.Structure):
    _fields_ = [
        ("pattern_id", ctypes.c_uint32),
        ("length", ctypes.c_uint32),
        ("position", ctypes.c_uint64),
    ]


class SamsDll:
    """``artifacts/anvil/build/anvil-sams.dll`` 的 ctypes 包装（仅评估用）。"""
    def __init__(self, path: Path) -> None:
        if sys.platform != "win32":
            raise RuntimeError("Anvil-SAMS DLL 只在 Windows 上有意义")
        lib = ctypes.WinDLL(str(path))
        self.lib = lib
        lib.AnvilSamsCreateEx.restype = ctypes.c_void_p
        lib.AnvilSamsCreateEx.argtypes = [
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_uint32,
            ctypes.c_int32,
            ctypes.c_char_p,
            ctypes.c_uint64,
            ctypes.c_uint32,
        ]
        lib.AnvilSamsDestroy.argtypes = [ctypes.c_void_p]
        lib.AnvilSamsSearch.restype = ctypes.c_int64
        lib.AnvilSamsSearch.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_uint64,
            ctypes.POINTER(SamsMatch),
            ctypes.c_uint64,
        ]
        for name in ("AnvilSamsNodeCount", "AnvilSamsHotRows", "AnvilSamsMemoryBytes"):
            fn = getattr(lib, name)
            fn.restype = ctypes.c_uint64
            fn.argtypes = [ctypes.c_void_p]
        self._handle: int | None = None
        self._capacity = 1 << 18
        self._buffer = (SamsMatch * self._capacity)()

    def create(self, patterns: Sequence[bytes]) -> int:
        count = len(patterns)
        arr = (ctypes.c_char_p * count)(*patterns)
        lengths = (ctypes.c_uint64 * count)(*[len(p) for p in patterns])
        ids = (ctypes.c_uint32 * count)(*range(count))
        handle = self.lib.AnvilSamsCreateEx(arr, lengths, ids, count, 1, None, 0, 0)
        if not handle:
            raise RuntimeError("AnvilSamsCreateEx returned NULL")
        self._handle = handle
        return handle

    def scan_bytes(self, data: bytes) -> list[tuple[int, int]]:
        assert self._handle is not None
        n = self.lib.AnvilSamsSearch(self._handle, data, len(data), self._buffer, self._capacity)
        if n > self._capacity:
            self._capacity = int(n) + 1024
            self._buffer = (SamsMatch * self._capacity)()
            n = self.lib.AnvilSamsSearch(self._handle, data, len(data), self._buffer, self._capacity)
        return [(self._buffer[i].pattern_id, self._buffer[i].position) for i in range(int(min(n, self._capacity)))]

    def node_count(self) -> int:
        assert self._handle is not None
        return int(self.lib.AnvilSamsNodeCount(self._handle))

    def hot_rows(self) -> int:
        assert self._handle is not None
        return int(self.lib.AnvilSamsHotRows(self._handle))

    def memory_bytes(self) -> int:
        assert self._handle is not None
        return int(self.lib.AnvilSamsMemoryBytes(self._handle))

    def close(self) -> None:
        if self._handle is not None:
            self.lib.AnvilSamsDestroy(self._handle)
            self._handle = None


class MaskedSamsEngine:
    """``AnvilSamsCreateMasked`` 的 ctypes 包装：SAMS 专门为 PEiD 这类「掩码签名」设计的 API。

    输入是每条签名逐字节的 256-bit 允许字节集合（4×uint64/字节），引擎内部
    （``MaskedEngine``）为每条签名取「最长的单字节连续段」作 atom，建内部 SAMS
    自动机；命中 atom 后在 C++ 里做整条掩码校验。它**同时覆盖**产品 PEiD 的
    A 类（有锚点）与 B 类（低熵，走正则）签名，因此是「整个 scan 都交给 C」的版本。

    为了与产品 ``scan`` 的 top-8 语义对齐，这里把 C 返回的**全部**命中按
    (offset, bucket, sig_idx) 排序后截前 8。产品 A 类提前停在 8 条命中只会截断
    「第 9 条及以后」的 A 类结果，因此全量排序再截断与产品等价（见 docs 说明）。
    """

    def __init__(self, dll: SamsDll, signatures: Sequence) -> None:
        lib = dll.lib
        lib.AnvilSamsCreateMasked.restype = ctypes.c_void_p
        lib.AnvilSamsCreateMasked.argtypes = [
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_uint32,
            ctypes.c_int32,
            ctypes.c_char_p,
            ctypes.c_uint64,
            ctypes.c_uint32,
        ]
        self.lib = lib
        # 允许字节 -> 4×uint64 的查表：PEiD 只有 0x00/0x0F/0xF0/0xFF 四种掩码
        lookup: dict[tuple[int, int], tuple[int, int, int, int]] = {}
        tails = [0, 0, 0, 0]
        for mask in (0, 0x0F, 0xF0, 0xFF):
            for value in range(256):
                words = [0, 0, 0, 0]
                for byte in range(256):
                    if (byte & mask) == (value & mask):
                        words[byte >> 6] |= 1 << (byte & 63)
                lookup[(mask, value)] = (words[0], words[1], words[2], words[3])
        del tails

        ids: list[int] = []
        lengths: list[int] = []
        mask_words: list[int] = []
        self.meta: list[tuple[str, int, int]] = []  # (name, length, bucket)，索引 = sig_idx
        self.sig_indices: list[int] = []
        atom_lengths: list[int] = []
        for sig_idx, sig in enumerate(signatures):
            self.meta.append((sig.name, sig.length, 0 if sig.mask[0] == 0xFF else 1))
            if sig.ep_only:
                continue
            self.sig_indices.append(sig_idx)
            ids.append(sig_idx)
            lengths.append(sig.length)
            run = best = 0
            for k in range(sig.length):
                mask = sig.mask[k]
                if mask == 0xFF:
                    run += 1
                    best = max(best, run)
                else:
                    run = 0
                words = lookup[(mask, sig.pattern[k])]
                mask_words.extend(words)
            atom_lengths.append(best)
        count = len(ids)
        self.tokens = len(mask_words) // 4
        self.patterns = count
        self.atom_stats = {
            "min": min(atom_lengths) if atom_lengths else 0,
            "median": statistics.median(atom_lengths) if atom_lengths else 0,
            "p90": pct(atom_lengths, 0.90) if atom_lengths else 0,
            "max": max(atom_lengths) if atom_lengths else 0,
            "noatom": sum(1 for value in atom_lengths if value == 0),
        }
        self._masks = (ctypes.c_uint64 * (self.tokens * 4))(*mask_words)
        self._lengths = (ctypes.c_uint64 * count)(*lengths)
        self._ids = (ctypes.c_uint32 * count)(*ids)
        t = time.perf_counter()
        self._handle = lib.AnvilSamsCreateMasked(
            self._masks, self._lengths, self._ids, count, 1, None, 0, 0
        )
        self.build_ms = (time.perf_counter() - t) * 1000.0
        if not self._handle:
            raise RuntimeError("AnvilSamsCreateMasked returned NULL")
        self.nodes = int(lib.AnvilSamsNodeCount(self._handle))
        self.memory_bytes = int(lib.AnvilSamsMemoryBytes(self._handle))
        self.hot_rows = int(lib.AnvilSamsHotRows(self._handle))
        self._capacity = 1 << 18
        self._buffer = (SamsMatch * self._capacity)()

    def scan_top8(self, data: bytes, end: int) -> tuple[int, list[tuple[str, int, bool]]]:
        """返回 (C 侧命中总数, 产品语义的 top-8 命中列表)。"""
        n = self.lib.AnvilSamsSearch(self._handle, data, len(data), self._buffer, self._capacity)
        if n > self._capacity:
            self._capacity = int(n) + 1024
            self._buffer = (SamsMatch * self._capacity)()
            self.lib.AnvilSamsSearch(self._handle, data, len(data), self._buffer, self._capacity)
        n = int(min(n, self._capacity))
        ranked = []
        for i in range(n):
            entry = self._buffer[i]
            sig_idx = int(entry.pattern_id)
            name, length, bucket = self.meta[sig_idx]
            start = int(entry.position) - length + 1
            if 0 <= start < end:
                ranked.append((start, bucket, sig_idx))
        ranked.sort()
        return n, [(self.meta[sig_idx][0], start, False) for start, _b, sig_idx in ranked[:8]]

    def close(self) -> None:
        if self._handle:
            self.lib.AnvilSamsDestroy(self._handle)
            self._handle = None


class YaraMaskedMatcher:
    """把 PEiD 的 534 条非 EP 签名整体编译成 YARA hex string（含 ``??``/``?F`` 通配）的直接匹配版。

    这是「不引入任何新依赖/新许可」的全 C 方案：yara-python 已是产品依赖，
    YARA hex string 原生支持 PEiD 的整字节/半字节通配。它同时覆盖产品 A 类与 B 类，
    因此是 MaskedEngine 的零许可替代。匹配语义同样是「拿到全部命中后按
    (offset, bucket, sig_idx) 排序截前 8」。
    """

    def __init__(self, signatures: Sequence) -> None:
        import yara as yara_module

        self.yara = yara_module
        self.sigs = [sig for sig in signatures if not sig.ep_only]
        self.meta = [(sig.name, 0 if sig.mask[0] == 0xFF else 1) for sig in self.sigs]
        lines = ["rule peid_masked {", "  strings:"]
        for i, sig in enumerate(self.sigs):
            parts = []
            for k in range(sig.length):
                byte, mask = sig.pattern[k], sig.mask[k]
                if mask == 0xFF:
                    parts.append(f"{byte:02X}")
                elif mask == 0xF0:
                    parts.append(f"{byte >> 4:X}?")
                elif mask == 0x0F:
                    parts.append(f"?{byte & 0xF:X}")
                elif mask == 0x00:
                    parts.append("??")
                else:
                    raise ValueError(
                        f"PEiD mask {mask:#04x} 不是 0x00/0x0F/0xF0/0xFF：YARA hex string 无枚举语法，"
                        "需要先扩展到本工具"
                    )
            lines.append(f"    $s{i} = {{ {' '.join(parts)} }}")
        lines += ["  condition:", "    any of them", "}"]
        self.rule_source_bytes = len("\n".join(lines))
        t = time.perf_counter()
        self.rules = yara_module.compile(source="\n".join(lines))
        self.compile_ms = (time.perf_counter() - t) * 1000.0
        self.ids = {f"$s{i}": i for i in range(len(self.sigs))}

    def scan_top8(self, data: bytes, end: int) -> tuple[int, list[tuple[str, int, bool]]]:
        ranked = []
        total = 0
        for rule_match in self.rules.match(data=data):
            for string_match in getattr(rule_match, "strings", []) or []:
                idx = self.ids.get(getattr(string_match, "identifier", ""))
                if idx is None:
                    continue
                for instance in getattr(string_match, "instances", []) or []:
                    total += 1
                    start = int(instance.offset)
                    if 0 <= start < end:
                        name, bucket = self.meta[idx]
                        ranked.append((start, bucket, idx))
        ranked.sort()
        return total, [(self.meta[idx][0], start, False) for start, _b, idx in ranked[:8]]


# --------------------------------------------------------------------------- 锚点重建 / 定位器
def reconstruct_anchors(matcher) -> tuple[list[bytes], list[list[tuple[int, int, int, int]]], dict]:
    """按 ``peid._build_index`` 的规则重建锚点（并与线上自动机逐条核对）。

    返回 (patterns, refs, info)：``patterns[i]`` 是第 i 个唯一锚点，
    ``refs[i]`` 是共享该锚点的签名列表 ``(sig_idx, anchor_pos, anchor_len, bucket)``。
    """
    index = matcher._index
    refs_by_anchor: dict[bytes, list[tuple[int, int, int, int]]] = {}
    for sig_idx, sig in enumerate(index.signatures):
        plan = index.plans[sig_idx]
        if sig.ep_only or not plan.runs:
            continue
        bucket = 0 if sig.mask[0] == 0xFF else 1
        start, _end, anchor_bytes = max(plan.runs, key=lambda r: (len(set(r[2])), r[1] - r[0]))
        anchor_bytes = bytes(anchor_bytes)
        if len(set(anchor_bytes)) < 2:
            continue  # 低熵锚点走 regex_anchors，不进 AC
        refs_by_anchor.setdefault(anchor_bytes, []).append(
            (sig_idx, start, len(anchor_bytes), bucket)
        )

    patterns = list(refs_by_anchor.keys())
    refs = [refs_by_anchor[p] for p in patterns]
    info: dict = {"anchor_keys": len(patterns), "anchor_refs": sum(len(r) for r in refs)}
    automaton = index.automaton
    if automaton is None:
        raise SystemExit(
            "pyahocorasick 不可用：PeidMatcher.scan 会走 legacy 路径，锚点变体没有意义。"
        )
    mismatched = 0
    for i, pattern in enumerate(patterns):
        got = automaton.get(pattern.decode("latin-1"))
        if got is None or set(got) != set(refs[i]):
            mismatched += 1
    if mismatched or len(patterns) != len(automaton):
        raise SystemExit(
            f"锚点重建与线上自动机不一致：keys={len(patterns)} automaton={len(automaton)} "
            f"mismatched={mismatched}（peid.py 改动后需同步本工具）"
        )
    info["anchor_reconstruction"] = "ok"
    return patterns, refs, info


class AnchorLocator:
    name = "base"

    def locate(self, data: bytes, end: int, window_end: int) -> dict[int, dict[int, tuple[int, int]]] | None:
        raise NotImplementedError


class AcAnchorLocator(AnchorLocator):
    """与 ``PeidMatcher._scan_indexed`` A 类完全相同的定位逻辑（现状）。"""

    name = "anchor_ac"

    def __init__(self, matcher) -> None:
        self.automaton = matcher._index.automaton

    def locate(self, data: bytes, end: int, window_end: int):
        candidates: dict[int, dict[int, tuple[int, int]]] = {}
        window = data[:window_end].decode("latin-1")
        for match_end, payload in self.automaton.iter(window):
            for sig_idx, anchor_pos, anchor_len, bucket in payload:
                start = match_end - anchor_pos - anchor_len + 1
                if 0 <= start < end:
                    slot = candidates.get(start)
                    if slot is None:
                        candidates[start] = {sig_idx: (bucket, sig_idx)}
                    elif sig_idx not in slot:
                        slot[sig_idx] = (bucket, sig_idx)
        return candidates


class _HitListLocator(AnchorLocator):
    """把 (pattern_id, end_offset) 命中翻译成产品 A 类的候选表。"""

    def __init__(self, refs: Sequence[Sequence[tuple[int, int, int, int]]]) -> None:
        self.refs = refs

    def _scan(self, data: bytes) -> list[tuple[int, int]]:
        raise NotImplementedError

    def locate(self, data: bytes, end: int, window_end: int):
        candidates: dict[int, dict[int, tuple[int, int]]] = {}
        for pid, match_end in self._scan(data[:window_end]):
            for sig_idx, anchor_pos, anchor_len, bucket in self.refs[pid]:
                start = match_end - anchor_pos - anchor_len + 1
                if 0 <= start < end:
                    slot = candidates.get(start)
                    if slot is None:
                        candidates[start] = {sig_idx: (bucket, sig_idx)}
                    elif sig_idx not in slot:
                        slot[sig_idx] = (bucket, sig_idx)
        return candidates


class PyAnchorLocator(_HitListLocator):
    name = "anchor_sams_py"

    def __init__(self, matcher: SamsPyMatcher, refs) -> None:
        super().__init__(refs)
        self.matcher = matcher

    def _scan(self, data: bytes):
        return self.matcher.scan_bytes(data)


class DllAnchorLocator(_HitListLocator):
    name = "anchor_sams_dll"

    def __init__(self, dll: SamsDll, refs) -> None:
        super().__init__(refs)
        self.dll = dll

    def _scan(self, data: bytes):
        return self.dll.scan_bytes(data)


class YaraAnchorLocator(_HitListLocator):
    """用 **已安装的 yara-python** 当锚点定位器（零新依赖 / 零新许可）。

    把 501 条锚点编译成一条 ``rule { strings: $a0 = { .. } ... condition: any of them }``；
    yara-python 4.5.4 的 ``StringMatch.instances`` 会返回该串在窗口里的**全部**命中
    （实测 20,000 次重复也不截断），所以候选集可以做到与 AC 逐条一致。
    """

    name = "anchor_yara"

    def __init__(self, patterns: Sequence[bytes], refs) -> None:
        import yara as yara_module

        super().__init__(refs)
        self.yara = yara_module
        self.patterns = list(patterns)
        self.lengths = [len(p) for p in self.patterns]
        self.ids = {f"$a{i}": i for i in range(len(self.patterns))}
        lines = ["rule peid_anchors {", "  strings:"]
        for i, pattern in enumerate(self.patterns):
            hexs = " ".join(f"{b:02x}" for b in pattern)
            lines.append(f"    $a{i} = {{ {hexs} }}")
        lines += ["  condition:", "    any of them", "}"]
        self.rule_source_bytes = len("\n".join(lines))
        t = time.perf_counter()
        self.rules = yara_module.compile(source="\n".join(lines))
        self.compile_ms = (time.perf_counter() - t) * 1000.0

    def _scan(self, data: bytes):
        out: list[tuple[int, int]] = []
        for rule_match in self.rules.match(data=data):
            for string_match in getattr(rule_match, "strings", []) or []:
                if hasattr(string_match, "identifier"):
                    pid = self.ids.get(string_match.identifier)
                    if pid is None:
                        continue
                    end_shift = self.lengths[pid] - 1
                    for instance in getattr(string_match, "instances", []) or []:
                        out.append((pid, int(instance.offset) + end_shift))
                else:  # yara-python < 4.3 的 tuple 形式兜底
                    offset, identifier, _matched = string_match
                    pid = self.ids.get(identifier)
                    if pid is not None:
                        out.append((pid, int(offset) + self.lengths[pid] - 1))
        return out


# --------------------------------------------------------------------------- 用可替换定位器复刻 scan
def scan_with_locator(matcher, data: bytes, limit: int, locator: AnchorLocator) -> dict:
    """复刻 ``PeidMatcher._scan_indexed``，只把 A 类锚点定位器换成可插拔实现。

    返回 dict：hits / n_candidates / n_verify / n_b_class_hits / fallback。
    语义与产品逐行对应（偏移升序、同偏移精确桶在前、8 条上限、B 类与全通配）。
    """
    from dreamav.packers.peid import (
        _SCAN_CANDIDATE_CAP,
        _SCAN_HIT_LIMIT,
        MIN_SCAN_BYTES,
    )

    index = matcher._index
    result = {"hits": [], "n_candidates": 0, "n_verify": 0, "n_b_hits": 0, "fallback": False}
    if len(data) < MIN_SCAN_BYTES or index.max_scan_sig_len <= 0:
        return result
    end = min(len(data), limit)
    if end <= 0:
        return result
    window_end = min(len(data), end + index.max_scan_sig_len - 1)
    ranked: list[tuple[int, int, int]] = []
    candidates = locator.locate(data, end, window_end)
    if candidates is None or len(candidates) > _SCAN_CANDIDATE_CAP:
        result["fallback"] = True
        result["hits"] = [(h.name, h.offset, h.ep_only) for h in matcher._scan_legacy(data, limit)]
        return result
    result["n_candidates"] = len(candidates)
    a_hits = 0
    verify = matcher._verify_plan
    plans = index.plans
    for start in sorted(candidates):
        for bucket, sig_idx in sorted(candidates[start].values()):
            result["n_verify"] += 1
            if verify(data, start, plans[sig_idx]):
                ranked.append((start, bucket, sig_idx))
                a_hits += 1
                if a_hits >= _SCAN_HIT_LIMIT:
                    break
        if a_hits >= _SCAN_HIT_LIMIT:
            break

    if index.regex_anchors:
        window = data[:window_end]
        for sig_idx, bucket, rx in index.regex_anchors:
            found = 0
            for match in rx.finditer(window):
                start = match.start()
                if start >= end:
                    break
                if verify(data, start, plans[sig_idx]):
                    ranked.append((start, bucket, sig_idx))
                    result["n_b_hits"] += 1
                    found += 1
                    if found >= _SCAN_HIT_LIMIT:
                        break

    for sig_idx in index.always_scan:
        plan = plans[sig_idx]
        bucket = 0 if index.signatures[sig_idx].mask[0] == 0xFF else 1
        for start in range(min(end, _SCAN_HIT_LIMIT)):
            if start + plan.length <= len(data):
                ranked.append((start, bucket, sig_idx))

    if ranked:
        ranked.sort()
        result["hits"] = [
            (index.signatures[sig_idx].name, start, False)
            for start, _bucket, sig_idx in ranked[:_SCAN_HIT_LIMIT]
        ]
    return result


def scan_b_class_only(matcher, data: bytes, limit: int) -> int:
    """只跑 B 类（低熵锚点整条正则 + 全通配）的耗时对照；结果不参与判定。"""
    from dreamav.packers.peid import _SCAN_HIT_LIMIT, MIN_SCAN_BYTES

    index = matcher._index
    if len(data) < MIN_SCAN_BYTES or index.max_scan_sig_len <= 0:
        return 0
    end = min(len(data), limit)
    if end <= 0:
        return 0
    window_end = min(len(data), end + index.max_scan_sig_len - 1)
    window = data[:window_end]
    found_hits = 0
    for sig_idx, bucket, rx in index.regex_anchors:
        found = 0
        for match in rx.finditer(window):
            start = match.start()
            if start >= end:
                break
            if matcher._verify_plan(data, start, index.plans[sig_idx]):
                found += 1
                found_hits += 1
                if found >= _SCAN_HIT_LIMIT:
                    break
    return found_hits


# --------------------------------------------------------------------------- 文件集
def collect_drivers(directory: Path, count: int, min_bytes: int = 4096) -> list[Path]:
    files = []
    for path in directory.glob("*.sys"):
        try:
            if path.stat().st_size < min_bytes:
                continue
            with path.open("rb") as fh:
                if fh.read(2) != b"MZ":
                    continue
        except OSError:
            continue
        files.append(path)
    files.sort(key=lambda p: (p.stat().st_size, p.name))
    if not files:
        return []
    if count >= len(files):
        return files
    if count == 1:
        return [files[len(files) // 2]]
    picked = {files[int(round(i * (len(files) - 1) / (count - 1)))] for i in range(count)}
    return sorted(picked, key=lambda p: (p.stat().st_size, p.name))


def collect_repo_files(paths: Iterable[Path]) -> list[Path]:
    out = []
    for path in paths:
        path = Path(path)
        if path.is_file():
            out.append(path)
    return out


# --------------------------------------------------------------------------- 主流程
def normalize_hits(hits) -> list[tuple]:
    return [(h.name, h.offset, h.ep_only) for h in hits]


def summarize_variant(records: Sequence[dict], key: str) -> dict:
    values = [r[key] for r in records if r.get(key) is not None]
    if not values:
        return {"n": 0}
    return {
        "n": len(values),
        "total_ms": sum(values),
        "mean_ms": statistics.fmean(values),
        "median_ms": statistics.median(values),
        "p90_ms": pct(values, 0.90),
        "max_ms": max(values),
    }


def format_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    lines = [" | ".join(h.ljust(widths[i]) for i, h in enumerate(headers))]
    lines.append("-+-".join("-" * w for w in widths))
    for row in rows:
        lines.append(" | ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)))
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="PEiD 签名匹配：现状 pyahocorasick vs SAMS 混合自动机（+ 静态启发式阶段耗时）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例：\n"
            "  .venv\\Scripts\\python.exe tools\\bench_peid_match.py\n"
            "  .venv\\Scripts\\python.exe tools\\bench_peid_match.py --drivers-count 50 --no-repo\n"
            "  .venv\\Scripts\\python.exe tools\\bench_peid_match.py --no-sams-dll --quick\n"
        ),
    )
    parser.add_argument("--drivers-dir", default=r"C:\Windows\System32\drivers", help="真实 PE 目录")
    parser.add_argument("--drivers-count", type=int, default=200, help="抽多少个驱动文件（默认 200）")
    parser.add_argument("--drivers-min-bytes", type=int, default=4096, help="驱动最小字节数")
    parser.add_argument("--repo-files", nargs="*", default=None,
                        help="仓库大文件（默认 release-0.14.3-r60 下 3 个 30~50MB 文件）")
    parser.add_argument("--no-repo", action="store_true", help="不测仓库大文件")
    parser.add_argument("--limit", type=int, default=LIMIT_DEFAULT,
                        help="PEiD scan 的 limit 字节（默认 131072，对应 packers.scan_limit_bytes）")
    parser.add_argument("--repeats", type=int, default=3, help="每个变体的重复次数（取中位数）")
    parser.add_argument("--sams-py-repeats", type=int, default=1, help="纯 Python SAMS 的重复次数")
    parser.add_argument("--sams-dll", default=str(DEFAULT_DLL), help="Anvil-SAMS DLL 路径（可缺省）")
    parser.add_argument("--no-sams-dll", action="store_true", help="不加载 SAMS DLL")
    parser.add_argument("--no-sams-masked", action="store_true",
                        help="不测 SAMS 的 MaskedEngine（PEiD 掩码签名专用 API）")
    parser.add_argument("--no-yara-anchor", action="store_true",
                        help="不测「用已装 yara-python 做锚点定位」的零新依赖方案")
    parser.add_argument("--no-yara-masked", action="store_true",
                        help="不测「PEiD 掩码签名整体编译成 YARA hex string」的零新依赖全 C 方案")
    parser.add_argument("--limit-sweep", action="store_true",
                        help="额外测 scan_limit 131072→16384 的耗时/命中变化（前 N 个驱动）")
    parser.add_argument("--limit-sweep-files", type=int, default=50, help="limit 扫描的文件数")
    parser.add_argument("--b-class-detail", action="store_true",
                        help="拆开 6 个低熵正则锚点的单独耗时")
    parser.add_argument("--b-class-detail-files", type=int, default=10, help="B 类明细文件数")
    parser.add_argument("--skip-yara", action="store_true", help="跳过 YARA 阶段")
    parser.add_argument("--skip-features", action="store_true", help="跳过 PE 特征提取")
    parser.add_argument("--skip-pefile", action="store_true", help="跳过 pefile 解析")
    parser.add_argument("--skip-keywords", action="store_true", help="跳过 keyword_hits")
    parser.add_argument("--json-out", default=None, help="JSON 输出路径（默认 data/reports/...）")
    parser.add_argument("--quick", action="store_true", help="等价于 --drivers-count 30 --no-repo --repeats 1")
    args = parser.parse_args(argv)
    if args.quick:
        args.drivers_count = 30
        args.no_repo = True
        args.repeats = 1
        args.sams_py_repeats = 1

    started_at = time.strftime("%Y-%m-%d %H:%M:%S")
    packages: dict[str, str] = {}
    for name in ("ahocorasick", "yara", "pefile", "numpy"):
        try:
            module = __import__(name)
            packages[name] = str(getattr(module, "__version__", "?"))
        except Exception:
            packages[name] = "missing"
    print("=" * 78)
    print("DreamAV PEiD matcher benchmark (pyahocorasick vs Anvil-SAMS)")
    print(f"time={started_at}  python={platform.python_version()}  machine={platform.node()}")
    cpu = [cpu_probe_ms()]
    for _ in range(2):
        cpu.append(cpu_probe_ms())
    cpu_probe = statistics.median(cpu)
    print(f"cpu_probe_ms={cpu_probe:.1f}  (纯 Python 忙等，越高=同机争用越大)")
    print("=" * 78)

    # ---- 导入产品代码（失败时给出清晰提示）
    try:
        from dreamav.features.pe_features import PEFeatureExtractor, keyword_hits
        from dreamav.packers.peid import (
            PeidMatcher,
            clear_index_cache,
            entry_point_offset,
        )
        from dreamav.rules.yara_engine import YaraEngine
    except Exception as exc:  # pragma: no cover
        print(f"[FATAL] 无法导入 dreamav: {type(exc).__name__}: {exc}")
        return 2

    # ---- PEiD 索引 / 锚点
    clear_index_cache()
    t = time.perf_counter()
    matcher = PeidMatcher()
    cold_index_ms = (time.perf_counter() - t) * 1000.0
    index = matcher._index
    patterns, anchor_refs, anchor_info = reconstruct_anchors(matcher)
    print(f"PEiD: signatures={len(index.signatures)}  anchor_keys={len(patterns)}  "
          f"anchor_refs={anchor_info['anchor_refs']}  regex_anchors={len(index.regex_anchors)}  "
          f"max_sig_len={index.max_scan_sig_len}  cold_index={cold_index_ms:.1f}ms")

    # ---- SAMS 构建（DLL 可选）
    dll = None
    dll_handle = None
    dll_stats: dict = {}
    masked_engine = None
    masked_stats: dict = {}
    if not args.no_sams_dll:
        dll_path = Path(args.sams_dll)
        if dll_path.is_file():
            try:
                t = time.perf_counter()
                dll = SamsDll(dll_path)
                dll_handle = dll.create(patterns)
                dll_build_ms = (time.perf_counter() - t) * 1000.0
                dll_stats = {
                    "path": str(dll_path),
                    "sha256": sha256_file(dll_path),
                    "bytes": dll_path.stat().st_size,
                    "nodes": dll.node_count(),
                    "hot_rows": dll.hot_rows(),
                    "memory_bytes": dll.memory_bytes(),
                    "build_ms": dll_build_ms,
                }
                print(f"SAMS DLL: {dll_path}  nodes={dll_stats['nodes']}  "
                      f"hot_rows={dll_stats['hot_rows']}  mem={dll_stats['memory_bytes']:,}B  "
                      f"build={dll_build_ms:.1f}ms")
                if not args.no_sams_masked:
                    masked_engine = MaskedSamsEngine(dll, index.signatures)
                    masked_stats = {
                        "patterns": masked_engine.patterns,
                        "tokens": masked_engine.tokens,
                        "nodes": masked_engine.nodes,
                        "hot_rows": masked_engine.hot_rows,
                        "memory_bytes": masked_engine.memory_bytes,
                        "build_ms": masked_engine.build_ms,
                        "atom_stats": masked_engine.atom_stats,
                    }
                    print(f"SAMS masked: patterns={masked_engine.patterns} tokens={masked_engine.tokens} "
                          f"nodes={masked_engine.nodes} mem={masked_engine.memory_bytes:,}B "
                          f"atoms(median={masked_engine.atom_stats['median']}, "
                          f"noatom={masked_engine.atom_stats['noatom']}) build={masked_engine.build_ms:.1f}ms")
            except Exception as exc:
                print(f"[WARN] SAMS DLL 加载失败（继续做纯 Python 对比）: {type(exc).__name__}: {exc}")
                dll = None
                dll_handle = None
                masked_engine = None
        else:
            print(f"[WARN] 未找到 SAMS DLL: {dll_path}（用 --sams-dll 指定或 --no-sams-dll 静音）")

    t = time.perf_counter()
    sams_py = SamsPyMatcher(patterns)
    sams_py_build_ms = (time.perf_counter() - t) * 1000.0
    py_stats = {
        "nodes": sams_py.nodes,
        "frontier": sams_py.frontier,
        "cut_depth": sams_py.cut_depth,
        "bitmap_nodes": sams_py.bitmap_nodes,
        "compact_slots": sams_py.compact_slots,
        "output_entries": sams_py.output_entries,
        "memory_bytes": sams_py.memory_bytes,
        "build_ms": sams_py_build_ms,
        "dense_row_bytes_equiv": sams_py.nodes * ALPHABET * 4,
    }
    print(f"SAMS py: nodes={py_stats['nodes']} frontier={py_stats['frontier']} "
          f"cut_depth={py_stats['cut_depth']} bitmap_nodes={py_stats['bitmap_nodes']} "
          f"compact={py_stats['compact_slots']} mem={py_stats['memory_bytes']:,}B "
          f"build={sams_py_build_ms:.1f}ms")

    # ---- 定位器
    locators: list[AnchorLocator] = [AcAnchorLocator(matcher)]
    yara_anchor_info: dict = {}
    if not args.no_yara_anchor:
        try:
            yara_locator = YaraAnchorLocator(patterns, anchor_refs)
            locators.append(yara_locator)
            yara_anchor_info = {
                "rule_source_bytes": yara_locator.rule_source_bytes,
                "compile_ms": yara_locator.compile_ms,
                "strings": len(patterns),
            }
            print(f"YARA anchor locator: strings={len(patterns)} "
                  f"source={yara_locator.rule_source_bytes:,}B compile={yara_locator.compile_ms:.1f}ms")
        except Exception as exc:  # pragma: no cover
            print(f"[WARN] YARA 锚点定位器初始化失败: {type(exc).__name__}: {exc}")
    if dll is not None and dll_handle is not None:
        locators.append(DllAnchorLocator(dll, anchor_refs))
    locators.append(PyAnchorLocator(sams_py, anchor_refs))

    # ---- YARA 整签名（含通配）直接匹配：零新依赖的全 C 方案
    yara_masked = None
    yara_masked_info: dict = {}
    if not args.no_yara_masked:
        try:
            yara_masked = YaraMaskedMatcher(index.signatures)
            yara_masked_info = {
                "patterns": len(yara_masked.sigs),
                "rule_source_bytes": yara_masked.rule_source_bytes,
                "compile_ms": yara_masked.compile_ms,
            }
            print(f"YARA masked signatures: patterns={len(yara_masked.sigs)} "
                  f"source={yara_masked.rule_source_bytes:,}B compile={yara_masked.compile_ms:.1f}ms")
        except Exception as exc:  # pragma: no cover
            print(f"[WARN] YARA 整签名匹配器初始化失败: {type(exc).__name__}: {exc}")
            yara_masked = None

    # ---- 文件集
    driver_paths = collect_drivers(Path(args.drivers_dir), max(1, args.drivers_count),
                                   args.drivers_min_bytes)
    repo_paths = [] if args.no_repo else collect_repo_files(
        DEFAULT_REPO_FILES if args.repo_files is None else [Path(p) for p in args.repo_files]
    )
    if not driver_paths:
        print(f"[FATAL] 没有可用的驱动 PE: {args.drivers_dir}")
        return 2
    print(f"files: drivers={len(driver_paths)} repo={len(repo_paths)}")

    # ---- 可选阶段的一次性加载
    extractor = None
    yara = None
    packed_scanner = None
    try:
        if not args.skip_features:
            t = time.perf_counter()
            extractor = PEFeatureExtractor()
            print(f"PEFeatureExtractor init: {(time.perf_counter()-t)*1000:.1f}ms")
        if not args.skip_yara:
            from dreamav.config import EXTERNAL_RULE_DIRS

            t = time.perf_counter()
            yara = YaraEngine(EXTERNAL_RULE_DIRS)
            n_rule_files = yara.load()
            print(f"YARA load: {(time.perf_counter()-t)*1000:.1f}ms files={n_rule_files} "
                  f"rules={yara.rule_count} errors={yara.load_errors[:2]}")
            if not yara.available:
                print("[WARN] YARA 不可用，跳过该阶段")
                yara = None
            elif PACKED_RULE.is_file():
                import yara as yara_module
                t = time.perf_counter()
                packed_scanner = yara_module.compile(filepath=str(PACKED_RULE))
                print(f"packed.yar compile: {(time.perf_counter()-t)*1000:.1f}ms")
    except Exception as exc:  # pragma: no cover
        print(f"[WARN] 可选阶段初始化失败: {type(exc).__name__}: {exc}")

    # ---- 逐文件测量
    per_file: list[dict] = []

    def process(paths: Sequence[Path], group: str, is_repo: bool) -> None:
        for path in paths:
            try:
                data = path.read_bytes()
            except OSError as exc:
                print(f"  [skip] {path}: {exc}")
                continue
            record: dict = {
                "group": group,
                "path": str(path),
                "bytes": len(data),
                "mz": data[:2] == b"MZ",
            }
            # 1) 产品 scan
            product_ms, product_min, product_hits = measure(
                lambda: matcher.scan(data, limit=args.limit), args.repeats
            )
            record["peid_product_ms"] = product_ms
            record["peid_product_min_ms"] = product_min
            record["peid_hits"] = normalize_hits(product_hits)

            # 2) 只定位（A 类锚点），不做逐候选验证
            for locator in locators:
                key = f"{locator.name}_ms"
                ms, _mn, value = measure(
                    lambda loc=locator: loc.locate(
                        data,
                        min(len(data), args.limit),
                        min(len(data), min(len(data), args.limit) + index.max_scan_sig_len - 1),
                    ),
                    args.sams_py_repeats if locator.name == "anchor_sams_py" else args.repeats,
                )
                record[key] = ms
                if isinstance(value, dict):
                    record["candidate_offsets"] = len(value)
                    record["candidate_sig_refs"] = sum(len(v) for v in value.values())

            # 3) 用各定位器跑完整 scan（与产品同一套验证/合并逻辑）
            #    AC 控制组只跑 1 次：它用于证明复刻逻辑与产品逐条一致，计时不参与对比。
            for locator in locators:
                full_key = f"scan_{locator.name}_ms"
                result: dict = {}

                def run_locator(loc=locator):
                    nonlocal result
                    result = scan_with_locator(matcher, data, args.limit, loc)
                    return result["hits"]

                if locator.name == "anchor_ac":
                    loc_repeats = 1
                elif locator.name == "anchor_sams_py":
                    loc_repeats = args.sams_py_repeats
                else:
                    loc_repeats = args.repeats
                ms, _mn, hits = measure(run_locator, loc_repeats)
                record[full_key] = ms
                record[f"scan_{locator.name}_result"] = {
                    "hits": hits,
                    "n_candidates": result.get("n_candidates"),
                    "n_verify": result.get("n_verify"),
                    "n_b_hits": result.get("n_b_hits"),
                    "fallback": result.get("fallback"),
                }

            # 3b) SAMS MaskedEngine：A+B 全部交给 C（含低熵签名）
            if masked_engine is not None:
                end = min(len(data), args.limit)
                window_end = min(len(data), end + index.max_scan_sig_len - 1)
                masked_window = data[:window_end]
                ms, _mn, masked_value = measure(
                    lambda: masked_engine.scan_top8(masked_window, end), args.repeats
                )
                record["scan_sams_masked_ms"] = ms
                if masked_value:
                    n_matches, top8 = masked_value
                    record["sams_masked_result"] = {"hits": top8, "n_matches": n_matches}

            # 3c) YARA 整签名（含通配）直接匹配：零新依赖的全 C 方案
            if yara_masked is not None:
                end = min(len(data), args.limit)
                window_end = min(len(data), end + index.max_scan_sig_len - 1)
                yara_masked_window = data[:window_end]
                ms, _mn, masked_value = measure(
                    lambda: yara_masked.scan_top8(yara_masked_window, end), args.repeats
                )
                record["scan_yara_masked_ms"] = ms
                if masked_value:
                    n_matches, top8 = masked_value
                    record["yara_masked_result"] = {"hits": top8, "n_matches": n_matches}

            # 4) B 类单独计时（低熵正则锚点）
            ms_b, _mn, _v = measure(
                lambda: scan_b_class_only(matcher, data, args.limit), max(1, args.repeats // 3)
            )
            record["peid_b_class_ms"] = ms_b

            # 5) 入口点签名（match_at）
            def ep_match():
                ep = entry_point_offset(data)
                return matcher.match_at(data, ep) if ep is not None else []

            ms_ep, _mn, ep_hits = measure(ep_match, args.repeats)
            record["peid_match_at_ms"] = ms_ep
            record["peid_ep_hits"] = normalize_hits(ep_hits)

            # 6) keyword_hits（产品内部 sample = data[:4MB]）
            if not args.skip_keywords:
                sample = data[: 4 << 20]
                ms_kw, _mn, kw = measure(lambda: keyword_hits(sample), args.repeats)
                record["keyword_hits_ms"] = ms_kw
                record["keyword_sample_bytes"] = len(sample)
                record["keyword_hits"] = len(kw)

            # 7) YARA 全量 / packed.yar 单独（仅 MZ）
            if yara is not None:
                def yara_full():
                    return yara.scan_bytes(data)

                ms_y, _mn, yhits = measure(yara_full, 1)
                record["yara_ms"] = ms_y
                record["yara_hits"] = len(yhits)
                if packed_scanner is not None and record["mz"]:
                    def yara_packed():
                        return packed_scanner.match(data=data)

                    ms_yp, _mn, phits = measure(yara_packed, 1)
                    record["yara_packed_ms"] = ms_yp
                    record["yara_packed_hits"] = len(phits)

            # 8) PE 特征提取
            if extractor is not None:
                ms_f, _mn, fres = measure(lambda: extractor.extract(data), 1)
                record["features_ms"] = ms_f
                record["features_ok"] = bool(fres.ok)
                record["features_dim"] = int(fres.vector.shape[0])

            # 9) pefile 解析
            if not args.skip_pefile:
                try:
                    import pefile

                    def pefile_parse():
                        pe = pefile.PE(data=data, fast_load=True)
                        pe.close()

                    ms_p, _mn, _v = measure(pefile_parse, 1)
                    record["pefile_ms"] = ms_p
                except Exception as exc:  # pragma: no cover
                    record["pefile_error"] = f"{type(exc).__name__}: {exc}"

            per_file.append(record)
            if is_repo or len(per_file) % 20 == 0:
                print(
                    f"  [{group}] {path.name[:40]:40s} {len(data):>10,}B  "
                    f"peid={record['peid_product_ms']:7.2f}ms "
                    f"anchor_ac={record.get('anchor_ac_ms', float('nan')):7.2f}ms "
                    f"anchor_dll={record.get('anchor_sams_dll_ms', float('nan')):6.2f}ms "
                    f"yara={record.get('yara_ms', float('nan')):8.2f}ms "
                    f"features={record.get('features_ms', float('nan')):7.2f}ms"
                )

    print("\n--- measuring ------------------------------------------------------")
    process(driver_paths, "drivers", False)
    process(repo_paths, "repo", True)

    # ---- scan_limit 敏感性（产品同样代码，仅改 limit）
    limit_sweep = None
    if args.limit_sweep:
        sweep_records = evenly_sample(
            [r for r in per_file if r["group"] == "drivers"], max(1, args.limit_sweep_files)
        )
        limits = [args.limit]
        for candidate in (65536, 32768, 16384):
            if candidate < args.limit and candidate not in limits:
                limits.append(candidate)
        sweep_rows = []
        for limit in limits:
            times = []
            changed = 0
            added = removed = 0
            for record in sweep_records:
                data = Path(record["path"]).read_bytes()
                ms, _mn, hits = measure(lambda: matcher.scan(data, limit=limit), 1)
                times.append(ms)
                norm = normalize_hits(hits)
                if norm != record["peid_hits"]:
                    changed += 1
                    base = set(record["peid_hits"])
                    now = set(norm)
                    added += len(now - base)
                    removed += len(base - now)
            sweep_rows.append({
                "limit": limit,
                "files": len(sweep_records),
                "mean_ms": statistics.fmean(times),
                "median_ms": statistics.median(times),
                "changed_files": changed,
                "added_hits": added,
                "removed_hits": removed,
            })
        limit_sweep = sweep_rows
        print("\n--- scan_limit sensitivity (product scan, "
              f"{len(sweep_records)} evenly sampled drivers) ------------------------")
        print(format_table(
            ["limit bytes", "mean ms/file", "median", "changed hit lists", "+hits", "-hits"],
            [
                [f"{row['limit']}", f"{row['mean_ms']:.2f}", f"{row['median_ms']:.2f}",
                 f"{row['changed_files']}/{row['files']}", f"{row['added_hits']}", f"{row['removed_hits']}"]
                for row in sweep_rows
            ],
        ))

    # ---- B 类 6 条低熵正则锚点的单条耗时
    b_class_detail = None
    if args.b_class_detail and index.regex_anchors:
        detail_records = evenly_sample(
            [r for r in per_file if r["group"] == "drivers"], max(1, args.b_class_detail_files)
        )
        detail: dict[str, list[float]] = {}
        for record in detail_records:
            data = Path(record["path"]).read_bytes()
            end = min(len(data), args.limit)
            window_end = min(len(data), end + index.max_scan_sig_len - 1)
            window = data[:window_end]
            for sig_idx, _bucket, rx in index.regex_anchors:
                times = []
                t = time.perf_counter()
                found = 0
                for match in rx.finditer(window):
                    start = match.start()
                    if start >= end:
                        break
                    if matcher._verify_plan(data, start, index.plans[sig_idx]):
                        found += 1
                        if found >= 8:
                            break
                times.append((time.perf_counter() - t) * 1000.0)
                name = index.signatures[sig_idx].name
                detail.setdefault(name, []).extend(times)
        b_class_detail = {
            name: {"mean_ms": statistics.fmean(values), "n": len(values)}
            for name, values in sorted(detail.items(), key=lambda kv: -statistics.fmean(kv[1]))
        }
        print(f"\n--- B class per-signature cost ({len(detail_records)} evenly sampled drivers) -------")
        print(format_table(
            ["signature", "mean ms/file", "n"],
            [[name, f"{info['mean_ms']:.2f}", str(info["n"])] for name, info in b_class_detail.items()],
        ))

    # ---- 聚合
    groups: dict[str, list[dict]] = {}
    for record in per_file:
        groups.setdefault(record["group"], []).append(record)
    variant_keys = ["peid_product_ms"]
    variant_keys += [f"{loc.name}_ms" for loc in locators]
    variant_keys += [f"scan_{loc.name}_ms" for loc in locators]
    variant_keys += ["scan_sams_masked_ms", "scan_yara_masked_ms", "peid_b_class_ms", "peid_match_at_ms"]
    summary: dict[str, dict] = {}
    for group, records in groups.items():
        summary[group] = {
            "files": len(records),
            "bytes": sum(r["bytes"] for r in records),
            "variants": {key: summarize_variant(records, key) for key in variant_keys},
            "stage": {
                key: summarize_variant(records, key)
                for key in ("keyword_hits_ms", "peid_product_ms", "yara_ms", "features_ms", "pefile_ms")
            },
        }

    # ---- 一致性
    parity: dict = {}
    for loc in locators:
        key = f"scan_{loc.name}_result"
        mismatch_files = 0
        examples = []
        for record in per_file:
            result = record.get(key)
            if not result:
                continue
            if result["hits"] != record["peid_hits"]:
                mismatch_files += 1
                if len(examples) < 3:
                    examples.append({
                        "path": record["path"],
                        "product": record["peid_hits"],
                        "variant": result["hits"],
                    })
        full_key = f"scan_{loc.name}_ms"
        speed = None
        if summary.get("drivers", {}).get("variants", {}).get(full_key, {}).get("mean_ms"):
            base = summary["drivers"]["variants"]["peid_product_ms"]["mean_ms"]
            speed = base / summary["drivers"]["variants"][full_key]["mean_ms"]
        parity[loc.name] = {
            "mismatch_files": mismatch_files,
            "files": len(per_file),
            "speedup_drivers": speed,
            "examples": examples,
        }

    if masked_engine is not None:
        mismatch_files = 0
        examples = []
        compared = 0
        for record in per_file:
            result = record.get("sams_masked_result")
            if not result:
                continue
            compared += 1
            if result["hits"] != record["peid_hits"]:
                mismatch_files += 1
                if len(examples) < 3:
                    examples.append({
                        "path": record["path"],
                        "product": record["peid_hits"],
                        "variant": result["hits"],
                    })
        speed = None
        masked_summary = summary.get("drivers", {}).get("variants", {}).get("scan_sams_masked_ms", {})
        if masked_summary.get("mean_ms"):
            speed = summary["drivers"]["variants"]["peid_product_ms"]["mean_ms"] / masked_summary["mean_ms"]
        parity["sams_masked"] = {
            "mismatch_files": mismatch_files,
            "files": compared,
            "speedup_drivers": speed,
            "examples": examples,
        }

    if yara_masked is not None:
        mismatch_files = 0
        examples = []
        compared = 0
        for record in per_file:
            result = record.get("yara_masked_result")
            if not result:
                continue
            compared += 1
            if result["hits"] != record["peid_hits"]:
                mismatch_files += 1
                if len(examples) < 3:
                    examples.append({
                        "path": record["path"],
                        "product": record["peid_hits"],
                        "variant": result["hits"],
                    })
        speed = None
        masked_summary = summary.get("drivers", {}).get("variants", {}).get("scan_yara_masked_ms", {})
        if masked_summary.get("mean_ms"):
            speed = summary["drivers"]["variants"]["peid_product_ms"]["mean_ms"] / masked_summary["mean_ms"]
        parity["yara_masked"] = {
            "mismatch_files": mismatch_files,
            "files": compared,
            "speedup_drivers": speed,
            "examples": examples,
        }

    # ---- 输出
    def variant_row(key: str, label: str, show_speed: bool = True) -> list[str]:
        s = summary.get("drivers", {}).get("variants", {}).get(key, {})
        if not s or not s.get("n"):
            return [label, "-", "-", "-", "-"]
        base = summary["drivers"]["variants"].get("peid_product_ms", {}).get("mean_ms", 1.0)
        speed = f"{base / s['mean_ms']:.2f}x" if show_speed else "-"
        return [
            label,
            f"{s['mean_ms']:.2f}",
            f"{s['median_ms']:.2f}",
            f"{s['p90_ms']:.2f}",
            speed,
        ]

    print("\n--- PEiD on drivers ------------------------------------------------")
    rows = [
        variant_row("peid_product_ms", "peid.scan (product)"),
        variant_row("anchor_ac_ms", "anchor only (AC)"),
        variant_row("anchor_yara_ms", "anchor only (YARA)"),
        variant_row("anchor_sams_dll_ms", "anchor only (SAMS DLL)"),
        variant_row("anchor_sams_py_ms", "anchor only (SAMS py)"),
        variant_row("scan_anchor_ac_ms", "scan via AC (control)", show_speed=False),
        variant_row("scan_anchor_yara_ms", "scan via YARA"),
        variant_row("scan_anchor_sams_dll_ms", "scan via SAMS DLL"),
        variant_row("scan_anchor_sams_py_ms", "scan via SAMS py"),
        variant_row("scan_sams_masked_ms", "scan via SAMS masked (C)"),
        variant_row("scan_yara_masked_ms", "scan via YARA masked (C)"),
        variant_row("peid_b_class_ms", "B class only (regex)", show_speed=False),
        variant_row("peid_match_at_ms", "match_at (EP)", show_speed=False),
    ]
    print(format_table(["variant", "mean ms/file", "median", "p90", "vs product"], rows))

    stage_total = 0.0
    stage_rows = []
    label_map = {
        "keyword_hits_ms": "keyword_hits (<=4MB)",
        "peid_product_ms": "peid.scan",
        "yara_ms": "yara full ruleset",
        "features_ms": "PE features extract",
        "pefile_ms": "pefile parse (diag)*",
    }
    additive_keys = ("keyword_hits_ms", "peid_product_ms", "yara_ms", "features_ms")
    for key in additive_keys:
        stage_total += summary.get("drivers", {}).get("stage", {}).get(key, {}).get("total_ms", 0.0)
    for key, label in label_map.items():
        s = summary.get("drivers", {}).get("stage", {}).get(key, {})
        if not s or not s.get("n"):
            continue
        share = f"{100.0 * s['total_ms'] / stage_total:.1f}%" if (stage_total and key in additive_keys) else "-"
        stage_rows.append([
            label,
            f"{s['mean_ms']:.2f}",
            f"{s['median_ms']:.2f}",
            f"{s['p90_ms']:.2f}",
            share,
            str(s["n"]),
        ])
    print(f"\n--- static heuristic stages on drivers (same {len(groups.get('drivers', []))} files) ----")
    print(format_table(["stage", "mean ms/file", "median", "p90", "share**", "n"], stage_rows))
    print("** share = stage total / sum of the four additive stages; "
          "pefile parse is a diagnostic sub-cost inside features, not additive")

    packed_summary = summarize_variant(
        [r for r in groups.get("drivers", []) if r.get("yara_packed_ms") is not None], "yara_packed_ms"
    )
    if packed_summary.get("n"):
        print(f"  packed.yar alone: {packed_summary['mean_ms']:.2f} ms/file "
              f"(median {packed_summary['median_ms']:.2f}, n={packed_summary['n']})")

    if groups.get("repo"):
        print("\n--- repo large files -----------------------------------------------")
        rows = []
        for record in groups["repo"]:
            rows.append([
                Path(record["path"]).name[:44],
                f"{record['bytes'] / (1 << 20):.1f}M",
                f"{record['peid_product_ms']:.2f}",
                f"{record.get('keyword_hits_ms', float('nan')):.1f}",
                f"{record.get('yara_ms', float('nan')):.1f}",
                f"{record.get('features_ms', float('nan')):.1f}",
                f"{record.get('pefile_ms', float('nan')):.2f}",
            ])
        print(format_table(["file", "size", "peid", "keyword", "yara", "features", "pefile"], rows))

    print("\n--- parity ---------------------------------------------------------")
    for name, info in parity.items():
        speed = info["speedup_drivers"]
        speed_text = "n/a" if speed is None else f"{speed:.2f}x"
        print(f"  product vs scan via {name}: mismatched files={info['mismatch_files']}/{info['files']} "
              f"speedup(drivers)={speed_text}")
        for example in info["examples"]:
            print(f"    example: {example['path']}")
            print(f"      product={example['product']}")
            print(f"      variant={example['variant']}")

    print("\n--- memory / build -------------------------------------------------")
    print(f"  SAMS py  : nodes={py_stats['nodes']} frontier_rows={py_stats['frontier'] * ALPHABET} "
          f"compact_slots={py_stats['compact_slots']} mem={py_stats['memory_bytes']:,}B "
          f"(dense-row equivalent {py_stats['dense_row_bytes_equiv']:,}B, "
          f"{py_stats['dense_row_bytes_equiv'] / py_stats['memory_bytes']:.1f}x)")
    if dll_stats:
        print(f"  SAMS DLL : nodes={dll_stats['nodes']} mem={dll_stats['memory_bytes']:,}B "
              f"build={dll_stats['build_ms']:.1f}ms sha256={dll_stats['sha256'][:16]}...")
    if masked_stats:
        print(f"  SAMS masked: patterns={masked_stats['patterns']} tokens={masked_stats['tokens']} "
              f"nodes={masked_stats['nodes']} mem={masked_stats['memory_bytes']:,}B "
              f"atoms min/median/p90/max={masked_stats['atom_stats']['min']}/"
              f"{masked_stats['atom_stats']['median']}/{masked_stats['atom_stats']['p90']}/"
              f"{masked_stats['atom_stats']['max']} noatom={masked_stats['atom_stats']['noatom']}")
    if yara_masked_info:
        print(f"  YARA masked: patterns={yara_masked_info['patterns']} "
              f"source={yara_masked_info['rule_source_bytes']:,}B "
              f"compile={yara_masked_info['compile_ms']:.1f}ms")
    print(f"  PEiD cold index build: {cold_index_ms:.1f}ms; SAMS py build: {sams_py_build_ms:.1f}ms")

    # ---- JSON
    report = {
        "meta": {
            "tool": "tools/bench_peid_match.py",
            "started_at": started_at,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "packages": packages,
            "cpu_probe_ms": cpu_probe,
            "limit": args.limit,
            "repeats": args.repeats,
            "sams_py_repeats": args.sams_py_repeats,
            "drivers_dir": str(args.drivers_dir),
            "code_hashes": {
                "dreamav/packers/peid.py": sha256_file(ROOT / "dreamav" / "packers" / "peid.py"),
                "dreamav/features/pe_features.py": sha256_file(ROOT / "dreamav" / "features" / "pe_features.py"),
                "dreamav/rules/yara_engine.py": sha256_file(ROOT / "dreamav" / "rules" / "yara_engine.py"),
                "data/rules/peid/userdb.txt": sha256_file(ROOT / "data" / "rules" / "peid" / "userdb.txt"),
                "packed.yar": sha256_file(PACKED_RULE),
            },
        },
        "peid": {
            "signatures": len(index.signatures),
            "anchor_keys": len(patterns),
            "anchor_refs": anchor_info["anchor_refs"],
            "regex_anchors": len(index.regex_anchors),
            "always_scan": len(index.always_scan),
            "max_scan_sig_len": index.max_scan_sig_len,
            "cold_index_ms": cold_index_ms,
            "sams_py": py_stats,
            "sams_dll": dll_stats,
            "sams_masked": masked_stats,
            "yara_anchor": yara_anchor_info,
            "yara_masked": yara_masked_info,
        },
        "limit_sweep": limit_sweep,
        "b_class_detail": b_class_detail,
        "summary": summary,
        "parity": parity,
        "files": per_file,
    }
    json_out = Path(args.json_out) if args.json_out else (
        ROOT / "data" / "reports" / f"peid_match_bench_{time.strftime('%Y%m%d_%H%M%S')}.json"
    )
    if not json_out.is_absolute():
        json_out = ROOT / json_out
    json_out.parent.mkdir(parents=True, exist_ok=True)
    json_out.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"\nJSON -> {json_out}")

    if masked_engine is not None:
        masked_engine.close()
    if dll is not None:
        dll.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

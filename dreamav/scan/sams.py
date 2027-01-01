"""Anvil-SAMS 原生后端（可选）：把多模式匹配交给 SAMS 的掩码自动机。

背景：Anvil-SAMS 是分层稀疏/稠密自适应的多模式匹配实现（MINT + MINT-CODE
许可，源码在 ``third_party/anvil-sams``，我们**未修改**它，只编译成
``tools/anvil-sams/anvil-sams.dll``）。PEiD 全文件签名扫描的特点是「模式多、
每条带掩码（?? / ?A 半字节通配）、每次只扫前 128KB」，正是它的场景。

接入方式与边界：

- **可选后端**：DLL 存在且能加载时启用；缺失、加载失败、架构不符时
  ``available() == False``，调用方自动退回 pyahocorasick 锚点实现。
- **我们自己的优化**（不算上游功劳）：只把「非入口点、且有精确字节段」的签名
  送进掩码机；全通配签名、EP 签名仍走原路径；结果按（偏移, 首字节桶, 签名序）
  排序，与旧实现逐字段一致（``tools/test_peid_parity.py`` 验证）。
- 掩码语义与原实现一致：每个位置 256 位允许集合，位图交给 DLL 校验，
  因此命中即已验证，不需要再做 Python 逐字节比较。
- 加载失败不抛异常、不拖慢路径：首次探测后缓存结果。
"""

from __future__ import annotations

import ctypes
import os
import threading
from pathlib import Path
from typing import Any, Sequence

__all__ = [
    "available",
    "describe",
    "selftest",
    "backend_generation",
    "cached_literal_matcher",
    "MaskedMatcher",
    "LiteralMatcher",
    "SAMS_DLL_ENV",
    "SAMS_DLL_NAME",
]

SAMS_DLL_ENV = "DREAMAV_SAMS_DLL"
SAMS_DLL_NAME = "anvil-sams.dll"
SAMS_AVX2_NAME = "anvil-sams-avx2.dll"
_PF_AVX2_INSTRUCTIONS_AVAILABLE = 40

try:  # 发布包里用 DREAMAV_ROOT 解析；源码态回退到仓库根
    from ..config import PROJECT_ROOT

    _ROOT = Path(PROJECT_ROOT)
except Exception:  # pragma: no cover
    _ROOT = Path(__file__).resolve().parents[2]


def cpu_has_avx2() -> bool:
    """Windows 自带的 CPU 特性探测（不执行任何 AVX2 指令，安全用于加载前判断）。"""
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        return bool(kernel32.IsProcessorFeaturePresent(_PF_AVX2_INSTRUCTIONS_AVAILABLE))
    except Exception:  # noqa: BLE001 - 非 Windows / 老系统按不支持处理
        return False


class _SamsMatch(ctypes.Structure):
    _fields_ = [
        ("pattern_id", ctypes.c_uint32),
        ("length", ctypes.c_uint32),
        ("position", ctypes.c_uint64),
    ]


_lock = threading.Lock()
_loaded: Any = None
_load_error = ""
_probed = False
_probed_env = ""
_variant = ""
_cpu_avx2: bool | None = None
_cpu_lock = threading.Lock()
_selftest_cache: tuple[str, dict[str, Any]] | None = None
_generation = 0
_MAX_SAMS_PATTERNS = 100_000
_MAX_SAMS_TOKENS = 8_000_000
_MAX_SEARCH_CAPACITY = 1_000_000
_SAMS_DISABLE_VALUES = {"0", "off", "none", "false", "disable", "disabled"}


def _cpu_has_avx2_cached() -> bool:
    """Probe AVX2 once; candidate enumeration must not issue repeated API calls."""
    global _cpu_avx2
    if _cpu_avx2 is not None:
        return _cpu_avx2
    with _cpu_lock:
        if _cpu_avx2 is None:
            _cpu_avx2 = cpu_has_avx2()
        return _cpu_avx2


def _candidates() -> list[tuple[Path, str]]:
    env = os.environ.get(SAMS_DLL_ENV, "").strip()
    # 显式指定（或显式关闭）时不再回退内置 DLL：文档承诺
    # "DREAMAV_SAMS_DLL 指向不存在路径即可退回纯 Python/AC"，关闭用 0/off。
    if env:
        if env.lower() in _SAMS_DISABLE_VALUES:
            return []
        return [(Path(env), "env")]
    base = _ROOT / "tools" / "anvil-sams"
    paths: list[tuple[Path, str]] = []
    # AVX2 版优先，但只在 CPU 真支持时尝试（否则非法指令会直接崩进程）
    if _cpu_has_avx2_cached():
        paths.append((base / SAMS_AVX2_NAME, "avx2"))
    paths.append((base / SAMS_DLL_NAME, "portable"))
    paths.append((_ROOT / "artifacts" / "anvil" / "build" / SAMS_DLL_NAME, "dev"))
    return paths


def _load() -> Any:
    global _loaded, _load_error, _probed, _probed_env, _variant, _selftest_cache, _generation
    env_key = os.environ.get(SAMS_DLL_ENV, "").strip()
    with _lock:
        if _probed and _probed_env == env_key:
            return _loaded
        # 环境变量在进程运行期发生变化：重新探测，避免测试/诊断脚本切换后端失效。
        _probed = True
        _probed_env = env_key
        _generation += 1
        _loaded = None
        _load_error = ""
        _variant = ""
        _selftest_cache = None
        for path, variant in _candidates():
            if not path.is_file():
                continue
            try:
                lib = ctypes.CDLL(str(path))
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
                lib.AnvilSamsSearch.restype = ctypes.c_int64
                lib.AnvilSamsSearch.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_char_p,
                    ctypes.c_uint64,
                    ctypes.POINTER(_SamsMatch),
                    ctypes.c_uint64,
                ]
                lib.AnvilSamsDestroy.restype = None
                lib.AnvilSamsDestroy.argtypes = [ctypes.c_void_p]
                lib.AnvilSamsNodeCount.restype = ctypes.c_uint64
                lib.AnvilSamsNodeCount.argtypes = [ctypes.c_void_p]
                lib.AnvilSamsMemoryBytes.restype = ctypes.c_uint64
                lib.AnvilSamsMemoryBytes.argtypes = [ctypes.c_void_p]
                _loaded = lib
                _variant = variant
                _load_error = ""
                return _loaded
            except (OSError, AttributeError) as exc:
                # 缺导出符号（旧版/异架构 DLL）也必须降级，不能让首次探测抛异常。
                _load_error = f"{path.name}: {exc}"
                continue
        if not _load_error:
            if env_key and env_key.lower() in _SAMS_DISABLE_VALUES:
                _load_error = f"已通过 {SAMS_DLL_ENV}={env_key} 禁用"
            elif env_key:
                _load_error = f"未找到 {SAMS_DLL_ENV} 指定的 DLL: {env_key}"
            else:
                _load_error = "未找到 anvil-sams DLL（tools/anvil-sams/）"
        return None


def available() -> bool:
    return _load() is not None


def backend_generation() -> int:
    """后端重新探测代数：环境变量切换后递增，供上层缓存失效使用。"""
    _load()
    return _generation


def selftest() -> dict[str, Any]:
    """运行时 ABI 自检：构造带通配的掩码模式并校验命中位置与总数。

    结果按当前变体缓存；PEiD 加载前或 ``dreamav --sams-status`` 可调用，不触碰样本。
    """
    global _selftest_cache
    lib = _load()
    if lib is None:
        return {"ok": False, "variant": "", "error": _load_error}
    variant = _variant
    if _selftest_cache is not None and _selftest_cache[0] == variant:
        return dict(_selftest_cache[1])
    try:
        sample = b"AA" + b"PK\x03\x04" + b"UPX0" + b"\x60\xe8\x7f\x11"
        matcher = MaskedMatcher([
            (1, b"PK\x03\x04", b"\xff" * 4),
            (2, b"\x60\xe8\x00\x11", bytes([0xFF, 0xFF, 0x00, 0xFF])),
        ])
        try:
            matches, total = matcher.search(sample)
        finally:
            matcher.close()
        got = sorted(matches)
        want = [(1, 2), (2, sample.index(b"\x60\xe8\x7f\x11"))]
        result = {"ok": bool(got == want and total >= 2), "variant": variant,
                  "hits": len(got), "error": "" if got == want else f"unexpected {got!r}"}
    except Exception as exc:  # noqa: BLE001
        result = {"ok": False, "variant": variant, "error": f"{type(exc).__name__}: {exc}"}
    _selftest_cache = (variant, dict(result))
    return result


def describe() -> dict[str, Any]:
    lib = _load()
    return {
        "available": lib is not None,
        "variant": _variant,
        "cpu_avx2": _cpu_has_avx2_cached(),
        "error": _load_error,
        "candidates": [f"{path} ({variant})" for path, variant in _candidates()],
        "selftest": selftest() if lib is not None else {"ok": False, "variant": "",
                                                        "error": _load_error},
    }


def _masked_words(value: int, mask: int) -> tuple[int, int, int, int]:
    """Enumerate only subsets of the don't-care bits."""
    words = [0, 0, 0, 0]
    free = mask ^ 0xFF
    fixed = value & mask
    subset = free
    while True:
        byte = fixed | subset
        words[byte >> 6] |= 1 << (byte & 63)
        if not subset:
            return words[0], words[1], words[2], words[3]
        subset = (subset - 1) & free


class MaskedMatcher:
    """把一组「字节+掩码」模式交给 SAMS 原生掩码自动机。"""

    def __init__(self, patterns: Sequence[tuple[int, bytes, bytes]]) -> None:
        """``patterns``: ``(pattern_id, values, masks)``，每字节 mask 指定要比较的位。"""
        self._handle: int | None = None
        self._handle_lock = threading.Lock()
        lib = _load()
        if lib is None:
            raise RuntimeError("anvil-sams 不可用：" + _load_error)
        self._lib = lib
        self._pattern_count = 0
        count = len(patterns)
        if count > _MAX_SAMS_PATTERNS:
            raise ValueError(f"pattern 数超过安全上限 {_MAX_SAMS_PATTERNS}")
        if count == 0:
            return
        lengths = (ctypes.c_uint64 * count)()
        ids = (ctypes.c_uint32 * count)()
        tokens = 0
        seen_ids: set[int] = set()
        for index, (pattern_id, values, masks) in enumerate(patterns):
            if len(values) != len(masks):
                raise ValueError("pattern values/masks 长度不一致")
            if (type(pattern_id) is not int or not 0 <= pattern_id <= 0xFFFFFFFF
                    or pattern_id in seen_ids):
                raise ValueError("pattern_id 必须是唯一的 uint32")
            seen_ids.add(pattern_id)
            if not values:
                raise ValueError("不接受零长度 pattern")
            if not isinstance(values, bytes) or not isinstance(masks, bytes):
                raise ValueError("pattern values 和 masks 必须是 bytes")
            lengths[index] = len(values)
            ids[index] = pattern_id
            tokens += len(values)
            if tokens > _MAX_SAMS_TOKENS:
                raise ValueError(f"pattern tokens 超过安全上限 {_MAX_SAMS_TOKENS}")
        if tokens <= 0:
            return
        mask_words = (ctypes.c_uint64 * (tokens * 4))()
        partial_words: dict[tuple[int, int], tuple[int, int, int, int]] = {}
        cursor = 0
        for _pid, values, masks in patterns:
            for value, mask in zip(values, masks):
                base = cursor * 4
                if mask == 0xFF:
                    mask_words[base + (value >> 6)] |= 1 << (value & 63)
                elif mask == 0x00:
                    for word in range(4):
                        mask_words[base + word] = 0xFFFFFFFFFFFFFFFF
                else:
                    key = (value & mask, mask)
                    words = partial_words.get(key)
                    if words is None:
                        words = partial_words[key] = _masked_words(*key)
                    mask_words[base:base + 4] = words
                cursor += 1
        handle = lib.AnvilSamsCreateMasked(
            mask_words, lengths, ids, count, 0, None, 0, 0
        )
        if not handle:
            raise RuntimeError("AnvilSamsCreateMasked 返回空句柄")
        self._handle = int(handle)
        self._pattern_count = count
        self._nodes = int(lib.AnvilSamsNodeCount(handle))
        self._memory = int(lib.AnvilSamsMemoryBytes(handle))

    @property
    def pattern_count(self) -> int:
        return self._pattern_count

    @property
    def nodes(self) -> int:
        return getattr(self, "_nodes", 0)

    @property
    def memory_bytes(self) -> int:
        return getattr(self, "_memory", 0)

    def search(self, data: bytes, capacity: int = 512) -> tuple[list[tuple[int, int]], int]:
        """返回 ``([(pattern_id, position)], total)``；position 是命中起点。"""
        if not data:
            return [], 0
        capacity = max(1, int(capacity))
        if capacity > _MAX_SEARCH_CAPACITY:
            raise ValueError(f"capacity 超过安全上限 {_MAX_SEARCH_CAPACITY}")
        with self._handle_lock:
            if self._handle is None:
                return [], 0
            matches = (_SamsMatch * capacity)()
            total = int(self._lib.AnvilSamsSearch(
                ctypes.c_void_p(self._handle), data, len(data), matches, capacity,
            ))
        if total < 0:
            raise RuntimeError(f"AnvilSamsSearch failed ({total})")
        out: list[tuple[int, int]] = []
        limit = min(capacity, max(0, total))
        for index in range(limit):
            item = matches[index]
            # DLL 的 position 是**命中最后一个字节的下标**（含），换成起点
            start = int(item.position) - int(item.length) + 1
            if not item.length or start < 0 or item.position >= len(data):
                raise RuntimeError("AnvilSamsSearch returned an invalid match")
            out.append((int(item.pattern_id), start))
        return out, total

    def close(self) -> None:
        lock = getattr(self, "_handle_lock", None)
        if lock is None:
            return
        with lock:
            handle = self._handle
            self._handle = None
        if handle:
            try:
                self._lib.AnvilSamsDestroy(ctypes.c_void_p(handle))
            except Exception:  # noqa: BLE001
                pass

    def __del__(self) -> None:  # pragma: no cover - 解释器退出时尽力释放
        self.close()


class LiteralMatcher:
    """精确字面量多模式匹配（无通配）：给关键字/字符串信号表复用的薄封装。

    与 MaskedMatcher 共用同一个原生句柄和线程安全锁；同样不保证线程并行扫描，
    但一次调用即可同时返回所有字面量在文本中的全部重叠命中位置。
    """

    def __init__(self, patterns: Sequence[tuple[int, bytes]]) -> None:
        cleaned: list[tuple[int, bytes, bytes]] = []
        for pattern_id, literal in patterns:
            if not isinstance(literal, bytes) or not literal:
                raise ValueError("LiteralMatcher 需要非空 bytes 字面量")
            cleaned.append((pattern_id, literal, b"\xff" * len(literal)))
        self._inner = MaskedMatcher(cleaned)
        self._lengths = {pattern_id: len(literal) for pattern_id, literal, _ in cleaned}

    @property
    def pattern_count(self) -> int:
        return self._inner.pattern_count

    @property
    def nodes(self) -> int:
        return self._inner.nodes

    @property
    def memory_bytes(self) -> int:
        return self._inner.memory_bytes

    def length_of(self, pattern_id: int) -> int:
        return self._lengths[pattern_id]

    def search(self, data: bytes, capacity: int = 2048) -> tuple[list[tuple[int, int]], int]:
        return self._inner.search(data, capacity=capacity)

    def close(self) -> None:
        inner = getattr(self, "_inner", None)
        if inner is not None:
            inner.close()

    def __del__(self) -> None:  # pragma: no cover
        try:
            self.close()
        except Exception:
            pass


_CACHED_LITERAL_LOCK = threading.Lock()
_CACHED_LITERAL_MAX = 64
_CACHED_LITERAL_MATCHERS: dict[tuple[int, tuple[bytes, ...]], LiteralMatcher] = {}


def cached_literal_matcher(literals: Sequence[bytes]) -> LiteralMatcher | None:
    """按固定字面量表缓存 ``LiteralMatcher``；不可用/非法输入返回 ``None``。

    上层（脚本预筛、ELF 特征、下载器线索、PE 关键字等）共享同一张小缓存表，
    避免每个扫描入口各写一份懒加载/线程安全逻辑。缓存 key 包含后端代数，
    运行期切换 ``DREAMAV_SAMS_DLL`` 后不会复用旧句柄。
    """
    try:
        items = tuple(literals)
        if not items or any(not isinstance(item, bytes) or not item for item in items):
            return None
        if _load() is None:
            return None
        key = (_generation, items)
        with _CACHED_LITERAL_LOCK:
            matcher = _CACHED_LITERAL_MATCHERS.get(key)
            if matcher is None:
                matcher = LiteralMatcher([(idx, literal) for idx, literal in enumerate(items)])
                if len(_CACHED_LITERAL_MATCHERS) < _CACHED_LITERAL_MAX:
                    _CACHED_LITERAL_MATCHERS[key] = matcher
            return matcher
    except Exception:  # noqa: BLE001 - 原生后端异常一律由调用方走旧路径
        return None

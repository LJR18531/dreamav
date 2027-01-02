"""Anvil-SAMS 原生后端（可选）：完整接入上游 v0.1 的精确/掩码/热行 API。

上游：https://github.com/LoveProgrammingMint/Anvil-SAMS （vendored 源在
``third_party/anvil-sams``，未修改；DLL 由 ``tools/anvil-sams/build.cmd`` 构建）。
只导出 8 个 C ABI 函数，本模块全部绑定并做运行时自检：

- ``AnvilSamsCreate`` / ``AnvilSamsCreateEx``：精确字面量 AC，后者支持 sample +
  ``hot_rows`` 预热点行优化（≥65536 节点时生效）；``ExactMatcher`` / ``LiteralMatcher``。
- ``AnvilSamsCreateMasked``：逐字节 256 位允许集合的掩码引擎（PEiD ``??``/``?A``）；
  ``MaskedMatcher``。
- ``AnvilSamsSearch`` / ``AnvilSamsDestroy``：搜索（position=最后字节下标，换算
  起点）+ 生命周期；``AnvilSamsNodeCount`` / ``AnvilSamsHotRows`` /
  ``AnvilSamsMemoryBytes``：可观测指标（诊断/容量控制）。

工程边界：
- **可选后端**：DLL 缺失、加载失败、架构不符或导出不全时 ``available() == False``，
  调用方自动退回旧实现；``DREAMAV_SAMS_DLL=0/off/none/false/disable/disabled``
  可彻底关闭，显式路径缺失不会偷偷回退内置 DLL。
- **线程安全语义对齐上游源码**：``SamsEngine::Scan`` 是 ``const``、仅用局部数组，
  因此 ``ExactMatcher``/``LiteralMatcher`` 允许并发搜索（关闭时等待在途搜索）；
  ``MaskedEngine::Scan`` 会写成员 ``hits_``/``atom_hits_``，``MaskedMatcher``
  用实例锁串行化搜索，避免同句柄并发竞争。
- **缓存**：``cached_literal_matcher()`` 按后端代数 + 字面量表共享缓存，环境变量
  切换后自动失效；所有调用失败均回退旧路径。
"""

from __future__ import annotations

import ctypes
import os
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any

__all__ = [
    "SAMS_AVX2_NAME",
    "SAMS_DLL_ENV",
    "SAMS_DLL_NAME",
    "ExactMatcher",
    "LiteralMatcher",
    "MaskedMatcher",
    "available",
    "backend_generation",
    "cached_literal_matcher",
    "describe",
    "selftest",
]

SAMS_DLL_ENV = "DREAMAV_SAMS_DLL"
SAMS_DLL_NAME = "anvil-sams.dll"
SAMS_AVX2_NAME = "anvil-sams-avx2.dll"
_PF_AVX2_INSTRUCTIONS_AVAILABLE = 40
_REQUIRED_EXPORTS = (
    "AnvilSamsCreate",
    "AnvilSamsCreateEx",
    "AnvilSamsCreateMasked",
    "AnvilSamsDestroy",
    "AnvilSamsSearch",
    "AnvilSamsNodeCount",
    "AnvilSamsHotRows",
    "AnvilSamsMemoryBytes",
)

try:  # 发布包里用 DREAMAV_ROOT 解析；源码态回退到仓库根
    from ..config import PROJECT_ROOT

    _ROOT = Path(PROJECT_ROOT)
except Exception:  # pragma: no cover
    _ROOT = Path(__file__).resolve().parents[2]


def cpu_has_avx2() -> bool:
    """Windows 自带的 CPU 特性探测（不执行任何 AVX2 指令，安全用于加载前判断）。"""
    try:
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


_U8_PTR = ctypes.POINTER(ctypes.c_uint8)
_U8_PTR_PTR = ctypes.POINTER(_U8_PTR)
_U32_PTR = ctypes.POINTER(ctypes.c_uint32)
_U64_PTR = ctypes.POINTER(ctypes.c_uint64)
_MATCH_PTR = ctypes.POINTER(_SamsMatch)

_lock = threading.Lock()
_loaded: Any = None
_loaded_path = ""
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


def _bind_library(lib: Any) -> None:
    """绑定上游 v0.1 的全部 8 个导出；缺任一符号会抛 AttributeError 触发降级。"""
    missing = [name for name in _REQUIRED_EXPORTS if not hasattr(lib, name)]
    if missing:
        raise AttributeError(f"missing exports: {', '.join(missing)}")

    lib.AnvilSamsCreate.restype = ctypes.c_void_p
    lib.AnvilSamsCreate.argtypes = [
        _U8_PTR_PTR,
        _U64_PTR,
        _U32_PTR,
        ctypes.c_uint32,
        ctypes.c_int32,
    ]
    lib.AnvilSamsCreateEx.restype = ctypes.c_void_p
    lib.AnvilSamsCreateEx.argtypes = [
        _U8_PTR_PTR,
        _U64_PTR,
        _U32_PTR,
        ctypes.c_uint32,
        ctypes.c_int32,
        ctypes.c_char_p,
        ctypes.c_uint64,
        ctypes.c_uint32,
    ]
    lib.AnvilSamsCreateMasked.restype = ctypes.c_void_p
    lib.AnvilSamsCreateMasked.argtypes = [
        _U64_PTR,
        _U64_PTR,
        _U32_PTR,
        ctypes.c_uint32,
        ctypes.c_int32,
        ctypes.c_char_p,
        ctypes.c_uint64,
        ctypes.c_uint32,
    ]
    lib.AnvilSamsDestroy.restype = None
    lib.AnvilSamsDestroy.argtypes = [ctypes.c_void_p]
    lib.AnvilSamsSearch.restype = ctypes.c_int64
    lib.AnvilSamsSearch.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_uint64,
        _MATCH_PTR,
        ctypes.c_uint64,
    ]
    lib.AnvilSamsNodeCount.restype = ctypes.c_uint64
    lib.AnvilSamsNodeCount.argtypes = [ctypes.c_void_p]
    lib.AnvilSamsHotRows.restype = ctypes.c_uint64
    lib.AnvilSamsHotRows.argtypes = [ctypes.c_void_p]
    lib.AnvilSamsMemoryBytes.restype = ctypes.c_uint64
    lib.AnvilSamsMemoryBytes.argtypes = [ctypes.c_void_p]


def _load() -> Any:
    global _loaded, _loaded_path, _load_error, _probed, _probed_env, _variant
    global _selftest_cache, _generation
    env_key = os.environ.get(SAMS_DLL_ENV, "").strip()
    with _lock:
        if _probed and _probed_env == env_key:
            return _loaded
        # 环境变量在进程运行期发生变化：重新探测，避免测试/诊断脚本切换后端失效。
        _probed = True
        _probed_env = env_key
        _generation += 1
        _loaded = None
        _loaded_path = ""
        _load_error = ""
        _variant = ""
        _selftest_cache = None
        for path, variant in _candidates():
            if not path.is_file():
                continue
            try:
                lib = ctypes.CDLL(str(path))
                _bind_library(lib)
                _loaded = lib
                _loaded_path = str(path)
                _variant = variant
                _load_error = ""
                return _loaded
            except Exception as exc:  # noqa: BLE001 - 缺导出/异架构/损坏 DLL 都必须降级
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


def _validate_hot_options(sample: bytes | bytearray | memoryview | None, hot_rows: int) -> tuple[bytes | None, int, int]:
    if sample is not None and not isinstance(sample, (bytes, bytearray, memoryview)):
        raise ValueError("sample 必须是 bytes-like 或 None")
    if type(hot_rows) is not int or not 0 <= hot_rows <= 0xFFFFFFFF:
        raise ValueError("hot_rows 必须是 uint32")
    sample_bytes = bytes(sample) if sample is not None else None
    sample_length = len(sample_bytes) if sample_bytes is not None else 0
    if not sample_bytes:
        sample_bytes = None
    return sample_bytes, sample_length, hot_rows


def _validate_capacity(capacity: int) -> int:
    capacity = max(1, int(capacity))
    if capacity > _MAX_SEARCH_CAPACITY:
        raise ValueError(f"capacity 超过安全上限 {_MAX_SEARCH_CAPACITY}")
    return capacity


class _BaseMatcher:
    """原生句柄公共部分：生命周期、指标、异常安全搜索与结果校验。"""

    _DEFAULT_CAPACITY = 512
    _exclusive_search = True

    def _init_native_state(self, lib: Any) -> None:
        self._lib = lib
        self._handle: int | None = None
        self._pattern_count = 0
        self._pattern_ids: frozenset[int] = frozenset()
        self._nodes = 0
        self._memory = 0
        self._hot_rows = 0
        self._cond = threading.Condition(threading.Lock())
        self._active_searches = 0
        self._closing = False

    def _adopt_handle(self, handle: Any, pattern_count: int, pattern_ids: set[int]) -> None:
        if not handle:
            raise RuntimeError("AnvilSamsCreate 返回空句柄")
        native = int(handle)
        try:
            nodes = int(self._lib.AnvilSamsNodeCount(ctypes.c_void_p(native)))
            hot_rows = int(self._lib.AnvilSamsHotRows(ctypes.c_void_p(native)))
            memory = int(self._lib.AnvilSamsMemoryBytes(ctypes.c_void_p(native)))
        except Exception:
            try:
                self._lib.AnvilSamsDestroy(ctypes.c_void_p(native))
            except Exception:  # noqa: BLE001
                pass
            raise
        self._handle = native
        self._pattern_count = pattern_count
        self._pattern_ids = frozenset(pattern_ids)
        self._nodes = nodes
        self._memory = memory
        self._hot_rows = hot_rows

    @property
    def closed(self) -> bool:
        """句柄是否已释放（关闭后的 matcher 搜索返回空结果）。"""
        return getattr(self, "_handle", None) is None

    @property
    def pattern_count(self) -> int:
        return getattr(self, "_pattern_count", 0)

    @property
    def nodes(self) -> int:
        return getattr(self, "_nodes", 0)

    @property
    def memory_bytes(self) -> int:
        return getattr(self, "_memory", 0)

    @property
    def hot_rows(self) -> int:
        return getattr(self, "_hot_rows", 0)

    def _native_search(self, handle: int, data: bytes, capacity: int) -> tuple[list[tuple[int, int]], int]:
        matches = (_SamsMatch * capacity)()
        total = int(self._lib.AnvilSamsSearch(
            ctypes.c_void_p(handle), data, len(data), matches, capacity,
        ))
        if total < 0:
            raise RuntimeError(f"AnvilSamsSearch failed ({total})")
        out: list[tuple[int, int]] = []
        limit = min(capacity, max(0, total))
        known = self._pattern_ids
        for index in range(limit):
            item = matches[index]
            pattern_id = int(item.pattern_id)
            length = int(item.length)
            position = int(item.position)
            # DLL 的 position 是**命中最后一个字节的下标**（含），换成起点
            start = position - length + 1
            if (not length or start < 0 or position >= len(data)
                    or (known and pattern_id not in known)):
                raise RuntimeError("AnvilSamsSearch returned an invalid match")
            out.append((pattern_id, start))
        return out, total

    def search(self, data: bytes, capacity: int | None = None) -> tuple[list[tuple[int, int]], int]:
        """返回 ``([(pattern_id, position)], total)``；position 是命中起点。"""
        if not data:
            return [], 0
        if capacity is None:
            capacity = self._DEFAULT_CAPACITY
        capacity = _validate_capacity(capacity)
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data 必须是 bytes-like")
        payload = data if isinstance(data, bytes) else bytes(data)
        if self._exclusive_search:
            # MaskedEngine::Scan 会写成员 hits_/atom_hits_，同句柄必须串行。
            with self._cond:
                if self._closing or self._handle is None:
                    return [], 0
                return self._native_search(self._handle, payload, capacity)
        # SamsEngine::Scan 是 const（仅局部数组），允许并发搜索；close 等待在途搜索。
        with self._cond:
            if self._closing or self._handle is None:
                return [], 0
            handle = self._handle
            self._active_searches += 1
        try:
            return self._native_search(handle, payload, capacity)
        finally:
            with self._cond:
                self._active_searches -= 1
                if self._active_searches == 0:
                    self._cond.notify_all()

    def close(self) -> None:
        cond = getattr(self, "_cond", None)
        lib = getattr(self, "_lib", None)
        if cond is None or lib is None:
            return
        with cond:
            if self._closing and self._handle is None:
                return
            self._closing = True
            if not self._exclusive_search:
                while self._active_searches > 0:
                    cond.wait()
            handle = self._handle
            self._handle = None
        if handle:
            try:
                lib.AnvilSamsDestroy(ctypes.c_void_p(handle))
            except Exception:  # noqa: BLE001
                pass

    def __enter__(self) -> _BaseMatcher:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:  # pragma: no cover - 解释器退出时尽力释放
        try:
            self.close()
        except Exception:
            pass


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


class MaskedMatcher(_BaseMatcher):
    """把一组「字节+掩码」模式交给 SAMS 原生掩码自动机。"""

    _exclusive_search = True

    def __init__(
        self,
        patterns: Sequence[tuple[int, bytes, bytes]],
        *,
        sample: bytes | bytearray | memoryview | None = None,
        hot_rows: int = 0,
    ) -> None:
        """``patterns``: ``(pattern_id, values, masks)``，每字节 mask 指定要比较的位。

        ``sample``/``hot_rows`` 透传上游 ``AnvilSamsCreateMasked``；模式节点数
        ≥65536 时上游会按 sample 选热点行，小模式集不会启用（hot_rows 属性可查）。
        """
        lib = _load()
        if lib is None:
            raise RuntimeError("anvil-sams 不可用：" + _load_error)
        self._init_native_state(lib)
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
        sample_bytes, sample_length, hot_rows = _validate_hot_options(sample, hot_rows)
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
            mask_words, lengths, ids, count, 0,
            sample_bytes, sample_length, hot_rows,
        )
        self._adopt_handle(handle, count, seen_ids)


class ExactMatcher(_BaseMatcher):
    """上游精确字面量 AC 引擎（``AnvilSamsCreate``/``CreateEx``）。

    ``merge_outputs=True``（默认）会把失败链上的后缀模式输出并入终态，保证
    ``aa``/``a``、``abc``/``bc`` 等重叠/后缀模式都能报出；``False`` 仅返回终态
    自身输出，只有当模式集确定不存在后缀重叠时才适合手动关闭。并发搜索安全。
    """

    _DEFAULT_CAPACITY = 512
    _exclusive_search = False

    def __init__(
        self,
        patterns: Sequence[tuple[int, bytes]],
        *,
        merge_outputs: bool = True,
        sample: bytes | bytearray | memoryview | None = None,
        hot_rows: int = 0,
    ) -> None:
        lib = _load()
        if lib is None:
            raise RuntimeError("anvil-sams 不可用：" + _load_error)
        self._init_native_state(lib)
        count = len(patterns)
        if count > _MAX_SAMS_PATTERNS:
            raise ValueError(f"pattern 数超过安全上限 {_MAX_SAMS_PATTERNS}")
        if count == 0:
            return
        lengths = (ctypes.c_uint64 * count)()
        ids = (ctypes.c_uint32 * count)()
        pointers = (_U8_PTR * count)()
        buffers: list[Any] = []
        tokens = 0
        seen_ids: set[int] = set()
        for index, (pattern_id, literal) in enumerate(patterns):
            if (type(pattern_id) is not int or not 0 <= pattern_id <= 0xFFFFFFFF
                    or pattern_id in seen_ids):
                raise ValueError("pattern_id 必须是唯一的 uint32")
            seen_ids.add(pattern_id)
            if not isinstance(literal, bytes) or not literal:
                raise ValueError("ExactMatcher 需要非空 bytes 字面量")
            lengths[index] = len(literal)
            ids[index] = pattern_id
            tokens += len(literal)
            if tokens > _MAX_SAMS_TOKENS:
                raise ValueError(f"pattern tokens 超过安全上限 {_MAX_SAMS_TOKENS}")
            buf = ctypes.create_string_buffer(literal, len(literal))
            buffers.append(buf)
            pointers[index] = ctypes.cast(buf, _U8_PTR)
        sample_bytes, sample_length, hot_rows = _validate_hot_options(sample, hot_rows)
        merge = 1 if merge_outputs else 0
        if sample_bytes is None and hot_rows == 0:
            handle = lib.AnvilSamsCreate(pointers, lengths, ids, count, merge)
        else:
            handle = lib.AnvilSamsCreateEx(
                pointers, lengths, ids, count, merge,
                sample_bytes, sample_length, hot_rows,
            )
        # buffers 在 Create 返回前一直存活；上游 Trie 会复制模式内容。
        del buffers
        self._adopt_handle(handle, count, seen_ids)


class LiteralMatcher(ExactMatcher):
    """精确字面量多模式匹配（无通配）：给关键字/字符串信号表复用的薄封装。

    使用上游精确 AC 引擎（而不是全 0xFF 掩码模拟），比掩码路径构建更快、内存
    更小、密集命中快约 2×；支持重叠命中、``total`` 计数与 ``length_of()``。
    """

    _DEFAULT_CAPACITY = 2048

    def __init__(self, patterns: Sequence[tuple[int, bytes]]) -> None:
        cleaned: list[tuple[int, bytes]] = []
        for pattern_id, literal in patterns:
            if not isinstance(literal, bytes) or not literal:
                raise ValueError("LiteralMatcher 需要非空 bytes 字面量")
            cleaned.append((pattern_id, literal))
        super().__init__(cleaned, merge_outputs=True)
        self._lengths = {pattern_id: len(literal) for pattern_id, literal in cleaned}

    def length_of(self, pattern_id: int) -> int:
        return self._lengths[pattern_id]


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


def selftest() -> dict[str, Any]:
    """运行时 ABI 自检：掩码通配、精确重叠/后缀输出与 ``CreateEx`` 路径。

    结果按当前变体缓存；``python -m dreamav.scan.sams`` 可直接打印诊断 JSON。
    ``hits`` 保留为掩码用例命中数（上游自检兼容字段），精确路径结果在
    ``exact_hits``/``exact_ok`` 中。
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
        masked_ok = bool(got == want and total >= 2)

        exact = LiteralMatcher([(10, b"abc"), (11, b"bc"), (12, b"abc")])
        try:
            exact_matches, exact_total = exact.search(b"abcabc", capacity=32)
            exact_nodes = exact.nodes
            exact_memory = exact.memory_bytes
            exact_hot = exact.hot_rows
        finally:
            exact.close()
        want_exact = sorted([
            (10, 0), (11, 1), (12, 0),
            (10, 3), (11, 4), (12, 3),
        ])
        exact_ok = bool(sorted(exact_matches) == want_exact and exact_total == 6
                        and exact_nodes > 0 and exact_memory > 0 and exact_hot >= 0)

        # CreateEx 路径（sample + hot_rows）也要能用；小模式集不触发热点选择。
        ex = ExactMatcher([(20, b"xyz")], sample=b"00xyz11xyz", hot_rows=1)
        try:
            ex_matches, ex_total = ex.search(b"00xyz11xyz", capacity=8)
            ex_hot = ex.hot_rows
        finally:
            ex.close()
        create_ex_ok = bool(sorted(ex_matches) == [(20, 2), (20, 7)] and ex_total == 2
                            and ex_hot >= 0)

        ok = masked_ok and exact_ok and create_ex_ok
        errors: list[str] = []
        if not masked_ok:
            errors.append(f"masked unexpected {got!r}")
        if not exact_ok:
            errors.append(f"exact unexpected {sorted(exact_matches)!r}/{exact_total}")
        if not create_ex_ok:
            errors.append(f"create_ex unexpected {sorted(ex_matches)!r}/{ex_total}")
        result = {
            "ok": ok,
            "variant": variant,
            "hits": len(got),
            "exact_hits": len(exact_matches),
            "exact_ok": exact_ok,
            "create_ex_ok": create_ex_ok,
            "nodes": exact_nodes,
            "memory_bytes": exact_memory,
            "hot_rows": exact_hot,
            "error": "; ".join(errors),
        }
    except Exception as exc:  # noqa: BLE001
        result = {"ok": False, "variant": variant, "error": f"{type(exc).__name__}: {exc}"}
    _selftest_cache = (variant, dict(result))
    return result


def describe() -> dict[str, Any]:
    lib = _load()
    return {
        "available": lib is not None,
        "variant": _variant,
        "dll": _loaded_path,
        "cpu_avx2": _cpu_has_avx2_cached(),
        "error": _load_error,
        "candidates": [f"{path} ({variant})" for path, variant in _candidates()],
        "exports": list(_REQUIRED_EXPORTS) if lib is not None else [],
        "selftest": selftest() if lib is not None else {"ok": False, "variant": "",
                                                        "error": _load_error},
    }


if __name__ == "__main__":  # pragma: no cover - 手工诊断入口
    import json

    info = describe()
    print(json.dumps(info, ensure_ascii=False, indent=2))
    raise SystemExit(0 if info.get("available") and info.get("selftest", {}).get("ok") else 1)

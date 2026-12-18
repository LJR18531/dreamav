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
from typing import Any, Iterable, Sequence

__all__ = [
    "available",
    "describe",
    "MaskedMatcher",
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
_variant = ""


def _candidates() -> list[tuple[Path, str]]:
    env = os.environ.get(SAMS_DLL_ENV, "").strip()
    base = _ROOT / "tools" / "anvil-sams"
    paths: list[tuple[Path, str]] = []
    if env:
        paths.append((Path(env), "env"))
    # AVX2 版优先，但只在 CPU 真支持时尝试（否则非法指令会直接崩进程）
    if cpu_has_avx2():
        paths.append((base / SAMS_AVX2_NAME, "avx2"))
    paths.append((base / SAMS_DLL_NAME, "portable"))
    paths.append((_ROOT / "artifacts" / "anvil" / "build" / SAMS_DLL_NAME, "dev"))
    return paths


def _load() -> Any:
    global _loaded, _load_error, _probed, _variant
    with _lock:
        if _probed:
            return _loaded
        _probed = True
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
            except OSError as exc:
                _load_error = f"{path.name}: {exc}"
                continue
        if not _load_error:
            _load_error = "未找到 anvil-sams DLL（tools/anvil-sams/）"
        return None


def available() -> bool:
    return _load() is not None


def describe() -> dict[str, Any]:
    lib = _load()
    return {
        "available": lib is not None,
        "variant": _variant,
        "cpu_avx2": cpu_has_avx2(),
        "error": _load_error,
        "candidates": [f"{path} ({variant})" for path, variant in _candidates()],
    }


class MaskedMatcher:
    """把一组「字节+掩码」模式交给 SAMS 原生掩码自动机。"""

    def __init__(self, patterns: Sequence[tuple[int, bytes, bytes]]) -> None:
        """``patterns``: ``(pattern_id, values, masks)``，masks 每字节 0xFF/0x0F/0x00。"""
        lib = _load()
        if lib is None:
            raise RuntimeError("anvil-sams 不可用：" + _load_error)
        self._lib = lib
        self._pattern_count = 0
        self._handle: int | None = None
        count = len(patterns)
        if count == 0:
            return
        lengths = (ctypes.c_uint64 * count)()
        ids = (ctypes.c_uint32 * count)()
        tokens = 0
        for index, (_pid, values, masks) in enumerate(patterns):
            if len(values) != len(masks):
                raise ValueError("pattern values/masks 长度不一致")
            lengths[index] = len(values)
            ids[index] = int(patterns[index][0])
            tokens += len(values)
        if tokens <= 0:
            return
        mask_words = (ctypes.c_uint64 * (tokens * 4))()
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
                    for byte in range(256):
                        if (byte & mask) == (value & mask):
                            mask_words[base + (byte >> 6)] |= 1 << (byte & 63)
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
        if self._handle is None or not data:
            return [], 0
        capacity = max(1, int(capacity))
        matches = (_SamsMatch * capacity)()
        total = int(self._lib.AnvilSamsSearch(
            ctypes.c_void_p(self._handle),
            data,
            len(data),
            matches,
            capacity,
        ))
        out: list[tuple[int, int]] = []
        limit = min(capacity, max(0, total))
        for index in range(limit):
            item = matches[index]
            # DLL 的 position 是**命中最后一个字节的下标**（含），换成起点
            start = int(item.position) - int(item.length) + 1
            out.append((int(item.pattern_id), max(0, start)))
        return out, total

    def close(self) -> None:
        handle = self._handle
        self._handle = None
        if handle:
            try:
                self._lib.AnvilSamsDestroy(ctypes.c_void_p(handle))
            except Exception:  # noqa: BLE001
                pass

    def __del__(self) -> None:  # pragma: no cover - 解释器退出时尽力释放
        self.close()

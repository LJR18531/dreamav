"""PE 静态特征提取器（DreamAV 原生特征集 v1）。

设计要点
--------
1. **固定维度、固定顺序**：向量长度恒为 ``FEATURE_DIM``，训练与推理共用
   :func:`feature_names`，杜绝两端错位。
2. **确定性哈希**：导入表库名/函数名用 BLAKE2b 映射到固定桶，不受
   ``PYTHONHASHSEED`` 影响。
3. **可解释**：每个样本同时产出 ``factors``（人类可读证据），扫描器用它
   说明「为什么判黑」，而不是只丢一个概率。
4. **容错**：畸形 PE 不抛异常，返回全零向量并把 ``parse_error`` 置 1 ——
   畸形本身也是强信号。

特征分组（1653 维）
--------------------
==============  ======  ==================================================
分组            维度    说明
==============  ======  ==================================================
general            16   文件级统计：大小、整体/头尾熵、覆盖层
header             32   DOS/PE 头：类型、子系统、时间戳异常、目录存在性
sections          168   最多 12 个节区 × 14 个属性
imports_libs      256   导入 DLL 名哈希桶（计数取 log1p）
imports_funcs     512   导入函数名哈希桶（计数取 log1p）
imports_agg        20   导入表聚合统计
suspicious_apis    64   高危 API 命中位（人工精选）
exports            16   导出表统计
strings            57   字符串统计（9）+ 高危关键词命中（48）
byte_hist         256   字节值直方图（归一化）
byte_entropy      256   16×16 字节-熵二维直方图（加壳检测）
==============  ======  ==================================================
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
import pefile

import re

from .utils import (
    count_strings,
    entropy_array,
    log1p_scaled,
    looks_like_pe,
    stable_hash,
)

# ------------------------------------------------------------------ 维度常量
SECTIONS_MAX = 12
SECTION_FEATURES = 14
LIB_DIM = 256
FUNC_DIM = 512
BYTE_HIST_DIM = 256
BYTE_ENT_DIM = 256
SUSPICIOUS_API_DIM = 64
GENERAL_DIM = 16
HEADER_DIM = 32
IMPORTS_AGG_DIM = 20
EXPORTS_DIM = 16
STRINGS_DIM = 9
KEYWORD_DIM = 48
BYTE_WINDOW = 2048

FEATURE_DIM = (
    GENERAL_DIM
    + HEADER_DIM
    + SECTIONS_MAX * SECTION_FEATURES
    + LIB_DIM
    + FUNC_DIM
    + IMPORTS_AGG_DIM
    + SUSPICIOUS_API_DIM
    + EXPORTS_DIM
    + STRINGS_DIM
    + KEYWORD_DIM
    + BYTE_HIST_DIM
    + BYTE_ENT_DIM
)

FEATURE_SET_NAME = "dreamav-pe-v5-nostamp"

# ------------------------------------------------------- 人工精选的高危 API
SUSPICIOUS_APIS: list[str] = [
    # 内存注入
    "VirtualAllocEx", "VirtualProtectEx", "WriteProcessMemory", "ReadProcessMemory",
    "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread",
    "QueueUserAPC", "NtQueueApcThread", "SetThreadContext", "GetThreadContext",
    "NtUnmapViewOfSection", "NtMapViewOfSection", "ZwUnmapViewOfSection",
    "MapViewOfFile", "UnmapViewOfFile", "HeapCreate", "HeapAlloc",
    # 进程/线程操作
    "OpenProcess", "Process32First", "Process32Next", "CreateToolhelp32Snapshot",
    "TerminateProcess", "SetWindowsHookExA", "SetWindowsHookExW", "SetWindowsHookEx",
    "GetAsyncKeyState", "GetKeyboardState", "keybd_event", "mouse_event", "SendInput",
    # 提权 / 令牌
    "OpenProcessToken", "AdjustTokenPrivileges", "LookupPrivilegeValueA",
    "LookupPrivilegeValueW", "LookupPrivilegeValue", "ImpersonateLoggedOnUser",
    "NtQueryInformationProcess", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    # 服务 / 注册表 / 持久化
    "CreateServiceA", "CreateServiceW", "OpenSCManagerA", "OpenSCManagerW",
    "StartServiceA", "StartServiceW", "ChangeServiceConfigA", "ChangeServiceConfigW",
    "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW",
    # 网络 / 下载 / 执行
    "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW",
    "WinHttpOpen", "HttpSendRequestA", "HttpSendRequestW", "WinExec", "ShellExecuteA",
    "ShellExecuteW", "CreateProcessA", "CreateProcessW", "LoadLibraryA", "LoadLibraryW",
    "GetProcAddress",
]
# 去重并截到 64
SUSPICIOUS_APIS = list(dict.fromkeys(SUSPICIOUS_APIS))[:SUSPICIOUS_API_DIM]
_SUSPICIOUS_API_INDEX = {name.lower(): i for i, name in enumerate(SUSPICIOUS_APIS)}

# ------------------------------------------------------------- 关键字表
KEYWORDS: list[str] = [
    "cmd.exe", "powershell", "WScript.Shell", "Shell.Application",
    "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory", "URLDownloadToFile",
    "http://", "https://", "ftp://", "\\\\", "\\\\.",
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "CurrentVersion\\Explorer",
    "AppInit_DLLs", "Winlogon", "svchost", "lsass", "explorer.exe",
    "base64", "AES", "RSA", "bitcoin", "ransom", "decrypt", "encrypt",
    "password", "passwd", "login", "User-Agent", "Mozilla", ".onion",
    "Tor", "botnet", "keylog", "screenshot", "GetAsyncKeyState", "SetWindowsHookEx",
    "IsDebuggerPresent", "VBox", "VMware", "Sandboxie", "wine",
    "inject", "shellcode", "GetProcAddress", "LoadLibrary",
]
KEYWORDS = KEYWORDS[:KEYWORD_DIM]

# 关键字匹配：**Aho-Corasick 单趟扫描**。
# 旧实现是 `for kw in KEYWORDS: kw_bytes in lowered`，对 4MB 样本等于扫 192MB，
# 20MB 的 DLL 单文件要 77ms（实测）。合并成一个正则也不行：`finditer` 不重叠，
# 会漏掉被前面长匹配覆盖的关键字（实测漏了 "RSA"）；加 lookahead 虽然正确但更慢（464ms）。
# Aho-Corasick 是 O(n + 匹配数)，且天然支持重叠匹配，语义与逐个 `in` 完全一致。
_KEYWORD_PAIRS: list[tuple[str, bytes]] = [
    (kw, kw.lower().encode("latin-1", "ignore")) for kw in KEYWORDS
]

try:
    import ahocorasick as _ahocorasick

    _KEYWORD_AUTOMATON = _ahocorasick.Automaton()
    for _kw in KEYWORDS:
        _KEYWORD_AUTOMATON.add_word(_kw.lower(), _kw)
    _KEYWORD_AUTOMATON.make_automaton()
except Exception:  # pragma: no cover - 没装 pyahocorasick 时退回逐个 in
    _KEYWORD_AUTOMATON = None

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")


def keyword_hits(sample: bytes) -> set[str]:
    """返回样本里命中的关键字集合，语义与 `kb in sample.lower()` 完全一致。

    先做字节级 lower（只翻 A-Z，与旧实现相同），再 latin-1 解码喂给 Aho-Corasick；
    解码后不再做 str.lower()，否则非 ASCII 字节的大小写规则会和字节语义不一致。

    为什么不用「bytes 自动机」省掉解码（V8 试过，已回退）：pyahocorasick 的
    ``add_word`` 只接受 str（bytes 会抛 ``TypeError: string expected``，
    ``KEY_SEQUENCE`` 模式也不接受 bytes），失败会让整个自动机退化为逐个
    ``bytes in`` 扫描（4MB 样本 ~60ms）。所以这里保留 str 自动机。
    """
    lowered = sample.lower()
    if _KEYWORD_AUTOMATON is not None:
        return {kw for _, kw in _KEYWORD_AUTOMATON.iter(lowered.decode("latin-1"))}
    return {kw for kw, kb in _KEYWORD_PAIRS if kb in lowered}


# 常见加壳节区名特征
PACKER_SECTION_HINTS = (
    b"upx", b"aspack", b"asprotect", b"themida", b"vmp", b"enigma", b"petite",
    b"mpress", b"fsg", b"lzma", b"nsp", b"pec", b"packed", b"armadillo",
    b"obsidium", b"pecompact", b"neolite", b"winlicense", b".ndata",
)

# PE 可选头文件对齐合法值
_VALID_FILE_ALIGN = {0x200, 0x400, 0x800, 0x1000}


@dataclass
class ExtractResult:
    """一次特征提取的完整产物。"""

    vector: np.ndarray
    factors: dict[str, Any] = field(default_factory=dict)
    ok: bool = True
    error: str | None = None

    @property
    def dim(self) -> int:
        return int(self.vector.shape[0])


class _Builder:
    """按固定顺序累积特征，同时记录名字，保证向量与名字严格对应。

    ``with_names=False`` 是扫描热路径用的快速模式：只写数值，不拼特征名字符串。
    名字只在 :func:`feature_names` 建表时用得到，而扫描时每个文件要写 1653 维，
    每维拼一次 f-string 纯属浪费（实测约 1ms/文件）。数值按固定下标写入
    预分配列表，``size`` 记录真正写了多少维，用于维度自检。
    """

    __slots__ = ("names", "values", "size")

    def __init__(self, with_names: bool = True) -> None:
        self.names: list[str] | None = [] if with_names else None
        self.values: list[float] = [0.0] * FEATURE_DIM
        self.size = 0

    def add(self, name: str, value: float) -> None:
        i = self.size
        self.values[i] = value
        self.size = i + 1
        if self.names is not None:
            self.names.append(name)

    def extend(self, prefix: str, values: np.ndarray) -> None:
        i = self.size
        n = len(values)
        self.values[i : i + n] = values.tolist()
        if self.names is not None:
            names = self.names
            for j in range(n):
                names.append(f"{prefix}/{j}")
        self.size = i + n

    def vector(self) -> np.ndarray:
        return np.asarray(self.values, dtype=np.float32)


# ------------------------------------------------------------------ 特征名
_NAMES_CACHE: list[str] | None = None


def _build_names() -> list[str]:
    b = _Builder()
    # general
    for n in (
        "file_size_log", "file_entropy", "entropy_head_1k", "entropy_tail_1k",
        "num_sections", "code_ratio", "initdata_ratio", "uninitdata_ratio",
        "overlay_size_log", "overlay_entropy", "has_overlay", "image_to_file_ratio",
        "headers_ratio", "timestamp_raw", "timestamp_is_zero", "timestamp_is_future",
    ):
        b.add(f"general/{n}", 0)
    # header
    for n in (
        "is_pe64", "machine", "characteristics_popcount", "has_reloc",
        "has_debug", "has_tls", "has_resource", "has_security_dir",
        "security_size_log", "subsystem", "dll_characteristics_popcount",
        "entrypoint_ratio", "image_base_log", "section_alignment", "file_alignment",
        "os_version_major", "os_version_minor", "image_version_major",
        "image_version_minor", "subsystem_version_major", "subsystem_version_minor",
        "linker_version_major", "linker_version_minor", "stack_reserve_log",
        "heap_reserve_log", "checksum_valid", "rich_header", "pdb_present",
        "is_dotnet", "num_rva_and_sizes", "valid_file_alignment", "parse_error",
    ):
        b.add(f"header/{n}", 0)
    # sections
    for i in range(SECTIONS_MAX):
        for n in (
            "present", "name_hash", "virtual_size_log", "raw_size_log",
            "raw_to_virtual", "entropy", "characteristics", "is_readable",
            "is_writable", "is_executable", "is_code", "is_initialized",
            "pad_ratio", "packer_hint",
        ):
            b.add(f"sections/{i}/{n}", 0)
    for i in range(LIB_DIM):
        b.add(f"imports_libs/{i}", 0)
    for i in range(FUNC_DIM):
        b.add(f"imports_funcs/{i}", 0)
    for n in (
        "num_dlls_log", "num_funcs_log", "funcs_per_dll_max", "funcs_per_dll_mean",
        "funcs_per_dll_min", "num_ordinal_imports_log", "num_import_descriptors",
        "has_kernel32", "has_ntdll", "has_advapi32", "has_wininet", "has_ws2_32",
        "has_crypt32", "has_user32", "has_shell32", "has_urlmon", "has_ole32",
        "has_psapi", "has_dbgtool", "has_winhttp",
    ):
        b.add(f"imports_agg/{n}", 0)
    for name in SUSPICIOUS_APIS:
        b.add(f"suspicious_api/{name}", 0)
    for n in (
        "has_exports", "num_exports_log", "num_names_log", "num_ordinal_only_log",
        "name_entropy", "forwarder_log", "is_dll", "export_name_max_len",
        "export_name_mean_len", "no_name_ratio", "has_export_dir",
        "num_functions_log", "num_ordinals_log", "ordinal_span_log",
        "export_dir_size_log", "is_export_obfuscated",
    ):
        b.add(f"exports/{n}", 0)
    for n in (
        "ascii_count_log", "wide_count_log", "string_mean_len", "string_max_len",
        "strings_per_kb", "url_count", "ip_count", "email_count", "reg_key_count",
    ):
        b.add(f"strings/{n}", 0)
    for kw in KEYWORDS:
        b.add(f"keyword/{kw}", 0)
    for i in range(BYTE_HIST_DIM):
        b.add(f"byte_hist/{i}", 0)
    for i in range(BYTE_ENT_DIM):
        b.add(f"byte_entropy/{i}", 0)
    return b.names


def feature_names() -> list[str]:
    """返回与 :meth:`PEFeatureExtractor.extract` 向量严格对应的特征名列表。"""
    global _NAMES_CACHE
    if _NAMES_CACHE is None:
        names = _build_names()
        assert len(names) == FEATURE_DIM, f"特征名数量 {len(names)} != FEATURE_DIM {FEATURE_DIM}"
        _NAMES_CACHE = names
    return _NAMES_CACHE


# ------------------------------------------------------------------ 工具函数
def _byte_entropy_grid(data: bytes, limit: int = 1 << 20) -> tuple[np.ndarray, np.ndarray]:
    """计算字节直方图与 16×16 字节-熵二维直方图。

    窗口大小 2048 字节，窗口内计算熵并量化到 16 档；行 = 字节高 4 位。
    两组结果均按窗口数归一化。

    性能要点（V8）：每个窗口的 256 桶直方图**一次 bincount** 就够用了——
    熵由它算，行号（窗口内出现最多的半字节）由 ``reshape(n_win, 16, 16).sum(axis=2)``
    按高 4 位分组求和得到。旧实现为行号又建了一遍 1M 元素的索引数组 + 第二次
    bincount，实测该函数从 1.7ms/文件降到 ~1.0ms（200 文件基准）。
    """
    if not data:
        return np.zeros(BYTE_HIST_DIM, np.float32), np.zeros(BYTE_ENT_DIM, np.float32)
    buf = np.frombuffer(data[:limit], dtype=np.uint8)
    hist = np.bincount(buf, minlength=256).astype(np.float32)
    hist /= max(1.0, float(buf.size))

    n_win = buf.size // BYTE_WINDOW
    grid = np.zeros((16, 16), dtype=np.float32)
    if n_win > 0:
        windows = buf[: n_win * BYTE_WINDOW].reshape(n_win, BYTE_WINDOW)
        # 窗口内 256 桶直方图：一个 int64 索引数组 + 一次 bincount
        index = windows.ravel().astype(np.int64)
        index += np.repeat(np.arange(n_win, dtype=np.int64) * 256, BYTE_WINDOW)
        counts = np.bincount(index, minlength=n_win * 256).reshape(n_win, 256)
        probs = counts / BYTE_WINDOW
        with np.errstate(divide="ignore", invalid="ignore"):
            logp = np.where(probs > 0, np.log2(probs), 0.0)
        ent = -(probs * logp).sum(axis=1)  # (n_win,)
        ent_bin = np.clip((ent / 8.0 * 16).astype(np.int64), 0, 15)

        # 行 = 该窗口出现最多的半字节（高 4 位）。整体向量化，避免 512 次 Python 循环。
        nib_counts = counts.reshape(n_win, 16, 16).sum(axis=2)
        rows = nib_counts.argmax(axis=1)

        np.add.at(grid, (rows, ent_bin), 1.0)
        grid /= float(n_win)
    return hist.astype(np.float32), grid.ravel().astype(np.float32)


def _popcount(value: int) -> int:
    return bin(int(value) & 0xFFFFFFFF).count("1")


def pe_checksum(data: bytes) -> int:
    """标准 Windows IMAGE_CHECKSUM 算法（CheckSumMappedFile 语义）。

    为什么要自己实现：C# 端要算出完全相同的值，而 pefile 的
    ``generate_checksum()`` 属于实现细节（是否把 CheckSum 字段清零、
    奇数字节怎么补 0 都不在公开约定里）。两端共用同一份算法才能保证
    训练与推理的特征一致。

    性能要点（V8）：旧实现 ``bytearray(data)`` → 清零 → ``bytes(buf)`` →
    ``np.frombuffer(...)`` → ``.astype(np.int64)``，对大文件要复制 3 遍
    （46MB 样本实测 74ms）。现在直接 ``np.frombuffer`` 零拷贝求和，再把被清零的
    4 个字节的贡献从 16 位字和中减掉（字节和是线性的：偶数位 ×1、奇数位 ×256），
    奇数字节的补 0 等价于加上最后一个字节。算术上与原实现逐位相同。
    """
    size = len(data)
    if size < 0x40:
        return 0
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    checksum_offset = e_lfanew + 24 + 64  # PE 签名(4) + 文件头(20) + 可选头内 CheckSum 偏移 64
    even = size & ~1
    # uint16 求和：numpy 对 uint16 用 uint64 累加，不会溢出（128M 字 × 65535 < 2^64）
    total = int(np.frombuffer(data, dtype=np.uint16, count=even >> 1).sum()) if even else 0
    if 0 < checksum_offset and checksum_offset + 4 <= size:
        # 等价于把 CheckSum 字段的 4 个字节清零：按字节在 16 位字里的权重扣除
        for pos in range(checksum_offset, checksum_offset + 4):
            total -= data[pos] << (8 if pos & 1 else 0)
    if size & 1:  # 原实现会在末尾补一个 0x00 字节凑成 uint16
        total += data[-1]
    # 连续折叠两次即可得到 1's complement 和，等价于逐字折叠
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total & 0xFFFF) + size


def overlay_start(pe: "pefile.PE", total: int) -> int | None:
    """覆盖层起点：所有节区原始数据结束处之后的部分。没有覆盖层返回 None。"""
    end = int(getattr(pe.OPTIONAL_HEADER, "SizeOfHeaders", 0) or 0)
    for section in getattr(pe, "sections", []) or []:
        try:
            section_end = int(section.PointerToRawData) + int(section.SizeOfRawData)
        except Exception:
            continue
        end = max(end, section_end)
    if total > end > 0:
        return end
    return None


def has_rich_header(data: bytes) -> bool:
    """Rich 头标记（微软编译器产物）。只在前 0x400 字节里找，够用且两端一致。"""
    return b"Rich" in data[:0x400]


# ------------------------------------------------------------------ 导出表自解析
# 为什么不用 pefile 的 DIRECTORY_ENTRY_EXPORT.symbols：它的语义（哪些函数
# 会进 symbols、转发的表示方式）是 pefile 内部约定，C# 端无法照抄。自己按
# PE 规范解析，两端共用同一套规则才能保证特征一致。

def _rva_to_offset(sections: list[tuple[int, int, int, int]], rva: int, size_of_headers: int) -> int | None:
    """RVA -> 文件偏移。sections 元素为 (VirtualAddress, VirtualSize, SizeOfRawData, PointerToRawData)。"""
    for va, vsize, rawsize, ptr in sections:
        if va <= rva < va + max(vsize, rawsize):
            return ptr + (rva - va)
    if rva < size_of_headers:
        return rva
    return None


def _read_cstr(data: bytes, offset: int, limit: int = 512) -> str:
    if offset is None or offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("latin-1", "ignore")


@dataclass
class ImportInfo:
    """导入表的一项：一个 DLL + 具名函数列表 + 按序号导入的数量。"""

    dll: str
    functions: list[str] = field(default_factory=list)
    ordinals: int = 0


@dataclass
class ExportInfo:
    num_functions: int = 0
    num_names: int = 0
    names: list[str] = field(default_factory=list)
    no_name: int = 0
    forwarders: int = 0
    ordinals: list[int] = field(default_factory=list)
    dir_size: int = 0


def parse_import_table(data: bytes, pe: "pefile.PE") -> list[ImportInfo]:
    """按 PE 规范解析导入表，语义与 C# 端 <c>ParseImports</c> 完全一致。

    不用 pefile 的 DIRECTORY_ENTRY_IMPORT 的原因：它遇到解析不了的描述符会
    静默丢弃，还会用内置的 ordinal→名字 表把按序号导入「翻译」成名字。这两点
    都是版本相关的内部行为，C# 端无法复现，会让双端特征出现偏差。
    """
    out: list[ImportInfo] = []
    try:
        oh = pe.OPTIONAL_HEADER
        is64 = int(getattr(oh, "Magic", 0)) == 0x20B
        e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
        dd_off = e_lfanew + 24 + (112 if is64 else 96)
        imp_rva = int.from_bytes(data[dd_off + 8 : dd_off + 12], "little")
        imp_size = int.from_bytes(data[dd_off + 12 : dd_off + 16], "little")
        if imp_rva == 0 or imp_size == 0:
            return out

        sections = [
            (
                int(sec.VirtualAddress),
                int(sec.Misc_VirtualSize),
                int(sec.SizeOfRawData),
                int(sec.PointerToRawData),
            )
            for sec in (getattr(pe, "sections", []) or [])
        ]
        size_of_headers = int(getattr(oh, "SizeOfHeaders", 0) or 0)
        cursor = _rva_to_offset(sections, imp_rva, size_of_headers)
        if cursor is None:
            return out

        thunk_size = 8 if is64 else 4
        high_bit = 0x8000000000000000 if is64 else 0x80000000
        for _ in range(4096):
            if cursor + 20 > len(data):
                break
            oft = int.from_bytes(data[cursor : cursor + 4], "little")
            name_rva = int.from_bytes(data[cursor + 12 : cursor + 16], "little")
            ft = int.from_bytes(data[cursor + 16 : cursor + 20], "little")
            if oft == 0 and name_rva == 0 and ft == 0:
                break

            dll = _read_cstr(data, _rva_to_offset(sections, name_rva, size_of_headers)).lower() if name_rva else ""
            functions: list[str] = []
            ordinals = 0
            thunk_rva = oft or ft
            t = _rva_to_offset(sections, thunk_rva, size_of_headers) if thunk_rva else None
            if t is not None:
                for _ in range(65536):
                    if t + thunk_size > len(data):
                        break
                    value = int.from_bytes(data[t : t + thunk_size], "little")
                    if value == 0:
                        break
                    if value & high_bit:
                        ordinals += 1
                    else:
                        name_off = _rva_to_offset(sections, value & 0x7FFFFFFF, size_of_headers)
                        functions.append(_read_cstr(data, name_off + 2) if name_off is not None else "")
                    t += thunk_size

            if dll:
                out.append(ImportInfo(dll, functions, ordinals))
            cursor += 20
    except Exception:
        return out
    return out


def parse_export_table(data: bytes, pe: "pefile.PE") -> ExportInfo:
    """按 PE 规范解析导出表，语义与 C# 端一致。"""
    info = ExportInfo()
    try:
        oh = pe.OPTIONAL_HEADER
        is64 = int(getattr(oh, "Magic", 0)) == 0x20B
        e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
        dd_off = e_lfanew + 24 + (112 if is64 else 96)
        if dd_off + 8 > len(data):
            return info
        exp_rva = int.from_bytes(data[dd_off : dd_off + 4], "little")
        exp_size = int.from_bytes(data[dd_off + 4 : dd_off + 8], "little")
        info.dir_size = exp_size
        if exp_rva == 0 or exp_size == 0:
            return info

        sections = []
        for sec in getattr(pe, "sections", []) or []:
            sections.append(
                (
                    int(sec.VirtualAddress),
                    int(sec.Misc_VirtualSize),
                    int(sec.SizeOfRawData),
                    int(sec.PointerToRawData),
                )
            )
        size_of_headers = int(getattr(oh, "SizeOfHeaders", 0) or 0)
        base = _rva_to_offset(sections, exp_rva, size_of_headers)
        if base is None or base + 40 > len(data):
            return info

        def u32(off: int) -> int:
            return int.from_bytes(data[off : off + 4], "little")

        def u16(off: int) -> int:
            return int.from_bytes(data[off : off + 2], "little")

        ordinal_base = u32(base + 16)
        num_funcs = u32(base + 20)
        num_names = u32(base + 24)
        addr_funcs = u32(base + 28)
        addr_names = u32(base + 32)
        addr_ordinals = u32(base + 36)
        # 防止畸形样本造成超长循环
        num_funcs = min(num_funcs, 65535)
        num_names = min(num_names, 65535)

        funcs_off = _rva_to_offset(sections, addr_funcs, size_of_headers)
        names_off = _rva_to_offset(sections, addr_names, size_of_headers)
        ords_off = _rva_to_offset(sections, addr_ordinals, size_of_headers)
        if funcs_off is None:
            return info

        name_by_index: dict[int, str] = {}
        if names_off is not None and ords_off is not None:
            for i in range(num_names):
                if names_off + i * 4 + 4 > len(data) or ords_off + i * 2 + 2 > len(data):
                    break
                name_rva = u32(names_off + i * 4)
                ordinal_index = u16(ords_off + i * 2)
                name_off = _rva_to_offset(sections, name_rva, size_of_headers)
                name_by_index[ordinal_index] = _read_cstr(data, name_off) if name_off is not None else ""

        info.num_functions = num_funcs
        info.num_names = num_names
        for i in range(num_funcs):
            if funcs_off + i * 4 + 4 > len(data):
                break
            func_rva = u32(funcs_off + i * 4)
            info.ordinals.append(ordinal_base + i)
            name = name_by_index.get(i)
            if name:
                info.names.append(name)
            else:
                info.no_name += 1
            # 转发器：函数地址落在导出目录自身范围内
            if func_rva and exp_rva <= func_rva < exp_rva + exp_size:
                info.forwarders += 1
    except Exception:
        return info
    return info


# ------------------------------------------------------------------ 提取器
class PEFeatureExtractor:
    """把 PE 字节流转换为 1644 维特征向量 + 可解释证据。"""

    name = FEATURE_SET_NAME
    dim = FEATURE_DIM

    def __init__(self, parse_timeout: float = 10.0) -> None:
        self.parse_timeout = parse_timeout

    # ------------------------------------------------------------ 主入口
    def extract(self, data: bytes) -> ExtractResult:
        b = _Builder(with_names=False)
        factors: dict[str, Any] = {}
        try:
            self._fill(b, data, factors)
            # 维度自检：任何分支写错数量都会在此暴露，而不是训练时才崩
            if b.size != FEATURE_DIM:  # pragma: no cover - 防御性断言
                raise RuntimeError(
                    f"特征维度不一致: 写入 {b.size} 维，期望 {FEATURE_DIM} 维"
                )
            ok = bool(factors.get("valid_pe", False))
            return ExtractResult(b.vector(), factors, ok=ok, error=factors.get("error"))
        except Exception as exc:  # 任何解析异常都降级为「全零 + 标记」
            return ExtractResult(
                np.zeros(FEATURE_DIM, dtype=np.float32),
                {"valid_pe": False, "error": f"{type(exc).__name__}: {exc}", "parse_error": 1.0},
                ok=False,
                error=f"{type(exc).__name__}: {exc}",
            )

    def extract_file(self, path: str | Path, max_bytes: int = 256 * 1024 * 1024) -> ExtractResult:
        p = Path(path)
        with p.open("rb") as fh:
            data = fh.read(max_bytes + 1)
        truncated = len(data) > max_bytes
        data = data[:max_bytes]
        result = self.extract(data)
        result.factors["file_path"] = str(p)
        result.factors["file_size"] = p.stat().st_size if p.exists() else len(data)
        result.factors["truncated"] = truncated
        return result

    # ------------------------------------------------------------ 内部实现
    def _fill(self, b: _Builder, data: bytes, factors: dict[str, Any]) -> None:
        total = len(data)
        factors["file_size"] = total
        factors["valid_pe"] = looks_like_pe(data)

        # ---------- general ----------
        head, tail = data[:1024], data[-1024:]
        b.add("general/file_size_log", log1p_scaled(total))
        file_entropy = entropy_array(data[: 4 << 20])
        b.add("general/file_entropy", file_entropy)
        b.add("general/entropy_head_1k", entropy_array(head))
        b.add("general/entropy_tail_1k", entropy_array(tail))
        factors["file_entropy"] = round(file_entropy, 3)

        pe = None
        if factors["valid_pe"]:
            try:
                pe = pefile.PE(data=data, fast_load=True)
                self._parse_directories(pe)
            except Exception as exc:
                factors["error"] = f"pefile: {exc}"
                pe = None
        if pe is None:
            for name in (
                "num_sections", "code_ratio", "initdata_ratio", "uninitdata_ratio",
                "overlay_size_log", "overlay_entropy", "has_overlay",
                "image_to_file_ratio", "headers_ratio", "timestamp_raw",
                "timestamp_is_zero", "timestamp_is_future",
            ):
                b.add(f"general/{name}", 0.0)
            self._fill_header_zeros(b, factors)
            self._fill_sections_zeros(b)
            self._fill_imports_zeros(b)
            self._fill_exports_zeros(b)
            self._fill_strings(b, data, factors)
            hist, grid = _byte_entropy_grid(data)
            b.extend("byte_hist", hist)
            b.extend("byte_entropy", grid)
            return

        try:
            self._fill_pe(b, pe, data, factors, total)
        finally:
            # 不调用 pe.close()：pefile 的 close() 内部会 gc.collect()，
            # 单次约 40ms，全盘扫描时是致命的。这里直接断开引用让 GC 自己回收。
            pe = None  # noqa: F841
        self._fill_strings(b, data, factors)
        hist, grid = _byte_entropy_grid(data)
        b.extend("byte_hist", hist)
        b.extend("byte_entropy", grid)

    def _parse_directories(self, pe: pefile.PE) -> None:
        # 只解析真正需要的目录。特征里只有 PDB 路径要读 DEBUG 目录的内容；
        # IMPORT / EXPORT / RESOURCE / TLS / COM 的**尺寸**直接从数据目录
        # （oh.DATA_DIRECTORY）取即可，导入/导出表本来也是我们自己按规范解析的。
        # 实测 pefile 解析 IMPORT 目录要 ~2ms/文件（4MB 样本上 ~3.7ms），
        # 且它解析出来的结构我们完全不用 —— V8 起只解析 DEBUG。
        wanted = ["IMAGE_DIRECTORY_ENTRY_DEBUG"]
        dirs = [pefile.DIRECTORY_ENTRY[n] for n in wanted if n in pefile.DIRECTORY_ENTRY]
        try:
            pe.parse_data_directories(directories=dirs)
        except Exception:
            # 部分损坏样本在解析某些目录时会抛错，忽略即可，已解析的部分仍可用
            pass

    # ---------------------------------------------------------- 正常 PE 分支
    def _fill_pe(self, b: _Builder, pe: pefile.PE, data: bytes, factors: dict, total: int) -> None:
        oh = pe.OPTIONAL_HEADER
        fh = pe.FILE_HEADER
        sections = pe.sections or []

        # 覆盖层（自实现，保证与 C# 端逐位一致）
        overlay_off = overlay_start(pe, total)
        overlay_size = max(0, total - overlay_off) if overlay_off else 0

        b.add("general/num_sections", len(sections))
        b.add("general/code_ratio", _safe_div(oh.SizeOfCode, total))
        b.add("general/initdata_ratio", _safe_div(oh.SizeOfInitializedData, total))
        b.add("general/uninitdata_ratio", _safe_div(oh.SizeOfUninitializedData, total))
        b.add("general/overlay_size_log", log1p_scaled(overlay_size))
        b.add("general/overlay_entropy", entropy_array(data[overlay_off:]) if overlay_off else 0.0)
        b.add("general/has_overlay", 1.0 if overlay_size > 0 else 0.0)
        b.add("general/image_to_file_ratio", _safe_div(oh.SizeOfImage, total))
        b.add("general/headers_ratio", _safe_div(oh.SizeOfHeaders, total))

        ts = int(getattr(fh, "TimeDateStamp", 0) or 0)
        # 时间戳特征默认置零（V6 决策，有实测依据）：
        # PE 编译时间与标签强相关（本语料恶意中位 2006、良性中位 2022），模型会学到
        # 「老=恶意」的时代捷径。V6 时间一致性实验（docs/V6_DRIFT_FUSION.md）显示：
        # 去掉这 3 维后，类内时间切分 AUC 0.9740→0.9822、TPR@1%FPR 78.7%→86.9%，
        # 而随机切分几乎不变（0.9992→0.9981）。所以用「概念漂移鲁棒性」换一点点
        # 同分布表现，是划得来的。时间戳仍写进 factors 供人看，但不进特征向量。
        b.add("general/timestamp_raw", 0.0)
        b.add("general/timestamp_is_zero", 0.0)
        b.add("general/timestamp_is_future", 0.0)

        factors["num_sections"] = len(sections)
        factors["has_overlay"] = overlay_size > 0
        factors["overlay_size"] = overlay_size
        factors["timestamp"] = ts

        self._fill_header(b, pe, factors, total, data)
        self._fill_sections(b, pe, sections, factors)
        self._fill_imports(b, pe, factors, data)
        self._fill_exports(b, pe, factors, data)

    def _fill_header(self, b: _Builder, pe: pefile.PE, factors: dict, total: int, data: bytes) -> None:
        oh = pe.OPTIONAL_HEADER
        fh = pe.FILE_HEADER
        is_pe64 = 1.0 if getattr(oh, "Magic", 0) == 0x20B else 0.0
        b.add("header/is_pe64", is_pe64)
        b.add("header/machine", float(getattr(fh, "Machine", 0) or 0))
        chars = _popcount(getattr(fh, "Characteristics", 0) or 0)
        b.add("header/characteristics_popcount", chars)

        def _dir_size(idx: int) -> int:
            """按标准目录索引取 Size；索引不存在或结构损坏时返回 0。"""
            try:
                entry = oh.DATA_DIRECTORY[idx]
                return int(entry.Size)
            except Exception:
                return 0

        b.add("header/has_reloc", 1.0 if _dir_size(5) else 0.0)     # BASERELOC
        b.add("header/has_debug", 1.0 if _dir_size(6) else 0.0)     # DEBUG
        b.add("header/has_tls", 1.0 if _dir_size(9) else 0.0)       # TLS
        b.add("header/has_resource", 1.0 if _dir_size(2) else 0.0)  # RESOURCE
        sec_size = _dir_size(4)                                     # SECURITY
        b.add("header/has_security_dir", 1.0 if sec_size else 0.0)
        b.add("header/security_size_log", log1p_scaled(sec_size))
        b.add("header/subsystem", float(getattr(oh, "Subsystem", 0) or 0))
        b.add("header/dll_characteristics_popcount", _popcount(getattr(oh, "DllCharacteristics", 0) or 0))
        b.add("header/entrypoint_ratio", _safe_div(getattr(oh, "AddressOfEntryPoint", 0), max(1, getattr(oh, "SizeOfImage", 1))))
        factors["entry_point"] = int(getattr(oh, "AddressOfEntryPoint", 0) or 0)
        b.add("header/image_base_log", log1p_scaled(getattr(oh, "ImageBase", 0) or 0))
        b.add("header/section_alignment", float(getattr(oh, "SectionAlignment", 0) or 0))
        b.add("header/file_alignment", float(getattr(oh, "FileAlignment", 0) or 0))
        b.add("header/os_version_major", float(getattr(oh, "MajorOperatingSystemVersion", 0) or 0))
        b.add("header/os_version_minor", float(getattr(oh, "MinorOperatingSystemVersion", 0) or 0))
        b.add("header/image_version_major", float(getattr(oh, "MajorImageVersion", 0) or 0))
        b.add("header/image_version_minor", float(getattr(oh, "MinorImageVersion", 0) or 0))
        b.add("header/subsystem_version_major", float(getattr(oh, "MajorSubsystemVersion", 0) or 0))
        b.add("header/subsystem_version_minor", float(getattr(oh, "MinorSubsystemVersion", 0) or 0))
        b.add("header/linker_version_major", float(getattr(oh, "MajorLinkerVersion", 0) or 0))
        b.add("header/linker_version_minor", float(getattr(oh, "MinorLinkerVersion", 0) or 0))
        b.add("header/stack_reserve_log", log1p_scaled(getattr(oh, "SizeOfStackReserve", 0) or 0))
        b.add("header/heap_reserve_log", log1p_scaled(getattr(oh, "SizeOfHeapReserve", 0) or 0))

        checksum_ok = 0.0
        try:
            checksum_ok = 1.0 if pe_checksum(data) == int(oh.CheckSum) else 0.0
        except Exception:
            checksum_ok = 0.0
        b.add("header/checksum_valid", checksum_ok)

        rich = 1.0 if has_rich_header(data) else 0.0
        b.add("header/rich_header", rich)

        pdb = 0.0
        pdb_path = ""
        try:
            for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
                entry = getattr(dbg, "entry", None)
                name = getattr(entry, "PdbFileName", b"") if entry else b""
                if name:
                    pdb = 1.0
                    pdb_path = name.decode("utf-8", "ignore") if isinstance(name, bytes) else str(name)
                    break
        except Exception:
            pass
        b.add("header/pdb_present", pdb)
        b.add("header/is_dotnet", 1.0 if _dir_size(14) else 0.0)  # COM_DESCRIPTOR
        b.add("header/num_rva_and_sizes", float(getattr(oh, "NumberOfRvaAndSizes", 0) or 0))
        b.add("header/valid_file_alignment",
              1.0 if int(getattr(oh, "FileAlignment", 0) or 0) in _VALID_FILE_ALIGN else 0.0)
        b.add("header/parse_error", 1.0 if factors.get("error") else 0.0)

        factors.update(
            {
                "is_pe64": bool(is_pe64),
                "is_dotnet": bool(_dir_size(14)),
                "is_signed": bool(sec_size),
                "has_debug": bool(_dir_size(6)),
                "has_tls": bool(_dir_size(9)),
                "has_resource": bool(_dir_size(2)),
                "rich_header": bool(rich),
                "pdb_path": pdb_path,
                "checksum_valid": bool(checksum_ok),
            }
        )

    def _fill_sections(self, b: _Builder, pe: pefile.PE, sections: list, factors: dict) -> None:
        from .utils import entropy_array as _ent

        def _flag(chars: int, flag: int) -> float:
            return 1.0 if (int(chars) & int(flag)) else 0.0

        high_entropy_sections = []
        per_section = []
        for i in range(SECTIONS_MAX):
            if i < len(sections):
                sec = sections[i]
                raw = sec.get_data() or b""
                virt = int(getattr(sec, "Misc_VirtualSize", 0) or 0)
                raw_size = int(getattr(sec, "SizeOfRawData", 0) or 0)
                chars = int(getattr(sec, "Characteristics", 0) or 0)
                name = (sec.Name or b"").rstrip(b"\x00")
                ent = _ent(raw) if raw else 0.0
                name_hash = stable_hash(name.decode("latin-1").lower(), 1 << 16) / 65535.0
                packer = 1.0 if any(h in name.lower() for h in PACKER_SECTION_HINTS) else 0.0
                pad_ratio = _safe_div(max(0, virt - raw_size), max(1, virt))
                b.add(f"sections/{i}/present", 1.0)
                b.add(f"sections/{i}/name_hash", name_hash)
                b.add(f"sections/{i}/virtual_size_log", log1p_scaled(virt))
                b.add(f"sections/{i}/raw_size_log", log1p_scaled(raw_size))
                b.add(f"sections/{i}/raw_to_virtual", _safe_div(raw_size, max(1, virt)))
                b.add(f"sections/{i}/entropy", ent)
                b.add(f"sections/{i}/characteristics", float(chars))
                b.add(f"sections/{i}/is_readable", _flag(chars, 0x40000000))
                b.add(f"sections/{i}/is_writable", _flag(chars, 0x80000000))
                b.add(f"sections/{i}/is_executable", _flag(chars, 0x20000000))
                b.add(f"sections/{i}/is_code", _flag(chars, 0x00000020))
                b.add(f"sections/{i}/is_initialized", _flag(chars, 0x00000040))
                b.add(f"sections/{i}/pad_ratio", pad_ratio)
                b.add(f"sections/{i}/packer_hint", packer)
                label = name.decode("latin-1", "ignore") or f"sec{i}"
                per_section.append(
                    {
                        "name": label,
                        "entropy": round(ent, 3),
                        "va": int(getattr(sec, "VirtualAddress", 0) or 0),
                        "raw_size": raw_size,
                        "virtual_size": virt,
                        "executable": bool(chars & 0x20000000),
                        "writable": bool(chars & 0x80000000),
                        "packer_hint": bool(packer),
                    }
                )
                if ent > 7.2 and raw_size > 512:
                    high_entropy_sections.append(label)
            else:
                for field_name in (
                    "present", "name_hash", "virtual_size_log", "raw_size_log",
                    "raw_to_virtual", "entropy", "characteristics", "is_readable",
                    "is_writable", "is_executable", "is_code", "is_initialized",
                    "pad_ratio", "packer_hint",
                ):
                    b.add(f"sections/{i}/{field_name}", 0.0)
        factors["sections"] = per_section
        factors["high_entropy_sections"] = high_entropy_sections
        factors["section_entropy_max"] = max((s["entropy"] for s in per_section), default=0.0)
        factors["packer_hint_sections"] = [s["name"] for s in per_section if s["packer_hint"]]

    def _fill_imports(self, b: _Builder, pe: pefile.PE, factors: dict, data: bytes) -> None:
        lib_vec = np.zeros(LIB_DIM, dtype=np.float32)
        func_vec = np.zeros(FUNC_DIM, dtype=np.float32)
        dll_func_counts: list[int] = []
        suspicious_hits: list[str] = []
        total_funcs = 0
        ordinal_imports = 0
        dll_names: list[str] = []
        # 导入组合启发式用：小写函数名集合（只给 static_intel 做集合运算，不进模型）
        import_names: set[str] = set()

        for entry in parse_import_table(data, pe):
            if entry.dll:
                dll_names.append(entry.dll)
                lib_vec[stable_hash(entry.dll, LIB_DIM)] += 1.0
            dll_func_counts.append(len(entry.functions) + entry.ordinals)
            for fname in entry.functions:
                total_funcs += 1
                if not fname:
                    continue
                func_vec[stable_hash(fname.lower(), FUNC_DIM)] += 1.0
                import_names.add(fname.lower())
                idx = _SUSPICIOUS_API_INDEX.get(fname.lower())
                if idx is not None:
                    suspicious_hits.append(SUSPICIOUS_APIS[idx])
            total_funcs += entry.ordinals
            ordinal_imports += entry.ordinals

        # 计数取 log1p 并归一化，减少「函数多的程序」主导
        if total_funcs:
            lib_vec = np.log1p(lib_vec)
            func_vec = np.log1p(func_vec)

        b.extend("imports_libs", lib_vec)
        b.extend("imports_funcs", func_vec)

        counts = dll_func_counts or [0]
        b.add("imports_agg/num_dlls_log", log1p_scaled(len(dll_names)))
        b.add("imports_agg/num_funcs_log", log1p_scaled(total_funcs))
        b.add("imports_agg/funcs_per_dll_max", float(max(counts)))
        b.add("imports_agg/funcs_per_dll_mean", float(sum(counts) / len(counts)))
        b.add("imports_agg/funcs_per_dll_min", float(min(counts)))
        b.add("imports_agg/num_ordinal_imports_log", log1p_scaled(ordinal_imports))
        b.add("imports_agg/num_import_descriptors", float(len(dll_names)))

        known = {
            "kernel32.dll": "has_kernel32",
            "ntdll.dll": "has_ntdll",
            "advapi32.dll": "has_advapi32",
            "wininet.dll": "has_wininet",
            "ws2_32.dll": "has_ws2_32",
            "crypt32.dll": "has_crypt32",
            "user32.dll": "has_user32",
            "shell32.dll": "has_shell32",
            "urlmon.dll": "has_urlmon",
            "ole32.dll": "has_ole32",
            "psapi.dll": "has_psapi",
            "dbghelp.dll": "has_dbgtool",
            "winhttp.dll": "has_winhttp",
        }
        present = set(dll_names)
        for dll, feature in known.items():
            b.add(f"imports_agg/{feature}", 1.0 if dll in present else 0.0)

        hit_vec = np.zeros(SUSPICIOUS_API_DIM, dtype=np.float32)
        for hit in suspicious_hits:
            hit_vec[_SUSPICIOUS_API_INDEX[hit.lower()]] = 1.0
        for idx, name in enumerate(SUSPICIOUS_APIS):
            b.add(f"suspicious_api/{name}", float(hit_vec[idx]))

        factors["num_dlls"] = len(dll_names)
        factors["num_imports"] = total_funcs
        factors["suspicious_apis"] = sorted(set(suspicious_hits))
        factors["ordinal_imports"] = ordinal_imports
        factors["dll_names"] = dll_names[:40]

        # ---- 导入组合 → 行为标签（静态证据，不直接定罪）----
        # 只在「跨能力组的 API 同时出现」时才给标签；强组合（注入/键盘记录/
        # 下载器/勒索/反射加载）才允许参与升级判定，且由 heuristics 再要求
        # ≥2 个强组合 + 未签名 + 非系统目录。
        try:
            from ..scan.static_intel import analyze_import_names

            intel = analyze_import_names(import_names, dll_names)
            factors["behavior_tags"] = intel["tags"]
            factors["behavior_tag_ids"] = intel["ids"]
            factors["behavior_strong_ids"] = intel["strong_ids"]
            factors["behavior_score"] = intel["score"]
        except Exception:  # noqa: BLE001 - 情报层异常不能影响特征提取
            factors["behavior_tags"] = []

        if total_funcs == 0 and len(dll_names) == 0:
            factors["no_imports"] = True

    def _fill_exports(self, b: _Builder, pe: pefile.PE, factors: dict, data: bytes) -> None:
        info = parse_export_table(data, pe)
        names = info.names
        name_entropy = 0.0
        if names:
            joined = "".join(names).encode("latin-1", "ignore")
            name_entropy = entropy_array(joined)
        lengths = [len(n) for n in names] or [0]
        ordinals = info.ordinals
        span = (max(ordinals) - min(ordinals)) if ordinals else 0

        b.add("exports/has_exports", 1.0 if info.num_functions else 0.0)
        b.add("exports/num_exports_log", log1p_scaled(info.num_functions))
        b.add("exports/num_names_log", log1p_scaled(len(names)))
        b.add("exports/num_ordinal_only_log", log1p_scaled(info.no_name))
        b.add("exports/name_entropy", name_entropy)
        b.add("exports/forwarder_log", log1p_scaled(info.forwarders))
        is_dll = bool(getattr(pe.FILE_HEADER, "Characteristics", 0) & 0x2000)
        b.add("exports/is_dll", 1.0 if is_dll else 0.0)
        b.add("exports/export_name_max_len", float(max(lengths)))
        b.add("exports/export_name_mean_len", float(sum(lengths) / len(lengths)))
        b.add("exports/no_name_ratio", _safe_div(info.no_name, max(1, info.num_functions)))
        b.add("exports/has_export_dir", 1.0 if info.dir_size else 0.0)
        b.add("exports/num_functions_log", log1p_scaled(info.num_functions))
        b.add("exports/num_ordinals_log", log1p_scaled(len(set(ordinals))))
        b.add("exports/ordinal_span_log", log1p_scaled(span))
        b.add("exports/export_dir_size_log", log1p_scaled(info.dir_size))
        is_export_obfuscated = bool(len(names) > 20 and name_entropy > 4.6)
        b.add("exports/is_export_obfuscated", 1.0 if is_export_obfuscated else 0.0)

        factors["num_exports"] = info.num_functions
        factors["export_names"] = names[:20]
        # 结构启发式读取的是 factors 的人话字段，不是 1653 维特征名；
        # 以前只写了 features 的 exports/is_dll 和 is_export_obfuscated，
        # 导致 dll_hijack / suspicious_exports 两条启发式实际永远不触发。
        factors["is_dll"] = is_dll
        factors["is_export_obfuscated"] = is_export_obfuscated

    def _fill_strings(self, b: _Builder, data: bytes, factors: dict) -> None:
        sample = data[: 4 << 20]
        ascii_count, wide_count, mean_len, max_len, strings = count_strings(sample)
        kb = max(1.0, len(sample) / 1024.0)
        b.add("strings/ascii_count_log", log1p_scaled(ascii_count))
        b.add("strings/wide_count_log", log1p_scaled(wide_count))
        b.add("strings/string_mean_len", float(mean_len))
        b.add("strings/string_max_len", float(max_len))
        b.add("strings/strings_per_kb", (ascii_count + wide_count) / kb)

        urls = 0
        ips = 0
        emails = 0
        regs = 0

        has_current_version = b"CurrentVersion" in sample
        # 局部化热点查找（列表切片一次，避免循环里反复查全局/属性）
        ip_search = _IP_RE.search
        email_search = _EMAIL_RE.search
        for s in strings[:20000]:
            if s.startswith(("http://", "https://", "ftp://")):
                urls += 1
            # 预筛：没有 '.' 的串不可能含 IP，没有 '@' 的不可能含邮箱。
            # 这两个判断走 C 层，能把 7 万多次正则调用压到几百次。
            if "." in s and ip_search(s):
                ips += 1
            if "@" in s and email_search(s):
                emails += 1
            if has_current_version and "CurrentVersion" in s:
                regs += 1
        b.add("strings/url_count", log1p_scaled(urls))
        b.add("strings/ip_count", log1p_scaled(ips))
        b.add("strings/email_count", log1p_scaled(emails))
        b.add("strings/reg_key_count", log1p_scaled(regs))

        found = keyword_hits(sample)
        hits: list[str] = []
        for kw in KEYWORDS:
            is_hit = kw in found
            b.add(f"keyword/{kw}", 1.0 if is_hit else 0.0)
            if is_hit:
                hits.append(kw)

        factors["num_strings"] = ascii_count + wide_count
        factors["urls"] = urls
        factors["keywords"] = hits

    # ---------------------------------------------------------- 零值兜底分支
    def _fill_header_zeros(self, b: _Builder, factors: dict) -> None:
        for n in (
            "is_pe64", "machine", "characteristics_popcount", "has_reloc",
            "has_debug", "has_tls", "has_resource", "has_security_dir",
            "security_size_log", "subsystem", "dll_characteristics_popcount",
            "entrypoint_ratio", "image_base_log", "section_alignment", "file_alignment",
            "os_version_major", "os_version_minor", "image_version_major",
            "image_version_minor", "subsystem_version_major", "subsystem_version_minor",
            "linker_version_major", "linker_version_minor", "stack_reserve_log",
            "heap_reserve_log", "checksum_valid", "rich_header", "pdb_present",
            "is_dotnet", "num_rva_and_sizes", "valid_file_alignment",
        ):
            b.add(f"header/{n}", 0.0)
        b.add("header/parse_error", 1.0)

    def _fill_sections_zeros(self, b: _Builder) -> None:
        for i in range(SECTIONS_MAX):
            for n in (
                "present", "name_hash", "virtual_size_log", "raw_size_log",
                "raw_to_virtual", "entropy", "characteristics", "is_readable",
                "is_writable", "is_executable", "is_code", "is_initialized",
                "pad_ratio", "packer_hint",
            ):
                b.add(f"sections/{i}/{n}", 0.0)

    def _fill_imports_zeros(self, b: _Builder) -> None:
        b.extend("imports_libs", np.zeros(LIB_DIM, np.float32))
        b.extend("imports_funcs", np.zeros(FUNC_DIM, np.float32))
        for n in (
            "num_dlls_log", "num_funcs_log", "funcs_per_dll_max", "funcs_per_dll_mean",
            "funcs_per_dll_min", "num_ordinal_imports_log", "num_import_descriptors",
            "has_kernel32", "has_ntdll", "has_advapi32", "has_wininet", "has_ws2_32",
            "has_crypt32", "has_user32", "has_shell32", "has_urlmon", "has_ole32",
            "has_psapi", "has_dbgtool", "has_winhttp",
        ):
            b.add(f"imports_agg/{n}", 0.0)
        for name in SUSPICIOUS_APIS:
            b.add(f"suspicious_api/{name}", 0.0)

    def _fill_exports_zeros(self, b: _Builder) -> None:
        for n in (
            "has_exports", "num_exports_log", "num_names_log", "num_ordinal_only_log",
            "name_entropy", "forwarder_log", "is_dll", "export_name_max_len",
            "export_name_mean_len", "no_name_ratio", "has_export_dir",
            "num_functions_log", "num_ordinals_log", "ordinal_span_log",
            "export_dir_size_log", "is_export_obfuscated",
        ):
            b.add(f"exports/{n}", 0.0)


def _safe_div(numerator: float, denominator: float) -> float:
    try:
        d = float(denominator)
        if d == 0.0 or not math.isfinite(d):
            return 0.0
        value = float(numerator) / d
        return value if math.isfinite(value) else 0.0
    except (TypeError, ValueError):
        return 0.0


# 默认单例，避免反复实例化
_default_extractor: PEFeatureExtractor | None = None


def get_extractor() -> PEFeatureExtractor:
    global _default_extractor
    if _default_extractor is None:
        _default_extractor = PEFeatureExtractor()
    return _default_extractor

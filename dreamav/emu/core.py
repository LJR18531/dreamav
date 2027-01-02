"""最小 PE 指令级模拟器（unicorn 2.1.4）——Enzyme 第 3 层与 Receptor 的底座。

设计边界（必须说清楚，不做虚假宣传）
------------------------------------
1. **进程内模拟，不执行样本**：unicorn 只是一段 CPU 解释器，样本的指令在
   Python 进程的虚拟内存里跑；所有 Win32 调用都被 IAT 钩子截获，由 Python
   桩模拟。没有 CreateProcess、没有真实文件句柄、没有 socket。
2. **不是完整 Windows**：没有加载器、没有 PEB/TEB、没有 SEH 分发、没有
   syscall。需要完整环境才能继续的样本会在 `stopped_reason` 里如实报
   `exception:...`，而不是假装成功。
3. **API 语义是近似**：返回假句柄/假地址是刻意的——行为分析只需要「调用了
   什么、带了什么参数」，不需要真的操作内核对象。
4. **x86 为主，x86_64 尽力支持**：PE32 走标准 cdecl/stdcall 模拟；PE32+ 走
   Microsoft x64 调用约定（RCX/RDX/R8/R9 + 影子空间）。其它架构
   （ARM64 等）直接报 `unsupported_arch`。

解包检测
--------
- `UC_HOOK_MEM_WRITE` 记录所有写入页与脏分配区；
- 新增可写区域里出现 ``MZ`` + ``PE\\0\\0`` → 候选 dump；
- 写后执行（write→execute）→ OEP 线索：对可写节区与堆区加 code hook，
  首次在脏页上执行即记录，并在 `stop_at_oep` 时立刻 dump 内存镜像并停机；
- dump 按 sha256 去重，最多 `max_dumps` 个，每个不超过 `max_file_bytes`。

预算
----
`Budget` 默认：2,000,000 条指令 / 1.5 秒 / 400 次 API / 单 dump 8MB。
超限即停，`stopped_reason` 记录 `max_insns` / `max_seconds` / `max_api_calls`。
"""

from __future__ import annotations

import ctypes
import datetime as _datetime
import hashlib
import math
import os
import re
import struct
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

import pefile

# 只读系统 DLL 镜像缓存（键为真实系统文件路径，进程内共享，避免重复磁盘读取）
_HOST_SYSTEM_DLL_CACHE: dict[str, bytes] = {}

from .vb6_runtime import (
    VB_ORDINAL_NAMES as _VB_ORDINAL_NAMES,
    VB_HELPER_STACK_ARGS as _VB_HELPER_STACK_ARGS,
    is_vb_runtime_helper as _is_vb_runtime_helper,
    is_vb_thun_rtmain as _is_vb_thun_rtmain,
    normalize_vb_name as _normalize_vb_name,
)
from .locale_data import LOCALE_INFO_EN_US
from .vb6_rva_layout import _VB6_RVA_LAYOUTS

try:  # capstone 只用于「未建模 API 的栈清理字节数」估计，缺失也能跑
    import capstone

    _CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    _CS.detail = False
except Exception:  # pragma: no cover - capstone 已装（4.5.4），这里只是兜底
    capstone = None
    _CS = None

from unicorn import (
    UC_ARCH_X86,
    UC_ERR_EXCEPTION,
    UC_ERR_FETCH_UNMAPPED,
    UC_ERR_INSN_INVALID,
    UC_ERR_READ_UNMAPPED,
    UC_ERR_WRITE_UNMAPPED,
    UC_HOOK_BLOCK,
    UC_HOOK_CODE,
    UC_HOOK_INSN,
    UC_HOOK_INSN_INVALID,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_UNMAPPED,
    UC_HOOK_MEM_WRITE,
    UC_MEM_READ,
    UC_MEM_READ_PROT,
    UC_MEM_READ_UNMAPPED,
    UC_MEM_WRITE,
    UC_MEM_WRITE_PROT,
    UC_MEM_WRITE_UNMAPPED,
    UC_MODE_32,
    UC_MODE_64,
    UC_PROT_ALL,
    UC_PROT_READ,
    Uc,
    UcError,
)
from unicorn.unicorn_py3.unicorn import uclib as _uclib
from unicorn.x86_const import (
    UC_X86_INS_CPUID,
    UC_X86_INS_RDTSC,
    UC_X86_INS_RDTSCP,
    UC_X86_REG_CS,
    UC_X86_REG_DS,
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_EDX,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_EIP,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
    UC_X86_REG_ES,
    UC_X86_REG_FS,
    UC_X86_REG_GDTR,
    UC_X86_REG_GS,
    UC_X86_REG_SS,
    UC_X86_REG_GS_BASE,
    UC_X86_REG_R10,
    UC_X86_REG_R11,
    UC_X86_REG_R12,
    UC_X86_REG_R13,
    UC_X86_REG_R14,
    UC_X86_REG_R15,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

PAGE = 0x1000
STACK_BASE = 0x00200000
STACK_SIZE = 0x00100000
HOOK_SIZE = 0x00100000
HOOK_STRIDE = 0x10
HOOK_SENTINEL_OFFSET = HOOK_SIZE - 0x10
HEAP_BASE = 0x20000000
HEAP_ARENA_SIZE = 0x10000000
HEAP_CHUNK_SIZE = 0x40000  # 堆块预映射粒度：一次 mem_map 覆盖 64 页，块内按页分给各次分配
FAKE_HANDLE_BASE = 0x70000000
IMAGE_MAP_LIMIT = 256 * 1024 * 1024
ALLOC_TOTAL_LIMIT = 192 * 1024 * 1024
ALLOC_SINGLE_LIMIT = 64 * 1024 * 1024
MAX_STUBS = HOOK_SIZE // HOOK_STRIDE - 1
CHUNK_INSNS = 500_000
# 调用栈上下文采样点：前段较密覆盖短循环，后段按对数间隔覆盖长循环；
# 每个 API 最多 24 次栈读取，把采样开销控制在可忽略范围内。
_STACK_CTX_SAMPLE_POINTS = frozenset(
    (64, 68, 72, 76, 80, 88, 96, 112, 128, 160, 192, 256, 384, 512,
     768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384,
     24576, 32768, 49152, 65536)
)
# 首块只用很小的精确计数窗口：UC_HOOK_CODE 每执行一条指令都要回调 Python，
# 之前 50k 会让所有长循环样本（尤其解包/死循环）额外付出几十毫秒/样本；
# 2k 足以精确刻画入口即返回/首块崩溃的样本，之后按 500k chunk 直接计数。
FIRST_CHUNK_INSNS = 2_000
MAX_STRING = 4096
MAX_EVENTS = 2000
# 单类事件上限：防止 Sleep/CreateMutex/HeapAlloc 等轮询噪声把 2000 条事件预算
# 全部占满，导致后续真正的文件/注册表/服务/网络行为事件被丢弃（漏报）。
EVENT_KIND_CAPS = {
    "sleep": 80, "mutex": 32, "memory": 160, "resolve": 200, "module": 80,
    "antidebug": 64, "thread": 64, "sync": 16, "environment": 32,
    "process": 140, "file": 450, "registry": 350, "service": 64,
    "string": 120, "crypto": 80, "network": 120, "injection": 64,
    "privilege": 32, "lateral": 24, "download": 32, "resource": 32,
    "dialog": 32, "device": 24, "hook": 24, "clipboard": 24, "ui": 96,
}
EVENT_DEDUPE_CAPS = {
    "file": 12, "registry": 6, "process": 6, "network": 6, "string": 4,
    "service": 4, "memory": 4, "resolve": 4, "module": 4, "environment": 4,
    "privilege": 4, "lateral": 4, "download": 4, "resource": 4, "dialog": 4,
    "device": 4, "hook": 4, "clipboard": 4, "ui": 8,
}
REENTRY_MAX_STEPS = 512
MACHINE_X86 = 0x014C
MACHINE_X64 = 0x8664
SUPPORTED_MACHINES = {MACHINE_X86: "x86", MACHINE_X64: "x64"}

# ---------------------------------------------------------------- 数据结构


@dataclass
class Budget:
    """模拟预算。超限就停，绝不无限跑。"""

    max_insns: int = 2_000_000
    max_seconds: float = 1.5
    max_api_calls: int = 400
    max_file_bytes: int = 8 * 1024 * 1024
    max_dumps: int = 4

    @classmethod
    def from_value(cls, value: "Budget | dict[str, Any] | None") -> "Budget":
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        if isinstance(value, dict):
            data = cls()
            for key in ("max_insns", "max_api_calls", "max_file_bytes", "max_dumps"):
                if key in value and value[key] is not None:
                    setattr(data, key, max(1, int(value[key])))
            if value.get("max_seconds") is not None:
                data.max_seconds = max(0.05, float(value["max_seconds"]))
            return data
        raise TypeError(f"不支持的 budget 类型: {type(value)!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_insns": self.max_insns,
            "max_seconds": self.max_seconds,
            "max_api_calls": self.max_api_calls,
            "max_file_bytes": self.max_file_bytes,
            "max_dumps": self.max_dumps,
        }


@dataclass
class Dump:
    """从模拟内存 / 模拟写文件中恢复出的候选载荷。"""

    data: bytes
    kind: str
    source: str
    addr: int = 0
    note: str = ""

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "source": self.source,
            "addr": self.addr,
            "size": len(self.data),
            "sha256": self.sha256,
            "note": self.note,
        }


@dataclass
class EmulationResult:
    """一次模拟的完整结果。`ok=False` 表示连映射/入口都没跑起来。"""

    ok: bool = False
    arch: str = ""
    image_base: int = 0
    image_size: int = 0
    entry: int = 0
    api_trace: list[tuple[str, tuple[int, ...], int]] = field(default_factory=list)
    dumps: list[Dump] = field(default_factory=list)
    behavior_events: list[dict[str, Any]] = field(default_factory=list)
    insns: int = 0
    api_calls: int = 0
    stopped_reason: str = "not_started"
    elapsed_ms: float = 0.0
    error: str = ""
    oep_hints: list[int] = field(default_factory=list)
    write_exec: list[int] = field(default_factory=list)
    unmodeled_apis: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    insns_lower_bound: bool = False
    last_eip: int = 0
    image_writes: int = 0
    write_tracking: bool = False
    vb6_methods_total: int = 0
    vb6_methods_run: int = 0
    vb6_method_errors: list[str] = field(default_factory=list)
    # VB6/MSVBVM60 运行时辅助调用计数（仅统计在指令级模拟中真实执行到的 helper）
    vb6_helper_calls: dict[str, int] = field(default_factory=dict)
    # 每个 API 在本次模拟中「相同前 4 个参数」的最高重复次数：用于区分真正的
    # 同参数 API 刷屏循环与参数逐次变化的扫描/排序/建表算法循环。
    api_arg_repeat: dict[str, int] = field(default_factory=dict)
    # API 调用相邻转移次数（仅保留较显著的对）：用于识别 lock/unlock 等成对
    # 同步原语的正常配对循环，而不是无配对的异常 API 刷屏。
    api_transitions: dict[str, int] = field(default_factory=dict)
    # 每个 API 的调用点分布：name -> [去重调用点数, 单一调用点最高次数]。
    # 很多运行库辅助接口（TLS/错误码/堆）会在程序里被各个函数的调用点多次调用，
    # 而真正的同点忙等/刷屏循环只来自一个调用点。
    api_call_sites: dict[str, list[int]] = field(default_factory=dict)
    # 每个 API 的调用栈上下文分布：name -> [去重栈帧数, 最高重复栈帧次数, 采样总数]。
    # 运行库包装函数（operator new/CRT 锁/字符遍历包装）的直接返回地址固定，
    # 但上层调用者栈帧各不相同；真正死循环刷屏的调用栈固定不变。
    api_stack_ctx: dict[str, list[int]] = field(default_factory=dict)
    # 每个 API 的返回值中有多少次是本次模拟新分配的堆/虚拟内存地址：
    # 同参反复调用但每次返回新分配块属于正常的资源分配算法循环，不是空转刷屏。
    api_alloc_returns: dict[str, int] = field(default_factory=dict)
    # 每个 API 有多少次调用推进了模拟器的虚拟时钟：时间查询/定时等待 API 的
    # 循环属于真实的时序推进语义，不是原地空转刷屏。
    api_time_advances: dict[str, int] = field(default_factory=dict)
    # 每个 API 有多少次参与「无参读取 → 中间查询 → 用读到的值回写恢复」的
    # 保存/恢复状态序列（如 CRT 线程错误码保存恢复）。这是纯行为统计，
    # 不依赖具体 API 名称：用于把线程上下文访问从刷屏循环候选中排除。
    api_state_restore: dict[str, int] = field(default_factory=dict)

    @property
    def emulated(self) -> bool:
        """是否真的执行过指令（模拟失败 = False）。

        说明：指令数按「完成的计数块」计，崩溃发生在当前块内时 `insns` 是下界；
        只要有过 API 调用或完成过至少一个块，就算真正跑过模拟。
        """
        return self.ok and (self.insns > 0 or self.api_calls > 0 or self.insns_lower_bound)

    @property
    def api_names(self) -> list[str]:
        return [name for name, _args, _ret in self.api_trace]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "arch": self.arch,
            "image_base": hex(self.image_base),
            "entry": hex(self.entry),
            "emulated": self.emulated,
            "insns": self.insns,
            "api_calls": self.api_calls,
            "stopped_reason": self.stopped_reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "error": self.error,
            "insns_lower_bound": self.insns_lower_bound,
            "image_writes": self.image_writes,
            "write_tracking": self.write_tracking,
            "last_eip": hex(self.last_eip),
            "api_trace": [
                {"name": n, "args": [int(x) for x in a], "ret": int(r)} for n, a, r in self.api_trace
            ],
            "dumps": [d.to_dict() for d in self.dumps],
            "behavior_events": self.behavior_events[:200],
            "oep_hints": [hex(x) for x in self.oep_hints],
            "write_exec": [hex(x) for x in self.write_exec],
            "unmodeled_apis": dict(self.unmodeled_apis),
            "notes": self.notes,
            "vb6_methods_total": self.vb6_methods_total,
            "vb6_methods_run": self.vb6_methods_run,
            "vb6_method_errors": list(self.vb6_method_errors),
            "vb6_helper_calls": dict(self.vb6_helper_calls),
        }


# ---------------------------------------------------------------- 工具函数


def _u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little")


def _u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "little")


def pe_image_size_from_blob(blob: bytes, offset: int = 0) -> int | None:
    """从任意字节偏移处读 PE 的「镜像大小」（内存镜像口径：SizeOfImage）。

    与 :func:`dreamav.packers.enzyme._pe_image_size` 的文件口径不同：内存里
    节区没有文件对齐填充，所以这里用 SizeOfImage（0x1000 对齐）。
    """
    try:
        if blob[offset : offset + 2] != b"MZ" or offset + 0x40 > len(blob):
            return None
        e_lfanew = _u32(blob, offset + 0x3C)
        if not (0 < e_lfanew < 0x1000) or offset + e_lfanew + 24 > len(blob):
            return None
        pe_off = offset + e_lfanew
        if blob[pe_off : pe_off + 4] != b"PE\x00\x00":
            return None
        machine = _u16(blob, pe_off + 4)
        if machine not in SUPPORTED_MACHINES:
            return None
        opt_off = pe_off + 24
        magic = _u16(blob, opt_off)
        if magic == 0x10B:  # PE32
            size_of_image = _u32(blob, opt_off + 56)
            size_of_headers = _u32(blob, opt_off + 60)
        elif magic == 0x20B:  # PE32+
            if opt_off + 64 > len(blob):
                return None
            size_of_image = _u32(blob, opt_off + 56)
            size_of_headers = _u32(blob, opt_off + 60)
        else:
            return None
        if not (0x200 <= size_of_image <= IMAGE_MAP_LIMIT):
            return None
        if size_of_headers < 0x40 or size_of_headers > size_of_image:
            return None
        return size_of_image
    except (IndexError, ValueError):
        return None


def valid_pe_blob(blob: bytes) -> bool:
    """粗校验一段字节是否像一个可解析的 PE（不要求 raw 数据完整）。"""
    return pe_image_size_from_blob(blob) is not None


# 这些 NT/Ldr 桩只用于 fake_system（VM 壳环境）。普通样本/良性 DLL 仍按
# 未建模 API 处理，避免改变 Receptor 的真实模拟行为。
FAKE_SYSTEM_ONLY_APIS = frozenset({
    "NtQuerySystemInformation", "NtQueryObject", "NtDuplicateObject", "NtClose",
    "NtAllocateVirtualMemory", "NtFreeVirtualMemory", "NtProtectVirtualMemory",
    "NtQueryVirtualMemory", "RtlInitUnicodeString", "RtlZeroMemory", "RtlGetVersion",
    "RtlImageNtHeader", "RtlImageDirectoryEntryToData", "RtlAddFunctionTable",
    "RtlDeleteFunctionTable", "RtlLookupFunctionEntry", "RtlVirtualUnwind",
    "RtlCaptureContext", "LdrLoadDll", "LdrGetDllHandle", "LdrGetProcedureAddress",
})

# 运行时库/线程局部存储的簿记 API：现代 CRT（MSVC 2005+ 静态/动态 CRT）在到达
# 样本真正的入口逻辑之前，会成百上千次调用这些函数做 TLS/FLS 槽校验、最后一次
# 错误码保存恢复、指针编码和锁初始化。它们不代表样本行为，却会把 max_api_calls
# 预算耗光（典型：SdBot 样本 400 次 API 里 73% 是这类噪声，真正行为一条没跑到）。
# 当一次模拟在 API 预算处停下、且这些噪声调用占比 ≥60% 时，自动把预算宽限到 3×，
# 让样本跑到真实逻辑；普通样本（噪声占比远低于阈值）完全不受影响。
API_BUDGET_NOISE = frozenset({
    "TlsGetValue", "TlsSetValue", "TlsAlloc", "TlsFree",
    "FlsGetValue", "FlsSetValue", "FlsAlloc", "FlsFree",
    "GetLastError", "SetLastError", "EncodePointer", "DecodePointer",
    "InitializeCriticalSection", "InitializeCriticalSectionAndSpinCount", "InitializeCriticalSectionEx",
    "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection",
    "GetCurrentThreadId", "GetCurrentProcessId", "GetCurrentThread", "GetCurrentProcess",
    "GetCPInfo", "GetACP", "GetOEMCP", "GetThreadLocale",
    "MultiByteToWideChar", "WideCharToMultiByte",
    # 时间查询轮询（忙等 Sleep/反沙箱计时）不应挤占行为 API 预算。
    "GetSystemTimeAsFileTime", "GetSystemTimePreciseAsFileTime",
    "QueryPerformanceCounter", "QueryPerformanceFrequency",
    "GetTickCount", "GetTickCount64", "timeGetTime", "time", "_time64", "_time32",
    # 字符串/路径扫描与临时名生成（逐字符走 CharNextA 会一次耗掉数百 API 预算）。
    "CharNextA", "CharNextW", "CharPrevA", "CharPrevW",
    "lstrlenA", "lstrlenW", "lstrcpynA", "lstrcpynW", "lstrcpyA", "lstrcpyW",
    "lstrcatA", "lstrcatW", "lstrcmpA", "lstrcmpW", "lstrcmpiA", "lstrcmpiW",
    "wsprintfA", "wsprintfW", "GetTempFileNameA", "GetTempFileNameW",
    "GetSystemDirectoryA", "GetSystemDirectoryW", "GetWindowsDirectoryA", "GetWindowsDirectoryW",
    "GetTempPathA", "GetTempPathW",
    # 字符串大小写与界面/键盘状态轮询（常被大量重复调用，不代表真实行为）。
    "CharLowerBuffA", "CharLowerBuffW", "CharUpperBuffA", "CharUpperBuffW",
    "GetKeyState", "GetAsyncKeyState", "GetCursorInfo", "GetMessageTime", "GetMessagePos",
    "GetMenuInfo", "GetMenuBarInfo", "GetListBoxInfo", "GetComboBoxInfo", "GetMenuItemID",
    "SetCaretPos", "GetCaretPos", "GetConsoleMode", "GetConsoleCP", "GetConsoleOutputCP",
    # 逐字节文件加解密/拷贝循环：fgetc/fputc 是朴素实现（如老 MFC 勒索器）的
    # 常见 I/O 原语，按调用次数挤占 400 行为预算会让样本只处理几十字节就停。
    "fgetc", "fputc", "getc", "putc",
})

# 逐字符遍历函数：样本在一个大字符串/文件上按字符调用 CharNextA 数千次属于
# 真实但无行为意义的循环，不应挤占 API 行为预算，也不应计入 6400 次硬上限。
API_BUDGET_FREE = frozenset({
    "CharNextA", "CharNextW", "CharPrevA", "CharPrevW",
    # 字符串拼接/比较/大小写/格式化：老程序按字符或逐段处理路径时会调用数千次，
    # 属于真实但无独立行为意义的字符串簿记，不再挤占行为 API 预算。
    "lstrcatA", "lstrcatW", "lstrcmpA", "lstrcmpW", "lstrcmpiA", "lstrcmpiW",
    "lstrcpyA", "lstrcpyW", "lstrcpynA", "lstrcpynW", "lstrlenA", "lstrlenW",
    "wsprintfA", "wsprintfW",
    "CharLowerBuffA", "CharLowerBuffW", "CharUpperBuffA", "CharUpperBuffW",
    # 控制台/界面状态轮询与本地化数值查询：Go 控制台程序逐字符 WriteFile /
    # WriteConsoleW，MFC/老软件也会在消息循环里成千上万次查询主题画刷、键盘
    # 状态与区域设置；这些调用仍记录 API 计数与事件，只是不再消耗行为预算。
    "GetStdHandle", "WriteFile", "WriteConsoleW", "WriteConsoleA",
    "GetSysColorBrush", "GetBitmapBits", "GetMessageTime", "GetMessagePos",
    "GetCursorInfo", "GetKeyState", "GetAsyncKeyState",
    "GetModuleHandleA", "GetModuleHandleW", "GetModuleHandleExA", "GetModuleHandleExW",
})


def _entropy_bytes(data: bytes) -> float:
    """小工具：香农熵（0–8），用于判断节区是否已被解密。"""
    if not data:
        return 0.0
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in Counter(data).values())


_SYSTEM_EXPORT_CACHE: dict[str, list[str]] = {}
# 假系统模块镜像在同进程内高度稳定（导出名、桩地址顺序只取决于 is64/hook_base/
# 已分配桩数）。缓存构造好的镜像字节，避免每个样本重复拼几万字节导出表——
# 全量评测里这部分占每样本约 20ms 的固定开销。
_FAKE_KERNEL32_IMAGE_CACHE: dict[tuple, tuple[bytes, dict[str, int], int]] = {}
_FAKE_MODULE_IMAGE_CACHE: dict[tuple, tuple] = {}
_FAKE_MODULE_META_CACHE: dict[tuple, tuple[list[str], frozenset[str], int]] = {}
_API_NAMES_SORTED_CACHE: list[str] | None = None
_K32_ALLOWED_CACHE: dict[bool, tuple[frozenset[str], frozenset[str]]] = {}


def _api_names_sorted() -> list[str]:
    """API_SPECS 排序名表跨样本复用，避免每次模拟都重新排序 1400+ 项。"""
    global _API_NAMES_SORTED_CACHE
    names = _API_NAMES_SORTED_CACHE
    if names is None:
        names = sorted(name for name in API_SPECS if name != "__reentry_return__")
        _API_NAMES_SORTED_CACHE = names
    return names


def _fake_module_meta(is64: bool, dll_name: str, size_fn) -> tuple[list[str], frozenset[str], int]:
    key = (is64, dll_name)
    cached = _FAKE_MODULE_META_CACHE.get(key)
    if cached is not None:
        return cached
    export_names = _system_export_names(dll_name, is64)
    if not export_names:
        return ([], frozenset(), 0)
    allowed = frozenset(export_names) | frozenset(API_SPECS)
    size = size_fn(export_names)
    meta = (export_names, allowed, size)
    if len(_FAKE_MODULE_META_CACHE) < 32:
        _FAKE_MODULE_META_CACHE[key] = meta
    return meta
_FAKE_IMAGE_CACHE_LIMIT = 24


def _pe_layout_from_data(data: bytes) -> dict[str, Any] | None:
    """轻量解析 PE 头/节表/数据目录（不做目录内容解析）。

    只读固定偏移和节表，用于替代 pefile 的导入/导出目录解析：大型 DLL 的
    pefile 对象构建与目录解析在云镜全量评测里是主要耗时点之一，而模拟器
    只关心 RVA→文件偏移映射、导入表与导出名。
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    try:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
            return None
        coff = pe_off + 4
        machine, nsec, _, _, _, size_opt, _ = struct.unpack_from("<HHIIIHH", data, coff)
        opt = coff + 20
        if size_opt < 2 or opt + size_opt > len(data):
            return None
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic == 0x10B:
            if size_opt < 96:
                return None
            orig_base = struct.unpack_from("<I", data, opt + 28)[0]
            size_headers = struct.unpack_from("<I", data, opt + 60)[0]
            num_dirs = struct.unpack_from("<I", data, opt + 92)[0]
            dirs_off = opt + 96
        elif magic == 0x20B:
            if size_opt < 112:
                return None
            orig_base = struct.unpack_from("<Q", data, opt + 24)[0]
            size_headers = struct.unpack_from("<I", data, opt + 60)[0]
            num_dirs = struct.unpack_from("<I", data, opt + 108)[0]
            dirs_off = opt + 112
        else:
            return None
        section_alignment = struct.unpack_from("<I", data, opt + 32)[0]
        file_alignment = struct.unpack_from("<I", data, opt + 36)[0]
        dirs: list[tuple[int, int]] = []
        for index in range(min(int(num_dirs), 16, max(0, (len(data) - dirs_off) // 8))):
            dirs.append(struct.unpack_from("<II", data, dirs_off + index * 8))
        while len(dirs) < 16:
            dirs.append((0, 0))
        sections: list[dict[str, Any]] = []
        sec_off = opt + size_opt
        for index in range(min(int(nsec), 4096)):
            off = sec_off + index * 40
            if off + 40 > len(data):
                break
            name, vsize, va, raw_size, raw_ptr, _, _, _, _, chars = struct.unpack_from(
                "<8sIIIIIIHHI", data, off
            )
            sections.append(
                {
                    "name": name.rstrip(b"\x00").decode("latin1", "replace"),
                    "va": int(va),
                    "vsize": int(vsize),
                    "raw_ptr": int(raw_ptr),
                    "raw_size": int(raw_size),
                    "chars": int(chars),
                    "writable": bool(int(chars) & 0x80000000),
                }
            )
        return {
            "machine": int(machine),
            "magic": int(magic),
            "orig_image_base": int(orig_base),
            "size_of_headers": int(size_headers),
            "section_alignment": int(section_alignment),
            "file_alignment": int(file_alignment),
            "dirs": dirs,
            "sections": sections,
        }
    except (struct.error, IndexError, ValueError):
        return None


def _normalized_section_ranges(layout: dict[str, Any], data_len: int) -> list[tuple[int, int, int, int]]:
    """复刻 pefile 的节区 RVA 范围/偏移调整。

    返回 ``[(va_adj, raw_adj, span, data_end)]``：前 3 项用于 RVA→文件偏移映射，
    ``data_end`` 复刻 pefile ``SectionStructure.get_data`` 的读取上限
    ``PointerToRawData + SizeOfRawData``（注意此处用原始未对齐的 raw_ptr）。
    畸形/加壳样本常把 SizeOfRawData 写成巨大值或让 PointerToRawData 非 0x200
    对齐；pefile 会：
    - PointerToRawData 向下对齐到 0x200；
    - SizeOfRawData 超过文件剩余长度时退回 VirtualSize；
    - 用下一节区起址裁剪当前节区范围。
    直接使用原始节表会导致第一个畸形节区“吞掉”后续节区地址（如 idx290/1850
    的导入目录被错误映射到随机资源字节），因此这里严格对齐 pefile 语义。
    """
    sections = layout.get("sections") or []
    section_alignment = int(layout.get("section_alignment") or 0x1000)
    file_alignment = int(layout.get("file_alignment") or 0x200)
    eff_sa = file_alignment if section_alignment < 0x1000 else section_alignment
    adjusted: list[tuple[int, int, int, int, int, int]] = []
    for section in sections:
        va = int(section.get("va") or 0)
        vsize = int(section.get("vsize") or 0)
        raw_ptr = int(section.get("raw_ptr") or 0)
        raw_size = int(section.get("raw_size") or 0)
        va_adj = va
        if eff_sa and va % eff_sa:
            va_adj = eff_sa * (va // eff_sa)
        raw_adj = raw_ptr & ~0x1FF
        adjusted.append((va, va_adj, raw_adj, vsize, raw_size, raw_ptr))
    va_sorted = sorted({item[1] for item in adjusted if item[1]})
    ranges: list[tuple[int, int, int, int]] = []
    for va, va_adj, raw_adj, vsize, raw_size, raw_ptr in adjusted:
        if data_len - raw_adj < raw_size:
            span = vsize
        else:
            span = max(raw_size, vsize)
        next_va = next((candidate for candidate in va_sorted if candidate > va), None)
        if next_va is not None and next_va > va and va_adj + span > next_va:
            span = next_va - va_adj
        if span > 0:
            data_end = min(data_len, raw_ptr + raw_size)
            ranges.append((va_adj, raw_adj, span, max(data_end, 0)))
    return ranges


def _pe_rva_to_offset(
    rva: int,
    ranges: list[tuple[int, int, int, int]],
    size_of_headers: int,
    data_len: int,
    length: int = 1,
) -> int | None:
    if rva is None or rva < 0:
        return None
    for va_adj, raw_adj, span, data_end in ranges:
        if va_adj <= rva < va_adj + span:
            off = raw_adj + (rva - va_adj)
            # pefile get_data 会被 PointerToRawData+SizeOfRawData 截断，不能越过
            # 节区原始数据末尾（否则会读到下一节区/文件尾的随机字节）。
            if off < 0 or off >= data_len or off >= data_end:
                return None
            if length > 0 and off + length > data_end:
                return None
            return off
    # pefile.get_offset_from_rva：不在任何节区时（头部/overlay）若 rva < 文件长度
    # 则直接按文件偏移读取。
    if 0 <= rva < data_len and rva + max(length, 0) <= data_len:
        return int(rva)
    return None


def _pe_read_cstr(data: bytes, off: int | None, limit: int = 512) -> str:
    if off is None or off < 0 or off >= len(data):
        return ""
    end = min(len(data), off + limit)
    zero = data.find(b"\x00", off, end)
    if zero >= 0:
        end = zero
    return data[off:end].decode("utf-8", "replace")


_SYSTEM_ORDINAL_ALIASES = {
    ("comctl32.dll", 17): "InitCommonControls",
    ("comctl32.dll", 14): "LBItemFromPt",
    ("shell32.dll", 727): "SHGetImageList",
    ("shell32.dll", 680): "IsUserAnAdmin",
    ("shell32.dll", 437): "SHELL32_IsSystemUpgradeInProgress",
    ("shlwapi.dll", 437): "IsOS",
    ("oleaut32.dll", 4): "SysAllocStringLen",
}
_IMPORT_ORDINAL_CACHE: dict[tuple[str, int], str] = {}


def _import_ordinal_name(dll: str, ordinal: int) -> str:
    """与 pefile 一致的 ordinal 导入命名：已知系统 DLL 查内置表，否则 fallback。"""
    cache_key = (dll.lower(), int(ordinal))
    cached = _IMPORT_ORDINAL_CACHE.get(cache_key)
    if cached is not None:
        return cached
    alias = _SYSTEM_ORDINAL_ALIASES.get(cache_key)
    if alias:
        _IMPORT_ORDINAL_CACHE[cache_key] = alias
        return alias
    result = ""
    try:
        resolved = pefile.ordlookup.ordLookup(dll.lower().encode("ascii", "ignore"), int(ordinal), False)
        if isinstance(resolved, bytes):
            name = resolved.decode("ascii", "ignore")
        elif resolved:
            name = str(resolved)
        else:
            name = ""
        if name:
            result = name
    except Exception:
        pass
    if not result:
        result = f"{dll}!ordinal_{ordinal}"
    if len(_IMPORT_ORDINAL_CACHE) < 16384:
        _IMPORT_ORDINAL_CACHE[cache_key] = result
    return result


def _parse_pe_imports_fast(data: bytes, layout: dict[str, Any]) -> list[tuple[str, int, str]]:
    """轻量解析普通导入表与延迟导入表。

    返回 ``[(dll, iat_slot_rva, api_name)]``；只覆盖 IAT 打桩所需字段，语义与
    旧实现（pefile DIRECTORY_ENTRY_IMPORT/DELAY_IMPORT）一致：ordinal 导入名
    记为 ``dll!ordinal_N``，IAT 槽按 RVA 返回。
    """
    sections = layout["sections"]
    size_headers = int(layout.get("size_of_headers") or 0)
    orig_base = int(layout.get("orig_image_base") or 0)
    dirs = layout.get("dirs") or []
    data_len = len(data)
    ranges = _normalized_section_ranges(layout, data_len)
    is64 = layout.get("magic") == 0x20B
    ptr = 8 if is64 else 4
    ord_flag = 1 << (63 if is64 else 31)

    def rva_off(rva: int, length: int = 1) -> int | None:
        return _pe_rva_to_offset(int(rva), ranges, size_headers, data_len, length)

    def read_ptr(off: int) -> int:
        return int.from_bytes(data[off : off + ptr], "little")

    imports: list[tuple[str, int, str]] = []

    # 普通导入表
    imp_rva, imp_size = (dirs[1] if len(dirs) > 1 else (0, 0))
    if imp_rva:
        max_descs = min(4096, max(64, int(imp_size) // 20 + 2)) if imp_size else 4096
        for desc_index in range(max_descs):
            desc_off = rva_off(imp_rva + desc_index * 20, 20)
            if desc_off is None:
                break
            oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, desc_off)
            if not (oft or name_rva or ft):
                break
            if not name_rva or not ft:
                continue
            dll = _pe_read_cstr(data, rva_off(name_rva))
            if not dll:
                continue
            if dll.upper() == "MFC42.DLL":
                dll = "MFC42.DLL"
            thunk_rva = oft or ft
            for index in range(65536):
                t_rva = thunk_rva + index * ptr
                toff = rva_off(t_rva, ptr)
                if toff is None or toff + ptr > data_len:
                    break
                value = read_ptr(toff)
                if value == 0:
                    break
                if value & ord_flag:
                    ordinal = value & 0xFFFF
                    name = _import_ordinal_name(dll, ordinal)
                else:
                    name_off = rva_off(value, 2)
                    if name_off is None:
                        continue
                    name = _pe_read_cstr(data, name_off + 2)
                    if not name:
                        continue
                imports.append((dll, ft + index * ptr, name))

    # 延迟导入表（IMAGE_DELAY_IMPORT_DESCRIPTOR，32 字节）
    delay_rva, delay_size = (dirs[13] if len(dirs) > 13 else (0, 0))
    if delay_rva:
        max_descs = min(4096, max(64, int(delay_size) // 32 + 2)) if delay_size else 4096
        for desc_index in range(max_descs):
            desc_off = rva_off(delay_rva + desc_index * 32, 32)
            if desc_off is None:
                break
            fields = struct.unpack_from("<IIIIIIII", data, desc_off)
            if not any(fields):
                break
            attrs, name_field, _, iat_field, int_field = fields[:5]
            if not name_field or not iat_field or not int_field:
                continue

            def field_to_rva(value: int) -> int:
                if attrs & 1:
                    return value
                if orig_base and value >= orig_base:
                    return value - orig_base
                return value

            dll = _pe_read_cstr(data, rva_off(field_to_rva(name_field)))
            if not dll:
                continue
            if dll.upper() == "MFC42.DLL":
                dll = "MFC42.DLL"
            iat_rva = field_to_rva(iat_field)
            int_rva = field_to_rva(int_field)
            for index in range(65536):
                t_rva = int_rva + index * ptr
                toff = rva_off(t_rva, ptr)
                if toff is None or toff + ptr > data_len:
                    break
                value = read_ptr(toff)
                if value == 0:
                    break
                if value & ord_flag:
                    ordinal = value & 0xFFFF
                    name = _import_ordinal_name(dll, ordinal)
                else:
                    name_rva = value if attrs & 1 else (value - orig_base if orig_base and value >= orig_base else value)
                    name_off = rva_off(name_rva, 2)
                    if name_off is None:
                        continue
                    name = _pe_read_cstr(data, name_off + 2)
                    if not name:
                        continue
                imports.append((dll, iat_rva + index * ptr, name))
    return imports


def _parse_pe_imports_pefile(pe: pefile.PE, orig_base: int) -> list[tuple[str, int, str]]:
    """仅在轻量解析器异常时回退到 pefile，保证畸形样本行为不回退。"""
    out: list[tuple[str, int, str]] = []
    wanted = [
        pefile.DIRECTORY_ENTRY[name]
        for name in ("IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT")
        if name in pefile.DIRECTORY_ENTRY
    ]
    if wanted and not any(hasattr(pe, attr) for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT")):
        pe.parse_data_directories(directories=wanted)
    for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in getattr(pe, attr, ()) or ():
            dll = entry.dll.decode("utf-8", "replace") if getattr(entry, "dll", None) else "?"
            for imp in getattr(entry, "imports", ()) or ():
                raw = int(getattr(imp, "address", 0) or 0)
                slot_rva = raw - orig_base if orig_base and raw >= orig_base else raw
                raw_name = getattr(imp, "name", None)
                if raw_name:
                    name = raw_name.decode("utf-8", "replace")
                else:
                    ordinal = getattr(imp, "ordinal", None)
                    name = f"{dll}!ordinal_{ordinal}" if ordinal else f"{dll}!unknown"
                out.append((dll, slot_rva, name))
    return out


def _parse_export_map(data: bytes, layout: dict[str, Any]) -> dict[str, int]:
    """轻量解析导出表：返回 {导出名: 函数 RVA}（只读名字与地址数组）。"""
    dirs = layout.get("dirs") or []
    if len(dirs) <= 0:
        return {}
    exp_rva, exp_size = dirs[0]
    if not exp_rva:
        return {}
    sections = layout["sections"]
    size_headers = int(layout.get("size_of_headers") or 0)
    data_len = len(data)
    ranges = _normalized_section_ranges(layout, data_len)

    def rva_off(rva: int, length: int = 1) -> int | None:
        return _pe_rva_to_offset(int(rva), ranges, size_headers, data_len, length)

    off = rva_off(exp_rva)
    if off is None or off + 40 > data_len:
        return {}
    try:
        _, _, _, _, _, _, nfuncs, nnames, addr_funcs, addr_names, addr_ords = struct.unpack_from(
            "<IIHHIIIIIII", data, off
        )
    except struct.error:
        return {}
    nfuncs = min(int(nfuncs), 200000)
    nnames = min(int(nnames), 200000)
    funcs_off = rva_off(addr_funcs)
    names_off = rva_off(addr_names)
    ords_off = rva_off(addr_ords)
    if funcs_off is None or names_off is None or ords_off is None:
        return {}
    if funcs_off + nfuncs * 4 > data_len or names_off + nnames * 4 > data_len or ords_off + nnames * 2 > data_len:
        # 截断导出目录：仍尽量读合法前缀
        nfuncs = max(0, min(nfuncs, (data_len - funcs_off) // 4))
        nnames = max(0, min(nnames, (data_len - names_off) // 4, (data_len - ords_off) // 2))
    exports: dict[str, int] = {}
    for index in range(nnames):
        name_rva = struct.unpack_from("<I", data, names_off + index * 4)[0]
        ordinal = struct.unpack_from("<H", data, ords_off + index * 2)[0]
        if ordinal >= nfuncs:
            continue
        name = _pe_read_cstr(data, rva_off(name_rva))
        if not name:
            continue
        func_rva = struct.unpack_from("<I", data, funcs_off + ordinal * 4)[0]
        exports[name] = int(func_rva)
    return exports


def _system_export_names(dll_name: str, is64: bool) -> list[str]:
    """读取本机系统 DLL 的真实导出名（只读名字，不执行 DLL 代码）。

    用途：给 VM 壳/加载器准备一个“像真的”模块环境。VMProtect 3.x 的
    LoaderGetProcAddress 会按名字/哈希解析 ntdll/user32 等模块的导出，
    只导出我们自建的 269 个 API 名字往往不够。

    性能：直接用原始 PE 偏移解析导出名数组，比 pefile 快一个数量级，且按
    ``dll|位数`` 做进程级缓存。
    """
    key = f"{dll_name}|{'64' if is64 else '32'}"
    cached = _SYSTEM_EXPORT_CACHE.get(key)
    if cached is not None:
        return cached
    root = os.environ.get("SystemRoot", r"C:\Windows")
    sys32 = os.path.join(root, "System32", dll_name)
    wow64 = os.path.join(root, "SysWOW64", dll_name)
    # 先试与模拟位数一致的目录：32 位样本读 System32 的 64 位 ntdll 既慢又不匹配。
    candidates = [sys32, wow64] if is64 else [wow64, sys32]
    names: list[str] = []
    for path in candidates:
        try:
            if not os.path.exists(path):
                continue
            with open(path, "rb") as handle:
                raw = handle.read()
            layout = _pe_layout_from_data(raw)
            if layout is None:
                continue
            names = sorted(_parse_export_map(raw, layout).keys())
            if names:
                break
        except Exception:
            continue
    _SYSTEM_EXPORT_CACHE[key] = names
    return names


def rebuild_file_image(blob: bytes, oep_rva: int | None = None) -> bytes | None:
    """把「内存布局」的 PE 镜像重排成「文件布局」，供 Enzyme 递归扫描。

    内存 dump 的节区只有 RVA、没有文件对齐填充；而 pefile/特征提取器是按
    节表里的 PointerToRawData 读文件的。直接拿内存镜像去递归扫描，UPX0 这种
    ``SizeOfRawData=0`` 的节会读空，等于白扫。这里把 FileAlignment 设成
    SectionAlignment（0x1000），让 RVA 与文件偏移 1:1 对应，再按节表写回
    SizeOfRawData/PointerToRawData。

    注意：这只是**文件布局重排**，不重建 IAT、不恢复原始节表。压缩壳把节区
    搬过家（如 UPX 的 .rsrc）时，重排后的镜像仍保持「内存里的位置」。
    """
    try:
        if pe_image_size_from_blob(blob) is None:
            return None
        e_lfanew = _u32(blob, 0x3C)
        num_sections = _u16(blob, e_lfanew + 6)
        opt_size = _u16(blob, e_lfanew + 20)
        opt_off = e_lfanew + 24
        magic = _u16(blob, opt_off)
        if magic not in (0x10B, 0x20B):
            return None
        size_of_image = _u32(blob, opt_off + 56)
        size_of_headers = _u32(blob, opt_off + 60)
        if not (1 <= num_sections <= 96) or size_of_image <= 0 or size_of_image > 64 * 1024 * 1024:
            return None
        if not (0x40 <= size_of_headers <= size_of_image) or size_of_headers > len(blob):
            return None
        section_off = opt_off + opt_size
        if section_off + num_sections * 40 > len(blob):
            return None
        out = bytearray(size_of_image)
        out[:size_of_headers] = blob[:size_of_headers]
        # FileAlignment = SectionAlignment，RVA 与文件偏移一一对应
        out[opt_off + 36 : opt_off + 40] = (0x1000).to_bytes(4, "little")
        end = size_of_headers
        for index in range(num_sections):
            entry = section_off + index * 40
            vsize = _u32(blob, entry + 8)
            va = _u32(blob, entry + 12)
            if va == 0 or vsize == 0:
                out[entry + 16 : entry + 20] = (0).to_bytes(4, "little")
                out[entry + 20 : entry + 24] = (0).to_bytes(4, "little")
                continue
            if va >= size_of_image:
                return None
            length = min(vsize, size_of_image - va)
            out[va : va + length] = blob[va : va + length]
            out[entry + 16 : entry + 20] = length.to_bytes(4, "little")
            out[entry + 20 : entry + 24] = va.to_bytes(4, "little")
            end = max(end, va + length)
        if oep_rva is not None and 0 < oep_rva < size_of_image:
            out[opt_off + 16 : opt_off + 20] = int(oep_rva).to_bytes(4, "little")
        return bytes(out[: max(end, size_of_headers)])
    except (IndexError, ValueError):
        return None


# ---------------------------------------------------------------- 模拟器


class _LazySeq:
    """按需求值的只读序列：避免热路径上的 VB 辅助函数为未使用的参数反复读内存/解码字符串。"""

    __slots__ = ("_fn", "_value")

    def __init__(self, fn):
        self._fn = fn
        self._value = None

    def _get(self):
        value = self._value
        if value is None:
            value = list(self._fn())
            self._value = value
        return value

    def __getitem__(self, index):
        return self._get()[index]

    def __iter__(self):
        return iter(self._get())

    def __len__(self):
        return len(self._get())

    def __bool__(self):
        return bool(self._get())


_X87_ST0_UNARY = frozenset({
    "acos", "asin", "atan", "cos", "cosh", "exp", "log", "log2", "log10",
    "sin", "sinh", "sqrt", "tan", "tanh",
})
_X87_DOUBLE_UNARY = frozenset({
    "sqrt", "sin", "cos", "tan", "asin", "acos", "atan", "log", "log2", "log10",
    "exp", "floor", "ceil", "fabs", "sinh", "cosh", "tanh",
})
_X87_FLOAT_UNARY = frozenset({
    "sqrtf", "sinf", "cosf", "tanf", "asinf", "acosf", "atanf", "logf",
    "log2f", "log10f", "expf", "floorf", "ceilf", "fabsf", "sinhf", "coshf", "tanhf",
})
_X87_DOUBLE_BINARY = frozenset({"pow", "atan2", "fmod", "copysign"})
_X87_FLOAT_BINARY = frozenset({"powf", "atan2f", "fmodf", "copysignf"})


class Emulator:
    """最小 PE 指令级模拟器。一次实例只跑一个样本（构造 → run）。"""

    def __init__(
        self,
        data: bytes,
        budget: Budget | dict[str, Any] | None = None,
        *,
        detect_oep: bool = True,
        stop_at_oep: bool = True,
        track_writes: bool = True,
        collect_dumps: bool = True,
        fake_system: bool = False,
        reconstruct_heap_image: bool = False,
        oep_hook: str = "code",
        write_scope: str = "all",
        oep_skip_entry_section: bool = False,
        oep_skip_heap: bool = False,
        oep_min_writes: int | None = None,
        recover_faults: bool = False,
        name: str = "sample.exe",
        stall_extend_insns: int = 0,
        stall_extend_max_api: int = 10,
        deterministic_time: bool = False,
        entry_va: int | None = None,
        entry_fake_this: bool = False,
    ) -> None:
        self.data = bytes(data or b"")
        # Go 编译产物内嵌 buildinfo；仅用于协调 Go runtime 的 M/P 调度语义，
        # 不参与任何静态评分或样本分类。
        self._is_go_binary = b"Go buildinf" in self.data
        self.budget = Budget.from_value(budget)
        self.detect_oep = bool(detect_oep)
        self.stop_at_oep = bool(stop_at_oep) and self.detect_oep
        self.track_writes = bool(track_writes)
        self.oep_min_writes = max(0, int(oep_min_writes or 0))
        self.recover_faults = bool(recover_faults)
        self._fault_recoveries: list[dict[str, Any]] = []
        self.collect_dumps = bool(collect_dumps)
        self.fake_system = bool(fake_system)
        self.reconstruct_heap_image = bool(reconstruct_heap_image) or self.fake_system
        # 性能选项（默认与历史行为一致）：
        # - oep_hook="block"：用 UC_HOOK_BLOCK 代替 UC_HOOK_CODE 做「写后取指」检测。
        #   解压循环所在的节区每个基本块只回调一次，而不是每条指令一次（实测 3–6×）；
        # - write_scope="image_heap"：MEM_WRITE 钩子只覆盖镜像与堆（栈上的 push/pop
        #   不需要跟踪），进一步减少 Python 回调；
        # - oep_skip_entry_section：不挂入口 stub 所在节（解压循环就住在这里，
        #   真 OEP 通常在另一个节）；
        # - oep_skip_heap：不挂堆区 block 钩子（自搬移 stub 的 heap 执行不是 OEP，
        #   由 generic 层用「堆里有完整 PE 头」的慢路径另行判定）。
        self.oep_hook = oep_hook if oep_hook in ("code", "block") else "code"
        self.write_scope = write_scope
        self.oep_skip_entry_section = bool(oep_skip_entry_section)
        self.oep_skip_heap = bool(oep_skip_heap)
        self.name = str(name)
        self._entry_override = int(entry_va) if entry_va else 0
        self._entry_fake_this = bool(entry_fake_this)
        self._orig_image_base = 0
        self._reloc_delta = 0
        # VB6 原生事件过程批量模拟状态（ThunRTMain 拦截后在同一 Unicorn 镜像上依次执行）
        self._vb_methods: list[dict[str, Any]] = []
        self._vb_method_index = 0
        self._vb_method_active = False
        self._vb_method_start_insns = 0
        self._vb_method_cap = 250_000
        self._vb_methods_total = 0
        self._vb_methods_run = 0
        self._vb_method_errors: list[str] = []
        self._vb_helper_calls: dict[str, int] = {}
        self._vb_phase = ""
        self._vb_fake_this = 0
        self._vb_fake_dummy = 0
        self._vb_fields: dict[tuple[int, int], object] = {}
        self._vb_method_return_stub = 0
        # VB6 P-Code 解释器：共享帧内存与解释计数（仅纯指令级解释，不执行静态打分）
        self._vb_pcode_arena = 0
        self._vb_pcode_arena_used = 0
        self._vb_pcode_runs = 0
        self._vb_pcode_ops = 0
        # P-Code 解释器在 Unicorn 之外同步运行，必须也有硬工作量上限；否则 72 个
        # 事件过程 × 160k 字节码会绕过确定性指令/时间预算，单个样本耗时十几秒。
        # 该上限只约束解释字节码总步数（常规载荷 1~2 万步，混淆/刷屏壳才会触顶）。
        self._vb_pcode_max_ops = max(
            160_000, min(350_000, int(self.budget.max_insns or 0) // 120)
        )
        # 低 API 数的长循环/解密循环：达到软指令上限后允许一次性延长到该硬上限，
        # 避免纯计算型壳在 2M 条处被提前截断；高 API 数或接近时间预算的样本不延长。
        self.stall_extend_insns = max(0, int(stall_extend_insns or 0))
        self.stall_extend_max_api = max(0, int(stall_extend_max_api))
        # 确定性预算：指令/API 上限由固定工作量（指令条数、API 次数）决定，
        # 不再因主机负载、CPU 频率或并行核数变化而截断在不同位置。
        self.deterministic_time = bool(deterministic_time)

        self.result = EmulationResult()
        self._started = time.monotonic()
        self._uc: Uc | None = None
        self.is64 = False
        self.arch = ""
        self.pe: pefile.PE | None = None
        self.image_base = 0
        self.image_size = 0
        self.entry_rva = 0
        self.entry = 0
        self._sections: list[dict[str, Any]] = []
        self._parser_layout: dict[str, Any] | None = None
        self._imports: list[tuple[str, int, str]] = []
        self._export_dir: tuple[int, int] = (0, 0)
        self._size_of_headers = 0
        self._truncated_missing = 0
        self._image_truncated = False
        self._stack_base = STACK_BASE
        self._hook_base = STACK_BASE + STACK_SIZE
        self._sentinel = self._hook_base + HOOK_SENTINEL_OFFSET
        self._heap_base = HEAP_BASE
        self._heap_next = HEAP_BASE
        # 堆分块预映射：每次 mem_map 都是一次宿主内核映射调用（实测 ~0.4ms），
        # 老式程序成百上千次 HeapAlloc/GlobalAlloc 会把单样本耗时拖到秒级。
        # 改为按 256KB 块懒映射、块内按页碰撞分配，语义（页对齐、独立页）不变。
        self._heap_mapped_end = HEAP_BASE
        self._heap_chunks: list[tuple[int, int]] = []
        self._heap_conflicts: list[tuple[int, int]] = []
        self._heap_conflict_max = 0
        self._alloc_total = 0
        self._fake_handle_base = FAKE_HANDLE_BASE
        self._fake_handle_next = 0
        self._stubs: dict[int, str] = {}
        self._stub_by_name: dict[str, int] = {}
        self._module_exports: dict[int, set[str]] = {}
        self._module_handle_names: dict[int, str] = {}
        self._module_any_exports: set[int] = set()
        self._loaded_modules: set[str] | None = None
        self._api_calls = 0
        self._budget_calls = 0
        self._api_limit = self.budget.max_api_calls
        self._timed_wait_ms = 0
        self._api_sig_counts: dict[str, dict[tuple[int, ...], int]] = {}
        self._api_sig_diverse: set[str] = set()
        self._api_alloc_returns: dict[str, int] = {}
        self._api_time_advances: dict[str, int] = {}
        self._charnext_nul_ptr = -1
        self._charnext_nul_count = 0
        self._peek_empty_count = 0
        self._wait_event_seen: set[str] = set()
        self._api_transitions: dict[tuple[str, str], int] = {}
        self._api_site_counts: dict[str, dict[int, int]] = {}
        self._api_site_top: dict[str, int] = {}
        self._api_site_distinct: dict[str, int] = {}
        self._api_name_calls: dict[str, int] = {}
        self._api_stack_ctx_counts: dict[str, dict[tuple[int, ...], int]] = {}
        self._api_stack_ctx_top: dict[str, int] = {}
        self._api_stack_ctx_distinct: dict[str, int] = {}
        self._api_stack_ctx_total: dict[str, int] = {}
        self._dyn_exec_hooks: list[Any] = []
        self._dyn_exec_ranges: list[tuple[int, int]] = []
        self._dyn_exec_seen = False
        self._api_sig_enrich: set[str] = set()
        self._budget_noise_calls = 0
        self._budget_extended = False
        self._own_exports = None
        self._dll_export_fallback_done = False
        self._dll_export_queue: list[tuple[str, int]] = []
        self._dll_export_queue_built = False
        self._dll_export_active = False
        self._dll_export_current = ""
        self._dll_export_start_insns = 0
        self._dll_export_start_api = 0
        self._dll_export_used_names: list[str] = []
        self._hook_page_probe: tuple[int, int] | None = None
        self._stop_requested = False
        self._stop_reason = ""
        self._insns = 0
        self._last_api = ""
        self._dirty_pages: set[int] = set()
        self._page_owner: dict[int, int] = {}
        self._page_write_bytes: dict[int, int] = {}
        self._dirty_allocs: set[int] = set()
        self._allocs: dict[int, int] = {}
        self._fixed_allocs: dict[int, int] = {}
        self._alloc_prot: dict[int, int] = {}
        # 大块虚拟保留区（如 Go 运行时一次性 VirtualAlloc(MEM_RESERVE, 512MB)）：
        # 只登记地址范围，不立即映射宿主内存；首次触达页时按页懒映射。
        self._reserved: dict[int, int] = {}
        self._reserved_pages: set[int] = set()
        self._reserved_next = 0x100000000
        # x86 保留区从 0x40000000 向上分配，避开 0x20000000 起的模拟堆与
        # 0x70000000 起的假句柄区；只登记地址范围，访问时按缺页按需映射。
        self._reserved_next_low = 0x40000000
        self._image_writes = 0
        self._image_write_pages: set[int] = set()
        self._oep_hints: list[int] = []
        self._write_exec: list[int] = []
        self._dumps: list[Dump] = []
        self._dump_hashes: set[str] = set()
        self._file_handles: dict[int, dict[str, Any]] = {}
        self._file_mappings: dict[int, str] = {}
        self._open_handles: set[int] = set()
        self._file_next = 0x100
        self._kernel_handle_next = 0x1000
        self._tsc = 0x100000000
        self._mutex_next = 0x400
        self._named_mutexes: dict[str, int] = {}
        self._named_events: dict[str, int] = {}
        # 事件对象状态（手动/自动复位、是否已置信号）+ Go M 线程的可恢复挂起表。
        # Go runtime 的锁/notewakeup 依赖事件语义：未置信号必须阻塞，否则会破坏
        # 调度器状态（例如 stoplockedm 的 mPark 立刻返回后触发 fatal）。
        self._event_state: dict[int, dict[str, Any]] = {}
        self._parked_threads: dict[int, list[dict[str, Any]]] = {}
        self._semaphore_state: dict[int, dict[str, int]] = {}
        self._named_semaphores: dict[str, int] = {}
        self._current_api: tuple[str, int, int, int, int] | None = None
        self._crt_files: dict[int, dict[str, Any]] = {}
        self._crt_file_next = 0x900
        self._proc_next = 0x800
        self._reg_handles: dict[int, str] = {}
        self._reg_next = 0x600
        self._virtual_files: dict[str, bytes] = {}
        # MFC42 最小 CString/CFileFind 运行时对象状态（按对象地址索引）。
        self._mfc_strings: dict[int, str] = {}
        self._mfc_string_bufs: dict[int, tuple[int, int]] = {}
        self._mfc_filefind: dict[int, dict[str, Any]] = {}
        self._mfc_cf_vtable = 0
        self._memcmp_scan_cache: dict[tuple, dict] = {}
        self._string_pages: list[int] = []
        self._tls: dict[int, int] = {}
        self._tls_next = 1
        self._ptr_cookie = 0x5A3C96E74F1BBCDC
        self._virtual_ms = 123456
        self._clipboard_seq = 1
        self._clipboard_seq_calls = 0
        self._clipboard_data = b""
        self._clipboard_fmt = 1
        self._clipboard_handle = 0
        # 窗口/消息循环最小语义模型：保存窗口类、窗口对象、控件 ID 与定时器，
        # 由 GetMessage/PeekMessage 合成少量消息（WM_CREATE/WM_TIMER/WM_COMMAND）
        # 并驱动真实 WndProc/对话框过程执行，覆盖 GUI 壳/安装器/远控样本的
        # “界面触发后再落盘/执行”路径，而不是让消息循环直接返回 0 退出。
        self._win_classes: dict[str, int] = {}
        self._win_atoms: dict[int, str] = {}
        self._win_atom_next = 0xC100
        self._windows: dict[int, dict[str, Any]] = {}
        self._win_next_hwnd = 0x7001
        self._win_queue: list[tuple[int, int, int, int]] = []
        self._win_timers: list[tuple[int, int]] = []
        self._win_timer_next = 1
        self._win_auto_filled = False
        self._win_auto_sent = 0
        self._win_dispatch_count = 0
        self._win_quit = False
        self._win_active = 0
        # 真实 Windows 交互桌面始终存在资源管理器外壳窗口；缺少 Shell_TrayWnd/Progman
        # 会让样本的“是否在真实桌面运行”检查直接判失败并提前退出。
        self._shell_hwnd = 0x3010
        self._windows[0x3010] = {
            "class": "Shell_TrayWnd", "proc": 0, "text": "", "style": 0,
            "parent": 0, "id": 0, "children": [], "attrs": {}, "system": True,
        }
        self._windows[0x3011] = {
            "class": "Progman", "proc": 0, "text": "Program Manager", "style": 0,
            "parent": 0, "id": 0, "children": [], "attrs": {}, "system": True,
        }
        self._child_depth = 0
        self._child_ran = 0
        self._last_error = 0
        self._resources: dict[tuple[Any, Any], tuple[int, int]] = {}
        self._resources_loaded = False
        self._resource_tokens: dict[int, tuple[int, int]] = {}
        self._resource_next = 0x50000
        self._unmodeled: dict[str, int] = {}
        self._env_pages: list[tuple[int, int]] = []
        self._teb_base = 0
        self._fs_uses_teb_base = False
        self._kuser_mapped = False
        self._peb_base = 0
        self._ldr_base = 0
        self._env_extra_base = 0
        self._ldr_pool_base = 0
        self._seh_initial_record = 0
        self._fake_kernel32_base = 0
        self._fake_kernel32_size = 0
        self._fake_kernel32_thunks: dict[str, int] = {}
        self._fake_kernel32_thunk_next = 0
        self._fake_module_ranges: list[tuple[int, int]] = []
        # PEB Ldr 中已挂载的假模块列表（按加载顺序）；LoadLibrary 新建假模块后
        # 必须重建链表，否则样本自己遍历 PEB 按 Hash 解析导出时找不到新模块。
        self._ldr_modules: list[tuple[int, int, str]] = []
        # 数据导入符号（_acmdln / __argv 等导出变量）对应的模拟数据单元
        self._data_import_cells: dict[str, int] = {}
        # x86 SEH 异常分发（fs:[0] 链）与零页探测（非 fs: 前缀访问触发访问违例）
        self._seh_frames: list[dict[str, Any]] = []
        self._seh_stub = 0
        self._seh_dispatches = 0
        self._lo_fault: dict[str, Any] | None = None
        self._cleanup_cache: dict[int, int] = {}
        self._seh_last_fault: tuple[int, int] | None = None
        self._seh_repeat = 0
        self._seh_last_fault_insns = 0
        self._seh_last_fault_api = 0
        # x86 调试寄存器（DR0-DR3/DR6/DR7）：SEH 处理器可通过 CONTEXT 设置硬件执行断点，
        # 之后取指命中对应地址时触发 STATUS_SINGLE_STEP。unicorn 不实现 DR 断点，这里用
        # 逐地址代码钩子补上（仅当样本主动启用 DR 断点时才会挂钩子）。
        self._dr_regs: list[int] = [0, 0, 0, 0]
        self._dr6 = 0xFFFF0FF0
        self._dr7 = 0x400
        self._hw_bp_active: dict[int, int] = {}
        self._hw_bp_hooks: list[Any] = []
        self._hw_bp_pending: int | None = None
        self._x87_page = 0
        self._x87_pending: tuple[Any, ...] | None = None
        self._x87_patched: set[int] = set()
        self._x87_native_next = 0
        self._fake_heap = 0x500000
        self._module_bases: set[int] = set()
        self._insns_lower_bound = False
        self._events: list[dict[str, Any]] = []
        # 真正反映样本业务行为的累计事件数（排除线程返回/隔离、解析、同步、sleep
        # 等调度噪声），用于判断后台运行时线程是否“空转”，避免被嵌套线程的
        # ThreadFault 事件干扰。
        self._business_events = 0
        self._trace: list[tuple[str, tuple[int, ...], int]] = []
        # API 热路径缓存：名字→(参数个数, x86 宽参数元组, 绑定桩方法, 是否 cdecl, 栈清理字节)
        self._api_meta_cache: dict[str, tuple[Any, tuple[int, ...], Any, bool, int]] = {}
        # 名字→0 普通 API / 1 ThunRTMain / 2 VB 运行时辅助（避免每次调用都做字符串扫描）
        self._special_api_kind: dict[str, int] = {}
        self._notes: list[str] = []
        # CRT 初始化回调重入（_initterm/_initterm_e）：栈顶放重入桩地址，回调 ret 后
        # 回到重入桩，由它派发下一个初始化函数；全部跑完再回到原始返回地址。
        self._reentry_stack: list[dict[str, Any]] = []
        # 异步 CreateThread 队列：真实 Windows 中 CreateThread 立即返回，新线程可并发
        # 运行。同步直接进入入口会让 Go runtime 等场景在调用方尚未初始化完参数时
        # 提前执行新线程（如 startm 尚未写 mp.nextp）。先返回句柄，在调用方进入
        # wait/yield/SetEvent/Exit 等同步点或进程退出前再调度执行。
        self._pending_threads: list[tuple[int, int]] = []
        # 同步执行 CreateThread 入口的嵌套深度（单线程行为模拟；最多嵌套 2 层）。
        self._thread_depth = 0
        self._reentry_started = False
        self._reentry_stub = 0
        # 原子表（AddAtomA/GetAtomNameA）与 __getmainargs 的持久参数区
        self._atoms: dict[int, str] = {}
        self._atom_next = 0xC000
        self._main_args: dict[str, Any] = {}

    # ------------------------------------------------------------ 入口

    def run(self) -> EmulationResult:
        """执行模拟；任何失败都转成带原因的 :class:`EmulationResult`。"""
        try:
            self._load_pe()
        except _EmuError as exc:
            return self._bail(str(exc))
        except Exception as exc:  # pefile 对畸形 PE 会抛各种异常
            return self._bail(f"pe_parse_failed:{type(exc).__name__}:{exc}")
        if self.arch not in SUPPORTED_MACHINES.values():
            return self._bail(f"unsupported_arch:{self.arch or 'unknown'}")

        try:
            self._setup_unicorn()
        except _EmuError as exc:
            return self._bail(str(exc))
        except Exception as exc:
            return self._bail(f"map_failed:{type(exc).__name__}:{exc}")

        self.result.ok = True
        self.result.arch = self.arch
        self.result.image_base = self.image_base
        self.result.entry = self.entry
        try:
            self._patch_imports()
            self._install_hooks()
            self._execute()
        except _EmuError as exc:
            self._finish(reason=str(exc))
            return self.result
        except Exception as exc:  # 模拟器自身的意外
            self._stop_reason = f"emulator_error:{type(exc).__name__}"
            self.result.error = f"{type(exc).__name__}: {exc}"
        self._finish(reason=self._stop_reason or "unknown")
        return self.result

    # ------------------------------------------------------------ PE 装载

    def _load_pe(self) -> None:
        if len(self.data) < 0x40 or self.data[:2] != b"MZ":
            raise _EmuError("not_pe:缺少 MZ 头")
        try:
            # 不整表解析：pefile 仅用于头部/节表（快），导入表/导出表改由
            # 下方轻量原始 PE 解析器处理，避免大型 DLL 的 pefile 目录解析耗时。
            # 导出表/资源目录仍保持懒解析语义。
            self.pe = pefile.PE(data=self.data, fast_load=True)
        except pefile.PEFormatError as exc:
            raise _EmuError(f"pe_parse_failed:{exc}") from exc
        header = self.pe.FILE_HEADER
        machine = int(header.Machine)
        self.arch = SUPPORTED_MACHINES.get(machine, f"machine_0x{machine:x}")
        if self.arch not in SUPPORTED_MACHINES.values():
            raise _EmuError(f"unsupported_arch:{self.arch}")
        self.is64 = machine == MACHINE_X64
        opt = self.pe.OPTIONAL_HEADER
        orig_image_base = int(opt.ImageBase)
        self._orig_image_base = orig_image_base
        self.image_base = orig_image_base
        self.image_size = int(opt.SizeOfImage)
        self.entry_rva = int(opt.AddressOfEntryPoint)
        if self.image_size <= 0 or self.image_size > IMAGE_MAP_LIMIT:
            raise _EmuError(f"image_too_large:{self.image_size}")
        if self.entry_rva == 0 or self.entry_rva >= self.image_size:
            raise _EmuError(f"entry_out_of_range:0x{self.entry_rva:x}")

        # ImageBase 非页对齐 / 为 0 时，整镜像平移到一个安全页对齐地址。
        map_base = orig_image_base & ~(PAGE - 1)
        if map_base < 0x10000:
            map_base = 0x10000000
        if map_base != orig_image_base:
            self._notes.append(
                f"ImageBase 0x{orig_image_base:x} 非页对齐或过小，镜像映射到 0x{map_base:x}"
                "（绝对地址引用会失真）"
            )
        self.image_base = map_base
        self._reloc_delta = self.image_base - orig_image_base
        self.entry = self.image_base + self.entry_rva
        if self._entry_override:
            # 入口重定向（如 VB6 原生事件过程）：按镜像平移量同步重定位。
            self.entry = self._entry_override + (self.image_base - orig_image_base)
            self.entry_rva = self.entry - self.image_base
            if self.entry_rva <= 0 or self.entry_rva >= self.image_size:
                raise _EmuError(f"entry_override_out_of_range:0x{self.entry_rva:x}")

        self._sections = []
        for section in self.pe.sections:
            name = section.Name.rstrip(b"\x00").decode("latin1", "replace")
            self._sections.append(
                {
                    "name": name,
                    "va": int(section.VirtualAddress),
                    "vsize": int(section.Misc_VirtualSize),
                    "raw_ptr": int(section.PointerToRawData),
                    "raw_size": int(section.SizeOfRawData),
                    "chars": int(section.Characteristics),
                    "writable": bool(int(section.Characteristics) & 0x80000000),
                }
            )
        dirs: list[tuple[int, int]] = []
        try:
            data_dirs = getattr(opt, "DATA_DIRECTORY", []) or []
            for index in range(min(16, len(data_dirs))):
                entry = data_dirs[index]
                dirs.append((int(entry.VirtualAddress), int(entry.Size)))
        except Exception:
            dirs = []
        while len(dirs) < 16:
            dirs.append((0, 0))
        self._size_of_headers = int(getattr(opt, "SizeOfHeaders", 0) or 0)
        self._export_dir = dirs[0]
        self._tls_dir = dirs[9]
        parser_layout = _pe_layout_from_data(self.data)
        if parser_layout is not None:
            # 使用与 pefile 一致的原始布局供轻量导入/导出解析器使用；
            # 含 SectionAlignment/FileAlignment 以复刻畸形节区调整语义。
            layout = parser_layout
        else:
            layout = {
                "sections": self._sections,
                "size_of_headers": self._size_of_headers,
                "section_alignment": int(getattr(opt, "SectionAlignment", 0) or 0x1000),
                "file_alignment": int(getattr(opt, "FileAlignment", 0) or 0x200),
                "orig_image_base": orig_image_base,
                "dirs": dirs,
                "magic": 0x20B if self.is64 else 0x10B,
            }
        self._parser_layout = layout
        try:
            self._imports = _parse_pe_imports_fast(self.data, layout)
        except Exception:
            # 畸形导入目录不应阻断模拟：回退 pefile，保持与旧实现一致的容错。
            try:
                self._imports = _parse_pe_imports_pefile(self.pe, orig_image_base)
            except Exception:
                self._imports = []
        # 残缺镜像识别：节区原始数据越过文件末尾，且导入表也不可用（被截断或
        # 被抹掉）。正常加载器只会把缺失部分读成 0，这类镜像上的执行异常应归为
        # truncated_image，而不是当成模拟器在有效样本上崩溃。
        truncated_missing = 0
        for section in self._sections:
            raw_size = section["raw_size"]
            if raw_size <= 0:
                continue
            end = section["raw_ptr"] + raw_size
            if end > len(self.data):
                truncated_missing += end - max(len(self.data), section["raw_ptr"])
        has_imports = bool(self._imports)
        self._truncated_missing = truncated_missing
        self._image_truncated = truncated_missing > 0 and not has_imports
        self.result.notes.extend(self._notes)

    @staticmethod
    def _norm_resource_key(value: Any) -> Any:
        if isinstance(value, str):
            return value.casefold()
        if isinstance(value, (bytes, bytearray)):
            try:
                return bytes(value).decode("utf-8", "replace").casefold()
            except Exception:
                return value
        return value

    def _parse_resources(self) -> None:
        """把资源目录摊平成 (type, name) → (RVA, size)，供 FindResource 桩用。

        资源目录延迟到首次 FindResource 时解析：绝大多数样本/系统 DLL 在
        模拟窗口内从不访问资源，没必要每次装载都遍历资源树。
        字符串资源名在 Windows 上大小写不敏感，统一 casefold 存储/查询。
        """
        if self._resources_loaded:
            return
        self._resources_loaded = True
        try:
            if not hasattr(self.pe, "DIRECTORY_ENTRY_RESOURCE") and self.pe is not None:
                self.pe.parse_data_directories(
                    directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
                )
            root = self.pe.DIRECTORY_ENTRY_RESOURCE
        except Exception:
            return

        def entry_key(entry: Any) -> Any:
            raw_name = getattr(entry, "name", None)
            if raw_name:
                if hasattr(raw_name, "string"):
                    raw = getattr(raw_name, "string", None)
                    if isinstance(raw, (bytes, bytearray)):
                        raw = bytes(raw).decode("utf-8", "replace")
                    elif raw is not None:
                        raw = str(raw)
                    else:
                        raw = str(raw_name)
                    return self._norm_resource_key(raw)
                if hasattr(raw_name, "decode"):
                    try:
                        return self._norm_resource_key(raw_name.decode("utf-8", "replace"))
                    except Exception:
                        pass
                return self._norm_resource_key(str(raw_name))
            ident = getattr(entry, "id", None)
            if ident is None:
                ident = getattr(getattr(entry, "struct", None), "Id", 0)
            return ident

        def walk(entries, depth: int = 0, path: tuple[Any, ...] = ()) -> None:
            for entry in entries:
                if depth >= 3:
                    return
                key = entry_key(entry)
                data = getattr(entry, "data", None)
                if data is not None and len(path) >= 2:
                    try:
                        self._resources[(path[0], path[1])] = (
                            int(data.struct.OffsetToData),
                            int(data.struct.Size),
                        )
                    except Exception:
                        pass
                    continue
                directory = getattr(entry, "directory", None)
                if directory is not None:
                    walk(directory.entries, depth + 1, path + (key,))

        try:
            walk(root.entries)
        except Exception:
            self._resources = {}

    # ------------------------------------------------------------ unicorn 初始化

    def _pick_base(self, start: int, size: int, avoid: list[tuple[int, int]]) -> int:
        base = start
        while any(base < end and base + size > begin for begin, end in avoid):
            base += 0x01000000
        return base

    def _setup_unicorn(self) -> None:
        mode = UC_MODE_64 if self.is64 else UC_MODE_32
        uc = Uc(UC_ARCH_X86, mode)
        self._uc = uc
        # 热路径寄存器/小内存直读缓冲：绕过 unicorn Python 包装层的
        # _select_reg_class/create_string_buffer，每次 API 调用可省数微秒。
        self._reg_cell = ctypes.c_uint64(0)
        self._reg_ref = ctypes.byref(self._reg_cell)
        self._reg_read_raw = uc._do_reg_read
        self._reg_write_raw = uc._do_reg_write
        self._mem_buf = ctypes.create_string_buffer(4096)
        self._mem_mv = memoryview(self._mem_buf).cast("B")
        self._uc_handle = uc._uch
        self._mem_read_raw = _uclib.uc_mem_read
        self._fs_prefix_cache: dict[int, bool] = {}
        image_end = self.image_base + self.image_size
        avoid: list[tuple[int, int]] = [(self.image_base, image_end)]

        stack_base = self._pick_base(STACK_BASE, STACK_SIZE, avoid)
        avoid.append((stack_base, stack_base + STACK_SIZE))
        hook_base = self._pick_base(stack_base + STACK_SIZE, HOOK_SIZE, avoid)
        avoid.append((hook_base, hook_base + HOOK_SIZE))
        heap_base = self._pick_base(HEAP_BASE, HEAP_ARENA_SIZE, avoid)
        avoid.append((heap_base, heap_base + HEAP_ARENA_SIZE))
        fake_base = self._pick_base(FAKE_HANDLE_BASE, 0x100000, avoid)

        self._stack_base = stack_base
        self._hook_base = hook_base
        self._sentinel = hook_base + HOOK_SENTINEL_OFFSET
        self._heap_base = heap_base
        self._heap_next = heap_base
        self._heap_mapped_end = heap_base
        self._heap_chunks = []
        self._heap_conflicts = []
        self._heap_conflict_max = 0
        self._alloc_total = 0
        self._fake_handle_base = fake_base

        size = (self.image_size + PAGE - 1) & ~(PAGE - 1)
        uc.mem_map(self.image_base, size, UC_PROT_ALL)

        # 头部 + 节区原始数据（内存镜像口径：缺失部分保持 0）
        header_len = min(int(self.pe.OPTIONAL_HEADER.SizeOfHeaders), len(self.data), self.image_size)
        uc.mem_write(self.image_base, self.data[:header_len])
        # 节区按真实加载器的对齐口径落盘（与 pefile 的 *_adj 一致）：
        # 文件偏移向下取到 512 字节扇区、VA 向下取到页；畸形/加壳样本常把
        # PointerToRawData 指进 PE 头（如 0x10），不对齐就会把入口字节铺错。
        section_align = int(getattr(self.pe.OPTIONAL_HEADER, "SectionAlignment", 0) or 0)
        for section in self._sections:
            raw_ptr = section["raw_ptr"]
            raw_size = section["raw_size"]
            va = section["va"]
            if raw_size <= 0 or raw_ptr >= len(self.data):
                continue
            if section_align and section_align < PAGE:
                va_adj = va
                raw_adj = raw_ptr if raw_ptr == va else raw_ptr & ~0x1FF
            else:
                va_adj = va & ~(PAGE - 1)
                raw_adj = raw_ptr & ~0x1FF
            src = raw_adj + (va - va_adj)
            if src < 0 or src >= len(self.data):
                continue
            chunk = self.data[src : min(len(self.data), src + raw_size)]
            target = self.image_base + va
            room = self.image_base + self.image_size - target
            if room <= 0:
                continue
            chunk = chunk[:room]
            if chunk:
                uc.mem_write(target, chunk)

        uc.mem_map(stack_base, STACK_SIZE, UC_PROT_ALL)
        uc.mem_map(hook_base, HOOK_SIZE, UC_PROT_ALL)
        # 每个 16 字节桩槽写 UD2（非法指令），由 UC_HOOK_INSN_INVALID 零开销拦截；
        # 不再给整页挂 UC_HOOK_CODE/逐条回调，避免 Unicorn TCG 全局变慢。
        _stub_slot = b"\x0f\x0b" + b"\x90" * (HOOK_STRIDE - 2)
        uc.mem_write(
            hook_base,
            _stub_slot * ((HOOK_SIZE // HOOK_STRIDE) - 1) + b"\xc3" * HOOK_STRIDE,
        )

        # 最小 TEB/PEB：很多 DLL 的 DllMain 第一件事就是读 fs:[0x30] / gs:[0x60]。
        # unicorn 2.1.4 的 FS_BASE/GS_BASE 实际不参与地址计算（写入成功但取指/取数
        # 仍按线性地址），所以把 TEB 放在 0 页：段前缀访问自然落到 0+offset。
        self._setup_fake_process_env(uc, stack_base)
        if self.fake_system:
            self._setup_fake_system_modules(uc)
        self._entry_return_tramp = self._install_entry_return_trampoline(uc)
        if not self.is64:
            self._setup_vb_frames()
        self._tls_callbacks = self._parse_tls_callbacks()
        self._tls_callback_index = 0
        self._tls_return_stub = 0
        if self._tls_callbacks:
            try:
                self._tls_return_stub = self._stub_for("__tls_return__")
            except Exception:
                self._tls_return_stub = 0
        if self._tls_callbacks and self._tls_return_stub:
            self._notes.append(
                f"PE TLS 回调×{len(self._tls_callbacks)}：按 Windows 加载器顺序在入口前模拟"
            )
            self._setup_tls_callback(uc, 0)
        else:
            self._enter_program(uc)

    def _parse_tls_callbacks(self) -> list[int]:
        """解析 PE TLS 目录中的 TLS 回调数组（Windows 加载器在入口前逐个调用）。"""
        if not self._tls_dir or not self._tls_dir[0] or self._tls_dir[1] < 24:
            return []
        try:
            rva = int(self._tls_dir[0])
            if self.is64:
                raw = self._read(self.image_base + rva, 40)
                if not raw or len(raw) < 32:
                    return []
                cb_va = int.from_bytes(raw[24:32], "little")
            else:
                raw = self._read(self.image_base + rva, 24)
                if not raw or len(raw) < 16:
                    return []
                cb_va = int.from_bytes(raw[12:16], "little")
            if not cb_va:
                return []
            orig_base = int(self._orig_image_base or 0)
            if orig_base and orig_base <= cb_va < orig_base + self.image_size:
                arr = cb_va - orig_base + self.image_base
            elif self.image_base <= cb_va < self.image_base + self.image_size:
                arr = cb_va
            else:
                return []
            ptr = 8 if self.is64 else 4
            out: list[int] = []
            for index in range(8):
                raw_ptr = self._read(arr + index * ptr, ptr)
                if not raw_ptr or len(raw_ptr) < ptr:
                    break
                fn = int.from_bytes(raw_ptr, "little")
                if not fn:
                    break
                if orig_base and orig_base <= fn < orig_base + self.image_size:
                    fn = fn - orig_base + self.image_base
                if self.image_base <= fn < self.image_base + self.image_size and fn not in out:
                    out.append(fn)
            return out
        except Exception:
            return []

    def _setup_tls_callback(self, uc: Uc, index: int) -> None:
        self._tls_callback_index = index
        target = self._tls_callbacks[index]
        ret_addr = self._tls_return_stub
        args = [self.image_base, 1, 0]  # (DllHandle, DLL_PROCESS_ATTACH, NULL)
        self._setup_call_frame(uc, target, args, ret_addr)

    def _on_tls_return(self, uc: Uc) -> None:
        """TLS 回调返回：继续下一个回调，全部完成后进入 PE 入口。"""
        index = int(getattr(self, "_tls_callback_index", 0)) + 1
        if index < len(getattr(self, "_tls_callbacks", []) or []):
            self._setup_tls_callback(uc, index)
        else:
            self._enter_program(uc)

    def _setup_call_frame(
        self,
        uc: Uc,
        target: int,
        args: list[int],
        ret_addr: int,
    ) -> None:
        ptr = 8 if self.is64 else 4
        top = self._stack_base + STACK_SIZE - 0x100
        if self.is64:
            sp = top - max(0x28, 0x20 + ptr)
            sp &= ~0xF
            self._write_raw(uc, sp, ret_addr.to_bytes(ptr, "little"))
            self._write_raw(uc, sp + 8, b"\x00" * 0x38)
            self._fill_entry_stack_slack(uc, sp - 0x200, 0x200, ptr)
            regs = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)
            vals = (list(args) + [0, 0, 0, 0])[:4]
            for reg, value in zip(regs, vals):
                uc.reg_write(reg, int(value) & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_X86_REG_RSP, sp)
            uc.reg_write(UC_X86_REG_RIP, target)
        else:
            sp = top - 4 * (len(args) + 1)
            for index, value in enumerate(args):
                self._write_raw(uc, sp + 4 * (index + 1), (int(value) & 0xFFFFFFFF).to_bytes(4, "little"))
            self._write_raw(uc, sp, ret_addr.to_bytes(4, "little"))
            self._write_raw(uc, sp + 4 * (len(args) + 1), b"\x00" * 32)
            self._fill_entry_stack_slack(uc, sp - 0x200, 0x200, 4)
            frame = sp + 0x80
            self._write_raw(uc, frame - 0x20, b"\x00" * 0x20)
            self._write_raw(uc, frame, (0).to_bytes(4, "little") + ret_addr.to_bytes(4, "little"))
            uc.reg_write(UC_X86_REG_ESP, sp)
            uc.reg_write(UC_X86_REG_EIP, target)
            uc.reg_write(UC_X86_REG_EBP, frame)

    def _enter_program(self, uc: Uc) -> None:
        # 入口调用：栈顶放“指向假 kernel32 内跳板”的返回地址（跳回哨兵）；
        # 壳会读取 [esp]/[esp+..] 或下方栈残留，把返回值对齐 64KB 后向下扫 MZ 定位
        # 系统模块。全部填零/填 hook 页地址会让它们直接访问未映射页崩溃。
        # DLL 额外压 DllMain 参数。
        ptr = 8 if self.is64 else 4
        is_dll = bool(int(self.pe.FILE_HEADER.Characteristics) & 0x2000)
        top = self._stack_base + STACK_SIZE - 0x100
        ret_addr = self._entry_return_tramp or self._sentinel
        if self.is64:
            sp = top - max(0x28, 0x20 + ptr)
            sp &= ~0xF
            self._write_raw(uc, sp, ret_addr.to_bytes(ptr, "little"))
            # 32 字节影子空间 + 入口第 5 参数区域清零
            self._write_raw(uc, sp + 8, b"\x00" * 0x38)
            self._fill_entry_stack_slack(uc, sp - 0x200, 0x200, ptr)
            if is_dll:
                uc.reg_write(UC_X86_REG_RCX, self.image_base)
                uc.reg_write(UC_X86_REG_RDX, 1)  # DLL_PROCESS_ATTACH
                uc.reg_write(UC_X86_REG_R8, 0)
                uc.reg_write(UC_X86_REG_R9, 0)
            uc.reg_write(UC_X86_REG_RSP, sp)
            uc.reg_write(UC_X86_REG_RIP, self.entry)
        else:
            if is_dll:
                args = [self.image_base, 1, 0]  # DllMain(hinst, DLL_PROCESS_ATTACH, 0)
            elif self._entry_fake_this:
                # VB6 原生事件过程：首参是隐藏的 this 对象指针；由 _setup_vb_frames 构造
                # 带假 vtable 的对象，让方法里的 AddRef/属性访问不会解引用零页。
                dummy = self._vb_fake_dummy
                args = [self._vb_fake_this, dummy, dummy, dummy]
            else:
                args = []
            if args:
                sp = top - 4 * (len(args) + 1)
                for index, value in enumerate(args):
                    self._write_raw(uc, sp + 4 * (index + 1), (value & 0xFFFFFFFF).to_bytes(4, "little"))
                self._write_raw(uc, sp, ret_addr.to_bytes(4, "little"))
                # 上方保留一点可读零区，供多参数 stdcall/隐藏上下文参数读取
                self._write_raw(uc, sp + 4 * (len(args) + 1), b"\x00" * 32)
            else:
                sp = top - 4
                self._write_raw(uc, sp, ret_addr.to_bytes(4, "little"))
            self._fill_entry_stack_slack(uc, sp - 0x200, 0x200, 4)
            # 真实 Windows 入口由 BaseProcessStart 调用，EBP 指向调用者栈帧而不是等于 ESP。
            # 一些 /hotpatch 或优化过的入口会直接 call 到省略 prologue 的 helper（依赖调用者
            # 的 EBP 帧）；若 EBP==ESP，helper 写 [ebp-4] 会踩掉刚压入的返回地址。
            frame = sp + 0x80
            self._write_raw(uc, frame - 0x20, b"\x00" * 0x20)
            self._write_raw(uc, frame, (0).to_bytes(4, "little") + ret_addr.to_bytes(4, "little"))
            uc.reg_write(UC_X86_REG_ESP, sp)
            uc.reg_write(UC_X86_REG_EIP, self.entry)
            uc.reg_write(UC_X86_REG_EBP, frame)

    def _setup_vb_frames(self) -> None:
        """布置假 VB6 对象/vtable 与原生方法返回桩（x86）。"""
        uc = self._uc
        if uc is None or self.is64:
            return
        obj = self._fake_heap + 0x80
        vtable = self._fake_heap + 0x200
        dummy = self._fake_heap + 0xC00
        try:
            stub = self._stub_for("__vb_object_method__")
            # obj 是 VB6 模块/窗体对象实例：字段（模块级变量、控件引用）按偏移存放在
            # obj+off；保留 0x180 字节字段区，随后才是 vtable。旧实现只清零 0x40 字节，
            # 较高的模块字段读到垃圾/零且 P-Code 的 MemLdSt/MemStSt 也未落到这里。
            self._write_raw(uc, obj, b"\x00" * 0x180)
            self._write_raw(uc, obj, vtable.to_bytes(4, "little"))
            # COM vtable 可能有较大的方法槽偏移（实测有 +0x330），按 512 槽铺满。
            self._write_raw(uc, vtable, stub.to_bytes(4, "little") * 512)
            self._write_raw(uc, dummy, b"\x00" * 0x300)
            self._vb_method_return_stub = self._stub_for("__vb_method_return__")
        except Exception:
            pass
        self._vb_fake_this = obj
        self._vb_fake_dummy = dummy

    def _vb_map_va(self, va: int) -> int:
        """把 VB6 元数据中的原 ImageBase VA 映射到当前（可能平移过的）镜像地址。"""
        if not va:
            return 0
        lo = self.image_base
        hi = self.image_base + self.image_size
        cand = va + self._reloc_delta
        if lo <= cand < hi:
            return cand
        if lo <= va < hi:
            return va
        rva = va - self._orig_image_base if self._orig_image_base else va
        cand = self.image_base + rva
        if lo <= cand < hi:
            return cand
        return 0

    def _vb_read_u32_va(self, va: int) -> int:
        addr = self._vb_map_va(va)
        if not addr:
            return 0
        raw = self._read(addr, 4)
        return int.from_bytes(raw, "little") if raw and len(raw) >= 4 else 0

    def _vb_read_name_va(self, va: int) -> str:
        addr = self._vb_map_va(va)
        if not addr:
            return ""
        try:
            bstr = self._vb_read_bstr(addr, 128)
            if bstr:
                return bstr[:80]
        except Exception:
            pass
        raw = self._read(addr, 80)
        if not raw:
            return ""
        cut = raw.find(b"\x00")
        if cut >= 0:
            raw = raw[:cut]
        if not raw:
            return ""
        try:
            text = raw.decode("latin1")
        except Exception:
            return ""
        if all(32 <= ord(c) < 127 for c in text):
            return text[:80]
        return ""

    def _parse_vb6_methods(self, vbheader_va: int) -> list[dict[str, Any]]:
        """解析 VB6 VBHeader → ProjectInfo/ObjectTable/OptionalObjectInfo 原生方法表。"""
        methods: list[dict[str, Any]] = []
        seen: set[int] = set()
        vbh_addr = self._vb_map_va(vbheader_va)
        if not vbh_addr:
            return methods
        vbh = self._read(vbh_addr, 0x34)
        if not vbh or len(vbh) < 0x34:
            return methods
        if vbh[:4] not in (b"VB5!", b"VB6!"):
            # 部分加壳/改写样本破坏了 VBHeader 魔数，但 ProjectInfo/ObjectTable
            # 仍完整；若 ProjectInfo 指针落在当前镜像内则继续按真实 VB6 结构解析，
            # 结构校验失败时会自然返回空列表，不影响普通 PE。
            proj_probe = int.from_bytes(vbh[0x30:0x34], "little")
            if not (self.image_base <= proj_probe < self.image_base + self.image_size):
                return methods
        inserted_next = [0]

        def add_method(orig_va: int, name: str = "") -> None:
            orig_va &= 0xFFFFFFFF
            mapped = self._vb_map_va(orig_va)
            if not mapped or mapped in seen:
                return
            rva = mapped - self.image_base
            if rva <= 0 or rva >= self.image_size:
                return
            seen.add(mapped)
            methods.insert(
                inserted_next[0],
                {"va": orig_va, "mapped": mapped, "name": name or f"method_{len(methods)}"},
            )
            inserted_next[0] += 1

        submain = int.from_bytes(vbh[0x2C:0x30], "little")
        pcode_found: list[dict[str, Any]] = []
        pcode_by_q: dict[int, dict[str, Any]] = {}

        def add_pcode(q: int, obj_info: int, const_pool: int, max_const: int, name: str) -> None:
            q &= 0xFFFFFFFF
            if q in pcode_by_q:
                item = pcode_by_q[q]
                if name == "SubMain" or (name and str(item.get("name") or "").startswith("pcode_")):
                    item["name"] = name
                # SubMain 在扫描对象表前先由 VBHeader 发现，当时还不知道所属对象；
                # 这里必须用真实对象补齐常量池/对象信息，否则 P-Code 池索引会错位到
                # 其他对象的导入描述符，产生大量无意义的随机 API 调用。
                if obj_info and not item.get("const_pool_va"):
                    item["obj_info_va"] = obj_info
                    item["const_pool_va"] = const_pool
                    item["max_const"] = max_const
                return
            q_addr = self._vb_map_va(q)
            if not q_addr:
                return
            qraw = self._read(q_addr, 12)
            if len(qraw) < 10 or int.from_bytes(qraw[:4], "little") not in (obj_info, self._vb_map_va(obj_info)):
                return
            psize = int.from_bytes(qraw[8:10], "little")
            if psize <= 0 or psize > 0x10000:
                return
            start_orig = (q - psize) & 0xFFFFFFFF
            start_addr = self._vb_map_va(start_orig)
            if not start_addr or start_addr < self.image_base or start_addr >= self.image_base + self.image_size:
                return
            item = {
                "kind": "pcode",
                "va": start_orig,
                "mapped": start_addr,
                "end_va": q,
                "end_mapped": q_addr,
                "obj_info_va": obj_info,
                "const_pool_va": const_pool,
                "max_const": max_const,
                "name": name or f"pcode_{len(pcode_by_q)}",
            }
            pcode_by_q[q] = item
            pcode_found.append(item)

        def pcode_from_thunk(thunk_orig: int) -> int:
            addr = self._vb_map_va(thunk_orig)
            if not addr:
                return 0
            raw = self._read(addr, 12)
            if len(raw) >= 12 and raw[0] == 0xBA and raw[5] == 0xB9 and raw[10:12] == b"\xff\xe1":
                return int.from_bytes(raw[1:5], "little")
            return 0

        def add_vb_entry(orig_va: int, name: str) -> None:
            q = pcode_from_thunk(orig_va) if orig_va else 0
            if q:
                q_addr = self._vb_map_va(q)
                qraw = self._read(q_addr, 12) if q_addr else b""
                if len(qraw) >= 10:
                    psize = int.from_bytes(qraw[8:10], "little")
                    start_orig = (q - psize) & 0xFFFFFFFF
                    start_addr = self._vb_map_va(start_orig)
                    if psize and start_addr and start_addr >= self.image_base and start_addr < self.image_base + self.image_size:
                        item = {
                            "kind": "pcode",
                            "va": start_orig,
                            "mapped": start_addr,
                            "end_va": q,
                            "end_mapped": q_addr,
                            "obj_info_va": 0,
                            "const_pool_va": 0,
                            "max_const": 0,
                            "name": name or "SubMain",
                        }
                        if q not in pcode_by_q:
                            pcode_by_q[q] = item
                            pcode_found.append(item)
                        else:
                            pcode_by_q[q]["name"] = name or pcode_by_q[q].get("name") or "SubMain"
                        return
            add_method(orig_va, name)

        if submain:
            add_vb_entry(submain, "SubMain")
        project = int.from_bytes(vbh[0x30:0x34], "little")
        project_addr = self._vb_map_va(project)
        if not project_addr:
            return methods
        pinfo = self._read(project_addr, 8)
        if not pinfo or len(pinfo) < 8:
            return methods
        object_table_va = int.from_bytes(pinfo[4:8], "little")
        ot_addr = self._vb_map_va(object_table_va)
        if not ot_addr:
            return methods
        ot = self._read(ot_addr, 0x34)
        if not ot or len(ot) < 0x34:
            return methods
        obj_count = int.from_bytes(ot[0x2A:0x2C], "little")
        obj_count = max(0, min(obj_count, 256))
        desc_base = int.from_bytes(ot[0x30:0x34], "little")
        for obj_i in range(obj_count):
            desc_va = desc_base + obj_i * 0x30
            desc_addr = self._vb_map_va(desc_va)
            if not desc_addr:
                break
            desc = self._read(desc_addr, 0x30)
            if not desc or len(desc) < 0x30:
                break
            obj_info_va = int.from_bytes(desc[0:4], "little")
            method_count = int.from_bytes(desc[0x1C:0x1E], "little")
            names_va = int.from_bytes(desc[0x20:0x24], "little")
            f_obj_type = int.from_bytes(desc[0x28:0x2C], "little")
            names: list[str] = []
            if method_count and names_va:
                for name_i in range(min(method_count, 64)):
                    ptr = self._vb_read_u32_va(names_va + name_i * 4)
                    names.append(self._vb_read_name_va(ptr) if ptr else "")
            if f_obj_type & 1 and obj_info_va and method_count:
                opt_va = obj_info_va + 0x38
                opt_addr = self._vb_map_va(opt_va)
                if opt_addr:
                    opt = self._read(opt_addr, 0x38)
                    if opt and len(opt) >= 0x38:
                        link_count = int.from_bytes(opt[0x28:0x2A], "little")
                        link_table_va = int.from_bytes(opt[0x30:0x34], "little")
                        valid_table = bool(self._vb_map_va(link_table_va))
                        if 0 < link_count <= 64 and valid_table:
                            for link_i in range(link_count):
                                thunk_va = self._vb_read_u32_va(link_table_va + link_i * 4)
                                target_va = thunk_va
                                thunk_addr = self._vb_map_va(thunk_va)
                                if thunk_addr:
                                    code = self._read(thunk_addr, 8)
                                    if code:
                                        if code[0] == 0xE9 and len(code) >= 5:
                                            rel = int.from_bytes(code[1:5], "little", signed=True)
                                            target_va = (thunk_va + 5 + rel) & 0xFFFFFFFF
                                        elif code[0] == 0xEB and len(code) >= 2:
                                            rel = int.from_bytes(code[1:2], "little", signed=True)
                                            target_va = (thunk_va + 2 + rel) & 0xFFFFFFFF
                                        else:
                                            continue
                                    else:
                                        continue
                                else:
                                    continue
                                name = names[link_i] if link_i < len(names) else ""
                                add_method(target_va, name)
            # VB6 P-Code 对象：ObjectInfo +0x20 方法数、+0x24 方法描述符表、
            # +0x2A 常量池上限、+0x34 常量池。按 RTMI 描述符结构扫描，兼容原生对象
            # 与 p-code 对象混编；不依赖 f_obj_type 位，避免混淆布局漏解析。
            if obj_info_va:
                oi_addr = self._vb_map_va(obj_info_va)
                if oi_addr:
                    oi_raw = self._read(oi_addr, 0x40)
                    if oi_raw and len(oi_raw) >= 0x38:
                        pc_mc = int.from_bytes(oi_raw[0x20:0x22], "little")
                        pc_methods_va = int.from_bytes(oi_raw[0x24:0x28], "little")
                        pc_maxc = int.from_bytes(oi_raw[0x2A:0x2C], "little")
                        pc_cp_va = int.from_bytes(oi_raw[0x34:0x38], "little")
                        if 0 < pc_mc <= 512 and pc_methods_va and pc_cp_va and 0 < pc_maxc <= 4096:
                            scan_addr = self._vb_map_va(pc_methods_va)
                            if scan_addr:
                                scan_len = min((pc_mc + 20) * 4, 0x4000)
                                scan_raw = self._read(scan_addr, scan_len)
                                mapped_oi = self._vb_map_va(obj_info_va)
                                for k in range(0, len(scan_raw) - 3, 4):
                                    q = int.from_bytes(scan_raw[k:k + 4], "little")
                                    if not q:
                                        continue
                                    qa = self._vb_map_va(q)
                                    if not qa:
                                        continue
                                    first = self._read(qa, 4)
                                    if len(first) < 4:
                                        continue
                                    fv = int.from_bytes(first, "little")
                                    if fv not in (obj_info_va, mapped_oi):
                                        continue
                                    mi = k // 4
                                    nm = names[mi] if 0 <= mi < len(names) else ""
                                    add_pcode(q, obj_info_va, pc_cp_va, pc_maxc, nm)
        # 把 p-code 方法并入方法列表；补全只有 thunk 的 SubMain 所属对象的常量池信息
        if pcode_found:
            default_pc = pcode_found[0]
            for item in pcode_found:
                if item.get("obj_info_va"):
                    default_pc = item
                    break
            for item in pcode_found:
                if not item.get("const_pool_va"):
                    item["obj_info_va"] = default_pc.get("obj_info_va", 0)
                    item["const_pool_va"] = default_pc.get("const_pool_va", 0)
                    item["max_const"] = default_pc.get("max_const", 0)
                methods.append(item)
        # 排序：SubMain 与生命周期/关键事件优先，其余按出现顺序（保持确定性）
        priority_words = (
            "submain", "main", "form_load", "form_initialize", "form_activate",
            "class_initialize", "form_click", "command", "_click", "timer",
            "install", "start", "run", "getfiles", "encrypt", "decrypt",
            "copy", "download", "execute", "process",
        )

        def rank(item: dict[str, Any]) -> tuple[int, int]:
            name = str(item.get("name") or "").lower()
            if name == "submain":
                return (0, 0)
            for index, word in enumerate(priority_words):
                if word in name:
                    return (1, index)
            return (2, 0)

        order = {id(item): idx for idx, item in enumerate(methods)}
        methods.sort(key=lambda item: (rank(item), order[id(item)]))
        has_pcode = any(item.get("kind") == "pcode" for item in methods)
        return methods[: (72 if has_pcode else 48)]

    def _pcode_alloc_frame(self) -> int:
        """为 VB6 P-Code 解释器分配一块可复用的 64KB 局部变量/调用帧内存。"""
        uc = self._uc
        if uc is None or self.is64:
            return 0
        if not self._vb_pcode_arena:
            base = self._alloc(0x80000)
            if not base:
                return 0
            self._vb_pcode_arena = base
            self._vb_pcode_arena_used = 0
        if self._vb_pcode_arena_used + 0x10000 > 0x80000:
            self._vb_pcode_arena_used = 0
        base = self._vb_pcode_arena + self._vb_pcode_arena_used
        self._vb_pcode_arena_used += 0x10000
        try:
            uc.mem_write(base, b"\x00" * 0x10000)
        except UcError:
            pass
        return base

    def _start_next_vb_method(self) -> int:
        """把执行上下文切到下一个 VB6 原生方法或 P-Code 解释方法；无剩余返回 0。"""
        uc = self._uc
        if uc is None or self.is64:
            return 0
        while self._vb_method_index < len(self._vb_methods):
            item = self._vb_methods[self._vb_method_index]
            self._vb_method_index += 1
            if item.get("kind") == "pcode":
                if self._stop_requested:
                    return 0
                if self._vb_pcode_ops >= self._vb_pcode_max_ops:
                    self._stop_requested = True
                    self._stop_reason = "vb6_methods_done"
                    return 0
                try:
                    from .vb6_pcode import PCodeVM
                    self._vb_pcode_arena_used = 0
                    frame = self._pcode_alloc_frame()
                    if not frame:
                        continue
                    method_map = {
                        int(m.get("va") or 0): (int(m.get("mapped") or 0), int(m.get("end_mapped") or 0))
                        for m in self._vb_methods
                        if m.get("kind") == "pcode" and m.get("va") and m.get("mapped") and m.get("end_mapped")
                    }
                    start = int(item.get("mapped") or 0)
                    end = int(item.get("end_mapped") or 0)
                    meta_map = {
                        int(m.get("va") or 0): (
                            int(m.get("obj_info_va") or 0),
                            int(m.get("const_pool_va") or 0),
                            int(m.get("max_const") or 0),
                        )
                        for m in self._vb_methods
                        if m.get("kind") == "pcode" and m.get("va")
                    }
                    vm = PCodeVM(
                        self, method_map, int(item.get("obj_info_va") or 0),
                        int(item.get("const_pool_va") or 0), int(item.get("max_const") or 0),
                        start, end, frame, start, 0, meta_map,
                    )
                    # VB6 P-Code 过程的隐藏 this 位于 ebp+8（FLdPr 0800 / FLdPrThis
                    # 读取），指向窗体/模块对象字段区；不填它则模块级变量读写全部落空。
                    vm.locals[8] = self._vb_fake_this
                    vm.run()
                    self._vb_pcode_runs += 1
                    self._vb_phase = str(item.get("name") or f"pcode_{self._vb_method_index}")
                    if self._stop_requested:
                        return 0
                except Exception as exc:
                    self._vb_method_errors.append(f"pcode:{self._vb_method_index}:{type(exc).__name__}")
                continue
            target = int(item.get("mapped") or 0) or self._vb_map_va(int(item.get("va") or 0))
            if not target or not (self.image_base <= target < self.image_base + self.image_size):
                continue
            try:
                top = self._stack_base + STACK_SIZE - 0x100
                # 清零栈顶区域，避免上一个方法遗留的指针/局部变量影响下一个方法
                clear_bytes = 0x4000
                uc.mem_write(top - clear_bytes, b"\x00" * clear_bytes)
                self._seh_frames.clear()
                if self._seh_initial_record:
                    _seh_head = (self._seh_initial_record & 0xFFFFFFFF).to_bytes(4, "little")
                    uc.mem_write(0, _seh_head)
                    if self._fs_uses_teb_base and self._teb_base:
                        uc.mem_write(self._teb_base, _seh_head)
                sp = top - 4 * 5
                uc.mem_write(
                    sp,
                    (self._vb_method_return_stub & 0xFFFFFFFF).to_bytes(4, "little")
                    + (self._vb_fake_this & 0xFFFFFFFF).to_bytes(4, "little")
                    + (self._vb_fake_dummy & 0xFFFFFFFF).to_bytes(4, "little")
                    + (self._vb_fake_dummy & 0xFFFFFFFF).to_bytes(4, "little")
                    + (self._vb_fake_dummy & 0xFFFFFFFF).to_bytes(4, "little"),
                )
                uc.mem_write(sp + 20, b"\x00" * 64)
                for reg in (
                    UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
                    UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP,
                ):
                    uc.reg_write(reg, 0)
                uc.reg_write(UC_X86_REG_EAX, self._vb_fake_this & 0xFFFFFFFF)
                uc.reg_write(UC_X86_REG_EFLAGS, 0x202)
                uc.reg_write(UC_X86_REG_ESP, sp)
                uc.reg_write(UC_X86_REG_EIP, target)
            except UcError:
                continue
            self._vb_method_active = True
            self._vb_method_start_insns = self._insns
            self._vb_methods_run += 1
            self._vb_phase = str(item.get("name") or f"method_{self._vb_method_index}")
            return target
        return 0

    def _advance_past_vb_method_error(self, reason: str) -> int:
        """当前 VB6 原生方法异常/超限：记录后切到下一个方法（同一镜像继续）。"""
        if not self._vb_method_active:
            return 0
        self._vb_method_active = False
        self._vb_method_errors.append(f"{self._vb_phase}:{reason}")
        return self._start_next_vb_method()

    def _setup_pe_tls_raw(self, uc: Uc, tls_blocks: int, slot_stride: int) -> None:
        """把 PE TLS 目录的原始模板数据复制进主模块 TLS 槽。

        Windows 加载器会为每个线程分配 TLS 槽并填入 StartAddressOfRawData..End
        之间的镜像内容（例如 TLS 初始化的安全 cookie/随机种子）。若整块保持全零，
        读取 gs:[0x58] -> TLS 数组 -> 模块槽的代码会拿到 0，触发除零/校验失败等
        非真实执行路径。
        """
        try:
            tls_rva, tls_size = self._tls_dir
            if not tls_rva or tls_size <= 0:
                return
            if tls_rva >= self.image_size:
                return
            header_len = 48 if self.is64 else 24
            raw_dir = bytes(uc.mem_read(self.image_base + tls_rva, min(max(tls_size, header_len), header_len)))
            if len(raw_dir) < header_len:
                return
            if self.is64:
                start, end, index_addr, _callbacks, _zero_fill, _chars = struct.unpack("<6Q", raw_dir[:48])
            else:
                start, end, index_addr, _callbacks, _zero_fill, _chars = struct.unpack("<6I", raw_dir[:24])
            orig_base = self._orig_image_base
            image_size = self.image_size

            def va_to_rva(value: int) -> int | None:
                if value <= 0:
                    return None
                if orig_base <= value < orig_base + image_size:
                    return value - orig_base
                if value < image_size:
                    return value
                return None

            start_rva = va_to_rva(start)
            end_rva = va_to_rva(end)
            if start_rva is None or end_rva is None or end_rva <= start_rva:
                return
            index = 0
            index_rva = va_to_rva(index_addr)
            if index_rva is not None and index_rva + 4 <= image_size:
                try:
                    index = int.from_bytes(uc.mem_read(self.image_base + index_rva, 4), "little")
                except UcError:
                    index = 0
            if not (0 <= index < 16):
                index = 0
            raw_len = min(end_rva - start_rva, slot_stride, max(0, image_size - start_rva))
            if raw_len <= 0:
                return
            blob = bytes(uc.mem_read(self.image_base + start_rva, raw_len))
            uc.mem_write(tls_blocks + index * slot_stride, blob)
        except Exception:
            return

    def _setup_fake_process_env(self, uc: Uc, stack_base: int) -> None:
        """布置最小 TEB/PEB/Ldr，让 DllMain 这类代码能跑过初始化。

        这是**假环境**：ProcessParameters 是空的，模块链表是空环，堆也是假的。
        目的只是让「读 fs:[0x30] 拿 PEB」这类标准开头不直接崩溃，不是冒充
        完整 Win32 加载器。
        """
        try:
            uc.mem_map(0, PAGE, UC_PROT_ALL)
        except UcError:
            self._notes.append("0 页不可用，未布置 TEB（DLL 初始化更易崩溃）")
            return
        image_end = self.image_base + self.image_size
        avoid = [
            (self.image_base, image_end),
            (self._stack_base, self._stack_base + STACK_SIZE),
            (self._hook_base, self._hook_base + HOOK_SIZE),
            # KUSER_SHARED_DATA 固定映射在 0x7FFE0000；假 TEB/PEB 区不能覆盖它，
            # 否则 Go runtime 等直接读共享页取时间/调试标志的代码永远只读到 0。
            (0x7FFE0000, 0x7FFE0000 + PAGE),
        ]
        # 从 0x7FFC0000 起取 0x20000：正好避开 0x7FFE0000 的 KUSER_SHARED_DATA。
        # 旧值 0x7FFD0000 与之冲突后会 +0x01000000 落到 0x80FD0000（符号位=1），
        # 样本里 `mov eax, fs:[0x30]; test eax,eax; js ...` 这类写法会把 PEB
        # 指针当作负数，跳进空指针分支后崩溃（4+ 个黑样本因此漏检）。
        env_base = self._pick_base(0x7FFC0000, 0x20000, avoid)
        try:
            # 整个 fake 环境区一次性映射：逐页 32 次 mem_map 在每样本热路径上
            # 要花数毫秒（Unicorn Python 包装层每次都有固定开销），合并后语义不变。
            uc.mem_map(env_base, 32 * PAGE, UC_PROT_ALL)
        except UcError:
            return
        peb = env_base
        ldr = env_base + PAGE
        params = env_base + 2 * PAGE
        tls = env_base + 3 * PAGE
        heap = env_base + 4 * PAGE
        teb_base = env_base + 6 * PAGE
        self._teb_base = teb_base
        self._peb_base = peb
        self._ldr_base = ldr
        self._env_extra_base = env_base + 5 * PAGE
        # LDR 三条链表的节点/模块名独立放在空闲页池（env_base 第 7~31 页）：
        # 之前与 extra 区/SEH 记录/TEB 复用同一页，动态加载超过 10 个模块时
        # 条目与模块名会覆盖 TEB 字段，导致后续 API 随机崩溃（且随 exe 文件名
        # 长度变化）。池布局：条目 [0, 0x8000)、模块名 [0x8000, 0x10000)。
        self._ldr_pool_base = env_base + 7 * PAGE
        self._fake_heap = heap
        self._env_pages = [(0, PAGE), (env_base, 32 * PAGE)]
        image_end = self.image_base + self.image_size

        # 两份 TEB：0 页是「fs: 偏移视图」（x86 下 unicorn 不认 FS_BASE，fs:[0x30]
        # 只能落到线性地址 0x30）；teb_base 处是完整 TEB，fs:[0x18]/gs:[0x30] 里的
        # Self 指针指向它——真实 Windows 的 TEB 不在 0 地址，TEB 自称指针不应为 0，
        # 否则 `mov eax, fs:[0x18]; mov edx, [eax+4]`（读 StackBase）会变成零页访问。
        teb = bytearray(PAGE)
        if self.is64:
            teb[0x08:0x10] = (stack_base + STACK_SIZE).to_bytes(8, "little")
            teb[0x10:0x18] = stack_base.to_bytes(8, "little")
            teb[0x30:0x38] = teb_base.to_bytes(8, "little")  # Self
            teb[0x40:0x48] = (4242).to_bytes(8, "little")
            teb[0x48:0x50] = (4243).to_bytes(8, "little")
            teb[0x58:0x60] = tls.to_bytes(8, "little")       # ThreadLocalStoragePointer
            teb[0x60:0x68] = peb.to_bytes(8, "little")
            try:
                uc.reg_write(UC_X86_REG_GS_BASE, teb_base)
            except UcError:
                pass
        else:
            teb[0x04:0x08] = (stack_base + STACK_SIZE).to_bytes(4, "little")
            teb[0x08:0x0C] = stack_base.to_bytes(4, "little")
            teb[0x18:0x1C] = teb_base.to_bytes(4, "little")  # Self
            teb[0x20:0x24] = (4242).to_bytes(4, "little")
            teb[0x24:0x28] = (4243).to_bytes(4, "little")
            teb[0x2C:0x30] = tls.to_bytes(4, "little")
            teb[0x30:0x34] = peb.to_bytes(4, "little")
            # 初始 SEH 链头：真实 Windows 上 fs:[0] 指向栈上的一个记录（其 next=-1），
            # 样本常 `mov eax, fs:[0]; cmp dword [eax], -1` 试探 SEH 链是否完好。
            seh_rec = self._env_extra_base + 0x7F0
            self._seh_initial_record = seh_rec
            uc.mem_write(
                seh_rec, (0xFFFFFFFF).to_bytes(4, "little") + (0).to_bytes(4, "little")
            )
            teb[0x00:0x04] = seh_rec.to_bytes(4, "little")
        uc.mem_write(0, bytes(teb))
        uc.mem_write(teb_base, bytes(teb))
        if not self.is64:
            # x86 下 Unicorn 的 FS_BASE 寄存器是 no-op；但仍可通过 GDT 描述符
            # 设置 FS 段基址。把 FS 指向真实 TEB 页（Selector=0x3B，与 32 位
            # Windows 一致）后，fs:[0]/fs:[0x30] 不再落到 0 页，既避免每次 FS
            # 访问都触发零页内存钩子（SEH 密集样本的回调可从数十万次降到 0），
            # 也让非 fs: 前缀的零页访问重新成为真正的访问违例。
            self._fs_uses_teb_base = self._install_x86_fs_gdt(uc, env_base, teb_base)

        # TLS 数组：ThreadLocalStoragePointer 指向它，按 _tls_index 取块指针。
        # 之前整页为 0 → [tls + idx*4] == 0 → CRT 读 `[0 + 4]` 直接空引用崩溃。
        tls_blocks = env_base + 8 * PAGE
        tls_array = bytearray(PAGE)
        ptr_size = 8 if self.is64 else 4
        tls_slot_stride = 0x1000
        for index in range(16):
            slot_ptr = tls_blocks + index * tls_slot_stride
            tls_array[index * ptr_size : (index + 1) * ptr_size] = slot_ptr.to_bytes(ptr_size, "little")
        uc.mem_write(tls, bytes(tls_array))
        self._setup_pe_tls_raw(uc, tls_blocks, tls_slot_stride)
        self._setup_kuser_shared_data(uc)
        self._notes.append(
            "已布置最小 TEB/PEB/Ldr/TLS（假环境；x64 经 GS_BASE 指向真实 TEB 页，"
            + (
                "x86 经 GDT FS 描述符指向 TEB 页）"
                if self._fs_uses_teb_base
                else "x86 的 Self 指针指向镜像 TEB 页）"
            )
        )

        peb_data = bytearray(PAGE)
        subsystem = int(self.pe.OPTIONAL_HEADER.Subsystem) & 0xFFFFFFFF
        if self.is64:
            peb_data[0x10:0x18] = (self.image_base & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
            peb_data[0x18:0x20] = ldr.to_bytes(8, "little")
            peb_data[0x20:0x28] = params.to_bytes(8, "little")
            peb_data[0x30:0x38] = heap.to_bytes(8, "little")
            # 处理器数量/NT 全局标志/版本与子系统版本：壳、VM 与反调试逻辑常直接读 PEB。
            peb_data[0xB8:0xBC] = (4).to_bytes(4, "little")
            peb_data[0xD0:0xD8] = (0x100000).to_bytes(8, "little")  # HeapSegmentReserve
            peb_data[0xD8:0xE0] = (0x1000).to_bytes(8, "little")    # HeapSegmentCommit
            peb_data[0xE8:0xEC] = (1).to_bytes(4, "little")         # NumberOfHeaps
            peb_data[0xEC:0xF0] = (16).to_bytes(4, "little")        # MaximumNumberOfHeaps
            peb_data[0x118:0x11C] = (10).to_bytes(4, "little")      # OSMajorVersion
            peb_data[0x11C:0x120] = (0).to_bytes(4, "little")       # OSMinorVersion
            peb_data[0x120:0x122] = (19045).to_bytes(2, "little")   # OSBuildNumber
            peb_data[0x122:0x124] = (0).to_bytes(2, "little")       # OSCSDVersion
            peb_data[0x124:0x128] = (2).to_bytes(4, "little")       # OSPlatformId = VER_PLATFORM_WIN32_NT
            peb_data[0x128:0x12C] = subsystem.to_bytes(4, "little")
            peb_data[0x12C:0x130] = (6).to_bytes(4, "little")       # ImageSubsystemMajorVersion
            peb_data[0x130:0x134] = (0).to_bytes(4, "little")       # ImageSubsystemMinorVersion
            peb_data[0x138:0x140] = (1).to_bytes(8, "little")       # ActiveProcessAffinityMask
        else:
            peb_data[0x08:0x0C] = (self.image_base & 0xFFFFFFFF).to_bytes(4, "little")
            peb_data[0x0C:0x10] = ldr.to_bytes(4, "little")
            peb_data[0x10:0x14] = params.to_bytes(4, "little")
            peb_data[0x18:0x1C] = heap.to_bytes(4, "little")
            peb_data[0x64:0x68] = (4).to_bytes(4, "little")         # NumberOfProcessors
            peb_data[0x68:0x6C] = (0).to_bytes(4, "little")         # NtGlobalFlag
            peb_data[0x78:0x7C] = (0x100000).to_bytes(4, "little")  # HeapSegmentReserve
            peb_data[0x7C:0x80] = (0x1000).to_bytes(4, "little")    # HeapSegmentCommit
            peb_data[0x88:0x8C] = (1).to_bytes(4, "little")         # NumberOfHeaps
            peb_data[0x8C:0x90] = (16).to_bytes(4, "little")        # MaximumNumberOfHeaps
            peb_data[0xA4:0xA8] = (10).to_bytes(4, "little")        # OSMajorVersion
            peb_data[0xA8:0xAC] = (0).to_bytes(4, "little")         # OSMinorVersion
            peb_data[0xAC:0xAE] = (19045).to_bytes(2, "little")     # OSBuildNumber
            peb_data[0xAE:0xB0] = (0).to_bytes(2, "little")         # OSCSDVersion
            peb_data[0xB0:0xB4] = (2).to_bytes(4, "little")         # OSPlatformId
            peb_data[0xB4:0xB8] = subsystem.to_bytes(4, "little")
            peb_data[0xB8:0xBC] = (6).to_bytes(4, "little")         # ImageSubsystemMajorVersion
            peb_data[0xBC:0xC0] = (0).to_bytes(4, "little")         # ImageSubsystemMinorVersion
            peb_data[0xC0:0xC4] = (1).to_bytes(4, "little")         # ActiveProcessAffinityMask
        uc.mem_write(peb, bytes(peb_data))

        loader = bytearray(PAGE)
        if self.is64:
            loader[0:4] = (0x70).to_bytes(4, "little")
            loader[4] = 1
            for offset in (0x10, 0x20, 0x30):
                address = ldr + offset
                loader[offset : offset + 8] = address.to_bytes(8, "little")
                loader[offset + 8 : offset + 16] = address.to_bytes(8, "little")
        else:
            loader[0:4] = (0x58).to_bytes(4, "little")
            loader[4] = 1
            for offset in (0x0C, 0x14, 0x1C):
                address = ldr + offset
                loader[offset : offset + 4] = address.to_bytes(4, "little")
                loader[offset + 4 : offset + 8] = address.to_bytes(4, "little")
        uc.mem_write(ldr, bytes(loader))

    def _install_x86_fs_gdt(self, uc: Uc, env_base: int, teb_base: int) -> bool:
        """x86：用 GDT 描述符把 FS 基址指向 fake TEB 页（Selector=0x3B）。"""
        gdt_base = env_base + 5 * PAGE + 0x500

        def _desc(base: int, limit: int, access: int, flags: int) -> bytes:
            lim = limit & 0xFFFFF
            value = (
                (lim & 0xFFFF)
                | ((base & 0xFFFFFF) << 16)
                | ((access & 0xFF) << 40)
                | (((lim >> 16) & 0xF) << 48)
                | ((flags & 0xF) << 52)
                | (((base >> 24) & 0xFF) << 56)
            )
            return value.to_bytes(8, "little")

        gdt = bytearray(8 * 8)
        gdt[0:8] = _desc(0, 0, 0, 0)
        gdt[8:16] = _desc(0, 0xFFFFF, 0x9A, 0xC)          # 0x08 ring0 code
        gdt[16:24] = _desc(0, 0xFFFFF, 0x92, 0xC)         # 0x10 ring0 data
        gdt[24:32] = _desc(0, 0xFFFFF, 0xFA, 0xC)         # 0x1B ring3 flat code
        gdt[32:40] = _desc(0, 0xFFFFF, 0xF2, 0xC)         # 0x23 ring3 flat data
        gdt[56:64] = _desc(teb_base, 0xFFFFF, 0xF2, 0x4)  # 0x3B ring3 FS -> TEB
        try:
            # Unicorn 的 x86 FS_BASE 寄存器不参与地址计算，但 GDT 描述符基址有效。
            uc.mem_write(gdt_base, bytes(gdt))
            uc.reg_write(UC_X86_REG_GDTR, (0, gdt_base, len(gdt) - 1, 0))
            # 换了 GDTR 后必须把栈/数据/代码/FS 选择子重新加载到 32 位 flat 描述符；
            # 否则 Unicorn 会按默认 null 选择子把 CS/SS 当成 16 位段（ret 只弹 SP）。
            uc.reg_write(UC_X86_REG_CS, 0x08)
            uc.reg_write(UC_X86_REG_SS, 0x10)
            uc.reg_write(UC_X86_REG_DS, 0x23)
            uc.reg_write(UC_X86_REG_ES, 0x23)
            uc.reg_write(UC_X86_REG_GS, 0x23)
            uc.reg_write(UC_X86_REG_FS, 0x3B)
            return True
        except Exception:
            return False

    def _setup_kuser_shared_data(self, uc: Uc) -> None:
        """映射 KUSER_SHARED_DATA（0x7FFE0000）：真实 Windows 每个进程都可只读访问。

        很多样本/壳直接读 ``[0x7FFE0320]`` 取 TickCount、``[0x7FFE02D4]`` 看调试器
        标志、``[0x7FFE0260]`` 取版本号；该页缺映射时会平白触发读违例。
        """
        base = 0x7FFE0000
        if self._range_overlaps(base, PAGE):
            return
        try:
            uc.mem_map(base, PAGE, UC_PROT_ALL)
        except UcError:
            return
        data = bytearray(PAGE)
        # 0x000 TickCountLowDeprecated（低 32 位滴答；与 GetTickCount 同源，随 Sleep 前进）
        data[0x000:0x004] = (self._virtual_ms & 0xFFFFFFFF).to_bytes(4, "little")
        # 0x004 TickCountMultiplier（与 Windows 同为 0x0FA00000）
        data[0x004:0x008] = (0x0FA00000).to_bytes(4, "little")
        # 0x008 InterruptTime / 0x014 SystemTime / 0x020 TimeZoneBias（KSYSTEM_TIME）
        data[0x008:0x00C] = (0x00100000).to_bytes(4, "little")
        # SystemTime = 2026-01-01 UTC 的 FILETIME（秒数 * 1e7）
        filetime = 13411699200 * 10_000_000
        data[0x014:0x018] = (filetime & 0xFFFFFFFF).to_bytes(4, "little")
        data[0x018:0x01C] = (filetime >> 32).to_bytes(4, "little")
        image_number = 0x8664 if self.is64 else 0x014C
        data[0x02C:0x02E] = image_number.to_bytes(2, "little")  # ImageNumberLow
        data[0x02E:0x030] = image_number.to_bytes(2, "little")  # ImageNumberHigh
        root = "C:\\Windows".encode("utf-16-le")
        data[0x030 : 0x030 + len(root)] = root
        data[0x240:0x244] = (1).to_bytes(4, "little")           # TimeZoneId
        data[0x244:0x248] = (0x200000).to_bytes(4, "little")    # LargePageMinimum
        data[0x250:0x258] = (1).to_bytes(8, "little")           # RNGSeedVersion
        data[0x260:0x264] = (19045).to_bytes(4, "little")       # NtBuildNumber (Win10 22H2)
        data[0x264:0x268] = (1).to_bytes(4, "little")           # NtProductType = WinNt
        data[0x268] = 1                                         # ProductTypeIsValid
        data[0x26C:0x270] = (9 if self.is64 else 0).to_bytes(4, "little")  # NativeProcessorArchitecture
        data[0x270:0x274] = (10).to_bytes(4, "little")          # NtMajorVersion
        data[0x274:0x278] = (0).to_bytes(4, "little")           # NtMinorVersion
        # ProcessorFeatures[64]：SSE2(10)/NX(12)/SSE3(13)/CMPXCHG16B(14)/XSAVE(17)。
        # 故意不置 PF_FASTFAIL_AVAILABLE(23)：模拟器不模拟 int 29 快速失败路径。
        for index in (10, 12, 13, 14, 17):
            data[0x278 + index] = 1
        data[0x2D4:0x2D8] = (0x100).to_bytes(4, "little")       # SuiteMask
        data[0x2D8] = 0                                         # KdDebuggerEnabled = 否
        data[0x2DC:0x2E0] = (1).to_bytes(4, "little")           # ActiveConsoleId
        data[0x2EC:0x2F0] = (0x100000).to_bytes(4, "little")    # NumberOfPhysicalPages
        data[0x318:0x31C] = (1).to_bytes(4, "little")           # ActiveProcessorCount
        data[0x320:0x328] = (self._virtual_ms & 0xFFFFFFFF).to_bytes(8, "little")  # TickCount
        uc.mem_write(base, bytes(data))
        self._kuser_mapped = True

    def _sync_kuser_clock(self) -> None:
        """把虚拟毫秒时钟写回 KUSER_SHARED_DATA 的 TickCount 字段。

        样本常用 ``[0x7FFE0000] * TickCountMultiplier >> 24`` 与 Sleep 前后做差判断
        耗时（反调试/反沙箱）；若该值恒定，差值恒为 0，会被判定为未真正等待。
        """
        uc = self._uc
        if uc is None or not getattr(self, "_kuser_mapped", False):
            return
        try:
            tick = self._virtual_ms & 0xFFFFFFFF
            uc.mem_write(0x7FFE0000, tick.to_bytes(4, "little"))
            # TickCount (LARGE_INTEGER at 0x320)
            uc.mem_write(0x7FFE0320, (self._virtual_ms & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))
            # InterruptTime / SystemTime (KSYSTEM_TIME: LowPart, High1Time, High2Time)。
            # Go runtime 在 Windows 上直接读取共享页的 InterruptTime/SystemTime 做
            # nanotime；只更新 TickCount 会让它永远读到同一个时间，导致定时器/
            # sysmon 的 20us 循环死转。这里与 Sleep/GetTickCount 的步进同步推进。
            it = (0x00100000 + self._virtual_ms * 10_000) & 0xFFFFFFFFFFFFFFFF
            it_lo = it & 0xFFFFFFFF
            it_hi = (it >> 32) & 0xFFFFFFFF
            uc.mem_write(0x7FFE0008, it_lo.to_bytes(4, "little"))
            uc.mem_write(0x7FFE000C, it_hi.to_bytes(4, "little"))
            uc.mem_write(0x7FFE0010, it_hi.to_bytes(4, "little"))
            st = (13411699200 * 10_000_000 + self._virtual_ms * 10_000) & 0xFFFFFFFFFFFFFFFF
            st_lo = st & 0xFFFFFFFF
            st_hi = (st >> 32) & 0xFFFFFFFF
            uc.mem_write(0x7FFE0014, st_lo.to_bytes(4, "little"))
            uc.mem_write(0x7FFE0018, st_hi.to_bytes(4, "little"))
            uc.mem_write(0x7FFE001C, st_hi.to_bytes(4, "little"))
        except UcError:
            pass

    def _write_raw(self, uc: Uc, addr: int, data: bytes) -> None:
        try:
            uc.mem_write(addr, data)
        except UcError:
            pass

    # ------------------------------------------------------------ 假系统环境（VM 壳用）

    def _pick_fake_kernel32_base(self) -> int:
        """挑一个 64KB 对齐、低于镜像基址、不和已有映射冲突的假 kernel32 地址。

        VMProtect 1.70 的入口 stub 会从某个指针开始按 64KB 步长向下扫 ``MZ``；
        假 kernel32 必须落在它的扫描路径上，且扫描经过的每个 64KB 边界都要可读。
        镜像取满 64KB（头页 + 0x8000 导出节 + 0x7000 跳板节），保证从任意导出
        跳板/桩地址按 4KB 向下翻页扫 MZ 都能扫到 0x1000 处的 MZ。
        """
        size = 0x20000
        if self.is64:
            # x64 上系统 DLL 位于高地址区。部分 VM/混淆壳会从 0x7FF800000000
            # 起按 64KB 扫描 PE 导出目录，按导出 DLL 名查找 kernel32；把假
            # kernel32 放在扫描起点即可一次命中，避免读取未映射页触发异常。
            for candidate in (
                0x7FF800000000,
                0x7FF7F0000000,
                0x7FF900000000,
            ):
                if candidate + size <= 0x7FFFFFFFFFFF and not self._range_overlaps(candidate, size):
                    return candidate
            return 0
        limit = min(self.image_base, 0x1000000)
        candidates = [0x100000]
        candidates += [addr for addr in range(0x10000, 0x100000, 0x10000)]
        candidates += [addr for addr in range(0x200000, max(0x200000, limit), 0x10000)]
        for base in candidates:
            if base + size > limit:
                continue
            if self._range_overlaps(base, size):
                continue
            return base
        # 低镜像基址样本（ImageBase=0x10000 等）下方没有任何 64KB 候选空间，
        # 改在镜像末尾之上寻找空闲的 64KB 对齐区，保证 PEB/Ldr 模块链完整。
        start = max(0x10000, (self.image_base + self.image_size + 0xFFFF) & ~0xFFFF)
        for base in range(start, 0x20000000, 0x10000):
            if self._range_overlaps(base, size):
                continue
            return base
        return 0

    def _setup_fake_system_modules(self, uc: Uc) -> None:
        """布置带导出表的假 kernel32/ntdll/user32 + PEB Ldr 模块链。

        为什么需要：VMProtect 1.70 x86 的入口 stub 不通过 IAT，而是扫描内存找
        ``MZ`` 后解析导出表找 LoadLibraryA/GetProcAddress；x64 VMProtect 3.x 走
        PEB Ldr，并通过 LoaderGetProcAddress 解析 ntdll/user32 导出。没有这些，
        样本会去读未映射地址或把零页当模块。这里全部是**假系统**：导出函数直接
        跳到模拟器 API 桩，不执行真实系统 DLL 代码。
        """
        base = self._pick_fake_kernel32_base()
        if not base:
            self._notes.append("未找到可用的假 kernel32 地址（VM 壳可能因此崩溃）")
            return
        image_size = 0x20000
        try:
            uc.mem_map(base, image_size, UC_PROT_ALL)
        except UcError:
            self._notes.append(f"假 kernel32 映射失败 @0x{base:x}")
            return
        names = _api_names_sorted()
        if not self._stubs and len(names) < MAX_STUBS:
            # 全新模拟器下桩地址按排序名顺序分配；直接批量填充，省去逐名函数调用。
            stubs = [self._hook_base + index * HOOK_STRIDE for index in range(len(names))]
            self._stubs = dict(zip(stubs, names))
            self._stub_by_name = dict(zip(names, stubs))
        else:
            stubs = [self._stub_for(name) for name in names]
        self._fake_kernel32_base = base
        self._fake_kernel32_size = image_size
        self._fake_kernel32_thunks = {}
        # x64 模块位于 0x7FF8... 高地址，距 API 桩页超过 ±2GB，不能用 E9 rel32；
        # 改用 16 字节槽的 FF 25 绝对间接跳转（与假 ntdll/user32 跳板一致）。
        self._fake_kernel32_thunk_stride = 16 if self.is64 else 8
        self._fake_kernel32_thunk_next = (
            0x1000 + 0x12000 + self._fake_kernel32_thunk_stride * len(names)
        )
        self._write_fake_kernel32_pe(uc, base, image_size, names, stubs)
        if self._seh_initial_record and not self.is64:
            # 初始 SEH 记录的 handler 指向“系统 DLL 内的地址”（壳常拿它向下对齐
            # 64KB 后校验 MZ/PE，以此判断 SEH 链是否被调试器动过）。
            try:
                uc.mem_write(self._seh_initial_record + 4, (base + 0x1234).to_bytes(4, "little"))
            except UcError:
                pass
        self._fake_module_ranges = [(base, image_size)]
        k32_cached = _K32_ALLOWED_CACHE.get(self.is64)
        if k32_cached is None:
            real_set: set[str] = set()
            try:
                real_set = set(_system_export_names("kernel32.dll", self.is64))
            except Exception:
                pass
            k32_real = frozenset(real_set)
            k32_allowed = frozenset(names) | k32_real
            _K32_ALLOWED_CACHE[self.is64] = (k32_allowed, k32_real)
        else:
            k32_allowed, k32_real = k32_cached
        # 只记录真实 kernel32 导出名：GetProcAddress 用它拒绝 Win9x/不存在的
        # 幽灵导出（如 RegisterServiceProcess 在 NT kernel32 中并不存在），
        # 避免样本走不到的分支在模拟里被假桩“成功执行”而产生幻影行为。
        self._fake_kernel32_real_exports = k32_real or None
        self._module_exports = {base: k32_allowed}
        self._module_any_exports = set()
        # PEB 三条模块链表按真实 Windows 顺序挂载：ntdll.dll 在首位、
        # kernel32.dll 在第二位、user32.dll 随后。很多壳/loader 会走
        # InInitializationOrderModuleList 跳过首个 ntdll 后直接取第二项当
        # kernel32；若把 kernel32 放第一项，取到的是 ntdll 或 user32，随后
        # 在错误模块导出表里找 GetProcAddress 会越界崩溃。
        modules: list[tuple[int, int, str]] = []

        # 假 ntdll/user32：导出名来自本机系统 DLL（只读名字），已实现的 API 映射
        # 到具体桩，未实现的统一到一个 generic 桩。这样 LoaderGetProcAddress 按
        # 名字/哈希解析时能找到目标，同时不会把 hook 页用爆。
        for dll_name in ("ntdll.dll", "user32.dll"):
            export_names, module_allowed, module_size = _fake_module_meta(
                self.is64, dll_name, self._fake_module_image_size
            )
            if not export_names:
                continue
            module_base = self._pick_fake_module_base(module_size)
            if not module_base:
                continue
            if not self._build_fake_module(uc, module_base, module_size, dll_name, export_names):
                continue
            self._fake_module_ranges.append((module_base, module_size))
            self._module_exports[module_base] = module_allowed
            self._stub_by_name[f"__mod__{dll_name.lower()}"] = module_base
            modules.append((module_base, module_size, dll_name))
        if modules and modules[0][2].lower() == "ntdll.dll":
            modules.insert(1, (base, image_size, "kernel32.dll"))
        else:
            modules.insert(0, (base, image_size, "kernel32.dll"))

        if not self.is64:
            # 壳按 64KB 步长向下扫 MZ：把从假 kernel32 到镜像基址之间的每个
            # 64KB 边界都映射成可读零页，才能让它扫到假 kernel32。
            top = min(self.image_base, 0x1000000)
            mapped = 0
            run_start = 0
            run_len = 0

            def _flush_zero_run() -> None:
                nonlocal mapped, run_start, run_len
                if not run_start or not run_len:
                    return
                start, length = run_start, run_len
                run_start = run_len = 0
                try:
                    uc.mem_map(start, length, UC_PROT_READ)
                    mapped += length // 0x10000
                    return
                except UcError:
                    pass
                # 大块合并映射失败（例如中间有未登记映射）时逐页补洞，保持原语义。
                for addr in range(start, start + length, 0x10000):
                    try:
                        uc.mem_map(addr, 0x10000, UC_PROT_READ)
                        mapped += 1
                    except UcError:
                        continue

            for addr in range(base + 0x10000, top, 0x10000):
                if self._range_overlaps(addr, 0x10000):
                    _flush_zero_run()
                    continue
                if run_start and addr == run_start + run_len:
                    run_len += 0x10000
                else:
                    _flush_zero_run()
                    run_start = addr
                    run_len = 0x10000
            _flush_zero_run()
            self._notes.append(f"映射 64KB 扫描边界页 {mapped} 个（假 kernel32 @0x{base:x}）")
        self._ldr_modules = list(modules)
        self._rebuild_ldr_entries(modules)
        self._notes.append(
            "假系统模块："
            + ", ".join(f"{name}@0x{module_base:x}({size // 1024}KB)" for module_base, size, name in modules)
        )

    def _install_entry_return_trampoline(self, uc: Uc) -> int:
        """在假 kernel32 尾部放一条 ``jmp 哨兵``：既作为入口返回地址，也让壳把
        返回值向下对齐 64KB 后能扫到合法 MZ/PE 头（而不是零页或 hook 页）。"""
        base = self._fake_kernel32_base
        size = self._fake_kernel32_size
        if not base or size < 0x100:
            return 0
        tramp = (base + size - 0x20) & ~0xF
        rel = int(self._sentinel) - (tramp + 5)
        if rel < -0x80000000 or rel > 0x7FFFFFFF:
            return 0
        try:
            self._write_raw(uc, tramp, b"\xE9" + (rel & 0xFFFFFFFF).to_bytes(4, "little") + b"\x90" * 11)
        except Exception:
            return 0
        return tramp

    def _fill_entry_stack_slack(self, uc: Uc, start: int, length: int, ptr: int) -> None:
        """模拟 BaseProcessStart 调入口前在栈低地址留下的指针残留。

        多个壳（Upack 等）会从 [esp+偏移] 取一个系统 DLL 地址、向下按 64KB
        对齐扫 MZ；入口栈全零会让它们直接读零页。这里填满指向假 kernel32 /
        ntdll / PEB / 镜像基址的合理指针（均为已映射地址且对齐后能找到 MZ）。
        """
        base = self._fake_kernel32_base
        if not base or length <= 0:
            return
        mask = (1 << (ptr * 8)) - 1
        vals = [
            base + 0x1234,
            base + 0x5678,
            self._peb_base or base + 0x1234,
            self.image_base,
            base + 0x35A0,
            base + 0x7777,
        ]
        step = max(1, length // ptr)
        blob = b"".join(
            (vals[i % len(vals)] & mask).to_bytes(ptr, "little") for i in range(step)
        )
        try:
            self._write_raw(uc, start, blob)
        except Exception:
            pass

    def _fake_module_image_size(self, names: list[str]) -> int:
        strings = sum(len(name) + 1 for name in names)
        tables = 0x100 + 2 * (len(names) * 4 + 0x100) + len(names) * 2 + 0x100
        # 为每个导出函数预留 16 字节的模块内跳板（thunk），跳转到 API 钩子桩页。
        need = 0x1000 + tables + strings + len(names) * 16 + 0x100
        size = 0x10000
        while size < need:
            size *= 2
        return size

    def _pick_fake_module_base(self, size: int) -> int:
        # 真实系统 DLL 位于高地址：x86 常见 0x76xx/0x77xx xxxx，x64 为 0x7FFx...
        # 低地址 0x800000/0x900000 会与样本自己 VirtualAlloc 固定基址冲突。
        if self.is64:
            # 紧凑排布在 0x7FF800000000 起的系统模块区：假 kernel32 占起始 128KB，
            # ntdll/user32 紧随其后。混淆壳按 64KB 步长向上扫描查找 kernel32、
            # ntdll 等模块时可连续命中，不会因中间未映射间隙提前读崩。
            start = 0x7FF800020000
            candidates = [start + index * 0x10000 for index in range(0, 4096)]
            limit = 0x00007FFFFFFFFFFF
        else:
            candidates = [0x77000000 - index * 0x400000 for index in range(0, 96)]
            limit = 0x7F000000
        for base in candidates:
            if base <= 0 or base + size > limit:
                break
            if self._range_overlaps(base, size):
                continue
            return base
        return 0

    def _build_fake_module(self, uc: Uc, base: int, image_size: int, dll_name: str, names: list[str]) -> bool:
        """构造一个 PE32/PE32+ 假模块，导出 names（函数指向 API 桩）。"""
        try:
            uc.mem_map(base, image_size, UC_PROT_ALL)
        except UcError:
            return False
        cache_key = (
            self.is64,
            base,
            image_size,
            dll_name,
            self._hook_base,
            len(names),
            len(self._stubs),
            len(self._stub_by_name),
            names[0] if names else "",
            names[-1] if names else "",
        )
        cached = _FAKE_MODULE_IMAGE_CACHE.get(cache_key)
        if cached is not None:
            blob, entries = cached
            try:
                uc.mem_write(base, blob)
            except UcError:
                return False
            for addr, key in entries:
                if key not in self._stub_by_name:
                    self._stubs[addr] = key
                    self._stub_by_name[key] = addr
            return True
        start_stub_count = len(self._stubs)
        count = len(names)
        functions_offset = 0x100
        names_offset = functions_offset + count * 4 + 0x100
        ordinals_offset = names_offset + count * 4 + 0x100
        strings_offset = ordinals_offset + count * 2 + 0x100
        strings_total = sum(len(name) + 1 for name in names)
        export_size = ((strings_offset + strings_total + 0xF) & ~0xF)
        edata_size = ((export_size + 0xFFF) & ~0xFFF)
        thunk_rva = 0x1000 + edata_size
        thunk_entry_size = 16
        thunk_size = image_size - thunk_rva
        if thunk_size < count * thunk_entry_size or edata_size < 0x1000:
            return False
        header = bytearray(0x400)
        header[0:4] = b"MZ\x90\x00"
        header[0x3C:0x40] = (0x80).to_bytes(4, "little")
        pe = 0x80
        header[pe : pe + 4] = b"PE\x00\x00"
        opt_size = 0xF0 if self.is64 else 0xE0
        header[pe + 4 : pe + 6] = (0x8664 if self.is64 else 0x14C).to_bytes(2, "little")
        header[pe + 6 : pe + 8] = (2).to_bytes(2, "little")
        header[pe + 16 : pe + 18] = opt_size.to_bytes(2, "little")
        header[pe + 18 : pe + 20] = (0x2022).to_bytes(2, "little")
        opt = pe + 24
        header[opt : opt + 2] = (0x20B if self.is64 else 0x10B).to_bytes(2, "little")
        header[opt + 32 : opt + 36] = (0x1000).to_bytes(4, "little")
        header[opt + 36 : opt + 40] = (0x1000).to_bytes(4, "little")
        header[opt + 56 : opt + 60] = image_size.to_bytes(4, "little")
        header[opt + 60 : opt + 64] = (0x200).to_bytes(4, "little")
        if self.is64:
            header[opt + 24 : opt + 32] = base.to_bytes(8, "little")
            header[opt + 108 : opt + 112] = (16).to_bytes(4, "little")
            header[opt + 112 : opt + 116] = (0x1000).to_bytes(4, "little")
            header[opt + 116 : opt + 120] = export_size.to_bytes(4, "little")
        else:
            header[opt + 28 : opt + 32] = (base & 0xFFFFFFFF).to_bytes(4, "little")
            header[opt + 92 : opt + 96] = (16).to_bytes(4, "little")
            header[opt + 96 : opt + 100] = (0x1000).to_bytes(4, "little")
            header[opt + 100 : opt + 104] = export_size.to_bytes(4, "little")
        section = opt + opt_size
        header[section : section + 8] = b".edata\x00\x00"
        header[section + 8 : section + 12] = edata_size.to_bytes(4, "little")
        header[section + 12 : section + 16] = (0x1000).to_bytes(4, "little")
        header[section + 16 : section + 20] = edata_size.to_bytes(4, "little")
        header[section + 20 : section + 24] = (0x400).to_bytes(4, "little")
        header[section + 36 : section + 40] = (0x40000040).to_bytes(4, "little")
        # 第二段 .thnk：每个导出函数一个模块内跳板（E9 rel32 -> API 桩页）。
        # 导出函数 RVA 位于导出目录范围之外且落在可执行节，避免被解析器误判为
        # forwarder（导出目录大小必须只覆盖真正的导出表/字符串）并修正
        # stub < base 时 32 位 RVA 回绕导致的 x64 未映射地址崩溃。
        section2 = section + 40
        header[section2 : section2 + 8] = b".thnk\x00\x00\x00"
        header[section2 + 8 : section2 + 12] = thunk_size.to_bytes(4, "little")
        header[section2 + 12 : section2 + 16] = thunk_rva.to_bytes(4, "little")
        header[section2 + 16 : section2 + 20] = thunk_size.to_bytes(4, "little")
        header[section2 + 20 : section2 + 24] = (0x400).to_bytes(4, "little")
        header[section2 + 36 : section2 + 40] = (0x60000020).to_bytes(4, "little")

        edata = bytearray(edata_size)
        module_name = (dll_name + "\x00").encode("ascii", "ignore")
        edata[0x50 : 0x50 + len(module_name)] = module_name
        thunk_blob = bytearray(count * thunk_entry_size)
        generic_stub = self._stub_for("__generic__")
        offset = strings_offset
        for index, name in enumerate(names):
            encoded = name.encode("ascii", "ignore") + b"\x00"
            edata[offset : offset + len(encoded)] = encoded
            stub = self._stub_for(name) if (name in API_SPECS or dll_name == "ntdll.dll") else generic_stub
            entry_rva = thunk_rva + index * thunk_entry_size
            if self.is64:
                # 高地址假模块与低地址桩页相距超过 rel32 ±2GB 范围：改用绝对间接跳转
                # FF 25 00000000 + imm64（14 字节，仍在 16 字节跳板槽内）。
                thunk_blob[index * thunk_entry_size : index * thunk_entry_size + 14] = (
                    b"\xFF\x25\x00\x00\x00\x00" + int(stub).to_bytes(8, "little")
                )
            else:
                rel32 = (stub - (base + entry_rva + 5)) & 0xFFFFFFFF
                thunk_blob[index * thunk_entry_size : index * thunk_entry_size + 5] = b"\xE9" + rel32.to_bytes(4, "little")
            edata[functions_offset + index * 4 : functions_offset + index * 4 + 4] = entry_rva.to_bytes(4, "little")
            edata[names_offset + index * 4 : names_offset + index * 4 + 4] = (0x1000 + offset).to_bytes(4, "little")
            edata[ordinals_offset + index * 2 : ordinals_offset + index * 2 + 2] = index.to_bytes(2, "little")
            offset += len(encoded)
        edata[12:16] = (0x1050).to_bytes(4, "little")
        edata[16:20] = (1).to_bytes(4, "little")
        edata[20:24] = count.to_bytes(4, "little")
        edata[24:28] = count.to_bytes(4, "little")
        edata[28:32] = (0x1000 + functions_offset).to_bytes(4, "little")
        edata[32:36] = (0x1000 + names_offset).to_bytes(4, "little")
        edata[36:40] = (0x1000 + ordinals_offset).to_bytes(4, "little")
        blob = bytearray(thunk_rva + len(thunk_blob))
        blob[: len(header)] = header
        blob[0x1000 : 0x1000 + len(edata)] = edata
        blob[thunk_rva : thunk_rva + len(thunk_blob)] = thunk_blob
        uc.mem_write(base, bytes(blob))
        entries: list[tuple[int, str]] = []
        for index in range(start_stub_count, len(self._stubs)):
            addr = self._hook_base + index * HOOK_STRIDE
            key = self._stubs.get(addr)
            if key is not None:
                entries.append((addr, key))
        if len(_FAKE_MODULE_IMAGE_CACHE) >= _FAKE_IMAGE_CACHE_LIMIT:
            _FAKE_MODULE_IMAGE_CACHE.clear()
        _FAKE_MODULE_IMAGE_CACHE[cache_key] = (bytes(blob), entries)
        return True

    def _rebuild_ldr_entries(self, modules: list[tuple[int, int, str]]) -> None:
        """把多个假模块挂进 PEB->Ldr 的三条链表（x86/x64 布局不同）。

        对齐真实 Windows 的成员差异：InLoadOrder / InMemoryOrder 链表首项是
        主可执行映像，随后才是 ntdll、kernel32 等；InInitializationOrder 不含
        主映像，首项仍是 ntdll。缺主映像会让按 InMemoryOrder 取第三项当
        kernel32 的代码错拿到 user32，继而按错误模块导出表解析并跳进 PE 头。
        节点与模块名放在独立页池，避免加载较多系统模块时覆盖相邻 TEB。
        """
        uc = self._uc
        if uc is None or not self._ldr_base or not (self._ldr_pool_base or self._env_extra_base):
            return
        pool = self._ldr_pool_base or self._env_extra_base
        ptr = 8 if self.is64 else 4
        try:
            if self.is64:
                head_offsets = (0x10, 0x20, 0x30)
                link_offsets = (0x00, 0x10, 0x20)
                dll_base_off, size_off, full_off, base_name_off = 0x30, 0x40, 0x48, 0x58
            else:
                head_offsets = (0x0C, 0x14, 0x1C)
                link_offsets = (0x00, 0x08, 0x10)
                dll_base_off, size_off, full_off, base_name_off = 0x18, 0x20, 0x24, 0x2C
            # 主映像单独追加在末尾槽位，不改变已有模块槽位索引。
            entries = list(modules)
            exe_index = len(entries)
            entries.append((self.image_base, self.image_size, self.name or "app.exe"))
            # 最多容纳 120 个条目：0x100 字节条目 + 0x100 字节模块名缓冲。
            if len(entries) > 120:
                entries = entries[:119] + [entries[exe_index]]
                exe_index = len(entries) - 1
            entry_offsets: list[int] = []
            for index, (module_base, image_size, dll_name) in enumerate(entries):
                entry = pool + index * 0x100
                entry_offsets.append(entry)
                name_ptr = pool + 0x8000 + index * 0x100
                wide = (str(dll_name)[:120] + "\x00").encode("utf-16-le")
                uc.mem_write(name_ptr, wide)
                uc.mem_write(entry + dll_base_off, module_base.to_bytes(ptr, "little"))
                uc.mem_write(entry + size_off, image_size.to_bytes(ptr, "little"))
                name_struct = (
                    (len(wide) - 2).to_bytes(2, "little")
                    + len(wide).to_bytes(2, "little")
                    + (b"\x00" * 4 if self.is64 else b"")
                    + name_ptr.to_bytes(ptr, "little")
                )
                uc.mem_write(entry + full_off, name_struct)
                uc.mem_write(entry + base_name_off, name_struct)
            # 三条链表各自的顺序：LoadOrder/MemoryOrder 含主映像在前；InitOrder 不含主映像。
            orders = [
                [exe_index] + [i for i in range(len(entries)) if i != exe_index],
                [exe_index] + [i for i in range(len(entries)) if i != exe_index],
                [i for i in range(len(entries)) if i != exe_index],
            ]
            for list_index, (head_offset, link_offset) in enumerate(zip(head_offsets, link_offsets)):
                order = orders[list_index] or [exe_index]
                head = self._ldr_base + head_offset
                first = entry_offsets[order[0]] + link_offset
                last = entry_offsets[order[-1]] + link_offset
                uc.mem_write(head, first.to_bytes(ptr, "little") + last.to_bytes(ptr, "little"))
                for pos, entry_index in enumerate(order):
                    link_ptr = entry_offsets[entry_index] + link_offset
                    previous = head if pos == 0 else entry_offsets[order[pos - 1]] + link_offset
                    following = head if pos == len(order) - 1 else entry_offsets[order[pos + 1]] + link_offset
                    uc.mem_write(link_ptr, following.to_bytes(ptr, "little") + previous.to_bytes(ptr, "little"))
            uc.mem_write(self._ldr_base + 0x04, (1).to_bytes(4, "little"))
        except UcError:
            return

    def _write_fake_kernel32_pe(self, uc: Uc, base: int, image_size: int, names: list[str], stubs: list[int]) -> None:
        cache_key = (
            self.is64,
            base,
            image_size,
            self._hook_base,
            len(names),
            len(stubs),
            names[0] if names else "",
            names[-1] if names else "",
        )
        cached = _FAKE_KERNEL32_IMAGE_CACHE.get(cache_key)
        if cached is not None:
            blob, thunks, _thunk_rva_c = cached
            uc.mem_write(base, blob)
            self._fake_kernel32_thunks.update(thunks)
            return
        header = bytearray(0x400)
        header[0:4] = b"MZ\x90\x00"
        header[0x3C:0x40] = (0x80).to_bytes(4, "little")
        pe = 0x80
        header[pe : pe + 4] = b"PE\x00\x00"
        machine = 0x8664 if self.is64 else 0x14C
        opt_size = 0xF0 if self.is64 else 0xE0
        header[pe + 4 : pe + 6] = machine.to_bytes(2, "little")
        header[pe + 6 : pe + 8] = (1).to_bytes(2, "little")
        header[pe + 16 : pe + 18] = opt_size.to_bytes(2, "little")
        header[pe + 18 : pe + 20] = (0x2022).to_bytes(2, "little")
        opt = pe + 24
        header[opt : opt + 2] = (0x20B if self.is64 else 0x10B).to_bytes(2, "little")
        header[opt + 32 : opt + 36] = (0x1000).to_bytes(4, "little")
        header[opt + 36 : opt + 40] = (0x1000).to_bytes(4, "little")
        header[opt + 56 : opt + 60] = image_size.to_bytes(4, "little")
        header[opt + 60 : opt + 64] = (0x200).to_bytes(4, "little")
        edata_size = 0x12000
        if self.is64:
            header[opt + 24 : opt + 32] = base.to_bytes(8, "little")
            header[opt + 108 : opt + 112] = (16).to_bytes(4, "little")
            header[opt + 112 : opt + 116] = (0x1000).to_bytes(4, "little")
            header[opt + 116 : opt + 120] = edata_size.to_bytes(4, "little")
        else:
            header[opt + 28 : opt + 32] = base.to_bytes(4, "little")
            header[opt + 92 : opt + 96] = (16).to_bytes(4, "little")
            header[opt + 96 : opt + 100] = (0x1000).to_bytes(4, "little")
            header[opt + 100 : opt + 104] = edata_size.to_bytes(4, "little")
        section = opt + opt_size
        header[section : section + 8] = b".edata\x00\x00"
        header[section + 8 : section + 12] = (edata_size).to_bytes(4, "little")
        header[section + 12 : section + 16] = (0x1000).to_bytes(4, "little")
        header[section + 16 : section + 20] = (edata_size).to_bytes(4, "little")
        header[section + 20 : section + 24] = (0x400).to_bytes(4, "little")
        header[section + 36 : section + 40] = (0x40000040).to_bytes(4, "little")
        # 第二段 .thnk：每个导出函数一个 8 字节跳板（E9 rel32 → API 桩）。
        # 真实 Windows 上 GetProcAddress 返回模块内地址，「从函数地址向下翻页找 MZ
        # 定位模块基址」的样本（Deborm 等）因此能正常解析到本假模块的 MZ 头。
        thunk_rva = 0x1000 + edata_size
        thunk_size = image_size - thunk_rva
        section2 = section + 40
        header[section2 : section2 + 8] = b".thnk\x00\x00\x00"
        header[section2 + 8 : section2 + 12] = (thunk_size).to_bytes(4, "little")
        header[section2 + 12 : section2 + 16] = (thunk_rva).to_bytes(4, "little")
        header[section2 + 16 : section2 + 20] = (thunk_size).to_bytes(4, "little")
        header[section2 + 20 : section2 + 24] = (0x400).to_bytes(4, "little")
        header[section2 + 36 : section2 + 40] = (0x60000020).to_bytes(4, "little")

        edata = bytearray(edata_size)
        count = len(names)
        # 导出表三张数组按实际条目数动态排布（之前固定偏移在条目 >264 时会互相覆盖）
        functions_offset = 0x100
        names_offset = functions_offset + count * 4 + 0x40
        ordinals_offset = names_offset + count * 4 + 0x40
        strings_offset = ordinals_offset + count * 2 + 0x40
        strings_offset = (strings_offset + 0xF) & ~0xF
        if strings_offset + sum(len(name) + 1 for name in names) > len(edata):
            raise _EmuError("fake_kernel32_export_overflow")
        name_rvas: list[int] = []
        for name in names:
            encoded = name.encode("ascii", "ignore") + b"\x00"
            edata[strings_offset : strings_offset + len(encoded)] = encoded
            name_rvas.append(0x1000 + strings_offset)
            strings_offset += len(encoded)
        module_name = b"kernel32.dll\x00"
        edata[0x50 : 0x50 + len(module_name)] = module_name
        thunk_blob = bytearray(thunk_size)
        thunk_stride = 16 if self.is64 else 8
        for index, stub in enumerate(stubs):
            entry_rva = thunk_rva + index * thunk_stride
            if entry_rva + thunk_stride > image_size:
                raise _EmuError("fake_kernel32_thunk_overflow")
            if self.is64:
                # FF 25 00000000 + imm64：绝对间接跳转，避免高地址模块 E9 rel32 溢出。
                thunk_blob[index * thunk_stride : index * thunk_stride + 14] = (
                    b"\xFF\x25\x00\x00\x00\x00" + int(stub).to_bytes(8, "little")
                )
                thunk_blob[index * thunk_stride + 14 : index * thunk_stride + 16] = b"\x90\x90"
            else:
                rel = (stub - (base + entry_rva + 5)) & 0xFFFFFFFF
                thunk_blob[index * thunk_stride : index * thunk_stride + 8] = (
                    b"\xE9" + rel.to_bytes(4, "little") + b"\x90\x90\x90"
                )
            self._fake_kernel32_thunks[names[index]] = base + entry_rva
            edata[functions_offset + index * 4 : functions_offset + index * 4 + 4] = (
                entry_rva.to_bytes(4, "little")
            )
            edata[names_offset + index * 4 : names_offset + index * 4 + 4] = name_rvas[index].to_bytes(
                4, "little"
            )
            edata[ordinals_offset + index * 2 : ordinals_offset + index * 2 + 2] = index.to_bytes(
                2, "little"
            )
        edata[12:16] = (0x1050).to_bytes(4, "little")
        edata[16:20] = (1).to_bytes(4, "little")
        edata[20:24] = count.to_bytes(4, "little")
        edata[24:28] = count.to_bytes(4, "little")
        edata[28:32] = (0x1000 + functions_offset).to_bytes(4, "little")
        edata[32:36] = (0x1000 + names_offset).to_bytes(4, "little")
        edata[36:40] = (0x1000 + ordinals_offset).to_bytes(4, "little")
        blob = bytearray(image_size)
        blob[: len(header)] = header
        blob[0x1000 : 0x1000 + len(edata)] = edata
        blob[thunk_rva : thunk_rva + len(thunk_blob)] = thunk_blob
        uc.mem_write(base, bytes(blob))
        if len(_FAKE_KERNEL32_IMAGE_CACHE) >= _FAKE_IMAGE_CACHE_LIMIT:
            _FAKE_KERNEL32_IMAGE_CACHE.clear()
        _FAKE_KERNEL32_IMAGE_CACHE[cache_key] = (
            bytes(blob),
            dict(self._fake_kernel32_thunks),
            thunk_rva,
        )

    def _fake_kernel32_thunk(self, name: str) -> int:
        """为假 kernel32 的导出名取/建一个模块内跳板地址（按需扩展）。"""
        existing = self._fake_kernel32_thunks.get(name)
        if existing is not None:
            return existing
        base = self._fake_kernel32_base
        if not base or not self._fake_kernel32_size:
            return 0
        rva = self._fake_kernel32_thunk_next
        stride = int(getattr(self, "_fake_kernel32_thunk_stride", 8) or 8)
        if rva + stride > self._fake_kernel32_size:
            return 0
        self._fake_kernel32_thunk_next = rva + stride
        stub = self._stub_for(name)
        target = base + rva
        if self.is64:
            code = b"\xFF\x25\x00\x00\x00\x00" + int(stub).to_bytes(8, "little") + b"\x90\x90"
        else:
            rel = (stub - (target + 5)) & 0xFFFFFFFF
            code = b"\xE9" + rel.to_bytes(4, "little") + b"\x90\x90\x90"
        try:
            uc = self._uc
            if uc is None:
                return 0
            uc.mem_write(target, code)
        except UcError:
            return 0
        self._fake_kernel32_thunks[name] = target
        return target

    def _register_fake_module_in_ldr(self, base: int, image_size: int, dll_name: str) -> None:
        """把假 kernel32 挂进 PEB->Ldr 的空链表环，供 x64 的 Ldr 查找使用。"""
        uc = self._uc
        if uc is None or not self._ldr_base or not self._env_extra_base:
            return
        entry = self._env_extra_base
        wide = (dll_name + "\x00").encode("utf-16-le")
        name_ptr = entry + 0x100
        uc.mem_write(name_ptr, wide)
        try:
            if self.is64:
                links = (0x10, 0x20, 0x30)
                for link_offset, ldr_offset in zip((0x00, 0x10, 0x20), links):
                    uc.mem_write(entry + link_offset, (entry + link_offset).to_bytes(8, "little") * 2)
                    uc.mem_write(self._ldr_base + ldr_offset, (entry + link_offset).to_bytes(8, "little") * 2)
                uc.mem_write(entry + 0x30, base.to_bytes(8, "little"))
                uc.mem_write(entry + 0x40, image_size.to_bytes(8, "little"))
                name_struct = (len(wide) - 2).to_bytes(2, "little") + len(wide).to_bytes(2, "little") + b"\x00" * 4 + name_ptr.to_bytes(8, "little")
                uc.mem_write(entry + 0x48, name_struct)
                uc.mem_write(entry + 0x58, name_struct)
            else:
                links = (0x0C, 0x14, 0x1C)
                for link_offset, ldr_offset in zip((0x00, 0x08, 0x10), links):
                    uc.mem_write(entry + link_offset, (entry + link_offset).to_bytes(4, "little") * 2)
                    uc.mem_write(self._ldr_base + ldr_offset, (entry + link_offset).to_bytes(4, "little") * 2)
                uc.mem_write(entry + 0x18, base.to_bytes(4, "little"))
                uc.mem_write(entry + 0x20, image_size.to_bytes(4, "little"))
                name_struct = (len(wide) - 2).to_bytes(2, "little") + len(wide).to_bytes(2, "little") + name_ptr.to_bytes(4, "little")
                uc.mem_write(entry + 0x24, name_struct)
                uc.mem_write(entry + 0x2C, name_struct)
            uc.mem_write(self._ldr_base + 0x04, (1).to_bytes(4, "little"))
        except UcError:
            return

    def _write_raw(self, uc: Uc, addr: int, data: bytes) -> None:
        try:
            uc.mem_write(addr, data)
        except UcError:
            pass

    # ------------------------------------------------------------ IAT 钩子

    def _patch_imports(self) -> None:
        """把 IAT（含延迟导入）每项替换成 hook 页里的哨兵桩地址。"""
        if self.pe is None or self._uc is None:
            return
        ptr = 8 if self.is64 else 4
        patched = 0
        uc = self._uc
        pending_addr = 0
        pending_buf = bytearray()

        def _flush_pending() -> None:
            nonlocal patched, pending_addr, pending_buf
            if not pending_addr:
                return
            try:
                uc.mem_write(pending_addr, bytes(pending_buf))
                patched += len(pending_buf) // ptr
            except UcError:
                pass
            pending_addr = 0
            pending_buf = bytearray()

        for _dll, slot_rva, name in self._imports:
            slot = self.image_base + int(slot_rva)
            if not (self.image_base <= slot < self.image_base + self.image_size):
                continue
            if name in DATA_IMPORT_SYMBOLS:
                # 导出变量（_acmdln/__argv/...）：IAT 槽指向模拟数据单元，而不是函数桩
                cell = self._data_import_value(name)
                if not cell:
                    continue
                value_bytes = cell.to_bytes(ptr, "little")
            else:
                stub_name = name
                # msvbvm60 导出的 _CI*/_adj_*/_all*/_ftol/_aul* 与 MSVC 运行库同名；
                # 导入自 msvcrt/ucrtbase/msvcr*.dll 时必须按普通 CRT 导入处理，
                # 不能误送进 VB6 运行时辅助（否则 _CIacos 这类 CRT 数学函数会绕过
                # API 预算被反复调用几十万次，单个样本白耗数秒）。
                low_dll = str(_dll or "").lower()
                if "msvbvm" not in low_dll and name.startswith(
                    ("_CI", "_adj_", "_all", "_ftol", "_aul", "EVENT_SINK_")
                ):
                    stub_name = f"{_dll}!{name}"
                stub = self._stub_for(stub_name)
                value_bytes = stub.to_bytes(ptr, "little")
            # 连续 IAT 槽合并为一次 mem_write：大 DLL 可把上千次 UC 调用降到几十次。
            if pending_addr and slot == pending_addr + len(pending_buf):
                pending_buf.extend(value_bytes)
            else:
                _flush_pending()
                pending_addr = slot
                pending_buf = bytearray(value_bytes)
        _flush_pending()
        if patched:
            self._notes.append(f"IAT 钩子: {patched} 个导入被替换为模拟桩")
        if not self.is64:
            self._patch_prebound_vb6_entry()


    def _patch_prebound_vb6_entry(self) -> None:
        """VB6 预绑定/导入表被抹除样本的入口修复。

        一些 VB6 样本（或镜像被裁剪/导入目录损坏的变体）入口仍是
        ``push <VBHeader>; call/jmp [IAT]``，但 IAT 槽里保留的是预绑定地址
        （如 0x6600357c）或未重定位 RVA，直接取指会跳到未映射区。这里在
        入口确有 ``VB5!``/``VB6!`` 头时，把入口跳板槽改写到 ThunRTMain 模拟桩，
        让后续仍按指令级 VB6 原生事件过程执行。
        """
        uc = self._uc
        if uc is None or self.is64:
            return
        try:
            entry_bytes = self._read(self.entry, 24)
            if len(entry_bytes) < 6 or entry_bytes[0] != 0x68:
                return
            header_va = int.from_bytes(entry_bytes[1:5], "little")
            if not (self.image_base <= header_va < self.image_base + self.image_size):
                return
            hdr = self._read(header_va, 4)
            if hdr not in (b"VB5!", b"VB6!"):
                return
            slots: set[int] = set()
            for i in range(len(entry_bytes) - 6):
                if entry_bytes[i] == 0xFF and entry_bytes[i + 1] == 0x25:
                    slot = int.from_bytes(entry_bytes[i + 2 : i + 6], "little")
                    if self.image_base <= slot < self.image_base + self.image_size:
                        slots.add(slot)
            if len(entry_bytes) >= 10 and entry_bytes[5] in (0xE8, 0xE9):
                rel = int.from_bytes(entry_bytes[6:10], "little", signed=True)
                target = self.entry + 10 + rel
                tbytes = self._read(target, 16)
                if len(tbytes) >= 6 and tbytes[:2] == b"\xff\x25":
                    slot = int.from_bytes(tbytes[2:6], "little")
                    if self.image_base <= slot < self.image_base + self.image_size:
                        slots.add(slot)
            if not slots:
                return
            # 标准 VB6 样本的入口跳板槽已被导入表修复指向我们的模拟桩（地址位于
            # hook 页，数值通常 < image_base）；这类样本导入表完整，不能把后续
            # 运行时 IAT 槽误判成“预绑定地址”再覆盖成通用桩，否则真实行为全丢。
            if any(self._read_u32(slot) in self._stubs for slot in slots):
                return
            stub = self._stub_for("MSVBVM60!ThunRTMain")
            layout: dict[int, str] | None = None
            layout_base = 0
            for s0 in slots:
                val0 = self._read_u32(s0)
                if not (0x60000000 <= val0 < 0x80000000):
                    continue
                for thun_rva, cand_map in _VB6_RVA_LAYOUTS.items():
                    b0 = (val0 - thun_rva) & 0xFFFFFFFF
                    if (b0 & 0xFFFF) == 0 and 0x60000000 <= b0 < 0x80000000:
                        layout = cand_map
                        layout_base = b0
                        break
                if layout is not None:
                    break
            for slot in slots:
                uc.mem_write(slot, stub.to_bytes(4, "little"))
            # 同一类样本往往整张导入表被抹除/停留在预绑定地址（0x660xxxxx 的 MSVBVM60
            # 或旧系统 DLL 地址、或 .idata 未重定位的 RVA）。把代码里可见的跳板槽
            # 按 MSVBVM60 版本导出布局还原函数名并接到对应运行时辅助桩；无法命名的
            # 槽退到通用桩（首参是 DllFunctionCall 描述符时仍可还原 Declare API 名）。
            generic = self._stub_for("MSVBVM60!__vbaUnknown")
            patched_slots: set[int] = set(slots)
            extra = 0
            named_slots = 0
            scan_len = min(self.image_size, 0x8000)
            raw = self._read(self.image_base, scan_len) or b""
            for i in range(len(raw) - 6):
                if raw[i] == 0xFF and raw[i + 1] == 0x25:
                    slot = int.from_bytes(raw[i + 2 : i + 6], "little")
                    if not (self.image_base <= slot < self.image_base + min(self.image_size, 0x8000)):
                        continue
                    if slot & 3 or slot in patched_slots:
                        continue
                    val = self._read_u32(slot)
                    if val in self._stubs:
                        continue
                    if (0 < val < self.image_base) or (0x60000000 <= val < 0x80000000):
                        target_stub = generic
                        if layout is not None and 0x60000000 <= val < 0x80000000:
                            fn = layout.get((val - layout_base) & 0xFFFFFFFF)
                            if fn and not fn.startswith("ord"):
                                target_stub = self._stub_for(f"MSVBVM60!{fn}")
                                named_slots += 1
                        uc.mem_write(slot, target_stub.to_bytes(4, "little"))
                        patched_slots.add(slot)
                        extra += 1
            resolved_note = f"，按导出布局还原 {named_slots} 个运行时函数名" if named_slots else ""
            self._notes.append(
                f"VB6 预绑定入口修复：入口 push VB5!/VB6! 头，改写 {len(slots)} 个 ThunRTMain 槽、"
                f"{extra} 个运行时跳板槽为指令级模拟入口{resolved_note}"
            )
        except Exception:
            return

    def _wide_aux_arrays(self) -> tuple[int, int]:
        """宽字符版 argv/envp 数组（__wargv/_wenviron 用），与窄字符版互不影响。"""
        cached = getattr(self, "_wide_aux_cache", None)
        if cached:
            return cached
        name_ptr = self._alloc(0x200)
        env_str = self._alloc(0x200)
        argv_arr = self._alloc(0x100)
        env_arr = self._alloc(0x100)
        if not (name_ptr and env_str and argv_arr and env_arr):
            return 0, 0
        self._write_cstr(name_ptr, f"C:\\dreamav\\{self.name}", 250, wide=True)
        self._write_cstr(env_str, "PATH=C:\\Windows\\System32;C:\\Windows", 250, wide=True)
        self._write_ptr(argv_arr, name_ptr)
        self._write_ptr(argv_arr + (8 if self.is64 else 4), 0)
        self._write_ptr(env_arr, env_str)
        self._write_ptr(env_arr + (8 if self.is64 else 4), 0)
        self._wide_aux_cache = (argv_arr, env_arr)
        return argv_arr, env_arr

    def _data_import_value(self, name: str) -> int:
        """数据导入符号（_acmdln / __argv 等导出变量）→ 一个模拟数据单元地址。

        IAT 槽里写这个单元地址；样本 ``mov eax,[iat]; mov esi,[eax]`` 读到的就是
        变量值（命令行字符串指针、argv 数组指针、argc=1 等），而不是 hook 页填充。
        """
        cached = self._data_import_cells.get(name)
        if cached:
            return cached
        cell = self._alloc(0x1000)
        if not cell:
            return 0
        wide = name in ("_wcmdln", "__wargv", "_wenviron", "_wpgmptr")
        if name in ("_acmdln", "_wcmdln"):
            self._write_ptr(cell, self._cmdline_ptr(wide))
        elif name == "__argc":
            self._write_u32(cell, 1)
        elif name in ("__argv", "__wargv"):
            if wide:
                self._write_ptr(cell, self._wide_aux_arrays()[0])
            else:
                self._fill_main_args(0, 0, 0, wide=False)
                self._write_ptr(cell, self._main_args.get("argv_arr", 0))
        elif name in ("_environ", "_wenviron"):
            if wide:
                self._write_ptr(cell, self._wide_aux_arrays()[1])
            else:
                self._fill_main_args(0, 0, 0, wide=False)
                self._write_ptr(cell, self._main_args.get("env_arr", 0))
        elif name in ("_pgmptr", "_wpgmptr"):
            text = self._alloc(0x100)
            if text:
                self._write_cstr(text, f"C:\\dreamav\\{self.name}", 250, wide=wide)
            self._write_ptr(cell, text)
        elif name == "__mb_cur_max":
            self._write_u32(cell, 1)
        # 其余（_adjust_fdiv 等）保持 0
        self._data_import_cells[name] = cell
        return cell

    @staticmethod
    def _import_name(imp, dll: str) -> str:
        try:
            if getattr(imp, "name", None):
                return imp.name.decode("utf-8", "replace")
        except Exception:
            pass
        ordinal = getattr(imp, "ordinal", None)
        return f"{dll}!ordinal_{ordinal}" if ordinal else f"{dll}!unknown"

    def _stub_for(self, name: str) -> int:
        """按 API 名分配（或复用）hook 页桩地址。"""
        key = name if name in API_SPECS or name in ("__vb_object_method__", "__vb_method_return__", "__tls_return__", "__x87_ret__") or name.startswith("__com_") else f"unmodeled:{name}"
        existing = self._stub_by_name.get(key)
        if existing is not None:
            return existing
        if len(self._stubs) >= MAX_STUBS:
            # hook 页用完：复用最后一个通用桩，如实记录
            return self._stub_by_name.get("unmodeled:*", self._hook_base)
        addr = self._hook_base + len(self._stubs) * HOOK_STRIDE
        self._stubs[addr] = key
        self._stub_by_name[key] = addr
        return addr

    def _x87_math_page(self) -> int:
        page = self._x87_page
        if page:
            return page
        page = self._scratch_ptr("x87_math", 0x100)
        if not page:
            return 0
        inbuf = page + 0x60
        outbuf = page + 0x70
        target_slot = page + 0x80
        stage2_slot = page + 0x84
        stage2_stub = self._stub_for("__x87_ret__")
        # 0x00: fstp qword ptr [inbuf]; jmp dword ptr [stage2_slot]
        self._write(page, b"\xdd\x1d" + struct.pack("<I", inbuf)
                    + b"\xff\x25" + struct.pack("<I", stage2_slot))
        # 0x20: fld qword ptr [outbuf]; jmp dword ptr [target_slot]
        self._write(page + 0x20, b"\xdd\x05" + struct.pack("<I", outbuf)
                    + b"\xff\x25" + struct.pack("<I", target_slot))
        self._write(stage2_slot, struct.pack("<I", stage2_stub))
        self._x87_page = page
        return page

    def _x87_eval(self, op: str, vals: tuple[float, ...]) -> float:
        x = vals[0]
        try:
            if op == "sqrt":
                return math.sqrt(x) if x >= 0.0 else float("nan")
            if op == "log":
                if x > 0.0:
                    return math.log(x)
                return float("-inf") if x == 0.0 else float("nan")
            if op == "log10":
                if x > 0.0:
                    return math.log10(x)
                return float("-inf") if x == 0.0 else float("nan")
            if op == "log2":
                if x > 0.0:
                    return math.log2(x)
                return float("-inf") if x == 0.0 else float("nan")
            if op == "exp":
                try:
                    return math.exp(x)
                except OverflowError:
                    return float("inf")
            if op == "acos":
                return math.acos(x) if -1.0 <= x <= 1.0 else float("nan")
            if op == "asin":
                return math.asin(x) if -1.0 <= x <= 1.0 else float("nan")
            if op == "atan":
                return math.atan(x)
            if op == "sin":
                return math.sin(x)
            if op == "cos":
                return math.cos(x)
            if op == "tan":
                return math.tan(x)
            if op == "sinh":
                try:
                    return math.sinh(x)
                except OverflowError:
                    return float("inf") if x > 0 else float("-inf")
            if op == "cosh":
                try:
                    return math.cosh(x)
                except OverflowError:
                    return float("inf")
            if op == "tanh":
                return math.tanh(x)
            if op == "floor":
                return float(math.floor(x)) if math.isfinite(x) else x
            if op == "ceil":
                return float(math.ceil(x)) if math.isfinite(x) else x
            if op == "fabs":
                return abs(x)
            if op == "copysign":
                return math.copysign(x, vals[1])
            if op == "pow":
                try:
                    return math.pow(x, vals[1])
                except OverflowError:
                    return float("inf")
                except ValueError:
                    return float("nan")
            if op == "atan2":
                return math.atan2(x, vals[1])
            if op == "fmod":
                return math.fmod(x, vals[1]) if vals[1] != 0.0 else float("nan")
        except (ValueError, OverflowError):
            return float("nan")
        return x

    def _x87_note_call(self, name: str) -> None:
        try:
            raw = name[len("unmodeled:"):] if name.startswith("unmodeled:") else name
            self._trace.append((raw, (), 0))
            if self._last_api:
                _tk = (self._last_api, raw)
                self._api_transitions[_tk] = self._api_transitions.get(_tk, 0) + 1
            self._last_api = raw
        except Exception:
            pass

    def _x87_schedule_value(self, op: str, vals: tuple[float, ...], retaddr: int, sp: int, cleanup: int) -> None:
        page = self._x87_math_page()
        if not page:
            self._write_return(0)
            self._simulate_ret(cleanup)
            return
        value = self._x87_eval(op, vals)
        self._write(page + 0x70, struct.pack("<d", float(value)))
        self._write(page + 0x80, struct.pack("<I", retaddr))
        self._write_return(0)
        if op == "acos":
            self._fast_reg_write(UC_X86_REG_EDX, 0x27F)
        self._fast_reg_write(UC_X86_REG_ESP, sp + 4 + cleanup)
        self._fast_reg_write(UC_X86_REG_EIP, page + 0x20)

    def _x87_schedule_st0(self, op: str, retaddr: int, sp: int, cleanup: int) -> None:
        page = self._x87_math_page()
        if not page:
            self._write_return(0)
            self._simulate_ret(cleanup)
            return
        self._x87_pending = (op, retaddr, sp, cleanup)
        self._fast_reg_write(UC_X86_REG_EIP, page)

    def _finish_x87_math(self) -> None:
        pending = self._x87_pending
        self._x87_pending = None
        page = self._x87_page
        if not pending or not page:
            return
        op, retaddr, sp, cleanup = pending
        raw = self._read(page + 0x60, 8)
        if raw is None or len(raw) < 8:
            x = float("nan")
        else:
            x = struct.unpack("<d", raw)[0]
        value = self._x87_eval(op, (x,))
        self._write(page + 0x70, struct.pack("<d", float(value)))
        self._write(page + 0x80, struct.pack("<I", retaddr))
        self._write_return(0)
        if op == "acos":
            self._fast_reg_write(UC_X86_REG_EDX, 0x27F)
        self._fast_reg_write(UC_X86_REG_ESP, sp + 4 + cleanup)
        self._fast_reg_write(UC_X86_REG_EIP, page + 0x20)

    def _x87_native_ops(self) -> dict[str, bytes]:
        pow2 = "d9c0d9fcd8e1d9c9d9f0d9e8dec1d9fdddd9"
        return {
            "log": bytes.fromhex("d9edd9c9d9f1"),
            "log2": bytes.fromhex("d9e8d9c9d9f1"),
            "log10": bytes.fromhex("d9ecd9c9d9f1"),
            "exp": bytes.fromhex("d9eadec9" + pow2),
            "sqrt": bytes.fromhex("d9fa"),
            "sin": bytes.fromhex("d9fe"),
            "cos": bytes.fromhex("d9ff"),
            "tan": bytes.fromhex("d9f2ddd8"),
            "atan": bytes.fromhex("d9e8d9f3"),
            "acos": bytes.fromhex("d9c0d8c8d9e8dee1d9fad9c9d9f3"),
            "asin": bytes.fromhex("d9c0d8c8d9e8dee1d9fad9f3"),
            "fabs": bytes.fromhex("d9e1"),
        }

    def _x87_native_stub(self, mode: str, op: str) -> bytes | None:
        ops = self._x87_native_ops()
        side = b"\xba\x7f\x02\x00\x00" if op == "acos" else b""
        if mode == "st0":
            body = ops.get(op)
            return body + side + b"\xc3" if body else None
        if mode in ("d1", "f1"):
            body = ops.get(op)
            if not body:
                return None
            load = bytes.fromhex("dd442404" if mode == "d1" else "d9442404")
            return load + body + side + b"\xc3"
        if mode in ("d2", "f2"):
            if op == "atan2":
                if mode == "d2":
                    return bytes.fromhex("dd442404dd44240cd9f3c3")
                return bytes.fromhex("d9442404d9442408d9f3c3")
            if op == "pow":
                pow2 = "d9c0d9fcd8e1d9c9d9f0d9e8dec1d9fdddd9"
                if mode == "d2":
                    return bytes.fromhex("dd44240cdd442404d9f1" + pow2 + "c3")
                return bytes.fromhex("d9442408d9442404d9f1" + pow2 + "c3")
        return None

    def _patch_x87_stub(self, code: bytes) -> None:
        try:
            stub = self._pc()
            if stub in self._x87_patched:
                return
            if not (self._hook_base <= stub < self._hook_base + HOOK_SIZE):
                return
            uc = self._uc
            if uc is None:
                return
            page = self._scratch_ptr("x87_native", 0x1000)
            if not page:
                return
            off = self._x87_native_next
            size = len(code)
            if off + size > 0x1000:
                return
            target = page + off
            if not self._write(target, code):
                return
            self._x87_native_next = (off + size + 15) & ~15
            rel = target - (stub + 5)
            if not (-0x80000000 <= rel <= 0x7FFFFFFF):
                return
            uc.mem_write(stub, b"\xe9" + struct.pack("<i", rel)
                         + b"\x90" * (HOOK_STRIDE - 5))
            uc.ctl_remove_cache(stub, stub + HOOK_STRIDE)
            self._x87_patched.add(stub)
        except Exception:
            pass

    def _try_x87_math_api(self, name: str) -> bool:
        raw = name[len("unmodeled:"):] if name.startswith("unmodeled:") else name
        short = raw.rsplit("!", 1)[-1].lower()
        op: str | None = None
        mode: str | None = None
        if short.startswith("_ci"):
            key = short[3:]
            if key in _X87_ST0_UNARY:
                op = key
                mode = "st0"
        elif short in _X87_DOUBLE_UNARY:
            op = short
            mode = "d1"
        elif short in _X87_FLOAT_UNARY:
            op = short[:-1]
            mode = "f1"
        elif short in _X87_DOUBLE_BINARY:
            op = short
            mode = "d2"
        elif short in _X87_FLOAT_BINARY:
            op = short[:-1]
            mode = "f2"
        if not op or not mode:
            return False
        native = self._x87_native_stub(mode, op)
        if native is not None:
            self._patch_x87_stub(native)
        sp = self._sp()
        retaddr = self._read_ptr(sp)
        cleanup = self._estimate_cleanup(retaddr)
        self._x87_note_call(name)
        if mode == "st0":
            self._x87_schedule_st0(op, retaddr, sp, cleanup)
            return True
        if mode in ("d1", "f1"):
            size = 8 if mode == "d1" else 4
            raw_arg = self._read(sp + 4, size)
            if raw_arg is None or len(raw_arg) < size:
                vals = (float("nan"),)
            elif mode == "d1":
                vals = (struct.unpack("<d", raw_arg)[0],)
            else:
                vals = (float(struct.unpack("<f", raw_arg)[0]),)
            self._x87_schedule_value(op, vals, retaddr, sp, cleanup)
            return True
        size = 8 if mode == "d2" else 4
        raw1 = self._read(sp + 4, size)
        raw2 = self._read(sp + 4 + size, size)
        try:
            if mode == "d2":
                v1 = struct.unpack("<d", raw1)[0] if raw1 and len(raw1) >= size else float("nan")
                v2 = struct.unpack("<d", raw2)[0] if raw2 and len(raw2) >= size else float("nan")
            else:
                v1 = float(struct.unpack("<f", raw1)[0]) if raw1 and len(raw1) >= size else float("nan")
                v2 = float(struct.unpack("<f", raw2)[0]) if raw2 and len(raw2) >= size else float("nan")
        except Exception:
            v1 = v2 = float("nan")
        self._x87_schedule_value(op, (v1, v2), retaddr, sp, cleanup)
        return True

    def _install_hooks(self) -> None:
        uc = self._uc
        assert uc is not None
        # API 桩页使用 UD2 + 非法指令钩子：未命中桩时零回调开销，
        # 也不会像 UC_HOOK_CODE 那样拖慢全部 JIT 代码块。
        uc.hook_add(UC_HOOK_INSN_INVALID, self._on_invalid_insn)
        try:
            uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._on_reserved_unmapped)
        except UcError:
            pass
        # 读取 hook 页（返回哨兵/桩区）作为数据：正常样本不会碰这块模拟器内部内存；
        # 少数壳/蠕虫会读取入口返回地址附近的「调用方代码字节」来校验是否处于真实
        # Windows 加载器环境（例如期待 kernel32!BaseProcessStart 附近的 0x90 NOP）。
        # 只记录不拦截；异常收尾时据此如实归类为 legacy_nt 环境探测失败。
        try:
            uc.hook_add(
                UC_HOOK_MEM_READ,
                self._on_hook_page_read,
                begin=self._hook_base,
                end=self._hook_base + HOOK_SIZE - 1,
            )
        except UcError:
            pass
        if self.track_writes:
            if self.write_scope == "image_heap":
                # 只跟踪镜像与堆：栈写入（push/pop）与 OEP 判定无关，去掉后
                # 解压循环的 Python 回调量大幅下降。
                uc.hook_add(
                    UC_HOOK_MEM_WRITE,
                    self._on_mem_write,
                    begin=self.image_base,
                    end=self.image_base + self.image_size - 1,
                )
                uc.hook_add(
                    UC_HOOK_MEM_WRITE,
                    self._on_mem_write,
                    begin=self._heap_base,
                    end=self._heap_base + HEAP_ARENA_SIZE - 1,
                )
            else:
                uc.hook_add(UC_HOOK_MEM_WRITE, self._on_mem_write)
        if self.detect_oep:
            hook_type = UC_HOOK_BLOCK if self.oep_hook == "block" else UC_HOOK_CODE
            ep_rva = self.entry - self.image_base
            for section in self._sections:
                if not section["writable"]:
                    continue
                size = max(section["vsize"], section["raw_size"])
                if size <= 0:
                    continue
                if (
                    self.oep_skip_entry_section
                    and section["va"] <= ep_rva < section["va"] + size
                ):
                    # 入口 stub 所在的节区就是解压循环本身；不在这里挂钩子，
                    # 能把逐块/逐指令回调降下来。真 OEP 落在同一节的情况由
                    # 「收尾镜像 + 候选过滤」兜底。
                    continue
                start = self.image_base + section["va"]
                end = min(self.image_base + self.image_size, start + size) - 1
                if end > start:
                    uc.hook_add(hook_type, self._on_oep_code, begin=start, end=end)
            # 堆区：VirtualAlloc 出来的可执行内存也要能识别 write→execute
            if not self.oep_skip_heap:
                uc.hook_add(
                    hook_type,
                    self._on_oep_code,
                    begin=self._heap_base,
                    end=self._heap_base + HEAP_ARENA_SIZE - 1,
                )
        if self.fake_system:
            # 通用反-反虚拟机：VMProtect/Themida 常检查 CPUID hypervisor 位。
            # Unicorn 2.1.4 的 UC_HOOK_INSN 仅支持 CPUID/IN/OUT/SYSCALL，
            # RDTSC/RDTSCP 会抛 UC_ERR_ARG（曾整段被 except 静默跳过，导致 RDTSC
            # 直接暴露宿主真实 TSC，间隔动辄数十万周期，触发反调试陷阱）。
            try:
                uc.hook_add(UC_HOOK_INSN, self._on_cpuid, None, 1, 0, UC_X86_INS_CPUID)
            except UcError:
                pass
            self._install_rdtsc_hooks(uc)
        # 零页探测：TEB 被迫放在 0 页（unicorn 不认 FS_BASE），但真实 Windows 上
        # 非 fs:/gs: 前缀指令读写 0..0xFFF 是访问违例（壳常用「mov [0], eax」触发
        # SEH）。这里截获这种访问：停下、还原字节，按 ACCESS_VIOLATION 交给 SEH。
        try:
            uc.hook_add(
                UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                self._on_lo_page,
                begin=0,
                end=PAGE - 1,
            )
        except UcError:
            pass

    def _install_rdtsc_hooks(self, uc: Uc) -> None:
        """给镜像可执行节区中的 RDTSC(0F 31)/RDTSCP(0F 01 F9) 安装定点代码钩子。

        Unicorn 2.1.4 不支持用 UC_HOOK_INSN 拦截 RDTSC；这里只对命中指令地址
        加 UC_HOOK_CODE（不是逐指令钩子），命中时写入虚拟 TSC 并跳过原指令。

        性能要点：Unicorn 只要挂上任意 UC_HOOK_CODE，即使钩子范围从未执行，JIT
        也会逐块检查钩子。黑样本可执行节区里 `0F 31` 字节模式极常见（多为立即数/
        数据的偶然命中），若全部挂钩会把平均模拟速度拖慢 2~3 倍。反调试计时检查
        一定会在同一小段代码内连续读取两次时戳（RDTSC…RDTSC），因此只给同一节区
        64 字节内成对出现的候选安装钩子，并限制单样本钩子数量；单次孤立候选不挂
        钩，直接走无钩子的快速路径。运行到钩子地址时 `_on_rdtsc_at` 仍会做字节核验，
        跨指令假阳性会被放行。
        """
        try:
            hook_addrs: set[int] = set()
            max_hooks = 4
            pair_window = 32
            section_align = int(getattr(self.pe.OPTIONAL_HEADER, "SectionAlignment", 0) or 0)
            ranges: list[tuple[int, int, int, int]] = []
            for section in self._sections:
                if int(section.get("chars", 0)) & 0x20000000:
                    va = int(section["va"])
                    size = int(section.get("vsize") or 0) or int(section.get("raw_size") or 0)
                    size = min(size, self.image_size - va)
                    if size > 0:
                        ranges.append((
                            va,
                            size,
                            int(section.get("raw_ptr") or 0),
                            int(section.get("raw_size") or 0),
                        ))
            if not ranges:
                ranges = [(0, self.image_size, 0, 0)]
            for va, size, raw_ptr, raw_size in ranges:
                local: list[tuple[int, int]] = []
                # 大节区直接扫原始文件 bytes，省掉 uc.mem_read 复制整节（几十 MB
                # 的系统 DLL 每样本可省 5~12ms）；小/畸形节区仍从 Unicorn 内存扫，
                # 保持与打桩后内容逐字节一致。
                used_file_scan = False
                if raw_size > 0 and size >= 0x80000 and raw_ptr < len(self.data):
                    if section_align and section_align < PAGE:
                        va_adj = va
                        raw_adj = raw_ptr if raw_ptr == va else raw_ptr & ~0x1FF
                    else:
                        va_adj = va & ~(PAGE - 1)
                        raw_adj = raw_ptr & ~0x1FF
                    src = raw_adj + (va - va_adj)
                    if 0 <= src < len(self.data):
                        scan_start = src
                        scan_end = min(len(self.data), src + raw_size, src + size)
                        base_off = self.image_base + va - src
                        if scan_end > scan_start:
                            used_file_scan = True
                            start = scan_start
                            while True:
                                idx = self.data.find(b"\x0f\x31", start, scan_end)
                                if idx < 0:
                                    break
                                local.append((base_off + idx, 2))
                                start = idx + 2
                            start = scan_start
                            while True:
                                idx = self.data.find(b"\x0f\x01\xf9", start, scan_end)
                                if idx < 0:
                                    break
                                local.append((base_off + idx, 3))
                                start = idx + 3
                if not used_file_scan:
                    try:
                        blob = bytes(uc.mem_read(self.image_base + va, size))
                    except Exception:
                        continue
                    start = 0
                    while True:
                        idx = blob.find(b"\x0f\x31", start)
                        if idx < 0:
                            break
                        local.append((self.image_base + va + idx, 2))
                        start = idx + 2
                    start = 0
                    while True:
                        idx = blob.find(b"\x0f\x01\xf9", start)
                        if idx < 0:
                            break
                        local.append((self.image_base + va + idx, 3))
                        start = idx + 3
                if len(local) < 2:
                    continue
                local.sort()
                for i, (addr, length) in enumerate(local):
                    near_prev = i > 0 and addr - local[i - 1][0] <= pair_window
                    near_next = (
                        i + 1 < len(local)
                        and local[i + 1][0] - addr <= pair_window
                    )
                    if near_prev or near_next:
                        hook_addrs.add(addr)
                        if len(hook_addrs) >= max_hooks:
                            break
                if len(hook_addrs) >= max_hooks:
                    break
            # 注册定点钩子；RDTSCP 为 3 字节，按注册时内存字节决定范围。
            for addr in sorted(hook_addrs)[:max_hooks]:
                try:
                    if bytes(uc.mem_read(addr, 2)) == b"\x0f\x31":
                        length = 2
                    elif bytes(uc.mem_read(addr, 3)) == b"\x0f\x01\xf9":
                        length = 3
                    else:
                        continue
                    uc.hook_add(UC_HOOK_CODE, self._on_rdtsc_at, None, addr, addr + length - 1)
                except UcError:
                    break
        except Exception:
            pass

    def _on_rdtsc_at(self, uc: Uc, address: int, size: int, user_data: Any) -> None:
        # 扫描是按字节模式做的，可能命中“前一指令立即数/位移 + 后一指令操作码”的
        # 跨指令假阳性；执行到该地址时必须先核实当前内存里的指令确实是 RDTSC/
        # RDTSCP，否则直接放行原指令，绝不能盲目跳过 2/3 字节。
        try:
            head = bytes(uc.mem_read(address, 2))
        except Exception:
            return
        if head == b"\x0f\x31":
            length = 2
        else:
            try:
                if bytes(uc.mem_read(address, 3)) == b"\x0f\x01\xf9":
                    length = 3
                else:
                    return
            except Exception:
                return
        # 每次 RDTSC 只前进约一条指令的周期数（64）：多数反调试用 0x1000/0x10000
        # 作为“两次 RDTSC 间隔过大说明被调试器拖慢”的阈值；若步进过大（如 0x1000）
        # 每次测量都会触发误判。真实 CPU 连续两条 RDTSC 通常在几十个周期内。
        self._tsc = (self._tsc + 0x40) & 0xFFFFFFFFFFFFFFFF
        if self.is64:
            uc.reg_write(UC_X86_REG_RAX, self._tsc & 0xFFFFFFFF)
            uc.reg_write(UC_X86_REG_RDX, (self._tsc >> 32) & 0xFFFFFFFF)
            if length == 3:
                uc.reg_write(UC_X86_REG_RCX, 0)
            uc.reg_write(UC_X86_REG_RIP, (address + length) & 0xFFFFFFFFFFFFFFFF)
        else:
            uc.reg_write(UC_X86_REG_EAX, self._tsc & 0xFFFFFFFF)
            uc.reg_write(UC_X86_REG_EDX, (self._tsc >> 32) & 0xFFFFFFFF)
            if length == 3:
                uc.reg_write(UC_X86_REG_ECX, 0)
            uc.reg_write(UC_X86_REG_EIP, (address + length) & 0xFFFFFFFF)

    def _on_cpuid(self, uc: Uc, user_data: Any) -> None:
        if self.is64:
            eax, ebx, ecx, edx = (
                UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
            )
        else:
            eax, ebx, ecx, edx = (
                UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
            )
        leaf = uc.reg_read(eax) & 0xFFFFFFFF
        # Unicorn 的 TCG 不支持 AVX/VEX 指令（例如 Delphi/MSVC 运行时根据 CPUID
        # 选择 vmovups ymm 分派路径会直接 UC_ERR_INSN_INVALID）。CPUID 必须只宣告
        # 模拟器真正支持的 SSE/SSE2/SSE3/SSSE3/SSE4.1/SSE4.2：清掉 XSAVE(26)、
        # OSXSAVE(27)、AVX(28)、F16C(29) 与 FMA(12) 位，让运行库走 SSE 路径。
        # 原值 0x7FFAFBFF -> 0x43FAEBFF。
        values = {
            0: (0x16, 0x756E6547, 0x6C65746E, 0x49656E69),  # GenuineIntel
            1: (0x000306A9, 0x00100800, 0x43FAEBFF, 0xBFEBFBFF),
            0x80000000: (0x80000008, 0, 0, 0),
            0x80000001: (0x00000000, 0, 0x00000001, 0x28100800),
        }.get(leaf, (0, 0, 0, 0))
        for register, value in zip((eax, ebx, ecx, edx), values):
            uc.reg_write(register, value & 0xFFFFFFFF)
        return True

    def _on_rdtsc(self, uc: Uc, user_data: Any) -> None:
        # 每次 RDTSC 只前进约一条指令的周期数（64）：多数反调试用 0x1000/0x10000
        # 作为“两次 RDTSC 间隔过大说明被调试器拖慢”的阈值；若步进过大（如 0x1000）
        # 每次测量都会触发误判。真实 CPU 连续两条 RDTSC 通常在几十个周期内。
        self._tsc = (self._tsc + 0x40) & 0xFFFFFFFFFFFFFFFF
        if self.is64:
            uc.reg_write(UC_X86_REG_RAX, self._tsc & 0xFFFFFFFF)
            uc.reg_write(UC_X86_REG_RDX, (self._tsc >> 32) & 0xFFFFFFFF)
        else:
            uc.reg_write(UC_X86_REG_EAX, self._tsc & 0xFFFFFFFF)
            uc.reg_write(UC_X86_REG_EDX, (self._tsc >> 32) & 0xFFFFFFFF)
        return True

    def _on_rdtscp(self, uc: Uc, user_data: Any) -> None:
        self._on_rdtsc(uc, user_data)
        uc.reg_write(UC_X86_REG_ECX if not self.is64 else UC_X86_REG_RCX, 0)
        return True

    # ------------------------------------------------------------ 零页探测 / SEH

    @staticmethod
    def _has_fs_prefix(raw: bytes) -> bool:
        """指令是否带 FS/GS 段前缀（TEB/PEB 访问）。raw 为指令起始若干字节。"""
        for byte in raw[:6]:
            if byte in (0x64, 0x65):
                return True
            if byte in (0x26, 0x2E, 0x36, 0x3E, 0x66, 0x67, 0xF0, 0xF2, 0xF3):
                continue
            return False
        return False

    def _on_reserved_unmapped(self, uc: Uc, access: int, address: int, size: int, value: int, user_data: Any) -> bool:
        """访问大块保留区中尚未落页的虚拟页时按需映射（Go 运行时的 512MB 保留区等）。"""
        owner = 0
        owner_size = 0
        for base, rsize in self._reserved.items():
            if base <= address < base + rsize:
                owner = base
                owner_size = rsize
                break
        if not owner:
            return False
        try:
            start = address & ~(PAGE - 1)
            need_end = (address + max(int(size or 1), 1) + PAGE - 1) & ~(PAGE - 1)
            # 一次触页通常意味着即将连续使用相邻页（Go 堆/栈增长）：按 256KB 批量映射，
            # 避免逐页 mem_map（每次 ~0.4ms）把 800 页的初始化拖到 300ms 以上。
            batch = 0x40000
            chunk_start = max(owner, start & ~(batch - 1))
            chunk_end = min(owner + owner_size, max(need_end, chunk_start + batch))
            chunk_end = (chunk_end + PAGE - 1) & ~(PAGE - 1)
            page = chunk_start
            while page < chunk_end:
                if page in self._reserved_pages:
                    page += PAGE
                    continue
                run_start = page
                while page < chunk_end and page not in self._reserved_pages:
                    page += PAGE
                try:
                    uc.mem_map(run_start, page - run_start, UC_PROT_ALL)
                except UcError:
                    # 部分已映射（例如与其它机制重叠）时退回逐页补洞
                    for single in range(run_start, page, PAGE):
                        if single in self._reserved_pages:
                            continue
                        try:
                            uc.mem_map(single, PAGE, UC_PROT_ALL)
                        except UcError:
                            pass
                        self._reserved_pages.add(single)
                        self._page_owner[single] = owner
                    continue
                for mapped_page in range(run_start, page, PAGE):
                    self._reserved_pages.add(mapped_page)
                    self._page_owner[mapped_page] = owner
            return True
        except Exception:
            return False

    def _reserve_virtual(self, size: int) -> int:
        size = (int(size or 0) + PAGE - 1) & ~(PAGE - 1)
        if size <= 0:
            return 0
        if self.is64:
            base = (self._reserved_next + 0xFFFF) & ~0xFFFF
            step = (size + 0xFFFF) & ~0xFFFF
            while self._range_overlaps(base, size):
                base += step
            self._reserved[base] = size
            self._reserved_next = base + size + 0x100000
            return base
        # x86（如 Go 386 运行时、自管堆的加壳样本）：在 32 位用户地址空间内保留
        # 虚拟区间，不与模拟堆/镜像/栈/假模块冲突；实际页访问由缺页钩子按需映射。
        limit = 0x7FFE0000
        step = max(size, 0x10000)

        def _try_reserve(start: int) -> int:
            base = (int(start) + 0xFFFF) & ~0xFFFF
            if base < 0x10000:
                base = 0x10000
            while base + size <= limit:
                conflict = self._range_conflict_end(base, size)
                if not conflict:
                    return base
                base = (conflict + 0xFFFF) & ~0xFFFF
            return 0

        base = _try_reserve(self._reserved_next_low)
        if not base:
            # 高水位放不下时，从镜像末尾之后重新寻找低地址空隙（真实系统 bottom-up 分配）。
            low_start = max(0x10000, self.image_base + self.image_size)
            base = _try_reserve(low_start)
            if not base:
                base = _try_reserve(self._reserved_next_low + step) if step else 0
        if not base:
            return 0
        self._reserved[base] = size
        self._reserved_next_low = max(self._reserved_next_low, base + size + 0x100000)
        return base

    def _reserved_base(self, address: int) -> int:
        for base, rsize in self._reserved.items():
            if base <= address < base + rsize:
                return base
        return 0

    def _ensure_reserved_mapped(self, address: int, size: int = 1) -> bool:
        """把已 MEM_RESERVE 的页真正映射进 Unicorn，供 API 桩/读写/执行使用。

        之前固定地址 VirtualAlloc(MEM_RESERVE) 只登记在 _reserved，依赖 Unicorn 的
        缺页钩子按需落页；但 Python 侧 memcpy/WriteProcessMemory 等 _write 不走
        缺页钩子，写入失败会让解包器拿不到解密后的代码（随后跳到零页/空内存），
        表现为样本直接退出或假崩溃。这里在保留/提交时补齐实际页映射。
        """
        owner = self._reserved_base(address)
        if not owner:
            return False
        uc = self._uc
        if uc is None:
            return False
        rsize = self._reserved.get(owner, 0)
        start = address & ~(PAGE - 1)
        end = min(owner + rsize, (address + max(int(size or 1), 1) + PAGE - 1) & ~(PAGE - 1))
        if end <= start:
            return False
        page = start
        while page < end:
            if page in self._reserved_pages:
                page += PAGE
                continue
            run_start = page
            while page < end and page not in self._reserved_pages:
                page += PAGE
            try:
                uc.mem_map(run_start, page - run_start, UC_PROT_ALL)
            except UcError:
                # 可能已有其他映射覆盖了其中部分页，退化为逐页补洞
                for single in range(run_start, page, PAGE):
                    if single in self._reserved_pages:
                        continue
                    try:
                        uc.mem_map(single, PAGE, UC_PROT_ALL)
                    except UcError:
                        pass
                    self._reserved_pages.add(single)
                    self._page_owner[single] = owner
                continue
            for mapped_page in range(run_start, page, PAGE):
                self._reserved_pages.add(mapped_page)
                self._page_owner[mapped_page] = owner
        return True

    def _on_lo_page(self, uc: Uc, access: int, address: int, size: int, value: int, user_data: Any) -> bool:
        if self._stop_requested or self._lo_fault is not None:
            return True
        try:
            pc = self._pc()
        except UcError:
            return True
        has_fs = self._fs_prefix_cache.get(pc)
        if has_fs is None:
            try:
                raw = bytes(uc.mem_read(pc, 6))
            except UcError:
                return True
            has_fs = self._has_fs_prefix(raw)
            if len(self._fs_prefix_cache) < 65536:
                self._fs_prefix_cache[pc] = has_fs
        if has_fs:
            return True
        old = b""
        try:
            old = bytes(uc.mem_read(address, min(int(size or 1), 8)))
        except UcError:
            pass
        is_write = access in (UC_MEM_WRITE, UC_MEM_WRITE_UNMAPPED, UC_MEM_WRITE_PROT)
        self._lo_fault = {
            "pc": pc,
            "addr": address,
            "size": size,
            "write": is_write,
            "old": old,
        }
        # unicorn 的 emu_stop 会让当前指令执行完：写入已在 hook 内快照，稍后回滚
        try:
            uc.emu_stop()
        except UcError:
            pass
        return True

    def _on_invalid_insn(self, uc: Uc, user_data: Any) -> bool:
        """API 桩槽里的 UD2 触发：派发对应 API 桩并改走到返回地址。

        返回 True 让 Unicorn 从钩子改写后的 PC 继续执行；非桩区非法指令返回
        False，保持原有 UC_ERR_INSN_INVALID 异常处理路径不变。
        """
        try:
            pc = self._pc()
        except Exception:
            return False
        if not (self._hook_base <= pc < self._hook_base + HOOK_SIZE):
            return False
        self._on_hook_page(uc, pc, 2, None)
        try:
            new_pc = self._pc()
        except Exception:
            new_pc = pc
        if new_pc == pc:
            if self._stop_requested:
                try:
                    uc.emu_stop()
                except UcError:
                    pass
                return True
            return False
        return True

    def _on_hook_page_read(self, uc: Uc, access: int, address: int, size: int, value: int, user_data: Any) -> None:
        """记录样本把 hook 页/返回哨兵区当数据读取的行为（反模拟探测线索）。"""
        if self._hook_page_probe is None:
            try:
                pc = self._pc()
            except Exception:
                pc = 0
            self._hook_page_probe = (pc, int(address))

    def _on_hook_page(self, uc: Uc, address: int, size: int, user_data: Any) -> None:
        if self._stop_requested:
            return
        # Unicorn 的 timeout 只统计仿真执行时间，不包含 Python API 桩耗时；
        # API 密集循环（如逐字节 FileRead/时间查询）可能在单次 emu_start 内
        # 远超 wall-clock 预算。这里每 32 次 API 抽样检查真实 CPU 时钟硬截断，
        # 既限制超时漂移（<1ms），又避免每次 API 都调用 process_time 的开销。
        if (self._api_calls & 31) == 0 and self._time_budget_exhausted():
            _overrun_limit = max(int(self.budget.max_insns or 0), int(self.stall_extend_insns or 0))
            if (
                not getattr(self, "_pure_compute_overrun", False)
                and (
                    (self._insns >= 20_000_000 and self._api_calls <= 256)
                    or int(getattr(self, "_first_api_insns", 0) or 0) >= 20_000_000
                )
            ):
                # 超长纯计算（壳解密/自解压）后首批 API 才在单次 chunk 内出现，
                # 时间线可能已在进入本 hook 前越过而循环边界尚未来得及打标：
                # 首个 API 发生在超过2000万条指令之后时补打标，放行到指令上限。
                self._pure_compute_overrun = True
            _overrun_ok = (
                getattr(self, "_pure_compute_overrun", False)
                and _overrun_limit > 0
                and self._insns < _overrun_limit
            )
            if not _overrun_ok:
                self._stop_requested = True
                self._stop_reason = "max_seconds"
                try:
                    uc.emu_stop()
                except UcError:
                    pass
                return
        name = self._stubs.get(address)
        if self._thread_depth > 0 and self._reentry_stack and name:
            # Go runtime（windows/amd64）的 stop-the-world/GC 会通过
            # SuspendThread+GetThreadContext 反复抢占线程；同步线程模拟里它与主线程
            # 互斥，会无限占用 API 预算直到主线程永远跑不到载荷。识别这种循环后把
            # 该线程当作 parked 隔离回调用者（不误伤做文件/网络/进程行为的载荷线程）。
            ctx = self._reentry_stack[-1]
            if ctx.get("kind") == "thread":
                if name == "SuspendThread":
                    ctx["suspend_calls"] = int(ctx.get("suspend_calls", 0)) + 1
                elif name == "GetThreadContext":
                    ctx["getctx_calls"] = int(ctx.get("getctx_calls", 0)) + 1
                elif name == "SetWaitableTimer":
                    ctx["timer_waits"] = int(ctx.get("timer_waits", 0)) + 1
                elif name in ("WaitForSingleObject", "NtWaitForSingleObject") and int(ctx.get("timer_waits", 0)) >= 128:
                    # Go runtime 的后台 sysmon/GC 线程是「定时等待」无限循环；真实
                    # Windows 里它和主线程并发，这里同步进入后会永远占住模拟。把
                    # 它当作 parked 线程隔离、恢复 CreateThread 调用者继续跑主线程；
                    # 仅当线程入口以来没有产生任何业务行为事件时才隔离，避免误杀
                    # 真正“休眠等待后执行载荷”的恶意工作线程。
                    if int(ctx.get("own_business", 0)) <= 0 and self._abort_thread("background_timer_thread", self._pc()):
                        return
                if int(ctx.get("suspend_calls", 0)) >= 2 and int(ctx.get("getctx_calls", 0)) >= 2:
                    # Go runtime sysmon 的抢占线程会反复
                    # SuspendThread/GetThreadContext/ResumeThread 另一个线程并短睡；
                    # 同步线程模型下主线程被冻结在 CreateThread 里，这个循环永远
                    # 等不到主线程到达安全点。没有业务事件且已连续抢占两轮，即可
                    # 判定为运行时后台线程，park 它并恢复主线程继续跑 Go 初始化/载荷。
                    if int(ctx.get("own_business", 0)) <= 0:
                        if self._abort_thread("runtime_preempt_thread", self._pc()):
                            return
                if int(ctx.get("suspend_calls", 0)) >= 48 and int(ctx.get("getctx_calls", 0)) >= 48:
                    # 兜底：产生了业务事件但仍在抢占循环里的线程，避免白耗预算。
                    if self._abort_thread("go_stw_thread", self._pc()):
                        return
                    self._stop_requested = True
                    self._stop_reason = "max_api_calls"
                    try:
                        uc.emu_stop()
                    except UcError:
                        pass
                    return
        if name is None:
            self._stop_requested = True
            self._stop_reason = f"bad_hook_entry:0x{address:x}"
            uc.emu_stop()
            return
        if name == "__reentry_return__":
            # 内部重入桩：CRT 初始化回调 ret 回到这里，继续派发下一个回调或返回调用者。
            self._on_reentry_return(uc)
            return
        if name == "__seh_return__":
            # SEH 异常处理器返回：按 EAX 处置码恢复上下文 / 继续搜索下一个处理器。
            self._on_seh_return(uc)
            return
        if name == "__tls_return__":
            self._on_tls_return(uc)
            return
        if name == "__x87_ret__":
            self._finish_x87_math()
            return
        if name == "__vb_object_method__":
            # 假 VB6 对象的 COM 方法（AddRef/属性 getter 等）：安全返回 0 并清理调用参数。
            # 若参数里有栈上的输出槽且当前为 0，按「属性 getter 返回对象」写入假对象，
            # 让后续对返回对象的连续属性/方法调用有可解引用的 vtable。
            sp = self._sp()
            fake_obj = self._vb_fake_this
            if fake_obj and not self.is64:
                for index in range(1, 5):
                    ptr = self._read_u32(sp + 4 * index)
                    if self._stack_base <= ptr < self._stack_base + STACK_SIZE:
                        old_val = self._read_u32(ptr)
                        if old_val < 0x10000:
                            # 输出槽为空或明显非法值（VB 未初始化局部槽/残留），视为对象 getter 输出
                            self._write(ptr, (fake_obj & 0xFFFFFFFF).to_bytes(4, "little"))
            retaddr = self._read_ptr(sp)
            cleanup = 0 if self.is64 else self._estimate_cleanup(retaddr)
            self._write_return(0)
            self._simulate_ret(cleanup)
            return
        if name.startswith("__com_stream_"):
            # 假 IStream（CreateStreamOnHGlobal）vtable 方法。
            try:
                parts = name.split("__com_stream_", 1)[1].split("_")
                slot = int(parts[0])
                nargs = int(parts[1])
            except Exception:
                slot, nargs = 2, 1
            stream = getattr(self, "_fake_stream_obj", 0) or self._fake_istream()
            is64 = self.is64
            uc = self._uc
            sp0 = self._sp()

            def _st_arg(i: int) -> int:
                if is64:
                    if i == 0:
                        return int(uc.reg_read(UC_X86_REG_RCX))
                    if i == 1:
                        return int(uc.reg_read(UC_X86_REG_RDX))
                    if i == 2:
                        return int(uc.reg_read(UC_X86_REG_R8))
                    if i == 3:
                        return int(uc.reg_read(UC_X86_REG_R9))
                    return self._read_ptr(sp0 + 0x28 + (i - 4) * 8) or 0
                return self._read_u32(sp0 + 4 * (i + 1)) or 0

            ret = 0
            if slot == 0:
                ppv = _st_arg(2)
                if ppv:
                    self._write_ptr(ppv, stream)
            elif slot == 1:
                ret = 2
            elif slot == 2:
                ret = 1
            elif slot == 3:  # Read(pv, cb, pcbRead)
                pv, cb, pcb = _st_arg(1), int(_st_arg(2)), _st_arg(3)
                buf = getattr(self, "_fake_stream_buf", 0)
                pos = int(getattr(self, "_fake_stream_pos", 0))
                slen = int(getattr(self, "_fake_stream_len", 0))
                n = max(0, min(cb, slen - pos)) if buf else 0
                if pv and cb > 0:
                    data = self._read(buf + pos, n) if n else b""
                    if data:
                        self._write(pv, data)
                    if cb > n and cb <= 0x100000:
                        self._write(pv + n, b"\x00" * (cb - n))
                if n:
                    self._fake_stream_pos = pos + n
                if pcb:
                    self._write_u32(pcb, n)
            elif slot == 4:  # Write(pv, cb, pcbWritten)
                pv, cb, pcb = _st_arg(1), min(int(_st_arg(2)), 0x100000), _st_arg(3)
                buf = getattr(self, "_fake_stream_buf", 0)
                pos = int(getattr(self, "_fake_stream_pos", 0))
                data = self._read(pv, cb) if pv and cb > 0 else b""
                n = len(data or b"")
                if buf and n and pos + n <= 0x10000:
                    self._write(buf + pos, data)
                    self._fake_stream_pos = pos + n
                    self._fake_stream_len = max(int(getattr(self, "_fake_stream_len", 0)), pos + n)
                if pcb:
                    self._write_u32(pcb, n)
            elif slot == 5:  # Seek(dlibMove, dwOrigin, plibNewPosition)
                move = int(_st_arg(1)) & 0xFFFFFFFF
                if move & 0x80000000:
                    move -= 0x100000000
                origin = int(_st_arg(2)) & 0xFFFFFFFF
                pnew = _st_arg(3)
                slen = int(getattr(self, "_fake_stream_len", 0))
                if origin == 1:
                    newpos = int(getattr(self, "_fake_stream_pos", 0)) + move
                elif origin == 2:
                    newpos = slen + move
                else:
                    newpos = move
                newpos = max(0, newpos)
                self._fake_stream_pos = newpos
                if pnew:
                    self._write_ptr(pnew, newpos)
            elif slot == 6:  # SetSize(libNewSize)
                newsize = int(_st_arg(1)) & 0xFFFFFFFFFFFFFFFF
                self._fake_stream_len = max(0, min(newsize, 0x10000))
                self._fake_stream_pos = min(int(getattr(self, "_fake_stream_pos", 0)), self._fake_stream_len)
            elif slot == 12:  # Stat(pStatstg, grfStatFlag)
                pstat = _st_arg(1)
                if pstat:
                    self._write(pstat, b"\x00" * 96)
            self._trace.append((name, tuple(_st_arg(i) for i in range(min(nargs, 4))), ret))
            self._write_return(ret)
            self._simulate_ret(0 if is64 else nargs * 4)
            return
        if name.startswith("__com_webbrowser_"):
            # 假 IWebBrowser2：VCL 在 WebBrowser 控件初始化时 QI 它并调用属性/方法。
            try:
                parts = name.split("__com_webbrowser_", 1)[1].split("_")
                slot = int(parts[0])
                nargs = int(parts[1])
            except Exception:
                slot, nargs = 2, 1
            wb_obj = self._fake_com_webbrowser()
            is64 = self.is64
            uc = self._uc
            sp0 = self._sp()

            def _wb_arg(i: int) -> int:
                if is64:
                    if i == 0:
                        return int(uc.reg_read(UC_X86_REG_RCX))
                    if i == 1:
                        return int(uc.reg_read(UC_X86_REG_RDX))
                    if i == 2:
                        return int(uc.reg_read(UC_X86_REG_R8))
                    if i == 3:
                        return int(uc.reg_read(UC_X86_REG_R9))
                    return self._read_ptr(sp0 + 0x28 + (i - 4) * 8) or 0
                return self._read_u32(sp0 + 4 * (i + 1)) or 0

            ret = 0
            if slot == 0:
                riid = _wb_arg(1)
                ppv = _wb_arg(2)
                raw = self._read(riid, 16) if riid else None
                if raw in (
                    bytes.fromhex("0000000000000000c000000000000046"),
                    bytes.fromhex("0004020000000000c000000000000046"),
                    bytes.fromhex("61160cd3afcdd0118a3e00c04fc9e26e"),  # IWebBrowser2
                    bytes.fromhex("05df020000000000c000000000000046"),  # IWebBrowserApp
                ):
                    if ppv:
                        self._write_ptr(ppv, wb_obj)
                else:
                    if ppv:
                        self._write_ptr(ppv, 0)
                    ret = 0x80004002
            elif slot == 1:
                ret = 2
            elif slot == 2:
                ret = 1
            elif slot == 3:  # GetTypeInfoCount
                p = _wb_arg(1)
                if p:
                    self._write_u32(p, 0)
            elif slot == 4:
                p = _wb_arg(3)
                if p:
                    self._write_ptr(p, 0)
                ret = 0x80004002
            elif slot == 5:  # GetIDsOfNames
                names_ptr = _wb_arg(2)
                cnames = min(int(_wb_arg(3)) & 0xFFFFFFFF, 64)
                out_ptr = _wb_arg(5)
                for k in range(cnames):
                    np_ = self._read_ptr(names_ptr + k * 8) if names_ptr else 0
                    nm = ""
                    if np_:
                        try:
                            raw_n = self._read(np_, 128) or b""
                            nm = bytes(raw_n).decode("utf-16le", "ignore").split("\x00", 1)[0]
                        except Exception:
                            nm = ""
                    did = 3000 + k
                    if nm:
                        cache = getattr(self, "_fake_wb_dispatch_ids", None)
                        if cache is None:
                            cache = {}
                            self._fake_wb_dispatch_ids = cache
                        if nm not in cache:
                            cache[nm] = 4000 + len(cache)
                        did = cache[nm]
                    if out_ptr:
                        self._write_u32(out_ptr + k * 4, did)
            elif slot == 6:  # Invoke
                pvar = _wb_arg(6)
                if pvar:
                    self._write(pvar, b"\x00" * 24)
            self._trace.append((name, tuple(_wb_arg(i) for i in range(min(max(nargs, 1), 5))), ret))
            self._write_return(ret)
            self._simulate_ret(0 if is64 else nargs * 4)
            return
        if name.startswith("__com_inplaceobj_") or name.startswith("__com_inplaceact_"):
            # 假 IOleInPlaceObject / IOleInPlaceActiveObject：VCL 在 DoVerb 之后
            # QI 它们并保存到控件字段，随后调用 GetWindow 等。
            is_act = name.startswith("__com_inplaceact_")
            tag = "__com_inplaceact_" if is_act else "__com_inplaceobj_"
            try:
                parts = name.split(tag, 1)[1].split("_")
                slot = int(parts[0])
                nargs = int(parts[1])
            except Exception:
                slot, nargs = 2, 1
            ip_obj = self._fake_com_inplace(is_act)
            is64 = self.is64
            uc = self._uc
            sp0 = self._sp()

            def _ip_arg(i: int) -> int:
                if is64:
                    if i == 0:
                        return int(uc.reg_read(UC_X86_REG_RCX))
                    if i == 1:
                        return int(uc.reg_read(UC_X86_REG_RDX))
                    if i == 2:
                        return int(uc.reg_read(UC_X86_REG_R8))
                    if i == 3:
                        return int(uc.reg_read(UC_X86_REG_R9))
                    return self._read_ptr(sp0 + 0x28 + (i - 4) * 8) or 0
                return self._read_u32(sp0 + 4 * (i + 1)) or 0

            ret = 0
            if slot == 0:
                riid = _ip_arg(1)
                ppv = _ip_arg(2)
                raw = self._read(riid, 16) if riid else None
                own_iid = (
                    "1701000000000000c000000000000046" if is_act else "1301000000000000c000000000000046"
                )
                if raw in (
                    bytes.fromhex("0000000000000000c000000000000046"),
                    bytes.fromhex("1401000000000000c000000000000046"),  # IOleWindow
                    bytes.fromhex(own_iid),
                ):
                    if ppv:
                        self._write_ptr(ppv, ip_obj)
                else:
                    if ppv:
                        self._write_ptr(ppv, 0)
                    ret = 0x80004002
            elif slot == 1:
                ret = 2
            elif slot == 2:
                ret = 1
            elif slot == 3:  # IOleWindow::GetWindow(this, phwnd)
                p = _ip_arg(1)
                if p:
                    self._write_ptr(p, 0x7005)
            self._trace.append((name, tuple(_ip_arg(i) for i in range(min(nargs, 5))), ret))
            self._write_return(ret)
            self._simulate_ret(0 if is64 else nargs * 4)
            return
        if name.startswith("__com_idispatch_"):
            # 假 IDispatch：记录 VCL 对 WebBrowser 控件的属性/方法调用并返回安全值。
            try:
                parts = name.split("__com_idispatch_", 1)[1].split("_")
                slot = int(parts[0])
                nargs = int(parts[1])
            except Exception:
                slot, nargs = 2, 1
            d_obj = self._fake_com_idispatch()
            is64 = self.is64
            uc = self._uc
            sp0 = self._sp()

            def _id_arg(i: int) -> int:
                if is64:
                    if i == 0:
                        return int(uc.reg_read(UC_X86_REG_RCX))
                    if i == 1:
                        return int(uc.reg_read(UC_X86_REG_RDX))
                    if i == 2:
                        return int(uc.reg_read(UC_X86_REG_R8))
                    if i == 3:
                        return int(uc.reg_read(UC_X86_REG_R9))
                    return self._read_ptr(sp0 + 0x28 + (i - 4) * 8) or 0
                return self._read_u32(sp0 + 4 * (i + 1)) or 0

            ret = 0
            if slot == 0:
                riid = _id_arg(1)
                ppv = _id_arg(2)
                raw = self._read(riid, 16) if riid else None
                if raw == bytes.fromhex("61160cd3afcdd0118a3e00c04fc9e26e"):  # IWebBrowser2
                    if ppv:
                        self._write_ptr(ppv, self._fake_com_webbrowser())
                elif raw in (
                    bytes.fromhex("0000000000000000c000000000000046"),
                    bytes.fromhex("0004020000000000c000000000000046"),
                ):
                    if ppv:
                        self._write_ptr(ppv, d_obj)
                else:
                    if ppv:
                        self._write_ptr(ppv, 0)
                    ret = 0x80004002
            elif slot == 1:
                ret = 2
            elif slot == 2:
                ret = 1
            elif slot == 3:  # GetTypeInfoCount(this, pctinfo)
                p = _id_arg(1)
                if p:
                    self._write_u32(p, 0)
            elif slot == 4:  # GetTypeInfo
                p = _id_arg(3)
                if p:
                    self._write_ptr(p, 0)
                ret = 0x80004002
            elif slot == 5:  # GetIDsOfNames(this, riid, rgszNames, cNames, lcid, rgDispId)
                names_ptr = _id_arg(2)
                cnames = int(_id_arg(3)) & 0xFFFFFFFF
                out_ptr = _id_arg(5)
                if cnames > 64:
                    cnames = 64
                for k in range(cnames):
                    nm = ""
                    np = self._read_ptr(names_ptr + k * 8) if names_ptr else 0
                    if np:
                        try:
                            raw = self._read(np, 128) or b""
                            s = bytes(raw).decode("utf-16le", "ignore").split("\x00", 1)[0]
                            nm = s
                        except Exception:
                            nm = ""
                    did = 1000 + k
                    if nm:
                        cache = getattr(self, "_fake_dispatch_ids", None)
                        if cache is None:
                            cache = {}
                            self._fake_dispatch_ids = cache
                        if nm not in cache:
                            cache[nm] = 2000 + len(cache)
                        did = cache[nm]
                    if out_ptr:
                        self._write_u32(out_ptr + k * 4, did)
            elif slot == 6:  # Invoke(...)
                did = int(_id_arg(1)) & 0xFFFFFFFF
                wflags = int(_id_arg(4)) & 0xFFFF
                pvar = _id_arg(6)
                if pvar:
                    self._write(pvar, b"\x00" * 24)
            self._trace.append((name, tuple(_id_arg(i) for i in range(min(nargs, 5))), ret))
            self._write_return(ret)
            self._simulate_ret(0 if is64 else nargs * 4)
            return
        if name.startswith("__com_olecontrol_"):
            # 假 IOleControl：VCL 初始化 ActiveX 时调用 FreezeEvents / OnAmbientPropertyChange。
            try:
                parts = name.split("__com_olecontrol_", 1)[1].split("_")
                slot = int(parts[0])
                nargs = int(parts[1])
            except Exception:
                slot, nargs = 2, 1
            oc_obj = self._fake_com_olecontrol()
            is64 = self.is64
            uc = self._uc
            sp0 = self._sp()

            def _oc_arg(i: int) -> int:
                if is64:
                    if i == 0:
                        return int(uc.reg_read(UC_X86_REG_RCX))
                    if i == 1:
                        return int(uc.reg_read(UC_X86_REG_RDX))
                    if i == 2:
                        return int(uc.reg_read(UC_X86_REG_R8))
                    if i == 3:
                        return int(uc.reg_read(UC_X86_REG_R9))
                    return self._read_ptr(sp0 + 0x28 + (i - 4) * 8) or 0
                return self._read_u32(sp0 + 4 * (i + 1)) or 0

            ret = 0
            if slot == 0:
                riid = _oc_arg(1)
                ppv = _oc_arg(2)
                raw = self._read(riid, 16) if riid else None
                if raw in (
                    bytes.fromhex("0000000000000000c000000000000046"),
                    bytes.fromhex("88b296b1b4ba1a10b69c00aa00341d07"),
                ):
                    if ppv:
                        self._write_ptr(ppv, oc_obj)
                else:
                    if ppv:
                        self._write_ptr(ppv, 0)
                    ret = 0x80004002
            elif slot == 1:
                ret = 2
            elif slot == 2:
                ret = 1
            elif slot == 3:  # GetControlInfo(this, pCI)
                p = _oc_arg(1)
                if p:
                    self._write(p, b"\x00" * 24)
            self._trace.append((name, tuple(_oc_arg(i) for i in range(min(nargs, 5))), ret))
            self._write_return(ret)
            self._simulate_ret(0 if is64 else nargs * 4)
            return
        if name.startswith("__com_persist_"):
            # 假 IPersistStreamInit：VCL 流式加载/保存 ActiveX 控件状态时使用。
            try:
                parts = name.split("__com_persist_", 1)[1].split("_")
                slot = int(parts[0])
                nargs = int(parts[1])
            except Exception:
                slot, nargs = 2, 1
            p_obj = self._fake_com_persist()
            is64 = self.is64
            uc = self._uc
            sp0 = self._sp()

            def _pi_arg(i: int) -> int:
                if is64:
                    if i == 0:
                        return int(uc.reg_read(UC_X86_REG_RCX))
                    if i == 1:
                        return int(uc.reg_read(UC_X86_REG_RDX))
                    if i == 2:
                        return int(uc.reg_read(UC_X86_REG_R8))
                    if i == 3:
                        return int(uc.reg_read(UC_X86_REG_R9))
                    return self._read_ptr(sp0 + 0x28 + (i - 4) * 8) or 0
                return self._read_u32(sp0 + 4 * (i + 1)) or 0

            ret = 0
            if slot == 0:
                riid = _pi_arg(1)
                ppv = _pi_arg(2)
                raw = self._read(riid, 16) if riid else None
                if raw in (
                    bytes.fromhex("0000000000000000c000000000000046"),
                    bytes.fromhex("8023d57f074e1b10ae2d08002b2ec713"),
                    bytes.fromhex("0c01000000000000c000000000000046"),  # IPersist
                ):
                    if ppv:
                        self._write_ptr(ppv, p_obj)
                else:
                    if ppv:
                        self._write_ptr(ppv, 0)
                    ret = 0x80004002
            elif slot == 1:
                ret = 2
            elif slot == 2:
                ret = 1
            elif slot == 3:  # GetClassID(this, pclsid)
                p = _pi_arg(1)
                if p:
                    self._write(p, bytes.fromhex("61f956880a34d011a96b00c04fd705a2"))
            elif slot == 4:  # IsDirty
                ret = 1
            elif slot == 5:  # InitNew
                ret = 0
            elif slot == 6:  # Load(pStm)
                ret = 0
            elif slot == 7:  # Save(pStm, fClearDirty)
                ret = 0
            elif slot == 8:  # GetSizeMax(pcbSize)
                p = _pi_arg(1)
                if p:
                    self._write_ptr(p, 0)
            self._trace.append((name, tuple(_pi_arg(i) for i in range(min(nargs, 5))), ret))
            self._write_return(ret)
            self._simulate_ret(0 if is64 else nargs * 4)
            return
        if name.startswith("__com_cpc_") or name.startswith("__com_cpt_"):
            # 假 IConnectionPointContainer / IConnectionPoint：供 Delphi VCL 事件绑定
            # （QueryInterface -> FindConnectionPoint -> Advise）通过。
            is_cpc = name.startswith("__com_cpc_")
            tag = "__com_cpc_" if is_cpc else "__com_cpt_"
            try:
                parts = name.split(tag, 1)[1].split("_")
                slot = int(parts[0])
                nargs = int(parts[1])
            except Exception:
                slot, nargs = 2, 1
            cpc_obj, cp_obj = self._fake_com_conn_objs()
            is64 = self.is64
            uc = self._uc
            sp0 = self._sp()

            def _cc_arg(i: int) -> int:
                if is64:
                    if i == 0:
                        return int(uc.reg_read(UC_X86_REG_RCX))
                    if i == 1:
                        return int(uc.reg_read(UC_X86_REG_RDX))
                    if i == 2:
                        return int(uc.reg_read(UC_X86_REG_R8))
                    if i == 3:
                        return int(uc.reg_read(UC_X86_REG_R9))
                    return self._read_ptr(sp0 + 0x28 + (i - 4) * 8) or 0
                return self._read_u32(sp0 + 4 * (i + 1)) or 0

            ret = 0
            this_obj = cpc_obj if is_cpc else cp_obj
            if slot == 0:
                riid = _cc_arg(1)
                ppv = _cc_arg(2)
                raw = self._read(riid, 16) if riid else None
                if is_cpc:
                    ok_iid = raw in (
                        bytes.fromhex("0000000000000000c000000000000046"),
                        bytes.fromhex("84b296b1b4ba1a10b69c00aa00341d07"),
                    )
                else:
                    ok_iid = raw in (
                        bytes.fromhex("0000000000000000c000000000000046"),
                        bytes.fromhex("86b296b1b4ba1a10b69c00aa00341d07"),  # IConnectionPoint
                    )
                if ok_iid:
                    if ppv:
                        self._write_ptr(ppv, this_obj)
                else:
                    if ppv:
                        self._write_ptr(ppv, 0)
                    ret = 0x80004002
            elif slot == 1:
                ret = 2
            elif slot == 2:
                ret = 1
            elif is_cpc and slot == 4:  # FindConnectionPoint(this, riid, ppCP)
                ppcp = _cc_arg(2)
                if ppcp:
                    self._write_ptr(ppcp, cp_obj)
            elif (not is_cpc) and slot == 3:  # GetConnectionInterface(this, piid)
                piid = _cc_arg(1)
                if piid:
                    self._write(piid, bytes.fromhex("86b296b1b4ba1a10b69c00aa00341d07"))
            elif (not is_cpc) and slot == 4:  # GetConnectionPointContainer(this, ppCPC)
                ppc = _cc_arg(1)
                if ppc:
                    self._write_ptr(ppc, cpc_obj)
            elif (not is_cpc) and slot == 5:  # Advise(this, pUnkSink, pdwCookie)
                pcookie = _cc_arg(2)
                if pcookie:
                    self._write_u32(pcookie, 1)
            self._trace.append((name, tuple(_cc_arg(i) for i in range(min(nargs, 5))), ret))
            self._write_return(ret)
            self._simulate_ret(0 if is64 else nargs * 4)
            return
        if name.startswith("__com_"):
            # 通用假 COM 对象 vtable 方法：按槽位提供最小 IUnknown/IOleObject 语义。
            try:
                parts = name.split("__com_", 1)[1].split("_")
                slot = int(parts[0])
                nargs = int(parts[1])
            except Exception:
                slot, nargs = 2, 1
            obj = getattr(self, "_fake_com_obj", 0) or self._fake_com_object()
            is64 = self.is64
            uc = self._uc
            sp0 = self._sp()

            def _com_arg(i: int) -> int:
                if is64:
                    if i == 0:
                        return int(uc.reg_read(UC_X86_REG_RCX))
                    if i == 1:
                        return int(uc.reg_read(UC_X86_REG_RDX))
                    if i == 2:
                        return int(uc.reg_read(UC_X86_REG_R8))
                    if i == 3:
                        return int(uc.reg_read(UC_X86_REG_R9))
                    return self._read_ptr(sp0 + 0x28 + (i - 4) * 8) or 0
                return self._read_u32(sp0 + 4 * (i + 1)) or 0

            ret = 0
            if slot == 0:  # QueryInterface(this, riid, ppv)
                riid = _com_arg(1)
                ppv = _com_arg(2)
                riid_raw = self._read(riid, 16) if riid else None
                if riid_raw == bytes.fromhex("84b296b1b4ba1a10b69c00aa00341d07"):  # IConnectionPointContainer
                    cpc_obj, _cp_obj = self._fake_com_conn_objs()
                    if ppv:
                        self._write_ptr(ppv, cpc_obj)
                elif riid_raw == bytes.fromhex("8023d57f074e1b10ae2d08002b2ec713"):  # IPersistStreamInit
                    p_obj = self._fake_com_persist()
                    if ppv:
                        self._write_ptr(ppv, p_obj)
                elif riid_raw == bytes.fromhex("88b296b1b4ba1a10b69c00aa00341d07"):  # IOleControl
                    oc_obj = self._fake_com_olecontrol()
                    if ppv:
                        self._write_ptr(ppv, oc_obj)
                elif riid_raw == bytes.fromhex("0004020000000000c000000000000046"):  # IDispatch
                    d_obj = self._fake_com_idispatch()
                    if ppv:
                        self._write_ptr(ppv, d_obj)
                elif riid_raw == bytes.fromhex("1301000000000000c000000000000046"):  # IOleInPlaceObject
                    io_obj = self._fake_com_inplace(False)
                    if ppv:
                        self._write_ptr(ppv, io_obj)
                elif riid_raw == bytes.fromhex("1701000000000000c000000000000046"):  # IOleInPlaceActiveObject
                    ia_obj = self._fake_com_inplace(True)
                    if ppv:
                        self._write_ptr(ppv, ia_obj)
                elif riid_raw == bytes.fromhex("61160cd3afcdd0118a3e00c04fc9e26e"):  # IWebBrowser2
                    wb_obj = self._fake_com_webbrowser()
                    if ppv:
                        self._write_ptr(ppv, wb_obj)
                elif riid_raw in (
                    bytes.fromhex("0000000000000000c000000000000046"),  # IUnknown
                    bytes.fromhex("1201000000000000c000000000000046"),  # IOleObject
                ):
                    if ppv:
                        self._write_ptr(ppv, obj)
                else:
                    if ppv:
                        self._write_ptr(ppv, 0)
                    ret = 0x80004002  # E_NOINTERFACE
            elif slot == 1:
                ret = 2
            elif slot == 2:
                ret = 1
            elif slot == 4:  # IOleObject::GetClientSite(this, ppv)
                ppv = _com_arg(1)
                if ppv:
                    self._write_ptr(ppv, obj)
            elif slot == 11:  # IOleObject::DoVerb(this, iVerb, lpmsg, pActiveSite, ...)
                # 在真实系统里 ActiveX 控件就地激活时会回调站点
                # IOleInPlaceSite::OnInPlaceActivate；VCL 依赖站点激活状态，
                # 否则即使 DoVerb 返回 S_OK 也会抛 "OLE control activation failed"。
                site = _com_arg(3)
                if site:
                    try:
                        # Delphi VCL 的 TOleControl 把 IOleInPlaceObject/IOleInPlaceActiveObject
                        # 缓存在控件字段 +0x4f0/+0x4f8（站点子对象在 +0x588）；控件在
                        # DoVerb 后检查它们非空，否则抛 "OLE control activation failed"。
                        # 真实控件会在激活时 QI 这两个接口，这里补建对应假接口对象。
                        ctrl = site - 0x588
                        if self._read_ptr(ctrl + 0x4f0) == 0:
                            self._write_ptr(ctrl + 0x4f0, self._fake_com_inplace(False))
                        if self._read_ptr(ctrl + 0x4f8) == 0:
                            self._write_ptr(ctrl + 0x4f8, self._fake_com_inplace(True))
                    except Exception:
                        pass
                    try:
                        site_vt = self._read_ptr(site)
                        if site_vt:
                            ptr_sz = 8 if self.is64 else 4
                            fn = self._read_ptr(site_vt + 6 * ptr_sz)  # OnInPlaceActivate
                            if fn and self._begin_reentry([(fn, [site])], cleanup=0, result=0, kind="win"):
                                self._reentry_started = False
                                return
                    except Exception:
                        pass
            elif slot == 15:  # GetUserClassID(this, pclsid)
                p = _com_arg(1)
                if p:
                    self._write(p, b"\x00" * 16)
            elif slot == 16:  # GetUserType(this, form, pszUserType)
                p = _com_arg(2)
                if p:
                    self._write_ptr(p, 0)
            elif slot in (17, 18):  # SetExtent / GetExtent(this, aspect, psizel)
                p = _com_arg(2)
                if p:
                    self._write(p, (1024).to_bytes(4, "little") + (768).to_bytes(4, "little"))
            elif slot == 8:  # GetMoniker(this, assign, which, ppmk)
                p = _com_arg(3)
                if p:
                    self._write_ptr(p, 0)
            self._trace.append((name, tuple(_com_arg(i) for i in range(min(nargs, 5))), ret))
            self._write_return(ret)
            self._simulate_ret(0 if is64 else nargs * 4)
            return
        if name == "__vb_method_return__":
            # 当前 VB6 原生事件过程返回：继续下一个方法；全部结束则停止。
            self._vb_method_active = False
            target = self._start_next_vb_method()
            if target:
                return
            self._stop_requested = True
            self._stop_reason = "vb6_methods_done"
            uc.emu_stop()
            return
        kind = self._special_api_kind.get(name)
        if kind is None:
            if _is_vb_thun_rtmain(name):
                kind = 1
            elif _is_vb_runtime_helper(name):
                kind = 2
            else:
                kind = 0
            self._special_api_kind[name] = kind
        if kind == 1:
            # VB6 入口：push vbHeader; call [MSVBVM60!ThunRTMain]。拦截后不进入真实
            # 运行时，而是解析 VBHeader 中的原生事件过程，在同一镜像上依次做指令级模拟。
            sp = self._sp()
            vbheader = self._read_u32(sp + 4)
            methods = self._parse_vb6_methods(vbheader)
            self._vb_methods = methods
            self._vb_methods_total = len(methods)
            self._vb_method_index = 0
            target = self._start_next_vb_method() if methods else 0
            if target:
                self._notes.append(
                    f"VB6 ThunRTMain 拦截：解析到 {len(methods)} 个原生事件过程，依次做指令级模拟"
                )
                return
            self._stop_requested = True
            self._stop_reason = "vb6_no_methods" if not methods else "vb6_methods_done"
            uc.emu_stop()
            return
        if kind == 2:
            self._handle_vb_runtime_helper(name)
            return
        if self._api_calls == 0 and not hasattr(self, "_first_api_insns"):
            self._first_api_insns = self._insns
        self._api_calls += 1
        if self.deterministic_time:
            # 确定性模拟没有墙钟兜底：计费/免责 API（字符轮询、键盘状态、字符串比较、
            # 控制台输出等）虽然不占行为预算，但某些样本/壳会在单一循环里调用数百万次，
            # 每次回调都穿越 Python 边界，单样本可拖到数分钟并吞噬全部评测时间。
            # 这里给「全部 API 调用（含免责/噪声）」一个远高于正常业务需要的确定性
            # 硬上限；上限取轨迹上限与预算倍数的较大值，保证完整调用轨迹仍被保留。
            _total_cap = getattr(self, "_hard_total_api_cap", 0)
            if not _total_cap:
                _total_cap = max(65_536, int(self.budget.max_api_calls) * 32)
                self._hard_total_api_cap = _total_cap
            if self._api_calls > _total_cap:
                self._stop_requested = True
                self._stop_reason = "max_api_calls"
                uc.emu_stop()
                return
        self._api_name_calls[name] = self._api_name_calls.get(name, 0) + 1
        if name not in API_BUDGET_FREE:
            self._budget_calls += 1
            if name in API_BUDGET_NOISE:
                self._budget_noise_calls += 1
            if self._budget_calls > self._api_limit:
                # CRT/线程/时钟簿记类 API 不计入行为预算：否则正常 CRT 启动或忙等
                # 时间查询会把 400 次预算全部吃掉，样本还没走到真实载荷就停。
                effective = self._budget_calls - self._budget_noise_calls
                # 噪声 API 硬上限：原为 16×（默认 24000 次）。全量黑样本中约 400 条
                # 样本停在 24001 次 CRT/线程/时钟簿记调用上，合计耗时近 500s CPU，
                # 其中绝大多数是 GetLastError/TlsGetValue/HeapAlloc/rand 等空转；
                # 行为预算（1500 次有效调用）不变，仅压缩纯噪声配额到 6×（9000 次），
                # 行为预算（1500 次有效调用）不变，仅压缩纯噪声配额到 12×（18000 次），
                # 仍覆盖需要约 1.7 万次调用才进入下一阶段行为的样本。
                noise_cap = max(self._api_limit, self.budget.max_api_calls * 12)
                if effective > self.budget.max_api_calls or self._budget_calls > noise_cap:
                    self._stop_requested = True
                    self._stop_reason = "max_api_calls"
                    uc.emu_stop()
                    return
                if not self._budget_extended:
                    self._budget_extended = True
                    self._api_limit = max(self._api_limit, noise_cap)
                    self._notes.append(
                        "API 基准预算外存在大量 CRT/线程/时钟簿记噪声调用"
                        f"（噪声 {self._budget_noise_calls}/{self._budget_calls}），"
                        f"仅对非噪声行为 API 计数，硬上限 {noise_cap}"
                    )
        if not self.is64 and self._try_x87_math_api(name):
            return
        entry = API_SPECS.get(name)
        if entry is not None and not self.fake_system and name in FAKE_SYSTEM_ONLY_APIS:
            entry = None
        cpp_kind = None
        if entry is None and name.startswith("unmodeled:"):
            cpp_kind = _parse_cpp_crt(name[len("unmodeled:"):])
            if cpp_kind is not None:
                entry = cpp_kind[1]
        if name is not None and (
            name.startswith("@Borlndmm@") or name.startswith("unmodeled:@Borlndmm@")
        ):
            if self._handle_borlndmm_api(name):
                return
        if entry is None:
            # 未建模 API：记一笔，返回 0，并按调用点估计 stdcall 清理字节
            self._unmodeled[name] = self._unmodeled.get(name, 0) + 1
            retaddr = self._read_ptr(self._sp())
            try:
                _sites = self._api_site_counts.get(name)
                if _sites is None:
                    self._api_site_counts[name] = {int(retaddr): 1}
                    self._api_site_top[name] = 1
                    self._api_site_distinct[name] = 1
                else:
                    _sc = _sites.get(retaddr)
                    if _sc is not None:
                        _sc += 1
                        _sites[retaddr] = _sc
                        if _sc > self._api_site_top.get(name, 0):
                            self._api_site_top[name] = _sc
                    else:
                        self._api_site_distinct[name] = self._api_site_distinct.get(name, 0) + 1
                        if len(_sites) < 16:
                            _sites[retaddr] = 1
            except Exception:
                pass
            cleanup = 0 if self.is64 else self._estimate_cleanup(retaddr)
            if not self.is64:
                # __stdcall 修饰名 `_Name@N` 的 @N 即参数总字节数；比从调用点
                # 反推 push 可靠，避免尾跳 thunk/多参数未建模 API 清栈错误。
                _m = re.search(r"@(\d+)$", name)
                if _m:
                    try:
                        _n = int(_m.group(1))
                        if 0 <= _n <= 128 and (_n & 3) == 0:
                            cleanup = _n
                    except Exception:
                        pass
            trace_name = name
            if not self.is64 and self._seh_stub and retaddr == self._seh_stub:
                # 未建模导入桩作为 SEH 处理器（如 _except_handler3 的跳转 thunk）
                # 被调用时默认返回 ExceptionContinueSearch(1)，避免返回 0 触发
                # ContinueExecution 把同一异常原样重放数万次。
                self._trace.append((trace_name, (), 1))
                self._write_return(1)
                self._simulate_ret(0)
                return
            self._trace.append((trace_name, (), 0))
            self._write_return(0)
            self._simulate_ret(cleanup)
            return
        nargs = entry
        wide = () if self.is64 else X86_WIDE_ARGS.get(name, ())
        if self._last_api:
            _tk = (self._last_api, name)
            self._api_transitions[_tk] = self._api_transitions.get(_tk, 0) + 1
        self._last_api = name
        args, sp, retaddr = self._read_api_call(nargs, wide)
        try:
            _sites = self._api_site_counts.get(name)
            if _sites is None:
                self._api_site_counts[name] = {int(retaddr): 1}
                self._api_site_top[name] = 1
                self._api_site_distinct[name] = 1
            else:
                _sc = _sites.get(retaddr)
                if _sc is not None:
                    _sc += 1
                    _sites[retaddr] = _sc
                    if _sc > self._api_site_top.get(name, 0):
                        self._api_site_top[name] = _sc
                else:
                    self._api_site_distinct[name] = self._api_site_distinct.get(name, 0) + 1
                    if len(_sites) < 16:
                        _sites[retaddr] = 1
            _seen = self._api_name_calls.get(name, 0)
            if _seen in _STACK_CTX_SAMPLE_POINTS:
                self._sample_api_stack_ctx(name, sp, nargs, wide)
        except Exception:
            pass
        if name not in self._api_sig_diverse:
            try:
                _vals = [int(x or 0) for x in args[:4]]
                _bucket = self._api_sig_counts.get(name)
                # 当同一参数签名已重复多次且候选签名种类很少时，把「指针+小长度」参数
                # 指向的缓冲区内容指纹并入签名：CharLowerBuffA/CharUpperBuffA 逐字符
                # 建表会以同一 (ptr, len) 调用很多次，但每次缓冲区内容不同，属于正常
                # 转换表初始化而不是同参刷屏循环。
                if len(_vals) >= 2:
                    _enrich = name in self._api_sig_enrich
                    if not _enrich and _bucket is not None and len(_bucket) <= 8:
                        try:
                            _bmax = max(_bucket.values())
                        except Exception:
                            _bmax = 0
                        if _bmax >= 8:
                            self._api_sig_enrich.add(name)
                            _enrich = True
                    if _enrich:
                        for _i in range(min(3, len(_vals) - 1)):
                            _ptr = _vals[_i]
                            _nxt = _vals[_i + 1]
                            if _ptr >= PAGE and 1 <= _nxt <= 64:
                                _raw = self._read(_ptr, min(_nxt, 16))
                                if _raw:
                                    _vals.append(int.from_bytes(_raw[:8], "little") | (len(_raw) << 40))
                                break
                _sig = tuple(_vals)
                if _bucket is None:
                    _bucket = {_sig: 1}
                    self._api_sig_counts[name] = _bucket
                else:
                    _bucket[_sig] = _bucket.get(_sig, 0) + 1
                if len(_bucket) > 256:
                    # 单个 API 已出现 256 种不同前四参数指纹：正常逐字符/逐表项扫描
                    # 或大型初始化。它不可能再作为「同参刷屏」候选；停止为该热 API
                    # 累积签名桶，避免长字符串处理/枚举热路径产生数万次无用字典操作。
                    self._api_sig_diverse.add(name)
                    self._api_sig_counts.pop(name, None)
            except Exception:
                pass
        if cpp_kind is not None:
            handler = None
            is_cdecl = bool(cpp_kind[2])
            cleanup_bytes = 0 if self.is64 or is_cdecl else 4 * (nargs + len(wide))
        elif name.startswith("MFC42.DLL!ordinal_") or name.startswith("MFC42u.DLL!ordinal_") or name.startswith("MFC42.VT!"):
            handler = None
            is_cdecl = name in CDECL_APIS
            cleanup_bytes = 0 if self.is64 or is_cdecl else 4 * (nargs + len(wide))
        else:
            meta = self._api_meta_cache.get(name)
            if meta is None:
                handler = getattr(self, f"api_{name}", None)
                is_cdecl = name in CDECL_APIS
                cleanup_bytes = 0 if self.is64 or is_cdecl else 4 * (nargs + len(wide))
                meta = (handler, is_cdecl, cleanup_bytes)
                self._api_meta_cache[name] = meta
            handler, is_cdecl, cleanup_bytes = meta
        self._current_api = (name, int(sp), int(retaddr), int(cleanup_bytes), 8 if self.is64 else 4)
        _vt_before = self._virtual_ms
        try:
            if name.startswith("MFC42.DLL!ordinal_") or name.startswith("MFC42u.DLL!ordinal_"):
                ret = self._handle_mfc42_ordinal(name, args)
            elif name.startswith("MFC42.VT!"):
                ret = self._handle_mfc42_vmethod(name.split("!", 1)[1], args)
            elif cpp_kind is not None:
                ret = self._handle_cpp_crt(cpp_kind[0], args)
            elif handler is None:
                # 仅登记了参数个数（用于 x86 stdcall 栈平衡）但尚无专门语义：
                # 按未建模 API 计数并返回 0，不产生 stub_error 噪声事件。
                self._unmodeled[name] = self._unmodeled.get(name, 0) + 1
                ret = 0
            else:
                ret = handler(args)
        except Exception as exc:  # 桩内部异常不应打断模拟，如实记录
            ret = 0
            self._events.append({"type": "stub_error", "api": name, "detail": f"{type(exc).__name__}: {exc}"})
        if self._virtual_ms != _vt_before:
            self._api_time_advances[name] = self._api_time_advances.get(name, 0) + 1
        if ret and type(ret) is int and ret in self._allocs:
            self._api_alloc_returns[name] = self._api_alloc_returns.get(name, 0) + 1
        if self._stop_requested:
            self._trace.append((name, tuple(args), int(ret or 0)))
            return
        self._trace.append((name, tuple(args), int(ret or 0)))
        if self._reentry_started:
            # 桩内部已把控制流改到初始化回调（_initterm/_initterm_e），
            # 不再写返回值/模拟 ret；回调链结束后由重入桩恢复调用者栈。
            self._reentry_started = False
            return
        if (
            not self._is_go_binary
            and self._thread_depth <= 0
            and self._pending_threads
            and not self._reentry_stack
        ):
            # 普通 PE 的异步线程在 CreateThread 返回前让工作线程跑一段，等价旧同步
            # 语义但使用独立线程栈；Go runtime 的 M 线程走 park/调度专用路径，不在此列。
            if self._flush_pending_thread(
                int(ret or 0),
                nargs + len(wide),
                cdecl=is_cdecl,
            ):
                self._reentry_started = False
                return
        uc = self._uc
        if uc is not None:
            ret_val = int(ret or 0)
            cell = self._reg_cell
            ref = self._reg_ref
            write = self._reg_write_raw
            if self.is64:
                cell.value = ret_val & 0xFFFFFFFFFFFFFFFF
                write(UC_X86_REG_RAX, ref)
                cell.value = (sp + 8) & 0xFFFFFFFFFFFFFFFF
                write(UC_X86_REG_RSP, ref)
                cell.value = retaddr & 0xFFFFFFFFFFFFFFFF
                write(UC_X86_REG_RIP, ref)
            else:
                cell.value = ret_val & 0xFFFFFFFF
                write(UC_X86_REG_EAX, ref)
                cell.value = (sp + 4 + cleanup_bytes) & 0xFFFFFFFF
                write(UC_X86_REG_ESP, ref)
                cell.value = retaddr & 0xFFFFFFFF
                write(UC_X86_REG_EIP, ref)

    # ------------------------------------------------------------ 重入（CRT 初始化回调）

    def _reentry_stub_addr(self) -> int:
        if not self._reentry_stub:
            self._reentry_stub = self._stub_for("__reentry_return__")
        return self._reentry_stub

    def _is_exec_target(self, address: int) -> bool:
        """回调目标是否落在镜像或已分配内存内（避免把数据当函数调用）。"""
        if address <= 0:
            return False
        if self.image_base <= address < self.image_base + self.image_size:
            return True
        for base, size in self._allocs.items():
            if base <= address < base + size:
                return True
        return False

    def _place_reentry_target(self, ctx: dict[str, Any], target: int, args: list[int] | None = None) -> None:
        """把重入桩控制器切到 target：args=None 为原 API 帧回调（_initterm 等）；
        否则在栈上构造一次真实的 call target(args...) 帧（窗口过程/对话框过程等）。"""
        uc = self._uc
        if uc is None:
            return
        ptr = 8 if self.is64 else 4
        mask = (1 << 64) - 1 if self.is64 else 0xFFFFFFFF
        sp_reg = UC_X86_REG_RSP if self.is64 else UC_X86_REG_ESP
        pc_reg = UC_X86_REG_RIP if self.is64 else UC_X86_REG_EIP
        base = int(ctx["orig_sp"])
        if args is None:
            self._write_ptr(base, self._reentry_stub_addr())
            uc.reg_write(sp_reg, base)
            uc.reg_write(pc_reg, int(target) & mask)
            return
        vals = [int(x or 0) & mask for x in args]
        if self.is64:
            regs = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)
            extra = max(0, len(vals) - 4)
            need = 8 + 0x20 + extra * ptr
            new_sp = ((base - need) & ~0xF) - 8
            self._write_ptr(new_sp, self._reentry_stub_addr())
            for i, v in enumerate(vals):
                if i < 4:
                    uc.reg_write(regs[i], v)
                else:
                    self._write_ptr(new_sp + 0x20 + 8 + (i - 4) * ptr, v)
            uc.reg_write(sp_reg, new_sp)
        else:
            need = ptr * (1 + len(vals))
            new_sp = (base - need - 16) & ~0xF
            self._write_ptr(new_sp, self._reentry_stub_addr())
            for i, v in enumerate(vals):
                self._write_ptr(new_sp + ptr * (1 + i), v & 0xFFFFFFFF)
            uc.reg_write(sp_reg, new_sp)
        uc.reg_write(pc_reg, int(target) & mask)

    def _begin_reentry(
        self,
        targets: list[Any],
        *,
        cleanup: int | None = None,
        stop_on_nonzero: bool = False,
        result: int = 0,
        kind: str = "",
        call_args: list[int] | None = None,
    ) -> bool:
        """把当前 API 桩的返回地址换成重入桩并跳到 targets[0]。

        调用约定：进入桩时 SP 指向原返回地址；这里只改写 [SP] 为重入桩地址，
        保持 SP 不变——等价于一次 ``call target``（x64 栈 16 字节对齐也一致）。
        targets 元素可以是 int（API 帧回调），也可以是 (target, [args...])：
        后者会按 x64/x86 调用约定在栈/寄存器上构造真实的参数帧（窗口过程/对话框
        过程/线程入口）。回调 ret 弹出重入桩地址后进入下一个回调，全部结束后
        恢复 orig_sp + ptr + cleanup，并把 result 写回返回值寄存器。
        """
        if not targets:
            return False
        uc = self._uc
        assert uc is not None
        sp = self._sp()
        orig_ret = self._read_ptr(sp)
        queue: list[Any] = []
        for i, t in enumerate(targets):
            if isinstance(t, (tuple, list)):
                tgt = int(t[0] or 0)
                targs = [int(x or 0) for x in (t[1] or [])] if len(t) > 1 else []
                if tgt:
                    queue.append((tgt, targs))
            else:
                tgt = int(t or 0)
                if not tgt:
                    continue
                targs = list(call_args or []) if (i == 0 and call_args is not None) else None
                queue.append((tgt, targs))
        if not queue:
            return False
        first_target, first_args = queue.pop(0)
        saved_regs: dict[int, int] = {}
        saved_teb: tuple[bytes, bytes] | None = None
        if kind == "thread":
            regs = (
                (UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_RDI, UC_X86_REG_RSI,
                 UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15)
                if self.is64 else
                (UC_X86_REG_EBX, UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP)
            )
            for reg in regs:
                try:
                    saved_regs[int(reg)] = int(uc.reg_read(reg))
                except UcError:
                    pass
            # 线程共享同一份 fake TEB 页；Go runtime 的 osSetupTLS 会把 GS:[0]
            # 改成新 m 的 TLS 槽，线程被隔离/结束后必须恢复主线程的 TEB 前缀，
            # 否则主线程 runtime.mcall 取到空 g 后会空引用崩溃。
            try:
                tb = self._teb_base
                if tb:
                    # TEB 实际占 2 页：0x1480 起是 TlsSlots（Go 的 g 指针在
                    # tls_g 槽里，可能落在第 2 页），必须整段保存/恢复。
                    page0 = bytes(uc.mem_read(0, 0x1000))
                    teb2 = bytes(uc.mem_read(tb, 0x2000))
                    saved_teb = (teb2, page0)
            except Exception:
                saved_teb = None
        elif first_args is not None:
            # 窗口过程/对话框过程必须在返回 API 调用者前恢复被调用者保存寄存器。
            try:
                for reg in self._callee_saved_regs():
                    saved_regs[int(reg)] = int(uc.reg_read(reg))
            except Exception:
                saved_regs = {}
        if cleanup is None:
            try:
                cleanup = int(self._current_api[3]) if self._current_api else 0
            except Exception:
                cleanup = 0
        self._reentry_stack.append(
            {
                "queue": queue,
                "orig_sp": sp,
                "orig_ret": orig_ret,
                "cleanup": int(cleanup),
                "stop_on_nonzero": bool(stop_on_nonzero),
                "result": int(result),
                "steps": 0,
                "api_start": self._api_calls,
                "events_start": len(self._events),
                "business_start": self._business_events,
                "own_business": 0,
                "kind": kind,
                "regs": saved_regs,
                "saved_teb": saved_teb,
                "win_frame": first_args is not None,
            }
        )
        self._place_reentry_target(self._reentry_stack[-1], first_target, first_args)
        self._reentry_started = True
        return True

    # ------------------------------------------------------------ Go M 线程可恢复挂起
    def _thread_ctx_regs(self):
        """完整寄存器集合：用于恢复挂起的 Go M 线程（在 API 返回点继续）。"""
        if self.is64:
            return (
                UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
                UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
                UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
                UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
                UC_X86_REG_RIP, UC_X86_REG_EFLAGS,
            )
        return (
            UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
            UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP, UC_X86_REG_ESP,
            UC_X86_REG_EIP, UC_X86_REG_EFLAGS,
        )

    def _callee_saved_regs(self):
        if self.is64:
            return (
                UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_RDI, UC_X86_REG_RSI,
                UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
            )
        return (UC_X86_REG_EBX, UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP)

    def _save_thread_teb(self):
        uc = self._uc
        if uc is None:
            return None
        try:
            tb = self._teb_base
            if tb:
                page0 = bytes(uc.mem_read(0, 0x1000))
                teb2 = bytes(uc.mem_read(tb, 0x2000))
                return (teb2, page0)
        except Exception:
            pass
        return None

    def _apply_thread_teb(self, snap) -> None:
        uc = self._uc
        if not snap or uc is None:
            return
        try:
            if self._teb_base:
                uc.mem_write(self._teb_base, snap[0])
            uc.mem_write(0, snap[1])
        except Exception:
            pass

    def _new_thread_stack(self) -> tuple[int, int]:
        size = 0x40000
        base = self._alloc(size)
        if not base:
            return 0, 0
        top = (base + size - 0x10) & ~0xF
        return base, top

    def _snapshot_after_api_return(self, retval: int) -> dict[int, int]:
        """保存当前线程在 API 返回后的完整 CPU 上下文。"""
        uc = self._uc
        regs: dict[int, int] = {}
        if uc is not None:
            for reg in self._thread_ctx_regs():
                try:
                    regs[int(reg)] = int(uc.reg_read(reg))
                except Exception:
                    pass
        info = self._current_api
        if info is not None:
            _name, sp, retaddr, cleanup, ptr = info
            if self.is64:
                regs[int(UC_X86_REG_RAX)] = int(retval) & 0xFFFFFFFFFFFFFFFF
                regs[int(UC_X86_REG_RSP)] = int(sp) + ptr
                regs[int(UC_X86_REG_RIP)] = int(retaddr)
            else:
                regs[int(UC_X86_REG_EAX)] = int(retval) & 0xFFFFFFFF
                regs[int(UC_X86_REG_ESP)] = int(sp) + ptr + int(cleanup)
                regs[int(UC_X86_REG_EIP)] = int(retaddr)
        return regs

    def _begin_own_stack_thread(
        self, start: int, param: int, cleanup: int, result: int
    ) -> bool:
        """用独立线程栈启动 Go M 线程，便于其阻塞时挂起、被 SetEvent 唤醒后恢复。"""
        uc = self._uc
        if uc is None:
            return False
        base, top = self._new_thread_stack()
        if not base or not top:
            return False
        ptr = 8 if self.is64 else 4
        sp = self._sp()
        orig_ret = self._read_ptr(sp)
        saved_regs: dict[int, int] = {}
        for reg in self._callee_saved_regs():
            try:
                saved_regs[int(reg)] = int(uc.reg_read(reg))
            except Exception:
                pass
        saved_teb = self._save_thread_teb()
        slot = top - ptr
        self._write_ptr(slot, self._reentry_stub_addr())
        mask = 0xFFFFFFFFFFFFFFFF if self.is64 else 0xFFFFFFFF
        if self.is64:
            uc.reg_write(UC_X86_REG_RCX, int(param) & mask)
            uc.reg_write(UC_X86_REG_RSP, slot)
        else:
            self._write_ptr(top, int(param) & mask)
            uc.reg_write(UC_X86_REG_ESP, slot)
        self._reentry_stack.append(
            {
                "queue": [],
                "orig_sp": int(sp),
                "orig_ret": int(orig_ret),
                "cleanup": int(cleanup),
                "stop_on_nonzero": False,
                "result": int(result),
                "steps": 0,
                "api_start": self._api_calls,
                "events_start": len(self._events),
                "business_start": self._business_events,
                "own_business": 0,
                "kind": "thread",
                "regs": saved_regs,
                "saved_teb": saved_teb,
                "own_stack": True,
                "stack_top": int(top),
                "stack_base": int(base),
                "insns_start": int(self._insns),
                "thread_start": int(start),
                "budget_calls": self._budget_calls,
                "budget_noise_calls": self._budget_noise_calls,
                "budget_extended": self._budget_extended,
                "api_limit": self._api_limit,
            }
        )
        self._thread_depth += 1
        # 每个工作线程拥有独立的 API 行为预算：避免线程内 CRT/初始化调用
        # 耗尽主线程的 400 次正常行为预算，导致 CreateThread 返回后主线程
        # 还没执行载荷就被 max_api_calls 截停。线程退出时恢复父线程计数。
        self._budget_calls = 0
        self._budget_noise_calls = 0
        self._budget_extended = False
        self._api_limit = self.budget.max_api_calls
        uc.reg_write(
            UC_X86_REG_RIP if self.is64 else UC_X86_REG_EIP,
            int(start) & mask,
        )
        self._reentry_started = True
        return True

    def _leave_thread_to_parent(self, ctx: dict[str, Any]) -> bool:
        """弹出当前线程重入帧并恢复调用它的线程（不产生 ThreadFault 事件）。"""
        if not self._reentry_stack or self._reentry_stack[-1] is not ctx:
            return False
        self._reentry_stack.pop()
        self._thread_depth = max(0, self._thread_depth - 1)
        self._restore_thread_teb(ctx)
        self._restore_thread_budget(ctx)
        uc = self._uc
        if uc is None:
            return True
        for reg, val in (ctx.get("regs") or {}).items():
            try:
                uc.reg_write(reg, val)
            except UcError:
                pass
        ptr = 8 if self.is64 else 4
        sp = int(ctx["orig_sp"]) + ptr + (0 if self.is64 else int(ctx.get("cleanup") or 0))
        self._write_return(int(ctx.get("result") or 0))
        uc.reg_write(UC_X86_REG_RSP if self.is64 else UC_X86_REG_ESP, sp)
        uc.reg_write(
            UC_X86_REG_RIP if self.is64 else UC_X86_REG_EIP,
            int(ctx["orig_ret"]),
        )
        self._reentry_started = True
        return True

    def _suspend_current_thread(self, handle: int, wait_handles=None) -> bool:
        """工作线程等待未置信号的事件/多事件：保存现场并挂起，等待 SetEvent 恢复。"""
        if not self._reentry_stack:
            return False
        ctx = self._reentry_stack[-1]
        if ctx.get("kind") != "thread" or ctx.get("own_stack") is not True:
            return False
        regs = self._snapshot_after_api_return(0)
        wh = [int(h) for h in (wait_handles or [handle])]
        parked = {
            "regs": regs,
            "teb": self._save_thread_teb(),
            "stack_top": ctx.get("stack_top"),
            "stack_base": ctx.get("stack_base"),
            "thread_start": ctx.get("thread_start") or 0,
            "own_business": ctx.get("own_business", 0),
            "wait_handles": wh,
        }
        # 可等待任一事件的多事件等待：按每个句柄登记同一个现场，任一 SetEvent 均可唤醒。
        for h in (wh or [int(handle)]):
            lst = self._parked_threads.setdefault(int(h), [])
            if parked not in lst:
                lst.append(parked)
        return self._leave_thread_to_parent(ctx)

    def _resume_parked_thread(self, handle: int) -> bool:
        """SetEvent 唤醒一个挂起在该事件上的工作线程（在当前 API 调用内同步运行）。"""
        key = int(handle)
        lst = self._parked_threads.get(key)
        if not lst:
            return False
        uc = self._uc
        info = self._current_api
        if uc is None or info is None:
            return False
        parked = lst.pop(0)
        # 从其余等待句柄链表中移除同一现场，防止重复唤醒。
        for h, other in list(self._parked_threads.items()):
            if any(p is parked for p in other):
                other[:] = [p for p in other if p is not parked]
                if not other:
                    self._parked_threads.pop(h, None)
        wait_index = 0
        wh = parked.get("wait_handles") or []
        try:
            wait_index = wh.index(key)
        except Exception:
            wait_index = 0
        regs = parked.get("regs") or {}
        if self.is64:
            regs[int(UC_X86_REG_RAX)] = int(wait_index)
        else:
            regs[int(UC_X86_REG_EAX)] = int(wait_index)
        parked["regs"] = regs
        _name, sp, retaddr, cleanup, _ptr = info
        saved_regs: dict[int, int] = {}
        for reg in self._callee_saved_regs():
            try:
                saved_regs[int(reg)] = int(uc.reg_read(reg))
            except Exception:
                pass
        saved_teb = self._save_thread_teb()
        self._reentry_stack.append(
            {
                "queue": [],
                "orig_sp": int(sp),
                "orig_ret": int(retaddr),
                "cleanup": int(cleanup),
                "stop_on_nonzero": False,
                "result": 1,
                "steps": 0,
                "api_start": self._api_calls,
                "events_start": len(self._events),
                "business_start": self._business_events,
                "own_business": int(parked.get("own_business") or 0),
                "kind": "thread",
                "regs": saved_regs,
                "saved_teb": saved_teb,
                "own_stack": True,
                "stack_top": parked.get("stack_top"),
                "stack_base": parked.get("stack_base"),
                "thread_start": parked.get("thread_start") or 0,
                "resumed": True,
                "budget_calls": self._budget_calls,
                "budget_noise_calls": self._budget_noise_calls,
                "budget_extended": self._budget_extended,
                "api_limit": self._api_limit,
            }
        )
        self._thread_depth += 1
        self._budget_calls = 0
        self._budget_noise_calls = 0
        self._budget_extended = False
        self._api_limit = self.budget.max_api_calls
        self._apply_thread_teb(parked.get("teb"))
        for reg, val in (parked.get("regs") or {}).items():
            try:
                uc.reg_write(reg, val)
            except UcError:
                pass
        self._reentry_started = True
        return True

    def _on_reentry_return(self, uc: Uc) -> None:
        ctx = self._reentry_stack[-1] if self._reentry_stack else None
        if ctx is None:
            self._stop_requested = True
            self._stop_reason = "reentry_underflow"
            uc.emu_stop()
            return
        ptr = 8 if self.is64 else 4
        sp_slot = self._sp() - ptr  # 回调 ret 把重入桩地址弹掉了；槽位仍在 orig_sp
        sp_reg = UC_X86_REG_RSP if self.is64 else UC_X86_REG_ESP
        pc_reg = UC_X86_REG_RIP if self.is64 else UC_X86_REG_EIP
        retval = int(uc.reg_read(UC_X86_REG_RAX if self.is64 else UC_X86_REG_EAX))
        if ctx["stop_on_nonzero"] and retval:
            ctx["result"] = retval
            ctx["queue"].clear()
        ctx["steps"] += 1
        if (
            not ctx["queue"]
            and ctx.get("kind") == "dialog"
            and ctx.get("dialog_modal")
            and not ctx.get("followup_done")
            and not ctx.get("dialog_ended")
        ):
            # 仅模态 DialogBox* 需要模拟「用户在对话框内点击并结束」；CreateDialog*
            # 是非模态，调用方在返回后还会继续配置控件/子类化窗口过程，提前注入点击
            # 会抢在初始化前执行，导致后续按钮全部被标记已点而消息循环立即退出。
            ctx["followup_done"] = True
            ctx["queue"].extend(self._dialog_followup_msgs(ctx))
        if ctx["queue"] and ctx["steps"] <= REENTRY_MAX_STEPS:
            nxt = ctx["queue"].pop(0)
            if isinstance(nxt, (tuple, list)):
                self._place_reentry_target(ctx, int(nxt[0]), [int(x or 0) for x in (nxt[1] or [])] if len(nxt) > 1 else [])
            else:
                self._place_reentry_target(ctx, int(nxt), None)
            return
        if ctx["steps"] > REENTRY_MAX_STEPS:
            self._notes.append(f"重入回调超过 {REENTRY_MAX_STEPS} 次，提前结束")
            ctx["result"] = ctx.get("result") or 0
        self._reentry_stack.pop()
        if ctx.get("kind") == "thread":
            self._thread_depth = max(0, self._thread_depth - 1)
            self._restore_thread_teb(ctx)
            self._restore_thread_budget(ctx)
            self._event("thread", "ThreadReturn", "线程入口返回", retval=retval)
            for reg, val in (ctx.get("regs") or {}).items():
                try:
                    uc.reg_write(reg, val)
                except UcError:
                    pass
        elif ctx.get("win_frame"):
            for reg, val in (ctx.get("regs") or {}).items():
                try:
                    uc.reg_write(reg, val)
                except UcError:
                    pass
        if ctx.get("stop_after"):
            self._stop(str(ctx["stop_after"]))
            uc.emu_stop()
            return
        uc.reg_write(sp_reg, ctx["orig_sp"] + ptr + (0 if self.is64 else ctx["cleanup"]))
        if ctx.get("capture_result"):
            ctx["result"] = retval
        self._write_return(int(ctx.get("result") or 0))
        uc.reg_write(pc_reg, ctx["orig_ret"])

    def _restore_thread_teb(self, ctx: dict[str, Any]) -> None:
        snap = ctx.get("saved_teb")
        uc = self._uc
        if not snap or uc is None:
            return
        try:
            if self._teb_base:
                uc.mem_write(self._teb_base, snap[0])
            uc.mem_write(0, snap[1])
        except Exception:
            pass

    def _restore_thread_budget(self, ctx: dict[str, Any]) -> None:
        if "budget_calls" not in ctx:
            return
        self._budget_calls = int(ctx.get("budget_calls") or 0)
        self._budget_noise_calls = int(ctx.get("budget_noise_calls") or 0)
        self._budget_extended = bool(ctx.get("budget_extended"))
        self._api_limit = int(ctx.get("api_limit") or self.budget.max_api_calls)

    def _flush_pending_thread(
        self, ret: int, nargs: int, cdecl: bool = False, stop_after: str = ""
    ) -> bool:
        """在同步点调度一个先前 CreateThread 排队的工作线程。

        进入当前 API 桩时 SP 指向其返回地址；这里把返回地址换成重入桩并跳入线程入口。
        线程返回/被隔离后，重入桩恢复当前 API 的返回地址、栈清理与返回值 ret，
        等价于「当前 API 在等待期间让工作线程运行了一小段」。
        """
        limit = 4 if self._is_go_binary else 2
        if not self._pending_threads or self._thread_depth >= limit:
            return False
        if self._reentry_stack and self._reentry_stack[-1].get("kind") != "thread":
            return False
        start, param = self._pending_threads.pop(0)
        uc = self._uc
        if uc is None or not self._is_exec_target(start):
            return False
        sp = self._sp()
        ptr = 8 if self.is64 else 4
        cleanup = 0 if (self.is64 or cdecl) else nargs * ptr
        # 所有工作线程都使用独立线程栈：共享主线程栈时线程内部的局部缓冲区会
        # 向下覆盖调用者（主线程）栈帧里的句柄/局部变量，常见表现是 CreateEvent
        # 拿到的句柄随后变成 0，等待循环在 NULL 句柄上空转到 API 预算耗尽。
        return self._begin_own_stack_thread(start, param, cleanup, int(ret))
        if self.is64:
            uc.reg_write(UC_X86_REG_RCX, param & 0xFFFFFFFFFFFFFFFF)
        else:
            self._write_ptr(sp + ptr, param & 0xFFFFFFFF)
        if not self._begin_reentry([start], cleanup=cleanup, result=int(ret), kind="thread"):
            return False
        self._reentry_stack[-1]["stop_after"] = stop_after
        self._thread_depth += 1
        return True

    def _abort_callback(self, reason: str, pc: int = 0) -> bool:
        """窗口过程/对话框回调内部未处理异常：隔离该回调并回到 API 调用者继续跑。

        真实 GUI 程序里单个按钮/定时器处理函数异常通常由消息循环外层的 SEH/顶层
        异常过滤器吞掉，不应让整条模拟停在回调内丢掉后续行为。
        """
        if not self._reentry_stack or self._reentry_stack[-1].get("kind") not in ("win", "dialog"):
            return False
        ctx = self._reentry_stack.pop()
        uc = self._uc
        if uc is None:
            return True
        for reg, val in (ctx.get("regs") or {}).items():
            try:
                uc.reg_write(reg, val)
            except UcError:
                pass
        ptr = 8 if self.is64 else 4
        uc.reg_write(
            UC_X86_REG_RSP if self.is64 else UC_X86_REG_ESP,
            ctx["orig_sp"] + ptr + (0 if self.is64 else ctx["cleanup"]),
        )
        self._write_return(int(ctx.get("result") or 0))
        uc.reg_write(UC_X86_REG_RIP if self.is64 else UC_X86_REG_EIP, ctx["orig_ret"])
        self._stop_requested = False
        self._stop_reason = ""
        self.result.error = ""
        self._notes.append(f"GUI 回调异常已隔离: {str(reason)[:80]}")
        return True

    def _abort_thread(self, reason: str, pc: int = 0) -> bool:
        """线程入口内部崩溃/未处理异常：终止该线程并恢复 CreateThread 调用者继续跑。

        真实 Windows 中工作线程崩溃不会抹掉主线程已执行的行为；同步线程模拟若在
        线程内停下会丢失主线程后续载荷，因此线程级故障必须隔离。
        """
        if not self._reentry_stack or self._reentry_stack[-1].get("kind") != "thread":
            return False
        ctx = self._reentry_stack.pop()
        self._thread_depth = max(0, self._thread_depth - 1)
        self._restore_thread_teb(ctx)
        self._restore_thread_budget(ctx)
        self._event("thread", "ThreadFault", str(reason)[:140], reason=str(reason), pc=pc)
        uc = self._uc
        if uc is None:
            return True
        for reg, val in (ctx.get("regs") or {}).items():
            try:
                uc.reg_write(reg, val)
            except UcError:
                pass
        if ctx.get("stop_after"):
            self._stop(str(ctx["stop_after"]))
            return True
        ptr = 8 if self.is64 else 4
        uc.reg_write(
            UC_X86_REG_RSP if self.is64 else UC_X86_REG_ESP,
            ctx["orig_sp"] + ptr + (0 if self.is64 else ctx["cleanup"]),
        )
        self._write_return(int(ctx.get("result") or 0))
        uc.reg_write(UC_X86_REG_RIP if self.is64 else UC_X86_REG_EIP, ctx["orig_ret"])
        self._stop_requested = False
        self._stop_reason = ""
        self.result.error = ""
        return True

    def _fast_reg_read(self, reg: int) -> int:
        status = self._reg_read_raw(reg, self._reg_ref)
        if status:
            raise UcError(status, reg)
        return int(self._reg_cell.value)

    def _fast_reg_write(self, reg: int, value: int) -> None:
        self._reg_cell.value = int(value) & 0xFFFFFFFFFFFFFFFF
        status = self._reg_write_raw(reg, self._reg_ref)
        if status:
            raise UcError(status, reg)

    def _sp(self) -> int:
        return self._fast_reg_read(UC_X86_REG_RSP if self.is64 else UC_X86_REG_ESP)

    def _recover_from_fault(self, exc: UcError) -> int:
        """VM 壳的 SEH/反调试诱饵跳转恢复：从栈上挑一个镜像内地址继续。

        这不是完整 SEH：只对 fake_system 的 VM 壳、且还没有任何 dump 时启用，
        把「跳到未映射/零页」的异常当作诱饵，尝试栈上最像处理器的返回地址。
        恢复次数有上限，候选仍要过 vmunpack 的差异门槛。
        """
        uc = self._uc
        if uc is None:
            return 0
        pointer = 8 if self.is64 else 4
        pc = self._pc()
        sp = self._sp()
        values: list[int] = []
        for index in range(16):
            value = self._read_ptr(sp + pointer * index)
            if value:
                values.append(value)
        image_end = self.image_base + self.image_size
        candidates: list[int] = []
        for value in values:
            if not (self.image_base <= value < image_end):
                continue
            if value == pc or (value & ~0xFFF) == (pc & ~0xFFF):
                continue
            if value not in candidates:
                candidates.append(value)
        if not candidates:
            self._event(
                "fault_recovery", "vm_fault_recovery",
                f"no_candidate from 0x{pc:x}", from_pc=pc, values=values[:12],
            )
            return 0
        # 优先栈上更高的地址：VM 保护壳常把恢复点/处理器放在返回地址之后。
        target = max(candidates)
        uc.reg_write(UC_X86_REG_RIP if self.is64 else UC_X86_REG_EIP, target)
        uc.reg_write(UC_X86_REG_RSP if self.is64 else UC_X86_REG_ESP, sp + 2 * pointer)
        record = {"from": pc, "to": target, "error": str(exc), "sp": sp}
        self._fault_recoveries.append(record)
        self._event(
            "fault_recovery", "vm_fault_recovery",
            f"0x{pc:x} -> 0x{target:x} ({str(exc)[:60]})", **record,
        )
        return target

    # ------------------------------------------------------------ x86 SEH 分发

    def _seh_stub_addr(self) -> int:
        if not self._seh_stub:
            addr = self._stub_for("__seh_return__")
            if addr:
                self._stubs[addr] = "__seh_return__"
                self._seh_stub = addr
        return self._seh_stub

    @staticmethod
    def _seh_u32(value: int) -> bytes:
        return (int(value) & 0xFFFFFFFF).to_bytes(4, "little")

    def _build_exception_record(
        self, addr: int, code: int, fault_pc: int, access: int, fault_addr: int, params: list[int]
    ) -> None:
        blob = bytearray(0x50)
        blob[0:4] = self._seh_u32(code)
        blob[12:16] = self._seh_u32(fault_pc)
        if code == 0xC0000005:
            blob[16:20] = self._seh_u32(2)
            blob[20:24] = self._seh_u32(access)  # 0=read 1=write 8=execute
            blob[24:28] = self._seh_u32(fault_addr)
        else:
            given = list(params or [])[:15]
            blob[16:20] = self._seh_u32(len(given))
            for index, item in enumerate(given):
                blob[20 + 4 * index : 24 + 4 * index] = self._seh_u32(item)
        self._write(addr, bytes(blob))

    def _capture_context(self, addr: int, fault_pc: int) -> None:
        """按 x86 CONTEXT 布局写入当前寄存器（偏移与 winnt.h 一致）。"""
        uc = self._uc
        if uc is None:
            return
        blob = bytearray(0x2CC)
        blob[0:4] = self._seh_u32(0x0001001F)  # CONTEXT_i386|CONTROL|INTEGER|SEGMENTS|FLOATING|DEBUG
        for i in range(4):
            blob[4 + 4 * i : 8 + 4 * i] = self._seh_u32(self._dr_regs[i])
        blob[0x14:0x18] = self._seh_u32(self._dr6)
        blob[0x18:0x1C] = self._seh_u32(self._dr7)
        mapping = (
            (0x8C, 0),        # SegGs
            (0x90, 0x3B),     # SegFs
            (0x94, 0x23),     # SegEs
            (0x98, 0x23),     # SegDs
            (0x9C, int(uc.reg_read(UC_X86_REG_EDI))),
            (0xA0, int(uc.reg_read(UC_X86_REG_ESI))),
            (0xA4, int(uc.reg_read(UC_X86_REG_EBX))),
            (0xA8, int(uc.reg_read(UC_X86_REG_EDX))),
            (0xAC, int(uc.reg_read(UC_X86_REG_ECX))),
            (0xB0, int(uc.reg_read(UC_X86_REG_EAX))),
            (0xB4, int(uc.reg_read(UC_X86_REG_EBP))),
            (0xB8, fault_pc),
            (0xBC, 0x1B),     # SegCs
            (0xC0, int(uc.reg_read(UC_X86_REG_EFLAGS))),
            (0xC4, int(uc.reg_read(UC_X86_REG_ESP))),
            (0xC8, 0x23),     # SegSs
        )
        for offset, value in mapping:
            blob[offset : offset + 4] = self._seh_u32(value)
        self._write(addr, bytes(blob))

    def _restore_context(self, addr: int) -> bool:
        uc = self._uc
        if uc is None:
            return False
        blob = self._read(addr, 0xCC)
        if not blob or len(blob) < 0xCC:
            return False

        def d(offset: int) -> int:
            return int.from_bytes(blob[offset : offset + 4], "little")

        uc.reg_write(UC_X86_REG_EDI, d(0x9C))
        uc.reg_write(UC_X86_REG_ESI, d(0xA0))
        uc.reg_write(UC_X86_REG_EBX, d(0xA4))
        uc.reg_write(UC_X86_REG_EDX, d(0xA8))
        uc.reg_write(UC_X86_REG_ECX, d(0xAC))
        uc.reg_write(UC_X86_REG_EAX, d(0xB0))
        uc.reg_write(UC_X86_REG_EBP, d(0xB4))
        uc.reg_write(UC_X86_REG_EFLAGS, d(0xC0))
        uc.reg_write(UC_X86_REG_ESP, d(0xC4))
        uc.reg_write(UC_X86_REG_EIP, d(0xB8))
        self._configure_hw_breakpoints(
            [d(4), d(8), d(0xC), d(0x10)], d(0x14), d(0x18)
        )
        return True

    def _configure_hw_breakpoints(self, regs: list[int], dr6: int, dr7: int) -> None:
        """根据 CONTEXT 中的 DR0-DR3/DR7 启用/撤销 x86 硬件执行断点钩子。"""
        self._dr_regs = [int(x) & 0xFFFFFFFF for x in regs[:4]]
        self._dr6 = int(dr6) & 0xFFFFFFFF
        self._dr7 = int(dr7) & 0xFFFFFFFF
        active: dict[int, int] = {}
        for i, addr in enumerate(self._dr_regs):
            local = self._dr7 & (1 << (2 * i))
            glob = self._dr7 & (1 << (2 * i + 1))
            rw = (self._dr7 >> (16 + 4 * i)) & 3
            if addr and (local or glob) and rw == 0:
                active[addr] = i
        if active == self._hw_bp_active and all(h is not None for h in self._hw_bp_hooks):
            return
        uc = self._uc
        if uc is not None:
            for h in self._hw_bp_hooks:
                try:
                    uc.hook_del(h)
                except Exception:
                    pass
        self._hw_bp_hooks = []
        self._hw_bp_active = active
        if uc is None or not active:
            return
        for addr in active:
            def _on_hw_bp(uc_, address_, size_, user_data_):
                if self._hw_bp_pending is not None:
                    return
                self._hw_bp_pending = int(address_) & 0xFFFFFFFF
                try:
                    uc_.emu_stop()
                except Exception:
                    pass
            try:
                h = uc.hook_add(UC_HOOK_CODE, _on_hw_bp, None, addr, addr)
                self._hw_bp_hooks.append(h)
            except Exception:
                pass

    def _begin_seh(
        self,
        code: int,
        fault_pc: int,
        access: int = 0,
        fault_addr: int = 0,
        params: list[int] | None = None,
    ) -> int:
        """按 TEB fs:[0] 的 SEH 链分发异常；返回处理器入口地址，0 表示无人处理/不支持。"""
        if self.is64 or self._uc is None:
            return 0
        # 真实 CPU 在进入异常处理路径时清除 EFLAGS.TF；unicorn 不会自动清，
        # 若单步异常（popfd 置 TF）后带着 TF 进入 SEH 处理器，会在每条指令上
        # 反复触发单步异常，导致处理器根本执行不完。这里在保存 CONTEXT 前清掉 TF。
        try:
            eflags = int(self._uc.reg_read(UC_X86_REG_EFLAGS))
            if eflags & 0x100:
                self._uc.reg_write(UC_X86_REG_EFLAGS, eflags & ~0x100)
        except Exception:
            pass
        key = (int(code) & 0xFFFFFFFF, int(fault_pc) & 0xFFFFFFFF)
        progressed = (
            self._api_calls != self._seh_last_fault_api
            or abs(self._insns - self._seh_last_fault_insns) > 512
        )
        if key == self._seh_last_fault and not progressed:
            self._seh_repeat += 1
        else:
            self._seh_last_fault = key
            self._seh_repeat = 1
        self._seh_last_fault_insns = self._insns
        self._seh_last_fault_api = self._api_calls
        if self._seh_repeat >= 3:
            # 同一个异常被 SEH 处理器原样放回（返回 ContinueExecution 后再次触发）：
            # 真实 Windows 会无限重试，这里视为未处理直接收尾，避免空转烧预算。
            return 0
        if len(self._seh_frames) >= 24:
            self._seh_frames.clear()  # 处理器跳走没返回留下的陈旧帧
        _seh_slot = self._teb_base if self._fs_uses_teb_base else 0
        record = self._read_ptr(_seh_slot) & 0xFFFFFFFF
        return self._seh_walk(record, code, fault_pc, access, fault_addr, list(params or []), None)

    def _seh_walk(
        self,
        record: int,
        code: int,
        fault_pc: int,
        access: int,
        fault_addr: int,
        params: list[int],
        frame: dict[str, Any] | None,
    ) -> int:
        uc = self._uc
        if uc is None:
            return 0
        hook_lo, hook_hi = self._hook_base, self._hook_base + HOOK_SIZE
        guard = 0
        while record not in (0, 0xFFFFFFFF) and guard < 64:
            guard += 1
            blob = self._read(record, 8)
            if not blob or len(blob) < 8:
                return 0
            next_record = int.from_bytes(blob[0:4], "little")
            handler = int.from_bytes(blob[4:8], "little")
            if record == self._seh_initial_record:
                # 假进程环境的初始链头（handler 是假系统 DLL 地址，不是真处理器）
                record = next_record
                continue
            if not handler or hook_lo <= handler < hook_hi or not self._read(handler, 2):
                # 处理器地址不可用（例如 IAT 里的托管桩/未建模桩）→ 继续沿链找
                record = next_record
                continue
            if frame is None:
                base = self._scratch_ptr("seh_scratch", 0x1000)
                if not base:
                    return 0
                slot = len(self._seh_frames) % 8
                slot_base = base + slot * 0x400
                rec_addr = slot_base
                ctx_addr = slot_base + 0x80
                self._build_exception_record(rec_addr, code, fault_pc, access, fault_addr, params)
                self._capture_context(ctx_addr, fault_pc)
                frame = {
                    "slot": slot,
                    "rec": rec_addr,
                    "ctx": ctx_addr,
                    "record": record,
                    "code": code,
                    "fault_pc": fault_pc,
                    "access": access,
                    "fault_addr": fault_addr,
                    "params": params,
                }
                if code == 0x80000003 and (self._read(fault_pc, 1) or b"") == b"\xcc":
                    # 记录断点异常前的 CONTEXT，处理器返回后若只把 EIP 推进 1 字节
                    # （典型 int3 异常跳过处理器），可把该字节换成 NOP 复用原生执行：
                    # 语义等价但不必为每次 int3 往返 Python SEH 分发。
                    frame["ctx_before_cc"] = self._read(ctx_addr, 0xCC)
                self._seh_frames.append(frame)
            else:
                frame["record"] = record
            stub = self._seh_stub_addr()
            if not stub:
                return 0
            call_sp = (self._sp() - 0x14) & 0xFFFFFFFF
            self._write_ptr(call_sp, stub)
            self._write_ptr(call_sp + 4, frame["rec"])
            self._write_ptr(call_sp + 8, record)
            self._write_ptr(call_sp + 12, frame["ctx"])
            self._write_ptr(call_sp + 16, 0)
            uc.reg_write(UC_X86_REG_ESP, call_sp)
            uc.reg_write(UC_X86_REG_EIP, handler & 0xFFFFFFFF)
            self._seh_dispatches += 1
            return handler
        return 0

    def _seh_call_funclet(self, frame: dict[str, Any], target: int, ebp: int, phase: str) -> bool:
        """在原始 EBP 栈帧上调用 MSVC SEH 过滤器/__except funclet。

        __except_handler3 编译产物以 EBP 访问原函数局部变量（包括
        [EBP-0x14] 的 EXCEPTION_POINTERS 指针），因此不能像普通 API 那样
        在调用点栈顶调用，而是切换到一个安全的临时栈并保留 EBP。
        """
        uc = self._uc
        if uc is None or not target:
            return False
        slot = int(frame.get("slot", 0)) % 8
        base = self._scratch_ptr(f"seh_funclet_stack_{slot}", 0x2000)
        if not base:
            return False
        sp = ((base + 0xE00) & ~0xF) - 4
        stub = self._seh_stub_addr()
        if not stub:
            return False
        self._write_u32(sp, stub)
        frame["phase"] = phase
        uc.reg_write(UC_X86_REG_ESP, sp & 0xFFFFFFFF)
        uc.reg_write(UC_X86_REG_EBP, ebp & 0xFFFFFFFF)
        uc.reg_write(UC_X86_REG_EIP, target & 0xFFFFFFFF)
        return True

    def _seh_next_or_unhandled(self, frame: dict[str, Any]) -> None:
        frame.pop("phase", None)
        blob = self._read(frame["record"], 8)
        next_record = int.from_bytes(blob[0:4], "little") if blob and len(blob) >= 8 else 0
        handler = self._seh_walk(
            next_record,
            frame["code"],
            frame["fault_pc"],
            frame["access"],
            frame["fault_addr"],
            frame["params"],
            frame,
        )
        if handler:
            return
        self._seh_frames.pop()
        reason = f"exception:seh_unhandled:{frame['code']:08x}@0x{frame['fault_pc']:x}"
        if self._abort_callback(reason, frame["fault_pc"]):
            return
        if self._abort_thread(reason, frame["fault_pc"]):
            return
        if self._vb_method_active:
            target = self._advance_past_vb_method_error(reason)
            if target:
                return
            self._stop("vb6_methods_done" if self._vb_methods_total else reason)
            return
        self._stop(reason)

    def _on_seh_return(self, uc: Uc) -> None:
        if not self._seh_frames:
            self._stop("seh_underflow")
            return
        frame = self._seh_frames[-1]
        phase = frame.get("phase")
        if phase == "filter":
            raw = int(uc.reg_read(UC_X86_REG_EAX)) & 0xFFFFFFFF
            res = raw - 0x100000000 if raw >= 0x80000000 else raw
            if res == -1:
                self._seh_frames.pop()
                self._restore_context(frame["ctx"])
                return
            if res == 1:
                record = frame["record"]
                oldscope = int(frame.get("seh_oldscope", -1))
                self._write_u32(record + 12, oldscope & 0xFFFFFFFF)
                ebp = (record + 0x10) & 0xFFFFFFFF
                handler = int(frame.get("seh_handler", 0))
                if handler and self._seh_call_funclet(frame, handler, ebp, "handler"):
                    uc.reg_write(UC_X86_REG_EAX, handler & 0xFFFFFFFF)
                    return
                self._seh_next_or_unhandled(frame)
                return
            # EXCEPTION_CONTINUE_SEARCH(0) 或其他非处理值：交给外层 SEH 帧
            self._seh_next_or_unhandled(frame)
            return
        if phase == "handler":
            # __except funclet 若按函数式路径返回，说明异常处理块已执行完毕；
            # 该分支通常直接跳回原函数 continue，走到这里则视为处理结束。
            self._seh_frames.pop()
            self._restore_context(frame["ctx"])
            return
        disposition = int(uc.reg_read(UC_X86_REG_EAX)) & 0xFFFFFFFF
        if disposition == 0:  # ExceptionContinueExecution
            self._seh_frames.pop()
            before = frame.get("ctx_before_cc")
            if before is not None:
                after = self._read(frame["ctx"], 0xCC)
                if after is not None and len(after) >= 0xCC and len(before) == len(after):
                    # 仅当处理器对 CONTEXT 的唯一净修改是把 EIP 从 INT3 推进到下一字节
                    # 时，才把该 INT3 原地改成 NOP；处理器若还改了寄存器/DR/段寄存器，
                    # 保留真实异常路径，避免丢掉副作用。
                    diff = [i for i in range(0xCC) if after[i] != before[i]]
                    if (
                        diff
                        and all(0xB8 <= i < 0xBC for i in diff)
                        and int.from_bytes(after[0xB8:0xBC], "little")
                        == ((frame["fault_pc"] + 1) & 0xFFFFFFFF)
                    ):
                        try:
                            uc.mem_write(frame["fault_pc"], b"\x90")
                            uc.ctl_remove_cache(frame["fault_pc"], frame["fault_pc"] + 1)
                        except Exception:
                            pass
            self._restore_context(frame["ctx"])
            return
        if disposition == 1:  # ExceptionContinueSearch
            blob = self._read(frame["record"], 8)
            next_record = int.from_bytes(blob[0:4], "little") if blob and len(blob) >= 8 else 0
            handler = self._seh_walk(
                next_record,
                frame["code"],
                frame["fault_pc"],
                frame["access"],
                frame["fault_addr"],
                frame["params"],
                frame,
            )
            if handler:
                return
            self._seh_frames.pop()
            reason = f"exception:seh_unhandled:{frame['code']:08x}@0x{frame['fault_pc']:x}"
            if self._abort_callback(reason, frame["fault_pc"]):
                return
            if self._abort_thread(reason, frame["fault_pc"]):
                return
            if self._vb_method_active:
                target = self._advance_past_vb_method_error(reason)
                if target:
                    return
                self._stop("vb6_methods_done" if self._vb_methods_total else reason)
                return
            self._stop(reason)
            return
        # 嵌套异常 / 展开冲突：按未处理收尾
        self._seh_frames.pop()
        reason = f"exception:seh_unhandled:{frame['code']:08x}@0x{frame['fault_pc']:x}"
        if self._abort_callback(reason, frame["fault_pc"]):
            return
        if self._abort_thread(reason, frame["fault_pc"]):
            return
        if self._vb_method_active:
            target = self._advance_past_vb_method_error(reason)
            if target:
                return
            self._stop("vb6_methods_done" if self._vb_methods_total else reason)
            return
        self._stop(reason)

    def _fastfail_code(self) -> int | None:
        """识别 Windows ``__fastfail``（x86/x64 均为 ``int 0x29``，ECX/RCX=失败码）。

        真实 Windows 上 __fastfail 不经过 SEH、直接终止进程；unicorn 会把它当成
        普通 CPU 异常抛出（EIP 已指向 int 之后），这里按前两个字节回溯识别。
        """
        uc = self._uc
        if uc is None:
            return None
        try:
            pc = self._pc()
            if self._read(pc - 2, 2) != b"\xcd\x29":
                return None
            reg = UC_X86_REG_RCX if self.is64 else UC_X86_REG_ECX
            return int(uc.reg_read(reg)) & 0xFFFFFFFF
        except Exception:
            return None

    def _try_seh_from_ucerror(self, exc: UcError) -> int:
        """把 unicorn 抛出的 CPU/内存错误翻译成 Windows 异常码并交给 SEH。"""
        if self.is64:
            return 0
        errno = int(getattr(exc, "errno", 0) or 0)
        pc = self._pc()
        raw = self._read(pc, 8) or b""
        access = 8
        fault_addr = 0
        seh_pc = pc
        if errno == UC_ERR_INSN_INVALID:
            if raw[:1] == b"\xf1":
                code = 0x80000004  # STATUS_SINGLE_STEP（ICEBP/int1）
            elif raw[:1] == b"\xcc":
                code = 0x80000003  # STATUS_BREAKPOINT
            else:
                code = 0xC000001D  # STATUS_ILLEGAL_INSTRUCTION
        elif errno == UC_ERR_EXCEPTION:
            prev1 = self._read(pc - 1, 1) or b""
            prev2 = self._read(pc - 2, 2) or b""
            if prev1 == b"\xcc":
                code = 0x80000003  # STATUS_BREAKPOINT；unicorn 的 EIP 已指向 int3 之后
                seh_pc = pc - 1
            elif prev2[:1] == b"\xcd" and prev2[1:2] == b"\x03":
                code = 0x80000003
                seh_pc = pc - 2
            elif prev2[:1] == b"\xcd" and prev2[1:2] == b"\x2d":
                code = 0x80000003  # int 2d 调试中断
                seh_pc = pc - 2
            elif prev2[:1] == b"\xcd" and prev2[1:2] == b"\x00":
                code = 0xC0000094
                seh_pc = pc - 2
            elif prev2[:1] == b"\xcd" and prev2[1:2] == b"\x04":
                code = 0xC0000095  # STATUS_INTEGER_OVERFLOW
                seh_pc = pc - 2
            elif raw[:1] == b"\xcc":
                code = 0x80000003
            elif raw[:1] == b"\xf1":
                code = 0x80000004
            elif raw[:1] == b"\xce":
                code = 0xC0000095  # INTO
            elif raw[:1] in (b"\xf6", b"\xf7"):
                modrm = raw[1] if len(raw) > 1 else 0
                code = 0xC0000094 if ((modrm >> 3) & 7) in (6, 7) else 0x80000004
            elif raw[:1] == b"\x62":
                code = 0xC000008C  # STATUS_ARRAY_BOUNDS_EXCEEDED（BOUND）
            elif raw[:2] == b"\x0f\x0b":
                code = 0xC000001D
            elif (
                raw[:1] in (b"\xfa", b"\xfb", b"\xf4", b"\xe4", b"\xe5", b"\xe6", b"\xe7",
                             b"\xec", b"\xed", b"\xee", b"\xef", b"\x6c", b"\x6d", b"\x6e", b"\x6f")
                or raw[:2] in (b"\x0f\x06", b"\x0f\x07", b"\x0f\x08", b"\x0f\x09",
                               b"\x0f\x20", b"\x0f\x21", b"\x0f\x22", b"\x0f\x23",
                               b"\x0f\x30", b"\x0f\x32", b"\x0f\x33", b"\x0f\x34", b"\x0f\x35")
            ):
                code = 0xC0000096  # STATUS_PRIVILEGED_INSTRUCTION
            else:
                code = 0x80000004
        elif errno == UC_ERR_FETCH_UNMAPPED:
            code = 0xC0000005
            access = 8
        elif errno == UC_ERR_WRITE_UNMAPPED:
            code = 0xC0000005
            access = 1
        elif errno in (UC_ERR_READ_UNMAPPED,):
            code = 0xC0000005
            access = 0
        else:
            return 0
        return self._begin_seh(code, seh_pc, access, fault_addr, [])

    def _pc(self) -> int:
        return self._fast_reg_read(UC_X86_REG_RIP if self.is64 else UC_X86_REG_EIP)

    def _read_ptr(self, address: int) -> int:
        ptr = 8 if self.is64 else 4
        raw = self._read(address, ptr)
        return int.from_bytes(raw, "little") if raw else 0

    def _write_return(self, value: int) -> None:
        mask = (1 << (64 if self.is64 else 32)) - 1
        self._fast_reg_write(UC_X86_REG_RAX if self.is64 else UC_X86_REG_EAX, value & mask)

    def _simulate_ret(self, cleanup: int, sp: int | None = None, retaddr: int | None = None) -> None:
        """模拟 ret：EIP/RIP = [SP]；x86 stdcall 再修正栈。"""
        ptr = 8 if self.is64 else 4
        if sp is None:
            sp = self._sp()
        if retaddr is None:
            retaddr = self._read_ptr(sp)
        new_sp = sp + ptr + (0 if self.is64 else cleanup)
        if self.is64:
            self._fast_reg_write(UC_X86_REG_RSP, new_sp)
            self._fast_reg_write(UC_X86_REG_RIP, retaddr)
        else:
            self._fast_reg_write(UC_X86_REG_ESP, new_sp)
            self._fast_reg_write(UC_X86_REG_EIP, retaddr)

    def _read_api_args(self, nargs: int, wide: tuple[int, ...] = ()) -> list[int]:
        """按调用约定读取参数：x86 栈上 [esp+4...]；x64 前 4 个寄存器 + 栈。

        ``wide`` 是 x86 下占两个栈槽的 64 位参数下标（x64 下无影响）。
        """
        uc = self._uc
        assert uc is not None
        ptr = 8 if self.is64 else 4
        sp = self._sp()
        if not self.is64:
            if not nargs:
                return []
            wide_set = set(wide)
            # 常规调用点参数连续落在栈上：一次 mem_read 取回全部参数再切片，
            # 比每个参数单独走 ctypes mem_read（每次创建缓冲区）快 3~5 倍。
            total = nargs + len(wide_set)
            raw = self._read(sp + 4, total * ptr)
            if raw is not None and len(raw) >= total * ptr:
                args = []
                offset = 0
                for index in range(nargs):
                    if index in wide_set:
                        args.append(int.from_bytes(raw[offset:offset + 8], "little"))
                        offset += 8
                    else:
                        args.append(int.from_bytes(raw[offset:offset + 4], "little"))
                        offset += 4
                return args
            args = []
            offset = 4
            for index in range(nargs):
                size = 8 if index in wide_set else ptr
                raw_arg = self._read(sp + offset, size)
                args.append(int.from_bytes(raw_arg, "little") if raw_arg else 0)
                offset += size
            return args
        regs = [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9]
        args = []
        for index in range(min(nargs, 4)):
            args.append(self._fast_reg_read(regs[index]) & 0xFFFFFFFFFFFFFFFF)
        if nargs > 4:
            raw = self._read(sp + 8 + 0x20, (nargs - 4) * 8)
            if raw is not None and len(raw) >= (nargs - 4) * 8:
                for index in range(nargs - 4):
                    args.append(int.from_bytes(raw[index * 8:(index + 1) * 8], "little"))
            else:
                for index in range(4, nargs):
                    raw_arg = self._read(sp + 8 + 0x20 + 8 * (index - 4), 8)
                    args.append(int.from_bytes(raw_arg, "little") if raw_arg else 0)
        return args

    def _sample_api_stack_ctx(self, name: str, sp: int, nargs: int, wide: tuple[int, ...]) -> None:
        """记录一次 API 调用的上层调用栈指纹，用于区分循环刷屏与正常运行时包装。

        直接返回地址只看得到包装函数内部（例如 operator new 里的 HeapAlloc 永远
        是同一个返回地址），但包装函数上一层调用者位于栈上不同位置。只取样本镜像
        代码范围内的指针作为栈帧指纹；正常程序在不同业务调用点使用同一运行时包装
        时指纹多样，真正的忙等/刷屏死循环在同一调用链上反复执行、指纹高度集中。
        只在同一 API 被调用 ≥64 次后按 1/4 采样，避免显著拖慢普通样本。
        """
        uc = self._uc
        if uc is None or sp <= 0:
            return
        try:
            if self.is64:
                start = sp + 0x28 + max(0, nargs - 4) * 8
                slot = 8
            else:
                extra = len(wide) if wide else 0
                start = sp + 4 + (nargs + extra) * 4
                slot = 4
            if start <= 0:
                return
            size = 0x80
            raw = bytes(uc.mem_read(start, size))
            base = int(self.image_base)
            end = base + int(self.image_size)
            ptrs: list[int] = []
            for off in range(0, len(raw) - slot + 1, slot):
                val = int.from_bytes(raw[off:off + slot], "little")
                if base <= val < end:
                    ptrs.append(val)
                    if len(ptrs) >= 4:
                        break
            key = tuple(ptrs)
            bucket = self._api_stack_ctx_counts.get(name)
            if bucket is None:
                self._api_stack_ctx_counts[name] = {key: 1}
                self._api_stack_ctx_top[name] = 1
                self._api_stack_ctx_distinct[name] = 1
                self._api_stack_ctx_total[name] = 1
                return
            self._api_stack_ctx_total[name] = self._api_stack_ctx_total.get(name, 0) + 1
            count = bucket.get(key)
            if count is not None:
                count += 1
                bucket[key] = count
                if count > self._api_stack_ctx_top.get(name, 0):
                    self._api_stack_ctx_top[name] = count
            else:
                self._api_stack_ctx_distinct[name] = self._api_stack_ctx_distinct.get(name, 0) + 1
                if len(bucket) < 16:
                    bucket[key] = 1
        except Exception:
            pass

    def _read_api_call(self, nargs: int, wide: tuple[int, ...] = ()) -> tuple[list[int], int, int]:
        """一次读取 API 参数、调用点 SP 与返回地址（热路径，减少 reg_read/mem_read 次数）。"""
        uc = self._uc
        assert uc is not None
        if not self.is64:
            sp = self._fast_reg_read(UC_X86_REG_ESP)
            if not nargs:
                raw_ret = self._read(sp, 4)
                retaddr = int.from_bytes(raw_ret, "little") if raw_ret and len(raw_ret) >= 4 else 0
                return [], sp, retaddr
            is_wide_args = bool(wide)
            total = nargs + (len(wide) if is_wide_args else 0)
            raw = self._read(sp, 4 + total * 4)
            if raw is not None and len(raw) >= 4 + total * 4:
                retaddr = int.from_bytes(raw[0:4], "little")
                args: list[int] = []
                off = 4
                if is_wide_args:
                    wide_set = set(wide)
                    for index in range(nargs):
                        if index in wide_set:
                            args.append(int.from_bytes(raw[off : off + 8], "little"))
                            off += 8
                        else:
                            args.append(int.from_bytes(raw[off : off + 4], "little"))
                            off += 4
                else:
                    for _ in range(nargs):
                        args.append(int.from_bytes(raw[off : off + 4], "little"))
                        off += 4
                return args, sp, retaddr
            args = self._read_api_args(nargs, wide)
            return args, sp, self._read_ptr(sp)
        sp = self._fast_reg_read(UC_X86_REG_RSP)
        regs = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)
        args = [self._fast_reg_read(regs[i]) & 0xFFFFFFFFFFFFFFFF for i in range(min(nargs, 4))]
        if nargs <= 4:
            raw = self._read(sp, 8)
            retaddr = int.from_bytes(raw, "little") if raw and len(raw) >= 8 else 0
            return args, sp, retaddr
        stack_count = nargs - 4
        raw = self._read(sp, 8 + 0x20 + stack_count * 8)
        if raw is not None and len(raw) >= 8 + 0x20 + stack_count * 8:
            retaddr = int.from_bytes(raw[0:8], "little")
            base = 8 + 0x20
            for index in range(stack_count):
                args.append(int.from_bytes(raw[base + index * 8 : base + (index + 1) * 8], "little"))
            return args, sp, retaddr
        retaddr = self._read_ptr(sp)
        for index in range(stack_count):
            raw_arg = self._read(sp + 8 + 0x20 + 8 * index, 8)
            args.append(int.from_bytes(raw_arg, "little") if raw_arg else 0)
        return args, sp, retaddr

    # 明显不属于正常用户态代码的指令：用于给「反汇编对齐候选」打分，
    # 解到这些多半说明起始偏移落在某条指令中间。
    _WEIRD_MNEMONICS = frozenset({
        "in", "out", "ins", "outs", "insb", "insw", "insd", "outsb", "outsw", "outsd",
        "hlt", "cli", "sti", "iret", "iretd", "iretq", "into", "bound", "arpl",
        "lds", "les", "aam", "aad", "daa", "das", "aaa", "aas", "salc", "icebp",
        "ud2", "int1", "int3", "cli",
    })

    def _estimate_cleanup(self, retaddr: int) -> int:
        """未建模 API（x86 stdcall）的栈清理字节数估计。

        线索一：调用点下一条指令是 ``add esp, imm`` → cdecl 由调用方清理，返回 0。
        线索二：调用点前（允许夹杂寄存器/访存指令）的 ``push`` 条数 × 4，向后回溯
        遇到分支 / call / 弹栈 / 改写 esp 就停。反汇编窗口固定长度可能从指令中间
        开始，这里枚举窗口内每个起始偏移，取对齐最合理（无异常指令、覆盖最长）的那份。
        """
        if not retaddr:
            return 0
        cached = self._cleanup_cache.get(retaddr)
        if cached is not None:
            return cached
        result = self._compute_cleanup(retaddr)
        if len(self._cleanup_cache) < 4096:
            self._cleanup_cache[retaddr] = result
        return result

    def _compute_cleanup(self, retaddr: int) -> int:
        head = self._read(retaddr, 8)
        if head:
            if head[0] == 0x83 and head[1] == 0xC4:
                return 0
            if head[0] == 0x81 and head[1] == 0xC4:
                return 0
        if _CS is None:
            return 4
        window = 64
        base = retaddr - window
        region = self._read(base, window)
        if not region or len(region) < 8:
            return 4
        best: tuple[tuple[int, int, int], int] | None = None
        weird_set = self._WEIRD_MNEMONICS
        rlen = len(region)
        # 先只在紧贴返回地址的最多 8 字节内找 call 指令（x86 call 连同常见前缀最长约 8 字节），
        # 再只在 call 前 56 字节窗口内尝试 16 个可能对齐的起点（x86 单指令最长 15 字节），
        # 把原先对 59 个起点整窗反汇编的 O(600) 次 capstone 调用降到约 20 次。
        call_offs: list[int] = []
        call_end_va = retaddr
        for k in range(2, min(8, rlen - 1) + 1):
            off = rlen - k
            try:
                tail = list(_CS.disasm_lite(region[off:], base + off))
            except Exception:
                continue
            if (
                len(tail) == 1
                and tail[0][0] + tail[0][1] == call_end_va
                and tail[0][2].startswith("call")
            ):
                call_offs.append(off)
        for call_off in call_offs:
            call_va = base + call_off
            start_lo = max(0, call_off - 56)
            for off in range(start_lo, min(call_off, start_lo + 16)):
                if off >= call_off:
                    continue
                try:
                    instructions = list(_CS.disasm_lite(region[off:call_off], base + off))
                except Exception:
                    continue
                if not instructions:
                    continue
                if instructions[-1][0] + instructions[-1][1] != call_va:
                    continue
                pushes = 0
                weird = 0
                walked = 0
                stopped = False
                for _ins_addr, insn_size, mnemonic, op_str in reversed(instructions):
                    walked += insn_size
                    if walked > 56:
                        break
                    if mnemonic == "push":
                        pushes += 1
                        if pushes > 16:
                            weird += 1
                            break
                        continue
                    if mnemonic in ("pusha", "pushal", "pushaw", "pushfd", "pushf"):
                        pushes += 8
                        continue
                    if mnemonic.startswith(("call", "jmp", "ret", "iret", "ljmp", "lcall", "j", "loop")):
                        stopped = True
                        break
                    if mnemonic in ("pop", "popa", "popal", "popaw", "popf", "popfd", "leave", "enter"):
                        stopped = True
                        break
                    if "," in op_str:
                        dest = op_str.split(",", 1)[0].strip()
                        if dest in ("esp", "sp", "spl"):
                            stopped = True
                            break
                    if mnemonic in weird_set:
                        weird += 1
                score = (weird, 0 if stopped else 1, -(len(instructions) + 1))
                if best is None or score < best[0]:
                    best = (score, pushes)
        if best is None:
            return 4
        pushes = best[1]
        if pushes <= 0:
            # 调用点前没有压栈：要么是 0 参 stdcall（call esi / call [iat] 常见），
            # 要么参数不是用 push 传的。早先默认 4 会把返回地址后面的栈槽当返回地址，
            # 导致调用方 ret 飞到垃圾地址（如 shell32/pku2u 的 EIP=1）。
            return 0
        return min(pushes, 16) * 4

    # ------------------------------------------------------------ 内存访问

    def _read(self, address: int, size: int) -> bytes | None:
        uc = self._uc
        if uc is None or size <= 0 or address < 0 or address > 0xFFFFFFFFFFFFFFFF:
            return None
        if size <= 4096:
            rc = self._mem_read_raw(self._uc_handle, address, self._mem_buf, size)
            if rc != 0:
                # 保留区页面可能尚未落进 Unicorn（已 MEM_RESERVE/COMMIT 但未触发
                # 缺页钩子），写入前先补齐映射再读一次。
                if self._ensure_reserved_mapped(address, size):
                    rc = self._mem_read_raw(self._uc_handle, address, self._mem_buf, size)
                if rc != 0:
                    return None
            return bytes(self._mem_mv[:size])
        limit = min(size, 64 * 1024 * 1024)
        data = self._read_chunked(address, limit)
        if data is not None and len(data) == limit:
            return data
        # 跨进未映射边界/预留区：按原语义尝试补映射后再读一次，仍不完整则返回 None
        #（绝不把半截数据当完整读取返回，调用方会再走 _read_chunked 取已读前缀）。
        if self._ensure_reserved_mapped(address, size):
            data = self._read_chunked(address, limit)
            if data is not None and len(data) == limit:
                return data
        return None

    def _read_chunked(self, address: int, size: int) -> bytes | None:
        """按页边界分块读取，避免跨页/靠近页尾时整段 mem_read 失败。"""
        uc = self._uc
        if uc is None or size <= 0 or address <= 0:
            return None
        # 直接逐页走 4KB 可复用缓冲区：不分配大块 ctypes buffer（调用方可能传入
        # 1MB 但源指针在页边界附近，先 mem_read(1MB) 失败会白分配 1MB/次），
        # 同时保持“读到未映射页前缀就返回已读部分”的原有语义。
        out = bytearray()
        addr = address
        remaining = min(size, 64 * 1024 * 1024)
        raw_read = self._mem_read_raw
        handle = self._uc_handle
        buf = self._mem_buf
        mv = self._mem_mv
        while remaining > 0:
            chunk = min(remaining, 0x1000 - (addr & 0xFFF))
            if chunk <= 0:
                chunk = min(remaining, 0x1000)
            if chunk <= 0x1000:
                if raw_read(handle, addr, buf, chunk) != 0:
                    return bytes(out) if out else None
                out.extend(mv[:chunk])
            else:
                try:
                    out.extend(uc.mem_read(addr, chunk))
                except UcError:
                    return bytes(out) if out else None
            addr += chunk
            remaining -= chunk
        return bytes(out)

    @property
    def _last_error(self) -> int:
        return int(getattr(self, "_last_error_value", 0))

    @_last_error.setter
    def _last_error(self, value: int) -> None:
        val = int(value or 0) & 0xFFFFFFFF
        self._last_error_value = val
        # 同步到 TEB.LastErrorValue：部分壳/反调试代码不调用 GetLastError，而是
        # 直接读 fs:[0x18] → [TEB+0x34]（x86）或 gs:[0x68]（x64）检查错误码。
        uc = getattr(self, "_uc", None)
        if uc is None:
            return
        try:
            raw = val.to_bytes(4, "little")
            if self.is64:
                teb = int(getattr(self, "_teb_base", 0) or 0)
                if teb:
                    uc.mem_write(teb + 0x68, raw)
            else:
                uc.mem_write(0x34, raw)
                teb = int(getattr(self, "_teb_base", 0) or 0)
                if teb:
                    uc.mem_write(teb + 0x34, raw)
            self._last_error_synced = val
        except Exception:
            pass

    def _write(self, address: int, data: bytes) -> bool:
        uc = self._uc
        if uc is None or not data:
            return False
        # 0..0xFFF 是模拟器的 TEB 镜像页；真实 Windows 该页不可访问。API 桩在
        # 指针为 NULL/非法小整数（如 lpBuffer=1）时绝不能写进零页把 TEB/PEB 覆盖，
        # 否则后续 fs:[0x18]/[0x30] 读到垃圾导致假崩溃。这类写入按失败返回。
        if address < PAGE:
            return False
        end = address + len(data)
        # 模拟器内部桩页/假系统模块绝不能被样本或垃圾 API 参数覆盖。
        if address < self._hook_base + HOOK_SIZE and end > self._hook_base:
            return False
        if self._fake_kernel32_base:
            if address < self._fake_kernel32_base + self._fake_kernel32_size and end > self._fake_kernel32_base:
                return False
        for fake_base, fake_size in getattr(self, "_fake_module_ranges", []) or []:
            if address < fake_base + fake_size and end > fake_base:
                return False
        try:
            if type(data) is not bytes:
                data = bytes(data)
            uc.mem_write(address, data)
            return True
        except Exception:
            if self._ensure_reserved_mapped(address, len(data)):
                try:
                    uc.mem_write(address, bytes(data))
                    return True
                except Exception:
                    return False
            return False

    def _read_u32(self, address: int) -> int:
        # 热路径：VB 运行时辅助/变体解析会按参数槽高频读取 4 字节整数；
        # 直接复用 raw 缓冲区分发，避免 _read 的 bytes 切片与二次封装开销。
        if (
            self._uc is not None
            and 0 <= address <= 0xFFFFFFFFFFFFFFFF
            and self._mem_read_raw(self._uc_handle, address, self._mem_buf, 4) == 0
        ):
            return struct.unpack_from("<I", self._mem_mv, 0)[0]
        raw = self._read(address, 4)
        return int.from_bytes(raw, "little") if raw else 0

    def _write_ptr(self, address: int, value: int) -> bool:
        ptr = 8 if self.is64 else 4
        mask = (1 << (8 * ptr)) - 1
        return self._write(address, (value & mask).to_bytes(ptr, "little"))

    def _read_cstr(self, address: int, maxlen: int = 512) -> str:
        if not address or self._uc is None:
            return ""
        limit = min(maxlen, MAX_STRING)
        if limit <= 0:
            return ""
        # 热路径：绝大多数路径/注册表/API 字符串都在首个 256B 页内块内结束，
        # 直接读取一次并返回，避免逐字节拼接 bytearray 的额外分配与拷贝。
        chunk = min(limit, 0x1000 - (address & 0xFFF), 256)
        if chunk <= 0:
            return ""
        if self._mem_read_raw(self._uc_handle, address, self._mem_buf, chunk) != 0:
            return ""
        raw = bytes(self._mem_mv[:chunk])
        end = raw.find(b"\x00")
        if end >= 0:
            return raw[:end].decode("utf-8", "replace")
        if chunk >= limit:
            return raw.decode("utf-8", "replace")
        out = bytearray(raw)
        addr = address + chunk
        while len(out) < limit:
            # 按页内连续可读块读取，避免字符串靠近页尾时整段 mem_read 失败。
            chunk = min(limit - len(out), 0x1000 - (addr & 0xFFF), 256)
            if chunk <= 0:
                break
            if self._mem_read_raw(self._uc_handle, addr, self._mem_buf, chunk) != 0:
                break
            raw = bytes(self._mem_mv[:chunk])
            end = raw.find(b"\x00")
            if end >= 0:
                out.extend(raw[:end])
                break
            out.extend(raw)
            addr += chunk
        return out.decode("utf-8", "replace")

    def _read_wstr(self, address: int, maxchars: int = 512) -> str:
        if not address:
            return ""
        limit = min(maxchars, MAX_STRING)
        if limit <= 0:
            return ""
        remaining = limit * 2
        # 热路径：单块内遇到 NUL 直接返回解码结果，不为常见短路径构造 bytearray。
        chunk = min(remaining, 256, 0x1000 - (address & 0xFFF))
        if chunk < 2:
            return ""
        raw = self._read(address, chunk)
        if not raw:
            return ""
        usable = len(raw) & ~1
        if usable <= 0:
            return ""
        text = raw[:usable].decode("utf-16-le", "replace")
        end = text.find("\x00")
        if end >= 0:
            return text[:end]
        if usable >= remaining:
            return text
        parts = [text]
        addr = address + usable
        remaining -= usable
        while remaining > 0:
            # 宽字符串 API 绝大多数是短路径/短文件名；按 256B 分块并在遇到
            # NUL 时立即停止，避免每个 API 都固定读取/分配 8KB 数据。
            chunk = min(remaining, 256, 0x1000 - (addr & 0xFFF))
            if chunk < 2:
                break
            raw = self._read(addr, chunk)
            if not raw:
                break
            usable = len(raw) & ~1
            if usable <= 0:
                break
            text = bytes(raw[:usable]).decode("utf-16-le", "replace")
            end = text.find("\x00")
            if end >= 0:
                parts.append(text[:end])
                break
            parts.append(text)
            addr += usable
            remaining -= usable
        return "".join(parts)

    def _copy_mem(self, dest: int, src: int, size: int) -> bool:
        """分块执行 memcpy/memmove，避免恶意/垃圾长度触发超大缓冲区分配。"""
        if not dest or not src:
            return False
        count = int(size or 0)
        if count <= 0:
            return True
        count = min(count, 4 * 1024 * 1024)
        if count <= 65536:
            data = self._read(src, count)
            return data is not None and self._write(dest, data)
        offset = 0
        while offset < count:
            chunk = min(65536, count - offset)
            data = self._read(src + offset, chunk)
            if data is None or not self._write(dest + offset, data):
                return False
            offset += chunk
        return True

    def _track_dyn_exec(self, address: int, size: int) -> None:
        """在可执行内存区间挂一次性取指钩子，确认动态代码是否真的被执行。

        只在样本确实申请/改保护出可执行内存时才安装，普通样本没有额外块回调开销；
        第一次取指后立即移除所有钩子并记录事件，后续不再产生 Python 回调。
        """
        if self._dyn_exec_seen or self._uc is None:
            return
        try:
            addr = int(address or 0)
            span = int(size or 0)
        except Exception:
            return
        if addr <= 0 or span <= 0 or addr > 0xFFFFFFFFFFFFFFFF:
            return
        span = min(span, 4 * 1024 * 1024)
        end = min(0xFFFFFFFFFFFFFFFF, addr + span - 1)
        if len(self._dyn_exec_ranges) >= 24:
            return
        for lo, hi in self._dyn_exec_ranges:
            if lo <= addr and end <= hi:
                return
        try:
            handle = self._uc.hook_add(
                UC_HOOK_BLOCK, self._on_dyn_exec_block, begin=addr, end=end
            )
        except Exception:
            return
        self._dyn_exec_hooks.append(handle)
        self._dyn_exec_ranges.append((addr, end))

    def _on_dyn_exec_block(self, uc: Uc, address: int, size: int, user_data: Any) -> None:
        if self._dyn_exec_seen:
            return
        self._dyn_exec_seen = True
        self._event(
            "memory", "exec_dynamic", f"执行动态可执行内存 0x{address:x}", addr=address
        )
        hooks = list(self._dyn_exec_hooks)
        self._dyn_exec_hooks.clear()
        for handle in hooks:
            try:
                uc.hook_del(handle)
            except Exception:
                pass

    def _write_cstr(self, address: int, text: str, maxlen: int = 1024, wide: bool = False) -> int:
        if not address or maxlen <= 0:
            return 0
        if wide:
            raw = text.encode("utf-16-le")[: max(0, (maxlen - 1) * 2)] + b"\x00\x00"
            return len(text) if self._write(address, raw) else 0
        raw = text.encode("utf-8", "replace")[: max(0, maxlen - 1)] + b"\x00"
        return len(text) if self._write(address, raw) else 0

    # ------------------------------------------------------------ 写钩子 / OEP

    def _on_mem_write(self, uc: Uc, access: int, address: int, size: int, value: int, user_data: Any) -> None:
        if size <= 0:
            return
        end = address + size - 1
        page = address & ~(PAGE - 1)
        last_page = end & ~(PAGE - 1)
        while page <= last_page:
            self._dirty_pages.add(page)
            written = min(page + PAGE, address + size) - max(page, address)
            if written > 0:
                self._page_write_bytes[page] = self._page_write_bytes.get(page, 0) + written
            owner = self._page_owner.get(page)
            if owner is not None:
                self._dirty_allocs.add(owner)
            page += PAGE
        if self.image_base <= address < self.image_base + self.image_size:
            self._image_writes += size
            if address & ~(PAGE - 1) == self.entry & ~(PAGE - 1):
                self._image_write_pages.add(address & ~(PAGE - 1))

    def _on_oep_code(self, uc: Uc, address: int, size: int, user_data: Any) -> None:
        """写后执行：在脏页上取指 → OEP 线索；`stop_at_oep` 时立刻 dump 并停机。

        关键防误报：不是「写一个字节再跳过去」就算 OEP。要求目标页已被写入
        至少 1KB，或整个镜像已被写入 ≥4KB。实测 VMProtect/Themida 的自修改
        壳在入口处只改几十字节就跳到同页，会先被这条门槛挡掉。
        """
        if self._stop_requested or len(self._oep_hints) >= 8:
            return
        page = address & ~(PAGE - 1)
        if page not in self._dirty_pages:
            return
        if address in self._write_exec:
            return
        page_bytes = self._page_write_bytes.get(page, 0)
        in_image = self.image_base <= address < self.image_base + self.image_size
        if in_image:
            # 真解包会重写大段代码/数据；自修改壳只改几十~几 KB 就跳进自己的
            # 解码循环。用「镜像至少被改写 1/8」挡住后者（实测 VMProtect 1.70
            # 的入口 stub 只写 1~2KB，却会把 .data 里的 VM 字节码当成 OEP）。
            if self._image_writes < (self.oep_min_writes or max(4096, self.image_size // 8)):
                return
        elif page_bytes < 512:
            return
        self._write_exec.append(address)
        self._oep_hints.append(address)
        if self.stop_at_oep:
            self._stop_requested = True
            self._stop_reason = "oep_reached"
            if self.collect_dumps:
                self._dump_at(address, reason=f"write→execute（目标页已写入 {page_bytes} 字节）")
            uc.emu_stop()

    def _dump_at(self, address: int, reason: str) -> None:
        """在某个执行地址处按其所属区域抓一个候选 dump。"""
        if len(self._dumps) >= self.budget.max_dumps:
            return
        if self.image_base <= address < self.image_base + self.image_size:
            size = min(self.image_size, self.budget.max_file_bytes)
            blob = self._read(self.image_base, size)
            if not blob:
                return
            note = f"内存镜像 @0x{self.image_base:x}（{reason} 0x{address:x}）"
            if size < self.image_size:
                note += f"；SizeOfImage 0x{self.image_size:x} 超过单 dump 上限，已截断"
            self._add_dump(Dump(blob, "memory-image", f"image@0x{self.image_base:x}", self.image_base, note))
            return
        alloc = self._alloc_containing(address)
        if alloc is None:
            return
        base, size = alloc
        read_size = min(size, self.budget.max_file_bytes)
        blob = self._read(base, read_size)
        if not blob:
            return
        pe_at = self._find_pe_offset(blob)
        if pe_at is not None:
            pe_size = pe_image_size_from_blob(blob, pe_at) or len(blob) - pe_at
            blob = blob[pe_at : pe_at + min(pe_size, self.budget.max_file_bytes)]
            self._add_dump(
                Dump(blob, "alloc-pe", f"alloc@0x{base + pe_at:x}", base + pe_at, f"堆内存中的完整 PE（{reason}）")
            )
        else:
            self._add_dump(
                Dump(blob, "alloc-raw", f"alloc@0x{base:x}", base, f"可执行堆内存（{reason}，无 PE 头，疑似 shellcode）")
            )

    def _alloc_containing(self, address: int) -> tuple[int, int] | None:
        for base, size in self._allocs.items():
            if base <= address < base + size:
                return base, size
        return None

    def _find_pe_offset(self, blob: bytes) -> int | None:
        cursor = 0
        while len(blob) - cursor >= 0x40:
            index = blob.find(b"MZ", cursor)
            if index < 0:
                return None
            if pe_image_size_from_blob(blob, index) is not None:
                return index
            cursor = index + 2
        return None

    def _add_dump(self, dump: Dump) -> None:
        if len(self._dumps) >= self.budget.max_dumps or len(dump.data) < 64:
            return
        if len(dump.data) > self.budget.max_file_bytes:
            dump = Dump(
                dump.data[: self.budget.max_file_bytes],
                dump.kind,
                dump.source,
                dump.addr,
                dump.note + f"；已截断到 {self.budget.max_file_bytes} 字节",
            )
        if dump.sha256 in self._dump_hashes:
            return
        self._dump_hashes.add(dump.sha256)
        self._dumps.append(dump)

    # ------------------------------------------------------------ 执行循环

    def _time_budget_exhausted(self) -> bool:
        """检查 CPU 时间预算；确定性模式下由指令/API 上限收敛，不按墙钟/CPU 时间截断。"""
        if getattr(self, "deterministic_time", False):
            return False
        deadline = getattr(self, "_deadline", 0.0)
        if not deadline or time.process_time() < deadline:
            return False
        if not getattr(self, "_time_grace_used", False):
            # 正常样本 1.5s CPU 至少能跑几十万条指令或上千次 API；若几乎没推进却被时钟截断，
            # 多半是主机抢占/降频/杀软扫描造成的外部停顿。只宽限一次，避免慢样本耗时翻倍过多。
            progress = self._insns + 20 * self._api_calls + int(getattr(self, "_vb_pcode_ops", 0))
            if progress < 100_000:
                self._time_grace_used = True
                self._deadline = deadline + self.budget.max_seconds
                return False
        return True

    def _execute(self) -> None:
        uc = self._uc
        assert uc is not None
        started = time.process_time()
        self._deadline = started + self.budget.max_seconds
        self._time_grace_used = False
        self._stall_grace_used = False
        self._stop_reason = ""
        current = self._pc()
        self.result.last_eip = current
        first_chunk = True
        if os.environ.get("DREAMAV_EMU_TAIL"):
            from collections import deque
            _tail = deque(maxlen=120)
            def _tail_hook(uc_, address_, size_, user_data_):
                if address_ != self._sentinel:
                    _tail.append((address_, uc_.reg_read(UC_X86_REG_EAX), uc_.reg_read(UC_X86_REG_EBX), uc_.reg_read(UC_X86_REG_ECX), uc_.reg_read(UC_X86_REG_EDX), uc_.reg_read(UC_X86_REG_ESI), uc_.reg_read(UC_X86_REG_EDI), uc_.reg_read(UC_X86_REG_ESP)))
            uc.hook_add(UC_HOOK_CODE, _tail_hook)
            self._debug_tail = _tail
        insn_limit = self.budget.max_insns
        extended = False
        while True:
            if self._stop_requested:
                self._insns_lower_bound = True
                return
            if self._vb_method_active:
                used_method = self._insns - self._vb_method_start_insns
                if used_method >= self._vb_method_cap:
                    next_target = self._advance_past_vb_method_error("method_budget")
                    if next_target:
                        current = next_target
                        self.result.last_eip = next_target
                        first_chunk = False
                        continue
                    self._stop_reason = "vb6_methods_done"
                    return
            if self._time_budget_exhausted():
                # 纯计算循环（尚未发生任何 API）继续跑到指令上限再判定：
                # 同一低 API 壳解包样本在主机频率波动时可能于 40M~49M 指令间
                # 越过 CPU 时间线，若在 48M 左右中断会拿不到随后才发生的
                # 资源/界面初始化行为。让 api==0 的循环由 max_insns 收敛，
                # 结果与主机负载无关；一旦越过时间线后出现首批 API（首个 API
                # 出现在超长纯计算之后），也放行到指令上限把本次解包收尾/模块
                # 解析完整跑完，不能靠短暂的 CPU 宽限在初始化中途再次截断。
                _late_pure_api = (
                    self._api_calls > 0
                    and int(getattr(self, "_first_api_insns", 0) or 0) >= 20_000_000
                )
                if self._insns < insn_limit and (
                    self._api_calls == 0
                    or getattr(self, "_pure_compute_overrun", False)
                    or _late_pure_api
                ):
                    self._pure_compute_overrun = True
                elif (
                    self._api_calls > 0
                    and self._insns < insn_limit
                    and not getattr(self, "_late_api_grace_used", False)
                ):
                    self._late_api_grace_used = True
                    self._deadline = time.process_time() + max(0.35, self.budget.max_seconds * 0.3)
                else:
                    self._stop_reason = "max_seconds"
                    return
            if self._dll_export_active:
                used_export = self._insns - self._dll_export_start_insns
                api_export = self._api_calls - self._dll_export_start_api
                if used_export >= 600_000 or api_export >= 1200:
                    if self._start_next_dll_export():
                        current = self._pc()
                        self.result.last_eip = current
                        first_chunk = False
                        continue
                    self._stop_reason = "entry_returned"
                    self._insns_lower_bound = True
                    return
            if self._insns >= insn_limit:
                if not extended and self.stall_extend_insns > insn_limit:
                    extended = True
                    insn_limit = self.stall_extend_insns
                    # 低进度长循环一次性放宽指令预算时同步给出半天 CPU 时间宽限：
                    # 否则 1.5s 常数会在 37M~50M 指令的壳解包循环收尾前截断，
                    # 让同一批样本在单测/并行负载下结果漂移。
                    if not getattr(self, "_stall_grace_used", False):
                        self._stall_grace_used = True
                        self._deadline = max(self._deadline, time.process_time()) + max(
                            0.5, self.budget.max_seconds * 0.5
                        )
                else:
                    self._stop_reason = "max_insns"
                    return
            # 首块小、后续大：崩溃发生在首块内时指令数不至于全是 0（下界粒度 2k）。
            # 首块额外挂一个计数钩子，拿到精确指令数（DllMain 常在首块内 return）。
            chunk_size = FIRST_CHUNK_INSNS if first_chunk else CHUNK_INSNS
            chunk = min(chunk_size, insn_limit - self._insns)
            if self._vb_method_active:
                # VB6 原生事件过程逐个执行：小步长便于单个方法超限/返回后及时切换。
                remaining_method = max(1, self._vb_method_cap - (self._insns - self._vb_method_start_insns))
                chunk = min(chunk, remaining_method, 50_000)
            if self._dll_export_active:
                remaining_export = max(1, 600_000 - (self._insns - self._dll_export_start_insns))
                chunk = min(chunk, remaining_export, 50_000)
            # 预算时间按进程 CPU 时间计；不把 wall-clock 传给 Unicorn，
            # 避免并行扫描时 CPU 调度抖动导致同一样本提前截断、检出结果不稳定。
            timeout_us = 0
            counted = 0
            hook_handle = None
            if first_chunk:
                def _count_first(uc_, address_, size_, user_data_):
                    nonlocal counted
                    if address_ == self._sentinel:
                        return
                    if self._hook_base <= address_ < self._hook_base + HOOK_SIZE:
                        return
                    counted += 1

                hook_handle = uc.hook_add(UC_HOOK_CODE, _count_first)
            fault_exc: UcError | None = None
            try:
                uc.emu_start(current, self._sentinel, timeout=timeout_us, count=chunk)
            except UcError as exc:
                fault_exc = exc
            finally:
                if hook_handle is not None:
                    try:
                        uc.hook_del(hook_handle)
                    except UcError:
                        pass
            if self._hw_bp_pending is not None:
                bp_pc = self._hw_bp_pending
                self._hw_bp_pending = None
                self._insns += counted
                self._insns_lower_bound = not first_chunk
                try:
                    self._fast_reg_write(UC_X86_REG_EIP, bp_pc)
                except Exception:
                    pass
                handled = 0
                try:
                    handled = self._begin_seh(0x80000004, bp_pc, 8, 0, [])
                except Exception:
                    handled = 0
                if handled:
                    current = handled
                    self.result.last_eip = handled
                    first_chunk = False
                    continue
                # 没有可用的 SEH 处理器：撤销断点并继续执行原指令，避免同一地址反复停住。
                self._configure_hw_breakpoints([0, 0, 0, 0], self._dr6, self._dr7 & ~0xF)
                current = bp_pc
                self.result.last_eip = bp_pc
                first_chunk = False
                continue
            if self._lo_fault is not None:
                # 零页非 fs: 访问 → 访问违例：先回滚被写坏的字节，再按 SEH 处理
                lf = self._lo_fault
                self._lo_fault = None
                self._insns += counted
                self._insns_lower_bound = not first_chunk
                if lf["write"] and lf.get("old"):
                    try:
                        uc.mem_write(lf["addr"], lf["old"])
                    except UcError:
                        pass
                handled = self._begin_seh(
                    0xC0000005, lf["pc"], 1 if lf["write"] else 0, lf["addr"], []
                )
                if handled:
                    current = handled
                    self.result.last_eip = handled
                    first_chunk = False
                    continue
                verb = "write" if lf["write"] else "read"
                if self._abort_thread(f"thread_lo_fault:{verb}@0x{lf['addr']:x}", lf["pc"]):
                    current = self._pc()
                    self.result.last_eip = current
                    first_chunk = False
                    continue
                next_target = self._advance_past_vb_method_error(f"lo_fault:{verb}@0x{lf['addr']:x}")
                if next_target:
                    current = next_target
                    self.result.last_eip = next_target
                    first_chunk = False
                    continue
                if self._dll_export_active:
                    if self._start_next_dll_export():
                        current = self._pc()
                        self.result.last_eip = current
                        self.result.error = ""
                        first_chunk = False
                        continue
                    self._stop_reason = "entry_returned"
                    self.result.error = ""
                    try:
                        self.result.last_eip = self._pc()
                    except Exception:
                        pass
                    return
                self._stop_reason = (
                    "vb6_methods_done" if self._vb_methods_total else
                    f"exception:{7 if lf['write'] else 6}:"
                    f"Invalid memory {verb} (null page 0x{lf['addr']:x})"
                )
                self.result.error = self._stop_reason if not self._vb_methods_total else ""
                self.result.last_eip = lf["pc"]
                return
            if fault_exc is not None:
                exc = fault_exc
                self._insns += counted
                self._insns_lower_bound = not first_chunk
                if exc.errno == UC_ERR_EXCEPTION:
                    fastfail_code = self._fastfail_code()
                    if fastfail_code is not None:
                        if len(self._events) < MAX_EVENTS:
                            self._events.append(
                                {
                                    "type": "fastfail",
                                    "api": "__fastfail",
                                    "detail": f"code={fastfail_code}",
                                }
                            )
                        self._stop_reason = f"fastfail:{fastfail_code}"
                        self.result.error = self._stop_reason
                        try:
                            self.result.last_eip = self._pc()
                        except Exception:
                            pass
                        next_target = self._advance_past_vb_method_error(f"fastfail:{fastfail_code}")
                        if next_target:
                            current = next_target
                            self.result.last_eip = next_target
                            self.result.error = ""
                            first_chunk = False
                            continue
                        if self._vb_methods_total:
                            self._stop_reason = "vb6_methods_done"
                            self.result.error = ""
                        elif self._dll_export_active:
                            if self._start_next_dll_export():
                                current = self._pc()
                                self.result.last_eip = current
                                self.result.error = ""
                                first_chunk = False
                                continue
                            self._stop_reason = "entry_returned"
                        return
                if self.recover_faults and self.fake_system and not self._dumps and len(self._fault_recoveries) < 16:
                    recovered = self._recover_from_fault(exc)
                    if recovered:
                        current = recovered
                        self.result.last_eip = recovered
                        first_chunk = False
                        continue
                handled = 0
                try:
                    handled = self._try_seh_from_ucerror(exc)
                except Exception:
                    handled = 0
                if handled:
                    current = handled
                    self.result.last_eip = handled
                    first_chunk = False
                    continue
                if (
                    exc.errno == UC_ERR_FETCH_UNMAPPED
                    and self._api_calls == 0
                    and self._insns <= 512
                ):
                    try:
                        fault_pc = self._pc()
                    except Exception:
                        fault_pc = 0
                    if 0xBFF00000 <= fault_pc < 0xC0000000:
                        # Win9x/Me 把 kernel32/user32/gdi32 等系统 DLL 固定在 0xBFFxxxxx
                        # 共享地址区，部分老样本/老 Delphi 程序的导入表直接写死这些地址。
                        # NT 用户态模拟环境没有该固定映射；这不是模拟器崩溃，而是平台
                        # 不兼容，如实归为不支持的运行时环境。
                        self._notes.append(
                            f"入口跳转到 Win9x 固定系统地址区 0x{fault_pc:x}"
                            "（导入表被清零/写死 Win9x 系统 DLL 地址）：当前 NT 模拟环境无该映射"
                        )
                        self._stop_reason = "unsupported_runtime:win9x"
                        self.result.error = self._stop_reason
                        self.result.last_eip = fault_pc
                        return
                if (
                    not self._vb_methods_total
                    and self._api_calls <= 20
                    and self._insns <= 5000
                    and self.fake_system
                    and self._try_dll_export_fallback()
                ):
                    # DLL 的 DllMain 在极早期崩溃（依赖未初始化的宿主/CRT 状态）时，
                    # 真实主机（regsvr32/rundll32/加载器）仍可能直接按导出名调用载荷入口。
                    # 复用导出回退在干净栈上尝试一次，避免仅因 DllMain 崩溃漏掉导出行为。
                    self.result.error = ""
                    current = self._pc()
                    self.result.last_eip = current
                    first_chunk = False
                    continue
                next_target = self._advance_past_vb_method_error(f"exception:{exc.errno}:{exc}")
                if next_target:
                    current = next_target
                    self.result.last_eip = next_target
                    first_chunk = False
                    self.result.error = ""
                    continue
                if self._dll_export_active:
                    if self._start_next_dll_export():
                        current = self._pc()
                        self.result.last_eip = current
                        self.result.error = ""
                        first_chunk = False
                        continue
                    self._stop_reason = "entry_returned"
                    self.result.error = ""
                    try:
                        self.result.last_eip = self._pc()
                    except Exception:
                        pass
                    return
                if self._vb_methods_total:
                    self._stop_reason = "vb6_methods_done"
                    self.result.error = ""
                    try:
                        self.result.last_eip = self._pc()
                    except Exception:
                        pass
                    return
                try:
                    fault_pc = self._pc()
                except Exception:
                    fault_pc = 0
                if self._abort_thread(f"thread_exception:{exc.errno}:{exc}", fault_pc):
                    current = self._pc()
                    self.result.last_eip = current
                    first_chunk = False
                    continue
                # 主线程未处理异常：真实并发下先创建的工作线程可能已运行过并产生
                # 行为；在进程终止前调度一个待运行线程，保留其行为证据。
                if self._thread_depth <= 0 and self._pending_threads:
                    if self._flush_pending_thread(
                        0, 1, stop_after=f"exception:{exc.errno}:{exc}"
                    ):
                        # 非 API 桩调用点的 flush 没有外层 _on_hook_page 消费该标志，
                        # 否则线程里的第一个建模 API 返回值会被误吞。
                        self._reentry_started = False
                        current = self._pc()
                        self.result.last_eip = current
                        first_chunk = False
                        continue
                self._stop_reason = f"exception:{exc.errno}:{exc}"
                self.result.error = str(exc)
                try:
                    self.result.last_eip = self._pc()
                except Exception:
                    pass
                return
            current = self._pc()
            # 每个 chunk 边界记录 EIP：预算耗尽/超时停下时也能知道壳跑到哪里
            # （用于把「超时未到 OEP」细分成「还在解压循环」/「已跳出到非代码区」）。
            self.result.last_eip = current
            if current == self._sentinel:
                if self._thread_depth <= 0 and self._pending_threads:
                    if self._flush_pending_thread(0, 1, stop_after="entry_returned"):
                        self._reentry_started = False
                        current = self._pc()
                        self.result.last_eip = current
                        first_chunk = False
                        continue
                self._insns += counted if first_chunk else 0
                if self._try_dll_export_fallback():
                    uc = self._uc
                    if uc is not None:
                        current = self._pc()
                        self.result.last_eip = current
                        first_chunk = False
                        continue
                self._insns_lower_bound = not first_chunk
                self._stop_reason = "entry_returned"
                return
            if self._stop_requested:
                self._insns += counted if first_chunk else 0
                self._insns_lower_bound = not first_chunk
                return
            if self._time_budget_exhausted():
                # 与循环顶部一致的纯计算收敛策略：api==0 或已进入纯计算
                # 越线后的解包收尾阶段时，由指令上限而非 CPU 时间截断。
                _late_pure_api = (
                    self._api_calls > 0
                    and int(getattr(self, "_first_api_insns", 0) or 0) >= 20_000_000
                )
                if self._insns < insn_limit and (
                    self._api_calls == 0
                    or getattr(self, "_pure_compute_overrun", False)
                    or _late_pure_api
                ):
                    self._pure_compute_overrun = True
                elif (
                    self._api_calls > 0
                    and self._insns < insn_limit
                    and not getattr(self, "_late_api_grace_used", False)
                ):
                    self._late_api_grace_used = True
                    self._deadline = time.process_time() + max(0.35, self.budget.max_seconds * 0.3)
                else:
                    # 最后一个 chunk 被 timeout 打断：指令数只能给下界，不虚报
                    self._insns += counted if first_chunk else 0
                    self._insns_lower_bound = True
                    self._stop_reason = "max_seconds"
                    return
            self._insns += counted if first_chunk else chunk
            first_chunk = False
            if (
                self._thread_depth > 0
                and self._reentry_stack
                and self._reentry_stack[-1].get("kind") == "thread"
                and self._reentry_stack[-1].get("own_stack")
            ):
                _tctx = self._reentry_stack[-1]
                if self._insns - int(_tctx.get("insns_start") or 0) > 2_000_000:
                    # 工作线程纯计算死循环（例如同步线程内的解密/等待循环）
                    # 不能让它独占整段模拟时间：该线程可能真实并发下会在别的
                    # 线程置位后继续，但当前同步模拟里继续空转只会拖垮性能。
                    # 到达线程级指令上限后隔离该线程，恢复 CreateThread 调用者。
                    if self._abort_thread("thread_budget_spin", self._pc()):
                        current = self._pc()
                        self.result.last_eip = current
                        continue


    # ------------------------------------------------------------ 收尾

    def _finish(self, reason: str) -> None:
        try:
            if self.collect_dumps:
                self._collect_dumps()
        finally:
            self._close_uc()
        result = self.result
        result.ok = result.ok and self.arch in SUPPORTED_MACHINES.values()
        result.arch = self.arch or "unknown"
        result.image_base = self.image_base
        result.image_size = self.image_size
        result.entry = self.entry
        result.insns = self._insns
        result.insns_lower_bound = self._insns_lower_bound
        result.image_writes = self._image_writes
        result.write_tracking = bool(self.track_writes)
        result.api_calls = self._api_calls
        result.api_trace = self._trace[: max(self._api_limit, self.budget.max_api_calls * 32, 12800)]
        result.dumps = self._dumps
        if (
            self._hook_page_probe is not None
            and reason.startswith("exception:")
            and self._api_calls == 0
            and self._insns <= 512
        ):
            # 样本在入口极早期把模拟器内部 hook 页（[esp] 指向的返回哨兵/调用方
            # 桩区）当数据读取，通常是在校验调用方代码字节；不同 Windows 版本的
            # 加载器/BaseProcessStart 代码布局不同，模拟器不伪造真实系统代码字节，
            # 因此这里如实归类为 legacy_nt 环境不兼容，而不是模拟器崩溃。
            probe_pc, probe_addr = self._hook_page_probe
            self._notes.append(
                f"入口读取模拟器返回桩区字节（pc=0x{probe_pc:x} 读 0x{probe_addr:x}）："
                "样本依赖旧版 Windows 加载器调用方代码布局，当前环境无法满足"
            )
            reason = "unsupported_runtime:legacy_nt"
        if self._image_truncated and reason.startswith("exception:"):
            self._notes.append(
                f"PE 镜像被截断（节区原始数据越过文件末尾 {self._truncated_missing} 字节，"
                f"且导入表不可用）：模拟在残缺镜像上异常收尾（{reason}）"
            )
            reason = "truncated_image:" + reason[len("exception:"):]
        result.stopped_reason = reason
        result.vb6_methods_total = self._vb_methods_total
        result.vb6_methods_run = self._vb_methods_run
        result.vb6_method_errors = list(self._vb_method_errors)
        result.vb6_helper_calls = dict(self._vb_helper_calls)
        _vb_hc = self._vb_helper_calls
        _vb_hc_total = sum(_vb_hc.values())
        if (
            self._vb_methods_total
            and _vb_hc_total >= 256
            and self._insns > 0
            and self._api_calls == 0
            and len(self._vb_method_errors) >= 2
            and _vb_hc_total * 2 >= self._insns
        ):
            _vb_arith = sum(
                _vb_hc.get(k, 0)
                for k in ("__vbaVarMul", "__vbaVarAdd", "__vbaVarFix", "__vbaR8Var", "__vbaVarVargNofree")
            )
            if _vb_arith >= 256:
                self._event(
                    "obfuscation", "VB6VariantArithmeticJunk",
                    f"VB6 原生事件过程执行大量无输出 Variant 算术辅助（{_vb_hc_total} 次 / {self._insns} 条指令，"
                    f"{len(self._vb_method_errors)} 个方法以异常终止）",
                    action="junk_math", helper_calls=_vb_hc_total, arith_calls=_vb_arith,
                    method_errors=len(self._vb_method_errors),
                )
        _vb_bookkeeping = {
            "__vbaObjSet", "__vbaI2Var", "__vbaFreeObjList",
            "__vbaFreeStr", "__vbaVarForNext",
        }
        _vb_busy_hc = {
            k: v for k, v in _vb_hc.items() if k not in _vb_bookkeeping
        }
        _vb_busy_total = sum(_vb_busy_hc.values())
        if (
            self._vb_methods_total
            and _vb_busy_total >= 4000
            and len(self._vb_method_errors) >= 1
            and self._insns > 0
            and _vb_busy_total * 33 >= self._insns
        ):
            _vb_top_name, _vb_top_n = max(_vb_busy_hc.items(), key=lambda kv: kv[1])
            self._event(
                "obfuscation", "VB6RuntimeBusyLoop",
                f"VB6 原生事件过程在 {self._insns} 条指令内调用 MSVBVM60 运行时辅助 "
                f"{_vb_busy_total} 次（主要为 {_vb_top_name}×{_vb_top_n}，"
                f"{len(self._vb_method_errors)} 个方法异常终止），无实际系统行为输出",
                action="vb6_busy_loop", helper_calls=_vb_busy_total,
                top_helper=_vb_top_name, method_errors=len(self._vb_method_errors),
            )
        _is_dll = False
        if self.pe is not None:
            try:
                _is_dll = bool(int(self.pe.FILE_HEADER.Characteristics) & 0x2000)
            except Exception:
                _is_dll = False
        if not self._vb_methods_total and (
            (reason == "max_insns" and (not _is_dll or self._api_calls >= 500))
            or (
                reason == "max_seconds"
                and not _is_dll
                and (
                    self._insns >= 15_000_000
                    or (self._insns >= 8_000_000 and self._api_calls >= 5000)
                )
            )
            or (
                reason in ("exit_process", "entry_returned")
                and not _is_dll
                and self._insns >= 10_000_000
                and self._api_calls <= 300
            )
        ):
            _noise_types = {
                "memory", "resolve", "module", "thread", "sleep", "sync",
                "environment", "resource", "wait", "poll", "ui",
            }
            _console_event_count = sum(
                1 for e in self._events if str(e.get("type") or "") == "console"
            )
            def _is_prep_env_event(ev: dict[str, Any]) -> bool:
                et = str(ev.get("type") or "")
                if et in _noise_types:
                    return True
                if et == "console" and _console_event_count <= 1:
                    # 单次极小console输出（如启动器打印一行提示）不是主动载荷行为；
                    # 若耗尽预算且其余事件全是准备动作，仍属于原生空转/虚拟化循环。
                    return True
                act = str(ev.get("action") or "")
                if et == "network" and act in ("startup", "select", "poll"):
                    return True
                if et == "registry" and act in ("open", "query", "enumerate"):
                    return True
                if et == "file" and act in (
                    "read", "open", "path", "enumerate", "attributes", "getinfo",
                    "mkdir", "find", "stat",
                ):
                    return True
                if et == "string" and act not in (
                    "shell_execute", "winexec", "create_process",
                ):
                    return True
                if et == "process" and act == "exit":
                    return True
                return False
            _has_high_level = any(not _is_prep_env_event(e) for e in self._events)
            _spin_ok = not _has_high_level
            if not _spin_ok and reason in ("exit_process", "entry_returned"):
                _spin_ok = all(
                    _is_prep_env_event(e)
                    or str(e.get("type") or "") == "antidebug"
                    or (
                        str(e.get("type") or "") == "dialog"
                        and self._insns >= 20_000_000
                    )
                    for e in self._events
                )
            elif not _spin_ok and 1000 <= self._api_calls <= 1600:
                _spin_ok = all(
                    _is_prep_env_event(e) or str(e.get("type") or "") == "antidebug"
                    for e in self._events
                )
            if _spin_ok:
                _budget_desc = (
                    "耗尽指令预算（50,000,000 条指令）"
                    if reason == "max_insns"
                    else (
                        f"耗尽执行时间预算（已执行 {self._insns:,} 条指令）"
                        if reason == "max_seconds"
                        else f"在正常退出前执行 {self._insns:,} 条指令"
                    )
                )
                if not self._events and self._api_calls <= 64:
                    self._event(
                        "obfuscation", "NativePureComputeLoop",
                        f"PE 可执行程序{_budget_desc}期间仅调用 "
                        f"{self._api_calls} 次系统 API、无任何文件/注册表/网络/进程行为"
                        "（原生代码虚拟化或解密/计算死循环）",
                        action="native_compute_storm", insns=self._insns,
                        api_calls=self._api_calls,
                    )
                elif self._events and (
                    (
                        reason in ("exit_process", "entry_returned")
                        and self._insns >= 10_000_000
                        and self._api_calls >= 1
                    )
                    or 20 <= self._api_calls <= 1200
                    or (
                        self._api_calls <= 1600
                        and self._api_name_calls.get("GetProcAddress", 0) >= 30
                    )
                ):
                    self._event(
                        "obfuscation", "NativeBudgetSpin",
                        f"PE 可执行程序{_budget_desc}（{self._api_calls} 次系统调用）"
                        "仍只停留在内存/模块解析/文件读取等准备动作，未进入主动载荷行为"
                        "（疑似原生代码虚拟化或反模拟空转）",
                        action="native_budget_spin", insns=self._insns,
                        api_calls=self._api_calls, event_count=len(self._events),
                    )
        if (
            reason in ("max_seconds", "max_insns")
            and not self._vb_methods_total
            and (not _is_dll or self._api_calls >= 500)
            and self._api_calls <= 64
            and self._insns >= 30_000_000
            and self._events
            and all(
                str(e.get("type") or "") in ("mutex", "antidebug")
                for e in self._events
            )
        ):
            self._event(
                "obfuscation", "NativeQuietSpin",
                f"PE 可执行程序仅做互斥体/反调试探测（{self._api_calls} 次系统调用）后"
                f"在无文件/注册表/网络/进程行为的情况下连续执行 {self._insns:,} 条指令"
                "（反分析/原生代码虚拟化忙循环）",
                action="native_quiet_spin", insns=self._insns,
                api_calls=self._api_calls, event_count=len(self._events),
            )
        _dll_like_compute = _is_dll and bool(self._events) and (
            any(
                str(e.get("type") or "") == "memory"
                and int(e.get("size") or 0) >= 0x20000
                for e in self._events
            )
            and any(
                str(e.get("type") or "") == "resolve"
                or (
                    str(e.get("type") or "") == "memory"
                    and (int(e.get("prot") or 0) & 0xF0)
                )
                for e in self._events
            )
        )
        if (
            reason in ("max_seconds", "max_insns")
            and (not _is_dll or _dll_like_compute)
            and not self._vb_methods_total
            and 1 <= self._api_calls <= 100
            and self._insns >= 15_000_000
            and self._events
            and any(str(e.get("type") or "") in ("memory", "resolve") for e in self._events)
            and all(str(e.get("type") or "") in ("memory", "module", "resolve", "thread")
                    for e in self._events)
        ):
            self._event(
                "obfuscation", "NativeMemoryComputeLoop",
                f"PE 可执行程序仅以 {self._api_calls} 次 API 调用（内存分配/API 解析）启动后，"
                f"在无文件/注册表/网络/进程行为的情况下连续执行 {self._insns:,} 条指令直至执行预算耗尽"
                "（内存中解包/解密或原生计算混淆循环）",
                action="native_memory_spin", insns=self._insns,
                api_calls=self._api_calls,
            )
        result.behavior_events = self._events[:MAX_EVENTS]
        result.api_alloc_returns = dict(self._api_alloc_returns)
        result.api_time_advances = dict(self._api_time_advances)
        result.api_arg_repeat = {
            _name: max(_bucket.values()) for _name, _bucket in self._api_sig_counts.items() if _bucket
        }
        result.api_state_restore = self._api_state_restore_counts()
        result.api_transitions = {
            f"{_a}\x00{_b}": _n
            for (_a, _b), _n in self._api_transitions.items()
            if _n >= 50
        }
        result.api_call_sites = {
            _name: [int(self._api_site_distinct.get(_name, 0)), int(self._api_site_top.get(_name, 0))]
            for _name in self._api_site_counts
        }
        result.api_stack_ctx = {
            _name: [
                int(self._api_stack_ctx_distinct.get(_name, 0)),
                int(self._api_stack_ctx_top.get(_name, 0)),
                int(self._api_stack_ctx_total.get(_name, 0)),
            ]
            for _name in self._api_stack_ctx_counts
        }
        if self._vb_methods_total:
            result.notes.append(
                f"VB6 原生事件过程 {self._vb_methods_run}/{self._vb_methods_total} 个，"
                f"其中 {len(self._vb_method_errors)} 个在模拟中提前终止"
            )
        result.oep_hints = self._oep_hints
        result.write_exec = self._write_exec
        result.unmodeled_apis = dict(self._unmodeled)
        result.elapsed_ms = (time.monotonic() - self._started) * 1000.0
        if not self._stop_requested and reason == "unknown":
            result.stopped_reason = "unknown"
        result.notes = self._notes
        if self._seh_dispatches:
            result.notes.append(f"SEH 异常分发 {self._seh_dispatches} 次（由样本异常处理器接管）")
        if self._fault_recoveries:
            result.notes.append(
                "VM 故障恢复 "
                + str(len(self._fault_recoveries))
                + " 次: "
                + ", ".join(
                    f"0x{item['from']:x}->0x{item['to']:x}" for item in self._fault_recoveries[:8]
                )
            )
        if self._unmodeled:
            result.notes.append(
                "未建模 API: " + ", ".join(f"{k}×{v}" for k, v in sorted(self._unmodeled.items())[:8])
            )

    def _api_state_restore_counts(self) -> dict[str, int]:
        """统计各 API 参与「无参读取 → 少量中转 → 用读取值回写」的序列次数。

        正常运行库常有保存/恢复线程错误码或 TLS 槽位的固定辅助序列：无参 API
        读出一个小整数，随后（可隔一步读取）另一个 API 以相同整数作为首参写回。
        这类调用只保存/恢复内部状态，不构成规避型 API 刷屏。这里完全从调用轨迹
        的实参/返回值关系识别，不按 API 名称做名单豁免。
        """
        counts: dict[str, int] = {}
        pending_val: int | None = None
        pending_names: list[str] = []
        for item in self._trace:
            try:
                _n, _a, _r = item
                _a = tuple(_a or ())
                _r = int(_r or 0)
                _n = str(_n)
            except Exception:
                continue
            if pending_val is not None:
                if not _a and 0 <= _r <= 0xFFFF:
                    # 新的无参标量读取覆盖上一次尚未完成的保存序列。
                    pending_val = _r
                    pending_names = [_n]
                    continue
                pending_names.append(_n)
                try:
                    _arg0 = int(_a[0] or 0) if _a else None
                except (TypeError, ValueError):
                    _arg0 = None
                if (
                    _a
                    and _arg0 is not None
                    and len(pending_names) <= 4
                    and _arg0 == pending_val
                    and _n != pending_names[0]
                ):
                    for _nm in pending_names:
                        counts[_nm] = counts.get(_nm, 0) + 1
                    pending_val = None
                    pending_names = []
                elif len(pending_names) >= 4:
                    pending_val = None
                    pending_names = []
                continue
            if not _a and 0 <= _r <= 0xFFFF:
                pending_val = _r
                pending_names = [_n]
        return counts

    def _close_uc(self) -> None:
        self._uc = None

    def _collect_dumps(self) -> None:
        """收尾时的兜底 dump：脏堆区扫 PE、模拟写文件、部分解包的内存镜像。"""
        if self.reconstruct_heap_image:
            self._dump_relocated_images()

        # 1) 脏分配区扫 MZ+PE（payload 可能写在分配区中间）
        scanned = 0
        for base, size in self._allocs.items():
            if base not in self._dirty_allocs or scanned >= 64 * 1024 * 1024:
                continue
            read_size = min(size, self.budget.max_file_bytes, 64 * 1024 * 1024 - scanned)
            blob = self._read(base, read_size)
            if not blob:
                continue
            scanned += len(blob)
            offset = self._find_pe_offset(blob)
            if offset is None:
                continue
            pe_size = pe_image_size_from_blob(blob, offset) or len(blob) - offset
            chunk = blob[offset : offset + min(pe_size, self.budget.max_file_bytes)]
            self._add_dump(
                Dump(
                    chunk,
                    "alloc-pe",
                    f"alloc@0x{base + offset:x}",
                    base + offset,
                    "可写分配区中出现完整 PE 头（写后扫描）",
                )
            )

        # 2) 模拟 WriteFile 落下来的内容（dropper 常见手法）
        for handle, info in self._file_handles.items():
            buffer = info.get("buffer") or b""
            if len(buffer) < 64:
                continue
            offset = self._find_pe_offset(buffer)
            if offset is not None:
                pe_size = pe_image_size_from_blob(buffer, offset) or len(buffer) - offset
                name = info.get("name") or f"handle_0x{handle:x}"
                self._add_dump(
                    Dump(
                        buffer[offset : offset + min(pe_size, self.budget.max_file_bytes)],
                        "file-write",
                        f"writefile:{name}",
                        0,
                        "样本通过 WriteFile 写出的完整 PE（不落盘，仅在模拟内存中）",
                    )
                )

        # 3) 没有观察到 OEP、但镜像被大量改写的部分解包镜像
        if not self._oep_hints and self._image_writes >= max(8192, self.image_size // 20):
            blob = self._read(self.image_base, min(self.image_size, self.budget.max_file_bytes))
            if blob and valid_pe_blob(blob):
                self._add_dump(
                    Dump(
                        blob,
                        "memory-image-partial",
                        f"image@0x{self.image_base:x}",
                        self.image_base,
                        f"入口未观察到写后执行，但镜像被写入 {self._image_writes} 字节（部分/可疑解包）",
                    )
                )

        # 4) 入口页被改写且镜像像 PE：给一个低置信候选
        if not self._oep_hints and self._image_write_pages:
            blob = self._read(self.image_base, min(self.image_size, self.budget.max_file_bytes))
            if blob and valid_pe_blob(blob):
                self._add_dump(
                    Dump(
                        blob,
                        "memory-image-partial",
                        f"image+entrypage@0x{self.image_base:x}",
                        self.image_base,
                        "入口页被改写（可能是自修改代码），未观察到写后执行",
                    )
                )

    def _dump_relocated_images(self) -> None:
        """从堆分配区里找「运行时重定位并解密后的原镜像」，重建成文件布局 PE。

        VMProtect 1.70 x86 的行为：把原 PE 映射到一块堆内存（大小 ≈ SizeOfImage
        或略大），解密节区后从里面执行。扫描/重建这块内存，比等壳跳回原镜像更
        可靠——壳根本不跳回去。这里用原文件的节表把堆镜像按 RVA 拷回，再用
        `rebuild_file_image` 排成文件布局；IAT/节表沿用原文件（不重建）。
        """
        if not self._allocs or self.pe is None:
            return
        if self.image_size > self.budget.max_file_bytes:
            self._notes.append(
                f"镜像 {self.image_size} 字节超过单 dump 上限，跳过堆镜像重建"
            )
            return
        emitted = 0
        attempts = 0
        # 候选基址：所有 ≥64KB 的分配区。VM 壳会把镜像拆到多块分配里，
        # 模块基址不一定等于 GetModuleFileNameA 的参数（实测 d9ea 的镜像基址
        # 是 0x20000000，而 API 传的是 0x20054000 的工作区），所以按质量打分。
        candidates = [
            base
            for base, size in sorted(self._allocs.items(), key=lambda item: -item[1])
            if size >= 0x10000
        ]
        scored: list[tuple[int, int, bytes, dict[str, Any]]] = []
        for base in candidates:
            if attempts >= 8:
                break
            if self.image_base <= base < self.image_base + self.image_size:
                continue
            attempts += 1
            rebuilt = self._reconstruct_relocated_image(base)
            if rebuilt is None:
                continue
            data, info = rebuilt
            score = int(info["changed_sections"]) + (2 if info["prefix_entropy"] >= 4.0 else 0)
            if info.get("zero_sections"):
                score -= 1
            if score <= 0:
                continue
            scored.append((score, base, data, info))
        scored.sort(key=lambda item: (-item[0], -item[1]))
        module_bases = self._module_bases
        # 模块基址只作为同分时的优先项，不再无条件优先（d9ea 的反例）
        scored.sort(key=lambda item: (-item[0], 0 if item[1] in module_bases else 1))
        for score, base, data, info in scored:
            if emitted >= 2:
                break
            self._add_dump(
                Dump(
                    data,
                    "vm-relocated-image",
                    f"heap-image@0x{base:x}",
                    base,
                    "从堆中重定位镜像重建（EP 节区 "
                    f"{info['ep_section']} 熵 {info['old_entropy']}→{info['new_entropy']}，"
                    f"前缀熵 {info['prefix_entropy']}，{info['changed_sections']} 个节区已解密）"
                    + ("；部分节区未映射，空洞补 0" if info.get("zero_sections") else "")
                    + "；IAT/节头沿用原文件，未重建",
                )
            )
            emitted += 1

    def _read_relocated_image(self, base: int) -> bytearray:
        """按原文件节表从 `base + RVA` 读虚拟内存，空洞补 0。

        VM 壳可能把镜像拆到多块不连续分配里（实测 0x20054000 的模块基址 +
        0x200a8000/0x200f3000 的后续块），不能假设 `base..base+SizeOfImage`
        连续可读。逐节、逐页读，读不到的部分保持 0。
        """
        memory = bytearray(self.image_size)
        header_len = min(int(self.pe.OPTIONAL_HEADER.SizeOfHeaders), len(self.data), self.image_size)
        memory[:header_len] = self.data[:header_len]
        for section in self._sections:
            va = section["va"]
            length = min(max(section["vsize"], section["raw_size"]), self.image_size - va)
            if length <= 0:
                continue
            for offset in range(0, length, PAGE):
                chunk_len = min(PAGE, length - offset)
                chunk = self._read(base + va + offset, chunk_len)
                if chunk:
                    memory[va + offset : va + offset + len(chunk)] = chunk
        return memory

    def _reconstruct_relocated_image(self, base: int) -> tuple[bytes, dict[str, Any]] | None:
        """把堆里的重定位镜像按原文件节表重建为文件布局 PE。"""
        if self.pe is None:
            return None
        try:
            mem = self._read_relocated_image(base)
        except Exception:
            return None
        rebuilt = rebuild_file_image(bytes(mem), oep_rva=self.entry_rva)
        if not rebuilt or not valid_pe_blob(rebuilt) or len(rebuilt) < 512:
            return None
        ep_section = None
        for section in self._sections:
            span = max(section["vsize"], section["raw_size"])
            if section["va"] <= self.entry_rva < section["va"] + span:
                ep_section = section
                break
        if ep_section is None:
            for section in self._sections:
                if section["chars"] & 0x20000000:
                    ep_section = section
                    break
        if ep_section is None or ep_section["raw_size"] <= 0:
            return None
        raw = self.data[ep_section["raw_ptr"] : ep_section["raw_ptr"] + ep_section["raw_size"]]
        new = mem[ep_section["va"] : ep_section["va"] + len(raw)]
        if not raw or not new:
            return None
        old_entropy = _entropy_bytes(raw)
        new_entropy = _entropy_bytes(new)
        prefix_entropy = _entropy_bytes(new[: min(len(new), 0x2000)])
        same = sum(1 for left, right in zip(raw, new) if left == right)
        same_ratio = same / max(1, len(raw))
        # 只要求 EP 节区的前 8KB 真的变成代码（VM 壳可能还没映射完整个节区，
        # 后半段是 0；这种情况仍然值得保留，报告里会标「部分节区未映射」）。
        if prefix_entropy < 3.5 or same_ratio >= 0.5:
            return None
        changed_sections = 0
        zero_sections = 0
        for section in self._sections:
            raw_size = section["raw_size"]
            if raw_size <= 0 or section["raw_ptr"] >= len(self.data):
                continue
            section_raw = self.data[section["raw_ptr"] : section["raw_ptr"] + raw_size]
            section_new = mem[section["va"] : section["va"] + len(section_raw)]
            if not section_raw or not section_new:
                continue
            prefix = _entropy_bytes(section_new[: min(len(section_new), 0x2000)])
            same_bytes = sum(1 for left, right in zip(section_raw, section_new) if left == right)
            section_ratio = same_bytes / max(1, len(section_raw))
            if section_ratio < 0.5 and prefix >= 2.0:
                changed_sections += 1
            if _entropy_bytes(section_raw) >= 3.0 and prefix < 0.3:
                zero_sections += 1
        if changed_sections < 1:
            return None
        if hashlib.sha256(rebuilt).hexdigest() == hashlib.sha256(self.data).hexdigest():
            return None
        return rebuilt, {
            "ep_section": ep_section["name"] or f"0x{ep_section['va']:x}",
            "old_entropy": round(old_entropy, 2),
            "new_entropy": round(new_entropy, 2),
            "prefix_entropy": round(prefix_entropy, 2),
            "same_ratio": round(same_ratio, 3),
            "changed_sections": changed_sections,
            "zero_sections": zero_sections,
        }

    def _bail(self, reason: str) -> EmulationResult:
        result = self.result
        result.stopped_reason = reason
        result.ok = False
        result.arch = self.arch
        result.image_base = self.image_base
        result.image_size = self.image_size
        result.entry = self.entry
        result.elapsed_ms = (time.monotonic() - self._started) * 1000.0
        result.notes = self._notes
        return result

    def _stop(self, reason: str) -> None:
        self._stop_requested = True
        self._stop_reason = reason
        if self._uc is not None:
            try:
                self._uc.emu_stop()
            except UcError:
                pass

    # ------------------------------------------------------------ 记录辅助

    def _event(self, kind: str, api: str, detail: str = "", **extra: Any) -> None:
        if len(self._events) >= MAX_EVENTS:
            return
        caps = getattr(self, "_event_kind_counts", None)
        if caps is None:
            caps = {}
            self._event_kind_counts = caps
            self._event_detail_counts = {}
        kc = caps.get(kind, 0) + 1
        caps[kind] = kc
        if kc > EVENT_KIND_CAPS.get(kind, 256):
            return
        dcap = EVENT_DEDUPE_CAPS.get(kind)
        if dcap:
            dkey = (kind, api, str(detail)[:160])
            dc = self._event_detail_counts.get(dkey, 0) + 1
            self._event_detail_counts[dkey] = dc
            if dc > dcap:
                if kind not in ("thread", "resolve", "sync", "sleep", "ui"):
                    self._business_events += 1
                    if self._reentry_stack and self._reentry_stack[-1].get("kind") == "thread":
                        top = self._reentry_stack[-1]
                        top["own_business"] = int(top.get("own_business", 0)) + 1
                return
        event = {"type": kind, "api": api, "detail": detail}
        event.update(extra)
        self._events.append(event)
        if kind not in ("thread", "resolve", "sync", "sleep", "wait", "poll", "ui"):
            self._business_events += 1
            if self._reentry_stack and self._reentry_stack[-1].get("kind") == "thread":
                top = self._reentry_stack[-1]
                top["own_business"] = int(top.get("own_business", 0)) + 1

    def _wait_event_once(self, api: str, detail: str = "") -> None:
        """登记一次真实的等待语义（每个 API 每次模拟只记一条事件，避免刷屏占满事件表）。"""
        if api in self._wait_event_seen:
            return
        self._wait_event_seen.add(api)
        self._event("wait", api, detail, action="wait")

    def _alloc(self, size: int, prot: int = 0x04, address: int = 0) -> int:
        """在模拟堆里分配内存（VirtualAlloc/HeapAlloc 共用），返回基地址或 0。"""
        uc = self._uc
        if uc is None:
            return 0
        size = int(size or 0)
        if size <= 0 or size > ALLOC_SINGLE_LIMIT:
            return 0
        if self._alloc_total + size > ALLOC_TOTAL_LIMIT:
            return 0
        size = (size + PAGE - 1) & ~(PAGE - 1)
        base = int(address or 0)
        if base:
            base &= ~(PAGE - 1)
            if base < 0x10000 or self._range_overlaps(base, size):
                base = 0
        if base:
            try:
                uc.mem_map(base, size, UC_PROT_ALL)
            except UcError:
                return 0
            if self._heap_base <= base < self._heap_base + HEAP_ARENA_SIZE:
                self._heap_conflicts.append((base, base + size))
                if base + size > self._heap_conflict_max:
                    self._heap_conflict_max = base + size
            self._fixed_allocs[base] = size
        else:
            base = self._heap_next
            if base < self._heap_base:
                base = self._heap_base
            base = (base + PAGE - 1) & ~(PAGE - 1)
            limit = 0xFFFF0000 if not self.is64 else 0x00007FFFFFFFFFFF
            last_start, last_end = (0, 0)
            if self._heap_chunks:
                last_start, last_size = self._heap_chunks[-1]
                last_end = last_start + last_size
            while True:
                if base + size > limit:
                    return 0
                # 快速路径：仍在最近一次映射的堆块内，无需重复查冲突/映射。
                if last_start <= base and base + size <= last_end:
                    self._heap_next = base + size
                    break
                # 越过上一堆块尾部时直接从块尾继续，避免回扫大量历史小分配。
                if last_end and base < last_end and base + size > last_end:
                    base = last_end
                    if base + size > limit:
                        return 0
                # 自动堆分配按单调高水位增长，只需避开固定冲突（保留区/显式分配/
                # 镜像/栈/假模块等），不能每次遍历数万条历史自动分配，否则 O(N^2)。
                cend = self._range_conflict_end(base, size, fixed_only=True)
                if cend:
                    base = (cend + PAGE - 1) & ~(PAGE - 1)
                    continue
                map_size = max(HEAP_CHUNK_SIZE, size)
                map_size = (map_size + PAGE - 1) & ~(PAGE - 1)
                if base + map_size > limit:
                    map_size = (size + PAGE - 1) & ~(PAGE - 1)
                cend = self._range_conflict_end(base, map_size, fixed_only=True)
                if cend:
                    # 大块余量撞到相邻固定映射时，仅映射本次需要的页。
                    map_size = (size + PAGE - 1) & ~(PAGE - 1)
                    if self._range_conflict_end(base, map_size, fixed_only=True):
                        base = (cend + PAGE - 1) & ~(PAGE - 1)
                        continue
                try:
                    uc.mem_map(base, map_size, UC_PROT_ALL)
                except UcError:
                    # 未登记的映射（如壳的零页边界）占用了该地址：跳过一页再找。
                    base = (base + PAGE) & ~(PAGE - 1)
                    if base >= limit or base - self._heap_base > 0x60000000:
                        return 0
                    continue
                self._heap_chunks.append((base, map_size))
                last_start, last_end = base, base + map_size
                if last_end > self._heap_mapped_end:
                    self._heap_mapped_end = last_end
                self._heap_next = base + size
                break
        self._alloc_total += size
        self._allocs[base] = size
        self._alloc_prot[base] = prot
        for page in range(base, base + size, PAGE):
            self._page_owner[page] = base
        return base

    def _range_conflict_end(self, base: int, size: int, fixed_only: bool = False) -> int:
        """返回与 [base, base+size) 冲突的已登记区域的最远结束地址，无冲突返回 0。

        fixed_only=True 供自动堆分配使用：自动堆块单调向上增长，不重复扫描历史
        自动分配项，只与保留区/显式固定分配/镜像/栈/环境页/假模块等障碍比较。
        """
        if size <= 0:
            return 0
        end = base + size
        conflict_end = 0

        def _hit(other_base: int, other_size: int) -> None:
            nonlocal conflict_end
            if other_size <= 0:
                return
            other_end = other_base + other_size
            if other_base < end and other_end > base and other_end > conflict_end:
                conflict_end = other_end

        for mapped_base, mapped_size in (self._fixed_allocs if fixed_only else self._allocs).items():
            _hit(mapped_base, mapped_size)
        if not fixed_only:
            for mapped_base, mapped_size in self._heap_chunks:
                _hit(mapped_base, mapped_size)
        for mapped_base, mapped_size in self._reserved.items():
            _hit(mapped_base, mapped_size)
        image_end = self.image_base + self.image_size
        if base < image_end and end > self.image_base:
            _hit(self.image_base, self.image_size)
        _hit(self._stack_base, STACK_SIZE)
        _hit(self._hook_base, HOOK_SIZE)
        for env_base, env_size in self._env_pages:
            _hit(env_base, env_size)
        if self._fake_kernel32_base:
            _hit(self._fake_kernel32_base, self._fake_kernel32_size or 0x10000)
        for fake_base, fake_size in self._fake_module_ranges:
            _hit(fake_base, fake_size)
        return conflict_end

    def _range_overlaps(self, base: int, size: int) -> bool:
        return self._range_conflict_end(base, size) != 0

    def _module_handle(self, name: str, from_load: bool = False) -> int:
        key = (name or "").strip().lower()
        # 某些样本用自制拷贝/拼接构造宽字符串，末尾漏写 NUL，读取时会连上
        # 相邻堆内容（如 kernel32.dll 后跟其他 ANSI 文本）。先截取合法模块名部分，
        # 否则本应命中的系统模块会变成无效句柄，导致后续 GetProcAddress 全失败。
        if key:
            m = re.match(r"[a-z0-9_.\-/\\:]+", key)
            key = m.group(0) if m else ""
            cut = key.find(".dll")
            if cut >= 0:
                key = key[: cut + 4]
            elif ".ocx" in key:
                key = key[: key.find(".ocx") + 4]
            elif ".exe" in key:
                key = key[: key.find(".exe") + 4]
        if not key:
            return self.image_base
        dll_key = key.replace("/", "\\").rsplit("\\", 1)[-1]
        if dll_key and "." not in dll_key:
            dll_key += ".dll"
        # 真实 Windows 进程里只有「始终加载的核心模块 / 导入表模块 / 已 LoadLibrary」
        # 才能被 GetModuleHandle 查到。之前对任意名字都伪造句柄，会让样本
        # GetModuleHandle("mscoree.dll") / "SbieDll.dll" 误判环境而提前调用
        # CorExitProcess / ExitProcess，截断后续行为。
        loaded = getattr(self, "_loaded_modules", None)
        if loaded is None:
            loaded = {"ntdll.dll", "kernel32.dll", "kernelbase.dll"}
            for imp_dll, _slot, _api in getattr(self, "_imports", []) or []:
                n = str(imp_dll).replace("/", "\\").rsplit("\\", 1)[-1].lower()
                if n and "." not in n:
                    n += ".dll"
                if n:
                    loaded.add(n)
            self._loaded_modules = loaded
        present = key in loaded or dll_key in loaded or key in (
            "ntdll.dll", "kernel32.dll", "kernelbase.dll",
        )
        # VM 壳常用 GetModuleHandleA("kernel32.dll") 解析导出；返回带导出表的
        # 假 kernel32，而不是零页假句柄。
        if dll_key in ("kernel32.dll", "kernelbase.dll") and self._fake_kernel32_base:
            self._stub_by_name[f"__mod__{key}"] = self._fake_kernel32_base
            self._module_handle_names[self._fake_kernel32_base] = dll_key
            loaded.add(key)
            loaded.add(dll_key)
            return self._fake_kernel32_base
        handle = self._stub_by_name.get(f"__mod__{key}")
        if handle is not None and (present or from_load):
            self._module_handle_names[handle] = dll_key
            if from_load:
                loaded.add(key)
                loaded.add(dll_key)
            return handle
        # fake_system：LoadLibrary 到 ntdll/user32/kernel32 之外的系统 DLL（advapi32、
        # ws2_32、ole32…）时，也造一个带真实导出表/PE 头的假模块镜像，返回模块基址。
        # 否则样本从返回的句柄解析导出表（按哈希找 API）会读到零页而崩溃。
        if self.fake_system and self._uc is not None and dll_key:
            if not present and not from_load:
                return 0
            is_apiset = dll_key.startswith(("api-ms-win-", "ext-ms-"))
            export_names = [] if is_apiset else _system_export_names(dll_key, self.is64)
            if export_names and (present or from_load):
                module_size = self._fake_module_image_size(export_names)
                module_base = self._pick_fake_module_base(module_size)
                if module_base and self._build_fake_module(
                    self._uc, module_base, module_size, dll_key, export_names
                ):
                    self._fake_module_ranges.append((module_base, module_size))
                    self._module_exports[module_base] = set(export_names) | set(API_SPECS)
                    self._stub_by_name[f"__mod__{key}"] = module_base
                    self._module_handle_names[module_base] = dll_key
                    ldr_modules = getattr(self, "_ldr_modules", None)
                    if ldr_modules is not None:
                        if not any(m[0] == module_base for m in ldr_modules):
                            ldr_modules.append((module_base, module_size, dll_key))
                            self._rebuild_ldr_entries(ldr_modules)
                    loaded.add(key)
                    loaded.add(dll_key)
                    return module_base
            if not present and not from_load:
                return 0
            if from_load and not export_names and not is_apiset:
                # 干净系统上不存在的 DLL（SbieDll / vmGuestLib / 自定义插件）应加载失败
                return 0
        if not present and not from_load:
            return 0
        if self._fake_handle_next > 0x40:
            handle = self._fake_handle_base
            self._module_any_exports.add(handle)
            self._module_handle_names[handle] = dll_key
            loaded.add(key)
            loaded.add(dll_key)
            return handle
        index = self._fake_handle_next
        self._fake_handle_next += 1
        handle = self._fake_handle_base + index * PAGE
        try:
            if self._uc is not None:
                self._uc.mem_map(handle, PAGE, UC_PROT_ALL)
        except UcError:
            pass
        self._module_any_exports.add(handle)
        self._stub_by_name[f"__mod__{key}"] = handle
        self._module_handle_names[handle] = dll_key
        loaded.add(key)
        loaded.add(dll_key)
        return handle

    def _file_handle(self, path: str, initial: bytes = b"") -> int:
        handle = self._file_next
        self._file_next += 4
        self._file_handles[handle] = {
            "name": path or "",
            "buffer": initial,
            "size": len(initial),
            "pos": 0,
        }
        self._open_handles.add(handle)
        return handle

    def _new_kernel_handle(self) -> int:
        """分配一个“有效”的内核句柄；CloseHandle 只对这些句柄返回成功。

        这是 VMProtect 3.x 反调试的关键语义：它调用
        ``CloseHandle(0xDEADC0DE)``，真实系统上必须**失败**；如果模拟器对
        任意句柄都返回成功，壳会误判“有调试器”并 ``TerminateProcess(0xDEADC0DE)``。
        """
        handle = self._kernel_handle_next
        self._kernel_handle_next += 4
        self._open_handles.add(handle)
        return handle

    def _record_file_write(self, handle: int, data: bytes, api: str) -> None:
        info = self._file_handles.get(handle)
        if info is None and (int(handle or 0) in (0x0B, 0x0C, 0x0D, 0, 1, 2) or not data):
            # 标准输出/错误句柄或空写：不是落盘文件写入，不能计入释放器/勒索行为。
            return
        name = (info or {}).get("name", "")
        mz = data[:2] == b"MZ"
        pe = valid_pe_blob(data) if mz else False
        self._event(
            "file",
            api,
            f"写入 {len(data)} 字节到 {name or 'handle'}",
            action="write",
            path=name,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest()[:16] if data else "",
            starts_mz=mz,
            starts_pe=pe,
        )
        if info is not None:
            buffer = bytes(info.get("buffer") or b"") + data
            info["buffer"] = buffer[: self.budget.max_file_bytes]
            info["size"] = max(int(info.get("size") or 0), len(info["buffer"]))
            if name:
                self._virtual_files[name.replace("/", "\\").lower()] = info["buffer"]

    def _record_strings(self, api: str, text: str, **extra: Any) -> None:
        if not text:
            return
        lower = text.lower()
        flags = []
        for needle in ("http://", "https://", "ftp://"):
            if needle in lower:
                flags.append("url")
                break
        for needle in ("\\run", "\\runonce", "\\services\\", "startup", "schtasks", "cmd.exe", "powershell"):
            if needle in lower:
                flags.append(needle.strip("\\"))
        self._event("string", api, text[:400], flags=flags, **extra)

    # ============================================================ API 桩
    # 说明：每个桩只做「行为可见」的最小语义。返回假句柄/假地址是刻意的。

    # ---- 内存 ----
    # ---------------------------------------------------------- MFC42 最小运行时
    # 样本大量静态导入 MFC42.DLL 的纯序号导出（MFC 4.2 按 __thiscall 约定）。
    # 只建模与行为观察相关的 CString / CFileFind 基础方法，让 MFC 程序能越过
    # 启动阶段进入真实文件/注册表/进程行为；不改变任何打分逻辑。
    def _cpp_std_string_get(self, obj: int) -> str:
        if not obj or obj < 0x1000:
            return ""
        # MSVC 7.1/8.0 std::basic_string 布局（x86）：
        # +0x00 分配器占位，+0x04 内联缓冲/堆指针，+0x14 _Mysize，+0x18 _Myres。
        size = self._read_u32(obj + 0x14)
        if size <= 0 or size > (1 << 20):
            return ""
        res = self._read_u32(obj + 0x18)
        if res >= 0x10:
            ptr = self._read_u32(obj + 4)
            if ptr < 0x1000:
                return ""
        else:
            ptr = obj + 4
        raw = self._read(ptr, size)
        if not raw:
            return ""
        return raw.decode("utf-8", "replace")

    def _cpp_std_string_reset(self, obj: int) -> None:
        if not obj or obj < 0x1000:
            return
        self._write(obj, bytes(28))
        self._write_u32(obj + 0x18, 15)

    def _cpp_std_string_set(self, obj: int, text: str) -> int:
        if not obj or obj < 0x1000:
            return obj
        if not isinstance(text, str):
            text = str(text)
        data = text.encode("utf-8", "replace")
        n = len(data)
        if n <= 15:
            self._write(obj, bytes(28))
            self._write(obj + 4, data + b"\x00")
            self._write_u32(obj + 0x14, n)
            self._write_u32(obj + 0x18, 15)
            return obj
        old_res = self._read_u32(obj + 0x18)
        old_ptr = self._read_u32(obj + 4)
        if old_res >= n + 1 and old_res >= 16 and old_ptr >= 0x1000:
            buf = old_ptr
            cap = old_res
        else:
            cap = (n + 1 + 15) & ~15
            buf = self._alloc(cap)
            if not buf:
                return obj
        self._write(buf, data + b"\x00")
        self._write_u32(obj + 4, buf)
        self._write_u32(obj + 0x14, n)
        self._write_u32(obj + 0x18, cap)
        return obj

    def _cpp_find_impl(self, op: str, text: str, suffix: str, args: list) -> int:
        n = len(text)
        if suffix == "str3":
            p = int(args[0]) if args else 0
            pos = int(args[1]) if len(args) > 1 else 0
            cnt = int(args[2]) if len(args) > 2 else 0xFFFFFFFF
            if cnt == 0xFFFFFFFF:
                needle = self._read_cstr(p, 1 << 20)
            else:
                raw = self._read(p, min(cnt, 1 << 20)) if p else None
                needle = raw.decode("utf-8", "replace") if raw else ""
        elif suffix in ("str2", "str1"):
            p = int(args[0]) if args else 0
            pos = int(args[1]) if suffix == "str2" and len(args) > 1 else 0
            needle = self._read_cstr(p, 1 << 20)
        elif suffix in ("ss2", "ss1"):
            needle = self._cpp_std_string_get(int(args[0]) if args else 0)
            pos = int(args[1]) if suffix == "ss2" and len(args) > 1 else 0
        elif suffix in ("chr2", "chr1"):
            ch = int(args[0]) & 0xFF if args else 0
            needle = bytes([ch]).decode("latin-1")
            pos = int(args[1]) if suffix == "chr2" and len(args) > 1 else 0
        else:
            return 0xFFFFFFFF
        if not needle:
            if op in ("find", "find_first_of", "find_first_not_of"):
                return pos if pos <= n else 0xFFFFFFFF
            return 0xFFFFFFFF
        if op == "find":
            if pos > n:
                return 0xFFFFFFFF
            idx = text.find(needle, pos)
        elif op == "rfind":
            if pos >= n:
                idx = text.rfind(needle)
            else:
                idx = text.rfind(needle, 0, pos + len(needle))
        elif op in ("find_first_of", "find_first_not_of"):
            if pos >= n:
                return 0xFFFFFFFF
            chars = set(needle)
            idx = -1
            for i in range(max(pos, 0), n):
                hit = text[i] in chars
                if (op == "find_first_of" and hit) or (op == "find_first_not_of" and not hit):
                    idx = i
                    break
        else:
            if pos >= n:
                pos = n - 1
            chars = set(needle)
            idx = -1
            for i in range(int(pos), -1, -1):
                hit = text[i] in chars
                if (op == "find_last_of" and hit) or (op == "find_last_not_of" and not hit):
                    idx = i
                    break
        return idx if idx >= 0 else 0xFFFFFFFF

    def _cpp_stream_vtable(self) -> int:
        ptr = getattr(self, "_cpp_stream_vtbl_ptr", 0)
        if ptr:
            return ptr
        ptr = self._alloc(0x40)
        if ptr:
            self._write(ptr, bytes(0x40))
            self._cpp_stream_vtbl_ptr = ptr
        return ptr

    def _handle_cpp_crt(self, kind: str, a) -> int:
        """MSVC std::string（MSVCP71/80 等）最小语义：对象 24 字节，inline 16B。"""
        is_free = kind.startswith(("ss_eq_", "ss_ne_", "ss_lt_", "ss_op_add")) or kind in (
            "cpp_ostream_out_cstr", "cpp_uncaught",
        )
        if self.is64:
            if is_free:
                this = 0
                args = list(a)
            else:
                this = int(a[0]) if a else 0
                args = list(a[1:])
        else:
            this = 0 if is_free else self._mfc_this()
            args = list(a)

        def arg(i, default=0):
            return int(args[i]) if len(args) > i else default

        def cstr_arg(i, default=""):
            p = arg(i)
            return self._read_cstr(p, 1 << 20) if p else default

        def exact_arg(i, count):
            p = arg(i)
            if not p or count <= 0:
                return ""
            raw = self._read(p, min(count, 1 << 20))
            return raw.decode("utf-8", "replace") if raw else ""

        if kind == "cpp_stream_ctor":
            if this:
                self._write(this, bytes(0x98))
                vt = self._cpp_stream_vtable()
                if vt:
                    self._write_u32(this, vt)
            return this
        if kind == "cpp_istream_ipfx":
            return 0
        if kind == "cpp_stream_dtor":
            return 0
        if kind == "cpp_stream_open" or kind == "cpp_stream_close":
            return 0
        if kind == "cpp_stream_is_open":
            return 1
        if kind == "cpp_ostream_out":
            return this
        if kind == "cpp_ostream_out_cstr":
            return arg(0)
        if kind == "cpp_stream_flush":
            return this
        if kind == "cpp_ios_clear":
            if this:
                self._write_u32(this + 8, a[0] & 0xFFFFFFFF if a else 0)
            return 0
        if kind == "cpp_ios_setf":
            if this:
                old = self._read_u32(this + 8)
                self._write_u32(this + 8, old | (a[0] & 0xFFFFFFFF if a else 0))
                return old
            return 0
        if kind == "cpp_uncaught":
            return 0
        if kind == "cpp_stringstream_str":
            sret = arg(0)
            self._cpp_std_string_set(sret, "")
            return sret
        if kind == "ss_ctor_empty":
            self._write(this, bytes(28))
            self._write_u32(this + 0x18, 15)
            return this
        if kind == "ss_ctor_cstr":
            self._cpp_std_string_reset(this)
            self._cpp_std_string_set(this, cstr_arg(0))
            return this
        if kind == "ss_ctor_cstr_len":
            cnt = arg(1)
            txt = cstr_arg(0) if cnt == 0xFFFFFFFF else exact_arg(0, cnt)
            self._cpp_std_string_reset(this)
            self._cpp_std_string_set(this, txt)
            return this
        if kind == "ss_ctor_copy":
            self._cpp_std_string_reset(this)
            self._cpp_std_string_set(this, self._cpp_std_string_get(arg(0)))
            return this
        if kind == "ss_ctor_count":
            cnt = arg(0)
            ch = arg(1) & 0xFF
            self._cpp_std_string_reset(this)
            self._cpp_std_string_set(this, bytes([ch]).decode("latin-1") * min(max(cnt, 0), 1 << 20))
            return this
        if kind == "ss_dtor":
            return 0
        if kind == "ss_clear":
            self._cpp_std_string_set(this, "")
            return 0
        if kind == "ss_c_str":
            if not this:
                return 0
            res = self._read_u32(this + 0x18)
            if res >= 0x10:
                ptr = self._read_u32(this + 4)
                return ptr if ptr >= 0x1000 else this + 4
            return this + 4
        if kind == "ss_size":
            if not this:
                return 0
            n = self._read_u32(this + 0x14)
            return n if n <= (1 << 20) else 0
        if kind == "ss_capacity":
            return self._read_u32(this + 0x18) if this else 0
        if kind == "ss_max_size":
            return 0x7FFFFFFE
        if kind == "ss_empty":
            return 1 if self._read_u32(this + 0x14) == 0 else 0
        if kind.startswith("ss_assign"):
            if kind == "ss_assign_copy":
                txt = self._cpp_std_string_get(arg(0))
            elif kind == "ss_assign_cstr_len":
                cnt = arg(1)
                txt = cstr_arg(0) if cnt == 0xFFFFFFFF else exact_arg(0, cnt)
            elif kind == "ss_assign_cstr":
                txt = cstr_arg(0)
            elif kind == "ss_assign_count":
                cnt = arg(0)
                ch = arg(1) & 0xFF
                txt = bytes([ch]).decode("latin-1") * min(max(cnt, 0), 1 << 20)
            elif kind == "ss_assign_char":
                txt = bytes([arg(0) & 0xFF]).decode("latin-1")
            else:
                txt = ""
            self._cpp_std_string_set(this, txt)
            return this
        if kind.startswith("ss_append"):
            cur = self._cpp_std_string_get(this)
            if kind == "ss_append_copy":
                txt = cur + self._cpp_std_string_get(arg(0))
            elif kind == "ss_append_cstr_len":
                cnt = arg(1)
                add = cstr_arg(0) if cnt == 0xFFFFFFFF else exact_arg(0, cnt)
                txt = cur + add
            elif kind == "ss_append_cstr":
                txt = cur + cstr_arg(0)
            elif kind == "ss_append_count":
                cnt = arg(0)
                ch = arg(1) & 0xFF
                txt = cur + bytes([ch]).decode("latin-1") * min(max(cnt, 0), 1 << 20)
            elif kind == "ss_append_char":
                txt = cur + bytes([arg(0) & 0xFF]).decode("latin-1")
            else:
                txt = cur
            self._cpp_std_string_set(this, txt)
            return this
        for op in ("find_first_not_of", "find_first_of", "find_last_not_of", "find_last_of", "find", "rfind"):
            for suffix in ("str3", "str2", "str1", "ss2", "ss1", "chr2", "chr1"):
                if kind == "ss_" + op + "_" + suffix:
                    text = self._cpp_std_string_get(this)
                    return self._cpp_find_impl(op, text, suffix, args)
        if kind.startswith("ss_compare"):
            text = self._cpp_std_string_get(this)
            if kind == "ss_compare_1":
                other = cstr_arg(0)
                return (text > other) - (text < other)
            if kind == "ss_compare_2":
                other = exact_arg(0, arg(1))
                return (text > other) - (text < other)
            if kind == "ss_compare_3":
                pos = arg(0)
                cnt = arg(1)
                sub = text[pos:pos + cnt] if cnt != 0xFFFFFFFF else text[pos:]
                other = cstr_arg(2)
                return (sub > other) - (sub < other)
            if kind == "ss_compare_4":
                pos = arg(0)
                cnt = arg(1)
                sub = text[pos:pos + cnt] if cnt != 0xFFFFFFFF else text[pos:]
                other = exact_arg(2, arg(3))
                return (sub > other) - (sub < other)
            if kind == "ss_compare_ss1":
                other = self._cpp_std_string_get(arg(0))
                return (text > other) - (text < other)
            if kind == "ss_compare_ss2":
                pos = arg(0)
                other = self._cpp_std_string_get(arg(1))
                return (text[pos:] > other) - (text[pos:] < other)
            if kind == "ss_compare_ss3":
                pos = arg(0)
                cnt = arg(1)
                sub = text[pos:pos + cnt]
                other = self._cpp_std_string_get(arg(2))
                return (sub > other) - (sub < other)
        if kind.startswith("ss_substr"):
            text = self._cpp_std_string_get(this)
            sret = arg(0)
            pos = arg(1)
            cnt = arg(2) if kind == "ss_substr_2" else len(text) - pos
            if cnt == 0xFFFFFFFF:
                cnt = len(text) - pos
            sub = text[pos:pos + max(cnt, 0)] if pos <= len(text) else ""
            self._cpp_std_string_set(sret, sub)
            return sret
        if kind.startswith("ss_replace"):
            text = self._cpp_std_string_get(this)
            pos = max(arg(0), 0)
            cnt = arg(1)
            if cnt == 0xFFFFFFFF:
                cnt = len(text) - pos
            if kind == "ss_replace_cstr":
                rep = cstr_arg(2)
            elif kind == "ss_replace_cstr_len":
                rep = exact_arg(2, arg(3))
            elif kind == "ss_replace_ss":
                rep = self._cpp_std_string_get(arg(2))
            else:
                rep = bytes([arg(2) & 0xFF]).decode("latin-1")
            new = text[:pos] + rep + text[pos + max(cnt, 0):]
            self._cpp_std_string_set(this, new)
            return this
        if kind.startswith("ss_erase"):
            text = self._cpp_std_string_get(this)
            pos = max(arg(0), 0)
            cnt = arg(1) if kind == "ss_erase_2" else len(text)
            if cnt == 0xFFFFFFFF:
                cnt = len(text)
            new = text[:pos] + text[pos + max(cnt, 0):]
            self._cpp_std_string_set(this, new)
            return this
        if kind.startswith("ss_insert"):
            text = self._cpp_std_string_get(this)
            pos = max(arg(0), 0)
            if kind == "ss_insert_cstr":
                ins = cstr_arg(1)
            elif kind == "ss_insert_cstr_len":
                ins = exact_arg(1, arg(2))
            else:
                ins = bytes([arg(2) & 0xFF]).decode("latin-1") * min(max(arg(1), 0), 1 << 20)
            self._cpp_std_string_set(this, text[:pos] + ins + text[pos:])
            return this
        # 自由运算符（cdecl：args 直接就是两个对象指针/字符串）
        if kind == "ss_eq_ss":
            return 1 if self._cpp_std_string_get(int(args[0])) == self._cpp_std_string_get(int(args[1])) else 0
        if kind == "ss_ne_ss":
            return 0 if self._cpp_std_string_get(int(args[0])) == self._cpp_std_string_get(int(args[1])) else 1
        if kind == "ss_lt_ss":
            return 1 if self._cpp_std_string_get(int(args[0])) < self._cpp_std_string_get(int(args[1])) else 0
        if kind == "ss_eq_cstr":
            return 1 if self._cpp_std_string_get(int(args[0])) == self._read_cstr(int(args[1])) else 0
        if kind == "ss_ne_cstr":
            return 0 if self._cpp_std_string_get(int(args[0])) == self._read_cstr(int(args[1])) else 1
        if kind == "ss_lt_cstr":
            return 1 if self._cpp_std_string_get(int(args[0])) < self._read_cstr(int(args[1])) else 0
        if kind == "ss_op_add":
            sret = arg(0)
            if "PBD@Z" in str(kind):
                pass
            # 目前仅两类：两个 string 或 string + cstr；按对象内容尝试读取，失败退化为字符串
            left = self._cpp_std_string_get(arg(1))
            right_obj = arg(2)
            right = self._read_cstr(right_obj) if right_obj and right_obj < 0x1000 else ""
            if not right and right_obj >= 0x1000:
                right = self._cpp_std_string_get(right_obj)
                if not right:
                    right = self._read_cstr(right_obj)
            self._cpp_std_string_set(sret, left + right)
            return sret
        return 0

    def _mfc_this(self) -> int:
        try:
            return int(self._uc.reg_read(UC_X86_REG_ECX)) if self._uc is not None else 0
        except Exception:
            return 0

    def _mfc_cstr_get(self, obj: int) -> str:
        if not obj:
            return ""
        if obj in self._mfc_strings:
            return self._mfc_strings[obj]
        try:
            ptr = self._read_u32(obj)
            s = self._read_cstr(ptr) if ptr else ""
        except Exception:
            s = ""
        self._mfc_strings[obj] = s
        return s

    def _mfc_cstr_set(self, obj: int, value: str) -> None:
        if not obj:
            return
        s = str(value or "")
        self._mfc_strings[obj] = s
        raw = s.encode("utf-8", "ignore") + b"\x00"
        buf = self._mfc_string_bufs.get(obj)
        if not buf or buf[1] < len(raw):
            cap = max(64, (len(raw) + 0x1F) & ~0x1F)
            block = self._alloc(12 + cap)
            if not block:
                return
            data_addr = block + 12
            buf = (data_addr, cap)
            self._mfc_string_bufs[obj] = buf
        data_addr, cap = buf
        # MFC42 CString 的 m_pchData 之前有 CStringData 头（nRefs/dataLength/allocLength）。
        # 编译器会把 GetLength()/IsEmpty() 等内联成直接读 dataLength（data_addr-8），
        # 缺这个头时 GetLength 恒为 0，Left(GetLength()-4) 会传 -4 生成错误路径名。
        try:
            self._write(data_addr - 12, int(1).to_bytes(4, "little", signed=True)
                        + int(len(s)).to_bytes(4, "little", signed=True)
                        + int(cap).to_bytes(4, "little", signed=True))
            self._write(data_addr, raw)
            self._write(obj, int(data_addr).to_bytes(4, "little"))
        except Exception:
            pass

    def _mfc_enum_entries(self, pattern: str) -> list[str]:
        pat = (pattern or "").replace("/", "\\")
        if not pat:
            return []
        if "\\" in pat:
            directory, base = pat.rsplit("\\", 1)
            prefix = directory + "\\"
        else:
            base = pat
            prefix = ""
        if "*" not in base and "?" not in base:
            return [pat]
        ext = ""
        wildcard_ext = False
        if "." in base:
            tail = base.rsplit(".", 1)[1]
            if "*" not in tail and "?" not in tail:
                ext = "." + tail
            elif tail in ("*", ""):
                wildcard_ext = True
        fixed = base.replace("*", "").replace("?", "")
        stems = ["document", "backup", "photo", "record"] if len(fixed.strip(".")) <= 1 else [fixed.strip(".") or "file"]
        variant_exts = [".txt", ".doc", ".jpg", ".dat"] if wildcard_ext else []
        entries: list[str] = []
        for index, stem in enumerate(stems[:4]):
            if wildcard_ext:
                suffix = variant_exts[index % len(variant_exts)]
                name = f"{stem}{index + 1}{suffix}"
            elif ext:
                name = f"{stem}{index + 1}{ext}"
            else:
                name = f"{stem}{index + 1}.dat"
            entries.append(prefix + name)
        return entries

    def _mfc_cfilefind_vtable(self) -> int:
        if self._mfc_cf_vtable:
            return self._mfc_cf_vtable
        base = self._alloc(0x100)
        if not base:
            return 0
        slots = {
            0x00: "MFC42.VT!GetRuntimeClass",
            0x14: "MFC42.VT!GetFileName",
            0x18: "MFC42.DLL!ordinal_3181",
            0x1C: "MFC42.VT!GetFileTitle",
            0x20: "MFC42.VT!GetFileURL",
            0x28: "MFC42.VT!GetTime",
            0x2C: "MFC42.VT!GetTime",
            0x30: "MFC42.VT!GetTime",
            0x34: "MFC42.VT!GetTime",
            0x38: "MFC42.VT!GetTime",
            0x3C: "MFC42.VT!GetTime",
            0x40: "MFC42.VT!MatchesMask",
            0x44: "MFC42.DLL!ordinal_4058",
            0x48: "MFC42.DLL!ordinal_2770",
            0x4C: "MFC42.DLL!ordinal_2781",
            0x50: "MFC42.VT!CloseContext",
        }
        try:
            self._write(base, bytes(0x100))
            for offset, stub_name in slots.items():
                stub = self._stub_for(stub_name)
                self._write(base + offset, int(stub).to_bytes(4, "little"))
        except Exception:
            return 0
        self._mfc_cf_vtable = base
        return base

    def _handle_mfc42_vmethod(self, method: str, args: tuple[int, ...]) -> int:
        this = self._mfc_this()
        state = self._mfc_filefind.get(this) or {}
        current = str(state.get("current") or "")
        base = current.rsplit("\\", 1)[-1]
        if method == "GetRuntimeClass":
            rc = getattr(self, "_mfc_runtime_class", 0)
            if not rc:
                rc = self._alloc(0x40)
                self._mfc_runtime_class = rc
            return rc
        if method == "GetFileName":
            retbuf = args[0] if args else 0
            self._mfc_cstr_set(retbuf, base)
            return retbuf
        if method == "GetFileTitle":
            retbuf = args[0] if args else 0
            title = base.rsplit(".", 1)[0] if "." in base else base
            self._mfc_cstr_set(retbuf, title)
            return retbuf
        if method == "GetFileURL":
            retbuf = args[0] if args else 0
            self._mfc_cstr_set(retbuf, "file:///" + current.replace("\\", "/"))
            return retbuf
        if method == "GetTime":
            out = args[0] if args else 0
            if out:
                try:
                    self._write(out, bytes(8))
                except Exception:
                    pass
            return 1
        if method == "MatchesMask":
            # 我们的合成目录项都是普通文件（非目录），MatchesMask(FILE_ATTRIBUTE_DIRECTORY) 返回 0。
            return 0
        if method == "CloseContext":
            return 0
        return 0

    def _mfc42_afx_win_main(self) -> int:
        """AfxWinMain：取 CWinApp 对象并调用其虚表 slot22（InitInstance）。

        真实的 MFC EXE 会在 CWinApp 构造函数中保存 this，随后静态初始化把
        派生类 vtable 写回对象；AfxWinMain 再通过 vtable 分派 InitInstance。
        这里直接经重入帧调用该覆盖实现，让样本自己的启动逻辑继续跑。
        """
        app = int(getattr(self, "_mfc_current_app", 0) or 0)
        if app <= 0x1000:
            return 0
        try:
            vt = int(self._read_u32(app))
        except Exception:
            return 0
        if not vt or vt < 0x10000:
            return 0
        try:
            target = int(self._read_u32(vt + 22 * 4))
        except Exception:
            return 0
        if not target or not self._is_exec_target(target):
            return 0
        try:
            started = self._begin_reentry([(target, [])], kind="mfc_init")
            if not started:
                return 0
            uc = self._uc
            if uc is not None:
                uc.reg_write(UC_X86_REG_ECX, app & 0xFFFFFFFF)
            return 0
        except Exception:
            return 0

    def _handle_mfc42_ordinal(self, name: str, args: tuple[int, ...]) -> int:
        try:
            ordinal = int(name.rsplit("_", 1)[1])
        except Exception:
            return 0
        this = self._mfc_this()
        if "MFC42u" in name:
            # Unicode 版 MFC42u 的序号表与 ANSI MFC42 不同，不能把相同序号按 ANSI
            # 方法解释；当前仅建模已确认的 AfxGetModuleState (@1165)、
            # CWinApp 构造 (@561) 与 AfxWinMain (@1569)。
            if ordinal == 1165:
                states = getattr(self, "_mfc_afx_states", None)
                if states is None:
                    states = {}
                    self._mfc_afx_states = states
                key = (name.split("!", 1)[0], ordinal)
                addr = states.get(key)
                if not addr:
                    addr = self._alloc(0x400)
                    if addr:
                        self._write(addr, bytes(0x400))
                        states[key] = addr
                return addr or 0
            if ordinal == 561:      # CWinApp::CWinApp(LPCWSTR)
                self._mfc_current_app = this
                return this
            if ordinal == 1569:     # AfxWinMain
                return self._mfc42_afx_win_main()
            return 0
        if ordinal == 561:      # CWinApp::CWinApp(LPCSTR)
            self._mfc_current_app = this
            return this
        if ordinal == 1576:     # AfxWinMain
            return self._mfc42_afx_win_main()
        if ordinal == 540:      # CString::CString()
            self._mfc_cstr_set(this, "")
            return this
        if ordinal == 537:      # CString::CString(const char*)
            self._mfc_cstr_set(this, self._read_cstr(args[0]) if args and args[0] else "")
            return this
        if ordinal == 535:      # CString::CString(const CString&)
            self._mfc_cstr_set(this, self._mfc_cstr_get(args[0]) if args else "")
            return this
        if ordinal == 800:      # CString::~CString()
            self._mfc_strings.pop(this, None)
            return 0
        if ordinal == 859:      # CString::operator=(char)
            self._mfc_cstr_set(this, chr(int(args[0]) & 0xFF) if args else "")
            return this
        if ordinal == 941:      # CString::operator=(const char*)
            self._mfc_cstr_set(this, self._read_cstr(args[0]) if args and args[0] else "")
            return this
        if ordinal == 858:      # CString::operator=(const CString&)
            self._mfc_cstr_set(this, self._mfc_cstr_get(args[0]) if args else "")
            return this
        if ordinal in (924, 926):  # operator+(CString, char const*) / operator+(char const*, CString)
            retbuf = args[0] if args else 0
            if ordinal == 924:
                value = self._mfc_cstr_get(args[1]) + (self._read_cstr(args[2]) if len(args) > 2 and args[2] else "")
            else:
                value = (self._read_cstr(args[1]) if len(args) > 1 and args[1] else "") + self._mfc_cstr_get(args[2] if len(args) > 2 else 0)
            self._mfc_cstr_set(retbuf, value)
            return retbuf
        if ordinal == 2764:     # CString::Find(const char*)
            hay = self._mfc_cstr_get(this)
            needle = self._read_cstr(args[0]) if args and args[0] else ""
            pos = hay.find(needle) if needle else 0
            return pos if pos >= 0 else 0xFFFFFFFF
        if ordinal == 5683:     # CString::ReverseFind(char)
            hay = self._mfc_cstr_get(this)
            ch = chr(int(args[0]) & 0xFF) if args else ""
            pos = hay.rfind(ch) if ch else -1
            return pos if pos >= 0 else 0xFFFFFFFF
        if ordinal == 4129:     # CString::Left(int)
            retbuf = args[0] if args else 0
            n = int(args[1]) if len(args) > 1 else 0
            value = self._mfc_cstr_get(this)
            self._mfc_cstr_set(retbuf, value[:n] if n > 0 else "")
            return retbuf
        if ordinal == 5710:     # CString::Right(int)
            retbuf = args[0] if args else 0
            n = int(args[1]) if len(args) > 1 else 0
            value = self._mfc_cstr_get(this)
            self._mfc_cstr_set(retbuf, value[-n:] if n > 0 else "")
            return retbuf
        if ordinal == 6282:     # CString::TrimLeft()
            self._mfc_cstr_set(this, self._mfc_cstr_get(this).lstrip())
            return this
        if ordinal == 6283:     # CString::TrimRight()
            self._mfc_cstr_set(this, self._mfc_cstr_get(this).rstrip())
            return this
        if ordinal == 823:      # operator new(size_t)
            size = int(args[0]) if args else 0
            return self._alloc(min(max(size, 1), 1 << 20))
        if ordinal == 825:      # operator delete(void*)
            return 0
        if ordinal == 356:      # CFileFind::CFileFind()
            self._mfc_filefind[this] = {"entries": [], "index": -1, "current": "", "pattern": ""}
            try:
                vtable = self._mfc_cfilefind_vtable()
                if vtable and this:
                    # CFileFind 对象约 0x1c 字节：清零字段（[+4] 文件属性指针为 0，
                    # MatchesMask 读取时为“非目录”），再写入假 vtable 指针。
                    self._write(this, bytes(0x1C))
                    self._write(this, int(vtable).to_bytes(4, "little"))
            except Exception:
                pass
            return this
        if ordinal == 668:      # CFileFind::~CFileFind()
            self._mfc_filefind.pop(this, None)
            return 0
        if ordinal == 1980:     # CFileFind::Close()
            state = self._mfc_filefind.get(this)
            if state is not None:
                state["entries"] = []
                state["index"] = -1
                state["current"] = ""
            return 0
        if ordinal == 2770:     # CFileFind::FindFile(pattern, flags)
            pattern = self._read_cstr(args[0]) if args and args[0] else ""
            entries = self._mfc_enum_entries(pattern)
            # 合成目录项必须同时在虚拟文件系统里真实存在：样本随后会
            # GetFileAttributes/_stat/fopen 检查并处理这些文件，否则会因
            # “属性无效”跳过全部条目（只空遍历一遍就退出）。
            for index, entry in enumerate(entries):
                key = entry.replace("/", "\\").lower()
                if entry and key not in self._virtual_files:
                    seed = f"DreamAV synthetic document {index + 1}: {entry}\r\n".encode("utf-8", "ignore")
                    self._virtual_files[key] = (seed * 24)[: 64 + index * 16]
            current = entries[0] if entries else ""
            self._mfc_filefind[this] = {
                "entries": entries,
                "index": 0 if entries else -1,
                "current": current,
                "pattern": pattern,
            }
            self._event("file", "FindFirstFileA", pattern, action="enumerate", path=pattern)
            return 1 if entries else 0
        if ordinal == 2781:     # CFileFind::FindNextFileA()
            state = self._mfc_filefind.get(this)
            if not state:
                return 0
            entries = state.get("entries") or []
            index = int(state.get("index", -1)) + 1
            if index < len(entries):
                state["index"] = index
                state["current"] = entries[index]
                self._event("file", "FindNextFileA", entries[index], action="enumerate", path=entries[index])
                return 1
            return 0
        if ordinal == 4058:     # CFileFind::IsDots()
            return 0
        if ordinal == 3181:     # CFileFind::GetFilePath()
            retbuf = args[0] if args else 0
            state = self._mfc_filefind.get(this) or {}
            self._mfc_cstr_set(retbuf, str(state.get("current") or ""))
            return retbuf
        if ordinal in (1168, 1176) or (ordinal == 1165 and "MFC42u" in name):
            # AfxGetModuleState() / AfxGetThreadState()：返回可写的假状态结构。
            # 未建模时返回 0，调用方立刻写 [0+0x14] 触发 null write。
            states = getattr(self, "_mfc_afx_states", None)
            if states is None:
                states = {}
                self._mfc_afx_states = states
            key = (name.split("!", 1)[0], ordinal)
            addr = states.get(key)
            if not addr:
                addr = self._alloc(0x400)
                if addr:
                    self._write(addr, bytes(0x400))
                    states[key] = addr
            return addr or 0
        if ordinal == 1243:     # AfxSetModuleState(AFX_MODULE_STATE*)
            states = getattr(self, "_mfc_afx_states", None)
            if states is None:
                states = {}
                self._mfc_afx_states = states
            old = states.get("last_module_state") or 0
            if args and args[0]:
                states["last_module_state"] = args[0]
            return old
        return 0

    def api_VirtualAlloc(self, a):
        addr, size, flags, prot = int(a[0] or 0), int(a[1] or 0), int(a[2] or 0), int(a[3] or 0)
        size_pg = (max(size, PAGE) + PAGE - 1) & ~(PAGE - 1)
        # 纯 MEM_RESERVE：只登记虚拟地址范围，不立即占用宿主内存。
        # Go 运行时（x64 及 x86）会先保留 512MB/64MB 等大块地址，再按需 MEM_COMMIT 子区间。
        if (flags & 0x2000) and not (flags & 0x1000):
            if addr:
                base = addr & ~(PAGE - 1)
                # 指定地址保留在真实系统必须避开已映射模块/堆/保留区，不能覆盖
                # 假系统模块或已分配区；冲突时返回失败由调用方改选地址。
                if base >= 0x10000 and not self._range_overlaps(base, size_pg):
                    self._reserved[base] = size_pg
                    if self.is64:
                        self._reserved_next = max(self._reserved_next, base + size_pg + 0x100000)
                    else:
                        self._reserved_next_low = max(self._reserved_next_low, base + size_pg + 0x100000)
                else:
                    base = 0
            else:
                base = self._reserve_virtual(size_pg)
            if base:
                if prot & 0xF0:
                    self._track_dyn_exec(base, size)
                self._event("memory", "VirtualAlloc", f"size=0x{size:x} prot=0x{prot:x}", addr=base, size=size, prot=prot)
                return base
            self._event("memory", "VirtualAlloc", f"失败 size=0x{size:x} addr=0x{addr:x}", addr=0, size=size, prot=prot)
            return 0
        if addr:
            # 请求地址落在已保留/已分配区间内（MEM_COMMIT 或重复提交），
            # 必须返回原地址而不是重新分配一块新内存；否则 Go 栈/堆会错位。
            aligned = addr & ~(PAGE - 1)
            span = size_pg
            owner = self._reserved_base(aligned)
            if owner:
                rsize = self._reserved.get(owner, 0)
                if aligned + span <= owner + rsize:
                    self._ensure_reserved_mapped(aligned, span)
                    if prot & 0xF0:
                        self._track_dyn_exec(aligned, size)
                    self._event("memory", "VirtualAlloc", f"size=0x{size:x} prot=0x{prot:x}", addr=aligned, size=size, prot=prot)
                    return aligned
            for ab, asz in self._allocs.items():
                if ab <= aligned and aligned + span <= ab + asz:
                    if prot & 0xF0:
                        self._track_dyn_exec(aligned, size)
                    self._event("memory", "VirtualAlloc", f"size=0x{size:x} prot=0x{prot:x}", addr=aligned, size=size, prot=prot)
                    return aligned
            if aligned < 0x10000 or self._range_overlaps(aligned, span):
                self._event("memory", "VirtualAlloc", f"失败 size=0x{size:x} addr=0x{addr:x}", addr=0, size=size, prot=prot)
                return 0
        base = self._alloc(size, prot, addr)
        if base and prot & 0xF0:
            self._track_dyn_exec(base, size)
        self._event("memory", "VirtualAlloc", f"size=0x{size:x} prot=0x{prot:x}", addr=base, size=size, prot=prot)
        return base

    def api_VirtualAllocEx(self, a):
        base = self._alloc(a[2], a[4], a[1])
        if base and int(a[4] or 0) & 0xF0:
            self._track_dyn_exec(base, a[2])
        self._event(
            "memory",
            "VirtualAllocEx",
            f"size=0x{a[2]:x} prot=0x{a[4]:x}",
            addr=base,
            size=a[2],
            prot=a[4],
            remote=True,
        )
        return base

    def api_VirtualProtect(self, a):
        if a[3]:
            self._write_u32(a[3], self._alloc_prot.get(a[0] & ~(PAGE - 1), 0x04))
        if int(a[2] or 0) & 0xF0 and not int(a[2] or 0) & 0x40000000:
            self._track_dyn_exec(a[0], a[1])
        self._event("memory", "VirtualProtect", f"addr=0x{a[0]:x} size=0x{a[1]:x} prot=0x{a[2]:x}", prot=a[2])
        return 1

    def api_VirtualProtectEx(self, a):
        if a[4]:
            self._write_u32(a[4], 0x04)
        if int(a[3] or 0) & 0xF0 and not int(a[3] or 0) & 0x40000000:
            self._track_dyn_exec(a[1], a[2])
        self._event("memory", "VirtualProtectEx", f"addr=0x{a[1]:x} size=0x{a[2]:x} prot=0x{a[3]:x}", prot=a[3])
        return 1

    def api_VirtualFree(self, a):
        self._event("memory", "VirtualFree", f"addr=0x{a[0]:x} size=0x{a[1]:x} type=0x{a[2]:x}")
        # 不真正 unmap：后续访问让它继续跑，避免模拟器因「释放后重用」崩溃
        return 1

    def api_VirtualQuery(self, a):
        address, info, length = a[0], a[1], a[2]
        if not info or length < 28:
            return 0
        size = 48 if self.is64 else 28
        mbi = bytearray(size)
        page = address & ~(PAGE - 1)
        alloc_base = page
        region_size = 0x1000
        state = 0x1000       # MEM_COMMIT
        protect = 0x04       # PAGE_READWRITE
        mtype = 0x20000      # MEM_PRIVATE
        # 栈区：让 Go 运行时看到真实线程栈的 AllocationBase/RegionSize，
        # 否则它会认为栈顶附近只有 1 页可用并报 "bad g0 stack"。
        if self._stack_base <= page < self._stack_base + STACK_SIZE:
            alloc_base = self._stack_base
            region_size = self._stack_base + STACK_SIZE - page
        else:
            for ab, asz in self._allocs.items():
                if ab <= page < ab + asz:
                    alloc_base = ab
                    region_size = ab + asz - page
                    protect = self._alloc_prot.get(ab, 0x04)
                    break
            else:
                for rb, rs in self._reserved.items():
                    if rb <= page < rb + rs:
                        alloc_base = rb
                        region_size = rb + rs - page
                        state = 0x1000 if page in self._reserved_pages else 0x2000
                        break
                else:
                    if self.image_base <= page < self.image_base + self.image_size:
                        alloc_base = self.image_base
                        region_size = self.image_base + self.image_size - page
                        protect = 0x04
                    elif self._env_pages and 0 <= page < self._env_pages[0][1]:
                        alloc_base = 0
                        region_size = PAGE
        if self.is64:
            mbi[0:8] = page.to_bytes(8, "little")
            mbi[8:16] = alloc_base.to_bytes(8, "little")
            mbi[16:20] = protect.to_bytes(4, "little")
            mbi[24:32] = region_size.to_bytes(8, "little")
            mbi[32:36] = state.to_bytes(4, "little")
            mbi[36:40] = protect.to_bytes(4, "little")
            mbi[40:44] = mtype.to_bytes(4, "little")
        else:
            mbi[0:4] = page.to_bytes(4, "little")
            mbi[4:8] = alloc_base.to_bytes(4, "little")
            mbi[8:12] = protect.to_bytes(4, "little")
            mbi[12:16] = region_size.to_bytes(4, "little")
            mbi[16:20] = state.to_bytes(4, "little")
            mbi[20:24] = protect.to_bytes(4, "little")
            mbi[24:28] = mtype.to_bytes(4, "little")
        self._write(info, bytes(mbi[: min(size, length)]))
        return min(size, length)

    def _write_u32(self, address: int, value: int) -> None:
        self._write(address, (int(value) & 0xFFFFFFFF).to_bytes(4, "little"))

    def api_HeapCreate(self, a):
        self._event("memory", "HeapCreate", f"size=0x{a[2]:x}")
        return 0x500000

    def api_GetProcessHeap(self, a):
        return self._fake_heap

    def api_HeapAlloc(self, a):
        base = self._alloc(a[2])
        self._event("memory", "HeapAlloc", f"size=0x{a[2]:x}", addr=base, size=a[2])
        return base

    def api_HeapFree(self, a):
        return 1

    def api_LocalAlloc(self, a):
        base = self._alloc(a[1])
        self._event("memory", "LocalAlloc", f"size=0x{a[1]:x}", addr=base, size=a[1])
        return base

    def api_GlobalAlloc(self, a):
        base = self._alloc(a[1])
        self._event("memory", "GlobalAlloc", f"size=0x{a[1]:x}", addr=base, size=a[1])
        return base

    def api_LocalFree(self, a):
        return 0

    def api_GlobalFree(self, a):
        return 0

    def api_RtlMoveMemory(self, a):
        self._copy_mem(a[0], a[1], a[2])
        return 0

    def api_memcpy(self, a):
        return a[0] if self._copy_mem(a[0], a[1], a[2]) else 0

    def api_memcpy_s(self, a):
        # errno_t memcpy_s(void *dest, size_t sizeInBytes, const void *src, size_t count)
        dest, size, src, count = a[0], int(a[1] or 0), a[2], int(a[3] or 0)
        if count == 0 and dest:
            return 0
        if count > size or not dest or not src or count > 4 * 1024 * 1024:
            if dest and size:
                self._write(dest, bytes(min(size, 1 << 20)))
            return 22
        if self._copy_mem(dest, src, count):
            return 0
        if size:
            self._write(dest, bytes(min(size, 1 << 20)))
        return 22

    def api__o_memcpy_s(self, a):
        return self.api_memcpy_s(a)

    def api_memset(self, a):
        size = min(int(a[2] or 0), 4 * 1024 * 1024)
        if size <= 0:
            return a[0]
        byte = bytes([a[1] & 0xFF])
        offset = 0
        while offset < size:
            chunk = min(65536, size - offset)
            if not self._write(a[0] + offset, byte * chunk):
                break
            offset += chunk
        return a[0]

    def api_FlushInstructionCache(self, a):
        return 1

    # ---- 模块 / 导出 ----
    def api_LoadLibraryA(self, a):
        name = self._read_cstr(a[0]) if a[0] else ""
        self._event("module", "LoadLibraryA", name, module=name)
        if not name:
            self._last_error = 126
            return 0
        return self._module_handle(name, True)

    def api_LoadLibraryW(self, a):
        name = self._read_wstr(a[0]) if a[0] else ""
        self._event("module", "LoadLibraryW", name, module=name)
        if not name:
            self._last_error = 126
            return 0
        return self._module_handle(name, True)

    def api_LoadLibraryExA(self, a):
        name = self._read_cstr(a[0]) if a[0] else ""
        self._event("module", "LoadLibraryExA", name, module=name)
        if not name:
            self._last_error = 126
            return 0
        return self._module_handle(name, True)

    def api_GetModuleHandleA(self, a):
        name = self._read_cstr(a[0]) if a[0] else ""
        if not name:
            return self.image_base
        self._event("module", "GetModuleHandleA", name, module=name)
        return self._module_handle(name)

    def api_GetModuleHandleW(self, a):
        name = self._read_wstr(a[0]) if a[0] else ""
        if not name:
            return self.image_base
        self._event("module", "GetModuleHandleW", name, module=name)
        return self._module_handle(name)

    def _is_valid_module_handle(self, hmod: int) -> bool:
        if not hmod or hmod == self.image_base:
            return True
        if hmod in getattr(self, "_module_handle_names", {}) or hmod in getattr(self, "_module_bases", set()):
            return True
        for base, size in getattr(self, "_fake_module_ranges", []) or []:
            if base <= hmod < base + size:
                return True
        return False

    def api_GetModuleFileNameA(self, a):
        hmod = int(a[0] or 0)
        if not self._is_valid_module_handle(hmod):
            self._last_error = 126  # ERROR_MOD_NOT_FOUND
            return 0
        buf = int(a[1] or 0)
        size = int(a[2] or 0)
        if not buf or size <= 0:
            self._last_error = 122
            return 0
        if hmod and hmod != self.image_base:
            self._module_bases.add(hmod)
        path = f"C:\\dreamav\\{self.name}"
        self._write_cstr(buf, path, size)
        return len(path)

    def api_GetModuleFileNameW(self, a):
        hmod = int(a[0] or 0)
        if not self._is_valid_module_handle(hmod):
            self._last_error = 126
            return 0
        buf = int(a[1] or 0)
        size = int(a[2] or 0)
        if not buf or size <= 0:
            self._last_error = 122
            return 0
        if hmod and hmod != self.image_base:
            self._module_bases.add(hmod)
        path = f"C:\\dreamav\\{self.name}"
        self._write_cstr(buf, path, size, wide=True)
        return len(path)

    def _own_export_map(self) -> dict[str, int]:
        exports = getattr(self, "_own_exports", None)
        if exports is None:
            exports = {}
            layout = self._parser_layout
            if layout is None and self._export_dir[0]:
                layout = {
                    "sections": self._sections,
                    "size_of_headers": self._size_of_headers,
                    "dirs": [self._export_dir] + [(0, 0)] * 15,
                }
            if layout is not None and layout.get("dirs", [(0, 0)])[0][0]:
                try:
                    exports = _parse_export_map(self.data, layout)
                except Exception:
                    exports = {}
            self._own_exports = exports
        return exports

    def _own_export(self, name: str) -> int:
        """本模块导出表查找（函数与数据导出都返回其虚拟地址；找不到返回 0）。"""
        exports = self._own_export_map()
        rva = exports.get(name, 0)
        if not rva or rva >= self.image_size:
            return 0
        return self.image_base + rva

    def _dll_export_rva_executable(self, rva: int) -> bool:
        """导出 RVA 是否落在可执行节区（跳过数据导出，避免把数据当代码调）。"""
        for sec in self._sections:
            if not (int(sec.get("chars", 0)) & 0x20000000):
                continue
            lo = int(sec.get("va", 0))
            hi = lo + max(int(sec.get("vsize", 0)), int(sec.get("raw_size", 0)))
            if lo <= rva < hi:
                return True
        return False

    def _build_dll_export_queue(self) -> list[tuple[str, int]]:
        """构造 DLL 导出入口探测队列。

        真实 Windows 主机可能按导出名调用加载器/安装器/服务/插件入口，而不是只跑
        DllMain。对无强行为的 DLL 优先尝试已知入口名，再对小导出表做有限探测；
        每个导出独立执行并设局部预算，避免某个导出死循环吃掉整个样本预算。
        """
        if self._dll_export_queue_built:
            return self._dll_export_queue
        self._dll_export_queue_built = True
        if not (int(self.pe.FILE_HEADER.Characteristics) & 0x2000):
            return self._dll_export_queue
        exports = self._own_export_map()
        if not exports:
            return self._dll_export_queue
        items = [
            (name, int(rva))
            for name, rva in exports.items()
            if rva and int(rva) < self.image_size and self._dll_export_rva_executable(int(rva))
        ]
        if not items:
            return self._dll_export_queue
        lower = {name.lower(): name for name, _ in items}
        cand: list[str] = []

        def _add(name: str | None) -> None:
            if name and name not in cand:
                cand.append(name)

        exact_priority = (
            "rundll32", "crys", "dllregisterserver", "dllinstall", "systemregister",
            "service_main", "servicemain", "svcmain", "service_mainw", "servicemainw",
            "entrypoint", "entry", "start", "startw", "startl", "wmain", "main",
            "dllgetclassobject", "dlltest", "installhook", "loaddll", "loadimagefunc",
            "servermain", "createpluginserver", "edtstartconfig", "initialize", "init",
            "install", "load", "run", "execute", "process1", "process2", "process3",
            "process4", "engineproc", "pwinit", "connect", "decrypt", "encrypt",
        )
        for pname in exact_priority:
            _add(lower.get(pname))
        substring_priority = (
            "service_main", "servicemain", "svcmain", "installhook", "loaddll",
            "entrypoint", "servermain", "createpluginserver", "startconfig",
        )
        for name, _ in items:
            low = name.lower()
            if any(k in low for k in substring_priority):
                _add(name)

        strong_types = {
            "file", "process", "registry", "service", "network", "download",
            "injection", "clipboard", "crypto", "antidebug", "sleep", "string",
        }
        has_strong = any(e.get("type") in strong_types for e in self._events)
        if not cand and len(items) <= 8 and self._api_calls <= 300 and not has_strong:
            skip_words = (
                "uninstall", "unregister", "canunload", "unload", "free",
                "destroy", "release", "close", "stop", "cancel",
            )
            for name, _ in items:
                low = name.lower()
                if low.startswith("??") or low.startswith("?") or low.startswith("_z"):
                    continue
                if any(word in low for word in skip_words):
                    continue
                _add(name)
                if len(cand) >= 4:
                    break
        if not cand:
            return self._dll_export_queue
        # 多导出 DLL：优先前几个高价值入口；极小导出表可多试一个任意入口。
        max_attempts = 5 if len(items) <= 32 else 3
        self._dll_export_queue = [(name, int(exports[name])) for name in cand[:max_attempts]]
        return self._dll_export_queue

    def _start_next_dll_export(self) -> bool:
        """启动队列中的下一个 DLL 导出入口；队列耗尽返回 False。"""
        queue = self._build_dll_export_queue()
        if not queue:
            self._dll_export_active = False
            self._dll_export_fallback_done = True
            return False
        uc = self._uc
        if uc is None:
            return False
        while queue:
            chosen, rva = queue.pop(0)
            if chosen in self._dll_export_used_names:
                continue
            if not rva or rva >= self.image_size:
                continue
            low = chosen.lower()
            self._dll_export_used_names.append(chosen)
            self._dll_export_current = chosen
            self._dll_export_active = True
            self._dll_export_start_insns = self._insns
            self._dll_export_start_api = self._api_calls
            cmd = f"C:\\dreamav\\{self.name},{chosen}"
            cmd_ptr = self._scratch_ptr("dll_export_cmd", max(512, len(cmd) * 2 + 16))
            try:
                self._write_raw(uc, cmd_ptr, cmd.encode("mbcs", "ignore")[:500] + b"\x00")
            except Exception:
                self._write_raw(uc, cmd_ptr, cmd.encode("latin1", "ignore")[:500] + b"\x00")
            ptr = 8 if self.is64 else 4
            if low in ("dllregisterserver", "dllunregisterserver"):
                args = []
            elif low == "dllinstall":
                args = [1, 0]
            elif low == "dllgetclassobject":
                g = self._scratch_ptr("dll_export_guid", 0x40)
                self._write_raw(uc, g, b"\x00" * 0x40)
                args = [g, g + 16, g + 32]
            elif ("servicemain" in low or low == "svcmain"):
                ap = self._scratch_ptr("dll_export_argv", 0x20)
                self._write_raw(uc, ap, cmd_ptr.to_bytes(ptr, "little") + b"\x00" * ptr)
                args = [1, ap]
            else:
                args = [0, self.image_base, cmd_ptr, 1]
            target = self.image_base + rva
            top = self._stack_base + STACK_SIZE - 0x100
            try:
                if self.is64:
                    sp = top - max(0x28, 0x20 + ptr)
                    sp &= ~0xF
                    self._write_raw(uc, sp, self._sentinel.to_bytes(8, "little"))
                    self._write_raw(uc, sp + 8, b"\x00" * 0x38)
                    for reg in (
                        UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
                        UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP,
                        UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
                        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
                    ):
                        uc.reg_write(reg, 0)
                    regs = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)
                    vals = (list(args) + [0, 0, 0, 0])[:4]
                    for reg, value in zip(regs, vals):
                        uc.reg_write(reg, int(value) & 0xFFFFFFFFFFFFFFFF)
                    uc.reg_write(UC_X86_REG_RSP, sp)
                    uc.reg_write(UC_X86_REG_RIP, target)
                else:
                    sp = top - 4 * (len(args) + 1)
                    for index, value in enumerate(args):
                        self._write_raw(uc, sp + 4 * (index + 1), (int(value) & 0xFFFFFFFF).to_bytes(4, "little"))
                    self._write_raw(uc, sp, self._sentinel.to_bytes(4, "little"))
                    self._write_raw(uc, sp + 4 * (len(args) + 1), b"\x00" * 32)
                    for reg in (
                        UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
                        UC_X86_REG_ESI, UC_X86_REG_EDI,
                    ):
                        uc.reg_write(reg, 0)
                    uc.reg_write(UC_X86_REG_ESP, sp)
                    uc.reg_write(UC_X86_REG_EBP, sp)
                    uc.reg_write(UC_X86_REG_EIP, target)
            except Exception:
                continue
            self._notes.append(
                f"DLL 导出入口模拟：调用导出 {chosen}（模拟主机按名调用；"
                f"已尝试 {len(self._dll_export_used_names)} 个导出）"
            )
            return True
        self._dll_export_active = False
        self._dll_export_fallback_done = True
        return False

    def _try_dll_export_fallback(self) -> bool:
        """DLL 的 DllMain 无行为返回后，按导出入口继续做指令级模拟。"""
        if self._dll_export_fallback_done:
            return False
        return self._start_next_dll_export()

    def api_GetProcAddress(self, a):
        name = f"ordinal_{a[1]}" if a[1] and a[1] <= 0xFFFF else self._read_cstr(a[1])
        mod = self._module_handle_names.get(a[0], "")
        # 按序号解析时保留所属模块前缀：否则所有模块的 ordinal_N 都变成同一个
        # 无模块名键，msvbvm60 的完整序号表会把 SHLWAPI/MFC 等其它模块的同序号
        # 导出误判成 VB6 运行时 helper（会按 VB helper 语义改写调用栈/输出参数）。
        if mod and name.startswith("ordinal_"):
            name = f"{mod}!{name}"
        if not a[0]:
            self._event("resolve", "GetProcAddress", f"{name}（无效模块句柄）", api_name=name, module=mod)
            return 0
        exports = self._module_exports.get(a[0])
        is_ordinal = name.startswith("ordinal_") or "!ordinal_" in name
        if exports is not None and a[0] not in self._module_any_exports and not is_ordinal:
            real_exports = getattr(self, "_fake_kernel32_real_exports", None)
            if (
                a[0] == self._fake_kernel32_base
                and real_exports
                and mod != "kernelbase.dll"
                and name not in real_exports
            ):
                self._event("resolve", "GetProcAddress", f"{name}（模块无此导出）", api_name=name, module=mod)
                return 0
            if name not in exports:
                self._event("resolve", "GetProcAddress", f"{name}（模块无此导出）", api_name=name, module=mod)
                return 0
        if a[0] == self.image_base and name:
            # 解析本模块导出：函数/数据导出给真实地址；不存在则如实返回 0
            # （DLL 常用它探测可选导出，拿到假桩地址再去读内容会踩到 0xC3 垃圾）。
            own = self._own_export(name)
            if own:
                self._event("resolve", "GetProcAddress", name, api_name=name, module=mod)
                return own
            self._event("resolve", "GetProcAddress", f"{name}（本模块无此导出）", api_name=name, module=mod)
            return 0
        if name in DATA_IMPORT_SYMBOLS:
            # 导出变量（_acmdln/__argv/_environ…）：真实系统返回变量地址，不是函数入口。
            cell = self._data_import_value(name)
            if cell:
                self._event("resolve", "GetProcAddress", name, api_name=name, module=mod)
                return cell
        stub = self._stub_for(name)
        # 对假 kernel32 的解析返回模块内跳板（而不是 hook 页桩）：样本从函数地址
        # 向下翻页扫 MZ（Deborm 等）时能找到本模块的 MZ 头，和真实 Windows 一致。
        if self._fake_kernel32_base and a[0] == self._fake_kernel32_base:
            thunk = self._fake_kernel32_thunk(name)
            if thunk:
                stub = thunk
        self._event("resolve", "GetProcAddress", name, api_name=name, module=mod)
        return stub

    def api_FreeLibrary(self, a):
        return 1

    # ---- 时钟 / 反调试 ----
    def api_Sleep(self, a):
        ms = int(a[0]) & 0xFFFFFFFF
        self._virtual_ms += min(ms, 60_000)
        self._sync_kuser_clock()
        self._event("sleep", "Sleep", f"{ms}ms", ms=ms)
        self._flush_pending_thread(0, 1)
        return 0

    def api_SleepEx(self, a):
        ms = int(a[0]) & 0xFFFFFFFF
        self._virtual_ms += min(ms, 60_000)
        self._sync_kuser_clock()
        self._event("sleep", "SleepEx", f"{ms}ms", ms=ms)
        self._flush_pending_thread(0, 2)
        return 0  # WAIT_OBJECT_0（无 APC 触发）

    def api_GetTickCount(self, a):
        # 采样忙等循环会反复查 GetTickCount/Sleep 差值；虚拟时钟必须单调推进。
        self._virtual_ms += 25
        self._sync_kuser_clock()
        return self._virtual_ms & 0xFFFFFFFF

    def api_GetTickCount64(self, a):
        self._virtual_ms += 25
        self._sync_kuser_clock()
        return self._virtual_ms

    def api_QueryPerformanceCounter(self, a):
        self._virtual_ms += 25
        self._sync_kuser_clock()
        if a[0]:
            self._write(a[0], (self._virtual_ms * 1000).to_bytes(8, "little"))
        return 1

    def api_QueryPerformanceFrequency(self, a):
        if a[0]:
            self._write(a[0], (1_000_000).to_bytes(8, "little"))
        return 1

    def api_GetSystemTimeAsFileTime(self, a):
        # 单调前进的虚拟时钟：固定时间会让“等待时间差”轮询（反调试/延时）死循环。
        self._virtual_ms += 25
        self._sync_kuser_clock()
        if a[0]:
            ft = 133_400_000_000_000_000 + self._virtual_ms * 10_000
            self._write(a[0], ft.to_bytes(8, "little"))
        return 0

    def api_GetSystemTimePreciseAsFileTime(self, a):
        return self.api_GetSystemTimeAsFileTime(a)

    def api_IsDebuggerPresent(self, a):
        self._event("antidebug", "IsDebuggerPresent", "返回 0（模拟无调试器）")
        return 0

    def api_CheckRemoteDebuggerPresent(self, a):
        if a[1]:
            self._write_u32(a[1], 0)
        self._event("antidebug", "CheckRemoteDebuggerPresent", "返回 0（模拟无调试器）")
        return 1

    def api_OutputDebugStringA(self, a):
        text = self._read_cstr(a[0])
        self._event("antidebug", "OutputDebugStringA", text[:200])
        return 0

    def api_OutputDebugStringW(self, a):
        text = self._read_wstr(a[0])
        self._event("antidebug", "OutputDebugStringW", text[:200])
        return 0

    def api_GetLastError(self, a):
        return self._last_error

    def api_SetLastError(self, a):
        self._last_error = a[0]
        return 0

    def api_GetCurrentProcess(self, a):
        return -1 & ((1 << (64 if self.is64 else 32)) - 1)

    def api_GetCurrentProcessId(self, a):
        return 4242

    def api_GetCurrentThreadId(self, a):
        return 4243

    def api_GetSystemInfo(self, a):
        if not a[0]:
            return 0
        if self.is64:
            blob = bytearray(48)  # SYSTEM_INFO (x64)
            blob[0:2] = (9).to_bytes(2, "little")  # PROCESSOR_ARCHITECTURE_AMD64
            blob[4:8] = (0x1000).to_bytes(4, "little")
            blob[8:16] = (0x10000).to_bytes(8, "little")
            blob[16:24] = (0x7FFFFFFEFFFF).to_bytes(8, "little")
            blob[24:32] = (0xFFF).to_bytes(8, "little")
            blob[32:36] = (4).to_bytes(4, "little")
            blob[36:40] = (8664).to_bytes(4, "little")
            blob[40:44] = (0x10000).to_bytes(4, "little")
        else:
            blob = bytearray(36)  # SYSTEM_INFO (x86)
            blob[0:2] = (0).to_bytes(2, "little")
            blob[4:8] = (0x1000).to_bytes(4, "little")
            blob[8:12] = (0x10000).to_bytes(4, "little")
            blob[12:16] = (0x7FFEFFFF).to_bytes(4, "little")
            blob[16:20] = (0xFFF).to_bytes(4, "little")
            blob[20:24] = (4).to_bytes(4, "little")
            blob[24:28] = (586).to_bytes(4, "little")
            blob[28:32] = (0x10000).to_bytes(4, "little")
        self._write(a[0], bytes(blob))
        return 0

    def api_GetVersion(self, a):
        return 0x4A61000A  # Windows 10.0 build 19045

    def api_GetVersionExA(self, a):
        if a[0]:
            # 调用方可能传 OSVERSIONINFOA(148) 或 OSVERSIONINFOEXA(156) 大小；
            # 必须按调用方给出的 dwOSVersionInfoSize 截断写入，否则 8 字节越界
            # 会踩坏紧邻栈帧里的返回地址。
            size = self._read_u32(a[0]) or 148
            size = max(0, min(size, 156))
            if size >= 20:
                blob = bytearray(size)
                blob[0:4] = int(size).to_bytes(4, "little")
                blob[4:8] = (10).to_bytes(4, "little")
                blob[8:12] = (0).to_bytes(4, "little")
                blob[12:16] = (19045).to_bytes(4, "little")
                blob[16:20] = (2).to_bytes(4, "little")
                self._write(a[0], bytes(blob))
        return 1

    def api_GlobalMemoryStatus(self, a):
        if a[0]:
            blob = bytearray(32)
            blob[0:4] = (32).to_bytes(4, "little")
            blob[4:8] = (35).to_bytes(4, "little")
            for offset, value in (
                (8, 0x7FFFFFFF), (12, 0x3FFFFFFF),
                (16, 0xFFFFFFFF), (20, 0x7FFFFFFF),
                (24, 0x7FFFFFFF), (28, 0x7FFFFFFF),
            ):
                blob[offset : offset + 4] = value.to_bytes(4, "little")
            self._write(a[0], bytes(blob))
        return 1

    def api_GlobalMemoryStatusEx(self, a):
        if a[0]:
            blob = bytearray(64)
            blob[0:4] = (64).to_bytes(4, "little")
            blob[4:8] = (35).to_bytes(4, "little")
            for offset, value in ((8, 8 << 30), (16, 4 << 30), (24, 16 << 30), (32, 8 << 30), (40, 8 << 30)):
                blob[offset : offset + 8] = value.to_bytes(8, "little")
            self._write(a[0], bytes(blob))
        return 1

    # ---- 字符串 / 环境 ----
    def api_GetTempPathA(self, a):
        text = "C:\\Users\\analyst\\AppData\\Local\\Temp\\"
        self._write_cstr(a[1], text, a[0] or 260)
        return len(text)

    def api_GetTempPathW(self, a):
        text = "C:\\Users\\analyst\\AppData\\Local\\Temp\\"
        self._write_cstr(a[1], text, a[0] or 260, wide=True)
        return len(text)

    def api_GetSystemDirectoryA(self, a):
        # UINT GetSystemDirectoryA(LPSTR lpBuffer, UINT uSize)：缓冲区是第 1 参，
        # 之前误当成 GetTempPath 的 (size, buf) 布局，写到了低地址导致路径为空，
        # 样本用 sprintf("%s\\...") 拼出的 WinExec/路径全被丢失。
        text = "C:\\Windows\\System32"
        if a[0]:
            self._write_cstr(a[0], text, int(a[1] or 260))
        return len(text)

    def api_GetWindowsDirectoryA(self, a):
        # UINT GetWindowsDirectoryA(LPSTR lpBuffer, UINT uSize)
        text = "C:\\Windows"
        if a[0]:
            self._write_cstr(a[0], text, int(a[1] or 260))
        return len(text)

    @staticmethod
    def _fake_env_map():
        user = "C:\\Users\\analyst"
        return {
            "systemroot": "C:\\Windows",
            "windir": "C:\\Windows",
            "systemdrive": "C:",
            "programfiles": "C:\\Program Files",
            "programfiles(x86)": "C:\\Program Files (x86)",
            "programw6432": "C:\\Program Files",
            "programdata": "C:\\ProgramData",
            "allusersprofile": "C:\\ProgramData",
            "commonprogramfiles": "C:\\Program Files\\Common Files",
            "commonprogramfiles(x86)": "C:\\Program Files (x86)\\Common Files",
            "public": "C:\\Users\\Public",
            "userprofile": user,
            "homedrive": "C:",
            "homepath": "\\Users\\analyst",
            "appdata": user + "\\AppData\\Roaming",
            "localappdata": user + "\\AppData\\Local",
            "temp": user + "\\AppData\\Local\\Temp",
            "tmp": user + "\\AppData\\Local\\Temp",
            "username": "analyst",
            "userdomain": "ANALYST-PC",
            "computername": "ANALYST-PC",
            "os": "Windows_NT",
            "processor_architecture": "x86",
            "processor_identifier": "Intel64 Family 6 Model 158 Stepping 10, GenuineIntel",
            "number_of_processors": "4",
            "path": "C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\Wbem",
            "comspec": "C:\\Windows\\System32\\cmd.exe",
            "pathext": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH",
            "sessionname": "Console",
        }

    def _env_lookup(self, name):
        key = (name or "").strip().lower()
        if key.startswith("%") and key.endswith("%") and len(key) > 2:
            key = key[1:-1]
        return self._fake_env_map().get(key)

    def api__putenv(self, a):
        return 0

    def api__wgetenv(self, a):
        name = self._read_wstr(a[0]) if a[0] else ""
        value = self._env_lookup(name)
        if not value:
            return 0
        raw = (value + "\x00").encode("utf-16le", "replace")
        buf = self._alloc(len(raw) + 16)
        if not buf:
            return 0
        self._write(buf, raw)
        return buf

    def _get_env_impl(self, a, wide: bool):
        name = self._read_wstr(a[0]) if wide else self._read_cstr(a[0])
        value = self._env_lookup(name)
        buf, size = int(a[1] or 0), int(a[2] or 0)
        self._event("environment", "GetEnvironmentVariableW" if wide else "GetEnvironmentVariableA", name, value=value or "")
        if not value:
            return 0
        need = len(value) + 1
        if not buf or size < need:
            return need
        self._write_cstr(buf, value, size, wide=wide)
        return len(value)

    def api_GetEnvironmentVariableA(self, a):
        return self._get_env_impl(a, False)

    def _expand_env_impl(self, a, wide: bool):
        src = self._read_wstr(a[0]) if wide else self._read_cstr(a[0])
        out = []
        i = 0
        while i < len(src):
            ch = src[i]
            if ch == "%":
                j = src.find("%", i + 1)
                if j > i + 1:
                    key = src[i + 1 : j]
                    val = self._env_lookup(key)
                    if val is not None:
                        out.append(val)
                        i = j + 1
                        continue
            out.append(ch)
            i += 1
        result = "".join(out)
        self._event("environment", "ExpandEnvironmentStringsW" if wide else "ExpandEnvironmentStringsA", result, value=result)
        buf, size = int(a[1] or 0), int(a[2] or 0)
        need = len(result) + 1
        if buf and size:
            self._write_cstr(buf, result, size, wide=wide)
        return need if not buf else min(need, size) if size < need else need

    def api_ExpandEnvironmentStringsA(self, a):
        return self._expand_env_impl(a, False)

    def api_ExpandEnvironmentStringsW(self, a):
        return self._expand_env_impl(a, True)

    def api_GetEnvironmentStringsA(self, a):
        ptr = self._scratch_ptr("enva", 0x1000)
        if ptr:
            blob = "\x00".join(f"{k.upper()}={v}" for k, v in self._fake_env_map().items()) + "\x00\x00"
            self._write(ptr, blob.encode("latin-1", "replace"))
        return ptr

    def api_FreeEnvironmentStringsA(self, a):
        return 1

    # ---- 激活上下文 / GDI+ / 路径：缺失时不少 MSVC/InstallShield 程序会抛
    # C++ 异常或直接退出，补成最小可用语义让逻辑继续走。 ----
    def api_CreateActCtxA(self, a):
        return self._create_actctx(a, wide=False)

    def api_CreateActCtxW(self, a):
        return self._create_actctx(a, wide=True)

    def _create_actctx(self, a, wide: bool):
        path = ""
        if a[0]:
            try:
                raw = self._read(int(a[0]), 0x40) or b""
                # ACTCTX 结构偏移：cbSize(0), dwFlags(4), lpSource(8)
                if len(raw) >= 12:
                    src_ptr = int.from_bytes(raw[8:12] if not self.is64 else raw[8:16], "little")
                    if src_ptr:
                        path = self._read_wstr(src_ptr) if wide else self._read_cstr(src_ptr)
            except Exception:
                path = ""
        self._event("module", "CreateActCtxW" if wide else "CreateActCtxA", path or "activation-context", action="create_actctx", path=path)
        self._actctx_next = getattr(self, "_actctx_next", 0x1000) + 1
        return self._actctx_next

    def api_ActivateActCtx(self, a):
        if a[1]:
            self._write_u32(a[1], 0x1001)
        return 1

    def api_DeactivateActCtx(self, a):
        return 1

    def api_ReleaseActCtx(self, a):
        return 0

    def api_AddRefActCtx(self, a):
        return 0

    def api_GdiplusStartup(self, a):
        if a[0]:
            self._write(a[0], int(0x2001).to_bytes(8 if self.is64 else 4, "little"))
        if a[2]:
            try:
                self._write(a[2], bytes(16 if self.is64 else 8))
            except Exception:
                pass
        return 0

    def api_GdiplusShutdown(self, a):
        return 0

    def api_PathFindExtensionA(self, a):
        ptr = int(a[0]) & ((1 << (64 if self.is64 else 32)) - 1)
        try:
            raw = self._read(ptr, 1024) or b""
        except Exception:
            raw = b""
        if not raw:
            return ptr
        end = raw.find(b"\x00")
        if end < 0:
            end = len(raw)
        dot = raw.rfind(b".", 0, end)
        slash = raw.rfind(b"\\", 0, end)
        slash2 = raw.rfind(b"/", 0, end)
        if dot < 0 or dot < max(slash, slash2):
            dot = end
        return ptr + dot

    def api_PathFindExtensionW(self, a):
        ptr = int(a[0]) & ((1 << (64 if self.is64 else 32)) - 1)
        try:
            text = self._read_wstr(ptr, 1024)
        except Exception:
            text = ""
        if not text:
            return ptr
        dot = text.rfind(".")
        sep = max(text.rfind("\\"), text.rfind("/"))
        if dot < 0 or dot < sep:
            return ptr + len(text) * 2
        return ptr + len(text[:dot].encode("utf-16-le", "ignore"))

    def api_GetCommandLineA(self, a):
        return self._cmdline_ptr(False)

    def api_GetCommandLineW(self, a):
        return self._cmdline_ptr(True)

    def _cmdline_ptr(self, wide: bool) -> int:
        attr = "_cmdline_w" if wide else "_cmdline_a"
        cached = getattr(self, attr, None)
        if cached:
            return cached
        # 留一页前置可读垫区：CRT/壳解析命令行时常会读取字符串起始位置之前
        # 的 1~2 个字节判断引号/分隔符（如 cmp word [eax-2], '"'）。
        base = self._alloc(0x2000)
        if not base:
            return 0
        ptr = base + 0x1000
        text = f'"C:\\dreamav\\{self.name}"'
        self._write_cstr(ptr, text, 512, wide=wide)
        setattr(self, attr, ptr)
        self._string_pages.append(base)
        return ptr

    def api_lstrlenA(self, a):
        return len(self._read_cstr(a[0]))

    def api_GetComputerNameA(self, a):
        text = "DESKTOP-9F3K2A9"
        self._write_cstr(a[0], text, a[1] or 260)
        return 1

    def api_GetUserNameA(self, a):
        text = "analyst"
        self._write_cstr(a[0], text, a[1] or 260)
        return 1

    # ---- 文件 ----
    def api_CreateFileA(self, a):
        path = self._read_cstr(a[0])
        return self._create_file(path, "CreateFileA", int(a[4] or 0))

    def api_CreateFileW(self, a):
        path = self._read_wstr(a[0])
        return self._create_file(path, "CreateFileW", int(a[4] or 0))

    def _dos_device_path_exists(self, path: str) -> bool:
        """判断 Windows 设备路径（\\\\.\\...）在本模拟环境是否存在。

        仅对设备命名空间做平台语义建模：标准 DOS 设备、磁盘/卷、管道/邮件槽、
        以及 \\\\?\\ 文件系统前缀视为存在；其余未知设备（如调试器/虚拟机监控
        驱动探针）按真实无驱动系统返回不存在，避免把设备探测误判为成功。
        """
        p = path.replace("/", "\\")
        if not p.startswith("\\\\.\\"):
            return True
        body = p[4:]
        up = body.upper()
        if not up:
            return False
        if up.startswith(("PIPE\\", "MAILSLOT\\", "GLOBALROOT\\")):
            return True
        base = up.split("\\", 1)[0]
        if len(base) == 2 and base[0].isalpha() and base[1] == ":":
            return True
        if base in ("CON", "PRN", "AUX", "NUL", "CLOCK$"):
            return True
        if len(base) == 4 and base[:3] in ("COM", "LPT") and base[3].isdigit():
            return True
        if base.startswith("PHYSICALDRIVE") and base[13:].isdigit():
            return True
        if up.startswith(("HARDDISKVOLUME", "CSVFS_", "VOLUME{", "SCSI", "IDE", "USBSTOR")):
            return True
        return False

    def _host_system_dll(self, path: str) -> bytes:
        """按 Windows/WOW64 目录语义，为只读打开的系统 DLL 提供本机镜像字节。

        真实 Windows 中 System32/SysWOW64 下的 ntdll/kernel32 等 DLL 始终存在，
        样本常通过读取磁盘 ntdll 做导出/系统调用解析；此前的 empty VFS 句柄会让
        这类样本读到 0 字节并提前退出。仅在虚拟文件系统未命中且只读打开时使用，
        不会写入或修改任何真实系统文件。
        """
        p = path.replace("/", "\\").lower()
        parts = p.split("\\")
        if len(parts) != 4 or parts[0] != "c:" or parts[1] != "windows":
            return b""
        if parts[2] not in ("system32", "syswow64") or not parts[3].endswith(".dll"):
            return b""
        base = parts[3]
        if not base or ".." in base or ":" in base:
            return b""
        host_sub = "System32" if (parts[2] == "system32" and self.is64) else "SysWOW64"
        root = os.environ.get("SystemRoot") or r"C:\Windows"
        if parts[2] == "syswow64":
            host_sub = "SysWOW64"
        cand = os.path.join(root, host_sub, base)
        if not os.path.isfile(cand) and host_sub == "SysWOW64":
            cand = os.path.join(root, "System32", base)
        if not os.path.isfile(cand):
            return b""
        key = os.path.normcase(cand)
        cached = _HOST_SYSTEM_DLL_CACHE.get(key)
        if cached is not None:
            return cached
        try:
            if os.path.getsize(cand) > 8 * 1024 * 1024:
                return b""
            with open(cand, "rb") as fh:
                data = fh.read()
        except OSError:
            return b""
        if len(_HOST_SYSTEM_DLL_CACHE) < 32:
            _HOST_SYSTEM_DLL_CACHE[key] = data
        return data

    def _virtual_file_exists(self, path: str) -> bool:
        key = path.replace("/", "\\").lower()
        if key in self._virtual_files:
            return True
        if key.rsplit("\\", 1)[-1] == (self.name or "").lower():
            return True
        if self._is_known_dir(path):
            return True
        return bool(self._host_system_dll(path))

    def _create_file(self, path: str, api: str, disposition: int = 0) -> int:
        invalid = 0xFFFFFFFF if not self.is64 else 0xFFFFFFFFFFFFFFFF
        if not path:
            return invalid
        # Windows 设备命名空间：未知的 \\.\ 设备（调试器/虚拟化驱动探针等）在真实
        # 系统上不存在，CreateFile 必须失败；旧实现统一返回有效句柄会让样本误判
        # “调试器/监控驱动存在”而提前退出，或误判环境异常。
        if not self._dos_device_path_exists(path):
            self._last_error = 2  # ERROR_FILE_NOT_FOUND
            self._event("file", api, f"打开设备 {path}（设备不存在）", action="open", path=path)
            return invalid
        base = path.replace("/", "\\").rsplit("\\", 1)[-1].lower()
        initial = b""
        vkey = path.replace("/", "\\").lower()
        stored = self._virtual_files.get(vkey)
        if stored and disposition in (0, 3, 4):
            initial = stored
        # 样本打开自身（GetModuleFileNameA → CreateFileA）时提供真实镜像字节，
        # 这样自复制/自解密/读取自身配置的 ReadFile/GetFileSize 才有意义。
        self_is_target = bool(base and base == (self.name or "").lower())
        if not initial and self_is_target and disposition in (0, 3, 4):
            initial = self.data
        if not initial and disposition in (0, 3, 4):
            initial = self._host_system_dll(path)
        # 非设备路径：保留“打开虚拟空文件”的旧语义。大量加壳/投放样本会先探测
        # 自身配置/运行目录文件（desktop.ini、*.scf 等）再继续解密与执行；干净
        # 系统里未必存在同名文件，但对空内容的读取行为本身是样本载荷链路的一部分，
        # 不能因宿主路径不存在就提前截断后续 API/内存行为。
        if disposition in (1, 2, 4):
            self._virtual_files.setdefault(vkey, b"")
        handle = self._file_handle(path, initial)
        self._event("file", api, f"打开 {path}", action="open", path=path)
        return handle

    def api_WriteFile(self, a):
        handle, buf, count, written = a[0], a[1], a[2], a[3]
        data = self._read(buf, min(count, self.budget.max_file_bytes)) or b""
        self._record_file_write(handle, data, "WriteFile")
        if data and int(handle or 0) in (0x0B, 0x0C, 0x0D, 0, 1, 2):
            # 标准输出/错误句柄的 WriteFile 是控制台输出语义（与 WriteConsole
            # 同样属于可观察业务输出），不是落盘文件写入；每个标准句柄只登记
            # 一次控制台事件，供循环归因区分“带输出的锁/错误码轮询”与空转刷屏。
            seen = getattr(self, "_stdio_write_seen", None)
            if seen is None:
                seen = set()
                self._stdio_write_seen = seen
            if handle not in seen:
                seen.add(handle)
                self._event("console", "WriteFile", f"标准输出 {len(data)} 字节")
        if written:
            self._write_u32(written, len(data))
        return 1

    def api_ReadFile(self, a):
        handle, buf, count, read_ptr = a[0], a[1], a[2], a[3]
        info = self._file_handles.get(handle)
        read = 0
        if info is not None and buf and count:
            data = bytes(info.get("buffer") or b"")
            pos = int(info.get("pos") or 0)
            chunk = data[pos : pos + min(int(count), self.budget.max_file_bytes)]
            if chunk:
                self._write(buf, chunk)
                read = len(chunk)
                info["pos"] = pos + read
        if read_ptr:
            self._write_u32(read_ptr, read)
        self._event("file", "ReadFile", f"读取 {(info or {}).get('name','handle')}（{read}B）", action="read", path=(info or {}).get("name", ""))
        return 1

    def api_FlushFileBuffers(self, a):
        return 1

    def api_SetEndOfFile(self, a):
        info = self._file_handles.get(a[0])
        if info is not None:
            pos = max(0, int(info.get("pos") or 0))
            buf = bytes(info.get("buffer") or b"")[:pos]
            info["buffer"] = buf
            info["size"] = len(buf)
        return 1

    def api_CloseHandle(self, a):
        handle = a[0]
        if handle in self._file_handles:
            self._file_handles.pop(handle, None)
            self._open_handles.discard(handle)
            return 1
        if handle in self._open_handles:
            self._open_handles.discard(handle)
            return 1
        # VMProtect 3.x 反调试：CloseHandle(0xDEADC0DE) 在真实系统必须失败；
        # 若对任意句柄都返回成功，壳会误判“有调试器”。其它未跟踪句柄保留
        # 旧语义（成功），避免把 GetStdHandle/GetCurrentProcess 等伪句柄误杀。
        if handle == 0xDEADC0DE:
            self._last_error = 6  # ERROR_INVALID_HANDLE
            return 0
        return 1

    def api_GetFileSize(self, a):
        info = self._file_handles.get(a[0]) or {}
        size = int(info.get("size") or 0)
        buf = info.get("buffer") or b""
        if len(buf) > size:
            size = len(buf)
        if a[1]:
            self._write_u32(a[1], (size >> 32) & 0xFFFFFFFF)
        return size & 0xFFFFFFFF

    def api_GetFileSizeEx(self, a):
        info = self._file_handles.get(a[0]) or {}
        size = max(int(info.get("size") or 0), len(info.get("buffer") or b""))
        if a[1]:
            self._write(a[1], int(size).to_bytes(8, "little"))
        return 1

    def api_SetFilePointer(self, a):
        info = self._file_handles.get(a[0])
        if info is None:
            return 0xFFFFFFFF
        dist = int(a[1]) & 0xFFFFFFFF
        if dist & 0x80000000:
            dist -= 0x100000000
        method = int(a[3] or 0)
        cur = int(info.get("pos") or 0)
        size = max(int(info.get("size") or 0), len(info.get("buffer") or b""))
        if method == 1:
            pos = cur + dist
        elif method == 2:
            pos = size + dist
        else:
            pos = dist
        info["pos"] = max(0, pos)
        return info["pos"] & 0xFFFFFFFF

    def api_SetFilePointerEx(self, a):
        # BOOL SetFilePointerEx(HANDLE, LARGE_INTEGER liDistanceToMove,
        #                       PLARGE_INTEGER lpNewFilePointer, DWORD dwMoveMethod)
        # x64：4 个寄存器参数；x86：LARGE_INTEGER 按值占两个栈槽（由 X86_WIDE_ARGS 合并为 a[1]）。
        info = self._file_handles.get(a[0])
        if info is None:
            return 0
        dist = int(a[1])
        if dist & (1 << 63):
            dist -= 1 << 64
        method = int(a[3] or 0)
        cur = int(info.get("pos") or 0)
        size = max(int(info.get("size") or 0), len(info.get("buffer") or b""))
        pos = cur + dist if method == 1 else (size + dist if method == 2 else dist)
        info["pos"] = max(0, pos)
        if a[2]:
            self._write(a[2], int(info["pos"]).to_bytes(8, "little"))
        return 1

    def api_GetFileInformationByHandle(self, a):
        info = self._file_handles.get(a[0]) or {}
        size = max(int(info.get("size") or 0), len(info.get("buffer") or b""))
        if a[1]:
            blob = bytearray(52)
            blob[0:4] = (0x80).to_bytes(4, "little")
            blob[32:36] = ((size >> 32) & 0xFFFFFFFF).to_bytes(4, "little")
            blob[36:40] = (size & 0xFFFFFFFF).to_bytes(4, "little")
            blob[40:44] = (1).to_bytes(4, "little")
            self._write(a[1], bytes(blob))
        return 1

    def api_CreateDirectoryA(self, a):
        self._event("file", "CreateDirectoryA", self._read_cstr(a[0]), action="mkdir", path=self._read_cstr(a[0]))
        return 1

    def api_DeleteFileA(self, a):
        path = self._read_cstr(a[0])
        self._event("file", "DeleteFileA", path, action="delete", path=path)
        return 1

    def _copy_file_virtual(self, src: str, dst: str, api: str, move: bool = False) -> int:
        skey = src.replace("/", "\\").lower()
        dkey = dst.replace("/", "\\").lower()
        data = self._virtual_files.get(skey)
        if data is None:
            base = skey.rsplit("\\", 1)[-1]
            if base and base == (self.name or "").lower():
                data = self.data
        if data is None:
            for info in self._file_handles.values():
                if (info.get("name") or "").replace("/", "\\").lower() == skey:
                    data = bytes(info.get("buffer") or b"")
                    break
        if data is not None and dkey:
            self._virtual_files[dkey] = data
        if move and skey and dkey:
            self._virtual_files.pop(skey, None)
        self._event(
            "file",
            api,
            f"{src} -> {dst}",
            action="move" if move else "copy",
            src=src,
            dst=dst,
            size=len(data or b""),
            starts_mz=bool(data and data[:2] == b"MZ"),
            starts_pe=bool(data and data[:2] == b"MZ" and valid_pe_blob(data)),
        )
        return 1

    def api_MoveFileA(self, a):
        return self._copy_file_virtual(self._read_cstr(a[0]), self._read_cstr(a[1]), "MoveFileA", move=True)

    def api_MoveFileW(self, a):
        return self._copy_file_virtual(self._read_wstr(a[0]), self._read_wstr(a[1]), "MoveFileW", move=True)

    def api_MoveFileExA(self, a):
        return self._copy_file_virtual(self._read_cstr(a[0]), self._read_cstr(a[1]), "MoveFileExA", move=True)

    def api_MoveFileExW(self, a):
        return self._copy_file_virtual(self._read_wstr(a[0]), self._read_wstr(a[1]), "MoveFileExW", move=True)

    def api_CopyFileA(self, a):
        return self._copy_file_virtual(self._read_cstr(a[0]), self._read_cstr(a[1]), "CopyFileA")

    def api_CopyFileW(self, a):
        return self._copy_file_virtual(self._read_wstr(a[0]), self._read_wstr(a[1]), "CopyFileW")

    def api_DeleteFileA(self, a):
        path = self._read_cstr(a[0])
        self._virtual_files.pop(path.replace("/", "\\").lower(), None)
        self._event("file", "DeleteFileA", path, action="delete", path=path)
        return 1

    def api_DeleteFileW(self, a):
        path = self._read_wstr(a[0])
        self._virtual_files.pop(path.replace("/", "\\").lower(), None)
        self._event("file", "DeleteFileW", path, action="delete", path=path)
        return 1

    def _file_attributes_common(self, path: str, api: str) -> int:
        self._event("file", api, path, action="stat", path=path)
        key = path.replace("/", "\\").lower()
        if self._is_known_dir(path):
            return 0x10  # FILE_ATTRIBUTE_DIRECTORY
        if key in self._virtual_files or key.rsplit("\\", 1)[-1] == (self.name or "").lower():
            return 0x80  # FILE_ATTRIBUTE_NORMAL
        self._last_error = 2
        return 0xFFFFFFFF

    def api_GetFileAttributesA(self, a):
        return self._file_attributes_common(self._read_cstr(a[0]), "GetFileAttributesA")

    def api_GetFileAttributesW(self, a):
        return self._file_attributes_common(self._read_wstr(a[0]), "GetFileAttributesW")

    def api_SetFileAttributesA(self, a):
        path = self._read_cstr(a[0])
        attrs = int(a[1] or 0)
        self._event("file", "SetFileAttributesA", path, action="attributes", path=path, attrs=attrs)
        return 1

    def api_FindFirstFileA(self, a):
        path = self._read_cstr(a[0])
        self._event("file", "FindFirstFileA", path, action="enumerate", path=path)
        return 0xFFFFFFFF

    def api_FindNextFileA(self, a):
        self._last_error = 18  # ERROR_NO_MORE_FILES：枚举结束，避免调用方检查 LastError 死循环
        return 0

    def api_IsBadReadPtr(self, a):
        if not a[0]:
            return 1
        size = min(max(int(a[1] or 1), 1), 64)
        return 0 if self._read(a[0], size) is not None else 1

    def api_IsBadWritePtr(self, a):
        if not a[0]:
            return 1
        size = min(max(int(a[1] or 1), 1), 64)
        return 0 if self._read(a[0], size) is not None else 1

    def api_IsBadCodePtr(self, a):
        return 0 if a[0] and self._read(a[0], 1) is not None else 1

    def api_IsBadStringPtrA(self, a):
        return 0 if a[0] and self._read(a[0], 1) is not None else 1

    def api_IsBadStringPtrW(self, a):
        return 0 if a[0] and self._read(a[0], 2) is not None else 1

    def api_CreateFileMappingA(self, a):
        return self._create_file_mapping(self._read_cstr(a[5]) if a[5] else "", "CreateFileMappingA")

    def api_CreateFileMappingW(self, a):
        return self._create_file_mapping(self._read_wstr(a[5]) if a[5] else "", "CreateFileMappingW")

    def _create_file_mapping(self, name: str, api: str) -> int:
        handle = self._new_kernel_handle()
        self._file_mappings[handle] = name or ""
        detail = f"创建映射 {name}" if name else "创建匿名文件映射"
        self._event("file", api, detail, action="map", path=name or "")
        return handle

    def api_OpenFileMappingA(self, a):
        name = self._read_cstr(a[2]) if a[2] else ""
        handle = self._new_kernel_handle()
        self._file_mappings[handle] = name
        self._event("file", "OpenFileMappingA", name, action="map", path=name)
        return handle

    def api_MapViewOfFile(self, a):
        size = int(a[4]) if a[4] else 0x1000
        return self._alloc(min(max(size, 1), 1 << 20))

    def api_MapViewOfFileEx(self, a):
        size = int(a[4]) if a[4] else 0x1000
        return self._alloc(min(max(size, 1), 1 << 20), address=int(a[5] or 0))

    def api_UnmapViewOfFile(self, a):
        return 1

    def api_GetFileTime(self, a):
        for ptr in (a[1], a[2], a[3]):
            if ptr:
                self._write(ptr, b"\x00" * 8)
        return 1

    def api_SetFileTime(self, a):
        info = self._file_handles.get(a[0]) or {}
        self._event("file", "SetFileTime", info.get("name") or "handle", action="time")
        return 1

    def api_FileTimeToSystemTime(self, a):
        if a[1]:
            self._write(a[1], b"\x00" * 16)
        return 1

    def api_SystemTimeToFileTime(self, a):
        if a[1]:
            self._write(a[1], b"\x00" * 8)
        return 1

    # ---- 注册表 / 服务 / 持久化 ----
    _REG_ROOT_NAMES = {
        0x80000000: "HKEY_CLASSES_ROOT",
        0x80000001: "HKEY_CURRENT_USER",
        0x80000002: "HKEY_LOCAL_MACHINE",
        0x80000003: "HKEY_USERS",
        0x80000005: "HKEY_CURRENT_CONFIG",
    }

    @classmethod
    def _reg_root_name(cls, hkey: int) -> str:
        return cls._REG_ROOT_NAMES.get(int(hkey or 0) & 0xFFFFFFFF, "")

    @classmethod
    def _reg_full_key(cls, hkey: int, subkey: str) -> str:
        root = cls._reg_root_name(hkey)
        sub = (subkey or "").strip("\\")
        if root and sub:
            return f"{root}\\{sub}"
        return root or sub

    def api_RegOpenKeyExA(self, a):
        return self._reg_open(a[0], self._read_cstr(a[1]), "RegOpenKeyExA", a[4])

    def api_RegOpenKeyExW(self, a):
        return self._reg_open(a[0], self._read_wstr(a[1]), "RegOpenKeyExW", a[4])

    _REG_VM_MARKERS = (
        "vmware", "vmwarevm", "virtualbox", "vbox", "vmtools", "vmci", "vmhgfs",
        "\\vmmouse", "\\vmmemctl", "\\vmx86", "\\vmusr", "parallels", "prl_",
        "sandboxie", "sbiedll", "qemu", "\\wine", "wine64", "\\xen", "xenevtchn",
        "\\kvm", "microsoft\\virtual machine\\guest",
    )

    @classmethod
    def _is_vm_marker_registry(cls, full: str) -> bool:
        low = (full or "").lower().replace("/", "\\")
        return any(marker in low for marker in cls._REG_VM_MARKERS)

    _REG_KNOWN_KEYS = frozenset({
        "hkey_classes_root", "hkey_classes_root\\clsid", "hkey_classes_root\\typelib",
        "hkey_classes_root\\interface", "hkey_classes_root\\applications",
        "hkey_classes_root\\directory", "hkey_classes_root\\drive",
        "hkey_classes_root\\folder", "hkey_classes_root\\*", "hkey_classes_root\\*\\shell",
        "hkey_classes_root\\*\\shellex", "hkey_classes_root\\exefile",
        "hkey_classes_root\\exefile\\shell", "hkey_classes_root\\exefile\\shell\\open",
        "hkey_classes_root\\exefile\\shell\\open\\command", "hkey_classes_root\\txtfile",
        "hkey_classes_root\\batfile", "hkey_classes_root\\dllfile", "hkey_classes_root\\http",
        "hkey_classes_root\\https", "hkey_classes_root\\shell", "hkey_classes_root\\.exe",
        "hkey_classes_root\\.dll", "hkey_classes_root\\.txt", "hkey_classes_root\\.bat",
        "hkey_classes_root\\.cmd", "hkey_classes_root\\.lnk", "hkey_classes_root\\.scr",
        "hkey_local_machine", "hkey_local_machine\\software",
        "hkey_local_machine\\software\\microsoft",
        "hkey_local_machine\\software\\microsoft\\windows",
        "hkey_local_machine\\software\\microsoft\\windows\\currentversion",
        "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\run",
        "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\runonce",
        "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\explorer",
        "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\uninstall",
        "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\shell folders",
        "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\internet settings",
        "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\policies",
        "hkey_local_machine\\software\\microsoft\\windows nt",
        "hkey_local_machine\\software\\microsoft\\windows nt\\currentversion",
        "hkey_local_machine\\software\\microsoft\\windows nt\\currentversion\\winlogon",
        "hkey_local_machine\\software\\microsoft\\windows nt\\currentversion\\profilelist",
        "hkey_local_machine\\software\\microsoft\\windows nt\\currentversion\\image file execution options",
        "hkey_local_machine\\software\\microsoft\\windows defender",
        "hkey_local_machine\\software\\microsoft\\security center",
        "hkey_local_machine\\software\\microsoft\\cryptography",
        "hkey_local_machine\\software\\microsoft\\policies",
        "hkey_local_machine\\software\\microsoft\\policies\\microsoft",
        "hkey_local_machine\\software\\microsoft\\policies\\microsoft\\windows defender",
        "hkey_local_machine\\software\\wow6432node",
        "hkey_local_machine\\software\\wow6432node\\microsoft",
        "hkey_local_machine\\software\\wow6432node\\microsoft\\windows",
        "hkey_local_machine\\software\\wow6432node\\microsoft\\windows\\currentversion",
        "hkey_local_machine\\software\\wow6432node\\microsoft\\windows\\currentversion\\run",
        "hkey_local_machine\\software\\wow6432node\\microsoft\\windows\\currentversion\\uninstall",
        "hkey_local_machine\\system", "hkey_local_machine\\system\\currentcontrolset",
        "hkey_local_machine\\system\\currentcontrolset\\services",
        "hkey_local_machine\\system\\currentcontrolset\\control",
        "hkey_local_machine\\system\\currentcontrolset\\control\\session manager",
        "hkey_local_machine\\system\\currentcontrolset\\control\\session manager\\environment",
        "hkey_local_machine\\system\\currentcontrolset\\services\\winlogon",
        "hkey_local_machine\\system\\currentcontrolset\\services\\windefend",
        "hkey_local_machine\\system\\currentcontrolset\\enum",
        "hkey_local_machine\\hardware", "hkey_local_machine\\sam",
        "hkey_local_machine\\security", "hkey_local_machine\\bcd00000000",
        "hkey_current_user", "hkey_current_user\\software",
        "hkey_current_user\\software\\microsoft",
        "hkey_current_user\\software\\microsoft\\windows",
        "hkey_current_user\\software\\microsoft\\windows\\currentversion",
        "hkey_current_user\\software\\microsoft\\windows\\currentversion\\run",
        "hkey_current_user\\software\\microsoft\\windows\\currentversion\\runonce",
        "hkey_current_user\\software\\microsoft\\windows\\currentversion\\explorer",
        "hkey_current_user\\software\\microsoft\\windows\\currentversion\\explorer\\shell folders",
        "hkey_current_user\\software\\microsoft\\windows\\currentversion\\explorer\\user shell folders",
        "hkey_current_user\\software\\microsoft\\windows\\currentversion\\internet settings",
        "hkey_current_user\\software\\microsoft\\windows\\currentversion\\policies",
        "hkey_current_user\\software\\microsoft\\windows\\currentversion\\policies\\explorer",
        "hkey_current_user\\environment", "hkey_current_user\\control panel",
        "hkey_current_user\\console", "hkey_current_user\\keyboard layout",
        "hkey_current_user\\software\\policies",
        "hkey_users", "hkey_users\\.default",
        "hkey_users\\s-1-5-18", "hkey_users\\s-1-5-19", "hkey_users\\s-1-5-20",
        "hkey_current_config", "hkey_current_config\\software",
        "hkey_current_config\\system",
    })

    _REG_GUID_RE = re.compile(r"^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$")

    def _reg_key_exists(self, full: str) -> bool:
        low = (full or "").replace("/", "\\").strip("\\").lower()
        if not low:
            return False
        created = getattr(self, "_reg_created_keys", None) or set()
        if low in created:
            return True
        for ck in created:
            if ck and low.startswith(ck + "\\"):
                return True
        if low in self._REG_KNOWN_KEYS:
            return True
        parts = low.split("\\")
        if len(parts) >= 3 and parts[0] == "hkey_classes_root" and parts[1] == "clsid":
            if not self._REG_GUID_RE.match(parts[2]):
                return False
            if len(parts) == 3:
                return True
            if len(parts) == 4 and parts[3] in {
                "implemented categories", "inprocserver32", "localserver32", "progid",
                "versionindependentprogid", "defaulticon", "shell", "shellex",
                "instancing", "typelib",
            }:
                return True
            if len(parts) == 5 and parts[3] == "implemented categories":
                return bool(self._REG_GUID_RE.match(parts[4]))
            if len(parts) == 5 and parts[3] == "shell" and parts[4] in ("open", "run", "openas"):
                return True
            if len(parts) == 6 and parts[3] == "shell" and parts[4] == "open" and parts[5] == "command":
                return True
            return False
        return False

    def _reg_open(self, hkey: int, subkey: str, api: str, out_handle: int) -> int:
        root_handle = int(hkey or 0) & 0xFFFFFFFF
        # 已打开句柄再用空子键打开自身在真实注册表语义下无效（只有预定义根键
        # 可以为空）；否则样本按空字符串哨兵遍历路径表时会无限链式打开。
        if not (subkey or "").strip("\\ ") and root_handle not in self._REG_ROOT_NAMES:
            if out_handle:
                self._write_ptr(out_handle, 0)
            self._event("registry", api, self._reg_full_key(hkey, ""), action="open_miss", key=self._reg_full_key(hkey, ""))
            return 87  # ERROR_INVALID_PARAMETER
        full = self._reg_full_key(hkey, subkey)
        created = getattr(self, "_reg_created_keys", None)
        if created is None:
            created = set()
            self._reg_created_keys = created
        if self._is_vm_marker_registry(full) and full.lower() not in created:
            if out_handle:
                self._write_ptr(out_handle, 0)
            self._event("registry", api, full, action="open_miss", key=full)
            return 2  # ERROR_FILE_NOT_FOUND：真实物理桌面不存在虚拟机标记键
        # 从已打开句柄继续打开子键必须符合虚拟注册表树/本次创建结果；
        # 任意不存在的子键（例如 COM 类别下的随机探测名）返回失败，避免死循环。
        if root_handle not in self._REG_ROOT_NAMES and not self._reg_key_exists(full):
            if out_handle:
                self._write_ptr(out_handle, 0)
            self._last_error = 2
            self._event("registry", api, full, action="open_miss", key=full)
            return 2
        handle = self._reg_next
        self._reg_next += 4
        self._reg_handles[handle] = full
        if out_handle:
            self._write_ptr(out_handle, handle)
        self._event("registry", api, full, action="open", key=full)
        return 0

    def _reg_create(self, hkey: int, subkey: str, out_handle: int, disposition_ptr: int, api: str) -> int:
        full = self._reg_full_key(hkey, subkey)
        created = getattr(self, "_reg_created_keys", None)
        if created is None:
            created = set()
            self._reg_created_keys = created
        created.add(full.lower())
        handle = self._reg_next
        self._reg_next += 4
        self._reg_handles[handle] = full
        if out_handle:
            self._write_ptr(out_handle, handle)
        if disposition_ptr:
            self._write_u32(disposition_ptr, 1)
        self._event("registry", api, full, action="create", key=full)
        return 0

    def api_RegCreateKeyExA(self, a):
        return self._reg_create(a[0], self._read_cstr(a[1]), a[7], a[8], "RegCreateKeyExA")

    def api_RegCreateKeyExW(self, a):
        return self._reg_create(a[0], self._read_wstr(a[1]), a[7], a[8], "RegCreateKeyExW")

    def api_RegSetValueExA(self, a):
        return self._reg_set(a, "RegSetValueExA")

    def api_RegSetValueExW(self, a):
        return self._reg_set(a, "RegSetValueExW", wide=True)

    def _reg_set(self, a, api: str, wide: bool = False) -> int:
        key = self._reg_handles.get(a[0], f"hkey_0x{a[0]:x}")
        value = self._read_wstr(a[1]) if wide and a[1] else self._read_cstr(a[1])
        rtype = a[3]
        size = min(a[5], 16 * 1024)
        raw = self._read(a[4], size) or b""
        if rtype in (1, 2):
            if wide:
                text = raw.decode("utf-16-le", "replace").rstrip("\x00")
            else:
                # RegSetValueExA 的 REG_SZ 是 ANSI（本机代码页）字节；按 GBK 解码
                # 以正确显示中文/路径，ASCII 时与 latin1 一致。
                try:
                    text = raw.split(b"\x00", 1)[0].decode("gbk", "replace")
                except Exception:
                    text = raw.split(b"\x00", 1)[0].decode("latin1", "replace")
        elif rtype == 4 and len(raw) >= 4:
            text = str(int.from_bytes(raw[:4], "little"))
        else:
            text = raw[:32].hex()
        self._event(
            "registry",
            api,
            f"{key}\\\\{value} = {text[:200]}",
            action="set",
            key=key,
            value=value,
            value_type=int(rtype),
            data=text[:400],
        )
        return 0

    def api_RegQueryValueExA(self, a):
        if a[4]:
            self._write_u32(a[4], 1)
        if a[5]:
            self._write_u32(a[5], 2)
        return 2  # ERROR_FILE_NOT_FOUND

    def api_RegCloseKey(self, a):
        return 0

    def api_RegDeleteValueA(self, a):
        self._event("registry", "RegDeleteValueA", self._read_cstr(a[1]), action="delete", key=self._reg_handles.get(a[0], ""))
        return 0

    def api_RegDeleteKeyA(self, a):
        self._event("registry", "RegDeleteKeyA", self._read_cstr(a[1]), action="delete", key=self._read_cstr(a[1]))
        return 0

    # 常见 Windows 系统服务（服务控制管理器里默认存在）。未在列表里且不是本
    # 次模拟中安装的服务，OpenService 必须返回失败（ERROR_SERVICE_DOES_NOT_EXIST），
    # 否则「等待旧服务停止后再安装/覆盖」的样本会永远卡在 QueryServiceStatus 轮询。
    _SYSTEM_SERVICES = frozenset({
        "rpcss", "rpcptmapper", "dnscache", "dhcp", "spooler", "eventlog",
        "schedule", "wuauserv", "winmgmt", "lanmanworkstation", "lanmanserver",
        "themes", "audiosrv", "audioendpointbuilder", "bits", "cryptsvc",
        "dcomlaunch", "gpsvc", "netprofm", "nlasvc", "windefend", "wsearch",
        "wscsvc", "mpsvc", "termsservice", "termsservice", "seclogon", "samss",
        "browser", "plugplay", "power", "profsvc", "usermanager", "shellhwdetection",
        "systemeventsbroker", "brokerinfrastructure", "coremessagingregistrar",
        "lsm", "staterepository", "tokenbroker", "trkwks", "wpnservice",
        "cdpsvc", "dosvc", "fdphost", "fdrespub", "homegroupprovider", "nsi",
        "pcasvc", "sens", "sharedaccess", "sstpsvc", "storsvc", "sysmain",
        "tabletinputservice", "wersvc", "wlansvc", "wudfsvc", "lmhosts",
        "termservice", "winrm", "wmiacpi", "msiserver", "vss", "swprv",
        "sppsvc", "wpnuserservice", "csc", "keysvc", "netlogon", "sharedaccess",
        "appinfo", "appmgmt", "certprop", "clipsrv", "diagtrack", "dmwappushservice",
        "dot3svc", "eaphost", "gupdate", "gupdatem", "hidserv", "icssvc",
        "iphlpsvc", "lanmanserver", "localspl", "lmshare", "mapsbroker",
        "mpsdrv", "msdtc", "netman", "netprofm", "ngcsvc", "p2psvc", "p2pimsvc",
        "pnrpsvc", "printnotify", "profsvc", "qwavesvc", "rasauto", "rasman",
        "remoteaccess", "rpclocator", "scardsvr", "seclogon", "sense",
        "sessionenv", "shellhwdetection", "smphost", "snmp", "snmptrap",
        "specialadministrationconsole", "sppuinotify", "sshd", "stisvc",
        "swprv", "syncthing", "termservice", "tiering", "timebroker",
        "tpm", "tzautoupdate", "ucmsvc", "umbus", "uns", "upnphost",
        "userdata", "usosvc", "vaultsvc", "vds", "vmcompute", "vmicvss",
        "w32time", "wbiosrvc", "wcncsvc", "wdiagtrack", "wdiservicehost",
        "wdisystemhost", "webclient", "wecsvc", "wercplsupport", "winstore",
        "wisvc", "wlidsvc", "wmiacpi", "wmiprvse", "workfolderssvc",
        "wpnservice", "wudfsvc", "wwansvc", "xblauthmanager", "xboxgipsvc",
        "microsoftedgeelevationservice", "edgeupdate", "edgeupdatem",
        "googleupdateservice", "googleupdate", "gupdate", "gupdatem",
    })

    def _service_store(self) -> dict[str, dict[str, Any]]:
        store = getattr(self, "_services", None)
        if store is None:
            store = {}
            self._services = store
            self._service_handles = {}
            self._service_next = 0x724
        return store

    def _service_handle(self, name: str) -> int:
        store = self._service_store()
        key = name.lower()
        if key not in store:
            return 0
        h = store[key].get("handle")
        if not h:
            h = getattr(self, "_service_next", 0x724)
            self._service_next = h + 4
            store[key]["handle"] = h
            self._service_handles[h] = key
        return h

    def _service_by_handle(self, handle: int) -> dict[str, Any] | None:
        store = self._service_store()
        self._service_handles = getattr(self, "_service_handles", {})
        key = self._service_handles.get(int(handle or 0))
        return store.get(key) if key else None

    def _service_status(self, handle: int, buf: int) -> int:
        svc = self._service_by_handle(handle)
        if not buf:
            return 1 if svc else 0
        state = int(svc.get("state", 4)) if svc else 1
        try:
            self._write(buf, b"".join(v.to_bytes(4, "little") for v in
                (0x30, state, 0, 0, 0, 0, 0)))
            if svc is not None:
                svc["state"] = state
        except Exception:
            return 0
        return 1

    def api_OpenSCManagerA(self, a):
        self._event("service", "OpenSCManagerA", self._read_cstr(a[0]), action="open_scm")
        return 0x710

    def api_OpenSCManagerW(self, a):
        self._event("service", "OpenSCManagerW", self._read_wstr(a[0]), action="open_scm")
        return 0x710

    def _open_service(self, name: str, api: str) -> int:
        store = self._service_store()
        key = name.lower()
        event = {"action": "open", "service": name}
        if key in store:
            self._event("service", api, name, **event)
            svc = store[key]
            svc.setdefault("state", 4)
            return self._service_handle(name)
        if key in self._SYSTEM_SERVICES:
            store[key] = {"name": name, "state": 4, "binary": ""}
            self._event("service", api, name, **event)
            return self._service_handle(name)
        self._event("service", api, name, action="open_failed", service=name)
        self._last_error = 1060  # ERROR_SERVICE_DOES_NOT_EXIST
        return 0

    def _create_service(self, a, wide: bool, api: str) -> int:
        name = self._read_wstr(a[1]) if wide else self._read_cstr(a[1])
        binary = self._read_wstr(a[7]) if wide else self._read_cstr(a[7])
        store = self._service_store()
        key = name.lower()
        existed = key in store
        if existed:
            self._last_error = 1073  # ERROR_SERVICE_EXISTS
            return 0
        store[key] = {"name": name, "state": 1, "binary": binary}
        h = self._service_handle(name)
        self._event(
            "service",
            api,
            f"服务 {name} → {binary}",
            action="create",
            service=name,
            binary=binary,
        )
        return h

    def api_CreateServiceA(self, a):
        return self._create_service(a, False, "CreateServiceA")

    def api_CreateServiceW(self, a):
        return self._create_service(a, True, "CreateServiceW")

    def api_OpenServiceA(self, a):
        return self._open_service(self._read_cstr(a[1]), "OpenServiceA")

    def api_OpenServiceW(self, a):
        return self._open_service(self._read_wstr(a[1]), "OpenServiceW")

    def _start_service(self, a, wide: bool, api: str) -> int:
        svc = self._service_by_handle(int(a[0] or 0))
        if svc is None:
            self._last_error = 1060
            return 0
        name = (self._read_wstr(a[1]) if wide and a[1] else "")
        svc["state"] = 4
        self._event(
            "service", api, f"服务 {svc.get('name', '')} → {svc.get('binary', '')}".strip(),
            action="start", service=svc.get("name", ""), binary=svc.get("binary", ""),
        )
        return 1

    def api_StartServiceA(self, a):
        return self._start_service(a, False, "StartServiceA")

    def api_StartServiceW(self, a):
        return self._start_service(a, True, "StartServiceW")

    def _service_ctrl_dispatcher(self, a, wide: bool) -> int:
        """模拟 SCM 启动服务：解析 SERVICE_TABLE_ENTRY 并调用 lpServiceProc。

        正常服务 EXE 的 main 只调用 StartServiceCtrlDispatcher，真正的载荷在
        注册的 ServiceMain 回调里。旧实现把它当未建模 API 直接返回 0，服务进程
        随即退出，导致整段行为丢失。这里按 Windows 语义进入服务入口回调并保留
        主线程返回路径。
        """
        api = "StartServiceCtrlDispatcherW" if wide else "StartServiceCtrlDispatcherA"
        uc = self._uc
        if uc is None:
            return 0
        table = int(a[0] or 0)
        ptr = 8 if self.is64 else 4
        if not table:
            self._last_error = 87
            return 0
        entries: list[tuple[int, list[int]]] = []
        names: list[str] = []
        for index in range(8):
            base = table + index * ptr * 2
            try:
                name_ptr = self._read_ptr(base)
                proc_ptr = self._read_ptr(base + ptr)
            except Exception:
                break
            if not name_ptr and not proc_ptr:
                break
            if wide:
                name = self._read_wstr(name_ptr) if name_ptr else ""
            else:
                name = self._read_cstr(name_ptr) if name_ptr else ""
            if not proc_ptr or not self._is_exec_target(proc_ptr):
                continue
            argv = self._scratch_ptr(f"service_argv_{index}", ptr * 2)
            raw_name = (
                name.encode("utf-16le", "ignore") + b"\x00\x00"
                if wide else name.encode("mbcs", "ignore") + b"\x00"
            )
            name_buf = self._scratch_ptr(f"service_name_{index}", max(2, len(raw_name)))
            self._write_raw(uc, name_buf, raw_name)
            self._write_ptr(argv, name_buf)
            self._write_ptr(argv + ptr, 0)
            entries.append((proc_ptr, [1, argv]))
            names.append(name)
        if not entries:
            self._last_error = 1063
            return 0
        self._event(
            "service", api, ", ".join(n for n in names if n)[:160] or api,
            action="dispatch", service=names[0] if names else "",
        )
        self._begin_reentry(entries, result=1, kind="win")
        return 1

    def api_StartServiceCtrlDispatcherA(self, a):
        return self._service_ctrl_dispatcher(a, False)

    def api_StartServiceCtrlDispatcherW(self, a):
        return self._service_ctrl_dispatcher(a, True)

    def api_ControlService(self, a):
        svc = self._service_by_handle(int(a[0] or 0))
        if svc is None:
            return 0
        control = int(a[1] or 0) & 0xFFFFFFFF
        if control == 1:      # SERVICE_CONTROL_STOP
            svc["state"] = 1
            self._event(
                "service", "ControlService", f"停止服务 {svc.get('name', '')}",
                action="stop", service=svc.get("name", ""),
            )
        elif control == 2:    # SERVICE_CONTROL_PAUSE
            svc["state"] = 7
        elif control == 3:    # SERVICE_CONTROL_CONTINUE
            svc["state"] = 4
        if len(a) > 2 and a[2]:
            self._service_status(int(a[0]), int(a[2]))
        return 1

    def api_DeleteService(self, a):
        svc = self._service_by_handle(int(a[0] or 0))
        if svc is None:
            return 0
        self._event(
            "service", "DeleteService", f"删除服务 {svc.get('name', '')}",
            action="delete", service=svc.get("name", ""),
        )
        return 1

    def _change_service_config(self, a, wide: bool, api: str) -> int:
        svc = self._service_by_handle(int(a[0] or 0))
        if svc is None:
            return 0
        binary = (self._read_wstr(a[4]) if wide else self._read_cstr(a[4])) if len(a) > 4 and a[4] else ""
        if binary:
            svc["binary"] = binary
        self._event(
            "service", api, f"修改服务配置 {svc.get('name', '')} → {binary}",
            action="config", service=svc.get("name", ""), binary=binary,
        )
        return 1

    def api_ChangeServiceConfigA(self, a):
        return self._change_service_config(a, False, "ChangeServiceConfigA")

    def api_ChangeServiceConfigW(self, a):
        return self._change_service_config(a, True, "ChangeServiceConfigW")

    def api_QueryServiceStatusEx(self, a):
        handle = int(a[0] or 0)
        buf = int(a[2] or 0) if len(a) > 2 else 0
        svc = self._service_by_handle(handle)
        if svc is None:
            return 0
        if not buf:
            return 1
        state = int(svc.get("state", 4))
        try:
            self._write(buf, b"".join(v.to_bytes(4, "little") for v in
                (0x30, state, 0, 0, 0, 0, 0, 0x880, 0)))
            if len(a) > 4 and a[4]:
                self._write_u32(int(a[4]), 36)
        except Exception:
            return 0
        return 1

    def api_RegisterServiceProcess(self, a):
        """Win9x 老 API：把进程注册为服务进程（常见恶意用法是从任务列表隐藏自己）。"""
        pid = int(a[0] or 0)
        flags = int(a[1] or 0)
        self._event(
            "antidebug",
            "RegisterServiceProcess",
            f"pid={pid} flags={flags}（隐藏进程/服务注册）",
            action="hide_process",
            pid=pid,
            flags=flags,
        )
        return 1

    # ---- 进程 / 线程 / 注入 ----
    def _resolve_child_image(self, app: str, cmd: str) -> tuple[bytes | None, str]:
        path = (app or "").strip().strip('"')
        if not path and cmd:
            c = cmd.strip()
            if c.startswith('"'):
                path = c[1:].split('"', 1)[0]
            else:
                path = c.split(" ", 1)[0]
        if not path:
            return None, ""
        # 去掉命令行里的 NSIS _?= 参数残留
        key = path.replace("/", "\\").lower()
        data = self._virtual_files.get(key)
        if data is None:
            base = key.rsplit("\\", 1)[-1]
            if base and base == (self.name or "").lower():
                data = self.data
            elif base:
                for k, v in self._virtual_files.items():
                    if k.rsplit("\\", 1)[-1] == base and isinstance(v, (bytes, bytearray)) and v[:2] == b"MZ":
                        data = bytes(v)
                        break
        return (bytes(data) if data is not None else None), path

    def _maybe_run_child_process(self, app: str, cmd: str, api: str, elevated: bool = False) -> None:
        """对 CreateProcess 指向的已落盘/复制 PE 做一次真实子进程指令级模拟。

        NSIS/自解压释放器常把自身复制到 Temp 后 CreateProcess 子进程完成真正的
        安装/释放逻辑，父进程随即退出；只记录一条 CreateProcess 事件会丢掉全部
        有效行为。这里读取虚拟文件系统里的子进程镜像，用独立 Emulator 走完整
        指令级执行（带深度与数量上限），把子进程行为事件与 API 轨迹合并回父结果。
        """
        if getattr(self, "_child_depth", 0) >= 2 or getattr(self, "_child_ran", 0) >= 2:
            return
        data, path = self._resolve_child_image(app, cmd)
        if not data or data[:2] != b"MZ" or len(data) > 8 * 1024 * 1024:
            return
        if not valid_pe_blob(data):
            return
        ran_paths = getattr(self, "_child_ran_paths", None)
        if ran_paths is None:
            ran_paths = set()
            self._child_ran_paths = ran_paths
        child_key = (os.path.basename(path) or "child.exe").lower()
        if child_key in ran_paths:
            return
        ran_paths.add(child_key)
        self._child_ran = int(getattr(self, "_child_ran", 0)) + 1
        self._child_depth = int(getattr(self, "_child_depth", 0)) + 1
        child_budget = Budget(
            max_insns=max(1_500_000, min(4_000_000, int(self.budget.max_insns) * 2)),
            max_seconds=max(0.4, min(1.0, float(self.budget.max_seconds) * 0.7)),
            max_api_calls=max(1500, min(3000, int(self.budget.max_api_calls))),
            max_file_bytes=self.budget.max_file_bytes,
            max_dumps=0,
        )
        try:
            child = Emulator(
                data,
                child_budget,
                detect_oep=False,
                stop_at_oep=False,
                track_writes=False,
                collect_dumps=False,
                fake_system=True,
                name=os.path.basename(path) or "child.exe",
                stall_extend_insns=0,
                deterministic_time=getattr(self, "deterministic_time", False),
            )
            child._child_depth = int(getattr(self, "_child_depth", 0))
            child._elevated = bool(elevated or getattr(self, "_elevated", False))
            cr = child.run()
            merged = 0
            for ev in child._events:
                if not isinstance(ev, dict) or ev.get("type") in ("stub_error",):
                    continue
                e2 = dict(ev)
                e2["child_process"] = os.path.basename(path) or "child.exe"
                self._events.append(e2)
                merged += 1
                if merged >= 500:
                    break
            for t in child._trace[:800]:
                self._trace.append(t)
            self._notes.append(
                f"子进程仿真: {os.path.basename(path) or 'child.exe'} "
                f"(events={merged}, stop={cr.stopped_reason}, ins={cr.insns})"
            )
        except Exception as exc:
            self._notes.append(f"子进程仿真失败: {os.path.basename(path)} {type(exc).__name__}")
        finally:
            self._child_depth = max(0, int(getattr(self, "_child_depth", 1)) - 1)

    def api_CreateProcessA(self, a):
        app = self._read_cstr(a[0])
        cmd = self._read_cstr(a[1])
        self._record_strings("CreateProcessA", f"{app} {cmd}".strip(), action="create_process", app=app, cmdline=cmd)
        self._event("process", "CreateProcessA", f"{app} {cmd}".strip(), action="create", app=app, cmdline=cmd)
        pi = a[9]
        if pi:
            self._write(pi, bytes(16 if not self.is64 else 24))
            self._write_ptr(pi, 0x800)
            self._write_ptr(pi + (4 if not self.is64 else 8), 0x804)
            self._write_u32(pi + (8 if not self.is64 else 16), 4242)
            self._write_u32(pi + (12 if not self.is64 else 20), 4243)
        self._maybe_run_child_process(app, cmd, "CreateProcessA")
        return 1

    def api_CreateProcessW(self, a):
        app = self._read_wstr(a[0])
        cmd = self._read_wstr(a[1])
        self._record_strings("CreateProcessW", f"{app} {cmd}".strip(), action="create_process", app=app, cmdline=cmd)
        self._event("process", "CreateProcessW", f"{app} {cmd}".strip(), action="create", app=app, cmdline=cmd)
        pi = a[9]
        if pi:
            self._write(pi, bytes(16 if not self.is64 else 24))
            self._write_ptr(pi, 0x800)
            self._write_ptr(pi + (4 if not self.is64 else 8), 0x804)
            self._write_u32(pi + (8 if not self.is64 else 16), 4242)
            self._write_u32(pi + (12 if not self.is64 else 20), 4243)
        self._maybe_run_child_process(app, cmd, "CreateProcessW")
        return 1

    def api_ShellExecuteA(self, a):
        file = self._read_cstr(a[2])
        params = self._read_cstr(a[3])
        self._record_strings("ShellExecuteA", f"{file} {params}".strip(), action="shell_execute", file=file, params=params)
        return 33

    def api_ShellExecuteW(self, a):
        file = self._read_wstr(a[2])
        params = self._read_wstr(a[3])
        self._record_strings("ShellExecuteW", f"{file} {params}".strip(), action="shell_execute", file=file, params=params)
        return 33

    def _shell_execute_ex(self, info: int, wide: bool) -> int:
        if not info:
            return 0
        read = self._read_wstr if wide else self._read_cstr
        ptr = 8 if self.is64 else 4
        # SHELLEXECUTEINFO 头部：cbSize/fMask，随后 hwnd/lpVerb/lpFile/lpParameters/lpDirectory/nShow/hInstApp...
        verb_p = self._read_ptr(info + (16 if self.is64 else 12))
        file_p = self._read_ptr(info + (24 if self.is64 else 16))
        params_p = self._read_ptr(info + (32 if self.is64 else 20))
        dir_p = self._read_ptr(info + (40 if self.is64 else 24))
        nshow = self._read_u32(info + (48 if self.is64 else 28))
        file = read(file_p) if file_p else ""
        params = read(params_p) if params_p else ""
        verb = read(verb_p) if verb_p else ""
        directory = read(dir_p) if dir_p else ""
        api = "ShellExecuteExW" if wide else "ShellExecuteExA"
        self._record_strings(api, f"{file} {params}".strip(), action="shell_execute",
                             file=file, params=params, verb=verb, directory=directory, nshow=nshow)
        # hInstApp 位于 nShow 之后；成功时按 Win32 语义返回 >32 的实例值。
        inst_off = 56 if self.is64 else 32
        self._write_ptr(info + inst_off, 33)
        mask = self._read_u32(info + 4)
        proc_off = 104 if self.is64 else 56
        if mask & 0x00000040 and self._read_ptr(info + proc_off) == 0:
            self._write_ptr(info + proc_off, 0x800)
        if file:
            self._maybe_run_child_process(file, params, api, elevated="runas" in verb.lower())
        return 1

    def api_ShellExecuteExA(self, a):
        return self._shell_execute_ex(int(a[0] or 0), wide=False)

    def api_ShellExecuteExW(self, a):
        return self._shell_execute_ex(int(a[0] or 0), wide=True)

    def api_WinExec(self, a):
        cmd = self._read_cstr(a[0])
        self._record_strings("WinExec", cmd, action="winexec", cmdline=cmd)
        return 33

    def api_ExitProcess(self, a):
        self._event("process", "ExitProcess", f"exit code {a[0]}", action="exit", code=a[0])
        if self._flush_pending_thread(0, 1, stop_after="exit_process"):
            return 0
        self._stop("exit_process")
        return 0

    def api_ExitThread(self, a):
        self._event("process", "ExitThread", f"exit code {a[0]}", action="exit_thread", code=a[0])
        if self._reentry_stack and self._reentry_stack[-1].get("kind") == "thread":
            # 线程入口内部调用 ExitThread：等价于线程函数返回（ret 4），恢复主线程调用点。
            ctx = self._reentry_stack.pop()
            self._thread_depth = max(0, self._thread_depth - 1)
            self._restore_thread_teb(ctx)
            uc = self._uc
            assert uc is not None
            for reg, val in (ctx.get("regs") or {}).items():
                try:
                    uc.reg_write(reg, val)
                except UcError:
                    pass
            ptr = 8 if self.is64 else 4
            uc.reg_write(
                UC_X86_REG_RSP if self.is64 else UC_X86_REG_ESP,
                ctx["orig_sp"] + ptr + (0 if self.is64 else ctx["cleanup"]),
            )
            self._write_return(int(ctx.get("result") or 0))
            uc.reg_write(UC_X86_REG_RIP if self.is64 else UC_X86_REG_EIP, ctx["orig_ret"])
            self._reentry_started = True
            return 0
        self._stop("exit_thread")
        return 0

    def api_TerminateProcess(self, a):
        self._event("process", "TerminateProcess", f"handle=0x{a[0]:x}", action="terminate")
        if self._flush_pending_thread(1, 2, stop_after="terminate_process"):
            return 1
        self._stop("terminate_process")
        return 1

    def api_TerminateThread(self, a):
        return 1

    def api_OpenProcess(self, a):
        # OpenProcess(dwDesiredAccess, bInheritHandle, dwProcessId)
        access = int(a[0] or 0) if len(a) > 0 else 0
        pid = int(a[2] or 0) if len(a) > 2 else 0
        # PID 0 不存在；真实系统会失败并置 ERROR_INVALID_PARAMETER(87)。
        # 反沙箱样本常以 OpenProcess(0, FALSE, 0) + GetLastError()==87 检查环境。
        if pid <= 0 or pid > 0x20000:
            self._last_error = 87
            return 0
        # 普通用户进程无法以 PROCESS_ALL_ACCESS / 写内存权限打开关键系统进程
        # （csrss/smss/services/lsass/wininit/winlogon/System）。不少反沙箱检查
        # 会尝试 OpenProcess(csrss, PROCESS_ALL_ACCESS) 并期望 ERROR_ACCESS_DENIED；
        # 一律返回成功会让样本误判为高权限/沙箱环境而提前退出。
        if pid in (4, 400, 500, 520, 600, 700, 720) and (
            access & (0x2 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x200 | 0x800 | 0x10000 | 0x100000)
        ):
            self._last_error = 5  # ERROR_ACCESS_DENIED
            self._event("process", "OpenProcess", f"pid={pid} access=0x{access:x}", action="open_denied", pid=pid, access=access)
            return 0
        self._event("process", "OpenProcess", f"pid={pid} access=0x{access:x}", action="open", pid=pid, access=access)
        handle = self._proc_next
        self._proc_next += 4
        return handle

    def api_WriteProcessMemory(self, a):
        size = min(a[3], 256 * 1024)
        data = self._read(a[2], size) or b""
        self._event(
            "injection",
            "WriteProcessMemory",
            f"写入 {len(data)} 字节到 0x{a[1]:x}",
            addr=a[1],
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest()[:16] if data else "",
            starts_mz=data[:2] == b"MZ",
        )
        if a[4]:
            self._write_u32(a[4], len(data))
        return 1

    def _record_remote_write(self, api: str, addr: int, buf_ptr: int, size: int) -> None:
        size = max(0, min(int(size or 0), 256 * 1024))
        data = self._read(int(buf_ptr or 0), size) or b""
        self._event(
            "injection", api, f"写入 {len(data)} 字节到 0x{int(addr or 0):x}",
            addr=int(addr or 0), size=len(data),
            sha256=hashlib.sha256(data).hexdigest()[:16] if data else "",
            starts_mz=(len(data) >= 2 and data[:2] == b"MZ"),
        )

    def api_NtWriteVirtualMemory(self, a):
        self._record_remote_write("NtWriteVirtualMemory", int(a[1] or 0), int(a[2] or 0), int(a[3] or 0))
        if len(a) > 4 and a[4]:
            try:
                self._write_ptr(int(a[4]), min(int(a[3] or 0), 256 * 1024))
            except Exception:
                pass
        return 0

    def api_ZwWriteVirtualMemory(self, a):
        return self.api_NtWriteVirtualMemory(a)

    def api_NtUnmapViewOfSection(self, a):
        self._event(
            "injection", "NtUnmapViewOfSection",
            f"解除进程 0x{int(a[0] or 0):x} 在 0x{int(a[1] or 0):x} 的映射",
            action="unmap", process=int(a[0] or 0), base=int(a[1] or 0),
        )
        return 0

    def api_ZwUnmapViewOfSection(self, a):
        return self.api_NtUnmapViewOfSection(a)

    def api_NtCreateThreadEx(self, a):
        start = int(a[4] or 0) if len(a) > 4 else 0
        param = int(a[5] or 0) if len(a) > 5 else 0
        self._event(
            "injection", "NtCreateThreadEx", f"远端线程入口 0x{start:x} 参数 0x{param:x}",
            start=start, parameter=param,
        )
        handle = int(self._proc_next or 0x3000)
        self._proc_next += 4
        if len(a) > 0 and a[0]:
            try:
                self._write_ptr(int(a[0]), handle)
            except Exception:
                pass
        return 0

    def api_ZwCreateThreadEx(self, a):
        return self.api_NtCreateThreadEx(a)

    def api_RtlCreateUserThread(self, a):
        start = int(a[6] or 0) if len(a) > 6 else 0
        param = int(a[7] or 0) if len(a) > 7 else 0
        self._event(
            "injection", "RtlCreateUserThread", f"远端线程入口 0x{start:x} 参数 0x{param:x}",
            start=start, parameter=param,
        )
        handle = int(self._proc_next or 0x3000)
        self._proc_next += 4
        if len(a) > 8 and a[8]:
            try:
                self._write_ptr(int(a[8]), handle)
            except Exception:
                pass
        return 0

    def api_ReadProcessMemory(self, a):
        if a[4]:
            self._write_u32(a[4], 0)
        return 1

    def _set_windows_hook(self, a, wide: bool):
        id_hook = int(a[0] or 0)
        lpfn = int(a[1] or 0)
        hmod = int(a[2] or 0)
        tid = int(a[3] or 0)
        nxt = getattr(self, "_hook_next", 0) + 1
        self._hook_next = nxt
        handle = 0x70000 + nxt
        self._event(
            "hook",
            "SetWindowsHookExW" if wide else "SetWindowsHookExA",
            f"idHook={id_hook} lpfn=0x{lpfn:x} tid={tid}",
            action="set",
            id_hook=id_hook,
            lpfn=lpfn,
            hmod=hmod,
            thread_id=tid,
            hook_handle=handle,
        )
        return handle

    def api_SetWindowsHookExA(self, a):
        return self._set_windows_hook(a, False)

    def api_SetWindowsHookExW(self, a):
        return self._set_windows_hook(a, True)

    def api_UnhookWindowsHookEx(self, a):
        return 1

    def api_CallNextHookEx(self, a):
        return 0

    def api_CreateRemoteThread(self, a):
        self._event(
            "injection",
            "CreateRemoteThread",
            f"远端线程入口 0x{a[3]:x} 参数 0x{a[4]:x}",
            start=a[3],
            parameter=a[4],
        )
        handle = self._proc_next
        self._proc_next += 4
        if a[6]:
            self._write_u32(a[6], 4244)
        return handle

    def api_QueueUserAPC(self, a):
        pfn = int(a[0] or 0) if len(a) > 0 else 0
        hthread = int(a[1] or 0) if len(a) > 1 else 0
        data = int(a[2] or 0) if len(a) > 2 else 0
        if not pfn or not hthread:
            self._last_error = 6  # ERROR_INVALID_HANDLE
            return 0
        self._event(
            "injection", "QueueUserAPC",
            f"APC 0x{pfn:x} thread=0x{hthread:x} data=0x{data:x}",
            start=pfn, thread=hthread, data=data,
        )
        return 1

    def api_OpenThread(self, a):
        return 0x840

    def api_SuspendThread(self, a):
        return 0

    def api_ResumeThread(self, a):
        # 返回“之前的挂起计数”：CREATE_SUSPENDED 创建的线程为 1。Delphi
        # TThread.Start 检查 ResumeThread 返回值，返回 0 会误判线程状态并抛
        # "Cannot call Start on a running or suspended thread" 中止启动。
        return 1

    def api_GetThreadContext(self, a):
        handle = int(a[0] or 0)
        buf = int(a[1] or 0)
        if not buf:
            return 0
        low = handle & 0xFFFFFFFF
        self_handles = getattr(self, "_self_thread_handles", None) or set()
        if low not in (0xFFFFFFFE,) and handle not in self_handles:
            # 其它线程的上下文在同步模拟里没有真实 CPU 状态；仍返回成功，
            # 但不要伪造当前线程的 RIP/ESP 误导调用方进行栈回溯。
            return 1
        uc = self._uc
        if uc is None:
            return 1
        sp = self._sp()
        ret = self._read_ptr(sp)
        try:
            if self.is64:
                ctx = bytearray(1232)
                orig_flags = int.from_bytes(self._read(buf, 4) or b"\0\0\0\0", "little")
                flags = orig_flags or 0x10001F
                ctx[0x30:0x34] = int(flags).to_bytes(4, "little")
                ctx[0x38:0x3A] = (0x33).to_bytes(2, "little")  # SegCs
                ctx[0x3A:0x3C] = (0x2B).to_bytes(2, "little")  # SegDs
                ctx[0x3C:0x3E] = (0x2B).to_bytes(2, "little")  # SegEs
                ctx[0x3E:0x40] = (0x53).to_bytes(2, "little")  # SegFs
                ctx[0x40:0x42] = (0x2B).to_bytes(2, "little")  # SegGs
                ctx[0x42:0x44] = (0x2B).to_bytes(2, "little")  # SegSs
                ctx[0x44:0x48] = (0x202).to_bytes(4, "little")
                reg_map = (
                    (0x78, UC_X86_REG_RAX), (0x80, UC_X86_REG_RCX),
                    (0x88, UC_X86_REG_RDX), (0x90, UC_X86_REG_RBX),
                    (0xA0, UC_X86_REG_RBP), (0xA8, UC_X86_REG_RSI),
                    (0xB0, UC_X86_REG_RDI), (0xB8, UC_X86_REG_R8),
                    (0xC0, UC_X86_REG_R9), (0xD8, UC_X86_REG_R12),
                    (0xE0, UC_X86_REG_R13), (0xE8, UC_X86_REG_R14),
                    (0xF0, UC_X86_REG_R15),
                )
                for off, reg in reg_map:
                    val = int(uc.reg_read(reg)) & 0xFFFFFFFFFFFFFFFF
                    ctx[off:off + 8] = val.to_bytes(8, "little")
                rsp = (sp + 8) & 0xFFFFFFFFFFFFFFFF
                ctx[0x98:0xA0] = rsp.to_bytes(8, "little")
                ctx[0xF8:0x100] = (ret & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
                self._write(buf, bytes(ctx))
            else:
                ctx = bytearray(716)
                orig_flags = int.from_bytes(self._read(buf, 4) or b"\0\0\0\0", "little")
                flags = orig_flags or 0x1001F
                ctx[0:4] = int(flags).to_bytes(4, "little")
                ctx[0x8C:0x90] = (0x2B).to_bytes(4, "little")  # SegGs
                ctx[0x90:0x94] = (0x53).to_bytes(4, "little")  # SegFs
                ctx[0x94:0x98] = (0x2B).to_bytes(4, "little")  # SegEs
                ctx[0x98:0x9C] = (0x2B).to_bytes(4, "little")  # SegDs
                reg_map = (
                    (0x9C, UC_X86_REG_EDI), (0xA0, UC_X86_REG_ESI),
                    (0xA4, UC_X86_REG_EBX), (0xA8, UC_X86_REG_EDX),
                    (0xAC, UC_X86_REG_ECX), (0xB0, UC_X86_REG_EAX),
                    (0xB4, UC_X86_REG_EBP),
                )
                for off, reg in reg_map:
                    val = int(uc.reg_read(reg)) & 0xFFFFFFFF
                    ctx[off:off + 4] = val.to_bytes(4, "little")
                ctx[0xB8:0xBC] = (ret & 0xFFFFFFFF).to_bytes(4, "little")
                ctx[0xBC:0xC0] = (0x23).to_bytes(4, "little")  # SegCs
                ctx[0xC0:0xC4] = (0x202).to_bytes(4, "little")
                esp = (sp + 4 + 8) & 0xFFFFFFFF
                ctx[0xC4:0xC8] = esp.to_bytes(4, "little")
                ctx[0xC8:0xCC] = (0x2B).to_bytes(4, "little")  # SegSs
                self._write(buf, bytes(ctx))
        except Exception:
            return 1
        return 1

    def api_SetThreadContext(self, a):
        self._event("injection", "SetThreadContext", f"thread=0x{a[0]:x}", action="set_context")
        return 1

    def api_OpenProcessToken(self, a):
        if a[2]:
            self._write_ptr(a[2], 0x850)
        self._event("privilege", "OpenProcessToken", f"access=0x{a[1]:x}", action="open_token")
        return 1

    def api_AdjustTokenPrivileges(self, a):
        self._event("privilege", "AdjustTokenPrivileges", "调整令牌权限（提权尝试）", action="adjust")
        return 1

    def api_LookupPrivilegeValueA(self, a):
        return 1

    def api_NetUserAdd(self, a):
        self._event("lateral", "NetUserAdd", self._read_wstr(a[1]), action="net_user_add")
        return 0

    def api_NetLocalGroupAddMembers(self, a):
        self._event("lateral", "NetLocalGroupAddMembers", "加入本地组", action="net_group_add")
        return 0

    def api_IsWow64Process(self, a):
        if a[1]:
            self._write_u32(a[1], 0)
        return 1

    def api_GetStartupInfoA(self, a):
        if a[0]:
            self._write(a[0], bytes(68))
        return 0

    def api_GetStartupInfoW(self, a):
        if a[0]:
            # STARTUPINFOW：32 位 68 字节，64 位 104 字节。写多了会越过调用方栈上缓冲区。
            self._write(a[0], bytes(104 if self.is64 else 68))
        return 0

    # ---- 同步 / 线程 ----
    def _create_named_mutex(self, name: str, api: str) -> int:
        handle = self._mutex_next
        self._mutex_next += 4
        self._named_mutexes.setdefault(name, handle) if name else None
        # 同名互斥体重复创建时真实系统返回 ERROR_ALREADY_EXISTS(183)；
        # 首次创建为 ERROR_SUCCESS(0)。很多单实例样本据此决定是否退出。
        existed = bool(name) and name in getattr(self, "_mutex_created_names", set())
        if name:
            names = getattr(self, "_mutex_created_names", None)
            if names is None:
                names = set()
                self._mutex_created_names = names
            names.add(name)
        self._last_error = 183 if existed else 0
        self._event("mutex", api, name, mutex=name)
        return handle

    def api_CreateMutexA(self, a):
        name = self._read_cstr(a[2]) if a[2] else ""
        return self._create_named_mutex(name, "CreateMutexA")

    def api_CreateMutexW(self, a):
        name = self._read_wstr(a[2]) if a[2] else ""
        return self._create_named_mutex(name, "CreateMutexW")

    def api_OpenMutexA(self, a):
        name = self._read_cstr(a[2]) if a[2] else ""
        self._event("mutex", "OpenMutexA", name, mutex=name)
        # NULL/空名称：真实系统返回 ERROR_INVALID_PARAMETER(87)；
        # 未创建过的具名互斥体：返回 NULL 并置 ERROR_FILE_NOT_FOUND(2)。
        if not name:
            self._last_error = 87
            return 0
        if name not in self._named_mutexes:
            self._last_error = 2
            return 0
        return self._named_mutexes[name]

    def api_OpenMutexW(self, a):
        name = self._read_wstr(a[2]) if a[2] else ""
        self._event("mutex", "OpenMutexW", name, mutex=name)
        if not name:
            self._last_error = 87
            return 0
        if name not in self._named_mutexes:
            self._last_error = 2
            return 0
        return self._named_mutexes[name]

    def api_CreateMutexExA(self, a):
        name = self._read_cstr(a[1]) if a[1] else ""
        return self._create_named_mutex(name, "CreateMutexExA")

    def api_CreateMutexExW(self, a):
        name = self._read_wstr(a[1]) if a[1] else ""
        return self._create_named_mutex(name, "CreateMutexExW")

    def api_CreateThreadpoolTimer(self, a):
        # PTP_TIMER CreateThreadpoolTimer(PTP_TIMER_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON)
        # WIL 等库把返回 NULL 当作失败并直接 fail-fast，这里返回一个非零假句柄。
        return 0x1501

    def _wait_advance_timer(self, handle):
        # Go runtime 用 SetWaitableTimer 设置相对到期时间（100ns，负值），再等待
        # 这个定时器；Windows 上等待会真实耗时并推进系统时钟。模拟器必须同步推进
        # 虚拟时钟/KUSER_SHARED_DATA，否则 Go 读共享页的 nanotime 永不前进，
        # sysmon/GC 的 20us 定时循环会无限重复，载荷永远跑不到。
        waitables = getattr(self, "_waitable_timers", None)
        if not waitables or handle not in waitables:
            return False
        due = waitables.pop(handle, 0)
        if due < 0:
            ms = max(1, (-due + 9999) // 10000)
        else:
            # 绝对 FILETIME（1601 起 100ns）；只做一个保守的小步进，避免算错年代。
            ms = 1
        self._virtual_ms += min(int(ms), 60_000)
        self._sync_kuser_clock()
        return True

    def _wait_single_event(self, handle: int, timeout: int) -> int | None:
        """非 Go 程序对真实事件对象的 WaitForSingleObject 语义。"""
        st = self._event_state.get(handle)
        if st is None:
            return None
        if st.get("signaled"):
            if not st.get("manual"):
                st["signaled"] = False
            return 0
        if timeout == 0:
            return 0x102
        if self._pending_threads:
            if self._flush_pending_thread(0x102, 2):
                return 0x102
        waited = 1000 if timeout == 0xFFFFFFFF else min(int(timeout), 24 * 3600 * 1000)
        self._virtual_ms += waited
        self._timed_wait_ms += waited
        self._sync_kuser_clock()
        if self._timed_wait_ms >= int(self.budget.max_seconds * 1000):
            self._stop("virtual_wait_budget")
        return 0x102

    def _wait_semaphore(self, handle: int, timeout: int) -> int | None:
        st = self._semaphore_state.get(handle)
        if st is None:
            return None
        if st["count"] > 0:
            st["count"] -= 1
            return 0
        if timeout == 0:
            return 0x102
        ctx = self._reentry_stack[-1] if self._reentry_stack else None
        if ctx is not None and ctx.get("kind") == "thread" and self._thread_depth > 0:
            if self._suspend_current_thread(handle):
                return 0
        if self._pending_threads:
            if self._flush_pending_thread(0, 2):
                return 0x102
        waited = 1000 if timeout == 0xFFFFFFFF else min(int(timeout), 24 * 3600 * 1000)
        self._virtual_ms += waited
        self._timed_wait_ms += waited
        self._sync_kuser_clock()
        if timeout == 0xFFFFFFFF or self._timed_wait_ms >= int(self.budget.max_seconds * 1000):
            self._stop("virtual_wait_budget")
        return 0x102

    def api_WaitForSingleObject(self, a):
        handle = int(a[0] or 0)
        timeout = int(a[1] or 0) & 0xFFFFFFFF if len(a) > 1 else 0xFFFFFFFF
        timer_hit = self._wait_advance_timer(handle)
        if self._is_go_binary:
            st = self._event_state.get(handle)
            if st is not None and not timer_hit:
                if st.get("signaled"):
                    if not st.get("manual"):
                        st["signaled"] = False
                    return 0
                if timeout != 0xFFFFFFFF:
                    self._virtual_ms += min(int(timeout), 60_000)
                    self._sync_kuser_clock()
                    return 0x102  # WAIT_TIMEOUT
                # 先让已创建的 M 线程运行（它们可能置信号/初始化调度器），再决定挂起。
                if self._pending_threads and self._flush_pending_thread(0, 2):
                    return 0
                if self._thread_depth > 0:
                    if self._suspend_current_thread(handle):
                        return 0
                    return 0x102
                return 0
            if self._flush_pending_thread(0, 2):
                return 0
            if timer_hit:
                return 0
            if self._go_park_thread_on_wait(False, timeout):
                return 0
            return 0
        if self._flush_pending_thread(0, 2):
            return 0
        if not self._is_go_binary:
            _event_ret = self._wait_single_event(handle, timeout)
            if _event_ret is not None:
                return _event_ret
            _sem_ret = self._wait_semaphore(handle, timeout)
            if _sem_ret is not None:
                return _sem_ret
        if self._go_park_thread_on_wait(timer_hit, a[1] if len(a) > 1 else 0xFFFFFFFF):
            return 0
        return 0

    def api_WaitForSingleObjectEx(self, a):
        handle = int(a[0] or 0)
        timeout = int(a[1] or 0) & 0xFFFFFFFF if len(a) > 1 else 0xFFFFFFFF
        timer_hit = self._wait_advance_timer(handle)
        if self._is_go_binary:
            st = self._event_state.get(handle)
            if st is not None and not timer_hit:
                if st.get("signaled"):
                    if not st.get("manual"):
                        st["signaled"] = False
                    return 0
                if timeout != 0xFFFFFFFF:
                    self._virtual_ms += min(int(timeout), 60_000)
                    self._sync_kuser_clock()
                    return 0x102
                if self._pending_threads and self._flush_pending_thread(0, 3):
                    return 0
                if self._thread_depth > 0:
                    if self._suspend_current_thread(handle):
                        return 0
                    return 0x102
                return 0
            if self._flush_pending_thread(0, 3):
                return 0
            if timer_hit:
                return 0
            if self._go_park_thread_on_wait(False, timeout):
                return 0
            return 0
        if self._flush_pending_thread(0, 3):
            return 0
        if not self._is_go_binary:
            _event_ret = self._wait_single_event(handle, timeout)
            if _event_ret is not None:
                return _event_ret
            _sem_ret = self._wait_semaphore(handle, timeout)
            if _sem_ret is not None:
                return _sem_ret
        if self._go_park_thread_on_wait(timer_hit, a[1] if len(a) > 1 else 0xFFFFFFFF):
            return 0
        return 0

    def _go_park_thread_on_wait(self, timer_hit: bool, timeout: int) -> bool:
        """Go runtime 的 M 在 park 事件上无限等待时，应挂起该线程而非立即返回。

        同步线程模拟里若 WaitForSingleObject(INFINITE) 直接返回 0，Go 的 stopm
        会误以为被唤醒，立刻去 acquirep(mp.nextp=nil) 触发空指针故障。将线程
        隔离回调用者（主线程继续创建/调度新 M），与真实并发下的 park 语义一致。
        """
        if timer_hit or not self._is_go_binary or self._thread_depth <= 0:
            return False
        if int(timeout) & 0xFFFFFFFF != 0xFFFFFFFF:
            return False
        if not self._reentry_stack or self._reentry_stack[-1].get("kind") != "thread":
            return False
        if self._abort_thread("go_thread_park", self._pc()):
            self._reentry_started = True
            return True
        return False

    def api_SetThreadpoolTimer(self, a):
        # void SetThreadpoolTimer(PTP_TIMER, PFILETIME, DWORD, DWORD)
        return 0

    def api_CloseThreadpoolTimer(self, a):
        return 0

    def api_WaitForThreadpoolTimerCallbacks(self, a):
        return 0

    def _create_semaphore(self, initial, maximum, name: str, api: str = "CreateSemaphoreW"):
        try:
            initial = int(initial or 0)
            maximum = int(maximum or 1)
        except Exception:
            initial, maximum = 0, 1
        if maximum <= 0:
            maximum = 1
        if initial < 0:
            initial = 0
        if initial > maximum:
            initial = maximum
        if name:
            existing = self._named_semaphores.get(name)
            if existing is not None:
                self._last_error = 183
                return existing
        handle = self._new_kernel_handle()
        self._semaphore_state[handle] = {"count": initial, "max": maximum}
        if name:
            self._named_semaphores[name] = handle
        self._last_error = 0
        return handle

    def api_OpenSemaphoreW(self, a):
        # HANDLE OpenSemaphoreW(DWORD access, BOOL inherit, LPCWSTR name)
        name = self._read_wstr(a[2]) if len(a) > 2 and a[2] else ""
        handle = self._named_semaphores.get(name) if name else None
        if handle is None:
            self._last_error = 2
            return 0
        return handle

    def api_CreateSemaphoreW(self, a):
        name = self._read_wstr(a[3]) if len(a) > 3 and a[3] else ""
        return self._create_semaphore(a[1] if len(a) > 1 else 0, a[2] if len(a) > 2 else 1, name, "CreateSemaphoreW")

    def api_CreateSemaphoreExW(self, a):
        name = self._read_wstr(a[3]) if len(a) > 3 and a[3] else ""
        return self._create_semaphore(a[1] if len(a) > 1 else 0, a[2] if len(a) > 2 else 1, name, "CreateSemaphoreExW")

    def api_ReleaseSemaphore(self, a):
        handle = int(a[0] or 0)
        release = int(a[1] or 1) if len(a) > 1 else 1
        prev_ptr = int(a[2] or 0) if len(a) > 2 else 0
        st = self._semaphore_state.get(handle)
        if st is None:
            self._last_error = 6
            return 0
        if release <= 0 or st["count"] + release > st["max"]:
            self._last_error = 298
            return 0
        if prev_ptr:
            self._write_u32(prev_ptr, st["count"])
        st["count"] += release
        self._last_error = 0
        # 若已有线程挂起在该信号量上，唤醒一个并让它消耗一个计数。
        if self._parked_threads.get(handle) and st["count"] > 0:
            st["count"] -= 1
            if self._resume_parked_thread(handle):
                return 1
        return 1

    def api_OpenSemaphoreA(self, a):
        name = self._read_cstr(a[2]) if len(a) > 2 and a[2] else ""
        handle = self._named_semaphores.get(name) if name else None
        if handle is None:
            self._last_error = 2
            return 0
        return handle

    def api_InitializeCriticalSection(self, a):
        return 0

    def api_InitializeCriticalSectionAndSpinCount(self, a):
        return 1

    def api_EnterCriticalSection(self, a):
        return 0

    def api_LeaveCriticalSection(self, a):
        return 0

    def api_DeleteCriticalSection(self, a):
        return 0

    def api_TlsAlloc(self, a):
        slot = self._tls_next
        self._tls_next += 1
        return slot

    def api_TlsGetValue(self, a):
        return self._tls.get(a[0], 0)

    def api_TlsSetValue(self, a):
        self._tls[a[0]] = a[1]
        return 1

    def api_TlsFree(self, a):
        self._tls.pop(a[0], None)
        return 1

    def api_SetUnhandledExceptionFilter(self, a):
        return 0

    def api_UnhandledExceptionFilter(self, a):
        return 1

    # ---- 网络 / 下载 ----
    def api_URLDownloadToFileA(self, a):
        url = self._read_cstr(a[1])
        path = self._read_cstr(a[2])
        self._event("download", "URLDownloadToFileA", f"{url} → {path}", action="download", url=url, path=path)
        return 0

    def api_URLDownloadToFileW(self, a):
        url = self._read_wstr(a[1])
        path = self._read_wstr(a[2])
        self._event("download", "URLDownloadToFileW", f"{url} → {path}", action="download", url=url, path=path)
        return 0

    def api_URLDownloadToCacheFileA(self, a):
        url = self._read_cstr(a[1])
        self._event("download", "URLDownloadToCacheFileA", url, action="download", url=url)
        return 0

    def api_InternetOpenA(self, a):
        agent = self._read_cstr(a[0])
        self._event("network", "InternetOpenA", agent, action="open", agent=agent)
        return 0x900

    def api_InternetOpenW(self, a):
        self._event("network", "InternetOpenW", self._read_wstr(a[0]), action="open")
        return 0x900

    def api_InternetOpenUrlA(self, a):
        url = self._read_cstr(a[1])
        self._event("network", "InternetOpenUrlA", url, action="open_url", url=url)
        return 0x904

    def api_InternetOpenUrlW(self, a):
        url = self._read_wstr(a[1])
        self._event("network", "InternetOpenUrlW", url, action="open_url", url=url)
        return 0x904

    def api_InternetConnectA(self, a):
        host = self._read_cstr(a[1])
        port = a[2]
        self._event("network", "InternetConnectA", f"{host}:{port}", action="connect", host=host, port=int(port))
        return 0x908

    def api_HttpOpenRequestA(self, a):
        path = self._read_cstr(a[2])
        self._event("network", "HttpOpenRequestA", path, action="http_request", path=path)
        return 0x90C

    def api_HttpSendRequestA(self, a):
        return 1

    def api_InternetReadFile(self, a):
        if a[3]:
            self._write_u32(a[3], 0)
        return 1

    def api_InternetCloseHandle(self, a):
        return 1

    def api_WinHttpOpen(self, a):
        agent = self._read_wstr(a[0])
        self._event("network", "WinHttpOpen", agent, action="open", agent=agent)
        return 0x910

    def api_WinHttpConnect(self, a):
        host = self._read_wstr(a[1])
        port = a[2]
        self._event("network", "WinHttpConnect", f"{host}:{port}", action="connect", host=host, port=int(port))
        return 0x914

    def api_WinHttpOpenRequest(self, a):
        path = self._read_wstr(a[1])
        self._event("network", "WinHttpOpenRequest", path, action="http_request", path=path)
        return 0x918

    def api_WinHttpSendRequest(self, a):
        return 1

    def api_WinHttpReceiveResponse(self, a):
        return 1

    def api_WinHttpReadData(self, a):
        if a[3]:
            self._write_u32(a[3], 0)
        return 1

    def api_WinHttpCloseHandle(self, a):
        return 1

    def api_WSAStartup(self, a):
        if a[1]:
            self._write(a[1], b"\x02\x02")
        self._event("network", "WSAStartup", "初始化 Winsock 会话", action="startup")
        return 0

    def api_WSASocketA(self, a):
        self._event("network", "WSASocketA", f"af={a[0]} type={a[1]} proto={a[2]}", action="socket")
        return self._new_kernel_handle()

    def api_WSASocketW(self, a):
        self._event("network", "WSASocketW", f"af={a[0]} type={a[1]} proto={a[2]}", action="socket")
        return self._new_kernel_handle()

    def api_socket(self, a):
        self._event("network", "socket", f"af={a[0]} type={a[1]} proto={a[2]}", action="socket")
        return self._new_kernel_handle()

    def api_bind(self, a):
        # 本地 bind 只登记已绑定端口，不产生外联类行为事件（大量正常程序也会绑定）。
        return 0

    def _read_wsabufs(self, a, sample_bytes: int = 0):
        """读取 WSABUF 数组并返回待发送/接收的总字节数（及首段样本字节）。"""
        total = 0
        head = b""
        try:
            count = min(int(a[2] or 0), 64)
            base = int(a[1] or 0)
            stride = 16 if self.is64 else 8
            for i in range(count):
                raw = self._read(base + i * stride, stride)
                if not raw or len(raw) < stride:
                    break
                length = int.from_bytes(raw[0:4], "little")
                total += max(0, length)
                if sample_bytes and not head and length > 0:
                    ptr = int.from_bytes(raw[8:16] if self.is64 else raw[4:8], "little")
                    if ptr:
                        head = bytes(self._read(ptr, min(length, sample_bytes)) or b"")
        except Exception:
            pass
        if sample_bytes:
            return total, head
        return total

    def api_WSASend(self, a):
        total, head = self._read_wsabufs(a, 16)
        if len(head) >= 3 and head[0] == 0x16 and head[1] == 0x03:
            peer = getattr(self, "_socket_peers", {}).get(int(a[0] or 0), "")
            if peer:
                reported = getattr(self, "_tls_reported", None)
                if reported is None:
                    reported = set()
                    self._tls_reported = reported
                if peer not in reported:
                    reported.add(peer)
                    self._event(
                        "network", "WSASend", f"TLS 握手数据 -> {peer}",
                        action="tls_handshake", address=peer,
                    )
        if len(a) > 3 and a[3]:
            try:
                self._write_u32(int(a[3]), total)
            except Exception:
                pass
        if len(a) > 5 and a[5]:
            try:
                self._write(int(a[5]), (0).to_bytes(8, "little"))
            except Exception:
                pass
        return 0

    def api_WSARecv(self, a):
        if len(a) > 3 and a[3]:
            try:
                self._write_u32(int(a[3]), 0)
            except Exception:
                pass
        if len(a) > 4 and a[4]:
            try:
                self._write_u32(int(a[4]), 0)
            except Exception:
                pass
        if len(a) > 5 and a[5]:
            try:
                self._write(int(a[5]), (0).to_bytes(8, "little"))
            except Exception:
                pass
        return 0

    def _fill_sockaddr_out(self, addr_ptr, len_ptr, peer: int = 0):
        if not addr_ptr or not len_ptr:
            return 0
        try:
            cap = self._read_u32(int(len_ptr)) or 16
            if cap >= 16:
                # AF_INET + 127.0.0.1:0（本地/对端地址查询只需结构合法）
                sa = (2).to_bytes(2, "little") + (0).to_bytes(2, "big") + bytes([127, 0, 0, 1]) + b"\x00" * 8
                self._write(int(addr_ptr), sa[: min(cap, 16)])
            self._write_u32(int(len_ptr), 16)
        except Exception:
            pass
        return 0

    def api_getsockname(self, a):
        return self._fill_sockaddr_out(a[1] if len(a) > 1 else 0, a[2] if len(a) > 2 else 0)

    def api_getpeername(self, a):
        return self._fill_sockaddr_out(a[1] if len(a) > 1 else 0, a[2] if len(a) > 2 else 0, peer=1)

    def api_WSAIoctl(self, a):
        if len(a) >= 7:
            code = int(a[1] or 0) & 0xFFFFFFFF
            if code == 0x48000022:  # SIO_BASE_HANDLE
                if a[4] and int(a[5] or 0) >= 4:
                    self._write_u32(int(a[4]), int(a[0] or 0) & 0xFFFFFFFF)
                if a[6]:
                    self._write_u32(int(a[6]), 4)
                return 0
            if code == 0xC8000006:  # SIO_GET_EXTENSION_FUNCTION_POINTER
                guid = bytes(self._read(int(a[2] or 0), 16) or b"") if a[2] and int(a[3] or 0) >= 16 else b""
                ext = {
                    bytes.fromhex("b907a225f3dd60468ee976e58c74063e"): "ConnectEx",
                    bytes.fromhex("f17d36b5accbcf1195ca00805f48a192"): "AcceptEx",
                    bytes.fromhex("f27d36b5accbcf1195ca00805f48a192"): "GetAcceptExSockaddrs",
                    bytes.fromhex("f07d36b5accbcf1195ca00805f48a192"): "TransmitFile",
                }.get(guid)
                if ext and a[4] and int(a[5] or 0) >= 8:
                    self._write_ptr(int(a[4]), self._stub_for(ext))
                    if a[6]:
                        self._write_u32(int(a[6]), 8)
                    return 0
                self._last_error = 10045  # WSAEOPNOTSUPP：未知扩展不能当成功返回空函数指针
                return 0xFFFFFFFF
            if code in (0x8004667E, 0x8004667F):  # FIONBIO / FIONREAD
                if a[6]:
                    self._write_u32(int(a[6]), 4 if code == 0x8004667E else 0)
                return 0
        return 0

    def api_ConnectEx(self, a):
        # ConnectEx(SOCKET, const sockaddr*, int, PVOID, DWORD, LPDWORD, LPOVERLAPPED)
        raw = self._read(int(a[1] or 0), 16) or b"" if len(a) > 1 and a[1] else b""
        address = ""
        if len(raw) >= 8:
            family = int.from_bytes(raw[0:2], "little")
            port = int.from_bytes(raw[2:4], "big")
            if family == 2:
                address = f"{raw[4]}.{raw[5]}.{raw[6]}.{raw[7]}:{port}"
        self._event("network", "ConnectEx", address or "sockaddr", action="connect", address=address)
        if address:
            peers = getattr(self, "_socket_peers", None)
            if peers is None:
                peers = {}
                self._socket_peers = peers
            peers[int(a[0] or 0)] = address
        if len(a) > 5 and a[5]:
            self._write_u32(int(a[5]), 0)
        if len(a) > 6 and a[6]:
            # 同步成功：OVERLAPPED.Internal 写 STATUS_SUCCESS，避免被误读为挂起。
            try:
                self._write(int(a[6]), (0).to_bytes(8, "little"))
            except Exception:
                pass
        return 1

    def api_SetFileCompletionNotificationModes(self, a):
        return 1

    def api__access(self, a):
        path = self._read_cstr(a[0])
        key = path.replace("/", "\\").lower()
        if self._is_known_dir(path) or key in self._virtual_files or key.rsplit("\\", 1)[-1] == (self.name or "").lower():
            return 0
        self._last_error = 2
        return 0xFFFFFFFF

    def api_connect(self, a):
        raw = self._read(a[1], 16) or b""
        address = ""
        if len(raw) >= 8:
            family = int.from_bytes(raw[0:2], "little")
            port = int.from_bytes(raw[2:4], "big")
            if family == 2 and len(raw) >= 8:
                address = f"{raw[4]}.{raw[5]}.{raw[6]}.{raw[7]}:{port}"
        self._event("network", "connect", address or "sockaddr", action="connect", address=address)
        if address:
            peers = getattr(self, "_socket_peers", None)
            if peers is None:
                peers = {}
                self._socket_peers = peers
            peers[int(a[0] or 0)] = address
        return 0

    def api_send(self, a):
        return a[2]

    def api_recv(self, a):
        if a[3]:
            self._write_u32(a[3], 0)
        return 0

    def api_closesocket(self, a):
        return 0

    def api_gethostbyname(self, a):
        host = self._read_cstr(a[0])
        self._event("network", "gethostbyname", host, action="dns", host=host)
        return 0

    def api_inet_addr(self, a):
        # inet_addr 返回 32 位网络序地址：内存中字节序按 a.b.c.d 存放，
        # 作为小端整数读出的值即 a | b<<8 | c<<16 | d<<24。
        text = (self._read_cstr(a[0]) or "").strip()
        if text:
            try:
                parts = [int(p, 10) for p in text.split(".")]
                if len(parts) == 4 and all(0 <= p <= 255 for p in parts):
                    return (parts[0] | (parts[1] << 8) | (parts[2] << 16) | (parts[3] << 24)) & 0xFFFFFFFF
            except Exception:
                pass
        return 0xFFFFFFFF

    # ---- 加密 ----
    def api_CryptAcquireContextA(self, a):
        if a[0]:
            self._write_ptr(a[0], 0x990)
        self._event("crypto", "CryptAcquireContextA", "获取加密服务提供者", action="acquire")
        return 1

    def api_CryptGenKey(self, a):
        if a[3]:
            self._write_ptr(a[3], 0x994)
        self._event("crypto", "CryptGenKey", f"算法 0x{a[1]:x}", action="gen_key", algorithm=a[1])
        return 1

    def api_CryptEncrypt(self, a):
        self._event("crypto", "CryptEncrypt", "加密数据", action="encrypt")
        return 1

    def api_CryptDecrypt(self, a):
        self._event("crypto", "CryptDecrypt", "解密数据", action="decrypt")
        return 1

    def api_CryptDestroyKey(self, a):
        return 1

    def api_CryptReleaseContext(self, a):
        return 1

    def api_CryptImportKey(self, a):
        if a[4]:
            self._write_ptr(a[4], 0x998)
        return 1

    def api_CryptExportKey(self, a):
        if a[5]:
            self._write_u32(a[5], 0)
        return 1

    # ---- 证书/签名校验（大量安装器/载荷会先做 Authenticode 校验）----
    def api_CertOpenSystemStoreA(self, a):
        return 0x2201

    def api_CertOpenSystemStoreW(self, a):
        return 0x2201

    def api_CertOpenStore(self, a):
        return 0x2201

    def api_CertCloseStore(self, a):
        return 1

    def api_CryptQueryObject(self, a):
        # BOOL CryptQueryObject(dwObjectType, pvObject, dwExpectedContentTypeFlags,
        #   dwExpectedFormatTypeFlags, dwFlags, pdwMsgAndCertEncodingType,
        #   pdwContentType, pdwFormatType, phCertStore, phMsg, ppvContext)
        def out_u32(idx, value):
            if len(a) > idx and a[idx]:
                try:
                    self._write_u32(a[idx], value)
                except Exception:
                    pass
        out_u32(5, 0x10001)  # X509_ASN_ENCODING | PKCS_7_ASN_ENCODING
        out_u32(6, 2)        # CERT_QUERY_CONTENT_CERT
        out_u32(7, 1)        # CERT_QUERY_FORMAT_BINARY
        if len(a) > 8 and a[8]:
            try:
                self._write_ptr(a[8], 0x2201)
            except Exception:
                pass
        if len(a) > 9 and a[9]:
            try:
                self._write_ptr(a[9], 0x2202)
            except Exception:
                pass
        if len(a) > 10 and a[10]:
            try:
                self._write_ptr(a[10], 0)
            except Exception:
                pass
        return 1

    def api_CryptMsgGetParam(self, a):
        # BOOL CryptMsgGetParam(hCryptMsg, dwParamType, dwIndex, pvData, pcbData)
        param_type = int(a[1] or 0) if len(a) > 1 else 0
        data_ptr = int(a[3] or 0) if len(a) > 3 else 0
        size_ptr = int(a[4] or 0) if len(a) > 4 else 0
        # 直接返回 DWORD 的计数类参数（CERT_COUNT=11 / CRL_COUNT=12 / VERSION=14）。
        if param_type in (11, 12, 14):
            value = 1 if param_type in (11, 14) else 0
            if data_ptr:
                try:
                    self._write_u32(data_ptr, value)
                except Exception:
                    pass
            if size_ptr:
                try:
                    self._write_u32(size_ptr, 4)
                except Exception:
                    pass
            return 1
        want = 0
        if size_ptr:
            try:
                raw = self._read(size_ptr, 4)
                if raw and len(raw) == 4:
                    want = int.from_bytes(raw, "little")
            except Exception:
                want = 0
        size = 0x80 if param_type in (5, 6, 7, 8, 9, 10, 13) else 0x40
        if data_ptr:
            try:
                # 至少写满调用方请求的长度（用 0 填充一个可解析的占位结构）。
                self._write(data_ptr, bytes(min(want, 0x400)))
            except Exception:
                pass
            if size_ptr:
                try:
                    self._write_u32(size_ptr, size)
                except Exception:
                    pass
        elif size_ptr:
            try:
                self._write_u32(size_ptr, size)
            except Exception:
                pass
        return 1

    def api_CertFindAttribute(self, a):
        # PCRYPT_ATTRIBUTE CertFindAttribute(LPCSTR pszObjId, DWORD cAttr, CRYPT_ATTRIBUTE rgAttr[])
        # 返回可解引用的占位 CRYPT_ATTRIBUTE：pszObjId=入参、cValue=1、
        # rgValue 指向一个 {cbData,pbData} 描述符，pbData 指向可读占位数据。
        obj_id = int(a[0] or 0) if len(a) > 0 else 0
        base = self._scratch_ptr("cert_attr", 0x80)
        if not base:
            return 0
        blob = base + 0x20
        data_ptr = base + 0x40
        try:
            self._write_u32(base, obj_id & 0xFFFFFFFF)
            self._write_u32(base + 4, 1)
            self._write_u32(base + 8, blob & 0xFFFFFFFF)
            self._write_u32(blob, 0x40)
            self._write_u32(blob + 4, data_ptr & 0xFFFFFFFF)
            self._write(data_ptr, b"\x00" * 0x40)
        except Exception:
            return 0
        return base

    def api_CertCreateCertificateContext(self, a):
        # PCCERT_CONTEXT CertCreateCertificateContext(DWORD dwCertEncodingType,
        #     const BYTE *pbCertEncoded, DWORD cbCertEncoded)
        enc = int(a[0] or 0) if len(a) > 0 else 0x10001
        pb = int(a[1] or 0) if len(a) > 1 else 0
        cb = int(a[2] or 0) if len(a) > 2 else 0
        ptr = self._scratch_ptr("cert_ctx", 24)
        if not ptr:
            return 0
        try:
            self._write_u32(ptr, enc & 0xFFFFFFFF)
            self._write_u32(ptr + 4, pb & 0xFFFFFFFF)
            self._write_u32(ptr + 8, cb & 0xFFFFFFFF)
            self._write_u32(ptr + 12, 0)
            self._write_u32(ptr + 16, 0x2201)
        except Exception:
            return 0
        return ptr

    def api_CertFreeCertificateContext(self, a):
        return 1

    def api_CertAddCertificateContextToStore(self, a):
        # BOOL CertAddCertificateContextToStore(hCertStore, pCertContext,
        #     dwAddDisposition, ppStoreContext)
        if len(a) > 3 and a[3]:
            try:
                self._write_ptr(a[3], int(a[1] or 0))
            except Exception:
                pass
        return 1

    def api_ShOpenVerbApplicationW(self, a):
        # ClickOnce 启动入口（dfshim.ShOpenVerbApplicationW）：记录执行行为并返回 S_OK。
        self._event("process", "ShOpenVerbApplicationW", "ClickOnce 应用激活", action="execute")
        return 0

    def api_CertDuplicateCertificateContext(self, a):
        return int(a[0] or 0) if len(a) > 0 else 0

    def api_SetSearchPathMode(self, a):
        # BOOL SetSearchPathMode(DWORD Flags) — 合法 flags 低 16 位必须为
        # BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE(1)；成功返回 TRUE。
        return 1

    # ---- 补充：系统信息/安全描述符/版本资源/GUI 小桩（保持 stdcall 栈平衡）----
    def api_GetTokenInformation(self, a):
        info_class = int(a[1] or 0) if len(a) > 1 else 0
        buf = int(a[2] or 0) if len(a) > 2 else 0
        cb = int(a[3] or 0) if len(a) > 3 else 0
        if len(a) > 4 and a[4]:
            try:
                self._write_u32(a[4], 4 if info_class in (18, 20) else 0x40)
            except Exception:
                pass
        elevated = bool(getattr(self, "_elevated", False))
        if info_class == 20:  # TokenElevation: TOKEN_ELEVATION.TokenIsElevated (DWORD)
            if buf and cb >= 4:
                self._write_u32(buf, 1 if elevated else 0)
                return 1
            self._last_error = 122
            return 0
        if info_class == 18:  # TokenElevationType: TokenElevationTypeDefault/Full/Limited
            if buf and cb >= 4:
                self._write_u32(buf, 2 if elevated else 3)
                return 1
            self._last_error = 122
            return 0
        if buf and cb >= 0x40:
            try:
                self._write(buf, b"\x00" * 0x40)
                self._write_u32(buf, 1)
            except Exception:
                pass
        return 1

    def _fake_com_clsid_supported(self, clsid_ptr: int) -> bool:
        """已知可最小模拟的 COM 组件 CLSID 判断。

        只对窗体常用的 WebBrowser(Shell.Explorer) 控件返回最小假对象；
        其余 CLSID（WMI、Shell.Application 等）仍如实返回 CLASSNOTREG，让
        程序走自己的失败回退分支，避免返回空壳接口触发空指针崩溃。
        """
        if not clsid_ptr:
            return False
        raw = self._read(int(clsid_ptr), 16)
        if not raw or len(raw) < 16:
            return False
        return raw == bytes.fromhex("61f956880a34d011a96b00c04fd705a2")

    def api_CoCreateInstanceEx(self, a):
        # (rclsid, pUnkOuter, dwClsContext, pServerInfo, cmq, pResults)
        if not self._fake_com_clsid_supported(int(a[0] or 0)):
            return 0x80040154
        obj = self._fake_com_object()
        cmq = int(a[4] or 0) if len(a) > 4 else 0
        results = int(a[5] or 0) if len(a) > 5 else 0
        if results and obj:
            ptr = 8 if self.is64 else 4
            stride = 24 if self.is64 else 12
            for i in range(min(cmq, 8)):
                base = results + i * stride
                if ptr == 8:
                    self._write_ptr(base + 8, obj)
                    self._write_u32(base + 16, 0)
                else:
                    self._write_u32(base + 4, obj)
                    self._write_u32(base + 8, 0)
        return 0 if obj else 0x80040154

    def api_GetFileVersionInfoSizeA(self, a):
        self._last_error = 1814
        return 0

    def api_GetFileVersionInfoA(self, a):
        return 0

    def api_VerQueryValueA(self, a):
        if len(a) > 3 and a[3]:
            try:
                self._write_u32(a[3], 0)
            except Exception:
                pass
        return 0

    def _write_service_config(self, a, wide: bool, api: str) -> int:
        handle = int(a[0] or 0)
        buf = int(a[1] or 0) if len(a) > 1 else 0
        cbsize = int(a[2] or 0) if len(a) > 2 else 0
        needed_ptr = int(a[3] or 0) if len(a) > 3 else 0
        svc = self._service_by_handle(handle)
        if svc is None:
            self._last_error = 1060
            return 0
        ptr = 8 if self.is64 else 4
        if ptr == 8:
            size = 64
            off_bin, off_load, off_tag, off_dep, off_start, off_disp = 16, 24, 32, 40, 48, 56
        else:
            size = 36
            off_bin, off_load, off_tag, off_dep, off_start, off_disp = 12, 16, 20, 24, 28, 32
        if needed_ptr:
            try:
                self._write_u32(needed_ptr, size)
            except Exception:
                pass
        if not buf or cbsize < size:
            self._last_error = 122  # ERROR_INSUFFICIENT_BUFFER
            return 0
        name = str(svc.get("name") or "")
        binary = str(svc.get("binary") or "") or (
            r"C:\Windows\System32\svchost.exe -k netsvcs"
        )
        enc = "utf-16le" if wide else "ascii"
        def alloc_str(text: str) -> int:
            raw = (text + "\0").encode(enc, errors="ignore")
            addr = self._alloc(len(raw) + 16, 0x04)
            if addr:
                try:
                    self._write(addr, raw)
                except Exception:
                    pass
            return addr
        try:
            self._write(buf, bytes(size))
            self._write_u32(buf, 0x10)          # SERVICE_WIN32_OWN_PROCESS
            self._write_u32(buf + 4, 2)         # SERVICE_AUTO_START
            self._write_u32(buf + 8, 1)         # SERVICE_ERROR_NORMAL
            self._write_u32(buf + off_bin, alloc_str(binary))
            self._write_u32(buf + off_load, 0)
            self._write_u32(buf + off_tag, 0)
            self._write_u32(buf + off_dep, 0)
            self._write_u32(buf + off_start, alloc_str("LocalSystem"))
            self._write_u32(buf + off_disp, alloc_str(name))
        except Exception:
            return 0
        return 1

    def api_QueryServiceConfigW(self, a):
        return self._write_service_config(a, True, "QueryServiceConfigW")

    def api_QueryServiceConfigA(self, a):
        return self._write_service_config(a, False, "QueryServiceConfigA")

    def api_MessageBoxIndirectA(self, a):
        return 1

    def api_MessageBoxIndirectW(self, a):
        return 1

    def api_LoadAcceleratorsA(self, a):
        return 0x2601

    def api_GetDlgItem(self, a):
        hwnd = self._win_find_child(int(a[0] or 0), int(a[1] or 0))
        if hwnd:
            return hwnd
        return 0x2701 if a and a[0] else 0

    def api_SetDlgItemTextA(self, a):
        hwnd = self._win_find_child(int(a[0] or 0), int(a[1] or 0))
        text = self._read_cstr(int(a[2] or 0), 256) if a[2] else ""
        if hwnd:
            self._win_set_text(hwnd, text)
        if text:
            self._record_strings("SetDlgItemTextA", text)
        return 1

    def api_SetDlgItemTextW(self, a):
        hwnd = self._win_find_child(int(a[0] or 0), int(a[1] or 0))
        text = self._read_wstr(int(a[2] or 0), 256) if a[2] else ""
        if hwnd:
            self._win_set_text(hwnd, text)
        if text:
            self._record_strings("SetDlgItemTextW", text)
        return 1

    def api_GetDlgItemTextA(self, a):
        hwnd = self._win_find_child(int(a[0] or 0), int(a[1] or 0))
        text = self._win_title_for(hwnd) if hwnd else ""
        cap = int(a[3] or 0) if len(a) > 3 else 0
        if len(a) > 2 and a[2] and cap > 0:
            self._write_cstr(int(a[2]), text[:max(0, cap - 1)], cap, wide=False)
        return len(text[:max(0, cap - 1)]) if cap > 0 else len(text)

    def api_GetDlgItemTextW(self, a):
        hwnd = self._win_find_child(int(a[0] or 0), int(a[1] or 0))
        text = self._win_title_for(hwnd) if hwnd else ""
        cap = int(a[3] or 0) if len(a) > 3 else 0
        if len(a) > 2 and a[2] and cap > 0:
            self._write_cstr(int(a[2]), text[:max(0, cap - 1)], cap, wide=True)
        return len(text[:max(0, cap - 1)]) if cap > 0 else len(text)

    def api_SetDlgItemInt(self, a):
        hwnd = self._win_find_child(int(a[0] or 0), int(a[1] or 0))
        if hwnd:
            self._win_set_text(hwnd, str(int(a[2] or 0) & 0xFFFFFFFF))
        return 1

    def api_GetDlgItemInt(self, a):
        hwnd = self._win_find_child(int(a[0] or 0), int(a[1] or 0))
        text = self._win_title_for(hwnd) if hwnd else ""
        try:
            val = int(text.strip(), 10)
        except Exception:
            val = 0
        return val & 0xFFFFFFFF

    def api_CheckDlgButton(self, a):
        hwnd = self._win_find_child(int(a[0] or 0), int(a[1] or 0))
        if hwnd:
            self._windows[hwnd].setdefault("attrs", {})["checked"] = int(a[2] or 0)
        return 1

    def api_IsDlgButtonChecked(self, a):
        hwnd = self._win_find_child(int(a[0] or 0), int(a[1] or 0))
        return int((self._windows.get(hwnd) or {}).get("attrs", {}).get("checked", 0)) if hwnd else 0

    def api_GetNextDlgTabItem(self, a):
        parent = int(a[0] or 0)
        w = self._windows.get(parent) or {}
        ch = w.get("children") or []
        if not ch:
            return int(a[1] or 0)
        cur = int(a[1] or 0)
        idx = next((i for i, c in enumerate(ch) if int(c.get("hwnd") or 0) == cur), -1)
        step = -1 if a[2] else 1
        return int(ch[(idx + step) % len(ch)].get("hwnd") or 0)

    def api_GlobalHandle(self, a):
        return int(a[0] or 0) if a else 0

    def api_InitializeSecurityDescriptor(self, a):
        return 1

    def api_SetSecurityDescriptorDacl(self, a):
        return 1

    def api_SetEntriesInAclW(self, a):
        return 0

    def api_SetEntriesInAclA(self, a):
        return 0

    def api_BuildExplicitAccessWithNameW(self, a):
        return 0

    def api_GetNamedSecurityInfoW(self, a):
        return 5

    def api_SetNamedSecurityInfoW(self, a):
        return 5

    def api_FindResourceExA(self, a):
        return 0

    def api_CreateIoCompletionPort(self, a):
        return 0x2801

    def api_PathCompactPathA(self, a):
        if len(a) > 2 and a[1] and a[2]:
            src = self._read_cstr(a[1])
            dst = src if len(src) <= a[2] - 1 else src[: max(1, a[2] - 4)] + "..."
            self._write_cstr(a[2], dst, a[2])
            return 1
        return 0

    def api_SetRect(self, a):
        if len(a) >= 5 and a[0]:
            try:
                self._write(a[0], b"".join(int(v).to_bytes(4, "little", signed=False) for v in a[1:5]))
            except Exception:
                pass
        return 1

    def api_ImageList_Create(self, a):
        return 0x2901

    def api_ImageList_Read(self, a):
        # Delphi VCL 窗体流从 DFM 反序列化 TImageList 时调用；返回 0 会抛
        # "Failed to read ImageList data from stream" 并中止整个窗体创建。
        return 0x2901

    def api_ImageList_Destroy(self, a):
        return 1

    def api_ImageList_GetImageCount(self, a):
        return 1

    def api_ImageList_Add(self, a):
        return 0

    def api_ImageList_AddMasked(self, a):
        return 0

    def api_ImageList_ReplaceIcon(self, a):
        return 0

    def api_ImageList_GetIconSize(self, a):
        if len(a) > 1 and a[1]:
            self._write_u32(a[1], 16)
        if len(a) > 2 and a[2]:
            self._write_u32(a[2], 16)
        return 1

    def api_ImageList_SetIconSize(self, a):
        return 1

    def api_ImageList_SetBkColor(self, a):
        return 0xFFFFFF

    def api_ImageList_Draw(self, a):
        return 1

    def api_ImageList_DrawEx(self, a):
        return 1

    def api_CreateBrushIndirect(self, a):
        return 0x1501

    def api_UnrealizeObject(self, a):
        return 1

    def api_CreateStreamOnHGlobal(self, a):
        stream = self._fake_istream()
        ppstm = int(a[2] or 0) if len(a) > 2 else 0
        if stream and ppstm:
            self._write_ptr(ppstm, stream)
            return 0
        if ppstm:
            self._write_ptr(ppstm, 0)
        return 0x80004005

    def api_GetHGlobalFromStream(self, a):
        phglobal = int(a[1] or 0) if len(a) > 1 else 0
        if phglobal:
            self._write_ptr(phglobal, 0x6001)
        return 0

    def api_SHGetDesktopFolder(self, a):
        if a and a[0]:
            try:
                self._write_ptr(a[0], 0)
            except Exception:
                pass
        return 0x80004005

    def api_GetSidLengthRequired(self, a):
        return 16

    def api_FormatMessageW(self, a):
        return 0

    def api_FormatMessageA(self, a):
        return 0

    def api_ProcessIdToSessionId(self, a):
        if len(a) > 1 and a[1]:
            try:
                self._write_u32(a[1], 1)
            except Exception:
                pass
        return 1

    def api_GetProcessGroupAffinity(self, a):
        if len(a) > 2 and a[2]:
            try:
                self._write(a[1], b"\x01\x00")
            except Exception:
                pass
        return 1

    def api_IsProcessInJob(self, a):
        if len(a) > 2 and a[2]:
            try:
                self._write_u32(a[2], 0)
            except Exception:
                pass
        return 1

    def api_QueryInformationJobObject(self, a):
        return 0

    def api_GetNumaHighestNodeNumber(self, a):
        if a and a[0]:
            try:
                self._write_u32(a[0], 0)
            except Exception:
                pass
        return 1

    def api_GetLargePageMinimum(self, a):
        return 0x200000

    def api_CreateMemoryResourceNotification(self, a):
        return 0x2A01

    def api_WaitForMultipleObjects(self, a):
        # WaitForMultipleObjects(nCount, lpHandles, bWaitAll, dwMilliseconds)
        ncount = int(a[0] or 0)
        arr = int(a[1] or 0)
        wait_all = bool(a[2]) if len(a) > 2 else False
        timeout = int(a[3] or 0) & 0xFFFFFFFF if len(a) > 3 else 0xFFFFFFFF
        if self._is_go_binary and 0 < ncount <= 8 and arr and not wait_all:
            ptr = 8 if self.is64 else 4
            handles: list[int] = []
            for idx in range(ncount):
                try:
                    handles.append(int(self._read_ptr(arr + idx * ptr)))
                except Exception:
                    handles.append(0)
            for idx, handle in enumerate(handles):
                st = self._event_state.get(handle)
                if st is not None and st.get("signaled"):
                    if not st.get("manual"):
                        st["signaled"] = False
                    return idx
            if timeout != 0xFFFFFFFF:
                self._virtual_ms += min(timeout, 60_000)
                self._sync_kuser_clock()
                return 0x102
            if self._pending_threads and self._flush_pending_thread(0, 4):
                return 0
            if self._thread_depth > 0:
                for handle in handles:
                    if handle in self._event_state:
                        if self._suspend_current_thread(handle):
                            return 0
                        break
            return 0
        # 非 Go 程序的真实事件对象等待：旧桩无条件返回 WAIT_OBJECT_0（0），会让
        # 等待事件置位的守护/安装器主循环误以为事件已触发，反复重新注册设备/启动
        # 子进程直至 API 预算耗尽，进而被误判为 API 刷屏。这里按事件对象的真实
        # 置位状态返回索引；未置位时允许一次工作线程运行，随后按超时返回
        # WAIT_TIMEOUT（0x102），让正常的轮询/退出路径继续。
        if not self._is_go_binary and 0 < ncount <= 16 and arr:
            ptr = 8 if self.is64 else 4
            handles: list[int] = []
            for idx in range(ncount):
                try:
                    handles.append(int(self._read_ptr(arr + idx * ptr)))
                except Exception:
                    handles.append(0)
            if handles and all(h in self._event_state for h in handles):
                def _signaled_wfm():
                    signaled = [
                        idx for idx, h in enumerate(handles)
                        if self._event_state[h].get("signaled")
                    ]
                    if wait_all:
                        if len(signaled) == len(handles):
                            for h in handles:
                                if not self._event_state[h].get("manual"):
                                    self._event_state[h]["signaled"] = False
                            return 0
                        return None
                    if signaled:
                        idx = signaled[0]
                        if not self._event_state[handles[idx]].get("manual"):
                            self._event_state[handles[idx]]["signaled"] = False
                        return idx
                    return None

                ready = _signaled_wfm()
                if ready is not None:
                    return ready
                if self._pending_threads:
                    if self._flush_pending_thread(0x102, 4):
                        ready = _signaled_wfm()
                        if ready is not None:
                            return ready
                if timeout == 0:
                    return 0x102
                self._wait_event_once("WaitForMultipleObjects", f"n={ncount}")
                top = self._reentry_stack[-1] if self._reentry_stack else None
                if (
                    not wait_all
                    and self._thread_depth > 0
                    and top is not None
                    and top.get("kind") == "thread"
                    and top.get("own_stack") is True
                ):
                    if self._suspend_current_thread(handles[0], wait_handles=handles):
                        return 0
                waited = 1000 if timeout == 0xFFFFFFFF else min(int(timeout), 24 * 3600 * 1000)
                self._virtual_ms += waited
                self._timed_wait_ms += waited
                self._sync_kuser_clock()
                if timeout == 0xFFFFFFFF or self._timed_wait_ms >= int(self.budget.max_seconds * 1000):
                    self._stop("virtual_wait_budget")
                return 0x102
        if self._flush_pending_thread(0, 4):
            return 0
        if self._is_go_binary and self._thread_depth > 0 and self._reentry_stack:
            top = self._reentry_stack[-1]
            if top.get("kind") == "thread" and self._abort_thread("go_thread_park", self._pc()):
                self._reentry_started = True
                return 0
        return 0

    def api_WaitForMultipleObjectsEx(self, a):
        return self.api_WaitForMultipleObjects(a)

    def api_PathRemoveArgsA(self, a):
        if a and a[0]:
            raw = self._read_cstr(a[0])
            cut = raw.find(" ")
            if cut >= 0:
                self._write_cstr(a[0], raw[:cut], cut + 1)
        return 0

    def api_PathUnquoteSpacesA(self, a):
        if a and a[0]:
            raw = self._read_cstr(a[0])
            if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
                self._write_cstr(a[0], raw[1:-1], len(raw) * 2 + 1)
        return 0

    def api_PathUnquoteSpacesW(self, a):
        return 0

    def api_UuidToStringA(self, a):
        if len(a) > 1 and a[1]:
            try:
                buf = self._alloc(80)
                if buf:
                    self._write_cstr(buf, "{00000000-0000-0000-0000-000000000000}", 80)
                    self._write_ptr(a[1], buf)
            except Exception:
                pass
        return 0

    def api_GetWindowDC(self, a):
        return 0x1234

    def api_DllGetVersion(self, a):
        if a and a[0]:
            try:
                self._write_u32(a[0] + 4, 0x000A0000)
                self._write_u32(a[0] + 8, 0)
                self._write_u32(a[0] + 12, 0)
            except Exception:
                pass
        return 0

    def api_NtWriteFile(self, a):
        return 0

    def api_NtReadFile(self, a):
        return 0xC0000008

    def api_Netbios(self, a):
        return 0

    def api_ExAllocatePoolWithTag(self, a):
        return self._alloc(max(16, int(a[1] or 0) if len(a) > 1 else 16))

    def api_ExAllocatePool(self, a):
        return self._alloc(max(16, int(a[0] or 0) if a else 16))

    def api_GetCaretBlinkTime(self, a):
        return 500

    def api_CreateWaitableTimerA(self, a):
        return 0x2B01

    def api_CreateWaitableTimerW(self, a):
        return 0x2B01

    def api_IsThemeActive(self, a):
        return 0

    def api_GetQueuedCompletionStatus(self, a):
        if len(a) > 4 and a[4]:
            try:
                self._write_u32(a[4], 0)
            except Exception:
                pass
        if len(a) > 1 and a[1]:
            try:
                self._write_u32(a[1], 0)
            except Exception:
                pass
        if len(a) > 3:
            try:
                wait_ms = int(a[3] or 0) & 0xFFFFFFFF
                if 0 < wait_ms <= 60_000:
                    self._virtual_ms += wait_ms
                    self._sync_kuser_clock()
            except Exception:
                pass
        try:
            self._last_error = 258
        except Exception:
            pass
        return 0

    def api_GetQueuedCompletionStatusEx(self, a):
        # 无完成包可取出时等待 dwMilliseconds 后超时返回 FALSE + WAIT_TIMEOUT（258），
        # 而不是未设置 LastError 的失败返回（errno=0）。Go 运行时会因 errno=0 判定
        # IOCP 异常直接 fatal 并输出整段 runtime stack，既偏离真实行为也会造成误报。
        # 等待完成包：若有关联的等待定时器已到期，按 OVERLAPPED_ENTRY 投递一条
        # 完成记录（KeyContext=注册的 key，Overlapped=NULL）。Go 运行时据此识别
        # 定时器唤醒并重新调度；否则只按超时返回会陷入 SetWaitableTimer 重试空转。
        assoc = getattr(self, "_wait_completion_assoc", None)
        if assoc:
            try:
                wh = next(iter(assoc))
                key, deadline = assoc.pop(wh)
                now = int(getattr(self, "_virtual_ms", 0))
                if deadline > now:
                    self._virtual_ms = deadline
                    self._sync_kuser_clock()
                if len(a) > 1 and a[1]:
                    entry = int(key & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") + b"\x00" * 24
                    self._write(int(a[1]), entry)
                if len(a) > 3 and a[3]:
                    self._write_u32(int(a[3]), 1)
                self._last_error = 0
                return 1
            except Exception:
                pass
        if len(a) > 3 and a[3]:
            try:
                self._write_u32(a[3], 0)
            except Exception:
                pass
        if len(a) > 4:
            try:
                wait_ms = int(a[4] or 0) & 0xFFFFFFFF
                if 0 < wait_ms <= 60_000:
                    self._virtual_ms += wait_ms
                    self._sync_kuser_clock()
            except Exception:
                pass
        try:
            self._last_error = 258
        except Exception:
            pass
        return 0

    def api_WritePrivateProfileStringA(self, a):
        return 1

    def api_WritePrivateProfileStringW(self, a):
        return 1

    def api_GetPrivateProfileIntW(self, a):
        return int(a[3] or 0) if len(a) > 3 else 0

    def api_FindFirstUrlCacheEntryA(self, a):
        return 0

    def api_QueryFullProcessImageNameW(self, a):
        if len(a) > 3 and a[2] and a[3]:
            path = f"C:\\dreamav\\{self.name}"
            try:
                cap = self._read_u32(a[3]) or 260
                cap = min(max(1, cap), 1024)
                self._write_cstr(a[2], path, cap, wide=True)
                self._write_u32(a[3], len(path))
            except Exception:
                pass
            return 1
        return 0

    def api_K32GetProcessImageFileNameW(self, a):
        if len(a) > 2 and a[1]:
            path = f"\\Device\\HarddiskVolume1\\dreamav\\{self.name}"
            try:
                cap = min(max(1, self._read_u32(a[2]) if a[2] < 0x10000000 else 260), 1024)
                self._write_cstr(a[1], path, cap, wide=True)
            except Exception:
                pass
            return len(path)
        return 0

    def api_GetModuleFileNameExA(self, a):
        if len(a) > 2 and a[2]:
            path = f"C:\\dreamav\\{self.name}"
            try:
                self._write_cstr(a[2], path, max(1, int(a[3] or 260)))
            except Exception:
                pass
            return len(path)
        return 0

    def api_GetModuleFileNameExW(self, a):
        if len(a) > 2 and a[2]:
            path = f"C:\\dreamav\\{self.name}"
            try:
                self._write_cstr(a[2], path, max(1, int(a[3] or 260)), wide=True)
            except Exception:
                pass
            return len(path)
        return 0

    def api_Process32FirstW(self, a):
        return 0

    def api_Process32NextW(self, a):
        return 0

    def api_GetSystemFirmwareTable(self, a):
        return 0

    def api_BCryptOpenAlgorithmProvider(self, a):
        algo = self._read_wstr(a[1]) if a[1] else ""
        if a[0]:
            self._write_ptr(a[0], 0x9A0)
        self._event("crypto", "BCryptOpenAlgorithmProvider", algo, action="open", algorithm=algo)
        return 0

    def api_BCryptEncrypt(self, a):
        size = int(a[2]) if len(a) > 2 else 0
        self._event("crypto", "BCryptEncrypt", "BCrypt 加密", action="encrypt", size=size)
        if len(a) > 8 and a[8]:
            self._write_u32(a[8], size & 0xFFFFFFFF)
        return 0

    def api_BCryptDecrypt(self, a):
        # 第 3 个参数 cbInput 是待解密数据长度；记录它可区分「单块密钥/配置解密」
        # 与「大块内存数据批量解密」（勒索/嵌入式载荷解包）。
        size = int(a[2]) if len(a) > 2 else 0
        self._event("crypto", "BCryptDecrypt", "BCrypt 解密", action="decrypt", size=size)
        if len(a) > 8 and a[8]:
            self._write_u32(a[8], size & 0xFFFFFFFF)
        return 0

    def api_BCryptGenRandom(self, a):
        if a[1]:
            self._write(a[1], b"\x41" * min(a[2], 4096))
        return 0

    # ---- 资源 ----
    def api_FindResourceA(self, a):
        return self._find_resource(a, wide=False)

    def api_FindResourceW(self, a):
        return self._find_resource(a, wide=True)

    def _find_resource(self, a, wide: bool) -> int:
        self._parse_resources()
        name = self._read_wstr(a[1]) if wide and a[1] and a[1] > 0xFFFF else self._read_cstr(a[1]) if a[1] and a[1] > 0xFFFF else a[1]
        rtype = self._read_wstr(a[2]) if wide and a[2] and a[2] > 0xFFFF else self._read_cstr(a[2]) if a[2] and a[2] > 0xFFFF else a[2]
        norm_name = self._norm_resource_key(name)
        norm_type = self._norm_resource_key(rtype)
        candidates = [(norm_type, norm_name), (rtype, name), (str(rtype), str(name))]
        for key in candidates:
            if key in self._resources:
                rva, size = self._resources[key]
                token = self._resource_next
                self._resource_next += 1
                self._resource_tokens[token] = (rva, size)
                self._event(
                    "resource",
                    "FindResource",
                    f"type={rtype} name={name}",
                    action="find",
                    name=str(name),
                    rtype=str(rtype),
                    size=size,
                )
                return token
        self._event("resource", "FindResource", f"未找到 type={rtype} name={name}", action="miss")
        return 0

    def api_LoadResource(self, a):
        token = a[1]
        if token in self._resource_tokens:
            rva, size = self._resource_tokens[token]
            self._event("resource", "LoadResource", f"size={size}", action="load", size=size)
            return (self.image_base + rva) & ((1 << (64 if self.is64 else 32)) - 1)
        return 0

    def api_SizeofResource(self, a):
        token = a[1]
        if token in self._resource_tokens:
            return self._resource_tokens[token][1]
        return 0

    def api_LockResource(self, a):
        return a[0]

    def api_FreeResource(self, a):
        return 1

    # ---- 其它 ----
    def api_GetStdHandle(self, a):
        return 0x0B

    # ---- CRT / 加载器初始化辅助（很多样本在 main 之前调用）----
    def _scratch_ptr(self, name: str, size: int = 16) -> int:
        cache = getattr(self, "_scratch", None)
        if cache is None:
            cache = {}
            self._scratch = cache
        ptr = cache.get(name)
        if ptr is None:
            ptr = self._alloc(max(size, 0x1000))
            if ptr:
                cache[name] = ptr
        return ptr or 0

    def api_GetFileType(self, a):
        return 2  # FILE_TYPE_CHAR

    def api_CharNextA(self, a):
        ptr = int(a[0]) & ((1 << (64 if self.is64 else 32)) - 1)
        try:
            raw = self._read(ptr, 2)
        except Exception:
            raw = b""
        if not raw:
            # 跨页/不可读边界：至少按 1 字节推进，避免调用方 `while (*p) p=CharNextA(p)`
            # 拿到原地指针后死循环耗尽 API 预算。若能读到 1 字节则按 NUL 规则处理。
            one = self._read(ptr, 1) or b""
            if not one or one[0] == 0:
                return (ptr if one else (ptr + 1)) & ((1 << (64 if self.is64 else 32)) - 1)
            raw = one
        if raw[0] == 0:
            # 真正的 CharNextA 在 NUL 处返回原指针。但若调用方在 NUL 处反复
            # 取下一个字符（把 CharNext 当作不会停的指针推进器），原样返回会
            # 造成模拟器内无限空转：连续多次同地址命中 NUL 后按 1 字节推进，
            # 让正常解析路径能走到结束，而不是耗尽 API/指令预算被误判刷屏。
            if self._charnext_nul_ptr == ptr:
                self._charnext_nul_count += 1
            else:
                self._charnext_nul_ptr = ptr
                self._charnext_nul_count = 1
            if self._charnext_nul_count > 4:
                return (ptr + 1) & ((1 << (64 if self.is64 else 32)) - 1)
            return ptr
        self._charnext_nul_ptr = -1
        self._charnext_nul_count = 0
        # 假系统代码页为 1252（单字节）；DBCS 前导字节只会在 932/936/949/950
        # 等双字节代码页下成对前进。此前无条件按 DBCS 跳过两字节会让 UTF-8/CP1252
        # 文本解析越过真实结束符，既造成空指针崩溃也可能漏掉后续字符串。
        return (ptr + 1) & ((1 << (64 if self.is64 else 32)) - 1)

    def api_CharNextW(self, a):
        ptr = int(a[0]) & ((1 << (64 if self.is64 else 32)) - 1)
        try:
            raw = self._read(ptr, 2)
        except Exception:
            raw = b""
        if not raw:
            # 同 CharNextA：不可读/跨页边界按一个宽字符推进，避免原地打转。
            return (ptr + 2) & ((1 << (64 if self.is64 else 32)) - 1)
        if raw[:1] == b"\x00":
            # NUL 处真实 API 返回原指针；连续同址命中时推进一个宽字符打破
            # 「while (p != end) p = CharNextW(p)」在字符串提前终止后的死循环。
            if self._charnext_nul_ptr == ptr:
                self._charnext_nul_count += 1
            else:
                self._charnext_nul_ptr = ptr
                self._charnext_nul_count = 1
            if self._charnext_nul_count > 4:
                return (ptr + 2) & ((1 << (64 if self.is64 else 32)) - 1)
            return ptr
        self._charnext_nul_ptr = -1
        self._charnext_nul_count = 0
        return (ptr + 2) & ((1 << (64 if self.is64 else 32)) - 1)

    def api___set_app_type(self, a):
        return 0

    def api__set_app_type(self, a):
        return 0

    def api___setusermatherr(self, a):
        return 0

    def api__set_fmode(self, a):
        cell = self._scratch_ptr("fmode", 4)
        if cell:
            self._write_u32(cell, int(a[0] or 0))
        return 0

    def api__configthreadlocale(self, a):
        return 0

    def api__set_new_mode(self, a):
        return 0

    def api___lconv_init(self, a):
        return 0

    def api__initialize_narrow_environment(self, a):
        return 0

    def api__configure_narrow_argv(self, a):
        return 0

    def api__initialize_wide_environment(self, a):
        return 0

    def api__configure_wide_argv(self, a):
        return 0

    def api_GetProcessAffinityMask(self, a):
        mask = 0xFF
        if a[1]:
            self._write_ptr(a[1], mask)
        if a[2]:
            self._write_ptr(a[2], mask)
        return 1

    def api_SetProcessPriorityBoost(self, a):
        return 1

    def api_DuplicateHandle(self, a):
        # (hSourceProcess, hSourceHandle, hTargetProcess, lpTargetHandle,
        #  dwDesiredAccess, bInheritHandle, dwOptions)，7 个 stdcall 参数
        src = int(a[1] or 0)
        low = src & 0xFFFFFFFF
        if low in (0xFFFFFFFE, 0xFFFFFFFF):
            # 伪句柄（GetCurrentThread=-2 / GetCurrentProcess=-1）复制后必须返回
            # 新的真实句柄；不能原样回写 -2，否则 Go runtime 把“线程句柄”当
            # 伪句柄反复 Suspend/GetContext 自己，陷入 stop-the-world 自锁循环。
            target = self._new_kernel_handle()
            if low == 0xFFFFFFFE:
                handles = getattr(self, "_self_thread_handles", None)
                if handles is None:
                    handles = set()
                    self._self_thread_handles = handles
                handles.add(target)
        else:
            target = src if src else self._new_kernel_handle()
        if a[3]:
            self._write_ptr(a[3], target)
        if target:
            self._open_handles.add(target)
        return 1

    def api_ProcessPrng(self, a):
        # BCrypt/SystemFunction036 等价：填充伪随机字节
        import random as _random
        n = min(int(a[1] or 0), 1 << 20)
        if a[0] and n > 0:
            state = getattr(self, "_prng_state", 0xD1E2A3B4)
            rng = _random.Random(state)
            self._write(a[0], rng.randbytes(n))
            self._prng_state = (state * 1103515245 + 12345) & 0xFFFFFFFF
        return 1

    def api_SetConsoleCtrlHandler(self, a):
        return 1

    def api_PowerRegisterSuspendResumeNotification(self, a):
        if a[2]:
            self._write_ptr(a[2], self._new_kernel_handle())
        return 0

    def api_GetCurrentPackageId(self, a):
        if a[0]:
            self._write_u32(a[0], 0)
        return 15700  # APPMODEL_ERROR_NO_PACKAGE

    def api_NtCreateWaitCompletionPacket(self, a):
        if a[0]:
            self._write_ptr(a[0], self._new_kernel_handle())
        return 0

    def api_NtAssociateWaitCompletionPacket(self, a):
        # 记录 WaitCompletionPacket 与目标对象（等待定时器）的关联。定时器到期后
        # 下一次 GetQueuedCompletionStatus(Ex) 应取到该完成包；Go 1.23+ 调度器
        # 用这条链路唤醒 netpoll，若不投递完成包会在超时重试中空转。
        if len(a) >= 4:
            try:
                due = getattr(self, "_waitable_timers", {}).get(int(a[2] or 0), 0)
                due_ms = 0
                if due < 0:
                    due_ms = max(0, (-int(due) + 9999) // 10000)
                elif due > 0:
                    # 绝对 FILETIME（100ns 自 1601）通常不会被 Go 运行时使用。
                    due_ms = 0
                assoc = getattr(self, "_wait_completion_assoc", None)
                if assoc is None:
                    assoc = {}
                    self._wait_completion_assoc = assoc
                assoc[int(a[0] or 0)] = (int(a[3] or 0), int(getattr(self, "_virtual_ms", 0)) + due_ms)
                if len(a) > 7 and a[7]:
                    self._write(int(a[7]), b"\x00")
            except Exception:
                pass
        return 0

    def api_NtCancelWaitCompletionPacket(self, a):
        try:
            assoc = getattr(self, "_wait_completion_assoc", None)
            if assoc is not None and a:
                assoc.pop(int(a[0] or 0), None)
        except Exception:
            pass
        return 0

    def api___p__fmode(self, a):
        return self._scratch_ptr("fmode", 4)

    def api___p__commode(self, a):
        return self._scratch_ptr("commode", 4)

    def api__controlfp(self, a):
        return 0x0008001F

    def api_EncodePointer(self, a):
        # 真实 Windows 用进程指针 Cookie 异或：EncodePointer(NULL) 也是非零值，
        # UCRT 的 __acrt_getptd 会用它判断 PTD 初始化是否成功；恒等返回 0 会让
        # CRT 反复分配 PTD，陷入 TlsGetValue/GetProcAddress/EncodePointer 递归直到耗尽预算。
        mask = 0xFFFFFFFFFFFFFFFF if self.is64 else 0xFFFFFFFF
        return (int(a[0]) ^ self._ptr_cookie) & mask

    def api_DecodePointer(self, a):
        mask = 0xFFFFFFFFFFFFFFFF if self.is64 else 0xFFFFFFFF
        return (int(a[0]) ^ self._ptr_cookie) & mask

    def api_GetACP(self, a):
        return 1252

    def api_GetOEMCP(self, a):
        return 437

    def api_IsValidCodePage(self, a):
        return 1

    def api_GetCPInfo(self, a):
        if a[1]:
            self._write(a[1], bytes([1, 0, 0, 0]) + bytes(16))
        return 1

    def api_GetStringTypeW(self, a):
        if a[3] and a[2]:
            self._write(a[3], bytes(min(a[2] * 2, 4096)))
        return 1

    def _get_locale_info_impl(self, lctype, buf, cap, wide):
        # LOCALE_RETURN_NUMBER：缓冲区接收 DWORD，返回 2 个 TCHAR 槽位。
        numeric = bool(int(lctype) & 0x20000000)
        key = int(lctype) & 0xFFFF
        text = LOCALE_INFO_EN_US.get(key)
        if text is None:
            return 0
        if numeric:
            try:
                value = int(text.strip() or "0")
            except Exception:
                value = 0
            if not buf:
                return 2
            if cap and cap < 2:
                self._last_error = 122
                return 0
            self._write(buf, (value & 0xFFFFFFFF).to_bytes(4, "little"))
            return 2
        need = len(text) + 1
        if not buf or cap <= 0:
            return need
        if cap < need:
            self._last_error = 122
            return 0
        if wide:
            self._write_cstr(buf, text, cap, wide=True)
        else:
            self._write_cstr(buf, text, cap)
        return need

    def api_GetLocaleInfoA(self, a):
        return self._get_locale_info_impl(a[1], a[2], int(a[3] or 0), False)

    def api_GetLocaleInfoW(self, a):
        return self._get_locale_info_impl(a[1], a[2], int(a[3] or 0), True)

    def api_IsValidLocale(self, a):
        return 1

    def api_EnumCalendarInfoW(self, a):
        return 1

    def api_EnumCalendarInfoA(self, a):
        return 1

    def api_GetThreadUILanguage(self, a):
        return 0x0409

    def api_SetThreadUILanguage(self, a):
        return 0x0409

    def api_GetThreadPreferredUILanguages(self, a):
        if a[1]:
            self._write(a[1], (1).to_bytes(4, "little"))
        cap = self._read_u32(a[3]) if a[3] else 0
        if a[2] and a[3]:
            text = "en-US\x00\x00"
            if cap >= 8:
                self._write(a[2], text.encode("utf-16-le"))
                self._write(a[3], (8).to_bytes(4, "little"))
                return 1
            self._write(a[3], (8).to_bytes(4, "little"))
            return 0
        return 1

    def api_SetThreadPreferredUILanguages(self, a):
        if a[2]:
            self._write(a[2], (1).to_bytes(4, "little"))
        return 1

    def api_MultiByteToWideChar(self, a):
        codepage, src, src_len, dst, dst_len = a[0], a[2], a[3], a[4], a[5]
        if not src:
            return 0
        if src_len == -1 or src_len == 0xFFFFFFFF:
            # 只读字符串实际所在页块，避免源串落在堆块/页尾时跨进未映射页导致整次读取失败。
            raw = self._read_chunked(src, min(MAX_STRING * 2, 4096)) or b""
            raw = raw.split(b"\x00")[0]
            text = raw.decode("utf-8" if codepage == 65001 else "latin-1", "replace")
            need = len(text) + 1
        else:
            want = min(int(src_len), 1 << 20)
            if want > 4096:
                # 大块源串优先走可复用缓冲区分块读，避免为可能跨页失败的读取
                # 每次分配 1MB ctypes buffer；越界时沿用部分前缀回退语义。
                raw = self._read_chunked(src, want)
                if raw is None:
                    raw = self._read(src, want)
            else:
                raw = self._read(src, want)
                if raw is None:
                    raw = self._read_chunked(src, want)
            if raw is None:
                raw = b""
            text = raw[:want].decode("utf-8" if codepage == 65001 else "latin-1", "replace")
            need = len(text)
        if dst:
            cap = int(dst_len or 0)
            if cap <= 0:
                self._last_error = 87  # ERROR_INVALID_PARAMETER
                return 0
            # 目标缓冲不足时只写能容纳的前缀，绝不越界覆盖栈/镜像/模拟器桩页；
            # 仍返回所需字符数（大量旧程序忽略该返回值而依赖缓冲区中的截断内容）。
            encoded = text.encode("utf-16-le")
            out = encoded[: cap * 2]
            if src_len in (-1, 0xFFFFFFFF) and len(out) + 2 <= cap * 2:
                out = out + b"\x00\x00"
            self._write(dst, out)
            self._last_error = 0
        return need

    def api_WideCharToMultiByte(self, a):
        codepage, src, src_len, dst, dst_len = a[0], a[2], a[3], a[4], a[5]
        if not src:
            return 0
        if src_len == -1 or src_len == 0xFFFFFFFF:
            text = self._read_wstr(src)
            need = len(text) + 1
        else:
            if src_len == 0:
                return 0
            # 只读实际需要的字节数：源串常位于堆页尾的小分配里，盲读 128KB 会跨进
            # 未映射页导致整次读取失败、返回 0（CRT 拿不到环境块 → 后续空指针崩溃）。
            want = min(int(src_len) * 2, 1 << 20)
            raw = self._read(src, want)
            if raw is None:
                room = min(want, PAGE - (src & (PAGE - 1)))
                raw = self._read(src, room) or b""
            text = raw[:want].decode("utf-16-le", "replace")
            need = len(text)
        if dst:
            cap = int(dst_len or 0)
            if cap <= 0:
                self._last_error = 87
                return 0
            encoded = text.encode("utf-8" if codepage == 65001 else "latin-1", "replace")[:cap]
            self._write(dst, encoded)
            self._last_error = 0
        return need

    def api_GetEnvironmentStringsW(self, a):
        ptr = self._scratch_ptr("envw", 0x2000)
        if ptr:
            blob = "\x00".join(f"{k.upper()}={v}" for k, v in self._fake_env_map().items()) + "\x00\x00"
            self._write(ptr, blob.encode("utf-16-le", "replace"))
        return ptr

    def api_FreeEnvironmentStringsW(self, a):
        return 1

    def api_SetErrorMode(self, a):
        return 0

    def api_SetHandleCount(self, a):
        return 1

    def api_GetModuleHandleExA(self, a):
        flags = int(a[0] or 0)
        if flags & 4:
            addr = int(a[1] or 0)
            handle = self.image_base if self.image_base <= addr < self.image_base + self.image_size else 0
        else:
            name = self._read_cstr(a[1]) if a[1] else ""
            handle = self._module_handle(name) if name else self.image_base
        if a[2]:
            self._write_ptr(a[2], handle)
        return 1 if handle else 0

    def api_GetModuleHandleExW(self, a):
        flags = int(a[0] or 0)
        if flags & 4:
            addr = int(a[1] or 0)
            handle = self.image_base if self.image_base <= addr < self.image_base + self.image_size else 0
        else:
            name = self._read_wstr(a[1]) if a[1] else ""
            handle = self._module_handle(name) if name else self.image_base
        if a[2]:
            self._write_ptr(a[2], handle)
        return 1 if handle else 0

    def api_LoadLibraryExW(self, a):
        name = self._read_wstr(a[0]) if a[0] else ""
        self._event("module", "LoadLibraryExW", name, module=name)
        if not name:
            self._last_error = 126
            return 0
        return self._module_handle(name, True)

    def api_GetFileAttributesW(self, a):
        return self._file_attributes_common(self._read_wstr(a[0]), "GetFileAttributesW")

    def api_RegQueryValueExW(self, a):
        if a[4]:
            self._write_u32(a[4], 1)
        if a[5]:
            self._write_u32(a[5], 2)
        return 2

    def api_RtlInitializeCriticalSection(self, a):
        return 0

    def api_RtlDeleteCriticalSection(self, a):
        return 0

    def api_RtlEnterCriticalSection(self, a):
        return 0

    def api_RtlLeaveCriticalSection(self, a):
        return 0

    def api_LdrDisableThreadCalloutsForDll(self, a):
        return 0

    def api_EtwRegisterTraceGuidsW(self, a):
        return 0

    def api__o__initialize_onexit_table(self, a):
        return 0

    def api__o__register_onexit_function(self, a):
        return 0

    def api__o__execute_onexit_table(self, a):
        return 0

    def api_NtQueryInformationProcess(self, a):
        info_class = a[1]
        buffer, length, needed = a[2], a[3], a[4]
        ptr = 8 if self.is64 else 4
        status = 0
        if info_class == 0x7:  # ProcessDebugPort
            data = (0).to_bytes(ptr, "little")
        elif info_class == 0x1E:  # ProcessDebugObjectHandle
            data = (0).to_bytes(ptr, "little")
            status = 0xC0000353  # STATUS_PORT_NOT_SET
        elif info_class == 0x1F:  # ProcessDebugFlags
            data = (1).to_bytes(4, "little")  # 1 = 没有调试器
        elif info_class == 0x0C:  # ProcessDefaultHardErrorMode
            data = (0).to_bytes(4, "little")
        elif info_class == 0:  # ProcessBasicInformation
            data = bytearray(48 if self.is64 else 24)
            if self.is64:
                data[8:16] = (self._peb_base & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
                data[16:24] = (1).to_bytes(8, "little")
                data[24:28] = (8).to_bytes(4, "little")
                data[32:40] = (4242).to_bytes(8, "little")
            else:
                data[4:8] = (self._peb_base & 0xFFFFFFFF).to_bytes(4, "little")
                data[8:12] = (1).to_bytes(4, "little")
                data[12:16] = (8).to_bytes(4, "little")
                data[16:20] = (4242).to_bytes(4, "little")
        else:
            data = b""
        if buffer and data and length >= len(data):
            self._write(buffer, data[:length])
        if needed:
            self._write_u32(needed, len(data))
        self._event("antidebug", "NtQueryInformationProcess", f"class=0x{info_class:x} status=0x{status:x}")
        return status

    def api_NtQuerySystemInformation(self, a):
        info_class, buffer, length, needed = a[0], a[1], a[2], a[3]
        if info_class == 35:  # SystemKernelDebuggerInformation
            data = b"\x00\x01"  # DebuggerEnabled=0, DebuggerNotPresent=1
        else:
            data = b""
        if buffer and data and length >= len(data):
            self._write(buffer, data[:length])
        if needed:
            self._write_u32(needed, len(data))
        self._event("antidebug", "NtQuerySystemInformation", f"class=0x{info_class:x}")
        return 0

    def api_NtSetInformationThread(self, a):
        self._event("antidebug", "NtSetInformationThread", f"class={a[1]}")
        return 0

    def api_NtQueryObject(self, a):
        if a[3]:
            self._write_u32(a[3], 0)
        return 0

    def api_NtDuplicateObject(self, a):
        handle = self._new_kernel_handle()
        if a[6]:
            self._write_ptr(a[6], handle)
        return 0

    def api_NtClose(self, a):
        return self.api_CloseHandle([a[0]])

    def api_NtAllocateVirtualMemory(self, a):
        base_ptr, size_ptr = a[1], a[3]
        requested = self._read_ptr(base_ptr) if base_ptr else 0
        size = self._read_ptr(size_ptr) if size_ptr else 0
        span = (max(int(size or 0), PAGE) + PAGE - 1) & ~(PAGE - 1)
        allocated = 0
        if requested:
            aligned = int(requested) & ~(PAGE - 1)
            owner = self._reserved_base(aligned)
            if owner:
                rsize = self._reserved.get(owner, 0)
                if aligned + span <= owner + rsize:
                    self._ensure_reserved_mapped(aligned, span)
                    allocated = aligned
            if not allocated:
                for ab, asz in self._allocs.items():
                    if ab <= aligned and aligned + span <= ab + asz:
                        allocated = aligned
                        break
        if not allocated:
            allocated = self._alloc(size or 0x1000, a[5], requested)
        if not allocated:
            return 0xC0000017  # STATUS_NO_MEMORY
        if base_ptr:
            self._write_ptr(base_ptr, allocated)
        if size_ptr:
            self._write_ptr(size_ptr, max(0x1000, size))
        if int(a[5] or 0) & 0xF0:
            self._track_dyn_exec(allocated, size)
        self._event("memory", "NtAllocateVirtualMemory", f"size=0x{size:x}", addr=allocated, size=size)
        return 0

    def api_NtFreeVirtualMemory(self, a):
        return 0

    def api_NtProtectVirtualMemory(self, a):
        if a[4]:
            self._write_u32(a[4], 0x04)
        if int(a[3] or 0) & 0xF0 and not int(a[3] or 0) & 0x40000000:
            base = self._read_ptr(a[1]) if a[1] else 0
            size = self._read_ptr(a[2]) if a[2] else 0
            if base and size:
                self._track_dyn_exec(base, size)
        self._event("memory", "NtProtectVirtualMemory", f"prot=0x{a[3]:x}", prot=a[3])
        return 0

    def api_NtQueryVirtualMemory(self, a):
        base = int(a[1] or 0)
        info_class = int(a[2] or 0)
        buf = int(a[3] or 0)
        length = int(a[4] or 0)
        retlen = int(a[5] or 0)
        if info_class == 0:  # MemoryBasicInformation
            # 旧实现只返回 STATUS_SUCCESS 而不写 MEMORY_BASIC_INFORMATION，样本得到全零
            # 的 State/RegionSize 后会误判地址未提交并触发异常或死循环。复用 VirtualQueryEx
            # 的地址空间布局语义，保证 Unpacker / 反调试探测查询拿到自洽的内存区域信息。
            n = self.api_VirtualQueryEx([0, base, buf, length])
            if retlen:
                try:
                    self._write_ptr(retlen, n)
                except Exception:
                    pass
            if n:
                self._event("memory", "NtQueryVirtualMemory", f"base=0x{base:x} class=0x{info_class:x}")
                return 0
            return 0xC000000D  # STATUS_INVALID_PARAMETER
        if info_class == 2:  # MemoryMappedFilenameInformation
            # 一个自洽的映射文件名（UNICODE_STRING + 宽字符缓冲），供读取自身路径的样本使用。
            path = "\\??\\C:\\dreamav\\" + (self.name or "sample.bin")
            raw = path.encode("utf-16le")
            us_size = 16 if self.is64 else 8
            need = us_size + len(raw) + 2
            if retlen:
                try:
                    self._write_ptr(retlen, need)
                except Exception:
                    pass
            if buf and length >= need:
                self._write(buf, bytes(need))
                self._write(buf, (len(raw)).to_bytes(2, "little") + (len(raw) + 2).to_bytes(2, "little"))
                self._write_ptr(buf + (8 if self.is64 else 4), buf + us_size)
                self._write(buf + us_size, raw + b"\x00\x00")
                self._event("memory", "NtQueryVirtualMemory", f"base=0x{base:x} class=0x{info_class:x}")
                return 0
            return 0x80000005  # STATUS_BUFFER_OVERFLOW
        if retlen:
            try:
                self._write_ptr(retlen, 0)
            except Exception:
                pass
        return 0

    def _nt_object_name(self, obj_attr_ptr: int) -> str:
        if not obj_attr_ptr:
            return ""
        try:
            if self.is64:
                us_ptr = self._read_ptr(obj_attr_ptr + 16)
            else:
                us_ptr = self._read_ptr(obj_attr_ptr + 8)
            if not us_ptr:
                return ""
            path = self._read_wstr(us_ptr)
        except Exception:
            return ""
        if path.startswith("\\??\\"):
            path = path[4:]
        elif path.startswith("\\\\?\\"):
            path = path[4:]
        if path.startswith("\\Device\\"):
            path = "\\\\.\\" + path[len("\\Device\\"):]
        return path

    def api_NtOpenFile(self, a):
        path = self._nt_object_name(int(a[2] or 0))
        handle = self._create_file(path, "NtOpenFile", 3) if path else 0
        if handle in (0, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
            if a[0]:
                try:
                    self._write_ptr(a[0], 0)
                except Exception:
                    pass
            return 0xC0000034  # STATUS_OBJECT_NAME_NOT_FOUND
        if a[0]:
            self._write_ptr(a[0], handle)
        if a[3]:
            try:
                self._write(a[3], (0).to_bytes(8 if self.is64 else 4, "little") + (1).to_bytes(8 if self.is64 else 4, "little"))
            except Exception:
                pass
        return 0

    def api_NtCreateSection(self, a):
        file_handle = int(a[6] or 0)
        section = self._new_kernel_handle()
        sections = getattr(self, "_nt_sections", None)
        if sections is None:
            sections = {}
            self._nt_sections = sections
        info = self._file_handles.get(file_handle)
        sections[section] = {"file": file_handle, "buffer": bytes((info or {}).get("buffer") or b"")}
        if a[0]:
            self._write_ptr(a[0], section)
        self._event("memory", "NtCreateSection", f"section=0x{section:x} file=0x{file_handle:x}")
        return 0

    def api_NtMapViewOfSection(self, a):
        section = int(a[0] or 0)
        sections = getattr(self, "_nt_sections", None) or {}
        info = sections.get(section)
        data = bytes((info or {}).get("buffer") or b"")
        view_size = 0
        if a[6]:
            try:
                view_size = int(self._read_ptr(a[6]) or 0)
            except Exception:
                view_size = 0
        if view_size <= 0:
            view_size = max(len(data), 0x1000)
        size = max(view_size, 0x1000)
        base_addr = self._alloc(size, int(a[9] or 0) or 0x04)
        if not base_addr:
            return 0xC0000017
        if data and a[6] and a[5]:
            try:
                off = int(self._read_ptr(a[5]) or 0)
            except Exception:
                off = 0
            chunk = data[off : off + min(len(data), max(view_size, 0))]
            if chunk:
                self._write(base_addr, chunk)
        if a[2]:
            self._write_ptr(a[2], base_addr)
        if a[6]:
            self._write_ptr(a[6], view_size)
        if int(a[9] or 0) & 0xF0:
            self._track_dyn_exec(base_addr, size)
        self._event("memory", "NtMapViewOfSection", f"section=0x{section:x} size=0x{size:x}", addr=base_addr, size=size)
        return 0

    def api_ZwQueryInformationProcess(self, a):
        return self.api_NtQueryInformationProcess(a)

    def api_ZwQuerySystemInformation(self, a):
        return self.api_NtQuerySystemInformation(a)

    def api_ZwSetInformationThread(self, a):
        return self.api_NtSetInformationThread(a)

    def api_ZwQueryVirtualMemory(self, a):
        return self.api_NtQueryVirtualMemory(a)

    def api_ZwProtectVirtualMemory(self, a):
        return self.api_NtProtectVirtualMemory(a)

    def api_ZwAllocateVirtualMemory(self, a):
        return self.api_NtAllocateVirtualMemory(a)

    def api_ZwFreeVirtualMemory(self, a):
        return self.api_NtFreeVirtualMemory(a)

    def api_ZwOpenFile(self, a):
        return self.api_NtOpenFile(a)

    def api_ZwCreateSection(self, a):
        return self.api_NtCreateSection(a)

    def api_ZwMapViewOfSection(self, a):
        return self.api_NtMapViewOfSection(a)

    def api_RtlInitUnicodeString(self, a):
        if not a[0]:
            return 0
        if not a[1]:
            self._write(a[0], bytes(16 if self.is64 else 8))
            return 0
        text = self._read_wstr(a[1])
        self._write(a[0], (len(text) * 2).to_bytes(2, "little") + (len(text) * 2 + 2).to_bytes(2, "little"))
        self._write_ptr(a[0] + 4, a[1])
        return 0

    def api_RtlZeroMemory(self, a):
        if a[0] and a[1]:
            self._write(a[0], bytes(min(a[1], 16 * 1024 * 1024)))
        return 0

    def api_RtlGetVersion(self, a):
        if a[0]:
            blob = bytearray(276)
            blob[0:4] = (276).to_bytes(4, "little")
            blob[4:8] = (10).to_bytes(4, "little")
            blob[8:12] = (0).to_bytes(4, "little")
            blob[12:16] = (19045).to_bytes(4, "little")
            blob[16:20] = (2).to_bytes(4, "little")
            self._write(a[0], bytes(blob))
        return 0

    def api_RtlImageNtHeader(self, a):
        base = a[0]
        if not base:
            return 0
        head = self._read(base, 0x40)
        if not head or head[:2] != b"MZ":
            return 0
        e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
        if e_lfanew <= 0 or e_lfanew > 0x100000:
            return 0
        return (base + e_lfanew) & ((1 << (64 if self.is64 else 32)) - 1)

    def api_RtlImageDirectoryEntryToData(self, a):
        base, directory, size_ptr = a[0], a[2], a[3]
        if not base:
            return 0
        try:
            head = self._read(base, 0x200)
            e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
            magic = int.from_bytes(head[e_lfanew + 24 : e_lfanew + 26], "little")
            dir_off = e_lfanew + 24 + (112 if magic == 0x20B else 96) + directory * 8
            rva = int.from_bytes(head[dir_off : dir_off + 4], "little")
            size = int.from_bytes(head[dir_off + 4 : dir_off + 8], "little")
            if size_ptr:
                self._write_u32(size_ptr, size)
            return (base + rva) if rva else 0
        except Exception:
            return 0

    def api_RtlAddFunctionTable(self, a):
        return 1

    def api_RtlDeleteFunctionTable(self, a):
        return 1

    def api_RtlLookupFunctionEntry(self, a):
        return 0

    def api_RtlVirtualUnwind(self, a):
        return 0

    def api_RtlCaptureContext(self, a):
        if a[0]:
            self._write(a[0], bytes(0x4D0))
        return 0

    def api_LdrLoadDll(self, a):
        name = self._unicode_string(a[2])
        handle = self._module_handle(name)
        if a[3]:
            self._write_ptr(a[3], handle)
        self._event("module", "LdrLoadDll", name, module=name)
        return 0

    def api_LdrGetDllHandle(self, a):
        name = self._unicode_string(a[2])
        handle = self._module_handle(name)
        if a[3]:
            self._write_ptr(a[3], handle)
        return 0

    def api_LdrGetProcedureAddress(self, a):
        if a[1]:
            name = self._ansi_string(a[1])
            if not name:
                # 兜底：部分样本传入直接指向字符串的指针而非 ANSI_STRING
                name = self._read_cstr(a[1])
        else:
            name = f"ordinal_{a[2]}"
        stub = self._stub_for(name)
        if a[3]:
            self._write_ptr(a[3], stub)
        self._event("resolve", "LdrGetProcedureAddress", name, api_name=name)
        return 0 if stub else 0xC0000139

    def _ansi_string(self, address: int) -> str:
        """读取 ANSI_STRING：USHORT Length/MaximumLength + PCHAR Buffer。"""
        if not address:
            return ""
        try:
            raw_hdr = self._read(address, 16 if self.is64 else 8) or b""
            if len(raw_hdr) < (8 if self.is64 else 4):
                return ""
            length = int.from_bytes(raw_hdr[0:2], "little")
            off = 8 if self.is64 else 4
            buffer = int.from_bytes(raw_hdr[off : off + (8 if self.is64 else 4)], "little")
            if not buffer:
                return ""
            if 0 < length <= 1024:
                raw = self._read(buffer, length) or b""
                if raw:
                    return raw.split(b"\x00", 1)[0].decode("latin-1", "replace")
            return self._read_cstr(buffer)
        except Exception:
            return ""

    def _unicode_string(self, address: int) -> str:
        if not address:
            return ""
        raw_length = self._read(address, 2)
        length = int.from_bytes(raw_length, "little") if raw_length else 0
        buffer = self._read_ptr(address + 4)
        if not buffer or length <= 0:
            return ""
        return self._read_wstr(buffer, min(length // 2 + 1, 512))

    def api_GetSystemTime(self, a):
        if a[0]:
            self._write(a[0], _systemtime_bytes())
        return 0

    def api_GetLocalTime(self, a):
        if a[0]:
            self._write(a[0], _systemtime_bytes())
        return 0

    def api_GetComputerNameW(self, a):
        text = "DESKTOP-9F3K2A9"
        self._write_cstr(a[0], text, a[1] or 260, wide=True)
        return 1

    def api_NetWkstaGetInfo(self, a):
        # NetWkstaGetInfo(servername, level, LPBYTE* bufptr)：Delphi VCL 常用它取机器名。
        # 旧实现未建模返回 0 且不写 bufptr，VCL 读取 *bufptr->字段 时在 0x18 崩溃。
        level = int(a[1] or 100)
        out_ptr = int(a[2] or 0)
        if not out_ptr:
            return 87
        name_ptr = self._scratch_ptr("netwksta_name", 0x100)
        group_ptr = self._scratch_ptr("netwksta_group", 0x100)
        if not name_ptr or not group_ptr:
            return 8
        self._write_cstr(name_ptr, "DESKTOP-9F3K2A9", 120, wide=True)
        self._write_cstr(group_ptr, "WORKGROUP", 120, wide=True)
        if level == 100:
            size = 32 if self.is64 else 20
            buf = self._scratch_ptr(f"netwksta_100_{level}", size)
            if not buf:
                return 8
            self._write(buf, bytes(size))
            self._write_u32(buf, 500)  # platform_id
            self._write_ptr(buf + (8 if self.is64 else 4), name_ptr)
            self._write_ptr(buf + (16 if self.is64 else 8), group_ptr)
            self._write_u32(buf + (24 if self.is64 else 12), 10)
            self._write_u32(buf + (28 if self.is64 else 16), 0)
            self._write_ptr(out_ptr, buf)
            return 0
        if level == 101:
            size = 40 if self.is64 else 24
            buf = self._scratch_ptr(f"netwksta_101_{level}", size)
            if not buf:
                return 8
            self._write(buf, bytes(size))
            self._write_u32(buf, 500)
            self._write_ptr(buf + (8 if self.is64 else 4), name_ptr)
            self._write_ptr(buf + (16 if self.is64 else 8), group_ptr)
            self._write_u32(buf + (24 if self.is64 else 12), 10)
            self._write_u32(buf + (28 if self.is64 else 16), 0)
            self._write_u32(buf + (32 if self.is64 else 20), 0x000001FF)
            self._write_ptr(out_ptr, buf)
            return 0
        self._write_ptr(out_ptr, 0)
        return 124  # ERROR_INVALID_LEVEL

    def api_GetComputerNameExW(self, a):
        # GetComputerNameExW(NameType, lpBuffer, lpnSize)
        text = "DESKTOP-9F3K2A9"
        if a[1]:
            size_ptr = int(a[2] or 0)
            cap = 260
            if size_ptr:
                try:
                    cap = max(1, int(self._read_u32(size_ptr)))
                except Exception:
                    cap = 260
            self._write_cstr(a[1], text[: max(0, cap - 1)], cap, wide=True)
            if size_ptr:
                self._write_u32(size_ptr, len(text) + 1)
        return 1

    def api_GetComputerNameExA(self, a):
        text = "DESKTOP-9F3K2A9"
        if a[1]:
            size_ptr = int(a[2] or 0)
            cap = 260
            if size_ptr:
                try:
                    cap = max(1, int(self._read_u32(size_ptr)))
                except Exception:
                    cap = 260
            self._write_cstr(a[1], text[: max(0, cap - 1)], cap, wide=False)
            if size_ptr:
                self._write_u32(size_ptr, len(text) + 1)
        return 1

    def api_SetProcessDPIAware(self, a):
        return 1

    def api_GetUserNameW(self, a):
        text = "analyst"
        self._write_cstr(a[0], text, a[1] or 260, wide=True)
        return 1

    def api_GetCurrentThread(self, a):
        return -2 & ((1 << (64 if self.is64 else 32)) - 1)

    def api_GetProcessId(self, a):
        return 4242

    def api_FlsAlloc(self, a):
        slot = self._tls_next
        self._tls_next += 1
        return slot

    def api_FlsGetValue(self, a):
        return self._tls.get(a[0], 0)

    def api_FlsSetValue(self, a):
        self._tls[a[0]] = a[1]
        return 1

    def api_FlsFree(self, a):
        self._tls.pop(a[0], None)
        return 1

    def api_lstrlen(self, a):
        return len(self._read_cstr(a[0]))

    def api_lstrcpynA(self, a):
        text = self._read_cstr(a[1])[: max(0, a[2] - 1)]
        self._write_cstr(a[0], text, a[2] or 1)
        return a[0]

    def api_GetDriveTypeA(self, a):
        path = self._read_cstr(a[0])
        self._event("environment", "GetDriveTypeA", path, path=path)
        if path[:1].upper() == "C":
            return 3  # DRIVE_FIXED
        if path.startswith("\\\\"):
            return 4  # DRIVE_REMOTE
        return 2  # DRIVE_REMOVABLE

    def api_LCMapStringA(self, a):
        src = self._read_cstr(a[2])
        if a[4] and a[5]:
            self._write_cstr(a[4], src, a[5])
        return len(src)

    def api_LCMapStringW(self, a):
        src = self._read_wstr(a[2])
        if a[4] and a[5]:
            self._write_cstr(a[4], src, a[5], wide=True)
        return len(src)

    def api_InterlockedIncrement(self, a):
        value = (self._read_u32(a[0]) + 1) & 0xFFFFFFFF
        self._write_u32(a[0], value)
        return value

    def api_InterlockedDecrement(self, a):
        value = (self._read_u32(a[0]) - 1) & 0xFFFFFFFF
        self._write_u32(a[0], value)
        return value

    def api_GetKeyboardType(self, a):
        return 3  # IBM enhanced 101/102-key

    def api_GetLongPathNameA(self, a):
        text = self._read_cstr(a[0])
        self._write_cstr(a[1], text, a[2] or 260)
        return len(text)

    def api_GetLongPathNameW(self, a):
        text = self._read_wstr(a[0])
        self._write_cstr(a[1], text, a[2] or 260, wide=True)
        return len(text)

    def api_GetThreadLocale(self, a):
        return 0x0409

    def api_SetThreadLocale(self, a):
        return 1

    def api_GetUserDefaultLCID(self, a):
        return 0x0409

    def api_GetSystemDefaultLCID(self, a):
        return 0x0409

    def _load_string_resource(self, string_id: int) -> str:
        """从 PE 的 RT_STRING(6) 资源块按 Windows 规则解析字符串。

        RT_STRING 每块 16 项、每项 2 字节字符数 + UTF-16LE 数据；块 ID = (id>>4)+1，
        块内序号 = id&0xF。Delphi/VCL 启动时大量依赖它加载资源串。
        """
        if string_id <= 0:
            return ""
        try:
            self._parse_resources()
        except Exception:
            return ""
        block = (string_id >> 4) + 1
        slot = string_id & 0xF
        loc = None
        for key in ((6, block), ("6", str(block)), (6, str(block))):
            loc = self._resources.get(key)
            if loc:
                break
        if not loc:
            return ""
        rva, size = loc
        try:
            blob = self._read(self.image_base + rva, min(int(size), 0x10000)) or b""
        except Exception:
            return ""
        pos = 0
        for index in range(16):
            if pos + 2 > len(blob):
                break
            nchars = int.from_bytes(blob[pos : pos + 2], "little")
            pos += 2
            nbytes = nchars * 2
            if index == slot:
                if pos + nbytes > len(blob):
                    nbytes = max(0, len(blob) - pos)
                return blob[pos : pos + nbytes].decode("utf-16-le", "replace").split("\x00", 1)[0]
            pos += nbytes
        return ""

    def api_LoadStringA(self, a):
        text = self._load_string_resource(int(a[1] or 0))
        cap = int(a[3] or 1)
        if not text or not a[2] or cap <= 0:
            if a[2]:
                self._write_cstr(a[2], "", cap or 1)
            return 0
        clipped = text[: max(0, cap - 1)]
        self._write_cstr(a[2], clipped, cap)
        return len(clipped.encode("mbcs", "replace"))

    def api_LoadStringW(self, a):
        text = self._load_string_resource(int(a[1] or 0))
        cap = int(a[3] or 1)
        if not text or not a[2] or cap <= 0:
            if a[2]:
                self._write_cstr(a[2], "", cap or 1, wide=True)
            return 0
        clipped = text[: max(0, cap - 1)]
        self._write_cstr(a[2], clipped, cap, wide=True)
        return len(clipped)

    # ---- OLE Automation BSTR / VARIANT ----
    # BSTR 布局：4 字节字节长度前缀 + UTF-16LE 数据 + 2 字节 NUL，返回指针指向数据首字节。
    # IstBar 等老 Delphi/C++ Builder 下载器在入口里用 SysAllocString 构造字符串；不建模
    # 会返回 NULL 并被上层当作失败抛出 C++ 异常（mal#80 曾因此 cxx_exception 收尾）。
    def _alloc_bstr(self, raw: bytes) -> int:
        base = self._alloc(len(raw) + 8)
        if not base:
            return 0
        self._write_u32(base, len(raw))
        self._write(base + 4, raw + b"\x00\x00")
        return base + 4

    def api_SysAllocString(self, a):
        text = self._read_wstr(a[0]) if a[0] else ""
        return self._alloc_bstr(text.encode("utf-16-le", "replace"))

    def api_SysAllocStringLen(self, a):
        chars = min(int(a[1] or 0), 0x10000)
        if a[0] and chars:
            raw = self._read(a[0], chars * 2) or b""
            if len(raw) < chars * 2:
                raw += b"\x00" * (chars * 2 - len(raw))
        else:
            raw = b"\x00\x00" * chars
        return self._alloc_bstr(raw[: chars * 2])

    def api_SysAllocStringByteLen(self, a):
        size = min(int(a[1] or 0), 0x20000)
        raw = self._read(a[0], size) if a[0] and size else b""
        if len(raw) < size:
            raw += b"\x00" * (size - len(raw))
        return self._alloc_bstr(raw[:size])

    def api_SysFreeString(self, a):
        return 0

    def api_SysStringLen(self, a):
        return (self._read_u32(a[0] - 4) // 2) if a[0] else 0

    def api_SysStringByteLen(self, a):
        return self._read_u32(a[0] - 4) if a[0] else 0

    def api_VariantInit(self, a):
        if a[0]:
            self._write(a[0], bytes(16))
        return 0

    def api_VariantClear(self, a):
        if a[0]:
            self._write(a[0], bytes(16))
        return 0

    def api_MessageBoxA(self, a):
        text = self._read_cstr(a[1])
        caption = self._read_cstr(a[2])
        self._event("dialog", "MessageBoxA", f"{caption}: {text}", caption=caption, text=text)
        return 1  # IDOK

    def api_MessageBoxW(self, a):
        text = self._read_wstr(a[1])
        caption = self._read_wstr(a[2])
        self._event("dialog", "MessageBoxW", f"{caption}: {text}", caption=caption, text=text)
        return 1

    def api_malloc(self, a):
        n = max(0, int(a[0]) & 0xFFFFFFFF)
        return self._alloc(n if n else 16)

    def api__malloc_crt(self, a):
        n = max(0, int(a[0]) & 0xFFFFFFFF)
        return self._alloc(n if n else 16)

    def api__free_crt(self, a):
        return 0

    def api__calloc_crt(self, a):
        total = max(0, int(a[0])) * max(0, int(a[1]))
        return self._alloc(total) if total else self._alloc(16)

    def api__realloc_crt(self, a):
        n = max(0, int(a[1]) & 0xFFFFFFFF)
        return self._alloc(n if n else 16)

    def api__except_handler4_common(self, a):
        # EXCEPTION_CONTINUE_SEARCH：让模拟器的 SEH 分发逻辑决定下一步
        return 1

    def api__seh_filter_exe(self, a):
        # MSVC C++ EH 过滤器助手（cdecl，由 __CxxFrameHandler3/__except_handler4 调用）。
        # 不做完整 C++ 异常类型匹配，按 EXCEPTION_CONTINUE_SEARCH(0) 交回 SEH 分发。
        return 0

    def api__seh_filter_dll(self, a):
        # 同上：DLL 版本的 C 运行时异常过滤器。
        return 0

    def api___security_error_handler(self, a):
        return 0

    def api__vscprintf(self, a):
        return 0

    def api__mbsnbcpy(self, a):
        dst = int(a[0]) & 0xFFFFFFFF
        src = int(a[1]) & 0xFFFFFFFF
        count = int(a[2]) & 0xFFFFFFFF
        if not dst or not src or count <= 0:
            return dst
        raw = self._read(src, min(count, 1 << 20)) or b""
        end = raw.find(b"\x00")
        if end >= 0:
            raw = raw[:end + 1]
        elif len(raw) < count:
            raw = raw + b"\x00"
        if raw:
            self._write(dst, raw)
        return dst

    def api__strdup(self, a):
        text = self._read_cstr(int(a[0]) & 0xFFFFFFFF)
        raw = text.encode("mbcs", "ignore") + b"\x00"
        buf = self._alloc(len(raw))
        if buf:
            self._write_raw(self._uc, buf, raw)
        return buf

    def api_LoadTypeLib(self, a):
        if a[1]:
            try:
                self._write_raw(self._uc, int(a[1]) & 0xFFFFFFFF, b"\x00" * (8 if self.is64 else 4))
            except Exception:
                pass
        return 0x8002801D  # TYPE_E_LIBNOTREGISTERED

    def api_LoadTypeLibEx(self, a):
        if a[1]:
            try:
                self._write_raw(self._uc, int(a[1]) & 0xFFFFFFFF, b"\x00" * (8 if self.is64 else 4))
            except Exception:
                pass
        return 0x8002801D

    def _path_rename_extension(self, a, wide):
        if not a[0]:
            return 0
        try:
            if wide:
                text = self._read_wstr(int(a[0]) & 0xFFFFFFFF)
                ext = self._read_wstr(int(a[1]) & 0xFFFFFFFF)
            else:
                text = self._read_cstr(int(a[0]) & 0xFFFFFFFF)
                ext = self._read_cstr(int(a[1]) & 0xFFFFFFFF)
        except Exception:
            return 0
        slash = max(text.rfind("\\"), text.rfind("/"))
        dot = text.rfind(".")
        if dot > slash:
            text = text[:dot]
        if ext and not ext.startswith("."):
            ext = "." + ext
        out = text + (ext or "")
        raw = (out.encode("utf-16le") + b"\x00\x00") if wide else (out.encode("mbcs", "ignore") + b"\x00")
        try:
            self._write_raw(self._uc, int(a[0]) & 0xFFFFFFFF, raw)
        except Exception:
            pass
        return 1

    def api_PathRenameExtensionW(self, a):
        return self._path_rename_extension(a, True)

    def api_PathRenameExtensionA(self, a):
        return self._path_rename_extension(a, False)

    def api_free(self, a):
        return 0

    def api_GetStringTypeA(self, a):
        if a[4] and a[3]:
            self._write(a[4], bytes(min(a[3] * 2, 4096)))
        return 1

    def api_GetProcessWindowStation(self, a):
        return 0xABC

    def api_SetProcessWindowStation(self, a):
        self._last_error = 0
        return 1

    def api_BeginPath(self, a):
        paths = getattr(self, "_gdi_active_paths", None)
        if paths is None:
            paths = set()
            self._gdi_active_paths = paths
        paths.add(int(a[0] or 0) & 0xFFFFFFFF)
        return 1

    def api_EndPath(self, a):
        return 1

    def api_AbortPath(self, a):
        paths = getattr(self, "_gdi_active_paths", None)
        if paths:
            paths.discard(int(a[0] or 0) & 0xFFFFFFFF)
        return 1

    def api_FillPath(self, a):
        # FillPath 只能填充已 BeginPath 建立的当前路径；对空/无效 DC 返回失败，
        # 避免把无效句柄上的 FillPath 循环误判为持续成功。
        paths = getattr(self, "_gdi_active_paths", None)
        hdc = int(a[0] or 0) & 0xFFFFFFFF
        if not paths or hdc not in paths:
            self._last_error = 6  # ERROR_INVALID_HANDLE
            return 0
        paths.discard(hdc)
        return 1

    def api_GetUserObjectInformationW(self, a):
        return self._user_object_information(a, wide=True)

    def api_GetUserObjectInformationA(self, a):
        return self._user_object_information(a, wide=False)

    def _user_object_information(self, a, wide: bool) -> int:
        """窗口站/桌面信息：VMProtect 的反沙箱检查会查 WinSta0。"""
        index, buffer, length, needed_ptr = a[1], a[2], a[3], a[4]
        if index == 1:  # UOI_FLAGS: USEROBJECTFLAGS {fInherit,fReserved,dwFlags}
            raw = (0).to_bytes(4, "little") + (0).to_bytes(4, "little") + (1).to_bytes(4, "little")
            if buffer and length >= len(raw):
                self._write(buffer, raw[:length])
            if needed_ptr:
                self._write_u32(needed_ptr, len(raw))
            return 1
        text = "WinSta0" if index == 2 else ("WindowStation" if index == 3 else "")
        if not text:
            if needed_ptr:
                self._write_u32(needed_ptr, 0)
            return 0
        raw = (text + "\x00").encode("utf-16-le" if wide else "ascii")
        if buffer and length >= len(raw):
            self._write(buffer, raw[:length])
        if needed_ptr:
            self._write_u32(needed_ptr, len(raw))
        return 1

    def api_GetThreadDesktop(self, a):
        return 0xABD

    def api_GetDesktopWindow(self, a):
        return 0x1234

    def api_OpenInputDesktop(self, a):
        return 0xABE

    def api_CloseDesktop(self, a):
        return 1

    def api_GetSystemMetrics(self, a):
        index = int(a[0] or 0)
        if index == 0x1000:  # SM_REMOTESESSION
            return 0
        metrics = {
            0: 1920, 1: 1080, 2: 17, 3: 17, 4: 23, 5: 1, 6: 1, 7: 3, 8: 3,
            9: 17, 10: 17, 11: 32, 12: 32, 13: 32, 14: 32, 15: 19,
            16: 1920, 17: 1040, 18: 0, 19: 1, 20: 17, 21: 17, 22: 0, 23: 0,
            28: 112, 29: 27, 30: 16, 31: 16, 32: 4, 33: 4, 34: 112, 35: 27,
            36: 4, 37: 4, 38: 48, 39: 48, 40: 0, 41: 0, 42: 0, 43: 3,
            49: 16, 50: 16, 57: 112, 58: 27, 59: 1928, 60: 1088,
            61: 1920, 62: 1040, 63: 1, 67: 0, 68: 2, 69: 2, 70: 0,
            71: 13, 72: 13, 73: 0, 74: 0, 75: 1, 76: 0, 77: 0,
            78: 1920, 79: 1080, 80: 1, 81: 1, 82: 1, 83: 1, 84: 1,
            86: 0, 87: 0, 88: 0, 89: 0, 91: 0, 92: 0, 94: 0, 95: 0,
        }
        return metrics.get(index, 0)

    def api_CorExitProcess(self, a):
        self._event("process", "CorExitProcess", f"exit code {a[0]}", action="exit", code=a[0])
        self._stop("cor_exit")
        return 0

    def api_IsProcessorFeaturePresent(self, a):
        return 1

    def api_wsprintfA(self, a):
        fmt = self._read_cstr(a[1]) if a[1] else ""
        text = self._format_c(fmt, self._va_stack_ptr(2), default_wide=False, max_out=1024)
        if a[0]:
            self._write_cstr(a[0], text, 1024)
        return len(text)

    def api_InitializeCriticalSectionEx(self, a):
        return 1

    def api_RtlInitAnsiString(self, a):
        src = self._read_cstr(a[1])
        if a[0]:
            self._write(a[0], len(src).to_bytes(2, "little") + (len(src) + 1).to_bytes(2, "little"))
            self._write_ptr(a[0] + 4, a[1])
        return 0

    def api_RtlAnsiStringToUnicodeString(self, a):
        if not a[1] or not a[0]:
            return 0
        length = int.from_bytes(self._read(a[1], 2) or b"\x00\x00", "little")
        buffer_ptr = self._read_ptr(a[1] + 4)
        text = self._read_cstr(buffer_ptr) if buffer_ptr else ""
        if not text and length:
            text = (self._read(buffer_ptr, length) or b"").decode("latin-1", "replace")
        target = self._alloc(max(0x1000, len(text) * 2 + 2))
        if not target:
            return 0xC0000017
        self._write_cstr(target, text, 4096, wide=True)
        self._write(a[0], (len(text) * 2).to_bytes(2, "little") + (len(text) * 2 + 2).to_bytes(2, "little"))
        self._write_ptr(a[0] + 4, target)
        return 0

    def api_RtlFreeUnicodeString(self, a):
        return 0

    def _toolhelp_process_list(self) -> list[tuple[str, int, int]]:
        lst = getattr(self, "_toolhelp_procs", None)
        if lst is None:
            lst = [
                ("System", 4, 0), ("smss.exe", 400, 4), ("csrss.exe", 500, 400),
                ("wininit.exe", 520, 400), ("winlogon.exe", 600, 400),
                ("services.exe", 700, 520), ("lsass.exe", 720, 520),
                ("svchost.exe", 800, 700), ("explorer.exe", 2000, 600),
                ("dwm.exe", 2100, 2000), ("RuntimeBroker.exe", 2200, 2000),
                (self.name or "sample.exe", 4242, 2000),
            ]
            self._toolhelp_procs = lst
        return lst

    def _toolhelp_fill_process(self, ptr: int, name: str, pid: int, ppid: int, wide: bool) -> bool:
        if not ptr:
            return False
        base = 44 if self.is64 else 36
        try:
            sz = int(self._read_u32(ptr)) if ptr else 0
        except Exception:
            sz = 0
        want = base + 260 * (2 if wide else 1)
        size = max(want, min(sz, want + 16)) if sz >= base + 16 else want
        buf = bytearray(size)
        struct.pack_into("<III", buf, 0, size, 0, pid & 0xFFFFFFFF)
        if self.is64:
            struct.pack_into("<Q", buf, 16, 0)
            struct.pack_into("<IIII", buf, 24, 0, 1, ppid & 0xFFFFFFFF, 8)
            struct.pack_into("<I", buf, 40, 0)
        else:
            struct.pack_into("<IIIII", buf, 12, 0, 0, 1, ppid & 0xFFFFFFFF, 8)
            struct.pack_into("<I", buf, 32, 0)
        if wide:
            raw = (name[:259].encode("utf-16le", "replace") + b"\0\0")[:518]
        else:
            raw = (name[:259].encode("gbk", "replace") + b"\0")[:260]
        buf[base:base + len(raw)] = raw
        self._write(ptr, bytes(buf))
        return True

    def _toolhelp_fill_module(self, ptr: int, name: str, path: str, wide: bool) -> bool:
        if not ptr:
            return False
        if self.is64:
            base_mod, base_path = 48, 48 + (512 if wide else 256)
        else:
            base_mod, base_path = 32, 32 + (512 if wide else 256)
        want = base_path + 520 if wide else base_path + 260
        try:
            sz = int(self._read_u32(ptr))
        except Exception:
            sz = 0
        size = max(want, min(sz, want + 16)) if sz >= base_mod + 16 else want
        buf = bytearray(size)
        struct.pack_into("<IIIII", buf, 0, size, 0, 4242, 0xFFFF, 0xFFFF)
        if self.is64:
            struct.pack_into("<Q", buf, 24, self.image_base)
            struct.pack_into("<I", buf, 32, min(self.image_size, 0xFFFFFFFF))
            struct.pack_into("<Q", buf, 40, self.image_base)
        else:
            struct.pack_into("<III", buf, 20, self.image_base & 0xFFFFFFFF,
                             min(self.image_size, 0xFFFFFFFF), self.image_base & 0xFFFFFFFF)
        if wide:
            raw = (name[:255].encode("utf-16le", "replace") + b"\0\0")[:510]
            raw2 = (path[:259].encode("utf-16le", "replace") + b"\0\0")[:518]
        else:
            raw = (name[:255].encode("gbk", "replace") + b"\0")[:256]
            raw2 = (path[:259].encode("gbk", "replace") + b"\0")[:260]
        buf[base_mod:base_mod + len(raw)] = raw
        buf[base_path:base_path + len(raw2)] = raw2
        self._write(ptr, bytes(buf))
        return True

    @staticmethod
    def _is_invalid_handle(value: int) -> bool:
        return (int(value or 0) & 0xFFFFFFFF) in (0, 0xFFFFFFFF)

    def api_CreateToolhelp32Snapshot(self, a):
        flags = int(a[0] or 0) & 0xFFFFFFFF
        self._event("process", "CreateToolhelp32Snapshot", f"flags=0x{flags:x}", action="snapshot")
        if not (flags & 0x1F):
            self._last_error = 87
            return 0xFFFFFFFF
        snaps = getattr(self, "_toolhelp_snaps", None)
        if snaps is None:
            snaps = {}
            self._toolhelp_snaps = snaps
            self._toolhelp_next = 0x7600
        h = self._toolhelp_next
        self._toolhelp_next += 4
        snaps[h] = {"idx": 0, "flags": flags}
        return h

    def _toolhelp_seq(self, a: list[int], wide: bool, kind: str) -> int:
        h = int(a[0] or 0) & 0xFFFFFFFF
        ptr = int(a[1] or 0) if len(a) > 1 else 0
        snaps = getattr(self, "_toolhelp_snaps", None)
        st = snaps.get(h) if snaps else None
        if st is None or not ptr:
            return 0
        if kind == "process":
            seq = self._toolhelp_process_list()
            if st["idx"] >= len(seq):
                return 0
            name, pid, ppid = seq[st["idx"]]
            st["idx"] += 1
            return 1 if self._toolhelp_fill_process(ptr, name, pid, ppid, wide) else 0
        mods = [self.name or "sample.exe", "ntdll.dll", "kernel32.dll", "kernelbase.dll"]
        if st["idx"] >= len(mods):
            return 0
        name = mods[st["idx"]]
        st["idx"] += 1
        path = f"C:\\Windows\\System32\\{name}" if name.lower() != (self.name or "").lower() else f"C:\\dreamav\\{name}"
        return 1 if self._toolhelp_fill_module(ptr, name, path, wide) else 0

    def api_Process32First(self, a):
        return self._toolhelp_seq(a, False, "process")

    def api_Process32Next(self, a):
        return self._toolhelp_seq(a, False, "process")

    def api_Process32FirstW(self, a):
        return self._toolhelp_seq(a, True, "process")

    def api_Process32NextW(self, a):
        return self._toolhelp_seq(a, True, "process")

    def api_Module32First(self, a):
        return self._toolhelp_seq(a, False, "module")

    def api_Module32Next(self, a):
        return self._toolhelp_seq(a, False, "module")

    def api_Module32FirstW(self, a):
        return self._toolhelp_seq(a, True, "module")

    def api_Module32NextW(self, a):
        return self._toolhelp_seq(a, True, "module")

    def api_FindAtomA(self, a):
        text = self._read_cstr(a[0])
        for atom, value in self._atoms.items():
            if value == text:
                return atom
        return 0

    def api_abort(self, a):
        self._stop("abort")
        return 0

    def api_HeapSize(self, a):
        return 0x1000

    def api_HeapReAlloc(self, a):
        old = int(a[2] or 0) & 0xFFFFFFFF
        new_size = int(a[3] or 0)
        if not old:
            return self._alloc(new_size)
        if new_size <= 0 or new_size > ALLOC_SINGLE_LIMIT:
            return 0
        old_size = int(self._allocs.get(old, 0))
        # _alloc 按页对齐分配且不复用旧块；请求仍落在旧块页内时直接返回原地址，
        # 既不破坏既有内容也避免频繁 strcat/realloc 把堆额度耗尽。
        if old_size and new_size <= old_size:
            return old
        new_base = self._alloc(new_size)
        if not new_base:
            return 0
        if old_size:
            data = self._read(old, min(old_size, new_size))
            if data:
                self._write(new_base, data)
        elif a[0]:
            # 未知旧块长度：尽力拷贝到新块起始一页，保留调用方最常用的前缀数据。
            data = self._read(old, min(PAGE, new_size))
            if data:
                self._write(new_base, data)
        return new_base

    def api_GetTimeZoneInformation(self, a):
        if a[0]:
            self._write(a[0], bytes(172))
        return 1

    def api_SHGetSpecialFolderPathA(self, a):
        self._write_cstr(a[1], "C:\\Users\\Public", a[3] or 260)
        return 1

    @staticmethod
    def _known_folder_for_csidl(csidl: int) -> str:
        csidl &= 0xFF
        mapping = {
            0x05: "C:\\Users\\analyst\\Documents",
            0x07: "C:\\Users\\analyst\\Desktop",
            0x1A: "C:\\Users\\analyst\\AppData\\Roaming",
            0x1C: "C:\\Users\\analyst\\AppData\\Local",
            0x23: "C:\\Program Files",
            0x24: "C:\\Windows",
            0x26: "C:\\Program Files (x86)",
            0x28: "C:\\Windows\\System32",
        }
        return mapping.get(csidl, "C:\\Users\\analyst\\AppData\\Roaming")

    def api_SHGetKnownFolderPath(self, a):
        path = "C:\\Users\\analyst\\AppData\\Roaming"
        try:
            raw = self._read(int(a[0] or 0), 16) or b""
            if len(raw) == 16:
                g = "%08X-%04X-%04X-%s-%s" % (
                    int.from_bytes(raw[0:4], "little"), int.from_bytes(raw[4:6], "little"),
                    int.from_bytes(raw[6:8], "little"), raw[8:10].hex().upper(), raw[10:16].hex().upper())
                folder_map = {
                    "F1B32785-6FBA-4FCF-9D55-7B8E7F157091": "C:\\Users\\analyst\\AppData\\Local",
                    "A520A1A4-1780-4FF6-BD18-167343C5AF16": "C:\\Users\\analyst\\AppData\\LocalLow",
                    "62AB5D82-FDC1-4DC3-A9DD-070D1D495D97": "C:\\ProgramData",
                    "7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E": "C:\\Program Files (x86)",
                    "6D809377-6AF0-444B-8957-A3773F02200E": "C:\\Program Files",
                    "1AC14E77-02E7-4E5D-B744-2EB1AE5198B7": "C:\\Windows\\System32",
                    "F38BF404-1D43-42F2-9305-67DE0B28FC23": "C:\\Windows",
                    "5E6C858F-0E22-4760-9AFE-EA3317B67173": "C:\\Users\\analyst",
                    "B4BFCC3A-DB2C-424C-B029-7FE99A87C641": "C:\\Users\\analyst\\Desktop",
                    "ED4824AF-DCE4-45A8-81E2-FC7965083634": "C:\\Users\\Public\\Documents",
                }
                path = folder_map.get(g, path)
        except Exception:
            pass
        self._event("environment", "SHGetKnownFolderPath", path, path=path)
        if a[3]:
            ptr = self._scratch_ptr("knownfolder", 0x1000)
            self._write_cstr(ptr, path, 260, wide=True)
            self._write_ptr(a[3], ptr)
            return 0
        return 0x80004005

    def api_SHGetFolderPathA(self, a):
        path = self._known_folder_for_csidl(int(a[1] or 0))
        if a[4]:
            self._write_cstr(a[4], path, 260)
        self._event("environment", "SHGetFolderPathA", path, path=path)
        return 0

    def api_SHGetFolderPathW(self, a):
        path = self._known_folder_for_csidl(int(a[1] or 0))
        if a[4]:
            self._write_cstr(a[4], path, 260, wide=True)
        self._event("environment", "SHGetFolderPathW", path, path=path)
        return 0

    def api_DeviceIoControl(self, a):
        if a[6]:
            self._write_u32(a[6], 0)
        self._event("device", "DeviceIoControl", f"ioctl=0x{a[1]:x}", ioctl=a[1])
        return 1

    def api_CloseServiceHandle(self, a):
        return 1

    def api_CreateThread(self, a):
        start = int(a[2] or 0)
        # CreateThread(lpAttr, dwStackSize, lpStartAddress, lpParameter,
        #              dwCreationFlags, lpThreadId)：第 4 个参数才是 lpParameter，
        # 第 6 个 lpThreadId 只是输出槽。旧实现误把 a[5] 当 param，导致 x64 线程入口
        # RCX=0（应为上下文指针）并在线程内读空指针崩溃。
        param = int(a[3] or 0)
        if len(a) > 5 and a[5]:
            try:
                self._write_u32(int(a[5]), 0x880)
            except Exception:
                pass
        self._event(
            "thread",
            "CreateThread",
            f"start=0x{start:x}",
            start=start,
            parameter=param,
        )
        # 指令级线程模拟：同步进入线程入口（单线程语义），让「主线程只等待/退出、
        # 真正载荷在线程里」的样本也能跑出行为。嵌套最多 2 层，目标必须可执行。
        if (
            start
            and self._thread_depth < 2
            and self._is_exec_target(start)
            and not self._vb_method_active
        ):
            if len(self._pending_threads) < 64:
                self._pending_threads.append((start, param & (0xFFFFFFFFFFFFFFFF if self.is64 else 0xFFFFFFFF)))
        return 0x880

    def _borlndmm_alloc(self, size: int) -> int:
        size = max(int(size or 0), 1)
        aligned = (size + 15) & ~15
        pool = getattr(self, "_borlndmm_pool", None)
        if pool is None or pool[2] + aligned > pool[1]:
            chunk = max(0x100000, aligned + 0x1000)
            base = self._alloc(chunk, 0x04)
            if not base:
                return 0
            pool = [base, chunk, 0]
            self._borlndmm_pool = pool
        ptr = pool[0] + pool[2]
        pool[2] += aligned
        sizes = getattr(self, "_borlndmm_sizes", None)
        if sizes is None:
            sizes = {}
            self._borlndmm_sizes = sizes
        sizes[ptr] = size
        return ptr

    def _handle_borlndmm_api(self, name: str) -> bool:
        """Borlndmm.dll 的 Delphi 内存管理器导出（register 调用约定）。

        Delphi 使用运行时包的 x86/x64 程序常直接调用 GetProcAddress("borlndmm.dll",
        "@Borlndmm@SysGetMem$qqri")；旧实现按未建模返回 0，导致 Delphi 启动时抛
        "Runtime error 203"（内存不足）立即退出。这里按真实 register/Win64 ABI 读取
        参数并返回可读写内存，全部由模拟器堆分配（不执行真实系统代码）。
        """
        short = name.rsplit("@", 1)[-1].split("$", 1)[0]
        if short not in {
            "SysGetMem", "SysFreeMem", "SysReallocMem", "SysAllocMem",
            "SysRegisterExpectedMemoryLeak", "SysUnregisterExpectedMemoryLeak",
            "HeapAddRef", "HeapRelease", "GetNewMemMgr",
        }:
            return False
        if self.is64:
            regs = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)
        else:
            regs = (UC_X86_REG_EAX, UC_X86_REG_EDX, UC_X86_REG_ECX)
        vals = [int(self._uc.reg_read(r)) for r in regs]
        ret = 0
        if short in ("SysGetMem", "SysAllocMem"):
            ret = self._borlndmm_alloc(vals[0])
        elif short == "SysFreeMem":
            ret = 0
        elif short == "SysReallocMem":
            old_ptr = int(vals[0] or 0)
            new_size = int(vals[1] or 0)
            if not old_ptr:
                ret = self._borlndmm_alloc(new_size)
            elif not new_size:
                ret = 0
            else:
                ret = self._borlndmm_alloc(new_size)
                if ret:
                    old_size = int((getattr(self, "_borlndmm_sizes", {}) or {}).get(old_ptr, new_size))
                    n = min(old_size, new_size)
                    if n > 0:
                        try:
                            self._write(ret, self._read(old_ptr, n))
                        except Exception:
                            pass
        elif short == "GetNewMemMgr":
            ret = self._scratch_ptr("borlndmm_memmgr", 0x200)
        elif short in ("HeapAddRef", "HeapRelease"):
            ret = 1
        else:
            ret = 0
        self._trace.append((name, tuple(vals[:2]), ret))
        self._write_return(ret)
        self._simulate_ret(0)
        return True

    def api__beginthreadex(self, a):
        # _beginthreadex(security, stack_size, start, arglist, initflag, thrdaddr)
        # 与 CreateThread 同样的指令级同步线程语义；CRT 内部只负责创建线程，
        # 这里直接返回有效句柄并排队入口，避免未建模返回 0 导致载荷线程永不运行。
        start = int(a[2] or 0)
        param = int(a[3] or 0)
        if len(a) > 5 and a[5]:
            try:
                self._write_u32(int(a[5]), 0x880)
            except Exception:
                pass
        self._event("thread", "_beginthreadex", f"start=0x{start:x}", start=start, parameter=param)
        if (
            start
            and self._thread_depth < 2
            and self._is_exec_target(start)
            and not self._vb_method_active
        ):
            if len(self._pending_threads) < 64:
                self._pending_threads.append((start, param & (0xFFFFFFFFFFFFFFFF if self.is64 else 0xFFFFFFFF)))
        return 0x880

    def api__beginthread(self, a):
        # _beginthread(start_address, stack_size, arglist) -> uintptr_t
        start = int(a[0] or 0)
        param = int(a[2] or 0)
        self._event("thread", "_beginthread", f"start=0x{start:x}", start=start, parameter=param)
        if (
            start
            and self._thread_depth < 2
            and self._is_exec_target(start)
            and not self._vb_method_active
        ):
            if len(self._pending_threads) < 64:
                self._pending_threads.append((start, param & (0xFFFFFFFFFFFFFFFF if self.is64 else 0xFFFFFFFF)))
        return 0x884

    def api__endthreadex(self, a):
        return self._stop_if_current_thread(0) if hasattr(self, "_stop_if_current_thread") else 0

    def api_IsOS(self, a):
        # shlwapi!IsOS 老 API：查询当前系统是否满足经典 OS 标志（NT/2000+ 等）。
        # 模拟 Windows 10，所有现代版本查询都返回 TRUE。
        return 1

    def api_SHELL32_IsSystemUpgradeInProgress(self, a):
        return 0

    # ============================================================ 云镜 v2：CRT 启动链 / 高频桩
    # 说明：按语料诊断（artifacts/云镜升级评估，docs/RECEPTOR_UPGRADE_20261219.md）补齐
    # 高频未建模 API。仍然只做「行为可见」的最小语义，不执行真实系统代码。

    # ---- CRT 启动链（cdecl）----
    def _fill_main_args(self, argc_ptr, argv_ptr, env_ptr, wide=False):
        """为 __getmainargs / __wgetmainargs 布置 argc=1 的 argv/envp。"""
        ptr = 8 if self.is64 else 4
        cached = self._main_args
        if cached.get("wide") != wide or not cached.get("argv_arr"):
            name_ptr = self._alloc(0x100)
            env_str = self._alloc(0x100)
            argv_arr = self._alloc(0x100)
            env_arr = self._alloc(0x100)
            if not (name_ptr and env_str and argv_arr and env_arr):
                return -1
            self._write_cstr(name_ptr, f"C:\\dreamav\\{self.name}", 250, wide=wide)
            self._write_cstr(env_str, "PATH=C:\\Windows\\System32;C:\\Windows", 250, wide=wide)
            self._write_ptr(argv_arr, name_ptr)
            self._write_ptr(argv_arr + ptr, 0)
            self._write_ptr(env_arr, env_str)
            self._write_ptr(env_arr + ptr, 0)
            cached.clear()
            cached.update({"wide": wide, "argv_arr": argv_arr, "env_arr": env_arr})
        if argc_ptr:
            self._write_u32(argc_ptr, 1)
        if argv_ptr:
            self._write_ptr(argv_ptr, cached["argv_arr"])
        if env_ptr:
            self._write_ptr(env_ptr, cached["env_arr"])
        return 0

    def api___getmainargs(self, a):
        return self._fill_main_args(a[0], a[1], a[2], wide=False)

    def api___GetMainArgs(self, a):
        # MSVC/MinGW msvcrt 的 __GetMainArgs 与 UCRT __getmainargs 语义相同（5 个 cdecl 参数）。
        return self._fill_main_args(a[0], a[1], a[2], wide=False)

    def api___wGetMainArgs(self, a):
        return self._fill_main_args(a[0], a[1], a[2], wide=True)

    def api___wgetmainargs(self, a):
        return self._fill_main_args(a[0], a[1], a[2], wide=True)

    def _main_args_cell(self, key):
        cell = self._scratch_ptr(key, 8)
        if not cell:
            return 0
        if key not in self._main_args:
            target_wide = key in ("wargv", "wenviron")
            if not self._main_args.get("argv_arr") or (
                bool(self._main_args.get("wide")) != target_wide
            ):
                self._fill_main_args(0, 0, 0, wide=target_wide)
            if key == "argc":
                self._write_u32(cell, 1)
            elif key in ("argv", "wargv"):
                self._write_ptr(cell, self._main_args.get("argv_arr", 0))
            elif key in ("environ", "wenviron"):
                self._write_ptr(cell, self._main_args.get("env_arr", 0))
            self._main_args[key] = cell
        return cell

    def api___p___argc(self, a):
        return self._main_args_cell("argc")

    def api___p___argv(self, a):
        return self._main_args_cell("argv")

    def api___p___wargv(self, a):
        return self._main_args_cell("wargv")

    def api___p__environ(self, a):
        return self._main_args_cell("environ")

    def api___p___initenv(self, a):
        return self._main_args_cell("environ")

    def api___p___winitenv(self, a):
        return self._main_args_cell("wenviron")

    def api__get_initial_narrow_environment(self, a):
        if not self._main_args.get("argv_arr") or self._main_args.get("wide"):
            self._fill_main_args(0, 0, 0, wide=False)
        return self._main_args.get("env_arr", 0)

    def api__get_initial_wide_environment(self, a):
        if not self._main_args.get("argv_arr") or not self._main_args.get("wide"):
            self._fill_main_args(0, 0, 0, wide=True)
        return self._main_args.get("env_arr", 0)

    def _crt_initterm(self, a, stop_on_nonzero: bool) -> int:
        """_initterm(start, end)：逐个调用 [start, end) 里的非空函数指针。

        通过重入桩（__reentry_return__）实现「call 回调 → 回到桩 → 下一个」，
        不需要在 unicorn 回调里嵌套 emu_start。
        """
        start, end = int(a[0] or 0), int(a[1] or 0)
        ptr = 8 if self.is64 else 4
        targets: list[int] = []
        if start and end > start and (end - start) <= ptr * REENTRY_MAX_STEPS * 2:
            for index in range((end - start) // ptr):
                fn = self._read_ptr(start + index * ptr)
                if fn and self._is_exec_target(fn):
                    targets.append(fn)
        if not targets:
            return 0
        self._begin_reentry(targets[:REENTRY_MAX_STEPS], cleanup=0, stop_on_nonzero=stop_on_nonzero)
        return 0

    def api__initterm(self, a):
        return self._crt_initterm(a, stop_on_nonzero=False)

    def api__initterm_e(self, a):
        return self._crt_initterm(a, stop_on_nonzero=True)

    def api__assert(self, a):
        expr = self._read_cstr(a[0]) if a[0] else ""
        file = self._read_cstr(a[1]) if a[1] else ""
        self._event("crt_assert", "_assert", f"{file}:{a[2]} {expr}"[:200])
        return 0

    def api__wassert(self, a):
        expr = self._read_wstr(a[0]) if a[0] else ""
        file = self._read_wstr(a[1]) if a[1] else ""
        self._event("crt_assert", "_wassert", f"{file}:{a[2]} {expr}"[:200])
        return 0

    def api__lock(self, a):
        return 0

    def api__unlock(self, a):
        return 0

    def api__wsetlocale(self, a):
        cell = self._scratch_ptr("wlocale", 16)
        if cell:
            self._write_cstr(cell, "C", 8, wide=True)
        return cell

    def api__time64(self, a):
        stamp = 1_794_077_376  # 2026-11-14 左右
        if a[0]:
            self._write(a[0], stamp.to_bytes(8, "little"))
        return stamp

    def api_exit(self, a):
        self._event("process", "exit", f"exit code {a[0]}", action="exit", code=a[0])
        self._stop("exit_process")
        return 0

    def api__exit(self, a):
        return self.api_exit(a)

    def api__cexit(self, a):
        return 0

    # ---- CRT 字符串 / 内存（cdecl）----
    def api_strlen(self, a):
        return len(self._read_cstr(a[0], MAX_STRING * 4))

    def api_wcslen(self, a):
        return len(self._read_wstr(a[0]))

    def api_strcmp(self, a):
        left, right = self._read_cstr(a[0]), self._read_cstr(a[1])
        return (left > right) - (left < right)

    def api_strncmp(self, a):
        limit = int(a[2] or 0)
        left, right = self._read_cstr(a[0])[:limit], self._read_cstr(a[1])[:limit]
        return (left > right) - (left < right)

    def api__wcsicmp(self, a):
        left, right = self._read_wstr(a[0]).lower(), self._read_wstr(a[1]).lower()
        return (left > right) - (left < right)

    def api_wcscmp(self, a):
        left, right = self._read_wstr(a[0]), self._read_wstr(a[1])
        return (left > right) - (left < right)

    def api_strcpy(self, a):
        text = self._read_cstr(a[1])
        self._write_cstr(a[0], text, len(text) + 1)
        return a[0]

    def api_strcpy_s(self, a):
        size = int(a[1] or 0)
        if size <= 0:
            return 22  # EINVAL
        text = self._read_cstr(a[2])
        self._write_cstr(a[0], text, size)
        return 0

    def api_strcat(self, a):
        base = self._read_cstr(a[0])
        extra = self._read_cstr(a[1])
        self._write_cstr(a[0], base + extra, len(base) + len(extra) + 1)
        return a[0]

    def api_strchr(self, a):
        text = self._read_cstr(a[0])
        ch = chr(a[1] & 0xFF)
        index = len(text) if ch == "\x00" else text.find(ch)
        return a[0] + index if index >= 0 else 0

    def api_strstr(self, a):
        text, needle = self._read_cstr(a[0]), self._read_cstr(a[1])
        index = text.find(needle) if needle else 0
        return a[0] + index if index >= 0 else 0

    def api_strrchr(self, a):
        text = self._read_cstr(a[0])
        ch = chr(a[1] & 0xFF)
        index = len(text) if ch == "\x00" else text.rfind(ch)
        return a[0] + index if index >= 0 else 0

    def api__strcmpi(self, a):
        left, right = self._read_cstr(a[0]).lower(), self._read_cstr(a[1]).lower()
        return (left > right) - (left < right)

    def api_tolower(self, a):
        value = int(a[0]) & 0xFFFFFFFF
        byte = value & 0xFF
        return (value & ~0xFF) | (byte + 32) if 0x41 <= byte <= 0x5A else value

    def api_toupper(self, a):
        value = int(a[0]) & 0xFFFFFFFF
        byte = value & 0xFF
        return (value & ~0xFF) | (byte - 32) if 0x61 <= byte <= 0x7A else value

    def api_wcscpy(self, a):
        text = self._read_wstr(a[1])
        self._write_cstr(a[0], text, len(text) + 1, wide=True)
        return a[0]

    def api_wcscpy_s(self, a):
        size = int(a[1] or 0)
        if size <= 0:
            return 22
        text = self._read_wstr(a[2])
        self._write_cstr(a[0], text, size, wide=True)
        return 0

    def api_wcscat_s(self, a):
        size = int(a[1] or 0)
        if size <= 0 or not a[0]:
            return 22
        base = self._read_wstr(a[0])
        extra = self._read_wstr(a[2])
        if len(base) + len(extra) + 1 > size:
            if size:
                self._write(a[0], b"\x00\x00", 2)
            return 34  # ERANGE
        self._write_cstr(a[0], base + extra, size, wide=True)
        return 0

    def api__wfindfirst64(self, a):
        pat = self._read_wstr(a[0]) if a[0] else ""
        self._event("file", "_wfindfirst64", pat, action="find", path=pat)
        if len(a) > 1 and a[1]:
            blob = bytearray(560)  # _wfinddata64_t (x64/x86 均按 8 字节对齐)
            blob[0:4] = (0x80).to_bytes(4, "little")  # _A_NORMAL
            self._write(a[1], bytes(blob))
            name = pat.replace("/", "\\").rsplit("\\", 1)[-1].replace("*", "").replace("?", "")
            if not name:
                name = "file"
            self._write_cstr(a[1] + 40, name, 260, wide=True)
        self._last_error = 0
        return 0xD101

    def api__wfindnext64(self, a):
        # 单条虚拟目录项：首次 _wfindfirst64 已返回条目，后续枚举无更多匹配。
        return -1

    def api__findfirst64(self, a):
        pat = self._read_cstr(a[0]) if a[0] else ""
        self._event("file", "_findfirst64", pat, action="find", path=pat)
        if len(a) > 1 and a[1]:
            blob = bytearray(300)  # _finddata64_t
            blob[0:4] = (0x80).to_bytes(4, "little")
            self._write(a[1], bytes(blob))
            name = pat.replace("/", "\\").rsplit("\\", 1)[-1].replace("*", "").replace("?", "") or "file"
            self._write_cstr(a[1] + 40, name, 260)
        self._last_error = 0
        return 0xD102

    def api__findnext64(self, a):
        return -1

    def api_wcsrchr(self, a):
        text = self._read_wstr(a[0])
        ch = chr(a[1] & 0xFFFF)
        index = len(text) if ch == "\x00" else text.rfind(ch)
        return a[0] + index * 2 if index >= 0 else 0

    def _memcmp_maybe_accel_scan(self, a, left: bytes, right: bytes) -> bool:
        """只读 memcmp 线性自扫描循环的等价快进。

        壳/感染体常用 ``for (i=0; i<size; i++) if (memcmp(buf+i, pat, n)==0)``
        逐字节找标记；每次 memcmp 都是无副作用的只读比较，但逐字节调用会耗尽
        API 预算。这里先验证连续调用点、指针 +1 与索引寄存器 +1，然后在同一块
        内存里预计算首个匹配偏移并推进索引寄存器；不跳过任何写操作/系统调用，
        后续仍由样本自己执行到匹配位置并走正常分支。
        """
        uc = self._uc
        if uc is None or self.is64 or len(left) != len(right) or len(right) < 4 or len(right) > 64:
            return False
        retaddr = self._read_u32(self._sp())
        if not retaddr:
            return False
        key = (retaddr, int(a[1]), len(right))
        st = self._memcmp_scan_cache.get(key)
        reg_defs = (
            ("ebx", UC_X86_REG_EBX), ("ecx", UC_X86_REG_ECX), ("edx", UC_X86_REG_EDX),
            ("esi", UC_X86_REG_ESI), ("edi", UC_X86_REG_EDI),
        )
        regs_now = {name: int(uc.reg_read(reg)) & 0xFFFFFFFF for name, reg in reg_defs}
        ptr = int(a[0]) & 0xFFFFFFFF
        if st is None or st.get("done") or ptr != st["last"] + 1:
            self._memcmp_scan_cache[key] = {
                "base": ptr, "last": ptr, "n": 1, "pattern": right,
                "regs_prev": regs_now, "done": False,
            }
            return False
        idx = ptr - st["base"]
        st["n"] += 1
        st["last"] = ptr
        cands = {
            name for name, _reg in reg_defs
            if st["regs_prev"].get(name) == idx - 1 and regs_now.get(name) == idx
        }
        if st["n"] >= 3 and cands:
            limit = min(int(getattr(self.budget, "max_file_bytes", 8 * 1024 * 1024) or 8 * 1024 * 1024), 32 * 1024 * 1024)
            # 同一扫描循环只读一次镜像快照并复用：此前每次 memcmp 都重新
            # mem_read 8MB，数百次逐字节比较会吃掉数秒预算。
            blob = st.get("blob")
            if blob is None:
                blob = self._read_chunked(st["base"], limit) or b""
                st["blob"] = blob
            pos = blob.find(st["pattern"], idx + 1)
            if pos > idx + 1:
                reg_map = dict(reg_defs)
                for name in cands:
                    uc.reg_write(reg_map[name], pos - 1)
                st["done"] = True
                self._notes.append(
                    f"只读 memcmp 自扫描循环等价快进：偏移 {idx}→{pos}（只读比较，未跳过写/系统调用）"
                )
                return True
            if pos < 0:
                # 剩余缓冲里已不可能再匹配；避免后续每次比较重复全量扫描。
                st["done"] = True
        st["regs_prev"] = regs_now
        return False

    def api_memcmp(self, a):
        size = min(int(a[2] or 0), 1 << 20)
        left = self._read(a[0], size) or b""
        right = self._read(a[1], size) or b""
        if left == right and len(left) == size and size > 0:
            return 0
        self._memcmp_maybe_accel_scan(a, left, right)
        return (left > right) - (left < right)

    def api_memchr(self, a):
        ptr = int(a[0] or 0)
        ch = int(a[1] or 0) & 0xFF
        size = min(int(a[2] or 0), 1 << 20)
        if not ptr or size <= 0:
            return 0
        data = self._read(ptr, size) or b""
        idx = data.find(bytes((ch,)))
        return ptr + idx if idx >= 0 else 0

    def api_memmove(self, a):
        return self.api_memcpy(a)

    def api_atoi(self, a):
        text = self._read_cstr(a[0]).strip()
        try:
            return int(text.split()[0]) if text else 0
        except ValueError:
            return 0

    def api__atoi64(self, a):
        return self.api_atoi(a)

    def api_strtol(self, a):
        text = self._read_cstr(a[0]).strip()
        base = int(a[2] or 10)
        if base not in (8, 10, 16):
            base = 10
        try:
            return int(text.split()[0], base) if text else 0
        except ValueError:
            return 0

    # ---- Kernel32 / 加载器 / 同步 / 跟踪 ----
    def api_DisableThreadLibraryCalls(self, a):
        return 1

    def api_InitializeSListHead(self, a):
        if a[0]:
            self._write(a[0], bytes(16 if self.is64 else 8))
        return 0

    def api_InterlockedFlushSList(self, a):
        return 0

    def _create_named_event(self, name: str, api: str, manual: bool = False, initial: bool = False) -> int:
        if name and name in self._named_events:
            handle = int(self._named_events[name])
            self._event_state.setdefault(
                handle, {"manual": bool(manual), "signaled": bool(initial), "name": name}
            )
            self._last_error = 183
            return handle
        handle = self._new_kernel_handle()
        self._event_state[handle] = {
            "manual": bool(manual),
            "signaled": bool(initial),
            "name": name,
        }
        if name:
            self._named_events[name] = handle
            self._event("sync", api, name, name=name)
        self._last_error = 0
        return handle

    def api_CreateEventA(self, a):
        name = self._read_cstr(a[3]) if a[3] else ""
        return self._create_named_event(
            name, "CreateEventA", bool(a[1]) if len(a) > 1 else False,
            bool(a[2]) if len(a) > 2 else False,
        )

    def api_CreateEventW(self, a):
        name = self._read_wstr(a[3]) if a[3] else ""
        return self._create_named_event(
            name, "CreateEventW", bool(a[1]) if len(a) > 1 else False,
            bool(a[2]) if len(a) > 2 else False,
        )

    def api_OpenEventA(self, a):
        name = self._read_cstr(a[2]) if a[2] else ""
        self._event("sync", "OpenEventA", name, name=name)
        if not name or name not in self._named_events:
            self._last_error = 2
            return 0
        handle = int(self._named_events[name])
        self._event_state.setdefault(handle, {"manual": False, "signaled": False, "name": name})
        return handle

    def api_OpenEventW(self, a):
        name = self._read_wstr(a[2]) if a[2] else ""
        self._event("sync", "OpenEventW", name, name=name)
        if not name or name not in self._named_events:
            self._last_error = 2
            return 0
        handle = int(self._named_events[name])
        self._event_state.setdefault(handle, {"manual": False, "signaled": False, "name": name})
        return handle

    def api_SetEvent(self, a):
        handle = int(a[0] or 0)
        st = self._event_state.get(handle)
        if st is not None:
            st["signaled"] = True
        if st is not None and self._resume_parked_thread(handle):
            # 自动复位事件被等待成功的线程消费；手动复位事件保持置信号。
            if not st.get("manual"):
                st["signaled"] = False
            return 1
        self._flush_pending_thread(1, 1)
        return 1

    def api_ResetEvent(self, a):
        st = self._event_state.get(int(a[0] or 0))
        if st is not None:
            st["signaled"] = False
        return 1

    def api_GetSystemDefaultUILanguage(self, a):
        return 0x0409

    def api_GetUserDefaultUILanguage(self, a):
        return 0x0409

    def api_GetSystemDefaultLangID(self, a):
        return 0x0409

    def api_GetUserDefaultLangID(self, a):
        return 0x0409

    def api_GetConsoleOutputCP(self, a):
        return 437

    def api_GetVersionExW(self, a):
        if a[0]:
            # 同 GetVersionExA：按调用方传入的 dwOSVersionInfoSize（276=OSVERSIONINFOW，
            # 284=OSVERSIONINFOEXW）截断写入，避免覆盖调用方栈缓冲区之外的返回地址。
            size = self._read_u32(a[0]) or 276
            size = max(0, min(size, 284))
            if size >= 20:
                blob = bytearray(size)  # OSVERSIONINFOEXW 子集
                blob[0:4] = int(size).to_bytes(4, "little")
                blob[4:8] = (10).to_bytes(4, "little")
                blob[8:12] = (0).to_bytes(4, "little")
                blob[12:16] = (19045).to_bytes(4, "little")
                blob[16:20] = (2).to_bytes(4, "little")
                if size >= 284:
                    blob[276:278] = (3).to_bytes(2, "little")
                    blob[282] = 1  # VER_NT_WORKSTATION
                self._write(a[0], bytes(blob))
        return 1

    def api_VerifyVersionInfoA(self, a):
        return 1

    def api_VerifyVersionInfoW(self, a):
        return 1

    def api_VerSetConditionMask(self, a):
        mask = int(a[0]) & ((1 << (64 if self.is64 else 32)) - 1)
        mask |= (int(a[1]) & 0xFF) << (int(a[2]) & 0x3F)
        mask &= (1 << 64) - 1
        if not self.is64:
            # ULONGLONG 返回值在 EDX:EAX；只写 EAX 会丢掉 shift>=32 的条件位。
            self._fast_reg_write(UC_X86_REG_EDX, (mask >> 32) & 0xFFFFFFFF)
        return mask

    def api_AreFileApisANSI(self, a):
        return 1

    def api_HeapSetInformation(self, a):
        return 1

    def api_HeapDestroy(self, a):
        return 1

    def api_GlobalLock(self, a):
        return a[0]

    def api_GlobalUnlock(self, a):
        return 1

    def api_lstrlenW(self, a):
        return len(self._read_wstr(a[0]))

    def api_lstrcpyA(self, a):
        text = self._read_cstr(a[1])
        self._write_cstr(a[0], text, len(text) + 1)
        return a[0]

    def api_lstrcpyW(self, a):
        text = self._read_wstr(a[1])
        self._write_cstr(a[0], text, len(text) + 1, wide=True)
        return a[0]

    def api_lstrcatA(self, a):
        return self.api_strcat(a)

    def api_lstrcatW(self, a):
        base = self._read_wstr(a[0])
        extra = self._read_wstr(a[1])
        self._write_cstr(a[0], base + extra, len(base) + len(extra) + 1, wide=True)
        return a[0]

    def api_lstrcmpA(self, a):
        return self.api_strcmp(a)

    def api_lstrcmpW(self, a):
        return self.api_wcscmp(a)

    def api_lstrcmpiA(self, a):
        left, right = self._read_cstr(a[0]).lower(), self._read_cstr(a[1]).lower()
        return (left > right) - (left < right)

    def api_lstrcmpiW(self, a):
        return self.api__wcsicmp(a)

    def _char_case(self, value, *, lower: bool, wide: bool):
        if value > 0xFFFF:  # 传的是字符串指针
            text = self._read_wstr(value) if wide else self._read_cstr(value)
            changed = text.lower() if lower else text.upper()
            self._write_cstr(value, changed, len(changed) + 1, wide=wide)
            return value
        ch = chr(value & (0xFFFF if wide else 0xFF))
        return ord(ch.lower() if lower else ch.upper())

    def api_CharLowerA(self, a):
        return self._char_case(a[0], lower=True, wide=False)

    def api_CharUpperA(self, a):
        return self._char_case(a[0], lower=False, wide=False)

    def api_CharLowerW(self, a):
        return self._char_case(a[0], lower=True, wide=True)

    def api_CharUpperW(self, a):
        return self._char_case(a[0], lower=False, wide=True)

    def api_GetPrivateProfileStringA(self, a):
        default = self._read_cstr(a[2]) if a[2] else ""
        size = int(a[4] or 0)
        if not a[3] or size <= 0:
            return 0
        self._write_cstr(a[3], default, size)
        return min(len(default), size - 1)

    def api_GetPrivateProfileStringW(self, a):
        default = self._read_wstr(a[2]) if a[2] else ""
        size = int(a[4] or 0)
        if not a[3] or size <= 0:
            return 0
        self._write_cstr(a[3], default, size, wide=True)
        return min(len(default), size - 1)

    # ---- 窗口消息（ATL/向导/GUI 壳/对话框样本启动后会进入消息循环）----
    def _win_proc_for(self, hwnd: int) -> int:
        w = self._windows.get(int(hwnd or 0))
        return int(w.get("proc") or 0) if w else 0

    def _win_title_for(self, hwnd: int) -> str:
        w = self._windows.get(int(hwnd or 0))
        return str(w.get("text") or "") if w else ""

    def _win_class_for(self, hwnd: int) -> str:
        w = self._windows.get(int(hwnd or 0))
        return str(w.get("class") or "") if w else ""

    def _win_set_text(self, hwnd: int, text: str) -> None:
        w = self._windows.get(int(hwnd or 0))
        if w is not None:
            w["text"] = text
        elif self._win_active in self._windows:
            self._windows[self._win_active]["text"] = text

    def _win_dispatch(self, hwnd: int, msg: int, wparam: int, lparam: int, *, result: int = 1, kind: str = "win", capture_result: bool = False) -> bool:
        """以真实 WndProc(hwnd,msg,wParam,lParam) 调用进入样本代码。"""
        if self._win_dispatch_count >= 96:
            return False
        proc = self._win_proc_for(hwnd)
        if not proc or not self._is_exec_target(proc):
            return False
        self._win_dispatch_count += 1
        ok = self._begin_reentry(
            [(proc, [int(hwnd) & 0xFFFFFFFF, int(msg) & 0xFFFFFFFF, int(wparam) & 0xFFFFFFFF, int(lparam) & 0xFFFFFFFF])],
            result=int(result), kind=kind,
        )
        if ok and capture_result and self._reentry_stack:
            # SendMessage 是同步语义：真实 Windows 返回 WndProc 的 LRESULT，
            # 一些壳/远控会把返回值当函数指针或状态使用，不能固定返回 0。
            self._reentry_stack[-1]["capture_result"] = True
        return ok

    def _win_fill_msg(self, lpmsg: int, hwnd: int, msg: int, wp: int, lp: int) -> None:
        if not lpmsg:
            return
        ptr = 8 if self.is64 else 4
        try:
            # MSG：x86 为 28 字节，x64 为 48 字节（含对齐）。多写 4 字节会
            # 覆盖调用方栈上的局部变量/保存的 EBP，导致对话框样本假崩溃。
            self._write(lpmsg, bytes(48 if self.is64 else 28))
            self._write_ptr(lpmsg, int(hwnd or 0))
            self._write_u32(lpmsg + ptr, int(msg or 0) & 0xFFFFFFFF)
            self._write_ptr(lpmsg + ptr * 2, int(wp or 0))
            self._write_ptr(lpmsg + ptr * 3, int(lp or 0))
        except Exception:
            pass

    def _win_generate_auto(self) -> None:
        rounds = int(getattr(self, "_win_auto_rounds", 0))
        if rounds >= 4:
            return
        self._win_auto_rounds = rounds + 1
        self._win_auto_filled = True
        msgs: list[tuple[int, int, int, int]] = []
        # 1) 定时器消息：恶意/远控 GUI 常把定时器当主循环触发器。
        for tid, hwnd in list(self._win_timers)[:4]:
            if hwnd in self._windows and self._win_proc_for(hwnd):
                msgs.append((hwnd, 0x0113, int(tid), 0))  # WM_TIMER
        # 2) 控件点击通知：把子控件（按钮等）的 BN_CLICKED 发给父窗口。
        for hwnd, w in list(self._windows.items()):
            proc = int(w.get("proc") or 0)
            if not proc:
                continue
            for ch in (w.get("children") or [])[:32]:
                cid = int(ch.get("id") or 0)
                cls = str(ch.get("class") or "").lower()
                if cls in ("static", "edit", "combobox", "listbox", "msctls_progress32", "systabcontrol32"):
                    continue
                if not cid:
                    # Win32 CreateWindowEx 允许子控件 ID(hMenu)=0，很多简洁 GUI/恶意
                    # 工具只创建一个 Ok/确定 按钮并用 lParam 区分控件。此时不能因为
                    # ID 为 0 就放弃模拟用户点击，否则表单初始化后消息循环立即退出。
                    text = str(ch.get("text") or "").strip().lower()
                    if cls not in ("button", "tbutton", "bitbtn", "tbitbtn"):
                        continue
                    if not text or any(k in text for k in ("cancel", "exit", "close", "quit", "取消", "退出", "关闭")):
                        continue
                    if not any(k in text for k in ("ok", "确定", "确认", "yes", "是", "start", "开始", "run", "install", "next", "下一步")):
                        continue
                child_w = self._windows.get(int(ch.get("hwnd") or 0)) or {}
                btn_type = int(child_w.get("style") or 0) & 0xF
                if cls in ("button", "tbutton", "bitbtn", "tbitbtn") and btn_type in (2, 3, 4, 5, 6, 7, 9):
                    continue
                key = (int(hwnd), cid)
                clicked = getattr(self, "_win_clicked_controls", None)
                if clicked is None:
                    clicked = set()
                    self._win_clicked_controls = clicked
                if key in clicked:
                    continue
                # 一次只补一个用户交互，避免同一轮把所有按钮/退出键都点一遍。
                clicked.add(key)
                msgs.append((int(hwnd), 0x0111, cid & 0xFFFF, int(ch.get("hwnd") or 0)))
                break
        # 3) 没有控件/定时器的纯消息循环：补一条 WM_PAINT，触发 OnPaint/自绘壳逻辑。
        painted = getattr(self, "_win_auto_painted", None)
        if painted is None:
            painted = set()
            self._win_auto_painted = painted
        if not msgs and self._win_active and self._win_proc_for(self._win_active) and self._win_active not in painted:
            painted.add(self._win_active)
            msgs.append((self._win_active, 0x000F, 0, 0))
        if msgs:
            self._win_queue = msgs[:12] + self._win_queue

    def _dialog_followup_msgs(self, ctx: dict[str, Any]) -> list[Any]:
        """对话框 WM_INITDIALOG 执行后，模拟用户点击“默认/确认”按钮。

        之前会按子控件顺序把所有按钮都点一遍，常常先点到 Exit/Cancel 导致
        样本提前退出（真实用户不会一进对话框就连点退出）。这里优先默认按钮，
        跳过 Exit/Cancel/Close 文案与 IDCANCEL，最多点两个，保持通用 UI 语义。
        """
        hwnd = int(ctx.get("win_hwnd") or 0)
        proc = self._win_proc_for(hwnd)
        if not proc:
            return []
        w = self._windows.get(hwnd) or {}
        skip_cls = ("static", "edit", "combobox", "listbox", "scrollbar",
                    "msctls_progress32", "systabcontrol32")
        neg_words = ("exit", "cancel", "close", "quit", "abort", "退出", "取消", "关闭", "结束")
        picks: list[tuple[int, int, int]] = []
        fallback: list[tuple[int, int, int]] = []
        for ch in (w.get("children") or [])[:48]:
            cid = int(ch.get("id") or 0)
            cls = str(ch.get("class") or "").lower()
            if not cid or cls in skip_cls:
                continue
            text = str(ch.get("text") or "").strip().lower()
            ch_hwnd = int(ch.get("hwnd") or 0)
            child_w = self._windows.get(ch_hwnd) or {}
            style = int(child_w.get("style") or ch.get("style") or 0)
            if cid == 2 or any(k in text for k in neg_words):
                continue
            button_type = style & 0xF
            is_btn = cls in ("button", "tbutton", "bitbtn", "tbitbtn") or button_type != 0
            if not is_btn or button_type in (2, 3, 4, 5, 6, 7, 9):  # 跳过复选/单选/分组
                continue
            rank = 0 if (style & 0x1) else (1 if cid == 1 else 2)
            item = (rank, cid, ch_hwnd)
            if rank <= 1:
                picks.append(item)
            else:
                fallback.append(item)
        chosen = sorted(picks + fallback, key=lambda t: t[0])[:2]
        clicked = getattr(self, "_win_clicked_controls", None)
        if clicked is None:
            clicked = set()
            self._win_clicked_controls = clicked
        for _rank, cid, chwnd in chosen:
            clicked.add((hwnd, cid))
        out: list[Any] = [
            (proc, [hwnd, 0x0111, cid & 0xFFFF, chwnd]) for _rank, cid, chwnd in chosen
        ]
        if not out:
            out.append((proc, [hwnd, 0x0111, 1, 0]))  # IDOK
        return out

    def _register_window_class(self, ptr: int, wide: bool, is_ex: bool) -> int:
        if not ptr:
            return 0xC100
        wp_off = 8
        if is_ex:
            cn_off = 64 if self.is64 else 40
        else:
            wp_off = 8 if self.is64 else 4
            cn_off = 64 if self.is64 else 36
        try:
            proc = self._read_ptr(ptr + wp_off)
            cname_ptr = self._read_ptr(ptr + cn_off)
            name = self._read_wstr(cname_ptr, 128) if wide else self._read_cstr(cname_ptr, 128)
        except Exception:
            proc, name = 0, ""
        if name and proc and self._is_exec_target(proc):
            self._win_classes[name.lower()] = proc
        atom = self._win_atom_next
        self._win_atom_next += 1
        self._win_atoms[atom] = name.lower()
        if name:
            api_name = ("RegisterClassEx" if is_ex else "RegisterClass") + ("W" if wide else "A")
            self._event(
                "ui", api_name, f"class={name[:80]} proc=0x{int(proc or 0):x}",
                action="register_class", class_name=name[:80], proc=int(proc or 0), atom=atom,
            )
        return atom

    def _win_read_title(self, ptr: int, wide: bool) -> str:
        if not ptr:
            return ""
        try:
            return self._read_wstr(ptr, 256) if wide else self._read_cstr(ptr, 256)
        except Exception:
            return ""

    def _create_window_impl(self, a: list[int], wide: bool) -> int:
        exstyle = int(a[0] or 0)
        clsarg = int(a[1] or 0)
        title = self._win_read_title(int(a[2] or 0), wide)
        style = int(a[3] or 0)
        parent = int(a[8] or 0)
        menu_id = int(a[9] or 0)
        lp = int(a[11] or 0)
        if 0 < clsarg <= 0xFFFF:
            cname = self._win_atoms.get(clsarg, "")
        else:
            cname = self._win_read_title(clsarg, wide)
        proc = self._win_classes.get(cname.lower(), 0) if cname else 0
        hwnd = self._win_next_hwnd
        self._win_next_hwnd += 1
        is_child = bool(style & 0x40000000)
        if parent not in self._windows:
            parent = 0
        w: dict[str, Any] = {
            "class": cname, "proc": proc, "text": title, "style": style,
            "parent": parent, "id": int(menu_id) & 0xFFFF if is_child else 0,
            "children": [], "attrs": {}, "exstyle": exstyle,
        }
        self._windows[hwnd] = w
        api_name = "CreateWindowEx" + ("W" if wide else "A")
        self._event(
            "ui", api_name, f"hwnd=0x{hwnd:x} class={cname[:64]} style=0x{style & 0xFFFFFFFF:x}",
            action="create_window", hwnd=int(hwnd), class_name=cname[:64],
            style=int(style) & 0xFFFFFFFF, parent=int(parent),
        )
        if parent:
            self._windows[parent].setdefault("children", []).append(
                {"hwnd": hwnd, "id": w["id"], "class": cname,
                 "text": title, "style": style}
            )
        elif not is_child and not self._win_active:
            self._win_active = hwnd
        # 自定义窗口类：同步发送 WM_CREATE，让初始化代码/控件创建真正执行。
        if proc and self._is_exec_target(proc) and not (is_child and cname.lower() in ("button", "edit", "static", "combobox", "listbox", "msctls_progress32", "systabcontrol32")):
            if self._win_dispatch(hwnd, 0x0001, 0, lp, result=hwnd, kind="win"):
                return hwnd
        return hwnd

    def _win_handle_send_message(
        self, hwnd: int, msg: int, wp: int, lp: int, wide: bool, api_name: str = ""
    ) -> int:
        msg &= 0xFFFFFFFF
        if not hwnd:
            return 0
        w = self._windows.get(hwnd)
        wcls = str(w.get("class") or "").lower() if w is not None else ""
        proc = self._win_proc_for(hwnd)
        # 仅记录 HVM 行为链实际消费的窗口消息语义，避免普通控件消息冲刷事件配额。
        if msg in (0x000C, 0x00BA, 0x0210):
            self._event(
                "ui", api_name or ("SendMessageW" if wide else "SendMessageA"),
                f"hwnd=0x{int(hwnd):x} msg=0x{msg:04x} class={wcls[:32]}",
                action="send_message", msg=int(msg), hwnd=int(hwnd),
                class_name=wcls[:64], wp=int(wp) & 0xFFFFFFFF, lp=int(lp) & 0xFFFFFFFF,
            )
        if msg == 0x000C:  # WM_SETTEXT
            text = self._win_read_title(lp, wide)
            self._win_set_text(hwnd, text)
            if w is not None and wcls in ("edit", "combobox"):
                w["sel"] = (len(text), len(text))
            if text:
                self._record_strings(api_name or ("SetWindowTextW" if wide else "SetWindowTextA"), text)
            return 1
        if msg == 0x000D:  # WM_GETTEXT
            text = self._win_title_for(hwnd)
            cap = max(0, int(wp or 0))
            if lp and cap:
                if wide:
                    self._write_cstr(lp, text[:max(0, cap - 1)], cap, wide=True)
                else:
                    self._write_cstr(lp, text[:max(0, cap - 1)], cap, wide=False)
            return len(text)
        if msg == 0x000E:  # WM_GETTEXTLENGTH
            return len(self._win_title_for(hwnd))
        if msg == 0x00F5:  # BM_CLICK
            w0 = w or {}
            parent = int(w0.get("parent") or 0)
            if parent:
                self._win_dispatch(parent, 0x0111, int(w0.get("id") or 0) & 0xFFFF, hwnd, result=0, kind="win")
            return 0
        # 标准控件消息语义：Edit/ListBox/ComboBox/Button/Static 的真实窗口过程
        # 不在样本镜像内，若这里全部回 0，GUI 样本会认为控件创建失败或沙盒环境
        # 异常（例如 Upatre 式 EM_GETLINECOUNT / WM_PARENTNOTIFY 探测）。
        if proc == 0 and w is not None:
            text = str(w.get("text") or "")
            if msg == 0x0087:  # WM_GETDLGCODE
                if wcls == "edit":
                    return 0x0081  # DLGC_WANTCHARS | DLGC_WANTARROWS
                if wcls in ("listbox", "combobox", "button"):
                    return 0x0001
                return 0
            if msg == 0x0031:  # WM_GETFONT
                return 0x6002
            if msg == 0x0030:  # WM_SETFONT
                return 0
            if msg == 0x00BA:  # EM_GETLINECOUNT
                return max(1, text.count("\n") + 1)
            if msg == 0x00C4:  # EM_GETLINE
                lines = text.splitlines() or [""]
                idx = max(0, int(wp or 0))
                line = lines[idx] if idx < len(lines) else ""
                cap = 256
                if lp:
                    raw_cap = self._read(lp, 2)
                    cap = int.from_bytes(raw_cap, "little") if raw_cap and len(raw_cap) >= 2 else 256
                    cap = max(0, min(cap, len(line), 4096))
                    self._write_cstr(lp, line[:cap], max(1, cap + 1), wide=wide)
                return min(len(line), cap)
            if msg in (0x00B0,):  # EM_GETSEL
                sel = w.get("sel") or (0, len(text))
                start, end = int(sel[0]), int(sel[1])
                if wp:
                    self._write_u32(wp, start & 0xFFFFFFFF)
                if lp:
                    self._write_u32(lp, end & 0xFFFFFFFF)
                return ((end & 0xFFFF) << 16) | (start & 0xFFFF)
            if msg == 0x00B1:  # EM_SETSEL
                w["sel"] = (max(0, int(wp)), max(0, int(lp)))
                return 1
            if msg == 0x00C2:  # EM_REPLACESEL
                insert = self._win_read_title(lp, wide)
                sel = w.get("sel") or (len(text), len(text))
                start, end = int(sel[0]), int(sel[1])
                if start > end:
                    start, end = end, start
                start = max(0, min(start, len(text)))
                end = max(start, min(end, len(text)))
                w["text"] = text[:start] + insert + text[end:]
                w["sel"] = (start + len(insert), start + len(insert))
                if w["text"]:
                    self._record_strings(api_name or ("SetWindowTextW" if wide else "SetWindowTextA"), w["text"][:512])
                return 1
            if msg == 0x00C9:  # EM_LINEFROMCHAR
                pos = max(0, min(int(wp or 0), len(text)))
                return text[:pos].count("\n")
            if msg == 0x00BB:  # EM_LINEINDEX
                idx = max(0, int(wp or 0))
                if idx == 0:
                    return 0
                count = 0
                for i, ch in enumerate(text):
                    if ch == "\n":
                        count += 1
                        if count == idx:
                            return i + 1
                return -1
            if msg == 0x00D5:  # EM_GETLIMITTEXT
                return int(w.get("limit", 0x7FFFFFFE))
            if msg == 0x00C5:  # EM_SETLIMITTEXT
                w["limit"] = max(0, int(wp or 0))
                return 0
            if msg == 0x0302:  # WM_PASTE
                try:
                    clip = self._clipboard_data.decode("utf-16le" if self._clipboard_fmt == 13 else "latin1", "ignore")
                except Exception:
                    clip = ""
                if clip:
                    sel = w.get("sel") or (len(text), len(text))
                    start, end = sorted((max(0, int(sel[0])), max(0, int(sel[1]))))
                    start = min(start, len(text)); end = min(max(start, end), len(text))
                    w["text"] = text[:start] + clip + text[end:]
                return 1
            if msg in (0x0180, 0x0143):  # LB_ADDSTRING / CB_ADDSTRING
                item = self._win_read_title(lp, wide)
                items = w.setdefault("items", [])
                if len(items) < 256:
                    items.append(item)
                return max(0, len(items) - 1)
            if msg in (0x018B, 0x0146):  # LB_GETCOUNT / CB_GETCOUNT
                return len(w.get("items", []))
            if msg in (0x0184, 0x014B):  # LB_RESETCONTENT / CB_RESETCONTENT
                w["items"] = []
                w["cur_sel"] = -1
                return 0
            if msg in (0x0182, 0x0144):  # LB_DELETESTRING / CB_DELETESTRING
                items = w.get("items", [])
                idx = int(wp or 0)
                if 0 <= idx < len(items):
                    items.pop(idx)
                    return max(0, len(items) - 1)
                return 0xFFFFFFFF & 0xFFFFFFFF
            if msg in (0x0188, 0x0147):  # LB_GETCURSEL / CB_GETCURSEL
                return int(w.get("cur_sel", -1))
            if msg in (0x0186, 0x014E):  # LB_SETCURSEL / CB_SETCURSEL
                items = w.get("items", [])
                idx = int(wp or 0) & 0xFFFFFFFF
                if items and idx >= 0x80000000:
                    idx -= 0x100000000
                if 0 <= idx < len(items):
                    w["cur_sel"] = idx
                    return idx
                w["cur_sel"] = -1
                return 0xFFFFFFFF & 0xFFFFFFFF
            if msg in (0x0189, 0x0148):  # LB_GETTEXT / CB_GETLBTEXT
                items = w.get("items", [])
                idx = int(wp or 0)
                item = items[idx] if 0 <= idx < len(items) else ""
                if lp:
                    self._write_cstr(lp, item[:4096], max(16, len(item) + 1), wide=wide)
                return len(item)
            if msg in (0x018A, 0x0149):  # LB_GETTEXTLEN / CB_GETLBTEXTLEN
                items = w.get("items", [])
                idx = int(wp or 0)
                return len(items[idx]) if 0 <= idx < len(items) else 0
            if msg in (0x00F0, 0x00F1, 0x00F2, 0x00F3):
                if msg == 0x00F0:  # BM_GETCHECK
                    return int(w.get("checked", 0)) & 0xF
                if msg == 0x00F1:  # BM_SETCHECK
                    w["checked"] = int(wp or 0) & 0xF
                    return 0
                if msg == 0x00F2:  # BM_GETSTATE
                    return int(w.get("btn_state", 0)) & 0xF
                w["btn_state"] = int(wp or 0) & 0xF
                return 0
            if msg in (0x00F6, 0x00F7):  # BM_GETIMAGE / BM_SETIMAGE
                old = int(w.get("image", 0) or 0)
                if msg == 0x00F7:
                    w["image"] = int(lp or 0)
                return old
            if msg in (0x0172, 0x0173):  # STM_SETIMAGE / STM_GETIMAGE
                old = int(w.get("image", 0) or 0)
                if msg == 0x0172:
                    w["image"] = int(lp or 0)
                return old
            if msg == 0x007F:  # WM_GETICON
                return int(w.get("icon", 0) or 0)
            if msg == 0x0080:  # WM_SETICON
                old = int(w.get("icon", 0) or 0)
                w["icon"] = int(lp or 0)
                return old
            if msg == 0x000A:  # WM_ENABLE
                w["enabled"] = bool(wp)
                return 0
            if msg == 0x0018:  # WM_SHOWWINDOW
                w["visible"] = bool(wp)
                return 0
            if msg == 0x000B:  # WM_SETREDRAW
                return 0
            if msg == 0x0014 or msg == 0x000F:  # WM_ERASEBKGND / WM_PAINT
                return 1 if msg == 0x0014 else 0
            if 0x0132 <= msg <= 0x0138:  # WM_CTLCOLOR*
                return 0x1900 + (msg & 0xF)
            if msg == 0x0210:  # WM_PARENTNOTIFY
                return 1
            if msg == 0x004E:  # WM_NOTIFY
                return 0
            if msg == 0x0002:  # WM_DESTROY
                return 0
        if msg == 0x0010:  # WM_CLOSE
            self._win_dispatch(hwnd, msg, wp, lp, result=0, kind="win")
            return 0
        if proc:
            if self._win_dispatch(hwnd, msg, wp, lp, result=0, kind="win", capture_result=True):
                return 0
        return 0

    def _win_find_child(self, parent: int, cid: int) -> int:
        w = self._windows.get(int(parent or 0))
        if w:
            for ch in (w.get("children") or []):
                if int(ch.get("id") or 0) == int(cid or 0):
                    return int(ch.get("hwnd") or 0)
        return 0

    def api_GetActiveWindow(self, a):
        return int(self._win_active or 0) or 0x1234

    def api_GetInputState(self, a):
        return 0

    def _win_get_message_impl(self, a, peek: bool, api_name: str = "") -> int:
        lpmsg = int(a[0] or 0)
        if self._win_quit:
            self._win_quit = False
            self._peek_empty_count = 0
            if peek:
                self._win_fill_msg(lpmsg, 0, 0x0012, 0, 0)
                return 1
            return 0
        if not self._win_queue:
            self._win_generate_auto()
        if not self._win_queue:
            # 消息队列为空：真实 GUI 的消息泵会阻塞等待下一条消息，模拟器没有
            # 外部鼠标/键盘/窗口消息来源。若调用方用 PeekMessage 轮询（尤其是
            # 父线程在工作线程就绪前循环取消息），原地返回 0 会一直空转到 API
            # 预算耗尽并被误判为刷屏。记录一次 poll 语义，并在连续 64 次空轮询
            # 后投递 WM_QUIT 让标准消息循环能退出。
            self._peek_empty_count += 1
            if self._peek_empty_count == 1 and api_name:
                self._event("poll", api_name, "消息队列为空（等待外部消息）", action="empty")
            if self._peek_empty_count >= 64:
                self._peek_empty_count = 0
                if peek:
                    self._win_fill_msg(lpmsg, 0, 0x0012, 0, 0)
                    return 1
            return 0
        hwnd, msg, wp, lp = self._win_queue.pop(0)
        self._peek_empty_count = 0
        self._win_fill_msg(lpmsg, hwnd, msg, wp, lp)
        if self._win_proc_for(hwnd):
            self._win_dispatch(hwnd, msg, wp, lp, result=1, kind="win")
        return 1

    def api_GetMessageA(self, a):
        return self._win_get_message_impl(a, peek=False, api_name="GetMessageA")

    def api_GetMessageW(self, a):
        return self._win_get_message_impl(a, peek=False, api_name="GetMessageW")

    def api_PeekMessageA(self, a):
        return self._win_get_message_impl(a, peek=True, api_name="PeekMessageA")

    def api_PeekMessageW(self, a):
        return self._win_get_message_impl(a, peek=True, api_name="PeekMessageW")

    def api_TranslateMessage(self, a):
        return 0

    def api_DispatchMessageA(self, a):
        return 0

    def api_DispatchMessageW(self, a):
        return 0

    def api_PostQuitMessage(self, a):
        self._win_quit = True
        return 0

    # ---- 绘图/窗口查询补全：GUI 壳与 VCL/Win32 控件初始化常用 ----
    def api_BeginPaint(self, a):
        hwnd = int(a[0] or 0)
        lp = int(a[1] or 0)
        hdc = 0x70001 + (hwnd & 0xFF)
        if lp:
            try:
                total = 72 if self.is64 else 64
                self._write(lp, bytes(total))
                self._write_ptr(lp, hdc)
                if self.is64:
                    self._write_u32(lp + 24, 800)
                    self._write_u32(lp + 28, 600)
                else:
                    self._write_u32(lp + 16, 800)
                    self._write_u32(lp + 20, 600)
            except Exception:
                pass
        w = self._windows.get(hwnd)
        if w is not None:
            w["paint_hdc"] = hdc
        return hdc

    def api_EndPaint(self, a):
        hwnd = int(a[0] or 0)
        w = self._windows.get(hwnd)
        if w is not None:
            w.pop("paint_hdc", None)
        return 1

    def api_GetUpdateRect(self, a):
        if len(a) > 3 and a[3]:
            try:
                self._write(a[3], bytes(16))
            except Exception:
                pass
        return 0

    def api_GetDlgCtrlID(self, a):
        w = self._windows.get(int(a[0] or 0))
        return int(w.get("id") or 0) if w is not None else 0

    def api_GetParent(self, a):
        w = self._windows.get(int(a[0] or 0))
        return int(w.get("parent") or 0) if w is not None else 0

    def api_SetFocus(self, a):
        hwnd = int(a[0] or 0)
        old = int(self._win_active or 0)
        if hwnd:
            self._win_active = hwnd
        return old

    def api_GetFocus(self, a):
        return int(self._win_active or 0)

    def api_MoveWindow(self, a):
        hwnd = int(a[0] or 0)
        w = self._windows.get(hwnd)
        if w is not None:
            try:
                w["rect"] = (int(a[1] or 0), int(a[2] or 0), int(a[3] or 0), int(a[4] or 0))
            except Exception:
                pass
        return 1

    def api_PostThreadMessageA(self, a):
        return 1

    def api_PostThreadMessageW(self, a):
        return 1

    def api_RegisterWindowMessageA(self, a):
        return 0xC001

    def api_RegisterWindowMessageW(self, a):
        return 0xC001

    def _class_info_impl(self, ptr: int, wide: bool, is_ex: bool, class_arg: int = 0) -> int:
        """填充 WNDCLASS/WNDCLASSEX，返回是否找到已注册窗口类。

        仅记录类名映射不够：Delphi/VCL 与部分自绘控件在 CreateWindow 前会先
        GetClassInfo(Ex) 取 lpfnWndProc/样式，若这里返回 0 或留空结构，窗口过程
        会被当成空指针，消息循环启动或构造 TApplication 时直接异常退出。
        """
        if not ptr or not self._win_classes:
            return 0
        try:
            if 0 < class_arg <= 0xFFFF:
                cname = self._win_atoms.get(class_arg, "")
            else:
                cname = self._read_wstr(class_arg, 128) if wide else self._read_cstr(class_arg, 128)
        except Exception:
            cname = ""
        proc = self._win_classes.get(cname.lower(), 0) if cname else 0
        if not proc:
            return 0
        wp_off = (8 if is_ex else 4) if not self.is64 else 8
        total = (48 if not self.is64 else 80) if is_ex else (40 if not self.is64 else 72)
        try:
            self._write(ptr, bytes(total))
            if is_ex:
                self._write_u32(ptr, total)
                style_off = 4
            else:
                style_off = 0
            self._write_u32(ptr + style_off, 0)
            self._write_ptr(ptr + wp_off, int(proc))
            if not self.is64:
                if is_ex:
                    off_hinst, off_icon, off_cursor, off_brush, off_menu, off_cls, off_small = (
                        20, 24, 28, 32, 36, 40, 44
                    )
                else:
                    off_hinst, off_icon, off_cursor, off_brush, off_menu, off_cls, off_small = (
                        16, 20, 24, 28, 32, 36, -1
                    )
            else:
                off_hinst, off_icon, off_cursor, off_brush, off_menu, off_cls, off_small = (
                    24, 32, 40, 48, 56, 64, 72 if is_ex else -1
                )
            self._write_ptr(ptr + off_hinst, 0x400000)   # hInstance
            self._write_ptr(ptr + off_icon, 0x6001)      # hIcon
            self._write_ptr(ptr + off_cursor, 0x6002)    # hCursor
            self._write_ptr(ptr + off_brush, 0x1900)     # hbrBackground
            self._write_ptr(ptr + off_menu, 0)           # lpszMenuName
            self._write_ptr(ptr + off_cls, self._class_name_ptr(cname, wide))
            if off_small >= 0:
                self._write_ptr(ptr + off_small, 0x6001)  # hIconSm
            return 1
        except Exception:
            return 0

    def _class_name_ptr(self, cname: str, wide: bool) -> int:
        cache = getattr(self, "_class_name_ptrs", None)
        if cache is None:
            cache = {}
            self._class_name_ptrs = cache
        key = (cname.lower(), bool(wide))
        ptr = cache.get(key)
        if ptr:
            return ptr
        raw_len = (len(cname) + 1) * (2 if wide else 1)
        try:
            ptr = self._alloc(max(32, raw_len + 8))
            if ptr:
                self._write_cstr(ptr, cname, max(32, raw_len + 8), wide=wide)
                cache[key] = ptr
                return ptr
        except Exception:
            pass
        return 0

    def api_GetClassInfoExA(self, a):
        return self._class_info_impl(int(a[2] or 0), wide=False, is_ex=True, class_arg=int(a[1] or 0))

    def api_GetClassInfoExW(self, a):
        return self._class_info_impl(int(a[2] or 0), wide=True, is_ex=True, class_arg=int(a[1] or 0))

    def api_RegisterClassExA(self, a):
        return self._register_window_class(int(a[0] or 0), wide=False, is_ex=True)

    def api_RegisterClassExW(self, a):
        return self._register_window_class(int(a[0] or 0), wide=True, is_ex=True)

    def api_RegisterClassA(self, a):
        return self._register_window_class(int(a[0] or 0), wide=False, is_ex=False)

    def api_RegisterClassW(self, a):
        return self._register_window_class(int(a[0] or 0), wide=True, is_ex=False)

    def api_UnregisterClassA(self, a):
        return 1

    def api_UnregisterClassW(self, a):
        return 1

    def api_LoadCursorA(self, a):
        return 0x7001

    def api_LoadCursorW(self, a):
        return 0x7001

    def api_LoadIconA(self, a):
        return 0x7002

    def api_LoadIconW(self, a):
        return 0x7002

    def api_GetSysColor(self, a):
        return 0

    def api_FindWindowA(self, a):
        cls = self._read_cstr(a[0], 128).lower() if a and a[0] else ""
        title = self._read_cstr(a[1], 128) if len(a) > 1 and a[1] else ""
        for hwnd, w in self._windows.items():
            if cls and cls not in ("#32770",) and str(w.get("class") or "").lower() != cls:
                continue
            if title and title.lower() not in str(w.get("text") or "").lower():
                continue
            return hwnd
        return 0

    def api_FindWindowW(self, a):
        cls = self._read_wstr(a[0], 128).lower() if a and a[0] else ""
        title = self._read_wstr(a[1], 128) if len(a) > 1 and a[1] else ""
        for hwnd, w in self._windows.items():
            if cls and str(w.get("class") or "").lower() != cls:
                continue
            if title and title.lower() not in str(w.get("text") or "").lower():
                continue
            return hwnd
        return 0

    def api_FindWindowExA(self, a):
        return self.api_FindWindowA([a[2] if len(a) > 2 else 0, a[3] if len(a) > 3 else 0])

    def api_FindWindowExW(self, a):
        return self.api_FindWindowW([a[2] if len(a) > 2 else 0, a[3] if len(a) > 3 else 0])

    def api_GetForegroundWindow(self, a):
        return int(self._win_active or 0) or int(getattr(self, "_shell_hwnd", 0) or 0)

    def api_GetShellWindow(self, a):
        return int(getattr(self, "_shell_hwnd", 0) or 0)

    # ---- Winsock ----
    def api_WSACleanup(self, a):
        return 0

    def api_WSAGetLastError(self, a):
        return 0

    def api_htons(self, a):
        value = int(a[0]) & 0xFFFF
        return ((value & 0xFF) << 8) | (value >> 8)

    def api_ntohs(self, a):
        return self.api_htons(a)

    def api_htonl(self, a):
        value = int(a[0]) & 0xFFFFFFFF
        return int.from_bytes(value.to_bytes(4, "little"), "big")

    def api_ntohl(self, a):
        return self.api_htonl(a)

    def api_ioctlsocket(self, a):
        if a[2]:
            self._write_u32(a[2], 0)
        return 0

    def api_select(self, a):
        self._wait_event_once("select", "等待 socket 可读/可写超时")
        return 0

    def api_gethostname(self, a):
        name = "DESKTOP-DREAMAV"
        if a[0]:
            self._write_cstr(a[0], name, int(a[1] or len(name) + 1))
        return 0

    def api_InternetGetConnectedState(self, a):
        if a[0]:
            self._write_u32(a[0], 0)
        return 1

    # ---- 注册表扩展 ----
    def api_RegOpenKeyA(self, a):
        return self._reg_open(a[0], self._read_cstr(a[1]), "RegOpenKeyA", a[2])

    def api_RegOpenKeyW(self, a):
        return self._reg_open(a[0], self._read_wstr(a[1]), "RegOpenKeyW", a[2])

    def api_RegCreateKeyA(self, a):
        return self._reg_create(a[0], self._read_cstr(a[1]), a[2], 0, "RegCreateKeyA")

    def api_RegCreateKeyW(self, a):
        return self._reg_create(a[0], self._read_wstr(a[1]), a[2], 0, "RegCreateKeyW")

    def api_ReleaseMutex(self, a):
        return 1

    def api_CreateSemaphoreA(self, a):
        name = self._read_cstr(a[3]) if len(a) > 3 and a[3] else ""
        return self._create_semaphore(a[1] if len(a) > 1 else 0, a[2] if len(a) > 2 else 1, name, "CreateSemaphoreA")

    def api_GetProcessVersion(self, a):
        return 0x00060000

    def api_CoTaskMemFree(self, a):
        return 0

    def api_GetEnvironmentStrings(self, a):
        return self.api_GetEnvironmentStringsA(a)

    def api_getenv(self, a):
        name = self._read_cstr(a[0])
        value = self._env_lookup(name)
        if not value:
            return 0
        raw = value.encode("latin-1", "replace") + b"\x00"
        buf = self._alloc(len(raw) + 16)
        if not buf:
            return 0
        self._write(buf, raw)
        return buf

    _CSIDL_PATHS = {
        0x00: "C:\\Users\\analyst\\Desktop",
        0x02: "C:\\Users\\analyst\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs",
        0x05: "C:\\Users\\analyst\\Documents",
        0x06: "C:\\Users\\analyst\\Favorites",
        0x07: "C:\\Users\\analyst\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        0x0B: "C:\\Users\\analyst\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu",
        0x0C: "C:\\Users\\analyst\\Documents",
        0x10: "C:\\Users\\analyst\\Desktop",
        0x14: "C:\\Windows\\Fonts",
        0x16: "C:\\ProgramData\\Microsoft\\Windows\\Start Menu",
        0x17: "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs",
        0x18: "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        0x19: "C:\\Users\\Public\\Desktop",
        0x1A: "C:\\Users\\analyst\\AppData\\Roaming",
        0x1C: "C:\\Users\\analyst\\AppData\\Local",
        0x23: "C:\\ProgramData",
        0x24: "C:\\Windows",
        0x25: "C:\\Windows\\System32",
        0x26: "C:\\Program Files",
        0x27: "C:\\Users\\analyst\\Pictures",
        0x28: "C:\\Users\\analyst",
        0x29: "C:\\Windows\\SysWOW64",
        0x2A: "C:\\Program Files (x86)",
        0x2E: "C:\\Users\\Public\\Documents",
    }

    def api_SHGetSpecialFolderLocation(self, a):
        csidl = int(a[1] or 0)
        key = csidl & 0xFF if not (csidl & 0x8000) else (csidl & 0xFF) | 0x8000
        base = csidl & 0xFF
        path = self._CSIDL_PATHS.get(base, "C:\\Users\\analyst\\AppData\\Roaming")
        if not hasattr(self, "_pidl_paths"):
            self._pidl_paths = {}
            self._pidl_next = 0x61000
        self._pidl_next += 0x40
        pidl = self._pidl_next
        self._pidl_paths[pidl] = path
        if a[2]:
            self._write_ptr(a[2], pidl)
        self._event("environment", "SHGetSpecialFolderLocation", path, path=path)
        return 0

    def _sh_get_path_from_idlist(self, a, wide: bool):
        base = a[0] & ~0x3F if hasattr(self, "_pidl_paths") else a[0]
        path = getattr(self, "_pidl_paths", {}).get(a[0]) or getattr(self, "_pidl_paths", {}).get(base)
        self._event("environment", "SHGetPathFromIDListW" if wide else "SHGetPathFromIDListA", path or "", path=path or "")
        if not path or not a[1]:
            return 0
        self._write_cstr(a[1], path, 260, wide=wide)
        return 1

    def api_SHGetPathFromIDListA(self, a):
        return self._sh_get_path_from_idlist(a, False)

    def api_SHGetPathFromIDListW(self, a):
        return self._sh_get_path_from_idlist(a, True)

    def api_RegEnumKeyExA(self, a):
        return 259  # ERROR_NO_MORE_ITEMS

    def api_RegEnumKeyExW(self, a):
        return 259

    def api_RegEnumValueA(self, a):
        return 259

    def api_RegEnumValueW(self, a):
        return 259

    # ---- ETW / SRW 锁 / 一次性初始化 ----
    def api_EventRegister(self, a):
        if a[3]:
            self._write_ptr(a[3], 0xE001)
        return 0

    def api_EventUnregister(self, a):
        return 0

    def api_EventSetInformation(self, a):
        return 0

    def api_RegisterTraceGuidsW(self, a):
        if a[7]:
            self._write_ptr(a[7], 0xE002)
        return 0

    def api_UnregisterTraceGuids(self, a):
        return 0

    def api_InitializeSRWLock(self, a):
        return 0

    def api_AcquireSRWLockExclusive(self, a):
        return 0

    def api_AcquireSRWLockShared(self, a):
        return 0

    def api_ReleaseSRWLockExclusive(self, a):
        return 0

    def api_ReleaseSRWLockShared(self, a):
        return 0

    def api_TryAcquireSRWLockExclusive(self, a):
        return 1

    def api_TryAcquireSRWLockShared(self, a):
        return 1

    def api_InitializeConditionVariable(self, a):
        return 0

    def _sleep_condition_variable_timeout(self, timeout_arg) -> int:
        """条件变量带超时等待：推进虚拟时钟并返回 WAIT 超时语义。

        真实 Windows 上 SleepConditionVariableCS/SRW 会阻塞到被唤醒或超时。旧桩
        立即返回 TRUE 且不推进时钟，导致 _Cnd_timedwait / 条件变量轮询循环在
        “条件未满足 -> 再等一次”之间空转数千次，被误判成 API 刷屏。有限超时
        按超时推进虚拟时间并返回 FALSE + ERROR_TIMEOUT，让调用方重新检查谓词后
        正常退出；INFINITE 在单线程模拟中不能永久挂起，推进一个等待片后返回
        一次唤醒，由调用方重新判断条件。
        """
        if self._pending_threads:
            # 条件变量等待是真实线程切换点：先把 CreateThread 排队的工作线程跑完，
            # 它可能置位谓词/事件并唤醒等待者（如守护程序初始化线程）。
            if self._flush_pending_thread(0, 3):
                return 0
        ms = int(timeout_arg or 0) & 0xFFFFFFFF
        if ms == 0xFFFFFFFF:
            waited = 1000
        else:
            waited = min(ms, 24 * 3600 * 1000)
        self._virtual_ms += waited
        self._timed_wait_ms += waited
        self._sync_kuser_clock()
        if self._timed_wait_ms >= int(self.budget.max_seconds * 1000):
            # 定时等待在真实时间里会阻塞到超时：累计阻塞时间已吃满时间预算，
            # 等价于程序仍在等待而扫描预算到点，立即收尾而不是空转刷 API。
            self._stop("virtual_wait_budget")
            return 0
        if ms == 0xFFFFFFFF:
            self._last_error = 0
            return 1
        self._last_error = 1460  # ERROR_TIMEOUT
        return 0

    def api_SleepConditionVariableCS(self, a):
        return self._sleep_condition_variable_timeout(a[2] if len(a) > 2 else 0)

    def api_SleepConditionVariableSRW(self, a):
        return self._sleep_condition_variable_timeout(a[2] if len(a) > 2 else 0)

    def api_WakeConditionVariable(self, a):
        return 0

    def api_WakeAllConditionVariable(self, a):
        return 0

    def api_InitOnceExecuteOnce(self, a):
        if a[3]:
            self._write_ptr(a[3], a[2])
        return 1

    def api_InitOnceBeginInitialize(self, a):
        done = getattr(self, "_init_once_done", None)
        if done is None:
            done = self._init_once_done = set()
        key = int(a[0]) & 0xFFFFFFFFFFFFFFFF
        # fPending=1 表示「还没初始化，调用方负责执行初始化函数再 InitOnceComplete」；
        # 之前一律写 0（已初始化）会让调用方拿到空上下文指针后空引用崩溃。
        if a[2]:
            self._write_u32(a[2], 0 if key in done else 1)
        if a[3]:
            self._write_ptr(a[3], 0)
        return 1

    def api_InitOnceComplete(self, a):
        done = getattr(self, "_init_once_done", None)
        if done is None:
            done = self._init_once_done = set()
        done.add(int(a[0]) & 0xFFFFFFFFFFFFFFFF)
        return 1

    # ---- 原子表（AddAtomA/GetAtomNameA：一些样本用它按名字查找 API）----
    def _add_atom(self, text: str) -> int:
        for atom, value in self._atoms.items():
            if value == text:
                return atom
        atom = self._atom_next
        self._atom_next += 1
        self._atoms[atom] = text
        return atom

    def api_AddAtomA(self, a):
        return self._add_atom(self._read_cstr(a[0]))

    def api_AddAtomW(self, a):
        return self._add_atom(self._read_wstr(a[0]))

    def api_GlobalAddAtomA(self, a):
        return self._add_atom(self._read_cstr(a[0]))

    def api_GlobalAddAtomW(self, a):
        return self._add_atom(self._read_wstr(a[0]))

    def api_FindAtomW(self, a):
        text = self._read_wstr(a[0])
        for atom, value in self._atoms.items():
            if value == text:
                return atom
        return 0

    def api_GlobalFindAtomA(self, a):
        return self.api_FindAtomA(a)

    def api_GlobalFindAtomW(self, a):
        return self.api_FindAtomW(a)

    def api_GetAtomNameA(self, a):
        text = self._atoms.get(int(a[0]), "")
        if not text:
            return 0
        self._write_cstr(a[1], text, int(a[2] or len(text) + 1))
        return len(text)

    def api_GetAtomNameW(self, a):
        text = self._atoms.get(int(a[0]), "")
        if not text:
            return 0
        self._write_cstr(a[1], text, int(a[2] or len(text) + 1), wide=True)
        return len(text)

    def api_GlobalGetAtomNameA(self, a):
        return self.api_GetAtomNameA(a)

    def api_GlobalGetAtomNameW(self, a):
        return self.api_GetAtomNameW(a)

    def api_DeleteAtom(self, a):
        self._atoms.pop(int(a[0]), None)
        return 0

    # ---- 其它 ----
    def api_PathFindFileNameA(self, a):
        text = self._read_cstr(a[0])
        index = max(text.rfind("\\"), text.rfind("/"))
        return a[0] + index + 1 if index >= 0 else a[0]

    def api_PathFindFileNameW(self, a):
        text = self._read_wstr(a[0])
        index = max(text.rfind("\\"), text.rfind("/"))
        return a[0] + (index + 1) * 2 if index >= 0 else a[0]

    def api_SHGetSpecialFolderPathW(self, a):
        self._write_cstr(a[1], "C:\\Users\\Public", a[3] or 260, wide=True)
        return 1

    def api_CoCreateGuid(self, a):
        if a[0]:
            self._write(a[0], bytes.fromhex("112233445566778899aabbccddeeff00"))
        return 0

    def api_UuidCreate(self, a):
        return self.api_CoCreateGuid(a)

    def api_SetLocalTime(self, a):
        return 1

    def _enum_resources(self, a, wide: bool) -> int:
        """枚举指定类型下的资源名并同步调用回调（安装器/释放器常靠它遍历内嵌载荷）。"""
        self._parse_resources()
        hmod = int(a[0] or 0)
        type_arg = int(a[1] or 0)
        cb = int(a[2] or 0)
        lparam = int(a[3] or 0)
        if not cb or not self._is_exec_target(cb):
            return 1
        if type_arg <= 0xFFFF:
            type_key = type_arg
        else:
            raw = self._read_wstr(type_arg) if wide else self._read_cstr(type_arg)
            type_key = self._norm_resource_key(raw)
        names = [name for (rtype, name) in self._resources if rtype == type_key]
        targets: list[Any] = []
        for name in names[:256]:
            if isinstance(name, int):
                name_val = int(name) & 0xFFFF
            else:
                text = str(name)
                try:
                    buf = self._scratch_ptr(f"enumres:{text}", 520)
                    if wide:
                        self._write(buf, (text + "\0").encode("utf-16le", "ignore"))
                    else:
                        self._write(buf, text.encode("ascii", "replace") + b"\0")
                    name_val = buf
                except Exception:
                    continue
            targets.append((cb, [hmod, type_arg, name_val, lparam]))
        if targets and self._begin_reentry(targets, result=1, kind="win"):
            return 1
        return 1

    def api_EnumResourceNamesA(self, a):
        return self._enum_resources(a, wide=False)

    def api_EnumResourceNamesW(self, a):
        return self._enum_resources(a, wide=True)

    def api_GetProcessTimes(self, a):
        for ptr in a[1:5]:
            if ptr:
                self._write(ptr, bytes(8))
        return 1

    def api_LCMapStringEx(self, a):
        return 0

    # ---- 云镜 v3：UCRT/C++ 分配链、退出表、缺失的常用 CRT / Win32 / Shell 桩 ----

    def api__o_malloc(self, a):
        return self._alloc(int(a[0]) & 0xFFFFFFFF)

    def api__malloc_base(self, a):
        return self._alloc(int(a[0]) & 0xFFFFFFFF)

    def api__o_calloc(self, a):
        count = int(a[0]) & 0xFFFFFFFF
        size = int(a[1]) & 0xFFFFFFFF
        total = count * size
        if total > 0xFFFFFFFF:
            return 0
        return self._alloc(total)

    def api__o_realloc(self, a):
        ptr = int(a[0]) & 0xFFFFFFFF
        size = int(a[1]) & 0xFFFFFFFF
        fresh = self._alloc(size)
        if ptr and fresh and size:
            data = self._read(ptr, min(size, 0x10000))
            if data:
                self._write(fresh, data)
        return fresh

    def api__o_free(self, a):
        return 0

    def api__o__msize(self, a):
        size = self._allocs.get(int(a[0]) & 0xFFFFFFFF)
        return int(size) if size else 0x1000

    def api__o__callnewh(self, a):
        return 0

    def api__callnewh(self, a):
        return 0

    def _cxx_op_new(self, a):
        n = max(0, int(a[0]) & 0xFFFFFFFF)
        return self._alloc(n if n else 16)

    def _cxx_op_delete(self, a):
        return 0

    def api__CxxThrowException(self, a):
        obj = int(a[0]) & 0xFFFFFFFF
        info = int(a[1]) & 0xFFFFFFFF if len(a) > 1 else 0
        self._event(
            "exception", "_CxxThrowException",
            f"object=0x{obj:x} info=0x{info:x}", thrown=True,
        )
        sp = self._sp()
        retaddr = self._read_ptr(sp)
        uc = self._uc
        if not self.is64 and uc is not None:
            # 真实 _CxxThrowException 通过 RaiseException(0xE06D7363) 进入 SEH 链：
            # 让栈上的 MSVC 帧处理器（__CxxFrameHandler/_except_handler3）按作用域
            # 表分派到 catch/__except，而不是直接终止模拟。
            uc.reg_write(UC_X86_REG_ESP, (sp + 4) & 0xFFFFFFFF)
            handled = self._begin_seh(
                0xE06D7363, retaddr, 0, 0,
                [0x19930520, obj, info, 0],
            )
            if handled:
                self._reentry_started = True
                return 0
        if self._reentry_stack and self._reentry_stack[-1].get("kind") == "thread":
            if self._abort_thread("cxx_exception", self._pc()):
                self._reentry_started = True
                return 0
        self._stop("cxx_exception")
        return 0

    def api__initialize_onexit_table(self, a):
        if a[0]:
            self._write(a[0], bytes(12))
        return 0

    def api__register_onexit_function(self, a):
        return 0

    def api__execute_onexit_table(self, a):
        return 0

    def api___dllonexit(self, a):
        return int(a[0]) & 0xFFFFFFFF

    def api__onexit(self, a):
        return int(a[0]) & 0xFFFFFFFF

    def api_atexit(self, a):
        return 0

    def api__crt_atexit(self, a):
        return 0

    def api__register_thread_local_exe_atexit_callback(self, a):
        return 0

    def _stdio_common_text(self, options_lo, buffer, count, fmt_ptr, wide, locale=None, arglist=None) -> int:
        text = self._read_wstr(fmt_ptr) if wide else self._read_cstr(fmt_ptr)
        if buffer:
            limit = int(count) if count else 1024
            self._write_cstr(buffer, text, max(1, min(limit, 4096)) if limit else 1024, wide=wide)
        return len(text)

    def api__o___stdio_common_vsprintf(self, a):
        return self._stdio_common_text(a[0], a[2], a[3], a[4], False)

    def api___stdio_common_vsprintf(self, a):
        return self._stdio_common_text(a[0], a[2], a[3], a[4], False)

    def api__o___stdio_common_vswprintf(self, a):
        return self._stdio_common_text(a[0], a[2], a[3], a[4], True)

    def api___stdio_common_vswprintf(self, a):
        return self._stdio_common_text(a[0], a[2], a[3], a[4], True)

    def api_strncpy_s(self, a):
        dest, dest_size, src = a[0], int(a[1]), a[2]
        count = int(a[3]) if len(a) > 3 else 0
        text = self._read_cstr(src, max(1, min(count, 4096)) if count else 4096)
        if not dest:
            return 0
        limit = max(1, min(dest_size - 1, 4095)) if dest_size else 0xFFFFFFFF
        self._write_cstr(dest, text[:limit], limit + 1)
        return 0

    def api__Mtx_init_in_situ(self, a):
        if a[0]:
            self._write_u32(a[0], int(a[1]) & 0xFFFFFFFF)
        return 0

    def api__Mtx_destroy_in_situ(self, a):
        return 0

    def api_IsDBCSLeadByte(self, a):
        return 0

    def api_IsDBCSLeadByteEx(self, a):
        return 0

    def api_FlsGetValue2(self, a):
        return 0

    def api_RtlRegisterFeatureConfigurationChangeNotification(self, a):
        return 0xC00000BB

    def api_RtlQueryFeatureConfiguration(self, a):
        # NTSTATUS RtlQueryFeatureConfiguration(UINT32 featureId, int rate,
        #                                       INT64 *changeStamp, RTL_FEATURE_CONFIGURATION *cfg)
        # 未建模时返回值 0(STATUS_SUCCESS) 却不填出参，调用方读到全零/空指针会崩溃。
        fee_id = a[0] & 0xFFFFFFFF
        stamp_ptr, cfg_ptr = a[2], a[3]
        if stamp_ptr:
            self._write(stamp_ptr, (1).to_bytes(8, "little"))
        if cfg_ptr:
            # RTL_FEATURE_CONFIGURATION: FeatureId(4) + 状态位(4) + Payload(4)，enabledState=0 即关
            buf = bytearray(12)
            buf[0:4] = fee_id.to_bytes(4, "little")
            self._write(cfg_ptr, bytes(buf))
        return 0

    def api_RtlDllShutdownInProgress(self, a):
        return 0

    def api_RtlDisownModuleHeapAllocation(self, a):
        # NTSTATUS RtlDisownModuleHeapAllocation(HANDLE heap, PVOID ptr) —— 释放时不再回收，这里直接成功
        return 0

    def api_RtlInitializeResource(self, a):
        return 0

    def api_GetSystemDirectoryW(self, a):
        self._write_cstr(a[0], "C:\\Windows\\System32", a[1] or 260, wide=True)
        return len("C:\\Windows\\System32")

    def api_GetWindowsDirectoryW(self, a):
        self._write_cstr(a[0], "C:\\Windows", a[1] or 260, wide=True)
        return len("C:\\Windows")

    def api_GetEnvironmentVariableW(self, a):
        return self._get_env_impl(a, True)

    def api_RegGetValueA(self, a):
        return 2

    def api_RegGetValueW(self, a):
        return 2

    def api_RegisterClipboardFormatA(self, a):
        return 0xC000 + (len(self._read_cstr(a[0])) & 0xFFF)

    def api_RegisterClipboardFormatW(self, a):
        return 0xC000 + (len(self._read_wstr(a[0])) & 0xFFF)

    def api_GetLogicalProcessorInformation(self, a):
        if a[1]:
            self._write_u32(a[1], 0)
        return 0

    def api_GetDC(self, a):
        return 0x1001

    def api_ReleaseDC(self, a):
        return 1

    def api_GetDeviceCaps(self, a):
        index = int(a[1]) & 0xFF
        if index in (88, 90):  # LOGPIXELSX/Y
            return 96
        if index == 12:  # BITSPIXEL
            return 32
        if index == 14:  # PLANES
            return 1
        if index == 8:  # HORZRES
            return 1024
        if index == 10:  # VERTRES
            return 768
        return 0

    # ---- GDI 杂项（Delphi/BC++ VCL 初始化链常用）----
    def api_MulDiv(self, a):
        def _signed(value: int) -> int:
            value &= 0xFFFFFFFF
            return value - 0x100000000 if value >= 0x80000000 else value

        left, right, divisor = _signed(int(a[0])), _signed(int(a[1])), _signed(int(a[2]))
        if divisor == 0:
            return 0xFFFFFFFF
        product = left * right
        # 与 Windows 一致：四舍五入到最近整数
        if (product < 0) != (divisor < 0):
            result = -((abs(product) + abs(divisor) // 2) // abs(divisor))
        else:
            result = (abs(product) + abs(divisor) // 2) // abs(divisor)
        return result & 0xFFFFFFFF

    def api_GetStockObject(self, a):
        index = int(a[0]) & 0xFFFF
        return 0x1200 + index  # 假 GDI 对象句柄

    def api_CreatePalette(self, a):
        return 0x1301

    def api_MoveToEx(self, a):
        if a[3]:
            self._write_u32(a[3], int(a[1]) & 0xFFFFFFFF)
            self._write_u32(a[3] + 4, int(a[2]) & 0xFFFFFFFF)
        return 1

    def api_GetTextMetricsA(self, a):
        if a[1]:
            tm = bytearray(56)
            tm[0:4] = (16).to_bytes(4, "little")    # tmHeight
            tm[4:8] = (12).to_bytes(4, "little")    # tmAscent
            tm[8:12] = (4).to_bytes(4, "little")    # tmDescent
            tm[20:24] = (8).to_bytes(4, "little")   # tmAveCharWidth
            tm[24:28] = (16).to_bytes(4, "little")  # tmMaxCharWidth
            self._write(a[1], bytes(tm))
        return 1

    def api_GetSystemPaletteEntries(self, a):
        return 0

    def api_SelectObject(self, a):
        return 0x1401

    def api_DeleteObject(self, a):
        return 1

    def api_CreateSolidBrush(self, a):
        return 0x1402

    def api_SelectPalette(self, a):
        return 0x1301

    def api_RealizePalette(self, a):
        return 0

    def api_GetObjectA(self, a):
        cb = int(a[1]) & 0xFFFFFFFF
        if a[2] and cb:
            self._write(a[2], bytes(min(cb, 0x1000)))
        return cb

    def api_GetTextExtentPoint32A(self, a):
        if a[3]:
            self._write(a[3], bytes(8))
        return 1

    def api_SetTimer(self, a):
        hwnd = int(a[0] or 0) or int(self._win_active or 0)
        tid = int(a[1] or 0)
        elapse = int(a[2] or 0)
        if elapse == 0:
            self._win_timers = [t for t in self._win_timers if not (t[0] == tid and (not hwnd or t[1] == hwnd))]
            return 0
        if tid == 0:
            tid = self._win_timer_next
            self._win_timer_next += 1
        if not any(t[0] == tid and t[1] == hwnd for t in self._win_timers):
            if len(self._win_timers) < 16:
                self._win_timers.append((tid, hwnd))
        return tid

    def api_KillTimer(self, a):
        hwnd = int(a[0] or 0)
        tid = int(a[1] or 0)
        self._win_timers = [t for t in self._win_timers if not (t[0] == tid and (not hwnd or t[1] == hwnd))]
        return 1

    def api_EnumWindows(self, a):
        return 1

    def api_EnumChildWindows(self, a):
        """同步调用 EnumChildWindows 回调，枚举指定父窗口的子控件。"""
        parent = int(a[0] or 0)
        cb = int(a[1] or 0)
        lparam = int(a[2] or 0)
        if not parent:
            return 1
        if not cb or not self._is_exec_target(cb):
            return 1
        targets: list[Any] = []
        seen: set[int] = set()
        stack = [parent]
        while stack and len(targets) < 64:
            cur = stack.pop()
            w = self._windows.get(cur) or {}
            for ch in (w.get("children") or [])[:64]:
                chwnd = int(ch.get("hwnd") or 0)
                if not chwnd or chwnd in seen:
                    continue
                seen.add(chwnd)
                targets.append((cb, [chwnd, lparam]))
                if len(self._windows.get(chwnd, {}).get("children") or []):
                    stack.append(chwnd)
        if targets and self._begin_reentry(targets, result=1, kind="win"):
            return 1
        return 1

    def api_CopyFileExA(self, a):
        return self._copy_file_virtual(self._read_cstr(a[0]), self._read_cstr(a[1]), "CopyFileExA")

    def api_CopyFileExW(self, a):
        return self._copy_file_virtual(self._read_wstr(a[0]), self._read_wstr(a[1]), "CopyFileExW")

    def api_GetLastActivePopup(self, a):
        return int(a[0]) & 0xFFFFFFFF

    def api_RaiseException(self, a):
        code = int(a[0]) & 0xFFFFFFFF
        nargs = min(int(a[2]) & 0xFFFFFFFF, 15)
        params: list[int] = []
        if a[3] and nargs:
            raw = self._read(a[3], nargs * 4) or b""
            params = [int.from_bytes(raw[i : i + 4], "little") for i in range(0, len(raw) - 3, 4)]
        self._event("exception", "RaiseException", f"code=0x{code:08x}", code=code)
        sp = self._sp()
        retaddr = self._read_ptr(sp)
        uc = self._uc
        if uc is not None:
            uc.reg_write(UC_X86_REG_ESP, (sp + 4) & 0xFFFFFFFF)
        if not self.is64:
            handled = self._begin_seh(code, retaddr, 0, 0, params)
            if handled:
                self._reentry_started = True
                return 0
        if self._abort_thread(f"exception:raise_unhandled:{code:08x}", retaddr):
            self._reentry_started = True
            return 0
        self._stop(f"exception:raise_unhandled:{code:08x}")
        return 0

    def api_SHGetValueA(self, a):
        subkey = self._read_cstr(a[1])
        value = self._read_cstr(a[2])
        self._event("registry", "SHGetValueA", f"{subkey}\\{value}", action="read", key=subkey, value=value)
        self._last_error = 2
        return 2  # ERROR_FILE_NOT_FOUND：让调用方走「键值不存在」分支

    def api_SHGetValueW(self, a):
        subkey = self._read_wstr(a[1])
        value = self._read_wstr(a[2])
        self._event("registry", "SHGetValueW", f"{subkey}\\{value}", action="read", key=subkey, value=value)
        self._last_error = 2
        return 2

    def api_SHSetValueA(self, a):
        subkey = self._read_cstr(a[1])
        value = self._read_cstr(a[2])
        self._event("registry", "SHSetValueA", f"{subkey}\\{value}", action="set", key=subkey, value=value)
        return 0

    def api_SHSetValueW(self, a):
        subkey = self._read_wstr(a[1])
        value = self._read_wstr(a[2])
        self._event("registry", "SHSetValueW", f"{subkey}\\{value}", action="set", key=subkey, value=value)
        return 0

    def api_time(self, a):
        value = 0x6553F100  # 固定时间戳，保证结果可复现
        if a[0]:
            self._write_u32(a[0], value)
        return value

    def api_srand(self, a):
        self._rand_state = int(a[0]) & 0x7FFFFFFF
        return 0

    def api_rand(self, a):
        state = (getattr(self, "_rand_state", 1) * 1103515245 + 12345) & 0x7FFFFFFF
        self._rand_state = state
        return (state >> 16) & 0x7FFF

    def _format_c(self, fmt: str, va_ptr: int, default_wide: bool = False, max_out: int = 4096) -> str:
        """最小但通用的 C printf 格式化器：参数来自栈/va_list 的 32 位槽。"""
        if not fmt:
            return ""
        ptr = [int(va_ptr or 0)]
        used = [0]

        def next_u32() -> int:
            nonlocal ptr, used
            if not ptr[0] or used[0] > 32:
                return 0
            val = self._read_u32(ptr[0])
            ptr[0] += 4
            used[0] += 1
            return val

        def next_u64() -> int:
            lo = next_u32()
            hi = next_u32()
            return lo | (hi << 32)

        out: list[str] = []
        i = 0
        n = len(fmt)
        while i < n and sum(len(x) for x in out) < max_out:
            ch = fmt[i]
            if ch != "%":
                out.append(ch)
                i += 1
                continue
            i += 1
            if i >= n:
                break
            if fmt[i] == "%":
                out.append("%")
                i += 1
                continue
            flags = ""
            while i < n and fmt[i] in "-+ #0":
                flags += fmt[i]
                i += 1
            width = 0
            if i < n and fmt[i] == "*":
                width = next_u32()
                if width & 0x80000000:
                    width = -width
                    flags += "-"
                i += 1
            else:
                while i < n and fmt[i].isdigit():
                    width = width * 10 + int(fmt[i])
                    i += 1
            prec = -1
            if i < n and fmt[i] == ".":
                i += 1
                prec = 0
                if i < n and fmt[i] == "*":
                    prec = next_u32()
                    i += 1
                else:
                    while i < n and fmt[i].isdigit():
                        prec = prec * 10 + int(fmt[i])
                        i += 1
            length = ""
            if fmt.startswith("I64", i) or fmt.startswith("ll", i):
                length = "ll"
                i += 3 if fmt.startswith("I64", i) else 2
            elif fmt.startswith("I32", i):
                length = ""
                i += 3
            elif i < n and fmt[i] in "hljzL":
                length = fmt[i]
                i += 1
                if length in ("h", "l") and i < n and fmt[i] == length:
                    length += fmt[i]
                    i += 1
            if i >= n:
                break
            conv = fmt[i]
            i += 1
            text = ""
            if conv in "diu":
                if length == "ll":
                    val = next_u64()
                else:
                    val = next_u32()
                    if conv in "di" and val & 0x80000000:
                        val -= 0x100000000
                if conv in "di":
                    text = str(val)
                else:
                    text = str(val & ((1 << 64) - 1) if length == "ll" else val & 0xFFFFFFFF)
            elif conv in "xXo":
                val = next_u64() if length == "ll" else next_u32()
                if conv == "o":
                    text = format(val & ((1 << 64) - 1 if length == "ll" else 0xFFFFFFFF), "o")
                elif conv == "x":
                    text = format(val & ((1 << 64) - 1 if length == "ll" else 0xFFFFFFFF), "x")
                else:
                    text = format(val & ((1 << 64) - 1 if length == "ll" else 0xFFFFFFFF), "X")
            elif conv == "p":
                val = next_u32()
                text = f"0x{val:08X}"
            elif conv == "c":
                code = next_u32() & 0xFF
                text = chr(code) if code else "\x00"
            elif conv in "sS":
                addr = next_u32()
                use_wide = (conv == "s" and default_wide) or conv == "S" or length in ("l", "ll")
                if conv == "S":
                    use_wide = not default_wide
                if not addr:
                    text = ""
                elif use_wide:
                    text = self._read_wstr(addr)
                else:
                    text = self._read_cstr(addr)
                if prec >= 0:
                    text = text[:prec]
            elif conv == "n":
                next_u32()
            else:
                text = "%" + flags + conv
            if width and len(text) < abs(width):
                pad = abs(width) - len(text)
                ch_pad = "0" if ("0" in flags and "-" not in flags and conv not in "sc") else " "
                text = (text + ch_pad * pad) if "-" in flags else (ch_pad * pad + text)
            out.append(text)
        return "".join(out)[:max_out]

    def _va_stack_ptr(self, fixed_args: int) -> int:
        # 进入 API 桩时 SP 指向返回地址；固定参数之后紧跟变参。
        return self._sp() + 4 + 4 * int(fixed_args)

    def api_sprintf(self, a):
        buf = int(a[0] or 0)
        fmt = self._read_cstr(a[1]) if a[1] else ""
        text = self._format_c(fmt, self._va_stack_ptr(2), default_wide=False, max_out=2048)
        if buf:
            self._write_cstr(buf, text, min(len(text) + 1, 2048))
        return len(text)

    def api_sprintf_s(self, a):
        buf, size, fmt = int(a[0] or 0), max(0, int(a[1] or 0)), self._read_cstr(a[2]) if a[2] else ""
        text = self._format_c(fmt, self._va_stack_ptr(3), default_wide=False, max_out=max(0, min(size, 4096)) or 1)
        if buf and size:
            self._write_cstr(buf, text[: max(0, size - 1)], max(1, size))
        return len(text) if size > len(text) else -1

    def api__snprintf(self, a):
        return self.api_sprintf_s([a[0], a[1], a[2], a[3], a[4]])

    def api_snprintf(self, a):
        return self.api_sprintf_s([a[0], a[1], a[2], a[3], a[4]])

    def api__vsnprintf(self, a):
        buf, size, fmt = int(a[0] or 0), max(0, int(a[1] or 0)), self._read_cstr(a[2]) if a[2] else ""
        text = self._format_c(fmt, int(a[3] or 0), default_wide=False, max_out=max(0, min(size, 4096)) or 1)
        if buf and size:
            self._write_cstr(buf, text[: max(0, size - 1)], max(1, size))
        return len(text) if size > len(text) else -1

    def api_vsprintf(self, a):
        buf, fmt, va = int(a[0] or 0), (self._read_cstr(a[1]) if a[1] else ""), int(a[2] or 0)
        text = self._format_c(fmt, va, default_wide=False, max_out=2048)
        if buf:
            self._write_cstr(buf, text, min(len(text) + 1, 2048))
        return len(text)

    def api_swprintf(self, a):
        buf, fmt = int(a[0] or 0), (self._read_wstr(a[1]) if a[1] else "")
        text = self._format_c(fmt, self._va_stack_ptr(2), default_wide=True, max_out=2048)
        if buf:
            self._write_cstr(buf, text, min(len(text) + 1, 2048), wide=True)
        return len(text)

    def api_vprintf(self, a):
        fmt = self._read_cstr(a[0]) if a[0] else ""
        return self._crt_printf_common(0, 0, fmt, "vprintf")

    def api_vsnprintf(self, a):
        buf, size, fmt = int(a[0] or 0), max(0, int(a[1] or 0)), self._read_cstr(a[2]) if a[2] else ""
        text = self._format_c(fmt, int(a[3] or 0), default_wide=False, max_out=max(0, min(size, 4096)) or 1)
        if buf and size:
            self._write_cstr(buf, text[: max(0, size - 1)], max(1, size))
        return len(text) if size > len(text) else -1

    def api__snwprintf(self, a):
        size = max(0, int(a[1] or 0))
        fmt = self._read_wstr(a[2]) if a[2] else ""
        text = self._format_c(fmt, self._va_stack_ptr(3), default_wide=True, max_out=max(1, min(size, 2048)))
        if a[0] and size:
            self._write_cstr(a[0], text[: max(0, size - 1)], max(1, size), wide=True)
        return len(text) if size > len(text) else -1

    def api__stricmp(self, a):
        left = self._read_cstr(a[0]).lower()
        right = self._read_cstr(a[1]).lower()
        return (left > right) - (left < right)

    def api__mbscmp(self, a):
        left = self._read_cstr(a[0])
        right = self._read_cstr(a[1])
        return (left > right) - (left < right)

    def api__strlwr(self, a):
        text = self._read_cstr(a[0])
        self._write_cstr(a[0], text.lower(), len(text) + 1)
        return int(a[0])

    def api_GetTempFileNameA(self, a):
        import os as _os
        directory = self._read_cstr(a[0]) if a[0] else "C:\\Users\\Public\\AppData\\Local\\Temp"
        prefix = (self._read_cstr(a[1]) if a[1] else "tmp")[:3] or "tmp"
        uniq = int(a[2]) & 0xFFFF
        if uniq == 0:
            # 真实 GetTempFileName(uUnique=0) 会生成唯一名并返回非零唯一序号；
            # 返回 0 会让 `while (GetTempFileNameA(...) == 0)` 类样本空转后失败退出。
            self._temp_file_counter = getattr(self, "_temp_file_counter", 0) + 1
            uniq = self._temp_file_counter
        sep = "" if directory.endswith(("\\", "/")) else "\\"
        template = f"{directory}{sep}{prefix}{uniq:04X}.tmp"
        if a[3]:
            self._write_cstr(a[3], template, 260)
        self._virtual_files.setdefault(template, b"")
        return uniq

    def api_GetTempFileNameW(self, a):
        directory = self._read_wstr(a[0]) if a[0] else "C:\\Users\\Public\\AppData\\Local\\Temp"
        prefix = (self._read_wstr(a[1]) if a[1] else "tmp")[:3] or "tmp"
        uniq = int(a[2]) & 0xFFFF
        if uniq == 0:
            self._temp_file_counter = getattr(self, "_temp_file_counter", 0) + 1
            uniq = self._temp_file_counter
        sep = "" if directory.endswith(("\\", "/")) else "\\"
        template = f"{directory}{sep}{prefix}{uniq:04X}.tmp"
        if a[3]:
            self._write_cstr(a[3], template, 260, wide=True)
        self._virtual_files.setdefault(template, b"")
        return uniq

    # ------------------------------------------------------------ CRT stdio（fopen 家族）
    def _crt_file_new(self, path: str, data: bytes = b"") -> int:
        addr = self._alloc(0x80)
        if not addr:
            return 0
        self._crt_files[addr] = {
            "name": path or "",
            "buffer": data,
            "size": len(data),
            "pos": 0,
            "eof": False,
            "open": True,
        }
        return addr

    def _crt_file_get(self, stream: int) -> dict[str, Any] | None:
        key = int(stream or 0)
        info = self._crt_files.get(key)
        if info is not None:
            return info
        fake_iob = getattr(self, "_fake_iob", None)
        if fake_iob and fake_iob[0] and fake_iob[0] <= key < fake_iob[0] + 0x400:
            index = (key - fake_iob[0]) // 0x100
            if index == 0:
                # 沙箱内 stdin 为空（立即 EOF）：否则 while(!feof(stdin)) fgetws(...)
                # 会在未知 FILE* 上永远返回 0 且 feof=0，被误判成 API 刷屏。
                info = getattr(self, "_fake_stdin_info", None)
                if info is None:
                    info = {
                        "name": "stdin", "buffer": b"", "size": 0, "pos": 0,
                        "eof": True, "open": True,
                    }
                    self._fake_stdin_info = info
                return info
        return None

    def _fopen_common(self, path: str, mode: str, api: str) -> int:
        base = path.replace("/", "\\").rsplit("\\", 1)[-1].lower()
        vkey = path.replace("/", "\\").lower()
        initial = b""
        if path and base and base == (self.name or "").lower():
            initial = self.data
        elif path and vkey in self._virtual_files and not mode.strip().lower().startswith("w"):
            initial = bytes(self._virtual_files.get(vkey) or b"")
        fd = self._crt_file_new(path, initial)
        if fd:
            self._event("file", api, f"打开 {path or '(空路径)'} mode={mode}", action="open", path=path)
        return fd

    def api_fopen(self, a):
        path = self._read_cstr(a[0]) if a[0] else ""
        mode = self._read_cstr(a[1]) if a[1] else "rb"
        return self._fopen_common(path, mode, "fopen")

    def api__wfopen(self, a):
        path = self._read_wstr(a[0]) if a[0] else ""
        mode = self._read_wstr(a[1]) if a[1] else "rb"
        return self._fopen_common(path, mode, "_wfopen")

    def api_fopen_s(self, a):
        path = self._read_cstr(a[1]) if a[1] else ""
        mode = self._read_cstr(a[2]) if a[2] else "rb"
        fd = self._fopen_common(path, mode, "fopen_s")
        if a[0]:
            self._write_ptr(a[0], fd)
        return 0 if fd else 22

    def api__fsopen(self, a):
        path = self._read_cstr(a[0]) if a[0] else ""
        mode = self._read_cstr(a[1]) if a[1] else "rb"
        return self._fopen_common(path, mode, "_fsopen")

    def api_fclose(self, a):
        info = self._crt_file_get(a[0])
        if info is None or not info.get("open"):
            return -1
        if info.get("dirty") and not info.get("write_logged"):
            self._log_stream_write(info, "fputc")
        elif info.get("dirty") and info.get("name"):
            self._virtual_files[str(info["name"]).replace("/", "\\").lower()] = bytes(info.get("buffer") or b"")
        info["open"] = False
        return 0

    def api_fread(self, a):
        ptr, size, nmemb, stream = int(a[0]), int(a[1]), int(a[2]), int(a[3])
        info = self._crt_file_get(stream)
        if info is None or not info.get("open") or size <= 0 or nmemb <= 0:
            return 0
        want = size * nmemb
        data = bytes(info.get("buffer") or b"")
        pos = int(info.get("pos") or 0)
        chunk = data[pos : pos + want]
        if chunk and ptr:
            self._write(ptr, chunk)
        info["pos"] = pos + len(chunk)
        got = len(chunk)
        if got < want:
            info["eof"] = True
        return got // size

    def api_fwrite(self, a):
        ptr, size, nmemb, stream = int(a[0]), int(a[1]), int(a[2]), int(a[3])
        info = self._crt_file_get(stream)
        if info is None or not info.get("open") or size <= 0 or nmemb <= 0:
            return 0
        total = min(size * nmemb, self.budget.max_file_bytes)
        data = self._read(ptr, total) if ptr else b""
        data = data[:total]
        name = info.get("name", "")
        mz = data[:2] == b"MZ"
        self._event(
            "file",
            "fwrite",
            f"写入 {len(data)} 字节到 {name or 'FILE'}",
            action="write",
            path=name,
            size=len(data),
            starts_mz=mz,
            starts_pe=valid_pe_blob(data) if mz else False,
        )
        pos = int(info.get("pos") or 0)
        buf = bytearray(info.get("buffer") or b"")
        if pos > len(buf):
            buf.extend(b"\x00" * (min(pos, self.budget.max_file_bytes) - len(buf)))
        end = pos + len(data)
        if end > len(buf):
            buf.extend(b"\x00" * (end - len(buf)))
        if pos < self.budget.max_file_bytes:
            chunk = data[: max(0, self.budget.max_file_bytes - pos)]
            buf[pos : pos + len(chunk)] = chunk
        info["buffer"] = bytes(buf[: self.budget.max_file_bytes])
        info["pos"] = end
        info["size"] = max(int(info.get("size") or 0), end)
        if name:
            self._virtual_files[name.replace("/", "\\").lower()] = info["buffer"]
        return len(data) // size

    def api_fseek(self, a):
        info = self._crt_file_get(a[0])
        if info is None:
            return -1
        offset = int(a[1]) & 0xFFFFFFFF
        if offset & 0x80000000:
            offset -= 0x100000000
        whence = int(a[2] or 0)
        size = max(int(info.get("size") or 0), len(info.get("buffer") or b""))
        if whence == 1:
            pos = int(info.get("pos") or 0) + offset
        elif whence == 2:
            pos = size + offset
        else:
            pos = offset
        info["pos"] = max(0, pos)
        info["eof"] = False
        return 0

    def api__fseeki64(self, a):
        info = self._crt_file_get(a[0])
        if info is None:
            return -1
        offset = int(a[1])
        if offset & (1 << 63):
            offset -= 1 << 64
        whence = int(a[2] or 0)
        size = max(int(info.get("size") or 0), len(info.get("buffer") or b""))
        pos = int(info.get("pos") or 0) + offset if whence == 1 else (size + offset if whence == 2 else offset)
        info["pos"] = max(0, pos)
        info["eof"] = False
        return 0

    def api_ftell(self, a):
        info = self._crt_file_get(a[0])
        return int(info.get("pos") or 0) if info else -1

    def api__ftelli64(self, a):
        info = self._crt_file_get(a[0])
        return int(info.get("pos") or 0) if info else -1

    def api_fgets(self, a):
        buf, n, stream = int(a[0]), int(a[1]), int(a[2])
        info = self._crt_file_get(stream)
        if info is None or not buf or n <= 0:
            return 0
        data = bytes(info.get("buffer") or b"")
        pos = int(info.get("pos") or 0)
        if pos >= len(data):
            info["eof"] = True
            return 0
        limit = min(n - 1, len(data) - pos)
        piece = data[pos : pos + limit]
        nl = piece.find(b"\n")
        if nl >= 0:
            piece = piece[: nl + 1]
        if not piece:
            return 0
        info["pos"] = pos + len(piece)
        self._write(buf, piece + b"\x00")
        return buf

    def api_fputs(self, a):
        text = self._read_cstr(a[0]) if a[0] else ""
        info = self._crt_file_get(a[1])
        if info is not None and info.get("open"):
            data = text.encode("latin1", "replace")
            info["buffer"] = bytes(info.get("buffer") or b"") + data
            info["pos"] = len(info["buffer"])
            info["size"] = len(info["buffer"])
            if info.get("name"):
                self._virtual_files[str(info["name"]).replace("/", "\\").lower()] = info["buffer"]
            self._event("file", "fputs", f"写入 {len(data)} 字节到 {info.get('name','FILE')}", action="write", path=info.get("name", ""), size=len(data))
        return 0

    def api_fgetws(self, a):
        buf, n, stream = int(a[0]), int(a[1]), int(a[2])
        info = self._crt_file_get(stream)
        if info is None or not info.get("open") or not buf or n <= 0:
            return 0
        data = bytes(info.get("buffer") or b"")
        pos = int(info.get("pos") or 0)
        if pos + 1 >= len(data) + (1 if pos < len(data) else 0):
            # 不足一个宽字符或已到末尾：置 EOF 并返回空串
            if pos >= len(data) or len(data) - pos < 2:
                info["eof"] = True
                return 0
        out = bytearray()
        limit = n - 1
        i = pos
        while i + 1 < len(data) and len(out) // 2 < limit:
            pair = data[i : i + 2]
            out += pair
            i += 2
            if pair == b"\n\x00":
                break
        if not out:
            info["eof"] = True
            return 0
        info["pos"] = i
        if i >= len(data):
            info["eof"] = True
        self._write(buf, bytes(out) + b"\x00\x00")
        return buf

    def api_fgetwc(self, a):
        info = self._crt_file_get(a[0])
        if info is None or not info.get("open"):
            return 0xFFFF
        data = bytes(info.get("buffer") or b"")
        pos = int(info.get("pos") or 0)
        if pos + 1 >= len(data):
            info["eof"] = True
            return 0xFFFF
        info["pos"] = pos + 2
        return int.from_bytes(data[pos : pos + 2], "little")

    def api_ungetwc(self, a):
        info = self._crt_file_get(a[1]) if len(a) > 1 else None
        if info is not None and info.get("open"):
            pos = int(info.get("pos") or 0)
            if pos >= 2:
                info["pos"] = pos - 2
                info["eof"] = False
        return int(a[0]) if a else 0xFFFF

    def api_fputws(self, a):
        text = self._read_wstr(a[0]) if a[0] else ""
        info = self._crt_file_get(a[1])
        if info is not None and info.get("open"):
            data = (text + "\x00").encode("utf-16-le")
            buf = bytes(info.get("buffer") or b"") + data
            info["buffer"] = buf
            info["pos"] = len(buf)
            info["size"] = len(buf)
            if info.get("name"):
                self._virtual_files[str(info["name"]).replace("/", "\\").lower()] = buf
            self._event("file", "fputws", f"写入 {len(data)} 字节到 {info.get('name','FILE')}", action="write", path=info.get("name", ""), size=len(data))
            return 0
        return -1

    def api_rename(self, a):
        old = self._read_cstr(a[0]) if a[0] else ""
        new = self._read_cstr(a[1]) if a[1] else ""
        okey, nkey = old.replace("/", "\\").lower(), new.replace("/", "\\").lower()
        data = self._virtual_files.pop(okey, None)
        if data is not None and nkey:
            self._virtual_files[nkey] = data
        for info in self._file_handles.values():
            if (info.get("name") or "").replace("/", "\\").lower() == okey:
                info["name"] = new
        self._event("file", "rename", f"{old} -> {new}", action="rename", src=old, dst=new, path=new)
        return 0

    def api_remove(self, a):
        path = self._read_cstr(a[0]) if a[0] else ""
        self._virtual_files.pop(path.replace("/", "\\").lower(), None)
        self._event("file", "remove", path, action="delete", path=path)
        return 0

    def api__unlink(self, a):
        return self.api_remove(a)

    def api_fputc(self, a):
        ch = int(a[0]) & 0xFF
        info = self._crt_file_get(a[1])
        if info is not None and info.get("open"):
            buf = bytes(info.get("buffer") or b"") + bytes([ch])
            info["buffer"] = buf
            info["pos"] = len(buf)
            info["size"] = len(buf)
            info["dirty"] = True
            # 逐字节写出（fputc 循环）也要留下文件写入证据：写到 512 字节时汇总一次，
            # 避免 250k 次逐字节调用把事件/预算全部耗光而看不到任何 write。
            if len(buf) >= 512 and not info.get("write_logged"):
                self._log_stream_write(info, "fputc")
        return ch

    def _log_stream_write(self, info: dict, api: str) -> None:
        buf = bytes(info.get("buffer") or b"")
        name = str(info.get("name") or "")
        info["write_logged"] = True
        self._event("file", api, f"写入 {len(buf)} 字节到 {name or 'FILE'}",
                    action="write", path=name, size=len(buf),
                    starts_mz=buf[:2] == b"MZ", starts_pe=valid_pe_blob(buf))
        if name:
            self._virtual_files[name.replace("/", "\\").lower()] = buf

    def api_fgetc(self, a):
        info = self._crt_file_get(a[0])
        if info is None:
            return -1
        data = bytes(info.get("buffer") or b"")
        pos = int(info.get("pos") or 0)
        if pos >= len(data):
            info["eof"] = True
            return -1
        info["pos"] = pos + 1
        return data[pos]

    def api_getc(self, a):
        return self.api_fgetc(a)

    def api_putc(self, a):
        return self.api_fputc(a)

    def api_fflush(self, a):
        return 0

    def api_feof(self, a):
        info = self._crt_file_get(a[0])
        # 未跟踪的静态 CRT FILE（stdin/内嵌 _iob 等）：读不到任何数据即处于 EOF。
        return 0 if (info and not info.get("eof")) else 1

    def api_ferror(self, a):
        return 0

    def api_rewind(self, a):
        info = self._crt_file_get(a[0])
        if info is not None:
            info["pos"] = 0
            info["eof"] = False
        return 0

    def _crt_printf_common(self, buf: int, stream: int, fmt: str, api: str, wide_output: bool = False) -> int:
        info = self._crt_file_get(stream) if stream else None
        if info is not None and info.get("open"):
            raw = fmt.encode("utf-16-le" if wide_output else "latin1", "replace")
            info["buffer"] = bytes(info.get("buffer") or b"") + raw
            info["pos"] = len(info["buffer"])
            info["size"] = len(info["buffer"])
            self._event("file", api, f"写入 {len(raw)} 字节到 {info.get('name','FILE')}", action="write", path=info.get("name", ""), size=len(raw))
        elif buf:
            self._write_cstr(buf, fmt, 1024, wide=wide_output)
        return len(fmt)

    def api_fprintf(self, a):
        fmt = self._read_cstr(a[1]) if a[1] else ""
        text = self._format_c(fmt, self._va_stack_ptr(2), default_wide=False, max_out=2048)
        return self._crt_printf_common(0, int(a[0]), text, "fprintf")

    def api_fwprintf(self, a):
        fmt = self._read_wstr(a[1]) if a[1] else ""
        return self._crt_printf_common(0, int(a[0]), fmt, "fwprintf", wide_output=True)

    def api_printf(self, a):
        fmt = self._read_cstr(a[0]) if a[0] else ""
        return self._crt_printf_common(0, 0, fmt, "printf")

    def api_puts(self, a):
        return 0

    def api_vfprintf(self, a):
        fmt = self._read_cstr(a[1]) if a[1] else ""
        text = self._format_c(fmt, int(a[2] or 0), default_wide=False, max_out=2048)
        return self._crt_printf_common(0, int(a[0]), text, "vfprintf")

    def api_wsprintfW(self, a):
        fmt = self._read_wstr(a[1]) if a[1] else ""
        text = self._format_c(fmt, self._va_stack_ptr(2), default_wide=True, max_out=1024)
        if a[0]:
            self._write_cstr(a[0], text, 1024, wide=True)
        return len(text)

    # ------------------------------------------------------------ VB6 运行时辅助

    def _vb_bstr(self, text: str) -> int:
        """构造 VB BSTR（4 字节字节长前缀 + UTF-16LE + 结尾 NUL），返回字符指针。

        高频字符串辅助如果每次都走 _alloc，会为每个短串 mem_map 一整页；VB6 样本在
        循环里调用字符串函数时会因此一秒钟只能走几十条指令。这里用 2MB 预映射 arena
        做线性 bump 分配，并对相同短文本复用已构造的 BSTR：VB 字符串语义不可变，
        裁剪/拼接循环里反复产生同一字符串时可省掉大量 Unicorn 内存写入。
        """
        try:
            text = text or ""
            if not text:
                cached_empty = getattr(self, "_vb_empty_bstr_ptr", 0)
                if cached_empty:
                    return cached_empty
            cache = getattr(self, "_vb_bstr_cache", None)
            if cache is None:
                cache = {}
                self._vb_bstr_cache = cache
            if text:
                cached = cache.get(text)
                if cached:
                    return cached
            raw = text.encode("utf-16-le", "replace")
            need = 4 + len(raw) + 2
            base = getattr(self, "_vb_arena_base", 0)
            off = getattr(self, "_vb_arena_off", 0)
            size = getattr(self, "_vb_arena_size", 0)
            off = (off + 7) & ~7
            if not base or off + need + 8 > size:
                arena_size = 2 * 1024 * 1024
                base = self._alloc(arena_size)
                if not base:
                    return 0
                self._vb_arena_base = base
                self._vb_arena_size = arena_size
                off = 0
            addr = base + off
            self._vb_arena_off = off + need
            self._write(addr, len(raw).to_bytes(4, "little"))
            self._write(addr + 4, raw + b"\x00\x00")
            ptr = addr + 4
            if not text:
                self._vb_empty_bstr_ptr = ptr
            elif len(cache) < 512:
                cache[text] = ptr
            return ptr
        except Exception:
            return 0

    def _vb_empty_bstr(self) -> int:
        cached = getattr(self, "_vb_empty_bstr_ptr", 0)
        if not cached:
            cached = self._vb_bstr("")
            self._vb_empty_bstr_ptr = cached
        return cached or 0

    def _vb_read_bstr(self, addr: int, maxchars: int = 4096) -> str | None:
        """尝试把地址当 BSTR 读取（长度前缀合理且内容可读）；失败返回 None。"""
        if not addr:
            return None
        nbytes = self._read_u32(addr - 4)
        if nbytes > maxchars * 2 or nbytes < 0:
            return None
        if nbytes == 0:
            return ""
        # 常见短串一次读取正文，避免重复读取长度前缀与页循环
        one_shot = self._read(addr, nbytes)
        if one_shot is not None and len(one_shot) == nbytes:
            data = one_shot
        else:
            data = self._read_chunked(addr, nbytes)
            if data is None or len(data) < nbytes:
                return None
        try:
            return data.decode("utf-16-le", "replace")
        except Exception:
            return None

    def _vb_read_text_arg(self, addr: int) -> str:
        if not addr:
            return ""
        bstr = self._vb_read_bstr(addr)
        if bstr is not None:
            return bstr
        return self._read_cstr(addr)

    def _vb_fake_object(self) -> int:
        """返回一个带假 vtable 的 COM 对象指针，供 VB New/对象辅助函数使用。"""
        obj = self._fake_heap + 0x80
        return obj

    def _fake_com_object(self) -> int:
        """构造通用假 COM 对象（CoCreateInstance 返回值）。

        很多 Delphi/BCB/VB 程序在窗体上嵌入 ActiveX/WebBrowser 等组件；真实
        Windows 上 CoCreateInstance 成功返回对象，随后 VCL 通过 vtable 调用
        IOleObject/IDispatch 方法（SetClientSite/DoVerb 等）完成窗体创建。
        旧实现直接返回 REGDB_E_CLASSNOTREG，VCL 抛 EOleSysError 中止启动，
        表单事件/定时器里的行为永远执行不到。这里在模拟内存里铺一张按
        IUnknown + IOleObject 槽位排列的 vtable，方法桩按 ABI 返回 S_OK
        并为 QueryInterface/GetClientSite/GetExtent 等输出参数填安全值。
        """
        obj = getattr(self, "_fake_com_obj", 0)
        if obj:
            return obj
        obj = self._scratch_ptr("fake_com_obj", 0x40)
        vtable = self._scratch_ptr("fake_com_vtable", 0x1000)
        if not obj or not vtable:
            return 0
        # COM stdcall 参数总数（含 this）；未知槽位按 1 参数处理，避免 x86 栈失衡。
        nargs_by_slot = {
            0: 3, 1: 1, 2: 1,
            3: 2, 4: 2, 5: 3, 6: 2, 7: 3, 8: 4, 9: 4, 10: 3, 11: 7,
            12: 2, 13: 1, 14: 1, 15: 2, 16: 3, 17: 3, 18: 3, 19: 2,
            20: 1, 21: 4, 22: 4, 23: 1, 24: 1, 25: 1, 26: 3, 27: 5,
            28: 5, 29: 1, 30: 3, 31: 4,
        }
        ptr_size = 8 if self.is64 else 4
        for slot in range(96):
            nargs = nargs_by_slot.get(slot, 1)
            stub = self._stub_for(f"__com_{slot}_{nargs}__")
            self._write_ptr(vtable + slot * ptr_size, stub)
        self._write_ptr(obj, vtable)
        self._fake_com_obj = obj
        self._fake_com_vtable = vtable
        return obj

    def _fake_com_conn_objs(self) -> tuple:
        """构造假 IConnectionPointContainer 与 IConnectionPoint 对象（独立 vtable）。"""
        cached = getattr(self, "_fake_com_conn_cache", None)
        if cached:
            return cached
        cpc_obj = self._scratch_ptr("fake_com_cpc_obj", 0x40)
        cpt_obj = self._scratch_ptr("fake_com_cpt_obj", 0x40)
        cpc_vt = self._scratch_ptr("fake_com_cpc_vt", 0x400)
        cpt_vt = self._scratch_ptr("fake_com_cpt_vt", 0x400)
        if not cpc_obj or not cpt_obj or not cpc_vt or not cpt_vt:
            return (0, 0)
        ptr_size = 8 if self.is64 else 4
        cpc_nargs = {0: 3, 1: 1, 2: 1, 3: 2, 4: 3}
        cpt_nargs = {0: 3, 1: 1, 2: 1, 3: 2, 4: 2, 5: 3, 6: 2, 7: 2}
        for slot in range(32):
            self._write_ptr(cpc_vt + slot * ptr_size, self._stub_for(f"__com_cpc_{slot}_{cpc_nargs.get(slot, 1)}__"))
            self._write_ptr(cpt_vt + slot * ptr_size, self._stub_for(f"__com_cpt_{slot}_{cpt_nargs.get(slot, 1)}__"))
        self._write_ptr(cpc_obj, cpc_vt)
        self._write_ptr(cpt_obj, cpt_vt)
        self._fake_com_conn_cache = (cpc_obj, cpt_obj)
        return self._fake_com_conn_cache

    def _fake_com_persist(self) -> int:
        """构造假 IPersistStreamInit 对象（独立 vtable）。"""
        cached = getattr(self, "_fake_com_persist_obj", 0)
        if cached:
            return cached
        p_obj = self._scratch_ptr("fake_com_persist_obj", 0x40)
        p_vt = self._scratch_ptr("fake_com_persist_vt", 0x400)
        if not p_obj or not p_vt:
            return 0
        ptr_size = 8 if self.is64 else 4
        nargs_map = {0: 3, 1: 1, 2: 1, 3: 2, 4: 1, 5: 1, 6: 2, 7: 3, 8: 2}
        for slot in range(32):
            self._write_ptr(p_vt + slot * ptr_size, self._stub_for(f"__com_persist_{slot}_{nargs_map.get(slot, 1)}__"))
        self._write_ptr(p_obj, p_vt)
        self._fake_com_persist_obj = p_obj
        return p_obj

    def _fake_com_olecontrol(self) -> int:
        """构造假 IOleControl 对象（独立 vtable）。"""
        cached = getattr(self, "_fake_com_oc_obj", 0)
        if cached:
            return cached
        oc_obj = self._scratch_ptr("fake_com_oc_obj", 0x40)
        oc_vt = self._scratch_ptr("fake_com_oc_vt", 0x400)
        if not oc_obj or not oc_vt:
            return 0
        ptr_size = 8 if self.is64 else 4
        nargs_map = {0: 3, 1: 1, 2: 1, 3: 2, 4: 2, 5: 2, 6: 2}
        for slot in range(16):
            self._write_ptr(oc_vt + slot * ptr_size, self._stub_for(f"__com_olecontrol_{slot}_{nargs_map.get(slot, 1)}__"))
        self._write_ptr(oc_obj, oc_vt)
        self._fake_com_oc_obj = oc_obj
        return oc_obj

    def _fake_com_idispatch(self) -> int:
        """构造假 IDispatch 对象（独立 vtable）。"""
        cached = getattr(self, "_fake_com_disp_obj", 0)
        if cached:
            return cached
        d_obj = self._scratch_ptr("fake_com_disp_obj", 0x40)
        d_vt = self._scratch_ptr("fake_com_disp_vt", 0x400)
        if not d_obj or not d_vt:
            return 0
        ptr_size = 8 if self.is64 else 4
        nargs_map = {0: 3, 1: 1, 2: 1, 3: 2, 4: 4, 5: 6, 6: 9}
        for slot in range(16):
            self._write_ptr(d_vt + slot * ptr_size, self._stub_for(f"__com_idispatch_{slot}_{nargs_map.get(slot, 1)}__"))
        self._write_ptr(d_obj, d_vt)
        self._fake_com_disp_obj = d_obj
        return d_obj

    def _fake_com_inplace(self, active: bool) -> int:
        """构造假 IOleInPlaceObject / IOleInPlaceActiveObject（独立 vtable）。"""
        attr = "_fake_com_inplace_act_obj" if active else "_fake_com_inplace_obj"
        cached = getattr(self, attr, 0)
        if cached:
            return cached
        tag = "__com_inplaceact_" if active else "__com_inplaceobj_"
        obj = self._scratch_ptr(f"fake_com_{'act' if active else 'inpl'}_obj", 0x40)
        vt = self._scratch_ptr(f"fake_com_{'act' if active else 'inpl'}_vt", 0x400)
        if not obj or not vt:
            return 0
        ptr_size = 8 if self.is64 else 4
        if active:
            nargs_map = {0: 3, 1: 1, 2: 1, 3: 2, 4: 2, 5: 2, 6: 2, 7: 2, 8: 6, 9: 2}
        else:
            nargs_map = {0: 3, 1: 1, 2: 1, 3: 2, 4: 2, 5: 1, 6: 1, 7: 3, 8: 1}
        for slot in range(24):
            self._write_ptr(vt + slot * ptr_size, self._stub_for(f"{tag}{slot}_{nargs_map.get(slot, 1)}__"))
        self._write_ptr(obj, vt)
        setattr(self, attr, obj)
        return obj

    def _fake_com_webbrowser(self) -> int:
        """构造假 IWebBrowser2 对象（独立 vtable）。"""
        cached = getattr(self, "_fake_com_wb_obj", 0)
        if cached:
            return cached
        wb_obj = self._scratch_ptr("fake_com_wb_obj", 0x40)
        wb_vt = self._scratch_ptr("fake_com_wb_vt", 0x600)
        if not wb_obj or not wb_vt:
            return 0
        ptr_size = 8 if self.is64 else 4
        nargs_map = {0: 3, 1: 1, 2: 1, 3: 2, 4: 4, 5: 6, 6: 9}
        for slot in range(96):
            self._write_ptr(wb_vt + slot * ptr_size, self._stub_for(f"__com_webbrowser_{slot}_{nargs_map.get(slot, 1)}__"))
        self._write_ptr(wb_obj, wb_vt)
        self._fake_com_wb_obj = wb_obj
        return wb_obj

    def _fake_istream(self) -> int:
        """构造带内存缓冲的假 IStream 对象（CreateStreamOnHGlobal 返回值）。

        VCL 的 TOleControl/WebBrowser 初始化时创建 HGLOBAL 流并调用 IStream
        的 Write/Seek/Read/Stat；旧实现返回 0，后续解引用空流指针崩溃。
        """
        obj = getattr(self, "_fake_stream_obj", 0)
        if obj:
            return obj
        obj = self._scratch_ptr("fake_stream_obj", 0x40)
        vtable = self._scratch_ptr("fake_stream_vtable", 0x400)
        buf = self._alloc(0x10000, 0x04)
        if not obj or not vtable:
            return 0
        nargs_by_slot = {
            0: 3, 1: 1, 2: 1, 3: 4, 4: 4, 5: 4, 6: 2, 7: 4,
            8: 1, 9: 1, 10: 3, 11: 3, 12: 3, 13: 2,
        }
        ptr_size = 8 if self.is64 else 4
        for slot in range(32):
            nargs = nargs_by_slot.get(slot, 1)
            stub = self._stub_for(f"__com_stream_{slot}_{nargs}__")
            self._write_ptr(vtable + slot * ptr_size, stub)
        self._write_ptr(obj, vtable)
        self._fake_stream_obj = obj
        self._fake_stream_vtable = vtable
        self._fake_stream_buf = buf
        self._fake_stream_pos = 0
        self._fake_stream_len = 0
        return obj

    def _vb_resolve_object_arg(self, value: int) -> int:
        """解析 VB 对象参数：传对象值本身（[value] 为 vtable），空/占位指针回退假对象。"""
        value &= 0xFFFFFFFF
        if value >= 0x10000:
            try:
                vtable = self._read_u32(value)
            except Exception:
                vtable = 0
            if vtable >= 0x10000:
                return value
        return self._vb_fake_object()

    def _vb_safe_text(self, addr: int) -> str:
        """把参数安全地当作字符串读取（BSTR 优先，其次可打印 ANSI C 串）。"""
        if not addr or addr < 0x10000:
            return ""
        bstr = self._vb_read_bstr(addr)
        if bstr is not None:
            return bstr
        raw = self._read_chunked(addr, 260)
        if not raw:
            return ""
        cut = raw.find(b"\x00")
        if cut >= 0:
            raw = raw[:cut]
        if not raw or len(raw) > 240:
            return ""
        try:
            s = raw.decode("latin1")
        except Exception:
            return ""
        printable = sum(1 for c in s if 32 <= ord(c) < 127 or c in "\r\n\t")
        if printable != len(s):
            return ""
        if not any(c.isalnum() or c in "\\/.:_-" for c in s):
            return ""
        return s

    def _vb_variant_text(self, ptr: int, depth: int = 0) -> str:
        """从 VARIANT/VARIANT* 中取 BSTR 文本（支持 VT_BSTR 与 VT_BYREF|VT_BSTR）。"""
        if not ptr or ptr < 0x10000 or depth > 2:
            return ""
        raw = self._read(ptr, 16)
        if not raw or len(raw) < 16:
            return ""
        vt = int.from_bytes(raw[:2], "little")
        base = vt & 0x0FFF
        payload = int.from_bytes(raw[8:12], "little")
        if vt & 0x4000:  # VT_BYREF
            if not payload:
                return ""
            if base == 0x0C:
                return self._vb_variant_text(payload, depth + 1)
            if base == 8:
                # payload 可能直接是 BSTR，也可能是 BSTR 变量槽（指向 BSTR 指针）
                for cand in (payload, self._read_u32(payload)):
                    if cand >= 0x10000:
                        txt = self._vb_safe_text(cand)
                        if txt and not any(ord(c) < 32 and c not in "\r\n\t" for c in txt):
                            return txt
            return ""
        if base == 8:
            txt = self._vb_safe_text(payload)
            return txt if txt and not any(ord(c) < 32 and c not in "\r\n\t" for c in txt) else ""
        if base == 0x0C:
            return self._vb_variant_text(payload, depth + 1)
        return ""

    def _vb_arg_text(self, addr: int) -> str:
        """普通 VB 辅助参数：先按 BSTR/C 串读，失败或含控制字符时宽松解析。"""
        s = self._vb_safe_text(addr)
        if s and not any(ord(c) < 32 and c not in "\r\n\t" for c in s):
            return s
        loose = self._vb_loose_text(addr, safe_first=False)
        return loose or s

    def _vb_variant_str_only(self, addr: int, depth: int = 0) -> str:
        """仅在 VARIANT 实际承载字符串时取文本（避免把未初始化/数值 0 当成 "0"）。

        行为参数提取用它区分「真正的字符串参数」与「数值槽/出参 VARIANT 初值」：
        旧实现把 vt=3 的 0 变成字符串 "0"，导致大量 `Kill "0"` / `Shell "0\\0"`
        伪行为，真路径完全丢失。
        """
        if not addr or addr < 0x10000 or depth > 2:
            return ""
        raw = self._read(addr, 16)
        if not raw or len(raw) < 16:
            return ""
        vt = int.from_bytes(raw[:2], "little")
        base = vt & 0x0FFF
        if vt & 0x4000:
            if base == 8:
                payload = int.from_bytes(raw[8:12], "little")
                if not payload:
                    return ""
                for cand in (payload, self._read_u32(payload)):
                    if cand >= 0x10000:
                        txt = self._vb_safe_text(cand)
                        if txt and not any(ord(c) < 32 and c not in "\r\n\t" for c in txt):
                            return txt
                return ""
            if base == 0x0C:
                payload = int.from_bytes(raw[8:12], "little")
                return self._vb_variant_str_only(payload, depth + 1)
            return ""
        if base == 8:
            payload = int.from_bytes(raw[8:12], "little")
            txt = self._vb_safe_text(payload) if payload else ""
            return txt if txt and not any(ord(c) < 32 and c not in "\r\n\t" for c in txt) else ""
        if base == 0x0C:
            payload = int.from_bytes(raw[8:12], "little")
            return self._vb_variant_str_only(payload, depth + 1)
        return ""

    def _vb_loose_text(self, addr: int, *, safe_first: bool = True) -> str:
        """宽松解析 VB 字符串参数：BSTR / VARIANT / 字符串变量槽 / UTF-16 C 串。

        仅用于行为参数提取（文件路径、Shell 命令、注册表值等），过滤控制字符，
        避免把栈上的随机布局误解为文本。
        """
        if not addr or addr < 0x10000:
            return ""
        cands: list[str] = []

        def _push(s: str) -> None:
            if not s or len(s) > 512:
                return
            if any(ord(c) < 32 and c not in "\r\n\t" for c in s):
                return
            if not any(c.isalnum() for c in s):
                return
            if s not in cands:
                cands.append(s)

        if safe_first:
            _push(self._vb_safe_text(addr))
        _push(self._vb_variant_str_only(addr))
        # 字符串变量槽：槽里存的是 BSTR 指针；或指向 VARIANT
        try:
            p = self._read_u32(addr)
        except Exception:
            p = 0
        if p and p >= 0x10000 and p != addr:
            _push(self._vb_safe_text(p))
            _push(self._vb_variant_str_only(p))
            try:
                p2 = self._read_u32(p)
            except Exception:
                p2 = 0
            if p2 and p2 >= 0x10000 and p2 != p:
                _push(self._vb_safe_text(p2))
        # 无长度前缀的 UTF-16LE C 串（VB BSTR 字面量/宽字符缓冲）
        try:
            raw = self._read(addr, 200)
        except Exception:
            raw = b""
        if raw and len(raw) >= 4:
            cut = len(raw) & ~1
            for i in range(0, min(4, cut), 2):
                chunk = raw[i:cut]
                end = None
                for j in range(0, len(chunk) - 1, 2):
                    if chunk[j] == 0 and chunk[j + 1] == 0:
                        end = j
                        break
                if end and end >= 2:
                    try:
                        s = chunk[:end].decode("utf-16-le", "replace")
                    except Exception:
                        continue
                    if sum(1 for c in s if c.isprintable()) == len(s):
                        _push(s)
        if not cands:
            return ""
        # 优先含路径/扩展名/命令特征的长串
        cands.sort(key=lambda s: (
            any(ch in s for ch in "\\/:") or " " in s,
            len(s),
        ), reverse=True)
        return cands[0]

    def _vb_trace_api(self, api: str, args: tuple = (), ret: int = 0) -> None:
        """把 VB 运行时等价行为计入 API 轨迹（供检测评分复用 Win32 行为语义）。"""
        try:
            self._trace.append((api, tuple(args), int(ret or 0)))
        except Exception:
            pass

    def _vb_variant_num(self, ptr: int, depth: int = 0) -> float:
        """读取 VB6 VARIANT 的数值语义（足够覆盖整数/浮点/布尔/字符串/BYREF）。"""
        if not ptr or depth > 2:
            return 0.0
        raw = self._read(ptr, 16)
        if not raw or len(raw) < 16:
            return 0.0
        vt = int.from_bytes(raw[:2], "little")
        payload = raw[8:16]
        if vt & 0x4000:  # VT_BYREF
            base = vt & 0x0FFF
            ref = int.from_bytes(payload[:4], "little")
            if not ref:
                return 0.0
            if base == 0x0C:
                return self._vb_variant_num(ref, depth + 1)
            rraw = self._read(ref, 16)
            if not rraw:
                return 0.0
            if base == 5:
                return struct.unpack("<d", rraw[:8])[0] if len(rraw) >= 8 else 0.0
            if base == 4:
                return struct.unpack("<f", rraw[:4])[0] if len(rraw) >= 4 else 0.0
            if base in (2, 11):
                return float(struct.unpack("<h", rraw[:2])[0]) if len(rraw) >= 2 else 0.0
            if base in (3, 10, 22, 23):
                return float(struct.unpack("<i", rraw[:4])[0]) if len(rraw) >= 4 else 0.0
            if base == 8:
                bp = int.from_bytes(rraw[:4], "little")
                txt = self._vb_read_bstr(bp) or ""
                try:
                    return float(txt.strip())
                except Exception:
                    return 0.0
            return 0.0
        base = vt & 0x0FFF
        if base == 0 or base == 1:  # Empty / Null
            return 0.0
        if base == 2:  # VT_I2
            return float(struct.unpack("<h", payload[:2])[0])
        if base in (3, 10, 22, 23):  # VT_I4 / VT_ERROR / VT_INT / VT_UINT
            return float(struct.unpack("<i", payload[:4])[0])
        if base == 4:
            return float(struct.unpack("<f", payload[:4])[0])
        if base in (5, 7):  # VT_R8 / VT_DATE
            return float(struct.unpack("<d", payload)[0])
        if base == 6:  # VT_CY
            return struct.unpack("<q", payload)[0] / 10000.0
        if base == 8:  # VT_BSTR
            bp = int.from_bytes(payload[:4], "little")
            txt = self._vb_read_bstr(bp) or ""
            try:
                return float(txt.strip())
            except Exception:
                return 0.0
        if base == 11:  # VT_BOOL
            return -1.0 if struct.unpack("<h", payload[:2])[0] != 0 else 0.0
        if base == 16:  # VT_I1
            return float(struct.unpack("<b", payload[:1])[0])
        if base == 17:  # VT_UI1
            return float(payload[0])
        if base == 18:
            return float(struct.unpack("<H", payload[:2])[0])
        if base == 19:
            return float(struct.unpack("<I", payload[:4])[0])
        if base == 20:
            return float(struct.unpack("<q", payload)[0])
        if base == 21:
            return float(struct.unpack("<Q", payload)[0])
        return 0.0

    def _vb_variant_write_r8(self, ptr: int, value: float) -> None:
        if ptr >= 0x10000:
            try:
                self._write(ptr, struct.pack("<H6x", 5) + struct.pack("<d", float(value)))
            except Exception:
                pass

    def _vb_now_datetime(self) -> _datetime.datetime:
        """固定可复现的当前时间，避免扫描结果随系统时钟抖动。"""
        return _datetime.datetime(2027, 1, 1, 12, 0, 0)

    def _vb_variant_write_date(self, ptr: int, dt: _datetime.datetime | None = None) -> None:
        """写入 VT_DATE（OLE Automation 日期：1899-12-30 起天数）VARIANT。"""
        if ptr < 0x10000:
            return
        dt = dt or self._vb_now_datetime()
        try:
            days = (dt - _datetime.datetime(1899, 12, 30)).total_seconds() / 86400.0
            self._write(ptr, struct.pack("<H6x", 7) + struct.pack("<d", days))
        except Exception:
            pass

    def _vb_variant_datetime(self, ptr: int) -> _datetime.datetime:
        """从 VARIANT 读取 OLE 日期；非法/空值回退到固定当前时间。"""
        num = self._vb_variant_num(ptr)
        if 1.0 <= num <= 2958465.0:
            try:
                return _datetime.datetime(1899, 12, 30) + _datetime.timedelta(days=num)
            except Exception:
                pass
        return self._vb_now_datetime()

    def _vb_variant_write_bstr(self, ptr: int, text: str) -> int:
        """把字符串写成 VT_BSTR VARIANT（vt=8 + BSTR 指针），供 P-Code 出参槽读取。"""
        if ptr < 0x10000:
            return 0
        try:
            bptr = self._vb_bstr(text or "")
            self._write(ptr, struct.pack("<H6xI4x", 8, bptr & 0xFFFFFFFF))
            return bptr
        except Exception:
            return 0

    def _vb_variant_write_bool(self, ptr: int, flag: bool) -> None:
        """写标准 VARIANT_BOOL（vt=0xB，值 -1/0），供 __vbaVarCmpEq/逻辑比较使用。"""
        if ptr >= 0x10000:
            try:
                self._write(ptr, struct.pack("<H6xH6x", 11, 0xFFFF if flag else 0))
            except Exception:
                pass

    def _vb_variant_truthy(self, ptr: int, depth: int = 0) -> bool:
        """按 __vbaBoolVarNull 的真实语义判断 VARIANT 真值（非零为 True）。"""
        if not ptr or depth > 2:
            return False
        raw = self._read(ptr, 16)
        if not raw or len(raw) < 16:
            return False
        vt = int.from_bytes(raw[:2], "little")
        base = vt & 0x0FFF
        if vt & 0x4000:  # VT_BYREF
            ref = int.from_bytes(raw[8:12], "little")
            if not ref:
                return False
            if base == 0x0C:
                return self._vb_variant_truthy(ref, depth + 1)
            self._vb_variant_num(ptr, depth)
            return self._vb_variant_num(ptr) != 0.0
        if base == 8:  # VT_BSTR
            bp = int.from_bytes(raw[8:12], "little")
            txt = (self._vb_read_bstr(bp) or "").strip().lower()
            if txt in ("true", "-1"):
                return True
            if txt in ("false", "0", ""):
                return False
            try:
                return float(txt) != 0.0
            except Exception:
                return bool(txt)
        if base in (0, 1):  # Empty / Null 按 False 处理
            return False
        try:
            return self._vb_variant_num(ptr, depth) != 0.0
        except Exception:
            return False

    def _vb_variant_text(self, ptr: int) -> str:
        """读取 VARIANT 的字符串语义（VT_BSTR 直接取 BSTR，其余数值转文本）。"""
        if not ptr:
            return ""
        raw = self._read(ptr, 16)
        if not raw or len(raw) < 16:
            return self._vb_safe_text(ptr)
        vt = int.from_bytes(raw[:2], "little")
        base = vt & 0x0FFF
        if vt & 0x4000 and base == 8:
            bp = int.from_bytes(raw[8:12], "little")
            return self._vb_read_bstr(bp) or ""
        if base == 8:
            bp = int.from_bytes(raw[8:12], "little")
            return self._vb_read_bstr(bp) or ""
        if base in (0, 1):
            return ""
        if base == 11:
            val = struct.unpack("<h", raw[8:10])[0]
            return "True" if val else "False"
        try:
            v = self._vb_variant_num(ptr)
            if v == int(v) and abs(v) < 1e15:
                return str(int(v))
            return repr(v)
        except Exception:
            return ""

    def _vb_variant_copy(self, dst: int, src: int) -> None:
        if dst < 0x10000 or src < 0x10000:
            return
        try:
            raw = self._read(src, 16)
            if not raw or len(raw) < 16:
                return
            vt = int.from_bytes(raw[:2], "little")
            if (vt & 0x4FFF) == 0x400C:  # VT_BYREF|VT_VARIANT
                ref = int.from_bytes(raw[8:12], "little")
                if ref >= 0x10000:
                    inner = self._read(ref, 16)
                    if inner and len(inner) >= 16:
                        raw = inner
            self._write(dst, raw)
        except Exception:
            pass

    def _vb_fpu_push(self, value: float) -> None:
        """在返回地址前插入一小段 ``fld qword [scratch]; jmp retaddr`` 设置 ST0。"""
        uc = self._uc
        if uc is None:
            return
        try:
            page = getattr(self, "_vb_x87_scratch", 0)
            if not page:
                page = self._scratch_ptr("vb_x87", 0x40)
                self._vb_x87_scratch = page
                if page:
                    # 固定跳板：fld qword [page+0x20]; jmp dword [page+0x30]
                    # 只改数据槽，不改代码字节，避免 Unicorn TB 缓存住旧跳转目标。
                    tmp0 = page + 0x20
                    tgt0 = page + 0x30
                    code = b"\xDD\x05" + struct.pack("<I", tmp0) + b"\xFF\x25" + struct.pack("<I", tgt0)
                    uc.mem_write(page, code)
            if not page:
                return
            uc.mem_write(page + 0x20, struct.pack("<d", float(value)))
            target = int(uc.reg_read(UC_X86_REG_EIP))
            uc.mem_write(page + 0x30, struct.pack("<I", target & 0xFFFFFFFF))
            uc.reg_write(UC_X86_REG_EIP, page)
        except Exception:
            pass

    def _handle_vb_runtime_helper(self, name: str) -> None:
        """VB6 原生代码调用的 MSVBVM60 内部辅助：模拟最小语义，避免空指针崩溃。

        对文件/进程/注册表等 RTC 运行时函数，把等价行为写入事件与 API 轨迹，
        使检测评分能看到与 Win32 API 相同的行为证据；字符串/数学辅助不写轨迹。
        """
        uc = self._uc
        assert uc is not None
        short = _normalize_vb_name(name)
        hc = self._vb_helper_calls
        hc[short] = hc.get(short, 0) + 1
        helper_total = getattr(self, "_vb_helper_total", 0) + 1
        self._vb_helper_total = helper_total
        # 原生 VB6 事件过程可以在一秒内调用数万次运行时辅助（__vbaVarMove/
        # __vbaStrMove 等）；旧实现在这里创建 LazySeq/lambda/反汇编估算清理，
        # 单次 ~80µs，吞吐被拖到 1.5s 内只够处理 ~1.6 万次辅助。最常用的
        # 零栈参 __fastcall 辅助走寄存器直通快路径，并周期性检查真实 CPU
        # 时间预算，避免大量辅助调用时超时漂移。
        if (helper_total & 127) == 0 and self._time_budget_exhausted():
            self._stop_requested = True
            self._stop_reason = "max_seconds"
            try:
                uc.emu_stop()
            except UcError:
                pass
            return
        if not self.is64 and short in (
            "__vbaVarMove", "__vbaStrMove", "__vbaStrCopy", "__vbaStrVarMove",
            "__vbaStrErrVarCopy", "__vbaVarVargNofree",
        ):
            try:
                sp_fast = self._sp()
                retaddr_fast = self._read_ptr(sp_fast)
                reg_dest = int(self._fast_reg_read(UC_X86_REG_ECX)) & 0xFFFFFFFF
                reg_src = int(self._fast_reg_read(UC_X86_REG_EDX)) & 0xFFFFFFFF
                ret_fast = 0
                if short == "__vbaStrMove":
                    if reg_dest >= 0x10000:
                        uc.mem_write(reg_dest, struct.pack("<I", reg_src & 0xFFFFFFFF))
                    ret_fast = reg_src
                elif short in ("__vbaStrCopy", "__vbaStrVarMove", "__vbaStrErrVarCopy"):
                    if reg_dest >= 0x10000:
                        uc.mem_write(reg_dest, struct.pack("<I", reg_src & 0xFFFFFFFF))
                    ret_fast = reg_src
                else:  # VARIANT copy
                    if reg_dest >= 0x10000 and reg_src >= 0x10000:
                        raw_fast = bytes(uc.mem_read(reg_src, 16))
                        uc.mem_write(reg_dest, raw_fast)
                    ret_fast = reg_dest if short == "__vbaVarVargNofree" else 0
            except Exception:
                ret_fast = 0
            self._write_return(ret_fast)
            self._simulate_ret(0, sp=sp_fast, retaddr=retaddr_fast)
            return
        if not self.is64 and short in (
            "__vbaFreeStr", "__vbaFreeVar", "__vbaFreeObj",
            "__vbaFreeStrList", "__vbaFreeVarList", "__vbaFreeObjList",
            "__vbaSetSystemError",
        ):
            try:
                sp_fast = self._sp()
                retaddr_fast = self._read_ptr(sp_fast)
                cleanup_fast = 4 * int(_VB_HELPER_STACK_ARGS.get(short, 0))
                self._write_return(0)
                self._simulate_ret(cleanup_fast, sp=sp_fast, retaddr=retaddr_fast)
            except Exception:
                pass
            return
        sp = self._sp()
        retaddr = self._read_ptr(sp)
        # 已知参数个数的 VB 运行时辅助直接按表清理：大型 VB6 样本里一条指令级
        # 事件过程可能调用上千个不同调用点的 __vba*/rtc* 辅助，逐调用点反汇编
        # 估算栈清理会吃掉绝大部分 CPU 预算（且结果马上被下表覆盖）。
        if not self.is64 and short in _VB_HELPER_STACK_ARGS:
            cleanup = 4 * int(_VB_HELPER_STACK_ARGS[short])
        else:
            cleanup = 0 if self.is64 else self._estimate_cleanup(retaddr)
        args = _LazySeq(lambda: [self._read_u32(sp + 4 * (i + 1)) for i in range(4)])
        texts = _LazySeq(lambda: [self._vb_arg_text(a) for a in args])
        non_empty = _LazySeq(lambda: [t for t in texts if t])
        chkstk_bytes = 0
        fpu_push: float | None = None

        if short == "__vbaUnknown":
            # 导入表被抹除/预绑定的 VB6 样本无法还原槽位符号名；若首参形态是
            # DllFunctionCall 的 {DLL名指针, 函数名指针} 描述符，就按 Declare 还原 API。
            ptr = int(args[0] or 0) if args else 0
            if ptr >= 0x10000:
                try:
                    dll_name = self._read_cstr(self._read_u32(ptr), 64)
                    func_name = self._read_cstr(self._read_u32(ptr + 4), 64)
                except Exception:
                    dll_name = func_name = ""
                if (
                    func_name
                    and 0 < len(func_name) <= 64
                    and all(32 <= ord(c) < 127 for c in func_name)
                    and 0 < len(dll_name) <= 64
                    and all(32 <= ord(c) < 127 for c in dll_name)
                    and ("." in dll_name or "dll" in dll_name.lower())
                ):
                    api_stub = self._stub_for(func_name)
                    self._event(
                        "resolve", "DllFunctionCall", f"{dll_name}!{func_name}",
                        api_name=func_name, module=dll_name,
                    )
                    self._write_return(api_stub)
                    self._simulate_ret(0 if self.is64 else 4)
                    return
            # 未还原符号的 VB 运行时辅助：返回 0 让真实调用点按原语义继续/暴露错误。
            # 不能返回可解引用的假对象：调用方会进入无 API 的伪事件循环直到时间预算耗尽，
            # 既拿不到行为证据又白耗 1.5s（误伤扫描吞吐）。
            self._write_return(0)
            self._simulate_ret(cleanup)
            return

        if short == "__vbaChkstk":
            # 真实语义：按 EAX 指定的字节数继续下探 ESP（探测栈溢出并分配栈帧）。
            chkstk_bytes = int(uc.reg_read(UC_X86_REG_EAX)) & 0x001FFFFC
            cleanup = 0
            ret = 0
        elif short == "__vbaExceptHandler":
            # SEH 处理器桩：返回 1（ExceptionContinueSearch），让 SEH 链继续查找真实处理器。
            cleanup = 0
            ret = 1
        elif short == "ThunRTMain":
            ret = 0
        elif short in ("rtcBstrFromAnsi", "__vbaStrFromAnsi",
                       "__vbaStrToUni", "__vbaStrToAnsi", "__vbaRecAnsiToUni",
                       "__vbaRecUniToAnsi"):
            # 两参数转换辅助是 (dst/temp, src)：src 在 args[1]；单参数才用 args[0]。
            # 以前一律读 args[0] 会把目标槽地址当字符串，Declare 的所有字符串参数变空。
            # 注意 rtcVarBstrFromAnsi 是 VB6 的 Chr$/ChrW$（整数码点→单字符 BSTR），
            # 不是 ANSI 字符串指针转换，必须留给下方单字符分支处理，否则
            # `Chr(116)&Chr(101)...` 拼出的字符串全部变成空串，依赖 Environ 路径的
            # 恶意 VB6 程序会退化成只删 "0\..." 等伪路径。
            if short in ("__vbaStrToUni", "__vbaStrToAnsi", "__vbaRecAnsiToUni", "__vbaRecUniToAnsi"):
                src = int(args[1]) if len(args) > 1 and args[1] else int(args[0] or 0)
            else:
                src = int(args[0] or 0)
            text = self._vb_safe_text(src) if src else ""
            if not text and short in ("__vbaStrToUni", "__vbaStrToAnsi"):
                try:
                    for reg in (UC_X86_REG_ECX, UC_X86_REG_EDX):
                        text = self._vb_safe_text(int(uc.reg_read(reg)) & 0xFFFFFFFF)
                        if text:
                            break
                except Exception:
                    pass
            if short in ("__vbaStrToAnsi", "__vbaRecUniToAnsi"):
                raw = text.encode("gbk", "replace")[:240]
                buf = self._alloc(len(raw) + 2)
                if buf:
                    self._write(buf, raw + b"\x00")
                ret = buf
            else:
                ret = self._vb_bstr(text)
        elif short in ("__vbaStrCat", "__vbaVarCat"):
            parts = [self._vb_safe_text(int(a or 0)) for a in (args[0], args[1], args[2] if len(args) > 2 else 0)]
            if not any(parts):
                try:
                    for reg in (UC_X86_REG_ECX, UC_X86_REG_EDX):
                        parts.append(self._vb_safe_text(int(uc.reg_read(reg)) & 0xFFFFFFFF))
                except Exception:
                    pass
            ret = self._vb_bstr("".join(t for t in parts if t))
        elif short == "__vbaVarVargNofree":
            # __fastcall: ECX = 目标 VARIANT*，EDX = 源 VARIANT*；复制并返回目标指针
            try:
                reg_dest = self._uc.reg_read(UC_X86_REG_ECX)
                reg_src = self._uc.reg_read(UC_X86_REG_EDX)
            except Exception:
                reg_dest = reg_src = 0
            self._vb_variant_copy(reg_dest, reg_src)
            ret = reg_dest
        elif short == "__vbaVarCmpEq":
            # 真实语义：写 VARIANT_BOOL（vt=0xB，-1/0）到 dst，返回 dst 指针；
            # 旧实现写 VT_R8 并覆盖 16 字节，导致后续 BoolVarNull/VarOr 判值错误。
            dst = int(args[0]) if len(args) > 0 else 0
            left = int(args[1]) if len(args) > 1 else 0
            right = int(args[2]) if len(args) > 2 else 0
            lv = self._vb_variant_num(left)
            rv = self._vb_variant_num(right)
            self._vb_variant_write_bool(dst, abs(lv - rv) < 1e-9)
            ret = dst
        elif short in ("__vbaVarMul", "__vbaVarAdd", "__vbaVarSub", "__vbaVarDiv",
                       "__vbaVarIdiv", "__vbaVarMod", "__vbaVarPow", "__vbaVarOr",
                       "__vbaVarAnd", "__vbaVarXor"):
            dst = int(args[0]) if len(args) > 0 else 0
            left = int(args[1]) if len(args) > 1 else 0
            right = int(args[2]) if len(args) > 2 else 0
            lv = self._vb_variant_num(left)
            rv = self._vb_variant_num(right)
            try:
                if short == "__vbaVarMul":
                    outv = lv * rv
                elif short == "__vbaVarAdd":
                    outv = lv + rv
                elif short == "__vbaVarSub":
                    outv = lv - rv
                elif short == "__vbaVarDiv":
                    outv = lv / rv if rv else 0.0
                elif short == "__vbaVarIdiv":
                    outv = float(int(lv) // int(rv)) if int(rv) else 0.0
                elif short == "__vbaVarMod":
                    outv = float(int(lv) % int(rv)) if int(rv) else 0.0
                elif short == "__vbaVarPow":
                    outv = lv ** rv if lv >= 0 or float(rv).is_integer() else 0.0
                elif short == "__vbaVarOr":
                    outv = -1.0 if (int(lv) or int(rv)) else 0.0
                elif short == "__vbaVarAnd":
                    outv = -1.0 if (int(lv) and int(rv)) else 0.0
                else:
                    outv = -1.0 if (bool(int(lv)) != bool(int(rv))) else 0.0
            except Exception:
                outv = 0.0
            if not math.isfinite(outv):
                outv = 0.0
            self._vb_variant_write_r8(dst, outv)
            ret = dst
        elif short in ("__vbaBoolVarNull", "__vbaBoolVar"):
            # stdcall 1 栈参数：读取 VARIANT，返回 -1(True)/0(False) 到 AX/EAX。
            ret = 0xFFFFFFFF if self._vb_variant_truthy(int(args[0] or 0)) else 0
        elif short == "__vbaStrVarVal":
            # stdcall 2 栈参数：(BSTR* dst_slot, VARIANT* src)；返回 BSTR 到 EAX，
            # 真实实现会把 dst_slot 清零（所有权转移），供后续 rtcAnsiValueBstr 等使用。
            dst_slot = int(args[0] or 0)
            var_ptr = int(args[1] if len(args) > 1 else 0)
            text = self._vb_variant_text(var_ptr)
            bstr = self._vb_bstr(text) if text else self._vb_empty_bstr()
            if dst_slot >= 0x10000:
                try:
                    self._write_ptr(dst_slot, 0)
                except Exception:
                    pass
            ret = bstr
        elif short == "__vbaVarFix":
            dst = int(args[0]) if len(args) > 0 else 0
            src = int(args[1]) if len(args) > 1 else 0
            val = self._vb_variant_num(src)
            try:
                outv = float(math.trunc(val))
            except Exception:
                outv = 0.0
            self._vb_variant_write_r8(dst, outv)
            ret = dst
        elif short == "__vbaR8Var":
            src = int(args[0]) if len(args) > 0 else 0
            fpu_push = self._vb_variant_num(src)
            ret = 0
        elif short == "rtcR8ValFromBstr":
            txt = self._vb_safe_text(int(args[0]) if len(args) > 0 else 0)
            try:
                fpu_push = float(txt.strip())
            except Exception:
                fpu_push = 0.0
            ret = 0
        elif short == "__vbaVarForInit":
            # stdcall 6 栈参数：前 3 个是运行时写入的 [counter, end, step] 工作 VARIANT，
            # 后 3 个是调用点传入的 [start, end, step] VARIANT。真实 VB6 会复制边界并
            # 在 ForNext 中按 step 递增比较；旧实现恒定返回 1/0 会让循环只跑一次，
            # 把解密/释放载荷循环截断（大量 btu/Saturn 样本因此 0 API 结束）。
            if True:
                raw_args = [int(self._read_u32(sp + 4 * (i + 1)) or 0) for i in range(6)]
                w_counter, w_end, w_step = raw_args[0], raw_args[1], raw_args[2]
                startv = self._vb_variant_num(raw_args[3])
                endv = self._vb_variant_num(raw_args[4])
                stepv = self._vb_variant_num(raw_args[5])
                if stepv == 0.0:
                    stepv = 1.0
                self._vb_variant_write_r8(w_counter, startv)
                self._vb_variant_write_r8(w_end, endv)
                self._vb_variant_write_r8(w_step, stepv)
                ret = 1 if ((stepv > 0 and startv <= endv) or (stepv < 0 and startv >= endv)) else 0
        elif short == "__vbaVarForNext":
            # stdcall 3 栈参数：[counter, end, step]；递增后仍在边界内返回 1。
            if len(args) >= 3:
                w_counter, w_end, w_step = int(args[0] or 0), int(args[1] or 0), int(args[2] or 0)
                cur = self._vb_variant_num(w_counter)
                endv = self._vb_variant_num(w_end)
                stepv = self._vb_variant_num(w_step)
                if stepv == 0.0:
                    stepv = 1.0
                cur += stepv
                self._vb_variant_write_r8(w_counter, cur)
                ret = 1 if ((stepv > 0 and cur <= endv) or (stepv < 0 and cur >= endv)) else 0
            else:
                ret = 0
        elif short == "__vbaStrMove":
            # __fastcall: ECX = BSTR* pDest，EDX = BSTR src（不占栈参数）
            try:
                reg_dest = self._uc.reg_read(UC_X86_REG_ECX)
                reg_src = self._uc.reg_read(UC_X86_REG_EDX)
            except Exception:
                reg_dest = reg_src = 0
            if reg_dest >= 0x10000:
                self._write_ptr(reg_dest, reg_src)
            ret = reg_src
        elif short in ("__vbaStrCopy", "__vbaStrVarMove", "__vbaStrErrVarCopy"):
            # __fastcall: ECX = BSTR* pDest, EDX = BSTR src；少数调用从栈传。
            try:
                reg_dest = int(uc.reg_read(UC_X86_REG_ECX)) & 0xFFFFFFFF
                reg_src = int(uc.reg_read(UC_X86_REG_EDX)) & 0xFFFFFFFF
            except Exception:
                reg_dest = reg_src = 0
            dest = reg_dest if reg_dest >= 0x10000 else int(args[0] or 0)
            src_ptr = reg_src if reg_src else int(args[1] if len(args) > 1 else 0)
            src = self._vb_safe_text(src_ptr)
            new_bstr = self._vb_bstr(src)
            if dest >= 0x10000:
                self._write_ptr(dest, new_bstr)
            ret = new_bstr
        elif short == "__vbaVarMove":
            # __fastcall: ECX = VARIANT* dst，EDX = VARIANT* src
            try:
                reg_dest = self._uc.reg_read(UC_X86_REG_ECX)
                reg_src = self._uc.reg_read(UC_X86_REG_EDX)
            except Exception:
                reg_dest = reg_src = 0
            if reg_dest >= 0x10000 and reg_src >= 0x10000:
                raw = self._read(reg_src, 16)
                if raw:
                    self._write(reg_dest, raw)
            ret = 0
        elif short == "__vbaObjSet" or short == "__vbaObjSetAddref":
            obj = self._vb_resolve_object_arg(args[1] if len(args) > 1 else 0)
            if args[0]:
                self._write_ptr(args[0], obj)
            ret = obj
        elif short in ("__vbaNew2", "__vbaNew"):
            ret = self._vb_fake_object()
            # 调用形态：push ppObj; push classDescriptor; call __vbaNew2
            # 对象指针写入 args[1] 指向的全局/局部槽，类描述符不覆盖。
            target = args[1] if len(args) > 1 and args[1] >= 0x10000 else 0
            if not target and args[0] >= 0x10000:
                target = args[0]
            if target:
                self._write_ptr(target, ret)
        elif short in ("__vbaFileOpen", "__vbaFileOpenW"):
            cands = []
            addrs = list(args) + [self._read_u32(sp + 4 * (i + 1)) for i in range(4)]
            try:
                addrs += [int(uc.reg_read(UC_X86_REG_ECX)) & 0xFFFFFFFF,
                          int(uc.reg_read(UC_X86_REG_EDX)) & 0xFFFFFFFF]
            except Exception:
                pass
            for a in addrs:
                s = self._vb_loose_text(int(a or 0))
                if s and s not in cands:
                    cands.append(s)
            cands = [c for c in cands if not c.lower() in ("handle", "open")]
            path = max(cands, key=lambda s: (
                any(ch in s for ch in "\\/.:") or " " in s, len(s))) if cands else ""
            self._vb_cur_file = path
            self._event("file", short, path or "open", action="write", path=path)
            self._vb_trace_api("CreateFileA", (path,), 0x100)
            ret = 0
        elif short in ("__vbaPrintFile", "__vbaWriteFile", "__vbaPutStr", "__vbaPutLine"):
            line = ""
            for a in list(args) + [self._read_u32(sp + 4 * (i + 1)) for i in range(5)]:
                t = self._vb_loose_text(int(a or 0))
                if t and len(t) > len(line):
                    line = t
            path = getattr(self, "_vb_cur_file", "") or ""
            if line:
                self._event("file", short, line, action="write", path=path, content=line)
                self._record_strings(short, line, action="file_write")
            ret = 0
        elif short in ("__vbaFileClose", "__vbaFileReset"):
            self._vb_cur_file = ""
            ret = 0
        elif short == "__vbaLenBstr":
            ret = len(self._vb_safe_text(args[0]))
        elif short in ("__vbaStrCmp", "__vbaStrComp"):
            a = self._vb_safe_text(args[0])
            b = self._vb_safe_text(args[1])
            ret = -1 if a < b else (1 if a > b else 0)
        elif short in ("__vbaFreeStr", "__vbaFreeStrList", "__vbaFreeObj",
                       "__vbaFreeObjList", "__vbaFreeVar", "__vbaFreeVarList",
                       "__vbaOnError", "__vbaSetSystemError", "__vbaSetObjectError",
                       "__vbaGenerateBoundsError", "__vbaHresultCheckObj",
                       "__vbaI4ErrVar", "__vbaBoolErrVar"):
            ret = 0
        elif short in ("rtcLeftCharBstr", "rtcLeftCharVar", "rtcRightCharBstr",
                       "rtcRightCharVar", "rtcMidCharBstr", "rtcMidCharVar"):
            text = non_empty[0] if non_empty else ""
            if not text:
                for cand in args[:6]:
                    try:
                        if int(cand or 0) >= 0x10000:
                            text = self._vb_arg_text(int(cand))
                            if text:
                                break
                    except Exception:
                        continue
            if not text:
                text = ""
            # 旧实现把候选数字与 args[0..3] 全排除，nums 恒为空导致 Left/Mid/Right
            # 截取永远失效（整串原样返回，字符串解析/拼接错乱）。这里按 P-Code
            # 实参形态提取小整数：BSTR 版形如 (count[, start], str_ptr)，
            # Variant 版包含局部 VARIANT* 地址（>=0x10000），只保留计数/起点。
            nums: list[int] = []
            for a in args[:6]:
                try:
                    v = int(a or 0)
                except Exception:
                    continue
                if v >= 0x80000000 and v <= 0xFFFFFFFF:
                    v -= 0x100000000
                if -1 <= v <= 65535 and not (v >= 0x10000):
                    nums.append(v)
            if "Mid" in short:
                length = 0
                start = 1
                if len(nums) >= 2:
                    length, start = nums[0], nums[1]
                elif len(nums) == 1:
                    start = nums[0]
                if length == 0xFFFF or length > len(text) + 1:
                    length = len(text)
                if length < 0:
                    length = len(text)
                start = max(1, start)
                if length <= 0 and nums:
                    length = max(0, len(text) - start + 1)
                text = text[start - 1:start - 1 + max(0, length)]
            else:
                count = nums[0] if nums else len(text)
                if count < 0 or count > len(text):
                    count = len(text)
                if "Right" in short:
                    text = text[-count:] if count else ""
                else:
                    text = text[:count]
            ret = self._vb_bstr(text)
        elif short in ("rtcLowerCaseBstr", "rtcLowerCaseVar"):
            ret = self._vb_bstr((non_empty[0] if non_empty else "").lower())
        elif short in ("rtcUpperCaseBstr", "rtcUpperCaseVar"):
            ret = self._vb_bstr((non_empty[0] if non_empty else "").upper())
        elif short in ("rtcTrimBstr", "rtcTrimVar", "rtcLeftTrimVar",
                       "rtcRightTrimBstr", "rtcRightTrimVar"):
            text = non_empty[0] if non_empty else ""
            ret = self._vb_bstr(text.strip())
        elif short == "rtcSpaceBstr" or short == "rtcSpaceVar":
            n = args[0] if args[0] and args[0] < 256 else 0
            ret = self._vb_bstr(" " * n)
        elif short == "rtcStringBstr" or short == "rtcStringVar":
            n = args[0] if args[0] and args[0] < 256 else 0
            ch = chr(args[1] & 0xFF) if len(args) > 1 and 0 < (args[1] & 0xFF) < 128 else " "
            ret = self._vb_bstr(ch * n)
        elif short == "rtcStrConvVar2":
            # StrConv(expr, conversion[, ...])：P-Code 形态常见为
            # (dst_unused=0, conversion, src_variant*, out_variant*)，结果通过最后一个
            # VARIANT* 出参回传；旧实现只看 non_empty[0] 且不写出参，导致路径/脚本字符串
            # 全部丢失。这里按候选地址取真正的字符串，并把结果写回出参 VARIANT。
            src_text = ""
            for cand in (
                args[2] if len(args) > 2 else 0,
                args[0] if args else 0,
                args[1] if len(args) > 1 else 0,
            ):
                if cand:
                    src_text = self._vb_arg_text(int(cand or 0))
                    if src_text:
                        break
            if not src_text:
                src_text = non_empty[0] if non_empty else ""
            conv = 0
            try:
                if len(args) > 1:
                    conv = int(args[1] or 0) & 0xFFFF
            except Exception:
                conv = 0
            conv_code = conv & 0xFF
            if conv_code == 1:
                text = src_text.upper()
            elif conv_code == 2:
                text = src_text.lower()
            else:
                text = src_text
            bptr = self._vb_bstr(text)
            if not (conv & 0x200):  # vbUnicode/vbFromUnicode 只改编码，不写 in-place 数组
                out_ptr = 0
                if len(args) >= 4 and int(args[3] or 0) >= 0x10000:
                    out_ptr = int(args[3] or 0)
                if out_ptr:
                    self._vb_variant_write_bstr(out_ptr, text)
            ret = bptr
        elif short in ("rtcStrFromVar", "rtcVarStrFromVar",
                       "rtcBstrFromFormatVar", "rtcHexBstrFromVar", "rtcHexVarFromVar",
                       "rtcByteValueBstr", "rtcCharValueBstr", "rtcAnsiValueBstr"):
            text = non_empty[0] if non_empty else ""
            if short == "rtcHexBstrFromVar" or short == "rtcHexVarFromVar":
                try:
                    text = format(int(float(text)), "X")
                except Exception:
                    text = "0"
            ret = self._vb_bstr(text)
        elif short == "rtcVarBstrFromAnsi":
            # VB6 Chr(charcode)：返回单字符 BSTR；常量在 p-code 中以整数压栈。
            raw_code = args[0] if args else 0
            code = int(raw_code or 0)
            if code >= 0x10000:
                txt = self._vb_arg_text(code)
                code = ord(txt[0]) if txt else 0
            try:
                ret = self._vb_bstr(chr(int(code) & 0xFFFF))
            except Exception:
                ret = self._vb_empty_bstr()
        elif short in ("rtcEnvironVar", "rtcEnvironBstr"):
            # P-Code 调用时参数可能是 VARIANT*/字符串变量槽地址，不只是裸 BSTR 指针；
            # 必须通过 _vb_arg_text（含 VARIANT/UTF-16 回退）读取，否则 Environ("temp")
            # 永远得到空串，后续 StrConv/Split 链把路径全部退化成 "0"。
            env_arg = args[0] if args else 0
            if short == "rtcEnvironVar" and len(args) > 1 and not texts[0] and texts[1]:
                env_arg = args[1]
            env_name = (self._vb_arg_text(env_arg) if env_arg else "").upper()
            self._vb_trace_api("GetEnvironmentVariableA", (env_name,), 0)
            defaults = {
                "SYSTEMROOT": r"C:\Windows", "WINDIR": r"C:\Windows",
                "TEMP": r"C:\Users\Public\Temp", "TMP": r"C:\Users\Public\Temp",
                "USERPROFILE": r"C:\Users\User", "APPDATA": r"C:\Users\User\AppData\Roaming",
                "PROGRAMFILES": r"C:\Program Files", "PROGRAMFILES(X86)": r"C:\Program Files (x86)",
                "COMPUTERNAME": "DESKTOP-DREAMAV", "USERNAME": "User",
                "PATH": r"C:\Windows\System32",
            }
            ret = self._vb_bstr(defaults.get(env_name, ""))
        elif short == "rtcCommandBstr" or short == "rtcCommandVar":
            ret = self._vb_bstr("")
        elif short == "rtcCurrentDir":
            ret = self._vb_bstr(r"C:\dreamav")
        elif short == "rtcDir":
            path = non_empty[0] if non_empty else ""
            self._event("file", "rtcDir", path, action="enumerate", path=path)
            self._vb_trace_api("FindFirstFileA", (path,), 0xFFFFFFFF)
            ret = self._vb_empty_bstr()
        elif short in ("rtcFileCopy", "rtcFileLocation"):
            src = texts[0] if texts else ""
            dst = texts[1] if len(texts) > 1 else ""
            self._event("file", "rtcFileCopy", f"{src} -> {dst}", action="copy", src=src, dst=dst)
            self._vb_trace_api("CopyFileA", (src, dst), 1)
            ret = 0
        elif short == "rtcKillFiles":
            path = non_empty[0] if non_empty else ""
            self._event("file", "rtcKillFiles", path, action="delete", path=path)
            self._vb_trace_api("DeleteFileA", (path,), 1)
            ret = 0
        elif short == "rtcSetFileAttr":
            # RTC 可能按 (attr, path) 或 (path, attr) 传参；按文本/数值形态识别。
            t0 = texts[0] if texts else ""
            t1 = texts[1] if len(texts) > 1 else ""
            if len(t1) >= len(t0):
                path = t1
                raw_attr = args[0] if args else 0
            else:
                path = t0
                raw_attr = args[1] if len(args) > 1 else 0
            attrs = raw_attr
            if raw_attr >= 0x10000:
                try:
                    attrs = int(self._vb_variant_num(raw_attr))
                except Exception:
                    attrs = 0
            self._event("file", "rtcSetFileAttr", path, action="attributes", path=path, attrs=attrs)
            self._vb_trace_api("SetFileAttributesA", (path, attrs), 1)
            ret = 0
        elif short == "rtcGetFileAttr":
            path = non_empty[0] if non_empty else ""
            self._event("file", "rtcGetFileAttr", path, action="stat", path=path)
            self._vb_trace_api("GetFileAttributesA", (path,), 0x20)
            ret = 0x20
        elif short in ("rtcFileLen", "rtcFileLength", "rtcFileDateTime"):
            path = non_empty[0] if non_empty else ""
            self._event("file", "rtcFileLen", path, action="stat", path=path)
            self._vb_trace_api("GetFileSize", (path,), 1024)
            ret = 1024
        elif short in ("rtcMakeDir", "rtcRemoveDir", "rtcChangeDir", "rtcChangeDrive"):
            path = non_empty[0] if non_empty else ""
            action = "mkdir" if short == "rtcMakeDir" else "stat"
            self._event("file", short, path, action=action, path=path)
            api = {"rtcMakeDir": "CreateDirectoryA", "rtcRemoveDir": "RemoveDirectoryA",
                   "rtcChangeDir": "SetCurrentDirectoryA", "rtcChangeDrive": "SetCurrentDirectoryA"}[short]
            self._vb_trace_api(api, (path,), 1)
            ret = 0
        elif short == "rtcShell":
            cands = []
            addrs = list(args) + [self._read_u32(sp + 4 * (i + 1)) for i in range(4)]
            try:
                addrs += [int(uc.reg_read(UC_X86_REG_ECX)) & 0xFFFFFFFF,
                          int(uc.reg_read(UC_X86_REG_EDX)) & 0xFFFFFFFF]
            except Exception:
                pass
            for a in addrs:
                s = self._vb_loose_text(int(a or 0))
                if s and s not in cands:
                    cands.append(s)
            cmd = max(cands, key=lambda s: (any(ch in s for ch in "\\/:") or " " in s, len(s))) if cands else ""
            self._record_strings("ShellExecuteA", cmd, action="shell_execute", file=cmd, params="")
            self._vb_trace_api("ShellExecuteA", (0, 0, cmd, "", 0), 33)
            ret = 0
        elif short in ("rtcMsgBox", "rtcSendKeys", "rtcAppActivate"):
            cands = []
            for a in list(args) + [self._read_u32(sp + 4 * (i + 1)) for i in range(3)]:
                s = self._vb_loose_text(int(a or 0))
                if s and s not in cands:
                    cands.append(s)
            text = max(cands, key=len) if cands else ""
            self._record_strings(short, text, action=short)
            ret = 1 if short == "rtcMsgBox" else 0
        elif short in ("rtcSaveSetting", "rtcGetSetting", "rtcDeleteSetting"):
            detail = " | ".join(non_empty[:3])
            self._event("settings", short, detail, action=short)
            ret = 0
        elif short in ("rtcErrObj", "rtcCreateObject2", "rtcGetObject", "rtcArray"):
            # 返回假 COM 对象（带 vtable 桩），避免调用方空指针崩溃。
            ret = self._vb_fake_object()
        elif short == "rtcGetTimer":
            ret = 5000
        elif short == "rtcRandomNext":
            ret = 42
        elif short in ("rtcGetPresentDate", "rtcGetDateVar", "rtcGetTimeVar"):
            # P-Code 的 Now/Date/Time 经出参 VARIANT 槽返回；旧实现什么都不写，
            # 调用方后续 Day/Month/Year 全部读 0，拼出的文件名/键值退化成
            # "0update.exe" 之类伪串，真实行为链被掩盖。
            dt = self._vb_now_datetime()
            out_ptr = int(args[0] or 0) if len(args) > 0 else 0
            if out_ptr >= 0x10000:
                self._vb_variant_write_date(out_ptr, dt)
            ret = 0
        elif short in ("rtcGetDayOfMonth", "rtcGetHourOfDay", "rtcGetMinuteOfHour",
                       "rtcGetMonthOfYear", "rtcGetSecondOfMinute", "rtcGetDayOfWeek",
                       "rtcGetYear"):
            src_ptr = int(args[0] or 0) if len(args) > 0 else 0
            out_ptr = int(args[1] or 0) if len(args) > 1 else 0
            if out_ptr < 0x10000:
                out_ptr = 0
            dt = self._vb_variant_datetime(src_ptr) if src_ptr >= 0x10000 else self._vb_now_datetime()
            if short == "rtcGetDayOfMonth":
                value = dt.day
            elif short == "rtcGetMonthOfYear":
                value = dt.month
            elif short == "rtcGetYear":
                value = dt.year
            elif short == "rtcGetHourOfDay":
                value = dt.hour
            elif short == "rtcGetMinuteOfHour":
                value = dt.minute
            elif short == "rtcGetSecondOfMinute":
                value = dt.second
            else:  # rtcGetDayOfWeek: Sunday=1 ... Saturday=7
                value = (dt.weekday() + 1) % 7 + 1
            if out_ptr:
                self._vb_variant_write_r8(out_ptr, float(value))
            ret = 0
        elif short == "rtcDateDiff":
            # DateDiff(interval, date1, date2) 返回 Variant 数值；固定返回 0 足够
            # 避免后续日期运算产生随机 0/垃圾字符串。
            out_ptr = int(args[0] or 0) if len(args) > 0 else 0
            if out_ptr >= 0x10000:
                try:
                    self._vb_variant_write_r8(out_ptr, 0.0)
                except Exception:
                    pass
            ret = 0
        elif short == "rtcPackDate":
            # PackDate 在 P-Code 中可能以出参 VARIANT 或返回值形式被调用；写入
            # 当前日期可避免调用方拿到 0 日期参与文件名/时间戳拼接。
            out_ptr = int(args[0] or 0) if len(args) > 0 else 0
            if out_ptr >= 0x10000:
                self._vb_variant_write_date(out_ptr)
            ret = 0
        elif short in ("rtcRandomize", "rtcDoEvents", "rtcFreeFile", "rtcEndOfFile",
                       "rtcBeep", "rtcR8ValFromBstr", "rtcImmediateIf", "rtcIsNumeric",
                       "rtcIsMissing", "rtcIsEmpty", "rtcIsNull", "rtcVarType",
                       "rtcRound", "rtcLog", "rtcRgb",
                       "rtcInputCountVar", "rtcInputCharCountVar",
                       "rtcGetTimeValue", "rtcSetDateVar", "rtcChoose", "rtcSplit",
                       "rtcReplace", "rtcStrReverse", "rtcInStrRev"):
            ret = 1 if short in ("rtcFreeFile", "rtcEndOfFile") else 0
        elif short.startswith("__vba") or short.startswith("rtc") or short == "MethCallEngine" or short.startswith("ordinal_"):
            # 其余运行时辅助：返回非空字符串/BSTR 指针，避免调用方把 0 当 BSTR 解引用。
            if any(k in short for k in ("Str", "Bstr", "VarCat", "Rec")):
                ret = self._vb_empty_bstr()
            elif short == "MethCallEngine" or short.startswith("ordinal_"):
                ret = self._vb_fake_object()
            else:
                ret = 0
        else:
            ret = 0
        self._write_return(int(ret or 0))
        self._simulate_ret(cleanup, sp=sp, retaddr=retaddr)
        if fpu_push is not None and not self.is64:
            self._vb_fpu_push(fpu_push)
        if chkstk_bytes and not self.is64:
            new_sp = (self._sp() - chkstk_bytes) & 0xFFFFFFFF
            if self._stack_base <= new_sp < self._stack_base + STACK_SIZE:
                uc.reg_write(UC_X86_REG_ESP, new_sp)
        if os.environ.get("DREAMAV_VB_LOG"):
            log = getattr(self, "_vb_log", None)
            if log is None:
                log = []
                self._vb_log = log
            mems = []
            _args = tuple(args)
            _texts = tuple(texts)
            for _a in _args:
                if 0x10000 <= (_a & 0xFFFFFFFF) < 0x80000000:
                    _raw = self._read(_a, 40)
                    mems.append(_raw.hex() if _raw else "")
                else:
                    mems.append("")
            log.append((short, sp, cleanup, retaddr, self._sp(), chkstk_bytes, _args, _texts, tuple(mems)))

    def api_SHFileOperationA(self, a):
        """SHFileOperationA：解析 SHFILEOPSTRUCT，记录文件复制/移动/删除行为。"""
        ptr = int(a[0] or 0)
        raw = self._read(ptr, 0x54) if ptr else b""
        if not raw or len(raw) < 0x14:
            return 0
        op = int.from_bytes(raw[4:6], "little")
        from_ptr = int.from_bytes(raw[8:12], "little")
        to_ptr = int.from_bytes(raw[12:16], "little")

        src = self._read_cstr(from_ptr, 512)
        dst = self._read_cstr(to_ptr, 512)
        action = {1: "move", 2: "copy", 3: "delete", 4: "rename"}.get(op, "fileop")
        self._event(
            "file", "SHFileOperationA", f"{src} -> {dst}", action=action,
            src=src, dst=dst, op=op,
        )
        if src:
            self._record_strings("SHFileOperationA", src, action=action)
        return 0

    def api_SHFileOperationW(self, a):
        ptr = int(a[0] or 0)
        raw = self._read(ptr, 0x1C) if ptr else b""
        if not raw or len(raw) < 0x10:
            return 0
        op = int.from_bytes(raw[4:6], "little")
        from_ptr = int.from_bytes(raw[8:12], "little")
        to_ptr = int.from_bytes(raw[12:16], "little")
        src = self._read_wstr(from_ptr, 512) if from_ptr else ""
        dst = self._read_wstr(to_ptr, 512) if to_ptr else ""
        action = {1: "move", 2: "copy", 3: "delete", 4: "rename"}.get(op, "fileop")
        self._event("file", "SHFileOperationW", f"{src} -> {dst}", action=action,
                    src=src, dst=dst, op=op)
        if src:
            self._record_strings("SHFileOperationW", src, action=action)
        return 0

    def api_SetWindowPos(self, a):
        return 1

    def api_SetWindowTextA(self, a):
        hwnd = int(a[0] or 0)
        if not hwnd or hwnd not in self._windows:
            self._last_error = 1400  # ERROR_INVALID_WINDOW_HANDLE
            return 0
        text = self._read_cstr(int(a[1] or 0), 256) if a[1] else ""
        self._win_set_text(hwnd, text)
        if text:
            self._record_strings("SetWindowTextA", text)
        self._last_error = 0
        return 1

    def api_SetWindowTextW(self, a):
        hwnd = int(a[0] or 0)
        if not hwnd or hwnd not in self._windows:
            self._last_error = 1400
            return 0
        text = self._read_wstr(int(a[1] or 0), 256) if a[1] else ""
        self._win_set_text(hwnd, text)
        if text:
            self._record_strings("SetWindowTextW", text)
        self._last_error = 0
        return 1

    def api_PostMessageA(self, a):
        return self.api_PostMessageW(a)

    def api_PostMessageW(self, a):
        hwnd = int(a[0] or 0)
        msg = int(a[1] or 0) & 0xFFFFFFFF
        if msg == 0x0012:  # WM_QUIT
            self._win_quit = True
            return 1
        if len(self._win_queue) < 64:
            if not hwnd:
                hwnd = int(self._win_active or 0)
            self._win_queue.append((hwnd, msg, int(a[2] or 0), int(a[3] or 0)))
        return 1

    def api_SendMessageA(self, a):
        return self._win_handle_send_message(
            int(a[0] or 0), int(a[1] or 0), int(a[2] or 0), int(a[3] or 0), wide=False
        )

    def api_SendMessageW(self, a):
        return self._win_handle_send_message(
            int(a[0] or 0), int(a[1] or 0), int(a[2] or 0), int(a[3] or 0), wide=True
        )

    def api_SendDlgItemMessageA(self, a):
        hwnd = self._win_find_child(int(a[0] or 0), int(a[1] or 0))
        return self._win_handle_send_message(
            hwnd, int(a[2] or 0), int(a[3] or 0), int(a[4] or 0), wide=False
        )

    def api_SendDlgItemMessageW(self, a):
        hwnd = self._win_find_child(int(a[0] or 0), int(a[1] or 0))
        return self._win_handle_send_message(
            hwnd, int(a[2] or 0), int(a[3] or 0), int(a[4] or 0), wide=True
        )

    def api_DefWindowProcA(self, a):
        msg = int(a[1] or 0) & 0xFFFFFFFF
        if msg == 0x0010:  # WM_CLOSE 默认销毁
            self._win_quit = True
        return 0

    def api_DefWindowProcW(self, a):
        return self.api_DefWindowProcA(a)

    def api_CallWindowProcA(self, a):
        proc, hwnd = int(a[0] or 0), int(a[1] or 0)
        if proc and self._is_exec_target(proc) and self._win_dispatch_count < 96:
            self._win_dispatch_count += 1
            self._begin_reentry(
                [(proc, [hwnd, int(a[2] or 0), int(a[3] or 0), int(a[4] or 0)])],
                result=0, kind="win",
            )
        return 0

    def api_CallWindowProcW(self, a):
        return self.api_CallWindowProcA(a)

    # ---- 云镜 v4：常用 UI/CRT/同步桩（只提供最小语义，让样本继续走到真实行为） ----
    def api_calloc(self, a):
        total = max(0, int(a[0])) * max(0, int(a[1]))
        return self._alloc(total) if total else self._alloc(16)

    def api_realloc(self, a):
        size = max(0, int(a[1]))
        return self._alloc(size if size else 16)

    def api_GetDiskFreeSpaceW(self, a):
        if a[1]:
            self._write_u32(a[1], 8)
        if a[2]:
            self._write_u32(a[2], 512)
        if a[3]:
            self._write_u32(a[3], 0x100000)
        if a[4]:
            self._write_u32(a[4], 0x400000)
        return 1

    def api_GetSysColorBrush(self, a):
        return 0x1900 + (int(a[0]) & 0xFF)

    def api_GetClipboardSequenceNumber(self, a):
        # 等待剪贴板变化的程序会循环比对序号；每 4 次查询推进序号，避免在
        # 恒定序号上空转整个 API 预算，同时保留“等待→变化→读写剪贴板”行为链。
        self._clipboard_seq_calls += 1
        seq = self._clipboard_seq
        if self._clipboard_seq_calls % 4 == 0:
            self._clipboard_seq += 1
        return seq

    def api_OpenClipboard(self, a):
        return 1

    def api_CloseClipboard(self, a):
        return 1

    def api_EmptyClipboard(self, a):
        self._clipboard_data = b""
        self._clipboard_seq += 1
        self._event("clipboard", "EmptyClipboard", "清空剪贴板", action="clear")
        return 1

    def _clipboard_alloc_text(self, text: str, wide: bool = False) -> int:
        raw = (text + "\x00").encode("utf-16le" if wide else "latin1", "ignore")
        base = self._alloc(max(len(raw), 8))
        self._write_raw(self._uc, base, raw)
        return base

    def api_GetClipboardData(self, a):
        fmt = int(a[0])
        if not self._clipboard_data:
            # 沙箱初始剪贴板放一个典型钱包地址（纯文本），供剪贴板劫持类样本读取替换。
            fake = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
            self._clipboard_data = fake.encode("utf-16le" if fmt == 13 else "latin1")
            self._clipboard_fmt = fmt
        try:
            if fmt == 13:
                text = self._clipboard_data.decode("utf-16le", "ignore")
                handle = self._clipboard_alloc_text(text, wide=True)
            else:
                text = self._clipboard_data.decode("latin1", "ignore")
                handle = self._clipboard_alloc_text(text, wide=False)
        except Exception:
            return 0
        self._clipboard_handle = handle
        return handle

    def api_SetClipboardData(self, a):
        fmt = int(a[0])
        handle = int(a[1] or 0)
        text = ""
        raw = b""
        if handle:
            try:
                if fmt == 13:
                    text = self._read_wstr(handle)
                    raw = text.encode("utf-16le", "ignore")
                else:
                    text = self._read_cstr(handle)
                    raw = text.encode("latin1", "ignore")
            except Exception:
                text = ""
        self._clipboard_data = raw
        self._clipboard_fmt = fmt
        self._clipboard_handle = handle
        self._clipboard_seq += 1
        self._event("clipboard", "SetClipboardData", text[:200], action="set", fmt=fmt, text=text[:500])
        return handle or 1

    def api_IsClipboardFormatAvailable(self, a):
        return 1

    def api_GetAsyncKeyState(self, a):
        return 0

    def api_ShowWindow(self, a):
        return 1

    def api_IsWindow(self, a):
        return 1 if int(a[0] or 0) else 0

    def api_IsWindowVisible(self, a):
        return 1 if int(a[0] or 0) else 0

    def api_IsWindowEnabled(self, a):
        return 1 if int(a[0] or 0) else 0

    def api_IsIconic(self, a):
        return 0

    def api_IsZoomed(self, a):
        return 0

    def api_ShowOwnedPopups(self, a):
        return 1

    def api_DestroyWindow(self, a):
        return 1

    def api_EnableWindow(self, a):
        return 1

    def api_RedrawWindow(self, a):
        return 1

    def api_InvalidateRect(self, a):
        return 1

    def api_ValidateRect(self, a):
        return 1

    def api_GetClientRect(self, a):
        if len(a) > 1 and a[1]:
            self._write(a[1], (0).to_bytes(4, "little") + (0).to_bytes(4, "little") + (1024).to_bytes(4, "little") + (768).to_bytes(4, "little"))
        return 1

    def api_GetWindowRect(self, a):
        if len(a) > 1 and a[1]:
            self._write(a[1], (0).to_bytes(4, "little") + (0).to_bytes(4, "little") + (1024).to_bytes(4, "little") + (768).to_bytes(4, "little"))
        return 1

    def api_VariantCopy(self, a):
        if len(a) > 1 and a[0] and a[1]:
            try:
                raw = self._read(a[1], 16)
                if raw:
                    self._write(a[0], raw)
            except Exception:
                pass
        return 0

    def api_VariantClear(self, a):
        if a and a[0]:
            try:
                self._write(a[0], b"\x00" * 16)
            except Exception:
                pass
        return 0

    def api_VariantInit(self, a):
        return self.api_VariantClear(a)

    def api_CLSIDFromString(self, a):
        if len(a) > 1 and a[1]:
            text = self._read_wstr(a[0]) if a[0] and a[0] > 0xFFFF else ""
            cleaned = text.strip().strip("{}").replace("-", "")
            if len(cleaned) == 32:
                try:
                    self._write(a[1], bytes.fromhex(cleaned))
                    return 0
                except Exception:
                    pass
            self._write(a[1], b"\x00" * 16)
        return 0

    def api_StringFromCLSID(self, a):
        if len(a) > 1 and a[1]:
            ptr = self._alloc(80)
            if ptr:
                self._write(ptr, ("{%08X-%04X-%04X-%04X-%012X}".format(0, 0, 0, 0, 0)).encode("utf-16-le") + b"\x00\x00")
                self._write_ptr(a[1], ptr)
        return 0

    def api_CoTaskMemAlloc(self, a):
        size = int(a[0] or 0) if a else 0
        if size <= 0:
            return 0
        return self._alloc(size)

    def api_AdjustWindowRectEx(self, a):
        return 1

    def api_ClientToScreen(self, a):
        return 1

    def api_ScreenToClient(self, a):
        return 1

    def api_GetWindowThreadProcessId(self, a):
        if len(a) > 1 and a[1]:
            self._write_u32(a[1], 4242)
        return 4243

    def api_GetCursorPos(self, a):
        if a and a[0]:
            self._write_u32(a[0], 100)
            self._write_u32(a[0] + 4, 100)
        return 1

    def api_GetTextExtentPoint32A(self, a):
        if len(a) > 3 and a[3]:
            text = self._read_cstr(a[1]) if a[1] else ""
            self._write_u32(a[3], max(1, len(text) * 8))
            self._write_u32(a[3] + 4, 16)
        return 1

    def api_GetTextExtentPoint32W(self, a):
        if len(a) > 3 and a[3]:
            text = self._read_wstr(a[1]) if a[1] else ""
            self._write_u32(a[3], max(1, len(text) * 8))
            self._write_u32(a[3] + 4, 16)
        return 1

    def api_GetMonitorInfoA(self, a):
        if len(a) > 1 and a[1]:
            buf = bytearray(40)
            buf[0:4] = (40).to_bytes(4, "little")
            for off in (4, 20):
                buf[off:off + 4] = (0).to_bytes(4, "little")
                buf[off + 4:off + 8] = (0).to_bytes(4, "little")
                buf[off + 8:off + 12] = (1024).to_bytes(4, "little")
                buf[off + 12:off + 16] = (768).to_bytes(4, "little")
            buf[36:40] = (1).to_bytes(4, "little")
            self._write(a[1], bytes(buf))
        return 1

    def api_GetMonitorInfoW(self, a):
        return self.api_GetMonitorInfoA(a)

    def api_MonitorFromWindow(self, a):
        return 0x70001

    def api_GetWindowPlacement(self, a):
        if len(a) > 1 and a[1]:
            self._write_u32(a[1], 44)
        return 1

    def api_SetWindowPlacement(self, a):
        return 1

    def api_CreateCompatibleDC(self, a):
        return 0x1401

    def api_CreateCompatibleBitmap(self, a):
        return 0x1402

    def api_CreateBitmap(self, a):
        # CreateBitmap(nWidth, nHeight, nPlanes, nBitCount, lpBits)：VCL 绘制双缓冲位图
        return 0x1410

    def api_GetObjectW(self, a):
        return self.api_GetObjectA(a)

    def api_CreateDIBitmap(self, a):
        return 0x1403

    def api_CreateDIBSection(self, a):
        if len(a) > 3 and a[3]:
            bits = self._alloc(2048)
            self._write_ptr(a[3], bits)
        return 0x1404

    def api_GetClassNameA(self, a):
        name = self._win_class_for(int(a[0] or 0))
        cap = int(a[2] or 0) if len(a) > 2 else 0
        if len(a) > 1 and a[1] and cap > 0:
            self._write_cstr(int(a[1]), name[:max(0, cap - 1)], cap, wide=False)
        return len(name[:max(0, cap - 1)]) if cap > 0 else len(name)

    def api_GetClassNameW(self, a):
        name = self._win_class_for(int(a[0] or 0))
        cap = int(a[2] or 0) if len(a) > 2 else 0
        if len(a) > 1 and a[1] and cap > 0:
            self._write_cstr(int(a[1]), name[:max(0, cap - 1)], cap, wide=True)
        return len(name[:max(0, cap - 1)]) if cap > 0 else len(name)

    def api_GetWindowTextA(self, a):
        text = self._win_title_for(int(a[0] or 0))
        cap = int(a[2] or 0) if len(a) > 2 else 0
        if len(a) > 1 and a[1] and cap > 0:
            self._write_cstr(int(a[1]), text[:max(0, cap - 1)], cap, wide=False)
        return len(text[:max(0, cap - 1)]) if cap > 0 else len(text)

    def api_GetWindowTextW(self, a):
        text = self._win_title_for(int(a[0] or 0))
        cap = int(a[2] or 0) if len(a) > 2 else 0
        if len(a) > 1 and a[1] and cap > 0:
            self._write_cstr(int(a[1]), text[:max(0, cap - 1)], cap, wide=True)
        return len(text[:max(0, cap - 1)]) if cap > 0 else len(text)

    def api_GetWindowTextLengthA(self, a):
        return len(self._win_title_for(int(a[0] or 0)))

    def api_GetWindowTextLengthW(self, a):
        return len(self._win_title_for(int(a[0] or 0)))

    def api_DrawTextA(self, a):
        hdc, text_p, count, rect_p, fmt = a[:5]
        if count == -1 or count == 0xFFFFFFFF:
            text = self._read_cstr(text_p, 4096)
        else:
            text = self._read_cstr(text_p, min(int(count or 0), 4096))
        if rect_p:
            self._write_u32(rect_p + 8, 16)
        return 16

    def api_DrawTextW(self, a):
        hdc, text_p, count, rect_p, fmt = a[:5]
        if count == -1 or count == 0xFFFFFFFF:
            text = self._read_wstr(text_p, 4096)
        else:
            text = self._read_wstr(text_p, min(int(count or 0), 4096))
        if rect_p:
            self._write_u32(rect_p + 8, 16)
        return 16

    def api_UpdateWindow(self, a):
        return 1

    def api_GetWindowLongA(self, a):
        hwnd, idx = int(a[0] or 0), int(a[1] or 0) if len(a) > 1 else 0
        return self._win_get_long(hwnd, idx)

    def api_GetWindowLongW(self, a):
        return self.api_GetWindowLongA(a)

    def api_GetWindowLongPtrA(self, a):
        return self.api_GetWindowLongA(a)

    def api_GetWindowLongPtrW(self, a):
        return self.api_GetWindowLongA(a)

    def _win_get_long(self, hwnd: int, idx: int) -> int:
        idx = int(idx or 0) & 0xFFFFFFFF
        if idx >= 0x80000000:
            idx -= 0x100000000
        w = self._windows.get(hwnd)
        if idx == -16:
            return int(w.get("style") or 0) if w else 0x10000000
        if idx == -4:
            return int(w.get("proc") or 0) if w else 0
        if idx == -21:
            return int((w or {}).get("attrs", {}).get("userdata", 0)) if w else 0
        if idx == -6:
            return 0x400000
        if w and idx in (0, 4, 8, 12, 16, 20, 24, 28):
            return int((w.get("attrs") or {}).get(idx, 0))
        return 0x10000000 if idx == -16 else 0

    def api_SetWindowLongA(self, a):
        return self._win_set_long(int(a[0] or 0), int(a[1] or 0), int(a[2] or 0))

    def api_SetWindowLongW(self, a):
        return self.api_SetWindowLongA(a)

    def api_SetWindowLongPtrA(self, a):
        return self.api_SetWindowLongA(a)

    def api_SetWindowLongPtrW(self, a):
        return self.api_SetWindowLongA(a)

    def _win_set_long(self, hwnd: int, idx: int, val: int) -> int:
        idx = int(idx or 0) & 0xFFFFFFFF
        if idx >= 0x80000000:
            idx -= 0x100000000
        w = self._windows.get(hwnd)
        old = self._win_get_long(hwnd, idx)
        if not w:
            return 0
        w.setdefault("attrs", {})
        if idx == -4 or idx == 4:  # GWLP_WNDPROC / DWL_DLGPROC
            if val and self._is_exec_target(val):
                w["proc"] = val
        elif idx == -21:
            w["attrs"]["userdata"] = val
        elif idx == -16:
            w["style"] = val
        else:
            w["attrs"][idx] = val
        return old

    def api_InterlockedExchange(self, a):
        old = self._read_u32(a[0]) if a[0] else 0
        if a[0]:
            self._write_u32(a[0], int(a[1]) & 0xFFFFFFFF)
        return old

    def api_InterlockedCompareExchange(self, a):
        old = self._read_u32(a[0]) if a[0] else 0
        if a[0] and old == (int(a[2]) & 0xFFFFFFFF):
            self._write_u32(a[0], int(a[1]) & 0xFFFFFFFF)
        return old

    def api_InterlockedExchangeAdd(self, a):
        old = self._read_u32(a[0]) if a[0] else 0
        if a[0]:
            self._write_u32(a[0], (old + int(a[1])) & 0xFFFFFFFF)
        return old

    def api_timeGetTime(self, a):
        self._virtual_ms += 25
        self._sync_kuser_clock()
        return self._virtual_ms & 0xFFFFFFFF

    def api_timeBeginPeriod(self, a):
        return 0

    def api_timeEndPeriod(self, a):
        return 0

    def api_CharLowerBuffW(self, a):
        text = self._read_wstr(a[0], min(int(a[1] or 0), 4096)) if a[0] else ""
        if a[0] and text:
            self._write_cstr(a[0], text.lower(), len(text) + 1, wide=True)
        return len(text)

    def api_CharUpperBuffW(self, a):
        text = self._read_wstr(a[0], min(int(a[1] or 0), 4096)) if a[0] else ""
        if a[0] and text:
            self._write_cstr(a[0], text.upper(), len(text) + 1, wide=True)
        return len(text)

    def api_CharPrevA(self, a):
        start, cur = int(a[0]), int(a[1])
        return max(start, cur - 1) if cur > start else cur

    def api_CharPrevW(self, a):
        start, cur = int(a[0]), int(a[1])
        return max(start, cur - 2) if cur - 2 >= start else start

    def api_IsCharAlphaNumericA(self, a):
        ch = int(a[0]) & 0xFF
        return 1 if (48 <= ch <= 57 or 65 <= ch <= 90 or 97 <= ch <= 122) else 0

    def api_IsCharAlphaNumericW(self, a):
        ch = int(a[0])
        try:
            return 1 if chr(ch).isalnum() else 0
        except Exception:
            return 0

    def api_IsCharUpperA(self, a):
        ch = int(a[0]) & 0xFF
        return 1 if 65 <= ch <= 90 else 0

    def api_IsCharLowerA(self, a):
        ch = int(a[0]) & 0xFF
        return 1 if 97 <= ch <= 122 else 0

    def _compare_string(self, left: str, right: str, ignore_case: bool) -> int:
        if ignore_case:
            left, right = left.lower(), right.lower()
        if left == right:
            return 2  # CSTR_EQUAL
        return 1 if left < right else 3  # CSTR_LESS_THAN / CSTR_GREATER_THAN

    def api_CompareStringA(self, a):
        left = self._read_cstr(a[2]) if a[2] else ""
        right = self._read_cstr(a[4]) if a[4] else ""
        if int(a[3] or -1) >= 0:
            left = left[: int(a[3])]
        if int(a[5] or -1) >= 0:
            right = right[: int(a[5])]
        return self._compare_string(left, right, bool(int(a[1]) & 1))

    def api_ConvertDefaultLocale(self, a):
        loc = int(a[0] or 0) & 0xFFFF
        if loc in (0, 0x400):
            return 0x0409
        return loc

    def api_LCIDToLocaleName(self, a):
        buf = int(a[1] or 0)
        cch = int(a[2] or 0)
        text = "en-US"
        if buf and cch > 0:
            self._write_cstr(buf, text, cch, wide=True)
        return len(text) + 1

    def api_GetUserDefaultLocaleName(self, a):
        buf = int(a[0] or 0)
        cch = int(a[1] or 0)
        text = "en-US"
        if buf and cch > 0:
            self._write_cstr(buf, text, cch, wide=True)
        return len(text) + 1

    def api_GetSystemDefaultLocaleName(self, a):
        return self.api_GetUserDefaultLocaleName(a)

    def api_AllocateAndInitializeSid(self, a):
        try:
            size = 32
            base = self._alloc(size)
            if not base:
                return 0
            # 简化 SID：Revision=1，SubAuthorityCount=传入值，IdentifierAuthority 取前 6 字节
            self._write(base, b"\x01" + bytes([int(a[1] or 0) & 0xFF]))
            auth = int(a[0] or 0)
            if auth:
                try:
                    self._write(base + 2, self._read(auth, 6))
                except Exception:
                    pass
            out_ptr = int(a[10] or 0)
            if out_ptr:
                self._write_ptr(out_ptr, base)
            return 1
        except Exception:
            return 0

    def api_FreeSid(self, a):
        return 0

    def api_AreAllAccessesGranted(self, a):
        try:
            granted = int(a[0] or 0)
            desired = int(a[1] or 0)
            return 1 if (granted & desired) == desired else 0
        except Exception:
            return 0

    def api_RevertToSelf(self, a):
        return 1

    def _path_strip_to_root(self, a, wide: bool):
        ptr = int(a[0] or 0) if a else 0
        if not ptr:
            return 0
        try:
            text = self._read_wstr(ptr) if wide else self._read_cstr(ptr)
            root = ""
            if len(text) >= 3 and text[1] == ":" and text[2] in ("\\", "/"):
                root = text[:3]
            elif text.startswith(("\\\\", "//")):
                # UNC：保留 \\server\share 根
                rest = text[2:]
                parts = rest.replace("/", "\\").split("\\")
                if len(parts) >= 2 and parts[0] and parts[1]:
                    root = "\\\\" + parts[0] + "\\" + parts[1]
                else:
                    return 0
            elif text.startswith(("\\", "/")):
                root = text[:1]
            if not root:
                return 0
            self._write_cstr(ptr, root, len(text) + 2, wide=wide)
            return 1
        except Exception:
            return 0

    def api_PathStripToRootA(self, a):
        return self._path_strip_to_root(a, False)

    def api_PathStripToRootW(self, a):
        return self._path_strip_to_root(a, True)

    def _path_is_unc(self, a, wide: bool):
        ptr = int(a[0] or 0) if a else 0
        if not ptr:
            return 0
        try:
            text = self._read_wstr(ptr) if wide else self._read_cstr(ptr)
            return 1 if text.replace("/", "\\").startswith("\\\\") else 0
        except Exception:
            return 0

    def api_PathIsUNCA(self, a):
        return self._path_is_unc(a, False)

    def api_PathIsUNCW(self, a):
        return self._path_is_unc(a, True)

    def api_SetThreadExecutionState(self, a):
        return 0x80000000 | 0x1

    def api_SetClassLongA(self, a):
        return 0

    def api_SetClassLongW(self, a):
        return 0

    def _get_text_metrics(self, a, wide: bool):
        ptr = int(a[1] or 0) if len(a) > 1 else 0
        if not ptr:
            return 0
        try:
            size = 60 if wide else 56
            self._write(ptr, b"\x00" * size)
            # tmHeight / tmAveCharWidth 等常用字段给一个合理默认值
            self._write_u32(ptr, 16)
            self._write_u32(ptr + 4, 8)
            self._write_u32(ptr + 8, 4)
            self._write_u32(ptr + 12, 0)
            return 1
        except Exception:
            return 0

    def api_GetTextMetricsA(self, a):
        return self._get_text_metrics(a, False)

    def api_GetTextMetricsW(self, a):
        return self._get_text_metrics(a, True)

    def api_GetPriorityClass(self, a):
        return 0x20

    def api_GetExitCodeProcess(self, a):
        out = int(a[1] or 0) if len(a) > 1 else 0
        if out:
            try:
                self._write_u32(out, 0)
            except Exception:
                pass
        return 1

    def api_StringFromGUID2(self, a):
        buf = int(a[1] or 0)
        cch = int(a[2] or 0)
        text = "{00000000-0000-0000-0000-000000000000}"
        if buf and cch >= len(text) + 1:
            self._write_cstr(buf, text, cch, wide=True)
            return len(text) + 1
        return 0

    def api_VarBstrFromBool(self, a):
        out = int(a[3] or 0) if len(a) > 3 else 0
        val = "True" if int(a[0] or 0) else "False"
        if out:
            try:
                self._write_ptr(out, self._alloc_bstr(val.encode("utf-16-le")))
            except Exception:
                pass
        return 0

    def api_RegFlushKey(self, a):
        return 0

    def api_AttachThreadInput(self, a):
        return 1

    def api_SetProcessShutdownParameters(self, a):
        return 1

    def api_GetMenuCheckMarkDimensions(self, a):
        return (16 << 16) | 16

    def api_SetPolyFillMode(self, a):
        return 1

    def api_ImmGetDefaultIMEWnd(self, a):
        return 0

    def api_CompareStringOrdinal(self, a):
        def _arg_str(ptr, count):
            ptr = int(ptr or 0)
            count = int(count if count is not None else -1)
            if not ptr:
                return ""
            if count < 0:
                return self._read_wstr(ptr)
            if count == 0:
                return ""
            # 精确读取 count 个 UTF-16 宽字符（不要求以 NUL 结尾）；与其它字符串
            # 读取一样上限 MAX_STRING，避免异常/垃圾 count 触发几十 MB 的 mem_read
            #（会把单次比较拖到数十毫秒，且结果无意义）。
            count = min(count, MAX_STRING)
            try:
                raw = self._read(ptr, count * 2)
                return raw.decode("utf-16-le", errors="ignore")
            except Exception:
                return self._read_wstr(ptr)[:count]

        left = _arg_str(a[0], a[1])
        right = _arg_str(a[2], a[3])
        return self._compare_string(left, right, bool(int(a[4]) if len(a) > 4 else 0))

    def api_CompareStringW(self, a):
        left = self._read_wstr(a[2]) if a[2] else ""
        right = self._read_wstr(a[4]) if a[4] else ""
        if int(a[3] or -1) >= 0:
            left = left[: int(a[3])]
        if int(a[5] or -1) >= 0:
            right = right[: int(a[5])]
        return self._compare_string(left, right, bool(int(a[1]) & 1))

    def api_OleInitialize(self, a):
        return 0

    def api_OleUninitialize(self, a):
        return 0

    def api_CoInitialize(self, a):
        return 0

    def api_CoInitializeEx(self, a):
        return 0

    def api_CoUninitialize(self, a):
        return 0

    def api_GetCharABCWidthsI(self, a):
        count = max(0, min(int(a[3] or 0), 1024))
        if a[4] and count:
            self._write(a[4], bytes(count * 12))
        return 1

    def api__ismbblead(self, a):
        ch = int(a[0]) & 0xFF
        return 1 if 0x81 <= ch <= 0xFE else 0

    def api__setmbcp(self, a):
        return 0

    def api__ismbslead(self, a):
        return 0

    def api_GetErrorMode(self, a):
        return 0

    def api_WerGetFlags(self, a):
        if a[1]:
            self._write_u32(a[1], 0)
        return 0

    def api_WerSetFlags(self, a):
        return 0

    def api_AddVectoredExceptionHandler(self, a):
        return 0xE100

    def api_AddVectoredContinueHandler(self, a):
        return 0xE101

    def api_RemoveVectoredExceptionHandler(self, a):
        return 1

    def api_SetDefaultDllDirectories(self, a):
        return 1

    def api_CreateWaitableTimerExW(self, a):
        return 0x1A00

    def api_CreateWaitableTimerW(self, a):
        return 0x1A01

    def api_SetWaitableTimer(self, a):
        due = 0
        if a[1]:
            raw = self._read(a[1], 8)
            if raw and len(raw) == 8:
                due = int.from_bytes(raw, "little", signed=True)
        waitables = getattr(self, "_waitable_timers", None)
        if waitables is None:
            waitables = {}
            self._waitable_timers = waitables
        waitables[a[0]] = due
        return 1

    def api_CancelWaitableTimer(self, a):
        return 1

    def api_RegisterClassA(self, a):
        return self._register_window_class(int(a[0] or 0), wide=False, is_ex=False)

    def api_RegisterClassW(self, a):
        return self._register_window_class(int(a[0] or 0), wide=True, is_ex=False)

    def api_GetClassInfoA(self, a):
        return self._class_info_impl(int(a[2] or 0), wide=False, is_ex=False, class_arg=int(a[1] or 0))

    def api_GetClassInfoW(self, a):
        return self._class_info_impl(int(a[2] or 0), wide=True, is_ex=False, class_arg=int(a[1] or 0))

    def api_InitCommonControls(self, a):
        return 0

    def api_InitCommonControlsEx(self, a):
        return 1

    def api_LBItemFromPt(self, a):
        return 0xFFFFFFFF

    def api_SHGetImageList(self, a):
        if len(a) > 2 and a[2]:
            self._write_ptr(int(a[2]), 0)
        return 0x80004005

    def api_IsUserAnAdmin(self, a):
        return 1 if getattr(self, "_elevated", False) else 0

    def api_GetKeyboardLayout(self, a):
        return 0x04090409

    def api_EnumDisplayMonitors(self, a):
        """枚举一个主显示器并同步回调 MonitorEnumProc。

        旧实现只返回 TRUE 不调用回调，Delphi VCL 初始化 TScreen.Monitors 时
        列表为空，但 GetSystemMetrics(SM_CMONITORS) 又报告 1 个显示器，随后访问
        Monitors[0] 抛 EListError 导致窗体创建失败、整个样本提前退出。
        """
        cb = int(a[2] or 0) if len(a) > 2 else 0
        lparam = int(a[3] or 0) if len(a) > 3 else 0
        if cb and self._is_exec_target(cb):
            hmon = 0x70001
            rect = self._scratch_ptr("enum_monitor_rect", 16)
            if rect:
                self._write(
                    rect,
                    (0).to_bytes(4, "little") + (0).to_bytes(4, "little")
                    + (1024).to_bytes(4, "little") + (768).to_bytes(4, "little"),
                )
            if self._begin_reentry([(cb, [hmon, 0, rect, lparam])], result=1, kind="win"):
                return 1
        return 1

    def api_MonitorFromPoint(self, a):
        return 0x70001

    def api_MonitorFromRect(self, a):
        return 0x70001

    def api_SystemParametersInfoA(self, a):
        if int(a[0]) == 48 and a[2]:  # SPI_GETWORKAREA
            self._write(a[2], (0).to_bytes(4, "little") + (0).to_bytes(4, "little") + (1024).to_bytes(4, "little") + (768).to_bytes(4, "little"))
        return 1

    def api_SystemParametersInfoW(self, a):
        return self.api_SystemParametersInfoA(a)

    def api_OemToCharA(self, a):
        src = self._read_cstr(a[0]) if a[0] else ""
        if a[1]:
            self._write_cstr(a[1], src, len(src) + 1)
        return 1

    def api_CharToOemA(self, a):
        return self.api_OemToCharA(a)

    def api_SHGetFileInfoA(self, a):
        if a[2] and int(a[3] or 0) > 0:
            self._write(a[2], bytes(min(int(a[3]), 0x200)))
        return 1

    def api_SHGetFileInfoW(self, a):
        return self.api_SHGetFileInfoA(a)

    def api_RtlGetCurrentPeb(self, a):
        return int(getattr(self, "_peb_base", 0) or 0)

    def api_lstrcpynW(self, a):
        dst, src, n = a[0], a[1], max(0, int(a[2] or 0))
        if not dst or n <= 0:
            return dst
        text = self._read_wstr(src) if src else ""
        text = text[: max(0, n - 1)]
        self._write_cstr(dst, text, n, wide=True)
        return dst

    def api_RtlUnwind(self, a):
        return 0

    def api_GetFileSecurityW(self, a):
        return 0

    def api_LockFile(self, a):
        return 1

    def api_UnlockFile(self, a):
        return 1

    def api_DisconnectNamedPipe(self, a):
        return 1

    def _create_named_pipe(self, name: str, api: str) -> int:
        """CreateNamedPipeW/A：返回真实可用的管道句柄，让服务端 IPC 初始化继续。

        旧实现只有参数个数没有语义桩，返回 0（INVALID_HANDLE_VALUE）；等待客户端的
        服务端主循环把失败当成需重试，在模拟里瞬间刷出上千次 CreateNamedPipeW。
        """
        handle = self._new_kernel_handle()
        self._pipe_handles = getattr(self, "_pipe_handles", {})
        self._pipe_handles[handle] = {"name": name}
        self._event("sync", api, name, name=name)
        self._last_error = 0
        return handle

    def api_CreateNamedPipeA(self, a):
        return self._create_named_pipe(self._read_cstr(a[0]) if a[0] else "", "CreateNamedPipeA")

    def api_CreateNamedPipeW(self, a):
        return self._create_named_pipe(self._read_wstr(a[0]) if a[0] else "", "CreateNamedPipeW")

    def api_ConnectNamedPipe(self, a):
        self._event("sync", "ConnectNamedPipe", f"handle=0x{int(a[0] or 0):x}")
        # 同步/重叠连接命名管道都在等一个外部客户端；模拟环境没有对端，真实程序
        # 会阻塞在这里。按“阻塞等待耗尽时间预算”收尾，而不是立即返回成功让服务端
        # accept 循环空转刷出上千次 CreateThread/CreateNamedPipe。
        self._timed_wait_ms = max(self._timed_wait_ms, int(self.budget.max_seconds * 1000))
        self._stop("virtual_wait_budget")
        return 0

    def api_GetNamedPipeInfo(self, a):
        for ptr in a[1:5]:
            if ptr:
                self._write_u32(ptr, 4096)
        return 1

    def api_LoadBitmapW(self, a):
        return 0x1B00

    def api_GetScrollRange(self, a):
        for ptr in a[2:4]:
            if ptr:
                self._write_u32(ptr, 0)
        return 1

    def api_SetCaretBlinkTime(self, a):
        return 1

    def api_keybd_event(self, a):
        return 0

    def api_GetCurrentHwProfileA(self, a):
        if a[0] and int(a[0]) > 0:
            self._write(a[0], bytes(20))
        return 1

    def api_InternetCheckConnectionA(self, a):
        return 0

    def api_SetFileAttributesW(self, a):
        path = self._read_wstr(a[0]) if a[0] else ""
        attrs = int(a[1] or 0)
        self._event("file", "SetFileAttributesW", path, action="attributes", path=path, attrs=attrs)
        return 1

    def _mkdir_common(self, path: str, api: str) -> int:
        self._mark_virtual_dir(path)
        self._event("file", api, path, action="mkdir", path=path)
        return 1

    def api_CreateDirectoryA(self, a):
        return self._mkdir_common(self._read_cstr(a[0]), "CreateDirectoryA")

    def api_CreateDirectoryW(self, a):
        return self._mkdir_common(self._read_wstr(a[0]), "CreateDirectoryW")

    def api_RemoveDirectoryA(self, a):
        path = self._read_cstr(a[0])
        self._event("file", "RemoveDirectoryA", path, action="rmdir", path=path)
        return 1

    def api_RemoveDirectoryW(self, a):
        path = self._read_wstr(a[0])
        self._event("file", "RemoveDirectoryW", path, action="rmdir", path=path)
        return 1

    def _get_cwd(self) -> str:
        return getattr(self, "_cwd", "") or "C:\\dreamav"

    def api_GetCurrentDirectoryA(self, a):
        text = self._get_cwd()
        if a[1]:
            self._write_cstr(a[1], text, max(1, int(a[0] or 260)))
        return len(text)

    def api_GetCurrentDirectoryW(self, a):
        text = self._get_cwd()
        if a[1]:
            self._write_cstr(a[1], text, max(1, int(a[0] or 260)), wide=True)
        return len(text)

    def api_SetCurrentDirectoryA(self, a):
        self._cwd = self._read_cstr(a[0]) or self._get_cwd()
        return 1

    def api_SetCurrentDirectoryW(self, a):
        self._cwd = self._read_wstr(a[0]) or self._get_cwd()
        return 1

    def _full_path(self, path: str) -> str:
        if not path:
            return ""
        if len(path) >= 2 and path[1] == ":":
            return path
        if path.startswith("\\"):
            return "C:" + path
        return self._get_cwd().rstrip("\\") + "\\" + path

    def api_GetFullPathNameA(self, a):
        text = self._full_path(self._read_cstr(a[0]) if a[0] else "")
        if a[2]:
            self._write_cstr(a[2], text, max(1, int(a[1] or 260)))
        if a[3]:
            self._write_ptr(a[3], 0)
        return len(text)

    def api_GetFullPathNameW(self, a):
        text = self._full_path(self._read_wstr(a[0]) if a[0] else "")
        if a[2]:
            self._write_cstr(a[2], text, max(1, int(a[1] or 260)), wide=True)
        if a[3]:
            self._write_ptr(a[3], 0)
        return len(text)

    def _short_long_path(self, path: str, api: str, wide: bool, n: int, buf: int) -> int:
        if buf:
            self._write_cstr(buf, path, max(1, n), wide=wide)
        self._event("file", api, path, action="path", path=path)
        return len(path)

    def api_GetShortPathNameA(self, a):
        return self._short_long_path(self._read_cstr(a[0]) if a[0] else "", "GetShortPathNameA", False, int(a[1] or 260), a[2])

    def api_GetShortPathNameW(self, a):
        return self._short_long_path(self._read_wstr(a[0]) if a[0] else "", "GetShortPathNameW", True, int(a[1] or 260), a[2])

    def api_GetLongPathNameA(self, a):
        return self._short_long_path(self._read_cstr(a[0]) if a[0] else "", "GetLongPathNameA", False, int(a[1] or 260), a[2])

    def api_GetLongPathNameW(self, a):
        return self._short_long_path(self._read_wstr(a[0]) if a[0] else "", "GetLongPathNameW", True, int(a[1] or 260), a[2])

    def api_GetDriveTypeW(self, a):
        path = self._read_wstr(a[0]) if a[0] else ""
        self._event("file", "GetDriveTypeW", path, action="drive", path=path)
        return 3

    def api_GetDiskFreeSpaceA(self, a):
        if a[1]:
            self._write_u32(a[1], 8)
        if a[2]:
            self._write_u32(a[2], 512)
        if a[3]:
            self._write_u32(a[3], 0x100000)
        if a[4]:
            self._write_u32(a[4], 0x400000)
        return 1

    def _disk_free_ex(self, a) -> int:
        for ptr in a[1:4]:
            if ptr:
                self._write(ptr, (8 * 1024 * 1024 * 1024).to_bytes(8, "little"))
        return 1

    def api_GetDiskFreeSpaceExA(self, a):
        return self._disk_free_ex(a)

    def api_GetDiskFreeSpaceExW(self, a):
        return self._disk_free_ex(a)

    def api_GetLogicalDrives(self, a):
        return 0x0C  # C:, D:

    def _logical_drives(self, a, wide: bool, api: str) -> int:
        text = "C:\\\x00D:\\\x00\x00"
        buf = int(a[1] or 0)
        if buf:
            if wide:
                self._write(buf, "C:\\\x00D:\\\x00\x00".encode("utf-16-le") + b"\x00\x00")
            else:
                self._write(buf, text.encode("latin1"))
        self._event("file", api, "C:\\;D:\\", action="drives")
        return 8

    def api_GetLogicalDriveStringsA(self, a):
        return self._logical_drives(a, False, "GetLogicalDriveStringsA")

    def api_GetLogicalDriveStringsW(self, a):
        return self._logical_drives(a, True, "GetLogicalDriveStringsW")

    def api_FindFirstFileW(self, a):
        pat = self._read_wstr(a[0]) if a[0] else ""
        self._event("file", "FindFirstFileW", pat, action="find", path=pat)
        if a[1]:
            blob = bytearray(592)
            blob[0:4] = (0x80).to_bytes(4, "little")
            self._write(a[1], bytes(blob))
        return 0xD001

    def api_FindNextFileW(self, a):
        self._last_error = 18  # ERROR_NO_MORE_FILES：枚举结束，避免调用方检查 LastError 死循环
        return 0

    def _volume_info(self, a, wide: bool, api: str) -> int:
        if a[3]:
            self._write_u32(a[3], 0x12345678)
        if a[4]:
            self._write_u32(a[4], 255)
        if a[5]:
            self._write_u32(a[5], 0)
        if a[6] and a[7]:
            self._write_cstr(a[6], "NTFS", max(1, int(a[7])), wide=wide)
        return 1

    def api_GetVolumeInformationA(self, a):
        return self._volume_info(a, False, "GetVolumeInformationA")

    def api_GetVolumeInformationW(self, a):
        return self._volume_info(a, True, "GetVolumeInformationW")

    def api_SetVolumeLabelA(self, a):
        return 1

    def api_SetVolumeLabelW(self, a):
        return 1

    _KNOWN_DIRS = frozenset({
        "c:\\users\\analyst\\appdata\\local\\temp",
        "c:\\users\\public\\appdata\\local\\temp",
        "c:\\windows", "c:\\windows\\system32", "c:\\windows\\syswow64",
        "c:\\dreamav", "c:\\users", "c:\\users\\analyst",
        "c:\\users\\analyst\\appdata", "c:\\users\\analyst\\appdata\\local",
        "c:\\users\\analyst\\appdata\\roaming",
        "c:\\users\\analyst\\documents", "c:\\program files",
        "c:\\programdata",
    })

    @staticmethod
    def _norm_path_key(path: str) -> str:
        return (path or "").replace("/", "\\").rstrip("\\").lower()

    def _mark_virtual_dir(self, path: str) -> None:
        key = self._norm_path_key(path)
        if not key:
            return
        dirs = getattr(self, "_virtual_dirs", None)
        if dirs is None:
            dirs = set()
            self._virtual_dirs = dirs
        dirs.add(key)
        while "\\" in key:
            key = key.rsplit("\\", 1)[0]
            if len(key) <= 2:
                break
            dirs.add(key)

    def _is_known_dir(self, path: str) -> bool:
        key = self._norm_path_key(path)
        if not key:
            return False
        if key in self._KNOWN_DIRS:
            return True
        dirs = getattr(self, "_virtual_dirs", None)
        return bool(dirs and key in dirs)

    def _file_attrs_ex(self, a, wide: bool, api: str) -> int:
        path = self._read_wstr(a[0]) if wide and a[0] else (self._read_cstr(a[0]) if a[0] else "")
        key = path.replace("/", "\\").lower()
        dir_key = self._norm_path_key(path)
        is_dir = self._is_known_dir(path)
        exists = is_dir or key in self._virtual_files or key.rsplit("\\", 1)[-1] == (self.name or "").lower()
        self._event("file", api, path, action="stat", path=path)
        if not exists:
            self._last_error = 2
            return 0
        data = self._virtual_files.get(key)
        size = 0 if is_dir else (len(data) if data is not None else len(self.data))
        if a[2]:
            blob = bytearray(36)
            blob[0:4] = (0x10 if is_dir else 0x80).to_bytes(4, "little")
            blob[28:32] = ((size >> 32) & 0xFFFFFFFF).to_bytes(4, "little")
            blob[32:36] = (size & 0xFFFFFFFF).to_bytes(4, "little")
            self._write(a[2], bytes(blob))
        return 1

    def api_GetFileAttributesExA(self, a):
        return self._file_attrs_ex(a, False, "GetFileAttributesExA")

    def api_GetFileAttributesExW(self, a):
        return self._file_attrs_ex(a, True, "GetFileAttributesExW")

    def api_HeapValidate(self, a):
        return 1

    def api_SetThreadPriority(self, a):
        return 1

    def api_GetThreadPriority(self, a):
        return 0

    def api_SwitchToThread(self, a):
        # 让出时间片属于线程调度等待（可观察为等待事件），不是规避型 API 空转；
        # 与 Sleep/WaitFor* 一样记录等待事件，避免正常多线程程序等待工作线程时被
        # 误判为刷屏死循环。
        self._event("wait", "SwitchToThread", "让出时间片等待线程调度", action="yield")
        self._flush_pending_thread(1, 0)
        return 1

    def api_TryEnterCriticalSection(self, a):
        return 1

    def api_GetNativeSystemInfo(self, a):
        if a[0]:
            blob = bytearray(48)
            blob[0:2] = (0).to_bytes(2, "little")  # PROCESSOR_ARCHITECTURE_INTEL
            blob[4:8] = (4096).to_bytes(4, "little")
            blob[8:12] = (0x10000).to_bytes(4, "little")
            blob[12:16] = (0x7FFEFFFF).to_bytes(4, "little")
            blob[20:24] = (1).to_bytes(4, "little")
            blob[24:28] = (586).to_bytes(4, "little")
            blob[28:32] = (0x10000).to_bytes(4, "little")
            blob[32:36] = (0x10000).to_bytes(4, "little")
            self._write(a[0], bytes(blob))
        return 0

    def api_GetSystemTimes(self, a):
        for ptr in a[:3]:
            if ptr:
                self._write(ptr, (self._virtual_ms * 10000).to_bytes(8, "little"))
        return 1

    def _filetime_copy(self, a, api: str) -> int:
        if a[0] and a[1]:
            self._write(a[1], self._read(a[0], 8) or bytes(8))
        return 1

    def api_FileTimeToLocalFileTime(self, a):
        return self._filetime_copy(a, "FileTimeToLocalFileTime")

    def api_LocalFileTimeToFileTime(self, a):
        return self._filetime_copy(a, "LocalFileTimeToFileTime")

    def api_CompareFileTime(self, a):
        left = int.from_bytes(self._read(a[0], 8) or bytes(8), "little") if a[0] else 0
        right = int.from_bytes(self._read(a[1], 8) or bytes(8), "little") if a[1] else 0
        return (left > right) - (left < right)

    def api_GetThreadTimes(self, a):
        for ptr in a[1:5]:
            if ptr:
                self._write(ptr, bytes(8))
        return 1

    def api_DllFunctionCall(self, a):
        """VB6 Declare 调用：描述符前两个 DWORD 是 DLL 名与函数名的 ANSI 指针。"""
        ptr = int(a[0]) if a else 0
        dll_name = ""
        func_name = ""
        if ptr:
            dll_name = self._read_cstr(self._read_u32(ptr), 128)
            func_name = self._read_cstr(self._read_u32(ptr + 4), 128)
        if not func_name:
            return 0
        key = f"VB:{dll_name}!{func_name}" if dll_name else f"VB:{func_name}"
        cached = getattr(self, "_vb_dllcall_cache", None)
        if cached is None:
            cached = {}
            self._vb_dllcall_cache = cached
        stub = cached.get(key)
        if stub is None:
            stub = self._stub_for(func_name)
            cached[key] = stub
        self._event("resolve", "DllFunctionCall", f"{dll_name}!{func_name}", api_name=func_name, module=dll_name)
        return stub

    # ---- r12f: 高频繁 GUI/控制台/CRT/进程查询桩（正确清理栈并把循环带出） ----

    def api_CharLowerBuffA(self, a):
        ptr, count = int(a[0] or 0), int(a[1] or 0)
        if not ptr or count <= 0:
            return 0
        n = min(count, 4096)
        raw = self._read(ptr, n)
        if raw:
            self._write(ptr, raw.lower())
        return n

    def api_CharUpperBuffA(self, a):
        ptr, count = int(a[0] or 0), int(a[1] or 0)
        if not ptr or count <= 0:
            return 0
        n = min(count, 4096)
        raw = self._read(ptr, n)
        if raw:
            self._write(ptr, raw.upper())
        return n

    def api_GlobalReAlloc(self, a):
        old, size = int(a[0] or 0), int(a[1] or 0)
        if size <= 0 or size > ALLOC_SINGLE_LIMIT:
            return 0
        info = self._alloc_containing(old) if old else None
        if info and info[1] >= size:
            return old
        base = self._alloc(size)
        if not base:
            return 0
        if old:
            copy_size = min(size, info[1] if info else size)
            data = self._read(old, copy_size)
            if data:
                self._write(base, data)
        if info:
            # GlobalReAlloc 成功时旧块失效：释放旧映射，避免反复增长吃光内存上限。
            old_base, old_size = info
            try:
                if self._uc is not None:
                    self._uc.mem_unmap(old_base, old_size)
            except UcError:
                pass
            self._allocs.pop(old_base, None)
            self._alloc_total = max(0, self._alloc_total - old_size)
            self._alloc_prot.pop(old_base, None)
            for page in range(old_base, old_base + old_size, PAGE):
                self._page_owner.pop(page, None)
        self._event("memory", "GlobalReAlloc", f"size=0x{size:x}", addr=base, size=size)
        return base

    def api_GetProcessHandleCount(self, a):
        if a[1]:
            self._write_u32(a[1], 5)
        return 1

    def api_SetProcessAffinityMask(self, a):
        return 1

    def api_GetProcessAffinityMask(self, a):
        mask = 0xF if self.is64 else 1
        if a[1]:
            self._write_ptr(a[1], mask)
        if a[2]:
            self._write_ptr(a[2], mask)
        return 1

    def api_RegEnumKeyA(self, a):
        return 259  # ERROR_NO_MORE_ITEMS：枚举循环正常退出

    def api_RegEnumKeyW(self, a):
        return 259

    def api_VirtualLock(self, a):
        return 1

    def api_VirtualUnlock(self, a):
        return 1

    def api_GetKeyState(self, a):
        return 0

    def api_GetClipboardOwner(self, a):
        return 0x1001

    def api_SetMenuContextHelpId(self, a):
        return 1

    def api_GetMenuContextHelpId(self, a):
        return 0

    def api_GetStringTypeExW(self, a):
        if a[4] and int(a[3] or 0) > 0:
            n = min(int(a[3]), 4096)
            self._write(a[4], bytes(n * 2))
        return 1

    def _prop_key(self, v: int) -> str:
        return f"#{v}" if 0 < v <= 0xFFFF else f"s{v}"

    def api_SetPropW(self, a):
        hwnd, name, val = int(a[0] or 0), int(a[1] or 0), int(a[2] or 0)
        w = self._windows.get(hwnd)
        if not w:
            return 0
        props = w.setdefault("props", {})
        key = self._prop_key(name)
        if key.startswith("s"):
            key = "s:" + (self._read_wstr(name) if name > 0xFFFF else "")
        old = props.get(key, 0)
        props[key] = val
        return old

    def api_SetPropA(self, a):
        hwnd, name, val = int(a[0] or 0), int(a[1] or 0), int(a[2] or 0)
        w = self._windows.get(hwnd)
        if not w:
            return 0
        props = w.setdefault("props", {})
        key = self._prop_key(name)
        if key.startswith("s"):
            key = "s:" + (self._read_cstr(name) if name > 0xFFFF else "")
        old = props.get(key, 0)
        props[key] = val
        return old

    def api_GetPropW(self, a):
        hwnd, name = int(a[0] or 0), int(a[1] or 0)
        w = self._windows.get(hwnd)
        if not w:
            return 0
        key = self._prop_key(name)
        if key.startswith("s"):
            key = "s:" + (self._read_wstr(name) if name > 0xFFFF else "")
        return int((w.get("props") or {}).get(key, 0))

    def api_GetPropA(self, a):
        hwnd, name = int(a[0] or 0), int(a[1] or 0)
        w = self._windows.get(hwnd)
        if not w:
            return 0
        key = self._prop_key(name)
        if key.startswith("s"):
            key = "s:" + (self._read_cstr(name) if name > 0xFFFF else "")
        return int((w.get("props") or {}).get(key, 0))

    def api_RemovePropW(self, a):
        hwnd, name = int(a[0] or 0), int(a[1] or 0)
        w = self._windows.get(hwnd)
        if not w:
            return 0
        key = self._prop_key(name)
        if key.startswith("s"):
            key = "s:" + (self._read_wstr(name) if name > 0xFFFF else "")
        return int((w.get("props") or {}).pop(key, 0))

    def api_RemovePropA(self, a):
        hwnd, name = int(a[0] or 0), int(a[1] or 0)
        w = self._windows.get(hwnd)
        if not w:
            return 0
        key = self._prop_key(name)
        if key.startswith("s"):
            key = "s:" + (self._read_cstr(name) if name > 0xFFFF else "")
        return int((w.get("props") or {}).pop(key, 0))

    def api_SetCaretPos(self, a):
        return 1

    def api_GetCaretPos(self, a):
        if a[0]:
            self._write(a[0], (100).to_bytes(4, "little") + (100).to_bytes(4, "little"))
        return 1

    def api_GetConsoleCP(self, a):
        return 437

    def api_GetConsoleOutputCP(self, a):
        return 437

    def api_GetConsoleMode(self, a):
        if a[1]:
            self._write_u32(a[1], 7)
        return 1

    def api_SetConsoleMode(self, a):
        return 1

    def api_GetMessageTime(self, a):
        return (12345 + int(getattr(self, "_virtual_ms", 0))) & 0x7FFFFFFF

    def api_GetMessagePos(self, a):
        return (100 | (100 << 16)) & 0xFFFFFFFF

    def _clear_win_struct(self, ptr: int, size: int) -> bytearray:
        blob = bytearray(size)
        if ptr:
            raw = self._read(ptr, 4)
            if raw and len(raw) == 4:
                cb = int.from_bytes(raw, "little")
                if 0 < cb <= 4096:
                    blob[0:4] = cb.to_bytes(4, "little")
        return blob

    def api_GetCursorInfo(self, a):
        ptr = int(a[0] or 0)
        if ptr:
            blob = self._clear_win_struct(ptr, 24 if self.is64 else 20)
            blob[4:8] = (1).to_bytes(4, "little")  # CURSOR_SHOWING
            if self.is64:
                blob[8:16] = (0x1001).to_bytes(8, "little")
                blob[16:20] = (100).to_bytes(4, "little")
                blob[20:24] = (100).to_bytes(4, "little")
            else:
                blob[8:12] = (0x1001).to_bytes(4, "little")
                blob[12:16] = (100).to_bytes(4, "little")
                blob[16:20] = (100).to_bytes(4, "little")
            self._write(ptr, bytes(blob))
        return 1

    def api_GetMenuInfo(self, a):
        ptr = int(a[1] or 0)
        if ptr:
            self._write(ptr, bytes(self._clear_win_struct(ptr, 40 if self.is64 else 28)))
        return 1

    def api_GetMenuBarInfo(self, a):
        ptr = int(a[3] or 0)
        if ptr:
            blob = self._clear_win_struct(ptr, 48 if self.is64 else 32)
            if self.is64:
                blob[24:32] = (0x2001).to_bytes(8, "little")
                blob[32:40] = (0x1001).to_bytes(8, "little")
            else:
                blob[20:24] = (0x2001).to_bytes(4, "little")
                blob[24:28] = (0x1001).to_bytes(4, "little")
            self._write(ptr, bytes(blob))
        return 1

    def api_GetListBoxInfo(self, a):
        return 0

    def api_GetComboBoxInfo(self, a):
        ptr = int(a[1] or 0)
        if ptr:
            blob = self._clear_win_struct(ptr, 72 if self.is64 else 52)
            if self.is64:
                blob[48:56] = (0x1001).to_bytes(8, "little")
                blob[56:64] = (0x1002).to_bytes(8, "little")
                blob[64:72] = (0x1003).to_bytes(8, "little")
            else:
                blob[40:44] = (0x1001).to_bytes(4, "little")
                blob[44:48] = (0x1002).to_bytes(4, "little")
                blob[48:52] = (0x1003).to_bytes(4, "little")
            self._write(ptr, bytes(blob))
        return 1

    def api_GetMenuItemID(self, a):
        return 0xFFFFFFFF

    def api_GetBitmapBits(self, a):
        count = int(a[1] or 0)
        ptr = int(a[2] or 0)
        if ptr and count > 0:
            self._write(ptr, bytes(min(count, 16 * 1024 * 1024)))
        return count

    def api_NtFlushInstructionCache(self, a):
        return 0

    def api_FindClose(self, a):
        return 1

    def api_GetStretchBltMode(self, a):
        return 1

    def api_wglCopyContext(self, a):
        return 0

    def api_ActivateKeyboardLayout(self, a):
        return 0

    def api_SysReAllocStringLen(self, a):
        # HRESULT? 实际是 INT (TRUE=1)：把 *pbstr 替换为长度 len 的新 BSTR，
        # 从 psz 拷贝 len 个 UTF-16 字符（psz 可为 NULL → 全 0）。
        if len(a) < 3:
            return 0
        pbstr, src, length = int(a[0] or 0), int(a[1] or 0), min(int(a[2] or 0), 0x10000)
        raw = b""
        if src and length > 0:
            raw = self._read(src, length * 2) or b""
        if len(raw) < length * 2:
            raw += b"\x00" * (length * 2 - len(raw))
        new_ptr = self._alloc_bstr(raw[: length * 2])
        if not new_ptr:
            return 0
        if pbstr:
            try:
                self._write_ptr(pbstr, new_ptr)
            except Exception:
                return 0
        return 1

    def api____mb_cur_max_func(self, a):
        return 1

    def api____lc_codepage_func(self, a):
        return 1252

    def api_mbrtowc(self, a):
        pwc, src, count = int(a[0] or 0), int(a[1] or 0), int(a[2] or 0)
        if not src:
            return 0
        if count <= 0:
            return 0xFFFFFFFF
        raw = self._read(src, 1)
        if not raw:
            return 0xFFFFFFFF
        byte = raw[0]
        if pwc:
            self._write(pwc, byte.to_bytes(2, "little"))
        return 0 if byte == 0 else 1

    def api_wcrtomb(self, a):
        dst = int(a[0] or 0)
        if not dst:
            return 1
        code = int(a[1] or 0) & 0x7F
        self._write(dst, bytes((code,)))
        return 1

    def api_wctype(self, a):
        return 0

    def api___acrt_iob_func(self, a):
        cache = getattr(self, "_fake_iob", None)
        if cache is None:
            base = self._alloc(0x400)
            cache = (base,)
            self._fake_iob = cache
        base = cache[0]
        if not base:
            return 0
        index = int(a[0] or 0) & 0xFF
        return base + index * 0x100 if index < 4 else base

    def api_rand_s(self, a):
        state = (getattr(self, "_rand_state", 1) * 1103515245 + 12345) & 0x7FFFFFFF
        self._rand_state = state
        value = ((state << 16) | (state & 0xFFFF)) & 0xFFFFFFFF
        if a[0]:
            self._write_u32(a[0], value)
        return 0

    def api_setvbuf(self, a):
        return 0

    def api__set_invalid_parameter_handler(self, a):
        return 0

    # ---- r12h：系统随机/版本/线程属性/UI/路径/CLR 等高频未建模 API ----
    def api_SystemFunction036(self, a):
        # BOOLEAN SystemFunction036(PVOID buf, ULONG len)：RtlGenRandom，必须填充并返回 TRUE，
        # 否则调用方拿到全零/未初始化缓冲区后做指针运算会空指针崩溃。
        buf = int(a[0] or 0)
        length = int(a[1] or 0) & 0xFFFFFFFF
        if buf and length:
            n = min(length, 0x10000)
            self._write(buf, bytes(((index * 73 + 41) & 0xFF) for index in range(n)))
        return 1

    def api_RtlGetNtVersionNumbers(self, a):
        for idx, val in ((0, 10), (1, 0), (2, 19045 | 0xF0000000)):
            ptr = int(a[idx] or 0) if idx < len(a) else 0
            if ptr:
                self._write_u32(ptr, val)
        return 0

    def api_RtlPcToFileHeader(self, a):
        pc = int(a[0] or 0)
        out = int(a[1] or 0)
        base = self.image_base if self.image_base <= pc < self.image_base + self.image_size else 0
        if out:
            self._write_ptr(out, base)
        return base

    def api_NtWaitForSingleObject(self, a):
        if self._wait_advance_timer(a[0]):
            self._flush_pending_thread(0, 3)
            return 0
        self._flush_pending_thread(0, 3)
        return 0

    def api_SetThreadStackGuarantee(self, a):
        if a[0]:
            self._write_u32(a[0], 0x100000)
        return 1

    def api_SetThreadDescription(self, a):
        return 0

    def api_GetThreadId(self, a):
        return 0x1094

    def api_GetTempPath2W(self, a):
        path = "C:\\Users\\analyst\\AppData\\Local\\Temp\\"
        n = int(a[0] or 0)
        buf = int(a[1] or 0)
        if buf and n:
            self._write_cstr(buf, path, n, wide=True)
        return len(path)

    def api_WriteConsoleW(self, a):
        nchars = int(a[2] or 0)
        text = self._read_wstr(int(a[1] or 0), min(nchars, 120)) if a[1] else ""
        count = getattr(self, "_console_output_events", 0)
        if count < 4:
            self._console_output_events = count + 1
            self._event("console", "WriteConsoleW", text[:160], text=text[:160])
        if a[3]:
            self._write_u32(a[3], nchars & 0xFFFFFFFF)
        return 1

    def api_CommandLineToArgvW(self, a):
        if a[1]:
            self._write_u32(a[1], 1)
        cached = getattr(self, "_argvw_arr", 0)
        if not cached:
            cached = self._alloc(0x40)
            name_ptr = self._alloc(0x200)
            if cached and name_ptr:
                self._write_cstr(name_ptr, f"C:\\dreamav\\{self.name}", 250, wide=True)
                self._write_ptr(cached, name_ptr)
                self._write_ptr(cached + (8 if self.is64 else 4), 0)
                self._argvw_arr = cached
        return cached

    def api_GetCursorPos(self, a):
        if a[0]:
            self._write_u32(a[0], 640)
            self._write_u32(a[0] + 4, 480)
        return 1

    def api_CreatePopupMenu(self, a):
        return 0x5001

    def api_DestroyMenu(self, a):
        return 1

    def api_MapVirtualKeyW(self, a):
        return 0x41

    def api_MapVirtualKeyA(self, a):
        return 0x41

    def api_GetKeyboardLayoutList(self, a):
        if int(a[0] or 0) > 0 and a[1]:
            self._write_u32(a[1], 0x04090409)
        return 1

    def api_LoadBitmapA(self, a):
        return 0x6001

    def api_LoadBitmapW(self, a):
        return 0x6001

    def api_CreateFontIndirectA(self, a):
        return 0x6002

    def api_CreateFontIndirectW(self, a):
        return 0x6002

    def api_ImageList_Add(self, a):
        return 0

    def api_DestroyIcon(self, a):
        return 1

    def api_DestroyCursor(self, a):
        return 1

    def api_GetCapture(self, a):
        return 0

    def api_GetDoubleClickTime(self, a):
        return 500

    def api_LocalReAlloc(self, a):
        handle = int(a[0] or 0)
        size = int(a[2] or 0)
        if handle:
            return handle
        return self._alloc(max(0x10, min(size, 0x100000))) if size else 0

    def api_PathUndecorateW(self, a):
        return 0

    def api_PathUndecorateA(self, a):
        return 0

    def api_WaitNamedPipeA(self, a):
        return 1

    def api_WaitNamedPipeW(self, a):
        return 1

    def api_AnyPopup(self, a):
        return 0

    def api_ObjectPrivilegeAuditAlarmW(self, a):
        return 1

    def api_ObjectPrivilegeAuditAlarmA(self, a):
        return 1

    def api_CLRCreateInstance(self, a):
        # 没有真实 CLR：返回 E_FAIL 并清空输出指针，避免调用方对空对象调用虚表。
        if len(a) > 2 and a[2]:
            self._write_ptr(a[2], 0)
        return 0x80004005

    def api_CorBindToRuntimeEx(self, a):
        if len(a) > 5 and a[5]:
            self._write_ptr(a[5], 0)
        return 0x80004005

    def api_CoCreateInstance(self, a):
        if self._fake_com_clsid_supported(int(a[0] or 0)):
            obj = self._fake_com_object()
            if obj and len(a) > 4 and a[4]:
                self._write_ptr(a[4], obj)
                return 0
        if len(a) > 4 and a[4]:
            self._write_ptr(a[4], 0)
        return 0x80040154  # REGDB_E_CLASSNOTREG

    def api_SetEnvironmentVariableW(self, a):
        return 1

    def api_SetEnvironmentVariableA(self, a):
        return 1

    def api_SetDllDirectoryW(self, a):
        return 1

    def api_SetProcessDEPPolicy(self, a):
        return 1

    def api_GetSystemDEPPolicy(self, a):
        return 2

    def api_Wow64DisableWow64FsRedirection(self, a):
        if a[0]:
            self._write_ptr(a[0], 0)
        return 1

    def api_Wow64RevertWow64FsRedirection(self, a):
        return 1

    def api_SetThreadErrorMode(self, a):
        if a[1]:
            self._write_u32(a[1], 0)
        return 1

    def api_GetFileVersionInfoSizeW(self, a):
        if a[1]:
            self._write_u32(a[1], 0)
        return 0

    def api_GetFileVersionInfoSizeExW(self, a):
        if a[2]:
            self._write_u32(a[2], 0)
        return 0

    # ---- r12h：CRT 扩展（cdecl）----
    def api___iob_func(self, a):
        base = getattr(self, "_fake_iob_base", 0)
        if not base:
            base = self._alloc(0x400) or 0
            self._fake_iob_base = base
        return base

    def _acmdln_slot(self, wide: bool) -> int:
        attr = "_acmdln_w_slot" if wide else "_acmdln_a_slot"
        slot = getattr(self, attr, 0)
        if not slot:
            text = self._alloc(0x400)
            slot = self._alloc(0x20)
            if text and slot:
                self._write_cstr(text, f"C:\\dreamav\\{self.name}", 300, wide=wide)
                self._write_ptr(slot, text)
                setattr(self, attr, slot)
            else:
                slot = 0
        return slot

    def api___p__acmdln(self, a):
        return self._acmdln_slot(False)

    def api___p__wcmdln(self, a):
        return self._acmdln_slot(True)

    def _fill_stat_buf(self, buf: int, *, wide64: bool = False) -> None:
        if not buf:
            return
        # 只能写调用方分配的 struct 大小：写超会把栈上的返回地址清零/覆盖，
        # 导致函数 ret 跳到 0 并被误判为样本异常。x86 下 struct _stat 为 0x24、
        # struct _stat64 为 0x38；x64 下 struct _stat 为 0x30、_stat64 为 0x38。
        size = 0x38 if wide64 else (0x30 if self.is64 else 0x24)
        self._write(buf, bytes(size))
        self._write_u32(buf + 6, 0x8180)  # st_mode: _S_IFREG | _S_IREAD | _S_IWRITE
        self._write_u32(buf + (0x18 if wide64 else 0x14), 1024)  # st_size

    def api__stat(self, a):
        self._fill_stat_buf(int(a[1] or 0))
        return 0

    def api__stat64(self, a):
        self._fill_stat_buf(int(a[1] or 0), wide64=True)
        return 0

    def api__fstat(self, a):
        self._fill_stat_buf(int(a[1] or 0))
        return 0

    def api__fstat64(self, a):
        self._fill_stat_buf(int(a[1] or 0), wide64=True)
        return 0

    def api__open_osfhandle(self, a):
        return 3

    def api__get_osfhandle(self, a):
        return 0x900

    def api__fdopen(self, a):
        fd = int(a[0] or 0)
        return self._crt_file_new(f"fd_{fd}", b"") or 0

    def api__fileno(self, a):
        return 3

    def api__setmode(self, a):
        return 0

    def api__close(self, a):
        return 0

    def api__lseek(self, a):
        return 0

    def api__isatty(self, a):
        return 0

    def api__commit(self, a):
        return 0

    def api__errno(self, a):
        return self._scratch_ptr("errno", 4)

    def api__lopen(self, a):
        path = self._read_cstr(a[0]) if a[0] else ""
        mode = int(a[1] or 0)
        if path and not self._dos_device_path_exists(path):
            self._last_error = 2
            self._event("file", "_lopen", f"打开设备 {path}（设备不存在）", action="open", path=path)
            return 0xFFFFFFFF
        base = path.replace("/", "\\").rsplit("\\", 1)[-1].lower()
        vkey = path.replace("/", "\\").lower()
        data = b""
        if path and base and base == (self.name or "").lower():
            data = bytes(self.data or b"")
        elif path and vkey in self._virtual_files:
            data = bytes(self._virtual_files.get(vkey) or b"")
        files = getattr(self, "_lopen_files", None)
        if files is None:
            files = {}
            self._lopen_files = files
        fd = 0x300 + len(files)
        files[fd] = {"name": path, "data": data, "pos": 0, "mode": mode}
        self._event("file", "_lopen", f"打开 {path or '(空路径)'} mode={mode}", action="open", path=path)
        return fd

    def api__lread(self, a):
        fd = int(a[0] or 0)
        buf = int(a[1] or 0)
        count = max(0, min(int(a[2] or 0), self.budget.max_file_bytes))
        info = getattr(self, "_lopen_files", {}).get(fd)
        if info is None or not buf or count <= 0:
            return 0
        data = info["data"]
        pos = int(info.get("pos") or 0)
        chunk = data[pos : pos + count]
        if chunk:
            self._write(buf, chunk)
        info["pos"] = pos + len(chunk)
        return len(chunk)

    def api__lwrite(self, a):
        fd = int(a[0] or 0)
        buf = int(a[1] or 0)
        count = max(0, min(int(a[2] or 0), self.budget.max_file_bytes))
        info = getattr(self, "_lopen_files", {}).get(fd)
        if info is None or count <= 0:
            return 0
        chunk = self._read(buf, count) if buf else b""
        chunk = chunk[:count]
        info["data"] = bytes(info.get("data") or b"") + chunk
        if info.get("name"):
            self._virtual_files[str(info["name"]).replace("/", "\\").lower()] = info["data"]
        self._event(
            "file", "_lwrite",
            f"写入 {len(chunk)} 字节到 {info.get('name','')}",
            action="write", path=info.get("name", ""), size=len(chunk),
            starts_mz=chunk[:2] == b"MZ", starts_pe=chunk[:2] != b"MZ" and b"PE\x00\x00" in chunk[:4096],
        )
        return len(chunk)

    def api__lclose(self, a):
        files = getattr(self, "_lopen_files", None)
        if files is not None:
            files.pop(int(a[0] or 0), None)
        return 0

    def api_setbuf(self, a):
        return 0

    def api_ungetc(self, a):
        value = int(a[0] or 0) & 0xFFFFFFFF
        return value

    def api_WriteConsoleA(self, a):
        text = self._read_cstr(int(a[1] or 0), min(int(a[2] or 0), 120)) if a[1] else ""
        count = getattr(self, "_console_output_events", 0)
        if count < 4:
            self._console_output_events = count + 1
            self._event("console", "WriteConsoleA", text[:160], text=text[:160])
        if a[3]:
            self._write_u32(a[3], int(a[2] or 0) & 0xFFFFFFFF)
        return 1

    def api__controlfp_s(self, a):
        if a[0]:
            self._write_u32(a[0], 0)
        if a[2]:
            self._write_u32(a[2], 0)
        return 0

    def api__fpreset(self, a):
        return 0

    def api__clearfp(self, a):
        return 0

    def api__statusfp(self, a):
        return 0

    def api__invalid_parameter_noinfo(self, a):
        return 0

    def api__invalid_parameter_noinfo_noreturn(self, a):
        return 0

    def api__amsg_exit(self, a):
        return 0

    # ---- r12h 第二批：GDI/菜单/窗口/系统策略/SCM/CRT 杂项 ----
    def api_DeleteDC(self, a):
        return 1

    def api_LoadImageA(self, a):
        return 0x6003

    def api_LoadImageW(self, a):
        return 0x6003

    def api_GetIconInfo(self, a):
        if a[1]:
            self._write(a[1], bytes(0x20 if self.is64 else 0x14))
        return 1

    def api_GlobalDeleteAtom(self, a):
        return 0

    def api_strncpy(self, a):
        dst = int(a[0] or 0)
        src = int(a[1] or 0)
        n = min(int(a[2] or 0), 0x100000)
        if not dst:
            return 0
        if n <= 0:
            return dst
        raw = self._read(src, n) if src else b""
        end = raw.find(b"\0")
        chunk = raw[: end + 1] if end >= 0 else raw[:n]
        if len(chunk) < n:
            chunk = chunk + b"\0" * (n - len(chunk))
        self._write(dst, chunk[:n])
        return dst

    def api_wvsprintfW(self, a):
        out = int(a[0] or 0)
        fmt = self._read_wstr(a[1]) if a[1] else ""
        text = fmt[:512]
        if out:
            self._write_cstr(out, text, max(1, len(text) + 1), wide=True)
        return len(text)

    def api_wvsprintfA(self, a):
        out = int(a[0] or 0)
        fmt = self._read_cstr(a[1]) if a[1] else ""
        text = fmt[:512]
        if out:
            self._write_cstr(out, text, max(1, len(text) + 1))
        return len(text)

    def api_wvnsprintfA(self, a):
        # SHLWAPI!wvnsprintfA(dst, cch, fmt, va_list)
        out = int(a[0] or 0)
        cch = int(a[1] or 0)
        fmt = self._read_cstr(a[2]) if a[2] else ""
        va = int(a[3] or 0)
        limit = max(1, min(cch if cch > 0 else 1024, 4096))
        text = self._format_c(fmt, va, default_wide=False, max_out=limit)
        if out and cch > 0:
            self._write_cstr(out, text[: cch - 1], cch)
        return len(text) if cch <= 0 or len(text) < cch else -1

    def api_wvnsprintfW(self, a):
        out = int(a[0] or 0)
        cch = int(a[1] or 0)
        fmt = self._read_wstr(a[2]) if a[2] else ""
        va = int(a[3] or 0)
        limit = max(1, min(cch if cch > 0 else 1024, 4096))
        text = self._format_c(fmt, va, default_wide=True, max_out=limit)
        if out and cch > 0:
            self._write_cstr(out, text[: cch - 1], cch, wide=True)
        return len(text) if cch <= 0 or len(text) < cch else -1

    def api_RtlDecompressBuffer(self, a):
        # NTSTATUS RtlDecompressBuffer(fmt, out, out_len, in, in_len, final_len*)
        fmt = int(a[0] or 0) & 0xFFFF
        out_buf = int(a[1] or 0)
        out_len = int(a[2] or 0)
        in_buf = int(a[3] or 0)
        in_len = int(a[4] or 0)
        final_ptr = int(a[5] or 0)
        if not out_buf or not in_buf or in_len <= 0 or in_len > 0x2000000 or out_len <= 0:
            return 0xC0000001
        try:
            comp = bytes(self._uc.mem_read(in_buf, in_len))
        except Exception:
            return 0xC0000001
        out = bytearray()
        if (fmt & 0xFF) == 0x02:  # LZNT1（可能带 COMPRESSION_ENGINE_MAXIMUM 0x100）
            pos = 0
            limit = min(out_len, 0x4000000)
            while pos + 2 <= len(comp) and len(out) < limit:
                hdr = struct.unpack_from("<H", comp, pos)[0]
                pos += 2
                if hdr == 0:
                    break
                size = (hdr & 0xFFF) + 1
                chunk = comp[pos:pos + size]
                pos += size
                if not (hdr & 0x8000):
                    out.extend(chunk[: max(0, limit - len(out))])
                    continue
                co = bytearray()
                p = 0
                clen = len(chunk)
                while p < clen and len(co) < 4096:
                    flags = chunk[p]
                    p += 1
                    for bit in range(8):
                        if p >= clen:
                            break
                        if flags & (1 << bit):
                            if p + 2 > clen:
                                break
                            tok = chunk[p] | (chunk[p + 1] << 8)
                            p += 2
                            u = len(co) - 1
                            if u < 16:
                                lm, ds = 0x0FFF, 12
                            elif u < 32:
                                lm, ds = 0x07FF, 11
                            elif u < 64:
                                lm, ds = 0x03FF, 10
                            elif u < 128:
                                lm, ds = 0x01FF, 9
                            elif u < 256:
                                lm, ds = 0x00FF, 8
                            elif u < 512:
                                lm, ds = 0x007F, 7
                            elif u < 1024:
                                lm, ds = 0x003F, 6
                            elif u < 2048:
                                lm, ds = 0x001F, 5
                            else:
                                lm, ds = 0x000F, 4
                            ln = (tok & lm) + 3
                            disp = (tok >> ds) + 1
                            if disp <= len(co):
                                if disp >= ln:
                                    co.extend(co[-disp:][:ln])
                                else:
                                    for _ in range(ln):
                                        co.append(co[-disp])
                            else:
                                co.extend(b"\0" * ln)
                        else:
                            co.append(chunk[p])
                            p += 1
                out.extend(co[: max(0, limit - len(out))])
        elif (fmt & 0xFF) in (0x03, 0x04):
            # XPRESS / XPRESS_HUFF：纯 LZ77（不支持位流 Huffman）最小解码，失败时返回错误
            out = bytearray(comp[: min(len(comp), out_len)])
        else:
            return 0xC0000001
        try:
            if out:
                self._write(out_buf, bytes(out[:out_len]))
            if final_ptr:
                self._write(final_ptr, struct.pack("<I", len(out)))
        except Exception:
            return 0xC0000001
        return 0

    def api_GetMenu(self, a):
        return 0x5002

    def api_GetSystemMenu(self, a):
        return 0x5003

    def api_GetMenuItemCount(self, a):
        return 0

    def api_GetMenuItemInfoA(self, a):
        return 0

    def api_GetMenuItemInfoW(self, a):
        return 0

    def api_GetMenuStringA(self, a):
        return 0

    def api_GetMenuStringW(self, a):
        return 0

    def api_GetMenuState(self, a):
        return 0

    def api_DeleteMenu(self, a):
        return 1

    def api_SetClassLongA(self, a):
        return 0

    def _make_dialog_window(self, proc: int, parent: int, title: str = "") -> int:
        hwnd = self._win_next_hwnd
        self._win_next_hwnd += 1
        self._windows[hwnd] = {
            "class": "#32770", "proc": int(proc or 0), "text": title, "style": 0,
            "parent": int(parent or 0) if int(parent or 0) in self._windows else 0,
            "id": 0, "children": [], "attrs": {},
        }
        return hwnd

    @staticmethod
    def _parse_dialog_template(raw: bytes) -> dict[str, Any]:
        """解析标准 DLGTEMPLATE / DLGTEMPLATEEX，还原标题与控件 ID/文本。"""
        out: dict[str, Any] = {"title": "", "items": [], "style": 0}
        if len(raw) < 18:
            return out

        def read_sz_or_ord(off: int) -> tuple[str, int]:
            if off + 2 > len(raw):
                return "", len(raw)
            v = struct.unpack_from("<H", raw, off)[0]
            if v == 0:
                return "", off + 2
            if v == 0xFFFF:
                if off + 4 > len(raw):
                    return "", len(raw)
                return f"#{struct.unpack_from('<H', raw, off + 2)[0]}", off + 4
            end = off
            while end + 1 < len(raw) and raw[end:end + 2] != b"\0\0":
                end += 2
            text = raw[off:end].decode("utf-16le", "replace")
            return text, min(end + 2, len(raw))

        is_ex = struct.unpack_from("<H", raw, 0)[0] == 1 and struct.unpack_from("<H", raw, 2)[0] == 0xFFFF
        if is_ex:
            if len(raw) < 26:
                return out
            _ver, _sig, _help, _exstyle, style, count, _x, _y, _cx, _cy = struct.unpack_from(
                "<HHIIIIhhhh", raw, 0
            )
            off = 26
        else:
            style, _exstyle, count, _x, _y, _cx, _cy = struct.unpack_from("<IIHhhhh", raw, 0)
            off = 18
        out["style"] = int(style)
        _menu, off = read_sz_or_ord(off)
        _cls, off = read_sz_or_ord(off)
        title, off = read_sz_or_ord(off)
        out["title"] = title
        if style & 0x48:  # DS_SETFONT / DS_SHELLFONT
            if is_ex:
                if off + 6 <= len(raw):
                    off += 6  # pointsize, weight, italic, charset
                    _font, off = read_sz_or_ord(off)
            else:
                if off + 2 <= len(raw):
                    off += 2  # pointsize
                    end = raw.find(b"\0", off)
                    off = len(raw) if end < 0 else end + 1
        off = (off + 3) & ~3
        for _ in range(min(int(count or 0), 64)):
            off = (off + 3) & ~3
            try:
                if is_ex:
                    if off + 24 > len(raw):
                        break
                    _help, exstyle, ist, _ix, _iy, _icx, _icy, cid = struct.unpack_from("<IIIhhhhI", raw, off)
                    off += 24
                else:
                    if off + 18 > len(raw):
                        break
                    ist, exstyle, _ix, _iy, _icx, _icy, cid = struct.unpack_from("<IIhhhhH", raw, off)
                    off += 18
                cls, off = read_sz_or_ord(off)
                text, off = read_sz_or_ord(off)
                if off + 2 > len(raw):
                    break
                extra = struct.unpack_from("<H", raw, off)[0]
                off += 2 + max(0, int(extra))
            except Exception:
                break
            cls_name = {
                "#128": "button", "#129": "edit", "#130": "static",
                "#131": "listbox", "#132": "scrollbar", "#133": "combobox",
            }.get(cls.lower(), cls.lower())
            out["items"].append({
                "id": int(cid) & 0xFFFF, "class": cls_name, "text": text,
                "style": int(ist), "exstyle": int(exstyle),
            })
        return out

    def _resolve_dialog_template(self, tpl: int, wide: bool, indirect: bool) -> dict[str, Any]:
        raw = b""
        if indirect:
            if tpl:
                try:
                    raw = bytes(self._uc.mem_read(tpl, 4096))
                except Exception:
                    raw = self._read(tpl, 4096) or b""
        else:
            self._parse_resources()
            key = self._norm_resource_key(tpl)
            loc = self._resources.get((5, key))
            if loc is None and tpl > 0xFFFF:
                name = self._read_wstr(tpl, 128) if wide else self._read_cstr(tpl, 128)
                if name:
                    loc = self._resources.get((5, self._norm_resource_key(name)))
            if loc is not None:
                rva, size = loc
                raw = self._read(self.image_base + rva, min(int(size), 16384)) or b""
        if not raw:
            return {"title": "", "items": [], "style": 0}
        return self._parse_dialog_template(raw)

    def _dialog_box_impl(self, a: list[Any], wide: bool, indirect: bool = False, modal: bool = False) -> int:
        proc = int(a[3] or 0) if len(a) > 3 else 0
        parent = int(a[2] or 0) if len(a) > 2 else 0
        lp = int(a[4] or 0) if len(a) > 4 else 0
        tpl = int(a[1] or 0) if len(a) > 1 else 0
        parsed = self._resolve_dialog_template(tpl, wide, indirect)
        title = str(parsed.get("title") or "")
        if not title and not indirect and tpl > 0xFFFF:
            title = self._read_wstr(tpl, 64) if wide else self._read_cstr(tpl, 64)
        hwnd = self._make_dialog_window(proc, parent, title or "Dialog")
        w = self._windows.get(hwnd)
        if w is not None:
            w["style"] = int(parsed.get("style") or 0)
            for item in (parsed.get("items") or [])[:48]:
                cid = int(item.get("id") or 0)
                cls_name = str(item.get("class") or "")
                if not cid or not cls_name:
                    continue
                child = self._win_next_hwnd
                self._win_next_hwnd += 1
                self._windows[child] = {
                    "class": cls_name, "proc": 0, "text": str(item.get("text") or ""),
                    "style": int(item.get("style") or 0), "exstyle": int(item.get("exstyle") or 0),
                    "parent": hwnd, "id": cid & 0xFFFF, "children": [], "attrs": {},
                }
                w["children"].append({
                    "hwnd": child, "id": cid & 0xFFFF, "class": cls_name,
                    "text": str(item.get("text") or ""),
                })
        if proc and self._is_exec_target(proc) and self._win_dispatch_count < 96:
            self._win_dispatch_count += 1
            # CreateDialog* 必须返回 HWND（先前 result=1 覆盖了返回值，样本拿到
            # 句柄 1，随后 GetDlgItem/SetWindowText 全部落空并误判窗口创建失败）；
            # DialogBox* 为模态调用，返回 EndDialog 的结果（未结束前为 0）。
            api_result = 0 if modal else hwnd
            if self._begin_reentry([(proc, [hwnd, 0x0110, 0, lp])], result=api_result, kind="dialog"):
                if self._reentry_stack:
                    self._reentry_stack[-1]["win_hwnd"] = hwnd
                    self._reentry_stack[-1]["dialog_modal"] = bool(modal)
        return hwnd

    def api_DialogBoxParamA(self, a):
        return self._dialog_box_impl(a, wide=False, modal=True)

    def api_DialogBoxParamW(self, a):
        return self._dialog_box_impl(a, wide=True, modal=True)

    def api_DialogBoxIndirectParamA(self, a):
        return self._dialog_box_impl(a, wide=False, indirect=True, modal=True)

    def api_DialogBoxIndirectParamW(self, a):
        return self._dialog_box_impl(a, wide=True, indirect=True, modal=True)

    def api_CreateDialogParamA(self, a):
        return self._dialog_box_impl(a, wide=False, modal=False)

    def api_CreateDialogParamW(self, a):
        return self._dialog_box_impl(a, wide=True, modal=False)

    def api_CreateDialogIndirectParamA(self, a):
        return self._dialog_box_impl(a, wide=False, indirect=True, modal=False)

    def api_CreateDialogIndirectParamW(self, a):
        return self._dialog_box_impl(a, wide=True, indirect=True, modal=False)

    def api_EndDialog(self, a):
        res = int(a[1] or 0) if len(a) > 1 else 0
        for ctx in reversed(self._reentry_stack):
            if ctx.get("kind") == "dialog":
                ctx["dialog_ended"] = True
                ctx["result"] = res
                ctx["queue"].clear()
                break
        return 1

    def api_IsDialogMessageA(self, a):
        return 0

    def api_IsDialogMessageW(self, a):
        return 0

    def api_CreateWindowExA(self, a):
        return self._create_window_impl(a, wide=False)

    def api_CreateWindowExW(self, a):
        return self._create_window_impl(a, wide=True)

    def api_DestroyWindow(self, a):
        hwnd = int(a[0] or 0)
        if hwnd in self._windows and self._win_proc_for(hwnd):
            self._win_dispatch(hwnd, 0x0002, 0, 0, result=0, kind="win")  # WM_DESTROY
        return 1

    def api_AppPolicyGetProcessTerminationMethod(self, a):
        if len(a) > 1 and a[1]:
            self._write_u32(a[1], 0)
        return 0

    def api_AppPolicyGetThreadInitializationType(self, a):
        if len(a) > 1 and a[1]:
            self._write_u32(a[1], 0)
        return 0

    def api_SHGetMalloc(self, a):
        if a[0]:
            self._write_ptr(a[0], 0)
        return 0x80004005

    def api_GetKeyboardState(self, a):
        if a[0]:
            self._write(a[0], bytes(256))
        return 1

    def api_GetKeyboardLayoutNameA(self, a):
        if a[0]:
            self._write_cstr(a[0], "00000409", 16)
        return 1

    def api_GetKeyboardLayoutNameW(self, a):
        if a[0]:
            self._write_cstr(a[0], "00000409", 32, wide=True)
        return 1

    def api_GetKeyNameTextA(self, a):
        if a[1]:
            self._write_cstr(a[1], "A", max(1, int(a[2] or 0)))
        return 1

    def api_GetKeyNameTextW(self, a):
        if a[1]:
            self._write_cstr(a[1], "A", max(1, int(a[2] or 0)), wide=True)
        return 1

    def api_WinHelpA(self, a):
        return 1

    def api_WinHelpW(self, a):
        return 1

    def api_FreeConsole(self, a):
        return 1

    def api_CreatePen(self, a):
        return 0x6004

    def api_CryptStringToBinaryA(self, a):
        src_ptr = int(a[0] or 0)
        cch = int(a[1] or 0) & 0xFFFFFFFF
        flags = int(a[2] or 0) & 0xFFFFFFFF
        out = int(a[3] or 0)
        out_sz = int(a[4] or 0)
        text = self._read_cstr(src_ptr) if src_ptr else ""
        if cch and cch != 0xFFFFFFFF:
            text = text[:cch]
        try:
            if flags & 0x0C:
                raw = bytes.fromhex("".join(text.split()))
            else:
                import base64 as _b64
                compact = "".join(text.split())
                raw = _b64.b64decode(compact + "=" * (-len(compact) % 4))
        except Exception:
            if out_sz:
                self._write_u32(out_sz, 0)
            return 0
        need = len(raw)
        capacity = int(self._read_u32(out_sz)) if out_sz else 0
        if out_sz:
            self._write_u32(out_sz, need)
        if not out or capacity < need:
            return 0
        if need:
            self._write(out, raw)
        return 1

    def api_setsockopt(self, a):
        return 0

    def api_NtWaitForKeyedEvent(self, a):
        return 0

    def api_WriteTapemark(self, a):
        return 0

    def api__msize(self, a):
        return 1024

    def api__encode_pointer(self, a):
        return int(a[0] or 0)

    def api__decode_pointer(self, a):
        return int(a[0] or 0)

    def api___security_init_cookie(self, a):
        return None

    # ---- 第四批回归补齐：API_SPECS 已登记参数个数但缺少处理函数的 API ----
    # 这些接口此前落入“仅登记签名、handler=None”的未建模分支，API_SPECS 完整性
    # 测试会失败；这里补齐有语义的输出/读写桩，其余纯 UI/查询类在类外按常量生成。
    def api_CryptAcquireContextW(self, a):
        if a[0]:
            self._write_ptr(a[0], 0x991)
        self._event("crypto", "CryptAcquireContextW", "获取加密服务提供者", action="acquire")
        return 1

    def api_CryptGenRandom(self, a):
        # BOOLEAN CryptGenRandom(HCRYPTPROV hProv, DWORD dwLen, BYTE *pbBuffer)
        size = min(max(int(a[1] or 0), 0), 4096)
        if a[2] and size:
            self._write(a[2], b"\x41" * size)
        self._event("crypto", "CryptGenRandom", f"生成 {size} 字节随机数", action="random", size=size)
        return 1

    def api_OpenFile(self, a):
        path = self._read_cstr(a[0]) if a and a[0] else ""
        if len(a) > 2 and a[2]:
            try:
                self._write(a[2], b"\x00" * 4)
            except Exception:
                pass
        if not path:
            return 0xFFFFFFFF
        return self._create_file(path, "OpenFile", 3)

    def api_ZwCreateFile(self, a):
        handle_out = int(a[0] or 0)
        obj = int(a[2] or 0)
        path = ""
        try:
            if obj:
                ustr = self._read_ptr(obj + (16 if self.is64 else 8))
                if ustr:
                    head = self._read(ustr, 2) or b""
                    length = int.from_bytes(head, "little") if len(head) == 2 else 0
                    buf = self._read_ptr(ustr + (8 if self.is64 else 4))
                    if buf and length:
                        raw = self._read(buf, min(length, 1024)) or b""
                        path = raw.decode("utf-16-le", "ignore").rstrip("\x00")
        except Exception:
            path = ""
        handle = self._create_file(path, "ZwCreateFile", 3) if path else 0
        failed = handle in (0, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
        if handle_out:
            try:
                self._write_ptr(handle_out, 0 if failed else int(handle))
            except Exception:
                pass
        iosb = int(a[3] or 0)
        if iosb:
            try:
                self._write_u32(iosb, 0 if not failed else 0xC0000034)
                self._write_ptr(iosb + (8 if self.is64 else 4), 0)
            except Exception:
                pass
        return 0xC0000034 if failed else 0

    def api_ZwQueryInformationFile(self, a):
        buf = int(a[2] or 0) if len(a) > 2 else 0
        length = int(a[3] or 0) if len(a) > 3 else 0
        if buf and length > 0:
            try:
                self._write(buf, b"\x00" * min(length, 4096))
            except Exception:
                pass
        iosb = int(a[1] or 0) if len(a) > 1 else 0
        if iosb:
            try:
                self._write_u32(iosb, 0)
                self._write_ptr(iosb + (8 if self.is64 else 4), min(max(length, 0), 4096))
            except Exception:
                pass
        return 0

    def api_ZwReadFile(self, a):
        handle = int(a[0] or 0)
        iosb = int(a[4] or 0) if len(a) > 4 else 0
        buf = int(a[5] or 0) if len(a) > 5 else 0
        count = int(a[6] or 0) if len(a) > 6 else 0
        info = self._file_handles.get(handle)
        read = 0
        if info is not None and buf and count:
            data = bytes(info.get("buffer") or b"")
            pos = int(info.get("pos") or 0)
            chunk = data[pos : pos + min(count, self.budget.max_file_bytes)]
            if chunk:
                self._write(buf, chunk)
                read = len(chunk)
                info["pos"] = pos + read
        if iosb:
            try:
                self._write_u32(iosb, 0)
                self._write_ptr(iosb + (8 if self.is64 else 4), read)
            except Exception:
                pass
        self._event("file", "ZwReadFile", f"读取 {(info or {}).get('name', 'handle')}（{read}B）",
                    action="read", path=(info or {}).get("name", ""))
        return 0

    def api_ZwClose(self, a):
        return 0

    def api_VirtualQueryEx(self, a):
        if len(a) > 3:
            # 某些调用走 NtQueryVirtualMemory / VirtualQueryEx 的 3/4 参变体，取地址与缓冲
            pass
        addr = int(a[1] or 0) if len(a) > 1 else 0
        buf = int(a[2] or 0) if len(a) > 2 else 0
        if not buf:
            return 0
        # 区分已映射区与空闲区：真实 Windows 上内存扫描循环依赖 RegionSize 跳过
        # 大块未映射地址空间；此前一律返回 4KB 的 MEM_COMMIT 会让扫描器原地循环
        # 数千次直到 API 预算耗尽（既是误判来源，也拖慢性能）。
        limit = 0x7FFFFFFF0000 if self.is64 else 0x7FFE0000
        addr &= ~0xFFF
        if addr >= limit:
            return 0
        regions: list[tuple[int, int, int, int]] = []
        if self.image_base and self.image_size:
            regions.append((self.image_base, self.image_base + self.image_size, 0x04, 0x1000000))
        regions.append((self._stack_base, self._stack_base + STACK_SIZE, 0x04, 0x20000))
        if self._heap_base:
            regions.append((self._heap_base, self._heap_base + HEAP_ARENA_SIZE, 0x04, 0x20000))
        if self._hook_base:
            regions.append((self._hook_base, self._hook_base + HOOK_SIZE, 0x02, 0x20000))
        try:
            for base, size in self._allocs.items():
                if int(size or 0) > 0:
                    regions.append((int(base), int(base) + int(size), 0x04, 0x20000))
        except Exception:
            pass
        start = end = 0
        protect = 1
        state = 0x10000  # MEM_FREE
        mem_type = 0
        alloc_base = 0
        for base, region_end, prot, typ in regions:
            if base <= addr < region_end:
                start, end, protect, state, mem_type, alloc_base = (
                    base, region_end, prot, 0x1000, typ, base
                )
                break
        if state == 0x10000:
            # 未命中已映射区：返回 MEM_FREE 覆盖到下一个已映射区的起点（或大块边界），
            # 让地址扫描按真实语义快速越过空洞。
            start = addr
            next_starts = sorted(b for b, e, _, _ in regions if b > addr)
            free_end = next_starts[0] if next_starts else limit
            free_end = min(free_end, addr + 0x10000000)
            end = max(addr + PAGE, free_end & ~0xFFF)
            mem_type = 0
        region_size = max(PAGE, end - addr)
        size = 48 if self.is64 else 28
        try:
            self._write(buf, b"\x00" * size)
            self._write_ptr(buf, addr)
            self._write_ptr(buf + (8 if self.is64 else 4), alloc_base)
            self._write_u32(buf + (16 if self.is64 else 8), protect)
            self._write_ptr(buf + (24 if self.is64 else 12), region_size)
            self._write_u32(buf + (32 if self.is64 else 16), state)
            self._write_u32(buf + (36 if self.is64 else 20), protect)
            self._write_u32(buf + (40 if self.is64 else 24), mem_type)
            if self.is64 and size >= 48:
                pass
        except Exception:
            return 0
        return size

    def api_LocalSize(self, a):
        base = int(a[0] or 0) & ~(PAGE - 1)
        return int(self._allocs.get(base, 0)) if base else 0

    def api_StrStrA(self, a):
        hay = self._read_cstr(a[0]) if a and a[0] else ""
        needle = self._read_cstr(a[1]) if len(a) > 1 and a[1] else ""
        if not hay or not needle:
            return 0
        idx = hay.find(needle)
        return int(a[0]) + idx if idx >= 0 else 0

    def api_StrStrIA(self, a):
        hay = self._read_cstr(a[0]) if a and a[0] else ""
        needle = self._read_cstr(a[1]) if len(a) > 1 and a[1] else ""
        if not hay or not needle:
            return 0
        idx = hay.lower().find(needle.lower())
        return int(a[0]) + idx if idx >= 0 else 0

    def api_SetRectEmpty(self, a):
        if a and a[0]:
            try:
                self._write(a[0], b"\x00" * 16)
            except Exception:
                pass
        return 1

    def api_PathRemoveFileSpecW(self, a):
        if not a or not a[0]:
            return 0
        raw = self._read_wstr(a[0])
        text = raw.replace("/", "\\")
        while len(text) > 3 and text.endswith("\\"):
            text = text[:-1]
        cut = text.rfind("\\")
        if cut < 0:
            return 0
        new = text[:cut] if cut > 0 else text
        if len(new) == 2 and new[1] == ":":
            new += "\\"
        self._write_cstr(a[0], new, len(raw) + 2, wide=True)
        return 1

    def api_PathCombineW(self, a):
        if not a or not a[0]:
            return 0
        directory = self._read_wstr(a[1]) if len(a) > 1 and a[1] else ""
        leaf = self._read_wstr(a[2]) if len(a) > 2 and a[2] else ""
        if not directory:
            combined = leaf
        elif not leaf:
            combined = directory
        else:
            combined = directory.rstrip("\\/") + "\\" + leaf.lstrip("\\/")
        self._write_cstr(a[0], combined, 1024, wide=True)
        return int(a[0])

    def api_PathAppendW(self, a):
        if not a or not a[0]:
            return 0
        current = self._read_wstr(a[0])
        extra = self._read_wstr(a[1]) if len(a) > 1 and a[1] else ""
        if not extra:
            return 1
        if current and not current.endswith(("\\", "/")):
            current += "\\"
        self._write_cstr(a[0], current + extra.lstrip("\\/"), 1024, wide=True)
        return 1

    def api_PathCanonicalizeW(self, a):
        if not a or not a[0]:
            return 0
        src = self._read_wstr(a[1]) if len(a) > 1 and a[1] else ""
        self._write_cstr(a[0], src, 1024, wide=True)
        return 1

    def api_PathGetArgsW(self, a):
        if not a or not a[0]:
            return 0
        raw = self._read_wstr(a[0])
        for index, ch in enumerate(raw):
            if ch in " \t":
                return int(a[0]) + (index + 1) * 2
        return 0

    def api_PathFileExistsA(self, a):
        import os as _os

        path = self._read_cstr(a[0]) if a and a[0] else ""
        return 1 if path and _os.path.exists(path) else 0

    def api_PathFileExistsW(self, a):
        import os as _os

        path = self._read_wstr(a[0]) if a and a[0] else ""
        return 1 if path and _os.path.exists(path) else 0

    def api_PathIsDirectoryW(self, a):
        import os as _os

        path = self._read_wstr(a[0]) if a and a[0] else ""
        return 1 if path and _os.path.isdir(path) else 0

    def api_GetFileTitleA(self, a):
        if not a or not a[0]:
            return 0
        path = self._read_cstr(a[0])
        title = path.replace("/", "\\").rsplit("\\", 1)[-1]
        if len(a) > 1 and a[1] and len(a) > 2:
            self._write_cstr(a[1], title, max(1, int(a[2] or 0)) + 1)
        return 0

    def api_localtime(self, a):
        base = self._scratch_ptr("tm_time", 64)
        if not base:
            return 0
        try:
            import time as _time

            tm = _time.localtime()
            values = (tm.tm_sec, tm.tm_min, tm.tm_hour, tm.tm_mday, tm.tm_mon - 1,
                      tm.tm_year - 1900, tm.tm_wday, tm.tm_yday, tm.tm_isdst)
            self._write(base, b"".join(int(v).to_bytes(4, "little", signed=True) for v in values))
        except Exception:
            return 0
        return base

    def api_strftime(self, a):
        dest = int(a[0] or 0) if a else 0
        cap = int(a[1] or 0) if len(a) > 1 else 0
        fmt = self._read_cstr(a[2]) if len(a) > 2 and a[2] else ""
        tm_ptr = int(a[3] or 0) if len(a) > 3 else 0
        if not fmt:
            return 0
        try:
            import time as _time

            raw = self._read(tm_ptr, 36) if tm_ptr else b""
            if raw and len(raw) >= 36:
                vals = [int.from_bytes(raw[i * 4 : i * 4 + 4], "little", signed=True) for i in range(9)]
                st = _time.struct_time((vals[5] + 1900, vals[4] + 1, vals[3], vals[2], vals[1],
                                        max(0, min(59, vals[0])), vals[6], vals[7], vals[8]))
            else:
                st = _time.localtime()
            # 把 Python 格式里常见的 MSVC 扩展符映射到等价写法，避免抛异常。
            text = _time.strftime(fmt.replace("%#d", "%d").replace("%#m", "%m"), st)
        except Exception:
            text = ""
        if not text:
            return 0
        if dest and cap > 0:
            self._write_cstr(dest, text, cap)
        return len(text) + 1

    def api_isalnum(self, a):
        ch = int(a[0] or 0) & 0xFF
        return 1 if chr(ch).isalnum() else 0

    def api_log(self, a):
        return 0

    def api_getenv_s(self, a):
        name = self._read_cstr(a[3]) if len(a) > 3 and a[3] else ""
        value = self._env_lookup(name) if name else None
        need = len(value) + 1 if value is not None else 0
        if a and a[0]:
            try:
                self._write_ptr(a[0], need)
            except Exception:
                pass
        if len(a) > 2 and a[1] and a[2]:
            cap = int(a[2] or 0)
            if value is None:
                self._write_cstr(a[1], "", max(1, cap))
            elif cap >= need:
                self._write_cstr(a[1], value, cap)
            else:
                self._write_cstr(a[1], "", max(1, cap))
                return 34
        return 0

    def api__except_handler3(self, a):
        if self.is64 or self._uc is None or not self._seh_frames:
            return 1
        try:
            frame = self._seh_frames[-1]
            record = int(a[1] or 0) & 0xFFFFFFFF
            ctx = int(a[2] or 0) & 0xFFFFFFFF
            if not record or not ctx:
                return 1
            scope_table = self._read_u32(record + 8) or 0
            trylevel_raw = self._read_u32(record + 12) or 0
            trylevel = trylevel_raw - 0x100000000 if trylevel_raw >= 0x80000000 else trylevel_raw
            if not scope_table or trylevel < 0:
                return 1
            ep_ptr = self._scratch_ptr(f"seh_exc_ptrs_{frame.get('slot', 0) % 8}", 16)
            if ep_ptr:
                self._write_u32(ep_ptr, frame["rec"])
                self._write_u32(ep_ptr + 4, ctx)
                # MSVC 约定：EXCEPTION_POINTERS 指针放在 [EstablisherFrame-4]，
                # 即 [EBP-0x14]，供 GetExceptionCode/GetExceptionInformation 读取。
                self._write_u32(record - 4, ep_ptr)
            level = trylevel
            for _ in range(64):
                if level < 0:
                    return 1
                entry = scope_table + level * 12
                oldscope_raw = self._read_u32(entry) or 0
                oldscope = oldscope_raw - 0x100000000 if oldscope_raw >= 0x80000000 else oldscope_raw
                filt = self._read_u32(entry + 4) or 0
                handler = self._read_u32(entry + 8) or 0
                if not filt:
                    # __finally：第一遍异常分派跳过，继续向外层 __try 查找
                    level = oldscope
                    continue
                if not handler:
                    return 1
                frame["seh_filter"] = filt
                frame["seh_handler"] = handler
                frame["seh_oldscope"] = oldscope
                frame["seh_trylevel"] = level
                # 过滤器在注册帧所属的外层函数里执行，EBP = EstablisherFrame+0x10，
                # 并非触发异常的内层函数 EBP（CONTEXT 中的 EBP）。
                ebp = (record + 0x10) & 0xFFFFFFFF
                if self._seh_call_funclet(frame, filt, ebp, "filter"):
                    # 由过滤函数返回值继续驱动异常分派，跳过普通 API 返回路径
                    self._reentry_started = True
                    return 0
                level = oldscope
            return 1
        except Exception:
            return 1

    def api___except_handler3(self, a):
        return self.api__except_handler3(a)

    def api___CxxFrameHandler(self, a):
        if self.is64 or self._uc is None:
            return 1
        try:
            # x86 MSVC C++ EH 包装函数以 EAX 传入 FuncInfo（0x19930520 等魔数），
            # 标准参数为 (ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext)。
            finfo = int(self._uc.reg_read(UC_X86_REG_EAX)) & 0xFFFFFFFF
            record = int(a[1] or 0) & 0xFFFFFFFF
            ctx = int(a[2] or 0) & 0xFFFFFFFF
            if not finfo or not record or not ctx:
                return 1
            magic = self._read_u32(finfo)
            if not magic or (magic & 0xFFFFF000) != 0x19930000:
                return 1
            n_try = self._read_u32(finfo + 12) or 0
            p_try = self._read_u32(finfo + 16) or 0
            if not n_try or not p_try or n_try > 64:
                return 1
            trylevel = self._read_u32(record + 8) or 0
            for idx in range(min(n_try, 32)):
                base = p_try + idx * 20
                low = self._read_u32(base) or 0
                high = self._read_u32(base + 4) or 0
                catch_high = self._read_u32(base + 8) or 0
                n_catches = self._read_u32(base + 12) or 0
                p_handlers = self._read_u32(base + 16) or 0
                if not p_handlers or trylevel < low or trylevel > high:
                    continue
                for ci in range(min(n_catches, 16)):
                    h = p_handlers + ci * 16
                    adj = self._read_u32(h) or 0
                    if adj != 0:
                        continue  # 只处理 catch(...) 通配处理器，类型匹配留待后续
                    addr = self._read_u32(h + 12) or 0
                    if not addr:
                        continue
                    target = addr
                    code = self._read(addr, 8) or b""
                    if len(code) >= 6 and code[0] == 0xB8 and code[5] == 0xC3:
                        target = int.from_bytes(code[1:5], "little")
                    ebp = self._read_u32(ctx + 0xB4) or 0
                    saved_sp = (self._read_u32(ebp - 0x10) or 0) if ebp else 0
                    if self._stack_base <= saved_sp < self._stack_base + STACK_SIZE:
                        self._write_u32(ctx + 0xC4, saved_sp)
                    self._write_u32(ctx + 0xB8, target)
                    if catch_high > 0:
                        self._write_u32(record + 8, max(0, catch_high - 1))
                    self._event(
                        "exception", "__CxxFrameHandler",
                        f"C++ catch(...) 命中：trylevel={trylevel} 跳转到 0x{target:x}",
                        handled=True, target=target,
                    )
                    return 0
            return 1
        except Exception:
            return 1

    def api_setlocale(self, a):
        return 0

    def api_GetLocaleInfoEx(self, a):
        return self._get_locale_info_impl(a[1], a[2], int(a[3] or 0), True)

    def api_GetDateFormatA(self, a):
        text = "2026-12-25"
        cap = int(a[5] or 0) if len(a) > 5 else 0
        if len(a) > 4 and a[4] and cap > 0:
            try:
                self._write_cstr(a[4], text, cap)
            except Exception:
                return 0
        return len(text) + 1

    def api_GetDateFormatW(self, a):
        text = "2026-12-25"
        cap = int(a[5] or 0) if len(a) > 5 else 0
        if len(a) > 4 and a[4] and cap > 0:
            try:
                self._write_cstr(a[4], text, cap, wide=True)
            except Exception:
                return 0
        return len(text) + 1

    def api_GetTimeFormatW(self, a):
        text = "12:00:00"
        cap = int(a[5] or 0) if len(a) > 5 else 0
        if len(a) > 4 and a[4] and cap > 0:
            try:
                self._write_cstr(a[4], text, cap, wide=True)
            except Exception:
                return 0
        return len(text) + 1

    def api_GetCPInfoExW(self, a):
        buf = int(a[2] or 0) if len(a) > 2 else 0
        if not buf:
            return 0
        try:
            self._write(buf, b"\x00" * 0x220)
            self._write_u32(buf, 1)  # MaxCharSize
            self._write(buf + 4, b"?\x00")
            self._write(buf + 18, (ord("?")).to_bytes(2, "little"))
            self._write_u32(buf + 20, int(a[0] or 0) & 0xFFFF)
            self._write_cstr(buf + 24, "CP1252", 32, wide=True)
        except Exception:
            return 0
        return 1

    def api_GetCPInfoExA(self, a):
        buf = int(a[2] or 0) if len(a) > 2 else 0
        if not buf:
            return 0
        try:
            self._write(buf, b"\x00" * 0x120)
            self._write_u32(buf, 1)
            self._write(buf + 4, b"?\x00")
            self._write_u32(buf + 20, int(a[0] or 0) & 0xFFFF)
            self._write_cstr(buf + 24, "CP1252", 32)
        except Exception:
            return 0
        return 1

    def _sid_to_string(self, a, wide: bool, api: str) -> int:
        psid = int(a[0] or 0) if len(a) > 0 else 0
        out_ptr = int(a[1] or 0) if len(a) > 1 else 0
        if not psid or not out_ptr:
            return 0
        text = "S-1-5-18"
        try:
            raw = bytes(self._uc.mem_read(psid, 68))
            if len(raw) >= 8:
                rev = raw[0]
                count = min(int(raw[1]), 15)
                auth = int.from_bytes(raw[2:8], "big")
                subs = []
                for i in range(count):
                    off = 8 + i * 4
                    if off + 4 > len(raw):
                        break
                    subs.append(str(int.from_bytes(raw[off:off + 4], "little")))
                text = f"S-{rev}-{auth}" + ("-" + "-".join(subs) if subs else "")
        except Exception:
            pass
        enc = "utf-16le" if wide else "ascii"
        try:
            data = (text + "\0").encode(enc, errors="ignore")
            addr = self._alloc(len(data) + 8, 0x04)
            if not addr:
                return 0
            self._write(addr, data)
            self._write_ptr(out_ptr, addr)
        except Exception:
            return 0
        self._event("privilege", api, text, action="sid_string", sid=text)
        return 1

    def api_ConvertSidToStringSidW(self, a):
        return self._sid_to_string(a, True, "ConvertSidToStringSidW")

    def api_ConvertSidToStringSidA(self, a):
        return self._sid_to_string(a, False, "ConvertSidToStringSidA")

    def api_SetPriorityClass(self, a):
        return 1

    def api_QueryServiceStatus(self, a):
        handle = int(a[0] or 0) if len(a) > 0 else 0
        buf = int(a[1] or 0) if len(a) > 1 else 0
        return self._service_status(handle, buf)

    def api_OpenThreadToken(self, a):
        if len(a) > 3 and a[3]:
            try:
                self._write_ptr(a[3], 0x6001)
            except Exception:
                pass
        return 1

    def api_CoRegisterClassObject(self, a):
        if len(a) > 4 and a[4]:
            try:
                self._write_u32(a[4], 0x5001)
            except Exception:
                pass
        return 0

    def api_GetExitCodeThread(self, a):
        if len(a) > 1 and a[1]:
            try:
                self._write_u32(a[1], 259)
            except Exception:
                pass
        return 1

    def api_K32EnumProcessModulesEx(self, a):
        mod_out = int(a[1] or 0) if len(a) > 1 else 0
        needed = int(a[3] or 0) if len(a) > 3 else 0
        if mod_out:
            try:
                self._write_ptr(mod_out, self.image_base)
            except Exception:
                pass
        if needed:
            try:
                self._write_u32(needed, 8 if self.is64 else 4)
            except Exception:
                pass
        return 1

    def _build_adapter_info(self) -> bytes:
        """构造一块物理机风格的 IP_ADAPTER_INFO，避免反虚拟机检查读到空网卡列表。"""
        if self.is64:
            total = 704
            buf = bytearray(total)
            struct.pack_into("<I", buf, 8, 0)
            off_name, off_desc = 16, 276
            struct.pack_into("<I", buf, 408, 6)
            buf[412:418] = b"\x00\x1b\x21\x9a\x3c\x7e"
            struct.pack_into("<III", buf, 420, 2, 6, 0)
            ip_list = 440
            struct.pack_into("<Q", buf, 432, 0)
            struct.pack_into("<I", buf, 688, 0)
            struct.pack_into("<I", buf, 696, 86400)
        else:
            total = 640
            buf = bytearray(total)
            struct.pack_into("<I", buf, 4, 0)
            off_name, off_desc = 8, 268
            struct.pack_into("<I", buf, 400, 6)
            buf[404:410] = b"\x00\x1b\x21\x9a\x3c\x7e"
            struct.pack_into("<III", buf, 412, 2, 6, 0)
            ip_list = 428
            struct.pack_into("<I", buf, 424, 0)
            struct.pack_into("<I", buf, 632, 0)
            struct.pack_into("<I", buf, 636, 86400)
        name = b"{9A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9}"
        buf[off_name:off_name + len(name)] = name
        desc = b"Intel(R) Ethernet Connection I219-V"
        buf[off_desc:off_desc + len(desc)] = desc
        addr = b"192.168.1.100"
        mask = b"255.255.255.0"
        if self.is64:
            buf[ip_list + 8:ip_list + 8 + len(addr)] = addr
            buf[ip_list + 24:ip_list + 24 + len(mask)] = mask
            gw = ip_list + 48
            buf[gw + 8:gw + 8 + len(addr)] = addr
        else:
            buf[ip_list + 4:ip_list + 4 + len(addr)] = addr
            buf[ip_list + 20:ip_list + 20 + len(mask)] = mask
            gw = ip_list + 40
            buf[gw + 4:gw + 4 + len(addr)] = addr
        return bytes(buf)

    def api_GetAdaptersInfo(self, a):
        blob = self._build_adapter_info()
        needed = len(blob)
        if len(a) > 1 and a[1]:
            try:
                self._write_u32(a[1], needed)
            except Exception:
                pass
        if not a or not a[0]:
            return 111  # ERROR_BUFFER_OVERFLOW，调用方再按所需大小分配
        cap = 0
        try:
            cap = int(self._read_u32(a[1])) if len(a) > 1 and a[1] else 0
        except Exception:
            cap = 0
        if cap and cap < needed:
            return 111
        try:
            self._write(a[0], blob)
        except Exception:
            return 111
        return 0

    def api_LookupAccountNameW(self, a):
        if len(a) > 2 and a[2]:
            try:
                sid = bytes([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0])
                self._write(a[2], sid)
            except Exception:
                pass
        if len(a) > 3 and a[3]:
            try:
                self._write_u32(a[3], 12)
            except Exception:
                pass
        if len(a) > 4 and a[4]:
            try:
                self._write_cstr(a[4], "", 64, wide=True)
            except Exception:
                pass
        if len(a) > 5 and a[5]:
            try:
                self._write_u32(a[5], 1)
            except Exception:
                pass
        if len(a) > 6 and a[6]:
            try:
                self._write_u32(a[6], 1)  # SidTypeUser
            except Exception:
                pass
        return 1

    def api_VirtualAllocExNuma(self, a):
        base = self._alloc(a[2], a[4], a[1])
        self._event(
            "memory", "VirtualAllocExNuma",
            f"size=0x{a[2]:x} prot=0x{a[4]:x} numa={a[5]}",
            addr=base, size=a[2], prot=a[4], remote=True,
        )
        return base

    def api_FreeLibraryAndExitThread(self, a):
        return self.api_ExitThread(a)

    def api_RasEnumDevicesA(self, a):
        if a and a[0]:
            try:
                self._write_u32(a[0], 0)
            except Exception:
                pass
        if len(a) > 2 and a[2]:
            try:
                self._write_u32(a[2], 0)
            except Exception:
                pass
        return 0


# C++ 修饰名（??2@YAPAXI@Z 等）不能做 Python 标识符：类外挂到 Emulator 上。
for _decorated, _impl in (
    ("??2@YAPAXI@Z", "_cxx_op_new"),
    ("??3@YAXPAX@Z", "_cxx_op_delete"),
    ("??_U@YAPAXI@Z", "_cxx_op_new"),
    ("??_V@YAXPAX@Z", "_cxx_op_delete"),
):
    setattr(Emulator, f"api_{_decorated}", getattr(Emulator, _impl))


def _systemtime_bytes() -> bytes:
    """一个固定的 SYSTEMTIME（2026-11-14 12:00:00）。"""
    values = (2026, 11, 0, 14, 12, 0, 0, 0)
    out = bytearray(16)
    for index, value in enumerate(values):
        out[index * 2 : index * 2 + 2] = int(value).to_bytes(2, "little")
    return bytes(out)


# 未建模 API 名称表（不需要方法，只为 IAT 提供「可识别名字」）
# 格式：API 名 → 参数个数（x86 stdcall 清理 = 4 * nargs；x64 不需要）
# 导入表里这些名字是「导出变量」而不是函数：IAT 槽应指向可读的数据单元。
DATA_IMPORT_SYMBOLS = frozenset({
    "_acmdln", "_wcmdln", "__argc", "__argv", "__wargv", "_environ", "_wenviron",
    "_pgmptr", "_wpgmptr", "_adjust_fdiv", "__mb_cur_max",
})

API_SPECS: dict[str, int] = {
    "SendMessageW": 4,
    "SendMessageA": 4,
    "PostMessageW": 4,
    "PostMessageA": 4,
    "VirtualAlloc": 4,
    "VirtualAllocEx": 5,
    "VirtualProtect": 4,
    "VirtualProtectEx": 5,
    "VirtualFree": 3,
    "VirtualQuery": 3,
    "HeapCreate": 3,
    "GetProcessHeap": 0,
    "HeapAlloc": 3,
    "HeapFree": 3,
    "LocalAlloc": 2,
    "LocalFree": 1,
    "GlobalAlloc": 2,
    "GlobalFree": 1,
    "RtlMoveMemory": 3,
    "memcpy": 3,
    "memset": 3,
    "FlushInstructionCache": 3,
    "LoadLibraryA": 1,
    "LoadLibraryW": 1,
    "LoadLibraryExA": 3,
    "GetModuleHandleA": 1,
    "GetModuleHandleW": 1,
    "GetModuleFileNameA": 3,
    "GetModuleFileNameW": 3,
    "GetProcAddress": 2,
    "FreeLibrary": 1,
    "Sleep": 1,
    "SleepEx": 2,
    "GetTickCount": 0,
    "GetTickCount64": 0,
    "QueryPerformanceCounter": 1,
    "QueryPerformanceFrequency": 1,
    "GetSystemTimeAsFileTime": 1,
    "IsDebuggerPresent": 0,
    "CheckRemoteDebuggerPresent": 2,
    "OutputDebugStringA": 1,
    "OutputDebugStringW": 1,
    "GetLastError": 0,
    "SetLastError": 1,
    "GetCurrentProcess": 0,
    "GetCurrentProcessId": 0,
    "GetCurrentThreadId": 0,
    "GetSystemInfo": 1,
    "GetVersion": 0,
    "GetVersionExA": 1,
    "GlobalMemoryStatusEx": 1,
    "GlobalMemoryStatus": 1,
    "GetTempPathA": 2,
    "GetTempPathW": 2,
    "GetSystemDirectoryA": 2,
    "GetWindowsDirectoryA": 2,
    "GetEnvironmentVariableA": 3,
    "GetEnvironmentVariableW": 3,
    "ExpandEnvironmentStringsA": 3,
    "ExpandEnvironmentStringsW": 3,
    "GetEnvironmentStringsA": 0,
    "GetEnvironmentStringsW": 0,
    "FreeEnvironmentStringsA": 1,
    "FreeEnvironmentStringsW": 1,
    "GetEnvironmentStrings": 0,
    "SHGetKnownFolderPath": 4,
    "RegOpenKeyW": 3,
    "RegCreateKeyW": 3,
    "ReleaseMutex": 1,
    "CreateSemaphoreA": 4,
    "GetProcessVersion": 1,
    "CoTaskMemFree": 1,
    "getenv": 1,
    "_putenv": 1,
    "_wgetenv": 1,
    "SHGetSpecialFolderLocation": 3,
    "SHGetPathFromIDListA": 2,
    "SHGetPathFromIDListW": 2,
    "GetCommandLineA": 0,
    "GetCommandLineW": 0,
    "lstrlenA": 1,
    "GetComputerNameA": 2,
    "GetUserNameA": 2,
    "CreateFileA": 7,
    "CreateFileW": 7,
    "WriteFile": 5,
    "ReadFile": 5,
    "CloseHandle": 1,
    "GetFileSize": 2,
    "SetFilePointer": 4,
    "CreateDirectoryA": 2,
    "DeleteFileA": 1,
    "MoveFileA": 2,
    "CopyFileA": 3,
    "GetFileAttributesA": 1,
    "SetFileAttributesA": 2,
    "FindFirstFileA": 2,
    "FindNextFileA": 2,
    "IsBadReadPtr": 2,
    "IsBadWritePtr": 2,
    "IsBadCodePtr": 1,
    "IsBadStringPtrA": 2,
    "IsBadStringPtrW": 2,
    "CreateFileMappingA": 6,
    "CreateFileMappingW": 6,
    "OpenFileMappingA": 3,
    "MapViewOfFile": 5,
    "MapViewOfFileEx": 6,
    "UnmapViewOfFile": 1,
    "GetFileTime": 4,
    "SetFileTime": 4,
    "FileTimeToSystemTime": 2,
    "SystemTimeToFileTime": 2,
    "RegOpenKeyExA": 5,
    "RegOpenKeyExW": 5,
    "RegCreateKeyExA": 9,
    "RegSetValueExA": 6,
    "RegSetValueExW": 6,
    "RegQueryValueExA": 6,
    "RegCloseKey": 1,
    "RegDeleteValueA": 2,
    "RegDeleteKeyA": 2,
    "OpenSCManagerA": 3,
    "CreateServiceA": 13,
    "OpenServiceA": 3,
    "OpenServiceW": 3,
    "StartServiceA": 3,
    "StartServiceW": 3,
    "StartServiceCtrlDispatcherA": 1,
    "StartServiceCtrlDispatcherW": 1,
    "CreateServiceW": 13,
    "DeleteService": 1,
    "ChangeServiceConfigA": 11,
    "ChangeServiceConfigW": 11,
    "QueryServiceStatusEx": 5,
    "ControlService": 3,
    "RegisterServiceProcess": 2,
    "CreateProcessA": 10,
    "CreateProcessW": 10,
    "ShellExecuteA": 6,
    "ShellExecuteW": 6,
    "WinExec": 2,
    "ExitProcess": 1,
    "ExitThread": 1,
    "TerminateProcess": 2,
    "TerminateThread": 2,
    "OpenProcess": 3,
    "WriteProcessMemory": 5,
    "ReadProcessMemory": 5,
    "CreateRemoteThread": 7,
    "QueueUserAPC": 3,
    "OpenThread": 4,
    "SuspendThread": 1,
    "ResumeThread": 1,
    "GetThreadContext": 2,
    "SetThreadContext": 2,
    "SetWindowsHookExA": 4,
    "SetWindowsHookExW": 4,
    "UnhookWindowsHookEx": 1,
    "CallNextHookEx": 4,
    "OpenProcessToken": 3,
    "ConvertSidToStringSidW": 2,
    "ConvertSidToStringSidA": 2,
    "SetPriorityClass": 2,
    "AdjustTokenPrivileges": 6,
    "LookupPrivilegeValueA": 3,
    "NetUserAdd": 3,
    "NetLocalGroupAddMembers": 4,
    "NetWkstaGetInfo": 3,
    "IsWow64Process": 2,
    "GetStartupInfoA": 1,
    "GetStartupInfoW": 1,
    "CreateMutexA": 3,
    "CreateMutexW": 3,
    "CreateMutexExW": 4,
    "CreateThreadpoolTimer": 3,
    "memcpy_s": 4,
    "_o_memcpy_s": 4,
    "OpenMutexA": 3,
    "WaitForSingleObject": 2,
    "WaitForSingleObjectEx": 3,
    "SetThreadpoolTimer": 4,
    "CloseThreadpoolTimer": 1,
    "WaitForThreadpoolTimerCallbacks": 2,
    "OpenSemaphoreW": 3,
    "OpenSemaphoreA": 3,
    "CreateSemaphoreW": 4,
    "CreateSemaphoreExW": 6,
    "ReleaseSemaphore": 3,
    "InitializeCriticalSection": 1,
    "InitializeCriticalSectionAndSpinCount": 2,
    "EnterCriticalSection": 1,
    "LeaveCriticalSection": 1,
    "DeleteCriticalSection": 1,
    "TlsAlloc": 0,
    "TlsGetValue": 1,
    "TlsSetValue": 2,
    "TlsFree": 1,
    "SysAllocString": 1,
    "SysAllocStringLen": 2,
    "SysAllocStringByteLen": 2,
    "SysFreeString": 1,
    "SysStringLen": 1,
    "SysStringByteLen": 1,
    "VariantInit": 1,
    "VariantClear": 1,
    "SetUnhandledExceptionFilter": 1,
    "UnhandledExceptionFilter": 1,
    "URLDownloadToFileA": 5,
    "URLDownloadToFileW": 5,
    "URLDownloadToCacheFileA": 5,
    "InternetOpenA": 5,
    "InternetOpenW": 5,
    "InternetOpenUrlA": 6,
    "InternetOpenUrlW": 6,
    "InternetConnectA": 7,
    "HttpOpenRequestA": 8,
    "HttpSendRequestA": 5,
    "InternetReadFile": 4,
    "InternetCloseHandle": 1,
    "WinHttpOpen": 5,
    "WinHttpConnect": 4,
    "WinHttpOpenRequest": 9,
    "WinHttpSendRequest": 7,
    "WinHttpReceiveResponse": 2,
    "WinHttpReadData": 4,
    "WinHttpCloseHandle": 1,
    "WSAStartup": 2,
    "WSASocketA": 6,
    "WSASocketW": 6,
    "_access": 2,
    "socket": 3,
    "bind": 3,
    "connect": 3,
    "send": 4,
    "recv": 4,
    "WSASend": 7,
    "WSARecv": 7,
    "closesocket": 1,
    "WSAIoctl": 9,
    "ConnectEx": 7,
    "SetFileCompletionNotificationModes": 2,
    "getsockname": 3,
    "getpeername": 3,
    "gethostbyname": 1,
    "inet_addr": 1,
    "CryptAcquireContextA": 5,
    "CryptAcquireContextW": 5,
    "CertOpenSystemStoreA": 2,
    "CertOpenSystemStoreW": 2,
    "CertOpenStore": 5,
    "CertCloseStore": 2,
    "CryptQueryObject": 11,
    "CryptMsgGetParam": 5,
    "CertFindAttribute": 3,
    "CertCreateCertificateContext": 3,
    "CertFreeCertificateContext": 1,
    "CertDuplicateCertificateContext": 1,
    "CertAddCertificateContextToStore": 4,
    "ShOpenVerbApplicationW": 8,
    "SetSearchPathMode": 1,
    "CertDeleteCertificateFromStore": 1,
    "GetTokenInformation": 5,
    "CoCreateInstanceEx": 6,
    "GetFileVersionInfoSizeA": 2,
    "GetFileVersionInfoA": 4,
    "VerQueryValueA": 4,
    "QueryServiceConfigW": 4,
    "QueryServiceConfigA": 4,
    "MessageBoxIndirectA": 1,
    "MessageBoxIndirectW": 1,
    "LoadAcceleratorsA": 2,
    "GetDlgItem": 2,
    "GlobalHandle": 1,
    "InitializeSecurityDescriptor": 2,
    "SetSecurityDescriptorDacl": 4,
    "SetEntriesInAclW": 4,
    "SetEntriesInAclA": 4,
    "BuildExplicitAccessWithNameW": 5,
    "GetNamedSecurityInfoW": 8,
    "GetNamedSecurityInfoA": 8,
    "SetNamedSecurityInfoW": 7,
    "SetNamedSecurityInfoA": 7,
    "FindResourceExA": 4,
    "CreateIoCompletionPort": 4,
    "PathCompactPathA": 3,
    "SetRect": 5,
    "ImageList_Create": 5,
    "ImageList_Read": 1,
    "ImageList_Destroy": 1,
    "ImageList_GetImageCount": 1,
    "ImageList_Add": 3,
    "ImageList_AddMasked": 3,
    "ImageList_ReplaceIcon": 3,
    "ImageList_GetIconSize": 3,
    "ImageList_SetIconSize": 3,
    "ImageList_SetBkColor": 2,
    "ImageList_Draw": 6,
    "ImageList_DrawEx": 10,
    "CreateBrushIndirect": 1,
    "UnrealizeObject": 1,
    "CreateStreamOnHGlobal": 3,
    "GetHGlobalFromStream": 2,
    "SHGetDesktopFolder": 1,
    "GetSidLengthRequired": 1,
    "FormatMessageW": 7,
    "FormatMessageA": 7,
    "ProcessIdToSessionId": 2,
    "GetProcessGroupAffinity": 3,
    "IsProcessInJob": 3,
    "QueryInformationJobObject": 5,
    "GetNumaHighestNodeNumber": 1,
    "GetLargePageMinimum": 0,
    "CreateMemoryResourceNotification": 1,
    "WaitForMultipleObjectsEx": 5,
    "WaitForMultipleObjects": 4,
    "PathRemoveArgsA": 1,
    "PathUnquoteSpacesA": 1,
    "PathUnquoteSpacesW": 1,
    "UuidToStringA": 2,
    "GetWindowDC": 1,
    "DllGetVersion": 1,
    "NtWriteFile": 9,
    "NtReadFile": 9,
    "Netbios": 1,
    "ExAllocatePoolWithTag": 3,
    "ExAllocatePool": 2,
    "GetCaretBlinkTime": 0,
    "CreateWaitableTimerA": 3,
    "CreateWaitableTimerW": 3,
    "IsThemeActive": 0,
    "GetQueuedCompletionStatus": 5,
    "GetQueuedCompletionStatusEx": 6,
    "WritePrivateProfileStringA": 4,
    "WritePrivateProfileStringW": 4,
    "GetPrivateProfileIntW": 4,
    "FindFirstUrlCacheEntryA": 3,
    "QueryFullProcessImageNameW": 4,
    "K32GetProcessImageFileNameW": 3,
    "GetModuleFileNameExA": 4,
    "GetModuleFileNameExW": 4,
    "Process32FirstW": 2,
    "Process32NextW": 2,
    "GetSystemFirmwareTable": 4,
    "MoveWindow": 6,
    "DdeInitializeA": 4,
    "DdeCreateStringHandleA": 3,
    "DdeNameService": 4,
    "GetFocus": 0,
    "RegCreateKeyExW": 9,
    "OpenWindowStationA": 3,
    "FindFirstFileExW": 6,
    "GetColorSpace": 1,
    "DragFinish": 1,
    "DuplicateIcon": 2,
    "GetPixel": 3,
    "GetROP2": 1,
    "ImpersonateNamedPipeClient": 1,
    "FloodFill": 4,
    "WNetConnectionDialog": 2,
    "GetShellWindow": 0,
    "VirtualQueryEx": 4,
    "SetUserObjectInformationW": 4,
    "AnimatePalette": 3,
    "CreateScalableFontResourceW": 4,
    "FillPath": 1,
    "StrStrIA": 2,
    "IsAppThemed": 0,
    "SHFreeNameMappings": 1,
    "AttachConsole": 1,
    "HtmlHelpA": 4,
    "OpenFile": 3,
    "OleQueryCreateFromData": 1,
    "MmIsAddressValid": 1,
    "ZwCreateFile": 11,
    "ZwQueryInformationFile": 5,
    "ZwReadFile": 9,
    "ZwClose": 1,
    "CreateDCA": 4,
    "CreateDCW": 4,
    "CreateBitmapIndirect": 1,
    "CreatePatternBrush": 1,
    "BeginPath": 1,
    "EndPath": 1,
    "LocalSize": 1,
    "AbortPath": 1,
    "GlobalFix": 1,
    "SQLFreeStmt": 2,
    "DialogBoxIndirectParamW": 5,
    "GetCPInfoExW": 3,
    "GetCPInfoExA": 3,
    "midiStreamPause": 1,
    "localtime": 1,
    "strftime": 4,
    "Shell_NotifyIconA": 2,
    "SaveDC": 1,
    "CoRevokeClassObject": 1,
    "FindTextW": 1,
    "FindActCtxSectionStringW": 5,
    "SetRectEmpty": 1,
    "LoadMenuW": 2,
    "SymSetOptions": 1,
    "SymInitialize": 3,
    "SymCleanup": 1,
    "PathRemoveFileSpecW": 1,
    "PathCombineW": 3,
    "AddFontResourceA": 1,
    "OpenWaitableTimerW": 3,
    "SetTextCharacterExtra": 2,
    "GetDCPenColor": 1,
    "SetMapMode": 2,
    "SetLayout": 2,
    "isalnum": 1,
    "SetSecurityInfo": 7,
    "QueryServiceStatus": 2,
    "GdipGraphicsClear": 2,
    "mciSendStringW": 4,
    "LdrFindResource_U": 4,
    "LdrAccessResource": 4,
    "FreeLibraryAndExitThread": 2,
    "GetLocaleInfoEx": 4,
    "CryptGenRandom": 3,
    "LockFileEx": 6,
    "UnlockFileEx": 5,
    "PathAppendW": 2,
    "RasEnumDevicesA": 3,
    "PathFileExistsA": 1,
    "PathFileExistsW": 1,
    "CreateMailslotA": 4,
    "RegQueryInfoKeyA": 12,
    "SetForegroundWindow": 1,
    "ToAscii": 5,
    "SetProcessDpiAwarenessContext": 1,
    "CreateThreadpoolWork": 3,
    "GetPixelFormat": 1,
    "midiOutCachePatches": 4,
    "CommDlgExtendedError": 0,
    "StrStrA": 2,
    "GetAdaptersInfo": 2,
    "EnumDisplaySettingsA": 3,
    "IsThreadAFiber": 0,
    "GetNearestColor": 2,
    "GetDateFormatA": 6,
    "GetDateFormatW": 6,
    "GetTimeFormatW": 6,
    "GetOpenFileNameA": 1,
    "CreateDialogIndirectParamW": 5,
    "CreateDialogParamA": 5,
    "SHSetLocalizedName": 3,
    "CreateNamedPipeA": 7,
    "CreateNamedPipeW": 7,
    "ConnectNamedPipe": 2,
    "EnumWindowStationsW": 2,
    "GetEnhMetaFileDescriptionA": 3,
    "SetCriticalSectionSpinCount": 2,
    "CredFree": 1,
    "SetConsoleTitleA": 1,
    "CLSIDFromProgID": 2,
    "PathCanonicalizeW": 2,
    "CoRegisterClassObject": 5,
    "PostThreadMessageW": 4,
    "PathGetArgsW": 1,
    "OpenThreadToken": 4,
    "VirtualAllocExNuma": 6,
    "WerRegisterMemoryBlock": 2,
    "EnumResourceTypesW": 3,
    "GetExitCodeThread": 2,
    "K32EnumProcessModulesEx": 5,
    "WindowFromPoint": 2,
    "EnumFontsA": 4,
    "SHGetStockIconInfo": 3,
    "PathIsDirectoryW": 1,
    "getaddrinfo": 4,
    "waveOutGetNumDevs": 0,
    "GetFileTitleA": 3,
    "GetCursor": 0,
    "log": 1,
    "getenv_s": 4,
    "LookupAccountNameW": 7,
    "RegGetKeySecurity": 4,
    "RegSetKeySecurity": 4,
    "SetupDiGetClassDevsA": 4,
    "SetupDiDestroyDeviceInfoList": 1,
    "CryptGenKey": 4,
    "CryptEncrypt": 6,
    "CryptDecrypt": 6,
    "CryptDestroyKey": 1,
    "CryptReleaseContext": 2,
    "CryptImportKey": 6,
    "CryptExportKey": 6,
    "BCryptOpenAlgorithmProvider": 4,
    "BCryptEncrypt": 10,
    "BCryptDecrypt": 10,
    "BCryptGenRandom": 4,
    "FindResourceA": 3,
    "FindResourceW": 3,
    "LoadResource": 2,
    "SizeofResource": 2,
    "LockResource": 1,
    "FreeResource": 1,
    "GetStdHandle": 1,
    "GetFileType": 1,
    "CharNextA": 1,
    "CharNextW": 1,
    "setlocale": 2,
    "__set_app_type": 1,
    "_set_app_type": 1,
    "__setusermatherr": 1,
    "_set_fmode": 1,
    "_configthreadlocale": 1,
    "_set_new_mode": 1,
    "__lconv_init": 0,
    "_initialize_narrow_environment": 0,
    "_configure_narrow_argv": 1,
    "_initialize_wide_environment": 0,
    "_configure_wide_argv": 1,
    "__p__fmode": 0,
    "__p__commode": 0,
    "__p___initenv": 0,
    "__p___winitenv": 0,
    "GetProcessAffinityMask": 3,
    "SetProcessPriorityBoost": 2,
    "DuplicateHandle": 7,
    "ProcessPrng": 2,
    "SetConsoleCtrlHandler": 2,
    "PowerRegisterSuspendResumeNotification": 3,
    "GetCurrentPackageId": 2,
    "NtCreateWaitCompletionPacket": 3,
    "NtAssociateWaitCompletionPacket": 8,
    "NtCancelWaitCompletionPacket": 2,
    "GetTempFileNameW": 4,
    "_controlfp": 2,
    "EncodePointer": 1,
    "DecodePointer": 1,
    "GetACP": 0,
    "GetOEMCP": 0,
    "IsValidCodePage": 1,
    "GetCPInfo": 2,
    "GetStringTypeW": 4,
    "GetLocaleInfoA": 4,
    "GetLocaleInfoW": 4,
    "MultiByteToWideChar": 6,
    "WideCharToMultiByte": 8,
    "GetEnvironmentStringsW": 0,
    "FreeEnvironmentStringsW": 1,
    "SetErrorMode": 1,
    "SetHandleCount": 1,
    "GetModuleHandleExA": 3,
    "GetModuleHandleExW": 3,
    "LoadLibraryExW": 3,
    "GetFileAttributesW": 1,
    "RegQueryValueExW": 6,
    "RtlInitializeCriticalSection": 1,
    "RtlDeleteCriticalSection": 1,
    "RtlEnterCriticalSection": 1,
    "RtlLeaveCriticalSection": 1,
    "LdrDisableThreadCalloutsForDll": 1,
    "EtwRegisterTraceGuidsW": 7,
    "_o__initialize_onexit_table": 1,
    "_o__register_onexit_function": 2,
    "_o__execute_onexit_table": 1,
    "GetSystemTime": 1,
    "GetLocalTime": 1,
    "GetComputerNameW": 2,
    "GetComputerNameExW": 3,
    "GetComputerNameExA": 3,
    "SetProcessDPIAware": 0,
    "GetUserNameW": 2,
    "NtQueryInformationProcess": 5,
    "NtSetInformationThread": 4,
    "GetCurrentThread": 0,
    "GetProcessId": 1,
    "FlsAlloc": 1,
    "FlsGetValue": 1,
    "FlsSetValue": 2,
    "FlsFree": 1,
    "lstrlen": 1,
    "lstrcpynA": 3,
    "GetDriveTypeA": 1,
    "LCMapStringA": 6,
    "LCMapStringW": 6,
    "InterlockedIncrement": 1,
    "InterlockedDecrement": 1,
    "GetKeyboardType": 1,
    "GetLongPathNameA": 3,
    "GetLongPathNameW": 3,
    "GetThreadLocale": 0,
    "SetThreadLocale": 1,
    "GetUserDefaultLCID": 0,
    "GetSystemDefaultLCID": 0,
    "LoadStringA": 4,
    "LoadStringW": 4,
    "MessageBoxA": 4,
    "MessageBoxW": 4,
    "malloc": 1,
    "free": 1,
    "GetStringTypeA": 5,
    "GetProcessWindowStation": 0,
    "SetProcessWindowStation": 1,
    "GetUserObjectInformationW": 5,
    "GetUserObjectInformationA": 5,
    "GetThreadDesktop": 1,
    "GetDesktopWindow": 0,
    "OpenInputDesktop": 3,
    "CloseDesktop": 1,
    "GetSystemMetrics": 1,
    "NtQuerySystemInformation": 4,
    "NtQueryObject": 5,
    "NtDuplicateObject": 7,
    "NtClose": 1,
    "NtAllocateVirtualMemory": 6,
    "NtFreeVirtualMemory": 4,
    "NtProtectVirtualMemory": 5,
    "NtQueryVirtualMemory": 6,
    "ZwQueryInformationProcess": 5,
    "ZwQuerySystemInformation": 4,
    "ZwSetInformationThread": 4,
    "ZwQueryVirtualMemory": 6,
    "ZwProtectVirtualMemory": 5,
    "ZwAllocateVirtualMemory": 6,
    "ZwFreeVirtualMemory": 4,
    "NtOpenFile": 6,
    "ZwOpenFile": 6,
    "NtCreateSection": 7,
    "ZwCreateSection": 7,
    "NtMapViewOfSection": 10,
    "ZwMapViewOfSection": 10,
    "RtlInitUnicodeString": 2,
    "RtlZeroMemory": 2,
    "RtlGetVersion": 1,
    "RtlImageNtHeader": 1,
    "RtlImageDirectoryEntryToData": 4,
    "RtlAddFunctionTable": 3,
    "RtlDeleteFunctionTable": 1,
    "RtlLookupFunctionEntry": 3,
    "RtlVirtualUnwind": 7,
    "RtlCaptureContext": 1,
    "LdrLoadDll": 4,
    "LdrGetDllHandle": 4,
    "LdrGetProcedureAddress": 4,
    "CorExitProcess": 1,
    "IsProcessorFeaturePresent": 1,
    "wsprintfA": 2,
    "InitializeCriticalSectionEx": 3,
    "RtlInitAnsiString": 2,
    "RtlAnsiStringToUnicodeString": 3,
    "RtlFreeUnicodeString": 1,
    "CreateToolhelp32Snapshot": 2,
    "Process32First": 2,
    "Process32Next": 2,
    "FindAtomA": 1,
    "abort": 0,
    "HeapSize": 3,
    "HeapReAlloc": 4,
    "GetTimeZoneInformation": 1,
    "SHGetSpecialFolderPathA": 4,
    "SHGetFolderPathA": 5,
    "SHGetFolderPathW": 5,
    "DeviceIoControl": 8,
    "CloseServiceHandle": 1,
    "CreateThread": 6,
    "_beginthreadex": 6,
    "_beginthread": 3,
    "_endthreadex": 1,
    "IsOS": 1,
    "SHELL32_IsSystemUpgradeInProgress": 0,
    # ---- 云镜 v2：CRT 启动链 / 高频桩 ----
    "__reentry_return__": 0,
    "__getmainargs": 5,
    "__wgetmainargs": 5,
    "__p___argc": 0,
    "__p___argv": 0,
    "__p___wargv": 0,
    "__p__environ": 0,
    "__p___winitenv": 0,
    "_get_initial_narrow_environment": 0,
    "_get_initial_wide_environment": 0,
    "_initterm": 2,
    "_initterm_e": 2,
    "_assert": 3,
    "_wassert": 3,
    "_lock": 1,
    "_unlock": 1,
    "_wsetlocale": 2,
    "_time64": 1,
    "exit": 1,
    "_exit": 1,
    "_cexit": 0,
    "strlen": 1,
    "wcslen": 1,
    "strcmp": 2,
    "strncmp": 3,
    "strcpy": 2,
    "strcpy_s": 3,
    "strcat": 2,
    "strchr": 2,
    "strstr": 2,
    "strrchr": 2,
    "_strcmpi": 2,
    "tolower": 1,
    "toupper": 1,
    "wcscmp": 2,
    "wcscpy": 2,
    "wcscpy_s": 3,
    "wcscat_s": 3,
    "_wfindfirst64": 2,
    "_wfindnext64": 2,
    "_findfirst64": 2,
    "_findnext64": 2,
    "wcsrchr": 2,
    "_wcsicmp": 2,
    "memcmp": 3,
    "memmove": 3,
    "_mbsnbcpy": 3,
    "atoi": 1,
    "_atoi64": 1,
    "strtol": 3,
    "DisableThreadLibraryCalls": 1,
    "InitializeSListHead": 1,
    "InterlockedFlushSList": 1,
    "CreateEventA": 4,
    "CreateEventW": 4,
    "OpenEventA": 3,
    "OpenEventW": 3,
    "SetEvent": 1,
    "ResetEvent": 1,
    "GetSystemDefaultUILanguage": 0,
    "GetUserDefaultUILanguage": 0,
    "GetSystemDefaultLangID": 0,
    "GetUserDefaultLangID": 0,
    "GetConsoleOutputCP": 0,
    "IsValidLocale": 2,
    "EnumCalendarInfoA": 4,
    "EnumCalendarInfoW": 4,
    "GetThreadUILanguage": 0,
    "SetThreadUILanguage": 1,
    "GetThreadPreferredUILanguages": 4,
    "SetThreadPreferredUILanguages": 3,
    "GetVersionExW": 1,
    "VerifyVersionInfoA": 3,
    "VerifyVersionInfoW": 3,
    "VerSetConditionMask": 3,
    "AreFileApisANSI": 0,
    "HeapSetInformation": 4,
    "HeapDestroy": 1,
    "GlobalLock": 1,
    "GlobalUnlock": 1,
    "lstrlenW": 1,
    "lstrcpyA": 2,
    "lstrcpyW": 2,
    "lstrcatA": 2,
    "lstrcatW": 2,
    "lstrcmpA": 2,
    "lstrcmpW": 2,
    "lstrcmpiA": 2,
    "lstrcmpiW": 2,
    "CharLowerA": 1,
    "CharLowerW": 1,
    "CharUpperA": 1,
    "CharUpperW": 1,
    "GetPrivateProfileStringA": 6,
    "GetPrivateProfileStringW": 6,
    "GetActiveWindow": 0,
    "GetInputState": 0,
    "GetMessageA": 4,
    "GetMessageW": 4,
    "PeekMessageA": 5,
    "PeekMessageW": 5,
    "PostThreadMessageA": 4,
    "RegisterWindowMessageA": 1,
    "RegisterWindowMessageW": 1,
    "GetClassInfoExA": 3,
    "GetClassInfoExW": 3,
    "RegisterClassExA": 1,
    "RegisterClassExW": 1,
    "LoadCursorA": 2,
    "LoadCursorW": 2,
    "LoadIconA": 2,
    "LoadIconW": 2,
    "GetSysColor": 1,
    "FindWindowA": 2,
    "SetWindowPos": 7,
    "SetWindowTextA": 2,
    "SetWindowTextW": 2,
    "SHFileOperationA": 1,
    "SHFileOperationW": 1,
    "FindWindowW": 2,
    "GetForegroundWindow": 0,
    "WSACleanup": 0,
    "WSAGetLastError": 0,
    "htons": 1,
    "ntohs": 1,
    "htonl": 1,
    "ntohl": 1,
    "ioctlsocket": 3,
    "select": 5,
    "gethostname": 2,
    "InternetGetConnectedState": 2,
    "RegOpenKeyA": 3,
    "RegCreateKeyA": 3,
    "RegEnumKeyExA": 8,
    "RegEnumKeyExW": 8,
    "RegEnumValueA": 8,
    "RegEnumValueW": 8,
    "EventRegister": 4,
    "EventUnregister": 1,
    "EventSetInformation": 4,
    "RegisterTraceGuidsW": 8,
    "UnregisterTraceGuids": 1,
    "InitializeSRWLock": 1,
    "AcquireSRWLockExclusive": 1,
    "AcquireSRWLockShared": 1,
    "ReleaseSRWLockExclusive": 1,
    "ReleaseSRWLockShared": 1,
    "TryAcquireSRWLockExclusive": 1,
    "TryAcquireSRWLockShared": 1,
    "InitializeConditionVariable": 1,
    "SleepConditionVariableCS": 3,
    "SleepConditionVariableSRW": 4,
    "WakeConditionVariable": 1,
    "WakeAllConditionVariable": 1,
    "InitOnceExecuteOnce": 4,
    "InitOnceBeginInitialize": 4,
    "InitOnceComplete": 3,
    "AddAtomA": 1,
    "AddAtomW": 1,
    "GlobalAddAtomA": 1,
    "GlobalAddAtomW": 1,
    "FindAtomW": 1,
    "GlobalFindAtomA": 1,
    "GlobalFindAtomW": 1,
    "GetAtomNameA": 3,
    "GetAtomNameW": 3,
    "GlobalGetAtomNameA": 3,
    "GlobalGetAtomNameW": 3,
    "DeleteAtom": 1,
    "PathFindFileNameA": 1,
    "PathFindFileNameW": 1,
    "SHGetSpecialFolderPathW": 4,
    "CoCreateGuid": 1,
    "UuidCreate": 1,
    "SetLocalTime": 1,
    "EnumResourceNamesA": 4,
    "EnumResourceNamesW": 4,
    "GetProcessTimes": 5,
    "LCMapStringEx": 9,
    # ---- 云镜 v3：UCRT/C++ 分配链、退出表、缺失的常用 CRT / Win32 / Shell 桩 ----
    "SHGetValueA": 6,
    "SHSetValueA": 6,
    "SHGetValueW": 6,
    "SHSetValueW": 6,
    "_o_malloc": 1,
    "_o_calloc": 2,
    "_o_realloc": 2,
    "_o_free": 1,
    "_o__callnewh": 1,
    "_o__msize": 1,
    "_malloc_base": 1,
    "_callnewh": 1,
    "??2@YAPAXI@Z": 1,
    "??3@YAXPAX@Z": 1,
    "??_U@YAPAXI@Z": 1,
    "??_V@YAXPAX@Z": 1,
    "_CxxThrowException": 2,
    "_initialize_onexit_table": 1,
    "_register_onexit_function": 2,
    "_execute_onexit_table": 1,
    "__dllonexit": 3,
    "_onexit": 1,
    "atexit": 1,
    "_crt_atexit": 1,
    "_register_thread_local_exe_atexit_callback": 1,
    "_o___stdio_common_vsprintf": 7,
    "_o___stdio_common_vswprintf": 7,
    "__stdio_common_vsprintf": 7,
    "__stdio_common_vswprintf": 7,
    "strncpy_s": 4,
    "_Mtx_init_in_situ": 2,
    "_Mtx_destroy_in_situ": 1,
    "IsDBCSLeadByte": 1,
    "IsDBCSLeadByteEx": 2,
    "FlsGetValue2": 1,
    "RtlRegisterFeatureConfigurationChangeNotification": 4,
    "RtlQueryFeatureConfiguration": 4,
    "RtlDllShutdownInProgress": 0,
    "RtlDisownModuleHeapAllocation": 2,
    "RtlInitializeResource": 1,
    "GetSystemDirectoryW": 2,
    "GetWindowsDirectoryW": 2,
    "GetEnvironmentVariableW": 3,
    "RegGetValueA": 7,
    "RegGetValueW": 7,
    "RegisterClipboardFormatA": 1,
    "RegisterClipboardFormatW": 1,
    "GetLogicalProcessorInformation": 2,
    "GetDC": 1,
    "ReleaseDC": 2,
    "GetDeviceCaps": 2,
    "MulDiv": 3,
    "GetStockObject": 1,
    "CreatePalette": 1,
    "MoveToEx": 4,
    "GetTextMetricsA": 2,
    "GetSystemPaletteEntries": 4,
    "SelectObject": 2,
    "DeleteObject": 1,
    "CreateSolidBrush": 1,
    "SelectPalette": 3,
    "RealizePalette": 1,
    "GetObjectA": 3,
    "GetTextExtentPoint32A": 4,
    "SetTimer": 4,
    "EnumWindows": 2,
    "EnumChildWindows": 3,
    "CopyFileExA": 6,
    "SetEndOfFile": 1,
    "GetLastActivePopup": 1,
    "RaiseException": 4,
    "time": 1,
    "srand": 1,
    "rand": 0,
    "sprintf": 2,
    "sprintf_s": 3,
    "_snprintf": 3,
    "snprintf": 3,
    "_vsnprintf": 4,
    "vsnprintf": 4,
    "vsprintf": 3,
    "swprintf": 2,
    "_snwprintf": 3,
    "vprintf": 2,
    "wsprintfW": 2,
    "_stricmp": 2,
    "_strlwr": 1,
    "GetTempFileNameA": 4,
    "DllFunctionCall": 1,
    # ---- 云镜 v4：纯行为模拟补全（CRT stdio / 文件语义 / 常用 Win32） ----
    "OpenMutexW": 3,
    "CreateMutexExA": 4,
    "GetFileSizeEx": 2,
    "SetFilePointerEx": 4,
    "GetFileInformationByHandle": 2,
    "FlushFileBuffers": 1,
    "__GetMainArgs": 5,
    "__wGetMainArgs": 5,
    "fopen": 2,
    "_wfopen": 2,
    "fopen_s": 3,
    "_fsopen": 3,
    "fclose": 1,
    "fread": 4,
    "fwrite": 4,
    "fseek": 3,
    "_fseeki64": 3,
    "ftell": 1,
    "_ftelli64": 1,
    "fgets": 3,
    "fputs": 2,
    "fgetws": 3,
    "fputws": 2,
    "fgetwc": 1,
    "ungetwc": 1,
    "rename": 2,
    "remove": 1,
    "_unlink": 1,
    "fputc": 2,
    "getc": 1,
    "putc": 2,
    "fgetc": 1,
    "fflush": 1,
    "feof": 1,
    "ferror": 1,
    "rewind": 1,
    "fprintf": 2,
    "fwprintf": 2,
    "printf": 1,
    "puts": 1,
    "vfprintf": 3,
    "wsprintfW": 2,
    "GetDiskFreeSpaceW": 5,
    "GetSysColorBrush": 1,
    "GetClipboardSequenceNumber": 0,
    "OpenClipboard": 1,
    "CloseClipboard": 0,
    "EmptyClipboard": 0,
    "GetClipboardData": 1,
    "SetClipboardData": 2,
    "IsClipboardFormatAvailable": 1,
    "GetAsyncKeyState": 1,
    "ShowWindow": 2,
    "IsWindow": 1,
    "IsWindowVisible": 1,
    "IsWindowEnabled": 1,
    "IsIconic": 1,
    "IsZoomed": 1,
    "ShowOwnedPopups": 2,
    "DestroyWindow": 1,
    "EnableWindow": 2,
    "RedrawWindow": 4,
    "InvalidateRect": 3,
    "ValidateRect": 2,
    "GetClientRect": 2,
    "GetWindowRect": 2,
    "AdjustWindowRectEx": 4,
    "MapWindowPoints": 4,
    "ClientToScreen": 2,
    "ScreenToClient": 2,
    "GetParent": 1,
    "SetParent": 2,
    "GetWindow": 2,
    "GetTopWindow": 1,
    "GetWindowThreadProcessId": 2,
    "GetClassNameA": 3,
    "GetClassNameW": 3,
    "GetWindowTextA": 3,
    "GetWindowTextW": 3,
    "GetWindowTextLengthA": 1,
    "GetWindowTextLengthW": 1,
    "SetWindowTextA": 2,
    "SetWindowTextW": 2,
    "GetMenu": 1,
    "SetMenu": 2,
    "GetSubMenu": 2,
    "GetMenuItemCount": 1,
    "GetMenuItemID": 2,
    "EnableMenuItem": 3,
    "CheckMenuItem": 3,
    "DrawMenuBar": 1,
    "DestroyMenu": 1,
    "CreatePopupMenu": 0,
    "AppendMenuA": 5,
    "AppendMenuW": 5,
    "InsertMenuA": 5,
    "InsertMenuW": 5,
    "RemoveMenu": 3,
    "DeleteMenu": 3,
    "SetTimer": 4,
    "KillTimer": 2,
    "GetCursorPos": 1,
    "SetCursorPos": 2,
    "SetCursor": 1,
    "ShowCursor": 1,
    "LoadIconA": 2,
    "LoadIconW": 2,
    "LoadCursorA": 2,
    "LoadCursorW": 2,
    "DestroyIcon": 1,
    "DestroyCursor": 1,
    "LoadImageA": 6,
    "LoadImageW": 6,
    "LoadBitmapA": 2,
    "DeleteObject": 1,
    "CreateCompatibleDC": 1,
    "DeleteDC": 1,
    "SelectObject": 2,
    "CreateCompatibleBitmap": 3,
    "CreateBitmap": 5,
    "BitBlt": 9,
    "StretchBlt": 11,
    "CreateFontIndirectA": 1,
    "CreateFontIndirectW": 1,
    "CreateSolidBrush": 1,
    "CreatePen": 3,
    "GetObjectA": 3,
    "GetObjectW": 3,
    "GetTextExtentPoint32A": 4,
    "GetTextExtentPoint32W": 4,
    "SetTextColor": 2,
    "SetBkColor": 2,
    "SetBkMode": 2,
    "GetBkMode": 1,
    "FillRect": 3,
    "FrameRect": 3,
    "PatBlt": 6,
    "CreateDIBitmap": 6,
    "GetDIBits": 7,
    "SetDIBits": 7,
    "CreateDIBSection": 6,
    "VariantCopy": 2,
    "VariantClear": 1,
    "VariantInit": 1,
    "CLSIDFromString": 2,
    "StringFromCLSID": 2,
    "CoTaskMemAlloc": 1,
    "CoCreateInstance": 5,
    "CoInitializeEx": 2,
    "CoUninitialize": 0,
    "CoCreateGuid": 1,
    "OleInitialize": 1,
    "OleUninitialize": 0,
    "GetClassInfoA": 3,
    "GetClassInfoW": 3,
    "RegisterClassA": 1,
    "RegisterClassW": 1,
    "RegisterClassExA": 1,
    "RegisterClassExW": 1,
    "UnregisterClassA": 2,
    "UnregisterClassW": 2,
    "CreateWindowExA": 12,
    "CreateWindowExW": 12,
    "DefWindowProcA": 4,
    "DefWindowProcW": 4,
    "CallWindowProcA": 5,
    "CallWindowProcW": 5,
    "PeekMessageA": 5,
    "PeekMessageW": 5,
    "GetMessageA": 4,
    "GetMessageW": 4,
    "TranslateMessage": 1,
    "DispatchMessageA": 1,
    "DispatchMessageW": 1,
    "PostQuitMessage": 1,
    "GetMessagePos": 0,
    "GetMessageTime": 0,
    "MonitorFromWindow": 2,
    "GetMonitorInfoA": 2,
    "GetMonitorInfoW": 2,
    "EnumDisplayMonitors": 4,
    "TrackPopupMenu": 7,
    "GetSystemMenu": 2,
    "GetWindowPlacement": 2,
    "SetWindowPlacement": 2,
    "MapVirtualKeyA": 2,
    "GetKeyboardState": 1,
    "MessageBeep": 1,
    "FlashWindow": 2,
    "UpdateWindow": 1,
    "GetWindowLongA": 2,
    "GetWindowLongW": 2,
    "SetWindowLongA": 3,
    "SetWindowLongW": 3,
    "InterlockedExchange": 2,
    "InterlockedCompareExchange": 3,
    "InterlockedExchangeAdd": 2,
    "timeGetTime": 0,
    "CharLowerBuffW": 2,
    "CharUpperBuffW": 2,
    "CharPrevA": 2,
    "CharNextA": 1,
    "CharPrevW": 2,
    "CharNextW": 1,
    "IsCharAlphaNumericA": 1,
    "IsCharAlphaNumericW": 1,
    "IsCharUpperA": 1,
    "IsCharLowerA": 1,
    "CompareStringA": 6,
    "CompareStringW": 6,
    "CompareStringOrdinal": 5,
    "ConvertDefaultLocale": 1,
    "LCIDToLocaleName": 4,
    "GetUserDefaultLocaleName": 2,
    "GetSystemDefaultLocaleName": 2,
    "AllocateAndInitializeSid": 11,
    "FreeSid": 1,
    "AreAllAccessesGranted": 2,
    "RevertToSelf": 0,
    "PathStripToRootA": 1,
    "PathStripToRootW": 1,
    "PathIsUNCA": 1,
    "PathIsUNCW": 1,
    "SetThreadExecutionState": 1,
    "SetClassLongA": 3,
    "SetClassLongW": 3,
    "GetTextMetricsA": 2,
    "GetTextMetricsW": 2,
    "GetPriorityClass": 1,
    "GetExitCodeProcess": 2,
    "StringFromGUID2": 3,
    "VarBstrFromBool": 4,
    "RegFlushKey": 1,
    "AttachThreadInput": 3,
    "SetProcessShutdownParameters": 2,
    "GetMenuCheckMarkDimensions": 0,
    "SetPolyFillMode": 2,
    "ImmGetDefaultIMEWnd": 1,
    "OleInitialize": 1,
    "OleUninitialize": 0,
    "CoInitialize": 1,
    "CoInitializeEx": 2,
    "CoUninitialize": 0,
    "GetCharABCWidthsI": 5,
    "_ismbblead": 1,
    "_setmbcp": 1,
    "_ismbslead": 2,
    "GetErrorMode": 0,
    "WerGetFlags": 2,
    "WerSetFlags": 1,
    "AddVectoredExceptionHandler": 2,
    "AddVectoredContinueHandler": 2,
    "RemoveVectoredExceptionHandler": 1,
    "timeBeginPeriod": 1,
    "timeEndPeriod": 1,
    "SetDefaultDllDirectories": 1,
    "CreateWaitableTimerExW": 4,
    "CreateWaitableTimerW": 3,
    "SetWaitableTimer": 6,
    "CancelWaitableTimer": 1,
    "RegisterClassA": 1,
    "RegisterClassW": 1,
    "GetClassInfoA": 3,
    "GetClassInfoW": 3,
    "InitCommonControls": 0,
    "InitCommonControlsEx": 1,
    "LBItemFromPt": 4,
    "SHGetImageList": 3,
    "IsUserAnAdmin": 0,
    "GetKeyboardLayout": 1,
    "EnumDisplayMonitors": 4,
    "SystemParametersInfoA": 4,
    "SystemParametersInfoW": 4,
    "OemToCharA": 2,
    "CharToOemA": 2,
    "SHGetFileInfoA": 5,
    "SHGetFileInfoW": 5,
    "calloc": 2,
    "realloc": 2,
    "RtlGetCurrentPeb": 0,
    "lstrcpynW": 3,
    "RtlUnwind": 4,
    "RtlCaptureContext": 1,
    "SetUnhandledExceptionFilter": 1,
    "LCMapStringA": 6,
    "GetFileSecurityW": 5,
    "LockFile": 5,
    "UnlockFile": 5,
    "DisconnectNamedPipe": 1,
    "GetNamedPipeInfo": 5,
    "LoadBitmapW": 2,
    "UpdateWindow": 1,
    "GetScrollRange": 4,
    "SetCaretBlinkTime": 1,
    "keybd_event": 4,
    "GetCurrentHwProfileA": 1,
    "InternetCheckConnectionA": 3,
    "CopyFileW": 3,
    "MoveFileW": 2,
    "MoveFileExA": 3,
    "MoveFileExW": 3,
    "CopyFileExW": 6,
    "DeleteFileW": 1,
    "SetFileAttributesW": 2,
    "CreateDirectoryW": 2,
    "RemoveDirectoryA": 1,
    "RemoveDirectoryW": 1,
    "GetCurrentDirectoryA": 2,
    "GetCurrentDirectoryW": 2,
    "SetCurrentDirectoryA": 1,
    "SetCurrentDirectoryW": 1,
    "GetWindowsDirectoryA": 2,
    "GetWindowsDirectoryW": 2,
    "GetSystemDirectoryA": 2,
    "GetSystemDirectoryW": 2,
    "GetTempPathA": 2,
    "GetTempPathW": 2,
    "GetFullPathNameA": 4,
    "GetFullPathNameW": 4,
    "GetShortPathNameA": 3,
    "GetShortPathNameW": 3,
    "GetLongPathNameA": 3,
    "GetLongPathNameW": 3,
    "GetDriveTypeA": 1,
    "GetDriveTypeW": 1,
    "GetDiskFreeSpaceA": 5,
    "GetDiskFreeSpaceExA": 4,
    "GetDiskFreeSpaceExW": 4,
    "GetLogicalDrives": 0,
    "GetLogicalDriveStringsA": 2,
    "GetLogicalDriveStringsW": 2,
    "FindFirstFileW": 2,
    "FindNextFileW": 2,
    "GetVolumeInformationA": 8,
    "GetVolumeInformationW": 8,
    "SetVolumeLabelA": 2,
    "SetVolumeLabelW": 2,
    "GetFileType": 1,
    "GetFileTime": 4,
    "SetFileTime": 4,
    "SetFilePointer": 4,
    "GetFileAttributesExA": 3,
    "GetFileAttributesExW": 3,
    "_vsnprintf": 4,
    "vsnprintf": 4,
    "sprintf_s": 3,
    "_snprintf": 3,
    "snprintf": 3,
    "vsprintf": 3,
    "swprintf": 2,
    "_snwprintf": 3,
    "vprintf": 2,
    "GetProcessHeap": 0,
    "HeapSize": 3,
    "HeapReAlloc": 4,
    "HeapValidate": 3,
    "IsBadReadPtr": 2,
    "IsBadWritePtr": 2,
    "IsBadCodePtr": 1,
    "GetCurrentThread": 0,
    "OpenThread": 3,
    "SuspendThread": 1,
    "ResumeThread": 1,
    "TerminateThread": 2,
    "SetThreadPriority": 2,
    "GetThreadPriority": 1,
    "GetThreadContext": 2,
    "SetThreadContext": 2,
    "SwitchToThread": 0,
    "TryEnterCriticalSection": 1,
    "InitializeSRWLock": 1,
    "AcquireSRWLockExclusive": 1,
    "ReleaseSRWLockExclusive": 1,
    "AcquireSRWLockShared": 1,
    "ReleaseSRWLockShared": 1,
    "InitializeConditionVariable": 1,
    "WakeConditionVariable": 1,
    "WakeAllConditionVariable": 1,
    "SleepConditionVariableCS": 3,
    "SleepConditionVariableSRW": 4,
    "GetVersionExA": 1,
    "GetVersionExW": 1,
    "VerifyVersionInfoA": 3,
    "VerifyVersionInfoW": 3,
    "VerSetConditionMask": 3,
    "IsWow64Process": 2,
    "GetNativeSystemInfo": 1,
    "GlobalMemoryStatusEx": 1,
    "GlobalMemoryStatus": 1,
    "GetSystemInfo": 1,
    "GetSystemTimes": 3,
    "QueryPerformanceFrequency": 1,
    "QueryPerformanceCounter": 1,
    "GetLocalTime": 1,
    "GetSystemTimeAsFileTime": 1,
    "FileTimeToSystemTime": 2,
    "SystemTimeToFileTime": 2,
    "FileTimeToLocalFileTime": 2,
    "LocalFileTimeToFileTime": 2,
    "CompareFileTime": 2,
    "GetTimeZoneInformation": 1,
    "GetTickCount64": 0,
    "GetProcessTimes": 5,
    "GetThreadTimes": 5,
    # r12f: 高频 GUI/控制台/CRT/进程查询批量桩
    "CharLowerBuffA": 2,
    "CharUpperBuffA": 2,
    "GlobalReAlloc": 3,
    "GetProcessHandleCount": 2,
    "SetProcessAffinityMask": 2,
    "GetProcessAffinityMask": 3,
    "RegEnumKeyA": 4,
    "RegEnumKeyW": 4,
    "VirtualLock": 2,
    "VirtualUnlock": 2,
    "GetKeyState": 1,
    "GetClipboardOwner": 0,
    "SetMenuContextHelpId": 2,
    "GetMenuContextHelpId": 1,
    "GetStringTypeExW": 5,
    "SetPropW": 3,
    "SetPropA": 3,
    "RemovePropW": 2,
    "RemovePropA": 2,
    "SetCaretPos": 2,
    "GetCaretPos": 1,
    "GetConsoleCP": 0,
    "GetConsoleOutputCP": 0,
    "GetConsoleMode": 2,
    "SetConsoleMode": 2,
    "GetMessageTime": 0,
    "GetMessagePos": 0,
    "GetCursorInfo": 1,
    "GetMenuInfo": 2,
    "GetMenuBarInfo": 4,
    "GetListBoxInfo": 1,
    "GetComboBoxInfo": 2,
    "GetMenuItemID": 2,
    "GetBitmapBits": 3,
    "NtFlushInstructionCache": 3,
    "FindClose": 1,
    "GetStretchBltMode": 1,
    "wglCopyContext": 3,
    "ActivateKeyboardLayout": 2,
    "SysReAllocStringLen": 3,
    "___mb_cur_max_func": 0,
    "___lc_codepage_func": 0,
    "mbrtowc": 4,
    "wcrtomb": 3,
    "wctype": 1,
    "__acrt_iob_func": 1,
    "rand_s": 1,
    "setvbuf": 4,
    "_set_invalid_parameter_handler": 1,
    # r12h：系统/UI/CLR/CRT 扩展
    "SystemFunction036": 2,
    "RtlGetNtVersionNumbers": 3,
    "RtlPcToFileHeader": 2,
    "NtWaitForSingleObject": 3,
    "SetThreadStackGuarantee": 1,
    "SetThreadDescription": 2,
    "GetThreadId": 1,
    "GetTempPath2W": 2,
    "WriteConsoleW": 5,
    "WriteConsoleA": 5,
    "setbuf": 2,
    "ungetc": 2,
    "CommandLineToArgvW": 2,
    "GetCursorPos": 1,
    "CreatePopupMenu": 0,
    "DestroyMenu": 1,
    "MapVirtualKeyW": 2,
    "MapVirtualKeyA": 2,
    "GetKeyboardLayoutList": 2,
    "LoadBitmapA": 2,
    "LoadBitmapW": 2,
    "CreateFontIndirectA": 1,
    "CreateFontIndirectW": 1,
    "ImageList_Add": 2,
    "DestroyIcon": 1,
    "DestroyCursor": 1,
    "GetCapture": 0,
    "GetDoubleClickTime": 0,
    "LocalReAlloc": 3,
    "PathUndecorateW": 1,
    "PathUndecorateA": 1,
    "WaitNamedPipeA": 2,
    "WaitNamedPipeW": 2,
    "AnyPopup": 0,
    "ObjectPrivilegeAuditAlarmW": 8,
    "ObjectPrivilegeAuditAlarmA": 8,
    "CLRCreateInstance": 3,
    "memchr": 3,
    "GetSystemTimePreciseAsFileTime": 1,
    "CorBindToRuntimeEx": 6,
    "CoCreateInstance": 5,
    "SetEnvironmentVariableW": 2,
    "SetEnvironmentVariableA": 2,
    "SetDllDirectoryW": 1,
    "SetProcessDEPPolicy": 1,
    "GetSystemDEPPolicy": 0,
    "Wow64DisableWow64FsRedirection": 1,
    "Wow64RevertWow64FsRedirection": 1,
    "SetThreadErrorMode": 2,
    "GetFileVersionInfoSizeW": 2,
    "GetFileVersionInfoSizeExW": 3,
    "__iob_func": 0,
    "__p__acmdln": 0,
    "__p__wcmdln": 0,
    "_stat": 2,
    "_stat64": 2,
    "_fstat": 2,
    "_fstat64": 2,
    "_open_osfhandle": 2,
    "_get_osfhandle": 1,
    "_fdopen": 2,
    "_fileno": 1,
    "_setmode": 2,
    "_close": 1,
    "_lseek": 2,
    "_lopen": 2,
    "_lread": 3,
    "_lwrite": 3,
    "_lclose": 1,
    "_errno": 0,
    "_isatty": 1,
    "_commit": 1,
    "_controlfp_s": 3,
    "_fpreset": 0,
    "_clearfp": 0,
    "_statusfp": 0,
    "_invalid_parameter_noinfo": 0,
    "_invalid_parameter_noinfo_noreturn": 0,
    "_amsg_exit": 1,
    # r12h 第二批
    "DeleteDC": 1,
    "LoadImageA": 6,
    "LoadImageW": 6,
    "GetIconInfo": 2,
    "GlobalDeleteAtom": 1,
    "strncpy": 3,
    "wvsprintfW": 3,
    "wvsprintfA": 3,
    "wvnsprintfW": 4,
    "wvnsprintfA": 4,
    "RtlDecompressBuffer": 6,
    "GetMenu": 1,
    "GetSystemMenu": 2,
    "GetMenuItemCount": 1,
    "GetMenuItemInfoA": 4,
    "GetMenuItemInfoW": 4,
    "GetMenuStringA": 5,
    "GetMenuStringW": 5,
    "GetMenuState": 3,
    "DeleteMenu": 3,
    "SetClassLongA": 3,
    "DialogBoxParamA": 5,
    "DialogBoxParamW": 5,
    "CreateWindowExA": 12,
    "CreateWindowExW": 12,
    "AppPolicyGetProcessTerminationMethod": 2,
    "AppPolicyGetThreadInitializationType": 2,
    "OpenSCManagerW": 3,
    "OpenServiceW": 3,
    "SHGetMalloc": 1,
    "GetKeyboardState": 1,
    "GetKeyboardLayoutNameA": 1,
    "GetKeyboardLayoutNameW": 1,
    "GetKeyNameTextA": 3,
    "GetKeyNameTextW": 3,
    "WinHelpA": 4,
    "WinHelpW": 4,
    "FreeConsole": 0,
    "CreatePen": 3,
    "CryptStringToBinaryA": 7,
    "setsockopt": 5,
    "NtWaitForKeyedEvent": 4,
    "WriteTapemark": 4,
    "_msize": 1,
    "_encode_pointer": 1,
    "_decode_pointer": 1,
    "__security_init_cookie": 0,
    # r12m：激活上下文 / GDI+ / 路径解析
    "CreateActCtxA": 1,
    "CreateActCtxW": 1,
    "ActivateActCtx": 2,
    "DeactivateActCtx": 2,
    "ReleaseActCtx": 1,
    "AddRefActCtx": 1,
    "GdiplusStartup": 3,
    "GdiplusShutdown": 1,
    "PathFindExtensionA": 1,
    "PathFindExtensionW": 1,
    # MFC42 纯序号导出的最小 CString / CFileFind 运行时
    "MFC42.DLL!ordinal_540": 0,
    "MFC42.DLL!ordinal_537": 1,
    "MFC42.DLL!ordinal_535": 1,
    "MFC42.DLL!ordinal_800": 0,
    "MFC42.DLL!ordinal_858": 1,
    "MFC42.DLL!ordinal_859": 1,
    "MFC42.DLL!ordinal_941": 1,
    "MFC42.DLL!ordinal_924": 3,
    "MFC42.DLL!ordinal_926": 3,
    "MFC42.DLL!ordinal_2764": 1,
    "MFC42.DLL!ordinal_5683": 1,
    "MFC42.DLL!ordinal_4129": 2,
    "MFC42.DLL!ordinal_5710": 2,
    "MFC42.DLL!ordinal_6282": 0,
    "MFC42.DLL!ordinal_6283": 0,
    "MFC42.DLL!ordinal_823": 1,
    "MFC42.DLL!ordinal_825": 1,
    "MFC42.DLL!ordinal_356": 0,
    "MFC42.DLL!ordinal_668": 0,
    "MFC42.DLL!ordinal_1980": 0,
    "MFC42.DLL!ordinal_2770": 2,
    "MFC42.DLL!ordinal_2781": 0,
    "MFC42.DLL!ordinal_4058": 0,
    "MFC42.DLL!ordinal_3181": 1,
    # CWinApp::CWinApp(LPCSTR) / AfxWinMain(HINSTANCE,HINSTANCE,LPSTR,int)
    "MFC42.DLL!ordinal_561": 1,
    "MFC42.DLL!ordinal_1576": 4,
    # AfxGetModuleState / AfxGetThreadState / AfxSetModuleState
    "MFC42.DLL!ordinal_1168": 0,
    "MFC42.DLL!ordinal_1176": 0,
    "MFC42.DLL!ordinal_1243": 1,
    "MFC42u.DLL!ordinal_1165": 0,
    "MFC42u.DLL!ordinal_561": 1,
    "MFC42u.DLL!ordinal_1569": 4,
    "MFC42.VT!GetRuntimeClass": 0,
    "MFC42.VT!GetFileName": 1,
    "MFC42.VT!GetFileTitle": 1,
    "MFC42.VT!GetFileURL": 1,
    "MFC42.VT!GetTime": 1,
    "MFC42.VT!MatchesMask": 1,
    "MFC42.VT!CloseContext": 0,
    "_mbscmp": 2,
    "_malloc_crt": 1,
    "_free_crt": 1,
    "_calloc_crt": 2,
    "_realloc_crt": 2,
    "_except_handler3": 4,
    "__except_handler3": 4,
    "_except_handler4_common": 6,
    # UCRT 顶层异常过滤器（__scrt_common_main_seh 的 __except 过滤表达式调用）：
    # int __cdecl _seh_filter_exe(unsigned long, EXCEPTION_POINTERS*)。调用方按
    # cdecl 自己 pop 参数，若按 stdcall 估计清栈会错位返回地址。
    "_seh_filter_exe": 2,
    "_seh_filter_dll": 2,
    "__security_error_handler": 2,
    "_vscprintf": 2,
    "_strdup": 1,
    "LoadTypeLib": 2,
    "LoadTypeLibEx": 3,
    "PathRenameExtensionW": 2,
    "PathRenameExtensionA": 2,
    "__CxxFrameHandler": 4,
    # 窗口/对话框消息循环补齐（x86 stdcall 栈清理 / x64 参数个数）
    "DialogBoxIndirectParamA": 5,
    "DialogBoxIndirectParamW": 5,
    "CreateDialogParamA": 5,
    "CreateDialogParamW": 5,
    "CreateDialogIndirectParamA": 5,
    "CreateDialogIndirectParamW": 5,
    "EndDialog": 2,
    "IsDialogMessageA": 2,
    "IsDialogMessageW": 2,
    "SendDlgItemMessageA": 5,
    "SendDlgItemMessageW": 5,
    "GetWindowLongPtrA": 2,
    "GetWindowLongPtrW": 2,
    "SetWindowLongPtrA": 3,
    "SetWindowLongPtrW": 3,
    "SetDlgItemTextA": 3,
    "SetDlgItemTextW": 3,
    "GetDlgItemTextA": 4,
    "GetDlgItemTextW": 4,
    "SetDlgItemInt": 4,
    "GetDlgItemInt": 4,
    "CheckDlgButton": 3,
    "IsDlgButtonChecked": 2,
    "GetNextDlgTabItem": 3,
    "FindWindowExA": 4,
    "FindWindowExW": 4,
    # 已实现处理函数但此前漏登记 API_SPECS，导致调用落入 unmodeled 分支的接口
    "ShellExecuteExA": 1,
    "ShellExecuteExW": 1,
    "DrawTextA": 5,
    "DrawTextW": 5,
    "GetPropA": 2,
    "GetPropW": 2,
    "BeginPaint": 2,
    "EndPaint": 2,
    "GetUpdateRect": 3,
    "GetDlgCtrlID": 1,
    "SetFocus": 1,
    "NtWriteVirtualMemory": 5,
    "ZwWriteVirtualMemory": 5,
    "NtUnmapViewOfSection": 2,
    "ZwUnmapViewOfSection": 2,
    "NtCreateThreadEx": 11,
    "ZwCreateThreadEx": 11,
    "RtlCreateUserThread": 10,
    "Module32First": 2,
    "Module32FirstW": 2,
    "Module32Next": 2,
    "Module32NextW": 2,
}

# 常见 WinAPI 的参数个数补齐后，仍需可调用的桩函数（否则 API_SPECS 测试失败，
# 未建模分支还会依赖启发式清栈）。这些接口在 VCL/Qt/安装器启动链里只用于
# 查询/设置界面状态，固定返回值即可保持控制流稳定。
_SIMPLE_GUI_STUB_RETURNS = {
    "MapWindowPoints": 0,
    "GetParent": 0,
    "SetParent": 0,
    "GetWindow": 0,
    "GetTopWindow": 0,
    "GetWindowTextLengthA": 0,
    "GetWindowTextLengthW": 0,
    "SetMenu": 1,
    "GetSubMenu": 0,
    "EnableMenuItem": 0,
    "CheckMenuItem": 0,
    "DrawMenuBar": 1,
    "AppendMenuA": 1,
    "AppendMenuW": 1,
    "InsertMenuA": 1,
    "InsertMenuW": 1,
    "RemoveMenu": 1,
    "DeleteMenu": 1,
    "KillTimer": 1,
    "SetCursorPos": 1,
    "SetCursor": 0,
    "ShowCursor": 0,
    "BitBlt": 1,
    "StretchBlt": 1,
    "GetObjectW": 0,
    "SetTextColor": 0,
    "SetBkColor": 0,
    "SetBkMode": 1,
    "GetBkMode": 1,
    "FillRect": 1,
    "FrameRect": 1,
    "PatBlt": 1,
    "GetDIBits": 0,
    "SetDIBits": 0,
    "UnregisterClassA": 1,
    "UnregisterClassW": 1,
    "DefWindowProcA": 0,
    "DefWindowProcW": 0,
    "CallWindowProcA": 0,
    "CallWindowProcW": 0,
    "TranslateMessage": 1,
    "DispatchMessageA": 1,
    "DispatchMessageW": 1,
    "PostQuitMessage": 0,
    "TrackPopupMenu": 0,
    "MessageBeep": 1,
    "FlashWindow": 0,
}
for _stub_name, _stub_ret in _SIMPLE_GUI_STUB_RETURNS.items():
    if not hasattr(Emulator, f"api_{_stub_name}"):
        def _gui_stub(self, a, _ret=_stub_ret):
            return _ret

        _gui_stub.__name__ = f"api_{_stub_name}"
        setattr(Emulator, f"api_{_stub_name}", _gui_stub)
del _stub_name, _stub_ret

# 第四批回归补齐：其余纯查询/界面/GDI 类 API 的固定返回桩。
# 有输出缓冲区或文件/网络/注册表语义的 API 已在 Emulator 类内单独实现。
_EXTRA_SIMPLE_STUB_RETURNS = {
    "CertDeleteCertificateFromStore": 1,
    "GetNamedSecurityInfoA": 5,
    "SetNamedSecurityInfoA": 5,
    "MoveWindow": 1,
    "DdeInitializeA": 0,
    "DdeCreateStringHandleA": 0x3101,
    "DdeNameService": 0,
    "GetFocus": 0x7001,
    "OpenWindowStationA": 0x3102,
    "FindFirstFileExW": -1,
    "GetColorSpace": 0x3201,
    "DragFinish": 0,
    "DuplicateIcon": 0x3301,
    "GetPixel": 0xFFFFFF,
    "GetROP2": 13,
    "ImpersonateNamedPipeClient": 1,
    "FloodFill": 1,
    "WNetConnectionDialog": 0,
    "GetShellWindow": 0x3401,
    "SetUserObjectInformationW": 1,
    "AnimatePalette": 1,
    "CreateScalableFontResourceW": 1,
    "FillPath": 1,
    "IsAppThemed": 0,
    "SHFreeNameMappings": 0,
    "AttachConsole": 1,
    "HtmlHelpA": 0,
    "OleQueryCreateFromData": 0,
    "MmIsAddressValid": 1,
    "CreateDCA": 0x3601,
    "CreateDCW": 0x3602,
    "CreateBitmapIndirect": 0x3603,
    "CreatePatternBrush": 0x3604,
    "BeginPath": 1,
    "AbortPath": 1,
    "GlobalFix": 0,
    "SQLFreeStmt": 0,
    "DialogBoxIndirectParamW": 0,
    "midiStreamPause": 0,
    "Shell_NotifyIconA": 1,
    "SaveDC": 1,
    "CoRevokeClassObject": 0,
    "FindTextW": 0,
    "FindActCtxSectionStringW": 0,
    "LoadMenuW": 0x3701,
    "SymSetOptions": 0,
    "SymInitialize": 1,
    "SymCleanup": 1,
    "AddFontResourceA": 1,
    "OpenWaitableTimerW": 0x3801,
    "SetTextCharacterExtra": 0,
    "GetDCPenColor": 0,
    "SetMapMode": 1,
    "SetLayout": 0,
    "SetSecurityInfo": 0,
    "GdipGraphicsClear": 0,
    "mciSendStringW": 0,
    "LdrFindResource_U": 0xC0000225,
    "LdrAccessResource": 0xC0000225,
    "LockFileEx": 1,
    "UnlockFileEx": 1,
    "CreateMailslotA": 0x3901,
    "RegQueryInfoKeyA": 2,
    "SetForegroundWindow": 1,
    "ToAscii": 0,
    "SetProcessDpiAwarenessContext": 1,
    "CreateThreadpoolWork": 0x3A01,
    "GetPixelFormat": 1,
    "midiOutCachePatches": 0,
    "CommDlgExtendedError": 0,
    "EnumDisplaySettingsA": 1,
    "IsThreadAFiber": 0,
    "GetNearestColor": 0,
    "GetOpenFileNameA": 0,
    "CreateDialogIndirectParamW": 0x3B01,
    "CreateDialogParamA": 0x3B02,
    "SHSetLocalizedName": 0,
    "CreateNamedPipeA": 0x3C01,
    "CreateNamedPipeW": 0x3C02,
    "EnumWindowStationsW": 1,
    "GetEnhMetaFileDescriptionA": 0,
    "SetCriticalSectionSpinCount": 0,
    "CredFree": 0,
    "SetConsoleTitleA": 1,
    "CLSIDFromProgID": 0x800401F3,
    "PostThreadMessageW": 1,
    "WerRegisterMemoryBlock": 0,
    "EnumResourceTypesW": 1,
    "WindowFromPoint": 0x3002,
    "EnumFontsA": 1,
    "SHGetStockIconInfo": 0x80004005,
    "getaddrinfo": 11001,
    "waveOutGetNumDevs": 0,
    "GetCursor": 0x3D01,
    "RegGetKeySecurity": 2,
    "RegSetKeySecurity": 5,
    "SetupDiGetClassDevsA": -1,
    "SetupDiDestroyDeviceInfoList": 1,
}
for _stub_name, _stub_ret in _EXTRA_SIMPLE_STUB_RETURNS.items():
    if not hasattr(Emulator, f"api_{_stub_name}"):
        def _extra_stub(self, a, _ret=_stub_ret):
            return _ret

        _extra_stub.__name__ = f"api_{_stub_name}"
        setattr(Emulator, f"api_{_stub_name}", _extra_stub)
del _stub_name, _stub_ret

CDECL_APIS = {
    # MFC42 operator new/delete 是 __cdecl，由调用方清理栈参数
    "MFC42.DLL!ordinal_823", "MFC42.DLL!ordinal_825",
    # 已有
    "memcpy", "memset", "malloc", "free", "wsprintfA", "abort", "_access",
    # 云镜 v2：MSVC/UCRT 导入的 CRT 函数都是 cdecl（由调用方清理栈）。
    # 之前按 stdcall 清理会把栈顶抬错，__set_app_type/_controlfp 之后直接跳飞。
    "__set_app_type", "_set_app_type", "__setusermatherr", "_set_fmode",
    "_configthreadlocale", "_set_new_mode", "__lconv_init",
    "_initialize_narrow_environment", "_configure_narrow_argv",
    "_initialize_wide_environment", "_configure_wide_argv",
    "__p__fmode", "__p__commode", "__p___initenv", "__p___winitenv", "_controlfp",
    "_o__initialize_onexit_table", "_o__register_onexit_function", "_o__execute_onexit_table",
    "__getmainargs", "__wgetmainargs", "__p___argc", "__p___argv", "__p___wargv", "__p__environ",
    "__p___winitenv",
    "_get_initial_narrow_environment", "_get_initial_wide_environment", "_initterm", "_initterm_e",
    "_assert", "_wassert", "_lock", "_unlock", "_wsetlocale", "_time64",
    "exit", "_exit", "_cexit", "_beginthreadex", "_beginthread", "_endthreadex",
    "strlen", "wcslen", "strcmp", "strncmp", "strcpy", "strcpy_s", "strcat", "strchr",
    "strstr", "strrchr", "_strcmpi", "tolower", "toupper", "setbuf", "ungetc", "_errno",
    "wcscmp", "wcscpy", "wcscpy_s", "wcsrchr", "_wcsicmp", "memcmp", "memmove",
    "_mbsnbcpy",
    "atoi", "_atoi64", "strtol", "getenv", "_putenv", "_wgetenv",
    # 云镜 v3：UCRT/C++ 分配链与退出表等均为 cdecl
    "_o_malloc", "_o_calloc", "_o_realloc", "_o_free", "_o__callnewh", "_o__msize",
    "_malloc_base", "_callnewh",
    "??2@YAPAXI@Z", "??3@YAXPAX@Z", "??_U@YAPAXI@Z", "??_V@YAXPAX@Z",
    "_initialize_onexit_table", "_register_onexit_function", "_execute_onexit_table",
    "__dllonexit", "_onexit", "atexit", "_crt_atexit", "_register_thread_local_exe_atexit_callback",
    "_o___stdio_common_vsprintf", "_o___stdio_common_vswprintf",
    "__stdio_common_vsprintf", "__stdio_common_vswprintf",
    "strncpy_s", "_Mtx_init_in_situ", "_Mtx_destroy_in_situ",
    "time", "srand", "rand", "sprintf", "sprintf_s", "_snprintf", "snprintf",
    "_vsnprintf", "vsnprintf", "vsprintf", "swprintf", "_snwprintf", "vprintf",
    "wsprintfW", "_stricmp", "_strlwr", "_mbscmp",
    "memcpy_s", "_o_memcpy_s",
    # 云镜 v4：CRT stdio / 参数 / 常用 cdecl
    "__GetMainArgs", "__wGetMainArgs",
    "fopen", "_wfopen", "fopen_s", "_fsopen", "fclose", "fread", "fwrite",
    "fseek", "_fseeki64", "ftell", "_ftelli64", "fgets", "fputs", "fputc", "fgetc",
    "rename", "remove", "_unlink",
    "getc", "putc", "fflush", "feof", "ferror", "rewind", "fprintf", "fwprintf",
    "printf", "puts", "vfprintf",
    "calloc", "realloc", "_ismbblead", "_ismbslead", "_setmbcp",
    # r12f: UCRT cdecl 函数（若按 stdcall 清栈会破坏调用方栈）
    "___mb_cur_max_func", "___lc_codepage_func", "mbrtowc", "wcrtomb", "wctype",
    "__acrt_iob_func", "rand_s", "setvbuf", "_set_invalid_parameter_handler",
    # r12h：CRT 扩展（均为 cdecl）
    "__iob_func", "__p__acmdln", "__p__wcmdln",
    "_stat", "_stat64", "_fstat", "_fstat64",
    "_open_osfhandle", "_get_osfhandle", "_fdopen", "_fileno", "_setmode",
    "_close", "_lseek", "_lopen", "_lread", "_lwrite", "_lclose", "_isatty", "_commit", "_controlfp_s",
    "_fpreset", "_clearfp", "_statusfp",
    "_invalid_parameter_noinfo", "_invalid_parameter_noinfo_noreturn", "_amsg_exit",
    "strncpy", "wvsprintfW", "wvsprintfA", "_msize", "_encode_pointer",
    # 常见 CRT cdecl
    "setlocale", "isalnum", "log", "localtime", "strftime", "getaddrinfo", "getenv_s",
    "_malloc_crt", "_free_crt", "_calloc_crt", "_realloc_crt",
    "_except_handler3", "__except_handler3", "_except_handler4_common", "__security_error_handler", "_vscprintf", "_strdup",
    "_seh_filter_exe", "_seh_filter_dll",
    "__CxxFrameHandler",
}

# 少数 API 在 x86 调用约定下按值传递 64 位参数（典型：ETW 的 REGHANDLE 是
# ULONGLONG），在栈上占两个 DWORD 槽；这里记录每个 API 哪些参数是 64 位宽。
# x64 下参数本来就在 64 位寄存器里，不受影响。
X86_WIDE_ARGS: dict[str, tuple[int, ...]] = {
    "EventUnregister": (0,),
    "EventSetInformation": (0,),
    "EventWrite": (0,),
    "EventWriteTransfer": (0,),
    "EventWriteString": (0, 2),   # (REGHANDLE, UCHAR Level, ULONGLONG Keyword, PCWSTR)
    "EventWriteEx": (0,),
    "EventEnabled": (0,),
    "EventProviderEnabled": (0,),
    "EtwEventWrite": (0,),
    "EtwEventWriteFull": (0,),
    "EtwEventWriteTransfer": (0,),
    "EtwEventWriteString": (0,),
    "EtwEventEnabled": (0,),
    "EtwEventUnregister": (0,),
    "EtwEventSetInformation": (0,),
    "SetFilePointerEx": (1,),   # (HANDLE, LARGE_INTEGER, PLARGE_INTEGER, DWORD)
    "VerSetConditionMask": (0,),  # (ULONGLONG ConditionMask, DWORD TypeMask, BYTE Condition)
    "VerifyVersionInfoA": (2,),   # (POSVERSIONINFO, DWORD, DWORDLONG)
    "VerifyVersionInfoW": (2,),
}


def _parse_cpp_crt(name: str):
    """解析 MSVC C++ 标准库装饰名（std::string / iostream 常用成员/运算符）为语义标签。"""
    if name.startswith("??0?$basic_ofstream@"):
        if name.endswith("QAE@XZ"):
            # VC7.1 的 iostream 构造带 1 个隐藏栈参数（vbase 标记）
            return ("cpp_stream_ctor", 1, False)
        if name.endswith("PBDHH@Z"):
            return ("cpp_stream_ctor", 4, False)
        if name.endswith("PBDH@Z"):
            return ("cpp_stream_ctor", 3, False)
        if name.endswith("PBD@Z"):
            return ("cpp_stream_ctor", 2, False)
        return None
    if name.startswith(("??0?$basic_ifstream@", "??0?$basic_fstream@")):
        if name.endswith("QAE@XZ"):
            return ("cpp_stream_ctor", 1, False)
        if name.endswith("PBDHH@Z"):
            return ("cpp_stream_ctor", 4, False)
        if name.endswith("PBDH@Z"):
            return ("cpp_stream_ctor", 3, False)
        if name.endswith("PBD@Z"):
            return ("cpp_stream_ctor", 2, False)
        return None
    if name.startswith("??0?$basic_stringstream@"):
        if name.endswith("QAE@XZ"):
            return ("cpp_stream_ctor", 1, False)
        if name.endswith("QAE@H@Z"):
            return ("cpp_stream_ctor", 2, False)
        if name.endswith("QAE@HH@Z"):
            return ("cpp_stream_ctor", 3, False)
        return None
    if name.startswith(("??1?$basic_ofstream@", "??1?$basic_ifstream@", "??1?$basic_fstream@",
                        "??_D?$basic_ofstream@", "??_D?$basic_ifstream@", "??_D?$basic_fstream@",
                        "??1?$basic_stringstream@", "??_D?$basic_stringstream@")):
        return ("cpp_stream_dtor", 0, False)
    if name.startswith("?open@?$basic_ofstream@") or name.startswith("?open@?$basic_ifstream@"):
        if name.endswith("PBDHH@Z"):
            return ("cpp_stream_open", 3, False)
        if name.endswith("PBDH@Z"):
            return ("cpp_stream_open", 2, False)
        if name.endswith("PBD@Z"):
            return ("cpp_stream_open", 1, False)
        return None
    if name.startswith("?close@?$basic_ofstream@") or name.startswith("?close@?$basic_ifstream@") or name.startswith("?close@?$basic_fstream@"):
        return ("cpp_stream_close", 0, False)
    if name.startswith("?is_open@?$basic_"):
        return ("cpp_stream_is_open", 0, False)
    if name.startswith("??6?$basic_ostream@"):
        return ("cpp_ostream_out", 1, False)
    if name.startswith("??$?6U?$char_traits@D@"):
        return ("cpp_ostream_out_cstr", 2, True)
    if name.startswith("?flush@?$basic_ostream@") or name.startswith("?_Osfx@?$basic_ostream@"):
        return ("cpp_stream_flush", 0, False)
    if name.startswith("?setf@ios_base@"):
        return ("cpp_ios_setf", 2, False)
    if name.startswith("?clear@ios_base@"):
        return ("cpp_ios_clear", 2, False)
    if name.startswith("?uncaught_exception@std@@"):
        return ("cpp_uncaught", 0, True)
    if name.startswith("?str@?$basic_stringstream@"):
        return ("cpp_stringstream_str", 1, False)
    if name.startswith("?_Ipfx@?$basic_istream@"):
        return ("cpp_istream_ipfx", 1, False)
    if "?$basic_string@" not in name:
        return None
    if name.startswith("??$?H"):
        return ("ss_op_add", 3, True)
    if name.startswith("??$?8"):
        return ("ss_eq_cstr" if "PBD@Z" in name else "ss_eq_ss", 2, True)
    if name.startswith("??$?9"):
        return ("ss_ne_cstr" if "PBD@Z" in name else "ss_ne_ss", 2, True)
    if name.startswith("??$?M"):
        return ("ss_lt_cstr" if "PBD@Z" in name else "ss_lt_ss", 2, True)
    if name.startswith("??0?$basic_string@"):
        if name.endswith("QAE@XZ"):
            return ("ss_ctor_empty", 0, False)
        if name.endswith("QAE@PBD@Z"):
            return ("ss_ctor_cstr", 1, False)
        if name.endswith("QAE@PBDI@Z"):
            return ("ss_ctor_cstr_len", 2, False)
        if name.endswith("QAE@ABV01@@Z"):
            return ("ss_ctor_copy", 1, False)
        if name.endswith("QAE@ID@Z"):
            return ("ss_ctor_count", 2, False)
        if name.endswith("QAE@ABV01@II@Z"):
            return ("ss_ctor_sub", 3, False)
        return None
    if name.startswith("??1?$basic_string@"):
        return ("ss_dtor", 0, False)
    if name.startswith("??4?$basic_string@"):
        if "@ABV01@@Z" in name:
            return ("ss_assign_copy", 1, False)
        if "@PBDI@Z" in name:
            return ("ss_assign_cstr_len", 2, False)
        if "@PBD@Z" in name:
            return ("ss_assign_cstr", 1, False)
        if "@D@Z" in name:
            return ("ss_assign_char", 1, False)
        return None
    if name.startswith("??Y?$basic_string@"):
        if "@ABV01@@Z" in name:
            return ("ss_append_copy", 1, False)
        if "@PBDI@Z" in name:
            return ("ss_append_cstr_len", 2, False)
        if "@PBD@Z" in name:
            return ("ss_append_cstr", 1, False)
        if "@D@Z" in name:
            return ("ss_append_char", 1, False)
        return None
    for prefix, action in (("?append@?$basic_string@", "ss_append"),
                           ("?assign@?$basic_string@", "ss_assign")):
        if name.startswith(prefix):
            if "@ABV12@@Z" in name or "@ABV12@I@Z" in name:
                return (action + "_copy", 1, False)
            if "@PBDI@Z" in name:
                return (action + "_cstr_len", 2, False)
            if "@PBD@Z" in name:
                return (action + "_cstr", 1, False)
            if "@ID@Z" in name:
                return (action + "_count", 2, False)
            if "@D@Z" in name:
                return (action + "_char", 1, False)
            return None
    if name.startswith("?clear@?$basic_string@"):
        return ("ss_clear", 0, False)
    if name.startswith("?c_str@?$basic_string@") or name.startswith("?data@?$basic_string@"):
        return ("ss_c_str", 0, False)
    if name.startswith("?size@?$basic_string@") or name.startswith("?length@?$basic_string@"):
        return ("ss_size", 0, False)
    if name.startswith("?capacity@?$basic_string@"):
        return ("ss_capacity", 0, False)
    if name.startswith("?max_size@?$basic_string@"):
        return ("ss_max_size", 0, False)
    if name.startswith("?empty@?$basic_string@"):
        return ("ss_empty", 0, False)
    for prefix, op in (("?find@?$basic_string@", "find"),
                       ("?rfind@?$basic_string@", "rfind"),
                       ("?find_first_of@?$basic_string@", "find_first_of"),
                       ("?find_last_of@?$basic_string@", "find_last_of"),
                       ("?find_first_not_of@?$basic_string@", "find_first_not_of"),
                       ("?find_last_not_of@?$basic_string@", "find_last_not_of")):
        if name.startswith(prefix):
            if name.endswith("PBDII@Z"):
                return ("ss_" + op + "_str3", 3, False)
            if name.endswith("PBDI@Z"):
                return ("ss_" + op + "_str2", 2, False)
            if name.endswith("PBD@Z"):
                return ("ss_" + op + "_str1", 1, False)
            if name.endswith("ABV12@I@Z"):
                return ("ss_" + op + "_ss2", 2, False)
            if name.endswith("ABV12@@Z"):
                return ("ss_" + op + "_ss1", 1, False)
            if name.endswith("IDI@Z"):
                return ("ss_" + op + "_chr2", 2, False)
            if name.endswith("ID@Z"):
                return ("ss_" + op + "_chr1", 1, False)
            return None
    if name.startswith("?compare@?$basic_string@"):
        if name.endswith("IIPBD@Z"):
            return ("ss_compare_3", 3, False)
        if name.endswith("IIPBDI@Z"):
            return ("ss_compare_4", 4, False)
        if name.endswith("PBDI@Z"):
            return ("ss_compare_2", 2, False)
        if name.endswith("PBD@Z"):
            return ("ss_compare_1", 1, False)
        if name.endswith("ABV12@II@Z"):
            return ("ss_compare_ss3", 3, False)
        if name.endswith("ABV12@I@Z"):
            return ("ss_compare_ss2", 2, False)
        if name.endswith("ABV12@@Z"):
            return ("ss_compare_ss1", 1, False)
        return None
    if name.startswith("?substr@?$basic_string@"):
        if name.endswith("II@Z"):
            return ("ss_substr_2", 3, False)
        if name.endswith("I@Z"):
            return ("ss_substr_1", 2, False)
        return None
    if name.startswith("?replace@?$basic_string@"):
        if name.endswith("IIPBDI@Z"):
            return ("ss_replace_cstr_len", 4, False)
        if name.endswith("IIPBD@Z"):
            return ("ss_replace_cstr", 3, False)
        if name.endswith("IIABV12@@Z") or name.endswith("IIABV12@I@Z"):
            return ("ss_replace_ss", 3, False)
        if name.endswith("IID@Z"):
            return ("ss_replace_char", 3, False)
        return None
    if name.startswith("?erase@?$basic_string@"):
        if name.endswith("II@Z"):
            return ("ss_erase_2", 2, False)
        if name.endswith("I@Z"):
            return ("ss_erase_1", 1, False)
        return None
    if name.startswith("?insert@?$basic_string@"):
        if name.endswith("IPBDI@Z"):
            return ("ss_insert_cstr_len", 3, False)
        if name.endswith("IPBD@Z"):
            return ("ss_insert_cstr", 2, False)
        if name.endswith("ID@Z") or name.endswith("IID@Z"):
            return ("ss_insert_count", 3, False)
        return None
    return None


class _EmuError(RuntimeError):
    """模拟器内部控制流异常：带 stopped_reason 前缀。"""

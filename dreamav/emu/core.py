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

import hashlib
import math
import os
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

import pefile

try:  # capstone 只用于「未建模 API 的栈清理字节数」估计，缺失也能跑
    import capstone

    _CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    _CS.detail = False
except Exception:  # pragma: no cover - capstone 已装（4.5.4），这里只是兜底
    capstone = None
    _CS = None

from unicorn import (
    UC_ARCH_X86,
    UC_HOOK_BLOCK,
    UC_HOOK_CODE,
    UC_HOOK_INSN,
    UC_HOOK_MEM_WRITE,
    UC_MEM_WRITE,
    UC_MODE_32,
    UC_MODE_64,
    UC_PROT_ALL,
    Uc,
    UcError,
)
from unicorn.x86_const import (
    UC_X86_INS_CPUID,
    UC_X86_INS_RDTSC,
    UC_X86_INS_RDTSCP,
    UC_X86_REG_EAX,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDX,
    UC_X86_REG_EIP,
    UC_X86_REG_ESP,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_RAX,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSP,
)

PAGE = 0x1000
STACK_BASE = 0x00200000
STACK_SIZE = 0x00100000
HOOK_SIZE = 0x00010000
HOOK_STRIDE = 0x10
HOOK_SENTINEL_OFFSET = HOOK_SIZE - 0x10
HEAP_BASE = 0x20000000
HEAP_ARENA_SIZE = 0x10000000
FAKE_HANDLE_BASE = 0x70000000
IMAGE_MAP_LIMIT = 256 * 1024 * 1024
ALLOC_TOTAL_LIMIT = 192 * 1024 * 1024
ALLOC_SINGLE_LIMIT = 64 * 1024 * 1024
MAX_STUBS = HOOK_SIZE // HOOK_STRIDE - 1
CHUNK_INSNS = 500_000
FIRST_CHUNK_INSNS = 50_000
MAX_STRING = 4096
MAX_EVENTS = 2000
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


def _entropy_bytes(data: bytes) -> float:
    """小工具：香农熵（0–8），用于判断节区是否已被解密。"""
    if not data:
        return 0.0
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in Counter(data).values())


_SYSTEM_EXPORT_CACHE: dict[str, list[str]] = {}


def _system_export_names(dll_name: str, is64: bool) -> list[str]:
    """读取本机系统 DLL 的真实导出名（只读名字，不执行 DLL 代码）。

    用途：给 VM 壳/加载器准备一个“像真的”模块环境。VMProtect 3.x 的
    LoaderGetProcAddress 会按名字/哈希解析 ntdll/user32 等模块的导出，
    只导出我们自建的 269 个 API 名字往往不够。
    """
    key = f"{dll_name}|{'64' if is64 else '32'}"
    cached = _SYSTEM_EXPORT_CACHE.get(key)
    if cached is not None:
        return cached
    root = os.environ.get("SystemRoot", r"C:\Windows")
    candidates = [
        os.path.join(root, "System32", dll_name),
        os.path.join(root, "SysWOW64", dll_name),
    ]
    names: list[str] = []
    for path in candidates:
        try:
            if not os.path.exists(path):
                continue
            pe = pefile.PE(path, fast_load=False)
            try:
                directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
                if directory is not None:
                    for symbol in directory.symbols:
                        if symbol.name:
                            names.append(symbol.name.decode("ascii", "ignore"))
            finally:
                pe.close()
            if names:
                break
        except Exception:
            continue
    names = sorted(set(names))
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
    ) -> None:
        self.data = bytes(data or b"")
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
        self._stack_base = STACK_BASE
        self._hook_base = STACK_BASE + STACK_SIZE
        self._sentinel = self._hook_base + HOOK_SENTINEL_OFFSET
        self._heap_base = HEAP_BASE
        self._heap_next = HEAP_BASE
        self._fake_handle_base = FAKE_HANDLE_BASE
        self._fake_handle_next = 0
        self._stubs: dict[int, str] = {}
        self._stub_by_name: dict[str, int] = {}
        self._api_calls = 0
        self._stop_requested = False
        self._stop_reason = ""
        self._insns = 0
        self._last_api = ""
        self._dirty_pages: set[int] = set()
        self._page_owner: dict[int, int] = {}
        self._page_write_bytes: dict[int, int] = {}
        self._dirty_allocs: set[int] = set()
        self._allocs: dict[int, int] = {}
        self._alloc_prot: dict[int, int] = {}
        self._image_writes = 0
        self._image_write_pages: set[int] = set()
        self._oep_hints: list[int] = []
        self._write_exec: list[int] = []
        self._dumps: list[Dump] = []
        self._dump_hashes: set[str] = set()
        self._file_handles: dict[int, dict[str, Any]] = {}
        self._open_handles: set[int] = set()
        self._file_next = 0x100
        self._kernel_handle_next = 0x1000
        self._tsc = 0x100000000
        self._mutex_next = 0x400
        self._proc_next = 0x800
        self._reg_handles: dict[int, str] = {}
        self._reg_next = 0x600
        self._string_pages: list[int] = []
        self._tls: dict[int, int] = {}
        self._tls_next = 1
        self._virtual_ms = 123456
        self._last_error = 0
        self._resources: dict[tuple[Any, Any], tuple[int, int]] = {}
        self._resource_tokens: dict[int, tuple[int, int]] = {}
        self._resource_next = 0x50000
        self._unmodeled: dict[str, int] = {}
        self._env_pages: list[tuple[int, int]] = []
        self._teb_base = 0
        self._peb_base = 0
        self._ldr_base = 0
        self._env_extra_base = 0
        self._fake_kernel32_base = 0
        self._fake_module_ranges: list[tuple[int, int]] = []
        self._fake_heap = 0x500000
        self._module_bases: set[int] = set()
        self._insns_lower_bound = False
        self._events: list[dict[str, Any]] = []
        self._trace: list[tuple[str, tuple[int, ...], int]] = []
        self._notes: list[str] = []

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
            self.pe = pefile.PE(data=self.data, fast_load=False)
        except pefile.PEFormatError as exc:
            raise _EmuError(f"pe_parse_failed:{exc}") from exc
        header = self.pe.FILE_HEADER
        machine = int(header.Machine)
        self.arch = SUPPORTED_MACHINES.get(machine, f"machine_0x{machine:x}")
        if self.arch not in SUPPORTED_MACHINES.values():
            raise _EmuError(f"unsupported_arch:{self.arch}")
        self.is64 = machine == MACHINE_X64
        opt = self.pe.OPTIONAL_HEADER
        self.image_base = int(opt.ImageBase)
        self.image_size = int(opt.SizeOfImage)
        self.entry_rva = int(opt.AddressOfEntryPoint)
        if self.image_size <= 0 or self.image_size > IMAGE_MAP_LIMIT:
            raise _EmuError(f"image_too_large:{self.image_size}")
        if self.entry_rva == 0 or self.entry_rva >= self.image_size:
            raise _EmuError(f"entry_out_of_range:0x{self.entry_rva:x}")

        # ImageBase 非页对齐 / 为 0 时，整镜像平移到一个安全页对齐地址。
        map_base = self.image_base & ~(PAGE - 1)
        if map_base < 0x10000:
            map_base = 0x10000000
        if map_base != self.image_base:
            self._notes.append(
                f"ImageBase 0x{self.image_base:x} 非页对齐或过小，镜像映射到 0x{map_base:x}"
                "（绝对地址引用会失真）"
            )
        self.image_base = map_base
        self.entry = self.image_base + self.entry_rva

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
        self.result.notes.extend(self._notes)
        self._parse_resources()

    def _parse_resources(self) -> None:
        """把资源目录摊平成 (type, name) → (RVA, size)，供 FindResource 桩用。"""
        try:
            root = self.pe.DIRECTORY_ENTRY_RESOURCE
        except Exception:
            return

        def walk(entries, depth: int = 0, path: tuple[Any, ...] = ()) -> None:
            for entry in entries:
                if depth >= 3:
                    return
                key = entry.name.decode("utf-8", "replace") if entry.name else entry.id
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
        self._fake_handle_base = fake_base

        size = (self.image_size + PAGE - 1) & ~(PAGE - 1)
        uc.mem_map(self.image_base, size, UC_PROT_ALL)

        # 头部 + 节区原始数据（内存镜像口径：缺失部分保持 0）
        header_len = min(int(self.pe.OPTIONAL_HEADER.SizeOfHeaders), len(self.data), self.image_size)
        uc.mem_write(self.image_base, self.data[:header_len])
        for section in self._sections:
            raw_ptr = section["raw_ptr"]
            raw_size = section["raw_size"]
            if raw_size <= 0 or raw_ptr >= len(self.data):
                continue
            chunk = self.data[raw_ptr : min(len(self.data), raw_ptr + raw_size)]
            target = self.image_base + section["va"]
            room = self.image_base + self.image_size - target
            if room <= 0:
                continue
            chunk = chunk[:room]
            if chunk:
                uc.mem_write(target, chunk)

        uc.mem_map(stack_base, STACK_SIZE, UC_PROT_ALL)
        uc.mem_map(hook_base, HOOK_SIZE, UC_PROT_ALL)
        uc.mem_write(hook_base, b"\xc3" * HOOK_SIZE)

        # 最小 TEB/PEB：很多 DLL 的 DllMain 第一件事就是读 fs:[0x30] / gs:[0x60]。
        # unicorn 2.1.4 的 FS_BASE/GS_BASE 实际不参与地址计算（写入成功但取指/取数
        # 仍按线性地址），所以把 TEB 放在 0 页：段前缀访问自然落到 0+offset。
        self._setup_fake_process_env(uc, stack_base)
        if self.fake_system:
            self._setup_fake_system_modules(uc)

        # 入口调用：栈顶放一个哨兵返回地址；DLL 额外压 DllMain 参数。
        ptr = 8 if self.is64 else 4
        is_dll = bool(int(self.pe.FILE_HEADER.Characteristics) & 0x2000)
        top = stack_base + STACK_SIZE - 0x100
        if self.is64:
            sp = top - max(0x28, 0x20 + ptr)
            sp &= ~0xF
            self._write_raw(uc, sp, self._sentinel.to_bytes(ptr, "little"))
            # 32 字节影子空间 + 入口第 5 参数区域清零
            self._write_raw(uc, sp + 8, b"\x00" * 0x38)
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
                sp = top - 4 * (len(args) + 1)
                for index, value in enumerate(args):
                    self._write_raw(uc, sp + 4 * (index + 1), (value & 0xFFFFFFFF).to_bytes(4, "little"))
                self._write_raw(uc, sp, self._sentinel.to_bytes(4, "little"))
            else:
                sp = top - 4
                self._write_raw(uc, sp, self._sentinel.to_bytes(4, "little"))
            uc.reg_write(UC_X86_REG_ESP, sp)
            uc.reg_write(UC_X86_REG_EIP, self.entry)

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
        ]
        env_base = self._pick_base(0x7FFD0000, 0x6000, avoid)
        try:
            for index in range(6):
                uc.mem_map(env_base + index * PAGE, PAGE, UC_PROT_ALL)
        except UcError:
            return
        peb = env_base
        ldr = env_base + PAGE
        params = env_base + 2 * PAGE
        tls = env_base + 3 * PAGE
        heap = env_base + 4 * PAGE
        self._teb_base = 0
        self._peb_base = peb
        self._ldr_base = ldr
        self._env_extra_base = env_base + 5 * PAGE
        self._fake_heap = heap
        self._env_pages = [(0, PAGE), (env_base, 6 * PAGE)]
        image_end = self.image_base + self.image_size

        teb = bytearray(PAGE)
        if self.is64:
            teb[0x08:0x10] = (stack_base + STACK_SIZE).to_bytes(8, "little")
            teb[0x10:0x18] = stack_base.to_bytes(8, "little")
            teb[0x30:0x38] = (0).to_bytes(8, "little")  # Self（TEB 在 0 页）
            teb[0x40:0x48] = (4242).to_bytes(8, "little")
            teb[0x48:0x50] = (4243).to_bytes(8, "little")
            teb[0x60:0x68] = peb.to_bytes(8, "little")
        else:
            teb[0x04:0x08] = (stack_base + STACK_SIZE).to_bytes(4, "little")
            teb[0x08:0x0C] = stack_base.to_bytes(4, "little")
            teb[0x18:0x1C] = (0).to_bytes(4, "little")
            teb[0x20:0x24] = (4242).to_bytes(4, "little")
            teb[0x24:0x28] = (4243).to_bytes(4, "little")
            teb[0x2C:0x30] = tls.to_bytes(4, "little")
            teb[0x30:0x34] = peb.to_bytes(4, "little")
        uc.mem_write(0, bytes(teb))

        peb_data = bytearray(PAGE)
        if self.is64:
            peb_data[0x10:0x18] = (self.image_base & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
            peb_data[0x18:0x20] = ldr.to_bytes(8, "little")
            peb_data[0x20:0x28] = params.to_bytes(8, "little")
            peb_data[0x30:0x38] = heap.to_bytes(8, "little")
        else:
            peb_data[0x08:0x0C] = (self.image_base & 0xFFFFFFFF).to_bytes(4, "little")
            peb_data[0x0C:0x10] = ldr.to_bytes(4, "little")
            peb_data[0x10:0x14] = params.to_bytes(4, "little")
            peb_data[0x18:0x1C] = heap.to_bytes(4, "little")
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
        self._notes.append("已布置最小 TEB/PEB/Ldr（假环境；unicorn 不模拟 FS/GS 段基址，TEB 置于 0 页）")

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
        """
        size = 0xA000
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
        image_size = 0xA000
        try:
            uc.mem_map(base, image_size, UC_PROT_ALL)
        except UcError:
            self._notes.append(f"假 kernel32 映射失败 @0x{base:x}")
            return
        names = sorted(API_SPECS.keys())
        stubs = [self._stub_for(name) for name in names]
        self._write_fake_kernel32_pe(uc, base, image_size, names, stubs)
        self._fake_kernel32_base = base
        self._fake_module_ranges = [(base, image_size)]
        modules: list[tuple[int, int, str]] = [(base, image_size, "kernel32.dll")]

        # 假 ntdll/user32：导出名来自本机系统 DLL（只读名字），已实现的 API 映射
        # 到具体桩，未实现的统一到一个 generic 桩。这样 LoaderGetProcAddress 按
        # 名字/哈希解析时能找到目标，同时不会把 hook 页用爆。
        for dll_name in ("ntdll.dll", "user32.dll"):
            export_names = _system_export_names(dll_name, self.is64)
            if not export_names:
                continue
            module_size = self._fake_module_image_size(export_names)
            module_base = self._pick_fake_module_base(module_size)
            if not module_base:
                continue
            if not self._build_fake_module(uc, module_base, module_size, dll_name, export_names):
                continue
            self._fake_module_ranges.append((module_base, module_size))
            self._stub_by_name[f"__mod__{dll_name.lower()}"] = module_base
            modules.append((module_base, module_size, dll_name))

        if not self.is64:
            # 壳按 64KB 步长向下扫 MZ：把从假 kernel32 到镜像基址之间的每个
            # 64KB 边界都映射成可读零页，才能让它扫到假 kernel32。
            top = min(self.image_base, 0x1000000)
            mapped = 0
            for addr in range(base, top, 0x10000):
                if addr == base:
                    continue
                if self._range_overlaps(addr, 0x10000):
                    continue
                try:
                    uc.mem_map(addr, 0x10000, UC_PROT_ALL)
                    mapped += 1
                except UcError:
                    continue
            self._notes.append(f"映射 64KB 扫描边界页 {mapped} 个（假 kernel32 @0x{base:x}）")
        self._rebuild_ldr_entries(modules)
        self._notes.append(
            "假系统模块："
            + ", ".join(f"{name}@0x{module_base:x}({size // 1024}KB)" for module_base, size, name in modules)
        )

    def _fake_module_image_size(self, names: list[str]) -> int:
        strings = sum(len(name) + 1 for name in names)
        tables = 0x100 + 2 * (len(names) * 4 + 0x100) + len(names) * 2 + 0x100
        need = 0x1000 + tables + strings
        size = 0x10000
        while size < need:
            size *= 2
        return size

    def _pick_fake_module_base(self, size: int) -> int:
        candidates = [0x800000 + index * 0x100000 for index in range(0, 96)]
        for base in candidates:
            if base + size > 0x7F000000:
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
        header = bytearray(0x400)
        header[0:2] = b"MZ"
        header[0x3C:0x40] = (0x80).to_bytes(4, "little")
        pe = 0x80
        header[pe : pe + 4] = b"PE\x00\x00"
        opt_size = 0xF0 if self.is64 else 0xE0
        header[pe + 4 : pe + 6] = (0x8664 if self.is64 else 0x14C).to_bytes(2, "little")
        header[pe + 6 : pe + 8] = (1).to_bytes(2, "little")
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
            header[opt + 116 : opt + 120] = (image_size - 0x1000).to_bytes(4, "little")
        else:
            header[opt + 28 : opt + 32] = (base & 0xFFFFFFFF).to_bytes(4, "little")
            header[opt + 92 : opt + 96] = (16).to_bytes(4, "little")
            header[opt + 96 : opt + 100] = (0x1000).to_bytes(4, "little")
            header[opt + 100 : opt + 104] = (image_size - 0x1000).to_bytes(4, "little")
        section = opt + opt_size
        header[section : section + 8] = b".edata\x00\x00"
        header[section + 8 : section + 12] = (image_size - 0x1000).to_bytes(4, "little")
        header[section + 12 : section + 16] = (0x1000).to_bytes(4, "little")
        header[section + 16 : section + 20] = (image_size - 0x1000).to_bytes(4, "little")
        header[section + 20 : section + 24] = (0x400).to_bytes(4, "little")
        header[section + 36 : section + 40] = (0x40000040).to_bytes(4, "little")
        uc.mem_write(base, bytes(header))

        count = len(names)
        edata = bytearray(image_size - 0x1000)
        module_name = (dll_name + "\x00").encode("ascii", "ignore")
        edata[0x50 : 0x50 + len(module_name)] = module_name
        functions_offset = 0x100
        names_offset = functions_offset + count * 4 + 0x100
        ordinals_offset = names_offset + count * 4 + 0x100
        strings_offset = ordinals_offset + count * 2 + 0x100
        if strings_offset + sum(len(name) + 1 for name in names) > len(edata):
            return False
        generic_stub = self._stub_for("__generic__")
        offset = strings_offset
        for index, name in enumerate(names):
            encoded = name.encode("ascii", "ignore") + b"\x00"
            edata[offset : offset + len(encoded)] = encoded
            stub = self._stub_for(name) if name in API_SPECS else generic_stub
            edata[functions_offset + index * 4 : functions_offset + index * 4 + 4] = (
                (stub - base) & 0xFFFFFFFF
            ).to_bytes(4, "little")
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
        uc.mem_write(base + 0x1000, bytes(edata))
        return True

    def _rebuild_ldr_entries(self, modules: list[tuple[int, int, str]]) -> None:
        """把多个假模块挂进 PEB->Ldr 的三条链表（x86/x64 布局不同）。"""
        uc = self._uc
        if uc is None or not self._ldr_base or not self._env_extra_base:
            return
        extra = self._env_extra_base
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
            entry_offsets: list[int] = []
            for index, (module_base, image_size, dll_name) in enumerate(modules):
                entry = extra + index * 0x100
                entry_offsets.append(entry)
                name_ptr = extra + 0x800 + index * 0x100
                wide = (dll_name + "\x00").encode("utf-16-le")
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
            for list_index, (head_offset, link_offset) in enumerate(zip(head_offsets, link_offsets)):
                head = self._ldr_base + head_offset
                first = entry_offsets[0] + link_offset
                last = entry_offsets[-1] + link_offset
                uc.mem_write(head, first.to_bytes(ptr, "little") + last.to_bytes(ptr, "little"))
                for index, entry in enumerate(entry_offsets):
                    link_ptr = entry + link_offset
                    previous = head if index == 0 else entry_offsets[index - 1] + link_offset
                    following = head if index == len(entry_offsets) - 1 else entry_offsets[index + 1] + link_offset
                    uc.mem_write(link_ptr, following.to_bytes(ptr, "little") + previous.to_bytes(ptr, "little"))
            uc.mem_write(self._ldr_base + 0x04, (1).to_bytes(4, "little"))
        except UcError:
            return

    def _write_fake_kernel32_pe(self, uc: Uc, base: int, image_size: int, names: list[str], stubs: list[int]) -> None:
        header = bytearray(0x400)
        header[0:2] = b"MZ"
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
        if self.is64:
            header[opt + 24 : opt + 32] = base.to_bytes(8, "little")
            header[opt + 108 : opt + 112] = (16).to_bytes(4, "little")
            header[opt + 112 : opt + 116] = (0x1000).to_bytes(4, "little")
            header[opt + 116 : opt + 120] = (0x8000).to_bytes(4, "little")
        else:
            header[opt + 28 : opt + 32] = base.to_bytes(4, "little")
            header[opt + 92 : opt + 96] = (16).to_bytes(4, "little")
            header[opt + 96 : opt + 100] = (0x1000).to_bytes(4, "little")
            header[opt + 100 : opt + 104] = (0x8000).to_bytes(4, "little")
        section = opt + opt_size
        header[section : section + 8] = b".edata\x00\x00"
        header[section + 8 : section + 12] = (0x9000).to_bytes(4, "little")
        header[section + 12 : section + 16] = (0x1000).to_bytes(4, "little")
        header[section + 16 : section + 20] = (0x9000).to_bytes(4, "little")
        header[section + 20 : section + 24] = (0x400).to_bytes(4, "little")
        header[section + 36 : section + 40] = (0x40000040).to_bytes(4, "little")
        uc.mem_write(base, bytes(header))

        edata = bytearray(0x8000)
        count = len(names)
        strings_offset = 0xD00
        name_rvas: list[int] = []
        for name in names:
            encoded = name.encode("ascii", "ignore") + b"\x00"
            edata[strings_offset : strings_offset + len(encoded)] = encoded
            name_rvas.append(0x1000 + strings_offset)
            strings_offset += len(encoded)
        module_name = b"kernel32.dll\x00"
        edata[0x50 : 0x50 + len(module_name)] = module_name
        functions_offset, names_offset, ordinals_offset = 0x100, 0x600, 0xA20
        for index, stub in enumerate(stubs):
            edata[functions_offset + index * 4 : functions_offset + index * 4 + 4] = (
                (stub - base) & 0xFFFFFFFF
            ).to_bytes(4, "little")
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
        uc.mem_write(base + 0x1000, bytes(edata))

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
        directories = []
        for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            try:
                directories.extend(getattr(self.pe, attr))
            except Exception:
                continue
        for entry in directories:
            try:
                dll = entry.dll.decode("utf-8", "replace") if entry.dll else "?"
            except Exception:
                dll = "?"
            for imp in getattr(entry, "imports", []):
                name = self._import_name(imp, dll)
                try:
                    # pefile 的 imp.address 是 VA（ImageBase + RVA）；ImageBase 为 0 的
                    # 样本给的是 RVA。两种口径都兼容。
                    raw_address = int(imp.address)
                except Exception:
                    continue
                if self.image_base <= raw_address < self.image_base + self.image_size:
                    slot = raw_address
                else:
                    slot = self.image_base + raw_address
                if not (self.image_base <= slot < self.image_base + self.image_size):
                    continue
                stub = self._stub_for(name)
                try:
                    self._uc.mem_write(slot, stub.to_bytes(ptr, "little"))
                    patched += 1
                except UcError:
                    continue
        if patched:
            self._notes.append(f"IAT 钩子: {patched} 个导入被替换为模拟桩")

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
        key = name if name in API_SPECS else f"unmodeled:{name}"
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

    def _install_hooks(self) -> None:
        uc = self._uc
        assert uc is not None
        uc.hook_add(UC_HOOK_CODE, self._on_hook_page, begin=self._hook_base, end=self._hook_base + HOOK_SIZE - 1)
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
            # 通用反-反虚拟机：VMProtect/Themida 常检查 CPUID hypervisor 位、
            # rdtsc 单调性；unicorn 默认会暴露宿主 CPUID / 时间不推进。
            try:
                uc.hook_add(UC_HOOK_INSN, self._on_cpuid, None, 1, 0, UC_X86_INS_CPUID)
                uc.hook_add(UC_HOOK_INSN, self._on_rdtsc, None, 1, 0, UC_X86_INS_RDTSC)
                uc.hook_add(UC_HOOK_INSN, self._on_rdtscp, None, 1, 0, UC_X86_INS_RDTSCP)
            except UcError:
                pass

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
        values = {
            0: (0x16, 0x756E6547, 0x6C65746E, 0x49656E69),  # GenuineIntel
            1: (0x000306A9, 0x00100800, 0x7FFAFBFF, 0xBFEBFBFF),
            0x80000000: (0x80000008, 0, 0, 0),
            0x80000001: (0x00000000, 0, 0x00000001, 0x28100800),
        }.get(leaf, (0, 0, 0, 0))
        for register, value in zip((eax, ebx, ecx, edx), values):
            uc.reg_write(register, value & 0xFFFFFFFF)
        return True

    def _on_rdtsc(self, uc: Uc, user_data: Any) -> None:
        self._tsc = (self._tsc + 0x1000) & 0xFFFFFFFFFFFFFFFF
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

    # ------------------------------------------------------------ API 桩

    def _on_hook_page(self, uc: Uc, address: int, size: int, user_data: Any) -> None:
        if self._stop_requested:
            return
        name = self._stubs.get(address)
        if name is None:
            self._stop_requested = True
            self._stop_reason = f"bad_hook_entry:0x{address:x}"
            uc.emu_stop()
            return
        self._api_calls += 1
        if self._api_calls > self.budget.max_api_calls:
            self._stop_requested = True
            self._stop_reason = "max_api_calls"
            uc.emu_stop()
            return
        entry = API_SPECS.get(name)
        if entry is not None and not self.fake_system and name in FAKE_SYSTEM_ONLY_APIS:
            entry = None
        if entry is None:
            # 未建模 API：记一笔，返回 0，并按调用点估计 stdcall 清理字节
            self._unmodeled[name] = self._unmodeled.get(name, 0) + 1
            retaddr = self._read_ptr(self._sp())
            cleanup = 0 if self.is64 else self._estimate_cleanup(retaddr)
            trace_name = name
            self._trace.append((trace_name, (), 0))
            self._write_return(0)
            self._simulate_ret(cleanup)
            return
        nargs = entry
        self._last_api = name
        args = self._read_api_args(nargs)
        try:
            handler = getattr(self, f"api_{name}")
            ret = handler(args)
        except Exception as exc:  # 桩内部异常不应打断模拟，如实记录
            ret = 0
            self._events.append({"type": "stub_error", "api": name, "detail": f"{type(exc).__name__}: {exc}"})
        if self._stop_requested:
            self._trace.append((name, tuple(args), int(ret or 0)))
            return
        self._trace.append((name, tuple(args), int(ret or 0)))
        self._write_return(int(ret or 0))
        cleanup = 0 if self.is64 or name in CDECL_APIS else 4 * nargs
        self._simulate_ret(cleanup)

    def _sp(self) -> int:
        uc = self._uc
        assert uc is not None
        return int(uc.reg_read(UC_X86_REG_RSP if self.is64 else UC_X86_REG_ESP))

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

    def _pc(self) -> int:
        uc = self._uc
        assert uc is not None
        return int(uc.reg_read(UC_X86_REG_RIP if self.is64 else UC_X86_REG_EIP))

    def _read_ptr(self, address: int) -> int:
        ptr = 8 if self.is64 else 4
        raw = self._read(address, ptr)
        return int.from_bytes(raw, "little") if raw else 0

    def _write_return(self, value: int) -> None:
        uc = self._uc
        assert uc is not None
        mask = (1 << (64 if self.is64 else 32)) - 1
        uc.reg_write(UC_X86_REG_RAX if self.is64 else UC_X86_REG_EAX, value & mask)

    def _simulate_ret(self, cleanup: int) -> None:
        """模拟 ret：EIP/RIP = [SP]；x86 stdcall 再修正栈。"""
        uc = self._uc
        assert uc is not None
        ptr = 8 if self.is64 else 4
        sp = self._sp()
        retaddr = self._read_ptr(sp)
        new_sp = sp + ptr + (0 if self.is64 else cleanup)
        if self.is64:
            uc.reg_write(UC_X86_REG_RSP, new_sp)
            uc.reg_write(UC_X86_REG_RIP, retaddr)
        else:
            uc.reg_write(UC_X86_REG_ESP, new_sp)
            uc.reg_write(UC_X86_REG_EIP, retaddr)

    def _read_api_args(self, nargs: int) -> list[int]:
        """按调用约定读取参数：x86 栈上 [esp+4...]；x64 前 4 个寄存器 + 栈。"""
        uc = self._uc
        assert uc is not None
        ptr = 8 if self.is64 else 4
        sp = self._sp()
        if not self.is64:
            args = []
            for index in range(nargs):
                raw = self._read(sp + 4 + ptr * index, ptr)
                args.append(int.from_bytes(raw, "little") if raw else 0)
            return args
        regs = [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9]
        args = []
        for index in range(nargs):
            if index < 4:
                args.append(int(uc.reg_read(regs[index])) & 0xFFFFFFFFFFFFFFFF)
            else:
                raw = self._read(sp + 8 + 0x20 + 8 * (index - 4), 8)
                args.append(int.from_bytes(raw, "little") if raw else 0)
        return args

    def _estimate_cleanup(self, retaddr: int) -> int:
        """未建模 API（x86 stdcall）的栈清理字节数估计。

        两种线索：调用点下一条指令是 ``add esp, imm`` → cdecl 由调用方清理，
        返回 0；否则反汇编调用点前的连续 push 数 × 4。
        """
        if not retaddr:
            return 0
        head = self._read(retaddr, 8)
        if head:
            if head[0] == 0x83 and head[1] == 0xC4:
                return 0
            if head[0] == 0x81 and head[1] == 0xC4:
                return 0
        if _CS is None:
            return 4
        code = self._read(retaddr - 48, 48)
        if not code:
            return 4
        instructions = list(_CS.disasm(code, retaddr - 48))
        if not instructions:
            return 4
        last = instructions[-1]
        if last.address + last.size != retaddr or not last.mnemonic.startswith("call"):
            return 4
        pushes = 0
        for insn in reversed(instructions[:-1]):
            if insn.mnemonic == "push":
                pushes += 1
            else:
                break
        return min(pushes, 16) * 4

    # ------------------------------------------------------------ 内存访问

    def _read(self, address: int, size: int) -> bytes | None:
        uc = self._uc
        if uc is None or size <= 0 or address < 0 or address > 0xFFFFFFFFFFFFFFFF:
            return None
        try:
            return bytes(uc.mem_read(address, min(size, 64 * 1024 * 1024)))
        except UcError:
            return None

    def _write(self, address: int, data: bytes) -> bool:
        uc = self._uc
        if uc is None or not data:
            return False
        try:
            uc.mem_write(address, data)
            return True
        except UcError:
            return False

    def _read_u32(self, address: int) -> int:
        raw = self._read(address, 4)
        return int.from_bytes(raw, "little") if raw else 0

    def _write_ptr(self, address: int, value: int) -> bool:
        ptr = 8 if self.is64 else 4
        mask = (1 << (8 * ptr)) - 1
        return self._write(address, (value & mask).to_bytes(ptr, "little"))

    def _read_cstr(self, address: int, maxlen: int = 512) -> str:
        if not address:
            return ""
        raw = self._read(address, min(maxlen, MAX_STRING))
        if not raw:
            return ""
        end = raw.find(b"\x00")
        if end >= 0:
            raw = raw[:end]
        return raw.decode("utf-8", "replace")

    def _read_wstr(self, address: int, maxchars: int = 512) -> str:
        if not address:
            return ""
        raw = self._read(address, min(maxchars * 2, MAX_STRING * 2))
        if not raw:
            return ""
        out = bytearray()
        for index in range(0, len(raw) - 1, 2):
            if raw[index] == 0 and raw[index + 1] == 0:
                break
            out += raw[index : index + 2]
        return out.decode("utf-16-le", "replace")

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

    def _execute(self) -> None:
        uc = self._uc
        assert uc is not None
        started = time.monotonic()
        self._stop_reason = ""
        current = self._pc()
        self.result.last_eip = current
        first_chunk = True
        while True:
            if self._stop_requested:
                self._insns_lower_bound = True
                return
            elapsed = time.monotonic() - started
            if elapsed >= self.budget.max_seconds:
                self._stop_reason = "max_seconds"
                return
            if self._insns >= self.budget.max_insns:
                self._stop_reason = "max_insns"
                return
            # 首块小、后续大：崩溃发生在首块内时指令数不至于全是 0（下界粒度 2k）。
            # 首块额外挂一个计数钩子，拿到精确指令数（DllMain 常在首块内 return）。
            chunk_size = FIRST_CHUNK_INSNS if first_chunk else CHUNK_INSNS
            chunk = min(chunk_size, self.budget.max_insns - self._insns)
            timeout_us = max(1, int((self.budget.max_seconds - elapsed) * 1_000_000))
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
            try:
                uc.emu_start(current, self._sentinel, timeout=timeout_us, count=chunk)
            except UcError as exc:
                self._insns += counted
                self._insns_lower_bound = not first_chunk
                if self.recover_faults and self.fake_system and not self._dumps and len(self._fault_recoveries) < 16:
                    recovered = self._recover_from_fault(exc)
                    if recovered:
                        current = recovered
                        self.result.last_eip = recovered
                        first_chunk = False
                        continue
                self._stop_reason = f"exception:{exc.errno}:{exc}"
                self.result.error = str(exc)
                try:
                    self.result.last_eip = self._pc()
                except Exception:
                    pass
                return
            finally:
                if hook_handle is not None:
                    try:
                        uc.hook_del(hook_handle)
                    except UcError:
                        pass
            current = self._pc()
            # 每个 chunk 边界记录 EIP：预算耗尽/超时停下时也能知道壳跑到哪里
            # （用于把「超时未到 OEP」细分成「还在解压循环」/「已跳出到非代码区」）。
            self.result.last_eip = current
            if current == self._sentinel:
                self._insns += counted if first_chunk else 0
                self._insns_lower_bound = not first_chunk
                self._stop_reason = "entry_returned"
                return
            if self._stop_requested:
                self._insns += counted if first_chunk else 0
                self._insns_lower_bound = not first_chunk
                return
            remaining = self.budget.max_seconds - (time.monotonic() - started)
            if remaining <= 0.0:
                # 最后一个 chunk 被 timeout 打断：指令数只能给下界，不虚报
                self._insns += counted if first_chunk else 0
                self._insns_lower_bound = True
                self._stop_reason = "max_seconds"
                return
            self._insns += counted if first_chunk else chunk
            first_chunk = False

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
        result.api_trace = self._trace[: self.budget.max_api_calls]
        result.behavior_events = self._events[:MAX_EVENTS]
        result.dumps = self._dumps
        result.stopped_reason = reason
        result.oep_hints = self._oep_hints
        result.write_exec = self._write_exec
        result.unmodeled_apis = dict(self._unmodeled)
        result.elapsed_ms = (time.monotonic() - self._started) * 1000.0
        if not self._stop_requested and reason == "unknown":
            result.stopped_reason = "unknown"
        result.notes = self._notes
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
        event = {"type": kind, "api": api, "detail": detail}
        event.update(extra)
        self._events.append(event)

    def _alloc(self, size: int, prot: int = 0x04, address: int = 0) -> int:
        """在模拟堆里分配内存（VirtualAlloc/HeapAlloc 共用），返回基地址或 0。"""
        uc = self._uc
        if uc is None:
            return 0
        size = int(size or 0)
        if size <= 0 or size > ALLOC_SINGLE_LIMIT:
            return 0
        total = sum(self._allocs.values())
        if total + size > ALLOC_TOTAL_LIMIT:
            return 0
        size = (size + PAGE - 1) & ~(PAGE - 1)
        base = int(address or 0)
        if base:
            base &= ~(PAGE - 1)
            if base < 0x10000 or self._range_overlaps(base, size):
                base = 0
        if not base:
            base = self._heap_next
            while self._range_overlaps(base, size) or base < self._heap_base:
                base += PAGE
            self._heap_next = base + size
        try:
            uc.mem_map(base, size, UC_PROT_ALL)
        except UcError:
            return 0
        self._allocs[base] = size
        self._alloc_prot[base] = prot
        for page in range(base, base + size, PAGE):
            self._page_owner[page] = base
        return base

    def _range_overlaps(self, base: int, size: int) -> bool:
        end = base + size
        for mapped_base, mapped_size in self._allocs.items():
            if base < mapped_base + mapped_size and end > mapped_base:
                return True
        image_end = self.image_base + self.image_size
        if base < image_end and end > self.image_base:
            return True
        if base < self._stack_base + STACK_SIZE and end > self._stack_base:
            return True
        if base < self._hook_base + HOOK_SIZE and end > self._hook_base:
            return True
        for env_base, env_size in self._env_pages:
            if base < env_base + env_size and end > env_base:
                return True
        if self._fake_kernel32_base:
            if base < self._fake_kernel32_base + 0xA000 and end > self._fake_kernel32_base:
                return True
        for fake_base, fake_size in self._fake_module_ranges:
            if base < fake_base + fake_size and end > fake_base:
                return True
        return False

    def _module_handle(self, name: str) -> int:
        key = (name or "").strip().lower()
        if not key:
            return self.image_base
        # VM 壳常用 GetModuleHandleA("kernel32.dll") 解析导出；返回带导出表的
        # 假 kernel32，而不是零页假句柄。
        if key in ("kernel32.dll", "kernelbase.dll") and self._fake_kernel32_base:
            self._stub_by_name[f"__mod__{key}"] = self._fake_kernel32_base
            return self._fake_kernel32_base
        handle = self._stub_by_name.get(f"__mod__{key}")
        if handle is not None:
            return handle
        if self._fake_handle_next > 0x40:
            return self._fake_handle_base
        index = self._fake_handle_next
        self._fake_handle_next += 1
        handle = self._fake_handle_base + index * PAGE
        try:
            if self._uc is not None:
                self._uc.mem_map(handle, PAGE, UC_PROT_ALL)
        except UcError:
            pass
        self._stub_by_name[f"__mod__{key}"] = handle
        return handle

    def _file_handle(self, path: str) -> int:
        handle = self._file_next
        self._file_next += 4
        self._file_handles[handle] = {"name": path or "", "buffer": b"", "pos": 0}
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
    def api_VirtualAlloc(self, a):
        base = self._alloc(a[1], a[3], a[0])
        self._event("memory", "VirtualAlloc", f"size=0x{a[1]:x} prot=0x{a[3]:x}", addr=base, size=a[1], prot=a[3])
        return base

    def api_VirtualAllocEx(self, a):
        base = self._alloc(a[2], a[4], a[1])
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
        self._event("memory", "VirtualProtect", f"addr=0x{a[0]:x} size=0x{a[1]:x} prot=0x{a[2]:x}", prot=a[2])
        return 1

    def api_VirtualProtectEx(self, a):
        if a[4]:
            self._write_u32(a[4], 0x04)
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
        page = address & ~(PAGE - 1)
        mbi = bytearray(size)
        mbi[0:8] = page.to_bytes(8, "little") if self.is64 else page.to_bytes(4, "little")
        if self.is64:
            mbi[8:16] = page.to_bytes(8, "little")
            mbi[24:32] = (0x1000).to_bytes(8, "little")
            mbi[32:36] = (0x1000).to_bytes(4, "little")
            mbi[36:40] = (0x04).to_bytes(4, "little")
            mbi[40:44] = (0x20000).to_bytes(4, "little")
        else:
            mbi[4:8] = page.to_bytes(4, "little")
            mbi[12:16] = (0x1000).to_bytes(4, "little")
            mbi[16:20] = (0x1000).to_bytes(4, "little")
            mbi[20:24] = (0x04).to_bytes(4, "little")
            mbi[24:28] = (0x20000).to_bytes(4, "little")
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
        data = self._read(a[1], min(a[2], 32 * 1024 * 1024))
        if data:
            self._write(a[0], data)
        return 0

    def api_memcpy(self, a):
        data = self._read(a[1], min(a[2], 32 * 1024 * 1024))
        return self._write(a[0], data) and a[0] or 0

    def api_memset(self, a):
        size = min(a[2], 32 * 1024 * 1024)
        self._write(a[0], bytes([a[1] & 0xFF]) * size)
        return a[0]

    def api_FlushInstructionCache(self, a):
        return 1

    # ---- 模块 / 导出 ----
    def api_LoadLibraryA(self, a):
        name = self._read_cstr(a[0])
        self._event("module", "LoadLibraryA", name, module=name)
        return self._module_handle(name)

    def api_LoadLibraryW(self, a):
        name = self._read_wstr(a[0])
        self._event("module", "LoadLibraryW", name, module=name)
        return self._module_handle(name)

    def api_LoadLibraryExA(self, a):
        name = self._read_cstr(a[0])
        self._event("module", "LoadLibraryExA", name, module=name)
        return self._module_handle(name)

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

    def api_GetModuleFileNameA(self, a):
        if a[0] and a[0] != self.image_base:
            self._module_bases.add(a[0])
        path = f"C:\\dreamav\\{self.name}"
        self._write_cstr(a[1], path, a[2] or 260)
        return len(path)

    def api_GetModuleFileNameW(self, a):
        if a[0] and a[0] != self.image_base:
            self._module_bases.add(a[0])
        path = f"C:\\dreamav\\{self.name}"
        self._write_cstr(a[1], path, a[2] or 260, wide=True)
        return len(path)

    def api_GetProcAddress(self, a):
        name = f"ordinal_{a[1]}" if a[1] and a[1] <= 0xFFFF else self._read_cstr(a[1])
        stub = self._stub_for(name)
        self._event("resolve", "GetProcAddress", name, api_name=name)
        return stub

    def api_FreeLibrary(self, a):
        return 1

    # ---- 时钟 / 反调试 ----
    def api_Sleep(self, a):
        ms = int(a[0]) & 0xFFFFFFFF
        self._virtual_ms += min(ms, 60_000)
        self._event("sleep", "Sleep", f"{ms}ms", ms=ms)
        return 0

    def api_GetTickCount(self, a):
        return self._virtual_ms & 0xFFFFFFFF

    def api_GetTickCount64(self, a):
        return self._virtual_ms

    def api_QueryPerformanceCounter(self, a):
        self._virtual_ms += 1
        if a[0]:
            self._write(a[0], self._virtual_ms.to_bytes(8, "little"))
        return 1

    def api_QueryPerformanceFrequency(self, a):
        if a[0]:
            self._write(a[0], (1_000_000).to_bytes(8, "little"))
        return 1

    def api_GetSystemTimeAsFileTime(self, a):
        if a[0]:
            self._write(a[0], (133_400_000_000_000_000).to_bytes(8, "little"))
        return 0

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
            blob = bytearray(148)
            blob[0:4] = (148).to_bytes(4, "little")
            blob[4:8] = (10).to_bytes(4, "little")
            blob[8:12] = (0).to_bytes(4, "little")
            blob[12:16] = (19045).to_bytes(4, "little")
            blob[16:20] = (2).to_bytes(4, "little")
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
        text = "C:\\Users\\Public\\AppData\\Local\\Temp\\"
        self._write_cstr(a[1], text, a[0] or 260)
        return len(text)

    def api_GetTempPathW(self, a):
        text = "C:\\Users\\Public\\AppData\\Local\\Temp\\"
        self._write_cstr(a[1], text, a[0] or 260, wide=True)
        return len(text)

    def api_GetSystemDirectoryA(self, a):
        text = "C:\\Windows\\System32"
        self._write_cstr(a[1], text, a[0] or 260)
        return len(text)

    def api_GetWindowsDirectoryA(self, a):
        text = "C:\\Windows"
        self._write_cstr(a[1], text, a[0] or 260)
        return len(text)

    def api_GetEnvironmentVariableA(self, a):
        name = self._read_cstr(a[0])
        self._event("environment", "GetEnvironmentVariableA", name)
        return 0

    def api_GetCommandLineA(self, a):
        return self._cmdline_ptr(False)

    def api_GetCommandLineW(self, a):
        return self._cmdline_ptr(True)

    def _cmdline_ptr(self, wide: bool) -> int:
        attr = "_cmdline_w" if wide else "_cmdline_a"
        cached = getattr(self, attr, None)
        if cached:
            return cached
        base = self._alloc(0x1000)
        if not base:
            return 0
        text = f'"C:\\dreamav\\{self.name}"'
        self._write_cstr(base, text, 512, wide=wide)
        setattr(self, attr, base)
        self._string_pages.append(base)
        return base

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
        return self._create_file(path, "CreateFileA")

    def api_CreateFileW(self, a):
        path = self._read_wstr(a[0])
        return self._create_file(path, "CreateFileW")

    def _create_file(self, path: str, api: str) -> int:
        if not path:
            return 0xFFFFFFFF if not self.is64 else 0xFFFFFFFFFFFFFFFF
        handle = self._file_handle(path)
        self._event("file", api, f"打开 {path}", action="open", path=path)
        return handle

    def api_WriteFile(self, a):
        handle, buf, count, written = a[0], a[1], a[2], a[3]
        data = self._read(buf, min(count, self.budget.max_file_bytes)) or b""
        self._record_file_write(handle, data, "WriteFile")
        if written:
            self._write_u32(written, len(data))
        return 1

    def api_ReadFile(self, a):
        handle, buf, count, read_ptr = a[0], a[1], a[2], a[3]
        if read_ptr:
            self._write_u32(read_ptr, 0)
        info = self._file_handles.get(handle)
        self._event("file", "ReadFile", f"读取 {(info or {}).get('name','handle')}", action="read", path=(info or {}).get("name", ""))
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
        size = len(info.get("buffer") or b"")
        if a[1]:
            self._write_u32(a[1], 0)
        return size

    def api_SetFilePointer(self, a):
        return 0

    def api_CreateDirectoryA(self, a):
        self._event("file", "CreateDirectoryA", self._read_cstr(a[0]), action="mkdir", path=self._read_cstr(a[0]))
        return 1

    def api_DeleteFileA(self, a):
        path = self._read_cstr(a[0])
        self._event("file", "DeleteFileA", path, action="delete", path=path)
        return 1

    def api_MoveFileA(self, a):
        self._event("file", "MoveFileA", f"{self._read_cstr(a[0])} -> {self._read_cstr(a[1])}", action="move")
        return 1

    def api_CopyFileA(self, a):
        self._event("file", "CopyFileA", f"{self._read_cstr(a[0])} -> {self._read_cstr(a[1])}", action="copy")
        return 1

    def api_GetFileAttributesA(self, a):
        path = self._read_cstr(a[0])
        self._event("file", "GetFileAttributesA", path, action="stat", path=path)
        return 0xFFFFFFFF

    def api_SetFileAttributesA(self, a):
        self._event("file", "SetFileAttributesA", self._read_cstr(a[0]), action="attributes")
        return 1

    def api_FindFirstFileA(self, a):
        path = self._read_cstr(a[0])
        self._event("file", "FindFirstFileA", path, action="enumerate", path=path)
        return 0xFFFFFFFF

    def api_FindNextFileA(self, a):
        return 0

    # ---- 注册表 / 服务 / 持久化 ----
    def api_RegOpenKeyExA(self, a):
        return self._reg_open(a[1], "RegOpenKeyExA", a[4])

    def api_RegOpenKeyExW(self, a):
        return self._reg_open(self._read_wstr(a[1]), "RegOpenKeyExW", a[4])

    def _reg_open(self, subkey: str, api: str, out_handle: int) -> int:
        handle = self._reg_next
        self._reg_next += 4
        self._reg_handles[handle] = subkey
        if out_handle:
            self._write_ptr(out_handle, handle)
        self._event("registry", api, subkey, action="open", key=subkey)
        return 0

    def api_RegCreateKeyExA(self, a):
        subkey = self._read_cstr(a[1])
        handle = self._reg_next
        self._reg_next += 4
        self._reg_handles[handle] = subkey
        if a[7]:
            self._write_ptr(a[7], handle)
        if a[8]:
            self._write_u32(a[8], 1)
        self._event("registry", "RegCreateKeyExA", subkey, action="create", key=subkey)
        return 0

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
            text = raw.decode("utf-16-le", "replace").rstrip("\x00")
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

    def api_OpenSCManagerA(self, a):
        self._event("service", "OpenSCManagerA", self._read_cstr(a[0]), action="open_scm")
        return 0x710

    def api_CreateServiceA(self, a):
        name = self._read_cstr(a[1])
        binary = self._read_cstr(a[7])
        self._event(
            "service",
            "CreateServiceA",
            f"服务 {name} → {binary}",
            action="create",
            service=name,
            binary=binary,
        )
        return 0x720

    def api_OpenServiceA(self, a):
        name = self._read_cstr(a[1])
        self._event("service", "OpenServiceA", name, action="open", service=name)
        return 0x724

    def api_StartServiceA(self, a):
        self._event("service", "StartServiceA", f"handle=0x{a[0]:x}", action="start")
        return 1

    def api_ControlService(self, a):
        return 1

    # ---- 进程 / 线程 / 注入 ----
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
        return 1

    def api_CreateProcessW(self, a):
        app = self._read_wstr(a[0])
        cmd = self._read_wstr(a[1])
        self._event("process", "CreateProcessW", f"{app} {cmd}".strip(), action="create", app=app, cmdline=cmd)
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

    def api_WinExec(self, a):
        cmd = self._read_cstr(a[0])
        self._record_strings("WinExec", cmd, action="winexec", cmdline=cmd)
        return 33

    def api_ExitProcess(self, a):
        self._event("process", "ExitProcess", f"exit code {a[0]}", action="exit", code=a[0])
        self._stop("exit_process")
        return 0

    def api_ExitThread(self, a):
        self._event("process", "ExitThread", f"exit code {a[0]}", action="exit_thread", code=a[0])
        self._stop("exit_thread")
        return 0

    def api_TerminateProcess(self, a):
        self._event("process", "TerminateProcess", f"handle=0x{a[0]:x}", action="terminate")
        self._stop("terminate_process")
        return 1

    def api_TerminateThread(self, a):
        return 1

    def api_OpenProcess(self, a):
        self._event("process", "OpenProcess", f"pid={a[2]} access=0x{a[1]:x}", action="open", pid=a[2], access=a[1])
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

    def api_ReadProcessMemory(self, a):
        if a[4]:
            self._write_u32(a[4], 0)
        return 1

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
        self._event("injection", "QueueUserAPC", f"APC 0x{a[0]:x} thread=0x{a[2]:x}", start=a[0])
        return 1

    def api_OpenThread(self, a):
        return 0x840

    def api_SuspendThread(self, a):
        return 0

    def api_ResumeThread(self, a):
        return 0

    def api_GetThreadContext(self, a):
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
            self._write(a[0], bytes(104))
        return 0

    # ---- 同步 / 线程 ----
    def api_CreateMutexA(self, a):
        name = self._read_cstr(a[2])
        self._event("mutex", "CreateMutexA", name, mutex=name)
        handle = self._mutex_next
        self._mutex_next += 4
        return handle

    def api_CreateMutexW(self, a):
        name = self._read_wstr(a[2])
        self._event("mutex", "CreateMutexW", name, mutex=name)
        return self._mutex_next

    def api_OpenMutexA(self, a):
        name = self._read_cstr(a[2])
        self._event("mutex", "OpenMutexA", name, mutex=name)
        return self._mutex_next

    def api_WaitForSingleObject(self, a):
        return 0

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
        return 0

    def api_socket(self, a):
        self._event("network", "socket", f"af={a[0]} type={a[1]} proto={a[2]}", action="socket")
        return 0x920

    def api_connect(self, a):
        raw = self._read(a[1], 16) or b""
        address = ""
        if len(raw) >= 8:
            family = int.from_bytes(raw[0:2], "little")
            port = int.from_bytes(raw[2:4], "big")
            if family == 2 and len(raw) >= 8:
                address = f"{raw[4]}.{raw[5]}.{raw[6]}.{raw[7]}:{port}"
        self._event("network", "connect", address or "sockaddr", action="connect", address=address)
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
        return 0x0100007F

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

    def api_BCryptOpenAlgorithmProvider(self, a):
        algo = self._read_wstr(a[1]) if a[1] else ""
        if a[0]:
            self._write_ptr(a[0], 0x9A0)
        self._event("crypto", "BCryptOpenAlgorithmProvider", algo, action="open", algorithm=algo)
        return 0

    def api_BCryptEncrypt(self, a):
        self._event("crypto", "BCryptEncrypt", "BCrypt 加密", action="encrypt")
        return 0

    def api_BCryptDecrypt(self, a):
        self._event("crypto", "BCryptDecrypt", "BCrypt 解密", action="decrypt")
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
        name = self._read_wstr(a[1]) if wide and a[1] and a[1] > 0xFFFF else self._read_cstr(a[1]) if a[1] and a[1] > 0xFFFF else a[1]
        rtype = self._read_wstr(a[2]) if wide and a[2] and a[2] > 0xFFFF else self._read_cstr(a[2]) if a[2] and a[2] > 0xFFFF else a[2]
        candidates = [(rtype, name), (str(rtype), str(name))]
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
        return (a[0] + 1) & ((1 << (64 if self.is64 else 32)) - 1)

    def api_CharNextW(self, a):
        return (a[0] + 2) & ((1 << (64 if self.is64 else 32)) - 1)

    def api___set_app_type(self, a):
        return 0

    def api___p__fmode(self, a):
        return self._scratch_ptr("fmode", 4)

    def api___p__commode(self, a):
        return self._scratch_ptr("commode", 4)

    def api__controlfp(self, a):
        return 0x0008001F

    def api_EncodePointer(self, a):
        return a[0]

    def api_DecodePointer(self, a):
        return a[0]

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

    def api_GetLocaleInfoA(self, a):
        text = "en-US"
        self._write_cstr(a[2], text, a[3] or 16)
        return len(text) + 1

    def api_GetLocaleInfoW(self, a):
        text = "en-US"
        self._write_cstr(a[2], text, a[3] or 16, wide=True)
        return len(text) + 1

    def api_MultiByteToWideChar(self, a):
        codepage, src, src_len, dst, dst_len = a[0], a[2], a[3], a[4], a[5]
        if not src:
            return 0
        raw = self._read(src, 65536) or b""
        if src_len == -1 or src_len == 0xFFFFFFFF:
            raw = raw.split(b"\x00")[0]
            text = raw.decode("utf-8", "replace")
            need = len(text) + 1
        else:
            text = raw[:src_len].decode("utf-8" if codepage == 65001 else "latin-1", "replace")
            need = len(text)
        if dst:
            encoded = text.encode("utf-16-le")
            if dst_len:
                encoded = encoded[: dst_len * 2]
            self._write(dst, encoded + b"\x00\x00" * (1 if src_len in (-1, 0xFFFFFFFF) else 0))
        return need

    def api_WideCharToMultiByte(self, a):
        codepage, src, src_len, dst, dst_len = a[0], a[2], a[3], a[4], a[5]
        if not src:
            return 0
        raw = self._read(src, 131072) or b""
        if src_len == -1 or src_len == 0xFFFFFFFF:
            text = self._read_wstr(src)
            need = len(text) + 1
        else:
            text = raw[: src_len * 2].decode("utf-16-le", "replace")
            need = len(text)
        if dst:
            encoded = text.encode("utf-8" if codepage == 65001 else "latin-1", "replace")
            if dst_len:
                encoded = encoded[:dst_len]
            self._write(dst, encoded)
        return need

    def api_GetEnvironmentStringsW(self, a):
        ptr = self._scratch_ptr("envw", 0x1000)
        if ptr:
            self._write(ptr, b"\x00\x00\x00\x00")
        return ptr

    def api_FreeEnvironmentStringsW(self, a):
        return 1

    def api_SetErrorMode(self, a):
        return 0

    def api_SetHandleCount(self, a):
        return 1

    def api_GetModuleHandleExA(self, a):
        name = self._read_cstr(a[1]) if a[1] else ""
        handle = self._module_handle(name) if name else self.image_base
        if a[2]:
            self._write_ptr(a[2], handle)
        return 1

    def api_GetModuleHandleExW(self, a):
        name = self._read_wstr(a[1]) if a[1] else ""
        handle = self._module_handle(name) if name else self.image_base
        if a[2]:
            self._write_ptr(a[2], handle)
        return 1

    def api_LoadLibraryExW(self, a):
        name = self._read_wstr(a[0])
        self._event("module", "LoadLibraryExW", name, module=name)
        return self._module_handle(name)

    def api_GetFileAttributesW(self, a):
        path = self._read_wstr(a[0])
        self._event("file", "GetFileAttributesW", path, action="stat", path=path)
        return 0xFFFFFFFF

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
        allocated = self._alloc(size or 0x1000, a[5], requested)
        if not allocated:
            return 0xC0000017  # STATUS_NO_MEMORY
        if base_ptr:
            self._write_ptr(base_ptr, allocated)
        if size_ptr:
            self._write_ptr(size_ptr, max(0x1000, size))
        self._event("memory", "NtAllocateVirtualMemory", f"size=0x{size:x}", addr=allocated, size=size)
        return 0

    def api_NtFreeVirtualMemory(self, a):
        return 0

    def api_NtProtectVirtualMemory(self, a):
        if a[4]:
            self._write_u32(a[4], 0x04)
        self._event("memory", "NtProtectVirtualMemory", f"prot=0x{a[3]:x}", prot=a[3])
        return 0

    def api_NtQueryVirtualMemory(self, a):
        if a[5]:
            self._write_u32(a[5], 0)
        return 0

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
            name = self._unicode_string(a[1])
        else:
            name = f"ordinal_{a[2]}"
        stub = self._stub_for(name)
        if a[3]:
            self._write_ptr(a[3], stub)
        self._event("resolve", "LdrGetProcedureAddress", name, api_name=name)
        return 0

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

    def api_LoadStringA(self, a):
        self._write_cstr(a[2], "", a[3] or 1)
        return 0

    def api_LoadStringW(self, a):
        self._write_cstr(a[2], "", a[3] or 1, wide=True)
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
        return self._alloc(a[0])

    def api_free(self, a):
        return 0

    def api_GetStringTypeA(self, a):
        if a[4] and a[3]:
            self._write(a[4], bytes(min(a[3] * 2, 4096)))
        return 1

    def api_GetProcessWindowStation(self, a):
        return 0xABC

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
        index = a[0]
        if index == 0x1000:  # SM_REMOTESESSION
            return 0
        if index == 0:  # SM_CXSCREEN
            return 1920
        if index == 1:  # SM_CYSCREEN
            return 1080
        return 0

    def api_CorExitProcess(self, a):
        self._event("process", "CorExitProcess", f"exit code {a[0]}", action="exit", code=a[0])
        self._stop("cor_exit")
        return 0

    def api_IsProcessorFeaturePresent(self, a):
        return 1

    def api_wsprintfA(self, a):
        fmt = self._read_cstr(a[1])
        self._write_cstr(a[0], fmt, 1024)
        return len(fmt)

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

    def api_CreateToolhelp32Snapshot(self, a):
        self._event("process", "CreateToolhelp32Snapshot", f"flags=0x{a[0]:x}", action="snapshot")
        return 0xFFFFFFFF

    def api_Process32First(self, a):
        return 0

    def api_Process32Next(self, a):
        return 0

    def api_FindAtomA(self, a):
        return 0

    def api_abort(self, a):
        self._stop("abort")
        return 0

    def api_HeapSize(self, a):
        return 0x1000

    def api_HeapReAlloc(self, a):
        return self._alloc(a[3])

    def api_GetTimeZoneInformation(self, a):
        if a[0]:
            self._write(a[0], bytes(172))
        return 1

    def api_SHGetSpecialFolderPathA(self, a):
        self._write_cstr(a[1], "C:\\Users\\Public", a[3] or 260)
        return 1

    def api_DeviceIoControl(self, a):
        if a[6]:
            self._write_u32(a[6], 0)
        self._event("device", "DeviceIoControl", f"ioctl=0x{a[1]:x}", ioctl=a[1])
        return 1

    def api_CloseServiceHandle(self, a):
        return 1

    def api_CreateThread(self, a):
        self._event(
            "thread",
            "CreateThread",
            f"start=0x{a[2]:x}",
            start=a[2],
            parameter=a[5],
        )
        return 0x880


def _systemtime_bytes() -> bytes:
    """一个固定的 SYSTEMTIME（2026-11-14 12:00:00）。"""
    values = (2026, 11, 0, 14, 12, 0, 0, 0)
    out = bytearray(16)
    for index, value in enumerate(values):
        out[index * 2 : index * 2 + 2] = int(value).to_bytes(2, "little")
    return bytes(out)


# 未建模 API 名称表（不需要方法，只为 IAT 提供「可识别名字」）
# 格式：API 名 → 参数个数（x86 stdcall 清理 = 4 * nargs；x64 不需要）
API_SPECS: dict[str, int] = {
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
    "GetTempPathA": 2,
    "GetTempPathW": 2,
    "GetSystemDirectoryA": 2,
    "GetWindowsDirectoryA": 2,
    "GetEnvironmentVariableA": 3,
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
    "StartServiceA": 3,
    "ControlService": 3,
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
    "OpenProcessToken": 3,
    "AdjustTokenPrivileges": 6,
    "LookupPrivilegeValueA": 3,
    "NetUserAdd": 3,
    "NetLocalGroupAddMembers": 4,
    "IsWow64Process": 2,
    "GetStartupInfoA": 1,
    "GetStartupInfoW": 1,
    "CreateMutexA": 3,
    "CreateMutexW": 3,
    "OpenMutexA": 3,
    "WaitForSingleObject": 2,
    "InitializeCriticalSection": 1,
    "InitializeCriticalSectionAndSpinCount": 2,
    "EnterCriticalSection": 1,
    "LeaveCriticalSection": 1,
    "DeleteCriticalSection": 1,
    "TlsAlloc": 0,
    "TlsGetValue": 1,
    "TlsSetValue": 2,
    "TlsFree": 1,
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
    "socket": 3,
    "connect": 3,
    "send": 4,
    "recv": 4,
    "closesocket": 1,
    "gethostbyname": 1,
    "inet_addr": 1,
    "CryptAcquireContextA": 5,
    "CryptGenKey": 4,
    "CryptEncrypt": 6,
    "CryptDecrypt": 6,
    "CryptDestroyKey": 1,
    "CryptReleaseContext": 2,
    "CryptImportKey": 6,
    "CryptExportKey": 6,
    "BCryptOpenAlgorithmProvider": 4,
    "BCryptEncrypt": 7,
    "BCryptDecrypt": 7,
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
    "__set_app_type": 1,
    "__p__fmode": 0,
    "__p__commode": 0,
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
    "DeviceIoControl": 8,
    "CloseServiceHandle": 1,
    "CreateThread": 6,
}

CDECL_APIS = {"memcpy", "memset", "malloc", "free", "wsprintfA", "abort"}


class _EmuError(RuntimeError):
    """模拟器内部控制流异常：带 stopped_reason 前缀。"""

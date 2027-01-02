"""Receptor：行为模拟引擎。

把样本放进 :class:`dreamav.emu.core.Emulator` 里跑一小段入口点指令，收集
Win32 API 调用序列与参数，再映射成行为类别与 [0,1] 评分。

诚实标注（重要）
----------------
- 这是**指令级模拟**，不是真机执行：没有完整 Win32 环境、没有加载器、
  没有网络与注册表。样本一旦依赖未建模的 API / 未映射的内存就会崩溃，
  `emulated=False` 或 `stopped_reason=exception:...` 会如实写出来；
- 没有行为证据时返回 **0.0**（不是 None），与「模拟失败」区分开：
  失败时 `emulated=False`，评分同样为 0，但报告里能看出是没跑到；
- 对需要完整环境的样本（.NET、VMProtect 虚拟化、驱动、服务）成功率低是
  预期内的，不应把 Receptor 的 0 分当成「清白证据」。
"""

from __future__ import annotations

import os
import re
import struct
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..emu.core import Budget, Emulator
from ..emu.dotnet_runtime import run_dotnet

DEFAULT_BUDGET = Budget(
    max_insns=2_000_000,
    max_seconds=1.5,
    max_api_calls=1500,
    max_file_bytes=8 * 1024 * 1024,
    max_dumps=0,
)

CATEGORY_LABELS = {
    "injection": "进程注入",
    "persistence": "持久化",
    "download_network": "下载/联网",
    "crypto_ransom": "加密/勒索",
    "anti_analysis": "反分析/反调试",
    "privilege_lateral": "提权/横向",
    "dropper": "释放载荷",
    "packing_evasion": "动态加载/解包",
    "execution": "进程执行",
    "input_capture": "键盘/输入捕获",
    "browser_hijack": "浏览器劫持",
    "hvm_behavior": "HVM行为链",
    "static_pe": "静态分析",
}

# 行为类别阈值：>= 0.5 记为「有该类行为」。评分本身是连续的。
BEHAVIOR_THRESHOLD = 0.5
VM_STRINGS = ("vmware", "virtualbox", "vbox", "qemu", "sandbox", "sandboxie", "wine", "xenserver")
# 虚拟化/沙箱字符串强度分级：VMware/VirtualBox/QEMU/Xen 等强特征更可信；
# wine / 泛泛的 sandbox 字样在普通开发工具、沙箱化应用、Wine 兼容层里也很常见，
# 只作为弱信号。
VM_STRONG_STRINGS = ("vmware", "virtualbox", "vbox", "qemu", "sandboxie", "xenserver")
VM_WEAK_STRINGS = ("sandbox",)
# OpenProcessToken 后动态解析多个进程枚举 API：常见于凭据/进程探测工具；
# 普通程序调用 AdjustTokenPrivileges 前不会去解析整套 Toolhelp/PSAPI 导出。
PROC_ENUM_RESOLVE_APIS = frozenset({
    "CreateToolhelp32Snapshot", "Process32First", "Process32Next",
    "EnumProcesses", "EnumProcessModules", "GetModuleFileNameExA",
})
# 仅用于“动态解析并准备直接调用”的高风险原生 NT 接口：强制蓝屏/硬错误、改对象
# ACL、创建符号链接/目录对象、令牌比较、终止进程等；正常程序几乎不会在运行期
# 通过 GetProcAddress 批量解析这些低层入口，常见于提权绕过/反分析/系统篡改载荷。
RARE_NATIVE_RESOLVE_APIS = frozenset({
    "NtRaiseHardError", "NtSetSecurityObject", "NtCreateSymbolicLinkObject",
    "NtCompareTokens", "NtTerminateProcess", "NtCreateDirectoryObjectEx",
})
PERSIST_KEYS = (
    "\\currentversion\\run",
    "\\currentversion\\runonce",
    "\\currentversion\\runservices",
    "\\currentversion\\runservicesonce",
    "\\currentversion\\policies\\explorer\\run",
    "\\currentversion\\winlogon",
    "\\image file execution options",
    "\\appinit_dlls",
    "\\browser helper objects",
    "\\start menu\\programs\\startup",
)
# 运行时通过 GetProcAddress/LdrGetProcedureAddress 动态解析的高风险 API：
# 系统 DLL 也会解析少量普通 API（api-ms-win-* / CRT / 媒体组件），但不会去解析
# 「进程执行」「注入」这类高风险导出；动态解析它们说明样本在隐藏调用意图。
EXEC_RESOLVE_APIS = frozenset({
    "CreateProcessA", "CreateProcessW", "CreateProcessInternalW",
    "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "WinExec",
})
INJECT_RESOLVE_APIS = frozenset({
    "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread",
    "WriteProcessMemory", "VirtualAllocEx", "VirtualProtectEx", "QueueUserAPC",
    "SetThreadContext", "SetWindowsHookExA", "SetWindowsHookExW",
    "NtUnmapViewOfSection", "ZwUnmapViewOfSection",
})
# 动态解包/反射加载真正会解析的核心内存与模块 API。普通系统 DLL 的延迟加载
# 通常只解析 FlsGetValue/InitializeCriticalSectionEx 这类运行库辅助函数。
PACKING_CORE_RESOLVE_APIS = frozenset({
    "VirtualAlloc", "VirtualFree", "VirtualProtect", "VirtualQuery",
    "VirtualAllocEx", "VirtualProtectEx", "NtAllocateVirtualMemory", "NtProtectVirtualMemory",
    "LdrLoadDll", "LdrGetProcedureAddress", "LoadLibraryA", "LoadLibraryW",
    "GetProcAddress", "GetModuleHandleA", "GetModuleHandleW",
})
PACKING_MEMORY_RESOLVE_APIS = frozenset({
    "VirtualAlloc", "VirtualFree", "VirtualProtect", "VirtualQuery",
    "VirtualAllocEx", "VirtualProtectEx", "NtAllocateVirtualMemory", "NtProtectVirtualMemory",
})
# 低 API 数长循环（纯计算/解密循环）在软指令预算 2M 处被截断时，一次性延长到此上限；
# 仍受 max_seconds 硬约束，且只对 API 调用 <=10 的样本生效，避免拖慢普通样本。
STALL_EXTEND_INSNS = 50_000_000

def _pe_is_dll(data: bytes) -> bool:
    """轻量读取 PE FILE_HEADER.Characteristics 的 IMAGE_FILE_DLL 位。"""
    try:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return False
        e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
        if e_lfanew <= 0 or e_lfanew + 0x18 > len(data):
            return False
        if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            return False
        characteristics = int.from_bytes(data[e_lfanew + 0x16 : e_lfanew + 0x18], "little")
        return bool(characteristics & 0x2000)
    except Exception:
        return False


_TEMP_PATH_TOKENS = ("\\temp\\", "/temp/", "\\tmp\\", "/tmp/", "~nsu.tmp")


def _is_temp_path(path: Any) -> bool:
    """判断路径是否位于系统/用户临时目录。"""
    p = str(path or "").replace("/", "\\").lower()
    if not p:
        return False
    return any(tok.replace("/", "\\") in p for tok in _TEMP_PATH_TOKENS) or "appdata\\local\\temp" in p


def _is_installer_temp_artifact(path: Any) -> bool:
    """NSIS/自解压安装器的临时自举文件（~nsu.tmp、Temp\\ns*.tmp），不含普通解包目录。"""
    p = str(path or "").replace("/", "\\").lower()
    if not p:
        return False
    if re.search(r"~nsu[0-9a-z]*\.tmp", p) or "~nsis.tmp" in p:
        return True
    base = p.rsplit("\\", 1)[-1]
    if _is_temp_path(p):
        if base.startswith(("nsu", "nsh", "nsf", "nst", "nsa", "nsx", "~ns")):
            return ".tmp" in base or base.endswith(".exe")
        # NSIS 安装器解包时按块流式写入 Temp\ns[a-z]NNNN.tmp（如 nsd0002.tmp /
        # nso0002.tmp / nsl0003.tmp），同一路径会被反复追加数十次；这是安装器
        # 临时数据流，不是批量加密/勒索落盘。
        if re.match(r"ns[a-z]\d+\.tmp$", base):
            return True
    return False


def _cleaned_temp_extract_dirs(events: list[dict[str, Any]] | None) -> set[str]:
    """识别并返回「写入 PE 载荷后执行、并完整自清理的临时解包目录」。

    典型便携启动器/自解压器会把资源释放到 Temp 下独立子目录，执行完再由
    子进程删除目录内全部文件并 RemoveDirectory 清理。这里只依据实际文件事件
    与删除事件判定，不依赖文件名或样本名；仅当目录位于临时目录、写入过 PE/MZ、
    且目录内所有写入路径随后均被删除并有 rmdir 事件时才认定。
    """
    deleted: set[str] = set()
    rmdirs: set[str] = set()
    written: dict[str, dict[str, Any]] = {}
    for e in events or []:
        if e.get("type") != "file":
            continue
        act = str(e.get("action") or "")
        raw = str(e.get("path") or "").replace("/", "\\").strip().lower()
        if not raw:
            continue
        if act == "delete":
            deleted.add(raw)
        elif act == "rmdir":
            rmdirs.add(raw)
        elif act == "write":
            written[raw] = e
    cleaned: set[str] = set()
    for d in rmdirs:
        if not _is_temp_path(d):
            continue
        prefix = d + "\\"
        files = [p for p in written if p.startswith(prefix)]
        if not files:
            continue
        if not all(p in deleted for p in files):
            continue
        if not any(
            written[p].get("starts_pe") or written[p].get("starts_mz") for p in files
        ):
            continue
        cleaned.add(d)
    return cleaned


def _dedupe_file_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """按规范化路径去重文件事件：同一文件分块写入/重复删除只算一个目标。

    评分必须反映“影响了多少个文件”，而不是 WriteFile/DeleteFile 的调用次数；
    子进程流式写同一个临时文件数十次不代表批量落盘或批量删除。
    """
    out: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    for ev in events:
        raw = ev.get("path") or ev.get("dst") or ev.get("detail") or ""
        p = str(raw).replace("/", "\\").strip().lower()
        if p:
            key = p
        else:
            key = f"anon:{ev.get('api')}:{ev.get('action')}:{ev.get('seq')}:{len(out)}"
        if key in index:
            prev = out[index[key]]
            # 同一路径分块写入时，PE/MZ 头可能落在后续块（首块 size=0），
            # 合并时保留载荷标志，避免去重丢失“写出 PE”的语义。
            if ev.get("starts_pe") or ev.get("starts_mz"):
                merged = dict(prev)
                merged["starts_pe"] = True
                merged["starts_mz"] = merged.get("starts_mz") or ev.get("starts_mz")
                if int(ev.get("size") or 0) > int(merged.get("size") or 0):
                    merged["size"] = ev.get("size")
                out[index[key]] = merged
            continue
        index[key] = len(out)
        out.append(ev)
    return out


def _resolved_api_names(events: list[dict[str, Any]]) -> set[str]:
    """模拟期间通过 GetProcAddress / LdrGetProcedureAddress 成功解析的 API 名集合。"""
    return {
        str(event.get("api_name"))
        for event in events
        if event.get("type") == "resolve" and event.get("api_name")
    }


def _runtime_resolution_view(
    counts: Counter, events: list[dict[str, Any]] | None
) -> tuple[int, int, set[str], bool]:
    """区分运行库 API-set 引导解析与样本主动动态解析。

    现代静态运行库（UCRT/Rust 等）在进程启动时会加载 api-ms-win-core-* 并向
    kernel32 动态解析一整套同步/纤程/本地化/文件基础 API（InitializeCriticalSectionEx、
    FlsAlloc、CreateFileW、CreateProcessW 等）。这属于运行库自举，不是加壳器
    重建导入表，也不代表样本准备执行 CreateProcess/注入。这里按事件结构识别该
    模式，只把其中非核心内存/注入/NT 原生类导出从动态解析统计中剔除；真正被
    调用的 API 仍由 counts 与行为事件正常计分。
    """
    if not events:
        return (
            int(counts.get("GetProcAddress", 0) or 0),
            int(counts.get("LoadLibraryA", 0) or 0)
            + int(counts.get("LoadLibraryW", 0) or 0)
            + int(counts.get("LoadLibraryExA", 0) or 0)
            + int(counts.get("LoadLibraryExW", 0) or 0),
            _resolved_api_names(events or []),
            False,
        )
    raw_resolve = int(counts.get("GetProcAddress", 0) or 0)
    raw_libs = (
        int(counts.get("LoadLibraryA", 0) or 0)
        + int(counts.get("LoadLibraryW", 0) or 0)
        + int(counts.get("LoadLibraryExA", 0) or 0)
        + int(counts.get("LoadLibraryExW", 0) or 0)
    )
    resolve_events: list[tuple[str, str]] = []
    api_set_seen = False
    for event in events:
        etype = str(event.get("type") or "")
        if etype == "module":
            mod = str(event.get("module") or event.get("detail") or "").lower()
            if mod.startswith(("api-ms-win-", "ext-ms-")) or "api-ms-win-" in mod or "ext-ms-" in mod:
                api_set_seen = True
            continue
        if etype != "resolve" or not event.get("api_name"):
            continue
        name = str(event.get("api_name") or "")
        module = str(event.get("module") or "").lower()
        resolve_events.append((name, module))
        if module.startswith(("api-ms-win-", "ext-ms-")):
            api_set_seen = True
    resolved_names = {name for name, _ in resolve_events}
    runtime_bootstrap = (
        api_set_seen
        and bool(resolved_names & {"FlsAlloc", "FlsSetValue", "FlsGetValue", "FlsFree"})
        and (
            "InitializeCriticalSectionEx" in resolved_names
            or {"EncodePointer", "DecodePointer"} <= resolved_names
        )
    )
    if not runtime_bootstrap:
        return raw_resolve, raw_libs, resolved_names, False
    # 纯 UCRT/API-set 自举之外的高风险动态解析：CLR 宿主入口、进程枚举/终止、
    # 命名管道、压缩解包、注入/执行 API 等。它们不可能由静态运行库自举产生，
    # 说明样本本身在主动隐藏这些调用意图；此时若仍把整段解析统一按运行库
    # 自举过滤，会把真实的动态解析/CLR 宿主证据一起抹掉。因此仅当剩余解析
    # 集合不含这些高风险语义、且确实只是静默启动时，才采用过滤后的计数。
    _non_bootstrap_bailout = (
        INJECT_RESOLVE_APIS
        | PROC_ENUM_RESOLVE_APIS
        | EXEC_RESOLVE_APIS
        | {
            "CLRCreateInstance", "CorBindToRuntimeEx", "CorExitProcess",
            "CreateNamedPipeA", "CreateNamedPipeW", "ConnectNamedPipe",
            "PeekNamedPipe", "Process32First", "Process32FirstW",
            "Process32Next", "Process32NextW", "CreateToolhelp32Snapshot",
            "OpenProcess", "TerminateProcess", "CreateDecompressor",
            "Decompress", "CloseDecompressor",
            "EnumProcessModules", "EnumProcessModulesEx",
            "GetModuleBaseNameA", "GetModuleBaseNameW",
            "GetModuleFileNameExA", "GetModuleFileNameExW",
        }
    )
    sensitive = PACKING_CORE_RESOLVE_APIS | INJECT_RESOLVE_APIS | {
        "FlushInstructionCache",
    } | (_non_bootstrap_bailout - {
        "CreateProcessA", "CreateProcessW", "CreateProcessInternalW",
        "ShellExecuteA", "ShellExecuteW",
    })

    def _bootstrap_resolution(name: str, module: str) -> bool:
        if name in sensitive or name.startswith(("Nt", "Zw", "Rtl", "Ldr")):
            return False
        return module.startswith(("api-ms-win-", "ext-ms-")) or module in (
            "kernel32.dll", "kernelbase.dll",
        )

    bootstrap_calls = 0
    filtered_names: set[str] = set()
    for name, module in resolve_events:
        if _bootstrap_resolution(name, module):
            bootstrap_calls += 1
            continue
        filtered_names.add(name)
    # EXEC_RESOLVE_APIS 中的 CreateProcess/ShellExecute 有时来自运行库自身
    # 的启动解析（如 Rust std），只有位于非 kernel32/api-ms 模块、或同时解析
    # 了进程枚举/命名管道/CLR 等明确非自举 API 时才阻断过滤。
    _kept_shell = {
        name for name in filtered_names
        if name in (EXEC_RESOLVE_APIS - {"CreateProcessA", "CreateProcessW", "CreateProcessInternalW"})
    }
    _kept_other = {
        name for name in filtered_names
        if name not in EXEC_RESOLVE_APIS and name in _non_bootstrap_bailout
    }
    if _kept_shell or _kept_other:
        return raw_resolve, raw_libs, resolved_names, False
    # 长时 Sleep 反沙箱等待 + 运行库解析同时出现时，保留解析计数作为辅助证据；
    # 纯运行库启动的普通程序不会同时出现长时休眠。
    try:
        for _ev in events or []:
            if _ev.get("type") == "sleep" and int(_ev.get("ms") or 0) >= 10000:
                return raw_resolve, raw_libs, resolved_names, False
    except Exception:
        pass
    # api-ms-win 模块装载本身是运行库引导的一部分；若存在引导模式，直接从
    # LoadLibrary 计数里剔除（未计入引导解析的少数额外模块仍可通过调用计数或
    # 其它行为类别体现）。
    effective_libs = 0 if raw_libs <= 32 else raw_libs - 32
    return max(0, raw_resolve - bootstrap_calls), effective_libs, filtered_names, True


def _is_generic_dll_resolver(
    counts: Counter, events: list[dict[str, Any]] | None, is_dll: bool
) -> bool:
    """DLL 解析上百个不同导出、加载多个模块、但未执行可执行内存操作：按导入分发器看待。

    这类模式在正常 COM/系统 DLL 中很常见（一次解析大量跨模块导出后按需调用）；
    动态解析本身不应再折算成加壳/隐藏执行/注入证据。统计按「不同导出名」去重：
    服务/守护循环里反复解析同一批 API 不应被当成解析了上百个导出。
    若同时出现可执行内存操作、FlushInstructionCache 或隐藏属性，则仍按原规则计分。
    """
    if not is_dll:
        return False
    resolved = _resolved_api_names(events or [])
    resolve = len(resolved) if events else counts.get("GetProcAddress", 0)
    libs = (
        counts.get("LoadLibraryA", 0)
        + counts.get("LoadLibraryW", 0)
        + counts.get("LoadLibraryExA", 0)
        + counts.get("LoadLibraryExW", 0)
    )
    if resolve < 100 or libs < 5:
        return False
    if counts.get("SetFileAttributesA") or counts.get("SetFileAttributesW"):
        return False
    if "FlushInstructionCache" in resolved:
        return False
    for event in events or []:
        if event.get("type") != "memory":
            continue
        prot = int(event.get("prot") or 0)
        if not (prot & 0xF0):
            continue
        if event.get("api") in (
            "VirtualAlloc", "VirtualAllocEx",
            "VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory",
        ):
            return False
    return True


@dataclass
class ReceptorResult:
    """一次行为模拟的结论。"""

    score: float = 0.0
    categories: dict[str, float] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    emulated: bool = False
    stopped_reason: str = ""
    arch: str = ""
    insns: int = 0
    insns_lower_bound: bool = False
    api_calls: int = 0
    elapsed_ms: float = 0.0
    static_score: float = 0.0
    static_ms: float = 0.0
    notes: list[str] = field(default_factory=list)
    top_apis: list[tuple[str, int]] = field(default_factory=list)
    unmodeled_apis: dict[str, int] = field(default_factory=dict)
    evidence: dict[str, list[str]] = field(default_factory=dict)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    chains: list[dict[str, Any]] = field(default_factory=list)
    hvm: dict[str, Any] = field(default_factory=dict)

    @property
    def active_categories(self) -> list[str]:
        return [name for name, value in self.categories.items() if value >= BEHAVIOR_THRESHOLD]

    @property
    def predicted_malicious(self) -> bool:
        return self.score >= BEHAVIOR_THRESHOLD

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": round(self.score, 4),
            "predicted_malicious": self.predicted_malicious,
            "categories": {k: round(v, 4) for k, v in self.categories.items()},
            "active_categories": self.active_categories,
            "emulated": self.emulated,
            "stopped_reason": self.stopped_reason,
            "arch": self.arch,
            "insns": self.insns,
            "insns_lower_bound": self.insns_lower_bound,
            "api_calls": self.api_calls,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "static_score": round(self.static_score, 4),
            "static_ms": round(self.static_ms, 2),
            "top_apis": self.top_apis,
            "unmodeled_apis": dict(list(self.unmodeled_apis.items())[:20]),
            "evidence": {k: v[:6] for k, v in self.evidence.items()},
            "timeline": self.timeline[:40],
            "chains": self.chains[:6],
            "hvm": self.hvm,
            "notes": self.notes,
            "event_count": len(self.events),
        }


def _contains_any(text: str, needles: tuple[str, ...]) -> bool:
    return any(needle in text for needle in needles)


def _registry_text(event: dict[str, Any]) -> str:
    key = re.sub(r"[\\/]+", lambda _m: "\\", str(event.get("key", "")))
    return f"{key}\\{event.get('value', '')}".lower()


def _score_injection(
    counts: Counter, events: list[dict[str, Any]], *, is_dll: bool = False
) -> tuple[float, list[str]]:
    evidence: list[str] = []
    alloc_ex = counts.get("VirtualAllocEx", 0)
    wpm = counts.get("WriteProcessMemory", 0)
    if events:
        # 仅统计真正跨进程的 WriteProcessMemory：安全软件/运行库常用
        # WriteProcessMemory(GetCurrentProcess(), ...) 修补自身内存，不是注入。
        _self_wpm = sum(
            1 for event in events
            if event.get("type") == "injection"
            and event.get("api") == "WriteProcessMemory"
            and event.get("process_self")
        )
        wpm = max(0, wpm - _self_wpm)
    crt = counts.get("CreateRemoteThread", 0)
    apc = counts.get("QueueUserAPC", 0)
    context = counts.get("SetThreadContext", 0)
    read_proc = counts.get("ReadProcessMemory", 0)
    score = 0.0
    if alloc_ex and wpm:
        score += 0.45
        evidence.append(f"VirtualAllocEx×{alloc_ex} + WriteProcessMemory×{wpm}")
    elif wpm:
        # 单次/少量 WriteProcessMemory 也出现在安全软件自更新/热补丁里；降为弱信号，
        # 真正注入仍需 VirtualAllocEx+WriteProcessMemory/CreateRemoteThread 等组合。
        score += 0.15
        evidence.append(f"WriteProcessMemory×{wpm}")
    elif alloc_ex:
        # 在其它进程里申请内存是注入原语：单独不足以定恶意（0.25 < 阈值），
        # 但与运行时动态解析/可执行内存等弱信号组合时应能合成注入证据。
        score += 0.25
        evidence.append(f"VirtualAllocEx×{alloc_ex}")
    if crt:
        score += 0.35
        evidence.append(f"CreateRemoteThread×{crt}")
    if alloc_ex and wpm and crt:
        score += 0.15
        evidence.append("注入三件套齐全（分配+写入+远程线程）")
    if apc:
        score += 0.2
        evidence.append(f"QueueUserAPC×{apc}")
    if context:
        score += 0.2
        evidence.append(f"SetThreadContext×{context}")
    if read_proc >= 5:
        score += 0.35
        evidence.append(f"ReadProcessMemory×{read_proc}（批量跨进程内存读取）")
    elif read_proc and counts.get("OpenProcess"):
        score += 0.1
        evidence.append("OpenProcess + ReadProcessMemory（跨进程读取）")
    for event in events:
        if (
            event.get("type") == "injection"
            and event.get("starts_mz")
            and not event.get("process_self")
        ):
            score += 0.1
            evidence.append("写入远端内存的数据带 MZ 头")
            break
    resolved_inj = sorted(_resolved_api_names(events) & INJECT_RESOLVE_APIS)
    strong_resolved_inj = sorted(
        set(resolved_inj) & {
            "WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory",
            "VirtualAllocEx", "NtAllocateVirtualMemory", "ZwAllocateVirtualMemory",
            "NtUnmapViewOfSection", "ZwUnmapViewOfSection",
            "CreateRemoteThread", "NtCreateThreadEx", "ZwCreateThreadEx",
            "QueueUserAPC", "NtQueueApcThread", "RtlCreateUserThread",
        }
    )
    # 仅解析到一条 Zw/NtUnmapViewOfSection 不足以证明进程空洞化注入：安全 SDK/
    # 调试器组件也会动态解析该函数做自身映射探测，按弱信号计分（需与写入/远程线程
    # 或其它注入证据组合）。
    weak_resolved_only = (
        len(resolved_inj) == 1
        and resolved_inj[0] in ("NtUnmapViewOfSection", "ZwUnmapViewOfSection")
    )
    if (
        (len(strong_resolved_inj) >= 2 or any(int(counts.get(api, 0) or 0) > 0 for api in strong_resolved_inj))
        and not weak_resolved_only
        and not _is_generic_dll_resolver(counts, events, is_dll)
    ):
        # 运行时解析到多项强注入 API（分配/写入/远程线程/进程空洞化）才按动态注入计分；
        # 只解析到单个 VirtualAllocEx/WriteProcessMemory 等名字常见于正常程序延迟导入
        # 或功能探测（例如 Qt 程序解析 VirtualAllocEx），降为弱信号，避免误报。
        score += 0.35
        evidence.append("运行时动态解析注入相关 API: " + ", ".join(resolved_inj[:4]))
    elif resolved_inj and not _is_generic_dll_resolver(counts, events, is_dll):
        score += 0.08
        evidence.append("运行时动态解析注入相关 API（未执行注入写入）: " + ", ".join(resolved_inj[:4]))
    return min(score, 1.0), evidence


def _score_persistence(counts: Counter, events: list[dict[str, Any]], text: str) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    for event in events:
        if event.get("type") != "registry":
            continue
        action = str(event.get("action") or "")
        # 浏览器辅助对象注册通常先创建 BHO 根键，再在其下创建 CLSID 子键并写
        # CLSID/模块值。仅创建根键并写根默认值常见于注册表清理/设置工具，不能
        # 单独算作浏览器扩展持久化；必须出现根键下的非空子键创建。
        key_lower = re.sub(r"[\\/]+", lambda _m: "\\", str(event.get("key") or "")).lower()
        if action == "create" and "\\browser helper objects" in key_lower:
            tail = key_lower.split("\\browser helper objects", 1)[1]
            if any(seg.strip() for seg in tail.split("\\")):
                score += 0.7
                evidence.append(f"注册表创建 BHO 持久化键: {event.get('key', '')}")
                break
        if action != "set":
            continue
        key_text = _registry_text(event)
        value_lower = str(event.get("value") or "").lower()
        data_lower = str(event.get("data") or "").lower()
        strong = False
        if _contains_any(key_text, PERSIST_KEYS):
            if "\\currentversion\\winlogon" in key_lower:
                # Winlogon 键本身是系统正常配置，只有改 Shell/Userinit 值才算持久化。
                strong = value_lower in ("shell", "userinit")
            elif "\\image file execution options" in key_lower:
                strong = value_lower == "debugger"
            elif "\\browser helper objects" in key_lower:
                # 与上面的 create 分支一致：只有写在 BHO 根键下的具体 CLSID 子键
                # 才是注册浏览器扩展；写根键默认值只是 COM 组件自注册/描述信息。
                tail = key_lower.split("\\browser helper objects", 1)[1]
                strong = any(seg.strip() for seg in tail.split("\\"))
            else:
                strong = True
        # 服务键的 ImagePath/ServiceDll 写入只说明程序在配置服务二进制路径：
        # 正常安装器/驱动工具/系统工具也会这样注册自身组件；该行为单独作为弱信号，
        # 真正的服务持久化由下方 SCM 安装事件与其它行为组合判定。
        service_path_hits: list[str] = []
        if (
            ("\\services\\" in key_lower or "\\system\\currentcontrolset\\services" in key_lower)
            and value_lower in ("imagepath", "servicedll")
            and any(tok in data_lower for tok in (".exe", ".dll", ".sys", "\\"))
        ):
            service_path_hits.append(str(event.get("key") or "") + "\\" + str(event.get("value") or ""))
        if strong:
            score += 0.7
            evidence.append(f"注册表自启动: {event.get('key', '')}\\{event.get('value', '')}")
            break
        if service_path_hits and score == 0.0:
            score += 0.08
            evidence.append(f"服务配置写入: {service_path_hits[0]}")
    if counts.get("RegCreateKeyExA") and any("run" in _registry_text(e) for e in events if e.get("type") == "registry"):
        score += 0.15
        evidence.append("RegCreateKeyExA 创建自启动键")
    # 写入 autorun.inf（含 [autorun]/open=/shell\...\command= 内容）是典型的移动介质/U 盘
    # 传播持久化行为：由指令级模拟里的文件写入与字符串内容直接观察到。
    autorun_writes = []
    for event in events:
        if event.get("type") != "file" or event.get("action") != "write":
            continue
        blob = (str(event.get("content") or "") + " " + str(event.get("path") or "") + " " + str(event.get("detail") or "")).lower()
        if "autorun" in blob or ("[autorun]" in blob) or ("shell\\" in blob and "command=" in blob):
            autorun_writes.append(event)
    if autorun_writes:
        score += 0.75
        sample_text = str(autorun_writes[0].get("content") or autorun_writes[0].get("detail") or "")[:60]
        evidence.append(f"写入 autorun.inf 自启动配置（{sample_text}）")
    service_events = []
    for e in events:
        if e.get("type") != "service":
            continue
        action = e.get("action")
        binary = str(e.get("binary") or "").strip()
        if action not in ("create", "start", "config") or not binary:
            continue
        # 仅 open/start/config 已有服务且未指向具体可执行文件（如驱动 DLL 组件
        # 调用 ChangeServiceConfigW/StartServiceW 操作 HidServ）不构成安装持久化；
        # 指向目录占位路径（无扩展名且无启动参数）也不计，避免把正常服务控制误报。
        first = binary.split()[0].strip('"').replace("/", "\\")
        base = first.rsplit("\\", 1)[-1]
        if " " not in binary and "." not in base:
            continue
        # 样本把自身注册为同名服务（路径即模拟中的自身镜像路径 C:\dreamav\<自身文件名>，
        # 服务名与自身文件名主干一致且无启动参数）属于正常应用自安装服务；
        # 恶意服务持久化通常服务名不同、带参数、安装到 Temp/System32 或复制后的路径。
        service = str(e.get("service") or "").strip().lower()
        if (
            " " not in binary
            and first.rsplit("\\", 1)[0].lower() == "c:\\dreamav"
            and base.rsplit(".", 1)[0].lower() == service
        ):
            continue
        service_events.append(e)
    if service_events:
        # 安装/启动服务本身也可能是正常软件自安装或系统组件修复行为，
        # 降为弱信号，由其它行为类别组合升级，不再单独越过 0.5。
        score += 0.15
        evidence.append(f"服务安装/启动: {service_events[0].get('service') or service_events[0].get('detail', '')[:60]}")
    if "schtasks" in text or "schtasks.exe" in text:
        score += 0.75
        evidence.append("计划任务 schtasks")
    # Startup 启动目录持久化必须以「真实文件落地/执行行为」为准：仅出现目录
    # 字符串或 FindFirstFile 列举/读注册表（安装器、扫描器、启动项管理器常见）
    # 不构成自启动；只有把文件复制/写入/移动到 Startup 目录，或直接从该目录
    # 创建进程执行，才是行为级持久化证据。
    startup_needles = (
        "\\start menu\\programs\\startup",
        "start menu\\programs\\startup",
        "\\microsoft\\windows\\start menu\\programs\\startup",
    )
    startup_file_hits: list[str] = []
    startup_exec_hits: list[str] = []
    for event in events:
        etype = str(event.get("type") or "")
        action = str(event.get("action") or "")
        if etype == "file" and action in ("copy", "move", "write", "replace", "create"):
            dest = str(event.get("dst") or event.get("path") or "").lower()
            if action != "mkdir" and any(n in dest for n in startup_needles):
                if not dest.endswith("\\"):
                    startup_file_hits.append(dest)
        elif etype == "process" and action in ("create", "exec", "winexec"):
            blob = " ".join(
                str(event.get(k) or "") for k in ("app", "file", "cmdline", "detail")
            ).lower()
            if any(n in blob for n in startup_needles):
                startup_exec_hits.append(blob[:120])
    if (startup_file_hits or startup_exec_hits) and not service_events:
        score += 0.5
        if startup_file_hits:
            evidence.append(
                "向 Startup 启动目录复制/写入文件: "
                + startup_file_hits[0].rsplit("\\", 1)[-1][:60]
            )
        else:
            evidence.append("从 Startup 启动目录直接创建进程执行")
    for event in events:
        if event.get("type") == "registry" and event.get("action") == "set":
            key_text = _registry_text(event)
            if any(k in key_text for k in ("\\currentversion\\run", "\\currentversion\\runonce")):
                score += 0.1
                break
    if counts.get("CreateProcessA") or counts.get("CreateProcessW") or counts.get("WinExec"):
        if "reg add" in text or "sc create" in text or "schtasks" in text:
            score += 0.2
            evidence.append("命令行中包含 reg add/sc create/schtasks")
    # COM 加载项自启动：向 Outlook/Addins 注册项写入 LoadBehavior=3（启动即加载）
    # 且 CommandLineSafe=0（不声明命令行安全），是邮件客户端持久化/加载项的
    # 典型组合；只写单个值或仅打开该注册表键不计。
    addin_autoload: set[str] = set()
    addin_unsafe: set[str] = set()
    for event in events:
        if event.get("type") != "registry" or event.get("action") != "set":
            continue
        key = str(event.get("key") or "").strip().lower()
        val = str(event.get("value") or "").strip().lower()
        data = str(event.get("data") or "").strip().strip('"').lower()
        if not key or ("addin" not in key and "outlook" not in key):
            continue
        if val == "loadbehavior" and data == "3":
            addin_autoload.add(key)
        elif val == "commandlinesafe" and data == "0":
            addin_unsafe.add(key)
    if addin_autoload & addin_unsafe:
        score += 0.45
        evidence.append("注册 Outlook COM 加载项自启动（LoadBehavior=3 + CommandLineSafe=0）")
    return min(score, 1.0), evidence


def _score_browser_hijack(counts: Counter, events: list[dict[str, Any]]) -> tuple[float, list[str]]:
    """浏览器配置劫持：改写 IE 主页/搜索/关联或 http(s) 打开命令。"""
    evidence: list[str] = []
    score = 0.0
    strong_values = {
        "start page", "default_page_url", "search page", "search bar",
        "search helper", "searchassistant", "check_associations",
    }
    command_keys = (
        "\\http\\shell\\open\\command",
        "\\https\\shell\\open\\command",
        "\\htmlfile\\shell\\open\\command",
    )
    for event in events:
        if event.get("type") != "registry" or event.get("action") != "set":
            continue
        key_lower = re.sub(r"[\\/]+", lambda _m: "\\", str(event.get("key") or "")).lower()
        value_lower = str(event.get("value") or "").strip().lower()
        data = str(event.get("data") or "")
        data_lower = data.lower()
        if (
            "\\internet explorer\\main" in key_lower
            and value_lower in strong_values
            and ("http://" in data_lower or "https://" in data_lower)
        ):
            # 仅把 IE 主页/搜索页指向远程 http(s) 站点才算劫持；res:// 内置资源、
            # about:blank、本地帮助页等是 IE/安装程序自身的正常配置。
            score = max(score, 0.8)
            evidence.append(f"篡改 IE 浏览器设置: {event.get('value')} = {data[:100]}")
            continue
        if "\\internet explorer\\searchscopes" in key_lower and data_lower and (
            "http://" in data_lower or "https://" in data_lower
        ):
            score = max(score, 0.8)
            evidence.append(f"写入浏览器搜索引擎配置: {data[:100]}")
            continue
        if any(ck in key_lower for ck in command_keys) and data_lower and (
            ".exe" in data_lower or "http://" in data_lower or "https://" in data_lower
        ):
            score = max(score, 0.75)
            evidence.append(f"劫持浏览器打开命令: {data[:100]}")
    return min(score, 1.0), evidence


def _score_network(counts: Counter, events: list[dict[str, Any]], text: str) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    downloads = [
        name
        for name in ("URLDownloadToFileA", "URLDownloadToFileW", "URLDownloadToCacheFileA")
        if counts.get(name)
    ]
    if downloads:
        score += 0.9
        urls = [e.get("url", "") for e in events if e.get("type") == "download" and e.get("url")]
        evidence.append(f"{downloads[0]} 下载文件" + (f": {urls[0][:100]}" if urls else ""))
    # 托管/封装下载器（如 .NET WebClient）可能只在事件层记录 URLDownloadToFileW
    # 的 download 事件，底层 api_names 计数里没有该导出；显式下载到 HTTP(S) URL
    # 仍是真实下载行为（良性遥测/本地请求不会产生 download 事件）。
    _dl_events = [
        e for e in events
        if e.get("type") == "download"
        and str(e.get("url") or e.get("detail") or "").strip().lower().startswith(
            ("http://", "https://")
        )
    ]
    if _dl_events and not downloads:
        score += 0.9
        _dl_url = str(_dl_events[0].get("url") or _dl_events[0].get("detail") or "")
        evidence.append(f"运行时下载文件: {_dl_url[:100]}")
    winhttp = sum(
        counts.get(name, 0)
        for name in ("WinHttpConnect", "WinHttpOpenRequest", "WinHttpSendRequest", "WinHttpReceiveResponse")
    )
    wininet = sum(
        counts.get(name, 0)
        for name in (
            "InternetOpenUrlA", "InternetOpenUrlW",
            "InternetConnectA", "InternetConnectW", "HttpOpenRequestA", "HttpOpenRequestW",
            "HttpSendRequestA", "HttpSendRequestW",
        )
    )
    # 仅 InternetOpenA/W 初始化 WinINet 会话并不发起网络请求（如 HP 下载器仅在
    # 启动时初始化网络组件），不计联网行为；真正发起 URL 请求/连接才计分。
    # WSAStartup 只是加载 Winsock 库的初始化调用，很多不联网的组件也会调用；
    # 只有真正出现 socket/connect/send/recv 等调用才按 socket 行为计分。
    # 域名解析失败(getaddrinfo/gethostbyname 返回错误)只是本地查询，不构成真实
    # socket 通信；且模拟器对 getaddrinfo 失败返回会让程序的重试逻辑放大成百上千
    # 次调用。这里只统计真实 socket 端点/收发 API，不把 DNS 查询计入 socket 次数。
    sockets = sum(
        counts.get(name, 0)
        for name in (
            "socket", "connect", "send", "recv", "sendto", "WSASocketA", "WSASocketW",
        )
    )
    wcf_connects = [
        e for e in events
        if e.get("type") == "network" and e.get("action") == "connect"
        and str(e.get("api") or "").startswith("ChannelFactory.")
    ]
    if wcf_connects:
        score += 0.55
        ep = str(wcf_connects[0].get("url") or "")
        evidence.append("WCF 客户端通道工厂发起远程连接" + (f": {ep[:100]}" if ep else ""))
    net_hosts = [
        str(e.get("host") or "").strip().lower()
        for e in events
        if e.get("type") == "network" and e.get("host")
    ]
    if net_hosts and all(
        h in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or h.startswith("127.")
        or h.startswith("localhost:")
        for h in net_hosts
    ):
        # 仅连接本机回环（127.0.0.1/localhost）：正常本地服务/自检/更新器
        # 常见，且黑样本 WCF 本地连接已有独立 WCF 证据规则，不按外联计分。
        winhttp = 0
        wininet = 0
    if winhttp:
        _net_body = any(
            counts.get(_n, 0)
            for _n in (
                "WinHttpReceiveResponse", "WinHttpReadData",
                "WinHttpQueryDataAvailable", "InternetReadFile",
            )
        )
        # 真正读取响应体，或高频握手/重试（>=8）才按强联网行为计分；仅
        # 少量 Open/Connect/Send 的成功请求（遥测上报/健康检查）为弱信号 0.45。
        # 只有单个握手阶段记录（例如只有 WinHttpReceiveResponse 而没有观察到
        # 请求阶段）时，即便读过响应体也可能只是普通更新检查，仍按弱信号计分。
        score += 0.6 if ((_net_body and winhttp >= 2) or winhttp >= 8) else 0.45
        evidence.append(f"WinHTTP 联网 API×{winhttp}")
    if wininet:
        _net_body = any(
            counts.get(_n, 0)
            for _n in (
                "WinHttpReceiveResponse", "WinHttpReadData",
                "WinHttpQueryDataAvailable", "InternetReadFile",
            )
        )
        _wininet_open_url = counts.get("InternetOpenUrlA", 0) + counts.get("InternetOpenUrlW", 0)
        # 直接 InternetOpenUrlA/W 已是发起具体 URL 请求；读取响应体、
        # 高频重试（>=8）或明确 OpenUrl 时才按强联网行为计分，仅少量
        # Open/Connect/Send 的成功请求（遥测上报/健康检查）保持弱信号 0.45。
        score += 0.6 if (
            _net_body or wininet >= 8 or _wininet_open_url
        ) else 0.45
        evidence.append(f"WinINet 联网 API×{wininet}")
    if winhttp or wininet:
        # 请求明确指向下载端点或可执行/脚本文件名（非回环主机）：在已有联网
        # 请求基础上补充“拉取载荷”语义，与 URLDownloadToFileW 下载证据同向；
        # 仅遥测上报/健康检查路径（无下载指标）不叠加。
        _marker_urls = []
        for _e in events or []:
            if _e.get("type") != "network":
                continue
            _u = str(_e.get("url") or _e.get("detail") or "").strip()
            if _u.startswith("http_request "):
                _u = _u[len("http_request "):].strip()
            if not _u.lower().startswith(("http://", "https://")):
                continue
            if re.search(
                r"(?:/download(?:[/?]|$)|\.(?:exe|dll|msi|ps1|bat|cmd|scr|hta|vbs|js)(?:[?#].*)?$)",
                _u,
                re.IGNORECASE,
            ):
                _marker_urls.append(_u)
        if _marker_urls:
            score += 0.2
            evidence.append(f"联网请求指向下载端点/可执行文件: {_marker_urls[0][:100]}")
    if sockets >= 3:
        # 单纯 socket API 次数无法区分正常联网软件与恶意程序（Steam 等正常
        # 程序也会做多次连接/收发）；作为弱并集信号保留，强网络证据由
        # WinHTTP/WinINet/外联主机规则承担。
        score += 0.2
        evidence.append(f"socket API×{sockets}")
    elif sockets == 2:
        score += 0.2
        evidence.append(f"socket API×{sockets}")
    elif sockets == 1:
        # 单次 socket 调用可能只是 TLS/DNS 探测或初始化，单独不足以定恶意；
        # 与其它弱信号组合时仍可参与并集评分。
        score += 0.08
        evidence.append("单次 socket API 调用")
    # 原始 Winsock 通道在非标准端口直接发送 TLS ClientHello：正常 HTTPS 客户端
    # 通常访问 443/8443 等标准端口并经由 WinHTTP/Schannel；自实现 TLS 栈 +
    # 非常规端口更像隐蔽 C2/后门信令。仅作为网络类中强信号（+0.18），单独仍
    # 不越线，需与动态解析/可执行内存/持久化等其他行为并集。
    tls_custom: list[str] = []
    for _e in events:
        if _e.get("type") != "network" or _e.get("action") != "tls_handshake":
            continue
        _addr = str(_e.get("address") or "").strip()
        if not _addr:
            continue
        _host, _, _port_s = _addr.rpartition(":")
        try:
            _port = int(_port_s)
        except Exception:
            continue
        if _host in ("127.0.0.1", "localhost", "::1", "0.0.0.0") or _host.startswith("127."):
            continue
        if _port in (80, 443, 8080, 8443):
            continue
        if _addr not in tls_custom:
            tls_custom.append(_addr)
    if tls_custom:
        score += 0.18
        evidence.append(f"原始 socket 非标准端口 TLS 握手: {tls_custom[0][:100]}")
    if sockets >= 50 and int(counts.get("IsDebuggerPresent", 0) or 0) > 0:
        # 大≥50 次 socket 操作同时进行反调试检测：正常网络程序不会把高频
        # 网络行为与 IsDebuggerPresent 组合；单有高频 socket 或单有反调试
        # 均不触发，此组合作为联网+反分析规避的补充证据。
        score += 0.15
        evidence.append(f"高频 socket×{sockets} 伴随反调试检测")
    ras_dial = sum(
        int(v or 0)
        for k, v in counts.items()
        if any(tok in str(k) for tok in (
            "RasDial", "RasSetEntryProperties", "RasCreatePhonebookEntry", "RasGetConnectStatus",
        ))
    )
    if ras_dial >= 2:
        # 运行期建立/改写拨号连接条目并持续轮询连接状态：拨号木马/远控的持久
        # 联网手法，普通程序极少直接操作 RAS 电话簿（18k 良性 top API 0 命中）。
        score += 0.35
        evidence.append(f"拨号网络配置/连接状态轮询 API×{ras_dial}")
    if ("http://" in text or "https://" in text) and not (winhttp or wininet or downloads):
        # 仅出现 URL 字符串单独不足以定恶意（0.30 < 阈值；全量良性里带 URL 的程序
        # 都在 0.4 以下）；但与进程执行/动态解析等行为并集时可越过阈值，避免
        # 「URL + 落地执行」的下载者漏报，同时不把普通官网链接误报。
        score += 0.30
        evidence.append("运行时字符串中出现 URL")
    if score > 0 and events:
        hosts = [e.get("host") for e in events if e.get("type") == "network" and e.get("host")]
        if hosts:
            evidence.append(f"目标主机示例: {hosts[0]}")
    return min(score, 1.0), evidence


def _score_crypto(counts: Counter, events: list[dict[str, Any]]) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    _eff_resolve, _eff_libs, _resolved_names, _runtime_bootstrap = _runtime_resolution_view(counts, events)
    encrypt = sum(counts.get(name, 0) for name in ("CryptEncrypt", "BCryptEncrypt"))
    decrypt = sum(counts.get(name, 0) for name in ("CryptDecrypt", "BCryptDecrypt"))
    _acq_ctx = sum(counts.get(name, 0) for name in ("CryptAcquireContextA", "CryptAcquireContextW"))
    _hard_keygen = sum(counts.get(name, 0) for name in ("CryptGenKey", "BCryptOpenAlgorithmProvider"))
    # 若获取 CSP 后**只**调用 CryptGenRandom 生成随机数（GUID/临时名/盐值等），
    # 没有任何其它 Crypt*/BCrypt*/NCrypt* 操作（哈希、派生、导入导出、加解密、
    # 生成密钥…），那只是把 CSP 当随机源用，不是「密钥/算法初始化」。
    _other_crypto_ops = 0
    for _cname, _cn in counts.items():
        _cs = str(_cname)
        if _cs.startswith("unmodeled:"):
            _cs = _cs[len("unmodeled:"):]
        if not _cs.startswith(("Crypt", "BCrypt", "NCrypt")):
            continue
        if _cs in (
            "CryptAcquireContextA", "CryptAcquireContextW", "CryptReleaseContext",
            "CryptGenRandom", "BCryptGenRandom",
        ):
            continue
        _other_crypto_ops += int(_cn or 0)
    _csp_rng_only = bool(
        _acq_ctx and not _hard_keygen and not encrypt and not decrypt
        and counts.get("CryptGenRandom", 0) and _other_crypto_ops == 0
    )
    keygen = _hard_keygen + (0 if _csp_rng_only else _acq_ctx)
    if encrypt:
        score += 0.25
        evidence.append(f"加密 API×{encrypt}")
    if keygen:
        score += 0.2
        evidence.append(f"密钥/算法初始化×{keygen}")
        if _eff_resolve >= 20:
            # 密钥/算法初始化与高次数动态 API 解析同时出现：常见于加密壳/勒索/
            # 反分析载荷先批量解析加密与系统 API 再初始化算法。良性语料里带密钥
            # 初始化的样本最高只解析过 8 个 API，全量 30k 良性 0 命中；黑样本命中
            # 2 例仅靠该组合漏报（23/38 次解析 + 密钥初始化）。
            score += 0.20
            evidence.append(
                f"密钥/算法初始化 + 大量动态 API 解析×{_eff_resolve}（加密载荷组合）"
            )
            if _eff_resolve >= 96:
                score += 0.2
                evidence.append(
                    f"密钥初始化 + 超大量动态 API 解析×{_eff_resolve}（隐藏加密载荷/壳）"
                )
    if decrypt:
        # 解密 API 在 18k 良性全量复评中 0 命中（正常软件很少在运行期调用
        # CryptDecrypt/BCryptDecrypt 解密内存载荷）；黑样本命中 9 条（4 已检出、
        # 5 漏报，均只有解密 API 单一弱证据）。提升为可独立越过行为阈值的信号。
        score += 0.5
        evidence.append(f"解密 API×{decrypt}")
    bulk_decrypts = [
        int(e.get("size") or 0)
        for e in events
        if e.get("type") == "crypto" and e.get("action") == "decrypt"
        and int(e.get("size") or 0) >= 0x10000
    ]
    if bulk_decrypts:
        # 对 ≥64KB 的连续内存块调用 CNG/Schannel 解密 API：常见于对嵌入镜像/
        # 加密载荷做大块 AES 解密（勒索或自解密加载器），而非普通配置/密钥解密。
        score += 0.15
        evidence.append(
            f"大块内存解密×{len(bulk_decrypts)}（最大 {max(bulk_decrypts) // 1024}KB，载荷解密/自解密）"
        )
    # 勒索/批量落盘评分按写/删系统调用次数判断（分块写入同一文件也可能是在
    # 逐段编码/落盘；仅“行为链”批量影响按唯一路径去重）。
    writes = [
        e for e in events
        if e.get("type") == "file" and e.get("action") == "write"
        and not _is_installer_temp_artifact(e.get("path") or e.get("detail") or "")
    ]
    deletes = [e for e in events if e.get("type") == "file" and e.get("action") == "delete"]
    cleaned_temp_dirs = _cleaned_temp_extract_dirs(events)
    # NSIS 卸载器的临时自举文件（~nsu.tmp\Un_*.exe、Temp\nsh*.tmp）删除是常规收尾动作，
    # 完整自清理的临时解包目录同样属于安装器收尾；不计入破坏性删除；普通解包目录
    # （如 7zS*.tmp）里的文件删除仍作为行为证据。
    suspicious_deletes = [
        e for e in deletes
        if not _is_installer_temp_artifact(e.get("path") or e.get("detail") or "")
        and not any(
            str(e.get("path") or "").replace("/", "\\").strip().lower() in (d, d + "\\")
            or str(e.get("path") or "").replace("/", "\\").strip().lower().startswith(d + "\\")
            for d in cleaned_temp_dirs
        )
    ]
    enumerations = counts.get("FindFirstFileA", 0) + counts.get("FindNextFileA", 0)
    resolve_small = int(counts.get("GetProcAddress", 0) or 0)
    libs_loaded = (
        int(counts.get("LoadLibraryA", 0) or 0)
        + int(counts.get("LoadLibraryW", 0) or 0)
        + int(counts.get("LoadLibraryExA", 0) or 0)
        + int(counts.get("LoadLibraryExW", 0) or 0)
    )
    if len(writes) >= 10:
        score += 0.08
        evidence.append(f"大量文件写入×{len(writes)}")
        if len(writes) >= 20 and 1 <= resolve_small < 8 and libs_loaded >= 10:
            # 极大量文件写入 + 少量动态解析 + 大量运行时模块加载：勒索/破坏型载荷
            # 落盘前加载系统与加密组件。全量良性语料中带大量文件写入的样本不存在
            # 同时 LoadLibrary≥10 的组合（安装器只调用 1 次 LoadLibrary）。
            score += 0.35
            evidence.append(
                f"大量文件写入×{len(writes)} + 运行时 LoadLibrary×{libs_loaded}（动态加载组合）"
            )
    if enumerations and writes and (enumerations + len(writes)) >= 3:
        score += 0.15
        evidence.append(f"文件遍历×{enumerations} + 写入×{len(writes)}（勒索行为组合）")
        if enumerations >= 5 and len(writes) >= 5:
            # 批量遍历配合多文件写入（不是偶发遍历后写单个日志/配置）：
            # 批量文件影响/加密落盘的更强行为证据。
            score += 0.08
            evidence.append(
                f"批量文件遍历×{enumerations} + 多文件写入×{len(writes)}（批量文件影响）"
            )
        if len(suspicious_deletes) >= 5:
            # 遍历写入后批量删除原文件：勒索加密/清除证据的组合；良性语料唯一
            # 带遍历写入的 DXSETUP 安装器不做批量删除，18k 良性 0 命中。
            score += 0.12
            evidence.append(
                f"文件遍历写入 + 多文件删除×{len(suspicious_deletes)}（勒索加密/清理组合）"
            )
        if 1 <= resolve_small < 8 and libs_loaded >= 10:
            # 遍历写入 + 少量动态解析 + 大量运行时模块加载：常见于勒索/破坏型载荷
            # 在落盘前加载加密/系统组件。良性语料唯一带「遍历写入 + LoadLibrary」
            # 的 DXSETUP 安装器解析了 32 个 API 且只 LoadLibrary×1，不命中此组合。
            score += 0.25
            evidence.append(
                f"文件遍历写入 + 运行时 LoadLibrary×{libs_loaded}（动态加载组合）"
            )
    if len(suspicious_deletes) >= 5:
        score += 0.08
        evidence.append(f"文件删除×{len(suspicious_deletes)}")
    elif len(suspicious_deletes) >= 3:
        score += 0.04
        evidence.append(f"文件删除×{len(suspicious_deletes)}")
    _set_attrs = (
        int(counts.get("SetFileAttributesA", 0) or 0)
        + int(counts.get("SetFileAttributesW", 0) or 0)
    )
    _reg_creates = (
        int(counts.get("RegCreateKeyA", 0) or 0)
        + int(counts.get("RegCreateKeyExA", 0) or 0)
        + int(counts.get("RegCreateKeyW", 0) or 0)
        + int(counts.get("RegCreateKeyExW", 0) or 0)
    )
    if len(suspicious_deletes) >= 3 and _set_attrs >= 3:
        # 批量删除普通文件同时成批改文件属性（隐藏/系统/只读），再叠加高频
        # 遍历/注册表改写时为破坏型清除/勒索落盘特征；安装器批量清理临时目录
        # 不会反复改文件属性。
        score += 0.55
        evidence.append(
            f"批量文件删除×{len(suspicious_deletes)} + 属性修改×{_set_attrs}（破坏型清除组合）"
        )
    if len(suspicious_deletes) >= 8 and enumerations >= 10 and _reg_creates >= 2:
        score += 0.55
        evidence.append(
            f"密集文件遍历×{enumerations} + 批量删除×{len(suspicious_deletes)} + 注册表改写×{_reg_creates}（批量破坏/持久化组合）"
        )
    # 向多个磁盘卷根目录写入同一份非空内容：典型勒索信（README/恢复说明）在
    # 各盘符投放行为；安装器/普通软件即使在根目录放说明文件也很少跨多个盘符
    # 写入完全相同内容。按写入事件的内容哈希与卷根路径判定，不依赖文件名。
    root_drops: dict[str, set[str]] = {}
    root_sizes: dict[str, int] = {}
    for event in writes:
        raw_path = str(event.get("path") or "").replace("\\\\", "\\")
        match = re.match(r"^([A-Za-z]):\\([^\\]+)$", raw_path)
        if not match:
            continue
        digest = str(event.get("sha256") or "")
        size = int(event.get("size") or 0)
        if not digest or size < 128:
            continue
        root_drops.setdefault(digest, set()).add(match.group(1).upper())
        root_sizes[digest] = max(root_sizes.get(digest, 0), size)
    multi_drive = [
        (digest, sorted(drives))
        for digest, drives in root_drops.items()
        if len(drives) >= 2
    ]
    if multi_drive:
        digest, drives = max(multi_drive, key=lambda item: root_sizes.get(item[0], 0))
        score += 0.75
        evidence.append(
            f"多盘符根目录投放相同内容（{','.join(d + ':' for d in drives)}，"
            f"{root_sizes.get(digest, 0)} 字节，疑似勒索说明）"
        )
    for event in writes:
        path = str(event.get("path") or "").lower()
        if any(ext in path for ext in (".locked", ".encrypted", ".enc", ".crypt", ".locky", ".wncry")):
            score += 0.5
            evidence.append(f"疑似加密扩展名: {path[-60:]}")
            break
    return min(score, 1.0), evidence


def _score_antianalysis(
    counts: Counter, events: list[dict[str, Any]], text: str, insns: int, *,
    is_dll: bool = False, temp_extract_cleanup: bool = False,
) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    if counts.get("IsDebuggerPresent"):
        # 单次 IsDebuggerPresent 在普通软件/反作弊/CRT 里也很常见，仅作弱信号参与组合。
        score += 0.15
        evidence.append(f"IsDebuggerPresent×{counts['IsDebuggerPresent']}")
    resolve_calls = int(counts.get("GetProcAddress", 0) or 0)
    if counts.get("CheckRemoteDebuggerPresent"):
        # 反调试探测组合在安全软件、反作弊、DRM/安装器里广泛存在；与动态解析
        # 重复计权会让常见启动器仅凭反调试 quartet 越线，因此只作弱证据保留。
        score += 0.10
        evidence.append(f"CheckRemoteDebuggerPresent×{counts['CheckRemoteDebuggerPresent']}")
    if counts.get("RegisterServiceProcess"):
        # RegisterServiceProcess 在 NT 上并不存在，只有恶意软件用它把进程从任务管理器隐藏；
        # 这是强反分析行为，单独即可越过行为阈值。
        score += 0.55
        evidence.append(
            f"RegisterServiceProcess×{counts['RegisterServiceProcess']}（隐藏进程/服务注册，规避任务管理器）"
        )
    elif (
        counts.get("CreateToolhelp32Snapshot")
        and (counts.get("Process32First") or counts.get("Process32Next"))
        and (counts.get("InternetOpenA") or counts.get("InternetOpenW"))
        and any(
            e.get("type") == "resolve" and str(e.get("api_name") or "") == "RegisterServiceProcess"
            for e in events
        )
    ):
        # 运行期探测 NT 不存在的隐藏进程导出 RegisterServiceProcess，同时枚举
        # 进程快照并通过 WinINet 探测联网状态：隐藏自身进程 + 环境/外联探测
        # 组合，正常程序不会解析该导出；单个解析意图（如安全组件 API 扫描）
        # 不单独计分，避免误伤。
        score += 0.55
        evidence.append("解析隐藏进程 API RegisterServiceProcess + 进程枚举/WinINet 探测")
    # Sleep(INFINITE=0xFFFFFFFF) 是合法线程同步/等待语义（sleepEx/auth worker
    # 反复等待 APC），不代表「反沙箱超长拖延」；不要把它累计成恶意证据。
    sleeps = [
        int(e.get("ms") or 0)
        for e in events
        if e.get("type") == "sleep" and 0 < int(e.get("ms") or 0) < 0xFFFFFFFF
    ]
    _spawn_count = sum(
        1 for e in events
        if e.get("type") == "process" and e.get("action") in ("create", "exec")
    )
    _suspicious_timing = False
    if sleeps:
        total = sum(sleeps)
        long_sleeps = [ms for ms in sleeps if ms >= 30000]
        medium_sleeps = [ms for ms in sleeps if ms >= 10000]
        # 只有出现长睡（>=30s）、反复中长睡（>=10 次且累计 >=5 分钟）等
        # 明显延时模式，才属于反沙箱时序规避并参与 GetTickCount/动态解析组合；
        # 服务/守护线程每 1~10 秒轮询、累计几十秒到两分钟是正常业务循环，
        # 不触发时序反调试组合证据。单次 2~60 分钟等待（更新检查/启动器轮询）
        # 同样不触发组合。
        _tick_calls = int(counts.get("GetTickCount", 0) or 0) + int(counts.get("GetTickCount64", 0) or 0) if counts is not None else 0
        _short_subsecond = [ms for ms in sleeps if 0 < ms < 1000]
        _has_exec_mem_event = any(
            e.get("type") == "memory" and (int(e.get("prot") or 0) & 0xF0)
            for e in events
        )
        _event_wait_calls = 0
        if counts is not None:
            for _wname in (
                "WTSWaitSystemEvent", "WaitForSingleObject", "WaitForSingleObjectEx",
                "WaitForMultipleObjects", "WaitForMultipleObjectsEx",
                "MsgWaitForMultipleObjects", "MsgWaitForMultipleObjectsEx",
                "GetMessageA", "GetMessageW", "PeekMessageA", "PeekMessageW",
                "SleepEx", "WaitOnAddress", "SignalObjectAndWait",
                "WaitForDebugEvent", "WSAWaitForMultipleEvents",
            ):
                _event_wait_calls += int(counts.get(_wname, 0) or 0)
                _event_wait_calls += int(counts.get("unmodeled:" + _wname, 0) or 0)
        # 事件/消息/同步对象等待循环（如服务线程 WTSWaitSystemEvent + Sleep(1)）
        # 里的短睡是节流等待，不是反沙箱时序探测；等待 API 与短睡量级相当时
        # 不把短睡计入时序反调试组合。
        _event_wait_driven = len(_short_subsecond) >= 2 and _event_wait_calls >= max(
            8, len(_short_subsecond) // 4
        )
        _suspicious_timing = (
            bool(long_sleeps)
            or (len(medium_sleeps) >= 10 and sum(medium_sleeps) >= 300000)
            or (
                len(_short_subsecond) >= 2
                and sum(_short_subsecond) >= 500
                and _tick_calls >= 4
                and _has_exec_mem_event
                and not _event_wait_driven
            )
        )
        if len(long_sleeps) == 1 and 120000 <= long_sleeps[0] <= 3600000:
            _suspicious_timing = False
        if long_sleeps:
            # 单次 30~120 秒长睡常是壳/木马避开沙箱的短等待（随后继续载荷），
            # 与反复超长睡（守护/后台轮询）区分：后者仍按 .2 弱信号累计。
            # 若单次等待后连续创建多个子进程（状态采集/定时轮询守护的常见模式），
            # 该等待并非规避分析的空转，降为弱信号参与组合。
            if len(long_sleeps) == 1 and 30000 <= long_sleeps[0] <= 120000:
                if _spawn_count >= 2:
                    score += 0.1
                    evidence.append(
                        f"单次长 Sleep（{long_sleeps[0]}ms）后连续创建多个子进程（定时轮询等待）"
                    )
                else:
                    score += 0.35
                    evidence.append(f"单次长 Sleep（{long_sleeps[0]}ms，反沙箱等待）")
            elif len(long_sleeps) == 1 and long_sleeps[0] >= 3600000:
                score += 0.45
                evidence.append(f"超长 Sleep（{long_sleeps[0]}ms，反沙箱阻塞）")
            elif len(long_sleeps) == 1:
                # 单次 2~60 分钟等待常见于合法启动器/服务检查更新或轮询（如
                # LenovoBaiyingLauncher Sleep(300000)）；单次等待本身不作为
                # 恶意证据，持续重复长睡仍由下面的次数/累计门槛覆盖。
                pass
            else:
                score += 0.2
                evidence.append(f"长 Sleep×{len(long_sleeps)}（最长 {max(long_sleeps)}ms，反沙箱）")
        if len(long_sleeps) >= 10 and total >= 300000:
            # 反复长时间 Sleep（每次 >=30s）才是「拖到沙箱超时」循环；只是高频
            # 短睡（如每 5 秒或 1 秒轮询一次的守护/后台线程）累计时长同样会很大，
            # 但属于正常轮询，不能仅凭总时长计为反沙箱拖延。
            score += 0.45
            evidence.append(
                f"反复超长 Sleep×{len(long_sleeps)}（累计 {sum(long_sleeps)}ms，反沙箱拖延）"
            )
        else:
            if len(medium_sleeps) >= 10 and sum(medium_sleeps) >= 300000:
                # 每次 10~30s 连续 10 次以上（累计 >=5 分钟）同样构成拖延，
                # 但阈比 30s 长睡更严（次数/总时长双门槛），避免普通定时轮询误伤。
                score += 0.45
                evidence.append(
                    f"反复超长 Sleep×{len(medium_sleeps)}（累计 {sum(medium_sleeps)}ms，反沙箱拖延）"
                )
        if total >= 120000 and len(sleeps) >= 2:
            score += 0.1
            evidence.append(f"累计 Sleep {total}ms")
        # 长时间等待后再批量删除文件：延时清理/规避取证组合（黑样本 4 条命中，
        # 其中 1 条仅此组合漏报；18k 良性 0 命中，单有 Sleep 或单有文件删除均不触发）。
        file_deletes = sum(
            1 for e in events if e.get("type") == "file" and e.get("action") == "delete"
        )
        if total >= 60000 and file_deletes >= 3:
            score += 0.35
            evidence.append(f"长时间等待（Sleep 累计 {total}ms）+ 多文件删除×{file_deletes}（延时清理）")
    if sleeps and _suspicious_timing:
        _tick = int(counts.get("GetTickCount", 0) or 0) + int(counts.get("GetTickCount64", 0) or 0)
        sleep_calls = int(counts.get("Sleep", 0) or 0) + int(counts.get("SleepEx", 0) or 0)
        if _tick or sleep_calls:
            score += 0.1
            evidence.append("GetTickCount + Sleep（时序反调试）")
            has_exec_mem = any(
                e.get("type") == "memory" and (int(e.get("prot") or 0) & 0xF0)
                for e in events
            )
            if has_exec_mem:
                # 延时检测后又操作可执行内存页：常见于解壳/反射加载规避沙箱
                # 的组合；全量良性中带时序反调试且操作可执行内存的为 0。
                score += 0.08
                evidence.append("时序反调试 + 运行时可执行内存（反分析规避组合）")
            if resolve_calls >= 16 and not temp_extract_cleanup:
                # 良性语料带时序反调试的样本里出现过运行库包装/服务循环动态解析大量
                # 导入（如系统辅助 DLL 的延迟导入），与真实反分析规避组合仍有差异：
                # 保留强组合加分，但把 >=24 次的权重从 0.40 收到 0.34，使仅凭
                # 「时序 Sleep + 动态解析」而不能同时给出其他恶意行为的服务/运行库
                # 不单独越线（全量黑样本带该组合的均有大量其他类别证据，不受影响）。
                score += 0.34 if resolve_calls >= 24 else 0.25
                evidence.append(
                    f"时序反调试 + 动态 API 解析×{resolve_calls}（反分析规避组合）"
                )
    tick_polls = max(
        int(counts.get("GetTickCount", 0) or 0),
        int(counts.get("GetTickCount64", 0) or 0),
    )
    message_pump = sum(
        int(counts.get(name, 0) or 0)
        for name in (
            "PeekMessageA", "PeekMessageW", "GetMessageA", "GetMessageW",
            "DispatchMessageA", "DispatchMessageW", "MsgWaitForMultipleObjectsEx",
        )
    )
    if tick_polls >= 2000 and message_pump < tick_polls // 2:
        # 紧循环里数千次读取系统节拍：典型的时间差反调试 / 反沙箱忙等。
        # 正常 GUI 消息泵（PeekMessage/Sleep 占主导）轮询量级远低于此阈值，
        # 且带消息泵的循环不计入此类时序探测。
        score += 0.5
        evidence.append(f"GetTickCount/64 高频轮询×{tick_polls}（时序探测/反模拟忙等）")
    nt_queries = sum(1 for e in events if e.get("type") == "antidebug" and e.get("api") == "NtQueryInformationProcess")
    if not nt_queries:
        nt_queries = int(counts.get("NtQueryInformationProcess", 0) or 0)
    if nt_queries:
        score += 0.05
        evidence.append(f"NtQueryInformationProcess 查询×{nt_queries}（反调试/进程信息探测）")
    nt_hides = [
        e for e in events
        if e.get("type") == "antidebug"
        and e.get("api") == "NtSetInformationThread"
        and any(token in str(e.get("detail", "")) for token in ("class=17", "class=0x11"))
    ]
    if nt_hides and not is_dll:
        # DLL 的入口在宿主进程里由宿主/加载器调用，DRM、反作弊、授权与安全类
        # 组件在 DllMain 里调用 ThreadHideFromDebugger 属于常见自保护；对 DLL
        # 不把单次隐藏线程计入主程序级别的反调试权重（EXE 保持原判据）。
        score += 0.10
        evidence.append("NtSetInformationThread(class=0x11 ThreadHideFromDebugger)")
    _load_libs = sum(
        int(counts.get(_k, 0) or 0)
        for _k in ("LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW")
    )
    if counts.get("CheckRemoteDebuggerPresent") and _load_libs and not is_dll:
        # LoadLibrary 在 DLL 里本就是常规操作（延迟加载/插件/资源模块），与一次
        # CheckRemoteDebuggerPresent 的组合不构成主程序级别的反分析证据。
        score += 0.20
        evidence.append("CheckRemoteDebuggerPresent + 运行时 LoadLibrary（反调试+动态加载组合）")
    _exec_protect_events = 0
    for event in events:
        if event.get("type") != "memory":
            continue
        if str(event.get("api") or "") not in ("VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory"):
            continue
        _prot = int(event.get("prot") or 0)
        if _prot & 0x40000000:
            continue
        if (_prot & 0xFF) in (0x10, 0x20, 0x40, 0x80):
            _exec_protect_events += 1
    if (counts.get("CheckRemoteDebuggerPresent") or nt_queries) and _exec_protect_events:
        score += 0.20
        evidence.append(
            f"反调试探测 + 可执行页改保护×{_exec_protect_events}（反分析载荷动态还原组合）"
        )
    strong_hits = [needle for needle in VM_STRONG_STRINGS if needle in text]
    weak_hits = [needle for needle in VM_WEAK_STRINGS if needle in text]
    # 运行时 OutputDebugString 输出商业保护器/虚拟机壳名称（Themida/WinLicense、
    # VMProtect 等）不属于静态字符串：这是壳在模拟环境中主动运行的调试日志行为。
    # 正常软件一般不会在调试输出里声明自己经过商业加壳/代码虚拟化保护。
    _protector_banner_tokens = (
        "themida", "winlicense", "oreans", "vmprotect", "enigma protector",
        "asprotect", "obsidium", "safengine", "armadillo",
    )
    _protector_banners: list[str] = []
    for _ev in events:
        if _ev.get("type") != "antidebug":
            continue
        if not str(_ev.get("api") or "").startswith("OutputDebugString"):
            continue
        _detail = str(_ev.get("detail") or "").lower()
        for _tok in _protector_banner_tokens:
            if _tok in _detail and _tok not in _protector_banners:
                _protector_banners.append(_tok)
    if _protector_banners:
        score += 0.45
        evidence.append(
            "运行时保护器/代码虚拟化壳调试输出: " + ", ".join(_protector_banners[:3])
        )
    if strong_hits:
        score += 0.3
        evidence.append("VM/沙箱检测字符串: " + ", ".join((strong_hits + weak_hits)[:4]))
        _sleep_calls = int(counts.get("Sleep", 0) or 0)
        if max(len(sleeps), _sleep_calls) >= 200 and resolve_calls >= 3 and _load_libs >= 3:
            # 识别到具体虚拟化平台（vbox/vmware 等）后进入高频等待轮询，并动态
            # 解析加载系统模块：典型反沙箱判定后的延迟/规避链路；普通虚拟化
            # 组件自身不会在短预算内反复 Sleep 上千次再动态解析 API。
            score += 0.35
            evidence.append(
                f"VM 检测 + 高频等待×{max(len(sleeps), _sleep_calls)} + 动态 API 解析×{resolve_calls}/加载×{_load_libs}（反沙箱延迟组合）"
            )
    elif weak_hits:
        score += 0.1
        evidence.append("弱 VM/沙箱检测字符串: " + ", ".join(weak_hits[:4]))
    return min(score, 1.0), evidence


def _score_privilege(
    counts: Counter, events: list[dict[str, Any]] | None = None
) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    if counts.get("AdjustTokenPrivileges"):
        # 启用令牌特权（如 SeDebugPrivilege）在任务管理器、远程协助、硬件监控等
        # 正常管理工具里很常见，单独只给弱信号，必须叠加真正的高风险行为。
        score += 0.02
        evidence.append(f"AdjustTokenPrivileges×{counts['AdjustTokenPrivileges']}")
        _elevated = [
            e for e in (events or [])
            if e.get("action") == "shell_execute"
            and "runas" in str(e.get("verb") or "").lower()
        ]
        if _elevated:
            # 先启用令牌特权/调整权限，再以 runas 请求高完整性级别重新执行自身或载荷，
            # 是 UAC 绕过/提权链的组合行为；单独 runas 或单独 Adjust 都可能是管理工具，
            # 组合出现才升级为较强提权证据。
            score += 0.15
            evidence.append("请求提权执行（runas）+ AdjustTokenPrivileges（提权准备组合）")
    if counts.get("OpenProcessToken"):
        score += 0.01
        evidence.append("OpenProcessToken")
        resolved_proc = sorted(_resolved_api_names(events or []) & PROC_ENUM_RESOLVE_APIS)
        if len(resolved_proc) >= 2:
            # 动态解析进程枚举 API（CreateToolhelp32Snapshot/Process32First/Next 等）
            # 本身是常见的管理/任务枚举能力，不能单独当提权/横向移动证据。
            score += 0.01
            evidence.append("OpenProcessToken + 动态解析进程枚举 API: " + ", ".join(resolved_proc[:4]))
    if counts.get("OpenProcess"):
        # 单独打开进程句柄极常见（任务管理器/覆盖层/硬件监控等），仅作弱信号；
        # 真正的提权/横向组合由令牌调整、进程枚举解析与进程信息查询叠加。
        score += 0.02
        evidence.append(f"OpenProcess×{counts['OpenProcess']}")
    if counts.get("NetUserAdd") or counts.get("NetLocalGroupAddMembers"):
        # 单纯的账户/组 API 也出现在合法装机/运维工具（如 autoinf.exe）里；
        # 降到弱信号，只有与其它恶意行为组合时才过阈值。
        score += 0.15
        evidence.append("NetUserAdd/NetLocalGroupAddMembers（账户/组操作）")
    if counts.get("LookupPrivilegeValueA"):
        score += 0.01
        evidence.append("LookupPrivilegeValueA")
    if counts.get("OpenProcess") and (
        counts.get("NtQueryInformationProcess") or counts.get("unmodeled:GetProcessImageFileNameA")
    ):
        # 打开进程句柄再查询进程信息/映像路径：进程枚举与目标进程探测。
        score += 0.1
        evidence.append("OpenProcess + 进程信息查询（进程枚举/探测）")
    rare_native = sorted(_resolved_api_names(events or []) & RARE_NATIVE_RESOLVE_APIS)
    if len(rare_native) >= 2:
        # 运行期批量解析高风险原生 NT 接口（硬错误/对象 ACL/符号链接/令牌比较等）：
        # 正常应用不通过 GetProcAddress 准备这类低层入口，常见于提权/反分析载荷。
        score += 0.30
        evidence.append("运行时解析多个高风险原生 NT API: " + ", ".join(rare_native[:5]))
    return min(score, 1.0), evidence


def _score_dropper(
    events: list[dict[str, Any]], counts: Counter | None = None, *, is_dll: bool = False
) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    file_writes = [
        e for e in events if e.get("type") == "file" and e.get("action") == "write"
    ]
    cleaned_temp_dirs = _cleaned_temp_extract_dirs(events)
    # 写入后立即删除、且从未被执行的临时文件属于安装器解包/清理草稿，不是一个
    # 留在磁盘上的释放载荷：不能把这类临时写入计为 PE 落地或资源释放。若同一
    # 路径在进程命令行/执行事件里出现（写后执行再自删），则仍按真实载荷计入；
    # 但完整自清理的临时解包目录（PE 载荷执行后由子进程删除目录内全部文件并
    # 移除目录）按临时解包处理，不作为持久化落盘载荷。
    deleted_paths = {
        str(e.get("path") or "").strip().lower()
        for e in events
        if e.get("type") == "file" and e.get("action") == "delete"
        and str(e.get("path") or "").strip()
    }
    executed_text = " ".join(
        str(e.get(key) or "").lower()
        for e in events
        if e.get("type") in ("process", "string")
        for key in ("detail", "cmdline", "path", "image", "target", "file")
    )
    def _in_cleaned_temp(path: str) -> bool:
        return any(path.startswith(d + "\\") for d in cleaned_temp_dirs)
    def _transient_write(e: dict[str, Any]) -> bool:
        path = str(e.get("path") or "").strip().lower()
        base = path.rsplit("\\", 1)[-1]
        # 带正常文件扩展名的解包临时件才算草稿；无扩展名（如伪装/影子副本
        # 命名的载荷）不在清理豁免范围。
        return bool(
            path and "." in base and path in deleted_paths
            and (path not in executed_text or _in_cleaned_temp(path))
        )
    # 把内嵌 PE/MZ 文件写入磁盘并注册为服务 ImagePath（驱动/服务安装）：
    # 同一路径的可执行文件就是 Service 的 ImagePath 时，这是正常的驱动/服务
    # 安装流程，不作为“释放载荷”重复计分（恶意释放器通常把载荷丢弃到其它目录
    # 或直接启动，不通过 Service ImagePath 指向同一刚写入文件）。
    service_install_paths: set[str] = set()
    for e in events:
        if e.get("type") != "registry" or e.get("action") != "set":
            continue
        key = str(e.get("key") or "").lower()
        val = str(e.get("value") or "").strip().lower()
        if "\\services\\" not in key or val != "imagepath":
            continue
        raw_data = str(e.get("data") or "").split("\x00", 1)[0]
        data_path = raw_data.replace("/", "\\").strip().strip('"').lower()
        if data_path.startswith("\\??\\"):
            data_path = data_path[4:]
        if data_path:
            service_install_paths.add(data_path)
    service_writes = {
        str(e.get("path") or "").replace("/", "\\").strip().lower()
        for e in file_writes
        if str(e.get("path") or "").replace("/", "\\").strip().lower()
        in service_install_paths
    }
    persistent_writes = [
        e for e in file_writes
        if not _transient_write(e)
        and not str(e.get("path") or "").replace("/", "\\").strip().lower().startswith(
            ("\\\\.\\pipe\\", "\\\\?\\pipe\\")
        )
        and str(e.get("path") or "").replace("/", "\\").strip().lower()
        not in service_writes
    ]
    pe_writes = [
        e for e in persistent_writes if e.get("starts_pe") or e.get("starts_mz")
    ]
    if pe_writes:
        score += 0.85
        evidence.append(f"WriteFile 写出 PE/MZ 数据×{len(pe_writes)}")
    if counts is not None:
        _wf = counts.get("WriteFile", 0)
        _copies = (
            counts.get("CopyFileA", 0) + counts.get("CopyFileW", 0)
            + counts.get("MoveFileA", 0) + counts.get("MoveFileW", 0)
            + counts.get("MoveFileExA", 0) + counts.get("MoveFileExW", 0)
        )
        if _wf >= 1000 and _copies >= 5 and persistent_writes:
            # 高频 WriteFile（上千次）叠加多次 CopyFile/MoveFile：批量覆盖/批量
            # 释放文件载荷的落盘忙循环；正常安装器/工具不会在单一预算内产生
            # 上千次 WriteFile 并反复复制自身到目标目录。
            score += 0.45
            evidence.append(
                f"高频 WriteFile×{_wf} 伴随多次文件复制/搬运×{_copies}（批量覆盖落盘）"
            )
    # 把 PE/MZ 载荷复制进 Windows 系统目录（System32/SysWOW64）：正常安装器释放
    # 组件通常写入自身安装目录或 Temp，不会把可执行镜像复制进系统目录覆盖/伪装。
    pe_sys_copies: list[str] = []
    for e in events:
        if e.get("type") != "file" or e.get("action") not in ("copy", "move"):
            continue
        if not (e.get("starts_pe") or e.get("starts_mz")):
            continue
        dst = str(e.get("dst") or "").strip().lower()
        if "\\windows\\system32\\" in dst or "\\windows\\syswow64\\" in dst:
            if dst not in pe_sys_copies:
                pe_sys_copies.append(dst)
    if pe_sys_copies:
        score += 0.6
        evidence.append("复制 PE/MZ 载荷到系统目录: " + pe_sys_copies[0].rsplit("\\", 1)[-1])
    # 资源段提取并落盘：常见于释放器/安装器把内嵌载荷写到磁盘，但没有 MZ 头
    # （如加密载荷、脚本或截断镜像）。需同时存在资源读取 API 与写入行为。
    resource_load = 0
    if counts is not None:
        resource_load = sum(
            counts.get(name, 0)
            for name in ("FindResourceA", "FindResourceW", "LoadResource")
        )
    has_file_write = bool(persistent_writes) or (
        not file_writes and counts is not None and bool(counts.get("WriteFile"))
    )
    if cleaned_temp_dirs and not pe_writes:
        # 自清理临时解包器：资源写入已作为临时解包处理，剩余的非 PE 写入（如
        # 子进程日志/配置）不构成资源释放载荷证据。
        has_file_write = False
    if resource_load and has_file_write:
        score += 0.35
        evidence.append("从资源段读取并写入文件（资源释放载荷）")
    # 资源段读取链（FindResourceA + LoadResource + LockResource/SizeofResource）
    # 但不落盘：常见于老式 dropper 用 ANSI API 直接从资源段取出内嵌载荷/配置。
    # 只读取字符串表/图标/版本/manifest 等标准 GUI 资源不算载荷释放：模拟器
    # 事件保留了 rtype，可据资源语义区分（例如仅读取 type=6 字符串表）。
    if counts is not None and not file_writes:
        has_resource_chain = (
            counts.get("FindResourceA")
            and counts.get("LoadResource")
            and (counts.get("LockResource") or counts.get("SizeofResource"))
        )
        if has_resource_chain:
            _res_find = [
                e for e in (events or [])
                if e.get("type") == "resource" and e.get("action") == "find"
                and e.get("rtype") is not None
            ]
            _std_types = {1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 14, 16, 17, 19, 20, 21, 22, 23, 24}
            _resolved_mods = Counter(
                str(e.get("module") or "").lower()
                for e in (events or [])
                if e.get("type") == "resolve" and e.get("api") == "GetProcAddress"
            )
            _resolved_all = {
                str(e.get("api")) for e in (events or []) if e.get("type") == "resolve"
            }
            _gui_toolkit_rt = (
                _resolved_mods.get("gdi32.dll", 0) >= 20
                and _resolved_mods.get("comctl32.dll", 0) >= 5
                and (
                    _resolved_mods.get("comdlg32.dll", 0) >= 1
                    or "UpdateResourceA" in _resolved_all
                )
            )
            def _rt_payload(e: dict[str, Any]) -> bool:
                raw = str(e.get("rtype") or "").strip().lower()
                try:
                    num = int(raw, 0)
                except Exception:
                    num = -1
                if num >= 240 or num < 0:
                    return True
                if num in (10, 23):
                    # RCDATA(10)/HTML(23) 非常用于老式 dropper/释放器内嵌小载荷
                    # （数百字节~数 KB），不能仅因体积小就忽略；但当样本已完整
                    # 重建 Win32 GUI 工具链导入表（Delphi/BCB 窗体运行库）时，
                    # 小体积 RCDATA 多为窗体/模板定义（DFM），只有达到载荷量级
                    # （>=16KB）才按内嵌载荷资源计。
                    if not _gui_toolkit_rt:
                        return True
                    try:
                        return int(e.get("size") or 0) >= 0x4000
                    except Exception:
                        return False
                try:
                    return int(e.get("size") or 0) >= 0x4000
                except Exception:
                    return False
            if _res_find:
                _payload_res = any(_rt_payload(e) for e in _res_find)
                _only_std_res = all(
                    (int(str(e.get("rtype")).strip().lower(), 0) in _std_types
                     if str(e.get("rtype")).strip().lower().isdigit() else False)
                    for e in _res_find
                )
                if _only_std_res and not _payload_res:
                    has_resource_chain = False
        if has_resource_chain:
            # 完整 ANSI 资源装载链（FindResourceA → LoadResource → LockResource/
            # SizeofResource）且不落盘是内存解密/反射加载的强特征。
            # DLL 在 DllMain/导出初始化中通过 ANSI 资源接口读取本地化/版本资源
            # 很常见（如 mfc90.dll），不能与 EXE dropper 同权。
            score = max(score, 0.25 if is_dll else 0.5)
            evidence.append("资源段读取链（FindResourceA/LoadResource/LockResource 或 SizeofResource，无文件写入）")
    if persistent_writes:
        # 同一目标路径的多次 WriteFile 是分块/追加写同一个文件（日志、配置更新），
        # 不是释放多个载荷文件；按去重后的不同落盘目标计数。
        non_temp_targets = {
            str(e.get("path") or e.get("detail") or "").strip().lower()
            for e in persistent_writes
            if not _is_installer_temp_artifact(e.get("path") or e.get("detail") or "")
            and str(e.get("path") or e.get("detail") or "").strip()
        }
        if len(non_temp_targets) >= 3:
            score += 0.1
            evidence.append(f"多次文件写入×{len(non_temp_targets)}")
            if counts is not None and int(counts.get("GetProcAddress", 0) or 0) >= 90:
                # 多文件写入 + 近百次动态 API 解析：批量释放/解密器配合人工重建
                # 导入表。
                score += 0.3
                evidence.append(
                    f"多次文件写入 + 大规模动态 API 解析×{counts.get('GetProcAddress', 0)}（批量释放/解包组合）"
                )
    # 隐藏属性文件写入多个目录：同一文件名同时写入系统/程序/用户等多个目录并逐份
    # 设置隐藏属性，常见于驻留型恶意载荷/蠕虫标记；良性程序不会把隐藏文件复制到
    # Programs、Windows\Temp、Roaming、Local 等多个目录（18k 良性 0 命中）。
    hidden_attr_events = [
        e for e in events
        if e.get("type") == "file" and e.get("action") == "attributes"
        and (int(e.get("attrs") or 0) & 0x2)
    ]
    if hidden_attr_events and file_writes:
        write_dirs: set[str] = set()
        for e in file_writes:
            p = str(e.get("path") or "").strip().lower()
            if p and "\\" in p:
                write_dirs.add(p.rsplit("\\", 1)[0])
        if len(write_dirs) >= 3:
            score += 0.5
            evidence.append(f"隐藏属性文件写入多个目录×{len(write_dirs)}（多目录隐藏落盘）")
    copies = 0
    hidden_attrs = 0
    if counts is not None:
        hidden_attrs = counts.get("SetFileAttributesA", 0) + counts.get("rtcSetFileAttr", 0)
        if events:
            copies = sum(
                1 for e in events
                if e.get("type") == "file"
                and e.get("action") in ("copy", "move")
                and str(e.get("api") or "") in ("CopyFileA", "rtcFileCopy", "MoveFileA", "MoveFileExA")
                and (
                    "dst" not in e
                    or bool(str(e.get("dst") or "").strip())
                )
                and not _is_installer_temp_artifact(e.get("dst") or "")
            )
        else:
            copies = (counts.get("CopyFileA", 0) + counts.get("rtcFileCopy", 0)
                      + counts.get("MoveFileA", 0) + counts.get("MoveFileExA", 0))
    if copies >= 3:
        # 3 次以上文件复制/搬运是蠕虫式传播/落地的强组合；全量良性核验中该模式
        # 未出现在任何正常程序样本里（安装器解包走的是写入而非 CopyFile/MoveFile）。
        score += 0.35
        evidence.append(f"多次文件复制/搬运×{copies}")
        if hidden_attrs:
            score += 0.3
            evidence.append(f"复制后改写文件属性×{hidden_attrs}（隐藏/系统属性规避）")
    for event in events:
        if event.get("type") == "injection" and event.get("starts_mz"):
            score += 0.3
            evidence.append("写进程内存的数据带 MZ 头")
            break
    return min(score, 1.0), evidence


def _api_hammer_loop(
    counts: Counter,
    api_arg_repeat: dict[str, int] | None = None,
    events: list[dict[str, Any]] | None = None,
    api_transitions: dict[str, int] | None = None,
    api_call_sites: dict[str, list[int]] | None = None,
    api_stack_ctx: dict[str, list[int]] | None = None,
    api_alloc_returns: dict[str, int] | None = None,
    api_time_advances: dict[str, int] | None = None,
    api_state_restore: dict[str, int] | None = None,
    insns: int | None = None,
) -> tuple[int, list[str]]:
    """识别 API 刷屏循环：非等待/IO/CRT 类系统 API 在少量指令内被反复调用。

    参数逐次变化（如扫描导出表逐项 lstrcmpA、逐字符建 CharLowerW 表、逐项
    SysReAllocStringLen 构造字符串）属于算法循环而非规避型 API 刷屏：若某个 API
    在本次模拟中最高「相同参数」重复次数不到总调用次数的一半，就不作为刷屏候选。
    向控制台输出文本的 API 产生可观察的 console 事件，属于真实输出而非规避分析
    的空转，也不作为刷屏候选。
    """
    console_apis = set()
    for _ce in (events or []):
        if _ce.get("type") != "console":
            continue
        _capi = str(_ce.get("api") or "")
        if _capi in ("WriteConsoleA", "WriteConsoleW"):
            # Unicode/ANSI 控制台输出事件直接携带输出文本；正常 CLI/编译器
            # 运行库会反复刷新用法/进度文本，应作为真实业务输出锚点。
            console_apis.add(_capi)
            continue
        _cm = re.search(r"(\d+)\s*字节", str(_ce.get("detail") or ""))
        if _cm and int(_cm.group(1)) >= 16:
            console_apis.add(_capi)
    # 产生等待/休眠事件的 API 属于阻塞等待而非规避型空转刷屏（不按名称名单，
    # 只看本次模拟是否真的产生了可观察的阻塞事件）。
    blocking_apis = {
        str(e.get("api") or "")
        for e in (events or [])
        if e.get("type") in ("sleep", "wait") and e.get("api")
    }
    # 真正产生文件/注册表/网络副作用事件的 API 属于有效 I/O 操作（例如逐块
    # ReadFile 读文件、逐项枚举注册表），不是原地空转刷屏，不能仅因参数相同
    # 且次数高就按规避型刷屏计分（否则会把正常卸载器/安装器的分块读取误报）。
    io_apis = {
        str(e.get("api") or "")
        for e in (events or [])
        if e.get("type") in ("file", "registry", "network")
        and e.get("api")
        # 单纯“打开成功”不构成有效 I/O：同参反复 CreateFile 探测/空转仍属
        # 规避型刷屏；只有读写/删除/改名等真实副作用才豁免循环判定。
        and not (e.get("type") == "file" and e.get("action") == "open")
    }
    poll_apis = {
        str(e.get("api") or "")
        for e in (events or [])
        if e.get("type") == "poll" and e.get("api")
    }
    _has_file_enum = (
        int(counts.get("FindFirstFileA", 0) or 0)
        + int(counts.get("FindFirstFileW", 0) or 0)
        + int(counts.get("FindNextFileA", 0) or 0)
        + int(counts.get("FindNextFileW", 0) or 0)
    ) > 0
    # 可观察的应用行为（弹窗、服务分发、令牌/提权访问、注册表写入、真实控制台
    # 输出）：说明程序已完成真实业务/服务输出，此时 CRT 状态保存/恢复循环只是
    # 运行库簿记噪声，不应作为恶意规避刷屏的唯一越线证据。临时目录/资源释放类
    # 文件写入（可能只是暂存载荷后删除）不算应用输出，仍保留刷屏证据。
    _has_observable_behavior = False
    for _e in (events or []):
        _etype = _e.get("type")
        if (
            _etype == "dialog"
            or _etype == "service"
            or (
                _etype == "privilege"
                and _e.get("action") == "adjust"
            )
            or (
                _etype == "registry"
                and _e.get("action") in ("create", "set", "delete")
            )
        ):
            _has_observable_behavior = True
            break
        if _etype == "privilege" and _e.get("action") == "open_token":
            # 常规令牌查询/调整权限（0x8 TOKEN_QUERY、0x28 等低权限位）表明程序
            # 正在读取自身/进程令牌；异常超大访问掩码（如 0x2000000）与随后
            # 畸形 SID 转换属于探测型循环，不按真实应用行为豁免。
            _am = re.search(r"access=0x([0-9a-fA-F]+)", str(_e.get("detail") or ""))
            if _am and int(_am.group(1), 16) <= 0x100:
                _has_observable_behavior = True
                break
        if _etype == "console":
            _m = re.search(r"(\d+)\s*字节", str(_e.get("detail") or ""))
            if _m and int(_m.group(1)) >= 16:
                _has_observable_behavior = True
                break
    has_wait_event = any(
        e.get("type") in ("sleep", "wait") for e in (events or [])
    )
    mutex_calls = int(counts.get("CreateMutexA", 0) or 0) + int(counts.get("CreateMutexW", 0) or 0)
    close_calls = int(counts.get("CloseHandle", 0) or 0)
    if mutex_calls >= 800 and close_calls >= 800:
        return mutex_calls + close_calls, [
            f"互斥体创建/关闭高频循环：CreateMutex×{mutex_calls} + CloseHandle×{close_calls}（规避型 API 刷屏）"
        ]
    sleep_calls = int(counts.get("Sleep", 0) or 0)
    createfile_calls = int(counts.get("CreateFileA", 0) or 0)
    if sleep_calls >= 1000 and createfile_calls >= 1000:
        return sleep_calls + createfile_calls, [
            f"Sleep + CreateFileA 高频轮询循环：Sleep×{sleep_calls} + CreateFileA×{createfile_calls}（等待/探测型刷屏）"
        ]
    # 成对调用（如锁/解锁、打开/关闭）属于正常的获取-释放模式：样本在真实
    # 工作中反复加锁并不等于规避分析的空转刷屏。仅凭相邻转移次数判断配对，
    # 不使用 API 名称名单。
    paired_apis: set[str] = set()
    _trans = api_transitions or {}
    if _trans:
        for _key, _n in _trans.items():
            if "\x00" not in _key:
                continue
            _a, _b = _key.split("\x00", 1)
            if _a == _b or _a in paired_apis and _b in paired_apis:
                continue
            _ca = int(counts.get(_a, 0) or 0)
            _cb = int(counts.get(_b, 0) or 0)
            if _ca < 100 or _cb < 100:
                continue
            _back = int(_trans.get(f"{_b}\x00{_a}", 0) or 0)
            _lo = min(_ca, _cb)
            if (
                _n >= _lo * 0.6
                and _back >= _lo * 0.6
                and min(_ca, _cb) * 2 >= max(_ca, _cb)
            ):
                paired_apis.add(_a)
                paired_apis.add(_b)
    # 闭环多步循环：例如「进入锁→查询控制台模式→写控制台→离开锁→进入锁」
    # 或「FindNextFile→GetLastError→堆分配/释放→FindNextFile」这类包含真实
    # I/O/控制台/等待语义的循环，是程序在做实际工作，不是原地空转刷屏。
    # 只把强转移（边权不小于两端调用量的一半）组成的有向图做 SCC，若连通分量
    # 同时包含至少 3 个 API 且包含会产生 I/O/控制台/等待事件的 API，则剔除这些
    # 循环节点；避免影响无行为输出的短周期运行时错误码序列（3-cycle）。
    cycle_skip: set[str] = set()
    if _trans:
        _adj: dict[str, set[str]] = {}
        for _key, _n in _trans.items():
            if "\x00" not in _key:
                continue
            _a, _b = _key.split("\x00", 1)
            if _a == _b:
                continue
            _ca = int(counts.get(_a, 0) or 0)
            _cb = int(counts.get(_b, 0) or 0)
            if _ca < 100 or _cb < 100:
                continue
            if int(_n or 0) * 2 >= min(_ca, _cb):
                _adj.setdefault(_a, set()).add(_b)
        # 仅以真实控制台输出或显式轮询事件作为闭环豁免锚点：重复的
        # CreateFile/GetFileSize/MessageBox 同参探测循环仍是规避/刷屏行为，
        # 不能因打开文件产生 open 事件就被当作正常业务 I/O。
        _anchors = console_apis | poll_apis
        _anchors &= set(_adj)
        for _anchor in _anchors:
            if _anchor in cycle_skip:
                continue
            _seen_f: set[str] = set()
            _stack = [_anchor]
            while _stack:
                _cur = _stack.pop()
                for _nxt in _adj.get(_cur, ()):
                    if _nxt not in _seen_f:
                        _seen_f.add(_nxt)
                        _stack.append(_nxt)
            if len(_seen_f) < 2:
                continue
            _rev: dict[str, set[str]] = {}
            for _u, _vs in _adj.items():
                for _v in _vs:
                    _rev.setdefault(_v, set()).add(_u)
            _seen_b: set[str] = set()
            _stack = [_anchor]
            while _stack:
                _cur = _stack.pop()
                for _prv in _rev.get(_cur, ()):
                    if _prv not in _seen_b:
                        _seen_b.add(_prv)
                        _stack.append(_prv)
            _scc = _seen_f & _seen_b
            if _anchor in _scc and len(_scc) >= 3:
                cycle_skip.update(_scc)
    candidates: list[tuple[str, int]] = []
    for api, raw_count in counts.items():
        try:
            count = int(raw_count or 0)
        except Exception:
            continue
        if count < 100:
            continue
        name = str(api)
        if name in console_apis or name in blocking_apis or name in paired_apis:
            continue
        if name in console_apis or name in blocking_apis or name in io_apis or name in poll_apis:
            continue
        if name in cycle_skip:
            continue
        if api_arg_repeat is None:
            # 没有参数指纹时不能仅凭 API 名或次数判定刷屏：跳过，避免按名称
            # 放行/封杀特定 API 的名单式判断。
            continue
        same = int(api_arg_repeat.get(name) or 0)
        if same * 2 < count:
            # 参数在大多数调用中不同：扫描导出表/遍历字符/顺序读写等算法循环，
            # 不是规避分析的同参 API 刷屏。
            continue
        alloc_returns = int((api_alloc_returns or {}).get(name, 0) or 0)
        if alloc_returns * 2 >= count:
            # 同参数反复调用但每次都返回一块新分配的内存地址（malloc/HeapAlloc/
            # 池分配器等）：调用方在消费不同资源，属于建表/装载/缓冲分配的正常
            # 资源分配循环，不是原地空转刷屏（不依赖 API 名称名单）。
            continue
        time_advances = int((api_time_advances or {}).get(name, 0) or 0)
        if has_wait_event and time_advances * 2 >= count:
            # 读时钟/定时 API 在本次模拟中每次推进虚拟时间，且程序已经出现真实
            # 等待/休眠语义（select 超时、等待事件、休眠等）：这是带超时的轮询型
            # 时序循环，不是原地空转的 API 刷屏。无任何等待语义的纯时钟忙等仍保留
            # 刷屏判定（由反分析/时序探测规则单独评估）。
            continue
        restore_count = int((api_state_restore or {}).get(name, 0) or 0)
        if restore_count * 3 >= count * 2 and restore_count * 20 >= count * 19:
            # 从调用轨迹检测到的「无参读取 -> 少量中转 -> 用同值回写」状态保存/
            # 恢复序列：运行库/线程辅助反复保存并恢复错误码或 TLS 槽位，是正常
            # 簿记循环，不是规避分析的空转刷屏（纯语义序列判定，不依赖名称名单）。
            # 状态保存/恢复循环按运行阶段区分：短命进程启动/退出期（指令少、
            # 总 API 量低）的 400 次以内循环是运行库簿记噪声；若进程长时间运行
            # 或总 API 量很高仍反复执行该闭环，则是明确的同参刷屏证据。400 次
            # 以上仅在存在可观察应用行为时按簿记噪声剔除。
            if count < 400:
                total_api_now = sum(max(0, int(v or 0)) for v in counts.values())
                if (insns is None or insns < 1_000_000) and total_api_now < 5000:
                    continue
            elif _has_observable_behavior:
                continue
        site_info = (api_call_sites or {}).get(name)
        if site_info and len(site_info) >= 2:
            distinct_sites = int(site_info[0] or 0)
            top_site_count = int(site_info[1] or 0)
            if distinct_sites >= 2 and top_site_count * 10 < count * 9:
                # 同参调用分散在多个调用点（最高调用点不足九成）：这是正常的
                # 运行时/算法辅助（堆分配、锁、错误码、字符处理等）被程序各处
                # 共用，而不是恶意壳在单一循环里空转的刷屏。真正的规避型
                # 死循环通常集中在一个（少数）调用点反复执行。
                continue
        ctx_info = (api_stack_ctx or {}).get(name)
        if ctx_info and len(ctx_info) >= 3:
            ctx_distinct = int(ctx_info[0] or 0)
            ctx_top = int(ctx_info[1] or 0)
            ctx_total = int(ctx_info[2] or 0)
            if ctx_total >= 8 and ctx_distinct >= 2 and ctx_top * 10 < ctx_total * 9:
                # 直接返回地址固定但上层调用栈指纹多样：这是正常程序在不同
                # 业务调用点共用同一个运行库包装函数（如 operator new 里的
                # HeapAlloc、CRT 锁包装、字符遍历包装），不是单一死循环刷屏。
                continue
        candidates.append((name, count))
    if not candidates:
        return 0, []
    candidates.sort(key=lambda item: -item[1])
    top_api, top_count = candidates[0]
    total = sum(count for _, count in candidates)
    many_150 = sum(1 for _, count in candidates if count >= 150)
    many_120 = sum(1 for _, count in candidates if count >= 120)
    if (
        top_count < 800
        and not (total >= 800 and many_150 >= 2)
        and not (total >= 350 and many_120 >= 2)
        and top_count < 380
    ):
        return 0, []
    all_api_calls = sum(max(0, int(v or 0)) for v in counts.values())
    if all_api_calls < 1000:
        # 整个模拟过程总 API 调用量不足 1000 时，若干百次热点属于正常运行时
        # 初始化/消息循环，不构成规避分析的刷屏；真正的壳/反分析刷屏通常在
        # 数千次调用中持续打热点 API。
        return 0, []
    return total, [
        f"非阻塞类系统 API 高频刷屏循环：{top_api}×{top_count}（可疑 API 合计 {total} 次）"
    ]


def _api_random_arg_flood(
    counts: Counter,
    api_arg_repeat: dict[str, int] | None = None,
    events: list[dict[str, Any]] | None = None,
    api_transitions: dict[str, int] | None = None,
    api_call_sites: dict[str, list[int]] | None = None,
    api_alloc_returns: dict[str, int] | None = None,
    api_time_advances: dict[str, int] | None = None,
    api_state_restore: dict[str, int] | None = None,
) -> tuple[int, list[str]]:
    """随机参数型 API 刷屏（API 混淆调用）：

    与 `_api_hammer_loop` 的「同参重复」不同，这里识别的是「参数逐次随机变化、
    但多个互不相关的系统 API 各自被调用上百次，产生不了任何可观察副作用」的
    混淆调用：调用点分散（同一 API 在多个不同返回地址被调用，不是单一算法
    循环），全程序没有任何文件/注册表/网络/控制台/等待/弹窗等行为产出。

    良性程序里高频的多是运行库辅助（堆/锁/错误码/TLS/字符转换），它们会被
    分配返回新地址、成对进出、状态保存恢复、参数相同且单一调用点等结构条件
    剔除；正常算法循环只重复同一个 API 且集中在单一调用点，也不会命中。
    """
    if not counts or not api_call_sites:
        return 0, []
    total_api = sum(max(0, int(v or 0)) for v in counts.values())
    if total_api < 250:
        return 0, []
    # 整次模拟只调用了极少数（≤9 个）不同的系统 API：真实程序（哪怕很小）启动/
    # 运行也至少会触及十几个不同 API，且其高频调用集中在运行库辅助上；只有
    # 「随机挑选几个 API 疯狂乱调」的混淆器才会出现这么窄的 API 面。全量良性
    # 验证：带运行库高频辅助的样本 API 面均 ≥10，此门控把误报全部挡在外面。
    distinct_modeled = sum(1 for k in counts if not str(k).startswith("unmodeled:"))
    if distinct_modeled > 9:
        return 0, []
    # 窄 API 面（≤9 个不同 API）时放宽结构要求：这类混淆器往往固守 2~4 个无关
    # API 各调几百次（参数相同/随机都有，调用点单一），只要其中 ≥2 个 API 各自
    # 被调 ≥80 次、合计 ≥250 次且没有产生强副作用，就属 API 刷屏混淆。全量良性
    # 中窄 API 面的样本（CRT 微 DLL/运行时桩）最多只有 1 个 API ≥80 次，不会命中。
    min_count = 80
    min_cands = 2
    min_total = 250
    # 强副作用事件：只有真的产生文件/注册表/网络/弹窗/服务/进程/控制台等可观察
    # 行为的 API 才豁免；mutex/sync/thread/memory/module/resolve 等簿记类弱事件
    # 不豁免（混淆器本身就会乱调 CreateMutex/CreateEvent/Heap 系列）。
    _weak_event_types = {
        "mutex", "sync", "thread", "memory", "module", "resolve", "string",
        "sleep", "wait", "poll", "heapex", "section", "keyed_event",
    }
    strong_event_apis = {
        str(e.get("api") or "")
        for e in (events or [])
        if e.get("api") and str(e.get("type") or "") not in _weak_event_types
    }
    cands: list[tuple[str, int]] = []
    for api, raw_count in counts.items():
        name = str(api)
        if name.startswith("unmodeled:"):
            continue
        try:
            count = int(raw_count or 0)
        except Exception:
            continue
        if count < min_count:
            continue
        if name in strong_event_apis:
            continue
        if int((api_alloc_returns or {}).get(name, 0) or 0) * 2 >= count:
            continue
        if int((api_time_advances or {}).get(name, 0) or 0) * 2 >= count:
            continue
        if int((api_state_restore or {}).get(name, 0) or 0) * 2 >= count:
            continue
        cands.append((name, count))
    if len(cands) < min_cands:
        return 0, []
    cand_total = sum(c for _, c in cands)
    if cand_total < min_total:
        return 0, []
    cands.sort(key=lambda item: -item[1])
    top_name, top_count = cands[0]
    return cand_total, [
        f"随机参数系统 API 刷屏混淆：{top_name}×{top_count} 等 {len(cands)} 个 API 合计 {cand_total} 次"
        "（窄 API 面同步空转、无可观察副作用）"
    ]


def _score_packing_evasion(
    counts: Counter,
    events: list[dict[str, Any]] | None = None,
    *,
    is_dll: bool = False,
    insns: int | None = None,
    runtime_kind: str = "",
    text: str = "",
    api_arg_repeat: dict[str, int] | None = None,
    api_transitions: dict[str, int] | None = None,
    api_call_sites: dict[str, list[int]] | None = None,
    api_stack_ctx: dict[str, list[int]] | None = None,
    api_alloc_returns: dict[str, int] | None = None,
    api_time_advances: dict[str, int] | None = None,
    api_state_restore: dict[str, int] | None = None,
) -> tuple[float, list[str]]:
    """动态 API 解析 + 可执行内存分配：加壳/反射加载的典型组合。

    这不是「恶意」的充分条件（部分安装器/保护软件也这么干），所以单独成类、
    权重克制；它捕捉的是「样本在运行期重建导入表/解密代码」这一类规避行为。

    关键校准（2026-12）：只有把内存改成「可执行」保护（prot & 0xF0，例如
    PAGE_EXECUTE_READWRITE）才算解包/反射加载；系统 DLL（如 UpdateCompression.dll）
    延迟导入时会在自己的只读数据页上反复 VirtualProtect(READONLY↔READWRITE)
    写回调指针，这既不是可执行内存也不是解包，不能按 0.5 计入。
    """
    evidence: list[str] = []
    resolve, libs, resolved, _runtime_bootstrap = _runtime_resolution_view(counts, events)
    alloc = counts.get("VirtualAlloc", 0) + counts.get("VirtualAllocEx", 0)
    exec_alloc = 0
    large_exec_alloc = False
    exec_protect = 0
    large_inplace_exec_protect = False
    nt_exec_protect = 0
    exec_dynamic = 0
    exec_addrs: list[int] = []
    alloc_ranges: list[tuple[int, int]] = []
    large_rw_alloc = False
    for event in events or []:
        if event.get("type") != "memory":
            continue
        prot = int(event.get("prot") or 0)
        api = event.get("api")
        if api in ("VirtualAlloc", "VirtualAllocEx"):
            # addr=0 表示本次申请失败（例如超过模拟器可分配上限），失败调用
            # 并未产生可执行内存，不能作为解包/反射加载证据。
            if "addr" in event and int(event.get("addr") or 0) <= 0:
                continue
            _eaddr = int(event.get("addr") or 0)
            _esize = int(event.get("size") or 0)
            if _eaddr > 0 and _esize > 0:
                alloc_ranges.append((_eaddr, _eaddr + _esize))
            if prot & 0xF0:
                exec_alloc += 1
                if _esize >= 0x20000:
                    large_exec_alloc = True
            elif int(event.get("size") or 0) >= 0x20000:
                large_rw_alloc = True
        elif api == "exec_dynamic":
            exec_dynamic += 1
            _xa = int(event.get("addr") or 0)
            if _xa > 0:
                exec_addrs.append(_xa)
        elif api in ("VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory"):
            # PAGE_TARGETS_INVALID/PAGE_TARGETS_NO_UPDATE (0x40000000) 是 MSVC CFG
            # 在启动时对代码页做合法目标登记的临时改保护，不是解包/自修改。
            if prot & 0x40000000:
                continue
            if prot & 0xF0:
                exec_protect += 1
                _exec_size = int(event.get("size") or 0)
                if not _exec_size:
                    _m = re.search(
                        r"\bsize=(0x[0-9a-fA-F]+|\d+)", str(event.get("detail") or "")
                    )
                    if _m:
                        try:
                            _exec_size = int(_m.group(1), 0)
                        except ValueError:
                            _exec_size = 0
                if _exec_size >= 0x80000:
                    large_inplace_exec_protect = True
                if api == "NtProtectVirtualMemory":
                    nt_exec_protect += 1
    core_resolved = sorted(resolved & PACKING_CORE_RESOLVE_APIS)
    weak_resolve = resolve
    weak_libs = libs
    _resolved_modules: Counter[str] = Counter(
        str(e.get("module") or "").lower()
        for e in (events or [])
        if e.get("type") == "resolve" and e.get("api") == "GetProcAddress"
    )
    # 完整动态重建 Win32 GUI 控件/对话框导入表的程序（典型为 Delphi/BCB 等
    # 自包含 GUI 运行库）：与 _score_execution 中的同类门控一致，属于常规 GUI
    # 运行库导入重建，不按壳的动态解包/大规模解析循环计分。
    gui_toolkit_import = (
        _resolved_modules.get("gdi32.dll", 0) >= 20
        and _resolved_modules.get("comctl32.dll", 0) >= 5
        and (
            _resolved_modules.get("comdlg32.dll", 0) >= 1
            or "UpdateResourceA" in resolved
        )
    )
    # 重建完整 Win32 桌面 API 表（user32 + advapi32 + GDI/Shell/OLE/WinMM/Version 等
    # 多模块合计大量导出）：自解压/自包含运行库/加载器这类「导入表重建」不属于壳的
    # 极小核心 API 解析；要求动态解析到相当规模的桌面工具链后再豁免弱解包组合。
    _desktop_other_resolve = sum(
        _resolved_modules.get(_m, 0)
        for _m in (
            "gdi32.dll", "comctl32.dll", "comdlg32.dll", "shell32.dll",
            "oleaut32.dll", "winmm.dll", "version.dll",
        )
    )
    desktop_toolkit_import = (
        _resolved_modules.get("user32.dll", 0) >= 10
        and _resolved_modules.get("advapi32.dll", 0) >= 12
        and _resolved_modules.get("gdi32.dll", 0) >= 2
        and _desktop_other_resolve >= 8
    )
    _gui_form_resource = any(
        e.get("type") == "resource"
        and e.get("action") == "find"
        and str(e.get("rtype") or "").strip() in ("10", "23")
        and int(e.get("size") or 0) < 0x4000
        for e in (events or [])
    )
    score = 0.0
    if exec_dynamic and not is_dll:
        # 非 DLL 的 PE 主动执行运行期新申请/改写的可执行内存：取指钩子确认
        # 控制流真实进入动态代码区，而非仅申请未使用的 RWX 缓冲区。
        # 仅凭「执行过动态内存」还不足以定恶意：正常程序也会把单一 RWX 缓冲
        # 在 RW/RWX 间切换来生成一次性回调（如 RMActivate 的 64KB 代码缓冲），
        # 这既不落在样本镜像内，也没有多块可执行分配。这里要求更强的行为结构：
        #   1) 执行点位于样本原有镜像/模块内存（未由本次 VirtualAlloc 得到），
        #      即程序改写自身代码段后跳入执行（自修改代码）；或
        #   2) 本次模拟至少申请了 2 块可执行内存并在其中执行（多段内存载荷/
        #      加载器逐段解密执行）。DLL 中的编解码器/运行库 JIT 不计。
        _self_mod_exec = any(
            not any(lo <= xa < hi for lo, hi in alloc_ranges)
            for xa in exec_addrs
        )
        if _self_mod_exec or exec_alloc >= 2:
            score += 0.22
            evidence.append(
                f"执行运行期生成/改写的动态可执行内存×{exec_dynamic}"
                + ("（改写自身镜像代码后执行）" if _self_mod_exec else "（多块可执行内存载荷执行）")
            )
    if events:
        il_storm = [
            e for e in events
            if e.get("type") == "obfuscation" and e.get("action") == "il_compute_storm"
        ]
        if il_storm:
            # IL 计算风暴同时伴随大量外部方法调用（>=64）更可能是复杂业务/安装器
            # 的纯托管计算（正常模块也有大量真实方法交互）；托管虚拟化/混淆壳的
            # 计算循环几乎不调用外部方法（黑样本 1~32 次）。对高外部交互样本降为
            # 弱信号，保留对真正静默 IL 解释循环的强检出。
            _ext_calls = int(il_storm[0].get("api_calls") or 0)
            if _ext_calls >= 64:
                score += 0.35
            else:
                score += 0.55
            evidence.append(
                str(il_storm[0].get("detail") or ".NET IL 密集执行且无外部交互（托管代码虚拟化/混淆保护循环）")
            )
        decode_storm = [
            e for e in events
            if e.get("type") == "obfuscation" and e.get("action") == "string_decode_storm"
        ]
        if decode_storm:
            score += 0.8
            evidence.append(
                str(decode_storm[0].get("detail") or ".NET 运行时密集执行字符扫描与字符串拼接（混淆字符串解密循环）")
            )
        junk_math = [
            e for e in events
            if e.get("type") == "obfuscation" and e.get("action") == "junk_math"
        ]
        if junk_math:
            score += 0.85
            evidence.append(
                str(junk_math[0].get("detail") or "VB6 原生事件过程执行大量无输出 Variant 算术辅助（指令级混淆）")
            )
        _obf_rules = (
            ("native_compute_storm", 0.75, "原生可执行程序耗尽指令预算但无系统行为输出（代码虚拟化/解密死循环）"),
            ("native_budget_spin", 0.22, "原生可执行程序耗尽指令预算仅停留在内存/模块解析准备动作（代码虚拟化/反模拟空转）"),
            ("native_quiet_spin", 0.60, "原生可执行程序仅做互斥体/反调试探测后长时间纯计算（反分析/虚拟化忙循环）"),
            ("native_memory_spin", 0.70, "原生可执行程序少量内存 API 后长时间纯计算（内存解包/原生混淆循环）"),
            ("vb6_busy_loop", 0.70, "VB6 原生事件过程高频调用运行时辅助且方法异常终止（混淆忙循环）"),
            ("il_silent_compute", 0.60, ".NET 入口方法无系统行为事件却完成大量运行时方法调用（纯内存密集计算/托管代码虚拟化）"),
            ("il_timeout_storm", 0.65, ".NET 程序耗尽预算前大量运行时方法调用且无系统行为事件（托管代码虚拟化/纯内存密集计算）"),
        )
        for _action, _weight, _fallback in _obf_rules:
            _hits = [
                e for e in events
                if e.get("type") == "obfuscation" and e.get("action") == _action
            ]
            if _hits:
                _w = _weight
                if _action == "native_compute_storm":
                    # 若运行期间把自身镜像大量页面原地重写（≥50 页 / ≥200KB），
                    # 属于真实在做的解包/解密/压缩计算（大量良性软件也会如此），
                    # 只用弱权重 0.45；几乎不改写镜像的纯计算空转/虚拟化循环保持
                    # 0.75 强信号。老调用方不提供 rewrite_pages 时保留原权重。
                    _rp = _hits[0].get("rewrite_pages")
                    if _rp is not None and int(_rp or 0) >= 50:
                        _w = 0.45
                if _action == "native_budget_spin" and gui_toolkit_import:
                    # 自包含 GUI 运行库（Delphi/BCB 等）在入口初始化时完整重建
                    # GDI/通用控件/对话框导入表，低 API 量的长初始化可能先触及
                    # 指令/时间预算；既然已解析出完整 GUI 工具链导出，这属于
                    # 正常界面库启动而非壳/反模拟空转，不计刷屏预算信号。
                    continue
                if is_dll and _action in ("il_silent_compute", "il_timeout_storm"):
                    # .NET 类库/覆盖率/诊断组件会在加载时做大量 IL 初始化与代码覆盖
                    # 探针布点，正常库也常耗尽预算；但这些正常库的基础方法调用
                    # （fast_calls）占比很高，而托管混淆/虚拟化载荷几乎全是自定义
                    # IL 解释/密集循环（fast_calls 占比极低）。仅在低基础调用占比时
                    # 对 DLL 保持原权重。
                    _strong_dll = False
                    if _action == "il_timeout_storm":
                        _api_total = int(_hits[0].get("api_calls") or 0)
                        _fast_calls = int(_hits[0].get("fast_calls") or 0)
                        if _api_total >= 20000 and _fast_calls * 20 <= _api_total:
                            _strong_dll = True
                    if not _strong_dll:
                        _w *= 0.45
                score += _w
                evidence.append(str(_hits[0].get("detail") or _fallback))
        reflective_loads = [
            e for e in events
            if e.get("type") == "module" and e.get("api") == "Assembly.Load"
            and "反射加载" in str(e.get("detail") or "")
        ]
        if reflective_loads:
            refl_size = max(int(e.get("size") or 0) for e in reflective_loads)
            score += 0.5
            evidence.append(f"反射加载托管载荷（Assembly.Load 内存程序集 {refl_size}B）")
            sleep_ms = max(
                (int(e.get("ms") or 0) for e in events if e.get("type") == "sleep"),
                default=0,
            )
            if sleep_ms >= 10000:
                score += 0.2
                evidence.append(f"反射加载后长时休眠 {sleep_ms}ms（规避沙箱分析）")
    if events is None:
        # 仅计数、无事件明细的旧调用路径（兼容既有调用方/单元测试）。
        if resolve and (alloc or exec_protect):
            score += 0.5
            evidence.append(f"GetProcAddress×{resolve} + 可执行内存分配/改保护（动态解包特征）")
        elif resolve >= 8:
            score += 0.16
            evidence.append(f"GetProcAddress×{resolve}（大量动态 API 解析）")
        elif resolve:
            score += 0.09
            evidence.append(f"GetProcAddress×{resolve}（动态 API 解析）")
        if libs:
            score += 0.08
            evidence.append(f"运行时 LoadLibrary×{libs}")
        if exec_protect:
            score += 0.1
            evidence.append(f"VirtualProtect 改为可执行保护×{exec_protect}")
        if alloc and not resolve:
            score += 0.1
            evidence.append(f"运行期 VirtualAlloc×{alloc}")
        if resolve >= 20:
            score += 0.02
            evidence.append(f"GetProcAddress 次数很高（{resolve}）")
        if (counts.get("SetFileAttributesA") or counts.get("SetFileAttributesW")) and (
            counts.get("CreateFileA") or counts.get("ReadFile")
        ):
            # 仅当实际写入了 HIDDEN/SYSTEM 属性且同时有落盘写入时才按隐藏载荷规避计分；
            # 普通软件备份/恢复配置也会 SetFileAttributes + ReadFile（例如输入法词库）。
            write_events = [e for e in (events or []) if e.get("type") == "file" and e.get("action") == "write"]
            hidden_attrs = [
                e for e in (events or [])
                if e.get("type") == "file" and e.get("action") == "attributes"
                and (int(e.get("attrs") or 0) & 0x6)
            ]
            score += 0.2
            evidence.append("SetFileAttributes + 文件读取（属性改写/备份）")
            if hidden_attrs and write_events:
                score += 0.15
                evidence.append("SetFileAttributes 隐藏/系统属性 + 文件写入（隐藏载荷规避分析）")
        return min(score, 0.8), evidence
    has_mem_action = bool(alloc or exec_protect or exec_alloc)
    if _is_generic_dll_resolver(counts, events, is_dll):
        # 合法 DLL 的大型导入分发器：解析上百个导出并加载多个模块不构成加壳证据。
        return 0.0, []
    _hammer_total, _hammer_evidence = (0, [])
    if not is_dll:
        # DLL 入口点是加载器/CRT 初始化路径，TLS/错误码/堆/锁等运行库辅助 API 会被
        # 大量导入函数共享；对这些调用次数做“刷屏”归因会把正常 DLL 误判成规避。
        # 可执行主程序（EXE）才把高频同参 API 循环作为加壳/反分析证据。
        _hammer_total, _hammer_evidence = _api_hammer_loop(
            counts, api_arg_repeat, events, api_transitions, api_call_sites, api_stack_ctx,
            api_alloc_returns, api_time_advances, api_state_restore, insns=insns,
        )
        if not _hammer_evidence:
            # 同参刷屏未命中时再看「随机参数、多 API、分散调用点、零副作用」的
            # 混淆调用刷屏（壳把无关 API 随机调用几百次来拖垮/误导行为分析）。
            _flood_total, _flood_evidence = _api_random_arg_flood(
                counts, api_arg_repeat, events, api_transitions, api_call_sites,
                api_alloc_returns, api_time_advances, api_state_restore,
            )
            if _flood_evidence:
                _hammer_total, _hammer_evidence = _flood_total, _flood_evidence
    else:
        # DLL 同样不做通用运行时 API 刷屏归因，但「反复 CreateMutex + 立即
        # CloseHandle」数千次、始终不进入任何真实行为，不是 CRT 初始化或导入
        # 分发器（全量 30k 良性 0 命中），而是反分析/探测型循环，保留该强语义。
        _dll_mutex = int(counts.get("CreateMutexA", 0) or 0) + int(counts.get("CreateMutexW", 0) or 0)
        _dll_close = int(counts.get("CloseHandle", 0) or 0)
        if _dll_mutex >= 800 and _dll_close >= 800:
            _hammer_total = _dll_mutex + _dll_close
            _hammer_evidence = [
                f"互斥体创建/关闭高频循环：CreateMutex×{_dll_mutex} + CloseHandle×{_dll_close}（规避型 API 刷屏）"
            ]
    _total_api = sum(int(v or 0) for v in counts.values())
    if not is_dll and _total_api >= 5000 and events:
        _top_name, _top_count = (counts.most_common(1)[0] if counts else ("", 0))
        _ev_types = {str(e.get("type") or "") for e in events}
        if (
            _top_count >= 6000
            and _top_count * 100 >= _total_api * 99
            and bool(_ev_types & {"sleep", "wait"})
            and _ev_types <= {"sleep", "wait", "thread"}
        ):
            # 整个 API 预算几乎全部耗在同一个休眠/等待类 API 上，且期间没有任何
            # 文件/注册表/网络/进程等可观察行为，只有等待事件：属于规避型等待
            # 死循环（例如反复 Sleep 拖过沙箱分析窗口），不是正常程序的事件循环
            # （正常等待循环会伴随消息/其他 API，占比远低于 99%）。
            score += 0.55
            evidence.append(
                f"单一等待类 API 占满调用预算：{_top_name}×{_top_count}（占比 99%+，无其他可观察行为）"
            )
    if _hammer_evidence:
        score += 0.55
        evidence.extend(_hammer_evidence)
    memory_resolved = sorted(set(core_resolved) & PACKING_MEMORY_RESOLVE_APIS)
    # 解析集合里没有任何内存类核心 API 时（只有 LoadLibrary/GetModuleHandle 这类
    # 模块装载导出），「+ 内存操作」这一半必须是实质性的内存动作（可执行申请/
    # 改保护/大块申请/多次申请），只调用过一次普通 VirtualAlloc 的常规运行库
    # 初始化不构成动态解包组合。
    _strong_mem_action = bool(
        exec_alloc or exec_protect or large_rw_alloc or alloc >= 2
    )
    _long_sleep_ms = sum(
        int(e.get("ms") or 0)
        for e in (events or [])
        if e.get("type") == "sleep"
    )
    if (
        resolve
        and core_resolved
        and has_mem_action
        and not gui_toolkit_import
        and not desktop_toolkit_import
        and (
            memory_resolved
            or (len(core_resolved) >= 2 and resolve >= 8 and _strong_mem_action)
        )
    ):
        score += 0.5
        evidence.append(
            "动态解包特征: GetProcAddress×%d 解析核心内存/模块 API（%s）+ 内存操作"
            % (resolve, ", ".join(core_resolved[:3]))
        )
    elif resolve and exec_alloc and (exec_dynamic or _long_sleep_ms >= 10000):
        # 解析了 API 并申请了可执行内存：控制流真实进入动态代码区（已执行
        # 生成代码），或随后伴随长时间休眠规避（>=10s，典型沙箱逃逸等待）；
        # 仅申请一块从未执行的 RWX 页且无后续规避动作（运行库/保护组件预留
        # 缓冲）不构成解包组合，退回下方弱解析权重。
        # 维持 0.35 而不是 0.40，避免把大量合法 CRT/OLEAUT 动态解析 + 4KB RWX
        # 页的安装器/组件（unins000/360LogCenter/byas/iSeeImage）从 0.45 顶到
        # 阈值以上。（全量验证：对 resolve>=50 提到 0.42 会让 24 个 Inno
        # 卸载器/Delphi 应用越过阈值，故保持原权重。）
        score += 0.35
        evidence.append(f"GetProcAddress×{resolve} + 可执行内存分配")
    elif resolve and exec_protect:
        # 只把已有页面改成可执行（VirtualProtect）：现代运行库/保护软件常用来
        # 临时写函数指针或 JIT 补丁；除非解析次数很高，否则明显弱一档。
        score += 0.35 if resolve >= 30 else 0.22
        evidence.append(f"GetProcAddress×{resolve} + 可执行内存改保护")
    elif weak_resolve >= 8:
        score += 0.16
        evidence.append(f"GetProcAddress×{weak_resolve}（大量动态 API 解析）")
    elif weak_resolve:
        score += 0.06
        evidence.append(f"GetProcAddress×{weak_resolve}（动态 API 解析）")
    if weak_libs:
        score += 0.04 if weak_resolve < 8 else 0.08
        evidence.append(f"运行时 LoadLibrary×{weak_libs}")
    if (
        "CLRCreateInstance" in resolved or "CorBindToRuntimeEx" in resolved
    ) and "CorExitProcess" not in resolved:
        # 原生 PE 在运行期解析并启动 CLR 宿主入口，但从未解析 CLR 正常退出
        # 例程 CorExitProcess（完整托管宿主启动/退出路径会解析它）：常见于把
        # 托管载荷/程序集嵌入资源的原生宿主/加载器在激活 CLR 时失败或异常
        # 终止（正常 .NET Framework 程序由 PE 导入表静态进入 _CorExeMain）。
        score += 0.30
        evidence.append(
            "运行时动态解析并启动 .NET CLR 宿主入口（原生宿主承载内嵌托管程序集）"
        )
    if weak_libs >= 120:
        # 极大量运行时模块装载循环（>120 次 LoadLibrary）：正常程序（全量 30k
        # 良性的最高值 99 次）不会在单次启动中重复加载上百次模块；壳/反射加载器
        # 用循环逐项装载 DLL 来混淆导入表，构成独立强行为证据。
        score += 0.5
        evidence.append(f"运行时超大量动态模块装载循环：LoadLibrary×{weak_libs}")
    if alloc >= 2 and weak_libs >= 3 and weak_resolve == 0:
        # 多次运行期内存申请与多次模块加载交替出现且完全不动态解析 API（不涉及
        # API 名称）：典型逐模块分配/装载的解包器。若存在动态解析，正常安装器/
        # 运行库同样会大量 VirtualAlloc + LoadLibrary，不能计入。
        score += 0.4
        evidence.append(
            f"多次运行时模块加载×{weak_libs} + VirtualAlloc×{alloc}（动态装载/解包组合）"
        )
    if libs >= 64 and weak_resolve >= 64 and has_mem_action:
        # 大规模 LoadLibrary/GetProcAddress 循环并配合可执行内存操作，才构成
        # 壳/反射加载器重建导入表的完整证据；仅大量解析但不改内存的导入分发器
        # 只保留弱解析权重，避免把正常大型组件判成壳。
        score += 0.4
        evidence.append(f"运行时大规模 API 解析循环：LoadLibrary×{libs} + GetProcAddress×{resolve}")
    elif (
        weak_resolve >= 250 and libs >= 10 and not gui_toolkit_import
        and (core_resolved or not exec_alloc)
    ):
        # 超大规模动态解析循环且涉及核心内存 API 或进入解析后仍未调用内存操作：
        # 仍可作强证据；单纯解析大量界面/运行库导出不升级。
        # 解析集合里完全没有核心内存/模块 API、只是把成百上千个界面/安装/网络
        # 类导出全量解析一遍并顺手申请过可执行内存（如 Delphi VCL + SetupAPI/
        # Winsock 的常规导入重建）时，已由上方「GetProcAddress + 可执行内存分配」
        # 计过弱组合，不再叠加此类大规模解析加强分。
        score += 0.25
        evidence.append(
            f"运行时超大规模 API 解析循环：LoadLibrary×{libs} + GetProcAddress×{resolve}"
        )
    if exec_protect:
        score += 0.1 if (exec_alloc or resolve >= 30) else 0.05
        evidence.append(f"VirtualProtect 改为可执行保护×{exec_protect}")
        if exec_protect and not exec_alloc and resolve >= 10 and memory_resolved:
            # 解析大量 API 后把已有页面翻成可执行（不新申请可执行内存），且解析
            # 集合确实包含内存/模块类核心 API：动态代码改写的证据链才完整。
            # 仅解析 Shell/业务导出同时调用静态导入的 VirtualProtect，常见于
            # 正常运行库/浏览器组件做一次性热补丁，不按壳的组合证据重复计分。
            score += 0.25
            evidence.append(
                f"大量动态 API 解析×{resolve} + VirtualProtect 改为可执行保护（动态代码改写组合）"
            )
    if large_inplace_exec_protect and not exec_alloc:
        # 不新申请内存，直接把 ≥512KB 的已有大块页面翻成可执行保护：典型自修改/
        # 内存解密后原地执行链（JIT/运行库通常只翻小页或先申请 RWX 缓冲）。
        # 与单个 0.05 弱改保护并集后 >0.5；≥512KB 阈值避开常见运行库小页热补丁。
        score += 0.5
        evidence.append("大块已有内存改可执行保护（≥512KB，自修改/解密载荷）")
    if nt_exec_protect:
        # 直接调用 NtProtectVirtualMemory 把内存改为可执行保护：绕过 kernel32
        # 的底层系统调用常见于壳/反射加载器/人工解析导入的载荷。全量 18k 良性
        # 复评 0 命中（良性只用过 VirtualProtect），黑样本命中 14 条（7 已检出，
        # 7 条仅此证据漏报）。单独计 0.45 与原有 0.05 合成可越过行为阈值。
        score += 0.45
        evidence.append(f"NtProtectVirtualMemory 改为可执行保护×{nt_exec_protect}（直接系统调用）")
    if exec_alloc and not resolve:
        # 申请可执行内存且完全不动态解析 API：常见于壳/蠕虫在入口后申请
        # RWX 缓冲区再长时间解密（低分恶意样本的主要漏报模式）。但若程序在
        # 申请后只执行了极短指令就异常/退出（<1000 条指令），单独不足以定
        # 恶意（正常 DLL 的崩溃转储/内存测试也可能只申请一页 RWX 再 VirtualLock），
        # 降为弱信号 0.35：仍可与执行/反调试等行为并集越线。
        if insns is not None and insns < 1000:
            score += 0.35
            evidence.append(f"短暂直接申请可执行内存×{exec_alloc}（执行指令不足1000，弱信号）")
        elif is_dll:
            # DLL 在初始化期申请/改写小型可执行缓冲（≤64KB，常见于系统编解码器、
            # 打印组件或运行时代码缓存）并短暂进入执行，缺少大型载荷内存或动态
            # API 解析配合时不足以构成解包证据；只有申请大块可执行区（≥128KB）
            # 仍按强信号处理（反射加载器/大型 shellcode 载荷）。
            if large_exec_alloc and exec_dynamic:
                score += 0.5
                evidence.append(f"直接申请大块可执行内存×{exec_alloc}（VirtualAlloc 可执行保护，且无 GetProcAddress）")
            elif large_exec_alloc:
                # 大块可执行区已申请但取指钩子从未观察到控制流进入该区域（例如
                # 打印/图形驱动组件在长初始化期准备代码缓存却未在本入口运行）：
                # 缺少执行确认时只记弱信号，不能单独越线；有真实进入动态代码区
                # 的大块分配仍按 0.5 强信号计。
                score += 0.2
                evidence.append(f"DLL 申请大块可执行内存×{exec_alloc} 但未观察到执行进入（弱信号）")
            else:
                score += 0.2
                evidence.append(f"DLL 申请小型可执行内存×{exec_alloc}（运行时代码缓存，弱信号）")
        else:
            score += 0.5
            evidence.append(f"直接申请可执行内存×{exec_alloc}（VirtualAlloc 可执行保护，且无 GetProcAddress）")
    elif alloc and not resolve:
        score += 0.1
        evidence.append(f"运行期 VirtualAlloc×{alloc}")
    if alloc and exec_protect and not resolve:
        # 先申请普通内存、再用 VirtualProtect 翻成可执行：典型壳/反射加载/Shellcode
        # 解密执行链（JIT 通常直接申请 RX/RWX，不会翻已有页）。
        # 要求申请区 >=128KB：64KB 小页 + 反复 RWX/RW 切换常见于 MSVC 静态运行库
        # 初始化/CFG 登记（良性样本出现 5 例），不能作为强解包信号。
        if large_rw_alloc:
            score += 0.4
            evidence.append("运行期 VirtualAlloc + VirtualProtect 改为可执行保护（疑似解密载荷执行）")
        else:
            score += 0.1
            evidence.append("小页 VirtualAlloc + VirtualProtect 改为可执行保护（弱信号）")
    if weak_resolve >= 20:
        score += 0.02
        evidence.append(f"GetProcAddress 次数很高（{weak_resolve}）")
    if "FlushInstructionCache" in resolved:
        score += 0.45
        evidence.append("动态解析 FlushInstructionCache（自修改/运行时打补丁）")
    if (counts.get("SetFileAttributesA") or counts.get("SetFileAttributesW")) and (
        counts.get("CreateFileA") or counts.get("ReadFile")
    ):
        _attr_ev = [
            e for e in events
            if e.get("type") == "file" and e.get("action") == "attributes"
        ]
        hidden_attrs = [e for e in _attr_ev if int(e.get("attrs") or 0) & 0x6]
        # 只把非 FILE_ATTRIBUTE_NORMAL(0x80) 的属性改写计入规避信号；普通
        # 安装器/临时文件清理常把 NORMAL 写回文件，不能与时序/解析组合计分。
        # attrs=0 等异常值（API 失败/伪路径）仍保留原行为，避免漏掉真实改写。
        unusual_attrs = [e for e in _attr_ev if int(e.get("attrs") or 0) != 0x80]
        if unusual_attrs or hidden_attrs or not _attr_ev:
            score += 0.2
            evidence.append("SetFileAttributes + 文件读取（属性改写/备份）")
            if weak_resolve or resolve:
                # 动态 API 解析与隐藏属性改写/文件读取同时出现：壳/加载器运行时
                # 隐藏落盘文件并改写属性的组合。
                score += 0.25
                evidence.append("动态 API 解析 + SetFileAttributes/文件读取（隐藏属性动态规避组合）")
            elif weak_libs >= 8:
                # 运行时大量模块装载（LoadLibrary×8+）与隐藏属性改写/文件读取同时
                # 出现：壳/加载器逐模块装载的同时改写落盘文件属性。全量 30k 良性
                # 中「SetFileAttributes + 文件读取」证据 0 命中。
                score += 0.30
                evidence.append(
                    f"运行时 LoadLibrary×{weak_libs} + SetFileAttributes/文件读取（隐藏属性动态规避组合）"
                )
            if alloc and not resolve:
                # 运行期申请内存同时改写隐藏属性并读取：隐藏落盘 + 运行期内存装载。
                score += 0.25
                evidence.append("运行期 VirtualAlloc + SetFileAttributes/文件读取（属性隐藏与内存装载组合）")
            write_events = [e for e in events if e.get("type") == "file" and e.get("action") == "write"]
            if hidden_attrs and write_events:
                score += 0.15
                evidence.append("SetFileAttributes 隐藏/系统属性 + 文件写入（隐藏载荷规避分析）")
    if (
        counts.get("WriteFile", 0) >= 500
        and counts.get("SetWaitableTimer", 0) >= 50
        and alloc >= 20
        and resolve >= 5
    ):
        # 高频定时器设置/等待 + 大量 VirtualAlloc + 动态 API 解析，同时用
        # GetStdHandle/WriteFile 狂写 stdout（数百至数千次）：运行库初始化后进入
        # 定时器/输出忙循环的典型规避型载荷；正常控制台工具走 WriteConsoleW，
        # 全量 18k 良性语料该组合 0 命中。
        score += 0.30
        evidence.append(
            "定时器忙循环×%d + 运行期内存分配×%d + 动态 API 解析×%d 伴随大量 WriteFile×%d"
            % (
                counts.get("SetWaitableTimer", 0), alloc, resolve,
                counts.get("WriteFile", 0),
            )
        )
    if runtime_kind == "vb6" and (
        (weak_libs >= 1 and weak_resolve >= 8 and (
            counts.get("VirtualProtect", 0) + counts.get("VirtualProtectEx", 0) >= 1
            or alloc >= 1
        ))
        or weak_resolve >= 20
    ):
        # 正常 VB6 程序通过 Declare 静态导入系统函数；运行期 LoadLibrary + 批量
        # GetProcAddress 并改写/申请内存，或持续解析 20+ 个 API，是 VB6 壳/保护器
        # （常见于被二次打包的木马）的强行为特征。18k 良性语料没有 VB6 样本
        # 走到这条路径；黑样本中命中多条（含仅靠该组合漏报的样本）。
        score = max(score, 0.56)
        evidence.append(
            f"VB6 运行期动态解析 LoadLibrary×{libs}/GetProcAddress×{resolve} + "
            f"VirtualProtect×{counts.get('VirtualProtect', 0) + counts.get('VirtualProtectEx', 0)}/"
            f"VirtualAlloc×{alloc} 改写或申请内存"
        )
    return min(score, 0.8), evidence


def _score_execution(
    counts: Counter,
    text: str,
    events: list[dict[str, Any]] | None = None,
    *,
    is_dll: bool = False,
    name: str = "",
    cleaned_temp_dirs: set[str] | None = None,
) -> tuple[float, list[str]]:
    evidence: list[str] = []
    score = 0.0
    _temp_extract = bool(cleaned_temp_dirs)
    execs = (
        counts.get("CreateProcessA", 0)
        + counts.get("CreateProcessW", 0)
        + counts.get("ShellExecuteA", 0)
        + counts.get("ShellExecuteW", 0)
        + counts.get("ShellExecuteExA", 0)
        + counts.get("ShellExecuteExW", 0)
        + counts.get("WinExec", 0)
    )
    # 用 ShellExecute("explorer <url>") 打开网页/帮助链接是常见正常行为；
    # 只从执行计数里剔除这种显式浏览器打开，不剔除直接 ShellExecute URL 或
    # CreateProcess 命令行（后者可能是脚本/下载器行为）。
    url_execs = 0
    self_execs = 0
    launcher_execs = 0
    document_execs = 0
    # ShellExecute 打开文档/图片/音视频等非可执行数据文件时走文件关联（阅读器/
    # 播放器等），并不代表样本自身创建/执行了进程；只有可执行文件、脚本、无扩展
    # 名程序或未知目标才进入进程执行计数。
    shell_document_exts = frozenset({
        "pdf", "chm", "hlp", "doc", "docx", "rtf", "xls", "xlsx",
        "ppt", "pptx", "jpg", "jpeg", "png", "gif", "bmp", "ico",
        "mp3", "wav", "wma", "mp4", "avi", "mkv", "zip", "rar", "7z",
    })
    own_name = (name or "").strip().lower()
    exec_apis = ("CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "WinExec")
    all_resolved_names = _runtime_resolution_view(counts, events or [])[2]
    called_exec_names = {a for a in EXEC_RESOLVE_APIS if int(counts.get(a, 0) or 0) > 0}
    dyn_called_exec = sorted((all_resolved_names & EXEC_RESOLVE_APIS) & called_exec_names)
    cmd_del_hits: set[str] = set()
    cmd_temp_hits: set[str] = set()
    ie_http_hits: set[str] = set()
    dir_exec_hits: set[str] = set()
    root_exec_hits: set[str] = set()
    odd_unicode_hits: set[str] = set()
    proxy_lolbin_hits: set[str] = set()
    script_target_hits: set[str] = set()
    malformed_exe_hits: set[str] = set()
    if events:
        for event in events:
            if event.get("type") not in ("string", "process"):
                continue
            api = str(event.get("api") or "")
            if api == "Interaction.Shell":
                pass
            elif api not in exec_apis and api != "Process.Start":
                continue
            if event.get("type") == "string":
                if event.get("action") not in ("winexec", "shell_execute", "create_process"):
                    continue
            elif event.get("action") not in ("create", "exec", "winexec"):
                continue
            blob = " ".join(
                str(event.get(k) or "") for k in ("app", "file", "cmdline", "detail")
            ).strip()
            lower = blob.lower()
            # 代理宿主参数（rundll32/regsvr32/mshta 的目标）需要按字段独立匹配：
            # 若把 file="rundll32" 与 detail="rundll32 \"C:\\...\"" 先拼在一起，
            # 第一个裸文件名会被当作宿主名并消耗掉后一个真实宿主及其参数，
            # 导致 detail 中的目标永远匹配不到。
            for proxy_field in ("app", "file", "cmdline", "detail"):
                proxy_val = str(event.get(proxy_field) or "").lower()
                if not proxy_val:
                    continue
                for mb_proxy in re.finditer(
                    r"(?:rundll32(?:\.exe)?|regsvr32(?:\.exe)?|mshta(?:\.exe)?)\s+[\"']?([^\"'\s,]+)",
                    proxy_val,
                ):
                    ptarget = mb_proxy.group(1).replace("/", "\\")
                    if "\\dreamav\\" in ptarget or ".pqt-" in ptarget:
                        proxy_lolbin_hits.add(ptarget.rsplit("\\", 1)[-1][:60])
                        break
            target = ""
            for key in ("file", "app"):
                val = str(event.get(key) or "").strip().strip('"')
                if val:
                    target = val
                    break
            if not target:
                raw = str(event.get("cmdline") or event.get("detail") or "").strip().strip('"')
                target = raw.split('"', 1)[0] if '"' in raw and raw.count('"') >= 2 else (raw.split()[0] if raw else "")
            t_norm = target.strip().strip('"').replace("/", "\\").lower()
            if t_norm.endswith(".exe\\"):
                # 目标以 .exe 结尾却仍带尾随路径分隔符（如 ".exe\\"）：占位/拼接
                # 异常，正常程序不会用这种路径启动进程。注意不要把
                # "<dir>\\.exe" 这类隐藏文件名也算进来（.NET Process.Start
                # 拼接出的合法目录+文件名形式可能触发误判）。
                malformed_exe_hits.add(t_norm[-60:])
            base = target.replace("/", "\\").rsplit("\\", 1)[-1].lower()
            if (
                base
                and not re.match(r"^[a-z][a-z0-9+.-]*://", lower)
                and re.search(
                    r"\.(bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|scr|pif)(?=$|[\s\"',;>])",
                    base,
                )
            ):
                script_target_hits.add(base[:60])
            # 高精度异常执行目标特征（全量 18k 良性均为 0 命中）：
            # 1) cmd /c 携带 del（自删除/延迟清理）；2) IE 打开 http 链接（推广/跳转执行）；
            # 3) 目标为 Temp 目录本身（缺可执行文件名）；4) 目标含私有区/替换符或极短乱码。
            if re.search(r"cmd(?:\.exe)?\s*/[ck]", lower) and re.search(r"\bdel\s", lower):
                cmd_del_hits.add(base or "cmd.exe")
            if (
                re.search(r"cmd(?:\.exe)?\s*/[ck]", lower)
                and any(tok in lower for tok in (
                    "\\temp\\", "\\tmp\\", "\\users\\public\\", "\\programdata\\",
                    "\\appdata\\", "%temp%", "%public%", "%appdata%",
                ))
            ):
                # cmd.exe /c 直接执行临时/公共/用户可写目录中的路径或命令：
                # 正常程序一般直接 CreateProcess 目标，很少借命令行解释器执行
                # 可写目录载荷（a7f3 等 VB6/P-Code 释放器常见行为）。
                cmd_temp_hits.add(base[:60] or "cmd.exe")
            if "iexplore" in lower and ("http://" in lower or "https://" in lower):
                ie_http_hits.add("iexplore.exe")
            clean_target = target.strip().strip('"').replace("/", "\\").strip()
            if clean_target and " " not in clean_target and clean_target.rstrip("\\").lower().endswith(("\\temp", "\\tmp")):
                dir_exec_hits.add(clean_target)
            if (
                clean_target
                and " " not in clean_target
                and clean_target.startswith("\\")
                and not clean_target.startswith("\\\\")
                and clean_target.lower().endswith(".exe")
            ):
                root_exec_hits.add(clean_target[:80])
            if base and (
                any(0xE000 <= ord(ch) <= 0xF8FF or ord(ch) == 0xFFFD for ch in base)
                or (len(base) <= 2 and any(ord(ch) > 127 for ch in base))
            ):
                odd_unicode_hits.add(base[:32])
            if api in ("ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW"):
                # 交给系统外壳打开 https/自定义协议链接（官网、客户端协议回调）
                # 属于链接跳转，不是直接创建/执行本地进程；但明文 http://
                # 直接启动仍保留为弱执行/联网证据（下载器/广告程序常见手法）。
                if lower.startswith("explorer ") and ("http://" in lower or "https://" in lower):
                    url_execs += 1
                    continue
                if re.match(r"^[a-z][a-z0-9+.-]*://", lower) and not lower.startswith("http://"):
                    url_execs += 1
                elif (
                    not re.match(r"^[a-z][a-z0-9+.-]*://", lower)
                    and not re.search(r"\.(exe|com|scr|bat|cmd|pif|msi|dll|vbs|js|ps1|hta)(?:\s|\"|$)", base)
                    and base and "." in base
                    and base.rsplit(".", 1)[-1] in shell_document_exts
                ):
                    document_execs += 1
                    continue
                continue
            # 程序从仿真工作目录重新拉起自身（许可证守护、更新器、单实例重启）不是
            # 可疑执行：只匹配与当前样本同名的 C:\dreamav\<name> 命令行，其他释放
            # 后执行（如 Temp\~nsu.tmp\Au_.exe）与改名副本仍正常计分。
            if event.get("type") == "process" and event.get("action") == "create" and own_name:
                cmd = lower[1:] if lower.startswith('"') else lower
                expected = f"c:\\dreamav\\{own_name}"
                if cmd.startswith(expected) and (len(cmd) == len(expected) or cmd[len(expected)] in ' " \t'):
                    self_execs += 1
                elif (
                    "\\" not in t_norm
                    and base.endswith(".exe")
                    and base not in ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
                    and own_name in lower
                ):
                    # 安装器/启动器把自身样本路径作为参数交给同目录相对路径的
                    # 安装器（升级/引导链）：不视为可疑进程执行。仍计其他可疑
                    # 命令行与路径证据；仅抵减这一条弱执行计数。
                    launcher_execs += 1
        deducted = url_execs + self_execs + launcher_execs + document_execs
        if deducted:
            execs = max(0, execs - min(execs, deducted))
    if root_exec_hits:
        # 目标是不带目录的磁盘根路径可执行文件（如 \875920.exe）：动态释放/解密
        # 载荷后直接在当前盘根目录拉起，正常安装器/软件几乎不会这样执行。
        # 全量 18k 良性 0 命中；作为单次进程创建的升级证据。
        score += 0.25
        evidence.append(f"直接在磁盘根目录执行可执行文件: {sorted(root_exec_hits)[0]}")
    if execs:
        # 普通启动器/安装器/系统工具会正常 CreateProcess/ShellExecute 一次；0.45 会与
        # 低权重动态 API 解析叠加后越线。单次执行行为本身只是弱信号，保留 0.30，
        # 由命令行可疑工具/隐藏解析执行 API 来升级。
        score += 0.30
        evidence.append(f"进程创建/执行 API×{execs}")
        if dyn_called_exec and score < 0.35:
            # 样本通过 GetProcAddress 动态解析执行 API 并实际调用，比普通导入表调用
            # 更具隐藏性；但大量正常软件（测试工具、启动器）也会动态调用
            # ShellExecuteA/W 打开程序或文档，单次隐藏执行不足以承担 0.45 强权重。
            # 保持 0.35 中档强度（与 0.26 动态解析组合时仍可越线），提权/可疑目标
            # 由下方针对性证据继续升级。
            score = 0.35
            evidence.append("动态解析并调用执行 API: " + ", ".join(dyn_called_exec[:4]))
        timing_probe = bool(
            (counts.get("GetTickCount") or counts.get("GetTickCount64"))
            and any(e.get("type") == "sleep" for e in (events or []))
        )
        if timing_probe and not _temp_extract:
            # 先做 GetTickCount + Sleep 时序反调试，再创建/执行进程：规避沙箱后
            # 启动载荷的组合。全量 18k 良性 0 命中（单有时序反调试不计，单有执行
            # 仍维持 0.30），黑样本中 1 例仅靠此组合漏报。
            score += 0.20
            evidence.append("时序反调试后执行进程（规避分析组合）")
    if script_target_hits:
        # 可直接被外壳解释执行的脚本文件作为启动目标（.bat/.cmd/.vbs/.ps1 等）：
        # 正常程序很少通过 ShellExecute/CreateProcess 直接拉起脚本，常见于
        # 落盘批处理自清理、脚本下载执行或加载器。
        score += 0.30
        evidence.append("直接执行脚本文件: " + ", ".join(sorted(script_target_hits)[:3]))
    if counts.get("RtlDecompressBuffer") and dyn_called_exec and not _temp_extract:
        # 运行期调用 ntdll 解压例程处理内存数据后，再通过 GetProcAddress 动态解析并
        # 调用执行 API：典型的压缩载荷内存解压后直接拉起。单独的 RtlDecompressBuffer
        # 或单独动态执行都不足以构成强证据，两者组合才升级。
        score += 0.25
        evidence.append(
            "内存解压（RtlDecompressBuffer）+ 动态解析并调用执行 API: "
            + ", ".join(dyn_called_exec[:4])
        )
    if malformed_exe_hits:
        score += 0.25
        evidence.append("执行目标为畸形/不完整可执行路径: " + ", ".join(sorted(malformed_exe_hits)[:2]))
    if cmd_del_hits:
        score += 0.4
        evidence.append("命令行自删除/延迟删除（cmd /c 携带 del）")
    if cmd_temp_hits:
        score += 0.4
        evidence.append("命令行解释器执行临时/公共目录命令（cmd /c 可写目录路径）")
    if ie_http_hits:
        score += 0.35
        evidence.append("通过 IE 打开网页链接（可疑跳转/推广执行）")
    if dir_exec_hits:
        score += 0.25
        evidence.append("进程执行目标为目录路径（缺少可执行文件名）")
    if odd_unicode_hits:
        score += 0.35
        evidence.append("执行目标含异常非 ASCII/私有区字符（路径混淆/畸形）")
    temp_script_hits: set[str] = set()
    privileged_dir_exec_hits: set[str] = set()
    double_ext_hits: set[str] = set()
    for event in events or []:
        if event.get("type") != "process" or event.get("action") not in ("create", "exec"):
            continue
        api = str(event.get("api") or "")
        if api not in ("CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "WinExec", "Process.Start"):
            continue
        target_raw = str(event.get("app") or event.get("file") or event.get("detail") or "").strip().strip('"')
        if not target_raw:
            continue
        t_low = target_raw.replace("/", "\\").lower()
        base = t_low.rsplit("\\", 1)[-1]
        if _is_temp_path(t_low) and base.endswith((".cmd", ".bat", ".vbs", ".js", ".ps1")):
            temp_script_hits.add(base[:40])
        if (
            ("\\programdata\\" in t_low or "\\recovery\\" in t_low)
            and base.endswith((".exe", ".dll", ".scr", ".com", ".cmd", ".bat", ".ps1", ".vbs"))
        ):
            privileged_dir_exec_hits.add(target_raw[:80])
        if re.search(r"\.(exe|dll|scr|com|bat|cmd)\.(exe|scr|com)$", base):
            double_ext_hits.add(base[:40])
    if temp_script_hits:
        score += 0.35
        evidence.append("执行临时目录脚本文件: " + ", ".join(sorted(temp_script_hits)[:3]))
    if privileged_dir_exec_hits:
        score += 0.30
        evidence.append("执行 ProgramData/Recovery 目录可执行文件: " + ", ".join(sorted(privileged_dir_exec_hits)[:2]))
    if double_ext_hits:
        score += 0.30
        evidence.append("执行双扩展名伪装文件: " + ", ".join(sorted(double_ext_hits)[:2]))
    if proxy_lolbin_hits:
        score += 0.35
        evidence.append("经系统代理宿主执行工作目录载荷: " + sorted(proxy_lolbin_hits)[0])
    progdata_copy_hits: set[str] = set()
    for event in events or []:
        if event.get("type") != "file" or event.get("action") not in ("copy", "move", "replace"):
            continue
        dst = str(event.get("dst") or event.get("path") or "").strip().replace("/", "\\").lower()
        base = dst.rsplit("\\", 1)[-1]
        if "\\programdata\\" in dst and base.endswith(".exe") and len(base) <= 40:
            progdata_copy_hits.add(base)
    if progdata_copy_hits:
        score += 0.35
        evidence.append("复制/释放可执行文件到 ProgramData: " + sorted(progdata_copy_hits)[0])
    if events:
        # 自复制到 AppData\Roaming 或 Startup 启动目录后立刻执行该副本：典型的
        # “复制自身到用户可写目录并重启”持久化/驻留手法，普通程序极少这样组合。
        dropped_targets: list[str] = []
        for event in events:
            if event.get("type") != "file" or event.get("action") not in ("write", "copy", "move", "replace"):
                continue
            dst = str(event.get("dst") or event.get("path") or "").strip().lower()
            if dst and ("\\appdata\\roaming\\" in dst or "\\start menu\\programs\\startup\\" in dst):
                dropped_targets.append(dst)
        if dropped_targets:
            for event in events:
                etype = event.get("type")
                if etype == "string" and event.get("action") == "create_process":
                    blob = " ".join(str(event.get(k) or "") for k in ("file", "detail", "cmdline")).lower()
                elif etype == "process" and event.get("action") == "create":
                    blob = " ".join(str(event.get(k) or "") for k in ("app", "cmdline", "detail")).lower()
                else:
                    continue
                if any((dst in blob) or (dst.rsplit("\\", 1)[-1] in blob) for dst in dropped_targets):
                    score += 0.55
                    evidence.append("自复制到用户目录/启动目录后执行: " + dropped_targets[0].rsplit("\\", 1)[-1])
                    break
    resolved_modules = Counter(
        str(e.get("module") or "").lower()
        for e in (events or [])
        if e.get("type") == "resolve" and e.get("api_name")
    )
    # 动态解析后已经实际调用过的执行 API 不再按「隐藏执行意图」重复计分：
    # 隐藏意图只针对解析了但未通过正常导入调用的执行 API；实际调用由下方
    # 执行次数与命令上下文证据评估。
    resolved_exec = sorted((all_resolved_names & EXEC_RESOLVE_APIS) - called_exec_names)
    # 完整动态重建 Win32 GUI 控件/对话框 API 导入表的程序（典型为 Delphi/BCB 等
    # 自包含 GUI 运行库）会把 CreateProcessA/W 一并解析用于启动外部程序；当同时
    # 解析大量 gdi32 + comctl32 + comdlg32/UpdateResource 时，这属于常规 GUI
    # 运行库导入重建，不按「隐藏执行意图」计分（避免正常 GUI 工具误报）。
    gui_toolkit_import = (
        resolved_modules.get("gdi32.dll", 0) >= 20
        and resolved_modules.get("comctl32.dll", 0) >= 5
        and (
            resolved_modules.get("comdlg32.dll", 0) >= 1
            or "UpdateResourceA" in all_resolved_names
        )
    )
    _desktop_other_resolve = sum(
        resolved_modules.get(_m, 0)
        for _m in (
            "gdi32.dll", "comctl32.dll", "comdlg32.dll", "shell32.dll",
            "oleaut32.dll", "winmm.dll", "version.dll",
        )
    )
    desktop_toolkit_import = (
        resolved_modules.get("user32.dll", 0) >= 10
        and resolved_modules.get("advapi32.dll", 0) >= 12
        and resolved_modules.get("gdi32.dll", 0) >= 2
        and _desktop_other_resolve >= 8
    )
    strong_resolved_exec = [a for a in resolved_exec if a not in ("CreateProcessA", "CreateProcessW")]
    _service_install_events = [
        e for e in (events or [])
        if (
            e.get("type") == "service" and e.get("action") in ("create", "start")
        ) or (
            e.get("type") == "registry"
            and e.get("action") in ("create", "set")
            and "\\services\\" in str(e.get("key") or "").lower()
        )
    ]
    if (
        resolved_exec
        and (not is_dll or _service_install_events)
        and not _is_generic_dll_resolver(counts, events or [], is_dll)
        and not (gui_toolkit_import and not strong_resolved_exec and not _service_install_events)
        and not (desktop_toolkit_import and not _service_install_events)
    ):
        # 解析了执行 API 却没走导入表：即使还没来得及调用，也说明样本在隐藏执行意图
        # （如资源释放器 FindResource/LoadResource + GetProcAddress("ShellExecuteA")）。
        # 全量 18,155 良性中仅 1 例（已知的测试程序）出现该行为，单独 .45 足以
        # 与弱动态解析/加壳特征叠加越线，同时不会新增良性误报。
        score += 0.45
        evidence.append("运行时动态解析执行 API: " + ", ".join(resolved_exec[:4]))
    suspicious = [token for token in ("cmd /c", "powershell", "wscript", "bitsadmin", "certutil", "schtasks", "reg add", "sc create") if token in text]
    if suspicious:
        score += 0.3
        evidence.append("命令行含可疑工具: " + ", ".join(suspicious[:4]))
    # 通过 cmd/powershell/wscript 等解释器执行系统侦察/网络探测命令（systeminfo、
    # whoami、ipconfig、ping 等）：正常程序很少把这类只读侦察工具藏在 shell 命令链里。
    shell_recon: list[str] = []
    for event in events or []:
        if event.get("type") not in ("string", "process"):
            continue
        if event.get("action") not in ("create_process", "create"):
            continue
        api = str(event.get("api") or "")
        if api not in ("CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "WinExec"):
            continue
        blob = " ".join(
            str(event.get(k) or "") for k in ("detail", "cmdline", "file", "app")
        ).lower()
        if not any(sh in blob for sh in ("cmd.exe", "cmd /c", "cmd /k", "powershell", "wscript", "cscript")):
            continue
        hit = [tok for tok in ("systeminfo", "whoami", "ipconfig", "ping ", "net user", "tasklist", "reg query", "sc query") if tok in blob]
        if hit:
            shell_recon.append(hit[0])
    if shell_recon and not suspicious:
        score += 0.3
        evidence.append("shell 命令执行系统信息/网络侦察: " + ", ".join(sorted(set(shell_recon))[:4]))
    if events:
        # 写入脚本（.bat/.cmd/.vbs/.js/.ps1）后立刻执行同一路径：典型的
        # 白加黑/自删除/无文件落地脚本释放，普通安装器极少这样组合。
        script_paths: list[str] = []
        for event in events:
            if event.get("type") == "file" and event.get("action") == "write":
                p = str(event.get("path") or "").strip().lower()
                if p and p.endswith((".bat", ".cmd", ".vbs", ".js", ".ps1")):
                    script_paths.append(p)
        script_exec_hit = False
        if script_paths:
            for event in events:
                if event.get("type") not in ("string", "process"):
                    continue
                api = str(event.get("api") or "")
                if api not in ("CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "WinExec"):
                    continue
                blob = " ".join(
                    str(event.get(k) or "") for k in ("detail", "cmdline", "file", "app")
                ).lower()
                if any(p in blob or p.rsplit("\\", 1)[-1] in blob for p in script_paths):
                    score += 0.45
                    evidence.append("写入并执行脚本文件: " + script_paths[0].rsplit("\\", 1)[-1])
                    script_exec_hit = True
                    break
        if not script_exec_hit:
            # 写入任意载荷文件（exe/dll/无扩展名/乱码名）后执行同名文件：典型释放器
            # 落地链（含 0 字节占位或乱码路径）。精确按 basename 匹配，全量 18k 良性
            # 命中 0 例（OneFile 安装器的 nsd*.tmp 写入与 ~nsu.tmp\Au_.exe 执行不同名）。
            written_payloads: dict[str, str] = {}
            for event in events:
                if event.get("type") != "file" or event.get("action") not in ("write", "copy", "move", "replace"):
                    continue
                p = str(event.get("path") or event.get("dst") or "").strip().lower()
                if _is_installer_temp_artifact(p):
                    continue
                if cleaned_temp_dirs and any(
                    p.startswith(d + "\\") for d in cleaned_temp_dirs
                ):
                    continue
                base = p.replace("/", "\\").rsplit("\\", 1)[-1]
                if _is_temp_path(p) and (
                    base.startswith(("uninst", "un_")) or base == "un.exe"
                    or re.search(r"\\7z[0-9a-f]{6,}\\", p)
                ):
                    continue
                if len(base) >= 4 and not base.endswith((
                    ".bat", ".cmd", ".vbs", ".js", ".ps1", ".tmp", ".log", ".txt", ".rpt",
                    ".dat", ".json", ".xml", ".ini", ".cfg", ".db", ".dmp", ".png", ".jpg",
                    ".bmp", ".ico", ".manifest",
                )):
                    written_payloads.setdefault(base, p)
            if written_payloads:
                for event in events:
                    if event.get("type") not in ("string", "process"):
                        continue
                    api = str(event.get("api") or "")
                    if api not in ("CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "WinExec", "Process.Start"):
                        continue
                    if event.get("type") == "string" and event.get("action") not in ("create_process", "shell_execute", "winexec"):
                        continue
                    if event.get("type") == "process" and event.get("action") not in ("create", "exec", "winexec"):
                        continue
                    blob = " ".join(
                        str(event.get(k) or "") for k in ("detail", "cmdline", "file", "app")
                    ).lower()
                    tokens = [t.strip('",;()') for t in re.split(r"\s+", blob) if t]
                    hit_name = ""
                    for tok in tokens:
                        tb = tok.replace("/", "\\").rsplit("\\", 1)[-1]
                        if tb in written_payloads:
                            hit_name = tb
                            break
                    if not hit_name:
                        for name in written_payloads:
                            if name in blob and (len(name) >= 8 or any(ord(c) > 127 for c in name)):
                                hit_name = name
                                break
                    if hit_name:
                        score += 0.45
                        evidence.append("写入文件后执行: " + hit_name[:64])
                        break
        # 在 Windows 系统目录执行可执行文件：直接用宿主系统目录判断该路径是否
        # 是真实存在的系统二进制（不是静态名称名单）。不存在的随机名/释放文件名
        # 被执行，说明样本把载荷投放到系统目录并拉起。
        sysroot = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        odd_sys_exec: list[str] = []
        odd_sys_exec_created = False
        for event in events:
            if event.get("type") not in ("string", "process"):
                continue
            api = str(event.get("api") or "")
            if api not in ("CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "WinExec"):
                continue
            _is_create_api = api in ("CreateProcessA", "CreateProcessW", "WinExec")
            blob = " ".join(
                str(event.get(k) or "") for k in ("detail", "cmdline", "file", "app")
            ).lower()
            for match in re.finditer(
                r"[a-z]:\\windows\\(system32|syswow64)\\([^\"\\\s,;]+)", blob
            ):
                subdir = "System32" if match.group(1) == "system32" else "SysWOW64"
                token = match.group(2).rstrip(".")
                base = token.rsplit("\\", 1)[-1]
                if not base or base.endswith((".dll", ".sys", ".cpl", ".ocx", ".drv", ".mui", ".msc", ".tmp", ".log", ".txt")):
                    continue
                candidate = os.path.join(sysroot, subdir, base)
                if os.path.isfile(candidate):
                    continue
                if not base.lower().endswith(".exe") and os.path.isfile(candidate + ".exe"):
                    continue
                if match.group(0) not in odd_sys_exec:
                    odd_sys_exec.append(match.group(0))
                if _is_create_api:
                    odd_sys_exec_created = True
        if odd_sys_exec:
            # 宿主系统目录没有该文件时：名字缺少 .exe 扩展名的系统目录路径明显
            # 不是正常系统组件（保持原强权重）；带 .exe 且由 CreateProcess/WinExec
            # 直接拉起完整系统路径也属于投放系统目录载荷，保持强权重；仅通过 shell
            # 启动器以短名+参数调用（可能是不同 Windows 版本裁剪/可选组件，如
            # shmgrate.exe）按弱信号计。
            _odd_bases = [
                x.replace("/", "\\").rsplit("\\", 1)[-1].lower() for x in odd_sys_exec
            ]
            if odd_sys_exec_created or any(not _b.endswith(".exe") for _b in _odd_bases):
                score += 0.35
            else:
                score += 0.12
            evidence.append("在系统目录执行非常规可执行文件: " + odd_sys_exec[0])
    if events:
        _empty_proc_create = False
        _selfdir_renamed_exec = ""
        for event in events:
            if event.get("type") != "process" or event.get("action") != "create":
                continue
            if str(event.get("api") or "") not in ("CreateProcessA", "CreateProcessW"):
                continue
            _raw = str(event.get("cmdline") or event.get("detail") or event.get("app") or "").strip()
            _target = _raw.strip('"').replace("/", "\\").strip().lower()
            if not _target:
                _empty_proc_create = True
                continue
            if _target.startswith("c:\\dreamav\\") and own_name:
                _exp = f"c:\\dreamav\\{own_name}"
                _rel = _target[len("c:\\dreamav\\"):]
                # 仅接受直接位于工作目录根下的单个可执行文件名（无子目录/参数/
                # 空格/引号）：良性应用常通过 C:\dreamav\libs\node.exe main.js 或
                # crashrpt.exe 带参数方式拉起工作目录子目录/报告器，不能按改名
                # 自复制重启计；改名样本是根目录下孤立随机名 exe 且无参数。
                if (
                    _rel
                    and "\\" not in _rel
                    and " " not in _rel
                    and '"' not in _rel
                    and _rel.endswith(".exe")
                    and not (
                        _target == _exp or _target.startswith(_exp + " ")
                        or _target.startswith(_exp + "\t")
                    )
                ):
                    _selfdir_renamed_exec = _rel[:100]
        if _empty_proc_create and counts.get("ResumeThread"):
            # CreateProcess 未给出可执行目标（空命令行/空路径）却又恢复新进程线程：
            # 正常启动器会给出真实目标；空目标+ResumeThread 属于畸形/隐藏创建组合。
            score += 0.25
            evidence.append("CreateProcess 目标为空且随后 ResumeThread 恢复线程")
        if _selfdir_renamed_exec and (
            counts.get("CreateMutexA") or counts.get("CreateMutexW")
        ) and (
            counts.get("GetModuleFileNameA") or counts.get("GetModuleFileNameW")
        ):
            # 读取自身模块路径、创建互斥体后拉起工作目录中改名可执行文件：典型
            # 自复制/改名重启规避分析的行为链（普通程序重启自身通常使用原名路径）。
            score += 0.30
            evidence.append(
                "获取自身路径/创建互斥体后拉起工作目录改名程序: "
                + _selfdir_renamed_exec.rsplit("\\", 1)[-1]
            )
    return min(score, 0.7), evidence


_CRYPTO_ADDR_RE = re.compile(
    r"(?:bc1[a-z0-9]{20,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40}|T[A-Za-z1-9]{30,40})"
)


def _score_clipboard(counts: Counter, events: list[dict[str, Any]] | None) -> tuple[float, list[str]]:
    """剪贴板劫持：写入加密货币钱包地址（常见为轮询剪贴板后替换收款地址）。"""
    evidence: list[str] = []
    writes = [
        e for e in (events or [])
        if e.get("type") == "clipboard" and e.get("action") == "set"
        and str(e.get("text") or e.get("detail") or "").strip()
    ]
    crypto_hits = []
    for event in writes:
        text = str(event.get("text") or event.get("detail") or "")
        m = _CRYPTO_ADDR_RE.search(text)
        if m and m.group(0) not in crypto_hits:
            crypto_hits.append(m.group(0))
    if crypto_hits:
        score = 0.85
        evidence.append("剪贴板被写入加密货币钱包地址: " + ", ".join(crypto_hits[:2]))
        if counts.get("GetClipboardSequenceNumber", 0) >= 2 or counts.get("OpenClipboard", 0) >= 1:
            score = 0.92
            evidence.append(
                f"剪贴板轮询/读取×{counts.get('GetClipboardSequenceNumber', 0) + counts.get('OpenClipboard', 0)}"
            )
        if len(writes) >= 2:
            evidence.append(f"重复写剪贴板×{len(writes)}")
        return min(score, 0.95), evidence
    if writes:
        return 0.15, [f"写入剪贴板文本（{len(writes)} 次）"]
    return 0.0, []


def _score_input_capture(counts: Counter, events: list[dict[str, Any]] | None) -> tuple[float, list[str]]:
    """键盘记录 / 合成键鼠输入：纯行为证据，不依赖字符串。"""
    evidence: list[str] = []
    score = 0.0
    events = events or []
    # WH_KEYBOARD=2 / WH_MOUSE=7 / WH_KEYBOARD_LL=13 / WH_MOUSE_LL=14
    kb_hooks = [
        e for e in events
        if e.get("type") == "hook" and e.get("action") == "set"
        and int(e.get("id_hook") or 0) in (2,7,13,14)
        and int(e.get("thread_id") or 0) == 0  # 全局键鼠钩子；线程内局部钩子（过滤回车/Tab）很常见
    ]
    if kb_hooks:
        ids = sorted({int(e.get("id_hook") or 0) for e in kb_hooks})
        has_kb = any(i in (2, 13) for i in ids)
        has_mouse = any(i in (7, 14) for i in ids)
        if has_kb and has_mouse:
            score = max(score, 0.50)
            evidence.append(
                "同时安装全局键盘与鼠标钩子（idHook=" + ",".join(str(x) for x in ids) + "）"
            )
        else:
            # 单一键盘/鼠标全局钩子常见于快捷键/键盘重映射/辅助功能工具；
            # 单独仅作弱信号，同时安装键盘+鼠标钩子才升级为较强证据。
            score = max(score, 0.15)
            evidence.append("安装全局键鼠钩子（idHook=" + ",".join(str(x) for x in ids) + "）")
    poll = int(counts.get("GetAsyncKeyState", 0) or 0)
    if poll >= 50:
        write_ctx = (
            counts.get("fputs", 0) + counts.get("fwrite", 0) + counts.get("WriteFile", 0)
            + counts.get("fopen", 0) + counts.get("send", 0) + counts.get("InternetWriteFile", 0)
        ) > 0 or any(e.get("type") in ("file", "network", "download") for e in events)
        if write_ctx:
            score = max(score, 0.78)
            evidence.append(f"高频异步键盘轮询×{poll} 并写入文件/网络（键盘记录）")
        elif poll >= 300:
            score = max(score, 0.55)
            evidence.append(f"高频异步键盘轮询×{poll}（键盘记录）")
    synth = (
        int(counts.get("keybd_event", 0) or 0)
        + int(counts.get("mouse_event", 0) or 0)
        + int(counts.get("SendInput", 0) or 0)
    )
    if synth >= 20:
        score = max(score, 0.55)
        evidence.append(f"合成键鼠输入事件×{synth}")
    return score, evidence


def _combine(categories: dict[str, float]) -> float:
    """多类行为的概率并集：1 - Π(1 - c)，单类强信号不会被稀释。"""
    remaining = 1.0
    for value in categories.values():
        if value > 0:
            remaining *= 1.0 - min(max(value, 0.0), 1.0)
    return 1.0 - remaining


# ---------------------------------------------------------------- 时间线 / 行为链

TIMELINE_LIMIT = 60


def _timeline_item(seq: int, event: dict[str, Any]) -> dict[str, Any] | None:
    """把一条模拟事件映射成时间线条目；琐碎事件返回 None。"""
    kind = str(event.get("type") or "")
    api = str(event.get("api") or "")
    action = str(event.get("action") or "")
    detail = str(event.get("detail") or "").strip()
    keep = False
    if kind == "file":
        keep = action in ("write", "delete", "move", "copy")
    elif kind == "registry":
        keep = action in ("create", "set", "delete")
    elif kind == "service":
        keep = action in ("create", "start")
    elif kind == "process":
        keep = action in ("create", "exec", "winexec", "exit", "terminate", "terminate_process")
    elif kind in ("download", "injection", "crypto", "antidebug"):
        keep = True
    elif kind == "network":
        keep = action in ("connect", "open_url", "http_request", "dns", "address")
    elif kind == "memory":
        keep = bool(int(event.get("prot") or 0) & 0xF0)  # 可执行保护
    elif kind == "thread":
        keep = api == "CreateThread"
    elif kind == "string":
        # ShellExecute / WinExec 走 _record_strings 记录（action 标明执行语义）
        keep = action in ("winexec", "shell_execute", "create_process")
    elif kind in ("crt_assert", "clipboard"):
        keep = True
    if not keep:
        return None
    if kind == "file" and action == "write":
        size = event.get("size")
        marker = "，MZ/PE" if (event.get("starts_mz") or event.get("starts_pe")) else ""
        detail = f"写入 {event.get('path') or 'handle'}（{size}B{marker}）"
    return {
        "seq": seq,
        "type": kind,
        "api": api,
        "action": action or kind,
        "detail": (detail or api)[:240],
    }


def build_timeline(events: list[dict[str, Any]], limit: int = TIMELINE_LIMIT) -> list[dict[str, Any]]:
    """按发生顺序抽取关键行为事件（确定性、不做推断）。"""
    items: list[dict[str, Any]] = []
    for seq, event in enumerate(events):
        item = _timeline_item(seq, event)
        if item is not None:
            items.append(item)
            if len(items) >= limit:
                break
    return items


def _first_index(events: list[dict[str, Any]], predicate) -> int | None:
    for index, event in enumerate(events):
        if predicate(event):
            return index
    return None


def _is_exec_event(event: dict[str, Any]) -> bool:
    """CreateProcess / ShellExecute / WinExec 的执行事件（两种记录形式）。"""
    if event.get("type") == "process" and event.get("action") in ("create", "exec"):
        return True
    if event.get("type") == "string" and event.get("action") in ("winexec", "shell_execute", "create_process"):
        return True
    return False


def detect_chains(events: list[dict[str, Any]], counts: Counter) -> list[dict[str, Any]]:
    """从有序事件里识别多步行为链（杀链）：每一步都有真实事件/计数支撑。"""
    chains: list[dict[str, Any]] = []

    def add(chain_id: str, label: str, steps: list[str]) -> None:
        chains.append({"id": chain_id, "label": label, "steps": steps})

    is_exec = _is_exec_event
    _cleaned_temp_dirs = _cleaned_temp_extract_dirs(events)
    is_download = lambda e: e.get("type") == "download" or (
        e.get("type") == "network" and e.get("action") in ("open_url", "http_request") and e.get("url")
    )
    def is_pe_write(e: dict[str, Any]) -> bool:
        if not (
            e.get("type") == "file" and e.get("action") == "write" and (
                e.get("starts_pe") or e.get("starts_mz")
            )
        ):
            return False
        p = str(e.get("path") or "").replace("/", "\\").strip().lower()
        return not any(p.startswith(d + "\\") for d in _cleaned_temp_dirs)
    is_persist = lambda e: (
        e.get("type") == "registry" and e.get("action") == "set" and _contains_any(_registry_text(e), PERSIST_KEYS)
    ) or (e.get("type") == "service" and e.get("action") in ("create", "start"))
    is_antidebug = lambda e: e.get("type") == "antidebug"

    injection_apis = {str(e.get("api")) for e in events if e.get("type") == "injection"}
    if (
        "VirtualAllocEx" in injection_apis
        and "WriteProcessMemory" in injection_apis
        and ({"CreateRemoteThread", "QueueUserAPC", "SetThreadContext"} & injection_apis)
    ):
        steps = [
            api for api in ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "QueueUserAPC", "SetThreadContext")
            if api in injection_apis
        ]
        add("process_injection", "进程注入：分配 → 写入 → 执行", steps)

    def is_suspicious_exec(e: dict[str, Any]) -> bool:
        blob = " ".join(
            str(e.get(k) or "") for k in ("app", "file", "cmdline", "detail", "path")
        ).lower().replace("/", "\\")
        if not blob.strip():
            return False
        if any(tok in blob for tok in (
            "powershell", "pwsh", "mshta", "wscript", "cscript", "rundll32", "regsvr32",
            "certutil", "bitsadmin", "schtasks", "wmic ", "vssadmin", "bcdedit",
            "http://", "https://", "\\temp\\", "\\tmp\\", "%temp%", "\\appdata\\",
            "\\users\\public\\", "\\programdata\\", "\\recovery\\",
        )):
            return True
        if re.search(r"cmd(?:\.exe)?\s*/[ck]\b", blob):
            return bool(re.search(r"\b(del|copy|move|start|powershell|http|reg\s+add|sc\s+create|taskkill|attrib)\b", blob))
        return False

    download_index = _first_index(events, is_download)
    exec_index = _first_index(events, is_exec)
    pe_write_index = _first_index(events, is_pe_write)
    if download_index is not None and exec_index is not None and download_index < exec_index:
        strong_exec_index = None
        for i in range(download_index + 1, len(events)):
            e = events[i]
            if not is_exec(e):
                continue
            pe_between = any(is_pe_write(events[j]) for j in range(download_index + 1, i))
            if pe_between or is_suspicious_exec(e):
                strong_exec_index = i
                break
        if strong_exec_index is not None:
            steps = ["下载"]
            if any(is_pe_write(events[j]) for j in range(download_index + 1, strong_exec_index)):
                steps.append("写文件")
            steps.append("创建进程/执行")
            add("download_execute", "下载 → 执行", steps)
    if pe_write_index is not None and exec_index is not None and pe_write_index < exec_index:
        add("dropper_execute", "释放 PE/载荷 → 执行", ["WriteFile(PE/MZ)", "CreateProcess/ShellExecute/WinExec"])

    persist_index = _first_index(events, is_persist)
    if persist_index is not None and exec_index is not None and persist_index < exec_index:
        add("persistence_exec", "持久化 → 执行", ["注册表自启动/服务", "创建进程/执行"])

    writes = _dedupe_file_events([
        e for e in events
        if e.get("type") == "file" and e.get("action") == "write"
        and not _is_installer_temp_artifact(e.get("path") or e.get("detail") or "")
    ])
    deletes = _dedupe_file_events([
        e for e in events
        if e.get("type") == "file" and e.get("action") in ("delete", "move")
        and not _is_installer_temp_artifact(e.get("path") or e.get("detail") or "")
    ])
    encrypt_calls = counts.get("CryptEncrypt", 0) + counts.get("BCryptEncrypt", 0)
    if len(writes) >= 10 and (encrypt_calls or deletes):
        steps = [f"文件写入×{len(writes)}"]
        if encrypt_calls:
            steps.append(f"加密 API×{encrypt_calls}")
        if deletes:
            steps.append(f"删除/移动×{len(deletes)}")
        add("mass_file_impact", "批量写文件/加密 → 删除或移动", steps)

    antidebug_index = _first_index(events, is_antidebug)
    payload_candidates = [i for i in (pe_write_index, download_index, persist_index, exec_index) if i is not None]
    if antidebug_index is not None and payload_candidates and antidebug_index < min(payload_candidates):
        add("anti_analysis_then_payload", "反分析/反调试 → 后续载荷行为", ["反调试探测", "载荷行为"])

    return chains[:6]


def _rva_to_offset(
    data: bytes, rva: int, sections: list[tuple[int, int, int, int]], size_of_headers: int
) -> int | None:
    """轻量 RVA→文件偏移换算（只读节表，不依赖 pefile）。"""
    for va, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if va <= rva < va + span:
            delta = rva - va
            # 与 pefile 保持一致：PointerToRawData 先按 0x200 节对齐向下取整；
            # 少数畸形/加壳 PE（如部分 VB6 样本）原始指针带有未对齐偏移。
            raw_ptr_adj = raw_ptr & ~0x1FF
            if delta >= raw_size or raw_ptr_adj < 0:
                return None
            off = raw_ptr_adj + delta
            return off if 0 <= off < len(data) else None
    if rva < size_of_headers and rva < len(data):
        return rva
    return None


def _read_cstr_at(data: bytes, off: int, limit: int = 256) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end < 0:
        end = min(len(data), off + limit)
    return data[off:end].decode("latin1", "replace")


def detect_unsupported_runtime(data: bytes) -> tuple[str, str] | None:
    """识别云镜不支持的运行时（VB6 / MFC / .NET），返回 (kind, 说明) 或 None。

    直接按 PE 头/导入表字节解析，不构造 pefile 对象：全量语料里每样本省下
    数十毫秒的导入目录解析开销（原实现占检测耗时的大部分）。
    """
    try:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            return None
        num_sections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
        opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
        opt = e_lfanew + 24
        if opt + 2 > len(data):
            return None
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic == 0x10B:
            dirs_off = opt + 96
            n_dirs = struct.unpack_from("<I", data, opt + 92)[0] if opt + 96 <= len(data) else 0
            thunk_size = 4
        elif magic == 0x20B:
            dirs_off = opt + 112
            n_dirs = struct.unpack_from("<I", data, opt + 108)[0] if opt + 112 <= len(data) else 0
            thunk_size = 8
        else:
            return None
        opt_end = min(len(data), opt + opt_size)
        if dirs_off + 8 > opt_end:
            return None
        # COM 描述符（数据目录 14）非零即 .NET/CLR 程序（CLR header）。
        if n_dirs > 14 and dirs_off + 15 * 8 <= opt_end:
            com_rva = struct.unpack_from("<I", data, dirs_off + 14 * 8)[0]
            if com_rva:
                return ("dotnet", ".NET/CLR 程序")
        if n_dirs <= 1 or dirs_off + 16 > opt_end:
            return None
        import_rva, _import_size = struct.unpack_from("<II", data, dirs_off + 8)
        if not import_rva:
            return None
        size_of_headers = struct.unpack_from("<I", data, opt + 60)[0] if opt + 64 <= len(data) else 0
        sec_off = opt + opt_size
        sections: list[tuple[int, int, int, int]] = []
        for index in range(min(int(num_sections), 128)):
            base = sec_off + index * 40
            if base + 40 > len(data):
                break
            vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, base + 8)
            sections.append((va, vsize, raw_ptr, raw_size))
        if not sections:
            return None
        desc_off = _rva_to_offset(data, import_rva, sections, size_of_headers)
        if desc_off is None:
            return None
        for _ in range(512):
            if desc_off + 20 > len(data):
                break
            oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", data, desc_off)
            if not (oft or name_rva or ft):
                break
            dll = ""
            if name_rva:
                name_off = _rva_to_offset(data, name_rva, sections, size_of_headers)
                if name_off is not None:
                    dll = _read_cstr_at(data, name_off).lower()
                    if dll.startswith("msvbvm"):
                        return ("vb6", f"VB6 程序（{dll.upper()} 运行时）")
                    if dll.startswith("mfc"):
                        return ("mfc", f"MFC 程序（{dll.upper()} 运行时）")
            thunk_rva = oft or ft
            # _CorExeMain/_CorDllMain 只会从 CLR 垫片 DLL（mscoree.dll 等）导入；
            # 对普通 native DLL 的数百个导入描述符逐个扫 4096 个 thunk 纯属浪费
            #（大 DLL 每样本可达数毫秒、数百万次字符串解析）。只对 CLR 相关描述符
            # 或名称缺失的畸形表保留逐 thunk 检查。
            scan_thunks = (not dll) or ("mscoree" in dll) or ("clr" in dll)
            if scan_thunks and thunk_rva:
                thunk_off = _rva_to_offset(data, thunk_rva, sections, size_of_headers)
                if thunk_off is not None:
                    ordinal_flag = 1 << (thunk_size * 8 - 1)
                    for _ in range(4096):
                        if thunk_off + thunk_size > len(data):
                            break
                        value = int.from_bytes(data[thunk_off : thunk_off + thunk_size], "little")
                        if value == 0:
                            break
                        if not (value & ordinal_flag):
                            hint_off = _rva_to_offset(
                                data, value & (ordinal_flag - 1), sections, size_of_headers
                            )
                            if hint_off is not None and hint_off + 2 < len(data):
                                iname = _read_cstr_at(data, hint_off + 2)
                                if iname in ("_CorExeMain", "_CorDllMain"):
                                    return ("dotnet", ".NET/CLR 程序")
                        thunk_off += thunk_size
            desc_off += 20
    except Exception:
        return None
    return None


# VB6 运行时（MSVBVM60.DLL）的标志性导出：加壳/延迟解析的 VB6 样本静态导入表里
# 看不到 msvbvm，但运行时一定会去 GetProcAddress 这些名字。
_VB6_RUNTIME_EXPORTS = frozenset({
    "proccallengine", "__vbaexcepthandler", "dllfunctioncall", "__vbathreadcheck",
    "__vbastrcmp", "__vbastrcat", "__vbavarcat", "__vbavarmove", "__vbahresultcheckobj",
    "__vbastr", "__vbafreestr", "__vbacopyr8", "__vbacopyi2", "__vbafreeobj",
    "ebcreatecontext", "thunrtmain", "ebmode", "ebgetmodulehandle",
})


def detect_runtime_from_events(events: list[dict[str, Any]]) -> tuple[str, str] | None:
    """模拟期间露出的运行时证据：动态加载 VB6/MFC 运行时 DLL 或解析其标志性导出。"""
    for event in events or []:
        kind = event.get("type")
        if kind not in ("module", "resolve"):
            continue
        names = []
        for key in ("module", "detail", "api_name"):
            value = event.get(key)
            if value:
                names.append(str(value).strip().lower())
        for nm in names:
            if not nm:
                continue
            base = nm.rsplit("\\", 1)[-1]
            if base.startswith("msvbvm") or nm.startswith("msvbvm"):
                return ("vb6", "VB6 程序（运行时加载 MSVBVMXX.DLL）")
            if base.startswith("mfc") and base.endswith(".dll"):
                return ("mfc", f"MFC 程序（运行时加载 {base.upper()}）")
            if kind == "resolve" and nm in _VB6_RUNTIME_EXPORTS:
                # 只有结合模块名是 vbvm 才算数的情况前面已覆盖；导出名本身足够特异
                if nm in ("proccallengine", "__vbaexcepthandler", "dllfunctioncall", "ebcreatecontext"):
                    return ("vb6", f"VB6 程序（解析 VB6 运行时导出 {nm}）")
    return None


CHAIN_BOOSTS: dict[str, tuple[str, float]] = {
    "process_injection": ("injection", 0.9),
    "download_execute": ("dropper", 0.85),
    "dropper_execute": ("dropper", 0.9),
    "persistence_exec": ("persistence", 0.8),
    "mass_file_impact": ("crypto_ransom", 0.75),
}


def analyze(
    data: bytes,
    hint: str | None = None,
    budget: Budget | dict[str, Any] | None = None,
    *,
    name: str = "sample.exe",
) -> ReceptorResult:
    """对一段 PE 做指令级模拟并给出行为评分。

    `hint` 只作为上下文记录（例如上游壳识别结果），不改变阈值；门控由调用方
    决定。模拟失败返回 score=0、emulated=False，并在 notes 里写清原因。
    """
    result = ReceptorResult()
    # 纯指令级行为模拟：不做任何静态评分/静态快路径，所有判定只来自模拟期行为事件。
    runtime = detect_unsupported_runtime(data)
    is_dll = _pe_is_dll(data)
    if budget is None:
        effective_budget = DEFAULT_BUDGET
    elif isinstance(budget, dict):
        # 调用方只覆盖个别字段（例如仅传 max_seconds）时，其余预算沿用云镜默认值；
        # 旧实现走 Budget.from_value(dict) 会退回 Budget 类的 400 次 API 上限，
        # 比 DEFAULT_BUDGET 的 1500 更紧，导致进程枚举/API 混淆类样本在真正行为
        # 发生前被截断（max_api_calls=401），既漏报又误标为证据不足。
        merged = DEFAULT_BUDGET.to_dict()
        for key, value in budget.items():
            if value is not None:
                merged[key] = value
        effective_budget = Budget.from_value(merged)
    else:
        effective_budget = budget
    _dotnet_done = False
    if runtime is not None and runtime[0] == "dotnet":
        # 托管 .NET（CLI）程序集：进入 CIL 指令级解释器（栈机逐条执行 IL，不真执行）。
        dn_seconds = min(1.5, max(0.25, effective_budget.max_seconds * 0.9))
        dn_ops = min(2_000_000, max(120_000, effective_budget.max_insns))
        dn = run_dotnet(data, name=name, max_seconds=dn_seconds, max_ops=dn_ops, deterministic=True)
        if dn is not None and dn.emulated:
            emu = dn
            result.arch = emu.arch
            result.insns = emu.insns
            result.insns_lower_bound = emu.insns_lower_bound
            result.api_calls = emu.api_calls
            result.stopped_reason = emu.stopped_reason
            result.elapsed_ms = round(result.static_ms + emu.elapsed_ms, 2)
            result.events = emu.behavior_events
            result.unmodeled_apis = dict(emu.unmodeled_apis)
            result.emulated = emu.emulated
            result.notes.append("托管 .NET 程序集：CIL 指令级解释器逐条执行 IL（非真机执行）")
            if emu.notes:
                result.notes.extend(emu.notes[:3])
            if hint:
                result.notes.append(f"hint={hint}")
            # 直接进入统一的行为评分流程（跳过原生 x86 Emulator）。
            emulator = None
            _dotnet_done = True
        else:
            # 带有 CLR 线索但 CLI 头/元数据不可解析：可能是清空 CLR 目录、
            # 仅保留 mscoree/_CorExeMain 导入的原生壳/加壳程序，继续尝试
            # 原生 x86 指令级模拟，而不是直接放弃（原行为会让这类样本 0 分）。
            result.notes.append(
                f"{runtime[1]}：CLI 头或元数据不可解析，回退原生 x86 指令级模拟"
            )
            runtime = None
    if not _dotnet_done:
        emulator = Emulator(
            data,
            effective_budget,
            detect_oep=False,
            stop_at_oep=False,
            track_writes=False,
            collect_dumps=False,
            fake_system=True,
            name=name,
            stall_extend_insns=(
                STALL_EXTEND_INSNS
                if effective_budget.max_insns == 2_000_000
                and effective_budget.max_seconds >= 1.0
                else 0
            ),
            deterministic_time=True,
        )
        emu = emulator.run()
    result.arch = emu.arch
    result.insns = emu.insns
    result.insns_lower_bound = emu.insns_lower_bound
    result.api_calls = emu.api_calls
    result.stopped_reason = emu.stopped_reason
    result.elapsed_ms = round(result.static_ms + emu.elapsed_ms, 2)
    result.events = emu.behavior_events
    result.unmodeled_apis = dict(emu.unmodeled_apis)
    result.emulated = emu.emulated
    if runtime is None:
        # 静态导入表看不到运行时（加壳/延迟解析），用模拟期证据兜底
        runtime = detect_runtime_from_events(result.events)
    if hint:
        result.notes.append(f"hint={hint}")
    if not emu.emulated:
        result.notes.append(f"模拟未成功执行指令：{emu.stopped_reason}")
        if runtime is not None and runtime[0] in ("mfc",):
            result.stopped_reason = f"unsupported_runtime:{runtime[0]}"
        return result

    counts: Counter = Counter(emu.api_names)
    result.top_apis = counts.most_common(10)
    text_parts: list[str] = []
    for event in result.events:
        kind = event.get("type")
        if kind in ("string", "process", "download", "network", "registry", "file", "service", "module", "resolve", "clipboard"):
            # ShellExecute 打开网页/自定义协议链接只是交给系统外壳，不是运行时
            # 内嵌 URL 下载特征，不把这类字符串计入联网文本。
            if kind == "string" and event.get("action") == "shell_execute" and str(event.get("api") or "") in ("ShellExecuteA", "ShellExecuteW"):
                target = str(event.get("file") or "").strip().lower()
                if not target.startswith("http://"):
                    continue
            for key in ("detail", "cmdline", "url", "path", "key", "value", "data", "service", "binary", "host", "agent"):
                value = event.get(key)
                if value:
                    text_parts.append(str(value).lower())
    text = " ".join(text_parts)
    cleaned_temp_dirs = _cleaned_temp_extract_dirs(result.events)

    scorers = {
        "injection": lambda: _score_injection(counts, result.events, is_dll=is_dll),
        "persistence": lambda: _score_persistence(counts, result.events, text),
        "download_network": lambda: _score_network(counts, result.events, text),
        "crypto_ransom": lambda: _score_crypto(counts, result.events),
        "anti_analysis": lambda: _score_antianalysis(
            counts, result.events, text, emu.insns, is_dll=is_dll,
            temp_extract_cleanup=bool(cleaned_temp_dirs),
        ),
        "privilege_lateral": lambda: _score_privilege(counts, result.events),
        "dropper": lambda: _score_dropper(result.events, counts, is_dll=is_dll),
        "packing_evasion": lambda: _score_packing_evasion(
            counts, result.events, is_dll=is_dll, insns=result.insns,
            runtime_kind=(runtime[0] if runtime else ""), text=text,
            api_arg_repeat=getattr(emu, "api_arg_repeat", None),
            api_transitions=getattr(emu, "api_transitions", None),
            api_call_sites=getattr(emu, "api_call_sites", None),
            api_stack_ctx=getattr(emu, "api_stack_ctx", None),
            api_alloc_returns=getattr(emu, "api_alloc_returns", None),
            api_time_advances=getattr(emu, "api_time_advances", None),
            api_state_restore=getattr(emu, "api_state_restore", None),
        ),
        "execution": lambda: _score_execution(
            counts, text, result.events, is_dll=is_dll, name=name,
            cleaned_temp_dirs=cleaned_temp_dirs,
        ),
        "clipboard_hijack": lambda: _score_clipboard(counts, result.events),
        "input_capture": lambda: _score_input_capture(counts, result.events),
        "browser_hijack": lambda: _score_browser_hijack(counts, result.events),
    }
    for name_, scorer in scorers.items():
        score, evidence = scorer()
        if score > 0:
            result.categories[name_] = round(min(score, 1.0), 4)
            if evidence:
                result.evidence[name_] = evidence
    result.timeline = build_timeline(result.events)
    result.chains = detect_chains(result.events, counts)
    # HVM 行为沙盒模式识别：把有序事件归一化成行为 token 序列，按声明式行为特征做
    # 有序阶段匹配并给出 HVM 检测名 / 同源骨架相似度。与上面的类别评分相互独立：
    # 类别评分是连续证据分，HVM 是「行为链模式」级别的离散结论（见 hvm_behavior.py）。
    try:
        from .hvm_behavior import analyze as _hvm_analyze

        result.hvm = _hvm_analyze(result.events, name=name)
    except Exception as exc:  # noqa: BLE001 - 行为识别失败不能影响行为模拟结果
        result.hvm = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    # 把 HVM 有序行为链的恶意结论并入连续类别分数：只有规则自身判定为
    # malicious 且 confidence≥0.85 的强结论才参与，同源相似度只作旁证不抬分。
    if result.hvm.get("verdict") == "malicious":
        hvm_conf = float(result.hvm.get("confidence") or 0.0)
        strong = [
            det for det in (result.hvm.get("detections") or [])
            if det.get("severity") == "malicious" and float(det.get("confidence") or 0.0) >= 0.85
        ]
        if strong and hvm_conf >= 0.85:
            prev = result.categories.get("hvm_behavior", 0.0)
            result.categories["hvm_behavior"] = round(min(1.0, max(prev, hvm_conf)), 4)
            bucket = result.evidence.setdefault("hvm_behavior", [])
            for det in strong[:3]:
                note = f"{det.get('detection', 'HVM')}：{det.get('summary', '')}"
                if note not in bucket:
                    bucket.append(note)
    for chain in result.chains:
        boost = CHAIN_BOOSTS.get(chain["id"])
        if boost is None:
            continue
        category, floor = boost
        if result.categories.get(category, 0.0) < floor:
            result.categories[category] = floor
        note = f"行为链：{chain['label']}"
        bucket = result.evidence.setdefault(category, [])
        if note not in bucket:
            bucket.append(note)
    result.categories = {k: round(min(v, 1.0), 4) for k, v in result.categories.items() if v > 0}
    # 网络交互 + 加密初始化同时出现：C2 通信/勒索载荷组合证据。全量 28k 良性中
    # 无同时命中两类行为的样本；单个弱类别（socket API×2 + 算法初始化×1）合成后
    # 应能反映完整行为链。
    if result.categories.get("download_network", 0.0) > 0 and result.categories.get("crypto_ransom", 0.0) > 0:
        if result.categories["crypto_ransom"] < 0.4:
            result.categories["crypto_ransom"] = 0.4
            bucket = result.evidence.setdefault("crypto_ransom", [])
            note = "网络交互与加密初始化组合（C2/勒索载荷行为）"
            if note not in bucket:
                bucket.append(note)
    result.score = round(_combine(result.categories), 4)
    if runtime is None and emu.stopped_reason.startswith("exception:"):
        result.notes.append(
            f"模拟在 {emu.insns} 条指令后崩溃（{emu.stopped_reason}）：行为证据可能不完整"
        )
    elif emu.stopped_reason.startswith("truncated_image:"):
        result.notes.append(
            "样本 PE 镜像被截断（节区/导入数据越过文件末尾）：模拟在残缺镜像上收尾，行为证据可能不完整"
        )
    elif emu.stopped_reason.startswith("fastfail:"):
        code = emu.stopped_reason.split(":", 1)[1]
        result.notes.append(f"样本调用 __fastfail 立即终止进程（code={code}，绕过 SEH）")
    elif emu.stopped_reason.startswith("unsupported_runtime:"):
        kind = emu.stopped_reason.split(":", 1)[1]
        detail = {
            "win9x": "样本使用 Win9x 固定系统 DLL 地址（0xBFFxxxxx）且导入表不可用："
                     "当前 NT 用户态模拟环境没有该固定映射，按平台不兼容收尾（非模拟器崩溃）",
            "legacy_nt": "样本入口校验调用方返回地址附近的系统代码字节（旧版 Windows 加载器布局）："
                         "模拟器不伪造真实系统代码字节，按环境不兼容收尾（非模拟器崩溃）",
        }.get(kind, "样本依赖当前模拟环境不支持的运行环境")
        result.notes.append(detail)
    elif emu.stopped_reason == "max_seconds":
        result.notes.append(f"达到时间预算（{emu.elapsed_ms:.0f}ms），行为证据可能不完整")
    elif emu.stopped_reason == "virtual_wait_budget":
        result.notes.append("程序阻塞在定时等待中，累计等待时间达到时间预算，行为证据可能不完整")
    elif emu.stopped_reason == "max_api_calls":
        result.notes.append("达到 API 调用预算，行为证据可能不完整")
    if runtime is not None:
        kind, detail = runtime
        if kind == "vb6":
            result.notes.append(f"{detail}：已进入 VB6 运行时原生事件过程模拟，行为证据来自过程内指令执行")
        elif kind == "mfc":
            result.notes.append(f"{detail}：MFC 消息循环尚未完整建模，行为证据可能不完整")
        else:
            if result.emulated and result.events is not None and result.insns >= 0 and result.stopped_reason != f"unsupported_runtime:{runtime[0]}":
                result.notes.append(f"{detail}：已由云镜 CIL 指令级解释器逐条执行 IL（非真机执行）")
            else:
                result.notes.append(f"{detail}：云镜 CIL 解释器未能解析该样本，行为证据可能不完整")
    if not result.categories:
        result.notes.append("没有观察到可归类的行为证据（不代表清白，只代表没跑到）")
    return result

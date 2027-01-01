"""进程内存注入启发式检查（只读，不结束进程、不 dump 全内存）。

能做什么
--------
- 用 ``VirtualQueryEx`` 找目标进程的**私有、可执行、已提交**内存区；
- 只读前 64KB，检测区起始处的 ``MZ``/PE 头（反射式 DLL、手工映射 PE 的强线索）；
- 可选 deep 模式对大的 RWX 私有区做熵检查（JIT 会误报，所以只作低置信线索）。

不能做什么
----------
- 不是内存扫描引擎：不识别无 PE 头的纯 shellcode、不还原加密载荷；
- 不能绕过 PPL/受保护进程；没有管理员权限时大量进程会 ``ACCESS_DENIED``；
- 不结束/挂起进程，不修改内存；只返回线索供人工或 R3 处置。
"""

from __future__ import annotations

import ctypes
import math
import os
import re
import time
from dataclasses import dataclass, asdict
from typing import Any, Iterable

try:
    import psutil  # type: ignore[import-untyped]
except Exception:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
_EXEC_PROTECT = {PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
                 PAGE_EXECUTE_WRITECOPY}
_PROTECT_LABEL = {
    PAGE_EXECUTE: "X", PAGE_EXECUTE_READ: "RX",
    PAGE_EXECUTE_READWRITE: "RWX", PAGE_EXECUTE_WRITECOPY: "RWX-COW",
}

# 关键系统进程：R3 只读扫描基本只会拿到 ACCESS_DENIED，它们被注入的真实证据
# 需要内核视角（不存在用户态可信结论）。默认跳过，不把「打不开」当成「没发现」。
SKIP_CRITICAL_PROCESSES: frozenset[str] = frozenset({
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "lsms.exe", "svchost.exe", "fontdrvhost.exe",
    "dwm.exe", "sihost.exe", "taskhostw.exe", "ctfmon.exe", "conhost.exe",
    "securityhealthservice.exe", "msmpeng.exe", "nissrv.exe", "wmiprvse.exe",
})

# JIT/运行时宿主：私有可执行内存是它们的**正常工作方式**（浏览器 JIT、CLR、
# Node/Python/Java、Unity/Godot、游戏平台）。默认跳过可把噪声降一个量级；
# include_system=True 时不做任何跳过，便于人工专查。
SKIP_DYNAMIC_PROCESSES: frozenset[str] = frozenset({
    "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "opera.exe",
    "brave.exe", "java.exe", "javaw.exe", "w3wp.exe", "dotnet.exe",
    "vbcscompiler.exe", "testhost.exe", "node.exe", "deno.exe", "python.exe",
    "pythonw.exe", "pypy.exe", "ruby.exe", "powershell.exe", "pwsh.exe",
    "code.exe", "devenv.exe", "rider64.exe", "idea64.exe", "androidstudio.exe",
    "unity.exe", "unityhub.exe", "godot.exe", "obs64.exe", "steam.exe",
    "steamwebhelper.exe", "discord.exe", "msedgewebview2.exe",
})


class _MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.c_uint32),
        ("__alignment1", ctypes.c_uint32),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.c_uint32),
        ("Protect", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("__alignment2", ctypes.c_uint32),
    ]


@dataclass
class MemoryFinding:
    pid: int
    name: str
    path: str
    address: int
    size: int
    protection: str
    signature: str
    confidence: str
    note: str
    model_score: float | None = None
    model_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return entropy


def analyze_region(data: bytes, size: int, protect: int, mem_type: int,
                   *, deep: bool = False) -> tuple[str, str, str] | None:
    """纯函数：返回 (signature, confidence, note) 或 None。

    默认只把「私有可执行区起始 MZ」作为命中；其余线索都是 low confidence：
    deep 才把大 RWX 高熵作为线索，另外新增 shellcode 标记串与 NOP/INT3 sled
    两类低置信线索（JIT 也可能有 sled，所以不能作为唯一证据）。
    """
    if mem_type != MEM_PRIVATE or protect not in _EXEC_PROTECT or size < 2:
        return None
    head = data[: min(len(data), 65536)]
    if head.startswith(b"MZ") or head[:2] == b"MZ":
        return ("MZ/PE in private executable memory", "high",
                "私有可执行内存区起始为 MZ；可能是反射式 DLL/手工 PE 映射，需人工复核")
    marker = _shellcode_marker(head)
    if marker is not None:
        return ("shellcode marker strings", "low", marker)
    sled = _longest_sled(head)
    if sled >= 512:
        return ("executable sled in private memory", "low",
                f"私有可执行区连续 0x90/0xCC 填充 {sled} 字节；"
                "常见于 shellcode 垫片，JIT/对齐填充也可能如此，仅线索")
    if deep and protect == PAGE_EXECUTE_READWRITE and size >= 256 * 1024 and head:
        entropy = shannon_entropy(head[: min(len(head), 16384)])
        if entropy >= 7.2:
            return ("high-entropy RWX", "low",
                    f"RWX 私有区 {size / 1024:.0f}KB 熵 {entropy:.2f}；JIT 也可能如此，仅线索")
    return None


# 内存区里出现这些 API 名（ASCII）说明它自带「解析/加载/执行」字符串；
# 单独一个不够（白程序也会内嵌），要求 ≥2 个或「cld; call」stager 头 + 1 个。
_SHELLCODE_MARKERS = (
    b"virtualalloc", b"virtualprotect", b"createthread", b"loadlibrarya",
    b"getprocaddress", b"urldownloadtofile", b"winexec", b"cmd.exe",
    b"powershell",
)
_STAGER_PREFIX = b"\xfc\xe8"
_SLED_RE = re.compile(rb"\x90+|\xcc+")


def _shellcode_marker(head: bytes) -> str | None:
    lowered = head.lower()
    hits = [marker.decode("latin-1") for marker in _SHELLCODE_MARKERS if marker in lowered]
    stager = head[:2] == _STAGER_PREFIX
    if len(hits) >= 2 or (stager and hits):
        shown = "、".join(hits[:4]) or "cld;call 头"
        return f"私有可执行区含 shellcode 标记（{shown}）；需结合行为取证，仅线索"
    return None


def _longest_sled(head: bytes) -> int:
    """最长连续 0x90（NOP）或 0xCC（INT3）填充长度。

    用正则让 C 引擎跑（单个内存区上限 64KB，纯 Python 逐字节在几千个进程区上
    会明显拖慢内存扫描）。
    """
    best = 0
    for match in _SLED_RE.finditer(head):
        length = match.end() - match.start()
        if length > best:
            best = length
    return best


def _open_process(pid: int) -> int:
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.CloseHandle.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel32.OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, int(pid))
    return int(handle or 0)


def load_memory_cnn() -> Any:
    """惰性加载生产 CNN；失败返回 None（不阻断静态内存检查）。"""
    try:
        from dreamav.config import load_config
        from dreamav.models.cnn import load_cnn

        cfg = load_config()
        return load_cnn(cfg.cnn_model_path, cfg.cnn_meta_path)
    except Exception:  # noqa: BLE001
        return None


def _read_process_memory(handle: int, address: int, size: int) -> bytes:
    if size <= 0:
        return b""
    buffer = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    ok = ctypes.windll.kernel32.ReadProcessMemory(
        ctypes.c_void_p(handle), ctypes.c_void_p(address), buffer, size,
        ctypes.byref(read),
    )
    if not ok:
        return b""
    return buffer.raw[: int(read.value)]


def scan_process(pid: int, *, deep: bool = False,
                 max_regions: int = 4000,
                 cnn: Any = None) -> list[MemoryFinding]:
    if os.name != "nt":
        return []
    kernel32 = ctypes.windll.kernel32
    handle = _open_process(pid)
    if not handle:
        return []
    try:
        name = ""
        path = ""
        try:
            proc = psutil.Process(pid) if psutil is not None else None
            if proc is not None:
                name = proc.name()
                path = proc.exe()
        except Exception:  # noqa: BLE001
            pass
        findings: list[MemoryFinding] = []
        address = 0
        seen = 0
        while seen < max_regions:
            mbi = _MBI()
            result = kernel32.VirtualQueryEx(
                ctypes.c_void_p(handle), ctypes.c_void_p(address),
                ctypes.byref(mbi), ctypes.sizeof(mbi),
            )
            if not result:
                break
            seen += 1
            base = int(mbi.BaseAddress or 0)
            size = int(mbi.RegionSize or 0)
            if size <= 0:
                break
            if (mbi.State == MEM_COMMIT and mbi.Type == MEM_PRIVATE
                    and mbi.Protect in _EXEC_PROTECT):
                data = _read_process_memory(handle, base, min(size, 131072))
                verdict = analyze_region(data, size, int(mbi.Protect),
                                         int(mbi.Type), deep=deep)
                if verdict is not None:
                    signature, confidence, note = verdict
                    model_score = None
                    model_note = ""
                    if cnn is not None and data:
                        try:
                            model_score = float(cnn.predict_bytes(data))
                            model_note = ("CNN 对内存区首部打分；不是完整文件，"
                                          "仅作辅助证据")
                        except Exception as exc:  # noqa: BLE001
                            model_note = f"CNN 打分失败: {type(exc).__name__}: {exc}"
                    findings.append(MemoryFinding(
                        pid=int(pid), name=str(name), path=str(path),
                        address=base, size=size,
                        protection=_PROTECT_LABEL.get(int(mbi.Protect), hex(int(mbi.Protect))),
                        signature=signature, confidence=confidence, note=note,
                        model_score=model_score, model_note=model_note,
                    ))
            next_address = base + size
            if next_address <= address:
                break
            address = next_address
        return findings
    finally:
        try:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
        except Exception:  # noqa: BLE001
            pass


def _processes(max_processes: int) -> Iterable[Any]:
    if psutil is None:
        return []
    try:
        items = list(psutil.process_iter(["pid", "name"]))
        # 0/负数表示尽量枚举全部；R0 接入后可获得更完整的系统进程视图。
        limit = int(max_processes or 0)
        return items[:limit] if limit > 0 else items
    except Exception:  # noqa: BLE001
        return []


def _target_processes(target_pids: Iterable[int]) -> list[Any]:
    """Build scan rows for explicit PIDs (used by event-driven fast scans)."""
    if psutil is None:
        return []
    try:
        wanted = list(target_pids)
    except TypeError:
        wanted = [target_pids]
    rows: list[Any] = []
    seen: set[int] = set()
    for raw in wanted:
        try:
            pid = int(raw)
        except (TypeError, ValueError):
            continue
        if pid <= 0 or pid in seen:
            continue
        seen.add(pid)
        try:
            process = psutil.Process(pid)
            name = str(process.name() or "")
        except Exception:  # noqa: BLE001
            continue
        if not name:
            continue

        class _Row:
            def __init__(self, row_pid: int, row_name: str) -> None:
                self.info = {"pid": row_pid, "name": row_name}

        rows.append(_Row(pid, name))
    return rows


def scan(*, deep: bool = False, max_processes: int = 0,
         include_system: bool = False, model: bool = True,
         target_pids: Iterable[int] | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    findings: list[MemoryFinding] = []
    scanned = 0
    denied = 0
    skipped_reserved = 0
    cnn = load_memory_cnn() if model else None
    if os.name != "nt":
        return {"ok": False, "error": "仅 Windows 支持内存注入检查",
                "findings": [], "scanned_processes": 0}
    system_root = os.environ.get("SystemRoot", r"C:\Windows").lower()
    if target_pids is not None:
        processes: Iterable[Any] = _target_processes(target_pids)
    else:
        processes = _processes(max_processes)
    for process in processes:
        try:
            pid = int(process.info.get("pid") or 0)
            name = str(process.info.get("name") or "")
            name_l = name.lower()
            if pid <= 0 or pid == os.getpid():
                continue
            if not include_system:
                if name_l in SKIP_CRITICAL_PROCESSES or name_l in SKIP_DYNAMIC_PROCESSES:
                    skipped_reserved += 1
                    continue
                if "system" in name_l:
                    continue
            # 先探测权限，避免把 ACCESS_DENIED 误算成扫描成功。
            handle = _open_process(pid)
            if not handle:
                denied += 1
                continue
            ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))
            scanned += 1
            findings.extend(scan_process(pid, deep=deep, cnn=cnn))
        except Exception:  # noqa: BLE001 - 单个进程失败不影响全量
            continue
    findings.sort(key=lambda item: (item.confidence != "high", -item.size))
    return {
        "ok": True,
        "findings": [item.to_dict() for item in findings[:200]],
        "finding_count": len(findings),
        "scanned_processes": scanned,
        "denied": denied,
        "skipped_reserved": skipped_reserved,
        "deep": bool(deep),
        "model": bool(cnn is not None),
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
        "note": "只读启发式：检测私有可执行内存中的 MZ/PE 头、shellcode 标记串与"
                "NOP/INT3 sled，并可用 CNN 对区首部打分；不是完整内存扫描，"
                "无 PE 头的 shellcode/加密载荷可能漏报，JIT 可能误报；不结束进程。"
                "默认跳过关键系统进程与 JIT 宿主（include_system=True 可全扫）。",
    }

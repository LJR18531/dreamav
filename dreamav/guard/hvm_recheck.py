"""主动防御 · HVM 双视图内存复核（原创）。

设计目的
--------
内核内存扫描在 R0 读取私有可执行区首部并给出签名线索，但 ABI 只把签名位
和置信度带到 R3，R3 看到的只是「单视图线索」。本模块在用户态做第二次
交叉验证，把同一份内存发现与以下独立视图对照：

1. **内存视图**：内核签名/置信度 + 可选的只读采样字节（最多 64 KiB）；
2. **模块视图**：目标进程已加载模块区间，判断地址是否落在合法模块内；
3. **磁盘视图**：进程映像是否存在、是否位于用户可写目录、大小与时间。

输出不是简单二值判断，而是六档复核结论：
``confirmed_hidden_pe`` / ``probable_hidden_pe`` / ``probable_hidden_code``
/ ``module_backed_runtime`` / ``benign_runtime_clue`` / ``inconclusive``。
对确认或高概率的隐藏 PE
保持/提升置信度；对落在已加载模块内或 JIT 宿主的低置信线索降级，减少
误报自动处置；证据不足时保持原判，不凭空降级明确的高置信 MZ/PE。

结果按「进程身份 + 区域地址 + 签名 + 策略快照」写入短期决策租约缓存，
同一轮/相邻扫描不重复读取同一区域。
"""
from __future__ import annotations

import os
import struct
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .decision_lease import DecisionLeaseCache

__all__ = [
    "DualViewHvmRechecker",
    "HvmRecheckPolicy",
    "classify_finding",
    "parse_pe_header",
]

TRY_HIGH_CONFIDENCE = ("mz/pe", "mz", "pe header")
LOW_SIGNATURES = ("shellcode marker", "sled", "high-entropy", "high entropy",
                  "high-diversity", "high diversity", "rwx")
DEFAULT_DYNAMIC_HOSTS = {
    "firefox.exe", "chrome.exe", "msedge.exe", "opera.exe", "brave.exe",
    "node.exe", "python.exe", "pythonw.exe", "java.exe", "javaw.exe",
    "powershell.exe", "pwsh.exe", "dotnet.exe", "wpscloudsvr.exe",
    "code.exe", "code - insiders.exe", "idea64.exe", "pycharm64.exe",
    "wechat.exe", "qq.exe", "dingtalk.exe", "electron.exe", "msmpeng.exe",
}
_USER_WRITABLE_MARKERS = (
    "\\appdata\\", "\\temp\\", "\\tmp\\", "\\downloads\\", "\\public\\",
    "\\programdata\\", "\\$recycle.bin\\", "\\users\\public\\",
)


@dataclass(frozen=True)
class HvmRecheckPolicy:
    enabled: bool = True
    ttl_s: float = 20.0
    max_read_bytes: int = 65536
    allow_user_read: bool = True
    dynamic_hosts: tuple[str, ...] = tuple(sorted(DEFAULT_DYNAMIC_HOSTS))

    @classmethod
    def from_settings(cls, settings: dict[str, Any] | None) -> HvmRecheckPolicy:
        cfg = dict(settings or {})
        enabled = cfg.get("memory_hvm_recheck", cfg.get("hvm_recheck", True))
        if isinstance(enabled, str):
            enabled = enabled.strip().lower() in ("1", "true", "yes", "on", "enabled")
        allow_read = cfg.get("memory_hvm_user_read", True)
        if isinstance(allow_read, str):
            allow_read = allow_read.strip().lower() in ("1", "true", "yes", "on", "enabled")
        return cls(enabled=bool(enabled), allow_user_read=bool(allow_read))


def _to_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, str):
            return int(value.strip(), 0)
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def parse_pe_header(data: bytes) -> dict[str, Any]:
    """纯函数：从内存/磁盘字节解析最小 PE 头，不依赖第三方 PE 库。"""
    info: dict[str, Any] = {"valid_pe": False, "valid_mz": False, "reason": ""}
    if not data:
        info["reason"] = "empty"
        return info
    head = bytes(data[: min(len(data), 65536)])
    if len(head) < 2 or head[:2] != b"MZ":
        info["reason"] = "no_mz"
        return info
    info["valid_mz"] = True
    if len(head) < 0x40:
        info["reason"] = "truncated_dos_header"
        return info
    try:
        e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    except struct.error:
        info["reason"] = "bad_dos_header"
        return info
    info["e_lfanew"] = int(e_lfanew)
    if e_lfanew <= 0 or e_lfanew + 24 > len(head):
        info["reason"] = "pe_header_outside_sample"
        return info
    if head[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        info["reason"] = "no_pe_signature"
        return info
    try:
        machine, sections, timestamp, _, _, opt_size, characteristics = struct.unpack_from(
            "<HHIIIHH", head, e_lfanew + 4)
    except struct.error:
        info["reason"] = "bad_coff_header"
        return info
    info.update({
        "valid_pe": True,
        "machine": int(machine),
        "sections": int(sections),
        "timestamp": int(timestamp),
        "optional_header_size": int(opt_size),
        "characteristics": int(characteristics),
    })
    opt_off = e_lfanew + 24
    if opt_size >= 2 and opt_off + 2 <= len(head):
        magic = struct.unpack_from("<H", head, opt_off)[0]
        info["optional_magic"] = int(magic)
        if magic in (0x10B, 0x20B) and opt_off + 60 <= len(head):
            # SizeOfImage 位于可选头偏移 56（PE32/PE32+ 相同）。
            info["size_of_image"] = int(struct.unpack_from("<I", head, opt_off + 56)[0])
    info["reason"] = "ok"
    return info


def _is_user_writable(path: str) -> bool:
    text = str(path or "").replace("/", "\\").lower()
    if not text:
        return False
    if not (len(text) >= 3 and text[1] == ":"):
        return False
    return any(marker in text for marker in _USER_WRITABLE_MARKERS)


def _normalize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    item = dict(finding or {})
    item["pid"] = _to_int(item.get("pid"), 0)
    item["address"] = _to_int(item.get("address"), 0)
    item["size"] = max(0, _to_int(item.get("size"), 0))
    item["signature"] = str(item.get("signature") or "")
    item["signature_bits"] = str(item.get("signature_bits") or "")
    confidence = str(item.get("confidence") or "").lower()
    if confidence not in ("high", "medium", "low"):
        score = item.get("confidence_score")
        try:
            score = float(score) if score is not None else 0.0
        except (TypeError, ValueError):
            score = 0.0
        confidence = "high" if score >= 0.8 else "medium" if score >= 0.5 else "low"
    item["confidence"] = confidence
    try:
        item["confidence_score"] = float(item.get("confidence_score") or
                                        (0.9 if confidence == "high" else 0.55 if confidence == "medium" else 0.25))
    except (TypeError, ValueError):
        item["confidence_score"] = 0.25
    return item


def classify_finding(
    finding: dict[str, Any],
    *,
    memory_head: bytes = b"",
    modules: list[dict[str, Any]] | None = None,
    process: dict[str, Any] | None = None,
    disk: dict[str, Any] | None = None,
    dynamic_hosts: tuple[str, ...] = tuple(sorted(DEFAULT_DYNAMIC_HOSTS)),
) -> dict[str, Any]:
    """纯函数：合并多视图证据，输出单条内存发现的复核结论。

    不访问系统，不修改输入；便于单测与离线回放。
    """
    item = _normalize_finding(finding)
    address = item["address"]
    size = item["size"]
    signature = item["signature"].lower()
    signature_bits = item["signature_bits"].lower()
    kernel_conf = item["confidence"]
    kernel_score = float(item["confidence_score"])
    proc = dict(process or {})
    pid = item["pid"] or _to_int(proc.get("pid"), 0)
    name = str(proc.get("name") or item.get("name") or "").lower()
    exe = str(proc.get("exe") or item.get("exe") or item.get("path") or "")
    disk_info = dict(disk or {})
    module_rows = list(modules or [])
    reasons: list[str] = []

    # --- 视图 1：内存视图（内核签名 + 可选首部字节）
    head = bytes(memory_head or b"")
    if not head and isinstance(finding.get("head_bytes"), (bytes, bytearray)):
        head = bytes(finding["head_bytes"])
    pe = parse_pe_header(head) if head else {"valid_pe": False, "valid_mz": False, "reason": "no_sample"}
    memory_view = {
        "address": hex(address) if address else "",
        "size": size,
        "protection": item.get("protection"),
        "mem_type": item.get("mem_type"),
        "signature": item["signature"],
        "signature_bits": item["signature_bits"],
        "kernel_confidence": kernel_conf,
        "kernel_score": round(kernel_score, 3),
        "sampled_bytes": len(head),
        "valid_mz": bool(pe.get("valid_mz")),
        "valid_pe": bool(pe.get("valid_pe")),
        "pe_reason": pe.get("reason", ""),
    }
    if pe.get("valid_pe"):
        memory_view["pe"] = {
            "machine": pe.get("machine"), "sections": pe.get("sections"),
            "size_of_image": pe.get("size_of_image"),
            "timestamp": pe.get("timestamp"),
        }

    # --- 视图 2：模块视图
    module_hit: dict[str, Any] | None = None
    if address and module_rows:
        for row in module_rows:
            base = _to_int(row.get("base", row.get("addr", row.get("start"))), 0)
            span = max(0, _to_int(row.get("size"), 0))
            path = str(row.get("path") or row.get("name") or "")
            if base and address >= base and (span <= 0 or address < base + span):
                module_hit = {"path": path, "base": hex(base), "size": span}
                break
    module_view = {
        "module_count": len(module_rows),
        "module_backed": module_hit is not None,
        "module": module_hit,
    }
    if module_hit is not None:
        reasons.append("地址落在已加载模块区间内")

    # --- 视图 3：磁盘/进程映像视图
    if disk_info:
        disk_exists = bool(disk_info.get("exists"))
    elif exe:
        disk_exists = os.path.isfile(exe)
        try:
            st = os.stat(exe) if disk_exists else None
            disk_info = {
                "exists": disk_exists,
                "size": int(st.st_size) if st else 0,
                "mtime": float(st.st_mtime) if st else 0.0,
            }
        except OSError:
            disk_exists = False
            disk_info = {"exists": False}
    else:
        disk_exists = False
        disk_info = {"exists": False, "unknown": True}
    writable = _is_user_writable(exe)
    disk_view = {
        "path": exe,
        "exists": disk_exists,
        "unknown": bool(disk_info.get("unknown")),
        "user_writable": writable,
        "size": _to_int(disk_info.get("size"), 0),
    }
    if exe and not disk_exists:
        reasons.append("进程映像在磁盘上不存在")
    if writable:
        reasons.append("进程映像位于用户可写目录")
    dynamic = name in {str(x).lower() for x in dynamic_hosts}
    if dynamic:
        reasons.append("目标为动态运行宿主")

    # --- 融合判定
    is_pe_signal = pe.get("valid_pe") or pe.get("valid_mz") or \
        any(tag in signature for tag in TRY_HIGH_CONFIDENCE) or \
        any(tag in signature_bits for tag in ("mz", "pe"))
    is_low_signal = any(tag in signature or tag in signature_bits for tag in LOW_SIGNATURES)
    score = kernel_score
    outcome = "inconclusive"
    confidence = kernel_conf

    if is_pe_signal:
        if module_hit is not None:
            outcome = "module_backed_runtime"
            score = min(score, 0.18)
            confidence = "low"
            reasons.append("签名线索可由模块视图解释，按模块内运行代码降级")
        elif pe.get("valid_pe"):
            outcome = "confirmed_hidden_pe"
            score = max(score, 0.96)
            confidence = "high"
            reasons.append("只读采样解析到完整 PE 头且地址不在任何已加载模块内")
        elif pe.get("valid_mz"):
            outcome = "probable_hidden_pe"
            score = max(score, 0.82) if kernel_conf == "high" else max(score, 0.66)
            confidence = "high" if score >= 0.8 else "medium"
            reasons.append("采样以 MZ 开头但不足以解析完整 PE 头")
        else:
            outcome = "probable_hidden_pe"
            score = max(score, kernel_score)
            confidence = kernel_conf
            reasons.append("内核签名指向私有可执行区的 PE/MZ 线索，未取得可交叉验证字节")
        if exe and not disk_exists:
            score = min(1.0, score + 0.02)
            reasons.append("缺少磁盘映像，提升隐藏 PE 可能性")
        if writable:
            score = min(1.0, score + 0.02)
    elif module_hit is not None:
        outcome = "module_backed_runtime"
        score = min(score, 0.15)
        confidence = "low"
    elif is_low_signal:
        if dynamic:
            outcome = "benign_runtime_clue"
            score = min(score, 0.14)
            confidence = "low"
            reasons.append("低置信线索 + 动态运行宿主，按 JIT/运行时噪声降级")
        else:
            outcome = "probable_hidden_code"
            score = max(min(score, 0.72), 0.52)
            confidence = "medium"
            reasons.append("低置信运行时线索，但目标不是已知动态宿主")
    else:
        outcome = "inconclusive"
        reasons.append("证据不足以改变内核原始置信度")
        if kernel_conf == "high":
            confidence = "high"
        elif kernel_conf == "medium":
            confidence = "medium"
        else:
            confidence = "low"

    score = round(max(0.0, min(1.0, float(score))), 3)
    outcome_to_verdict = {
        "confirmed_hidden_pe": "confirmed",
        "probable_hidden_pe": "probable",
        "probable_hidden_code": "probable",
        "module_backed_runtime": "benign",
        "benign_runtime_clue": "benign",
        "inconclusive": "inconclusive",
    }
    return {
        "outcome": outcome,
        "verdict": outcome_to_verdict.get(outcome, "inconclusive"),
        "confidence": confidence,
        "confidence_score": score,
        "kernel_confidence": kernel_conf,
        "kernel_score": round(kernel_score, 3),
        "reasons": reasons or ["无额外复核证据"],
        "memory_view": memory_view,
        "module_view": module_view,
        "disk_view": disk_view,
        "process": {"pid": pid, "name": name, "exe": exe, "dynamic_host": dynamic},
    }


def _default_modules(pid: int, exe: str = "") -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if exe:
        try:
            os.stat(exe)
            rows.append({"base": 0, "size": 0, "path": exe, "main": True})
        except OSError:
            pass
    try:
        import psutil  # type: ignore[import-untyped]
        process = psutil.Process(int(pid))
        for mmap in process.memory_maps(grouped=False):
            path = str(getattr(mmap, "path", "") or "")
            if not path or path.startswith("[") or path.endswith(".dll") is False and path.lower() != exe.lower():
                continue
            addr = str(getattr(mmap, "addr", "") or "")
            base = _to_int(addr.split("-")[0], 0)
            size = max(0, _to_int(getattr(mmap, "size", 0), 0))
            rows.append({"base": base, "size": size, "path": path})
            if len(rows) >= 512:
                break
    except Exception:  # noqa: BLE001 - 模块枚举失败只影响模块视图
        pass
    return rows


def _default_reader(pid: int, address: int, size: int, limit: int = 65536) -> bytes:
    if os.name != "nt" or pid <= 0 or address <= 0 or size <= 0:
        return b""
    want = max(2, min(int(size), int(limit)))
    try:
        from ..scan import memory as memory_mod
        handle = int(memory_mod._open_process(int(pid)) or 0)
        if not handle:
            return b""
        try:
            raw = memory_mod._read_process_memory(handle, int(address), want)
        finally:
            try:
                import ctypes
                ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))
            except Exception:  # noqa: BLE001
                pass
        return bytes(raw or b"")
    except Exception:  # noqa: BLE001 - 只读采样失败不抛出
        return b""


class DualViewHvmRechecker:
    """HVM 双视图复核调度器：模块视图缓存 + 决策租约 + 统计。"""

    def __init__(
        self,
        policy: HvmRecheckPolicy | None = None,
        *,
        module_lister: Callable[[int, str], list[dict[str, Any]]] | None = None,
        memory_reader: Callable[[int, int, int, int], bytes] | None = None,
        file_probe: Callable[[str], dict[str, Any]] | None = None,
        lease: DecisionLeaseCache | None = None,
        clock=time.monotonic,
    ) -> None:
        self.policy = policy or HvmRecheckPolicy()
        self._module_lister = module_lister
        self._memory_reader = memory_reader
        self._file_probe = file_probe
        self._clock = clock
        self._lease = lease or DecisionLeaseCache(ttl_s=self.policy.ttl_s, clock=clock)
        self._lock = threading.RLock()
        self._module_cache: OrderedDict[int, tuple[float, list[dict[str, Any]]]] = OrderedDict()
        self._disk_cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._process_cache: OrderedDict[int, tuple[float, dict[str, Any]]] = OrderedDict()
        self.checked = 0
        self.lease_hits = 0
        self.outcomes: dict[str, int] = {}
        self.last_summary: dict[str, Any] = {}
        self.last_error = ""

    @property
    def lease(self) -> DecisionLeaseCache:
        return self._lease

    def _process_meta(self, pid: int, override: dict[str, Any] | None = None) -> dict[str, Any]:
        now = float(self._clock())
        if override:
            return dict(override)
        cached = self._process_cache.get(pid)
        if cached and now - cached[0] < 3.0:
            self._process_cache.move_to_end(pid)
            return dict(cached[1])
        meta: dict[str, Any] = {"pid": pid, "name": "", "exe": ""}
        try:
            import psutil  # type: ignore[import-untyped]
            process = psutil.Process(int(pid))
            meta["name"] = str(process.name() or "")
            try:
                meta["exe"] = str(process.exe() or "")
            except Exception:  # noqa: BLE001
                pass
            try:
                meta["create_time"] = int(float(process.create_time()) * 1000)
            except Exception:  # noqa: BLE001
                meta["create_time"] = 0
        except Exception:  # noqa: BLE001
            pass
        self._process_cache[pid] = (now, dict(meta))
        while len(self._process_cache) > 256:
            self._process_cache.popitem(last=False)
        return meta

    def _modules(self, pid: int, exe: str) -> list[dict[str, Any]]:
        now = float(self._clock())
        cached = self._module_cache.get(pid)
        if cached and now - cached[0] < 15.0:
            self._module_cache.move_to_end(pid)
            return list(cached[1])
        lister = self._module_lister or _default_modules
        try:
            rows = list(lister(pid, exe) or [])
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"module_view: {type(exc).__name__}: {exc}"
            rows = []
        self._module_cache[pid] = (now, rows)
        while len(self._module_cache) > 128:
            self._module_cache.popitem(last=False)
        return list(rows)

    def _disk(self, exe: str) -> dict[str, Any]:
        if not exe:
            return {"exists": False, "unknown": True}
        now = float(self._clock())
        key = exe.lower()
        cached = self._disk_cache.get(key)
        if cached and now - cached[0] < 30.0:
            return dict(cached[1])
        if self._file_probe is not None:
            try:
                info = dict(self._file_probe(exe) or {})
            except Exception:  # noqa: BLE001
                info = {"exists": False, "error": "probe_failed"}
        else:
            try:
                st = os.stat(exe)
                info = {"exists": True, "size": int(st.st_size), "mtime": float(st.st_mtime)}
            except OSError:
                info = {"exists": False}
        self._disk_cache[key] = (now, info)
        while len(self._disk_cache) > 256:
            self._disk_cache.popitem(last=False)
        return dict(info)

    def _read(self, pid: int, address: int, size: int) -> bytes:
        if not self.policy.allow_user_read or pid <= 0 or address <= 0 or size <= 0:
            return b""
        reader = self._memory_reader or _default_reader
        try:
            return bytes(reader(pid, address, size, self.policy.max_read_bytes) or b"")
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"memory_view: {type(exc).__name__}: {exc}"
            return b""

    def _snapshot_hash(self) -> str:
        return f"hvm:{int(self.policy.max_read_bytes)}:{int(self.policy.allow_user_read)}"

    def recheck(self, finding: dict[str, Any], *,
                process: dict[str, Any] | None = None,
                modules: list[dict[str, Any]] | None = None,
                disk: dict[str, Any] | None = None,
                memory_head: bytes = b"",
                now: float | None = None) -> dict[str, Any]:
        item = _normalize_finding(finding)
        if not self.policy.enabled:
            return {"enabled": False, "outcome": "disabled", "verdict": "inconclusive",
                    "confidence": item["confidence"],
                    "confidence_score": item["confidence_score"],
                    "reasons": ["HVM 双视图复核已关闭"],
                    "memory_view": {}, "module_view": {}, "disk_view": {}, "process": {}}
        pid = item["pid"]
        proc = self._process_meta(pid, process)
        exe = str(proc.get("exe") or "")
        module_rows = modules if modules is not None else self._modules(pid, exe)
        disk_info = disk if disk is not None else self._disk(exe)
        address = item["address"]
        size = item["size"]
        length = max(2, min(int(size) if size else self.policy.max_read_bytes,
                            self.policy.max_read_bytes))
        actor = f"pid:{pid}:{proc.get('name','')}:{proc.get('create_time','')}"
        target = f"{hex(address)}:{size}:{item['signature']}"
        snapshot_hash = self._snapshot_hash()
        cached = self._lease.lookup(actor, target, "hvm_recheck",
                                    snapshot_hash=snapshot_hash, now=now)
        if cached is not None and cached.verdict:
            try:
                import json
                payload = json.loads(cached.evidence) if cached.evidence else None
            except Exception:  # noqa: BLE001
                payload = None
            if isinstance(payload, dict) and payload.get("outcome"):
                self.lease_hits += 1
                result = dict(payload)
                result["from_lease"] = True
                result["enabled"] = True
                return result
        head = memory_head or self._read(pid, address, length)
        result = classify_finding(
            item, memory_head=head, modules=module_rows, process=proc,
            disk=disk_info, dynamic_hosts=self.policy.dynamic_hosts,
        )
        result["enabled"] = True
        result["from_lease"] = False
        result["elapsed_ms"] = 0.0
        try:
            import json
            encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        except Exception:  # noqa: BLE001
            encoded = ""
        verdict = "confirmed" if result.get("verdict") == "confirmed" else \
            "probable" if result.get("verdict") == "probable" else \
            "benign" if result.get("verdict") == "benign" else "inconclusive"
        self._lease.issue(actor, target, "hvm_recheck", verdict,
                          snapshot_hash=snapshot_hash, ttl_s=self.policy.ttl_s,
                          evidence=encoded, now=now)
        with self._lock:
            self.checked += 1
            outcome = str(result.get("outcome") or "inconclusive")
            self.outcomes[outcome] = self.outcomes.get(outcome, 0) + 1
        return result

    def recheck_batch(self, findings: list[dict[str, Any]], *,
                      process_meta: dict[int, dict[str, Any]] | None = None
                      ) -> dict[str, Any]:
        started = time.perf_counter()
        enriched: list[dict[str, Any]] = []
        rows: list[dict[str, Any]] = []
        verdict_counts: dict[str, int] = {}
        outcome_counts: dict[str, int] = {}
        metas = dict(process_meta or {})
        for raw in findings:
            if not isinstance(raw, dict):
                continue
            item = dict(raw)
            pid = _to_int(item.get("pid"), 0)
            proc = metas.get(pid)
            try:
                hvm = self.recheck(item, process=proc)
            except Exception as exc:  # noqa: BLE001 - 复核失败不能影响原内存告警
                self.last_error = f"{type(exc).__name__}: {exc}"
                hvm = {
                    "enabled": True, "outcome": "inconclusive", "verdict": "inconclusive",
                    "confidence": item.get("confidence", ""),
                    "confidence_score": item.get("confidence_score", 0.0),
                    "reasons": [f"复核异常，保留原判：{type(exc).__name__}"],
                    "memory_view": {}, "module_view": {}, "disk_view": {}, "process": {},
                }
            item["hvm_recheck"] = {
                "outcome": hvm.get("outcome"),
                "verdict": hvm.get("verdict"),
                "confidence": hvm.get("confidence"),
                "confidence_score": hvm.get("confidence_score"),
                "reasons": list(hvm.get("reasons") or []),
                "from_lease": bool(hvm.get("from_lease")),
            }
            # 仅在复核明确降级为 benign 时下调置信度，其余情况保留内核原判或
            # 使用复核提升后的分数；证据不足(inconclusive)绝不降级明确 high。
            if hvm.get("verdict") == "benign":
                item["confidence"] = "low"
                try:
                    item["confidence_score"] = min(float(item.get("confidence_score") or 0.25), 0.2)
                except (TypeError, ValueError):
                    item["confidence_score"] = 0.2
                item["hvm_downgraded"] = True
            elif hvm.get("verdict") in ("confirmed", "probable"):
                if hvm.get("confidence") in ("high", "medium", "low"):
                    item["confidence"] = hvm["confidence"]
                try:
                    item["confidence_score"] = float(hvm.get("confidence_score") or item.get("confidence_score") or 0.0)
                except (TypeError, ValueError):
                    pass
            enriched.append(item)
            v = str(hvm.get("verdict") or "inconclusive")
            o = str(hvm.get("outcome") or "inconclusive")
            verdict_counts[v] = verdict_counts.get(v, 0) + 1
            outcome_counts[o] = outcome_counts.get(o, 0) + 1
            rows.append({"pid": pid, "address": item.get("address"),
                         "outcome": o, "verdict": v,
                         "score": hvm.get("confidence_score")})
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        if any(v == "confirmed" for v in verdict_counts):
            verdict = "confirmed"
        elif any(v == "probable" for v in verdict_counts):
            verdict = "suspicious"
        elif verdict_counts and all(v == "benign" for v in verdict_counts):
            verdict = "clue"
        else:
            verdict = "inconclusive" if verdict_counts else "none"
        summary = {
            "enabled": bool(self.policy.enabled),
            "checked": len(enriched),
            "verdict": verdict,
            "verdicts": verdict_counts,
            "outcomes": outcome_counts,
            "elapsed_ms": elapsed_ms,
            "rechecker": self.status(include_lease=False),
        }
        self.last_summary = dict(summary)
        return {"findings": enriched, "summary": summary, "rows": rows}

    def status(self, *, include_lease: bool = True) -> dict[str, Any]:
        payload = {
            "enabled": bool(self.policy.enabled),
            "policy": {
                "ttl_s": self.policy.ttl_s,
                "max_read_bytes": self.policy.max_read_bytes,
                "allow_user_read": self.policy.allow_user_read,
                "dynamic_hosts": len(self.policy.dynamic_hosts),
            },
            "checked": self.checked,
            "lease_hits": self.lease_hits,
            "outcomes": dict(self.outcomes),
            "last_summary": dict(self.last_summary),
            "last_error": self.last_error,
            "module_cache": len(self._module_cache),
            "disk_cache": len(self._disk_cache),
        }
        if include_lease:
            payload["lease"] = self._lease.status()
        return payload
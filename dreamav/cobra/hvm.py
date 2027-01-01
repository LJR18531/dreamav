"""烛龙 HVM 虚拟脱壳引擎适配层。

底层复用 DreamAV 已有的 unicorn + capstone 指令级模拟器（``dreamav.emu.core`` 与
``dreamav.packers.vmunpack``）：不真执行样本，在指令沙盘里让壳自己完成解密/映射，
抓取「写入后可执行」的内存镜像。烛龙层不重复实现模拟器，只负责：

* 探测 HVM 依赖是否可用（unicorn/capstone）；
* 统一可疑壳门槛与预算；
* 把 Enzyme 隔离进程或本地模拟的结果归一化成可 JSON 序列化的报告。
"""
from __future__ import annotations

import hashlib
import importlib.util
import time
from typing import Any

__all__ = [
    "hvm_capabilities", "hvm_suspicion", "hvm_unpack", "summarize_vm_unpack",
]


def hvm_capabilities() -> dict[str, Any]:
    missing = [m for m in ("unicorn", "capstone") if importlib.util.find_spec(m) is None]
    return {
        "available": not missing,
        "backend": "unicorn+capstone（指令沙盘，不真执行）",
        "deps": ["unicorn", "capstone"],
        "missing": missing,
        "note": (
            "HVM 就绪：仅对疑似强壳/VM 壳的 PE 按需模拟脱壳"
            if not missing else f"缺少依赖: {', '.join(missing)}"
        ),
    }


def hvm_suspicion(data: bytes, hint: str | None = None) -> tuple[bool, list[str]]:
    if len(data) < 512:
        return False, []
    try:
        from ..packers.vmunpack import vm_suspicion

        return vm_suspicion(data, hint)
    except Exception as exc:  # noqa: BLE001
        return False, [f"HVM 门槛探测失败: {type(exc).__name__}"]


def _candidate_summary(cand: Any) -> dict[str, Any] | None:
    if isinstance(cand, dict):
        data = cand.get("data") or cand.get("bytes") or b""
        if not isinstance(data, (bytes, bytearray)):
            data = b""
        raw = bytes(data)
        return {
            "kind": str(cand.get("kind") or "candidate"),
            "note": str(cand.get("note") or ""),
            "size": int(cand.get("size") or len(raw)),
            "sha256": str(cand.get("sha256") or (hashlib.sha256(raw).hexdigest() if raw else "")),
            "source": str(cand.get("source") or "hvm"),
            "has_bytes": bool(raw),
        }
    raw = bytes(getattr(cand, "data", b"") or b"")
    return {
        "kind": str(getattr(cand, "kind", "candidate") or "candidate"),
        "note": str(getattr(cand, "note", "") or ""),
        "size": len(raw),
        "sha256": str(getattr(cand, "sha256", "") or (hashlib.sha256(raw).hexdigest() if raw else "")),
        "source": str(getattr(cand, "source", "hvm") or "hvm"),
        "has_bytes": bool(raw),
    }


def summarize_vm_unpack(unpacked_info: dict[str, Any] | None,
                        raw_payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """把主扫描器 unpacked.vm_unpack 或隔离进程 payload 归一化为 HVM 摘要。"""
    source = None
    if isinstance(unpacked_info, dict) and isinstance(unpacked_info.get("vm_unpack"), dict):
        source = unpacked_info["vm_unpack"]
    elif isinstance(raw_payload, dict):
        source = raw_payload
    if source is None:
        return {
            "attempted": False, "unpacked": False, "candidates": [], "candidate_count": 0,
            "notes": [], "error": "", "stopped_reason": "", "reused": False,
        }
    raw_cands = source.get("_candidates")
    if raw_cands is None:
        raw_cands = source.get("candidates") or []
    candidates: list[dict[str, Any]] = []
    if isinstance(raw_cands, list):
        for cand in raw_cands[:8]:
            row = _candidate_summary(cand)
            if row:
                candidates.append(row)
    error = str(source.get("error") or "")
    notes = [str(n) for n in (source.get("notes") or [])][:8]
    if source.get("input_truncated"):
        notes.append("输入被截断，仅模拟了前缀字节")
    return {
        "attempted": bool(source.get("attempted", True)),
        "unpacked": bool(candidates),
        "candidates": candidates,
        "candidate_count": len(candidates),
        "notes": notes,
        "error": error,
        "stopped_reason": str(source.get("stopped_reason") or ""),
        "arch": str(source.get("arch") or ""),
        "insns": int(source.get("insns") or 0),
        "api_calls": int(source.get("api_calls") or 0),
        "reused": bool(source.get("reused", False)),
        "elapsed_ms": float(source.get("elapsed_ms") or 0.0),
    }


def hvm_unpack(
    data: bytes,
    *,
    hint: str | None = None,
    budget: dict[str, Any] | None = None,
    name: str = "sample.exe",
    force: bool = False,
    max_candidates: int = 4,
) -> dict[str, Any]:
    """在本地指令沙盘里尝试脱壳（供烛龙能力面板/测试使用，耗时受预算约束）。"""
    started = time.perf_counter()
    caps = hvm_capabilities()
    if not caps["available"]:
        return {
            "attempted": False, "available": False, "unpacked": False, "candidates": [],
            "candidate_count": 0, "notes": [caps["note"]], "error": caps["note"],
            "stopped_reason": "missing_dependencies",
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }
    try:
        from ..packers.vmunpack import vm_unpack_detailed

        res = vm_unpack_detailed(
            data, hint=hint, budget=budget, force=force, name=name,
            max_candidates=max_candidates,
        )
        d = res.to_dict()
        return {
            "attempted": bool(res.attempted),
            "available": True,
            "unpacked": bool(res.candidates),
            "candidates": d.get("candidates", []),
            "candidate_count": len(res.candidates),
            "notes": list(res.notes)[:12],
            "error": "",
            "stopped_reason": res.stopped_reason,
            "arch": res.arch,
            "insns": int(res.insns),
            "api_calls": int(res.api_calls),
            "virtualized": bool(res.virtualized),
            "no_native_candidate": bool(res.no_native_candidate),
            "reasons": list(res.reasons)[:8],
            "elapsed_ms": round(float(res.elapsed_ms), 2),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "attempted": True, "available": True, "unpacked": False, "candidates": [],
            "candidate_count": 0, "notes": [], "error": f"{type(exc).__name__}: {exc}",
            "stopped_reason": "exception",
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }
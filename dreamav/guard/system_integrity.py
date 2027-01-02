"""系统关键映像完整性与签名基线巡检。

在 Catalog 校验之上，周期性核对 Windows 核心可执行文件/DLL 是否仍与
Microsoft 签名的 catalog 或嵌入式签名一致。攻击者替换 System32 核心文件、
释放伪装文件或破坏系统信任链时会在这里留下高置信告警。
"""

from __future__ import annotations

import os
import threading
from collections.abc import Callable, Iterable
from typing import Any

from ..trust.catalog import verify_file_trust

MAX_CACHE = 512
_CACHE: dict[tuple[str, int, int], dict[str, Any]] = {}
_LOCK = threading.Lock()

CORE_SYSTEM_FILES: tuple[str, ...] = (
    r"System32\lsass.exe",
    r"System32\services.exe",
    r"System32\svchost.exe",
    r"System32\winlogon.exe",
    r"System32\csrss.exe",
    r"System32\smss.exe",
    r"System32\wininit.exe",
    r"System32\spoolsv.exe",
    r"System32\kernel32.dll",
    r"System32\ntdll.dll",
    r"System32\kernelbase.dll",
    r"System32\advapi32.dll",
    r"System32\user32.dll",
    r"System32\gdi32.dll",
    r"System32\rpcrt4.dll",
    r"System32\sechost.dll",
    r"System32\bcrypt.dll",
    r"explorer.exe",
)


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _verify_cached(path: str, verifier: Callable[[str], dict[str, Any]]) -> dict[str, Any]:
    try:
        st = os.stat(path)
    except OSError as exc:
        return {"ok": False, "verified": False, "kind": "none",
                "error": f"stat: {exc}", "path": path}
    key = (_norm(path), int(st.st_size), int(getattr(st, "st_mtime_ns", 0)))
    with _LOCK:
        cached = _CACHE.get(key)
    if cached is not None:
        return dict(cached)
    try:
        out = verifier(path)
    except Exception as exc:  # noqa: BLE001
        out = {"ok": False, "verified": False, "kind": "error",
               "error": f"{type(exc).__name__}: {exc}"}
    item = {
        "ok": bool(out.get("ok")), "verified": bool(out.get("verified")),
        "kind": str(out.get("kind") or ""),
        "catalog": str(out.get("catalog") or ""),
        "hash_algorithm": str(out.get("hash_algorithm") or ""),
        "error": str(out.get("error") or ""),
        "path": path,
    }
    with _LOCK:
        if len(_CACHE) > MAX_CACHE:
            _CACHE.clear()
        _CACHE[key] = item
    return dict(item)


def clear_cache() -> None:
    with _LOCK:
        _CACHE.clear()


def check_system_integrity(
    *,
    system_root: str | None = None,
    files: Iterable[str] | None = None,
    verifier: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """检查核心系统文件签名/catalog 完整性。

    ``verifier`` 可注入测试替身；默认 ``verify_file_trust``（嵌入式 → Catalog）。
    """
    root = os.path.abspath(system_root or os.environ.get("SystemRoot") or r"C:\Windows")
    names = list(CORE_SYSTEM_FILES if files is None else files)
    fn = verifier or verify_file_trust
    results: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for relative in names:
        path = os.path.join(root, str(relative))
        exists = os.path.isfile(path)
        if not exists:
            item = {"path": path, "relative": relative, "exists": False,
                    "verified": False, "kind": "missing", "error": "文件缺失"}
            results.append(item)
            findings.append({
                "type": "system_integrity.missing", "severity": "high", "score": 84,
                "path": path, "message": f"核心系统文件缺失: {relative}",
            })
            continue
        check = _verify_cached(path, fn)
        item = {"path": path, "relative": relative, "exists": True,
                "verified": bool(check.get("verified")),
                "kind": check.get("kind", ""),
                "catalog": check.get("catalog", ""),
                "hash_algorithm": check.get("hash_algorithm", ""),
                "error": check.get("error", "")}
        results.append(item)
        if not item["verified"]:
            findings.append({
                "type": "system_integrity.tampered", "severity": "critical",
                "score": 96, "path": path,
                "message": f"核心系统文件未通过签名/Catalog 完整性校验: {relative}",
                "error": item["error"],
            })
    verified = sum(1 for r in results if r.get("verified"))
    failed = sum(1 for r in results if r.get("exists") and not r.get("verified"))
    missing = sum(1 for r in results if not r.get("exists"))
    return {
        "ok": failed == 0 and missing == 0,
        "system_root": root,
        "checked": len(results),
        "verified": verified,
        "failed": failed,
        "missing": missing,
        "tampered": [r["path"] for r in results
                     if r.get("exists") and not r.get("verified")],
        "missing_paths": [r["path"] for r in results if not r.get("exists")],
        "results": results,
        "findings": findings,
        "severity": "critical" if findings else "info",
    }

"""End-to-end probe: Guard's optional ETW-TI source.

Requires an elevated shell, DreamAVKernel 0.13.10 loaded, and the Rust sidecar
built. Starts Guard with ``etw_ti=on`` (all other watchers off), waits for the
self-PPL sidecar to consume real Threat-Intelligence events, then stops Guard.
Reports the real state instead of assuming the source works.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))


def _remote_write_once(pid: int, protect: int = 0x04) -> dict[str, object]:
    """在子进程里分配 4 KiB 并写入 4 字节，用于验证 TI 注入链关联。

    只分配/写入、不执行，PAGE_READWRITE；结束后释放。这是受控的自测行为，
    不是对任意进程的注入工具。
    """
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.VirtualAllocEx.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t,
        wintypes.DWORD, wintypes.DWORD]
    kernel32.VirtualAllocEx.restype = ctypes.c_void_p
    kernel32.WriteProcessMemory.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t)]
    kernel32.WriteProcessMemory.restype = wintypes.BOOL
    kernel32.VirtualFreeEx.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
    kernel32.VirtualFreeEx.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    result: dict[str, object] = {"pid": pid, "ok": False, "error": ""}
    handle = kernel32.OpenProcess(0x8 | 0x20 | 0x10 | 0x400, False, pid)
    if not handle:
        result["error"] = f"OpenProcess failed: {ctypes.get_last_error()}"
        return result
    address = None
    try:
        address = kernel32.VirtualAllocEx(handle, None, 0x1000, 0x3000, protect)
        if not address:
            result["error"] = f"VirtualAllocEx failed: {ctypes.get_last_error()}"
            return result
        written = ctypes.c_size_t(0)
        ok = kernel32.WriteProcessMemory(
            handle, address, ctypes.c_char_p(b"\x90" * 4), 4,
            ctypes.byref(written))
        result.update({
            "ok": bool(ok), "address": hex(int(address)), "written": int(written.value),
            "protect": hex(protect),
            "error": "" if ok else f"WriteProcessMemory failed: {ctypes.get_last_error()}",
        })
    finally:
        if address:
            kernel32.VirtualFreeEx(handle, address, 0, 0x8000)
        kernel32.CloseHandle(handle)
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--wait", type=float, default=4.0)
    parser.add_argument("--inject", action="store_true",
                        help="用受控的远程分配+写入验证注入链关联（不执行）")
    args = parser.parse_args()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    from dreamav.guard.core import Guard

    result: dict[str, object] = {"ok": False, "checks": {}, "errors": []}
    checks: dict[str, object] = result["checks"]  # type: ignore[assignment]
    errors: list[str] = result["errors"]  # type: ignore[assignment]
    data_dir = Path(tempfile.mkdtemp(prefix="dreamav-guard-etwti-"))
    target = None
    if args.inject:
        target = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(90)"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        checks["target_pid"] = target.pid
    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
        "behavior_rules": False, "etw_ti": "on",
    }, data_dir=data_dir, engine_factory=lambda: None)
    started = False
    try:
        startup = guard.start()
        started = bool(startup.get("ok"))
        checks["guard_start"] = startup
        if not started:
            errors.append(f"Guard start failed: {startup.get('error')}")
            return 1
        deadline = time.monotonic() + max(1.0, args.wait)
        state: dict[str, object] = {}
        while time.monotonic() < deadline:
            state = guard.threat_intel_status()
            if state.get("active") and int(state.get("raw_events") or 0) > 0:
                break
            time.sleep(0.25)
        checks["threat_intel"] = state
        checks["guard_warnings"] = list(guard.status().get("warnings") or [])
        if not state.get("active"):
            errors.append(f"ETW-TI source is not active: {state.get('error') or state}")
        if int(state.get("raw_events") or 0) <= 0:
            errors.append("ETW-TI source produced no raw events within the wait window")
        # 端到端告警：做一次只读的跨进程读取，等待 Guard 的 threat 事件。
        if state.get("active"):
            try:
                from etw_ti_sidecar_probe import _remote_read_once

                checks["remote_read"] = _remote_read_once()
            except Exception as exc:  # noqa: BLE001
                checks["remote_read_error"] = f"{type(exc).__name__}: {exc}"
            deadline = time.monotonic() + 6.0
            while time.monotonic() < deadline:
                state = guard.threat_intel_status()
                if int(state.get("events") or 0) > 0:
                    break
                time.sleep(0.25)
            checks["threat_intel"] = state
            if int(state.get("events") or 0) <= 0:
                checks["hit_warning"] = (
                    "no Guard threat alert was emitted; sidecar may not have enabled "
                    "target VM logging yet")
        # 受控注入链：子进程在 Guard 启动前创建，sidecar 首轮 VmLogging 已覆盖它。
        if args.inject and target is not None and state.get("active"):
            def target_detected() -> list[dict[str, object]]:
                return [
                    event for event in guard.events()
                    if str(event.get("correlation") or "").startswith("corr.")
                    and int(event.get("target_pid") or 0) == int(target.pid)
                ]

            try:
                checks["remote_write"] = _remote_write_once(target.pid)
            except Exception as exc:  # noqa: BLE001
                checks["remote_write_error"] = f"{type(exc).__name__}: {exc}"
            deadline = time.monotonic() + 8.0
            matched: list[dict[str, object]] = []
            while time.monotonic() < deadline:
                matched = target_detected()
                if matched:
                    break
                time.sleep(0.25)
            if not matched:
                # ALLOCVM_REMOTE 只在可执行分配时由内核上报；再尝试一次 RWX
                # （仍然只写入 4 字节、不执行），验证“分配 + 写入”关联。
                try:
                    checks["remote_write_rwx"] = _remote_write_once(target.pid, 0x40)
                except Exception as exc:  # noqa: BLE001
                    checks["remote_write_rwx_error"] = (
                        f"{type(exc).__name__}: {exc}")
                deadline = time.monotonic() + 8.0
                while time.monotonic() < deadline:
                    matched = target_detected()
                    if matched:
                        break
                    time.sleep(0.25)
            correlation = guard.status().get("correlation") or {}
            checks["correlation"] = correlation
            checks["correlation_events"] = matched[-5:]
            if not matched:
                checks["correlation_warning"] = (
                    "no composite detection for the test target; TI may not emit "
                    "ALLOCVM_REMOTE for the test allocations")
        sidecar = state.get("sidecar") if isinstance(state, dict) else None
        if isinstance(sidecar, dict) and sidecar.get("error"):
            errors.append(f"sidecar error: {sidecar['error']}")
    finally:
        if target is not None:
            try:
                target.terminate()
                target.wait(timeout=3)
            except Exception:  # noqa: BLE001
                pass
        if started:
            try:
                stopped = guard.stop()
                checks["guard_stop"] = stopped
            except Exception as exc:  # noqa: BLE001
                checks["guard_stop_error"] = f"{type(exc).__name__}: {exc}"
        result["ok"] = not errors
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                            encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Elevated probe for the DreamAV kernel memory scanner.

Run only after the test-signed DreamAVKernel service is loaded. The probe
creates an RWX private allocation containing an MZ/PE header in a disposable
child Python process, scans it through the driver, verifies the PID-reuse guard
and asks the driver to terminate it. It never scans unrelated user processes
beyond an optional two-process batch call.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.guard.kernel_memory import kernel_status, scan_with_fallback  # noqa: E402
from dreamav.r0.client import R0Client, probe  # noqa: E402

CHILD_CODE = r"""
import ctypes, sys, time
from ctypes import wintypes
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                             wintypes.DWORD, wintypes.DWORD]
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualQuery.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
k32.VirtualQuery.restype = ctypes.c_size_t
class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p),
                ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD),
                ("__a", wintypes.DWORD),
                ("RegionSize", ctypes.c_size_t),
                ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD),
                ("Type", wintypes.DWORD),
                ("__b", wintypes.DWORD)]
address = int(k32.VirtualAlloc(None, 0x2000, 0x3000, 0x40) or 0)
if not address:
    print("0 0 0 0", flush=True)
    raise SystemExit(3)
buf = bytearray(0x2000)
buf[0:2] = b"MZ"
buf[0x3C:0x40] = (0x80).to_bytes(4, "little")
buf[0x80:0x84] = b"PE\x00\x00"
ctypes.memmove(ctypes.c_void_p(address), bytes(buf), len(buf))
mbi = MBI()
k32.VirtualQuery(ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi))
print(f"{address} {int(mbi.State)} {int(mbi.Protect)} {int(mbi.Type)}", flush=True)
time.sleep(120)
"""


def _alive(pid: int) -> bool:
    try:
        import psutil

        return bool(psutil.pid_exists(pid))
    except Exception:  # noqa: BLE001
        return False


def _spawn_target() -> subprocess.Popen[str]:
    # A venv ``python.exe`` can be a launcher that spawns the real interpreter;
    # the launcher's PID has no relation to the address printed by the child.
    # Use the base interpreter so Popen's PID is the process we scan.
    executable = getattr(sys, "_base_executable", "") or sys.executable
    return subprocess.Popen(
        [executable, "-c", CHILD_CODE],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def _allocate_self_mz() -> int:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.VirtualAlloc.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
    kernel32.VirtualAlloc.restype = ctypes.c_void_p
    address = int(kernel32.VirtualAlloc(None, 0x2000, 0x3000, 0x40) or 0)
    if not address:
        return 0
    data = bytearray(0x2000)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    data[0x80:0x84] = b"PE\x00\x00"
    ctypes.memmove(address, bytes(data), len(data))
    return address


class _MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.c_uint32),
        ("__align1", ctypes.c_uint32),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.c_uint32),
        ("Protect", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("__align2", ctypes.c_uint32),
    ]


def _user_query(pid: int, address: int) -> dict[str, object]:
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.VirtualQueryEx.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    kernel32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t)]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel32.OpenProcess(0x0410, False, int(pid))
    if not handle:
        return {"error": f"OpenProcess failed: {ctypes.get_last_error()}"}
    try:
        mbi = _MBI()
        size = kernel32.VirtualQueryEx(
            handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi))
        buf = ctypes.create_string_buffer(8)
        read = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(
            handle, ctypes.c_void_p(address), buf, 8, ctypes.byref(read))
        return {
            "query": int(size),
            "base": hex(int(mbi.BaseAddress or 0)),
            "region_size": int(mbi.RegionSize),
            "state": int(mbi.State),
            "protect": int(mbi.Protect),
            "type": int(mbi.Type),
            "read_ok": bool(ok),
            "read_size": int(read.value),
            "bytes": buf.raw[:8].hex(),
        }
    finally:
        kernel32.CloseHandle(handle)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out_path = Path(args.out)
    result: dict[str, object] = {"ok": False, "checks": {}, "errors": []}
    checks: dict[str, object] = result["checks"]  # type: ignore[assignment]
    errors: list[str] = result["errors"]  # type: ignore[assignment]
    child: subprocess.Popen[str] | None = None
    client: R0Client | None = None
    try:
        checks["process_probe"] = probe()
        status = kernel_status(refresh=True)
        checks["kernel_status"] = status
        if not status.get("available"):
            errors.append(f"kernel scanner unavailable: {status.get('error')}")
            return 1
        client = R0Client().open()
        checks["memory_status"] = client.memory_status()

        self_address = _allocate_self_mz()
        checks["self_address"] = hex(self_address)
        self_scan = client.scan_process_memory(os.getpid(), deep=False)
        checks["self_scan"] = {
            "ok": self_scan.get("ok"),
            "scanned_regions": self_scan.get("scanned_regions"),
            "suspicious_regions": self_scan.get("suspicious_regions"),
            "findings": self_scan.get("findings"),
            "private_executable_regions": self_scan.get("private_executable_regions"),
            "read_failures": self_scan.get("read_failures"),
            "commit_regions": self_scan.get("commit_regions"),
            "private_regions": self_scan.get("private_regions"),
            "executable_regions": self_scan.get("executable_regions"),
        }
        self_match = [
            item for item in (self_scan.get("findings") or [])
            if int(item.get("address") or 0) == self_address
        ]
        if not self_match:
            errors.append("kernel scanner did not report the probe's own RWX MZ/PE allocation")

        child = _spawn_target()
        line = (child.stdout.readline() if child.stdout else "").strip()
        fields = line.split()
        if not fields or not fields[0].isdigit() or int(fields[0]) <= 0:
            stderr = child.stderr.read() if child.stderr else ""
            errors.append(f"target did not allocate RWX memory: {line!r} {stderr!r}")
            return 1
        address = int(fields[0])
        checks["target_pid"] = child.pid
        checks["target_address"] = hex(address)
        checks["target_mbi"] = {
            "state": int(fields[1]) if len(fields) > 1 else 0,
            "protect": int(fields[2]) if len(fields) > 2 else 0,
            "type": int(fields[3]) if len(fields) > 3 else 0,
        }
        checks["target_user_mbi"] = _user_query(child.pid, address)

        scanned = client.scan_process_memory(child.pid, deep=False)
        checks["scan"] = {
            "ok": scanned.get("ok"),
            "scanned_regions": scanned.get("scanned_regions"),
            "suspicious_regions": scanned.get("suspicious_regions"),
            "findings": scanned.get("findings"),
            "create_time": scanned.get("create_time"),
            "ntstatus": scanned.get("ntstatus"),
            "denied": scanned.get("denied"),
            "flags": scanned.get("flags"),
            "partial": scanned.get("partial"),
            "truncated": scanned.get("truncated"),
            "private_executable_regions": scanned.get("private_executable_regions"),
            "read_failures": scanned.get("read_failures"),
            "last_base_address": scanned.get("last_base_address"),
            "last_region_size": scanned.get("last_region_size"),
            "commit_regions": scanned.get("commit_regions"),
            "private_regions": scanned.get("private_regions"),
            "executable_regions": scanned.get("executable_regions"),
        }
        findings = scanned.get("findings") or []
        match = [item for item in findings if int(item.get("address") or 0) == address]
        if not match:
            errors.append("kernel scanner did not report the RWX MZ/PE allocation")
        else:
            item = match[0]
            checks["matched_signature"] = item.get("signature")
            checks["matched_confidence"] = item.get("confidence")
            if "MZ" not in str(item.get("signature") or ""):
                errors.append("matched finding is not MZ/PE")
            if item.get("confidence") != "high":
                errors.append("MZ/PE finding was not high confidence")
            if item.get("backend") != "kernel":
                errors.append("finding backend is not kernel")

        batch = scan_with_fallback(deep=False, max_processes=2, include_system=False)
        checks["batch"] = {
            "ok": batch.get("ok"),
            "backend": batch.get("backend"),
            "scanned_processes": batch.get("scanned_processes"),
            "denied": batch.get("denied"),
            "finding_count": len(batch.get("findings") or []),
        }
        if batch.get("backend") != "kernel":
            errors.append("batch scan did not use the kernel backend")

        create_time = int(scanned.get("create_time") or 0)
        checks["create_time"] = create_time
        if not create_time:
            errors.append("scan output did not include process create time")
        else:
            mismatch = client.terminate_process(child.pid, create_time=create_time + 1)
            checks["mismatch_terminate"] = mismatch
            if mismatch.get("terminated"):
                errors.append("PID-reuse guard allowed termination with a wrong create time")
            if not _alive(child.pid):
                errors.append("target died during wrong-create-time termination test")
            terminated = client.terminate_process(child.pid, create_time=create_time)
            checks["terminate"] = terminated
            if not terminated.get("terminated"):
                errors.append("kernel termination failed for the target")
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                errors.append("target still running after kernel termination")
            if _alive(child.pid):
                errors.append("target PID still exists after kernel termination")
    except Exception as exc:  # noqa: BLE001 - probe must log the real failure
        import traceback

        errors.append(f"{type(exc).__name__}: {exc}")
        result["traceback"] = traceback.format_exc()
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
        if child is not None and child.poll() is None:
            try:
                child.kill()
            except Exception:  # noqa: BLE001
                pass
        result["ok"] = not errors
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                            encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

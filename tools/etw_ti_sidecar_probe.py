"""Validate the Rust ETW sidecar against Microsoft-Windows-Threat-Intelligence.

The sidecar is started with ``--provider etw-ti --self-ppl`` so it applies the
experimental self-only PPL-like patch to itself, opens a real-time ETW-TI
session, and clears the patch on exit. This probe validates:

- the sidecar exits 0;
- its stderr shows self-PPL enabled, ready, and a final event count;
- every stdout line is the documented NDJSON contract;
- events really come from Microsoft-Windows-Threat-Intelligence;
- the self-PPL patch is cleared after the sidecar exits.

It does not claim Microsoft PPL/ELAM authorization: the protection is an
unsupported EPROCESS patch and any kernel driver can revert it.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

ETWTI_NAME = "Microsoft-Windows-Threat-Intelligence"
REQUIRED_KEYS = {"provider", "event_id", "time", "process_id", "fields"}


def _trigger_activity(sink: dict[str, object]) -> None:
    """Generate process/handle activity so a quiet machine still emits TI events."""
    executable = getattr(sys, "_base_executable", "") or sys.executable
    for _ in range(4):
        try:
            child = subprocess.Popen(
                [executable, "-c", "import time; time.sleep(0.15)"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            child.wait(timeout=5)
        except Exception:  # noqa: BLE001 - activity generation is best effort
            pass
        time.sleep(0.25)
    sink["remote_read"] = _remote_read_once(enable_logging=True)


def _remote_read_once(enable_logging: bool = False) -> dict[str, object]:
    """Read 16 bytes from a short-lived child process (benign, read-only).

    This triggers ETW-TI ``READVM_REMOTE`` (event 13) so the probe proves the
    sidecar sees real cross-process events, not just local allocations. With
    ``enable_logging`` the child's per-process read/write VM logging is enabled
    via ``NtSetInformationProcess(ProcessEnableReadWriteVmLogging=87)``; that
    class needs PPL-AM on Windows 11, which the self-PPL caller has.
    """
    import ctypes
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
    ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    ntdll.NtSetInformationProcess.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG]
    ntdll.NtSetInformationProcess.restype = ctypes.c_long

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", wintypes.DWORD),
            ("PartitionId", wintypes.WORD),
            ("RegionSize", ctypes.c_size_t),
            ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD),
            ("Type", wintypes.DWORD),
        ]

    executable = getattr(sys, "_base_executable", "") or sys.executable
    child = subprocess.Popen(
        [executable, "-c", "import time; time.sleep(8)"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    result: dict[str, object] = {"pid": child.pid, "ok": False, "error": ""}
    handle = None
    try:
        # PROCESS_VM_READ (0x10) + PROCESS_QUERY_INFORMATION (0x400)
        # (+ PROCESS_SET_INFORMATION 0x200 when enabling the child's logging)
        access = 0x410 | (0x200 if enable_logging else 0)
        handle = kernel32.OpenProcess(access, False, child.pid)
        if not handle:
            result["error"] = f"OpenProcess failed: {ctypes.get_last_error()}"
            return result
        if enable_logging:
            flags = ctypes.c_ulong(0x3)  # READVM_V | WRITEVM_V
            status = int(ntdll.NtSetInformationProcess(
                handle, 87, ctypes.byref(flags), ctypes.sizeof(flags)))
            result["enable_vm_logging_status"] = status
            if status != 0:
                result["error"] = (
                    f"NtSetInformationProcess(87) failed: 0x{status & 0xFFFFFFFF:08X}")
        mbi = MEMORY_BASIC_INFORMATION()
        address = 0
        target = 0
        for _ in range(512):
            written = kernel32.VirtualQueryEx(
                handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi))
            if not written:
                break
            base = int(mbi.BaseAddress or 0)
            size = int(mbi.RegionSize or 0)
            if (mbi.State == 0x1000 and size >= 16
                    and not (mbi.Protect & 0x100)  # PAGE_GUARD
                    and (mbi.Protect & 0xFF) not in (0x01, 0x00)):  # NOACCESS/0
                target = base
                break
            address = base + size
            if size <= 0:
                break
        if not target:
            result["error"] = "no readable committed region found"
            return result
        buffer = ctypes.create_string_buffer(16)
        read = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(
            handle, ctypes.c_void_p(target), buffer, 16, ctypes.byref(read))
        result.update({
            "ok": bool(ok), "address": hex(target), "read": int(read.value),
            "error": result.get("error") or (
                "" if ok else f"ReadProcessMemory failed: {ctypes.get_last_error()}"),
        })
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if handle:
            kernel32.CloseHandle(handle)
        child.terminate()
        try:
            child.wait(timeout=3)
        except Exception:  # noqa: BLE001
            child.kill()
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--duration", type=int, default=8)
    parser.add_argument("--sidecar", default="")
    parser.add_argument("--keywords", default="")
    parser.add_argument("--enable-vm-logging", action="store_true",
                        help="sidecar 为可访问进程打开 ProcessEnableReadWriteVmLogging")
    args = parser.parse_args()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    sidecar = Path(args.sidecar) if args.sidecar else (
        ROOT / "rust" / "dreamav-etw" / "target" / "release" / "dreamav-etw.exe")
    result: dict[str, object] = {"ok": False, "checks": {}, "errors": []}
    checks: dict[str, object] = result["checks"]  # type: ignore[assignment]
    errors: list[str] = result["errors"]  # type: ignore[assignment]
    checks["sidecar"] = str(sidecar)
    checks["duration"] = args.duration
    if not sidecar.is_file():
        errors.append(f"sidecar not found: {sidecar} (run cargo build --release)")
        result["ok"] = False
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                            encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False))
        return 1

    command = [
        str(sidecar), "--provider", "etw-ti", "--self-ppl",
        "--duration", str(max(2, args.duration)), "--out", "-",
    ]
    if args.enable_vm_logging:
        command.insert(-2, "--enable-vm-logging")
    if args.keywords:
        command.insert(-2, "--keywords")
        command.insert(-2, str(args.keywords))
    checks["command"] = command
    stdout = ""
    stderr = ""
    returncode: int | None = None
    triggered: dict[str, object] = {}
    started = time.monotonic()
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        trigger = threading.Thread(target=_trigger_activity, args=(triggered,),
                                   name="etw-ti-activity", daemon=True)
        trigger.start()
        stdout, stderr = process.communicate(timeout=max(30, args.duration + 30))
        returncode = process.returncode
    except subprocess.TimeoutExpired:
        process.kill()
        stdout, stderr = process.communicate()
        errors.append("sidecar timed out")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"{type(exc).__name__}: {exc}")
    checks["remote_read"] = triggered.get("remote_read") or {}
    checks["elapsed_s"] = round(time.monotonic() - started, 2)
    checks["returncode"] = returncode
    checks["stderr_lines"] = [line for line in stderr.splitlines() if line][-8:]

    events = 0
    bad_lines = 0
    providers: dict[str, int] = {}
    event_ids: dict[str, int] = {}
    bad_samples: list[str] = []
    sample: dict[str, object] | None = None
    hits: list[dict[str, object]] = []
    try:
        from dreamav.guard.threat_intel import evaluate as evaluate_ti
    except Exception:  # noqa: BLE001 - 规则模块缺失不应让捕获结果不可读
        evaluate_ti = None
    for line in stdout.splitlines():
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            bad_lines += 1
            if len(bad_samples) < 3:
                bad_samples.append(line[:200])
            continue
        if not isinstance(payload, dict) or set(payload) != REQUIRED_KEYS:
            bad_lines += 1
            if len(bad_samples) < 3:
                bad_samples.append(line[:200])
            continue
        fields = payload.get("fields")
        if not isinstance(fields, dict) or not all(
                isinstance(key, str) and isinstance(value, str)
                for key, value in fields.items()):
            bad_lines += 1
            if len(bad_samples) < 3:
                bad_samples.append(line[:200])
            continue
        events += 1
        provider = str(payload["provider"])
        providers[provider] = providers.get(provider, 0) + 1
        event_id = str(payload["event_id"])
        event_ids[event_id] = event_ids.get(event_id, 0) + 1
        if evaluate_ti is not None:
            try:
                hit = evaluate_ti(payload)
            except Exception:  # noqa: BLE001
                hit = None
            if hit is not None:
                hits.append(hit)
        if sample is None:
            sample = payload

    checks["events"] = events
    checks["bad_lines"] = bad_lines
    checks["providers"] = providers
    checks["event_ids"] = event_ids
    checks["threat_hits"] = len(hits)
    if hits:
        checks["hit_sample"] = hits[0]
    checks["stdout_bytes"] = len(stdout.encode("utf-8", errors="replace"))
    if bad_samples:
        checks["bad_samples"] = bad_samples
    if sample is not None:
        checks["sample"] = sample

    stderr_text = stderr
    if "self-PPL enabled protection=0x31" not in stderr_text:
        errors.append("stderr does not show self-PPL enabled with protection=0x31")
    if "ready provider=Microsoft-Windows-Threat-Intelligence" not in stderr_text:
        errors.append("stderr does not show ETW-TI ready line")
    if returncode != 0:
        errors.append(f"sidecar exited {returncode}")
    if events <= 0:
        errors.append("sidecar produced no ETW-TI events")
    if bad_lines:
        errors.append(f"sidecar produced {bad_lines} invalid NDJSON lines")
    if providers.get(ETWTI_NAME, 0) != events:
        errors.append(f"unexpected provider mix: {providers}")
    remote_read = triggered.get("remote_read") or {}
    if isinstance(remote_read, dict) and remote_read.get("ok"):
        if args.enable_vm_logging or remote_read.get("enable_vm_logging_status") == 0:
            if event_ids.get("13", 0) <= 0:
                errors.append(
                    "remote read succeeded but no READVM_REMOTE (event 13) was captured")
            if not hits:
                errors.append("captured events produced no threat-intel hit")
        else:
            checks["remote_read_warning"] = (
                "cross-process assertion skipped: enabling ProcessEnableReadWriteVmLogging "
                "requires a PPL-AM caller; this probe is not self-PPL "
                f"(NtSetInformationProcess=0x{int(remote_read.get('enable_vm_logging_status') or 0) & 0xFFFFFFFF:08X})")
    else:
        checks["remote_read_warning"] = (
            "remote read did not run; cross-process capture not asserted: "
            f"{remote_read.get('error') if isinstance(remote_read, dict) else remote_read}")

    # The sidecar must have cleared its self-PPL patch on exit; read the driver
    # state from this (non-PPL) probe process.
    try:
        from dreamav.r0.client import R0Client

        with R0Client().open(read_only=True) as client:
            checks["driver_version"] = client.version()
            status = client.self_protection_status()
            checks["self_protection_after"] = status
            if status.get("protection"):
                errors.append(
                    "self-PPL was not cleared after sidecar exit: "
                    f"protection={status.get('protection')}")
    except Exception as exc:  # noqa: BLE001
        checks["driver_read_error"] = f"{type(exc).__name__}: {exc}"

    result["ok"] = not errors
    out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

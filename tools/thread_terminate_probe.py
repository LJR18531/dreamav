"""Elevated probe for the DreamAV kernel thread-termination IOCTL.

The probe starts a disposable child with a worker thread, verifies the thread
belongs to the observed process, rejects a wrong process creation time, then
asks the driver to terminate the one thread. The process must remain alive.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.r0.client import R0Client  # noqa: E402

try:
    import psutil  # type: ignore[import-untyped]
except Exception:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

CHILD_CODE = r"""
import os, threading, time

def worker():
    while True:
        time.sleep(0.25)

thread = threading.Thread(target=worker, name="dreamav-thread-probe", daemon=True)
thread.start()
print(f"{os.getpid()} {thread.ident}", flush=True)
time.sleep(120)
"""


def _thread_ids(pid: int) -> list[int]:
    if psutil is None:
        return []
    try:
        return [int(item.id) for item in psutil.Process(pid).threads()]
    except Exception:  # noqa: BLE001
        return []


def _wait_thread_gone(pid: int, tid: int, timeout: float = 5.0) -> list[int]:
    deadline = time.monotonic() + timeout
    ids = _thread_ids(pid)
    while tid in ids and time.monotonic() < deadline:
        time.sleep(0.1)
        ids = _thread_ids(pid)
    return ids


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
        client = R0Client().open()
        checks["version"] = client.version()
        executable = getattr(sys, "_base_executable", "") or sys.executable
        child = subprocess.Popen(
            [executable, "-c", CHILD_CODE],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        line = (child.stdout.readline() if child.stdout else "").strip()
        fields = line.split()
        if len(fields) != 2 or not fields[0].isdigit() or not fields[1].isdigit():
            errors.append(f"child did not report PID/TID: {line!r}")
            return 1
        pid, tid = int(fields[0]), int(fields[1])
        checks["pid"] = pid
        checks["tid"] = tid
        checks["child_poll"] = child.poll()
        before = _thread_ids(pid)
        checks["threads_before"] = before
        if tid not in before:
            errors.append(f"worker TID {tid} not found before termination: {before}")
            return 1

        scanned = client.scan_process_memory(pid)
        checks["scan"] = {
            "ok": scanned.get("ok"),
            "scanned_regions": scanned.get("scanned_regions"),
            "create_time": scanned.get("create_time"),
            "ntstatus": scanned.get("ntstatus"),
            "denied": scanned.get("denied"),
        }
        create_time = int(scanned.get("create_time") or 0)
        if not create_time:
            errors.append("kernel scan did not return process create time")
            return 1

        mismatch = client.terminate_thread(
            pid, tid, process_create_time=create_time + 1)
        checks["mismatch"] = mismatch
        if mismatch.get("terminated"):
            errors.append("wrong process create time still terminated the thread")
        after_mismatch = _thread_ids(pid)
        checks["threads_after_mismatch"] = after_mismatch
        if tid not in after_mismatch:
            errors.append("worker thread disappeared after wrong-create-time request")

        terminated = client.terminate_thread(
            pid, tid, process_create_time=create_time)
        checks["terminate"] = terminated
        after = _wait_thread_gone(pid, tid)
        checks["threads_after"] = after
        if not terminated.get("terminated"):
            errors.append(f"kernel thread termination failed: {terminated.get('error')}")
        if tid in after:
            errors.append(f"worker TID {tid} still present after termination: {after}")
        if child.poll() is not None:
            errors.append("child process exited; thread termination should not kill the process")
        checks["child_poll_after"] = child.poll()
    except Exception as exc:  # noqa: BLE001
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

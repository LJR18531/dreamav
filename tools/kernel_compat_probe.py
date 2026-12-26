"""Verify DreamAVKernel 0.13.16 Win10-compatible / safe-stub behaviour.

Checks that the loaded driver:
  * reports 0.13.16 with self_protection/thread_terminate capabilities off;
  * keeps the ABI: GET/SET_SELF_PROTECTION and TERMINATE_THREAD return
    STATUS_NOT_SUPPORTED (0xC00000BB) instead of touching private EPROCESS
    fields or unexported kernel routines;
  * keeps the safe kernel paths working (object callbacks + protected PID list,
    status/version IOCTLs).

Run elevated (the control device grants write access to Administrators only).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dreamav.r0.client import R0Client  # noqa: E402

STATUS_NOT_SUPPORTED = 0xC00000BB


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="", help="write JSON report to this path")
    args = parser.parse_args()

    checks: dict[str, bool] = {}
    errors: list[str] = []
    report: dict[str, object] = {"checks": checks, "errors": errors}
    client = R0Client()
    try:
        client.open()
        version = client.version()
        report["version"] = version
        checks["driver_version_0_13_16"] = version.get("driver_version_text") == "0.13.16"
        checks["self_protection_capability_off"] = version.get("self_protection") is False
        checks["thread_terminate_capability_off"] = version.get("thread_terminate") is False
        checks["self_protection_ioctl_kept"] = version.get("self_protection_ioctl") is True
        checks["hash_capacity_bounded"] = (
            version.get("driver_hash_bounded") is True
            and version.get("driver_hash_max") == 65536)

        status = client.status()
        report["status"] = status
        checks["status_ok"] = int(status.get("protocol_version") or 0) == 1

        protection = client.protection_status()
        report["protection_status"] = protection
        checks["object_callbacks_registered"] = bool(
            protection.get("object_callbacks_registered")) and int(
            protection.get("callback_status") or 0) == 0

        sp_state = client.self_protection_status()
        report["self_protection_status"] = sp_state
        checks["self_protection_status_not_supported"] = (
            sp_state.get("ok") is False
            and int(sp_state.get("ntstatus") or 0) == STATUS_NOT_SUPPORTED
            and sp_state.get("applied") is False)
        sp_set = client.set_self_protection(True)
        report["self_protection_set"] = sp_set
        checks["self_protection_set_not_supported"] = (
            sp_set.get("ok") is False
            and int(sp_set.get("ntstatus") or 0) == STATUS_NOT_SUPPORTED
            and sp_set.get("applied") is False)

        terminate = client.terminate_thread(os.getpid(), threading.get_native_id())
        report["terminate_thread"] = terminate
        checks["terminate_thread_not_supported"] = (
            terminate.get("ok") is False and terminate.get("terminated") is False
            and int(terminate.get("ntstatus") or 0) == STATUS_NOT_SUPPORTED)

        # The existing handle-protection path must stay functional.
        client.clear_protected_processes()
        client.add_protected_process(os.getpid())
        after_add = client.protection_status()
        report["protection_after_add"] = after_add
        checks["protected_process_added"] = int(
            after_add.get("protected_processes") or 0) == 1
        client.clear_protected_processes()
        after_clear = client.protection_status()
        report["protection_after_clear"] = after_clear
        checks["protected_process_cleared"] = int(
            after_clear.get("protected_processes") or 0) == 0
    except Exception as exc:  # noqa: BLE001 - report every failure in JSON
        errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        try:
            client.close()
        except Exception:  # noqa: BLE001
            pass

    report["ok"] = bool(checks) and all(checks.values()) and not errors
    text = json.dumps(report, ensure_ascii=False, indent=2)
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

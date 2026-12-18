"""Experimental self-only PPL-like protection probe.

Run elevated with DreamAVKernel 0.13.10 loaded. The probe patches its own
EPROCESS protection byte, verifies it, then clears it. It never targets another
process. If the clear fails, the process exits, which also removes the patch.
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

from dreamav.r0.client import R0Client  # noqa: E402
from ctypes import wintypes  # noqa: E402

HELPER_CODE = r"""
import ctypes, json, os, sys, time
from ctypes import wintypes
pid = int(sys.argv[1])
flag = sys.argv[2]
out = sys.argv[3]
while not os.path.exists(flag):
    time.sleep(0.05)
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k.OpenProcess.restype = wintypes.HANDLE
k.CloseHandle.argtypes = [wintypes.HANDLE]
h = k.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
err = ctypes.get_last_error()
ok = bool(h)
if h:
    k.CloseHandle(h)
with open(out, "w", encoding="utf-8") as f:
    json.dump({"open_terminate": ok, "winerror": int(err)}, f)
"""


def _start_access_probe(pid: int, flag: Path, out: Path) -> subprocess.Popen[str]:
    executable = getattr(sys, "_base_executable", "") or sys.executable
    return subprocess.Popen(
        [executable, "-c", HELPER_CODE, str(pid), str(flag), str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    result: dict[str, object] = {"ok": False, "checks": {}, "errors": []}
    checks: dict[str, object] = result["checks"]  # type: ignore[assignment]
    errors: list[str] = result["errors"]  # type: ignore[assignment]
    client: R0Client | None = None
    access_proc: subprocess.Popen[str] | None = None
    try:
        client = R0Client().open()
        checks["version"] = client.version()
        before = client.self_protection_status()
        checks["before"] = before
        if before.get("applied"):
            errors.append("process unexpectedly already protected")

        access_flag = out_path.with_suffix(".access.flag")
        access_out = out_path.with_suffix(".access.json")
        access_proc = _start_access_probe(
            os.getpid(), access_flag, access_out)

        enabled = client.set_self_protection(True)
        checks["enable"] = enabled
        if not enabled.get("ok"):
            errors.append(f"enable failed: {enabled.get('error')}")
        after = client.self_protection_status()
        checks["after_enable"] = after
        if not after.get("applied"):
            errors.append("driver did not report self protection applied")
        if int(after.get("protection") or 0) != 0x31:
            errors.append(f"unexpected protection byte: {after.get('protection_hex')}")
        if int(after.get("signature_level") or 0) != 7:
            errors.append(f"unexpected signature level: {after.get('signature_level')}")
        if int(after.get("section_signature_level") or 0) != 7:
            errors.append(
                f"unexpected section signature level: {after.get('section_signature_level')}")

        access_flag.write_text("go", encoding="utf-8")
        deadline = time.monotonic() + 8.0
        while not access_out.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        if access_out.exists():
            access = json.loads(access_out.read_text(encoding="utf-8"))
            checks["access_probe"] = access
            if access.get("open_terminate"):
                errors.append("a non-PPL helper still opened PROCESS_TERMINATE")
            elif int(access.get("winerror") or 0) not in (5, 87):
                errors.append(
                    f"unexpected access denial error: {access.get('winerror')}")
        else:
            errors.append("access-denial helper did not produce a result")

        disabled = client.set_self_protection(False)
        checks["disable"] = disabled
        if not disabled.get("ok"):
            errors.append(f"disable failed: {disabled.get('error')}")
        final = client.self_protection_status()
        checks["after_disable"] = final
        if final.get("applied"):
            errors.append("self protection still applied after disable")
    except Exception as exc:  # noqa: BLE001
        import traceback

        errors.append(f"{type(exc).__name__}: {exc}")
        result["traceback"] = traceback.format_exc()
    finally:
        if access_proc is not None and access_proc.poll() is None:
            try:
                access_proc.kill()
            except Exception:  # noqa: BLE001
                pass
        try:
            for path in (out_path.with_suffix(".access.flag"),
                         out_path.with_suffix(".access.json")):
                path.unlink(missing_ok=True)
        except Exception:  # noqa: BLE001
            pass
        if client is not None:
            try:
                client.close()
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

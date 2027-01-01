"""Elevated smoke test for the live ETW sidecar.

Run with the repository's .venv python and a writable output path:
    python live_probe.py <dreamav-etw.exe> <out.json>

It starts the sidecar, forces one process start, stops via stdin EOF, then
checks that no DreamAV-ETW session remains.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from dreamav import etw_sidecar  # noqa: E402


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: live_probe.py <sidecar.exe> <out.json>", file=sys.stderr)
        return 2
    exe = Path(sys.argv[1])
    out = Path(sys.argv[2])
    events: list[dict[str, object]] = []
    errors: list[str] = []
    started = time.time()
    sidecar = etw_sidecar.LiveSidecar(
        events.append, on_error=errors.append, executable=exe, startup_timeout=8.0)
    ok = sidecar.start()
    start_status = sidecar.status()
    child = None
    if ok:
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(1.5)"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(5.0)
    stop_status = sidecar.stop(timeout=8.0)
    if child is not None:
        child.wait(timeout=10)
    time.sleep(5.0)
    try:
        query = subprocess.run(["logman", "query", "-ets"], capture_output=True,
                               text=True, timeout=30)
        all_sessions = [line.strip() for line in (query.stdout or "").splitlines()
                        if "DreamAV-ETW" in line]
    except Exception as exc:  # noqa: BLE001
        all_sessions = [f"logman query failed: {type(exc).__name__}: {exc}"]
    own_session = f"DreamAV-ETW-{start_status.get('pid', 0)}"
    residual = [line for line in all_sessions if own_session in line]
    other_sessions = [line for line in all_sessions if own_session not in line]
    process_starts = [event for event in events if str(event.get("event_id")) == "1"]
    payload = {
        "ok": bool(ok and stop_status.get("exit_code") == 0
                   and process_starts and not residual),
        "started": ok,
        "start_status": start_status,
        "stop_status": stop_status,
        "event_count": len(events),
        "process_start_count": len(process_starts),
        "errors": errors,
        "own_session": own_session,
        "residual_sessions": residual,
        "other_dreamav_sessions": other_sessions,
        "elapsed_s": round(time.time() - started, 2),
        "exe": str(exe),
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

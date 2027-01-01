"""Elevated probe for ProcessWatcher's real ETW backend.

    python guard_probe.py <dreamav-etw.exe> <out.json>
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from dreamav.guard.watchers import ProcessWatcher  # noqa: E402


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: guard_probe.py <sidecar.exe> <out.json>", file=sys.stderr)
        return 2
    exe = Path(sys.argv[1])
    out = Path(sys.argv[2])
    seen: list[tuple[str, int, str, str]] = []
    errors: list[str] = []
    stop = threading.Event()
    watcher = ProcessWatcher(
        lambda *args: seen.append(args), stop, include_system=True,
        on_error=errors.append, etw_mode="on", etw_executable=exe)
    watcher.start()
    time.sleep(1.0)
    child = subprocess.Popen([r"C:\Windows\System32\cmd.exe", "/c", "exit 0"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    child.wait(timeout=10)
    time.sleep(2.5)
    before_stop = watcher.status()
    watcher.stop()
    watcher.join(5.0)
    status = watcher.status()
    pid = int((status.get("etw") or {}).get("pid") or 0)
    own = f"DreamAV-ETW-{pid}"
    time.sleep(5.0)
    try:
        query = subprocess.run(["logman", "query", "-ets"], capture_output=True,
                               text=True, timeout=30)
        sessions = [line.strip() for line in (query.stdout or "").splitlines()
                    if "DreamAV-ETW" in line]
    except Exception as exc:  # noqa: BLE001
        sessions = [f"logman query failed: {type(exc).__name__}: {exc}"]
    residual = [line for line in sessions if own in line]
    payload = {
        "ok": bool(status.get("backend") == "etw" and seen and not residual),
        "backend_before_stop": before_stop.get("backend"),
        "backend_after_stop": status.get("backend"),
        "etw_events": status.get("etw_events"),
        "etw_error": status.get("etw_error"),
        "etw": status.get("etw"),
        "seen": [list(item) for item in seen[:20]],
        "seen_count": len(seen),
        "errors": errors,
        "own_session": own,
        "residual_sessions": residual,
        "other_sessions": [line for line in sessions if own not in line],
        "alive": status.get("alive"),
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

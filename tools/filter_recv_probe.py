"""Filter receive probe: does a connected broker receive any raw events?"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
OUT = ROOT / "artifacts" / "packtest"
OUT.mkdir(parents=True, exist_ok=True)


def log(message: str) -> None:
    print(message, flush=True)


def trigger() -> None:
    """Run the trigger from a child process so the broker's self-exclusion does not hide it."""
    time.sleep(2.0)
    directory = tempfile.mkdtemp(prefix="dreamav-trig-")
    helper = ROOT / "artifacts" / "packtest" / "trigger_helper.py"
    result = subprocess.run([sys.executable, str(helper), directory],
                            capture_output=True, text=True, timeout=30)
    log(f"helper rc={result.returncode} out={result.stdout.strip()!r} err={result.stderr.strip()!r}")
    log("trigger done")


def attempt(mode: str) -> None:
    from dreamav.r0.filter_client import FilterClient, FilterError

    log(f"--- mode={mode} pid={os.getpid()} ---")
    try:
        client = FilterClient().open()
    except FilterError as exc:
        log(f"connect failed: {exc}")
        return
    log("connected")
    threading.Thread(target=trigger, daemon=True).start()
    result: dict[str, object] = {}

    def reader() -> None:
        try:
            if mode == "sync":
                result["event"] = client.read_event()
            else:
                result["event"] = client.read_event(timeout=6.0)
        except TimeoutError:
            result["timeout"] = True
        except Exception as exc:  # noqa: BLE001
            result["error"] = f"{type(exc).__name__}: {exc}"

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    thread.join(12.0)
    if "event" in result:
        log(f"EVENT {result['event']}")
    elif result.get("timeout"):
        log("no event within 6s (timeout)")
    elif "error" in result:
        log(f"read error: {result['error']}")
    else:
        log("reader still blocked after 12s")
    try:
        from dreamav.r0.filter_client import filter_status

        log(f"filter_status {filter_status()}")
    except Exception as exc:  # noqa: BLE001
        log(f"status failed: {type(exc).__name__}: {exc}")
    client.close()


def main() -> None:
    out = OUT / "filter_recv_probe.log"
    with open(out, "w", encoding="utf-8") as handle:
        global log

        def log(message: str) -> None:  # noqa: F811
            handle.write(message + "\n")
            handle.flush()

        if len(sys.argv) > 1 and sys.argv[1] == "sync":
            attempt("sync")
        elif len(sys.argv) > 1 and sys.argv[1] == "timeout":
            attempt("timeout")
        else:
            attempt("sync")
            time.sleep(1.0)
            attempt("timeout")
    os._exit(0)


if __name__ == "__main__":
    main()

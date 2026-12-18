"""Try to execute a file and report whether the open was blocked or started."""
from __future__ import annotations

import subprocess
import sys
import time


def main() -> int:
    target = sys.argv[1]
    try:
        process = subprocess.Popen([target])
    except OSError as exc:
        print(f"BLOCKED winerror={getattr(exc, 'winerror', None)} {exc}")
        return 0
    print(f"STARTED pid={process.pid}")
    time.sleep(0.8)
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

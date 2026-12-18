"""Headless BrewTotal-only entry point.

This package intentionally contains only the local scan path:
- no R3 active defense (guard/WESP/R0/driver)
- no browser extension / malicious URL feed
- no CloudMirror or CloudMirror Pro / sandbox submission
"""

from __future__ import annotations

import multiprocessing
import os
import sys
from pathlib import Path


def main() -> int:
    multiprocessing.freeze_support()
    root = Path(sys.executable).resolve().parent
    os.environ.setdefault("DREAMAV_ROOT", str(root))
    from dreamav.protocol.brewtotal import run_server

    return int(run_server())


if __name__ == "__main__":
    raise SystemExit(main())

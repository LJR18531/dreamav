"""Headless BrewTotal-only entry point.

This package intentionally contains only the local scan path:
- no R3 active defense (guard/WESP/R0/driver)
- no browser extension / malicious URL feed
- no CloudMirror or CloudMirror Pro / sandbox submission
"""

from __future__ import annotations

import json
import multiprocessing
import os
import sys
from pathlib import Path


def main() -> int:
    try:
        multiprocessing.freeze_support()
        root = Path(sys.executable).resolve().parent
        os.environ.setdefault("DREAMAV_ROOT", str(root))
        from dreamav.protocol.brewtotal import run_server

        return int(run_server())
    except BaseException as exc:  # noqa: BLE001 - 启动期任何异常都不能把 traceback 打到 stderr
        if isinstance(exc, SystemExit):
            raise
        try:
            frame = {
                "engine_status": {
                    "code": "ERR_INITIALIZATION",
                    "message": f"Engine initialization failed: {type(exc).__name__}: {exc}",
                }
            }
            sys.stdout.write(json.dumps(frame, ensure_ascii=True, separators=(",", ":")) + "\n")
            sys.stdout.flush()
        except Exception:  # noqa: BLE001
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

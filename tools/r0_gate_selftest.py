"""Real-machine R0 execution-gate self-test (requires admin + loaded filter).

Only the exact ``--target`` path is denied; a control copy must still start.
Run from an elevated shell:

    .venv\\Scripts\\python.exe tools\\r0_gate_selftest.py
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dreamav.r0.client import dos_to_native_path  # noqa: E402
from dreamav.r0.file_broker import FileScanBroker, default_engine  # noqa: E402
from dreamav.r0.filter_client import filter_status  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="R0 定向执行门控自检")
    parser.add_argument("--out", default=str(ROOT / "artifacts" / "packtest" / "gate_selftest.log"))
    parser.add_argument("--exec-probe", default=str(Path(__file__).resolve().parent / "exec_probe.py"))
    args = parser.parse_args(argv)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    exec_probe = Path(args.exec_probe)
    if not exec_probe.exists():
        raise SystemExit(f"缺少 exec_probe.py: {exec_probe}")

    with open(out_path, "w", encoding="utf-8") as handle:
        def log(message: str) -> None:
            handle.write(message + "\n")
            handle.flush()

        directory = tempfile.mkdtemp(prefix="dreamav-gate-")
        target = os.path.join(directory, "gate_target.exe")
        control = os.path.join(directory, "control.exe")
        shutil.copyfile(os.path.join(os.environ["SystemRoot"], "System32", "notepad.exe"), target)
        shutil.copyfile(os.path.join(os.environ["SystemRoot"], "System32", "notepad.exe"), control)
        log(f"target={target} native={dos_to_native_path(target)}")
        log(f"control={control}")

        broker = FileScanBroker(default_engine, gate=True, deny_all=True,
                                deny_all_path=target, fail_closed=False)
        started = broker.start()
        log("start=" + json.dumps({k: started.get(k) for k in ("ok", "error")},
                                  ensure_ascii=False))
        ok = False
        try:
            if not started.get("ok"):
                log("broker start failed; aborting")
                return 1
            time.sleep(1.0)
            outcomes = {}
            for label, path in (("target", target), ("control", control)):
                result = subprocess.run([sys.executable, str(exec_probe), path],
                                        capture_output=True, text=True, timeout=30)
                text = result.stdout.strip()
                outcomes[label] = text
                log(f"{label}: rc={result.returncode} out={text!r} "
                    f"err={result.stderr.strip()[:200]!r}")
                time.sleep(0.5)
            status = filter_status()
            log("filter=" + json.dumps(status, ensure_ascii=False))
            broker_status = broker.status()
            log("counts=" + json.dumps(broker_status.get("counts", {}), ensure_ascii=False))
            ok = (outcomes.get("target", "").startswith("BLOCKED")
                  and outcomes.get("control", "").startswith("STARTED")
                  and status.get("blocked", 0) >= 1
                  and status.get("invalid_replies", 0) == 0)
            log(f"RESULT={'PASS' if ok else 'FAIL'}")
        finally:
            stopped = broker.stop()
            log("stop=" + json.dumps({k: stopped.get(k) for k in ("ok", "error", "warning")},
                                     ensure_ascii=False))
            shutil.rmtree(directory, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Smoke-test a built DreamAV.BrewTotal.exe over its NDJSON protocol.

Usage: python test_brewtotal_protocol.py <exe> [report.json]
Runs a batch of requests through one process, then EXIT. Does not modify source.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav import __version__ as DREAMAV_VERSION

EXPECTED_VERSION = os.environ.get("DREAMAV_EXPECTED_VERSION") or DREAMAV_VERSION


def req(task_id: str, path: str, *, target_type: str = "LOCAL_PATH", **options) -> str:
    payload = {
        "task_info": {"task_id": task_id},
        "target": {"type": target_type, "file_path": path, "file_name": Path(path).name},
        "scan_options": {
            "max_archive_depth": 4,
            "max_file_size_mb": 512,
            "enable_heuristics": True,
            "timeout_seconds": 180,
            **options,
        },
    }
    return json.dumps(payload, ensure_ascii=False)


def main() -> int:
    exe = Path(sys.argv[1]).resolve()
    report_path = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    assert exe.is_file(), exe

    lines = [
        req("t1", r"C:\Windows\System32\notepad.exe"),
        req("t2", r"D:\downloads\GhostDownloader\Archives\adocjdahfuiheoidnfjs\applogrs.dll"),
        req("t3", r"D:\downloads\GhostDownloader\Archives\adocjdahfuiheoidnfjs\adoc.exe"),
        req("t4", r"D:\does-not-exist\missing.exe"),
        req("t5", r"C:\Windows\System32\notepad.exe", target_type="URL"),
        "{not json",
        '{"command":"WHAT"}',
        "",
        '{"command":"EXIT"}',
    ]
    payload = "\n".join(lines) + "\n"

    t0 = time.time()
    proc = subprocess.Popen(
        [str(exe)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(exe.parent),
    )
    try:
        out, err = proc.communicate(payload, timeout=600)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        print("[timeout] killed after 600s")
        return 2
    elapsed = round(time.time() - t0, 1)

    frames = []
    for line in out.splitlines():
        line = line.strip().lstrip("\ufeff")
        if not line:
            continue
        try:
            frames.append(json.loads(line))
        except json.JSONDecodeError:
            print("[non-json stdout]", line[:200])

    checks = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    first = frames[0].get("engine_status", {}) if frames else {}
    check("startup engine_status", first.get("code") == "SUCCESS", str(first.get("message")))

    scans = [f for f in frames if "scan_result" in f]
    by_task = {str((f.get("target_info") or {}).get("task_id")): f for f in scans}
    check("notepad frame", "t1" in by_task, ", ".join(by_task))
    if "t1" in by_task:
        r = by_task["t1"]
        check("notepad verdict", r["scan_result"].get("verdict") == "Benign",
              str(r["scan_result"].get("verdict")))
        md = r.get("engine_metadata") or {}
        check("engine name", md.get("engine_name") == "DreamAV", str(md.get("engine_name")))
        check("engine version", md.get("engine_version") == EXPECTED_VERSION, str(md.get("engine_version")))
        check("scan_time_ms", isinstance(md.get("scan_time_ms"), int) and md["scan_time_ms"] > 0,
              str(md.get("scan_time_ms")))
    for tid, expect in (("t2", "Malware"), ("t3", "Undetected")):
        if tid in by_task:
            v = by_task[tid]["scan_result"].get("verdict")
            check(f"{tid} verdict", v == expect, str(v))
        else:
            check(f"{tid} frame", False, "missing sample or frame")

    status_codes = [(f.get("engine_status") or {}).get("code") for f in frames]
    check("missing file error frame", "ERR_" in " ".join(str(c) for c in status_codes),
          ", ".join(str(c) for c in status_codes))
    check("URL target rejected", any(
        "URL" in json.dumps(f, ensure_ascii=False) for f in frames), "")
    check("malformed json error", any(
        "ERR_INTERNAL" in json.dumps(f) and "Malformed" in json.dumps(f) for f in frames))
    check("unknown command error", any(
        "Unknown command" in json.dumps(f) for f in frames))
    check("exit accepted", any(
        "shutting down" in str((f.get("engine_status") or {}).get("message", "")).lower()
        for f in frames))
    check("process exit 0", proc.returncode == 0, str(proc.returncode))

    result = {"exe": str(exe), "elapsed_s": elapsed, "frames": len(frames),
              "checks": checks, "stderr_tail": err.splitlines()[-20:]}
    print(json.dumps(result, ensure_ascii=False, indent=2)[:8000])
    if report_path:
        report_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    failed = [c for c in checks if not c["ok"]]
    print(f"[summary] {len(checks) - len(failed)}/{len(checks)} passed, "
          f"{len(failed)} failed, {elapsed}s")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())

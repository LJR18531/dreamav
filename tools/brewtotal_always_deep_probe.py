# -*- coding: utf-8 -*-
"""验证 BrewTotal 打包 exe：平台下发 enable_heuristics=false 也不降档（始终极深最强）。

Usage: python tools/brewtotal_always_deep_probe.py <exe> [report.json]

检查点：
1. notepad.exe 在 enable_heuristics=false / true 下都是 Benign；
2. applogrs.dll（已知恶意样本）在 enable_heuristics=false / true 下都是 Malware；
3. 引擎日志 [deep] 行对 enable_heuristics=false 的任务仍记录 heuristics=True；
4. 扫描后包内不产生 data/cache（无扫描缓存）。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NOTEPAD = r"C:\Windows\System32\notepad.exe"
MAL = r"D:\downloads\GhostDownloader\Archives\adocjdahfuiheoidnfjs\applogrs.dll"


def req(task_id: str, path: str, *, enable_heuristics: bool) -> str:
    payload = {
        "task_info": {"task_id": task_id},
        "target": {"type": "LOCAL_PATH", "file_path": path, "file_name": Path(path).name},
        "scan_options": {
            "max_archive_depth": 4,
            "max_file_size_mb": 512,
            "enable_heuristics": enable_heuristics,
            "timeout_seconds": 180,
        },
    }
    return json.dumps(payload, ensure_ascii=False)


def main() -> int:
    exe = Path(sys.argv[1]).resolve()
    report_path = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    assert exe.is_file(), exe
    log_path = exe.parent / "data" / "logs" / "brewtotal-engine.log"
    log_before = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
    lines = [
        req("h0", NOTEPAD, enable_heuristics=False),
        req("h1", NOTEPAD, enable_heuristics=True),
        req("m0", MAL, enable_heuristics=False),
        req("m1", MAL, enable_heuristics=True),
        '{"command":"EXIT"}',
    ]
    t0 = time.time()
    proc = subprocess.Popen(
        [str(exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace", cwd=str(exe.parent),
    )
    out, err = proc.communicate("\n".join(lines) + "\n", timeout=600)
    elapsed = round(time.time() - t0, 1)
    frames = []
    for line in out.splitlines():
        line = line.strip().lstrip("\ufeff")
        if line:
            try:
                frames.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    by_task = {}
    for f in frames:
        if "scan_result" in f:
            tid = str((f.get("target_info") or {}).get("task_id"))
            by_task[tid] = f

    def verdict(tid):
        return (by_task.get(tid, {}).get("scan_result") or {}).get("verdict")

    def confidence(tid):
        return (by_task.get(tid, {}).get("scan_result") or {}).get("confidence")

    log_after = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
    new_log = log_after[len(log_before):]
    deep_lines = {}
    for line in new_log.splitlines():
        for tid in ("h0", "h1", "m0", "m1"):
            if f"task={tid} " in line and "[deep]" in line:
                deep_lines[tid] = line.strip()
    checks = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    check("startup engine_status",
          bool(frames) and frames[0].get("engine_status", {}).get("code") == "SUCCESS")
    check("notepad heur=false -> Benign", verdict("h0") == "Benign", str(verdict("h0")))
    check("notepad heur=true  -> Benign", verdict("h1") == "Benign", str(verdict("h1")))
    check("malware heur=false -> Malware", verdict("m0") == "Malware", str(verdict("m0")))
    check("malware heur=true  -> Malware", verdict("m1") == "Malware", str(verdict("m1")))
    check("notepad heur=false == heur=true confidence", confidence("h0") == confidence("h1") and confidence("h0") is not None,
          f"{confidence('h0')} vs {confidence('h1')}")
    check("malware heur=false == heur=true confidence", confidence("m0") == confidence("m1") and confidence("m0") is not None,
          f"{confidence('m0')} vs {confidence('m1')}")
    for tid in ("h0", "m0"):
        ln = deep_lines.get(tid, "")
        check(f"log task={tid} forced heuristics=True", "heuristics=True" in ln, ln[-120:])
    check("no data/cache created", not (exe.parent / "data" / "cache").exists())
    check("stderr empty", not err.strip(), err.strip()[-200:])
    check("process exit 0", proc.returncode == 0, str(proc.returncode))

    result = {
        "exe": str(exe), "elapsed_s": elapsed,
        "verdicts": {t: {"verdict": verdict(t), "confidence": confidence(t)} for t in ("h0", "h1", "m0", "m1")},
        "deep_log_lines": deep_lines,
        "checks": checks,
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if report_path:
        report_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    failed = [c for c in checks if not c["ok"]]
    print(f"[summary] {len(checks) - len(failed)}/{len(checks)} passed")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
"""主动防御性能基准：空闲 CPU、事件延迟、扫描吞吐、内存/线程、停止耗时。

用法：
    python tools/guard_bench.py                # 假引擎 100 个文件，10s 空闲
    python tools/guard_bench.py --real 5       # 真实引擎扫 5 个 notepad 副本
    python tools/guard_bench.py --idle 5 --files 50 --out data/tmp/bench.json
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import psutil  # noqa: E402

from dreamav.guard import Guard  # noqa: E402
from dreamav.scan.verdict import ScanResult, Verdict  # noqa: E402


class FakeEngine:
    def __init__(self) -> None:
        self.count = 0

    def scan_file(self, path):
        self.count += 1
        time.sleep(0.001)
        p = Path(path)
        return ScanResult(str(p), "e" * 64, p.stat().st_size, Verdict.SUSPICIOUS, 0.52, reasons=["bench"])


def cpu_seconds() -> float:
    times = psutil.Process().cpu_times()
    return float(times.user + times.system)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--idle", type=float, default=10.0)
    parser.add_argument("--files", type=int, default=100)
    parser.add_argument("--real", type=int, default=0)
    parser.add_argument("--idle-process", action="store_true",
                        help="空闲基准也开启进程监控（用户新开程序会触发真实扫描，CPU 会偏高）")
    parser.add_argument("--out", default="data/tmp/guard_bench.json")
    args = parser.parse_args()

    root = Path(tempfile.mkdtemp(prefix="dreamav_bench_"))
    drop = root / "drop"
    drop.mkdir()
    real_source = None
    if args.real:
        real_source = Path(os.environ.get("SystemRoot") or r"C:\Windows") / "System32" / "notepad.exe"
        files = max(1, args.real)
        engine = None
    else:
        files = max(1, args.files)
        engine = FakeEngine()

    def engine_factory():
        if engine is not None:
            return engine
        from dreamav.scan.engine import ScanEngine

        return ScanEngine()

    guard = Guard({
        "mode": "monitor", "dirs": [str(drop)], "file": True, "autostart": True,
        "process": bool(args.idle_process), "registry": True, "services": True, "tasks": True,
        "browser": True, "hardening": "alert", "self_protection": False,
        "baseline_scan": False, "process_interval": 1.0,
    }, engine_factory=engine_factory, data_dir=root / "data")

    result: dict[str, object] = {"files": files, "real_engine": bool(args.real)}
    started = time.perf_counter()
    state = guard.start()
    result["startup_s"] = round(time.perf_counter() - started, 3)
    result["start_ok"] = bool(state.get("ok"))
    if not state.get("ok"):
        result["error"] = state.get("error")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1

    try:
        # 等引擎预加载完成，避免把模型加载算进空闲 CPU
        warmup_started = time.perf_counter()
        while time.perf_counter() - warmup_started < 60.0:
            status = guard.status()
            if status.get("scan", {}).get("engine_ready") or status.get("scan", {}).get("engine_error"):
                break
            time.sleep(0.1)
        result["engine_load_s"] = round(time.perf_counter() - warmup_started, 2)
        result["engine_ready"] = bool(guard.status().get("scan", {}).get("engine_ready"))
        time.sleep(1.0)  # 让订阅线程/预热线程稳定，空闲 CPU 只测稳态
        cpu_before = cpu_seconds()
        wall_before = time.perf_counter()
        time.sleep(max(0.0, args.idle))
        cpu_after = cpu_seconds()
        wall_after = time.perf_counter()
        idle_wall = wall_after - wall_before
        idle_cpu = cpu_after - cpu_before
        result["idle_s"] = round(idle_wall, 2)
        result["idle_cpu_s"] = round(idle_cpu, 3)
        result["idle_cpu_percent"] = round(idle_cpu / idle_wall * 100.0, 2) if idle_wall else 0.0
        status = guard.status()
        result["idle_rss_mb"] = status.get("performance", {}).get("rss_mb", 0)
        result["idle_threads"] = status.get("performance", {}).get("threads", 0)
        result["file_roots"] = len(status.get("watchers", {}).get("file", {}).get("roots", []))
        result["registry_keys"] = status.get("watchers", {}).get("registry", {}).get("active", 0)

        # 负载：连续落盘，记录首个事件延迟与吞吐
        created: dict[str, float] = {}
        cpu_before = cpu_seconds()
        load_started = time.perf_counter()
        for index in range(files):
            path = drop / f"sample_{index}.exe"
            created[str(path).lower()] = time.time()
            if real_source is not None:
                shutil.copyfile(real_source, path)
            else:
                path.write_bytes(b"MZ" + bytes(1024 + index % 128))
        queue_max = 0
        latency: list[float] = []
        deadline = time.time() + max(20.0, files * 0.4)
        seen: set[str] = set()
        while time.time() < deadline:
            status = guard.status()
            queue_max = max(queue_max, int(status.get("scan", {}).get("queue", 0)))
            for event in guard.events(500):
                path = str(event.get("path") or "").lower()
                if path in created and path not in seen and event.get("verdict"):
                    seen.add(path)
                    latency.append((time.time() - created[path]) * 1000.0)
            counts = status.get("counts", {})
            if len(seen) >= files or int(counts.get("scanned", 0)) >= files:
                break
            time.sleep(0.05)
        load_wall = time.perf_counter() - load_started
        cpu_after = cpu_seconds()
        result["load_s"] = round(load_wall, 2)
        result["load_cpu_percent"] = round((cpu_after - cpu_before) / load_wall * 100.0, 2) if load_wall else 0.0
        result["scanned"] = int(guard.status().get("counts", {}).get("scanned", 0))
        result["seen_events"] = len(seen)
        result["latency_avg_ms"] = round(sum(latency) / len(latency), 1) if latency else guard.status().get("scan", {}).get("avg_latency_ms")
        result["latency_max_ms"] = round(max(latency), 1) if latency else None
        result["queue_max"] = queue_max
        result["dropped"] = int(guard.status().get("counts", {}).get("dropped", 0))
        result["scan_queue_final"] = int(guard.status().get("scan", {}).get("queue", 0))
        result["cache_entries"] = int(guard.status().get("scan", {}).get("cache_entries", 0))
        audit = guard.status().get("audit", {})
        result["log_lines"] = int(audit.get("log_lines", 0))
        result["log_filtered"] = int(audit.get("log_filtered", 0))
        result["log_pending"] = int(audit.get("log_pending", 0))
        result["log_size_kb"] = round(float(audit.get("log_size", 0)) / 1024.0, 1)
    finally:
        stop_started = time.perf_counter()
        guard.stop()
        result["stop_s"] = round(time.perf_counter() - stop_started, 3)
        try:
            shutil.rmtree(root, ignore_errors=True)
        except OSError:
            pass

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

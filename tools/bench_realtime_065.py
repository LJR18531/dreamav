"""0.65.0 实时快扫直通 C ABI 微基准（真实本机文件，非合成计时）。

对比同一份 ``realtime.rs`` 扫描逻辑的两条调用路径：
- 旧路径：``rust_core.call("realtime.scan"/"realtime.scan_handle")``，
  请求与结果都经过通用 JSON 包装与反序列化；
- 新路径：``dreamav_realtime_scan_path`` / ``dreamav_realtime_scan_handle``
  直通 C ABI，只返回一层结果 JSON。

用法：``.venv\\Scripts\\python.exe tools\\bench_realtime_065.py``
结果写入 ``docs/realtime_bench_065.json``。
"""
from __future__ import annotations

import json
import msvcrt
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dreamav import rust_core  # noqa: E402

RESULT_PATH = ROOT / "docs" / "realtime_bench_065.json"


def _percentile(samples: list[float], pct: float) -> float:
    ordered = sorted(samples)
    if not ordered:
        return 0.0
    index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * pct))))
    return ordered[index]


def _measure(fn, iterations: int, warmup: int = 20) -> dict:
    for _ in range(warmup):
        fn()
    samples: list[float] = []
    for _ in range(iterations):
        started = time.perf_counter_ns()
        fn()
        samples.append((time.perf_counter_ns() - started) / 1000.0)
    return {
        "iterations": iterations,
        "median_us": round(statistics.median(samples), 2),
        "mean_us": round(statistics.fmean(samples), 2),
        "p90_us": round(_percentile(samples, 0.90), 2),
        "min_us": round(min(samples), 2),
    }


def main() -> dict:
    if not rust_core.available():
        raise SystemExit(f"Rust 核心不可用: {rust_core.load_error()}")
    funcs = rust_core._functions
    if not funcs.get("realtime_scan_path") or not funcs.get("realtime_scan_handle"):
        raise SystemExit("当前 DLL 未导出直通实时快扫 C ABI，请先 cargo build --release --offline")

    workdir = Path(tempfile.mkdtemp(prefix="dreamav_rt065_"))
    small = workdir / "small.exe"
    medium = workdir / "medium.exe"
    try:
        header = b"MZ" + b"dreamav-0.65-direct-abi-benchmark\x00" * 16
        small.write_bytes(header + b"\x00" * (64 * 1024 - len(header)))
        with open(medium, "wb") as handle:
            handle.write(header)
            remaining = 17 * 1024 * 1024 - len(header)
            chunk = b"\x00" * (1024 * 1024)
            while remaining > 0:
                piece = chunk if remaining >= len(chunk) else chunk[:remaining]
                handle.write(piece)
                remaining -= len(piece)
        small_size = small.stat().st_size
        medium_size = medium.stat().st_size
        os_handle = os.open(small, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        try:
            raw_handle = msvcrt.get_osfhandle(os_handle)
            small_direct = _measure(lambda: rust_core.realtime_scan(small), 400)
            small_json = _measure(
                lambda: rust_core.call("realtime.scan", path=str(small)), 400)
            handle_direct = _measure(
                lambda: rust_core.realtime_scan_handle(
                    raw_handle, small, expected_size=small_size), 400)
            handle_json = _measure(
                lambda: rust_core.call(
                    "realtime.scan_handle", handle=raw_handle, path=str(small),
                    expected_size=small_size), 400)
        finally:
            os.close(os_handle)
        medium_direct = _measure(lambda: rust_core.realtime_scan(medium), 5, warmup=1)
        medium_json = _measure(
            lambda: rust_core.call("realtime.scan", path=str(medium)), 5, warmup=1)
        payload = {
            "tool": "tools/bench_realtime_065.py",
            "date": "2026-12-31",
            "note": "真实本机基准；不同轮次机器负载会造成波动，所有样本均为实测。",
            "small_file_bytes": small_size,
            "medium_file_bytes": medium_size,
            "path_scan_small_direct": small_direct,
            "path_scan_small_json": small_json,
            "path_scan_small_saved_us": round(small_json["median_us"] - small_direct["median_us"], 2),
            "handle_scan_small_direct": handle_direct,
            "handle_scan_small_json": handle_json,
            "handle_scan_small_saved_us": round(handle_json["median_us"] - handle_direct["median_us"], 2),
            "path_scan_medium_direct": medium_direct,
            "path_scan_medium_json": medium_json,
            "path_scan_medium_saved_ms": round(
                (medium_json["median_us"] - medium_direct["median_us"]) / 1000.0, 2),
        }
        RESULT_PATH.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return payload
    finally:
        for path in (small, medium):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        try:
            workdir.rmdir()
        except OSError:
            pass


if __name__ == "__main__":
    print(json.dumps(main(), ensure_ascii=False, indent=2))

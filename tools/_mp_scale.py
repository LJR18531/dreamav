"""测量本机 multiprocessing 的并行扩展天花板（纯 CPU 任务基线）。"""

from __future__ import annotations

import os
import time
from concurrent.futures import ProcessPoolExecutor


def work(n: int) -> int:
    total = 0
    for i in range(n):
        total += i * i
    return total


def main() -> None:
    n = 3_000_000
    started = time.perf_counter()
    work(n)
    single = time.perf_counter() - started
    print(f"纯 CPU 单任务: {single:.3f}s | CPU 逻辑核 {os.cpu_count()}")

    for workers in (2, 4, 8, 12):
        started = time.perf_counter()
        with ProcessPoolExecutor(max_workers=workers) as pool:
            list(pool.map(work, [n] * workers))
        elapsed = time.perf_counter() - started
        print(f"  {workers:2d} 进程: {elapsed:.3f}s → 相对单任务加速 {single * workers / elapsed:.2f}×")


if __name__ == "__main__":
    main()

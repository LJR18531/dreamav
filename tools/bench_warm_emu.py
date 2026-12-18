"""对比「每次 spawn 拆解」与「常驻拆解 worker」的真实耗时。

构造一个 PyInstaller CArchive（内层 PE + 文本），从文件中运行（Windows spawn
需要可导入的 __main__），分别测：
  1. 每次新建 Process 的一次性路径（旧行为）；
  2. WarmEmuWorker 的第一次（含启动）和后续复用。

用法：
  .venv\\Scripts\\python.exe tools/bench_warm_emu.py
"""

from __future__ import annotations

import argparse
import multiprocessing as mp
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.packers.emu_pool import WarmEmuWorker  # noqa: E402
from dreamav.packers.emu_worker import run_worker  # noqa: E402
from tests.test_pyinstaller_installer import build_archive, fake_pe  # noqa: E402


def _one_shot(path: str, options: dict[str, Any], timeout: float) -> dict[str, Any] | None:
    ctx = mp.get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=run_worker, args=(path, options, child), daemon=True)
    proc.start()
    child.close()
    payload: dict[str, Any] | None = None
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if parent.poll(0.2):
                payload = parent.recv()
                break
            if not proc.is_alive():
                break
    finally:
        try:
            if proc.is_alive():
                proc.terminate()
            proc.join(2.0)
        except Exception:
            pass
        try:
            parent.close()
        except Exception:
            pass
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="常驻拆解 worker 基准")
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    data = build_archive([
        ("a.exe", fake_pe(b"a"), True, b"b"),
        ("readme.txt", b"hello " * 300, False, b"b"),
    ])
    options = {"mode": "enzyme", "installer_inner_workers": 2,
               "installer_all_files_model": True}
    with tempfile.TemporaryDirectory(prefix="dreamav-warm-bench-") as tmp:
        sample = Path(tmp) / "sample.exe"
        sample.write_bytes(data)
        print(f"样本 {len(data):,} 字节，{args.runs} 次请求")
        for index in range(2):
            started = time.perf_counter()
            payload = _one_shot(str(sample), options, 120)
            print(f"one-shot[{index}] {time.perf_counter() - started:.3f}s "
                  f"ok={bool(payload and payload.get('error') is None)}")
        worker = WarmEmuWorker()
        try:
            for index in range(max(1, args.runs)):
                started = time.perf_counter()
                payload = worker.request(str(sample), options, 120)
                print(f"warm[{index}] {time.perf_counter() - started:.3f}s "
                      f"ok={bool(payload and payload.get('error') is None)}")
            print("worker", worker.status())
        finally:
            worker.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

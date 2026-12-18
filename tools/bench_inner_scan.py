"""安装包内层全量喂模型的并行度基准（开发工具，不参与运行时）。

构造 48 个 PE + 48 个文本条目的 PyInstaller CArchive，分别用 1/4/8 个线程
跑 ``_run_installer_scan``；输出真实耗时与内层统计，供 docs/INSTALLERS.md
引用。每个线程数跑两遍，第一遍含模型冷启动，第二遍是热态。

用法：
  .venv\\Scripts\\python.exe tools/bench_inner_scan.py
  .venv\\Scripts\\python.exe tools/bench_inner_scan.py --entries 96 --workers 1 4 8
"""

from __future__ import annotations

import argparse
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.packers.emu_worker import _run_installer_scan  # noqa: E402
from tests.test_pyinstaller_installer import build_archive, fake_pe  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="安装包内层并行扫描基准")
    parser.add_argument("--entries", type=int, default=48, help="PE/文本各多少个")
    parser.add_argument("--workers", type=int, nargs="+", default=[1, 4, 8])
    args = parser.parse_args()
    count = max(1, min(400, int(args.entries)))
    entries = []
    for index in range(count):
        entries.append((f"tools/tool{index:03d}.exe",
                        fake_pe(f"inner-{index}".encode()), True, b"b"))
        entries.append((f"docs/readme{index:03d}.txt",
                        (f"hello {index} " * 200).encode(), False, b"b"))
    data = build_archive(entries)
    print(f"构造 {len(entries)} 个内层条目，CArchive {len(data):,} 字节")
    for workers in args.workers:
        times = []
        for run in range(2):
            started = time.perf_counter()
            with tempfile.TemporaryDirectory(prefix="dreamav-bench-") as work:
                report, inner = _run_installer_scan(data, {
                    "temp_dir": work,
                    "installer_inner_workers": int(workers),
                    "installer_all_files_model": True,
                })
            elapsed = time.perf_counter() - started
            times.append(elapsed)
            scan = report.get("installer_scan") or {}
            print(f"workers={workers} run={run} {elapsed:.3f}s "
                  f"模型喂入={scan.get('model_fed')} 条目={scan.get('entry_total')}")
        print(f"workers={workers} 热态={times[1]:.3f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

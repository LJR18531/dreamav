"""多进程扫描基准：单进程 vs N 进程。

用法：
    python tools/bench_parallel.py [文件数] [进程数]
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.config import PROJECT_ROOT, load_config
from dreamav.scan.engine import ScanEngine
from dreamav.scan.parallel import default_processes, scan_files_parallel


def collect(limit: int) -> list[Path]:
    roots = [Path(r"C:\Windows\System32"), Path(r"C:\Windows\SysWOW64")]
    files: list[Path] = []
    for root in roots:
        if not root.exists():
            continue
        for path in sorted(root.glob("*.dll")):
            files.append(path)
            if len(files) >= limit:
                return files
    return files


def main() -> int:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    processes = int(sys.argv[2]) if len(sys.argv) > 2 else default_processes()
    files = collect(limit)
    print(f"[基准] {len(files)} 个系统 DLL，进程数 {processes}（CPU {__import__('os').cpu_count()}）")

    config = load_config()
    options = {"cnn": False, "yara": True, "enzyme": True, "tree": True}

    # 单进程
    engine = ScanEngine(config, use_cnn=False, use_yara=True, use_enzyme=True)
    started = time.perf_counter()
    single = [engine.scan_file(p) for p in files]
    single_time = time.perf_counter() - started
    print(f"[单进程] {single_time:.2f}s → {len(files) / single_time:.1f} 文件/秒")

    # 多进程
    started = time.perf_counter()
    multi = scan_files_parallel(
        [str(p) for p in files],
        project_root=str(PROJECT_ROOT),
        processes=processes,
        options=options,
    )
    multi_time = time.perf_counter() - started
    print(f"[多进程] {multi_time:.2f}s → {len(files) / multi_time:.1f} 文件/秒")
    if multi_time > 0:
        print(f"[提速] {single_time / multi_time:.2f}×")

    # 一致性：两边的判定必须一致（分数按 to_dict 的 6 位精度比较）
    single_by_path = {r.path: r for r in single}
    mismatched = 0
    for item in multi:
        ref = single_by_path.get(item.path)
        if ref is None:
            continue
        if ref.verdict.value != item.verdict.value:
            mismatched += 1
        elif abs(round(ref.score, 6) - round(item.score, 6)) > 1e-9:
            mismatched += 1
    print(f"[一致性] 结果 {len(multi)} 条，与单进程不一致 {mismatched} 条")
    return 0 if mismatched == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

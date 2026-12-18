"""对比 worker 生命周期 200 vs 2000 对长扫描吞吐的影响（同一批文件）。"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.config import PROJECT_ROOT
from dreamav.scan.parallel import scan_files_parallel


def collect(limit: int) -> list[str]:
    roots = [Path(r"C:\Windows\System32"), Path(r"C:\Windows\SysWOW64")]
    out: list[str] = []
    seen: set[str] = set()
    for root in roots:
        if not root.exists():
            continue
        for p in sorted(root.glob("*.dll")):
            key = str(p).lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(str(p))
            if len(out) >= limit:
                return out
    return out


def main() -> int:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 2400
    workers = int(sys.argv[2]) if len(sys.argv) > 2 else 8
    files = collect(n)
    print(f"files={len(files)} workers={workers}", flush=True)
    opts = {"cnn": False, "yara": True, "enzyme": True, "tree": True}
    results = {}
    for life in (200, 2000):
        t0 = time.perf_counter()
        rows = scan_files_parallel(
            files, project_root=str(PROJECT_ROOT), processes=workers,
            options=opts, max_tasks_per_child=life,
        )
        dt = time.perf_counter() - t0
        results[life] = {r.path: (r.verdict.value, round(float(r.score), 6)) for r in rows}
        print(f"life={life}: {dt:.2f}s  {len(rows)/dt:.2f} files/s", flush=True)
    common = set(results[200]) & set(results[2000])
    mismatch = sum(1 for p in common if results[200][p] != results[2000][p])
    print(f"parity: common={len(common)} mismatch={mismatch}", flush=True)
    return 0 if mismatch == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

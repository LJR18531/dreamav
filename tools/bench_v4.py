"""v4 性能基准：单文件延迟 + 多进程吞吐。

为什么单独写一个：``bench_parallel.py`` 为了测「特征提取的多核扩展」把 CNN 关了，
而用户感知的是**完整引擎**（树 + CNN + YARA + Enzyme）的墙钟时间。这里测完整路径。

输出：
- 良性系统 DLL 的单文件 p50/p95（含冷启动后的稳定值）
- 多进程吞吐与提速比
- 恶意样本（zip 内条目）的单样本耗时
"""

from __future__ import annotations

import statistics
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import torch  # noqa: E402

from dreamav.config import PROJECT_ROOT as ROOT  # noqa: E402
from dreamav.config import load_config  # noqa: E402
from dreamav.data.corpus import load_manifest, read_sample  # noqa: E402
from dreamav.scan.engine import ScanEngine  # noqa: E402
from dreamav.scan.parallel import scan_files_parallel  # noqa: E402


def collect(limit: int) -> list[Path]:
    out: list[Path] = []
    for root in (Path(r"C:\Windows\System32"), Path(r"C:\Windows\SysWOW64")):
        if not root.exists():
            continue
        for p in sorted(root.glob("*.dll")):
            out.append(p)
            if len(out) >= limit:
                return out
    return out


def main() -> int:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    procs = int(sys.argv[2]) if len(sys.argv) > 2 else 8
    files = collect(limit)
    engine = ScanEngine(load_config())
    print(f"[基准] {len(files)} 个系统 DLL；torch 线程 {torch.get_num_threads()}；"
          f"mali≠{engine.config.malicious_threshold} 可疑 {engine.config.suspicious_threshold}")

    # 预热（模型/规则首次使用有一次性开销）
    for p in files[:5]:
        engine.scan_file(p)
    engine._cache.clear()

    t0 = time.perf_counter()
    for p in files:
        engine.scan_file(p)
    single = time.perf_counter() - t0
    print(f"[单进程·全引擎] {single:.2f}s → {len(files)/single:.1f} 文件/秒，"
          f"平均 {single/len(files)*1000:.1f} ms/文件")

    t0 = time.perf_counter()
    multi = scan_files_parallel(
        [str(p) for p in files],
        project_root=str(ROOT),
        processes=procs,
        options={"cnn": True, "yara": True, "enzyme": True, "tree": True},
    )
    mt = time.perf_counter() - t0
    print(f"[多进程×{procs}] {mt:.2f}s → {len(multi)/mt:.1f} 文件/秒，提速 {single/mt:.2f}×")

    # 结果一致性（抽样 60 个，避免重复扫描全部文件）
    ref = {r.path: r for r in multi}
    diff = 0
    sample_files = files[:60]
    for p in sample_files:
        r = engine.scan_file(p)
        m = ref.get(str(p))
        if m is None or m.verdict.value != r.verdict.value or abs(round(m.score, 6) - round(r.score, 6)) > 1e-9:
            diff += 1
    print(f"[一致性] 抽查 {len(sample_files)} 个文件，与多进程结果不一致 {diff} 个")

    # 恶意样本延迟
    samples = [s for s in load_manifest() if s.label == 1][:20]
    times = []
    for s in samples:
        try:
            data = read_sample(s, max_bytes=8 * 1024 * 1024)
        except Exception:
            continue
        t0 = time.perf_counter()
        engine.scan_bytes(data, label=s.locator.split("::")[-1])
        times.append((time.perf_counter() - t0) * 1000)
    if times:
        times.sort()
        print(f"[恶意样本] {len(times)} 个：p50 {statistics.median(times):.1f} ms，"
              f"p95 {times[int(len(times)*0.95)]:.1f} ms，平均 {statistics.mean(times):.1f} ms")
    return 0 if diff == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

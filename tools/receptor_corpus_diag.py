"""云镜（Receptor）语料诊断 / 前后对比脚本。

用途：在固定种子的「恶意样本 + 系统 DLL」子集上跑 ``receptor.analyze``，统计
停止原因、行为评分分布、未建模 API、时间线/行为链数量，用于数据驱动地找
模拟器缺口与评估改动（见 docs/RECEPTOR_UPGRADE_20261219.md）。

用法（在项目根目录）::

    python tools/receptor_corpus_diag.py --out diag_after.json
    python tools/receptor_corpus_diag.py --mal 120 --sys32 60 --syswow64 60 --budget 1.5 --workers 8

恶意样本来自 ``dreamav.data.corpus.load_manifest()``（取 label==1 并按种子打乱）；
两个系统 DLL 子集来自 ``C:\\Windows\\System32``（x64）与 ``C:\\Windows\\SysWOW64``（32 位）。
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import random
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MAX_SAMPLE_BYTES = 32 * 1024 * 1024


def run_one(task: tuple[str, object, int, float]) -> dict:
    from dreamav.data.corpus import read_sample
    from dreamav.scan.receptor import analyze

    kind, payload, idx, budget_seconds = task
    started = time.perf_counter()
    try:
        if kind == "mal":
            data = read_sample(payload, max_bytes=MAX_SAMPLE_BYTES)
            name = Path(payload.locator.split("::")[-1]).name or "sample.exe"
            locator = payload.locator
        else:
            data = Path(str(payload)).read_bytes()
            name = Path(str(payload)).name
            locator = str(payload)
        res = analyze(data, budget={"max_seconds": budget_seconds}, name=name)
        d = res.to_dict()
        d["kind"] = kind
        d["idx"] = idx
        d["locator"] = locator
        d["wall_ms"] = round((time.perf_counter() - started) * 1000, 1)
        d["unmodeled_full"] = dict(res.unmodeled_apis)
        d["n_chains"] = len(res.chains)
        d["n_timeline"] = len(res.timeline)
        return d
    except Exception as exc:  # noqa: BLE001 - 单个样本失败不影响整轮统计
        return {
            "kind": kind, "idx": idx, "locator": str(getattr(payload, "locator", payload)),
            "error": f"{type(exc).__name__}: {exc}", "emulated": False,
            "stopped_reason": "load_error", "score": 0.0, "unmodeled_full": {},
            "n_chains": 0, "n_timeline": 0,
        }


def _pick_dlls(dirname: str, limit: int, seed: int) -> list[str]:
    paths: list[str] = []
    for path in glob.glob(os.path.join(dirname, "*.dll")):
        try:
            size = os.path.getsize(path)
        except OSError:
            continue
        if 4096 < size < 64 * 1024 * 1024:
            paths.append(path)
    random.Random(seed).shuffle(paths)
    return paths[:limit]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="云镜（Receptor）语料诊断")
    parser.add_argument("--seed", type=int, default=20261114)
    parser.add_argument("--mal", type=int, default=120, help="恶意样本数（来自 corpus manifest）")
    parser.add_argument("--sys32", type=int, default=60, help="System32(x64) DLL 数")
    parser.add_argument("--syswow64", type=int, default=60, help="SysWOW64(32 位) DLL 数")
    parser.add_argument("--budget", type=float, default=1.5, help="单样本模拟预算秒数")
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--out", type=str, default="", help="结果 JSON 路径（默认 diag_receptor_out.json）")
    parser.add_argument("--quiet", action="store_true", help="只写 JSON，不打印摘要")
    args = parser.parse_args(argv)

    tasks: list[tuple[str, object, int, float]] = []
    if args.mal > 0:
        from dreamav.data.corpus import load_manifest

        malicious = [s for s in load_manifest() if s.label == 1]
        random.Random(args.seed + 3).shuffle(malicious)
        tasks += [("mal", s, i, args.budget) for i, s in enumerate(malicious[: args.mal])]
    if args.sys32 > 0:
        tasks += [("s32", p, i, args.budget) for i, p in enumerate(
            _pick_dlls(r"C:\Windows\System32", args.sys32, args.seed + 4))]
    if args.syswow64 > 0:
        tasks += [("s64", p, i, args.budget) for i, p in enumerate(
            _pick_dlls(r"C:\Windows\SysWOW64", args.syswow64, args.seed + 5))]

    rows: list[dict] = []
    started = time.perf_counter()
    with ProcessPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = [pool.submit(run_one, task) for task in tasks]
        for done, future in enumerate(as_completed(futures), 1):
            try:
                rows.append(future.result())
            except Exception as exc:  # noqa: BLE001
                rows.append({"kind": "?", "error": f"{type(exc).__name__}: {exc}", "stopped_reason": "worker_error"})
            if not args.quiet and done % 30 == 0:
                print(f"  {done}/{len(tasks)} done, {time.perf_counter() - started:.1f}s", flush=True)

    out = Path(args.out) if args.out else Path(__file__).with_name("diag_receptor_out.json")
    out.write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")

    if args.quiet:
        return 0
    for kind in ("mal", "s32", "s64"):
        group = [r for r in rows if r.get("kind") == kind]
        if not group:
            continue
        print(f"\n=== {kind} n={len(group)} ===")
        stop = Counter()
        for r in group:
            sr = str(r.get("stopped_reason") or "")
            stop["exception" if sr.startswith("exception:") else sr] += 1
        print("stopped_reason:", stop.most_common(12))
        print(
            f"emulated {sum(1 for r in group if r.get('emulated'))}/{len(group)}; "
            f"scores>=0.5: {sum(1 for r in group if (r.get('score') or 0) >= 0.5)}; "
            f">=0.6: {sum(1 for r in group if (r.get('score') or 0) >= 0.6)}; "
            f"chains>0: {sum(1 for r in group if r.get('n_chains'))}; "
            f"timeline>0: {sum(1 for r in group if r.get('n_timeline'))}; "
            f"mean elapsed {sum((r.get('elapsed_ms') or 0) for r in group) / len(group):.0f}ms"
        )
        cats = Counter()
        for r in group:
            for c in (r.get("active_categories") or []):
                cats[c] += 1
        print("active categories:", cats.most_common())
        unmod = Counter()
        for r in group:
            for k, v in (r.get("unmodeled_full") or {}).items():
                unmod[k.split(":", 1)[-1]] += v
        print("top unmodeled:", unmod.most_common(20))
    print(f"\ntotal wall {time.perf_counter() - started:.1f}s -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
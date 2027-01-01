"""MoleBox v2.3X 脱壳真实评估（wave10 新语料，10 条）。

走正式接口 ``packer_expand.extra_unpack_detailed``（enyme 生产路径用的就是它），
每个样本记录：候选数、是否 strict-OEP 验证、OEP 节/差异、复扫 verdict、耗时。
不执行样本，只在 unicorn 进程内模拟。
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

INDEX = ROOT / "data/reports/_wave10_packer_index.json"
MANIFEST = ROOT / "data/corpus/manifest_wave10_mal.csv"
OUT_JSON = ROOT / "data/reports/_molebox_unpack_eval.json"
OUT_MD = ROOT / "data/reports/_molebox_unpack_eval.md"

_SCAN = None


def _scan(data: bytes) -> str:
    global _SCAN
    if _SCAN is None:
        from dreamav.scan.engine import ScanEngine

        _SCAN = ScanEngine(use_cnn=False, use_enzyme=False, use_packers=False)
    return _SCAN.scan_bytes(data, label="<molebox-cand>").verdict.value


def eval_one(task: dict) -> dict:
    from dreamav.data.corpus import read_sample
    from dreamav.packers.packer_expand import extra_unpack_detailed

    sample = task["sample"]
    hint = task["hint"]
    row = {"sha256": sample.sha256, "ok": False}
    try:
        data = read_sample(sample, max_bytes=8 * 1024 * 1024)
    except Exception as exc:  # noqa: BLE001
        row["error"] = f"read:{type(exc).__name__}"
        return row
    started = time.perf_counter()
    try:
        detail = extra_unpack_detailed(data, hint=hint, force=True, name=sample.sha256[:8])
    except Exception as exc:  # noqa: BLE001
        row["error"] = f"{type(exc).__name__}: {exc}"
        row["elapsed_ms"] = round((time.perf_counter() - started) * 1000)
        return row
    row["elapsed_ms"] = round((time.perf_counter() - started) * 1000)
    row["strategy"] = detail.strategy
    row["passes"] = [
        {"mode": p["mode"], "stopped": p["stopped_reason"], "insns": p["insns"], "writes": p["image_writes"]}
        for p in detail.passes
    ]
    row["candidates"] = []
    for cand in detail.candidates[:2]:
        metrics = dict(cand.metrics)
        metrics.update({"kind": cand.kind, "verdict": _scan(cand.data), "size": len(cand.data)})
        row["candidates"].append(metrics)
    row["ok"] = any(c.get("verification") == "strict-oep" for c in row["candidates"])
    row["verified"] = any(
        c.get("verification") == "strict-oep"
        and c.get("verdict") == "malicious"
        and float(c.get("image_diff_ratio") or 0) >= 0.01
        for c in row["candidates"]
    )
    return row


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args()

    from dreamav.data.corpus import load_manifest

    index = json.loads(INDEX.read_text(encoding="utf-8"))
    samples = {s.sha256: s for s in load_manifest(MANIFEST) if s.label == 1}
    shas = index["groups"].get("molebox", [])
    if args.limit:
        shas = shas[: args.limit]
    tasks = []
    for sha in shas:
        sample = samples.get(sha)
        if sample is None:
            continue
        tasks.append({"sample": sample, "hint": (index["meta"].get(sha, {}).get("hits") or ["MoleBox v2.3X"])[0]})
    if not tasks:
        print("没有 MoleBox 样本")
        return 1
    rows = []
    started = time.perf_counter()
    with ProcessPoolExecutor(max_workers=max(1, min(4, args.workers))) as pool:
        for row in pool.map(eval_one, tasks, chunksize=1):
            rows.append(row)
            print(
                f"{row['sha256'][:10]} {row.get('elapsed_ms', 0):>7}ms cand={len(row.get('candidates', []))} "
                f"verified={row.get('verified')} passes={row.get('passes')} "
                f"cands={[(c.get('verification'), c.get('image_diff_ratio'), c.get('oep_section_change'), c.get('verdict')) for c in row.get('candidates', [])]}",
                flush=True,
            )
    total_s = round(time.perf_counter() - started, 1)
    times = [r["elapsed_ms"] for r in rows if "elapsed_ms" in r]
    summary = {
        "tested": len(rows),
        "with_candidates": sum(1 for r in rows if r.get("ok")),
        "verified_malicious": sum(1 for r in rows if r.get("verified")),
        "mean_ms": round(statistics.fmean(times), 1) if times else 0,
        "max_ms": max(times) if times else 0,
        "elapsed_s": total_s,
    }
    print("\n=== MoleBox v2.3X ===")
    print(json.dumps(summary, ensure_ascii=False))
    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "source": "wave10_mal",
        "hint": "molebox",
        "summary": summary,
        "rows": rows,
    }
    OUT_JSON.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    md = [
        "# MoleBox v2.3X 脱壳评估（wave10 新语料）",
        "",
        f"生成：{payload['generated_at']}；样本来源 `{MANIFEST.name}` 的 PEiD `MoleBox V2.3X`；"
        "走 `packer_expand.extra_unpack_detailed`（与 Enzyme 生产路径一致）",
        "",
        "| 指标 | 值 |",
        "|---|---:|",
        f"| 测试 | {summary['tested']} |",
        f"| 有候选（strict-OEP） | {summary['with_candidates']} |",
        f"| 候选复扫仍恶意 | {summary['verified_malicious']} |",
        f"| 平均耗时 | {summary['mean_ms']:.0f}ms |",
        f"| 最慢 | {summary['max_ms']:.0f}ms |",
        "",
        "口径：strict-OEP = 观察到写后取指 OEP，且 OEP 所在节被重写 ≥50%（或整体差异 ≥20%）；"
        "候选必须是合法 PE 且与原镜像差异 ≥1%；复扫关闭嵌套解壳，判定主体不变。",
        "",
    ]
    OUT_MD.write_text("\n".join(md), encoding="utf-8")
    print(f"报告: {OUT_JSON}\n      {OUT_MD}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

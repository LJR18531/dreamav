# -*- coding: utf-8 -*-
"""收集 val 上安装器样本的内层证据（用于安装器桶内层树分校准）。

仅扫描 val 中 detect_installer_file 命中的同一个固定子集（良性全取 + 恶意随机抽样），
**非 fast 口径**：与 leakfree_v1_engine_ablation.py 不加 --no-fast 时一致（保留完整拆壳/模型扫描），
engines 与候选 A（nh_tree_ev）一致：tree/packers/enzyme/yara/knn/openset/modern/scripts/receptor/fpguard。
用于对比「非 fast 内层样本重拟合 Platt vs 复用 fast Platt」。
输出 data/reports/val_installer_inner_scan_nonfast.csv。

用法：python tools/installer_inner_collect_val_nonfast.py [--mal-sample 400] [--workers 6]
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import sys
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

SPLIT_CSV = ROOT / "data/reports/leakfree_v1.csv"
CAND_CSV = ROOT / "data/reports/val_installer_candidates.csv"
OUT_CSV = ROOT / "data/reports/val_installer_inner_scan_nonfast.csv"

_ENGINE = None
_USE_HASHES = True


def _detect_one(row: dict[str, str]) -> dict[str, str] | None:
    try:
        from dreamav.packers.installer import detect_installer_file
    except Exception:
        return None
    try:
        fmt = detect_installer_file(row["path"])
    except Exception:
        fmt = None
    if fmt is None:
        return None
    return {**row, "installer_fmt": fmt.key}


def build_candidates(mal_sample: int, seed: int) -> list[dict[str, str]]:
    if CAND_CSV.is_file():
        rows = list(csv.DictReader(CAND_CSV.open(encoding="utf-8")))
        if rows:
            return rows
    all_rows = [r for r in csv.DictReader(SPLIT_CSV.open(encoding="utf-8")) if r["fold"] == "val"]
    t0 = time.time()
    found: list[dict[str, str]] = []
    with ThreadPoolExecutor(max_workers=16) as pool:
        for item in pool.map(_detect_one, all_rows, chunksize=64):
            if item is not None:
                found.append(item)
    print(f"[detect] val={len(all_rows)} installers={len(found)} elapsed={time.time()-t0:.1f}s", flush=True)
    benign = [r for r in found if r["label"] == "0"]
    mal = [r for r in found if r["label"] == "1"]
    rng = random.Random(seed)
    rng.shuffle(mal)
    picked = benign + mal[:mal_sample]
    with CAND_CSV.open("w", newline="", encoding="utf-8") as fh:
        fields = list(all_rows[0].keys()) + ["installer_fmt"]
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for r in picked:
            w.writerow({k: r.get(k, "") for k in fields})
        # 同时把全部候选清单另存，便于以后扩展
    with (ROOT / "data/reports/val_installer_candidates_all.csv").open(
        "w", newline="", encoding="utf-8"
    ) as fh:
        fields = list(all_rows[0].keys()) + ["installer_fmt"]
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for r in found:
            w.writerow({k: r.get(k, "") for k in fields})
    return picked


def _init_worker(tree_model: str, margin: float, use_hashes: bool = True) -> None:
    global _ENGINE, _USE_HASHES
    _USE_HASHES = use_hashes
    from dreamav.config import load_config
    from dreamav.scan.engine import ScanEngine

    cfg = load_config()
    cfg.set("models.tree", f"{tree_model}.txt")
    cfg.set("models.tree_meta", f"{tree_model}.meta.json")
    cfg.set("models.tree_aux", "")
    cfg.set("models.tree_aux_weight", 0.0)
    cfg.set("stack.enabled", False)
    cfg.set("sandbox.enabled", False)
    cfg.set("vision.enabled", False)
    cfg.set("cache.enabled", False)
    cfg.set("openset.escalate", False)
    cfg.set("fusion.disagreement_lift", False)
    if margin >= 0:
        cfg.set("fusion.tree_protect_margin", float(margin))
    # 非 fast：不关 unpack.generic/extra、不压 max_depth=1、不关 installer_model_scan/script_scan
    _ENGINE = ScanEngine(
        cfg,
        engines=["tree", "packers", "enzyme", "yara", "knn", "openset",
                 "modern", "scripts", "receptor", "fpguard"],
    )


def _scan(row: dict[str, str]) -> dict[str, str]:
    global _ENGINE
    started = time.perf_counter()
    try:
        res = _ENGINE.scan_file(row["path"])
        inner = ((res.unpacked or {}).get("inner_agg") or {})
        return {
            "sha256": row["sha256"], "label": row["label"], "bucket": row["bucket"],
            "family": row.get("family", ""), "company": row.get("company", ""),
            "product": row.get("product", ""), "path": row["path"],
            "installer_fmt": row.get("installer_fmt", ""),
            "verdict": res.verdict.value, "score": round(float(res.score), 6),
            "tree": "" if res.engines.get("tree") is None else round(float(res.engines["tree"]), 6),
            "cnn": "" if res.engines.get("cnn") is None else round(float(res.engines["cnn"]), 6),
            "inner_agg": json.dumps(inner, ensure_ascii=False),
            "reasons": json.dumps([str(x)[:200] for x in (res.reasons or [])[:8]], ensure_ascii=False),
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 1),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "sha256": row["sha256"], "label": row["label"], "bucket": row["bucket"],
            "family": row.get("family", ""), "company": row.get("company", ""),
            "product": row.get("product", ""), "path": row["path"],
            "installer_fmt": row.get("installer_fmt", ""),
            "verdict": "error", "score": "", "tree": "", "cnn": "",
            "inner_agg": "", "reasons": json.dumps([f"{type(exc).__name__}: {exc}"]),
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 1),
        }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mal-sample", type=int, default=400)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--seed", type=int, default=20261219)
    ap.add_argument("--tree-model", default="leakfree_v1_tree")
    ap.add_argument("--margin", type=float, default=0.0)
    ap.add_argument("--only-label", default="", help="只扫某一 label（0/1）")
    ap.add_argument("--no-hashes", action="store_true", help="禁用哈希名单（放过白名单短路以收集内层证据）")
    ap.add_argument("--out", default=str(OUT_CSV), help="输出 CSV 路径")
    args = ap.parse_args()
    rows = build_candidates(args.mal_sample, args.seed)
    if args.only_label:
        rows = [r for r in rows if r["label"] == args.only_label]
    print(f"[scan] {len(rows)} 条（benign {sum(1 for r in rows if r['label']=='0')}）", flush=True)
    t0 = time.time()
    results: list[dict[str, str]] = []
    with ProcessPoolExecutor(max_workers=args.workers, initializer=_init_worker,
                             initargs=(args.tree_model, args.margin, not args.no_hashes)) as pool:
        for i, row in enumerate(pool.map(_scan, rows, chunksize=2), start=1):
            results.append(row)
            if i % 50 == 0:
                print(f"  {i}/{len(rows)} {time.time()-t0:.0f}s", flush=True)
    fields = ["sha256", "label", "bucket", "family", "company", "product", "path",
              "installer_fmt", "verdict", "score", "tree", "cnn", "inner_agg", "reasons",
              "elapsed_ms"]
    out_csv = Path(args.out)
    with out_csv.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for r in results:
            w.writerow(r)
    print(f"[输出] {out_csv} elapsed={time.time()-t0:.1f}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
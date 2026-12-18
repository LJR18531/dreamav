"""为 v5 清单构建 1653 维树特征缓存：复用 v28 缓存，仅补新样本。"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CORPUS = ROOT / "data" / "corpus"
BASE = ROOT / "data" / "cache" / "v10" / "v28" / "features.npz"
OUT = ROOT / "data" / "cache" / "v10" / "v5" / "features.npz"
REPORT = ROOT / "data" / "reports" / "v5_tree_features.json"


def extract(job):
    loc = job
    try:
        from dreamav.features.pe_features import PEFeatureExtractor
        r = PEFeatureExtractor().extract_file(loc, max_bytes=128 * 1024 * 1024)
        return (r.vector.astype(np.float32) if r.ok else None, r.ok)
    except Exception:
        return None, False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()
    manifest = list(csv.DictReader(open(CORPUS / "manifest_v5_attention.csv", encoding="utf-8", errors="replace")))
    z = np.load(BASE, allow_pickle=False)
    base = {str(s).lower(): i for i, s in enumerate(z["sha"])}
    Xb, yb = z["X"], z["y"].astype(np.int8)
    fb = np.asarray([str(x) for x in z["families"]])
    print(f"[base] {len(base)}", flush=True)

    rows = []
    missing = []
    for r in manifest:
        sha = r["sha256"].lower()
        i = base.get(sha)
        if i is not None:
            rows.append({"sha": sha, "y": int(yb[i]), "family": str(fb[i]), "X": Xb[i], "split": r["split"]})
        else:
            missing.append(r)
    print(f"[cache] hit {len(rows)} missing {len(missing)}", flush=True)

    t0 = time.time()
    got = {}
    failed = 0
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        for r, (vec, ok) in zip(missing, pool.map(extract, [r["locator"] for r in missing])):
            if vec is None:
                failed += 1
                continue
            got[r["sha256"].lower()] = vec
            rows.append({"sha": r["sha256"].lower(), "y": int(r["label"]),
                         "family": r.get("family") or "unknown", "X": vec, "split": r["split"]})
        if len(got) % 500 == 0:
            print(f"[extract] {len(got)} ok {time.time()-t0:.0f}s", flush=True)

    rows.sort(key=lambda x: x["sha"])
    X = np.stack([r["X"] for r in rows]).astype(np.float32)
    y = np.asarray([r["y"] for r in rows], dtype=np.int8)
    sha = np.asarray([r["sha"] for r in rows])
    fam = np.asarray([r["family"] for r in rows], dtype="<U80")
    split = np.asarray([r["split"] for r in rows], dtype="<U16")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(OUT, X=X, y=y, sha=sha, families=fam, split=split)
    report = {"rows": len(rows), "hit": len(rows)-len(got), "extracted": len(got),
              "failed": failed, "seconds": round(time.time()-t0,1), "out": str(OUT)}
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""从当前黑库补 2,500 个 v28 未覆盖黑样本，凑足 80k 黑训练集。"""
from __future__ import annotations

import csv
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CORPUS = ROOT / "data/corpus"
CACHE = ROOT / "data/cache/v10"
OUT = CACHE / "black_extra_80k" / "features.npz"
REPORT = ROOT / "data/reports/black_extra_80k.json"


def extract_one(job):
    sha, loc = job
    try:
        from dreamav.features.pe_features import PEFeatureExtractor
        r = PEFeatureExtractor().extract_file(loc, max_bytes=64 * 1024 * 1024)
        return sha, loc, r.vector if r.ok else None
    except Exception:
        return sha, loc, None


def main() -> int:
    v28 = np.load(CACHE / "v28/features.npz", allow_pickle=False)
    known = {str(s).lower() for s in v28["sha"]}
    banned = set()
    for f in ("live_heldout", "benign_4k", "benign_13397"):
        z = np.load(ROOT / "data/cache/v10_eval" / f / "features.npz", allow_pickle=False)
        banned.update(str(s).lower() for s in z["sha"])
    v5 = np.load(CACHE / "v5/features.npz", allow_pickle=False)
    banned.update(str(s).lower() for s, sp in zip(v5["sha"], v5["split"]) if str(sp) == "fixed_test")
    rows = []
    for r in csv.DictReader((CORPUS / "manifest_black_all.csv").open(encoding="utf-8", errors="replace")):
        sha = (r.get("sha256") or "").lower(); loc = r.get("locator") or ""
        if len(sha) != 64 or sha in known or sha in banned or not Path(loc).is_file(): continue
        rows.append((sha, loc))
        if len(rows) >= 2500: break
    print("candidates", len(rows), flush=True)
    X = []; kept = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for i, (sha, loc, vec) in enumerate(pool.map(extract_one, rows), 1):
            if vec is not None:
                X.append(vec); kept.append((sha, loc))
            if i % 500 == 0: print("extract", i, "ok", len(X), flush=True)
    if not X: raise SystemExit("none")
    out = CACHE / "black_extra_80k"; out.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(out / "features.npz", X=np.stack(X).astype(np.float32),
                        y=np.ones(len(X), np.int8), sha=np.asarray([s for s, _ in kept]),
                        family=np.asarray(["black_extra"] * len(X)))
    REPORT.write_text(json.dumps({"candidates": len(rows), "kept": len(X), "out": str(OUT)}, indent=2), encoding="utf-8")
    print(REPORT.read_text(encoding="utf-8")); return 0


if __name__ == "__main__":
    raise SystemExit(main())

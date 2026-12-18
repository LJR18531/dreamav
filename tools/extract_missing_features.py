"""为 train/val 缺失特征提取 1653 维 PE 特征。"""
from __future__ import annotations

import csv
import multiprocessing as mp
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
MISS = ROOT / "data/reports/feature_missing_trainval.csv"
OUT = ROOT / "data/cache/v10/full_trainval_missing/features.npz"
_EX = None


def _init() -> None:
    global _EX
    sys.path.insert(0, str(ROOT))
    from dreamav.features.pe_features import PEFeatureExtractor
    _EX = PEFeatureExtractor()


def _one(r: dict) -> dict:
    p = Path(r["path"]); t0 = time.perf_counter()
    try:
        if p.stat().st_size > 128 * 1024 * 1024:
            return {**r, "ok": False, "error": "size>128MB", "seconds": 0}
        res = _EX.extract_file(p, max_bytes=128 * 1024 * 1024)
        return {**r, "ok": bool(res.ok), "vector": res.vector.tolist() if res.ok else None,
                "error": res.error, "seconds": round(time.perf_counter() - t0, 3)}
    except Exception as exc:  # noqa: BLE001
        return {**r, "ok": False, "vector": None, "error": str(exc),
                "seconds": round(time.perf_counter() - t0, 3)}


def main() -> int:
    rows = list(csv.DictReader(MISS.open(encoding="utf-8")))
    print("missing", len(rows), flush=True)
    ctx = mp.get_context("spawn"); t0 = time.time(); out = []; fail = []
    with ctx.Pool(processes=12, initializer=_init, maxtasksperchild=80) as pool:
        for i, r in enumerate(pool.imap_unordered(_one, rows, chunksize=16), 1):
            if r.get("ok"): out.append(r)
            else: fail.append({k: r.get(k) for k in ("sha256","path","error","seconds")})
            if i % 3000 == 0: print("done", i, "ok", len(out), "fail", len(fail),
                                         "sec", round(time.time()-t0), flush=True)
    out.sort(key=lambda r: r["sha256"])
    X = np.asarray([r["vector"] for r in out], dtype=np.float32)
    y = np.asarray([1 if r["label"] == "black" else 0 for r in out], dtype=np.int8)
    sha = np.asarray([r["sha256"] for r in out], dtype="U64")
    split = np.asarray([r["split"] for r in out], dtype="U8")
    fam = np.asarray([r.get("family") or "" for r in out], dtype="U64")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(OUT, X=X, y=y, sha=sha, split=split, families=fam)
    (ROOT / "data/reports/feature_extract_missing_fail.json").write_text(
        __import__("json").dumps({"requested": len(rows), "ok": len(out), "failed": len(fail),
                                 "seconds": round(time.time()-t0), "failures": fail[:200]},
                                indent=2, ensure_ascii=False), encoding="utf-8")
    print("saved", X.shape, "fail", len(fail), "sec", round(time.time()-t0), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""为外部评测集提取 TriplePrism mnemonic 特征（只处理能找到原文件的样本）。"""
from __future__ import annotations

import csv
import multiprocessing as mp
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data/cache/v10/mnemonic_eval.npz"
_FN = None


def _init() -> None:
    global _FN
    sys.path.insert(0, str(ROOT))
    from dreamav.features.tripleprism_features import extract
    _FN = extract


def _one(r: dict) -> dict:
    try:
        v = _FN(r["path"]); return {**r, "ok": True, "vector": v.tolist()}
    except Exception as exc:  # noqa: BLE001
        return {**r, "ok": False, "error": str(exc)}


def main() -> int:
    mpth = {}
    for r in csv.DictReader((ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8")):
        mpth[r["sha256"].lower()] = r["path"]
    for f in ("manifest_white_all.csv", "manifest_black_all.csv"):
        for r in csv.DictReader((ROOT / "data/corpus" / f).open(encoding="utf-8")):
            mpth.setdefault(r["sha256"].lower(), r["locator"])
    rows = []
    for p in (ROOT / "data/cache/v10_eval").glob("*/features.npz"):
        z = np.load(p, allow_pickle=True)
        for s, y in zip(z["sha"], z["y"]):
            s = str(s).lower()
            if s in mpth and Path(mpth[s]).is_file():
                rows.append({"sha256": s, "path": mpth[s], "label": int(y), "family": p.parent.name})
    # fixed_test
    v5 = np.load(ROOT / "data/cache/v10/v5/features.npz", allow_pickle=True)
    for s, y, sp in zip(v5["sha"], v5["y"], v5["split"]):
        s = str(s).lower()
        if str(sp) == "fixed_test" and s in mpth and Path(mpth[s]).is_file():
            rows.append({"sha256": s, "path": mpth[s], "label": int(y), "family": "fixed_test"})
    # dedupe sha+family
    seen = set(); uniq = []
    for r in rows:
        k = (r["sha256"], r["family"])
        if k in seen: continue
        seen.add(k); uniq.append(r)
    print("rows", len(uniq), flush=True)
    ctx = mp.get_context("spawn"); out = []; fail = []; t0 = time.time()
    with ctx.Pool(12, initializer=_init, maxtasksperchild=80) as pool:
        for i, r in enumerate(pool.imap_unordered(_one, uniq, chunksize=16), 1):
            (out if r.get("ok") else fail).append(r)
            if i % 2000 == 0: print(i, len(out), len(fail), round(time.time()-t0), flush=True)
    out.sort(key=lambda r: (r["family"], r["sha256"]))
    X = np.asarray([r["vector"] for r in out], dtype=np.float32)
    y = np.asarray([r["label"] for r in out], dtype=np.int8)
    sha = np.asarray([r["sha256"] for r in out], dtype="U64")
    fam = np.asarray([r["family"] for r in out], dtype="U32")
    np.savez_compressed(OUT, X=X, y=y, sha=sha, families=fam)
    print("saved", X.shape, "fail", len(fail), flush=True); return 0


if __name__ == "__main__":
    raise SystemExit(main())

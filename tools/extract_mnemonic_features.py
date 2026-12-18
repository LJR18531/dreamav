"""提取 train/val 的 TriplePrism mnemonic 特征。"""
from __future__ import annotations

import csv
import multiprocessing as mp
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "data/reports/dataset_split.csv"
OUT = ROOT / "data/cache/v10/mnemonic_trainval.npz"
_FN = None


def _init() -> None:
    global _FN
    sys.path.insert(0, str(ROOT))
    from dreamav.features.tripleprism_features import extract
    _FN = extract


def _one(r: dict) -> dict:
    try:
        v = _FN(r["path"])
        return {**r, "ok": True, "vector": v.tolist()}
    except Exception as exc:  # noqa: BLE001
        return {**r, "ok": False, "error": str(exc)}


def main() -> int:
    rows = [r for r in csv.DictReader(SRC.open(encoding="utf-8")) if r["split"] in ("train", "val")]
    print("rows", len(rows), flush=True)
    ctx = mp.get_context("spawn"); t0 = time.time(); out = []; fail = []
    with ctx.Pool(processes=12, initializer=_init, maxtasksperchild=80) as pool:
        for i, r in enumerate(pool.imap_unordered(_one, rows, chunksize=16), 1):
            if r.get("ok"): out.append(r)
            else: fail.append(r)
            if i % 10000 == 0: print("done", i, "ok", len(out), "fail", len(fail),
                                         "sec", round(time.time()-t0), flush=True)
    out.sort(key=lambda r: r["sha256"])
    X = np.asarray([r["vector"] for r in out], dtype=np.float32)
    y = np.asarray([1 if r["label"] == "black" else 0 for r in out], dtype=np.int8)
    sha = np.asarray([r["sha256"] for r in out], dtype="U64")
    split = np.asarray([r["split"] for r in out], dtype="U8")
    fam = np.asarray([r.get("family") or "" for r in out], dtype="U64")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(OUT, X=X, y=y, sha=sha, split=split, families=fam)
    (ROOT / "data/reports/mnemonic_extract_fail.json").write_text(
        __import__("json").dumps({"rows": len(rows), "ok": len(out), "fail": len(fail),
                                 "seconds": round(time.time()-t0),
                                 "failures": [{k: r.get(k) for k in ("sha256","path","error")} for r in fail[:300]]},
                                indent=2, ensure_ascii=False), encoding="utf-8")
    print("saved", X.shape, "fail", len(fail), flush=True); return 0


if __name__ == "__main__":
    raise SystemExit(main())

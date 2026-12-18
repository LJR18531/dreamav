"""提取 TriplePrism mnemonic token 序列，供 ECSA 使用。"""
from __future__ import annotations

import csv
import multiprocessing as mp
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "data/reports/dataset_split.csv"
OUT = ROOT / "data/cache/v10/ecsa_tokens_trainval.npz"
_FN = None


def _init() -> None:
    global _FN
    sys.path.insert(0, str(ROOT))
    from dreamav.features.tripleprism_features import extract_tokens
    _FN = extract_tokens


def _one(r: dict) -> dict:
    try:
        return {**r, "ok": True, "tokens": _FN(r["path"]).tolist()}
    except Exception as exc:  # noqa: BLE001
        return {**r, "ok": False, "error": str(exc)}


def main() -> int:
    rows = [r for r in csv.DictReader(SRC.open(encoding="utf-8")) if r["split"] in ("train", "val")]
    print("rows", len(rows), flush=True)
    ctx = mp.get_context("spawn"); t0=time.time(); out=[]; fail=[]
    with ctx.Pool(12, initializer=_init, maxtasksperchild=80) as pool:
        for i,r in enumerate(pool.imap_unordered(_one, rows, chunksize=16),1):
            (out if r.get("ok") else fail).append(r)
            if i%10000==0: print(i,len(out),len(fail),round(time.time()-t0),flush=True)
    out.sort(key=lambda r:r["sha256"])
    T=np.asarray([r["tokens"] for r in out],dtype=np.int16)
    y=np.asarray([1 if r["label"]=="black" else 0 for r in out],dtype=np.int8)
    sha=np.asarray([r["sha256"] for r in out],dtype="U64")
    split=np.asarray([r["split"] for r in out],dtype="U8")
    fam=np.asarray([r.get("family") or "" for r in out],dtype="U64")
    np.savez_compressed(OUT,T=T,y=y,sha=sha,split=split,families=fam)
    (ROOT/"data/reports/ecsa_token_fail.json").write_text(__import__('json').dumps({'rows':len(rows),'ok':len(out),'fail':len(fail)},indent=2),encoding='utf-8')
    print('saved',T.shape,'fail',len(fail),flush=True); return 0


if __name__=="__main__":
    raise SystemExit(main())

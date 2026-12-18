"""提取外部评测集的 ECSA token。"""
from __future__ import annotations

import csv
import multiprocessing as mp
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data/cache/v10/ecsa_tokens_eval.npz"
_FN = None


def _init():
    global _FN
    sys.path.insert(0, str(ROOT))
    from dreamav.features.tripleprism_features import extract_tokens
    _FN = extract_tokens


def _one(r):
    try: return {**r, "ok": True, "tokens": _FN(r["path"]).tolist()}
    except Exception as exc: return {**r, "ok": False, "error": str(exc)}


def main():
    m = {}
    for r in csv.DictReader((ROOT/"data/reports/dataset_split.csv").open(encoding="utf-8")):
        m[r["sha256"].lower()] = r["path"]
    for f in ("manifest_white_all.csv","manifest_black_all.csv"):
        for r in csv.DictReader((ROOT/"data/corpus"/f).open(encoding="utf-8")):
            m.setdefault(r["sha256"].lower(), r["locator"])
    z = np.load(ROOT/"data/cache/v10/mnemonic_eval.npz", allow_pickle=True)
    rows=[]; seen=set()
    for s,y,fam in zip(z["sha"],z["y"],z["families"]):
        s=str(s).lower(); fam=str(fam); k=(s,fam)
        if k in seen or s not in m or not Path(m[s]).is_file(): continue
        seen.add(k); rows.append({"sha256":s,"path":m[s],"label":int(y),"family":fam})
    print("rows",len(rows),flush=True)
    ctx=mp.get_context("spawn"); out=[]; fail=[]
    with ctx.Pool(12,initializer=_init,maxtasksperchild=80) as pool:
        for r in pool.imap_unordered(_one,rows,chunksize=16):
            (out if r.get("ok") else fail).append(r)
    out.sort(key=lambda r:(r["family"],r["sha256"]))
    np.savez_compressed(OUT, T=np.asarray([r["tokens"] for r in out],dtype=np.int16),
                        y=np.asarray([r["label"] for r in out],dtype=np.int8),
                        sha=np.asarray([r["sha256"] for r in out],dtype="U64"),
                        families=np.asarray([r["family"] for r in out],dtype="U32"))
    print("saved",len(out),"fail",len(fail),flush=True); return 0


if __name__=="__main__": raise SystemExit(main())

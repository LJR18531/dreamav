"""逐文件子进程 + 超时提取剩余特征，避免慢文件卡死整批。"""
from __future__ import annotations

import csv
import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "data/reports/feature_missing_remaining.csv"
OUT = ROOT / "data/cache/v10/full_trainval_remaining/features.npz"
PY = sys.executable; WORKER = ROOT / "tools/extract_one_feature.py"


def run(r: dict) -> dict:
    t0 = time.perf_counter()
    try:
        p = subprocess.run([PY, str(WORKER), r["path"]], capture_output=True, text=True,
                           timeout=12)
        d = json.loads(p.stdout.strip().splitlines()[-1])
        return {**r, **d, "seconds": round(time.perf_counter() - t0, 3)}
    except subprocess.TimeoutExpired:
        return {**r, "ok": False, "vector": None, "error": "timeout12s",
                "seconds": round(time.perf_counter() - t0, 3)}
    except Exception as exc:
        return {**r, "ok": False, "vector": None, "error": str(exc),
                "seconds": round(time.perf_counter() - t0, 3)}


def main() -> int:
    rows = list(csv.DictReader(SRC.open(encoding="utf-8")))
    print("remaining", len(rows), flush=True)
    ok = []; bad = []; t0 = time.time()
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(run, r) for r in rows]
        for i, f in enumerate(as_completed(futs), 1):
            r = f.result()
            (ok if r.get("ok") else bad).append(r)
            if i % 200 == 0: print("done", i, "ok", len(ok), "bad", len(bad),
                                         "sec", round(time.time()-t0), flush=True)
    ok.sort(key=lambda r: r["sha256"])
    X = np.asarray([r["vector"] for r in ok], dtype=np.float32)
    y = np.asarray([1 if r["label"] == "black" else 0 for r in ok], dtype=np.int8)
    sha = np.asarray([r["sha256"] for r in ok], dtype="U64")
    split = np.asarray([r["split"] for r in ok], dtype="U8")
    fam = np.asarray([r.get("family") or "" for r in ok], dtype="U64")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(OUT, X=X, y=y, sha=sha, split=split, families=fam)
    (ROOT / "data/reports/feature_remaining_fail.json").write_text(
        json.dumps({"remaining": len(rows), "ok": len(ok), "bad": len(bad),
                    "seconds": round(time.time()-t0),
                    "failures": [{k: r.get(k) for k in ("sha256","path","error","seconds")} for r in bad]},
                   indent=2, ensure_ascii=False), encoding="utf-8")
    print("saved", X.shape, "bad", len(bad), "sec", round(time.time()-t0), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

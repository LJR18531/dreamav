"""带 checkpoint 的缺失特征提取；每 200 条落盘，卡住也不丢已完成结果。"""
from __future__ import annotations

import csv
import multiprocessing as mp
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
MISS = ROOT / "data/reports/feature_missing_trainval.csv"
CKDIR = ROOT / "data/cache/v10/full_trainval_ckpt"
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
        if p.stat().st_size > 16 * 1024 * 1024:
            return {**r, "ok": False, "error": "size>16MB", "seconds": 0}
        res = _EX.extract_file(p, max_bytes=16 * 1024 * 1024)
        return {**r, "ok": bool(res.ok), "vector": res.vector.tolist() if res.ok else None,
                "error": res.error, "seconds": round(time.perf_counter() - t0, 3)}
    except Exception as exc:  # noqa: BLE001
        return {**r, "ok": False, "vector": None, "error": str(exc),
                "seconds": round(time.perf_counter() - t0, 3)}


def save_chunk(items: list[dict], n: int) -> None:
    CKDIR.mkdir(parents=True, exist_ok=True)
    X = np.asarray([x["vector"] for x in items], dtype=np.float32)
    y = np.asarray([1 if x["label"] == "black" else 0 for x in items], dtype=np.int8)
    sha = np.asarray([x["sha256"] for x in items], dtype="U64")
    split = np.asarray([x["split"] for x in items], dtype="U8")
    fam = np.asarray([x.get("family") or "" for x in items], dtype="U64")
    np.savez_compressed(CKDIR / f"chunk_{n:05d}.npz", X=X, y=y, sha=sha, split=split, families=fam)


def main() -> int:
    rows = list(csv.DictReader(MISS.open(encoding="utf-8")))
    done = set()
    for p in CKDIR.glob("chunk_*.npz"):
        try: done.update(str(s).lower() for s in np.load(p, allow_pickle=False)["sha"])
        except Exception: pass
    work = [r for r in rows if r["sha256"].lower() not in done]
    print(f"total={len(rows)} done={len(done)} work={len(work)}", flush=True)
    ctx = mp.get_context("spawn"); t0 = time.time(); batch = []; fail = []; chunk = 0
    with ctx.Pool(processes=12, initializer=_init, maxtasksperchild=60) as pool:
        for i, r in enumerate(pool.imap_unordered(_one, work, chunksize=16), 1):
            if r.get("ok"): batch.append(r)
            else: fail.append(r)
            if len(batch) >= 200:
                save_chunk(batch, chunk); chunk += 1
                print("saved", chunk, "ok", chunk*200, "fail", len(fail), "sec", round(time.time()-t0), flush=True)
                batch.clear()
            if i % 3000 == 0:
                print("seen", i, "sec", round(time.time()-t0), flush=True)
    if batch: save_chunk(batch, chunk)
    # 合并所有 chunk
    arrays = [np.load(p, allow_pickle=False) for p in sorted(CKDIR.glob("chunk_*.npz"))]
    X = np.concatenate([a["X"] for a in arrays]); y = np.concatenate([a["y"] for a in arrays])
    sha = np.concatenate([a["sha"] for a in arrays]); split = np.concatenate([a["split"] for a in arrays])
    fam = np.concatenate([a["families"] for a in arrays])
    OUT.parent.mkdir(parents=True, exist_ok=True); np.savez_compressed(OUT, X=X, y=y, sha=sha, split=split, families=fam)
    (ROOT / "data/reports/feature_extract_missing_fail.json").write_text(
        __import__("json").dumps({"requested": len(rows), "done_before": len(done), "ok": int(len(X)),
                                 "failed": len(fail), "seconds": round(time.time()-t0),
                                 "failures": [{k: x.get(k) for k in ("sha256","path","error")} for x in fail[:500]]},
                                indent=2, ensure_ascii=False), encoding="utf-8")
    print("saved", X.shape, "fail", len(fail), "sec", round(time.time()-t0), flush=True); return 0


if __name__ == "__main__":
    raise SystemExit(main())

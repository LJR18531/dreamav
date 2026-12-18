"""把白样本候选语料里尚未提取特征的部分补全（目标：全部 85,485 个候选）。

复用 data/cache/v10/v24/features.npz 已提取的 sha；对剩余白候选调用
PEFeatureExtractor.extract_file 多进程提取，输出 v24_extra/features.npz。
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CACHE = ROOT / "data" / "cache" / "v10"
CORPUS = ROOT / "data" / "corpus"
REPORTS = ROOT / "data" / "reports"

_EXTRACTOR = None


def _init() -> None:
    global _EXTRACTOR
    from dreamav.features.pe_features import PEFeatureExtractor

    _EXTRACTOR = PEFeatureExtractor()


def _one(job: tuple[str, str]):
    sha, locator = job
    try:
        result = _EXTRACTOR.extract_file(locator, max_bytes=64 * 1024 * 1024)
        if not result.ok:
            return sha, None, "invalid_pe"
        return sha, result.vector, ""
    except Exception as exc:  # noqa: BLE001
        return sha, None, f"{type(exc).__name__}"


def stable(sha: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{sha}".encode()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=str(CORPUS / "manifest_benign_v23_candidates.csv"))
    ap.add_argument("--existing", default=str(CACHE / "v24" / "features.npz"))
    ap.add_argument("--out", default=str(CACHE / "v24_extra" / "features.npz"))
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()

    existing = set()
    z = np.load(Path(args.existing), allow_pickle=False) if Path(args.existing).exists() else None
    if z is not None:
        existing = {str(s).lower() for s in z["sha"]}
    rows = [r for r in csv.DictReader(open(args.manifest, encoding="utf-8", errors="replace")) if r.get("sha256")]
    rows.sort(key=lambda r: stable((r.get("sha256") or "").lower(), "v24white"))
    jobs = [(r["sha256"].lower(), r.get("locator") or "") for r in rows
            if (r.get("sha256") or "").lower() not in existing and r.get("locator")]
    print(f"[补白] 候选 {len(rows)}，已有 {len(existing)}，待提取 {len(jobs)}", flush=True)

    from concurrent.futures import ProcessPoolExecutor, as_completed

    t0 = time.time()
    out_rows = []
    skipped = Counter()
    with ProcessPoolExecutor(max_workers=max(1, args.workers), initializer=_init) as pool:
        futures = [pool.submit(_one, j) for j in jobs]
        for done, fut in enumerate(as_completed(futures), 1):
            try:
                sha, vec, err = fut.result()
            except Exception as exc:  # noqa: BLE001
                skipped[type(exc).__name__] += 1
                continue
            if vec is None:
                skipped[err or "unknown"] += 1
                continue
            out_rows.append((sha, vec))
            if done % 5000 == 0:
                print(f"  {done}/{len(jobs)} 成功 {len(out_rows)} 跳过 {sum(skipped.values())} "
                      f"{time.time()-t0:.0f}s", flush=True)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out_rows:
        X = np.stack([r[1] for r in out_rows]).astype(np.float32)
        sha = np.asarray([r[0] for r in out_rows])
        y = np.zeros(len(sha), np.int8)
        np.savez_compressed(out, X=X, y=y, sha=sha,
                            ok=np.ones(len(sha), bool),
                            source=np.asarray(["white_v23_extra"] * len(sha)),
                            family=np.asarray(["benign"] * len(sha)))
    summary = {"candidates": len(rows), "already": len(existing), "jobs": len(jobs),
               "extracted": len(out_rows), "skipped": dict(skipped),
               "seconds": round(time.time() - t0, 1), "out": str(out)}
    (REPORTS / "extract_v24_whites.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

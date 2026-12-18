"""提取 Bazaar Windows PE 特征（4,872 个），供 v28 黑样本池使用。"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
MANIFEST = ROOT / "data" / "corpus" / "manifest_bazaar_windows_pe.csv"
OUT = ROOT / "data" / "cache" / "v10" / "v27" / "bazaar_windows.npz"


def _one(job):
    from dreamav.features.pe_features import PEFeatureExtractor

    sha, loc = job
    try:
        r = PEFeatureExtractor().extract_file(loc, max_bytes=128 * 1024 * 1024)
        return sha, (r.vector if r.ok else None), ("" if r.ok else "invalid_pe")
    except Exception as exc:  # noqa: BLE001
        return sha, None, type(exc).__name__


def main() -> int:
    rows = list(csv.DictReader(open(MANIFEST, encoding="utf-8")))
    fam = {r["sha256"]: r["family"] for r in rows}
    jobs = [(r["sha256"], r["locator"]) for r in rows]
    got = []
    skipped = Counter()
    with ProcessPoolExecutor(max_workers=8) as pool:
        for sha, vec, err in pool.map(_one, jobs, chunksize=50):
            if vec is None:
                skipped[err or "unknown"] += 1
                continue
            got.append((sha, vec))
    X = np.stack([v for _s, v in got]).astype(np.float32)
    sha = np.asarray([s for s, _v in got])
    OUT.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(OUT, X=X, y=np.ones(len(sha), np.int8), sha=sha,
                        family=np.asarray([fam.get(s, "") for s in sha]),
                        source=np.asarray(["bazaar_2026_09"] * len(sha)))
    report = {"rows": len(rows), "extracted": len(sha), "skipped": dict(skipped), "out": str(OUT)}
    (ROOT / "data/reports/bazaar_windows_features.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=1), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

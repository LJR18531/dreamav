"""提取 Malware.2024.12 新黑样本的 1653 维特征（v26 语料）。

只取 PE；排除 not-a-virus（PUP，避免把正常广告软件当恶意标签）。
输出 data/cache/v10/v26/blacks_all.npz。
"""
from __future__ import annotations

import csv
import json
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
MANIFEST = ROOT / "data" / "corpus" / "manifest_malware_2024_12_new.csv"
OUT = ROOT / "data" / "cache" / "v10" / "v26" / "blacks.npz"
REPORT = ROOT / "data" / "reports" / "v26_black_features.json"

_EXTRACTOR = None


def _init() -> None:
    global _EXTRACTOR
    from dreamav.features.pe_features import PEFeatureExtractor

    _EXTRACTOR = PEFeatureExtractor()


def _one(job):
    sha, locator = job
    try:
        result = _EXTRACTOR.extract_file(locator, max_bytes=128 * 1024 * 1024)
        if not result.ok:
            return sha, None, "invalid_pe"
        return sha, result.vector, ""
    except Exception as exc:  # noqa: BLE001
        return sha, None, f"{type(exc).__name__}"


def main() -> int:
    rows = list(csv.DictReader(open(MANIFEST, encoding="utf-8")))
    print(f"candidates {len(rows)}", flush=True)
    jobs = [(r["sha256"], r["locator"]) for r in rows]
    from concurrent.futures import ProcessPoolExecutor, as_completed

    t0 = time.time()
    got: list[tuple[str, np.ndarray]] = []
    skipped = Counter()
    fam = {r["sha256"]: r["family"] for r in rows}
    with ProcessPoolExecutor(max_workers=12, initializer=_init) as pool:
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
            got.append((sha, vec))
            if done % 5000 == 0:
                print(f"  {done}/{len(jobs)} ok={len(got)} skip={sum(skipped.values())} "
                      f"{time.time()-t0:.0f}s", flush=True)
    X = np.stack([v for _s, v in got]).astype(np.float32)
    sha = np.asarray([s for s, _v in got])
    family = np.asarray([fam.get(s, "") for s in sha])
    OUT.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(OUT, X=X, y=np.ones(len(sha), np.int8), sha=sha,
                        family=family, source=np.asarray(["malware_2024_12"] * len(sha)))
    report = {"candidates": len(rows), "extracted": len(sha), "skipped": dict(skipped),
              "seconds": round(time.time() - t0, 1), "out": str(OUT),
              "families_top": Counter(family).most_common(10)}
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=1), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

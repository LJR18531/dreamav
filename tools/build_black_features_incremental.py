"""分批 + 超时 + 断点的黑样本特征提取（避免病态 PE 卡死整批）。"""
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
OUT = ROOT / "data" / "cache" / "v10" / "v27" / "blacks.npz"
PART = ROOT / "data" / "cache" / "v10" / "v27" / "blacks.partial.npz"
BATCH = 5000
TIMEOUT = 900


def worker(job):
    from dreamav.features.pe_features import PEFeatureExtractor

    sha, loc = job
    try:
        r = PEFeatureExtractor().extract_file(loc, max_bytes=128 * 1024 * 1024)
        if not r.ok:
            return sha, None, "invalid_pe"
        return sha, r.vector, ""
    except Exception as exc:  # noqa: BLE001
        return sha, None, type(exc).__name__


def load_partial():
    if not PART.exists():
        return [], []
    z = np.load(PART, allow_pickle=False)
    return [np.asarray(z["X"], dtype=np.float32)], list(z["sha"])


def main() -> int:
    rows = list(csv.DictReader(open(MANIFEST, encoding="utf-8")))
    fam = {r["sha256"]: r["family"] for r in rows}
    print("rows", len(rows), flush=True)
    PART.parent.mkdir(parents=True, exist_ok=True)
    X_parts, shas = load_partial()
    done = set(shas)
    todo = [(r["sha256"], r["locator"], int(r["size"])) for r in rows if r["sha256"] not in done]
    # 大文件特征提取极慢；按文件大小升序，只补到 80,000 条训练所需
    todo.sort(key=lambda x: x[2])
    todo = [(s, l) for s, l, _sz in todo[: max(0, 80000 - len(shas))]]
    print("partial", len(shas), "todo", len(todo), flush=True)
    import multiprocessing as mp
    from concurrent.futures import TimeoutError as FutureTimeout

    t0 = time.time()
    skipped = Counter()
    for start in range(0, len(todo), BATCH):
        batch = todo[start:start + BATCH]
        pool = mp.Pool(processes=10)
        got = []
        try:
            asyncs = [pool.apply_async(worker, (j,)) for j in batch]
            deadline = time.time() + TIMEOUT
            for idx, a in enumerate(asyncs):
                remaining = deadline - time.time()
                if remaining <= 0:
                    skipped["batch_timeout"] += len(asyncs) - idx
                    break
                try:
                    sha, vec, err = a.get(timeout=remaining)
                except FutureTimeout:
                    skipped["timeout"] += len(asyncs) - idx
                    break
                if vec is None:
                    skipped[err or "unknown"] += 1
                    continue
                got.append((sha, vec))
        except Exception as exc:  # noqa: BLE001
            skipped[type(exc).__name__] += 1
        finally:
            pool.terminate()
            pool.join()
        if got:
            X_parts.append(np.stack([v for _s, v in got]).astype(np.float32))
            shas.extend(s for s, _v in got)
        X = np.vstack(X_parts)
        np.savez_compressed(PART, X=X, y=np.ones(len(shas), np.int8),
                            sha=np.asarray(shas),
                            family=np.asarray([fam.get(s, "") for s in shas]))
        print(f"batch {start+len(batch)}/{len(todo)} total={len(shas)} skip={sum(skipped.values())} "
              f"{time.time()-t0:.0f}s", flush=True)
    X = np.vstack(X_parts)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(OUT, X=X, y=np.ones(len(shas), np.int8),
                        sha=np.asarray(shas),
                        family=np.asarray([fam.get(s, "") for s in shas]))
    report = {"rows": len(rows), "extracted": len(shas), "skipped": dict(skipped),
              "seconds": round(time.time() - t0, 1), "out": str(OUT)}
    (ROOT / "data/reports/v27_black_features.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=1), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

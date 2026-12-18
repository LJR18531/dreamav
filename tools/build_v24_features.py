"""构建 v24 语料特征：v22 黑样本缓存 + 新 MB 黑样本 + 白样本候选（按 1:1.1 预算）。

设计：
* 黑样本 = v22_clean 缓存里的全部恶意 + manifest_mb_v23 + manifest_mb_v24（可选）+
  manifest_black_local_candidates（本地新发现）；
* 白样本 = manifest_benign_v23_candidates 里按 sha 稳定排序取前 N（默认 20,000），
  再加 manifest_benign_newclock（147 个安装包内层白 PE，强制入选）；
* 已有 v22_clean 缓存的按 sha 复用特征，其余用 PEFeatureExtractor.extract_file 多进程提取；
* 输出 data/cache/v10/v24/features.npz（X/y/sha/ok/source/family）+ summary.json。

用法：
  python tools/build_v24_features.py --white-limit 20000 --workers 8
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


def stable_key(sha: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{sha}".encode()).hexdigest()


def read_manifest(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8", errors="replace", newline="") as fh:
        return [row for row in csv.DictReader(fh) if row.get("sha256")]


def load_cached(path: Path) -> tuple[dict[str, int], np.ndarray, list[str]]:
    z = np.load(path)
    X = z["X"].astype(np.float32)
    sha = np.asarray([str(s).lower() for s in z["sha"]])
    index = {s: i for i, s in enumerate(sha)}
    return index, X, [str(s) for s in sha]


def _extract_one(job: tuple[str, str]) -> tuple[str, bool, np.ndarray | None, str]:
    sha, locator = job
    try:
        from dreamav.features.pe_features import PEFeatureExtractor

        extractor = _EXTRACTOR
        result = extractor.extract_file(locator, max_bytes=64 * 1024 * 1024)
        if not result.ok:
            return sha, False, None, "invalid_pe"
        return sha, True, result.vector, ""
    except Exception as exc:  # noqa: BLE001
        return sha, False, None, f"{type(exc).__name__}"


_EXTRACTOR = None


def _init_worker() -> None:
    global _EXTRACTOR
    from dreamav.features.pe_features import PEFeatureExtractor

    _EXTRACTOR = PEFeatureExtractor()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--white-manifest", default=str(CORPUS / "manifest_benign_v23_candidates.csv"))
    ap.add_argument("--white-limit", type=int, default=20000)
    ap.add_argument("--extra-white-manifests", default=str(CORPUS / "manifest_benign_newclock.csv"))
    ap.add_argument("--black-manifests", default=",".join(str(x) for x in [
        CORPUS / "manifest_mb_v23.csv",
        CORPUS / "manifest_mb_v24.csv",
        CORPUS / "manifest_black_local_candidates.csv",
    ]))
    ap.add_argument("--cached", default=str(CACHE / "v22_clean" / "features.npz"))
    ap.add_argument("--out", default=str(CACHE / "v24" / "features.npz"))
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()

    cached_index, cached_X, _ = load_cached(Path(args.cached))
    print(f"[缓存] v22_clean {len(cached_index)} 条（复用特征）", flush=True)

    jobs: list[dict] = []
    seen: set[str] = set()
    cache_rows: list[dict] = []
    oks: list[bool] = []
    sources: list[str] = []

    def add(sha: str, label: int, locator: str, source: str, family: str = "") -> None:
        s = (sha or "").lower()
        if len(s) != 64 or s in seen:
            return
        seen.add(s)
        jobs.append({"sha256": s, "label": label, "locator": locator,
                     "source": source, "family": family})

    # ---- 黑样本 ----
    z = np.load(Path(args.cached))
    y_cached = z["y"].astype(np.int8)
    fam_cached = [str(x) for x in z["families"]]
    mal_idx = [i for i, v in enumerate(y_cached) if int(v) == 1]
    print(f"[黑] v22_clean 恶意 {len(mal_idx)}", flush=True)
    for i in mal_idx:
        s = str(z["sha"][i]).lower()
        if s in seen:
            continue
        seen.add(s)
        cache_rows.append({"row": i, "label": 1, "source": "v22_mal"})
    for path_s in args.black_manifests.split(","):
        path_s = path_s.strip()
        if not path_s:
            continue
        path = Path(path_s)
        rows = read_manifest(path)
        n = 0
        for row in rows:
            if int(row.get("label") or 0) != 1:
                continue
            add(row["sha256"], 1, row.get("locator") or "", path.stem.replace("manifest_", ""),
                row.get("family") or "")
            n += 1
        print(f"[黑] {path.name}: {len(rows)} 条（label=1 {n}）", flush=True)

    # ---- 白样本：稳定哈希排序取前 N ----
    white_rows = read_manifest(Path(args.white_manifest))
    white_rows.sort(key=lambda r: stable_key((r.get("sha256") or "").lower(), "v24white"))
    picked = 0
    for row in white_rows:
        if picked >= args.white_limit:
            break
        add(row["sha256"], 0, row.get("locator") or "", "white_v23", "benign")
        picked += 1
    print(f"[白] {args.white_manifest} 选中 {picked}", flush=True)
    for path_s in args.extra_white_manifests.split(","):
        path_s = path_s.strip()
        if not path_s:
            continue
        extra = read_manifest(Path(path_s))
        for row in extra:
            add(row["sha256"], 0, row.get("locator") or "", Path(path_s).stem.replace("manifest_", ""),
                "benign")
        print(f"[白] 额外 {Path(path_s).name}: {len(extra)}", flush=True)

    n_black = sum(1 for j in jobs if j["label"] == 1) + len(cache_rows)
    n_white = sum(1 for j in jobs if j["label"] == 0)
    print(f"[预算] 黑 {n_black} / 白 {n_white}（目标 1:1.1 → 白 {round(n_black * 1.1)}）", flush=True)

    # ---- 提取新样本特征 ----
    from concurrent.futures import ProcessPoolExecutor, as_completed

    t0 = time.time()
    extracted: list[dict] = []
    skipped = Counter()
    if jobs:
        with ProcessPoolExecutor(max_workers=max(1, args.workers), initializer=_init_worker) as pool:
            futures = {pool.submit(_extract_one, (j["sha256"], j["locator"])): j for j in jobs}
            done = 0
            for fut in as_completed(futures):
                job = futures[fut]
                done += 1
                try:
                    sha, ok, vec, err = fut.result()
                except Exception as exc:  # noqa: BLE001
                    sha, ok, vec, err = job["sha256"], False, None, type(exc).__name__
                if not ok or vec is None:
                    skipped[err or "unknown"] += 1
                    continue
                extracted.append({"sha256": sha, "label": job["label"], "X": vec,
                                  "source": job["source"], "family": job["family"]})
                if done % 2000 == 0:
                    print(f"  {done}/{len(jobs)} 提取 {len(extracted)} 跳过 {sum(skipped.values())} "
                          f"{time.time()-t0:.0f}s", flush=True)
    print(f"[提取] 新样本成功 {len(extracted)} 跳过 {dict(skipped)} {time.time()-t0:.0f}s", flush=True)

    # ---- 合并 ----
    X_parts: list[np.ndarray] = []
    y_parts: list[np.ndarray] = []
    sha_parts: list[str] = []
    src_parts: list[str] = []
    fam_parts: list[str] = []
    if cache_rows:
        rows = [r["row"] for r in cache_rows]
        X_parts.append(cached_X[rows])
        y_parts.append(np.ones(len(rows), np.int8))
        sha_parts.extend(str(z["sha"][i]).lower() for i in rows)
        src_parts.extend("v22_mal" for _ in rows)
        fam_parts.extend(fam_cached[i] for i in rows)
    if extracted:
        X_parts.append(np.stack([e["X"] for e in extracted]).astype(np.float32))
        y_parts.append(np.asarray([e["label"] for e in extracted], np.int8))
        sha_parts.extend(e["sha256"] for e in extracted)
        src_parts.extend(e["source"] for e in extracted)
        fam_parts.extend(e["family"] for e in extracted)
    X = np.vstack(X_parts).astype(np.float32)
    y = np.concatenate(y_parts)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(out, X=X, y=y,
                        sha=np.asarray(sha_parts),
                        ok=np.ones(len(y), bool),
                        source=np.asarray(src_parts),
                        family=np.asarray(fam_parts))
    summary = {
        "rows": len(y), "malicious": int((y == 1).sum()), "benign": int((y == 0).sum()),
        "from_v22_cache": len(cache_rows), "extracted": len(extracted),
        "skipped": dict(skipped), "seconds": round(time.time() - t0, 1),
        "out": str(out),
        "source_hist": dict(Counter(src_parts)),
    }
    (REPORTS / "build_v24_features.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

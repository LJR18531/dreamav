"""Build a clean canonical-test feature/token cache for the held-out stack check.

The canonical test split was not used to train the tree/191k/ECSA base models
or the stack meta-model. This script only reads PE bytes and extracts features/
mnemonic tokens; it never executes a sample.
"""
from __future__ import annotations

import csv
import multiprocessing as mp
import os
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
SPLIT = ROOT / "data/reports/dataset_split.csv"
OUT = ROOT / "data/cache/v10/clean_test"
FEATURES = OUT / "features.npz"
TOKENS = OUT / "ecsa_tokens.npz"
WORKERS = 12
_CHUNK = 64
# Huge test PEs can make one feature worker spend minutes without progress.
# The adjudication is explicitly reported on the bounded subset.
MAX_BYTES = 4 * 1024 * 1024


def _init_features() -> None:
    global _EX
    sys.path.insert(0, str(ROOT))
    from dreamav.features.pe_features import get_extractor
    _EX = get_extractor()


def _one_features(row):
    sha, path, y, family, bucket, source = row
    try:
        r = _EX.extract_file(path)
        if not getattr(r, "ok", False):
            return {"ok": False, "sha": sha, "error": str(getattr(r, "error", "extract_not_ok"))}
        v = np.asarray(r.vector, dtype=np.float32)
        if v.shape != (1653,):
            return {"ok": False, "sha": sha, "error": f"dim={v.shape}"}
        return {"ok": True, "sha": sha, "path": path, "y": int(y),
                "family": str(family), "bucket": str(bucket), "source": str(source),
                "X": v}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "sha": sha, "error": f"{type(exc).__name__}: {exc}"}


def _init_tokens() -> None:
    global _TOK
    sys.path.insert(0, str(ROOT))
    from dreamav.features.tripleprism_features import extract_tokens
    _TOK = extract_tokens


def _one_tokens(row):
    sha, path, y, family, bucket, source = row
    try:
        t = np.asarray(_TOK(path), dtype=np.int16).reshape(-1)
        if t.size != 256:
            if t.size < 256:
                t = np.pad(t, (0, 256 - t.size))
            else:
                t = t[:256]
        return {"ok": True, "sha": sha, "path": path, "y": int(y),
                "family": str(family), "bucket": str(bucket), "source": str(source),
                "T": t}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "sha": sha, "error": f"{type(exc).__name__}: {exc}"}


def rows():
    out = []
    seen = set()
    with SPLIT.open(encoding="utf-8", newline="") as fh:
        for r in csv.DictReader(fh):
            if str(r.get("split", "")).strip() != "test":
                continue
            sha = str(r.get("sha256", "")).strip().lower()
            path = str(r.get("path", "")).strip()
            if len(sha) != 64 or sha in seen or not path:
                continue
            try:
                p = Path(path)
                if not p.is_file() or p.stat().st_size > MAX_BYTES:
                    continue
            except OSError:
                continue
            seen.add(sha)
            out.append((sha, path, 1 if str(r.get("label")) == "black" else 0,
                        r.get("family") or "", r.get("bucket") or "", r.get("source") or ""))
    return out


def run_features(rs):
    print(f"[features] rows={len(rs)} workers={WORKERS}", flush=True)
    ctx = mp.get_context("spawn")
    ok, fail = [], []
    with ctx.Pool(WORKERS, initializer=_init_features, maxtasksperchild=_CHUNK) as pool:
        for i, r in enumerate(pool.imap_unordered(_one_features, rs, chunksize=8), 1):
            (ok if r.get("ok") else fail).append(r)
            if i % 1000 == 0 or i == len(rs):
                print(f"[features] {i}/{len(rs)} ok={len(ok)} fail={len(fail)}", flush=True)
    ok.sort(key=lambda x: x["sha"])
    np.savez_compressed(
        FEATURES,
        X=np.asarray([r["X"] for r in ok], dtype=np.float32),
        y=np.asarray([r["y"] for r in ok], dtype=np.int8),
        sha=np.asarray([r["sha"] for r in ok], dtype="U64"),
        family=np.asarray([r["family"] for r in ok], dtype="U64"),
        bucket=np.asarray([r["bucket"] for r in ok], dtype="U16"),
        path=np.asarray([r["path"] for r in ok], dtype="U260"),
    )
    print(f"[features] saved {len(ok)} fail={len(fail)} -> {FEATURES}", flush=True)
    return len(ok), len(fail)


def run_tokens(rs):
    print(f"[tokens] rows={len(rs)} workers={WORKERS}", flush=True)
    ctx = mp.get_context("spawn")
    ok, fail = [], []
    with ctx.Pool(WORKERS, initializer=_init_tokens, maxtasksperchild=_CHUNK) as pool:
        for i, r in enumerate(pool.imap_unordered(_one_tokens, rs, chunksize=8), 1):
            (ok if r.get("ok") else fail).append(r)
            if i % 1000 == 0 or i == len(rs):
                print(f"[tokens] {i}/{len(rs)} ok={len(ok)} fail={len(fail)}", flush=True)
    ok.sort(key=lambda x: x["sha"])
    np.savez_compressed(
        TOKENS,
        T=np.asarray([r["T"] for r in ok], dtype=np.int16),
        y=np.asarray([r["y"] for r in ok], dtype=np.int8),
        sha=np.asarray([r["sha"] for r in ok], dtype="U64"),
        family=np.asarray([r["family"] for r in ok], dtype="U64"),
        bucket=np.asarray([r["bucket"] for r in ok], dtype="U16"),
        path=np.asarray([r["path"] for r in ok], dtype="U260"),
    )
    print(f"[tokens] saved {len(ok)} fail={len(fail)} -> {TOKENS}", flush=True)
    return len(ok), len(fail)


def main() -> int:
    t0 = time.time()
    OUT.mkdir(parents=True, exist_ok=True)
    rs = rows()
    print(f"[rows] {len(rs)} test rows, elapsed={time.time()-t0:.1f}s", flush=True)
    nf, ff = run_features(rs)
    nt, ft = run_tokens(rs)
    print(f"[done] features={nf}/{ff} tokens={nt}/{ft} seconds={time.time()-t0:.1f}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


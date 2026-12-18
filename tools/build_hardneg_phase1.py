"""Phase 1 hard negative：从本机签名软件/安装器/补漏白样本抽特征，供训练增强。

不进入 held-out/benign 评测集；只作为训练负样本，避免评测泄漏。
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CACHE = ROOT / "data/cache/v10"
EVAL = ROOT / "data/cache/v10_eval"
CORPUS = ROOT / "data/corpus"
OUT = CACHE / "hardneg_phase1" / "features.npz"
REPORT = ROOT / "data/reports/phase1_hardneg.json"
SOURCES = [
    "manifest_white_program.csv",
    "manifest_white_program_c.csv",
    "manifest_white_appdata_programs.csv",
    "manifest_white_appdata_unsigned_20261204.csv",
    "manifest_white_program_audit_20261205.csv",
    "manifest_white_program_audit_unsigned_20261205.csv",
    "manifest_white_four_root_gap.csv",
    "manifest_white_four_root_gray_20261205.csv",
]


def eval_hashes() -> set[str]:
    out = set()
    for rel in ("live_heldout/features.npz", "benign_4k/features.npz", "benign_13397/features.npz"):
        z = np.load(EVAL / rel, allow_pickle=False)
        out.update(str(s).lower() for s in z["sha"])
    return out


def extract_one(job):
    sha, loc = job
    try:
        from dreamav.features.pe_features import PEFeatureExtractor
        r = PEFeatureExtractor().extract_file(loc, max_bytes=64 * 1024 * 1024)
        return sha, loc, r.vector if r.ok else None
    except Exception:
        return sha, loc, None


def main() -> int:
    ap = argparse.ArgumentParser(); ap.add_argument("--limit", type=int, default=6000)
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()
    banned = eval_hashes(); v5 = np.load(CACHE / "v5/features.npz", allow_pickle=False)
    seen = set(str(s).lower() for s in v5["sha"]) | banned
    rows = []; seen_local = set()
    for name in SOURCES:
        p = CORPUS / name
        if not p.exists(): continue
        for r in csv.DictReader(p.open(encoding="utf-8", errors="replace")):
            sha = (r.get("sha256") or "").lower(); loc = r.get("locator") or ""
            if len(sha) != 64 or sha in seen or sha in seen_local or not Path(loc).is_file():
                continue
            seen_local.add(sha); rows.append((sha, loc))
            if len(rows) >= args.limit: break
        if len(rows) >= args.limit: break
    print(f"[hardneg] candidates={len(rows)}", flush=True)
    X = []; kept = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for i, (sha, loc, vec) in enumerate(pool.map(extract_one, rows), 1):
            if vec is not None:
                X.append(vec); kept.append((sha, loc))
            if i % 500 == 0: print(f"[extract] {i}/{len(rows)} ok={len(X)}", flush=True)
    if not X: raise SystemExit("no features extracted")
    out = CACHE / "hardneg_phase1"; out.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(out / "features.npz", X=np.stack(X).astype(np.float32),
                        y=np.zeros(len(X), np.int8), sha=np.asarray([s for s, _ in kept]),
                        source=np.asarray(["hardneg"] * len(X)), family=np.asarray(["benign"] * len(X)))
    rep = {"candidates": len(rows), "kept": len(X), "out": str(OUT)}
    REPORT.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(json.dumps(rep, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

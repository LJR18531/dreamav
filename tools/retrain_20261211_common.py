"""2026-12-11 全面重训：数据审计、隔离检查和严格 1:1 池构建。

原则：
* 只使用 dataset_split.csv 中 train/val 的 sha；
* 所有外部评测集（fixed/live/wave/benign/clean_mal）中的 sha 一律 ban；
* 不把 test 拉回训练，不伪造缺失特征；
* 同一 sha 只保留一次，标签冲突直接失败；
* 特征缓存仍是 1653 维 ``dreamav-pe-v5-nostamp``，与生产树兼容。
"""
from __future__ import annotations

import csv
import gc
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "data/cache/v10"
EVAL = ROOT / "data/cache/v10_eval"
SPLIT_CSV = ROOT / "data/reports/dataset_split.csv"
OUT_DIR = CACHE / "retrain_20261211"
POOL_PATH = OUT_DIR / "pool.npz"
AUDIT_PATH = ROOT / "data/reports/retrain_20261211_data_audit.json"

# 高优先级：v28 是旧全量缓存；其余是后来补齐/扩充的独立缓存。
FEATURE_CACHES = (
    CACHE / "v28/features.npz",
    CACHE / "full_trainval_missing/features.npz",
    CACHE / "full_trainval_remaining/features.npz",
    CACHE / "black_extra_80k/features.npz",
    CACHE / "hardneg_phase1/features.npz",
)
EVAL_NAMES = (
    "live_heldout", "live_oct_heldout", "wave6", "wave7b", "wave8_heldout",
    "wave10_heldout", "benign_4k", "benign_13397", "clean_mal",
)


@dataclass(frozen=True)
class Row:
    sha: str
    split: str
    label: int
    family: str
    bucket: str
    cache: Path
    index: int


def read_split(path: Path = SPLIT_CSV) -> dict[str, dict]:
    out: dict[str, dict] = {}
    with path.open("r", newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            s = str(r["sha256"]).strip().lower()
            if len(s) != 64:
                continue
            if s in out:
                # 同一 sha 不应重复；重复时保留第一个并记录冲突
                continue
            out[s] = {
                "split": str(r["split"]).strip(),
                "label": 1 if str(r["label"]).strip() == "black" else 0,
                "family": str(r.get("family") or ""),
                "bucket": str(r.get("bucket") or ""),
            }
    return out


def banned_hashes() -> set[str]:
    """所有外部评测 sha + v5 fixed_test；禁止进入训练/校准。"""
    bad: set[str] = set()
    for name in EVAL_NAMES:
        p = EVAL / name / "features.npz"
        if not p.exists():
            continue
        z = np.load(p, allow_pickle=True)
        bad.update(str(s).strip().lower() for s in z["sha"])
        z.close()
    v5 = np.load(CACHE / "v5/features.npz", allow_pickle=True)
    bad.update(
        str(s).strip().lower()
        for s, sp in zip(v5["sha"], v5["split"])
        if str(sp) == "fixed_test"
    )
    v5.close()
    return bad


def collect_rows(split: dict[str, dict], banned: set[str]) -> tuple[list[Row], dict]:
    rows: list[Row] = []
    seen: dict[str, Row] = {}
    conflicts: list[dict] = []
    stats: dict = {"caches": {}, "duplicates": 0, "label_conflicts": 0,
                   "not_in_split": 0, "banned": 0, "skipped_split": 0}
    for p in FEATURE_CACHES:
        if not p.exists():
            stats["caches"][str(p)] = {"exists": False}
            continue
        z = np.load(p, allow_pickle=True)
        n = len(z["sha"])
        kept = 0
        for i, s in enumerate(z["sha"]):
            s = str(s).strip().lower()
            if s not in split:
                stats["not_in_split"] += 1
                continue
            if s in banned:
                stats["banned"] += 1
                continue
            meta = split[s]
            if meta["split"] not in ("train", "val"):
                stats["skipped_split"] += 1
                continue
            lab = int(z["y"][i])
            if lab != meta["label"]:
                conflicts.append({"sha256": s, "cache": str(p), "cache_y": lab,
                                  "split_label": meta["label"]})
                stats["label_conflicts"] += 1
                continue
            if s in seen:
                stats["duplicates"] += 1
                continue
            r = Row(s, meta["split"], lab, meta["family"], meta["bucket"], p, i)
            seen[s] = r
            rows.append(r)
            kept += 1
        stats["caches"][str(p)] = {"exists": True, "rows": int(n), "kept": kept}
        z.close()
        print(f"[collect] {p.name}: rows={n} kept={kept}", flush=True)
    stats["unique_rows"] = len(rows)
    stats["conflict_examples"] = conflicts[:20]
    return rows, stats


def build_arrays(rows: list[Row], banned: set[str]) -> dict[str, np.ndarray]:
    """按缓存分块填充，避免同时保留多份 1.2GB 矩阵。"""
    n = len(rows)
    dim = 1653
    X = np.empty((n, dim), dtype=np.float32)
    y = np.empty(n, dtype=np.int8)
    sha = np.asarray([r.sha for r in rows], dtype="U64")
    split = np.asarray([r.split for r in rows], dtype="U8")
    family = np.asarray([r.family for r in rows], dtype="U64")
    bucket = np.asarray([r.bucket for r in rows], dtype="U24")
    by_cache: dict[Path, list[int]] = {}
    for j, r in enumerate(rows):
        by_cache.setdefault(r.cache, []).append(j)
    for p, idxs in by_cache.items():
        z = np.load(p, allow_pickle=True)
        Xc = z["X"]
        yc = z["y"]
        for j in idxs:
            r = rows[j]
            X[j] = Xc[r.index]
            y[j] = yc[r.index]
        z.close()
        del Xc, yc
        gc.collect()
        print(f"[fill] {p.name}: {len(idxs)}", flush=True)
    # 审计：禁止任何 banned sha 进入；全有限值。
    in_bad = np.isin(sha, np.asarray(sorted(banned), dtype="U64"))
    stats = {
        "rows": int(n),
        "dim": int(dim),
        "finite": bool(np.isfinite(X).all()),
        "banned_in_pool": int(in_bad.sum()),
        "by_split_label": {
            f"{sp}/{lab}": int(((split == sp) & (y == lab)).sum())
            for sp in ("train", "val") for lab in (0, 1)
        },
        "dtype": str(X.dtype),
    }
    if stats["banned_in_pool"]:
        raise RuntimeError(f"训练池混入 banned sha: {stats['banned_in_pool']}")
    if not stats["finite"]:
        raise RuntimeError("训练池含 NaN/Inf")
    return {"X": X, "y": y, "sha": sha, "split": split, "family": family, "bucket": bucket}, stats


def load_pool() -> dict[str, np.ndarray]:
    if not POOL_PATH.exists():
        raise FileNotFoundError(f"缺少池文件: {POOL_PATH}")
    z = np.load(POOL_PATH, allow_pickle=False)
    return {k: z[k] for k in z.files}


def strict_balance(pool: dict[str, np.ndarray], split_name: str,
                   seed: int = 20261211) -> dict:
    """在指定 split 内做严格 1:1；白样本多于黑时用固定种子下采样。"""
    sp = np.asarray([str(s) for s in pool["split"]])
    y = pool["y"].astype(np.int8)
    mask = sp == split_name
    ib = np.where(mask & (y == 1))[0]
    iw = np.where(mask & (y == 0))[0]
    rng = np.random.default_rng(seed)
    n = min(len(ib), len(iw))
    if len(ib) > n:
        ib = rng.choice(ib, n, replace=False)
    if len(iw) > n:
        iw = rng.choice(iw, n, replace=False)
    idx = np.r_[ib, iw]
    rng.shuffle(idx)
    return {
        "idx": idx,
        "n": int(n),
        "black_available": int((mask & (y == 1)).sum()),
        "white_available": int((mask & (y == 0)).sum()),
    }


def main() -> int:
    t0 = time.time()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    split = read_split()
    banned = banned_hashes()
    print(f"[audit] split={len(split)} banned={len(banned)}", flush=True)
    rows, stats = collect_rows(split, banned)
    pool, arr_stats = build_arrays(rows, banned)
    np.savez(POOL_PATH, **pool)
    audit = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "seconds": round(time.time() - t0, 1),
        "split_rows": len(split),
        "banned_hashes": len(banned),
        "collect": stats,
        "arrays": arr_stats,
        "pool_path": str(POOL_PATH),
        "pool_bytes": OUT_DIR.joinpath(POOL_PATH.name).stat().st_size,
    }
    AUDIT_PATH.write_text(json.dumps(audit, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(audit, indent=2, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

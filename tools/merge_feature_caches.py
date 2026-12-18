"""把多个 features.npz 缓存按 sha256 合并成一个 base 缓存（维度必须一致）。

用途：v12 清单里有大量白样本其实在 v10_full / v11_12b 等旧缓存里已经提过特征，
只合并能显著减少 extract_safe_features 要补的样本数（病态慢样本少跑很多）。

用法：
  python tools/merge_feature_caches.py --out data/cache/v10/base_all/features.npz \
      data/cache/v10/v10_full/features.npz data/cache/v10/v11_full/features.npz \
      data/cache/v10/v11_12b/features.npz
"""
from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("inputs", nargs="+")
    args = ap.parse_args()

    out = Path(args.out)
    if not out.is_absolute():
        out = ROOT / out
    by_sha: dict[str, tuple[np.ndarray, int, bool, str]] = {}
    dim = None
    for name in args.inputs:
        path = Path(name)
        if not path.is_absolute():
            path = ROOT / path
        if not path.exists():
            print(f"[跳过] {path} 不存在")
            continue
        z = np.load(path)
        X = z["X"].astype(np.float32)
        y = z["y"].astype(np.int8)
        ok = z["ok"].astype(bool) if "ok" in z else np.ones(len(y), dtype=bool)
        sha = [str(s).lower() for s in z["sha"]]
        fams = z["families"].astype(str) if "families" in z else np.asarray([""] * len(y))
        if dim is None:
            dim = X.shape[1]
        elif X.shape[1] != dim:
            print(f"[跳过] {path} 维度 {X.shape[1]} != {dim}")
            continue
        added = 0
        for i, key in enumerate(sha):
            if key in by_sha:
                continue
            by_sha[key] = (X[i], int(y[i]), bool(ok[i]), str(fams[i]))
            added += 1
        print(f"[合并] {path.name}: {len(sha)} 条，新增 {added}，累计 {len(by_sha)}")

    keys = sorted(by_sha)
    X = np.zeros((len(keys), dim or 0), dtype=np.float32)
    y = np.zeros((len(keys),), dtype=np.int8)
    ok = np.zeros((len(keys),), dtype=bool)
    fams = np.empty((len(keys),), dtype=object)
    for i, key in enumerate(keys):
        X[i], y[i], ok[i], fams[i] = by_sha[key]
    out.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(out, X=X, y=y, sha=np.asarray(keys), ok=ok, families=np.asarray(fams, dtype=str))
    print(f"[输出] {out}: {len(keys)} 条, dim={dim}, ok={int(ok.sum())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

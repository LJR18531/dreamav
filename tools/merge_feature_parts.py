"""把 extract_safe_features.py 的 parts/*.npz 并行合并成训练用 features.npz（不压缩）。"""
from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import load_manifest  # noqa: E402
from dreamav.features.pe_features import FEATURE_DIM  # noqa: E402


def load_one(path: Path):
    try:
        z = np.load(path)
        return (
            z["X"].astype(np.float32),
            z["y"].astype(np.int8),
            [str(s).lower() for s in z["sha"]],
            z["ok"].astype(bool),
            [str(f) for f in z["families"]],
        )
    except Exception:  # noqa: BLE001
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="data/corpus/manifest_v11_train_1to1.2.csv")
    ap.add_argument("--base", default="data/cache/v10/v11_12b/features.npz")
    ap.add_argument("--parts", default="data/cache/v10/v11_full/features.npz.parts")
    ap.add_argument("--out", default="data/cache/v10/v11_full/features.npz")
    ap.add_argument("--workers", type=int, default=12)
    args = ap.parse_args()

    manifest = ROOT / args.manifest
    base_path = ROOT / args.base
    parts_dir = ROOT / args.parts
    out = ROOT / args.out

    samples = load_manifest(manifest)
    by_sha = {s.sha256.lower(): s for s in samples}
    base = np.load(base_path)
    base_X = base["X"]
    base_y = base["y"]
    base_ok = base["ok"] if "ok" in base else None
    base_map = {str(h).lower(): i for i, h in enumerate(base["sha"])}
    print(f"manifest={len(samples)} base={len(base_map)} parts={len(list(parts_dir.glob('*.npz')))}")

    inc: dict[str, tuple[np.ndarray, int, bool, str]] = {}
    paths = sorted(parts_dir.glob("*.npz"))
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for block in pool.map(load_one, paths):
            if block is None:
                continue
            X, y, shas, ok, fams = block
            for i, sha in enumerate(shas):
                if sha not in inc:
                    inc[sha] = (X[i], int(y[i]), bool(ok[i]), str(fams[i]))
    print(f"增量合并 {len(inc)} 条", flush=True)

    print("开始组装矩阵", flush=True)
    order = [s.sha256.lower() for s in samples if s.sha256.lower() in base_map or s.sha256.lower() in inc]
    print(f"order={len(order)}", flush=True)
    X = np.zeros((len(order), FEATURE_DIM), dtype=np.float32)
    y = np.zeros((len(order),), dtype=np.int8)
    ok = np.zeros((len(order),), dtype=bool)
    fams = np.empty((len(order),), dtype=object)
    for i, h in enumerate(order):
        fams[i] = by_sha[h].family
        if h in base_map:
            j = base_map[h]
            X[i] = base_X[j]
            y[i] = base_y[j]
            ok[i] = bool(base_ok[j]) if base_ok is not None else True
        else:
            vec, label, good, _fam = inc[h]
            X[i] = vec
            y[i] = label
            ok[i] = good
    print("开始写 npz", flush=True)
    out.parent.mkdir(parents=True, exist_ok=True)
    np.savez(out, X=X, y=y, sha=np.asarray(order), ok=ok, families=np.asarray(fams, dtype=str))
    print("写完 npz", flush=True)
    report = {"n_manifest": len(samples), "n_base": len(base_map), "n_inc": len(inc),
              "n_combined": len(order), "parsed_ok": float(ok.mean()), "out": str(out)}
    (ROOT / "data/reports/v11_features_merge.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

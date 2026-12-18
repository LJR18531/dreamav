"""两个树模型打分加权融合的快速评测（复用 eval 缓存，不重新提特征）。

用法：
  python tools/eval_blend.py --a v11_12b --b v12_1to1 --weights 0.5,0.5
  python tools/eval_blend.py --a v11_12b --b v12_12 --weights 0.6,0.4
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "data" / "models"
CACHE = ROOT / "data" / "cache" / "v10_eval"
SETS = {
    "wave6": (CACHE / "wave6" / "features.npz", 1),
    "wave8_heldout": (CACHE / "wave8_heldout" / "features.npz", 1),
    "wave7b": (CACHE / "wave7b" / "features.npz", 1),
    "clean_mal": (CACHE / "clean_mal" / "features.npz", 1),
    "live_heldout": (CACHE / "live_heldout" / "features.npz", 1),
    "benign_4k": (CACHE / "benign_4k" / "features.npz", 0),
    "benign_13397": (CACHE / "benign_13397" / "features.npz", 0),
}


def load(name: str) -> tuple[np.ndarray, np.ndarray]:
    z = np.load(SETS[name][0])
    return z["X"], z["y"]


def tpr_at_fpr(y: np.ndarray, s: np.ndarray, target: float) -> float:
    neg, pos = s[y == 0], s[y == 1]
    if len(neg) == 0 or len(pos) == 0:
        return float("nan")
    thr = float(np.quantile(neg, 1.0 - target))
    return float((pos >= thr).mean())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--a", required=True)
    ap.add_argument("--b", required=True)
    ap.add_argument("--weights", default="0.5,0.5")
    ap.add_argument("--sets", default="wave6,wave8_heldout,wave7b,clean_mal,live_heldout,benign_4k")
    args = ap.parse_args()
    wa, wb = [float(x) for x in args.weights.split(",")]
    ma = lgb.Booster(model_file=str(MODELS / f"tree_{args.a}.txt"))
    mb = lgb.Booster(model_file=str(MODELS / f"tree_{args.b}.txt"))
    wanted = [x.strip() for x in args.sets.split(",") if x.strip()]
    out = {}
    for name in wanted:
        if name not in SETS:
            continue
        X, y = load(name)
        s = wa * ma.predict(X) + wb * mb.predict(X)
        if SETS[name][1] == 0:
            out[name] = {"fp@0.75": float((s >= 0.75).mean()), "fp@0.9": float((s >= 0.9).mean())}
        else:
            out[name] = {"recall@0.75": float((s >= 0.75).mean()),
                         "recall@0.5": float((s >= 0.5).mean()),
                         "median": float(np.median(s))}
    # 组合集：wave6+4k、live+4k 的 TPR@FPR
    for mal in ("wave6", "live_heldout"):
        Xm, ym = load(mal)
        Xb, yb = load("benign_4k")
        s = np.concatenate([wa * ma.predict(Xm) + wb * mb.predict(Xm),
                            wa * ma.predict(Xb) + wb * mb.predict(Xb)])
        yy = np.concatenate([ym, yb])
        out[f"{mal}+4k"] = {f"tpr@fpr{f}": tpr_at_fpr(yy, s, f) for f in (0.001, 0.005, 0.01)}
    print(json.dumps({"a": args.a, "b": args.b, "weights": [wa, wb], "metrics": out},
                     ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

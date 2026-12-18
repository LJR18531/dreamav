"""OR (max) ensemble evaluation: main tree v11_12b + fresh tree v12b/v13.

The score is max(main, aux if aux >= aux_threshold else 0); main threshold fixed at 0.75.
Reports 2026-10 held-out (141), all fresh held-out (493), wave8, clean-72 and benign FPR.

Usage: python tools/ensemble_eval.py
Outputs: data/reports/ensemble_metrics.json, ensemble_tpr.png
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import lightgbm as lgb
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

MODELS = ROOT / "data" / "models"
CACHE = ROOT / "data" / "cache" / "v10_eval"
REPORTS = ROOT / "data" / "reports"
SETS = {
    "oct": CACHE / "live_oct_heldout" / "features.npz",
    "fresh_all": CACHE / "live_heldout" / "features.npz",
    "wave8": CACHE / "wave8_heldout" / "features.npz",
    "clean72": CACHE / "clean_mal" / "features.npz",
    "ben13k": CACHE / "benign_13397" / "features.npz",
    "ben4k": CACHE / "benign_4k" / "features.npz",
}
AUX_THRESHOLDS = (0.70, 0.75, 0.80, 0.85, 0.90, 0.95)


def main() -> int:
    z = {k: np.load(v) for k, v in SETS.items()}
    b = lgb.Booster(model_file=str(MODELS / "tree_v11_12b.txt"))
    aux = {"v12b": lgb.Booster(model_file=str(MODELS / "tree_v12b_1to1.txt")),
           "v13": lgb.Booster(model_file=str(MODELS / "tree_v13_1to1.txt"))}
    sb = {k: b.predict(v["X"]) for k, v in z.items()}
    sa = {name: {k: m.predict(v["X"]) for k, v in z.items()} for name, m in aux.items()}
    out = {"main": "v11_12b", "main_threshold": 0.75, "rows": []}
    for name, m in aux.items():
        for t in AUX_THRESHOLDS:
            row = {"aux": name, "aux_threshold": t}
            for key in ("oct", "fresh_all", "wave8", "clean72"):
                s = np.maximum(sb[key], np.where(sa[name][key] >= t, sa[name][key], 0.0))
                row[f"{key}_tpr"] = float((s >= 0.75).mean())
            for key in ("ben13k", "ben4k"):
                s = np.maximum(sb[key], np.where(sa[name][key] >= t, sa[name][key], 0.0))
                row[f"{key}_fpr"] = float((s >= 0.75).mean())
            out["rows"].append(row)
    (REPORTS / "ensemble_metrics.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")

    fig, ax = plt.subplots(figsize=(8, 4.6))
    for name in aux:
        xs = [r["aux_threshold"] for r in out["rows"] if r["aux"] == name]
        ys = [r["oct_tpr"] for r in out["rows"] if r["aux"] == name]
        ax.plot(xs, ys, marker="o", label=f"OR b + {name} (2026-10)")
        ys2 = [r["fresh_all_tpr"] for r in out["rows"] if r["aux"] == name]
        ax.plot(xs, ys2, marker="s", ls="--", label=f"OR b + {name} (all fresh)")
    ax.set_xlabel("aux model threshold (main threshold fixed 0.75)")
    ax.set_ylabel("recall @0.75")
    ax.set_ylim(0, 1.02)
    ax.grid(alpha=0.3)
    ax.legend(fontsize=8)
    ax.set_title("OR ensemble: main v11_12b + fresh tree")
    fig.tight_layout()
    fig.savefig(REPORTS / "ensemble_tpr.png", dpi=180)
    plt.close(fig)
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

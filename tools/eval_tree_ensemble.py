"""评估现有树模型在 live / benign_4k / hard-negative 上的阈值与集成。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.models.tree import lgb_feature_names  # noqa: E402

MODELS = ROOT / "data" / "models"
EVAL = ROOT / "data" / "cache" / "v10_eval"
OUT = ROOT / "data" / "reports" / "tree_ensemble_eval.json"
NAMES = list(lgb_feature_names())
SHORTCUTS = {
    "tree_lgbm.txt": (),
    "tree_v20_hdr.txt": ("header/checksum_valid", "header/has_debug"),
    "tree_v29_pruned.txt": ("header/checksum_valid", "header/has_debug"),
    "tree_v5b_safe.txt": ("header/checksum_valid", "header/has_debug"),
    "tree_v5b_pruned.txt": ("header/checksum_valid", "header/has_debug",
                            "header/pdb_present", "header/linker_version_major", "header/image_base_log"),
    "tree_v28.txt": (),
}


def load(p):
    z = np.load(p, allow_pickle=False)
    return {k: z[k] for k in z.files}


def prep(path, cut):
    e = load(path); X = e["X"].astype(np.float32)
    for c in cut:
        if c in NAMES:
            X[:, NAMES.index(c)] = 0.0
    return X, e["y"].astype(int)


def rates(y, s, th):
    return {"recall": round(float((s[y == 1] >= th).mean()), 4),
            "fpr": round(float((s[y == 0] >= th).mean()), 4)}


def main() -> int:
    sets = {}
    for name, rel in (("live", "live_heldout/features.npz"),
                      ("benign_4k", "benign_4k/features.npz"),
                      ("benign_13397", "benign_13397/features.npz")):
        p = EVAL / rel
        if p.exists():
            sets[name] = load(p)
    # hard negative: entropy top subset within benign_13397
    hn = None
    if "benign_13397" in sets:
        X, y = prep(EVAL / "benign_13397/features.npz", ())
        ent = X[:, NAMES.index("general/file_entropy")]
        order = np.argsort(ent)
        top = order[-6775:]
        hn = {"X": X[top], "y": np.zeros(len(top), dtype=int)}
    scores = {}
    for name, cut in SHORTCUTS.items():
        p = MODELS / name
        if not p.exists():
            continue
        m = lgb.Booster(model_file=str(p))
        scores[name] = {}
        for sname, e in sets.items():
            X, y = prep(EVAL / ({"live": "live_heldout/features.npz", "benign_4k": "benign_4k/features.npz",
                                  "benign_13397": "benign_13397/features.npz"}[sname]), cut)
            scores[name][sname] = {"y": y, "s": m.predict(X)}
        if hn is not None:
            Xh = hn["X"].copy()
            for c in cut:
                if c in NAMES:
                    Xh[:, NAMES.index(c)] = 0.0
            scores[name]["hard_negative"] = {"y": hn["y"], "s": m.predict(Xh)}
    out = {"models": {}, "ensembles": {}}
    for name, d in scores.items():
        r = {}
        for sname, v in d.items():
            y, s = v["y"], v["s"]
            item = {"n": int(len(y)), "auc": round(float(roc_auc_score(y, s)), 6) if len(np.unique(y)) == 2 else None}
            for th in (0.3, 0.4, 0.5, 0.6, 0.75):
                item[f"t{th}"] = rates(y, s, th)
            r[sname] = item
        out["models"][name] = r
    # 两两/三路加权，目标: live recall 最大，hn/b4 fpr 尽量低
    names = [n for n in scores if all(k in scores[n] for k in ("live", "benign_4k", "hard_negative"))]
    best = []
    for a in range(len(names)):
        for b in range(a + 1, len(names)):
            for wa in np.linspace(0, 1, 11):
                wb = 1 - wa
                combo = f"{names[a]}*{wa:.1f}+{names[b]}*{wb:.1f}"
                sl = scores[names[a]]["live"]["s"] * wa + scores[names[b]]["live"]["s"] * wb
                yl = scores[names[a]]["live"]["y"]
                sh = scores[names[a]]["hard_negative"]["s"] * wa + scores[names[b]]["hard_negative"]["s"] * wb
                sb = scores[names[a]]["benign_4k"]["s"] * wa + scores[names[b]]["benign_4k"]["s"] * wb
                for th in (0.3, 0.4, 0.5, 0.6):
                    rec = float((sl[yl == 1] >= th).mean())
                    fph = float((sh >= th).mean())
                    fpb = float((sb >= th).mean())
                    best.append({"combo": combo, "th": th, "live_recall": round(rec, 4),
                                 "hn_fpr": round(fph, 4), "b4_fpr": round(fpb, 4),
                                 "n": int(len(yl))})
    feasible = [x for x in best if x["hn_fpr"] <= 0.01 and x["b4_fpr"] <= 0.01]
    feasible.sort(key=lambda x: (-x["live_recall"], x["hn_fpr"], x["b4_fpr"]))
    out["ensembles"] = feasible[:30] or best[:30]
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"models": {k: {s: {kk: vv for kk, vv in v.items() if kk != "n"} for s, v in d.items()} for k, d in out["models"].items()},
                      "top": (feasible[:10] or best[:10])}, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""最终统一评测：新鲜留出 / 2026-10 / 白样本误报 / 与生产树 OR 融合 / 特征空间攻击。

所有评测集缓存都在 data/cache/v10_eval/ 下；模型打分口径与训练完全一致
（dreamav-pe-v5-nostamp，1653 维）。

用法：
  python tools/final_eval.py --models v14=tree_v14_1to1.txt,v15=tree_v15_hn.txt,v16=tree_v16_adv.txt
  python tools/final_eval.py --models v17=tree_v17_all.txt --attack 20,100
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

CACHE = ROOT / "data" / "cache" / "v10_eval"
MODELS = ROOT / "data" / "models"
CORPUS = ROOT / "data" / "corpus"
REPORTS = ROOT / "data" / "reports"
AUC = float("nan")


def load_set(name: str) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    z = np.load(CACHE / name / "features.npz")
    X = z["X"].astype(np.float32)
    y = z["y"].astype(np.int8)
    sha = np.asarray([str(s).lower() for s in z["sha"]])
    return X, y, sha


def read_shas(path: Path, label: int | None = None) -> set[str]:
    out: set[str] = set()
    with path.open(encoding="utf-8-sig", newline="") as fh:
        for r in csv.DictReader(fh):
            if label is not None and int(r["label"]) != label:
                continue
            out.add(r["sha256"].lower())
    return out


def recall(scores: np.ndarray, thr: float) -> float:
    return float((scores >= thr).mean()) if len(scores) else float("nan")


def fp_rate(scores: np.ndarray, thr: float) -> float:
    return float((scores >= thr).mean()) if len(scores) else float("nan")


def auc_score(y: np.ndarray, s: np.ndarray) -> float:
    pos = y == 1
    neg = y == 0
    if pos.sum() == 0 or neg.sum() == 0:
        return float("nan")
    order = np.argsort(s, kind="mergesort")
    ranks = np.empty(len(s), dtype=np.float64)
    ranks[order] = np.arange(1, len(s) + 1, dtype=np.float64)
    v = s[order]
    i = 0
    while i < len(v):
        j = i + 1
        while j < len(v) and v[j] == v[i]:
            j += 1
        if j - i > 1:
            ranks[order[i:j]] = ranks[order[i:j]].mean()
        i = j
    n_pos, n_neg = int(pos.sum()), int(neg.sum())
    return float((ranks[pos].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def tpr_at_fpr(pos: np.ndarray, neg: np.ndarray, fpr: float) -> tuple[float, float]:
    if len(pos) == 0 or len(neg) == 0:
        return float("nan"), float("nan")
    thr = float(np.quantile(neg, 1.0 - fpr, method="higher"))
    return float((pos >= thr).mean()), thr


def fpr_at_tpr(pos: np.ndarray, neg: np.ndarray, tpr: float) -> float:
    if len(pos) == 0 or len(neg) == 0:
        return float("nan")
    thr = float(np.quantile(pos, 1.0 - tpr, method="lower"))
    return float((neg >= thr).mean())


def attack(booster: lgb.Booster, X: np.ndarray, target: np.ndarray, budget: int,
           threshold: float = 0.75) -> np.ndarray:
    """与 tools/train_adv.py 相同的 SHAP 贪心特征消减攻击（特征空间，不生成 PE）。"""
    Xa = X.copy()
    for i in range(len(X)):
        if booster.predict(Xa[i:i + 1])[0] < threshold:
            continue
        for _ in range(budget):
            contrib = np.asarray(booster.predict(Xa[i:i + 1], pred_contrib=True))[0, :-1]
            applied = False
            for j in np.argsort(-contrib)[:10]:
                if contrib[j] <= 1e-6:
                    break
                cand = min(float(Xa[i, j]), float(target[j]))
                if cand >= Xa[i, j] - 1e-9:
                    cand = 0.0
                if cand < Xa[i, j] - 1e-9:
                    Xa[i, j] = cand
                    applied = True
                    break
            if not applied:
                break
            if booster.predict(Xa[i:i + 1])[0] < threshold:
                break
    return Xa


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="v14=tree_v14_1to1.txt,v15=tree_v15_hn.txt,v16=tree_v16_adv.txt")
    ap.add_argument("--attack", default="", help="逗号分隔的攻击预算，如 20,100")
    ap.add_argument("--out", default="data/reports/final_eval.json")
    args = ap.parse_args()

    sets = {}
    for name in ("live_heldout", "live_oct_heldout", "wave6", "wave8_heldout",
                 "clean_mal", "wave7b", "benign_13397", "benign_4k"):
        try:
            sets[name] = load_set(name)
        except Exception as exc:  # noqa: BLE001
            print(f"[跳过] {name}: {exc}")
    b13_X, b13_y, b13_sha = sets["benign_13397"]
    untouched = read_shas(CORPUS / "manifest_benign_hn_eval.csv", 0)
    keep = np.array([s in untouched for s in b13_sha])
    sets["benign_untouched"] = (b13_X[keep], b13_y[keep], b13_sha[keep])
    print(f"[集] untouched benign n={int(keep.sum())}")

    target = np.median(sets["benign_4k"][0], axis=0)
    prod = lgb.Booster(model_file=str(MODELS / "tree_lgbm.txt"))
    prod_sets = {k: prod.predict(v[0]) for k, v in sets.items()}

    specs = []
    for item in args.models.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" in item:
            name, fname = item.split("=", 1)
        else:
            name, fname = item, item
        specs.append((name, MODELS / fname))

    budgets = [int(x) for x in args.attack.split(",") if x.strip()]
    report: dict = {"models": {}, "attack_budgets": budgets}

    for name, path in specs:
        booster = lgb.Booster(model_file=str(path))
        sc = {k: booster.predict(v[0]) for k, v in sets.items()}
        fresh, octX = sc["live_heldout"], sc["live_oct_heldout"]
        ben_u = sc["benign_untouched"]
        ben4 = sc["benign_4k"]
        entry = {
            "file": str(path.relative_to(ROOT)),
            "fresh_recall": {t: recall(fresh, t) for t in (0.5, 0.75, 0.9)},
            "oct_recall": {t: recall(octX, t) for t in (0.5, 0.75, 0.9)},
            "fp_untouched": {t: fp_rate(ben_u, t) for t in (0.5, 0.75, 0.9)},
            "fp_4k": {t: fp_rate(ben4, t) for t in (0.5, 0.75, 0.9)},
            "fp_13397": {t: fp_rate(sc["benign_13397"], t) for t in (0.5, 0.75, 0.9)},
            "fp_untouched_count": {t: int((ben_u >= t).sum()) for t in (0.75, 0.9)},
            "auc_fresh_vs_untouched": auc_score(
                np.concatenate([np.ones(len(fresh)), np.zeros(len(ben_u))]),
                np.concatenate([fresh, ben_u])),
            "oct_tpr_at_fpr_0.003": tpr_at_fpr(octX, ben_u, 0.003)[0],
            "oct_tpr_at_fpr_0.005": tpr_at_fpr(octX, ben_u, 0.005)[0],
            "oct_fpr_at_tpr_0.98": fpr_at_tpr(octX, ben_u, 0.98),
            "fresh_median": float(np.median(fresh)),
            "or_prod": {},
        }
        for thr in (0.75, 0.78, 0.80, 0.85):
            fused = {k: np.maximum(prod_sets[k], np.where(sc[k] >= thr, sc[k], -1.0)) for k in sets}
            f = fused["live_heldout"]
            o = fused["live_oct_heldout"]
            entry["or_prod"][f"aux@={thr}"] = {
                "fresh_recall": {t: recall(f, t) for t in (0.5, 0.75, 0.9)},
                "oct_recall": {t: recall(o, t) for t in (0.5, 0.75, 0.9)},
                "fp_untouched": {t: fp_rate(fused["benign_untouched"], t) for t in (0.75, 0.9)},
                "fp_4k": {t: fp_rate(fused["benign_4k"], t) for t in (0.75, 0.9)},
                "oct_tpr_at_fpr_0.003": tpr_at_fpr(o, fused["benign_untouched"], 0.003)[0],
            }
        for b in budgets:
            t0 = time.time()
            Xa = attack(booster, sets["live_heldout"][0], target, b)
            attacked = booster.predict(Xa)
            det = int((fresh >= 0.75).sum())
            ev = int(((fresh >= 0.75) & (attacked < 0.75)).sum())
            entry[f"attack_{b}"] = {
                "clean_recall": float((fresh >= 0.75).mean()),
                "attacked_recall": float((attacked >= 0.75).mean()),
                "evasion_on_detected": float(ev / max(1, det)),
                "seconds": round(time.time() - t0, 1),
            }
            print(f"[攻击] {name} budget={b}: attacked_recall={entry[f'attack_{b}']['attacked_recall']:.4f} "
                  f"evasion={entry[f'attack_{b}']['evasion_on_detected']:.3f}", flush=True)
        report["models"][name] = entry
        print(f"\n== {name} ==")
        print(f" fresh@0.75={entry['fresh_recall'][0.75]:.4f} @0.5={entry['fresh_recall'][0.5]:.4f} "
              f"oct@0.75={entry['oct_recall'][0.75]:.4f} fp_untouched@0.75={entry['fp_untouched'][0.75]:.4f} "
              f"fp4k@0.75={entry['fp_4k'][0.75]:.4f} fp13k@0.75={entry['fp_13397'][0.75]:.4f}")
        print(f" oct tpr@fpr0.3%={entry['oct_tpr_at_fpr_0.003']:.4f} fpr@tpr98%={entry['oct_fpr_at_tpr_0.98']:.4f}")
        for key, val in entry["or_prod"].items():
            print(f" {key}: fresh@0.75={val['fresh_recall'][0.75]:.4f} oct@0.75={val['oct_recall'][0.75]:.4f} "
                  f"fpU@0.75={val['fp_untouched'][0.75]:.4f} fp4k@0.75={val['fp_4k'][0.75]:.4f}")

    out = Path(args.out)
    if not out.is_absolute():
        out = ROOT / out
    out.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"\n[输出] {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

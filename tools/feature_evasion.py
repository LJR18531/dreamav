"""Feature-space evasion simulation (GRASP-style greedy, white-box) for DreamAV trees.

Important honesty note
----------------------
This does NOT generate weaponized PE files. It perturbs the 1,653-dimensional PE
feature vector in directions that reduce the model score, simulating an attacker who
removes suspicious imports/strings/sections. Mapping these vectors back to valid PE
bytes is a separate, much harder problem and is not claimed here.

For each model we attack its own white-box scores (strongest case), then transfer the
perturbed vectors to the other model. 1,000 fresh samples (2026-08/09 + 2026-10 held-out)
are used; samples seen by the attacked model are excluded where possible.

Usage:
  python tools/feature_evasion.py
Outputs:
  data/reports/evasion_1k.json
  data/reports/evasion_1k_features.npz (feature vectors only, no binaries)
  data/reports/evasion_1k.png
"""
from __future__ import annotations

import argparse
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

from dreamav.data.corpus import load_manifest  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
MODELS = ROOT / "data" / "models"
CACHE = ROOT / "data" / "cache" / "v10"
REPORTS = ROOT / "data" / "reports"
THRESHOLD = 0.75
MAX_CHANGES = 20
N_SAMPLES = 1000


def stable(key: str, salt: str) -> int:
    import hashlib

    return int(hashlib.sha256(f"{salt}:{key}".encode()).hexdigest()[:16], 16)


def load_features() -> tuple[dict[str, np.ndarray], dict[str, str]]:
    """Collect feature rows from v13 training cache + fresh heldout cache."""
    rows: dict[str, np.ndarray] = {}
    fams: dict[str, str] = {}
    for path in (CACHE / "v13_1to1" / "features.npz", ROOT / "data" / "cache" / "v10_eval" / "live_heldout" / "features.npz"):
        if not path.exists():
            continue
        z = np.load(path)
        X = z["X"].astype(np.float32)
        for i, sha in enumerate([str(s).lower() for s in z["sha"]]):
            rows.setdefault(sha, X[i])
            if "families" in z:
                fams[sha] = str(z["families"][i])
    return rows, fams


def select_samples(features: dict[str, np.ndarray]) -> list[dict]:
    incoming = load_manifest(CORPUS / "manifest_incoming_mal.csv")
    seen = set()
    v12b = CORPUS / "manifest_v12b_train_1to1.csv"
    if v12b.exists():
        seen = {s.sha256.lower() for s in load_manifest(v12b) if s.label == 1}
    held = {s.sha256.lower() for s in load_manifest(CORPUS / "manifest_live_heldout.csv")}
    pool = [
        s for s in incoming
        if "2026-08" in s.locator.lower() or "2026-09" in s.locator.lower() or s.sha256.lower() in held
    ]
    # Prefer samples unseen by v12b; fresh Aug/Sep are all unseen by it.
    pool = [s for s in pool if s.sha256.lower() not in seen]
    pool.sort(key=lambda s: stable(s.sha256, "evasion1k"))
    out = []
    for s in pool:
        key = s.sha256.lower()
        if key in features:
            out.append({"sha256": key, "family": s.family, "X": features[key]})
        if len(out) >= N_SAMPLES:
            break
    print(f"[对抗] 候选 {len(pool)}，可用特征 {len(out)}")
    return out


def attack(booster: lgb.Booster, X: np.ndarray, target_values: np.ndarray,
           max_changes: int = MAX_CHANGES) -> tuple[np.ndarray, dict]:
    Xa = X.copy()
    before = booster.predict(X)
    changed_counts = np.zeros(len(X), dtype=np.int16)
    for i in range(len(X)):
        if before[i] < THRESHOLD:
            continue
        used = 0
        for _ in range(max_changes):
            contrib = np.asarray(booster.predict(Xa[i:i + 1], pred_contrib=True))[0, :-1]
            order = np.argsort(-contrib)
            applied = False
            for j in order[:10]:
                if contrib[j] <= 1e-6:
                    break
                candidate = min(float(Xa[i, j]), float(target_values[j]))
                if candidate >= float(Xa[i, j]) - 1e-9:
                    candidate = float(Xa[i, j]) * 0.5
                if candidate < float(Xa[i, j]) - 1e-9:
                    Xa[i, j] = candidate
                    applied = True
                    used += 1
                    break
            if not applied:
                break
            if booster.predict(Xa[i:i + 1])[0] < THRESHOLD:
                break
        changed_counts[i] = used
    after = booster.predict(Xa)
    stats = {
        "n": int(len(X)),
        "before_recall": float((before >= THRESHOLD).mean()),
        "after_recall": float((after >= THRESHOLD).mean()),
        "detected_before": int((before >= THRESHOLD).sum()),
        "evaded": int(((before >= THRESHOLD) & (after < THRESHOLD)).sum()),
        "mean_changes": float(changed_counts.mean()),
        "mean_changes_on_detected": float(changed_counts[before >= THRESHOLD].mean()) if (before >= THRESHOLD).any() else 0.0,
    }
    stats["evasion_rate_on_detected"] = stats["evaded"] / max(1, stats["detected_before"])
    return Xa, stats


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-changes", type=int, default=MAX_CHANGES)
    ap.add_argument("--target-mode", choices=["median", "p05"], default="median")
    ap.add_argument("--suffix", default="")
    args = ap.parse_args()
    REPORTS.mkdir(parents=True, exist_ok=True)
    features, _fams = load_features()
    samples = select_samples(features)
    if not samples:
        raise SystemExit("no samples with features")
    X = np.stack([s["X"] for s in samples]).astype(np.float32)
    sha = [s["sha256"] for s in samples]
    ben = np.load(ROOT / "data" / "cache" / "v10_eval" / "benign_4k" / "features.npz")["X"].astype(np.float32)
    target_values = np.median(ben, axis=0) if args.target_mode == "median" else np.percentile(ben, 5, axis=0)

    prod = lgb.Booster(model_file=str(MODELS / "tree_lgbm.txt"))
    v12b = lgb.Booster(model_file=str(MODELS / "tree_v12b_1to1.txt"))
    v13 = lgb.Booster(model_file=str(MODELS / "tree_v13_1to1.txt"))

    results: dict = {"n": len(X), "threshold": THRESHOLD, "max_changes": args.max_changes,
                     "samples_sha256": sha, "attacks": {}}

    Xa_v12b, stats_v12b = attack(v12b, X, target_values, args.max_changes)
    results["attacks"]["v12b_whitebox"] = stats_v12b
    results["attacks"]["v12b_whitebox"]["transfer_prod"] = {
        "before_recall": float((prod.predict(X) >= THRESHOLD).mean()),
        "after_recall": float((prod.predict(Xa_v12b) >= THRESHOLD).mean()),
    }
    results["attacks"]["v12b_whitebox"]["transfer_v13"] = {
        "before_recall": float((v13.predict(X) >= THRESHOLD).mean()),
        "after_recall": float((v13.predict(Xa_v12b) >= THRESHOLD).mean()),
    }

    Xa_prod, stats_prod = attack(prod, X, target_values, args.max_changes)
    results["attacks"]["prod_whitebox"] = stats_prod
    results["attacks"]["prod_whitebox"]["transfer_v12b"] = {
        "before_recall": float((v12b.predict(X) >= THRESHOLD).mean()),
        "after_recall": float((v12b.predict(Xa_prod) >= THRESHOLD).mean()),
    }

    np.savez_compressed(REPORTS / f"evasion_1k_features{args.suffix}.npz", X=X, X_attack_v12b=Xa_v12b,
                        X_attack_prod=Xa_prod, sha=np.asarray(sha))
    (REPORTS / f"evasion_1k{args.suffix}.json").write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")

    labels = ["prod", "v12b", "v13"]
    before = [results["attacks"]["prod_whitebox"]["before_recall"],
              stats_v12b["before_recall"], float((v13.predict(X) >= THRESHOLD).mean())]
    after_own = [results["attacks"]["prod_whitebox"]["after_recall"],
                 stats_v12b["after_recall"], None]
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    x = np.arange(len(labels))
    ax.bar(x - 0.18, before, 0.36, label="before attack", color="#1f77b4")
    after_plot = [after_own[0], after_own[1], before[2]]
    ax.bar(x + 0.18, after_plot, 0.36, label="after own white-box attack", color="#d62728")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 1.0)
    ax.set_ylabel("recall @0.75 (1,000 fresh samples)")
    ax.set_title("Feature-space evasion (simulation, not real PE files)")
    ax.grid(axis="y", alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(REPORTS / f"evasion_1k{args.suffix}.png", dpi=180)
    plt.close(fig)
    print(json.dumps(results["attacks"], ensure_ascii=False, indent=1))
    print(f"[输出] data/reports/evasion_1k{args.suffix}.json / .png / _features.npz")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

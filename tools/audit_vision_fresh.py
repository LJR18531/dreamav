"""视觉分支在真实 2026 新鲜样本上的审计（旧 bitremal.onnx vs 新 vision_v17）。

旧模型只见过 2026-10 以前的部分语料，且训练缓存只有 5,060 条；本脚本用
1,015 条新鲜留出 + 141 条 2026-10 + 4,000 条白样本做真实对比。

用法：
  python tools/audit_vision_fresh.py
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import load_manifest  # noqa: E402
from dreamav.vision.dataset import build_feature_cache, load_feature_cache  # noqa: E402
from dreamav.vision.onnx_detector import load_detector  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
AUDIT = ROOT / "data" / "cache" / "vision_audit"
REPORTS = ROOT / "data" / "reports"

SETS = {
    "fresh_1015": "manifest_live_heldout.csv",
    "oct_141": "manifest_live_oct_heldout.csv",
    "benign_4k": "manifest_unseen_benign_4k.csv",
}
MODELS = {
    "bitremal_old": (ROOT / "data" / "models" / "vision" / "bitremal.onnx"),
    "vision_v17": (ROOT / "data" / "models" / "vision_v17" / "bitremal.onnx"),
}


def score_cache(detector, cache: dict) -> np.ndarray:
    n = len(cache["label"])
    out = np.zeros(n, dtype=np.float64)
    for i in range(n):
        feats = SimpleNamespace(raw=cache["raw"][i], asm=cache["asm"][i],
                                entropy=cache["entropy"][i], imports=cache["imports"][i])
        out[i] = detector.predict_features(feats)
    return out


def auc_score(y: np.ndarray, s: np.ndarray) -> float:
    pos, neg = y == 1, y == 0
    order = np.argsort(s, kind="mergesort")
    ranks = np.empty(len(s), dtype=np.float64)
    ranks[order] = np.arange(1, len(s) + 1, dtype=np.float64)
    n_pos, n_neg = int(pos.sum()), int(neg.sum())
    return float((ranks[pos].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def main() -> int:
    caches = {}
    for name, fname in SETS.items():
        samples = load_manifest(CORPUS / fname)
        path = AUDIT / name
        t0 = time.time()
        build_feature_cache(samples=samples, cache_dir=path, workers=6, verbose=False)
        caches[name] = load_feature_cache(path)
        print(f"[缓存] {name}: {len(samples)} 条 {time.time() - t0:.0f}s", flush=True)

    out: dict = {"sets": list(SETS), "models": {}}
    benign = caches["benign_4k"]["label"] == 0
    for mname, onnx in MODELS.items():
        if not onnx.exists():
            print(f"[跳过] {onnx} 不存在")
            continue
        det = load_detector(onnx_path=onnx)
        entry: dict = {"onnx": str(onnx.relative_to(ROOT)), "threshold": det.threshold}
        scores = {}
        for name, cache in caches.items():
            t0 = time.time()
            s = score_cache(det, cache)
            scores[name] = s
            y = cache["label"]
            masks = {0.5: s >= 0.5, 0.9: s >= 0.9}
            if int(y.sum()):
                entry[name] = {f"recall@{t}": float(m.mean()) for t, m in masks.items()}
                entry[name]["n"] = int(len(y))
            else:
                entry[name] = {f"fp@{t}": float(m.mean()) for t, m in masks.items()}
                entry[name]["n"] = int(len(y))
            print(f"[{mname}] {name} {time.time() - t0:.0f}s {entry[name]}", flush=True)
        # 以 benign_4k 为负样本，算新鲜集的 TPR@FPR
        neg = scores["benign_4k"]
        for mname2 in ("fresh_1015", "oct_141"):
            pos = scores[mname2]
            for fpr in (0.005, 0.01, 0.02, 0.05):
                thr = float(np.quantile(neg, 1.0 - fpr, method="higher"))
                entry.setdefault(mname2, {})[f"tpr@fpr{fpr}"] = float((pos >= thr).mean())
        entry["auc_fresh_vs_4k"] = auc_score(
            np.concatenate([np.ones(len(scores["fresh_1015"])), np.zeros(len(neg))]),
            np.concatenate([scores["fresh_1015"], neg]))
        out["models"][mname] = entry
        print(f"[{mname}] AUC(fresh vs 4k)={entry['auc_fresh_vs_4k']:.4f}")

    (REPORTS / "vision_fresh_audit.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

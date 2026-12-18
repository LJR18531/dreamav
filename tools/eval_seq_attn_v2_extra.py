"""v2 补充评估：家族干净 fixed 子集 + live_heldout 外部召回 + 与 v29 对比。

用法::

    .venv\\Scripts\\python.exe tools/eval_seq_attn_v2_extra.py
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import Sample, read_sample  # noqa: E402
from dreamav.features.seq_tokenizer import tokenize_pe as tokenize_v1  # noqa: E402
from dreamav.features.seq_tokenizer_v2 import MAX_READ_BYTES, tokenize_pe  # noqa: E402
from dreamav.models.seq_attn import load_model as load_v1  # noqa: E402
from dreamav.models.seq_attn_v2 import load_model  # noqa: E402
from tools.train_seq_attn_v2 import (  # noqa: E402
    binary_metrics,
    load_cache,
    predict,
    read_manifest,
    sigmoid,
    threshold_for_fpr,
)

MODEL_DIR = ROOT / "data/models/seq_attn_v2/v30_clean"
CACHE = ROOT / "data/cache/seq_attn_v30_clean"
MANIFEST = ROOT / "data/corpus/manifest_v30_attention.csv"
LIVE = ROOT / "data/corpus/manifest_live_heldout.csv"
OLD_CACHE = ROOT / "data/cache/seq_attn_v29_clean"
OLD_MODEL = ROOT / "data/models/seq_attn/v29_clean/model.pt"


def main() -> int:
    metrics = json.loads((MODEL_DIR / "metrics.json").read_text(encoding="utf-8"))
    temp = float(metrics.get("temperature", 1.0))
    fixed_thr = float(metrics["fixed_test_calibrated"]["threshold_at_fpr_1pct"])
    val_thr = float(metrics.get("val_threshold_at_fpr1", fixed_thr))
    model = load_model(MODEL_DIR / "model.pt")

    X, order = load_cache(CACHE)
    rows = read_manifest(MANIFEST)
    by_sha = {r["sha256"].lower(): r for r in rows}
    idx = {s: i for i, s in enumerate(order)}
    split = json.loads((MODEL_DIR / "split.json").read_text(encoding="utf-8"))
    train_fams = {
        by_sha[s.lower()].get("family", "Unknown")
        for s in split["train_sha"]
        if s.lower() in by_sha and int(by_sha[s.lower()]["label"]) == 1
    }

    def subset(split_name: str, clean_family: bool = False):
        rr, ii = [], []
        for r in rows:
            if r["split"] != split_name:
                continue
            if clean_family and r.get("family", "Unknown") in train_fams:
                continue
            i = idx.get(r["sha256"].lower())
            if i is None or float(X[i, :, 32].sum()) < 1:
                continue
            rr.append(r); ii.append(i)
        return rr, np.asarray(ii, dtype=np.int64)

    out = {}
    fixed_rows, fixed_idx = subset("fixed_test")
    y = np.asarray([int(r["label"]) for r in fixed_rows])
    logits = predict(model, X[fixed_idx].astype(np.float32))
    out["fixed_all"] = binary_metrics(y, logits / temp)

    clean_rows, clean_idx = subset("fixed_test", clean_family=True)
    yc = np.asarray([int(r["label"]) for r in clean_rows])
    lc = predict(model, X[clean_idx].astype(np.float32))
    out["fixed_family_clean"] = binary_metrics(yc, lc / temp)
    clean_thr = out["fixed_family_clean"]["threshold_at_fpr_1pct"]
    print(f"[fixed] all n={len(fixed_rows)} clean n={len(clean_rows)} thr_clean={clean_thr:.4f}", flush=True)

    temp_rows, temp_idx = subset("temporal_test")
    lt = predict(model, X[temp_idx].astype(np.float32))
    out["temporal"] = {
        "n": int(len(temp_rows)),
        "recall_at_0.5": float((sigmoid(lt / temp) >= 0.5).mean()),
        "recall_at_val_thr": float((sigmoid(lt / temp) >= val_thr).mean()),
        "recall_at_fixed_thr_for_reference": float((sigmoid(lt / temp) >= fixed_thr).mean()),
    }

    white_rows, white_idx = subset("white_vendor_test")
    lw = predict(model, X[white_idx].astype(np.float32))
    out["white_vendor"] = {
        "n": int(len(white_rows)),
        "fpr_at_0.5": float((sigmoid(lw / temp) >= 0.5).mean()),
        "fpr_at_val_thr": float((sigmoid(lw / temp) >= val_thr).mean()),
        "fpr_at_fixed_thr_for_reference": float((sigmoid(lw / temp) >= fixed_thr).mean()),
    }

    bz_rows, bz_idx = subset("bazaar_test")
    if len(bz_rows):
        lb = predict(model, X[bz_idx].astype(np.float32))
        out["bazaar_source_shift"] = {
            "n": int(len(bz_rows)),
            "recall_at_0.5": float((sigmoid(lb / temp) >= 0.5).mean()),
            "recall_at_val_thr": float((sigmoid(lb / temp) >= val_thr).mean()),
        }

    # live_heldout：外部恶意样本，v2/v1 tokenizer + 模型
    live_rows = read_manifest(LIVE)
    v2_scores, v1_scores = [], []
    v2_ok = v1_ok = 0
    v1_model = load_v1(OLD_MODEL)
    for r in live_rows:
        try:
            sample = Sample(
                sha256=r["sha256"].lower(), label=1, size=int(r["size"]),
                family=r.get("family", "Unknown"), kind="file", locator=r["locator"],
            )
            data = read_sample(sample, max_bytes=MAX_READ_BYTES)
        except Exception:
            continue
        try:
            r2 = tokenize_pe(data, declared_size=int(r["size"]))
            if r2.ok:
                v2_scores.append(float(predict(model, torch.from_numpy(r2.tokens[None].astype(np.float32)))[0]))
                v2_ok += 1
        except Exception:
            pass
        try:
            r1 = tokenize_v1(data, declared_size=int(r["size"]))
            if r1.ok:
                v1_scores.append(float(predict(v1_model, torch.from_numpy(r1.tokens[None].astype(np.float32)))[0]))
                v1_ok += 1
        except Exception:
            pass
    out["live_heldout"] = {
        "n": len(live_rows), "v2_ok": v2_ok, "v1_ok": v1_ok,
        "v2_recall@0.5": float((sigmoid(np.asarray(v2_scores) / temp) >= 0.5).mean()) if v2_scores else 0.0,
        "v2_recall@val_thr": float((sigmoid(np.asarray(v2_scores) / temp) >= val_thr).mean()) if v2_scores else 0.0,
        "v2_recall@fixed_thr_for_reference": float((sigmoid(np.asarray(v2_scores) / temp) >= fixed_thr).mean()) if v2_scores else 0.0,
        "v1_recall@0.5": float((sigmoid(np.asarray(v1_scores)) >= 0.5).mean()) if v1_scores else 0.0,
        "v1_recall@0.7086": float((sigmoid(np.asarray(v1_scores)) >= 0.7086).mean()) if v1_scores else 0.0,
    }
    (MODEL_DIR / "eval_extra.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

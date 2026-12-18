"""v2 shortcut probe 变体：逐组清零，量化依赖。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dreamav.models.seq_attn_v2 import load_model  # noqa: E402
from tools.train_seq_attn_v2 import (  # noqa: E402
    binary_metrics,
    load_cache,
    predict,
    read_manifest,
)

MODEL = ROOT / "data/models/seq_attn_v2/v30_clean"
CACHE = ROOT / "data/cache/seq_attn_v30_clean"
MANIFEST = ROOT / "data/corpus/manifest_v30_attention.csv"

GROUPS = {
    "clean": (),
    "checksum": ((150, 0),),
    "debug": ((158, 0),),
    "timestamp": ((148, 0),),
    "dotnet": ((151, 0),),
    "checksum+debug": ((150, 0), (158, 0)),
    "summary_rich": ((168, 3),),
    "summary_cert": ((168, 4),),
    "summary_debug": ((168, 5),),
    "summary_checksum": ((168, 11),),
    "summary_isdll": ((168, 13),),
    "summary_flags": ((168, 3), (168, 4), (168, 5), (168, 11), (168, 13)),
    "all_cells": ((150, 0), (148, 0), (151, 0), (158, 0), (168, 3), (168, 4), (168, 5), (168, 11), (168, 13)),
}


def main() -> int:
    m = json.loads((MODEL / "metrics.json").read_text(encoding="utf-8"))
    temp = float(m["temperature"])
    model = load_model(MODEL / "model.pt")
    X, order = load_cache(CACHE)
    rows = read_manifest(MANIFEST)
    by_sha = {r["sha256"].lower(): r for r in rows}
    idx = [i for i, sha in enumerate(order) if by_sha.get(sha, {}).get("split") == "fixed_test"]
    y = np.asarray([int(by_sha[order[i]]["label"]) for i in idx], dtype=np.int64)
    Xf = X[idx].astype(np.float32)
    out = {}
    for name, cells in GROUPS.items():
        Xp = Xf.copy()
        for pos, dim in cells:
            Xp[:, pos, dim] = 0.0
        logits = predict(model, Xp) / temp
        out[name] = binary_metrics(y, logits)
    out["_note"] = "fixed_test 3,582；metrics 与训练脚本 test-threshold 协议一致"
    (MODEL / "probe_variants.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    for k, v in out.items():
        if k.startswith("_"):
            continue
        print(f"{k:18s} AUC {v['auc']:.4f} recall@1%FPR {v['recall_at_fpr_1pct']:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

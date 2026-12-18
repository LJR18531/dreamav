"""检查 train/val 精确特征向量重复是否跨越标签。"""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

from retrain_20261211_common import ROOT, load_pool

OUT = ROOT / "data/reports/feature_duplicate_labels_20261211.json"


def main() -> int:
    pool = load_pool()
    X = pool["X"]
    y = pool["y"].astype(np.int8)
    sp = np.asarray([str(s) for s in pool["split"]])
    sel = np.load(ROOT / "data/cache/v10/retrain_20261211/selection.npz", allow_pickle=True)
    fit_sha = set(str(s).lower() for s in sel["fit_sha"])
    fit_idx = np.asarray([i for i, s in enumerate(pool["sha"]) if str(s).lower() in fit_sha])
    val_idx = np.where(sp == "val")[0]
    Xt = X[fit_idx]
    Xv = X[val_idx]
    yt = y[fit_idx]
    yv = y[val_idx]

    def hash_rows(M):
        out = []
        for row in M:
            out.append(hashlib.blake2b(row.tobytes(), digest_size=16).hexdigest())
        return out

    ht = hash_rows(Xt)
    hv = hash_rows(Xv)
    tmap = defaultdict(set)
    vmap = defaultdict(set)
    for h, lab in zip(ht, yt):
        tmap[h].add(int(lab))
    for h, lab in zip(hv, yv):
        vmap[h].add(int(lab))
    inter = set(tmap) & set(vmap)
    pairs = Counter()
    for h in inter:
        for a in tmap[h]:
            for b in vmap[h]:
                pairs[(a, b)] += 1
    train_conf = sum(1 for v in tmap.values() if len(v) > 1)
    val_conf = sum(1 for v in vmap.values() if len(v) > 1)
    out = {
        "train_rows": int(len(yt)),
        "val_rows": int(len(yv)),
        "train_unique_vectors": len(tmap),
        "val_unique_vectors": len(vmap),
        "cross_unique_vectors": len(inter),
        "cross_label_pairs": {f"{a}->{b}": int(n) for (a, b), n in pairs.items()},
        "train_internal_label_conflicts": int(train_conf),
        "val_internal_label_conflicts": int(val_conf),
    }
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

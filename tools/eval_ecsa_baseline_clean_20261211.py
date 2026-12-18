"""旧 ECSA（2026-12-06，mean pooling，40k 训练）在 clean 子集上的对照。"""
from __future__ import annotations

import csv
import json
import math
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
from train_ecsa_20261206 import ECSA  # noqa: E402
from dreamav.features.mnemonic_vocab import normalize_tokens  # noqa: E402
from retrain_20261211_common import banned_hashes  # noqa: E402

CACHE = ROOT / "data/cache/v10"
OUT = ROOT / "data/reports/ecsa_baseline_clean_20261211.json"
SEED = 20261211


def th_at_fpr(neg: np.ndarray, fpr: float) -> float:
    b = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    a = int(math.floor(fpr * len(b)))
    return float(np.nextafter(b[a - 1], np.inf)) if a else float(np.nextafter(b[0], np.inf))


def met(y: np.ndarray, p: np.ndarray, th: float) -> dict:
    d = {"n": int(len(y)), "positives": int((y == 1).sum()),
         "negatives": int((y == 0).sum()), "threshold": round(float(th), 8)}
    if (y == 1).any():
        d["recall"] = round(float((p[y == 1] >= th).mean()), 4)
    if (y == 0).any():
        d["fpr"] = round(float((p[y == 0] >= th).mean()), 5)
    return d


def main() -> int:
    meta = {}
    with (ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            meta[r["sha256"].lower()] = r["split"]
    ck = torch.load(ROOT / "data/models/ecsa_20261206.pt", map_location="cpu",
                    weights_only=False)
    model = ECSA()
    model.load_state_dict(ck["state"])
    model.eval()
    z = np.load(CACHE / "ecsa_tokens_trainval.npz", allow_pickle=True)
    T = normalize_tokens(z["T"])
    y = z["y"].astype(np.int8)
    sha = np.asarray([str(s).lower() for s in z["sha"]])
    sp = np.asarray([str(s) for s in z["split"]])
    nonempty = (T != 0).any(1)
    bad = banned_hashes()
    # 只取 clean val 白：canonical val、非空、且不在外部评测 banned 集合。
    vw = (sp == "val") & (y == 0) & nonempty & ~np.isin(sha, list(bad))
    Xvw = T[vw]

    def pred(X: np.ndarray, batch: int = 256) -> np.ndarray:
        out = []
        with torch.no_grad():
            for i in range(0, len(X), batch):
                out.append(torch.sigmoid(model(
                    torch.from_numpy(X[i:i + batch].astype(np.int64)))).numpy())
        return np.concatenate(out) if out else np.zeros(0, dtype=np.float32)

    pv = pred(Xvw)
    out = {"model": "ecsa_20261206", "val_white": int(vw.sum()), "thresholds": {}}
    for target in (0.001, 0.004, 0.01):
        th = th_at_fpr(pv, target)
        out["thresholds"][f"{target:.4g}"] = {
            "threshold": round(th, 8), "fpr": round(float((pv >= th).mean()), 6)}
    ext = np.load(CACHE / "ecsa_tokens_eval.npz", allow_pickle=True)
    Xe = normalize_tokens(ext["T"])
    ye = ext["y"].astype(np.int8)
    se = np.asarray([str(s).lower() for s in ext["sha"]])
    fe = np.asarray([str(s) for s in ext["families"]])
    ne = (Xe != 0).any(1)
    pe = pred(Xe)
    out["external"] = {}
    for name in sorted(set(fe.tolist())):
        m = (fe == name) & ne
        clean = np.asarray([meta.get(s) not in ("train", "val") for s in se[m]])
        if not clean.any():
            continue
        yy, pp = ye[m][clean], pe[m][clean]
        out["external"][name] = {
            "n": int(clean.sum()),
            "clean": {f"fpr{t:.4g}": met(yy, pp, out["thresholds"][f"{t:.4g}"]["threshold"])
                      for t in (0.001, 0.004, 0.01)},
        }
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

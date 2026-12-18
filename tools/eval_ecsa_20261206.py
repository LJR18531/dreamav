"""评估已训练的 ECSA（分批，避免一次性分配 18GB）。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from train_ecsa_20261206 import ECSA, metrics, LEN  # noqa: E402

CACHE = ROOT / "data/cache/v10"
MODEL = ROOT / "data/models/ecsa_20261206.pt"
OUT = ROOT / "data/reports/ecsa_20261206.json"


def main():
    dev = torch.device("cpu")
    ck = torch.load(MODEL, map_location=dev, weights_only=False)
    model = ECSA().to(dev); model.load_state_dict(ck["state"]); model.eval()
    z = np.load(CACHE / "ecsa_tokens_trainval.npz", allow_pickle=True)
    T = z["T"]; y = z["y"]; sp = np.asarray([str(s) for s in z["split"]])
    va = sp == "val"; vb = np.where(va & (y == 1))[0]; vw = np.where(va & (y == 0))[0]
    rng = np.random.default_rng(20261206); nv = min(2000, len(vb), len(vw))
    vi = np.r_[rng.choice(vb, nv, replace=False), rng.choice(vw, nv, replace=False)]
    Xv, yv = T[vi], y[vi]
    with torch.no_grad():
        pv = torch.sigmoid(model(torch.as_tensor(Xv, dtype=torch.long))).numpy()
    out = {"val_metrics": metrics(yv, pv), "external": {}, "occlusion": {}}
    e = np.load(CACHE / "ecsa_tokens_eval.npz", allow_pickle=True)
    Xe = e["T"]; ye = e["y"]; fam = np.asarray([str(s) for s in e["families"]])
    pe = np.zeros(len(Xe), dtype=np.float32)
    with torch.no_grad():
        for i in range(0, len(Xe), 256):
            xb = torch.as_tensor(Xe[i:i+256], dtype=torch.long)
            pe[i:i+256] = torch.sigmoid(model(xb)).numpy()
    for name in sorted(set(fam.tolist())):
        m = fam == name; out["external"][name] = metrics(ye[m], pe[m])
    sample = Xv[:64].copy()
    with torch.no_grad(): base = torch.sigmoid(model(torch.as_tensor(sample, dtype=torch.long))).numpy()
    drops = []
    for i in range(len(sample)):
        oc = sample[i].copy(); start = (i * 17) % (LEN - 16); oc[start:start+16] = 0
        with torch.no_grad():
            s = float(torch.sigmoid(model(torch.as_tensor(oc[None], dtype=torch.long)))[0])
        if yv[i] == 1: drops.append(float(base[i] - s))
    out["occlusion"] = {"n": len(drops), "mean_drop": round(float(np.mean(drops)), 5) if drops else None}
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False)); return 0


if __name__ == "__main__":
    raise SystemExit(main())

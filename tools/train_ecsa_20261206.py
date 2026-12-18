"""ECSA：mnemonic token 序列的轻量代码结构注意力模型 + occlusion 测试。"""
from __future__ import annotations

import json
import random
import time
from pathlib import Path

import numpy as np
import torch
from torch import nn
from torch.utils.data import DataLoader, Dataset

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "data/cache/v10"
OUT = ROOT / "data/reports/ecsa_20261206.json"
MODEL = ROOT / "data/models/ecsa_20261206.pt"
SEED = 20261206
VOCAB = 876; PAD = 0; LEN = 256


class SeqDS(Dataset):
    def __init__(self, T, y):
        self.T = torch.as_tensor(T, dtype=torch.long); self.y = torch.as_tensor(y, dtype=torch.float32)
    def __len__(self): return len(self.y)
    def __getitem__(self, i): return self.T[i], self.y[i]


class ECSA(nn.Module):
    def __init__(self, dim=32, heads=4, layers=2):
        super().__init__()
        self.emb = nn.Embedding(VOCAB, dim, padding_idx=PAD)
        self.pos = nn.Parameter(torch.zeros(1, LEN, dim))
        layer = nn.TransformerEncoderLayer(dim, heads, 64, batch_first=True, dropout=0.1, norm_first=True)
        self.enc = nn.TransformerEncoder(layer, layers)
        self.norm = nn.LayerNorm(dim)
        self.head = nn.Linear(dim, 1)
    def forward(self, x):
        mask = x.eq(PAD)
        h = self.emb(x) + self.pos[:, :x.shape[1]]
        h = self.enc(h, src_key_padding_mask=mask)
        m = (~mask).float().unsqueeze(-1)
        h = (h * m).sum(1) / m.sum(1).clamp(min=1)
        return self.head(self.norm(h)).squeeze(1)


def metrics(y, s, th=.5):
    d = {"n": int(len(y))}
    if (y == 1).any(): d["recall"] = round(float((s[y == 1] >= th).mean()), 4)
    if (y == 0).any(): d["fpr"] = round(float((s[y == 0] >= th).mean()), 5)
    return d


def main():
    z = np.load(CACHE / "ecsa_tokens_trainval.npz", allow_pickle=True)
    T = z["T"]; y = z["y"]; sp = np.asarray([str(s) for s in z["split"]])
    rng = np.random.default_rng(SEED)
    tr = sp == "train"; va = sp == "val"
    ib = np.where(tr & (y == 1))[0]; iw = np.where(tr & (y == 0))[0]
    n = min(20000, len(ib), len(iw)); ib = rng.choice(ib, n, replace=False); iw = rng.choice(iw, n, replace=False)
    idx = np.r_[ib, iw]; rng.shuffle(idx)
    Xt, yt = T[idx], y[idx]
    vb = np.where(va & (y == 1))[0]; vw = np.where(va & (y == 0))[0]
    nv = min(2000, len(vb), len(vw)); vi = np.r_[rng.choice(vb, nv, replace=False), rng.choice(vw, nv, replace=False)]
    Xv, yv = T[vi], y[vi]
    ds = SeqDS(Xt, yt); dl = DataLoader(ds, batch_size=128, shuffle=True, num_workers=0)
    dev = torch.device("cpu"); model = ECSA().to(dev)
    opt = torch.optim.AdamW(model.parameters(), lr=2e-3, weight_decay=1e-4)
    lossf = nn.BCEWithLogitsLoss()
    t0 = time.time(); hist = []
    for ep in range(3):
        model.train(); tot = 0; nbatch = 0
        for xb, yb in dl:
            xb = xb.to(dev); yb = yb.to(dev)
            opt.zero_grad(); loss = lossf(model(xb), yb); loss.backward(); opt.step()
            tot += float(loss); nbatch += 1
        hist.append({"epoch": ep+1, "loss": round(tot/max(1,nbatch), 5)})
        print("epoch", ep+1, hist[-1], "sec", round(time.time()-t0), flush=True)
    model.eval()
    with torch.no_grad():
        pv = torch.sigmoid(model(torch.as_tensor(Xv, dtype=torch.long))).numpy()
    out = {"train": {"n": int(len(yt)), "black": int(n), "white": int(n)},
           "val": {"n": int(len(yv)), "black": int(nv), "white": int(nv)},
           "history": hist, "val_metrics": metrics(yv, pv), "external": {}, "occlusion": {}}
    torch.save({"state": model.state_dict(), "vocab": VOCAB, "len": LEN}, MODEL)
    # external
    e = np.load(CACHE / "ecsa_tokens_eval.npz", allow_pickle=True)
    Xe = e["T"]; ye = e["y"]; fam = np.asarray([str(s) for s in e["families"]])
    model.eval()
    with torch.no_grad(): pe = torch.sigmoid(model(torch.as_tensor(Xe, dtype=torch.long))).numpy()
    for name in sorted(set(fam.tolist())):
        m = fam == name; out["external"][name] = metrics(ye[m], pe[m])
    # occlusion：取验证集前 64 条，连续 16 token 置 PAD，看阳性样本分数下降
    sample = Xv[:64].copy(); base_model = model
    with torch.no_grad(): base = torch.sigmoid(base_model(torch.as_tensor(sample, dtype=torch.long))).numpy()
    drops = []
    for i in range(len(sample)):
        oc = sample[i].copy(); start = (i * 17) % (LEN - 16); oc[start:start+16] = PAD
        with torch.no_grad(): s = float(torch.sigmoid(base_model(torch.as_tensor(oc[None], dtype=torch.long)))[0])
        if yv[i] == 1: drops.append(float(base[i] - s))
    out["occlusion"] = {"n": len(drops), "mean_drop": round(float(np.mean(drops)), 5) if drops else None}
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False)); return 0


if __name__ == "__main__":
    raise SystemExit(main())

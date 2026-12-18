"""用 v28 + 新补齐特征训练当前 train/val 最大严格 1:1 模型。"""
from __future__ import annotations

import csv
import json
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "data/cache/v10"
EVAL = ROOT / "data/cache/v10_eval"
OUT = ROOT / "data/reports/full202k_model.json"
MODELS = ROOT / "data/models"
SEED = 20261206


def load(p: Path) -> dict:
    z = np.load(p, allow_pickle=False); return {k: z[k] for k in z.files}


def banned() -> set[str]:
    out = set()
    for f in ("live_heldout", "live_oct_heldout", "wave6", "wave7b", "wave8_heldout",
              "wave10_heldout", "benign_4k", "benign_13397", "clean_mal"):
        z = np.load(EVAL / f / "features.npz", allow_pickle=True)
        out.update(str(s).lower() for s in z["sha"])
    v5 = load(CACHE / "v5/features.npz")
    out.update(str(s).lower() for s, sp in zip(v5["sha"], v5["split"]) if str(sp) == "fixed_test")
    return out


def met(y, s, th):
    d = {"n": int(len(y))}
    if len(set(y.tolist())) > 1: d["auc"] = round(float(roc_auc_score(y, s)), 6)
    if (y == 1).any(): d["recall"] = round(float((s[y == 1] >= th).mean()), 4)
    if (y == 0).any(): d["fpr"] = round(float((s[y == 0] >= th).mean()), 5)
    return d


def th_fpr(neg, fpr=.001):
    return float(np.nextafter(np.quantile(np.sort(neg), 1 - fpr), 1.0))


def main() -> int:
    split_rows = {}
    for r in csv.DictReader((ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8")):
        if r["split"] in ("train", "val"):
            split_rows[r["sha256"].lower()] = (r["split"], 1 if r["label"] == "black" else 0)
    bad = banned()
    # feature maps
    feat = {}; lab = {}
    z28 = load(CACHE / "v28/features.npz")
    for i, s in enumerate(z28["sha"]):
        s = str(s).lower(); feat[s] = np.asarray(z28["X"][i], dtype=np.float32); lab[s] = int(z28["y"][i])
    for f in ("full_trainval_missing/features.npz", "full_trainval_remaining/features.npz",
              "black_extra_80k/features.npz", "hardneg_phase1/features.npz"):
        p = CACHE / f
        if not p.exists(): continue
        z = load(p)
        for i, s in enumerate(z["sha"]):
            s = str(s).lower()
            if s not in feat:
                feat[s] = np.asarray(z["X"][i], dtype=np.float32); lab[s] = int(z["y"][i])
    pools = {("train",1):[], ("train",0):[], ("val",1):[], ("val",0):[]}
    for s, (sp, l) in split_rows.items():
        if s in feat and s not in bad and lab[s] == l:
            pools[(sp,l)].append(s)
    rng = np.random.default_rng(SEED); data = {}
    for sp in ("train","val"):
        b = sorted(pools[(sp,1)]); w = sorted(pools[(sp,0)])
        n = min(len(b), len(w))
        tb = list(rng.choice(b, n, replace=False)) if len(b)>n else b
        tw = list(rng.choice(w, n, replace=False)) if len(w)>n else w
        Xb = np.stack([feat[s] for s in tb]); Xw = np.stack([feat[s] for s in tw])
        data[sp] = (Xb,Xw,len(b),len(w))
    Xt = np.vstack([data["train"][0],data["train"][1]]); yt = np.r_[np.ones(len(data["train"][0])),np.zeros(len(data["train"][1]))].astype(np.int8)
    Xv = np.vstack([data["val"][0],data["val"][1]]); yv = np.r_[np.ones(len(data["val"][0])),np.zeros(len(data["val"][1]))].astype(np.int8)
    Xvw = data["val"][1]
    out = {"seed":SEED,"pools":{str(k):len(v) for k,v in pools.items()},
           "fit":{"n":int(len(yt)),"black":int((yt==1).sum()),"white":int((yt==0).sum())},
           "val":{"n":int(len(yv)),"black":int((yv==1).sum()),"white":int((yv==0).sum())},"models":{}}
    t0=time.time()
    lg=lgb.train({"objective":"binary","boosting_type":"gbdt","num_leaves":63,"learning_rate":.035,
                  "feature_fraction":.8,"bagging_fraction":.85,"bagging_freq":1,"min_data_in_leaf":40,
                  "num_threads":8,"verbose":-1,"seed":SEED},lgb.Dataset(Xt,label=yt),num_boost_round=650)
    pv=lg.predict(Xvw); th=th_fpr(pv,.001); lg.save_model(str(MODELS/"full202k_lgbm.txt"))
    out["models"]["lgbm_gbdt"]={"train_s":round(time.time()-t0,1),"threshold":round(th,6),"calib_fpr":round(float((pv>=th).mean()),5)}
    t0=time.time()
    ld=lgb.train({"objective":"binary","boosting_type":"dart","num_leaves":63,"learning_rate":.045,
                  "feature_fraction":.75,"bagging_fraction":.8,"bagging_freq":1,"min_data_in_leaf":40,
                  "num_threads":8,"verbose":-1,"seed":SEED+1},lgb.Dataset(Xt,label=yt),num_boost_round=240)
    pvd=ld.predict(Xvw); thd=th_fpr(pvd,.001); ld.save_model(str(MODELS/"full202k_lgbm_dart.txt"))
    out["models"]["lgbm_dart"]={"train_s":round(time.time()-t0,1),"threshold":round(thd,6),"calib_fpr":round(float((pvd>=thd).mean()),5)}
    # eval
    v5=load(CACHE/"v5/features.npz"); ti=np.where(np.asarray([str(s) for s in v5["split"]])=="fixed_test")[0]
    Xfixed,yfixed=v5["X"].astype(np.float32)[ti],v5["y"].astype(np.int8)[ti]
    names=("fixed_test","live_heldout","wave6","wave7b","wave8_heldout","wave10_heldout","benign_4k","benign_13397")
    ev={}
    for name in names:
        Xe,ye=(Xfixed,yfixed) if name=="fixed_test" else (np.load(EVAL/name/"features.npz",allow_pickle=True)["X"].astype(np.float32),np.load(EVAL/name/"features.npz",allow_pickle=True)["y"].astype(np.int8))
        ev[name]={"lgbm_gbdt":met(ye,lg.predict(Xe),th),"lgbm_dart":met(ye,ld.predict(Xe),thd)}
    out["external"]=ev
    OUT.write_text(json.dumps(out,indent=2,ensure_ascii=False),encoding="utf-8")
    print(json.dumps(out,indent=2,ensure_ascii=False)); return 0


if __name__ == "__main__":
    raise SystemExit(main())

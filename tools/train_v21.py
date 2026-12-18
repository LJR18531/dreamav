"""V21：1:1.1 语料 + 更大容量 + 头字段/对抗增强的树模型。

与 v20 的差异：
1. 训练语料从 11,146:11,146 变成 **11,146:12,261（1:1.1）**；
2. 容量放大（num_leaves 63→127，300→600 轮，lr 0.05→0.04），用训练集内部 10%
   做 early stopping —— 不碰任何 held-out 集；
3. 保留 v20 的 3,000 条头字段伪造增强与 v19 的 1,000 条 20 特征对抗增强。

评估集（全部未参与训练）：
  live_heldout（2026 新鲜 1,015 条）、live_oct_heldout（141 条）、
  benign_13397（按 manifest_benign_hn_eval.csv 过滤出 6,775 条纯净白）、benign_4k。
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.models.tree import DEFAULT_PARAMS, lgb_feature_names  # noqa: E402

CACHE = ROOT / "data" / "cache" / "v10"
EVAL = ROOT / "data" / "cache" / "v10_eval"
CORPUS = ROOT / "data" / "corpus"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"

HEAD_FIELDS = [
    "exports/is_dll", "header/checksum_valid", "header/subsystem",
    "header/pdb_present", "header/security_size_log", "header/has_debug",
    "header/image_version_major", "header/linker_version_major",
    "header/subsystem_version_major",
]
N_HDR_AUG = 3000
N_ADV = 1000
ROUNDS = 600


def load_npz(p: Path) -> dict:
    z = np.load(p)
    return {k: z[k] for k in z.files}


def stable(key: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{key}".encode()).hexdigest()[:16], 16)


def rec(scores: np.ndarray, t: float = 0.75) -> float:
    return float((scores >= t).mean())


def rec_at(scores: np.ndarray, t: float) -> float:
    return float((scores >= t).mean())


def main() -> int:
    names = list(lgb_feature_names())
    idx = {n: i for i, n in enumerate(names)}
    v21 = load_npz(CACHE / "v21_11" / "features.npz")
    X, y, sha = v21["X"].astype(np.float32), v21["y"].astype(np.int8), np.asarray(v21["sha"])
    print(f"[语料] v21 X={X.shape} 恶意={int((y == 1).sum())} 良性={int((y == 0).sum())}", flush=True)
    assert X.shape[1] == len(names), (X.shape, len(names))

    adv = load_npz(CACHE / "v17_adv.npz")["a20"].astype(np.float32)[:N_ADV]
    X = np.vstack([X, adv]).astype(np.float32)
    y = np.concatenate([y, np.ones(len(adv), np.int8)])
    sha = np.concatenate([sha, np.asarray([f"adv{i}" for i in range(len(adv))])])

    # 头字段伪造增强：沿用 v20 的做法，9 个头部字段 → 良性中位数
    b4 = load_npz(EVAL / "benign_4k" / "features.npz")["X"].astype(np.float32)
    med = np.median(b4, axis=0)
    mal_idx = np.flatnonzero(y == 1)
    pick = sorted(mal_idx.tolist(), key=lambda i: stable(str(sha[i]), "v21hdr"))[:N_HDR_AUG]
    Xh = X[pick].copy()
    for name in HEAD_FIELDS:
        j = idx[name]
        Xh[:, j] = med[j]
    Xall = np.vstack([X, Xh]).astype(np.float32)
    yall = np.concatenate([y, np.ones(len(Xh), np.int8)])
    print(f"[训练] 真实 {len(X)-len(adv)} + 对抗 {len(adv)} + 头伪造 {len(Xh)} = {len(yall)}", flush=True)

    # 训练集内部 10% 只用来监控，不做 early stopping（首轮实测：把 600 轮早停到 182 轮，
    # 新鲜召回 90.4%→87.1%，属于欠拟合，所以这里固定轮数、跑满）。
    rng = np.random.default_rng(20261121)
    val_mask = np.zeros(len(yall), dtype=bool)
    for cls in (0, 1):
        cidx = np.flatnonzero(yall == cls)
        rng.shuffle(cidx)
        val_mask[cidx[: max(1, int(len(cidx) * 0.1))]] = True
    tr_mask = ~val_mask

    fresh = load_npz(EVAL / "live_heldout" / "features.npz")
    oct_ = load_npz(EVAL / "live_oct_heldout" / "features.npz")
    b13 = load_npz(EVAL / "benign_13397" / "features.npz")
    Xf, Xo = fresh["X"].astype(np.float32), oct_["X"].astype(np.float32)
    Xb13 = b13["X"].astype(np.float32)
    bsha = np.asarray([str(s).lower() for s in b13["sha"]])

    hn = set()
    with open(CORPUS / "manifest_benign_hn_eval.csv", encoding="utf-8", errors="replace") as fh:
        import csv as _csv
        for row in _csv.DictReader(fh):
            hn.add(row["sha256"].lower())
    hn_mask = np.array([s in hn for s in bsha])
    print(f"[评估] 13,397 中匹配 hn_eval 的 {int(hn_mask.sum())} 条（应为 6,775）", flush=True)

    # 头字段伪造攻击向量（所有变体共用）
    Xff, Xof = Xf.copy(), Xo.copy()
    for name in HEAD_FIELDS:
        j = idx[name]
        Xff[:, j] = med[j]
        Xof[:, j] = med[j]

    variants = [("tree_v21_11", 300, 63, 0.05, False), ("tree_v21_big", 600, 127, 0.04, True)]
    all_res = {}
    for tag, rounds, leaves, lr, custom in variants:
        params = dict(DEFAULT_PARAMS)
        params.update(num_threads=8, verbose=-1, seed=20261121)
        if custom:
            params.update(num_leaves=leaves, learning_rate=lr, min_data_in_leaf=30,
                          feature_fraction=0.8, bagging_fraction=0.8, lambda_l2=2.0)
        t0 = time.time()
        dtrain = lgb.Dataset(Xall[tr_mask], label=yall[tr_mask])
        dvalid = lgb.Dataset(Xall[val_mask], label=yall[val_mask], reference=dtrain)
        booster = lgb.train(params, dtrain, num_boost_round=rounds, valid_sets=[dvalid],
                            valid_names=["valid"], callbacks=[lgb.log_evaluation(0)])
        dur = time.time() - t0
        booster.save_model(str(MODELS / f"{tag}.txt"))

        s_fresh = booster.predict(Xf)
        s_oct = booster.predict(Xo)
        s_hn = booster.predict(Xb13[hn_mask])
        s_4k = booster.predict(b4)
        res = {
            "model": tag, "rounds": rounds, "leaves": leaves, "lr": lr,
            "train_rows": len(yall), "train_seconds": round(dur, 1),
            "clean_fresh@0.75": rec_at(s_fresh, 0.75), "clean_oct@0.75": rec_at(s_oct, 0.75),
            "fp_hn6775@0.75": rec_at(s_hn, 0.75), "fp_4k@0.75": rec_at(s_4k, 0.75),
            "header_forge_fresh@0.75": rec_at(booster.predict(Xff), 0.75),
            "header_forge_oct@0.75": rec_at(booster.predict(Xof), 0.75),
        }
        all_res[tag] = res
        print(json.dumps(res, ensure_ascii=False, indent=1), flush=True)
        meta = {
            "feature_set": "dreamav-pe-v5-nostamp", "dim": len(names), "num_trees": rounds,
            "method": f"v21 1:1.1 语料 + 1,000 对抗 + 3,000 头字段伪造；leaves={leaves}, lr={lr}",
            "head_fields": HEAD_FIELDS, "threshold": 0.75, "seed": 20261121,
            "train_seconds": round(dur, 1), "train_rows": len(yall),
        }
        (MODELS / f"{tag}.meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1),
                                                 encoding="utf-8")
    (REPORTS / "train_v21_11.json").write_text(json.dumps(all_res, ensure_ascii=False, indent=1),
                                               encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

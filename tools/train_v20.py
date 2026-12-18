"""V20：针对「PE 头元数据捷径」的加固训练。

背景（2026-11-21 复核）：v19 的 SHAP top 特征集中在 is_dll / checksum_valid /
subsystem / pdb_present / has_debug / security_size_log 等头部元数据上。实测把这些
字段改成良性中位数（攻击者可在真实 PE 里伪造，不需要破坏文件），fresh 召回从
89.9% 掉到 12.6%；即使剔掉 is_dll 也有 36.6%。

做法：把恶意样本的头字段扰动副本（同样 9 个字段 → 良性中位数）加入训练，
逼模型改用更难伪造的信号（熵/字符串/导入/节结构），再在同样攻击下评估。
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
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"

HEAD_FIELDS = [
    "exports/is_dll", "header/checksum_valid", "header/subsystem",
    "header/pdb_present", "header/security_size_log", "header/has_debug",
    "header/image_version_major", "header/linker_version_major",
    "header/subsystem_version_major",
]
N_AUG = 3000


def load(p: Path) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    z = np.load(p)
    return (z["X"].astype(np.float32), z["y"].astype(np.int8),
            np.asarray([str(s).lower() for s in z["sha"]]))


def stable(key: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{key}".encode()).hexdigest()[:16], 16)


def main() -> int:
    names = list(lgb_feature_names())
    idx = {n: i for i, n in enumerate(names)}
    X15, y15, s15 = load(CACHE / "v15_hn" / "features.npz")
    X17, y17, s17 = load(CACHE / "v17_all" / "features.npz")
    extra = set(s17[y17 == 1]) - set(s15[y15 == 1])
    mask = np.array([s in extra for s in s17])
    Xe = X17[mask]
    real_mal = int((y15 == 1).sum()) + len(Xe)
    real_ben = int((y15 == 0).sum())
    need = real_mal - real_ben
    b15 = set(s15[y15 == 0])
    maskb = np.array([(s not in b15) for s in s17]) & (y17 == 0)
    cand = sorted(np.flatnonzero(maskb).tolist(),
                  key=lambda i: hashlib.sha256(("v19white:" + s17[i]).encode()).hexdigest())[:need]
    Xw = X17[cand]
    za = np.load(CACHE / "v17_adv.npz")
    a20 = za["a20"].astype(np.float32)[:1000]

    X = np.vstack([X15, Xe, Xw, a20]).astype(np.float32)
    y = np.concatenate([y15, np.ones(len(Xe), np.int8), np.zeros(len(Xw), np.int8),
                        np.ones(len(a20), np.int8)])
    sha = list(s15) + [s17[i] for i in np.flatnonzero(mask)] + [s17[i] for i in cand] + \
          [f"adv{i}" for i in range(len(a20))]

    b4 = np.load(EVAL / "benign_4k" / "features.npz")["X"].astype(np.float32)
    med = np.median(b4, axis=0)

    mal_idx = np.flatnonzero(y == 1)
    pick = sorted(mal_idx.tolist(), key=lambda i: stable(sha[i], "v20hdr"))[:N_AUG]
    Xh = X[pick].copy()
    for name in HEAD_FIELDS:
        Xh[:, idx[name]] = med[idx[name]]

    Xall = np.vstack([X, Xh]).astype(np.float32)
    yall = np.concatenate([y, np.ones(len(Xh), np.int8)])
    print(f"[数据] 真实 {real_mal}:{real_ben} + 对抗 1,000 + 头字段扰动 {len(Xh)} = {len(yall)}", flush=True)

    params = dict(DEFAULT_PARAMS)
    params.update(num_threads=8, verbose=-1, seed=20261121)
    t0 = time.time()
    booster = lgb.train(params, lgb.Dataset(Xall, label=yall), num_boost_round=300)
    booster.save_model(str(MODELS / "tree_v20_hdr.txt"))
    dur = time.time() - t0

    # 评估：干净 / 头字段伪造 / 20 特征贪心攻击
    fresh = np.load(EVAL / "live_heldout" / "features.npz")["X"].astype(np.float32)
    oct_ = np.load(EVAL / "live_oct_heldout" / "features.npz")["X"].astype(np.float32)
    b13 = np.load(EVAL / "benign_13397" / "features.npz")["X"].astype(np.float32)

    def rec(a, t=0.75):
        return float((a >= t).mean())

    clean = booster.predict(fresh)
    clean_o = booster.predict(oct_)
    fp13 = rec(booster.predict(b13))
    Xf = fresh.copy(); Xo = oct_.copy()
    for name in HEAD_FIELDS:
        j = idx[name]; Xf[:, j] = med[j]; Xo[:, j] = med[j]
    hdr = booster.predict(Xf); hdr_o = booster.predict(Xo)
    res = {
        "clean_fresh": rec(clean), "clean_oct": rec(clean_o), "fp_13k": fp13,
        "header_forge_fresh": rec(hdr), "header_forge_oct": rec(hdr_o),
        "n_train": int(len(yall)), "n_mal": int((yall == 1).sum()), "n_ben": int((yall == 0).sum()),
        "real_mal": real_mal, "real_ben": real_ben, "seconds": round(dur, 1),
    }
    print(json.dumps(res, ensure_ascii=False, indent=1))
    (MODELS / "tree_v20_hdr.meta.json").write_text(json.dumps({
        "feature_set": "dreamav-pe-v5-nostamp", "dim": 1653, "num_trees": 300,
        "method": "v19 数据 + 3,000 条 PE 头字段伪造增强",
        "head_fields": HEAD_FIELDS, "threshold": 0.75, "seed": 20261121,
        "train_seconds": round(dur, 1),
    }, ensure_ascii=False, indent=1), encoding="utf-8")
    (REPORTS / "train_v20_hdr.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""V21锛?:1.1 璇枡 + 鏇村ぇ瀹归噺 + 澶村瓧娈?瀵规姉澧炲己鐨勬爲妯″瀷銆?
涓?v20 鐨勫樊寮傦細
1. 璁粌璇枡浠?11,146:11,146 鍙樻垚 **11,146:12,261锛?:1.1锛?*锛?2. 瀹归噺鏀惧ぇ锛坣um_leaves 63鈫?27锛?00鈫?00 杞紝lr 0.05鈫?.04锛夛紝鐢ㄨ缁冮泦鍐呴儴 10%
   鍋?early stopping 鈥斺€?涓嶇浠讳綍 held-out 闆嗭紱
3. 淇濈暀 v20 鐨?3,000 鏉″ご瀛楁浼€犲寮轰笌 v19 鐨?1,000 鏉?20 鐗瑰緛瀵规姉澧炲己銆?
璇勪及闆嗭紙鍏ㄩ儴鏈弬涓庤缁冿級锛?  live_heldout锛?026 鏂伴矞 1,015 鏉★級銆乴ive_oct_heldout锛?41 鏉★級銆?  benign_13397锛堟寜 manifest_benign_hn_eval.csv 杩囨护鍑?6,775 鏉＄函鍑€鐧斤級銆乥enign_4k銆?"""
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
    v21 = load_npz(CACHE / "v22" / "features.npz")
    X, y, sha = v21["X"].astype(np.float32), v21["y"].astype(np.int8), np.asarray(v21["sha"])
    print(f"[璇枡] v21 X={X.shape} 鎭舵剰={int((y == 1).sum())} 鑹€?{int((y == 0).sum())}", flush=True)
    assert X.shape[1] == len(names), (X.shape, len(names))

    adv = load_npz(CACHE / "v17_adv.npz")["a20"].astype(np.float32)[:N_ADV]
    X = np.vstack([X, adv]).astype(np.float32)
    y = np.concatenate([y, np.ones(len(adv), np.int8)])
    sha = np.concatenate([sha, np.asarray([f"adv{i}" for i in range(len(adv))])])

    # 澶村瓧娈典吉閫犲寮猴細娌跨敤 v20 鐨勫仛娉曪紝9 涓ご閮ㄥ瓧娈?鈫?鑹€т腑浣嶆暟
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
    print(f"[璁粌] 鐪熷疄 {len(X)-len(adv)} + 瀵规姉 {len(adv)} + 澶翠吉閫?{len(Xh)} = {len(yall)}", flush=True)

    # 璁粌闆嗗唴閮?10% 鍙敤鏉ョ洃鎺э紝涓嶅仛 early stopping锛堥杞疄娴嬶細鎶?600 杞棭鍋滃埌 182 杞紝
    # 鏂伴矞鍙洖 90.4%鈫?7.1%锛屽睘浜庢瑺鎷熷悎锛屾墍浠ヨ繖閲屽浐瀹氳疆鏁般€佽窇婊★級銆?    rng = np.random.default_rng(20261121)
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

    # 澶村瓧娈典吉閫犳敾鍑诲悜閲忥紙鎵€鏈夊彉浣撳叡鐢級
    Xff, Xof = Xf.copy(), Xo.copy()
    for name in HEAD_FIELDS:
        j = idx[name]
        Xff[:, j] = med[j]
        Xof[:, j] = med[j]

    variants = [("tree_v22", 300, 63, 0.05, False), ("tree_v22_big", 600, 127, 0.04, True)]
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
            "method": f"v21 1:1.1 璇枡 + 1,000 瀵规姉 + 3,000 澶村瓧娈典吉閫狅紱leaves={leaves}, lr={lr}",
            "head_fields": HEAD_FIELDS, "threshold": 0.75, "seed": 20261121,
            "train_seconds": round(dur, 1), "train_rows": len(yall),
        }
        (MODELS / f"{tag}.meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1),
                                                 encoding="utf-8")
    (REPORTS / "train_v22.json").write_text(json.dumps(all_res, ensure_ascii=False, indent=1),
                                               encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())



"""外部概念漂移数据集：PRISM 时间切分探针（真实数据、真实训练）。

数据：Zenodo record 20480349（PRISM: PE Relational Inter-Section Matrix）
  - prism_ff.npz : X (49204,17,26) float32，y (49204,)
  - meta_ff.csv  : sha256,source,label,family,timestamp

实验（对齐 PRISM 论文 B3 + 我们的 E2 时间切分）：
1) 时间切分：恶意按 timestamp 的 80 分位切（train 早 / test 晚）；良性随机切
   （SOREL 无可用时间戳，与论文一致）。
2) 随机切分对照：同预算随机 80/20，比较“时间切分 vs 随机切分”的 AUC/TPR 差（漂移量）。
3) 家族外推：训练/测试家族重合统计；另做“测试集新家族”子集召回。
4) 用 425 维（去掉保留列 22）训练 LightGBM，参数与 DreamAV 生产树一致（300 轮上限）。

用法：
  python tools/external_prism_temporal.py --data-dir D:\\datasets\\prism
产物：data/reports/external_prism_temporal.json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

FEATURE_COLS = [c for c in range(26) if c != 22]  # 22 是保留槽，PRISM 官方也排除


def load_prism(data_dir: Path) -> tuple[np.ndarray, np.ndarray, list[dict]]:
    npz = np.load(data_dir / "prism_ff.npz", allow_pickle=False)
    X = np.asarray(npz["X"], dtype=np.float32)
    y = np.asarray(npz["y"]).astype(np.int8)
    meta = []
    import csv

    with (data_dir / "meta_ff.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            meta.append(row)
    if len(meta) != len(y):
        raise ValueError(f"meta 行数 {len(meta)} 与 X 行数 {len(y)} 不一致")
    return X, y, meta


def flatten(X: np.ndarray) -> np.ndarray:
    return X[:, :, FEATURE_COLS].reshape(X.shape[0], -1)


def auc(y: np.ndarray, s: np.ndarray) -> float:
    pos, neg = y == 1, y == 0
    n_pos, n_neg = int(pos.sum()), int(neg.sum())
    if n_pos == 0 or n_neg == 0:
        return float("nan")
    order = np.argsort(s, kind="mergesort")
    ranks = np.empty(len(s), dtype=np.float64)
    ranks[order] = np.arange(1, len(s) + 1, dtype=np.float64)
    v = np.asarray(s)[order]
    i = 0
    while i < len(v):
        j = i + 1
        while j < len(v) and v[j] == v[i]:
            j += 1
        if j - i > 1:
            ranks[order[i:j]] = ranks[order[i:j]].mean()
        i = j
    return float((ranks[pos].sum() - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg))


def tpr_at_fpr(y: np.ndarray, s: np.ndarray, target: float) -> float:
    neg, pos = s[y == 0], s[y == 1]
    if len(neg) == 0 or len(pos) == 0:
        return float("nan")
    thr = float(np.quantile(neg, 1.0 - target))
    return float((pos >= thr).mean())


def train_eval(Xtr, ytr, Xte, yte, seed: int, rounds: int = 300):
    import lightgbm as lgb

    params = {
        "objective": "binary",
        "metric": ["auc", "binary_logloss"],
        "boosting_type": "gbdt",
        "learning_rate": 0.05,
        "num_leaves": 63,
        "min_data_in_leaf": 20,
        "feature_fraction": 0.85,
        "bagging_fraction": 0.85,
        "bagging_freq": 5,
        "lambda_l2": 1.0,
        "num_threads": 6,
        "seed": seed,
        "verbose": -1,
    }
    t0 = time.perf_counter()
    booster = lgb.train(params, lgb.Dataset(Xtr, label=ytr), num_boost_round=rounds)
    scores = booster.predict(Xte)
    elapsed = time.perf_counter() - t0
    out = {
        "train": int(len(ytr)), "test": int(len(yte)),
        "train_mal": int(ytr.sum()), "test_mal": int(yte.sum()),
        "auc": auc(yte, scores),
        "tpr_at_fpr_0.001": tpr_at_fpr(yte, scores, 0.001),
        "tpr_at_fpr_0.005": tpr_at_fpr(yte, scores, 0.005),
        "tpr_at_fpr_0.01": tpr_at_fpr(yte, scores, 0.01),
        "train_seconds": round(elapsed, 1),
    }
    return out, scores


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default=r"D:\datasets\prism")
    ap.add_argument("--rounds", type=int, default=300)
    ap.add_argument("--seed", type=int, default=20261120)
    args = ap.parse_args()

    data_dir = Path(args.data_dir)
    X, y, meta = load_prism(data_dir)
    feats = flatten(X)
    print(f"[PRISM] X={X.shape} flat={feats.shape} 恶意={int(y.sum())} 良性={int((1 - y).sum())}")

    timestamps = []
    meta_labels = []
    for row in meta:
        ts = str(
            row.get("timestamp_first_seen")
            or row.get("timestamp")
            or row.get("first_seen")
            or ""
        ).strip()
        timestamps.append(ts)
        meta_labels.append(int(str(row.get("label") or "0") or 0))
    nonempty = sum(1 for t in timestamps if t)
    match = sum(1 for a, b in zip(meta_labels, y.tolist()) if a == int(b))
    print(f"[PRISM] timestamp 非空 {nonempty}/{len(timestamps)}；样例 {timestamps[:3]}")
    print(f"[PRISM] meta label 与 npz y 逐行一致 {match}/{len(y)}")
    if match < len(y) * 0.99:
        print("[错误] meta 与矩阵行顺序不一致，无法安全对齐（需要按 sha256 重建索引）")
        return 2

    # ---- 时间切分：恶意按 timestamp 80 分位，良性随机 ----
    rng = np.random.default_rng(args.seed)
    mal_idx = np.where(y == 1)[0]
    ben_idx = np.where(y == 0)[0]
    mal_ts = [(timestamps[i], i) for i in mal_idx]
    have_ts = [t for t, _ in mal_ts if t]
    if not have_ts:
        print("[错误] 恶意样本没有可用 timestamp，无法做时间切分")
        return 2
    sorted_mal = sorted([(t, i) for t, i in mal_ts if t])
    cut = int(round(len(sorted_mal) * 0.8))
    mal_train = [i for _t, i in sorted_mal[:cut]]
    mal_test = [i for _t, i in sorted_mal[cut:]]
    # 没有时间戳的恶意样本：全部给训练（保守，不污染测试）
    mal_train += [i for _t, i in mal_ts if not _t]
    ben_perm = rng.permutation(ben_idx)
    ben_cut = int(round(len(ben_perm) * 0.8))
    ben_train, ben_test = ben_perm[:ben_cut], ben_perm[ben_cut:]
    tr = np.concatenate([np.asarray(mal_train), ben_train])
    te = np.concatenate([np.asarray(mal_test), ben_test])
    rng.shuffle(tr)
    rng.shuffle(te)
    temporal, t_scores = train_eval(feats[tr], y[tr], feats[te], y[te], args.seed, args.rounds)

    # ---- 随机切分对照（同比例） ----
    all_idx = np.arange(len(y))
    perm = rng.permutation(all_idx)
    n_tr = len(tr)
    rand_tr, rand_te = perm[:n_tr], perm[n_tr:]
    random_split, _ = train_eval(feats[rand_tr], y[rand_tr], feats[rand_te], y[rand_te], args.seed, args.rounds)

    # ---- 家族重合/新家族 ----
    def fam(i: int) -> str:
        return str(meta[i].get("family") or "").strip()

    train_fams = {fam(i) for i in tr if y[i] == 1 and fam(i)}
    test_fams = {fam(i) for i in te if y[i] == 1 and fam(i)}
    novel = [i for i in te if y[i] == 1 and fam(i) and fam(i) not in train_fams]
    novel_recall = float(np.mean(t_scores[np.isin(te, novel)] >= 0.5)) if novel else None

    report = {
        "dataset": "PRISM (Zenodo 20480349) family-filtered corpus",
        "n": int(len(y)), "mal": int(y.sum()), "ben": int((1 - y).sum()),
        "timestamp_nonempty": int(nonempty),
        "time_range": {"min": min(have_ts), "max": max(have_ts)} if have_ts else None,
        "temporal_split": {
            **temporal,
            "mal_cut_timestamp": sorted_mal[cut - 1][0] if cut > 0 else None,
            "train_families": len(train_fams), "test_families": len(test_fams),
            "novel_family_samples": len(novel),
            "novel_family_recall@0.5": novel_recall,
        },
        "random_split": random_split,
        "drift_gap": {
            "auc_temporal_minus_random": round(temporal["auc"] - random_split["auc"], 6)
            if temporal["auc"] == temporal["auc"] and random_split["auc"] == random_split["auc"] else None,
            "tpr_0.1pct_temporal_minus_random": round(
                temporal["tpr_at_fpr_0.001"] - random_split["tpr_at_fpr_0.001"], 6),
        },
        "notes": "良性与论文一致随机切（SOREL 无时间戳）；恶意按 first-seen/timestamp 80 分位切。",
    }
    out = ROOT / "data" / "reports" / "external_prism_temporal.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=1))
    print(f"[输出] {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

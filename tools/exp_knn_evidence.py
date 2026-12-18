"""实验：检索增强判定（kNN 证据）。

动机
----
模型对「没见过的家族」天然吃亏（实测留出家族检出 93.46%，训练家族 99.80%）。
但「像不像已知恶意样本」这件事不需要模型推理——只看特征空间里的近邻即可。
这相当于给引擎配一个「案卷检索」：新样本进来先找 5 个最像的旧案卷，看它们的标签。

本脚本只做**实验**，不改生产路径。评估口径与模型一致：
- 用家族隔离切分，索引只建在训练家族上，查询留出家族 → 真实的「没见过」场景
- 对比：树模型基线 vs kNN 单独 vs 两者组合

跑法：
    python tools/exp_knn_evidence.py [--k 5] [--pca 128]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import numpy as np  # noqa: E402

from dreamav.data.corpus import load_manifest  # noqa: E402
from dreamav.pipeline import split_indices_grouped  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--pca", type=int, default=128)
    ap.add_argument("--seed", type=int, default=20261114)
    args = ap.parse_args()

    cache = PROJECT_ROOT / "data" / "cache" / "features.npz"
    arr = np.load(cache, allow_pickle=False)
    X = arr["X"].astype(np.float32)
    y = arr["y"].astype(np.int8)
    sha = [str(s) for s in arr["sha"]]
    families = np.asarray([str(f) for f in arr["families"]])
    print(f"[数据] 特征矩阵 {X.shape}，恶意 {int(y.sum())}，家族 {len(set(families[y==1]))}")

    # 家族隔离切分：索引只建在训练家族上
    train_idx, test_idx, held = split_indices_grouped(y, families, test_ratio=0.2, seed=args.seed)
    print(f"[切分] 索引 {len(train_idx)} 条 / 查询 {len(test_idx)} 条，留出家族 {len(held)} 个")

    # 标准化 + PCA：距离度量在高维稀疏特征上意义有限，降维后更稳、更快
    from sklearn.decomposition import PCA

    mean = X[train_idx].mean(axis=0, keepdims=True)
    std = X[train_idx].std(axis=0, keepdims=True) + 1e-6
    Xn = (X - mean) / std
    t0 = time.perf_counter()
    pca = PCA(n_components=min(args.pca, Xn.shape[1]), random_state=0)
    Xp = pca.fit_transform(Xn[train_idx])
    Xq = pca.transform(Xn[test_idx])
    fit_s = time.perf_counter() - t0
    ev = float(pca.explained_variance_ratio_.sum())
    print(f"[PCA] {args.pca} 维，解释方差 {ev*100:.1f}%，拟合 {fit_s*1000:.0f} ms")

    # 余弦相似度 = L2 归一化后的内积
    def l2(a: np.ndarray) -> np.ndarray:
        n = np.linalg.norm(a, axis=1, keepdims=True)
        return a / np.maximum(n, 1e-9)

    Xp_n = l2(Xp)
    Xq_n = l2(Xq)

    t0 = time.perf_counter()
    sims = Xq_n @ Xp_n.T                      # (n_query, n_index)
    k = min(args.k, sims.shape[1])
    top = np.argpartition(-sims, k - 1, axis=1)[:, :k]
    rows = np.arange(sims.shape[0])[:, None]
    top_sims = sims[rows, top]
    order = np.argsort(-top_sims, axis=1)
    top = top[rows, order]
    top_sims = top_sims[rows, order]
    query_ms = (time.perf_counter() - t0) / max(1, sims.shape[0]) * 1000
    print(f"[检索] {sims.shape[0]} 次查询，平均 {query_ms:.2f} ms/样本")

    y_train = y[train_idx]
    fam_train = families[train_idx]
    knn_ratio = y_train[top].mean(axis=1)
    knn_sim = top_sims[:, 0]
    neigh_family = [sorted(set(fam_train[t])) for t in top]

    y_test = y[test_idx]
    mal = y_test == 1
    ben = ~mal
    print()
    print("=== kNN 单独作为判定器（留出家族）===")
    for thr in (0.2, 0.4, 0.6, 0.8, 1.0):
        pred = (knn_ratio >= thr) & (knn_sim >= 0.5)
        rec = pred[mal].mean() * 100
        fp = pred[ben].sum()
        print(f"  恶意邻居比例≥{thr:.1f} 且最相似≥0.5 → 召回 {rec:6.2f}%  良性命中 {fp}/{ben.sum()}")

    # 与树模型分数结合（用已落盘的逐样本分数）
    scores = {}
    csv_path = PROJECT_ROOT / "data" / "reports" / "manifest_scores_v5.csv"
    if csv_path.exists():
        import csv as _csv

        with csv_path.open(encoding="utf-8") as fh:
            for row in _csv.DictReader(fh):
                try:
                    scores[row["sha256"]] = float(row["score"])
                except (TypeError, ValueError):
                    pass
    if scores:
        base = np.array([scores.get(s, 0.0) for s in np.asarray(sha)[test_idx]])
        print()
        print("=== 与融合分数组合（留出家族）===")
        print("  规则                                              召回%    良性命中")
        base_pred = base >= 0.35
        print(f"  仅基座(≥0.35)                                     {base_pred[mal].mean()*100:6.2f}  {base_pred[ben].sum()}")
        for ratio in (0.8, 1.0):
            for sim in (0.6, 0.8):
                combo = base_pred | ((knn_ratio >= ratio) & (knn_sim >= sim))
                print(f"  基座 ∪ (邻居恶意≥{ratio:.1f} 且 最相似≥{sim:.1f})            "
                      f"{combo[mal].mean()*100:6.2f}  {combo[ben].sum()}")

    # 错分分析：kNN 能救回哪些基座漏检
    if scores:
        missed = test_idx[mal & ~(np.array([scores.get(s, 0.0) for s in np.asarray(sha)[test_idx]]) >= 0.35)]
        print()
        print(f"=== 基座漏检 {len(missed)} 个里，kNN 证据的情况 ===")
        pos = {int(v): i for i, v in enumerate(test_idx)}
        saved = 0
        for m in missed[:15]:
            i = pos.get(int(m))
            if i is None:
                continue
            r = knn_ratio[i]
            s = knn_sim[i]
            flag = "可救" if (r >= 0.8 and s >= 0.6) else "不行"
            saved += 1 if flag == "可救" else 0
            print(f"  {flag}  邻居恶意比例={r:.2f} 最相似={s:.3f}  家族={families[m]:<28} 邻居={neigh_family[i][:2]}")
        print(f"  前 15 个漏检里 kNN 能救回 {saved} 个")

    report = {
        "k": args.k,
        "pca": args.pca,
        "explained_variance": ev,
        "query_ms": round(query_ms, 3),
        "index_size": int(len(train_idx)),
        "test_size": int(len(test_idx)),
        "held_out_families": len(held),
        "knn_only": {
            "recall_at_ratio_0.8_sim_0.6": float(((knn_ratio >= 0.8) & (knn_sim >= 0.6))[mal].mean()),
            "benign_fp_at_ratio_0.8_sim_0.6": int(((knn_ratio >= 0.8) & (knn_sim >= 0.6))[ben].sum()),
        },
    }
    out = PROJECT_ROOT / "data" / "reports" / "exp_knn_evidence.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[输出] {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

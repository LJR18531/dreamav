"""在干净 v22 语料上重训神经指纹（Multi-Proxy Anchor 度量学习，CPU）。

新文件：原 ``tools/train_fingerprint.py`` / ``dreamav/scan/fingerprint.py`` 一行未改，
本脚本以干净缓存 + 新输出目录调用同一套训练协议，并在同一进程里做真实评估。

语料口径（2026-11-21 更正）
---------------------------
- 污染版 ``data/cache/v10/v22`` 含 live_heldout 1,013/1,015 与 live_oct 139/141（manifest 里是
  1,015/1,015 + 141/141），对 v22 新模型不是留出集；本轮全部数字作废。
- 本脚本默认训练语料 = ``data/cache/v10/v22_clean/features.npz``
  （manifest_v22_clean.csv：23,741 行 = 11,305 恶意 : 12,436 良性，已剔除 live_*）。
  启动时用 ``V.contamination_report()`` 再验一遍交集，非 0 就直接拒绝训练。

用法
----
    .venv\\Scripts\\python.exe tools\\train_fingerprint_v22.py --smoke   # 2,000 条 smoke（3 epochs）
    .venv\\Scripts\\python.exe tools\\train_fingerprint_v22.py --full --threads 8
    .venv\\Scripts\\python.exe tools\\train_fingerprint_v22.py --report-only  # 复用模型重算报告/图

产物
----
- ``data/models/fingerprint_v22/``：encoder.pt / gallery.npz / proxies.npz / splits.npz /
  meta.json / eval.json / train.log（以及 ``smoke/`` 子目录）
- ``data/reports/fingerprint_v22.json``：配置、耗时、实测指标、去污染对照、与旧版对比、图路径
- ``data/reports/figs/fingerprint_v22_*.png``：训练曲线 + recall@FPR1% 新旧对比

评估口径（全部实测）
--------------------
- 家族隔离切分来自 ``build_family_split``（预注册规则，未改）；
- AUC：known_eval 恶意 vs 留出测试家族（分数 = 到已知类原型的距离）；
- recall@FPR1%：良性 13,397（独立评估集）1% 分位阈值下，留出测试家族的召回；
- 检索命中率：零样本 retrieval@1 / recall@5（100 次抽 query）；
- 方向性：真实基座树分数 + 指纹 gallery 检索证据，实测「安全→可疑」提升与反向代价。
"""

from __future__ import annotations

import os

# Windows/CPU：必须在 import numpy/torch 前钉线程，避免与其它训练任务嵌套抢占
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

import argparse
import json
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import numpy as np  # noqa: E402
import torch  # noqa: E402

import _v22_eval as V  # noqa: E402  新脚本：共享工具
import train_fingerprint as tf  # noqa: E402  原训练协议（只读调用）
from dreamav.scan.fingerprint import (  # noqa: E402
    FEATURE_SET_NAME,
    FingerprintEncoder,
    build_family_split,
    class_distances_from_vectors,
    class_mean_distances_from_vectors,
    few_shot_episodes,
    l2,
    load_feature_cache,
    retrieval_metrics,
)

OUT_DIR = V.MODELS / "fingerprint_v22"
SMOKE_DIR = OUT_DIR / "smoke"
REPORT = V.REPORTS / "fingerprint_v22.json"
OLD_MODEL_DIR = V.MODELS / "fingerprint"

# 与 V6 最终配置一致（dim=128 / K=4 / alpha=16 / delta=0.05 / hidden=256），
# 这样新旧对比只差“语料”这一个变量。
CONFIG = dict(dim=128, proxies_per_class=4, hidden=256, residual=False,
              alpha=16.0, delta=0.05, lr=1e-3, weight_decay=1e-4, batch_size=256,
              warmup_epochs=5, patience=12, proxy_init="kmeans")


# --------------------------------------------------------------------- 评估工具
def _centroids(vectors: np.ndarray, labels: np.ndarray, n_classes: int) -> np.ndarray:
    out = np.zeros((n_classes, vectors.shape[1]), dtype=np.float32)
    for ci in range(n_classes):
        rows = labels == ci
        if np.any(rows):
            out[ci] = l2(vectors[rows].mean(axis=0))
    return l2(out)


def _attribution(sims: np.ndarray, query_labels: np.ndarray, gallery_labels: np.ndarray,
                 k: int = 5) -> dict[str, float]:
    """检索归属：top-k 邻居里是否含同家族（top-1 / top-5 命中率）。"""
    kk = min(int(k), sims.shape[1])
    idx = np.argpartition(-sims, kk - 1, axis=1)[:, :kk]
    order = np.argsort(-sims[np.arange(len(sims))[:, None], idx], axis=1)
    top = idx[np.arange(len(sims))[:, None], order]
    hit1 = float(np.mean(gallery_labels[top[:, 0]] == query_labels))
    hit5 = float(np.mean(np.any(gallery_labels[top] == query_labels[:, None], axis=1)))
    return {"top1": hit1, "top5": hit5}


def _eval_open_set(net: FingerprintEncoder, X, y, families, split, seed: int,
                   cache: Path) -> dict:
    """开放集 / 检索 / recall@FPR 全部实测。"""
    classes = list(net.class_names)
    mal = y == 1
    known_mal_idx = split.known_eval[mal[split.known_eval]]
    known_ben_idx = split.known_eval[~mal[split.known_eval]]
    test_idx = split.test
    Z_test = net.embed_batch(X[test_idx])
    Z_km = net.embed_batch(X[known_mal_idx])
    Z_kb = net.embed_batch(X[known_ben_idx])
    Z_gal = l2(np.asarray(net.gallery_emb, dtype=np.float32))
    gal_labels = np.asarray(
        [classes.index(str(f)) if int(lab) == 1 else classes.index("benign")
         for lab, f in zip(net.gallery_meta["y"], net.gallery_meta["families"])], dtype=np.int64)
    n_classes = len(classes)

    def proxy_cc(vec):
        return class_distances_from_vectors(vec, net.proxies, net.proxy_classes, n_classes).min(axis=1)

    def centroid_cc(vec):
        cents = _centroids(Z_gal, gal_labels, n_classes)
        return 1.0 - (l2(vec) @ cents.T).max(axis=1)

    def gallery_knn(vec):
        return 1.0 - (l2(vec) @ Z_gal.T).max(axis=1)

    scores = {"proxy": proxy_cc, "centroid": centroid_cc, "gallery": gallery_knn}
    out: dict = {"n_known_mal": int(len(known_mal_idx)), "n_known_ben": int(len(known_ben_idx)),
                 "n_test": int(len(test_idx)), "n_test_families": int(len(set(families[test_idx])))}
    out["auroc"] = {
        name: {
            "known_mal_vs_test": float(V.roc_auc(fn(Z_km), fn(Z_test))),
            "known_all_vs_test": float(V.roc_auc(fn(np.vstack([Z_km, Z_kb])), fn(Z_test))),
        }
        for name, fn in scores.items()
    }

    # ---- 良性独立集（13,397）：recall@FPR1% 等
    Xb, yb, shab, _ = V.load_cache(V.BENIGN_13397)
    hn = V.hn_mask_for(shab)
    Z_b = net.embed_batch(Xb)
    out["recall_at_fpr"] = {}
    for name, fn in scores.items():
        neg = fn(Z_b)
        pos = fn(Z_test)
        entry = {}
        for fpr in (0.001, 0.005, 0.01, 0.02):
            entry[f"fpr{fpr}"] = V.tpr_at_fpr(pos, neg, fpr)
        entry["hn6775"] = {f"fpr{fpr}": V.tpr_at_fpr(pos, neg[hn], fpr) for fpr in (0.01,)}
        out["recall_at_fpr"][name] = entry

    # ---- 去污染负类：benign_13397 里剔除与训练行逐位相同的特征行
    clean = V.clean_benign(cache)
    b13c = clean["benign_13397"]
    Z_bc = net.embed_batch(b13c["X"])
    out["recall_at_fpr_clean_benign"] = {
        name: {
            "fpr0.001": V.tpr_at_fpr(fn(Z_test), fn(Z_bc), 0.001),
            "fpr0.01": V.tpr_at_fpr(fn(Z_test), fn(Z_bc), 0.01),
            "n_clean_neg": int(len(Z_bc)),
            "n_excluded_feature_dup": int(b13c["n_excluded_feature_dup"]),
        }
        for name, fn in scores.items()
    }

    # ---- 干净「新家族」查询：语料家族隔离 test 中排除旧 v6 模型训练见过的行
    q = V.clean_novel_queries(cache)
    keep = q["clean_for_v6"]
    Z_q = net.embed_batch(q["X"][keep])
    out["clean_novel_families"] = {
        "n": int(keep.sum()), "n_families": int(len(set(q["families"][keep]))),
        "excluded_seen_by_v6": int((~keep).sum()),
        "auroc_vs_clean_benign": {
            name: float(V.roc_auc(fn(Z_bc), fn(Z_q))) for name, fn in scores.items()
        },
        "recall_at_fpr1_vs_clean_benign": {
            name: V.tpr_at_fpr(fn(Z_q), fn(Z_bc), 0.01) for name, fn in scores.items()
        },
        "note": ("语料家族隔离 test 的样本未参与本语料训练；这里再排除旧 v6 模型训练见过的行，"
                 "新旧模型看到的是同一批真正没见过的样本。"),
    }

    # ---- 检索命中率（零样本，家族隔离）
    ret = retrieval_metrics(Z_test, families[test_idx], np.ones(len(test_idx), dtype=bool),
                            query_draws=100, seed=seed, return_per_draw=True)
    fs5 = few_shot_episodes(Z_test, families[test_idx], eligible_families=None,
                            n_way=5, n_shot=5, episodes=1000, query_cap=20, seed=seed)
    fs1 = few_shot_episodes(Z_test, families[test_idx], eligible_families=None,
                            n_way=5, n_shot=1, episodes=1000, query_cap=20, seed=seed)
    out["retrieval"] = {
        "zero_shot_retrieval@1": ret["retrieval@1"],
        "zero_shot_recall@5": ret["recall@5"],
        "draws": ret["draws"], "classes": ret["classes"], "gallery_size": ret["gallery_size"],
        "5way_5shot": fs5, "5way_1shot": fs1,
    }

    # ---- 已知家族闭集归属（known_eval 恶意 → 训练 gallery / 类原型）
    Z_km_lab = np.asarray([classes.index(str(f)) for f in families[known_mal_idx]], dtype=np.int64)
    att_gal = _attribution(Z_km @ Z_gal.T, Z_km_lab, gal_labels, k=5)
    proto_sims = l2(Z_km) @ l2(net.proxies).T
    pred = net.proxy_classes[np.argmax(proto_sims, axis=1)]
    order = np.argsort(-proto_sims, axis=1)[:, : min(5, proto_sims.shape[1])]
    top5 = net.proxy_classes[order]
    out["closed_set_attribution"] = {
        "gallery_1nn": att_gal,
        "proxy_nearest": {"top1": float(np.mean(pred == Z_km_lab)),
                          "top5": float(np.mean(np.any(top5 == Z_km_lab[:, None], axis=1)))},
        "note": "known_eval 的恶意样本（训练家族内、样本级留出）按家族归属命中率",
    }
    return out


def _latency(net: FingerprintEncoder, X: np.ndarray, rows: np.ndarray, n: int = 60) -> dict:
    """单线程单样本延迟（embed / retrieve@5）。"""
    torch.set_num_threads(1)
    probe = np.asarray(rows)[:n]
    emb_ms, ret_ms = [], []
    try:
        for r in probe:
            t0 = time.perf_counter()
            e = net.embed(X[r])
            emb_ms.append((time.perf_counter() - t0) * 1000.0)
            t0 = time.perf_counter()
            net.retrieve(e, k=5)
            ret_ms.append((time.perf_counter() - t0) * 1000.0)
    finally:
        torch.set_num_threads(max(1, min(8, os.cpu_count() or 8)))
    emb = np.asarray(emb_ms)
    ret = np.asarray(ret_ms)
    return {
        "n": int(len(probe)), "threads": 1,
        "embed_ms_median": float(np.median(emb)) if len(emb) else float("nan"),
        "embed_ms_p95": float(np.quantile(emb, 0.95)) if len(emb) else float("nan"),
        "retrieve5_ms_median": float(np.median(ret)) if len(ret) else float("nan"),
        "embed_plus_retrieve_ms_median": float(np.median(emb + ret)) if len(emb) else float("nan"),
    }


def _directionality(net: FingerprintEncoder, split, th: dict, cache: Path,
                    base_tree: Path | None) -> dict:
    """方向性实测：真实基座树分数 + 指纹 gallery 检索证据，只允许安全→可疑。

    主口径 = live_heldout（干净语料下它真的没进训练）；附加对照 = 语料家族隔离 test 中
    同时不被旧 v6 模型与基座树训练过的子集；良性侧用去重后的干净 benign。
    """
    ev = V.eval_sets()
    fresh = ev["live_heldout"]
    contam = V.contamination_report(cache)
    live_clean = int(contam["sets"]["live_heldout"]["sha_in_cache"]) == 0
    clean = V.clean_benign(cache)
    b13c = clean["benign_13397"]
    b4c = clean["benign_4k"]
    q = V.clean_novel_queries(cache)
    keep_both = q["clean_for_both"]
    out: dict = {
        "base_tree": str(base_tree) if base_tree else None,
        "evidence": "指纹 gallery top-5 邻居恶意比例 >= min_ratio 且 top-1 余弦 >= min_similarity",
        "rule": dict(th["knn"]),
        "thresholds": {"suspicious": th["suspicious_threshold"],
                       "malicious": th["malicious_threshold"]},
        "live_heldout_clean_for_training_corpus": live_clean,
        "data_integrity": contam,
        "clean_benign": {"benign_13397": b13c["n_clean"], "benign_4k": b4c["n_clean"],
                         "excluded_feature_dup": {
                             "benign_13397": b13c["n_excluded_feature_dup"],
                             "benign_4k": b4c["n_excluded_feature_dup"]}},
    }
    if base_tree is None:
        out["status"] = "skipped: 没有可用基座树"
        return out

    def clean_gallery() -> tuple[np.ndarray, np.ndarray]:
        live = set(str(s).lower() for s in fresh["sha"]) | set(
            str(s).lower() for s in ev["live_oct_heldout"]["sha"])
        gsha = np.asarray([str(s).lower() for s in net.gallery_meta["sha"]])
        keep = np.asarray([s not in live for s in gsha], dtype=bool)
        return (l2(np.asarray(net.gallery_emb, dtype=np.float32)[keep]),
                np.asarray(net.gallery_meta["y"], dtype=np.int8)[keep])

    Z_gal, gal_y = clean_gallery()

    def evidence(feats: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        Z = net.embed_batch(feats)
        sims = l2(Z) @ Z_gal.T
        k = int(th["knn"]["k"])
        kk = min(k, sims.shape[1])
        idx = np.argpartition(-sims, kk - 1, axis=1)[:, :kk]
        srt = np.take_along_axis(sims, idx, axis=1)
        order = np.argsort(-srt, axis=1)
        top = np.take_along_axis(idx, order, axis=1)
        ratio = gal_y[top].mean(axis=1)
        top_sim = srt[np.arange(len(srt))[:, None], order][:, 0]
        rule = (ratio >= float(th["knn"]["min_ratio"])) & (top_sim >= float(th["knn"]["min_similarity"]))
        return rule, top_sim

    def block(base: np.ndarray, feats: np.ndarray) -> dict:
        rule, top_sim = evidence(feats)
        susp, malig = th["suspicious_threshold"], th["malicious_threshold"]
        lift = (base < susp) & rule
        final = np.where(lift, susp, base)
        # 硬约束校验（真实数据上）
        assert np.all(final >= base - 1e-12), "方向性被破坏：检索降低了分数"
        assert np.all(final <= np.maximum(base, susp) + 1e-12), "lift 超过可疑带上限"
        assert np.all((final < malig + 1e-12) | (base >= malig)), "lift 越过恶意阈值"
        base_flag = base >= susp
        cleared = base_flag & ~rule
        return {
            "n": int(len(base)),
            "base_recall/suspicious": float(base_flag.mean()),
            "after_lift_recall/suspicious": float((final >= susp).mean()),
            "base_recall/malicious": float((base >= malig).mean()),
            "after_lift_recall/malicious": float((final >= malig).mean()),
            "evidence_rate": float(rule.mean()),
            "lifted_safe_to_suspicious": int(lift.sum()),
            "monotone_ok": True,
            "would_be_cleared_if_bidirectional": int(cleared.sum()),
            "would_be_cleared_if_bidirectional_rate": float(cleared.mean()),
            "top_sim_median": float(np.median(top_sim)),
            "top_sim_p10": float(np.quantile(top_sim, 0.1)),
        }

    # 主口径：live_heldout（1,015 条 2026 新鲜恶意）
    base_fresh = V.base_tree_scores(base_tree, fresh["X"])
    out["live_heldout"] = block(base_fresh, fresh["X"])
    out["live_heldout"]["clean_for_training_corpus"] = live_clean
    if not live_clean:
        out["live_heldout"]["warning"] = "该集合在训练语料中，数字仅作污染参考，不得用于结论"
    # 对照：语料家族隔离 test 中排除旧 v6 模型训练见过的行（基座树见过多少也标出来）
    keep_q = q["clean_for_v6"]
    base_clean = V.base_tree_scores(base_tree, q["X"][keep_q])
    out["family_isolated_novel"] = block(base_clean, q["X"][keep_q])
    out["family_isolated_novel"]["n_families"] = int(len(set(q["families"][keep_q])))
    out["family_isolated_novel"]["n_base_tree_seen"] = int(
        int(keep_q.sum()) - int(q["clean_for_both"].sum()))
    out["family_isolated_novel"]["note"] = ("基座树见过的子集分数偏乐观；主口径仍是 live_heldout。")
    # 良性侧：干净硬负例 / 干净 benign_4k
    hn_mask = b13c["hn_mask"]
    base_hn = V.base_tree_scores(base_tree, b13c["X"][hn_mask])
    base_b4 = V.base_tree_scores(base_tree, b4c["X"])
    out["benign_hn6775_clean"] = block(base_hn, b13c["X"][hn_mask])
    out["benign_4k_clean"] = block(base_b4, b4c["X"])
    main, ref = out["live_heldout"], out["family_isolated_novel"]
    out["conclusion"] = (
        "检索证据只把 base<suspicious 的样本抬到 suspicious（上限 0.35），真实数据上 monotone_ok=True；"
        f"live_heldout {main['n']} 条上 base {main['base_recall/suspicious']*100:.2f}% → "
        f"{main['after_lift_recall/suspicious']*100:.2f}%（救回 {main['lifted_safe_to_suspicious']} 条），"
        f"干净硬负例误报 {out['benign_hn6775_clean']['base_recall/suspicious']*100:.2f}% → "
        f"{out['benign_hn6775_clean']['after_lift_recall/suspicious']*100:.2f}%；"
        f"若允许反向会清掉 {main['would_be_cleared_if_bidirectional']} 条真检出"
        f"（live_heldout 干净={live_clean}；对照子集 {ref['n']} 条："
        f"{ref['base_recall/suspicious']*100:.2f}% → {ref['after_lift_recall/suspicious']*100:.2f}%）。"
    )
    return out


# --------------------------------------------------------------------- 训练
def _val_generalization_safe(
    net: FingerprintEncoder,
    X_val: np.ndarray,
    val_fams: np.ndarray,
    X_fit: np.ndarray,
    fit_fams: np.ndarray,
    *,
    n_way: int = 5,
    n_shot: int = 5,
    episodes: int = 100,
    draws: int = 20,
    seed: int = 0,
) -> dict[str, float]:
    """``train_fingerprint._val_generalization`` 的 v22 兼容版（不改原文件）。

    原实现当验证家族池 <5 时直接返回两个键、缺 ``val_generalization``，
    在 2,000 条 smoke 子集上会 KeyError（v6 语料从未触发）。这里补上该键，
    并在池 <5 时按实际池大小做 n-way（指标口径与全量一致）。
    """
    Q = net.embed_batch(X_val)
    G = net.embed_batch(X_fit)
    pool = [str(f) for f in sorted(set(val_fams)) if int(np.sum(val_fams == f)) >= 2]
    pool_set = set(pool)
    keep = np.asarray([str(f) in pool_set for f in fit_fams], dtype=bool)
    G = G[keep]
    g_fams = np.asarray(fit_fams)[keep]
    if not pool or len(G) == 0:
        return {"val_retrieval@1": float("nan"), "val_5way5shot": float("nan"),
                "val_generalization": float("nan")}
    rng = np.random.default_rng(seed)
    v_fams = np.asarray(val_fams)
    rets: list[float] = []
    for _ in range(draws):
        q_idx = [int(rng.choice(np.flatnonzero(v_fams == fam))) for fam in pool]
        q_idx = np.asarray(sorted(q_idx))
        sims = Q[q_idx] @ G.T
        rets.append(float(np.mean(g_fams[sims.argmax(axis=1)] == v_fams[q_idx])))
    n_way_eff = min(int(n_way), len(pool))
    accs: list[float] = []
    for _ in range(episodes):
        classes = rng.choice(pool, size=n_way_eff, replace=False)
        protos: list[np.ndarray] = []
        q_idx: list[int] = []
        q_lab: list[int] = []
        for ci, fam in enumerate(classes):
            support = G[np.flatnonzero(g_fams == fam)]
            if len(support) == 0:
                continue
            pick = rng.choice(len(support), size=min(n_shot, len(support)), replace=False)
            protos.append(support[pick].mean(axis=0))
            members = np.flatnonzero(v_fams == fam)
            if len(members) > 20:
                members = rng.choice(members, size=20, replace=False)
            q_idx.extend(members.tolist())
            q_lab.extend([ci] * len(members))
        if not protos or not q_idx:
            continue
        protos_arr = np.stack(protos, axis=0)
        protos_arr = protos_arr / np.maximum(np.linalg.norm(protos_arr, axis=1, keepdims=True), 1e-9)
        sims = Q[np.asarray(q_idx)] @ protos_arr.T
        accs.append(float(np.mean(sims.argmax(axis=1) == np.asarray(q_lab))))
    r = float(np.mean(rets)) if rets else float("nan")
    a = float(np.mean(accs)) if accs else float("nan")
    return {"val_retrieval@1": r, "val_5way5shot": a, "val_generalization": r + a}


def train(*, threads: int, epochs: int, cache: Path, out: Path) -> dict:
    """调用原训练协议（不改原文件），返回 meta。"""
    tf._val_generalization = _val_generalization_safe  # v22 兼容补丁（原文件不动）
    torch.set_num_threads(max(1, int(threads)))
    t0 = time.time()
    meta = tf.train_one(
        dim=CONFIG["dim"], proxies_per_class=CONFIG["proxies_per_class"],
        epochs=int(epochs), seed=V.SEED, hidden=CONFIG["hidden"],
        residual=CONFIG["residual"], alpha=CONFIG["alpha"], delta=CONFIG["delta"],
        lr=CONFIG["lr"], weight_decay=CONFIG["weight_decay"],
        batch_size=CONFIG["batch_size"], threads=int(threads),
        warmup_epochs=CONFIG["warmup_epochs"], patience=CONFIG["patience"],
        proxy_init=CONFIG["proxy_init"], cache=cache, out_dir=out, verbose=True,
    )
    meta["_wall_seconds"] = V.elapsed(t0)
    return meta


# --------------------------------------------------------------------- 报告
def _cross_eval(model_dir: Path, query_X: np.ndarray, neg_X: np.ndarray) -> dict:
    """同一批干净样本上测旧/新模型（到已知类原型距离的 novelty 分数）。"""
    net = FingerprintEncoder.load(model_dir)
    n_classes = len(net.class_names)
    Zq = net.embed_batch(query_X)
    Zn = net.embed_batch(neg_X)
    dq = class_distances_from_vectors(Zq, net.proxies, net.proxy_classes, n_classes).min(axis=1)
    dn = class_distances_from_vectors(Zn, net.proxies, net.proxy_classes, n_classes).min(axis=1)
    return {
        "model_dir": str(model_dir), "n_classes": int(n_classes),
        "param_count": int(net.param_count),
        "n_query": int(len(dq)), "n_neg": int(len(dn)),
        "auroc": float(V.roc_auc(dn, dq)),
        "recall@FPR1%": V.tpr_at_fpr(dq, dn, 0.01)["tpr"],
        "recall@FPR0.1%": V.tpr_at_fpr(dq, dn, 0.001)["tpr"],
        "query_distance_median": float(np.median(dq)),
        "neg_distance_median": float(np.median(dn)),
    }


def _assemble_report(out: Path, cache: Path, ev_payload: dict, meta: dict,
                     args: argparse.Namespace, t_all: float) -> dict:
    """汇总配置/耗时/实测指标/旧版对比，写 data/reports/fingerprint_v22.json + 图。"""
    metrics = ev_payload["metrics"]
    latency = ev_payload["latency"]
    direction = ev_payload["directionality"]
    eval_seconds = ev_payload.get("eval_seconds")
    rows = int(ev_payload["run"]["rows"])
    epochs = int(ev_payload["run"]["epochs"])
    X, y, sha, families = load_feature_cache(cache)
    new_ret = metrics["retrieval"]
    contam = V.contamination_report(cache)
    clean = V.clean_benign(cache)
    neg_X = clean["benign_13397"]["X"]
    live = V.eval_sets()["live_heldout"]
    live_clean = int(contam["sets"]["live_heldout"]["sha_in_cache"]) == 0
    q = V.clean_novel_queries(cache)
    keep_v6 = q["clean_for_v6"]
    q_X = q["X"][keep_v6]

    cross_live = {"old": _cross_eval(OLD_MODEL_DIR, live["X"], neg_X),
                  "new": _cross_eval(out, live["X"], neg_X)}
    cross_family = {"old": _cross_eval(OLD_MODEL_DIR, q_X, neg_X),
                    "new": _cross_eval(out, q_X, neg_X)}
    nf = V.live_novel_family_mask(cache)
    cross_live_novel = None
    if int(nf["n_novel_family"]) > 0:
        cross_live_novel = {
            "old": _cross_eval(OLD_MODEL_DIR, live["X"][nf["mask"]], neg_X),
            "new": _cross_eval(out, live["X"][nf["mask"]], neg_X),
        }

    old_meta = V.read_json(OLD_MODEL_DIR / "meta.json", {}) or {}
    old_eval = V.read_json(OLD_MODEL_DIR / "eval.json", {}) or {}
    old_final = (old_eval.get("final") or {}).get("test", {}) if isinstance(old_eval, dict) else {}
    old_latency = (old_eval.get("final") or {}).get("latency", {}) if isinstance(old_eval, dict) else {}
    old_ret = (old_final.get("zero_shot") or {}) if old_final else {}
    comparison = {
        "old": {
            "model_dir": str(OLD_MODEL_DIR),
            "feature_set": old_meta.get("feature_set"),
            "param_count": (old_meta.get("model") or {}).get("param_count"),
            "n_fit": (old_meta.get("data") or {}).get("n_fit"),
            "classes": len((old_meta.get("data") or {}).get("classes") or []),
            "train_seconds": (old_meta.get("train") or {}).get("train_seconds"),
            "epochs_trained": (old_meta.get("train") or {}).get("epochs_trained"),
            "own_split_test": {
                "auroc_proxy_known_mal_vs_test": ((old_final.get("open_set") or {})
                                                  .get("proxy_cc_mal") or {}).get("auroc"),
                "retrieval@1": (old_ret.get("retrieval@1") or {}).get("mean"),
                "recall@5": (old_ret.get("recall@5") or {}).get("mean"),
                "5way_5shot": ((old_final.get("few_shot") or {}).get("5way_5shot") or {}).get("mean"),
            },
            "latency": old_latency,
        },
        "new": {
            "model_dir": str(out),
            "param_count": meta["model"]["param_count"],
            "n_fit": meta["data"]["n_fit"],
            "classes": len(meta["data"]["classes"]),
            "train_seconds": meta["train"]["train_seconds"],
            "epochs_trained": meta["train"]["epochs_trained"],
            "selection": meta.get("selection"),
            "own_split_test": {
                "auroc_proxy_known_mal_vs_test": metrics["auroc"]["proxy"]["known_mal_vs_test"],
                "retrieval@1": new_ret["zero_shot_retrieval@1"]["mean"],
                "recall@5": new_ret["zero_shot_recall@5"]["mean"],
                "5way_5shot": new_ret["5way_5shot"]["mean"],
                "recall@FPR1%": metrics["recall_at_fpr"]["proxy"]["fpr0.01"]["tpr"],
            },
            "latency": latency,
        },
        "note": ("own_split_test 是各自语料的家族隔离测试集，不可直接相减；"
                 "跨代可比口径看 cross_eval_live_heldout / cross_eval_family_split。"),
    }

    import _v22_plots as P  # 延迟导入：训练路径不需要 matplotlib

    if cross_live_novel and live_clean:
        fig_cross = cross_live_novel
        fig_label = (f"{nf['n_novel_family']} truly novel-family samples "
                     f"(of {nf['n_total']} fresh)")
    elif live_clean:
        fig_cross = cross_live
        fig_label = f"{nf['n_total']} fresh malicious"
    else:
        fig_cross = cross_family
        fig_label = f"{q['n_clean_for_v6']} family-isolated test samples"
    figures = {
        "training_curves": P.fingerprint_training(meta),
        "recall_at_fpr1_old_vs_new": P.fingerprint_recall_fpr(fig_cross,
                                                              subset_label=fig_label),
    }
    report = {
        "generated_at": V.now(),
        "engine": "fingerprint",
        "version": "v22",
        "corpus": {"cache": str(cache), "manifest": str(V.MANIFEST_V22_CLEAN),
                   "rows": rows, "malicious": int(y.sum()), "benign": int((y == 0).sum()),
                   "families": int(len(set(families[y == 1]))), "feature_set": FEATURE_SET_NAME},
        "data_integrity": contam,
        "files": {
            "model_dir": str(out),
            "encoder.pt": str(out / "encoder.pt"),
            "gallery.npz": str(out / "gallery.npz"),
            "proxies.npz": str(out / "proxies.npz"),
            "splits.npz": str(out / "splits.npz"),
            "meta.json": str(out / "meta.json"),
            "eval.json": str(out / "eval.json"),
            "train.log": str(out / "train.log"),
            "sizes_mb": {name: V.file_mb(out / name) for name in
                         ("encoder.pt", "gallery.npz", "proxies.npz", "splits.npz")},
        },
        "config": {**CONFIG, "seed": V.SEED, "threads": int(args.threads),
                   "epochs_requested": epochs, "cache": str(cache), "out": str(out)},
        "timing": {
            "train_seconds": meta["train"]["train_seconds"],
            "train_wall_seconds": meta.get("_wall_seconds"),
            "eval_seconds": eval_seconds,
            "total_seconds": round(float(meta["train"]["train_seconds"])
                                   + float(eval_seconds or 0.0), 1),
            "report_assembly_seconds": V.elapsed(t_all),
            "epochs_trained": meta["train"]["epochs_trained"],
        },
        "metrics": metrics,
        "latency": latency,
        "directionality": direction,
        "live_heldout_family_breakdown": {k: v for k, v in nf.items() if k != "mask"},
        "cross_eval_live_heldout": {**cross_live, "clean": live_clean},
        "cross_eval_live_novel_family": cross_live_novel,
        "cross_eval_family_split_clean": cross_family,
        "smoke": V.read_json(SMOKE_DIR / "smoke_result.json"),
        "comparison_old": comparison,
        "figures": figures,
        "limitations": [
            "干净语料由 lead 重建（manifest_v22_clean.csv，23,741 行）；本脚本启动时会再核对一次"
            "评估集与训练语料的交集，非 0 拒绝训练。",
            "家族隔离切分沿用原预注册规则（build_family_split，未改）；语料里 'Unknown' 仍是超大恶意"
            "家族标签，按原协议作为已知家族参与训练。",
            "recall@FPR1% 的负类是 benign_13397（独立评估集），已额外剔除与训练行逐位相同的特征行；"
            "该口径衡量“新家族被当成未知/可疑”的能力，不等于端到端恶意判定。",
            "方向性一节复用真实基座树（" + str(V.detect_base_tree()) + "）的分数，仅测量检索通道的"
            "单向提升量；本轮不接入引擎、不改引擎权重/阈值。",
            "本轮只交付模型与评估，未改动 dreamav/scan/** 与 config.py 默认值，未训练视觉/树/CNN。",
        ],
    }
    V.write_json(REPORT, report)
    print(f"[done] {V.elapsed(t_all)}s -> {REPORT}")
    print(json.dumps({
        "param_count": meta["model"]["param_count"],
        "train_seconds": meta["train"]["train_seconds"],
        "auroc_proxy_own_split": metrics["auroc"]["proxy"]["known_mal_vs_test"],
        "recall@FPR1%_own_split": metrics["recall_at_fpr"]["proxy"]["fpr0.01"]["tpr"],
        "retrieval@1": new_ret["zero_shot_retrieval@1"]["mean"],
        "cross_live_old_auroc": cross_live["old"]["auroc"],
        "cross_live_new_auroc": cross_live["new"]["auroc"],
        "cross_live_old_recall@FPR1%": cross_live["old"]["recall@FPR1%"],
        "cross_live_new_recall@FPR1%": cross_live["new"]["recall@FPR1%"],
        "figures": {k: (v or {}).get("path") for k, v in figures.items()},
    }, ensure_ascii=False, indent=2))
    return report


# --------------------------------------------------------------------- 主流程
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="干净 v22 神经指纹重训（新文件，不改原协议）")
    ap.add_argument("--smoke", action="store_true", help="2,000 条 smoke（3 epochs）")
    ap.add_argument("--full", action="store_true", help="全量干净语料")
    ap.add_argument("--report-only", action="store_true", help="复用模型/eval.json，只重算报告与图")
    ap.add_argument("--eval-only", action="store_true", help="复用已训练模型，只重算 eval.json + 报告")
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--epochs", type=int, default=60)
    ap.add_argument("--smoke-epochs", type=int, default=3)
    ap.add_argument("--cache", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    if not args.smoke and not args.full and not args.report_only and not args.eval_only:
        args.full = True

    t_all = time.time()
    cache = Path(args.cache) if args.cache else V.CACHE_V22_CLEAN
    if not cache.exists():
        print(f"[错误] 训练缓存不存在: {cache}（等 lead 的 v22_clean 抽完）")
        return 1
    out = Path(args.out) if args.out else (SMOKE_DIR if args.smoke else OUT_DIR)

    if args.report_only:
        ev_payload = V.read_json(out / "eval.json")
        meta = V.read_json(out / "meta.json")
        if not ev_payload or not meta:
            print(f"[错误] {out} 缺 eval.json/meta.json，先跑 --full")
            return 1
        _assemble_report(out, cache, ev_payload, meta, args, t_all)
        return 0

    # 语料完整性硬校验：干净语料必须与 live_* 无交集
    contam = V.contamination_report(cache)
    print(f"[integrity] cache={cache} rows={contam['cache_rows']} "
          f"live_heldout_sha_in_cache={contam['sets']['live_heldout']['sha_in_cache']} "
          f"live_oct_sha_in_cache={contam['sets']['live_oct_heldout']['sha_in_cache']}",
          flush=True)
    if not contam["ok_no_leak"]:
        print("[错误] 训练语料包含 live_heldout/live_oct 样本，拒绝训练（先用干净语料）")
        return 2

    smoke_info = V.build_smoke_cache(src=cache, dst=V.SMOKE_CACHE)
    print(f"[smoke-cache] {smoke_info}", flush=True)
    if args.smoke:
        cache = V.SMOKE_CACHE
    epochs = args.smoke_epochs if args.smoke else args.epochs
    rows = int(np.load(str(cache), allow_pickle=False)["y"].shape[0])
    print(f"[run] {'smoke' if args.smoke else 'full'} cache={cache} rows={rows} "
          f"epochs={epochs} threads={args.threads} out={out}", flush=True)

    meta = train(threads=args.threads, epochs=epochs, cache=cache, out=out) \
        if not args.eval_only else (V.read_json(out / "meta.json", {}) or {})
    if args.eval_only:
        if not meta:
            print(f"[错误] {out} 缺 meta.json，先跑 --full")
            return 1
        epochs = int((meta.get("train") or {}).get("epochs_requested", epochs))
        print(f"[eval-only] 复用 {out} 的权重重算评估（不重训）", flush=True)
    print(f"[train] epochs_trained={meta['train']['epochs_trained']} "
          f"seconds={meta['train']['train_seconds']} param={meta['model']['param_count']}", flush=True)

    # ---------------- 评估
    t_eval = time.time()
    X, y, sha, families = load_feature_cache(cache)
    split = build_family_split(y, families, seed=V.SEED)
    net = FingerprintEncoder.load(out)
    th = V.engine_thresholds()
    base_tree = V.detect_base_tree()

    metrics = _eval_open_set(net, X, y, families, split, seed=V.SEED, cache=cache)
    latency = _latency(net, X, np.asarray(split.test), n=60)
    direction = _directionality(net, split, th, cache, base_tree)
    eval_seconds = V.elapsed(t_eval)

    ev = {
        "generated_at": V.now(),
        "run": {"mode": "smoke" if args.smoke else ("eval-only" if args.eval_only else "full"),
                "cache": str(cache), "rows": rows, "epochs": int(epochs),
                "threads": int(args.threads)},
        "config": CONFIG,
        "split": split.summary(),
        "split_detail": split.meta,
        "metrics": metrics,
        "latency": latency,
        "directionality": direction,
        "eval_seconds": eval_seconds,
    }
    V.write_json(out / "eval.json", ev)

    if args.eval_only:
        _assemble_report(out, cache, ev, meta, args, t_all)
        return 0

    if args.smoke:
        V.write_json(out / "smoke_result.json", {
            "generated_at": V.now(), "cache": str(cache), "rows": rows, "epochs": int(epochs),
            "seconds": meta["_wall_seconds"], "param_count": meta["model"]["param_count"],
            "metrics_head": {
                "auroc_proxy_known_mal_vs_test": metrics["auroc"]["proxy"]["known_mal_vs_test"],
                "recall@FPR1%": metrics["recall_at_fpr"]["proxy"]["fpr0.01"]["tpr"],
                "retrieval@1": metrics["retrieval"]["zero_shot_retrieval@1"]["mean"],
            },
        })
        print("[smoke] 通过：训练+评估全流程跑通 ->", out, flush=True)
        print(json.dumps({"seconds": meta["_wall_seconds"], "metrics_head":
                          V.read_json(out / "smoke_result.json")["metrics_head"]},
                         ensure_ascii=False, indent=2))
        return 0

    _assemble_report(out, cache, ev, meta, args, t_all)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

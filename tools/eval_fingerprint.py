"""评估 DreamAV V6 神经指纹：零样本检索 / 开放集 / 5-way 5-shot / 容量曲线 + PCA-kNN 基线。

与 ``tools/train_fingerprint.py`` 使用**同一个** ``build_family_split``：测试家族
（67 个、159 条恶意）在整个训练/选型过程中完全没有出现。本脚本只做评估，不选模型；
最终配置由训练脚本在选型家族（dataset9 / Tab）上的 selection_score 决定（预注册规则
见 docs/V6_FINGERPRINT.md）。

四件事
------
1. 零样本 retrieval@1 / recall@5：测试家族里每个「≥2 样本」的家族抽 1 个 query
   （重复 100 次抽法），其余测试样本作 gallery（含 61 个单样本家族的干扰项）；
2. 开放集 AUROC：known_eval（训练家族样本级留出的 148 条恶意）vs 留出家族 159 条。
   分数用「类条件距离」——指纹=多代理最近原型距离；PCA 基线=同定义单质心距离。
   另报两者都同构的 gallery-kNN 距离口径，避免"分数定义不同"的质疑；
3. 5-way 5-shot：6 个测试家族抽 5 类 × 5 support，其余作 query，1000 episodes，
   报 mean±std；附 1-shot 参考；
4. 容量曲线：dim∈{32,64,128,256} × proxies∈{1,4,8} 共 12 个训练好的模型 +
   PCA 各维对照，按**选型家族**分数判定饱和点（测试数字只作事后核对，不参与选择）。

跑法::

    .venv\\Scripts\\python.exe tools\\eval_fingerprint.py
    .venv\\Scripts\\python.exe tools\\eval_fingerprint.py --quick
"""

from __future__ import annotations

import os

os.environ.setdefault("OMP_NUM_THREADS", "8")
os.environ.setdefault("MKL_NUM_THREADS", "8")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "8")

import argparse
import csv
import json
import math
import statistics
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import numpy as np  # noqa: E402

from dreamav.scan.fingerprint import (  # noqa: E402
    DEFAULT_CACHE,
    DEFAULT_MODEL_DIR,
    FingerprintEncoder,
    auroc_with_ci,
    build_family_split,
    calibrated_proxy_scores_from_vectors,
    class_mean_distances_from_vectors,
    few_shot_episodes,
    fit_pca_baselines,
    gallery_top1_similarity_from_vectors,
    l2,
    load_feature_cache,
    novel_selection_metrics,
    proxy_open_scores_from_vectors,
    retrieval_metrics,
)


# --------------------------------------------------------------------- 小工具
def _fmt(x: float, kind: str = "pct") -> str:
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "—"
    return f"{x * 100:.2f}%" if kind == "pct" else f"{float(x):.4f}"


def _mean_std(agg: dict) -> str:
    return f"{agg['mean'] * 100:.2f}% ± {agg['std'] * 100:.2f}"


def _write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    keys = list(rows[0].keys())
    tmp = [{k: (f"{v:.6f}" if isinstance(v, float) else v) for k, v in r.items()} for r in rows]
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=keys)
        writer.writeheader()
        writer.writerows(tmp)


def _jsonable(obj):
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items() if not str(k).startswith("_")}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, np.floating):
        return float(obj)
    if isinstance(obj, np.integer):
        return int(obj)
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    return obj


def _class_names_from(y: np.ndarray, families: np.ndarray) -> list[str]:
    return sorted(set(str(f) if int(lab) == 1 else "benign" for lab, f in zip(y, families)))


def _labels_int(y: np.ndarray, families: np.ndarray, class_names: list[str]) -> np.ndarray:
    index = {c: i for i, c in enumerate(class_names)}
    return np.asarray(
        [index[str(f) if int(lab) == 1 else "benign"] for lab, f in zip(y, families)], dtype=np.int64
    )


def _centroids(vectors: np.ndarray, labels: np.ndarray, n_classes: int) -> np.ndarray:
    out = np.zeros((n_classes, vectors.shape[1]), dtype=np.float32)
    for ci in range(n_classes):
        rows = labels == ci
        if np.any(rows):
            out[ci] = l2(vectors[rows].mean(axis=0))
    return l2(out)


def _centroid_cc_scores(vectors: np.ndarray, centroids: np.ndarray) -> np.ndarray:
    """单质心类条件距离：到最近类质心的 1−cos（越大越未知）。"""
    sims = l2(vectors) @ l2(centroids).T
    return 1.0 - sims.max(axis=1)


def _auroc_sets(scores: dict[str, dict[str, np.ndarray]], bootstrap: int = 1000) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for name, s in scores.items():
        suffix = "knn" if name == "gallery" else "cc"
        out[f"{name}_{suffix}_mal"] = auroc_with_ci(s["known_mal"], s["unknown"], bootstrap=bootstrap)
        out[f"{name}_{suffix}_all_known"] = auroc_with_ci(s["known_all"], s["unknown"], bootstrap=bootstrap)
    return out


def _score_factory(km, kb, test_vec, fn) -> dict[str, np.ndarray]:
    return {
        "known_mal": fn(km),
        "known_all": fn(np.vstack([km, kb])),
        "unknown": fn(test_vec),
    }


# --------------------------------------------------------------------- 共用指标
def _test_metrics(test_vec: np.ndarray, test_fams: np.ndarray,
                  score_sets: dict[str, dict[str, np.ndarray]], args) -> dict:
    ret = retrieval_metrics(
        test_vec, test_fams, np.ones(len(test_vec), dtype=bool),
        query_draws=args.draws, seed=args.seed, return_per_draw=True,
    )
    fs5 = few_shot_episodes(
        test_vec, test_fams, eligible_families=None,
        n_way=5, n_shot=5, episodes=args.episodes, query_cap=20,
        seed=args.seed, return_accs=True,
    )
    fs1 = few_shot_episodes(
        test_vec, test_fams, eligible_families=None,
        n_way=5, n_shot=1, episodes=args.episodes, query_cap=20,
        seed=args.seed, return_accs=True,
    )
    out = {
        "zero_shot": {
            "retrieval@1": ret["retrieval@1"],
            "recall@5": ret["recall@5"],
            "draws": ret["draws"],
            "classes": ret["classes"],
            "gallery_size": ret["gallery_size"],
        },
        "few_shot": {
            "5way_5shot": {k: v for k, v in fs5.items() if k != "accs"},
            "5way_1shot": {k: v for k, v in fs1.items() if k != "accs"},
        },
        "open_set": _auroc_sets(score_sets, bootstrap=int(getattr(args, "auroc_bootstrap", 1000))),
    }
    # 配对比较明细（不落盘）
    out["_per_draw_ret1"] = np.asarray(ret["per_draw"]["retrieval@1"], dtype=np.float64)
    out["_per_draw_rec5"] = np.asarray(ret["per_draw"]["recall@5"], dtype=np.float64)
    out["_accs_5shot"] = np.asarray(fs5["accs"], dtype=np.float64)
    out["_accs_1shot"] = np.asarray(fs1["accs"], dtype=np.float64)
    return out


# --------------------------------------------------------------------- 指纹
def evaluate_fingerprint(net: FingerprintEncoder, X: np.ndarray, y: np.ndarray,
                         families: np.ndarray, split, args) -> tuple[dict, dict[str, dict]]:
    test_idx = split.test
    known_mal_idx = split.known_eval[y[split.known_eval] == 1]
    known_ben_idx = split.known_eval[y[split.known_eval] == 0]
    test_vec = net.embed_batch(X[test_idx])
    km = net.embed_batch(X[known_mal_idx])
    kb = net.embed_batch(X[known_ben_idx])
    gallery = l2(np.asarray(net.gallery_emb, dtype=np.float32))
    classes = list(net.class_names)
    gal_labels = np.asarray(
        [classes.index(str(f)) if int(lab) == 1 else classes.index("benign")
         for lab, f in zip(net.gallery_meta["y"], net.gallery_meta["families"])], dtype=np.int64)
    fp_centroids = _centroids(gallery, gal_labels, len(classes))
    # 按类校准的开放集分数：mu/sigma 只用 gallery（训练样本）统计，不碰测试
    gal_mean_dist = class_mean_distances_from_vectors(
        gallery, net.proxies, net.proxy_classes, len(classes))
    mu = gal_mean_dist.mean(axis=0)
    sigma = gal_mean_dist.std(axis=0) + 1e-6

    scores = {
        "proxy": _score_factory(
            km, kb, test_vec,
            lambda V: proxy_open_scores_from_vectors(V, net.proxies, net.proxy_classes, len(classes))),
        "proxy_norm": _score_factory(
            km, kb, test_vec,
            lambda V: calibrated_proxy_scores_from_vectors(
                V, net.proxies, net.proxy_classes, len(classes), mu, sigma)),
        "centroid": _score_factory(km, kb, test_vec, lambda V: _centroid_cc_scores(V, fp_centroids)),
        "gallery": _score_factory(
            km, kb, test_vec,
            lambda V: 1.0 - gallery_top1_similarity_from_vectors(V, gallery)),
    }
    metrics = _test_metrics(test_vec, families[test_idx], scores, args)
    return metrics, scores


# --------------------------------------------------------------------- PCA 基线
def evaluate_pca(pca: dict, dim: int, y: np.ndarray, families: np.ndarray,
                 split, args) -> tuple[dict, dict[str, dict]]:
    valid = sorted(k for k in pca if isinstance(k, int))
    d = int(min(dim, max(valid)))
    vec_all = pca[d]["all"]
    gallery = pca[d]["fit"]
    test_idx = split.test
    known_mal_idx = split.known_eval[y[split.known_eval] == 1]
    known_ben_idx = split.known_eval[y[split.known_eval] == 0]
    classes = _class_names_from(y[split.fit], families[split.fit])
    centroids = _centroids(gallery, _labels_int(y[split.fit], families[split.fit], classes), len(classes))
    test_vec = vec_all[test_idx]
    km = vec_all[known_mal_idx]
    kb = vec_all[known_ben_idx]
    scores = {
        "centroid": _score_factory(km, kb, test_vec, lambda V: _centroid_cc_scores(V, centroids)),
        "gallery": _score_factory(
            km, kb, test_vec, lambda V: 1.0 - gallery_top1_similarity_from_vectors(V, gallery)),
    }
    metrics = _test_metrics(test_vec, families[test_idx], scores, args)
    return metrics, scores


# --------------------------------------------------------------------- 容量/敏感性
def _load_meta(model_dir: Path) -> dict:
    return json.loads((model_dir / "meta.json").read_text(encoding="utf-8"))


def _sweep_row(model_dir: Path, X, y, families, split, args) -> dict:
    meta = _load_meta(model_dir)
    net = FingerprintEncoder.load(model_dir)
    sel = novel_selection_metrics(net, X, y, families, split, seed=args.seed)
    sweep_args = argparse.Namespace(**vars(args))
    sweep_args.auroc_bootstrap = 200  # 12+ 个配置的表格只需要点估计，点估计不受 bootstrap 影响
    test, _ = evaluate_fingerprint(net, X, y, families, split, sweep_args)
    return {
        "dir": str(model_dir.relative_to(PROJECT_ROOT)),
        "dim": int(meta["model"]["dim"]),
        "proxies": int(meta["loss"]["proxies_per_class"]),
        "hidden": int(meta["model"]["hidden"]),
        "alpha": float(meta["loss"]["alpha"]),
        "delta": float(meta["loss"]["delta"]),
        "param_count": int(meta["model"]["param_count"]),
        "proxy_count": int(meta["data"]["proxy_count"]),
        "epochs_trained": int(meta["train"]["epochs_trained"]),
        "best_epoch": int(meta["train"]["best_epoch"]),
        "best_val_loss": float(meta["train"]["best_val_loss"]),
        "train_seconds": float(meta["train"]["train_seconds"]),
        "selection_score": float(sel["selection_score"]),
        "select_retrieval@1": float(sel["select_retrieval@1"]),
        "select_2way5shot": float(sel["select_2way5shot"]),
        "select_auroc": float(sel["select_auroc"]),
        "test_retrieval@1": float(test["zero_shot"]["retrieval@1"]["mean"]),
        "test_recall@5": float(test["zero_shot"]["recall@5"]["mean"]),
        "test_5way5shot": float(test["few_shot"]["5way_5shot"]["mean"]),
        "test_5way1shot": float(test["few_shot"]["5way_1shot"]["mean"]),
        "test_auroc_proxy_cc": float(test["open_set"]["proxy_cc_mal"]["auroc"]),
        "test_auroc_centroid_cc": float(test["open_set"]["centroid_cc_mal"]["auroc"]),
        "test_auroc_gallery_knn": float(test["open_set"]["gallery_knn_mal"]["auroc"]),
    }


def _saturation(rows: list[dict]) -> dict:
    """饱和点：每个 K 下，选型分数达到该 K 最大值 −1% 的最小 dim。"""
    out: dict = {"criterion": "selection_score >= max(selection_score by K) - 0.01", "by_proxies": {}}
    for k in sorted({int(r["proxies"]) for r in rows}):
        sub = sorted([r for r in rows if int(r["proxies"]) == k], key=lambda r: r["dim"])
        best = max(r["selection_score"] for r in sub)
        sat = min(r["dim"] for r in sub if r["selection_score"] >= best - 0.01)
        out["by_proxies"][str(k)] = {
            "best_selection_score": float(best),
            "saturated_dim": int(sat),
            "dim_scores": {str(r["dim"]): float(r["selection_score"]) for r in sub},
        }
    dims = sorted({int(r["dim"]) for r in rows})
    gains = {}
    for a, b in zip(dims[:-1], dims[1:]):
        deltas = [
            rb["selection_score"] - ra["selection_score"]
            for ra in rows if int(ra["dim"]) == a
            for rb in rows if int(rb["dim"]) == b and int(rb["proxies"]) == int(ra["proxies"])
        ]
        gains[f"{a}->{b}"] = float(np.mean(deltas)) if deltas else None
    out["mean_gain_per_dim_step"] = gains
    proxy_gains = {}
    for a, b in ((1, 4), (4, 8)):
        deltas = [
            rb["selection_score"] - ra["selection_score"]
            for ra in rows if int(ra["proxies"]) == a
            for rb in rows if int(rb["proxies"]) == b and int(rb["dim"]) == int(ra["dim"])
        ]
        proxy_gains[f"{a}->{b}"] = float(np.mean(deltas)) if deltas else None
    out["mean_gain_per_proxy_step"] = proxy_gains
    best = max(rows, key=lambda r: r["selection_score"])
    near = [r for r in rows if r["selection_score"] >= best["selection_score"] - 0.005]
    choice = min(near, key=lambda r: (r["dim"], r["proxies"]))
    out["best_row"] = {k: best[k] for k in ("dim", "proxies", "selection_score")}
    out["chosen"] = {k: choice[k] for k in ("dim", "proxies", "selection_score", "param_count")}
    out["choice_rule"] = "max(selection_score); ties within 0.005 -> smaller dim then fewer proxies"
    return out


def _choose_final(rows: list[dict]) -> dict:
    """预注册最终选型：selection_score 最高；差 <0.005 时选参数更少（dim 小、K 小）。"""
    best = max(rows, key=lambda r: r["selection_score"])
    near = [r for r in rows if r["selection_score"] >= best["selection_score"] - 0.005]
    choice = min(near, key=lambda r: (r["dim"], r["proxies"]))
    return {
        "dim": int(choice["dim"]),
        "proxies": int(choice["proxies"]),
        "alpha": float(choice["alpha"]),
        "delta": float(choice["delta"]),
        "selection_score": float(choice["selection_score"]),
        "select_retrieval@1": float(choice["select_retrieval@1"]),
        "select_2way5shot": float(choice["select_2way5shot"]),
        "select_auroc": float(choice["select_auroc"]),
        "param_count": int(choice["param_count"]),
        "dir": choice["dir"],
        "n_configs": len(rows),
        "choice_rule": "max(selection_score) over all trained configs; ties within 0.005 -> smaller dim then fewer proxies",
    }


# --------------------------------------------------------------------- 配对对照
def _paired(a: np.ndarray, b: np.ndarray) -> dict:
    n = min(len(a), len(b))
    diff = a[:n] - b[:n]
    return {
        "mean_delta": float(diff.mean()),
        "std_delta": float(diff.std()),
        "ci95_delta": float(1.96 * diff.std() / math.sqrt(max(1, n))),
        "n": int(n),
    }


def _paired_auroc(ka, ua, kb, ub, *, bootstrap: int = 1000, seed: int = 0) -> dict:
    """同一批 known/unknown 重采样，比较两个模型的 AUROC 差（正数=前者更好）。"""
    from sklearn.metrics import roc_auc_score

    ka, ua, kb, ub = (np.asarray(v, dtype=np.float64) for v in (ka, ua, kb, ub))
    y = np.r_[np.ones(len(ua)), np.zeros(len(ka))]
    delta = roc_auc_score(y, np.r_[ua, ka]) - roc_auc_score(y, np.r_[ub, kb])
    rng = np.random.default_rng(seed)
    boots = []
    for _ in range(int(bootstrap)):
        ki = rng.integers(0, len(ka), len(ka))
        ui = rng.integers(0, len(ua), len(ua))
        boot_y = np.r_[np.ones(len(ui)), np.zeros(len(ki))]
        boots.append(
            roc_auc_score(boot_y, np.r_[ua[ui], ka[ki]])
            - roc_auc_score(boot_y, np.r_[ub[ui], kb[ki]])
        )
    return {
        "mean_delta": float(delta),
        "ci_low": float(np.quantile(boots, 0.025)),
        "ci_high": float(np.quantile(boots, 0.975)),
        "bootstrap": int(bootstrap),
    }


def _comparison(fp: dict, pca_m: dict, fp_scores: dict, pca_scores: dict) -> dict:
    return {
        "retrieval@1": _paired(fp["_per_draw_ret1"], pca_m["_per_draw_ret1"]),
        "recall@5": _paired(fp["_per_draw_rec5"], pca_m["_per_draw_rec5"]),
        "5way_5shot": _paired(fp["_accs_5shot"], pca_m["_accs_5shot"]),
        "5way_1shot": _paired(fp["_accs_1shot"], pca_m["_accs_1shot"]),
        "auroc_class_conditional_mal": _paired_auroc(
            fp_scores["proxy"]["known_mal"], fp_scores["proxy"]["unknown"],
            pca_scores["centroid"]["known_mal"], pca_scores["centroid"]["unknown"],
        ),
        "auroc_centroid_cc_mal": _paired_auroc(
            fp_scores["centroid"]["known_mal"], fp_scores["centroid"]["unknown"],
            pca_scores["centroid"]["known_mal"], pca_scores["centroid"]["unknown"],
        ),
        "auroc_calibrated_mal": _paired_auroc(
            fp_scores["proxy_norm"]["known_mal"], fp_scores["proxy_norm"]["unknown"],
            pca_scores["centroid"]["known_mal"], pca_scores["centroid"]["unknown"],
        ),
        "auroc_gallery_knn_mal": _paired_auroc(
            fp_scores["gallery"]["known_mal"], fp_scores["gallery"]["unknown"],
            pca_scores["gallery"]["known_mal"], pca_scores["gallery"]["unknown"],
        ),
    }


# --------------------------------------------------------------------- 延迟
def _latency_fingerprint(net: FingerprintEncoder, X: np.ndarray, idx: np.ndarray, n: int = 60) -> dict:
    import torch

    prev = torch.get_num_threads()
    torch.set_num_threads(1)  # 部署时主引擎也是单线程 torch
    emb_t: list[float] = []
    ret_t: list[float] = []
    for row in X[idx[:n]]:
        t0 = time.perf_counter()
        emb = net.embed(row)
        emb_t.append((time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter()
        net.retrieve(emb, k=5)
        ret_t.append((time.perf_counter() - t0) * 1000)
    torch.set_num_threads(prev)
    return {
        "embed_ms_median": float(statistics.median(emb_t)),
        "embed_ms_p95": float(np.quantile(emb_t, 0.95)),
        "retrieve5_ms_median": float(statistics.median(ret_t)),
        "embed_plus_retrieve_ms_median": float(statistics.median([a + b for a, b in zip(emb_t, ret_t)])),
        "n": len(emb_t), "threads": 1,
    }


def _latency_pca(pca: dict, dim: int, X: np.ndarray, idx: np.ndarray, n: int = 60) -> dict:
    mean, std, pca_obj = pca["mean"], pca["std"], pca["pca"]
    gallery = pca[int(dim)]["fit"]
    t_proj: list[float] = []
    t_knn: list[float] = []
    for row in X[idx[:n]]:
        t0 = time.perf_counter()
        z = ((row.reshape(1, -1) - mean) / std) @ pca_obj.components_[: int(dim)].T
        z = z / max(np.linalg.norm(z), 1e-9)
        t_proj.append((time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter()
        _ = int(np.argmax(gallery @ z.ravel()))
        t_knn.append((time.perf_counter() - t0) * 1000)
    return {
        "project_ms_median": float(statistics.median(t_proj)),
        "knn_ms_median": float(statistics.median(t_knn)),
        "project_plus_knn_ms_median": float(statistics.median([a + b for a, b in zip(t_proj, t_knn)])),
        "n": len(t_proj),
    }


# --------------------------------------------------------------------- 打印
def _print_final(title: str, m: dict, pca_m: dict | None = None) -> None:
    print(f"\n=== {title} ===")
    print(f"零样本 retrieval@1 : {_mean_std(m['zero_shot']['retrieval@1'])}"
          f"   recall@5: {_mean_std(m['zero_shot']['recall@5'])}"
          f"   ({m['zero_shot']['classes']} 类 / gallery {m['zero_shot']['gallery_size']})")
    fs = m["few_shot"]
    print(f"5-way 5-shot      : {_mean_std(fs['5way_5shot'])} (95%CI {fs['5way_5shot']['ci95']*100:.2f}pp)"
          f"   1-shot: {_mean_std(fs['5way_1shot'])}")
    for name, label in (
        ("proxy_cc_mal", "指纹 多代理最近原型距离"),
        ("proxy_norm_cc_mal", "指纹 多代理按类校准距离"),
        ("centroid_cc_mal", "单质心类条件距离"),
        ("gallery_knn_mal", "gallery-kNN 距离"),
    ):
        if name in m["open_set"]:
            a = m["open_set"][name]
            print(f"open-set AUROC     : {label:22s} {_fmt(a['auroc'], 'num')} "
                  f"[{a['ci_low']:.3f}, {a['ci_high']:.3f}]  (known {a['n_known']} / unknown {a['n_unknown']})")
    if pca_m is not None:
        a = pca_m["open_set"]["centroid_cc_mal"]
        b = pca_m["open_set"]["gallery_knn_mal"]
        print(f"PCA-128 基线      : retrieval@1 {_mean_std(pca_m['zero_shot']['retrieval@1'])}"
              f"   5-shot {_mean_std(pca_m['few_shot']['5way_5shot'])}"
              f"   AUROC(质心) {_fmt(a['auroc'], 'num')} / (kNN) {_fmt(b['auroc'], 'num')}")


# --------------------------------------------------------------------- 主流程
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="评估 DreamAV V6 神经指纹")
    ap.add_argument("--models-root", type=Path, default=DEFAULT_MODEL_DIR)
    ap.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    ap.add_argument("--seed", type=int, default=20261114)
    ap.add_argument("--draws", type=int, default=100, help="零样本检索重复抽 query 次数")
    ap.add_argument("--episodes", type=int, default=1000, help="5-way 5-shot episode 数")
    ap.add_argument("--pca-dims", type=int, nargs="+", default=[32, 64, 128, 256])
    ap.add_argument("--pca-baseline-dim", type=int, default=128)
    ap.add_argument("--auroc-bootstrap", type=int, default=1000)
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--skip-sweep", action="store_true")
    args = ap.parse_args(argv)
    if args.quick:
        args.draws = min(args.draws, 20)
        args.episodes = min(args.episodes, 100)

    X, y, sha, families = load_feature_cache(args.cache)
    split = build_family_split(y, families, seed=args.seed)
    models_root = Path(args.models_root).resolve()
    out_path = Path(args.out) if args.out else models_root / "eval.json"
    print(f"[data] X={X.shape} malicious={int(y.sum())} families={len(set(families[y == 1]))}")
    print(f"[split] known={len(split.known_families)} families / select={split.select_families} / "
          f"test={len(split.test_families)} families ({len(split.test)} malicious)")
    print(f"[split] fit={len(split.fit)} fit_val={len(split.fit_val)} known_eval={len(split.known_eval)} "
          f"test={len(split.test)}")

    # ---------------------------------------------------------- PCA 基线
    t0 = time.time()
    pca = fit_pca_baselines(X[split.fit], X, dims=tuple(args.pca_dims), seed=0)
    pca_metrics: dict[int, dict] = {}
    pca_scores: dict[int, dict] = {}
    for d in args.pca_dims:
        d = int(min(d, max(k for k in pca if isinstance(k, int))))
        pca_metrics[d], pca_scores[d] = evaluate_pca(pca, d, y, families, split, args)
    pca_dim = int(min(args.pca_baseline_dim, max(pca_metrics)))
    print(f"[pca] 拟合 {max(args.pca_dims)} 维耗时 {time.time() - t0:.1f}s，"
          f"解释方差(dim{pca_dim})={pca['explained_variance'][pca_dim]*100:.1f}%")

    # ---------------------------------------------------------- 最终模型
    final_metrics = final_scores = final_meta = final_latency = None
    fp_path = models_root / "encoder.pt"
    if fp_path.exists():
        net = FingerprintEncoder.load(models_root)
        final_meta = _load_meta(models_root)
        final_metrics, final_scores = evaluate_fingerprint(net, X, y, families, split, args)
        final_latency = _latency_fingerprint(net, X, split.test)
        _print_final(f"最终模型（{models_root.relative_to(PROJECT_ROOT)}）", final_metrics, pca_metrics[pca_dim])
        print(f"[latency] embed {final_latency['embed_ms_median']:.3f} ms + retrieve "
              f"{final_latency['retrieve5_ms_median']:.3f} ms = "
              f"{final_latency['embed_plus_retrieve_ms_median']:.3f} ms/样本（单线程）")
    else:
        print(f"[warn] {fp_path} 不存在，跳过最终模型评估（先跑 tools/train_fingerprint.py）")

    print("\n=== PCA-kNN 基线（同一切分/同一 query/episode） ===")
    for d in sorted(pca_metrics):
        m = pca_metrics[d]
        print(f"PCA-{d:<3d}  ret@1 {_mean_std(m['zero_shot']['retrieval@1'])}  "
              f"rec@5 {_mean_std(m['zero_shot']['recall@5'])}  "
              f"5-shot {_mean_std(m['few_shot']['5way_5shot'])}  "
              f"AUROC(质心) {_fmt(m['open_set']['centroid_cc_mal']['auroc'], 'num')}  "
              f"AUROC(kNN) {_fmt(m['open_set']['gallery_knn_mal']['auroc'], 'num')}")

    comparison = None
    if final_metrics is not None:
        comparison = _comparison(final_metrics, pca_metrics[pca_dim], final_scores, pca_scores[pca_dim])
        print(f"\n=== 指纹 vs PCA-{pca_dim}（配对差，正数=指纹更好） ===")
        for name, c in comparison.items():
            if name.startswith("auroc"):
                print(f"{name:30s} ΔAUROC {c['mean_delta']:+.4f}  [{c['ci_low']:+.4f}, {c['ci_high']:+.4f}]")
            else:
                print(f"{name:30s} Δ {c['mean_delta']*100:+.2f}pp ± {c['ci95_delta']*100:.2f}pp (n={c['n']})")

    # ---------------------------------------------------------- 容量曲线 / 敏感性
    capacity_rows: list[dict] = []
    sensitivity_rows: list[dict] = []
    saturation = None
    final_choice = None
    sweep_root = models_root / "sweep"
    if not args.skip_sweep and sweep_root.exists():
        model_dirs = sorted([p.parent for p in sweep_root.glob("*/meta.json")])
        capacity_dirs = [p for p in model_dirs if not p.name.startswith("sens_")]
        sens_dirs = [p for p in model_dirs if p.name.startswith("sens_")]
        print(f"\n[sweep] 容量配置 {len(capacity_dirs)} 个 / 敏感性配置 {len(sens_dirs)} 个")
        for d in capacity_dirs:
            try:
                row = _sweep_row(d, X, y, families, split, args)
                capacity_rows.append(row)
                print(f"  {d.name:22s} dim={row['dim']:3d} K={row['proxies']}  sel={row['selection_score']:.4f}  "
                      f"test ret@1={row['test_retrieval@1']*100:.2f}%  "
                      f"5-shot={row['test_5way5shot']*100:.2f}%  AUROC={row['test_auroc_proxy_cc']:.4f}")
            except Exception as exc:
                print(f"  [warn] {d}: {exc}")
        for d in sens_dirs:
            try:
                row = _sweep_row(d, X, y, families, split, args)
                sensitivity_rows.append(row)
                print(f"  {d.name:22s} α={row['alpha']:g} δ={row['delta']:g}  sel={row['selection_score']:.4f}  "
                      f"test ret@1={row['test_retrieval@1']*100:.2f}%  "
                      f"5-shot={row['test_5way5shot']*100:.2f}%  AUROC={row['test_auroc_proxy_cc']:.4f}")
            except Exception as exc:
                print(f"  [warn] {d}: {exc}")
        if capacity_rows:
            saturation = _saturation(capacity_rows)
            print("\n=== 容量曲线（选型分数，按 K 分组） ===")
            for k, info in saturation["by_proxies"].items():
                scores = "  ".join(f"dim{d}={v:.4f}" for d, v in info["dim_scores"].items())
                print(f"K={k}: 饱和 dim={info['saturated_dim']}   {scores}")
            print(f"相邻 dim 平均增益: {saturation['mean_gain_per_dim_step']}")
            print(f"K 边际平均增益  : {saturation['mean_gain_per_proxy_step']}")
            print(f"容量格内选型: {saturation['chosen']}（{saturation['choice_rule']}）")
        if capacity_rows or sensitivity_rows:
            final_choice = _choose_final(capacity_rows + sensitivity_rows)
            print(f"[choice] 全部 {final_choice['n_configs']} 个配置的 val 最优："
                  f"dim={final_choice['dim']} K={final_choice['proxies']} "
                  f"α={final_choice['alpha']:g} δ={final_choice['delta']:g} "
                  f"selection_score={final_choice['selection_score']:.4f}；"
                  f"按预注册规则最终选 {final_choice['dim']}/{final_choice['proxies']}/"
                  f"{final_choice['alpha']:g}/{final_choice['delta']:g}")

    # ---------------------------------------------------------- 落盘
    result = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "cache": str(args.cache),
        "split": split.summary(),
        "split_detail": split.meta,
        "protocol": {
            "test_families": list(split.test_families),
            "known_families": list(split.known_families),
            "select_families": list(split.select_families),
            "zero_shot": "每个测试家族抽1 query（100次），其余测试样本作 gallery；retrieval@1/recall@5",
            "open_set": "known_eval(训练家族样本级留出) vs 测试家族；类条件距离(PCA=单质心/指纹=多代理)+gallery-kNN",
            "few_shot": "6个测试家族中抽5类×5 support，其余作 query，1000 episodes",
            "baseline": "PCA-kNN（标准化→PCA→余弦，与V5 neighbors.py同约定），只fit训练样本",
        },
        "final": {
            "model_dir": str(models_root),
            "meta": {k: final_meta[k] for k in ("model", "loss", "train", "data", "selection")} if final_meta else None,
            "test": _jsonable(final_metrics) if final_metrics else None,
            "latency": final_latency,
        },
        "baseline_pca": {str(d): _jsonable(m) for d, m in pca_metrics.items()},
        "baseline_pca_explained_variance": {
            str(d): float(pca["explained_variance"][int(d)]) for d in pca_metrics
        },
        "comparison_final_vs_pca": _jsonable(comparison) if comparison else None,
        "capacity": {
            "rows": capacity_rows,
            "saturation": saturation,
            "pca": [
                {
                    "dim": d,
                    "explained_variance": float(pca["explained_variance"][d]),
                    "test_retrieval@1": float(pca_metrics[d]["zero_shot"]["retrieval@1"]["mean"]),
                    "test_recall@5": float(pca_metrics[d]["zero_shot"]["recall@5"]["mean"]),
                    "test_5way5shot": float(pca_metrics[d]["few_shot"]["5way_5shot"]["mean"]),
                    "test_auroc_centroid_cc": float(pca_metrics[d]["open_set"]["centroid_cc_mal"]["auroc"]),
                    "test_auroc_gallery_knn": float(pca_metrics[d]["open_set"]["gallery_knn_mal"]["auroc"]),
                }
                for d in sorted(pca_metrics)
            ],
        },
        "sensitivity": sensitivity_rows,
        "final_choice_all_configs": final_choice,
        "pca_baseline_latency": _latency_pca(pca, pca_dim, X, split.test),
        "limitations": [
            "测试家族只有 6 个中型家族 + 61 个单样本家族；零样本检索只有 6 个 query 家族（数据里 ≥2 样本的测试家族就这 6 个）",
            "5-way 5-shot 类别池只有 6 个家族（≥6 样本家族共 15 个，9 个必须留给训练/选型）",
            "训练家族里 22 个 2-5 样本小家族全进 fit，代理数被截断到 min(K, 家族样本数)",
            "良性只有一个 benign 家族，开放集 known 侧混入良性，报告拆成 mal-only / all-known 两个口径",
            "单样本家族只作开放集未知样本，无法参与检索/少样本（没有 gallery/support 可抽）",
        ],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(_jsonable(result), indent=2, ensure_ascii=False), encoding="utf-8")
    if capacity_rows:
        _write_csv(models_root / "capacity.csv", capacity_rows)
    if sensitivity_rows:
        _write_csv(models_root / "sensitivity.csv", sensitivity_rows)
    print(f"\n[out] {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

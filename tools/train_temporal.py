"""训练 DreamAV V8 时间感知对比学习（把编译时间当正对标签，不是特征）。

用法
----
    # 冒烟（3 epochs、hidden=64，不进入任何结论表格）
    .venv\\Scripts\\python.exe tools\\train_temporal.py --arm temporal_weighted --quick

    # 正式：四臂 × 两个 seed（同一切分 seed=20261114，只换训练 seed）
    .venv\\Scripts\\python.exe tools\\train_temporal.py --all --seeds 20261114 20261115 --threads 6

    # 单跑
    .venv\\Scripts\\python.exe tools\\train_temporal.py --arm standard --seed 20261114 --threads 6

    # 桶宽敏感性（1 年 / 5 年 / 族内三分位）
    .venv\\Scripts\\python.exe tools\\train_temporal.py --arm temporal_weighted --seed 20261114 \
        --bucket-width 1 --threads 6

    # 汇总配对差 + 参考 V6 模型
    .venv\\Scripts\\python.exe tools\\train_temporal.py --report
    .venv\\Scripts\\python.exe tools\\train_temporal.py --reference

预注册协议见 ``docs/V8_TEMPORAL.md`` §1~§9；本脚本不修改
``dreamav/scan/fingerprint.py`` / ``openset.py`` / ``engine.py`` / ``config.py``，
只复用它们的编码器、MultiProxyAnchorLoss、家族隔离切分与指标函数。

与 V6 `train_fingerprint.py` 的关键差异（有意为之）
--------------------------------------------------
1. **切分 seed 固定**为 ``--split-seed 20261114``，训练 seed 才是变量；这样同 seed 下四个臂共享
   切分 / 初始化 / PK 采样顺序，配对比较只差损失项。
2. 增加时间对比项 ``L_time``（加权 SupCon，见 ``dreamav/scan/fingerprint_temporal.py``）：
   ``L = L_anchor + β·L_time``。
3. 训练完立即按 **V6 家族隔离口径**评估并写 ``eval.json``（测试集只在评估时读，训练/早停从不读）。
"""

from __future__ import annotations

import os

# Windows / CPU：必须在 import numpy/torch 之前钉住 BLAS 线程数，--threads 只控制 torch
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

import argparse
import json
import math
import statistics
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

for _stream in (sys.stdout, sys.stderr):
    try:  # Windows 控制台默认 GBK，日志/表格统一 UTF-8
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import numpy as np  # noqa: E402
import torch  # noqa: E402

from dreamav.scan.fingerprint import (  # noqa: E402
    DEFAULT_CACHE,
    FEATURE_SET_NAME,
    FamilySplit,
    FingerprintEncoder,
    MultiProxyAnchorLoss,
    build_family_split,
    calibrated_proxy_scores_from_vectors,
    class_mean_distances_from_vectors,
    few_shot_episodes,
    gallery_top1_similarity_from_vectors,
    init_proxies,
    load_feature_cache,
    proxy_open_scores_from_vectors,
    retrieval_metrics,
)
from dreamav.scan.fingerprint_temporal import (  # noqa: E402
    DEFAULT_BUCKET_WIDTH,
    DEFAULT_TIMESTAMP_CSV,
    TS_MAX,
    TS_MIN,
    TemporalSupConLoss,
    assign_buckets,
    auroc_with_ci,
    bootstrap_mean_ci,
    bucket_pair_stats,
    bucket_summary,
    build_cross_time_pair_table,
    cross_time_similarity,
    ensure_timestamp_table,
    later_than_gallery_eval,
    load_timestamp_table,
    paired_auroc_delta,
    paired_bootstrap_delta,
)

MODELS_ROOT = PROJECT_ROOT / "data" / "models" / "fingerprint_temporal"
BASELINE_V6 = PROJECT_ROOT / "data" / "models" / "fingerprint"

ARMS = ("standard", "supcon", "temporal_cross", "temporal_weighted", "temporal_weighted_benign")
DEFAULT_SEEDS = (20261114, 20261115)
DEFAULT_SPLIT_SEED = 20261114
DEFAULT_BETA = 1.0
DEFAULT_TAU = 0.1
DEFAULT_LAMBDA_CROSS = 3.0


# --------------------------------------------------------------------- 训练辅助
# 以下 6 个函数与 V6 ``tools/train_fingerprint.py`` 中的实现逐行一致（复制而非改 V6 文件），
# 保证早停口径、PK 采样、学习率调度、验证泛化分数与本实验其它臂完全相同。
def _class_setup(y: np.ndarray, families: np.ndarray, idx: np.ndarray):
    """把样本标签变成「恶意=家族名 / 良性=benign」的类索引。"""
    labels_raw = np.where(y[idx] == 1, families[idx], "benign")
    classes = sorted(set(str(s) for s in labels_raw))
    cls_to_i = {c: i for i, c in enumerate(classes)}
    labels = np.asarray([cls_to_i[str(s)] for s in labels_raw], dtype=np.int64)
    class_indices = [np.where(labels == i)[0] for i in range(len(classes))]
    return classes, labels, class_indices


def _sample_pk(
    class_indices: list[np.ndarray], p_classes: int, k_samples: int,
    rng: np.random.Generator,
) -> np.ndarray:
    """每 batch 抽 p 个类、每类 k 个样本（小类有放回）。"""
    p = min(p_classes, len(class_indices))
    chosen = rng.choice(len(class_indices), size=p, replace=False)
    picked: list[np.ndarray] = []
    for ci in chosen:
        pool = class_indices[int(ci)]
        replace = len(pool) < k_samples
        picked.append(rng.choice(pool, size=k_samples, replace=replace))
    idx = np.concatenate(picked)
    rng.shuffle(idx)
    return idx


def _build_class_index_map(class_indices: list[np.ndarray], n_rows: int) -> np.ndarray:
    m = np.full(n_rows, -1, dtype=np.int64)
    for ci, rows in enumerate(class_indices):
        m[rows] = ci
    return m


def _val_loss(
    net, proxies, proxy_classes, criterion, X_val, class_indices, class_map,
    *, batches: int, batch_size: int, seed: int,
) -> float:
    net.eval()
    rng = np.random.default_rng(seed)
    losses: list[float] = []
    p = min(16, len(class_indices))
    k = max(2, batch_size // p)
    with torch.no_grad():
        for _ in range(batches):
            idx = _sample_pk(class_indices, p, k, rng)
            xb = torch.from_numpy(np.ascontiguousarray(X_val[idx]))
            lb = torch.from_numpy(class_map[idx])
            emb = net(xb)
            losses.append(float(criterion(emb, proxies, proxy_classes, lb)))
    net.train()
    return float(np.mean(losses)) if losses else float("nan")


def _val_generalization(
    net, X_val: np.ndarray, val_fams: np.ndarray, X_fit: np.ndarray, fit_fams: np.ndarray,
    *, n_way: int = 5, n_shot: int = 5, episodes: int = 100, draws: int = 20, seed: int = 0,
) -> dict[str, float]:
    """已知家族验证集上的泛化指标（V6 早停用）：检索@1 + 5-way 5-shot。"""
    Q = net.embed_batch(X_val)
    G = net.embed_batch(X_fit)
    pool = [str(f) for f in sorted(set(val_fams)) if int(np.sum(val_fams == f)) >= 2]
    pool_set = set(pool)
    keep = np.asarray([str(f) in pool_set for f in fit_fams], dtype=bool)
    G = G[keep]
    g_fams = np.asarray(fit_fams)[keep]
    if len(pool) < max(2, n_way) or len(G) == 0:
        return {"val_retrieval@1": float("nan"), "val_5way5shot": float("nan")}
    rng = np.random.default_rng(seed)
    v_fams = np.asarray(val_fams)
    rets: list[float] = []
    for _ in range(draws):
        q_idx = []
        for fam in pool:
            members = np.where(v_fams == fam)[0]
            q_idx.append(int(rng.choice(members)))
        q_idx = np.asarray(sorted(q_idx))
        sims = Q[q_idx] @ G.T
        top = sims.argmax(axis=1)
        rets.append(float(np.mean(g_fams[top] == v_fams[q_idx])))
    n_way_eff = min(n_way, len(pool))
    accs: list[float] = []
    for _ in range(episodes):
        classes = rng.choice(pool, size=n_way_eff, replace=False)
        protos = []
        q_idx: list[int] = []
        q_lab: list[int] = []
        for ci, fam in enumerate(classes):
            support_idx = G[np.where(g_fams == fam)[0]]
            pick = rng.choice(len(support_idx), size=min(n_shot, len(support_idx)), replace=False)
            protos.append(support_idx[pick].mean(axis=0))
            members = np.where(v_fams == fam)[0]
            if len(members) > 20:
                members = rng.choice(members, size=20, replace=False)
            q_idx.extend(members.tolist())
            q_lab.extend([ci] * len(members))
        protos = np.stack(protos, axis=0)
        protos = protos / np.maximum(np.linalg.norm(protos, axis=1, keepdims=True), 1e-9)
        q_idx_arr = np.asarray(q_idx)
        sims = Q[q_idx_arr] @ protos.T
        accs.append(float(np.mean(sims.argmax(axis=1) == np.asarray(q_lab))))
    return {
        "val_retrieval@1": float(np.mean(rets)),
        "val_5way5shot": float(np.mean(accs)),
        "val_generalization": float(np.mean(rets) + np.mean(accs)),
    }


def _lr_at(epoch: int, epochs: int, base_lr: float, warmup: int = 3) -> float:
    if epoch < warmup:
        return base_lr * float(epoch + 1) / float(warmup)
    progress = (epoch - warmup) / max(1, epochs - warmup)
    return base_lr * (0.02 + 0.98 * 0.5 * (1.0 + math.cos(math.pi * progress)))


# --------------------------------------------------------------------- 工具
def _log(path: Path, msg: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def _jsonable(obj):
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, (np.floating, float)):
        value = float(obj)
        return value if math.isfinite(value) else None
    if isinstance(obj, (np.integer, int)):
        return int(obj)
    if isinstance(obj, np.bool_):
        return bool(obj)
    if isinstance(obj, np.ndarray):
        return _jsonable(obj.tolist())
    return obj


def _run_dirname(arm: str, bucket_width: int, bucket_mode: str) -> str:
    if bucket_mode != "absolute":
        return f"{arm}_{bucket_mode}"
    if int(bucket_width) != DEFAULT_BUCKET_WIDTH:
        return f"{arm}_w{int(bucket_width)}"
    return arm


def _centroids(vectors: np.ndarray, labels: np.ndarray, n_classes: int) -> np.ndarray:
    out = np.zeros((n_classes, vectors.shape[1]), dtype=np.float32)
    for ci in range(n_classes):
        rows = labels == ci
        if np.any(rows):
            mean = vectors[rows].mean(axis=0)
            norm = float(np.linalg.norm(mean))
            out[ci] = mean / max(norm, 1e-9)
    return out


def _centroid_cc_scores(vectors: np.ndarray, centroids: np.ndarray) -> np.ndarray:
    norm = np.maximum(np.linalg.norm(vectors, axis=1, keepdims=True), 1e-9)
    z = vectors / norm
    sims = z @ centroids.T
    return 1.0 - sims.max(axis=1)


# --------------------------------------------------------------------- 训练
def train_one(
    *,
    arm: str,
    seed: int,
    split_seed: int = DEFAULT_SPLIT_SEED,
    bucket_width: int = DEFAULT_BUCKET_WIDTH,
    bucket_mode: str = "absolute",
    beta: float = DEFAULT_BETA,
    tau: float = DEFAULT_TAU,
    lambda_cross: float = DEFAULT_LAMBDA_CROSS,
    dim: int = 128,
    proxies_per_class: int = 4,
    epochs: int = 60,
    hidden: int = 256,
    alpha: float = 16.0,
    delta: float = 0.05,
    lr: float = 1e-3,
    weight_decay: float = 1e-4,
    batch_size: int = 256,
    threads: int = 6,
    warmup_epochs: int = 5,
    patience: int = 12,
    proxy_init: str = "kmeans",
    cache: Path | str = DEFAULT_CACHE,
    timestamp_csv: Path | str = DEFAULT_TIMESTAMP_CSV,
    out_root: Path | str = MODELS_ROOT,
    quick: bool = False,
    verbose: bool = True,
    split_override: "FamilySplit | None" = None,
    split_tag: str = "family-disjoint",
) -> dict:
    if arm not in ARMS:
        raise ValueError(f"未知 arm={arm}，可选 {ARMS}")
    temporal_on = arm != "standard"
    temporal_mode = {
        "supcon": "uniform",
        "temporal_cross": "cross_only",
        "temporal_weighted": "weighted",
        "temporal_weighted_benign": "weighted",
    }.get(arm, "weighted")
    anchor_includes_benign = arm == "temporal_weighted_benign"

    torch.set_num_threads(max(1, int(threads)))
    torch.manual_seed(seed)
    np.random.seed(seed)

    out = Path(out_root) / _run_dirname(arm, bucket_width, bucket_mode) / f"seed{seed}"
    out.mkdir(parents=True, exist_ok=True)
    log_path = out / "train.log"
    if log_path.exists():
        log_path.unlink()
    _log(log_path, f"=== V8 时间对比训练 arm={arm} seed={seed} split_seed={split_seed} "
                   f"bucket={bucket_mode}/w{bucket_width} beta={beta} tau={tau} "
                   f"lambda_cross={lambda_cross} ===")
    if quick:
        epochs = max(3, min(int(epochs), 3))
        warmup_epochs = 1
    started = time.time()

    # ---------------------------------------------------------- 数据与时间标签
    X, y, sha, families = load_feature_cache(cache)
    if not Path(timestamp_csv).exists():
        _log(log_path, "[timestamp] 时间表不存在，先真实提取")
        ensure_timestamp_table(cache=cache, csv_path=timestamp_csv, workers=6, verbose=verbose)
    ts, ts_valid = load_timestamp_table(cache, timestamp_csv, strict=True)
    class_str_all = np.asarray(
        [str(f) if int(lab) == 1 else "benign" for lab, f in zip(y, families)], dtype=object)
    buckets_all = assign_buckets(
        ts, width=int(bucket_width), mode=str(bucket_mode), classes=class_str_all)
    if split_override is not None:
        split = split_override
    else:
        split = build_family_split(y, families, seed=int(split_seed))
    fit_data = split.fit
    X_fit, y_fit = X[fit_data], y[fit_data]
    classes, labels, class_indices = _class_setup(y, families, fit_data)
    class_map = _build_class_index_map(class_indices, len(fit_data))
    _log(log_path, f"[split] fit={len(fit_data)} (mal={int(y_fit.sum())}, ben={int((y_fit==0).sum())}) "
                   f"fit_val={len(split.fit_val)} known_eval={len(split.known_eval)} "
                   f"select={len(split.select_novel)} test={len(split.test)} classes={len(classes)}")
    fit_bucket_info = bucket_summary(buckets_all[fit_data], class_str_all[fit_data], y_fit)
    pair_geo = bucket_pair_stats(
        class_str_all[fit_data], buckets_all[fit_data],
        malicious_only=True, labels=y_fit)
    _log(log_path, f"[bucket] {bucket_mode}/w{bucket_width}: fit 有效时间 {fit_bucket_info['n_valid']}/"
                   f"{fit_bucket_info['n_samples']}；训练集恶意同族对跨桶 {pair_geo['cross_pairs']}/"
                   f"{pair_geo['pairs']} = {pair_geo['cross_frac']*100:.1f}%")

    mean = X_fit.mean(axis=0)
    std = X_fit.std(axis=0) + 1e-6
    net = FingerprintEncoder(int(X.shape[1]), hidden=hidden, dim=dim,
                             input_mean=mean, input_std=std)
    _log(log_path, f"[model] 参数量 {net.param_count:,}，输入标准化来自 fit")

    X_fit_val = X[split.fit_val]
    _, val_labels, val_class_indices = _class_setup(y, families, split.fit_val)
    val_class_map = _build_class_index_map(val_class_indices, len(X_fit_val))
    criterion = MultiProxyAnchorLoss(alpha=alpha, delta=delta)
    criterion_time = (
        TemporalSupConLoss(mode=temporal_mode, tau=tau, lambda_cross=lambda_cross)
        if temporal_on else None
    )
    p_classes = min(len(classes), 16)
    k_per_batch = max(2, batch_size // p_classes)

    # ---------------------------------------------------------- Phase A：单代理热身
    P, pc = init_proxies(net, X_fit, labels, classes, 1, method="kmeans", seed=seed)
    proxies = torch.tensor(P, requires_grad=True)
    proxy_classes = torch.tensor(pc, dtype=torch.long)
    opt = torch.optim.AdamW(list(net.parameters()) + [proxies], lr=lr, weight_decay=weight_decay)
    _log(log_path, f"[phaseA] 每类 1 个均值代理（{len(P)} 个），热身 {warmup_epochs} epochs")

    best_val_score = float("-inf")
    best_val_loss = float("inf")
    best_state = None
    best_epoch = -1
    bad = 0
    batches_per_epoch = max(1, math.ceil(len(fit_data) / max(1, p_classes * k_per_batch)))
    history: list[dict] = []

    for epoch in range(epochs):
        if epoch == warmup_epochs and proxies_per_class > 1:
            P2, pc2 = init_proxies(net, X_fit, labels, classes, proxies_per_class,
                                   method=proxy_init, seed=seed + 99)
            proxies = torch.tensor(P2, requires_grad=True)
            proxy_classes = torch.tensor(pc2, dtype=torch.long)
            opt = torch.optim.AdamW(list(net.parameters()) + [proxies],
                                    lr=lr, weight_decay=weight_decay)
            per_class = [int(np.sum(pc2 == i)) for i in range(len(classes))]
            _log(log_path, f"[phaseB] {proxy_init} 在当前嵌入空间重初始化 {len(P2)} 个代理"
                           f"（每类 {min(per_class)}~{max(per_class)} 个）")
            best_val_score, best_val_loss, best_state, best_epoch, bad = (
                float("-inf"), float("inf"), None, epoch, 0)
        lr_now = _lr_at(epoch, epochs, lr)
        for g in opt.param_groups:
            g["lr"] = lr_now
        net.train()
        rng = np.random.default_rng(seed + 10_000 + epoch)
        losses: list[float] = []
        anchor_losses: list[float] = []
        time_losses: list[float] = []
        time_stats: list[dict] = []
        for _ in range(batches_per_epoch):
            idx = _sample_pk(class_indices, p_classes, k_per_batch, rng)
            xb = torch.from_numpy(np.ascontiguousarray(X_fit[idx]))
            lb = torch.from_numpy(class_map[idx])
            emb = net(xb)
            loss_anchor = criterion(emb, proxies, proxy_classes, lb)
            loss = loss_anchor
            if criterion_time is not None:
                buckets_b = torch.from_numpy(buckets_all[fit_data[idx]].astype(np.int64))
                if anchor_includes_benign:
                    anchor_mask = torch.ones(len(idx), dtype=torch.bool)
                else:
                    anchor_mask = torch.from_numpy((y_fit[idx] == 1).astype(bool))
                loss_time, stats = criterion_time(
                    emb, lb, buckets_b,
                    anchor_mask=anchor_mask,
                    sample_ids=torch.from_numpy(np.asarray(idx, dtype=np.int64)),
                )
                loss = loss_anchor + float(beta) * loss_time
                time_losses.append(float(loss_time.detach()))
                time_stats.append(stats)
            opt.zero_grad(set_to_none=True)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(list(net.parameters()) + [proxies], 5.0)
            opt.step()
            losses.append(float(loss.detach()))
            anchor_losses.append(float(loss_anchor.detach()))
        val_loss = _val_loss(net, proxies, proxy_classes, criterion, X_fit_val,
                             val_class_indices, val_class_map, batches=16,
                             batch_size=batch_size, seed=seed + 777)
        val_gen = _val_generalization(
            net, X_fit_val, families[split.fit_val], X_fit, families[fit_data],
            episodes=100, draws=20, seed=seed + 31,
        )
        train_loss = float(np.mean(losses)) if losses else float("nan")
        val_score = float(val_gen["val_generalization"])
        improved = val_score > best_val_score + 1e-5
        if improved:
            best_val_score = val_score
            best_val_loss = val_loss
            best_epoch = epoch
            bad = 0
            best_state = {
                "net": {k: v.detach().clone() for k, v in net.state_dict().items()},
                "proxies": proxies.detach().clone(),
            }
        else:
            bad += 1
        row = {
            "epoch": epoch,
            "train_loss": round(train_loss, 5),
            "anchor_loss": round(float(np.mean(anchor_losses)), 5),
            "time_loss": (round(float(np.mean(time_losses)), 5) if time_losses else None),
            "time_anchors": (round(float(np.mean([s["n_anchors"] for s in time_stats])), 2)
                             if time_stats else None),
            "time_cross_frac": (round(float(np.mean([s["cross_frac"] for s in time_stats])), 4)
                                if time_stats else None),
            "val_loss": round(val_loss, 5),
            "val_retrieval@1": round(float(val_gen["val_retrieval@1"]), 4),
            "val_5way5shot": round(float(val_gen["val_5way5shot"]), 4),
            "val_score": round(val_score, 4),
            "lr": round(lr_now, 6),
            "sec": round(time.time() - started, 1),
        }
        history.append(row)
        if verbose:
            extra = ""
            if temporal_on:
                extra = (f" time={row['time_loss']:.4f} cross={row['time_cross_frac']:.2f}"
                         if row["time_loss"] is not None else "")
            _log(log_path, f"[epoch {epoch:02d}] train={train_loss:.4f}{extra} "
                           f"val={val_loss:.4f} val_ret={val_gen['val_retrieval@1']*100:.1f}% "
                           f"val_5shot={val_gen['val_5way5shot']*100:.1f}% "
                           f"best={best_val_score:.4f}@{best_epoch} lr={lr_now:.2e} bad={bad}")
        if bad >= patience and epoch >= warmup_epochs:
            _log(log_path, f"[early-stop] epoch {epoch}：val 泛化分数连续 {patience} 轮不升，"
                           f"回滚到 epoch {best_epoch}")
            break

    if best_state is not None:
        net.load_state_dict(best_state["net"])
        proxies = torch.nn.Parameter(best_state["proxies"].detach().clone())
    net.eval()
    net.set_proxies(proxies.detach().numpy(), proxy_classes.numpy(), classes)
    train_seconds = time.time() - started
    _log(log_path, f"[done] best_epoch={best_epoch} best_val_score={best_val_score:.4f} "
                   f"best_val_loss={best_val_loss:.5f} trained_epochs={len(history)} "
                   f"seconds={train_seconds:.1f}")

    # ---------------------------------------------------------- 保存
    gallery_vec = net.embed_batch(X_fit)
    meta = {
        "format": 1,
        "experiment": "v8-temporal-contrastive",
        "arm": arm,
        "feature_set": FEATURE_SET_NAME,
        "feature_dim": int(X.shape[1]),
        "cache": str(cache),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "seed": int(seed),
        "split_seed": int(split_seed),
        "split_protocol": str(split_tag),
        "model": {
            "in_dim": int(X.shape[1]), "hidden": int(hidden), "dim": int(dim),
            "residual": False, "param_count": net.param_count,
        },
        "loss": {
            "type": "MultiProxyAnchorLoss" if not temporal_on else "MultiProxyAnchor+TimeSupCon",
            "alpha": float(alpha), "delta": float(delta),
            "proxies_per_class": int(proxies_per_class), "proxy_init": proxy_init,
            "warmup_epochs": int(warmup_epochs),
            "temporal": None if not temporal_on else {
                "mode": temporal_mode,
                "anchor_includes_benign": bool(anchor_includes_benign),
                "beta": float(beta), "tau": float(tau), "lambda_cross": float(lambda_cross),
                "exclude_duplicate_rows": True,
            },
        },
        "time": {
            "timestamp_csv": str(timestamp_csv),
            "bucket_mode": str(bucket_mode),
            "bucket_width": int(bucket_width),
            "ts_window": [TS_MIN, TS_MAX],
            "fit": fit_bucket_info,
            "fit_malicious_pairs": pair_geo,
        },
        "train": {
            "epochs_requested": int(epochs), "epochs_trained": len(history),
            "best_epoch": int(best_epoch), "best_val_loss": float(best_val_loss),
            "best_val_score": float(best_val_score),
            "train_seconds": round(train_seconds, 1),
            "batch_size": int(batch_size), "lr": float(lr), "weight_decay": float(weight_decay),
            "threads": int(threads), "early_stop_patience": int(patience),
        },
        "data": {
            "n_fit": int(len(fit_data)), "n_fit_malicious": int(y_fit.sum()),
            "n_fit_benign": int((y_fit == 0).sum()),
            "n_fit_val": int(len(split.fit_val)), "n_known_eval": int(len(split.known_eval)),
            "n_select_novel": int(len(split.select_novel)), "n_test": int(len(split.test)),
            "classes": classes,
            "proxy_count": int(len(proxies)),
            "split": split.summary(),
        },
        "history": history,
    }
    net.save(
        out,
        proxies=proxies.detach().numpy(),
        proxy_classes=proxy_classes.numpy(),
        class_names=classes,
        gallery_emb=gallery_vec,
        gallery_y=y_fit,
        gallery_families=families[fit_data],
        gallery_sha=sha[fit_data],
        meta=meta,
        splits=split,
    )
    _log(log_path, f"[save] {out}（encoder.pt / proxies.npz / gallery.npz / meta.json / splits.npz）")
    meta_out = dict(meta)
    meta_out["_out"] = str(out)
    return meta_out


# --------------------------------------------------------------------- 评估（V6 同口径 + 时间侧）
def evaluate_model(
    model_dir: Path | str,
    X: np.ndarray,
    y: np.ndarray,
    sha: np.ndarray,
    families: np.ndarray,
    timestamps: np.ndarray,
    split,
    *,
    eval_seed: int = DEFAULT_SPLIT_SEED,
    draws: int = 100,
    episodes: int = 1000,
    auroc_bootstrap: int = 1000,
    bucket_width: int = DEFAULT_BUCKET_WIDTH,
    bucket_mode: str = "absolute",
) -> dict:
    model_dir = Path(model_dir)
    net = FingerprintEncoder.load(model_dir)
    classes = list(net.class_names)
    class_str_all = np.asarray(
        [str(f) if int(lab) == 1 else "benign" for lab, f in zip(y, families)], dtype=object)
    buckets_all = assign_buckets(
        timestamps, width=int(bucket_width), mode=str(bucket_mode), classes=class_str_all)
    test_idx = np.asarray(split.test, dtype=np.int64)
    test_vec = net.embed_batch(X[test_idx])
    test_fams = families[test_idx]

    # ---- 1) V6 家族隔离主指标
    ret = retrieval_metrics(
        test_vec, test_fams, np.ones(len(test_idx), dtype=bool),
        query_draws=draws, seed=eval_seed, return_per_draw=True)
    fs5 = few_shot_episodes(
        test_vec, test_fams, eligible_families=None, n_way=5, n_shot=5,
        episodes=episodes, query_cap=20, seed=eval_seed, return_accs=True)
    fs1 = few_shot_episodes(
        test_vec, test_fams, eligible_families=None, n_way=5, n_shot=1,
        episodes=episodes, query_cap=20, seed=eval_seed, return_accs=True)

    known_mal_idx = np.asarray(split.known_eval[y[split.known_eval] == 1], dtype=np.int64)
    known_ben_idx = np.asarray(split.known_eval[y[split.known_eval] == 0], dtype=np.int64)
    km = net.embed_batch(X[known_mal_idx])
    kb = net.embed_batch(X[known_ben_idx])
    gallery = np.asarray(net.gallery_emb, dtype=np.float32)
    gallery = gallery / np.maximum(np.linalg.norm(gallery, axis=1, keepdims=True), 1e-9)
    classes_arr = np.asarray(classes)
    gal_labels = np.asarray([
        classes.index(str(f) if int(lab) == 1 else "benign")
        for lab, f in zip(net.gallery_meta["y"], net.gallery_meta["families"])
    ], dtype=np.int64)
    fp_centroids = _centroids(gallery, gal_labels, len(classes))
    gal_mean_dist = class_mean_distances_from_vectors(
        gallery, net.proxies, net.proxy_classes, len(classes))
    mu = gal_mean_dist.mean(axis=0)
    sigma = gal_mean_dist.std(axis=0) + 1e-6

    score_fns = {
        "proxy": lambda V: proxy_open_scores_from_vectors(
            V, net.proxies, net.proxy_classes, len(classes)),
        "proxy_norm": lambda V: calibrated_proxy_scores_from_vectors(
            V, net.proxies, net.proxy_classes, len(classes), mu, sigma),
        "centroid": lambda V: _centroid_cc_scores(V, fp_centroids),
        "gallery": lambda V: 1.0 - gallery_top1_similarity_from_vectors(V, gallery),
    }
    scores: dict[str, dict[str, np.ndarray]] = {}
    for name, fn in score_fns.items():
        scores[name] = {
            "known_mal": fn(km), "known_all": fn(np.vstack([km, kb])), "unknown": fn(test_vec)}

    open_set: dict[str, dict] = {}
    for name, s in scores.items():
        suffix = "knn" if name == "gallery" else "cc"
        open_set[f"{name}_{suffix}_mal"] = auroc_with_ci(
            s["known_mal"], s["unknown"], bootstrap=auroc_bootstrap, seed=eval_seed)
        open_set[f"{name}_{suffix}_all_known"] = auroc_with_ci(
            s["known_all"], s["unknown"], bootstrap=auroc_bootstrap, seed=eval_seed)

    # ---- 2) 跨时间桶同族余弦（留出家族；固定对表可跨模型配对）
    test_classes = np.asarray([str(f) for f in test_fams], dtype=object)
    pair_table = build_cross_time_pair_table(
        test_classes, buckets_all[test_idx], families_keep=None, seed=eval_seed)
    cts = cross_time_similarity(test_vec, pair_table)

    # ---- 3) 晚于全部训练样本的查询（已知家族 + benign）
    heldout = np.sort(np.concatenate([split.fit_val, split.known_eval]))
    all_vec = net.embed_batch(X)
    late = later_than_gallery_eval(
        all_vec,
        classes=class_str_all, labels=y, timestamps=timestamps,
        fit_idx=split.fit, heldout_idx=heldout,
        fpr=0.01, bootstrap=auroc_bootstrap, seed=eval_seed,
    )

    # ---- 4) 延迟（与 V6 同口径：单线程 torch）
    latency = None
    if len(test_idx) > 0:
        prev = torch.get_num_threads()
        torch.set_num_threads(1)
        emb_t, ret_t = [], []
        for row in X[test_idx[:60]]:
            t0 = time.perf_counter()
            emb = net.embed(row)
            emb_t.append((time.perf_counter() - t0) * 1000)
            t0 = time.perf_counter()
            net.retrieve(emb, k=5)
            ret_t.append((time.perf_counter() - t0) * 1000)
        torch.set_num_threads(prev)
        latency = {
            "embed_ms_median": float(statistics.median(emb_t)),
            "retrieve5_ms_median": float(statistics.median(ret_t)),
            "embed_plus_retrieve_ms_median": float(
                statistics.median([a + b for a, b in zip(emb_t, ret_t)])),
            "n": len(emb_t), "threads": 1,
        }

    r1 = np.asarray(ret["per_draw"]["retrieval@1"], dtype=np.float64)
    r5 = np.asarray(ret["per_draw"]["recall@5"], dtype=np.float64)
    try:
        meta = json.loads((model_dir / "meta.json").read_text(encoding="utf-8"))
    except Exception:
        meta = {}
    result = {
        "arm": str(meta.get("arm") or model_dir.parent.parent.name),
        "model_dir": str(model_dir),
        "train_seconds": float(meta.get("train", {}).get("train_seconds", float("nan"))),
        "meta": {
            "arm": meta.get("arm"), "seed": meta.get("seed"),
            "split_seed": meta.get("split_seed"),
            "time": meta.get("time", {}).get("bucket_mode"),
            "bucket_width": meta.get("time", {}).get("bucket_width"),
            "loss": meta.get("loss"),
            "train": meta.get("train"),
        },
        "eval_seed": int(eval_seed),
        "protocol": {
            "split": "v6-fingerprint-family-disjoint-v1",
            "split_seed": int(split.seed),
            "draws": int(draws), "episodes": int(episodes),
            "auroc_bootstrap": int(auroc_bootstrap),
            "bucket_mode": str(bucket_mode), "bucket_width": int(bucket_width),
        },
        "test": {
            "zero_shot": {
                "retrieval@1": {
                    **bootstrap_mean_ci(r1, bootstrap=auroc_bootstrap, seed=eval_seed),
                    "mean_reported": float(ret["retrieval@1"]["mean"]),
                    "std": float(ret["retrieval@1"]["std"]),
                    "n": int(len(r1)),
                },
                "recall@5": {
                    **bootstrap_mean_ci(r5, bootstrap=auroc_bootstrap, seed=eval_seed),
                    "mean_reported": float(ret["recall@5"]["mean"]),
                    "std": float(ret["recall@5"]["std"]),
                    "n": int(len(r5)),
                },
                "classes": int(ret.get("classes", 0)),
                "gallery_size": int(ret.get("gallery_size", 0)),
            },
            "few_shot": {
                "5way_5shot": {
                    **bootstrap_mean_ci(fs5["accs"], bootstrap=auroc_bootstrap, seed=eval_seed),
                    "mean_reported": float(fs5["mean"]),
                    "std": float(fs5["std"]),
                    "episodes": int(fs5["episodes"]),
                    "query_per_episode_mean": float(fs5["query_per_episode_mean"]),
                },
                "5way_1shot": {
                    **bootstrap_mean_ci(fs1["accs"], bootstrap=auroc_bootstrap, seed=eval_seed),
                    "mean_reported": float(fs1["mean"]),
                    "std": float(fs1["std"]),
                    "episodes": int(fs1["episodes"]),
                },
            },
            "open_set": open_set,
        },
        "cross_time": cts,
        "late_query": late,
        "per_draw": {"retrieval@1": r1.tolist(), "recall@5": r5.tolist()},
        "per_episode_5shot": np.asarray(fs5["accs"], dtype=np.float64).tolist(),
        "scores": {name: {k: np.asarray(v, dtype=np.float64).tolist() for k, v in s.items()}
                   for name, s in scores.items()},
        "latency": latency,
        "test_families": [str(f) for f in sorted(set(str(f) for f in test_fams))],
    }
    return _jsonable(result)


def evaluate_and_save(
    model_dir: Path | str,
    X, y, sha, families, timestamps, split,
    *,
    eval_seed: int = DEFAULT_SPLIT_SEED,
    draws: int = 100,
    episodes: int = 1000,
    auroc_bootstrap: int = 1000,
    bucket_width: int = DEFAULT_BUCKET_WIDTH,
    bucket_mode: str = "absolute",
    log_path: Path | None = None,
) -> dict:
    started = time.time()
    result = evaluate_model(
        model_dir, X, y, sha, families, timestamps, split,
        eval_seed=eval_seed, draws=draws, episodes=episodes,
        auroc_bootstrap=auroc_bootstrap, bucket_width=bucket_width, bucket_mode=bucket_mode)
    out = Path(model_dir) / "eval.json"
    out.write_text(json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
    if log_path is not None:
        _log(log_path, f"[eval] 完成 {out}（{time.time() - started:.1f}s）：ret@1="
                       f"{result['test']['zero_shot']['retrieval@1']['mean']*100:.2f}% "
                       f"rec@5={result['test']['zero_shot']['recall@5']['mean']*100:.2f}% "
                       f"5shot={result['test']['few_shot']['5way_5shot']['mean']*100:.2f}% "
                       f"auroc={result['test']['open_set']['proxy_cc_mal']['auroc']:.4f} "
                       f"cross_sim={result['cross_time']['cross_bucket_mean']:.4f}")
    return result


def mechanism_eval(
    model_dir: Path | str,
    X: np.ndarray,
    y: np.ndarray,
    families: np.ndarray,
    timestamps: np.ndarray,
    split,
    *,
    bucket_width: int = DEFAULT_BUCKET_WIDTH,
    eval_seed: int = DEFAULT_SPLIT_SEED,
) -> dict:
    """机制检查（不看测试集家族）：训练家族的**留出**恶意样本上的跨桶同族余弦。

    用 fit_val ∪ known_eval 的恶意样本（训练从不用它们），按家族分组建固定对表：
    同桶 vs 跨桶的余弦、以及按桶间隔 |Δbucket| 分层的平均余弦。若时间对比项真的
    "忽略年代"，跨桶余弦应上升、且随桶间隔的衰减应变缓。
    """
    model_dir = Path(model_dir)
    net = FingerprintEncoder.load(model_dir)
    meta = json.loads((model_dir / "meta.json").read_text(encoding="utf-8"))
    held = np.sort(np.concatenate([split.fit_val, split.known_eval]))
    rows = np.asarray([i for i in held if y[i] == 1 and np.isfinite(timestamps[i])], dtype=np.int64)
    class_str = np.asarray([str(f) for f in families[rows]], dtype=object)
    buckets_all = assign_buckets(
        timestamps, width=int(bucket_width), mode="absolute",
        classes=np.asarray([str(f) if int(lab) == 1 else "benign"
                            for lab, f in zip(y, families)], dtype=object))
    buckets = buckets_all[rows]
    valid = buckets >= 0
    rows, class_str, buckets = rows[valid], class_str[valid], buckets[valid]
    if len(rows) < 4:
        return {"available": False, "reason": "留出恶意样本太少"}
    vectors = net.embed_batch(X[rows])
    vectors = vectors / np.maximum(np.linalg.norm(vectors, axis=1, keepdims=True), 1e-9)
    pair_table = build_cross_time_pair_table(class_str, buckets, seed=eval_seed)
    cts = cross_time_similarity(vectors, pair_table)
    # 桶间隔分层：同族对的 |Δbucket| 为 0/1/2/≥3 时的平均余弦
    classes_arr = np.asarray(class_str)
    sims = vectors @ vectors.T
    by_gap: dict[str, list[float]] = {"0": [], "1": [], "2": [], "3+": []}
    for i in range(len(rows)):
        for j in range(i + 1, len(rows)):
            if classes_arr[i] != classes_arr[j]:
                continue
            gap = int(abs(int(buckets[i]) - int(buckets[j])))
            key = "0" if gap == 0 else ("1" if gap == 1 else ("2" if gap == 2 else "3+"))
            by_gap[key].append(float(sims[i, j]))
    gap_stats = {k: {"n": len(v), "mean": float(np.mean(v)) if v else float("nan")}
                 for k, v in by_gap.items()}
    return _jsonable({
        "arm": str(meta.get("arm") or model_dir.parent.parent.name),
        "model_dir": str(model_dir),
        "n_heldout_malicious": int(len(rows)),
        "n_families": int(len(set(class_str.tolist()))),
        "cross_bucket_mean": cts["cross_bucket_mean"],
        "same_bucket_mean": cts["same_bucket_mean"],
        "gap": cts["gap"],
        "inter_family_same_bucket_mean": cts["inter_family_same_bucket_mean"],
        "inter_family_cross_bucket_mean": cts["inter_family_cross_bucket_mean"],
        "n_cross_pairs": cts["n_cross_pairs"],
        "n_same_pairs": cts["n_same_pairs"],
        "by_bucket_gap": gap_stats,
        "per_family": cts["per_family"],
        "cross_pair_sims": cts["cross_pair_sims"],
        "same_pair_sims": cts["same_pair_sims"],
    })


def run_mechanism(args) -> int:
    X, y, sha, families = load_feature_cache(args.cache)
    ts, _ = load_timestamp_table(args.cache, args.timestamp_csv, strict=True)
    split = build_family_split(y, families, seed=int(args.split_seed))
    out_root = Path(args.out)
    items: list[tuple[str, Path]] = []
    if BASELINE_V6.exists():
        items.append(("reference_v6", BASELINE_V6))
    for meta_path in sorted(out_root.glob("*/seed*/meta.json")):
        variant = meta_path.parent.parent.name
        run = meta_path.parent.name
        label = f"{variant}/{run}" if not variant.startswith("_") else None
        if label is not None:
            items.append((label, meta_path.parent))
    results: dict[str, dict] = {}
    for label, model_dir in items:
        try:
            results[label] = mechanism_eval(
                model_dir, X, y, families, ts, split,
                bucket_width=int(args.bucket_width), eval_seed=int(args.split_seed))
            r = results[label]
            print(f"[mechanism] {label:34s} n={r.get('n_heldout_malicious'):3d} "
                  f"same={r.get('same_bucket_mean', float('nan')):.4f} "
                  f"cross={r.get('cross_bucket_mean', float('nan')):.4f} "
                  f"gap={r.get('gap', float('nan')):+.4f} "
                  f"bygap={{{', '.join(f'{k}:{v["mean"]:.3f}' for k, v in r.get('by_bucket_gap', {}).items() if v['n'])}}}",
                  flush=True)
        except Exception as exc:  # pragma: no cover
            print(f"[mechanism] {label} 失败: {type(exc).__name__}: {exc}", flush=True)
    path = out_root / "mechanism.json"
    path.write_text(json.dumps(results, indent=1, ensure_ascii=False), encoding="utf-8")
    _log(out_root / "report.log", f"[mechanism] -> {path}")
    return 0


# --------------------------------------------------------------------- 汇总报告
_METRICS = {
    "retrieval@1": ("test", "zero_shot", "retrieval@1"),
    "recall@5": ("test", "zero_shot", "recall@5"),
    "5way_5shot": ("test", "few_shot", "5way_5shot"),
    "5way_1shot": ("test", "few_shot", "5way_1shot"),
    "auroc_proxy_cc_mal": ("test", "open_set", "proxy_cc_mal"),
    "auroc_gallery_all_known": ("test", "open_set", "gallery_knn_all_known"),
}


def _metric_value(eval_data: dict, key: str) -> float:
    path = _METRICS[key]
    node = eval_data
    for part in path:
        node = node[part]
    if isinstance(node, dict):
        return float(node.get("mean", node.get("auroc", float("nan"))))
    return float(node)


def _arm_metric(eval_data: dict, key: str) -> dict:
    path = _METRICS[key]
    node = eval_data
    for part in path:
        node = node[part]
    return node


def build_report(
    root: Path | str = MODELS_ROOT,
    *,
    bootstrap: int = 1000,
    seed: int = 0,
) -> dict:
    root = Path(root)
    eval_paths = sorted(root.glob("*/seed*/eval.json"))
    records: dict[tuple[str, int], dict] = {}
    for path in eval_paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        arm = str(data.get("arm") or path.parent.parent.name)
        run = str(data.get("protocol", {}).get("bucket_mode", "absolute"))
        width = int(data.get("protocol", {}).get("bucket_width", DEFAULT_BUCKET_WIDTH))
        variant = arm if (run == "absolute" and width == DEFAULT_BUCKET_WIDTH) else (
            f"{arm}_{run}" if run != "absolute" else f"{arm}_w{width}")
        run_seed = int(path.parent.name.replace("seed", ""))
        records[(variant, run_seed)] = data
    report: dict = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "root": str(root),
        "bootstrap": int(bootstrap),
        "runs": {},
        "by_variant": {},
        "paired_vs_standard": {},
        "paired_vs_standard_across_seeds": {},
    }
    # ---- 点估计表
    table: list[dict] = []
    variants = sorted(set(k[0] for k in records))
    for variant in variants:
        seeds = sorted(k[1] for k in records if k[0] == variant)
        per_seed: dict[str, dict] = {}
        for s in seeds:
            data = records[(variant, s)]
            row = {"variant": variant, "seed": s}
            for key in _METRICS:
                row[key] = _metric_value(data, key)
            row["cross_bucket_sim"] = float(data["cross_time"]["cross_bucket_mean"])
            row["cross_gap"] = float(data["cross_time"]["gap"])
            pf = data["cross_time"].get("per_family", {})

            def _finite(x) -> float | None:
                if x is None:
                    return None
                try:
                    value = float(x)
                except (TypeError, ValueError):
                    return None
                return value if math.isfinite(value) else None

            cross_vals = [_finite(v.get("cross_bucket_mean")) for v in pf.values()
                          if v.get("n_cross_pairs", 0) > 0]
            cross_vals = [x for x in cross_vals if x is not None]
            same_vals = [_finite(v.get("same_bucket_mean")) for v in pf.values()
                         if v.get("n_same_pairs", 0) > 0]
            same_vals = [x for x in same_vals if x is not None]
            gap_vals = [_finite(v.get("gap")) for v in pf.values()]
            gap_vals = [x for x in gap_vals if x is not None]
            row["cross_bucket_sim_unweighted"] = float(np.mean(cross_vals)) if cross_vals else float("nan")
            row["same_bucket_sim_unweighted"] = float(np.mean(same_vals)) if same_vals else float("nan")
            row["cross_gap_unweighted"] = float(np.mean(gap_vals)) if gap_vals else float("nan")
            row["inter_family_same_bucket_sim"] = float(
                data["cross_time"]["inter_family_same_bucket_mean"])
            row["late_retrieval@1"] = float(data["late_query"].get("retrieval@1", float("nan")))
            row["late_auroc"] = float(
                data["late_query"].get("detection", {}).get("auroc", float("nan")))
            row["late_tpr@1fpr"] = float(
                data["late_query"].get("detection", {}).get("tpr_at_fpr", float("nan")))
            row["late_actual_fpr"] = float(
                data["late_query"].get("detection", {}).get("actual_fpr", float("nan")))
            row["train_seconds"] = float(data.get("train_seconds", float("nan")))
            per_seed[str(s)] = row
            table.append(row)
        report["by_variant"][variant] = per_seed
    report["runs"] = table

    # ---- 臂间配对差（同 seed，对 standard）
    def _scores(data, name, side):
        return data["scores"][name][side]

    for variant in variants:
        if variant == "standard":
            continue
        paired: dict[str, dict] = {}
        for s in sorted(k[1] for k in records if k[0] == variant):
            if ("standard", s) not in records:
                continue
            a = records[(variant, s)]
            b = records[("standard", s)]
            row = {
                "retrieval@1": paired_bootstrap_delta(
                    a["per_draw"]["retrieval@1"], b["per_draw"]["retrieval@1"],
                    bootstrap=bootstrap, seed=seed),
                "recall@5": paired_bootstrap_delta(
                    a["per_draw"]["recall@5"], b["per_draw"]["recall@5"],
                    bootstrap=bootstrap, seed=seed),
                "5way_5shot": paired_bootstrap_delta(
                    a["per_episode_5shot"], b["per_episode_5shot"],
                    bootstrap=bootstrap, seed=seed),
                "auroc_proxy_cc_mal": paired_auroc_delta(
                    _scores(a, "proxy", "known_mal"), _scores(a, "proxy", "unknown"),
                    _scores(b, "proxy", "known_mal"), _scores(b, "proxy", "unknown"),
                    bootstrap=bootstrap, seed=seed),
                "cross_bucket_sim": paired_bootstrap_delta(
                    a["cross_time"]["cross_pair_sims"], b["cross_time"]["cross_pair_sims"],
                    bootstrap=bootstrap, seed=seed),
                "late_retrieval@1": _paired_late_retrieval(a, b, bootstrap=bootstrap, seed=seed),
                "late_auroc": _paired_late_auroc(a, b, bootstrap=bootstrap, seed=seed),
            }
            paired[str(s)] = row
        report["paired_vs_standard"][variant] = paired
        # 跨 seed 汇总：均值 + 范围
        across: dict[str, dict] = {}
        for metric in ("retrieval@1", "recall@5", "5way_5shot", "auroc_proxy_cc_mal",
                       "cross_bucket_sim", "late_retrieval@1", "late_auroc"):
            deltas = [paired[s][metric]["mean_delta"] for s in paired]
            cis = [(paired[s][metric]["ci_low"], paired[s][metric]["ci_high"]) for s in paired]
            across[metric] = {
                "mean_delta_over_seeds": float(np.mean(deltas)),
                "min_delta": float(np.min(deltas)),
                "max_delta": float(np.max(deltas)),
                "per_seed": deltas,
                "per_seed_ci": cis,
                "n_seeds": len(deltas),
            }
        report["paired_vs_standard_across_seeds"][variant] = across

    # ---- 跨 seed 噪声（每个 variant 每个指标）
    noise: dict[str, dict] = {}
    for variant in variants:
        rows = [r for r in table if r["variant"] == variant]
        if len(rows) < 2:
            continue
        entry: dict[str, float] = {}
        for key in list(_METRICS) + ["cross_bucket_sim", "late_retrieval@1", "late_auroc"]:
            vals = [r[key] for r in rows]
            entry[key] = {
                "mean": float(np.mean(vals)), "std": float(np.std(vals)),
                "min": float(np.min(vals)), "max": float(np.max(vals)),
            }
        noise[variant] = entry
    report["seed_noise"] = noise

    # ---- 机制检查（训练家族留出样本，配对 bootstrap）
    mech_path = root / "mechanism.json"
    if mech_path.exists():
        mech = json.loads(mech_path.read_text(encoding="utf-8"))
        mech_paired: dict[str, dict] = {}
        for label, entry in mech.items():
            if not entry.get("available", True):
                continue
            parts = label.split("/")
            if len(parts) != 2:
                continue
            variant, run = parts
            std_label = f"standard/{run}"
            if variant == "standard" or std_label not in mech:
                continue
            base = mech[std_label]
            mech_paired.setdefault(variant, {})[run] = {
                "cross_bucket_mean": paired_bootstrap_delta(
                    entry["cross_pair_sims"], base["cross_pair_sims"],
                    bootstrap=bootstrap, seed=seed),
                "same_bucket_mean": paired_bootstrap_delta(
                    entry["same_pair_sims"], base["same_pair_sims"],
                    bootstrap=bootstrap, seed=seed),
                "gap": {
                    "mean_delta": float(entry["gap"] - base["gap"]),
                },
                "n_heldout_malicious": entry.get("n_heldout_malicious"),
                "by_bucket_gap": entry.get("by_bucket_gap"),
            }
        report["mechanism"] = {
            "note": "训练家族 fit_val∪known_eval 的留出恶意样本；pair 级配对 bootstrap；"
                    "正 gap = 同桶比跨桶更像（越小说明越不依赖年代）",
            "models": mech,
            "paired_vs_standard": mech_paired,
        }
    # ---- 补充：时间切分重训
    retrain_paths = sorted(root.glob("temporal_retrain/*/seed*/eval_retrain.json"))
    if retrain_paths:
        retrain: dict[str, dict] = {}
        for path in retrain_paths:
            data = json.loads(path.read_text(encoding="utf-8"))
            arm = str(data.get("arm") or path.parent.parent.name)
            retrain[f"{arm}/{path.parent.name}"] = data
        retrain_paired = None
        std_keys = [k for k in retrain if k.startswith("standard/")]
        arm_keys = [k for k in retrain if k.startswith("temporal_weighted/")
                    and "benign" not in k]
        if std_keys and arm_keys:
            a = retrain[arm_keys[0]]
            b = retrain[std_keys[0]]
            hit_a = {int(q["idx"]): float(q["hit"]) for q in a.get("late_retrieval_per_query", [])}
            hit_b = {int(q["idx"]): float(q["hit"]) for q in b.get("late_retrieval_per_query", [])}
            common = sorted(set(hit_a) & set(hit_b))
            retrain_paired = {
                "late_retrieval@1": paired_bootstrap_delta(
                    [hit_a[i] for i in common], [hit_b[i] for i in common],
                    bootstrap=bootstrap, seed=seed),
            }
            # 检测侧：晚到恶意 vs 留出良性的逐条分数（若 eval 存了 per_query）
            da = {int(q["idx"]): q for q in a.get("detection", {}).get("per_query", [])}
            db = {int(q["idx"]): q for q in b.get("detection", {}).get("per_query", [])}
            common_d = sorted(set(da) & set(db))
            if common_d:
                ka = [float(da[i]["score"]) for i in common_d if int(da[i]["is_malicious"]) == 0]
                ua = [float(da[i]["score"]) for i in common_d if int(da[i]["is_malicious"]) == 1]
                kb = [float(db[i]["score"]) for i in common_d if int(db[i]["is_malicious"]) == 0]
                ub = [float(db[i]["score"]) for i in common_d if int(db[i]["is_malicious"]) == 1]
                retrain_paired["detection_auroc"] = paired_auroc_delta(
                    ka, ua, kb, ub, bootstrap=bootstrap, seed=seed)
        report["temporal_retrain"] = {
            "protocol": "已知家族按编译时间 70/10/20；测试为该家族最晚 20%（晚于本族全部训练样本）；良性随机 80/10/10",
            "runs": retrain,
            "paired": retrain_paired,
        }

    ref = root / "reference_v6_eval.json"
    if ref.exists():
        report["reference_v6"] = json.loads(ref.read_text(encoding="utf-8"))
    return _jsonable(report)


def _paired_late_retrieval(a: dict, b: dict, *, bootstrap: int, seed: int) -> dict:
    qa = {int(q["idx"]): q for q in a["late_query"].get("per_query", [])}
    qb = {int(q["idx"]): q for q in b["late_query"].get("per_query", [])}
    common = sorted(set(qa) & set(qb))
    x = [float(qa[i]["hit"]) for i in common]
    y = [float(qb[i]["hit"]) for i in common]
    return paired_bootstrap_delta(x, y, bootstrap=bootstrap, seed=seed)


def _paired_late_auroc(a: dict, b: dict, *, bootstrap: int, seed: int) -> dict:
    qa = a["late_query"].get("per_query", [])
    qb = b["late_query"].get("per_query", [])
    mb = {int(q["idx"]): q for q in qb}
    pairs = [(q, mb[int(q["idx"])]) for q in qa if int(q["idx"]) in mb]
    known_a = [float(q["score"]) for q, _ in pairs if int(q["is_malicious"]) == 0]
    unknown_a = [float(q["score"]) for q, _ in pairs if int(q["is_malicious"]) == 1]
    known_b = [float(r["score"]) for _, r in pairs if int(r["is_malicious"]) == 0]
    unknown_b = [float(r["score"]) for _, r in pairs if int(r["is_malicious"]) == 1]
    return paired_auroc_delta(
        known_a, unknown_a, known_b, unknown_b, bootstrap=bootstrap, seed=seed)


def _print_summary(report: dict) -> None:
    print("\n=== V8 时间对比：点估计（家族隔离测试） ===")
    print(f"{'variant':26s} {'seed':>8s} {'ret@1':>8s} {'rec@5':>8s} {'5shot':>8s} "
          f"{'AUROC':>7s} {'xsim':>7s} {'gap':>7s} {'late@1':>8s} {'lateAUC':>8s} {'lateTPR':>8s}")
    for row in report["runs"]:
        print(f"{row['variant']:26s} {row['seed']:8d} "
              f"{row['retrieval@1']*100:7.2f}% {row['recall@5']*100:7.2f}% "
              f"{row['5way_5shot']*100:7.2f}% {row['auroc_proxy_cc_mal']:7.4f} "
              f"{row['cross_bucket_sim']:7.4f} {row['cross_gap']:7.4f} "
              f"{row['late_retrieval@1']*100:7.2f}% {row['late_auroc']:8.4f} "
              f"{row['late_tpr@1fpr']*100:7.2f}%")
    print("\n=== 配对差（同 seed，variant − standard，95%CI bootstrap） ===")
    for variant, paired in report["paired_vs_standard"].items():
        print(f"-- {variant}")
        for s, row in paired.items():
            for metric in ("retrieval@1", "recall@5", "5way_5shot", "auroc_proxy_cc_mal",
                           "cross_bucket_sim", "late_retrieval@1", "late_auroc"):
                d = row[metric]
                print(f"   seed{s} {metric:16s} Δ={d['mean_delta']:+.4f} "
                      f"[{d['ci_low']:+.4f}, {d['ci_high']:+.4f}] "
                      f"n={d.get('n', d.get('bootstrap', '-'))}")
    if "seed_noise" in report:
        print("\n=== seed 噪声（每臂 2 个 seed 的均值/标准差） ===")
        for variant, entry in report["seed_noise"].items():
            print(f"-- {variant}: " + "  ".join(
                f"{k}={v['mean']:.4f}±{v['std']:.4f}"
                for k, v in entry.items() if k in ("retrieval@1", "5way_5shot",
                                                   "auroc_proxy_cc_mal", "cross_bucket_sim")))


# --------------------------------------------------------------------- 补充：时间切分重训（非家族隔离）
def build_temporal_retrain_split(
    y: np.ndarray,
    families: np.ndarray,
    timestamps: np.ndarray,
    *,
    seed: int = DEFAULT_SPLIT_SEED,
    late_frac: float = 0.2,
    val_frac: float = 0.1,
) -> FamilySplit:
    """时间切分重训（补充实验）：已知家族按编译时间排序，最早的 70% 训练 / 10% 早停 /
    最晚 20% 测试——**测试样本晚于该家族的全部训练样本**。

    - 良性沿用主协议的随机 80/10/10（良性 42% 时间戳无效，且没有"家族"时间语义）；
    - 时间无效的恶意样本不参与本实验（占恶意 9%），避免"测试晚于训练"被未知年代样本破坏。
    """
    main = build_family_split(y, families, seed=seed)
    ts = np.asarray(timestamps, dtype=np.float64)
    ts_valid = np.isfinite(ts) & (ts > 0) & (ts >= TS_MIN) & (ts < TS_MAX)
    fit: list[int] = []
    fit_val: list[int] = []
    test: list[int] = []
    per_family: dict[str, dict[str, int]] = {}
    for fam in main.known_families:
        rows = np.where((y == 1) & (families == fam) & ts_valid)[0]
        rows = rows[np.argsort(ts[rows], kind="stable")]
        n = len(rows)
        if n >= 3:
            n_test = max(1, int(round(n * late_frac)))
            n_val = max(1, int(round(n * val_frac)))
            if n - n_test - n_val < 1:
                n_test, n_val = 1, 1
            fit.extend(rows[: n - n_test - n_val].tolist())
            fit_val.extend(rows[n - n_test - n_val : n - n_test].tolist())
            test.extend(rows[n - n_test :].tolist())
            per_family[str(fam)] = {"n": int(n), "fit": int(n - n_test - n_val),
                                    "fit_val": int(n_val), "test": int(n_test)}
        else:
            fit.extend(rows.tolist())
            per_family[str(fam)] = {"n": int(n), "fit": int(n), "fit_val": 0, "test": 0}
    b_fit = np.asarray([i for i in main.fit if y[i] == 0], dtype=np.int64)
    b_val = np.asarray([i for i in main.fit_val if y[i] == 0], dtype=np.int64)
    b_eval = np.asarray([i for i in main.known_eval if y[i] == 0], dtype=np.int64)
    fit = np.sort(np.asarray(fit + b_fit.tolist(), dtype=np.int64))
    fit_val = np.sort(np.asarray(fit_val + b_val.tolist(), dtype=np.int64))
    test = np.sort(np.asarray(test, dtype=np.int64))
    known_eval = np.sort(b_eval)
    test_families = sorted(set(str(f) for f in families[test]))
    meta = {
        "split_protocol": "v8-temporal-retrain-early70-val10-late20-v1",
        "known_families": list(main.known_families),
        "test_family_counts": {f: int(np.sum(families[test] == f)) for f in test_families},
        "benign_split": "main random 80/10/10（良性不按时间切）",
        "per_family": per_family,
        "n_test_malicious": int(len(test)),
        "n_known_eval_benign": int(len(known_eval)),
        "invalid_ts_malicious_excluded": int(np.sum((y == 1) & (~ts_valid))),
    }
    return FamilySplit(
        fit=fit, fit_val=fit_val, known_eval=known_eval,
        select_novel=np.asarray([], dtype=np.int64), test=test,
        known_families=list(main.known_families), select_families=[],
        test_families=test_families, seed=int(seed), meta=meta,
    )


def evaluate_temporal_retrain(
    model_dir: Path | str,
    X: np.ndarray,
    y: np.ndarray,
    families: np.ndarray,
    timestamps: np.ndarray,
    split: FamilySplit,
    *,
    eval_seed: int = DEFAULT_SPLIT_SEED,
    bucket_width: int = DEFAULT_BUCKET_WIDTH,
    auroc_bootstrap: int = 1000,
) -> dict:
    """时间切分重训模型的评价：晚到恶意检索@1 + 晚到恶意 vs 留出良性检出。"""
    model_dir = Path(model_dir)
    net = FingerprintEncoder.load(model_dir)
    meta = json.loads((model_dir / "meta.json").read_text(encoding="utf-8"))
    gallery = np.asarray(net.gallery_emb, dtype=np.float32)
    gallery = gallery / np.maximum(np.linalg.norm(gallery, axis=1, keepdims=True), 1e-9)
    gal_y = np.asarray(net.gallery_meta["y"], dtype=np.int8)
    gal_fams = np.asarray([str(f) for f in net.gallery_meta["families"]], dtype=object)
    test_idx = np.asarray(split.test, dtype=np.int64)
    test_vec = net.embed_batch(X[test_idx])
    test_fams = families[test_idx]

    # 1) 晚到检索：query 是该家族最晚 20% 样本，gallery 是全部训练（更早）样本
    sims = test_vec @ gallery.T
    top1 = sims.argmax(axis=1)
    hit = (gal_fams[top1] == test_fams).astype(np.float64)
    per_query = [
        {"idx": int(i), "family": str(families[i]),
         "timestamp": float(timestamps[i]) if np.isfinite(timestamps[i]) else None,
         "rank1_family": str(gal_fams[int(top1[k])]), "hit": float(hit[k])}
        for k, i in enumerate(test_idx)
    ]
    per_family: dict[str, float] = {}
    for fam in sorted(set(str(f) for f in test_fams)):
        rows = np.asarray([k for k, i in enumerate(test_idx) if str(families[i]) == fam])
        if len(rows):
            per_family[fam] = float(hit[rows].mean())

    # 2) 跨桶同族余弦（晚到测试集内部）
    class_str = np.asarray([str(f) for f in test_fams], dtype=object)
    buckets_all = assign_buckets(
        timestamps, width=int(bucket_width), mode="absolute",
        classes=np.asarray([str(f) if int(lab) == 1 else "benign"
                            for lab, f in zip(y, families)], dtype=object))
    pair_table = build_cross_time_pair_table(class_str, buckets_all[test_idx], seed=eval_seed)
    cts = cross_time_similarity(test_vec, pair_table)

    # 3) 检出：score = max cos(恶意 gallery) − max cos(良性 gallery)
    gal_mal = gallery[gal_y == 1]
    gal_ben = gallery[gal_y == 0]

    def _score(V: np.ndarray) -> np.ndarray:
        return (V @ gal_mal.T).max(axis=1) - (V @ gal_ben.T).max(axis=1)

    calib_idx = np.asarray([i for i in split.fit_val if y[i] == 0], dtype=np.int64)
    neg_idx = np.asarray([i for i in split.known_eval if y[i] == 0], dtype=np.int64)
    if len(calib_idx) and len(neg_idx):
        calib_score = _score(net.embed_batch(X[calib_idx]))
        threshold = float(np.quantile(calib_score, 0.99))
        pos_score = _score(test_vec)
        neg_score = _score(net.embed_batch(X[neg_idx]))
        detection = {
            "auroc": auroc_with_ci(neg_score, pos_score, bootstrap=auroc_bootstrap, seed=eval_seed),
            "tpr_at_fpr": float((pos_score >= threshold).mean()),
            "actual_fpr": float((neg_score >= threshold).mean()),
            "target_fpr": 0.01,
            "threshold": threshold,
            "calibration_benign_n": int(len(calib_idx)),
            "negative_benign_n": int(len(neg_idx)),
            "per_query": [
                {"idx": int(test_idx[k]), "family": str(families[test_idx[k]]),
                 "score": float(pos_score[k]), "is_malicious": 1}
                for k in range(len(test_idx))
            ] + [
                {"idx": int(neg_idx[k]), "family": "benign",
                 "score": float(neg_score[k]), "is_malicious": 0}
                for k in range(len(neg_idx))
            ],
        }
    else:
        detection = {"available": False}
    return _jsonable({
        "arm": str(meta.get("arm") or model_dir.parent.parent.name),
        "split_protocol": str(split.meta.get("split_protocol")),
        "eval_seed": int(eval_seed),
        "model_dir": str(model_dir),
        "train_seconds": float(meta.get("train", {}).get("train_seconds", float("nan"))),
        "meta": {"arm": meta.get("arm"), "seed": meta.get("seed"), "loss": meta.get("loss")},
        "late_retrieval@1": {
            **bootstrap_mean_ci(hit, bootstrap=auroc_bootstrap, seed=eval_seed),
            "n_queries": int(len(hit)),
        },
        "late_retrieval_per_family": per_family,
        "late_retrieval_per_query": per_query,
        "cross_time": cts,
        "detection": detection,
    })


def run_temporal_retrain(args, arms: list[str]) -> int:
    X, y, sha, families = load_feature_cache(args.cache)
    ts, _ = load_timestamp_table(args.cache, args.timestamp_csv, strict=True)
    split = build_temporal_retrain_split(y, families, ts, seed=int(args.split_seed))
    print(f"[retrain] 时间切分：fit={len(split.fit)} fit_val={len(split.fit_val)} "
          f"late_malicious_test={len(split.test)} benign_known_eval={len(split.known_eval)} "
          f"families_with_test={len(split.test_families)}", flush=True)
    root = Path(args.out) / "temporal_retrain"
    for arm in arms:
        for seed in args.seeds:
            run_dir = root / arm / f"seed{int(seed)}"
            run_dir.mkdir(parents=True, exist_ok=True)
            print(f"\n{'='*20} [retrain] {arm} seed={seed} {'='*20}", flush=True)
            meta = train_one(
                arm=arm, seed=int(seed), split_seed=int(args.split_seed),
                bucket_width=int(args.bucket_width), bucket_mode="absolute",
                beta=float(args.beta), tau=float(args.tau), lambda_cross=float(args.lambda_cross),
                dim=args.dim, proxies_per_class=args.proxies, epochs=args.epochs,
                hidden=args.hidden, alpha=args.alpha, delta=args.delta, lr=args.lr,
                weight_decay=args.weight_decay, batch_size=args.batch_size,
                threads=args.threads, warmup_epochs=args.warmup_epochs, patience=args.patience,
                proxy_init=args.proxy_init, cache=args.cache, timestamp_csv=args.timestamp_csv,
                out_root=root, quick=args.quick,
                split_override=split, split_tag="temporal-retrain-early70-late20")
            run_dir = Path(meta["_out"])
            result = evaluate_temporal_retrain(
                run_dir, X, y, families, ts, split,
                eval_seed=int(args.split_seed), bucket_width=int(args.bucket_width),
                auroc_bootstrap=min(int(args.auroc_bootstrap), 1000))
            (run_dir / "eval_retrain.json").write_text(
                json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
            _log(run_dir / "train.log",
                 f"[eval-retrain] 晚到检索@1={result['late_retrieval@1']['mean']*100:.2f}% "
                 f"检出 AUROC={result['detection'].get('auroc', {}).get('auroc', float('nan')):.4f} "
                 f"TPR@1%FPR={result['detection'].get('tpr_at_fpr', float('nan'))*100:.2f}%")
    return 0


# --------------------------------------------------------------------- CLI
def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="DreamAV V8 时间感知对比学习训练/评估/汇总")
    ap.add_argument("--arm", choices=ARMS, default="standard")
    ap.add_argument("--all", action="store_true", help="跑四臂 × 全部 --seeds")
    ap.add_argument("--seeds", type=int, nargs="+", default=list(DEFAULT_SEEDS))
    ap.add_argument("--split-seed", type=int, default=DEFAULT_SPLIT_SEED)
    ap.add_argument("--bucket-width", type=int, default=DEFAULT_BUCKET_WIDTH,
                    help="时间桶宽（年）：1/3/5")
    ap.add_argument("--bucket-mode", choices=("absolute", "tertile"), default="absolute")
    ap.add_argument("--beta", type=float, default=DEFAULT_BETA, help="时间对比项总权重 β")
    ap.add_argument("--tau", type=float, default=DEFAULT_TAU, help="SupCon 温度 τ")
    ap.add_argument("--lambda-cross", type=float, default=DEFAULT_LAMBDA_CROSS,
                    help="跨桶正对权重 λ（temporal_weighted）")
    ap.add_argument("--dim", type=int, default=128)
    ap.add_argument("--proxies", type=int, default=4)
    ap.add_argument("--epochs", type=int, default=60)
    ap.add_argument("--hidden", type=int, default=256)
    ap.add_argument("--alpha", type=float, default=16.0)
    ap.add_argument("--delta", type=float, default=0.05)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--weight-decay", type=float, default=1e-4)
    ap.add_argument("--batch-size", type=int, default=256)
    ap.add_argument("--threads", type=int, default=6, help="torch CPU 线程数（任务书要求 ≤6）")
    ap.add_argument("--warmup-epochs", type=int, default=5)
    ap.add_argument("--patience", type=int, default=12)
    ap.add_argument("--proxy-init", choices=("kmeans", "dbscan"), default="kmeans")
    ap.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    ap.add_argument("--timestamp-csv", type=Path, default=DEFAULT_TIMESTAMP_CSV)
    ap.add_argument("--out", type=Path, default=MODELS_ROOT)
    ap.add_argument("--quick", action="store_true", help="冒烟：3 epochs/hidden=64/小评估")
    ap.add_argument("--draws", type=int, default=100)
    ap.add_argument("--episodes", type=int, default=1000)
    ap.add_argument("--auroc-bootstrap", type=int, default=1000)
    ap.add_argument("--skip-existing", action="store_true", help="已有 eval.json 则跳过")
    ap.add_argument("--skip-eval", action="store_true", help="只训练不评估")
    ap.add_argument("--report", action="store_true", help="汇总 data/models/fingerprint_temporal 下所有运行")
    ap.add_argument("--reference", action="store_true", help="用同一评估代码评估现有 V6 模型（只读）")
    ap.add_argument("--temporal-retrain", action="store_true",
                    help="补充实验：按类时间 70/10/20 重训，测试晚于该族全部训练样本")
    ap.add_argument("--mechanism", action="store_true",
                    help="机制检查：训练家族留出恶意样本上的跨桶同族余弦（不看测试集家族）")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    out_root = Path(args.out)
    if args.quick:
        out_root = out_root / "_smoke"
        args.hidden = min(int(args.hidden), 64)
        args.epochs = min(int(args.epochs), 3)
        args.draws = min(int(args.draws), 20)
        args.episodes = min(int(args.episodes), 100)
        args.auroc_bootstrap = min(int(args.auroc_bootstrap), 200)
    out_root.mkdir(parents=True, exist_ok=True)

    if args.reference:
        X, y, sha, families = load_feature_cache(args.cache)
        if not Path(args.timestamp_csv).exists():
            ensure_timestamp_table(cache=args.cache, csv_path=args.timestamp_csv, workers=6)
        ts, _ = load_timestamp_table(args.cache, args.timestamp_csv, strict=True)
        split = build_family_split(y, families, seed=int(args.split_seed))
        _log(out_root / "report.log", f"[reference] 评估现有 V6 模型 {BASELINE_V6}（只读）")
        result = evaluate_model(
            BASELINE_V6, X, y, sha, families, ts, split,
            eval_seed=int(args.split_seed), draws=args.draws, episodes=args.episodes,
            auroc_bootstrap=args.auroc_bootstrap,
            bucket_width=int(args.bucket_width), bucket_mode=str(args.bucket_mode))
        path = out_root / "reference_v6_eval.json"
        path.write_text(json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
        _log(out_root / "report.log", f"[reference] -> {path}")
        return 0

    if args.mechanism:
        return run_mechanism(args)

    if args.temporal_retrain:
        arms = ["standard", "temporal_weighted"] if args.all else [args.arm]
        return run_temporal_retrain(args, arms)

    if args.report:
        report = build_report(out_root, bootstrap=args.auroc_bootstrap)
        path = out_root / "temporal_report.json"
        path.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
        _print_summary(report)
        _log(out_root / "report.log", f"[report] -> {path}")
        return 0

    runs: list[tuple[str, int]] = []
    if args.all:
        for arm in ("standard", "supcon", "temporal_cross", "temporal_weighted"):
            for seed in args.seeds:
                runs.append((arm, int(seed)))
    else:
        for seed in args.seeds:
            runs.append((args.arm, int(seed)))

    X, y, sha, families = load_feature_cache(args.cache)
    if not Path(args.timestamp_csv).exists():
        _log(out_root / "report.log", "[timestamp] 时间表不存在，先真实提取")
        ensure_timestamp_table(cache=args.cache, csv_path=args.timestamp_csv, workers=6)
    ts, _ = load_timestamp_table(args.cache, args.timestamp_csv, strict=True)
    split = build_family_split(y, families, seed=int(args.split_seed))
    class_str_all = np.asarray(
        [str(f) if int(lab) == 1 else "benign" for lab, f in zip(y, families)], dtype=object)
    buckets_all = assign_buckets(
        ts, width=int(args.bucket_width), mode=str(args.bucket_mode), classes=class_str_all)
    if str(args.bucket_mode) == "absolute":
        bucket_desc = f"绝对 {int(args.bucket_width)} 年桶（锚点 1990）"
    else:
        bucket_desc = "族内时间三分位"
    print(f"[config] arm={args.arm if not args.all else 'ALL'} seeds={runs} "
          f"threads={args.threads} bucket={bucket_desc} beta={args.beta} tau={args.tau} "
          f"lambda_cross={args.lambda_cross}", flush=True)

    for arm, seed in runs:
        run_dir = out_root / _run_dirname(arm, args.bucket_width, args.bucket_mode) / f"seed{seed}"
        if args.skip_existing and (run_dir / "eval.json").exists():
            print(f"[skip] {run_dir} 已有 eval.json", flush=True)
            continue
        print(f"\n{'='*20} {arm} seed={seed} {'='*20}", flush=True)
        meta = train_one(
            arm=arm, seed=int(seed), split_seed=int(args.split_seed),
            bucket_width=int(args.bucket_width), bucket_mode=str(args.bucket_mode),
            beta=float(args.beta), tau=float(args.tau), lambda_cross=float(args.lambda_cross),
            dim=args.dim, proxies_per_class=args.proxies, epochs=args.epochs,
            hidden=args.hidden, alpha=args.alpha, delta=args.delta, lr=args.lr,
            weight_decay=args.weight_decay, batch_size=args.batch_size,
            threads=args.threads, warmup_epochs=args.warmup_epochs, patience=args.patience,
            proxy_init=args.proxy_init, cache=args.cache, timestamp_csv=args.timestamp_csv,
            out_root=out_root, quick=args.quick)
        run_dir = Path(meta.get("_out", out_root / _run_dirname(arm, args.bucket_width, args.bucket_mode)
                               / f"seed{seed}"))
        if not args.skip_eval:
            draws = 20 if args.quick else int(args.draws)
            episodes = 100 if args.quick else int(args.episodes)
            boot = 200 if args.quick else int(args.auroc_bootstrap)
            evaluate_and_save(
                run_dir, X, y, sha, families, ts, split,
                eval_seed=int(args.split_seed), draws=draws, episodes=episodes,
                auroc_bootstrap=boot, bucket_width=int(args.bucket_width),
                bucket_mode=str(args.bucket_mode),
                log_path=run_dir / "train.log")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

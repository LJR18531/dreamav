"""训练 DreamAV V6 神经指纹（Multi-Proxy Anchor 度量学习，CPU）。

用法
----
    .venv\\Scripts\\python.exe tools\\train_fingerprint.py
    .venv\\Scripts\\python.exe tools\\train_fingerprint.py --dim 128 --proxies 4 --epochs 60 --seed 20261114
    # 容量曲线/敏感性：把不同配置写到 sweep 子目录（由 tools/eval_fingerprint.py 汇总）
    .venv\\Scripts\\python.exe tools\\train_fingerprint.py --dim 64 --proxies 8 --out data/models/fingerprint/sweep/dim64_k8

训练协议（与 eval 脚本完全一致，全部来自 ``dreamav.scan.fingerprint.build_family_split``）
------------------------------------------------------------------------------------
- 只用 balanced 缓存 8,433 条；**训练集 6,473 条（恶意 1,226 / 良性 5,247，30 个类）**；
- 测试家族（67 个、159 条恶意）在训练/验证/选型里完全不出现；
- 选型家族（dataset9 / Tab，193 条）只用于选超参，不参与训练；
- 早停只用 fit_val（训练家族的样本级 10% 留出），**从不看测试集**；
- 最终候选配置由 ``tools/eval_fingerprint.py`` 在选型家族上做（novel-family metrics），
  本脚本不计算任何测试集指标，从机制上避免"用测试集调参"。

工程约束
--------
- CPU 训练，``torch.set_num_threads`` 默认 8（可 --threads 调）；不用 DataLoader，
  没有 Windows 多进程问题；脚本最前面先把 OMP/MKL 线程数钉住以防嵌套并行。
- 参数量 0.3M~2M：默认 1653→256→128 ≈ 0.46M；hidden/dim 可调。
- epochs ≤ 60，单次训练目标 ≤ 15 分钟；日志写 ``<out>/train.log``
  （根模型即 ``data/models/fingerprint/train.log``）。
"""

from __future__ import annotations

import os

# Windows / CPU 训练：必须在 import numpy/torch 之前钉住线程数，避免嵌套并行把机器打满
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

import argparse
import json
import math
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

for _stream in (sys.stdout, sys.stderr):
    try:  # Windows 控制台默认 GBK，日志/表格统一用 UTF-8
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import numpy as np  # noqa: E402
import torch  # noqa: E402

from dreamav.scan.fingerprint import (  # noqa: E402
    DEFAULT_CACHE,
    DEFAULT_MODEL_DIR,
    FEATURE_SET_NAME,
    FamilySplit,
    FingerprintEncoder,
    MultiProxyAnchorLoss,
    build_family_split,
    init_proxies,
    load_feature_cache,
    novel_selection_metrics,
)


# --------------------------------------------------------------------- 工具
def _log(path: Path, msg: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def _class_setup(y: np.ndarray, families: np.ndarray, idx: np.ndarray):
    """把样本标签变成「恶意=家族名 / 良性=benign」的类索引。"""
    labels_raw = np.where(y[idx] == 1, families[idx], "benign")
    classes = sorted(set(str(s) for s in labels_raw))
    cls_to_i = {c: i for i, c in enumerate(classes)}
    labels = np.asarray([cls_to_i[str(s)] for s in labels_raw], dtype=np.int64)
    class_indices = [np.where(labels == i)[0] for i in range(len(classes))]
    return classes, labels, class_indices


def _sample_pk(
    class_indices: list[np.ndarray],
    p_classes: int,
    k_samples: int,
    rng: np.random.Generator,
) -> np.ndarray:
    """每个 batch 抽 p 个类、每类 k 个样本（小类有放回），避免良性 80% 淹没损失。"""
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


def _val_loss(
    net: FingerprintEncoder,
    proxies: torch.Tensor,
    proxy_classes: torch.Tensor,
    criterion: MultiProxyAnchorLoss,
    X_val: np.ndarray,
    class_indices: list[np.ndarray],
    class_map: np.ndarray,
    *,
    batches: int,
    batch_size: int,
    seed: int,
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


def _build_class_index_map(class_indices: list[np.ndarray], n_rows: int) -> np.ndarray:
    """预先算好每行所属类，避免逐 batch 反查（fit 6.4k 行时 O(n²) 会很慢）。"""
    m = np.full(n_rows, -1, dtype=np.int64)
    for ci, rows in enumerate(class_indices):
        m[rows] = ci
    return m


def _selection_metrics(
    net: FingerprintEncoder,
    X: np.ndarray,
    y: np.ndarray,
    families: np.ndarray,
    split: FamilySplit,
    seed: int,
    proxies: torch.Tensor | None = None,
    proxy_classes: torch.Tensor | None = None,
) -> dict[str, float]:
    """novel-family 选型指标（与 eval 脚本共用同一实现，口径不会漂移）。"""
    return novel_selection_metrics(
        net, X, y, families, split, seed,
        proxies=None if proxies is None else proxies.detach().numpy(),
        proxy_classes=None if proxy_classes is None else proxy_classes.detach().numpy(),
    )


def _val_generalization(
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
    """已知家族验证集上的泛化指标（早停用）：8 类检索@1 + 5-way 5-shot。

    support 从 fit 抽、query 从 fit_val 抽，衡量"训练样本→留出样本"的度量泛化，
    不会被代理 loss 的 known-class 过拟合带偏（实测 val loss 会一直升）。
    """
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
    # 1) 每类 1 query 的检索@1（重复 draws 次）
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
    # 2) 5-way 5-shot：support 从 fit 抽、query 从 fit_val 抽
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


# --------------------------------------------------------------------- 主流程
def train_one(
    *,
    dim: int = 128,
    proxies_per_class: int = 4,
    epochs: int = 60,
    seed: int = 20261114,
    hidden: int = 256,
    residual: bool = False,
    alpha: float = 32.0,
    delta: float = 0.1,
    lr: float = 1e-3,
    weight_decay: float = 1e-4,
    batch_size: int = 256,
    threads: int = 8,
    warmup_epochs: int = 5,
    patience: int = 12,
    proxy_init: str = "kmeans",
    cache: Path | str = DEFAULT_CACHE,
    out_dir: Path | str = DEFAULT_MODEL_DIR,
    quick: bool = False,
    verbose: bool = True,
) -> dict:
    torch.set_num_threads(max(1, int(threads)))
    torch.manual_seed(seed)
    np.random.seed(seed)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    log_path = out / "train.log"
    if log_path.exists() and not quick:
        log_path.unlink()  # 每次正式训练重写，避免日志混代
    _log(log_path, f"=== 神经指纹训练 start dim={dim} K={proxies_per_class} epochs={epochs} "
                   f"seed={seed} hidden={hidden} alpha={alpha} delta={delta} proxy_init={proxy_init} ===")
    if quick:
        epochs = max(3, min(epochs, 3))
        warmup_epochs = 1
    started = time.time()

    # ---------------------------------------------------------- 数据
    X, y, sha, families = load_feature_cache(cache)
    split = build_family_split(y, families, seed=seed)
    fit_data = split.fit
    X_fit, y_fit = X[fit_data], y[fit_data]
    classes, labels, class_indices = _class_setup(y, families, fit_data)
    class_map = _build_class_index_map(class_indices, len(fit_data))
    _log(log_path, f"[split] fit={len(fit_data)} (mal={int(y_fit.sum())}, ben={int((y_fit == 0).sum())}) "
                   f"fit_val={len(split.fit_val)} known_eval={len(split.known_eval)} "
                   f"select={len(split.select_novel)} test={len(split.test)} classes={len(classes)}")
    _log(log_path, f"[split] test_families={len(split.test_families)} "
                   f"(with>=6: {sum(1 for f in split.test_families if int((families == f).sum()) >= 6)}) "
                   f"select={split.select_families}")

    mean = X_fit.mean(axis=0)
    std = X_fit.std(axis=0) + 1e-6
    net = FingerprintEncoder(int(X.shape[1]), hidden=hidden, dim=dim, residual=residual,
                             input_mean=mean, input_std=std)
    _log(log_path, f"[model] 参数量 {net.param_count:,}（上限 2M），输入标准化来自 fit")

    X_fit_val = X[split.fit_val]
    _, val_labels, val_class_indices = _class_setup(y, families, split.fit_val)
    val_class_map = _build_class_index_map(val_class_indices, len(X_fit_val))
    criterion = MultiProxyAnchorLoss(alpha=alpha, delta=delta)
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
            opt = torch.optim.AdamW(list(net.parameters()) + [proxies], lr=lr, weight_decay=weight_decay)
            per_class = [int(np.sum(pc2 == i)) for i in range(len(classes))]
            _log(log_path, f"[phaseB] 用 {proxy_init} 在嵌入空间重初始化 {len(P2)} 个代理"
                           f"（每类 {min(per_class)}~{max(per_class)} 个）")
            # 最终模型必须是 K 代理版本：phaseB 重新开始记 best，避免回滚成 phaseA 的单代理
            best_val_score, best_val_loss, best_state, best_epoch, bad = float("-inf"), float("inf"), None, epoch, 0
        lr_now = _lr_at(epoch, epochs, lr)
        for g in opt.param_groups:
            g["lr"] = lr_now
        net.train()
        rng = np.random.default_rng(seed + 10_000 + epoch)
        losses: list[float] = []
        nb = 0
        for _ in range(batches_per_epoch):
            idx = _sample_pk(class_indices, p_classes, k_per_batch, rng)
            xb = torch.from_numpy(np.ascontiguousarray(X_fit[idx]))
            lb = torch.from_numpy(class_map[idx])
            emb = net(xb)
            loss = criterion(emb, proxies, proxy_classes, lb)
            opt.zero_grad(set_to_none=True)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(list(net.parameters()) + [proxies], 5.0)
            opt.step()
            losses.append(loss.item())
            nb += 1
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
        row = {"epoch": epoch, "train_loss": round(train_loss, 5),
               "val_loss": round(val_loss, 5),
               "val_retrieval@1": round(float(val_gen["val_retrieval@1"]), 4),
               "val_5way5shot": round(float(val_gen["val_5way5shot"]), 4),
               "val_score": round(val_score, 4), "lr": round(lr_now, 6),
               "sec": round(time.time() - started, 1)}
        history.append(row)
        if verbose:
            _log(log_path, f"[epoch {epoch:02d}] train={train_loss:.4f} val={val_loss:.4f} "
                           f"val_ret={val_gen['val_retrieval@1']*100:.1f}% "
                           f"val_5shot={val_gen['val_5way5shot']*100:.1f}% "
                           f"best={best_val_score:.4f}@{best_epoch} lr={lr_now:.2e} bad={bad}")
        if epoch % 5 == 0 or epoch == epochs - 1:
            sel = _selection_metrics(net, X, y, families, split, seed=seed,
                                     proxies=proxies, proxy_classes=proxy_classes)
            row["select"] = {k: round(float(v), 4) for k, v in sel.items()}
            _log(log_path, f"[select@{epoch}] ret@1={sel['select_retrieval@1']:.3f} "
                           f"5shot={sel['select_2way5shot']:.3f} auroc={sel['select_auroc']:.3f} "
                           f"score={sel['selection_score']:.4f}")
        if bad >= patience and epoch >= warmup_epochs:
            _log(log_path, f"[early-stop] epoch {epoch}：val 泛化分数连续 {patience} 轮不升，回滚到 epoch {best_epoch}")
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

    # ---------------------------------------------------------- 选型指标（不碰测试集）
    sel = _selection_metrics(net, X, y, families, split, seed=seed)
    _log(log_path, "[select] " + json.dumps({k: round(v, 4) for k, v in sel.items()}, ensure_ascii=False))

    # ---------------------------------------------------------- 保存
    gallery_vec = net.embed_batch(X_fit)
    meta = {
        "format": 1,
        "feature_set": FEATURE_SET_NAME,
        "feature_dim": int(X.shape[1]),
        "cache": str(cache),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "seed": int(seed),
        "model": {
            "in_dim": int(X.shape[1]), "hidden": int(hidden), "dim": int(dim),
            "residual": bool(residual), "param_count": net.param_count,
        },
        "loss": {
            "type": "MultiProxyAnchorLoss",
            "alpha": float(alpha), "delta": float(delta),
            "proxies_per_class": int(proxies_per_class),
            "proxy_init": proxy_init, "warmup_epochs": int(warmup_epochs),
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
            "proxy_per_class": {classes[i]: int(np.sum(pc == i)) for i in range(len(classes))},
            "split": split.summary(),
        },
        "selection": sel,
        "history": history,
        "usage": {
            "embed": "FingerprintEncoder.load(dir).embed(feature_row_1653) -> (dim,)",
            "retrieve": "retrieve(emb, k=5) -> 最近 gallery 样本（sha/family/label/similarity）",
            "open_set_score": "open_set_score(emb) -> class_conditional_distance 等",
        },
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
    return meta


# 运行时从缓存读维度，不用常量硬编码，避免特征集变更后静默错配


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="训练 DreamAV 神经指纹（Multi-Proxy Anchor）")
    ap.add_argument("--dim", type=int, default=128, help="嵌入维度（容量曲线 32/64/128/256）")
    ap.add_argument("--proxies", type=int, default=4, help="每类可学习代理数 K（容量曲线 1/4/8）")
    ap.add_argument("--epochs", type=int, default=60, help="最大 epochs（<=60）")
    ap.add_argument("--seed", type=int, default=20261114)
    ap.add_argument("--hidden", type=int, default=256)
    ap.add_argument("--residual", action="store_true", help="可选残差连接")
    ap.add_argument("--alpha", type=float, default=32.0, help="相似度缩放（敏感性 0.1/16/32/64）")
    ap.add_argument("--delta", type=float, default=0.1, help="余弦 margin（敏感性 0.05/0.1/0.2）")
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--weight-decay", type=float, default=1e-4)
    ap.add_argument("--batch-size", type=int, default=256)
    ap.add_argument("--threads", type=int, default=8, help="torch CPU 线程数（8~14）")
    ap.add_argument("--warmup-epochs", type=int, default=5)
    ap.add_argument("--patience", type=int, default=12)
    ap.add_argument("--proxy-init", choices=("kmeans", "dbscan"), default="kmeans")
    ap.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    ap.add_argument("--out", type=Path, default=DEFAULT_MODEL_DIR)
    ap.add_argument("--quick", action="store_true", help="冒烟测试：3 epochs + 小网络")
    args = ap.parse_args(argv)
    if args.quick:
        args.epochs = min(args.epochs, 3)
        args.hidden = min(args.hidden, 64)
        args.warmup_epochs = 1
    out = args.out
    if args.quick and out == DEFAULT_MODEL_DIR:
        out = DEFAULT_MODEL_DIR / "smoke"
    meta = train_one(
        dim=args.dim, proxies_per_class=args.proxies, epochs=args.epochs, seed=args.seed,
        hidden=args.hidden, residual=args.residual, alpha=args.alpha, delta=args.delta,
        lr=args.lr, weight_decay=args.weight_decay, batch_size=args.batch_size,
        threads=args.threads, warmup_epochs=args.warmup_epochs, patience=args.patience,
        proxy_init=args.proxy_init, cache=args.cache, out_dir=out, quick=args.quick,
    )
    print(json.dumps({k: meta[k] for k in ("model", "train", "selection")},
                     indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

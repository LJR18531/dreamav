"""训练 PE 序列注意力分支（A/B/C 三档规模可配置）。

同一份家族隔离切分、同一训练配方下对比规模：

    # A 档（d=64, 2 层）
    python tools/train_seq_attn.py --tier A --split-file data/models/seq_attn/split.json
    # B 档（d=128, 3 层），复用同一 split 文件
    python tools/train_seq_attn.py --tier B --split-file data/models/seq_attn/split.json
    # C 档（d=256, 4 层，实验性；CPU 慢，可 --epochs 3）
    python tools/train_seq_attn.py --tier C --epochs 3 --split-file data/models/seq_attn/split.json

切分：15% 家族隔离 test；train 内部再切 10% 做 val 早停（按 val AUC）。
指标：test AUC、recall@FPR=1%（阈值只用 test 良性定）、FPR@recall=95%。
输出：data/models/seq_attn/<tag>/{model.pt,model.onnx,meta.json,metrics.json}
日志：data/reports/seq_attn_train.log（追加）
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn.functional as F
from sklearn.metrics import average_precision_score, roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.config import MODELS_DIR, REPORTS_DIR
from dreamav.models.seq_attn import (
    TIERS,
    SeqAttnClassifier,
    SeqAttnConfig,
    export_onnx,
    parameter_count,
    save_model,
)
from dreamav.pipeline import split_indices_grouped

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CACHE = ROOT / "data" / "cache" / "seq_attn"
DEFAULT_MANIFEST = ROOT / "data" / "corpus" / "manifest_v22_train_1to11.csv"
DEFAULT_FEATURES = ROOT / "data" / "cache" / "v10" / "v22" / "features.npz"
DEFAULT_LOG = REPORTS_DIR / "seq_attn_train.log"


# ---------------------------------------------------------------- 日志
class Logger:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = path.open("a", encoding="utf-8")

    def __call__(self, message: str) -> None:
        line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}"
        print(line, flush=True)
        self.fh.write(line + "\n")
        self.fh.flush()

    def close(self) -> None:
        self.fh.close()


# ---------------------------------------------------------------- 数据
def load_cache(cache_dir: Path) -> tuple[np.ndarray, list[str], dict[str, Any]]:
    npz_path = cache_dir / "features.npz"
    meta_path = cache_dir / "meta.json"
    if not npz_path.exists():
        raise FileNotFoundError(f"序列缓存不存在: {npz_path}（先跑 tools/build_seq_cache.py）")
    z = np.load(npz_path, allow_pickle=False)
    order = [str(s) for s in z["__shas__"]] if "__shas__" in z.files else [k for k in z.files if not k.startswith("__")]
    shape = z[order[0]].shape
    X = np.empty((len(order),) + shape, dtype=np.float16)
    for i, sha in enumerate(order):
        X[i] = z[sha]
    z.close()
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    return X, order, meta


def load_labels(features_path: Path) -> dict[str, int]:
    z = np.load(features_path, allow_pickle=False)
    out = {str(sha): int(y) for sha, y in zip(z["sha"], z["y"])}
    z.close()
    return out


def load_manifest_meta(path: Path) -> dict[str, dict]:
    import csv

    with path.open("r", newline="", encoding="utf-8") as fh:
        return {row["sha256"]: row for row in csv.DictReader(fh)}


def build_arrays(
    X_all: np.ndarray,
    order: list[str],
    label_map: dict[str, int],
    manifest: dict[str, dict],
    limit: int = 0,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[str], dict[str, Any]]:
    """只保留 tokenize 成功的样本（全零序列 = 解析失败）。"""
    if limit:
        order = order[:limit]
        X_all = X_all[:limit]
    labels = np.asarray([label_map[s] for s in order], dtype=np.int64)
    families = np.asarray([manifest.get(s, {}).get("family", "Unknown") for s in order])
    nonempty = np.asarray([bool(X_all[i].any()) for i in range(len(order))], dtype=bool)
    stats = {
        "cache_entries": len(order),
        "usable": int(nonempty.sum()),
        "dropped_unparsed": int((~nonempty).sum()),
        "dropped_malicious": int(labels[~nonempty].sum()),
        "dropped_benign": int(((~nonempty) & (labels == 0)).sum()),
        "malicious": int(labels[nonempty].sum()),
        "benign": int(((labels == 0) & nonempty).sum()),
    }
    idx = np.where(nonempty)[0]
    return X_all[idx], labels[idx], families[idx], [order[i] for i in idx], stats


def get_or_make_split(
    y: np.ndarray,
    families: np.ndarray,
    shas: list[str],
    split_file: Path,
    test_ratio: float,
    val_ratio: float,
    seed: int,
    reuse: bool,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, dict[str, Any]]:
    index_by_sha = {s: i for i, s in enumerate(shas)}
    if reuse and split_file.exists():
        payload = json.loads(split_file.read_text(encoding="utf-8"))
        try:
            train = np.asarray([index_by_sha[s] for s in payload["train_sha"]], dtype=np.int64)
            val = np.asarray([index_by_sha[s] for s in payload["val_sha"]], dtype=np.int64)
            test = np.asarray([index_by_sha[s] for s in payload["test_sha"]], dtype=np.int64)
            covered = len(train) + len(val) + len(test)
            if covered == len(shas):
                payload["reused"] = True
                return train, val, test, payload
            print(f"[split] 已存在切分只覆盖 {covered}/{len(shas)} 条，重新生成", flush=True)
        except KeyError as exc:
            print(f"[split] 切分文件缺少字段 {exc}，重新生成", flush=True)

    train_pool, test_idx, held = split_indices_grouped(y, families, test_ratio=test_ratio, seed=seed)
    tr2, val2, held2 = split_indices_grouped(
        y[train_pool], families[train_pool], test_ratio=val_ratio, seed=seed + 1
    )
    train_idx = train_pool[tr2]
    val_idx = train_pool[val2]
    payload = {
        "seed": seed,
        "test_ratio": test_ratio,
        "val_ratio": val_ratio,
        "n": len(shas),
        "train_sha": [shas[i] for i in train_idx],
        "val_sha": [shas[i] for i in val_idx],
        "test_sha": [shas[i] for i in test_idx],
        "held_out_families": held,
        "held_out_families_val": held2,
        "counts": {
            "train": int(len(train_idx)),
            "val": int(len(val_idx)),
            "test": int(len(test_idx)),
            "train_mal": int(y[train_idx].sum()),
            "val_mal": int(y[val_idx].sum()),
            "test_mal": int(y[test_idx].sum()),
        },
        "fingerprint": hashlib.sha256(
            "|".join(sorted(shas[i] for i in test_idx)).encode()
        ).hexdigest()[:16],
    }
    split_file.parent.mkdir(parents=True, exist_ok=True)
    split_file.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    payload["reused"] = False
    return train_idx, val_idx, test_idx, payload


# ---------------------------------------------------------------- 评估
def _sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-x))


def threshold_for_fpr(benign_scores: np.ndarray, target_fpr: float = 0.01) -> tuple[float, int]:
    """只用良性分数选阈值：最多允许 floor(target*n) 个良性超过阈值。"""
    b = np.sort(np.asarray(benign_scores, dtype=np.float64))[::-1]
    allowed = int(math.floor(target_fpr * len(b)))
    if allowed <= 0:
        return float(np.nextafter(b[0], np.inf)) if len(b) else 0.5, 0
    return float(np.nextafter(b[allowed - 1], np.inf)), allowed


def threshold_for_recall(mal_scores: np.ndarray, target_recall: float = 0.95) -> tuple[float, int]:
    """取恰好能达到 target_recall 的最高阈值（恶意分数从高到低）。"""
    m = np.sort(np.asarray(mal_scores, dtype=np.float64))[::-1]
    need = int(math.ceil(target_recall * len(m)))
    return float(m[need - 1]), need


@torch.no_grad()
def predict(model: SeqAttnClassifier, X: np.ndarray, batch_size: int = 512) -> np.ndarray:
    model.eval()
    out = np.empty(len(X), dtype=np.float32)
    for start in range(0, len(X), batch_size):
        xb = torch.from_numpy(X[start : start + batch_size].astype(np.float32))
        out[start : start + batch_size] = model(xb).numpy()
    return out


@torch.no_grad()
def predict_tensor(model: SeqAttnClassifier, X: torch.Tensor, batch_size: int = 512) -> np.ndarray:
    model.eval()
    out = np.empty(len(X), dtype=np.float32)
    for start in range(0, len(X), batch_size):
        out[start : start + batch_size] = model(X[start : start + batch_size]).numpy()
    return out


def binary_metrics(y_true: np.ndarray, logits: np.ndarray) -> dict[str, Any]:
    scores = _sigmoid(logits.astype(np.float64))
    pos = scores[y_true == 1]
    neg = scores[y_true == 0]
    auc = float(roc_auc_score(y_true, scores)) if 0 < y_true.sum() < len(y_true) else 0.5
    thr_fpr, allowed = threshold_for_fpr(neg, 0.01)
    recall_at_1 = float((pos >= thr_fpr).mean())
    fpr_at_thr = float((neg >= thr_fpr).mean())
    thr_rec, need = threshold_for_recall(pos, 0.95)
    fpr_at_recall = float((neg >= thr_rec).mean())
    recall_at_thr = float((pos >= thr_rec).mean())
    return {
        "n": int(len(y_true)),
        "positives": int(y_true.sum()),
        "negatives": int(len(y_true) - y_true.sum()),
        "auc": auc,
        "average_precision": float(average_precision_score(y_true, scores)),
        "recall_at_fpr_1pct": recall_at_1,
        "threshold_at_fpr_1pct": thr_fpr,
        "fpr_at_threshold_1pct": fpr_at_thr,
        "allowed_benign_fp": allowed,
        "fpr_at_recall_95pct": fpr_at_recall,
        "recall_at_recall95_threshold": recall_at_thr,
        "threshold_at_recall_95pct": thr_rec,
        "min_malicious_needed_95pct": need,
        "logits_mean": float(logits.mean()),
        "logits_std": float(logits.std()),
    }


# ---------------------------------------------------------------- 训练
def train(args: argparse.Namespace) -> dict[str, Any]:
    models_root = Path(args.models_root)
    out = Path(args.out) if args.out else models_root / args.tag
    out.mkdir(parents=True, exist_ok=True)
    logger = Logger(Path(args.log))
    started = time.time()
    torch.manual_seed(args.seed)
    np.random.seed(args.seed)
    if args.threads > 0:
        torch.set_num_threads(int(args.threads))

    tier_cfg = dict(TIERS[args.tier]) if args.tier in TIERS else {}
    cfg = SeqAttnConfig(
        d_model=args.d_model or tier_cfg.get("d_model", 64),
        layers=args.layers or tier_cfg.get("layers", 2),
        heads=args.heads or tier_cfg.get("heads", 4),
        seq_len=args.seq_len,
        dropout=args.dropout,
        drop_path=args.drop_path,
    )
    if cfg.seq_len % cfg.chunk != 0:
        raise SystemExit(f"seq_len={cfg.seq_len} 必须是 chunk={cfg.chunk} 的整数倍")

    X, order, cache_meta = load_cache(Path(args.cache))
    label_map = load_labels(Path(args.features))
    manifest = load_manifest_meta(Path(args.manifest))
    X, y, families, shas, data_stats = build_arrays(
        X, order, label_map, manifest, limit=args.limit
    )
    logger(f"===== seq_attn 训练 tier={args.tier} tag={args.tag} =====")
    logger(
        f"数据：缓存 {data_stats['cache_entries']} 条 -> 可用 {data_stats['usable']} 条"
        f"（恶意 {data_stats['malicious']} / 良性 {data_stats['benign']}），"
        f"丢弃未解析 {data_stats['dropped_unparsed']} 条"
        f"（恶意 {data_stats['dropped_malicious']} / 良性 {data_stats['dropped_benign']}）"
    )
    if len(X) < 20:
        raise SystemExit("可用样本太少，无法训练")

    split_file = Path(args.split_file) if args.split_file else out / "split.json"
    train_idx, val_idx, test_idx, split_meta = get_or_make_split(
        y, families, shas, split_file,
        test_ratio=args.test_ratio, val_ratio=args.val_ratio,
        seed=args.seed, reuse=not args.no_reuse_split,
    )
    assert len(set(train_idx.tolist()) & set(test_idx.tolist())) == 0
    assert len(set(val_idx.tolist()) & set(test_idx.tolist())) == 0
    assert len(set(train_idx.tolist()) & set(val_idx.tolist())) == 0
    logger(
        f"切分（家族隔离，复用={split_meta.get('reused')}）：train {len(train_idx)}"
        f"（恶意 {int(y[train_idx].sum())}）/ val {len(val_idx)}（恶意 {int(y[val_idx].sum())}）"
        f" / test {len(test_idx)}（恶意 {int(y[test_idx].sum())}），fingerprint {split_meta['fingerprint']}"
    )

    model = SeqAttnClassifier(cfg)
    n_params = parameter_count(model)
    logger(f"模型：{json.dumps(cfg.to_dict(), ensure_ascii=False)}")
    logger(f"参数量：{n_params:,}")

    # 一次性转成 float32 张量：避免每个 batch 都做 numpy->torch 拷贝（CPU 上很贵）
    train_x = torch.from_numpy(np.ascontiguousarray(X[train_idx], dtype=np.float32))
    train_y = torch.from_numpy(np.ascontiguousarray(y[train_idx], dtype=np.float32))
    val_x = torch.from_numpy(np.ascontiguousarray(X[val_idx], dtype=np.float32))
    val_y = torch.from_numpy(np.ascontiguousarray(y[val_idx], dtype=np.float32))
    test_x = torch.from_numpy(np.ascontiguousarray(X[test_idx], dtype=np.float32))
    test_y = torch.from_numpy(np.ascontiguousarray(y[test_idx], dtype=np.float32))

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=args.weight_decay)
    rng = np.random.default_rng(args.seed)
    best_state: dict[str, torch.Tensor] | None = None
    best_val_auc = -1.0
    best_epoch = 0
    stale = 0
    history: list[dict[str, Any]] = []
    train_started = time.time()

    for epoch in range(1, args.epochs + 1):
        model.train()
        perm = rng.permutation(len(train_idx))
        epoch_loss = 0.0
        n_seen = 0
        t0 = time.time()
        for start in range(0, len(perm), args.batch):
            batch = torch.from_numpy(perm[start : start + args.batch].astype(np.int64))
            xb = train_x[batch]
            yb = train_y[batch]
            target = yb * (1.0 - args.label_smoothing) + 0.5 * args.label_smoothing
            optimizer.zero_grad(set_to_none=True)
            logits = model(xb)
            loss = F.binary_cross_entropy_with_logits(logits, target)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), args.grad_clip)
            optimizer.step()
            epoch_loss += float(loss.item()) * len(batch)
            n_seen += len(batch)
        train_loss = epoch_loss / max(1, n_seen)
        val_logits = predict_tensor(model, val_x)
        val_scores = _sigmoid(val_logits.astype(np.float64))
        val_auc = float(roc_auc_score(y[val_idx], val_scores)) if 0 < y[val_idx].sum() < len(val_idx) else 0.5
        val_loss = float(
            F.binary_cross_entropy_with_logits(
                torch.from_numpy(val_logits.astype(np.float32)), val_y
            ).item()
        )
        elapsed = time.time() - t0
        history.append(
            {
                "epoch": epoch,
                "train_loss": round(train_loss, 5),
                "val_loss": round(val_loss, 5),
                "val_auc": round(val_auc, 5),
                "seconds": round(elapsed, 1),
            }
        )
        improved = val_auc > best_val_auc + 1e-6
        if improved:
            best_val_auc = val_auc
            best_epoch = epoch
            best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
            stale = 0
        else:
            stale += 1
        logger(
            f"epoch {epoch:02d}/{args.epochs}  train_loss {train_loss:.4f}  "
            f"val_loss {val_loss:.4f}  val_auc {val_auc:.4f}  {elapsed:.1f}s"
            f"{'  *best*' if improved else ''}"
        )
        if stale >= args.patience and epoch >= args.min_epochs:
            logger(f"早停：val AUC 连续 {stale} 轮未提升（best epoch {best_epoch}）")
            break
    train_seconds = time.time() - train_started
    if best_state is not None:
        model.load_state_dict(best_state)
    model.eval()
    logger(f"训练完成：{len(history)} 轮 / 最佳 {best_epoch} 轮 / 用时 {train_seconds:.1f}s")

    # 评估
    train_logits = predict_tensor(model, train_x)
    val_logits = predict_tensor(model, val_x)
    test_logits = predict_tensor(model, test_x)
    train_m = binary_metrics(y[train_idx], train_logits)
    val_m = binary_metrics(y[val_idx], val_logits)
    test_m = binary_metrics(y[test_idx], test_logits)
    logger(
        f"test AUC {test_m['auc']:.4f}  recall@FPR1% {test_m['recall_at_fpr_1pct']:.4f}"
        f"  FPR@recall95% {test_m['fpr_at_recall_95pct']:.4f}"
    )
    logger(
        f"train AUC {train_m['auc']:.4f}  val AUC {val_m['auc']:.4f}  "
        f"gap(train-val) {train_m['auc'] - val_m['auc']:+.4f}"
    )

    onnx_info: dict[str, Any] = {}
    if not args.no_onnx:
        onnx_path = out / "model.onnx"
        t0 = time.time()
        try:
            onnx_info = export_onnx(model, onnx_path, seq_len=cfg.seq_len)
            onnx_info["seconds"] = round(time.time() - t0, 1)
            logger(
                f"ONNX 导出：{onnx_info['size_mb']}MB（{onnx_info.get('size_mib')}MiB）"
                f" 与 PyTorch 最大逐值误差 {onnx_info.get('max_abs_diff')}"
            )
        except Exception as exc:  # 导出失败不影响 pt 交付
            onnx_info = {"error": f"{type(exc).__name__}: {exc}"[:300]}
            logger(f"ONNX 导出失败：{onnx_info['error']}")

    total_seconds = time.time() - started
    model_path = out / "model.pt"
    save_model(
        model,
        model_path,
        meta={
            "tier": args.tier,
            "tag": args.tag,
            "params": n_params,
            "split_fingerprint": split_meta["fingerprint"],
            "test_auc": test_m["auc"],
        },
    )

    metrics = {
        "tier": args.tier,
        "tag": args.tag,
        "params": n_params,
        "test_auc": test_m["auc"],
        "recall_at_fpr_1pct": test_m["recall_at_fpr_1pct"],
        "fpr_at_recall_95pct": test_m["fpr_at_recall_95pct"],
        "average_precision": test_m["average_precision"],
        "test": test_m,
        "val": val_m,
        "train": train_m,
        "train_val_gap_auc": round(train_m["auc"] - val_m["auc"], 5),
        "onnx": onnx_info,
        "train_seconds": round(train_seconds, 1),
        "total_seconds": round(total_seconds, 1),
        "epochs_run": len(history),
        "epochs_planned": args.epochs,
        "best_epoch": best_epoch,
        "best_val_auc": best_val_auc,
        "early_stopped": len(history) < args.epochs,
        "history": history,
    }
    meta = {
        "tool": "tools/train_seq_attn.py",
        "tier": args.tier,
        "tag": args.tag,
        "config": cfg.to_dict(),
        "params": n_params,
        "data": {
            "cache": str(Path(args.cache).resolve()),
            "cache_meta": {
                k: cache_meta.get(k)
                for k in ("selected", "written", "ok", "failed", "success_ratio", "elapsed_seconds")
            },
            **data_stats,
        },
        "split": split_meta,
        "training": {
            "batch": args.batch,
            "lr": args.lr,
            "weight_decay": args.weight_decay,
            "label_smoothing": args.label_smoothing,
            "grad_clip": args.grad_clip,
            "epochs": args.epochs,
            "patience": args.patience,
            "seed": args.seed,
        },
        "onnx": onnx_info,
        "note": args.note,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    logger(f"交付 -> {model_path}")
    logger(f"指标 -> {out / 'metrics.json'}")
    logger(
        f"汇总 tier={args.tier} 参数量 {n_params:,}  test AUC {test_m['auc']:.4f}  "
        f"recall@1%FPR {test_m['recall_at_fpr_1pct']:.4f}  "
        f"FPR@95%recall {test_m['fpr_at_recall_95pct']:.4f}  "
        f"ONNX {onnx_info.get('size_mb', 'n/a')}MB  训练 {train_seconds:.0f}s"
    )
    logger.close()
    return metrics


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="训练 PE 序列注意力分支")
    ap.add_argument("--tier", default="A", choices=["A", "B", "C"])
    ap.add_argument("--tag", default=None, help="输出子目录名，默认等于 tier")
    ap.add_argument("--cache", default=str(DEFAULT_CACHE))
    ap.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    ap.add_argument("--features", default=str(DEFAULT_FEATURES))
    ap.add_argument("--models-root", default=str(MODELS_DIR / "seq_attn"))
    ap.add_argument("--out", default=None)
    ap.add_argument("--split-file", default=None)
    ap.add_argument("--no-reuse-split", action="store_true")
    ap.add_argument("--log", default=str(DEFAULT_LOG))
    ap.add_argument("--d-model", type=int, default=0)
    ap.add_argument("--layers", type=int, default=0)
    ap.add_argument("--heads", type=int, default=0)
    ap.add_argument("--seq-len", type=int, default=192)
    ap.add_argument("--dropout", type=float, default=0.0)
    ap.add_argument("--drop-path", type=float, default=0.1)
    ap.add_argument("--epochs", type=int, default=15)
    ap.add_argument("--min-epochs", type=int, default=1)
    ap.add_argument("--patience", type=int, default=4)
    ap.add_argument("--batch", type=int, default=128)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--weight-decay", type=float, default=1e-4)
    ap.add_argument("--label-smoothing", type=float, default=0.02)
    ap.add_argument("--grad-clip", type=float, default=1.0)
    ap.add_argument("--test-ratio", type=float, default=0.15)
    ap.add_argument("--val-ratio", type=float, default=0.10)
    ap.add_argument("--seed", type=int, default=20261114)
    ap.add_argument("--threads", type=int, default=0)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--no-onnx", action="store_true")
    ap.add_argument("--note", default="")
    args = ap.parse_args(argv)
    if not args.tag:
        args.tag = args.tier
    return args


if __name__ == "__main__":
    raise SystemExit(0 if train(parse_args()) else 0)

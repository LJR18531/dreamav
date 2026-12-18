"""Bitremal 视觉模型训练（CPU）与 ONNX 导出/一致性校验。

数据切分复用 ``dreamav.pipeline.split_indices_grouped``：整家族隔离到测试集，
训练时完全没见过该家族，测试指标才代表「遇到新家族」的表现。验证集从训练池
里再切 15%，只用于选阈值/早停，不参与测试。

训练配置是**实测耗时后定下的**（见 docs/V4_VISION.md）：
- 每批 48、AdamW、余弦退火、梯度裁剪；
- 损失 = 融合头 BCE + aux_weight × (字节头 BCE + 汇编头 BCE)；
- 用验证集 AUC 早停并回滚到最佳轮，阈值用验证集 Youden J 选（不用测试集调）。
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

import numpy as np
import torch
from torch import nn

from ..data.corpus import Sample
from ..models.metrics import best_threshold
from ..pipeline import split_indices_grouped
from .bitremal import VisionDetector, VisionModel, parameter_count
from .features import feature_spec

DEFAULT_TRAIN_CFG: dict[str, Any] = {
    "epochs": 10,
    "batch_size": 48,
    "lr": 1e-3,
    "min_lr": 1e-5,
    "weight_decay": 1e-4,
    "aux_weight": 0.3,
    "threads": 14,
    "seed": 20261114,
    "test_ratio": 0.2,
    "val_ratio": 0.15,
    "patience": 3,
    "min_epochs": 3,
    "grad_clip": 5.0,
    "log_every": 40,
}


# ------------------------------------------------------------------ 切分
@dataclass
class SplitBundle:
    fit_idx: np.ndarray
    val_idx: np.ndarray
    test_idx: np.ndarray
    held_out_families: list[str]
    info: dict[str, Any] = field(default_factory=dict)


def _stratified_cap(idx: np.ndarray, y: np.ndarray, limit_per_class: int, rng: np.random.Generator) -> np.ndarray:
    """按类各随机抽取至多 ``limit_per_class`` 条（0/None 表示不限制）。"""
    idx = np.asarray(idx)
    if not limit_per_class or limit_per_class <= 0:
        return idx
    pos = idx[y[idx] == 1]
    neg = idx[y[idx] == 0]
    keep: list[np.ndarray] = []
    for group in (pos, neg):
        if len(group) > limit_per_class:
            group = rng.permutation(group)[:limit_per_class]
        keep.append(np.asarray(group))
    return np.concatenate(keep)


def prepare_split(
    label: np.ndarray,
    families: np.ndarray,
    samples: Sequence[Sample] | None = None,
    test_ratio: float = 0.2,
    val_ratio: float = 0.15,
    limit_per_class: int = 0,
    seed: int = 20261114,
) -> SplitBundle:
    """家族隔离切分 + 训练池内再切验证集 + 可选的每类上限。"""
    y = np.asarray(label).astype(int)
    fam = np.asarray(families)
    train_idx, test_idx, held_out = split_indices_grouped(y, fam, test_ratio=test_ratio, seed=seed)
    rng = np.random.default_rng(seed + 17)
    train_idx = _stratified_cap(np.asarray(train_idx), y, limit_per_class, rng)
    # 验证集从训练池按类分层抽取，保证两边都有正负样本
    pos = np.asarray([i for i in train_idx if y[i] == 1])
    neg = np.asarray([i for i in train_idx if y[i] == 0])
    rng.shuffle(pos)
    rng.shuffle(neg)
    n_val_pos = int(round(len(pos) * val_ratio))
    n_val_neg = int(round(len(neg) * val_ratio))
    val_idx = np.concatenate([pos[:n_val_pos], neg[:n_val_neg]])
    fit_idx = np.concatenate([pos[n_val_pos:], neg[n_val_neg:]])
    rng.shuffle(fit_idx)
    rng.shuffle(val_idx)
    info = {
        "split_mode": "family_disjoint",
        "seed": seed,
        "test_ratio": test_ratio,
        "val_ratio": val_ratio,
        "limit_per_class": int(limit_per_class),
        "held_out_families": list(held_out),
        "n_fit": int(len(fit_idx)),
        "n_val": int(len(val_idx)),
        "n_test": int(len(test_idx)),
        "fit_malicious": int(y[fit_idx].sum()),
        "val_malicious": int(y[val_idx].sum()),
        "test_malicious": int(y[test_idx].sum()),
        "families_fit": int(len({str(fam[i]) for i in fit_idx if y[i] == 1})),
        "families_test": int(len({str(fam[i]) for i in test_idx if y[i] == 1})),
    }
    if samples is not None:
        info["test_sha256"] = [samples[i].sha256 for i in test_idx]
        info["val_sha256"] = [samples[i].sha256 for i in val_idx]
    return SplitBundle(fit_idx=fit_idx, val_idx=val_idx, test_idx=np.asarray(test_idx), held_out_families=list(held_out), info=info)


# ------------------------------------------------------------------ 指标
def binary_summary(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> dict[str, Any]:
    """AUC / recall@FPR0.1% / FPR@recall95 / 阈值 0.5 与验证阈值的混淆矩阵。"""
    from sklearn.metrics import confusion_matrix, roc_auc_score, roc_curve

    y = np.asarray(y_true).astype(int)
    s = np.asarray(scores, dtype=np.float64)
    fpr, tpr, _ = roc_curve(y, s)
    auc = float(roc_auc_score(y, s)) if 0 < y.sum() < len(y) else float("nan")
    # recall@FPR<=0.1%：取 FPR 不超过 0.1% 的最大 TPR
    valid = np.where(fpr <= 1e-3)[0]
    recall_at_fpr = float(tpr[valid[-1]]) if len(valid) else 0.0
    # FPR@recall>=95%：达到 95% 召回所需的最低 FPR
    hit = np.where(tpr >= 0.95)[0]
    fpr_at_recall95 = float(fpr[hit[0]]) if len(hit) else 1.0
    out: dict[str, Any] = {
        "n": int(len(y)),
        "positives": int(y.sum()),
        "negatives": int(len(y) - y.sum()),
        "auc": auc,
        "recall_at_fpr_0.1pct": recall_at_fpr,
        "fpr_at_recall_95pct": fpr_at_recall95,
        "fpr_at_fpr_0.1pct": float(fpr[valid[-1]]) if len(valid) else 1.0,
        "threshold": float(threshold),
    }
    for name, thr in (("confusion@0.5", 0.5), ("confusion@threshold", float(threshold))):
        tn, fp, fn, tp = confusion_matrix(y, (s >= thr).astype(int), labels=[0, 1]).ravel()
        out[name] = {
            "threshold": float(thr),
            "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn),
            "recall": float(tp / max(1, tp + fn)),
            "fpr": float(fp / max(1, fp + tn)),
            "precision": float(tp / max(1, tp + fp)),
        }
    return out


# ------------------------------------------------------------------ 训练
def _tensor_batch(cache: dict[str, Any], rows: np.ndarray) -> dict[str, torch.Tensor]:
    idx = np.asarray(rows, dtype=np.int64)
    return {
        "raw": torch.from_numpy(np.ascontiguousarray(cache["raw"][idx]).astype(np.int64)),
        "asm": torch.from_numpy(np.ascontiguousarray(cache["asm"][idx]).astype(np.int64)),
        "entropy": torch.from_numpy(np.ascontiguousarray(cache["entropy"][idx]).astype(np.float32)),
        "imports": torch.from_numpy(np.ascontiguousarray(cache["imports"][idx]).astype(np.float32)),
    }


@torch.no_grad()
def predict_rows(
    net: nn.Module,
    cache: dict[str, Any],
    rows: Sequence[int],
    batch_size: int = 128,
    key: str = "bitremal",
) -> np.ndarray:
    rows = np.asarray(list(rows), dtype=np.int64)
    net.eval()
    out = np.zeros(len(rows), dtype=np.float64)
    for start in range(0, len(rows), batch_size):
        chunk = rows[start : start + batch_size]
        logits = net(**_tensor_batch(cache, chunk))[key]
        out[start : start + len(chunk)] = torch.softmax(logits, dim=1)[:, 1].numpy()
    return out


def _epoch_pass(
    net: VisionModel,
    cache: dict[str, Any],
    rows: np.ndarray,
    label: np.ndarray,
    optimizer: torch.optim.Optimizer | None,
    criterion: nn.Module,
    cfg: dict[str, Any],
    epoch: int,
    log: Callable[[str], None],
) -> float:
    """跑一个 epoch（optimizer 为 None 时是评估），返回平均损失。"""
    training = optimizer is not None
    net.train(training)
    order = np.random.permutation(rows) if training else np.asarray(rows)
    n = len(order)
    total = 0.0
    seen = 0
    batch_size = int(cfg["batch_size"])
    aux_weight = float(cfg["aux_weight"])
    started = time.time()
    ctx = torch.enable_grad() if training else torch.no_grad()
    with ctx:
        for batch_i, start in enumerate(range(0, n, batch_size), start=1):
            chunk = order[start : start + batch_size]
            batch = _tensor_batch(cache, chunk)
            target = torch.from_numpy(label[chunk].astype(np.float32))
            out = net(**batch)
            loss = criterion(out["bitremal"], target.long())
            if training:
                loss = loss + aux_weight * (
                    criterion(out["raw"], target.long()) + criterion(out["asm"], target.long())
                )
                optimizer.zero_grad(set_to_none=True)
                loss.backward()
                torch.nn.utils.clip_grad_norm_(net.parameters(), float(cfg["grad_clip"]))
                optimizer.step()
            total += float(loss.detach()) * len(chunk)
            seen += len(chunk)
            if training and cfg.get("log_every") and batch_i % int(cfg["log_every"]) == 0:
                rate = seen / max(1e-9, time.time() - started)
                log(
                    f"    epoch {epoch} batch {batch_i} loss={total / max(1, seen):.4f} "
                    f"({rate:.1f} samples/s)"
                )
    return total / max(1, seen)


def train_model(
    cache: dict[str, Any],
    split: SplitBundle,
    cfg: dict[str, Any] | None = None,
    log: Callable[[str], None] | None = None,
    on_epoch: Callable[[int, dict[str, Any]], None] | None = None,
) -> tuple[VisionDetector, list[dict[str, Any]], dict[str, Any]]:
    """训练 Bitremal 视觉模型，返回 (detector, history, 训练总结)。"""
    merged = {**DEFAULT_TRAIN_CFG, **(cfg or {})}
    log = log or (lambda message: print(message, flush=True))
    torch.manual_seed(int(merged["seed"]))
    np.random.seed(int(merged["seed"]))
    torch.set_num_threads(max(1, int(merged["threads"])))
    try:  # 必须在并行工作开始前设置；已启动时忽略即可
        torch.set_num_interop_threads(1)
    except RuntimeError:
        pass

    y = np.asarray(cache["label"]).astype(int)
    net = VisionModel(merged.get("model"))
    n_params = parameter_count(net)
    log(f"[模型] 参数量 {n_params / 1e6:.2f}M  threads={merged['threads']}  batch={merged['batch_size']}  "
        f"raw={net.raw_branch.image_dims} asm_tokens={net.asm_branch.backbone.num_tokens} "
        f"fusion={net.fusion.cfg['embed_dim']}x{net.fusion.cfg['depth']}")
    optimizer = torch.optim.AdamW(net.parameters(), lr=float(merged["lr"]), weight_decay=float(merged["weight_decay"]))
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(
        optimizer, T_max=max(1, int(merged["epochs"])), eta_min=float(merged["min_lr"])
    )
    criterion = nn.CrossEntropyLoss()

    started = time.time()
    history: list[dict[str, Any]] = []
    best_auc = -1.0
    best_epoch = 0
    best_state: dict[str, torch.Tensor] | None = None
    bad_epochs = 0
    epoch_times: list[float] = []
    val_scores = np.zeros(0)
    for epoch in range(1, int(merged["epochs"]) + 1):
        t0 = time.time()
        train_loss = _epoch_pass(net, cache, split.fit_idx, y, optimizer, criterion, merged, epoch, log)
        train_seconds = time.time() - t0
        val_scores = predict_rows(net, cache, split.val_idx, batch_size=128)
        val_loss = float(nn.functional.binary_cross_entropy(
            torch.from_numpy(val_scores.astype(np.float32)),
            torch.from_numpy(y[split.val_idx].astype(np.float32)),
        ))
        from sklearn.metrics import roc_auc_score

        val_auc = float(roc_auc_score(y[split.val_idx], val_scores))
        lr_now = float(optimizer.param_groups[0]["lr"])
        scheduler.step()
        epoch_seconds = time.time() - t0
        epoch_times.append(epoch_seconds)
        row = {
            "epoch": epoch,
            "train_loss": train_loss,
            "val_loss": val_loss,
            "val_auc": val_auc,
            "train_seconds": round(train_seconds, 1),
            "epoch_seconds": round(epoch_seconds, 1),
            "lr": lr_now,
        }
        history.append(row)
        log(
            f"[ epoch {epoch}/{merged['epochs']} ] train_loss={train_loss:.4f} "
            f"val_loss={val_loss:.4f} val_auc={val_auc:.4f} "
            f"time={train_seconds:.0f}s(+eval {epoch_seconds - train_seconds:.0f}s) lr={lr_now:.2e}"
        )
        if on_epoch:
            on_epoch(epoch, row)
        improved = val_auc > best_auc + 1e-5
        if improved:
            best_auc = val_auc
            best_epoch = epoch
            best_state = {k: v.detach().clone() for k, v in net.state_dict().items()}
            bad_epochs = 0
        else:
            bad_epochs += 1
            if bad_epochs >= int(merged["patience"]) and epoch >= int(merged["min_epochs"]):
                log(f"[早停] 验证 AUC 连续 {bad_epochs} 轮未提升，回滚到 epoch {best_epoch}")
                break

    if best_state is not None:
        net.load_state_dict(best_state)
    total_seconds = time.time() - started
    val_scores = predict_rows(net, cache, split.val_idx, batch_size=128)
    threshold = best_threshold(y[split.val_idx], val_scores)
    from sklearn.metrics import roc_auc_score as _roc_auc

    val_auc = float(_roc_auc(y[split.val_idx], val_scores))
    log(f"[训练完成] 最佳 epoch {best_epoch}  val_auc={val_auc:.4f}  阈值(验证集 Youden J)={threshold:.4f}  "
        f"总耗时 {total_seconds / 60:.1f} 分钟  epoch 均值 {np.mean(epoch_times):.0f}s")

    meta = {
        "model": "bitremal-vision",
        "feature_spec": feature_spec(),
        "config": merged,
        "model_cfg": net.cfg,  # 完整结构配置（config 里只有训练超参 + dropout 覆盖）
        "parameter_count": int(n_params),
        "threshold": threshold,
        "best_epoch": int(best_epoch),
        "epochs_ran": len(history),
        "train_seconds": round(total_seconds, 1),
        "epoch_seconds": [round(t, 1) for t in epoch_times],
        "history": history,
        "val": {"auc": val_auc, "threshold": threshold},
        "split": split.info,
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    detector = VisionDetector(net, meta)
    summary = {
        "best_epoch": int(best_epoch),
        "epochs_ran": len(history),
        "train_seconds": round(total_seconds, 1),
        "mean_epoch_seconds": round(float(np.mean(epoch_times)), 1),
        "threshold": threshold,
        "val_auc": val_auc,
        "parameter_count": int(n_params),
    }
    return detector, history, summary


# ------------------------------------------------------------------ ONNX
class _ProbabilityWrapper(nn.Module):
    """只导出融合头的恶意类概率，方便 C#/onnxruntime 侧直接调用。"""

    def __init__(self, net: VisionModel) -> None:
        super().__init__()
        self.net = net

    def forward(self, raw: torch.Tensor, asm: torch.Tensor, entropy: torch.Tensor, imports: torch.Tensor) -> torch.Tensor:
        logits = self.net(raw=raw, asm=asm, entropy=entropy, imports=imports)["bitremal"]
        return torch.softmax(logits, dim=1)[:, 1]


def export_onnx(detector: VisionDetector, out_path: Path | str, opset: int = 17) -> Path:
    """导出融合头 ONNX（动态 batch）；返回文件路径。

    输入维度从模型 meta 的 ``feature_spec`` 取（V5: 16384/512/512/512，
    V4 旧模型: 16384/512/1024/512），避免写死维度导致旧模型无法导出。
    """
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    net = detector.net.eval()
    wrapper = _ProbabilityWrapper(net).eval()
    spec = detector.meta.get("feature_spec") or feature_spec()
    raw_dim = int(spec.get("raw_bytes", 16384))
    asm_dim = int(spec.get("asm_seq", 512))
    entropy_dim = int(spec.get("entropy_dim", 1024))
    import_dim = int(spec.get("import_dim", 512))
    dummy = {
        "raw": torch.zeros(2, raw_dim, dtype=torch.int64),
        "asm": torch.zeros(2, asm_dim, dtype=torch.int64),
        "entropy": torch.zeros(2, entropy_dim, dtype=torch.float32),
        "imports": torch.zeros(2, import_dim, dtype=torch.float32),
    }
    try:
        torch.onnx.export(
            wrapper,
            (dummy["raw"], dummy["asm"], dummy["entropy"], dummy["imports"]),
            str(out_path),
            input_names=["raw", "asm", "entropy", "imports"],
            output_names=["score"],
            dynamic_axes={
                "raw": {0: "batch"},
                "asm": {0: "batch"},
                "entropy": {0: "batch"},
                "imports": {0: "batch"},
                "score": {0: "batch"},
            },
            opset_version=opset,
            do_constant_folding=True,
            dynamo=False,
        )
    except TypeError:  # 老版本 torch 没有 dynamo 参数
        torch.onnx.export(
            wrapper,
            (dummy["raw"], dummy["asm"], dummy["entropy"], dummy["imports"]),
            str(out_path),
            input_names=["raw", "asm", "entropy", "imports"],
            output_names=["score"],
            dynamic_axes={
                "raw": {0: "batch"},
                "asm": {0: "batch"},
                "entropy": {0: "batch"},
                "imports": {0: "batch"},
                "score": {0: "batch"},
            },
            opset_version=opset,
            do_constant_folding=True,
        )
    return out_path


def check_onnx_consistency(
    detector: VisionDetector,
    onnx_path: Path | str,
    cache: dict[str, Any],
    rows: Sequence[int],
    batch_size: int = 16,
) -> dict[str, Any]:
    """onnxruntime 与 torch 输出逐元素对比，返回最大绝对误差。"""
    import onnxruntime as ort

    rows = np.asarray(list(rows), dtype=np.int64)
    session = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    max_abs = 0.0
    max_rel = 0.0
    n = 0
    for start in range(0, len(rows), batch_size):
        chunk = rows[start : start + batch_size]
        batch = _tensor_batch(cache, chunk)
        with torch.no_grad():
            torch_scores = _ProbabilityWrapper(detector.net)(**batch).numpy().astype(np.float64)
        onnx_scores = session.run(
            ["score"],
            {
                "raw": batch["raw"].numpy().astype(np.int64),
                "asm": batch["asm"].numpy().astype(np.int64),
                "entropy": batch["entropy"].numpy().astype(np.float32),
                "imports": batch["imports"].numpy().astype(np.float32),
            },
        )[0].astype(np.float64).ravel()
        diff = np.abs(torch_scores - onnx_scores)
        max_abs = max(max_abs, float(diff.max()) if diff.size else 0.0)
        denom = np.clip(np.abs(torch_scores), 1e-9, None)
        max_rel = max(max_rel, float((diff / denom).max()) if diff.size else 0.0)
        n += len(chunk)
    return {"n": n, "max_abs_diff": max_abs, "max_rel_diff": max_rel, "path": str(onnx_path)}


def measure_onnx_latency(
    onnx_path: Path | str,
    cache: dict[str, Any],
    rows: Sequence[int],
    intra_threads: int = 1,
    warmup: int = 5,
) -> dict[str, Any]:
    """单样本（batch=1）ONNX Runtime 端到端推理耗时，用于交付报告。"""
    import onnxruntime as ort

    try:
        so = ort.SessionOptions()
        so.intra_op_num_threads = max(1, int(intra_threads))
        so.inter_op_num_threads = 1
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        session = ort.InferenceSession(str(onnx_path), sess_options=so, providers=["CPUExecutionProvider"])
    except Exception as exc:  # pragma: no cover - 取决于部署环境
        return {"error": f"{type(exc).__name__}: {exc}"}

    rows = [int(r) for r in list(rows)[: max(1, min(200, len(rows)))]]

    def run(r: int) -> None:
        session.run(
            ["score"],
            {
                "raw": np.ascontiguousarray(cache["raw"][r][None, :]).astype(np.int64),
                "asm": np.ascontiguousarray(cache["asm"][r][None, :]).astype(np.int64),
                "entropy": np.ascontiguousarray(cache["entropy"][r][None, :]).astype(np.float32),
                "imports": np.ascontiguousarray(cache["imports"][r][None, :]).astype(np.float32),
            },
        )

    for r in rows[:warmup]:
        run(r)
    times: list[float] = []
    for r in rows:
        started = time.perf_counter()
        run(r)
        times.append(time.perf_counter() - started)
    times_ms = sorted(t * 1000.0 for t in times)

    def _pct(p: float) -> float:
        return round(times_ms[min(len(times_ms) - 1, int(round(p * (len(times_ms) - 1))))], 3)

    return {
        "n": len(times_ms),
        "intra_op_threads": int(intra_threads),
        "mean_ms": round(float(np.mean(times_ms)), 3),
        "p50_ms": _pct(0.5),
        "p95_ms": _pct(0.95),
        "max_ms": round(times_ms[-1], 3),
    }


# ------------------------------------------------------------------ 运行记录
class Tee:
    """同时写 stdout 与日志文件（训练要留可复查的完整日志）。"""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.file = self.path.open("w", encoding="utf-8")

    def __call__(self, message: str) -> None:
        print(message, flush=True)
        self.file.write(message + "\n")
        self.file.flush()

    def close(self) -> None:
        try:
            self.file.close()
        except Exception:
            pass


def save_json(payload: dict[str, Any], path: Path | str) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path

"""评估 DreamAV 多模态视觉模型：家族隔离测试集真实指标 + ONNX 一致性复验。

用法（项目根目录）::

    .venv\\Scripts\\python.exe tools\\eval_vision.py
    .venv\\Scripts\\python.exe tools\\eval_vision.py --limit-report 20

指标（全部按真实运行计算，不预设）：
- AUC；
- recall@FPR<=0.1%（800 条良性时 0.1% 对应 0 个误报，粒度 0.125%，报告里会注明）；
- FPR@recall>=95%；
- 阈值 0.5 与验证集阈值两套混淆矩阵；
- 按家族召回率（家族隔离测试集里每个留出家族）；
- 误判样例路径（良性误报 + 恶意漏检）。
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np

from dreamav.config import CACHE_DIR, MODELS_DIR
from dreamav.data.corpus import load_manifest
from dreamav.vision.bitremal import VisionDetector
from dreamav.vision.dataset import cache_summary, load_feature_cache
from dreamav.vision.train import (
    binary_summary,
    check_onnx_consistency,
    measure_onnx_latency,
    prepare_split,
    save_json,
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="评估 Bitremal 视觉模型（家族隔离测试集）")
    p.add_argument("--manifest", default=None, help="样本清单路径")
    p.add_argument("--model", default=str(MODELS_DIR / "vision" / "bitremal.pt"), help="模型权重")
    p.add_argument("--meta", default=str(MODELS_DIR / "vision" / "bitremal.meta.json"), help="模型元数据")
    p.add_argument("--onnx", default=str(MODELS_DIR / "vision" / "bitremal.onnx"), help="ONNX 模型路径")
    p.add_argument("--cache-dir", default=str(CACHE_DIR / "vision"), help="四维特征缓存目录")
    p.add_argument("--out", default=str(MODELS_DIR / "vision" / "eval_report.json"), help="评估报告输出")
    p.add_argument("--threads", type=int, default=8, help="torch CPU 线程数")
    p.add_argument("--batch", type=int, default=128, help="推理批大小")
    p.add_argument("--limit-report", type=int, default=20, help="控制台打印误判样例条数")
    return p.parse_args(argv)


def _resolve_test_indices(meta: dict, samples, y: np.ndarray, families: np.ndarray) -> tuple[np.ndarray, str]:
    """优先使用训练时保存的测试集 sha 列表，保证与训练报告完全一致。"""
    split = (meta or {}).get("split") or {}
    test_sha = split.get("test_sha256")
    if test_sha:
        by_sha = {s.sha256: i for i, s in enumerate(samples)}
        try:
            idx = np.asarray([by_sha[str(sha)] for sha in test_sha], dtype=np.int64)
            return idx, "meta.split.test_sha256"
        except KeyError as exc:
            print(f"[警告] 元数据里的测试样本 {exc} 不在当前 manifest，回退为确定性重算切分")
    cfg = (meta or {}).get("config") or {}
    seed = int(cfg.get("seed", 20261114))
    test_ratio = float(cfg.get("test_ratio", 0.2))
    split_bundle = prepare_split(y, families, test_ratio=test_ratio, seed=seed)
    return split_bundle.test_idx, f"recomputed(split_indices_grouped, seed={seed}, test_ratio={test_ratio})"


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    import torch

    torch.set_num_threads(max(1, args.threads))

    started = time.time()
    samples = load_manifest(Path(args.manifest) if args.manifest else None)
    cache = load_feature_cache(Path(args.cache_dir))
    # manifest 可能被其它工作流追加样本（本工作流不修改 manifest）。缓存行按 sha256
    # 对齐回 manifest，而不是要求两边行数/顺序完全一致——旧缓存因此仍然可评估。
    manifest_by_sha = {s.sha256: i for i, s in enumerate(samples)}
    missing = [str(sha) for sha in cache["sha256"] if str(sha) not in manifest_by_sha]
    if missing:
        raise SystemExit(
            f"特征缓存里有 {len(missing)} 条样本不在 manifest（例如 {missing[0]}），"
            "请用当前 manifest 重新运行 tools/train_vision.py 重建缓存"
        )
    rows = [manifest_by_sha[str(sha)] for sha in cache["sha256"]]
    if list(cache["sha256"]) != [samples[i].sha256 for i in rows]:
        raise SystemExit("缓存 sha256 与 manifest 对齐失败")
    if len(samples) != len(rows):
        print(f"[清单] manifest {len(samples)} 条，特征缓存 {len(rows)} 条"
              f"（缓存构建于 manifest 扩增前，按 sha256 对齐，只评估缓存覆盖的样本）")
    cache_meta = cache_summary(Path(args.cache_dir))

    detector = VisionDetector.load(args.model, args.meta)
    meta = detector.meta
    model_spec = (meta.get("feature_spec") or {}).get("version")
    cache_spec = (cache_meta.get("spec") or {}).get("version") or cache_meta.get("feature_version")
    if model_spec and cache_spec and model_spec != cache_spec:
        raise SystemExit(f"特征版本不匹配：模型 {model_spec} vs 缓存 {cache_spec}")

    y = np.asarray([samples[i].label for i in rows]).astype(int)
    families = np.asarray([samples[i].family for i in rows])
    locators = [samples[i].locator for i in rows]
    test_idx, split_source = _resolve_test_indices(meta, samples, y, families)
    # manifest 行号 -> 缓存行号（正常情况下是恒等映射）
    row_of = {m: c for c, m in enumerate(rows)}
    test_cache_idx = np.asarray([row_of[int(i)] for i in test_idx], dtype=np.int64)
    threshold = float(meta.get("threshold", 0.5))

    print(f"[模型] {args.model}  特征版本 {model_spec or '?'}  参数 {meta.get('parameter_count', 0) / 1e6:.2f}M")
    print(f"[测试集] {len(test_idx)} 条（恶意 {int(y[test_idx].sum())} / 良性 {int(len(test_idx) - y[test_idx].sum())}）"
          f"  来源 {split_source}  阈值(验证集) {threshold:.4f}")

    scores = detector.predict_cache(cache, test_cache_idx, batch_size=args.batch)
    y_test = y[test_idx]
    metrics = binary_summary(y_test, scores, threshold)
    print(f"[指标] AUC {metrics['auc']:.4f}  "
          f"recall@FPR<=0.1% {metrics['recall_at_fpr_0.1pct']:.4f}  "
          f"FPR@recall>=95% {metrics['fpr_at_recall_95pct']:.4f}")
    for key in ("confusion@0.5", "confusion@threshold"):
        c = metrics[key]
        print(f"  {key:<20} thr={c['threshold']:.4f}  TP={c['tp']:>4} FP={c['fp']:>4} FN={c['fn']:>4} TN={c['tn']:>4}  "
              f"recall={c['recall']:.4f}  FPR={c['fpr']:.4f}  precision={c['precision']:.4f}")

    # ---- 低误报工作点：阈值只在验证集上按目标 FPR 选，再原样拿到测试集 ----
    cfg = meta.get("config") or {}
    split_info = meta.get("split") or {}
    # 训练时保存了验证集 sha 列表就直接复用（manifest 被并行工作流扩增后，
    # 重新 prepare_split 会得到不同的验证集，工作点就不可比了）。
    val_sha = split_info.get("val_sha256")
    if val_sha:
        try:
            val_idx = np.asarray([manifest_by_sha[str(sha)] for sha in val_sha], dtype=np.int64)
            val_source = "meta.split.val_sha256"
        except KeyError:
            val_idx = None
    else:
        val_idx = None
    if val_idx is None:
        val_split = prepare_split(
            y,
            families,
            test_ratio=float(cfg.get("test_ratio", 0.2)),
            val_ratio=float(cfg.get("val_ratio", 0.15)),
            limit_per_class=int(split_info.get("limit_per_class", 0) or 0),
            seed=int(cfg.get("seed", 20261114)),
        )
        val_idx = val_split.val_idx
        val_source = "recomputed"
    val_cache_idx = np.asarray([row_of[int(i)] for i in val_idx], dtype=np.int64)
    val_scores = detector.predict_cache(cache, val_cache_idx, batch_size=args.batch)
    val_benign = val_scores[y[val_idx] == 0]
    sorted_benign = np.sort(val_benign)[::-1]

    def threshold_at_fpr(target: float) -> float:
        """在验证良性分数上取「允许 target 比例误报」的最小阈值。"""
        allowed = int(np.floor(target * len(sorted_benign)))
        if allowed >= len(sorted_benign):
            return float(sorted_benign[-1])
        return float(np.nextafter(sorted_benign[allowed], np.inf))

    operating_points: list[dict] = []
    print(f"[工作点] 验证集 n={len(val_idx)}（良性 {len(val_benign)}，FPR 粒度 {1 / max(1, len(val_benign)) * 100:.2f}%）"
          f"  来源 {val_source}")
    for target in (0.001, 0.005, 0.01, 0.02, 0.05):
        thr = threshold_at_fpr(target)
        val_pred = val_scores >= thr
        val_fpr = float(val_pred[y[val_idx] == 0].mean())
        val_recall = float(val_pred[y[val_idx] == 1].mean())
        test_pred = scores >= thr
        point = {
            "target_fpr": float(target),
            "threshold": thr,
            "val_fpr": val_fpr,
            "val_recall": val_recall,
            "test_recall": float(test_pred[y_test == 1].mean()),
            "test_fpr": float(test_pred[y_test == 0].mean()),
            "test_tp": int((test_pred & (y_test == 1)).sum()),
            "test_fp": int((test_pred & (y_test == 0)).sum()),
        }
        operating_points.append(point)
        print(f"  目标FPR<={target * 100:.1f}% thr={thr:.4f}  val FPR={val_fpr:.4f} recall={val_recall:.4f}  "
              f"→ test recall={point['test_recall']:.4f} FPR={point['test_fpr']:.4f} (TP {point['test_tp']}/FP {point['test_fp']})")

    # ---- 按家族召回（只统计测试集里出现的恶意家族）----
    fam_rows: list[dict] = []
    for fam in sorted({str(f) for f in families[test_idx][y_test == 1]}):
        mask = (families[test_idx] == fam) & (y_test == 1)
        if not mask.any():
            continue
        s = scores[mask]
        fam_rows.append(
            {
                "family": fam,
                "n": int(mask.sum()),
                "recall@0.5": float((s >= 0.5).mean()),
                "recall@threshold": float((s >= threshold).mean()),
                "score_mean": float(s.mean()),
                "score_min": float(s.min()),
                "score_max": float(s.max()),
            }
        )
    fam_rows.sort(key=lambda r: (r["recall@threshold"], -r["n"]))
    n_fam_full = sum(1 for r in fam_rows if r["recall@threshold"] >= 1.0)
    print(f"[家族] 测试集留出 {len(fam_rows)} 个家族，阈值下召回 100% 的 {n_fam_full} 个；"
          f"平均召回 {np.mean([r['recall@threshold'] for r in fam_rows]) if fam_rows else 0:.4f}")
    for row in fam_rows[:12]:
        print(f"  {row['family'][:34]:<34} n={row['n']:>3}  recall@thr={row['recall@threshold']:.3f}  "
              f"score_mean={row['score_mean']:.3f}")

    # ---- 误判样例 ----
    false_pos = []
    false_neg = []
    for local_i, score in enumerate(scores):
        gi = int(test_idx[local_i])
        row = {
            "score": float(score),
            "family": str(families[gi]),
            "label": int(y_test[local_i]),
            "locator": locators[gi],
        }
        if y_test[local_i] == 0 and score >= 0.5:
            false_pos.append(row)
        elif y_test[local_i] == 1 and score < 0.5:
            false_neg.append(row)
    false_pos.sort(key=lambda r: -r["score"])
    false_neg.sort(key=lambda r: r["score"])
    print(f"[误判] 良性误报 {len(false_pos)} 条 / 恶意漏检 {len(false_neg)} 条（阈值 0.5）")
    for row in false_pos[: args.limit_report]:
        print(f"  FP {row['score']:.4f}  {row['locator']}")
    for row in false_neg[: args.limit_report]:
        print(f"  FN {row['score']:.4f}  {row['family']:<24} {row['locator']}")

    # ---- ONNX 一致性复验（全测试集，不只是抽样）----
    parity: dict | None = None
    onnx_ok = False
    onnx_latency: dict | None = None
    onnx_path = Path(args.onnx)
    print(f"[推理后端] detector.backend={detector.backend}（production 默认 ONNX，失败回退 torch）")
    if onnx_path.exists():
        parity = check_onnx_consistency(detector, onnx_path, cache, test_cache_idx, batch_size=32)
        onnx_ok = parity["max_abs_diff"] < 1e-3
        print(f"[ONNX] {onnx_path}  n={parity['n']}  max_abs_diff={parity['max_abs_diff']:.3e}  "
              f"max_rel_diff={parity['max_rel_diff']:.3e}  {'PASS' if onnx_ok else 'FAIL'}")
        onnx_latency = measure_onnx_latency(onnx_path, cache, test_cache_idx, intra_threads=1)
        print(f"[ONNX] batch=1 推理 mean={onnx_latency.get('mean_ms')}ms  p50={onnx_latency.get('p50_ms')}ms  "
              f"p95={onnx_latency.get('p95_ms')}ms  (n={onnx_latency.get('n')})")
    else:
        print(f"[ONNX] 缺失：{onnx_path}（先运行 tools/train_vision.py）")

    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "model": str(args.model),
        "feature_spec": meta.get("feature_spec"),
        "model_config": meta.get("model_cfg") or meta.get("config"),
        "threshold": threshold,
        "split_source": split_source,
        "held_out_families": (meta.get("split") or {}).get("held_out_families"),
        "sample_counts": {
            "test": int(len(test_idx)),
            "test_malicious": int(y_test.sum()),
            "test_benign": int(len(test_idx) - y_test.sum()),
        },
        "metrics": metrics,
        "operating_points": operating_points,
        "per_family": fam_rows,
        "misclassified": {
            "false_positives": false_pos,
            "false_negatives": false_neg,
        },
        "onnx_parity": parity,
        "onnx_ok": onnx_ok,
        "onnx_latency": onnx_latency,
        "backend": detector.backend,
        "seconds": round(time.time() - started, 1),
    }
    save_json(report, args.out)
    print(f"[报告] {args.out}  用时 {report['seconds']}s")

    return 0 if (onnx_ok or not onnx_path.exists()) else 1


if __name__ == "__main__":
    raise SystemExit(main())

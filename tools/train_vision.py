"""训练 DreamAV 多模态视觉模型（Bitremal 工作流）。

用法（Windows / 项目根目录）::

    .venv\\Scripts\\python.exe tools\\train_vision.py
    .venv\\Scripts\\python.exe tools\\train_vision.py --epochs 10 --limit 1200
    .venv\\Scripts\\python.exe tools\\train_vision.py --manifest data/corpus/manifest.csv --out data/models/vision

流程：manifest → 四路特征缓存（data/cache/vision/features.npz）→ 家族隔离切分
（复用 dreamav.pipeline.split_indices_grouped）→ 训练 → 测试集指标 → ONNX 导出
+ onnxruntime 一致性校验。日志同时写入 data/cache/vision/train.log。

``--limit N``：训练池**每类**最多 N 条（恶意 / 良性各自），0 = 全量；测试集不受
影响，始终是完整的家族隔离测试集。小规模试跑时用来把单轮耗时压下来。
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np

from dreamav.config import CACHE_DIR, MODELS_DIR, ensure_dirs
from dreamav.data.corpus import load_manifest, summarize
from dreamav.vision.bitremal import parameter_count
from dreamav.vision.dataset import build_feature_cache
from dreamav.vision.train import (
    DEFAULT_TRAIN_CFG,
    Tee,
    binary_summary,
    check_onnx_consistency,
    export_onnx,
    measure_onnx_latency,
    predict_rows,
    prepare_split,
    save_json,
    train_model,
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="训练 Bitremal 多模态视觉检测模型")
    p.add_argument("--manifest", default=None, help="样本清单路径（默认 data/corpus/manifest.csv）")
    p.add_argument("--epochs", type=int, default=10, help="最大训练轮数")
    p.add_argument("--limit", type=int, default=0, help="训练池每类最多 N 条（0=全量）")
    p.add_argument("--out", default=str(MODELS_DIR / "vision"), help="模型输出目录")
    p.add_argument("--cache-dir", default=str(CACHE_DIR / "vision"), help="四路特征缓存目录")
    p.add_argument("--batch", type=int, default=64, help="批大小")
    p.add_argument("--lr", type=float, default=1e-3, help="初始学习率")
    p.add_argument("--weight-decay", type=float, default=1e-4, help="AdamW 权重衰减")
    p.add_argument("--dropout", type=float, default=0.1, help="各分支/融合头 dropout（注入 model cfg）")
    p.add_argument("--threads", type=int, default=8, help="torch CPU 线程数（实测 8 比 14 稳）")
    p.add_argument("--workers", type=int, default=6, help="特征缓存提取进程数")
    p.add_argument("--test-ratio", type=float, default=0.2, help="家族隔离测试集比例")
    p.add_argument("--seed", type=int, default=20261114, help="随机种子")
    p.add_argument("--opset", type=int, default=17, help="ONNX opset")
    p.add_argument("--rebuild-cache", action="store_true", help="强制重新提取四路特征")
    p.add_argument("--patience", type=int, default=3, help="验证 AUC 早停耐心")
    p.add_argument("--min-epochs", type=int, default=3, help="早停前至少训练轮数")
    p.add_argument("--tag", default="", help="本次运行的标签（写进日志/报告，不覆盖模型）")
    # ---- 容量（默认 = v17 的 628k 结构；放大用这些参数）----
    p.add_argument("--fusion-dim", type=int, default=128, help="融合层 embed_dim（默认 128）")
    p.add_argument("--fusion-token-dim", type=int, default=128, help="融合层 token_dim（默认 128）")
    p.add_argument("--fusion-depth", type=int, default=1, help="融合 transformer 层数（默认 1）")
    p.add_argument("--fusion-heads", type=int, default=4, help="融合 transformer 头数（默认 4）")
    p.add_argument("--branch-mlp-ratio", type=float, default=2.0,
                   help="raw/asm 分支 MLP 扩增比（v17=2.0；放大到 3.0/4.0）")
    p.add_argument("--fusion-mlp-ratio", type=float, default=2.0,
                   help="融合层 MLP 扩增比（默认 2.0）")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    ensure_dirs()
    cache_dir = Path(args.cache_dir)
    out_dir = Path(args.out)
    cache_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = cache_dir / "train.log"
    log = Tee(log_path)
    started_all = time.time()

    log("=" * 78)
    log(f"DreamAV Bitremal 视觉模型训练  {time.strftime('%Y-%m-%d %H:%M:%S')}  tag={args.tag or '-'}")
    log(f"manifest={args.manifest or 'default'}  epochs={args.epochs}  limit={args.limit}  "
        f"batch={args.batch}  lr={args.lr}  threads={args.threads}  workers={args.workers}")
    log(f"cache_dir={cache_dir}  out={out_dir}")
    log("=" * 78)

    samples = load_manifest(Path(args.manifest) if args.manifest else None)
    counts = summarize(samples)
    log(f"[语料] {counts['total']} 条（恶意 {counts['malicious']} / 良性 {counts['benign']}，恶意家族 {counts['families']} 个）")

    cache = build_feature_cache(samples, cache_dir, force=args.rebuild_cache, workers=args.workers, verbose=False)
    log(f"[缓存] {'复用' if cache.get('reused') else '新提取'}  "
        f"raw={cache['raw'].shape} asm={cache['asm'].shape} entropy={cache['entropy'].shape} imports={cache['imports'].shape}  "
        f"耗时 {cache.get('seconds', 0)}s  失败 {cache.get('failed', 0)} 条")

    y = np.asarray(cache["label"]).astype(int)
    families = np.asarray([s.family for s in samples])
    # 缓存行序与 manifest 一一对应；显式校验，错位是最难查的灾难
    assert list(cache["sha256"]) == [s.sha256 for s in samples], "缓存样本顺序与 manifest 不一致"

    split = prepare_split(
        y,
        families,
        samples=samples,
        test_ratio=args.test_ratio,
        limit_per_class=args.limit,
        seed=args.seed,
    )
    info = split.info
    log(f"[切分] 家族隔离：留出 {len(info['held_out_families'])} 个家族 {info['held_out_families']}")
    log(f"[切分] fit={info['n_fit']}（恶意 {info['fit_malicious']}，家族 {info['families_fit']}）  "
        f"val={info['n_val']}（恶意 {info['val_malicious']}）  "
        f"test={info['n_test']}（恶意 {info['test_malicious']}，家族 {info['families_test']}）")
    if args.limit:
        log(f"[切分] 已按 --limit {args.limit}/类 截断训练池（测试集不受影响）")

    train_cfg = {
        **DEFAULT_TRAIN_CFG,
        "epochs": args.epochs,
        "batch_size": args.batch,
        "lr": args.lr,
        "weight_decay": args.weight_decay,
        "threads": args.threads,
        "seed": args.seed,
        "test_ratio": args.test_ratio,
        "patience": args.patience,
        "min_epochs": args.min_epochs,
        "model": {
            "raw": {"dropout": args.dropout, "mlp_ratio": args.branch_mlp_ratio},
            "asm": {"dropout": args.dropout, "mlp_ratio": args.branch_mlp_ratio},
            "fusion": {
                "dropout": args.dropout,
                "embed_dim": args.fusion_dim,
                "token_dim": args.fusion_token_dim,
                "depth": args.fusion_depth,
                "heads": args.fusion_heads,
                "mlp_ratio": args.fusion_mlp_ratio,
            },
        },
    }
    detector, history, summary = train_model(cache, split, train_cfg, log=log)

    # ---- 家族隔离测试集 ----
    test_scores = predict_rows(detector.net, cache, split.test_idx, batch_size=128)
    threshold = float(detector.meta["threshold"])
    test_metrics = binary_summary(y[split.test_idx], test_scores, threshold)
    log("")
    log(f"[测试集 · 家族隔离] n={test_metrics['n']} 恶意={test_metrics['positives']} 良性={test_metrics['negatives']}")
    log(f"  AUC {test_metrics['auc']:.4f}  recall@FPR<=0.1% {test_metrics['recall_at_fpr_0.1pct']:.4f}  "
        f"FPR@recall>=95% {test_metrics['fpr_at_recall_95pct']:.4f}")
    log(f"  阈值 0.5 混淆矩阵: {test_metrics['confusion@0.5']}")
    log(f"  验证阈值 {threshold:.4f} 混淆矩阵: {test_metrics['confusion@threshold']}")

    # ---- 保存模型 ----
    detector.meta.update(
        {
            "test": test_metrics,
            "parameter_count": int(parameter_count(detector.net)),
            "threshold": threshold,
        }
    )
    model_path = out_dir / "bitremal.pt"
    meta_path = out_dir / "bitremal.meta.json"
    detector.save(model_path, meta_path)
    log(f"[模型] 已保存 {model_path}（{detector.meta['parameter_count'] / 1e6:.2f}M 参数）")
    log(f"[模型] 元数据 {meta_path}")

    # ---- ONNX ----
    onnx_path = out_dir / "bitremal.onnx"
    try:
        export_onnx(detector, onnx_path, opset=args.opset)
        log(f"[ONNX] 导出 {onnx_path}（opset {args.opset}，{onnx_path.stat().st_size / 1e6:.1f} MB）")
    except Exception as exc:  # 导出失败要如实报，不掩盖
        log(f"[ONNX] 导出失败: {type(exc).__name__}: {exc}")
        onnx_path = None  # type: ignore[assignment]

    parity: dict | None = None
    latency: dict | None = None
    if onnx_path is not None:
        # 用真实测试集前 64 条做一致性校验（不是随机张量）
        probe_rows = split.test_idx[:64]
        parity = check_onnx_consistency(detector, onnx_path, cache, probe_rows, batch_size=16)
        log(f"[ONNX] onnxruntime vs torch: n={parity['n']}  max_abs_diff={parity['max_abs_diff']:.3e}  "
            f"max_rel_diff={parity['max_rel_diff']:.3e}  "
            f"{'PASS' if parity['max_abs_diff'] < 1e-3 else 'FAIL'}")
        # 单样本 ORT 推理延迟（真实测试集前 200 条，batch=1）
        latency = measure_onnx_latency(onnx_path, cache, split.test_idx, intra_threads=1)
        log(f"[ONNX] batch=1 推理 mean={latency.get('mean_ms')}ms  p50={latency.get('p50_ms')}ms  "
            f"p95={latency.get('p95_ms')}ms  (intra_op_threads=1, n={latency.get('n')})")
        detector.meta["onnx"] = {
            **parity,
            "opset": args.opset,
            "path": str(onnx_path),
            "inference_ms": latency,
        }
        save_json(detector.meta, meta_path)

    # ---- 运行记录 ----
    run_info = {
        "tag": args.tag,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(started_all)),
        "wall_seconds": round(time.time() - started_all, 1),
        "args": vars(args),
        "split": info,
        "summary": summary,
        "test": test_metrics,
        "onnx_parity": parity,
        "history": history,
        "cache": {
            "reused": cache.get("reused"),
            "seconds": cache.get("seconds"),
            "failed": cache.get("failed"),
        },
    }
    save_json(run_info, out_dir / "train_history.json")
    save_json({"split": info, "config": train_cfg, "history": history}, out_dir / "split.json")

    log("")
    log(f"[完成] 总耗时 {run_info['wall_seconds'] / 60:.1f} 分钟；最佳 epoch {summary['best_epoch']}；"
        f"epoch 均值 {summary['mean_epoch_seconds']}s")
    log(f"  测试 AUC={test_metrics['auc']:.4f}  recall@0.5={test_metrics['confusion@0.5']['recall']:.4f}  "
        f"FPR@0.5={test_metrics['confusion@0.5']['fpr']:.4f}")
    if parity:
        log(f"  ONNX max_abs_diff={parity['max_abs_diff']:.3e} (<1e-3)")
    log(f"  历史 {out_dir / 'train_history.json'}")
    log(f"  日志 {log_path}")
    log("=" * 78)
    log.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

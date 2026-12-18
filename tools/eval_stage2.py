"""Stage-2 级联纠错层的真实对照评估（基座 vs Stage-2）。

纪律：**这个脚本是测试集唯一入口**。阈值来自 ``meta.json``（训练阶段只在家族隔离
验证集上选过），本脚本不调任何参数、不按测试结果重选阈值。

输出
----
``data/models/stage2/eval_stage2.json``：全部数字、混淆矩阵、切片、Top 误报/漏检、
逐种子稳定性、消融、单样本推理耗时。
终端同时打印一张便于写文档的对照表。

用法::

    .venv\\Scripts\\python.exe tools\\eval_stage2.py
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Sequence

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import numpy as np  # noqa: E402

from dreamav.config import REPORTS_DIR  # noqa: E402
from dreamav.data.corpus import load_manifest, read_sample  # noqa: E402
from dreamav.models.metrics import evaluate  # noqa: E402
from dreamav.models.stage2 import (  # noqa: E402
    BASE_FEATURE_NAMES,
    CONTENT_DIM,
    CONTENT_FEATURE_NAMES,
    PE_SUBSET_NAMES,
    Stage2Corrector,
    assemble_features,
    base_features,
    content_features,
    pe_subset,
)

BASE_THRESHOLD = 0.75
SUSPICIOUS_THRESHOLD = 0.35
TOP_N = 10


def load_base_scores(path: Path) -> dict[str, dict[str, float | None]]:
    out: dict[str, dict[str, float | None]] = {}
    with path.open("r", newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            out[row["sha256"]] = {
                "fused": float(row["score"]) if row.get("score") not in ("", None) else None,
                "tree": float(row["tree"]) if row.get("tree") not in ("", None) else None,
                "cnn": float(row["cnn"]) if row.get("cnn") not in ("", None) else None,
                "vision": float(row["vision"]) if row.get("vision") not in ("", None) else None,
            }
    return out


def _brief(summary, threshold: float | None = None) -> str:
    thr = summary.threshold if threshold is None else threshold
    return (
        f"thr={thr:.4f} AUC={summary.auc:.5f} AP={summary.average_precision:.5f} "
        f"F1={summary.f1:.4f} recall={summary.recall:.4f} prec={summary.precision:.4f} "
        f"FP={summary.fp} FN={summary.fn} TN={summary.tn} TP={summary.tp}"
    )


def eval_method(
    y: np.ndarray,
    scores: np.ndarray,
    idx: np.ndarray,
    threshold: float,
) -> dict[str, Any]:
    summary = evaluate(y[idx], scores[idx], threshold)
    return summary.to_dict()


def top_errors(
    kind: str,
    idx: np.ndarray,
    y: np.ndarray,
    scores: np.ndarray,
    threshold: float,
    locators: Sequence[str],
    families: Sequence[str],
    base: np.ndarray,
    tree: np.ndarray,
    cnn: np.ndarray,
    limit: int = TOP_N,
) -> list[dict[str, Any]]:
    """kind=fp: 良性被判恶意；kind=fn: 恶意被判安全。"""
    picked: list[int] = []
    for i in idx:
        positive = bool(y[i] == 1)
        flagged = bool(scores[i] >= threshold)
        if kind == "fp" and (not positive) and flagged:
            picked.append(int(i))
        elif kind == "fn" and positive and not flagged:
            picked.append(int(i))
    picked.sort(key=lambda i: scores[i], reverse=(kind == "fp"))
    rows = []
    for i in picked[:limit]:
        rows.append(
            {
                "locator": str(locators[i]),
                "family": str(families[i]),
                "label": int(y[i]),
                "stage2": round(float(scores[i]), 6),
                "base_fused": round(float(base[i]), 6),
                "tree": round(float(tree[i]), 6) if np.isfinite(tree[i]) else None,
                "cnn": round(float(cnn[i]), 6),
            }
        )
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description="评估 Stage-2 级联纠错层")
    parser.add_argument("--out-dir", default=str(PROJECT_ROOT / "data" / "models" / "stage2"))
    parser.add_argument("--scores", default=str(REPORTS_DIR / "manifest_scores_v5.csv"))
    parser.add_argument("--json-out", default="")
    parser.add_argument("--md-out", default="")
    parser.add_argument("--skip-test", action="store_true", help="调试用：不打印/不评估测试集切片")
    parser.add_argument("--timing-samples", type=int, default=40)
    args = parser.parse_args()

    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass

    out_dir = Path(args.out_dir)
    started_all = time.perf_counter()

    # ---- 载入模型与缓存 ----
    load_started = time.perf_counter()
    corrector = Stage2Corrector.load(out_dir)
    load_seconds = time.perf_counter() - load_started
    meta = corrector.meta
    features_path = out_dir / "features_stage2.npz"
    if not features_path.exists():
        raise FileNotFoundError(f"缺少特征缓存 {features_path}（先运行 tools/train_stage2.py）")
    cached = np.load(features_path, allow_pickle=False)
    if str(cached["fingerprint"]) != meta.data_fingerprint:
        raise RuntimeError(
            f"特征缓存指纹 {str(cached['fingerprint'])} 与模型 {meta.data_fingerprint} 不一致，"
            "拒绝评估（防止用旧特征评新模型）"
        )
    y = np.asarray(cached["y"], dtype=np.int64)
    sha = [str(s) for s in cached["sha"]]
    families = [str(s) for s in cached["family"]]
    locators = [str(s) for s in cached["locator"]]
    base_matrix = np.asarray(cached["base"], dtype=np.float32)
    pe_subset_matrix = np.asarray(cached["pe_subset"], dtype=np.float32)
    content = np.asarray(cached["content"], dtype=np.float32)
    split = {
        "fit": np.asarray(cached["split_fit"], dtype=int),
        "val": np.asarray(cached["split_val"], dtype=int),
        "test": np.asarray(cached["split_test"], dtype=int),
        "seen": np.asarray(cached["split_seen"], dtype=int),
    }
    n = len(y)
    print(f"[eval] 样本 {n}（恶意 {int(y.sum())} / 良性 {int(n - y.sum())}），"
          f"测试 {len(split['test'])}（恶意 {int(y[split['test']].sum())}），"
          f"验证 {len(split['val'])}，训练 {len(split['fit'])}，训练族内留出 {len(split['seen'])}")
    print(f"[eval] 模型 {len(corrector.boosters)} 个 / 特征 {meta.feature_dim} 维 / "
          f"加载 {load_seconds * 1000:.1f} ms")

    # ---- 基座分数 ----
    scores = load_base_scores(Path(args.scores))
    if any(s not in scores for s in sha):
        raise RuntimeError("基座分数文件与特征缓存 sha 不一致")
    fused = np.asarray([float(scores[s]["fused"]) for s in sha], dtype=np.float64)
    tree = np.asarray(
        [float(scores[s]["tree"]) if scores[s]["tree"] is not None else np.nan for s in sha],
        dtype=np.float64,
    )
    cnn = np.asarray([float(scores[s]["cnn"]) for s in sha], dtype=np.float64)

    # ---- Stage-2 分数（3 seed 均值）----
    stage2 = corrector.predict_batch(
        [scores[s] for s in sha],
        content,
        pe_subset_matrix=pe_subset_matrix,
    )
    # 逐种子
    seed_probs: dict[str, np.ndarray] = {}
    feature_names = list(BASE_FEATURE_NAMES) + list(PE_SUBSET_NAMES) + list(CONTENT_FEATURE_NAMES)
    X_all = np.concatenate(
        [np.stack([base_features(scores[s]) for s in sha]), pe_subset_matrix, content], axis=1
    )
    for booster, seed in zip(corrector.boosters, meta.seeds or list(range(len(corrector.boosters)))):
        seed_probs[str(seed)] = np.asarray(booster.predict(X_all), dtype=np.float64).ravel()

    # ---- 消融分数 ----
    ablation_scores: dict[str, np.ndarray] = {}
    ablation_thresholds: dict[str, float] = {}
    for name, info in (meta.ablation or {}).items():
        import lightgbm as lgb

        models = [lgb.Booster(model_file=p) for p in info.get("model_paths", [])]
        if not models:
            continue
        if name == "base_only":
            Xa = X_all[:, : len(BASE_FEATURE_NAMES)]
        else:
            Xa = X_all[:, len(BASE_FEATURE_NAMES) :]
        probs = np.zeros(n, dtype=np.float64)
        for booster in models:
            probs += np.asarray(booster.predict(Xa), dtype=np.float64).ravel()
        ablation_scores[name] = probs / len(models)
        ablation_thresholds[name] = float(info["threshold"])

    # ---- 评测 ----
    methods: dict[str, dict[str, Any]] = {}
    methods["base_at_075"] = {"scores": fused, "threshold": BASE_THRESHOLD, "kind": "base"}
    base_thr_f1 = float(getattr(meta, "base_threshold_f1_on_val", 0.0) or 0.0)
    if not base_thr_f1:
        # 兼容旧 meta：用与 Stage-2 相同的 F1 扫描在 val 上重算（不碰测试集）
        base_thr_f1 = _best_f1_threshold(y[split["val"]], fused[split["val"]])
    methods["base_at_val_f1_threshold"] = {
        "scores": fused, "threshold": base_thr_f1, "kind": "base"
    }
    methods["base_at_035_detect"] = {"scores": fused, "threshold": SUSPICIOUS_THRESHOLD, "kind": "base"}
    methods["stage2_at_f1_threshold"] = {
        "scores": stage2, "threshold": float(meta.threshold), "kind": "stage2"
    }
    methods["stage2_at_075"] = {"scores": stage2, "threshold": BASE_THRESHOLD, "kind": "stage2"}
    methods["stage2_at_matched_fp"] = {
        "scores": stage2, "threshold": float(meta.threshold_matched_fp), "kind": "stage2"
    }
    for name, probs in ablation_scores.items():
        methods[f"stage2_ablation_{name}"] = {
            "scores": probs, "threshold": ablation_thresholds[name], "kind": "ablation"
        }

    slice_names = ["val", "test", "seen", "fit"]
    if args.skip_test:
        slice_names = ["val", "seen", "fit"]
    result_slices: dict[str, Any] = {}
    for slice_name in slice_names:
        idx = split[slice_name]
        rows: dict[str, Any] = {}
        for method_name, spec in methods.items():
            rows[method_name] = eval_method(y, spec["scores"], idx, spec["threshold"])
        # 逐种子稳定性：每个种子在 val 上各自按 F1 选阈值，再看同一测试切片。
        # 不能把 3-seed 均值阈值套给单种子——各种子的概率尺度不同（实测 seed 3
        # 会因此把全部良性判成正例，F1 0.36 纯属阈值错配，不是模型坏了）。
        per_seed = {}
        for seed, probs in seed_probs.items():
            seed_thr = _best_f1_threshold(y[split["val"]], probs[split["val"]])
            summary = evaluate(y[idx], probs[idx], seed_thr)
            per_seed[seed] = {
                "threshold_on_val": seed_thr,
                "auc": summary.auc,
                "f1": summary.f1,
                "recall": summary.recall,
                "fp": summary.fp,
            }
        result_slices[slice_name] = {
            "n": int(len(idx)),
            "positives": int(y[idx].sum()),
            "negatives": int(len(idx) - y[idx].sum()),
            "methods": rows,
            "stage2_per_seed": per_seed,
        }

    # ---- 对照表 ----
    print("\n" + "=" * 100)
    print("基座 vs Stage-2（同一测试集：家族隔离留出）")
    print("=" * 100)
    for slice_name in slice_names:
        if slice_name in ("test",) and args.skip_test:
            continue
        info = result_slices[slice_name]
        print(f"\n[{slice_name}] n={info['n']}（恶意 {info['positives']} / 良性 {info['negatives']}）")
        for method_name in (
            "base_at_075",
            "base_at_val_f1_threshold",
            "base_at_035_detect",
            "stage2_at_f1_threshold",
            "stage2_at_075",
            "stage2_at_matched_fp",
        ):
            m = info["methods"][method_name]
            print(f"  {method_name:28s} " + _brief_summary(m))

    # ---- Top 误报 / 漏检（测试集：基座 vs Stage-2）----
    top: dict[str, Any] = {}
    if not args.skip_test:
        test_idx = split["test"]
        top["base_fp"] = top_errors(
            "fp", test_idx, y, fused, BASE_THRESHOLD, locators, families, fused, tree, cnn
        )
        top["base_fn"] = top_errors(
            "fn", test_idx, y, fused, BASE_THRESHOLD, locators, families, fused, tree, cnn
        )
        top["stage2_fp"] = top_errors(
            "fp", test_idx, y, stage2, float(meta.threshold), locators, families, fused, tree, cnn
        )
        top["stage2_fn"] = top_errors(
            "fn", test_idx, y, stage2, float(meta.threshold), locators, families, fused, tree, cnn
        )
        print("\n[测试集] 基座误报 Top10：")
        for row in top["base_fp"]:
            print(f"  {row['base_fused']:.4f} tree={row['tree']} cnn={row['cnn']:.4f} {row['family']}: {row['locator']}")
        print("[测试集] Stage-2 误报 Top10：")
        for row in top["stage2_fp"]:
            print(f"  {row['stage2']:.4f} base={row['base_fused']:.4f} {row['family']}: {row['locator']}")
        print("[测试集] 基座漏检 Top10：")
        for row in top["base_fn"]:
            print(f"  {row['base_fused']:.4f} tree={row['tree']} cnn={row['cnn']:.4f} {row['family']}: {row['locator']}")
        print("[测试集] Stage-2 漏检 Top10：")
        for row in top["stage2_fn"]:
            print(f"  {row['stage2']:.4f} base={row['base_fused']:.4f} {row['family']}: {row['locator']}")

    # ---- 测试集交叉表：谁找回了谁的漏检 ----
    overlap: dict[str, Any] | None = None
    if not args.skip_test:
        test_idx = split["test"]
        base_pred = fused[test_idx] >= BASE_THRESHOLD
        s2_pred = stage2[test_idx] >= float(meta.threshold)
        yy = y[test_idx]
        overlap = {
            "n": int(len(test_idx)),
            "positives": int(yy.sum()),
            "base_detected": int(((yy == 1) & base_pred).sum()),
            "stage2_detected": int(((yy == 1) & s2_pred).sum()),
            "base_fn_recovered_by_stage2": int(((yy == 1) & (~base_pred) & s2_pred).sum()),
            "base_tp_lost_by_stage2": int(((yy == 1) & base_pred & (~s2_pred)).sum()),
            "both_fn": int(((yy == 1) & (~base_pred) & (~s2_pred)).sum()),
            "base_fp": int(((yy == 0) & base_pred).sum()),
            "stage2_fp": int(((yy == 0) & s2_pred).sum()),
            "stage2_fp_new": int(((yy == 0) & (~base_pred) & s2_pred).sum()),
        }
        print("\n[测试集] 交叉表：" + json.dumps(overlap, ensure_ascii=False))

    # ---- 分家族（测试集）----
    family_rows: list[dict[str, Any]] = []
    if not args.skip_test:
        test_idx = split["test"]
        mal_families = sorted({families[i] for i in test_idx if y[i] == 1})
        for family in mal_families:
            idx = np.asarray([i for i in test_idx if families[i] == family], dtype=int)
            if len(idx) == 0:
                continue
            base_hit = int(((fused[idx] >= BASE_THRESHOLD) & (y[idx] == 1)).sum())
            s2_hit = int(((stage2[idx] >= float(meta.threshold)) & (y[idx] == 1)).sum())
            base_fp = int(((fused[idx] >= BASE_THRESHOLD) & (y[idx] == 0)).sum())
            s2_fp = int(((stage2[idx] >= float(meta.threshold)) & (y[idx] == 0)).sum())
            family_rows.append(
                {
                    "family": family,
                    "n": int(len(idx)),
                    "base_hit": base_hit,
                    "stage2_hit": s2_hit,
                    "delta_hit": s2_hit - base_hit,
                    "base_fp": base_fp,
                    "stage2_fp": s2_fp,
                }
            )
        family_rows.sort(key=lambda r: (r["delta_hit"], r["n"]), reverse=True)

    # ---- 过拟合诊断 ----
    test_m = result_slices.get("test", {}).get("methods", {})
    seen_m = result_slices["seen"]["methods"]
    fit_m = result_slices["fit"]["methods"]
    val_m = result_slices["val"]["methods"]

    def _delta(a: dict[str, Any], b: dict[str, Any], key: str) -> float:
        return float(a[key]) - float(b[key])

    diagnostics: dict[str, Any] = {
        # 生产口径：基座固定 0.75
        "stage2_gain_vs_base075_test_recall": _delta(test_m["stage2_at_f1_threshold"], test_m["base_at_075"], "recall")
        if test_m
        else None,
        "stage2_gain_vs_base075_test_f1": _delta(test_m["stage2_at_f1_threshold"], test_m["base_at_075"], "f1")
        if test_m
        else None,
        "stage2_gain_vs_base075_test_fp": int(test_m["stage2_at_f1_threshold"]["fp"])
        - int(test_m["base_at_075"]["fp"])
        if test_m
        else None,
        # 公平口径：两者都在 val 上按 F1 选阈值，再看同一测试集
        "stage2_gain_vs_baseValF1_test_recall": _delta(
            test_m["stage2_at_f1_threshold"], test_m["base_at_val_f1_threshold"], "recall"
        )
        if test_m
        else None,
        "stage2_gain_vs_baseValF1_test_f1": _delta(
            test_m["stage2_at_f1_threshold"], test_m["base_at_val_f1_threshold"], "f1"
        )
        if test_m
        else None,
        "stage2_gain_vs_baseValF1_test_fp": int(test_m["stage2_at_f1_threshold"]["fp"])
        - int(test_m["base_at_val_f1_threshold"]["fp"])
        if test_m
        else None,
        "stage2_auc_test_minus_base_auc_test": _delta(
            test_m["stage2_at_f1_threshold"], test_m["base_at_075"], "auc"
        )
        if test_m
        else None,
        # 泛化 vs 拟合：Stage-2 在 seen（训练族内留出）/fit（样本内）/test（留出族）
        "stage2_gain_vs_base075_seen_recall": _delta(
            seen_m["stage2_at_f1_threshold"], seen_m["base_at_075"], "recall"
        ),
        "stage2_gain_vs_base075_fit_recall": _delta(
            fit_m["stage2_at_f1_threshold"], fit_m["base_at_075"], "recall"
        ),
        "stage2_recall_fit_minus_test": _delta(
            fit_m["stage2_at_f1_threshold"], test_m["stage2_at_f1_threshold"], "recall"
        )
        if test_m
        else None,
        "stage2_recall_seen_minus_test": _delta(
            seen_m["stage2_at_f1_threshold"], test_m["stage2_at_f1_threshold"], "recall"
        )
        if test_m
        else None,
        "stage2_recall_val_minus_test": _delta(
            val_m["stage2_at_f1_threshold"], test_m["stage2_at_f1_threshold"], "recall"
        )
        if test_m
        else None,
        "base_auc_fit_minus_test": _delta(fit_m["base_at_075"], test_m["base_at_075"], "auc")
        if test_m
        else None,
        "stage2_auc_fit_minus_test": _delta(
            fit_m["stage2_at_f1_threshold"], test_m["stage2_at_f1_threshold"], "auc"
        )
        if test_m
        else None,
        # 消融：收益来自基座分数重标定还是内容特征
        "base_only_ablation_gain_vs_base075_test_f1": _delta(
            test_m["stage2_ablation_base_only"], test_m["base_at_075"], "f1"
        )
        if test_m and "stage2_ablation_base_only" in test_m
        else None,
        "content_only_ablation_gain_vs_base075_test_f1": _delta(
            test_m["stage2_ablation_content_only"], test_m["base_at_075"], "f1"
        )
        if test_m and "stage2_ablation_content_only" in test_m
        else None,
        "full_minus_base_only_test_f1": _delta(
            test_m["stage2_at_f1_threshold"], test_m["stage2_ablation_base_only"], "f1"
        )
        if test_m and "stage2_ablation_base_only" in test_m
        else None,
        "full_minus_content_only_test_f1": _delta(
            test_m["stage2_at_f1_threshold"], test_m["stage2_ablation_content_only"], "f1"
        )
        if test_m and "stage2_ablation_content_only" in test_m
        else None,
    }

    # ---- 推理耗时 ----
    sample_idx = int(split["test"][0]) if len(split["test"]) else 0
    one_base = scores[sha[sample_idx]]
    one_content = content[sample_idx]
    one_pe = pe_subset_matrix[sample_idx]
    # 预热
    for _ in range(5):
        corrector.predict(one_base, one_content, pe_subset_vector=one_pe)
    repeats = 200
    started = time.perf_counter()
    for _ in range(repeats):
        score = corrector.predict(one_base, one_content, pe_subset_vector=one_pe)
    single_ms = (time.perf_counter() - started) * 1000.0 / repeats
    started = time.perf_counter()
    assembled = corrector.predict_batch(
        [scores[s] for s in sha], content, pe_subset_matrix=pe_subset_matrix
    )
    batch_seconds = time.perf_counter() - started
    # 内容特征提取耗时（真实样本，含读盘）；从清单补齐 zip 样本的读取方式
    timing_idx = split["test"][: args.timing_samples] if len(split["test"]) else split["val"][: args.timing_samples]
    extract_times: list[float] = []
    read_times: list[float] = []
    from dreamav.data.corpus import load_manifest

    manifest = {s.sha256: s for s in load_manifest()}
    for i in timing_idx:
        sample = manifest.get(sha[i])
        if sample is None:
            continue
        started = time.perf_counter()
        data = read_sample(sample, max_bytes=80 * 1024 * 1024)
        read_times.append((time.perf_counter() - started) * 1000.0)
        started = time.perf_counter()
        content_features(data, full_size=sample.size)
        extract_times.append((time.perf_counter() - started) * 1000.0)
    timing = {
        "model_load_ms": round(load_seconds * 1000.0, 2),
        "single_inference_ms": round(single_ms, 3),
        "single_inference_note": "特征已就绪（33 维基座派生 + 325 维 PE 子集 + 138 维内容）；"
        "3-seed LightGBM 均值；不含内容特征提取与读盘",
        "batch_per_sample_ms": round(batch_seconds * 1000.0 / max(1, n), 3),
        "content_extract_median_ms": round(statistics.median(extract_times), 2) if extract_times else None,
        "content_extract_mean_ms": round(statistics.mean(extract_times), 2) if extract_times else None,
        "read_median_ms": round(statistics.median(read_times), 2) if read_times else None,
        "timing_samples": len(extract_times),
        "total_eval_seconds": round(time.perf_counter() - started_all, 1),
    }
    print("\n[耗时] " + json.dumps(timing, ensure_ascii=False))

    # ---- 输出 JSON ----
    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "stage2_version": meta.version,
        "data_fingerprint": meta.data_fingerprint,
        "thresholds": {
            "base_malicious": BASE_THRESHOLD,
            "base_suspicious": SUSPICIOUS_THRESHOLD,
            "base_val_f1": base_thr_f1,
            "stage2_f1": meta.threshold,
            "stage2_matched_fp": meta.threshold_matched_fp,
            "ablations": ablation_thresholds,
        },
        "slices": result_slices,
        "top_errors": top,
        "test_detection_overlap": overlap,
        "per_family_test": family_rows,
        "diagnostics": diagnostics,
        "timing": timing,
        "meta_split_counts": meta.__dict__.get("train_config", {}),
        "feature_importance_top25": (meta.feature_importance or [])[:25],
        "per_seed_metrics_test": result_slices.get("test", {}).get("stage2_per_seed", {}),
    }
    json_path = Path(args.json_out) if args.json_out else out_dir / "eval_stage2.json"
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[eval] 结果 -> {json_path}")

    # ---- 诊断摘要（写文档时直接引用，但数字全部来自上面 JSON）----
    print("\n[诊断] 过拟合 / 泛化：")
    for key, value in diagnostics.items():
        print(f"  {key}: {value}")

    return 0


def _best_f1_threshold(y_true: np.ndarray, scores: np.ndarray) -> float:
    y_true = np.asarray(y_true).astype(int)
    scores = np.asarray(scores, dtype=np.float64)
    total_pos = int(y_true.sum())
    if total_pos == 0 or total_pos == len(y_true):
        return 0.5
    order = np.argsort(scores, kind="mergesort")
    sorted_scores = scores[order]
    cum_pos = np.cumsum(y_true[order])
    n = len(sorted_scores)
    best = (-1.0, 0.5)
    for thr in np.unique(sorted_scores):
        idx = int(np.searchsorted(sorted_scores, thr, side="left"))
        tp = total_pos - int(cum_pos[idx - 1]) if idx > 0 else total_pos
        fp = (n - idx) - tp
        fn = total_pos - tp
        f1 = 2.0 * tp / max(1, 2 * tp + fp + fn)
        if f1 > best[0]:
            best = (f1, float(thr))
    return best[1]


def _brief_summary(m: dict[str, Any]) -> str:
    return (
        f"thr={m['threshold']:.4f} AUC={m['auc']:.5f} F1={m['f1']:.4f} "
        f"recall={m['recall']:.4f} FP={m['fp']} FN={m['fn']} "
        f"TN={m['tn']} TP={m['tp']}"
    )


if __name__ == "__main__":
    raise SystemExit(main())

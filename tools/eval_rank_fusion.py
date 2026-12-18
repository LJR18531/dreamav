"""V6 混合秩融合评估：概率加权（现状）vs 秩平均（rank fusion）vs 秩平均+单引擎最优。

为什么要做这个实验
------------------
文献（2026 Scientific Reports 的 GT-Former × LightGBM 研究）报告：低 FPR 操作点下
LightGBM 是最强单模型（0.1% FPR 时 TPR 90.0%），而「秩平均融合」把挑战集检测率
从 63.2% 提到 68.8%（1% FPR）、新家族从 89.1% 提到 91.8%。这套结论是否适用于
DreamAV 的 tree/cnn/vision/knn 四路分数，必须在本机真实分数上验证，而不是假设。

协议（关键，防止用测试集调参）
-----------------------------
1. **真实打分**：用当前部署的三个模型（tree_lgbm 202 棵树 / malconv / bitremal）
   对 ``data/cache/features.npz`` 的 8,433 条样本逐样本真实扫描，拿到 tree/cnn/vision
   原始分（关闭 YARA/哈希/解包短路，强制 CNN 与视觉分支都跑，保证四路分数齐全）。
   kNN 分数用**训练家族子集**重建的索引查询（排除自身），不读取生产索引里含
   留出家族的部分。结果缓存到 ``data/reports/rank_fusion_engine_scores.csv``。
2. **阈值只在训练侧选**：所有 FPR 阈值（0.1%/0.5%/1%）都由**校准侧良性样本**
   的分位数给出，测试侧只用来算 TPR / 实际 FPR。
3. 两种评估单元：
   - ``overall``：8,433 条全量，重复 N 次随机分层 50/50 校准/评测切分，报 mean±sd；
   - ``new_family``：用 ``dreamav.pipeline.split_indices_grouped(seed=20261114)`` 预注册的
     留出家族（44 个家族 / 1,687 条）作为评测集，校准侧只用训练家族的 6,746 条，
     零标签泄漏。生产树模型正是在这个切分上训练的（meta: n_train 6,746 / n_valid 1,687），
     因此该子集对 tree 是真正的「没见过的新家族」；CNN/视觉是更早用各自
     家族隔离切分训练的（见报告中的 per-engine 覆盖说明）。

输出
----
- data/reports/rank_fusion_engine_scores.csv  逐样本四路原始分（真实运行）
- data/reports/rank_fusion_scores.csv         逐样本各融合方案分数
- data/reports/rank_fusion_report.json        全部指标 + 数据覆盖 + 相关性 + 结论
- data/reports/rank_fusion_v6_eval.log        运行日志

用法
----
    .venv\\Scripts\\python.exe tools\\eval_rank_fusion.py [--force-scan] [--workers 10] [--repeats 8]
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

REPORTS_DIR = PROJECT_ROOT / "data" / "reports"
MANIFEST = PROJECT_ROOT / "data" / "corpus" / "manifest.csv"
FEATURE_CACHE = PROJECT_ROOT / "data" / "cache" / "features.npz"
ENGINE_SCORES_CSV = REPORTS_DIR / "rank_fusion_engine_scores.csv"
SAMPLE_SCORES_CSV = REPORTS_DIR / "rank_fusion_scores.csv"
REPORT_JSON = REPORTS_DIR / "rank_fusion_report.json"
LOG_PATH = REPORTS_DIR / "rank_fusion_v6_eval.log"

TARGET_FPRS = (0.001, 0.005, 0.01)
KNN_K = 5
KNN_PCA = 128
SPLIT_SEED = 20261114
SPLIT_TEST_RATIO = 0.2
ENGINE_KEYS = ("tree", "cnn", "vision", "knn")
META_KEYS = ("best_engine", "calib_engine_auc")

_LOG_LINES: list[str] = []


def log(msg: str) -> None:
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    _LOG_LINES.append(line)


def flush_log() -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    LOG_PATH.write_text("\n".join(_LOG_LINES) + "\n", encoding="utf-8")


def _fmt(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (float, np.floating)):
        # 17 位有效数字保证 float64 往返无损：视觉分支的 logit 校准会把高分压到
        # 1-1e-11 量级，若只存 8 位小数会被四舍五入成 1.0，导致 0.1% FPR 阈值退化。
        return f"{float(value):.17g}"
    return str(value)


def _num(value) -> float:
    try:
        if value in ("", None):
            return float("nan")
        return float(value)
    except (TypeError, ValueError):
        return float("nan")


# ------------------------------------------------------------------ 数据装载
def load_manifest() -> dict[str, dict]:
    with MANIFEST.open(newline="", encoding="utf-8") as fh:
        return {row["sha256"]: row for row in csv.DictReader(fh)}


def load_feature_cache() -> tuple[np.ndarray, np.ndarray, list[str], list[str], np.ndarray]:
    arr = np.load(FEATURE_CACHE, allow_pickle=True)
    X = arr["X"].astype(np.float32)
    y = arr["y"].astype(np.int8)
    sha = [str(s) for s in arr["sha"]]
    families = [str(f) for f in arr["families"]]
    ok = arr["ok"].astype(bool) if "ok" in arr.files else np.ones(len(sha), dtype=bool)
    return X, y, sha, families, ok


# ------------------------------------------------------- 真实引擎打分（多进程）
_ENGINE = None


def _init_engine() -> None:
    """每个子进程只初始化一次扫描器：关掉短路组件，强制四路模型都跑。"""
    global _ENGINE
    from dreamav.config import load_config
    from dreamav.scan.engine import ScanEngine

    cfg = load_config()
    cfg.set("cache.enabled", False)              # 不写判定磁盘缓存（只读评估）
    cfg.set("knn.enabled", False)                # kNN 由本脚本用训练家族索引重算
    cfg.set("fusion.vision_weight", 0.3)         # 视觉分支只在权重>0 时才跑
    cfg.set("fusion.cnn_skip_below_tree", -1.0)  # 禁止「树分很低就跳过 CNN」
    cfg.set("vision.mode", "always")
    _ENGINE = ScanEngine(
        cfg,
        use_hashes=False,
        use_yara=False,
        use_packers=False,
        use_enzyme=False,
        use_vision=True,
    )


def _scan_item(item: dict) -> dict:
    from dreamav.data.corpus import Sample, read_sample

    base = {
        "sha256": item["sha256"],
        "label": item["label"],
        "family": item["family"],
        "locator": item["locator"],
    }
    try:
        sample = Sample(
            sha256=item["sha256"],
            label=int(item["label"]),
            size=int(item["size"]),
            family=item["family"],
            kind=item["kind"],
            locator=item["locator"],
        )
        data = read_sample(sample, max_bytes=64 * 1024 * 1024)
        result = _ENGINE.scan_bytes(data, label=item["locator"], size_hint=int(item["size"]))
        engines = result.engines or {}
        base.update(
            tree=engines.get("tree"),
            cnn=engines.get("cnn"),
            vision=engines.get("vision"),
            vision_raw=engines.get("vision_raw"),
            verdict=result.verdict.value,
            engine_score=round(float(result.score), 6),
            elapsed_ms=round(float(result.elapsed_ms), 2),
            error="",
        )
    except Exception as exc:  # 单样本失败不能拖垮整批
        base.update(tree=None, cnn=None, vision=None, vision_raw=None, verdict="error",
                    engine_score=None, elapsed_ms=None,
                    error=f"{type(exc).__name__}: {exc}"[:200])
    return base


def collect_engine_scores(
    X: np.ndarray,
    y: np.ndarray,
    sha: list[str],
    families: list[str],
    manifest: dict[str, dict],
    *,
    force: bool = False,
    workers: int = 10,
) -> list[dict]:
    """对特征缓存的每一条样本做一次真实扫描，返回逐样本 tree/cnn/vision 原始分。"""
    if ENGINE_SCORES_CSV.exists() and not force:
        with ENGINE_SCORES_CSV.open(newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        if len(rows) == len(sha) and {r["sha256"] for r in rows} == set(sha):
            log(f"命中引擎分数缓存 {ENGINE_SCORES_CSV.name}（{len(rows)} 条），跳过重复扫描")
            return rows
        log("引擎分数缓存不完整，重新真实扫描")

    items: list[dict] = []
    skipped = 0
    for i, s in enumerate(sha):
        m = manifest.get(s)
        if m is None:
            skipped += 1
            continue
        items.append(
            {
                "sha256": s,
                "label": int(y[i]),
                "family": families[i],
                "size": int(m["size"]),
                "kind": m["kind"],
                "locator": m["locator"],
            }
        )
    log(f"开始真实扫描 {len(items)} 条样本（{workers} 进程；manifest 缺失跳过 {skipped} 条）...")
    started = time.time()
    rows: list[dict] = []
    with ProcessPoolExecutor(max_workers=workers, initializer=_init_engine) as pool:
        done = 0
        for row in pool.map(_scan_item, items, chunksize=8):
            rows.append(row)
            done += 1
            if done % 1000 == 0:
                log(f"  扫描进度 {done}/{len(items)}，已用 {time.time() - started:.0f}s")
    elapsed = time.time() - started
    rows.sort(key=lambda r: r["sha256"])
    with ENGINE_SCORES_CSV.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=["sha256", "label", "family", "locator", "tree", "cnn", "vision",
                        "vision_raw", "verdict", "engine_score", "elapsed_ms", "error"],
        )
        writer.writeheader()
        for row in rows:
            writer.writerow({k: _fmt(row.get(k)) for k in writer.fieldnames})
    log(f"真实扫描完成：{len(rows)} 条，耗时 {elapsed:.1f}s（{len(rows) / max(elapsed, 1e-9):.1f} 样本/秒）")
    log(f"分数缓存 -> {ENGINE_SCORES_CSV}")
    return rows


# ------------------------------------------------------------- kNN 检索证据分
def compute_knn_scores(
    X: np.ndarray,
    y: np.ndarray,
    sha: list[str],
    train_mask: np.ndarray,
    ok: np.ndarray,
    *,
    k: int = KNN_K,
    pca_dim: int = KNN_PCA,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """用「训练家族」子集建 PCA+kNN 索引，查询全部样本；排除自身后取 top-k 恶意占比。

    返回 (mal_ratio, sim_weighted_ratio, top_similarity)，长度与 X 行数一致。
    索引只含训练家族样本：留出家族查询是真正的「没见过家族检索」；训练家族样本
    查询时排除自身 sha，避免自匹配泄漏。
    """
    from sklearn.decomposition import PCA

    train_idx = np.where(train_mask & ok)[0]
    log(f"kNN 索引：训练家族 {len(train_idx)} 条，PCA {pca_dim} 维；查询全部 {len(X)} 条")
    mean = X[train_idx].mean(axis=0, keepdims=True)
    std = X[train_idx].std(axis=0, keepdims=True) + 1e-6
    Xn_train = (X[train_idx] - mean) / std
    pca = PCA(n_components=min(pca_dim, Xn_train.shape[1]), random_state=0)
    Z_train = pca.fit_transform(Xn_train).astype(np.float32)
    log(f"kNN PCA 解释方差 {float(pca.explained_variance_ratio_.sum()):.4f}")

    def _l2(a: np.ndarray) -> np.ndarray:
        n = np.linalg.norm(a, axis=1, keepdims=True)
        return a / np.maximum(n, 1e-9)

    Z_train_n = _l2(Z_train)
    y_train = y[train_idx]
    train_sha_index = {sha[i]: j for j, i in enumerate(train_idx)}

    n = len(X)
    mal_ratio = np.full(n, np.nan, dtype=np.float32)
    sim_ratio = np.full(n, np.nan, dtype=np.float32)
    top_sim = np.full(n, np.nan, dtype=np.float32)
    kk = min(k, len(train_idx))
    chunk = 1024
    for start in range(0, n, chunk):
        stop = min(n, start + chunk)
        Xq = (X[start:stop] - mean) / std
        Zq = _l2(pca.transform(Xq).astype(np.float32))
        sims = Zq @ Z_train_n.T  # (m, n_train)
        kth = min(kk, sims.shape[1] - 1)
        top = np.argpartition(-sims, kth, axis=1)[:, : min(kk + 1, sims.shape[1])]
        rows = np.arange(stop - start)[:, None]
        top_sims = sims[rows, top]
        order = np.argsort(-top_sims, axis=1)
        top = top[rows, order]
        top_sims = top_sims[rows, order]
        for r in range(stop - start):
            i = start + r
            if not ok[i]:
                continue
            self_j = train_sha_index.get(sha[i], -1)
            cols = top[r]
            sim_row = top_sims[r]
            keep = cols != self_j
            cols = cols[keep][:kk]
            sim_row = sim_row[keep][:kk]
            if len(cols) == 0:
                continue
            labels = y_train[cols].astype(np.float32)
            mal_ratio[i] = float(labels.mean())
            w = np.maximum(sim_row, 0.0)
            sim_ratio[i] = float((labels * w).sum() / max(w.sum(), 1e-9))
            top_sim[i] = float(sim_row[0])
    return mal_ratio, sim_ratio, top_sim


# ------------------------------------------------------------------- 指标工具
def wilson_ci(k: int, n: int, z: float = 1.96) -> list[float]:
    if n <= 0:
        return [float("nan"), float("nan")]
    p = k / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(max(p * (1 - p) / n + z * z / (4 * n * n), 0.0)) / denom
    return [max(0.0, centre - half), min(1.0, centre + half)]


def roc_auc(y: np.ndarray, score: np.ndarray) -> float | None:
    from sklearn.metrics import roc_auc_score

    score = np.asarray(score, dtype=np.float64)
    finite = np.isfinite(score)
    if finite.sum() == 0 or len(np.unique(y[finite])) < 2:
        return None
    return float(roc_auc_score(y[finite], score[finite]))


def threshold_at_fpr(benign_scores: np.ndarray, target_fpr: float) -> float | None:
    """阈值只从训练/校准侧良性分位数选；返回使经验 FPR<=target 的分位点。"""
    benign_scores = np.asarray(benign_scores, dtype=np.float64)
    benign_scores = benign_scores[np.isfinite(benign_scores)]
    if len(benign_scores) == 0:
        return None
    return float(np.quantile(benign_scores, 1.0 - target_fpr, method="higher"))


def metrics_with_thresholds(
    y: np.ndarray,
    score: np.ndarray,
    benign_calib_scores: np.ndarray,
    targets: tuple[float, ...] = TARGET_FPRS,
) -> dict:
    """给定评测侧标签/分数 + 校准侧良性分数，产出 AUC 与各 FPR 操作点 TPR。"""
    y = np.asarray(y)
    score = np.asarray(score, dtype=np.float64)
    out: dict = {
        "n": int(len(y)),
        "n_pos": int((y == 1).sum()),
        "n_neg": int((y == 0).sum()),
        "auc": roc_auc(y, score),
        "operating_points": {},
    }
    for target in targets:
        thr = threshold_at_fpr(benign_calib_scores, target)
        if thr is None:
            out["operating_points"][f"{target:.3f}"] = None
            continue
        pred = score > thr
        tp = int((pred & (y == 1)).sum())
        fp = int((pred & (y == 0)).sum())
        n_pos, n_neg = out["n_pos"], out["n_neg"]
        out["operating_points"][f"{target:.3f}"] = {
            "threshold": thr,
            "tpr": tp / n_pos if n_pos else None,
            "fpr": fp / n_neg if n_neg else None,
            "tp": tp,
            "fp": fp,
            "n_pos": n_pos,
            "n_neg": n_neg,
            "tpr_ci95": wilson_ci(tp, n_pos),
        }
    return out


# --------------------------------------------------------------- 秩变换/融合
def fit_ecdf(scores: np.ndarray) -> np.ndarray:
    values = np.asarray(scores, dtype=np.float64)
    return np.sort(values[np.isfinite(values)])


def ecdf_transform(ref: np.ndarray, scores: np.ndarray) -> np.ndarray:
    """把分数映射到校准集经验分布的分位数（无监督变换，不看标签）。"""
    if len(ref) == 0:
        return np.full(len(scores), np.nan)
    return np.searchsorted(ref, np.asarray(scores, dtype=np.float64), side="right") / len(ref)


def build_fusions(
    scores: dict[str, np.ndarray],
    y: np.ndarray,
    calib_mask: np.ndarray,
    *,
    production_weighted: np.ndarray,
    production_fuse_score: np.ndarray,
) -> tuple[dict[str, np.ndarray], dict]:
    """构造所有待比较的融合分。秩变换只用校准侧（calib_mask）拟合 ECDF。"""
    calib = np.asarray(calib_mask, dtype=bool)
    quantiles: dict[str, np.ndarray] = {}
    for key in ENGINE_KEYS:
        ref = fit_ecdf(scores[key][calib])
        quantiles[key] = ecdf_transform(ref, scores[key])

    def _mean(keys: tuple[str, ...]) -> np.ndarray:
        return np.mean(np.vstack([quantiles[k] for k in keys]), axis=0)

    # 「单引擎最优」：在校准侧按 AUC 选最强单引擎（不看测试标签）
    calib_auc: dict[str, float] = {}
    for key in ENGINE_KEYS:
        sub_s = scores[key][calib]
        calib_auc[key] = roc_auc(y[calib], sub_s) or 0.0
    best_engine = max(calib_auc, key=calib_auc.get)
    q_best = quantiles[best_engine]

    rank_avg4 = _mean(ENGINE_KEYS)
    rank_avg3 = _mean(("tree", "cnn", "knn"))
    equal4_prob = np.mean(np.vstack([scores[k] for k in ENGINE_KEYS]), axis=0)

    methods = {
        "production_weighted": production_weighted,
        "production_fuse": production_fuse_score,
        "equal4_prob": equal4_prob,
        "rank_avg4": rank_avg4,
        "rank_avg3_no_vision": rank_avg3,
        "rank_avg4_blend_best": 0.5 * rank_avg4 + 0.5 * q_best,
        "rank_avg4_max_best": np.maximum(rank_avg4, q_best),
    }
    return methods, {"best_engine": best_engine, "calib_engine_auc": calib_auc}


def _method_metrics(
    y: np.ndarray,
    score: np.ndarray,
    calib_mask: np.ndarray,
    eval_mask: np.ndarray,
    targets: tuple[float, ...],
) -> dict:
    eval_idx = np.where(eval_mask)[0]
    calib_benign = score[calib_mask & (y == 0)]
    return metrics_with_thresholds(y[eval_idx], score[eval_idx], calib_benign, targets)


def repeated_protocol(
    y: np.ndarray,
    score_builder,
    targets: tuple[float, ...],
    *,
    repeats: int,
    seed: int = SPLIT_SEED,
    calib_fraction: float = 0.5,
) -> dict:
    """重复随机分层切分：校准侧选阈值，评测侧算指标，报 mean±sd。"""
    rng = np.random.default_rng(seed)
    pos_idx = np.where(y == 1)[0]
    neg_idx = np.where(y == 0)[0]
    per_method: dict[str, dict] = {}
    best_engine_counts: dict[str, int] = {}

    for _ in range(repeats):
        rng.shuffle(pos_idx)
        rng.shuffle(neg_idx)
        n_pos_calib = int(round(len(pos_idx) * calib_fraction))
        n_neg_calib = int(round(len(neg_idx) * calib_fraction))
        calib = np.zeros(len(y), dtype=bool)
        calib[pos_idx[:n_pos_calib]] = True
        calib[neg_idx[:n_neg_calib]] = True
        eval_mask = ~calib
        methods, info = score_builder(calib)
        best_engine_counts[info["best_engine"]] = best_engine_counts.get(info["best_engine"], 0) + 1
        for name, score in methods.items():
            bucket = per_method.setdefault(name, {"auc": [], "op": {t: [] for t in targets}})
            metrics = _method_metrics(y, score, calib, eval_mask, targets)
            if metrics["auc"] is not None:
                bucket["auc"].append(metrics["auc"])
            for t in targets:
                op = metrics["operating_points"].get(f"{t:.3f}")
                if op:
                    bucket["op"][t].append(op)

    summary: dict[str, dict] = {}
    for name, bucket in per_method.items():
        aucs = np.asarray(bucket["auc"], dtype=np.float64)
        entry = {
            "auc_mean": float(aucs.mean()) if len(aucs) else None,
            "auc_std": float(aucs.std(ddof=0)) if len(aucs) else None,
            "repeats": int(len(aucs)),
            "operating_points": {},
        }
        for t in targets:
            ops = bucket["op"][t]
            if not ops:
                continue
            tprs = np.asarray([o["tpr"] for o in ops], dtype=np.float64)
            fprs = np.asarray([o["fpr"] for o in ops], dtype=np.float64)
            tps = np.asarray([o["tp"] for o in ops], dtype=np.float64)
            n_pos = np.asarray([o["n_pos"] for o in ops], dtype=np.float64)
            entry["operating_points"][f"{t:.3f}"] = {
                "tpr_mean": float(tprs.mean()),
                "tpr_std": float(tprs.std(ddof=0)),
                "fpr_mean": float(fprs.mean()),
                "tp_mean": float(tps.mean()),
                "n_pos_mean": float(n_pos.mean()),
            }
        summary[name] = entry
    summary["_best_engine_chosen"] = best_engine_counts
    return summary


def new_family_protocol(
    y: np.ndarray,
    train_mask: np.ndarray,
    held_mask: np.ndarray,
    score_builder,
    targets: tuple[float, ...],
) -> dict:
    """预注册留出家族集：校准只用训练家族，评测只用留出家族。

    两种定阈口径都落盘：
    - ``methods``（严格训练侧定阈）：阈值来自训练家族良性分。部署时阈值只能这样
      从历史良性校准，所以这组数字反映「阈值迁移」的真实后果（树模型对训练良性
      过拟合→分位点偏低→留出良性实际 FPR 会超标，报告里同时给实际 FPR）。
    - ``methods_matched_fpr``（评测集良性定阈，文献口径）：阈值来自留出家族良性分，
      使各方法在同一实际 FPR 上可比；不使用任何恶意标签，因此不是「用测试集调参」，
      但确实用了评测良性分布，只用于跨方法公平比较，结论以 AUC（无阈值）为主。
    """
    methods, info = score_builder(train_mask)
    eval_idx = np.where(held_mask)[0]
    benign_eval_scores = {name: score[held_mask & (y == 0)] for name, score in methods.items()}
    out: dict[str, object] = {
        "n_eval": int(held_mask.sum()),
        "n_pos": int(y[eval_idx].sum()),
        "n_neg": int((y[eval_idx] == 0).sum()),
        "calib_benign_n": int((train_mask & (y == 0)).sum()),
        "eval_benign_n": int((held_mask & (y == 0)).sum()),
        "best_engine": info["best_engine"],
        "calib_engine_auc": info["calib_engine_auc"],
        "methods": {},
        "methods_matched_fpr": {},
    }
    for name, score in methods.items():
        calib_benign_scores = score[train_mask & (y == 0)]
        out["methods"][name] = metrics_with_thresholds(
            y[eval_idx], score[eval_idx], calib_benign_scores, targets)
        out["methods_matched_fpr"][name] = metrics_with_thresholds(
            y[eval_idx], score[eval_idx], benign_eval_scores[name], targets)
    return out


def _op_value(table: dict, method: str, target: str, key: str):
    entry = table.get(method)
    if not entry:
        return None
    op = entry.get("operating_points", {}).get(target)
    return op.get(key) if op else None


# ---------------------------------------------------------------------- 主流程
def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--force-scan", action="store_true", help="忽略缓存重新真实扫描")
    parser.add_argument("--workers", type=int, default=10)
    parser.add_argument("--repeats", type=int, default=8)
    parser.add_argument("--knn-pca", type=int, default=KNN_PCA)
    args = parser.parse_args()

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    log("=" * 78)
    log("V6 混合秩融合评估开始")
    log("=" * 78)

    # 0. 数据装载
    X, y, sha, families, ok = load_feature_cache()
    manifest = load_manifest()
    log(f"特征缓存：{X.shape[0]} 条 / {X.shape[1]} 维，恶意 {int(y.sum())}，"
        f"良性 {int((y == 0).sum())}，PE 解析成功 {int(ok.sum())}；manifest {len(manifest)} 条")

    from dreamav.pipeline import split_indices_grouped

    families_arr = np.asarray(families)
    train_idx, test_idx, held_out = split_indices_grouped(
        y, families_arr, SPLIT_TEST_RATIO, SPLIT_SEED)
    train_mask = np.zeros(len(y), dtype=bool)
    train_mask[train_idx] = True
    held_mask = np.zeros(len(y), dtype=bool)
    held_mask[test_idx] = True
    log(f"预注册家族隔离切分：训练家族 {len(train_idx)} 条 / 留出家族 {len(test_idx)} 条"
        f"（{len(held_out)} 个家族，留出恶意 {int(y[test_idx].sum())}）")

    # 1. 真实四路分数
    engine_rows = collect_engine_scores(X, y, sha, families, manifest,
                                        force=args.force_scan, workers=args.workers)
    by_sha = {r["sha256"]: r for r in engine_rows}
    tree = np.array([_num(by_sha[s].get("tree")) for s in sha], dtype=np.float64)
    cnn = np.array([_num(by_sha[s].get("cnn")) for s in sha], dtype=np.float64)
    vision = np.array([_num(by_sha[s].get("vision")) for s in sha], dtype=np.float64)
    errors = [by_sha[s].get("error", "") for s in sha]
    log(f"引擎分数完整度：tree {int(np.isfinite(tree).sum())} / cnn {int(np.isfinite(cnn).sum())} / "
        f"vision {int(np.isfinite(vision).sum())}（共 {len(sha)}）")

    # 2. kNN 分数（训练家族建索引，排除自身）
    knn_ratio, knn_sim, knn_top = compute_knn_scores(
        X, y, sha, train_mask, ok, k=KNN_K, pca_dim=args.knn_pca)
    log(f"kNN 分数完整度：{int(np.isfinite(knn_ratio).sum())} / {len(sha)}")

    # 生产融合基线：engine 的 fuse()（tree 0.8 / cnn 0.2，生产 vision_weight=0）
    from dreamav.models.fusion import fuse

    production_weighted = np.full(len(y), np.nan)
    production_fuse = np.full(len(y), np.nan)
    for i in range(len(y)):
        t = float(tree[i]) if math.isfinite(tree[i]) else None
        c = float(cnn[i]) if math.isfinite(cnn[i]) else None
        if t is None and c is None:
            continue
        production_fuse[i] = fuse(t, c, tree_weight=0.8, cnn_weight=0.2, vision_weight=0.0).score
        parts, weights = [], []
        if t is not None:
            parts.append(t)
            weights.append(0.8)
        if c is not None:
            parts.append(c)
            weights.append(0.2)
        production_weighted[i] = float(np.average(parts, weights=weights))

    # 3. 参与融合评估的样本：四路分数齐全
    required = np.isfinite(tree) & np.isfinite(cnn) & np.isfinite(vision) & np.isfinite(knn_ratio)
    complete_n = int(required.sum())
    log(f"四路分数齐全样本：{complete_n}/{len(y)}（缺失 {len(y) - complete_n}）")
    missing_detail = {
        "tree_missing": int((~np.isfinite(tree)).sum()),
        "cnn_missing": int((~np.isfinite(cnn)).sum()),
        "vision_missing": int((~np.isfinite(vision)).sum()),
        "knn_missing": int((~np.isfinite(knn_ratio)).sum()),
        "all_required_missing": int((~required).sum()),
        "error_samples": int(sum(1 for e in errors if e)),
    }

    # 4. QA：与既有真实评分 CSV 对齐（只做一致性核对，不混用）
    qa: dict[str, dict] = {}

    def _qa_against_csv(path: Path, columns: tuple[str, ...]) -> dict:
        if not path.exists():
            return {"note": f"{path.name} 不存在，跳过"}
        with path.open(newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        index = {r["sha256"]: r for r in rows}
        out = {"csv_rows": len(rows), "overlap": len(set(index) & set(sha)), "engines": {}}
        sources = {"tree": tree, "cnn": cnn, "vision": vision}
        for col in columns:
            pairs = []
            for i, s in enumerate(sha):
                row = index.get(s)
                if row is None or col not in row:
                    continue
                ours = sources[col][i]
                theirs = _num(row[col])
                if math.isfinite(ours) and math.isfinite(theirs):
                    pairs.append((ours, theirs))
            if len(pairs) >= 3:
                a = np.asarray([p[0] for p in pairs])
                b = np.asarray([p[1] for p in pairs])
                diff = np.abs(a - b)
                from scipy.stats import spearmanr

                rho = float(spearmanr(a, b).statistic)
                out["engines"][col] = {
                    "n": int(len(pairs)),
                    "median_abs_diff": float(np.median(diff)),
                    "p95_abs_diff": float(np.percentile(diff, 95)),
                    "max_abs_diff": float(diff.max()),
                    "spearman": rho,
                }
            else:
                out["engines"][col] = {"n": len(pairs), "note": "重叠不足"}
        return out

    qa["vs_v7_21k"] = _qa_against_csv(REPORTS_DIR / "manifest_scores_v7_21k.csv",
                                      ("tree", "cnn"))
    qa["vs_v6_all_models"] = _qa_against_csv(REPORTS_DIR / "manifest_scores_v6_all_models.csv",
                                             ("tree", "cnn", "vision"))
    for name, info in qa.items():
        if "engines" not in info:
            log(f"QA {name}: {info.get('note')}")
            continue
        log(f"QA {name}: CSV {info['csv_rows']} 行 / 与缓存重叠 {info['overlap']} 条；" +
            "；".join(f"{k}:n={v.get('n')} 中位差={v.get('median_abs_diff', 'n/a')}"
                     for k, v in info["engines"].items()))

    # 5. 融合比较（只保留四路齐全样本）
    keep = np.where(required)[0]
    y_keep = y[keep]
    train_keep = train_mask[keep]
    held_keep = held_mask[keep]

    def _score_builder_keep(calib_mask_keep: np.ndarray):
        sub = {
            "tree": tree[keep],
            "cnn": cnn[keep],
            "vision": vision[keep],
            "knn": knn_ratio[keep],
        }
        return build_fusions(
            sub,
            y_keep,
            calib_mask_keep,
            production_weighted=production_weighted[keep],
            production_fuse_score=production_fuse[keep],
        )

    def _single_builder(calib_mask_keep: np.ndarray):
        methods = {k: {"tree": tree[keep], "cnn": cnn[keep], "vision": vision[keep],
                       "knn": knn_ratio[keep]}[k] for k in ENGINE_KEYS}
        return methods, {"best_engine": "n/a", "calib_engine_auc": {}}

    # 5a. 单引擎基准（同一协议，原始分）
    single_repeated = repeated_protocol(y_keep, _single_builder, TARGET_FPRS,
                                        repeats=args.repeats)
    single_new_family = new_family_protocol(y_keep, train_keep, held_keep,
                                            _single_builder, TARGET_FPRS)

    # 5b. 融合方案
    repeated = repeated_protocol(y_keep, _score_builder_keep, TARGET_FPRS,
                                 repeats=args.repeats)
    fusion_new_family = new_family_protocol(y_keep, train_keep, held_keep,
                                            _score_builder_keep, TARGET_FPRS)

    # 5c. 固定业务阈值（生产 0.75/0.35）召回参考
    fixed = {}
    fixed_scores, _ = _score_builder_keep(train_keep)
    for name in ("production_weighted", "production_fuse", "rank_avg4",
                 "rank_avg4_blend_best", "rank_avg4_max_best"):
        score_full = fixed_scores.get(name)
        if score_full is None:
            continue
        entry = {}
        for label, thr in (("malicious_0.75", 0.75), ("suspicious_0.35", 0.35)):
            pred = score_full > thr
            entry[label] = {
                "tpr": float((pred & (y_keep == 1)).sum() / max(int((y_keep == 1).sum()), 1)),
                "fpr": float((pred & (y_keep == 0)).sum() / max(int((y_keep == 0).sum()), 1)),
            }
        fixed[name] = entry

    # 6. 诊断：相关性 / 单引擎分布
    from scipy.stats import spearmanr

    engine_scores = {k: {"tree": tree[keep], "cnn": cnn[keep], "vision": vision[keep],
                         "knn": knn_ratio[keep]}[k] for k in ENGINE_KEYS}
    corr = {}
    for a_i, a in enumerate(ENGINE_KEYS):
        for b in ENGINE_KEYS[a_i + 1:]:
            for subset, mask in (("all", np.ones(len(keep), dtype=bool)),
                                 ("malicious", y_keep == 1),
                                 ("benign", y_keep == 0)):
                sa, sb = engine_scores[a][mask], engine_scores[b][mask]
                fin = np.isfinite(sa) & np.isfinite(sb)
                if fin.sum() < 10:
                    continue
                corr[f"{a}~{b}@{subset}"] = round(float(spearmanr(sa[fin], sb[fin]).statistic), 4)

    engine_diag = {}
    for k in ENGINE_KEYS:
        s = engine_scores[k]
        engine_diag[k] = {
            "auc_all": roc_auc(y_keep, s),
            "auc_held_out_family": roc_auc(y_keep[held_keep], s[held_keep]),
            "benign_p50": float(np.nanmedian(s[y_keep == 0])),
            "benign_p99": float(np.nanpercentile(s[y_keep == 0], 99)),
            "mal_p10": float(np.nanpercentile(s[y_keep == 1], 10)),
        }

    # 7. 结论摘要（数值直接从两张表取出，不做二次加工）
    conclusion = {
        "generation_note": (
            "所有阈值来自校准侧良性分位数；overall=重复随机切分 mean±sd；"
            "new_family=44 个预注册留出家族的确定性评测（tree/knn 对该子集真正留出）"),
        "overall": {},
        "new_family": {},
    }
    for target in ("0.001", "0.005", "0.010"):
        row = {}
        for method in ("tree", "cnn", "vision", "knn", "production_weighted", "production_fuse",
                       "equal4_prob", "rank_avg4", "rank_avg3_no_vision",
                       "rank_avg4_blend_best", "rank_avg4_max_best"):
            if method in ENGINE_KEYS:
                row[method] = {"tpr_mean": _op_value(single_repeated, method, target, "tpr_mean"),
                               "tpr_std": _op_value(single_repeated, method, target, "tpr_std"),
                               "auc_mean": single_repeated[method]["auc_mean"]}
            else:
                row[method] = {"tpr_mean": _op_value(repeated, method, target, "tpr_mean"),
                               "tpr_std": _op_value(repeated, method, target, "tpr_std"),
                               "auc_mean": repeated[method]["auc_mean"]}
        conclusion["overall"][target] = row
    for target in ("0.001", "0.005", "0.010"):
        row = {}
        for method in ("tree", "cnn", "vision", "knn", "production_weighted", "production_fuse",
                       "equal4_prob", "rank_avg4", "rank_avg3_no_vision",
                       "rank_avg4_blend_best", "rank_avg4_max_best"):
            table = single_new_family if method in ENGINE_KEYS else fusion_new_family
            entry = table["methods_matched_fpr"].get(method) or {}
            strict = table["methods"].get(method) or {}
            op = entry.get("operating_points", {}).get(target)
            strict_op = strict.get("operating_points", {}).get(target)
            row[method] = {
                "auc": entry.get("auc"),
                "tp": op.get("tp") if op else None,
                "tpr": op.get("tpr") if op else None,
                "threshold": op.get("threshold") if op else None,
                "fpr": op.get("fpr") if op else None,
                "strict_train_threshold_tpr": strict_op.get("tpr") if strict_op else None,
                "strict_train_threshold_fpr": strict_op.get("fpr") if strict_op else None,
            }
        row["_n_pos"] = fusion_new_family["n_pos"]
        row["_n_neg"] = fusion_new_family["n_neg"]
        row["_note"] = ("主表=评测集良性分位定阈（文献口径，不使用恶意标签）；"
                        "strict_* 为训练家族良性定阈、留出良性实测 FPR 的迁移后果")
        conclusion["new_family"][target] = row

    # 8. 落盘
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "script": "tools/eval_rank_fusion.py",
        "protocol": {
            "target_fprs": list(TARGET_FPRS),
            "threshold_rule": "阈值=校准侧良性分数在 (1-target) 的分位点；测试侧只看不调",
            "overall": f"重复 {args.repeats} 次随机分层 50/50 校准/评测切分，报 mean±sd",
            "new_family": ("dreamav.pipeline.split_indices_grouped(test_ratio=0.2, seed=20261114) "
                           "预注册的留出家族；校准侧=训练家族，评测侧=留出家族。"
                           "主表 methods_matched_fpr 用评测集良性分位定阈（文献口径，"
                           "不使用恶意标签），保证各方法在同一实际 FPR 上可比；"
                           "methods 为严格训练家族良性定阈，用于展示阈值迁移后的实际 FPR；"
                           "结论以无阈值的 AUC 为主。"),
            "knn": {"k": KNN_K, "pca": args.knn_pca,
                    "index": "训练家族样本重建 PCA+kNN；查询排除自身 sha"},
            "engine_run": ("真实扫描 data/cache/features.npz；关闭 YARA/哈希/解包短路，"
                           "强制 CNN/视觉分支；tree=部署 tree_lgbm(202 trees)，"
                           "cnn=malconv，vision=bitremal（logit 平移校准）"),
            "fusion_methods": {
                "production_weighted": "0.8*tree + 0.2*cnn（生产权重的线性形式）",
                "production_fuse": "dreamav.models.fusion.fuse(tree,cnn) 的完整规则（含短路）",
                "equal4_prob": "四路原始概率等权平均",
                "rank_avg4": "四路分数各自在**校准侧**经验分布上取分位数后平均",
                "rank_avg3_no_vision": "同上，去掉 vision（生产 vision_weight=0 的对照）",
                "rank_avg4_blend_best": "0.5*rank_avg4 + 0.5*校准侧 AUC 最优单引擎分位数",
                "rank_avg4_max_best": "max(rank_avg4, 校准侧最优单引擎分位数)",
            },
        },
        "data": {
            "manifest": {"path": "data/corpus/manifest.csv", "rows": len(manifest),
                         "malicious": int(sum(1 for r in manifest.values() if r["label"] == "1")),
                         "benign": int(sum(1 for r in manifest.values() if r["label"] == "0"))},
            "feature_cache": {"path": "data/cache/features.npz", "rows": len(sha),
                              "malicious": int(y.sum()), "benign": int((y == 0).sum()),
                              "parse_ok": int(ok.sum())},
            "engine_scores": {
                "path": "data/reports/rank_fusion_engine_scores.csv",
                "rows": len(engine_rows),
                "complete_four_scores": complete_n,
                "missing": missing_detail,
                "mean_elapsed_ms": float(np.nanmean(
                    [_num(r.get("elapsed_ms")) for r in engine_rows])),
            },
            "coverage_notes": [
                "manifest 21,798 条是全量口径；features.npz 8,433 条是训练语料"
                "（1,874 恶意 + 6,559 良性，1:3.5 平衡集），不等于全量。",
                "manifest_scores_v5.csv 8,337 条 / v6 8,373 条 / v7 7,874 条是不同时间点的"
                "真实评分快照，覆盖集互不相同（v7 是 21k 抽样：全部 1,874 恶意 + 6,000 良性），"
                "不可混用当全量。",
                "本报告的四路分数是对 features.npz 8,433 条重新真实扫描得到；",
                "与既有 CSV 的一致性核对见 qa 段（用于确认扫描可复现，不作为分数来源）。",
            ],
            "family_isolation": {
                "held_out_families": sorted(held_out),
                "held_out_count": len(held_out),
                "train_rows": int(train_mask.sum()),
                "held_rows": int(held_mask.sum()),
                "held_malicious": int(y[held_mask].sum()),
                "dropped_rows_missing_scores": int(len(y) - len(keep)),
            },
        },
        "qa": qa,
        "per_engine": engine_diag,
        "correlations_spearman": corr,
        "overall_repeated": {
            "repeats": args.repeats,
            "single_engine": single_repeated,
            "fusion": repeated,
        },
        "new_family": {
            "single_engine": single_new_family,
            "fusion": fusion_new_family,
        },
        "fixed_threshold_recall": fixed,
        "conclusion": conclusion,
    }
    REPORT_JSON.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    log(f"报告 -> {REPORT_JSON}")

    # 逐样本分数（便于复核/复现）；秩融合用预注册训练家族侧拟合的 ECDF
    fusions, fusion_info = _score_builder_keep(train_keep)
    with SAMPLE_SCORES_CSV.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["sha256", "label", "family", "held_out_family", "tree", "cnn", "vision",
                         "knn", "knn_sim", "knn_top_similarity", "production_weighted",
                         "production_fuse", "equal4_prob", "rank_avg4", "rank_avg3_no_vision",
                         "rank_avg4_blend_best", "rank_avg4_max_best"])
        for j, i in enumerate(keep):
            writer.writerow([
                sha[i], int(y_keep[j]), families[i], "1" if held_keep[j] else "0",
                _fmt(float(tree[i])), _fmt(float(cnn[i])), _fmt(float(vision[i])),
                _fmt(float(knn_ratio[i])), _fmt(float(knn_sim[i])), _fmt(float(knn_top[i])),
                _fmt(float(production_weighted[i])), _fmt(float(production_fuse[i])),
                _fmt(float(fusions["equal4_prob"][j])),
                _fmt(float(fusions["rank_avg4"][j])),
                _fmt(float(fusions["rank_avg3_no_vision"][j])),
                _fmt(float(fusions["rank_avg4_blend_best"][j])),
                _fmt(float(fusions["rank_avg4_max_best"][j])),
            ])
    log(f"逐样本分数 -> {SAMPLE_SCORES_CSV}（秩融合 ECDF 拟合于训练家族，最佳单引擎="
        f"{fusion_info['best_engine']}）")

    # 9. 控制台摘要
    methods_all = ("tree", "cnn", "vision", "knn", "production_weighted", "production_fuse",
                   "equal4_prob", "rank_avg4", "rank_avg3_no_vision", "rank_avg4_blend_best",
                   "rank_avg4_max_best")
    log("-" * 78)
    log("总体（重复随机切分，mean±sd；TPR 阈值来自校准侧良性）")
    for method in methods_all:
        entry = (single_repeated if method in ENGINE_KEYS else repeated).get(method)
        if not entry:
            continue
        auc = entry.get("auc_mean")
        parts = [f"AUC={auc:.4f}±{entry['auc_std']:.4f}" if auc is not None else "AUC=n/a"]
        for target in ("0.001", "0.005", "0.010"):
            op = entry["operating_points"].get(target)
            if op:
                parts.append(f"TPR@{target}={op['tpr_mean'] * 100:.2f}%")
        log(f"  {method:>24s}  " + "  ".join(parts))
    log("-" * 78)
    log(f"新家族（{len(held_out)} 个留出家族 / {fusion_new_family['n_eval']} 条，"
        f"恶意 {fusion_new_family['n_pos']} / 良性 {fusion_new_family['n_neg']}；"
        "阈值=评测集良性分位，跨方法同实际 FPR 可比）")
    for method in methods_all:
        table = single_new_family if method in ENGINE_KEYS else fusion_new_family
        entry = table["methods_matched_fpr"].get(method)
        strict_entry = table["methods"].get(method)
        if not entry:
            continue
        auc = entry.get("auc")
        parts = [f"AUC={auc:.4f}" if auc is not None else "AUC=n/a"]
        for target in ("0.001", "0.005", "0.010"):
            op = entry["operating_points"].get(target)
            if op:
                parts.append(f"TPR@{target}={op['tpr'] * 100:.1f}%({op['tp']}/{entry['n_pos']})")
        strict_op = (strict_entry or {}).get("operating_points", {}).get("0.001")
        if strict_op:
            parts.append(f"[训练阈@0.1%实际FPR={strict_op['fpr'] * 100:.2f}%]")
        log(f"  {method:>24s}  " + "  ".join(parts))
    log("-" * 78)
    log("Spearman 相关（全样本）：" + "；".join(
        f"{k}={v}" for k, v in corr.items() if k.endswith("@all")))
    log(f"最佳单引擎（校准侧 AUC）：{fusion_info['best_engine']}")
    log("完成")
    flush_log()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

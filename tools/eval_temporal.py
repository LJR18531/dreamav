"""V6 时间一致性（概念漂移）评估。

问题
----
之前所有指标都在**随机切分**上报：随机切分把不同年代、不同家族的样本混在一起，
会高估模型在「未来样本」上的表现。本脚本用 PE 编译时间戳做时间感知切分，
并与随机切分对照，回答「时间切分到底难多少」。

先看数据再定协议（这是本脚本最重要的一步）
------------------------------------------
对 `data/cache/features.npz` 的可用时间戳统计后发现：**编译时间与标签强相关**——
恶意样本的中位编译年份是 2006（大量 dataset1-10 老家族集中在 2003-2008），
良性样本中位是 2022（系统/软件 DLL 是近年构建）。因此「全局按时间排序取较晚 30%
做测试」会把几乎所有恶意留在训练侧，测试侧恶意只剩个位数（29 条），
TPR@FPR 这种指标就没法用。这不是模型的问题，是**编译时间不是「到达时间」**的
数据事实（EMBER 用的是 first-seen，不是 PE 时间戳，原因相同）。

所以本脚本报告两种时间协议：
1. ``strict_global``：题目要求的全局时间切分（训练=较早 70%，测试=较晚 30%，
   严格不重叠）。照实报，但标注测试侧恶意样本数；样本太少的指标不可用于结论。
2. ``within_class_temporal``（**可行时间桶**）：每个类别内部各自按时间排序，
   训练=较早 70%，测试=较晚 30%。测试侧因此有约 512 条恶意 / 1,146 条良性，
   TPR/FPR 可估；语义是「两类各自的新样本」，不是单一绝对年代。结论以它为主，
   但会说明它仍受年代混杂影响。

两条证据链
----------
Track A：**既有逐样本分数**（manifest_scores_v5.csv / v7_21k.csv 里真实跑出来的
         tree / cnn / fused 分）。时间戳用 ``PEFeatureExtractor`` 的
         ``general/timestamp_raw`` 逐样本真实提取（缓存到
         ``data/reports/temporal_pe_timestamps.csv``）。生产模型已在整语料上训练过，
         恶意样本基本在训练集内，所以 Track A 衡量「分数随年代是否漂移」，
         不是严格泛化。
Track B：**按时间重训**（真正测漂移）。features.npz 8,433 条特征 + 时间戳，
         训练时间侧、测试晚时间侧，LightGBM 与部署树模型同超参；早停只用训练集
         内部验证片。另做：随机切分对照（10 个种子）、去 timestamp 特征消融。

阈值纪律
--------
所有 FPR 阈值（0.1%/0.5%/1%）一律从**训练侧良性分数**分位点取；测试侧只算
TPR / 实际 FPR。固定阈值召回用生产阈值 0.75（恶意）/0.35（可疑）。

漂移曲线
--------
时间桶既可能只有恶意也可能只有良性（上述混杂的必然结果），所以曲线同时报
每桶的样本量、可算时的 AUC、有恶意时的召回@固定阈值、有良性时的 FPR@固定阈值；
另给一条**全语料按年代的可分性曲线**（描述性，含训练样本，不作为泛化结论）。

输出
----
- data/reports/temporal_report.json
- data/reports/temporal_drift_curves.json
- data/reports/temporal_pe_timestamps.csv
- data/reports/temporal_v6_eval.log

用法
----
    .venv\\Scripts\\python.exe tools\\eval_temporal.py [--workers 10] [--repeats 10]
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
TIMESTAMP_CSV = REPORTS_DIR / "temporal_pe_timestamps.csv"
REPORT_JSON = REPORTS_DIR / "temporal_report.json"
CURVES_JSON = REPORTS_DIR / "temporal_drift_curves.json"
LOG_PATH = REPORTS_DIR / "temporal_v6_eval.log"

TARGET_FPRS = (0.001, 0.005, 0.01)
TS_MIN = 631152000      # 1990-01-01 UTC
TS_MAX = 1893456000     # 2030-01-01 UTC
SPLIT_SEED = 20261114
MIN_POS_BUCKET = 15
MIN_NEG_BUCKET = 30
MIN_BUCKET_SAMPLES = 80
ENGINES_A = ("tree", "cnn", "fused_csv")

_LOG_LINES: list[str] = []


def log(msg: str) -> None:
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    _LOG_LINES.append(line)
    try:  # 增量写日志，跑挂也能留住上下文
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


def flush_log() -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    LOG_PATH.write_text("\n".join(_LOG_LINES) + "\n", encoding="utf-8")


# --------------------------------------------------------------- 基础工具
def _num(value) -> float:
    try:
        if value in ("", None):
            return float("nan")
        return float(value)
    except (TypeError, ValueError):
        return float("nan")


def _fmt_ts(value: float) -> str:
    return f"{float(value):.0f}"


def _fmt4(value) -> str:
    return "n/a" if value is None else f"{value:.4f}"


def _fmt_pct(value) -> str:
    return "n/a" if value is None else f"{value * 100:.2f}%"


def _fmt_delta(value) -> str:
    return "n/a" if value is None else f"{value:+.4f}"


def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n <= 0:
        return (float("nan"), float("nan"))
    p = k / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(max(p * (1 - p) / n + z * z / (4 * n * n), 0.0)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def roc_auc(y: np.ndarray, score: np.ndarray) -> float | None:
    from sklearn.metrics import roc_auc_score

    score = np.asarray(score, dtype=np.float64)
    finite = np.isfinite(score)
    if finite.sum() == 0 or len(np.unique(y[finite])) < 2:
        return None
    return float(roc_auc_score(y[finite], score[finite]))


def threshold_at_fpr(benign_scores: np.ndarray, target_fpr: float) -> float | None:
    benign_scores = np.asarray(benign_scores, dtype=np.float64)
    benign_scores = benign_scores[np.isfinite(benign_scores)]
    if len(benign_scores) == 0:
        return None
    return float(np.quantile(benign_scores, 1.0 - target_fpr, method="higher"))


def evaluate(y: np.ndarray, score: np.ndarray, benign_calib: np.ndarray,
             targets: tuple[float, ...] = TARGET_FPRS) -> dict:
    """测试侧标签/分数 + 训练侧良性分 → AUC、各 FPR 点 TPR、固定阈值召回。"""
    y = np.asarray(y)
    score = np.asarray(score, dtype=np.float64)
    out: dict = {
        "n": int(len(y)),
        "n_pos": int((y == 1).sum()),
        "n_neg": int((y == 0).sum()),
        "auc": roc_auc(y, score),
        "operating_points": {},
        "fixed_threshold": {},
    }
    for target in targets:
        thr = threshold_at_fpr(benign_calib, target)
        if thr is None:
            out["operating_points"][f"{target:.3f}"] = None
            continue
        pred = score > thr
        tp = int((pred & (y == 1)).sum())
        fp = int((pred & (y == 0)).sum())
        lo, hi = wilson_ci(tp, out["n_pos"])
        out["operating_points"][f"{target:.3f}"] = {
            "threshold": thr,
            "tpr": tp / out["n_pos"] if out["n_pos"] else None,
            "fpr": fp / out["n_neg"] if out["n_neg"] else None,
            "tp": tp,
            "fp": fp,
            "tpr_ci95": [lo, hi],
        }
    for name, thr in (("malicious_0.75", 0.75), ("suspicious_0.35", 0.35)):
        pred = score > thr
        tp = int((pred & (y == 1)).sum())
        fp = int((pred & (y == 0)).sum())
        out["fixed_threshold"][name] = {
            "tpr": tp / out["n_pos"] if out["n_pos"] else None,
            "fpr": fp / out["n_neg"] if out["n_neg"] else None,
            "tp": tp,
            "fp": fp,
        }
    return out


# ---------------------------------------------------------- 两种时间切分协议
def split_strict_global(ts: np.ndarray, y: np.ndarray, ratio: float = 0.7,
                        min_pos: int = 20, min_neg: int = 100) -> dict:
    """题目要求的全局时间切分：训练=较早，测试=较晚，边界严格不重叠。"""
    order = np.argsort(ts, kind="mergesort")
    srt = ts[order]
    n = len(srt)
    target = int(round(n * ratio))
    span = max(2, n // 10)
    candidates = np.unique(srt[max(0, target - span):min(n, target + span + 1)])
    best = None
    for cutoff in candidates:
        train = ts <= cutoff
        test = ~train
        n_pos = int((y[test] == 1).sum())
        n_neg = int((y[test] == 0).sum())
        if n_pos < min_pos or n_neg < min_neg:
            continue
        frac = float(train.sum()) / n
        candidate = {"cutoff": float(cutoff), "train": train, "test": test,
                     "train_frac": frac, "n_pos_test": n_pos, "n_neg_test": n_neg}
        if best is None or abs(frac - ratio) < best["delta"]:
            candidate["delta"] = abs(frac - ratio)
            best = candidate
    if best is None:
        cutoff = float(np.quantile(ts, ratio, method="higher"))
        train = ts <= cutoff
        best = {"cutoff": cutoff, "train": train, "test": ~train,
                "train_frac": float(train.mean()), "delta": 0.0,
                "n_pos_test": int((y[~train] == 1).sum()),
                "n_neg_test": int((y[~train] == 0).sum())}
    best.pop("delta", None)
    return best


def split_within_class(ts: np.ndarray, y: np.ndarray, ratio: float = 0.7) -> dict:
    """可行时间桶：每个类别内部各自按时间取较早 70% / 较晚 30%。

    时间戳与标签强相关时（本语料即如此），这是唯一还能估 TPR 的时间协议。
    同一时间戳跨边界时按稳定排序拆开；样本本身不重叠。
    """
    train = np.zeros(len(ts), dtype=bool)
    test = np.zeros(len(ts), dtype=bool)
    cutoffs: dict[str, float] = {}
    for label, name in ((1, "malicious"), (0, "benign")):
        idx = np.where(y == label)[0]
        if len(idx) == 0:
            continue
        order = idx[np.argsort(ts[idx], kind="mergesort")]
        n_train = max(1, min(len(order) - 1, int(round(len(order) * ratio))))
        train[order[:n_train]] = True
        test[order[n_train:]] = True
        cutoffs[name] = float(ts[order[n_train - 1]])
    return {
        "train": train,
        "test": test,
        "train_frac": float(train.mean()),
        "n_train": int(train.sum()),
        "n_test": int(test.sum()),
        "n_pos_train": int(y[train].sum()),
        "n_pos_test": int(y[test].sum()),
        "n_neg_train": int((y[train] == 0).sum()),
        "n_neg_test": int((y[test] == 0).sum()),
        "cutoffs_raw": cutoffs,
        "cutoffs_utc": {k: time.strftime("%Y-%m-%d", time.gmtime(v)) for k, v in cutoffs.items()},
    }


def random_splits(y: np.ndarray, test_fraction: float, repeats: int,
                  seed: int = SPLIT_SEED) -> list[tuple[np.ndarray, np.ndarray]]:
    """分层随机切分，测试集比例与时间切分对齐。"""
    rng = np.random.default_rng(seed)
    pos = np.where(y == 1)[0]
    neg = np.where(y == 0)[0]
    splits = []
    for _ in range(repeats):
        rng.shuffle(pos)
        rng.shuffle(neg)
        n_test_pos = int(round(len(pos) * test_fraction))
        n_test_neg = int(round(len(neg) * test_fraction))
        test = np.concatenate([pos[:n_test_pos], neg[:n_test_neg]])
        mask = np.zeros(len(y), dtype=bool)
        mask[test] = True
        splits.append((~mask, mask))
    return splits


# ------------------------------------------------- Track A：既有逐样本分数
def load_score_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _extract_ts(item: dict) -> dict:
    from dreamav.data.corpus import Sample, read_sample
    from dreamav.features.pe_features import PEFeatureExtractor

    try:
        sample = Sample(sha256=item["sha256"], label=int(item["label"]), size=int(item["size"]),
                        family=item["family"], kind=item["kind"], locator=item["locator"])
        data = read_sample(sample, max_bytes=64 * 1024 * 1024)
        result = PEFeatureExtractor().extract(data)
        ts = float(result.vector[13])
        return {"sha256": item["sha256"], "timestamp_raw": ts,
                "is_zero": int(ts == 0.0),
                "is_future": int(ts > TS_MAX),
                "parse_ok": int(bool(result.ok)), "error": ""}
    except Exception as exc:
        return {"sha256": item["sha256"], "timestamp_raw": "", "is_zero": "",
                "is_future": "", "parse_ok": 0,
                "error": f"{type(exc).__name__}: {exc}"[:160]}


def ensure_timestamps(cache_ts: dict[str, dict], needed: list[dict],
                      workers: int = 10) -> dict[str, dict]:
    """为 CSV 里的样本真实提取 PE 编译时间；优先复用特征缓存，其次磁盘缓存。"""
    table: dict[str, dict] = {}
    if TIMESTAMP_CSV.exists():
        with TIMESTAMP_CSV.open(newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                table[row["sha256"]] = row
    reused_cache = reused_disk = 0
    for item in needed:
        sha = item["sha256"]
        if sha in table and table[sha].get("timestamp_raw") not in ("", None):
            reused_disk += 1
            continue
        if sha in cache_ts:
            table[sha] = cache_ts[sha]
            reused_cache += 1
    missing = [item for item in needed
               if item["sha256"] not in table or table[item["sha256"]].get("timestamp_raw") in ("", None)]
    seen = set()
    unique_missing = []
    for item in missing:
        if item["sha256"] in seen:
            continue
        seen.add(item["sha256"])
        unique_missing.append(item)
    log(f"时间戳：需要 {len({i['sha256'] for i in needed})} 条；特征缓存复用 {reused_cache}，"
        f"磁盘缓存复用 {reused_disk}，待真实提取 {len(unique_missing)}")
    if unique_missing:
        started = time.time()
        with ProcessPoolExecutor(max_workers=workers) as pool:
            done = 0
            for row in pool.map(_extract_ts, unique_missing, chunksize=8):
                table[row["sha256"]] = row
                done += 1
                if done % 2000 == 0:
                    log(f"  时间戳提取进度 {done}/{len(unique_missing)}，已用 {time.time() - started:.0f}s")
        log(f"时间戳提取完成：{len(unique_missing)} 条，耗时 {time.time() - started:.1f}s")
    with TIMESTAMP_CSV.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["sha256", "timestamp_raw", "is_zero",
                                                "is_future", "parse_ok", "error"])
        writer.writeheader()
        for sha in sorted(table):
            row = table[sha]
            writer.writerow({k: row.get(k, "") for k in writer.fieldnames})
    log(f"时间戳缓存 -> {TIMESTAMP_CSV}（{len(table)} 条）")
    return table


def _ts_frame(rows: list[dict], ts_table: dict[str, dict], engine: str) -> dict:
    """把 CSV 行整理成带时间戳的数组，并统计排除原因。fused_csv 取 score 列。"""
    column = "score" if engine == "fused_csv" else engine
    labels, shas, scores, ts = [], [], [], []
    excluded = {"no_engine_score": 0, "missing_timestamp": 0, "zero_timestamp": 0,
                "future_timestamp": 0, "before_1990": 0}
    for row in rows:
        sha = row["sha256"]
        raw = ts_table.get(sha)
        if raw is None or raw.get("timestamp_raw") in ("", None):
            excluded["missing_timestamp"] += 1
            continue
        ts_val = float(raw["timestamp_raw"])
        if ts_val == 0.0:
            excluded["zero_timestamp"] += 1
            continue
        if ts_val > TS_MAX:
            excluded["future_timestamp"] += 1
            continue
        if ts_val < TS_MIN:
            excluded["before_1990"] += 1
            continue
        score = _num(row.get(column))
        if not math.isfinite(score):
            excluded["no_engine_score"] += 1
            continue
        labels.append(int(row["label"]))
        shas.append(sha)
        scores.append(score)
        ts.append(ts_val)
    return {
        "y": np.asarray(labels, dtype=np.int8),
        "sha": shas,
        "score": np.asarray(scores, dtype=np.float64),
        "ts": np.asarray(ts, dtype=np.float64),
        "excluded": excluded,
        "rows_raw": len(rows),
    }


def summarize_random(results: list[dict]) -> dict:
    if not results:
        return {}
    aucs = np.asarray([r["auc"] for r in results if r["auc"] is not None], dtype=np.float64)
    out: dict = {
        "repeats": len(results),
        "auc_mean": float(aucs.mean()) if len(aucs) else None,
        "auc_std": float(aucs.std(ddof=0)) if len(aucs) else None,
        "operating_points": {},
    }
    for target in TARGET_FPRS:
        key = f"{target:.3f}"
        tprs = np.asarray([r["operating_points"][key]["tpr"] for r in results
                           if r["operating_points"].get(key)], dtype=np.float64)
        fprs = np.asarray([r["operating_points"][key]["fpr"] for r in results
                           if r["operating_points"].get(key)], dtype=np.float64)
        if len(tprs):
            out["operating_points"][key] = {
                "tpr_mean": float(tprs.mean()), "tpr_std": float(tprs.std(ddof=0)),
                "fpr_mean": float(fprs.mean()),
            }
    return out


def _bucket_compare(time_metrics: dict, random_summary: dict) -> dict:
    out = {
        "auc_time": time_metrics.get("auc"),
        "auc_random_mean": random_summary.get("auc_mean"),
        "auc_random_std": random_summary.get("auc_std"),
        "auc_delta": (time_metrics.get("auc") - random_summary["auc_mean"]
                      if time_metrics.get("auc") is not None
                      and random_summary.get("auc_mean") is not None else None),
        "operating_points": {},
    }
    for target in TARGET_FPRS:
        key = f"{target:.3f}"
        t = time_metrics.get("operating_points", {}).get(key)
        r = random_summary.get("operating_points", {}).get(key)
        out["operating_points"][key] = {
            "tpr_time": t["tpr"] if t else None,
            "tpr_random_mean": r["tpr_mean"] if r else None,
            "tpr_random_std": r["tpr_std"] if r else None,
            "delta": (t["tpr"] - r["tpr_mean"]) if t and r else None,
        }
    return out


# --------------------------------------------------------- 年代分布与漂移曲线
def _year(ts: float) -> int:
    return int(time.gmtime(ts).tm_year)


def era_distribution(ts: np.ndarray, y: np.ndarray) -> list[dict]:
    years = np.asarray([_year(t) for t in ts], dtype=np.int32)
    rows = []
    for year in sorted(set(years.tolist())):
        mask = years == year
        rows.append({"year": int(year), "n": int(mask.sum()),
                     "malicious": int((y[mask] == 1).sum()),
                     "benign": int((y[mask] == 0).sum())})
    return rows


def curve_by_year(ts: np.ndarray, y: np.ndarray, score: np.ndarray, threshold: float | None,
                  min_samples: int = MIN_BUCKET_SAMPLES) -> list[dict]:
    """按编译年份分桶（相邻年份合并到样本量足够），逐桶报 AUC/召回/FPR。

    时间戳与标签相关时，某些桶只有单一类：有恶意就报召回，有良性就报 FPR，
    只有两类都够才报 AUC——不做虚假的 AUC。
    """
    if len(ts) == 0:
        return []
    years = np.asarray([_year(t) for t in ts], dtype=np.int32)
    unique_years = sorted(set(years.tolist()))
    buckets: list[list[int]] = []
    current: list[int] = []
    for year in unique_years:
        current.append(year)
        count = int(np.isin(years, current).sum())
        has_both = (int(((years == year) & (y == 1)).sum()) > 0
                    and int(((years == year) & (y == 0)).sum()) > 0)
        if count >= min_samples or (has_both and count >= min_samples // 2):
            buckets.append(current)
            current = []
    if current:
        if buckets:
            buckets[-1].extend(current)
        else:
            buckets.append(current)
    rows = []
    for years_in_bucket in buckets:
        mask = np.isin(years, years_in_bucket)
        n = int(mask.sum())
        n_pos = int((y[mask] == 1).sum())
        n_neg = int((y[mask] == 0).sum())
        entry = {
            "years": (f"{years_in_bucket[0]}-{years_in_bucket[-1]}"
                      if len(years_in_bucket) > 1 else str(years_in_bucket[0])),
            "year_start": int(years_in_bucket[0]),
            "year_end": int(years_in_bucket[-1]),
            "n": n, "n_pos": n_pos, "n_neg": n_neg,
            "auc": roc_auc(y[mask], score[mask]) if n_pos >= 10 and n_neg >= 20 else None,
            "recall_at_fixed_threshold": None,
            "fpr_at_fixed_threshold": None,
        }
        if threshold is not None:
            pred = score[mask] > threshold
            if n_pos >= MIN_POS_BUCKET:
                entry["recall_at_fixed_threshold"] = float((pred & (y[mask] == 1)).sum() / n_pos)
            if n_neg >= MIN_NEG_BUCKET:
                entry["fpr_at_fixed_threshold"] = float((pred & (y[mask] == 0)).sum() / n_neg)
            entry["threshold"] = threshold
        rows.append(entry)
    return rows


# ------------------------------------------------------- Track A 评估
def track_a(engine_rows: dict[str, list[dict]], ts_table: dict[str, dict],
            repeats: int) -> dict:
    out: dict = {}
    for csv_name, rows in engine_rows.items():
        entry: dict = {"rows": len(rows), "engines": {}}
        for engine in ENGINES_A:
            frame = _ts_frame(rows, ts_table, engine)
            y, score, ts = frame["y"], frame["score"], frame["ts"]
            if len(y) < 200 or y.sum() < 100:
                entry["engines"][engine] = {
                    "rows_raw": frame["rows_raw"], "valid_n": int(len(y)),
                    "valid_malicious": int(y.sum()),
                    "excluded": frame["excluded"], "note": "有效样本不足，跳过"}
                continue
            strict = split_strict_global(ts, y)
            within = split_within_class(ts, y)
            train_benign = score[within["train"] & (y == 0)]
            fixed_thr = threshold_at_fpr(train_benign, 0.01)
            info = {
                "rows_raw": frame["rows_raw"],
                "valid_n": int(len(y)),
                "valid_malicious": int(y.sum()),
                "valid_benign": int((y == 0).sum()),
                "malicious_median_year": int(np.median([_year(t) for t in ts[y == 1]])),
                "benign_median_year": int(np.median([_year(t) for t in ts[y == 0]])),
                "excluded": frame["excluded"],
                # 1) 题目要求的全局时间切分（受标签-年代混杂，测试恶意极少）
                "strict_global": {
                    "cutoff_utc": time.strftime("%Y-%m-%d", time.gmtime(strict["cutoff"])),
                    "cutoff_raw": strict["cutoff"],
                    "train_n": int(strict["train"].sum()),
                    "test_n": int(strict["test"].sum()),
                    "test_pos": int(y[strict["test"]].sum()),
                    "test_neg": int((y[strict["test"]] == 0).sum()),
                    "insufficient_positives": bool(y[strict["test"]].sum() < 50),
                    "metrics": evaluate(y[strict["test"]], score[strict["test"]],
                                        score[strict["train"] & (y == 0)]),
                },
                # 2) 可行时间桶：类内时间切分
                "within_class_temporal": {
                    "cutoffs_utc": within["cutoffs_utc"],
                    "train_n": within["n_train"],
                    "test_n": within["n_test"],
                    "test_pos": within["n_pos_test"],
                    "test_neg": within["n_neg_test"],
                    "metrics": evaluate(y[within["test"]], score[within["test"]], train_benign),
                },
                "drift_curve_test": curve_by_year(ts[within["test"]], y[within["test"]],
                                                  score[within["test"]], fixed_thr),
                "drift_curve_all_descriptive": curve_by_year(ts, y, score, fixed_thr),
            }
            random_results = []
            test_frac = 1.0 - within["train_frac"]
            for train_r, test_r in random_splits(y, test_frac, repeats):
                rb = score[train_r & (y == 0)]
                random_results.append(evaluate(y[test_r], score[test_r], rb))
            info["random_metrics"] = random_results
            info["random_summary"] = summarize_random(random_results)
            info["time_vs_random"] = _bucket_compare(
                info["within_class_temporal"]["metrics"], info["random_summary"])
            entry["engines"][engine] = info
        out[csv_name] = entry
    return out


# ------------------------------------------- Track B：按时间重训 LightGBM
def _lgb_params() -> dict:
    return {
        "objective": "binary",
        "n_estimators": 400,
        "learning_rate": 0.05,
        "num_leaves": 63,
        "max_depth": -1,
        "min_child_samples": 20,
        "subsample": 0.85,
        "subsample_freq": 5,
        "colsample_bytree": 0.85,
        "reg_lambda": 1.0,
        "max_bin": 255,
        "random_state": SPLIT_SEED,
        "n_jobs": 8,
        "verbose": -1,
    }


def train_lgbm(X_train: np.ndarray, y_train: np.ndarray, seed: int) -> object:
    import lightgbm as lgb
    from sklearn.model_selection import train_test_split

    X_tr, X_val, y_tr, y_val = train_test_split(
        X_train, y_train, test_size=0.15, random_state=seed, stratify=y_train)
    params = _lgb_params()
    params["random_state"] = seed
    model = lgb.LGBMClassifier(**params)
    model.fit(
        X_tr, y_tr,
        eval_set=[(X_val, y_val)],
        eval_metric="auc",
        callbacks=[lgb.early_stopping(50, verbose=False), lgb.log_evaluation(0)],
    )
    return model


def feature_drop_indices(names: list[str]) -> list[int]:
    return [i for i, n in enumerate(names) if n.startswith("general/timestamp")]


def _run_split(Xv, yv, train_m, test_m, drop, seeds) -> list[dict]:
    cols = [i for i in range(Xv.shape[1]) if i not in drop]
    Xtr, Xte = Xv[train_m][:, cols], Xv[test_m][:, cols]
    ytr, yte = yv[train_m], yv[test_m]
    results = []
    for seed in seeds:
        model = train_lgbm(Xtr, ytr, seed)
        score_tr = model.predict_proba(Xtr)[:, 1]
        score_te = model.predict_proba(Xte)[:, 1]
        metrics = evaluate(yte, score_te, score_tr[ytr == 0])
        metrics["seed"] = int(seed)
        metrics["n_trees"] = int(getattr(model, "best_iteration_", 0) or model.n_estimators_)
        results.append(metrics)
    return results


def summarize_metric_list(results: list[dict]) -> dict:
    if not results:
        return {}
    aucs = np.asarray([r["auc"] for r in results if r["auc"] is not None], dtype=np.float64)
    out = {"runs": len(results),
           "auc_mean": float(aucs.mean()) if len(aucs) else None,
           "auc_std": float(aucs.std(ddof=0)) if len(aucs) else None,
           "operating_points": {}, "fixed_threshold": {}}
    for target in TARGET_FPRS:
        key = f"{target:.3f}"
        tprs = np.asarray([r["operating_points"][key]["tpr"] for r in results
                           if r["operating_points"].get(key)], dtype=np.float64)
        if len(tprs):
            out["operating_points"][key] = {
                "tpr_mean": float(tprs.mean()), "tpr_std": float(tprs.std(ddof=0))}
    for name in ("malicious_0.75", "suspicious_0.35"):
        vals = np.asarray([r["fixed_threshold"][name]["tpr"] for r in results], dtype=np.float64)
        out["fixed_threshold"][name] = {"tpr_mean": float(vals.mean()),
                                        "tpr_std": float(vals.std(ddof=0))}
    return out


def _summary_as_metrics(summary: dict) -> dict:
    return {
        "auc": summary.get("auc_mean"),
        "operating_points": {
            key: {"tpr": value.get("tpr_mean")}
            for key, value in (summary.get("operating_points") or {}).items()
        },
    }


def track_b(X: np.ndarray, y: np.ndarray, ts: np.ndarray, valid: np.ndarray,
            drop_idx: list[int], drop_names: list[str], repeats: int,
            sample_seeds: tuple[int, ...] = (0, 1, 2)) -> dict:
    yv, tsv, Xv = y[valid], ts[valid], X[valid]
    within = split_within_class(tsv, yv)
    strict = split_strict_global(tsv, yv)
    info: dict = {
        "valid_n": int(valid.sum()),
        "valid_malicious": int(yv.sum()),
        "valid_benign": int((yv == 0).sum()),
        "malicious_median_year": int(np.median([_year(t) for t in tsv[yv == 1]])),
        "benign_median_year": int(np.median([_year(t) for t in tsv[yv == 0]])),
        "within_class_temporal": {
            "cutoffs_utc": within["cutoffs_utc"],
            "train_n": within["n_train"], "test_n": within["n_test"],
            "test_pos": within["n_pos_test"], "test_neg": within["n_neg_test"],
            "time_metrics": [],
        },
        "strict_global": {
            "cutoff_utc": time.strftime("%Y-%m-%d", time.gmtime(strict["cutoff"])),
            "train_n": int(strict["train"].sum()), "test_n": int(strict["test"].sum()),
            "test_pos": int(yv[strict["test"]].sum()),
            "test_neg": int((yv[strict["test"]] == 0).sum()),
            "insufficient_positives": bool(yv[strict["test"]].sum() < 50),
            "time_metrics": [],
        },
        "random_metrics": [],
        "ablation_no_timestamp": {"time_metrics": [], "random_metrics": []},
        "dropped_features": drop_names,
    }

    log("Track B：类内时间切分训练（3 个模型种子）...")
    started = time.time()
    info["within_class_temporal"]["time_metrics"] = _run_split(
        Xv, yv, within["train"], within["test"], [], sample_seeds)
    log(f"  完成（{time.time() - started:.1f}s）")

    test_frac = 1.0 - within["train_frac"]
    log(f"Track B：随机切分对照（{repeats} 个切分）...")
    started = time.time()
    for train_m, test_m in random_splits(yv, test_frac, repeats):
        info["random_metrics"].extend(_run_split(Xv, yv, train_m, test_m, [], (SPLIT_SEED,)))
    info["random_summary"] = summarize_random(info["random_metrics"])
    log(f"  完成（{time.time() - started:.1f}s）")

    log("Track B：严格全局时间切分（透明性参考；测试恶意极少）...")
    info["strict_global"]["time_metrics"] = _run_split(
        Xv, yv, strict["train"], strict["test"], [], sample_seeds[:2])
    info["strict_global"]["summary"] = summarize_metric_list(info["strict_global"]["time_metrics"])

    log("Track B：去 timestamp 特征消融...")
    started = time.time()
    info["ablation_no_timestamp"]["time_metrics"] = _run_split(
        Xv, yv, within["train"], within["test"], drop_idx, sample_seeds[:2])
    for train_m, test_m in random_splits(yv, test_frac, max(3, repeats // 2)):
        info["ablation_no_timestamp"]["random_metrics"].extend(
            _run_split(Xv, yv, train_m, test_m, drop_idx, (SPLIT_SEED,)))
    info["ablation_no_timestamp"]["random_summary"] = summarize_random(
        info["ablation_no_timestamp"]["random_metrics"])
    log(f"  完成（{time.time() - started:.1f}s）")

    # 最终模型：用于漂移曲线
    model = train_lgbm(Xv[within["train"]], yv[within["train"]], SPLIT_SEED)
    score_all = np.full(len(yv), np.nan)
    score_all[within["train"]] = model.predict_proba(Xv[within["train"]])[:, 1]
    score_all[within["test"]] = model.predict_proba(Xv[within["test"]])[:, 1]
    train_benign = score_all[within["train"] & (yv == 0)]
    info["train_metrics"] = evaluate(yv[within["train"]], score_all[within["train"]], train_benign)
    info["n_trees"] = int(getattr(model, "best_iteration_", 0) or model.n_estimators_)
    fixed_thr = threshold_at_fpr(train_benign, 0.01)
    info["drift_curve_test"] = curve_by_year(
        tsv[within["test"]], yv[within["test"]], score_all[within["test"]], fixed_thr)
    info["drift_curve_all_descriptive"] = curve_by_year(tsv, yv, score_all, fixed_thr)
    return info


# ---------------------------------------------------------------------- 主流程
def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=10)
    parser.add_argument("--repeats", type=int, default=10)
    args = parser.parse_args()

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    LOG_PATH.write_text("", encoding="utf-8")
    log("=" * 78)
    log("V6 时间一致性（概念漂移）评估开始")
    log("=" * 78)

    # 0. 特征缓存 + 内嵌时间戳
    arr = np.load(FEATURE_CACHE, allow_pickle=True)
    X = arr["X"].astype(np.float32)
    y = arr["y"].astype(np.int8)
    sha = [str(s) for s in arr["sha"]]
    families = np.asarray([str(f) for f in arr["families"]])
    ok = arr["ok"].astype(bool) if "ok" in arr.files else np.ones(len(sha), dtype=bool)
    ts_cache = X[:, 13].astype(np.float64)
    zero_cache = int(((ts_cache == 0) & ok).sum())
    future_cache = int(((ts_cache > TS_MAX) & ok).sum())
    pre1990_cache = int(((ts_cache > 0) & (ts_cache < TS_MIN) & ok).sum())
    valid_cache = (ok & (ts_cache >= TS_MIN) & (ts_cache <= TS_MAX))
    log(f"特征缓存：{len(sha)} 条（恶意 {int(y.sum())} / 良性 {int((y == 0).sum())}；"
        f"PE 解析成功 {int(ok.sum())}）")
    log(f"时间戳质量：零值 {zero_cache}、未来(>2030) {future_cache}、早于1990 {pre1990_cache}、"
        f"可用 {int(valid_cache.sum())}（{valid_cache.mean() * 100:.1f}%）")
    log(f"标签-年代混杂：恶意中位编译年 "
        f"{int(np.median([_year(t) for t in ts_cache[valid_cache & (y == 1)]]))}；"
        f"良性中位 {int(np.median([_year(t) for t in ts_cache[valid_cache & (y == 0)]]))}；"
        f"→ 全局时间切分测试侧恶意极少")

    from dreamav.features.pe_features import feature_names

    names = list(feature_names())
    drop_idx = feature_drop_indices(names)

    # 1. 既有评分 CSV（Track A）
    csv_sets = {
        "v5": REPORTS_DIR / "manifest_scores_v5.csv",
        "v7_21k": REPORTS_DIR / "manifest_scores_v7_21k.csv",
    }
    engine_rows: dict[str, list[dict]] = {}
    needed: list[dict] = []
    with MANIFEST.open(newline="", encoding="utf-8") as fh:
        manifest = {row["sha256"]: row for row in csv.DictReader(fh)}
    for csv_name, path in csv_sets.items():
        rows = load_score_csv(path)
        engine_rows[csv_name] = rows
        log(f"既有评分 {csv_name}: {path.name} {len(rows)} 行 "
            f"（恶意 {sum(1 for r in rows if r['label'] == '1')} / 良性 "
            f"{sum(1 for r in rows if r['label'] == '0')}）")
        for row in rows:
            m = manifest.get(row["sha256"])
            if m is not None:
                needed.append({"sha256": row["sha256"], "label": row["label"],
                               "size": m["size"], "family": row["family"],
                               "kind": m["kind"], "locator": m["locator"]})
    cache_ts_table = {
        s: {"sha256": s, "timestamp_raw": _fmt_ts(ts_cache[i]),
            "is_zero": int(ts_cache[i] == 0), "is_future": int(ts_cache[i] > TS_MAX),
            "parse_ok": int(ok[i]), "error": ""}
        for i, s in enumerate(sha) if ok[i]
    }
    ts_table = ensure_timestamps(cache_ts_table, needed, workers=args.workers)

    track_a_out = track_a(engine_rows, ts_table, repeats=args.repeats)
    for csv_name, entry in track_a_out.items():
        for engine, info in entry["engines"].items():
            if "within_class_temporal" not in info:
                log(f"Track A {csv_name}/{engine}: {info.get('note')}")
                continue
            wm = info["within_class_temporal"]["metrics"]
            delta = info["time_vs_random"]
            log(f"Track A {csv_name}/{engine}: 有效 {info['valid_n']}（恶意 {info['valid_malicious']} / "
                f"良性 {info['valid_benign']}），恶意中位年 {info['malicious_median_year']} / "
                f"良性 {info['benign_median_year']}；严格全局切分测试恶意仅 "
                f"{info['strict_global']['test_pos']} 条")
            log(f"    类内时间切分（测试 {info['within_class_temporal']['test_n']} 条，"
                f"恶意 {info['within_class_temporal']['test_pos']}）：AUC={_fmt4(wm['auc'])} vs "
                f"随机 {_fmt4(delta['auc_random_mean'])}±{_fmt4(delta['auc_random_std'])}"
                f"（差 {_fmt_delta(delta['auc_delta'])}）；"
                f"TPR@0.1%={_fmt_pct(wm['operating_points']['0.001']['tpr'])}/随机"
                f"{_fmt_pct(delta['operating_points']['0.001']['tpr_random_mean'])}；"
                f"TPR@1%={_fmt_pct(wm['operating_points']['0.010']['tpr'])}/随机"
                f"{_fmt_pct(delta['operating_points']['0.010']['tpr_random_mean'])}")

    # 2. 时间切分重训（Track B）
    log("-" * 78)
    drop_names = [names[i] for i in drop_idx]
    track_b_out = track_b(X, y, ts_cache, valid_cache, drop_idx, drop_names,
                          repeats=args.repeats)
    within_time = summarize_metric_list(track_b_out["within_class_temporal"]["time_metrics"])
    track_b_out["within_class_temporal"]["time_summary"] = within_time
    track_b_out["within_class_temporal"]["time_vs_random"] = _bucket_compare(
        _summary_as_metrics(within_time), track_b_out["random_summary"])
    ablation_time = summarize_metric_list(track_b_out["ablation_no_timestamp"]["time_metrics"])
    track_b_out["ablation_no_timestamp"]["time_summary"] = ablation_time
    track_b_out["ablation_no_timestamp"]["time_vs_random"] = _bucket_compare(
        _summary_as_metrics(ablation_time),
        track_b_out["ablation_no_timestamp"]["random_summary"])
    strict_time = track_b_out["strict_global"]["summary"]
    log(f"Track B：有效 {track_b_out['valid_n']}（恶意 {track_b_out['valid_malicious']} / "
        f"良性 {track_b_out['valid_benign']}），恶意中位年 {track_b_out['malicious_median_year']} / "
        f"良性 {track_b_out['benign_median_year']}")
    log(f"  类内时间切分：训练 {track_b_out['within_class_temporal']['train_n']} / "
        f"测试 {track_b_out['within_class_temporal']['test_n']}"
        f"（恶意 {track_b_out['within_class_temporal']['test_pos']}），切点 "
        f"{track_b_out['within_class_temporal']['cutoffs_utc']}")
    log(f"  时间切分 AUC={_fmt4(within_time['auc_mean'])}±{_fmt4(within_time['auc_std'])}，"
        f"TPR@1%FPR={_fmt_pct(within_time['operating_points']['0.010']['tpr_mean'])}")
    log(f"  随机切分 AUC={_fmt4(track_b_out['random_summary']['auc_mean'])}"
        f"±{_fmt4(track_b_out['random_summary']['auc_std'])}，"
        f"TPR@1%FPR={_fmt_pct(track_b_out['random_summary']['operating_points']['0.010']['tpr_mean'])}")
    log(f"  严格全局时间切分（测试恶意 {track_b_out['strict_global']['test_pos']} 条）："
        f"AUC={_fmt4(strict_time.get('auc_mean'))}，TPR@1%FPR="
        f"{_fmt_pct(strict_time.get('operating_points', {}).get('0.010', {}).get('tpr_mean'))}"
        f"（样本不足，仅透明度参考）")
    log(f"  去 timestamp 消融：时间 AUC={_fmt4(ablation_time['auc_mean'])}，"
        f"随机 AUC={_fmt4(track_b_out['ablation_no_timestamp']['random_summary']['auc_mean'])}，"
        f"差 {_fmt_delta(track_b_out['ablation_no_timestamp']['time_vs_random']['auc_delta'])}")
    log(f"  类内时间测试侧漂移曲线桶数：{len(track_b_out['drift_curve_test'])}")

    # 3. 结论摘要
    def _tps(summary: dict, target: str) -> float | None:
        op = summary.get("operating_points", {}).get(target)
        return op.get("tpr_mean") if op else None

    conclusion = {
        "question": "时间切分是否比随机切分更难？难多少？",
        "data_issue": {
            "label_era_confound": True,
            "malicious_median_year": int(np.median([_year(t) for t in ts_cache[valid_cache & (y == 1)]])),
            "benign_median_year": int(np.median([_year(t) for t in ts_cache[valid_cache & (y == 0)]])),
            "strict_global_test_positives": track_b_out["strict_global"]["test_pos"],
            "statement": ("PE 编译时间与标签强相关：恶意样本集中在 2003-2008，良性样本集中在 "
                          "2021-2026。题目要求的全局时间切分（较早 70% 训练 / 较晚 30% 测试）"
                          "会把几乎所有恶意留在训练侧，测试侧只剩个位数~几十条恶意，"
                          "TPR@FPR 指标不可用；因此同时报告类内时间切分（两类各自取较晚 30%）"
                          "作为可行时间桶，结论以它为主，但它仍受年代混杂影响。"),
        },
        "track_b_headline": {
            "within_class_time_auc": within_time["auc_mean"],
            "within_class_time_auc_std": within_time["auc_std"],
            "random_auc": track_b_out["random_summary"]["auc_mean"],
            "random_auc_std": track_b_out["random_summary"]["auc_std"],
            "auc_delta": track_b_out["within_class_temporal"]["time_vs_random"]["auc_delta"],
        },
        "track_b_operating_points": {
            target: {
                "tpr_time": within_time["operating_points"][target]["tpr_mean"],
                "tpr_random": track_b_out["random_summary"]["operating_points"][target]["tpr_mean"],
                "delta": track_b_out["within_class_temporal"]["time_vs_random"][
                    "operating_points"][target]["delta"],
            }
            for target in ("0.001", "0.005", "0.010")
            if target in within_time.get("operating_points", {})
            and target in track_b_out["random_summary"].get("operating_points", {})
        },
        "strict_global_track_b": {
            "test_pos": track_b_out["strict_global"]["test_pos"],
            "auc": strict_time.get("auc_mean"),
            "tpr_at_0.010": _tps(strict_time, "0.010"),
            "note": "测试恶意 <50，指标只作透明度参考，不用于结论",
        },
        "timestamp_quality": {
            "zero": zero_cache, "future": future_cache, "before_1990": pre1990_cache,
            "valid": int(valid_cache.sum()), "valid_ratio": float(valid_cache.mean()),
        },
        "caveats": [
            "Track A 的既有分数来自已在整语料上训练过的生产模型：恶意样本基本在训练集内，"
            "所以 Track A 只说明「分数随年代是否漂移」，不能当泛化能力。",
            "Track B 才是真正的漂移实验：按时间重训、测试侧完全不参与选阈值/早停；"
            "但类内时间切分不是单一绝对年代（恶性测试侧偏 2008-2027，良性测试侧偏 2025-2029），"
            "性能下降同时包含年代漂移与两类年代不重叠的成分。",
            "全局时间切分因标签-年代混杂不可用于 TPR/FPR 结论，已如实报告测试侧恶意数。",
            "时间戳是 PE 编译时间，可被加壳/伪造（27% 为未来时间、6% 早于 1990），已按 "
            "1990..2030 排除并记录数量；剩余样本仍可能有少量伪造时间。",
        ],
    }

    # 4. 落盘
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "script": "tools/eval_temporal.py",
        "protocol": {
            "timestamp_source": "PE FileHeader.TimeDateStamp（general/timestamp_raw）",
            "time_window_utc": [time.strftime("%Y-%m-%d", time.gmtime(TS_MIN)),
                                time.strftime("%Y-%m-%d", time.gmtime(TS_MAX))],
            "splits": {
                "strict_global": "全局按时间排序：训练=较早 70%，测试=较晚 30%，边界不重叠",
                "within_class_temporal": "可行时间桶：每个类别内部各自取较早 70% / 较晚 30%",
            },
            "threshold_rule": "FPR 阈值=训练侧良性分数在 (1-target) 的分位点；测试侧只看不调",
            "target_fprs": list(TARGET_FPRS),
            "random_control": f"同测试比例的随机分层切分，重复 {args.repeats} 次，报 mean±sd",
            "track_b_model": "LightGBM 与部署树模型同超参（lr 0.05/num_leaves 63/早停 50）",
            "drift_curve": "按编译年份分桶（相邻年份合并到至少 80 条）；单类桶只报召回或 FPR，"
                           "两类都够才报 AUC",
        },
        "data_coverage": {
            "manifest": {"path": "data/corpus/manifest.csv", "rows": len(manifest),
                         "malicious": 1874, "benign": 19924, "families": 98,
                         "note": "全量口径 21,798 条"},
            "feature_cache": {"path": "data/cache/features.npz", "rows": len(sha),
                              "malicious": int(y.sum()), "benign": int((y == 0).sum()),
                              "note": "训练语料（平衡集 1:3.5），非全量"},
            "score_csv": {
                "v5": {"path": "data/reports/manifest_scores_v5.csv",
                       "rows": len(engine_rows["v5"]),
                       "note": "8,337 条真实评分快照（tree_lgbm_v5 旧树模型；无 vision 列）"},
                "v7_21k": {"path": "data/reports/manifest_scores_v7_21k.csv",
                           "rows": len(engine_rows["v7_21k"]),
                           "note": "7,874 条 21k 抽样真实评分（全部 1,874 恶意 + 6,000 良性；"
                                   "部署树模型；无 vision 列）"},
                "coverage_note": "v5/v7 覆盖集不同，本脚本分别评估、不合并，避免把抽样当全量。",
            },
        },
        "timestamp_quality": conclusion["timestamp_quality"],
        "era_distribution_valid": era_distribution(ts_cache[valid_cache], y[valid_cache]),
        "track_a_existing_scores": track_a_out,
        "track_b_retrain": track_b_out,
        "conclusion": conclusion,
    }
    REPORT_JSON.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    log(f"报告 -> {REPORT_JSON}")

    curves = {
        "generated_at": report["generated_at"],
        "track_a": {
            csv_name: {engine: {"test": info.get("drift_curve_test", []),
                                "all_descriptive": info.get("drift_curve_all_descriptive", [])}
                       for engine, info in entry["engines"].items()}
            for csv_name, entry in track_a_out.items()
        },
        "track_b_retrain": {
            "test": track_b_out.get("drift_curve_test", []),
            "all_descriptive": track_b_out.get("drift_curve_all_descriptive", []),
        },
    }
    CURVES_JSON.write_text(json.dumps(curves, indent=2, ensure_ascii=False), encoding="utf-8")
    log(f"漂移曲线 -> {CURVES_JSON}")

    # 5. 控制台摘要
    log("-" * 78)
    log("Track A 既有分数（类内时间切分 vs 随机切分）")
    for csv_name, entry in track_a_out.items():
        for engine, info in entry["engines"].items():
            if "within_class_temporal" not in info:
                continue
            wm = info["within_class_temporal"]["metrics"]
            rs = info["random_summary"]
            log(f"  {csv_name}/{engine:>10s}  AUC 时间={_fmt4(wm['auc'])} "
                f"随机={_fmt4(rs.get('auc_mean'))}±{_fmt4(rs.get('auc_std'))} | "
                + " ".join(f"TPR@{k}={_fmt_pct(v['tpr'])}/随机"
                           f"{_fmt_pct(rs['operating_points'][k]['tpr_mean'])}"
                           for k, v in wm["operating_points"].items())
                + f" | 严格全局测试恶意={info['strict_global']['test_pos']}")
    log("-" * 78)
    log("Track B 时间重训（类内时间切分 vs 随机切分）")
    for label, summary in (("with_ts", within_time), ("no_ts", ablation_time)):
        rs = (track_b_out["random_summary"] if label == "with_ts"
              else track_b_out["ablation_no_timestamp"]["random_summary"])
        log(f"  {label:>8s}  AUC 时间={_fmt4(summary.get('auc_mean'))} "
            f"随机={_fmt4(rs.get('auc_mean'))}±{_fmt4(rs.get('auc_std'))} | "
            + " ".join(f"TPR@{k}={_fmt_pct(v['tpr_mean'])}/随机"
                       f"{_fmt_pct(rs['operating_points'][k]['tpr_mean'])}"
                       for k, v in summary["operating_points"].items()))
    log("-" * 78)
    log("Track B 类内时间测试侧漂移曲线（按编译年份）")
    for row in track_b_out["drift_curve_test"]:
        log(f"  {row['years']:>10s} n={row['n']:>5d} 恶意={row['n_pos']:>4d} 良性={row['n_neg']:>5d} "
            f"AUC={_fmt4(row['auc'])} 召回@1%FPR={_fmt_pct(row['recall_at_fixed_threshold'])} "
            f"FPR={_fmt_pct(row['fpr_at_fixed_threshold'])}")
    log("-" * 78)
    log("Track B 全语料年代可分性（描述性，含训练样本）")
    for row in track_b_out["drift_curve_all_descriptive"]:
        log(f"  {row['years']:>10s} n={row['n']:>5d} 恶意={row['n_pos']:>4d} 良性={row['n_neg']:>5d} "
            f"AUC={_fmt4(row['auc'])} 召回@1%FPR={_fmt_pct(row['recall_at_fixed_threshold'])}")
    log("完成")
    flush_log()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

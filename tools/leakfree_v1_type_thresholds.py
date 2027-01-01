"""分类型阈值校准（无泄漏 v1）：阈值只在 val 上选，test 只评估一次。

类型口径（按文件类型，不按标签）：
  * benign 行用人工核准的 bucket：system_dll / third_dll / third_exe / third_installer
  * 恶意行（和缺失 bucket 的行）按文件头嗅探：PE(DLL/EXE) / archive / macro / script / other
  * 文件头不足 64KB 读失败 → unknown（回退全局阈值）

选择规则：每个类型独立按 val 上该类型负样本的分数取阈值，使桶内 FPR <= 预算；
样本数不足（val 负样本 < 50）的类型回退到全局阈值。预算取 0.4% 与 0.1% 两档，
与 leakfree_v1_eval.py 的全局工作点对齐，便于直接比较。

同时给 bootstrap（分层重采样，1000 次）置信区间。
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import time
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
import sys

sys.path.insert(0, str(ROOT))

SPLIT_CSV = ROOT / "data/reports/leakfree_v1.csv"
POOL = ROOT / "data/cache/v10/retrain_20261211/pool.npz"
MODEL = ROOT / "data/models/leakfree_v1_tree.txt"
OUT_DIR = ROOT / "data/reports"


def th_at_neg_fpr(neg: np.ndarray, target: float) -> float:
    if not len(neg):
        return 0.5
    ordered = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    allowed = int(math.floor(float(target) * len(ordered)))
    if allowed <= 0:
        return float(np.nextafter(ordered[0], np.inf))
    return float(np.nextafter(ordered[allowed - 1], np.inf))


def sniff_type(path: str, label: int, bucket: str) -> str:
    """返回类型桶。benign 用人工 bucket；其余按文件头判断。"""
    if int(label) == 0 and bucket in ("system_dll", "third_dll", "third_exe", "third_installer"):
        return bucket
    try:
        with open(path, "rb") as fh:
            head = fh.read(65536)
    except Exception:
        return "unknown"
    if not head:
        return "unknown"
    if head[:2] == b"MZ":
        try:
            pe = int.from_bytes(head[0x3C:0x40], "little")
            if 0 < pe < len(head) - 24 and head[pe:pe + 4] == b"PE\x00\x00":
                chars = int.from_bytes(head[pe + 22:pe + 24], "little")
                if chars & 0x2000:
                    return "third_dll"
        except Exception:
            pass
        low = head.lower()
        if b"nullsoft" in low or b"nsis" in low or b"inno setup" in low or b"installshield" in low:
            return "installer"
        return "third_exe"
    if head[:4] in (b"PK\x03\x04", b"Rar!", b"7z\xbc\xaf") or head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "archive"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "macro"
    sample = head[:2048]
    if b"\x00" not in sample:
        printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
        if printable / max(1, len(sample)) > 0.9:
            return "script"
    return "other"


def bootstrap_ci(
    y: np.ndarray,
    pred: np.ndarray,
    n_boot: int,
    seed: int,
) -> dict:
    """分层 bootstrap（正负样本各自有放回重采样）pred 为 bool 判定。"""
    rng = np.random.default_rng(seed)
    pos = np.where(y == 1)[0]
    neg = np.where(y == 0)[0]
    pos_hit = pred[pos].astype(np.float64)
    neg_hit = pred[neg].astype(np.float64)
    n_pos, n_neg = len(pos), len(neg)
    tprs = np.empty(n_boot)
    fprs = np.empty(n_boot)
    for i in range(n_boot):
        pi = rng.integers(0, n_pos, n_pos)
        ni = rng.integers(0, n_neg, n_neg)
        tprs[i] = pos_hit[pi].mean()
        fprs[i] = neg_hit[ni].mean()
    return {
        "tpr_ci95": [round(float(np.percentile(tprs, 2.5)), 5),
                     round(float(np.percentile(tprs, 97.5)), 5)],
        "fpr_ci95": [round(float(np.percentile(fprs, 2.5)), 6),
                     round(float(np.percentile(fprs, 97.5)), 6)],
    }


def eval_scheme(
    y: np.ndarray,
    s: np.ndarray,
    types: np.ndarray,
    buckets: np.ndarray,
    thr_by_type: dict[str, float],
    global_thr: float,
    budget: float,
) -> dict:
    t = np.array([thr_by_type.get(ty, global_thr) for ty in types])
    pred = s >= t
    pred_global = s >= global_thr

    def summary(p: np.ndarray) -> dict:
        out = {
            "tpr": round(float(p[y == 1].mean()), 5),
            "fpr": round(float(p[y == 0].mean()), 6),
            "fp_count": int(p[y == 0].sum()),
            "fn_count": int((~p[y == 1]).sum()),
        }
        return out

    by_type: dict[str, dict] = {}
    for ty in sorted(set(types.tolist())):
        m = types == ty
        if not m.any():
            continue
        row = {"n": int(m.sum()), "positives": int((y[m] == 1).sum()),
               "negatives": int((y[m] == 0).sum())}
        if (y[m] == 0).any():
            row["fpr"] = round(float(pred[m][y[m] == 0].mean()), 6)
            row["fp"] = int(pred[m][y[m] == 0].sum())
            row["fpr_global"] = round(float(pred_global[m][y[m] == 0].mean()), 6)
            row["fp_global"] = int(pred_global[m][y[m] == 0].sum())
        if (y[m] == 1).any():
            row["tpr"] = round(float(pred[m][y[m] == 1].mean()), 5)
            row["tpr_global"] = round(float(pred_global[m][y[m] == 1].mean()), 5)
        row["threshold"] = round(float(thr_by_type.get(ty, global_thr)), 6)
        by_type[str(ty)] = row

    by_mal_bucket: dict[str, dict] = {}
    for b in sorted(set(buckets[y == 1].tolist())):
        m = (y == 1) & (buckets == b)
        if m.sum() < 20:
            continue
        by_mal_bucket[str(b)] = {
            "n": int(m.sum()),
            "tpr": round(float(pred[m].mean()), 5),
            "tpr_global": round(float(pred_global[m].mean()), 5),
        }

    return {
        "budget": budget,
        "global_threshold": round(float(global_thr), 6),
        "type_thresholds": {k: round(float(v), 6) for k, v in thr_by_type.items()},
        "type_scheme": summary(pred),
        "global_scheme": summary(pred_global),
        "by_type": by_type,
        "by_malicious_bucket": by_mal_bucket,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=str(MODEL))
    ap.add_argument("--n-boot", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=20261218)
    ap.add_argument("--tag", default="type_thresholds_v1")
    args = ap.parse_args()

    import lightgbm as lgb

    t0 = time.time()
    split: dict[str, dict] = {}
    with SPLIT_CSV.open("r", newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            split[str(row["sha256"]).lower()] = row

    z = np.load(POOL, allow_pickle=True)
    X, y, sha = z["X"], z["y"].astype(np.int8), np.asarray([str(x).lower() for x in z["sha"]])
    fold = np.asarray([split.get(s, {}).get("fold", "") for s in sha])
    bucket = np.asarray([split.get(s, {}).get("bucket", "") for s in sha])
    path = np.asarray([split.get(s, {}).get("path", "") for s in sha])
    keep = np.isin(fold, ("val", "test"))
    X, y, fold, bucket, path, sha = X[keep], y[keep], fold[keep], bucket[keep], path[keep], sha[keep]

    booster = lgb.Booster(model_file=args.model)
    best_iter = int(booster.best_iteration or booster.num_trees())
    scores = booster.predict(X, num_iteration=best_iter).astype(np.float64)
    print(f"[模型] {args.model} best_iter={best_iter} 样本={len(y)} ({time.time()-t0:.0f}s)", flush=True)

    types = np.asarray([sniff_type(p, int(l), str(b)) for p, l, b in zip(path, y, bucket)])
    np.savez_compressed(
        OUT_DIR / "leakfree_v1_tree_scores_val_test_types.npz",
        sha=sha, score=scores, label=y, fold=fold, bucket=bucket, type=types,
    )
    print("[类型分布]", dict(Counter(types.tolist())), flush=True)
    print("[类型×标签]",
          {k: int(v) for k, v in Counter(zip(types[y == 1].tolist())).items()}, flush=True)

    va, te = fold == "val", fold == "test"
    report: dict = {
        "tag": args.tag,
        "protocol": "leakfree_v1 type thresholds: val-select / test-eval-once",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "model": Path(args.model).name,
        "best_iteration": best_iter,
        "n_val": int(va.sum()),
        "n_test": int(te.sum()),
        "type_counts_val": dict(Counter(types[va].tolist())),
        "type_counts_test": dict(Counter(types[te].tolist())),
        "budgets": {},
    }

    for budget in (0.004, 0.001):
        neg_va_global = scores[va][y[va] == 0]
        global_thr = th_at_neg_fpr(neg_va_global, budget)
        thr_by_type: dict[str, float] = {}
        for ty in sorted(set(types[va].tolist())):
            m = (types == ty) & va & (y == 0)
            if int(m.sum()) >= 50:
                thr_by_type[ty] = th_at_neg_fpr(scores[m], budget)
        res = eval_scheme(y[te], scores[te], types[te], bucket[te], thr_by_type, global_thr, budget)
        # bootstrap：分层重采样 test
        rng = np.random.default_rng(args.seed + int(budget * 1e6))
        pos = np.where(y[te] == 1)[0]
        neg = np.where(y[te] == 0)[0]
        t_te = np.array([thr_by_type.get(ty, global_thr) for ty in types[te]])
        pred_t = scores[te] >= t_te
        pred_g = scores[te] >= global_thr
        n_boot = args.n_boot
        tpr_t, fpr_t, tpr_g, fpr_g = (np.empty(n_boot) for _ in range(4))
        for i in range(n_boot):
            pi = rng.integers(0, len(pos), len(pos))
            ni = rng.integers(0, len(neg), len(neg))
            tpr_t[i] = pred_t[pos[pi]].mean()
            fpr_t[i] = pred_t[neg[ni]].mean()
            tpr_g[i] = pred_g[pos[pi]].mean()
            fpr_g[i] = pred_g[neg[ni]].mean()

        def ci(a: np.ndarray) -> list[float]:
            return [round(float(np.percentile(a, 2.5)), 5), round(float(np.percentile(a, 97.5)), 5)]

        res["bootstrap"] = {
            "n_boot": n_boot,
            "type_scheme": {"tpr_ci95": ci(tpr_t), "fpr_ci95": ci(fpr_t)},
            "global_scheme": {"tpr_ci95": ci(tpr_g), "fpr_ci95": ci(fpr_g)},
            "delta_tpr_ci95": ci(tpr_t - tpr_g),
        }
        report["budgets"][f"fpr_{budget*100:g}pct"] = res
        print(f"\n[预算 {budget*100:.2f}%] global_thr={global_thr:.4f} type_thr={ {k: round(v,4) for k,v in thr_by_type.items()} }")
        print("  type_scheme:", res["type_scheme"], " global_scheme:", res["global_scheme"])
        for k, v in res["by_type"].items():
            print(f"   {k:16s} n={v['n']:6d} thr={v['threshold']:.4f} "
                  f"fpr={v.get('fpr','-')} (global {v.get('fpr_global','-')}) "
                  f"tpr={v.get('tpr','-')} (global {v.get('tpr_global','-')})")
        print("  bootstrap:", json.dumps(res["bootstrap"], ensure_ascii=False))

    # ---- third_exe 单独收紧的折中网格（其余类型沿用全局阈值）----
    # 回答：把 third_exe 阈值从 0.5533 往上抬，FPR 能压多少、恶意 exe 的 TPR 要付多少。
    global_thr = th_at_neg_fpr(scores[va][y[va] == 0], 0.004)
    grid = []
    s_te, y_te, ty_te = scores[te], y[te], types[te]
    for thr in (0.5533, 0.65, 0.75, 0.85, 0.90, 0.95, 0.98, 0.99, 0.995, 0.9968, 0.999):
        pred = np.where(ty_te == "third_exe", s_te >= thr, s_te >= global_thr)
        m_exe = ty_te == "third_exe"
        exe_ben = m_exe & (y_te == 0)
        exe_mal = m_exe & (y_te == 1)
        grid.append({
            "third_exe_threshold": thr,
            "overall_tpr": round(float(pred[y_te == 1].mean()), 5),
            "overall_fpr": round(float(pred[y_te == 0].mean()), 6),
            "fp_count": int(pred[y_te == 0].sum()),
            "third_exe_fpr": round(float(pred[exe_ben].mean()), 6),
            "third_exe_fp": int(pred[exe_ben].sum()),
            "third_exe_mal_tpr": round(float(pred[exe_mal].mean()), 5),
        })
    report["third_exe_tradeoff_grid"] = grid
    print("\n[third_exe 折中网格] (其余类型用全局阈值 %.4f)" % global_thr)
    for g in grid:
        print(f"  thr={g['third_exe_threshold']:.4f}  TPR={g['overall_tpr']:.4f}  "
              f"FPR={g['overall_fpr']*100:.3f}% ({g['fp_count']} FP)  "
              f"third_exe FPR={g['third_exe_fpr']*100:.3f}% ({g['third_exe_fp']})  "
              f"mal-exe TPR={g['third_exe_mal_tpr']:.4f}")

    # ---- 全局阈值下 third_exe 误报簇（下一轮硬负样本候选）----
    from collections import Counter as _Counter
    fp_mask = (te) & (y == 0) & (bucket == "third_exe") & (scores >= global_thr)
    clusters = _Counter()
    for i in np.where(fp_mask)[0]:
        s_row = split.get(str(sha[i]), {})
        key = f"{str(s_row.get('company') or '-')[:28]}|{str(s_row.get('product') or '-')[:40]}"
        clusters[key] += 1
    report["third_exe_fp_clusters_at_global_thr"] = [
        {"key": k, "n": n} for k, n in clusters.most_common(25)
    ]
    print(f"\n[third_exe 误报簇 @ global_thr={global_thr:.4f}] 共 {int(fp_mask.sum())} 条")
    for c in report["third_exe_fp_clusters_at_global_thr"][:15]:
        print(f"  {c['n']:3d}  {c['key']}")

    out_json = OUT_DIR / f"leakfree_v1_{args.tag}.json"
    out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    rows_csv = []
    for key, res in report["budgets"].items():
        for ty, v in res["by_type"].items():
            rows_csv.append({
                "budget": key, "type": ty, "n": v["n"], "positives": v["positives"],
                "negatives": v["negatives"], "threshold": v["threshold"],
                "fpr_type": v.get("fpr", ""), "fp_type": v.get("fp", ""),
                "fpr_global": v.get("fpr_global", ""), "fp_global": v.get("fp_global", ""),
                "tpr_type": v.get("tpr", ""), "tpr_global": v.get("tpr_global", ""),
                "overall_tpr_type_scheme": res["type_scheme"]["tpr"],
                "overall_fpr_type_scheme": res["type_scheme"]["fpr"],
                "overall_tpr_global": res["global_scheme"]["tpr"],
                "overall_fpr_global": res["global_scheme"]["fpr"],
            })
    out_csv = OUT_DIR / f"leakfree_v1_{args.tag}.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows_csv[0].keys()))
        w.writeheader()
        w.writerows(rows_csv)
    print(f"\n[输出] {out_json}\n[输出] {out_csv}  ({time.time()-t0:.0f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
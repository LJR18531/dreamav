"""在冻结的无泄漏测试集上做引擎级消融。

固定同一批测试样本，只改引擎开关，回答两件事：

1. 分数排序（树 / +CNN / +stack）本身够不够；
2. 证据层（YARA / Enzyme / kNN / modern / openset / receptor / fpguard）各自
   把良性样本抬成恶意或压成可疑的幅度有多大。

输出每个 profile 的：
* 分数口径：PR-AUC、ROC-AUC、TPR@FPR=1%/0.1%；
* 判定口径：恶意率（良性侧 = 误报）、检出率（恶意+可疑）、纯恶意率；
* 误报簇：按 bucket / 厂商 / 产品聚合的 FP TopN 与原因片段。

用法：
    python tools/leakfree_v1_engine_ablation.py --total 800 --workers 6
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

SPLIT_CSV = ROOT / "data/reports/leakfree_v1.csv"
OUT_DIR = ROOT / "data/reports"

# 每个 profile：engines 显式列出即「只开这些」；stack 单独控制。
# 证据层消融默认不带 hashes（黑名单会直接短路，掩盖模型/规则的真实贡献）。
PROFILES: dict[str, dict[str, Any]] = {
    "full":            {"engines": None, "stack": True},
    "tree_only":       {"engines": ["tree"], "stack": False},
    "tree_cnn":        {"engines": ["tree", "cnn"], "stack": False},
    "tree_cnn_stack":  {"engines": ["tree", "cnn"], "stack": True},
    "no_evidence":     {"engines": ["tree", "cnn", "hashes"], "stack": True},
    "no_yara":         {"engines": ["tree", "cnn", "hashes", "packers", "enzyme", "knn",
                                    "openset", "modern", "scripts", "receptor", "fpguard"],
                        "stack": True},
    "no_enzyme":       {"engines": ["tree", "cnn", "hashes", "yara", "knn", "openset",
                                    "modern", "scripts", "receptor", "fpguard"], "stack": True},
    "no_fpguard":      {"engines": ["tree", "cnn", "hashes", "packers", "enzyme", "yara",
                                    "knn", "openset", "modern", "scripts", "receptor"],
                        "stack": True},
    "no_cnn":          {"engines": ["tree", "hashes", "packers", "enzyme", "yara", "knn",
                                    "openset", "modern", "scripts", "receptor", "fpguard"],
                        "stack": True},
    # 单层证据增量（从 tree 出发，一次只加一层）
    "ev_yara":         {"engines": ["tree", "yara"], "stack": False},
    "ev_enzyme":       {"engines": ["tree", "packers", "enzyme"], "stack": False},
    "ev_modern":       {"engines": ["tree", "modern"], "stack": False},
    "ev_knn":          {"engines": ["tree", "knn"], "stack": False},
    "ev_openset":      {"engines": ["tree", "openset"], "stack": False},
    "ev_fpguard":      {"engines": ["tree", "fpguard"], "stack": False},
    "ev_all":          {"engines": ["tree", "packers", "enzyme", "yara", "knn", "openset",
                                    "modern", "scripts", "fpguard"], "stack": False},
    # 不带 hashes 的完整判定（hashes 黑/白名单会短路，掩盖规则层贡献）
    "nh_full":         {"engines": ["tree", "cnn", "packers", "enzyme", "yara", "knn", "openset",
                                    "modern", "scripts", "receptor", "fpguard"], "stack": False},
    "nh_no_yara":      {"engines": ["tree", "cnn", "packers", "enzyme", "knn", "openset",
                                    "modern", "scripts", "receptor", "fpguard"], "stack": False},
    "nh_no_enzyme":    {"engines": ["tree", "cnn", "yara", "knn", "openset",
                                    "modern", "scripts", "receptor", "fpguard"], "stack": False},
    "nh_no_fpguard":   {"engines": ["tree", "cnn", "packers", "enzyme", "yara", "knn", "openset",
                                    "modern", "scripts", "receptor"], "stack": False},
    "nh_no_modern":    {"engines": ["tree", "cnn", "packers", "enzyme", "yara", "knn", "openset",
                                    "scripts", "receptor", "fpguard"], "stack": False},
    "nh_no_cnn":       {"engines": ["tree", "packers", "enzyme", "yara", "knn", "openset",
                                    "modern", "scripts", "receptor", "fpguard"], "stack": False},
    "nh_tree_ev":      {"engines": ["tree", "packers", "enzyme", "yara", "knn", "openset",
                                    "modern", "scripts", "receptor", "fpguard"], "stack": False},
    # 交互项：CNN 与证据层同时打开，定位 nh_full 的 TPR@FPR0.1% 崩塌来源
    "ic_tree_cnn_modern":        {"engines": ["tree", "cnn", "modern"], "stack": False},
    "ic_tree_cnn_enzyme":        {"engines": ["tree", "cnn", "packers", "enzyme"], "stack": False},
    "ic_tree_cnn_modern_enzyme": {"engines": ["tree", "cnn", "packers", "enzyme", "modern"], "stack": False},
}

_ENGINE: Any = None


def load_rows(per_bucket: int, seed: int, fold: str = "test") -> list[dict[str, str]]:
    rows = [r for r in csv.DictReader(SPLIT_CSV.open(encoding="utf-8")) if r["fold"] == fold]
    import random

    rng = random.Random(seed)
    by_bucket: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for r in rows:
        by_bucket[(r["label"], r["bucket"])].append(r)
    picked: list[dict] = []
    for key, items in sorted(by_bucket.items()):
        rng.shuffle(items)
        picked.extend(items[:per_bucket])
    return picked


def _init_worker(engines: list[str] | None, stack: bool, fast: bool, tree_model: str,
                 disagreement_lift: bool = False, malicious_margin: float = -1.0,
                 tree_protect_margin: float = -1.0) -> None:
    global _ENGINE
    from dreamav.config import load_config
    from dreamav.scan.engine import ScanEngine

    cfg = load_config()
    cfg.set("fusion.disagreement_lift", bool(disagreement_lift))
    if malicious_margin >= 0:
        cfg.set("unpack.malicious_margin", float(malicious_margin))
    if tree_protect_margin >= 0:
        cfg.set("fusion.tree_protect_margin", float(tree_protect_margin))
    if tree_model:
        # 用无泄漏重训的树替换生产树，同时禁用辅助树/stack（它们都在旧随机切分上训练过）
        cfg.set("models.tree", f"{tree_model}.txt")
        cfg.set("models.tree_meta", f"{tree_model}.meta.json")
        cfg.set("models.tree_aux", "")
        cfg.set("models.tree_aux_weight", 0.0)
        stack = False  # 新树与旧 stack 的基模型不匹配，加载会失败，直接关
    cfg.set("stack.enabled", bool(stack))
    cfg.set("sandbox.enabled", False)
    cfg.set("vision.enabled", False)
    cfg.set("cache.enabled", False)  # 防止缓存把上一 profile 的判定带进来
    cfg.set("openset.escalate", False)
    if fast:
        # 消融关注判定逻辑，不关注脱壳深度；否则单样本数秒，跑不动
        cfg.set("unpack.generic", False)
        cfg.set("unpack.extra", False)
        cfg.set("unpack.max_depth", 1)
        cfg.set("unpack.installer_model_scan", False)
        cfg.set("unpack.installer_script_scan", False)
        cfg.set("receptor.isolate", False)
    _ENGINE = ScanEngine(cfg, engines=engines)


def _scan(item: dict[str, str]) -> dict[str, Any]:
    global _ENGINE
    from dreamav.scan.verdict import Verdict

    started = time.perf_counter()
    out: dict[str, Any] = {
        "sha256": item["sha256"], "label": int(item["label"]), "bucket": item["bucket"],
        "family": item["family"], "company": item["company"], "product": item["product"],
        "desc": item["desc"], "group_id": item["group_id"],
    }
    try:
        res = _ENGINE.scan_file(item["path"])
        out.update(
            verdict=res.verdict.value,
            score=round(float(res.score), 6),
            tree=(None if res.engines.get("tree") is None else round(float(res.engines["tree"]), 6)),
            cnn=(None if res.engines.get("cnn") is None else round(float(res.engines["cnn"]), 6)),
            stack=(None if res.engines.get("stack") is None else round(float(res.engines["stack"]), 6)),
            modern=(None if res.engines.get("modern") is None else round(float(res.engines["modern"]), 6)),
            yara_hits=[str(h.get("rule") or h.get("name") or h) for h in (res.yara_hits or [])][:5],
            reasons=[str(x)[:160] for x in (res.reasons or [])][:6],
            elapsed_ms=round((time.perf_counter() - started) * 1000.0, 1),
        )
        inner_agg = (res.unpacked or {}).get("inner_agg") if isinstance(res.unpacked, dict) else None
        if isinstance(inner_agg, dict):
            out["inner_action"] = inner_agg.get("action")
            out["inner_cal"] = inner_agg.get("calibrated_inner")
            out["inner_tree"] = (inner_agg.get("top") or {}).get("tree")
        out["counter_evidence"] = res.counter_evidence or []
    except Exception as exc:
        out.update(verdict=Verdict.ERROR.value, score=None, error=f"{type(exc).__name__}: {exc}",
                   elapsed_ms=round((time.perf_counter() - started) * 1000.0, 1))
    return out


def _tpr_at_fpr(y, s, target):
    from sklearn.metrics import roc_curve

    import numpy as np

    fpr, tpr, _ = roc_curve(y, s)
    valid = np.where(fpr <= target)[0]
    return float(tpr[valid[-1]]) if len(valid) else 0.0


def metrics(rows: list[dict], threshold: float, suspicious: float) -> dict:
    import numpy as np
    from sklearn.metrics import average_precision_score, roc_auc_score

    ok = [r for r in rows if r.get("score") is not None]
    y = np.asarray([r["label"] for r in ok])
    s = np.asarray([r["score"] for r in ok], dtype=float)
    mal = [r for r in ok if r["label"] == 1]
    ben = [r for r in ok if r["label"] == 0]
    out: dict[str, Any] = {
        "n": len(ok), "errors": len(rows) - len(ok),
        "malicious": len(mal), "benign": len(ben),
        "score_metrics": {},
        "verdict_metrics": {},
        "mean_ms": round(sum(float(r.get("elapsed_ms") or 0) for r in ok) / max(1, len(ok)), 1),
    }
    if len(mal) and len(ben):
        out["score_metrics"] = {
            "roc_auc": round(float(roc_auc_score(y, s)), 6),
            "pr_auc": round(float(average_precision_score(y, s)), 6),
            "tpr_at_fpr_1pct": round(_tpr_at_fpr(y, s, 0.01), 5),
            "tpr_at_fpr_0.1pct": round(_tpr_at_fpr(y, s, 0.001), 5),
        }
    if mal:
        vc = Counter(r["verdict"] for r in mal)
        out["verdict_metrics"].update(
            detected_pct=round(100.0 * (vc["malicious"] + vc["suspicious"]) / len(mal), 2),
            pure_malicious_pct=round(100.0 * vc["malicious"] / len(mal), 2),
            false_negative=vc["clean"] + vc["error"],
        )
    if ben:
        bv = Counter(r["verdict"] for r in ben)
        out["verdict_metrics"].update(
            fp_pct=round(100.0 * bv["malicious"] / len(ben), 3),
            soft_fp_pct=round(100.0 * (bv["malicious"] + bv["suspicious"]) / len(ben), 2),
            clean_pct=round(100.0 * bv["clean"] / len(ben), 2),
        )
    # 误报簇：判成 malicious 的良性样本按 厂商/产品 聚合
    fp = [r for r in ben if r["verdict"] == "malicious"]
    clusters: Counter = Counter()
    for r in fp:
        key = f"{r.get('bucket')}|{r.get('company') or '-'}|{r.get('product') or '-'}"
        clusters[key] += 1
    out["fp_clusters"] = [{"key": k, "n": n} for k, n in clusters.most_common(15)]
    out["fp_samples"] = [
        {"sha256": r["sha256"], "bucket": r["bucket"], "company": r.get("company"),
         "product": r.get("product"), "desc": r.get("desc"), "score": r["score"],
         "reasons": r.get("reasons")}
        for r in fp[:15]
    ]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-bucket", type=int, default=120, help="每个 (label,bucket) 抽多少条")
    ap.add_argument("--total", type=int, default=0, help="总上限（0=按 per-bucket）")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--tag", default="v1")
    ap.add_argument("--seed", type=int, default=20261218)
    ap.add_argument("--no-fast", action="store_true", help="保留完整脱壳（很慢）")
    ap.add_argument("--tree-model", default="", help="用 data/models/<name>.txt 替换生产树（无泄漏重训）")
    ap.add_argument("--disagreement-lift", action="store_true",
                    help="启用旧行为：引擎分歧时把分数抬向 top（默认关闭）")
    ap.add_argument("--malicious-margin", type=float, default=-1.0,
                    help="覆盖 unpack.malicious_margin（敏感性测试；<0 用配置默认）")
    ap.add_argument("--profiles", default="", help="逗号分隔，只跑指定 profile")
    ap.add_argument("--sample-csv", default="",
                    help="复用已冻结的样本清单（如 ablation_sample_v1.csv，900 条）")
    ap.add_argument("--all-test", action="store_true",
                    help="全量 leakfree test（fold=test 的 30,532 行），忽略抽样参数")
    ap.add_argument("--all-val", action="store_true",
                    help="全量 leakfree val（fold=val 的 30,533 行），用于阈值/参数选择")
    ap.add_argument("--tree-protect-margin", type=float, default=-1.0,
                    help="覆盖 fusion.tree_protect_margin（<0 用配置默认）")
    args = ap.parse_args()

    if args.all_test:
        rows = [r for r in csv.DictReader(SPLIT_CSV.open(encoding="utf-8"))
                if r["fold"] == "test"]
        print(f"[样本] 全量 leakfree test：{len(rows)} 条", flush=True)
    elif args.all_val:
        rows = [r for r in csv.DictReader(SPLIT_CSV.open(encoding="utf-8"))
                if r["fold"] == "val"]
        print(f"[样本] 全量 leakfree val：{len(rows)} 条", flush=True)
    elif args.sample_csv:
        p = Path(args.sample_csv)
        if not p.is_absolute():
            p = OUT_DIR / p
        rows = list(csv.DictReader(p.open(encoding="utf-8")))
        for r in rows:
            r.setdefault("label", r.get("label", ""))
        print(f"[样本] 复用冻结清单 {p.name}：{len(rows)} 条", flush=True)
    else:
        rows = load_rows(args.per_bucket, args.seed)
    if args.total:
        rows = rows[: args.total]
    names = [p.strip() for p in args.profiles.split(",") if p.strip()] or list(PROFILES)
    print(f"[消融] 测试样本 {len(rows)} 条，profiles={names}", flush=True)

    report: dict[str, Any] = {
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "split": str(SPLIT_CSV),
        "tree_model": args.tree_model or "production (config)",
        "sample": {"n": len(rows),
                   "malicious": sum(1 for r in rows if r["label"] == "1"),
                   "by_bucket": dict(Counter(r["bucket"] for r in rows))},
        "profiles": {},
    }
    # 冻结本批测试样本，后续任何 profile 都读同一份，避免抽样变化
    if not (args.all_test or args.all_val):
        sample_path = OUT_DIR / f"ablation_sample_{args.tag}.csv"
        with sample_path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["sha256", "label", "bucket", "family", "company",
                                               "product", "desc", "group_id", "path"])
            w.writeheader()
            for r in rows:
                w.writerow({k: r.get(k, "") for k in w.fieldnames})
    from dreamav.config import load_config

    cfg = load_config()
    threshold = float(cfg.get("verdict.malicious_threshold", 0.75))
    suspicious = float(cfg.get("verdict.suspicious_threshold", 0.35))

    for name in names:
        spec = PROFILES[name]
        started = time.time()
        print(f"\n[{name}] engines={spec['engines']} stack={spec['stack']}", flush=True)
        results: list[dict] = []
        with ProcessPoolExecutor(
            max_workers=args.workers,
            initializer=_init_worker,
            initargs=(spec["engines"], spec["stack"], not args.no_fast, args.tree_model,
                      bool(args.disagreement_lift), float(args.malicious_margin),
                      float(args.tree_protect_margin)),
        ) as pool:
            for i, row in enumerate(pool.map(_scan, rows, chunksize=4), start=1):
                results.append(row)
                if i % 100 == 0:
                    print(f"  {i}/{len(rows)}  {time.time()-started:.0f}s", flush=True)
        m = metrics(results, threshold, suspicious)
        m["wall_seconds"] = round(time.time() - started, 1)
        report["profiles"][name] = m
        print(f"[{name}] " + json.dumps(
            {"score": m["score_metrics"], "verdict": m["verdict_metrics"],
             "ms": m["mean_ms"], "wall": m["wall_seconds"]}, ensure_ascii=False), flush=True)
        # 逐样本明细留档，便于事后换阈值
        with (OUT_DIR / f"ablation_{args.tag}_{name}.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["sha256", "label", "bucket", "family", "company",
                                               "product", "verdict", "score", "tree", "cnn",
                                               "stack", "modern", "elapsed_ms", "reasons", "yara_hits",
                                               "inner_action", "inner_cal", "inner_tree", "counter_evidence", "error"])
            w.writeheader()
            for r in results:
                w.writerow({k: (json.dumps(r[k], ensure_ascii=False) if isinstance(r.get(k), (list, dict))
                                else r.get(k)) for k in w.fieldnames})

    out = OUT_DIR / f"leakfree_v1_ablation_{args.tag}.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[输出] {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

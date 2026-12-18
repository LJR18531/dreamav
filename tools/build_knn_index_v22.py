"""在干净 v22 语料上重建 kNN 检索增强索引（PCA-128 余弦近邻）。

新文件：原 ``tools/build_knn_index.py`` / ``dreamav/scan/neighbors.py`` 一行未改，
本脚本复用 ``NeighborIndex.build`` 的同一套构建逻辑，只换数据/输出目录，并做真实评估 + 出图。

语料口径（2026-11-21 更正）
---------------------------
污染版 v22 缓存含 live_heldout 1,013/1,015、live_oct 139/141，索引会自匹配，旧数字作废；
本脚本默认用干净语料 ``data/cache/v10/v22_clean/features.npz``（23,734 行），
启动时硬校验与 live_* 交集为 0，并额外核对查询 sha 不在索引里。

用法
----
    .venv\\Scripts\\python.exe tools\\build_knn_index_v22.py --smoke   # 2,000 条 smoke
    .venv\\Scripts\\python.exe tools\\build_knn_index_v22.py --full

产物
----
- ``data/models/knn_v22/``：index.npz / sha.json / families.json / index.meta.json / eval.json
- ``data/models/knn_v22/smoke/``：2,000 条 smoke 索引 + smoke_result.json
- ``data/reports/knn_v22.json``：配置、耗时、索引规模、查询延迟、真实增量、与旧版对比、图路径
- ``data/reports/figs/knn_v22_*.png``：索引规模-查询延迟曲线 + 检索增强前后检出增量柱状图

“安全→可疑”增量口径（全部实测）
--------------------------------
- 基座 = 真实 LightGBM 树分数（优先 v22 树，没有就用 v21 生产树，报告里写明）；
- 检索证据 = 索引 top-5 邻居恶意比例 >= config.knn.min_ratio 且 top-1 余弦 >= min_similarity
  （默认 1.0 / 0.7，直接读 ``dreamav.config`` 的真实默认值，不修改配置）；
- 基座“安全” = base < suspicious_threshold(0.35)，提升只到 0.35（上限），永不越过 0.75；
- 正类 = live_heldout 的 1,015 条 2026 新鲜恶意，负类 = 6,775 条硬负例（另报 benign_4k 干净子集）。
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import numpy as np  # noqa: E402

import _v22_eval as V  # noqa: E402
from dreamav.scan.neighbors import NeighborIndex  # noqa: E402

OUT_DIR = V.MODELS / "knn_v22"
SMOKE_DIR = OUT_DIR / "smoke"
REPORT = V.REPORTS / "knn_v22.json"
OLD_DIR = V.MODELS / "knn"
LEAVE_OUT_DIR = OUT_DIR / "eval_leaveout"
PCA_DIM = 128


# --------------------------------------------------------------------- 构建
def build_index(cache: Path, out: Path) -> tuple[NeighborIndex, dict]:
    t0 = time.time()
    idx = NeighborIndex.build(cache, out, pca_dim=PCA_DIM)
    seconds = V.elapsed(t0)
    meta = idx.describe()
    arr = np.load(str(out / "index.npz"), allow_pickle=False)
    meta.update({
        "build_seconds": seconds,
        "benign": int(meta["count"] - meta["malicious"]),
        "index_npz_mb": V.file_mb(out / "index.npz"),
        "sha_json_mb": V.file_mb(out / "sha.json"),
        "families_json_mb": V.file_mb(out / "families.json"),
        "index_meta_json_mb": V.file_mb(out / "index.meta.json"),
        "vectors_shape": list(arr["vectors"].shape),
        "pca_components_shape": list(arr["pca_components"].shape),
        "feature_set": idx.meta.get("feature_set"),
        "feature_dim": idx.meta.get("feature_dim"),
        "family_count": int(len({f for f, lab in zip(idx.families, idx.labels) if lab == 1})),
    })
    return idx, meta


def self_check(idx: NeighborIndex, cache: Path) -> dict:
    X, y, sha, families = V.load_cache(cache)
    probe = int(np.flatnonzero(y == 1)[0])
    ev = idx.query(X[probe], k=5)
    ok = bool(ev.top_similarity > 0.99 and ev.mal_ratio >= 0.8)
    return {"probe_index": probe, "probe_sha": str(sha[probe]),
            "top_similarity": float(ev.top_similarity), "mal_ratio": float(ev.mal_ratio),
            "neighbor_families": list(ev.neighbor_families[:3]), "pass": ok}


def make_leaveout_cache(cache: Path, dst: Path, exclude_shas: set[str]) -> dict:
    """从训练语料里剔除查询样本（live_*），得到 leave-out 索引用的缓存。"""
    X, y, sha, families = V.load_cache(cache)
    keep = np.asarray([str(s).lower() not in exclude_shas for s in sha], dtype=bool)
    dst.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(dst, X=X[keep], y=y[keep], sha=sha[keep], families=families[keep],
                        ok=np.ones(int(keep.sum()), dtype=bool))
    return {"path": str(dst), "n_total": int(len(sha)), "n_kept": int(keep.sum()),
            "n_excluded": int((~keep).sum())}


# --------------------------------------------------------------------- 批量检索
def project_batch(idx: NeighborIndex, X: np.ndarray) -> np.ndarray:
    x = np.asarray(X, dtype=np.float32)
    x = (x - idx.pca_mean) / idx.pca_std
    z = (x @ idx.pca_components.T).astype(np.float32)
    return z / np.maximum(np.linalg.norm(z, axis=1, keepdims=True), 1e-9)


def topk_evidence(idx: NeighborIndex, X: np.ndarray, k: int = 5, chunk: int = 512) -> dict:
    """分块算 top-k：返回邻居标签比例、top-1 相似度、邻居家族。"""
    labels = np.asarray(idx.labels)
    fams = np.asarray(idx.families)
    Z = project_batch(idx, X)
    ratios: list[np.ndarray] = []
    top_sims: list[np.ndarray] = []
    fam_rows: list[np.ndarray] = []
    for start in range(0, len(Z), chunk):
        sims = Z[start:start + chunk] @ idx.vectors.T  # (c, N)
        kk = min(int(k), sims.shape[1])
        idxs = np.argpartition(-sims, kk - 1, axis=1)[:, :kk]
        srt = np.take_along_axis(sims, idxs, axis=1)
        order = np.argsort(-srt, axis=1)
        top = np.take_along_axis(idxs, order, axis=1)
        ratios.append(labels[top].mean(axis=1).astype(np.float64))
        top_sims.append(srt[np.arange(len(srt))[:, None], order][:, 0].astype(np.float64))
        fam_rows.append(fams[top])
    return {"mal_ratio": np.concatenate(ratios), "top_sim": np.concatenate(top_sims),
            "neighbor_families": np.concatenate(fam_rows, axis=0)}


def retrieval_hits(ev: dict, query_families: np.ndarray) -> dict:
    """检索命中率：top-1 邻居家族 == 查询家族；或 top-5 里含同家族。"""
    fam = np.asarray([str(f) for f in query_families])
    nf = ev["neighbor_families"]
    hit1 = np.asarray([str(nf[i, 0]) == fam[i] for i in range(len(fam))])
    hit5 = np.asarray([bool(np.any(np.asarray([str(x) for x in nf[i]]) == fam[i]))
                       for i in range(len(fam))])
    return {"top1_family_match": float(hit1.mean()) if len(fam) else None,
            "top5_family_match": float(hit5.mean()) if len(fam) else None}


# --------------------------------------------------------------------- 延迟
def latency(idx: NeighborIndex, X: np.ndarray, n: int = 500, k: int = 5) -> dict:
    probe = np.asarray(X)[:n]
    total = []
    for row in probe:
        t0 = time.perf_counter()
        idx.query(row, k=k)
        total.append((time.perf_counter() - t0) * 1000.0)
    t0 = time.perf_counter()
    for row in probe:
        idx.project(row)
    proj_mean = (time.perf_counter() - t0) * 1000.0 / max(1, len(probe))
    arr = np.asarray(total)
    return {
        "n": int(len(arr)), "k": int(k), "threads": 1,
        "query_ms_median": float(np.median(arr)),
        "query_ms_mean": float(arr.mean()),
        "query_ms_p95": float(np.quantile(arr, 0.95)),
        "query_ms_p99": float(np.quantile(arr, 0.99)),
        "query_ms_max": float(arr.max()),
        "project_ms_mean": float(proj_mean),
    }


def size_latency_curve(idx: NeighborIndex, X: np.ndarray, n: int = 200,
                       sizes: tuple[int, ...] = (1000, 2500, 5000, 10000, 20000)) -> list[dict]:
    """索引规模-查询延迟曲线：同一套 PCA/距离代码，只截断检索向量数。"""
    points = []
    total = len(idx.vectors)
    probe = np.asarray(X)[:n]
    for size in list(sizes) + [total]:
        size = int(min(size, total))
        if any(p["count"] == size for p in points):
            continue
        sub = NeighborIndex(idx.vectors[:size], idx.labels[:size], idx.families[:size],
                            idx.shas[:size], idx.meta)
        sub.pca_mean, sub.pca_components, sub.pca_std = (
            idx.pca_mean, idx.pca_components, idx.pca_std)
        ms = []
        for row in probe:
            t0 = time.perf_counter()
            sub.query(row, k=5)
            ms.append((time.perf_counter() - t0) * 1000.0)
        arr = np.asarray(ms)
        points.append({"count": size, "median_ms": float(np.median(arr)),
                       "p95_ms": float(np.quantile(arr, 0.95))})
    return points


# --------------------------------------------------------------------- 增量测量
def _lift_block(base: np.ndarray, mal_ratio: np.ndarray, top_sim: np.ndarray, th: dict,
                rule_ratio: float, rule_sim: float) -> dict:
    susp = th["suspicious_threshold"]
    malig = th["malicious_threshold"]
    rule = (mal_ratio >= float(rule_ratio)) & (top_sim >= float(rule_sim))
    lift = (base < susp) & rule
    final = np.where(lift, susp, base)
    assert np.all(final >= base - 1e-12)
    assert np.all(final <= np.maximum(base, susp) + 1e-12)
    assert np.all((final < malig + 1e-12) | (base >= malig))
    base_flag = base >= susp
    cleared = base_flag & ~rule
    return {
        "n": int(len(base)),
        "base_suspicious_rate": float(base_flag.mean()),
        "after_suspicious_rate": float((final >= susp).mean()),
        "base_malicious_rate": float((base >= malig).mean()),
        "after_malicious_rate": float((final >= malig).mean()),
        "evidence_rate": float(rule.mean()),
        "lifted_safe_to_suspicious": int(lift.sum()),
        "base_decisive_clean_rate": float((base < 0.05).mean()),
        "lifted_from_decisive_clean": int(((base < 0.05) & rule).sum()),
        "monotone_ok": True,
        "would_be_cleared_if_bidirectional": int(cleared.sum()),
        "would_be_cleared_rate": float(cleared.mean()),
        "mal_ratio_median": float(np.median(mal_ratio)),
        "top_sim_median": float(np.median(top_sim)),
    }


def measure_increment(idx: NeighborIndex, th: dict, base_tree: Path | None) -> dict:
    ev_sets = V.eval_sets()
    clean = V.clean_benign()
    fresh = ev_sets["live_heldout"]
    b13c = clean["benign_13397"]
    b4c = clean["benign_4k"]
    hn = b13c["hn_mask"]
    out: dict = {
        "base_tree": str(base_tree) if base_tree else None,
        "thresholds": {"suspicious": th["suspicious_threshold"],
                       "malicious": th["malicious_threshold"]},
        "config_rule": th["knn"],
        "eval_sets": {"live_heldout": int(len(fresh["X"])), "benign_hn6775_clean": int(hn.sum()),
                      "benign_4k_clean": int(len(b4c["X"])),
                      "benign_13397_clean": int(len(b13c["X"]))},
    }
    if base_tree is None:
        out["status"] = "skipped: 没有可用基座树"
        return out
    base_fresh = V.base_tree_scores(base_tree, fresh["X"])
    base_hn = V.base_tree_scores(base_tree, b13c["X"][hn])
    base_b4 = V.base_tree_scores(base_tree, b4c["X"])
    ev_fresh = topk_evidence(idx, fresh["X"], k=int(th["knn"]["k"]))
    ev_hn = topk_evidence(idx, b13c["X"][hn], k=int(th["knn"]["k"]))
    ev_b4 = topk_evidence(idx, b4c["X"], k=int(th["knn"]["k"]))

    out["retrieval_hit"] = retrieval_hits(ev_fresh, fresh["families"])
    out["fresh_top1_similarity_median"] = float(np.median(ev_fresh["top_sim"]))
    out["fresh_mal_ratio_mean"] = float(ev_fresh["mal_ratio"].mean())
    out["hn_mal_ratio_mean"] = float(ev_hn["mal_ratio"].mean())
    out["retrieval_score_auc_fresh_vs_hn6775_clean"] = float(
        V.roc_auc(ev_hn["mal_ratio"], ev_fresh["mal_ratio"]))
    out["retrieval_sim_auc_fresh_vs_hn6775_clean"] = float(
        V.roc_auc(ev_hn["top_sim"], ev_fresh["top_sim"]))

    r_ratio = float(th["knn"]["min_ratio"])
    r_sim = float(th["knn"]["min_similarity"])
    out["config_default_rule"] = _lift_block(
        base_fresh, ev_fresh["mal_ratio"], ev_fresh["top_sim"], th, r_ratio, r_sim)
    out["config_default_rule_hn6775_clean"] = _lift_block(
        base_hn, ev_hn["mal_ratio"], ev_hn["top_sim"], th, r_ratio, r_sim)
    out["config_default_rule_benign_4k_clean"] = _lift_block(
        base_b4, ev_b4["mal_ratio"], ev_b4["top_sim"], th, r_ratio, r_sim)
    out["sensitivity_ratio0.8_sim0.6"] = {
        "live_heldout": _lift_block(base_fresh, ev_fresh["mal_ratio"], ev_fresh["top_sim"],
                                    th, 0.8, 0.6),
        "benign_hn6775_clean": _lift_block(base_hn, ev_hn["mal_ratio"], ev_hn["top_sim"],
                                           th, 0.8, 0.6),
        "benign_4k_clean": _lift_block(base_b4, ev_b4["mal_ratio"], ev_b4["top_sim"],
                                       th, 0.8, 0.6),
    }
    f = out["config_default_rule"]
    h = out["config_default_rule_hn6775_clean"]
    out["conclusion"] = (
        f"基座(≥0.35) 新鲜召回 {f['base_suspicious_rate']*100:.2f}% → 加检索 "
        f"{f['after_suspicious_rate']*100:.2f}%（+{(f['after_suspicious_rate']-f['base_suspicious_rate'])*100:.2f}pp，"
        f"救回 {f['lifted_safe_to_suspicious']} 条），硬负例误报 "
        f"{h['base_suspicious_rate']*100:.2f}% → {h['after_suspicious_rate']*100:.2f}%"
        f"（+{(h['after_suspicious_rate']-h['base_suspicious_rate'])*100:.2f}pp）；"
        f"提升只到 0.35，若允许反向会清掉 {f['would_be_cleared_if_bidirectional']} 条真检出。"
    )
    return out


# --------------------------------------------------------------------- 主流程
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="干净 v22 kNN 索引重建（新文件，不改原实现）")
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--cache", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    if not args.smoke and not args.full:
        args.full = True
    t_all = time.time()

    cache = Path(args.cache) if args.cache else V.CACHE_V22_CLEAN
    if not cache.exists():
        print(f"[错误] 特征缓存不存在: {cache}")
        return 1
    contam = V.contamination_report(cache)
    if not contam["ok_no_leak"]:
        print("[错误] 训练语料包含 live_heldout/live_oct 样本，拒绝建索引")
        return 2

    smoke_info = V.build_smoke_cache(src=cache, dst=V.SMOKE_CACHE)
    print(f"[smoke-cache] {smoke_info}", flush=True)
    if args.smoke:
        cache = V.SMOKE_CACHE
        out = Path(args.out) if args.out else SMOKE_DIR
    else:
        out = Path(args.out) if args.out else OUT_DIR

    idx, meta = build_index(cache, out)
    print(f"[index] {meta['count']} 条（恶意 {meta['malicious']}）PCA {meta['pca_dim']} 维 "
          f"解释方差 {meta['explained_variance']} 用时 {meta['build_seconds']}s", flush=True)
    chk = self_check(idx, cache)
    print(f"[self-check] {chk}", flush=True)
    if not chk["pass"]:
        print("[错误] 索引自检失败")
        return 3
    ev_sets = V.eval_sets()
    lat = latency(idx, ev_sets["live_heldout"]["X"], n=(200 if args.smoke else 500))
    curve = size_latency_curve(idx, ev_sets["live_heldout"]["X"],
                              n=(60 if args.smoke else 150))
    print(f"[latency] 单条查询中位 {lat['query_ms_median']:.3f} ms "
          f"(p95 {lat['query_ms_p95']:.3f} ms)", flush=True)

    th = V.engine_thresholds()
    base_tree = V.detect_base_tree()
    print(f"[base] {base_tree}", flush=True)
    inc = measure_increment(idx, th, base_tree)
    if "conclusion" in inc:
        print(f"[increment] {inc['conclusion']}", flush=True)

    # ---- 查询样本是否在索引里（防自匹配）+ leave-out 附加对照
    idx_shas = set(str(s).lower() for s in idx.shas)
    live = ev_sets["live_heldout"]
    overlap = sum(1 for s in live["sha"] if str(s).lower() in idx_shas)
    leaveout = {"query_sha_in_index": int(overlap), "needed": bool(overlap > 0)}
    if overlap > 0 and not args.smoke:
        exclude = set(str(s).lower() for s in live["sha"]) | set(
            str(s).lower() for s in ev_sets["live_oct_heldout"]["sha"])
        tmp = V.ROOT / "data" / "tmp" / "v22_knn_leaveout_features.npz"
        info = make_leaveout_cache(cache, tmp, exclude)
        lidx, lmeta = build_index(tmp, LEAVE_OUT_DIR)
        linc = measure_increment(lidx, th, base_tree)
        leaveout.update({"cache": info, "index_meta": lmeta,
                         "increment": linc})
        print(f"[leaveout] {info} -> 增量对照 "
              f"{linc['config_default_rule']['after_suspicious_rate']*100:.2f}%", flush=True)

    payload = {
        "generated_at": V.now(),
        "mode": "smoke" if args.smoke else "full",
        "cache": str(cache), "index_dir": str(out),
        "data_integrity": contam,
        "index_meta": meta, "self_check": chk, "latency": lat,
        "size_latency_curve": curve,
        "thresholds": th, "increment": inc, "leaveout_check": leaveout,
        "total_seconds": V.elapsed(t_all),
    }
    V.write_json(out / "eval.json", payload)

    import _v22_plots as P

    figures = {"size_latency": P.knn_size_latency(curve)} if not args.smoke else {}
    if args.smoke:
        V.write_json(out / "smoke_result.json", {
            "rows": meta["count"], "pca_dim": meta["pca_dim"],
            "explained_variance": meta["explained_variance"],
            "self_check_pass": chk["pass"], "query_ms_median": lat["query_ms_median"],
            "build_seconds": meta["build_seconds"], "total_seconds": payload["total_seconds"],
        })
        print("[smoke] 通过 ->", out, flush=True)
        print(json.dumps(V.read_json(out / "smoke_result.json"), ensure_ascii=False, indent=2))
        return 0

    # ---- 旧索引同口径对照
    old_idx = None
    old_inc = None
    old_overlap = None
    if (OLD_DIR / "index.npz").exists():
        old_idx = NeighborIndex.load(OLD_DIR / "index.npz", OLD_DIR / "index.meta.json")
        old_shas = set(str(s).lower() for s in old_idx.shas)
        old_overlap = sum(1 for s in live["sha"] if str(s).lower() in old_shas)
        old_inc = measure_increment(old_idx, th, base_tree)
        print(f"[old-index] {len(old_idx.vectors)} 条，查询 sha 在旧索引里 {old_overlap} 条", flush=True)

    figures["increment"] = P.knn_increment_bars(
        inc["config_default_rule"],
        (old_inc or {}).get("config_default_rule"),
        inc["config_default_rule"],
        inc["config_default_rule_hn6775_clean"],
        (old_inc or {}).get("config_default_rule_hn6775_clean"),
    )

    old_meta = V.read_json(OLD_DIR / "index.meta.json", {}) or {}
    old_exp = V.read_json(V.REPORTS / "exp_knn_evidence.json", {}) or {}
    report = {
        "generated_at": V.now(),
        "engine": "knn",
        "version": "v22",
        "corpus": {"cache": str(cache), "manifest": str(V.MANIFEST_V22_CLEAN),
                   "rows": int(meta["count"]), "malicious": int(meta["malicious"]),
                   "benign": int(meta["benign"]), "family_count": int(meta["family_count"])},
        "data_integrity": contam,
        "files": {
            "index_dir": str(out),
            "index.npz": str(out / "index.npz"),
            "sha.json": str(out / "sha.json"),
            "families.json": str(out / "families.json"),
            "index.meta.json": str(out / "index.meta.json"),
            "eval.json": str(out / "eval.json"),
        },
        "config": {
            "pca_dim": int(meta["pca_dim"]),
            "explained_variance": float(meta["explained_variance"]),
            "feature_set": meta.get("feature_set"), "feature_dim": meta.get("feature_dim"),
            "index_rule_from_config": th["knn"],
            "thresholds": {"suspicious": th["suspicious_threshold"],
                           "malicious": th["malicious_threshold"]},
            "base_tree": str(base_tree) if base_tree else None,
        },
        "timing": {"build_seconds": meta["build_seconds"],
                   "total_seconds": payload["total_seconds"]},
        "index_scale": {
            "count": int(meta["count"]), "malicious": int(meta["malicious"]),
            "benign": int(meta["benign"]), "family_count": int(meta["family_count"]),
            "pca_dim": int(meta["pca_dim"]),
            "vectors_shape": meta["vectors_shape"],
            "pca_components_shape": meta["pca_components_shape"],
            "sizes_mb": {"index.npz": meta["index_npz_mb"], "sha.json": meta["sha_json_mb"],
                         "families.json": meta["families_json_mb"],
                         "index.meta.json": meta["index_meta_json_mb"]},
            "in_memory_vectors_mb": round(float(meta["count"]) * float(meta["pca_dim"]) * 4
                                          / (1024 ** 2), 2),
        },
        "latency": lat,
        "size_latency_curve": curve,
        "metrics": inc,
        "increment_summary": inc.get("conclusion"),
        "leaveout_check": leaveout,
        "figures": figures,
        "smoke": V.read_json(SMOKE_DIR / "smoke_result.json"),
        "comparison_old": {
            "old": {
                "index_dir": str(OLD_DIR),
                "count": old_meta.get("count"), "malicious": old_meta.get("malicious"),
                "family_count": old_meta.get("family_count"), "pca_dim": old_meta.get("pca_dim"),
                "explained_variance": old_meta.get("explained_variance"),
                "query_sha_in_index": old_overlap,
                "increment": (old_inc or {}).get("config_default_rule"),
                "increment_hn6775_clean": (old_inc or {}).get("config_default_rule_hn6775_clean"),
                "exp_knn_evidence": old_exp.get("knn_only"),
            },
            "new": {
                "index_dir": str(out), "count": int(meta["count"]),
                "malicious": int(meta["malicious"]), "family_count": int(meta["family_count"]),
                "pca_dim": int(meta["pca_dim"]),
                "explained_variance": float(meta["explained_variance"]),
                "query_ms_median": lat["query_ms_median"],
                "increment": inc["config_default_rule"],
                "increment_hn6775_clean": inc["config_default_rule_hn6775_clean"],
            },
        },
        "limitations": [
            "干净语料由 lead 重建（manifest_v22_clean.csv，23,734 条特征）；启动时硬校验与 "
            "live_heldout/live_oct 交集为 0，并核对查询 sha 不在索引里（防自匹配）。",
            "索引建立在干净 v22 全量语料上，是部署形态；『新鲜恶意检索命中率』反映"
            "“像不像已有案卷”，不是家族隔离的零样本泛化（后者见 fingerprint 报告）。",
            "kNN 证据只能把安全抬到可疑（0.35），不能反向；这既是 config 的约束也在本报告里用"
            "真实数据验证过（would_be_cleared_if_bidirectional 就是反向规则的代价）。",
            f"基座树为 {base_tree}，只用于测量检索通道的增量；本轮不接入引擎、不改任何权重/阈值。",
            "live_heldout 的 1,015 条与 6,775 条硬负例均未参与干净语料训练，也未参与索引构建。",
            "本轮只交付模型与评估，未改动 dreamav/scan/** 与 config.py 默认值。",
        ],
    }
    V.write_json(REPORT, report)
    print(f"[done] {V.elapsed(t_all)}s -> {REPORT}")
    print(json.dumps({
        "index_count": meta["count"], "pca_dim": meta["pca_dim"],
        "explained_variance": meta["explained_variance"],
        "query_ms_median": lat["query_ms_median"],
        "base_fresh_recall": inc["config_default_rule"]["base_suspicious_rate"],
        "aug_fresh_recall": inc["config_default_rule"]["after_suspicious_rate"],
        "base_hn_fpr": inc["config_default_rule_hn6775_clean"]["base_suspicious_rate"],
        "aug_hn_fpr": inc["config_default_rule_hn6775_clean"]["after_suspicious_rate"],
        "old_count": old_meta.get("count"),
        "old_aug_fresh_recall": ((old_inc or {}).get("config_default_rule") or {})
        .get("after_suspicious_rate"),
        "figures": {k: (v or {}).get("path") for k, v in figures.items()},
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

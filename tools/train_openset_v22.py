"""在干净 v22 语料上重训开集门控（eval / prod 两套权重 + 自适应原型 + 良性阈值校准）。

新文件：原 ``tools/train_openset.py`` / ``dreamav/scan/openset.py`` 一行未改，
本脚本复用同一套函数（``train_openset`` 的校准/元信息写入 + ``dreamav.scan`` 的原型/切分），
只把数据换成干净 v22 语料、输出换到新目录，并在同一进程里做真实评估 + 出图。

语料口径（2026-11-21 更正）
---------------------------
- 污染版 v22 缓存含 live_heldout 1,013/1,015、live_oct 139/141，本轮数字全部作废；
- 本脚本默认训练语料 = ``data/cache/v10/v22_clean/features.npz``（23,734 行，
  11,299 恶意 : 12,435 良性），启动时用 ``V.contamination_report()`` 硬校验与 live_* 交集为 0。

用法
----
    .venv\\Scripts\\python.exe tools\\train_openset_v22.py --smoke
    .venv\\Scripts\\python.exe tools\\train_openset_v22.py --full --threads 8

产物
----
- ``data/models/openset_v22/eval/``：家族隔离评估模型（= v22 干净指纹模型，同 config/seed）
  + prototypes.npz + meta.json（format 2）+ eval.json
- ``data/models/openset_v22/prod/``：全家族 + 良性的生产模型（25 epochs 全量训练）
- ``data/models/openset_v22/smoke/``：2,000 条 smoke 的两套模型 + smoke_result.json
- ``data/reports/openset_v22.json``：配置、耗时、实测指标、新旧对比、图路径
- ``data/reports/figs/openset_v22_*.png``：拒识率 vs 闭集 AUC 散点 + ROC + 新旧对比

指标口径（全部实测）
--------------------
- 拒识率（FPR）：独立良性 benign_13397 上 2,000 条校准 / 11,397 条验证（已剔除与训练行逐位
  相同的特征行）；另报 benign_4k 与 6,775 条硬负例。
- 已知家族闭集 AUC：各模型自己 class_names 覆盖的 known_eval 恶意 vs known_eval 良性的距离 AUROC
  + 家族归属 top-1/top-5；另报开放集 AUC（known_eval 恶意 vs 1,015 条新鲜恶意）。
- 开放集召回：1,015 条 live_heldout（2026 新鲜恶意）被 ``novel_flag`` 判为未知的比例。
"""

from __future__ import annotations

import os

os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

import argparse
import json
import shutil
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
import train_fingerprint as tf  # noqa: E402
import train_openset as to  # noqa: E402  复用原校准/元信息写入（只读调用）
from dreamav.scan import openset  # noqa: E402
from dreamav.scan.fingerprint import (  # noqa: E402
    FingerprintEncoder,
    adaptive_family_prototypes,
    build_family_split,
    l2,
    load_feature_cache,
    prototype_library_save,
)

OUT_ROOT = V.MODELS / "openset_v22"
EVAL_DIR = OUT_ROOT / "eval"
PROD_DIR = OUT_ROOT / "prod"
SMOKE_ROOT = OUT_ROOT / "smoke"
REPORT = V.REPORTS / "openset_v22.json"
OLD_ROOT = V.MODELS / "openset"
FP_V22 = V.MODELS / "fingerprint_v22"

SEED = V.SEED
TARGET_FPR = 0.01
N_CALIB = 2000
DIST_THRESHOLD = 0.35


# --------------------------------------------------------------------- 建模型
def prepare_eval_model(src_dir: Path, dst_dir: Path) -> dict:
    """评估模型 = v22 干净家族隔离指纹模型（同一 config/seed），复制过来保证同口径。"""
    dst_dir.mkdir(parents=True, exist_ok=True)
    for name in ("encoder.pt", "proxies.npz", "gallery.npz", "splits.npz"):
        shutil.copy2(src_dir / name, dst_dir / name)
    meta = V.read_json(src_dir / "meta.json", {}) or {}
    header = (
        f"[{V.now()}] [provenance] 评估模型复制自 {src_dir.relative_to(PROJECT_ROOT)}"
        f"（干净 v22 家族隔离指纹：dim={meta.get('model', {}).get('dim')}, "
        f"K={meta.get('loss', {}).get('proxies_per_class')}, "
        f"alpha={meta.get('loss', {}).get('alpha')}, delta={meta.get('loss', {}).get('delta')}, "
        f"{meta.get('train', {}).get('epochs_trained')} epochs，seed={SEED}；复制不改变权重）\n"
    )
    src_log = src_dir / "train.log"
    text = src_log.read_text(encoding="utf-8", errors="replace") if src_log.exists() else ""
    (dst_dir / "train.log").write_text(header + text, encoding="utf-8")
    return {"mode": "reuse-v22-clean-fingerprint",
            "source": str(src_dir.relative_to(PROJECT_ROOT))}


def train_eval_model(cache: Path, dst_dir: Path, threads: int) -> dict:
    """没有可复用的干净 v22 指纹模型时，用同一套训练协议现场重训评估模型。"""
    dst_dir.mkdir(parents=True, exist_ok=True)
    meta = tf.train_one(
        dim=128, proxies_per_class=4, epochs=60, seed=SEED, hidden=256,
        alpha=16.0, delta=0.05, lr=1e-3, weight_decay=1e-4, batch_size=256,
        threads=int(threads), warmup_epochs=5, patience=12, proxy_init="kmeans",
        cache=cache, out_dir=dst_dir, verbose=True,
    )
    return {"mode": "retrained", "train_seconds": meta["train"]["train_seconds"]}


def train_prod_model(cache: Path, dst_dir: Path, threads: int) -> dict:
    """生产模型 = 干净 v22 全量（全部家族 + 良性）25 epochs 固定轮数（与原协议一致）。"""
    to.PROD_DIR = dst_dir
    return to.train_production_model(threads=int(threads), seed=SEED, cache=cache, train_all=True)


# --------------------------------------------------------------------- 原型
def choose_prototype_method(net: FingerprintEncoder, X, y, families, split,
                            seed: int) -> tuple[str, dict]:
    """预注册选型：在选型家族上比较 hierarchical / dbscan 的开放集 AUC。"""
    Z_fit = net.embed_batch(X[split.fit])
    labels_fit = to._labels_for_rows(net, y, families, split.fit)
    known_mal = split.known_eval[y[split.known_eval] == 1]
    Z_known = net.embed_batch(X[known_mal])
    Z_sel = net.embed_batch(X[split.select_novel])
    compare: dict = {}
    libs: dict[str, dict] = {}
    for method in ("hierarchical", "dbscan"):
        lib = adaptive_family_prototypes(
            Z_fit, labels_fit, net.class_names, method=method,
            distance_threshold=DIST_THRESHOLD, dbscan_min_samples=3, dbscan_quantile=0.9, seed=seed)
        sims_k = l2(Z_known) @ l2(np.asarray(lib["centroids"])).T
        sims_u = l2(Z_sel) @ l2(np.asarray(lib["centroids"])).T
        compare[method] = {
            "n_prototypes": int(lib["n_prototypes"]),
            "select_auroc": float(V.roc_auc(1.0 - sims_k.max(axis=1), 1.0 - sims_u.max(axis=1))),
        }
        libs[method] = lib
    chosen = max(("hierarchical", "dbscan"),
                 key=lambda m: (compare[m]["select_auroc"], m == "hierarchical"))
    compare["rule"] = "max(select_auroc) on select families; ties -> hierarchical"
    compare["chosen"] = chosen
    return chosen, {"compare": compare, "lib": libs[chosen]}


def build_prototypes(model_dir: Path, X, y, families, rows: np.ndarray,
                     method: str, lib: dict | None = None) -> dict:
    net = FingerprintEncoder.load(model_dir)
    if lib is None:
        Z = net.embed_batch(X[rows])
        labels = to._labels_for_rows(net, y, families, rows)
        lib = adaptive_family_prototypes(
            Z, labels, net.class_names, method=method, distance_threshold=DIST_THRESHOLD,
            dbscan_min_samples=3, dbscan_quantile=0.9, seed=SEED)
    meta = to._proto_meta(model_dir.name, lib, n_fit_rows=len(rows), n_classes=len(net.class_names),
                          method=method, distance_threshold=DIST_THRESHOLD)
    prototype_library_save(model_dir / "prototypes.npz", lib, meta)
    return meta


# --------------------------------------------------------------------- 评估
def _novel_flags(gate, X: np.ndarray) -> np.ndarray:
    evs = gate.score_batch(X)
    return np.asarray([bool(e["novel_flag"]) for e in evs], dtype=bool)


def _family_breakdown(gate, X, families) -> list[dict]:
    evs = gate.score_batch(X)
    fams = np.asarray([str(f) for f in families])
    rows = []
    for fam in sorted(set(fams)):
        idx = np.flatnonzero(fams == fam)
        flags = np.asarray([bool(evs[i]["novel_flag"]) for i in idx])
        dist = np.asarray([evs[i]["distance_to_known"] for i in idx])
        rows.append({"family": fam, "n": int(len(idx)),
                     "novel_rate": float(flags.mean()) if len(idx) else None,
                     "distance_median": float(np.median(dist)) if len(idx) else None})
    rows.sort(key=lambda r: -(r["n"] or 0))
    return rows


def _latency(gate, X: np.ndarray, n: int = 200) -> dict:
    probe = np.asarray(X)[:n]
    ms: list[float] = []
    for row in probe:
        t0 = time.perf_counter()
        gate.score(row)
        ms.append((time.perf_counter() - t0) * 1000.0)
    arr = np.asarray(ms)
    return {"n": int(len(arr)), "score_ms_median": float(np.median(arr)),
            "score_ms_p95": float(np.quantile(arr, 0.95)),
            "score_ms_p99": float(np.quantile(arr, 0.99)),
            "score_ms_max": float(arr.max())}


def evaluate_model(model_dir: Path, *, split, X, y, families, th: dict,
                   base_tree: Path | None, clean_benign: dict,
                   contam: dict, novel_mask: np.ndarray | None = None) -> dict:
    """单模型全量指标（拒识率 / 闭集 AUC / 开放集 AUC / 1,015 新鲜召回 / 延迟）。"""
    net = FingerprintEncoder.load(model_dir)
    proto = np.load(model_dir / "prototypes.npz", allow_pickle=True)
    centroids = np.asarray(proto["centroids"], dtype=np.float32)
    proto_classes = np.asarray(proto["classes"], dtype=np.int32)
    class_names = [str(c) for c in proto["class_names"]]
    ev = V.eval_sets()
    fresh = ev["live_heldout"]
    oct_ = ev["live_oct_heldout"]
    b13c = clean_benign["benign_13397"]
    b4c = clean_benign["benign_4k"]
    gate = openset.load(model_dir)  # fail-closed 自检
    live_clean = int(contam["sets"]["live_heldout"]["sha_in_cache"]) == 0
    out: dict = {"loaded": True, "n_prototypes": int(len(centroids)),
                 "n_classes": len(class_names), "threshold": float(gate.threshold),
                 "target_fpr": float(gate.target_fpr), "role": gate.meta.get("model_role")}

    def dist(vec: np.ndarray) -> np.ndarray:
        Z = net.embed_batch(vec)
        return 1.0 - (l2(Z) @ l2(centroids).T).max(axis=1)

    # ---- 拒识率：独立干净良性
    d_b13 = dist(b13c["X"])
    d_b4 = dist(b4c["X"])
    hn = b13c["hn_mask"]
    out["rejection"] = {
        "benign_13397_clean_fpr": float((d_b13 >= gate.threshold).mean()),
        "benign_hn6775_clean_fpr": float((d_b13[hn] >= gate.threshold).mean()),
        "benign_4k_clean_fpr": float((d_b4 >= gate.threshold).mean()),
        "n_benign_clean": int(len(d_b13)), "n_hn_clean": int(hn.sum()),
        "n_benign_4k_clean": int(len(d_b4)),
    }

    # ---- 已知家族闭集：只用该模型真正覆盖的家族（class_names 内）
    classes = set(class_names)
    fams = np.asarray([str(f) for f in families])
    known_rows = np.asarray(split.known_eval)
    km_mask = (y[known_rows] == 1) & np.asarray([str(f) in classes for f in fams[known_rows]])
    kb_mask = y[known_rows] == 0
    km_idx = known_rows[km_mask]
    kb_idx = known_rows[kb_mask]
    d_km = dist(X[km_idx])
    d_kb = dist(X[kb_idx])
    Z_km = net.embed_batch(X[km_idx])
    sims = l2(Z_km) @ l2(centroids).T
    fam_index = {name: i for i, name in enumerate(class_names)}
    y_km = np.asarray([fam_index[str(f)] for f in fams[km_idx]], dtype=np.int64)
    top1 = proto_classes[sims.argmax(axis=1)]
    k5 = min(5, sims.shape[1])
    order = np.argsort(-sims, axis=1)[:, :k5]
    top5 = proto_classes[order]
    out["closed_set"] = {
        "known_mal_vs_known_benign_auc": float(V.roc_auc(d_kb, d_km)),
        "n_known_mal": int(len(km_idx)), "n_known_benign": int(len(kb_idx)),
        "attribution_top1": float(np.mean(top1 == y_km)),
        "attribution_top5": float(np.mean(np.any(top5 == y_km[:, None], axis=1))),
        "n_model_classes": len(class_names),
    }

    # ---- 开放集 AUC（已知恶意 vs 1,015 新鲜恶意）+ 新鲜召回
    d_fresh = dist(fresh["X"])
    out["open_set"] = {
        "known_mal_vs_novel_auc": float(V.roc_auc(d_km, d_fresh)),
        "recall_at_fpr_1pct": V.tpr_at_fpr(d_fresh, d_b13, 0.01),
        "n_known_mal": int(len(d_km)), "n_novel": int(len(d_fresh)),
    }
    flags = _novel_flags(gate, fresh["X"])
    out["fresh_1015"] = {
        "n": int(len(flags)), "novel_recall": float(flags.mean()),
        "n_novel": int(flags.sum()),
        "clean_for_training_corpus": live_clean,
        "distance_median": float(np.median(d_fresh)),
        "per_family": _family_breakdown(gate, fresh["X"], fresh["families"]),
    }
    if not live_clean:
        out["fresh_1015"]["warning"] = "该集合在训练语料中，数字仅作污染参考"
    if novel_mask is not None and int(np.sum(novel_mask)) > 0:
        mask = np.asarray(novel_mask, dtype=bool)
        out["fresh_1015"]["novel_family_only"] = {
            "n": int(mask.sum()),
            "novel_recall": float(flags[mask].mean()),
            "auroc_vs_clean_benign": float(V.roc_auc(d_b13, d_fresh[mask])),
            "recall_at_fpr1": V.tpr_at_fpr(d_fresh[mask], d_b13, 0.01),
            "note": ("只取家族名不在训练语料里的 360 条（其余 655 条是语料已有的 Unknown 大桶，"
                     "对模型是已知标签，不应算作新家族召回）。"),
        }
    flags_oct = _novel_flags(gate, oct_["X"])
    out["oct_141"] = {"n": int(len(flags_oct)), "novel_recall": float(flags_oct.mean()),
                      "clean_for_training_corpus": live_clean}

    # ---- 两阶段影子提升（潜在增益；config 里 escalate=False，仅评估，不接引擎）
    if base_tree is not None:
        base_fresh = V.base_tree_scores(base_tree, fresh["X"])
        base_hn = V.base_tree_scores(base_tree, b13c["X"][hn])
        lifted_fresh = gate.shadow_batch(fresh["X"], base_fresh,
                                        gray_low=th["openset"]["gray_low"],
                                        gray_high=th["openset"]["gray_high"])
        lifted_hn = gate.shadow_batch(b13c["X"][hn], base_hn,
                                      gray_low=th["openset"]["gray_low"],
                                      gray_high=th["openset"]["gray_high"])
        susp = th["suspicious_threshold"]
        out["shadow"] = {
            "base_tree": str(base_tree),
            "escalate_in_config": False,
            "fresh": {
                "base_recall_suspicious": float((base_fresh >= susp).mean()),
                "after_recall_suspicious": float(np.mean([x["final_score"] >= susp
                                                          for x in lifted_fresh])),
                "lifted": int(sum(1 for x in lifted_fresh if x["lifted"])),
            },
            "hn6775_clean": {
                "base_fpr": float((base_hn >= susp).mean()),
                "after_fpr": float(np.mean([x["final_score"] >= susp for x in lifted_hn])),
                "lifted": int(sum(1 for x in lifted_hn if x["lifted"])),
            },
        }
    out["latency"] = _latency(gate, fresh["X"], n=200)
    out["gate_info"] = gate.info()
    return out


# --------------------------------------------------------------------- 主流程
def run(src_dir: Path, out_root: Path, *, cache: Path, smoke: bool, threads: int) -> dict:
    t0 = time.time()
    eval_dir = out_root / "eval"
    prod_dir = out_root / "prod"
    X, y, sha, families = load_feature_cache(cache)
    split = build_family_split(y, families, seed=SEED)
    th = V.engine_thresholds()
    base_tree = V.detect_base_tree()
    contam = V.contamination_report(cache)
    clean_benign = V.clean_benign(cache)
    print(f"[data] rows={len(y)} mal={int(y.sum())} ben={int((y == 0).sum())} "
          f"families={len(set(families[y == 1]))} split.fit={len(split.fit)} "
          f"known_eval={len(split.known_eval)} select={split.select_families}", flush=True)
    print(f"[integrity] live_heldout_in_cache={contam['sets']['live_heldout']['sha_in_cache']} "
          f"live_oct_in_cache={contam['sets']['live_oct_heldout']['sha_in_cache']}", flush=True)

    # ---- eval 模型
    if src_dir.exists() and (src_dir / "encoder.pt").exists():
        eval_source = prepare_eval_model(src_dir, eval_dir)
    else:
        eval_source = train_eval_model(cache, eval_dir, threads)
    net_eval = FingerprintEncoder.load(eval_dir)
    method, method_info = choose_prototype_method(net_eval, X, y, families, split, SEED)
    lib_meta_eval = build_prototypes(eval_dir, X, y, families, split.fit, method,
                                     lib=method_info["lib"])
    print(f"[proto/eval] {method}: {lib_meta_eval['n_prototypes']} 原型 "
          f"(hier={method_info['compare']['hierarchical']['select_auroc']:.4f} "
          f"dbscan={method_info['compare']['dbscan']['select_auroc']:.4f})", flush=True)

    # ---- 良性校准（干净独立评估集，排除训练见过 sha / 同特征行）
    seen_benign = set(str(s) for s in sha[y == 0])
    calib = to.calibrate_model(eval_dir, Xb=clean_benign["benign_13397"]["X"],
                               shab=clean_benign["benign_13397"]["sha"], seen_shas=seen_benign,
                               seed=SEED, target_fpr=TARGET_FPR, n_calib=N_CALIB)
    meta_eval = to.write_openset_meta(
        eval_dir, role="eval", eval_source=eval_source, lib_meta=lib_meta_eval, calib=calib,
        train_rows=split.fit, y=y, families=families, cache=cache,
        method_compare=method_info["compare"])
    gate_eval = openset.load(eval_dir)
    probe = gate_eval.score(X[split.test[0]] if len(split.test) else X[0])
    print(f"[openset/eval] 自检通过 n_proto={gate_eval.n_prototypes} "
          f"thr={gate_eval.threshold:.4f} probe_novel={probe['novel_flag']} "
          f"val_fpr={calib['val_fpr']*100:.2f}%", flush=True)

    # ---- prod 模型
    prod_info = train_prod_model(cache, prod_dir, threads)
    lib_meta_prod = build_prototypes(prod_dir, X, y, families, np.arange(len(X)), method)
    calib_prod = to.calibrate_model(prod_dir, Xb=clean_benign["benign_13397"]["X"],
                                    shab=clean_benign["benign_13397"]["sha"],
                                    seen_shas=seen_benign, seed=SEED,
                                    target_fpr=TARGET_FPR, n_calib=N_CALIB)
    meta_prod = to.write_openset_meta(
        prod_dir, role="prod", eval_source={"mode": "v22-clean-production-retrain",
                                            "train_all_data": True},
        lib_meta=lib_meta_prod, calib=calib_prod, train_rows=np.arange(len(X)),
        y=y, families=families, cache=cache, method_compare=None)
    gate_prod = openset.load(prod_dir)
    print(f"[openset/prod] 自检通过 n_proto={gate_prod.n_prototypes} "
          f"thr={gate_prod.threshold:.4f} train_seconds={prod_info['train_seconds']}", flush=True)

    # ---- 评估
    t_eval = time.time()
    nf = V.live_novel_family_mask(cache)
    eval_metrics = evaluate_model(eval_dir, split=split, X=X, y=y, families=families,
                                  th=th, base_tree=base_tree, clean_benign=clean_benign,
                                  contam=contam, novel_mask=nf["mask"])
    prod_metrics = evaluate_model(prod_dir, split=split, X=X, y=y, families=families,
                                  th=th, base_tree=base_tree, clean_benign=clean_benign,
                                  contam=contam, novel_mask=nf["mask"])
    eval_seconds = V.elapsed(t_eval)
    print(f"[eval] eval模型 fresh_novel={eval_metrics['fresh_1015']['novel_recall']*100:.1f}% "
          f"prod模型 fresh_novel={prod_metrics['fresh_1015']['novel_recall']*100:.1f}% "
          f"(真新家族 {nf['n_novel_family']} 条："
          f"{eval_metrics['fresh_1015']['novel_family_only']['novel_recall']*100:.1f}% / "
          f"{prod_metrics['fresh_1015']['novel_family_only']['novel_recall']*100:.1f}%)", flush=True)

    payload = {
        "generated_at": V.now(),
        "mode": "smoke" if smoke else "full",
        "cache": str(cache), "rows": int(len(y)),
        "eval_dir": str(eval_dir), "prod_dir": str(prod_dir),
        "eval_source": eval_source, "prod_train": prod_info,
        "prototype_method": method, "prototype_compare": method_info["compare"],
        "data_integrity": contam,
        "live_heldout_family_breakdown": {k: v for k, v in nf.items() if k != "mask"},
        "clean_benign": {k: {kk: vv for kk, vv in v.items()
                             if kk in ("n_total", "n_clean", "n_excluded_feature_dup",
                                      "n_hn_clean")}
                         for k, v in clean_benign.items()},
        "calibration": {k: calib[k] for k in
                        ("threshold", "target_fpr", "calib_fpr", "val_fpr", "calib_n", "val_n",
                         "thresholds_by_target_fpr", "calib_sha256_hash")},
        "calibration_prod": {k: calib_prod[k] for k in
                             ("threshold", "target_fpr", "calib_fpr", "val_fpr",
                              "calib_n", "val_n")},
        "eval": {"meta": meta_eval, "metrics": eval_metrics},
        "prod": {"meta": meta_prod, "metrics": prod_metrics},
        "eval_seconds": eval_seconds,
        "total_seconds": V.elapsed(t0),
    }
    V.write_json(out_root / "summary.json", payload)
    return payload


# --------------------------------------------------------------------- 旧模型对照
def _batch_gate_scores(gate, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """批量距离与 novel_flag（直接走 gate.embed 的批量前向 + 原型余弦）。"""
    Z = np.asarray(gate.embed(np.asarray(X, dtype=np.float32)), dtype=np.float32)
    sims = Z @ gate.centroids.T
    dist = 1.0 - sims.max(axis=1)
    return np.asarray(dist, dtype=np.float64), np.asarray(dist >= gate.threshold, dtype=bool)


def _gate_cross(model_dir: Path, novel_mask: np.ndarray | None = None) -> dict:
    """旧模型在同一批干净样本上的开放集指标（新鲜恶意 vs 干净良性）。"""
    gate = openset.load(model_dir)
    ev = V.eval_sets()
    clean = V.clean_benign()
    b13c = clean["benign_13397"]
    fresh = ev["live_heldout"]
    d_fresh, f_fresh = _batch_gate_scores(gate, fresh["X"])
    d_ben, _ = _batch_gate_scores(gate, b13c["X"])
    out = {
        "model_dir": str(model_dir),
        "threshold": float(gate.threshold),
        "n_prototypes": int(gate.n_prototypes),
        "auroc_fresh_vs_clean_benign": float(V.roc_auc(d_ben, d_fresh)),
        "recall_at_fpr1": V.tpr_at_fpr(d_fresh, d_ben, TARGET_FPR)["tpr"],
        "fresh_novel_recall_at_own_threshold": float(f_fresh.mean()),
        "rejection_on_clean_benign": float((d_ben >= gate.threshold).mean()),
    }
    if novel_mask is not None and int(np.sum(novel_mask)) > 0:
        mask = np.asarray(novel_mask, dtype=bool)
        out["novel_family_recall"] = float(f_fresh[mask].mean())
        out["novel_family_auroc"] = float(V.roc_auc(d_ben, d_fresh[mask]))
        out["n_novel_family"] = int(mask.sum())
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="干净 v22 开集门控重训（新文件，不改原协议）")
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--cache", type=Path, default=None)
    ap.add_argument("--out-root", type=Path, default=None)
    args = ap.parse_args(argv)
    if not args.smoke and not args.full:
        args.full = True

    cache = Path(args.cache) if args.cache else V.CACHE_V22_CLEAN
    if not cache.exists():
        print(f"[错误] 训练缓存不存在: {cache}")
        return 1
    contam = V.contamination_report(cache)
    if not contam["ok_no_leak"]:
        print("[错误] 训练语料包含 live_heldout/live_oct 样本，拒绝训练")
        return 2
    smoke_info = V.build_smoke_cache(src=cache, dst=V.SMOKE_CACHE)
    print(f"[smoke-cache] {smoke_info}", flush=True)
    if args.smoke:
        cache = V.SMOKE_CACHE
        out_root = Path(args.out_root) if args.out_root else SMOKE_ROOT
        src = V.MODELS / "fingerprint_v22" / "smoke"
    else:
        out_root = Path(args.out_root) if args.out_root else OUT_ROOT
        src = FP_V22
    run(src_dir=src, out_root=out_root, cache=cache, smoke=args.smoke, threads=args.threads)

    if args.smoke:
        s = V.read_json(out_root / "summary.json", {}) or {}
        V.write_json(out_root / "smoke_result.json", {
            "rows": s.get("rows"), "mode": "smoke",
            "eval_dir": s.get("eval_dir"), "prod_dir": s.get("prod_dir"),
            "fresh_novel_eval": s.get("eval", {}).get("metrics", {}).get("fresh_1015", {}).get("novel_recall"),
            "fresh_novel_prod": s.get("prod", {}).get("metrics", {}).get("fresh_1015", {}).get("novel_recall"),
            "calib_val_fpr": s.get("calibration", {}).get("val_fpr"),
            "total_seconds": s.get("total_seconds"),
        })
        print("[smoke] 通过 ->", out_root, flush=True)
        return 0

    # ---- 报告：与旧版对比 + 图
    s = V.read_json(out_root / "summary.json", {}) or {}
    e, p = s["eval"]["metrics"], s["prod"]["metrics"]
    old_eval_meta = V.read_json(OLD_ROOT / "eval" / "meta.json", {}) or {}
    old_prod_meta = V.read_json(OLD_ROOT / "prod" / "meta.json", {}) or {}
    nf = V.live_novel_family_mask(cache)
    old_eval_gate = _gate_cross(OLD_ROOT / "eval", nf["mask"])
    old_prod_gate = _gate_cross(OLD_ROOT / "prod", nf["mask"])

    import _v22_plots as P

    curves = {
        "old eval": {"pos": None, "neg": None, "auc": old_eval_gate["auroc_fresh_vs_clean_benign"],
                     "tpr_at_fpr1": old_eval_gate["recall_at_fpr1"]},
        "old prod": {"pos": None, "neg": None, "auc": old_prod_gate["auroc_fresh_vs_clean_benign"],
                     "tpr_at_fpr1": old_prod_gate["recall_at_fpr1"]},
    }
    # 为 ROC 图准备分数（重新读旧模型，避免重复保存大数据到 summary）
    clean = V.clean_benign()
    ev = V.eval_sets()
    for label, mdir in (("old eval", OLD_ROOT / "eval"), ("old prod", OLD_ROOT / "prod"),
                        ("new eval", EVAL_DIR), ("new prod", PROD_DIR)):
        gate = openset.load(mdir)
        pos, _ = _batch_gate_scores(gate, ev["live_heldout"]["X"])
        neg, _ = _batch_gate_scores(gate, clean["benign_13397"]["X"])
        curves[label] = {"pos": pos, "neg": neg,
                         "auc": float(V.roc_auc(neg, pos)),
                         "tpr_at_fpr1": float(V.tpr_at_fpr(pos, neg, TARGET_FPR)["tpr"])}
    points = [
        {"label": "old eval", "rejection_pct": old_eval_gate["rejection_on_clean_benign"] * 100,
         "closed_auc": old_eval_gate.get("closed_auc", float("nan"))},
        {"label": "old prod", "rejection_pct": old_prod_gate["rejection_on_clean_benign"] * 100,
         "closed_auc": old_prod_gate.get("closed_auc", float("nan"))},
        {"label": "new eval", "rejection_pct": e["rejection"]["benign_13397_clean_fpr"] * 100,
         "closed_auc": e["closed_set"]["known_mal_vs_known_benign_auc"]},
        {"label": "new prod", "rejection_pct": p["rejection"]["benign_13397_clean_fpr"] * 100,
         "closed_auc": p["closed_set"]["known_mal_vs_known_benign_auc"]},
    ]
    # 旧模型的闭集 AUC（用它们各自覆盖的 known_eval 家族，动态算）
    for pt, mdir in zip(points[:2], (OLD_ROOT / "eval", OLD_ROOT / "prod")):
        pt["closed_auc"] = _old_closed_auc(mdir)
    def _fresh_novel(m: dict) -> float:
        return float((m.get("novel_family_only") or {}).get("novel_recall", m["novel_recall"])) * 100

    figures = {
        "rejection_vs_auc_roc": P.openset_roc_and_scatter(curves, points),
        "eval_vs_prod": P.openset_separation_bars([
            {"label": "old eval", "closed_auc": points[0]["closed_auc"],
             "open_auc": old_eval_gate.get("novel_family_auroc",
                                           old_eval_gate["auroc_fresh_vs_clean_benign"]),
             "fresh_recall": old_eval_gate.get("novel_family_recall",
                                               old_eval_gate["fresh_novel_recall_at_own_threshold"]) * 100},
            {"label": "new eval", "closed_auc": points[2]["closed_auc"],
             "open_auc": e["open_set"]["known_mal_vs_novel_auc"],
             "fresh_recall": _fresh_novel(e["fresh_1015"])},
            {"label": "old prod", "closed_auc": points[1]["closed_auc"],
             "open_auc": old_prod_gate.get("novel_family_auroc",
                                           old_prod_gate["auroc_fresh_vs_clean_benign"]),
             "fresh_recall": old_prod_gate.get("novel_family_recall",
                                               old_prod_gate["fresh_novel_recall_at_own_threshold"]) * 100},
            {"label": "new prod", "closed_auc": points[3]["closed_auc"],
             "open_auc": p["open_set"]["known_mal_vs_novel_auc"],
             "fresh_recall": _fresh_novel(p["fresh_1015"])},
        ], fresh_label=f"{nf['n_novel_family']} truly novel-family"),
    }

    report = {
        "generated_at": V.now(),
        "engine": "openset",
        "version": "v22",
        "corpus": {"cache": str(cache), "rows": int(s["rows"]),
                   "manifest": str(V.MANIFEST_V22_CLEAN)},
        "data_integrity": s["data_integrity"],
        "live_heldout_family_breakdown": s.get("live_heldout_family_breakdown"),
        "clean_benign": s["clean_benign"],
        "files": {
            "eval_dir": str(EVAL_DIR), "prod_dir": str(PROD_DIR),
            "eval": {n: str(EVAL_DIR / n) for n in
                     ("encoder.pt", "prototypes.npz", "gallery.npz", "proxies.npz",
                      "splits.npz", "meta.json", "eval.json")},
            "prod": {n: str(PROD_DIR / n) for n in
                     ("encoder.pt", "prototypes.npz", "gallery.npz", "proxies.npz",
                      "meta.json", "eval.json")},
        },
        "config": {
            "model": "FingerprintEncoder 1653->256->128 (L2), MultiProxyAnchor alpha=16 delta=0.05 K=4",
            "eval_model": s["eval_source"],
            "prod_model": s["prod_train"],
            "prototype": {"method": s.get("prototype_method"),
                          "compare": s.get("prototype_compare"),
                          "distance_threshold": DIST_THRESHOLD},
            "calibration": {"pool": "benign_13397 (heldout, 去同特征重复行)",
                            "n_calib": N_CALIB, "target_fpr": TARGET_FPR},
            "seed": SEED, "threads": int(args.threads),
        },
        "timing": {
            "prod_train_seconds": s["prod_train"]["train_seconds"],
            "eval_seconds": s["eval_seconds"], "total_seconds": s["total_seconds"],
        },
        "metrics": {
            "eval_model": {k: e[k] for k in
                           ("n_prototypes", "n_classes", "threshold", "rejection", "closed_set",
                            "open_set", "fresh_1015", "oct_141", "shadow", "latency")},
            "prod_model": {k: p[k] for k in
                           ("n_prototypes", "n_classes", "threshold", "rejection", "closed_set",
                            "open_set", "fresh_1015", "oct_141", "shadow", "latency")},
        },
        "figures": figures,
        "smoke": V.read_json(SMOKE_ROOT / "smoke_result.json"),
        "comparison_old": {
            "old_eval": {
                "model_dir": str(OLD_ROOT / "eval"),
                "n_families": (old_eval_meta.get("training") or {}).get("n_families"),
                "n_prototypes": (old_eval_meta.get("prototypes") or {}).get("n_prototypes"),
                "threshold": old_eval_gate["threshold"],
                "rejection_on_clean_benign": old_eval_gate["rejection_on_clean_benign"],
                "auroc_fresh_vs_clean_benign": old_eval_gate["auroc_fresh_vs_clean_benign"],
                "fresh_novel_recall": old_eval_gate["fresh_novel_recall_at_own_threshold"],
                "fresh_novel_recall_novel_family": old_eval_gate.get("novel_family_recall"),
                "open_auc_novel_family": old_eval_gate.get("novel_family_auroc"),
            },
            "old_prod": {
                "model_dir": str(OLD_ROOT / "prod"),
                "n_families": (old_prod_meta.get("training") or {}).get("n_families"),
                "n_prototypes": (old_prod_meta.get("prototypes") or {}).get("n_prototypes"),
                "threshold": old_prod_gate["threshold"],
                "rejection_on_clean_benign": old_prod_gate["rejection_on_clean_benign"],
                "auroc_fresh_vs_clean_benign": old_prod_gate["auroc_fresh_vs_clean_benign"],
                "fresh_novel_recall": old_prod_gate["fresh_novel_recall_at_own_threshold"],
                "fresh_novel_recall_novel_family": old_prod_gate.get("novel_family_recall"),
                "open_auc_novel_family": old_prod_gate.get("novel_family_auroc"),
            },
            "new_eval": {
                "n_families": s["eval"]["meta"]["training"]["n_families"],
                "n_prototypes": e["n_prototypes"], "threshold": e["threshold"],
                "rejection_on_clean_benign": e["rejection"]["benign_13397_clean_fpr"],
                "auroc_fresh_vs_clean_benign": e["open_set"]["known_mal_vs_novel_auc"],
                "fresh_novel_recall": e["fresh_1015"]["novel_recall"],
                "fresh_novel_recall_novel_family": (e["fresh_1015"].get("novel_family_only") or {})
                .get("novel_recall"),
            },
            "new_prod": {
                "n_families": s["prod"]["meta"]["training"]["n_families"],
                "n_prototypes": p["n_prototypes"], "threshold": p["threshold"],
                "rejection_on_clean_benign": p["rejection"]["benign_13397_clean_fpr"],
                "auroc_fresh_vs_clean_benign": p["open_set"]["known_mal_vs_novel_auc"],
                "fresh_novel_recall": p["fresh_1015"]["novel_recall"],
                "fresh_novel_recall_novel_family": (p["fresh_1015"].get("novel_family_only") or {})
                .get("novel_recall"),
            },
            "novel_family_subset": {"n": nf["n_novel_family"],
                                    "note": "只算家族名不在干净语料里的样本（其余 655 条是 Unknown 大桶）"},
        },
        "limitations": [
            "干净语料由 lead 重建（manifest_v22_clean.csv，23,734 条特征）；启动时硬校验与 "
            "live_heldout/live_oct 交集为 0。",
            "评估模型只训练语料的已知家族（家族隔离切分）；生产模型覆盖全部家族，两者的"
            "fresh 召回口径不同，报告里分开列。",
            "『已知家族闭集 AUC』按各模型自己 class_names 覆盖的 known_eval 恶意 vs 良性算，"
            "旧模型覆盖的家族少，子集 n 也小（见 metrics.closed_set.n_known_mal）。",
            "阈值只在 benign_13397 的 2,000 条校准集上定；benign_4k 与 hn6775 只用于验证。",
            "开集门控在 config 里 escalate=False（只出证据不改判定）；shadow 一节只是潜在增益测量，"
            "本轮不接引擎。",
            "本轮只交付模型与评估，未改动 dreamav/scan/** 与 config.py 默认值。",
        ],
    }
    V.write_json(REPORT, report)
    print(f"[done] {V.elapsed(t_all)}s -> {REPORT}")
    print(json.dumps({
        "eval_fresh_1015_novel_recall": e["fresh_1015"]["novel_recall"],
        "prod_fresh_1015_novel_recall": p["fresh_1015"]["novel_recall"],
        "eval_fresh_novel_family_recall": (e["fresh_1015"].get("novel_family_only") or {})
        .get("novel_recall"),
        "prod_fresh_novel_family_recall": (p["fresh_1015"].get("novel_family_only") or {})
        .get("novel_recall"),
        "old_eval_novel_family_recall": old_eval_gate.get("novel_family_recall"),
        "old_prod_novel_family_recall": old_prod_gate.get("novel_family_recall"),
        "eval_rejection_on_clean_benign": e["rejection"]["benign_13397_clean_fpr"],
        "prod_rejection_on_clean_benign": p["rejection"]["benign_13397_clean_fpr"],
        "eval_open_set_auc": e["open_set"]["known_mal_vs_novel_auc"],
        "eval_closed_attribution_top1": e["closed_set"]["attribution_top1"],
        "eval_latency_ms": e["latency"]["score_ms_median"],
        "figures": {k: (v or {}).get("path") for k, v in figures.items()},
    }, ensure_ascii=False, indent=2))
    return 0


def _old_closed_auc(model_dir: Path) -> float:
    """旧模型在自己覆盖的 known_eval 家族上的闭集 AUC（恶意 vs 良性距离）。"""
    gate = openset.load(model_dir)
    X, y, sha, families = V.load_cache(V.CACHE_V22_CLEAN)
    from dreamav.scan.fingerprint import build_family_split

    split = build_family_split(y, families, seed=SEED)
    classes = set(gate.class_names)
    known = np.asarray(split.known_eval)
    fm = np.asarray([str(f) for f in families])
    km = known[(y[known] == 1) & np.asarray([f in classes for f in fm[known]])]
    kb = known[y[known] == 0]
    if len(km) == 0:
        return float("nan")
    d_km, _ = _batch_gate_scores(gate, X[km])
    d_kb, _ = _batch_gate_scores(gate, X[kb])
    return float(V.roc_auc(d_kb, d_km))


if __name__ == "__main__":
    raise SystemExit(main())

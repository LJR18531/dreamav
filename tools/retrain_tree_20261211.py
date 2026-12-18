"""2026-12-11 树模型全面重训。

* 训练集：dataset_split 的 train，严格 1:1（84,997 黑 + 84,997 白）
* 校准：val 的全部白样本（16,105），黑样本只用于报告 recall
* 外部：fixed/live/wave/benign 全部只评测，不参与训练或阈值选择
* 模型：LightGBM GBDT / DART / ExtraTrees，另加等权集成
* 对照：生产 ``0.9*tree_v20 + 0.1*tree_v28``（阈值 0.75）
"""
from __future__ import annotations

import argparse
import json
import math
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from retrain_20261211_common import EVAL, ROOT, strict_balance, load_pool

OUT = ROOT / "data/reports/retrain_tree_20261211.json"
SCORES = ROOT / "data/reports/retrain_tree_20261211_scores.npz"
MODELS = ROOT / "data/models"
SEED = 20261211
THREADS = 10
TARGET_FPRS = (0.001, 0.0025, 0.004, 0.01, 0.024, 0.04)
PRIMARY_FPR = 0.004


def th_at_fpr(neg: np.ndarray, fpr: float) -> tuple[float, int]:
    """返回 <= target FPR 的最大阈值（保守）。"""
    b = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    allowed = int(math.floor(float(fpr) * len(b)))
    if allowed <= 0:
        return (float(np.nextafter(b[0], np.inf)) if len(b) else 0.5), 0
    return float(np.nextafter(b[allowed - 1], np.inf)), allowed


def met(y: np.ndarray, s: np.ndarray, th: float) -> dict:
    y = np.asarray(y, dtype=np.int8)
    s = np.asarray(s, dtype=np.float64)
    d = {"n": int(len(y)), "positives": int((y == 1).sum()),
         "negatives": int((y == 0).sum()), "threshold": round(float(th), 8)}
    if len(set(y.tolist())) > 1:
        d["auc"] = round(float(roc_auc_score(y, s)), 6)
        d["average_precision"] = round(float(average_precision_score(y, s)), 6)
    if (y == 1).any():
        d["recall"] = round(float((s[y == 1] >= th).mean()), 5)
    if (y == 0).any():
        d["fpr"] = round(float((s[y == 0] >= th).mean()), 6)
    return d


def bootstrap_diff(y: np.ndarray, s_new: np.ndarray, s_old: np.ndarray,
                   th_new: float, th_old: float, n_boot: int = 2000,
                   seed: int = SEED) -> dict:
    """配对 bootstrap：同一样本重采样，比较 recall 差值。"""
    y = np.asarray(y, dtype=np.int8)
    rng = np.random.default_rng(seed)
    pos = np.where(y == 1)[0]
    if not len(pos):
        return {}
    hit_new = (np.asarray(s_new) >= th_new).astype(np.float64)
    hit_old = (np.asarray(s_old) >= th_old).astype(np.float64)
    diffs = np.empty(n_boot, dtype=np.float64)
    for i in range(n_boot):
        take = rng.choice(pos, size=len(pos), replace=True)
        diffs[i] = hit_new[take].mean() - hit_old[take].mean()
    return {
        "n_pos": int(len(pos)),
        "delta": round(float(hit_new[pos].mean() - hit_old[pos].mean()), 5),
        "ci95": [round(float(np.percentile(diffs, 2.5)), 5),
                 round(float(np.percentile(diffs, 97.5)), 5)],
        "p_delta_gt0": round(float((diffs > 0).mean()), 4),
        "bootstrap": n_boot,
    }


def load_external() -> dict[str, tuple[np.ndarray, np.ndarray, np.ndarray]]:
    out = {}
    v5 = np.load(ROOT / "data/cache/v10/v5/features.npz", allow_pickle=True)
    sp = np.asarray([str(s) for s in v5["split"]])
    idx = np.where(sp == "fixed_test")[0]
    out["fixed_test"] = (v5["X"][idx].astype(np.float32), v5["y"][idx].astype(np.int8),
                         np.asarray([str(s) for s in v5["sha"]])[idx])
    v5.close()
    for name in ("live_heldout", "live_oct_heldout", "wave6", "wave7b", "wave8_heldout",
                 "wave10_heldout", "benign_4k", "benign_13397", "clean_mal"):
        z = np.load(EVAL / name / "features.npz", allow_pickle=True)
        out[name] = (z["X"].astype(np.float32), z["y"].astype(np.int8),
                     np.asarray([str(s) for s in z["sha"]]))
        z.close()
    return out


def train_one(name: str, params: dict, rounds: int, Xt, yt, Xv, yv,
              early: bool = True) -> tuple[lgb.Booster, dict]:
    t0 = time.time()
    train_set = lgb.Dataset(Xt, label=yt, free_raw_data=False)
    valid_sets = [lgb.Dataset(Xv, label=yv, reference=train_set, free_raw_data=False)]
    callbacks = [lgb.log_evaluation(period=100)]
    if early:
        callbacks.append(lgb.early_stopping(100, verbose=False))
    booster = lgb.train(
        params, train_set, num_boost_round=rounds,
        valid_sets=valid_sets, valid_names=["val"], callbacks=callbacks,
    )
    sec = round(time.time() - t0, 1)
    best = int(booster.best_iteration or booster.current_iteration())
    info = {"train_s": sec, "num_trees": int(booster.num_trees()),
            "best_iteration": best}
    print(f"[train] {name}: {info}", flush=True)
    return booster, info


def save_meta(name: str, info: dict, threshold: float, fit: dict, val: dict,
              params: dict) -> None:
    meta = {
        "feature_set": "dreamav-pe-v5-nostamp",
        "dim": 1653,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "n_train": int(fit["n"]),
        "n_valid": int(val["n"]),
        "num_trees": int(info["num_trees"]),
        "best_iteration": int(info["best_iteration"]),
        "params": params,
        "metrics": {"val": val, "train_seconds": info["train_s"]},
        "threshold": round(float(threshold), 8),
        "version": "retrain-20261211",
    }
    (MODELS / f"{name}.meta.json").write_text(
        json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--eval-only", action="store_true",
                    help="复用已保存的 retrain_20261211_* 模型，只做评测")
    args = ap.parse_args()
    t0 = time.time()
    pool = load_pool()
    X = pool["X"]
    y = pool["y"].astype(np.int8)
    sp = np.asarray([str(s) for s in pool["split"]])
    tr = strict_balance(pool, "train", seed=SEED)
    va = strict_balance(pool, "val", seed=SEED + 1)
    fit_idx = tr["idx"]
    val_bal_idx = va["idx"]
    Xt = np.ascontiguousarray(X[fit_idx])
    yt = y[fit_idx]
    Xv = np.ascontiguousarray(X[val_bal_idx])
    yv = y[val_bal_idx]
    # 校准用全部 val 白（包括未进入平衡 val 的 5,358 条）
    val_white_idx = np.where((sp == "val") & (y == 0))[0]
    Xvw = np.ascontiguousarray(X[val_white_idx])
    print(f"[data] fit={len(yt)} black={(yt == 1).sum()} white={(yt == 0).sum()} "
          f"val_bal={len(yv)} val_white={len(Xvw)}", flush=True)

    # 保存选择，便于复现；只存 sha
    np.savez(ROOT / "data/cache/v10/retrain_20261211/selection.npz",
             fit_sha=pool["sha"][fit_idx], val_bal_sha=pool["sha"][val_bal_idx],
             val_white_sha=pool["sha"][val_white_idx])

    base = {
        "objective": "binary", "metric": ["auc", "binary_logloss"],
        "boosting_type": "gbdt", "num_leaves": 127, "max_depth": -1,
        "learning_rate": 0.035, "min_data_in_leaf": 60,
        "feature_fraction": 0.75, "bagging_fraction": 0.85, "bagging_freq": 1,
        "lambda_l1": 0.0, "lambda_l2": 1.0, "max_bin": 255,
        "num_threads": THREADS, "verbose": -1, "seed": SEED,
        "force_col_wise": True,
    }
    specs = [
        ("retrain_20261211_gbdt", {**base}, 1200, True),
        ("retrain_20261211_gbdt_deep", {**base, "num_leaves": 255,
                                         "min_data_in_leaf": 80,
                                         "feature_fraction": 0.65,
                                         "learning_rate": 0.03,
                                         "seed": SEED + 1}, 1000, True),
        ("retrain_20261211_extra", {**base, "extra_trees": True,
                                     "num_leaves": 255, "learning_rate": 0.04,
                                     "feature_fraction": 0.8,
                                     "seed": SEED + 2}, 900, True),
        ("retrain_20261211_dart", {**base, "boosting_type": "dart",
                                    "num_leaves": 63, "learning_rate": 0.05,
                                    "drop_rate": 0.1, "skip_drop": 0.5,
                                    "seed": SEED + 3}, 360, False),
    ]
    models: dict[str, lgb.Booster] = {}
    model_info: dict[str, dict] = {}
    if args.eval_only:
        for name, params, _, _ in specs:
            p = MODELS / f"{name}.txt"
            if not p.exists():
                raise FileNotFoundError(p)
            booster = lgb.Booster(model_file=str(p))
            models[name] = booster
            model_info[name] = {
                "info": {"num_trees": int(booster.num_trees()),
                         "best_iteration": int(booster.num_trees()),
                         "train_s": None, "loaded_from": str(p)},
                "params": params,
            }
        print(f"[eval-only] loaded {len(models)} models", flush=True)
    else:
        for name, params, rounds, early in specs:
            booster, info = train_one(name, params, rounds, Xt, yt, Xv, yv, early=early)
            models[name] = booster
            model_info[name] = {"info": info, "params": params}
            booster.save_model(str(MODELS / f"{name}.txt"))
            # 显式打印 val_white FPR 和平衡 val 的 precision/recall。
            pvw = np.asarray(booster.predict(Xvw), dtype=np.float64)
            pvv = np.asarray(booster.predict(Xv), dtype=np.float64)
            for target in TARGET_FPRS:
                th, _ = th_at_fpr(pvw, target)
                fpr = float((pvw >= th).mean())
                tp = int(((pvv >= th) & (yv == 1)).sum())
                fp = int(((pvv >= th) & (yv == 0)).sum())
                rec = float((pvv[yv == 1] >= th).mean())
                prec = tp / max(1, tp + fp)
                print(f"[val-white] {name} target={target:.4g} th={th:.6f} "
                      f"white_fpr={fpr:.6f} bal_recall={rec:.5f} "
                      f"bal_precision={prec:.5f}", flush=True)

    # 所有候选的 val 白分数、外部分数
    def pred_all(booster: lgb.Booster) -> dict[str, np.ndarray]:
        out = {"val_white": np.asarray(booster.predict(Xvw), dtype=np.float64)}
        for name, (Xe, _, _) in ext.items():
            out[name] = np.asarray(booster.predict(Xe), dtype=np.float64)
        return out

    ext = load_external()
    scores: dict[str, dict[str, np.ndarray]] = {}
    for name, booster in models.items():
        scores[name] = pred_all(booster)
    # 生产对照
    prod_paths = [MODELS / "tree_v20_hdr.txt", MODELS / "tree_v28.txt"]
    prods = [lgb.Booster(model_file=str(p)) for p in prod_paths if p.exists()]
    prod_scores: dict[str, np.ndarray] = {}
    if len(prods) == 2:
        def pprod(Xe: np.ndarray) -> np.ndarray:
            return 0.9 * np.asarray(prods[0].predict(Xe), dtype=np.float64) + \
                   0.1 * np.asarray(prods[1].predict(Xe), dtype=np.float64)
        prod_scores["val_white"] = pprod(Xvw)
        for name, (Xe, _, _) in ext.items():
            prod_scores[name] = pprod(Xe)
        scores["production_blend"] = prod_scores
    # 旧 full202k 候选，仅作延续对照
    for old_name, fname in (("full202k_gbdt", "full202k_lgbm.txt"),
                            ("full202k_dart", "full202k_lgbm_dart.txt")):
        p = MODELS / fname
        if not p.exists():
            continue
        b = lgb.Booster(model_file=str(p))
        d = {"val_white": np.asarray(b.predict(Xvw), dtype=np.float64)}
        for name, (Xe, _, _) in ext.items():
            d[name] = np.asarray(b.predict(Xe), dtype=np.float64)
        scores[old_name] = d

    # 等权集成；只在 val 白上校准阈值
    ens_names = [n for n in ("retrain_20261211_gbdt", "retrain_20261211_extra",
                             "retrain_20261211_dart") if n in scores]
    if len(ens_names) >= 2:
        d = {}
        for key in ("val_white", *ext.keys()):
            d[key] = np.mean([scores[n][key] for n in ens_names], axis=0)
        scores["retrain_ensemble3"] = d
    if "retrain_20261211_gbdt" in scores and "retrain_20261211_extra" in scores:
        d = {}
        for key in ("val_white", *ext.keys()):
            d[key] = 0.5 * scores["retrain_20261211_gbdt"][key] + \
                     0.5 * scores["retrain_20261211_extra"][key]
        scores["retrain_ensemble_gbdt_extra"] = d
    # 新树 + 生产树的保守混合（0.7/0.3）
    if "retrain_20261211_gbdt" in scores and "production_blend" in scores:
        d = {}
        for key in ("val_white", *ext.keys()):
            d[key] = 0.7 * scores["retrain_20261211_gbdt"][key] + \
                     0.3 * scores["production_blend"][key]
        scores["retrain_gbdt_prod_0.7"] = d

    # 阈值：每个模型在 val 白上的目标 FPR
    report: dict = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "seed": SEED,
        "data": {
            "fit": {"n": int(len(yt)), "black": int((yt == 1).sum()),
                    "white": int((yt == 0).sum())},
            "val_balanced": {"n": int(len(yv)), "black": int((yv == 1).sum()),
                             "white": int((yv == 0).sum())},
            "val_white_calibration": int(len(Xvw)),
            "train_available": {"black": tr["black_available"],
                                "white": tr["white_available"]},
            "val_available": {"black": va["black_available"],
                              "white": va["white_available"]},
        },
        "models": {},
        "operating_points": {},
        "external": {},
        "production": {},
    }
    for name, info in model_info.items():
        report["models"][name] = info
    report["models"]["retrain_ensemble3"] = {"members": ens_names}
    report["models"]["retrain_ensemble_gbdt_extra"] = {
        "members": ["retrain_20261211_gbdt", "retrain_20261211_extra"]}
    report["models"]["retrain_gbdt_prod_0.7"] = {
        "members": ["retrain_20261211_gbdt", "production_blend"],
        "weights": [0.7, 0.3]}

    # 保存每个候选的阈值
    ops: dict[str, dict] = {}
    for name, sc in scores.items():
        neg = sc["val_white"]
        rows = {}
        for target in TARGET_FPRS:
            th, allowed = th_at_fpr(neg, target)
            rows[f"{target:.4g}"] = {
                "threshold": round(float(th), 8), "allowed_fp": allowed,
                "val_white_fpr": round(float((neg >= th).mean()), 6),
            }
        ops[name] = rows
    report["operating_points"] = ops

    # 外部指标：所有目标 FPR + 生产固定阈值
    for name, sc in scores.items():
        ev = {}
        for target in TARGET_FPRS:
            th = ops[name][f"{target:.4g}"]["threshold"]
            ev[f"fpr{target:.4g}"] = {}
            for ds, (Xe, ye, sha) in ext.items():
                ev[f"fpr{target:.4g}"][ds] = met(ye, sc[ds], th)
        if name == "production_blend":
            ev["fixed_0.75"] = {ds: met(ye, sc[ds], 0.75)
                                for ds, (_, ye, _) in ext.items()}
        report["external"][name] = ev

    # 生产对照单独摘出
    if "production_blend" in scores:
        th = ops["production_blend"][f"{PRIMARY_FPR:.4g}"]["threshold"]
        report["production"] = {
            "threshold_0.75": {ds: met(ye, scores["production_blend"][ds], 0.75)
                               for ds, (_, ye, _) in ext.items()},
            "threshold_matched_val_fpr": {
                "target_fpr": PRIMARY_FPR, "threshold": th,
                "metrics": {ds: met(ye, scores["production_blend"][ds], th)
                            for ds, (_, ye, _) in ext.items()},
            },
        }

    # 主工作点对比：新集成 vs 生产，使用 0.4% val FPR
    primary = {}
    for name in ("retrain_20261211_gbdt", "retrain_20261211_extra",
                 "retrain_20261211_dart", "retrain_ensemble3",
                 "retrain_ensemble_gbdt_extra", "retrain_gbdt_prod_0.7",
                 "production_blend", "full202k_gbdt"):
        if name not in scores:
            continue
        th = ops[name][f"{PRIMARY_FPR:.4g}"]["threshold"]
        primary[name] = {
            "threshold": th,
            "val_white_fpr": ops[name][f"{PRIMARY_FPR:.4g}"]["val_white_fpr"],
            "external": {ds: met(ye, scores[name][ds], th)
                         for ds, (_, ye, _) in ext.items()},
        }
    report["primary_fpr_0.004"] = primary

    # 配对 bootstrap：主工作点，新模型 vs 生产
    if "production_blend" in scores:
        prod_th = ops["production_blend"][f"{PRIMARY_FPR:.4g}"]["threshold"]
        boot = {}
        for name in ("retrain_20261211_gbdt", "retrain_ensemble3",
                     "retrain_ensemble_gbdt_extra", "retrain_gbdt_prod_0.7"):
            if name not in scores:
                continue
            th = ops[name][f"{PRIMARY_FPR:.4g}"]["threshold"]
            boot[name] = {}
            for ds in ("live_heldout", "wave6", "wave7b", "wave10_heldout",
                       "fixed_test"):
                _, ye, _ = ext[ds]
                boot[name][ds] = bootstrap_diff(
                    ye, scores[name][ds], scores["production_blend"][ds], th, prod_th)
        report["bootstrap_vs_production_at_val_fpr_0.004"] = boot

    # 保存分数，供后续 ECSA/混合分析
    np.savez_compressed(
        SCORES,
        **{f"{name}__{ds}": sc[ds] for name, sc in scores.items() for ds in sc},
        **{f"y__{ds}": ye for ds, (_, ye, _) in ext.items()},
        **{f"sha__{ds}": sha for ds, (_, _, sha) in ext.items()},
    )
    # 保存 meta
    for name, info in model_info.items():
        th = ops[name][f"{PRIMARY_FPR:.4g}"]["threshold"]
        save_meta(name, info["info"], th, report["data"]["fit"],
                  {"n": len(yv), "black": int((yv == 1).sum()),
                   "white": int((yv == 0).sum())}, info["params"])
    report["seconds"] = round(time.time() - t0, 1)
    OUT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("data", "primary_fpr_0.004")},
                     indent=2, ensure_ascii=False)[:12000], flush=True)
    print(f"[done] {OUT} {report['seconds']}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

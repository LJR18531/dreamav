"""v29 稳定版实验：剪掉捷径特征 + 时间衰减混样 + 高熵白样本 hard negatives + 与 v20 融合评估。

针对 v28 的诊断：
1. 删除/清零 header/checksum_valid 与 header/has_debug 两个 shortcut；
2. 黑样本混入旧样本：80k 黑里约 31% 来自 v25 旧样本（旧样本不足，2x 重采样补齐）；
3. 白样本中把 top-N 高熵（疑似带壳/加花）白样本作为 hard negatives；
4. 评估 v20_hdr / v29 / 0.6*v20+0.4*v29 在 live_heldout、benign_hn、benign_4k 上的表现。
输出 data/reports/v29_stable/ 与 data/models/tree_v29_pruned.txt。
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.models.tree import DEFAULT_PARAMS, lgb_feature_names  # noqa: E402

CACHE = ROOT / "data" / "cache" / "v10"
EVAL = ROOT / "data" / "cache" / "v10_eval"
CORPUS = ROOT / "data" / "corpus"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"
FIG = REPORTS / "v29_stable"
SEED = 20261127
N_BLACK = 80_000
N_WHITE = 88_000
SHORTCUTS = ("header/checksum_valid", "header/has_debug")


def load(p: Path) -> dict:
    z = np.load(p, allow_pickle=False)
    return {k: z[k] for k in z.files}


def metrics(yt, s):
    from sklearn.metrics import roc_auc_score, average_precision_score
    out = {"n": int(len(yt))}
    if len(np.unique(yt)) == 2:
        out["auc"] = round(float(roc_auc_score(yt, s)), 6)
        out["ap"] = round(float(average_precision_score(yt, s)), 6)
        out["recall_at_fpr1pct"] = round(float((s[yt == 1] >= np.quantile(s[yt == 0], 0.99)).mean()), 4)
    if (yt == 0).any():
        out["fp_at_075"] = round(float((s[yt == 0] >= 0.75).mean()), 4)
    if (yt == 1).any():
        out["detect_at_075"] = round(float((s[yt == 1] >= 0.75).mean()), 4)
    return out


def rates(yt, s, th):
    return {"recall": round(float((s[yt == 1] >= th).mean()), 4),
            "fpr": round(float((s[yt == 0] >= th).mean()), 4)}


def main() -> int:
    t0 = time.time()
    FIG.mkdir(parents=True, exist_ok=True)
    names = list(lgb_feature_names())
    cut = [names.index(k) for k in SHORTCUTS]
    print("shortcuts", [(names[i], i) for i in cut], flush=True)

    v25 = load(CACHE / "v25" / "features.npz")
    v22 = load(CACHE / "v22_clean" / "features.npz")
    bp = CACHE / "v27" / "blacks.npz"
    if not bp.exists():
        bp = CACHE / "v27" / "blacks.partial.npz"
    new = load(bp)
    bz = load(CACHE / "v27" / "bazaar_windows.npz")

    # 黑：新样本 + 旧样本（时间衰减）
    Xn = np.vstack([new["X"], bz["X"]]).astype(np.float32)
    shan = np.concatenate([new["sha"], bz["sha"]])
    famn = np.concatenate([new["family"], bz["family"]])
    seen = set(); keep = []
    for i, s in enumerate(shan):
        s = str(s)
        if s in seen: continue
        seen.add(s); keep.append(i)
    Xn, shan, famn = Xn[keep], shan[keep], famn[keep]
    old_mask = v25["y"] == 1
    Xo = v25["X"][old_mask].astype(np.float32)
    shao = v25["sha"][old_mask]
    famo = np.asarray(["v25_old"] * len(Xo))
    print("new", Xn.shape, "old", Xo.shape, flush=True)

    rng = np.random.default_rng(SEED)
    n_old = int(N_BLACK * 0.31)
    old_idx = rng.choice(len(Xo), size=n_old, replace=True)
    new_idx = rng.choice(len(Xn), size=N_BLACK - n_old, replace=False)
    Xb = np.vstack([Xo[old_idx], Xn[new_idx]]).astype(np.float32)
    sb = np.concatenate([shao[old_idx], shan[new_idx]])
    fb = np.concatenate([famo[old_idx], famn[new_idx]])
    print(f"black train old={n_old} new={N_BLACK-n_old}", flush=True)

    # 白：全部白池 + 高熵 hard negatives
    w25 = np.flatnonzero(v25["y"] == 0); w22 = np.flatnonzero(v22["y"].astype(int) == 0)
    Xw = np.vstack([v25["X"][w25], v22["X"][w22]]).astype(np.float32)
    sw = np.concatenate([v25["sha"][w25], v22["sha"][w22]])
    ent_col = names.index("general/file_entropy")
    ent = Xw[:, ent_col]
    hard_idx = np.argsort(ent)[-8000:]
    hard_set = set(hard_idx.tolist())
    rest = np.array([i for i in range(len(Xw)) if i not in hard_set])
    rng.shuffle(rest)
    take = rest[: N_WHITE - len(hard_idx)]
    widx = np.concatenate([take, hard_idx])
    Xw, sw = Xw[widx], sw[widx]
    print(f"white train {Xw.shape} hard_neg={len(hard_idx)} entropy>= {ent[hard_idx].min():.3f}", flush=True)

    X = np.vstack([Xb, Xw]).astype(np.float32)
    y = np.concatenate([np.ones(len(Xb), np.int8), np.zeros(len(Xw), np.int8)])
    # 清零 shortcut（训练、验证、测试、所有 eval 都要一致）
    X[:, cut] = 0.0

    idx = np.arange(len(X)); rng.shuffle(idx)
    val_n = 5000
    val_idx, tr_idx = idx[:val_n], idx[val_n:]
    params = dict(DEFAULT_PARAMS); params.update(num_threads=8, verbose=-1, seed=SEED)
    history: dict = {}
    booster = lgb.train(params, lgb.Dataset(X[tr_idx], label=y[tr_idx]),
                        num_boost_round=300,
                        valid_sets=[lgb.Dataset(X[val_idx], label=y[val_idx])],
                        valid_names=["valid"],
                        callbacks=[lgb.record_evaluation(history), lgb.early_stopping(50, verbose=False),
                                   lgb.log_evaluation(0)])
    booster.save_model(str(MODELS / "tree_v29_pruned.txt"))
    print("trees", booster.num_trees(), f"{time.time()-t0:.0f}s", flush=True)

    live = load(EVAL / "live_heldout" / "features.npz")
    oct_ = load(EVAL / "live_oct_heldout" / "features.npz")
    b13 = load(EVAL / "benign_13397" / "features.npz")
    b4 = load(EVAL / "benign_4k" / "features.npz")
    hn = {(r.get("sha256") or "").lower() for r in
          csv.DictReader(open(CORPUS / "manifest_benign_hn_eval.csv", encoding="utf-8", errors="replace"))}
    b13sha = np.asarray([str(s).lower() for s in b13["sha"]])
    hnm = np.array([s in hn for s in b13sha])
    live_orig, oct_orig, b13_orig, b4_orig = live["X"].copy(), oct_["X"].copy(), b13["X"].copy(), b4["X"].copy()
    v20 = lgb.Booster(model_file=str(MODELS / "tree_v20_hdr.txt"))
    v28 = lgb.Booster(model_file=str(MODELS / "tree_v28.txt"))
    v20_live = v20.predict(live_orig)
    v20_hn = v20.predict(b13_orig[hnm])
    v20_b4 = v20.predict(b4_orig)
    v28_live = v28.predict(live_orig)
    v28_hn = v28.predict(b13_orig[hnm])
    v28_b4 = v28.predict(b4_orig)
    # 只有 v29 需要清零 shortcut；旧模型必须在原始特征上评估
    for d in (live, oct_, b13, b4):
        d["X"][:, cut] = 0.0
    s29_live = booster.predict(live["X"])
    s29_hn = booster.predict(b13["X"][hnm])
    s29_b4 = booster.predict(b4["X"])

    def block(s_live, s_hn, s_b4):
        return {"live": rates(live["y"], s_live, 0.5),
                "live075": rates(live["y"], s_live, 0.75),
                "hn": rates(b13["y"][hnm], s_hn, 0.5),
                "b4": rates(b4["y"], s_b4, 0.5),
                "metrics_live": metrics(live["y"], s_live)}

    ens = 0.6 * v20_live + 0.4 * s29_live
    ens_hn = 0.6 * v20_hn + 0.4 * s29_hn
    ens_b4 = 0.6 * v20_b4 + 0.4 * s29_b4
    res = {
        "v29": block(s29_live, s29_hn, s29_b4),
        "v20": block(v20_live, v20_hn, v20_b4),
        "v28": block(v28_live, v28_hn, v28_b4),
        "ensemble_06v20_04v29": {"live": rates(live["y"], ens, 0.5),
                                  "live075": rates(live["y"], ens, 0.75),
                                  "hn": rates(b13["y"][hnm], ens_hn, 0.5),
                                  "b4": rates(b4["y"], ens_b4, 0.5)},
        "thresholds": {},
        "corpus": {"black": N_BLACK, "white": N_WHITE, "old_black": n_old,
                   "hard_neg": int(len(hard_idx)), "shortcuts_zeroed": list(SHORTCUTS)},
    }
    for th in (0.2, 0.3, 0.4, 0.5, 0.6, 0.75):
        res["thresholds"][str(th)] = {
            "live_recall": rates(live["y"], s29_live, th)["recall"],
            "hn_fpr": rates(b13["y"][hnm], s29_hn, th)["fpr"],
            "b4_fpr": rates(b4["y"], s29_b4, th)["fpr"],
            "ensemble_live_recall": rates(live["y"], ens, th)["recall"],
            "ensemble_hn_fpr": rates(b13["y"][hnm], ens_hn, th)["fpr"],
        }
    print(json.dumps(res, ensure_ascii=False, indent=1), flush=True)
    (REPORTS / "train_v29_stable.json").write_text(json.dumps(res, ensure_ascii=False, indent=1),
                                                   encoding="utf-8")

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import roc_curve, precision_recall_curve, average_precision_score
    plt.rcParams["figure.dpi"] = 140

    def save(fig, name):
        fig.tight_layout(); fig.savefig(FIG / name); plt.close(fig)

    # feature importance
    imp = booster.feature_importance(importance_type="gain"); order = np.argsort(imp)[-20:]
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.barh([names[i] for i in order], imp[order], color="#4c72b0")
    ax.set_xlabel("gain"); ax.set_title("v29 top-20 importance (checksum/debug zeroed)")
    save(fig, "feature_importance.png")

    # threshold tradeoff
    ths = np.linspace(0.05, 0.95, 19)
    fig, ax = plt.subplots(figsize=(6, 3.4))
    ax.plot(ths, [(s29_live >= t).mean() for t in ths], label="v29 live recall")
    ax.plot(ths, [(s29_hn >= t).mean() for t in ths], label="v29 hn FPR")
    ax.plot(ths, [(ens >= t).mean() for t in ths], "--", label="ensemble live recall")
    ax.plot(ths, [(ens_hn >= t).mean() for t in ths], "--", label="ensemble hn FPR")
    ax.set_xlabel("threshold"); ax.set_ylabel("rate"); ax.legend(fontsize=7)
    ax.set_title("v29 / ensemble threshold sweep")
    save(fig, "threshold_sweep.png")

    # ROC/PR compare v20/v29/ensemble
    y_mix = np.concatenate([live["y"], b13["y"][hnm]])
    fig, ax = plt.subplots(figsize=(6, 4))
    for name, s in (("v20", np.concatenate([v20_live, v20_hn])),
                    ("v29", np.concatenate([s29_live, s29_hn])),
                    ("ens", np.concatenate([ens, ens_hn]))):
        fpr, tpr, _ = roc_curve(y_mix, s)
        ax.plot(fpr, tpr, label=f"{name} AUC {np.trapezoid(tpr, fpr):.4f}")
    ax.set_xlabel("FPR"); ax.set_ylabel("TPR"); ax.legend(fontsize=8)
    ax.set_title("v29 vs v20 vs ensemble (live + hn)")
    save(fig, "roc_pr.png")

    meta = {"feature_set": "dreamav-pe-v5-nostamp", "dim": len(names), "num_trees": booster.num_trees(),
            "seed": SEED, "threshold": 0.5, "shortcuts_zeroed": list(SHORTCUTS),
            "black": N_BLACK, "white": N_WHITE, "corpus": res["corpus"]}
    (MODELS / "tree_v29_pruned.meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1),
                                                      encoding="utf-8")
    print("done", f"{time.time()-t0:.0f}s", FIG, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


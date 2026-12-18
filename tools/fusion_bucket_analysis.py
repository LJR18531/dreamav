"""融合判决性实验：按 Tree 分数分桶，看 DL（vision / seq_attn）在灰区是否真有增益。

问题来源：Stage-2 用同构 PE 特征做二次学习被证伪（基座已吃满该信息）。
本实验回答：异构的字节模型在「树不确定的灰区」里是否提供独立信息，
以及「按树分区间加权」的门控是否比固定权重更划算。

输出：
  data/reports/fusion_bucket.json
  data/reports/fusion_bucket.md
  data/reports/figs/fusion_bucket_*.png

用法：
  python tools/fusion_bucket_analysis.py --skip-seq
  python tools/fusion_bucket_analysis.py            # 有 clean seq_attn 权重时自动加
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.config import Config  # noqa: E402
from dreamav.data.corpus import load_manifest, read_sample  # noqa: E402
from dreamav.scan.engine import ScanEngine  # noqa: E402

EVAL = ROOT / "data" / "cache" / "v10_eval"
MODELS = ROOT / "data" / "models"
CORPUS = ROOT / "data" / "corpus"
REPORTS = ROOT / "data" / "reports"
FIGS = REPORTS / "figs"
ZCACHE = ROOT / "data" / "cache" / "ab_zip"
BUCKETS = ((0.0, 0.05), (0.05, 0.35), (0.35, 0.75), (0.75, 1.0001))


def sha_index() -> dict[str, object]:
    idx: dict[str, object] = {}
    for p in sorted(CORPUS.glob("manifest*.csv")):
        try:
            for s in load_manifest(p):
                idx.setdefault(s.sha256.lower(), s)
        except Exception:  # noqa: BLE001
            continue
    return idx


def to_path(s) -> Path:
    if getattr(s, "kind", "file") == "file":
        return Path(s.locator)
    ZCACHE.mkdir(parents=True, exist_ok=True)
    p = ZCACHE / f"{s.sha256[:16]}.bin"
    if not p.exists():
        p.write_bytes(read_sample(s))
    return p


def tree_scores(X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    import lightgbm as lgb

    main = lgb.Booster(model_file=str(MODELS / "tree_lgbm.txt")).predict(X)
    aux_path = MODELS / "tree_v20_hdr.txt"
    if aux_path.exists():
        aux = lgb.Booster(model_file=str(aux_path)).predict(X)
    else:
        aux = np.zeros_like(main)
    eff = np.maximum(main, np.where(aux >= 0.85, aux, 0.0))
    return main.astype(np.float64), aux.astype(np.float64), eff.astype(np.float64)


def vision_scores(model_dir: str, files: list[Path], log=print) -> dict[str, float]:
    # 分数缓存：同一次实验重跑/中断后不必再扫 42 分钟
    cache = ROOT / "data" / "cache" / f"fusion_bucket_{model_dir}.npz"
    if cache.exists():
        try:
            z = np.load(cache, allow_pickle=True)
            paths = [str(p) for p in z["paths"]]
            scores = z["scores"]
            got = {p: float(s) for p, s in zip(paths, scores)}
            if set(got) >= {str(p) for p in files}:
                log(f"  [{model_dir}] 复用缓存 {cache.name}")
                return got
        except Exception:  # noqa: BLE001
            pass
    cfg = Config()
    cfg.set("cache.enabled", False)
    cfg.set("fusion.vision_weight", 0.2)
    cfg.set("vision.mode", "pe")
    cfg.set("vision.model", f"{model_dir}/bitremal.pt")
    cfg.set("vision.meta", f"{model_dir}/bitremal.meta.json")
    eng = ScanEngine(cfg, use_tree=False, use_cnn=False, use_yara=False,
                     use_hashes=False, use_packers=False, use_enzyme=False)
    out: dict[str, float] = {}
    t0 = time.time()
    for i, p in enumerate(files):
        try:
            r = eng.scan_file(str(p))
            v = (r.engines or {}).get("vision")
            out[str(p)] = float(v) if v is not None else float("nan")
        except Exception:  # noqa: BLE001
            out[str(p)] = float("nan")
        if (i + 1) % 1000 == 0:
            log(f"  [{model_dir}] {i + 1}/{len(files)}  {time.time() - t0:.0f}s")
    log(f"  [{model_dir}] 完成 {len(files)} 条 {time.time() - t0:.0f}s")
    try:
        np.savez_compressed(cache, paths=np.asarray([str(p) for p in files]),
                            scores=np.asarray([out[str(p)] for p in files]))
    except Exception:  # noqa: BLE001
        pass
    return out


def seq_scores(shas: list[str], ckpt: Path) -> np.ndarray:
    import torch
    from dreamav.models.seq_attn import load_model

    z = np.load(ROOT / "data" / "cache" / "seq_attn" / "features.npz", allow_pickle=True)
    cache = {str(k): z[k] for k in z.files}
    model = load_model(ckpt)
    model.eval()
    out = np.full(len(shas), np.nan, dtype=np.float64)
    with torch.no_grad():
        for i, sha in enumerate(shas):
            tok = cache.get(sha)
            if tok is None:
                continue
            x = torch.from_numpy(np.asarray(tok, dtype=np.float32)).unsqueeze(0)
            out[i] = float(torch.sigmoid(model(x)).reshape(-1)[0])
    return out


def auc(y: np.ndarray, s: np.ndarray) -> float | None:
    m = np.isfinite(s)
    y, s = y[m], s[m]
    if len(np.unique(y)) < 2:
        return None
    order = np.argsort(s)
    y = y[order]
    npos, nneg = float(y.sum()), float(len(y) - y.sum())
    ranks = np.arange(1, len(y) + 1, dtype=np.float64)
    s_sorted = s[order]
    i = 0
    while i < len(s_sorted):
        j = i
        while j + 1 < len(s_sorted) and s_sorted[j + 1] == s_sorted[i]:
            j += 1
        if j > i:
            ranks[i:j + 1] = ranks[i:j + 1].mean()
        i = j + 1
    return float((ranks[y == 1].sum() - npos * (npos + 1) / 2) / (npos * nneg))


def bucket_report(name: str, y: np.ndarray, tree: np.ndarray, dl: np.ndarray) -> dict:
    rep: dict = {"model": name, "buckets": [], "overall": {}}
    for lo, hi in BUCKETS:
        m = (tree >= lo) & (tree < hi)
        yy, dd, tt = y[m], dl[m], tree[m]
        pos, neg = yy == 1, yy == 0
        auc_b = auc(yy, dd)
        rep["buckets"].append({
            "range": f"[{lo:.2f},{hi:.2f})", "n": int(m.sum()),
            "n_pos": int(pos.sum()), "n_neg": int(neg.sum()),
            "dl_auc": None if auc_b is None else round(auc_b, 4),
            "pos_mean": None if not pos.any() else round(float(np.nanmean(dd[pos])), 4),
            "neg_mean": None if not neg.any() else round(float(np.nanmean(dd[neg])), 4),
            # 灰区救援：树漏掉的 FN（tree<0.75）里 DL ≥0.75 的比例
            "rescue_rate": None if not (pos & (tt < 0.75)).any()
            else round(float(np.nanmean(dd[pos & (tt < 0.75)] >= 0.75)), 4),
            # 灰区误报增量：树判安全的 TN 里 DL ≥0.75 的比例
            "fp_delta": None if not (neg & (tt < 0.75)).any()
            else round(float(np.nanmean(dd[neg & (tt < 0.75)] >= 0.75)), 4),
        })
    # 高置信黑一致性
    black = tree >= 0.75
    rep["overall"] = {
        "n": int(len(y)),
        "dl_auc": None if auc(y, dl) is None else round(auc(y, dl), 4),
        "black_consistent": round(float(np.nanmean(dl[y == 1]>=0.75)), 4) if (y == 1).any() else None,
        "rescue_rate_at_fpr25": None,
    }
    return rep


def gate_eval(y: np.ndarray, tree: np.ndarray, dl: np.ndarray, thr: float = 0.75) -> dict:
    """tree + w(tree)·dl 的区间门控，w 两端为 0、灰区最大 0.3。"""
    t = np.clip(tree, 0, 1)
    w = np.where(t < 0.05, 0.0,
                 np.where(t < 0.35, 0.3 * (t - 0.05) / 0.30,
                          np.where(t <= 0.75, 0.3,
                                   np.where(t < 0.95, 0.3 * (0.95 - t) / 0.20, 0.0))))
    fused = np.clip(t + w * dl, 0, 1)
    det = fused >= thr
    pos, neg = y == 1, y == 0
    return {
        "w_peak": 0.3,
        "detected": int(det[pos].sum()), "n_pos": int(pos.sum()),
        "recall": round(float(det[pos].mean()), 4) if pos.any() else None,
        "fp": int(det[neg].sum()), "n_neg": int(neg.sum()),
        "fpr": round(float(det[neg].mean()), 4) if neg.any() else None,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-seq", action="store_true")
    ap.add_argument("--seq-ckpt", default="")
    ap.add_argument("--out", default=str(REPORTS / "fusion_bucket.json"))
    args = ap.parse_args()
    REPORTS.mkdir(parents=True, exist_ok=True)
    FIGS.mkdir(parents=True, exist_ok=True)

    # ---- 评估集：1,015 fresh 恶意 + 6,775 纯净白 ----
    idx = sha_index()
    zpos = np.load(EVAL / "live_heldout" / "features.npz", allow_pickle=True)
    pos_sha = [str(s).lower() for s in zpos["sha"]]
    Xpos = zpos["X"].astype(np.float32)
    hn = {r["sha256"].lower() for r in csv.DictReader(
        (CORPUS / "manifest_benign_hn_eval.csv").open(encoding="utf-8", errors="replace"))}
    zneg = np.load(EVAL / "benign_13397" / "features.npz", allow_pickle=True)
    neg_mask = np.array([str(s).lower() in hn for s in zneg["sha"]])
    neg_sha = [str(s).lower() for s in zneg["sha"][neg_mask]]
    Xneg = zneg["X"].astype(np.float32)[neg_mask]
    print(f"[数据] 恶意 {len(pos_sha)}  纯净白 {len(neg_sha)}", flush=True)

    y = np.concatenate([np.ones(len(pos_sha), np.int8), np.zeros(len(neg_sha), np.int8)])
    X = np.vstack([Xpos, Xneg])
    shas = pos_sha + neg_sha

    # ---- 树分（主树 + 生产辅助树 max 规则）----
    main_s, aux_s, tree_s = tree_scores(X)
    print(f"[树] 主树 AUC={auc(y, main_s):.4f}  生效分 AUC={auc(y, tree_s):.4f}", flush=True)

    # ---- 文件路径（同一样本顺序）----
    files: list[Path] = []
    order_ok = 0
    for sha in shas:
        s = idx.get(sha)
        try:
            files.append(to_path(s) if s is not None else None)  # type: ignore[arg-type]
            order_ok += 1 if s is not None else 0
        except Exception:  # noqa: BLE001
            files.append(None)  # type: ignore[arg-type]
    print(f"[文件] 可定位 {order_ok}/{len(shas)}", flush=True)

    result: dict = {"n_pos": len(pos_sha), "n_neg": len(neg_sha),
                    "tree": {"auc_main": round(auc(y, main_s), 4), "auc_eff": round(auc(y, tree_s), 4)},
                    "models": []}

    # ---- vision v17 / v21 ----
    vis_files = [f for f in files if f is not None]
    for model_dir in ("vision", "vision_v21"):
        if not (MODELS / model_dir / "bitremal.pt").exists():
            print(f"[跳过] {model_dir} 权重不存在")
            continue
        print(f"[vision] {model_dir} ...", flush=True)
        sc = vision_scores(model_dir, vis_files)
        dl = np.array([sc.get(str(f), np.nan) if f is not None else np.nan for f in files])
        rep = bucket_report(model_dir, y, tree_s, dl)
        rep["gate"] = gate_eval(y, tree_s, dl)
        rep["fixed_w015"] = {
            "recall": round(float(((tree_s + 0.15 * dl) >= 0.75)[y == 1].mean()), 4),
            "fp": int(((tree_s + 0.15 * dl) >= 0.75)[y == 0].sum()),
        }
        result["models"].append(rep)

    # ---- seq_attn（干净权重存在时）----
    if not args.skip_seq:
        ckpt = Path(args.seq_ckpt) if args.seq_ckpt else None
        if ckpt is None:
            cands = sorted((ROOT / "data/models/seq_attn_clean").glob("**/model*.pt")) if \
                (ROOT / "data/models/seq_attn_clean").exists() else []
            ckpt = cands[0] if cands else None
        if ckpt and ckpt.exists():
            try:
                dl = seq_scores(shas, ckpt)
                rep = bucket_report(f"seq_attn:{ckpt.parent.name}", y, tree_s, dl)
                rep["gate"] = gate_eval(y, tree_s, dl)
                result["models"].append(rep)
            except Exception as exc:  # noqa: BLE001
                print(f"[seq] 跳过: {type(exc).__name__}: {exc}")
        else:
            print("[seq] 没有 clean seq_attn 权重，跳过（--skip-seq 可显式跳过）")

    # ---- 文本报告 ----
    lines = ["# 融合分桶实验（tree 分数 × 异构 DL）", "",
             f"- 恶意 {len(pos_sha)}（live_heldout） / 纯净白 {len(neg_sha)}（hn_eval）",
             f"- 树生效分 AUC：{result['tree']['auc_eff']}（主树 {result['tree']['auc_main']}）", ""]
    for rep in result["models"]:
        lines += [f"## {rep['model']}", "",
                  "| 桶 | N | 恶/良 | DL AUC | 恶意均值 | 良性均值 | 灰区救援率 | 灰区误报增量 |",
                  "|---|---|---|---|---|---|---|---|"]
        for b in rep["buckets"]:
            lines.append(f"| {b['range']} | {b['n']} | {b['n_pos']}/{b['n_neg']} | "
                         f"{b['dl_auc']} | {b['pos_mean']} | {b['neg_mean']} | "
                         f"{b['rescue_rate']} | {b['fp_delta']} |")
        g = rep.get("gate") or {}
        fw = rep.get("fixed_w015") or {}
        lines += ["", f"- 门控 w(tree) 峰值0.3：recall {g.get('recall')} / FP {g.get('fp')}",
                  f"- 固定 w=0.15：recall {fw.get('recall')} / FP {fw.get('fp')}", ""]
    (REPORTS / "fusion_bucket.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # ---- 图 ----
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        for rep in result["models"]:
            xs = [b["range"] for b in rep["buckets"]]
            pm = [b["pos_mean"] or 0 for b in rep["buckets"]]
            nm = [b["neg_mean"] or 0 for b in rep["buckets"]]
            fig, ax = plt.subplots(figsize=(8, 4))
            idx_ = np.arange(len(xs))
            ax.bar(idx_ - 0.2, pm, width=0.4, label="malicious mean DL", color="#d62728")
            ax.bar(idx_ + 0.2, nm, width=0.4, label="benign mean DL", color="#1f77b4")
            ax.set_xticks(idx_)
            ax.set_xticklabels(xs)
            ax.set_ylabel("DL score mean")
            ax.set_title(f"DL score by tree bucket — {rep['model']}")
            ax.legend(frameon=False)
            ax.grid(axis="y", alpha=0.3)
            safe = rep["model"].replace(":", "_")
            fig.tight_layout()
            fig.savefig(FIGS / f"fusion_bucket_{safe}.png", dpi=150)
            plt.close(fig)
    except Exception as exc:  # noqa: BLE001
        print(f"[图] 跳过: {exc}")

    Path(args.out).write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[输出] {args.out} / {REPORTS / 'fusion_bucket.md'}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

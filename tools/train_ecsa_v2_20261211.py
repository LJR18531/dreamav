"""ECSA v2：在完整 train/val mnemonic 序列上重训 + 外部评测 + faithfulness。

数据：
* 训练：dataset_split.train 的严格 1:1（89,917 黑 + 89,917 白）
* 校准：val 全部白（17,032）+ val 黑（11,352）报告 recall
* 外部：fixed/live/wave/benign 只评测，不参与训练或阈值选择

训练侧：
* 随机 token dropout + 连续 span 遮挡增广
* 每 4 个 batch 做一次 clean/occluded 一致性损失（不把 attention 当解释）
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F
from sklearn.metrics import roc_auc_score
from torch.utils.data import DataLoader, Dataset

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.features.mnemonic_vocab import (CATEGORY_NAMES, MASK_ID, load_vocab,
                                            normalize_tokens)
from dreamav.models.ecsa_v2 import ECSAv2, ECSAv2Config, save_checkpoint
from dreamav.models.ecsa_v3 import ECSAv3
from retrain_20261211_common import banned_hashes

CACHE = ROOT / "data/cache/v10"
OUT = ROOT / "data/reports/ecsa_v2_20261211.json"
SCORES = ROOT / "data/reports/ecsa_v2_20261211_scores.npz"
MODEL = ROOT / "data/models/ecsa_v2_20261211.pt"
LOG = ROOT / "data/reports/ecsa_v2_20261211_train.log"
SEED = 20261211
TARGET_FPRS = (0.001, 0.004, 0.01)


def log(msg: str) -> None:
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def set_seed(seed: int) -> None:
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.set_num_threads(int(max(1, min(14, torch.get_num_threads()))))


class SeqDS(Dataset):
    def __init__(self, T: np.ndarray, y: np.ndarray) -> None:
        self.T = T
        self.y = y

    def __len__(self) -> int:
        return len(self.y)

    def __getitem__(self, i: int):
        return torch.from_numpy(self.T[i].astype(np.int64)), float(self.y[i])


def balanced_indices(y: np.ndarray, split: np.ndarray, name: str,
                     seed: int) -> dict:
    m = split == name
    ib = np.where(m & (y == 1))[0]
    iw = np.where(m & (y == 0))[0]
    rng = np.random.default_rng(seed)
    n = min(len(ib), len(iw))
    if len(ib) > n:
        ib = rng.choice(ib, n, replace=False)
    if len(iw) > n:
        iw = rng.choice(iw, n, replace=False)
    idx = np.r_[ib, iw]
    rng.shuffle(idx)
    return {"idx": idx, "n": int(n), "black": int(len(ib)), "white": int(len(iw)),
            "available_black": int((m & (y == 1)).sum()),
            "available_white": int((m & (y == 0)).sum())}


def span_mask(ids: torch.Tensor, generator: torch.Generator) -> torch.Tensor:
    """每个样本把 8~24 个连续有效 token 换成 MASK_ID。"""
    b, n = ids.shape
    out = ids.clone()
    lengths = ids.ne(0).sum(dim=1)
    spans = torch.randint(8, 25, (b,), generator=generator)
    spans = torch.minimum(spans, lengths.clamp(min=1))
    starts = (torch.rand(b, generator=generator) * (lengths - spans + 1).clamp(min=1)).long()
    pos = torch.arange(n).unsqueeze(0)
    m = (pos >= starts.unsqueeze(1)) & (pos < (starts + spans).unsqueeze(1))
    m &= pos < lengths.unsqueeze(1)
    out[m] = MASK_ID
    return out


def token_dropout(ids: torch.Tensor, generator: torch.Generator, p: float = 0.03) -> torch.Tensor:
    out = ids.clone()
    drop = (torch.rand(ids.shape, generator=generator) < p) & ids.ne(0)
    out[drop] = MASK_ID
    return out


def predict_logits(model: ECSAv2, T: np.ndarray, batch: int = 512) -> np.ndarray:
    model.eval()
    out = np.empty(len(T), dtype=np.float32)
    with torch.no_grad():
        for i in range(0, len(T), batch):
            x = torch.from_numpy(T[i:i + batch].astype(np.int64))
            out[i:i + batch] = model(x).detach().cpu().numpy()
    return out


def _sigmoid(z: np.ndarray) -> np.ndarray:
    z = np.asarray(z, dtype=np.float64)
    out = np.empty_like(z)
    pos = z >= 0
    out[pos] = 1.0 / (1.0 + np.exp(-z[pos]))
    ez = np.exp(z[~pos])
    out[~pos] = ez / (1.0 + ez)
    return out


def predict_probs(model: ECSAv2, T: np.ndarray, temperature: float = 1.0,
                  batch: int = 512) -> np.ndarray:
    z = predict_logits(model, T, batch=batch) / float(temperature)
    return _sigmoid(z)


def metrics(y: np.ndarray, p: np.ndarray, th: float) -> dict:
    y = np.asarray(y, dtype=np.int8)
    d = {"n": int(len(y)), "positives": int((y == 1).sum()),
         "negatives": int((y == 0).sum()), "threshold": round(float(th), 8)}
    if len(set(y.tolist())) > 1:
        d["auc"] = round(float(roc_auc_score(y, p)), 6)
    if (y == 1).any():
        d["recall"] = round(float((p[y == 1] >= th).mean()), 5)
    if (y == 0).any():
        d["fpr"] = round(float((p[y == 0] >= th).mean()), 6)
    return d


def th_at_fpr(neg: np.ndarray, fpr: float) -> tuple[float, int]:
    b = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    allowed = int(math.floor(float(fpr) * len(b)))
    if allowed <= 0:
        return (float(np.nextafter(b[0], np.inf)) if len(b) else 0.5), 0
    return float(np.nextafter(b[allowed - 1], np.inf)), allowed


def fit_temperature(logits: np.ndarray, y: np.ndarray) -> float:
    from scipy.optimize import minimize_scalar

    z = torch.as_tensor(logits, dtype=torch.float64)
    yy = torch.as_tensor(y, dtype=torch.float64)

    def nll(t: float) -> float:
        return float(F.binary_cross_entropy_with_logits(z / t, yy).item())

    res = minimize_scalar(nll, bounds=(0.3, 8.0), method="bounded")
    return float(res.x) if res.success else 1.0


def external_arrays() -> tuple[dict[str, tuple[np.ndarray, np.ndarray, np.ndarray]], dict]:
    z = np.load(CACHE / "ecsa_tokens_eval.npz", allow_pickle=True)
    T = normalize_tokens(z["T"])
    y = z["y"].astype(np.int8)
    sha = np.asarray([str(s) for s in z["sha"]])
    fam = np.asarray([str(s) for s in z["families"]])
    nonempty = (T != 0).any(axis=1)
    out = {}
    coverage = {}
    for name in sorted(set(fam.tolist())):
        m = fam == name
        out[name] = (T[m & nonempty], y[m & nonempty], sha[m & nonempty])
        coverage[name] = {"total": int(m.sum()), "covered": int((m & nonempty).sum()),
                          "empty_excluded": int((m & ~nonempty).sum())}
    return out, coverage


def faithfulness(model: ECSAv2, T: np.ndarray, y: np.ndarray,
                 n_pos: int = 128, seed: int = SEED) -> dict:
    """删除曲线 / 窗口遮挡 / 注意力集中度；只看正样本。"""
    rng = np.random.default_rng(seed)
    pos = np.where(y == 1)[0]
    if len(pos) > n_pos:
        pos = rng.choice(pos, n_pos, replace=False)
    Tp = T[pos].astype(np.int64)
    model.eval()
    with torch.no_grad():
        base_logits, aux = model(torch.from_numpy(Tp), return_attention=True)
        base = torch.sigmoid(base_logits).cpu().numpy()
        imp = aux["token_importance"].cpu().numpy()
    lengths = (Tp != 0).sum(axis=1)
    fractions = np.linspace(0.0, 1.0, 11)
    # 构造 top-k 与随机 k 的删除变体
    variants = []
    meta = []
    for i in range(len(Tp)):
        L = int(lengths[i])
        order = np.argsort(-imp[i, :L])
        rand_orders = [rng.permutation(L) for _ in range(3)]
        for frac in fractions:
            k = int(round(frac * L))
            if frac == 0:
                k = 0
            v = Tp[i].copy()
            if k:
                v[order[:k]] = MASK_ID
            variants.append(v)
            meta.append(("top", i, frac))
            for ro in rand_orders:
                vr = Tp[i].copy()
                if k:
                    vr[ro[:k]] = MASK_ID
                variants.append(vr)
                meta.append(("rand", i, frac))
    V = torch.from_numpy(np.stack(variants))
    probs = []
    with torch.no_grad():
        for j in range(0, len(V), 256):
            probs.append(torch.sigmoid(model(V[j:j + 256])).cpu().numpy())
    probs = np.concatenate(probs)
    # 聚合
    top_drop = {float(f): [] for f in fractions}
    rand_drop = {float(f): [] for f in fractions}
    ptr = 0
    for i in range(len(Tp)):
        b = float(base[i])
        for frac in fractions:
            top_p = float(probs[ptr]); ptr += 1
            top_drop[float(frac)].append((b - top_p) / max(b, 1e-6))
            rs = []
            for _ in range(3):
                rs.append((b - float(probs[ptr])) / max(b, 1e-6)); ptr += 1
            rand_drop[float(frac)].append(float(np.mean(rs)))
    top_curve = np.asarray([np.mean(top_drop[float(f)]) for f in fractions])
    rand_curve = np.asarray([np.mean(rand_drop[float(f)]) for f in fractions])
    # 窗口遮挡：8 个不重叠/移动窗口，窗口 16 token
    occ_variants = []
    occ_meta = []
    win = 16
    for i in range(len(Tp)):
        L = int(lengths[i])
        starts = np.linspace(0, max(0, L - win), 8).astype(int) if L > win else [0]
        for s in starts:
            v = Tp[i].copy()
            v[s:s + win] = MASK_ID
            occ_variants.append(v)
            occ_meta.append(i)
    if occ_variants:
        V2 = torch.from_numpy(np.stack(occ_variants))
        probs2 = []
        with torch.no_grad():
            for j in range(0, len(V2), 256):
                probs2.append(torch.sigmoid(model(V2[j:j + 256])).cpu().numpy())
        probs2 = np.concatenate(probs2)
        drops = np.asarray([float(base[i]) - float(probs2[j])
                            for j, i in enumerate(occ_meta)])
    else:
        drops = np.asarray([])
    # 注意力集中度
    entropy = []
    top_mass = []
    for i in range(len(Tp)):
        L = int(lengths[i])
        if L <= 1:
            entropy.append(0.0)
            top_mass.append(0.0 if L <= 0 else 1.0)
            continue
        p = np.clip(imp[i, :L], 1e-12, 1.0)
        p = p / max(p.sum(), 1e-12)
        entropy.append(float(-(p * np.log(p)).sum() / max(1e-9, math.log(L))))
        k = min(16, L)
        top_mass.append(float(np.sort(p)[-k:].sum()))
    # 类别注意力（描述性）
    vocab = load_vocab()
    names = vocab["names"] + ["MASK"]
    cats = np.asarray(vocab["categories"], dtype=np.int64)
    cat_mass = np.zeros(len(CATEGORY_NAMES), dtype=np.float64)
    cat_n = np.zeros(len(CATEGORY_NAMES), dtype=np.float64)
    for i in range(len(Tp)):
        L = int(lengths[i])
        if L <= 0:
            continue
        ids = Tp[i, :L]
        c = cats[np.clip(ids, 0, len(cats) - 1)]
        for cc in range(len(CATEGORY_NAMES)):
            m = c == cc
            if m.any():
                cat_mass[cc] += float(imp[i, :L][m].sum())
                cat_n[cc] += int(m.sum())
    cat_mean = (cat_mass / np.maximum(cat_n, 1)).tolist()
    return {
        "n_positive": int(len(Tp)),
        "fractions": [round(float(f), 3) for f in fractions],
        "top_deletion_curve": [round(float(x), 5) for x in top_curve],
        "random_deletion_curve": [round(float(x), 5) for x in rand_curve],
        "top_deletion_auc": round(float(np.trapezoid(top_curve, fractions)), 5),
        "random_deletion_auc": round(float(np.trapezoid(rand_curve, fractions)), 5),
        "deletion_gain": round(float(np.trapezoid(rand_curve - top_curve, fractions)), 5),
        "window_occlusion": {
            "n": int(len(drops)),
            "mean_drop": round(float(drops.mean()), 5) if len(drops) else None,
            "frac_drop_positive": round(float((drops > 0).mean()), 4) if len(drops) else None,
        },
        "attention_entropy_norm": round(float(np.mean(entropy)), 5),
        "top16_mass": round(float(np.mean(top_mass)), 5),
        "category_mean_importance": {
            CATEGORY_NAMES[i]: round(float(cat_mean[i]), 6)
            for i in range(len(CATEGORY_NAMES))
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--batch", type=int, default=256)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--threads", type=int, default=14)
    ap.add_argument("--max-train-samples", type=int, default=0)
    ap.add_argument("--max-seconds", type=float, default=0.0)
    ap.add_argument("--d-model", type=int, default=48)
    ap.add_argument("--layers", type=int, default=2)
    ap.add_argument("--dropout", type=float, default=0.1)
    ap.add_argument("--tag", default="ecsa_v2_20261211",
                    help="输出前缀，用于独立保存更大容量实验")
    ap.add_argument("--arch", choices=("v2", "v3"), default="v2")
    args = ap.parse_args()
    if args.d_model % 4 != 0:
        raise SystemExit("--d-model 必须能被 4 整除")
    global OUT, SCORES, MODEL, LOG
    OUT = ROOT / f"data/reports/{args.tag}.json"
    SCORES = ROOT / f"data/reports/{args.tag}_scores.npz"
    MODEL = ROOT / f"data/models/{args.tag}.pt"
    LOG = ROOT / f"data/reports/{args.tag}_train.log"
    torch.set_num_threads(args.threads)
    set_seed(SEED)
    LOG.write_text("", encoding="utf-8")

    z = np.load(CACHE / "ecsa_tokens_trainval.npz", allow_pickle=True)
    T = normalize_tokens(z["T"])
    y = z["y"].astype(np.int8)
    sha = np.asarray([str(s).lower() for s in z["sha"]])
    sp = np.asarray([str(s) for s in z["split"]])
    fam = np.asarray([str(s) for s in z["families"]])
    # 外部评测集（fixed/live/wave/benign）即使出现在 canonical train/val，
    # 也必须从训练/校准中剔除；否则 ECSA 会直接见过测试样本。
    bad = banned_hashes()
    keep = ~np.isin(sha, np.asarray(sorted(bad), dtype="U64"))
    banned_n = int((~keep).sum())
    nonempty = (T != 0).any(axis=1)
    empty = int((~nonempty).sum())
    keep &= nonempty
    log(f"banned external sha in ecsa cache: {banned_n} / {len(sha)}; "
        f"empty token sequences excluded={empty}; kept train={int((keep & (sp == 'train')).sum())} "
        f"val={int((keep & (sp == 'val')).sum())}")
    T, y, sha, sp, fam = T[keep], y[keep], sha[keep], sp[keep], fam[keep]
    tr = balanced_indices(y, sp, "train", SEED)
    va = balanced_indices(y, sp, "val", SEED + 1)
    fit_idx = tr["idx"]
    if args.max_train_samples and len(fit_idx) > args.max_train_samples:
        rng = np.random.default_rng(SEED + 2)
        fit_idx = rng.choice(fit_idx, args.max_train_samples, replace=False)
    val_idx = va["idx"]
    val_white_idx = np.where((sp == "val") & (y == 0))[0]
    Xt, yt = T[fit_idx], y[fit_idx]
    Xv, yv = T[val_idx], y[val_idx]
    Xvw = T[val_white_idx]
    log(f"data fit={len(yt)} black={(yt == 1).sum()} white={(yt == 0).sum()} "
        f"val={len(yv)} val_white={len(Xvw)}")

    cfg = ECSAv2Config(d_model=args.d_model, layers=args.layers,
                       dropout=args.dropout)
    model = ECSAv3(cfg) if args.arch == "v3" else ECSAv2(cfg)
    log(f"model params={sum(p.numel() for p in model.parameters())} cfg={cfg.to_dict()}")
    ds = SeqDS(Xt, yt)
    dl = DataLoader(ds, batch_size=args.batch, shuffle=True, num_workers=0, drop_last=True)
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    steps = max(1, len(dl)) * args.epochs
    warm = max(1, int(steps * 0.05))

    def lr_lambda(step: int) -> float:
        if step < warm:
            return float(step + 1) / warm
        p = (step - warm) / max(1, steps - warm)
        return 0.1 + 0.9 * 0.5 * (1.0 + math.cos(math.pi * p))

    sched = torch.optim.lr_scheduler.LambdaLR(opt, lr_lambda)
    lossf = torch.nn.BCEWithLogitsLoss()
    g = torch.Generator().manual_seed(SEED)
    best = {"score": -1e9, "epoch": 0, "state": None, "val": {}}
    hist = []
    t0 = time.time()
    for ep in range(1, args.epochs + 1):
        model.train()
        total = 0.0
        nb = 0
        for step, (ids, yb) in enumerate(dl, start=1):
            if args.max_seconds and time.time() - t0 > args.max_seconds:
                log("max_seconds reached; stop training")
                break
            ids = ids.long()
            yb = yb.float()
            # 大多数 batch：单次前向 + token dropout；每 4 个 batch 做遮挡一致性。
            if step % 4 == 0:
                logits = model(ids)
                h = max(1, len(ids) // 2)
                ids_m = span_mask(ids[:h], g)
                logits_m = model(ids_m)
                loss = lossf(logits, yb) + 0.5 * lossf(logits_m, yb[:h])
                loss = loss + 0.2 * F.mse_loss(torch.sigmoid(logits[:h]),
                                               torch.sigmoid(logits_m))
            else:
                ids_aug = token_dropout(ids, g, p=0.03)
                logits = model(ids_aug)
                loss = lossf(logits, yb)
            opt.zero_grad(set_to_none=True)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            sched.step()
            total += float(loss.detach())
            nb += 1
            if step % 50 == 0:
                log(f"epoch {ep} step {step}/{len(dl)} loss={total/nb:.5f} "
                    f"lr={sched.get_last_lr()[0]:.2e} sec={time.time()-t0:.0f}")
        # val
        pv = predict_probs(model, Xv)
        yv_arr = yv.astype(np.int8)
        auc = float(roc_auc_score(yv_arr, pv))
        pauc = float(roc_auc_score(yv_arr, pv, max_fpr=0.01))
        ths = {}
        for target in TARGET_FPRS:
            th, _ = th_at_fpr(pv[yv_arr == 0], target)
            ths[f"{target:.4g}"] = {
                "threshold": round(th, 8),
                "val_white_fpr": round(float((pv[yv_arr == 0] >= th).mean()), 6),
                "val_black_recall": round(float((pv[yv_arr == 1] >= th).mean()), 5),
            }
        score = pauc + 0.1 * auc
        hist.append({"epoch": ep, "loss": round(total / max(1, nb), 5),
                     "val_auc": round(auc, 6), "val_pauc_fpr1": round(pauc, 6),
                     "val_thresholds": ths, "seconds": round(time.time() - t0, 1)})
        log(f"epoch {ep} val_auc={auc:.5f} pauc1={pauc:.5f} score={score:.5f} "
            f"ths={json.dumps(ths, ensure_ascii=False)}")
        if score > best["score"]:
            best = {"score": score, "epoch": ep, "state": {
                k: v.detach().cpu().clone() for k, v in model.state_dict().items()
            }, "val": hist[-1]}
            save_checkpoint(MODEL, model, {"epoch": ep, "score": score,
                                           "val": hist[-1], "seed": SEED,
                                           "arch": args.arch})
            log(f"saved best epoch {ep}")
        if args.max_seconds and time.time() - t0 > args.max_seconds:
            break
    if best["state"] is None:
        raise RuntimeError("没有保存任何 checkpoint")
    model.load_state_dict(best["state"])
    model.eval()
    log(f"best epoch={best['epoch']} score={best['score']}")

    # 温度校准
    val_logits = predict_logits(model, Xv)
    temp = fit_temperature(val_logits, yv.astype(np.float64))
    pv = _sigmoid(val_logits / temp)
    yv_arr = yv.astype(np.int8)
    # 阈值用全部 val 白（包括未进入平衡 val 的 5,680 条），而不是 11,352 子集。
    val_white_logits = predict_logits(model, Xvw)
    val_white_p = _sigmoid(val_white_logits / temp)
    thresholds = {}
    for target in TARGET_FPRS:
        th, allowed = th_at_fpr(val_white_p, target)
        thresholds[f"{target:.4g}"] = {
            "threshold": round(th, 8), "allowed_fp": allowed,
            "val_white_fpr": round(float((val_white_p >= th).mean()), 6),
            "val_black_recall": round(float((pv[yv_arr == 1] >= th).mean()), 5),
        }
    # 外部
    ext, ext_coverage = external_arrays()
    ext_probs = {}
    for name, (Xe, ye, se) in ext.items():
        ext_probs[name] = predict_probs(model, Xe, temperature=temp)
    ext_metrics = {}
    for target in TARGET_FPRS:
        th = thresholds[f"{target:.4g}"]["threshold"]
        ext_metrics[f"fpr{target:.4g}"] = {
            name: metrics(ye, ext_probs[name], th) for name, (_, ye, _) in ext.items()
        }
    # 固定 0.5 也给出，便于看基础判别力
    ext_metrics["threshold_0.5"] = {
        name: metrics(ye, ext_probs[name], 0.5) for name, (_, ye, _) in ext.items()
    }
    # 保存分数
    np.savez_compressed(
        SCORES,
        **{f"prob__{name}": p for name, p in ext_probs.items()},
        **{f"y__{name}": ye for name, (_, ye, _) in ext.items()},
        **{f"sha__{name}": se for name, (_, _, se) in ext.items()},
        val_prob=pv, val_y=yv_arr, val_sha=sha[val_idx],
        val_white_prob=val_white_p, val_white_sha=sha[val_white_idx],
    )
    # faithfulness：val 正样本
    faith = faithfulness(model, Xv, yv_arr, n_pos=128, seed=SEED)
    # 推理延迟
    one = torch.from_numpy(Xv[:1].astype(np.int64))
    with torch.no_grad():
        for _ in range(5):
            model(one)
        t = time.perf_counter()
        for _ in range(50):
            model(one)
        lat = (time.perf_counter() - t) / 50 * 1000
    with torch.no_grad():
        xb = torch.from_numpy(Xv[:256].astype(np.int64))
        t = time.perf_counter()
        for _ in range(5):
            model(xb)
        thr = 256 * 5 / (time.perf_counter() - t)
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "seed": SEED,
        "args": vars(args),
        "data": {
            "fit": {"n": int(len(yt)), "black": int((yt == 1).sum()),
                    "white": int((yt == 0).sum())},
            "val_balanced": {"n": int(len(yv)), "black": int((yv == 1).sum()),
                             "white": int((yv == 0).sum())},
            "val_white": int(len(val_white_p)),
            "train_available": {"black": tr["black"], "white": tr["white"]},
            "val_available": {"black": int(((sp == "val") & (y == 1)).sum()),
                              "white": int(((sp == "val") & (y == 0)).sum())},
        },
        "model": {"config": cfg.to_dict(),
                  "params": int(sum(p.numel() for p in model.parameters())),
                  "best_epoch": best["epoch"], "best_score": best["score"]},
        "history": hist,
        "temperature": round(temp, 6),
        "thresholds": thresholds,
        "external": ext_metrics,
        "external_coverage": ext_coverage,
        "faithfulness": faith,
        "latency_ms_batch1": round(lat, 3),
        "throughput_samples_s_batch256": round(thr, 1),
        "seconds": round(time.time() - t0, 1),
    }
    OUT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    log(json.dumps({k: report[k] for k in ("data", "temperature", "thresholds",
                                           "external", "faithfulness")},
                   indent=2, ensure_ascii=False)[:16000])
    log(f"done {OUT} {report['seconds']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

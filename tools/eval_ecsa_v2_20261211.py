"""从 ECSA v2 checkpoint 重新评测（用于中途停止训练后收尾）。"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from dreamav.features.mnemonic_vocab import normalize_tokens  # noqa: E402
from dreamav.models.ecsa_v2 import ECSAv2, ECSAv2Config  # noqa: E402
from dreamav.models.ecsa_v3 import ECSAv3  # noqa: E402
from train_ecsa_v2_20261211 import (  # noqa: E402
    SEED, TARGET_FPRS, _sigmoid, external_arrays, faithfulness,
    fit_temperature, metrics, predict_logits, predict_probs, th_at_fpr,
)
from retrain_20261211_common import banned_hashes  # noqa: E402

CACHE = ROOT / "data/cache/v10"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="ecsa_v2_20261211")
    args = ap.parse_args()
    model_path = ROOT / f"data/models/{args.tag}.pt"
    out_path = ROOT / f"data/reports/{args.tag}.json"
    scores_path = ROOT / f"data/reports/{args.tag}_scores.npz"
    t0 = time.time()
    ck = torch.load(model_path, map_location="cpu", weights_only=False)
    cfg = ECSAv2Config.from_dict(ck["config"])
    extra = ck.get("extra", {})
    model = ECSAv3(cfg) if extra.get("arch") == "v3" else ECSAv2(cfg)
    model.load_state_dict(ck["state"])
    model.eval()
    z = np.load(CACHE / "ecsa_tokens_trainval.npz", allow_pickle=True)
    T = normalize_tokens(z["T"])
    y = z["y"].astype(np.int8)
    sha = np.asarray([str(s).lower() for s in z["sha"]])
    sp = np.asarray([str(s) for s in z["split"]])
    bad = banned_hashes()
    keep = ~np.isin(sha, np.asarray(sorted(bad), dtype="U64"))
    keep &= (T != 0).any(1)
    T, y, sha, sp = T[keep], y[keep], sha[keep], sp[keep]
    vw = (sp == "val") & (y == 0)
    vb = (sp == "val") & (y == 1)
    Xvw, Xvb = T[vw], T[vb]
    yvw, yvb = y[vw], y[vb]
    # 温度：全 val（黑+白）NLL
    Xv = np.concatenate([Xvw, Xvb], axis=0)
    yv = np.concatenate([yvw, yvb], axis=0).astype(np.float64)
    vlog = predict_logits(model, Xv)
    temp = fit_temperature(vlog, yv)
    p_vw = _sigmoid(predict_logits(model, Xvw) / temp)
    p_vb = _sigmoid(predict_logits(model, Xvb) / temp)
    thresholds = {}
    for target in TARGET_FPRS:
        th, allowed = th_at_fpr(p_vw, target)
        thresholds[f"{target:.4g}"] = {
            "threshold": round(th, 8), "allowed_fp": allowed,
            "val_white_fpr": round(float((p_vw >= th).mean()), 6),
            "val_black_recall": round(float((p_vb >= th).mean()), 5),
        }
    ext, coverage = external_arrays()
    probs = {name: predict_probs(model, Xe, temperature=temp)
             for name, (Xe, ye, se) in ext.items()}
    ext_metrics = {}
    for target in TARGET_FPRS:
        th = thresholds[f"{target:.4g}"]["threshold"]
        ext_metrics[f"fpr{target:.4g}"] = {
            name: metrics(ye, probs[name], th) for name, (_, ye, _) in ext.items()
        }
    ext_metrics["threshold_0.5"] = {
        name: metrics(ye, probs[name], 0.5) for name, (_, ye, _) in ext.items()
    }
    np.savez_compressed(
        scores_path,
        **{f"prob__{name}": p for name, p in probs.items()},
        **{f"y__{name}": ye for name, (_, ye, _) in ext.items()},
        **{f"sha__{name}": se for name, (_, _, se) in ext.items()},
        val_prob=_sigmoid(predict_logits(model, Xv) / temp), val_y=yv.astype(np.int8),
        val_sha=sha[np.r_[np.where(vw)[0], np.where(vb)[0]]],
        val_white_prob=p_vw, val_white_sha=sha[vw],
    )
    faith = faithfulness(model, T[sp == "val"], y[sp == "val"], n_pos=128, seed=SEED)
    one = torch.from_numpy(Xvw[:1].astype(np.int64))
    with torch.no_grad():
        for _ in range(5):
            model(one)
        t = time.perf_counter()
        for _ in range(50):
            model(one)
        lat = (time.perf_counter() - t) / 50 * 1000
    with torch.no_grad():
        xb = torch.from_numpy(Xvw[:256].astype(np.int64))
        t = time.perf_counter()
        for _ in range(5):
            model(xb)
        thr = 256 * 5 / (time.perf_counter() - t)
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "seed": SEED,
        "checkpoint_extra": extra,
        "data": {
            "fit": {"n": int((sp == "train").sum()),
                    "black": int(((sp == "train") & (y == 1)).sum()),
                    "white": int(((sp == "train") & (y == 0)).sum())},
            "val_white": int(vw.sum()), "val_black": int(vb.sum()),
            "external_coverage": coverage,
        },
        "model": {"config": model.cfg.to_dict(),
                  "params": int(sum(p.numel() for p in model.parameters())),
                  "checkpoint_epoch": extra.get("epoch"),
                  "checkpoint_score": extra.get("score")},
        "temperature": round(temp, 6),
        "thresholds": thresholds,
        "external": ext_metrics,
        "faithfulness": faith,
        "latency_ms_batch1": round(lat, 3),
        "throughput_samples_s_batch256": round(thr, 1),
        "seconds": round(time.time() - t0, 1),
    }
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("data", "temperature", "thresholds",
                                           "external", "faithfulness")},
                     indent=2, ensure_ascii=False)[:16000])
    print(f"[done] {out_path} {report['seconds']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

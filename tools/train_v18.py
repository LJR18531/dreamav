"""V18 候选：全量数据 + 受控对抗增强（v16 配方变体），比较误报/检出。

v17 的教训：3,000 条 50 预算增强把白样本误报推到 4.3%，不可用。
这里只做小规模增强（1,000~2,000 条、20 预算为主），并对比：
  a) 1,000@20  权重 1.0（v16 原配方，换全量数据）
  b) 1,500@20 + 500@50 权重 0.5（更温和）
  c) 1,000@20 权重 1.0 + 500 轮
训练完在 1,015 新鲜留出 / 141 十月留出 / 6,775+4,000 白样本上统一评测。
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.models.tree import DEFAULT_PARAMS  # noqa: E402

CACHE = ROOT / "data" / "cache" / "v10"
EVAL = ROOT / "data" / "cache" / "v10_eval"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"
THR = 0.75


def load_eval(name: str) -> tuple[np.ndarray, np.ndarray]:
    z = np.load(EVAL / name / "features.npz")
    return z["X"].astype(np.float32), z["y"].astype(np.int8)


def report(booster: lgb.Booster) -> dict:
    out = {}
    for name in ("live_heldout", "live_oct_heldout", "benign_4k", "benign_13397"):
        X, y = load_eval(name)
        s = booster.predict(X)
        if int(y.sum()) > 0:
            out[name] = {"n": int(len(y)), "recall@0.75": float((s >= THR).mean()),
                         "recall@0.85": float((s >= 0.85).mean()),
                         "recall@0.9": float((s >= 0.9).mean())}
        else:
            out[name] = {"n": int(len(y)), "fp@0.75": float((s >= THR).mean()),
                         "fp@0.85": float((s >= 0.85).mean()),
                         "fp@0.9": float((s >= 0.9).mean())}
    return out


def main() -> int:
    z = np.load(CACHE / "v17_all" / "features.npz")
    X = z["X"].astype(np.float32)
    y = z["y"].astype(np.int8)
    # 注意：不能过滤 ok=False（特征全 0）的行。657 条无法解析的良性文件以零向量留在
    # 训练集里，是“零特征→良性”的真实监督；过滤掉会把白样本误报从 0.5% 推到 4.3%。
    print(f"[ok] 全部保留 ok=False 行 {int((~z['ok'].astype(bool)).sum())} 条（零向量）", flush=True)
    za = np.load(CACHE / "v17_adv.npz")
    a20, a50 = za["a20"].astype(np.float32), za["a50"].astype(np.float32)
    print(f"[数据] {len(y)} 条，增强 a20={a20.shape} a50={a50.shape}", flush=True)

    variants = {
        "v18a_1000x20": (np.vstack([X, a20[:1000]]), np.concatenate([y, np.ones(1000, dtype=np.int8)]),
                         np.concatenate([np.ones(len(y), np.float32), np.ones(1000, np.float32)]), 300),
        "v18b_mild": (np.vstack([X, a20[:1500], a50[:500]]),
                      np.concatenate([y, np.ones(2000, dtype=np.int8)]),
                      np.concatenate([np.ones(len(y), np.float32), np.full(2000, 0.5, np.float32)]), 300),
        "v18c_500r": (np.vstack([X, a20[:1000]]), np.concatenate([y, np.ones(1000, dtype=np.int8)]),
                      np.concatenate([np.ones(len(y), np.float32), np.ones(1000, np.float32)]), 500),
    }
    report_all = {}
    for name, (Xb, yb, wb, rounds) in variants.items():
        t0 = time.time()
        params = dict(DEFAULT_PARAMS)
        params.update(num_threads=8, verbose=-1, seed=20261123, metric="auc")
        booster = lgb.train(params, lgb.Dataset(Xb, label=yb, weight=wb, free_raw_data=False),
                            num_boost_round=rounds)
        booster.save_model(str(MODELS / f"tree_{name}.txt"))
        m = report(booster)
        report_all[name] = m
        print(f"\n== {name} == {time.time() - t0:.0f}s")
        for k, v in m.items():
            print(" ", k, {kk: round(vv, 4) for kk, vv in v.items() if kk != "n"})
        del booster
    (REPORTS / "train_v18.json").write_text(json.dumps(report_all, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

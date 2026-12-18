"""Phase 0 基线：树/ONNX 冷启动、热推理、线程与内存。"""
from __future__ import annotations

import json
import statistics
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import onnxruntime as ort
import psutil

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "data/reports/phase0_baseline.json"
TREE = ROOT / "data/models/tree_v20_hdr.txt"
CACHE = ROOT / "data/cache/v10/v5/features.npz"
MODELS = {
    "malconv": ROOT / "data/models/malconv.onnx",
    "vision_v29_clean": ROOT / "data/models/vision_v29_clean/bitremal.onnx",
}


def rss_mb() -> float:
    return psutil.Process().memory_info().rss / 1024 / 1024


def pct(v: list[float], q: float) -> float:
    if not v: return 0.0
    s = sorted(v); k = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return s[k]


def bench_ms(fn, n: int = 200) -> dict:
    for _ in range(5): fn()
    times = []
    for _ in range(n):
        t = time.perf_counter_ns(); fn(); times.append((time.perf_counter_ns() - t) / 1e6)
    return {"p50_ms": round(statistics.median(times), 4), "p95_ms": round(pct(times, .95), 4),
            "p99_ms": round(pct(times, .99), 4), "min_ms": round(min(times), 4)}


def main() -> int:
    out: dict = {"python": __import__("sys").version.split()[0], "rss_start_mb": round(rss_mb(), 1)}
    z = np.load(CACHE, allow_pickle=False)
    X = z["X"].astype(np.float32); y = z["y"].astype(np.int8); split = z["split"]
    test = np.where(split == "fixed_test")[0]
    if len(test) == 0:
        test = np.arange(len(X))
    rng = np.random.default_rng(20261205)
    # 5k 混合：尽量保留标签分布
    pos = test[y[test] == 1]; neg = test[y[test] == 0]
    take = np.concatenate([rng.choice(pos, min(len(pos), 2500), replace=False),
                           rng.choice(neg, min(len(neg), 2500), replace=False)])
    Xs = X[take]
    out["tree"] = {"model_mb": round(TREE.stat().st_size / 1024 / 1024, 3),
                   "rows": int(len(take)), "pos": int(y[take].sum()),
                   "load_rss_mb": round(rss_mb(), 1)}
    t0 = time.perf_counter(); booster = lgb.Booster(model_file=str(TREE)); t1 = time.perf_counter()
    out["tree"]["load_ms"] = round((t1 - t0) * 1000, 3)
    out["tree"]["predict_5k_ms"] = round((lambda t: (booster.predict(Xs[:5000]), time.perf_counter() - t)[1] * 1000)(time.perf_counter()), 3)
    out["tree"]["per_file"] = bench_ms(lambda: booster.predict(Xs[:1]), 100)
    out["tree"]["rss_after_mb"] = round(rss_mb(), 1)

    out["onnx"] = {}
    for name, path in MODELS.items():
        size_mb = path.stat().st_size / 1024 / 1024
        opts = ort.SessionOptions(); opts.intra_op_num_threads = 2; opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        t0 = time.perf_counter(); sess = ort.InferenceSession(str(path), sess_options=opts, providers=["CPUExecutionProvider"])
        create_ms = (time.perf_counter() - t0) * 1000
        inputs = sess.get_inputs()
        feed = {}
        for i in inputs:
            if i.name == "bytes": feed[i.name] = np.zeros((1, 4096), dtype=np.int64)
            elif i.name == "raw": feed[i.name] = np.zeros((1, 16384), dtype=np.int64)
            elif i.name in ("asm",): feed[i.name] = np.zeros((1, 512), dtype=np.int64)
            else: feed[i.name] = np.zeros((1, 512), dtype=np.float32)
        outname = sess.get_outputs()[0].name
        t0 = time.perf_counter(); sess.run([outname], feed); first_ms = (time.perf_counter() - t0) * 1000
        out["onnx"][name] = {"model_mb": round(size_mb, 3), "session_create_ms": round(create_ms, 2),
                             "first_infer_ms": round(first_ms, 2), "rss_after_mb": round(rss_mb(), 1),
                             **bench_ms(lambda: sess.run([outname], feed), 100)}
    out["rss_end_mb"] = round(rss_mb(), 1)
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

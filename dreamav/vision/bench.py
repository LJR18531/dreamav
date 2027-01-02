"""V5 视觉分支基准：固定文件集上的真实端到端延迟（可反复运行，前后可比）。

为什么单独做一个模块：优化前后必须用**同一批真实文件**、同一份测量代码，
否则数字没有可比性。文件集首次运行时冻结到 ``data/cache/vision/bench_files.json``
（sha256 + locator + label + family），后续所有 run 都复用它。

用法（项目根目录）::

    # 1) 冻结文件集（160 良性系统文件 + 80 恶意样本，全部是有效 PE）
    .venv\\Scripts\\python.exe -m dreamav.vision.bench select

    # 2) 单模型基准（模型/ONNX 路径显式给出，tag 决定报告文件名）
    .venv\\Scripts\\python.exe -m dreamav.vision.bench run --tag v5 ^
        --model data/models/vision/bitremal.pt ^
        --meta data/models/vision/bitremal.meta.json ^
        --onnx data/models/vision/bitremal.onnx

    # 3) V4 vs V5 配对基准（同一进程、同一文件逐条交替，消除机器负载漂移）
    .venv\\Scripts\\python.exe -m dreamav.vision.bench compare --tag v4_vs_v5

报告写入 ``data/cache/vision/bench_<tag>.json``；控制台同时打印分位数。

测量口径（与主引擎一致）：
- ``extract``：四路特征提取，输入是已经读进内存的字节；
- ``torch`` / ``onnx``：四路数组 → 恶意概率，单样本 batch=1；
- ``e2e``：字节 → 概率（extract + forward），即主引擎实际多付的延迟；
- 不计文件读取与 SHA256（主引擎在 vision 之前已经做过）。

注意：``torch`` 前向的分位数与主引擎的线程状态强相关（MalConv 会把
全局线程数设成 1），所以这里显式测 1/2/4 线程并分别报告，不做隐含假设。
V4 旧模型会自动走 ``legacy`` 特征（熵图 1024 维/前 1MB），见
``VisionDetector.legacy_features``。
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import numpy as np

from ..data.corpus import Sample, load_manifest, read_sample
from ..features.utils import looks_like_pe

BENCH_FILES = Path("data/cache/vision/bench_files.json")
REPORT_DIR = Path("data/cache/vision")
N_BENIGN = 160
N_MALICIOUS = 80
SEED = 20261114

DEFAULT_V4 = {
    "model": "data/models/vision/bitremal_v4.pt",
    "meta": "data/models/vision/bitremal_v4.meta.json",
    "onnx": "data/models/vision/bitremal_v4.onnx",
}
DEFAULT_V5 = {
    "model": "data/models/vision/bitremal.pt",
    "meta": "data/models/vision/bitremal.meta.json",
    "onnx": "data/models/vision/bitremal.onnx",
}


# ------------------------------------------------------------------ 统计
def _percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(p * (len(ordered) - 1))))]


def summarize_ms(values: list[float]) -> dict[str, float]:
    """秒 → 毫秒统计（mean / p50 / p95 / max / min）。"""
    ms = [v * 1000.0 for v in values]
    return {
        "n": len(ms),
        "mean_ms": round(statistics.fmean(ms), 2),
        "p50_ms": round(_percentile(ms, 0.50), 2),
        "p95_ms": round(_percentile(ms, 0.95), 2),
        "min_ms": round(min(ms), 2),
        "max_ms": round(max(ms), 2),
    }


# ------------------------------------------------------------------ 文件集
def select_files(manifest: Path | str | None = None, n_benign: int = N_BENIGN, n_malicious: int = N_MALICIOUS, seed: int = SEED) -> list[dict[str, Any]]:
    """按 manifest 确定性抽取真实 PE 文件（良性系统文件 + 恶意样本）。"""
    samples = load_manifest(Path(manifest) if manifest else None)
    rng = random.Random(seed)

    def pick(pool: list[Sample], n: int) -> list[dict[str, Any]]:
        rng.shuffle(pool)
        out: list[dict[str, Any]] = []
        for sample in pool:
            if len(out) >= n:
                break
            try:
                data = read_sample(sample)
            except Exception:
                continue
            if not looks_like_pe(data):
                continue
            out.append(
                {
                    "sha256": sample.sha256,
                    "label": int(sample.label),
                    "family": sample.family,
                    "kind": sample.kind,
                    "locator": sample.locator,
                    "size": len(data),
                }
            )
        return out

    benign = pick([s for s in samples if s.label == 0], n_benign)
    malicious = pick([s for s in samples if s.label == 1], n_malicious)
    if len(benign) < n_benign or len(malicious) < n_malicious:
        raise SystemExit(f"有效 PE 样本不足：良性 {len(benign)}/{n_benign}，恶意 {len(malicious)}/{n_malicious}")
    return benign + malicious


def load_bench_files(path: Path | str = BENCH_FILES, manifest: Path | str | None = None, auto_select: bool = True) -> list[dict[str, Any]]:
    path = Path(path)
    if not path.exists():
        if not auto_select:
            raise SystemExit(f"基准文件集不存在: {path}（先运行 select）")
        rows = select_files(manifest)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps({"seed": SEED, "n_benign": N_BENIGN, "n_malicious": N_MALICIOUS, "files": rows}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
    blob = json.loads(path.read_text(encoding="utf-8"))
    return blob["files"] if isinstance(blob, dict) else blob


def read_bench_data(files: list[dict[str, Any]], manifest: Path | str | None = None) -> list[bytes]:
    by_sha = {s.sha256: s for s in load_manifest(Path(manifest) if manifest else None)}
    out: list[bytes] = []
    for row in files:
        sample = by_sha.get(row["sha256"])
        if sample is None:
            raise SystemExit(f"基准文件 {row['sha256']} 不在当前 manifest 中")
        out.append(read_sample(sample))
    return out


def _file_meta(files: list[dict[str, Any]], data: list[bytes]) -> dict[str, Any]:
    return {
        "n_files": len(files),
        "n_benign": sum(1 for f in files if int(f["label"]) == 0),
        "n_malicious": sum(1 for f in files if int(f["label"]) == 1),
        "size_mb": {
            "mean": round(statistics.fmean(len(d) for d in data) / 1e6, 3),
            "p50": round(_percentile([len(d) for d in data], 0.5) / 1e6, 3),
            "p95": round(_percentile([len(d) for d in data], 0.95) / 1e6, 3),
            "max": round(max(len(d) for d in data) / 1e6, 3),
        },
    }


# ------------------------------------------------------------------ 前向后端
class _OrtScorer:
    def __init__(self, path: Path | str, intra_threads: int = 1) -> None:
        import onnxruntime as ort

        so = ort.SessionOptions()
        so.intra_op_num_threads = int(intra_threads)
        so.inter_op_num_threads = 1
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.intra = int(intra_threads)
        self.session = ort.InferenceSession(str(path), sess_options=so, providers=["CPUExecutionProvider"])

    def score(self, feats: Any) -> float:
        out = self.session.run(
            ["score"],
            {
                "raw": np.ascontiguousarray(feats.raw[None, :]).astype(np.int64),
                "asm": np.ascontiguousarray(feats.asm[None, :]).astype(np.int64),
                "entropy": np.ascontiguousarray(feats.entropy[None, :]).astype(np.float32),
                "imports": np.ascontiguousarray(feats.imports[None, :]).astype(np.float32),
            },
        )
        return float(out[0][0])


def _time_each(fn: Callable[[int], Any], n: int) -> list[float]:
    times: list[float] = []
    for i in range(n):
        a = time.perf_counter()
        fn(i)
        times.append(time.perf_counter() - a)
    return times


def _load_detectors(specs: list[dict[str, Any]]) -> list[Any]:
    from .bitremal import VisionDetector

    return [VisionDetector.load(s["model"], s.get("meta"), onnx_path=s.get("onnx")) for s in specs]


# ------------------------------------------------------------------ 单模型测量
def measure(
    files: list[dict[str, Any]],
    data: list[bytes],
    model: Path | str,
    meta: Path | str | None,
    onnx: Path | str | None,
    torch_threads: tuple[int, ...] = (1, 2, 4),
    ort_threads: tuple[int, ...] = (1, 2, 4),
) -> dict[str, Any]:
    import torch

    from .bitremal import VisionDetector, parameter_count
    from .features import extract_features

    detector = VisionDetector.load(model, meta, onnx_path=onnx)
    n_params = int(parameter_count(detector.net))
    legacy = bool(detector.legacy_features)
    n = len(files)

    # ---- 特征提取（V4 模型自动走 legacy 熵图）----
    for warm in range(min(3, n)):
        extract_features(data[warm], legacy=legacy)
    feats: list[Any] = []
    ext_times: list[float] = []
    for i in range(n):
        a = time.perf_counter()
        feats.append(extract_features(data[i], legacy=legacy))
        ext_times.append(time.perf_counter() - a)

    # ---- 复用主引擎解析结果（pe= / imports=）的收益 ----
    reuse: dict[str, Any] = {}
    from . import features as _features

    if _features.PEFILE_AVAILABLE:
        try:
            from ..features.pe_features import parse_import_table

            with_pe: list[float] = []
            with_imports: list[float] = []
            for i in range(n):
                pe = _features.pefile.PE(data=data[i], fast_load=True)
                imports = parse_import_table(data[i], pe)
                a = time.perf_counter()
                extract_features(data[i], pe=pe, legacy=legacy)
                with_pe.append(time.perf_counter() - a)
                a = time.perf_counter()
                extract_features(data[i], pe=pe, imports=imports, legacy=legacy)
                with_imports.append(time.perf_counter() - a)
                del pe, imports
            reuse = {
                "standalone": summarize_ms(ext_times),
                "reuse_pe": summarize_ms(with_pe),
                "reuse_pe_imports": summarize_ms(with_imports),
                "saved_ms_mean": round(summarize_ms(ext_times)["mean_ms"] - summarize_ms(with_imports)["mean_ms"], 3),
            }
        except Exception as exc:  # 复用测量失败不影响主结果
            reuse = {"error": f"{type(exc).__name__}: {exc}"}

    report: dict[str, Any] = {
        "tag": "",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        **_file_meta(files, data),
        "model": str(model),
        "parameter_count": n_params,
        "feature_version": (detector.meta.get("feature_spec") or {}).get("version"),
        "legacy_features": legacy,
        "extract": summarize_ms(ext_times),
        "reuse": reuse,
        "torch": {},
        "onnx": {},
        "e2e": {},
    }

    # ---- torch 前向 ----
    if detector._ort is not None:
        saved_ort = detector._ort
        detector._ort = None
    else:
        saved_ort = None
    for threads in torch_threads:
        torch.set_num_threads(int(threads))
        with torch.no_grad():
            for i in range(min(3, n)):
                detector.predict_features(feats[i])
        times = _time_each(lambda i: detector.predict_features(feats[i]), n)
        report["torch"][f"threads_{threads}"] = summarize_ms(times)

    # ---- torch 端到端 ----
    for threads in torch_threads:
        torch.set_num_threads(int(threads))
        with torch.no_grad():
            detector.predict_bytes(data[0])
        times = _time_each(lambda i: detector.predict_bytes(data[i]), n)
        report["e2e"][f"torch_threads_{threads}"] = summarize_ms(times)
    assert detector._ort is None
    detector._ort = saved_ort

    # ---- ONNX ----
    if onnx and Path(onnx).exists():
        for threads in ort_threads:
            scorer = _OrtScorer(onnx, threads)
            for i in range(min(3, n)):
                scorer.score(feats[i])
            report["onnx"][f"intra_{threads}"] = summarize_ms(_time_each(lambda i: scorer.score(feats[i]), n))
        if saved_ort is not None:
            scorer = _OrtScorer(onnx, 1)
            for i in range(min(3, n)):
                scorer.score(feats[i])
            times = _time_each(lambda i: scorer.score(extract_features(data[i], legacy=legacy)), n)
            report["e2e"]["onnx_intra_1"] = summarize_ms(times)
    return report


# ------------------------------------------------------------------ 配对测量
def measure_pair(
    files: list[dict[str, Any]],
    data: list[bytes],
    specs: list[dict[str, Any]],
    torch_threads: int = 1,
    ort_threads: int = 1,
) -> dict[str, Any]:
    """同一进程里逐文件交替测多个模型，抵消机器负载漂移。"""
    import torch

    from .bitremal import parameter_count
    from .features import extract_features

    detectors = _load_detectors(specs)
    torch.set_num_threads(int(torch_threads))
    n = len(files)
    tags = [s["tag"] for s in specs]
    res: dict[str, Any] = {
        tag: {"extract": [], "torch": [], "onnx": [], "e2e_onnx": []} for tag in tags
    }
    info: dict[str, Any] = {
        tag: {
            "model": str(spec["model"]),
            "parameter_count": int(parameter_count(det.net)),
            "legacy_features": bool(det.legacy_features),
            "backend": det.backend,
        }
        for tag, spec, det in zip(tags, specs, detectors)
    }

    # 预热
    for det, tag in zip(detectors, tags):
        for i in range(min(3, n)):
            det.predict_bytes(data[i])

    scorers = {
        tag: _OrtScorer(spec["onnx"], ort_threads) if spec.get("onnx") and Path(spec["onnx"]).exists() else None
        for tag, spec in zip(tags, specs)
    }

    for i in range(n):
        order = list(range(len(specs))) if i % 2 == 0 else list(reversed(range(len(specs))))
        for k in order:
            _spec, det, tag = specs[k], detectors[k], tags[k]
            # 1) 特征提取
            a = time.perf_counter()
            feats = extract_features(data[i], legacy=bool(det.legacy_features))
            res[tag]["extract"].append(time.perf_counter() - a)
            # 2) ORT 前向（batch=1）
            scorer = scorers[tag]
            if scorer is not None:
                a = time.perf_counter()
                scorer.score(feats)
                res[tag]["onnx"].append(time.perf_counter() - a)
            # 3) torch 前向（主引擎线程数=1 的场景）
            saved_ort = det._ort
            det._ort = None
            with torch.no_grad():
                a = time.perf_counter()
                det.predict_features(feats)
                res[tag]["torch"].append(time.perf_counter() - a)
            det._ort = saved_ort
            # 4) 端到端（重新提取 + ORT 打分）
            if scorer is not None:
                a = time.perf_counter()
                scorer.score(extract_features(data[i], legacy=bool(det.legacy_features)))
                res[tag]["e2e_onnx"].append(time.perf_counter() - a)

    out: dict[str, Any] = {
        "tag": "",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        **_file_meta(files, data),
        "torch_threads": int(torch_threads),
        "ort_threads": int(ort_threads),
        "models": info,
        "measurements": {},
        "delta": {},
    }
    for tag in tags:
        out["measurements"][tag] = {
            "extract": summarize_ms(res[tag]["extract"]),
            "torch": summarize_ms(res[tag]["torch"]),
            "onnx": summarize_ms(res[tag]["onnx"]),
            "e2e_onnx": summarize_ms(res[tag]["e2e_onnx"]),
        }
    if len(tags) == 2:
        a, b = tags
        out["delta"] = {
            f"{key}_{b}_minus_{a}": {
                "mean_ms": round(out["measurements"][b][key]["mean_ms"] - out["measurements"][a][key]["mean_ms"], 2),
                "p50_ms": round(out["measurements"][b][key]["p50_ms"] - out["measurements"][a][key]["p50_ms"], 2),
                "p95_ms": round(out["measurements"][b][key]["p95_ms"] - out["measurements"][a][key]["p95_ms"], 2),
            }
            for key in ("extract", "torch", "onnx", "e2e_onnx")
        }
        out["speedup"] = {
            key: round(out["measurements"][a][key]["mean_ms"] / max(1e-9, out["measurements"][b][key]["mean_ms"]), 2)
            for key in ("extract", "torch", "onnx", "e2e_onnx")
        }
    return out


# ------------------------------------------------------------------ CLI
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="DreamAV V5 视觉分支真实延迟基准")
    sub = p.add_subparsers(dest="cmd", required=True)
    ps = sub.add_parser("select", help="冻结基准文件集")
    ps.add_argument("--manifest", default=None)
    ps.add_argument("--out", default=str(BENCH_FILES))
    ps.add_argument("--n-benign", type=int, default=N_BENIGN)
    ps.add_argument("--n-malicious", type=int, default=N_MALICIOUS)
    pr = sub.add_parser("run", help="单模型基准")
    pr.add_argument("--tag", required=True)
    pr.add_argument("--files", default=str(BENCH_FILES))
    pr.add_argument("--manifest", default=None)
    pr.add_argument("--model", default=DEFAULT_V5["model"])
    pr.add_argument("--meta", default=None)
    pr.add_argument("--onnx", default=DEFAULT_V5["onnx"])
    pr.add_argument("--torch-threads", default="1,2,4")
    pr.add_argument("--ort-threads", default="1,2,4")
    pr.add_argument("--out-dir", default=str(REPORT_DIR))
    pc = sub.add_parser("compare", help="V4 vs V5 配对基准")
    pc.add_argument("--tag", default="v4_vs_v5")
    pc.add_argument("--files", default=str(BENCH_FILES))
    pc.add_argument("--manifest", default=None)
    pc.add_argument("--v4-model", default=DEFAULT_V4["model"])
    pc.add_argument("--v4-meta", default=DEFAULT_V4["meta"])
    pc.add_argument("--v4-onnx", default=DEFAULT_V4["onnx"])
    pc.add_argument("--v5-model", default=DEFAULT_V5["model"])
    pc.add_argument("--v5-meta", default=DEFAULT_V5["meta"])
    pc.add_argument("--v5-onnx", default=DEFAULT_V5["onnx"])
    pc.add_argument("--torch-threads", type=int, default=1)
    pc.add_argument("--ort-threads", type=int, default=1)
    pc.add_argument("--out-dir", default=str(REPORT_DIR))
    return p.parse_args(argv)


def _print_report(report: dict[str, Any]) -> None:
    print(f"\n=== {report['tag']}  n={report['n_files']}（良 {report['n_benign']} / 恶 {report['n_malicious']}）"
          f"  size p50={report['size_mb']['p50']}MB p95={report['size_mb']['p95']}MB ===")
    if "parameter_count" in report:
        print(f"param={report['parameter_count']:,}  feature={report['feature_version']}  legacy={report['legacy_features']}")
        s = report["extract"]
        print(f"{'extract':<24} mean={s['mean_ms']:7.2f}  p50={s['p50_ms']:7.2f}  p95={s['p95_ms']:7.2f}  max={s['max_ms']:8.2f} ms")
        if report.get("reuse"):
            r = report["reuse"]
            if "reuse_pe" in r:
                print(f"{'reuse(pe)':<24} mean={r['reuse_pe']['mean_ms']:7.2f}  p95={r['reuse_pe']['p95_ms']:7.2f} ms")
                print(f"{'reuse(pe+imports)':<24} mean={r['reuse_pe_imports']['mean_ms']:7.2f}  p95={r['reuse_pe_imports']['p95_ms']:7.2f} ms"
                      f"  → 省 {r['saved_ms_mean']:.2f}ms")
        for group in ("torch", "onnx", "e2e"):
            for key, s in report[group].items():
                print(f"{group + '/' + key:<24} mean={s['mean_ms']:7.2f}  p50={s['p50_ms']:7.2f}  p95={s['p95_ms']:7.2f}  max={s['max_ms']:8.2f} ms")
    if "measurements" in report:
        for tag, m in report["measurements"].items():
            info = report["models"][tag]
            print(f"\n[{tag}] {info['model']}  param={info['parameter_count']:,}  legacy={info['legacy_features']}  backend={info['backend']}")
            for key, s in m.items():
                print(f"  {key:<12} mean={s['mean_ms']:7.2f}  p50={s['p50_ms']:7.2f}  p95={s['p95_ms']:7.2f}  max={s['max_ms']:8.2f} ms")
        if report.get("speedup"):
            print(f"\n加速比（前一个/后一个 mean）: {report['speedup']}")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.cmd == "select":
        rows = select_files(args.manifest, args.n_benign, args.n_malicious)
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps({"seed": SEED, "n_benign": args.n_benign, "n_malicious": args.n_malicious, "files": rows}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        sizes = sorted(r["size"] for r in rows)
        print(f"[select] {len(rows)} 条真实 PE → {out}  size p50={sizes[len(sizes) // 2] / 1e6:.2f}MB max={sizes[-1] / 1e6:.2f}MB")
        return 0

    files = load_bench_files(args.files, args.manifest)
    data = read_bench_data(files, args.manifest)
    out_dir = Path(args.out_dir)
    if args.cmd == "run":
        torch_threads = tuple(int(x) for x in str(args.torch_threads).split(",") if x.strip())
        ort_threads = tuple(int(x) for x in str(args.ort_threads).split(",") if x.strip())
        report = measure(files, data, args.model, args.meta, args.onnx, torch_threads, ort_threads)
        report["tag"] = args.tag
        out = out_dir / f"bench_{args.tag}.json"
    else:
        specs = [
            {"tag": "v4", "model": args.v4_model, "meta": args.v4_meta, "onnx": args.v4_onnx},
            {"tag": "v5", "model": args.v5_model, "meta": args.v5_meta, "onnx": args.v5_onnx},
        ]
        report = measure_pair(files, data, specs, int(args.torch_threads), int(args.ort_threads))
        report["tag"] = args.tag
        out = out_dir / f"bench_compare_{args.tag}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    _print_report(report)
    print(f"[报告] {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

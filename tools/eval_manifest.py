"""全量引擎级评估：1060 恶意 + 4000 良性的真实检出率 / 误报率。

与 ``evaluate_engine.py`` 的区别
--------------------------------
旧脚本只测 theZoo 的 144 个加密包和 400 个良性文件，覆盖不到数据集里的
dataset2/4/8/9/10 五个恶意集合（1060 条）。这个脚本走 ``manifest.csv`` 全量，
并且：

1. 恶意样本的 locator 形如 ``zip路径::zip内条目``，用 ``read_sample`` 统一读取；
2. 多进程（特征提取持 GIL，线程池无收益，见 ``dreamav/scan/parallel.py``）；
3. 导出**逐样本分数**（``manifest_scores.csv``），后续阈值校准、ROC/AUC、
   误报-检出权衡都基于这份真实分数，而不是重新跑一遍。

指标口径（写清楚，避免自我美化）：
- 检出率 = (恶意 + 可疑) / 恶意总数 —— 界面上会弹"可疑"让人复核，算检出；
- 纯恶意率 = 恶意 / 恶意总数 —— 更严格的口径；
- 误报率 = 恶意 / 良性总数 —— **只有判成"恶意"才算误报**；
- 可疑误报率 = 可疑 / 良性总数 —— 单独列出来，因为它会骚扰用户。
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dreamav.data.corpus import Sample, load_manifest, read_sample  # noqa: E402

_ENGINE: Any = None


def _init_worker(project_root: str, options: dict[str, Any]) -> None:
    global _ENGINE
    import sys as _sys

    if project_root not in _sys.path:
        _sys.path.insert(0, project_root)
    from dreamav.config import load_config
    from dreamav.scan.engine import ScanEngine

    cfg = load_config()
    # config.json 的 engines.enabled 优先级高于 ScanEngine 的 use_* 构造参数，会覆盖
    # 本脚本的 --no-yara / --no-enzyme 以及 cnn/tree/vision 开关（实测 cnn 因此从未运行，
    # 指标与声明配置不符）。评估时清空它，让下方 use_* 参数与评估选项真正生效。
    if cfg.get("engines.enabled") is not None:
        cfg.set("engines.enabled", None)
    # 评估时必须能关掉「知识库式」组件：kNN 索引里含全部已知样本，
    # 拿它去评同一批样本会自己命中自己，指标虚高。缓存同理。
    if not options.get("knn", True):
        cfg.set("knn.enabled", False)
    if not options.get("cache", True):
        cfg.set("cache.enabled", False)
    _ENGINE = ScanEngine(
        cfg,
        use_cnn=bool(options.get("cnn", True)),
        use_yara=bool(options.get("yara", True)),
        use_enzyme=bool(options.get("enzyme", True)),
        use_tree=bool(options.get("tree", True)),
        use_vision=bool(options.get("vision", True)),
    )
    _ENGINE._cache_write = False


def _scan_chunk(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    global _ENGINE
    from dreamav.scan.verdict import Verdict

    out: list[dict[str, Any]] = []
    for item in items:
        row: dict[str, Any] = {
            "sha256": item["sha256"],
            "label": item["label"],
            "family": item["family"],
            "locator": item["locator"],
        }
        started = time.perf_counter()
        try:
            sample = Sample(**item["sample"])
            data = read_sample(sample, max_bytes=32 * 1024 * 1024)
            result = _ENGINE.scan_bytes(data, label=item["locator"], size_hint=item["size"])
            row.update(
                verdict=result.verdict.value,
                score=round(float(result.score), 6),
                tree=(None if result.engines.get("tree") is None else round(float(result.engines["tree"]), 6)),
                cnn=(None if result.engines.get("cnn") is None else round(float(result.engines["cnn"]), 6)),
                vision=(None if result.engines.get("vision") is None else round(float(result.engines["vision"]), 6)),
                detection=result.detection,
                reasons=result.reasons[:6],
                elapsed_ms=round((time.perf_counter() - started) * 1000.0, 2),
            )
        except Exception as exc:  # 读不出来也要计数，不能静默丢弃
            row.update(
                verdict=Verdict.ERROR.value,
                score=None,
                tree=None,
                cnn=None,
                vision=None,
                detection="",
                reasons=[f"{type(exc).__name__}: {exc}"],
                elapsed_ms=round((time.perf_counter() - started) * 1000.0, 2),
            )
        out.append(row)
    return out


def _stats(rows: list[dict[str, Any]]) -> dict[str, Any]:
    mal = [r for r in rows if r["label"] == 1]
    ben = [r for r in rows if r["label"] == 0]
    mc = Counter(r["verdict"] for r in mal)
    bc = Counter(r["verdict"] for r in ben)

    def pct(n: int, d: int) -> float:
        return round(100.0 * n / d, 2) if d else 0.0

    per_family: dict[str, dict[str, Any]] = defaultdict(lambda: {"total": 0, "detected": 0, "pure": 0})
    for r in mal:
        fam = per_family[r["family"]]
        fam["total"] += 1
        if r["verdict"] in ("malicious", "suspicious"):
            fam["detected"] += 1
        if r["verdict"] == "malicious":
            fam["pure"] += 1
    fam_rows = [
        {"family": k, "total": v["total"], "detected": v["detected"], "pure": v["pure"],
         "recall_pct": pct(v["detected"], v["total"])}
        for k, v in per_family.items()
    ]
    fam_rows.sort(key=lambda x: (x["recall_pct"], -x["total"]))

    elapsed = sum(float(r["elapsed_ms"] or 0) for r in rows) / 1000.0
    return {
        "malicious": {
            "total": len(mal),
            "malicious": mc["malicious"],
            "suspicious": mc["suspicious"],
            "clean": mc["clean"],
            "error": mc["error"],
            "detected": mc["malicious"] + mc["suspicious"],
            "detect_pct": pct(mc["malicious"] + mc["suspicious"], len(mal)),
            "pure_pct": pct(mc["malicious"], len(mal)),
        },
        "benign": {
            "total": len(ben),
            "malicious": bc["malicious"],
            "suspicious": bc["suspicious"],
            "clean": bc["clean"],
            "error": bc["error"],
            "fp_pct": pct(bc["malicious"], len(ben)),
            "soft_fp_pct": pct(bc["malicious"] + bc["suspicious"], len(ben)),
        },
        "per_family": fam_rows,
        "timing": {
            "sum_seconds": round(elapsed, 1),
            "mean_ms": round(1000.0 * elapsed / max(1, len(rows)), 1),
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=str(PROJECT_ROOT / "data" / "corpus" / "manifest.csv"))
    ap.add_argument("--processes", type=int, default=0, help="0 = 自动（留一个核给界面）")
    ap.add_argument("--limit", type=int, default=0, help="调试用：只跑前 N 条")
    ap.add_argument("--no-yara", action="store_true")
    ap.add_argument("--no-enzyme", action="store_true")
    ap.add_argument("--no-knn", action="store_true", help="关闭检索增强（评纯净基线时用）")
    ap.add_argument("--no-cache", action="store_true", help="关闭磁盘缓存（评纯净基线时用）")
    ap.add_argument("--vision", action="store_true", help="开启视觉分支（默认关，因为它慢）")
    ap.add_argument("--tag", default="baseline", help="输出文件名后缀")
    args = ap.parse_args()

    samples = load_manifest(Path(args.manifest))
    if args.limit:
        samples = samples[: args.limit]

    payload: list[dict[str, Any]] = []
    for s in samples:
        payload.append(
            {
                "sha256": s.sha256,
                "label": int(s.label),
                "family": s.family,
                "locator": s.locator,
                "size": int(s.size),
                "sample": {"sha256": s.sha256, "label": s.label, "size": s.size,
                           "family": s.family, "kind": s.kind, "locator": s.locator},
            }
        )

    cpus = os.cpu_count() or 4
    workers = args.processes or max(1, min(8, cpus - 2))
    options = {
        "yara": not args.no_yara,
        "enzyme": not args.no_enzyme,
        "knn": not args.no_knn,
        "cache": not args.no_cache,
        "vision": bool(args.vision),
    }
    chunk = max(8, workers * 6)
    chunks = [payload[i : i + chunk] for i in range(0, len(payload), chunk)]
    print(f"[评估] {len(samples)} 条样本，{workers} 进程，{len(chunks)} 块")

    started = time.perf_counter()
    rows: list[dict[str, Any]] = []
    with ProcessPoolExecutor(max_workers=workers, initializer=_init_worker,
                             initargs=(str(PROJECT_ROOT), options)) as pool:
        futures = [pool.submit(_scan_chunk, c) for c in chunks]
        done = 0
        for fut in as_completed(futures):
            part = fut.result()
            rows.extend(part)
            done += len(part)
            print(f"  {done}/{len(payload)}  ({time.perf_counter() - started:.0f}s)", flush=True)

    wall = time.perf_counter() - started
    stats = _stats(rows)
    stats["wall_seconds"] = round(wall, 1)
    stats["throughput_per_s"] = round(len(rows) / wall, 2) if wall else 0.0
    stats["options"] = options
    stats["processes"] = workers

    reports = PROJECT_ROOT / "data" / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    json_path = reports / f"manifest_eval_{args.tag}.json"
    csv_path = reports / f"manifest_scores_{args.tag}.csv"
    json_path.write_text(json.dumps(stats, indent=2, ensure_ascii=False), encoding="utf-8")

    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh, fieldnames=["sha256", "label", "family", "locator", "verdict", "score", "tree", "cnn", "vision", "detection", "elapsed_ms"]
        )
        writer.writeheader()
        for r in rows:
            writer.writerow({
                "sha256": r["sha256"], "label": r["label"], "family": r["family"],
                "locator": r["locator"], "verdict": r["verdict"], "score": r["score"],
                "tree": r["tree"], "cnn": r["cnn"], "vision": r["vision"],
                "detection": r["detection"], "elapsed_ms": r["elapsed_ms"],
            })

    m, b = stats["malicious"], stats["benign"]
    print()
    print("=" * 64)
    print(f"[恶意] {m['total']}  恶意 {m['malicious']} / 可疑 {m['suspicious']} / 安全 {m['clean']} / 错误 {m['error']}")
    print(f"       检出 {(m['detected'])}/{m['total']} = {m['detect_pct']}%   纯恶意 {m['pure_pct']}%")
    print(f"[良性] {b['total']}  恶意 {b['malicious']} / 可疑 {b['suspicious']} / 安全 {b['clean']} / 错误 {b['error']}")
    print(f"       误报 {b['malicious']}/{b['total']} = {b['fp_pct']}%   可疑误报 {b['soft_fp_pct']}%")
    print(f"[耗时] {stats['wall_seconds']}s 墙钟 / {stats['throughput_per_s']} 条每秒")
    print("[最低召回家族]")
    for fam in stats["per_family"][:10]:
        print(f"  {fam['recall_pct']:6.1f}%  {fam['detected']:4d}/{fam['total']:<4d}  {fam['family']}")
    print(f"[输出] {json_path}")
    print(f"[输出] {csv_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

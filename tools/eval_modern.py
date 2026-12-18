"""V7 现代威胁层真实评估：Authenticode 滥用 / 品牌仿冒 / PUP。

评估口径（全部真实运行，不做任何美化）
--------------------------------------
- **现代样本**：任务清单里的 13 个现代家族（2025-2026 投放，见 ``MODERN_FAMILIES``），
  加上评估期间由 wave5 采集扩充进 manifest 的同主题家族（``WAVE5_FAMILIES``，
  WPS/LetsVPN/FakeChrome/TamperedBinary.* 等），逐条跑「现有引擎」与
  「现有引擎 + modern 层」并给出前后对照。两组分开统计，不混在一起。
- **良性**：默认使用项目固定评估集 ``data/reports/eval_sample_v6.csv`` 里的
  6,000 条良性（与 V6/V8 报告同一批文件），在同一批样本上分别统计引擎 /
  modern 层 / 组合后的误报；该文件不存在时退回 manifest 随机抽样（seed）。
- **before**：``ScanEngine.scan_bytes``（tree+CNN+YARA+Enzyme；关闭 vision 权重、
  关闭磁盘缓存、关闭 kNN）。关闭 kNN 的原因：索引里含语料内样本，用同一批样本
  评估会「自己命中自己」，指标虚高。关闭 cache 保证每次都真跑。
- **after**：``modern.combine_with_engine``：``score = max(engine, modern)``，
  同一阈值重算判定。modern 层只补充证据，不降级引擎已有的恶意/可疑判定。
- **误报口径**：良性被判 malicious 才算误报（``fp``）；suspicious 单列为
  ``soft_fp``（会骚扰用户）。两个数都如实报告。
- 评估记录 manifest 的 sha256/mtime：manifest 在评估期间被 wave5 扩充过，
  报告必须能定位到具体快照。

产物
----
- ``data/reports/modern_eval.json``：逐样本对照、分组指标、AUC、耗时、限制
- ``data/reports/modern_eval.log``：完整控制台日志
- ``data/reports/modern_eval_benign_scores.csv``：6,000 良性逐文件分数（可复核）

用法::

    .venv\\Scripts\\python.exe tools/eval_modern.py
    .venv\\Scripts\\python.exe tools/eval_modern.py --benign 500 --workers 4
    .venv\\Scripts\\python.exe tools/eval_modern.py --no-engine   # 只评 modern 层
"""

from __future__ import annotations

import argparse
import csv
import hashlib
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

MANIFEST_PATH = PROJECT_ROOT / "data" / "corpus" / "manifest.csv"
REPORTS_DIR = PROJECT_ROOT / "data" / "reports"
BENIGN_SAMPLE = 6000
SEED = 20261114

# 任务给出的现代样本清单（2025-2026 投放，来自 D:\LJR 收集包）
MODERN_FAMILIES: tuple[str, ...] = (
    "PUA.FakeInstaller.Chrome",
    "Trojan.TamperedBinary",
    "PUA.FakeInstaller.DingTalk",
    "Trojan.Masquerade.MDEServer",
    "PUA.Activator",
    "PUA.SteamFakeLibrary",
    "HackTool.ArkClient",
    "PUA.AVDisabler",
    "PUA.FakeBrowser.GPT",
    "PUA.FakeBrowser.Gemini",
    "HackTool.ARCHPR",
    "HackTool.WifiCrack",
    "HackTool.Obfuscator",
)

# 评估期间语料被 wave5 采集扩充（manifest 21,804 → 21,902），新增的仿冒/篡改家族
# 单独成组统计，避免把任务原始清单的数字和新增样本混在一起。
WAVE5_FAMILIES: tuple[str, ...] = (
    "PUA.FakeInstaller.WPS",
    "PUA.FakeVPN.LetsVPN",
    "PUA.FakeChrome",
    "Trojan.TamperedBinary.Chrome",
    "Trojan.TamperedBinary.DingTalk",
    "Trojan.TamperedBinary.Generic",
    "PUA.Lure.FakeMicrosoft",
)

# 项目既有的固定评估集（1,874 恶意 + 6,000 良性），与 V6/V8 报告可直接对比
DEFAULT_BENIGN_EVAL = REPORTS_DIR / "eval_sample_v6.csv"

ENGINE_OPTIONS: dict[str, bool] = {
    "tree": True,
    "cnn": True,
    "yara": True,
    "enzyme": True,
    "vision": False,
    "knn": False,
    "cache": False,
}

_ENGINE: Any = None


def _init_worker(project_root: str, options: dict[str, bool]) -> None:
    """进程池 worker：每个进程只初始化一次引擎。"""
    global _ENGINE
    if project_root not in sys.path:
        sys.path.insert(0, project_root)
    from dreamav.config import load_config
    from dreamav.scan.engine import ScanEngine

    cfg = load_config()
    if not options.get("knn", False):
        cfg.set("knn.enabled", False)
    if not options.get("cache", False):
        cfg.set("cache.enabled", False)
    _ENGINE = ScanEngine(
        cfg,
        use_tree=bool(options.get("tree", True)),
        use_cnn=bool(options.get("cnn", True)),
        use_yara=bool(options.get("yara", True)),
        use_enzyme=bool(options.get("enzyme", True)),
        use_vision=bool(options.get("vision", False)),
    )
    _ENGINE._cache_write = False


def _payload(sample: Sample) -> dict[str, Any]:
    wave = "primary"
    if sample.family in WAVE5_FAMILIES:
        wave = "wave5"
    return {
        "sha256": sample.sha256,
        "label": int(sample.label),
        "family": sample.family,
        "wave": wave,
        "size": int(sample.size),
        "locator": sample.locator,
        "name": Path(sample.entry).name if sample.entry else Path(sample.locator).name,
        "sample": {
            "sha256": sample.sha256,
            "label": sample.label,
            "size": sample.size,
            "family": sample.family,
            "kind": sample.kind,
            "locator": sample.locator,
        },
    }


def _scan_chunk(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """对一小批样本依次跑 modern 层与现有引擎，返回逐样本结果。"""
    global _ENGINE
    from dreamav.scan import modern

    rows: list[dict[str, Any]] = []
    for item in items:
        row: dict[str, Any] = {
            "sha256": item["sha256"],
            "label": int(item["label"]),
            "family": item["family"],
            "wave": item.get("wave", "primary"),
            "name": item["name"],
            "size": int(item["size"]),
            "locator": item["locator"],
        }
        started = time.perf_counter()
        try:
            data = read_sample(Sample(**item["sample"]))
        except Exception as exc:
            row.update(error=f"读取失败: {type(exc).__name__}: {exc}", verdict="error",
                       score=None, engine_verdict="error", engine_score=None, engine_detection="")
            rows.append(row)
            continue
        row["sha256_actual"] = hashlib.sha256(data).hexdigest()

        # ---- modern 层 ----
        try:
            t0 = time.perf_counter()
            mres = modern.analyze(data, filename=item["name"])
            row["modern_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
            mdict = mres.to_dict()
            row["modern"] = {
                "score": mdict["score"],
                "verdict": mdict["verdict"],
                "detection": mdict["detection"],
                "category": mdict["category"],
                "signature": mdict["signature"],
                "brand": {
                    "mismatch": mdict["brand"].get("mismatch"),
                    "suspected_brand": mdict["brand"].get("suspected_brand"),
                    "scored_brands": mdict["brand"].get("scored_brands"),
                    "ignored_os_claims": mdict["brand"].get("ignored_os_claims"),
                    "system_component_masquerade": mdict["brand"].get("system_component_masquerade"),
                    "mutated_microsoft_company": mdict["brand"].get("mutated_microsoft_company"),
                    "mismatched_claims": mdict["brand"].get("mismatched_claims"),
                },
                "components": mdict["pup"].get("components"),
                "reasons": mdict["reasons"],
                "version_info": mdict["version_info"],
            }
        except Exception as exc:
            row["modern"] = {"score": 0.0, "verdict": "clean", "error": f"{type(exc).__name__}: {exc}"}
            row["modern_ms"] = round((time.perf_counter() - started) * 1000.0, 3)

        # ---- 现有引擎 ----
        if _ENGINE is not None:
            try:
                t0 = time.perf_counter()
                eres = _ENGINE.scan_bytes(data, label=item["locator"], size_hint=len(data))
                row["engine_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
                row["engine"] = {
                    "verdict": eres.verdict.value,
                    "score": round(float(eres.score), 6),
                    "detection": eres.detection,
                    "engines": {
                        k: (round(float(v), 6) if isinstance(v, (int, float)) else v)
                        for k, v in eres.engines.items()
                    },
                    "reasons": eres.reasons[:6],
                    "error": eres.error,
                }
            except Exception as exc:
                row["engine"] = {"verdict": "error", "score": 0.0,
                                 "error": f"{type(exc).__name__}: {exc}", "engines": {}, "reasons": []}
                row["engine_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
            # ---- 组合 ----
            try:
                combined = modern.combine_with_engine(
                    float(row["engine"].get("score") or 0.0),
                    str(row["engine"].get("verdict") or "clean"),
                    modern.ModernResult(
                        score=float(row["modern"].get("score") or 0.0),
                        verdict=str(row["modern"].get("verdict") or "clean"),
                        detection=str(row["modern"].get("detection") or ""),
                        category=str(row["modern"].get("category") or ""),
                    ),
                )
                row["combined"] = combined
            except Exception as exc:
                row["combined"] = {"verdict": "error", "score": 0.0,
                                   "error": f"{type(exc).__name__}: {exc}"}
        else:
            row["engine"] = {"verdict": "clean", "score": 0.0, "detection": "", "engines": {}}
            row["engine_ms"] = 0.0
            row["combined"] = {
                "score": row["modern"].get("score", 0.0),
                "verdict": row["modern"].get("verdict", "clean"),
                "modern_score": row["modern"].get("score", 0.0),
                "engine_score": 0.0,
                "detection": row["modern"].get("detection", ""),
                "raised_by_modern": row["modern"].get("verdict") != "clean",
            }
        row["total_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
        rows.append(row)
    return rows


# ---------------------------------------------------------------- 指标
def _auc(pos: list[float], neg: list[float]) -> float | None:
    """Mann-Whitney U 形式的 AUC（正确处理并列分数）。"""
    if not pos or not neg:
        return None
    values = [(s, 1) for s in pos] + [(s, 0) for s in neg]
    values.sort(key=lambda item: item[0])
    ranks: list[float] = [0.0] * len(values)
    i = 0
    while i < len(values):
        j = i
        while j + 1 < len(values) and values[j + 1][0] == values[i][0]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[k] = avg_rank
        i = j + 1
    pos_rank_sum = sum(r for r, (_, label) in zip(ranks, values) if label == 1)
    n_pos, n_neg = len(pos), len(neg)
    return (pos_rank_sum - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)


def _bootstrap_auc_ci(pos: list[float], neg: list[float], iterations: int = 400, seed: int = SEED) -> list[float] | None:
    """bootstrap 95% CI（样本少时比正态近似诚实；不是精确置信区间）。"""
    if len(pos) < 3 or len(neg) < 3:
        return None
    import random

    rng = random.Random(seed)
    samples: list[float] = []
    for _ in range(iterations):
        p = [pos[rng.randrange(len(pos))] for _ in range(len(pos))]
        n = [neg[rng.randrange(len(neg))] for _ in range(len(neg))]
        value = _auc(p, n)
        if value is not None:
            samples.append(value)
    samples.sort()
    if not samples:
        return None
    return [round(samples[int(0.025 * len(samples))], 4), round(samples[int(0.975 * len(samples)) - 1], 4)]


def _timing(values: list[float]) -> dict[str, float]:
    if not values:
        return {}
    ordered = sorted(values)
    return {
        "n": len(ordered),
        "mean": round(sum(ordered) / len(ordered), 3),
        "p50": round(ordered[len(ordered) // 2], 3),
        "p95": round(ordered[int(0.95 * (len(ordered) - 1))], 3),
        "max": round(ordered[-1], 3),
    }


def _counts(rows: list[dict[str, Any]], key: str) -> dict[str, int]:
    counter: Counter[str] = Counter()
    for row in rows:
        value = row.get(key) or {}
        counter[str(value.get("verdict") or "error")] += 1
    return {
        "malicious": counter["malicious"],
        "suspicious": counter["suspicious"],
        "clean": counter["clean"],
        "error": counter["error"],
    }


def _detected(counts: dict[str, int]) -> int:
    return counts["malicious"] + counts["suspicious"]


def _pct(num: int, den: int) -> float:
    return round(100.0 * num / den, 2) if den else 0.0


def _modern_scores(rows: list[dict[str, Any]]) -> list[float]:
    return [float((row.get("modern") or {}).get("score") or 0.0) for row in rows]


def _engine_scores(rows: list[dict[str, Any]]) -> list[float]:
    return [float((row.get("engine") or {}).get("score") or 0.0) for row in rows]


def _combined_scores(rows: list[dict[str, Any]]) -> list[float]:
    return [float((row.get("combined") or {}).get("score") or 0.0) for row in rows]


def _per_family(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "before": 0, "after": 0, "pure_after": 0})
    for row in rows:
        bucket = buckets[row["family"]]
        bucket["total"] += 1
        if (row.get("engine") or {}).get("verdict") in ("malicious", "suspicious"):
            bucket["before"] += 1
        if (row.get("combined") or {}).get("verdict") in ("malicious", "suspicious"):
            bucket["after"] += 1
        if (row.get("combined") or {}).get("verdict") == "malicious":
            bucket["pure_after"] += 1
    out = []
    for family, bucket in buckets.items():
        out.append({
            "family": family,
            **bucket,
            "before_pct": _pct(bucket["before"], bucket["total"]),
            "after_pct": _pct(bucket["after"], bucket["total"]),
        })
    out.sort(key=lambda item: (item["after_pct"], item["family"]))
    return out


def _group_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """一组现代样本的 before/after/modern-only 指标（同一口径）。"""
    total = len(rows)
    before = _counts(rows, "engine")
    after = _counts(rows, "combined")
    modern = _counts(rows, "modern")

    def _pack(counts: dict[str, int]) -> dict[str, Any]:
        return {
            **counts,
            "detected": _detected(counts),
            "detect_pct": _pct(_detected(counts), total),
            "pure_pct": _pct(counts["malicious"], total),
        }

    return {"total": total, "before": _pack(before), "after": _pack(after), "modern_only": _pack(modern)}


# ---------------------------------------------------------------- 主流程
class _Tee:
    def __init__(self, *streams: Any) -> None:
        self.streams = streams

    def write(self, text: str) -> None:
        for stream in self.streams:
            try:
                stream.write(text)
            except Exception:
                pass

    def flush(self) -> None:
        for stream in self.streams:
            try:
                stream.flush()
            except Exception:
                pass


def _run_pool(items: list[dict[str, Any]], workers: int, chunk_size: int) -> list[dict[str, Any]]:
    if not items:
        return []
    chunks = [items[i : i + chunk_size] for i in range(0, len(items), chunk_size)]
    rows: list[dict[str, Any]] = []
    with ProcessPoolExecutor(
        max_workers=workers, initializer=_init_worker, initargs=(str(PROJECT_ROOT), ENGINE_OPTIONS)
    ) as pool:
        futures = [pool.submit(_scan_chunk, chunk) for chunk in chunks]
        done = 0
        started = time.perf_counter()
        for future in as_completed(futures):
            part = future.result()
            rows.extend(part)
            done += len(part)
            print(f"    {done}/{len(items)}  ({time.perf_counter() - started:.0f}s)", flush=True)
    return rows


def _sort_key(row: dict[str, Any]) -> tuple[str, str]:
    return (row.get("family", ""), row.get("name", ""))


def main() -> int:
    parser = argparse.ArgumentParser(description="V7 modern 层真实评估")
    parser.add_argument("--manifest", default=str(MANIFEST_PATH))
    parser.add_argument("--benign", type=int, default=BENIGN_SAMPLE, help="良性抽样条数，0=全部")
    parser.add_argument("--workers", type=int, default=0, help="引擎进程数，0=自动")
    parser.add_argument("--modern-workers", type=int, default=0, help="现代样本进程数，0=自动")
    parser.add_argument("--no-engine", action="store_true", help="只评 modern 层（不跑现有引擎）")
    parser.add_argument("--limit", type=int, default=0, help="调试用：只跑前 N 条现代样本")
    parser.add_argument("--tag", default="modern")
    args = parser.parse_args()

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    log_path = REPORTS_DIR / f"{args.tag}_eval.log"
    log_file = log_path.open("w", encoding="utf-8")
    stdout = sys.stdout
    sys.stdout = _Tee(stdout, log_file)  # type: ignore[assignment]

    started_all = time.perf_counter()
    cpus = os.cpu_count() or 4
    workers = args.workers or max(1, min(8, cpus - 2))
    modern_workers = args.modern_workers or max(1, min(4, workers))
    print(f"[评估] manifest={args.manifest}")
    print(f"[评估] 引擎进程 {workers} / 现代样本进程 {modern_workers} / CPU {cpus}")
    print(f"[评估] 引擎选项 {ENGINE_OPTIONS}（kNN/缓存关闭：避免索引自命中与结果复用）")

    samples = load_manifest(Path(args.manifest))
    manifest_bytes = Path(args.manifest).read_bytes()
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    manifest_mtime = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(Path(args.manifest).stat().st_mtime))
    print(f"[评估] manifest sha256={manifest_sha256[:16]}… mtime={manifest_mtime} "
          f"（{sum(1 for s in samples if s.label == 1)} 恶意 / {sum(1 for s in samples if s.label == 0)} 良性）")
    modern_samples = [
        s for s in samples
        if s.label == 1 and (s.family in MODERN_FAMILIES or s.family in WAVE5_FAMILIES)
    ]
    modern_samples.sort(
        key=lambda s: (0 if s.family in MODERN_FAMILIES else 1, s.family, Path(s.entry or s.locator).name)
    )
    if args.limit:
        modern_samples = modern_samples[: args.limit]
    benign_all = [s for s in samples if s.label == 0]
    benign_source = "manifest-random"
    benign_samples: list[Sample] = []
    if DEFAULT_BENIGN_EVAL.exists():
        # 用项目固定评估集里的 6,000 良性，和 V6/V8 报告同一批文件（可复现、可对比）
        import random

        eval_rows = [
            row for row in csv.DictReader(DEFAULT_BENIGN_EVAL.open(encoding="utf-8", newline=""))
            if row.get("label") == "0"
        ]
        pool = [
            Sample(
                sha256=row["sha256"], label=0, size=int(row["size"]), family=row["family"],
                kind=row["kind"], locator=row["locator"],
            )
            for row in eval_rows
        ]
        benign_source = str(DEFAULT_BENIGN_EVAL)
        if args.benign and 0 < args.benign < len(pool):
            rng = random.Random(SEED)
            benign_samples = rng.sample(pool, args.benign)
            benign_samples.sort(key=lambda s: s.locator)
        else:
            benign_samples = pool
    elif args.benign and len(benign_all) > args.benign:
        import random

        rng = random.Random(SEED)
        benign_samples = rng.sample(benign_all, args.benign)
        benign_samples.sort(key=lambda s: s.locator)
    else:
        benign_samples = benign_all
    print(f"[评估] 现代样本 {len(modern_samples)} 条（primary {sum(1 for s in modern_samples if s.family in MODERN_FAMILIES)}"
          f" / wave5 {sum(1 for s in modern_samples if s.family in WAVE5_FAMILIES)}）"
          f" / 良性 {len(benign_samples)} 条（来源 {benign_source}，良性池 {len(benign_all)}，seed={SEED}）")

    # ---- 1. 现代样本：引擎 + modern 前后对照 ----
    print("\n[1/2] 现代样本（2025-2026 清单）逐条评估…")
    modern_payload = [_payload(s) for s in modern_samples]
    t_modern = time.perf_counter()
    if args.no_engine:
        global _ENGINE
        _ENGINE = None
        modern_rows = _scan_chunk(modern_payload)
    else:
        modern_rows = _run_pool(modern_payload, min(modern_workers, max(1, len(modern_payload))), 2)
    modern_rows.sort(key=_sort_key)
    modern_wall = time.perf_counter() - t_modern
    primary_rows = [row for row in modern_rows if row.get("wave") == "primary"]
    wave5_rows = [row for row in modern_rows if row.get("wave") == "wave5"]

    # ---- 2. 良性：modern 层误报 + 引擎/组合误报 ----
    print(f"\n[2/2] 良性样本 {len(benign_samples)} 条…")
    benign_payload = [_payload(s) for s in benign_samples]
    t_benign = time.perf_counter()
    if args.no_engine:
        _ENGINE = None
        benign_rows = _scan_chunk(benign_payload)
    else:
        benign_rows = _run_pool(benign_payload, workers, max(8, workers * 6))
    benign_wall = time.perf_counter() - t_benign
    benign_rows.sort(key=lambda row: (row.get("locator") or ""))

    # ---- 聚合 ----
    truth_total = len(modern_rows)
    before_counts = _counts(modern_rows, "engine")
    after_counts = _counts(modern_rows, "combined")
    modern_counts = _counts(modern_rows, "modern")

    newly_detected = [
        row for row in modern_rows
        if (row.get("engine") or {}).get("verdict") not in ("malicious", "suspicious")
        and (row.get("combined") or {}).get("verdict") in ("malicious", "suspicious")
    ]
    upgraded = [
        row for row in modern_rows
        if (row.get("engine") or {}).get("verdict") == "suspicious"
        and (row.get("combined") or {}).get("verdict") == "malicious"
    ]

    sig_status = Counter((row.get("modern") or {}).get("signature", {}).get("status", "?") for row in modern_rows)
    mismatch_rows = [
        row for row in modern_rows
        if (row.get("modern") or {}).get("signature", {}).get("status") == "mismatch"
    ]
    brand_rows = [
        row for row in modern_rows
        if (row.get("modern") or {}).get("brand", {}).get("mismatch")
        and (row.get("modern") or {}).get("brand", {}).get("scored_brands")
    ]
    sys_masq_rows = [
        row for row in modern_rows
        if (row.get("modern") or {}).get("brand", {}).get("system_component_masquerade")
    ]

    benign_engine_counts = _counts(benign_rows, "engine")
    benign_modern_counts = _counts(benign_rows, "modern")
    benign_combined_counts = _counts(benign_rows, "combined")
    benign_flags = [
        {
            "name": row.get("name"),
            "score": (row.get("modern") or {}).get("score"),
            "verdict": (row.get("modern") or {}).get("verdict"),
            "detection": (row.get("modern") or {}).get("detection"),
            "signature": (row.get("modern") or {}).get("signature", {}).get("status"),
            "suspected_brand": (row.get("modern") or {}).get("brand", {}).get("suspected_brand"),
            "components": (row.get("modern") or {}).get("components"),
            "reasons": (row.get("modern") or {}).get("reasons"),
        }
        for row in benign_rows
        if (row.get("modern") or {}).get("verdict") != "clean"
    ]
    benign_new_flags = [
        row.get("name") for row in benign_rows
        if (row.get("engine") or {}).get("verdict") in ("clean",)
        and (row.get("combined") or {}).get("verdict") != "clean"
    ]

    pos_modern = _modern_scores(modern_rows)
    neg_modern = _modern_scores(benign_rows)
    pos_engine = _engine_scores(modern_rows)
    neg_engine = _engine_scores(benign_rows)
    pos_combined = _combined_scores(modern_rows)
    neg_combined = _combined_scores(benign_rows)
    auc_modern = _auc(pos_modern, neg_modern)
    auc_engine = _auc(pos_engine, neg_engine)
    auc_combined = _auc(pos_combined, neg_combined)
    ci_modern = _bootstrap_auc_ci(pos_modern, neg_modern)
    ci_engine = _bootstrap_auc_ci(pos_engine, neg_engine)
    ci_combined = _bootstrap_auc_ci(pos_combined, neg_combined)
    auc_primary = _auc(_modern_scores(primary_rows), neg_modern) if primary_rows else None
    auc_wave5 = _auc(_modern_scores(wave5_rows), neg_modern) if wave5_rows else None
    benign_sig_status = Counter(
        ((row.get("modern") or {}).get("signature") or {}).get("status", "?") for row in benign_rows
    )

    timing = {
        "modern_layer_all": _timing([float(row.get("modern_ms") or 0.0) for row in modern_rows + benign_rows]),
        "modern_layer_modern_samples": _timing([float(row.get("modern_ms") or 0.0) for row in modern_rows]),
        "modern_layer_benign": _timing([float(row.get("modern_ms") or 0.0) for row in benign_rows]),
        "engine_modern_samples": _timing([float(row.get("engine_ms") or 0.0) for row in modern_rows]),
        "engine_benign": _timing([float(row.get("engine_ms") or 0.0) for row in benign_rows]),
        "wall_seconds": {
            "modern_samples": round(modern_wall, 1),
            "benign": round(benign_wall, 1),
            "total": round(time.perf_counter() - started_all, 1),
        },
    }

    report: dict[str, Any] = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "manifest": str(args.manifest),
        "manifest_sha256": manifest_sha256,
        "manifest_mtime": manifest_mtime,
        "modern_families": list(MODERN_FAMILIES),
        "wave5_families": list(WAVE5_FAMILIES),
        "modern_samples": {
            "groups": {
                "primary": _group_metrics(primary_rows),
                "wave5": _group_metrics(wave5_rows),
                "all": _group_metrics(modern_rows),
            },
            "total": truth_total,
            "before": {**before_counts, "detected": _detected(before_counts),
                       "detect_pct": _pct(_detected(before_counts), truth_total),
                       "pure_pct": _pct(before_counts["malicious"], truth_total)},
            "after": {**after_counts, "detected": _detected(after_counts),
                      "detect_pct": _pct(_detected(after_counts), truth_total),
                      "pure_pct": _pct(after_counts["malicious"], truth_total)},
            "modern_only": {**modern_counts, "detected": _detected(modern_counts),
                            "detect_pct": _pct(_detected(modern_counts), truth_total),
                            "pure_pct": _pct(modern_counts["malicious"], truth_total)},
            "newly_detected": [row["name"] for row in newly_detected],
            "upgraded_to_malicious": [row["name"] for row in upgraded],
            "signature_status_counts": dict(sig_status),
            "hash_mismatch": [
                {
                    "name": row["name"],
                    "family": row["family"],
                    "wave": row.get("wave"),
                    "algorithm": (row.get("modern") or {}).get("signature", {}).get("algorithm"),
                    "signer": (row.get("modern") or {}).get("signature", {}).get("signer_subject"),
                    "embedded_digest": (row.get("modern") or {}).get("signature", {}).get("embedded_digest"),
                    "computed_digest": (row.get("modern") or {}).get("signature", {}).get("computed_digest"),
                }
                for row in mismatch_rows
            ],
            "brand_mismatch_hits": [
                {
                    "name": row["name"],
                    "family": row["family"],
                    "wave": row.get("wave"),
                    "suspected_brand": (row.get("modern") or {}).get("brand", {}).get("suspected_brand"),
                    "scored_brands": (row.get("modern") or {}).get("brand", {}).get("scored_brands"),
                    "components": (row.get("modern") or {}).get("components"),
                }
                for row in brand_rows
            ],
            "system_component_masquerade": [
                {"name": row["name"], "family": row["family"],
                 "declared": (row.get("modern") or {}).get("brand", {}).get("system_component_masquerade")}
                for row in sys_masq_rows
            ],
            "duplicate_sha256_within_manifest": sum(
                1 for row in modern_rows
                if row.get("sha256") != row.get("sha256_actual")
            ),
            "per_family": _per_family(modern_rows),
            "rows": [
                {
                    "wave": row.get("wave"),
                    "family": row["family"],
                    "name": row["name"],
                    "size": row["size"],
                    "sha256": row["sha256"],
                    "modern": row.get("modern"),
                    "engine": row.get("engine"),
                    "combined": row.get("combined"),
                    "modern_ms": row.get("modern_ms"),
                    "engine_ms": row.get("engine_ms"),
                }
                for row in modern_rows
            ],
        },
        "benign": {
            "total": len(benign_rows),
            "pool": len(benign_all),
            "source": benign_source,
            "seed": SEED,
            "signature_status_counts": dict(benign_sig_status),
            "modern": {
                **benign_modern_counts,
                "fp_pct": _pct(benign_modern_counts["malicious"], len(benign_rows)),
                "soft_fp_pct": _pct(_detected(benign_modern_counts), len(benign_rows)),
            },
            "engine_before": {
                **benign_engine_counts,
                "fp_pct": _pct(benign_engine_counts["malicious"], len(benign_rows)),
                "soft_fp_pct": _pct(_detected(benign_engine_counts), len(benign_rows)),
            },
            "combined_after": {
                **benign_combined_counts,
                "fp_pct": _pct(benign_combined_counts["malicious"], len(benign_rows)),
                "soft_fp_pct": _pct(_detected(benign_combined_counts), len(benign_rows)),
            },
            "modern_flags": benign_flags[:200],
            "modern_flag_count": len(benign_flags),
            "raised_by_modern_not_by_engine": benign_new_flags[:50],
            "raised_by_modern_count": len(benign_new_flags),
        },
        "auc": {
            "positives": truth_total,
            "negatives": len(benign_rows),
            "modern_layer": auc_modern,
            "modern_layer_ci95": ci_modern,
            "modern_layer_primary_only": auc_primary,
            "modern_layer_wave5_only": auc_wave5,
            "engine_before": auc_engine,
            "engine_before_ci95": ci_engine,
            "combined_after": auc_combined,
            "combined_after_ci95": ci_combined,
            "note": (
                f"正样本 {truth_total} 条（primary {len(primary_rows)} / wave5 {len(wave5_rows)}），"
                "AUC 置信区间很宽；bootstrap 400 次为粗略区间，不是精确统计推断。"
            ),
        },
        "timing": timing,
        "engine_options": ENGINE_OPTIONS,
        "limitations": [
            f"现代样本 {truth_total} 条（primary {len(primary_rows)} / wave5 {len(wave5_rows)}），"
            "多数是同一批投放的安装器/工具，召回率不代表所有 2025-2026 样本。",
            "本层只验证嵌入 Authenticode 摘要，不验证证书链/信任/吊销；mismatch 只说明签名内摘要与文件重算摘要不一致。",
            "部分伪造证书表的样本 Windows Get-AuthenticodeSignature 返回 NotSigned，而本层能从证书表结构读出 PKCS#7 并做摘要比对（mismatch）；两者语义不同，报告按本层口径统计。",
            "catalog 签名（大量 Windows 系统组件、部分第三方安装包）不在嵌入证书表里，本层按 unsigned 处理。",
            "为避免误报，Microsoft/Windows/Edge 品牌声明不参与仿冒评分；库/驱动文件（.dll/.sys 等）只有近似拼写才计分。"
            "代价：完全未签名的假微软/Edge 安装器、库级品牌仿冒（如假 steam_api64.dll）需要其他引擎补充。",
            "非 PE 样本（.msi 等）没有版本信息可解析，只能用文件名/中文别名做品牌判定；MSI SummaryInformation 未解析。",
            "良性评估固定用 data/reports/eval_sample_v6.csv 里的 6,000 条（与 V6/V8 报告同批），"
            "它们来自旧 manifest（19,924 良性）；manifest 后来由 wave5 采集合扩到 19,956 良性，未重新抽样。",
            "kNN 索引包含语料内样本，评估时关闭（避免自己命中自己）；实际部署开 kNN 时召回可能略高，但那是知识库记忆而非泛化。",
        ],
    }

    json_path = REPORTS_DIR / f"{args.tag}_eval.json"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    csv_path = REPORTS_DIR / f"{args.tag}_eval_benign_scores.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow([
            "sha256", "label", "family", "locator", "modern_score", "modern_verdict",
            "modern_detection", "signature_status", "engine_verdict", "engine_score",
            "combined_verdict", "combined_score", "modern_ms", "engine_ms",
        ])
        for row in benign_rows:
            writer.writerow([
                row["sha256"], row["label"], row["family"], row["locator"],
                (row.get("modern") or {}).get("score"),
                (row.get("modern") or {}).get("verdict"),
                (row.get("modern") or {}).get("detection"),
                (row.get("modern") or {}).get("signature", {}).get("status"),
                (row.get("engine") or {}).get("verdict"),
                (row.get("engine") or {}).get("score"),
                (row.get("combined") or {}).get("verdict"),
                (row.get("combined") or {}).get("score"),
                row.get("modern_ms"), row.get("engine_ms"),
            ])

    # ---- 控制台摘要 ----
    print("\n" + "=" * 96)
    print(f"现代样本前后对照（manifest sha256 {manifest_sha256[:12]}…）")
    for group_name, group_rows, title in (
        ("primary", primary_rows, "任务清单（primary）"),
        ("wave5", wave5_rows, "wave5 扩充（2025-2026 新采）"),
    ):
        if not group_rows:
            continue
        print(f"\n[{title}] {len(group_rows)} 条")
        print(f"{'家族':30s} {'文件':36s} {'before':17s} {'after':17s} {'modern':17s}")
        for row in group_rows:
            engine = row.get("engine") or {}
            combined = row.get("combined") or {}
            modern_row = row.get("modern") or {}
            sig = (modern_row.get("signature") or {}).get("status", "?")
            print(
                f"{row['family'][:29]:30s} {row['name'][:35]:36s} "
                f"{str(engine.get('verdict'))[:9]:10s}{float(engine.get('score') or 0):.3f}   "
                f"{str(combined.get('verdict'))[:9]:10s}{float(combined.get('score') or 0):.3f}   "
                f"{str(modern_row.get('verdict'))[:9]:10s}{float(modern_row.get('score') or 0):.3f} [{sig}] "
                f"{modern_row.get('detection') or ''}"
            )
        metrics = _group_metrics(group_rows)
        print(f"  → 检出 {metrics['before']['detected']}/{metrics['total']} ({metrics['before']['detect_pct']}%) → "
              f"{metrics['after']['detected']}/{metrics['total']} ({metrics['after']['detect_pct']}%)，"
              f"纯恶意 {metrics['before']['pure_pct']}% → {metrics['after']['pure_pct']}%")
    print("-" * 96)
    print(f"检出口径(恶意+可疑)：before {_detected(before_counts)}/{truth_total} "
          f"({_pct(_detected(before_counts), truth_total)}%) → "
          f"after {_detected(after_counts)}/{truth_total} ({_pct(_detected(after_counts), truth_total)}%)")
    print(f"纯恶意口径：before {before_counts['malicious']}/{truth_total} "
          f"({_pct(before_counts['malicious'], truth_total)}%) → "
          f"after {after_counts['malicious']}/{truth_total} ({_pct(after_counts['malicious'], truth_total)}%)")
    print(f"modern 层单独：恶意 {modern_counts['malicious']} / 可疑 {modern_counts['suspicious']} / "
          f"安全 {modern_counts['clean']}")
    print(f"新增检出 {len(newly_detected)} 条 / 升格恶意 {len(upgraded)} 条")
    print(f"HashMismatch {len(mismatch_rows)} 条：" + "、".join(r["name"] for r in mismatch_rows))
    print(f"品牌仿冒命中 {len(brand_rows)} 条 / 伪装系统组件 {len(sys_masq_rows)} 条")
    print(f"\n良性 {len(benign_rows)} 条误报（来源 {benign_source}）：")
    print(f"  modern 层: 恶意 {benign_modern_counts['malicious']}（{_pct(benign_modern_counts['malicious'], len(benign_rows))}%）"
          f" / 可疑 {benign_modern_counts['suspicious']}（soft {_pct(_detected(benign_modern_counts), len(benign_rows))}%）")
    print(f"  引擎 before: 恶意 {benign_engine_counts['malicious']}（{_pct(benign_engine_counts['malicious'], len(benign_rows))}%）"
          f" / 可疑 {benign_engine_counts['suspicious']}")
    print(f"  组合 after: 恶意 {benign_combined_counts['malicious']}（{_pct(benign_combined_counts['malicious'], len(benign_rows))}%）"
          f" / 可疑 {benign_combined_counts['suspicious']}")
    print(f"\nAUC（{truth_total} 正样本 vs {len(benign_rows)} 负样本）：")
    print(f"  modern 层  {auc_modern!s:>8}  CI {ci_modern}   （primary-only {auc_primary} / wave5-only {auc_wave5}）")
    print(f"  引擎 before {auc_engine!s:>8}  CI {ci_engine}")
    print(f"  组合 after  {auc_combined!s:>8}  CI {ci_combined}")
    print(f"\n耗时：modern 层 {timing['modern_layer_all']}")
    print(f"      引擎（现代样本）{timing['engine_modern_samples']}")
    print(f"      引擎（良性）{timing['engine_benign']}")
    print(f"      墙钟 {timing['wall_seconds']}")
    print(f"\n[输出] {json_path}")
    print(f"[输出] {csv_path}")
    print(f"[输出] {log_path}")

    sys.stdout = stdout
    log_file.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""V8 留出集外部验证：新鲜样本（wave6）扫描汇总 + 近重复泄漏 + 校准 + 大文件路径。

和 ``tools/eval_manifest.py`` 的分工
------------------------------------
``eval_manifest.py`` 负责「扫」：多进程、生产默认引擎、逐样本分数 CSV。
本脚本负责「判」：在同一份扫描结果上补四件事，全部只读、不重训、不调阈值：

1. **近重复泄漏**：沿用 ``tools/eval_leak.py`` 的口径——样本过生产 PE 特征集，
   投影到训练集 kNN gallery（8,433 条），top-1 相似度 ≥ 0.98 记为近重复；
   近重复样本单列，并给出「剔除近重复后」的重算检出率。
2. **分组**：PE / 非 PE 脚本、家族（训练集是否出现过同名家族；另给类目关键词粗分组）、
   编译时间（1990s / 2000s / 2010s / 2020s / 2024–2026 / 无时间戳）。
3. **校准表**：引擎分数分箱 × 箱内实际恶意占比，判断新鲜集上是否系统性偏乐观。
4. **大文件生产路径**：>100MiB 的文件单独用 ``ScanEngine.scan_file`` 扫描
   （256MiB 分析上限、truncated/analyzed_bytes、Authenticode、耗时、峰值 RSS），
   因为 ``eval_manifest.py`` 统一只读前 32MiB，不能代表大文件的生产路径。

不执行任何样本；只读 ``dreamav/`` 与 lead 已产出的报告。

用法
----
    .venv\\Scripts\\python.exe tools\\eval_heldout.py --manifest data\\corpus\\manifest_wave6.csv --tag wave6_fresh --processes 6
    .venv\\Scripts\\python.exe tools\\eval_heldout.py --manifest ... --tag ... --no-big-scan --no-leak

若 ``data/reports/manifest_scores_<tag>.csv`` 不存在，会自动调用
``tools/eval_manifest.py --manifest ... --processes N --no-knn --no-cache --tag <tag>`` 补跑。

输出（默认 ``data/reports/heldout_v8/``）
----------------------------------------
    <tag>_samples.csv     逐样本：扫描分数 + 近重复 + 分组字段
    <tag>_summary.json    汇总：总量/分组/校准/近重复剔除后/gap 对照
    <tag>_bigfiles.json   大文件生产路径结果（耗时/峰值内存/truncated/Authenticode）
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

REPORTS = ROOT / "data" / "reports"
CORPUS = ROOT / "data" / "corpus"
TRAIN_MANIFEST = CORPUS / "manifest_train_balanced.csv"

# eval_manifest.py 的固定读取上限（逐样本 32MiB）；用来标注主表里哪些样本只看了前缀
EVAL_READ_CAP = 32 * 1024 * 1024
# 生产单文件分析上限（dreamav.config.ANALYSIS_MAX_BYTES 的默认值）
PRODUCTION_CAP = 256 * 1024 * 1024
# 大文件单独走 scan_file 的阈值
BIG_FILE_BYTES = 100 * 1024 * 1024

NEAR_DUP_SIM = 0.98

# 训练集里出现过的「类目关键词」，只用于粗分组（不是厂商家族名匹配，见文档说明）
TRAIN_CATEGORY_KEYWORDS: dict[str, tuple[str, ...]] = {
    "ransomware": ("ransom",),
    "trojan": ("trojan",),
    "worm": ("worm",),
    "stealer": ("stealer", "infostealer"),
    "banking": ("banking", "zeus", "carberp", "cridex", "emotet"),
    "rat": ("backdoor", "remote", "rat"),
    "virus": ("virus",),
    "spyware": ("spyware", "spy", "famoussparrow", "netspy"),
    "rogue": ("pua", "rogue"),
    "downloader": ("downloader", "loadmoney", "downloadly", "upatre", "duni"),
}

ERA_BUCKETS = ("1980-1989", "1990-1999", "2000-2009", "2010-2014",
               "2015-2019", "2020-2021", "2022-2023", "2024-2026")

SCORE_BINS = ((0.0, 0.2), (0.2, 0.35), (0.35, 0.6), (0.6, 0.75), (0.75, 1.000001))


# ------------------------------------------------------------------ 小工具
def _pct(k: int, n: int) -> float | None:
    return round(100.0 * k / n, 2) if n else None


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    """二项比例 Wilson 95% 置信区间（返回百分数）。n=0 返回 None。"""
    if n <= 0:
        return None
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = z * ((p * (1.0 - p) / n + z * z / (4.0 * n * n)) ** 0.5) / denom
    return round(max(0.0, center - half) * 100, 2), round(min(1.0, center + half) * 100, 2)


def rate(k: int, n: int) -> dict[str, Any]:
    ci = wilson(k, n)
    return {
        "n": n,
        "k": k,
        "pct": _pct(k, n),
        "ci95": list(ci) if ci else None,
    }


def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    xs = sorted(values)
    idx = min(len(xs) - 1, max(0, int(round(q * (len(xs) - 1)))))
    return round(xs[idx], 6)


def score_stats(values: list[float]) -> dict[str, Any]:
    vals = [float(v) for v in values if v is not None]
    if not vals:
        return {"n": 0}
    return {
        "n": len(vals),
        "mean": round(sum(vals) / len(vals), 4),
        "p50": percentile(vals, 0.50),
        "p90": percentile(vals, 0.90),
        "p99": percentile(vals, 0.99),
        "max": round(max(vals), 6),
    }


def read_manifest(path: Path) -> list[dict[str, Any]]:
    with path.open("r", newline="", encoding="utf-8-sig") as fh:
        rows: list[dict[str, Any]] = []
        for row in csv.DictReader(fh):
            row["label"] = int(row["label"])
            row["size"] = int(row["size"])
            row["timestamp"] = (row.get("timestamp") or "").strip()
            rows.append(row)
    return rows


def read_csv(path: Path) -> list[dict[str, Any]]:
    with path.open("r", newline="", encoding="utf-8-sig") as fh:
        out: list[dict[str, Any]] = []
        for row in csv.DictReader(fh):
            row["label"] = int(row["label"]) if row.get("label", "") != "" else None
            for key in ("score", "tree", "cnn", "vision", "elapsed_ms"):
                val = row.get(key, "")
                row[key] = float(val) if val not in ("", None) else None
            out.append(row)
    return out


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")


def year_of(ts: str) -> int | None:
    if not ts or len(ts) < 4:
        return None
    try:
        year = int(ts[:4])
    except ValueError:
        return None
    return year if 1980 <= year <= 2036 else None


def era_bucket(ts: str) -> str:
    year = year_of(ts)
    if year is None:
        return "无时间戳"
    if year < 1990:
        return "1980-1989"
    if year < 2000:
        return "1990-1999"
    if year < 2010:
        return "2000-2009"
    if year < 2015:
        return "2010-2014"
    if year < 2020:
        return "2015-2019"
    if year < 2022:
        return "2020-2021"
    if year < 2024:
        return "2022-2023"
    return "2024-2026"


def family_category(family: str) -> str:
    """把来源分类（Da2dalus.Ransomware 等）映射成粗类目。机械规则，仅作分组。"""
    text = family.lower()
    name = text.split(".", 1)[1] if "." in text else text
    tokens = set(name.replace("-", " ").replace("_", " ").split())
    if "ransom" in text:
        return "ransomware"
    if "trojan" in text:
        return "trojan"
    if "worm" in text:
        return "worm"
    if "stealer" in text:
        return "stealer"
    if "bank" in text:
        return "banking"
    if "rat" in tokens or "remote" in tokens:
        return "rat"
    if "virus" in text:
        return "virus"
    if "spy" in text:
        return "spyware"
    if "rogue" in text:
        return "rogue"
    if "downloadly" in text or "walliant" in text:
        return "downloader"
    return "other"


def category_seen_in_train(category: str, train_families: list[str]) -> bool:
    keywords = TRAIN_CATEGORY_KEYWORDS.get(category, ())
    if not keywords:
        return False
    for fam in train_families:
        low = fam.lower()
        tokens = set(low.replace(".", " ").replace("-", " ").replace("_", " ").split())
        for kw in keywords:
            if kw in tokens or kw in low:
                return True
    return False


# ------------------------------------------------------------------ 扫描结果
def ensure_scores(args: argparse.Namespace) -> tuple[Path, Path]:
    """定位（必要时补跑）eval_manifest 的分数 CSV 与汇总 JSON。"""
    scores = REPORTS / f"manifest_scores_{args.tag}.csv"
    summary = REPORTS / f"manifest_eval_{args.tag}.json"
    if args.no_scan and not scores.exists():
        raise FileNotFoundError(f"--no-scan 但缺少 {scores}")
    if not scores.exists() or args.force_scan:
        cmd = [
            sys.executable, str(ROOT / "tools" / "eval_manifest.py"),
            "--manifest", str(args.manifest),
            "--processes", str(args.processes),
            "--tag", args.tag,
        ]
        if not args.knn:
            cmd.append("--no-knn")
        if not args.cache:
            cmd.append("--no-cache")
        print(f"[scan] 未找到 {scores.name}，先跑扫描：{' '.join(cmd)}", flush=True)
        REPORTS.mkdir(parents=True, exist_ok=True)
        subprocess.run(cmd, cwd=str(ROOT), check=True)
    return scores, summary


def leak_pass(manifest_rows: list[dict[str, Any]], read_cap: int = 64 * 1024 * 1024) -> dict[str, dict[str, Any]]:
    """近重复：与 tools/eval_leak.py 同口径（PE 特征 → 训练集 kNN gallery top-1）。"""
    from dreamav.data.corpus import Sample, read_sample
    from dreamav.features.pe_features import PEFeatureExtractor
    from dreamav.scan.neighbors import load_index

    index = load_index()
    extractor = PEFeatureExtractor()
    train_families = sorted({r["family"] for r in read_manifest(TRAIN_MANIFEST)})
    train_sha = {r["sha256"] for r in read_manifest(TRAIN_MANIFEST)}

    out: dict[str, dict[str, Any]] = {}
    for i, row in enumerate(manifest_rows):
        item: dict[str, Any] = {
            "sha256": row["sha256"],
            "exact_in_train": row["sha256"] in train_sha,
            "valid_pe": False,
            "read_bytes": None,
            "top1_similarity": None,
            "mal_ratio": None,
            "neighbor_families": [],
            "family_match": False,
            "near_duplicate_098": False,
            "leak_error": "",
        }
        sample = Sample(
            sha256=row["sha256"], label=row["label"], size=row["size"],
            family=row["family"], kind=row["kind"], locator=row["locator"],
        )
        try:
            data = read_sample(sample, max_bytes=read_cap)
            item["read_bytes"] = len(data)
            res = extractor.extract(data)
            item["valid_pe"] = bool(res.factors.get("valid_pe"))
            if item["valid_pe"]:
                ev = index.query(res.vector, k=5)
                item["top1_similarity"] = round(float(ev.top_similarity), 4)
                item["mal_ratio"] = round(float(ev.mal_ratio), 4)
                item["neighbor_families"] = [str(x) for x in ev.neighbor_families[:3]]
                item["family_match"] = bool(ev.neighbor_families) and ev.neighbor_families[0] == row["family"]
                item["near_duplicate_098"] = item["top1_similarity"] >= NEAR_DUP_SIM
        except Exception as exc:  # 读不出来也要留下记录，不静默丢样本
            item["leak_error"] = f"{type(exc).__name__}: {exc}"
        out[row["sha256"]] = item
        if (i + 1) % 50 == 0:
            print(f"  [leak] {i + 1}/{len(manifest_rows)}", flush=True)

    # 给类目分组补「训练集是否出现过同类目」
    for item in out.values():
        pass
    return out


# ------------------------------------------------------------------ 大文件生产路径
class RssSampler:
    """扫描期间采样本进程 RSS（10ms 一次），返回峰值与基线。"""

    def __init__(self, interval: float = 0.01) -> None:
        import psutil

        self._proc = psutil.Process()
        self.interval = interval
        self.baseline = int(self._proc.memory_info().rss)
        self.peak = self.baseline
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                rss = int(self._proc.memory_info().rss)
            except Exception:
                return
            if rss > self.peak:
                self.peak = rss

    def __enter__(self) -> "RssSampler":
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)

    @property
    def peak_mb(self) -> float:
        return round(self.peak / 1048576.0, 1)

    @property
    def baseline_mb(self) -> float:
        return round(self.baseline / 1048576.0, 1)

    @property
    def delta_mb(self) -> float:
        return round((self.peak - self.baseline) / 1048576.0, 1)


def build_engine(knn: bool, cache: bool, vision: bool = False):
    from dreamav.config import load_config
    from dreamav.scan.engine import ScanEngine

    cfg = load_config()
    if not knn:
        cfg.set("knn.enabled", False)
    if not cache:
        cfg.set("cache.enabled", False)
    engine = ScanEngine(cfg, use_cnn=True, use_yara=True, use_enzyme=True,
                        use_tree=True, use_vision=vision)
    engine._cache_write = False
    return engine


def big_file_scan(manifest_rows: list[dict[str, Any]], knn: bool, cache: bool) -> dict[str, Any]:
    """>100MiB 文件逐个走生产 ``ScanEngine.scan_file``（256MiB cap），单独计时/记内存。"""
    out: dict[str, Any] = {"threshold_bytes": BIG_FILE_BYTES, "production_cap_bytes": PRODUCTION_CAP,
                           "files": []}
    big = [r for r in manifest_rows if r["size"] > BIG_FILE_BYTES]
    if not big:
        return out
    for row in big:
        print(f"[big] 生产路径扫描 {Path(row['locator']).name} ({row['size'] / 1048576.0:.1f} MiB)", flush=True)
        entry: dict[str, Any] = {
            "locator": row["locator"],
            "name": Path(row["locator"]).name,
            "sha256_manifest": row["sha256"],
            "label": row["label"],
            "family": row["family"],
            "kind": row["kind"],
            "size_bytes": row["size"],
        }
        try:
            init_started = time.perf_counter()
            engine = build_engine(knn=knn, cache=cache)
            entry["engine_init_ms"] = round((time.perf_counter() - init_started) * 1000.0, 1)
            with RssSampler() as rss:
                started = time.perf_counter()
                result = engine.scan_file(row["locator"])
                elapsed_ms = (time.perf_counter() - started) * 1000.0
            modern = result.modern or {}
            sig = modern.get("signature") or {}
            entry.update({
                "verdict": result.verdict.value,
                "score": round(float(result.score), 6),
                "engines": {k: (round(float(v), 6) if isinstance(v, (int, float)) else v)
                            for k, v in (result.engines or {}).items()},
                "detection": result.detection,
                "truncated": bool(result.truncated),
                "analyzed_bytes": int(result.analyzed_bytes),
                "analyzed_mb": round(int(result.analyzed_bytes) / 1048576.0, 1),
                "sha256_engine": result.sha256,
                "sha256_match_manifest": result.sha256 == row["sha256"],
                "elapsed_ms": round(elapsed_ms, 1),
                "baseline_rss_mb": rss.baseline_mb,
                "peak_rss_mb": rss.peak_mb,
                "peak_delta_mb": rss.delta_mb,
                "authenticode_status": (sig.get("status") if modern else "n/a（非 PE，现代层不参与）"),
                "signature_valid": sig.get("valid"),
                "modern_score": (round(float(modern.get("score")), 6) if modern.get("score") is not None else None),
                "modern_verdict": modern.get("verdict"),
                "unpacked_truncated": ((result.unpacked or {}).get("truncated") if result.unpacked else None),
                "reasons": list(result.reasons),
                "error": result.error,
            })
        except Exception as exc:
            entry.update({"error": f"{type(exc).__name__}: {exc}"})
        out["files"].append(entry)
        print(f"[big] {entry.get('name')}: {entry.get('verdict')} score={entry.get('score')} "
              f"truncated={entry.get('truncated')} {entry.get('elapsed_ms')}ms "
              f"peak={entry.get('peak_rss_mb')}MB auth={entry.get('authenticode_status')}", flush=True)
    return out


# ------------------------------------------------------------------ 汇总
def reference_cohorts() -> dict[str, Any]:
    """lead 已产出的两组参考口径（只读），用于并排算 gap。"""
    ref: dict[str, Any] = {"in_sample": {}, "clean_subset": {}, "sources": {}}
    v8 = REPORTS / "manifest_eval_v8_nostamp.json"
    if v8.exists():
        d = json.loads(v8.read_text(encoding="utf-8"))
        ref["in_sample"] = {
            "mal_n": d["malicious"]["total"],
            "mal_detected": d["malicious"]["detected"],
            "mal_detect_pct": d["malicious"]["detect_pct"],
            "ben_n": d["benign"]["total"],
            "ben_fp": d["benign"]["malicious"],
            "ben_fp_pct": d["benign"]["fp_pct"],
            "note": "in-sample：1,874 条恶意 100% 在训练集里（见 docs/V8_OVERFIT.md）",
        }
        ref["sources"]["in_sample"] = str(v8.relative_to(ROOT))

    mal_csv = REPORTS / "manifest_scores_unseen_mal.csv"
    ben_json = REPORTS / "manifest_eval_unseen_benign.json"
    leak_json = REPORTS / "overfit_leak.json"
    clean: dict[str, Any] = {}
    if mal_csv.exists():
        rows = read_csv(mal_csv)
        pe_suffix = {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl"}
        mal = [r for r in rows if r["label"] == 1]
        pe = [r for r in mal if Path(r["locator"]).suffix.lower() in pe_suffix]
        nonpe = [r for r in mal if r not in pe]
        det = lambda rs: sum(1 for r in rs if r["verdict"] in ("malicious", "suspicious"))  # noqa: E731
        clean["mal"] = {"n": len(mal), **rate(det(mal), len(mal))}
        clean["pe"] = {"n": len(pe), **rate(det(pe), len(pe))}
        clean["non_pe"] = {"n": len(nonpe), **rate(det(nonpe), len(nonpe))}
        clean["non_pe_pure"] = sum(1 for r in nonpe if r["verdict"] == "malicious")
        # 近重复剔除后的 PE 检出（同口径 top-1 ≥0.98）
        if leak_json.exists():
            leak = json.loads(leak_json.read_text(encoding="utf-8"))
            leak_rows = {r["sha256"]: r for r in leak.get("unseen_mal", {}).get("rows", [])}
            pe_far = [r for r in pe
                      if (leak_rows.get(r["sha256"], {}).get("top_similarity") or 0.0) < NEAR_DUP_SIM]
            clean["pe_near_dup_stripped"] = {"n": len(pe_far), **rate(det(pe_far), len(pe_far))}
            clean["pe_near_dup_count"] = len(pe) - len(pe_far)
        ref["sources"]["clean_mal"] = str(mal_csv.relative_to(ROOT))
    if ben_json.exists():
        d = json.loads(ben_json.read_text(encoding="utf-8"))
        clean["benign"] = {
            "n": d["benign"]["total"],
            "fp": d["benign"]["malicious"],
            "fp_pct": d["benign"]["fp_pct"],
            "soft_fp": d["benign"]["malicious"] + d["benign"]["suspicious"],
            "soft_fp_pct": d["benign"]["soft_fp_pct"],
        }
        ref["sources"]["clean_benign"] = str(ben_json.relative_to(ROOT))
    ref["clean_subset"] = clean
    if leak_json.exists():
        ref["sources"]["clean_leak"] = str(leak_json.relative_to(ROOT))
    return ref


def build_summary(rows: list[dict[str, Any]], leak: dict[str, dict[str, Any]],
                  manifest_path: Path, tag: str, scan_meta: dict[str, Any],
                  big: dict[str, Any], options: dict[str, Any]) -> dict[str, Any]:
    train_rows = read_manifest(TRAIN_MANIFEST)
    train_families = sorted({r["family"] for r in train_rows})
    train_family_set = set(train_families)

    mal = [r for r in rows if r["label"] == 1]
    ben = [r for r in rows if r["label"] == 0]

    def detected(r: dict[str, Any]) -> bool:
        return r["verdict"] in ("malicious", "suspicious")

    def verdict_counts(items: list[dict[str, Any]]) -> dict[str, int]:
        c = Counter(r["verdict"] for r in items)
        return {v: int(c.get(v, 0)) for v in ("malicious", "suspicious", "clean", "error")}

    # ---- 总量 ----
    mc = verdict_counts(mal)
    bc = verdict_counts(ben)
    overall = {
        "malicious": {
            **mc, "total": len(mal),
            "detected": mc["malicious"] + mc["suspicious"],
            "detect": rate(mc["malicious"] + mc["suspicious"], len(mal)),
            "pure": rate(mc["malicious"], len(mal)),
        },
        "benign": {
            **bc, "total": len(ben),
            "fp": rate(bc["malicious"], len(ben)),
            "soft_fp": rate(bc["malicious"] + bc["suspicious"], len(ben)),
        },
    }

    # ---- 按 kind（PE exe/dll vs 脚本 vs installer）----
    kind_mal: dict[str, Any] = {}
    for kind in sorted({r["kind"] for r in mal}):
        items = [r for r in mal if r["kind"] == kind]
        kind_mal[kind] = {"total": len(items), **rate(sum(detected(r) for r in items), len(items)),
                          "pure": sum(1 for r in items if r["verdict"] == "malicious")}
    kind_ben: dict[str, Any] = {}
    for kind in sorted({r["kind"] for r in ben}):
        items = [r for r in ben if r["kind"] == kind]
        kind_ben[kind] = {"total": len(items), "malicious": sum(1 for r in items if r["verdict"] == "malicious"),
                          "suspicious": sum(1 for r in items if r["verdict"] == "suspicious")}
    pe_alias = {"exe", "dll"}
    pe_mal = [r for r in mal if r["kind"] in pe_alias]
    nonpe_mal = [r for r in mal if r["kind"] not in pe_alias]
    kind_split = {
        "pe_malicious": {"total": len(pe_mal), **rate(sum(detected(r) for r in pe_mal), len(pe_mal))},
        "non_pe_malicious": {"total": len(nonpe_mal), **rate(sum(detected(r) for r in nonpe_mal), len(nonpe_mal))},
    }

    # ---- 按家族 ----
    per_family: list[dict[str, Any]] = []
    for fam in sorted({r["family"] for r in mal}):
        items = [r for r in mal if r["family"] == fam]
        cat = family_category(fam)
        years = [year_of(r["timestamp"]) for r in items]
        years = [y for y in years if y is not None]
        per_family.append({
            "family": fam,
            "total": len(items),
            "detected": sum(detected(r) for r in items),
            "pure": sum(1 for r in items if r["verdict"] == "malicious"),
            "detect_pct": _pct(sum(detected(r) for r in items), len(items)),
            "ci95": list(wilson(sum(detected(r) for r in items), len(items)) or []),
            "kinds": dict(Counter(r["kind"] for r in items)),
            "timestamp_min": min((r["timestamp"] for r in items if r["timestamp"]), default=""),
            "timestamp_max": max((r["timestamp"] for r in items if r["timestamp"]), default=""),
            "timestamp_years": sorted(set(years)),
            "category": cat,
            "family_seen_exact_in_train": fam in train_family_set,
            "category_seen_in_train": category_seen_in_train(cat, train_families),
        })
    per_family.sort(key=lambda x: (x["detect_pct"] or 0.0, -x["total"]))

    # ---- 家族：exact seen vs unseen（wave6 基本全是新名字）；类目粗分组 ----
    exact_seen = [r for r in mal if r["family"] in train_family_set]
    exact_unseen = [r for r in mal if r["family"] not in train_family_set]
    family_seen_split = {
        "exact_name_seen": {"total": len(exact_seen), **rate(sum(detected(r) for r in exact_seen), len(exact_seen))},
        "exact_name_unseen": {"total": len(exact_unseen), **rate(sum(detected(r) for r in exact_unseen), len(exact_unseen))},
        "note": "family 列是来源分类（Da2dalus 仓库一级目录 / MalwareDatabase 包名），与训练集厂商家族名不同名；"
                "exact 分组在 wave6 上退化为「全部未见」",
    }
    cat_split: dict[str, Any] = {}
    for cat in sorted({family_category(r["family"]) for r in mal}):
        items = [r for r in mal if family_category(r["family"]) == cat]
        cat_split[cat] = {
            "total": len(items),
            "detected": sum(detected(r) for r in items),
            "pct": _pct(sum(detected(r) for r in items), len(items)),
            "seen_in_train_category_keywords": category_seen_in_train(cat, train_families),
        }

    # ---- 编译时间 ----
    era: dict[str, Any] = {}
    for bucket in (*ERA_BUCKETS, "无时间戳"):
        items = [r for r in mal if era_bucket(r["timestamp"]) == bucket]
        era[bucket] = {"total": len(items), **rate(sum(detected(r) for r in items), len(items))}
    era["2024-2026"]["explicit_zero"] = era["2024-2026"]["total"] == 0
    era["nonempty_timestamp_mal"] = sum(1 for r in mal if year_of(r["timestamp"]) is not None)
    era["missing_timestamp_mal"] = sum(1 for r in mal if year_of(r["timestamp"]) is None)

    # ---- 近重复 ----
    near_dup: list[dict[str, Any]] = []
    for r in mal:
        lk = leak.get(r["sha256"], {})
        if lk.get("near_duplicate_098"):
            near_dup.append({
                "sha256": r["sha256"], "family": r["family"], "kind": r["kind"],
                "score": r["score"], "verdict": r["verdict"],
                "top1_similarity": lk.get("top1_similarity"),
                "neighbor_families": lk.get("neighbor_families"),
            })
    # 近重复只对 PE 有效（非 PE 没有 PE 特征可投影）。主口径按 kind=exe/dll 计，
    # 逐样本的泄漏字段仍来自 eval_leak 同口径（valid_pe 由 PE 特征提取判定）。
    pe_kind = [r for r in mal if r["kind"] in ("exe", "dll")]
    pe_kind_valid = [r for r in pe_kind if leak.get(r["sha256"], {}).get("valid_pe")]
    pe_kind_unparsed = [r for r in pe_kind if not leak.get(r["sha256"], {}).get("valid_pe")]
    near_pe = [r for r in pe_kind_valid if leak[r["sha256"]].get("near_duplicate_098")]
    far_pe = [r for r in pe_kind_valid if not leak[r["sha256"]].get("near_duplicate_098")]
    non_pe_mal = [r for r in mal if r["kind"] not in ("exe", "dll")]
    near_dup_stats = {
        "definition": f"PE 特征 → 训练集 kNN gallery(8,433) top-1 相似度 ≥ {NEAR_DUP_SIM}",
        "error_rows": sum(1 for r in mal if leak.get(r["sha256"], {}).get("leak_error")),
        "pe_kind_mal": len(pe_kind),
        "pe_kind_valid": len(pe_kind_valid),
        "pe_kind_unparsed": len(pe_kind_unparsed),
        "non_pe_mal": len(non_pe_mal),
        "near_dup_mal": len(near_pe),
        "near_dup_rows": near_dup,
        "with_near_dup": {"total": len(near_pe), **rate(sum(detected(r) for r in near_pe), len(near_pe))},
        "stripped_near_dup": {
            "total": len(far_pe), **rate(sum(detected(r) for r in far_pe), len(far_pe)),
            "pure": sum(1 for r in far_pe if r["verdict"] == "malicious"),
        },
        "exact_sha_in_train": sum(1 for r in rows if leak.get(r["sha256"], {}).get("exact_in_train")),
        "top1_similarity_median_mal_pe": (
            percentile([leak[r["sha256"]]["top1_similarity"] for r in pe_kind_valid], 0.5)
            if pe_kind_valid else None
        ),
        "family_match_top1": sum(1 for r in pe_kind_valid if leak[r["sha256"]].get("family_match")),
    }

    # ---- 校准（分数分箱 × 实际恶意占比）----
    scored = [r for r in rows if r["score"] is not None]
    calibration: list[dict[str, Any]] = []
    for lo, hi in SCORE_BINS:
        items = [r for r in scored if lo <= float(r["score"]) < hi]
        n = len(items)
        nm = sum(1 for r in items if r["label"] == 1)
        nb = n - nm
        label = f"[{lo:.2f}, {min(hi, 1.0):.2f})"
        calibration.append({
            "bin": label,
            "n": n,
            "malicious": nm,
            "benign": nb,
            "actual_malicious_share_pct": _pct(nm, n),
            "malicious_detected_in_bin": sum(1 for r in items if r["label"] == 1 and detected(r)),
            "malicious_in_bin": nm,
        })
    calibration_bins = calibration

    mal_scores = [r["score"] for r in mal if r["score"] is not None]
    ben_scores = [r["score"] for r in ben if r["score"] is not None]
    calibration_summary = {
        "bins": calibration_bins,
        "malicious_score_stats": score_stats(mal_scores),
        "benign_score_stats": score_stats(ben_scores),
        "benign_n_note": f"良性只有 {len(ben)} 条（大型已签名安装包），校准曲线良性侧不具统计意义",
    }

    # ---- gap 对照 ----
    ref = reference_cohorts()
    gap: dict[str, Any] = {
        "wave6": {
            "mal_n": len(mal), "mal_detected": overall["malicious"]["detected"],
            "mal_detect_pct": overall["malicious"]["detect"]["pct"],
            "mal_ci95": overall["malicious"]["detect"]["ci95"],
            "pe_mal_pct": kind_split["pe_malicious"]["pct"],
            "pe_mal_n": kind_split["pe_malicious"]["n"],
            "non_pe_mal_pct": kind_split["non_pe_malicious"]["pct"],
            "non_pe_mal_n": kind_split["non_pe_malicious"]["n"],
            "ben_n": len(ben), "ben_fp": bc["malicious"],
            "ben_fp_pct": _pct(bc["malicious"], len(ben)),
        },
        "reference": ref,
    }
    ins = ref.get("in_sample", {})
    if ins.get("mal_detect_pct") is not None:
        gap["gap_vs_in_sample_pp"] = round((overall["malicious"]["detect"]["pct"] or 0.0) - ins["mal_detect_pct"], 2)
    clean = ref.get("clean_subset", {})
    if clean.get("pe", {}).get("pct") is not None:
        gap["gap_vs_clean_pe_pp"] = round((kind_split["pe_malicious"]["pct"] or 0.0) - clean["pe"]["pct"], 2)
    if clean.get("non_pe", {}).get("pct") is not None:
        gap["gap_vs_clean_non_pe_pp"] = round((kind_split["non_pe_malicious"]["pct"] or 0.0) - clean["non_pe"]["pct"], 2)

    # ---- 扫描元数据 ----
    scan_time_window = {
        "started": scan_meta.get("started"),
        "finished": scan_meta.get("finished"),
        "wall_seconds": scan_meta.get("wall_seconds"),
        "processes": scan_meta.get("processes"),
        "options": scan_meta.get("options"),
        "throughput_per_s": scan_meta.get("throughput_per_s"),
    }
    return {
        "meta": {
            "manifest": str(manifest_path.relative_to(ROOT)) if manifest_path.is_relative_to(ROOT) else str(manifest_path),
            "tag": tag,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "scan": scan_time_window,
            "engine": "生产默认融合（tree 0.8 / cnn 0.2；恶意 0.75 / 可疑 0.35），模型 frozen 未重训",
            "eval_read_cap_bytes": EVAL_READ_CAP,
            "production_cap_bytes": PRODUCTION_CAP,
            "options": options,
            "train_manifest": str(TRAIN_MANIFEST.relative_to(ROOT)),
            "train_total": len(train_rows),
            "train_malicious": sum(1 for r in train_rows if r["label"] == 1),
            "train_families": len(train_families),
        },
        "overall": overall,
        "by_kind": {"malicious": kind_mal, "benign": kind_ben, "split": kind_split},
        "family": {"per_family": per_family, "seen_split": family_seen_split, "category_split": cat_split},
        "era": era,
        "near_duplicate": near_dup_stats,
        "calibration": calibration_summary,
        "gap": gap,
        "big_files": big,
        "method_notes": [
            "检出 = verdict ∈ {malicious, suspicious}；纯恶意 = verdict == malicious。",
            "eval_manifest 逐样本只读前 32MiB 再 scan_bytes(size_hint=原始大小)，因此 >32MiB 的样本主表分数来自前缀；"
            "大文件另走生产 scan_file（256MiB cap）见 big_files。",
            "近重复 = PE 特征投到训练集 kNN gallery 的 top-1 相似度 ≥0.98；非 PE/特征提取失败不可比，单列。",
            "family 列是来源分类，不是厂商家族名；exact_name_seen 在 wave6 上为 0，类目关键词分组只作粗看。",
            "CI 为 Wilson 95%，n 很小时区间很宽，禁止外推。",
        ],
    }


# ------------------------------------------------------------------ 输出
def write_samples_csv(path: Path, rows: list[dict[str, Any]], leak: dict[str, dict[str, Any]],
                      train_families: list[str]) -> None:
    fields = [
        "sha256", "label", "kind", "family", "timestamp", "year", "era_bucket", "size",
        "verdict", "score", "tree", "cnn", "detection", "elapsed_ms",
        "valid_pe", "read_bytes_leak", "top1_similarity", "mal_ratio", "near_dup_098",
        "family_match_top1", "neighbor_families", "exact_in_train", "leak_error",
        "family_category", "category_seen_in_train", "main_truncated_by_read_cap",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for r in rows:
            lk = leak.get(r["sha256"], {})
            writer.writerow({
                "sha256": r["sha256"], "label": r["label"], "kind": r["kind"],
                "family": r["family"], "timestamp": r["timestamp"],
                "year": year_of(r["timestamp"]) or "",
                "era_bucket": era_bucket(r["timestamp"]),
                "size": r["size"], "verdict": r["verdict"], "score": r["score"],
                "tree": r["tree"], "cnn": r["cnn"], "detection": r["detection"],
                "elapsed_ms": r["elapsed_ms"],
                "valid_pe": lk.get("valid_pe", ""),
                "read_bytes_leak": lk.get("read_bytes", ""),
                "top1_similarity": lk.get("top1_similarity", ""),
                "mal_ratio": lk.get("mal_ratio", ""),
                "near_dup_098": lk.get("near_duplicate_098", ""),
                "family_match_top1": lk.get("family_match", ""),
                "neighbor_families": "|".join(lk.get("neighbor_families") or []),
                "exact_in_train": lk.get("exact_in_train", ""),
                "leak_error": lk.get("leak_error", ""),
                "family_category": family_category(r["family"]),
                "category_seen_in_train": category_seen_in_train(family_category(r["family"]), train_families),
                "main_truncated_by_read_cap": r["size"] > EVAL_READ_CAP,
            })


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--manifest", default=str(CORPUS / "manifest_wave6.csv"))
    ap.add_argument("--tag", default="wave6_fresh")
    ap.add_argument("--processes", type=int, default=6)
    ap.add_argument("--outdir", default=str(REPORTS / "heldout_v8"))
    ap.add_argument("--no-knn", dest="knn", action="store_false", default=False,
                    help="扫描时关闭检索增强（评估基线，默认关闭）")
    ap.add_argument("--cache", dest="cache", action="store_true", default=False,
                    help="允许磁盘缓存（默认关闭）")
    ap.add_argument("--no-scan", action="store_true", help="不补跑扫描，只复用已有分数 CSV")
    ap.add_argument("--force-scan", action="store_true", help="强制重跑 eval_manifest")
    ap.add_argument("--no-leak", action="store_true", help="跳过近重复分析")
    ap.add_argument("--no-big-scan", action="store_true", help="跳过 >100MiB 大文件生产路径扫描")
    args = ap.parse_args()

    manifest_path = Path(args.manifest)
    if not manifest_path.is_absolute():
        manifest_path = ROOT / manifest_path
    outdir = Path(args.outdir)
    if not outdir.is_absolute():
        outdir = ROOT / outdir

    manifest_rows = read_manifest(manifest_path)
    print(f"[heldout] {manifest_path.name}: {len(manifest_rows)} 条", flush=True)

    scores_path, scan_json_path = ensure_scores(args)
    score_rows = read_csv(scores_path)
    scan_meta: dict[str, Any] = {}
    if scan_json_path.exists():
        scan_meta = json.loads(scan_json_path.read_text(encoding="utf-8"))
        # eval_manifest 不写起止时间，用文件时间戳当窗口边界（诚实标注）
        mtime = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(scan_json_path.stat().st_mtime))
        scan_meta["started"] = scan_meta.get("started", f"(未记录；文件 mtime {mtime})")
        scan_meta["finished"] = scan_meta.get("finished", mtime)

    # 逐样本合并：以 manifest 为主键，分数取 eval_manifest 输出
    scores = {r["sha256"]: r for r in score_rows}
    rows: list[dict[str, Any]] = []
    for m in manifest_rows:
        s = scores.get(m["sha256"], {})
        rows.append({
            "sha256": m["sha256"], "label": m["label"], "kind": m["kind"],
            "family": m["family"], "timestamp": m["timestamp"], "size": m["size"],
            "locator": m["locator"],
            "verdict": s.get("verdict", "error"), "score": s.get("score"),
            "tree": s.get("tree"), "cnn": s.get("cnn"), "vision": s.get("vision"),
            "detection": s.get("detection", ""), "elapsed_ms": s.get("elapsed_ms"),
        })
    missing = sum(1 for r in rows if r["verdict"] == "error" and r["score"] is None)
    if missing:
        print(f"[warn] {missing} 条在分数 CSV 中缺失或 error", flush=True)

    if args.no_leak:
        leak = {r["sha256"]: {} for r in rows}
    else:
        print("[heldout] 近重复泄漏分析（PE 特征 → 训练集 kNN gallery）", flush=True)
        leak = leak_pass(manifest_rows)

    big: dict[str, Any] = {"files": [], "skipped": args.no_big_scan}
    if not args.no_big_scan:
        big = big_file_scan(manifest_rows, knn=args.knn, cache=args.cache)

    options = {
        "scan_knn": args.knn,
        "scan_cache": args.cache,
        "leak": not args.no_leak,
        "big_scan": not args.no_big_scan,
        "near_dup_sim": NEAR_DUP_SIM,
    }
    summary = build_summary(rows, leak, manifest_path, args.tag, scan_meta, big, options)
    train_families = sorted({r["family"] for r in read_manifest(TRAIN_MANIFEST)})

    samples_csv = outdir / f"{args.tag}_samples.csv"
    summary_json = outdir / f"{args.tag}_summary.json"
    big_json = outdir / f"{args.tag}_bigfiles.json"
    write_samples_csv(samples_csv, rows, leak, train_families)
    write_json(summary_json, summary)
    write_json(big_json, big)

    # ---- 控制台摘要 ----
    o = summary["overall"]
    m, b = o["malicious"], o["benign"]
    print()
    print("=" * 72)
    print(f"[恶意] {m['total']} 条：检出 {m['detected']} = {m['detect']['pct']}%  "
          f"(95%CI {m['detect']['ci95'][0]}–{m['detect']['ci95'][1]}%)  纯恶意 {m['pure']['pct']}%")
    print(f"       PE {summary['by_kind']['split']['pe_malicious']['n']} 条 → "
          f"{summary['by_kind']['split']['pe_malicious']['k']} ({summary['by_kind']['split']['pe_malicious']['pct']}%)"
          f" / 非 PE {summary['by_kind']['split']['non_pe_malicious']['n']} 条 → "
          f"{summary['by_kind']['split']['non_pe_malicious']['k']} ({summary['by_kind']['split']['non_pe_malicious']['pct']}%)")
    print(f"[良性] {b['total']} 条：硬误报 {b['fp']['k']} ({b['fp']['pct']}%) / 可疑 {b['suspicious']}")
    nd = summary["near_duplicate"]
    print(f"[近重复] 恶意 PE {nd['pe_kind_valid']} 条中 {nd['near_dup_mal']} 条 top-1≥0.98；"
          f"剔除后 {nd['stripped_near_dup']['k']}/{nd['stripped_near_dup']['n']} = "
          f"{nd['stripped_near_dup']['pct']}%")
    print(f"[时间] 2024-2026 恶意 = {summary['era'].get('2024-2026', {}).get('total', 0)} 条；"
          f"无时间戳 = {summary['era']['missing_timestamp_mal']}")
    for f in summary["big_files"]["files"]:
        print(f"[大文件] {f.get('name')}: {f.get('verdict')} score={f.get('score')} "
              f"elapsed={f.get('elapsed_ms')}ms peak={f.get('peak_rss_mb')}MB "
              f"truncated={f.get('truncated')} auth={f.get('authenticode_status')} "
              f"sha_match={f.get('sha256_match_manifest')} err={f.get('error')}")
    print(f"[输出] {samples_csv}")
    print(f"[输出] {summary_json}")
    print(f"[输出] {big_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

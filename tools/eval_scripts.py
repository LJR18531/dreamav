"""Evaluate the standalone script detection chain on real malicious/benign scripts.

Usage (from the project root):

    .venv\\Scripts\\python.exe -X utf8 tools\\eval_scripts.py
    .venv\\Scripts\\python.exe -X utf8 tools\\eval_scripts.py --skip-engine-impact

What it does
------------
1. Loads the known-malicious script set:
   * 40 x ``data/raw/wave5/Trojan.Script.ServiceRestart/*.bat`` (service watchdog)
   * 12 x ``kind=script`` rows from ``data/corpus/manifest_wave6.csv``
     (js/vbs/bat/hta; one of them is actually a PE renamed .bat and is reported
     as ``applicable=False``, not faked into the recall number)
   * an **extended** set kept out of the primary number: wave5 Trojan.VBS.Loader
     and the silerfox wave2 script droppers (6 files) - useful as a small
     generalization check because the rules were designed on the 52 above.
2. Loads ``data/corpus/manifest_benign_scripts.csv`` (collected from the local
   Windows installation by ``tools/harvest_benign_scripts.py``).
3. Reports real recall / false positives with Wilson 95% confidence intervals,
   per-rule hit rates, single-rule vs evidence-combination comparison, rule
   ablations, misses with causes, latency, and an estimate of what would
   happen if the chain were wired into the engine for the existing benign
   corpora (only script-extension files are affected).

Outputs
-------
    data/raw/benign_scripts/_eval_scripts.json
    data/raw/benign_scripts/_eval_report.md

No test file is modified; a missed malicious sample stays missed in the report.
"""

from __future__ import annotations

import argparse
import csv
import glob
import json
import math
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from dreamav.scan.scripts import (  # noqa: E402
    MALICIOUS_THRESHOLD,
    SCORE_CAP,
    SCRIPT_EXTENSIONS,
    SIGNAL_FAMILIES,
    SIGNAL_ROLES,
    SIGNAL_WEIGHTS,
    SUSPICIOUS_THRESHOLD,
    analyze,
    analyze_file,
    combine_evidence,
)

BENIGN_MANIFEST = PROJECT_ROOT / "data" / "corpus" / "manifest_benign_scripts.csv"
WAVE5_BATS = PROJECT_ROOT / "data" / "raw" / "wave5" / "Trojan.Script.ServiceRestart"
WAVE5_VBS_LOADER = PROJECT_ROOT / "data" / "raw" / "wave5" / "Trojan.VBS.Loader"
WAVE6_MANIFEST = PROJECT_ROOT / "data" / "corpus" / "manifest_wave6.csv"
SILERFOX_EVIDENCE = PROJECT_ROOT / "data" / "raw" / "silerfox" / "_evidence"
OUT_DIR = PROJECT_ROOT / "data" / "raw" / "benign_scripts"
ENGINE_BENIGN_MANIFESTS = [
    PROJECT_ROOT / "data" / "corpus" / "manifest.csv",
    PROJECT_ROOT / "data" / "corpus" / "manifest_unseen_benign.csv",
    PROJECT_ROOT / "data" / "corpus" / "manifest_extra.csv",
]


# ---------------------------------------------------------------------------
# data loading
# ---------------------------------------------------------------------------

def _kind_of(path: str) -> str:
    suffix = Path(path).suffix.lower()
    return {
        ".bat": "bat", ".cmd": "bat", ".ps1": "ps1",
        ".vbs": "vbs", ".vbe": "vbs", ".js": "js", ".jse": "js",
        ".wsf": "wsf", ".hta": "hta",
    }.get(suffix, suffix.lstrip(".") or "other")


def load_malicious() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (primary 52, extended out-of-primary set)."""
    primary: list[dict[str, Any]] = []
    for path in sorted(WAVE5_BATS.glob("*.bat")):
        primary.append({
            "path": str(path),
            "family": "Trojan.Script.ServiceRestart",
            "kind": "bat",
            "source": "wave5",
        })
    with WAVE6_MANIFEST.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row.get("kind") != "script":
                continue
            locator = row.get("locator", "")
            primary.append({
                "path": locator,
                "family": row.get("family", ""),
                "kind": _kind_of(locator),
                "source": "wave6",
                "sha256": row.get("sha256", ""),
            })
    extended: list[dict[str, Any]] = []
    for path in sorted(WAVE5_VBS_LOADER.glob("*.vbs")):
        extended.append({
            "path": str(path),
            "family": "Trojan.VBS.Loader",
            "kind": "vbs",
            "source": "wave5-extra",
        })
    silerfox_files = [
        SILERFOX_EVIDENCE / "wave2" / "startup.vbs",
        SILERFOX_EVIDENCE / "wave2" / "startup2.vbs",
        SILERFOX_EVIDENCE / "wave2" / "startupdata.vbs",
        SILERFOX_EVIDENCE / "wave2" / "launcher_advanceddata.vbs",
        SILERFOX_EVIDENCE / "wave2" / "persistence_installerdata.vbs",
        SILERFOX_EVIDENCE / "msi_embedded_init.vbs",
    ]
    for path in silerfox_files:
        if path.is_file():
            extended.append({
                "path": str(path),
                "family": "silerfox.wave2",
                "kind": "vbs",
                "source": "silerfox-evidence",
            })
    return primary, extended


def load_benign() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not BENIGN_MANIFEST.is_file():
        return rows
    with BENIGN_MANIFEST.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            rows.append({
                "path": row.get("locator", ""),
                "family": row.get("family", "benign") or "benign",
                "kind": _kind_of(row.get("locator", "")),
                "source": "benign-scripts",
                "sha256": row.get("sha256", ""),
            })
    return rows


def load_engine_benign() -> list[dict[str, Any]]:
    """script-extension files inside the existing benign corpora (engine impact)."""
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for manifest in ENGINE_BENIGN_MANIFESTS:
        if not manifest.is_file():
            continue
        with manifest.open(encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                if str(row.get("label")) != "0":
                    continue
                locator = row.get("locator", "")
                if "::" in locator or Path(locator).suffix.lower() not in SCRIPT_EXTENSIONS:
                    continue
                if locator in seen:
                    continue
                seen.add(locator)
                found.append({
                    "path": locator,
                    "family": row.get("family", "benign") or "benign",
                    "kind": _kind_of(locator),
                    "source": manifest.name,
                })
    return found


# ---------------------------------------------------------------------------
# evaluation
# ---------------------------------------------------------------------------

def wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval 95% (small-sample safe)."""
    if total <= 0:
        return 0.0, 1.0
    p = successes / total
    denom = 1.0 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    margin = z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total) / denom
    return max(0.0, centre - margin), min(1.0, centre + margin)


def evaluate_items(items: list[dict[str, Any]], label: str = "") -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    total = len(items)
    for index, item in enumerate(items, 1):
        path = item["path"]
        file_path = Path(path)
        started = time.perf_counter()
        if file_path.is_file():
            try:
                data = file_path.read_bytes()
            except OSError as exc:
                results.append({**item, "error": f"read: {exc}", "score": 0.0,
                                "applicable": False, "signals": [], "reasons": [],
                                "elapsed_ms": (time.perf_counter() - started) * 1000})
                continue
            analyze_started = time.perf_counter()
            result = analyze(data, path)
            analyze_ms = (time.perf_counter() - analyze_started) * 1000
        else:
            results.append({**item, "error": "missing", "score": 0.0,
                            "applicable": False, "signals": [], "reasons": [],
                            "elapsed_ms": (time.perf_counter() - started) * 1000})
            continue
        elapsed = (time.perf_counter() - started) * 1000
        results.append({
            **item,
            "size": len(data),
            "score": result.score,
            "applicable": result.applicable,
            "kind_detected": result.kind,
            "signals": result.signals,
            "reasons": result.reasons,
            "evidence": result.evidence,
            "elapsed_ms": round(elapsed, 4),
            "analyze_ms": round(analyze_ms, 4),
            "suspicious": bool(result.applicable and result.score >= SUSPICIOUS_THRESHOLD),
        })
        if total and index % 100 == 0:
            _log(f"{label or 'set'}: {index}/{total}")
    return results


def signal_hits(items: list[dict[str, Any]]) -> Counter:
    counter: Counter = Counter()
    for item in items:
        for signal in item.get("signals", []):
            counter[signal] += 1
    return counter


def standalone_score(evidence: list[dict[str, Any]], only_ids: Iterable[str]) -> float:
    wanted = set(only_ids)
    subset = [item for item in evidence if item["id"] in wanted]
    return combine_evidence(subset)


def ablated_score(evidence: list[dict[str, Any]], drop_id: str) -> float:
    subset = [item for item in evidence if item["id"] != drop_id]
    return combine_evidence(subset)


def summarize_set(name: str, items: list[dict[str, Any]]) -> dict[str, Any]:
    applicable = [item for item in items if item.get("applicable")]
    suspicious = [item for item in applicable if item["score"] >= SUSPICIOUS_THRESHOLD]
    missing = [item for item in items if item.get("error") == "missing"]
    not_applicable = [item for item in items if not item.get("applicable") and not item.get("error")]
    by_kind_total = Counter(item["kind"] for item in applicable)
    by_kind_hit = Counter(item["kind"] for item in suspicious)
    by_family_total = Counter(item.get("family", "") for item in applicable)
    by_family_hit = Counter(item.get("family", "") for item in suspicious)
    low, high = wilson_ci(len(suspicious), len(applicable))
    return {
        "name": name,
        "total": len(items),
        "applicable": len(applicable),
        "missing_files": len(missing),
        "not_applicable": len(not_applicable),
        "not_applicable_items": [
            {"path": item["path"], "kind": item.get("kind"), "reason": (item.get("reasons") or [""])[0]}
            for item in not_applicable
        ],
        "suspicious": len(suspicious),
        "recall": (len(suspicious) / len(applicable)) if applicable else 0.0,
        "recall_ci95": [round(low, 4), round(high, 4)],
        "by_kind_total": dict(by_kind_total),
        "by_kind_hit": dict(by_kind_hit),
        "by_family_total": dict(by_family_total),
        "by_family_hit": dict(by_family_hit),
        "not_applicable_count": len(not_applicable),
    }


def summarize_benign(name: str, items: list[dict[str, Any]]) -> dict[str, Any]:
    applicable = [item for item in items if item.get("applicable")]
    false_positives = [item for item in applicable if item["score"] >= SUSPICIOUS_THRESHOLD]
    missing = [item for item in items if item.get("error") == "missing"]
    low, high = wilson_ci(len(false_positives), len(applicable))
    by_kind_total = Counter(item["kind"] for item in applicable)
    by_kind_fp = Counter(item["kind"] for item in false_positives)
    return {
        "name": name,
        "total": len(items),
        "applicable": len(applicable),
        "missing_files": len(missing),
        "false_positives": len(false_positives),
        "fp_rate": (len(false_positives) / len(applicable)) if applicable else 0.0,
        "fp_rate_ci95": [round(low, 4), round(high, 4)],
        "by_kind_total": dict(by_kind_total),
        "by_kind_fp": dict(by_kind_fp),
        "fp_items": [
            {
                "path": item["path"],
                "kind": item["kind"],
                "score": item["score"],
                "signals": item["signals"],
                "reasons": item["reasons"][:6],
            }
            for item in sorted(false_positives, key=lambda x: -x["score"])
        ],
    }


def single_rule_table(
    malicious: list[dict[str, Any]], benign: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    mal_applicable = [item for item in malicious if item.get("applicable")]
    ben_applicable = [item for item in benign if item.get("applicable")]
    mal_hits = signal_hits(mal_applicable)
    ben_hits = signal_hits(ben_applicable)
    rows: list[dict[str, Any]] = []
    for signal, weight in sorted(SIGNAL_WEIGHTS.items(), key=lambda kv: (-kv[1], kv[0])):
        standalone_recall = sum(
            1 for item in mal_applicable
            if any(s == signal for s in item["signals"])
            and standalone_score(item["evidence"], [signal]) >= SUSPICIOUS_THRESHOLD
        )
        standalone_fp = sum(
            1 for item in ben_applicable
            if any(s == signal for s in item["signals"])
            and standalone_score(item["evidence"], [signal]) >= SUSPICIOUS_THRESHOLD
        )
        rows.append({
            "signal": signal,
            "family": SIGNAL_FAMILIES.get(signal, ""),
            "role": SIGNAL_ROLES.get(signal, ""),
            "weight": weight,
            "mal_hits": mal_hits.get(signal, 0),
            "mal_hit_rate": (mal_hits.get(signal, 0) / len(mal_applicable)) if mal_applicable else 0.0,
            "benign_hits": ben_hits.get(signal, 0),
            "benign_hit_rate": (ben_hits.get(signal, 0) / len(ben_applicable)) if ben_applicable else 0.0,
            "standalone_recall": standalone_recall,
            "standalone_fp": standalone_fp,
        })
    return rows


def ablation_table(
    malicious: list[dict[str, Any]], benign: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    mal_applicable = [item for item in malicious if item.get("applicable")]
    ben_applicable = [item for item in benign if item.get("applicable")]
    base_mal = sum(1 for item in mal_applicable if item["score"] >= SUSPICIOUS_THRESHOLD)
    base_ben = sum(1 for item in ben_applicable if item["score"] >= SUSPICIOUS_THRESHOLD)
    rows: list[dict[str, Any]] = []
    for signal in SIGNAL_WEIGHTS:
        if not any(signal in item["signals"] for item in mal_applicable):
            continue
        mal_after = sum(
            1 for item in mal_applicable
            if ablated_score(item["evidence"], signal) >= SUSPICIOUS_THRESHOLD
        )
        ben_after = sum(
            1 for item in ben_applicable
            if ablated_score(item["evidence"], signal) >= SUSPICIOUS_THRESHOLD
        )
        rows.append({
            "signal": signal,
            "recall_without": mal_after,
            "recall_loss": base_mal - mal_after,
            "fp_without": ben_after,
            "fp_delta": base_ben - ben_after,
        })
    rows.sort(key=lambda row: (-row["recall_loss"], row["signal"]))
    return rows


def latency_stats(items: list[dict[str, Any]], kind_filter: str | None = None) -> dict[str, Any]:
    values = [
        item["analyze_ms"] for item in items
        if item.get("analyze_ms") is not None and (kind_filter is None or item["kind"] == kind_filter)
    ]
    if not values:
        return {}
    values.sort()
    return {
        "n": len(values),
        "mean_ms": round(statistics.mean(values), 4),
        "median_ms": round(statistics.median(values), 4),
        "p95_ms": round(values[min(len(values) - 1, int(len(values) * 0.95))], 4),
        "max_ms": round(max(values), 4),
    }


def fmt_pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def build_markdown(report: dict[str, Any]) -> str:
    primary = report["primary"]
    benign = report["benign"]
    lines: list[str] = []
    ap = lines.append
    ap("# Script chain evaluation (auto-generated)")
    ap("")
    ap(f"Generated: `{report['generated_at_utc']}`  ")
    ap(f"Host: `{report['hostname']}`  ")
    ap(f"Thresholds: suspicious >= {SUSPICIOUS_THRESHOLD}, malicious >= {MALICIOUS_THRESHOLD}; "
       f"script chain cap = {SCORE_CAP}")
    ap("")
    ap("## Malicious recall")
    ap("")
    ap("| set | applicable | detected suspicious | recall | Wilson 95% CI | not applicable |")
    ap("|---|---|---|---|---|---|")
    for block in report["malicious_sets"]:
        ap(f"| {block['name']} | {block['applicable']} | {block['suspicious']} | "
           f"{fmt_pct(block['recall'])} | {fmt_pct(block['recall_ci95'][0])} - {fmt_pct(block['recall_ci95'][1])} | "
           f"{block['not_applicable']} |")
    ap("")
    ap("By kind (primary set):")
    ap("")
    ap("| kind | detected / applicable |")
    ap("|---|---|")
    for kind, total in sorted(primary["by_kind_total"].items()):
        ap(f"| {kind} | {primary['by_kind_hit'].get(kind, 0)} / {total} |")
    ap("")
    if primary["not_applicable_items"]:
        ap("Not applicable (excluded from recall, not counted as fake hits):")
        ap("")
        for item in primary["not_applicable_items"]:
            ap(f"- `{Path(item['path']).name}` ({item['kind']}): {item['reason']}")
        ap("")
    ap("## Benign false positives")
    ap("")
    ap("| set | applicable | false positives | FP rate | Wilson 95% CI |")
    ap("|---|---|---|---|---|")
    for block in report["benign_sets"]:
        ap(f"| {block['name']} | {block['applicable']} | {block['false_positives']} | "
           f"{fmt_pct(block['fp_rate'])} | {fmt_pct(block['fp_rate_ci95'][0])} - {fmt_pct(block['fp_rate_ci95'][1])} |")
    ap("")
    if benign["fp_items"]:
        ap("False-positive candidates (score >= threshold):")
        ap("")
        for item in benign["fp_items"][:30]:
            ap(f"- `{Path(item['path']).name}` score={item['score']:.3f} "
               f"[{', '.join(item['signals'][:6])}]")
        ap("")
    ap("## Per-rule hit rates")
    ap("")
    ap("| signal | weight | role | mal hits | benign hits | standalone recall | standalone FP |")
    ap("|---|---|---|---|---|---|---|")
    for row in report["rules"]:
        ap(f"| `{row['signal']}` | {row['weight']:.2f} | {row['role']} | "
           f"{row['mal_hits']} ({fmt_pct(row['mal_hit_rate'])}) | {row['benign_hits']} | "
           f"{row['standalone_recall']} | {row['standalone_fp']} |")
    ap("")
    ap("## Combination vs single rule")
    ap("")
    perf = report["combination_vs_single"]
    ap(f"- Full combination: recall {perf['full_recall']}/{perf['mal_applicable']} "
       f"({fmt_pct(perf['full_recall_rate'])}), benign FP {perf['full_fp']}/{perf['benign_applicable']}.")
    ap(f"- Best single rule alone: recall {perf['best_single_recall']}/{perf['mal_applicable']} "
       f"(`{perf['best_single_signal']}`).")
    ap(f"- Malicious items that need more than one signal to cross the threshold: "
       f"{perf['multi_signal_required']}/{perf['mal_detected']} detected items.")
    ap(f"- Benign items whose score would reach suspicious with a single rule alone: "
       f"{perf['single_rule_only_fp']}.")
    ap("")
    ap("## Rule ablation (drop one rule, recompute)")
    ap("")
    ap("| dropped signal | recall without | recall loss | FP without |")
    ap("|---|---|---|---|")
    for row in report["ablation"][:20]:
        ap(f"| `{row['signal']}` | {row['recall_without']} | {row['recall_loss']} | {row['fp_without']} |")
    ap("")
    ap("## Misses / non-suspicious malicious items")
    ap("")
    if report["misses"]:
        for item in report["misses"]:
            ap(f"- `{Path(item['path']).name}` score={item['score']:.3f} "
               f"signals={item['signals']} — {item.get('miss_reason', '')}")
    else:
        ap("None.")
    ap("")
    ap("## Latency")
    ap("")
    ap("| set | n | mean ms | median ms | p95 ms | max ms |")
    ap("|---|---|---|---|---|---|")
    for name, stats in report["latency"].items():
        if stats:
            ap(f"| {name} | {stats['n']} | {stats['mean_ms']} | {stats['median_ms']} | "
               f"{stats['p95_ms']} | {stats['max_ms']} |")
    ap("")
    ap("## Engine impact estimate (existing benign corpora)")
    ap("")
    impact = report["engine_impact"]
    ap(f"- Repo benign rows with script extensions (deduplicated locators): {impact['script_extension_rows']}")
    ap(f"- Existing & readable: {impact['readable']}; would be added as suspicious: {impact['suspicious']}")
    if impact["suspicious_items"]:
        for item in impact["suspicious_items"][:10]:
            ap(f"  - `{item['path']}` score={item['score']:.3f} {item['signals'][:5]}")
    ap("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-engine-impact", action="store_true")
    parser.add_argument("--out-json", type=Path, default=OUT_DIR / "_eval_scripts.json")
    parser.add_argument("--out-md", type=Path, default=OUT_DIR / "_eval_report.md")
    args = parser.parse_args(argv)

    _log("loading data ...")
    mal_primary, mal_extended = load_malicious()
    benign_items = load_benign()
    if not benign_items:
        _log("WARNING: benign manifest missing; run tools/harvest_benign_scripts.py first")

    _log(f"malicious primary={len(mal_primary)} extended={len(mal_extended)} benign={len(benign_items)}")
    mal_primary_res = evaluate_items(mal_primary, "malicious-primary")
    mal_extended_res = evaluate_items(mal_extended, "malicious-extended")
    benign_res = evaluate_items(benign_items, "benign")

    mal_sets = [
        summarize_set("primary (40 BAT + 12 wave6)", mal_primary_res),
        summarize_set("extended (VBS loader + silerfox wave2)", mal_extended_res),
    ]
    benign_summary = summarize_benign("benign scripts (local harvest)", benign_res)

    rules = single_rule_table(mal_primary_res, benign_res)
    ablation = ablation_table(mal_primary_res, benign_res)

    mal_applicable = [item for item in mal_primary_res if item.get("applicable")]
    mal_detected = [item for item in mal_applicable if item["score"] >= SUSPICIOUS_THRESHOLD]
    ben_applicable = [item for item in benign_res if item.get("applicable")]
    full_fp = sum(1 for item in ben_applicable if item["score"] >= SUSPICIOUS_THRESHOLD)
    best_single = max(rules, key=lambda row: row["standalone_recall"]) if rules else None
    multi_signal_required = sum(
        1 for item in mal_detected
        if sum(1 for ev in item["evidence"] if ev["role"] == "primary") > 1
        or len(item["signals"]) > 1
    )
    single_rule_only_fp = sum(
        1 for item in ben_applicable
        if any(
            standalone_score(item["evidence"], [signal]) >= SUSPICIOUS_THRESHOLD
            for signal in item["signals"]
        )
    )
    best_single_item = best_single["signal"] if best_single else ""
    best_single_score = None
    if best_single_item:
        best_single_score = best_single["standalone_recall"]

    misses = []
    for item in mal_applicable:
        if item["score"] >= SUSPICIOUS_THRESHOLD:
            continue
        primaries = [ev for ev in item["evidence"] if ev["role"] == "primary"]
        supports = [ev for ev in item["evidence"] if ev["role"] == "support"]
        if not item["signals"]:
            reason = "没有任何规则命中（该样本的行为不在当前规则覆盖范围内）"
        elif not primaries:
            reason = f"只命中 {len(supports)} 条 support 规则，按设计不会单独提分"
        else:
            reason = (f"命中 {len(primaries)} 条主证据，组合分 {item['score']:.3f} 仍低于阈值"
                      f"（主证据权重不足）")
        misses.append({
            "path": item["path"],
            "family": item.get("family"),
            "kind": item["kind"],
            "score": item["score"],
            "signals": item["signals"],
            "miss_reason": reason,
        })

    latency = {
        "malicious primary": latency_stats(mal_primary_res),
        "malicious 160B BAT": latency_stats([
            item for item in mal_primary_res
            if item.get("size", 0) <= 200 and item.get("kind") == "bat"
        ]),
        "malicious large (>100KB)": latency_stats([
            item for item in mal_primary_res if item.get("size", 0) > 100 * 1024
        ]),
        "benign scripts": latency_stats(benign_res),
        "benign ps1": latency_stats(benign_res, "ps1"),
        "benign bat": latency_stats(benign_res, "bat"),
        "benign js": latency_stats(benign_res, "js"),
    }

    engine_impact: dict[str, Any] = {
        "script_extension_rows": 0,
        "readable": 0,
        "suspicious": 0,
        "suspicious_items": [],
    }
    if not args.skip_engine_impact:
        engine_items = load_engine_benign()
        engine_impact["script_extension_rows"] = len(engine_items)
        if engine_items:
            engine_res = evaluate_items(engine_items)
            engine_impact["readable"] = sum(1 for item in engine_res if item.get("applicable"))
            engine_impact["suspicious"] = sum(
                1 for item in engine_res if item.get("suspicious")
            )
            engine_impact["suspicious_items"] = [
                {"path": item["path"], "score": item["score"], "signals": item["signals"]}
                for item in engine_res if item.get("suspicious")
            ]

    report: dict[str, Any] = {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "hostname": __import__("os").environ.get("COMPUTERNAME", ""),
        "thresholds": {
            "suspicious": SUSPICIOUS_THRESHOLD,
            "malicious": MALICIOUS_THRESHOLD,
            "script_cap": SCORE_CAP,
        },
        "primary": mal_sets[0],
        "malicious_sets": mal_sets,
        "benign": benign_summary,
        "benign_sets": [benign_summary],
        "rules": rules,
        "ablation": ablation,
        "combination_vs_single": {
            "mal_applicable": len(mal_applicable),
            "mal_detected": len(mal_detected),
            "full_recall": len(mal_detected),
            "full_recall_rate": (len(mal_detected) / len(mal_applicable)) if mal_applicable else 0.0,
            "benign_applicable": len(ben_applicable),
            "full_fp": full_fp,
            "best_single_signal": best_single_item,
            "best_single_recall": best_single_score if best_single_score is not None else 0,
            "multi_signal_required": multi_signal_required,
            "single_rule_only_fp": single_rule_only_fp,
        },
        "misses": misses,
        "latency": latency,
        "engine_impact": engine_impact,
        "detection_details": {
            "primary": [
                {
                    "path": item["path"],
                    "family": item.get("family"),
                    "kind": item["kind"],
                    "size": item.get("size"),
                    "score": item["score"],
                    "applicable": item.get("applicable"),
                    "signals": item["signals"],
                    "elapsed_ms": item.get("elapsed_ms"),
                    "error": item.get("error"),
                }
                for item in mal_primary_res
            ],
            "extended": [
                {
                    "path": item["path"],
                    "family": item.get("family"),
                    "score": item["score"],
                    "signals": item["signals"],
                }
                for item in mal_extended_res
            ],
        },
    }

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    markdown = build_markdown(report)
    args.out_md.write_text(markdown, encoding="utf-8")

    _log(f"primary recall: {len(mal_detected)}/{len(mal_applicable)} "
         f"({fmt_pct(report['primary']['recall'])})")
    _log(f"benign FP: {benign_summary['false_positives']}/{benign_summary['applicable']} "
         f"({fmt_pct(benign_summary['fp_rate'])})")
    _log(f"latency: {json.dumps(latency, ensure_ascii=False)}")
    _log(f"wrote {args.out_json}")
    _log(f"wrote {args.out_md}")
    return 0


def _log(message: str) -> None:
    print(f"[eval-scripts] {message}", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())

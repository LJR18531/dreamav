"""FpGuard 实测：干净良性误报下降 + 恶意召回零损失 + --deep 场景。

这个脚本是 ``dreamav/scan/fpguard.py`` 的一键复现工具，走**真实引擎**（生产配置：
tree 0.8 / cnn 0.2，恶意 0.75 / 可疑 0.35），把 fpguard 的建议叠加到引擎结果上，
对比「加规则前 / 加规则后」。规则本身不使用分数分布做选择。

三组数据
--------
1. ``--set benign``：13,397 条模型没见过的干净良性
   （``data/reports/manifest_scores_unseen_benign.csv``，lead 的 V8 审计）。
   默认只复扫其中 73 条非 clean 的行（fpguard 只可能改 malicious 判定，clean 行
   不可能因此变化；73 条复扫结果会与 CSV 基线逐条核对）。``--benign-all`` 全量复扫。
2. ``--set mal``：``data/corpus/manifest.csv`` 里 label=1 的 1,946 条语料恶意。
3. ``--set wave6``：``data/corpus/manifest_wave6.csv``（144 恶意 = 132 PE + 12 脚本，
   另 2 条大型良性安装器）。

``--deep``：深度扫描（``vision.deep_weight=0.25`` 的视觉分支 + kNN 检索证据），
对应 CLI ``scan --deep``，用于验证「分数被抬高后 fpguard 是否仍然只降级、不放行」。

用法
----
    .venv\\Scripts\\python.exe tools\\eval_fp.py --set all
    .venv\\Scripts\\python.exe tools\\eval_fp.py --set benign --deep --benign-all
    .venv\\Scripts\\python.exe tools\\eval_fp.py --set mal --limit 50

输出
----
    data/reports/fpguard_benign.json
    data/reports/fpguard_mal.json
    data/reports/fpguard_wave6.json
    （--deep 时文件名加 _deep 后缀）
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

REPORTS_DIR = PROJECT_ROOT / "data" / "reports"
BENIGN_CSV = REPORTS_DIR / "manifest_scores_unseen_benign.csv"
DEFAULT_MANIFEST = PROJECT_ROOT / "data" / "corpus" / "manifest.csv"
DEFAULT_WAVE6 = PROJECT_ROOT / "data" / "corpus" / "manifest_wave6.csv"
README_MAX_BYTES = 256 * 1024 * 1024

_ENGINE: Any = None
_WORKER: dict[str, Any] = {}
_FP_EVALUATE: Any = None


# ------------------------------------------------------------------ 工具
def _sha256_file(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def _engine_wiring_state() -> dict[str, Any]:
    """engine.py 是否已经接线 fpguard。

    接线后引擎输出的是「加规则后」的判定；本脚本会在 worker 里把 fpguard.evaluate
    临时替换成 no-op，拿到**未降级基线**，再对同一结果调用真实规则，从而在同一遍
    扫描里得到严格可比的「加规则前 / 加规则后」。无需修改 engine.py。
    """
    try:
        text = (PROJECT_ROOT / "dreamav" / "scan" / "engine.py").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {"wired": False, "baseline_mode": "engine-without-fpguard"}
    wired = "fpguard" in text
    return {
        "wired": wired,
        "baseline_mode": "engine-fpguard-disabled(no-op monkeypatch)" if wired else "engine-without-fpguard",
    }


def _read_capped(path: Path, max_bytes: int = README_MAX_BYTES) -> bytes:
    with path.open("rb") as fh:
        return fh.read(max_bytes)


def _num(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------ worker
def _init_worker(opts: dict[str, Any]) -> None:
    global _ENGINE, _FP_EVALUATE
    from dreamav.config import load_config
    from dreamav.scan import fpguard as fpguard_module
    from dreamav.scan.engine import ScanEngine

    # 先抓真实规则，再把模块里的 evaluate 临时换成 no-op：
    # engine.py 在 scan_bytes 内部 `from .fpguard import evaluate`，因此扫描拿到的
    # 是「未降级基线」。扫描结束后 _scan_one 再用真实规则评估同一条结果。
    _FP_EVALUATE = fpguard_module.evaluate

    def _noop_evaluate(*_args: Any, **_kwargs: Any) -> Any:
        return fpguard_module.FpGuardResult(applied=False)

    fpguard_module.evaluate = _noop_evaluate

    cfg = load_config()
    cfg.set("cache.enabled", False)
    cfg.set("knn.enabled", bool(opts.get("knn")))
    if opts.get("deep"):
        cfg.set("fusion.vision_weight", float(cfg.get("vision.deep_weight", 0.25)))
    _ENGINE = ScanEngine(
        cfg,
        use_tree=True,
        use_cnn=True,
        use_yara=True,
        use_enzyme=True,
        use_vision=bool(opts.get("deep")),
    )
    _ENGINE._cache_write = False
    _WORKER.clear()
    _WORKER.update(opts)
    _WORKER["malicious_threshold"] = float(cfg.malicious_threshold)


def _scan_one(item: dict[str, Any]) -> dict[str, Any]:
    from dreamav.scan.fpguard import evaluate as _imported_evaluate

    # _FP_EVALUATE 是 worker 初始化时保存的真实函数；模块里的 evaluate 已被换成 no-op。
    real_evaluate = _FP_EVALUATE or _imported_evaluate

    row: dict[str, Any] = {
        "key": item["key"],
        "locator": item["locator"],
        "label": int(item.get("label", 1)),
        "family": item.get("family", ""),
        "kind": item.get("kind", ""),
        "baseline_verdict": item.get("baseline_verdict"),
        "baseline_score": item.get("baseline_score"),
    }
    started = time.perf_counter()
    try:
        if item["source"] == "file":
            data = _read_capped(Path(item["locator"]))
            size = item.get("size") or len(data)
        else:
            from dreamav.data.corpus import Sample, read_sample

            sample = Sample(
                sha256=item.get("sha256", ""),
                label=int(item.get("label", 1)),
                size=int(item.get("size", 0)),
                family=str(item.get("family", "")),
                kind=str(item.get("kind", "file")),
                locator=str(item["locator"]),
            )
            data = read_sample(sample, max_bytes=README_MAX_BYTES)
            size = int(item.get("size") or len(data))
        result = _ENGINE.scan_bytes(data, label=str(item["locator"]), size_hint=size)
    except Exception as exc:  # 读不出来/引擎异常都要计数，不能静默丢样本
        row.update(
            before_verdict="error",
            before_score=None,
            after_verdict="error",
            reason=f"{type(exc).__name__}: {exc}",
            guard={"applied": False, "rule": None, "reason": ""},
            elapsed_ms=round((time.perf_counter() - started) * 1000.0, 2),
        )
        return row

    before_verdict = result.verdict.value
    before_score = _num(result.score)
    guard = real_evaluate(
        result.factors,
        result.modern,
        result.engines,
        result.verdict,
        result.score,
        str(item["locator"]),
    )
    after_verdict = "suspicious" if guard.applied else before_verdict
    threshold = float(_WORKER.get("malicious_threshold", 0.75))
    after_score = min(before_score, threshold - 0.01) if (guard.applied and before_score is not None) else before_score

    modern = result.modern or {}
    sig = modern.get("signature") or {} if isinstance(modern, dict) else {}
    vi = modern.get("version_info") or {} if isinstance(modern, dict) else {}
    sections = [str(s.get("name") or "") for s in (result.factors.get("sections") or []) if isinstance(s, dict)]
    row.update(
        before_verdict=before_verdict,
        before_score=before_score,
        after_verdict=after_verdict,
        after_score=after_score,
        engines={k: v for k, v in (result.engines or {}).items() if k in ("tree", "cnn", "vision", "modern", "yara", "knn", "receptor", "openset")},
        sig_status=sig.get("status"),
        signer=sig.get("signer_subject") or sig.get("signer_org") or sig.get("signer"),
        company=vi.get("CompanyName"),
        product=vi.get("ProductName"),
        description=vi.get("FileDescription"),
        original_name=vi.get("OriginalFilename") or vi.get("OriginalFileName"),
        sections=sections,
        packer_hint=result.factors.get("packer_hint_sections") or [],
        is_signed=result.factors.get("is_signed"),
        valid_pe=result.factors.get("valid_pe"),
        detection=result.detection,
        yara=[h.get("rule") for h in (result.yara_hits or [])],
        reasons=list(result.reasons[:8]),
        guard={"applied": guard.applied, "cap": guard.cap, "rule": guard.rule, "reason": guard.reason},
        elapsed_ms=round((time.perf_counter() - started) * 1000.0, 2),
    )
    return row


def _scan_chunk(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [_scan_one(item) for item in items]


# ------------------------------------------------------------------ 数据集
def _benign_items(all_rows: bool) -> tuple[list[dict[str, Any]], str]:
    rows = list(csv.DictReader(BENIGN_CSV.open(encoding="utf-8")))
    skipped = 0
    if not all_rows:
        rows = [r for r in rows if r.get("verdict") != "clean"]
        skipped = 1
    items = []
    for r in rows:
        items.append({
            "key": r["sha256"],
            "locator": r["locator"],
            "label": 0,
            "family": r.get("family") or "benign",
            "kind": "file",
            "size": None,
            "source": "file",
            "baseline_verdict": r.get("verdict"),
            "baseline_score": _num(r.get("score")),
        })
    scope = "non-clean-only" if skipped else "all"
    return items, scope


def _manifest_items(path: Path, label: str = "1") -> list[dict[str, Any]]:
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    if label != "all":
        rows = [r for r in rows if str(r.get("label")) == label]
    return [
        {
            "key": r["sha256"],
            "locator": r["locator"],
            "label": int(r["label"]),
            "family": r.get("family", ""),
            "kind": r.get("kind", ""),
            "size": int(r["size"]),
            "source": "corpus",
        }
        for r in rows
    ]


# ------------------------------------------------------------------ 统计
def _count_verdicts(rows: list[dict[str, Any]], field: str) -> dict[str, int]:
    c = Counter(str(r.get(field)) for r in rows)
    return {
        "clean": c.get("clean", 0),
        "suspicious": c.get("suspicious", 0),
        "malicious": c.get("malicious", 0),
        "error": c.get("error", 0),
        "total": len(rows),
    }


def _pct(n: int, d: int) -> float:
    return round(100.0 * n / d, 2) if d else 0.0


def _guard_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    hits: Counter[str] = Counter()
    for r in rows:
        g = r.get("guard") or {}
        if g.get("applied"):
            hits[str(g.get("rule"))] += 1
    return {"rule_hits": dict(hits)}


def _benign_summary(rows: list[dict[str, Any]], scope: str) -> dict[str, Any]:
    before = _count_verdicts(rows, "before_verdict")
    after = _count_verdicts(rows, "after_verdict")
    # CSV 基线核对（只对非 clean 行有意义：这些行是 V8 审计里被判恶意/可疑的）
    agree = 0
    compared = 0
    for r in rows:
        base = r.get("baseline_verdict")
        if base is None:
            continue
        compared += 1
        if str(base) == str(r.get("before_verdict")) or (str(base) == "clean" and r.get("before_verdict") == "clean"):
            agree += 1
    downgraded = [r for r in rows if r.get("before_verdict") == "malicious" and r.get("after_verdict") == "suspicious"]
    return {
        "scope": scope,
        "before": before,
        "after": after,
        "hard_fp_before": before["malicious"],
        "hard_fp_after": after["malicious"],
        "suspicious_before": before["suspicious"],
        "suspicious_after": after["suspicious"],
        "flagged_before": before["malicious"] + before["suspicious"],
        "flagged_after": after["malicious"] + after["suspicious"],
        "downgraded": len(downgraded),
        "downgraded_rows": [
            {"locator": r["locator"], "score": r.get("before_score"), "rule": (r.get("guard") or {}).get("rule")}
            for r in downgraded
        ],
        "baseline_agreement": {"compared": compared, "agree": agree},
        **_guard_summary(rows),
    }


def _mal_summary(rows: list[dict[str, Any]], set_name: str) -> dict[str, Any]:
    before = _count_verdicts(rows, "before_verdict")
    after = _count_verdicts(rows, "after_verdict")
    detected_before = before["malicious"] + before["suspicious"]
    detected_after = after["malicious"] + after["suspicious"]
    downgraded = [
        r for r in rows
        if r.get("before_verdict") == "malicious" and r.get("after_verdict") == "suspicious"
    ]
    lost = [
        r for r in rows
        if r.get("before_verdict") in ("malicious", "suspicious") and r.get("after_verdict") == "clean"
    ]
    per_family: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "detected_before": 0, "detected_after": 0, "malicious_before": 0, "malicious_after": 0})
    for r in rows:
        fam = str(r.get("family") or "unknown")
        per_family[fam]["total"] += 1
        if r.get("before_verdict") in ("malicious", "suspicious"):
            per_family[fam]["detected_before"] += 1
        if r.get("after_verdict") in ("malicious", "suspicious"):
            per_family[fam]["detected_after"] += 1
        if r.get("before_verdict") == "malicious":
            per_family[fam]["malicious_before"] += 1
        if r.get("after_verdict") == "malicious":
            per_family[fam]["malicious_after"] += 1
    fam_rows = [
        {"family": k, **_pct_fields(v)} for k, v in sorted(per_family.items(), key=lambda kv: kv[1]["total"], reverse=True)
    ]
    return {
        "set": set_name,
        "before": before,
        "after": after,
        "detected_before": detected_before,
        "detected_after": detected_after,
        "recall_before_pct": _pct(detected_before, before["total"]),
        "recall_after_pct": _pct(detected_after, after["total"]),
        "pure_malicious_before": before["malicious"],
        "pure_malicious_after": after["malicious"],
        "recall_delta": detected_after - detected_before,
        "downgraded": len(downgraded),
        "downgraded_rows": [
            {
                "locator": r["locator"], "family": r.get("family"), "kind": r.get("kind"),
                "before_score": r.get("before_score"), "after_score": r.get("after_score"),
                "rule": (r.get("guard") or {}).get("rule"),
                "sig_status": r.get("sig_status"), "signer": r.get("signer"),
                "reasons": (r.get("guard") or {}).get("reason"),
            }
            for r in downgraded
        ],
        "lost_detections": len(lost),
        "lost_rows": [r["locator"] for r in lost],
        "per_family": fam_rows,
        **_guard_summary(rows),
    }


def _pct_fields(v: dict[str, int]) -> dict[str, Any]:
    return {
        **v,
        "detect_pct_before": _pct(v["detected_before"], v["total"]),
        "detect_pct_after": _pct(v["detected_after"], v["total"]),
    }


# ------------------------------------------------------------------ 运行器
def run_set(name: str, items: list[dict[str, Any]], opts: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not items:
        return {"set": name, "items": 0}, []
    workers = int(opts["processes"])
    chunk = 24
    chunks = [items[i:i + chunk] for i in range(0, len(items), chunk)]
    print(f"[{name}] {len(items)} 条，{workers} 进程，deep={opts['deep']} knn={opts['knn']}", flush=True)
    started = time.perf_counter()
    rows: list[dict[str, Any]] = []
    with ProcessPoolExecutor(max_workers=workers, initializer=_init_worker, initargs=(opts,)) as pool:
        futures = [pool.submit(_scan_chunk, c) for c in chunks]
        done = 0
        last_print = 0
        for fut in as_completed(futures):
            part = fut.result()
            rows.extend(part)
            done += len(part)
            # 进度按 10% 打印，避免 13k 文件时刷几百行
            if done - last_print >= max(64, len(items) // 10) or done == len(items):
                last_print = done
                print(f"  [{name}] {done}/{len(items)}  {time.perf_counter() - started:.0f}s", flush=True)
    wall = round(time.perf_counter() - started, 1)
    meta = {
        "set": name,
        "items": len(items),
        "wall_seconds": wall,
        "throughput_per_s": round(len(items) / wall, 2) if wall else 0.0,
        "options": {k: opts[k] for k in ("deep", "knn", "processes", "engine_wired", "baseline_mode")},
    }
    print(f"[{name}] 墙钟 {wall}s，{meta['throughput_per_s']} 条/s", flush=True)
    return meta, rows


def _write_report(set_name: str, meta: dict[str, Any], summary: dict[str, Any], rows: list[dict[str, Any]], opts: dict[str, Any]) -> Path:
    # 全量良性扫描时只保留「非 clean」的行，避免报告膨胀到几十 MB；
    # 统计口径已经在 summary 里完整保留。
    store_rows = rows
    if set_name == "benign" and len(rows) > 1000:
        store_rows = [
            r for r in rows
            if r.get("before_verdict") != "clean" or r.get("after_verdict") != "clean"
        ]
    payload = {
        "meta": {
            **meta,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "engine_sha256": _sha256_file(PROJECT_ROOT / "dreamav" / "scan" / "engine.py"),
            "fpguard_sha256": _sha256_file(PROJECT_ROOT / "dreamav" / "scan" / "fpguard.py"),
            "modern_sha256": _sha256_file(PROJECT_ROOT / "dreamav" / "scan" / "modern.py"),
            "python": sys.version.split()[0],
            "host": os.environ.get("COMPUTERNAME", ""),
        },
        "summary": summary,
        "rows": store_rows,
    }
    suffix = "_deep" if opts.get("deep") else ""
    path = REPORTS_DIR / f"fpguard_{set_name}{suffix}.json"
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def main() -> int:
    ap = argparse.ArgumentParser(description="FpGuard 实测：良性误报 + 恶意召回 + deep 场景")
    ap.add_argument("--set", choices=["benign", "mal", "wave6", "all"], default="all")
    ap.add_argument("--deep", action="store_true", help="深度扫描：视觉分支权重 0.25 + kNN")
    ap.add_argument("--benign-all", action="store_true", help="良性组全量复扫 13,397 条（默认只扫非 clean 的 73 条）")
    ap.add_argument("--limit", type=int, default=0, help="调试：每组只跑前 N 条")
    ap.add_argument("--processes", type=int, default=4, help="进程数，上限 4（本任务约束）")
    args = ap.parse_args()

    if args.processes < 1 or args.processes > 4:
        print("[错误] --processes 必须在 1..4 之间（本任务线程数约束）", file=sys.stderr)
        return 2
    wiring = _engine_wiring_state()
    if wiring["wired"]:
        print(f"[提示] engine.py 已接线 fpguard；worker 内会把 evaluate 临时替换为 no-op 以取得"
              f"「加规则前」基线（{wiring['baseline_mode']}），无需改动 engine.py。", file=sys.stderr)
    if args.set in ("benign", "all") and not BENIGN_CSV.exists():
        print(f"[错误] 缺少良性基线: {BENIGN_CSV}", file=sys.stderr)
        return 2
    if args.set in ("mal", "all") and not DEFAULT_MANIFEST.exists():
        print(f"[错误] 缺少恶意清单: {DEFAULT_MANIFEST}", file=sys.stderr)
        return 2
    if args.set in ("wave6", "all") and not DEFAULT_WAVE6.exists():
        print(f"[错误] 缺少 wave6 清单: {DEFAULT_WAVE6}", file=sys.stderr)
        return 2

    opts = {
        "deep": bool(args.deep),
        "knn": bool(args.deep),
        "processes": int(args.processes),
        "engine_wired": bool(wiring["wired"]),
        "baseline_mode": wiring["baseline_mode"],
    }
    results: dict[str, Any] = {}
    written: list[Path] = []

    if args.set in ("benign", "all"):
        items, scope = _benign_items(all_rows=bool(args.benign_all))
        if args.limit:
            items = items[: args.limit]
        if args.deep and scope == "non-clean-only":
            print("[提示] --deep 且只扫 73 条非 clean 行：只能验证「已知误报在 deep 下是否仍可降级」，"
                  "不能发现 deep 新增误报；要测全量请加 --benign-all。", file=sys.stderr)
        meta, rows = run_set("benign", items, opts)
        summary = _benign_summary(rows, scope)
        results["benign"] = summary
        written.append(_write_report("benign", meta, summary, rows, opts))
        _print_benign(summary)

    if args.set in ("mal", "all"):
        items = _manifest_items(DEFAULT_MANIFEST, "1")
        if args.limit:
            items = items[: args.limit]
        meta, rows = run_set("mal", items, opts)
        summary = _mal_summary(rows, "mal")
        results["mal"] = summary
        written.append(_write_report("mal", meta, summary, rows, opts))
        _print_mal(summary)

    if args.set in ("wave6", "all"):
        all_wave6 = _manifest_items(DEFAULT_WAVE6, "all")
        benign_wave6 = [r for r in all_wave6 if r["label"] == 0]
        mal_wave6 = [r for r in all_wave6 if r["label"] == 1]
        if args.limit:
            mal_wave6 = mal_wave6[: args.limit]
            benign_wave6 = benign_wave6[: args.limit]
        meta, rows = run_set("wave6_mal", mal_wave6, opts)
        summary = _mal_summary(rows, "wave6_mal")
        if benign_wave6:
            meta2, rows2 = run_set("wave6_benign", benign_wave6, opts)
            summary["benign_installers"] = _benign_summary(rows2, "all")
            rows = rows + rows2
            meta["items"] = meta["items"] + meta2["items"]
            meta["wall_seconds"] = round(meta["wall_seconds"] + meta2["wall_seconds"], 1)
            meta["throughput_per_s"] = (
                round(meta["items"] / meta["wall_seconds"], 2) if meta["wall_seconds"] else 0.0
            )
        results["wave6"] = summary
        written.append(_write_report("wave6", meta, summary, rows, opts))
        _print_mal(summary, label="wave6 恶意")

    print()
    print("=" * 70)
    for key, summary in results.items():
        if key == "benign":
            print(f"[良性] 硬误报 {summary['hard_fp_before']} → {summary['hard_fp_after']}；"
                  f"可疑 {summary['suspicious_before']} → {summary['suspicious_after']}；"
                  f"总告警 {summary['flagged_before']} → {summary['flagged_after']}；"
                  f"降级 {summary['downgraded']}；规则 {summary['rule_hits']}")
        else:
            print(f"[{key}] 检出 {summary['detected_before']} → {summary['detected_after']}"
                  f"（召回 {summary['recall_before_pct']}% → {summary['recall_after_pct']}%，"
                  f"损失 {summary['lost_detections']}）；纯恶意 {summary['pure_malicious_before']} → "
                  f"{summary['pure_malicious_after']}；被降级 {summary['downgraded']}；规则 {summary['rule_hits']}")
    for path in written:
        print(f"[输出] {path}")
    return 0


def _print_benign(summary: dict[str, Any]) -> None:
    b = summary["before"]
    a = summary["after"]
    print()
    print(f"[良性] 基线核对: {summary['baseline_agreement']['agree']}/{summary['baseline_agreement']['compared']} 与 CSV 一致")
    print(f"[良性] 加规则前: malicious={b['malicious']} suspicious={b['suspicious']} clean={b['clean']}")
    print(f"[良性] 加规则后: malicious={a['malicious']} suspicious={a['suspicious']} clean={a['clean']}")
    print(f"[良性] 硬误报 {summary['hard_fp_before']} → {summary['hard_fp_after']}；"
          f"可疑 {summary['suspicious_before']} → {summary['suspicious_after']}；"
          f"总告警 {summary['flagged_before']} → {summary['flagged_after']}")
    print(f"[良性] 规则命中: {summary['rule_hits']}")


def _print_mal(summary: dict[str, Any], label: str = "语料恶意") -> None:
    print()
    print(f"[{label}] 加规则前: malicious={summary['before']['malicious']} suspicious={summary['before']['suspicious']} "
          f"clean={summary['before']['clean']} error={summary['before']['error']}")
    print(f"[{label}] 加规则后: malicious={summary['after']['malicious']} suspicious={summary['after']['suspicious']} "
          f"clean={summary['after']['clean']} error={summary['after']['error']}")
    print(f"[{label}] 检出 {summary['detected_before']} → {summary['detected_after']}"
          f"（{summary['recall_before_pct']}% → {summary['recall_after_pct']}%），召回损失 {summary['lost_detections']}")
    print(f"[{label}] 被降级 {summary['downgraded']}；规则命中 {summary['rule_hits']}")
    for row in summary["downgraded_rows"][:20]:
        print(f"   - {row['locator'][-90:]}  score={row['before_score']} rule={row['rule']} family={row['family']}")


if __name__ == "__main__":
    raise SystemExit(main())

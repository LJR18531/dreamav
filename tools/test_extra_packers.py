"""真实评估：``dreamav.packers.packer_expand`` 对「额外壳家族」的脱壳能力。

覆盖 9 个不在主通用层（FSG/NSPack/ASPack/PECompact/Upack/Armadillo）里的壳/保护器：

    ACProtect 1.3x、Petite、Safeguard 1.03、MEW、MPRESS、Crinkler、
    ASProtect 1.33-2.1、Themida 1.8.x、EXECryptor 2.2.4

每个壳测 12 条（语料不足全测）。逐样本记录：
- 候选数、候选类型（extra-memory = 有可靠 OEP；extra-heap-image = 只有结构证据，无 OEP）；
- 候选是否合法 PE、OEP 是否落在原节表、整体镜像差异；
- **候选被 ScanEngine(use_cnn=False) 复扫是否仍判 malicious**；
- 每样本耗时、失败原因（由各段 stopped_reason 归类）。

不执行样本：只在 unicorn 进程内模拟。

用法::

    python tools/test_extra_packers.py                     # 全部
    python tools/test_extra_packers.py --shells asprotect --per-shell 5
    python tools/test_extra_packers.py --list               # 只看语料条数
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MAX_SAMPLE_BYTES = 8 * 1024 * 1024
PER_SHELL = 12
SHELLS = [
    ("acprotect", "ACProtect 1.3x"),
    ("petite", "Petite"),
    ("safeguard", "Safeguard 1.03"),
    ("mew", "MEW"),
    ("mpress", "MPRESS"),
    ("crinkler", "Crinkler"),
    ("asprotect", "ASProtect 1.33-2.1"),
    ("themida", "Themida 1.8.x"),
    ("execryptor", "EXECryptor 2.2.4"),
]
REPORT_JSON = ROOT / "data" / "reports" / "_extra_packers_eval.json"
REPORT_MD = ROOT / "data" / "reports" / "_extra_packers_eval.md"
_SCAN = None


def _engine():
    global _SCAN
    if _SCAN is None:
        from dreamav.scan.engine import ScanEngine

        _SCAN = ScanEngine(use_cnn=False, use_enzyme=False, use_packers=False)
    return _SCAN


def _scan(data: bytes) -> tuple[str, float]:
    try:
        result = _engine().scan_bytes(data, label="<extra-candidate>")
        return result.verdict.value, round(float(result.score), 4)
    except Exception as exc:  # noqa: BLE001
        return f"scan_error:{type(exc).__name__}", 0.0


def _classify_failure(detail) -> str:
    if detail.candidates:
        return ""
    if not detail.passes:
        return "未跑模拟"
    texts = []
    for item in detail.notes:
        if "丢弃" in item or "失败" in item:
            texts.append(item[:160])
    if texts:
        return texts[0]
    last = detail.passes[-1]
    reason = str(last.get("stopped_reason") or "")
    if reason.startswith(("not_pe", "pe_parse_failed", "unsupported_arch", "image_too_large", "map_failed")):
        return "装载失败"
    if reason.startswith("exception"):
        return f"模拟崩溃（{last.get('mode')}）"
    if reason == "max_seconds":
        return "超时未到 OEP"
    if reason == "max_insns":
        return "指令预算耗尽"
    if reason == "entry_returned":
        return "入口返回未跳 OEP"
    if reason == "oep_reached":
        return "到 OEP 但候选被过滤"
    return reason or "未知"


def _eval_one(task: dict) -> dict:
    from dreamav.data.corpus import read_sample
    from dreamav.packers.packer_expand import extra_unpack_detailed

    alias = task["alias"]
    sample = task["sample"]
    row: dict = {
        "shell": alias,
        "sha256": sample.sha256,
        "family": sample.family,
        "size": 0,
        "ok": False,
        "error": "",
    }
    try:
        data = read_sample(sample, max_bytes=MAX_SAMPLE_BYTES)
    except Exception as exc:  # noqa: BLE001
        row["error"] = f"读取失败: {type(exc).__name__}"
        row["failure"] = "样本读取失败"
        return row
    row["size"] = len(data)
    row["packed_verdict"], row["packed_score"] = _scan(data)
    started = time.perf_counter()
    try:
        detail = extra_unpack_detailed(data, hint=alias, force=True, name=f"{alias}_{sample.sha256[:8]}")
    except Exception as exc:  # noqa: BLE001
        row["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
        row["error"] = f"脱壳模块异常: {type(exc).__name__}: {exc}"
        row["failure"] = "脱壳模块异常"
        return row
    row["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
    row["strategy"] = detail.strategy
    row["insns"] = detail.insns
    row["image_writes"] = detail.image_writes
    row["stopped_reason"] = detail.stopped_reason
    row["passes"] = detail.passes
    row["notes"] = detail.notes
    row["candidates"] = []
    row["failure"] = _classify_failure(detail)
    for candidate in detail.candidates[:3]:
        verdict, score = _scan(candidate.data)
        metrics = dict(candidate.metrics)
        metrics.update(
            {
                "kind": candidate.kind,
                "size": len(candidate.data),
                "scan_verdict": verdict,
                "scan_score": score,
                "note": candidate.note[:220],
            }
        )
        row["candidates"].append(metrics)
    row["n_candidates"] = len(row["candidates"])
    row["ok"] = bool(row["candidates"])
    row["strict_verified"] = any(c.get("verification") == "strict-oep" for c in row["candidates"])
    row["structural"] = any(
        c.get("verification") in ("memory-image-structural", "heap-image-structural")
        for c in row["candidates"]
    )
    row["still_malicious"] = any(
        c.get("scan_verdict") == "malicious" and float(c.get("image_diff_ratio") or 0) >= 0.01
        for c in row["candidates"]
    )
    return row


def _summarize(rows: list[dict], alias: str) -> dict:
    group = [r for r in rows if r["shell"] == alias and not r.get("error")]
    if not group:
        return {"shell": alias, "tested": len([r for r in rows if r["shell"] == alias])}
    times = [r["elapsed_ms"] for r in group]
    candidates = [c for r in group for c in r.get("candidates", [])]
    diffs = [float(c.get("image_diff_ratio") or 0) for c in candidates]
    return {
        "shell": alias,
        "tested": len(group),
        "with_candidates": sum(1 for r in group if r["ok"]),
        "strict_verified": sum(1 for r in group if r.get("strict_verified")),
        "structural": sum(1 for r in group if r.get("structural")),
        "strict_verified_malicious": sum(
            1
            for r in group
            if r.get("strict_verified") and r.get("still_malicious")
        ),
        "still_malicious": sum(1 for r in group if r.get("still_malicious")),
        "candidates_total": len(candidates),
        "mean_diff": round(statistics.fmean(diffs), 4) if diffs else 0.0,
        "mean_ms": round(statistics.fmean(times), 1),
        "median_ms": round(statistics.median(times), 1),
        "max_ms": round(max(times), 1),
        "failures": dict(Counter(r["failure"] for r in group if r.get("failure"))),
    }


def _print_shell(summary: dict, label: str) -> None:
    if not summary.get("tested"):
        print(f"  {label:<22} 无样本")
        return
    print(
        f"  {label:<22} 候选 {summary['with_candidates']}/{summary['tested']}  "
        f"有OEP验证 {summary['strict_verified']}  仅结构 {summary['structural']}  "
        f"复扫恶意 {summary['still_malicious']}  均{summary['mean_ms']:.0f}ms  "
        f"差异 {summary['mean_diff']:.1%}"
    )
    if summary["failures"]:
        for reason, count in list(summary["failures"].items())[:3]:
            print(f"       ×{count} {reason}")


def main() -> int:
    parser = argparse.ArgumentParser(description="额外壳家族脱壳真实评估")
    parser.add_argument("--shells", default="", help="逗号分隔的壳别名")
    parser.add_argument("--per-shell", type=int, default=PER_SHELL)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--limit", type=int, default=0, help="只测前 N 条（调试）")
    parser.add_argument("--list", action="store_true", help="只打印语料条数")
    parser.add_argument("--no-deep", action="store_true", help="只跑严格段（省时间）")
    args = parser.parse_args()

    from tools.pick_packed_samples import build_index, pick

    index = build_index(workers=args.workers)
    labels = dict(SHELLS)
    aliases = [a.strip() for a in args.shells.split(",") if a.strip()] or [a for a, _ in SHELLS]
    tasks: list[dict] = []
    for alias in aliases:
        samples = pick(index, alias, args.per_shell)
        total = len(pick(index, alias, 0))
        print(f"{alias:<10} 测试 {len(samples)} 条（语料共 {total} 条）")
        for sample in samples:
            tasks.append({"alias": alias, "sample": sample, "deep": not args.no_deep})
    if args.list:
        return 0
    if args.limit:
        tasks = tasks[: args.limit]
    if not tasks:
        print("没有可测样本")
        return 1

    started = time.perf_counter()
    rows: list[dict] = []
    with ProcessPoolExecutor(max_workers=max(1, min(4, args.workers))) as pool:
        for i, row in enumerate(pool.map(_eval_one, tasks, chunksize=1), 1):
            rows.append(row)
            strict = "strict" if row.get("strict_verified") else ("struct" if row.get("structural") else "-")
            status = "OK" if row.get("ok") else (row.get("failure") or row.get("error") or "失败")
            print(
                f"  [{i}/{len(tasks)}] {row['shell']:<10} {row['sha256'][:12]} "
                f"{row.get('elapsed_ms', 0):>7.0f}ms 候选 {row.get('n_candidates', 0)} {strict}  "
                f"复扫 {','.join(c.get('scan_verdict', '?') for c in row.get('candidates', [])) or '-'}  {status}",
                flush=True,
            )
    total_s = time.perf_counter() - started

    summaries = [_summarize(rows, alias) for alias in aliases]
    print("\n=== 逐壳结果 ===")
    for summary in summaries:
        _print_shell(summary, labels.get(summary["shell"], summary["shell"]))

    totals = {
        "tested": sum(s.get("tested", 0) for s in summaries),
        "with_candidates": sum(s.get("with_candidates", 0) for s in summaries),
        "strict_verified": sum(s.get("strict_verified", 0) for s in summaries),
        "structural": sum(s.get("structural", 0) for s in summaries),
        "still_malicious": sum(s.get("still_malicious", 0) for s in summaries),
        "candidates_total": sum(s.get("candidates_total", 0) for s in summaries),
        "elapsed_s": round(total_s, 1),
    }
    print(
        f"\n总计: {totals['with_candidates']}/{totals['tested']} 有候选；"
        f"其中有 OEP 验证 {totals['strict_verified']}、仅结构证据 {totals['structural']}；"
        f"复扫仍恶意 {totals['still_malicious']}；总耗时 {totals['elapsed_s']}s"
    )

    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "scan_engine": "ScanEngine(use_cnn=False, use_enzyme=False, use_packers=False)",
        "per_shell_request": args.per_shell,
        "totals": totals,
        "shells": summaries,
        "rows": rows,
    }
    REPORT_JSON.parent.mkdir(parents=True, exist_ok=True)
    REPORT_JSON.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")

    lines = [
        "# 额外壳家族脱壳真实评估（dreamav.packers.packer_expand）",
        "",
        f"生成时间：{payload['generated_at']}；复扫引擎：`{payload['scan_engine']}`；"
        f"每壳上限 {args.per_shell}",
        "",
        "| 壳 | 有候选/测试 | 有 OEP 验证 | 仅结构证据 | 复扫仍恶意 | 平均耗时 | 平均镜像差异 | 主要失败原因 |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for summary in summaries:
        label = labels.get(summary["shell"], summary["shell"])
        if not summary.get("tested"):
            lines.append(f"| {label} | 0/0 | - | - | - | - | - | 无样本 |")
            continue
        failures = "；".join(f"{k}×{v}" for k, v in list(summary["failures"].items())[:3]) or "-"
        lines.append(
            f"| {label} | {summary['with_candidates']}/{summary['tested']} | "
            f"{summary['strict_verified']} | {summary['structural']} | {summary['still_malicious']} | "
            f"{summary['mean_ms']:.0f}ms | {summary['mean_diff']:.1%} | {failures} |"
        )
    lines += [
        "",
        f"总计：{totals['with_candidates']}/{totals['tested']} 有候选，"
        f"其中有 OEP 验证 {totals['strict_verified']}、仅结构证据 {totals['structural']}；"
        f"复扫仍恶意 {totals['still_malicious']}；总耗时 {totals['elapsed_s']}s。",
        "",
        "口径：",
        "- `extra-memory`（有 OEP 验证）= 必须观察到写后取指 OEP，且 OEP 所在节被重写 ≥50%"
        "（或原本是 SizeOfRawData=0 的零填充节），并且整体差异 ≥20% 或 OEP 节重写 ≥50%；",
        "- `extra-heap-image`（仅结构证据）= OEP 不可信或无 OEP 时，只按「原高熵节被解到 <4.5 "
        "且整体镜像重写 ≥50%」给出候选，**不当作已验证脱壳**，调用方必须复核；",
        "- 「复扫仍恶意」= ScanEngine(use_cnn=False) 判 malicious 且候选与原镜像差异 ≥1%；",
        "- 复扫关闭嵌套 Enzyme/PEiD 解壳，避免递归放大；判定主体不变。",
        "",
    ]
    REPORT_MD.write_text("\n".join(lines), encoding="utf-8")
    print(f"\n报告: {REPORT_JSON}\n      {REPORT_MD}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""真实评估：``dreamav.packers.generic`` 对经典壳的通用内存脱壳。

测试集来自 ``data/corpus/manifest.csv``（只取 label=1 恶意样本），按 PEiD 入口
点壳名分组（见 ``tools/pick_packed_samples.py`` 的索引）。每个壳默认测 12 条
（不足全测），逐条记录：

- 解出候选数、候选是否合法 PE、OEP 是否落在原节表某节、EP 所在节是否变了；
- 可执行节熵「原文件 → 候选」（.text 熵变化的量化指标）；
- 候选与原内存镜像的字节差异比例（识别「假解包」）；
- **关键指标**：用 ``ScanEngine(use_cnn=False)`` 复扫候选，看是否仍判 malicious；
- 每个样本的解壳耗时、失败原因分类。

不执行样本：只在 unicorn 进程内模拟。

用法::

    python tools/test_generic_unpack.py                       # 全部壳，每壳 12 条
    python tools/test_generic_unpack.py --shells fsg,aspack --per-shell 5
    python tools/test_generic_unpack.py --no-deep             # 只跑严格 OEP 段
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
# 每个壳测多少条（语料里不足就全测）
PER_SHELL = 12
SHELLS = [
    ("fsg", "FSG 2.0"),
    ("nspack", "NSPack 3.x/1.x"),
    ("upack", "Upack 0.36/0.28"),
    ("aspack", "ASPack 2.12"),
    ("pecompact", "PECompact 2.0x"),
    ("armadillo", "Armadillo v4.x/v2.xx"),
]
REPORT_JSON = ROOT / "data" / "reports" / "_generic_unpack_eval.json"
REPORT_MD = ROOT / "data" / "reports" / "_generic_unpack_eval.md"

_SCAN_ENGINE = None


def _scan_engine():
    """每个进程一个 ScanEngine；关掉嵌套解壳，避免复扫候选时递归放大。"""
    global _SCAN_ENGINE
    if _SCAN_ENGINE is None:
        from dreamav.scan.engine import ScanEngine

        _SCAN_ENGINE = ScanEngine(use_cnn=False, use_enzyme=False, use_packers=False)
    return _SCAN_ENGINE


def _scan_verdict(data: bytes) -> tuple[str, float]:
    try:
        result = _scan_engine().scan_bytes(data, label="<generic-candidate>")
        return result.verdict.value, round(float(result.score), 4)
    except Exception as exc:  # noqa: BLE001 - 复扫失败要如实记，不能当成 clean
        return f"scan_error:{type(exc).__name__}", 0.0


def _orig_ep_section(data: bytes) -> tuple[int, str]:
    from dreamav.packers.generic import _sections, oep_section

    try:
        import pefile

        pe = pefile.PE(data=data, fast_load=True)
        try:
            oep = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        finally:
            pe.close()
    except Exception:  # noqa: BLE001
        return 0, ""
    return oep, oep_section(oep, _sections(data))


def _classify_failure(detail) -> str:
    """把「解不出」归类成可统计的原因。"""
    if detail.candidates:
        return ""
    if not detail.passes:
        return "模拟未启动"
    seh_passes = [p for p in detail.passes if p.get("mode") == "seh-handler"]
    if seh_passes:
        last_seh = seh_passes[-1]
        return (
            f"SEH 段未解出（{last_seh.get('stopped_reason')}，"
            f"镜像写入 {int(last_seh.get('image_writes') or 0)}B）"
        )
    last = detail.passes[-1]
    reason = str(last.get("stopped_reason") or "")
    load_fail = (
        "not_pe", "pe_parse_failed", "unsupported_arch", "image_too_large",
        "entry_out_of_range", "map_failed",
    )
    if reason.startswith(load_fail):
        return "装载失败"
    if reason.startswith("exception"):
        return "模拟崩溃"
    if reason.startswith("bad_hook_entry"):
        return "桩地址失效"
    if int(last.get("image_writes") or 0) < 1024:
        return "无内存写入（stub 没跑起来/没解压）"
    if reason == "max_seconds":
        return "超时未到 OEP"
    if reason == "max_insns":
        return "指令预算耗尽"
    if reason == "entry_returned":
        return "入口返回未跳 OEP"
    if reason == "oep_reached":
        return "到 OEP 但候选被过滤（熵/差异不达标）"
    return reason or "未知"


def _eval_one(task: dict) -> dict:
    from dreamav.data.corpus import read_sample
    from dreamav.packers.generic import generic_unpack_detailed

    alias = task["alias"]
    sample = task["sample"]
    row: dict = {
        "shell": alias,
        "sha256": sample.sha256,
        "family": sample.family,
        "locator": sample.locator,
        "size": 0,
        "ok": False,
        "error": "",
    }
    try:
        data = read_sample(sample, max_bytes=MAX_SAMPLE_BYTES)
    except Exception as exc:  # noqa: BLE001
        row["error"] = f"读取失败: {type(exc).__name__}: {exc}"
        row["failure"] = "样本读取失败"
        return row
    row["size"] = len(data)

    packed_verdict, packed_score = _scan_verdict(data)
    row["packed_verdict"] = packed_verdict
    row["packed_score"] = packed_score
    _, orig_ep_section = _orig_ep_section(data)
    row["orig_ep_section"] = orig_ep_section

    started = time.perf_counter()
    try:
        detail = generic_unpack_detailed(
            data,
            hint=alias,
            force=True,
            name=f"{alias}_{sample.sha256[:8]}",
            deep=bool(task.get("deep", True)),
        )
    except Exception as exc:  # noqa: BLE001
        row["error"] = f"{type(exc).__name__}: {exc}"
        row["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
        row["failure"] = "脱壳模块异常"
        return row
    row["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
    row["insns"] = detail.insns
    row["api_calls"] = detail.api_calls
    row["image_writes"] = detail.image_writes
    row["stopped_reason"] = detail.stopped_reason
    row["passes"] = detail.passes
    row["candidates"] = []
    row["failure"] = _classify_failure(detail)

    for candidate in detail.candidates[:3]:
        verdict, score = _scan_verdict(candidate.data)
        metrics = dict(candidate.metrics)
        metrics.update(
            {
                "size": len(candidate.data),
                "valid_pe": True,
                "scan_verdict": verdict,
                "scan_score": score,
                "note": candidate.note[:200],
            }
        )
        row["candidates"].append(metrics)

    valid_candidates = [c for c in row["candidates"] if c.get("valid_pe")]
    row["n_candidates"] = len(valid_candidates)
    row["ok"] = bool(valid_candidates)
    row["oep_in_original_section"] = any(c.get("oep_in_original_section") for c in valid_candidates)
    row["ep_section_changed"] = any(
        c.get("oep_section") and c.get("oep_section") != orig_ep_section for c in valid_candidates
    )
    row["real_diff"] = any(float(c.get("image_diff_ratio") or 0) >= 0.01 for c in valid_candidates)
    row["still_malicious"] = any(
        c.get("scan_verdict") == "malicious" and float(c.get("image_diff_ratio") or 0) >= 0.01
        for c in valid_candidates
    )
    return row


def _summarize(rows: list[dict], alias: str) -> dict:
    group = [r for r in rows if r["shell"] == alias and not r.get("error")]
    if not group:
        return {"shell": alias, "tested": len([r for r in rows if r["shell"] == alias])}
    times = [r["elapsed_ms"] for r in group]
    candidates = [c for r in group for c in r.get("candidates", [])]
    diffs = [float(c.get("image_diff_ratio") or 0) for c in candidates]
    before = [float(c.get("entropy_before") or 0) for c in candidates]
    after = [float(c.get("entropy_after") or 0) for c in candidates]
    return {
        "shell": alias,
        "tested": len(group),
        "with_candidates": sum(1 for r in group if r["ok"]),
        "oep_in_original_section": sum(1 for r in group if r.get("oep_in_original_section")),
        "ep_section_changed": sum(1 for r in group if r.get("ep_section_changed")),
        "still_malicious": sum(1 for r in group if r.get("still_malicious")),
        "real_diff": sum(1 for r in group if r.get("real_diff")),
        "candidates_total": len(candidates),
        "valid_pe": len(candidates),  # _candidates_from_dumps 只产出合法 PE
        "mean_ms": round(statistics.fmean(times), 1),
        "median_ms": round(statistics.median(times), 1),
        "max_ms": round(max(times), 1),
        "mean_candidate_diff": round(statistics.fmean(diffs), 4) if diffs else 0.0,
        "mean_entropy_before": round(statistics.fmean(before), 3) if before else 0.0,
        "mean_entropy_after": round(statistics.fmean(after), 3) if after else 0.0,
        "failures": dict(Counter(r["failure"] for r in group if r.get("failure"))),
        "packed_still_malicious": sum(1 for r in group if r.get("packed_verdict") == "malicious"),
    }


def _print_shell(summary: dict) -> None:
    if not summary.get("tested"):
        print(f"  {summary['shell']:<10} 无可用样本")
        return
    print(
        f"  {summary['shell']:<10} {summary['with_candidates']:>2}/{summary['tested']:<2} 解出  "
        f"OEP在节内 {summary['oep_in_original_section']:>2}  EP换节 {summary['ep_section_changed']:>2}  "
        f"真差异 {summary['real_diff']:>2}  复扫仍恶意 {summary['still_malicious']:>2}  "
        f"耗时 均{summary['mean_ms']:.0f}ms/P90≈{summary['max_ms']:.0f}ms  "
        f"熵 {summary['mean_entropy_before']:.2f}→{summary['mean_entropy_after']:.2f}"
    )
    if summary["failures"]:
        print("             失败原因: " + "；".join(f"{k}×{v}" for k, v in summary["failures"].items()))


def main() -> int:
    parser = argparse.ArgumentParser(description="通用脱壳真实评估")
    parser.add_argument("--shells", default="", help="逗号分隔的壳别名，默认全部")
    parser.add_argument("--per-shell", type=int, default=PER_SHELL)
    parser.add_argument("--workers", type=int, default=4, help="进程数（≤4）")
    parser.add_argument("--no-deep", action="store_true", help="只跑严格 OEP 段")
    parser.add_argument("--limit", type=int, default=0, help="只测前 N 条（调试用）")
    args = parser.parse_args()

    from tools.pick_packed_samples import build_index, pick

    index = build_index(workers=args.workers)
    aliases = [a.strip() for a in args.shells.split(",") if a.strip()] or [a for a, _ in SHELLS]
    labels = dict(SHELLS)
    tasks: list[dict] = []
    for alias in aliases:
        samples = pick(index, alias, args.per_shell)
        print(f"{alias}: 测试集 {len(samples)} 条（语料里共 {len(pick(index, alias, 0))} 条）")
        for sample in samples:
            tasks.append(
                {"alias": alias, "sample": sample, "deep": not args.no_deep}
            )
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
            status = "OK" if row.get("ok") else (row.get("failure") or row.get("error") or "失败")
            print(
                f"  [{i}/{len(tasks)}] {row['shell']:<9} {row['sha256'][:12]}  "
                f"{row.get('elapsed_ms', 0):>7.0f}ms  候选 {row.get('n_candidates', 0)}  "
                f"复扫 {','.join(c.get('scan_verdict', '?') for c in row.get('candidates', [])) or '-'}  "
                f"{status}",
                flush=True,
            )
    total_s = time.perf_counter() - started

    summaries = [_summarize(rows, alias) for alias in aliases]
    print("\n=== 逐壳成功率 ===")
    for summary in summaries:
        _print_shell(summary)

    totals = {
        "tested": sum(s.get("tested", 0) for s in summaries),
        "with_candidates": sum(s.get("with_candidates", 0) for s in summaries),
        "still_malicious": sum(s.get("still_malicious", 0) for s in summaries),
        "candidates_total": sum(s.get("candidates_total", 0) for s in summaries),
        "elapsed_s": round(total_s, 1),
    }
    print(
        f"\n总计: {totals['with_candidates']}/{totals['tested']} 解出候选；"
        f"{totals['still_malicious']} 条候选复扫仍判恶意；"
        f"候选 {totals['candidates_total']} 个；总耗时 {totals['elapsed_s']}s"
    )

    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "scan_engine": "ScanEngine(use_cnn=False, use_enzyme=False, use_packers=False)",
        "per_shell_request": args.per_shell,
        "deep": not args.no_deep,
        "totals": totals,
        "shells": summaries,
        "rows": rows,
    }
    REPORT_JSON.parent.mkdir(parents=True, exist_ok=True)
    REPORT_JSON.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")

    lines = [
        "# 通用脱壳真实评估（dreamav.packers.generic）",
        "",
        f"生成时间：{payload['generated_at']}；复扫引擎：`{payload['scan_engine']}`；"
        f"深度={payload['deep']}；每壳上限 {args.per_shell}",
        "",
        "| 壳 | 解出/测试 | OEP 在原节 | EP 换节 | 真差异 | 候选复扫仍恶意 | 平均耗时 | 熵（原→候选） | 失败原因 |",
        "|---|---:|---:|---:|---:|---:|---:|---|---|",
    ]
    for summary in summaries:
        if not summary.get("tested"):
            lines.append(f"| {labels.get(summary['shell'], summary['shell'])} | 0/0 | - | - | - | - | - | - | 无样本 |")
            continue
        failures = "；".join(f"{k}×{v}" for k, v in summary["failures"].items()) or "-"
        lines.append(
            f"| {labels.get(summary['shell'], summary['shell'])} | "
            f"{summary['with_candidates']}/{summary['tested']} | "
            f"{summary['oep_in_original_section']} | {summary['ep_section_changed']} | "
            f"{summary['real_diff']} | {summary['still_malicious']} | "
            f"{summary['mean_ms']:.0f}ms | "
            f"{summary['mean_entropy_before']:.2f}→{summary['mean_entropy_after']:.2f} | {failures} |"
        )
    lines += [
        "",
        f"总计：{totals['with_candidates']}/{totals['tested']} 解出候选，"
        f"{totals['still_malicious']} 条候选复扫仍判恶意，总耗时 {totals['elapsed_s']}s。",
        "",
        "口径说明：",
        "- 「解出」= 有 ≥1 个候选通过全部过滤：合法 PE、节表可解析（节名可打印 ASCII，"
        "或与原文件节表逐项相同——NSPack 会故意把原节名写成随机字节，不能因此误杀）、"
        "与原内存镜像字节差异 ≥1%、检测到可靠 OEP，且满足「OEP 所在节被重写 ≥50%」"
        "或「整体镜像被重写 ≥20%」这类强证据；",
        "- 慢壳（NSPack/ASPack/Upack/PECompact）用 block 级 OEP 检测 + 只跟踪镜像/堆写入 + "
        "跳过入口 stub 节区的快速路径，严格段预算 6.0s；其余壳（FSG/Armadillo）保持逐指令检测。"
        "单样本墙钟上限 7.5s；",
        "- 入口 stub 用「往 0 地址写」触发 SEH 自解密的样本，会额外起一段从 handler "
        "运行的模拟（mode=seh-handler），候选只能来自这一段，不会凭空生成；",
        "- 「候选复扫仍恶意」= 候选用 ScanEngine 复扫判 malicious 且与原镜像差异 ≥1%"
        "（排除把原文件当候选）；",
        "- 「真差异」= 至少一个候选与原镜像字节差异 ≥1%；",
        "- 复扫关闭了嵌套 Enzyme/PEiD 解壳（避免递归放大），判定主体（特征树/YARA/哈希/结构）不变。",
        "",
    ]
    REPORT_MD.write_text("\n".join(lines), encoding="utf-8")
    print(f"\n报告: {REPORT_JSON}\n      {REPORT_MD}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

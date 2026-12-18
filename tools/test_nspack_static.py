"""NSPack 静态解包真实评估（独立运行，PASS/FAIL 汇总 + 退出码）。

用法::

    .venv\\Scripts\\python.exe tools/test_nspack_static.py                 # 12 条固定样本
    .venv\\Scripts\\python.exe tools/test_nspack_static.py --per-shell 6    # 只测前 6 条
    .venv\\Scripts\\python.exe tools/test_nspack_static.py --negative       # 加跨壳负样本检查

测什么（全部真跑、不执行样本）：
1. `dreamav.packers.nspack.static_unpack` 在固定样本集上的 解出/测试、合法 PE、耗时；
2. 与 `dreamav.packers.generic` 的 unicorn 模拟 OEP 对照（模拟有候选时才比）；
3. 候选经 `ScanEngine(use_cnn=False, use_enzyme=False, use_packers=False)` 复扫的判定；
4. `--negative` 时对 FSG/ASPack/Upack/PECompact/Armadillo/ASProtect/Themida/ACProtect
   各取 2 条，确认静态层不误报（输出候选数应为 0）。
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MAX_SAMPLE_BYTES = 8 * 1024 * 1024
NEGATIVE_SHELLS = ("fsg", "aspack", "upack", "pecompact", "armadillo",
                   "asprotect", "themida", "acprotect")
REPORT = ROOT / "data" / "reports" / "_nspack_static_eval.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="NSPack 静态解包真实评估")
    parser.add_argument("--per-shell", type=int, default=12)
    parser.add_argument("--negative", action="store_true", help="加跨壳负样本检查")
    parser.add_argument("--workers", type=int, default=4, help="保留参数，本工具单进程")
    args = parser.parse_args()

    from dreamav.data.corpus import read_sample
    from dreamav.packers import generic, nspack
    from dreamav.scan.engine import ScanEngine
    from tools.pick_packed_samples import build_index, pick

    engine = ScanEngine(use_cnn=False, use_enzyme=False, use_packers=False)
    index = build_index()
    rows = []
    ok = malicious = 0
    oep_match = oep_checked = 0
    total_ms = 0.0
    samples = pick(index, "nspack", args.per_shell)
    print(f"nspack: 测试 {len(samples)} 条（语料里共 {len(pick(index, 'nspack', 0))} 条）")
    for i, sample in enumerate(samples, 1):
        data = read_sample(sample, max_bytes=MAX_SAMPLE_BYTES)
        started = time.perf_counter()
        payloads = nspack.static_unpack(data, max_seconds=2.0)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        total_ms += elapsed_ms
        row = {"sha": sample.sha256, "size": len(data), "elapsed_ms": round(elapsed_ms, 1),
               "payloads": len(payloads), "emu_oep": None, "oep_match": None,
               "diff": 0.0, "verdict": "", "score": 0.0}
        detail = generic.generic_unpack_detailed(data, hint="nspack", force=True, deep=True)
        if detail.candidates:
            metrics = detail.candidates[0].metrics
            value = metrics.get("oep_rva")
            emu_oep = int(value, 16) if isinstance(value, str) else value
            row["emu_oep"] = hex(emu_oep)
        if payloads:
            payload = payloads[0]
            row.update({
                "oep_rva": hex(payload.oep_rva),
                "target": payload.target_section,
                "stream_offset": hex(payload.stream_offset),
                "compressed_size": payload.compressed_size,
                "decompressed_size": payload.decompressed_size,
                "method": payload.method,
                "warnings": payload.warnings,
            })
            if row["emu_oep"] is not None:
                oep_checked += 1
                row["oep_match"] = payload.oep_rva == int(row["emu_oep"], 16)
                oep_match += 1 if row["oep_match"] else 0
            mapped = generic._mapped_original(data)
            row["diff"] = round(generic.diff_ratio(payload.data, mapped), 4) if mapped else 0.0
            try:
                scanned = engine.scan_bytes(payload.data, label="nspack-static")
                row["verdict"] = scanned.verdict.value
                row["score"] = round(float(scanned.score), 4)
            except Exception as exc:  # noqa: BLE001
                row["verdict"] = f"ERR:{type(exc).__name__}"
            parsed = generic._parse_candidate(payload.data)
            row["parsed"] = bool(parsed)
            if parsed and row["diff"] >= 0.01:
                ok += 1
                malicious += 1 if row["verdict"] == "malicious" else 0
        rows.append(row)
        print(f"  [{i}/{len(samples)}] {sample.sha256[:12]} {len(data):>7}B "
              f"{elapsed_ms:>6.0f}ms 候选 {len(payloads)} "
              f"oep={row.get('oep_rva', '-')} 模拟OEP={row['emu_oep']} 复扫={row['verdict'] or '-'} "
              f"diff={row['diff']:.1%}")

    negative = []
    if args.negative:
        print("\n=== 跨壳负样本（应为 0 候选）===")
        for alias in NEGATIVE_SHELLS:
            for sample in pick(index, alias, 2):
                data = read_sample(sample, max_bytes=MAX_SAMPLE_BYTES)
                payloads = nspack.static_unpack(data, max_seconds=2.0)
                negative.append({"shell": alias, "sha": sample.sha256,
                                 "payloads": len(payloads)})
                if payloads:
                    print(f"  [误报] {alias} {sample.sha256[:12]} payloads={len(payloads)}")
        false_positive = sum(1 for item in negative if item["payloads"])
        print(f"负样本: {false_positive}/{len(negative)} 有候选"
              f"{'（PASS）' if false_positive == 0 else '（FAIL）'}")

    mean_ms = round(total_ms / max(1, len(rows)), 1)
    summary = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "tested": len(rows),
        "unpacked": ok,
        "legal_pe": sum(1 for row in rows if row.get("parsed")),
        "still_malicious": malicious,
        "oep_match_vs_emulation": f"{oep_match}/{oep_checked}",
        "mean_ms": mean_ms,
        "total_ms": round(total_ms, 1),
        "negative": negative,
        "rows": rows,
    }
    print(f"\n总计: {ok}/{len(rows)} 解出候选；合法 PE {summary['legal_pe']}；"
          f"复扫仍恶意 {malicious}；OEP 与模拟一致 {oep_match}/{oep_checked}；"
          f"平均 {mean_ms}ms/样本")
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"报告: {REPORT}")
    failed = (len(rows) - ok) + (ok - malicious) + (oep_checked - oep_match)
    if args.negative:
        failed += sum(1 for item in negative if item["payloads"])
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

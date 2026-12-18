"""安装包拆解自检：用本机真实安装包验证 MSI / NSIS / Inno / 自解压 EXE。

只解包、只读取，不执行安装包，不执行解出来的任何程序。

运行：
    .venv\\Scripts\\python.exe tools\\test_installers.py

输出每个样本的真实耗时、解出条目数、PE 数、失败原因，并把同样的数字写进
``data/cache/installers/test_installers_report.json``。样本缺失会标 SKIP；能力项
（工具/上限保护/Enzyme 集成）失败会返回非零退出码。
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.packers.enzyme import EnzymeEngine
from dreamav.packers.installer import (
    detect_installer_file,
    tool_status,
    unpack_installer_report,
)

REPORT_PATH = ROOT / "data" / "cache" / "installers" / "test_installers_report.json"

SAMPLES = [
    {
        "key": "msi",
        "path": Path(r"D:\LJR\20260419\852486\36915.msi"),
        "expect_format": "msi",
        "min_entries": 4,
        "min_pe": 2,
    },
    {
        "key": "nsis",
        "path": Path(r"D:\LJR\20260419\4.19107火绒\4.19107火绒.exe"),
        "expect_format": "nsis",
        "min_entries": 5,
        "min_pe": 4,
    },
    {
        "key": "inno",
        "path": Path(r"D:\LJR\20260419\K7j9aS6dM3J\K7j9aS6dM3J.exe"),
        "expect_format": "inno",
        "min_entries": 20,
        "min_pe": 2,
    },
    {
        "key": "inno-unsupported",
        "path": Path(r"D:\LJR\20260419\letsvpn.world-2026\letsvpn.world-2026.exe"),
        "expect_format": "inno",
        "expect_failed": True,
    },
    {
        "key": "unknown",
        "path": Path(r"D:\LJR\20260419\3.7火ifenerm\3.7火ifenerm.exe"),
        "expect_format": None,
        "expect_unrecognized": True,
    },
    {
        "key": "7z-sfx",
        "path": ROOT / "tools" / "unpack_tools" / "_downloads" / "7z2606-x64.exe",
        "expect_format": "7z-sfx",
        "min_entries": 100,
        "min_pe": 8,
    },
    {
        # 258MB PyInstaller onefile 白样本：默认 256MB 预算下应解出 200+ 条目 / 90+ PE
        "key": "pyinstaller",
        "path": ROOT / "exe" / "NEWclock-v50.220.exe",
        "expect_format": "pyinstaller",
        "min_entries": 200,
        "min_pe": 90,
    },
]

CAPTEST_PATH = Path(r"D:\LJR\20260419\852486\36915.msi")


def _print_tools(tools: dict) -> None:
    print("=" * 78)
    print("工具状态")
    print("=" * 78)
    for name, info in tools.items():
        state = "OK" if info.get("available") else "MISSING"
        version = info.get("version") or info.get("path") or ""
        print(f"  [{state:7}] {name}: {version}")


def _summary(report, elapsed: float) -> dict:
    return {
        "path": report.path,
        "format": report.format,
        "label": report.label,
        "evidence": report.evidence,
        "tool": report.tool,
        "attempted": report.attempted,
        "failed": report.failed,
        "partial": report.partial,
        "reason": report.reason,
        "elapsed_ms": report.elapsed_ms,
        "detect_ms": report.detect_ms,
        "wall_elapsed_ms": int(elapsed * 1000),
        "files_on_disk": report.files_on_disk,
        "entries": len(report.entries),
        "pe_entries": report.pe_count,
        "total_bytes": report.total_bytes,
        "skipped": report.skipped,
        "notes": report.notes,
        "pe_names": [entry.name for entry in report.entries if entry.detected_type == "pe"][:10],
    }


def run() -> int:
    failures: list[str] = []
    results: list[dict] = []
    tools = tool_status()
    _print_tools(tools)

    for name in ("msiexec", "7z", "innoextract"):
        if not tools.get(name, {}).get("available"):
            failures.append(f"工具不可用：{name}（先运行 tools/fetch_unpack_tools.py）")
    print()

    print("=" * 78)
    print("真实样本解包（每个数字都来自本次运行）")
    print("=" * 78)
    for spec in SAMPLES:
        path: Path = spec["path"]
        label = spec["key"]
        if not path.is_file():
            print(f"[SKIP ] {label}: 样本不存在 {path}")
            results.append({"key": label, "path": str(path), "skipped": True})
            continue
        fmt = detect_installer_file(path)
        started = time.perf_counter()
        report = unpack_installer_report(path, timeout=120)
        elapsed = time.perf_counter() - started
        summary = _summary(report, elapsed)
        summary["key"] = label
        summary["detected_format"] = fmt.key if fmt else None
        results.append(summary)

        headline = (
            f"[RESULT] {label}: format={summary['detected_format']} "
            f"entries={summary['entries']} pe={summary['pe_entries']} "
            f"bytes={summary['total_bytes']:,} "
            f"tool={summary['tool'] or '-'} "
            f"elapsed={summary['elapsed_ms']}ms (wall {summary['wall_elapsed_ms']}ms)"
        )
        print(headline)
        if summary["failed"]:
            print(f"         failed=True reason={summary['reason']}")
        if summary["partial"]:
            print(f"         partial=True reason={summary['reason']}")
        if summary["pe_names"]:
            print(f"         PE: {', '.join(summary['pe_names'][:5])}")

        expected_format = spec.get("expect_format")
        if expected_format is not None and summary["detected_format"] != expected_format:
            failures.append(
                f"{label}: 识别为 {summary['detected_format']}，预期 {expected_format}"
            )
        if expected_format is None and summary["detected_format"] is not None:
            failures.append(f"{label}: 预期未识别，实际识别为 {summary['detected_format']}")
        if spec.get("expect_unrecognized"):
            if report.attempted or report.entries:
                failures.append(f"{label}: 预期未识别，实际 attempted={report.attempted}")
        if spec.get("expect_failed"):
            if not report.failed:
                failures.append(f"{label}: 预期解包失败，实际 failed=False")
            if not report.reason:
                failures.append(f"{label}: 失败但没有 reason")
        else:
            if report.failed:
                failures.append(f"{label}: 非预期失败：{report.reason}")
            if len(report.entries) < int(spec.get("min_entries", 0)):
                failures.append(
                    f"{label}: 条目数 {len(report.entries)} < 预期 {spec.get('min_entries')}"
                )
            if report.pe_count < int(spec.get("min_pe", 0)):
                failures.append(f"{label}: PE 数 {report.pe_count} < 预期 {spec.get('min_pe')}")

        # 解出来的 PE 必须真的是 PE（MZ + PE00），不能只信扩展名
        for entry in report.entries:
            if entry.detected_type == "pe":
                if not entry.data.startswith(b"MZ"):
                    failures.append(f"{label}: PE 条目 {entry.name} 没有 MZ 头")
                    break
    print()

    # ---------- 上限保护 ----------
    print("=" * 78)
    print("上限保护（真实 MSI，收紧 max_entries / max_total_bytes）")
    print("=" * 78)
    if CAPTEST_PATH.is_file():
        capped = unpack_installer_report(
            CAPTEST_PATH, max_entries=2, max_total_bytes=100_000, timeout=120
        )
        print(
            f"  max_entries=2 max_total_bytes=100000 -> entries={len(capped.entries)} "
            f"bytes={capped.total_bytes:,} skipped={capped.skipped} failed={capped.failed}"
        )
        print(f"  notes: {capped.notes}")
        if len(capped.entries) > 2:
            failures.append(f"上限保护失效：max_entries=2 却返回 {len(capped.entries)} 条")
        if capped.total_bytes > 100_000:
            failures.append(f"上限保护失效：max_total_bytes=100000 却读了 {capped.total_bytes}")
    else:
        print(f"  [SKIP] 样本不存在 {CAPTEST_PATH}")
    print()

    # ---------- Enzyme 集成 ----------
    print("=" * 78)
    print("Enzyme 第 1 层集成（内存样本 -> 安装包解包 -> candidate）")
    print("=" * 78)
    engine = EnzymeEngine(upx_path=None, max_depth=2, max_candidates=4, installer_timeout_seconds=120)
    integration_samples = [
        (SAMPLES[0]["path"], "msi"),
        (SAMPLES[5]["path"], "7z-sfx"),
    ]
    for path, expect in integration_samples:
        if not path.is_file():
            print(f"  [SKIP] {path}")
            continue
        data = path.read_bytes()
        started = time.perf_counter()
        enzyme_report = engine.unpack(data)
        elapsed = time.perf_counter() - started
        installer_kinds = [c.kind for c in enzyme_report.candidates]
        formats = [item.get("format") for item in enzyme_report.installers]
        print(
            f"  {path.name}: installers={formats} candidates={len(installer_kinds)} "
            f"installer_candidates={installer_kinds.count('installer')} "
            f"failed={enzyme_report.failed} wall={elapsed:.2f}s"
        )
        for note in enzyme_report.notes:
            print(f"    note: {note}")
        if expect not in formats:
            failures.append(f"Enzyme 未把 {path.name} 识别为 {expect}：{formats}")
        if "installer" not in installer_kinds:
            failures.append(f"Enzyme 没有产出 installer 类型 candidate：{installer_kinds}")
    print()

    # ---------- 汇总 ----------
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(
        json.dumps(
            {
                "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "tools": tools,
                "results": results,
                "failures": failures,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    print("=" * 78)
    print(f"结果：{'全部通过' if not failures else str(len(failures)) + ' 项失败'}")
    for item in failures:
        print(f"  - {item}")
    print(f"报告：{REPORT_PATH}")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(run())

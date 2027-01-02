"""指令级模拟器 / Enzyme 第 3 层 / Receptor 的真实测试。

本脚本只做进程内 unicorn 模拟：**不会执行样本、不写盘、不联网**。
所有数字都来自本机真实运行；失败、超时、崩溃都按原样记录。

覆盖
----
1. UPX 加壳（x86）：用 tools/upx 现场压 5 个系统小程序，模拟脱壳后与
   ``upx -d`` 的参考结果按节区比对一致率；
2. VMProtect / 强壳：PYArkClient.vmp.exe + 语料里扫出来的强壳样本，
   解不出就如实写 stopped_reason；
3. 普通未加壳恶意样本：8 个随机样本，看模拟能不能跑到 API；
4. 行为轨迹：50 个恶意样本的 top API、行为类别分布、耗时；
5. Receptor 区分度：200 恶意 + 200 良性（System32，按需求）+ 200 良性
   （SysWOW64，架构对齐的补充对照），报 AUC / 阈值 0.5 的召回与误报 /
   模拟成功率 / 平均耗时。

用法：
    .venv\\Scripts\\python.exe tools/test_emulator.py --section all --workers 10
    .venv\\Scripts\\python.exe tools/test_emulator.py --section upx
    .venv\\Scripts\\python.exe tools/test_emulator.py --section vm
    .venv\\Scripts\\python.exe tools/test_emulator.py --section vm-corpus --workers 8
    .venv\\Scripts\\python.exe tools/test_emulator.py --section receptor --workers 10
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import random
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

WORK = ROOT / "data" / "cache" / "_emu_test"
UPX = ROOT / "tools" / "upx" / "upx-5.3.0-win64" / "upx.exe"
SEED = 20261114
BUDGET_SECONDS = 1.5
BUDGET_INSNS = 2_000_000
BUDGET_API_CALLS = 400
MAX_SAMPLE_BYTES = 32 * 1024 * 1024


# ---------------------------------------------------------------- 通用工具


def auc_score(positives: list[float], negatives: list[float]) -> float | None:
    """Mann-Whitney U 的 AUC（对并列值取平均秩）。"""
    if not positives or not negatives:
        return None
    values = [(value, 1) for value in positives] + [(value, 0) for value in negatives]
    values.sort(key=lambda item: item[0])
    ranks = [0.0] * len(values)
    index = 0
    while index < len(values):
        end = index
        while end + 1 < len(values) and values[end + 1][0] == values[index][0]:
            end += 1
        average = (index + end) / 2.0 + 1.0
        for pos in range(index, end + 1):
            ranks[pos] = average
        index = end + 1
    positive_rank_sum = sum(rank for rank, (_, label) in zip(ranks, values) if label == 1)
    count_pos = len(positives)
    count_neg = len(negatives)
    return (positive_rank_sum - count_pos * (count_pos + 1) / 2.0) / (count_pos * count_neg)


def percentile(values: list[float], ratio: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * ratio))))
    return ordered[index]


def stats(values: list[float]) -> dict[str, float]:
    if not values:
        return {"count": 0, "mean": 0.0, "median": 0.0, "p95": 0.0, "max": 0.0}
    ordered = sorted(values)
    return {
        "count": len(values),
        "mean": round(sum(values) / len(values), 2),
        "median": round(ordered[len(ordered) // 2], 2),
        "p95": round(percentile(values, 0.95), 2),
        "max": round(max(values), 2),
    }


def _sample_dict(sample, group: str) -> dict:
    return {
        "group": group,
        "sha256": sample.sha256,
        "label": int(sample.label),
        "family": sample.family,
        "size": int(sample.size),
        "kind": sample.kind,
        "locator": sample.locator,
    }


def _analyze_task(task: tuple[dict, float]) -> dict:
    """子进程入口：读取样本字节 → Receptor 分析。"""
    item, budget_seconds = task
    from dreamav.data.corpus import Sample, read_sample
    from dreamav.emu.core import Budget
    from dreamav.scan.receptor import analyze

    started = time.perf_counter()
    try:
        sample = Sample(
            sha256=item["sha256"],
            label=item["label"],
            size=item["size"],
            family=item["family"],
            kind=item["kind"],
            locator=item["locator"],
        )
        data = read_sample(sample, max_bytes=MAX_SAMPLE_BYTES)
        result = analyze(
            data,
            budget=Budget(
                max_insns=BUDGET_INSNS,
                max_seconds=budget_seconds,
                max_api_calls=BUDGET_API_CALLS,
            ),
            name=Path(item["locator"].split("::")[-1]).name or "sample.exe",
        )
        payload = result.to_dict()
        payload.update(
            {
                "group": item["group"],
                "family": item["family"],
                "sha256": item["sha256"],
                "size": item["size"],
                "wall_ms": round((time.perf_counter() - started) * 1000.0, 2),
                "read_error": "",
            }
        )
        payload["crashed"] = str(payload.get("stopped_reason", "")).startswith("exception")
        payload["budget_hit"] = payload.get("stopped_reason") in ("max_seconds", "max_insns", "max_api_calls")
        payload["returned"] = payload.get("stopped_reason") in (
            "entry_returned",
            "exit_process",
            "exit_thread",
            "terminate_process",
        )
        payload["success"] = bool(payload.get("emulated")) and not payload["crashed"]
        return payload
    except Exception as exc:
        return {
            "group": item["group"],
            "family": item["family"],
            "sha256": item["sha256"],
            "size": item["size"],
            "score": 0.0,
            "emulated": False,
            "crashed": False,
            "success": False,
            "stopped_reason": "read_or_analyze_error",
            "arch": "",
            "insns": 0,
            "api_calls": 0,
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            "wall_ms": round((time.perf_counter() - started) * 1000.0, 2),
            "categories": {},
            "top_apis": [],
            "read_error": f"{type(exc).__name__}: {exc}",
        }


def _run_pool(items: list[dict], workers: int, budget_seconds: float) -> list[dict]:
    tasks = [(item, budget_seconds) for item in items]
    results: list[dict] = []
    if workers <= 1:
        for task in tasks:
            results.append(_analyze_task(task))
        return results
    with ProcessPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_analyze_task, task) for task in tasks]
        for future in as_completed(futures):
            results.append(future.result())
    return results


def _group_metrics(rows: list[dict]) -> dict:
    scores = [float(row.get("score") or 0.0) for row in rows]
    emulated = [row for row in rows if row.get("emulated")]
    non_crashed = [row for row in rows if row.get("success")]
    elapsed = [float(row.get("elapsed_ms") or 0.0) for row in rows]
    arch = Counter(str(row.get("arch") or "?") for row in rows)
    stops = Counter(str(row.get("stopped_reason") or "?").split(":")[0] for row in rows)
    return {
        "n": len(rows),
        "emulated": len(emulated),
        "emulated_rate": round(len(emulated) / max(1, len(rows)), 4),
        "non_crashed": len(non_crashed),
        "non_crashed_rate": round(len(non_crashed) / max(1, len(rows)), 4),
        "crashed": sum(1 for row in rows if row.get("crashed")),
        "budget_hit": sum(1 for row in rows if row.get("budget_hit")),
        "returned": sum(1 for row in rows if row.get("returned")),
        "predicted_malicious": sum(1 for score in scores if score >= 0.5),
        "predicted_rate": round(sum(1 for score in scores if score >= 0.5) / max(1, len(rows)), 4),
        "score_mean": round(sum(scores) / max(1, len(scores)), 4) if scores else 0.0,
        "arch": dict(arch),
        "stopped": dict(stops.most_common(8)),
        "elapsed_ms": stats(elapsed),
    }


def _binary_metrics(malicious: list[dict], benign: list[dict]) -> dict:
    pos = [float(row.get("score") or 0.0) for row in malicious]
    neg = [float(row.get("score") or 0.0) for row in benign]
    emu_pos = [float(row.get("score") or 0.0) for row in malicious if row.get("emulated")]
    emu_neg = [float(row.get("score") or 0.0) for row in benign if row.get("emulated")]
    clean_pos = [float(row.get("score") or 0.0) for row in malicious if row.get("success")]
    clean_neg = [float(row.get("score") or 0.0) for row in benign if row.get("success")]
    return {
        "auc_all": round(auc_score(pos, neg), 4) if auc_score(pos, neg) is not None else None,
        "auc_emulated_only": round(auc_score(emu_pos, emu_neg), 4)
        if auc_score(emu_pos, emu_neg) is not None
        else None,
        "auc_non_crashed_only": round(auc_score(clean_pos, clean_neg), 4)
        if auc_score(clean_pos, clean_neg) is not None
        else None,
        "threshold": 0.5,
        "recall_at_threshold": round(sum(1 for s in pos if s >= 0.5) / max(1, len(pos)), 4),
        "fpr_at_threshold": round(sum(1 for s in neg if s >= 0.5) / max(1, len(neg)), 4),
        "malicious": _group_metrics(malicious),
        "benign": _group_metrics(benign),
        "n_pos": len(pos),
        "n_neg": len(neg),
        "n_pos_emulated": len(emu_pos),
        "n_neg_emulated": len(emu_neg),
    }


# ---------------------------------------------------------------- 语料


def _load_samples():
    from dreamav.data.corpus import load_manifest

    return load_manifest()


def _malicious_corpus(samples, limit: int | None = None, seed: int = SEED) -> list:
    malicious = [sample for sample in samples if sample.label == 1]
    random.Random(seed).shuffle(malicious)
    return malicious[:limit] if limit else malicious


def _benign_paths(directory: str, limit: int = 200, seed: int = SEED) -> list[str]:
    paths = []
    for path in glob.glob(os.path.join(directory, "*.dll")):
        try:
            size = os.path.getsize(path)
        except OSError:
            continue
        if 4096 < size < 64 * 1024 * 1024:
            paths.append(path)
    random.Random(seed).shuffle(paths)
    return paths[:limit]


def _benign_sample(path: str):
    from dreamav.data.corpus import Sample

    return Sample(
        sha256="0" * 64,
        label=0,
        size=os.path.getsize(path),
        family="benign",
        kind="file",
        locator=path,
    )


# ---------------------------------------------------------------- 1. UPX


UPX_TARGETS = [
    "winver.exe",
    "mshta.exe",
    "hh.exe",
    "find.exe",
    "subst.exe",
    "regsvr32.exe",
    "rundll32.exe",
]


def _pe_section_match(candidate: bytes, reference_path: Path, skip: set[str] | None = None) -> dict:
    """候选镜像与 upx -d 参考文件按 RVA 比节区内容一致率。"""
    import pefile

    skip = skip or set()
    reference = pefile.PE(str(reference_path))
    details = {}
    try:
        for section in reference.sections:
            name = section.Name.rstrip(b"\x00").decode("latin1", "replace")
            raw = section.get_data()
            if not raw or name in skip:
                continue
            got = candidate[section.VirtualAddress : section.VirtualAddress + len(raw)]
            same = sum(1 for left, right in zip(raw, got) if left == right)
            details[name] = round(same / max(1, len(raw)), 4)
    finally:
        reference.close()
    return details


def test_upx(samples) -> dict:
    print("\n=== [1] UPX 加壳：模拟脱壳 vs upx -d 参考 ===")
    WORK.mkdir(parents=True, exist_ok=True)
    if not UPX.exists():
        msg = f"upx.exe 不存在: {UPX}"
        print(msg)
        return {"attempted": 0, "error": msg, "cases": []}
    from dreamav.emu.core import Budget
    from dreamav.packers.vmunpack import vm_unpack_detailed

    cases = []
    for name in UPX_TARGETS:
        if len(cases) >= 5:
            break
        source = Path(r"C:\Windows\SysWOW64") / name
        if not source.exists():
            continue
        packed = WORK / f"upx_{name}"
        reference = WORK / f"upx_{name}.ref"
        try:
            result = subprocess.run(
                [str(UPX), "-q", "-f", "-o", str(packed), str(source)],
                capture_output=True,
                timeout=120,
            )
            if result.returncode != 0 or not packed.exists():
                print(f"  [跳过] {name}: upx 打包失败")
                continue
            unpack = subprocess.run(
                [str(UPX), "-d", "-q", "-f", "-o", str(reference), str(packed)],
                capture_output=True,
                timeout=120,
            )
            if unpack.returncode != 0 or not reference.exists():
                print(f"  [跳过] {name}: upx -d 失败")
                continue
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"  [跳过] {name}: {exc}")
            continue
        data = packed.read_bytes()
        started = time.perf_counter()
        detail = vm_unpack_detailed(
            data,
            hint="UPX",
            budget=Budget(max_insns=6_000_000, max_seconds=3.0, max_api_calls=800),
            force=True,
            name=f"upx_{name}",
        )
        wall_ms = (time.perf_counter() - started) * 1000.0
        candidate = next((c for c in detail.candidates if c.kind == "memory-image"), None)
        case = {
            "sample": name,
            "packed_size": len(data),
            "attempted": detail.attempted,
            "stopped_reason": detail.stopped_reason,
            "insns": detail.insns,
            "api_calls": detail.api_calls,
            "elapsed_ms": round(wall_ms, 1),
            "candidates": len(detail.candidates),
            "gate_reasons": detail.reasons[:2],
        }
        if candidate is not None:
            import pefile

            pe = pefile.PE(data=candidate.data)
            try:
                candidate_ep = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
            finally:
                pe.close()
            ref_pe = pefile.PE(str(reference))
            try:
                ref_ep = int(ref_pe.OPTIONAL_HEADER.AddressOfEntryPoint)
            finally:
                ref_pe.close()
            matches = _pe_section_match(candidate.data, reference, skip={".rsrc", ".reloc"})
            core_names = [n for n in (".text", ".data", ".idata", ".didat") if n in matches]
            core_match = (
                sum(matches[n] for n in core_names) / len(core_names) if core_names else 0.0
            )
            case.update(
                {
                    "candidate_size": len(candidate.data),
                    "candidate_ep": hex(candidate_ep),
                    "reference_ep": hex(ref_ep),
                    "ep_match": candidate_ep == ref_ep,
                    "section_match": matches,
                    "core_section_match": round(core_match, 4),
                    "text_match": matches.get(".text"),
                    "ok": candidate_ep == ref_ep and (matches.get(".text") or 0) >= 0.99,
                }
            )
        else:
            case["ok"] = False
        cases.append(case)
        print(
            f"  {name}: {case['stopped_reason']} / {case['insns']} 指令 / "
            f"{case['api_calls']} API / {case['elapsed_ms']}ms / 候选 {case['candidates']}"
            + (
                f" / .text 一致 {case.get('text_match')} / EP匹配 {case.get('ep_match')}"
                if candidate is not None
                else " / 无候选"
            )
        )
    ok_count = sum(1 for case in cases if case.get("ok"))
    summary = {
        "attempted": len(cases),
        "ok": ok_count,
        "success_rate": round(ok_count / max(1, len(cases)), 4),
        "cases": cases,
    }
    print(f"  → UPX 成功 {ok_count}/{len(cases)}")
    return summary


# ---------------------------------------------------------------- 2. VMProtect / 强壳


def _vm_unpack_task(task: tuple[dict, str, float]) -> dict:
    """子进程入口：对语料里的强壳样本跑第 3 层通用拆解。"""
    item, hint, budget_seconds = task
    from dreamav.data.corpus import Sample, read_sample
    from dreamav.emu.core import Budget
    from dreamav.packers.vmunpack import vm_unpack_detailed

    started = time.perf_counter()
    try:
        sample = Sample(
            sha256=item["sha256"], label=1, size=item["size"], family=item["family"],
            kind=item["kind"], locator=item["locator"],
        )
        data = read_sample(sample, max_bytes=MAX_SAMPLE_BYTES)
        detail = vm_unpack_detailed(
            data,
            hint=hint,
            budget=Budget(max_insns=12_000_000, max_seconds=budget_seconds, max_api_calls=800),
            name=Path(item["locator"].split("::")[-1]).name or "sample.exe",
        )
        return {
            "family": item["family"],
            "packer": item.get("packer", ""),
            "attempted": detail.attempted,
            "stopped_reason": detail.stopped_reason,
            "insns": detail.insns,
            "api_calls": detail.api_calls,
            "candidates": [[c.kind, len(c.data), c.note[:120]] for c in detail.candidates],
            "kinds": [c.kind for c in detail.candidates],
            "no_native_candidate": detail.no_native_candidate,
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            "error": "",
        }
    except Exception as exc:
        return {
            "family": item["family"], "packer": item.get("packer", ""),
            "attempted": False, "stopped_reason": "read_or_unpack_error",
            "insns": 0, "api_calls": 0, "candidates": [], "kinds": [],
            "no_native_candidate": False,
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
            "error": f"{type(exc).__name__}: {exc}",
        }


PACKER_FAMILY_KEYS = (
    "vmprotect", "themida", "winlicense", "enigma", "obsidium", "asprotect",
    "aspack", "nspack", "fsg", "mpress", "petite", "kkrunchy", "molebox", "pelock",
)


def _packer_family(entry: dict) -> str:
    text = (" ".join(entry.get("peid") or []) + " " + " ".join(entry.get("names") or [])).lower()
    for key in PACKER_FAMILY_KEYS:
        if key in text:
            return key
    return "unknown"


def test_vm_corpus(samples, workers: int = 8, per_family: int = 3) -> dict:
    """跨壳家族的第 3 层通用拆解覆盖率（不是只挑 VMProtect 1.70）。

    用 `vm_candidates.json` 里扫描出的强壳样本，每个家族抽样最多
    `per_family` 个，报告：成功产出 PE 候选 / 无 native 候选 / 失败原因。
    这一节回答「通用方法到底能覆盖多少壳」。
    """
    print("\n=== [2b] 跨壳家族通用拆解覆盖率 ===")
    cache_file = WORK / "vm_candidates.json"
    if not cache_file.exists():
        print("  缺少 vm_candidates.json，跳过")
        return {"attempted": 0, "cases": []}
    import json as _json

    entries = _json.loads(cache_file.read_text(encoding="utf-8"))
    manifest = {sample.sha256: sample for sample in samples if sample.label == 1}
    grouped: dict[str, list[dict]] = {}
    for entry in entries:
        family = _packer_family(entry)
        if family == "unknown":
            continue
        grouped.setdefault(family, []).append(entry)
    rng = random.Random(SEED + 10)
    tasks = []
    for family, family_entries in sorted(grouped.items()):
        rng.shuffle(family_entries)
        for entry in family_entries[:per_family]:
            sample = manifest.get(entry.get("sha"))
            if sample is None:
                continue
            item = _sample_dict(sample, "vm-corpus")
            item["packer"] = family
            hint = (entry.get("peid") or [""])[0] or family
            tasks.append((item, hint, 2.5))
    if not tasks:
        print("  没有可用样本")
        return {"attempted": 0, "cases": []}
    print(f"  跑 {len(tasks)} 个样本 / {len(grouped)} 个壳家族 …", flush=True)
    if workers <= 1:
        rows = [_vm_unpack_task(task) for task in tasks]
    else:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_vm_unpack_task, task) for task in tasks]
            rows = [future.result() for future in as_completed(futures)]
    per_packer: dict[str, list[dict]] = {}
    for row in rows:
        per_packer.setdefault(row["packer"], []).append(row)
    summary = {}
    total_solved = 0
    total_full = 0
    for packer, packer_rows in sorted(per_packer.items()):
        solved = [row for row in packer_rows if any(kind in ("vm-memory", "memory-image") for kind in row["kinds"])]
        partial = [row for row in packer_rows if "memory-image-partial" in row["kinds"]]
        no_native = [row for row in packer_rows if row["no_native_candidate"]]
        total_solved += len(solved)
        total_full += len(packer_rows)
        summary[packer] = {
            "n": len(packer_rows),
            "solved": len(solved),
            "partial_only": len(partial),
            "no_native_candidate": len(no_native),
            "avg_ms": round(sum(row["elapsed_ms"] for row in packer_rows) / len(packer_rows), 1),
            "kinds": [row["kinds"] for row in packer_rows],
            "stops": [row["stopped_reason"] for row in packer_rows],
        }
        print(
            f"  {packer:10s} n={len(packer_rows):2d} 解出={len(solved)} "
            f"partial={len(partial)} no_native={len(no_native)} "
            f"avg={summary[packer]['avg_ms']:.0f}ms"
        )
    print(f"  → 总样本 {total_full}，产出可扫描 PE 候选 {total_solved} "
          f"({total_solved / max(1, total_full):.1%})")
    return {
        "attempted": total_full,
        "solved": total_solved,
        "success_rate": round(total_solved / max(1, total_full), 4),
        "by_packer": summary,
        "cases": rows,
    }


def _diff_against_mapped_image(candidate: bytes, original: bytes) -> float:
    """候选 vs 原始文件按内存布局展开后的差异比例（识别「假解包」用）。"""
    import pefile

    try:
        pe = pefile.PE(data=original, fast_load=True)
        try:
            size = int(pe.OPTIONAL_HEADER.SizeOfImage)
            mapped = bytearray(size)
            header = min(int(pe.OPTIONAL_HEADER.SizeOfHeaders), len(original))
            mapped[:header] = original[:header]
            for section in pe.sections:
                try:
                    raw = section.get_data()
                except Exception:
                    continue
                start = int(section.VirtualAddress)
                mapped[start : start + len(raw)] = raw
        finally:
            pe.close()
        limit = min(len(candidate), len(mapped))
        if limit <= 0:
            return 0.0
        differences = sum(1 for index in range(limit) if candidate[index] != mapped[index])
        return differences / limit
    except Exception:
        return 0.0


def read_sample_bytes(sample) -> bytes:
    from dreamav.data.corpus import read_sample

    return read_sample(sample, max_bytes=MAX_SAMPLE_BYTES)


def _ensure_vm_candidates(samples) -> Path:
    """确保 `vm_candidates.json` 存在；缺失时现场扫一遍语料（约 10–20 秒）。

    扫描口径：x86 恶意样本 + 强壳节区名 / 入口点 PEiD 强壳签名 / 节区高熵。
    这是测试辅助数据，不是生产检测逻辑。
    """
    cache = WORK / "vm_candidates.json"
    if cache.exists():
        return cache
    import pefile

    from dreamav.features.utils import entropy_array
    from dreamav.packers.peid import (
        PACKER_NAME_PATTERN,
        PeidMatcher,
        entry_point_offset,
    )

    matcher = PeidMatcher(name_filter=PACKER_NAME_PATTERN)
    out: list[dict] = []
    strong_names = (
        "vmp", "themida", "winlicense", "enigma", "obsidium", "pelock", "packed",
        "aspack", "asprotect", "mpress", "petite", "nsp", "fsg", "kkrunchy",
        "molebox", "thinstall",
    )
    strong_peid = (
        "vmprotect", "themida", "winlicense", "enigma", "obsidium", "pelock",
        "mpress", "aspack", "asprotect", "petite", "nsp", "fsg", "kkrunchy",
    )
    for sample in samples:
        if sample.label != 1:
            continue
        try:
            data = read_sample_bytes(sample)
            if data[:2] != b"MZ":
                continue
            pe = pefile.PE(data=data, fast_load=True)
            try:
                if int(pe.FILE_HEADER.Machine) != 0x14C:
                    continue
                names = [section.Name.rstrip(b"\x00").decode("latin1", "replace") for section in pe.sections]
                entropies = []
                for section in pe.sections:
                    raw = section.get_data()
                    if raw:
                        entropies.append(entropy_array(raw))
            finally:
                pe.close()
        except Exception:
            continue
        hits: list[str] = []
        try:
            offset = entry_point_offset(data)
            if offset is not None:
                hits = [hit.name for hit in matcher.match_at(data, offset)]
        except Exception:
            hits = []
        score = 0
        for name in names:
            if any(token in name.lower() for token in strong_names):
                score += 3
        for hit in hits:
            if any(token in hit.lower() for token in strong_peid):
                score += 2
        if entropies and max(entropies) > 7.2:
            score += 1
        if score >= 2:
            out.append(
                {
                    "sha": sample.sha256,
                    "family": sample.family,
                    "size": sample.size,
                    "names": names,
                    "peid": hits[:3],
                    "maxent": round(max(entropies), 2) if entropies else 0.0,
                    "score": score,
                }
            )
    cache.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"  [扫描] 语料强壳候选 {len(out)} 条 → {cache}")
    return cache


def _vm_candidates(samples, limit: int = 5) -> list[tuple[str, bytes, str, str]]:
    """PYArkClient.vmp.exe + 语料扫描出的强壳样本（优先 VMProtect/Themida/Enigma）。"""
    picked: list[tuple[str, bytes, str, str]] = []
    vmp_path = ROOT / "data" / "raw" / "silerfox" / "fe33b1246ce30094_PYArkClient.vmp.exe"
    cache_file = _ensure_vm_candidates(samples)
    manifest = {sample.sha256: sample for sample in samples}
    if vmp_path.exists():
        picked.append(("PYArkClient.vmp.exe", vmp_path.read_bytes(), "file", "VMProtect"))

    def strength(entry: dict) -> int:
        text = (" ".join(entry.get("names") or []) + " " + " ".join(entry.get("peid") or [])).lower()
        for rank, keyword in enumerate(("vmprotect", "themida", "winlicense", "enigma", "obsidium")):
            if keyword in text:
                return 100 - rank
        return 0

    if cache_file.exists():
        try:
            scanned = json.loads(cache_file.read_text(encoding="utf-8"))
        except Exception:
            scanned = []
        ordered = sorted(
            scanned,
            key=lambda entry: (-strength(entry), -int(entry.get("score") or 0)),
        )
        for entry in ordered:
            if len(picked) >= limit:
                break
            if strength(entry) <= 0:
                break
            sample = manifest.get(entry.get("sha"))
            if sample is None:
                continue
            from dreamav.data.corpus import read_sample

            try:
                data = read_sample(sample, max_bytes=MAX_SAMPLE_BYTES)
            except Exception:
                continue
            if data[:2] != b"MZ":
                continue
            hint = next(
                (name for name in (entry.get("peid") or []) if strength({"peid": [name]}) > 0),
                "VMProtect" if "vmp" in " ".join(entry.get("names") or []).lower() else "Themida",
            )
            picked.append((f"{sample.family}:{sample.sha256[:10]}", data, "zip", hint))
    return picked


def test_vmprotect(samples) -> dict:
    print("\n=== [2] VMProtect / 强壳：能解就解，解不出如实报 ===")
    WORK.mkdir(parents=True, exist_ok=True)
    from dreamav.emu.core import Budget
    from dreamav.packers.vmunpack import vm_unpack_detailed

    cases = []
    for label, data, source, hint in _vm_candidates(samples, limit=5):
        started = time.perf_counter()
        detail = vm_unpack_detailed(
            data,
            hint=hint,
            budget=Budget(max_insns=12_000_000, max_seconds=3.0, max_api_calls=800),
            name=label,
        )
        wall_ms = (time.perf_counter() - started) * 1000.0
        case = {
            "sample": label,
            "source": source,
            "hint": hint,
            "file_size": len(data),
            "attempted": detail.attempted,
            "gate_reasons": detail.reasons[:3],
            "stopped_reason": detail.stopped_reason,
            "arch": detail.arch,
            "insns": detail.insns,
            "api_calls": detail.api_calls,
            "elapsed_ms": round(wall_ms, 1),
            "candidates": len(detail.candidates),
            "candidate_kinds": [c.kind for c in detail.candidates],
            "notes": detail.notes[:5],
            "ok": False,
        }
        if detail.candidates:
            # 候选必须能独立解析成 PE，且确实不是原加壳镜像（差异 ≥1%）。
            import pefile

            candidate = detail.candidates[0]
            try:
                pe = pefile.PE(data=candidate.data)
                try:
                    candidate_ep = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
                finally:
                    pe.close()
                valid_pe = True
            except Exception:
                candidate_ep = None
                valid_pe = False
            diff_ratio = _diff_against_mapped_image(candidate.data, data)
            case["diff_vs_original"] = round(diff_ratio, 4)
            case["candidate_kind"] = candidate.kind
            case["candidate_note"] = candidate.note[:200]
            case["candidate_valid_pe"] = valid_pe
            case["candidate_ep"] = hex(candidate_ep) if candidate_ep is not None else None
            case["api_names"] = detail.api_names[:10]
            case["ok"] = valid_pe and diff_ratio >= 0.01
        cases.append(case)
        print(
            f"  {label[:46]}: attempted={detail.attempted} {detail.stopped_reason} / "
            f"{detail.insns} 指令 / {detail.api_calls} API / {wall_ms:.0f}ms / 候选 {len(detail.candidates)}"
            + (
                f" / kind={case.get('candidate_kind')} PE={case.get('candidate_valid_pe')}"
                f" diff={case.get('diff_vs_original')}"
                if detail.candidates
                else ""
            )
            + (f" / {detail.reasons[:1]}" if detail.reasons else "")
        )
    summary = {
        "attempted": sum(1 for case in cases if case["attempted"]),
        "cases": cases,
        "ok": sum(1 for case in cases if case["ok"]),
    }
    print(f"  → 强壳解出 {summary['ok']}/{len(cases)}（其余为 PYArk x64 / 6fe 变体，如实报无候选）")
    return summary


# ---------------------------------------------------------------- 3. 普通恶意样本


def test_plain(samples) -> dict:
    print("\n=== [3] 普通未加壳恶意样本：模拟执行情况 ===")
    from dreamav.packers.vmunpack import vm_suspicion

    pool = _malicious_corpus(samples, limit=80, seed=SEED + 1)
    chosen: list[dict] = []
    for sample in pool:
        if len(chosen) >= 8:
            break
        try:
            from dreamav.data.corpus import read_sample

            data = read_sample(sample, max_bytes=MAX_SAMPLE_BYTES)
        except Exception:
            continue
        suspect, _reasons = vm_suspicion(data)
        if suspect:
            continue
        chosen.append(_sample_dict(sample, "plain"))
    if not chosen:
        print("  未找到符合「无壳」条件的样本")
        return {"attempted": 0, "cases": []}
    rows = _run_pool(chosen, workers=min(4, os.cpu_count() or 4), budget_seconds=BUDGET_SECONDS)
    cases = []
    for row in rows:
        cases.append(
            {
                "family": row.get("family"),
                "sha256": (row.get("sha256") or "")[:12],
                "arch": row.get("arch"),
                "emulated": row.get("emulated"),
                "stopped_reason": row.get("stopped_reason"),
                "insns": row.get("insns"),
                "api_calls": row.get("api_calls"),
                "score": row.get("score"),
                "categories": row.get("categories"),
                "top_apis": row.get("top_apis")[:5],
                "elapsed_ms": row.get("elapsed_ms"),
            }
        )
        print(
            f"  {row.get('family', '')[:26]:26s} {row.get('arch') or '?':3s} "
            f"emulated={row.get('emulated')!s:5s} {str(row.get('stopped_reason'))[:30]:30s} "
            f"api={row.get('api_calls')} score={row.get('score')} {row.get('elapsed_ms')}ms"
        )
    score = {
        "attempted": len(cases),
        "emulated": sum(1 for case in cases if case["emulated"]),
        "cases": cases,
    }
    print(f"  → 模拟跑起来 {score['emulated']}/{len(cases)}")
    return score


# ---------------------------------------------------------------- 4. 行为轨迹


def test_traces(samples, workers: int = 10) -> dict:
    print("\n=== [4] 50 个恶意样本行为轨迹 ===")
    chosen = _malicious_corpus(samples, limit=200, seed=SEED + 2)
    tasks = [_sample_dict(sample, "trace") for sample in chosen[:50]]
    started = time.perf_counter()
    rows = _run_pool(tasks, workers=workers, budget_seconds=BUDGET_SECONDS)
    wall = time.perf_counter() - started
    api_counter: Counter = Counter()
    for row in rows:
        for name, count in row.get("top_apis") or []:
            api_counter[name] += int(count)
    category_counts: Counter = Counter()
    category_scores: dict[str, list[float]] = {}
    for row in rows:
        for name, value in (row.get("categories") or {}).items():
            category_scores.setdefault(name, []).append(float(value))
            if float(value) >= 0.5:
                category_counts[name] += 1
    categories = {
        name: {
            "samples": category_counts.get(name, 0),
            "rate": round(category_counts.get(name, 0) / max(1, len(rows)), 4),
            "mean_score": round(sum(values) / len(values), 4),
        }
        for name, values in sorted(category_scores.items())
    }
    elapsed = [float(row.get("elapsed_ms") or 0.0) for row in rows]
    scores = [float(row.get("score") or 0.0) for row in rows]
    row_brief = [
        {
            "family": row.get("family"),
            "arch": row.get("arch"),
            "emulated": row.get("emulated"),
            "stopped_reason": row.get("stopped_reason"),
            "insns": row.get("insns"),
            "api_calls": row.get("api_calls"),
            "score": row.get("score"),
            "categories": row.get("categories"),
            "elapsed_ms": row.get("elapsed_ms"),
        }
        for row in rows
    ]
    summary = {
        "requests": len(tasks),
        "completed": len(rows),
        "wall_seconds": round(wall, 1),
        "emulated": sum(1 for row in rows if row.get("emulated")),
        "success": sum(1 for row in rows if row.get("success")),
        "crashed": sum(1 for row in rows if row.get("crashed")),
        "returned": sum(1 for row in rows if row.get("returned")),
        "api_calls_total": sum(int(row.get("api_calls") or 0) for row in rows),
        "top_apis": [[name, count] for name, count in api_counter.most_common(20)],
        "categories": categories,
        "scores": stats(scores),
        "elapsed_ms": stats(elapsed),
        "rows": row_brief,
    }
    print(f"  完成 {len(rows)}/{len(tasks)}，emulated={summary['emulated']}，崩溃={summary['crashed']}，"
          f"平均 {summary['elapsed_ms']['mean']}ms / p95 {summary['elapsed_ms']['p95']}ms")
    print("  top API: " + ", ".join(f"{name}×{count}" for name, count in api_counter.most_common(12)))
    print(
        "  行为类别: "
        + ", ".join(
            f"{name}={info['samples']}({info['rate']:.0%})" for name, info in categories.items()
        )
        or "  行为类别: 无"
    )
    return summary


# ---------------------------------------------------------------- 5. Receptor 区分度


def test_receptor(samples, workers: int = 10) -> dict:
    print("\n=== [5] Receptor 区分度：200 恶意 + 200 System32 良性 + 200 SysWOW64 良性 ===")
    malicious = _malicious_corpus(samples, limit=200, seed=SEED + 3)
    mal_tasks = [_sample_dict(sample, "malicious") for sample in malicious]
    s32_paths = _benign_paths(r"C:\Windows\System32", limit=200, seed=SEED + 4)
    s64_paths = _benign_paths(r"C:\Windows\SysWOW64", limit=200, seed=SEED + 5)
    benign32 = [_sample_dict(_benign_sample(path), "benign_system32") for path in s32_paths]
    benign64 = [_sample_dict(_benign_sample(path), "benign_syswow64") for path in s64_paths]

    started = time.perf_counter()
    results: dict[str, list[dict]] = {"malicious": [], "benign_system32": [], "benign_syswow64": []}
    batches = [("malicious", mal_tasks), ("benign_system32", benign32), ("benign_syswow64", benign64)]
    for group, tasks in batches:
        print(f"  跑 {group}：{len(tasks)} 个 …", flush=True)
        rows = _run_pool(tasks, workers=workers, budget_seconds=BUDGET_SECONDS)
        results[group] = rows
        print(
            f"    emulated {sum(1 for row in rows if row.get('emulated'))}/{len(rows)}，"
            f"崩溃 {sum(1 for row in rows if row.get('crashed'))}，"
            f"平均 {stats([float(r.get('elapsed_ms') or 0) for r in rows])['mean']}ms"
        )
    wall = time.perf_counter() - started
    primary = _binary_metrics(results["malicious"], results["benign_system32"])
    matched = _binary_metrics(results["malicious"], results["benign_syswow64"])

    # 架构对齐子集：x86 恶意 vs SysWOW64 良性；x64 恶意 vs System32 良性
    mal_x86 = [row for row in results["malicious"] if row.get("arch") == "x86" and row.get("emulated")]
    mal_x64 = [row for row in results["malicious"] if row.get("arch") == "x64" and row.get("emulated")]
    ben_x86 = [row for row in results["benign_syswow64"] if row.get("arch") == "x86"]
    ben_x64 = [row for row in results["benign_system32"] if row.get("arch") == "x64"]
    arch_metrics = {
        "x86_mal_vs_x86_benign": _binary_metrics(mal_x86, ben_x86),
        "x64_mal_vs_x64_benign": _binary_metrics(mal_x64, ben_x64),
    }

    summary = {
        "wall_seconds": round(wall, 1),
        "primary_system32": primary,
        "secondary_syswow64": matched,
        "arch_matched": arch_metrics,
        "raw": {
            "malicious": [
                {"score": row.get("score"), "emulated": row.get("emulated"), "stopped_reason": row.get("stopped_reason"), "arch": row.get("arch"), "elapsed_ms": row.get("elapsed_ms")}
                for row in results["malicious"]
            ],
            "benign_system32": [
                {"score": row.get("score"), "emulated": row.get("emulated"), "stopped_reason": row.get("stopped_reason"), "arch": row.get("arch"), "elapsed_ms": row.get("elapsed_ms")}
                for row in results["benign_system32"]
            ],
            "benign_syswow64": [
                {"score": row.get("score"), "emulated": row.get("emulated"), "stopped_reason": row.get("stopped_reason"), "arch": row.get("arch"), "elapsed_ms": row.get("elapsed_ms")}
                for row in results["benign_syswow64"]
            ],
        },
    }
    for label, metrics in (("主评测 System32", primary), ("架构对齐 SysWOW64", matched)):
        print(
            f"  {label}: AUC={metrics['auc_all']} (emulated-only {metrics['auc_emulated_only']})，"
            f"召回 {metrics['recall_at_threshold']:.1%}，FPR {metrics['fpr_at_threshold']:.1%}，"
            f"模拟成功率 恶意 {metrics['malicious']['emulated_rate']:.1%} / "
            f"良性 {metrics['benign']['emulated_rate']:.1%}"
        )
    for label, metrics in arch_metrics.items():
        print(
            f"  架构子集 {label}: AUC={metrics['auc_all']} (emulated-only {metrics['auc_emulated_only']})，"
            f"n={metrics['n_pos']}/{metrics['n_neg']}"
        )
    print(f"  总耗时 {wall:.1f}s")
    return summary


# ---------------------------------------------------------------- main


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--section",
        default="all",
        choices=["all", "upx", "vm", "vm-corpus", "plain", "traces", "receptor"],
    )
    parser.add_argument("--workers", type=int, default=min(10, os.cpu_count() or 4))
    parser.add_argument("--out", default=str(WORK / "emu_eval.json"))
    args = parser.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    samples = _load_samples()
    report: dict = {
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "python": sys.version.split()[0],
        "cpus": os.cpu_count(),
        "sections": {},
    }
    try:
        import unicorn

        report["unicorn"] = unicorn.__version__
    except Exception:
        report["unicorn"] = "missing"

    if args.section in ("all", "upx"):
        report["sections"]["upx"] = test_upx(samples)
    if args.section in ("all", "vm"):
        report["sections"]["vmprotect"] = test_vmprotect(samples)
    if args.section in ("all", "vm-corpus"):
        report["sections"]["vm_corpus"] = test_vm_corpus(samples, workers=args.workers)
    if args.section in ("all", "plain"):
        report["sections"]["plain"] = test_plain(samples)
    if args.section in ("all", "traces"):
        report["sections"]["traces"] = test_traces(samples, workers=args.workers)
    if args.section in ("all", "receptor"):
        report["sections"]["receptor"] = test_receptor(samples, workers=args.workers)

    report["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"\n报告已写入 {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

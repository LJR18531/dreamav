"""完整引擎评估：真实样本检出率 vs 良性误报率。

数据集：
- 恶意：theZoo 的 144 个加密样本包（每个一个家族，含 RAT/后门/勒索/加壳样本）
        在内存中解密读取，绝不落盘明文；
- 良性：系统 DLL/EXE + Program Files 里的第三方软件。

输出：判定分布、检出率、误报率、漏检样本清单、加壳识别统计。
"""

from __future__ import annotations

import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dreamav.config import load_config
from dreamav.data.corpus import load_manifest, read_sample
from dreamav.scan.engine import ScanEngine
from dreamav.scan.verdict import Verdict

MAL_DIR = Path(r"E:\le\0Safe\my2dream\data\raw\thezoo")


def main() -> int:
    engine = ScanEngine(load_config(), use_cnn=True)
    for note in engine.load_notes:
        print(f"[引擎] {note}")
    print()

    # ---------------- 恶意样本 ----------------
    samples = load_manifest()
    malware = [s for s in samples if s.label == 1 and "_thezoo" in s.locator or "thezoo" in s.locator]
    if not malware:
        malware = [s for s in samples if s.label == 1][:200]

    print(f"[恶意] {len(malware)} 个样本")
    counts = Counter()
    misses: list[str] = []
    packed = 0
    unpacked_ok = 0
    started = time.perf_counter()
    for sample in malware:
        try:
            data = read_sample(sample, max_bytes=8 * 1024 * 1024)
        except Exception as exc:
            counts["read_error"] += 1
            continue
        result = engine.scan_bytes(data, label=sample.locator.split("::")[-1])
        counts[result.verdict.value] += 1
        if result.packer:
            packed += 1
        if result.unpacked and (result.unpacked.get("candidates") or []):
            unpacked_ok += 1
        if result.verdict not in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
            misses.append(f"{result.score:.4f}  {sample.family}  {Path(sample.locator.split('::')[-1]).stem[:40]}")
    mal_elapsed = time.perf_counter() - started

    detected = counts["malicious"] + counts["suspicious"]
    print(f"  判定: 恶意 {counts['malicious']} / 可疑 {counts['suspicious']} / 安全 {counts['clean']} / 错误 {counts['error']}")
    print(f"  检出(恶意+可疑): {detected}/{len(malware)} = {detected / max(1, len(malware)) * 100:.1f}%")
    print(f"  纯恶意判定: {counts['malicious']}/{len(malware)} = {counts['malicious'] / max(1, len(malware)) * 100:.1f}%")
    print(f"  识别出壳: {packed} 个；成功拆解: {unpacked_ok} 个")
    print(f"  耗时 {mal_elapsed:.1f}s（{mal_elapsed / max(1, len(malware)) * 1000:.0f} ms/样本）")
    if misses:
        print(f"  漏检 {len(misses)} 个（前 10）:")
        for item in misses[:10]:
            print(f"    {item}")

    # ---------------- 良性样本 ----------------
    benign = [s for s in samples if s.label == 0][:400]
    print(f"\n[良性] {len(benign)} 个样本")
    bcounts = Counter()
    false_positives: list[str] = []
    started = time.perf_counter()
    for sample in benign:
        try:
            data = read_sample(sample, max_bytes=8 * 1024 * 1024)
        except Exception:
            bcounts["read_error"] += 1
            continue
        result = engine.scan_bytes(data, label=sample.locator)
        bcounts[result.verdict.value] += 1
        if result.verdict is Verdict.MALICIOUS:
            false_positives.append(f"{result.score:.4f}  {sample.locator}")
    benign_elapsed = time.perf_counter() - started

    fp = bcounts["malicious"]
    print(f"  判定: 恶意 {fp} / 可疑 {bcounts['suspicious']} / 安全 {bcounts['clean']}")
    print(f"  误报率: {fp}/{len(benign)} = {fp / max(1, len(benign)) * 100:.2f}%")
    print(f"  耗时 {benign_elapsed:.1f}s（{benign_elapsed / max(1, len(benign)) * 1000:.0f} ms/样本）")
    for item in false_positives[:10]:
        print(f"    误报 {item}")

    print("\n[统计]", engine.stats)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

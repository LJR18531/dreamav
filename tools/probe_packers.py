"""侦察：语料里到底有哪些壳（用 PEiD 入口点签名快速判定）。"""

import csv
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor

ROOT = r"E:\le\0Safe\my2dream"
sys.path.insert(0, ROOT)

from dreamav.config import PROJECT_ROOT
from dreamav.data.corpus import load_manifest, read_sample
from dreamav.packers.peid import PeidMatcher, entry_point_offset


def probe(sample) -> tuple[str, str, str]:
    """返回 (sha, packer 名, 扩展名)。阶段：只在 EP 匹配，不扫全文件。"""
    try:
        data = read_sample(sample, max_bytes=8 * 1024 * 1024)
    except Exception as exc:
        return sample.sha256, f"ERR:{type(exc).__name__}", ""
    matcher = PeidMatcher()
    ep = entry_point_offset(data)
    if ep is None:
        return sample.sha256, "(non-pe)", ""
    hits = matcher.match_at(data, ep)
    if hits:
        return sample.sha256, hits[0].name, ""
    return sample.sha256, "(none)", ""


def main() -> int:
    samples = [s for s in load_manifest(PROJECT_ROOT / "data/corpus/manifest.csv") if s.label == 1]
    print(f"恶意样本 {len(samples)}，PEiD 入口点匹配中…")
    counter: Counter = Counter()
    examples: dict[str, list[str]] = {}
    with ProcessPoolExecutor(max_workers=8) as pool:
        for i, (sha, name, _ext) in enumerate(pool.map(probe, samples, chunksize=16), 1):
            counter[name] += 1
            if name not in ("(none)", "(non-pe)") and not name.startswith("ERR:"):
                examples.setdefault(name, []).append(sha)
            if i % 400 == 0:
                print(f"  {i}/{len(samples)}")
    print("\n壳分布 top30：")
    for name, n in counter.most_common(30):
        print(f"  {n:>5}  {name}")
    print("\n每个壳的前 3 个样例 sha（可直接拿来做解壳测试）：")
    for name, shas in sorted(examples.items(), key=lambda kv: -len(kv[1]))[:25]:
        print(f"  {name:<28} {len(shas):>4} 个  e.g. {', '.join(s[:12] for s in shas[:3])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

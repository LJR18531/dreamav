"""按 PEiD 壳名从语料里挑样本（解壳测试集）。

用法
----
    python tools/pick_packed_samples.py --build          # 建索引（约 1 分钟）
    python tools/pick_packed_samples.py --list           # 看壳分布
    python tools/pick_packed_samples.py --pick FSG --count 10 --out data/tmp/fsg

设计
----
- 只扫 ``label == 1`` 的恶意样本；PEiD 只用**入口点**签名（与
  ``dreamav.packers.peid`` 入口点签名同口径，慢的无非是全文件扫描）。
- 结果缓存到 ``data/reports/_packer_index.json``：``{sha256: [壳名, ...]}``。
  sha 是全 64 位（probe log 里只有 12 位前缀，没法直接定位样本）。
- 取字节一律走 ``dreamav.data.corpus.read_sample``：zip 内条目
  ``xxx.zip::entry``、theZoo 的 ``infected`` 密码都在内存里处理，源文件不动。

这个工具只读语料，不执行任何样本。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

INDEX_PATH = ROOT / "data" / "reports" / "_packer_index.json"
MAX_SAMPLE_BYTES = 8 * 1024 * 1024

# 测试集里的壳名正则（PEiD 全名里带厂商后缀，用子串最稳）
PACKER_ALIASES = {
    "fsg": r"fsg",
    "nspack": r"nspack|npack",
    "upack": r"upack",
    "aspack": r"aspack",
    "pecompact": r"pecompact",
    "armadillo": r"armadillo",
    "asprotect": r"asprotect",
    "themida": r"themida|winlicense",
    "execryptor": r"execryptor",
    "acprotect": r"acprotect",
    "upx": r"upx",
    "petite": r"petite",
    "mew": r"\bmew\b",
    "mpress": r"mpress",
    "safeguard": r"safeguard",
    "crinkler": r"crinkler",
}


def _probe_one(sample) -> tuple[str, str]:
    """返回 (sha256, PEiD 入口点命中的第一个壳名)。只在 EP 匹配。"""
    from dreamav.data.corpus import read_sample
    from dreamav.packers.peid import PeidMatcher, entry_point_offset

    try:
        data = read_sample(sample, max_bytes=MAX_SAMPLE_BYTES)
    except Exception as exc:  # noqa: BLE001 - 坏样本要记原因，不能让整批挂掉
        return sample.sha256, f"ERR:{type(exc).__name__}"
    ep = entry_point_offset(data)
    if ep is None:
        return sample.sha256, "(non-pe)"
    hits = PeidMatcher().match_at(data, ep)
    if not hits:
        return sample.sha256, "(none)"
    return sample.sha256, hits[0].name


def build_index(force: bool = False, workers: int = 4) -> dict:
    """扫全部恶意样本，按 sha 记录 PEiD 壳名；结果带缓存。"""
    if INDEX_PATH.exists() and not force:
        try:
            return json.loads(INDEX_PATH.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass

    from dreamav.data.corpus import load_manifest

    manifest = ROOT / "data" / "corpus" / "manifest.csv"
    samples = [s for s in load_manifest(manifest) if s.label == 1]
    started = time.perf_counter()
    entries: dict[str, str] = {}
    with ProcessPoolExecutor(max_workers=max(1, min(4, workers))) as pool:
        for i, (sha, name) in enumerate(pool.map(_probe_one, samples, chunksize=16), 1):
            entries[sha] = name
            if i % 400 == 0:
                print(f"  {i}/{len(samples)}  ({time.perf_counter() - started:.0f}s)", flush=True)
    counts: dict[str, int] = {}
    for name in entries.values():
        counts[name] = counts.get(name, 0) + 1
    index = {
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "corpus": str(manifest),
        "samples": len(samples),
        "elapsed_s": round(time.perf_counter() - started, 1),
        "counts": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
        "entries": entries,
    }
    INDEX_PATH.parent.mkdir(parents=True, exist_ok=True)
    INDEX_PATH.write_text(json.dumps(index, ensure_ascii=False), encoding="utf-8")
    return index


def index_by_alias(index: dict) -> dict[str, list[str]]:
    """把 PEiD 全名归到测试集别名：{alias: [sha, ...]}（去重、保持语料顺序）。"""
    by_alias: dict[str, list[str]] = {alias: [] for alias in PACKER_ALIASES}
    for sha, name in index.get("entries", {}).items():
        if name.startswith("(") or name.startswith("ERR:"):
            continue
        lowered = name.lower()
        for alias, pattern in PACKER_ALIASES.items():
            if re.search(pattern, lowered):
                by_alias[alias].append(sha)
                break
    return {alias: shas for alias, shas in by_alias.items() if shas}


def pick(index: dict, alias: str, count: int = 10, spread: bool | None = None) -> list:
    """按别名取 Sample 对象；``count<=0`` 表示全取。

    语料是按采集顺序排的，同一个壳的样本可能挤在同一批 zip 里。默认取
    ``count`` 条时按语料顺序均匀跨取（spread=True），避免全来自同一个压缩包。
    """
    from dreamav.data.corpus import load_manifest

    pattern = PACKER_ALIASES.get(alias, alias)
    shas = index_by_alias(index).get(alias) or []
    if not shas:  # 别名表里没有的壳名，直接按正则过滤全名
        shas = [
            sha
            for sha, name in index.get("entries", {}).items()
            if re.search(pattern, name, re.IGNORECASE) and not name.startswith("(")
        ]
    if count and count > 0 and len(shas) > count:
        if spread is False:
            chosen = shas[:count]
        else:
            step = len(shas) / count
            chosen = [shas[min(len(shas) - 1, int(i * step))] for i in range(count)]
        shas = list(dict.fromkeys(chosen))
    wanted = set(shas)
    manifest = ROOT / "data" / "corpus" / "manifest.csv"
    order = {s.sha256: n for n, s in enumerate(load_manifest(manifest))}
    picked = [s for s in load_manifest(manifest) if s.sha256 in wanted]
    picked.sort(key=lambda s: order.get(s.sha256, 1 << 30))
    return picked


def main() -> int:
    parser = argparse.ArgumentParser(description="按 PEiD 壳名挑测试样本")
    parser.add_argument("--build", action="store_true", help="重建索引（默认用缓存）")
    parser.add_argument("--force", action="store_true", help="忽略缓存重建")
    parser.add_argument("--list", action="store_true", help="打印壳分布")
    parser.add_argument("--pick", default="", help="壳别名或正则，如 FSG")
    parser.add_argument("--count", type=int, default=10, help="取多少条，0=全部")
    parser.add_argument("--out", default="", help="把取出的样本写到该目录（文件名=sha12）")
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    index = build_index(force=args.build or args.force, workers=args.workers)
    if args.list or not args.pick:
        print(f"索引: {index.get('samples')} 样本 / {index.get('elapsed_s')}s，"
              f"缓存 {INDEX_PATH.name}")
        print("\nPEiD 入口点 top20:")
        for name, n in list(index.get("counts", {}).items())[:20]:
            print(f"  {n:>5}  {name}")
        print("\n测试集别名（真实条数）:")
        for alias, shas in sorted(index_by_alias(index).items(), key=lambda kv: -len(kv[1])):
            print(f"  {alias:<12} {len(shas):>4}")
        return 0

    samples = pick(index, args.pick, args.count)
    if not samples:
        print(f"没有匹配 {args.pick!r} 的样本")
        return 1
    from dreamav.data.corpus import read_sample

    print(f"{args.pick}: 取 {len(samples)} 条")
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
    for sample in samples:
        data = read_sample(sample, max_bytes=MAX_SAMPLE_BYTES)
        line = f"  {sample.sha256[:12]}  {len(data):>8}B  {sample.family[:24]:<24} {sample.locator[:90]}"
        if args.out:
            target = out / f"{sample.sha256[:12]}.bin"
            target.write_bytes(data)
            line += f"  -> {target}"
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

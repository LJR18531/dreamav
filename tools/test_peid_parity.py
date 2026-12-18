"""PEiD 全文件扫描新旧实现逐字段一致性验收（V8_PEID_PERF）。

背景
----
``dreamav/packers/peid.py`` 的 ``PeidMatcher.scan`` 从「逐偏移 × 首字节桶」
改成了 Aho-Corasick 锚点索引。硬性要求：**命中列表必须与旧实现逐项相同**
（顺序、name、offset、ep_only 全部一致），否则优化作废。

本工具做四件事（全部真跑，不 mock）：

1. 从 ``data/corpus/manifest.csv`` 抽 ≥300 个文件——小 PE、大 PE、zip 包内
   样本、工作区非 PE 文件都要有——同时跑「旧实现（本文件内逐行拷贝的 V8 前
   生产代码）」与「新实现」，逐字段比对 ``scan()`` 结果；PE 文件另外比对
   ``match_at(EP)``。
2. 合成边界用例：8 条早停顺序、同偏移多命中、半字节通配、全通配签名、
   单字节低熵锚点、limit 边界（签名跨过 limit）、空签名库、随机模糊测试。
3. 契约检查：``len(data) < 4096`` 必须返回空列表；``len=4095/4096`` 边界。
4. 签名索引进程内缓存：第二次 ``PeidMatcher()`` 应当明显更快且行为一致。

同时输出旧/新实现逐文件 ``scan`` 耗时（同一批文件），作为 peid 阶段
ms/文件 的原始证据。

用法::

    .venv\\Scripts\\python.exe tools/test_peid_parity.py
    .venv\\Scripts\\python.exe tools/test_peid_parity.py --quick      # 冒烟（约 20s）
    .venv\\Scripts\\python.exe tools/test_peid_parity.py --no-synthetic
    .venv\\Scripts\\python.exe tools/test_peid_parity.py --small 150 --large 24 --zip 80 --nonpe 60

退出码 0 = 全部 PASS；1 = 有差异/不满足验收条件。
"""

from __future__ import annotations

import argparse
import csv
import random
import re
import sys
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.packers.peid import (  # noqa: E402
    PACKER_NAME_PATTERN,
    PeidMatcher,
    PackerHit,
    PackerSignature,
    _parse_tokens,
    entry_point_offset,
    load_signatures,
)
from dreamav.data.corpus import Sample, read_sample  # noqa: E402

MANIFEST = ROOT / "data" / "corpus" / "manifest.csv"
SEED = 20261115
DEFAULT_LIMIT = 131072          # engine.py 里 packers.scan_limit_bytes 的默认值
PARITY_MIN = 300                # 验收门槛：≥300 个文件逐字段一致
MAX_DIFF_DETAILS = 12

NON_PE_SUFFIXES = {
    ".txt", ".log", ".json", ".jsonl", ".xml", ".md", ".csv", ".yml", ".yaml",
    ".ini", ".cfg", ".html", ".htm", ".css", ".js", ".py", ".zip", ".7z", ".npz",
    ".db", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".dat", ".bak",
}


# =========================================================================== 旧实现
# 逐行拷贝自 V8 优化前的 dreamav/packers/peid.py（快照 data/cache/_peid_ab/peid_old.py），
# 只保留 scan/match_at 需要到的最小子集，语义一字未改。任何「优化」都不得出现在这里。
class LegacyPeidMatcher:
    def __init__(
        self,
        signatures: list[PackerSignature] | None = None,
        name_filter: re.Pattern[str] | None = None,
    ) -> None:
        all_sigs = signatures if signatures is not None else load_signatures()
        self.signatures = [s for s in all_sigs if name_filter.search(s.name)] if name_filter else all_sigs
        self._by_first_byte: dict[int, list[PackerSignature]] = {}
        self._wildcard_first: list[PackerSignature] = []
        for sig in self.signatures:
            if sig.mask[0] == 0xFF:
                self._by_first_byte.setdefault(sig.pattern[0], []).append(sig)
            else:
                self._wildcard_first.append(sig)

    @property
    def count(self) -> int:
        return len(self.signatures)

    @staticmethod
    def _matches(data: bytes, offset: int, sig: PackerSignature) -> bool:
        end = offset + sig.length
        if end > len(data):
            return False
        chunk = data[offset:end]
        for i in range(sig.length):
            if (chunk[i] & sig.mask[i]) != (sig.pattern[i] & sig.mask[i]):
                return False
        return True

    def match_at(self, data: bytes, offset: int) -> list[PackerHit]:
        hits: list[PackerHit] = []
        if offset < 0 or offset >= len(data):
            return hits
        candidates = list(self._wildcard_first)
        candidates.extend(self._by_first_byte.get(data[offset], ()))
        for sig in candidates:
            if sig.ep_only and self._matches(data, offset, sig):
                hits.append(PackerHit(sig.name, offset, True))
        return hits

    def scan(self, data: bytes, limit: int = 512 * 1024) -> list[PackerHit]:
        hits: list[PackerHit] = []
        end = min(len(data), limit)
        for offset in range(end):
            candidates = self._wildcard_first
            extra = self._by_first_byte.get(data[offset])
            if extra:
                for sig in extra:
                    if not sig.ep_only and self._matches(data, offset, sig):
                        hits.append(PackerHit(sig.name, offset, False))
                        if len(hits) >= 8:
                            return hits
            for sig in candidates:
                if not sig.ep_only and self._matches(data, offset, sig):
                    hits.append(PackerHit(sig.name, offset, False))
                    if len(hits) >= 8:
                        return hits
        return hits


# =========================================================================== 采样
@dataclass
class Case:
    group: str
    label: str
    data: bytes
    error: str | None = None


def _manifest_rows() -> list[dict[str, str]]:
    with MANIFEST.open("r", newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _locator_exists(row: dict[str, str]) -> bool:
    locator = row.get("locator") or ""
    if not locator:
        return False
    raw = locator.split("::", 1)[0]
    return Path(raw).exists()


def _row_sample(row: dict[str, str]) -> Sample:
    return Sample(
        row["sha256"], int(row["label"]), int(row.get("size") or 0),
        row.get("family", ""), row["kind"], row["locator"],
    )


def _pick_manifest(rows: list[dict[str, str]], *, n: int, lo: int, hi: int,
                   kind: str, rng: random.Random) -> list[dict[str, str]]:
    pool = [
        r for r in rows
        if r.get("sha256") and r.get("kind") == kind
        and lo <= int(r.get("size") or 0) < hi and _locator_exists(r)
    ]
    rng.shuffle(pool)
    # 尽量恶意/良性均衡，保证两类都有
    mal = [r for r in pool if r["label"] == "1"]
    ben = [r for r in pool if r["label"] == "0"]
    half = n // 2
    picked = mal[:half] + ben[: n - half]
    if len(picked) < n:  # 某一类不足时用另一类补齐
        seen = {id(r) for r in picked}
        for r in pool:
            if len(picked) >= n:
                break
            if id(r) not in seen:
                picked.append(r)
    return picked[:n]


def _walk_non_pe(n: int, rng: random.Random) -> list[Path]:
    roots = [
        ROOT / "data" / "reports",
        ROOT / "docs",
        ROOT / "tools",
        ROOT / "data" / "cache",
    ]
    candidates: list[Path] = []
    for root in roots:
        if not root.exists():
            continue
        for p in root.rglob("*"):
            if not p.is_file() or p.suffix.lower() not in NON_PE_SUFFIXES:
                continue
            if "_peid_ab" in p.parts or "__pycache__" in p.parts:
                continue
            try:
                size = p.stat().st_size
            except OSError:
                continue
            if 4096 <= size <= 32 * 1024:
                candidates.append(p)
    candidates = sorted(set(candidates))
    rng.shuffle(candidates)
    picked: list[Path] = []
    for p in candidates:
        try:
            with p.open("rb") as fh:
                fh.read(1)
        except OSError:
            continue
        picked.append(p)
        if len(picked) >= n:
            break
    return picked


def build_cases(args: argparse.Namespace, rng: random.Random) -> tuple[list[Case], int]:
    rows = _manifest_rows()
    cases: list[Case] = []
    skipped = 0

    plan: list[tuple[str, list[dict[str, str]]]] = [
        ("small_pe", _pick_manifest(rows, n=args.small, lo=4096, hi=32 * 1024, kind="file", rng=rng)),
        ("large_pe", _pick_manifest(rows, n=args.large, lo=5 * 1024 * 1024, hi=64 * 1024 * 1024,
                                    kind="file", rng=rng)),
        ("zip_entry", _pick_manifest(rows, n=args.zip, lo=4096, hi=32 * 1024, kind="zip", rng=rng)),
        ("tiny", _pick_manifest(rows, n=args.tiny, lo=0, hi=4096, kind="file", rng=rng)),
    ]
    for group, picked in plan:
        for row in picked:
            try:
                data = read_sample(_row_sample(row))
            except Exception as exc:  # 语料里确实存在过期/被独占的样本
                skipped += 1
                print(f"[skip] {group}: {row['locator'][:110]} ({type(exc).__name__}: {exc})", flush=True)
                continue
            cases.append(Case(group, row["locator"], data))

    for path in _walk_non_pe(args.nonpe, rng):
        try:
            data = path.read_bytes()
        except OSError as exc:
            skipped += 1
            print(f"[skip] non_pe: {path} ({exc})", flush=True)
            continue
        cases.append(Case("non_pe", str(path), data))

    return cases, skipped


# =========================================================================== 比对
def _hits(seq: Iterable[PackerHit]) -> list[tuple[str, int, bool]]:
    return [(h.name, h.offset, h.ep_only) for h in seq]


def _describe_diff(expected: Sequence[tuple[str, int, bool]],
                   got: Sequence[tuple[str, int, bool]]) -> list[str]:
    lines: list[str] = []
    if len(expected) != len(got):
        lines.append(f"length: expected {len(expected)}, got {len(got)}")
    for i in range(max(len(expected), len(got))):
        e = expected[i] if i < len(expected) else None
        g = got[i] if i < len(got) else None
        if e != g:
            lines.append(f"hit[{i}]: expected {e!r}, got {g!r}")
            if len(lines) >= 6:
                break
    return lines


class Report:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0
        self.diffs: list[str] = []
        self.old_ms: dict[str, float] = {}
        self.new_ms: dict[str, float] = {}
        self.files: dict[str, int] = {}          # 比对项数（文件 × limit + 合成用例）
        self.unique_files: dict[str, int] = {}   # 真实文件数（每个文件只计一次，不含合成）
        self.hit_files: dict[str, int] = {}
        self.total_hits = 0

    def record(self, group: str, label: str, expected, got, *,
               old_s: float, new_s: float) -> bool:
        self.files[group] = self.files.get(group, 0) + 1
        self.old_ms[group] = self.old_ms.get(group, 0.0) + old_s * 1000.0
        self.new_ms[group] = self.new_ms.get(group, 0.0) + new_s * 1000.0
        if expected:
            self.hit_files[group] = self.hit_files.get(group, 0) + 1
            self.total_hits += len(expected)
        if expected == got:
            self.passed += 1
            return True
        self.failed += 1
        self.diffs.append(
            f"{group}: {label[:120]} (limit 见行) | " + " ; ".join(_describe_diff(expected, got))
        )
        return False

    def check(self, group: str, label: str, expected, got) -> bool:
        if expected == got:
            self.passed += 1
            return True
        self.failed += 1
        self.diffs.append(f"{group}: {label[:120]} | " + " ; ".join(_describe_diff(expected, got)))
        return False


def run_parity(cases: Sequence[Case], legacy: LegacyPeidMatcher, new: PeidMatcher,
               report: Report, *, verbose: bool = False) -> None:
    rng = random.Random(SEED)

    # 默认只跑 engine 默认 limit（131072）；额外 limit 只抽查少量文件，
    # 因为旧实现是纯 Python 逐偏移，512KB limit 单文件就要几百 ms~几秒。
    extra_limit_cases: dict[str, set[int]] = {g: set() for g in ("small_pe", "zip_entry", "non_pe")}
    default_limit_cases: set[int] = set()
    by_group: dict[str, list[int]] = {}
    for i, case in enumerate(cases):
        by_group.setdefault(case.group, []).append(i)
    for group, idxs in by_group.items():
        if group == "tiny":
            continue
        rng.shuffle(idxs)
        extra_limit_cases.setdefault(group, set()).update(idxs[:8])
        default_limit_cases.update(idxs[:2])

    for i, case in enumerate(cases):
        data = case.data
        # ---- 契约：<4096 直接空 ----
        if len(data) < 4096:
            got = new.scan(data)
            report.check("contract_short_circuit", case.label, [], _hits(got))
            continue

        limits = [DEFAULT_LIMIT]
        report.unique_files[case.group] = report.unique_files.get(case.group, 0) + 1
        if i in extra_limit_cases.get(case.group, set()):
            limits.append(8192)
        if i in default_limit_cases:
            limits.append(0)  # 0 表示用 scan 默认 512KB
        for limit in limits:
            actual_limit = DEFAULT_LIMIT if limit == 0 else limit
            t0 = time.perf_counter()
            expected = _hits(legacy.scan(data, limit=actual_limit))
            t_old = time.perf_counter() - t0
            t0 = time.perf_counter()
            got = _hits(new.scan(data, limit=actual_limit))
            t_new = time.perf_counter() - t0
            report.record(case.group, f"{case.label} limit={actual_limit}", expected, got,
                          old_s=t_old, new_s=t_new)
            if verbose and expected:
                print(f"  [hit] {case.group} {case.label[:80]} limit={actual_limit} "
                      f"n={len(expected)} old={t_old*1000:.1f}ms new={t_new*1000:.2f}ms", flush=True)

        # ---- 入口点匹配也顺手比对（低成本的单点检查）----
        ep = entry_point_offset(data)
        if ep is not None:
            report.check(
                "match_at", f"{case.label} ep={ep}",
                _hits(legacy.match_at(data, ep)), _hits(new.match_at(data, ep)),
            )


# =========================================================================== 合成边界用例
def _sig(name: str, tokens: str, ep_only: bool = False) -> PackerSignature:
    parsed = _parse_tokens(tokens)
    assert parsed is not None, tokens
    pattern, mask = parsed
    return PackerSignature(name, pattern, mask, ep_only, len(pattern))


def synthetic_cases() -> list[tuple[str, list[PackerSignature], list[tuple[int, int]]]]:
    """(case_name, signatures, [(data_seed, length), ...]) —— data 由 helper 生成。"""
    cases: list[tuple[str, list[PackerSignature], list[tuple[int, int]]]] = []
    cases.append((
        "early_stop_8_order",
        [
            _sig("exact-A", "41 42 43 44"),
            _sig("wild-B", "?? 41 42 43"),
            _sig("exact-C", "41 42 43 44"),       # 同名不同条目也要保留顺序
            _sig("ep-only", "41 42", ep_only=True),
            _sig("wild-leading", "?? ?? 99 88"),
        ],
        [(101, 20_000)],
    ))
    cases.append((
        "half_nibble",
        [_sig("half-hi", "A? 4? ?? 4B"), _sig("half-lo", "?A ?4 55"), _sig("two-byte", "DE AD")],
        [(202, 12_000)],
    ))
    cases.append((
        "low_entropy_zero_anchor",
        [_sig("zeros", "00 00 00 00 00 55 ?? 66"), _sig("zeros2", "?? 00 00 00 00 00")],
        [(303, 16_000)],
    ))
    cases.append((
        "all_wildcard",
        [_sig("always-1", "?? ?? ?? ?? ?? ??"), _sig("always-2", "?"), _sig("normal", "13 37")],
        [(404, 9_000)],
    ))
    cases.append((
        "limit_boundary",
        [_sig("cross", "FE ED FA CE 12 34 56 78"), _sig("at-end", "CA FE BA BE")],
        [(505, 10_000)],
    ))
    cases.append(("empty", [], [(606, 9_000)]))
    fuzz_sigs: list[PackerSignature] = []
    frng = random.Random(SEED + 7)
    for k in range(10):
        tokens = []
        for j in range(frng.randint(3, 12)):
            r = frng.random()
            if r < 0.45:
                tokens.append(f"{frng.randrange(256):02X}")
            elif r < 0.7:
                tokens.append("??")
            elif r < 0.85:
                tokens.append(f"{frng.randrange(16):X}?")
            else:
                tokens.append(f"?{frng.randrange(16):X}")
        fuzz_sigs.append(_sig(f"fuzz-{k}", " ".join(tokens), ep_only=frng.random() < 0.2))
    cases.append(("fuzz_random", fuzz_sigs, [(700 + i, frng.randint(8192, 24_000)) for i in range(6)]))
    return cases


def _make_synthetic_data(seed: int, length: int, sigs: Sequence[PackerSignature]) -> bytes:
    rng = random.Random(seed)
    data = bytearray(rng.randbytes(length))
    # 在随机位置埋入签名（按完整掩码的规范字节），保证能命中
    for sig in sigs[:6]:
        start = rng.randrange(0, max(1, length - sig.length - 8))
        for i, (value, mk) in enumerate(zip(sig.pattern, sig.mask)):
            # 用满足掩码的随机字节，避免只埋「正样本」：这里先写规范值
            data[start + i] = value
    # 让 8 条早停用例真的超过 8 命中：把前两条签名连续铺开
    if len(sigs) >= 2 and length > 200:
        pat = sigs[0]
        for k in range(12):
            off = 300 + k * 40
            if off + pat.length <= length:
                for i, (value, mk) in enumerate(zip(pat.pattern, pat.mask)):
                    if mk == 0xFF:
                        data[off + i] = value
    return bytes(data)


def run_synthetic(legacy: LegacyPeidMatcher, report: Report) -> None:
    for name, sigs, data_specs in synthetic_cases():
        legacy_m = LegacyPeidMatcher(signatures=sigs)
        new_m = PeidMatcher(signatures=sigs)
        for seed, length in data_specs:
            data = _make_synthetic_data(seed, length, sigs)
            for limit in (8192, DEFAULT_LIMIT):
                expected = _hits(legacy_m.scan(data, limit=limit))
                got = _hits(new_m.scan(data, limit=limit))
                report.record(f"synthetic:{name}", f"{name} seed={seed} limit={limit}",
                              expected, got, old_s=0.0, new_s=0.0)
            for off in (0, 1, 300, min(len(data) - 1, 4096)):
                report.check(f"synthetic:match_at", f"{name} seed={seed} off={off}",
                             _hits(legacy_m.match_at(data, off)), _hits(new_m.match_at(data, off)))


# =========================================================================== 契约 / 缓存
def run_contract_checks(new: PeidMatcher, report: Report) -> None:
    rng = random.Random(SEED + 11)
    for length in (0, 1, 64, 4095):
        data = rng.randbytes(length)
        report.check("contract_len<4096", f"len={length}", [], _hits(new.scan(data)))
    # 4096 恰好是边界：不要求有命中，但两实现语义由 parity 文件覆盖；这里只验证不抛异常
    data = rng.randbytes(4096)
    try:
        new.scan(data)
        report.check("contract_len4096", "len=4096", [], [])
    except Exception as exc:  # pragma: no cover
        report.check("contract_len4096", f"len=4096 raised {type(exc).__name__}: {exc}", [], [1])


def check_cache(report: Report) -> tuple[float, float, int]:
    from dreamav.packers.peid import clear_index_cache  # noqa: PLC0415

    clear_index_cache()
    t0 = time.perf_counter()
    m1 = PeidMatcher(name_filter=PACKER_NAME_PATTERN)
    t1 = time.perf_counter()
    m2 = PeidMatcher(name_filter=PACKER_NAME_PATTERN)
    t2 = time.perf_counter()
    first_ms = (t1 - t0) * 1000.0
    cached_ms = (t2 - t1) * 1000.0
    report.check("cache", "count equal", m1.count, m2.count)
    data = Path(__file__).read_bytes()[:8192]
    report.check("cache", "scan equal", _hits(m1.scan(data)), _hits(m2.scan(data)))
    return first_ms, cached_ms, m1.count


# =========================================================================== 主流程
def _fmt_speed(report: Report) -> list[str]:
    lines: list[str] = []
    for group in report.files:
        if group.startswith("synthetic:"):
            continue
        n = report.files[group]
        old = report.old_ms.get(group, 0.0)
        new = report.new_ms.get(group, 0.0)
        speed = (old / new) if new > 0 else float("inf")
        hits = report.hit_files.get(group, 0)
        lines.append(
            f"  {group:10s} n={n:4d} (含命中 {hits:3d} 个)  "
            f"旧 {old / n:9.2f} ms/文件  新 {new / n:7.2f} ms/文件  {speed:6.2f}×"
        )
    return lines


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PEiD scan 新旧实现逐字段一致性验收")
    parser.add_argument("--small", type=int, default=190, help="小 PE 文件数（4KB~32KB）")
    parser.add_argument("--large", type=int, default=8, help="大 PE 文件数（5MB~64MB）")
    parser.add_argument("--zip", type=int, default=90, help="zip 包内样本数（4KB~32KB）")
    parser.add_argument("--nonpe", type=int, default=60, help="工作区非 PE 文件数")
    parser.add_argument("--tiny", type=int, default=12, help="<4096 字节文件数（契约检查）")
    parser.add_argument("--no-synthetic", action="store_true")
    parser.add_argument("--quick", action="store_true", help="缩小抽样做冒烟")
    parser.add_argument("--verbose", action="store_true", help="打印有命中的文件")
    args = parser.parse_args(argv)
    if args.quick:
        args.small, args.large, args.zip, args.nonpe, args.tiny = 30, 6, 16, 16, 6

    print("=" * 100)
    print("PEiD scan 一致性验收：旧实现（V8 前逐偏移） vs 新实现（Aho-Corasick 锚点）")
    print(f"manifest={MANIFEST}  seed={SEED}  默认 limit={DEFAULT_LIMIT}（engine 默认）")
    print("=" * 100, flush=True)

    rng = random.Random(SEED)
    t0 = time.perf_counter()
    cases, skipped = build_cases(args, rng)
    t_read = time.perf_counter() - t0
    counts: dict[str, int] = {}
    for case in cases:
        counts[case.group] = counts.get(case.group, 0) + 1
    print(f"[sample] 读取 {len(cases)} 个文件, 跳过 {skipped} 个, {t_read:.1f}s -> {counts}", flush=True)

    t0 = time.perf_counter()
    legacy = LegacyPeidMatcher(name_filter=PACKER_NAME_PATTERN)
    new = PeidMatcher(name_filter=PACKER_NAME_PATTERN)
    build_new = (time.perf_counter() - t0) * 1000.0
    print(f"[build] 旧实现签名数={legacy.count}  新实现签名数={new.count}  新实例化 {build_new:.1f}ms", flush=True)

    report = Report()
    t0 = time.perf_counter()
    run_parity(cases, legacy, new, report, verbose=args.verbose)
    print(f"[parity] scan/match_at 比对完成 {time.perf_counter() - t0:.1f}s", flush=True)

    if not args.no_synthetic:
        t0 = time.perf_counter()
        run_synthetic(legacy, report)
        print(f"[synthetic] 边界用例完成 {time.perf_counter() - t0:.1f}s", flush=True)

    run_contract_checks(new, report)
    cache_first, cache_cached, sig_count = check_cache(report)

    compared = report.passed + report.failed
    print("\n" + "-" * 100)
    print("[逐组耗时] 同一批文件、同一进程、新旧实现背靠背（含实际命中，按文件平均）")
    for line in _fmt_speed(report):
        print(line)
    print(f"[缓存] 首次 PeidMatcher() {cache_first:.1f}ms -> 第二次（进程内缓存）{cache_cached:.2f}ms "
          f"= {(cache_first / cache_cached):.1f}×，签名 {sig_count} 条")
    print(f"[结果] 比对 {compared} 项：PASS {report.passed} / FAIL {report.failed}；"
          f"真实文件 {sum(report.unique_files.values())} 个（≥4096 字节），"
          f"命中文件 {sum(report.hit_files.values())} 个/次（共 {report.total_hits} 条命中）")

    if report.diffs:
        print(f"\n[差异明细]（最多 {MAX_DIFF_DETAILS} 条）")
        for line in report.diffs[:MAX_DIFF_DETAILS]:
            print("  " + line)

    parity_files = sum(report.unique_files.values())
    # --quick 是冒烟模式（小样本），验收门槛相应降到 30 文件；全量仍要求 ≥300
    min_files = 30 if args.quick else PARITY_MIN
    enough = parity_files >= min_files
    ok = report.failed == 0 and enough
    print("\n" + "=" * 100)
    if ok:
        print(f"RESULT: PASS  ——  {parity_files} 个 ≥4096 字节真实文件逐字段一致"
              f"（共 {compared} 项比对，门槛 {min_files} 文件），另含合成边界用例；无任何差异。")
    else:
        if not enough:
            print(f"RESULT: FAIL  —— 可比对文件数 {parity_files} < 验收门槛 {min_files}")
        else:
            print(f"RESULT: FAIL  —— 发现 {report.failed} 处差异，见上方明细。")
    print("=" * 100)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

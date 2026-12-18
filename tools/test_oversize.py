"""V8 大文件端到端自检：256MB 分析上限 / 真实整文件 SHA256 / 截断标记 / 缓存键 / 裁决矛盾。

这个脚本回答的不是「引擎能不能扫大文件」，而是**大文件路径上的每个口径是不是真的**：

T1 真实整文件 SHA256：manifest 里 >60MB 的真实样本，流式哈希必须等于 manifest 记录
   （上限只影响「送进分析的前 N 字节」，不能影响报告里的哈希）
T2 真实大样本扫描：117MB DingTalk 篡改样本必须判 MALICIOUS、分数 ≥ 阈值、理由里保留
   HashMismatch；`--full` 时把 21 个 >60MB 样本全扫一遍并核对 sha/truncated
T3 截断标记：cap 覆盖后 truncated=True、size=原始大小、analyzed_bytes=cap、factors.truncated
T4 截断文件的 Authenticode：必须是 skipped（不是 unparsable，更不能是 mismatch）
T5 超 cap 不串缓存键：同前缀不同尾部的两个文件，真实 sha 不同、缓存互不命中
T6 裁决矛盾修复：YARA 冲突 + 确定性证据不得把已达恶意阈值的结论压成可疑；
   同时保留「规则命中 + 模型强烈判安全 + 没有确定性证据」时降级为可疑的既有行为
T7 （--full）真实 >256MB 稀疏文件：只分析前 256MB，sha 仍是整文件真实哈希
T8 小文件耗时回归：20 个 100KB~2MB 样本平均耗时 ≤ 基线 ×1.10

用法：
    .venv\\Scripts\\python.exe tools\\test_oversize.py
    .venv\\Scripts\\python.exe tools\\test_oversize.py --full     # 21 个大样本 + >256MB 真实用例
    .venv\\Scripts\\python.exe tools\\test_oversize.py --quick    # 只跑合成用例，不扫真实大样本
退出码：0 = 全部通过；1 = 有失败。
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from dreamav.config import ANALYSIS_MAX_BYTES, load_config  # noqa: E402
from dreamav.scan.engine import ScanEngine  # noqa: E402
from dreamav.scan.verdict import ScanResult, Verdict  # noqa: E402

PASS: list[str] = []
FAIL: list[str] = []
SKIP: list[str] = []

BIG_ROW_MIN_BYTES = 60 * 1024 * 1024
DINGTALK_NAME = "24373de82fce2677_dding_start-x_64.exe"

# 小文件耗时基线（2026-11-14 本机实测，见 data/reports/v8_oversize_bench_before.json）。
# 有 JSON 时以 JSON 为准；没有就用这个兜底常量，避免在没有基线文件时静默跳过判定。
BASELINE_SMALL_MEAN_MS = 212.3
SPEEDUP_TOLERANCE = 1.10


def check(name: str, ok: bool, detail: str = "") -> None:
    (PASS if ok else FAIL).append(name if ok else f"{name}: {detail}")
    print(f"  {'✓' if ok else '✗'} {name}{'' if ok else '  ← ' + detail}")


def skip(name: str, reason: str) -> None:
    SKIP.append(f"{name}: {reason}")
    print(f"  - 跳过 {name}（{reason}）")


# ------------------------------------------------------------------ 数据
def manifest_rows() -> list[dict]:
    with (PROJECT_ROOT / "data" / "corpus" / "manifest.csv").open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def big_rows(rows: list[dict] | None = None) -> list[dict]:
    rows = rows if rows is not None else manifest_rows()
    out: list[dict] = []
    for row in rows:
        loc = row.get("locator") or ""
        if row.get("kind") != "file" or not loc:
            continue
        try:
            size = os.path.getsize(loc)
        except OSError:
            continue
        if size > BIG_ROW_MIN_BYTES:
            out.append({**row, "real_size": size})
    out.sort(key=lambda r: -int(r["real_size"]))
    return out


def small_rows(rows: list[dict] | None = None, n: int = 20) -> list[dict]:
    """与基准脚本一致的确定性抽样：按 sha 排序后等距取 20 个。"""
    rows = rows if rows is not None else manifest_rows()
    cands = []
    for row in rows:
        if row.get("kind") != "file":
            continue
        try:
            size = int(row["size"])
        except (KeyError, ValueError):
            continue
        if 100 * 1024 <= size <= 2 * 1024 * 1024 and Path(row["locator"]).is_file():
            cands.append(row)
    cands.sort(key=lambda r: r["sha256"])
    if not cands:
        return []
    step = max(1, len(cands) // n)
    return cands[::step][:n]


def sha256_stream(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


# ------------------------------------------------------------------ 引擎
def base_config():
    cfg = load_config()
    cfg.set("cache.enabled", False)
    cfg.set("logging.security_log_enabled", False)
    return cfg


def make_engine(**overrides) -> ScanEngine:
    cfg = base_config()
    for key, value in overrides.items():
        cfg.set(key, value)
    return ScanEngine(cfg, use_vision=False)


# ------------------------------------------------------------------ 合成用例
def make_sized(prefix: bytes, tail: bytes, total: int) -> bytes:
    body = prefix + tail
    if len(body) < total:
        body += b"\x00" * (total - len(body))
    return body[:total]


def system_pe_prefix(min_bytes: int = 600 * 1024) -> bytes:
    for candidate in (r"C:\Windows\System32\notepad.exe", r"C:\Windows\System32\kernel32.dll",
                      r"C:\Windows\System32\shell32.dll"):
        path = Path(candidate)
        if path.is_file():
            return path.read_bytes()[:min_bytes]
    return b"MZ" + b"\x90" * min_bytes


def signed_pe_probe(tmp: Path) -> tuple[Path, bytes] | None:
    """找一个带嵌入签名且摘要校验通过的系统 PE（用于 T4 的 skipped 判定）。"""
    from dreamav.scan.modern import verify_authenticode

    candidates = [
        Path(r"C:\Windows\System32\notepad.exe"),
        Path(r"C:\Windows\System32\mspaint.exe"),
        Path(r"C:\Windows\System32\calc.exe"),
        Path(r"C:\Windows\System32\wmplayer.exe"),
        Path(r"C:\Windows\System32\write.exe"),
        Path(r"C:\Windows\System32\charmap.exe"),
        Path(r"C:\Windows\System32\kernel32.dll"),
        Path(r"C:\Windows\System32\shell32.dll"),
        Path(r"C:\Windows\System32\user32.dll"),
        Path(r"C:\Windows\System32\advapi32.dll"),
        Path(r"C:\Windows\System32\ole32.dll"),
        Path(r"C:\Windows\System32\gdi32.dll"),
    ]
    for path in candidates:
        if not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) < 400 * 1024:
            continue
        if verify_authenticode(data).status == "ok":
            dst = tmp / f"signed_{path.name}"
            dst.write_bytes(data)
            return dst, data
    return None


class _FakeYaraEngine:
    """固定返回一条 high 严重度命中，把「规则命中」这一侧钉死。"""

    available = True
    rule_count = 1

    def scan_bytes(self, data, timeout=60):
        from dreamav.rules.yara_engine import YaraHit

        return [YaraHit(rule="V8_Test_HighSeverity", namespace="test", tags=["test"],
                        severity="high", matched_strings=1)]


def with_patches(engine: ScanEngine, *, modern_result, fn):
    """临时替换 engine.yara 与 dreamav.scan.modern.analyze，跑完恢复。"""
    import dreamav.scan.modern as modern_mod

    original_yara = engine.yara
    original_analyze = modern_mod.analyze
    engine.yara = _FakeYaraEngine()

    def fake_analyze(data, filename="", *, version_info=None, measure=True, truncated=False):
        return modern_result

    modern_mod.analyze = fake_analyze
    try:
        return fn()
    finally:
        modern_mod.analyze = original_analyze
        engine.yara = original_yara


def fake_modern(*, score: float, verdict: str, status: str, category: str = ""):
    from dreamav.scan.modern import ModernResult

    reasons = []
    if status == "mismatch":
        reasons.append("Authenticode 摘要不匹配（HashMismatch）：V8 合成用例")
    return ModernResult(
        score=score,
        verdict=verdict,
        detection=f"Motif:{category}" if category else "",
        category=category,
        reasons=reasons,
        signature={"status": status, "has_cert_table": status != "unsigned"},
        brand={},
        pup={"components": {"signature_mismatch": 0.9} if status == "mismatch" else {}},
        is_pe=True,
    )


# ------------------------------------------------------------------ 测试
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="V8 大文件端到端自检")
    parser.add_argument("--full", action="store_true", help="扫全部 21 个 >60MB 样本，并跑 >256MB 真实用例")
    parser.add_argument("--quick", action="store_true", help="跳过所有真实样本扫描（只跑合成用例）")
    args = parser.parse_args(argv)

    tmp = Path(tempfile.mkdtemp(prefix="dreamav_oversize_test_"))
    started_all = time.perf_counter()
    print("=" * 78)
    print("V8 大文件端到端自检（256MB 上限 / 真实哈希 / 截断 / 缓存键 / 裁决矛盾）")
    print(f"分析上限 ANALYSIS_MAX_BYTES = {ANALYSIS_MAX_BYTES} ({ANALYSIS_MAX_BYTES / 1048576:.0f}MB)")
    print("=" * 78)

    rows = manifest_rows()
    big = big_rows(rows)
    small = small_rows(rows)
    print(f"\n语料：>60MB 真实样本 {len(big)} 个；100KB~2MB 小样本 {len(small)} 个")

    engine = make_engine()
    base_cap = int(engine.config.get("scan.max_file_bytes", ANALYSIS_MAX_BYTES))
    print(f"引擎就绪（max_file_bytes={base_cap / 1048576:.0f}MB）")
    big_results: dict[str, ScanResult] = {}

    # ---------------------------------------------------------------- T1
    print("\nT1 真实整文件 SHA256（流式哈希 vs manifest）")
    if args.quick:
        skip("T1 真实整文件哈希", "--quick")
    elif not big:
        skip("T1 真实整文件哈希", "manifest 里没有 >60MB 样本")
    else:
        mismatch: list[str] = []
        total_bytes = sum(int(r["real_size"]) for r in big)
        t0 = time.perf_counter()
        for row in big:
            digest = sha256_stream(Path(row["locator"]))
            if digest != row["sha256"]:
                mismatch.append(f"{Path(row['locator']).name}: {digest[:16]} != {row['sha256'][:16]}")
        elapsed = time.perf_counter() - t0
        check(f"T1 {len(big)} 个 >60MB 样本的流式 SHA256 与 manifest 全部一致",
              not mismatch, "; ".join(mismatch[:3]))
        print(f"     共 {total_bytes / 1048576:.0f}MB，耗时 {elapsed:.2f}s"
              f"（{total_bytes / 1048576 / max(elapsed, 1e-6):.0f}MB/s）")

    # ---------------------------------------------------------------- T2
    print("\nT2 真实大样本扫描")
    if args.quick:
        skip("T2 真实大样本扫描", "--quick")
    else:
        targets = big if args.full else [r for r in big if Path(r["locator"]).name == DINGTALK_NAME]
        if not targets:
            skip("T2 真实大样本扫描", "没找到目标样本")
        threshold = engine.config.malicious_threshold
        for idx, row in enumerate(targets, 1):
            path = Path(row["locator"])
            t0 = time.perf_counter()
            result = engine.scan_file(path)
            ms = (time.perf_counter() - t0) * 1000.0
            big_results[path.name] = result
            name = path.name
            reasons = " | ".join(result.reasons)
            check(f"T2 {name[:44]} sha256 与 manifest 一致",
                  result.sha256 == row["sha256"], f"{result.sha256[:16]} vs {row['sha256'][:16]}")
            check(f"T2 {name[:44]} 未截断（{int(row['real_size']) / 1048576:.0f}MB < cap）",
                  result.truncated is False and int(result.size) == int(row["real_size"]),
                  f"truncated={result.truncated} size={result.size}")
            check(f"T2 {name[:44]} 判定与分数不矛盾（{result.verdict.value} {result.score:.3f}）",
                  result.verdict is Verdict.MALICIOUS or float(result.score) < threshold,
                  f"score={result.score:.3f} verdict={result.verdict.value}")
            print(f"     [{idx}/{len(targets)}] {name[:52]}: {ms:.0f}ms {result.verdict.value} "
                  f"{result.score:.3f} sig={((result.modern or {}).get('signature') or {}).get('status')}")
        dt = big_results.get(DINGTALK_NAME)
        if dt is not None:
            check("T2 DingTalk 篡改样本判 MALICIOUS",
                  dt.verdict is Verdict.MALICIOUS, f"verdict={dt.verdict.value} score={dt.score:.3f}")
            check("T2 DingTalk 理由里保留 HashMismatch",
                  any("HashMismatch" in reason for reason in dt.reasons))
            check("T2 DingTalk 不再被 YARA 冲突降级（分数与判定一致）",
                  float(dt.score) < threshold or dt.verdict is Verdict.MALICIOUS,
                  f"score={dt.score:.3f} verdict={dt.verdict.value}")

    # ---------------------------------------------------------------- T3
    print("\nT3 截断标记（cap 覆盖：1.5MB 文件 / 1MB 上限）")
    prefix = system_pe_prefix()
    truncated_file = tmp / "trunc_case.bin"
    truncated_file.write_bytes(make_sized(prefix, b"\x11" * 4096, 1536 * 1024))
    engine.config.set("scan.max_file_bytes", 1024 * 1024)
    engine._cache.clear()
    r = engine.scan_file(truncated_file)
    check("T3 truncated=True", bool(r.truncated), f"truncated={r.truncated}")
    check("T3 size 为原始文件大小", int(r.size) == 1536 * 1024, f"size={r.size}")
    check("T3 analyzed_bytes 为前 cap 字节", int(r.analyzed_bytes) == 1024 * 1024,
          f"analyzed={r.analyzed_bytes}")
    check("T3 factors 里带 truncated 标记", bool(r.factors.get("truncated")),
          f"factors.truncated={r.factors.get('truncated')}")
    engine.config.set("scan.max_file_bytes", base_cap)
    small_pe = tmp / "small_pe.bin"
    small_pe.write_bytes(prefix)
    engine._cache.clear()
    r_small = engine.scan_file(small_pe)
    check("T3 小文件 truncated=False 且 analyzed_bytes=size",
          (not r_small.truncated) and int(r_small.analyzed_bytes) == int(r_small.size) == len(prefix),
          f"truncated={r_small.truncated} analyzed={r_small.analyzed_bytes} size={r_small.size}")

    # ---------------------------------------------------------------- T4
    print("\nT4 截断文件的 Authenticode 必须是 skipped（不是 unparsable / mismatch）")
    probe = signed_pe_probe(tmp)
    if probe is None:
        skip("T4 截断签名验证", "没有找到可用的已签名系统 PE")
    else:
        signed_path, signed_data = probe
        cut = len(signed_data) // 2
        from dreamav.scan.modern import verify_authenticode

        full_status = verify_authenticode(signed_data).status
        engine.config.set("scan.max_file_bytes", cut)
        engine._cache.clear()
        r_trunc = engine.scan_file(signed_path)
        engine.config.set("scan.max_file_bytes", base_cap)
        status = ((r_trunc.modern or {}).get("signature") or {}).get("status")
        sig_source = (r_trunc.modern or {}).get("signature_source")
        check("T4 同一文件完整分析时摘要为 ok（证明 skipped 不是掩盖真实不一致）",
              full_status == "ok", f"full status={full_status}")
        check("T4 引擎判定 truncated=True", bool(r_trunc.truncated), f"truncated={r_trunc.truncated}")
        check(
            "T4 Authenticode 截断文件：skipped（内存版）或 ok（authstream 流式版）",
            status == "skipped" or (status == "ok" and sig_source == "authstream"),
            f"status={status} source={sig_source}",
        )
        check("T4 截断签名不得是 unparsable/mismatch", status not in ("unparsable", "mismatch"),
              f"status={status}")
        check("T4 截断文件不因 HashMismatch 被误判",
              float((r_trunc.modern or {}).get("score") or 0.0) < engine.config.suspicious_threshold,
              f"modern score={(r_trunc.modern or {}).get('score')}")

    # ---------------------------------------------------------------- T5
    print("\nT5 超 cap 不串缓存键（同前缀不同尾部）")
    from dreamav.scan.cache import VerdictCache

    cap = 1024 * 1024
    engine.config.set("scan.max_file_bytes", cap)
    shared_prefix = prefix + b"\x00" * (cap - len(prefix))
    file_a = tmp / "same_prefix_a.bin"
    file_b = tmp / "same_prefix_b.bin"
    file_a.write_bytes(shared_prefix + b"\xAA" * (512 * 1024))
    file_b.write_bytes(shared_prefix + b"\xBB" * (512 * 1024))
    size_a = file_a.stat().st_size
    size_b = file_b.stat().st_size
    real_a, real_b = sha256_stream(file_a), sha256_stream(file_b)
    prefix_sha = hashlib.sha256(shared_prefix).hexdigest()
    cache_dir = tmp / "cache"
    cache_dir.mkdir()
    original_cache = engine.verdict_cache
    engine.verdict_cache = VerdictCache(cache_dir / "verdicts.jsonl", "v8-oversize-test", max_entries=100)
    engine.verdict_cache._key = os.urandom(32)
    engine.verdict_cache._loaded = True
    engine._cache.clear()
    try:
        ra = engine.scan_file(file_a)
        engine._cache.clear()
        rb = engine.scan_file(file_b)
        check("T5 两个文件真实 sha 不同", ra.sha256 != rb.sha256, f"{ra.sha256[:16]} vs {rb.sha256[:16]}")
        check("T5 报告 sha 等于整文件真实 sha（不是前缀摘要）",
              ra.sha256 == real_a and rb.sha256 == real_b and ra.sha256 != prefix_sha)
        check("T5 两个文件都标 truncated", bool(ra.truncated) and bool(rb.truncated))
        check("T5 第二个文件不命中第一个文件的内存缓存", rb.cached is False, f"cached={rb.cached}")

        # 磁盘缓存：用受控条目验证 (真实 sha, 大小, 分析字节数) 三元组
        # （先清空：扫 a/b 本身可能已按各自真实 sha 存了决定性干净结果，那是正确行为）
        engine.verdict_cache._entries.clear()
        engine.verdict_cache._order.clear()
        engine.verdict_cache.put(ScanResult(
            path=str(file_a), sha256=real_a, size=size_a, verdict=Verdict.CLEAN, score=0.0,
            truncated=True, analyzed_bytes=cap,
        ))
        hit_a = engine.verdict_cache.get(real_a, size_a, cap)
        miss_b = engine.verdict_cache.get(real_b, size_b, cap)
        miss_prefix = engine.verdict_cache.get(prefix_sha, size_a, cap)
        miss_cap = engine.verdict_cache.get(real_a, size_a, cap - 1)
        check("T5 磁盘缓存按真实 sha 分开存放", hit_a is not None and miss_b is None,
              f"hit_a={hit_a is not None} miss_b={miss_b is None}")
        check("T5 前缀 sha 查不到任何缓存条目", miss_prefix is None)
        check("T5 分析字节数不同则 miss（换上限不复用旧结论）",
              hit_a is not None and miss_cap is None)
        check("T5 缓存命中后仍标 truncated",
              hit_a is not None and bool(hit_a.truncated) and hit_a.to_result("x").truncated)
    finally:
        engine.verdict_cache = original_cache
        engine.config.set("scan.max_file_bytes", base_cap)
        engine._cache.clear()

    # ---------------------------------------------------------------- T6
    print("\nT6 裁决矛盾修复（YARA 冲突分支）")
    # 轻量引擎：没有树/CNN 模型 → model_max 固定为 0，冲突分支必然命中
    light_cfg = base_config()
    light_cfg.set("knn.enabled", False)
    light_cfg.set("logging.security_log_enabled", False)
    light = ScanEngine(
        light_cfg, use_tree=False, use_cnn=False, use_yara=False,
        use_hashes=False, use_packers=False, use_enzyme=False, use_vision=False,
    )
    pe_for_branch = tmp / "branch_probe.bin"
    pe_for_branch.write_bytes(prefix)

    violent = fake_modern(score=0.9, verdict="malicious", status="mismatch",
                          category="Trojan.TamperedBinary")
    r_fix = with_patches(light, modern_result=violent, fn=lambda: light.scan_file(pe_for_branch))
    check("T6 确定性恶意证据下不被 YARA 冲突降级（MALICIOUS）",
          r_fix.verdict is Verdict.MALICIOUS,
          f"verdict={r_fix.verdict.value} score={r_fix.score:.3f}")
    check("T6 分数保持已达恶意阈值（不再出现 1.0 却可疑）",
          float(r_fix.score) >= light.config.malicious_threshold,
          f"score={r_fix.score:.3f}")
    check("T6 理由里记录「维持当前判定，不做降级」",
          any("不做降级" in reason or "维持当前判定" in reason for reason in r_fix.reasons),
          " | ".join(r_fix.reasons[:4]))

    benign_modern = fake_modern(score=0.1, verdict="clean", status="unsigned")
    light._cache.clear()
    r_keep = with_patches(light, modern_result=benign_modern, fn=lambda: light.scan_file(pe_for_branch))
    check("T6 保留既有行为：规则命中+模型判安全+无确定性证据 → 可疑",
          r_keep.verdict is Verdict.SUSPICIOUS,
          f"verdict={r_keep.verdict.value} score={r_keep.score:.3f}")
    check("T6 降级分支仍写明冲突原因",
          any("降级为可疑" in reason for reason in r_keep.reasons),
          " | ".join(r_keep.reasons[:4]))

    if args.quick:
        skip("T6 真实样本复测", "--quick")
    elif DINGTALK_NAME in big_results:
        dt = big_results[DINGTALK_NAME]
        check("T6 真实样本复测：DingTalk 篡改样本 MALICIOUS 且分数达阈值",
              dt.verdict is Verdict.MALICIOUS and float(dt.score) >= engine.config.malicious_threshold,
              f"verdict={dt.verdict.value} score={dt.score:.3f}")
        check("T6 真实样本复测：理由含 HashMismatch",
              any("HashMismatch" in reason for reason in dt.reasons))
    else:
        skip("T6 真实样本复测", "本次没有扫到 DingTalk 样本")

    # ---------------------------------------------------------------- T7
    print("\nT7 真实 >256MB 文件只分析前 256MB（--full）")
    if not args.full:
        skip("T7 >256MB 真实文件", "加 --full 才跑（约 260MB 读写）")
    else:
        big_file = tmp / "oversize_260mb.bin"
        with big_file.open("wb") as fh:
            fh.write(prefix)
            fh.seek(260 * 1024 * 1024 - 1)
            fh.write(b"\x00")
        real_sha = sha256_stream(big_file)
        engine._cache.clear()
        t0 = time.perf_counter()
        r_big = engine.scan_file(big_file)
        ms = (time.perf_counter() - t0) * 1000.0
        check("T7 truncated=True", bool(r_big.truncated), f"truncated={r_big.truncated}")
        check("T7 size 为整文件大小", int(r_big.size) == 260 * 1024 * 1024, f"size={r_big.size}")
        check("T7 analyzed_bytes 为 cap（256MB）", int(r_big.analyzed_bytes) == base_cap,
              f"analyzed={r_big.analyzed_bytes}")
        check("T7 sha256 仍是整文件真实哈希", r_big.sha256 == real_sha,
              f"{r_big.sha256[:16]} vs {real_sha[:16]}")
        print(f"     260MB 文件：{ms:.0f}ms，truncated={r_big.truncated}，"
              f"analyzed={r_big.analyzed_bytes / 1048576:.0f}MB，verdict={r_big.verdict.value}")
        big_file.unlink(missing_ok=True)

    # ---------------------------------------------------------------- T8
    print("\nT8 小文件耗时回归（同一进程内 A/B：改动前路径 vs scan_file）")
    # 只拿「基线 JSON 里的平均值」做判定会被机器负载带偏（同一份代码两次跑出
    # 171ms / 313ms 都出现过）。所以这里做**同进程交错 A/B**：
    # - 旧路径 = 读 min(size,cap) 后直接 scan_bytes（V7 的 scan_file 等价实现）
    # - 新路径 = scan_file（流式整文件哈希 + 截断标记）
    # 两条路径交替执行，负载/缓存效应被摊平，判定用的是真实回归量。
    if not small:
        skip("T8 小文件耗时", "manifest 里没有合适的 100KB~2MB 样本")
    else:
        baseline = BASELINE_SMALL_MEAN_MS
        bench_path = PROJECT_ROOT / "data" / "reports" / "v8_oversize_bench_before.json"
        baseline_src = "内置常量"
        try:
            bench = json.loads(bench_path.read_text(encoding="utf-8"))
            value = float(bench["small_summary"]["mean_ms"])
            if value > 0:
                baseline = value
                baseline_src = bench_path.name
        except (OSError, KeyError, TypeError, ValueError):
            pass
        cap = int(engine.config.get("scan.max_file_bytes", base_cap))

        def scan_old_path(path: Path) -> float:
            # 精确等价于 V7 的 scan_file：读 min(size,cap) -> scan_bytes（含读取时间）
            engine._cache.clear()
            t0 = time.perf_counter()
            with path.open("rb") as fh:
                data = fh.read(cap)
            engine.scan_bytes(data, label=str(path), size_hint=len(data))
            return (time.perf_counter() - t0) * 1000.0

        def scan_new_path(path: Path) -> float:
            engine._cache.clear()
            t0 = time.perf_counter()
            engine.scan_file(path)
            return (time.perf_counter() - t0) * 1000.0

        paths = [Path(row["locator"]) for row in small]
        old_times: list[float] = []
        new_times: list[float] = []
        engine.config.set("scan.max_file_bytes", base_cap)
        for rep in range(2):
            for path in paths:
                old_times.append(scan_old_path(path))
                new_times.append(scan_new_path(path))
        mean_old = sum(old_times) / len(old_times)
        mean_new = sum(new_times) / len(new_times)
        limit = mean_old * SPEEDUP_TOLERANCE
        check(f"T8 小文件平均耗时 {mean_new:.2f}ms ≤ 改动前 {mean_old:.2f}ms × 1.10 = {limit:.2f}ms"
              f"（{len(paths)} 个样本 × 2 轮，交错 A/B）",
              mean_new <= limit, f"{mean_new:.2f}ms > {limit:.2f}ms")
        print(f"     改动前 mean {mean_old:.2f}ms / 改动后 mean {mean_new:.2f}ms"
              f"（差 {mean_new - mean_old:+.2f}ms）")
        print(f"     参考：基线 JSON（{baseline_src}）单轮冷启动 mean {baseline:.2f}ms；"
              f"本机负载波动可达 ±80%，不作为判定依据")

    # ---------------------------------------------------------------- 汇总
    print("\n" + "=" * 78)
    print(f"结果：PASS {len(PASS)} / FAIL {len(FAIL)} / SKIP {len(SKIP)}"
          f"（总耗时 {time.perf_counter() - started_all:.1f}s）")
    if SKIP:
        for item in SKIP:
            print(f"  跳过: {item}")
    if FAIL:
        print("失败项：")
        for item in FAIL:
            print(f"  ✗ {item}")
    print("=" * 78)
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if not FAIL else 1


if __name__ == "__main__":
    raise SystemExit(main())

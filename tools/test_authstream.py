"""V8 流式 Authenticode 自检：大文件不再 skipped，且与内存版结论逐字段一致。

这个脚本回答四个问题（全部真跑真实文件，不执行样本）：

T1 一致性：从 data/corpus/manifest.csv 抽 200 个 PE（含已签名/未签名/mismatch），
   逐个比较 ``authstream.verify_authenticode_file`` 与
   ``modern.verify_authenticode(整文件字节)`` 的 status / signer / 算法 / 摘要 /
   证书计数 / error——**逐字段完全一致**才算 PASS。
T2 大文件：283MB 官方 WeChatSetup.exe（期望 ok / CN=Tencent）、117MB 被篡改的
   DingTalk（期望 mismatch）、171MB Chrome MSI（非 PE，如实报 unparsable）。
T3 代价：每个大文件在**独立子进程**里分别测「流式校验」与「整文件读入内存再校验」
   的耗时、峰值 RSS 增量、tracemalloc 峰值；流式峰值内存必须与文件大小基本无关。
T4 边界：空文件、随机字节、截断 PE、证书表长度损坏、证书目录偏移越界、PKCS#7
   损坏、证书表之后追加尾部（overlay 必须参与哈希）、layout_bytes/chunk_bytes
   无关性、路径不可读 → OSError。
T5 生产路径实证：按 engine 的 ``_read_capped_with_sha256`` 只读前 256MB，内存版
   只能 ``skipped``；流式版仍能给出 ``ok / CN=Tencent``——这正是本模块要修的误报。
T6 小文件开销：20 个 100KB~2MB 真实 PE 上，流式校验不得比「读入内存再校验」慢。

用法：
    .venv\\Scripts\\python.exe tools\\test_authstream.py            # 全量（约 20-40s）
    .venv\\Scripts\\python.exe tools\\test_authstream.py --quick    # 跳过 T2/T3/T5 大文件
    .venv\\Scripts\\python.exe tools\\test_authstream.py --limit 50 # 一致性只抽 50 个
退出码：0 = 全部通过；1 = 有失败。

产出（每次运行覆盖）：
    data/reports/authstream_consistency.json
    data/reports/authstream_bigfiles.json
    data/reports/authstream_test.json
"""

from __future__ import annotations

# Windows 控制台默认 GBK，输出 ✓/✗ 会直接崩；统一转 UTF-8
import sys as _sys
for _s in (_sys.stdout, _sys.stderr):
    try:
        _s.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

import argparse
import csv
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from dreamav.scan.authstream import DIGEST_CHUNK_BYTES, verify_authenticode_file  # noqa: E402
from dreamav.scan.modern import parse_pe_layout, verify_authenticode  # noqa: E402

PASS: list[str] = []
FAIL: list[str] = []
SKIP: list[str] = []

# 一致性抽样上限：超过这个大小的 PE 不进 T1（大文件交给 T2/T3）。
BIG_FILE_LIMIT = 64 * 1024 * 1024
# 与大文件测量无关的阈值，全部写死成可审计常量。
MAX_STREAM_RSS_MB = 64.0          # 8MB 分块 + hashlib + Python 解释器余量
MIN_MEMORY_RSS_RATIO = 0.50       # 整文件读入内存，峰值增量至少半个文件
STREAM_MS_PER_MB_LIMIT = 50.0     # 任务要求：单文件开销 <50ms/MB
STREAM_TIME_FLOOR_MS = 1000.0     # 小文件/启动噪声的固定余量
SMALL_SPEED_TOLERANCE = 1.5       # 流式 ≤ 内存版 ×1.5 + 2ms
SMALL_SPEED_FLOOR_MS = 2.0

# 逐字段比较：elapsed_ms 是测量值，不参与一致性判定；truncated 两边都应为 False。
COMPARE_FIELDS = (
    "status",
    "has_cert_table",
    "algorithm",
    "embedded_digest",
    "computed_digest",
    "signer",
    "signer_org",
    "signer_subject",
    "signer_precision",
    "certificate_count",
    "signer_count",
    "error",
    "truncated",
)

# 大文件目标（路径 + 已知期望）。期望值来自真实语料与 V8_OVERSIZE 的实测口径。
BIG_TARGETS = (
    {
        "name": "WeChatSetup.exe (283MB, 官方已签名)",
        "rel": "data/raw/wave6/benign/c29fc05630cf_WeChatSetup.exe",
        "size": 283_125_176,
        "expect_status": "ok",
        "expect_signer": "Tencent",
    },
    {
        "name": "DingTalk 篡改样本 (117MB)",
        "rel": "data/raw/wave5/Trojan.TamperedBinary.DingTalk/24373de82fce2677_dding_start-x_64.exe",
        "size": 122_919_460,
        "expect_status": "mismatch",
        "expect_signer": None,
    },
    {
        "name": "Chrome Enterprise MSI (171MB, 非 PE)",
        "rel": "data/raw/wave6/benign/ecab69b2cf54_googlechromestandaloneenterprise64.msi",
        "size": 171_634_688,
        "expect_status": "unparsable",
        "expect_signer": None,
    },
)
WECHAT_REL = BIG_TARGETS[0]["rel"]


# ------------------------------------------------------------------ 输出
def check(name: str, ok: bool, detail: str = "") -> bool:
    (PASS if ok else FAIL).append(name if ok else f"{name}: {detail}")
    print(f"  {'✓' if ok else '✗'} {name}{'' if ok else '  ← ' + detail}")
    return ok


def skip(name: str, reason: str) -> None:
    SKIP.append(f"{name}: {reason}")
    print(f"  - 跳过 {name}（{reason}）")


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def write_report(name: str, payload: dict[str, Any]) -> Path:
    out = PROJECT_ROOT / "data" / "reports" / name
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return out


# ------------------------------------------------------------------ 语料
def manifest_rows() -> list[dict[str, str]]:
    with (PROJECT_ROOT / "data" / "corpus" / "manifest.csv").open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _row_size(row: dict[str, str]) -> int | None:
    try:
        return int(row.get("size") or 0)
    except (TypeError, ValueError):
        return None


def _header_is_pe(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            head = fh.read(65536)
    except OSError:
        return False
    return parse_pe_layout(head) is not None


def _collect_pe_rows(
    pool: list[dict[str, str]],
    need: int,
    used: set[str],
    *,
    stride_div: int = 4,
) -> list[dict[str, str]]:
    """从按 sha 排序的候选池里等距抽样，最多取 ``need`` 个真实 PE。"""
    picked: list[dict[str, str]] = []
    if need <= 0 or not pool:
        return picked
    step = max(1, len(pool) // max(1, need * stride_div))
    for row in pool[::step]:
        if len(picked) >= need:
            break
        sha = row.get("sha256") or ""
        if sha in used:
            continue
        path = Path(row.get("locator") or "")
        if not path.is_file() or not _header_is_pe(path):
            continue
        picked.append(row)
        used.add(sha)
    return picked


def select_consistency_rows(target: int = 200) -> list[dict[str, str]]:
    """确定性抽样：全部恶意 PE + 良性 PE 按大小分层（小/中/大）。

    恶意 PE 不是人为挑选的特殊样本，而是 manifest 里 label=1 且 ≤64MB 的全部 PE
    （实测 58 个，其中 4 个 mismatch / 12 个 ok / 42 个 unsigned）；良性侧按
    0~2MB / 2~16MB / 16~64MB 三档等距抽样，保证既有 catalog 级别的未签名小 DLL，
    也有几 MB~几十 MB 的已签名安装器。
    """
    rows = [r for r in manifest_rows() if r.get("kind") == "file"]
    used: set[str] = set()
    malware = sorted(
        (r for r in rows if r.get("label") == "1" and (_row_size(r) or 0) <= BIG_FILE_LIMIT),
        key=lambda r: r.get("sha256") or "",
    )
    selected = _collect_pe_rows(malware, target, used)

    benign = [r for r in rows if r.get("label") == "0"]
    remaining = target - len(selected)
    if remaining > 0:
        base_share = ((0, 2 << 20, 0.72), (2 << 20, 16 << 20, 0.21), (16 << 20, BIG_FILE_LIMIT, 0.07))
        quotas: list[tuple[int, int, int]] = []
        assigned = 0
        for lo, hi, share in base_share[:-1]:
            quota = int(remaining * share)
            quotas.append((lo, hi, quota))
            assigned += quota
        quotas.append((base_share[-1][0], base_share[-1][1], remaining - assigned))
        for lo, hi, quota in quotas:
            if quota <= 0:
                continue
            pool = sorted(
                (
                    r
                    for r in benign
                    if (sz := _row_size(r)) is not None and lo <= sz < hi and Path(r.get("locator") or "").is_file()
                ),
                key=lambda r: r.get("sha256") or "",
            )
            selected.extend(_collect_pe_rows(pool, quota, used))

    if len(selected) < target:
        leftover = sorted(
            (r for r in benign if (r.get("sha256") or "") not in used),
            key=lambda r: r.get("sha256") or "",
        )
        selected.extend(_collect_pe_rows(leftover, target - len(selected), used, stride_div=8))
    return selected


# ------------------------------------------------------------------ 内存/耗时测量
try:
    import psutil
except ImportError:  # pragma: no cover - 正常环境有 psutil
    psutil = None  # type: ignore[assignment]


def _rss_mb() -> float:
    if psutil is None:
        return 0.0
    try:
        return psutil.Process().memory_info().rss / 1048576.0
    except Exception:  # pragma: no cover
        return 0.0


class RssSampler:
    """在目标操作前后采样进程 RSS，给出峰值增量（后台 1 个线程）。"""

    def __init__(self, interval: float = 0.01) -> None:
        self.interval = interval
        self.baseline = 0.0
        self.peak = 0.0
        self.final = 0.0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def __enter__(self) -> "RssSampler":
        self.baseline = _rss_mb()
        self.peak = self.baseline
        self._thread = threading.Thread(target=self._run, name="rss-sampler", daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        if psutil is None:
            return
        proc = psutil.Process()
        while not self._stop.wait(self.interval):
            try:
                value = proc.memory_info().rss / 1048576.0
            except Exception:  # pragma: no cover
                return
            if value > self.peak:
                self.peak = value

    def __exit__(self, *exc: Any) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self.final = _rss_mb()
        self.peak = max(self.peak, self.final)

    @property
    def delta(self) -> float:
        return max(0.0, self.peak - self.baseline)


def _measure_stream(path: Path, chunk_bytes: int) -> dict[str, Any]:
    from dreamav.scan.authstream import verify_authenticode_file

    with RssSampler() as sampler:
        t0 = time.perf_counter()
        sig = verify_authenticode_file(path, chunk_bytes=chunk_bytes)
        elapsed = (time.perf_counter() - t0) * 1000.0
    payload = _sig_payload(sig)
    payload.update(
        {
            "mode": "stream",
            "elapsed_ms": elapsed,
            "baseline_rss_mb": sampler.baseline,
            "peak_rss_mb": sampler.peak,
            "rss_delta_mb": sampler.delta,
        }
    )
    return payload


def _measure_memory(path: Path) -> dict[str, Any]:
    from dreamav.scan.modern import verify_authenticode

    with RssSampler() as sampler:
        t0 = time.perf_counter()
        data = path.read_bytes()
        sig = verify_authenticode(data)
        elapsed = (time.perf_counter() - t0) * 1000.0
        del data
    payload = _sig_payload(sig)
    payload.update(
        {
            "mode": "memory",
            "elapsed_ms": elapsed,
            "baseline_rss_mb": sampler.baseline,
            "peak_rss_mb": sampler.peak,
            "rss_delta_mb": sampler.delta,
        }
    )
    return payload


def _traced_peak_mb(fn: Callable[[], Any]) -> float:
    tracemalloc.start()
    try:
        fn()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return peak / 1048576.0


def _sig_payload(sig: Any) -> dict[str, Any]:
    return {
        "status": sig.status,
        "has_cert_table": bool(sig.has_cert_table),
        "algorithm": sig.algorithm,
        "signer": sig.signer,
        "signer_org": sig.signer_org,
        "signer_subject": sig.signer_subject,
        "signer_precision": sig.signer_precision,
        "embedded_digest": sig.embedded_digest,
        "computed_digest": sig.computed_digest,
        "certificate_count": int(sig.certificate_count),
        "signer_count": int(sig.signer_count),
        "error": sig.error,
        "truncated": bool(sig.truncated),
    }


# ------------------------------------------------------------------ 子进程 worker
def _run_worker(mode: str, path: Path, chunk_bytes: int = DIGEST_CHUNK_BYTES) -> dict[str, Any]:
    """在独立子进程里测量，避免同一进程的分配器残留污染 RSS 对比。"""
    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--worker",
        mode,
        "--worker-path",
        str(path),
        "--chunk-bytes",
        str(chunk_bytes),
    ]
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    started = time.perf_counter()
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        cwd=str(PROJECT_ROOT),
        timeout=900,
    )
    wall_ms = (time.perf_counter() - started) * 1000.0
    if proc.returncode != 0:
        raise RuntimeError(
            f"worker {mode} 失败（退出码 {proc.returncode}）：{proc.stderr.strip()[-1500:]}"
        )
    lines = [line for line in proc.stdout.splitlines() if line.strip().startswith("{")]
    if not lines:
        raise RuntimeError(f"worker {mode} 没有输出 JSON：{proc.stdout.strip()[-1500:]}")
    payload = json.loads(lines[-1])
    payload["worker_wall_ms"] = wall_ms
    return payload


def _worker_main(mode: str, path: Path, chunk_bytes: int) -> int:
    """子进程入口：测一次操作（耗时 + RSS 峰值），再测 tracemalloc 峰值。"""
    if mode == "stream":
        from dreamav.scan.authstream import verify_authenticode_file

        def op() -> Any:
            return verify_authenticode_file(path, chunk_bytes=chunk_bytes)

        payload = _measure_stream(path, chunk_bytes)
    elif mode == "memory":
        from dreamav.scan.modern import verify_authenticode

        def op() -> Any:
            data = path.read_bytes()
            try:
                return verify_authenticode(data)
            finally:
                del data

        payload = _measure_memory(path)
    else:  # pragma: no cover - argparse 已限制
        raise SystemExit(f"未知 worker 模式：{mode}")
    payload["python_peak_mb"] = _traced_peak_mb(op)
    payload["file_size"] = path.stat().st_size
    payload["chunk_bytes"] = chunk_bytes
    print(json.dumps(payload, ensure_ascii=False))
    return 0


# ------------------------------------------------------------------ T1 一致性
def run_consistency(limit: int) -> dict[str, Any]:
    print("\nT1 一致性：200 个真实 PE，流式 vs 整文件内存版（逐字段）")
    rows = select_consistency_rows(limit)
    print(f"     抽样 {len(rows)}/{limit} 个 PE（manifest.csv，恶意 PE 全量 + 良性按大小分层）")
    check(f"T1 抽到 {limit} 个 PE", len(rows) >= limit, f"只抽到 {len(rows)} 个")

    samples: list[dict[str, Any]] = []
    status_counts: dict[str, int] = {}
    label_counts: dict[str, int] = {}
    mismatches: list[str] = []
    field_mismatch_counts: dict[str, int] = {}
    t0 = time.perf_counter()
    total_bytes = 0
    for idx, row in enumerate(rows, 1):
        path = Path(row["locator"])
        sample: dict[str, Any] = {
            "sha256": row["sha256"],
            "label": row.get("label"),
            "family": row.get("family"),
            "path": str(path),
        }
        try:
            raw = path.read_bytes()
        except OSError as exc:
            mismatches.append(f"{path.name}: 读取失败 {exc}")
            sample["parity"] = False
            sample["error"] = f"读取失败: {exc}"
            samples.append(sample)
            continue
        total_bytes += len(raw)
        raw_size = len(raw)
        mem = verify_authenticode(raw)
        try:
            stream = verify_authenticode_file(path)
        except OSError as exc:
            mismatches.append(f"{path.name}: 流式读取失败 {exc}")
            sample["parity"] = False
            sample["error"] = f"流式读取失败: {exc}"
            samples.append(sample)
            continue
        del raw
        diffs = [f for f in COMPARE_FIELDS if getattr(mem, f) != getattr(stream, f)]
        for f in diffs:
            field_mismatch_counts[f] = field_mismatch_counts.get(f, 0) + 1
        if diffs:
            mismatches.append(f"{path.name}: {diffs}")
        status_counts[stream.status] = status_counts.get(stream.status, 0) + 1
        label = str(row.get("label"))
        label_counts[label] = label_counts.get(label, 0) + 1
        sample.update(
            {
                "size": raw_size,
                "status": stream.status,
                "signer_subject": stream.signer_subject,
                "algorithm": stream.algorithm,
                "has_cert_table": bool(stream.has_cert_table),
                "computed_digest": stream.computed_digest,
                "embedded_digest": stream.embedded_digest,
                "parity": not diffs,
                "diffs": diffs,
                "elapsed_ms": round(stream.elapsed_ms, 3),
            }
        )
        samples.append(sample)
        if idx % 50 == 0:
            print(f"     [{idx}/{len(rows)}] 已比对（累计 {total_bytes / 1048576:.0f}MB）")
    elapsed = time.perf_counter() - t0

    check(f"T1 {len(rows)} 个 PE 全部逐字段一致（status/signer/算法/摘要/计数/error）",
          not mismatches, "; ".join(mismatches[:5]))
    check(f"T1 抽样同时含已签名（ok）与未签名（unsigned）",
          status_counts.get("ok", 0) > 0 and status_counts.get("unsigned", 0) > 0,
          f"分布 {status_counts}")
    if limit >= 200:
        # 恶意 PE 全量进来时必然含 4 个 HashMismatch；小样本开发模式下不强制。
        check("T1 抽样含 HashMismatch（签名后被改）样本",
              status_counts.get("mismatch", 0) > 0, f"分布 {status_counts}")
    else:
        skip("T1 抽样含 HashMismatch", f"--limit {limit} 的小样本模式不强制")
    print(f"     status 分布：{status_counts}；label 分布：{label_counts}；"
          f"共 {total_bytes / 1048576:.0f}MB，耗时 {elapsed:.2f}s")

    payload = {
        "generated_at": _now(),
        "target": limit,
        "selected": len(rows),
        "compared": len(samples),
        "fields": list(COMPARE_FIELDS),
        "status_counts": status_counts,
        "label_counts": label_counts,
        "field_mismatch_counts": field_mismatch_counts,
        "mismatch_count": len(mismatches),
        "mismatches": mismatches[:20],
        "total_bytes": total_bytes,
        "elapsed_s": round(elapsed, 3),
        "samples": samples,
    }
    write_report("authstream_consistency.json", payload)
    return payload


# ------------------------------------------------------------------ T2/T3 大文件
def run_big_files(quick: bool) -> dict[str, Any]:
    print("\nT2/T3 大文件：status/signer + 耗时/峰值内存（独立子进程，流式 vs 整文件读入）")
    if quick:
        skip("T2/T3 大文件真实测量", "--quick")
        return {"skipped": True}

    entries: list[dict[str, Any]] = []
    for target in BIG_TARGETS:
        path = PROJECT_ROOT / target["rel"]
        name = target["name"]
        print(f"\n  · {name}")
        if not path.is_file():
            check(f"T2 {name} 文件存在", False, str(path))
            entries.append({"name": name, "path": str(path), "missing": True})
            continue
        actual_size = path.stat().st_size
        check(f"T2 {name} 文件大小与语料记录一致", actual_size == target["size"],
              f"{actual_size} != {target['size']}")

        try:
            stream = _run_worker("stream", path, DIGEST_CHUNK_BYTES)
            memory = _run_worker("memory", path)
        except Exception as exc:
            check(f"T2 {name} 子进程测量成功", False, f"{type(exc).__name__}: {exc}")
            entries.append({"name": name, "path": str(path), "error": str(exc)})
            continue

        size_mb = actual_size / 1048576.0
        check(f"T2 {name} 流式 status={stream['status']}（期望 {target['expect_status']}）",
              stream["status"] == target["expect_status"],
              f"actual={stream['status']} error={stream['error']}")
        if target["expect_signer"]:
            signer = stream.get("signer_subject") or ""
            check(f"T2 {name} 签名主体含「{target['expect_signer']}」",
                  target["expect_signer"].lower() in signer.lower(), f"signer={signer!r}")
        if stream["status"] == "ok":
            check(f"T2 {name} 流式重算摘要 == 签名内摘要",
                  stream["computed_digest"] == stream["embedded_digest"])
        elif stream["status"] == "mismatch":
            check(f"T2 {name} 流式重算摘要 != 签名内摘要（篡改证据）",
                  stream["computed_digest"] != stream["embedded_digest"])
        parity_diffs = [f for f in COMPARE_FIELDS if memory.get(f) != stream.get(f)]
        check(f"T2 {name} 流式与整文件内存版逐字段一致",
              not parity_diffs, f"{parity_diffs}")
        if stream["status"] == "unparsable":
            check(f"T2 {name} 非 PE/不可解析时 error 如实说明",
                  bool(stream["error"]), f"error={stream['error']!r}")

        # ---- T3 代价 ----
        if psutil is None:
            skip(f"T3 {name} 峰值 RSS 测量", "psutil 缺失")
        else:
            check(f"T3 {name} 流式峰值 RSS 增量 ≤ {MAX_STREAM_RSS_MB:.0f}MB",
                  stream["rss_delta_mb"] <= MAX_STREAM_RSS_MB,
                  f"delta={stream['rss_delta_mb']:.1f}MB")
            check(f"T3 {name} 整文件读入内存峰值 RSS 增量 ≥ 文件大小×{MIN_MEMORY_RSS_RATIO:.1f}",
                  memory["rss_delta_mb"] >= size_mb * MIN_MEMORY_RSS_RATIO,
                  f"delta={memory['rss_delta_mb']:.1f}MB / size={size_mb:.1f}MB")
        check(f"T3 {name} 流式 tracemalloc 峰值 ≤ {MAX_STREAM_RSS_MB:.0f}MB",
              stream["python_peak_mb"] <= MAX_STREAM_RSS_MB,
              f"python_peak={stream['python_peak_mb']:.1f}MB")
        check(f"T3 {name} 整文件版 tracemalloc 峰值 ≥ 文件大小×{MIN_MEMORY_RSS_RATIO:.1f}",
              memory["python_peak_mb"] >= size_mb * MIN_MEMORY_RSS_RATIO,
              f"python_peak={memory['python_peak_mb']:.1f}MB / size={size_mb:.1f}MB")
        limit_ms = size_mb * STREAM_MS_PER_MB_LIMIT + STREAM_TIME_FLOOR_MS
        check(f"T3 {name} 流式耗时 {stream['elapsed_ms']:.0f}ms ≤ {limit_ms:.0f}ms（{STREAM_MS_PER_MB_LIMIT:.0f}ms/MB）",
              stream["elapsed_ms"] <= limit_ms, f"{stream['elapsed_ms']:.0f}ms")
        if stream["status"] == "unparsable":
            # 非 PE 不需要读全文：流式只读头，应该远快于整文件读入。
            check(f"T3 {name} 非 PE 流式不读全文（比整文件读入快）",
                  stream["elapsed_ms"] < memory["elapsed_ms"],
                  f"{stream['elapsed_ms']:.1f}ms vs {memory['elapsed_ms']:.1f}ms")
        print(
            f"     流式 {stream['elapsed_ms']:.0f}ms / RSSΔ {stream['rss_delta_mb']:.1f}MB / "
            f"tm {stream['python_peak_mb']:.1f}MB  |  "
            f"整文件 {memory['elapsed_ms']:.0f}ms / RSSΔ {memory['rss_delta_mb']:.1f}MB / "
            f"tm {memory['python_peak_mb']:.1f}MB"
        )
        entries.append(
            {
                "name": name,
                "path": str(path),
                "size": actual_size,
                "size_mb": round(size_mb, 2),
                "expected_status": target["expect_status"],
                "stream": stream,
                "memory": memory,
                "parity_diffs": parity_diffs,
            }
        )

    payload = {
        "generated_at": _now(),
        "chunk_bytes": DIGEST_CHUNK_BYTES,
        "thresholds": {
            "max_stream_rss_mb": MAX_STREAM_RSS_MB,
            "min_memory_rss_ratio": MIN_MEMORY_RSS_RATIO,
            "stream_ms_per_mb_limit": STREAM_MS_PER_MB_LIMIT,
        },
        "files": entries,
    }
    write_report("authstream_bigfiles.json", payload)
    return payload


# ------------------------------------------------------------------ T4 边界
def _build_edge_cases(tmp: Path) -> list[dict[str, Any]]:
    src = Path(r"C:\Windows\System32\kernel32.dll")
    signed_data = src.read_bytes() if src.is_file() else b""
    if not signed_data:
        raise RuntimeError("找不到 C:\\Windows\\System32\\kernel32.dll，无法构造边界用例")
    unsigned_src = Path(r"C:\Windows\System32\notepad.exe")
    unsigned_data = unsigned_src.read_bytes() if unsigned_src.is_file() else signed_data
    layout = parse_pe_layout(signed_data)
    if layout is None or not layout.get("has_cert_table"):
        raise RuntimeError("kernel32.dll 不是带嵌入证书的 PE，无法构造边界用例")
    off = int(layout["cert_offset"])
    cdo = int(layout["cert_dir_entry_offset"])

    bad_len = bytearray(signed_data)
    bad_len[off : off + 4] = (7).to_bytes(4, "little")          # 记录长度 < 8 → 枚举中断
    bad_dir = bytearray(signed_data)
    bad_dir[cdo : cdo + 4] = (len(signed_data) + 1000).to_bytes(4, "little")  # 证书表越界
    bad_pkcs = bytearray(signed_data)
    bad_pkcs[off + 12] ^= 0xFF                                  # PKCS#7 DER 损坏

    files: list[tuple[str, bytes]] = [
        ("signed_ok", signed_data),
        ("unsigned", unsigned_data),
        ("empty", b""),
        ("random_bytes", b"X" * 5000),
        ("truncated_half", signed_data[: len(signed_data) // 2]),
        ("overlay_after_cert", signed_data + b"\xAA" * 4096),
        ("bad_cert_record_length", bytes(bad_len)),
        ("bad_cert_dir_offset", bytes(bad_dir)),
        ("bad_pkcs7", bytes(bad_pkcs)),
    ]

    cases = []
    for name, payload in files:
        path = tmp / f"{name}.bin"
        path.write_bytes(bytes(payload))
        cases.append({"name": name, "path": path})
    return cases


def run_edges() -> dict[str, Any]:
    print("\nT4 边界：非 PE / 空文件 / 截断 / 证书表损坏 / overlay / 参数无关性")
    tmp = Path(tempfile.mkdtemp(prefix="authstream_edges_"))
    results: list[dict[str, Any]] = []
    try:
        cases = _build_edge_cases(tmp)
        for case in cases:
            name = case["name"]
            path = case["path"]
            raw = path.read_bytes()
            mem = verify_authenticode(raw)
            try:
                stream = verify_authenticode_file(path)
            except OSError as exc:
                check(f"T4 {name} 流式校验不抛异常", False, f"{type(exc).__name__}: {exc}")
                continue
            diffs = [f for f in COMPARE_FIELDS if getattr(mem, f) != getattr(stream, f)]
            check(f"T4 {name} 与内存版一致（status={stream.status}）",
                  not diffs, f"{diffs} mem={mem.status} stream={stream.status}")
            # layout_bytes / chunk_bytes 无关性
            variants: list[str] = []
            for kwargs in ({"layout_bytes": 512}, {"layout_bytes": 0}, {"chunk_bytes": 4096}):
                try:
                    alt = verify_authenticode_file(path, **kwargs)
                except OSError as exc:
                    variants.append(f"{kwargs} 抛 {type(exc).__name__}")
                    continue
                alt_diffs = [f for f in COMPARE_FIELDS if getattr(alt, f) != getattr(stream, f)]
                if alt_diffs:
                    variants.append(f"{kwargs} 差异 {alt_diffs}")
            check(f"T4 {name} layout_bytes/chunk_bytes 不影响结论", not variants, "; ".join(variants))
            results.append(
                {
                    "case": name,
                    "status": stream.status,
                    "signer_subject": stream.signer_subject,
                    "error": stream.error,
                    "has_cert_table": bool(stream.has_cert_table),
                    "parity": not diffs,
                    "variant_issues": variants,
                    "size": len(raw),
                }
            )

        # 路径不可读 → OSError（由调用方处理）
        for label, bad_path in (("不存在的路径", tmp / "does_not_exist.exe"), ("目录", tmp)):
            try:
                verify_authenticode_file(bad_path)
                check(f"T4 {label} 抛 OSError", False, "没有抛异常")
            except OSError as exc:
                check(f"T4 {label} 抛 OSError", True)
                results.append({"case": label, "oserror": type(exc).__name__})

        # 截断 PE 的真实生产语义：truncated=True 的内存版是 skipped，流式版给确定结论
        signed = tmp / "signed_ok.bin"
        raw = signed.read_bytes()
        half = tmp / "truncated_for_cap.bin"
        half.write_bytes(raw[: len(raw) // 2])
        mem_trunc = verify_authenticode(half.read_bytes(), truncated=True)
        stream_half = verify_authenticode_file(half)
        check("T4 截断文件：内存版 truncated=True → skipped",
              mem_trunc.status == "skipped", f"status={mem_trunc.status}")
        # 半截文件的证书表落在文件之外：流式版只能如实报「结构不完整」，
        # 既不能 skipped（它读的是磁盘上完整存在的这个文件），也不能 mismatch。
        check("T4 截断文件：流式版给出确定结论（unparsable）而不是 skipped",
              stream_half.status == "unparsable" and stream_half.status != "skipped",
              f"status={stream_half.status} error={stream_half.error}")
        check("T4 截断文件：流式版 error 说明证书表不可读",
              bool(stream_half.error), f"error={stream_half.error!r}")
        results.append(
            {
                "case": "truncated_semantics",
                "memory_truncated_status": mem_trunc.status,
                "stream_status": stream_half.status,
                "stream_error": stream_half.error,
            }
        )
    except Exception as exc:  # 环境缺系统文件等
        check("T4 边界用例可构造", False, f"{type(exc).__name__}: {exc}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return {"generated_at": _now(), "cases": results}


# ------------------------------------------------------------------ T5 生产路径
def run_cap_demo() -> dict[str, Any]:
    print("\nT5 生产路径实证：engine 只读前 256MB 时，内存版 skipped、流式版给结论")
    from dreamav.config import ANALYSIS_MAX_BYTES, load_config
    from dreamav.scan.engine import _read_capped_with_sha256

    path = PROJECT_ROOT / WECHAT_REL
    if not path.is_file():
        skip("T5 256MB 上限实证", f"缺少 {path}")
        return {"skipped": True, "reason": "文件缺失"}
    cap = int(load_config().get("scan.max_file_bytes", ANALYSIS_MAX_BYTES))
    if cap >= path.stat().st_size:
        skip("T5 256MB 上限实证", f"配置上限 {cap} ≥ 文件大小")
        return {"skipped": True, "reason": "cap >= file_size"}
    t0 = time.perf_counter()
    data, sha, truncated = _read_capped_with_sha256(path, cap)
    read_ms = (time.perf_counter() - t0) * 1000.0
    analyzed_bytes = len(data)
    mem = verify_authenticode(data, truncated=truncated)
    stream = verify_authenticode_file(path)
    size = path.stat().st_size
    del data
    check("T5 _read_capped_with_sha256 判定为截断", truncated is True, f"truncated={truncated}")
    check(f"T5 送分析字节数 = cap（{cap / 1048576:.0f}MB）", analyzed_bytes == cap,
          f"analyzed={analyzed_bytes}")
    check("T5 内存版在截断路径上只能 skipped", mem.status == "skipped", f"status={mem.status}")
    check("T5 流式版给出 ok（不再 skipped）", stream.status == "ok", f"status={stream.status}")
    check("T5 流式版签名主体含 Tencent",
          "tencent" in (stream.signer_subject or "").lower(), f"signer={stream.signer_subject!r}")
    payload = {
        "generated_at": _now(),
        "file": str(path),
        "file_size": size,
        "cap": cap,
        "truncated": truncated,
        "analyzed_bytes": analyzed_bytes,
        "sha256_full_file": sha,
        "engine_read_ms": round(read_ms, 1),
        "memory_verified_status": mem.status,
        "memory_verified_error": mem.error,
        "stream_status": stream.status,
        "stream_signer_subject": stream.signer_subject,
        "stream_algorithm": stream.algorithm,
        "stream_elapsed_ms": round(stream.elapsed_ms, 1),
    }
    print(f"     文件 {size / 1048576:.1f}MB，cap {cap / 1048576:.0f}MB，"
          f"内存版={mem.status}，流式版={stream.status}（{stream.signer_subject}）")
    return payload


# ------------------------------------------------------------------ T6 小文件开销
def run_small_overhead(consistency: dict[str, Any]) -> dict[str, Any]:
    print("\nT6 小文件开销：流式 vs 整文件读入（100KB~2MB 真实 PE，交错 A/B）")
    samples = [
        s
        for s in consistency.get("samples", [])
        if isinstance(s.get("size"), int) and 100 * 1024 <= s["size"] <= 2 * 1024 * 1024 and s.get("path")
    ][:20]
    if len(samples) < 5:
        skip("T6 小文件开销", "一致性样本里合适的小文件不足 5 个")
        return {"skipped": True, "samples": len(samples)}
    stream_times: list[float] = []
    memory_times: list[float] = []
    for _round in range(2):
        for sample in samples:
            path = Path(sample["path"])
            t0 = time.perf_counter()
            verify_authenticode_file(path)
            stream_times.append((time.perf_counter() - t0) * 1000.0)
            t0 = time.perf_counter()
            raw = path.read_bytes()
            verify_authenticode(raw)
            memory_times.append((time.perf_counter() - t0) * 1000.0)
            del raw
    mean_stream = sum(stream_times) / len(stream_times)
    mean_memory = sum(memory_times) / len(memory_times)
    limit = mean_memory * SMALL_SPEED_TOLERANCE + SMALL_SPEED_FLOOR_MS
    check(
        f"T6 流式小文件均值 {mean_stream:.2f}ms ≤ 内存版 {mean_memory:.2f}ms×{SMALL_SPEED_TOLERANCE}"
        f"+{SMALL_SPEED_FLOOR_MS:.0f}ms = {limit:.2f}ms",
        mean_stream <= limit,
        f"{mean_stream:.2f}ms > {limit:.2f}ms",
    )
    print(f"     流式 mean {mean_stream:.2f}ms；整文件 mean {mean_memory:.2f}ms"
          f"（{len(samples)} 个样本 × 2 轮）")
    return {
        "generated_at": _now(),
        "samples": len(samples),
        "rounds": 2,
        "mean_stream_ms": round(mean_stream, 3),
        "mean_memory_ms": round(mean_memory, 3),
        "limit_ms": round(limit, 3),
    }


# ------------------------------------------------------------------ main
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="V8 流式 Authenticode 自检")
    parser.add_argument("--quick", action="store_true", help="跳过 T2/T3/T5 大文件（默认全量）")
    parser.add_argument("--limit", type=int, default=200, help="T1 一致性抽样数量，默认 200")
    parser.add_argument("--worker", choices=("stream", "memory"), help=argparse.SUPPRESS)
    parser.add_argument("--worker-path", help=argparse.SUPPRESS)
    parser.add_argument("--chunk-bytes", type=int, default=DIGEST_CHUNK_BYTES, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.worker:
        if not args.worker_path:
            parser.error("--worker 需要 --worker-path")
        return _worker_main(args.worker, Path(args.worker_path), args.chunk_bytes)

    started_all = time.perf_counter()
    print("=" * 82)
    print("V8 流式 Authenticode 自检（大文件不再 skipped / 与内存版逐字段一致）")
    print(f"Python {platform.python_version()} · {platform.platform()}")
    print(f"authstream chunk = {DIGEST_CHUNK_BYTES / 1048576:.0f}MB"
          f" · psutil={'可用' if psutil is not None else '缺失'}")
    print("=" * 82)

    consistency = run_consistency(args.limit)
    big = run_big_files(args.quick)
    edges = run_edges()
    cap_demo = run_cap_demo() if not args.quick else {"skipped": True, "reason": "--quick"}
    small_speed = run_small_overhead(consistency)

    total = time.perf_counter() - started_all
    summary = {
        "generated_at": _now(),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "consistency": {
            k: consistency.get(k)
            for k in ("target", "selected", "compared", "status_counts", "label_counts", "mismatch_count")
        },
        "big_files": {
            "files": [
                {
                    "name": entry.get("name"),
                    "size": entry.get("size"),
                    "stream_status": (entry.get("stream") or {}).get("status"),
                    "stream_signer": (entry.get("stream") or {}).get("signer_subject"),
                    "stream_elapsed_ms": (entry.get("stream") or {}).get("elapsed_ms"),
                    "stream_rss_delta_mb": (entry.get("stream") or {}).get("rss_delta_mb"),
                    "memory_elapsed_ms": (entry.get("memory") or {}).get("elapsed_ms"),
                    "memory_rss_delta_mb": (entry.get("memory") or {}).get("rss_delta_mb"),
                }
                for entry in big.get("files", [])
            ]
        },
        "edges": edges,
        "cap_demo": cap_demo,
        "small_overhead": small_speed,
        "pass": list(PASS),
        "fail": list(FAIL),
        "skip": list(SKIP),
        "totals": {"pass": len(PASS), "fail": len(FAIL), "skip": len(SKIP)},
        "elapsed_s": round(total, 1),
    }
    report = write_report("authstream_test.json", summary)

    print("\n" + "=" * 82)
    print(f"结果：PASS {len(PASS)} / FAIL {len(FAIL)} / SKIP {len(SKIP)}（总耗时 {total:.1f}s）")
    if SKIP:
        for item in SKIP:
            print(f"  跳过: {item}")
    if FAIL:
        print("失败项：")
        for item in FAIL:
            print(f"  ✗ {item}")
    print(f"报告：{report.relative_to(PROJECT_ROOT)}")
    print("=" * 82)
    return 0 if not FAIL else 1


if __name__ == "__main__":
    raise SystemExit(main())

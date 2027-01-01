"""0.58.0 实时文件防护 Rust 化后的真实基准。

覆盖：
1. 425 MiB 大文件裸顺序读取基线（对应外部测试的“无扫描”速度）；
2. Rust realtime.scan 单次流式快扫（整文件 SHA-256 + 4MiB 前缀/64KiB 尾部）；
3. R0 文件门控 broker 冷启动/命中缓存耗时（Rust 快路径 vs 旧完整引擎路径），
   分别在独立子进程内测量内存，避免前序阶段污染峰值；
4. Guard RealtimeScanEngine / ScanService 快照路径处理 32 MiB 文件时是否还会
   整文件读入 Python bytes；
5. Rust 原生实时监控 sidecar 经 FileWatcherManager 真实接入后的输入/输出事件
   与 Python 接管比例；
6. 实时文件防护新增核心代码的语言行数占比。

结果写入 docs/realtime_bench_058.json，并打印 JSON 摘要。
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SIZE = 425 * 1024 * 1024
BENCH_DIR = Path(tempfile.gettempdir()) / "dreamav_rt_bench"
BIG_EXE = BENCH_DIR / "big_read_test.exe"
BIG_DAT = BENCH_DIR / "big_read_test.dat"
GUARD_32 = BENCH_DIR / "guard_32mb.exe"
RESULT_PATH = ROOT / "docs" / "realtime_bench_058.json"


# ---------------------------------------------------------------- 内存（Win32）
class _PMC(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("PageFaultCount", ctypes.c_ulong),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _mem() -> dict[str, float]:
    if os.name != "nt":
        return {"working_set_mb": 0.0, "peak_working_set_mb": 0.0}
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PMC), ctypes.c_ulong]
    psapi.GetProcessMemoryInfo.restype = ctypes.c_int
    counters = _PMC()
    counters.cb = ctypes.sizeof(_PMC)
    if not psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters),
                                      counters.cb):
        return {"working_set_mb": 0.0, "peak_working_set_mb": 0.0}
    return {
        "working_set_mb": round(counters.WorkingSetSize / 1048576.0, 2),
        "peak_working_set_mb": round(counters.PeakWorkingSetSize / 1048576.0, 2),
    }


# ---------------------------------------------------------------- 测试文件
def _ensure_files() -> dict[str, str]:
    BENCH_DIR.mkdir(parents=True, exist_ok=True)
    notepad = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "notepad.exe"
    if not BIG_EXE.exists() or BIG_EXE.stat().st_size != SIZE:
        head = notepad.read_bytes()
        chunk = b"\x00" * (1024 * 1024)
        with open(BIG_EXE, "wb") as handle:
            handle.write(head)
            remaining = SIZE - len(head)
            while remaining > 0:
                piece = chunk if remaining >= len(chunk) else chunk[:remaining]
                handle.write(piece)
                remaining -= len(piece)
    if not BIG_DAT.exists() or BIG_DAT.stat().st_size != SIZE:
        block = bytes(range(256)) * 4096
        with open(BIG_DAT, "wb") as handle:
            for _ in range(SIZE // len(block)):
                handle.write(block)
            tail = SIZE % len(block)
            if tail:
                handle.write(block[:tail])
    if not GUARD_32.exists() or GUARD_32.stat().st_size != 32 * 1024 * 1024:
        head = notepad.read_bytes()
        with open(GUARD_32, "wb") as handle:
            handle.write(head)
            handle.write(b"\x00" * (32 * 1024 * 1024 - len(head)))
    return {"big_exe": str(BIG_EXE), "big_dat": str(BIG_DAT), "guard_32mb": str(GUARD_32)}


# ---------------------------------------------------------------- 基准 1：裸读
def bench_raw_read(path: Path, runs: int = 5) -> dict:
    samples = []
    chunk = bytearray(8 * 1024 * 1024)
    view = memoryview(chunk)
    for _ in range(runs):
        started = time.perf_counter()
        total = 0
        with open(path, "rb", buffering=0) as handle:
            while True:
                n = handle.readinto(view)
                if not n:
                    break
                total += n
        elapsed = time.perf_counter() - started
        samples.append((elapsed * 1000.0, total))
    best_ms = min(s[0] for s in samples)
    median_ms = statistics.median(s[0] for s in samples)
    mb = SIZE / 1048576.0
    return {
        "runs": runs,
        "total_mb": round(mb, 1),
        "best_ms": round(best_ms, 1),
        "median_ms": round(median_ms, 1),
        "best_mb_s": round(mb / (best_ms / 1000.0), 1),
        "all_ms": [round(s[0], 1) for s in samples],
    }


# ---------------------------------------------------------------- 基准 2：Rust 快扫
def bench_rust_scan(repeats: int = 3) -> dict:
    from dreamav import rust_core

    samples = []
    last = None
    for _ in range(repeats):
        started = time.perf_counter()
        result = rust_core.realtime_scan(str(BIG_EXE))
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        samples.append(elapsed_ms)
        last = result
    assert isinstance(last, dict), last
    mb = SIZE / 1048576.0
    best_ms = min(samples)
    return {
        "repeats": repeats,
        "best_ms": round(best_ms, 1),
        "all_ms": [round(x, 1) for x in samples],
        "best_mb_s": round(mb / (best_ms / 1000.0), 1),
        "sha256": last.get("sha256"),
        "is_pe": last.get("is_pe"),
        "recommended": last.get("recommended"),
        "needs_deep_scan": last.get("needs_deep_scan"),
        "risk_flags": last.get("risk_flags"),
        "analyzed_prefix_bytes": last.get("analyzed_prefix_bytes"),
        "fast_path_limit_hit": last.get("fast_path_limit_hit"),
        "rust_reported_elapsed_us": last.get("elapsed_us"),
        "backend": last.get("backend"),
        "version": last.get("version"),
    }


# ---------------------------------------------------------------- R0 子进程 worker
class _FakeClient:
    connected = True

    def __init__(self) -> None:
        self.replies: list[tuple[int, int, int]] = []

    def reply_scan(self, message_id: int, request_id: int, decision: int) -> None:
        self.replies.append((message_id, request_id, decision))


def _r0_worker(mode: str, path: str) -> dict:
    from dreamav.r0.file_broker import FileScanBroker, default_engine
    from dreamav.trust.store import TrustStore

    base_mem = _mem()
    trust_dir = Path(tempfile.mkdtemp(prefix="rt_trust_"))
    # 同时指定空的 legacy_path，避免首次构造时把项目自带的大型旧白名单导入
    # 本进程而污染内存测量（真实 broker 的 TrustStore 在启动时早已加载）。
    trust = TrustStore(path=trust_dir / "trust.json", legacy_path=trust_dir / "legacy.txt")
    audit = Path(tempfile.mkdtemp(prefix="rt_audit_")) / "audit.jsonl"
    event = {"path": path, "native_path": path, "process_id": 4321,
             "process_path": r"C:\Windows\explorer.exe", "operation": "create"}
    if mode == "rust":
        runs = []
        first_entry = None
        cache_samples = []
        for index in range(3):
            def factory():
                raise RuntimeError("R0 Rust 快路径不应构造完整 Python ScanEngine")

            client = _FakeClient()
            broker = FileScanBroker(factory, client=client, trust_store=trust,
                                    audit_path=audit, gate=True)
            started = time.perf_counter()
            entry = broker.handle_scan_request(index * 10 + 1, event)
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            runs.append(elapsed_ms)
            if first_entry is None:
                first_entry = entry
            t0 = time.perf_counter()
            cached = broker.handle_scan_request(index * 10 + 2, event)
            cache_samples.append((time.perf_counter() - t0) * 1000.0)
            assert cached.get("cache_hit") is True, cached
            assert entry.get("decision") == "allow" and entry.get("verdict") == "clean", entry
            assert broker.status()["counts"]["rust_fast_scans"] == 1
        end_mem = _mem()
        return {
            "mode": "rust",
            "cold_ms": [round(x, 1) for x in runs],
            "cold_median_ms": round(statistics.median(runs), 1),
            "cache_hit_ms": round(statistics.median(cache_samples), 2),
            "entry": {key: first_entry.get(key) for key in (
                "decision", "verdict", "fast_path", "verdict_source", "rust_version",
                "rust_elapsed_ms", "size", "sha256", "analyzed_prefix_bytes",
                "fast_path_limit_hit", "reasons")},
            "engine_constructed": False,
            "base_working_set_mb": base_mem["working_set_mb"],
            "end_working_set_mb": end_mem["working_set_mb"],
            "peak_working_set_mb": end_mem["peak_working_set_mb"],
            "peak_delta_mb": round(end_mem["peak_working_set_mb"] - base_mem["working_set_mb"], 2),
        }
    started_init = time.perf_counter()
    engine = default_engine()
    engine_init_ms = (time.perf_counter() - started_init) * 1000.0
    client = _FakeClient()
    broker = FileScanBroker(lambda: engine, client=client, trust_store=trust,
                            audit_path=audit, gate=True, fast_scan_threshold=0)
    started = time.perf_counter()
    entry = broker.handle_scan_request(1, event)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    end_mem = _mem()
    return {
        "mode": "old_full",
        "engine_init_ms": round(engine_init_ms, 1),
        "cold_ms": [round(elapsed_ms, 1)],
        "cold_median_ms": round(elapsed_ms, 1),
        "entry": {key: entry.get(key) for key in (
            "decision", "verdict", "score", "size", "sha256", "reasons")},
        "base_working_set_mb": base_mem["working_set_mb"],
        "end_working_set_mb": end_mem["working_set_mb"],
        "peak_working_set_mb": end_mem["peak_working_set_mb"],
        "peak_delta_mb": round(end_mem["peak_working_set_mb"] - base_mem["working_set_mb"], 2),
    }


def _run_r0_worker(mode: str, path: Path) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--worker", mode, "--path", str(path)],
        capture_output=True, text=True, encoding="utf-8", timeout=180, env=env, cwd=str(ROOT),
    )
    if proc.returncode != 0:
        raise RuntimeError(f"R0 worker {mode} 失败: {proc.stderr[-1200:]}")
    line = [ln for ln in proc.stdout.splitlines() if ln.startswith("{")]
    if not line:
        raise RuntimeError(f"R0 worker {mode} 无 JSON 输出: {proc.stdout[-500:]} {proc.stderr[-500:]}")
    return json.loads(line[-1])


# ---------------------------------------------------------------- 基准 4：Guard 32MiB
def _bench_guard_32mb(guard32: Path) -> dict:
    from dreamav.guard import scanner as scanner_mod
    from dreamav.guard.realtime_engine import RealtimeScanEngine
    from dreamav.guard.scanner import ScanService, ScanTask
    from dreamav.scan.engine import ScanEngine
    from dreamav.config import load_config

    # 4a. RealtimeScanEngine 直接走 Rust 快路径（不构造完整引擎）
    def forbidden_factory():
        raise RuntimeError("Rust 快扫路径不应构造完整引擎")

    fast_engine = RealtimeScanEngine(forbidden_factory, hvm_enabled=False,
                                     fast_scan_threshold=16 * 1024 * 1024)
    samples = []
    fast_result = None
    for _ in range(3):
        t0 = time.perf_counter()
        fast_result = fast_engine.scan_file(guard32)
        samples.append((time.perf_counter() - t0) * 1000.0)
    assert fast_result is not None and fast_result.verdict.value == "clean", fast_result
    realtime_info = (fast_result.factors or {}).get("realtime") or {}
    rust_summary = (fast_result.factors or {}).get("rust_fast_scan") or {}
    return_direct = {
        "file_mb": 32.0,
        "best_ms": round(min(samples), 1),
        "all_ms": [round(x, 1) for x in samples],
        "verdict": fast_result.verdict.value,
        "fast_path": realtime_info.get("fast_path"),
        "sha256": fast_result.sha256,
        "analyzed_bytes": fast_result.analyzed_bytes,
        "rust_summary": rust_summary,
        "engine_status": fast_engine.status(),
    }

    # 4b. ScanService 快照路径：不得调用 read_open_file 把 32MiB 读入 Python
    original_read = scanner_mod.read_open_file
    calls = {"count": 0, "bytes": 0}

    def guarded_read(handle, size):
        calls["count"] += 1
        calls["bytes"] += int(size)
        if int(size) > 16 * 1024 * 1024:
            raise AssertionError("快照路径仍把大文件读入 Python bytes")
        return original_read(handle, size)

    delivered: list = []
    service = ScanService(lambda: fast_engine, lambda task, result: delivered.append((task, result)),
                          max_file_bytes=64 * 1024 * 1024)
    service._engine = fast_engine
    service._engine_ready = True
    scanner_mod.read_open_file = guarded_read
    try:
        task = ScanTask(priority=3, seq=1, path=str(guard32), kind="file", generation=1,
                        extra={"watch_root": str(guard32.parent)})
        t0 = time.perf_counter()
        service._process(task)
        snapshot_ms = (time.perf_counter() - t0) * 1000.0
    finally:
        scanner_mod.read_open_file = original_read
    assert delivered and delivered[0][1].verdict.value == "clean", delivered
    snapshot_info = (delivered[0][1].factors or {}).get("realtime") or {}
    snapshot_result = {
        "file_mb": 32.0,
        "elapsed_ms": round(snapshot_ms, 1),
        "python_read_open_file_calls": calls["count"],
        "python_bytes_read": calls["bytes"],
        "verdict": delivered[0][1].verdict.value,
        "fast_path": snapshot_info.get("fast_path"),
        "analyzed_bytes": delivered[0][1].analyzed_bytes,
    }

    # 4c. 旧完整引擎对 32MiB 的耗时（只测一次）
    t0 = time.perf_counter()
    old_engine = ScanEngine(load_config(), use_cnn=True, use_yara=True, use_enzyme=True)
    old_init_ms = (time.perf_counter() - t0) * 1000.0
    t0 = time.perf_counter()
    old_result = old_engine.scan_file(str(guard32))
    old_scan_ms = (time.perf_counter() - t0) * 1000.0
    old = {
        "file_mb": 32.0,
        "engine_init_ms": round(old_init_ms, 1),
        "scan_ms": round(old_scan_ms, 1),
        "verdict": getattr(getattr(old_result, "verdict", None), "value", "unknown"),
        "score": float(getattr(old_result, "score", 0.0) or 0.0),
        "reasons": list(getattr(old_result, "reasons", []) or [])[:4],
    }
    return {"realtime_scan_file": return_direct, "scan_service_snapshot": snapshot_result,
            "old_full_engine": old}


# ---------------------------------------------------------------- 基准 5：sidecar 事件
def _bench_sidecar() -> dict:
    from dreamav.guard.watchers import FileWatcherManager

    root = Path(tempfile.mkdtemp(prefix="dreamav_rt_sidecar_bench_"))
    stop = threading.Event()
    changes: list = []
    mgr = FileWatcherManager(changes.append, stop)
    policy = {
        "debounce_ms": 40,
        "stable_age_ms": 40,
        "max_file_bytes": 64 * 1024 * 1024,
        "ransomware_threshold": 1000,
        "ransomware_window_ms": 10000,
    }
    mgr.configure([(str(root), True)], policy=policy)
    started = time.perf_counter()
    mgr.start()
    ready_ms = (time.perf_counter() - started) * 1000.0
    initial = mgr.status()
    assert initial.get("backend") == "rust-rdcw", initial
    assert all(r.get("backend") == "rust" for r in initial.get("roots", [])), initial
    noise = 0
    for i in range(100):
        (root / f"noise_{i:03d}.log").write_text("x", encoding="utf-8")
        (root / f"tmp_{i:03d}.tmp").write_text("x", encoding="utf-8")
        noise += 2
    candidates = 5
    for i in range(candidates):
        (root / f"document_{i}.txt").write_text("hello", encoding="utf-8")
    deadline = time.monotonic() + 4.0
    while time.monotonic() < deadline:
        if len([c for c in changes if c.path.lower().endswith(".txt")]) >= candidates:
            break
        time.sleep(0.05)
    time.sleep(0.15)
    after = mgr.status()
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    stopped = mgr.stop()
    rust_status = after.get("rust") or {}
    counts = rust_status.get("counts") or {}
    result = {
        "backend": after.get("backend"),
        "ready_ms": round(ready_ms, 1),
        "stop_ok": bool(stopped),
        "workload": {"noise_files": noise, "candidate_files": candidates},
        "python_callbacks": len(changes),
        "raw_events": counts.get("raw_events"),
        "emitted_events": counts.get("emitted_events"),
        "suppressed_events": rust_status.get("suppressed_events"),
        "counts": counts,
        "python_event_share": rust_status.get("python_event_share"),
        "rust_handled_share": rust_status.get("rust_handled_share"),
        "elapsed_ms": round(elapsed_ms, 1),
        "sample_callbacks": [
            {"action": c.action, "path": os.path.basename(c.path),
             "burst_counted": bool(getattr(c, "burst_counted", False)),
             "count": int(getattr(c, "count", 0) or 0)}
            for c in changes[:8]
        ],
    }
    shutil.rmtree(root, ignore_errors=True)
    return result


# ---------------------------------------------------------------- 基准 6：代码占比
def _line_count(path: Path) -> int:
    try:
        return sum(1 for _ in path.open("r", encoding="utf-8", errors="replace"))
    except OSError:
        return 0


def code_composition() -> dict:
    rust = {
        "realtime.rs（Rust 实时快扫核心）": ROOT / "rust/dreamav-core/src/realtime.rs",
        "realtime_watch.rs（事件过滤/突发/去抖）": ROOT / "rust/dreamav-core/src/realtime_watch.rs",
        "bin/dreamav-realtime.rs（原生 RDCW sidecar）": ROOT / "rust/dreamav-core/src/bin/dreamav-realtime.rs",
    }
    python = {
        "guard/rust_watcher.py（sidecar 客户端接入）": ROOT / "dreamav/guard/rust_watcher.py",
    }
    rust_lines = {k: _line_count(v) for k, v in rust.items()}
    py_lines = {k: _line_count(v) for k, v in python.items()}
    rust_total = sum(rust_lines.values())
    py_total = sum(py_lines.values())
    total = rust_total + py_total
    return {
        "scope": "本轮新增的实时文件防护事件热路径 + 大文件快扫核心 + sidecar 接入层（不含既有 Guard 规则/UI/历史深扫代码）",
        "rust_lines": rust_lines,
        "python_lines": py_lines,
        "rust_total": rust_total,
        "python_total": py_total,
        "rust_share_pct": round(rust_total * 100.0 / total, 2) if total else 0.0,
        "python_share_pct": round(py_total * 100.0 / total, 2) if total else 0.0,
        "note": "Guard 既有 Python 规则/UI/深扫代码未重写；被迁出的实时监控事件循环、突发聚合与快扫核心已在 Rust 中实现。",
    }


# ---------------------------------------------------------------- 主流程
def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", choices=("rust", "old_full"))
    parser.add_argument("--path", default=str(BIG_EXE))
    parser.add_argument("--output", default=str(RESULT_PATH))
    parser.add_argument("--skip-old", action="store_true")
    parser.add_argument("--skip-guard-old", action="store_true")
    args = parser.parse_args()
    if args.worker:
        print(json.dumps(_r0_worker(args.worker, args.path), ensure_ascii=False))
        return 0

    from dreamav import __version__ as dreamav_version

    paths = _ensure_files()
    print("[1/6] 裸读基线...", flush=True)
    raw = bench_raw_read(BIG_EXE)
    print("[2/6] Rust realtime.scan...", flush=True)
    rust_scan = bench_rust_scan()
    print("[3/6] R0 门控 Rust 快路径...", flush=True)
    r0_rust = _run_r0_worker("rust", BIG_EXE)
    r0_old = None
    if not args.skip_old:
        print("[3/6] R0 门控旧完整引擎路径（约 20s）...", flush=True)
        r0_old = _run_r0_worker("old_full", BIG_EXE)
    print("[4/6] Guard 32MiB 快扫/快照路径...", flush=True)
    guard32 = _bench_guard_32mb(GUARD_32)
    if args.skip_guard_old:
        guard32.pop("old_full_engine", None)
    print("[5/6] Rust 原生 sidecar 真实接入...", flush=True)
    sidecar = _bench_sidecar()
    print("[6/6] 代码语言占比...", flush=True)
    composition = code_composition()

    speedup = None
    if r0_old:
        speedup = round(r0_old["cold_median_ms"] / r0_rust["cold_median_ms"], 1)
    result = {
        "version": dreamav_version,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "size_mb": 425.0,
        "paths": paths,
        "raw_read_425mb": raw,
        "rust_realtime_scan_425mb": rust_scan,
        "r0_gate_425mb_rust": r0_rust,
        "r0_gate_425mb_old_full_engine": r0_old,
        "r0_gate_speedup_x": speedup,
        "guard_32mb": guard32,
        "sidecar_event_pipeline": sidecar,
        "code_composition": composition,
    }
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
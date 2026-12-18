"""扫描性能剖析基准（V8 性能任务）。

为什么要有这个工具
------------------
"扫描慢"这种结论必须落到**具体阶段**上：读文件、SHA256、PE 特征、树模型、
CNN、YARA、现代层、拆解、kNN、开集……否则优化只能靠猜，而且很容易把
「进程启动成本」错当成「单文件扫描成本」。

本工具做四件事（子命令）：
1. ``bench``  : 四组基准（小 PE / 大 PE / 非 PE / 真实目录）分阶段计时 +
   cProfile top20 + 冷启动 + 多进程吞吐。产出 ``data/reports/perf_<tag>_<ts>.json``；
2. ``capture``: 500 个混合样本逐条保存 verdict / score / 引擎分，作为「判定一致性」证据；
3. ``compare``: 对比两份 bench JSON，输出吞吐与分阶段差表；
4. ``parity`` : 对比两份 capture JSON，验证 verdict 全同、|Δscore| < 1e-6。

设计约束
--------
- **不修改产品代码**：分阶段计时全部用 monkeypatch 包装，跑完即还原；
- 基准样本集与顺序全部固定 seed（``SEED``），两次运行必须是同一批文件；
- 机器负载（CPU 占用、同机 python 进程数、纯 Python 忙等探针）记录在 JSON 里，
  因为同机还有其它 agent 在跑；
- 单进程与多进程都记录，多进程进程数硬编码上限 6（避免抢核）。

用法示例
--------
    .venv\\Scripts\\python.exe tools/bench_profile.py bench --tag baseline
    .venv\\Scripts\\python.exe tools/bench_profile.py bench --tag after
    .venv\\Scripts\\python.exe tools/bench_profile.py compare \\
        --before data/reports/perf_baseline_20261114_2310.json \\
        --after  data/reports/perf_after_20261114_2350.json
    .venv\\Scripts\\python.exe tools/bench_profile.py capture --tag before
    .venv\\Scripts\\python.exe tools/bench_profile.py parity \\
        --before data/reports/perf_capture_before_2310.json \\
        --after  data/reports/perf_capture_after_2350.json
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Sequence

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = PROJECT_ROOT / "data" / "reports"
sys.path.insert(0, str(PROJECT_ROOT))

MANIFEST = PROJECT_ROOT / "data" / "corpus" / "manifest.csv"
SEED = 20261114
MAX_PROCESSES = 6  # 同机还有别的 agent，硬上限 6

# 参与「代码状态」指纹的文件：用来证明前后两次测量跑的是同一份代码
CODE_FILES = [
    "dreamav/scan/engine.py",
    "dreamav/config.py",
    "dreamav/features/pe_features.py",
    "dreamav/features/utils.py",
    "dreamav/scan/parallel.py",
    "dreamav/rules/yara_engine.py",
    "dreamav/scan/cache.py",
    "dreamav/scan/modern.py",
    "dreamav/scan/openset.py",
    "dreamav/scan/neighbors.py",
    "dreamav/models/tree.py",
    "dreamav/models/cnn.py",
    "dreamav/packers/peid.py",
]


# --------------------------------------------------------------------------- 基础工具
def _now_stamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def code_state() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for rel in CODE_FILES:
        p = PROJECT_ROOT / rel
        try:
            raw = p.read_bytes()
            out[rel] = {"sha256": hashlib.sha256(raw).hexdigest()[:16], "bytes": len(raw),
                        "mtime": int(p.stat().st_mtime)}
        except OSError:
            out[rel] = {"sha256": None, "bytes": 0, "mtime": 0}
    return out


def host_info() -> dict[str, Any]:
    info: dict[str, Any] = {
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "executable": sys.executable,
        "cpu_count": os.cpu_count(),
        "pid": os.getpid(),
    }
    try:
        import psutil  # noqa: PLC0415

        info["cpu_count_logical"] = psutil.cpu_count(logical=True)
        info["cpu_count_physical"] = psutil.cpu_count(logical=False)
        info["ram_total_gb"] = round(psutil.virtual_memory().total / 1e9, 1)
    except Exception:
        pass
    return info


def _cpu_probe(rounds: int = 3) -> float:
    """纯 Python 定长忙等探针：同机负载越高，耗时越长（ms，取最好一轮）。

    它不能换算成绝对 CPU 占用，但前后两次测量在同一台机器上可以直接比：
    如果 after 的探针明显更慢，说明当时的机器负载更高，吞吐对比要打折扣。
    """
    best = float("inf")
    for _ in range(rounds):
        t0 = time.perf_counter()
        x = 0
        for i in range(300_000):
            x += (i * i) % 7
        dt = time.perf_counter() - t0
        best = min(best, dt)
    return round(best * 1000.0, 1)


class LoadMonitor:
    """后台采样 CPU 占用，记录测量期间的负载。

    注意：**不要在采样循环里枚举进程**（``psutil.process_iter`` 一次 0.1~0.3s，
    会自己把被测吞吐拖慢几个百分点）。同机 python 进程数只在开始/结束时各取一次。
    """

    def __init__(self, interval: float = 0.5) -> None:
        self.interval = interval
        self.samples: list[float] = []
        self._stop = False
        self._thread: Any = None
        self._psutil: Any = None
        self.python_procs: int | None = None
        try:
            import psutil  # noqa: PLC0415

            self._psutil = psutil
        except Exception:
            self._psutil = None

    def _count_python_procs(self) -> int | None:
        if self._psutil is None:
            return None
        try:
            return sum(1 for p in self._psutil.process_iter(["name"])
                       if "python" in str(p.info.get("name") or "").lower())
        except Exception:
            return None

    def start(self) -> "LoadMonitor":
        self.python_procs = self._count_python_procs()
        if self._psutil is None:
            return self
        import threading  # noqa: PLC0415

        psutil = self._psutil

        def _loop() -> None:
            while not self._stop:
                try:
                    self.samples.append(float(psutil.cpu_percent(interval=None)))
                except Exception:
                    pass
                time.sleep(self.interval)

        self._stop = False
        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> dict[str, Any]:
        self._stop = True
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        summary = self.summary()
        now_procs = self._count_python_procs()
        if now_procs is not None:
            summary["python_procs_end"] = now_procs
        return summary

    def summary(self) -> dict[str, Any]:
        out: dict[str, Any] = {"cpu_probe_ms": _cpu_probe()}
        if self.python_procs is not None:
            out["python_procs_start"] = self.python_procs
        if self.samples:
            out["cpu_percent_mean"] = round(statistics.fmean(self.samples), 1)
            out["cpu_percent_max"] = round(max(self.samples), 1)
            out["samples"] = len(self.samples)
        return out


def _pct(values: Sequence[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return float(ordered[idx])


def per_file_stats(ms_list: Sequence[float]) -> dict[str, float]:
    if not ms_list:
        return {"n": 0, "mean": 0.0, "p50": 0.0, "p90": 0.0, "p99": 0.0, "max": 0.0, "min": 0.0, "sum": 0.0}
    return {
        "n": len(ms_list),
        "mean": round(statistics.fmean(ms_list), 2),
        "p50": round(_pct(ms_list, 0.50), 2),
        "p90": round(_pct(ms_list, 0.90), 2),
        "p99": round(_pct(ms_list, 0.99), 2),
        "max": round(max(ms_list), 2),
        "min": round(min(ms_list), 2),
        "sum": round(sum(ms_list), 2),
    }


# --------------------------------------------------------------------------- 分阶段计时
STAGES = (
    "read", "features", "packer", "heuristics", "tree", "tree_explain", "cnn", "vision",
    "yara", "modern", "receptor", "enzyme", "enzyme_vm", "knn", "openset",
    "fuse", "decide", "evidence", "detection", "finish",
)


class StageTimer:
    """用 monkeypatch 包装产品函数，累计每个阶段的耗时（跑完 restore() 还原）。"""

    def __init__(self) -> None:
        self.dur: dict[str, float] = {s: 0.0 for s in STAGES}
        self.calls: dict[str, int] = {s: 0 for s in STAGES}
        self._undo: list[tuple[Any, str, Any]] = []
        self.enabled = True

    # ---- 包装 ----
    def _wrap(self, obj: Any, name: str, stage: str) -> None:
        orig = getattr(obj, name)
        if getattr(orig, "_dreamav_stage_wrapper", False):
            raise RuntimeError(f"已经包装过：{name}")
        timer = self

        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not timer.enabled:
                return orig(*args, **kwargs)
            t0 = time.perf_counter()
            try:
                return orig(*args, **kwargs)
            finally:
                timer.dur[stage] += time.perf_counter() - t0
                timer.calls[stage] += 1

        wrapper._dreamav_stage_wrapper = True  # type: ignore[attr-defined]
        wrapper.__wrapped__ = orig  # type: ignore[attr-defined]
        wrapper.__name__ = getattr(orig, "__name__", name)  # type: ignore[attr-defined]
        setattr(obj, name, wrapper)
        self._undo.append((obj, name, orig))

    def wrap_module_fn(self, module: Any, name: str, stage: str) -> None:
        if hasattr(module, name):
            self._wrap(module, name, stage)

    def wrap_method(self, owner: Any, name: str, stage: str) -> None:
        if owner is not None and hasattr(owner, name):
            self._wrap(owner, name, stage)

    def restore(self) -> None:
        for obj, name, orig in reversed(self._undo):
            try:
                setattr(obj, name, orig)
            except Exception:  # pragma: no cover
                pass
        self._undo.clear()

    # ---- 快照 ----
    def snapshot(self) -> tuple[dict[str, float], dict[str, int]]:
        return dict(self.dur), dict(self.calls)

    def delta(self, before: tuple[dict[str, float], dict[str, int]]) -> tuple[dict[str, float], dict[str, int]]:
        b_dur, b_calls = before
        return (
            {s: self.dur[s] - b_dur.get(s, 0.0) for s in STAGES},
            {s: self.calls[s] - b_calls.get(s, 0) for s in STAGES},
        )


def install_timer(engine: Any) -> StageTimer:
    """给引擎实例装上分阶段计时。engine.py 内部是 `from x import y` 直接绑定，
    所以引擎模块命名空间里的名字必须改引擎模块自己的属性，不能改源模块。"""
    import dreamav.scan.engine as eng  # noqa: PLC0415

    t = StageTimer()
    # 引擎模块级名字（engine.py 里 `from ..models.fusion import fuse` 这类直接绑定）
    for name, stage in (
        ("_read_capped_with_sha256", "read"),
        ("fuse", "fuse"),
        ("decide", "decide"),
        ("explain_shap", "evidence"),
        ("classify_threat", "detection"),
        ("build_detection_name", "detection"),
    ):
        t.wrap_module_fn(eng, name, stage)
    # 引擎自身方法
    t.wrap_method(type(engine), "_detect_packer", "packer")
    t.wrap_method(type(engine), "_finish", "finish")
    # 特征提取（所有实例共用类）
    from dreamav.features.pe_features import PEFeatureExtractor  # noqa: PLC0415

    t.wrap_method(PEFeatureExtractor, "extract", "features")
    # 结构启发式（引擎里 `heuristics_mod.run_all`）
    try:
        import dreamav.scan.heuristics as heur  # noqa: PLC0415

        t.wrap_module_fn(heur, "run_all", "heuristics")
    except Exception:
        pass
    # 模型 / 规则 / 检索 / 开集（实例方法 -> 包装其类）
    if getattr(engine, "tree", None) is not None:
        t.wrap_method(type(engine.tree), "predict_proba", "tree")
        t.wrap_method(type(engine.tree), "explain", "tree_explain")
    if getattr(engine, "cnn", None) is not None:
        t.wrap_method(type(engine.cnn), "predict_bytes", "cnn")
    if getattr(engine, "vision", None) is not None:
        t.wrap_method(type(engine.vision), "predict_bytes", "vision")
    if getattr(engine, "yara", None) is not None:
        t.wrap_method(type(engine.yara), "scan_bytes", "yara")
    if getattr(engine, "knn", None) is not None:
        t.wrap_method(type(engine.knn), "query", "knn")
    if getattr(engine, "openset", None) is not None:
        t.wrap_method(type(engine.openset), "shadow", "openset")
    # Enzyme / 安装包 / VM 脱壳：引擎里都是 function-local import，改源模块即可生效
    if getattr(engine, "enzyme", None) is not None:
        t.wrap_method(type(engine.enzyme), "unpack", "enzyme")
    try:
        import dreamav.packers.vmunpack as vmu  # noqa: PLC0415

        t.wrap_module_fn(vmu, "vm_unpack", "enzyme_vm")
        t.wrap_module_fn(vmu, "looks_like_strong_packer", "enzyme_vm")
    except Exception:
        pass
    try:
        import dreamav.packers.installer as inst  # noqa: PLC0415

        t.wrap_module_fn(inst, "detect_installer", "enzyme")
    except Exception:
        pass
    try:
        import dreamav.scan.modern as modern_mod  # noqa: PLC0415

        t.wrap_module_fn(modern_mod, "analyze", "modern")
    except Exception:
        pass
    try:
        import dreamav.scan.receptor as receptor_mod  # noqa: PLC0415

        t.wrap_module_fn(receptor_mod, "analyze", "receptor")
    except Exception:
        pass
    return t


# --------------------------------------------------------------------------- 样本集
def _manifest_rows() -> list[dict[str, str]]:
    with MANIFEST.open("r", newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _row_to_item(row: dict[str, str]) -> dict[str, Any]:
    return {
        "locator": row["locator"],
        "kind": row["kind"],
        "sha256": row["sha256"],
        "label": int(row["label"]),
        "size": int(row["size"]),
        "family": row.get("family", ""),
    }


def read_item_bytes(item: dict[str, Any]) -> bytes:
    from dreamav.data.corpus import Sample, read_sample  # noqa: PLC0415

    sample = Sample(
        item["sha256"], int(item["label"]), int(item["size"]),
        str(item.get("family", "")), item["kind"], item["locator"],
    )
    return read_sample(sample)


def group_manifest_pe(n: int, min_size: int, max_size: int, *, mal_frac: float) -> list[dict[str, Any]]:
    rows = [r for r in _manifest_rows() if r.get("sha256") and r.get("size")]
    mal = [r for r in rows if r["label"] == "1" and min_size <= int(r["size"]) < max_size]
    ben = [r for r in rows if r["label"] == "0" and min_size <= int(r["size"]) < max_size]
    rng = random.Random(SEED)
    rng.shuffle(mal)
    rng.shuffle(ben)
    n_mal = int(round(n * mal_frac))
    picked = mal[:n_mal] + ben[: max(0, n - n_mal)]
    rng.shuffle(picked)
    return [_row_to_item(r) for r in picked[:n]]


NON_PE_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".tif", ".tiff",
    ".txt", ".log", ".json", ".jsonl", ".xml", ".md", ".csv", ".yml", ".yaml",
    ".ini", ".cfg", ".html", ".htm", ".css", ".js", ".py", ".zip", ".7z", ".npz",
    ".db", ".tmp", ".evtx", ".dat", ".bak",
}


def group_non_pe(n: int = 200, max_bytes: int = 8 * 1024 * 1024) -> list[dict[str, Any]]:
    """200 个真实非 PE 文件（文本 / 图片 / 压缩包 / 日志），来自本机真实目录。"""
    roots = [
        Path(r"C:\Windows\Temp"),
        Path(r"C:\Windows\System32"),
        PROJECT_ROOT / "data" / "reports",
        PROJECT_ROOT / "data" / "cache",
        PROJECT_ROOT / "docs",
        PROJECT_ROOT / "tools",
    ]
    candidates: list[Path] = []
    for root in roots:
        if not root.exists():
            continue
        depth = 0 if root.name in ("System32", "Temp") else 4
        for dirpath, dirnames, filenames in os.walk(root):
            if depth and dirpath[len(str(root)):].count(os.sep) >= depth:
                dirnames[:] = []
            for name in filenames:
                p = Path(dirpath) / name
                if p.suffix.lower() not in NON_PE_SUFFIXES:
                    continue
                try:
                    if 512 <= p.stat().st_size <= max_bytes:
                        candidates.append(p)
                except OSError:
                    continue
    candidates = sorted(set(candidates))
    # 先试读首字节：Temp 里的部分文件被独占锁定，跑进基准里会变成 read_error，
    # 让「同一批文件」在前后两次运行里不可比。
    readable: list[Path] = []
    for p in candidates:
        try:
            with p.open("rb") as fh:
                fh.read(1)
            readable.append(p)
        except OSError:
            continue
    candidates = readable
    if not candidates:
        return []
    # 按大小排序后分层抽样，保证小文本与大日志都有
    by_size = sorted(candidates, key=lambda p: (p.stat().st_size, str(p)))
    rng = random.Random(SEED)
    strata = 4
    picked: list[Path] = []
    for s in range(strata):
        lo = len(by_size) * s // strata
        hi = len(by_size) * (s + 1) // strata
        part = by_size[lo:hi]
        rng.shuffle(part)
        picked.extend(part[: n // strata])
    rest = [p for p in by_size if p not in set(picked)]
    rng.shuffle(rest)
    picked.extend(rest[: max(0, n - len(picked))])
    picked = sorted(picked, key=str)[:n]
    return [
        {"path": str(p), "size": p.stat().st_size, "sha256": "", "label": -1,
         "kind": "file", "locator": str(p), "family": "non-pe"}
        for p in picked
    ]


def group_real_dir(n: int = 1000) -> list[dict[str, Any]]:
    """真实目录 ~1000 文件：System32\\drivers + SysWOW64 顶层文件。"""
    paths: list[Path] = []
    drivers = Path(r"C:\Windows\System32\drivers")
    if drivers.exists():
        paths.extend(sorted(p for p in drivers.iterdir() if p.is_file()))
    wow = Path(r"C:\Windows\SysWOW64")
    if wow.exists():
        extra = sorted(p for p in wow.iterdir() if p.is_file())
        paths.extend(extra[: max(0, n - len(paths))])
    paths = paths[:n]

    def _sig(p: Path) -> dict[str, Any]:
        try:
            st = p.stat()
            return {"size": st.st_size, "mtime_ns": st.st_mtime_ns}
        except OSError:
            return {"size": -1, "mtime_ns": 0}

    out = []
    for p in paths:
        sig = _sig(p)
        out.append({"path": str(p), "size": sig["size"], "mtime_ns": sig["mtime_ns"],
                    "sha256": "", "label": -1, "kind": "file", "locator": str(p),
                    "family": "real-dir"})
    return out


def group_temp_dir(limit: int = 200) -> list[dict[str, Any]]:
    """C:\\Windows\\Temp 顶层文件（和 lead 初始基线同一口径）。"""
    root = Path(r"C:\Windows\Temp")
    if not root.exists():
        return []
    paths = sorted((p for p in root.iterdir() if p.is_file()), key=str)[:limit]
    out = []
    for p in paths:
        try:
            st = p.stat()
        except OSError:
            continue
        out.append({"path": str(p), "size": st.st_size, "mtime_ns": st.st_mtime_ns,
                    "sha256": "", "label": -1, "kind": "file", "locator": str(p),
                    "family": "temp"})
    return out


def build_groups(which: Iterable[str], limits: dict[str, int] | None = None) -> dict[str, list[dict[str, Any]]]:
    limits = limits or {}
    groups: dict[str, list[dict[str, Any]]] = {}
    if "a" in which:
        groups["a_small_pe"] = group_manifest_pe(
            limits.get("a", 200), 2048, 200 * 1024, mal_frac=0.5)
    if "b" in which:
        # 默认取 40 个：本机大 PE 单文件要 2.5s（PEiD 全文件签名 + 大文件 YARA），
        # 100 个单轮就要 4 分钟以上，做前后对比不现实。需要跑满 100 个用 --limit-b 100。
        groups["b_large_pe"] = group_manifest_pe(
            limits.get("b", 40), 5 * 1024 * 1024, 64 * 1024 * 1024, mal_frac=0.2)
    if "c" in which:
        groups["c_non_pe"] = group_non_pe(limits.get("c", 200))
    if "d" in which:
        groups["d_real_dir"] = group_real_dir(limits.get("d", 1000))
    if "e" in which:
        groups["e_temp"] = group_temp_dir(limits.get("e", 200))
    return groups


# --------------------------------------------------------------------------- 扫描与计时
def _make_engine(*, no_cache: bool = True, cache_path: Path | None = None) -> Any:
    from dreamav.config import load_config  # noqa: PLC0415
    from dreamav.scan.engine import ScanEngine  # noqa: PLC0415

    cfg = load_config()
    if no_cache:
        cfg.set("cache.enabled", False)
    elif cache_path is not None:
        cfg.set("cache.path", str(cache_path))
        cache_path.unlink(missing_ok=True)
    engine = ScanEngine(cfg)
    return engine


def _engine_info(engine: Any, init_seconds: float) -> dict[str, Any]:
    yara_count = 0
    if getattr(engine, "yara", None) is not None and engine.yara.available:
        yara_count = int(engine.yara.rule_count)
    return {
        "init_s": round(float(init_seconds), 3),
        "notes": list(getattr(engine, "load_notes", [])),
        "tree": getattr(engine, "tree", None) is not None,
        "cnn": type(engine.cnn).__name__ if getattr(engine, "cnn", None) is not None else None,
        "vision": getattr(engine, "vision", None) is not None,
        "openset": getattr(engine, "openset", None) is not None,
        "knn": getattr(engine, "knn", None) is not None,
        "yara_rules": yara_count,
        "peid": getattr(engine, "peid", None) is not None,
        "enzyme": getattr(engine, "enzyme", None) is not None,
        "workers": getattr(getattr(engine, "config", None), "workers", None),
    }


def scan_group_bytes(
    engine: Any,
    timer: StageTimer,
    items: Sequence[dict[str, Any]],
    *,
    progress: bool = False,
) -> dict[str, Any]:
    """用 scan_bytes 测「纯分析」延迟（读取时间单独记，不计入扫描耗时）。"""
    per: list[dict[str, Any]] = []
    load_ms: list[float] = []
    bytes_total = 0
    t_group0 = time.perf_counter()
    for i, item in enumerate(items):
        t0 = time.perf_counter()
        try:
            data = read_item_bytes(item)
        except Exception as exc:
            per.append({"sha256": item.get("sha256"), "locator": item["locator"], "ms": 0.0,
                        "error": f"read: {type(exc).__name__}: {exc}"})
            continue
        load_ms.append((time.perf_counter() - t0) * 1000.0)
        bytes_total += len(data)
        before = timer.snapshot()
        t1 = time.perf_counter()
        try:
            res = engine.scan_bytes(data, label=item["locator"])
            err = None
        except Exception as exc:  # pragma: no cover - 引擎自身有兜底
            res = None
            err = f"{type(exc).__name__}: {exc}"
        wall_ms = (time.perf_counter() - t1) * 1000.0
        dur, calls = timer.delta(before)
        record: dict[str, Any] = {
            "sha256": item.get("sha256") or _sha256_bytes(data),
            "locator": item["locator"],
            "label": item.get("label", -1),
            "size": len(data),
            "ms": round(wall_ms, 3),
            "load_ms": round(load_ms[-1], 3),
            "stages": {s: round(dur[s] * 1000.0, 3) for s in STAGES if dur[s] > 0},
            "calls": {s: calls[s] for s in STAGES if calls[s] > 0},
        }
        if res is not None:
            record["verdict"] = res.verdict.value
            record["score"] = round(float(res.score), 9)
            record["engines"] = {k: v for k, v in (res.engines or {}).items() if v is not None}
            record["error"] = res.error
        else:
            record["error"] = err
        per.append(record)
        if progress and (i + 1) % 25 == 0:
            print(f"    ... {i + 1}/{len(items)} ({time.perf_counter() - t_group0:.1f}s)", flush=True)
    wall = time.perf_counter() - t_group0
    return _group_summary(per, wall, bytes_total, timer, group_wall_excludes_load=True)


def scan_group_files(
    engine: Any,
    timer: StageTimer,
    items: Sequence[dict[str, Any]],
    *,
    progress: bool = False,
) -> dict[str, Any]:
    """用 scan_file 测端到端（含真实读盘 + 整文件 SHA256）。"""
    per: list[dict[str, Any]] = []
    bytes_total = 0
    t_group0 = time.perf_counter()
    for i, item in enumerate(items):
        path = item["path"]
        before = timer.snapshot()
        t1 = time.perf_counter()
        try:
            res = engine.scan_file(path)
            err = None
        except Exception as exc:  # pragma: no cover
            res = None
            err = f"{type(exc).__name__}: {exc}"
        wall_ms = (time.perf_counter() - t1) * 1000.0
        dur, calls = timer.delta(before)
        size = int(item.get("size") or 0)
        if res is not None:
            size = int(res.size or size)
        bytes_total += max(0, size)
        record: dict[str, Any] = {
            "sha256": (res.sha256 if res is not None else "") or item.get("sha256", ""),
            "path": path,
            "size": size,
            "ms": round(wall_ms, 3),
            "stages": {s: round(dur[s] * 1000.0, 3) for s in STAGES if dur[s] > 0},
            "calls": {s: calls[s] for s in STAGES if calls[s] > 0},
        }
        if res is not None:
            record["verdict"] = res.verdict.value
            record["score"] = round(float(res.score), 9)
            record["engines"] = {k: v for k, v in (res.engines or {}).items() if v is not None}
            record["cached"] = bool(res.cached)
            record["error"] = res.error
        else:
            record["error"] = err
        per.append(record)
        if progress and (i + 1) % 100 == 0:
            print(f"    ... {i + 1}/{len(items)} ({time.perf_counter() - t_group0:.1f}s)", flush=True)
    wall = time.perf_counter() - t_group0
    return _group_summary(per, wall, bytes_total, timer, group_wall_excludes_load=False)


def _group_summary(
    per: Sequence[dict[str, Any]],
    wall: float,
    bytes_total: int,
    timer: StageTimer,
    *,
    group_wall_excludes_load: bool,
) -> dict[str, Any]:
    ok = [r for r in per if "verdict" in r]
    ms = [float(r["ms"]) for r in ok]
    stages: dict[str, dict[str, Any]] = {}
    total_stage = sum(timer.dur.values())
    for s in STAGES:
        if timer.calls[s] == 0 and timer.dur[s] <= 0:
            continue
        stages[s] = {
            "calls": int(timer.calls[s]),
            "total_s": round(timer.dur[s], 4),
            "mean_ms": round(timer.dur[s] * 1000.0 / max(1, len(per)), 3),
            "pct_of_stage_total": round(100.0 * timer.dur[s] / total_stage, 2) if total_stage else 0.0,
        }
    accounted = sum(timer.dur[s] for s in STAGES)
    verdicts: dict[str, int] = {}
    for r in ok:
        verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + 1
    errors = [r for r in per if r.get("error")]
    return {
        "n": len(per),
        "n_ok": len(ok),
        "bytes": bytes_total,
        "wall_s": round(wall, 3),
        "files_per_s": round(len(per) / wall, 2) if wall > 0 else 0.0,
        "mb_per_s": round(bytes_total / 1e6 / wall, 2) if wall > 0 else 0.0,
        "per_file_ms": per_file_stats(ms),
        "load_ms": per_file_stats([float(r["load_ms"]) for r in per if "load_ms" in r]),
        "verdicts": verdicts,
        "n_errors": len(errors),
        "error_samples": errors[:5],
        "stages": stages,
        "stage_total_s": round(accounted, 4),
        "other_s": round(max(0.0, wall - accounted), 4),
        "files": list(per),
        "wall_excludes_load": group_wall_excludes_load,
    }


def profile_group(engine: Any, timer: StageTimer, items: Sequence[dict[str, Any]], limit: int) -> dict[str, Any]:
    """cProfile 抓热点。先把内存缓存清掉，否则会命中上次扫描的缓存。"""
    import cProfile  # noqa: PLC0415
    import io  # noqa: PLC0415
    import pstats  # noqa: PLC0415

    subset = list(items[:limit])
    # 先把数据读出来（读盘不算热点分析对象）
    loaded = []
    for item in subset:
        try:
            loaded.append((item, read_item_bytes(item)))
        except Exception:
            continue
    cache = getattr(engine, "_cache", None)
    if cache is not None:
        cache.clear()
    timer.enabled = False
    prof = cProfile.Profile()
    prof.enable()
    try:
        for item, data in loaded:
            try:
                engine.scan_bytes(data, label=item["locator"])
            except Exception:
                pass
    finally:
        prof.disable()
        timer.enabled = True
    stream = io.StringIO()
    stats = pstats.Stats(prof, stream=stream)
    stats.sort_stats("tottime")

    def _top(sort_key: str, count: int = 20) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        entries = list(stats.stats.items())
        if sort_key == "tottime":
            entries.sort(key=lambda kv: -(kv[1][2]))
        else:
            entries.sort(key=lambda kv: -(kv[1][3]))
        for (filename, lineno, func), (_cc, ncalls, tottime, cumtime, _callers) in entries[:count]:
            rows.append({
                "func": f"{func} ({Path(filename).name}:{lineno})",
                "file": filename,
                "line": lineno,
                "calls": int(ncalls),
                "tottime_s": round(float(tottime), 5),
                "cumtime_s": round(float(cumtime), 5),
            })
        return rows

    return {
        "samples": len(loaded),
        "top20_tottime": _top("tottime"),
        "top20_cumtime": _top("cumtime"),
        "total_calls": int(sum(v[1] for v in stats.stats.values())),
    }


# --------------------------------------------------------------------------- bench 子命令
def cmd_bench(args: argparse.Namespace) -> int:
    groups_wanted = [g.strip() for g in str(args.groups).split(",") if g.strip()]
    limits = {k: getattr(args, f"limit_{k}") for k in "abcde"
              if getattr(args, f"limit_{k}", None)}
    groups = build_groups(groups_wanted, limits)
    tag = args.tag
    stamp = _now_stamp()
    out_path = Path(args.out) if args.out else REPORTS_DIR / f"perf_{tag}_{stamp}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    print(f"[bench] tag={tag} groups={list(groups)}", flush=True)
    for name, items in groups.items():
        total = sum(int(i.get("size") or 0) for i in items)
        print(f"[bench]   {name}: {len(items)} files / {total / 1e6:.1f} MB", flush=True)

    monitor = LoadMonitor().start()
    load_before = monitor.summary()
    print(f"[bench] load before: {load_before}", flush=True)

    # 用一个引擎跑所有组（分阶段计时是全局的，按组取增量）
    t_init0 = time.perf_counter()
    engine = _make_engine(no_cache=True)
    init_s = time.perf_counter() - t_init0
    print(f"[bench] engine init {init_s:.2f}s", flush=True)
    timer = install_timer(engine)
    info = _engine_info(engine, init_s)

    result: dict[str, Any] = {
        "schema": 1,
        "tag": tag,
        "created": datetime.now().isoformat(timespec="seconds"),
        "note": args.note,
        "host": host_info(),
        "code_state": code_state(),
        "engine": info,
        "load": {"before": load_before},
        "groups": {},
    }

    try:
        for name, items in groups.items():
            if not items:
                continue
            print(f"[bench] group {name} ...", flush=True)
            mode = "files" if name in ("d_real_dir", "e_temp") else "bytes"
            group_runs: list[dict[str, Any]] = []
            # 大 PE 组单轮就要 1~3 分钟（PEiD 全文件签名 + 大文件 YARA），只跑一轮
            reps = 1 if name == "b_large_pe" else max(1, args.repeats)
            for rep in range(reps):
                # 每次重复前清空内存结果缓存，否则第二次全是缓存命中
                cache = getattr(engine, "_cache", None)
                if cache is not None:
                    cache.clear()
                for s in STAGES:
                    timer.dur[s] = 0.0
                    timer.calls[s] = 0
                if mode == "bytes":
                    summary = scan_group_bytes(engine, timer, items, progress=args.progress)
                else:
                    summary = scan_group_files(engine, timer, items, progress=args.progress)
                group_runs.append(summary)
                print(f"[bench]   rep{rep}: {summary['n']} files {summary['wall_s']:.2f}s "
                      f"= {summary['files_per_s']:.2f} files/s", flush=True)
            best = min(group_runs, key=lambda s: s["wall_s"])
            merged = dict(best)
            merged["repeats"] = [
                {"wall_s": r["wall_s"], "files_per_s": r["files_per_s"],
                 "per_file_ms": r["per_file_ms"], "stage_total_s": r["stage_total_s"]}
                for r in group_runs
            ]
            merged["mode"] = mode
            # 分阶段数据用「最接近中位数的那次」，避免把最快一次的抖动当稳定值
            median_wall = statistics.median([r["wall_s"] for r in group_runs])
            merged["stages"] = min(group_runs, key=lambda r: abs(r["wall_s"] - median_wall))["stages"]
            result["groups"][name] = merged

        # ---- cProfile ----
        if not args.skip_profile:
            prof: dict[str, Any] = {}
            for name in ("a_small_pe", "c_non_pe", "b_large_pe"):
                if name in groups and groups[name]:
                    limit = {"a_small_pe": 40, "c_non_pe": 40, "b_large_pe": 8}[name]
                    print(f"[bench] cProfile {name} ...", flush=True)
                    prof[name] = profile_group(engine, timer, groups[name], limit)
                    top = prof[name]["top20_tottime"][:8]
                    for row in top:
                        print(f"    {row['tottime_s']:8.4f}s {row['calls']:9d}  {row['func']}",
                              flush=True)
            result["cprofile"] = prof
    finally:
        timer.restore()
        load_after = monitor.stop()
        result["load"]["after"] = load_after
        result["load"]["during"] = {
            "cpu_percent_mean": load_after.get("cpu_percent_mean"),
            "cpu_percent_max": load_after.get("cpu_percent_max"),
            "python_procs_start": load_after.get("python_procs_start"),
            "python_procs_end": load_after.get("python_procs_end"),
        }
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"[bench] wrote {out_path}", flush=True)

    # ---- 冷启动（独立进程） ----
    if not args.skip_coldstart:
        cold = measure_coldstart(reps=args.coldstart_reps)
        result["coldstart"] = cold
        print(f"[bench] coldstart import={cold['import_s']:.3f}s init={cold['init_s']:.3f}s", flush=True)
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")

    # ---- 多进程 ----
    if not args.skip_parallel and "d_real_dir" in groups and groups["d_real_dir"]:
        single_records = (result["groups"].get("d_real_dir") or {}).get("files") or []
        par = measure_parallel(groups["d_real_dir"], processes=args.processes,
                               single_records=single_records)
        result["parallel"] = par
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
        for row in par["runs"]:
            print(f"[bench] parallel {row['processes']}p: {row['files']} files "
                  f"{row['wall_s']:.2f}s = {row['files_per_s']:.2f} files/s", flush=True)
        if par.get("consistency"):
            print(f"[bench] parallel verdict consistency: {par['consistency']}", flush=True)

    out_path.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[bench] done -> {out_path}", flush=True)
    return 0


_COLD_SNIPPET = r"""
import json, sys, time
root = sys.argv[1]
sys.path.insert(0, root)
t0 = time.perf_counter()
from dreamav.scan.engine import ScanEngine  # noqa: E402
t1 = time.perf_counter()
from dreamav.config import load_config  # noqa: E402
cfg = load_config()
cfg.set("cache.enabled", False)
eng = ScanEngine(cfg)
t2 = time.perf_counter()
print(json.dumps({"import_s": t1 - t0, "init_s": t2 - t1,
                  "notes": len(eng.load_notes),
                  "tree": eng.tree is not None, "cnn": eng.cnn is not None,
                  "vision": eng.vision is not None, "openset": eng.openset is not None}))
"""


def measure_coldstart(reps: int = 3) -> dict[str, Any]:
    """冷启动：新进程里 `import ScanEngine` + 引擎初始化（加载模型/规则）耗时。"""
    runs: list[dict[str, Any]] = []
    for _ in range(max(1, reps)):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, "-c", _COLD_SNIPPET, str(PROJECT_ROOT)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            cwd=str(PROJECT_ROOT),
        )
        total = time.perf_counter() - t0
        if proc.returncode != 0:
            return {"error": (proc.stderr or "")[-800:], "runs": runs}
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        payload["total_s"] = round(total, 3)
        runs.append(payload)
    imports = [r["import_s"] for r in runs]
    inits = [r["init_s"] for r in runs]
    totals = [r["total_s"] for r in runs]
    return {
        "runs": runs,
        "reps": len(runs),
        "import_s": round(min(imports), 3),
        "init_s": round(min(inits), 3),
        "total_s": round(min(totals), 3),
        "import_median_s": round(statistics.median(imports), 3),
        "init_median_s": round(statistics.median(inits), 3),
    }


def measure_parallel(items: Sequence[dict[str, Any]], processes: int = MAX_PROCESSES,
                     options: dict[str, Any] | None = None,
                     single_records: Sequence[dict[str, Any]] | None = None) -> dict[str, Any]:
    """多进程吞吐（同一批真实目录文件），并与单进程结果做 verdict 一致性对比。

    ``single_records``：本次 bench 里单进程跑同一批文件的逐条结果，直接拿来比，
    不再自己重扫一遍（1000 文件重扫要 3 分钟，纯浪费）。
    """
    from dreamav.scan.parallel import scan_files_parallel  # noqa: PLC0415

    paths = [it["path"] for it in items]
    workers = max(1, min(int(processes), MAX_PROCESSES))
    runs: list[dict[str, Any]] = []
    parallel_results: list[Any] = []
    for p in (workers,):
        t0 = time.perf_counter()
        results = scan_files_parallel(
            paths, project_root=str(PROJECT_ROOT), processes=p, options=options or {})
        wall = time.perf_counter() - t0
        parallel_results = results
        runs.append({
            "processes": p,
            "files": len(results),
            "wall_s": round(wall, 3),
            "files_per_s": round(len(results) / wall, 2) if wall else 0.0,
        })
    consistency = None
    if single_records:
        single = {str(r.get("path")): (r.get("verdict"), round(float(r.get("score", 0.0)), 9))
                  for r in single_records if r.get("path")}
        mismatches = []
        for res in parallel_results:
            key = str(res.path)
            if key in single and single[key] != (res.verdict.value, round(float(res.score), 9)):
                mismatches.append({"path": key, "single": single[key],
                                   "parallel": [res.verdict.value, round(float(res.score), 9)]})
                if len(mismatches) >= 10:
                    break
        consistency = {
            "n_single": len(single),
            "n_parallel": len(parallel_results),
            "verdict_score_mismatches": mismatches,
            "ok": not mismatches and len(single) == len(parallel_results),
        }
    return {"runs": runs, "consistency": consistency,
            "options": options or {}, "max_processes": MAX_PROCESSES}


# --------------------------------------------------------------------------- capture 子命令
def group_parity_samples(n: int = 500, non_pe: int = 60) -> list[dict[str, Any]]:
    """500 个混合样本：250 恶意 + 250 良性，大小分层（小/中/大）。

    额外再掺 ``non_pe`` 个真实非 PE 文件（文本/日志/图片）：YARA 规则集按
    PE/非 PE 分型的改动只有在非 PE 输入上才会体现，不覆盖就等于没验证。
    """
    rows = [r for r in _manifest_rows() if r.get("sha256") and r.get("size")]
    mal = [r for r in rows if r["label"] == "1"]
    ben = [r for r in rows if r["label"] == "0"]
    rng = random.Random(SEED + 1)
    rng.shuffle(mal)
    rng.shuffle(ben)

    def _stratified(pool: list[dict[str, str]], k: int) -> list[dict[str, str]]:
        small = [r for r in pool if int(r["size"]) < 200 * 1024]
        mid = [r for r in pool if 200 * 1024 <= int(r["size"]) < 5 * 1024 * 1024]
        large = [r for r in pool if int(r["size"]) >= 5 * 1024 * 1024]
        out: list[dict[str, str]] = []
        for part, frac in ((small, 0.6), (mid, 0.3), (large, 0.1)):
            take = int(round(k * frac))
            out.extend(part[:take])
        if len(out) < k:
            rest = [r for r in pool if r not in set(out)]
            out.extend(rest[: k - len(out)])
        return out[:k]

    picked = _stratified(mal, n // 2) + _stratified(ben, n // 2)
    rng.shuffle(picked)
    items = [_row_to_item(r) for r in picked]
    if non_pe > 0:
        try:
            extra = group_non_pe(non_pe)
        except Exception:
            extra = []
        # 非 PE 组里的 label 记为 -1：它只用来验证「判定不因优化而变化」
        items.extend(extra)
    return items


def cmd_capture(args: argparse.Namespace) -> int:
    tag = args.tag
    stamp = _now_stamp()
    out_path = Path(args.out) if args.out else REPORTS_DIR / f"perf_capture_{tag}_{stamp}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    items = group_parity_samples(args.n)
    print(f"[capture] tag={tag} n={len(items)}", flush=True)
    monitor = LoadMonitor().start()
    load_before = monitor.summary()
    t_init0 = time.perf_counter()
    engine = _make_engine(no_cache=True)
    init_s = time.perf_counter() - t_init0
    samples: list[dict[str, Any]] = []
    t0 = time.perf_counter()
    bytes_total = 0
    try:
        for i, item in enumerate(items):
            try:
                data = read_item_bytes(item)
            except Exception as exc:
                samples.append({"sha256": item["sha256"], "locator": item["locator"],
                                "error": f"read: {type(exc).__name__}: {exc}"})
                continue
            bytes_total += len(data)
            t1 = time.perf_counter()
            res = engine.scan_bytes(data, label=item["locator"])
            ms = (time.perf_counter() - t1) * 1000.0
            samples.append({
                # 非 PE 样本（来自真实目录）没有清单哈希，这里按实际字节补算，
                # 否则「判定一致性」比对会把它们整个过滤掉。
                "sha256": item.get("sha256") or _sha256_bytes(data),
                "locator": item["locator"],
                "label": item["label"],
                "size": len(data),
                "verdict": res.verdict.value,
                "score": float(res.score),
                "engines": {k: float(v) for k, v in (res.engines or {}).items() if v is not None},
                "detection": res.detection,
                "reason_count": len(res.reasons),
                "error": res.error,
                "ms": round(ms, 3),
            })
            if (i + 1) % 100 == 0:
                print(f"  ... {i + 1}/{len(items)} ({time.perf_counter() - t0:.1f}s)", flush=True)
    finally:
        load_after = monitor.stop()
        wall = time.perf_counter() - t0
        verdicts: dict[str, int] = {}
        for s in samples:
            v = s.get("verdict", "read_error")
            verdicts[v] = verdicts.get(v, 0) + 1
        payload = {
            "schema": 1,
            "tag": tag,
            "created": datetime.now().isoformat(timespec="seconds"),
            "note": getattr(args, "note", ""),
            "host": host_info(),
            "code_state": code_state(),
            "engine": _engine_info(engine, init_s),
            "load": {"before": load_before, "after": load_after},
            "n": len(samples),
            "bytes": bytes_total,
            "wall_s": round(wall, 3),
            "files_per_s": round(len(samples) / wall, 2) if wall else 0.0,
            "verdicts": verdicts,
            "samples": samples,
        }
        out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"[capture] {len(samples)} samples {wall:.1f}s ({len(samples)/wall:.2f} files/s) "
              f"-> {out_path}", flush=True)
        print(f"[capture] verdicts: {verdicts}", flush=True)
    return 0


# --------------------------------------------------------------------------- 特征向量逐位对比
def group_vector_samples(n: int = 300) -> list[dict[str, Any]]:
    """特征向量对比集：150 恶意 + 150 良性，大小 2KB~8MB，固定 seed。"""
    rows = [r for r in _manifest_rows() if r.get("sha256") and r.get("size")]
    mal = [r for r in rows if r["label"] == "1" and 2048 <= int(r["size"]) < 8 * 1024 * 1024]
    ben = [r for r in rows if r["label"] == "0" and 2048 <= int(r["size"]) < 8 * 1024 * 1024]
    rng = random.Random(SEED + 2)
    rng.shuffle(mal)
    rng.shuffle(ben)
    picked = mal[: n // 2] + ben[: n // 2]
    rng.shuffle(picked)
    return [_row_to_item(r) for r in picked]


def _load_feature_module(path: str | None) -> Any:
    """加载特征模块：``path`` 为空用当前实现；否则从快照文件加载旧实现。

    快照文件的相对导入（``from .utils import ...``）按 ``dreamav.features``
    包解析，因此能直接跑「旧代码」，用来算「优化前」的基准向量。
    """
    if not path:
        import dreamav.features.pe_features as current  # noqa: PLC0415

        return current
    import importlib.util  # noqa: PLC0415

    name = "dreamav.features._perf_snap_pe_features"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"无法加载特征模块快照: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def cmd_vectors(args: argparse.Namespace) -> int:
    mod = _load_feature_module(args.module or None)
    items = group_vector_samples(args.n)
    extractor = mod.PEFeatureExtractor()
    vectors: list[dict[str, Any]] = []
    for item in items:
        try:
            data = read_item_bytes(item)
        except Exception as exc:
            vectors.append({"sha256": item["sha256"], "error": f"read: {exc}"})
            continue
        vec = extractor.extract(data).vector
        vectors.append({
            "sha256": item["sha256"],
            "locator": item["locator"],
            "size": len(data),
            "dim": int(vec.shape[0]),
            "values": [float(x) for x in vec],
        })
    stamp = _now_stamp()
    out_path = Path(args.out) if args.out else REPORTS_DIR / f"perf_vectors_{args.tag}_{stamp}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": 1,
        "tag": args.tag,
        "created": datetime.now().isoformat(timespec="seconds"),
        "module": str(args.module) if args.module else "dreamav.features.pe_features（当前实现）",
        "code_state": code_state(),
        "feature_dim": int(mod.FEATURE_DIM),
        "n": len(vectors),
        "vectors": vectors,
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    dims = {v.get("dim") for v in vectors if "dim" in v}
    print(f"[vectors] {len(vectors)} 个样本, dim={sorted(dims)} -> {out_path}")
    return 0


def cmd_vector_parity(args: argparse.Namespace) -> int:
    before = _load_json(args.before)
    after = _load_json(args.after)
    bv = {v["sha256"]: v for v in before.get("vectors", []) if "values" in v}
    av = {v["sha256"]: v for v in after.get("vectors", []) if "values" in v}
    common = sorted(set(bv) & set(av))
    only_b = sorted(set(bv) - set(av))
    only_a = sorted(set(av) - set(bv))
    print(f"before: {len(bv)} 维={before.get('feature_dim')} module={before.get('module')}")
    print(f"after : {len(av)} 维={after.get('feature_dim')} module={after.get('module')}")
    print(f"common={len(common)} only_before={len(only_b)} only_after={len(only_a)}")
    if before.get("feature_dim") != after.get("feature_dim"):
        print(f"[FAIL] 特征维度变了：{before.get('feature_dim')} -> {after.get('feature_dim')}")
        return 1
    worst = (0.0, -1, 0.0, 0.0)
    bad_files = 0
    differing_dims = 0
    for sha in common:
        b = bv[sha]["values"]
        a = av[sha]["values"]
        if len(b) != len(a):
            print(f"[FAIL] 维度不一致 {sha[:12]}: {len(b)} vs {len(a)}")
            bad_files += 1
            continue
        max_diff = 0.0
        max_i = -1
        for i, (x, y) in enumerate(zip(b, a)):
            if x != y:
                d = abs(x - y)
                differing_dims += 1
                if d > max_diff:
                    max_diff, max_i = d, i
        if max_i >= 0:
            bad_files += 1
            if max_diff > worst[0]:
                worst = (max_diff, max_i, b[max_i], a[max_i])
    print(f"逐位不同的维度总数: {differing_dims}")
    print(f"有差异的样本: {bad_files}/{len(common)}")
    if bad_files:
        print(f"最大差异: Δ={worst[0]:.3e} @dim {worst[1]}: {worst[2]} -> {worst[3]}")
    ok = bad_files == 0 and not only_b and not only_a
    print(f"[{'PASS' if ok else 'FAIL'}] 特征向量逐位一致" if ok else "[FAIL] 特征向量存在差异")
    return 0 if ok else 1


# --------------------------------------------------------------------------- compare 子命令
def _load_json(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _fmt_delta(before: float, after: float) -> str:
    if before <= 0:
        return "n/a"
    return f"{before / after:.2f}×" if after > 0 else "n/a"


def cmd_compare(args: argparse.Namespace) -> int:
    before = _load_json(args.before)
    after = _load_json(args.after)
    print(f"before: {args.before}  tag={before.get('tag')} created={before.get('created')}")
    print(f"after : {args.after}  tag={after.get('tag')} created={after.get('created')}")

    # 代码状态差异（尤其 engine.py：如果它变了，吞吐对比就不是单一变量）
    cb, ca = before.get("code_state", {}), after.get("code_state", {})
    changed = [k for k in sorted(set(cb) | set(ca)) if cb.get(k, {}).get("sha256") != ca.get(k, {}).get("sha256")]
    print("\n== code_state ==")
    if changed:
        for k in changed:
            print(f"  CHANGED {k}: {cb.get(k, {}).get('sha256')} -> {ca.get(k, {}).get('sha256')}")
    else:
        print("  identical")

    print("\n== load ==")
    for key in ("before", "after"):
        print(f"  {key:6s} before-run={before.get('load', {}).get(key)} "
              f"after-run={after.get('load', {}).get(key)}")

    groups_b = before.get("groups", {})
    groups_a = after.get("groups", {})
    print("\n== throughput ==")
    header = f"{'group':14s} {'n':>5s} {'before s':>9s} {'after s':>9s} {'speedup':>8s} " \
             f"{'before f/s':>11s} {'after f/s':>10s} {'before ms/f':>12s} {'after ms/f':>11s}"
    print(header)
    print("-" * len(header))
    for name in groups_b:
        if name not in groups_a:
            continue
        b, a = groups_b[name], groups_a[name]
        print(f"{name:14s} {b['n']:5d} {b['wall_s']:9.2f} {a['wall_s']:9.2f} "
              f"{_fmt_delta(b['wall_s'], a['wall_s']):>8s} "
              f"{b['files_per_s']:11.2f} {a['files_per_s']:10.2f} "
              f"{b['per_file_ms']['mean']:12.2f} {a['per_file_ms']['mean']:11.2f}")

    print("\n== stages (mean ms/file) ==")
    for name in groups_b:
        if name not in groups_a:
            continue
        b, a = groups_b[name], groups_a[name]
        sb, sa = b.get("stages", {}), a.get("stages", {})
        print(f"\n[{name}] wall {b['wall_s']:.2f}s -> {a['wall_s']:.2f}s, other "
              f"{b.get('other_s', 0):.2f}s -> {a.get('other_s', 0):.2f}s")
        print(f"  {'stage':12s} {'before ms/f':>12s} {'after ms/f':>11s} {'delta ms':>10s} {'speedup':>8s}")
        for s in STAGES:
            if s not in sb and s not in sa:
                continue
            mb = float(sb.get(s, {}).get("mean_ms", 0.0))
            ma = float(sa.get(s, {}).get("mean_ms", 0.0))
            if mb == 0.0 and ma == 0.0:
                continue
            speedup = f"{mb / ma:.2f}×" if ma > 0 else "n/a"
            print(f"  {s:12s} {mb:12.3f} {ma:11.3f} {ma - mb:10.3f} {speedup:>8s}")

    print("\n== cProfile top (tottime, before -> after) ==")
    cp_b = before.get("cprofile", {})
    cp_a = after.get("cprofile", {})
    for name in cp_b:
        if name not in cp_a:
            continue
        print(f"\n[{name}]")
        bb = {r["func"]: r for r in cp_b[name].get("top20_tottime", [])}
        aa = {r["func"]: r for r in cp_a[name].get("top20_tottime", [])}
        for func in list(dict.fromkeys(list(bb) + list(aa)))[:12]:
            rb, ra = bb.get(func), aa.get(func)
            tb = rb["tottime_s"] if rb else 0.0
            ta = ra["tottime_s"] if ra else 0.0
            print(f"  {tb:8.4f} -> {ta:8.4f}  {func}")

    print("\n== coldstart ==")
    cs_b = before.get("coldstart", {})
    cs_a = after.get("coldstart", {})
    if cs_b and cs_a:
        print(f"  import {cs_b.get('import_s')}s -> {cs_a.get('import_s')}s | "
              f"init {cs_b.get('init_s')}s -> {cs_a.get('init_s')}s | "
              f"total {cs_b.get('total_s')}s -> {cs_a.get('total_s')}s")

    print("\n== parallel ==")
    for label, data in (("before", before), ("after", after)):
        par = data.get("parallel") or {}
        for row in par.get("runs", []):
            print(f"  {label:6s} {row['processes']}p {row['files']} files "
                  f"{row['wall_s']:.2f}s = {row['files_per_s']:.2f} files/s")
        cons = par.get("consistency")
        if cons:
            print(f"  {label:6s} consistency: ok={cons.get('ok')} "
                  f"mismatches={len(cons.get('verdict_score_mismatches') or [])}")
    return 0


# --------------------------------------------------------------------------- parity 子命令
def cmd_parity(args: argparse.Namespace) -> int:
    before = _load_json(args.before)
    after = _load_json(args.after)
    bs = {s["sha256"]: s for s in before.get("samples", []) if s.get("sha256")}
    as_ = {s["sha256"]: s for s in after.get("samples", []) if s.get("sha256")}
    only_b = sorted(set(bs) - set(as_))
    only_a = sorted(set(as_) - set(bs))
    common = sorted(set(bs) & set(as_))
    print(f"before: n={len(bs)} tag={before.get('tag')} created={before.get('created')}")
    print(f"after : n={len(as_)} tag={after.get('tag')} created={after.get('created')}")
    cb, ca = before.get("code_state", {}), after.get("code_state", {})
    changed = [k for k in sorted(set(cb) | set(ca)) if cb.get(k, {}).get("sha256") != ca.get(k, {}).get("sha256")]
    print(f"code_state changed: {changed if changed else 'none'}")
    if only_b or only_a:
        print(f"[警告] 样本集合不一致：仅 before {len(only_b)}，仅 after {len(only_a)}")
        print(f"  例: {only_b[:3]} {only_a[:3]}")

    verdict_mismatch: list[dict[str, Any]] = []
    score_diffs: list[tuple[float, str, float, float]] = []
    engine_issues: list[dict[str, Any]] = []
    for sha in common:
        b, a = bs[sha], as_[sha]
        vb, va = b.get("verdict"), a.get("verdict")
        if vb != va:
            verdict_mismatch.append({"sha256": sha, "locator": b.get("locator"),
                                     "before": vb, "after": va,
                                     "score_before": b.get("score"), "score_after": a.get("score")})
        try:
            d = abs(float(b.get("score", 0.0)) - float(a.get("score", 0.0)))
        except (TypeError, ValueError):
            d = 0.0
        score_diffs.append((d, sha, float(b.get("score", 0.0)), float(a.get("score", 0.0))))
        eb, ea = b.get("engines") or {}, a.get("engines") or {}
        for key in sorted(set(eb) | set(ea)):
            if eb.get(key) is None or ea.get(key) is None:
                if (eb.get(key) is None) != (ea.get(key) is None):
                    engine_issues.append({"sha256": sha, "engine": key,
                                          "before": eb.get(key), "after": ea.get(key)})
                continue
            if abs(float(eb[key]) - float(ea[key])) > 1e-9:
                engine_issues.append({"sha256": sha, "engine": key,
                                      "before": eb[key], "after": ea[key]})
    score_diffs.sort(reverse=True)
    over = [x for x in score_diffs if x[0] >= 1e-6]
    max_diff = score_diffs[0][0] if score_diffs else 0.0
    print(f"\ncommon samples: {len(common)}")
    print(f"verdict mismatches: {len(verdict_mismatch)}")
    for row in verdict_mismatch[:10]:
        print(f"  {row['before']} -> {row['after']}  {row['score_before']} -> {row['score_after']}  "
              f"{str(row['locator'])[:70]}")
    print(f"max |Δscore| = {max_diff:.3e}   (阈值 1e-6)")
    print(f"samples with |Δscore| >= 1e-6: {len(over)}")
    for d, sha, sb, sa in over[:10]:
        print(f"  Δ={d:.3e}  {sb:.9f} -> {sa:.9f}  {sha[:16]}")
    print(f"engine score diffs: {len(engine_issues)}")
    for row in engine_issues[:10]:
        print(f"  {row['engine']}: {row['before']} -> {row['after']}  {row['sha256'][:12]}")

    # 判定一致性同时看 verdict 分布与检出率（防止"全都判 clean"式假一致）
    vb_hist: dict[str, int] = {}
    va_hist: dict[str, int] = {}
    for sha in common:
        vb_hist[bs[sha].get("verdict")] = vb_hist.get(bs[sha].get("verdict"), 0) + 1
        va_hist[as_[sha].get("verdict")] = va_hist.get(as_[sha].get("verdict"), 0) + 1
    print(f"verdict hist before: {vb_hist}")
    print(f"verdict hist after : {va_hist}")

    ok = (not verdict_mismatch) and (len(over) == 0) and (not only_b) and (not only_a)
    if changed:
        print("[提示] code_state 有变化，判定一致性只覆盖了这些文件带来的差异；"
              "若包含 engine.py 变化，score 差异不能全部归因于本次优化")
    print(f"\n[{'PASS' if ok else 'FAIL'}] 判定一致性："
          f"verdict {'全同' if not verdict_mismatch else '有差异'}，"
          f"|Δscore|max={max_diff:.3e}")
    return 0 if ok else 1


# --------------------------------------------------------------------------- coldstart 子命令
def cmd_coldstart(args: argparse.Namespace) -> int:
    cold = measure_coldstart(reps=args.reps)
    print(json.dumps(cold, ensure_ascii=False, indent=2))
    out = Path(args.out) if args.out else REPORTS_DIR / f"perf_coldstart_{args.tag}_{_now_stamp()}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = {"tag": args.tag, "created": datetime.now().isoformat(timespec="seconds"),
               "code_state": code_state(), "coldstart": cold}
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"-> {out}")
    return 0


# --------------------------------------------------------------------------- CLI
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DreamAV 扫描性能剖析基准")
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("bench", help="四组基准 + cProfile + 冷启动 + 多进程")
    b.add_argument("--tag", default="run")
    b.add_argument("--groups", default="a,b,c,d,e")
    b.add_argument("--repeats", type=int, default=2)
    b.add_argument("--processes", type=int, default=MAX_PROCESSES)
    b.add_argument("--coldstart-reps", type=int, default=3)
    b.add_argument("--skip-profile", action="store_true")
    b.add_argument("--skip-coldstart", action="store_true")
    b.add_argument("--skip-parallel", action="store_true")
    b.add_argument("--progress", action="store_true")
    b.add_argument("--note", default="")
    b.add_argument("--out", default="")
    for k in "abcde":
        b.add_argument(f"--limit-{k}", type=int, default=None)
    b.set_defaults(func=cmd_bench)

    c = sub.add_parser("capture", help="逐样本 verdict/score 快照（判定一致性证据）")
    c.add_argument("--tag", default="run")
    c.add_argument("--n", type=int, default=500)
    c.add_argument("--note", default="")
    c.add_argument("--out", default="")
    c.set_defaults(func=cmd_capture)

    cp = sub.add_parser("compare", help="对比两份 bench JSON")
    cp.add_argument("--before", required=True)
    cp.add_argument("--after", required=True)
    cp.set_defaults(func=cmd_compare)

    vc = sub.add_parser("vectors", help="导出特征向量（可指定旧模块快照）")
    vc.add_argument("--tag", default="run")
    vc.add_argument("--n", type=int, default=300)
    vc.add_argument("--module", default="", help="旧实现的 .py 快照路径；留空=当前实现")
    vc.add_argument("--out", default="")
    vc.set_defaults(func=cmd_vectors)

    vp = sub.add_parser("vector-parity", help="两份 vectors JSON 逐位对比")
    vp.add_argument("--before", required=True)
    vp.add_argument("--after", required=True)
    vp.set_defaults(func=cmd_vector_parity)

    pa = sub.add_parser("parity", help="对比两份 capture JSON")
    pa.add_argument("--before", required=True)
    pa.add_argument("--after", required=True)
    pa.set_defaults(func=cmd_parity)

    cs = sub.add_parser("coldstart", help="只测冷启动")
    cs.add_argument("--tag", default="run")
    cs.add_argument("--reps", type=int, default=3)
    cs.add_argument("--out", default="")
    cs.set_defaults(func=cmd_coldstart)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

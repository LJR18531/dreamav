"""WebView2 界面的 Python 侧桥接层。

设计要点：
1. **不做长时间阻塞**：JS 调用必须秒回，扫描放到后台线程，前端靠轮询拿事件；
2. **事件队列**：扫描结果逐条入队，前端 poll 取走，避免大数组一次性穿桥；
3. **可测试**：所有方法都能在无 GUI 环境下直接调用（tools/test_webapi.py 就是这么做验证的）。
"""

from __future__ import annotations

import json
import logging
import math
import os
import sys
import threading
import time
from collections import deque
from collections.abc import Iterable, Iterator
from json.encoder import encode_basestring as _json_escape
from pathlib import Path
from typing import Any

from .. import logging_setup
from ..access_control import METHOD_WINDOWS, AccessControl, AccessError
from ..config import DATA_DIR, PROJECT_ROOT, REPORTS_DIR, load_config
from ..elevation import elevation_status
from ..logging_setup import get_logger, tail
from ..scan import history as scan_history
from ..scan import plans as scan_plans
from ..scan import schedule as scan_schedule
from ..scan.verdict import ScanResult, Verdict

log = get_logger("webui")


# Heavy native dependencies (numpy/lightgbm/yara/onnxruntime, PQ vault, WFP/network
# helpers, MCP client) are imported on first use, never while importing the UI
# server. A missing/broken optional library must degrade the affected feature,
# not prevent the local web server and desktop window from starting.
def _new_scan_engine(*args: Any, **kwargs: Any) -> Any:
    engine_cls = globals().get("ScanEngine")
    if engine_cls is None:
        from ..scan.engine import ScanEngine as engine_cls
    return engine_cls(*args, **kwargs)


def __getattr__(name: str) -> Any:
    # Compatibility for tests/tools that monkeypatch api.ScanEngine while the
    # production module keeps heavy native imports lazy.
    if name == "ScanEngine":
        from ..scan.engine import ScanEngine

        return ScanEngine
    raise AttributeError(name)


class _LazyQuarantine:
    def __new__(cls, *args: Any, **kwargs: Any) -> Any:
        from ..scan.quarantine import Quarantine as _Quarantine

        return _Quarantine(*args, **kwargs)


Quarantine = _LazyQuarantine


def load_mcp_config(*args: Any, **kwargs: Any) -> Any:
    from ..sandboxcatch_mcp import load_mcp_config as _fn

    return _fn(*args, **kwargs)


def save_mcp_config(*args: Any, **kwargs: Any) -> Any:
    from ..sandboxcatch_mcp import save_mcp_config as _fn

    return _fn(*args, **kwargs)


class _LazySandboxCatchMcp:
    def __new__(cls, *args: Any, **kwargs: Any) -> Any:
        from ..sandboxcatch_mcp import SandboxCatchMcp as _Client

        return _Client(*args, **kwargs)


SandboxCatchMcp = _LazySandboxCatchMcp


class _LazyMcpError:
    def __new__(cls, *args: Any, **kwargs: Any) -> Any:
        from ..sandboxcatch_mcp import McpError as _Error

        return _Error(*args, **kwargs)


McpError = _LazyMcpError

# open_path 只允许交给默认程序打开的纯文档扩展名；exe/lnk/脚本一律只在资源管理器定位。
_OPEN_DOC_SUFFIXES = {
    ".html", ".htm", ".json", ".csv", ".txt", ".log", ".md",
    ".pdf", ".png", ".jpg", ".jpeg", ".svg",
}


def _unsafe_export_target_reason(path: Path) -> str:
    """拒绝把导出的报毒样本复制到系统目录或开机自启动目录（防止被用作持久化投放）。"""
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    parts = [part.lower() for part in resolved.parts]
    for index in range(max(0, len(parts) - 2)):
        if parts[index] == "start menu" and parts[index + 1] == "programs" \
                and parts[index + 2] == "startup":
            return "不能导出到「启动」开机自启动目录"
    if "start menu" in parts and "programs" in parts:
        return "不能导出到「开始菜单」系统目录"
    blocked_roots: list[Path] = []
    for env_name in ("WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
        value = os.environ.get(env_name)
        if value:
            blocked_roots.append(Path(value))
    if not blocked_roots:
        blocked_roots = [Path(r"C:\Windows"), Path(r"C:\Program Files"), Path(r"C:\ProgramData")]
    for root in blocked_roots:
        try:
            resolved.relative_to(root.resolve())
            return f"不能导出到受保护的系统目录（{root}）"
        except (ValueError, OSError):
            continue
    return ""


# 「快速扫描」只覆盖恶意软件真正落地/自启的位置。**刻意不递归进几万个文件的缓存目录**：
# 实测 %LOCALAPPDATA% 有 50 万+ 文件、%APPDATA% 49 万、%TEMP% 4.4 万、Documents 8.5 万，
# 全递归进去会让界面长时间停在「正在枚举文件」（用户看到的就是"卡住"）。
QUICK_TARGETS = [
    "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    "C:\\Windows\\System32\\Tasks",
    "C:\\Windows\\System32\\drivers",
    "C:\\Windows\\Temp",
    "%TEMP%",
    "%USERPROFILE%\\Downloads",
    "%USERPROFILE%\\Desktop",
]

# 这些目录只扫一层：顶层文件才是落地样本，递归下去是几十万缓存文件
_QUICK_SHALLOW_SUFFIXES = ("\\temp", "\\downloads", "\\desktop", "\\documents")


def _is_quick_shallow(path: Path) -> bool:
    low = str(path).lower().rstrip("\\")
    return any(low.endswith(suffix) for suffix in _QUICK_SHALLOW_SUFFIXES)


# ---------------------------------------------------------------- 扫描强度
# 2026-12-19 候选 A 生产默认：单树 leakfree_v1_tree + 证据层，无 CNN/hashes/vision。
# 快速：不拆包 depth 0；深度：拆包 depth 2（候选 A 非 fast 复验口径）；
# 极深：全候选 A 引擎 + 拆解深度 4 + 不复用任何缓存（自定义扫描的默认值）。
_CANDIDATE_A_ENGINES = ["tree", "packers", "enzyme", "yara", "knn", "openset",
                        "modern", "scripts", "receptor", "fpguard"]
_FAST_ENGINES = list(_CANDIDATE_A_ENGINES)
_DEEP_ENGINES = list(_CANDIDATE_A_ENGINES)
_ULTRA_ENGINES = list(_CANDIDATE_A_ENGINES)

SCAN_PROFILES: dict[str, dict[str, Any]] = {
    "fast": {"label": "快速", "engines": _FAST_ENGINES, "depth": 0,
             "cache": True, "use_index": True},
    "deep": {"label": "深度", "engines": _DEEP_ENGINES, "depth": 2,
             "cache": True, "use_index": False},
    "ultra": {"label": "极深", "engines": _ULTRA_ENGINES, "depth": 4,
              "cache": False, "use_index": False},
}
THREAT_VERDICTS = {"malicious", "suspicious"}


def _dedupe_targets(targets: Iterable[Path]) -> list[Path]:
    """去掉互相包含的目标（C:\\ 与 C:\\Windows 同时选中时只扫一次）。"""
    ordered = sorted(targets, key=lambda p: len(str(p)))
    keys: list[str] = []
    out: list[Path] = []
    for target in ordered:
        norm = os.path.normcase(os.path.abspath(str(target)))
        if any(norm == key or norm.startswith(key + os.sep) for key in keys):
            continue
        keys.append(norm)
        out.append(target)
    return out


def _iter_target_entries(
    engine: Any,
    targets: Iterable[Path],
    *,
    quick_shallow: bool = False,
    walk_stats: dict[str, int] | None = None,
) -> Iterator[Any]:
    """流式产出待扫描条目（含枚举时已取得的 size/mtime_ns，避免重复 stat）。"""
    from ..scan.exclusions import compile_matcher, list_items
    from ..scan.walker import WalkEntry

    exclusions = list_items()
    matcher = compile_matcher(exclusions) if exclusions else None
    for target in targets:
        recursive = not (quick_shallow and _is_quick_shallow(target))
        walk_entries = getattr(engine, "walk_entries", None)
        if callable(walk_entries):
            walker_filtered = False
            try:
                source = walk_entries(
                    target, recursive=recursive, stats=walk_stats, matcher=matcher
                )
                walker_filtered = matcher is not None
            except TypeError:
                # 兼容不接受 stats/matcher 的测试替身或旧引擎。
                source = walk_entries(target, recursive=recursive)
            for entry in source:
                if not walker_filtered and matcher is not None and matcher.matches(entry.path):
                    continue
                yield entry
            continue
        # 兼容只有 walk() 的引擎/测试替身：这里补一次 stat 供索引使用。
        for path in engine.walk(target, recursive=recursive):
            if matcher is not None and matcher.matches(path):
                continue
            try:
                info = os.stat(path)
            except OSError:
                continue
            yield WalkEntry(os.fspath(path), int(info.st_size), int(info.st_mtime_ns))


def _iter_target_files(
    engine: Any,
    targets: Iterable[Path],
    *,
    quick_shallow: bool = False,
) -> Iterator[Path]:
    """流式产出待扫描文件：不预先收集成列表，所以没有「枚举上限」。"""
    from ..scan.exclusions import is_excluded, list_items

    exclusions = list_items()
    for target in targets:
        recursive = not (quick_shallow and _is_quick_shallow(target))
        for path in engine.walk(target, recursive=recursive):
            if exclusions and is_excluded(path, exclusions):
                continue
            yield path


def _scan_engine_cache_key(config: Any, engines: Iterable[str], depth: int, heuristic_source: str) -> str:
    """签名：配置、引擎选择、拆解深度任一变化都不复用旧引擎。"""
    import hashlib

    try:
        payload = json.dumps(getattr(config, "data", None), sort_keys=True,
                             ensure_ascii=False, default=str)
    except Exception:  # noqa: BLE001 - 极端配置不可序列化时不复用
        return ""
    digest = hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest()[:24]
    return f"{digest}|{','.join(sorted(map(str, engines)))}|{int(depth)}|{heuristic_source}"


_CACHED_INDEX_REASON = "增量索引命中：文件未变化，快速扫描跳过重扫（深度/极深会重扫）"
_CACHED_INDEX_REASONS_JSON = json.dumps([_CACHED_INDEX_REASON], ensure_ascii=False)
_SCAN_LOG_LIMIT_BYTES = 256 * 1024 * 1024
_SCAN_LOG_BATCH_LINES = 64
_SCAN_LOG_BATCH_CHARS = 64 * 1024
_JSON_STR = json.dumps


def _cached_result(path: str | Path, size: int, hit: dict[str, Any]) -> ScanResult:
    # 热路径直接传 str（walker 的 entry.path），避免每个缓存命中都构造 Path 再 str()。
    return ScanResult(
        path=path if isinstance(path, str) else os.fspath(path),
        sha256=str(hit.get("sha256") or ""),
        size=int(size),
        verdict=Verdict.CLEAN,
        score=float(hit.get("score") or 0.0),
        reasons=[_CACHED_INDEX_REASON],
        cached=True,
    )


def _scan_index_namespace(engine: Any, selection: str, depth: int) -> str:
    """增量索引命名空间：优先复用引擎已算好的规则/模型基础串。

    旧实现只调用 ``namespace_for(config)``，没有传规则目录与模型列表，导致
    规则或模型更新后增量索引里的旧 clean 结论仍可能被复用。引擎已按完整
    模型/规则摘要算好基础命名空间，这里直接复用并补充引擎选择与深度。
    """
    from ..scan.cache import namespace_for

    base = ""
    getter = getattr(engine, "base_cache_namespace", None)
    if callable(getter):
        try:
            base = str(getter() or "")
        except Exception:  # noqa: BLE001 - 退回到旧算法，不阻断扫描
            base = ""
    if not base:
        base = str(namespace_for(getattr(engine, "config", None)))
    return f"{base}|engines={selection}|depth={int(depth)}"


MAX_SAFE_RESULTS = 4000


class WebApi:
    """暴露给 JS 的全部能力。每个方法都返回可 JSON 序列化的结构。"""

    def __init__(self, project_root: str | Path | None = None) -> None:
        self.root = Path(project_root) if project_root else PROJECT_ROOT
        # The portable GUI starts as the signed-in user. Never make a missing
        # kernel package, WESP or a privileged probe a prerequisite for scanning.
        self.user_desktop = bool(getattr(sys, "frozen", False) and not elevation_status()["elevated"])
        self._engine_init_lock = threading.Lock()
        self.window: Any = None
        self.engine: Any = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._pause = threading.Event()
        self._paused_total = 0.0
        self._paused_since = 0.0
        self._scan_current = ""
        self._resume_seen: set[str] = set()
        self._resume_payloads: list[dict[str, Any]] = []
        self._resume_stats: dict[str, Any] | None = None
        self._events: deque[dict[str, Any]] = deque(maxlen=50000)
        self._lock = threading.Lock()
        self._results: list[ScanResult] = []
        self._clean_results: list[ScanResult] = []
        self._progress = {"done": 0, "total": 0, "phase": "就绪", "running": False}
        self._started_at = 0.0
        self._last_error = ""
        # 扫描强度/增量索引/调试日志（见 start_scan 与 SCAN_PROFILES）
        self._scan_profile = "fast"
        self._scan_engines: list[str] | None = None
        self._scan_depth = 2
        self._scan_mode = "quick"
        self._scan_show_all = False
        self._scan_categories: list[dict[str, Any]] = []
        self._scan_board: dict[str, Any] | None = None
        self._pending_categories: list[str] = []
        # 历史复用用的原始请求参数（不含系统项目解析出来的大量路径）
        self._scan_requested_targets: list[str] = []
        self._scan_requested_categories: list[str] = []
        self._scan_use_index = True
        self._scan_started_at = 0.0
        self._scan_target_count = 0
        self._scan_source = "manual"
        self._scan_heuristic_source = ""
        self._scheduler_thread: threading.Thread | None = None
        self._scheduler_stop = threading.Event()
        self._scheduler_lock = threading.RLock()
        self._removable: Any = None
        self._wesp_monitor: Any = None
        self._etw: Any = None
        self._removable_auto = False
        self._removable_pending: list[str] = []
        self._url_auto_thread: threading.Thread | None = None
        self._url_auto_stop = threading.Event()
        self._url_auto_enabled = False
        self._url_auto_interval_h = 6.0
        self._url_auto_last: dict[str, Any] = {}
        self._scan_log: Any = None
        self._scan_log_path: Path | None = None
        self._scan_log_buf: list[str] = []
        self._scan_log_chars = 0
        self._scan_log_bytes = 0
        self._last_scan_log = ""
        # 结构化日志中心（惰性创建，测试可替换 project_root 指向临时目录）
        self._log_center: Any = None
        # 手动深入分析（沙箱式本地模拟）的后台任务表
        self._deep_jobs: dict[str, dict[str, Any]] = {}
        self._deep_lock = threading.Lock()
        # 主动防御（R3 用户态）运行时
        self._guard: Any = None
        self._guard_lock = threading.RLock()
        self._guard_stop_lock = threading.Lock()
        self._guard_stop_requested = threading.Event()
        # 桌面宿主只有在用户确认退出并显式调用 request_exit 后，入口才把宿主
        # 退出视为正常退出；防止结束 UI 宿主进程（任务管理器/注入）连带停掉防护。
        self._exit_requested = threading.Event()
        self._exit_reason = ""
        self._guard_starting = False
        self._guard_wesp_stop_error = ""
        self._guard_ruleset: Any = None
        self._ai_standalone: Any = None
        self._access = AccessControl()
        self._network_control: Any = None
        # 高级文件保护（按进程 EXE 授权的内核路径访问控制）
        self._file_access: Any = None
        self._file_access_lock = threading.RLock()
        self._timeline_store: Any = None
        # 威胁溯源引擎（缓存建链结果；时间线事件变化时自动重建）
        self._trace_engine: Any = None
        self._trace_demo_job: dict[str, Any] = {
            "running": False, "started_at": 0.0, "finished_at": 0.0,
            "success": None, "trace_id": "", "error": "", "output": "",
        }
        self._trace_demo_lock = threading.Lock()
        self._guard_log_sync: dict[str, Any] = {"path": "", "offset": 0, "size": 0}
        # R0 可选驱动探测缓存，避免每次刷新界面都打开设备
        self._r0_cache: tuple[float, dict[str, Any]] = (0.0, {})
        self._r0_file_broker: Any = None
        self._r0_file_starting = False
        self._r0_file_stopping = False
        self._r0_file_closing = False
        self._r0_file_last_error = ""
        self._r0_file_lock = threading.RLock()
        # 云镜自动送检/闭环响应/任务中心
        self._cloudmirror_autopilot: Any = None
        self._cloudmirror_lock = threading.RLock()
        self._cloudmirror_events: deque[dict[str, Any]] = deque(maxlen=1000)
        # AMSI Provider 用户态 broker（原生 Provider 见 amsi/）
        self._amsi_broker: Any = None
        self._amsi_lock = threading.RLock()
        # 安全体验中心（防勒索保险库/文件解除占用/场景免打扰/通知/网址/隐私/邮件/右键）
        self._security_suite: Any = None
        self._security_suite_lock = threading.RLock()
        # 高级防护中心（安装/驱动/执行/敏感数据/零信任/流量/隐私工具/NPU）
        self._advanced: Any = None
        self._advanced_lock = threading.RLock()

    # ------------------------------------------------------------ 基础
    def get_status(self) -> dict[str, Any]:
        try:
            config = load_config()
            # 首次进入界面时就把引擎建好，引擎页才能显示真实的加载状态
            with self._engine_init_lock:
                if self.engine is None:
                    self.engine = _new_scan_engine(config, use_cnn=True, use_yara=True, use_enzyme=True)
                engine = self.engine
            info = engine.describe()
            return {
                "ok": True,
                "version": __import__("dreamav").__version__,
                "user_desktop": self.user_desktop,
                "root": str(self.root),
                "thresholds": {
                    "malicious": config.malicious_threshold,
                    "suspicious": config.suspicious_threshold,
                },
                "models": {
                    # The portable inference model is ONNX, not the training .pt file.
                    # Presence is distinct from successfully creating a runtime session.
                    "tree": config.tree_model_path.is_file(),
                    "cnn": bool(info.get("cnn")),
                    "tree_loaded": bool(info.get("tree")),
                    "cnn_loaded": bool(info.get("cnn_loaded")),
                },
                "admin": elevation_status(),
                "engines": info.get("engines", []),
                "engine_summary": info.get("engine_summary", ""),
                # 用户可开关引擎的真实默认/当前选择：界面复选框必须跟配置一致，
                # 不能再用 JS 里写死的一份列表（config engines.enabled 会被无视）。
                "engine_selection": info.get("engine_selection", {}),
                "signature_trust": info.get("signature_trust", {}),
                "packers": info.get("packers"),
                "notes": engine.load_notes,
                "log_file": str(logging_setup.LOG_FILE or ""),
                "last_scan_log": self._last_scan_log,
                "scan_profiles": {key: value["label"] for key, value in SCAN_PROFILES.items()},
                "reports_dir": str(REPORTS_DIR),
                "isolation": __import__("dreamav.win_isolation", fromlist=["last_isolation"]).last_isolation(),
            }
        except Exception as exc:
            log.exception("扫描引擎初始化/状态查询失败")
            detail = f"{type(exc).__name__}: {exc}"
            return {"ok": False, "error": f"扫描引擎加载失败：{detail}", "engine_error": detail}

    # ------------------------------------------------------------ 开机自启 / 权限隔离 / 更新检查
    def autostart_status(self) -> dict[str, Any]:
        from . import ops

        return ops.autostart_status(self._enh_data_dir())

    def autostart_set(self, enabled: bool = False) -> dict[str, Any]:
        from . import ops

        return ops.autostart_set(self._enh_data_dir(), bool(enabled))

    def isolation_status(self) -> dict[str, Any]:
        from ..win_isolation import last_isolation

        info = last_isolation()
        return {"ok": True, **info}

    def app_update_check(self) -> dict[str, Any]:
        """只读检查 GitHub 最新发布版本；不下载、不自动安装。"""
        import urllib.error
        import urllib.request

        current = str(__import__("dreamav").__version__)
        url = "https://api.github.com/repos/LJR18531/dreamav/releases/latest"
        base: dict[str, Any] = {"ok": True, "current": current, "latest": current,
                                "has_update": False, "url": "", "notes": "",
                                "published_at": ""}
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": f"DreamAV/{current}",
                "Accept": "application/vnd.github+json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=8) as response:
                raw = response.read(512 * 1024)
            data = json.loads(raw.decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return {**base, "ok": False,
                        "error": "仓库尚未发布 Release（或发布页不可用），当前已是最新开发版本"}
            return {**base, "ok": False, "error": f"检查更新失败：HTTP {exc.code}"}
        except Exception as exc:  # noqa: BLE001
            return {**base, "ok": False, "error": f"检查更新失败：{type(exc).__name__}: {exc}"}

        def _parse_ver(text: str) -> tuple[int, ...]:
            parts = [int(piece) for piece in str(text or "").lstrip("vV").split(".") if piece.isdigit()]
            return tuple(parts) if parts else (0,)

        latest = str(data.get("tag_name") or data.get("name") or "").lstrip("vV")
        has_update = bool(latest) and _parse_ver(latest) > _parse_ver(current)
        body = str(data.get("body") or "")
        return {
            "ok": True,
            "current": current,
            "latest": latest or current,
            "has_update": has_update,
            "url": str(data.get("html_url") or ""),
            "notes": body[:1200],
            "published_at": str(data.get("published_at") or ""),
            "message": (f"发现新版本 {latest}（当前 {current}）" if has_update
                        else f"当前已是最新版本（{current}）"),
        }

    def list_drives(self) -> list[str]:
        """枚举盘符（不依赖 PyQt5，WebView2 界面保持零 Qt 依赖）。"""
        import os
        import string

        found: list[str] = []
        try:
            found = [str(p) for p in os.listdrives()]
        except (AttributeError, OSError):
            for letter in string.ascii_uppercase:
                root = f"{letter}:\\"
                if Path(root).exists():
                    found.append(root)
        return found

    def quick_targets(self) -> list[str]:
        import os

        out: list[str] = []
        for raw in QUICK_TARGETS:
            expanded = os.path.expandvars(raw.replace("%", "%"))
            # Windows 环境变量写法是 %NAME%，这里手工替换
            for key, value in os.environ.items():
                expanded = expanded.replace(f"%{key}%", value)
            if "%" in expanded:
                continue
            if Path(expanded).exists():
                out.append(expanded)
        return out

    # ------------------------------------------------------------ 路径展开
    def expand_paths(self, paths: list[str]) -> dict[str, Any]:
        """展开 %VAR% 环境变量与 ~，并标注展开后的存在性（给粘贴路径添加目标用）。"""
        if isinstance(paths, str):
            paths = [paths]
        out: list[dict[str, Any]] = []
        for raw in paths or []:
            text = str(raw or "").strip()
            if not text:
                continue
            expanded = self._expand_env(text)
            if expanded.startswith("~"):
                try:
                    expanded = str(Path(expanded).expanduser())
                except RuntimeError:
                    pass
            path = Path(expanded)
            out.append({
                "input": text,
                "expanded": str(path),
                "exists": path.exists(),
                "is_dir": path.is_dir(),
            })
        return {"ok": True, "paths": out}

    # ------------------------------------------------------------ 目录树选择
    @staticmethod
    def _expand_env(text: str) -> str:
        import os
        import re

        def _replace(match: re.Match[str]) -> str:
            # Windows 环境变量大小写不敏感（os.environ.get 也是），
            # 所以 %SystemRoot% 这种写法必须能命中 SYSTEMROOT。
            return os.environ.get(match.group(1), match.group(0))

        return re.sub(r"%([^%]+)%", _replace, str(text))

    def scan_presets(self) -> list[dict[str, Any]]:
        """目录选择器顶部的预设组（只返回真实存在的位置）。"""
        groups = [
            ("startup", "启动项", [
                r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
                r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup",
            ]),
            ("system", "系统与驱动", [
                r"%SystemRoot%\System32\drivers",
                r"%SystemRoot%\System32\Tasks",
                r"%SystemRoot%\Temp",
            ]),
            ("loose", "临时与下载", [
                r"%TEMP%",
                r"%USERPROFILE%\Downloads",
            ]),
            ("desktop", "桌面与文档", [
                r"%USERPROFILE%\Desktop",
                r"%USERPROFILE%\Documents",
            ]),
        ]
        out: list[dict[str, Any]] = []
        for key, label, raw_paths in groups:
            paths: list[str] = []
            for raw in raw_paths:
                expanded = self._expand_env(raw)
                if "%" in expanded or not Path(expanded).is_dir():
                    continue
                if expanded not in paths:
                    paths.append(expanded)
            if paths:
                out.append({"id": key, "label": label, "paths": paths})
        return out

    def list_dirs(self, path: str = "", limit: int = 600) -> dict[str, Any]:
        """目录树懒加载：只返回子目录（不返回文件）。

        ``path`` 为空时返回盘符；跳过 junction/reparse point，避免目录循环。
        单选目录也可能很大：最多返回 ``limit`` 项并标记 ``truncated``。
        """
        import os

        try:
            limit = max(20, min(2000, int(limit or 600)))
        except (TypeError, ValueError):
            limit = 600
        if not str(path or "").strip():
            entries = [
                {"name": drive.rstrip("\\") or drive, "path": drive,
                 "hidden": False, "system": False}
                for drive in self.list_drives()
            ]
            return {"ok": True, "path": "", "entries": entries,
                    "truncated": False, "error": ""}

        base = Path(str(path))
        if not base.is_dir():
            return {"ok": False, "path": str(path), "entries": [],
                    "truncated": False, "error": "目录不存在或不可访问"}
        entries: list[dict[str, Any]] = []
        truncated = False
        try:
            with os.scandir(base) as iterator:
                for entry in iterator:
                    try:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                        stat = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    attrs = int(getattr(stat, "st_file_attributes", 0) or 0)
                    if attrs & 0x0400:  # FILE_ATTRIBUTE_REPARSE_POINT：junction 可能成环
                        continue
                    entries.append({
                        "name": entry.name,
                        "path": entry.path,
                        "hidden": bool(attrs & 0x0002),
                        "system": bool(attrs & 0x0004),
                    })
                    if len(entries) >= limit:
                        truncated = True
                        break
        except PermissionError:
            return {"ok": False, "path": str(base), "entries": [],
                    "truncated": False, "error": "没有权限读取该目录"}
        except OSError as exc:
            return {"ok": False, "path": str(base), "entries": [],
                    "truncated": False, "error": f"{type(exc).__name__}: {exc}"}
        entries.sort(key=lambda item: item["name"].casefold())
        return {"ok": True, "path": str(base), "entries": entries,
                "truncated": truncated, "error": ""}

    # ------------------------------------------------------------ 系统扫描范围
    def scan_categories(self) -> list[dict[str, Any]]:
        """可选系统项目（引导区/进程/启动项/服务与驱动/系统组件/关键位置）。"""
        from ..scan.categories import category_meta

        return category_meta()

    def resolve_scan_category(self, category: str) -> dict[str, Any]:
        """把一个系统项目解析成可加入扫描目标的文件/目录列表。"""
        from ..scan.categories import resolve

        return resolve(str(category or ""))

    def _pick_folder_win32(self) -> list[str]:
        """核心进程不再创建原生选择框（避免核心进程暴露 GUI 注入面）。

        选择文件/目录统一由降权后的 WebView2 宿主窗口通过桥接消息完成；
        核心进程直接返回空，确保被伪造的本地 API 请求无法在核心进程里弹窗。
        """
        log.warning("核心进程拒绝创建原生目录选择框；请通过桌面宿主界面选择")
        return []

    def pick_folders(self) -> list[str]:
        """兼容旧接口：不再在核心进程内弹系统对话框，始终返回空列表。"""
        return self._pick_folder_win32()

    # ------------------------------------------------------------ 扫描项目面板
    @staticmethod
    def _board_norm_path(path: str | Path) -> str:
        try:
            text = os.fspath(path)
            if not os.path.isabs(text):
                text = os.path.abspath(text)
            elif ".." in text:
                text = os.path.normpath(text)
            text = os.path.normcase(text)
        except Exception:  # noqa: BLE001
            text = os.path.normcase(str(path))
        if len(text) > 3 and (text.endswith("\\") or text.endswith("/")):
            text = text.rstrip("\\/")
        return text

    def _build_scan_board(
        self, mode: str, targets: list[Path], category_ids: list[str],
    ) -> dict[str, Any]:
        """把一次扫描拆成可读的项目卡片；所有数据都来自真实扫描目标。"""
        items: list[dict[str, Any]] = []
        roots: list[tuple[str, str]] = []

        def add_item(item_id: str, label: str, desc: str, kind: str,
                     paths: list[Path] | None = None) -> None:
            items.append({
                "id": item_id,
                "label": label,
                "desc": desc,
                "kind": kind,
                "status": "pending",
                "scanned": 0,
                "threats": 0,
                "note": "",
                "_dispatched": 0,
                "_recorded": 0,
            })
            for path in paths or []:
                roots.append((item_id, self._board_norm_path(path)))

        if mode == "custom":
            meta_by_id: dict[str, dict[str, Any]] = {}
            try:
                from ..scan.categories import category_meta

                meta_by_id = {
                    str(row.get("id") or ""): row
                    for row in category_meta()
                    if isinstance(row, dict) and row.get("id")
                }
            except Exception:  # noqa: BLE001
                meta_by_id = {}
            for category_id in category_ids:
                meta = meta_by_id.get(category_id) or {}
                add_item(
                    category_id,
                    str(meta.get("label") or category_id),
                    str(meta.get("desc") or "系统项目"),
                    "category",
                )
            if targets:
                if len(targets) == 1:
                    label = targets[0].name or str(targets[0])
                    desc = str(targets[0])
                else:
                    label = "自定义位置"
                    desc = f"{len(targets)} 个扫描位置"
                add_item("__custom__", label, desc, "path", targets)
        elif mode == "full":
            for idx, path in enumerate(targets):
                drive = str(getattr(path, "drive", "") or "").rstrip("\\/")
                text = str(path)
                if drive:
                    add_item(
                        f"drive_{drive.rstrip(':').lower() or idx}",
                        f"本地磁盘 {drive}",
                        text,
                        "drive",
                        [path],
                    )
                else:
                    add_item(f"path_{idx}", path.name or text, text, "path", [path])
        else:
            groups: dict[str, dict[str, Any]] = {}
            for idx, path in enumerate(targets):
                low = str(path).replace("/", "\\").lower().rstrip("\\")
                leaf = low.split("\\")[-1]
                if "\\start menu\\programs\\startup" in low:
                    spec = ("startup", "启动项", "用户与公共启动文件夹", "quick")
                elif low.endswith("\\system32\\tasks"):
                    spec = ("tasks", "计划任务", "任务计划程序中的可执行项", "quick")
                elif low.endswith("\\system32\\drivers"):
                    spec = ("drivers", "服务与驱动", "内核驱动与系统服务映像", "quick")
                elif low.endswith("\\windows\\temp"):
                    spec = ("win_temp", "系统临时目录", "系统共享的临时文件", "quick")
                elif leaf == "temp":
                    spec = ("user_temp", "临时文件", "当前用户的临时目录", "quick")
                elif low.endswith("\\downloads") or low.endswith("\\desktop"):
                    spec = ("downloads_desktop", "下载与桌面", "下载目录与桌面文件", "quick")
                else:
                    spec = (f"quick_{idx}", path.name or str(path), str(path), "path")
                entry = groups.setdefault(
                    spec[0],
                    {"id": spec[0], "label": spec[1], "desc": spec[2],
                     "kind": spec[3], "paths": []},
                )
                entry["paths"].append(path)
            for entry in groups.values():
                add_item(entry["id"], entry["label"], entry["desc"], entry["kind"], entry["paths"])

        roots.sort(key=lambda pair: len(pair[1]), reverse=True)
        return {
            "items": items,
            "by_id": {item["id"]: item for item in items},
            "roots": roots,
            "current": "",
            "_active": "",
        }

    @staticmethod
    def _scan_board_public_items(board: dict[str, Any]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for item in board.get("items") or []:
            if not isinstance(item, dict):
                continue
            out.append({
                "id": str(item.get("id") or ""),
                "label": str(item.get("label") or ""),
                "desc": str(item.get("desc") or ""),
                "kind": str(item.get("kind") or "path"),
                "status": str(item.get("status") or "pending"),
                "scanned": int(item.get("scanned") or 0),
                "threats": int(item.get("threats") or 0),
                "note": str(item.get("note") or ""),
            })
        return out

    def _scan_board_snapshot_locked(self) -> dict[str, Any] | None:
        board = getattr(self, "_scan_board", None)
        if not isinstance(board, dict):
            return None
        return {
            "current": str(board.get("current") or ""),
            "items": self._scan_board_public_items(board),
        }

    def _board_match_locked(self, board: dict[str, Any], path: str | Path, *,
                            norm: str | None = None) -> str:
        normalized = self._board_norm_path(path) if norm is None else norm
        for item_id, root in board.get("roots") or []:
            if normalized == root:
                return item_id
            if root.endswith(("\\", "/")):
                if normalized.startswith(root):
                    return item_id
            elif normalized.startswith(root + os.sep):
                return item_id
        return ""

    @staticmethod
    def _board_finalize_item_locked(item: dict[str, Any]) -> None:
        if int(item.get("threats") or 0) > 0:
            item["status"] = "threat"
        elif int(item.get("scanned") or 0) > 0:
            item["status"] = "safe"
        else:
            item["status"] = "empty"

    def _board_finalize_ready_locked(self, board: dict[str, Any], *,
                                     exclude: str = "", final: bool = False) -> None:
        active = str(board.get("_active") or "")
        for item in board.get("items") or []:
            if item.get("status") != "scanning":
                continue
            item_id = str(item.get("id") or "")
            if not final and (item_id == active or (exclude and item_id == exclude)):
                continue
            dispatched = int(item.get("_dispatched") or 0)
            recorded = int(item.get("_recorded") or 0)
            if final or (recorded >= dispatched and (dispatched > 0 or recorded > 0)):
                self._board_finalize_item_locked(item)

    def _board_set_current(self, path: str | Path) -> None:
        with self._lock:
            board = getattr(self, "_scan_board", None)
            if not isinstance(board, dict):
                return
            board["current"] = str(path)
            item_id = self._board_match_locked(board, path)
            if not item_id:
                return
            item = board["by_id"].get(item_id)
            if item is None:
                return
            board["_active"] = item_id
            item["_dispatched"] = int(item.get("_dispatched") or 0) + 1
            item["status"] = "scanning"
            self._board_finalize_ready_locked(board, exclude=item_id)

    def _board_record(self, result: Any, verdict: str, *, norm_path: str | None = None) -> None:
        path_text = str(getattr(result, "path", "") or "")
        if not path_text or "://" in path_text:
            return
        with self._lock:
            board = getattr(self, "_scan_board", None)
            if not isinstance(board, dict):
                return
            item_id = self._board_match_locked(board, path_text, norm=norm_path)
            if not item_id:
                return
            item = board["by_id"].get(item_id)
            if item is None:
                return
            item["scanned"] = int(item.get("scanned") or 0) + 1
            if verdict in ("malicious", "suspicious"):
                item["threats"] = int(item.get("threats") or 0) + 1
            item["_recorded"] = int(item.get("_recorded") or 0) + 1
            item["status"] = "scanning"
            if item_id != str(board.get("_active") or ""):
                self._board_finalize_ready_locked(board, exclude=str(board.get("_active") or ""))

    def _board_update_category(self, category_id: str, *, label: Any = None,
                               desc: Any = None, paths: list[Path] | None = None,
                               status: str | None = None, note: Any = None,
                               current: str | None = None) -> None:
        with self._lock:
            board = getattr(self, "_scan_board", None)
            if not isinstance(board, dict):
                return
            item = board["by_id"].get(str(category_id))
            if item is not None:
                if label is not None:
                    item["label"] = str(label)
                if desc is not None:
                    item["desc"] = str(desc)
                if note is not None:
                    item["note"] = str(note)
                if status is not None:
                    item["status"] = str(status)
                if paths:
                    roots = board.setdefault("roots", [])
                    for path in paths:
                        roots.append((str(category_id), self._board_norm_path(path)))
                    roots.sort(key=lambda pair: len(pair[1]), reverse=True)
            if current is not None:
                board["current"] = str(current)

    def _board_boot_phase(self, status: str, *, total: int = 0, risky: int = 0,
                          current: str = "", note: str = "") -> None:
        with self._lock:
            board = getattr(self, "_scan_board", None)
            if not isinstance(board, dict):
                return
            item = board["by_id"].get("boot")
            if item is None:
                return
            if status == "scanning":
                item["status"] = "scanning"
                if current:
                    board["current"] = str(current)
            elif status in ("safe", "threat"):
                item["scanned"] = max(0, int(total))
                item["threats"] = max(0, int(risky))
                item["status"] = "threat" if int(risky) > 0 else "safe"
                if note:
                    item["note"] = str(note)
            else:
                item["status"] = str(status)
                if note:
                    item["note"] = str(note)

    def _board_live_phase(self, category_id: str, *, note: str = "",
                          current: str = "") -> None:
        """标记系统项目正在执行实时语义巡检（进程/启动项/服务等）。"""
        with self._lock:
            board = getattr(self, "_scan_board", None)
            if not isinstance(board, dict):
                return
            item = board["by_id"].get(str(category_id))
            if item is None:
                return
            item["status"] = "scanning"
            if note:
                item["note"] = str(note)
            if current:
                board["current"] = str(current)

    def _board_apply_live_summary(
        self, category_id: str, *, scanned: int, threats: int, note: str = "",
    ) -> None:
        """把实时巡检的扫描项数与告警数合并进项目卡片。"""
        with self._lock:
            board = getattr(self, "_scan_board", None)
            if not isinstance(board, dict):
                return
            item = board["by_id"].get(str(category_id))
            if item is None:
                return
            try:
                add_scanned = max(0, int(scanned or 0))
            except (TypeError, ValueError):
                add_scanned = 0
            try:
                add_threats = max(0, int(threats or 0))
            except (TypeError, ValueError):
                add_threats = 0
            item["scanned"] = int(item.get("scanned") or 0) + add_scanned
            item["threats"] = int(item.get("threats") or 0) + add_threats
            if note:
                item["note"] = str(note)
            if int(item.get("threats") or 0) > 0:
                item["status"] = "threat"
            elif int(item.get("scanned") or 0) > 0:
                item["status"] = "safe"
            else:
                item["status"] = "empty"
            if str(board.get("_active") or "") == str(category_id):
                board["_active"] = ""

    def _board_finish(self, *, stopped: bool = False, failed: bool = False) -> None:
        with self._lock:
            board = getattr(self, "_scan_board", None)
            if not isinstance(board, dict):
                return
            if stopped or failed:
                for item in board.get("items") or []:
                    status = str(item.get("status") or "")
                    if status == "scanning":
                        if int(item.get("threats") or 0) > 0:
                            item["status"] = "threat"
                        elif stopped:
                            item["status"] = "stopped"
                        else:
                            item["status"] = "error"
                            item["note"] = item.get("note") or "扫描中断"
                    elif status == "pending" and failed:
                        item["status"] = "skipped"
                        item["note"] = item.get("note") or "扫描中断"
                return
            self._board_finalize_ready_locked(board, final=True)
            for item in board.get("items") or []:
                if item.get("status") == "pending":
                    item["status"] = "empty"
                    item["note"] = item.get("note") or "未发现可扫描文件"

    # ------------------------------------------------------------ 扫描
    # ------------------------------------------------------------ 扫描断点 / 暂停恢复
    def _scan_checkpoint_path(self) -> Path:
        return Path(DATA_DIR) / "scan_checkpoint.json"

    def _load_scan_checkpoint(self) -> dict[str, Any] | None:
        path = self._scan_checkpoint_path()
        try:
            if not path.is_file():
                return None
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _save_scan_checkpoint(self, seen: Iterable[str], stats: dict[str, int]) -> None:
        """保存中断断点：只保留威胁/错误结果 + 已扫描路径，供下次续扫跳过。"""
        try:
            spec = getattr(self, "_scan_spec_payload", None) or {}
            payloads: list[dict[str, Any]] = []
            for result in self._results:
                try:
                    payloads.append(_result_payload(result))
                except Exception:  # noqa: BLE001
                    continue
                if len(payloads) >= 2000:
                    break
            seen_list = list(seen)
            if len(seen_list) > 200000:
                seen_list = seen_list[:200000]
            data = {
                "version": 1,
                "saved_at": time.time(),
                "saved_at_text": time.strftime("%Y-%m-%d %H:%M:%S"),
                "spec": spec,
                "stats": dict(stats),
                "scanned": int(stats.get("scanned") or 0),
                "threats": int(stats.get("malicious") or 0) + int(stats.get("suspicious") or 0),
                "seen": seen_list,
                "results": payloads,
            }
            path = self._scan_checkpoint_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, path)
        except Exception as exc:  # noqa: BLE001 - 断点保存失败不影响扫描结束
            log.warning("扫描断点保存失败: %s", exc)

    def _discard_scan_checkpoint(self) -> None:
        try:
            self._scan_checkpoint_path().unlink()
        except OSError:
            pass

    def scan_checkpoint(self) -> dict[str, Any]:
        """查询是否有可继续的扫描断点。"""
        data = self._load_scan_checkpoint()
        if not data:
            return {"ok": True, "available": False}
        spec = data.get("spec") if isinstance(data.get("spec"), dict) else {}
        options = spec.get("options") if isinstance(spec.get("options"), dict) else {}
        return {
            "ok": True,
            "available": True,
            "saved_at": data.get("saved_at", 0),
            "saved_at_text": str(data.get("saved_at_text") or ""),
            "scanned": int(data.get("scanned") or 0),
            "threats": int(data.get("threats") or 0),
            "mode": str(spec.get("mode") or ""),
            "profile": str(options.get("profile") or ""),
            "targets": [str(x) for x in (spec.get("targets") or [])][:20],
            "categories": [str(x) for x in (spec.get("categories") or [])][:20],
            "note": "上次扫描被中断；继续后已扫描过的文件不会重复扫描，结果会接着列出。",
        }

    def scan_checkpoint_clear(self) -> dict[str, Any]:
        self._discard_scan_checkpoint()
        return {"ok": True}

    def _elapsed_scan(self) -> float:
        now = time.time()
        paused = self._paused_total
        if self._pause.is_set() and self._paused_since:
            paused += max(0.0, now - self._paused_since)
        return max(0.0, now - float(self._started_at or now) - paused)

    def _wait_if_paused(self) -> None:
        """扫描线程在暂停时停在这里等待；停止请求会打断等待。"""
        if not self._pause.is_set():
            return
        while self._pause.is_set() and not self._stop.is_set():
            time.sleep(0.05)

    def pause_scan(self) -> dict[str, Any]:
        with self._lock:
            running = bool(self._progress.get("running"))
        if not running:
            return {"ok": False, "error": "当前没有正在进行的扫描"}
        if self._pause.is_set():
            return {"ok": True, "paused": True}
        self._paused_since = time.time()
        self._pause.set()
        with self._lock:
            self._progress["paused"] = True
            self._progress["phase"] = "已暂停（点「继续」恢复扫描）"
        self._emit({"type": "phase", "phase": "已暂停（点「继续」恢复扫描）"})
        return {"ok": True, "paused": True}

    def resume_scan(self) -> dict[str, Any]:
        if not self._pause.is_set():
            return {"ok": True, "paused": False}
        if self._paused_since:
            self._paused_total += max(0.0, time.time() - self._paused_since)
            self._paused_since = 0.0
        self._pause.clear()
        with self._lock:
            self._progress["paused"] = False
            self._progress["phase"] = "正在继续扫描…"
        self._emit({"type": "phase", "phase": "正在继续扫描…"})
        return {"ok": True, "paused": False}

    def start_scan(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._progress.get("running"):
            return {"ok": False, "error": "已有扫描在进行中"}
        # running 标志在 done 事件之前刚清零时，旧线程可能还在关闭日志/索引。
        # 此时不能再启动，否则旧线程的收尾会覆盖新扫描的日志和结果状态。
        if getattr(self, "_thread", None) is not None and self._thread.is_alive():
            return {"ok": False, "error": "上一轮扫描正在收尾，请稍后再试"}
        resume_state: dict[str, Any] | None = None
        if payload.get("resume"):
            resume_state = self._load_scan_checkpoint()
            if resume_state is None:
                return {"ok": False, "error": "没有可继续的扫描记录（可能已完成或被清除）"}
            spec = resume_state.get("spec")
            if not isinstance(spec, dict) or not spec:
                return {"ok": False, "error": "扫描断点数据损坏，无法继续"}
            payload = {**spec, "resume": True}
        targets = [Path(p) for p in (payload.get("targets") or []) if Path(p).exists()]

        # 系统项目在扫描线程里解析：进程/服务列表会变，也避免启动接口阻塞两秒。
        category_ids = [str(item) for item in (payload.get("categories") or [])
                        if str(item).strip()]
        if category_ids and not targets:
            # 全部项目都是「已知且不可用」（目前只有引导区）时才在启动阶段直接拒绝；
            # 未知 id 留给扫描线程解析，避免把扩展项误判成不可用。
            from ..scan.categories import category_meta

            meta = {item["id"]: item for item in category_meta()}
            known = [category_id for category_id in category_ids if category_id in meta]
            if len(known) == len(category_ids) and not any(
                    meta[category_id].get("available") for category_id in known):
                return {"ok": False, "error": "选择的系统项目暂不可用，请添加扫描目标"}
        if not targets and not category_ids:
            return {"ok": False, "error": "没有有效的扫描目标"}
        self._scan_requested_targets = [str(path) for path in targets]
        self._scan_requested_categories = list(category_ids)

        options = payload.get("options") or {}
        mode = str(payload.get("mode") or "quick")
        profile_name = str(options.get("profile") or "").strip().lower()
        if profile_name not in SCAN_PROFILES:
            # 没传 profile 时按模式给默认值：自定义=极深，快速/全盘=快速。
            profile_name = "ultra" if mode == "custom" else "fast"
        profile = SCAN_PROFILES[profile_name]
        engines = list(options.get("engines") or []) or list(profile["engines"])
        try:
            depth = int(options.get("depth", profile["depth"]))
        except (TypeError, ValueError):
            depth = int(profile["depth"])
        depth = max(0, min(4, depth))

        try:
            config = load_config()
            if not profile["cache"]:
                # 极深扫描不复用内容缓存：宁可慢，也要拿到当前规则下的独立结论。
                config.set("cache.enabled", False)
            if profile_name == "ultra":
                # 极深扫描不再按大小跳过文件（默认会跳过 >512MB 的文件）。
                config.set("scan.skip_over_bytes", None)
            self._stop.clear()
            self._pause.clear()
            self._paused_total = 0.0
            self._paused_since = 0.0
            self._scan_current = ""
            if resume_state is not None:
                self._resume_seen = {str(item) for item in (resume_state.get("seen") or [])}
                self._resume_payloads = [item for item in (resume_state.get("results") or [])
                                         if isinstance(item, dict)]
                restored_stats = resume_state.get("stats")
                self._resume_stats = restored_stats if isinstance(restored_stats, dict) else None
            else:
                self._resume_seen = set()
                self._resume_payloads = []
                self._resume_stats = None
                self._discard_scan_checkpoint()
            self._results = []
            self._clean_results = []
            self._seen_paths = set()
            self._events.clear()
            cp_stats = (resume_state or {}).get("stats") if isinstance((resume_state or {}).get("stats"), dict) else {}
            self._progress = {
                "done": int(cp_stats.get("scanned") or 0), "total": 0,
                "phase": "正在加载引擎…", "running": True,
                "threats": int(cp_stats.get("malicious") or 0) + int(cp_stats.get("suspicious") or 0),
                "clean": int(cp_stats.get("clean") or 0),
                "cached": int(cp_stats.get("cached") or 0),
                "paused": False, "speed": 0.0, "current": "",
            }
            self._scan_board = None
            self._started_at = time.time()
            self._scan_started_at = self._started_at
            self._scan_target_count = len(targets) + len(category_ids)
            self._scan_source = (
                "removable" if options.get("_removable")
                else "schedule" if payload.get("_scheduled") else "manual"
            )
            self._scan_profile = profile_name
            heuristic_source = ""
            if options.get("_removable"):
                heuristic_source = "usb"
            else:
                raw_hs = str(options.get("heuristic_source") or payload.get("heuristic_source") or "").strip().lower()
                if raw_hs in ("usb", "download", "web"):
                    heuristic_source = raw_hs
            self._scan_heuristic_source = heuristic_source
            self._scan_engines = engines
            self._scan_depth = depth
            self._scan_mode = mode
            self._scan_show_all = bool(options.get("show_all"))
            self._scan_spec_payload = {
                "mode": mode,
                "targets": list(self._scan_requested_targets),
                "categories": list(self._scan_requested_categories),
                "options": {
                    "engines": list(engines),
                    "depth": int(depth),
                    "profile": profile_name,
                    "show_all": bool(self._scan_show_all),
                },
            }
            self._scan_categories = []
            self._pending_categories = list(category_ids)
            self._scan_use_index = bool(profile["use_index"]) and bool(
                config.get("scan.use_index", True)) and not heuristic_source
            self._scan_log, self._scan_log_path = self._open_scan_log()
            self._scan_log_buf = []
            self._scan_log_chars = 0
            self._scan_log_bytes = 0
            self._last_scan_log = str(self._scan_log_path or "")
            engine_key = _scan_engine_cache_key(config, engines, depth, heuristic_source)
            if engine_key and self.engine is not None and \
                    getattr(self.engine, "_dreamav_scan_key", None) == engine_key:
                # 同一套配置/引擎选择/深度复用上次扫描引擎，避免重复加载模型和规则。
                pass
            else:
                self.engine = _new_scan_engine(
                    config,
                    engines=engines,
                    use_cnn="cnn" in engines,
                    use_yara="yara" in engines,
                    use_enzyme="enzyme" in engines,
                )
                try:
                    self.engine._dreamav_scan_key = engine_key
                except Exception:  # noqa: BLE001
                    pass
            if self.engine.enzyme is not None:
                self.engine.enzyme.max_depth = depth
            if heuristic_source:
                try:
                    from ..guard.network_privacy import HighHeuristicPolicy

                    guard = getattr(self, "_guard", None)
                    center = (guard._advanced_init()
                              if guard is not None and hasattr(guard, "_advanced_init") else None)
                    policy = getattr(center, "heuristic", None) if center is not None else None
                    if policy is None:
                        policy = HighHeuristicPolicy(Path(DATA_DIR) / "guard" / "heuristic_scope.json")
                    self.engine.set_heuristic_scope(policy)
                except Exception:  # noqa: BLE001 - 高启发范围不可用时按常规扫描
                    pass
            # 让引擎把六个引擎的加载状态报给前端
            self._emit({"type": "engine", "payload": self.engine.describe()})
            self._scan_board = self._build_scan_board(mode, targets, category_ids)
        except Exception as exc:
            self._progress["running"] = False
            self._close_scan_log()
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

        self._thread = threading.Thread(target=self._run_scan, args=(targets,), daemon=True)
        self._thread.start()
        return {"ok": True}

    def _open_scan_log(self) -> tuple[Any, Path | None]:
        """扫描明细日志（每个文件一行）。正式版可在配置里关掉 scan.debug_log。"""
        try:
            if not bool(load_config().get("scan.debug_log", True)):
                return None, None
            from ..config import DATA_DIR

            folder = Path(DATA_DIR) / "logs"
            folder.mkdir(parents=True, exist_ok=True)
            # 只留最近 30 份，避免频繁扫描把日志目录越堆越大。
            existing = sorted(folder.glob("gui_scan_*.jsonl"))
            for stale in existing[:-29]:
                try:
                    stale.unlink()
                except OSError:
                    pass
            stamp = time.strftime("%Y%m%d_%H%M%S") + f"_{int(time.time() * 1000) % 1000:03d}"
            path = folder / f"gui_scan_{stamp}.jsonl"
            return open(path, "a", encoding="utf-8"), path
        except Exception as exc:  # noqa: BLE001 - 日志失败不影响扫描
            log.warning("无法创建扫描日志: %s", exc)
            return None, None

    def _scan_log_write(self, result: ScanResult, *, cached: bool = False) -> None:
        handle = self._scan_log
        if handle is None:
            return
        try:
            path_value = result.path
            path_text = path_value if isinstance(path_value, str) else os.fspath(path_value)
            verdict = getattr(getattr(result, "verdict", None), "value", "error")
            reasons = getattr(result, "reasons", None) or []
            if cached and len(reasons) == 1 and reasons[0] == _CACHED_INDEX_REASON:
                reasons_json = _CACHED_INDEX_REASONS_JSON
            else:
                reasons_json = _JSON_STR(list(reasons)[:4], ensure_ascii=False)
            score = float(getattr(result, "score", 0.0) or 0.0)
            score_json = repr(score) if math.isfinite(score) else _JSON_STR(score)
            # 手工拼接固定字段 JSON：键与类型保持一致，省去逐条构造 dict 与
            # JSONEncoder 的通用分派；日志仍是每行一个 JSON 对象。
            line = (
                '{"ts":' + repr(round(time.time(), 3))
                + ',"path":' + _json_escape(path_text)
                + ',"verdict":' + ('"clean"' if verdict == "clean" else _json_escape(str(verdict)))
                + ',"score":' + score_json
                + ',"sha256":' + _json_escape(str(getattr(result, "sha256", "") or ""))
                + ',"size":' + str(int(getattr(result, "size", 0) or 0))
                + ',"cached":' + ("true" if cached else "false")
                + ',"reasons":' + reasons_json + "}\n"
            )
            self._scan_log_buf.append(line)
            self._scan_log_chars += len(line)
            if (len(self._scan_log_buf) >= _SCAN_LOG_BATCH_LINES
                    or self._scan_log_chars >= _SCAN_LOG_BATCH_CHARS):
                self._scan_log_flush()
        except Exception:  # noqa: BLE001 - 磁盘满/句柄失效时静默停写
            self._scan_log_buf.clear()
            self._scan_log_chars = 0
            self._close_scan_log()

    def _scan_log_flush(self) -> None:
        """把缓冲的扫描明细一次写入；失败只停写日志，不影响扫描。"""
        handle = self._scan_log
        buf = self._scan_log_buf
        if not buf:
            return
        chunk = "".join(buf)
        buf.clear()
        self._scan_log_chars = 0
        if handle is None:
            return
        try:
            chunk_bytes = len(chunk.encode("utf-8"))
            if self._scan_log_bytes + chunk_bytes > _SCAN_LOG_LIMIT_BYTES:
                self._close_scan_log()
                return
            handle.write(chunk)
            self._scan_log_bytes += chunk_bytes
        except Exception:  # noqa: BLE001 - 磁盘满/句柄失效时静默停写
            self._close_scan_log()

    def _close_scan_log(self) -> None:
        self._scan_log_flush()
        handle, self._scan_log = self._scan_log, None
        self._scan_log_buf.clear()
        self._scan_log_chars = 0
        if handle is not None:
            try:
                handle.close()
            except Exception:  # noqa: BLE001
                pass

    def _apply_resume_results(self) -> None:
        """续扫时把上次中断前已发现的威胁回放到结果列表（并补进 _results 供历史记录）。"""
        payloads, self._resume_payloads = list(self._resume_payloads), []
        for payload in payloads:
            try:
                item = dict(payload)
                verdict_raw = str(item.get("verdict") or "clean").lower()
                verdict = (Verdict(verdict_raw)
                           if verdict_raw in ("clean", "suspicious", "malicious", "error")
                           else Verdict.ERROR)
                result = ScanResult(
                    path=str(item.get("path") or ""),
                    sha256=str(item.get("sha256") or ""),
                    size=int(item.get("size") or 0),
                    verdict=verdict,
                    score=float(item.get("score") or 0.0),
                    reasons=list(item.get("reasons") or []),
                    detection=str(item.get("detection") or ""),
                )
                with self._lock:
                    self._results.append(result)
                self._emit({"type": "result", "payload": item})
            except Exception:  # noqa: BLE001 - 单条断点结果损坏跳过
                continue

    def _notify_scan_threats(self, stats: dict[str, int], history_item: dict[str, Any] | None) -> None:
        """后台（定时/可移动盘）扫描发现威胁时写入通知中心并弹系统通知。"""
        try:
            total = int(stats.get("malicious") or 0) + int(stats.get("suspicious") or 0)
            if total <= 0:
                return
            malicious = int(stats.get("malicious") or 0)
            source_label = "可移动盘扫描" if self._scan_source == "removable" else "定时扫描"
            self.notification_center_push(
                f"{source_label}发现 {total} 个威胁",
                f"已扫描 {int(stats.get('scanned') or 0)} 个文件，其中恶意 {malicious} 个、"
                f"可疑 {total - malicious} 个；打开 DreamAV 查看详情并处置。",
                severity="high" if malicious else "medium",
                app="扫描",
                category="scan",
                group_key="scan:" + str((history_item or {}).get("id") or self._scan_started_at),
                critical=bool(malicious),
            )
        except Exception as exc:  # noqa: BLE001 - 通知失败不影响扫描结论
            log.warning("扫描威胁通知失败: %s", exc)

    def _run_scan(self, targets: list[Path]) -> None:
        assert self.engine is not None
        index = None
        stats = {"scanned": 0, "clean": 0, "malicious": 0, "suspicious": 0,
                 "errors": 0, "cached": 0}
        if isinstance(self._resume_stats, dict):
            for key in list(stats):
                try:
                    stats[key] = int(self._resume_stats.get(key) or stats[key])
                except (TypeError, ValueError):
                    pass
        seen: set[str] = set(self._resume_seen or ())
        completed = False
        profile = SCAN_PROFILES.get(self._scan_profile, SCAN_PROFILES["fast"])
        last_emit = 0.0
        try:
            if self._resume_payloads:
                self._apply_resume_results()
            self._wait_if_paused()
            pending_categories = list(self._pending_categories)
            boot_requested = False
            live_categories: list[str] = []
            if pending_categories:
                from ..scan.categories import resolve as resolve_category
                try:
                    from ..scan.live_scan import LIVE_CATEGORY_IDS as _live_ids
                except Exception:  # noqa: BLE001
                    _live_ids = ("processes", "autostart", "services")

                self._emit({"type": "phase", "phase": "正在解析系统项目…"})
                with self._lock:
                    self._progress["phase"] = "正在解析系统项目…"
                merged = list(targets)
                for category_id in pending_categories:
                    if self._stop.is_set():
                        break
                    try:
                        info = resolve_category(category_id)
                    except Exception as exc:  # noqa: BLE001 - 单项失败不影响整次扫描
                        log.warning("系统项目 %s 解析失败: %s", category_id, exc)
                        self._board_update_category(category_id, status="error", note="解析失败")
                        continue
                    if not info.get("ok") or not info.get("available"):
                        self._board_update_category(
                            category_id,
                            status="skipped",
                            note=str(info.get("reason") or "暂不可用"),
                        )
                        continue
                    if info.get("audit_only"):
                        if info.get("id") == "boot":
                            boot_requested = True
                        self._board_update_category(
                            category_id,
                            label=info.get("label") or category_id,
                            note=str(info.get("note") or ""),
                        )
                        self._scan_categories.append({
                            "id": info.get("id"), "label": info.get("label"),
                            "count": 0, "note": info.get("note", ""),
                            "audit_only": True,
                        })
                        continue
                    resolved_id = str(info.get("id") or category_id)
                    if resolved_id in _live_ids and resolved_id not in live_categories:
                        live_categories.append(resolved_id)
                    paths = [Path(item) for item in (info.get("paths") or [])
                             if Path(item).exists()]
                    if not paths:
                        self._board_update_category(
                            category_id,
                            label=info.get("label") or category_id,
                            status="scanning" if resolved_id in live_categories else "empty",
                            note="正在执行运行态巡检…" if resolved_id in live_categories
                            else "未找到可扫描项",
                        )
                        self._scan_categories.append({
                            "id": resolved_id, "label": info.get("label"),
                            "count": 0, "note": info.get("note", ""),
                        })
                        continue
                    merged.extend(paths)
                    self._scan_categories.append({
                        "id": info.get("id"), "label": info.get("label"),
                        "count": len(paths), "note": info.get("note", ""),
                    })
                    self._board_update_category(
                        category_id,
                        label=info.get("label") or category_id,
                        paths=paths,
                    )
                targets = merged
                log.info("系统项目解析完成: %s",
                         [(item["id"], item["count"]) for item in self._scan_categories])
            targets = _dedupe_targets(targets)
            quick_shallow = self._scan_mode == "quick"
            if self._scan_use_index:
                try:
                    from ..config import CACHE_DIR
                    from ..scan.index import ScanIndex

                    # 引擎选择/深度也进命名空间：只用哈希名单扫过的 clean 结论，
                    # 不能被「后续开了 YARA 的快速扫描」直接复用。
                    selection = ",".join(sorted(self._scan_engines or []))
                    namespace = _scan_index_namespace(
                        self.engine, selection, self._scan_depth,
                    )
                    index = ScanIndex(CACHE_DIR / "scan_index.sqlite", namespace).open()
                except Exception as exc:  # noqa: BLE001 - 索引坏了就全量扫
                    log.warning("增量索引不可用: %s", exc)
                    index = None

            cached_pending: deque[tuple[ScanResult, str | None]] = deque()
            discovered = 0
            walk_stats: dict[str, int] = {
                "reparse_skipped": 0, "reparse_dirs": 0, "reparse_files": 0,
            }
            skip_keys = set(self._resume_seen or ())
            phase = f"正在扫描（{profile['label']}）…"
            with self._lock:
                self._progress.update({"phase": phase, "total": 0, "done": 0,
                                       "threats": 0, "clean": 0, "cached": 0})
            self._emit({"type": "phase", "phase": phase})

            def emit_progress(force: bool = False) -> None:
                nonlocal last_emit
                now = time.time()
                if not force and now - last_emit < 0.25:
                    return
                last_emit = now
                elapsed = self._elapsed_scan()
                speed = round(stats["scanned"] / elapsed, 1) if elapsed > 0.2 else 0.0
                counts = {
                    "done": stats["scanned"], "total": 0,
                    "threats": stats["malicious"] + stats["suspicious"],
                    "clean": stats["clean"], "cached": stats["cached"],
                    "paused": bool(self._pause.is_set()),
                    "speed": speed,
                    "current": self._scan_current,
                }
                with self._lock:
                    self._progress.update(counts)
                self._emit({"type": "progress", **counts})

            def record(result: ScanResult, *, cached: bool = False,
                       count_scanned: bool = True,
                       norm_path: str | None = None) -> None:
                if norm_path is None:
                    path_text = os.fspath(result.path)
                    key = os.path.normcase(path_text if os.path.isabs(path_text)
                                            else os.path.abspath(path_text))
                else:
                    key = norm_path
                if key in seen:
                    return
                seen.add(key)
                self._scan_current = os.path.basename(str(result.path))
                verdict = getattr(getattr(result, "verdict", None), "value", "error")
                if count_scanned:
                    stats["scanned"] += 1
                if verdict == "malicious":
                    stats["malicious"] += 1
                elif verdict == "suspicious":
                    stats["suspicious"] += 1
                elif verdict == "error":
                    stats["errors"] += 1
                else:
                    stats["clean"] += 1
                if cached:
                    stats["cached"] += 1
                self._board_record(result, verdict, norm_path=key)
                self._scan_log_write(result, cached=cached)
                # 安全文件先缓存，界面打开“安全文件”时可立即取回；
                # 默认事件流仍只发威胁，保持既有 API 语义。
                if verdict not in THREAT_VERDICTS and verdict != "error":
                    if len(self._clean_results) < MAX_SAFE_RESULTS:
                        with self._lock:
                            if len(self._clean_results) < MAX_SAFE_RESULTS:
                                self._clean_results.append(result)
                if verdict in THREAT_VERDICTS or verdict == "error" or self._scan_show_all:
                    with self._lock:
                        self._results.append(result)
                    self._emit({"type": "result", "payload": _result_payload(result)})
                if verdict in THREAT_VERDICTS and "://" not in str(result.path):
                    self._auto_submit_path(
                        result.path, source=self._scan_source or "scan",
                        verdict=verdict, score=float(getattr(result, "score", 0.0) or 0.0),
                        sha256=str(getattr(result, "sha256", "") or ""),
                        reason="本地扫描命中")
                if index is not None and verdict == "clean" and not cached and "://" not in str(result.path):
                    try:
                        stat = os.stat(result.path)
                    except OSError:
                        pass
                    else:
                        index.remember(result.path, stat.st_size, stat.st_mtime_ns, verdict,
                                       float(getattr(result, "score", 0.0) or 0.0),
                                       str(getattr(result, "sha256", "") or ""))

            def drain_cached() -> None:
                while cached_pending:
                    pending_result, pending_key = cached_pending.popleft()
                    record(pending_result, cached=True, norm_path=pending_key)
                emit_progress()

            def feed() -> Iterator[str]:
                nonlocal discovered
                use_index = (index is not None
                             and not getattr(self, "_scan_heuristic_source", ""))
                source_entries = _iter_target_entries(
                    self.engine, targets, quick_shallow=quick_shallow,
                    walk_stats=walk_stats,
                )
                while True:
                    batch: list[Any] = []
                    for _ in range(512):
                        try:
                            batch.append(next(source_entries))
                        except StopIteration:
                            break
                    if not batch:
                        break
                    if self._stop.is_set():
                        return
                    batch_keys: list[str] | None = None
                    if use_index:
                        batch_keys = [index.key(entry.path) for entry in batch]
                        hits = index.lookup_batch(
                            [(entry.path, entry.size, entry.mtime_ns) for entry in batch],
                            keys=batch_keys,
                        )
                    else:
                        hits = [None] * len(batch)
                    self._wait_if_paused()
                    if self._stop.is_set():
                        return
                    for i, (entry, hit) in enumerate(zip(batch, hits)):
                        if i % 64 == 0:
                            self._wait_if_paused()
                        if self._stop.is_set():
                            return
                        entry_key = (batch_keys[i] if batch_keys is not None
                                     else os.path.normcase(os.path.abspath(str(entry.path))))
                        if skip_keys and entry_key in skip_keys:
                            continue
                        discovered += 1
                        if hit is not None:
                            cached_key = batch_keys[i] if batch_keys is not None else None
                            cached_pending.append((
                                _cached_result(entry.path, entry.size, hit),
                                cached_key,
                            ))
                            if len(cached_pending) >= 64:
                                drain_cached()
                            continue
                        yield entry.path

            source = feed()
            prefetch: list[str] = []
            for _ in range(64):
                try:
                    prefetch.append(next(source))
                except StopIteration:
                    break
            exhausted = len(prefetch) < 64 or bool(getattr(self, "_scan_heuristic_source", ""))

            if exhausted:
                # 小批量：复用已建好的引擎，避免进程池启动成本。
                for path in prefetch:
                    if self._stop.is_set():
                        break
                    self._board_set_current(path)
                    self._wait_if_paused()
                    if self._stop.is_set():
                        break
                    try:
                        source_name = getattr(self, "_scan_heuristic_source", "") or ""
                        if source_name:
                            try:
                                result = self.engine.scan_file(path, source=source_name)
                            except TypeError:
                                # 兼容不接受 source 的旧自定义引擎/测试夹具。
                                result = self.engine.scan_file(path)
                        else:
                            result = self.engine.scan_file(path)
                    except Exception as exc:  # noqa: BLE001 - 单文件失败不中断
                        result = ScanResult(path, "", 0, Verdict.ERROR, 0.0,
                                            reasons=[f"{type(exc).__name__}: {exc}"])
                    record(result)
                    drain_cached()
            else:
                from ..scan.parallel import scan_stream

                def chained() -> Iterator[str]:
                    for path in prefetch:
                        self._board_set_current(path)
                        yield path
                    for path in source:
                        self._board_set_current(path)
                        yield path

                def on_chunk(chunk: list[ScanResult]) -> None:
                    drain_cached()
                    for result in chunk:
                        record(result)
                    emit_progress()

                workers = min(6, max(1, (os.cpu_count() or 4) // 2))
                yara_preload = None
                peid_preload = None
                try:
                    yara_engine = getattr(self.engine, "yara", None)
                    exporter = getattr(yara_engine, "export_discovery", None)
                    if callable(exporter):
                        yara_preload = exporter()
                except Exception:  # noqa: BLE001 - 预载失败只是 worker 自己重扫规则树
                    yara_preload = None
                try:
                    peid_engine = getattr(self.engine, "peid", None)
                    exporter = getattr(peid_engine, "export_preload", None)
                    if callable(exporter):
                        peid_preload = exporter()
                except Exception:  # noqa: BLE001 - 预载失败只是 worker 自己解析 userdb
                    peid_preload = None
                scan_stream(
                    chained(),
                    project_root=str(PROJECT_ROOT),
                    processes=workers,
                    options={
                        "cnn": "cnn" in (self._scan_engines or []),
                        "yara": "yara" in (self._scan_engines or []),
                        "enzyme": "enzyme" in (self._scan_engines or []),
                        "tree": "tree" in (self._scan_engines or []),
                        "engines": self._scan_engines,
                        "depth": self._scan_depth,
                        "vision": "vision" in (self._scan_engines or []),
                        "cache": bool(profile["cache"]),
                        "yara_preload": yara_preload,
                        "peid_preload": peid_preload,
                    },
                    on_chunk=on_chunk,
                    stop=self._stop.is_set,
                )
            drain_cached()
            emit_progress(force=True)
            if live_categories and not self._stop.is_set():
                live_labels = {
                    "processes": "系统进程",
                    "autostart": "启动项",
                    "services": "服务与驱动",
                }
                try:
                    from ..scan.live_scan import run_live_audits

                    for cid in live_categories:
                        label = live_labels.get(cid, cid)
                        phase_live = f"正在巡检{label}（只读语义检查）…"
                        self._emit({"type": "phase", "phase": phase_live})
                        with self._lock:
                            self._progress["phase"] = phase_live
                        self._board_live_phase(
                            cid, note=f"正在执行{label}只读语义巡检…",
                            current=f"系统巡检 · {label}")
                    live_report = run_live_audits(
                        live_categories,
                        deep=bool(self._scan_depth >= 2),
                        limit=500,
                    )
                    live_summaries = live_report.get("categories") or {}
                    for cid in live_categories:
                        summary = (live_summaries.get(cid)
                                   if isinstance(live_summaries, dict) else None)
                        if not isinstance(summary, dict):
                            continue
                        live_scanned = max(0, int(summary.get("scanned") or 0))
                        live_threats = max(0, int(summary.get("threats") or 0))
                        # 实时巡检的“扫描项”计入总进度与项目卡片，但不重复计为文件。
                        stats["scanned"] += live_scanned
                        self._board_apply_live_summary(
                            cid, scanned=live_scanned, threats=live_threats,
                            note=str(summary.get("note") or ""))
                        for category in self._scan_categories:
                            if category.get("id") == cid:
                                category["live_scanned"] = live_scanned
                                category["live_threats"] = live_threats
                                category["advisory"] = int(summary.get("advisory") or 0)
                                category["note"] = str(
                                    summary.get("note") or category.get("note") or "")
                    for live_result in live_report.get("results") or []:
                        record(live_result, count_scanned=False)
                    emit_progress(force=True)
                except Exception as exc:  # noqa: BLE001 - 单项巡检失败不影响文件扫描结论
                    log.warning("系统项目实时巡检失败: %s", exc)
                    with self._lock:
                        board = getattr(self, "_scan_board", None)
                        if isinstance(board, dict):
                            for cid in live_categories:
                                item = board["by_id"].get(str(cid))
                                if item is None:
                                    continue
                                item["note"] = "实时语义巡检失败，文件扫描结果仍有效"
                                if item.get("status") == "scanning":
                                    if int(item.get("threats") or 0) > 0:
                                        item["status"] = "threat"
                                    elif int(item.get("scanned") or 0) > 0:
                                        item["status"] = "safe"
                                    else:
                                        item["status"] = "error"
            if boot_requested and not self._stop.is_set():
                try:
                    from ..scan import boot_guard

                    self._emit({"type": "phase", "phase": "正在检查 BIOS / 引导区 / MBR…"})
                    with self._lock:
                        self._progress["phase"] = "正在检查 BIOS / 引导区 / MBR…"
                    self._board_boot_phase(
                        "scanning", current="引导区 · BIOS / MBR / UEFI 启动链")
                    audit = boot_guard.audit_boot(record=True, limit=500, include_clean=False)
                    boot_rows = list(audit.get("items") or [])
                    for boot_index, row in enumerate(boot_rows):
                        severity = str(row.get("severity") or "none")
                        if severity == "critical":
                            verdict, score = Verdict.MALICIOUS, 0.95
                        elif severity == "high":
                            verdict, score = Verdict.SUSPICIOUS, 0.82
                        elif severity == "medium":
                            verdict, score = Verdict.SUSPICIOUS, 0.62
                        else:
                            verdict, score = Verdict.CLEAN, 0.2
                        issues = list(row.get("issues") or [])
                        reasons = list(row.get("reasons") or [])
                        if row.get("advice"):
                            reasons.append(f"处理建议：{row['advice']}")
                        result = ScanResult(
                            path=str(row.get("uri") or f"boot://finding/{boot_index}"),
                            sha256=str(row.get("sha256") or ""),
                            size=0,
                            verdict=verdict,
                            score=score,
                            reasons=reasons[:6],
                            detection=(f"BootGuard!{issues[0]}" if issues else "BootGuard"),
                            factors={"boot_audit": row},
                        )
                        record(result, count_scanned=False)
                    boot_total = int(audit.get("total") or len(boot_rows) or 0)
                    boot_risky = audit.get("risky_count")
                    if boot_risky is None:
                        boot_risky = sum(
                            1 for row in boot_rows
                            if str(row.get("severity") or "") in ("critical", "high", "medium")
                        )
                    stats["scanned"] += max(0, boot_total)
                    boot_note = (
                        f"只读巡检 {audit.get('total', 0)} 项，风险 {audit.get('risky_count', 0)} 项，"
                        f"引擎 {audit.get('engine', '')}；基线 {audit.get('baseline', {}).get('status', '')}"
                    )
                    for category in self._scan_categories:
                        if category.get("id") == "boot":
                            category["count"] = boot_total
                            category["note"] = boot_note
                    self._board_boot_phase(
                        "threat" if int(boot_risky or 0) > 0 else "safe",
                        total=boot_total,
                        risky=int(boot_risky or 0),
                    )
                    emit_progress(force=True)
                    self._emit({
                        "type": "boot_audit",
                        "payload": {
                            key: audit.get(key) for key in (
                                "ok", "engine", "total", "risky_count", "clean_count",
                                "by_severity", "baseline", "notes", "limitations")
                        },
                    })
                except Exception as exc:  # noqa: BLE001 - 引导区巡检失败不影响文件扫描结论
                    log.warning("引导区巡检失败: %s", exc)
                    self._board_boot_phase("error", note="引导区巡检失败")
                    self._emit({"type": "boot_audit", "payload": {
                        "ok": False, "error": f"{type(exc).__name__}: {exc}"}})
            self._board_finish(stopped=self._stop.is_set(), failed=False)
            history_item = self._record_scan_history(stats, targets)
            self._emit({
                "type": "done",
                "stats": dict(stats),
                "scanned": stats["scanned"],
                "threats": stats["malicious"] + stats["suspicious"],
                "profile": self._scan_profile,
                "categories": list(self._scan_categories),
                "index": index.describe() if index is not None else {"enabled": False},
                "log": str(self._scan_log_path or ""),
                "history_id": (history_item or {}).get("id", ""),
                "walk_stats": dict(walk_stats),
                "stopped": bool(self._stop.is_set()),
            })
            log.info("Web 扫描结束: %d 个文件（%s），威胁 %d 个，日志 %s",
                     stats["scanned"], profile["label"],
                     stats["malicious"] + stats["suspicious"], self._scan_log_path or "-")
            completed = not self._stop.is_set()
            if completed:
                self._notify_scan_threats(stats, history_item)
        except Exception as exc:
            self._board_finish(stopped=False, failed=True)
            self._emit({"type": "error", "message": f"{type(exc).__name__}: {exc}"})
            log.exception("Web 扫描失败")
        finally:
            if index is not None:
                try:
                    index.close()
                except Exception:  # noqa: BLE001
                    pass
            self._close_scan_log()
            with self._lock:
                self._progress["running"] = False
                self._progress["paused"] = False
                self._progress["phase"] = "完成"
            self._last_scan_log = str(self._scan_log_path or "")
            if completed:
                self._discard_scan_checkpoint()
            elif self._stop.is_set() and stats["scanned"] > 0:
                # 用户中途停止：保存断点供「继续上次扫描」跳过已扫文件。
                self._save_scan_checkpoint(seen, stats)
            self._resume_seen = set()
            self._resume_payloads = []
            self._resume_stats = None
            try:
                self._start_pending_removable()
            except Exception:
                pass

    def _record_scan_history(self, stats: dict[str, int], targets: list[Path]) -> dict[str, Any] | None:
        """把本次扫描摘要写入历史；失败只记日志，不影响扫描结果。"""
        try:
            started = float(self._scan_started_at or self._started_at or time.time())
            duration = max(0.0, time.time() - started)
            threats = []
            for result in self._results:
                verdict = getattr(getattr(result, "verdict", None), "value", "error")
                if verdict not in THREAT_VERDICTS:
                    continue
                threats.append({
                    "path": str(getattr(result, "path", "")),
                    "verdict": verdict,
                    "score": round(float(getattr(result, "score", 0.0) or 0.0), 4),
                    "reasons": list(getattr(result, "reasons", []) or [])[:2],
                })
                if len(threats) >= 8:
                    break
            profile = SCAN_PROFILES.get(self._scan_profile, SCAN_PROFILES["fast"])
            entry = {
                "started_at": time.strftime(
                    "%Y-%m-%d %H:%M:%S", time.localtime(started)),
                "finished_ts": time.time(),
                "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "duration_s": round(duration, 2),
                "mode": self._scan_mode,
                "profile": self._scan_profile,
                "profile_label": profile.get("label", self._scan_profile),
                "source": self._scan_source,
                "targets": self._scan_target_count or len(targets),
                "categories": [
                    {"id": item.get("id"), "label": item.get("label"),
                     "count": item.get("count")}
                    for item in self._scan_categories
                ],
                "stats": dict(stats),
                "threats": threats,
                "log": str(self._scan_log_path or ""),
                # 完整复现参数：目标路径只记录用户原始请求（系统项目仍按 id 保存），
                # 避免把解析出的成千上万个系统路径写进历史文件。
                "spec": {
                    "mode": self._scan_mode,
                    "targets": list(self._scan_requested_targets),
                    "categories": list(self._scan_requested_categories)
                    if self._scan_mode == "custom" else [],
                    "engines": list(self._scan_engines or []),
                    "depth": int(self._scan_depth),
                    "profile": self._scan_profile,
                    "show_all": bool(self._scan_show_all),
                },
            }
            return scan_history.append(entry)
        except Exception as exc:  # noqa: BLE001 - 历史写失败不影响扫描
            log.warning("扫描历史写入失败: %s", exc)
            return None

    def scan_running(self) -> dict[str, Any]:
        with self._lock:
            progress = dict(self._progress)
            board = self._scan_board_snapshot_locked()
            if board is not None:
                progress["current"] = board["current"]
                progress["items"] = board["items"]
            spec = {
                "mode": self._scan_mode,
                "intensity": self._scan_profile,
                "targets": list(self._scan_requested_targets),
                "categories": [
                    {
                        "id": str(item.get("id") or ""),
                        "label": str(item.get("label") or item.get("id") or ""),
                        "count": int(item.get("count") or 0),
                    }
                    for item in (self._scan_categories or [])
                    if isinstance(item, dict)
                ],
            }
        return {
            "ok": True,
            "running": bool(progress.get("running")),
            "progress": progress,
            "source": self._scan_source,
            "auto_removable": self._scan_source == "removable",
            "started_at": self._scan_started_at,
            "spec": spec,
        }

    def stop_scan(self) -> dict[str, Any]:
        self._stop.set()
        if self._pause.is_set():
            if self._paused_since:
                self._paused_total += max(0.0, time.time() - self._paused_since)
                self._paused_since = 0.0
            self._pause.clear()
        with self._lock:
            if self._progress.get("running"):
                self._progress["phase"] = "正在停止…"
                self._progress["paused"] = False
        return {"ok": True}

    def poll_events(self) -> dict[str, Any]:
        with self._lock:
            events = list(self._events)
            self._events.clear()
            progress = dict(self._progress)
            board = self._scan_board_snapshot_locked()
            if board is not None:
                progress["current"] = board["current"]
                progress["items"] = board["items"]
        try:
            from . import ops

            fp_map = ops.scan_fp_load(self._enh_data_dir())
            if fp_map:
                for event in events:
                    if not isinstance(event, dict) or event.get("type") != "result":
                        continue
                    payload = event.get("payload")
                    if not isinstance(payload, dict):
                        continue
                    sha = str(payload.get("sha256") or "").lower()
                    mark = fp_map.get(sha)
                    if mark:
                        payload["false_positive"] = True
                        payload["false_positive_note"] = mark.get("note", "")
        except Exception:
            pass
        return {"events": events, "progress": progress, "elapsed": round(self._elapsed_scan(), 1)}

    def _emit(self, event: dict[str, Any]) -> None:
        with self._lock:
            self._events.append(event)

    # ------------------------------------------------------------ 计划扫描与历史
    def start_scheduler(self) -> dict[str, Any]:
        """由本地 HTTP 服务启动时调用；应用退出后计划不会继续运行。"""
        with self._scheduler_lock:
            if self._scheduler_thread is not None and self._scheduler_thread.is_alive():
                return {"ok": True, "running": True}
            try:
                scan_schedule.normalize_stale()
            except Exception as exc:  # noqa: BLE001
                log.warning("扫描计划过期修正失败: %s", exc)
            self._scheduler_stop.clear()
            self._scheduler_thread = threading.Thread(
                target=self._scheduler_loop, name="scan-scheduler", daemon=True)
            self._scheduler_thread.start()
        return {"ok": True, "running": True}

    def stop_scheduler(self) -> dict[str, Any]:
        self._scheduler_stop.set()
        return {"ok": True}

    def _scheduler_loop(self) -> None:
        # 启动后先等待 15s：让界面/引擎先完成首次加载，避免开机抢占磁盘。
        if self._scheduler_stop.wait(15.0):
            return
        while not self._scheduler_stop.is_set():
            try:
                for item in scan_schedule.due():
                    if self._scheduler_stop.is_set():
                        break
                    if self._progress.get("running"):
                        scan_schedule.mark_run(
                            str(item.get("id")), ok=False,
                            message="到点时已有扫描在运行，本次计划顺延")
                        continue
                    payload = self._schedule_payload(item)
                    if payload is None:
                        scan_schedule.mark_run(
                            str(item.get("id")), ok=False,
                            message=self._schedule_payload_error(item))
                        continue
                    response = self.start_scan(payload)
                    ok = bool(response.get("ok"))
                    scan_schedule.mark_run(
                        str(item.get("id")), ok=ok,
                        message="" if ok else str(response.get("error") or "启动失败"))
                    self._emit({
                        "type": "schedule",
                        "payload": {"id": item.get("id"), "name": item.get("name"),
                                    "ok": ok, "error": response.get("error", "")},
                    })
            except Exception as exc:  # noqa: BLE001 - 计划线程不能因一次异常退出
                log.warning("扫描计划线程异常: %s", exc)
            try:
                self._scheduler_extensions_tick()
            except Exception as exc:  # noqa: BLE001
                log.warning("扩展定时任务异常: %s", exc)
            self._scheduler_stop.wait(20.0)

    def _schedule_payload(self, item: dict[str, Any]) -> dict[str, Any] | None:
        plan_id = str(item.get("plan_id") or "").strip()
        if plan_id:
            plan = scan_plans.get(plan_id)
            if plan is None:
                return None
            mode = str(plan.get("mode") or "quick")
            categories = [str(cid) for cid in (plan.get("categories") or []) if str(cid).strip()]
            if mode == "custom":
                targets = [str(path) for path in (plan.get("targets") or [])
                           if Path(str(path)).exists()]
            elif mode == "full":
                targets = self.list_drives()
            else:
                targets = self.quick_targets()
            if not targets and not categories:
                return None
            options = {
                "engines": list(plan.get("engines") or []),
                "depth": int(plan.get("depth") or 0),
                "profile": str(plan.get("profile") or ("ultra" if mode == "custom" else "fast")),
                "show_all": bool(plan.get("show_all")),
            }
            return {
                "mode": mode,
                "targets": targets,
                "categories": categories,
                "options": options,
                "_scheduled": True,
                "_schedule_id": str(item.get("id") or ""),
            }
        mode = str(item.get("mode") or "quick")
        if mode == "custom":
            targets = [str(path) for path in (item.get("targets") or [])
                       if Path(str(path)).exists()]
            profile = "deep"
            mode = "custom"
        elif mode == "full":
            targets = self.list_drives()
            profile = "deep"
        else:
            targets = self.quick_targets()
            profile = "fast"
        if not targets:
            return None
        return {
            "mode": mode,
            "targets": targets,
            "options": {"profile": profile, "show_all": False},
            "_scheduled": True,
            "_schedule_id": str(item.get("id") or ""),
        }

    def _schedule_payload_error(self, item: dict[str, Any]) -> str:
        plan_id = str(item.get("plan_id") or "").strip()
        if plan_id:
            plan = scan_plans.get(plan_id)
            if plan is None:
                plan_name = str(item.get("plan_name") or plan_id)
                return f"绑定的扫描方案「{plan_name}」已删除或不可用"
            return "绑定的扫描方案没有可用的扫描目标（路径可能已不存在）"
        return "没有可扫描的目标"

    def scan_schedules(self) -> dict[str, Any]:
        try:
            schedules = scan_schedule.list_items()
            plans = scan_plans.list_items()
            plan_map = {str(plan.get("id")): dict(plan) for plan in plans}
            for row in schedules:
                plan_id = str(row.get("plan_id") or "")
                if plan_id:
                    plan = plan_map.get(plan_id)
                    row["plan"] = dict(plan) if plan is not None else None
            items = scan_history.load(30)
            return {
                "ok": True,
                "schedules": schedules,
                "plans": plans,
                "history": items,
                "history_summary": scan_history.summary(items),
                "running": bool(self._progress.get("running")),
                "note": "计划只在 DreamAV 主程序运行时生效；退出应用后不会在后台偷偷运行。",
            }
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def schedule_add(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            item = scan_schedule.add(dict(payload or {}))
            return {"ok": True, "item": item}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def schedule_remove(self, item_id: str) -> dict[str, Any]:
        try:
            return {"ok": scan_schedule.remove(str(item_id))}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def schedule_toggle(self, item_id: str, enabled: bool = True) -> dict[str, Any]:
        try:
            item = scan_schedule.set_enabled(str(item_id), bool(enabled))
            if item is None:
                return {"ok": False, "error": "计划不存在"}
            return {"ok": True, "item": item}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def schedule_run_now(self, item_id: str) -> dict[str, Any]:
        try:
            items = [item for item in scan_schedule.list_items()
                     if str(item.get("id")) == str(item_id)]
            if not items:
                return {"ok": False, "error": "计划不存在"}
            payload = self._schedule_payload(items[0])
            if payload is None:
                return {"ok": False, "error": self._schedule_payload_error(items[0])}
            response = self.start_scan(payload)
            scan_schedule.mark_run(str(item_id), ok=bool(response.get("ok")),
                                   message=str(response.get("error") or ""))
            return response
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def scan_history(self, limit: int = 50) -> dict[str, Any]:
        try:
            items = scan_history.load(limit)
            return {"ok": True, "items": items, "summary": scan_history.summary(items)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def scan_history_clear(self) -> dict[str, Any]:
        try:
            return {"ok": True, "removed": scan_history.clear()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def scan_history_remove(self, entry_id: str = "") -> dict[str, Any]:
        """只移除一条扫描历史摘要（可单条撤销，不再只能清空全部）。"""
        try:
            removed = scan_history.remove(str(entry_id or ""))
            return {"ok": True, "removed": 1 if removed else 0, "found": bool(removed)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 扫描方案
    def scan_plans_list(self) -> dict[str, Any]:
        try:
            return {"ok": True, "items": scan_plans.list_items()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def scan_plans_save(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            item = scan_plans.save(dict(payload or {}))
            return {"ok": True, "item": item}
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def scan_plans_delete(self, plan_id: str) -> dict[str, Any]:
        try:
            if not scan_plans.remove(str(plan_id)):
                return {"ok": False, "error": "方案不存在（可能已被删除）"}
            return {"ok": True, "removed": True}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 安全评分
    def _security_score_from(self, guard: dict[str, Any], history: list[dict[str, Any]],
                             summary: dict[str, Any], url: dict[str, Any]) -> dict[str, Any]:
        from datetime import datetime

        r0 = (guard.get("r0") or {}) if isinstance(guard, dict) else {}
        latest = history[0] if history else None
        now = time.time()
        recent = bool(latest and now - float(latest.get("finished_ts") or 0) <= 7 * 86400)
        threats = int(summary.get("threats") or 0)
        imported_at = str(url.get("imported_at") or "")
        fresh_url = False
        if imported_at:
            try:
                fresh_url = (datetime.now() -
                             datetime.strptime(imported_at, "%Y-%m-%d %H:%M:%S")).days <= 7
            except ValueError:
                fresh_url = False
        components = [
            {"key": "guard", "label": "主动防御运行",
             "points": 30 if guard.get("running") else 0, "max": 30,
             "ok": bool(guard.get("running"))},
            {"key": "scan", "label": "7 天内完成扫描",
             "points": 20 if recent else 0, "max": 20, "ok": recent},
            {"key": "threats", "label": "近期无威胁",
             "points": (25 if threats == 0 else max(0, 25 - threats * 3)) if recent else 0,
             "max": 25, "ok": recent and threats == 0},
            {"key": "url", "label": "网址库 7 天内更新",
             "points": 15 if fresh_url else (5 if int(url.get("count") or 0) else 0),
             "max": 15, "ok": fresh_url},
            {"key": "r0", "label": "R0 内核组件可用",
             "points": 10 if r0.get("available") else 0, "max": 10,
             "ok": bool(r0.get("available"))},
        ]
        score = max(0, min(100, sum(int(item["points"]) for item in components)))
        grade = "优秀" if score >= 85 else "良好" if score >= 70 else "一般" if score >= 50 else "风险"
        return {"ok": True, "score": score, "grade": grade,
                "components": components, "recent_scan": recent,
                "threats": threats, "guard_running": bool(guard.get("running")),
                "r0_available": bool(r0.get("available")),
                "note": "本机防护配置评分，不是安全认证，也不代表未中招。"}

    def security_score(self) -> dict[str, Any]:
        """本机防护配置评分，不冒充安全认证或真实入侵结论。"""
        try:
            from ..scan import history as scan_history
            from ..scan import url_library

            guard = self.guard_status()
            history = scan_history.load(200)
            summary = scan_history.summary(history)
            url = url_library.status()
            return self._security_score_from(guard, history, summary, url)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def overview(self) -> dict[str, Any]:
        """首页一次取齐：评分、防御、历史摘要、网址库摘要，减少重复请求。"""
        try:
            from ..scan import history as scan_history
            from ..scan import url_library

            guard = self.guard_status()
            history = scan_history.load(200)
            summary = scan_history.summary(history)
            url = url_library.status()
            score = self._security_score_from(guard, history, summary, url)
            return {
                "ok": True,
                "score": score,
                "guard": {
                    "running": bool(guard.get("running")),
                    "mode": guard.get("mode", ""),
                    "counts": guard.get("counts", {}),
                    "r0": guard.get("r0", {}),
                    "admin": guard.get("admin", {}),
                },
                "history": {
                    "summary": summary,
                    "items": history[:5],
                    "latest": history[0] if history else None,
                },
                "url": {
                    "count": int(url.get("count") or 0),
                    "imported_at": url.get("imported_at", ""),
                    "categories": url.get("categories", {}),
                },
            }
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def security_report(self) -> dict[str, Any]:
        """生成本机安全体检报告（Markdown + JSON），只写本机报告目录。"""
        try:
            from ..scan import history as scan_history
            from ..scan import url_library
            from ..trust.store import TrustStore

            score = self.security_score()
            guard = self.guard_status()
            history = scan_history.load(50)
            history_summary = scan_history.summary(history)
            recent = [{
                "finished_at": item.get("finished_at", ""),
                "mode": item.get("mode", ""),
                "stats": item.get("stats", {}),
                "threats": len(item.get("threats") or []),
            } for item in history[:5]]
            url = url_library.status()
            quarantine = self.quarantine_list()
            trust = TrustStore()
            trust.import_legacy()
            network = self.network_connections(limit=1)
            try:
                startup = self.startup_items()
                startup_count = len(startup.get("items") or [])
            except Exception:  # noqa: BLE001
                startup_count = -1
            guard_summary = {
                "running": bool(guard.get("running")),
                "mode": guard.get("mode", ""),
                "counts": guard.get("counts", {}),
                "r0": guard.get("r0", {}),
                "admin": guard.get("admin", {}),
            }
            data = {
                "version": __import__("dreamav").__version__,
                "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "score": score,
                "guard": guard_summary,
                "scan_history": {"summary": history_summary, "recent": recent},
                "url_library": {
                    "count": url.get("count", 0),
                    "imported_at": url.get("imported_at", ""),
                    "categories": url.get("categories", {}),
                },
                "quarantine": {"count": len(quarantine)},
                "trust": {"count": len(trust.hashes)},
                "network": {"total": network.get("total", 0),
                            "ok": bool(network.get("ok"))},
                "startup": {"count": startup_count},
                "limitations": [
                    "本报告是防护配置检查，不是安全认证",
                    "网络连接为用户态只读枚举",
                    "R0 未完成时部分系统进程不可见",
                    "未包含真实恶意样本的端到端证明",
                ],
            }
            components = score.get("components") or []
            lines = [
                "# DreamAV 安全体检报告",
                "",
                f"- 生成时间：{data['generated_at']}",
                f"- 版本：{data['version']}",
                "- 说明：本报告仅列出本机防护配置的逐项检查结果，不是安全认证，也不代表未中招。",
                "",
                "## 防护检查",
                "",
                "| 项目 | 状态 |",
                "|---|---|",
            ]
            for item in components:
                lines.append(f"| {item.get('label', '')} | {'正常' if item.get('ok') else '待改善'} |")
            lines += [
                "",
                "## 主动防御",
                "",
                f"- 状态：{'运行中' if guard_summary['running'] else '未启动'}（{guard_summary['mode']}）",
                f"- R0：{'可用' if (guard_summary.get('r0') or {}).get('available') else '不可用'}",
                f"- 处理计数：{json.dumps(guard_summary.get('counts', {}), ensure_ascii=False)}",
                "",
                "## 扫描历史",
                "",
                f"- 最近扫描摘要：{json.dumps(history_summary, ensure_ascii=False)}",
            ]
            for item in recent:
                lines.append(f"- {item['finished_at']} · {item['mode']} · {json.dumps(item['stats'], ensure_ascii=False)}")
            lines += [
                "",
                "## 数据与连接",
                "",
                f"- 恶意网址库：{data['url_library']['count']} 条（{data['url_library']['imported_at'] or '未导入'}）",
                f"- 隔离区：{data['quarantine']['count']} 条",
                f"- 信任区：{data['trust']['count']} 条",
                f"- 当前外联连接：{data['network']['total']} 条（可读：{data['network']['ok']}）",
                f"- 启动项：{startup_count if startup_count >= 0 else '读取失败'}",
                "",
                "## 限制",
                "",
            ]
            lines += [f"- {item}" for item in data["limitations"]]
            REPORTS_DIR.mkdir(parents=True, exist_ok=True)
            stamp = time.strftime("%Y%m%d_%H%M%S") + f"_{int(time.time() * 1000) % 1000:03d}"
            md_path = REPORTS_DIR / f"security_report_{stamp}.md"
            json_path = REPORTS_DIR / f"security_report_{stamp}.json"
            md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str) + "\n",
                                 encoding="utf-8")
            return {"ok": True, "markdown": str(md_path), "json": str(json_path),
                    "score": score.get("score", 0), "grade": score.get("grade", "")}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 驱动后端 / WESP
    def _ruleset(self) -> Any:
        with self._guard_lock:
            if self._guard_ruleset is None:
                from ..guard.rules import RuleSet

                self._guard_ruleset = RuleSet(DATA_DIR / "guard" / "rules.json", PROJECT_ROOT, DATA_DIR)
            return self._guard_ruleset

    def _ruleset_for_status(self) -> Any:
        """状态轮询专用：不阻塞在启动/停止持有的 _guard_lock 上。

        启动期间 guard_start 会长时间持有 _guard_lock；若 guard_status 在这里同步
        建规则集，界面轮询会卡住，甚至拖到启动结束才返回旧状态。
        """
        ruleset = self._guard_ruleset
        if ruleset is not None:
            return ruleset
        if not self._guard_lock.acquire(blocking=False):
            return None
        try:
            if self._guard_ruleset is None:
                from ..guard.rules import RuleSet

                self._guard_ruleset = RuleSet(DATA_DIR / "guard" / "rules.json", PROJECT_ROOT, DATA_DIR)
            return self._guard_ruleset
        finally:
            self._guard_lock.release()

    def _wesp(self) -> Any:
        if self._wesp_monitor is not None:
            return self._wesp_monitor
        with self._guard_lock:
            if self._wesp_monitor is None:
                from ..wesp.monitor import WespMonitor

                self._wesp_monitor = WespMonitor(self._ruleset())
            return self._wesp_monitor

    def _defense_backend(self) -> tuple[str, str]:
        """配置中的主动防御后端（wesp / r0）与防护档位（presets.DEFAULT_PRESET 兜底）。"""
        from ..guard.presets import DEFAULT_PRESET, preset_ids

        cfg = load_config()
        backend = str(cfg.get("security.backend", "wesp") or "wesp").lower()
        if backend not in ("wesp", "r0"):
            backend = "wesp"
        preset = str(cfg.get("guard.preset", DEFAULT_PRESET) or DEFAULT_PRESET).lower()
        if preset not in preset_ids():
            preset = DEFAULT_PRESET
        return backend, preset

    def _wesp_overview(self) -> dict[str, Any]:
        """只读探测 WESP 环境与当前监控状态，供首次引导 / 后端选择卡展示。"""
        info: dict[str, Any] = {
            "installed": False, "loadable": False, "admin": False, "test_mode": False,
            "ready": False, "available": False, "running": False, "state": "stopped",
            "windows": "", "error": "", "events": 0,
            "os_supported": True, "os_below_windows_11": False,
            "requires_windows_11": True, "reason": "",
        }
        try:
            from ..wesp.probe import probe as wesp_probe

            probed = wesp_probe(False)
            info.update({
                "installed": bool(probed.get("installed")),
                "loadable": bool(probed.get("loadable")),
                "admin": bool(probed.get("admin")),
                "test_mode": bool(probed.get("test_mode")),
                "windows": str(probed.get("windows") or ""),
                "error": str(probed.get("error") or ""),
                "os_supported": bool(probed.get("os_supported", True)),
                "os_below_windows_11": bool(probed.get("os_below_windows_11")),
                "requires_windows_11": True,
                "reason": str(probed.get("reason") or ""),
            })
        except Exception as exc:  # noqa: BLE001
            info["error"] = f"{type(exc).__name__}: {exc}"
        monitor = self._wesp_monitor
        if monitor is not None:
            try:
                state = monitor.status()
                info.update({
                    "running": bool(state.get("running")),
                    "state": str(state.get("state") or "stopped"),
                    "events": int(state.get("events") or 0),
                })
                if state.get("error"):
                    info["error"] = str(state.get("error"))
            except Exception:  # noqa: BLE001 - 探测失败按未运行展示
                pass
        info["ready"] = bool(info["installed"] and info["loadable"] and not info["test_mode"]
                             and info["os_supported"])
        info["available"] = bool(info["ready"] and info["admin"])
        return info

    @staticmethod
    def _r0_ready(info: dict[str, Any]) -> bool:
        return (info.get("available") is True and info.get("ready") is True
                and info.get("read_only") is False and not info.get("error"))

    @staticmethod
    def _guard_uses_r0(guard: Any) -> bool:
        ready = getattr(guard, "r0_client_ready", None)
        return bool(callable(ready) and ready() is True)

    def _defense_backend_public(self, backend: str, preset: str,
                                wesp: dict[str, Any], r0: dict[str, Any],
                                running: bool) -> dict[str, Any]:
        """把配置与实时探测整理成前端可直接渲染的后端描述。"""
        from ..guard.presets import public_presets

        r0_available = self._r0_ready(r0)
        wesp_available = bool(wesp.get("available"))
        if r0_available:
            recommended = "r0"
        elif wesp.get("ready"):
            recommended = "wesp"
        else:
            recommended = "r0"
        effective = "none"
        if running:
            if backend == "wesp" and wesp.get("running"):
                effective = "wesp"
            elif backend == "r0" and r0_available and self._guard_uses_r0(self._guard):
                effective = "r0"
        options = [
            {
                "id": "wesp",
                "label": "WESP 事件监控",
                "tag": "微软平台",
                "icon": "i-network",
                "summary": "使用 Windows 自带的 WESP（espclient.dll / wesp.sys）订阅进程、映像与文件事件，命令行规则到达即匹配。",
                "points": [
                    "基于系统组件，不依赖自研内核驱动更新",
                    "覆盖进程创建、映像加载、注册表与可选文件事件",
                    "只观察和告警，不做内核阻断；需要管理员权限启动 worker",
                ],
                "available": wesp_available,
                "installed": bool(wesp.get("installed")),
                "loadable": bool(wesp.get("loadable")),
                "os_supported": bool(wesp.get("os_supported", True)),
                "os_below_windows_11": bool(wesp.get("os_below_windows_11")),
                "requires_windows_11": True,
                "reason": str(wesp.get("reason") or ""),
                "running": bool(wesp.get("running")),
                "state": str(wesp.get("state") or "stopped"),
                "error": str(wesp.get("error") or ""),
                "recommended": recommended == "wesp",
            },
            {
                "id": "r0",
                "label": "自研驱动（DreamAVKernel R0）",
                "tag": "可阻断",
                "icon": "i-engines",
                "summary": "由 DreamAV 自研内核驱动联动 R3 主动防御：规则命中后可直接阻断进程与注册表写入，并保护关键进程句柄。",
                "points": [
                    "进程阻止名单、注册表写前阻断、漏洞驱动拦截（BYOVD）",
                    "关键进程与守护进程的句柄保护（非 PPL）",
                    "R3 规则中心（命令行 / 注册表 / 文件）与行为链规则直接落地",
                ],
                "available": r0_available,
                "installed": bool(r0.get("available") or r0.get("driver_version")),
                "loadable": r0_available,
                "running": effective == "r0",
                "state": "running" if effective == "r0" else "stopped",
                "driver_version": str(r0.get("driver_version_text") or ""),
                "read_only": bool(r0.get("read_only")),
                "error": str(r0.get("error") or r0.get("admin_error") or ""),
                "recommended": recommended == "r0",
            },
        ]
        return {
            "ok": True,
            "backend": backend,
            "preset": preset,
            "options": options,
            "presets": public_presets(),
            "wesp": wesp,
            "r0": r0,
            "recommended": recommended,
            "guard_running": running,
            "effective": effective,
            "restart_required": bool(running and effective == "none"),
        }

    def backend_get(self) -> dict[str, Any]:
        try:
            backend, preset = self._defense_backend()
            wesp = self._wesp_overview()
            r0 = self._r0_status()
            guard = self._guard
            running = bool(guard is not None and getattr(guard, "running", False))
            return self._defense_backend_public(backend, preset, wesp, r0, running)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def backend_set(self, backend: str = "wesp", preset: str = "") -> dict[str, Any]:
        from ..guard.presets import preset_ids

        value = str(backend or "").lower()
        if value not in ("wesp", "r0"):
            return {"ok": False, "error": "backend 只能是 wesp 或 r0"}
        preset_value = str(preset or "").strip().lower()
        if preset_value and preset_value not in preset_ids():
            return {"ok": False, "error": f"未知的防护档位：{preset_value}"}
        try:
            cfg = load_config()
            previous = str(cfg.get("security.backend", "wesp") or "wesp").lower()
            cfg.set("security.backend", value)
            saved_preset = ""
            if preset_value:
                cfg.set("guard.preset", preset_value)
                saved_preset = preset_value
            else:
                saved_preset = str(cfg.get("guard.preset", "") or "")
            cfg.save()
            guard = self._guard
            running = bool(guard is not None and getattr(guard, "running", False))
            restart = bool(running and previous != value)
            return {
                "ok": True,
                "backend": value,
                "previous": previous,
                "preset": saved_preset,
                "restart_required": restart,
                "note": "主动防御正在运行，已保存选择；请先停止再重新启动以切换后端" if restart else "",
            }
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _record_wesp_rule_event(self, guard: Any, event: dict[str, Any]) -> None:
        """把命中规则（命令行规则或 WESP 主动防御规则）的事件写入 Guard 审计。"""
        event_name = str(event.get("event") or "")
        label = str(event.get("rule_label") or event.get("rule") or "")
        if not label:
            return
        severity = str(event.get("severity") or "medium").lower()
        verdict = "malicious" if severity == "critical" else (
            "suspicious" if severity in ("high", "medium") else "info")
        command_line = str(event.get("command_line") or "")
        path = str(event.get("path") or "")
        image = str(event.get("image") or "")
        if event_name.startswith("reg_"):
            kind = "registry"
        elif event_name.startswith(("file_", "fs_")):
            kind = "file"
        else:
            kind = "process"
        if event_name.startswith("ob_"):
            action = "wesp_handle"
            path = str(event.get("target_image") or event.get("path") or image)
        elif event_name.startswith("thread_"):
            action = "wesp_thread"
            path = image or path
        elif event_name == "boot_load_driver":
            action = "wesp_driver"
            path = path or image
        elif event_name in ("pipe_create", "mailslot_create"):
            action = "wesp_pipe"
            path = path or image
        elif event_name.startswith("fs_") or event_name.startswith("file_"):
            action = "wesp_file_rule"
            path = path or image
        elif event_name == "process_terminate":
            action = "wesp_terminate"
            path = image or path
        elif kind == "registry":
            action = "wesp_registry_rule"
        elif event_name == "process_load_image":
            action = "wesp_load_image_rule"
            path = image or path
        else:
            action = "wesp_rule"
            path = image or path
        detail = f"WESP 命令行规则命中：{label}"
        if event.get("rule_description"):
            detail += f"（{event['rule_description']}）"
        if command_line:
            detail += f"；命令行：{command_line[:300]}"
        if str(event.get("rule") or "").startswith("wesp."):
            detail = f"WESP 主动防御规则命中：{label}"
            if event.get("rule_description"):
                detail += f"（{event['rule_description']}）"
        guard.record_external_event(
            kind, action, path,
            verdict, 0.0, detail,
            pid=event.get("pid"), rule=str(event.get("rule") or ""),
            policy_generation=event.get("policy_generation"),
            command_line=command_line, backend="wesp",
            severity=severity, mitre=event.get("mitre"),
            action_hint=event.get("action_hint"),
            rule_label=label,
        )
        observe = getattr(guard, "observe_external_signal", None)
        rule_id = str(event.get("rule") or "")
        if callable(observe) and rule_id.startswith("wesp."):
            try:
                observe(
                    "wesp", rule_id, pid=int(event.get("pid") or 0),
                    exe=image, name=str(event.get("image_name") or ""),
                    path=path,
                    detail=f"{label}：{command_line[:240]}" if command_line else label,
                    severity=severity,
                )
            except Exception:
                log.debug("WESP 信号接入主动防御场景失败", exc_info=True)

    def _on_wesp_event(self, guard: Any, event: dict[str, Any]) -> None:
        if guard is None or not guard.running:
            return
        event_name = str(event.get("event") or "")
        rule_id = str(event.get("rule") or "")
        if event.get("defense_matches") or rule_id.startswith("wesp."):
            # 主动防御规则命中优先于旧的文件/注册表/镜像噪声过滤，必须进入 Guard 审计。
            self._record_wesp_rule_event(guard, event)
            return
        if event_name == "process_load_image":
            path = str(event.get("image") or "")
            if path:
                guard.record_external_event(
                    "process", "wesp_load_image", path, "info", 0.0,
                    "WESP 进程加载镜像（仅记录）", backend="wesp", pid=event.get("pid"))
            return
        if event_name in ("reg_create_key", "reg_set_value", "reg_delete_value",
                          "reg_delete_key") or event_name.startswith("file_"):
            path = str(event.get("path") or "")
            if not path:
                return
            if event_name.startswith("reg_"):
                lower = path.lower()
                sensitive = any(token in lower for token in (
                    "\\currentversion\\run", "\\runonce", "\\winlogon",
                    "image file execution options", "appinit_dlls",
                    "\\policies\\explorer\\run"))
                if sensitive:
                    guard.record_external_event(
                        "registry", "wesp_registry", path, "suspicious", 0.0,
                        f"WESP 注册表事件 {event_name}", backend="wesp")
                    return
                if not (event.get("rule") or event.get("rule_label")):
                    return
                # 命中 WESP 主动防御规则的注册表事件走下方通用告警/路由逻辑。
            else:
                rule = None
                try:
                    rules = getattr(guard, "rules", None)
                    if rules is not None and hasattr(rules, "match_file_rule"):
                        rule = rules.match_file_rule(path)
                except Exception:  # noqa: BLE001 - 规则匹配失败不阻断事件上报
                    rule = None
                if rule is not None:
                    severity = str(getattr(rule, "severity", "medium") or "medium").lower()
                    verdict = "malicious" if severity == "critical" else (
                        "suspicious" if severity in ("high", "medium") else "info")
                    guard.record_external_event(
                        "file", "wesp_file_rule", path, verdict, 0.0,
                        f"WESP 文件事件命中规则：{getattr(rule, 'name', '') or getattr(rule, 'id', '')}",
                        backend="wesp", rule=str(getattr(rule, "id", "") or ""))
                    return
                if guard.scan_external_file(path, "wesp"):
                    return
                if event.get("rule") or event.get("rule_label"):
                    label = str(event.get("rule_label") or event.get("rule") or "")
                    severity = str(event.get("severity") or "medium").lower()
                    verdict = "malicious" if severity == "critical" else (
                        "suspicious" if severity in ("high", "medium") else "info")
                    reason_text = str(event.get("rule_description") or "")
                    detail_text = f"WESP 主动防御规则命中：{label}"
                    if reason_text:
                        detail_text += f"（{reason_text}）"
                    if event.get("command_line"):
                        detail_text += f"；命令行：{str(event['command_line'])[:300]}"
                    guard.record_external_event(
                        "file", "wesp_file_rule", path, verdict, 0.0, detail_text,
                        backend="wesp", rule=str(event.get("rule") or ""),
                        policy_generation=event.get("policy_generation"),
                        severity=severity, mitre=event.get("mitre"),
                        action_hint=event.get("action_hint"), pid=event.get("pid"))
                    return
                reason = str(event.get("risk_reason") or "用户可写目录文件事件")
                guard.record_external_event(
                    "file", "wesp_file", path, "suspicious", 0.55,
                    f"WESP {reason}（{event_name}，仅告警）", backend="wesp")
                return
        if str(event.get("rule_label") or event.get("rule") or ""):
            self._record_wesp_rule_event(guard, event)

    def wesp_set_scan_strength(self, strength: str = "deep") -> dict[str, Any]:
        value = str(strength or "").lower()
        if value not in ("fast", "balanced", "deep", "all"):
            return {"ok": False, "error": "扫描强度只能是 fast/balanced/deep/all"}
        try:
            cfg = load_config()
            cfg.set("wesp.scan_strength", value)
            cfg.save()
            return {"ok": True, "scan_strength": value, "note": "重启 WESP 监控后生效"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def wesp_set_file_events(self, enabled: bool = False) -> dict[str, Any]:
        try:
            cfg = load_config()
            cfg.set("wesp.file_events", bool(enabled))
            cfg.save()
            return {"ok": True, "file_events": bool(enabled),
                    "note": "重启 WESP 监控后生效"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def wesp_status(self) -> dict[str, Any]:
        try:
            status = self._wesp().status()
            try:
                status["file_events"] = bool(load_config().get("wesp.file_events", False))
                status["scan_strength"] = str(load_config().get("wesp.scan_strength", "deep"))
            except Exception:
                status["file_events"] = False
            return {"ok": True, **status}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def wesp_start(self, duration: float = 0.0) -> dict[str, Any]:
        try:
            with self._guard_lock:
                guard = self._guard
                if self._guard_stop_requested.is_set() or self._guard_wesp_stop_error or (
                        guard is not None and guard.lifecycle_status()["stopping"]):
                    return {"ok": False, "error": "上一次主动防御尚未确认停止"}
                callback = (lambda event: self._on_wesp_event(guard, event)) if guard else None
                return self._wesp().start(float(duration or 0.0), event_callback=callback)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def wesp_stop(self) -> dict[str, Any]:
        with self._guard_lock:
            try:
                monitor = self._wesp_monitor
                result = monitor.stop() if monitor is not None else {"ok": True, "state": "stopped"}
            except Exception as exc:  # noqa: BLE001
                result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            with self._guard_stop_lock:
                self._guard_wesp_stop_error = "" if result["ok"] else result["error"]
            return result

    def wesp_events(self, limit: int = 100) -> dict[str, Any]:
        try:
            return {"ok": True, "events": self._wesp().events(limit)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 资源管理器右键
    def shell_menu_status(self) -> dict[str, Any]:
        try:
            from ..shell import context_menu

            return context_menu.status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "available": False, "enabled": False,
                    "error": f"{type(exc).__name__}: {exc}"}

    def shell_menu_enable(self) -> dict[str, Any]:
        try:
            from ..shell import context_menu

            return context_menu.enable()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def shell_menu_disable(self) -> dict[str, Any]:
        try:
            from ..shell import context_menu

            return context_menu.disable()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 目录 / 文件路径豁免（信任区）
    def exclusions_status(self) -> dict[str, Any]:
        try:
            from ..scan import exclusions

            return exclusions.status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def exclusions_add(self, path: str) -> dict[str, Any]:
        try:
            from ..scan import exclusions

            return {"ok": True, "item": exclusions.add(str(path or ""))}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def exclusions_remove(self, item_id: str) -> dict[str, Any]:
        try:
            from ..scan import exclusions

            return {"ok": exclusions.remove(str(item_id))}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 内存注入检查
    def network_connections(self, limit: int = 200,
                            include_loopback: bool = False,
                            verify_signatures: bool = False,
                            include_listening: bool = False) -> dict[str, Any]:
        try:
            from ..scan import netmon

            return netmon.list_connections(limit=limit, include_loopback=bool(include_loopback),
                                           include_listening=bool(include_listening),
                                           verify_signatures=bool(verify_signatures))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "connections": [], "total": 0}

    def network_listening_audit(self, limit: int = 200) -> dict[str, Any]:
        try:
            from ..scan import netmon

            return netmon.audit_listening_ports(limit=limit)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "exposed": 0, "high_risk": 0,
                    "by_severity": {}}

    def service_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 Windows 服务/驱动配置（未加引号路径/用户可写目录/可疑命令）。"""
        try:
            from ..scan import service_audit as service_audit_module

            return service_audit_module.audit_services(limit=limit,
                                                       include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0,
                    "invalid_count": 0, "clean_count": 0, "by_severity": {}}

    def hosts_audit(self) -> dict[str, Any]:
        """只读巡检 hosts 映射与 DataBasePath 路径劫持线索。"""
        try:
            from ..scan import hosts_guard

            return hosts_guard.audit_hosts()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "present": False, "issues": [], "reasons": [],
                    "severity": "none", "entries_count": 0}

    def task_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检计划任务定义（可写目录/脚本宿主/隐藏任务/失效项）。"""
        try:
            from ..scan import task_audit as task_audit_module

            return task_audit_module.audit_tasks(limit=limit,
                                                 include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def startup_hijack_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 Winlogon/IFEO/AppInit_DLLs/AutoRun 等启动劫持位置。"""
        try:
            from ..scan import startup_hijack

            return startup_hijack.audit_hijacks(limit=limit,
                                                include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def assoc_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检文件关联与打开命令劫持（不修改注册表）。"""
        try:
            from ..scan import assoc_guard

            return assoc_guard.audit_associations(limit=limit,
                                                  include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def network_config_audit(self, limit: int = 200, include_clean: bool = False,
                             record: bool = False) -> dict[str, Any]:
        """只读巡检系统代理/PAC、WinHTTP 代理与 Winsock LSP（不修改网络配置）；record=True 时记录变更历史。"""
        try:
            from ..scan import net_config_guard

            result = net_config_guard.audit_network_settings(
                limit=limit, include_clean=bool(include_clean))
            if record and result.get("ok"):
                try:
                    from ..scan import network_change_log

                    result["change_record"] = network_change_log.record_network_snapshot()
                except Exception as exc:  # noqa: BLE001
                    result["change_record"] = {"ok": False,
                                                "error": f"{type(exc).__name__}: {exc}"}
            return result
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def network_change_history(self, limit: int = 50) -> dict[str, Any]:
        """读取网络配置（代理/PAC/Winsock LSP/WinHTTP/DNS/NRPT/默认路由/hosts）变更历史与变更者归因。"""
        try:
            from ..scan import network_change_log

            return network_change_log.network_change_history(limit=limit)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "initialized": False}

    def persistence_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 LSA 包、凭据提供程序与打印驱动持久化（不修改注册表、不加载 DLL）。"""
        try:
            from ..scan import persistence_guard

            return persistence_guard.audit_persistence(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def baseline_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检系统安全基线（UAC/Defender 策略与排除项/SmartScreen/防火墙/SMBv1/RDP 等）。"""
        try:
            from ..scan import baseline_guard

            return baseline_guard.audit_baseline(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def wmi_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 WMI 事件订阅持久化（root/subscription 过滤器/消费者/绑定）。"""
        try:
            from ..scan import wmi_guard

            return wmi_guard.audit_wmi_subscriptions(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def bits_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 BITS 后台传输任务（NotifyCmdLine/可疑载荷/下载来源）。"""
        try:
            from ..scan import bits_guard

            return bits_guard.audit_bits_jobs(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}, "notes": []}

    def boot_audit(self, limit: int = 200, include_clean: bool = False,
                   record: bool = False, verify_files: bool = True) -> dict[str, Any]:
        """只读巡检查询 BIOS/UEFI 启动链 + MBR/GPT/VBR 引导区（可选记录基线）。"""
        try:
            from ..scan import boot_guard

            return boot_guard.audit_boot(
                limit=limit, include_clean=bool(include_clean),
                record=bool(record), verify_files=bool(verify_files))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}, "notes": []}

    def boot_history(self, limit: int = 50) -> dict[str, Any]:
        """查看引导区/固件基线变更历史。"""
        try:
            from ..scan import boot_guard

            return boot_guard.boot_history(limit=limit)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0}

    def path_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 PATH/环境变量/App Paths 劫持线索（不修改注册表或环境变量）。"""
        try:
            from ..scan import path_guard

            return path_guard.audit_path_environment(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def dns_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检网卡/全局/组策略 DNS、NRPT 名称解析策略与浏览器安全 DNS（DoH）。"""
        try:
            from ..scan import dns_guard

            return dns_guard.audit_dns_settings(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def route_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 IPv4 默认路由、接口地址与 ARP 网关邻居缓存。"""
        try:
            from ..scan import network_route_guard

            return network_route_guard.audit_network_routes(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def browser_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 Edge/Chrome 策略（强制主页/扩展/代理/DoH）与扩展劫持线索。"""
        try:
            from ..scan import browser_guard

            return browser_guard.audit_browser_settings(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def startup_risk_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检注册表 Run/RunOnce 与启动目录项风险（不修改/禁用启动项）。"""
        try:
            from ..scan import startup_risk_guard

            return startup_risk_guard.audit_startup_items(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def com_hijack_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 HKCU COM 注册覆盖与 Shell 扩展（不修改注册表、不加载 DLL）。"""
        try:
            from ..scan import com_hijack_guard

            return com_hijack_guard.audit_com_hijacks(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def firewall_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 Windows 防火墙入站允许规则与 PortProxy 端口转发（不修改规则）。"""
        try:
            from ..scan import firewall_guard

            return firewall_guard.audit_firewall_settings(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def native_messaging_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检浏览器 NativeMessagingHosts 注册与清单（不修改注册表/清单、不执行宿主程序）。"""
        try:
            from ..scan import native_messaging_guard

            return native_messaging_guard.audit_native_messaging_hosts(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def shellex_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 Shell 扩展处理程序、ShellExecuteHooks、BHO 与 COM 劫持线索（不加载 DLL）。"""
        try:
            from ..scan import shellex_guard

            return shellex_guard.audit_shellex(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def smb_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检本机 SMB 共享暴露与 SMB/LSA 安全设置（不修改共享/ACL/注册表）。"""
        try:
            from ..scan import smb_guard

            return smb_guard.audit_smb_settings(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def driver_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检内核/文件系统/识别器驱动服务配置（不加载/卸载驱动、不启停服务、不改注册表）。"""
        try:
            from ..scan import driver_guard

            return driver_guard.audit_driver_services(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def injection_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 AppCertDlls/AeDebug/WER LocalDumps/BootExecute 配置（不改注册表、不加载 DLL）。"""
        try:
            from ..scan import injection_guard

            return injection_guard.audit_injection_settings(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def uac_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 UAC/Shell 命令覆盖与辅助功能系统程序签名/身份（不改注册表、不替换文件）。"""
        try:
            from ..scan import uac_guard

            return uac_guard.audit_uac_hijacks(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def remote_access_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 RDP/远程协助/远程服务与 OpenSSH 配置/授权公钥（不改配置、不启停服务）。"""
        try:
            from ..scan import remote_access_guard

            return remote_access_guard.audit_remote_access(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def network_stack_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 LLMNR/mDNS/NetBIOS/IPv6 过渡隧道/网络提供程序/Netsh 辅助 DLL（不改注册表或网络设置）。"""
        try:
            from ..scan import network_stack_guard

            return network_stack_guard.audit_network_stack(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "low_count": 0, "by_severity": {}, "kind_counts": {}}

    def browser_hijack_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检浏览器外部扩展注册项与浏览器快捷方式参数（不改注册表/快捷方式、不启动浏览器）。"""
        try:
            from ..scan import browser_hijack_guard

            return browser_hijack_guard.audit_browser_hijacks(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def firefox_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 Firefox 策略（注册表/policies.json）与配置文件劫持（不改配置、不启动浏览器）。"""
        try:
            from ..scan import firefox_guard

            return firefox_guard.audit_firefox(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def pending_ops_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读检查待重启文件操作队列（PendingFileRenameOperations），不修改/清空队列、不重启。"""
        try:
            from ..scan import pending_ops_guard

            return pending_ops_guard.audit_pending_ops(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def svchost_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 svchost 托管服务 ServiceDll 与服务组成员清单（不加载 DLL、不启停服务）。"""
        try:
            from ..scan import svchost_guard

            return svchost_guard.audit_svchost(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def appcompat_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检应用兼容性垫片（InstalledSDB / Custom）与兼容层设置（不加载 SDB、不改注册表）。"""
        try:
            from ..scan import appcompat_guard

            return appcompat_guard.audit_appcompat(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def logon_autostart_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 Active Setup、屏幕保护程序与组策略登录/启动脚本（不执行命令、不改注册表/文件）。"""
        try:
            from ..scan import logon_autostart_guard

            return logon_autostart_guard.audit_logon_autostart(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def credential_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检自动登录明文口令/WDigest 明文缓存/无人值守安装残留凭据（不修改系统、不回显口令）。"""
        try:
            from ..scan import credential_guard

            return credential_guard.audit_credential_exposure(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def ps_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 PowerShell 配置文件、日志策略与执行策略（不运行脚本、不改配置）。"""
        try:
            from ..scan import ps_guard

            return ps_guard.audit_ps_settings(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def cert_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检受信任根证书信任库 MITM 线索（不导入/导出/删除证书、不修改信任库）。"""
        try:
            from ..scan import cert_guard

            return cert_guard.audit_root_certs(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def office_audit(self, limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
        """只读巡检 Office 宏安全设置、受信任位置与加载项（不修改 Office 设置、不执行宏）。"""
        try:
            from ..scan import office_guard

            return office_guard.audit_office_settings(
                limit=limit, include_clean=bool(include_clean))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}

    def _etw_session(self) -> Any:
        if self._etw is None:
            from ..etw import TraceSession

            self._etw = TraceSession()
        return self._etw

    def etw_status(self) -> dict[str, Any]:
        try:
            from ..etw import probe

            return {"ok": True, **probe(), "session": self._etw_session().status()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def etw_start(self, provider: str = "etw-ti") -> dict[str, Any]:
        try:
            return self._etw_session().start(str(provider))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def etw_stop(self) -> dict[str, Any]:
        try:
            return self._etw_session().stop()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def etw_events(self, limit: int = 100) -> dict[str, Any]:
        try:
            return {"ok": True, "events": self._etw_session().events(limit)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def wfp_status(self) -> dict[str, Any]:
        from ..network import wfp_backend

        return wfp_backend.status()

    def wfp_block(self, remote_address: str = "", remote_port: int | str = "",
                  protocol: str = "TCP", direction: str = "Outbound",
                  program: str = "", name: str = "", backend: str = "",
                  local_port: int | str = "") -> dict[str, Any]:
        from ..network import wfp_backend

        return wfp_backend.block(remote_address, remote_port, protocol, direction, program,
                                 name, backend, local_port=local_port)

    def wfp_unblock(self, display_name: str) -> dict[str, Any]:
        from ..network import wfp_backend

        return wfp_backend.unblock(display_name)

    def wfp_clear(self, backend: str = "") -> dict[str, Any]:
        from ..network import wfp_backend

        return wfp_backend.clear(backend)

    def network_export(self) -> dict[str, Any]:
        try:
            from ..scan import netmon

            return netmon.export_csv()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def network_terminate(self, pid: int, name: str = "",
                          exe: str = "") -> dict[str, Any]:
        try:
            from ..scan.process_actions import terminate

            return terminate(pid, expected_name=str(name or ""),
                             expected_exe=str(exe or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def r0_self_protection_status(self) -> dict[str, Any]:
        """Compatibility response only. Never query legacy private structures."""
        return {"ok": False, "supported": False, "applied": False,
                "error": "旧版 self-PPL 已停用。句柄保护是独立功能，不代表 PPL。"}

    def r0_self_protection_set(self, enabled: bool = False) -> dict[str, Any]:
        return self.r0_self_protection_status()

    def memory_scan(self, deep: bool = False, max_processes: int = 0,
                    include_system: bool = False, model: bool = True) -> dict[str, Any]:
        try:
            from ..guard.kernel_memory import scan_with_fallback

            return scan_with_fallback(deep=bool(deep),
                                      max_processes=int(max_processes),
                                      include_system=bool(include_system),
                                      model=bool(model))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": []}

    # ------------------------------------------------------------ DreamAV 本地情报库
    def intel_status(self) -> dict[str, Any]:
        try:
            from ..intel.store import get_intel_store
            return {"ok": True, **get_intel_store().status()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def intel_lookup(self, kind: str = "domain", value: str = "",
                     sha256: str = "", filename: str = "") -> dict[str, Any]:
        try:
            from ..intel.store import get_intel_store
            store = get_intel_store()
            k = str(kind or "domain").strip().lower()
            if k in ("domain", "malicious_domain"):
                hit = store.lookup_domain_suffix(value)
            elif k in ("classify", "url_category"):
                hit = store.classify_domain(value)
            elif k == "trusted_domain":
                hit = {"domain": value, "trusted": store.is_trusted_domain(value)}
            elif k == "ip":
                hit = store.lookup_ip(value)
            elif k == "driver":
                hit = store.lookup_driver(sha256=sha256 or None, filename=filename or value or None)
            elif k == "software":
                hit = store.lookup_software(value)
            elif k in ("risk", "risk_software"):
                hit = store.lookup_risk_software(value)
            elif k == "behavior":
                hit = store.lookup_behavior(value)
                return {"ok": True, "hit": hit,
                        "results": store.search_behavior(value, limit=30)}
            elif k == "autorun":
                raw = str(value or "").strip()
                if "\\" in raw or "/" in raw:
                    base = raw.replace("/", "\\").rsplit("\\", 1)[-1]
                    hit = store.lookup_autorun(name=base, path=raw)
                else:
                    hit = store.lookup_autorun(name=raw)
            elif k == "hips":
                rows = store.hips_rules(category=value) if value else store.hips_rules()
                return {"ok": True, "hit": rows[:1] or None, "results": rows[:200],
                        "summary": store.hips_summary()}
            elif k == "download":
                return {"ok": True, "hit": None,
                        "suffixes": store.download_suffixes(value), "results": []}
            else:
                return {"ok": False, "error": f"未知查询类型: {kind}"}
            return {"ok": True, "hit": hit}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def defense_posture(self) -> dict[str, Any]:
        """DreamAV 原创主动防御态势矩阵（R0/R3 实际状态 + 情报库覆盖）。"""
        try:
            from ..intel.posture import build_defense_posture
            from ..intel.store import get_intel_store

            intel = get_intel_store().status()
            try:
                guard = self.guard_status()
            except Exception as exc:  # noqa: BLE001
                guard = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            return build_defense_posture(guard, intel)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 恶意网址库
    def url_library_status(self) -> dict[str, Any]:
        try:
            from ..network import wfp_url_guard
            from ..scan import url_library

            return {"ok": True, **url_library.status(),
                    "driver": wfp_url_guard.status(),
                    "auto": {"enabled": self._url_auto_enabled,
                             "interval_hours": self._url_auto_interval_h,
                             "last": self._url_auto_last}}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_driver_status(self) -> dict[str, Any]:
        try:
            from ..network import wfp_url_guard

            return {"ok": True, **wfp_url_guard.status()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    @staticmethod
    def _url_driver_notify() -> None:
        try:
            from ..network import wfp_url_guard

            wfp_url_guard.notify()
        except Exception:  # noqa: BLE001 - 驱动同步失败不影响网址库本身
            pass

    def url_import_text(self, text: str, source: str = "Huorong 导出",
                        source_file: str = "") -> dict[str, Any]:
        try:
            from ..scan import url_library

            payload = url_library.import_text(
                str(text or ""), source=source, source_file=source_file)
            self._url_driver_notify()
            return {"ok": True, "count": payload["count"],
                    "truncated": bool(payload.get("truncated")),
                    "imported_at": payload.get("imported_at", ""),
                    "sample": (payload.get("domains") or [])[:12]}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_feeds_status(self) -> dict[str, Any]:
        try:
            from ..scan import url_feeds

            return {"ok": True, **url_feeds.status(),
                    "auto": {"enabled": self._url_auto_enabled,
                             "interval_hours": self._url_auto_interval_h,
                             "last": self._url_auto_last}}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_feeds_update(self, feed_ids: list[str] | None = None,
                         include_optional: bool = False) -> dict[str, Any]:
        try:
            from ..scan import url_feeds

            result = url_feeds.update(feed_ids, include_optional=bool(include_optional))
            self._url_driver_notify()
            return result
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _url_auto_loop(self) -> None:
        # 启动后延迟 60s，让界面先可用；之后按小时周期更新。
        if self._url_auto_stop.wait(60.0):
            return
        while not self._url_auto_stop.is_set():
            try:
                from ..scan import url_feeds

                result = url_feeds.update()
                self._url_driver_notify()
                self._url_auto_last = {
                    "at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "ok": bool(result.get("ok")),
                    "count": result.get("count", 0),
                    "feeds": result.get("feeds", []),
                }
                self._emit({"type": "url_feeds", "payload": self._url_auto_last})
            except Exception as exc:  # noqa: BLE001
                self._url_auto_last = {
                    "at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "ok": False, "error": f"{type(exc).__name__}: {exc}",
                }
                self._emit({"type": "url_feeds", "payload": self._url_auto_last})
            self._url_auto_stop.wait(max(1.0, self._url_auto_interval_h) * 3600.0)

    def start_url_auto_update(self, enabled: bool = True,
                              interval_hours: float = 6.0) -> dict[str, Any]:
        self._url_auto_interval_h = max(1.0, min(168.0, float(interval_hours or 6.0)))
        if not enabled:
            self._url_auto_stop.set()
            self._url_auto_enabled = False
            return {"ok": True, "enabled": False,
                    "interval_hours": self._url_auto_interval_h}
        if self._url_auto_thread is not None and self._url_auto_thread.is_alive():
            self._url_auto_enabled = True
            return {"ok": True, "enabled": True,
                    "interval_hours": self._url_auto_interval_h}
        self._url_auto_stop.clear()
        self._url_auto_enabled = True
        self._url_auto_thread = threading.Thread(
            target=self._url_auto_loop, name="url-feed-updater", daemon=True)
        self._url_auto_thread.start()
        return {"ok": True, "enabled": True,
                "interval_hours": self._url_auto_interval_h,
                "first_update": "启动后约 60 秒"}

    def stop_url_auto_update(self) -> dict[str, Any]:
        return self.start_url_auto_update(False)

    def url_feeds_auto(self, enabled: bool = True,
                       interval_hours: float = 6.0) -> dict[str, Any]:
        try:
            return self.start_url_auto_update(bool(enabled), float(interval_hours))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_export(self, limit: int = 0) -> dict[str, Any]:
        try:
            from ..scan import url_library

            data = url_library.load()
            domains = list(data.get("domains") or [])
            if limit and int(limit) > 0:
                domains = domains[: int(limit)]
            return {"ok": True, "count": len(domains), "total": len(data.get("domains") or []),
                    "text": "\n".join(domains) + ("\n" if domains else "")}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_search(self, query: str, limit: int = 50) -> dict[str, Any]:
        try:
            from ..scan import url_library

            return {"ok": True, "items": url_library.search(str(query or ""), limit)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_lookup(self, domain: str, url: str = "") -> dict[str, Any]:
        try:
            from ..scan import url_library

            domain = str(domain or "").strip()
            raw_url = str(url or "").strip()
            item = url_library.lookup_domain(domain)
            classified: dict[str, Any] | None = None
            event_result: dict[str, Any] | None = None
            malicious = False
            full = raw_url or domain
            # 只有浏览器扩展携带完整 URL 时才做实时分类，避免旧调用走重型体验中心初始化。
            if raw_url:
                if "://" not in full:
                    full = "http://" + full
                exp = self._enh_security_suite().experience
                classified = exp.classify_url(full)
                malicious = bool(classified.get("malicious") and not classified.get("whitelisted"))
                if malicious:
                    event_result = exp.handle_url_event(
                        full, process_name="browser-extension",
                        is_browser=True, user_initiated=True)
            found = item is not None
            block = bool(found or malicious)
            category = str((classified or {}).get("category") or
                           (item or {}).get("categories") or ("malicious" if found else "safe"))
            category_label = str((classified or {}).get("category_label") or
                                 ("恶意网站" if found else "安全"))
            return {
                "ok": True,
                "found": found,
                "block": block,
                "malicious": malicious,
                "domain": domain,
                "url": full,
                "category": category,
                "category_label": category_label,
                "risk_score": int((classified or {}).get("risk_score") or 0),
                "reasons": list((classified or {}).get("reasons") or []),
                "action": (event_result or {}).get("action") or ("block" if block else "allow"),
                "presentation": (event_result or {}).get("presentation") or ("page" if block else "none"),
                "item": item,
            }
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_clear(self) -> dict[str, Any]:
        try:
            from ..scan import url_library

            removed = url_library.clear()
            self._url_driver_notify()
            return {"ok": True, "removed": removed}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 可移动盘
    def _on_removable_event(self, event: dict[str, Any]) -> None:
        self._emit({"type": "removable", "payload": event})
        if event.get("action") == "arrived" and self._removable_auto:
            self._queue_removable_scan(str(event.get("drive") or ""))

    def _queue_removable_scan(self, drive: str) -> None:
        if not drive:
            return
        if self._progress.get("running") or (
                getattr(self, "_thread", None) is not None and self._thread.is_alive()):
            if drive not in self._removable_pending:
                self._removable_pending = [drive]
            self._emit({"type": "removable_auto", "payload": {
                "ok": True, "queued": True, "drive": drive,
                "note": "已有扫描在进行，盘符已排队；当前扫描完成后自动开始",
            }})
            return
        payload = {
            "mode": "custom",
            "targets": [drive],
            "categories": [],
            "options": {"profile": "fast", "depth": 0, "show_all": False,
                        "_removable": True},
        }
        result = self.start_scan(payload)
        self._emit({"type": "removable_auto", "payload": {
            "ok": bool(result.get("ok")), "drive": drive,
            "error": result.get("error", ""),
            "note": "已启动可移动盘快速扫描" if result.get("ok") else "自动扫描未启动",
        }})

    def _start_pending_removable(self) -> None:
        if not self._removable_pending:
            return
        drive = self._removable_pending.pop(0)
        old_thread = getattr(self, "_thread", None)

        def worker() -> None:
            # 当前 _run_scan 即将退出；等它真正结束后再启动，否则会被收尾检查拒绝。
            if old_thread is not None and old_thread.is_alive():
                old_thread.join(2.0)
            self._queue_removable_scan(drive)

        threading.Thread(target=worker, name="removable-auto-scan", daemon=True).start()

    def removable_auto(self, enabled: bool = True) -> dict[str, Any]:
        try:
            cfg = load_config()
            cfg.set("removable.auto_scan", bool(enabled))
            cfg.save()
            self._removable_auto = bool(enabled)
            return {"ok": True, "enabled": self._removable_auto}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def start_removable_watcher(self) -> dict[str, Any]:
        try:
            from ..scan.removable import RemovableWatcher

            if self._removable is None:
                self._removable = RemovableWatcher(self._on_removable_event)
            try:
                self._removable_auto = bool(load_config().get("removable.auto_scan", False))
            except Exception:
                self._removable_auto = False
            self._removable.start()
            return {"ok": True, "auto_scan": self._removable_auto,
                    **self._removable.status()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def stop_removable_watcher(self) -> dict[str, Any]:
        try:
            if self._removable is not None:
                self._removable.stop()
            return {"ok": True}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def removable_eject(self, drive: str) -> dict[str, Any]:
        try:
            from ..scan.removable import eject_drive

            return {"ok": True, **eject_drive(str(drive or ""))}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def removable_drives(self) -> dict[str, Any]:
        try:
            from ..scan.removable import (
                RemovableWatcher,
                inspect_autorun,
                list_removable_drives,
            )

            if self._removable is None:
                self._removable = RemovableWatcher(self._on_removable_event)
            self._removable.poll_once()
            status = self._removable.status()
            # 基线为空但实际有盘时也返回当前盘（用户打开面板即可见）。
            if not status.get("drives"):
                status["drives"] = list_removable_drives()
            drives = []
            for drive in status.get("drives") or []:
                row = dict(drive)
                root = str(row.get("drive") or "")
                if root:
                    try:
                        row["autorun"] = inspect_autorun(root)
                    except Exception as exc:  # noqa: BLE001
                        row["autorun"] = {"ok": False, "present": False,
                                          "error": f"{type(exc).__name__}: {exc}"}
                drives.append(row)
            status["drives"] = drives
            status["auto_scan"] = bool(self._removable_auto)
            return {"ok": True, **status}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def removable_autorun_audit(self, hash_targets: bool = False) -> dict[str, Any]:
        try:
            from ..scan.removable import audit_removable_autoruns

            return audit_removable_autoruns(hash_targets=bool(hash_targets))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "checked": 0, "drives": [], "findings": [],
                    "risky_count": 0, "present_count": 0}

    # ------------------------------------------------------------ SandboxCatch MCP
    def _mcp_client(self) -> Any:
        cfg = load_mcp_config()
        if not cfg.configured:
            raise McpError("尚未配置 SandboxCatch MCP token；请先在 SandboxCatch 的 MCP 设置中生成并填入。")
        return SandboxCatchMcp(cfg, timeout_s=15.0)

    def mcp_config(self) -> dict[str, Any]:
        try:
            cfg = load_mcp_config()
            return {
                "ok": True,
                "endpoint": cfg.endpoint,
                "token_configured": bool(cfg.token),
                "allow_control": cfg.allow_control,
                "host": cfg.endpoint_host,
            }
        except Exception as exc:  # noqa: BLE001 - 可选模块缺失时不要把界面拖死
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def mcp_save_config(self, endpoint: str, token: str, allow_control: bool) -> dict[str, Any]:
        try:
            save_mcp_config(str(endpoint), str(token or ""), bool(allow_control))
            return self.mcp_config()
        except Exception as exc:  # noqa: BLE001 - 回显给 WebView2 用户
            return {"ok": False, "error": str(exc)}

    def mcp_status(self) -> dict[str, Any]:
        try:
            cfg = load_mcp_config()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "configured": False, "error": f"{type(exc).__name__}: {exc}"}
        base = {
            "ok": False,
            "configured": cfg.configured,
            "endpoint": cfg.endpoint,
            "allow_control": cfg.allow_control,
        }
        if not cfg.configured:
            base["error"] = "尚未配置 SandboxCatch MCP token"
            return base
        try:
            client = self._mcp_client()
            status = client.status()
            capabilities = client.capabilities()
            ai = client.call_tool_json("ai_status")
            return {
                **base,
                "ok": True,
                "status": status,
                "capabilities": capabilities,
                "ai": ai,
            }
        except Exception as exc:  # noqa: BLE001 - MCP 不可达是正常失败
            base["error"] = f"{type(exc).__name__}: {exc}"
            return base

    def mcp_tools(self) -> dict[str, Any]:
        try:
            tools = self._mcp_client().list_tools()
            return {"ok": True, "tools": tools}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    @staticmethod
    def _mcp_checked(result: Any) -> dict[str, Any]:
        if isinstance(result, dict) and result.get("ok") is False:
            return {"ok": False, "error": str(result.get("error") or "沙箱拒绝了该操作")}
        return {"ok": True, "result": result}

    def mcp_open_sample(self, path: str) -> dict[str, Any]:
        try:
            return self._mcp_checked(self._mcp_client().open_sample(str(path)))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def mcp_start(self, options: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            cfg = load_mcp_config()
            if not cfg.allow_control:
                return {"ok": False, "error": "DreamAV 侧未开启“允许控制沙箱”"}
            return self._mcp_checked(self._mcp_client().start(**(options or {})))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def mcp_stop(self) -> dict[str, Any]:
        try:
            cfg = load_mcp_config()
            if not cfg.allow_control:
                return {"ok": False, "error": "DreamAV 侧未开启“允许控制沙箱”"}
            return self._mcp_checked(self._mcp_client().stop())
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def mcp_ai(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = payload or {}
        question = str(payload.get("question") or "").strip()
        if not question:
            return {"ok": False, "error": "问题不能为空"}
        report = str(payload.get("report") or "").strip()
        try:
            client = self._mcp_client()
            job = client.ai_ask(question, report) if report else client.ai_analyze_current(question)
            if isinstance(job, dict) and job.get("ok") is False:
                return {"ok": False, "error": str(job.get("error") or "AI 任务被沙箱拒绝")}
            return {"ok": True, "job": job}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def mcp_ai_poll(self, job_id: str) -> dict[str, Any]:
        try:
            job = self._mcp_client().ai_poll(str(job_id))
            if isinstance(job, dict) and job.get("ok") is False:
                return {"ok": False, "error": str(job.get("error") or "AI 任务查询被拒绝")}
            return {"ok": True, "job": job}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def mcp_ai_cancel(self, job_id: str) -> dict[str, Any]:
        try:
            job = self._mcp_client().ai_cancel(str(job_id))
            if isinstance(job, dict) and job.get("ok") is False:
                return {"ok": False, "error": str(job.get("error") or "AI 任务取消失败")}
            return {"ok": True, "job": job}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    # ------------------------------------------------------------ 主动防御（R3）
    def startup_items(self) -> dict[str, Any]:
        from ..scan.startup import startup_items

        try:
            return startup_items()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def startup_disable(self, item_id: str) -> dict[str, Any]:
        from ..scan.startup import disable_startup

        try:
            return disable_startup(str(item_id))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def startup_enable(self, item_id: str) -> dict[str, Any]:
        from ..scan.startup import enable_startup

        try:
            return enable_startup(str(item_id))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 访问保护
    def access_status(self) -> dict[str, Any]:
        try:
            return self._access.status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def access_configure(self, method: str = METHOD_WINDOWS, password: str = "",
                         enabled: bool = True) -> dict[str, Any]:
        try:
            chosen = str(method or METHOD_WINDOWS)
            password_text = str(password or "")
            result = self._access.configure(
                method=chosen,
                password=password_text if password_text else None,
                enabled=bool(enabled),
            )
            return {"ok": True, **result}
        except (AccessError, ValueError, OSError) as exc:
            return {"ok": False, "error": str(exc)}

    def access_verify_password(self, password: str = "") -> dict[str, Any]:
        try:
            return self._access.verify_password(str(password or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def access_verify_token(self, token: str = "") -> bool:
        try:
            return bool(self._access.verify_token(token))
        except Exception:
            return False

    def access_revoke_tokens(self) -> dict[str, Any]:
        self._access.revoke_all()
        return {"ok": True}

    def access_is_enabled(self) -> bool:
        try:
            return bool(self._access.is_enabled())
        except Exception:
            return False

    # ------------------------------------------------------------ 密码保护策略（与访问保护同源）
    def access_protection_status(self) -> dict[str, Any]:
        try:
            return self._access.protection_status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def access_protection_update(self, patch: dict[str, Any] | None = None,
                                 password: str = "") -> dict[str, Any]:
        try:
            return self._access.protection_update(patch if isinstance(patch, dict) else {},
                                                  password=str(password or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def access_protection_authorize(self, action: str = "",
                                    password: str = "") -> dict[str, Any]:
        try:
            return self._access.authorize(str(action or ""), password=str(password or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 网络控制
    def _get_network_control(self) -> Any:
        if self._network_control is None:
            from ..network_control import NetworkControl

            self._network_control = NetworkControl()
        return self._network_control

    def network_control_status(self) -> dict[str, Any]:
        try:
            return self._get_network_control().status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def network_control_preview(self, policy: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            if isinstance(policy, dict):
                target = policy
            else:
                from ..network_control import default_policy as default_network_policy

                target = default_network_policy()
            return self._get_network_control().preview(target)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def network_control_apply(self, policy: dict[str, Any] | None = None) -> dict[str, Any]:
        if not isinstance(policy, dict):
            return {"ok": False, "error": "需要网络策略对象"}
        try:
            return self._get_network_control().apply(policy)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def network_control_disable(self) -> dict[str, Any]:
        try:
            return self._get_network_control().disable(reason="在界面关闭网络控制")
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def network_control_restore(self) -> dict[str, Any]:
        try:
            return self._get_network_control().disable(reason="在界面恢复网络", force=True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def network_control_pick_program(self) -> dict[str, Any]:
        return {"ok": False, "paths": [],
                "error": "系统选择框只由桌面宿主提供；核心进程不创建界面"}

    # ------------------------------------------------------------ 高级文件保护
    def _file_access_mgr(self):
        with self._file_access_lock:
            if self._file_access is None:
                from ..guard.file_access import FileAccessManager

                self._file_access = FileAccessManager()
            return self._file_access

    def file_protect_status(self) -> dict[str, Any]:
        try:
            return self._file_access_mgr().status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "enabled": False, "state": "error"}

    def file_protect_events(self, limit: int = 40) -> dict[str, Any]:
        try:
            count = max(1, min(200, int(limit or 40)))
        except Exception:
            count = 40
        try:
            return {"ok": True, "events": self._file_access_mgr().events(count)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "events": []}

    def file_protect_enable(self) -> dict[str, Any]:
        try:
            return self._file_access_mgr().enable()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def file_protect_disable(self) -> dict[str, Any]:
        try:
            return self._file_access_mgr().disable()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def file_protect_add(self, path: str = "", kind: str = "",
                         label: str = "") -> dict[str, Any]:
        try:
            return self._file_access_mgr().add_item(
                str(path or ""),
                str(kind).strip() or None,
                str(label).strip() or None,
            )
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def file_protect_remove(self, item_id: str = "") -> dict[str, Any]:
        try:
            return self._file_access_mgr().remove_item(str(item_id or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def file_protect_grant(self, item_id: str = "", process_path: str = "",
                           permissions: str = "read") -> dict[str, Any]:
        try:
            return self._file_access_mgr().grant_process(
                str(item_id or ""), str(process_path or ""), str(permissions or "read")
            )
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def file_protect_revoke(self, item_id: str = "", process_path: str = "") -> dict[str, Any]:
        try:
            return self._file_access_mgr().revoke_process(
                str(item_id or ""), str(process_path or "")
            )
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def file_protect_reapply(self) -> dict[str, Any]:
        try:
            return self._file_access_mgr().reapply()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def file_protect_pick_file(self) -> dict[str, Any]:
        return {"ok": False, "paths": [],
                "error": "系统选择框只由桌面宿主提供；核心进程不创建界面"}

    def file_protect_pick_folder(self) -> dict[str, Any]:
        return {"ok": False, "paths": [],
                "error": "系统选择框只由桌面宿主提供；核心进程不创建界面"}

    def file_protect_pick_program(self) -> dict[str, Any]:
        return {"ok": False, "paths": [],
                "error": "系统选择框只由桌面宿主提供；核心进程不创建界面"}

    def restore_file_protection(self) -> dict[str, Any]:
        """启动时自动恢复持久化的高级文件保护策略（未启用时不做任何驱动操作）。"""
        try:
            mgr = self._file_access_mgr()
            if not getattr(mgr, "_data", {}).get("enabled"):
                return {"ok": True, "restored": False, "skipped": True}
            result = mgr.ensure_applied()
            return {"ok": bool(result.get("active")), "restored": bool(result.get("active")),
                    "error": result.get("last_error") or result.get("driver_error") or "",
                    "status": result}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def shutdown_file_protect(self) -> None:
        with self._file_access_lock:
            mgr, self._file_access = self._file_access, None
        if mgr is not None:
            try:
                mgr.shutdown()
            except Exception:
                log.warning("高级文件保护关闭清理失败", exc_info=True)

    def guard_start(self, options: dict[str, Any] | None = None) -> dict[str, Any]:
        """启动用户态主动防御：文件落地 / 自启动项 / 进程启动。"""
        from ..guard import Guard

        try:
            with self._guard_lock:
                with self._guard_stop_lock:
                    previous = self._guard.lifecycle_status() if self._guard is not None else {}
                    if (self._guard_stop_requested.is_set() or self._guard_wesp_stop_error
                            or previous.get("stopping")):
                        return {"ok": False, "error": "上一次主动防御尚未确认停止"}
                    if previous.get("running"):
                        return {"ok": True, "status": previous}
                    self._guard_starting = True
                try:
                    from ..guard.presets import resolve_guard_options

                    raw_options = dict(options or {})
                    preset_hint = str(raw_options.pop("preset", "") or "").strip().lower()
                    try:
                        cfg = load_config()
                    except Exception:  # noqa: BLE001
                        cfg = {}
                    backend = str(cfg.get("security.backend", "wesp") or "wesp").lower()
                    if backend not in ("wesp", "r0"):
                        backend = "wesp"
                    saved_preset = preset_hint or str(
                        cfg.get("guard.preset", "balanced") or "balanced").lower()
                    r0_info = self._r0_status()
                    r0_available = self._r0_ready(r0_info)
                    if preset_hint or not raw_options:
                        # 只有显式指定档位或完全未给策略时才套用档位默认值；
                        # 旧式部分参数调用保持 Guard 自身默认，避免静默改变行为。
                        options = resolve_guard_options(
                            raw_options, preset_id=saved_preset, backend=backend,
                            r0_available=r0_available)
                    else:
                        options = raw_options
                    if "dirs" in options and options["dirs"] is not None:
                        options["dirs"] = [str(p) for p in options["dirs"] if str(p).strip()]
                    # 恢复界面保存的 API 级主动防御策略（模式/定向阻断/熔断/攻击链）。
                    try:
                        saved_api_policy = load_config().get("api_defense.policy")
                    except Exception:  # noqa: BLE001
                        saved_api_policy = None
                    if isinstance(saved_api_policy, dict) and saved_api_policy:
                        options = {**options, "api_defense_policy": dict(saved_api_policy)}
                    guard = Guard(options, engine_factory=self._guard_engine, rules=self._ruleset())
                    self._guard = guard
                    if self._security_suite is not None:
                        try:
                            guard.set_experience_center(self._security_suite.experience)
                        except Exception:  # noqa: BLE001
                            pass
                    result = guard.start(cancel=self._guard_stop_requested)
                    if not result["ok"]:
                        try:
                            guard.set_experience_center(None)
                        except Exception:  # noqa: BLE001
                            pass
                        return result
                    wesp = None
                    backend_note = ""
                    try:
                        if backend == "wesp":
                            if bool(cfg.get("wesp.enabled", True)):
                                wesp = self.wesp_start()
                            else:
                                wesp = {"ok": False, "error": "WESP 已在配置中禁用（wesp.enabled=false）"}
                        elif backend == "r0":
                            # 选择自研驱动后端时不再并行启动 WESP，避免双事件源重复告警。
                            if self._wesp_monitor is not None:
                                state = self._wesp_monitor.status()
                                if state.get("running") or state.get("state") in ("starting", "stopping"):
                                    self.wesp_stop()
                            if not r0_available:
                                backend_note = ("自研驱动（DreamAVKernel）不可用，已按 R3 用户态监控运行："
                                                + str(r0_info.get("error") or "未安装或未加载驱动"))
                    except Exception as exc:
                        wesp = {"ok": False, "error": f"WESP 配置失败：{exc}"}
                    with self._guard_stop_lock:
                        if self._guard_stop_requested.is_set():
                            return {"ok": False, "error": "启动已取消"}
                    return {**result, "wesp": wesp, "backend": backend,
                            "backend_note": backend_note,
                            "preset": str(options.get("preset") or saved_preset)}
                finally:
                    with self._guard_stop_lock:
                        self._guard_starting = False
        except Exception as exc:  # noqa: BLE001 - 启动失败要回给界面
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def onboarding_status(self) -> dict[str, Any]:
        """首次运行引导：只读探测三个驱动与标记。"""
        try:
            if self.user_desktop:
                from ..onboarding import load_marker

                marker = load_marker()
                return {"ok": True, "user_desktop": True, "needs_prompt": False, "needs_guide": False,
                        "guide_completed": bool(marker.get("guide_completed_at") or marker.get("guide_skipped_at")),
                        "status": {"ready": False, "admin": False, "probed": False, "components": {}}}
            from ..onboarding import first_run_state

            return {"ok": True, **first_run_state()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def onboarding_apply(self) -> dict[str, Any]:
        """安装并加载驱动；非管理员时请求 UAC 打开提权安装进程。"""
        if getattr(self, "user_desktop", False):
            return {"ok": False, "elevation_requested": False,
                    "error": "普通用户模式不安装或加载驱动，可直接使用本地扫描。"}
        try:
            from ..elevation import is_admin, request_elevation
            from ..onboarding import (
                clear_declined,
                driver_payload_status,
                enable_runtime_protection,
                install_drivers,
            )

            payload = driver_payload_status(components=("kernel", "wfp", "filter"))
            if not payload.get("ok"):
                missing = list(payload.get("missing") or [])
                preview = "；".join(missing[:4])
                if len(missing) > 4:
                    preview += f" 等 {len(missing)} 项"
                return {
                    "ok": False,
                    "error": (f"当前程序包缺少驱动安装组件：{preview}。"
                              "请使用包含 driver/ 与 bin/x64/Release 的完整发布包后重试。"),
                    "missing_payload": missing,
                }
            clear_declined()
            if not is_admin():
                launched = request_elevation(["onboard", "apply", "--components",
                                              "kernel", "wfp", "filter"])
                return {
                    "ok": False, "elevation_requested": bool(launched.get("ok")),
                    "error": ("" if launched.get("ok") else
                              f"UAC 请求失败：{launched.get('error')}"),
                    "message": ("已请求管理员权限（UAC）；请在提权窗口完成安装后刷新。"
                                if launched.get("ok") else ""),
                }
            installed = install_drivers(trust_test_certificate=True)
            if installed.get("ok") and (installed.get("status") or {}).get(
                    "components", {}).get("kernel", {}).get("ready"):
                installed["runtime"] = enable_runtime_protection(
                    None, names=("lsass.exe",), protect_self=True)
            return installed
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def onboarding_decline(self) -> dict[str, Any]:
        try:
            from ..onboarding import record_declined

            return {"ok": True, "marker": record_declined(reason="用户在界面首次运行引导中选择暂不")}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def onboarding_guide_complete(self, skipped: bool = False,
                                  backend: str = "", preset: str = "") -> dict[str, Any]:
        try:
            from ..onboarding import complete_guide

            return {"ok": True, "marker": complete_guide(
                skipped=bool(skipped), backend=str(backend or "") or None,
                preset=str(preset or "") or None)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _guard_engine(self) -> Any:
        # 复用界面已加载的引擎；没有就用默认配置建一个（守护线程里只建一次）
        if self.engine is None:
            self.engine = _new_scan_engine(load_config(), use_cnn=True, use_yara=True, use_enzyme=True)
        return self.engine

    def guard_memory_configure(self, options: dict[str, Any] | None = None) -> dict[str, Any]:
        """保存并应用内存防护策略；不重启整个 Guard。"""
        try:
            guard = self._guard
            if guard is None:
                return {"ok": False, "error": "主动防御尚未启动；请先启动主动防御"}
            return guard.configure_memory(options or {})
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def api_defense_status(self) -> dict[str, Any]:
        """API 级主动防御状态：运行中返回实时管理器状态，未启动返回已保存策略预览。"""
        try:
            guard = self._guard
            if guard is not None:
                return {"ok": True, **guard.api_defense_status()}
            from ..guard.api_defense import build_api_defense_status

            try:
                saved = load_config().get("api_defense.policy")
            except Exception:  # noqa: BLE001
                saved = None
            policy = dict(saved) if isinstance(saved, dict) else {}
            return {"ok": True, **build_api_defense_status(policy, enabled=True)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def api_defense_self_test(self) -> dict[str, Any]:
        """主动防御无副作用自检：验证 Rust 行为链、内置规则与正常行为不误报。"""
        try:
            from ..guard.api_defense import run_api_defense_self_test

            policy = None
            guard = self._guard
            if guard is not None:
                try:
                    policy = guard.api_defense_status().get("guard") or {}
                except Exception:  # noqa: BLE001
                    policy = None
            if not isinstance(policy, dict):
                try:
                    saved = load_config().get("api_defense.policy")
                except Exception:  # noqa: BLE001
                    saved = None
                policy = dict(saved) if isinstance(saved, dict) else {}
            return run_api_defense_self_test(policy)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "passed": 0, "total": 0, "failed": 1, "cases": []}

    def api_defense_configure(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        """校验、热应用并持久化 API 级主动防御策略（监控/防护、熔断、攻击链、定向阻断）。"""
        try:
            if patch is None:
                patch = {}
            if not isinstance(patch, dict):
                return {"ok": False, "error": "API defense policy must be an object"}
            from ..guard.api_defense import ApiDefenseManager, build_api_defense_status

            cfg = load_config()
            saved = cfg.get("api_defense.policy")
            merged = dict(saved) if isinstance(saved, dict) else {}
            merged.update(patch)
            # 先原子校验合并后的完整策略；非法值不落盘、不改变运行态。
            probe = ApiDefenseManager()
            try:
                probe.configure(merged)
            finally:
                probe.close()
            guard = self._guard
            if guard is not None:
                result = guard.api_defense_configure(merged)
                status = {key: value for key, value in result.items() if key != "ok"}
                status.setdefault("active", True)
            else:
                status = build_api_defense_status(merged, enabled=True)
            cfg.set("api_defense.policy", merged)
            cfg.save()
            return {"ok": True, **status}
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_enhanced_status(self) -> dict[str, Any]:
        """原创主动防御增强状态：HVM 双视图/证据预算/因果图/策略快照等。"""
        guard = self._guard
        if guard is None:
            return {"ok": True, "enabled": False, "enhanced_defense": {}}
        try:
            data = guard.enhanced_defense_status()
            return {"ok": True, "enabled": True, "enhanced_defense": data}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "enhanced_defense": {}}

    def guard_behavior_explain(self, query: str, depth: int = 2) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动", "nodes": [], "edges": []}
        try:
            result = guard.explain_behavior(str(query or ""), depth=int(depth or 2))
            return {"ok": True, **result}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_containment_rollback(self, entry_id: str = "", reason: str = "manual") -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rollback_containment(str(entry_id or ""), reason=str(reason or "manual"))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_policy_snapshot_rollback(self) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rollback_policy_snapshot()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_driver_passport_check(self, path: str = "", emit: bool = False) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            decision = guard.check_driver_passport(str(path or ""), emit=bool(emit))
            return {"ok": True, "decision": decision}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 原创行为规则工作台 API
    def guard_rule_studio_status(self) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": True, "enabled": False, "rule_studio": {}}
        try:
            return {"ok": True, "enabled": True, "rule_studio": guard.rule_studio_status()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "rule_studio": {}}

    def guard_rule_studio_list(self) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动", "rules": [], "templates": []}
        try:
            return guard.rule_studio_list()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "rules": [], "templates": []}

    def guard_rule_studio_add(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_add_rule(payload or {})
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_update(self, rule_id: str = "", patch: dict[str, Any] | None = None) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_update_rule(str(rule_id or ""), patch or {})
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_delete(self, rule_id: str = "") -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_delete_rule(str(rule_id or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_toggle(self, rule_id: str = "", enabled: bool = True) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_set_enabled(str(rule_id or ""), bool(enabled))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_import(self, payload: Any = None, mode: str = "keep_trust") -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            if isinstance(payload, str):
                payload = json.loads(payload)
            return guard.rule_studio_import_rules(payload if payload is not None else {}, str(mode or "keep_trust"))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_export(self, ids: list[str] | None = None) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return {"ok": True, **guard.rule_studio_export_rules(ids)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_lint(self) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动", "findings": [], "counts": {}}
        try:
            return guard.rule_studio_lint()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "findings": [], "counts": {}}

    def guard_rule_studio_simulate(self, events: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_simulate(events or [])
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_explain(self, event: dict[str, Any] | None = None) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_explain(event or {})
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_remember_choice(self, rule_id: str = "", event: dict[str, Any] | None = None,
                                          choice: str = "allow", ttl_s: float = 900.0,
                                          add_trust: bool = False) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_remember_choice(
                str(rule_id or ""), event or {}, str(choice or "allow"),
                float(ttl_s or 900.0), add_trust=bool(add_trust))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_remember_trust(self, rule_id: str = "", event: dict[str, Any] | None = None,
                                         ttl_s: float = 0.0, field: str | None = None,
                                         note: str = "") -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_remember_trust(
                str(rule_id or ""), event or {}, float(ttl_s or 0.0),
                field=field, note=str(note or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_remove_trust(self, rule_id: str = "", trust_id: str = "") -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_remove_trust(str(rule_id or ""), str(trust_id or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_clear_decisions(self) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_clear_decisions()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_preview_import(self, payload: Any = None, mode: str = "keep_trust") -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动", "dry_run": True}
        try:
            if isinstance(payload, str):
                payload = json.loads(payload)
            return guard.rule_studio_preview_import(
                payload if payload is not None else {}, str(mode or "keep_trust"))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "dry_run": True}

    def guard_rule_studio_history(self, limit: int = 30) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动", "entries": []}
        try:
            return guard.rule_studio_history(int(limit or 30))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "entries": []}

    def guard_rule_studio_rollback(self, rev: int = 0) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_rollback(int(rev or 0))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_simulate_recent(self, limit: int = 100) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_simulate_recent(int(limit or 100))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_packs(self) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动", "packs": []}
        try:
            return guard.rule_studio_rule_packs()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "packs": []}

    def guard_rule_studio_install_pack(self, pack_id: str = "", overwrite: bool = False) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_install_pack(str(pack_id or ""), bool(overwrite))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_set_tests(self, rule_id: str = "", tests: Any = None) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            payload = tests
            if isinstance(payload, str):
                payload = json.loads(payload)
            if payload is None:
                payload = []
            return guard.rule_studio_set_rule_tests(str(rule_id or ""), payload)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_studio_run_tests(self, rule_id: str | None = None) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.rule_studio_run_tests(str(rule_id or "").strip() or None)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ AI 配置助手
    def _guard_ai_standalone(self) -> Any:
        """主动防御未启动时用于读写/测试 AI 配置的独立实例（不执行规则/设置）。"""
        from ..guard.ai_assistant import GuardAiAssistant

        with self._guard_lock:
            if self._ai_standalone is None:
                self._ai_standalone = GuardAiAssistant(DATA_DIR / "guard" / "ai_config.json")
            return self._ai_standalone

    def guard_ai_status(self) -> dict[str, Any]:
        guard = self._guard
        try:
            if guard is not None:
                return guard.ai_status()
            result = self._guard_ai_standalone().status()
            result["standalone"] = True
            return result
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_ai_configure(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        guard = self._guard
        try:
            if isinstance(patch, str):
                patch = json.loads(patch)
            if patch is not None and not isinstance(patch, dict):
                return {"ok": False, "error": "配置必须是 JSON 对象"}
            if guard is not None:
                return guard.ai_configure(patch or {})
            result = self._guard_ai_standalone().configure(patch or {})
            if result.get("ok"):
                result["standalone"] = True
            return result
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_ai_test(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        guard = self._guard
        try:
            if isinstance(patch, str):
                patch = json.loads(patch)
            if patch is not None and not isinstance(patch, dict):
                return {"ok": False, "error": "配置必须是 JSON 对象"}
            if guard is not None:
                return guard.ai_test_connection(patch)
            return self._guard_ai_standalone().test_connection(patch)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_ai_chat(self, message: str = "", session_id: str = "default",
                      auto_apply: bool = False) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "请先启动主动防御后再使用 AI 对话配置规则与设置"}
        try:
            return guard.ai_chat(str(message or ""), str(session_id or "default"),
                                 bool(auto_apply))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_ai_history(self, session_id: str = "default") -> dict[str, Any]:
        guard = self._guard
        try:
            if guard is not None:
                return guard.ai_history(str(session_id or "default"))
            return {"ok": True, "session_id": str(session_id or "default"), "messages": []}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_ai_clear_history(self, session_id: str | None = None) -> dict[str, Any]:
        guard = self._guard
        try:
            if guard is not None:
                return guard.ai_clear_history(session_id)
            return {"ok": True, "cleared": 0}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_ai_plans(self) -> dict[str, Any]:
        guard = self._guard
        try:
            if guard is not None:
                return guard.ai_plans()
            return {"ok": True, "plans": []}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_ai_apply_plan(self, plan_id: str = "", confirmed: bool = True) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            # Web API 的调用来自用户在计划预览界面点击“确认应用”，因此默认视为
            # 人工确认；仍允许显式 confirmed=False 拒绝（例如二次确认未通过）。
            return guard.ai_apply_plan(str(plan_id or ""), confirmed=bool(confirmed))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_ai_reject_plan(self, plan_id: str = "", reason: str = "") -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御尚未启动"}
        try:
            return guard.ai_reject_plan(str(plan_id or ""), str(reason or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 安全体验中心
    def _enh_security_suite(self) -> Any:
        with self._security_suite_lock:
            if self._security_suite is None:
                from ..guard.security_suite import SecuritySuite
                # 与 Guard 高级防护中心共享同一份临时执行控制规则文件：
                # 解除占用后 30 秒内 Guard 的 _on_process 能真实消费并拦截被替换程序。
                suite = SecuritySuite(
                    DATA_DIR / "security_suite",
                    unlocker_state_path=DATA_DIR / "guard" / "unlocker_temp_rules.json",
                )
                suite.set_scanner(self._suite_scan_attachment)
                try:
                    from ..guard.windows_toast import notify as toast_notify

                    suite.experience.set_desktop_notifier(toast_notify)
                except Exception:  # noqa: BLE001
                    pass
                self._security_suite = suite
                guard = getattr(self, "_guard", None)
                if guard is not None and getattr(guard, "running", False):
                    try:
                        set_experience = getattr(guard, "set_experience_center", None)
                        if callable(set_experience):
                            set_experience(suite.experience)
                    except Exception:  # noqa: BLE001
                        pass
            return self._security_suite

    # ------------------------------------------------------------ 高级防护中心
    def _enh_advanced(self) -> Any:
        """返回高级防护中心：Guard 已启动时复用 Guard 的实例，保证策略即时生效。"""
        with self._advanced_lock:
            guard = self._guard
            if guard is not None:
                init_center = getattr(guard, "_advanced_init", None)
                center = init_center() if callable(init_center) else None
                if center is not None:
                    self._advanced = center
                    set_access = getattr(guard, "advanced_set_access_control", None)
                    if callable(set_access):
                        try:
                            set_access(self._access)
                        except Exception:  # noqa: BLE001
                            pass
                    return center
            if self._advanced is None:
                from ..guard.advanced_defense import AdvancedDefenseCenter
                self._advanced = AdvancedDefenseCenter(
                    DATA_DIR / "guard", access_control=self._access)
            return self._advanced

    def advanced_status(self) -> dict[str, Any]:
        try:
            return self._enh_advanced().status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def advanced_query(self, domain: str = "", action: str = "status",
                       payload: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            guard = self._guard
            dom = str(domain or "").strip().lower()
            act = str(action or "status").strip().lower()
            if guard is not None and dom == "logs" and act in (
                    "lifecycle_status", "system_events_status"):
                status = getattr(guard, "system_events_status", None)
                if callable(status):
                    return {"ok": True, **status()}
            if dom == "logs" and act in ("lifecycle_status", "system_events_status"):
                monitor = self._system_events_fallback_monitor()
                return {"ok": True, **monitor.status()}
            return self._enh_advanced().query(str(domain or ""), str(action or "status"), payload or {})
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def advanced_action(self, domain: str = "", action: str = "",
                        payload: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            guard = self._guard
            dom = str(domain or "").strip().lower()
            act = str(action or "").strip().lower()
            if guard is not None and dom == "logs" and act in (
                    "configure_system_events", "system_events_configure"):
                configure = getattr(guard, "configure_system_events", None)
                if callable(configure):
                    return configure(payload if isinstance(payload, dict) else {})
            if dom == "logs" and act in ("configure_system_events", "system_events_configure"):
                monitor = self._system_events_fallback_monitor()
                result = monitor.configure(payload if isinstance(payload, dict) else {})
                return {"ok": True, "settings": dict(result.get("settings") or {}),
                        "status": monitor.status()}
            center = self._enh_advanced()
            result = center.action(str(domain or ""), str(action or ""), payload or {})
            guard = self._guard
            if isinstance(result, dict) and result.get("ok") and guard is not None:
                if dom == "brute" and action == "configure" and result.get("action") in ("block", "ask"):
                    guard.bruteforce_action = result["action"]
                if dom == "driver" and act in ("configure", "add_exception", "update_exception",
                                               "remove_exception", "add_rule", "remove_rule"):
                    refresh = getattr(guard, "reapply_driver_policy", None)
                    if callable(refresh):
                        result["kernel_sync"] = refresh()
            return result
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def i18n_bundle(self, locale: str = "") -> dict[str, Any]:
        try:
            payload = {"locale": locale} if str(locale or "").strip() else {}
            return self._enh_advanced().query("i18n", "bundle", payload)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _suite_scan_attachment(self, data: bytes, name: str) -> Any:
        """邮件附件复用已加载的扫描引擎；引擎尚未就绪时退化为启发式裁决。"""
        if self.engine is None:
            return None
        try:
            return self.engine.scan_bytes(bytes(data), label=f"<mail:{name}>", detached=True)
        except TypeError:
            try:
                return self.engine.scan_bytes(bytes(data), label=f"<mail:{name}>")
            except Exception:  # noqa: BLE001
                return None
        except Exception:  # noqa: BLE001
            return None

    def security_center_status(self, detect: bool = True) -> dict[str, Any]:
        try:
            suite = self._enh_security_suite()
            if detect:
                try:
                    suite.experience.detect_scenario()
                except Exception:  # noqa: BLE001 - 场景识别失败不影响其他状态
                    pass
            return suite.status(run_due_backup=True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ---- 防勒索保险库
    def ransom_vault_status(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().vault.status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def ransom_vault_initialize(self, password: str = "", quota_mb: int | None = None) -> dict[str, Any]:
        try:
            quota = None
            if quota_mb not in (None, ""):
                quota = float(quota_mb)
            return self._enh_security_suite().vault_initialize(str(password or ""), quota)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def ransom_vault_unlock(self, password: str = "", ttl_s: float | None = None) -> dict[str, Any]:
        try:
            return self._enh_security_suite().vault_unlock(str(password or ""), ttl_s)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def ransom_vault_lock(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().vault_lock()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def ransom_vault_mount(self) -> dict[str, Any]:
        """把已解锁保险库挂载为只读虚拟盘（解密快照 + subst 盘符）。"""
        try:
            return self._enh_security_suite().vault_mount()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def ransom_vault_unmount(self) -> dict[str, Any]:
        """卸载保险库虚拟盘并清理明文快照。"""
        try:
            return self._enh_security_suite().vault_unmount()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def ransom_vault_add(self, paths: Any = None, move: bool = False,
                         tags: Any = None) -> dict[str, Any]:
        try:
            if isinstance(paths, str):
                paths = [paths]
            return self._enh_security_suite().vault_add(paths or [], move=bool(move), tags=tags)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def ransom_vault_extract(self, entry_id: str = "", dest_dir: str = "",
                             overwrite: bool = False) -> dict[str, Any]:
        try:
            return self._enh_security_suite().vault_extract(
                str(entry_id or ""), str(dest_dir or ""), overwrite=bool(overwrite))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def ransom_vault_delete(self, entry_id: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().vault_delete(str(entry_id or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def ransom_vault_configure(self, patch: Any = None) -> dict[str, Any]:
        try:
            if isinstance(patch, str):
                patch = json.loads(patch)
            if patch is not None and not isinstance(patch, dict):
                return {"ok": False, "error": "配置必须是 JSON 对象"}
            return self._enh_security_suite().vault_configure(patch or {})
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def ransom_vault_backup_now(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().vault_backup_now()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def ransom_vault_change_password(self, old_password: str = "",
                                     new_password: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().vault_change_password(
                str(old_password or ""), str(new_password or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ---- 文件解除占用
    def file_unlock_scan(self, path: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().unlocker_scan(str(path or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def file_unlock_terminate(self, path: str = "", pid: int = 0) -> dict[str, Any]:
        try:
            return self._enh_security_suite().unlocker_terminate(str(path or ""), int(pid or 0))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def file_unlock_unresponsive(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().unlocker.scan_unresponsive()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "processes": []}

    def file_unlock_temp_rules(self) -> dict[str, Any]:
        try:
            return {"ok": True, "rules": self._enh_security_suite().unlocker_temp_rules()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "rules": []}

    # ---- 文件粉碎（需显式确认，默认只返回计划）
    def file_shred_plan(self, path: str = "", recursive: bool = False,
                        passes: Any = 3) -> dict[str, Any]:
        try:
            return self._enh_security_suite().file_shred_plan(
                str(path or ""), recursive=bool(recursive), passes=passes)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def file_shred_execute(self, path: str = "", confirm: bool = False,
                           recursive: bool = False, passes: Any = 3) -> dict[str, Any]:
        try:
            # 破坏性操作只接受 JSON 布尔 true，避免 "false" 字符串被 bool() 误判为真
            confirmed = confirm is True
            return self._enh_security_suite().file_shred_execute(
                str(path or ""), confirm=confirmed, recursive=bool(recursive), passes=passes)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def file_shred_history(self, limit: Any = 50) -> dict[str, Any]:
        try:
            return self._enh_security_suite().file_shred_history(limit)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "items": []}

    def file_shred_r0_status(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().file_shred_r0_status()
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "connected": False, "driver_version": "",
                    "reason": f"{type(exc).__name__}: {exc}"}

    # ---- 弹窗窗口管控（默认无规则；拦截只隐藏不结束进程，必须显式 confirm=True）
    def popup_guard_status(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().popup_status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "rules": []}

    def popup_guard_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().popup_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "windows": [], "matched": []}

    def popup_guard_add_rule(self, process: str = "", title: str = "",
                             class_name: str = "", note: str = "",
                             notify: bool = True) -> dict[str, Any]:
        try:
            return self._enh_security_suite().popup_add_rule({
                "process": str(process or ""), "title": str(title or ""),
                "class_name": str(class_name or ""), "note": str(note or ""),
                "enabled": True, "notify": notify is not False,
            })
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def popup_guard_remove_rule(self, rule_id: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().popup_remove_rule(str(rule_id or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def popup_guard_toggle_rule(self, rule_id: str = "", enabled: bool = True) -> dict[str, Any]:
        try:
            return self._enh_security_suite().popup_toggle_rule(
                str(rule_id or ""), enabled is True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def popup_guard_clear_rules(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().popup_clear_rules()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def popup_guard_apply(self, confirm: bool = False) -> dict[str, Any]:
        try:
            return self._enh_security_suite().popup_apply(confirm=confirm is True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "executed": False, "error": f"{type(exc).__name__}: {exc}"}

    # ---- 系统修复与补丁巡检（只读体检；修复命令必须显式 confirm=True）
    def system_repair_report(self, include_integrity: bool = True) -> dict[str, Any]:
        try:
            return self._enh_security_suite().system_repair_report(
                include_integrity=include_integrity is not False)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "checks": [], "actions": []}

    def system_repair_execute(self, action: str = "", confirm: bool = False) -> dict[str, Any]:
        try:
            return self._enh_security_suite().system_repair_execute(
                str(action or ""), confirm=confirm is True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "executed": False, "error": f"{type(exc).__name__}: {exc}"}

    def system_update_scan(self) -> dict[str, Any]:
        """匹配当前系统版本并查询 Windows Update 官方更新（只读，不下载）。"""
        try:
            return self._enh_security_suite().system_update_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "updates": [], "error": f"{type(exc).__name__}: {exc}"}

    def system_update_install(self, update_ids: Any = None, confirm: bool = False) -> dict[str, Any]:
        """从 Windows Update 官方服务下载并安装所选更新；confirm 必须是严格布尔 true。"""
        try:
            ids: Any = update_ids if isinstance(update_ids, (list, tuple)) else update_ids
            return self._enh_security_suite().system_update_install(
                ids, confirm=confirm is True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "executed": False, "error": f"{type(exc).__name__}: {exc}",
                    "results": []}

    # ---- 软件卸载残留清理（只清理残留注册表登记，先备份、不删除磁盘文件）
    def uninstall_leftover_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().uninstall_leftover_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "stale": [], "stale_count": 0}

    def uninstall_leftover_clean(self, keys: Any = None, confirm: bool = False) -> dict[str, Any]:
        try:
            selected = keys if isinstance(keys, (list, tuple)) else []
            return self._enh_security_suite().uninstall_leftover_clean(
                list(selected), confirm=confirm is True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "executed": False, "error": f"{type(exc).__name__}: {exc}"}

    # ---- 本机监听端口与暴露面体检（只读）
    def port_exposure_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().port_exposure_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "listeners": [], "findings": [], "listener_count": 0}

    # ---- 蓝屏与崩溃诊断（只读）
    def crash_doctor_scan(self, days: Any = 30, limit: Any = 200) -> dict[str, Any]:
        try:
            return self._enh_security_suite().crash_doctor_scan(days=days, limit=limit)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "dumps": [], "events": [], "bugcheck_codes": []}

    # ---- 垃圾与临时文件清理（只删除白名单临时目录文件，先写清单备份，confirm 必须严格为 true）
    def junk_cleaner_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().junk_cleaner_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "items": [], "total_count": 0}

    def junk_cleaner_clean(self, paths: Any = None, confirm: bool = False) -> dict[str, Any]:
        try:
            selected = paths if isinstance(paths, (list, tuple)) else []
            return self._enh_security_suite().junk_cleaner_clean(
                list(selected), confirm=confirm is True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "executed": False, "error": f"{type(exc).__name__}: {exc}"}

    # ---- PATH 环境变量安全体检（只读）
    def path_env_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().path_env_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "entries": [], "entry_count": 0}

    # ---- 系统证书信任库体检（只读）
    def cert_health_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().cert_health_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "findings": [], "store_summary": []}

    # ---- 磁盘健康与空间体检（只读）
    def disk_health_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().disk_health_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "disks": [], "volumes": [], "findings": []}

    # ---- 系统时钟与时间同步体检（只读）
    def clock_sync_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().clock_sync_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "ntp_servers": []}

    # ---- 固件与启动安全体检（只读）
    def platform_security_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().platform_security_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "platform": {}}

    # ---- USB 存储设备与写保护策略体检（只读）
    def usb_storage_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().usb_storage_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "devices": []}

    # ---- 本地账户与管理员组体检（只读）
    def local_account_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().local_account_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "users": [], "admin_members": []}

    # ---- 活动网络连接与进程外联体检（只读）
    def connection_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().connection_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "processes": [], "connections": []}

    # ---- 系统日志服务与审计可见性体检（只读）
    def eventlog_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().eventlog_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "logs": [], "cleared_events": []}

    # ---- TLS 与 .NET 强加密配置体检（只读）
    def tls_security_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().tls_security_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "protocols": [], "dotnet": []}

    # ---- 打印服务与 Point-and-Print 策略体检（只读）
    def print_security_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().print_security_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "policies": {}}

    # ---- 系统还原与卷影副本恢复能力体检（只读）
    def recovery_readiness_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().recovery_readiness_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": []}

    # ---- Wi-Fi 与 WLAN 配置安全体检（只读，不读取密钥）
    def wifi_security_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().wifi_security_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "profiles": []}

    # ---- Windows Installer 提权与更新源策略体检（只读）
    def installer_update_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().installer_update_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": []}

    # ---- 系统漏洞利用缓解配置体检（只读）
    def exploit_mitigation_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().exploit_mitigation_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "protections": []}

    # ---- Microsoft Defender 防护配置与排除项体检（只读）
    def defender_audit_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().defender_audit_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "exclusions": {"paths": [], "extensions": [], "processes": []},
                    "warnings": []}

    # ---- 远程桌面（RDP）安全配置体检（只读）
    def rdp_security_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().rdp_security_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- Microsoft Office 宏安全与受信任位置体检（只读）
    def office_macro_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().office_macro_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "trusted_locations": [], "settings": [], "warnings": []}

    # ---- Windows 凭据保护配置体检（只读，不返回任何密码/凭据值）
    def credential_security_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().credential_security_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- AppLocker / WDAC 与漏洞驱动阻止列表体检（只读）
    def app_control_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().app_control_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "applocker_types": [], "warnings": []}

    # ---- UAC 与管理员令牌策略体检（只读）
    def uac_security_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().uac_security_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- SMB 协议、签名与空会话安全体检（只读）
    def smb_protocol_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().smb_protocol_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "null_session_pipes": [], "null_session_shares": [],
                    "warnings": []}

    # ---- Windows 防火墙配置文件开关体检（只读）
    def firewall_profile_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().firewall_profile_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "profiles": [], "findings": [], "warnings": []}

    # ---- 远程访问服务与 WinRM 安全配置体检（只读）
    def remote_access_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().remote_access_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- Netlogon 安全通道与域控 LDAP 体检（只读）
    def netlogon_ldap_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().netlogon_ldap_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- PowerShell 日志策略与执行策略体检（只读）
    def powershell_policy_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().powershell_policy_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- Defender 攻击面缩减体检（只读）
    def attack_surface_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().attack_surface_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- Winlogon 登录链完整性体检（只读）
    def winlogon_integrity_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().winlogon_integrity_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- SmartScreen 与 Web 内容信誉防护体检（只读）
    def smartscreen_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().smartscreen_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- LLMNR / NetBIOS / mDNS 名称解析体检（只读）
    def name_resolution_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().name_resolution_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- 网络发现与 WebDAV 客户端服务体检（只读）
    def network_discovery_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().network_discovery_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- IFEO 与 SilentProcessExit 劫持配置体检（只读）
    def ifeo_security_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().ifeo_security_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- WinINET 代理与 PAC 自动配置体检（只读）
    def proxy_security_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().proxy_security_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- Windows 脚本宿主与脚本文件关联体检（只读）
    def script_host_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().script_host_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- 自动播放与自动运行策略体检（只读）
    def autorun_policy_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().autorun_policy_scan()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "findings": [], "warnings": []}

    # ---- 网络体检（断网修复）与 DHCP 检测
    def network_doctor_report(self, limit: Any = 20) -> dict[str, Any]:
        try:
            from ..scan import network_doctor

            return network_doctor.diagnose_network(limit=limit)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "checks": [], "actions": []}

    def network_doctor_repair(self, action: str = "", confirm: bool = False,
                              adapter: str = "") -> dict[str, Any]:
        try:
            from ..scan import network_doctor

            backup_dir = self._enh_security_suite().root / "network_doctor"
            return network_doctor.repair_network(
                str(action or ""), confirm=confirm is True, adapter=str(adapter or ""),
                backup_dir=backup_dir)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def dhcp_guard_audit(self, active: bool = False, timeout: Any = 3.0) -> dict[str, Any]:
        try:
            from ..scan import dhcp_guard

            path = self._enh_security_suite().root / "dhcp_guard" / "trusted_servers.json"
            baseline = dhcp_guard.load_trusted_servers(path)
            try:
                timeout_f = max(0.5, min(10.0, float(timeout)))
            except (TypeError, ValueError):
                timeout_f = 3.0
            return dhcp_guard.audit_dhcp(
                active=active is True, timeout=timeout_f, baseline=baseline)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "items": [], "servers": []}

    def dhcp_guard_trust(self, servers: Any = "", clear: bool = False) -> dict[str, Any]:
        try:
            from ..scan import dhcp_guard

            path = self._enh_security_suite().root / "dhcp_guard" / "trusted_servers.json"
            if clear is True:
                try:
                    path.unlink(missing_ok=True)
                except OSError as exc:
                    return {"ok": False, "error": f"清除 DHCP 信任基线失败：{type(exc).__name__}: {exc}"}
                return {"ok": True, "servers": [], "cleared": True, "path": str(path)}
            if isinstance(servers, str):
                items = [x.strip() for x in servers.replace(";", ",").split(",") if x.strip()]
            elif isinstance(servers, (list, tuple)):
                items = [str(x).strip() for x in servers if str(x).strip()]
            else:
                return {"ok": False, "error": "servers 必须是 IP 列表或逗号分隔字符串"}
            if not items:
                return {"ok": False, "error": "至少提供一个 DHCP 服务器 IPv4 地址"}
            valid_new = dhcp_guard.normalize_trusted_servers(items)
            if len(valid_new) != len({str(x).strip() for x in items}):
                bad = [str(x) for x in items
                       if not dhcp_guard._normalize_ipv4(x) or dhcp_guard._is_bad_server(dhcp_guard._normalize_ipv4(x))]
                return {"ok": False, "error": f"包含无效或不可作为服务器的地址：{', '.join(bad) or '格式错误'}"}
            existing = dhcp_guard.load_trusted_servers(path)
            merged = existing + [x for x in valid_new if x not in existing]
            res = dhcp_guard.save_trusted_servers(path, merged)
            if res.get("ok"):
                res["added"] = [x for x in valid_new if x not in existing]
            return res
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ---- 场景识别与免打扰
    def scenario_status(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.scenario_status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def scenario_detect(self, processes: Any = None, foreground: Any = None,
                        fullscreen: bool | None = None,
                        window_title: str | None = None) -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.detect_scenario(
                processes=processes, foreground=foreground, fullscreen=fullscreen,
                window_title=window_title)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def scenario_configure(self, patch: Any = None) -> dict[str, Any]:
        try:
            if isinstance(patch, str):
                patch = json.loads(patch)
            if patch is not None and not isinstance(patch, dict):
                return {"ok": False, "error": "配置必须是 JSON 对象"}
            return self._enh_security_suite().experience.configure_scenario(patch or {})
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ---- 通知中心
    def notification_center_status(self, limit: int = 50,
                                   include_suppressed: bool = False) -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.notifications(
                int(limit or 50), include_suppressed=bool(include_suppressed))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def notification_center_push(self, title: str = "", body: str = "", severity: str = "info",
                                 app: str = "", category: str = "", group_key: str = "",
                                 critical: bool = False) -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.push_notification(
                str(title or ""), str(body or ""), severity=str(severity or "info"),
                app=str(app or ""), category=str(category or ""),
                group_key=str(group_key or ""), critical=bool(critical))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def notification_center_dismiss(self, notification_id: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.dismiss_notification(str(notification_id or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def notification_center_clear(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.clear_notifications()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def notification_center_configure(self, patch: Any = None) -> dict[str, Any]:
        try:
            if isinstance(patch, str):
                patch = json.loads(patch)
            if patch is not None and not isinstance(patch, dict):
                return {"ok": False, "error": "配置必须是 JSON 对象"}
            return self._enh_security_suite().experience.configure_notifications(patch or {})
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ---- 恶意网址分类/白名单/场景化处置
    def url_guard_classify(self, url: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.classify_url(str(url or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_guard_handle(self, url: str = "", process_name: str = "",
                         is_browser: bool | None = None,
                         user_initiated: bool | None = None) -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.handle_url_event(
                str(url or ""), process_name=str(process_name or ""),
                is_browser=None if is_browser is None else bool(is_browser),
                user_initiated=None if user_initiated is None else bool(user_initiated))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_guard_whitelist_add(self, rule: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.add_url_whitelist(str(rule or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_guard_whitelist_remove(self, rule: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.remove_url_whitelist(str(rule or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_guard_events(self, limit: int = 50) -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.url_events(int(limit or 50))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ---- 隐私权限
    def privacy_guard_status(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.privacy_status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def privacy_guard_check(self, device: str = "", process_path: str = "",
                            signed: bool = False) -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.check_privacy(
                str(device or ""), str(process_path or ""), signed=bool(signed))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def privacy_guard_set_rule(self, device: str = "", process: str = "*",
                               action: str = "ask", note: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.set_privacy_rule(
                str(device or ""), str(process or "*"), str(action or "ask"), str(note or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def privacy_guard_remove_rule(self, rule_id: str = "", device: str = "",
                                  process: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.remove_privacy_rule(
                str(rule_id or ""), str(device or ""), str(process or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ---- 邮件附件防护
    def mail_guard_status(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.mail_status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def mail_guard_scan(self, path: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().mail_scan(str(path or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def mail_guard_scan_bytes(self, name: str = "attachment.bin", data_b64: str = "") -> dict[str, Any]:
        try:
            import base64
            raw = base64.b64decode(str(data_b64 or ""), validate=False)
            return self._enh_security_suite().mail_scan_bytes(raw, str(name or "attachment.bin"))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def mail_guard_watch_status(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.mail_watch_status(resume=True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def mail_guard_watch_configure(self, patch: Any = None) -> dict[str, Any]:
        try:
            if isinstance(patch, str):
                patch = json.loads(patch)
            if patch is not None and not isinstance(patch, dict):
                return {"ok": False, "error": "配置必须是 JSON 对象"}
            return self._enh_security_suite().experience.configure_mail_watch(patch or {})
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def mail_guard_watch_scan(self, include_existing: bool = False) -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.mail_watch_scan_once(
                include_existing=bool(include_existing))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def mail_guard_quarantine_status(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().mail_quarantine_status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def mail_guard_quarantine_configure(self, patch: Any = None) -> dict[str, Any]:
        try:
            if isinstance(patch, str):
                patch = json.loads(patch)
            if not isinstance(patch, dict):
                return {"ok": False, "error": "配置必须是 JSON 对象"}
            return self._enh_security_suite().mail_quarantine_configure(patch)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def mail_guard_quarantine_restore(self, entry_id: str = "",
                                      dest_dir: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().mail_quarantine_restore(
                str(entry_id or ""), str(dest_dir or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def mail_guard_quarantine_delete(self, entry_id: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().mail_quarantine_delete(str(entry_id or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def mail_guard_quarantine_clear(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().mail_quarantine_clear()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ---- 右键菜单管理
    def rightclick_scan(self) -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.scan_rightclick()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "items": []}

    def rightclick_toggle(self, clsid: str = "", disabled: bool = True,
                          name: str = "") -> dict[str, Any]:
        try:
            return self._enh_security_suite().experience.toggle_rightclick(
                str(clsid or ""), bool(disabled), str(name or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _system_event_log_path(self) -> Path:
        root = getattr(self, "root", None)
        base = (Path(root) / "data") if root else DATA_DIR
        return Path(base) / "logs" / "guard.jsonl"

    def _system_events_fallback_monitor(self) -> Any:
        """主动防御尚未启动时，仍允许查看/保存系统事件日志设置。"""
        from ..guard.lifecycle_monitor import LifecycleMonitor

        log_path = self._system_event_log_path()
        monitor = getattr(self, "_fallback_lifecycle_monitor", None)
        if monitor is None or Path(getattr(monitor, "log_path", "")) != log_path:
            monitor = LifecycleMonitor(log_path.parent.parent, log_path)
            self._fallback_lifecycle_monitor = monitor
        return monitor

    def record_app_start(self, reason: str = "图形界面启动", **extra: Any) -> dict[str, Any]:
        """把 DreamAV 本体启动及版本/原因写入运行日志（dreamav.log → 日志中心“运行日志”）。"""
        try:
            from .. import __version__
            from ..guard.lifecycle_monitor import record_app_start

            extra.setdefault("version", __version__)
            extra.setdefault("process", str(sys.executable or "DreamAV"))
            return record_app_start(reason, **extra)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def record_app_exit(self, reason: str = "正常退出", abnormal: bool = False,
                        **extra: Any) -> dict[str, Any]:
        """把 DreamAV 本体退出原因（含异常退出）写入运行日志。"""
        try:
            from .. import __version__
            from ..guard.lifecycle_monitor import record_app_exit

            extra.setdefault("version", __version__)
            extra.setdefault("process", str(sys.executable or "DreamAV"))
            return record_app_exit(reason, abnormal=bool(abnormal), **extra)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def last_exit_reason(self) -> str:
        return str(self._exit_reason or "")

    def request_exit(self) -> dict[str, Any]:
        """桌面宿主在用户确认退出（访问密码校验通过）后调用。

        入口模块只在收到该请求后才允许宿主退出码 0 触发 server.stop()；
        仅杀死 UI 宿主进程不会设置该标记，主动防御继续运行。
        """
        self._exit_reason = "用户通过界面确认退出"
        self._exit_requested.set()
        return {"ok": True}

    def consume_exit_request(self) -> bool:
        """读取并清除退出确认标记（一次性）。"""
        was_set = self._exit_requested.is_set()
        self._exit_requested.clear()
        return was_set

    def guard_stop(self) -> dict[str, Any]:
        acquired = reported = False
        try:
            with self._guard_stop_lock:
                self._guard_stop_requested.set()
                guard = self._guard
                if guard is not None:
                    guard.request_stop()
                acquired = self._guard_lock.acquire(blocking=False)
            if not acquired:
                return {"ok": False, "retry_stop": True, "error": "已登记停止，但配置或清理仍在进行，请重试"}
            wesp = self.wesp_stop()
            result = guard.stop() if guard is not None else {"ok": True, "status": {"running": False}}
            errors = [item["error"] for item in (result, wesp) if not item["ok"]]
            status = {**result["status"], "wesp_stop_error": self._guard_wesp_stop_error}
            reported = True
            return {**result, "status": status, "ok": not errors, "error": "；".join(errors), "wesp": wesp,
                    "retry_stop": bool(errors)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "retry_stop": True, "error": f"{type(exc).__name__}: {exc}"}
        finally:
            if acquired:
                with self._guard_stop_lock:
                    if reported:
                        self._guard_stop_requested.clear()
                    self._guard_lock.release()

    def _r0_status(self) -> dict[str, Any]:
        if self.user_desktop:
            return {"available": False, "ready": False, "probed": False,
                    "error": "普通用户模式未探测内核组件，不影响本地扫描。"}
        now = time.monotonic()
        cached_at, cached = self._r0_cache
        if cached and now - cached_at < 3.0:
            return dict(cached)
        try:
            from ..r0.client import _probe_connection, open_control, readiness_error

            # Probe on the same handle as the mode readback. Do not combine a
            # cached version with the status of a potentially different driver.
            with open_control() as client:
                result = {**_probe_connection(client), "available": True}
                if result.get("callbacks"):
                    try:
                        snapshot = client.status()
                        error = readiness_error({**snapshot, "read_only": False})
                        if error:
                            raise ValueError(error)
                        result.update(snapshot)
                    except Exception as exc:  # noqa: BLE001
                        result.update(ready=False, error=f"{type(exc).__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001
            result = {"available": False, "error": f"{type(exc).__name__}: {exc}"}
        self._r0_cache = (now, dict(result))
        return result

    def scan_set_show_clean(self, enabled: bool = True) -> dict[str, Any]:
        """Toggle clean-result visibility and return buffered rows immediately."""
        self._scan_show_all = bool(enabled)
        if not enabled:
            return {"ok": True, "enabled": False, "count": 0, "results": []}
        with self._lock:
            rows = list(self._clean_results)
        return {"ok": True, "enabled": True, "count": len(rows),
                "results": [_result_payload(item) for item in rows]}

    # ------------------------------------------------------------ 默认引擎设置
    def _engine_settings_payload(self, config: Any, explicit: bool, enabled: list[str],
                                 default_keys: list[str], items: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "ok": True,
            "items": items,
            "enabled": enabled,
            "default": default_keys,
            "explicit": explicit,
            "config_file": str(config.source) if getattr(config, "source", None) else "",
        }

    def engine_settings(self) -> dict[str, Any]:
        """读取默认引擎开关（config.json 的 engines.enabled，未写入时给出当前生效集合）。"""
        try:
            from ..config import load_config
            from ..engines import (
                AVAILABLE_ENGINES,
                available_engine_keys,
                default_engine_keys,
                normalize_engine_selection,
            )

            config = load_config()
            raw = config.get("engines.enabled")
            default_keys = default_engine_keys()
            explicit = False
            source = getattr(config, "source", None)
            if source is not None:
                try:
                    import json as _json
                    from pathlib import Path as _Path

                    file_data = _json.loads(_Path(source).read_text(encoding="utf-8-sig"))
                    engines_data = file_data.get("engines") if isinstance(file_data, dict) else None
                    explicit = isinstance(engines_data, dict) and "enabled" in engines_data
                except Exception:  # noqa: BLE001 - 配置文件探测失败按未显式配置处理
                    explicit = False
            try:
                enabled = normalize_engine_selection(raw)
            except ValueError:
                enabled = list(default_keys)
            if not explicit and self.engine is not None:
                live = sorted(getattr(self.engine, "enabled_engines", set()) or set())
                keys = available_engine_keys()
                live_enabled = [k for k in keys if k in live]
                if live_enabled:
                    enabled = live_enabled
            enabled_set = set(enabled)
            items = [
                {
                    "key": str(meta.get("key")),
                    "display": str(meta.get("display") or meta.get("key")),
                    "note": str(meta.get("note") or ""),
                    "default": bool(meta.get("default")),
                    "enabled": str(meta.get("key")) in enabled_set,
                }
                for meta in AVAILABLE_ENGINES
            ]
            return self._engine_settings_payload(config, explicit, enabled, default_keys, items)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def engine_settings_save(self, enabled: Any = None) -> dict[str, Any]:
        """保存默认引擎开关到 config.json（engines.enabled），并重建扫描引擎实例。"""
        try:
            from ..config import load_config
            from ..engines import normalize_engine_selection

            if isinstance(enabled, str):
                tokens = [item.strip() for item in enabled.replace(";", ",").split(",") if item.strip()]
            else:
                tokens = [str(item).strip() for item in (enabled or []) if str(item).strip()]
            if not tokens:
                return {"ok": False, "error": "至少保留一个默认引擎"}
            picked: list[str] = []
            for token in tokens:
                try:
                    for key in normalize_engine_selection([token]):
                        if key not in picked:
                            picked.append(key)
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
            if not picked:
                return {"ok": False, "error": "至少保留一个默认引擎"}
            selection = normalize_engine_selection(picked)
            config = load_config()
            config.set("engines.enabled", list(selection))
            config.save()
            with self._lock:
                scanning = bool(self._progress.get("running"))
            rebuilt = False
            note = "默认引擎已保存并生效"
            if scanning:
                note = "默认引擎已保存；当前扫描结束后重建引擎实例时生效"
            else:
                try:
                    with self._engine_init_lock:
                        self.engine = _new_scan_engine(
                            config,
                            use_cnn="cnn" in selection,
                            use_yara="yara" in selection,
                            use_enzyme="enzyme" in selection,
                        )
                    rebuilt = True
                except Exception as exc:  # noqa: BLE001
                    note = f"配置已保存，但引擎重载失败（{type(exc).__name__}: {exc}），下次启动生效"
            result = self.engine_settings()
            if result.get("ok"):
                result.update({
                    "enabled": list(selection),
                    "saved": True,
                    "rebuilt": rebuilt,
                    "note": note,
                })
            return result
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_status(self) -> dict[str, Any]:
        admin = elevation_status()
        r0 = self._r0_status()
        with self._guard_stop_lock:
            guard = self._guard
            starting = self._guard_starting
            retry_stop = self._guard_stop_requested.is_set()
            wesp_stop_error = self._guard_wesp_stop_error
        try:
            defense_backend, defense_preset = self._defense_backend()
        except Exception:  # noqa: BLE001
            defense_backend, defense_preset = "wesp", "balanced"
        wesp_running = False
        wesp_os_below = False
        try:
            monitor = self._wesp_monitor
            if monitor is not None:
                monitor_state = monitor.status()
                wesp_running = bool(monitor_state.get("running"))
                wesp_os_below = bool(monitor_state.get("os_below_windows_11"))
            else:
                from ..wesp.probe import windows_below_11
                wesp_os_below = bool(windows_below_11())
        except Exception:  # noqa: BLE001
            wesp_running = False
        guard_running = bool(guard is not None and getattr(guard, "running", False))
        if defense_backend == "wesp":
            backend_effective = "wesp" if (guard_running and wesp_running) else "none"
        else:
            backend_effective = ("r0" if guard_running and self._r0_ready(r0)
                                 and self._guard_uses_r0(guard) else "none")
        web_state = {"ok": True, "starting": starting, "retry_stop": retry_stop,
                     "wesp_stop_error": wesp_stop_error, "admin": admin, "r0": r0,
                     "defense_backend": defense_backend, "defense_preset": defense_preset,
                     "defense_backend_effective": backend_effective,
                     "wesp_running": wesp_running,
                     "wesp_os_below_windows_11": wesp_os_below,
                     "wesp_os_supported": not wesp_os_below}
        try:
            ruleset = self._ruleset_for_status()
            audit = ruleset.audit() if ruleset is not None else None
        except Exception:  # noqa: BLE001 - 体检失败不影响主动防御状态返回
            audit = None

        def _with_health(payload: dict[str, Any]) -> dict[str, Any]:
            from ..guard.health import evaluate_guard_health

            payload["health"] = evaluate_guard_health(payload, audit)
            return payload

        if starting or retry_stop:
            lifecycle = guard.lifecycle_status() if guard is not None else {"running": False}
            return _with_health({**lifecycle, **web_state, "details_pending": True})
        if guard is None:
            return _with_health({**web_state, "running": False, "mode": "monitor",
                    "watch": {"file": False, "autostart": False, "process": False,
                              "memory": False},
                    "modules": {"file": False, "autostart": False, "process": False,
                                "memory": False,
                                "registry": False, "services": False, "tasks": False,
                                "hardening": False, "browser": False, "self": False},
                    "hardening": "alert", "ask": False,
                    "counts": {}, "events": 0, "dirs": [],
                    "memory": {"enabled": False, "sensitivity": "medium", "action": "record",
                               "quarantine_backup": True, "running": False, "scans": 0,
                               "findings": 0, "counts": {}, "backend": "unknown",
                               "kernel": {}, "fallback_reason": ""},
                    "prompts": {}, "performance": {}, "warnings": [],
                    "decoys": {"enabled": False, "count": 0, "files": [],
                               "note": "启动主动防御后可开启勒索诱饵。"}})
        return _with_health({**guard.status(), **web_state})

    def guard_decoys(self) -> dict[str, Any]:
        if self._guard is not None:
            return {"ok": True, **(self._guard.status().get("decoys") or {})}
        try:
            from ..guard.decoys import DecoyManager

            return {"ok": True, **DecoyManager().status()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_decoys_enable(self, count: int = 6) -> dict[str, Any]:
        if self._guard is None or not self._guard.running:
            return {"ok": False, "error": "请先启动主动防御"}
        try:
            result = self._guard.set_decoys(True, count)
            return result
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_decoys_disable(self) -> dict[str, Any]:
        if self._guard is None:
            return self.guard_decoys()
        try:
            return self._guard.set_decoys(False)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_decoys_repair(self) -> dict[str, Any]:
        if self._guard is None:
            return {"ok": False, "error": "请先启动主动防御"}
        try:
            return self._guard.repair_decoys()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cloudmirror_status(self) -> dict[str, Any]:
        """云镜 Pro：读取 VM 内 SandboxCatch agent 连接信息（只读）。"""
        try:
            from ..cloudmirror import load_cloudmirror

            return load_cloudmirror().info()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cloudmirror_discover(self) -> dict[str, Any]:
        """云镜 Pro：SCL-D/1 发现同网段 SandboxCatch agent（UDP 47101）。"""
        try:
            from ..cloudmirror import load_cloudmirror

            return load_cloudmirror().discover()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cloudmirror_connect(self, name: str = "", host: str = "", port: int = 0,
                            auto: bool = False) -> dict[str, Any]:
        """云镜 Pro：一键连接并保存 endpoint 到 config.json。"""
        try:
            from ..cloudmirror import load_cloudmirror

            return load_cloudmirror().connect(
                name=str(name or ""), host=str(host or ""), port=int(port or 0),
                auto=bool(auto), save=True,
            )
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _on_cloudmirror_event(self, event: dict[str, Any]) -> None:
        with self._lock:
            self._cloudmirror_events.append(dict(event or {}))

    def _cloudmirror_auto(self) -> Any:
        from ..cloudmirror.autopilot import CloudMirrorAutopilot

        with self._cloudmirror_lock:
            if self._cloudmirror_autopilot is None:
                self._cloudmirror_autopilot = CloudMirrorAutopilot(
                    on_event=self._on_cloudmirror_event,
                    hash_reload=self._reload_hashes)
                self._cloudmirror_autopilot.start()
            return self._cloudmirror_autopilot

    def _reload_hashes(self) -> None:
        if self.engine is not None:
            try:
                self.engine.reload_hashes()
            except Exception:  # noqa: BLE001
                pass

    def _auto_submit_path(self, path: str | Path, *, source: str, verdict: str,
                          score: float, sha256: str = "", reason: str = "") -> None:
        try:
            cfg = load_config()
            if not bool(cfg.get("cloudmirror.auto_submit", False)):
                return
            self._cloudmirror_auto().submit(
                str(path), source=source, scan_verdict=verdict,
                scan_score=float(score or 0.0), sha256=sha256, reason=reason)
        except Exception as exc:  # noqa: BLE001 - 自动送检失败不影响扫描
            log.debug("云镜自动送检失败: %s", exc)

    def _on_r0_result(self, entry: dict[str, Any]) -> None:
        """R0 文件事件回调：可疑/恶意文件进入云镜自动送检队列。"""
        if not isinstance(entry, dict) or entry.get("trusted"):
            return
        verdict = str(entry.get("verdict") or "").lower()
        if verdict not in THREAT_VERDICTS:
            return
        self._auto_submit_path(
            str(entry.get("path") or ""), source="r0", verdict=verdict,
            score=float(entry.get("score") or 0.0),
            sha256=str(entry.get("sha256") or ""), reason="R0 文件事件")

    def cloudmirror_scan(self, path: str, dynamic: bool = False) -> dict[str, Any]:
        """云镜 Pro：手动分析并写入任务中心；动态执行需显式允许。"""
        try:
            if dynamic:
                from ..cloudmirror import load_cloudmirror

                return load_cloudmirror().scan_file(str(path), dynamic=True).to_dict()
            outcome = self._cloudmirror_auto().scan_now(
                str(path), source="manual", reason="GUI 手动分析")
            payload = dict(outcome.get("result") or {})
            if not payload:
                return {"status": "error", "error": outcome.get("error") or "云镜任务失败"}
            record = outcome.get("record") or {}
            payload["actions"] = list(record.get("actions") or [])
            payload["task_id"] = str(record.get("id") or "")
            return payload
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}

    def cloudmirror_report(self, job_id: str, fmt: str = "json") -> dict[str, Any]:
        try:
            from ..cloudmirror import load_cloudmirror

            return load_cloudmirror().fetch_report(str(job_id), fmt=str(fmt))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 云镜任务中心
    def cloudmirror_jobs(self, limit: int = 50) -> dict[str, Any]:
        try:
            auto = self._cloudmirror_auto()
            return {"ok": True, "jobs": auto.jobs(int(limit)), "status": auto.status()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "jobs": []}

    def cloudmirror_job(self, job_id: str) -> dict[str, Any]:
        try:
            record = self._cloudmirror_auto().job(str(job_id))
            if record is None:
                return {"ok": False, "error": "未知云镜任务"}
            return {"ok": True, "job": record}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cloudmirror_job_cancel(self, job_id: str) -> dict[str, Any]:
        try:
            return self._cloudmirror_auto().cancel(str(job_id))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cloudmirror_job_retry(self, job_id: str) -> dict[str, Any]:
        try:
            return self._cloudmirror_auto().retry(str(job_id))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cloudmirror_jobs_clear(self) -> dict[str, Any]:
        try:
            removed = self._cloudmirror_auto().clear()
            return {"ok": True, "removed": removed}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cloudmirror_batch(self, paths: list[str] | None = None) -> dict[str, Any]:
        try:
            candidates = [str(item) for item in (paths or []) if str(item).strip()]
            candidates = [item for item in candidates if Path(item).is_file()]
            if not candidates:
                return {"ok": False, "error": "没有有效文件", "accepted": 0}
            return self._cloudmirror_auto().submit_many(candidates, source="batch")
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cloudmirror_batch_current(self) -> dict[str, Any]:
        """把当前扫描结果里的威胁批量送进云镜（最多 50 个）。"""
        with self._lock:
            results = list(self._results)
        paths: list[str] = []
        for result in results:
            verdict = getattr(getattr(result, "verdict", None), "value", "error")
            if verdict in THREAT_VERDICTS and Path(str(result.path)).is_file():
                paths.append(str(result.path))
        if not paths:
            return {"ok": False, "error": "当前结果里没有可送检的威胁文件", "accepted": 0}
        return self.cloudmirror_batch(paths[:50])

    def pick_files(self) -> list[str]:
        """兼容旧接口：核心进程不再创建文件选择框，始终返回空列表。"""
        log.warning("核心进程拒绝创建原生文件选择框；请通过桌面宿主界面选择")
        return []

    def cloudmirror_autopilot_status(self) -> dict[str, Any]:
        try:
            return self._cloudmirror_auto().status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def poll_cloudmirror_events(self) -> dict[str, Any]:
        with self._lock:
            events = list(self._cloudmirror_events)
            self._cloudmirror_events.clear()
        return {"ok": True, "events": events}

    def cloudmirror_set_autopilot(self, settings: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            return self._cloudmirror_auto().update_settings(**(settings or {}))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cloudmirror_network_blocks(self) -> dict[str, Any]:
        """云镜网络遏制：列出 DreamAV 记录的公网 IP 封禁。"""
        try:
            return self._cloudmirror_auto().network_blocks()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "count": 0, "entries": [],
                    "error": f"{type(exc).__name__}: {exc}"}

    def cloudmirror_block_network(self, addresses: list[str] | str | None = None,
                                  reason: str = "GUI 手动封禁") -> dict[str, Any]:
        """手动封禁明确给出的公网 IP；域名不会在这里被解析。"""
        try:
            values = [addresses] if isinstance(addresses, str) else list(addresses or [])
            return self._cloudmirror_auto().block_network(values, reason=str(reason))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cloudmirror_unblock_network(self, address: str) -> dict[str, Any]:
        try:
            return self._cloudmirror_auto().unblock_network(str(address or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cloudmirror_clear_network_blocks(self) -> dict[str, Any]:
        try:
            return self._cloudmirror_auto().clear_network_blocks()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def shutdown_cloudmirror(self) -> None:
        with self._cloudmirror_lock:
            auto = self._cloudmirror_autopilot
        if auto is not None:
            try:
                auto.shutdown()
            except Exception as exc:  # noqa: BLE001
                log.warning("云镜自动任务停止失败: %s", exc)

    def _on_amsi_event(self, event: dict[str, Any]) -> None:
        """把 AMSI 阻断/错误写入 Guard 审计；只记录风险特征，不保存脚本正文。"""
        if str(event.get("action") or "") != "scan":
            return
        guard = self._guard
        if guard is None or not getattr(guard, "running", False):
            return
        status = int(event.get("status") or 0)
        name = str(event.get("name") or "")[:200]
        reason = str(event.get("reason") or "")[:300]
        score = float(event.get("score") or 0.0)
        cached = "（缓存命中）" if event.get("cached") else ""
        try:
            if status == 1:
                guard.record_external_event(
                    "process", "amsi_blocked", name, "malicious", score,
                    f"AMSI 脚本检测阻断{cached}：{reason}",
                    backend="amsi", severity="high", rule="amsi.script_behavior")
                observe = getattr(guard, "observe_external_signal", None)
                if callable(observe):
                    observe(
                        "amsi", "detected", name=name, path=name,
                        detail=f"AMSI 脚本检测阻断{cached}：{reason}",
                        severity="critical")
            elif status == 2:
                guard.record_external_event(
                    "process", "amsi_error", name, "error", score,
                    f"AMSI 扫描失败（未阻断）{cached}：{reason}",
                    backend="amsi", severity="low", rule="amsi.scan_error")
        except Exception:
            log.debug("AMSI 事件写入 Guard 审计失败", exc_info=True)

    def amsi_status(self) -> dict[str, Any]:
        with self._amsi_lock:
            broker = self._amsi_broker
            running = bool(broker is not None and broker.running)
        if broker is None:
            return {"ok": True, "running": False, "pipe": r"\\.\pipe\DreamAVAMSI",
                    "counts": {}, "note": "AMSI Provider 需要安装 amsi/ 下的 DLL 并启动 broker。"}
        return {"ok": True, "running": running, **broker.status()}

    def amsi_start(self, pipe: str = r"\\.\pipe\DreamAVAMSI") -> dict[str, Any]:
        try:
            from ..amsi import AmsiBroker, engine_scanner

            with self._amsi_lock:
                if self._amsi_broker is not None and self._amsi_broker.running:
                    return {"ok": True, **self._amsi_broker.status()}
                engine = self._guard_engine()
                try:
                    engine.scan_bytes(b"# DreamAV AMSI warmup\n",
                                      label="amsi://warmup", detached=True)
                except Exception:
                    pass
                broker = AmsiBroker(
                    str(pipe or r"\\.\pipe\DreamAVAMSI"),
                    scanner=engine_scanner(lambda: engine),
                    on_event=self._on_amsi_event)
                broker.start()
                self._amsi_broker = broker
            return {"ok": True, **broker.status()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def amsi_stop(self) -> dict[str, Any]:
        with self._amsi_lock:
            broker, self._amsi_broker = self._amsi_broker, None
        if broker is not None:
            try:
                broker.stop()
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        return {"ok": True, "running": False}

    def shutdown_amsi(self) -> None:
        with self._amsi_lock:
            broker, self._amsi_broker = self._amsi_broker, None
        if broker is not None:
            try:
                broker.stop()
            except Exception as exc:  # noqa: BLE001
                log.warning("AMSI broker 停止失败: %s", exc)

    def r0_system_protection_status(self) -> dict[str, Any]:
        """R0 句柄保护状态（只读；需要驱动设备可打开）。"""
        try:
            from ..r0.client import open_control

            with open_control() as client:
                return {"ok": True, **client.protection_status(),
                        "read_only": client.read_only}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def r0_boot_guard_status(self) -> dict[str, Any]:
        """R0 启动引导保护（MBR/GPT/启动扇区写拦截）状态。"""
        try:
            from ..r0.client import open_control

            with open_control() as client:
                return {"ok": True, **client.boot_guard_status(),
                        "read_only": client.read_only}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "available": False}

    def r0_set_boot_guard(self, mode: str = "monitor", protected_bytes: int = 0,
                          allow_pids: list[int] | None = None) -> dict[str, Any]:
        """开启/切换 R0 启动引导保护；block 模式会阻断非授权写入。"""
        try:
            from ..r0.client import R0Client

            with R0Client() as client:
                return {"ok": True, **client.set_boot_guard(
                    mode, protected_bytes=int(protected_bytes or 0),
                    allow_pids=allow_pids or ())}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "available": False}

    def r0_clear_boot_guard(self) -> dict[str, Any]:
        """关闭 R0 启动引导保护（恢复非授权写入放行）。"""
        try:
            from ..r0.client import R0Client

            with R0Client() as client:
                return {"ok": True, **client.clear_boot_guard()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "available": False}

    def r0_boot_guard_events(self, limit: int = 64) -> dict[str, Any]:
        """读取并移除 R0 启动引导保护事件（需要写权限句柄）。"""
        try:
            from ..r0.client import R0Client

            with R0Client() as client:
                items = client.drain_boot_events(max(0, min(int(limit), 256)))
            return {"ok": True, "items": items, "count": len(items)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "count": 0}

    def r0_clear_boot_guard_events(self) -> dict[str, Any]:
        try:
            from ..r0.client import R0Client

            with R0Client() as client:
                client.clear_boot_events()
            return {"ok": True}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def r0_protect_self(self, action: str = "enable") -> dict[str, Any]:
        """用 R0 对象回调保护 DreamAV 自身进程；关闭只切 mode，不清空其他目标。"""
        try:
            from ..r0.client import R0Client
            from ..r0.system_protection import protect_self

            choice = str(action or "enable").lower()
            if choice not in ("enable", "disable"):
                return {"ok": False, "error": "action 只能是 enable/disable"}
            with R0Client() as client:
                return protect_self(client, enable=choice == "enable")
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def r0_protect_system_processes(self, action: str = "enable",
                                    names: list[str] | None = None,
                                    clear: bool = False) -> dict[str, Any]:
        """登记 System32 下的 LSASS 等关键进程；需要管理员权限和已加载的 R0 驱动。"""
        try:
            from ..r0.client import R0Client
            from ..r0.system_protection import protect_system_processes

            choice = str(action or "enable").lower()
            if choice not in ("enable", "disable", "status"):
                return {"ok": False, "error": "action 只能是 enable/disable/status"}
            with R0Client() as client:
                if choice == "status":
                    return {"ok": True, **client.protection_status()}
                result = protect_system_processes(
                    client, names=names, enable=choice == "enable", clear=bool(clear))
            result["action"] = choice
            return result
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def r0_file_status(self) -> dict[str, Any]:
        with self._r0_file_lock:
            broker = self._r0_file_broker
            starting = self._r0_file_starting
            stopping = self._r0_file_stopping
            last_error = self._r0_file_last_error
        if broker is None:
            return {"ok": True, "running": False, "starting": starting,
                    "stopping": stopping, "stop_in_progress": stopping,
                    "stop_available": False,
                    "gate_requested": False, "connected": False, "selected_protected_root": "",
                    "last_error": last_error, "filter": self._filter_status(), "events": []}
        status = broker.status()
        broker_stopping = bool(status.get("stopping"))
        return {"ok": True, **status, "starting": starting,
                "stopping": stopping or broker_stopping,
                "stop_in_progress": stopping,
                "stop_available": not starting and not stopping and
                bool(status.get("stop_available")),
                "last_error": last_error or status.get("last_error"),
                "filter": self._filter_status(),
                "events": status.get("recent_events", [])[-50:]}

    @staticmethod
    def _filter_status() -> dict[str, Any]:
        try:
            from ..r0.filter_client import filter_status
            return filter_status()
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "error": f"{type(exc).__name__}: {exc}"}

    def r0_file_start(self) -> dict[str, Any]:
        from ..r0.file_broker import FileScanBroker, default_engine

        with self._r0_file_lock:
            if self._r0_file_closing:
                return {"ok": False, "error": "本地服务正在关闭"}
            if self._r0_file_starting or self._r0_file_stopping:
                return {"ok": False, "error": "R0 broker 正在启停"}
            if self._r0_file_broker is not None:
                previous_status = self._r0_file_broker.status()
                if previous_status.get("stopping"):
                    return {"ok": False, "error": "R0 broker 仍在停止中",
                            "status": self.r0_file_status()}
                if self._r0_file_broker.running:
                    return {"ok": True, "status": self.r0_file_status()}
                return {"ok": False, "error": "上次停止未完成，请先重试停止",
                        "status": self.r0_file_status()}
            broker = FileScanBroker(default_engine, gate=False, fail_closed=False,
                                    on_result=self._on_r0_result)
            self._r0_file_starting = True
            self._r0_file_last_error = ""
            self._r0_file_broker = broker
        try:
            result = broker.start()
            if not result.get("ok"):
                with self._r0_file_lock:
                    self._r0_file_last_error = str(result.get("error") or "R0 broker 启动失败")
                broker.stop()
            return {**result, "status": broker.status()}
        except Exception as exc:  # noqa: BLE001
            error = f"{type(exc).__name__}: {exc}"
            with self._r0_file_lock:
                self._r0_file_last_error = error
            broker.stop()
            return {"ok": False, "error": error, "status": broker.status()}
        finally:
            with self._r0_file_lock:
                self._r0_file_starting = False
                closing = self._r0_file_closing
                if not broker.running and not broker.status().get("stop_available"):
                    self._r0_file_broker = None
            if closing:
                self.shutdown_r0_file()

    def r0_file_set_gate(self, enabled: bool) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            return {"ok": False, "error": "执行门控开关应为布尔值"}
        with self._r0_file_lock:
            if self._r0_file_closing or self._r0_file_starting or self._r0_file_stopping:
                return {"ok": False, "error": "R0 broker 正在启停"}
            broker = self._r0_file_broker
        if broker is None or not broker.running:
            return {"ok": False, "error": "请先启动 R0 broker"}
        result = broker.set_gate(enabled)
        return {**result, "status": self.r0_file_status()}

    def r0_file_set_protected_root(self, enabled: bool | str) -> dict[str, Any]:
        """启用目录保护时由界面传入已选目录路径；核心进程绝不自行弹选择框。"""
        with self._r0_file_lock:
            if self._r0_file_closing or self._r0_file_starting or self._r0_file_stopping:
                return {"ok": False, "error": "R0 broker 正在启停"}
            broker = self._r0_file_broker
        if broker is None or not broker.running:
            return {"ok": False, "error": "请先启动并连接 R0 broker"}

        def choose_path() -> str:
            raw = str(enabled or "").strip().strip('"')
            if not raw:
                return ""
            path = Path(raw).expanduser()
            if not path.is_absolute():
                return ""
            try:
                path = path.resolve()
            except OSError:
                return ""
            return str(path) if path.is_dir() else ""

        if enabled is True or str(enabled).strip().lower() in ("true", "1", "enable"):
            return {"ok": False,
                    "error": "核心进程不提供目录选择框；请从桌面界面选择受保护目录"}
        if enabled and not isinstance(enabled, bool):
            selected = choose_path()
            if not selected:
                return {"ok": False, "error": "受保护目录不存在或不是有效路径"}
            return broker.set_protected_root(selected)
        return broker.set_protected_root(None)

    def shutdown_r0_file(self) -> None:
        with self._r0_file_lock:
            self._r0_file_closing = True
            if self._r0_file_starting or self._r0_file_stopping:
                return
            if self._r0_file_broker is None:
                return
        result = self.r0_file_stop()
        if not result.get("ok") or result.get("warning"):
            log.warning("无法确认 R0 策略已清除: %s", result.get("error") or result.get("warning"))

    def r0_file_stop(self) -> dict[str, Any]:
        with self._r0_file_lock:
            if self._r0_file_starting or self._r0_file_stopping:
                return {"ok": False, "error": "R0 broker 正在启停",
                        "status": self.r0_file_status()}
            broker = self._r0_file_broker
            if broker is None:
                return {"ok": True, "status": self.r0_file_status()}
            self._r0_file_stopping = True
        try:
            result = broker.stop()
            with self._r0_file_lock:
                if result.get("ok"):
                    self._r0_file_last_error = str(result.get("warning") or "")
                    if self._r0_file_broker is broker:
                        self._r0_file_broker = None
                else:
                    self._r0_file_last_error = str(result.get("error") or "R0 broker 停止失败")
            result["status"] = broker.status() if not result.get("ok") else self.r0_file_status()
            return result
        finally:
            with self._r0_file_lock:
                self._r0_file_stopping = False

    def r0_file_events(self, limit: int = 100) -> dict[str, Any]:
        with self._r0_file_lock:
            broker = self._r0_file_broker
        if broker is None:
            return {"ok": True, "events": []}
        status = broker.status()
        count = max(0, int(limit))
        return {"ok": True, "events": status.get("recent_events", [])[-count:] if count else []}

    def guard_events(self, limit: int = 100) -> dict[str, Any]:
        if self._guard is None:
            return {"ok": True, "events": []}
        return {"ok": True, "events": self._guard.events(int(limit))}

    def guard_clear_events(self) -> dict[str, Any]:
        if self._guard is None:
            return {"ok": True}
        return self._guard.clear_events()

    def guard_prompts(self) -> dict[str, Any]:
        if self._guard is None:
            return {"ok": True, "prompts": []}
        return {"ok": True, "prompts": self._guard.prompts()}

    def guard_decide(self, prompt_id: str, action: str, remember: bool = False) -> dict[str, Any]:
        if self._guard is None:
            return {"ok": False, "error": "主动防御未启动"}
        try:
            return self._guard.decide_prompt(str(prompt_id), str(action), bool(remember))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_prompt_decisions(self) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": True, "decisions": []}
        try:
            return {"ok": True, "decisions": guard.api_prompt_decisions()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "decisions": []}

    def guard_forget_prompt_decision(self, key: str = "") -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御未启动"}
        try:
            return guard.forget_api_prompt_decision(str(key))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_clear_prompt_decisions(self) -> dict[str, Any]:
        guard = self._guard
        if guard is None:
            return {"ok": True, "removed": 0}
        try:
            return guard.clear_api_prompt_decisions()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _guard_for_rules(self) -> Any:
        if self._guard is not None:
            return self._guard
        from ..guard import Guard

        return Guard({}, rules=self._ruleset())

    def guard_rules(self) -> dict[str, Any]:
        guard = self._guard_for_rules()
        try:
            return {"ok": True, **guard.rules_view()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rules_search(self, query: str = "", target: str = "", severity: str = "",
                           source: str = "", category: str = "", enabled: Any = None,
                           layer: str = "", limit: int = 200) -> dict[str, Any]:
        self._guard_for_rules()
        try:
            enabled_filter: bool | None
            if enabled is None or enabled == "":
                enabled_filter = None
            elif isinstance(enabled, bool):
                enabled_filter = enabled
            else:
                enabled_filter = str(enabled).strip().lower() in ("1", "true", "yes", "on")
            rows = self._ruleset().search_rules(
                query=query, target=target, severity=severity, source=source,
                category=category, enabled=enabled_filter, layer=layer, limit=limit,
            )
            return {"ok": True, "count": len(rows), "rules": [rule.to_dict() for rule in rows],
                    "warnings": self._ruleset().warnings}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_pack_export(self) -> dict[str, Any]:
        try:
            return {"ok": True, "pack": self._ruleset().export_pack()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_pack_preview(self, pack: Any = None) -> dict[str, Any]:
        try:
            data, error = self._ruleset().preview_pack(pack)
            if error:
                return {"ok": False, "error": error}
            return {"ok": True, **data}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_pack_import(self, pack: Any = None, apply: bool = False) -> dict[str, Any]:
        if not apply:
            return self.guard_rule_pack_preview(pack)
        with self._guard_lock:
            try:
                return self._guard_for_rules().import_rule_pack(pack)
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_rule_add(self, name: str, target: str, pattern: str, action: str,
                       severity: str = "medium", note: str = "", layer: str = "") -> dict[str, Any]:
        with self._guard_lock:
            return self._guard_for_rules().add_rule(name, target, pattern, action,
                                                    severity, note, layer)

    def guard_rule_remove(self, rule_id: str) -> dict[str, Any]:
        with self._guard_lock:
            return self._guard_for_rules().remove_rule(str(rule_id))

    def guard_rule_toggle(self, rule_id: str, enabled: bool = True) -> dict[str, Any]:
        with self._guard_lock:
            return self._guard_for_rules().set_rule_enabled(str(rule_id), bool(enabled))

    def guard_rule_reload(self) -> dict[str, Any]:
        with self._guard_lock:
            return self._guard_for_rules().reload_rules()

    def guard_rule_test(self, target: str, sample: str) -> dict[str, Any]:
        guard = self._guard_for_rules()
        try:
            return {"ok": True, **guard.test_rule(str(target), str(sample))}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def guard_protected_add(self, kind: str, path: str, action: str = "restore") -> dict[str, Any]:
        with self._guard_lock:
            return self._guard_for_rules().add_protected(kind, path, action)

    def guard_protected_remove(self, resource_id: str) -> dict[str, Any]:
        with self._guard_lock:
            return self._guard_for_rules().remove_protected(str(resource_id))

    # ------------------------------------------------------------ 本地深入分析
    def deep_capabilities(self) -> dict[str, Any]:
        """告诉界面本地「沙箱式」分析能不能跑（不执行样本，只做指令级模拟）。"""
        import importlib.util

        deps = {name: importlib.util.find_spec(name) is not None for name in ("unicorn", "capstone")}
        return {
            "ok": True,
            "available": all(deps.values()),
            "deps": deps,
            "default_seconds": 8.0,
            "note": "本地指令级模拟（不执行样本）；真机隔离请用 SandboxCatch 沙箱。",
        }

    def deep_start(self, path: str, seconds: float = 8.0) -> dict[str, Any]:
        """用户主动触发：对一个文件做静态画像 + 隔离行为模拟。

        行为来自 unicorn 指令级模拟，**不执行样本**；真正隔离执行请走
        SandboxCatch MCP（mcp_* 接口）。任务在后台线程跑，前端用 deep_poll 取结果。
        """
        import uuid

        target = Path(str(path))
        if not target.is_file():
            return {"ok": False, "error": f"文件不存在或不可读: {target}"}
        try:
            seconds = min(120.0, max(1.0, float(seconds)))
        except (TypeError, ValueError):
            seconds = 8.0
        job_id = uuid.uuid4().hex[:12]
        with self._deep_lock:
            while len(self._deep_jobs) >= 30:  # 只留最近 30 条，避免长跑进程无限增长
                self._deep_jobs.pop(next(iter(self._deep_jobs)))
            self._deep_jobs[job_id] = {
                "job_id": job_id, "state": "running", "path": str(target.resolve()),
                "started": time.time(), "seconds": seconds, "report": None, "error": "",
            }
        threading.Thread(target=self._run_deep, args=(job_id, target, seconds), daemon=True).start()
        return {"ok": True, "job_id": job_id}

    def _run_deep(self, job_id: str, target: Path, seconds: float) -> None:
        report: dict[str, Any] | None = None
        try:
            from ..scan.deep import analyze_file

            report = analyze_file(
                target, seconds=seconds,
                extra_budget={"max_insns": 12_000_000, "max_api_calls": 2000},
            )
            # 把本次会话已有的扫描判定并进来，前端不必自己再对照
            for result in self._results:
                if result.path == str(target) or (report.get("sha256") and result.sha256 == report.get("sha256")):
                    report["scan"] = {
                        "verdict": result.verdict.value, "score": result.score,
                        "detection": result.detection, "cached": bool(result.cached),
                    }
                    break
            state = "done" if report.get("ok") else "error"
            error = "" if report.get("ok") else str(report.get("error") or "分析失败")
        except Exception as exc:  # noqa: BLE001 - 后台任务失败也要回给界面
            state, error = "error", f"{type(exc).__name__}: {exc}"
        with self._deep_lock:
            entry = self._deep_jobs.get(job_id)
            if entry is not None:
                entry.update(state=state, error=error, report=report, finished=time.time())

    def deep_poll(self, job_id: str) -> dict[str, Any]:
        with self._deep_lock:
            entry = self._deep_jobs.get(str(job_id))
            if entry is None:
                return {"ok": False, "error": "未知的分析任务（可能已过期）"}
            return {"ok": True, "job": json.loads(json.dumps(entry, ensure_ascii=False, default=str))}

    # ------------------------------------------------------------ 隔离 / 信任
    def quarantine_add(self, hashes: list[str]) -> dict[str, Any]:
        """按 SHA256 把本次扫描命中的文件加入隔离区。"""
        if not self._results:
            return {"ok": False, "error": "没有扫描结果"}
        q = Quarantine(PROJECT_ROOT / "data" / "quarantine")
        wanted = set(hashes or [])
        added, failed = 0, []
        for result in self._results:
            if result.sha256 not in wanted:
                continue
            if not Path(result.path).is_file():
                failed.append(f"{result.path}: 文件不存在")
                continue
            try:
                q.add(result.path, result.sha256, result.verdict.value, result.score, result.reasons)
                added += 1
            except (OSError, ValueError) as exc:
                failed.append(f"{result.path}: {exc}")
            except Exception as exc:  # noqa: BLE001 - 单条失败不影响其余条目
                failed.append(f"{result.path}: {type(exc).__name__}: {exc}")
        return {"ok": True, "added": added, "failed": failed[:10]}

    def quarantine_list(self) -> list[dict[str, Any]]:
        q = Quarantine(PROJECT_ROOT / "data" / "quarantine")
        return q.list_entries()

    def quarantine_migrate_pq(self) -> dict[str, Any]:
        """把旧 XOR 隔离条目升级为后量子混合加密（幂等）。"""
        try:
            q = Quarantine(PROJECT_ROOT / "data" / "quarantine")
            return q.migrate_pq()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def quarantine_verify(self, sha256: str = "") -> dict[str, Any]:
        """校验单条或整个隔离区的密文、元数据与解密后内容哈希（只读）。"""
        try:
            q = Quarantine(PROJECT_ROOT / "data" / "quarantine")
            if str(sha256 or "").strip():
                return q.verify_entry(str(sha256))
            return q.verify_all()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "checked": 0, "valid": 0, "failed": [], "failed_count": 0}

    def quarantine_restore(self, hashes: list[str],
                           overwrite: bool = False) -> dict[str, Any]:
        q = Quarantine(PROJECT_ROOT / "data" / "quarantine")
        ok, failed = 0, []
        for sha in hashes or []:
            label = str(sha or "")[:12]
            try:
                q.restore(sha, overwrite=bool(overwrite))
                ok += 1
            except Exception as exc:  # noqa: BLE001
                failed.append(f"{label}: {exc}")
        return {"ok": not failed, "restored": ok, "failed": failed,
                "failed_count": len(failed)}

    def quarantine_delete(self, hashes: list[str]) -> dict[str, Any]:
        q = Quarantine(PROJECT_ROOT / "data" / "quarantine")
        ok = sum(1 for sha in hashes or [] if q.remove(sha))
        return {"ok": True, "removed": ok}

    def trust_list(self) -> list[str]:
        from ..rules.hashes import HashFilter
        from ..trust.store import TrustStore

        store = TrustStore()
        store.import_legacy()
        legacy = HashFilter.from_files().whitelist
        return sorted(set(store.hashes) | legacy)

    def trust_entries(self) -> dict[str, Any]:
        from ..trust.store import TrustStore

        store = TrustStore()
        store.import_legacy()
        return {"ok": True, "count": len(store.hashes),
                "entries": store.list_entries(1000),
                "path": str(store.path)}

    def trust_add(self, hashes: list[str], ttl_hours: Any = 0, note: str = "") -> dict[str, Any]:
        from ..rules.hashes import HashFilter
        from ..trust.store import TrustStore

        store = TrustStore()
        errors: list[str] = []
        added: list[str] = []
        for sha in hashes or []:
            entry, error = store.add_hash(sha, source="user")
            if entry is None:
                errors.append(f"{sha}: {error}")
            else:
                added.append(entry.sha256)
        # 保留旧 HashFilter 兼容路径；store.save 已经同步了 legacy 文件，
        # 这里再确保外部手工维护的旧格式文件也被合并。
        filters = HashFilter.from_files()
        for sha in store.hashes:
            filters.add_white(sha)
        filters.save()
        if self.engine is not None:
            try:
                self.engine.reload_hashes()
            except Exception:
                pass
        meta = self._trust_meta_apply(store, added, ttl_hours=ttl_hours, note=note)
        return {"ok": not errors, "count": len(store.hashes), "errors": errors, "meta": meta}

    def trust_remove(self, hashes: list[str]) -> dict[str, Any]:
        from ..rules.hashes import HashFilter
        from ..trust.store import TrustStore

        store = TrustStore()
        errors: list[str] = []
        for sha in hashes or []:
            ok, error = store.remove_hash(sha)
            if not ok and error != "条目不存在":
                errors.append(f"{sha}: {error}")
        filters = HashFilter.from_files()
        for sha in hashes or []:
            filters.whitelist.discard(str(sha).strip().lower())
        filters.save()
        if self.engine is not None:
            try:
                self.engine.reload_hashes()
            except Exception:
                pass
        try:
            from . import ops

            meta_dir = Path(store.path).parent.parent
            meta = ops.trust_meta_load(meta_dir)
            for sha in hashes or []:
                meta.pop(str(sha).strip().lower(), None)
            ops.trust_meta_save(meta_dir, meta)
        except Exception:
            pass
        return {"ok": not errors, "count": len(store.hashes), "errors": errors}

    def trust_add_file(self, path: str = "", ttl_hours: Any = 0, note: str = "") -> dict[str, Any]:
        """信任指定文件；路径由降权桌面宿主的选择框传入，核心进程不创建界面。"""
        raw = str(path or "").strip().strip('"')
        if not raw:
            return {"ok": False,
                    "error": "系统选择框只由桌面宿主提供；请从桌面界面选择要信任的文件"}
        candidate = Path(raw).expanduser()
        if not candidate.is_absolute():
            return {"ok": False, "error": "请传入完整的文件路径"}
        try:
            chosen = str(candidate.resolve(strict=True))
        except OSError:
            return {"ok": False, "error": "文件不存在"}
        if not Path(chosen).is_file():
            return {"ok": False, "error": "请选择单个文件"}
        from ..trust.store import TrustStore

        store = TrustStore()
        entry, error = store.add_file(chosen, source="user")
        if entry is None:
            return {"ok": False, "error": error}
        from ..rules.hashes import HashFilter

        filters = HashFilter.from_files()
        filters.add_white(entry.sha256)
        filters.save()
        if self.engine is not None:
            try:
                self.engine.reload_hashes()
            except Exception:
                pass
        meta = self._trust_meta_apply(store, [entry.sha256], ttl_hours=ttl_hours,
                                      note=note, kind="file")
        return {"ok": True, "sha256": entry.sha256, "path": chosen,
                "entry": entry.to_dict(), "meta": meta[0] if meta else {}}

    def trust_add_path(self, path: str = "", ttl_hours: Any = 0, note: str = "") -> dict[str, Any]:
        """信任单个文件（按内容 SHA256）或整个目录（路径豁免，跳过手动/定时扫描）。"""
        raw = str(path or "").strip().strip('"').strip("'")
        if not raw:
            return {"ok": False, "error": "请填写或选择要信任的文件 / 目录路径"}
        candidate = Path(raw).expanduser()
        if not candidate.is_absolute():
            return {"ok": False, "error": "请传入完整的绝对路径"}
        try:
            chosen = candidate.resolve(strict=True)
        except OSError:
            return {"ok": False, "error": "路径不存在"}
        if chosen.is_dir():
            from ..scan import exclusions

            try:
                item = exclusions.add(str(chosen))
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "kind": "dir", "path": item.get("path", str(chosen)),
                    "item": item, "count": len(exclusions.list_items())}
        if chosen.is_file():
            result = self.trust_add_file(str(chosen), ttl_hours=ttl_hours, note=note)
            if isinstance(result, dict):
                result["kind"] = "file"
                result["path"] = result.get("path") or str(chosen)
            return result
        return {"ok": False, "error": "仅支持单个文件或目录"}

    def trust_remove_paths(self, ids: list[str]) -> dict[str, Any]:
        """移除信任区里的目录 / 文件路径豁免条目。"""
        from ..scan import exclusions

        removed = 0
        errors: list[str] = []
        for item_id in ids or []:
            key = str(item_id or "").strip()
            if not key:
                continue
            try:
                if exclusions.remove(key):
                    removed += 1
                else:
                    errors.append(f"{key}: 条目不存在")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{key}: {exc}")
        return {"ok": not errors, "removed": removed, "errors": errors}

    # ------------------------------------------------------------ 日志 / 报告
    def _timeline(self) -> Any:
        with self._guard_lock:
            if self._timeline_store is None:
                from .timeline import TimelineStore

                self._timeline_store = TimelineStore(DATA_DIR / "events" / "timeline.sqlite3")
            return self._timeline_store

    def _sync_guard_audit_log(self, store: Any) -> int:
        """把 Guard 持久化的 guard.jsonl 增量补进时间线，重启后仍能追溯历史威胁。"""
        guard = self._guard
        raw_path = None
        if guard is not None:
            audit = getattr(guard, "audit", None)
            raw_path = getattr(audit, "path", None)
        root_data = (self.root / "data") if getattr(self, "root", None) else DATA_DIR
        log_path = Path(raw_path) if raw_path else (root_data / "logs" / "guard.jsonl")
        try:
            if not log_path.is_file():
                return 0
            size = log_path.stat().st_size
        except OSError:
            return 0
        state = self._guard_log_sync
        offset = int(state.get("offset") or 0)
        if state.get("path") != str(log_path) or offset > size:
            offset = 0
        max_bytes = 4 * 1024 * 1024
        if offset == 0 and size > max_bytes:
            offset = size - max_bytes  # 首次只回溯最近 4MB，避免旧日志拖慢打开面板
        added, new_offset = store.sync_jsonl(log_path, source="guard", offset=offset,
                                             max_bytes=max_bytes)
        state.update({"path": str(log_path), "offset": new_offset, "size": size})
        return added

    def _sync_timeline_sources(self, store: Any) -> list[str]:
        errors: list[str] = []
        try:
            if self._guard is not None:
                store.sync_guard(self._guard.events(500))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Guard: {type(exc).__name__}: {exc}")
        try:
            self._sync_guard_audit_log(store)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"GuardLog: {type(exc).__name__}: {exc}")
        try:
            if self._wesp_monitor is not None:
                store.sync_wesp(self._wesp_monitor.events(500))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"WESP: {type(exc).__name__}: {exc}")
        try:
            scan_events = []
            for result in list(self._results):
                verdict = getattr(getattr(result, "verdict", None), "value", "error")
                scan_path = str(getattr(result, "path", ""))
                detection = str(getattr(result, "detection", "") or "")
                reasons = [str(item) for item in (getattr(result, "reasons", None) or [])][:6]
                scan_events.append({
                    "ts": time.time(), "kind": "scan", "action": "observed",
                    "fingerprint": f"scan|{scan_path}|{verdict}|"
                                   f"{getattr(result, 'sha256', '')}|{getattr(result, 'size', 0)}",
                    "path": scan_path,
                    "verdict": verdict,
                    "severity": "high" if verdict in ("malicious", "suspicious") else "info",
                    "rule": "scan.result",
                    "detection": detection,
                    "reasons": reasons,
                    "score": float(getattr(result, "score", 0) or 0),
                    "detail": f"{verdict} · score {float(getattr(result, 'score', 0) or 0):.4f}",
                })
            store.sync_scan(scan_events)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Scan: {type(exc).__name__}: {exc}")
        return errors

    def _trace_engine_for(self, store: Any) -> Any:
        from .trace import ThreatTraceEngine

        root_data = (self.root / "data") if getattr(self, "root", None) else DATA_DIR
        state_path = Path(root_data) / "events" / "trace_state.json"
        with self._guard_lock:
            existing = self._trace_engine
            if (existing is None or getattr(existing, "store", None) is not store
                    or getattr(existing, "state_path", None) != state_path):
                existing = ThreatTraceEngine(store, state_path=state_path)
                self._trace_engine = existing
            return existing

    def _trace_telemetry_status(self) -> dict[str, Any]:
        """诚实披露遥测能力：官方内核 ETW-TI 不可用时，界面明确标注来源。"""
        etw_ti_enabled = False
        try:
            guard = self._guard
            if guard is not None:
                etw_ti_enabled = bool(getattr(guard, "etw_ti", False))
        except Exception:  # noqa: BLE001
            etw_ti_enabled = False
        caps: dict[str, Any] = {}
        try:
            from .. import etw

            caps = etw.capabilities()
        except Exception as exc:  # noqa: BLE001
            caps = {"reason": f"{type(exc).__name__}: {exc}"}
        official = bool(caps.get("etw_ti"))
        experimental = bool(caps.get("etw_ti_experimental"))
        active = bool(official or (experimental and etw_ti_enabled))
        if active:
            label = "内核 ETW-TI 已启用"
        elif experimental:
            label = "内核 ETW-TI 实验性可用（未开启，演示遥测将标注样本自报）"
        else:
            label = "无内核 ETW-TI，遥测按来源标注（演示样本为自报）"
        return {
            "etw_ti_official": official,
            "etw_ti_experimental": experimental,
            "etw_ti_enabled": etw_ti_enabled,
            "etw_ti_active": active,
            "label": label,
            "reason": str(caps.get("reason") or ""),
        }

    def threat_trace_list(self, limit: int = 80, query: str = "", decision: str = "",
                          severity: str = "", range_key: str = "all",
                          include_ignored: bool = False, sort: str = "newest",
                          status_key: str = "all") -> dict[str, Any]:
        """威胁溯源列表：把本机日志聚合成威胁案件（支持筛选、排序与处置状态）。只读。"""
        try:
            store = self._timeline()
            errors = self._sync_timeline_sources(store)
            engine = self._trace_engine_for(store)
            data = engine.list(limit=limit, query=query, decision=decision,
                               severity=severity, range_key=range_key,
                               include_ignored=bool(include_ignored), sort=sort,
                               status_key=status_key)
            return {"ok": True, **data, "telemetry": self._trace_telemetry_status(),
                    "errors": errors}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def threat_trace_detail(self, trace_id: str = "") -> dict[str, Any]:
        """单个威胁的操作时间线、攻击链节点/连边与节点详情数据。只读。"""
        try:
            store = self._timeline()
            errors = self._sync_timeline_sources(store)
            engine = self._trace_engine_for(store)
            trace = engine.detail(str(trace_id or ""))
            if trace is None:
                return {"ok": False, "error": "未找到该威胁溯源记录（可能已被清空或时间线已更新）",
                        "errors": errors}
            return {"ok": True, "trace": trace, "telemetry": self._trace_telemetry_status(),
                    "errors": errors}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def threat_trace_export(self, trace_id: str = "", fmt: str = "json",
                            include_commands: Any = True) -> dict[str, Any]:
        """导出攻击链/时间线到 data/reports/traces（json / csv / html / svg / png）。"""
        try:
            store = self._timeline()
            self._sync_timeline_sources(store)
            engine = self._trace_engine_for(store)
            root_data = (self.root / "data") if getattr(self, "root", None) else DATA_DIR
            out_dir = Path(root_data) / "reports" / "traces"
            include = include_commands if isinstance(include_commands, bool) else \
                str(include_commands).strip().lower() not in ("0", "false", "no", "off", "")
            result = engine.export(str(trace_id or ""), str(fmt or "json"),
                                   out_dir=out_dir, include_commands=include)
            if result.get("ok"):
                result["out_dir"] = str(out_dir)
                result["include_commands"] = include
            return result
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def threat_trace_ignore(self, trace_id: str = "", note: str = "",
                            ignored: Any = True) -> dict[str, Any]:
        """标记 / 取消标记误报案件（只影响本机列表展示，不删除日志）。"""
        try:
            engine = self._trace_engine_for(self._timeline())
            flag = ignored if isinstance(ignored, bool) else \
                str(ignored).strip().lower() not in ("0", "false", "no", "off", "")
            result = engine.ignore(str(trace_id or ""), str(note or "")) if flag \
                else engine.unignore(str(trace_id or ""))
            if result.get("ok"):
                result["settings"] = {"fold_duplicates": bool(engine._state.get("fold_duplicates", True)),
                                      "ignored_count": len(engine._state.get("ignored") or {})}
            return result
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def threat_trace_case(self, trace_id: str = "", status: Any = None,
                          note: Any = None) -> dict[str, Any]:
        """更新案件处置状态（open / investigating / closed）与备注（仅本机状态，不改日志）。"""
        try:
            engine = self._trace_engine_for(self._timeline())
            status_arg = None
            if status is not None and str(status).strip() != "":
                status_arg = str(status)
            note_arg = None if note is None else str(note)
            result = engine.update_case(str(trace_id or ""), status=status_arg, note=note_arg)
            if result.get("ok"):
                result["settings"] = {
                    "fold_duplicates": bool(engine._state.get("fold_duplicates", True)),
                    "ignored_count": len(engine._state.get("ignored") or {}),
                }
            return result
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def threat_trace_batch(self, action: str = "", ids: Any = None,
                           include_commands: Any = True) -> dict[str, Any]:
        """批量操作：ignore / unignore / export（证据包 ZIP）/ clear_ignored。"""
        act = str(action or "").strip().lower()
        raw_ids: list[str] = []
        if isinstance(ids, str):
            text = ids.strip()
            if text:
                try:
                    parsed = json.loads(text)
                    raw_ids = [str(x) for x in parsed] if isinstance(parsed, list) else [text]
                except Exception:  # noqa: BLE001
                    raw_ids = [part.strip() for part in text.split(",") if part.strip()]
        elif isinstance(ids, (list, tuple, set)):
            raw_ids = [str(x) for x in ids if str(x or "").strip()]
        try:
            engine = self._trace_engine_for(self._timeline())
            if act == "ignore":
                return engine.ignore_many(raw_ids, note="批量忽略")
            if act == "unignore":
                return engine.unignore_many(raw_ids)
            if act == "clear_ignored":
                return engine.clear_ignored()
            if act == "export":
                store = self._timeline()
                self._sync_timeline_sources(store)
                root_data = (self.root / "data") if getattr(self, "root", None) else DATA_DIR
                out_dir = Path(root_data) / "reports" / "traces"
                include = include_commands if isinstance(include_commands, bool) else \
                    str(include_commands).strip().lower() not in ("0", "false", "no", "off", "")
                result = engine.export_many(raw_ids or None, "zip", out_dir=out_dir,
                                            include_commands=include)
                if result.get("ok"):
                    result["out_dir"] = str(out_dir)
                    result["include_commands"] = include
                return result
            return {"ok": False, "error": f"不支持的批量操作: {action}"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def threat_trace_prefs(self, fold_duplicates: Any = True) -> dict[str, Any]:
        """溯源偏好：是否合并「先观察后阻断」的重复记录。"""
        try:
            engine = self._trace_engine_for(self._timeline())
            flag = fold_duplicates if isinstance(fold_duplicates, bool) else \
                str(fold_duplicates).strip().lower() in ("1", "true", "yes", "on")
            return engine.set_fold_duplicates(flag)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def threat_trace_act(self, action: str = "", trace_id: str = "", node_id: str = "",
                         path: str = "", pid: Any = None, name: str = "", exe: str = "",
                         note: str = "", rule_id: str = "") -> dict[str, Any]:
        """节点联动处置：结束进程 / 隔离文件 / 加入信任 / 打开位置 / 标记误报。"""
        import hashlib

        act = str(action or "").strip().lower()
        try:
            if act == "terminate":
                from ..scan.process_actions import terminate

                if pid in (None, ""):
                    return {"ok": False, "error": "缺少 PID"}
                result = terminate(int(pid), expected_name=str(name or ""),
                                   expected_exe=str(exe or ""))
                return {"action": act, **result}
            if act == "quarantine":
                raw = str(path or "").strip().strip('"')
                if not raw:
                    return {"ok": False, "error": "缺少文件路径"}
                source = Path(raw).expanduser()
                if not source.is_absolute() or not source.is_file():
                    return {"ok": False, "error": "文件不存在或不是普通文件"}
                resolved = source.resolve()
                protected_roots = []
                for env_name in ("WINDIR", "ProgramFiles", "ProgramFiles(x86)"):
                    value = os.environ.get(env_name)
                    if value:
                        protected_roots.append(Path(value).resolve())
                for root in protected_roots:
                    try:
                        resolved.relative_to(root)
                        return {"ok": False, "error": f"拒绝隔离受保护的系统目录文件（{root}）"}
                    except (ValueError, OSError):
                        pass
                digest = hashlib.sha256()
                with resolved.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                sha256 = digest.hexdigest()
                entry = Quarantine().add(resolved, sha256, "suspicious", 0.0,
                                         ["trace-response"])
                resolved.unlink()
                return {"action": act, "ok": True, "sha256": sha256,
                        "original_path": entry.original_path, "path": str(resolved)}
            if act == "trust":
                result = self.trust_add_file(str(path or ""))
                return {"action": act, **result}
            if act == "open":
                raw = str(path or "").strip().strip('"')
                if not raw:
                    return {"ok": False, "error": "缺少路径"}
                candidate = Path(raw).expanduser()
                for _ in range(4):
                    if candidate.exists():
                        result = self.open_path(str(candidate))
                        return {"action": act, **result, "opened": str(candidate)}
                    if candidate.parent == candidate:
                        break
                    candidate = candidate.parent
                return {"action": act, "ok": False, "error": "路径及其上级目录不存在"}
            if act in ("ignore", "false_positive"):
                engine = self._trace_engine_for(self._timeline())
                result = engine.ignore(str(trace_id or ""), str(note or ""))
                return {"action": "ignore", **result}
            if act == "unignore":
                engine = self._trace_engine_for(self._timeline())
                return {"action": "unignore", **engine.unignore(str(trace_id or ""))}
            if act == "rule":
                rid = str(rule_id or note or "").strip()
                if not rid:
                    return {"ok": False, "error": "缺少规则 ID"}
                lookup = self.guard_rules_search(query=rid, limit=20)
                return {"action": act, "ok": bool(lookup.get("ok")), "rule_id": rid,
                        "rules": lookup.get("rules") or [], "error": lookup.get("error") or ""}
            return {"ok": False, "error": f"不支持的处置动作: {action}"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def threat_trace_demo_start(self, timeout: float = 90.0) -> dict[str, Any]:
        """后台运行安全演示样本演练（tools/attack_chain_demo.py），完成后刷新溯源。"""
        try:
            seconds = max(15.0, min(float(timeout or 90.0), 180.0))
        except (TypeError, ValueError):
            seconds = 90.0
        script = Path(self.root) / "tools" / "attack_chain_demo.py"
        if not script.is_file():
            script = PROJECT_ROOT / "tools" / "attack_chain_demo.py"
        if not script.is_file():
            return {"ok": False, "error": "未找到演示样本执行器 tools/attack_chain_demo.py"}
        with self._trace_demo_lock:
            job = self._trace_demo_job
            if job.get("running"):
                return {"ok": True, "already_running": True, **dict(job)}
            job = {
                "running": True, "started_at": time.time(), "finished_at": 0.0,
                "success": None, "trace_id": "", "error": "", "output": "",
            }
            self._trace_demo_job = job
        thread = threading.Thread(target=self._run_trace_demo_job,
                                  args=(job, script, seconds), daemon=True)
        thread.start()
        return {"ok": True, "already_running": False, **dict(job)}

    def _run_trace_demo_job(self, job: dict[str, Any], script: Path, timeout: float) -> None:
        import subprocess
        import sys

        try:
            proc = subprocess.run(
                [sys.executable, str(script), "--timeout", str(int(timeout))],
                cwd=str(self.root), capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=timeout + 45,
            )
            output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            trace_id = ""
            for line in output.splitlines():
                line = line.strip()
                if line.startswith("TRACE_ID="):
                    trace_id = line.split("=", 1)[1].strip()
            ok = proc.returncode == 0 and bool(trace_id)
            error = "" if ok else f"演练执行失败（退出码 {proc.returncode}）"
        except Exception as exc:  # noqa: BLE001
            output, trace_id, ok = "", "", False
            error = f"{type(exc).__name__}: {exc}"
        with self._trace_demo_lock:
            job.update({
                "running": False, "finished_at": time.time(), "success": ok,
                "trace_id": trace_id, "error": error, "output": output[-3000:],
            })
            self._trace_demo_job = job
        if ok:
            try:
                if self._trace_engine is not None:
                    self._trace_engine.invalidate()
            except Exception:  # noqa: BLE001
                pass

    def threat_trace_demo_status(self) -> dict[str, Any]:
        with self._trace_demo_lock:
            job = dict(self._trace_demo_job)
        if job.get("running"):
            job["elapsed"] = round(max(0.0, time.time() - float(job.get("started_at") or 0)), 1)
        return {"ok": True, **job}

    def timeline_events(self, limit: int = 200, query: str = "", kind: str = "",
                        severity: str = "", pid: Any = None, since: float = 0,
                        marked_only: bool = False) -> dict[str, Any]:
        """Query the local timeline after ingesting currently available sources."""
        try:
            from . import ops

            store = self._timeline()
            errors = self._sync_timeline_sources(store)
            marks = ops.timeline_marks_load(self._enh_data_dir())
            events = store.query(limit=limit, query=query, kind=kind,
                                 severity=severity, pid=pid, since=since)
            annotated = []
            for event in events:
                item = dict(event)
                key = str(item.get("fingerprint") or "").strip()
                mark = marks.get(key) if key else None
                item["marked"] = bool(mark)
                item["mark_note"] = str((mark or {}).get("note") or "")
                item["mark_at"] = (mark or {}).get("marked_at") or 0
                if marked_only and not mark:
                    continue
                annotated.append(item)
            return {
                "ok": True,
                "events": annotated,
                "stats": store.stats(),
                "errors": errors,
                "marked_only": bool(marked_only),
                "marks_count": len(marks),
                "summary": ops.timeline_summary(annotated, marks),
                "has_marked": any(item.get("marked") for item in annotated),
            }
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def timeline_export(self, fmt: str = "csv", directory: str = "", limit: int = 1000,
                        query: str = "", kind: str = "", severity: str = "",
                        marked_only: bool = False) -> dict[str, Any]:
        """把时间线事件（按当前筛选）导出为 csv/txt/html/json，写入用户选择的目录。"""
        import csv as _csv
        import html as _html_mod
        import json as _json

        fmt = str(fmt or "csv").strip().lower()
        if fmt not in ("csv", "txt", "html", "json"):
            return {"ok": False, "error": f"不支持的导出格式: {fmt}"}
        payload = self.timeline_events(limit=limit, query=query, kind=kind,
                                       severity=severity, marked_only=marked_only)
        if not payload.get("ok"):
            return payload
        events = payload.get("events") or []
        if not events:
            return {"ok": False, "error": "当前筛选条件下没有可导出的时间线事件"}

        out_dir = REPORTS_DIR
        raw_dir = str(directory or "").strip()
        if raw_dir:
            candidate = Path(self._expand_env(raw_dir))
            if not candidate.is_dir():
                return {"ok": False, "error": "目标目录不存在，请重新选择"}
            out_dir = candidate
        stamp = time.strftime("%Y%m%d_%H%M%S") + f"_{int(time.time() * 1000) % 1000:03d}"

        kind_labels = {"process": "进程", "file": "文件", "registry": "注册表",
                       "autostart": "自启动", "network": "网络", "scan": "扫描"}
        severity_labels = {"critical": "严重", "high": "高危", "medium": "中危", "info": "信息"}

        def _time_text(event: dict[str, Any]) -> str:
            ts = event.get("ts")
            try:
                return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
            except (TypeError, ValueError, OSError):
                return str(event.get("time") or "")

        def _ancestry_text(event: dict[str, Any]) -> str:
            chain = event.get("ancestry")
            if not isinstance(chain, list) or not chain:
                return ""
            parts = [str((item or {}).get("name") or (item or {}).get("path") or "")
                     for item in chain[:5]]
            return " > ".join(part for part in reversed(parts) if part)

        rows = []
        for event in events:
            rows.append({
                "time": _time_text(event),
                "event_id": str(event.get("event_id") or ""),
                "kind": kind_labels.get(str(event.get("kind") or ""), str(event.get("kind") or "")),
                "severity": severity_labels.get(str(event.get("severity") or ""),
                                                str(event.get("severity") or "")),
                "marked": "是" if event.get("marked") else "",
                "mark_note": str(event.get("mark_note") or ""),
                "process": str(event.get("process") or event.get("proc") or ""),
                "pid": int(event.get("pid") or 0),
                "path": str(event.get("path") or ""),
                "rule": str(event.get("rule") or event.get("rule_id") or ""),
                "detail": str(event.get("detail") or event.get("desc") or ""),
                "command_line": str(event.get("command_line") or event.get("cmdline") or ""),
                "ancestry": _ancestry_text(event),
            })

        title = "DreamAV 安全时间线"
        generated = time.strftime("%Y-%m-%d %H:%M:%S")
        header = list(rows[0].keys())
        try:
            if fmt == "csv":
                path = out_dir / f"timeline_{stamp}.csv"
                with path.open("w", encoding="utf-8-sig", newline="") as handle:
                    writer = _csv.writer(handle)
                    writer.writerow(header)
                    for row in rows:
                        writer.writerow(list(row.values()))
            elif fmt == "txt":
                path = out_dir / f"timeline_{stamp}.txt"
                severity_counts: dict[str, int] = {}
                for row in rows:
                    severity_counts[row["severity"]] = severity_counts.get(row["severity"], 0) + 1
                with path.open("w", encoding="utf-8", newline="") as handle:
                    handle.write(f"{title}\n")
                    handle.write(f"导出时间: {generated} · 共 {len(rows)} 条\n")
                    if marked_only:
                        handle.write("筛选: 仅关键标记\n")
                    handle.write("  ".join(f"{key} {count}" for key, count in severity_counts.items()))
                    handle.write("\n" + "-" * 72 + "\n")
                    for row in rows:
                        handle.write(
                            f"[{row['time']}] [{row['severity']}] {row['kind']} "
                            f"{row['process'] or '-'}（PID {row['pid']}）\n"
                        )
                        if row["path"]:
                            handle.write(f"  路径: {row['path']}\n")
                        if row["rule"]:
                            handle.write(f"  规则: {row['rule']}\n")
                        if row["command_line"]:
                            handle.write(f"  命令行: {row['command_line']}\n")
                        if row["detail"]:
                            handle.write(f"  详情: {row['detail']}\n")
                        if row["marked"]:
                            handle.write(f"  关键标记: {row['mark_note'] or '（无备注）'}\n")
                        if row["ancestry"]:
                            handle.write(f"  祖先链: {row['ancestry']}\n")
                        handle.write("\n")
            elif fmt == "html":
                cells = "".join(f"<th>{_html_mod.escape(col)}</th>" for col in header)
                body_rows = []
                for row in rows:
                    tds = []
                    for col in header:
                        value = str(row.get(col) or "")
                        css = " class=\"lv-error\"" if col == "severity" and value in ("严重", "高危") else ""
                        tds.append(f"<td{css}>{_html_mod.escape(value)}</td>")
                    body_rows.append("<tr>" + "".join(tds) + "</tr>")
                doc = [
                    "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">",
                    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
                    f"<title>{title}导出</title><style>",
                    "body{font-family:'Segoe UI',system-ui,sans-serif;margin:24px;color:#1f2937;background:#f8fafc}",
                    "h1{font-size:20px;margin:0 0 4px}p{color:#64748b;font-size:13px;margin:2px 0}",
                    "table{border-collapse:collapse;width:100%;margin-top:14px;font-size:12.5px;background:#fff}",
                    "th,td{border:1px solid #e2e8f0;padding:6px 8px;text-align:left;vertical-align:top}",
                    "th{background:#f1f5f9;position:sticky;top:0}tr:hover td{background:#f8fafc}",
                    ".lv-error{color:#b91c1c;font-weight:600}",
                    "</style></head><body>",
                    f"<h1>{title}导出</h1>",
                    f"<p>导出时间：{generated} · 共 {len(rows)} 条"
                    + (" · 仅关键标记" if marked_only else "") + "</p>",
                    f"<table><thead><tr>{cells}</tr></thead><tbody>",
                    *body_rows,
                    "</tbody></table></body></html>",
                ]
                path = out_dir / f"timeline_{stamp}.html"
                path.write_text("\n".join(doc), encoding="utf-8")
            else:  # json
                path = out_dir / f"timeline_{stamp}.json"
                doc = {
                    "generated_at": generated,
                    "filter": {"limit": limit, "query": query, "kind": kind,
                               "severity": severity, "marked_only": bool(marked_only)},
                    "stats": payload.get("stats") or {},
                    "summary": payload.get("summary") or {},
                    "events": events,
                }
                path.write_text(_json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError as exc:
            return {"ok": False, "error": f"写入导出文件失败：{exc}"}
        return {"ok": True, "path": str(path), "count": len(rows), "format": fmt,
                "bytes": int(path.stat().st_size)}

    def timeline_sessions(self, limit: int = 20, window: float = 90.0,
                          root_pid: Any = None) -> dict[str, Any]:
        """只读：按「根进程 + 时间窗」返回最近的安装会话摘要。"""
        try:
            store = self._timeline()
            errors = self._sync_timeline_sources(store)
            return {"ok": True,
                    "sessions": store.sessions(window=window, root_pid=root_pid, limit=limit),
                    "errors": errors}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def incident_respond(self, pid: Any = None, path: str = "",
                         suspend: bool = False, evidence: bool = True,
                         quarantine: bool = False, block_network: bool = False,
                         resume: bool = False) -> dict[str, Any]:
        """Perform explicit, auditable incident actions; each action is reported separately."""
        import hashlib

        import psutil

        actions: list[dict[str, Any]] = []
        target = str(path or "").strip()
        if resume and pid:
            try:
                process = psutil.Process(int(pid))
                process.resume()
                actions.append({"action": "resume", "ok": True, "pid": int(pid),
                                "name": process.name()})
            except Exception as exc:  # noqa: BLE001
                actions.append({"action": "resume", "ok": False,
                                "error": f"{type(exc).__name__}: {exc}"})
        if suspend and pid:
            try:
                process = psutil.Process(int(pid))
                process.suspend()
                actions.append({"action": "suspend", "ok": True, "pid": int(pid),
                                "name": process.name()})
            except Exception as exc:  # noqa: BLE001
                actions.append({"action": "suspend", "ok": False,
                                "error": f"{type(exc).__name__}: {exc}"})
        if quarantine and target:
            try:
                source = Path(target)
                if not source.is_file():
                    raise FileNotFoundError("目标不是普通文件")
                digest = hashlib.sha256(source.read_bytes()).hexdigest()
                entry = Quarantine().add(source, digest, "suspicious", 0.0,
                                         ["incident-response"])
                source.unlink()
                actions.append({"action": "quarantine", "ok": True,
                                "sha256": digest, "original_path": entry.original_path})
            except Exception as exc:  # noqa: BLE001
                actions.append({"action": "quarantine", "ok": False,
                                "error": f"{type(exc).__name__}: {exc}"})
        if block_network:
            try:
                program = target if target.lower().endswith((".exe", ".dll")) else ""
                result = self.wfp_block("", "", "TCP", "Outbound", program,
                                        "DreamAV incident response", "")
                actions.append({"action": "block_network", **result})
            except Exception as exc:  # noqa: BLE001
                actions.append({"action": "block_network", "ok": False,
                                "error": f"{type(exc).__name__}: {exc}"})
        if evidence:
            pack = self.incident_evidence(pid=pid, path=path, note="incident-response")
            actions.append({"action": "evidence", **pack})
        return {"ok": all(item.get("ok") for item in actions), "actions": actions}

    def incident_evidence(self, pid: Any = None, path: str = "", note: str = "") -> dict[str, Any]:
        """Create a local evidence zip; never includes file contents."""
        import hashlib
        import zipfile

        try:
            target = str(path or "").strip()
            sha256 = ""
            size = None
            if target:
                source = Path(target)
                if source.is_file():
                    digest = hashlib.sha256()
                    with source.open("rb") as stream:
                        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                            digest.update(chunk)
                    sha256 = digest.hexdigest()
                    size = source.stat().st_size
            stamp = time.strftime("%Y%m%d-%H%M%S")
            out_dir = REPORTS_DIR / "incidents"
            out_dir.mkdir(parents=True, exist_ok=True)
            out = out_dir / f"DreamAV-incident-{stamp}.zip"
            payload = {
                "created": time.strftime("%Y-%m-%d %H:%M:%S"),
                "pid": pid,
                "path": target,
                "sha256": sha256,
                "size": size,
                "note": str(note or "")[:2000],
                "timeline": self.timeline_events(limit=200).get("events", []),
            }
            with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("incident.json", json.dumps(payload, ensure_ascii=False, indent=2))
                archive.writestr("manifest.txt", "DreamAV incident evidence\n"
                                 f"created={payload['created']}\npid={pid}\npath={target}\n"
                                 f"sha256={sha256}\nsize={size}\n")
            return {"ok": True, "path": str(out), "sha256": sha256,
                    "size": out.stat().st_size, "files": ["incident.json", "manifest.txt"]}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def timeline_tree(self, pid: Any = None) -> dict[str, Any]:
        try:
            tree = self._timeline().process_tree(pid=pid or None)
            return {"ok": True, **tree}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def timeline_clear(self) -> dict[str, Any]:
        try:
            self._timeline().clear()
            return {"ok": True}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def timeline_prune(self, days: int = 14) -> dict[str, Any]:
        try:
            removed = self._timeline().prune(days)
            return {"ok": True, "removed": removed}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 日志中心
    def _log_center_obj(self) -> Any:
        if self._log_center is None:
            from ..report.log_center import LogCenter

            root = getattr(self, "root", None)
            self._log_center = LogCenter((Path(root) / "data") if root else DATA_DIR)
        return self._log_center

    def log_tail(self, lines: int = 400) -> str:
        """兼容旧调用：读取运行日志尾部纯文本。"""
        return "".join(tail(lines=int(lines)))

    def log_query(self, source: str = "security", lines: int = 500, query: str = "", level: str = "",
                  category: str = "", since: float = 0.0, before: float = 0.0, scan_file: str = "",
                  rev: str = "") -> dict[str, Any]:
        try:
            return self._log_center_obj().query(
                source=source, lines=lines, query=query, level=level, category=category,
                since=since, before=before, scan_file=scan_file, rev=rev)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"读取日志失败：{type(exc).__name__}: {exc}"}

    def log_export(self, source: str = "security", lines: int = 500, query: str = "",
                   level: str = "", category: str = "", since: float = 0.0, before: float = 0.0,
                   scan_file: str = "", fmt: str = "txt", directory: str = "",
                   record_id: str = "", record_ids: Any = None) -> dict[str, Any]:
        try:
            return self._log_center_obj().export(
                source=source, lines=lines, query=query, level=level, category=category,
                since=since, before=before, scan_file=scan_file, fmt=fmt, directory=directory,
                record_id=record_id, record_ids=record_ids)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"导出日志失败：{type(exc).__name__}: {exc}"}

    def log_export_batch(self, sources: Any = None, lines: int = 500, query: str = "",
                         level: str = "", category: str = "", since: float = 0.0, before: float = 0.0,
                         scan_file: str = "", fmt: str = "txt", merged: Any = False) -> dict[str, Any]:
        try:
            return self._log_center_obj().export_batch(
                sources=sources, lines=lines, query=query, level=level, category=category,
                since=since, before=before, scan_file=scan_file, fmt=fmt, merged=merged)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"批量导出日志失败：{type(exc).__name__}: {exc}"}

    def log_export_history(self, limit: int = 12) -> dict[str, Any]:
        try:
            return self._log_center_obj().export_history(limit)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"读取导出记录失败：{type(exc).__name__}: {exc}"}

    @staticmethod
    def _log_handle_matches(handle: Any, expected: Path) -> bool:
        """仅当活动日志句柄指向当前日志中心的数据目录时才允许联动操作。"""
        raw = getattr(handle, "path", None)
        if not raw:
            return False
        try:
            actual = os.path.normcase(os.path.abspath(str(raw)))
            wanted = os.path.normcase(os.path.abspath(str(expected)))
        except (OSError, ValueError):
            return False
        return actual == wanted

    def _log_live_handles(self, center: Any) -> tuple[Any, Any]:
        guard_audit = None
        if self._guard is not None:
            candidate = getattr(self._guard, "audit", None)
            if self._log_handle_matches(candidate, center.logs_dir / "guard.jsonl"):
                guard_audit = candidate
        security_log = None
        engine = getattr(self, "engine", None)
        if engine is not None:
            candidate = getattr(engine, "security_log", None)
            if self._log_handle_matches(candidate, center.logs_dir / "security.log"):
                security_log = candidate
        return guard_audit, security_log

    def _log_live_targets(self, center: Any = None) -> tuple[Any, Any, Any]:
        center = center or self._log_center_obj()
        guard_audit, security_log = self._log_live_handles(center)
        return logging.getLogger("dreamav"), guard_audit, security_log

    def log_settings(self) -> dict[str, Any]:
        try:
            center = self._log_center_obj()
            app_logger, guard_audit, security_log = self._log_live_targets(center)
            center.apply_saved_settings(logger=app_logger, guard_audit=guard_audit,
                                        security_log=security_log)
            return center.get_settings()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"读取日志大小设置失败：{type(exc).__name__}: {exc}"}

    def set_log_settings(self, max_total_mb: Any = 100) -> dict[str, Any]:
        try:
            center = self._log_center_obj()
            app_logger, guard_audit, security_log = self._log_live_targets(center)
            return center.set_settings(max_total_mb, logger=app_logger, guard_audit=guard_audit,
                                       security_log=security_log)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"设置日志大小失败：{type(exc).__name__}: {exc}"}

    def clear_log(self, source: str = "app", scan_file: str = "") -> dict[str, Any]:
        try:
            center = self._log_center_obj()
            guard_audit, security_log = self._log_live_handles(center)
            if str(source or "").strip().lower() in ("all", "*"):
                return center.clear("all", guard_audit=guard_audit, security_log=security_log)
            key = center.validate_source(source)
            if not key:
                return {"ok": False, "error": "未知的日志来源"}
            if key != "guard":
                guard_audit = None
            if key != "security":
                security_log = None
            return center.clear(key, scan_file, guard_audit=guard_audit, security_log=security_log)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"清空日志失败：{type(exc).__name__}: {exc}"}

    def _write_csv_report(self, prefix: str, columns: list[str],
                           rows: list[list[Any]]) -> dict[str, Any]:
        import csv

        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S") + f"_{int(time.time() * 1000) % 1000:03d}"
        path = REPORTS_DIR / f"{prefix}_{stamp}.csv"
        with path.open("w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(columns)
            writer.writerows(rows)
        return {"ok": True, "path": str(path), "count": len(rows)}

    def export_quarantine_csv(self) -> dict[str, Any]:
        try:
            entries = self.quarantine_list()
            return self._write_csv_report(
                "quarantine",
                ["sha256", "original_path", "size", "verdict", "score", "quarantined_at"],
                [[str(item.get(key, "")) for key in
                  ("sha256", "original_path", "size", "verdict", "score", "quarantined_at")]
                 for item in entries],
            )
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def export_trust_csv(self) -> dict[str, Any]:
        try:
            from ..scan import exclusions
            from ..trust.store import TrustStore

            store = TrustStore()
            store.import_legacy()
            entries = store.list_entries(100000)
            rows = [[str(item.get(key, "")) for key in
                     ("sha256", "path", "size", "source", "note", "created")]
                    for item in entries]
            # 目录 / 文件路径豁免（信任区里按路径生效的条目）也一起导出。
            try:
                for item in exclusions.list_items():
                    kind_label = "目录豁免" if item.get("kind") == "dir" else "文件豁免"
                    rows.append(["", str(item.get("path") or ""), "0", "trust",
                                 kind_label, str(item.get("created_at") or "")])
            except Exception:  # noqa: BLE001
                pass
            return self._write_csv_report(
                "trust",
                ["sha256", "path", "size", "source", "note", "created"],
                rows,
            )
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def extract_reported_files(self, target_dir: str,
                              include_suspicious: bool = True) -> dict[str, Any]:
        """把日志中报毒的文件复制到指定目录，不移动、不隔离，供引擎优化。"""
        try:
            import csv
            import shutil

            from ..scan import history as scan_history

            raw = str(target_dir or "").strip().strip('"')
            if not raw:
                return {"ok": False, "error": "请选择目标文件夹"}
            target = Path(raw).expanduser()
            if not target.is_absolute():
                target = (PROJECT_ROOT / target).resolve()
            unsafe = _unsafe_export_target_reason(target)
            if unsafe:
                return {"ok": False, "error": unsafe}
            target.mkdir(parents=True, exist_ok=True)
            if not target.is_dir():
                return {"ok": False, "error": "目标路径不是文件夹"}

            wanted = {"malicious"}
            if include_suspicious:
                wanted.add("suspicious")
            candidates: dict[str, dict[str, Any]] = {}

            def add(path: str, verdict: str, score: float, reasons: Any,
                    source: str) -> None:
                text = str(path or "").strip()
                verdict = str(verdict or "").lower()
                if not text or verdict not in wanted:
                    return
                try:
                    key = str(Path(text).resolve()).lower()
                except OSError:
                    key = text.lower()
                old = candidates.get(key)
                rank = {"malicious": 2, "suspicious": 1}.get(verdict, 0)
                if old is None or rank > {"malicious": 2, "suspicious": 1}.get(old["verdict"], 0):
                    candidates[key] = {
                        "path": text, "verdict": verdict, "score": float(score or 0.0),
                        "reasons": "; ".join(str(x) for x in (reasons or []))[:300],
                        "source": source,
                    }

            for item in scan_history.load(200):
                for threat in item.get("threats") or []:
                    if isinstance(threat, dict):
                        add(threat.get("path", ""), threat.get("verdict", ""),
                            threat.get("score", 0.0), threat.get("reasons", []),
                            "scan_history")
            if self._guard is not None:
                for event in self._guard.events(1000):
                    if str(event.get("kind") or "") != "file":
                        continue
                    add(event.get("path", ""), event.get("verdict", ""),
                        event.get("score", 0.0), [event.get("detail", "")], "guard_log")
            for result in list(self._results or []):
                try:
                    add(str(result.path), str(result.verdict.value),
                        float(result.score or 0.0), result.reasons, "current_scan")
                except Exception:
                    continue

            rows: list[dict[str, Any]] = []
            copied = skipped = missing = 0
            for index, item in enumerate(candidates.values(), start=1):
                src = Path(item["path"])
                if not src.is_file():
                    missing += 1
                    continue
                try:
                    src_resolved = src.resolve()
                    if target == src_resolved.parent or target in src_resolved.parents:
                        skipped += 1
                        continue
                except OSError:
                    pass
                name = src.name or f"sample_{index}"
                safe = "".join(ch if ch.isalnum() or ch in "._- ()[]" else "_" for ch in name)
                prefix = (src.name.split(".")[0][:8] if src.name else "sample")
                digest = ""
                try:
                    import hashlib

                    digest = hashlib.sha256(src.read_bytes()).hexdigest()[:12]
                except Exception:
                    digest = ""
                dest = target / f"{index:03d}_{digest or prefix}_{safe}"
                suffix = 1
                while dest.exists():
                    dest = target / f"{index:03d}_{digest or prefix}_{suffix}_{safe}"
                    suffix += 1
                try:
                    shutil.copy2(src, dest)
                    copied += 1
                    rows.append({**item, "copy": str(dest)})
                except OSError as exc:
                    skipped += 1
                    rows.append({**item, "copy": "", "error": f"{type(exc).__name__}: {exc}"})

            manifest = target / "manifest.csv"
            with manifest.open("w", encoding="utf-8-sig", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(["verdict", "score", "source", "original_path",
                                 "copied_path", "reasons", "error"])
                for item in rows:
                    writer.writerow([item.get("verdict", ""), item.get("score", 0.0),
                                     item.get("source", ""), item.get("path", ""),
                                     item.get("copy", ""), item.get("reasons", ""),
                                     item.get("error", "")])
            return {"ok": True, "target": str(target), "manifest": str(manifest),
                    "candidates": len(candidates), "copied": copied,
                    "skipped": skipped, "missing": missing}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def export_results_csv(self) -> dict[str, Any]:
        try:
            import csv

            results = list(self._results)
            if not results:
                return {"ok": False, "error": "当前没有扫描结果"}
            REPORTS_DIR.mkdir(parents=True, exist_ok=True)
            stamp = time.strftime("%Y%m%d_%H%M%S") + f"_{int(time.time() * 1000) % 1000:03d}"
            path = REPORTS_DIR / f"scan_{stamp}.csv"
            with path.open("w", encoding="utf-8-sig", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(["path", "verdict", "verdict_label", "score",
                                 "detection", "sha256", "size", "elapsed_ms", "cached"])
                for result in results:
                    verdict = getattr(getattr(result, "verdict", None), "value", "error")
                    writer.writerow([
                        str(getattr(result, "path", "")), verdict,
                        str(getattr(result, "verdict_label", "") or ""),
                        round(float(getattr(result, "score", 0.0) or 0.0), 6),
                        str(getattr(result, "detection", "") or ""),
                        str(getattr(result, "sha256", "") or ""),
                        int(getattr(result, "size", 0) or 0),
                        round(float(getattr(result, "elapsed_ms", 0.0) or 0.0), 3),
                        bool(getattr(result, "cached", False)),
                    ])
            return {"ok": True, "path": str(path), "count": len(results)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def export_report(self) -> dict[str, Any]:
        if not self._results:
            return {"ok": False, "error": "没有扫描结果"}
        # 扫描报告只需要表格 + JSON，不需要 matplotlib；图表是训练报告才用的。
        # 2026-11-21 之前这里把 ImportError 当成「发布包没有报告组件」，实际是
        # builder 顶层 import matplotlib 拖累的，已改为惰性加载。
        from ..report.builder import build_scan_report

        try:
            html_path, json_path = build_scan_report(
                self._results, self.engine.describe() if self.engine else None
            )
        except Exception as exc:  # 报告失败不能影响已有判定结果
            return {"ok": False, "error": f"生成报告失败: {type(exc).__name__}: {exc}"}
        return {"ok": True, "html": str(html_path), "json": str(json_path)}

    def export_scan_data(self, fmt: str = "csv", directory: str = "") -> dict[str, Any]:
        """把当前扫描结果导出为 csv/txt/html/json，写入用户选择的目录。

        ``directory`` 为空（或浏览器模式拿不到目录选择框）时退回默认报告目录。
        HTML 复用 ``build_scan_report``（同一目录会同时落一份 JSON 数据）。
        """
        import csv

        fmt = str(fmt or "csv").strip().lower()
        if fmt not in ("csv", "txt", "html", "json"):
            return {"ok": False, "error": f"不支持的导出格式: {fmt}"}
        results = list(self._results)
        if not results:
            return {"ok": False, "error": "当前没有扫描结果"}

        out_dir = REPORTS_DIR
        raw_dir = str(directory or "").strip()
        if raw_dir:
            candidate = Path(self._expand_env(raw_dir))
            if not candidate.is_dir():
                return {"ok": False, "error": "目标目录不存在，请重新选择"}
            out_dir = candidate

        stamp = time.strftime("%Y%m%d_%H%M%S") + f"_{int(time.time() * 1000) % 1000:03d}"
        rows = []
        for result in results:
            verdict = getattr(getattr(result, "verdict", None), "value", "error")
            rows.append({
                "path": str(getattr(result, "path", "")),
                "verdict": verdict,
                "verdict_label": str(getattr(result, "verdict_label", "") or ""),
                "score": round(float(getattr(result, "score", 0.0) or 0.0), 6),
                "detection": str(getattr(result, "detection", "") or ""),
                "sha256": str(getattr(result, "sha256", "") or ""),
                "size": int(getattr(result, "size", 0) or 0),
                "elapsed_ms": round(float(getattr(result, "elapsed_ms", 0.0) or 0.0), 3),
                "cached": bool(getattr(result, "cached", False)),
            })

        try:
            if fmt == "csv":
                path = out_dir / f"scan_{stamp}.csv"
                with path.open("w", encoding="utf-8-sig", newline="") as handle:
                    writer = csv.writer(handle)
                    writer.writerow(list(rows[0].keys()))
                    for row in rows:
                        writer.writerow(list(row.values()))
            elif fmt == "txt":
                path = out_dir / f"scan_{stamp}.txt"
                counts: dict[str, int] = {}
                for row in rows:
                    counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
                with path.open("w", encoding="utf-8", newline="") as handle:
                    handle.write("DreamAV 扫描结果\n")
                    handle.write(f"时间: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                    handle.write(
                        f"总计 {len(rows)} 项"
                        f"（恶意 {counts.get('malicious', 0)} · 可疑 {counts.get('suspicious', 0)}"
                        f" · 安全 {counts.get('clean', 0)} · 错误 {counts.get('error', 0)}）\n"
                    )
                    handle.write("-" * 72 + "\n")
                    for row in rows:
                        label = row["verdict_label"] or row["verdict"]
                        handle.write(
                            f"[{label}] score={row['score']:.2f} {row['detection'] or '-'}\n"
                        )
                        handle.write(f"  {row['path']}\n")
                        if row["sha256"]:
                            handle.write(f"  SHA-256: {row['sha256']}\n")
                        handle.write("\n")
            elif fmt == "html":
                from ..report.builder import build_scan_report

                html_path, _json_path = build_scan_report(
                    results,
                    self.engine.describe() if self.engine else None,
                    out_dir=out_dir,
                )
                path = html_path
            else:  # json
                import json as _json

                path = out_dir / f"scan_{stamp}.json"
                payload = {
                    "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "engine": self.engine.describe() if self.engine else {},
                    "count": len(results),
                    "results": [r.to_dict() for r in results],
                }
                path.write_text(
                    _json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
                )
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"导出失败: {type(exc).__name__}: {exc}"}
        return {"ok": True, "format": fmt, "path": str(path), "count": len(results)}

    def open_path(self, target: str) -> dict[str, Any]:
        """用普通权限资源管理器打开/定位路径；绝不在提权核心进程里执行目标文件。"""
        try:
            import subprocess

            raw = str(target or "").strip().strip('"')
            if not raw or "\x00" in raw or "://" in raw or raw.startswith(("\\\\", "//")):
                return {"ok": False, "error": "只允许打开本机文件或文件夹路径"}
            path = Path(raw).expanduser()
            if not path.is_absolute():
                path = PROJECT_ROOT / path
            try:
                path = path.resolve(strict=True)
            except OSError:
                return {"ok": False, "error": "路径不存在"}
            if not (path.is_dir() or path.is_file()):
                return {"ok": False, "error": "路径不存在"}
            if path.is_file() and path.suffix.lower() in _OPEN_DOC_SUFFIXES:
                # 文档交给已运行的 explorer（medium 完整性）按默认程序打开，
                # 避免提权核心通过 os.startfile 拉起高完整性子进程。
                command = ["explorer.exe", str(path)]
            else:
                # exe/lnk/脚本等一律只“定位”到资源管理器，不执行。
                command = ["explorer.exe", "/select,", str(path)]
            subprocess.Popen(command, close_fds=True)
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    # ============================================================ 扩展功能（跨模块增强）
    def _enh_data_dir(self) -> Path:
        return PROJECT_ROOT / "data"

    # ------------------------------------------------------------ 文件指纹校验工具
    def file_fingerprint(self, path: str = "", expected: str = "") -> dict[str, Any]:
        from ..features import file_hash_tool

        return file_hash_tool.compute_fingerprint(path, expected)

    # ------------------------------------------------------------ 运行环境诊断
    def diagnostics_report(self) -> dict[str, Any]:
        from ..features import diagnostics

        try:
            return diagnostics.collect_diagnostics(self.root, self._enh_data_dir())
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"生成诊断摘要失败：{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 隔离区增强
    def quarantine_enhanced(self, query: str = "", verdict: str = "", sort: str = "newest",
                            days: Any = None) -> dict[str, Any]:
        from . import ops

        return ops.quarantine_list_enhanced(self._enh_data_dir(), query=query,
                                            verdict=verdict, sort=sort, days=days)

    def quarantine_batch(self, action: str = "", hashes: list[str] | None = None,
                         confirm: bool = False) -> dict[str, Any]:
        from . import ops

        return ops.quarantine_batch(self._enh_data_dir(), action=action, hashes=hashes,
                                    confirm=bool(confirm))

    def quarantine_auto_clean_get(self) -> dict[str, Any]:
        from . import ops

        return {"ok": True, **ops.auto_clean_config(self._enh_data_dir())}

    def quarantine_auto_clean_set(self, enabled: Any = False, days: Any = 30) -> dict[str, Any]:
        from . import ops

        return ops.auto_clean_set(self._enh_data_dir(), enabled=bool(enabled), days=days)

    def quarantine_auto_clean_preview(self, days: Any = None,
                                      include_existing: bool = True) -> dict[str, Any]:
        from . import ops

        return ops.auto_clean_preview(self._enh_data_dir(), days=days,
                                      include_existing=bool(include_existing))

    def quarantine_auto_clean_run(self, dry_run: bool = True, confirm: bool = False,
                                  days: Any = None, scope: str = "auto") -> dict[str, Any]:
        from . import ops

        return ops.auto_clean_run(self._enh_data_dir(), dry_run=bool(dry_run),
                                  confirm=bool(confirm), days=days, scope=str(scope or "auto"))

    # ------------------------------------------------------------ 启动项增强
    def startup_enhanced(self, query: str = "", status: str = "all",
                         risk: str = "all", sort: str = "risk") -> dict[str, Any]:
        from . import ops

        data = self.startup_items()
        if not isinstance(data, dict) or not data.get("ok"):
            return data if isinstance(data, dict) else {"ok": False, "error": "读取启动项失败", "items": []}
        all_items = ops.enrich_startup_items(data.get("items") or [])
        items = ops.startup_filter(all_items, query=query, status=status, risk=risk, sort=sort)
        return {
            **data,
            "items": items,
            "all_items": all_items,
            "filtered": bool(str(query or "").strip() or str(status or "all") != "all"
                             or str(risk or "all") != "all"),
            "stats": ops.startup_stats(all_items),
            "shown": len(items),
        }

    def startup_batch(self, action: str = "", item_ids: list[str] | None = None) -> dict[str, Any]:
        from . import ops

        act = str(action or "").strip().lower()
        if act not in ("disable", "enable"):
            return {"ok": False, "error": "批量操作只支持 disable / enable"}
        ids: list[str] = []
        for raw in item_ids or []:
            value = str(raw or "").strip()
            if value and value not in ids:
                ids.append(value)
        if not ids:
            return {"ok": False, "error": "请先选择启动项"}
        succeeded: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        for item_id in ids:
            result = self.startup_disable(item_id) if act == "disable" else self.startup_enable(item_id)
            if isinstance(result, dict) and result.get("ok"):
                succeeded.append({"id": item_id})
            else:
                failed.append({"id": item_id,
                               "error": str((result or {}).get("error") or "操作失败")})
        ops.audit(self._enh_data_dir(), "startup", f"batch_{act}",
                  f"批量{'禁用' if act == 'disable' else '启用'}启动项：成功 {len(succeeded)}，失败 {len(failed)}",
                  ok=not failed, extra={"ids": ids, "failed": failed[:20]})
        return {"ok": not failed, "action": act, "succeeded": len(succeeded),
                "failed": failed, "total": len(ids)}

    # ------------------------------------------------------------ 启动项状态快照
    def startup_snapshot_status(self) -> dict[str, Any]:
        from ..scan import startup_snapshot

        return startup_snapshot.status()

    def startup_snapshot_save(self) -> dict[str, Any]:
        from ..scan import startup_snapshot

        result = startup_snapshot.save()
        if result.get("ok"):
            snap = result.get("snapshot") or {}
            counts = snap.get("counts") or {}
            try:
                from . import ops

                ops.audit(self._enh_data_dir(), "startup", "snapshot_save",
                          f"备份启动项状态快照：共 {counts.get('total', 0)} 项"
                          f"（启用 {counts.get('enabled', 0)} / 禁用 {counts.get('disabled', 0)}）",
                          ok=True)
            except Exception:
                pass
        return result

    def startup_snapshot_restore(self, dry_run: bool = True,
                                 confirm: bool = False) -> dict[str, Any]:
        from ..scan import startup_snapshot

        result = startup_snapshot.restore(dry_run=bool(dry_run), confirm=bool(confirm))
        if not result.get("dry_run") and not result.get("error"):
            try:
                from . import ops

                failed = result.get("failed") or []
                ops.audit(self._enh_data_dir(), "startup", "snapshot_restore",
                          f"按快照恢复启动项状态：成功 {result.get('succeeded', 0)}，失败 {len(failed)}，"
                          f"跳过 {result.get('skipped_count', 0)}",
                          ok=not failed,
                          extra={"failed": failed[:20], "skipped": (result.get("skipped") or [])[:20]})
            except Exception:
                pass
        return result

    def startup_snapshot_delete(self) -> dict[str, Any]:
        from ..scan import startup_snapshot

        result = startup_snapshot.delete()
        if result.get("ok") and result.get("deleted"):
            try:
                from . import ops

                ops.audit(self._enh_data_dir(), "startup", "snapshot_delete",
                          "删除启动项状态快照", ok=True)
            except Exception:
                pass
        return result

    # ------------------------------------------------------------ 信任区增强
    def _trust_meta_apply(self, store: Any, digests: list[str], ttl_hours: Any = 0,
                          note: str = "", kind: str = "") -> list[dict[str, Any]]:
        from . import ops

        data_dir = Path(store.path).parent.parent
        results: list[dict[str, Any]] = []
        for raw in digests or []:
            sha = str(raw or "").strip().lower()
            entry = store.get(sha) if sha else None
            if entry is None:
                continue
            actual_kind = kind or ("file" if entry.path else "hash")
            meta = ops.trust_meta_set(data_dir, sha, ttl_hours=ttl_hours, note=note,
                                      kind=actual_kind)
            if meta.get("ok"):
                results.append(meta)
        return results

    def trust_enhanced(self, query: str = "", kind: str = "all", status: str = "all",
                       sort: str = "newest", limit: int = 500) -> dict[str, Any]:
        from . import ops

        return ops.trust_enhanced(None, query=query, kind=kind, status=status,
                                  sort=sort, limit=limit)

    def trust_cleanup(self, scope: str = "invalid", dry_run: bool = True,
                      confirm: bool = False) -> dict[str, Any]:
        from . import ops

        result = ops.trust_cleanup(None, scope=scope, dry_run=bool(dry_run), confirm=bool(confirm))
        if result.get("ok") and not result.get("dry_run") and int(result.get("removed") or 0) > 0:
            try:
                from ..rules.hashes import HashFilter

                filters = HashFilter.from_files()
                filters.save()
                if self.engine is not None:
                    self.engine.reload_hashes()
            except Exception:
                pass
        return result

    # ------------------------------------------------------------ 规则统计 / 误报反馈
    def guard_rule_stats(self, days: int = 7) -> dict[str, Any]:
        from . import ops

        data = self.guard_rules()
        if not isinstance(data, dict) or not data.get("ok"):
            return data if isinstance(data, dict) else {"ok": False, "error": "读取规则失败"}
        log_path = None
        try:
            if self._guard is not None:
                log_path = getattr(self._guard, "log_path", None)
        except Exception:
            log_path = None
        if not log_path:
            log_path = PROJECT_ROOT / "data" / "logs" / "guard.jsonl"
        return ops.guard_rule_stats(self._enh_data_dir(), log_path,
                                    data.get("rules") or [], days=days)

    def guard_rule_feedback(self, rule_id: str = "", false_positive: bool = True,
                            note: str = "") -> dict[str, Any]:
        from . import ops

        return ops.rule_feedback_set(self._enh_data_dir(), rule_id,
                                     false_positive=bool(false_positive), note=note)

    # ------------------------------------------------------------ 网络外联增强
    def network_enhanced(self, query: str = "", risk: str = "all", sort: str = "risk",
                         limit: int = 300, include_loopback: bool = False,
                         check_wfp: bool = False, verify_signatures: bool = True) -> dict[str, Any]:
        from . import ops

        base = self.network_connections(limit=limit, include_loopback=bool(include_loopback),
                                        verify_signatures=bool(verify_signatures))
        if not isinstance(base, dict):
            return {"ok": False, "error": "读取网络连接失败", "connections": [], "stats": {}}
        if base.get("ok") is False and not base.get("connections"):
            return {**base, "connections": [], "stats": ops.network_stats([])}
        wfp: dict[str, Any] = {}
        if check_wfp:
            # WFP 状态枚举可能耗时数秒，默认不阻塞网络面板；需要标记“已有阻断规则”时显式开启。
            try:
                wfp = self.wfp_status() or {}
            except Exception:
                wfp = {}
        enriched = ops.enrich_network_connections(base.get("connections") or [],
                                                   wfp.get("rules") or [])
        filtered = ops.network_filter(enriched, query=query, risk=risk, sort=sort)
        base_note = "只读枚举；签名状态与风险分仅作辅助线索，不证明进程安全/恶意；不封 IP、不修改防火墙；非管理员时部分连接可能不可见。"
        return {
            "ok": True,
            "connections": filtered,
            "total": len(enriched),
            "shown": len(filtered),
            "stats": ops.network_stats(enriched),
            "backend": wfp.get("backend") or base.get("backend") or "",
            "wfp_ok": bool(wfp.get("ok")),
            "scoring_version": ops.NETWORK_SCORING_VERSION,
            "scoring_note": ops.NETWORK_SCORING_NOTE,
            "signature_checked": bool(verify_signatures),
            "note": base_note,
        }

    def network_quick_block(self, remote_address: str = "", remote_port: Any = "",
                            protocol: str = "TCP", direction: str = "Outbound",
                            program: str = "", name: str = "") -> dict[str, Any]:
        from . import ops

        addr = str(remote_address or "").strip()
        if addr in ("127.0.0.1", "::1", "localhost") or addr.startswith("127."):
            return {"ok": False, "error": "本地回环地址无需封禁"}
        port_text = str(remote_port or "").strip()
        port_val: int | str = ""
        if port_text:
            try:
                port_val = int(port_text)
            except ValueError:
                return {"ok": False, "error": "端口必须是数字"}
            if not (0 <= port_val <= 65535):
                return {"ok": False, "error": "端口范围应为 0–65535"}
        proto = str(protocol or "TCP").strip().upper()
        if proto not in ("TCP", "UDP", "ANY"):
            return {"ok": False, "error": "协议只支持 TCP / UDP / ANY"}
        direction_norm = str(direction or "Outbound").strip().lower()
        direction_value = "Inbound" if direction_norm == "inbound" else "Outbound"
        prog = str(program or "").strip()
        if not addr and not prog:
            return {"ok": False, "error": "至少需要远端地址或程序路径之一"}
        rule_name = str(name or "DreamAV 网络连接封禁").strip()[:80]
        try:
            result = self.wfp_block(addr, port_val, proto, direction_value, prog, rule_name, "")
        except Exception as exc:  # noqa: BLE001
            result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        ok = bool(isinstance(result, dict) and result.get("ok"))
        ops.audit(self._enh_data_dir(), "network", "quick_block",
                  f"快捷封禁 {addr or '*'}:{port_val or '*'} {proto} {direction_value} program={prog or '*'}",
                  ok=ok, extra={"address": addr, "port": port_val, "protocol": proto,
                                "direction": direction_value, "program": prog,
                                "name": rule_name, "error": (result or {}).get("error", "")})
        return {"ok": ok, "target": {"remote_address": addr, "remote_port": port_val,
                                     "protocol": proto, "direction": direction_value,
                                     "program": prog, "name": rule_name},
                "result": result, "error": (result or {}).get("error", "")}

    # ------------------------------------------------------------ 时间线增强
    def timeline_mark(self, event_id: Any = None, fingerprint: str = "",
                      marked: bool = True, note: str = "") -> dict[str, Any]:
        from . import ops

        key = str(fingerprint or "").strip()
        summary = ""
        if not key and event_id not in (None, ""):
            try:
                events = self._timeline().query(limit=5000)
                for event in events:
                    if str(event.get("id")) == str(event_id):
                        key = str(event.get("fingerprint") or "").strip()
                        summary = " ".join(str(event.get(k) or "") for k in
                                           ("kind", "process", "path", "detail"))[:200]
                        break
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if not key:
            return {"ok": False, "error": "未找到该时间线事件（可能时间线已刷新）"}
        result = ops.timeline_mark_set(self._enh_data_dir(), fingerprint=key,
                                       marked=bool(marked), note=note, summary=summary)
        if result.get("ok"):
            ops.audit(self._enh_data_dir(), "timeline",
                      "mark" if marked else "unmark", summary or key[:80],
                      extra={"fingerprint": key, "marked": bool(marked)})
        return result

    def timeline_marks(self) -> dict[str, Any]:
        from . import ops

        marks = ops.timeline_marks_load(self._enh_data_dir())
        return {"ok": True, "count": len(marks), "marks": marks}

    # ------------------------------------------------------------ 定时安全报告
    def report_schedule_get(self) -> dict[str, Any]:
        from . import ops

        return ops.report_schedule_get(self._enh_data_dir())

    def report_schedule_set(self, enabled: bool = False, frequency: str = "daily",
                            time_text: str = "", weekday: int = 0,
                            time: str = "", **kwargs: Any) -> dict[str, Any]:
        from . import ops

        run_time = str(time or time_text or "09:00")
        return ops.report_schedule_set(self._enh_data_dir(), {
            "enabled": bool(enabled), "frequency": frequency,
            "time": run_time, "weekday": weekday,
        })

    def report_schedule_run_now(self, notify: bool = False) -> dict[str, Any]:
        from . import ops

        data_dir = self._enh_data_dir()
        started = time.time()
        report = self.security_report()
        if not isinstance(report, dict) or not report.get("ok"):
            ops.audit(data_dir, "reports", "scheduled_report", "生成安全报告失败",
                      ok=False, extra={"error": (report or {}).get("error", "")})
            return report if isinstance(report, dict) else {"ok": False, "error": "生成安全报告失败"}
        try:
            report_data = json.loads(Path(report.get("json") or "").read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"读取报告数据失败: {type(exc).__name__}: {exc}"}
        snapshot, comparison = ops.report_record_result(
            data_dir, report_data, {"score": report.get("score", 0),
                                    "grade": report.get("grade", "")})
        schedule = ops.report_schedule_mark_run(
            data_dir, report_path=str(report.get("markdown") or ""), snapshot=snapshot)
        if notify:
            try:
                self.notification_center_push(
                    "定时安全报告已生成",
                    "已按计划生成新的安全报告，可在「报告」页查看。",
                    severity="info", app="报告", category="report",
                    group_key="report:" + str(report.get("markdown") or ""),
                )
            except Exception:  # noqa: BLE001 - 通知失败不影响报告
                pass
        return {"ok": True, "report": report, "snapshot": snapshot,
                "comparison": comparison, "schedule": schedule,
                "elapsed_ms": round((time.time() - started) * 1000, 1)}

    def report_history(self, limit: int = 10) -> dict[str, Any]:
        from . import ops

        items = ops.report_history_load(self._enh_data_dir())
        try:
            limit_n = max(1, min(int(limit), 30))
        except (TypeError, ValueError):
            limit_n = 10
        return {"ok": True, "items": items[-limit_n:][::-1]}

    def _scheduler_extensions_tick(self) -> None:
        from . import ops

        data_dir = self._enh_data_dir()
        try:
            ops.auto_clean_tick(data_dir)
        except Exception as exc:  # noqa: BLE001
            log.warning("隔离区自动清理检查失败: %s", exc)
        try:
            schedule = ops.report_schedule_get(data_dir)
            if not schedule.get("enabled"):
                return
            now = time.time()
            if float(schedule.get("next_run_ts") or 0) <= now:
                last_try = float(getattr(self, "_report_scheduler_last_try", 0.0) or 0.0)
                if now - last_try >= 60:
                    self._report_scheduler_last_try = now
                    self.report_schedule_run_now(notify=True)
        except Exception as exc:  # noqa: BLE001
            log.warning("定时安全报告检查失败: %s", exc)

    # ------------------------------------------------------------ 配置备份 / 恢复
    def config_backup_export(self, label: str = "") -> dict[str, Any]:
        from . import ops

        try:
            label = str(label or "").strip()[:80]
        except Exception:
            label = ""
        return ops.config_backup_export(PROJECT_ROOT, REPORTS_DIR, label=label)

    def config_backup_list(self) -> dict[str, Any]:
        from . import ops

        return ops.config_backup_list(PROJECT_ROOT, REPORTS_DIR)

    def config_backup_preview(self, path: str = "") -> dict[str, Any]:
        from . import ops

        return ops.config_backup_preview(PROJECT_ROOT, REPORTS_DIR, path)

    def config_backup_restore(self, path: str = "", confirm: bool = False) -> dict[str, Any]:
        from . import ops

        result = ops.config_backup_restore(PROJECT_ROOT, REPORTS_DIR, path, confirm=bool(confirm))
        if result.get("ok") and self.engine is not None:
            try:
                self.engine.reload_hashes()
            except Exception:
                pass
        return result

    # ------------------------------------------------------------ 扫描误报 / 批量处置
    def scan_fp_list(self) -> dict[str, Any]:
        from . import ops

        items = ops.scan_fp_load(self._enh_data_dir())
        return {"ok": True, "count": len(items), "items": items}

    def scan_mark_false_positive(self, hashes: list[str] | None = None, marked: bool = True,
                                 note: str = "") -> dict[str, Any]:
        from . import ops

        return ops.scan_fp_mark(self._enh_data_dir(), hashes, marked=bool(marked), note=note)

    def scan_fp_feedback_export(self, items: Any = None) -> dict[str, Any]:
        """把选中的误报结果整理成 JSON 反馈包写入报告目录，便于发给维护者复核。"""
        from .. import __version__

        records: list[dict[str, Any]] = []
        if isinstance(items, list):
            for raw in items[:500]:
                if not isinstance(raw, dict):
                    continue
                path = str(raw.get("path") or "")[:500]
                try:
                    score = float(raw.get("score") or 0.0)
                except (TypeError, ValueError):
                    score = 0.0
                records.append({
                    "path": path,
                    "file_name": str(raw.get("file_name") or Path(path).name or "")[:200],
                    "sha256": str(raw.get("sha256") or "")[:64].lower(),
                    "verdict": str(raw.get("verdict") or ""),
                    "score": round(score, 4),
                    "detection": str(raw.get("detection") or "")[:200],
                    "reasons": [str(x)[:300] for x in (raw.get("reasons") or [])[:6]],
                })
        if not records:
            return {"ok": False, "error": "请先勾选要反馈的结果"}
        try:
            folder = Path(REPORTS_DIR) / "fp_feedback"
            folder.mkdir(parents=True, exist_ok=True)
            stamp = time.strftime("%Y%m%d_%H%M%S")
            target = folder / f"fp_feedback_{stamp}.json"
            payload = {
                "kind": "dreamav.false_positive_feedback",
                "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "app_version": str(__version__),
                "count": len(records),
                "items": records,
                "note": "仅包含文件路径、哈希与判定摘要，不包含文件内容；可手动删除后重新生成。",
            }
            target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"写入反馈包失败：{type(exc).__name__}: {exc}"}
        return {"ok": True, "path": str(target), "count": len(records)}

    # ------------------------------------------------------------ 一键应急处置剧本
    def _playbook_protected_path(self, path: str) -> bool:
        try:
            resolved = Path(path).expanduser().resolve()
        except OSError:
            return False
        roots: list[Path] = []
        for env_name in ("WINDIR", "ProgramFiles", "ProgramFiles(x86)"):
            value = os.environ.get(env_name)
            if value:
                roots.append(Path(value).resolve())
        if not roots:
            roots = [Path(r"C:\Windows"), Path(r"C:\Program Files"), Path(r"C:\Program Files (x86)")]
        for root in roots:
            try:
                resolved.relative_to(root)
                return True
            except (ValueError, OSError):
                continue
        return False

    @staticmethod
    def _extract_public_ip(iocs: Any) -> str:
        import ipaddress
        import re as _re

        texts: list[str] = []
        if isinstance(iocs, list):
            for item in iocs:
                if isinstance(item, dict):
                    texts.append(str(item.get("value") or item.get("text") or ""))
                else:
                    texts.append(str(item or ""))
        pat = _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        for text in texts:
            for ip_text in pat.findall(text):
                try:
                    ip = ipaddress.ip_address(ip_text)
                except ValueError:
                    continue
                if ip.is_global:
                    return ip_text
        return ""

    def incident_playbook_preview(self, trace_id: str = "", pid: Any = None, path: str = "",
                                  startup_id: str = "", remote_address: str = "",
                                  program: str = "", name: str = "") -> dict[str, Any]:
        """Preview available playbook actions and targets. Read-only; never executes."""
        import psutil

        target: dict[str, Any] = {
            "trace_id": str(trace_id or "").strip(),
            "pid": None, "path": "", "process": "", "rule_id": "",
            "startup_id": "", "startup_name": "", "remote_address": "",
            "program": "", "exe": "", "note_case": "",
        }
        trace: dict[str, Any] = {}
        if target["trace_id"]:
            detail = self.threat_trace_detail(target["trace_id"])
            if not detail.get("ok"):
                return detail if isinstance(detail, dict) else {"ok": False, "error": "读取溯源记录失败"}
            trace = detail.get("trace") or {}
            for key in ("path", "process", "rule_id"):
                if trace.get(key):
                    target[key] = str(trace.get(key))
            if trace.get("target") and not target["path"]:
                target["path"] = str(trace.get("target"))
            if trace.get("pid") not in (None, ""):
                try:
                    target["pid"] = int(trace.get("pid"))
                except (TypeError, ValueError):
                    pass
            target["remote_address"] = self._extract_public_ip(trace.get("ioc_items"))
            target["note_case"] = str(trace.get("case_note") or "")
            target["trace_title"] = str(trace.get("title") or "")
            target["trace_severity"] = str(trace.get("severity_label") or trace.get("severity") or "")
            target["decision_label"] = str(trace.get("decision_label") or trace.get("decision") or "")
        if pid not in (None, ""):
            try:
                target["pid"] = int(pid)
            except (TypeError, ValueError):
                pass
        if path:
            target["path"] = str(path)
        if name:
            target["process"] = str(name)
        if remote_address:
            target["remote_address"] = str(remote_address).strip()
        if program:
            target["program"] = str(program)
        exe_candidate = target["program"] or ""
        path_candidate = target["path"]
        if path_candidate and Path(path_candidate).is_file():
            if not exe_candidate and path_candidate.lower().endswith(".exe"):
                exe_candidate = path_candidate
            try:
                if not target["process"]:
                    target["process"] = psutil.Process(int(target["pid"])).name() if target["pid"] else Path(path_candidate).name
            except Exception:
                pass
        target["exe"] = exe_candidate or ""
        if not target["process"] and path_candidate:
            target["process"] = Path(path_candidate).name

        proc_exists = False
        proc_reason = "未提供进程 PID"
        proc_pid = target["pid"]
        if proc_pid:
            try:
                if int(proc_pid) <= 4 or int(proc_pid) == os.getpid():
                    proc_reason = "系统关键进程或 DreamAV 自身，拒绝操作"
                elif psutil.pid_exists(int(proc_pid)):
                    proc = psutil.Process(int(proc_pid))
                    if not target["process"]:
                        target["process"] = proc.name()
                    if not target["exe"]:
                        try:
                            target["exe"] = proc.exe()
                        except Exception:
                            pass
                    proc_exists = True
                    proc_reason = ""
                else:
                    proc_reason = "进程已退出"
            except Exception as exc:  # noqa: BLE001
                proc_reason = f"无法访问进程: {type(exc).__name__}"
        file_exists = bool(path_candidate and Path(path_candidate).is_file())
        file_protected = bool(file_exists and self._playbook_protected_path(path_candidate))
        file_reason = ""
        if not file_exists:
            file_reason = "没有可隔离的本地文件"
        elif file_protected:
            file_reason = "受保护系统目录中的文件，拒绝隔离"

        # 启动项自动匹配：按路径精确或命令包含文件名。
        startup_match = None
        try:
            startup_data = self.startup_items()
            startup_all = startup_data.get("items") if isinstance(startup_data, dict) else []
            if startup_id:
                startup_match = next((x for x in startup_all or [] if str(x.get("id")) == str(startup_id)), None)
            if startup_match is None and (path_candidate or target["process"]):
                p_low = path_candidate.lower()
                proc_low = str(target["process"] or "").lower()
                for item in startup_all or []:
                    ipath = str(item.get("path") or "").lower()
                    icmd = str(item.get("command") or "").lower()
                    if (p_low and (ipath == p_low or p_low in icmd)) or (proc_low and proc_low in icmd):
                        startup_match = item
                        break
        except Exception:
            startup_match = None
        if startup_match:
            target["startup_id"] = str(startup_match.get("id") or "")
            target["startup_name"] = str(startup_match.get("name") or startup_match.get("command") or "")
            target["startup_can_disable"] = bool(startup_match.get("can_disable"))
            target["startup_enabled"] = bool(startup_match.get("enabled"))
        else:
            target["startup_can_disable"] = False
            target["startup_enabled"] = False

        net_reason = ""
        if not target["remote_address"] and not target["exe"]:
            net_reason = "没有可封禁的公网 IP 或可执行文件"
        elif target["remote_address"] in ("127.0.0.1", "::1", "localhost"):
            net_reason = "本地回环地址无需封禁"

        actions = [
            {"id": "evidence", "label": "导出证据包 ZIP",
             "description": "保存时间线、目标信息与哈希清单，不包含文件内容",
             "available": bool(target["trace_id"] or pid or path_candidate),
             "reason": "" if (target["trace_id"] or pid or path_candidate) else "缺少案件/进程/文件目标",
             "default_selected": True, "danger": False},
            {"id": "suspend_process", "label": f"挂起进程（PID {proc_pid or '—'}）",
             "description": "先暂停进程执行，保留内存与句柄，便于取证",
             "available": proc_exists, "reason": proc_reason,
             "default_selected": bool(proc_exists and target["trace_id"]), "danger": False},
            {"id": "terminate_process", "label": f"结束进程（PID {proc_pid or '—'}）",
             "description": "终止目标进程；系统关键进程与 DreamAV 自身会被拒绝",
             "available": proc_exists, "reason": proc_reason,
             "default_selected": False, "danger": True},
            {"id": "quarantine_file", "label": "隔离样本文件",
             "description": "加密移入隔离区，可从隔离区还原；不覆盖其他文件",
             "available": bool(file_exists and not file_protected), "reason": file_reason,
             "default_selected": False, "danger": True},
            {"id": "block_network", "label": "封禁外联 IP / 程序",
             "description": ("封禁 " + (target["remote_address"] or target["exe"])) if (target["remote_address"] or target["exe"]) else "封禁远端地址或程序",
             "available": not net_reason, "reason": net_reason,
             "default_selected": False, "danger": False},
            {"id": "disable_startup", "label": "禁用关联启动项" + (f"（{target['startup_name'][:24]}）" if target["startup_name"] else ""),
             "description": "备份并禁用匹配的启动项，可在启动项管理里重新启用",
             "available": bool(target["startup_id"] and target["startup_can_disable"] and target["startup_enabled"]),
             "reason": ("" if target["startup_id"] and target["startup_can_disable"] and target["startup_enabled"]
                        else ("未匹配到启动项" if not target["startup_id"] else
                              ("启动项已禁用" if not target["startup_enabled"] else "该启动项不支持禁用"))),
             "default_selected": False, "danger": False},
            {"id": "mark_case", "label": "案件标记为处理中并写入备注",
             "description": "把溯源案件状态改为「处理中」，并记录本次处置",
             "available": bool(target["trace_id"]),
             "reason": "" if target["trace_id"] else "未提供溯源案件",
             "default_selected": bool(target["trace_id"]), "danger": False},
        ]
        return {"ok": True, "target": target, "actions": actions,
                "default_selected": [a["id"] for a in actions if a["available"] and a["default_selected"]],
                "ready": any(a["available"] for a in actions),
                "history": __import__("dreamav.gui_web.ops", fromlist=["playbook_history_load"]).playbook_history_load(self._enh_data_dir())}

    def incident_playbook_execute(self, trace_id: str = "", pid: Any = None, path: str = "",
                                  name: str = "", exe: str = "", actions: list[str] | None = None,
                                  note: str = "", startup_id: str = "", remote_address: str = "",
                                  program: str = "") -> dict[str, Any]:
        """Execute selected playbook actions sequentially, recording per-action results + audit."""
        import psutil

        from . import ops

        allowed = ("evidence", "suspend_process", "terminate_process", "quarantine_file",
                   "block_network", "disable_startup", "mark_case")
        selected = []
        for raw in actions or []:
            act = str(raw or "").strip().lower()
            if act in allowed and act not in selected:
                selected.append(act)
        if not selected:
            return {"ok": False, "error": "请至少勾选一个处置动作"}
        preview = self.incident_playbook_preview(
            trace_id=trace_id, pid=pid, path=path, startup_id=startup_id,
            remote_address=remote_address, program=program, name=name)
        if not preview.get("ok"):
            return preview
        target = dict(preview.get("target") or {})
        if exe:
            target["exe"] = str(exe)
        if program:
            target["program"] = str(program)
        labels = {a["id"]: a["label"] for a in preview.get("actions") or []}
        results: list[dict[str, Any]] = []

        def record(act: str, result: Any) -> None:
            res = result if isinstance(result, dict) else {"ok": bool(result)}
            if "ok" not in res and act == "mark_case" and not res.get("error"):
                res = {**res, "ok": True}
            results.append({"id": act, "label": labels.get(act, act),
                            "ok": bool(res.get("ok")), "error": str(res.get("error") or ""),
                            "result": res})

        evidence_path = ""
        trace_note = str(note or "").strip()
        for act in [a for a in allowed if a in selected]:
            try:
                if act == "evidence":
                    res = self.incident_evidence(target.get("pid"), target.get("path") or "",
                                                 note=("playbook " + str(trace_id)).strip())
                    if res.get("ok"):
                        evidence_path = str(res.get("path") or "")
                    record(act, res)
                elif act == "suspend_process":
                    proc_pid = target.get("pid")
                    if not proc_pid:
                        record(act, {"ok": False, "error": "缺少 PID"})
                    elif int(proc_pid) <= 4 or int(proc_pid) == os.getpid():
                        record(act, {"ok": False, "error": "拒绝挂起系统关键进程或 DreamAV 自身"})
                    else:
                        proc = psutil.Process(int(proc_pid))
                        proc.suspend()
                        record(act, {"ok": True, "pid": int(proc_pid), "name": proc.name()})
                elif act == "terminate_process":
                    if not target.get("pid"):
                        record(act, {"ok": False, "error": "缺少 PID"})
                    else:
                        record(act, self.threat_trace_act(
                            "terminate", trace_id=str(trace_id or ""),
                            pid=target.get("pid"), name=str(target.get("process") or ""),
                            exe=str(target.get("exe") or "")))
                elif act == "quarantine_file":
                    record(act, self.threat_trace_act(
                        "quarantine", trace_id=str(trace_id or ""),
                        path=str(target.get("path") or "")))
                elif act == "block_network":
                    record(act, self.network_quick_block(
                        remote_address=str(target.get("remote_address") or ""),
                        remote_port="", protocol="TCP", direction="Outbound",
                        program=str(target.get("exe") or target.get("program") or ""),
                        name=("DreamAV 剧本封禁 " + str(target.get("process") or trace_id or ""))[:80]))
                elif act == "disable_startup":
                    if not target.get("startup_id"):
                        record(act, {"ok": False, "error": "未匹配到可禁用启动项"})
                    else:
                        record(act, self.startup_disable(str(target["startup_id"])))
                elif act == "mark_case":
                    if not target.get("trace_id"):
                        record(act, {"ok": False, "error": "缺少案件 ID"})
                    else:
                        parts = []
                        if trace_note:
                            parts.append(trace_note)
                        done_labels = [r["label"] for r in results if r.get("ok")]
                        if done_labels:
                            parts.append("应急处置：" + "、".join(done_labels))
                        if evidence_path:
                            parts.append("证据包：" + Path(evidence_path).name)
                        case_note = "；".join(parts)[:500] or "已执行应急处置剧本"
                        engine = self._trace_engine_for(self._timeline())
                        res = engine.update_case(str(target["trace_id"]), status="investigating",
                                                 note=case_note)
                        record(act, res)
            except Exception as exc:  # noqa: BLE001
                record(act, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})

        success = sum(1 for item in results if item["ok"])
        failed = len(results) - success
        playbook_id = "PB-" + time.strftime("%Y%m%d-%H%M%S") + f"-{int(time.time() * 1000) % 1000:03d}"
        entry = {
            "id": playbook_id, "trace_id": str(trace_id or ""),
            "at": time.time(), "at_text": time.strftime("%Y-%m-%d %H:%M:%S"),
            "target": {k: target.get(k) for k in
                       ("pid", "path", "process", "trace_id", "remote_address", "startup_id")},
            "actions": [{"id": r["id"], "label": r["label"], "ok": r["ok"],
                         "error": r["error"]} for r in results],
            "success": success, "failed": failed, "note": str(note or "")[:300],
            "evidence_path": evidence_path,
        }
        ops.playbook_history_append(self._enh_data_dir(), entry)
        ops.audit(self._enh_data_dir(), "playbook", "execute",
                  f"{playbook_id} 执行 {len(results)} 个动作：成功 {success}，失败 {failed}",
                  ok=not failed, extra=entry)
        return {"ok": not failed, "playbook_id": playbook_id, "success": success,
                "failed": failed, "total": len(results), "actions": results,
                "evidence_path": evidence_path, "target": target}

    def incident_playbook_history(self) -> dict[str, Any]:
        from . import ops

        items = ops.playbook_history_load(self._enh_data_dir())
        return {"ok": True, "items": items, "count": len(items)}

    # ------------------------------------------------------------ 全局搜索（命令面板）
    def global_search(self, query: str = "", limit: int = 32) -> dict[str, Any]:
        """Search trace cases, guard rules, startup items and quarantine entries."""
        started = time.time()
        q = str(query or "").strip().lower()
        if not q:
            return {"ok": True, "query": "", "results": [], "elapsed_ms": 0.0}
        try:
            limit_n = max(4, min(int(limit), 60))
        except (TypeError, ValueError):
            limit_n = 32
        results: list[dict[str, Any]] = []

        try:
            engine = self._trace_engine_for(self._timeline())
            data = engine.list(limit=8, query=q, include_ignored=True, sort="newest")
            for trace in data.get("traces") or []:
                results.append({
                    "type": "trace", "group": "威胁溯源", "id": str(trace.get("id") or ""),
                    "title": str(trace.get("title") or trace.get("id") or ""),
                    "subtitle": f"{trace.get('severity_label') or trace.get('severity') or ''} · "
                                f"{trace.get('decision_label') or trace.get('decision') or ''} · "
                                f"{(trace.get('process') or '')[:40]}",
                    "action": "trace", "payload": {"id": str(trace.get("id") or "")},
                })
        except Exception:
            pass

        try:
            rules = self.guard_rules_search(query=q, limit=6)
            for rule in rules.get("rules") or []:
                rid = str(rule.get("id") or "")
                if not rid:
                    continue
                results.append({
                    "type": "rule", "group": "规则中心", "id": rid,
                    "title": str(rule.get("name") or rid),
                    "subtitle": f"{rule.get('target') or ''} · {rule.get('severity') or ''} · "
                                f"{rule.get('pattern') or ''}"[:90],
                    "action": "rule", "payload": {"id": rid},
                })
        except Exception:
            pass

        try:
            startup = self.startup_items()
            matches = 0
            for item in startup.get("items") or []:
                hay = " ".join(str(item.get(k) or "") for k in
                               ("name", "command", "path", "source", "id")).lower()
                if q not in hay:
                    continue
                results.append({
                    "type": "startup", "group": "启动项", "id": str(item.get("id") or ""),
                    "title": str(item.get("name") or item.get("command") or "启动项"),
                    "subtitle": f"{'已启用' if item.get('enabled') else '已禁用'} · "
                                f"{item.get('source') or ''} · {item.get('risk_label') or ''}",
                    "action": "startup", "payload": {"id": str(item.get("id") or "")},
                })
                matches += 1
                if matches >= 5:
                    break
        except Exception:
            pass

        try:
            qvault = Quarantine(PROJECT_ROOT / "data" / "quarantine")
            matched = 0
            for item in qvault.list_entries():
                hay = " ".join(str(item.get(k) or "") for k in
                               ("sha256", "original_path", "verdict", "quarantined_at")).lower()
                if q not in hay:
                    continue
                sha = str(item.get("sha256") or "").lower()
                results.append({
                    "type": "quarantine", "group": "隔离区", "id": sha,
                    "title": Path(str(item.get("original_path") or sha)).name or sha[:16],
                    "subtitle": f"{item.get('verdict') or ''} · {item.get('quarantined_at') or ''} · {sha[:16]}…",
                    "action": "quarantine", "payload": {"sha256": sha},
                })
                matched += 1
                if matched >= 5:
                    break
        except Exception:
            pass

        try:
            results.extend(self._log_center_obj().search(q, limit=5))
        except Exception:
            pass

        return {"ok": True, "query": q, "results": results[:limit_n],
                "total": len(results), "elapsed_ms": round((time.time() - started) * 1000, 1)}

    # ------------------------------------------------------------ 烛龙 反病毒引擎（内部 key/API 兼容 cobra）
    def _cobra_runtime(self) -> Any:
        """返回与 ScanEngine 共享的烛龙实例；若扫描器未加载烛龙，则按配置路径新建面板实例。"""
        if self.engine is None:
            self.engine = _new_scan_engine(load_config(), use_cnn=True, use_yara=True, use_enzyme=True)
        runtime = getattr(self.engine, "cobra", None)
        if runtime is not None:
            return runtime
        runtime = getattr(self, "_cobra_fallback", None)
        if runtime is None:
            from ..cobra import CobraEngine

            cfg = load_config()
            dna_raw = str(cfg.get("cobra.dna_path", "") or "").strip()
            clean_raw = str(cfg.get("cobra.clean_dir", "") or "").strip()
            dna_path = Path(dna_raw) if dna_raw else None
            if dna_path is not None and not dna_path.is_absolute():
                dna_path = PROJECT_ROOT / dna_path
            clean_dir = Path(clean_raw) if clean_raw else None
            if clean_dir is not None and not clean_dir.is_absolute():
                clean_dir = PROJECT_ROOT / clean_dir
            runtime = CobraEngine(dna_path=dna_path, clean_dir=clean_dir)
            self._cobra_fallback = runtime
        return runtime

    def _cobra_payload(self, runtime: Any) -> dict[str, Any]:
        caps = runtime.capabilities()
        caps["families"] = runtime.list_families()
        caps["clean_dir"] = str(runtime.clean_dir) if runtime.clean_dir is not None else str(PROJECT_ROOT / "data" / "cobra" / "cleaned")
        caps["engine_loaded"] = bool(getattr(self.engine, "cobra", None) is not None)
        caps["engine_enabled"] = bool(
            self.engine is not None and "cobra" in set(getattr(self.engine, "enabled_engines", set()) or set())
        )
        return caps

    def cobra_status(self) -> dict[str, Any]:
        try:
            runtime = self._cobra_runtime()
            return {"ok": True, **self._cobra_payload(runtime)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cobra_inspect(self, path: str = "") -> dict[str, Any]:
        """只读预览：识别对象类型、调度计划、DNA 匹配与清理副本是否可用（不写文件）。"""
        src = Path(str(path or "").strip())
        if not str(src):
            return {"ok": False, "error": "请填写要识别的文件路径"}
        if not src.is_file():
            return {"ok": False, "error": "文件不存在或不是普通文件"}
        try:
            st = src.stat()
            if st.st_size > 64 * 1024 * 1024:
                return {"ok": False, "error": "预览上限 64MB，请直接用扫描任务分析大文件"}
            data = src.read_bytes()
        except OSError as exc:
            return {"ok": False, "error": f"读取文件失败: {type(exc).__name__}"}
        try:
            runtime = self._cobra_runtime()
            result = runtime.analyze(data, src.name)
            return {
                "ok": True, "path": str(src), "size": len(data),
                "analysis": result,
                "clean_available": bool((result.get("repair") or {}).get("available")),
                "clean_hint": str((result.get("repair") or {}).get("label") or ""),
            }
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cobra_dna_learn(self, path: str = "", family: str = "", note: str = "") -> dict[str, Any]:
        from . import ops

        src = Path(str(path or "").strip())
        if not str(src) or not src.is_file():
            return {"ok": False, "error": "样本文件不存在"}
        try:
            if src.stat().st_size > 32 * 1024 * 1024:
                return {"ok": False, "error": "学习样本上限 32MB"}
            data = src.read_bytes()
            runtime = self._cobra_runtime()
            res = runtime.learn_bytes(data, family, name=src.name, note=str(note or ""))
            ops.audit(self._enh_data_dir(), "cobra", "dna_learn",
                      f"学习 DNA 家族 {res.get('family')}：{src.name}（新增 {res.get('added_fragments')} 片段）",
                      ok=True, extra={"family": res.get("family"), "sha256": res.get("sample_sha256")})
            return {"ok": True, **res, "families": runtime.list_families(),
                    "stats": runtime.stats()}
        except (ValueError, FileNotFoundError) as exc:
            ops.audit(self._enh_data_dir(), "cobra", "dna_learn", f"学习失败: {exc}", ok=False)
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cobra_dna_remove(self, family: str = "") -> dict[str, Any]:
        from . import ops

        name = str(family or "").strip()
        if not name:
            return {"ok": False, "error": "缺少家族名称"}
        try:
            runtime = self._cobra_runtime()
            removed = runtime.remove_family(name)
            ops.audit(self._enh_data_dir(), "cobra", "dna_remove",
                      f"删除 DNA 家族 {name}", ok=bool(removed))
            return {"ok": bool(removed), "removed": bool(removed), "family": name,
                    "error": "" if removed else "家族不存在",
                    "families": runtime.list_families(), "stats": runtime.stats()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def cobra_clean(self, path: str = "") -> dict[str, Any]:
        """生成清理副本（宏文档剥离 VBA / PE 剥离可疑 overlay），绝不修改原文件。"""
        from ..cobra import clean_file
        from . import ops

        src = Path(str(path or "").strip())
        if not str(src) or not src.is_file():
            return {"ok": False, "error": "原文件不存在或不是普通文件"}
        try:
            runtime = self._cobra_runtime()
            out_dir = runtime.clean_dir
            if out_dir is None:
                out_dir = PROJECT_ROOT / "data" / "cobra" / "cleaned"
            report = clean_file(src, out_dir=out_dir)
            detail = (f"清理副本：{src.name} → {Path(report.get('output_path', '')).name}"
                      if report.get("ok") else f"清理副本失败：{report.get('reason', '未知原因')}")
            ops.audit(self._enh_data_dir(), "cobra", "clean_copy", detail,
                      ok=bool(report.get("ok")),
                      extra={"source": str(src), "output": report.get("output_path", ""),
                             "strategy": report.get("strategy", "")})
            return {"ok": bool(report.get("ok")), **report}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def ops_audit(self, limit: int = 80) -> dict[str, Any]:
        from . import ops

        items = ops.audit_tail(self._enh_data_dir(), limit=limit)
        return {"ok": True, "items": items, "count": len(items)}


def _result_payload(result: ScanResult) -> dict[str, Any]:
    data = result.to_dict()
    # 前端只需要证据与判定，factors 太大就不传了
    data.pop("factors", None)
    return data

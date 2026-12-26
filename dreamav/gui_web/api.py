"""WebView2 界面的 Python 侧桥接层。

设计要点：
1. **不做长时间阻塞**：JS 调用必须秒回，扫描放到后台线程，前端靠轮询拿事件；
2. **事件队列**：扫描结果逐条入队，前端 poll 取走，避免大数组一次性穿桥；
3. **可测试**：所有方法都能在无 GUI 环境下直接调用（tools/test_webapi.py 就是这么做验证的）。
"""

from __future__ import annotations

import json
import math
import os
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Iterable, Iterator

from ..config import DATA_DIR, PROJECT_ROOT, REPORTS_DIR, load_config
from ..access_control import AccessControl, AccessError, METHOD_WINDOWS, METHOD_PASSWORD
from ..elevation import elevation_status
from ..logging_setup import LOG_FILE, get_logger, tail
from ..scan import history as scan_history
from ..scan import schedule as scan_schedule
from ..scan.engine import ScanEngine
from ..scan.quarantine import Quarantine
from ..scan.verdict import ScanResult, Verdict
from ..sandboxcatch_mcp import McpError, SandboxCatchMcp, load_mcp_config, save_mcp_config
from ..network_control import NetworkControl, NetworkControlError, default_policy as default_network_policy

log = get_logger("webui")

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
# 快速：默认引擎组合 + 不做拆包，适合「快速/全盘」；深度：加壳识别/拆包；
# 极深：全引擎 + 最大拆解深度 + 不复用任何缓存（自定义扫描的默认值）。
_FAST_ENGINES = ["tree", "cnn", "yara", "hashes", "knn", "openset",
                 "modern", "scripts", "fpguard", "receptor"]
_DEEP_ENGINES = _FAST_ENGINES + ["packers", "enzyme"]
_ULTRA_ENGINES = _DEEP_ENGINES + ["vision"]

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


def _iter_target_files(
    engine: ScanEngine,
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


def _cached_result(path: Path, size: int, hit: dict[str, Any]) -> ScanResult:
    return ScanResult(
        path=str(path),
        sha256=str(hit.get("sha256") or ""),
        size=int(size),
        verdict=Verdict.CLEAN,
        score=float(hit.get("score") or 0.0),
        reasons=["增量索引命中：文件未变化，快速扫描跳过重扫（深度/极深会重扫）"],
        cached=True,
    )


MAX_SAFE_RESULTS = 4000


class WebApi:
    """暴露给 JS 的全部能力。每个方法都返回可 JSON 序列化的结构。"""

    def __init__(self, project_root: str | Path | None = None) -> None:
        self.root = Path(project_root) if project_root else PROJECT_ROOT
        self.window: Any = None
        self.engine: ScanEngine | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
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
        self._pending_categories: list[str] = []
        self._scan_use_index = True
        self._scan_started_at = 0.0
        self._scan_target_count = 0
        self._scan_source = "manual"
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
        self._last_scan_log = ""
        # 手动深入分析（沙箱式本地模拟）的后台任务表
        self._deep_jobs: dict[str, dict[str, Any]] = {}
        self._deep_lock = threading.Lock()
        # 主动防御（R3 用户态）运行时
        self._guard: Any = None
        self._guard_lock = threading.RLock()
        self._guard_stop_lock = threading.Lock()
        self._guard_stop_requested = threading.Event()
        self._guard_starting = False
        self._guard_wesp_stop_error = ""
        self._guard_ruleset: Any = None
        self._ai_rule_advisor: Any = None
        self._user_vault: Any = None
        self._vault_backup_manager: Any = None
        self._user_vault_lock = threading.RLock()
        self._access = AccessControl()
        self._network_control = NetworkControl()
        self._timeline_store: Any = None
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

    # ------------------------------------------------------------ 基础
    def get_status(self) -> dict[str, Any]:
        try:
            config = load_config()
            # 首次进入界面时就把引擎建好，引擎页才能显示真实的加载状态
            if self.engine is None:
                self.engine = ScanEngine(config, use_cnn=True, use_yara=True, use_enzyme=True)
            info = self.engine.describe()
            return {
                "ok": True,
                "version": __import__("dreamav").__version__,
                "root": str(self.root),
                "thresholds": {
                    "malicious": config.malicious_threshold,
                    "suspicious": config.suspicious_threshold,
                },
                "models": {
                    "tree": config.tree_model_path.exists(),
                    "cnn": config.cnn_model_path.exists(),
                },
                "admin": elevation_status(),
                "engines": info.get("engines", []),
                "engine_summary": info.get("engine_summary", ""),
                # 用户可开关引擎的真实默认/当前选择：界面复选框必须跟配置一致，
                # 不能再用 JS 里写死的一份列表（config engines.enabled 会被无视）。
                "engine_selection": info.get("engine_selection", {}),
                "signature_trust": info.get("signature_trust", {}),
                "packers": info.get("packers"),
                "notes": self.engine.load_notes,
                "log_file": str(LOG_FILE),
                "last_scan_log": self._last_scan_log,
                "scan_profiles": {key: value["label"] for key, value in SCAN_PROFILES.items()},
                "reports_dir": str(REPORTS_DIR),
            }
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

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

    # ------------------------------------------------------------ 目录树选择
    @staticmethod
    def _expand_env(text: str) -> str:
        import os
        import re

        def _replace(match: "re.Match[str]") -> str:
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
        """原生目录选择：IFileOpenDialog，支持一次选中多个目录。

        旧实现用 SHBrowseForFolderW，一次只能选一个；现在 WebView2 宿主下
        直接调 COM 的多选目录对话框（实现与兜底见 ``folder_picker.py``）。
        """
        from .folder_picker import pick_folders

        return pick_folders()

    def pick_folders(self) -> list[str]:
        """原生目录选择：pywebview 可用时走它，否则退回 shell32 对话框。"""
        if self.window is not None:
            try:
                import webview

                selected = self.window.create_file_dialog(
                    webview.FileDialog.FOLDER, allow_multiple=True
                )
                if selected:
                    return list(selected)
            except Exception as exc:
                log.warning("pywebview 选择目录失败，改用 Win32 对话框: %s", exc)
        return self._pick_folder_win32()

    # ------------------------------------------------------------ 扫描
    def start_scan(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._progress.get("running"):
            return {"ok": False, "error": "已有扫描在进行中"}
        # running 标志在 done 事件之前刚清零时，旧线程可能还在关闭日志/索引。
        # 此时不能再启动，否则旧线程的收尾会覆盖新扫描的日志和结果状态。
        if getattr(self, "_thread", None) is not None and self._thread.is_alive():
            return {"ok": False, "error": "上一轮扫描正在收尾，请稍后再试"}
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
            self._results = []
            self._clean_results = []
            self._seen_paths = set()
            self._events.clear()
            self._progress = {"done": 0, "total": 0, "phase": "正在加载引擎…", "running": True,
                              "threats": 0, "clean": 0, "cached": 0}
            self._started_at = time.time()
            self._scan_started_at = self._started_at
            self._scan_target_count = len(targets) + len(category_ids)
            self._scan_source = (
                "removable" if options.get("_removable")
                else "schedule" if payload.get("_scheduled") else "manual"
            )
            self._scan_profile = profile_name
            self._scan_engines = engines
            self._scan_depth = depth
            self._scan_mode = mode
            self._scan_show_all = bool(options.get("show_all"))
            self._scan_categories = []
            self._pending_categories = list(category_ids)
            self._scan_use_index = bool(profile["use_index"]) and bool(
                config.get("scan.use_index", True))
            self._scan_log, self._scan_log_path = self._open_scan_log()
            self._last_scan_log = str(self._scan_log_path or "")
            self.engine = ScanEngine(
                config,
                engines=engines,
                use_cnn="cnn" in engines,
                use_yara="yara" in engines,
                use_enzyme="enzyme" in engines,
            )
            if self.engine.enzyme is not None:
                self.engine.enzyme.max_depth = depth
            # 让引擎把六个引擎的加载状态报给前端
            self._emit({"type": "engine", "payload": self.engine.describe()})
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
            if handle.tell() > 256 * 1024 * 1024:
                self._close_scan_log()
                return
            handle.write(json.dumps({
                "ts": round(time.time(), 3),
                "path": str(result.path),
                "verdict": getattr(getattr(result, "verdict", None), "value", "error"),
                "score": float(getattr(result, "score", 0.0) or 0.0),
                "sha256": str(getattr(result, "sha256", "") or ""),
                "size": int(getattr(result, "size", 0) or 0),
                "cached": bool(cached),
                "reasons": list(getattr(result, "reasons", []) or [])[:4],
            }, ensure_ascii=False) + "\n")
        except Exception:  # noqa: BLE001 - 磁盘满/句柄失效时静默停写
            self._close_scan_log()

    def _close_scan_log(self) -> None:
        handle, self._scan_log = self._scan_log, None
        if handle is not None:
            try:
                handle.close()
            except Exception:  # noqa: BLE001
                pass

    def _run_scan(self, targets: list[Path]) -> None:
        assert self.engine is not None
        index = None
        stats = {"scanned": 0, "clean": 0, "malicious": 0, "suspicious": 0,
                 "errors": 0, "cached": 0}
        profile = SCAN_PROFILES.get(self._scan_profile, SCAN_PROFILES["fast"])
        last_emit = 0.0
        try:
            pending_categories = list(self._pending_categories)
            if pending_categories:
                from ..scan.categories import resolve as resolve_category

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
                        continue
                    if not info.get("ok") or not info.get("available"):
                        continue
                    paths = [Path(item) for item in (info.get("paths") or [])
                             if Path(item).exists()]
                    if not paths:
                        continue
                    merged.extend(paths)
                    self._scan_categories.append({
                        "id": info.get("id"), "label": info.get("label"),
                        "count": len(paths), "note": info.get("note", ""),
                    })
                targets = merged
                log.info("系统项目解析完成: %s",
                         [(item["id"], item["count"]) for item in self._scan_categories])
            targets = _dedupe_targets(targets)
            quick_shallow = self._scan_mode == "quick"
            if self._scan_use_index:
                try:
                    from ..config import CACHE_DIR
                    from ..scan.cache import namespace_for
                    from ..scan.index import ScanIndex

                    # 引擎选择/深度也进命名空间：只用哈希名单扫过的 clean 结论，
                    # 不能被「后续开了 YARA 的快速扫描」直接复用。
                    selection = ",".join(sorted(self._scan_engines or []))
                    namespace = (f"{namespace_for(self.engine.config)}"
                                 f"|engines={selection}|depth={self._scan_depth}")
                    index = ScanIndex(CACHE_DIR / "scan_index.sqlite", namespace).open()
                except Exception as exc:  # noqa: BLE001 - 索引坏了就全量扫
                    log.warning("增量索引不可用: %s", exc)
                    index = None

            seen: set[str] = set()
            cached_pending: deque[ScanResult] = deque()
            discovered = 0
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
                counts = {
                    "done": stats["scanned"], "total": 0,
                    "threats": stats["malicious"] + stats["suspicious"],
                    "clean": stats["clean"], "cached": stats["cached"],
                }
                with self._lock:
                    self._progress.update(counts)
                self._emit({"type": "progress", **counts})

            def record(result: ScanResult, *, cached: bool = False) -> None:
                key = os.path.normcase(os.path.abspath(str(result.path)))
                if key in seen:
                    return
                seen.add(key)
                verdict = getattr(getattr(result, "verdict", None), "value", "error")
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
                self._scan_log_write(result, cached=cached)
                # 安全文件先缓存，界面打开“安全文件”时可立即取回；
                # 默认事件流仍只发威胁，保持既有 API 语义。
                if verdict not in THREAT_VERDICTS and verdict != "error":
                    with self._lock:
                        if len(self._clean_results) < MAX_SAFE_RESULTS:
                            self._clean_results.append(result)
                if verdict in THREAT_VERDICTS or verdict == "error" or self._scan_show_all:
                    with self._lock:
                        self._results.append(result)
                    self._emit({"type": "result", "payload": _result_payload(result)})
                if verdict in THREAT_VERDICTS:
                    self._auto_submit_path(
                        result.path, source=self._scan_source or "scan",
                        verdict=verdict, score=float(getattr(result, "score", 0.0) or 0.0),
                        sha256=str(getattr(result, "sha256", "") or ""),
                        reason="本地扫描命中")
                if index is not None and verdict == "clean" and not cached:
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
                    record(cached_pending.popleft(), cached=True)
                emit_progress()

            def feed() -> Iterator[str]:
                nonlocal discovered
                for path in _iter_target_files(self.engine, targets,
                                               quick_shallow=quick_shallow):
                    if self._stop.is_set():
                        return
                    try:
                        stat = path.stat()
                    except OSError:
                        continue
                    discovered += 1
                    hit = (index.lookup(path, stat.st_size, stat.st_mtime_ns)
                           if index is not None else None)
                    if hit is not None:
                        cached_pending.append(_cached_result(path, stat.st_size, hit))
                        if len(cached_pending) >= 64:
                            drain_cached()
                        continue
                    yield str(path)

            source = feed()
            prefetch: list[str] = []
            for _ in range(64):
                try:
                    prefetch.append(next(source))
                except StopIteration:
                    break
            exhausted = len(prefetch) < 64

            if exhausted:
                # 小批量：复用已建好的引擎，避免进程池启动成本。
                for path in prefetch:
                    if self._stop.is_set():
                        break
                    try:
                        result = self.engine.scan_file(path)
                    except Exception as exc:  # noqa: BLE001 - 单文件失败不中断
                        result = ScanResult(path, "", 0, Verdict.ERROR, 0.0,
                                            reasons=[f"{type(exc).__name__}: {exc}"])
                    record(result)
                    drain_cached()
            else:
                from ..scan.parallel import scan_stream

                def chained() -> Iterator[str]:
                    yield from prefetch
                    yield from source

                def on_chunk(chunk: list[ScanResult]) -> None:
                    drain_cached()
                    for result in chunk:
                        record(result)
                    emit_progress()

                workers = min(6, max(1, (os.cpu_count() or 4) // 2))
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
                    },
                    on_chunk=on_chunk,
                    stop=self._stop.is_set,
                )
            drain_cached()
            emit_progress(force=True)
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
            })
            log.info("Web 扫描结束: %d 个文件（%s），威胁 %d 个，日志 %s",
                     stats["scanned"], profile["label"],
                     stats["malicious"] + stats["suspicious"], self._scan_log_path or "-")
        except Exception as exc:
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
                self._progress["phase"] = "完成"
            self._last_scan_log = str(self._scan_log_path or "")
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
            }
            return scan_history.append(entry)
        except Exception as exc:  # noqa: BLE001 - 历史写失败不影响扫描
            log.warning("扫描历史写入失败: %s", exc)
            return None

    def scan_running(self) -> dict[str, Any]:
        with self._lock:
            progress = dict(self._progress)
        return {
            "ok": True,
            "running": bool(progress.get("running")),
            "progress": progress,
            "source": self._scan_source,
            "auto_removable": self._scan_source == "removable",
            "started_at": self._scan_started_at,
        }

    def stop_scan(self) -> dict[str, Any]:
        self._stop.set()
        return {"ok": True}

    def poll_events(self) -> dict[str, Any]:
        with self._lock:
            events = list(self._events)
            self._events.clear()
            progress = dict(self._progress)
        return {"events": events, "progress": progress, "elapsed": round(time.time() - self._started_at, 1)}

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
                            str(item.get("id")), ok=False, message="没有可扫描的目标")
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
            self._scheduler_stop.wait(20.0)

    def _schedule_payload(self, item: dict[str, Any]) -> dict[str, Any] | None:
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

    def scan_schedules(self) -> dict[str, Any]:
        try:
            schedules = scan_schedule.list_items()
            items = scan_history.load(30)
            return {
                "ok": True,
                "schedules": schedules,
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
                return {"ok": False, "error": "没有可扫描的目标"}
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
                    "评分是配置评分，不是安全认证",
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
                f"- 安全评分：**{score.get('score', 0)} / 100**（{score.get('grade', '')}）",
                f"- 说明：{score.get('note', '')}",
                "",
                "## 评分构成",
                "",
                "| 项目 | 得分 | 状态 |",
                "|---|---:|---|",
            ]
            for item in components:
                lines.append(f"| {item.get('label', '')} | {item.get('points', 0)}/{item.get('max', 0)} | {'正常' if item.get('ok') else '待改善'} |")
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

    def _wesp(self) -> Any:
        if self._wesp_monitor is not None:
            return self._wesp_monitor
        with self._guard_lock:
            if self._wesp_monitor is None:
                from ..wesp.monitor import WespMonitor

                self._wesp_monitor = WespMonitor(self._ruleset())
            return self._wesp_monitor

    def backend_get(self) -> dict[str, Any]:
        try:
            cfg = load_config()
            backend = str(cfg.get("security.backend", "wesp") or "wesp").lower()
            if backend not in ("wesp", "r0"):
                backend = "wesp"
            return {"ok": True, "backend": backend,
                    "options": [
                        {"id": "wesp", "label": "WESP（事件监控）"},
                        {"id": "r0", "label": "自研驱动（R0，扩展性强）"},
                    ]}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def backend_set(self, backend: str = "wesp") -> dict[str, Any]:
        value = str(backend or "").lower()
        if value not in ("wesp", "r0"):
            return {"ok": False, "error": "backend 只能是 wesp 或 r0"}
        try:
            cfg = load_config()
            cfg.set("security.backend", value)
            cfg.save()
            return {"ok": True, "backend": value}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _on_wesp_event(self, guard: Any, event: dict[str, Any]) -> None:
        if guard is None or not guard.running:
            return
        event_name = str(event.get("event") or "")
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
                if not sensitive:
                    return
                guard.record_external_event(
                    "registry", "wesp_registry", path, "suspicious", 0.0,
                    f"WESP 注册表事件 {event_name}", backend="wesp")
                return
            if guard.scan_external_file(path, "wesp"):
                return
            reason = str(event.get("risk_reason") or "用户可写目录文件事件")
            guard.record_external_event(
                "file", "wesp_file", path, "suspicious", 0.55,
                f"WESP {reason}（{event_name}，仅告警）", backend="wesp")
            return
        label = str(event.get("rule_label") or event.get("rule") or "")
        if not label:
            return
        severity = str(event.get("severity") or "medium").lower()
        verdict = "malicious" if severity == "critical" else (
            "suspicious" if severity in ("high", "medium") else "info")
        command_line = str(event.get("command_line") or "")
        detail = f"WESP 命令行规则命中：{label}"
        if command_line:
            detail += f"；命令行：{command_line[:300]}"
        guard.record_external_event(
            "process", "wesp_rule", str(event.get("image") or ""),
            verdict, 0.0, detail,
            pid=event.get("pid"), rule=str(event.get("rule") or ""),
            policy_generation=event.get("policy_generation"),
            command_line=command_line, backend="wesp",
        )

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

    # ------------------------------------------------------------ 扫描排除项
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
                            verify_signatures: bool = False) -> dict[str, Any]:
        try:
            from ..scan import netmon

            return netmon.list_connections(limit=limit, include_loopback=include_loopback,
                                           verify_signatures=bool(verify_signatures))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "connections": [], "total": 0}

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
                  program: str = "", name: str = "", backend: str = "") -> dict[str, Any]:
        from ..network import wfp_backend

        return wfp_backend.block(remote_address, remote_port, protocol, direction, program, name, backend)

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
        """Read this process' experimental PPL-like protection bytes."""
        try:
            from ..r0.client import R0Client

            with R0Client(read_only=True) as client:
                return {"ok": True, **client.self_protection_status()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "applied": False}

    def r0_self_protection_set(self, enabled: bool = False) -> dict[str, Any]:
        """Enable/disable experimental self-only PPL-like protection."""
        try:
            from ..r0.client import R0Client

            with R0Client() as client:
                return client.set_self_protection(bool(enabled), confirmed=True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "applied": False}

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

    # ------------------------------------------------------------ 恶意网址库
    def url_library_status(self) -> dict[str, Any]:
        try:
            from ..scan import url_library

            return {"ok": True, **url_library.status(),
                    "auto": {"enabled": self._url_auto_enabled,
                             "interval_hours": self._url_auto_interval_h,
                             "last": self._url_auto_last}}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_import_text(self, text: str, source: str = "Huorong 导出",
                        source_file: str = "") -> dict[str, Any]:
        try:
            from ..scan import url_library

            payload = url_library.import_text(
                str(text or ""), source=source, source_file=source_file)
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

            return url_feeds.update(feed_ids, include_optional=bool(include_optional))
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

    def url_lookup(self, domain: str) -> dict[str, Any]:
        try:
            from ..scan import url_library
            from ..scan import url_allowlist

            query = str(domain or "")
            allowed = url_allowlist.match_domain(query)
            if allowed is not None:
                return {"ok": True, "found": False, "allowed": True,
                        "allow_rule": allowed,
                        "domain": url_library.normalize_domain(query)}
            item = url_library.lookup_domain(query)
            return {"ok": True, "found": item is not None, "item": item}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_allowlist_status(self) -> dict[str, Any]:
        try:
            from ..scan import url_allowlist

            return {"ok": True, **url_allowlist.status()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def url_allowlist_add(self, pattern: str, note: str = "") -> dict[str, Any]:
        try:
            from ..scan import url_allowlist

            rule = url_allowlist.add_rule(str(pattern or ""), str(note or ""))
            return {"ok": True, "rule": rule,
                    "count": url_allowlist.status().get("enabled_count", 0)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def url_allowlist_update(self, rule_id: str, pattern: Any = None, note: Any = None,
                             enabled: Any = None,
                             expected_revision: Any = None) -> dict[str, Any]:
        try:
            from ..scan import url_allowlist

            rule = url_allowlist.update_rule(
                str(rule_id or ""), pattern=pattern, note=note, enabled=enabled,
                expected_revision=expected_revision)
            return {"ok": True, "rule": rule,
                    "count": url_allowlist.status().get("enabled_count", 0)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def url_allowlist_remove(self, rule_id: str,
                             expected_revision: Any = None) -> dict[str, Any]:
        try:
            from ..scan import url_allowlist

            removed = url_allowlist.remove_rule(str(rule_id or ""),
                                                expected_revision=expected_revision)
            if not removed:
                return {"ok": False, "error": "Web 白名单规则不存在"}
            return {"ok": True, "removed": str(rule_id),
                    "count": url_allowlist.status().get("enabled_count", 0)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def url_clear(self) -> dict[str, Any]:
        try:
            from ..scan import url_library

            return {"ok": True, "removed": url_library.clear()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 邮件附件扫描
    def notify_environment(self) -> dict[str, Any]:
        """只读探测全屏/游戏/演示/系统勿扰状态；失败时 fail-open。"""
        try:
            from ..notify_quiet import query_notification_environment

            return query_notification_environment()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "supported": False, "quiet": False,
                    "state_code": -1, "state": "unknown", "state_label": "探测失败",
                    "foreground_process": "", "error": f"{type(exc).__name__}: {exc}"}

    def privacy_audit(self) -> dict[str, Any]:
        try:
            from ..privacy import audit_privacy

            return audit_privacy()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "supported": False, "read_only": True,
                    "error": f"{type(exc).__name__}: {exc}", "capabilities": []}

    def privacy_open_settings(self) -> dict[str, Any]:
        try:
            from ..privacy import open_windows_privacy_settings

            return open_windows_privacy_settings()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def mail_capabilities(self) -> dict[str, Any]:
        try:
            from ..scan import mail

            return mail.capabilities()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def mail_pick_file(self) -> dict[str, Any]:
        try:
            from .folder_picker import pick_files

            paths = pick_files("选择要扫描的 .eml 或 Outlook .msg 邮件", multiple=False)
            return {"ok": True, "paths": [str(item) for item in paths]}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "paths": []}

    def mail_scan(self, path: str) -> dict[str, Any]:
        """在内存中解码 .eml 附件并交给引擎；正文链接只做本地 URL 库/白名单比对。"""
        try:
            from ..scan import mail

            raw_path = str(path or "").strip()
            if not raw_path:
                return {"ok": False, "error": "请先选择 .eml 邮件文件", "verdict": "error",
                        "attachments": []}
            target = Path(raw_path).expanduser()
            engine = self.engine
            if engine is None:
                engine = ScanEngine(load_config(), use_cnn=True, use_yara=True, use_enzyme=True)
                self.engine = engine

            def scanner(data: bytes, label: str) -> Any:
                return engine.scan_bytes(data, label=label, detached=True)

            def local_url_lookup(url: str, host: str) -> dict[str, Any]:
                from ..scan import url_allowlist, url_library

                allowed = url_allowlist.match_domain(host)
                if allowed is not None:
                    return {"verdict": "allowed",
                            "allow_pattern": str((allowed or {}).get("pattern") or "")}
                item = url_library.lookup_domain(host)
                if item is not None:
                    return {"verdict": "malicious",
                            "matched_domain": str(item.get("matched_domain") or item.get("domain") or host),
                            "match_type": str(item.get("match_type") or "exact"),
                            "categories": item.get("categories") or [],
                            "sources": item.get("sources") or []}
                return {"verdict": "unknown"}

            return mail.scan_email_file(target, scanner, url_lookup=local_url_lookup)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc), "verdict": "error", "attachments": []}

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
            from ..scan.removable import list_removable_drives, RemovableWatcher

            if self._removable is None:
                self._removable = RemovableWatcher(self._on_removable_event)
            self._removable.poll_once()
            status = self._removable.status()
            # 基线为空但实际有盘时也返回当前盘（用户打开面板即可见）。
            if not status.get("drives"):
                status["drives"] = list_removable_drives()
            status["auto_scan"] = bool(self._removable_auto)
            return {"ok": True, **status}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ SandboxCatch MCP
    def _mcp_client(self) -> SandboxCatchMcp:
        cfg = load_mcp_config()
        if not cfg.configured:
            raise McpError("尚未配置 SandboxCatch MCP token；请先在 SandboxCatch 的 MCP 设置中生成并填入。")
        return SandboxCatchMcp(cfg, timeout_s=15.0)

    def mcp_config(self) -> dict[str, Any]:
        cfg = load_mcp_config()
        return {
            "ok": True,
            "endpoint": cfg.endpoint,
            "token_configured": bool(cfg.token),
            "allow_control": cfg.allow_control,
            "host": cfg.endpoint_host,
        }

    def mcp_save_config(self, endpoint: str, token: str, allow_control: bool) -> dict[str, Any]:
        try:
            save_mcp_config(str(endpoint), str(token or ""), bool(allow_control))
            return self.mcp_config()
        except Exception as exc:  # noqa: BLE001 - 回显给 WebView2 用户
            return {"ok": False, "error": str(exc)}

    def mcp_status(self) -> dict[str, Any]:
        cfg = load_mcp_config()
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
        cfg = load_mcp_config()
        if not cfg.allow_control:
            return {"ok": False, "error": "DreamAV 侧未开启“允许控制沙箱”"}
        try:
            return self._mcp_checked(self._mcp_client().start(**(options or {})))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def mcp_stop(self) -> dict[str, Any]:
        cfg = load_mcp_config()
        if not cfg.allow_control:
            return {"ok": False, "error": "DreamAV 侧未开启“允许控制沙箱”"}
        try:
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
                password=password_text if chosen == METHOD_PASSWORD and password_text else None,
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

    def access_verify_windows(self, reason: str = "") -> dict[str, Any]:
        try:
            return self._access.verify_windows_secure(str(reason or ""))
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

    # ------------------------------------------------------------ 网络控制
    def network_control_status(self) -> dict[str, Any]:
        try:
            return self._network_control.status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def network_control_preview(self, policy: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            target = policy if isinstance(policy, dict) else default_network_policy()
            return self._network_control.preview(target)
        except (NetworkControlError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def network_control_apply(self, policy: dict[str, Any] | None = None) -> dict[str, Any]:
        if not isinstance(policy, dict):
            return {"ok": False, "error": "需要网络策略对象"}
        try:
            return self._network_control.apply(policy)
        except (NetworkControlError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def network_control_disable(self) -> dict[str, Any]:
        try:
            return self._network_control.disable(reason="在界面关闭网络控制")
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def network_control_restore(self) -> dict[str, Any]:
        try:
            return self._network_control.disable(reason="在界面恢复网络", force=True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def network_control_pick_program(self) -> dict[str, Any]:
        try:
            from .folder_picker import pick_files

            paths = pick_files("选择要加入网络控制的程序（可按住 Ctrl 多选）")
            return {"ok": True, "paths": [str(item) for item in paths]}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "paths": []}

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
                    options = dict(options or {})
                    if "dirs" in options and options["dirs"] is not None:
                        options["dirs"] = [str(p) for p in options["dirs"] if str(p).strip()]
                    guard = Guard(options, engine_factory=self._guard_engine, rules=self._ruleset())
                    # 兼容只接受旧构造参数的测试/嵌入 Guard：联动回调通过公开属性挂接；
                    # 真实 Guard 在构造后即可读取，未启动前设置，不存在竞态窗口。
                    guard.ransomware_lock_callback = self._lock_user_vault_for_ransomware
                    self._guard = guard
                    result = guard.start(cancel=self._guard_stop_requested)
                    if not result["ok"]:
                        return result
                    wesp = None
                    try:
                        cfg = load_config()
                        if (str(cfg.get("security.backend", "wesp")).lower() == "wesp"
                                and bool(cfg.get("wesp.enabled", True))):
                            wesp = self.wesp_start()
                        elif self._wesp_monitor is not None and guard.running:
                            self._wesp_monitor.set_callback(lambda event: self._on_wesp_event(guard, event))
                    except Exception as exc:
                        wesp = {"ok": False, "error": f"WESP 配置失败：{exc}"}
                    with self._guard_stop_lock:
                        if self._guard_stop_requested.is_set():
                            return {"ok": False, "error": "启动已取消"}
                    return {**result, "wesp": wesp}
                finally:
                    with self._guard_stop_lock:
                        self._guard_starting = False
        except Exception as exc:  # noqa: BLE001 - 启动失败要回给界面
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def onboarding_status(self) -> dict[str, Any]:
        """首次运行引导：只读探测三个驱动与标记。"""
        try:
            from ..onboarding import first_run_state

            return {"ok": True, **first_run_state()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def onboarding_apply(self) -> dict[str, Any]:
        """安装并加载驱动；非管理员时请求 UAC 打开提权安装进程。"""
        try:
            from ..elevation import is_admin, request_elevation
            from ..onboarding import clear_declined, enable_runtime_protection, install_drivers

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

    def onboarding_guide_complete(self, skipped: bool = False) -> dict[str, Any]:
        try:
            from ..onboarding import complete_guide

            return {"ok": True, "marker": complete_guide(skipped=bool(skipped))}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _guard_engine(self) -> Any:
        # 复用界面已加载的引擎；没有就用默认配置建一个（守护线程里只建一次）
        if self.engine is None:
            self.engine = ScanEngine(load_config(), use_cnn=True, use_yara=True, use_enzyme=True)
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
        now = time.monotonic()
        cached_at, cached = self._r0_cache
        if cached and now - cached_at < 3.0:
            return dict(cached)
        try:
            from ..r0.client import open_control, probe

            info = probe()
            if info.get("available"):
                try:
                    with open_control() as client:
                        info.update(client.status())
                        info["read_only"] = client.read_only
                except Exception as exc:  # noqa: BLE001
                    info["error"] = f"{type(exc).__name__}: {exc}"
            result = info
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

    def guard_status(self) -> dict[str, Any]:
        admin = elevation_status()
        r0 = self._r0_status()
        with self._guard_stop_lock:
            guard = self._guard
            starting = self._guard_starting
            retry_stop = self._guard_stop_requested.is_set()
            wesp_stop_error = self._guard_wesp_stop_error
        web_state = {"ok": True, "starting": starting, "retry_stop": retry_stop,
                     "wesp_stop_error": wesp_stop_error, "admin": admin, "r0": r0}
        if starting or retry_stop:
            lifecycle = guard.lifecycle_status() if guard is not None else {"running": False}
            return {**lifecycle, **web_state, "details_pending": True}
        if guard is None:
            return {**web_state, "running": False, "mode": "monitor",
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
                               "note": "启动主动防御后可开启勒索诱饵。"}}
        return {**guard.status(), **web_state}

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
        """打开多选文件对话框，供云镜批量送检使用。"""
        if self.window is None:
            return []
        try:
            import webview

            chosen = self.window.create_file_dialog(
                webview.FileDialog.OPEN, allow_multiple=True)
        except Exception as exc:  # noqa: BLE001
            log.debug("选择文件失败: %s", exc)
            return []
        return [str(item) for item in (chosen or [])]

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

    def amsi_status(self) -> dict[str, Any]:
        with self._amsi_lock:
            broker = self._amsi_broker
            running = bool(broker is not None and broker.running)
        if broker is None:
            return {"ok": True, "running": False, "pipe": r"\\.\pipe\DreamAVAMSI",
                    "note": "AMSI Provider 需要安装 amsi/ 下的 DLL 并启动 broker。"}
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
                    scanner=engine_scanner(lambda: engine))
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

    def r0_file_set_protected_root(self, enabled: bool) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            return {"ok": False, "error": "目录保护开关应为布尔值"}
        with self._r0_file_lock:
            if self._r0_file_closing or self._r0_file_starting or self._r0_file_stopping:
                return {"ok": False, "error": "R0 broker 正在启停"}
            broker = self._r0_file_broker
        if broker is None or not broker.running:
            return {"ok": False, "error": "请先启动并连接 R0 broker"}

        def choose_path() -> str:
            from .folder_picker import pick_folders

            paths = pick_folders("选择要保护的目录（确定后立即启用）", multiple=False)
            if len(paths) > 1:
                raise ValueError("一次只能保护一个目录")
            return paths[0] if paths else ""

        return broker.set_protected_root(choose_path if enabled else None)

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

    def guard_release_temp_block(self, ip: str) -> dict[str, Any]:
        """手动解除 Guard 记录的临时 IP 封禁（仅临时封禁，不动手工网络规则）。"""
        guard = self._guard
        if guard is None:
            return {"ok": False, "error": "主动防御未启动"}
        try:
            return guard.release_temporary_block(str(ip or ""))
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
        guard = self._guard_for_rules()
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
                       severity: str = "medium", note: str = "", layer: str = "",
                       notify_mode: str = "default") -> dict[str, Any]:
        with self._guard_lock:
            return self._guard_for_rules().add_rule(name, target, pattern, action,
                                                    severity, note, layer, notify_mode)

    def guard_rule_update(self, rule_id: str, fields: Any = None) -> dict[str, Any]:
        """编辑用户规则；只接受白名单字段，不修改内置规则和受保护资源。"""
        if not isinstance(fields, dict) or not fields:
            return {"ok": False, "error": "缺少要修改的规则字段"}
        allowed = {"name", "target", "pattern", "action", "severity", "category",
                   "note", "layer", "enabled", "notify_mode"}
        unknown = sorted(set(fields) - allowed)
        if unknown:
            return {"ok": False, "error": "不支持编辑的字段：" + ", ".join(unknown[:8])}
        with self._guard_lock:
            return self._guard_for_rules().update_rule(str(rule_id), **fields)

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

    # ------------------------------------------------------------ AI 规则治理
    def _ai_advisor(self) -> Any:
        with self._guard_lock:
            if self._ai_rule_advisor is None:
                from ..guard.ai_rules import AiRuleAdvisor

                def apply(change: Any) -> tuple[Any, str]:
                    guard = self._guard
                    if guard is not None and getattr(guard, "rules", None) is self._ruleset():
                        return guard.apply_rule_transaction(change)
                    return change()

                self._ai_rule_advisor = AiRuleAdvisor(self._ruleset(), apply=apply)
            return self._ai_rule_advisor

    def ai_rules_status(self) -> dict[str, Any]:
        try:
            return self._ai_advisor().status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def ai_rules_save_config(self, provider: str, endpoint: str, model: str,
                             api_key: str = "", timeout_s: float = 60.0,
                             clear_api_key: bool = False) -> dict[str, Any]:
        try:
            from ..guard.ai_rules import save_ai_config

            cfg = save_ai_config(provider, endpoint, model, api_key=api_key or "",
                                 timeout_s=timeout_s, clear_api_key=bool(clear_api_key))
            return {"ok": True, "config": cfg.public(),
                    "note": "API key 仅保存到本机配置，不会在状态/日志中回显。"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def ai_rules_propose(self, request: str, context: Any = None) -> dict[str, Any]:
        try:
            return self._ai_advisor().propose(str(request or ""), context=context)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def ai_rules_confirm(self, proposal_id: str, digest: str,
                         confirm: bool = False) -> dict[str, Any]:
        try:
            return self._ai_advisor().confirm(str(proposal_id or ""), str(digest or ""),
                                              confirm=confirm is True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def ai_rules_reject(self, proposal_id: str, confirm: bool = False) -> dict[str, Any]:
        try:
            return self._ai_advisor().reject(str(proposal_id or ""), confirm=confirm is True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    # ------------------------------------------------------------ 独立用户保险库
    def _user_vault_service(self) -> Any:
        with self._user_vault_lock:
            if self._user_vault is None:
                from ..user_vault import UserVault

                self._user_vault = UserVault()
            return self._user_vault

    def _vault_backup_service(self) -> Any:
        with self._user_vault_lock:
            if self._vault_backup_manager is None:
                from ..vault_backup import VaultBackupManager

                self._vault_backup_manager = VaultBackupManager(self._user_vault_service())
            return self._vault_backup_manager

    @staticmethod
    def _vault_mb(value: Any, name: str, *, allow_none: bool = False) -> int | None:
        if value is None and allow_none:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name} 必须是整数（MB）")
        numeric = float(value)
        if not math.isfinite(numeric) or numeric < 1 or numeric > 1_048_576 or not numeric.is_integer():
            raise ValueError(f"{name} 必须是 1 到 1048576 之间的整数（MB）")
        return int(numeric) * 1024 * 1024

    def _lock_user_vault_for_ransomware(self, reason: str) -> dict[str, Any]:
        with self._user_vault_lock:
            vault = self._user_vault
            if vault is None or not vault.initialized():
                return {"locked": False}
            state = vault.status()
            if not state.get("unlocked"):
                return {"locked": False}
            vault.lock()
            self._emit({"type": "user_vault",
                        "payload": {"action": "auto_locked", "reason": str(reason)}})
            return {"locked": True}

    def user_vault_status(self) -> dict[str, Any]:
        try:
            return self._user_vault_service().status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_initialize(self, passphrase: str, capacity_mb: float = 1024,
                              max_file_mb: float = 64, max_items: int = 4096) -> dict[str, Any]:
        try:
            if isinstance(max_items, bool) or not isinstance(max_items, (int, float)) \
                    or not math.isfinite(float(max_items)) or not float(max_items).is_integer():
                raise ValueError("条目上限必须是整数")
            return self._user_vault_service().initialize(
                str(passphrase or ""),
                capacity_bytes=int(self._vault_mb(capacity_mb, "保险库容量")),
                max_file_bytes=int(self._vault_mb(max_file_mb, "单文件上限")),
                max_items=int(max_items))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_unlock(self, passphrase: str) -> dict[str, Any]:
        try:
            result = self._user_vault_service().unlock(str(passphrase or ""))
            if (result.get("ok") and result.get("unlocked")
                    and self._vault_backup_manager is not None):
                self._vault_backup_manager.start_scheduler()
            return result
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_lock(self) -> dict[str, Any]:
        try:
            return self._user_vault_service().lock()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_list(self) -> dict[str, Any]:
        try:
            return {"ok": True, "items": self._user_vault_service().list_items()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc), "items": []}

    def user_vault_pick_file(self) -> dict[str, Any]:
        try:
            from .folder_picker import pick_files

            paths = pick_files("选择要加密加入保险库的文件", multiple=False)
            return {"ok": True, "paths": [str(item) for item in paths]}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "paths": []}

    def user_vault_add(self, file_path: str) -> dict[str, Any]:
        try:
            if not str(file_path or "").strip():
                return {"ok": False, "error": "请先选择要加入保险库的文件"}
            return self._user_vault_service().add_file(str(file_path))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_extract(self, item_id: str, destination: str) -> dict[str, Any]:
        try:
            if not str(destination or "").strip():
                return {"ok": False, "error": "请填写提取到的新文件路径"}
            return self._user_vault_service().extract(str(item_id or ""), str(destination))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_remove(self, item_id: str) -> dict[str, Any]:
        try:
            return self._user_vault_service().remove(str(item_id or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_set_quota(self, capacity_mb: Any = None, max_file_mb: Any = None,
                             max_items: Any = None) -> dict[str, Any]:
        try:
            if max_items is not None and (
                    isinstance(max_items, bool) or not isinstance(max_items, (int, float))
                    or not math.isfinite(float(max_items)) or not float(max_items).is_integer()):
                raise ValueError("条目上限必须是整数")
            return self._user_vault_service().set_quota(
                capacity_bytes=self._vault_mb(capacity_mb, "保险库容量", allow_none=True),
                max_file_bytes=self._vault_mb(max_file_mb, "单文件上限", allow_none=True),
                max_items=None if max_items is None else int(max_items))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_change_passphrase(self, old_passphrase: str,
                                     new_passphrase: str) -> dict[str, Any]:
        try:
            return self._user_vault_service().change_passphrase(
                str(old_passphrase or ""), str(new_passphrase or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_backups_status(self) -> dict[str, Any]:
        try:
            service = self._vault_backup_service()
            result = service.status()
            if any(job.get("enabled") for job in result.get("jobs") or []) and not result.get("scheduler_running"):
                service.start_scheduler()
                result = service.status()
            return result
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc), "jobs": []}

    @staticmethod
    def _vault_interval(value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("备份间隔必须是整数（分钟）")
        numeric = float(value)
        if not math.isfinite(numeric) or not numeric.is_integer():
            raise ValueError("备份间隔必须是整数（分钟）")
        return int(numeric)

    def user_vault_backup_pick_folder(self) -> dict[str, Any]:
        try:
            from .folder_picker import pick_folders

            paths = pick_folders("选择要定时加密备份到保险库的文件夹", multiple=False)
            return {"ok": True, "paths": [str(item) for item in paths]}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "paths": []}

    def user_vault_backup_add(self, name: str = "", root: str = "",
                              interval_minutes: Any = 60) -> dict[str, Any]:
        try:
            service = self._vault_backup_service()
            job = service.add_job(str(name or ""), str(root or ""),
                                  self._vault_interval(interval_minutes))
            service.start_scheduler()
            return {"ok": True, "job": job}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_backup_update(self, job_id: str, name: Any = None,
                                 interval_minutes: Any = None, enabled: Any = None,
                                 expected_revision: Any = None) -> dict[str, Any]:
        try:
            service = self._vault_backup_service()
            interval = (None if interval_minutes is None
                        else self._vault_interval(interval_minutes))
            job = service.update_job(
                str(job_id or ""), name=name, interval_minutes=interval,
                enabled=enabled, expected_revision=expected_revision)
            if job.get("enabled"):
                service.start_scheduler()
            return {"ok": True, "job": job}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_backup_remove(self, job_id: str) -> dict[str, Any]:
        try:
            removed = self._vault_backup_service().remove_job(str(job_id or ""))
            if not removed:
                return {"ok": False, "error": "保险库备份计划不存在"}
            return {"ok": True, "removed": str(job_id)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_backup_run(self, job_id: str) -> dict[str, Any]:
        try:
            return self._vault_backup_service().run_job(str(job_id or ""), manual=True)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_snapshot_pick_folder(self) -> dict[str, Any]:
        try:
            from .folder_picker import pick_folders

            paths = pick_folders("选择保存加密保险库快照的第二位置文件夹", multiple=False)
            return {"ok": True, "paths": [str(item) for item in paths]}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "paths": []}

    def user_vault_snapshot_export(self, destination_root: str) -> dict[str, Any]:
        try:
            return self._user_vault_service().export_snapshot(str(destination_root or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    def user_vault_snapshot_verify(self, snapshot_dir: str) -> dict[str, Any]:
        try:
            from ..vault_snapshot import verify_snapshot

            if not str(snapshot_dir or "").strip():
                return {"ok": False, "error": "请填写要校验的快照目录", "errors": []}
            return verify_snapshot(str(snapshot_dir))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc), "errors": [str(exc)]}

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
            except OSError as exc:
                failed.append(f"{result.path}: {exc}")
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

    def quarantine_restore(self, hashes: list[str]) -> dict[str, Any]:
        q = Quarantine(PROJECT_ROOT / "data" / "quarantine")
        ok, failed = 0, []
        for sha in hashes or []:
            try:
                q.restore(sha)
                ok += 1
            except Exception as exc:
                failed.append(f"{sha[:12]}: {exc}")
        return {"ok": True, "restored": ok, "failed": failed}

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

    def trust_add(self, hashes: list[str]) -> dict[str, Any]:
        from ..rules.hashes import HashFilter
        from ..trust.store import TrustStore

        store = TrustStore()
        errors: list[str] = []
        for sha in hashes or []:
            entry, error = store.add_hash(sha, source="user")
            if entry is None:
                errors.append(f"{sha}: {error}")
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
        return {"ok": not errors, "count": len(store.hashes), "errors": errors}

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
        return {"ok": not errors, "count": len(store.hashes), "errors": errors}

    def trust_add_file(self) -> dict[str, Any]:
        if self.window is None:
            return {"ok": False, "error": "无窗口"}
        try:
            import webview

            chosen = self.window.create_file_dialog(webview.FileDialog.OPEN)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        if not chosen:
            return {"ok": False, "error": "未选择文件"}
        from ..trust.store import TrustStore

        store = TrustStore()
        entry, error = store.add_file(chosen[0], source="user")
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
        return {"ok": True, "sha256": entry.sha256, "path": chosen[0],
                "entry": entry.to_dict()}

    # ------------------------------------------------------------ 日志 / 报告
    def _timeline(self) -> Any:
        with self._guard_lock:
            if self._timeline_store is None:
                from .timeline import TimelineStore

                self._timeline_store = TimelineStore(DATA_DIR / "events" / "timeline.sqlite3")
            return self._timeline_store

    def _sync_timeline_sources(self, store: Any) -> list[str]:
        errors: list[str] = []
        try:
            if self._guard is not None:
                store.sync_guard(self._guard.events(500))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Guard: {type(exc).__name__}: {exc}")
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
                scan_events.append({
                    "ts": time.time(), "kind": "scan", "action": "observed",
                    "fingerprint": f"scan|{scan_path}|{verdict}|"
                                   f"{getattr(result, 'sha256', '')}|{getattr(result, 'size', 0)}",
                    "path": scan_path,
                    "process_path": str(getattr(result, "path", "")),
                    "verdict": verdict,
                    "severity": "high" if verdict in ("malicious", "suspicious") else "info",
                    "rule": "scan.result",
                    "detail": f"{verdict} · score {float(getattr(result, 'score', 0) or 0):.4f}",
                })
            store.sync_scan(scan_events)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Scan: {type(exc).__name__}: {exc}")
        return errors

    def timeline_events(self, limit: int = 200, query: str = "", kind: str = "",
                        severity: str = "", pid: Any = None, since: float = 0) -> dict[str, Any]:
        """Query the local timeline after ingesting currently available sources."""
        try:
            store = self._timeline()
            errors = self._sync_timeline_sources(store)
            return {
                "ok": True,
                "events": store.query(limit=limit, query=query, kind=kind,
                                      severity=severity, pid=pid, since=since),
                "stats": store.stats(),
                "errors": errors,
            }
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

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

    def log_tail(self, lines: int = 400) -> str:
        return "".join(tail(lines=int(lines)))

    def clear_log(self) -> dict[str, Any]:
        try:
            LOG_FILE.write_text("", encoding="utf-8")
            return {"ok": True}
        except OSError as exc:
            return {"ok": False, "error": str(exc)}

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
            from ..trust.store import TrustStore

            store = TrustStore()
            store.import_legacy()
            entries = store.list_entries(100000)
            return self._write_csv_report(
                "trust",
                ["sha256", "path", "size", "source", "note", "created"],
                [[str(item.get(key, "")) for key in
                  ("sha256", "path", "size", "source", "note", "created")]
                 for item in entries],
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

    def open_path(self, target: str) -> dict[str, Any]:
        try:
            import os

            os.startfile(target)  # noqa: S606 - 用户主动点击
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}


def _result_payload(result: ScanResult) -> dict[str, Any]:
    data = result.to_dict()
    # 前端只需要证据与判定，factors 太大就不传了
    data.pop("factors", None)
    return data

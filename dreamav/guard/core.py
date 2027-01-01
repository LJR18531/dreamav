"""主动防御（R3）主运行时：多路监控 + 规则/加固 + 询问 + 事后处置。

能力边界（必须如实标注）
------------------------
R3 没有文件系统微过滤驱动与内核进程回调，**不能在打开/执行前拦截**。本模块做的是：

1. 看得见：RDCW 文件订阅、RegNotifyChangeKeyValue 注册表订阅、psutil 进程轮询；
2. 判得准：复用 DreamAV 引擎扫描落地文件/自启动目标/服务映像/计划任务命令；
3. 事后处置：隔离文件、移除自启动项、回滚受保护文件/注册表值；进程仅告警；
4. 可审计：事件环形缓冲 + JSONL + 计数 + 性能指标。

``mode=monitor`` 时只告警；``mode=protect`` 才执行处置。注册表加固是否自动回滚由
``hardening``（``off|alert|restore``）决定，默认 ``alert``，避免误改系统设置。
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import queue
import re
import stat
from collections import OrderedDict
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

try:
    import psutil  # type: ignore[import-untyped]
except Exception:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

from ..config import DATA_DIR, PROJECT_ROOT
from ..elevation import is_admin
from ..r0.system_protection import (
    DEFAULT_SYSTEM_PROCESSES,
    normalize_process_names,
    protect_system_processes,
)
from ..scan.quarantine import Quarantine
from ..scan.verdict import ScanResult, Verdict
from . import winapi
from .audit import AuditLog
from .behavior import BEHAVIOR_RULES, match_process_behaviors
from .correlator import BehaviorCorrelator, CorrelationHit
from .threat_intel import ThreatIntelWatcher
from .trust import (
    LEVEL_UNTRUSTED,
    evaluate as evaluate_caller,
    is_under_windows,
    peek as peek_caller_trust,
)
from .vulnerable_driver import (
    BUILTIN_BLOCKED_DRIVERS,
    DEFAULT_ALLOWED_DRIVERS,
    VulnerableDriverGuard,
)
from .context import assess as assess_target
from .decoys import DecoyManager
from .expectations import assess_registry_change
from .memory_protect import ACTIONS, GUARD_MODES, SENSITIVITIES, MemoryPolicy, MemoryProtectionMonitor
from .kernel_memory import (
    kernel_status,
    kernel_terminate,
    memory_guard_status,
    scan_with_fallback,
    set_memory_guard,
)
from .prompts import PromptManager
from .protect import (
    FileProtectionManager,
    FileTarget as ProtectFileTarget,
    parse_autostart_command,
    parse_service_image_path,
    quarantine_file,
    read_task_command,
)
from .rules import RegTarget, Rule, RuleSet, SENSITIVE_ACTION_RULES, match_file_pattern
from .smart import (
    HIDDEN_POWERSHELL_PATTERN,
    SmartDecision,
    is_hidden_powershell,
    judge_hidden_powershell,
)
from .scanner import ScanService, ScanTask
from .selfprotect import (
    SelfProtectionConfig,
    SelfProtectionMonitor,
    load_self_protection_config,
)
from .watchers import FileWatcherManager, ProcessWatcher, RegistryWatchManager

MAX_EVENTS = 500
MAX_PENDING_FILES = 5000
MAX_FILE_QUEUE = 8192
MAX_PENDING_ACTIONS = 32
MAX_OVERFLOW_ENTRIES = 20000
MAX_OVERFLOW_SCANS = 2000
MAX_OVERFLOW_DEPTH = 32
AUTOSTART_BASELINE_LIMIT = 30
EXECUTABLE_EXT = {".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1",
                  ".vbs", ".js", ".jse", ".wsf", ".hta", ".lnk", ".msi", ".jar"}
SKIP_SCAN_EXT = {".tmp", ".part", ".crdownload", ".log", ".etl", ".jsonl", ".dmp",
                 ".lock", ".pid", ".swp"}
# 引擎自己生成的临时文件（Enzyme/Receptor/安装器解包）不是用户投放样本。
# 实时监控如果去扫它们，会拿半成品 PE 得出树高/CNN 低的「引擎分歧」，
# 表现为 DreamAV 报自己的 dreamav-emu-*.bin。按文件名前缀直接忽略。
INTERNAL_TEMP_PREFIXES = (
    "dreamav-emu-",
    "dreamav-receptor-",
    "dreamav-enzyme",
    "dreamav-installer-",
    "dreamav-installers",
)

STARTUP_DIRS: tuple[str, ...] = (
    r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
    r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup",
)


def _startup_dirs() -> list[str]:
    out: list[str] = []
    for raw in STARTUP_DIRS:
        path = os.path.expandvars(raw)
        if os.path.isdir(path):
            out.append(path)
    return out


def default_dirs() -> list[str]:
    home = Path(os.environ.get("USERPROFILE") or str(Path.home()))
    temp = Path(os.environ.get("TEMP") or os.environ.get("TMP") or str(home / "AppData/Local/Temp"))
    candidates = [
        home / "Desktop",
        home / "OneDrive" / "Desktop",
        home / "Downloads",
        temp,
    ]
    candidates += [Path(item) for item in _startup_dirs()]
    seen: set[str] = set()
    out: list[str] = []
    for path in candidates:
        try:
            key = winapi.norm_path(path)
        except OSError:
            continue
        if key in seen or not path.is_dir():
            continue
        seen.add(key)
        out.append(str(path))
    return out


def _within(path: str, root: str) -> bool:
    norm = winapi.norm_path(path)
    base = winapi.norm_path(root)
    return norm == base or norm.startswith(base + "\\")


def _fmt_value(value: Any) -> str:
    if isinstance(value, bytes):
        text = value.hex()
        return text[:80] + ("…" if len(text) > 80 else "")
    if isinstance(value, (list, tuple)):
        text = " | ".join(str(item) for item in value)
    else:
        text = str(value)
    text = text.replace("\r", " ").replace("\n", " ")
    return text[:200]


def _ext(path: str) -> str:
    return os.path.splitext(str(path))[1].lower()


# 保留模块级别名，兼容旧测试/诊断代码；新逻辑统一调用 is_hidden_powershell()。
_HIDDEN_PS_RE = re.compile(HIDDEN_POWERSHELL_PATTERN, re.IGNORECASE)


def _smart_digest(exe: str, cmdline: str) -> str:
    """PID 复用/乱序防护：智能结论只绑定到同一映像与完整命令行。"""
    return hashlib.sha256(
        (str(exe or "") + "\0" + str(cmdline or "")).encode("utf-8", "replace")
    ).hexdigest()


@dataclass
class _PendingFile:
    change: winapi.FileChange
    ready: float
    overflow_parent: tuple[int, int, int] | None = None
    signature: tuple[int, int, int, int] | None = None
    attempts: int = 0


class Guard:
    def __init__(self, settings: dict[str, Any] | None = None,
                 engine_factory: Callable[[], Any] | None = None,
                 log_path: Path | None = None,
                 data_dir: Path | None = None, rules: RuleSet | None = None) -> None:
        cfg = dict(settings or {})
        self.data_dir = Path(data_dir) if data_dir else Path(DATA_DIR)
        self.mode = str(cfg.get("mode") or "monitor").lower()
        if self.mode not in ("monitor", "protect"):
            self.mode = "monitor"
        dirs = cfg.get("dirs")
        self.dirs = [str(Path(d)) for d in dirs] if dirs else default_dirs()
        self.watch_file = bool(cfg.get("file", True))
        self.watch_autostart = bool(cfg.get("autostart", True))
        self.watch_process = bool(cfg.get("process", True)) and psutil is not None
        self.memory_policy = MemoryPolicy.from_settings(self._memory_settings(cfg))
        self._memory_monitor: MemoryProtectionMonitor | None = None
        self._memory_lock = threading.RLock()
        self._memory_guard_state: dict[str, Any] = {}
        etw_mode = str(cfg.get("etw_process", "auto")).lower()
        self.etw_process = etw_mode if etw_mode in ("auto", "on", "off") else "auto"
        self.etw_sidecar_path = str(cfg.get("etw_sidecar_path") or "").strip() or None
        # ETW-TI 需要 DreamAVKernel + 自保护 sidecar；Guard 构造默认关闭，
        # CLI/GUI 显式传 auto 时才在检测到 sidecar 时尝试。
        etw_ti = str(cfg.get("etw_ti", "off")).lower()
        self.etw_ti = etw_ti if etw_ti in ("auto", "on", "off") else "off"
        self.watch_registry = bool(cfg.get("registry", True))
        self.watch_services = bool(cfg.get("services", True))
        self.watch_tasks = bool(cfg.get("tasks", True))
        self.hardening_enabled = bool(cfg.get("hardening_enabled", True))
        self.watch_browser = bool(cfg.get("browser", True))
        self.self_protection_config = load_self_protection_config(
            cfg.get("self_protection", True), project_root=PROJECT_ROOT, data_dir=self.data_dir)
        self.self_protection = self.self_protection_config.enabled
        self.self_protection_interval = self.self_protection_config.interval
        self.ask = bool(cfg.get("ask", False))
        self.hardening = self._normalize_hardening(cfg.get("hardening", "alert"))
        self.include_system = bool(cfg.get("include_system_processes", False))
        # 父子链行为规则：默认只告警；显式配置 behavior_action=suspend/terminate
        # 且 mode=protect 才处置子进程（仍是用户态事后处置，不是内核拦截）。
        self.behavior_rules = bool(cfg.get("behavior_rules", True))
        action = str(cfg.get("behavior_action") or "alert").lower()
        self.behavior_action = action if action in ("alert", "suspend", "terminate") else "alert"
        # 多阶段场景（System Watcher 式跨源攻击链）默认只告警；protect 模式
        # 且显式 scenario_action=suspend/terminate 时才对场景命中调用方处置。
        scenario_action = str(cfg.get("scenario_action") or "alert").lower()
        self.scenario_action = (
            scenario_action if scenario_action in ("alert", "suspend", "terminate") else "alert"
        )
        # 敏感动作（引导区/磁盘/挂载点/账户口令/卷影备份）：默认只告警；
        # 只有 protect 模式且显式 sensitive_action=block 才终止调用进程。
        sensitive = str(cfg.get("sensitive_action") or "alert").lower()
        self.sensitive_action = sensitive if sensitive in ("alert", "block") else "alert"
        # 隐藏 PowerShell 的“智能判断”：父进程/命令/签名综合评分，
        # 低于阈值时只记录 smart 事件、不按加固规则告警。默认开启；
        # 关闭后恢复“命中即告警”的旧行为。
        self.smart_hidden = bool(cfg.get("smart_hidden", True))
        self._smart_hidden: dict[int, tuple[float, SmartDecision, str]] = {}
        self._smart_delivered: dict[int, tuple[float, str]] = {}
        # 漏洞驱动拦截（BYOVD）：名单下发到 DreamAVKernel 注册表回调。
        self.vulnerable_driver = bool(cfg.get("vulnerable_driver", False))
        extra = [str(item).strip().lower()
                 for item in (cfg.get("vulnerable_driver_extra") or []) if str(item).strip()]
        allow = [str(item).strip().lower()
                 for item in (cfg.get("vulnerable_driver_allow") or []) if str(item).strip()]
        self._driver_block_names = tuple(dict.fromkeys(
            [*BUILTIN_BLOCKED_DRIVERS, *extra]))
        self._driver_allow_names = tuple(dict.fromkeys(
            [*DEFAULT_ALLOWED_DRIVERS, *allow]))
        self._driver_guard: VulnerableDriverGuard | None = None
        self._driver_blocklist: dict[str, Any] = {}
        self._driver_guard_ready = False
        # 高置信判定联动 R0：把不可信调用方加入精确镜像阻止名单，后续
        # 进程创建在 PsSetCreateProcessNotifyRoutineEx 里直接被拒。
        self.r0_block = bool(cfg.get("r0_block", False))
        # 系统加固注册表写前阻断：把 hardening 目标同步到 R0 注册表回调。
        self.r0_registry_block = bool(cfg.get("r0_registry_block", False))
        self._r0_client: Any = None
        # R0 驱动事件轮询：把驱动进程/注册表/映像/线程事件接入共享主动防御规则。
        self._r0_telemetry_stop = threading.Event()
        self._r0_telemetry_thread: Any = None
        # DreamAVWfp 内核阻断事件轮询：把内核网络阻断接入审计与场景关联。
        self.wfp_telemetry = bool(cfg.get("wfp_telemetry", True))
        try:
            self.wfp_poll = max(0.2, min(30.0, float(cfg.get("wfp_poll_s", 0.5))))
        except (TypeError, ValueError):
            self.wfp_poll = 0.5
        self._wfp_telemetry_stop = threading.Event()
        self._wfp_telemetry_thread: Any = None
        self._wfp_tracker: Any = None
        self._wfp_last_error = ""
        self._wfp_last_lost = 0
        self._r0_blocked: set[str] = set()
        self._r0_error = ""
        self._r0_registry: dict[str, Any] = {}
        # API 级主动防御：主程序直连 DreamAVApiGuard 系统租户（owner 0），
        # 不与合作加载器的合作租户（owner 1）共享规则/模式/事件/锚点。
        self.api_defense = bool(cfg.get("api_defense", True))
        self.api_defense_kernel_guard = bool(cfg.get("api_defense_kernel_guard", True))
        _api_mode = str(cfg.get("api_defense_mode") or "auto").strip().lower()
        self.api_defense_mode = (
            _api_mode if _api_mode in ("auto", "monitor", "block") else "auto")
        self._api_defense: Any = None
        self._api_defense_error = ""
        self._api_defense_lock = threading.RLock()
        # 关键进程句柄保护：通过 R0 对象回调削减对 System32 关键进程的终止/
        # 写内存/创建线程等句柄权限；默认关闭，只保护 LSASS，可选保护自身。
        self.key_process_protection = bool(cfg.get("key_process_protection", False))
        self.key_process_self = bool(cfg.get("key_process_self", True))
        self.key_process_names: tuple[str, ...] = tuple(DEFAULT_SYSTEM_PROCESSES)
        self._key_process_errors: list[str] = []
        self._key_process_config_error = ""
        raw_key_names = cfg.get("key_process_names")
        if raw_key_names is None:
            raw_key_names = cfg.get("key_process_protection_names")
        if raw_key_names:
            try:
                self.key_process_names = tuple(normalize_process_names(raw_key_names))
            except ValueError as exc:
                self._key_process_config_error = f"关键进程保护名单无效：{exc}"
                self.key_process_protection = False
        self._key_process_status: dict[str, Any] = {}
        self._key_process_active = False
        # 加载 R0 驱动后自动对当前 Guard 进程启用 self-only PPL-like 自保护；
        # 不是官方 PPL/ELAM，不能保护其他进程。
        self.self_ppl = bool(cfg.get("self_ppl", True))
        self._self_ppl_status: dict[str, Any] = {
            "requested": bool(self.self_ppl), "supported": True, "applied": False, "error": ""}
        # 0.13.15+ 驱动移除 self-PPL 私有字段补丁后，改用 R0 对象回调剥离外部
        # 进程对当前 Guard 进程的终止/挂起/写内存等句柄权限（非 PPL，但同样能
        # 挡住任务管理器/结束进程）。self_ppl 关闭时不启用。
        self._self_handle_active = False
        self._self_handle_error = ""
        # 0.13.16+：内核级自保护（锚定当前 Guard 进程 + 对象回调粘性剥离句柄权限
        # + 控制面锁定 + 驱动卸载锁定）。优先使用该能力，句柄兜底仅作为回退。
        self._self_kernel_active = False
        self._self_kernel_error = ""
        # R0 自保护/策略状态复核：被外部清除或改回 monitor 时自动重新施加，
        # 防止“启动时生一次效，之后被人关掉”的失效窗口。
        try:
            guard_interval = float(cfg.get("self_guard_interval", 5.0))
        except (TypeError, ValueError):
            guard_interval = 5.0
        if guard_interval != guard_interval:
            guard_interval = 5.0
        self.self_guard_interval = max(1.0, min(300.0, guard_interval))
        self._self_guard_lock = threading.RLock()
        self._r0_self_guard: dict[str, Any] = {
            "checks": 0, "reapplied": 0, "last_check": 0.0,
            "last_error": "", "last_reapplied": [],
            "components": {
                name: {"checks": 0, "reapplied": 0, "last_error": ""}
                for name in ("self_ppl", "self_handle", "key_process", "driver_policy",
                             "r0_mode", "r0_registry")
            },
        }
        self._self_guard_error_reported = ""
        # 横向渗透/暴破防护：读安全日志做关联，按需临时封禁来源 IP。
        self.lateral_defense = bool(cfg.get("lateral_defense", False))
        self.lateral_block = bool(cfg.get("lateral_block", False))
        self.lateral_window = max(10.0, float(cfg.get("lateral_window_s", 60.0)))
        self.lateral_block_s = max(60.0, float(cfg.get("lateral_block_s", 900.0)))
        self.lateral_poll = max(1.0, float(cfg.get("lateral_poll_s", 5.0)))
        self.lateral_allow_ips = tuple(
            str(item) for item in (cfg.get("lateral_allow_ips") or ()) if str(item).strip())
        self.lateral_admin_shares = tuple(
            str(item) for item in (cfg.get("lateral_admin_shares")
                                   or ("C$", "ADMIN$", "IPC$")) if str(item).strip())
        self.lateral_alert_admin = bool(cfg.get("lateral_alert_admin_shares", True))
        self._lateral_monitor: Any = None
        self._ip_blocks: dict[str, tuple[float, str, str]] = {}
        # 暴破攻击防护：读 4625 失败登录，按 IP 计数并临时封禁。
        self.bruteforce_defense = bool(cfg.get("bruteforce_defense", False))
        self.bruteforce_block = bool(cfg.get("bruteforce_block", False))
        self.bruteforce_threshold = max(2, int(cfg.get("bruteforce_threshold", 5)))
        self.bruteforce_window = max(30.0, float(cfg.get("bruteforce_window_s", 300.0)))
        self.bruteforce_block_s = max(60.0, float(cfg.get("bruteforce_block_s", 600.0)))
        self.bruteforce_poll = max(1.0, float(cfg.get("bruteforce_poll_s", 5.0)))
        self.bruteforce_allow_ips = tuple(
            str(item) for item in (cfg.get("bruteforce_allow_ips") or ()) if str(item).strip())
        self.bruteforce_include_local = bool(cfg.get("bruteforce_include_local", False))
        self._bruteforce_monitor: Any = None
        self.max_file_bytes = int(cfg.get("max_file_mb", 64)) * 1024 * 1024
        self.interval = max(0.3, float(cfg.get("interval", 0.8)))
        self.process_interval = max(0.3, float(cfg.get("process_interval", 1.0)))
        self.file_debounce = max(0.1, float(cfg.get("file_debounce", 0.35)))
        self.prompt_timeout = max(3.0, float(cfg.get("prompt_timeout", 25.0)))
        self.baseline_scan = bool(cfg.get("baseline_scan", True))
        self.protect_paths = [str(item) for item in (cfg.get("protect_paths") or []) if str(item).strip()]
        self.protect_registry = [str(item) for item in (cfg.get("protect_registry") or []) if str(item).strip()]
        # 勒索软件行为：短窗口内大量文档/图片被改写。只告警，不自动处置。
        self.ransomware_burst = bool(cfg.get("ransomware_burst", True))
        self.ransomware_threshold = max(5, int(cfg.get("ransomware_threshold", 30)))
        self.ransomware_window = max(2.0, float(cfg.get("ransomware_window", 10.0)))
        self.ransomware_cooldown = max(10.0, float(cfg.get("ransomware_cooldown", 60.0)))
        # 勒索诱饵：用户显式开启后才在 Documents 下建目录；默认继承上次状态，
        # 但仍要求用户在界面上点过「开启」，不会在首次启动时偷偷建目录。
        decoy_dir = cfg.get("decoy_dir")
        self.decoys = DecoyManager(self.data_dir / "guard" / "decoys.json",
                                   root_dir=decoy_dir or None)
        self.decoys_enabled = bool(cfg.get("decoys", self.decoys.enabled))
        self._decoy_events = 0
        self.audit_mode = self._normalize_audit_mode(cfg.get("audit_mode", "important"))
        self._engine_factory = engine_factory
        self._log_path = Path(log_path) if log_path else self.data_dir / "logs" / "guard.jsonl"
        self.audit = AuditLog(self._log_path, persist_mode=self.audit_mode)
        self.quarantine = Quarantine(self.data_dir / "quarantine")
        self.rules = rules if rules is not None else RuleSet(
            self.data_dir / "guard" / "rules.json", PROJECT_ROOT, self.data_dir)
        self.vault = FileProtectionManager(self.data_dir, PROJECT_ROOT, policy_path=self.rules.path)

        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._burst_times: dict[str, OrderedDict[str, float]] = {}
        self._burst_cooldown: dict[str, float] = {}
        self._burst_alerts = 0
        self._reconfig_lock = threading.RLock()
        self._lifecycle_lock = threading.RLock()
        self._state_lock = threading.Lock()
        # 上一次「完整」status 的缓存：重配置期间 status() 会走降级分支，
        # 形状必须和完整状态一致，否则调用方（GUI 轮询/CLI/测试）缺键崩溃。
        self._last_status: dict[str, Any] | None = None
        self._started_at = 0.0
        self._shutdown_thread: threading.Thread | None = None
        self._shutdown_error = ""
        self._last_error = ""
        self._last_memory_error = ""
        self._threads: list[threading.Thread] = []
        self._scan: ScanService | None = None
        self._file_watcher: FileWatcherManager | None = None
        self._process_watcher: ProcessWatcher | None = None
        self._threat_intel: ThreatIntelWatcher | None = None
        self._threat_recent: dict[tuple[int, int, str], float] = {}
        self._threat_alert_times: list[float] = []
        self._threat_suppressed = 0
        self._proc_name_cache: dict[tuple[int, str], tuple[float, str]] = {}
        self._trust_pool: ThreadPoolExecutor | None = None
        self._smart_trust_pool: ThreadPoolExecutor | None = None
        self._smart_trust_pending: set[str] = set()
        self._impostor_reported: dict[str, float] = {}
        self._correlator = BehaviorCorrelator(
            self._on_correlation, name_resolver=self._resolve_process_name)
        self._registry_watcher = RegistryWatchManager(
            self._on_registry_change, self._stop, self._on_registry_watch_error)
        self._reg_specs: dict[str, winapi.RegistryWatchSpec] = {}
        self._reg_meta: dict[str, Any] = {}
        self._reg_state: dict[str, dict[str, Any]] = {}
        self._reg_snapshot_errors: dict[str, str] = {}
        self._reg_dirty: dict[str, tuple[winapi.RegistryWatchSpec, float, float]] = {}
        self._reg_cond = threading.Condition()
        self._file_queue: queue.Queue[tuple[int, winapi.FileChange]] = queue.Queue(MAX_FILE_QUEUE)
        self._pending_files: dict[str, _PendingFile] = {}
        self._prompts: PromptManager | None = None
        self._executor: ThreadPoolExecutor | None = None
        self._actions: set[Future] = set()
        self._subscription_generation: int | None = None
        self._policy_disk = "not_written"
        self._policy_disk_error = ""
        self._policy_sync_error = ""
        self._policy_baseline: dict[str, Any] = {"state": "not_checked"}
        self._counts: dict[str, int] = {
            "scanned": 0, "malicious": 0, "suspicious": 0, "errors": 0,
            "quarantined": 0, "suspended": 0, "terminated": 0, "removed": 0,
            "restored": 0, "blocked": 0, "events": 0, "file_events": 0,
            "process_events": 0, "registry_events": 0, "autostart": 0,
            "services": 0, "tasks": 0, "dropped": 0, "skipped": 0,
            "behavior_events": 0, "threat_events": 0, "correlation_events": 0,
            "impostor_events": 0, "lateral_events": 0, "bruteforce_events": 0,
            "memory_events": 0, "memory_cleared": 0, "memory_quarantined": 0,
            "sensitive_events": 0, "sensitive_blocked": 0,
        }
        self._cpu_sample: tuple[float, float] | None = None
        self._cpu_percent = 0.0
        self._startup_warnings: list[str] = list(self.self_protection_config.warnings)
        if self._key_process_config_error:
            self._startup_warnings.append(self._key_process_config_error)
        self._self_monitor = SelfProtectionMonitor(
            self.self_protection_config, self.data_dir / "guard" / "self_protection.json")
        self._self_reported: dict[str, str] = {}
        self._last_baseline_scan = 0.0
        self._reported_tamper: dict[str, str] = {}
        self._policy_source_notice = ""
        self._audited_stop = False

    # ------------------------------------------------------------ 设置
    @staticmethod
    def _normalize_audit_mode(value: Any) -> str:
        text = str(value or "important").lower()
        return text if text in ("important", "all", "off") else "important"

    @staticmethod
    def _normalize_hardening(value: Any) -> str:
        if isinstance(value, bool):
            return "restore" if value else "off"
        text = str(value or "alert").lower()
        if text in ("off", "false", "0", "disabled"):
            return "off"
        if text in ("restore", "protect", "rollback", "true", "1"):
            return "restore"
        return "alert"

    @property
    def running(self) -> bool:
        with self._state_lock:
            return bool(self._started_at) and not self._stop.is_set()

    def lifecycle_status(self) -> dict[str, Any]:
        with self._state_lock:
            stopping = bool(self._started_at) and self._stop.is_set()
            return {"running": bool(self._started_at) and not stopping, "stopping": stopping,
                    "started_at": self._started_at, "shutdown_error": self._shutdown_error}

    def _authorize_write(self) -> None:
        # Stop closes admission without waiting for an admitted Windows write to return.
        with self._state_lock:
            if not self._started_at or self._stop.is_set():
                raise winapi.WriteCancelled("主动防御正在停止，未提交写入")

    # ------------------------------------------------------------ 生命周期
    def start(self, *, cancel: threading.Event | None = None) -> dict[str, Any]:
        with self._lifecycle_lock:
            return self._start(cancel)

    def _start(self, cancel: threading.Event | None) -> dict[str, Any]:
        with self._state_lock:
            if cancel is not None and cancel.is_set():
                return {"ok": False, "error": "启动已取消"}
            started = bool(self._started_at)
            if not started:
                self._stop.clear()
                self._started_at = time.time()
                self._shutdown_thread = None
                self._shutdown_error = ""
        if started:
            status = self.status()
            if status["stopping"]:
                return {"ok": False, "error": "上一次主动防御尚未停止", "status": status}
            return {"ok": True, "status": status}
        try:
            with self._reg_cond:
                self._reg_specs.clear()
                self._reg_meta.clear()
                self._reg_state.clear()
                self._reg_snapshot_errors.clear()
                self._reg_dirty.clear()
            self._subscription_generation = None
            self._policy_source_notice = ""
            self._audited_stop = False
            self._last_error = ""
            self.audit.reopen()
            self._scan = ScanService(
                engine_factory=self._engine_factory or self._default_engine,
                on_result=self._on_scan_result,
                on_missing=self._on_scan_missing,
                on_error=self._on_scan_error,
                should_scan=self._should_scan,
                max_file_bytes=self.max_file_bytes,
            )
            self._scan.start()
            warmup = threading.Thread(target=self._scan.warm_up, name="guard-warmup", daemon=True)
            self._threads.append(warmup)
            warmup.start()
            self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="guard-action")
            self._trust_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="guard-trust")
            self._smart_trust_pool = ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="guard-smart-trust")
            self._prompts = PromptManager(
                self.data_dir / "guard" / "decisions.json",
                timeout=self.prompt_timeout,
                dispatch=self._dispatch_action,
                on_event=self._on_prompt_event,
            )
            if self.memory_policy.enabled:
                self._start_memory_monitor()
                if self.memory_policy.guard_mode != "disabled":
                    guard_result = self._sync_memory_guard(self.memory_policy.guard_mode)
                    if not guard_result.get("ok"):
                        self._note_error(
                            "内存写入防护",
                            str(guard_result.get("error") or "内核内存写入防护设置失败"))
            with self._reconfig_lock:
                if self._stop.is_set():
                    raise InterruptedError("启动已取消")
                self.vault.set_targets(self._file_targets())
                self._capture_policy_baseline(approved=False)
                for item in self.vault.initialize():
                    if self._stop.is_set():
                        raise InterruptedError("启动已取消")
                    self._handle_startup_tamper(item)
                if self.self_protection:
                    try:
                        self._prepare_self_protection()
                    except Exception as exc:  # noqa: BLE001 - 自保护基线失败不能拖垮启动
                        self._startup_warnings.append(
                            f"自我保护基线不可用：{type(exc).__name__}: {exc}")
            if self._stop.is_set():
                raise InterruptedError("启动已取消")
            if self.decoys_enabled and not self.decoys.enabled:
                self.set_decoys(True)
            self._file_watcher = FileWatcherManager(
                self._on_file_change, self._stop, self._on_watcher_error)
            with self._reconfig_lock:
                if self._stop.is_set():
                    raise InterruptedError("启动已取消")
                self._configure_subscriptions()
            if self._stop.is_set():
                raise InterruptedError("启动已取消")
            if self.watch_process:
                self._process_watcher = ProcessWatcher(
                    self._on_process, self._stop, interval=self.process_interval,
                    include_system=self.include_system,
                    exclude_paths=[str(self.data_dir)],
                    on_error=lambda msg: self._note_error("进程监控", msg),
                    on_behavior=(self._on_process_behavior
                                 if (self.behavior_rules or self.smart_hidden) else None),
                    etw_mode=self.etw_process,
                    etw_executable=self.etw_sidecar_path,
                )
                self._process_watcher.start()
            if self.etw_ti != "off":
                watcher = ThreatIntelWatcher(
                    self._on_threat_intel,
                    on_error=lambda msg: self._note_error("ETW-TI", msg),
                    executable=self.etw_sidecar_path,
                )
                if watcher.start():
                    self._threat_intel = watcher
                elif self.etw_ti == "on":
                    self._startup_warnings.append(
                        f"ETW-TI 行为源未启用：{watcher.error or 'sidecar 启动失败'}")
            if self.vulnerable_driver:
                self._start_driver_block()
            if (self.r0_block or self.r0_registry_block or self.key_process_protection
                    or self.self_ppl):
                self._start_r0()
            if self.lateral_defense:
                self._start_lateral()
            if self.bruteforce_defense:
                self._start_bruteforce()
            if self.wfp_telemetry:
                self._start_wfp_telemetry()
            if self.api_defense:
                self._start_api_defense()
            threads = [
                threading.Thread(target=self._file_loop, name="guard-file-dispatch", daemon=True),
                threading.Thread(target=self._registry_loop, name="guard-registry-dispatch", daemon=True),
                threading.Thread(target=self._watchdog_loop, name="guard-watchdog", daemon=True),
            ]
            self._threads.extend(threads)
            for thread in threads:
                thread.start()
            self._emit("system", "started", "", "info", detail=self._start_summary())
            if self.baseline_scan and self.watch_autostart:
                baseline_thread = threading.Thread(
                    target=self._baseline_autostart, name="guard-baseline", daemon=True)
                self._threads.append(baseline_thread)
                baseline_thread.start()
            # 启动返回的状态必须带完整细节：后台线程（文件/注册表循环）可能正
            # 握着重配置锁，此时 status() 会落到降级形状。这里做有限重试（不长期
            # 持锁，避免拖慢 stop），并把拿到过的完整状态留在 _last_status 里，
            # 供并发的 status() 调用使用。
            deadline = time.monotonic() + 2.0
            status = self.status()
            while status.get("details_pending") and time.monotonic() < deadline:
                time.sleep(0.02)
                status = self.status()
            if status.get("details_pending") and self._last_status:
                status = dict(self._last_status)
            if status["stopping"]:
                return {"ok": False, "error": "启动已取消", "status": status}
            return {"ok": True, "status": status}
        except Exception as exc:
            self._last_error = f"{type(exc).__name__}: {exc}"
            self.request_stop()
            return {"ok": False, "error": self._last_error, "status": self.lifecycle_status()}

    def request_stop(self) -> threading.Thread | None:
        with self._state_lock:
            if not self._started_at:
                return None
            self._stop.set()
            thread = self._shutdown_thread
            if thread is None or not thread.is_alive():
                self._shutdown_error = ""
                thread = threading.Thread(target=self._finish_shutdown, name="guard-shutdown", daemon=True)
                self._shutdown_thread = thread
                thread.start()
            return thread

    def stop(self) -> dict[str, Any]:
        thread = self.request_stop()
        if thread is not None:
            thread.join(timeout=5.0)
        status = self.lifecycle_status()
        if status["stopping"]:
            return {"ok": False, "error": status["shutdown_error"] or "主动防御仍在清理，未强制终止",
                    "status": status}
        return {"ok": True, "status": status}

    def _finish_shutdown(self) -> None:
        with self._lifecycle_lock:
            try:
                error = self._shutdown()
            except Exception as exc:
                error = f"清理失败：{type(exc).__name__}: {exc}"
            with self._state_lock:
                self._shutdown_error = error
                if not error:
                    self._started_at = 0.0
                self._shutdown_thread = None

    def _shutdown(self) -> str:
        self._stop_api_defense()
        with self._reg_cond:
            self._reg_cond.notify_all()
        pending = []
        with self._reconfig_lock:
            if self._file_watcher is not None and not self._file_watcher.stop():
                pending.append("文件订阅")
            if not self._registry_watcher.stop():
                pending.append("注册表订阅")
        if self._threat_intel is not None:
            self._threat_intel.stop(3.0)
            self._threat_intel = None
        if self._driver_guard is not None:
            try:
                self._driver_guard.clear()
            except Exception as exc:  # noqa: BLE001 - 驱动可能已卸载
                self._note_error("驱动拦截策略", f"{type(exc).__name__}: {exc}")
            self._driver_guard = None
        if self._r0_telemetry_thread is not None:
            self._r0_telemetry_stop.set()
            self._r0_telemetry_thread.join(timeout=2.0)
            self._r0_telemetry_thread = None
        if self._wfp_telemetry_thread is not None:
            self._wfp_telemetry_stop.set()
            self._wfp_telemetry_thread.join(timeout=2.0)
            self._wfp_telemetry_thread = None
        if self._r0_client is not None:
            if self.r0_registry_block:
                try:
                    self._r0_client.clear_keys()
                except Exception as exc:  # noqa: BLE001 - 驱动可能已卸载
                    self._note_error("R0 注册表策略", f"{type(exc).__name__}: {exc}")
            if self._self_kernel_active:
                try:
                    self._r0_client.set_kernel_self_protection(False)
                except Exception as exc:  # noqa: BLE001 - 驱动可能已卸载
                    self._note_error("内核级自保护", f"{type(exc).__name__}: {exc}")
                self._self_kernel_active = False
                self._self_ppl_status["applied"] = False
            elif (self.self_ppl and self._self_ppl_status.get("supported") is not False
                  and str(self._self_ppl_status.get("mode") or "") != "kernel_r0"):
                try:
                    self._r0_client.set_self_protection(False)
                except Exception as exc:  # noqa: BLE001 - 驱动可能已卸载
                    self._note_error("self-PPL", f"{type(exc).__name__}: {exc}")
                self._self_ppl_status["applied"] = False
            if self.key_process_protection:
                try:
                    protect_system_processes(self._r0_client, enable=False, clear=True)
                except Exception as exc:  # noqa: BLE001 - 驱动可能已卸载
                    self._note_error("关键进程保护", f"{type(exc).__name__}: {exc}")
                self._key_process_active = False
            elif self._self_handle_active:
                try:
                    self._r0_client.set_protection_mode("disabled")
                except Exception as exc:  # noqa: BLE001 - 驱动可能已卸载
                    self._note_error("R0 自保护", f"{type(exc).__name__}: {exc}")
            self._self_handle_active = False
            try:
                self._r0_client.set_mode("monitor")
            except Exception:  # noqa: BLE001 - 设备可能已关闭
                pass
            try:
                self._r0_client.close()
            except Exception:  # noqa: BLE001 - 设备可能已关闭
                pass
            self._r0_client = None
            self._r0_registry = {}
        if self._ip_blocks:
            try:
                self._release_ip_blocks(force=True)
            except Exception as exc:  # noqa: BLE001 - 解封失败按错误记录
                self._note_error("临时封禁回收", f"{type(exc).__name__}: {exc}")
        self._lateral_monitor = None
        self._bruteforce_monitor = None
        if self._process_watcher is not None:
            self._process_watcher.stop()
            self._process_watcher.join(3.0)
            if self._process_watcher.alive():
                pending.append("进程订阅")
        if self._memory_monitor is not None:
            self._memory_monitor.stop(5.0)
            if self._memory_monitor.alive():
                pending.append("内存防护")
        if (self._memory_guard_state.get("enabled")
                or self.memory_policy.guard_mode != "disabled"):
            stopped_guard = self._sync_memory_guard("disabled")
            if not stopped_guard.get("ok") and stopped_guard.get("supported"):
                self._note_error("内存写入防护", str(stopped_guard.get("error") or "停止内核内存写入防护失败"))
        deadline = time.monotonic() + 2.0
        for thread in self._threads:
            if thread.ident is not None and thread is not threading.current_thread():
                thread.join(max(0.0, deadline - time.monotonic()))
        self._threads = [thread for thread in self._threads if thread.is_alive()]
        # 引擎预热是**可选优化**：模型加载（tree/CNN/向量库）在忙机器上可能超过
        # 2 秒停等窗口。把它算成「停止失败」会让 `dreamav guard --duration N`
        # 在负载高时返回非 0（实测卡在 guard-warmup）。它是 daemon 线程，进程退出
        # 即结束，且监控/扫描服务已经停了，所以不列入 pending。
        pending.extend(
            thread.name
            for thread in self._threads
            if thread.name not in ("guard-warmup", "guard-baseline")
        )
        if self._scan is not None:
            self._scan.stop()
            if self._scan.running:
                pending.append("扫描服务")
        if self._prompts is not None:
            self._prompts.cancel_all()
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            with self._lock:
                actions = tuple(future for future in self._actions if not future.done())
            if actions and wait(actions, timeout=1.5).not_done:
                pending.append("处置任务")
        if self._trust_pool is not None:
            self._trust_pool.shutdown(wait=False, cancel_futures=True)
            self._trust_pool = None
        if self._smart_trust_pool is not None:
            self._smart_trust_pool.shutdown(wait=False, cancel_futures=True)
            self._smart_trust_pool = None
        if pending:
            return "尚未停止：" + "、".join(pending)
        self._scan = self._prompts = self._executor = None
        self._file_watcher = self._process_watcher = None
        self._memory_monitor = None
        self._subscription_generation = None
        self._pending_files.clear()
        self._drain_file_queue()
        if not self._audited_stop:
            self._emit("system", "stopped", "", "info", detail="主动防御监控与处置已停止")
            self._audited_stop = True
        return "" if self.audit.close() else "审计写入尚未结束"

    def _dispatch_action(self, action: Callable[[], None]) -> None:
        with self._lock:
            if self._stop.is_set() or self._executor is None:
                raise RuntimeError("主动防御已停止")
            if len(self._actions) >= MAX_PENDING_ACTIONS:
                raise RuntimeError("处置队列已满，未执行处置")
            future = self._executor.submit(action)
            self._actions.add(future)
        future.add_done_callback(self._action_done)

    def _action_done(self, future: Future) -> None:
        with self._lock:
            self._actions.discard(future)

    def _drain_file_queue(self) -> None:
        while True:
            try:
                self._file_queue.get_nowait()
            except queue.Empty:
                break

    def _default_engine(self) -> Any:
        from ..scan.engine import ScanEngine

        return ScanEngine()

    def _start_summary(self) -> str:
        modules = self._module_flags()
        enabled = [name for name, on in modules.items() if on]
        return (f"主动防御已启动（模式 {self.mode}，加固 {self.hardening}，"
                f"模块：{'/'.join(enabled) or '无'}）")

    def _module_flags(self) -> dict[str, bool]:
        return {
            "file": self.watch_file, "autostart": self.watch_autostart,
            "process": self.watch_process, "memory": self.memory_policy.enabled,
            "registry": self.watch_registry,
            "services": self.watch_services, "tasks": self.watch_tasks,
            "hardening": self.hardening_enabled, "browser": self.watch_browser,
            "self": self.self_protection, "behavior": self.behavior_rules,
            "trust": True,
            "vulnerable_driver": bool(self.vulnerable_driver and self._driver_guard is not None),
            "r0_block": self._r0_client is not None,
            "r0_registry": bool(self.r0_registry_block and self._r0_client is not None),
            "key_process": bool(self.key_process_protection and self._key_process_active),
            "self_ppl": bool(self.self_ppl and self._self_ppl_status.get("applied")),
            "self_handle": bool(self.self_ppl and self._self_handle_active),
            "sensitive_action": bool(self.sensitive_action == "block" and self.mode == "protect"),
            "lateral": self._lateral_monitor is not None,
            "bruteforce": self._bruteforce_monitor is not None,
            "etw_ti": self.etw_ti != "off",
            "correlation": self.behavior_rules or self.etw_ti != "off",
        }

    def behavior_status(self) -> dict[str, Any]:
        with self._lock:
            events = int(self._counts.get("behavior_events", 0))
        return {
            "enabled": self.behavior_rules,
            "action": self.behavior_action,
            "rules": len(BEHAVIOR_RULES),
            "events": events,
        }

    def sensitive_action_status(self) -> dict[str, Any]:
        with self._lock:
            events = int(self._counts.get("sensitive_events", 0))
            blocked = int(self._counts.get("sensitive_blocked", 0))
        return {
            "enabled": True,
            "action": self.sensitive_action,
            "active": bool(self.sensitive_action == "block" and self.mode == "protect"),
            "rules": len(SENSITIVE_ACTION_RULES),
            "events": events,
            "blocked": blocked,
            "note": "检测始终开启；只有 protect 模式且 action=block 才终止命中敏感动作规则的调用进程。",
        }

    # ------------------------------------------------------------ 漏洞驱动拦截
    def _start_driver_block(self) -> None:
        from .driver_blocklist import hashes as blocklist_hashes, load as load_blocklist

        document = load_blocklist()
        digest_list = blocklist_hashes()
        self._driver_blocklist = {
            "count": int(document.get("count") or 0),
            "source": str(document.get("source") or ""),
            "updated_at": int(document.get("updated_at") or 0),
            "sources": list(document.get("sources") or []),
            "requested": len(digest_list),
            "delivered": 0,
            "error": str(document.get("error") or ""),
        }
        if not self._driver_blocklist["count"]:
            self._startup_warnings.append(
                "驱动 SHA-256 名单为空：请运行 python -m dreamav driver-blocklist update")
        guard = VulnerableDriverGuard(
            enabled=True, block_names=self._driver_block_names,
            allow_names=self._driver_allow_names, hashes=tuple(digest_list))
        status = guard.apply()
        self._driver_guard = guard
        self._driver_guard_ready = bool(
            status.get("enabled") and not status.get("error") and not status.get("hash_error")
            and int(status.get("hash_count") or 0) == len(digest_list))
        self._driver_blocklist["delivered"] = int(status.get("hash_count") or 0)
        if status.get("hash_error"):
            self._startup_warnings.append(
                f"驱动 SHA-256 名单未下发：{status.get('hash_error')}")
        if status.get("error"):
            self._startup_warnings.append(
                f"漏洞驱动拦截未启用：{status.get('error') or 'R0 驱动不可用'}")
            return
        if (not status.get("hash_error")
                and int(status.get("hash_count") or 0) != len(digest_list)):
            self._startup_warnings.append(
                f"驱动哈希名单下发不完整：内核 {int(status.get('hash_count') or 0)}"
                f"/{len(digest_list)} 条（请确认驱动为 0.13.13+）")
        self._emit(
            "system", "driver_block", "", "info",
            detail=(f"漏洞驱动拦截已启用：{status.get('block_count')} 条名单，"
                    f"{status.get('allow_count')} 条例外，"
                    f"{int(status.get('hash_count') or 0)} 条 SHA-256"),
            block_count=status.get("block_count"), allow_count=status.get("allow_count"),
            hash_count=status.get("hash_count"), blocklist_count=self._driver_blocklist["count"])

    # ------------------------------------------------------------ R0 精确阻止
    def _start_key_process_protection(self, client: Any, *, reapply: bool = False) -> None:
        """通过 R0 对象回调保护 System32 关键进程（LSASS 等）与自身进程。"""
        self._key_process_errors = []
        if reapply and callable(getattr(client, "clear_protected_processes", None)):
            # 重新登记前清掉可能已退出的旧 PID（例如 LSASS 重启后的旧实例），
            # 避免失效条目长期占用 64 个保护槽。
            try:
                client.clear_protected_processes()
            except Exception as exc:  # noqa: BLE001 - 清不掉也继续重新登记当前目标
                self._key_process_errors.append(
                    f"清空失效保护名单失败：{type(exc).__name__}: {exc}")
        result = protect_system_processes(
            client, names=self.key_process_names, enable=True)
        self._key_process_status = dict(result)
        errors = list(self._key_process_errors)
        errors.extend(str(item) for item in (result.get("errors") or []) if item)
        if result.get("error"):
            errors.append(str(result["error"]))
        if self.key_process_self and result.get("enabled"):
            try:
                client.add_protected_process(os.getpid())
            except Exception as exc:  # noqa: BLE001 - 自身登记失败只报告
                errors.append(f"自我保护登记失败：{type(exc).__name__}: {exc}")
        self._key_process_active = bool(result.get("enabled"))
        self._key_process_errors = errors
        if errors:
            if not reapply:
                self._startup_warnings.append(
                    f"关键进程保护不完整：{'；'.join(errors)[:300]}")
                self._emit("system", "failed", "", "medium",
                           detail=f"关键进程保护不完整：{'；'.join(errors)[:300]}")
        if self._key_process_active:
            registered = result.get("registered") or []
            names = "、".join(str(item.get("name") or "") for item in registered)
            prefix = ("关键进程句柄保护状态被外部清除/目标变化，已重新登记："
                      if reapply else "关键进程句柄保护已启用：")
            self._emit(
                "system", "key_process_protection", "", "info",
                detail=(f"{prefix}{len(registered)} 个进程"
                        f"（{names}），自身保护={'开' if self.key_process_self else '关'}；"
                        "R0 对象回调仅削减部分句柄权限，不是 PPL"),
                processes=registered, self_protected=bool(self.key_process_self),
                reapplied=bool(reapply))

    def key_process_status(self) -> dict[str, Any]:
        base: dict[str, Any] = {
            "enabled": bool(self.key_process_protection),
            "active": False,
            "names": list(self.key_process_names),
            "self_protection": bool(self.key_process_self),
            "registered": list(self._key_process_status.get("registered") or []),
            "errors": list(self._key_process_errors),
            "error": "",
            "note": "R0 对象回调削减部分句柄权限，不是 PPL/ELAM；需 DreamAVKernel 0.13.10+。",
        }
        if self._r0_client is not None:
            try:
                live = self._r0_client.protection_status()
                base.update(live)
                active = bool(live.get("enabled"))
                if "object_callbacks_registered" in live:
                    active = active and bool(live.get("object_callbacks_registered"))
                base["active"] = active and bool(self.key_process_protection)
                base["enabled"] = bool(self.key_process_protection)
            except Exception as exc:  # noqa: BLE001 - 驱动可能已卸载
                base["error"] = f"{type(exc).__name__}: {exc}"
        if base["errors"]:
            base["error"] = "；".join(base["errors"])[:500]
        return base

    def _start_r0(self) -> None:
        """打开 R0 控制设备；按配置启用进程阻止与注册表写前阻断。"""
        try:
            from ..r0.client import R0Client

            client = R0Client().open()
            if self.r0_block or self.r0_registry_block:
                client.set_mode("block")
            self._r0_client = client
            self._r0_error = ""
            self._start_r0_telemetry(client)
            if self.r0_block:
                self._emit("system", "r0_block", "", "info",
                           detail="R0 精确阻止已启用：高置信判定会把不可信调用方加入进程阻止名单")
            if self.self_ppl:
                self._start_self_ppl(client)
            if self.key_process_protection:
                self._start_key_process_protection(client)
            if self.r0_registry_block:
                from ..r0.bridge import sync_registry

                report = sync_registry(self.rules, client=client, replace=True,
                                       allow_self=True)
                self._r0_registry = dict(report)
                if report.get("ok"):
                    self._emit(
                        "system", "r0_registry", "", "info",
                        detail=(f"系统加固注册表已切到 R0 写前阻断："
                                f"{len(report.get('added') or [])} 条规则，"
                                f"{len(report.get('skipped') or [])} 条跳过"),
                        added=len(report.get("added") or []),
                        skipped=len(report.get("skipped") or []))
                else:
                    self._r0_error = "；".join(report.get("errors") or [])[:500]
                    self._startup_warnings.append(
                        f"R0 注册表写前阻断不完整：{self._r0_error}")
        except Exception as exc:  # noqa: BLE001 - 驱动不可用时只告警
            self._r0_error = f"{type(exc).__name__}: {exc}"
            self._startup_warnings.append(f"R0 内核保护未启用：{self._r0_error}")

    def _start_r0_telemetry(self, client: Any) -> None:
        """启动 R0 遥测轮询线程，把驱动事件按共享 WESP 规则输出到 Guard 审计。"""
        if self._r0_telemetry_thread is not None and self._r0_telemetry_thread.is_alive():
            return
        stop = threading.Event()
        self._r0_telemetry_stop = stop

        def _loop() -> None:
            from ..r0.defense import evaluate_client_batch

            while not stop.wait(0.5):
                try:
                    batch = evaluate_client_batch(client)
                except Exception:  # noqa: BLE001 - 驱动卸载/瞬态错误时重试
                    if stop.is_set():
                        return
                    stop.wait(1.0)
                    continue
                for item in batch:
                    try:
                        self._record_r0_telemetry(item)
                    except Exception:  # noqa: BLE001 - 单条审计失败不影响轮询
                        continue

        thread = threading.Thread(target=_loop, name="DreamAV-R0-Telemetry", daemon=True)
        self._r0_telemetry_thread = thread
        thread.start()

    def _record_r0_telemetry(self, item: dict[str, Any]) -> None:
        event = item.get("normalized") or {}
        name = str(event.get("event") or "")
        kind = "registry" if name.startswith("reg_") else "process"
        matches = list(item.get("matches") or [])
        if matches:
            top = matches[0]
            action = {
                "process_create": "r0_process_rule",
                "process_terminate": "r0_terminate",
                "process_load_image": "r0_image_rule",
                "thread_create": "r0_thread",
                "reg_set_value": "r0_registry_rule",
                "reg_create_key": "r0_registry_rule",
            }.get(name, "r0_rule")
            path = event.get("path") or event.get("image") or ""
            detail = f"R0 主动防御规则命中：{top['label']}（{top['description']}）"
            self._emit(kind, action, path, top["verdict"], 0.0, detail,
                       rule=top["id"], rule_label=top["label"], severity=top["severity"],
                       mitre=top["mitre"], action_hint=top["action_hint"], backend="r0",
                       pid=event.get("pid"))
            return
        if item.get("blocked"):
            path = event.get("path") or event.get("image") or ""
            self._emit(kind, "r0_blocked", path, "suspicious", 0.0,
                       f"R0 驱动已阻断事件：{name}（未命中共享规则）",
                       backend="r0", pid=event.get("pid"))

    def _start_wfp_telemetry(self) -> None:
        """启动 DreamAVWfp 阻断事件轮询，把内核网络阻断输出到 Guard 审计与场景关联。"""
        if self._wfp_telemetry_thread is not None and self._wfp_telemetry_thread.is_alive():
            return
        from .wfp_events import WfpEventTracker

        stop = threading.Event()
        self._wfp_telemetry_stop = stop
        self._wfp_tracker = WfpEventTracker()

        def _loop() -> None:
            from ..network import wfp_backend

            delay = self.wfp_poll
            while not stop.wait(delay):
                try:
                    result = wfp_backend.events(self._wfp_tracker.cursor, 256)
                except Exception as exc:  # noqa: BLE001 - 驱动卸载/瞬态错误时重试
                    self._wfp_last_error = f"{type(exc).__name__}: {exc}"
                    delay = min(5.0, max(1.0, self.wfp_poll * 2))
                    continue
                if not result.get("ok"):
                    self._wfp_last_error = str(result.get("error") or "")
                    delay = min(5.0, max(1.0, self.wfp_poll * 2))
                    continue
                self._wfp_last_error = ""
                delay = self.wfp_poll
                emitted, lost = self._wfp_tracker.accept_batch(result, time.monotonic())
                if lost:
                    self._wfp_last_lost += lost
                    self._emit("system", "wfp_events_lost", "", "info",
                               detail=(f"DreamAVWfp 阻断事件环形缓冲已覆盖 {lost} 条旧事件，"
                                       "请确认 Guard 轮询是否被阻塞"),
                               lost=lost, backend="dreamav-wfp")
                for event, occurrences in emitted:
                    try:
                        self._record_wfp_event(event, occurrences)
                    except Exception:  # noqa: BLE001 - 单条审计失败不影响轮询
                        continue

        thread = threading.Thread(target=_loop, name="DreamAV-WFP-Telemetry", daemon=True)
        self._wfp_telemetry_thread = thread
        thread.start()

    def _record_wfp_event(self, event: dict[str, Any], occurrences: int = 1) -> None:
        from .wfp_events import WfpEventTracker

        record = WfpEventTracker.format_audit(event, occurrences)
        self._emit(record["kind"], record["action"], record["path"], record["verdict"],
                   0.0, record["detail"], **record["extra"])
        self.observe_external_signal("network", record["signal"],
                                     **record["signal_payload"])

    @staticmethod
    def _self_ppl_state_ok(state: dict[str, Any]) -> bool:
        """校验 self-PPL 的实际保护结果，而不仅相信调用返回 ok。"""
        try:
            if not bool(state.get("applied")):
                return False
            if str(state.get("protection_hex") or "").lower() != "0x31":
                return False
            if int(state.get("signature_level") or 0) != 7:
                return False
            if ("section_signature_level" in state
                    and int(state.get("section_signature_level") or 0) != 7):
                return False
            return True
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _self_ppl_driver_support(client: Any) -> tuple[bool, str]:
        """0.13.15 起驱动不再修改 EPROCESS 私有字段，self-PPL 能力应停用。"""
        version = getattr(client, "version", None)
        if callable(version):
            try:
                info = version()
            except Exception:  # noqa: BLE001 - 读版本失败时由 IOCTL 返回码判断
                info = None
            if isinstance(info, dict) and "self_protection" in info and not info["self_protection"]:
                return False, (
                    "当前内核驱动不再提供 self-PPL（0.13.15 已移除对 EPROCESS "
                    "私有字段的修改，避免 Win10 各版本偏移差异与 PatchGuard 风险）")
        return True, ""

    @staticmethod
    def _kernel_self_driver_support(client: Any) -> bool:
        """0.13.16+ 驱动是否提供内核级自保护接口。"""
        version = getattr(client, "version", None)
        if not callable(version):
            return False
        try:
            info = version()
        except Exception:  # noqa: BLE001 - 读版本失败按不支持处理
            return False
        if not isinstance(info, dict) or not info.get("kernel_self_protection"):
            return False
        return (callable(getattr(client, "set_kernel_self_protection", None))
                and callable(getattr(client, "kernel_self_protection_status", None)))

    @staticmethod
    def _kernel_self_state_ok(state: Any) -> bool:
        """校验内核级自保护是否真正锚定到当前进程且锁定控制面/卸载。"""
        if not isinstance(state, dict):
            return False
        try:
            return bool(
                state.get("active")
                and int(state.get("process_id") or 0) == os.getpid()
                and state.get("self_protected")
                and state.get("control_locked")
                and state.get("unload_locked"))
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _self_handle_state_ok(client: Any) -> bool:
        status_fn = getattr(client, "protection_status", None)
        if not callable(status_fn):
            return False
        try:
            live = status_fn()
            return bool(
                isinstance(live, dict)
                and live.get("enabled")
                and bool(live.get("object_callbacks_registered", True))
                and int(live.get("protected_processes") or 0) >= 1)
        except Exception:  # noqa: BLE001 - 驱动不可用时按未保护处理
            return False

    @staticmethod
    def _kernel_self_state_error(state: Any) -> str:
        if not isinstance(state, dict):
            return "驱动未返回内核级自保护状态"
        if not state.get("active"):
            return "内核级自保护未处于激活状态"
        try:
            pid = int(state.get("process_id") or 0)
        except (TypeError, ValueError):
            pid = 0
        if pid != os.getpid():
            return f"内核级自保护锚定 PID 不匹配：{pid} != {os.getpid()}"
        if not state.get("self_protected"):
            return "内核对象回调未处于保护状态"
        if not state.get("control_locked"):
            return "内核自保护控制面未锁定"
        if not state.get("unload_locked"):
            return "驱动卸载未锁定"
        return "内核级自保护状态校验失败"

    def _start_kernel_self_protection(self, client: Any, *, reapply: bool = False) -> None:
        """0.13.16+：对当前 Guard 进程启用内核级自保护（非 PPL）。"""
        self._self_handle_error = ""
        self._self_kernel_error = ""
        try:
            setter = getattr(client, "set_kernel_self_protection", None)
            getter = getattr(client, "kernel_self_protection_status", None)
            if not callable(setter) or not callable(getter):
                raise RuntimeError("驱动客户端不支持内核级自保护接口")
            enabled = setter(True)
            if isinstance(enabled, dict) and enabled.get("error"):
                raise RuntimeError(str(enabled.get("error")))
            state = getter()
            if not self._kernel_self_state_ok(state):
                raise RuntimeError(self._kernel_self_state_error(state))
            self._self_kernel_active = True
            self._self_handle_active = False
            self._self_ppl_status = {
                "requested": True, "supported": True, "enabled": True,
                "applied": True, "mode": "kernel_r0", "status": state, "error": "",
            }
            prefix = ("内核级自保护被外部清除/失效，已重新锚定并生效："
                      if reapply else "内核级 R0 自保护已生效：")
            self._emit(
                "system", "self_ppl", "", "high" if reapply else "info",
                detail=(f"{prefix}PID {state.get('process_id') or os.getpid()}"
                        "（粘性句柄剥离 + 控制面锁定 + 卸载锁定，非 PPL/ELAM）"),
                mode="kernel_r0",
                control_locked=bool(state.get("control_locked")),
                unload_locked=bool(state.get("unload_locked")),
                reapplied=bool(reapply))
        except Exception as exc:  # noqa: BLE001 - 旧驱动/无权限只报告
            self._self_kernel_active = False
            self._self_kernel_error = f"{type(exc).__name__}: {exc}"
            self._self_ppl_status = {
                "requested": True, "supported": True, "enabled": False,
                "applied": False, "mode": "kernel_r0", "status": {},
                "error": self._self_kernel_error,
            }
            if not reapply:
                self._startup_warnings.append(
                    f"内核级自保护未启用：{self._self_kernel_error}")
            if not (self._self_handle_active
                    and self._self_handle_state_ok(client)):
                self._start_self_handle_protection(client, reapply=reapply)

    def _start_self_ppl(self, client: Any, *, reapply: bool = False) -> None:
        """对当前 Guard 进程启用自保护：0.13.16+ 优先内核级自保护。"""
        if self._kernel_self_driver_support(client):
            self._start_kernel_self_protection(client, reapply=reapply)
            return
        supported, reason = self._self_ppl_driver_support(client)
        if not supported:
            self._self_ppl_status = {
                "requested": True, "supported": False, "enabled": False,
                "applied": False, "status": {}, "error": reason,
            }
            self._start_self_handle_protection(client, reapply=reapply)
            if not reapply:
                suffix = "；已改用 R0 进程句柄保护" if self._self_handle_active else ""
                self._startup_warnings.append(f"self-PPL 未启用：{reason}{suffix}")
            return
        try:
            enabled = client.set_self_protection(True)
            if int(enabled.get("ntstatus") or 0) == 0xC00000BB:
                reason = (
                    "内核驱动返回 STATUS_NOT_SUPPORTED：0.13.15 已移除对 EPROCESS "
                    "私有字段的修改，self-PPL 不再可用")
                self._self_ppl_status = {
                    "requested": True, "supported": False, "enabled": False,
                    "applied": False, "status": {}, "error": reason,
                }
                self._start_self_handle_protection(client, reapply=reapply)
                if not reapply:
                    suffix = "；已改用 R0 进程句柄保护" if self._self_handle_active else ""
                    self._startup_warnings.append(f"self-PPL 未启用：{reason}{suffix}")
                return
            state = client.self_protection_status()
            applied = self._self_ppl_state_ok(state)
            self._self_ppl_status = {
                "requested": True, "supported": True,
                "enabled": bool(enabled.get("ok")),
                "applied": applied, "status": state,
                "error": "" if applied else (
                    "驱动未报告 applied" if not state.get("applied")
                    else "保护字节/签名级别不符合 0x31/7/7 预期"),
            }
            if applied:
                prefix = ("self-only PPL-like 自保护被外部清除/失效，已重新施加并生效："
                          if reapply else "self-only PPL-like 自保护已生效：")
                self._emit(
                    "system", "self_ppl", "", "high" if reapply else "info",
                    detail=(f"{prefix}PID {state.get('process_id') or os.getpid()}"
                            "（0x31/7/7 近似，非 Microsoft 官方 PPL/ELAM）"),
                    protection_hex=state.get("protection_hex"),
                    signature_level=state.get("signature_level"),
                    reapplied=bool(reapply))
            else:
                message = "self-PPL 已调用但驱动未报告生效"
                if reapply:
                    message = "self-PPL 重新施加后仍未生效：" + str(self._self_ppl_status["error"])
                if not reapply:
                    self._startup_warnings.append(message)
                self._start_self_handle_protection(client, reapply=reapply)
        except Exception as exc:  # noqa: BLE001 - 旧驱动/无权限只报告
            self._self_ppl_status = {"requested": True, "supported": True,
                                     "applied": False, "error":
                                     f"{type(exc).__name__}: {exc}"}
            if not reapply:
                self._startup_warnings.append(
                    f"self-PPL 未启用：{self._self_ppl_status['error']}")
            self._start_self_handle_protection(client, reapply=reapply)

    def _start_self_handle_protection(self, client: Any, *, reapply: bool = False) -> None:
        """0.13.15+：用 R0 对象回调登记并保护当前 Guard 进程（非 PPL）。

        这是 self-PPL 不可用时的兜底自保护：内核对象回调会从其他进程打开的
        句柄里剥掉终止/挂起/写内存/创建线程等权限；任务管理器、taskkill 等
        外部终止都会收到拒绝访问。回调不拦截进程主动退出，也不拦截管理员
        通过驱动控制设备清空保护名单，因此仍需配合退出确认与状态复核。
        """
        self._self_handle_error = ""
        add = getattr(client, "add_protected_process", None)
        set_mode = getattr(client, "set_protection_mode", None)
        status_fn = getattr(client, "protection_status", None)
        try:
            if not callable(add) or not callable(set_mode):
                raise RuntimeError("驱动客户端不支持进程句柄保护接口")
            add(os.getpid())
            set_mode("enabled")
            live = status_fn() if callable(status_fn) else {}
            if isinstance(live, dict):
                if "enabled" in live and not bool(live.get("enabled")):
                    raise RuntimeError("驱动未报告句柄保护已启用")
                if live.get("object_callbacks_registered") is False:
                    raise RuntimeError("内核对象回调未注册")
            self._self_handle_active = True
            prefix = ("R0 自保护被外部清除/关闭，已重新登记并生效："
                      if reapply else "R0 自保护（对象回调句柄剥离）已生效：")
            self._emit(
                "system", "self_handle", "", "high" if reapply else "info",
                detail=(f"{prefix}PID {os.getpid()}（非 PPL：削减外部进程的终止/挂起/"
                        "写内存/创建线程句柄权限）"),
                pid=os.getpid(), reapplied=bool(reapply))
        except Exception as exc:  # noqa: BLE001 - 驱动不可用/旧驱动只报告
            self._self_handle_active = False
            self._self_handle_error = f"{type(exc).__name__}: {exc}"
            if not reapply:
                self._startup_warnings.append(
                    f"R0 自保护未启用：{self._self_handle_error}")

    def self_handle_status(self) -> dict[str, Any]:
        return {
            "requested": bool(self.self_ppl),
            "active": bool(self.self_ppl and self._self_handle_active),
            "kernel_self": bool(self.self_ppl and self._self_kernel_active),
            "pid": os.getpid(),
            "error": self._self_handle_error if self.self_ppl else "",
            "note": "R0 对象回调句柄剥离，非 PPL/ELAM；0.13.16+ 优先使用内核级自保护。",
        }

    def self_ppl_status(self) -> dict[str, Any]:
        status = dict(self._self_ppl_status)
        status["enabled"] = bool(self.self_ppl)
        status["supported"] = bool(status.get("supported", True))
        applied = bool(status.get("applied"))
        kernel_active = bool(self._self_kernel_active)
        handle_protected = bool(self._self_handle_active)
        if kernel_active:
            status["mode"] = "kernel_r0"
            status["applied"] = True
        elif handle_protected:
            status["mode"] = "r0_handle"
        else:
            status.setdefault("mode", "")
        status["active"] = bool(self.self_ppl and (applied or kernel_active))
        status["kernel_self"] = bool(self.self_ppl and kernel_active)
        status["handle_protected"] = bool(self.self_ppl and handle_protected)
        status["fallback"] = "r0_handle" if status["handle_protected"] else ""
        status.setdefault("error", "")
        return status

    def r0_self_guard_status(self) -> dict[str, Any]:
        """R0 自保护/策略复核状态；计数与最近一次错误，不改动策略。"""
        with self._self_guard_lock:
            state = dict(self._r0_self_guard)
            state["components"] = {
                name: dict(value) for name, value in self._r0_self_guard["components"].items()}
            state["last_reapplied"] = list(self._r0_self_guard.get("last_reapplied") or [])
        state["enabled"] = bool(
            self._r0_client is not None and (
                self.self_ppl or self.key_process_protection or self._driver_guard_ready
                or self.r0_block or self.r0_registry_block))
        state["interval_s"] = self.self_guard_interval
        state["error"] = str(state.get("last_error") or "")
        return state

    def _verify_r0_self_protection(self) -> dict[str, Any]:
        """复核由内核支撑的自保护与策略状态；被清除/改回时自动重新施加。

        仅处理 Guard 本次启动已经成功启用的能力，避免在旧驱动/部分失败时反复
        重试。该函数只由 watchdog 周期调用（或测试直接调用），不会修改文件策略。
        """
        result: dict[str, Any] = {"ok": True, "reapplied": [], "errors": []}
        client = self._r0_client
        if client is None or self._stop.is_set():
            return result
        reapplied: list[str] = []
        errors: list[str] = []
        comp_errors: dict[str, str] = {}
        seen: dict[str, bool] = {}
        kernel_mode = bool(
            self._self_kernel_active
            or str(self._self_ppl_status.get("mode") or "") == "kernel_r0")

        # 1) 0.13.16+ 内核级自保护：校验锚定 PID/回调保护/控制面锁定/卸载锁定；
        #    失效时重新施加（优先恢复内核锚定，保持驱动粘性保护）。
        if (self.self_ppl and kernel_mode
                and callable(getattr(client, "kernel_self_protection_status", None))):
            seen["self_ppl"] = True
            try:
                state = client.kernel_self_protection_status()
                if self._kernel_self_state_ok(state):
                    self._self_ppl_status["status"] = state
                    if self._self_kernel_active:
                        self._self_ppl_status["applied"] = True
                else:
                    was_handle_active = self._self_handle_active
                    self._start_self_ppl(client, reapply=True)
                    after = client.kernel_self_protection_status()
                    if self._self_kernel_active and self._kernel_self_state_ok(after):
                        self._self_ppl_status["status"] = after
                        self._self_ppl_status["applied"] = True
                        reapplied.append("self_ppl")
                    elif (self._self_handle_active and not was_handle_active
                          and self._self_handle_state_ok(client)):
                        reapplied.append("self_handle")
                    elif not (self._self_handle_active
                              and self._self_handle_state_ok(client)):
                        detail = str(
                            self._self_kernel_error
                            or self._self_ppl_status.get("error")
                            or "驱动状态未恢复")
                        message = f"内核级自保护重新施加后仍未生效：{detail}"
                        errors.append(message)
                        comp_errors["self_ppl"] = message
            except Exception as exc:  # noqa: BLE001 - 驱动可能被卸载
                message = f"内核级自保护自检失败：{type(exc).__name__}: {exc}"
                errors.append(message)
                comp_errors["self_ppl"] = message

        # 1) self-only PPL-like：被外部恢复保护字节后重新施加，并验证真实字节。
        #    0.13.15+ 驱动已移除该私有字段补丁，状态为 supported=False 时不再重试。
        if (self.self_ppl and not kernel_mode
                and self._self_ppl_status.get("supported") is not False
                and callable(getattr(client, "self_protection_status", None))):
            seen["self_ppl"] = True
            try:
                state = client.self_protection_status()
                if not self._self_ppl_state_ok(state):
                    self._start_self_ppl(client, reapply=True)
                    after = client.self_protection_status()
                    if self._self_ppl_state_ok(after):
                        reapplied.append("self_ppl")
                    else:
                        message = "self-PPL 重新施加后仍未生效（0x31/7/7 校验失败）"
                        errors.append(message)
                        comp_errors["self_ppl"] = message
            except Exception as exc:  # noqa: BLE001 - 驱动可能被卸载
                message = f"self-PPL 自检失败：{type(exc).__name__}: {exc}"
                errors.append(message)
                comp_errors["self_ppl"] = message

        # 1b) 0.13.15+：self-PPL 不可用时改由 R0 对象回调保护 Guard 自身进程；
        #     被外部清空名单或关闭保护模式后重新登记并重新开启。
        if (self.self_ppl and not self._self_kernel_active and self._self_handle_active
                and callable(getattr(client, "protection_status", None))
                and callable(getattr(client, "add_protected_process", None))
                and callable(getattr(client, "set_protection_mode", None))):
            seen["self_handle"] = True
            try:
                before = client.protection_status()
                before_ok = bool(
                    before.get("enabled")
                    and bool(before.get("object_callbacks_registered", True))
                    and int(before.get("protected_processes") or 0) >= 1)
                # 驱动不暴露保护名单的 PID 列表，无法区分“自身在名单”还是
                # “被别人换成其他 PID”；每轮幂等重新登记自身 PID，确保始终在
                # 名单中（驱动对重复 PID 直接返回成功）。
                client.add_protected_process(os.getpid())
                client.set_protection_mode("enabled")
                after = client.protection_status()
                after_ok = bool(
                    after.get("enabled")
                    and bool(after.get("object_callbacks_registered", True))
                    and int(after.get("protected_processes") or 0) >= 1)
                if after_ok:
                    self._self_handle_active = True
                    self._self_handle_error = ""
                    if not before_ok:
                        reapplied.append("self_handle")
                        self._emit(
                            "system", "self_handle", "", "high",
                            detail=("检测到 R0 自保护状态被外部清除/关闭，已重新登记当前 "
                                    f"Guard 进程（PID {os.getpid()}）并开启句柄保护"),
                            pid=os.getpid(), reapplied=True)
                else:
                    # 保持 active 以便下一轮 watchdog 继续重试恢复；错误已记录。
                    message = "R0 自保护重新登记后仍未生效（保护模式/对象回调未启用）"
                    errors.append(message)
                    comp_errors["self_handle"] = message
            except Exception as exc:  # noqa: BLE001 - 驱动可能被卸载
                message = f"R0 自保护自检失败：{type(exc).__name__}: {exc}"
                errors.append(message)
                comp_errors["self_handle"] = message

        # 2) 关键进程句柄保护：检查实时模式/回调/保护数量以及目标 PID 是否变化
        #    （LSASS 重启后旧 PID 失效，必须登记新的 System32 进程）。
        if self.key_process_protection and callable(getattr(client, "protection_status", None)):
            seen["key_process"] = True
            try:
                from ..r0.system_protection import find_system_processes

                live = client.protection_status()
                targets = find_system_processes(self.key_process_names)
                needed = {int(item.get("pid") or 0) for item in targets if int(item.get("pid") or 0) > 0}
                if self.key_process_self:
                    needed.add(os.getpid())
                recorded = {int(item.get("pid") or 0)
                            for item in (self._key_process_status.get("registered") or [])}
                if self.key_process_self:
                    recorded.add(os.getpid())
                live_ok = bool(
                    self._key_process_active and bool(live.get("enabled"))
                    and bool(live.get("object_callbacks_registered", True))
                    and int(live.get("protected_processes") or 0) >= len(needed)
                    and needed <= recorded)
                if not live_ok:
                    self._start_key_process_protection(client, reapply=True)
                    after = client.protection_status()
                    recorded_after = {int(item.get("pid") or 0)
                                      for item in (self._key_process_status.get("registered") or [])}
                    if self.key_process_self:
                        recorded_after.add(os.getpid())
                    if (self._key_process_active and bool(after.get("enabled"))
                            and needed <= recorded_after
                            and int(after.get("protected_processes") or 0) >= len(needed)):
                        reapplied.append("key_process")
                    else:
                        detail = str(self._key_process_status.get("error") or "驱动状态未恢复")
                        message = f"关键进程保护重新登记后仍未生效：{detail}"
                        errors.append(message)
                        comp_errors["key_process"] = message
            except Exception as exc:  # noqa: BLE001
                message = f"关键进程保护自检失败：{type(exc).__name__}: {exc}"
                errors.append(message)
                comp_errors["key_process"] = message

        # 3) 漏洞驱动策略：被关闭或哈希/名单数量被改回时重新下发完整名单。
        if (self.vulnerable_driver and self._driver_guard is not None
                and self._driver_guard_ready
                and callable(getattr(client, "driver_policy", None))):
            seen["driver_policy"] = True
            try:
                driver_guard = self._driver_guard
                expected_hashes = len(driver_guard.hashes)
                expected_blocks = len(driver_guard.block_names)

                def _policy_ok(policy: dict[str, Any]) -> bool:
                    return (bool(policy.get("enabled")) == bool(driver_guard.enabled)
                            and int(policy.get("hash_count") or 0) == expected_hashes
                            and int(policy.get("block_count") or 0) == expected_blocks)

                policy = client.driver_policy()
                if not _policy_ok(policy):
                    driver_guard.apply()
                    after = client.driver_policy()
                    if _policy_ok(after):
                        self._driver_blocklist["delivered"] = int(after.get("hash_count") or 0)
                        reapplied.append("driver_policy")
                        self._emit(
                            "system", "driver_block", "", "high",
                            detail=(f"检测到漏洞驱动拦截策略被外部关闭/修改，已自动重新下发："
                                    f"{int(after.get('hash_count') or 0)} 条 SHA-256、"
                                    f"{int(after.get('block_count') or 0)} 条名单"),
                            reapplied=True, hash_count=after.get("hash_count"),
                            block_count=after.get("block_count"))
                    else:
                        message = (f"漏洞驱动拦截策略重新下发后不一致："
                                   f"enabled={after.get('enabled')}, "
                                   f"hash_count={after.get('hash_count')}/{expected_hashes}, "
                                   f"block_count={after.get('block_count')}/{expected_blocks}")
                        errors.append(message)
                        comp_errors["driver_policy"] = message
            except Exception as exc:  # noqa: BLE001
                message = f"驱动拦截策略自检失败：{type(exc).__name__}: {exc}"
                errors.append(message)
                comp_errors["driver_policy"] = message

        # 4) R0 阻止模式：被切换为 monitor 时恢复 block。
        if ((self.r0_block or self.r0_registry_block)
                and callable(getattr(client, "status", None))
                and callable(getattr(client, "set_mode", None))):
            seen["r0_mode"] = True
            try:
                status = client.status()
                if str(status.get("mode") or "") != "block":
                    client.set_mode("block")
                    after = client.status()
                    if str(after.get("mode") or "") == "block":
                        reapplied.append("r0_mode")
                        self._emit(
                            "system", "r0_block", "", "high",
                            detail="检测到 R0 阻止模式被外部切换为 monitor，已自动恢复 block",
                            reapplied=True)
                    else:
                        message = "R0 阻止模式重新开启后仍未生效"
                        errors.append(message)
                        comp_errors["r0_mode"] = message
            except Exception as exc:  # noqa: BLE001
                message = f"R0 阻止模式自检失败：{type(exc).__name__}: {exc}"
                errors.append(message)
                comp_errors["r0_mode"] = message

        # 5) R0 注册表写前规则：被整体清空（protected_keys=0）时重新同步。
        if (self.r0_registry_block and (self._r0_registry.get("added") or [])
                and callable(getattr(client, "status", None))
                and callable(getattr(client, "clear_keys", None))):
            seen["r0_registry"] = True
            try:
                status = client.status()
                if int(status.get("protected_keys") or 0) == 0:
                    from ..r0.bridge import sync_registry

                    report = sync_registry(self.rules, client=client, replace=True, allow_self=True)
                    self._r0_registry = dict(report)
                    if report.get("ok"):
                        reapplied.append("r0_registry")
                        self._emit(
                            "system", "r0_registry", "", "high",
                            detail=(f"检测到 R0 注册表写前规则被外部清空，已自动重新下发："
                                    f"{len(report.get('added') or [])} 条规则"),
                            reapplied=True, added=len(report.get("added") or []))
                    else:
                        message = ("R0 注册表写前规则重新下发失败："
                                   + "；".join(report.get("errors") or [])[:300])
                        errors.append(message)
                        comp_errors["r0_registry"] = message
            except Exception as exc:  # noqa: BLE001
                message = f"R0 注册表写前规则自检失败：{type(exc).__name__}: {exc}"
                errors.append(message)
                comp_errors["r0_registry"] = message

        with self._self_guard_lock:
            state = self._r0_self_guard
            state["checks"] = int(state.get("checks") or 0) + 1
            state["last_check"] = time.time()
            if reapplied:
                state["reapplied"] = int(state.get("reapplied") or 0) + 1
                state["last_reapplied"] = list(reapplied)
            for name, attempted in seen.items():
                if not attempted:
                    continue
                comp = state["components"].setdefault(
                    name, {"checks": 0, "reapplied": 0, "last_error": ""})
                comp["checks"] = int(comp.get("checks") or 0) + 1
                if name in reapplied:
                    comp["reapplied"] = int(comp.get("reapplied") or 0) + 1
                comp["last_error"] = comp_errors.get(name, "")
            if errors:
                combined = "；".join(errors)
                state["last_error"] = combined
                new_error = combined != self._self_guard_error_reported
                self._self_guard_error_reported = combined
            else:
                state["last_error"] = ""
                new_error = False
                self._self_guard_error_reported = ""
        if errors and new_error:
            self._emit("system", "failed", "", "high",
                       detail=f"R0 自保护状态复核/恢复失败：{'；'.join(errors)[:500]}")
        result.update({"ok": not errors, "reapplied": reapplied, "errors": errors})
        return result

    def _r0_block_image(self, exe: str) -> bool:
        """把不可信映像加入 R0 精确阻止名单；后续创建直接被内核拒绝。"""
        if not self.r0_block or self._r0_client is None or not exe:
            return False
        normalized = os.path.normcase(os.path.abspath(exe))
        if normalized in self._r0_blocked:
            return True
        try:
            self._r0_client.add_process(exe)
        except Exception as exc:  # noqa: BLE001
            self._r0_error = f"{type(exc).__name__}: {exc}"
            self._emit("system", "failed", exe, "high",
                       detail=f"加入 R0 阻止名单失败：{self._r0_error}")
            return False
        self._r0_blocked.add(normalized)
        self._emit("system", "r0_block", exe, "high",
                   detail=(f"已将 {os.path.basename(exe)} 加入 R0 进程阻止名单"
                           "（后续启动被内核拒绝）"))
        return True

    def r0_block_status(self) -> dict[str, Any]:
        return {
            "enabled": self.r0_block,
            "active": self._r0_client is not None,
            "count": len(self._r0_blocked),
            "images": sorted(self._r0_blocked)[:20],
            "error": self._r0_error,
        }

    def r0_registry_status(self) -> dict[str, Any]:
        return {
            "enabled": bool(self.r0_registry_block),
            "active": bool(self.r0_client_ready() and self.r0_registry_block),
            "added": len(self._r0_registry.get("added") or []),
            "skipped": len(self._r0_registry.get("skipped") or []),
            "errors": list(self._r0_registry.get("errors") or [])[:10],
            "error": self._r0_error,
        }

    def r0_client_ready(self) -> bool:
        return self._r0_client is not None

    # ------------------------------------------------------------ 横向渗透防护
    def _start_lateral(self) -> None:
        from .lateral import LateralMonitor

        monitor = LateralMonitor(
            {
                "enabled": True,
                "window_s": self.lateral_window,
                "block": self.lateral_block,
                "block_s": self.lateral_block_s,
                "allow_ips": self.lateral_allow_ips,
                "admin_shares": self.lateral_admin_shares,
                "alert_admin_shares": self.lateral_alert_admin,
                "poll_s": self.lateral_poll,
            },
            on_event=self._on_lateral_event,
            blocker=self._block_remote_ip if self.lateral_block else None,
        )
        self._lateral_monitor = monitor
        thread = threading.Thread(target=self._lateral_loop, name="guard-lateral", daemon=True)
        self._threads.append(thread)
        thread.start()

    def _lateral_loop(self) -> None:
        while not self._stop.wait(0.5):
            monitor = self._lateral_monitor
            if monitor is None:
                return
            try:
                monitor.poll()
            except Exception as exc:  # noqa: BLE001 - 单轮失败不拖垮 Guard
                self._note_error("横向渗透防护", f"{type(exc).__name__}: {exc}")
                return
            try:
                self._release_ip_blocks()
            except Exception as exc:  # noqa: BLE001
                self._note_error("临时封禁回收", f"{type(exc).__name__}: {exc}")
            if self._stop.wait(self.lateral_poll):
                return

    def _on_lateral_event(self, detection: dict[str, Any]) -> None:
        if self._stop.is_set():
            return
        with self._lock:
            self._counts["lateral_events"] += 1
        self._emit(
            "network", str(detection.get("action") or "observed"),
            str(detection.get("ip") or ""),
            str(detection.get("verdict") or "high"),
            score=float(detection.get("score") or 0.0),
            detail=str(detection.get("detail") or ""),
            rule=str(detection.get("rule") or ""),
            technique=str(detection.get("technique") or ""),
            source="lateral", event_id=detection.get("event_id") or "",
            ip=detection.get("ip") or "",
            user=detection.get("user") or "", share=detection.get("share") or "",
            service=detection.get("service") or "", image=detection.get("image") or "",
            blocked=bool(detection.get("blocked")),
        )
        remote_ip = str(detection.get("ip") or "").strip()
        if remote_ip:
            self._correlator.observe_signal(
                "lateral", str(detection.get("rule") or "lateral.detected"),
                remote=remote_ip, detail=str(detection.get("detail") or ""),
                severity=str(detection.get("verdict") or "high"))

    def _block_remote_ip(self, ip: str, ttl: float | None = None) -> dict[str, Any]:
        """临时封禁来源 IP：DreamAVWfp 就绪时走内核 callout，否则回退防火墙。"""
        from ..network import wfp_backend

        try:
            result = wfp_backend.block(remote_address=ip, direction="Inbound",
                                       name=f"Lateral-{ip}-{int(time.time())}")
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        rule = result.get("rule") or {}
        key = str(rule.get("key") or rule.get("DisplayName") or "")
        backend = str(result.get("backend") or "")
        seconds = float(ttl if ttl is not None else self.lateral_block_s)
        if result.get("ok") and key:
            with self._lock:
                self._ip_blocks[ip] = (time.monotonic() + seconds, key, backend)
            self._emit("network", "blocked", ip, "critical",
                       detail=(f"已临时封禁来源 IP {ip}（{int(seconds)} 秒后自动解封，"
                               f"后端 {backend or 'unknown'}）"),
                       rule="lateral.block_ip", backend=backend, block_key=key)
        else:
            self._emit("network", "failed", ip, "high",
                       detail=f"封禁来源 IP {ip} 失败：{result.get('error')}",
                       rule="lateral.block_ip")
        return result

    def _release_ip_blocks(self, *, force: bool = False) -> list[str]:
        from ..network import wfp_backend

        now = time.monotonic()
        released: list[str] = []
        with self._lock:
            expired = [(ip, key, backend)
                       for ip, entry in self._ip_blocks.items()
                       for stamp, key, backend in [self._normalize_ip_block(entry)]
                       if force or stamp <= now]
            for ip, _key, _backend in expired:
                self._ip_blocks.pop(ip, None)
        for ip, key, backend in expired:
            try:
                result = wfp_backend.unblock(key)
            except Exception as exc:  # noqa: BLE001
                result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            if result.get("ok"):
                released.append(ip)
                self._emit("network", "unblocked", ip, "info",
                           detail=(f"临时封禁已到期，已解封来源 IP {ip}"
                                   f"（后端 {backend or 'unknown'}）"),
                           rule="lateral.block_ip", backend=backend)
        return released

    @staticmethod
    def _normalize_ip_block(entry: Any) -> tuple[float, str, str]:
        """兼容旧持久形态 (deadline, key) 与新的 (deadline, key, backend)。"""
        if len(entry) >= 3:
            return float(entry[0]), str(entry[1]), str(entry[2] or "")
        return float(entry[0]), str(entry[1]), ""

    def lateral_status(self) -> dict[str, Any]:
        monitor = self._lateral_monitor
        if monitor is None:
            return {
                "enabled": bool(self.lateral_defense),
                "active": False,
                "block": bool(self.lateral_block),
                "error": "" if not self.lateral_defense else "监控未启动",
            }
        status = monitor.status()
        status["active"] = True
        status["enabled"] = bool(self.lateral_defense)
        status["block"] = bool(self.lateral_block)
        status["running"] = True
        status["blocked_ips"] = list(status.get("blocked_ips") or [])
        return status

    # ------------------------------------------------------------ 暴破攻击防护
    def _start_bruteforce(self) -> None:
        from .bruteforce import BruteForceConfig, BruteForceMonitor

        config = BruteForceConfig(
            enabled=True,
            threshold=self.bruteforce_threshold,
            window_s=self.bruteforce_window,
            block_s=self.bruteforce_block_s,
            poll_s=self.bruteforce_poll,
            allow_ips=self.bruteforce_allow_ips,
            include_local=self.bruteforce_include_local,
        )
        monitor = BruteForceMonitor(
            config,
            on_event=self._on_bruteforce_event,
            blocker=(lambda ip: self._block_remote_ip(ip, ttl=self.bruteforce_block_s))
            if self.bruteforce_block else None,
            unblocker=self._unblock_remote_ip if self.bruteforce_block else None,
        )
        self._bruteforce_monitor = monitor
        thread = threading.Thread(target=self._bruteforce_loop,
                                  name="guard-bruteforce", daemon=True)
        self._threads.append(thread)
        thread.start()

    def _bruteforce_loop(self) -> None:
        while not self._stop.wait(0.5):
            monitor = self._bruteforce_monitor
            if monitor is None:
                return
            try:
                monitor.poll()
            except Exception as exc:  # noqa: BLE001 - 单轮失败不拖垮 Guard
                self._note_error("暴破攻击防护", f"{type(exc).__name__}: {exc}")
                return
            try:
                self._release_ip_blocks()
            except Exception as exc:  # noqa: BLE001
                self._note_error("临时封禁回收", f"{type(exc).__name__}: {exc}")
            if self._stop.wait(self.bruteforce_poll):
                return

    def _on_bruteforce_event(self, detection: dict[str, Any]) -> None:
        if self._stop.is_set():
            return
        with self._lock:
            self._counts["bruteforce_events"] += 1
        ip = str(detection.get("ip") or "")
        self._emit(
            "network", "observed", ip, str(detection.get("severity") or "high"),
            score=float(detection.get("score") or 0.0),
            detail=str(detection.get("detail") or ""),
            rule=str(detection.get("rule") or "bruteforce.detected"),
            ip=ip, source="bruteforce",
            count=int(detection.get("count") or 0),
            protocol=str(detection.get("protocol") or ""),
            blocked=bool(detection.get("blocked")),
            block_error=str(detection.get("block_error") or ""),
        )
        if ip:
            self._correlator.observe_signal(
                "bruteforce", str(detection.get("rule") or "bruteforce.detected"),
                remote=ip, detail=str(detection.get("detail") or ""),
                severity=str(detection.get("severity") or "high"))

    def _unblock_remote_ip(self, ip: str) -> dict[str, Any]:
        """暴破监控器到期解封回调：按存储的 key 走后端（callout/防火墙）解封。"""
        from ..network import wfp_backend

        with self._lock:
            entry = self._ip_blocks.pop(ip, None)
        if entry is None:
            return {"ok": True, "skipped": True}
        _stamp, key, backend = self._normalize_ip_block(entry)
        try:
            result = wfp_backend.unblock(key)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if result.get("ok"):
            self._emit("network", "unblocked", ip, "info",
                       detail=(f"暴破封禁到期，已解封来源 IP {ip}"
                               f"（后端 {backend or 'unknown'}）"),
                       rule="bruteforce.block_ip", backend=backend)
        return result

    def bruteforce_status(self) -> dict[str, Any]:
        monitor = self._bruteforce_monitor
        if monitor is None:
            return {
                "enabled": bool(self.bruteforce_defense),
                "active": False,
                "block": bool(self.bruteforce_block),
                "threshold": self.bruteforce_threshold,
                "window_s": self.bruteforce_window,
                "error": "" if not self.bruteforce_defense else "监控未启动",
            }
        status = monitor.status()
        status["active"] = True
        status["enabled"] = bool(self.bruteforce_defense)
        status["block"] = bool(self.bruteforce_block)
        status["running"] = True
        return status

    def vulnerable_driver_status(self) -> dict[str, Any]:
        guard = self._driver_guard
        if guard is None:
            return {
                "enabled": bool(self.vulnerable_driver),
                "supported": False,
                "block_count": len(self._driver_block_names),
                "allow_count": len(self._driver_allow_names),
                "error": "R0 驱动未连接" if self.vulnerable_driver else "",
            }
        status = guard.status()
        status["enabled"] = bool(self.vulnerable_driver)
        status["blocklist"] = dict(self._driver_blocklist)
        return status

    def threat_intel_status(self) -> dict[str, Any]:
        with self._lock:
            events = int(self._counts.get("threat_events", 0))
            suppressed = int(self._threat_suppressed)
        watcher = self._threat_intel
        status = watcher.status() if watcher is not None else {}
        return {
            "mode": self.etw_ti,
            "enabled": self.etw_ti != "off",
            "active": watcher is not None and watcher.alive(),
            "events": events,
            "suppressed": suppressed,
            "raw_events": int(status.get("events") or 0),
            "hits": int(status.get("hits") or 0),
            "provider": "Microsoft-Windows-Threat-Intelligence",
            "error": str(status.get("error") or ""),
            "sidecar": status.get("sidecar") or {},
        }

    # ------------------------------------------------------------ 内存防护
    def _memory_settings(self, cfg: dict[str, Any]) -> dict[str, Any]:
        """合并持久化策略与本次显式配置；显式配置优先。"""
        path = self.data_dir / "guard" / "memory_policy.json"
        saved: dict[str, Any] = {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(raw, dict):
                saved = raw
        except (OSError, json.JSONDecodeError):
            saved = {}
        merged = dict(saved)
        for key in ("memory_protection", "memory_sensitivity", "memory_action",
                    "memory_quarantine", "memory_guard_mode"):
            if key in cfg:
                merged[key] = cfg[key]
        return merged

    def _save_memory_policy(self) -> str:
        path = self.data_dir / "guard" / "memory_policy.json"
        payload = {
            "memory_protection": self.memory_policy.enabled,
            "memory_sensitivity": self.memory_policy.sensitivity,
            "memory_action": self.memory_policy.action,
            "memory_quarantine": self.memory_policy.quarantine_backup,
            "memory_guard_mode": self.memory_policy.guard_mode,
            "updated": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        temp_path = path.with_suffix(".tmp")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            temp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                                 encoding="utf-8")
            os.replace(temp_path, path)
            return ""
        except OSError as exc:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
            return f"{type(exc).__name__}: {exc}"

    def _start_memory_monitor(self) -> None:
        with self._memory_lock:
            if not self.memory_policy.enabled or self._stop.is_set():
                return
            current = self._memory_monitor
            if current is not None and current.alive():
                return
            monitor = MemoryProtectionMonitor(
                self.memory_policy,
                self._on_memory_finding,
                self._stop,
                scan_fn=scan_with_fallback,
                on_error=self._memory_monitor_error,
            )
            self._memory_monitor = monitor
            monitor.start()

    def _sync_memory_guard(self, mode: str | None = None, *,
                           force: bool = False) -> dict[str, Any]:
        """Apply the opt-in kernel memory-write guard and remember its state."""
        target = str(self.memory_policy.guard_mode if mode is None else mode
                     ).strip().lower()
        if target == "off":
            target = "disabled"
        if target not in GUARD_MODES:
            target = "disabled"
        previous_active = bool(self._memory_guard_state.get("enabled"))
        if target == "disabled" and not previous_active and not force:
            info = kernel_status()
            self._memory_guard_state = {
                "ok": True, "available": bool(info.get("available")),
                "supported": bool(info.get("memory_guard")),
                "mode": "disabled", "mode_id": 0, "enabled": False,
                "active": False, "observed": 0, "reduced": 0,
                "enable_pid": 0, "error": "",
            }
            return dict(self._memory_guard_state)
        result = set_memory_guard(target)
        self._memory_guard_state = dict(result)
        return dict(result)

    def memory_guard_snapshot(self, kernel: dict[str, Any] | None = None) -> dict[str, Any]:
        """Return last applied guard state without IOCTL churn on each UI poll."""
        if self._memory_guard_state:
            return dict(self._memory_guard_state)
        info = dict(kernel or {})
        configured = self.memory_policy.guard_mode
        if configured == "disabled":
            return {
                "ok": True, "available": bool(info.get("available")),
                "supported": bool(info.get("memory_guard")),
                "mode": "disabled", "mode_id": 0, "enabled": False,
                "active": False, "observed": 0, "reduced": 0,
                "enable_pid": 0, "error": "",
            }
        live = memory_guard_status()
        if info:
            live.setdefault("available", bool(info.get("available")))
            live.setdefault("supported", bool(info.get("memory_guard")))
        return live

    def _memory_monitor_error(self, message: str) -> None:
        text = str(message or "").strip()
        if not text or text == self._last_memory_error:
            return
        self._last_memory_error = text
        self._note_error("内存防护", text)

    def memory_status(self) -> dict[str, Any]:
        monitor = self._memory_monitor
        kernel = kernel_status()
        status: dict[str, Any] = {
            **self.memory_policy.to_dict(),
            "running": False, "scans": 0, "findings": 0, "last_findings": 0,
            "last_scan_at": 0.0, "last_elapsed_ms": 0.0, "error": "",
            "backend": "kernel" if kernel.get("available") else "user",
            "kernel": kernel, "fallback_reason": "",
            "memory_guard": self.memory_guard_snapshot(kernel),
        }
        if monitor is not None:
            status.update(monitor.status())
            status.update(self.memory_policy.to_dict())
            status["running"] = monitor.alive()
            status["kernel"] = monitor.status().get("kernel") or kernel
            status["fallback_reason"] = monitor.status().get("fallback_reason", "")
            if monitor.backend not in ("", "unknown"):
                status["backend"] = monitor.backend
        with self._lock:
            status["counts"] = {
                "events": int(self._counts.get("memory_events", 0)),
                "cleared": int(self._counts.get("memory_cleared", 0)),
                "quarantined": int(self._counts.get("memory_quarantined", 0)),
            }
        return status

    def configure_memory(self, options: dict[str, Any] | None = None) -> dict[str, Any]:
        """运行时更新内存防护策略；Guard 未启动时只保存到下次启动。"""
        opts = dict(options or {})

        def pick(*names: str, default: Any) -> Any:
            for name in names:
                if name in opts:
                    return opts[name]
            return default

        def as_bool(value: Any, default: bool) -> bool:
            if isinstance(value, bool):
                return value
            if value is None:
                return default
            return str(value).strip().lower() in ("1", "true", "yes", "on", "enabled")

        sensitivity = str(pick("sensitivity", "memory_sensitivity",
                               default=self.memory_policy.sensitivity)).lower()
        action = str(pick("action", "memory_action",
                          default=self.memory_policy.action)).lower()
        if sensitivity not in SENSITIVITIES:
            return {"ok": False, "error": f"不支持的扫描灵敏度: {sensitivity}"}
        if action not in ACTIONS:
            return {"ok": False, "error": f"不支持的发现病毒动作: {action}"}
        enabled = as_bool(pick("enabled", "memory_protection",
                               default=self.memory_policy.enabled), self.memory_policy.enabled)
        quarantine = as_bool(pick("quarantine_backup", "memory_quarantine",
                                  default=self.memory_policy.quarantine_backup),
                             self.memory_policy.quarantine_backup)
        guard_mode = str(pick("guard_mode", "memory_guard_mode",
                              default=self.memory_policy.guard_mode)).strip().lower()
        if guard_mode == "off":
            guard_mode = "disabled"
        if guard_mode not in GUARD_MODES:
            return {"ok": False, "error": f"不支持的内存写入防护模式: {guard_mode}"}
        with self._memory_lock:
            old = self._memory_monitor
            if old is not None:
                old.stop(5.0)
            self.memory_policy = MemoryPolicy(
                enabled=enabled, sensitivity=sensitivity, action=action,
                quarantine_backup=quarantine, guard_mode=guard_mode)
            persist_error = self._save_memory_policy()
            guard_result: dict[str, Any] = {}
            if self.running:
                target_guard = guard_mode if enabled else "disabled"
                guard_result = self._sync_memory_guard(target_guard)
                if target_guard != "disabled" and not guard_result.get("ok"):
                    self._note_error(
                        "内存写入防护",
                        str(guard_result.get("error") or "内核内存写入防护设置失败"))
            if self.running and self.memory_policy.enabled:
                self._start_memory_monitor()
            self._emit("system", "memory_policy", "", "info",
                       detail=(f"内存防护策略已更新：{'开启' if enabled else '关闭'}，"
                               f"灵敏度 {sensitivity}，动作 {action}，"
                               f"隔离备份 {'开' if quarantine else '关'}，"
                               f"写入守卫 {guard_mode}"
                               + (f"；保存失败：{persist_error}" if persist_error else "")))
            result = {"ok": True, "memory": self.memory_status(),
                      "persist_error": persist_error}
            if guard_result:
                result["memory_guard"] = guard_result
            return result

    def _on_memory_finding(self, finding: dict[str, Any],
                           _scan_result: dict[str, Any] | None = None) -> None:
        if self._stop.is_set():
            return
        try:
            pid = int(finding.get("pid") or 0)
        except (TypeError, ValueError):
            return
        path = str(finding.get("path") or "")
        name = str(finding.get("name") or "")
        signature = str(finding.get("signature") or "内存可疑代码")
        note = str(finding.get("note") or "")
        try:
            address = int(finding.get("address") or 0)
        except (TypeError, ValueError):
            address = 0
        confidence = str(finding.get("confidence") or "low").lower()
        high = confidence == "high"
        detail = (f"{signature}；{note}；进程 {name or '未知'} (PID {pid})；"
                  f"内存地址 0x{address:X}")
        with self._lock:
            self._counts["memory_events"] += 1
        verdict = "malicious" if high else "suspicious"
        score = 1.0 if high else 0.3
        if not high or self.memory_policy.action == "record":
            self._emit("memory", "observed", path, verdict, score,
                       detail=detail, pid=pid, name=name,
                       memory_address=hex(address), signature=signature,
                       confidence=confidence, layer="monitor")
            return
        if self.memory_policy.action == "prompt":
            manager = self._prompts
            if manager is None:
                self._emit("memory", "observed", path, verdict, score,
                           detail=f"{detail}；询问队列不可用，未处置",
                           pid=pid, name=name, memory_address=hex(address),
                           signature=signature, layer="prompt")
                return
            key = hashlib.sha256(
                f"memory|{pid}|{address}|{signature}".encode("utf-8", "replace")).hexdigest()

            def decide(decision: str, _remember: bool) -> None:
                if decision == "clear":
                    self._clear_memory_threat(finding, layer="prompt")
                else:
                    self._emit("memory", "allowed", path, "info", 0.0,
                               detail=f"用户选择忽略内存威胁：{signature}",
                               pid=pid, name=name, memory_address=hex(address),
                               signature=signature, layer="prompt")

            try:
                asked = manager.ask(
                    kind="memory",
                    title="内存防护发现可疑代码",
                    subject=f"{name or '未知进程'} (PID {pid})",
                    options=[{"action": "clear", "label": "清除（结束进程）"},
                             {"action": "ignore", "label": "忽略"}],
                    default="ignore", on_decide=decide, detail=detail,
                    remember_key=key, coalesce_key=(str(pid), str(address)),
                    rule_id="memory.protect")
            except Exception as exc:  # noqa: BLE001 - 询问失败不能中断扫描
                self._note_error("内存防护询问", f"{type(exc).__name__}: {exc}")
                return
            status = asked.get("status")
            if status == "pending":
                self._emit("memory", "ask", path, "malicious", 1.0,
                           detail=f"{detail}；等待用户决定是否清除",
                           pid=pid, name=name, memory_address=hex(address),
                           signature=signature, prompt_id=asked.get("id", ""),
                           layer="prompt")
            elif status == "full":
                self._emit("memory", "observed", path, "malicious", 1.0,
                           detail=f"{detail}；询问队列已满，未处置",
                           pid=pid, name=name, memory_address=hex(address),
                           signature=signature, layer="prompt")
            return
        # auto
        self._clear_memory_threat(finding, layer="auto")

    def _clear_memory_threat(self, finding: dict[str, Any], *, layer: str) -> None:
        try:
            pid = int(finding.get("pid") or 0)
        except (TypeError, ValueError):
            return
        if pid <= 0 or pid == os.getpid():
            return
        path = str(finding.get("path") or "")
        name = str(finding.get("name") or "")
        signature = str(finding.get("signature") or "内存可疑代码")
        note = str(finding.get("note") or "")
        try:
            address = int(finding.get("address") or 0)
        except (TypeError, ValueError):
            address = 0
        try:
            create_time = int(finding.get("create_time") or 0)
        except (TypeError, ValueError):
            create_time = 0
        backup_status, backup_detail = "not_requested", ""
        if self.memory_policy.quarantine_backup and path:
            source = Path(path)
            if not source.is_file():
                backup_status, backup_detail = "not_found", "进程映像文件不存在，未备份"
            else:
                try:
                    data = source.read_bytes()
                    if len(data) > self.max_file_bytes:
                        backup_status, backup_detail = "too_large", "进程映像超过隔离上限，未备份"
                    else:
                        sha = hashlib.sha256(data).hexdigest()
                        self.quarantine.add_bytes(
                            str(source), data, sha, "malicious", 1.0,
                            [signature, note or "内存防护命中"])
                        backup_status, backup_detail = "quarantined", "进程映像已备份至隔离区"
                        with self._lock:
                            self._counts["memory_quarantined"] += 1
                except Exception as exc:  # noqa: BLE001
                    backup_status = "failed"
                    backup_detail = f"隔离备份失败：{type(exc).__name__}: {exc}"
        cleared = False
        error = ""
        kernel_error = ""
        clear_method = ""
        kernel_attempted = str(finding.get("backend") or "") == "kernel"
        kernel_mismatch = False
        if kernel_attempted:
            kernel_result = kernel_terminate(pid, create_time=create_time)
            if kernel_result.get("ok"):
                cleared = True
                clear_method = "内核驱动"
            else:
                kernel_error = str(kernel_result.get("error") or "内核终止失败")
                kernel_mismatch = int(kernel_result.get("ntstatus") or 0) == 0xC0000225
        if not cleared and not kernel_mismatch:
            if psutil is None:
                error = "psutil 不可用，无法结束进程"
            else:
                try:
                    process = psutil.Process(pid)
                    try:
                        current_path = str(process.exe() or "")
                    except Exception:  # noqa: BLE001
                        current_path = ""
                    if (path and current_path
                            and winapi.norm_path(current_path) != winapi.norm_path(path)):
                        error = "进程 PID 已被复用或映像已变化，未结束"
                    elif create_time:
                        try:
                            actual = int((float(process.create_time()) + 11644473600.0)
                                         * 10_000_000.0)
                        except Exception:  # noqa: BLE001
                            actual = 0
                        if actual and actual != create_time:
                            error = "进程 PID 已被复用（创建时间不一致），未结束"
                        else:
                            self._terminate_with_psutil(process)
                            cleared = True
                            clear_method = "psutil 回退"
                    else:
                        self._terminate_with_psutil(process)
                        cleared = True
                        clear_method = "psutil 回退"
                except psutil.NoSuchProcess:
                    if kernel_error:
                        error = kernel_error
                    else:
                        cleared = True
                        clear_method = "进程已退出"
                except Exception as exc:  # noqa: BLE001
                    error = f"{type(exc).__name__}: {exc}"
        elif kernel_mismatch:
            error = kernel_error or "内核拒绝结束：进程 PID 已被复用或已变化"
        detail = (f"{'自动' if layer == 'auto' else '用户确认'}清除内存威胁："
                  f"{'已结束进程' if cleared else '结束进程失败'} "
                  f"{name or '未知'} (PID {pid})；{signature}")
        if clear_method:
            detail += f"；处置后端：{clear_method}"
        if kernel_error and not cleared:
            detail += f"；内核终止未成功：{kernel_error}"
        if backup_detail:
            detail += f"；{backup_detail}"
        if error:
            detail += f"；{error}"
        event = self._emit(
            "memory", "cleared" if cleared else "failed", path,
            "malicious" if cleared else "error", 1.0 if cleared else 0.0,
            detail=detail, pid=pid, name=name, memory_address=hex(address),
            signature=signature, quarantine=backup_status,
            layer=layer, error=error, backend=clear_method or "kernel-failed")
        if cleared:
            with self._lock:
                self._counts["memory_cleared"] += 1
        return event

    @staticmethod
    def _terminate_with_psutil(process: Any) -> None:
        process.terminate()
        try:
            process.wait(timeout=2.0)
        except psutil.TimeoutExpired:
            process.kill()
            process.wait(timeout=2.0)

    # ------------------------------------------------------------ 状态
    def _pending_status(self, summary: dict[str, Any]) -> dict[str, Any]:
        """重配置/停止过程中的降级状态：**形状必须和完整状态一致**。

        旧实现直接返回 ``summary + lifecycle_status()``，没有 counts / watchers /
        scan / rules 等键。后台线程（文件/注册表循环）会短暂持有重配置锁，
        所以 ``start()`` 返回后的头 200ms 里取状态极容易命中这条分支，
        调用方 ``status["watchers"]["registry"]["keys"]`` 直接 KeyError。
        """
        with self._lock:
            counts = dict(self._counts)
        base: dict[str, Any] = {
            "counts": counts,
            "watchers": {"file": {}, "registry": {}, "process": {}},
            "memory": {},
            "events": 0,
            "scan": {},
            "prompts": {},
            "rules": {},
            "vault": {},
            "audit": {},
        }
        if self._last_status:
            # 用上一次完整状态做底：数值可能略旧，但键集与语义完整
            base.update(self._last_status)
            base["counts"] = counts  # 计数是实时的，不用缓存值
        base.update(summary)
        base.update(self.lifecycle_status())
        base["details_pending"] = True
        return base

    def status(self) -> dict[str, Any]:
        state = self.lifecycle_status()
        summary = {"mode": self.mode, "dirs": list(self.dirs), "hardening": self.hardening,
                   "ask": self.ask, "modules": self._module_flags(), "log_path": str(self._log_path),
                   "behavior": self.behavior_status()}
        if state["stopping"] or not self._reconfig_lock.acquire(blocking=False):
            return self._pending_status(summary)
        try:
            file_status = self._file_watcher.status() if self._file_watcher is not None else {}
            reg_status = self._registry_watcher.status()
            reg_status["snapshot_errors"] = dict(self._reg_snapshot_errors)
            policy_status = self._policy_status(file_status, reg_status)
        finally:
            self._reconfig_lock.release()
        state = self.lifecycle_status()
        if state["stopping"]:
            return self._pending_status(summary)
        with self._lock:
            counts = dict(self._counts)
        scan, prompts, process = self._scan, self._prompts, self._process_watcher
        scan_status = scan.status() if scan is not None else {}
        prompts_status = prompts.status() if prompts is not None else {}
        process_status = process.status() if process is not None else {}
        memory_status = self.memory_status()
        threat_status = self.threat_intel_status()
        warnings: list[str] = []
        if not is_admin():
            warnings.append("非管理员：HKLM 修改及系统服务处置可能失败")
        for root, message in (file_status.get("unavailable") or {}).items():
            warnings.append(f"文件订阅不可用（{root}）：{message}")
        for root, message in (file_status.get("degraded") or {}).items():
            if root not in file_status.get("unavailable", {}):
                warnings.append(f"文件订阅降级（{root}）：{message}")
        if reg_status.get("missing"):
            warnings.append(f"{reg_status['missing']} 个配置的注册表键不存在（出现后自动重试）")
        if scan_status.get("engine_error"):
            warnings.append(f"扫描引擎不可用：{scan_status['engine_error']}")
        if process_status.get("etw_error"):
            warnings.append(f"实时 ETW 进程源不可用，已回退 psutil 轮询：{process_status['etw_error']}")
        if memory_status.get("error"):
            warnings.append(f"内存防护：{memory_status['error']}")
        if self.etw_ti == "on" and not threat_status["active"]:
            warnings.append(
                f"ETW-TI 行为源未启用：{threat_status['error'] or 'sidecar 不可用'}")
        if policy_status["source_error"]:
            warnings.append(f"规则文件与活动策略不一致：{policy_status['source_error']}")
        if policy_status["subscription_error"]:
            warnings.append(f"订阅未完成配置：{policy_status['subscription_error']}")
        for message in self.rules.warnings:
            warnings.append(f"规则分层：{message}")
        for message in self._self_monitor.status().get("warnings") or []:
            warnings.append(f"自我保护：{message}")
        if policy_status["baseline"].get("error"):
            warnings.append(f"保护基线：{policy_status['baseline']['error']}")
        if self._startup_warnings:
            warnings.extend(self._startup_warnings)
        result = {
            **state,
            "mode": self.mode,
            "watch": {"file": self.watch_file, "autostart": self.watch_autostart,
                      "process": self.watch_process,
                      "memory": self.memory_policy.enabled},            "modules": self._module_flags(),
            "hardening": self.hardening,
            "ask": self.ask,
            "audit_mode": self.audit_mode,
            "dirs": self.dirs,
            "interval": self.interval,
            "process_interval": self.process_interval,
            "etw_process": self.etw_process,
            "include_system_processes": self.include_system,
            "behavior": self.behavior_status(),
            "scenario_action": self.scenario_action,
            "sensitive_action": self.sensitive_action_status(),
            "threat_intel": threat_status,
            "api_defense": self.api_defense_status(),
            "correlation": self._correlator.status(),
            "vulnerable_driver": self.vulnerable_driver_status(),
            "r0_block": self.r0_block_status(),
            "r0_registry": self.r0_registry_status(),
            "key_process_protection": self.key_process_status(),
            "self_ppl": self.self_ppl_status(),
            "self_handle": self.self_handle_status(),
            "r0_self_guard": self.r0_self_guard_status(),
            "lateral": self.lateral_status(),
            "bruteforce": self.bruteforce_status(),
            "memory": memory_status,
            "counts": counts,
            "events": len(self.audit.events(MAX_EVENTS)),
            "uptime_s": round(time.time() - state["started_at"], 1) if state["started_at"] else 0.0,
            "psutil": psutil is not None,
            "admin": is_admin(),
            "last_error": self._last_error,
            "log_path": str(self._log_path),
            "audit": self.audit.status(),
            "scan": scan_status,
            "watchers": {"file": file_status, "registry": reg_status, "process": process_status},
            "prompts": prompts_status,
            "decoys": {**self.decoys.status(), "enabled": self.decoys_enabled,
                       "alerts": self._decoy_events},
            "vault": self.vault.status(),
            "self_protection": {**self._self_monitor.status(),
                                "config": self.self_protection_config.to_dict()},
            "rules": {"builtin": len(self.rules.builtin_rules()),
                      "user": len(self.rules.user_rules),
                      "protected": len(self.rules.protected),
                      "disabled": len(self.rules.disabled),
                      "load_error": self.rules.load_error,
                      "policy": policy_status},
            "performance": self._performance(),
            "warnings": warnings,
        }
        self._last_status = result
        return result

    def _performance(self) -> dict[str, Any]:
        now_cpu = time.process_time()
        now = time.time()
        if self._cpu_sample is not None and now - self._cpu_sample[1] >= 0.2:
            wall = now - self._cpu_sample[1]
            self._cpu_percent = max(0.0, (now_cpu - self._cpu_sample[0]) / wall * 100.0)
        self._cpu_sample = (now_cpu, now)
        rss = 0.0
        if psutil is not None:
            try:
                rss = psutil.Process().memory_info().rss / (1024 * 1024)
            except Exception:
                rss = 0.0
        return {
            "cpu_percent": round(self._cpu_percent, 2),
            "rss_mb": round(rss, 1),
            "threads": threading.active_count(),
            "file_queue": self._file_queue.qsize(),
            "pending_files": len(self._pending_files),
            "scan_queue": self._scan.queue_depth if self._scan is not None else 0,
            "registry_dirty": len(self._reg_dirty),
        }

    def events(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.audit.events(limit)

    def clear_events(self) -> dict[str, Any]:
        return self.audit.clear()

    def prompts(self) -> list[dict[str, Any]]:
        prompts = self._prompts
        return prompts.pending() if prompts is not None and self.running else []

    def decide_prompt(self, prompt_id: str, action: str, remember: bool = False) -> dict[str, Any]:
        with self._reconfig_lock:
            if not self.running or self._prompts is None:
                return {"ok": False, "error": "主动防御未启动"}
            return self._prompts.decide(str(prompt_id), str(action), bool(remember))

    # ------------------------------------------------------------ 规则管理
    def rules_view(self) -> dict[str, Any]:
        with self._reconfig_lock:
            builtin_rules = self.rules.builtin_rules()
            user_rules = self.rules.user_rules
            disabled = self.rules.disabled
            builtin = []
            for rule in builtin_rules:
                item = rule.to_dict()
                item["enabled"] = item["id"] not in disabled
                item["layer_effective"] = rule.resolved_layer()
                builtin.append(item)
            user = []
            for rule in user_rules:
                item = rule.to_dict()
                item["layer_effective"] = rule.resolved_layer()
                user.append(item)
            return {"rules": builtin + user, "protected": [item.to_dict() for item in self.rules.protected],
                    "load_error": self.rules.load_error, "policy": self._policy_status(),
                    "warnings": self.rules.warnings, "disabled": sorted(disabled)}

    def test_rule(self, target: str, sample: str) -> dict[str, Any]:
        """规则测试：返回会命中的用户规则/内置目标，便于用户调规则。"""
        return self.rules.test_rule(str(target), str(sample))

    def add_rule(self, name: str, target: str, pattern: str, action: str,
                 severity: str = "medium", note: str = "", layer: str = "") -> dict[str, Any]:
        return self._change_rules(lambda: self.rules.add_rule(
            name, target, pattern, action, severity, note, layer), "rule")

    def remove_rule(self, rule_id: str) -> dict[str, Any]:
        return self._change_rules(lambda: self.rules.remove_rule(str(rule_id)))

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> dict[str, Any]:
        return self._change_rules(lambda: self.rules.set_enabled(str(rule_id), bool(enabled)))

    def add_protected(self, kind: str, path: str, action: str = "restore") -> dict[str, Any]:
        return self._change_rules(lambda: self.rules.add_protected(kind, path, action), "protected")

    def remove_protected(self, resource_id: str) -> dict[str, Any]:
        return self._change_rules(lambda: self.rules.remove_protected(str(resource_id)))

    def import_rule_pack(self, pack: object) -> dict[str, Any]:
        return self._change_rules(lambda: self.rules.import_pack(pack, apply=True))

    def reload_rules(self) -> dict[str, Any]:
        with self._lifecycle_lock, self._reconfig_lock:
            if self._started_at and not self.running:
                return {"ok": False, "error": "主动防御尚未停止"}
            changed = self.rules.load()
            error = self.rules.load_error
            if error:
                self._policy_disk, self._policy_disk_error = "rejected", error
                self._report_policy_source(error)
                return {"ok": False, "error": error, "policy": self._policy_status()}
            self._policy_disk, self._policy_disk_error = "read", ""
            self._after_rules_changed(changed)
            return {"ok": True, "changed": changed, "policy": self._policy_status()}

    def _change_rules(self, save: Callable[[], tuple[Any, str]], field: str = "") -> dict[str, Any]:
        with self._lifecycle_lock, self._reconfig_lock:
            if self._started_at and not self.running:
                return {"ok": False, "error": "主动防御尚未停止"}
            generation = self.rules.snapshot[0]
            value, error = save()
            if not value:
                self._policy_disk, self._policy_disk_error = "unconfirmed", error
                return {"ok": False, "error": error, "policy": self._policy_status()}
            self._policy_disk, self._policy_disk_error = "saved", ""
            self._after_rules_changed(self.rules.snapshot[0] != generation)
            result = {"ok": True, "policy": self._policy_status()}
            if field:
                result[field] = value.to_dict()
            elif isinstance(value, dict):
                result.update(value)
            return result

    def set_decoys(self, enabled: bool, count: int = 6) -> dict[str, Any]:
        return self._change_decoys(lambda: self.decoys.install(count) if enabled else self.decoys.remove())

    def repair_decoys(self) -> dict[str, Any]:
        return self._change_decoys(self.decoys.repair)

    def _change_decoys(self, change: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        with self._lifecycle_lock, self._reconfig_lock:
            if self._started_at and not self.running:
                return {"ok": False, "error": "主动防御尚未停止"}
            errors = []
            try:
                result = change()
                errors.extend(f"{name}: {error}" for name, error in result["operation_errors"].items())
            except (OSError, TypeError, ValueError) as exc:
                errors.append(str(exc))
                result = self.decoys.status()
            self.decoys_enabled = self.decoys.enabled
            if self.running and self._file_watcher is not None:
                try:
                    self._file_watcher.configure(self._watch_roots())
                    self._file_watcher.start()
                except Exception as exc:
                    errors.append(f"文件订阅：{exc}")
                    self._policy_sync_error = str(exc)
            response = {"ok": not errors, "decoys": result}
            if errors:
                response["error"] = "；".join(errors)
                self._note_error("勒索诱饵", response["error"])
            return response

    def _policy_status(self, file_status: dict[str, Any] | None = None,
                       reg_status: dict[str, Any] | None = None) -> dict[str, Any]:
        generation = self.rules.snapshot[0]
        if not self.running:
            subscriptions = "stopping" if self._started_at else "offline"
        elif self._subscription_generation != generation or self._policy_sync_error:
            subscriptions = "pending"
        else:
            if file_status is None:
                file_status = self._file_watcher.status() if self._file_watcher is not None else {}
            if reg_status is None:
                reg_status = self._registry_watcher.status()
            subscriptions = "ready"
            if (file_status.get("retiring") or reg_status.get("pending") or reg_status.get("retiring")
                    or any(not row["ready"] for row in file_status.get("roots", []))):
                subscriptions = "pending"
            if (file_status.get("degraded") or file_status.get("unavailable") or reg_status.get("errors")
                    or self._reg_snapshot_errors):
                subscriptions = "degraded"
        return {"active_generation": generation, "disk": self._policy_disk,
                "disk_error": self._policy_disk_error,
                "source_error": self.rules.source_error() or self._policy_source_notice,
                "subscription_generation": self._subscription_generation,
                "subscriptions": subscriptions, "subscription_error": self._policy_sync_error,
                "baseline": dict(self._policy_baseline)}

    def _capture_policy_baseline(self, *, approved: bool) -> None:
        path, content = self.rules.path, self.rules.validated_content
        state: dict[str, Any] = {"generation": self.rules.snapshot[0], "state": "disabled"}
        if path is not None and any(self._is_policy_file(item.path) for item in self.vault.targets):
            if content is None:
                state["state"] = "no_content"
            else:
                try:
                    captured = self.vault.capture_policy(str(path), content, approved=approved)
                    state["state"] = "recorded" if captured else "not_approved"
                except OSError as exc:
                    state.update(state="error", error=str(exc))
                    self._note_error("规则基线", str(exc))
        self._policy_baseline = state

    def _is_policy_file(self, path: str) -> bool:
        return self.vault.is_policy_file(path)

    def _report_policy_source(self, error: str) -> None:
        if self._policy_source_notice == error:
            return
        self._policy_source_notice = error
        if error:
            self._emit("self", "observed", str(self.rules.path or ""), "suspicious",
                       detail=f"{error}；当前规则不变，不自动回写", rule="file.self.rules",
                       severity="high", policy_generation=self.rules.snapshot[0])

    def _configure_subscriptions(self) -> None:
        if self._file_watcher is not None:
            self._file_watcher.configure(self._watch_roots())
            self._file_watcher.start()
        self._configure_registry()
        self._subscription_generation = self.rules.snapshot[0]
        self._policy_sync_error = ""

    def _after_rules_changed(self, changed: bool) -> None:
        self._report_policy_source("")
        if changed:
            self._pending_files.clear()
            if self._scan is not None:
                self._scan.discard_pending()
        if changed and self._prompts is not None:
            count = self._prompts.cancel_all(stop=False)
            if count:
                self._emit("prompt", "cancelled", "", "info",
                           detail=f"规则代次已更新，取消 {count} 个旧询问",
                           policy_generation=self.rules.snapshot[0])
        if changed or not self.running:
            self.vault.set_targets(self._file_targets())
        self._capture_policy_baseline(approved=True)
        if not changed and self._subscription_generation == self.rules.snapshot[0] and not self._policy_sync_error:
            return
        if not self.running:
            return
        try:
            for item in self.vault.initialize():
                target = item["target"]
                self._emit("file", "observed", target.path, "high",
                           detail=f"规则重载后校验：{item['reason']}", rule=target.rule_id)
        except OSError as exc:
            self._policy_baseline["error"] = str(exc)
            self._note_error("文件保护基线", str(exc))
        try:
            self._configure_subscriptions()
        except Exception as exc:
            self._policy_sync_error = str(exc)
            self._note_error("规则订阅配置", str(exc))

    # ------------------------------------------------------------ 监控目标
    def _file_targets(self) -> list[ProtectFileTarget]:
        targets: list[ProtectFileTarget] = []
        for item in self.rules.enabled_file_targets():
            if item.category == "自我保护" and not self.self_protection:
                continue
            if item.id == "hosts" and self.hardening == "off":
                continue
            targets.append(ProtectFileTarget(
                path=item.path, kind=item.kind, action=item.action,
                category=item.category, severity=item.severity,
                rule_id=f"file.{item.id}", label=item.label, source="builtin",
            ))
        for item in self.rules.protected_resources():
            targets.append(ProtectFileTarget(
                path=item.path, kind=item.kind, action=item.action,
                category="自定义保护", severity=item.severity,
                rule_id=item.id, label=Path(item.path).name, source="user",
            ))
        for index, raw in enumerate(self.protect_paths):
            try:
                path = winapi.expand_env(raw)
                if not os.path.isabs(path):
                    path = os.path.abspath(path)
                if not os.path.exists(path):
                    continue
                targets.append(ProtectFileTarget(
                    path=path, kind="dir" if os.path.isdir(path) else "file",
                    action="restore", category="自定义保护", severity="high",
                    rule_id=f"cli-{index}", label=Path(path).name, source="cli",
                ))
            except OSError:
                continue
        seen: set[str] = set()
        out: list[ProtectFileTarget] = []
        for target in targets:
            key = winapi.norm_path(target.path)
            if key in seen:
                continue
            seen.add(key)
            out.append(target)
        return out

    def _watch_roots(self) -> list[tuple[str, bool]]:
        roots: list[tuple[str, bool]] = []
        if self.watch_file:
            roots += [(path, True) for path in self.dirs]
        if self.watch_autostart:
            roots += [(path, True) for path in _startup_dirs()]
        for target in self.vault.targets:
            if target.kind == "dir":
                roots.append((target.path, True))
            roots.append((str(Path(target.path).parent), False))
        if self.decoys_enabled and self.decoys.enabled:
            root = self.decoys.root
            roots.extend(((str(root), False), (str(root.parent), False)))
        if self.self_protection:
            roots.append((str(PROJECT_ROOT), False))
        return roots

    def _registry_targets(self) -> list[Any]:
        targets = list(self.rules.enabled_reg_targets())
        for index, raw in enumerate(self.protect_registry):
            text = str(raw or "").strip().replace("/", "\\")
            if not text:
                continue
            subtree = text.endswith("*")
            key = text.rstrip("\\").rstrip("*").rstrip("\\")
            if "\\" not in key:
                continue
            targets.append(RegTarget(
                id=f"cli-reg-{index}", label=f"用户保护注册表 {key}",
                key=key, kind="protected", values=(), subtree=subtree,
                subkeys=subtree, category="自定义保护", severity="high",
            ))
        return targets

    def _configure_registry(self) -> None:
        specs: dict[str, winapi.RegistryWatchSpec] = {}
        meta: dict[str, RegTarget] = {}
        state: dict[str, dict[str, Any]] = {}
        for target in self._registry_targets():
            if target.kind == "autostart" and not self.watch_autostart:
                continue
            if target.kind == "service" and not self.watch_services:
                continue
            if target.kind == "task" and not self.watch_tasks:
                continue
            if target.kind == "browser" and not (self.watch_registry and self.watch_browser):
                continue
            if target.kind == "hardening" and not (self.watch_registry and self.hardening_enabled):
                continue
            if target.kind == "protected" and not self.watch_registry:
                continue
            spec = winapi.RegistryWatchSpec(
                id=target.id, key=target.key, subtree=target.subtree,
                values=tuple(target.values), subkeys=target.subkeys,
                fields=tuple(target.fields), kind=target.kind, label=target.label,
                severity=target.severity,
                rule_id=target.id if target.kind == "protected" else f"reg.{target.id}",
                value_pattern=target.value_pattern,
            )
            previous = self._reg_specs.get(spec.id)
            if previous == spec:
                spec = previous
                if spec.id in self._reg_state:
                    state[spec.id] = self._reg_state[spec.id]
            else:
                baseline = self._snapshot_reg(spec)
                if baseline.get("complete"):
                    state[spec.id] = baseline
            specs[spec.id] = spec
            meta[spec.id] = target
        with self._reg_cond:
            self._reg_specs, self._reg_meta, self._reg_state = specs, meta, state
            self._reg_snapshot_errors = {key: error for key, error in self._reg_snapshot_errors.items()
                                         if key in specs}
            self._reg_dirty = {key: row for key, row in self._reg_dirty.items()
                               if specs.get(key) is row[0]}
        self._registry_watcher.configure(specs)


    # ------------------------------------------------------------ 用户文件规则
    def _handle_user_file_rule(self, change: winapi.FileChange, rule: Rule) -> bool:
        """按规则分层处理命中：silent 直接处置、prompt 询问、trust 信任放行。"""
        path = change.path
        layer = rule.resolved_layer()
        if rule.action == "allow":
            self._emit("file", "allowed", path, "info",
                       detail=f"用户信任规则「{rule.name}」", rule=rule.id,
                       layer=layer, silent=True)
            return True
        if layer == "trust":
            # 显式 trust 层：即使规则动作是隔离/告警，也按信任放行并留痕。
            self._emit("file", "allowed", path, "info",
                       detail=f"规则「{rule.name}」分层为 trust，已信任放行",
                       rule=rule.id, layer=layer, silent=True)
            return True
        if (layer == "prompt" and self.ask and self._prompts is not None
                and self.mode == "protect" and rule.action == "quarantine"):
            if self._prompt_file_rule(change, rule):
                return True
        return self._apply_user_file_rule(change, rule)

    def _prompt_file_rule(self, change: winapi.FileChange, rule: Rule) -> bool:
        """询问用户是否执行规则处置；不可询问时返回 False 让调用方按原逻辑处置。"""
        manager = self._prompts
        if manager is None:
            return False
        path = change.path
        options = [{"action": "quarantine", "label": "隔离文件"},
                   {"action": "allow", "label": "放行"}]
        key = hashlib.sha256(f"file-rule|{rule.id}|{winapi.norm_path(path)}".encode(
            "utf-8", "replace")).hexdigest()
        generation = self.rules.snapshot[0]

        def decide(action: str, remember: bool) -> None:
            with self._reconfig_lock:
                current = self.rules.find_rule(rule.id)
                if (current is None or not current.enabled
                        or generation != self.rules.snapshot[0]
                        or not match_file_pattern(current.pattern, path)):
                    self._emit("file", "cancelled", path, rule.severity or "high",
                               detail="规则已变化，未执行旧询问决定", rule=rule.id)
                    return
                if action == "allow":
                    self._emit("file", "allowed", path, "info",
                               detail="用户选择放行（规则询问）", rule=rule.id, layer="prompt")
                    if remember and manager.remember(key, action):
                        self._emit("prompt", "remembered", path, "info",
                                   detail="已记住此文件规则的处置选择", decision=action)
                else:
                    self._apply_user_file_rule(change, current)

        try:
            result = manager.ask(
                kind="file", title=f"规则「{rule.name}」命中", subject=path,
                options=options, default="quarantine", on_decide=decide,
                detail=f"命中文件规则：{rule.action}（{rule.pattern}）",
                remember_key=key, coalesce_key=(str(generation), key), rule_id=rule.id)
        except Exception as exc:  # noqa: BLE001 - 询问失败不能中断监控
            self._note_error("规则询问", f"{type(exc).__name__}: {exc}")
            return False
        status = result.get("status")
        if status == "pending":
            self._emit("file", "ask", path, rule.severity or "high",
                       detail=f"规则「{rule.name}」命中，等待用户决定是否隔离",
                       rule=rule.id, layer="prompt", prompt_id=result.get("id", ""))
            return True
        if status in ("remembered", "coalesced"):
            return True
        if status == "full":
            self._emit("file", "observed", path, rule.severity or "high",
                       detail="询问队列已满，只记录规则命中，未执行隔离",
                       rule=rule.id, layer="prompt")
            return True
        # cancelled / failed：按原逻辑处置可能违背用户预期，只记录。
        self._emit("file", "observed", path, rule.severity or "high",
                   detail=f"规则询问未提交（{status or 'unknown'}），只记录命中",
                   rule=rule.id, layer="prompt")
        return True

    def _apply_user_file_rule(self, change: winapi.FileChange, rule: Rule) -> bool:
        path = change.path
        if rule.action == "quarantine":
            if self.mode != "protect":
                self._emit("file", "observed", path, "high",
                           detail=f"规则「{rule.name}」要求隔离，但当前为监控模式", rule=rule.id)
                return True
            watcher = self._file_watcher
            identity = watcher.source_identity(change) if watcher else None
            if (identity is None or self._policy_sync_error or self._subscription_generation != self.rules.snapshot[0]
                    or self._scan_excluded(path)):
                self._emit("file", "observed", path, "high", detail="未能确认当前保护范围，只记录规则命中", rule=rule.id)
                return True
            try:
                source = winapi.safe_file_path(path)
                with winapi.pinned_parent(source, Path(change.root), identity) as parent:
                    with winapi.checked_file(parent, source.name) as (handle, info):
                        size = info.size
                        if not 0 < size <= self.max_file_bytes:
                            raise OSError("文件为空或超过隔离上限")
                        data = winapi.read_open_file(handle, size)
                        if len(data) != size:
                            raise OSError("文件大小已变化")
                result = ScanResult(path, hashlib.sha256(data).hexdigest(), size, Verdict.MALICIOUS, 1.0,
                                    reasons=[f"用户规则：{rule.name}"])
                status, detail = quarantine_file(self.quarantine, path, result, max_bytes=self.max_file_bytes,
                                                 parent_identity=parent.identity, file_identity=info.identity,
                                                 authorize_write=self._authorize_write)
            except OSError as exc:
                status, detail = "failed", str(exc)
            with self._lock:
                self._counts["quarantined" if status == "quarantined" else "errors"] += 1
            self._emit("file", status, path, "malicious", score=1.0,
                       detail=detail or f"用户规则「{rule.name}」已隔离", rule=rule.id)
            return True
        # alert / restore / block_new 等对落地文件只做告警（restore 需要受保护资源）
        self._emit("file", "observed", path, rule.severity or "high",
                   detail=f"命中用户文件规则「{rule.name}」（{rule.action}）", rule=rule.id)
        return True

    def _allow_file(self, path: str) -> Rule | None:
        rule = self.rules.match_file_rule(path)
        return rule if rule is not None and (
            rule.action == "allow" or rule.resolved_layer() == "trust") else None

    def _allow_process(self, path: str) -> Rule | None:
        rule = self.rules.match_process_rule(path)
        return rule if rule is not None and (
            rule.action == "allow" or rule.resolved_layer() == "trust") else None

    def _allow_target(self, path: str) -> Rule | None:
        return self._allow_file(path) or self._allow_process(path)

    def _allow_registry(self, key: str, value: str | None = None) -> Rule | None:
        rule = self.rules.match_registry_rule(key, value)
        return rule if rule is not None and (
            rule.action == "allow" or rule.resolved_layer() == "trust") else None

    def _context_for(self, path: str, command: str = "") -> Any:
        try:
            return assess_target(path, command)
        except Exception as exc:  # noqa: BLE001 - 上下文失败不能中断监控
            self._note_error("目标上下文", f"{type(exc).__name__}: {exc}")
            return None

    # ------------------------------------------------------------ 文件事件
    def _on_file_change(self, change: winapi.FileChange) -> None:
        if self._stop.is_set():
            return
        generation = self.rules.snapshot[0]
        try:
            self._file_queue.put_nowait((generation, change))
        except queue.Full:
            with self._lock:
                self._counts["dropped"] += 1

    def _file_loop(self) -> None:
        while not self._stop.is_set():
            try:
                change = self._file_queue.get(timeout=0.2)
            except queue.Empty:
                change = None
            if change is not None:
                generation, file_change = change
                try:
                    self._handle_file_change(file_change, generation=generation)
                except Exception as exc:  # noqa: BLE001 - 单个事件失败不影响监控
                    self._note_error("文件事件", f"{type(exc).__name__}: {exc}")
            try:
                with self._reconfig_lock:
                    self._drain_pending_files()
            except Exception as exc:  # noqa: BLE001
                self._note_error("文件扫描调度", f"{type(exc).__name__}: {exc}")

    # ------------------------------------------------------------ 勒索行为
    _RANSOM_EXT = {
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".rtf",
        ".csv", ".md", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff",
        ".psd", ".ai", ".svg", ".zip", ".rar", ".7z", ".mp3", ".mp4", ".mov",
        ".avi", ".mkv", ".wav", ".flac", ".sql", ".mdb", ".bak", ".vhd", ".vhdx",
    }

    def _observe_file_burst(self, path: str, root: str = "") -> None:
        """短窗口内大量数据文件被改写 → 一次 critical 告警（不自动处置）。

        这不是内核级勒索防护，只是用户态 RDCW 统计；安装/解压/同步大量数据时可能误报，
        因此只在同一个监控根下计数，并有 60s 冷却。
        """
        if not self.ransomware_burst:
            return
        suffix = Path(path).suffix.lower()
        if suffix not in self._RANSOM_EXT:
            return
        try:
            norm = winapi.norm_path(path)
        except Exception:  # noqa: BLE001
            return
        blocked = (
            os.environ.get("SystemRoot") or r"C:\Windows",
            os.environ.get("ProgramFiles") or r"C:\Program Files",
            os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)",
            os.environ.get("ProgramData") or r"C:\ProgramData",
        )
        for item in blocked:
            base = winapi.norm_path(item)
            if norm == base or norm.startswith(base + "\\"):
                return
        data_root = winapi.norm_path(self.data_dir)
        if norm == data_root or norm.startswith(data_root + "\\"):
            return
        key = winapi.norm_path(root or os.path.dirname(path))
        now = time.monotonic()
        with self._lock:
            if now - self._burst_cooldown.get(key, float("-inf")) < self.ransomware_cooldown:
                return
            bucket = self._burst_times.setdefault(key, OrderedDict())
            bucket[norm] = now
            bucket.move_to_end(norm)
            cutoff = now - self.ransomware_window
            while next(iter(bucket.values())) < cutoff:
                bucket.popitem(last=False)
            if len(bucket) < self.ransomware_threshold:
                return
            count = len(bucket)
            bucket.clear()
            self._burst_cooldown[key] = now
            self._burst_alerts += 1
        self._emit("file", "observed", key, "critical",
                   detail=f"短时间内 {count} 个文档/图片/数据文件被改写，"
                          f"疑似勒索软件批量加密；当前为只告警，未自动处置",
                   rule="ransomware.burst", count=count,
                   window_s=round(self.ransomware_window, 1))
        self._correlator.observe_signal(
            "ransomware", "ransomware.burst", path=key,
            detail=f"短时间内 {count} 个数据文件被改写",
            severity="critical")

    def _file_scan_root(self, path: str) -> str | None:
        if not self.watch_file:
            return None
        key = winapi.norm_path(path)
        roots = (winapi.norm_path(root) for root in self.dirs)
        return max((root for root in roots if os.path.splitdrive(root)[1].strip("\\/")
                    and (key == root or key.startswith(root + "\\"))), key=len, default=None)

    def _handle_file_change(self, change: winapi.FileChange, *, generation: int | None = None) -> None:
        if change.action == "overflow":
            self._handle_overflow(change, generation=generation)
            return
        with self._reconfig_lock:
            watcher = self._file_watcher
            if (self._stop.is_set() or (generation is not None and generation != self.rules.snapshot[0])
                    or (watcher is not None and not watcher.accepts(change))):
                return
            path = change.path
            with self._lock:
                self._counts["file_events"] += 1
            removed = change.action in ("removed", "renamed_old")
            if removed:
                self._pending_files.pop(winapi.norm_path(path), None)
            if self._is_policy_file(path):
                self._report_policy_source(self.rules.verify_source())
                return
            if self.decoys_enabled:
                decoy_state = self.decoys.state_for(path)
                if decoy_state is not None:
                    with self._lock:
                        self._decoy_events += 1
                    self._emit(
                        "file", "tampered" if decoy_state in ("changed", "missing") else "observed",
                        path, "critical",
                        detail=f"勒索诱饵收到 {change.action} 通知；不能据此判断来源，未采取阻断。",
                        rule="ransomware.decoy", change_action=change.action, root=change.root,
                        decoy_state=decoy_state,
                    )
                    if decoy_state in ("changed", "missing"):
                        self._correlator.observe_signal(
                            "ransomware", "ransomware.decoy", path=path,
                            detail=f"勒索诱饵被触碰：{Path(path).name}（{change.action}）",
                            severity="critical")
                    return
            if self._handle_protected_change(path, change.action):
                return
            scan_root = self._file_scan_root(path)
            startup = self.watch_autostart and self._is_startup_path(path)
            if scan_root is None and not startup:
                return
            if not removed:
                try:
                    info = os.lstat(path)
                except OSError:
                    return
                if not stat.S_ISREG(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    return
            if scan_root is not None:
                self._observe_file_burst(path, scan_root)
            if removed:
                return
            file_rule = self.rules.match_file_rule(path)
            if file_rule is not None and self._handle_user_file_rule(change, file_rule):
                return
            if startup:
                self._handle_startup_file(change)
            elif not self._is_scan_ignored(path):
                self._schedule_pending_file(change)

    def _handle_overflow(self, change: winapi.FileChange, *, generation: int | None = None) -> None:
        root = change.root
        with self._reconfig_lock:
            watcher = self._file_watcher
            active = self.rules.snapshot[0]
            if (self._stop.is_set() or watcher is None
                    or (generation is not None and generation != active)):
                return
            identity = watcher.source_identity(change)
            if identity is None:
                return
            with self._lock:
                self._counts["file_events"] += 1
            scan = self._file_scan_root(root) is not None
            recursive = watcher.recursive(root)
        self._emit("system", "overflow", root, "suspicious",
                   detail="文件通知已丢失，无法回放；仅在常规文件扫描范围内限额补扫，补扫不自动处置。")
        if not scan:
            return
        cutoff = time.time() - 300
        candidates: list[tuple[float, str, tuple[int, int, int]]] = []
        visited = unavailable = 0
        limited = cancelled = False

        def collect(directory: winapi.PinnedDirectory, depth: int) -> None:
            nonlocal visited, unavailable, limited, cancelled
            with os.scandir(directory.path) as entries:
                for entry in entries:
                    if self._stop.is_set():
                        cancelled = True
                    if not cancelled and visited % 256 == 0:
                        with self._reconfig_lock:
                            cancelled = (self.rules.snapshot[0] != active or self._file_watcher is not watcher
                                         or watcher.source_identity(change) != identity)
                    if cancelled:
                        return
                    if visited >= MAX_OVERFLOW_ENTRIES:
                        limited = True
                        return
                    visited += 1
                    if self._is_scan_ignored(entry.path):
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                            continue
                        if stat.S_ISDIR(info.st_mode) and recursive:
                            if depth >= MAX_OVERFLOW_DEPTH:
                                limited = True
                            else:
                                with winapi.pinned_child(directory, entry.name) as child:
                                    collect(child, depth + 1)
                        elif stat.S_ISREG(info.st_mode) and info.st_mtime >= cutoff:
                            candidates.append((info.st_mtime, entry.path, directory.identity))
                    except OSError:
                        unavailable += 1

        try:
            with winapi.pinned_directory(root) as directory:
                if directory.identity != identity:
                    raise OSError("监听根已被替换，取消补扫")
                collect(directory, 0)
        except OSError as exc:
            self._note_error("文件溢出重扫", str(exc))
            return
        if cancelled:
            return
        candidates.sort(reverse=True)
        queued = 0
        with self._reconfig_lock:
            if (self._stop.is_set() or self.rules.snapshot[0] != active
                    or self._file_watcher is not watcher or not watcher.accepts(change)):
                return
            for _, path, parent_identity in candidates:
                if queued >= MAX_OVERFLOW_SCANS or len(self._pending_files) >= MAX_PENDING_FILES:
                    limited = True
                    break
                candidate = winapi.FileChange(root, "modified", path, change.source)
                if self._schedule_pending_file(candidate, delay=0.5, overflow_parent=parent_identity):
                    queued += 1
        self._emit("system", "overflow_rescan", root, "suspicious" if limited or unavailable else "info",
                   detail=f"补扫检查 {visited} 项，排队 {queued} 个文件，{unavailable} 项读取失败。",
                   entries=visited, candidates=len(candidates), queued=queued, limited=limited,
                   unavailable=unavailable)

    def _is_scan_ignored(self, path: str) -> bool:
        if self._is_policy_file(path):
            return True
        norm = winapi.norm_path(path)
        prefixes = [
            winapi.norm_path(self.data_dir),
            winapi.norm_path(self.data_dir / "quarantine"),
            winapi.norm_path(self.data_dir / "guard" / "backup"),
            winapi.norm_path(PROJECT_ROOT / ".venv"),
            winapi.norm_path(PROJECT_ROOT / "tools"),
            winapi.norm_path(PROJECT_ROOT / "dist"),
            winapi.norm_path(PROJECT_ROOT / "__pycache__"),
            winapi.norm_path(PROJECT_ROOT / "node_modules"),
        ]
        for prefix in prefixes:
            if norm == prefix or norm.startswith(prefix + "\\"):
                return True
        if _ext(path) in SKIP_SCAN_EXT:
            return True
        base = os.path.basename(path).lower()
        if base.startswith(INTERNAL_TEMP_PREFIXES):
            return True
        # 解包/模拟器可能把样本放在 %TEMP%\dreamav-enzyme\ 或
        # %TEMP%\dreamav-installer-xxxx\ 子目录里，文件名本身不带前缀。
        if "\\dreamav-enzyme\\" in norm or "\\dreamav-installers\\" in norm:
            return True
        if "\\dreamav-installer-" in norm:
            return True
        if base.startswith("~$"):
            return True
        return False

    def _schedule_pending_file(self, change: winapi.FileChange, *, delay: float | None = None,
                               overflow_parent: tuple[int, int, int] | None = None) -> bool:
        key = winapi.norm_path(change.path)
        pending = self._pending_files.get(key)
        if pending is not None:
            if overflow_parent is not None:
                return False
            if pending.overflow_parent is None and pending.change == change:
                return False
        elif len(self._pending_files) >= MAX_PENDING_FILES:
            return False
        ready = time.monotonic() + (self.file_debounce if delay is None else delay)
        self._pending_files[key] = _PendingFile(change, ready, overflow_parent)
        return True

    def _watch_scan_eligible(self, change: winapi.FileChange, kind: str) -> bool:
        watcher = self._file_watcher
        path = change.path
        if self._stop.is_set() or watcher is None or not watcher.accepts(change):
            return False
        return (self._external_scan_root(path, kind) is not None if kind == "startup"
                else self._file_scan_root(path) is not None and not self._scan_excluded(path))

    def _scan_excluded(self, path: str) -> bool:
        return (self._is_scan_ignored(path) or bool(self.vault.targets_for(path))
                or (self.decoys_enabled and self.decoys.matches(path)))

    def _submit_scan(self, path: str | Path, kind: str, extra: dict[str, Any], *,
                     generation: int | None = None) -> bool:
        with self._reconfig_lock:
            active = self.rules.snapshot[0]
            if (self._scan is None or self._stop.is_set()
                    or (generation is not None and generation != active)):
                return False
            path = str(path)
            watcher = self._file_watcher
            change = extra.get("file_change")
            if change is not None:
                if watcher is None or not self._watch_scan_eligible(change, kind):
                    return False
                identity = watcher.source_identity(change)
                if identity is None:
                    return False
                extra = {**extra, "watch_root": change.root, "root_identity": identity}
            elif extra.get("external") or kind == "startup":
                root = self._external_scan_root(path, kind)
                if root is None:
                    return False
                identity = watcher.root_identity(root) if watcher else None
                if identity is None:
                    try:
                        with winapi.pinned_directory(root) as directory:
                            identity = directory.identity
                    except OSError:
                        return False
                extra = {**extra, "watch_root": root, "root_identity": identity}
            return self._scan.submit(path, kind, extra, generation=active)

    def _external_scan_root(self, path: str, kind: str) -> str | None:
        if self._scan_excluded(path):
            return None
        root = self._file_scan_root(path) if kind != "startup" else None
        if root is not None and winapi.norm_path(path) != root:
            return root
        if self.watch_autostart:
            parent = str(Path(path).parent)
            return next((winapi.norm_path(item) for item in _startup_dirs() if _within(parent, item)), None)
        return None

    def _should_scan(self, task: ScanTask) -> bool:
        with self._reconfig_lock:
            if self._stop.is_set() or task.generation != self.rules.snapshot[0]:
                return False
            path = task.path
            if task.kind != "process" and self._scan_excluded(path):
                return False
            change = task.extra.get("file_change")
            if change is not None:
                watcher = self._file_watcher
                return (watcher is not None and self._watch_scan_eligible(change, task.kind)
                        and watcher.source_identity(change) == task.extra["root_identity"])
            if task.extra.get("external") or task.kind == "startup":
                root = self._external_scan_root(path, task.kind)
                return root is not None and root == task.extra.get("watch_root")
            return True

    def _drain_pending_files(self) -> None:
        now = time.monotonic()
        due = [key for key, item in self._pending_files.items() if item.ready <= now]
        for key in due[:200]:
            if self._stop.is_set():
                return
            item = self._pending_files[key]
            path = item.change.path
            extra = {"file_change": item.change}
            kind = "file"
            if item.overflow_parent is not None:
                kind = "overflow"
                extra["overflow_parent"] = item.overflow_parent
            else:
                try:
                    info = os.lstat(path)
                except OSError:
                    self._pending_files.pop(key)
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    self._pending_files.pop(key)
                    continue
                signature = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
                if item.signature != signature or time.time() - info.st_mtime < 0.25:
                    item.signature = signature
                    item.attempts += 1
                    if item.attempts < 8:
                        item.ready = now + self.file_debounce
                        continue
                    self._pending_files.pop(key)
                    with self._lock:
                        self._counts["skipped"] += 1
                    continue
            self._pending_files.pop(key)
            if not self._submit_scan(path, kind, extra):
                with self._lock:
                    self._counts["skipped"] += 1

    def _is_startup_path(self, path: str) -> bool:
        return any(_within(path, root) for root in _startup_dirs())

    def _handle_startup_file(self, change: winapi.FileChange) -> None:
        path = change.path
        if _ext(path) not in EXECUTABLE_EXT:
            return
        allow = self._allow_process(path)
        if allow is not None:
            self._emit("autostart", "allowed", path, "info",
                       detail=f"用户信任规则「{allow.name}」", rule=allow.id, silent=True)
            return
        entry = {"kind": "startup_file", "name": os.path.basename(path),
                 "key": str(Path(path).parent), "command": path}
        ctx = self._context_for(path)
        severity = ctx.severity if ctx is not None else "high"
        verdict = "suspicious" if severity in ("high", "critical") else "info"
        detail = f"启动目录新增/修改：{entry['name']}"
        if _ext(path) == ".lnk":
            detail += "（快捷方式目标未解析，R3 限制）"
        if ctx is not None:
            entry["risk"] = ctx.to_dict()
            detail += f"；签名={ctx.signed} 风险={ctx.risk}/10"
            if ctx.reasons:
                detail += f"（{'，'.join(ctx.reasons[:2])}）"
        self._emit("autostart", "observed", path, verdict, detail=detail,
                   entry=entry, severity=severity)
        self._submit_scan(path, "startup", {"entry": entry, "file_change": change})

    # ------------------------------------------------------------ 受保护文件
    def _handle_protected_change(self, path: str, action: str) -> bool:
        targets = self.vault.targets_for(path)
        if not targets:
            return False
        target = targets[0]
        auto = self._auto_file_action(target)
        kind = "self" if target.category == "自我保护" else "file"
        if target.kind == "dir" and winapi.norm_path(path) == winapi.norm_path(target.path):
            if action in ("removed", "renamed_old") and auto:
                self._report_tree_restore(target, kind, "受保护目录收到删除或重命名通知")
            else:
                self._emit(kind, "observed", path, "high",
                           detail="受保护目录发生变化（未处置）", rule=target.rule_id)
            return True
        entry = self.vault.entry_for(path) if target.kind == "file" else None
        enrolled = (bool(entry and entry.identity) if target.kind == "file"
                    else self.vault.has_directory_member(target, path))
        if not enrolled:
            if (target.action == "block_new" and auto and action not in ("removed", "renamed_old")):
                self._quarantine_protected_new(path, target)
                return True
            detail = "受保护范围出现未登记对象的通知，未接纳为基线，也未处置"
            if target.action == "block_new":
                detail += "；用户态无法事前阻断"
            self._emit(kind, "observed", path, "high", detail=detail, rule=target.rule_id)
            return True
        if not auto:
            self._emit(kind, "observed", path, "high",
                       detail=f"受保护文件发生变化（{target.label}），当前为只告警", rule=target.rule_id)
            return True
        self._report_file_restore(path, target, kind)
        return True

    def _quarantine_protected_new(self, path: str, target: ProtectFileTarget) -> None:
        """受保护目录新增可执行文件：用户态不能写前阻止，落盘后立即隔离。

        只处理可执行/脚本类扩展名，避免把日志、数据文件误隔离。
        """
        kind = "self" if target.category == "自我保护" else "file"
        suffix = os.path.splitext(path)[1].lower()
        if suffix not in EXECUTABLE_EXT:
            self._emit(kind, "observed", path, "high",
                       detail="受保护目录新增非可执行文件，未处置", rule=target.rule_id)
            return
        try:
            source = winapi.safe_file_path(path)
            with winapi.pinned_directory(source.parent) as parent:
                with winapi.checked_file(parent, source.name) as (handle, info):
                    if not 0 < info.size <= self.max_file_bytes:
                        raise OSError("文件为空或超过隔离上限")
                    data = winapi.read_open_file(handle, info.size)
                    if len(data) != info.size:
                        raise OSError("文件大小已变化")
            result = ScanResult(
                path, hashlib.sha256(data).hexdigest(), len(data), Verdict.SUSPICIOUS, 0.5,
                reasons=[f"受保护目录新增可执行文件（{target.label}）"])
            status, detail = quarantine_file(
                self.quarantine, path, result, max_bytes=self.max_file_bytes,
                authorize_write=self._authorize_write if self.running else None)
        except (OSError, ValueError, winapi.WriteCancelled) as exc:
            status, detail = "failed", str(exc)
        with self._lock:
            self._counts["quarantined" if status == "quarantined" else "errors"] += 1
        self._emit(kind, status, path,
                   "suspicious" if status == "quarantined" else "error",
                   detail=detail or "受保护目录新增可执行文件已隔离", rule=target.rule_id)

    def _report_file_restore(self, path: str, target: ProtectFileTarget, kind: str,
                             *, prefix: str = "") -> None:
        result, detail = self.vault.restore_result(path, target, authorize_write=self._authorize_write)
        if result == "unchanged":
            return
        with self._lock:
            self._counts["restored"] += int(result == "restored")
        self._emit(kind, result, path, "info" if result == "restored" else "error",
                   detail=f"{prefix}{detail}", rule=target.rule_id)

    def _report_tree_restore(self, target: ProtectFileTarget, kind: str, reason: str) -> None:
        restored, failed, error = self.vault.restore_tree(target, authorize_write=self._authorize_write)
        result = "partial" if restored and failed else "failed" if failed else "restored" if restored else "observed"
        with self._lock:
            self._counts["restored"] += restored
        detail = f"{reason}：写回并核对 {restored} 个文件"
        if failed:
            detail += f"，{failed} 项未完成（{error}）"
        self._emit(kind, result, target.path, "error" if failed else "high", detail=detail,
                   rule=target.rule_id, restored_files=restored, failures=failed)

    def _auto_file_action(self, target: ProtectFileTarget) -> bool:
        if self.mode != "protect" or self._is_policy_file(target.path):
            return False
        if target.action not in ("restore", "block_new"):
            return False
        if target.category == "系统加固":
            return self.hardening == "restore"
        if target.category == "自我保护":
            return self.self_protection
        return True

    def _handle_startup_tamper(self, item: dict[str, Any]) -> None:
        target = item.get("target")
        reason = str(item.get("reason") or "启动校验失败")
        if target is None:
            return
        kind = "self" if target.category == "自我保护" else "file"
        if self._auto_file_action(target):
            if target.kind == "dir":
                self._report_tree_restore(target, kind, f"启动校验异常（{reason}）")
            else:
                self._report_file_restore(target.path, target, kind, prefix=f"启动校验异常（{reason}）：")
            return
        self._emit(kind, "observed", target.path, "high",
                   detail=f"启动校验异常（{reason}），当前为只告警", rule=target.rule_id)

    # ------------------------------------------------------------ 注册表事件
    def _on_registry_change(self, spec: winapi.RegistryWatchSpec) -> None:
        now = time.monotonic()
        with self._reg_cond:
            if self._stop.is_set() or self._reg_specs.get(spec.id) is not spec:
                return
            first = self._reg_dirty.get(spec.id, (spec, now, now))[1]
            self._reg_dirty[spec.id] = (spec, first, min(now + 0.3, first + 3.0))
            self._reg_cond.notify()

    def _registry_loop(self) -> None:
        while not self._stop.is_set():
            due = []
            with self._reg_cond:
                if not self._reg_dirty:
                    self._reg_cond.wait(0.5)
                    continue
                now = time.monotonic()
                for watch_id, (spec, _, deadline) in list(self._reg_dirty.items()):
                    if deadline <= now:
                        due.append(spec)
                        self._reg_dirty.pop(watch_id, None)
                if not due:
                    nearest = min(deadline for _, _, deadline in self._reg_dirty.values())
                    self._reg_cond.wait(max(0.02, min(0.5, nearest - now)))
                    continue
            for spec in due:
                try:
                    with self._reconfig_lock:
                        if self._reg_specs.get(spec.id) is spec:
                            self._handle_registry(spec.id)
                except Exception as exc:
                    self._note_error("注册表事件", f"{type(exc).__name__}: {exc}")

    def _snapshot_reg(self, spec: winapi.RegistryWatchSpec) -> dict[str, Any]:
        values: dict[str, tuple[int, Any]] = {}
        subkeys: dict[str, dict[str, tuple[int, Any]]] = {}
        try:
            exists = winapi.reg_key_exists(spec.key, strict=True)
            names = spec.values or None
            if spec.value_pattern and not any(ch in spec.value_pattern for ch in "*?["):
                names = (spec.value_pattern,)
            if exists and spec.kind not in ("service", "task"):
                values = winapi.read_reg_values(spec.key, names, strict=True)
                values = {name: item for name, item in values.items() if self._value_selected(spec, name)}
            if exists and spec.subkeys:
                total = 0
                for name in winapi.read_reg_subkeys(spec.key, strict=True):
                    key = f"{spec.key}\\{name}"
                    fields = winapi.read_reg_values(key, spec.fields, strict=True) if spec.fields else {}
                    if spec.kind == "service":
                        image = str(fields.get("ImagePath", (0, ""))[1]).lower()
                        params = f"{key}\\Parameters"
                        if "svchost" in image and winapi.reg_key_exists(params, strict=True):
                            dll = winapi.read_reg_values(params, ("ServiceDll",), strict=True)
                            if "ServiceDll" in dll:
                                fields["Parameters.ServiceDll"] = dll["ServiceDll"]
                    for _, value in fields.values():
                        total += sum(len(item) * 4 for item in value) if isinstance(value, list) else (
                            len(value) * 4 if isinstance(value, (str, bytes)) else 8)
                    if total > 16 * 1024 * 1024:
                        raise OSError("注册表子项合计超出快照上限")
                    subkeys[name] = fields
        except OSError as exc:
            error = str(exc)
            if self._reg_snapshot_errors.get(spec.id) != error:
                self._reg_snapshot_errors[spec.id] = error
                self._note_error(f"注册表快照 {spec.id}", error)
            return {"complete": False}
        self._reg_snapshot_errors.pop(spec.id, None)
        return {"complete": True, "exists": exists, "values": values, "subkeys": subkeys}

    @staticmethod
    def _value_selected(spec: winapi.RegistryWatchSpec, name: str) -> bool:
        pattern = spec.value_pattern
        if not pattern:
            return True
        return fnmatch.fnmatchcase(str(name).lower(), pattern.lower())

    @classmethod
    def _reg_diff(cls, spec: winapi.RegistryWatchSpec, old: dict[str, Any],
                  new: dict[str, Any]) -> list[dict[str, Any]]:
        changes: list[dict[str, Any]] = []
        old_exists = bool(old.get("exists"))
        new_exists = bool(new.get("exists"))
        if old_exists != new_exists:
            changes.append({"change": "key_added" if new_exists else "key_removed"})
        old_values = old.get("values") or {}
        new_values = new.get("values") or {}
        for name in sorted(set(old_values) | set(new_values)):
            if not cls._value_selected(spec, name):
                continue
            if name not in old_values:
                changes.append({"change": "value_added", "name": name, "new": new_values[name]})
            elif name not in new_values:
                changes.append({"change": "value_deleted", "name": name, "old": old_values[name]})
            elif old_values[name] != new_values[name]:
                changes.append({"change": "value_modified", "name": name,
                                "old": old_values[name], "new": new_values[name]})
        old_sub = old.get("subkeys") or {}
        new_sub = new.get("subkeys") or {}
        for name in sorted(set(old_sub) | set(new_sub)):
            if name not in old_sub:
                changes.append({"change": "subkey_added", "name": name, "new": new_sub[name]})
            elif name not in new_sub:
                changes.append({"change": "subkey_removed", "name": name})
            else:
                old_fields, new_fields = old_sub[name], new_sub[name]
                for field in sorted(set(old_fields) | set(new_fields)):
                    if not cls._value_selected(spec, field):
                        continue
                    if field not in old_fields:
                        changes.append({"change": "field_added", "name": name, "field": field,
                                        "new": new_fields[field]})
                    elif field not in new_fields:
                        changes.append({"change": "field_deleted", "name": name, "field": field,
                                        "old": old_fields[field]})
                    elif old_fields[field] != new_fields[field]:
                        changes.append({"change": "field_modified", "name": name, "field": field,
                                        "old": old_fields[field], "new": new_fields[field]})
        return changes

    def _handle_registry(self, watch_id: str) -> None:
        if self._stop.is_set():
            return
        spec = self._reg_specs[watch_id]
        target = self._reg_meta[watch_id]
        old = self._reg_state.get(watch_id)
        new = self._snapshot_reg(spec)
        if not new["complete"]:
            return
        self._reg_state[watch_id] = new
        if old is None:
            self._emit("registry", "baseline", spec.key, "info",
                       detail="首次取得完整快照；没有可比较的历史值，不处置", rule=spec.rule_id)
            return
        changes = self._reg_diff(spec, old, new)
        if not changes:
            return
        with self._lock:
            self._counts["registry_events"] += len(changes)
        kind = spec.kind
        if kind == "autostart":
            if any(change["change"] == "key_removed" for change in changes):
                self._emit("autostart", "removed", "", "info",
                           detail=f"自启动注册表键被删除：{spec.key}", rule=spec.rule_id)
                return
            for change in changes:
                if change["change"] in ("value_added", "value_modified"):
                    self._handle_autostart_value(spec, change)
                elif change["change"] == "value_deleted":
                    self._emit("autostart", "removed", "", "info",
                               detail=f"自启动项已删除：{change.get('name')}", rule=spec.rule_id)
            return
        if kind == "service":
            for change in changes:
                try:
                    self._handle_service_change(spec, change)
                except Exception as exc:  # noqa: BLE001
                    self._note_error("服务事件", f"{type(exc).__name__}: {exc}")
            return
        if kind == "task":
            for change in changes:
                try:
                    self._handle_task_change(spec, change)
                except Exception as exc:  # noqa: BLE001
                    self._note_error("计划任务事件", f"{type(exc).__name__}: {exc}")
            return
        # 加固 / 浏览器 / 用户自定义保护：值级回滚
        if any(change["change"] == "key_added" for change in changes):
            change = next(change for change in changes if change["change"] == "key_added")
            self._apply_registry_guard(spec, target, change, old, new)
            return
        if any(change["change"] == "key_removed" for change in changes):
            change = next(change for change in changes if change["change"] == "key_removed")
            self._apply_registry_guard(spec, target, change, old, new)
            return
        for change in changes[:200]:
            self._apply_registry_guard(spec, target, change, old, new)

    def _apply_registry_guard(self, spec: winapi.RegistryWatchSpec, target: Any,
                              change: dict[str, Any], old: dict[str, Any],
                              new: dict[str, Any], *, confirmed: bool = False) -> None:
        change_type = change["change"]
        name = change.get("name", "")
        field = change.get("field", "")
        subject = spec.key
        if name:
            subject += f"\\{name}"
        if field:
            subject += f"\\{field}"
        old_text = _fmt_value(change.get("old")) if "old" in change else ""
        new_text = _fmt_value(change.get("new")) if "new" in change else ""
        detail = f"{spec.label}：{change_type}"
        if name:
            detail += f" [{name}]"
        if field:
            detail += f" [{field}]"
        if old_text or new_text:
            detail += f"（{old_text or '∅'} → {new_text or '∅'}）"
        key_for_rule = f"{spec.key}\\{name}" if change_type.startswith(("field_", "subkey_")) else spec.key
        value_name = name if change_type.startswith("value_") else field if change_type.startswith("field_") else None
        rule = self.rules.match_registry_rule(key_for_rule, value_name)
        if rule is not None and rule.action == "allow":
            self._emit("browser" if spec.kind == "browser" else "registry", "allowed", subject,
                       "info", detail=f"用户信任规则「{rule.name}」", rule=rule.id,
                       change=change_type, silent=True)
            return
        assessment = None
        if spec.kind in ("hardening", "browser"):
            try:
                assessment = assess_registry_change(spec.id, change)
            except Exception as exc:  # noqa: BLE001
                self._note_error("加固判定", f"{type(exc).__name__}: {exc}")
        if assessment is not None and assessment.benign:
            reason = "；".join(assessment.reasons)
            self._emit("browser" if spec.kind == "browser" else "registry", "observed", subject,
                       "info", detail=f"{detail}；安全值（{reason}），不回滚",
                       rule=spec.rule_id, change=change_type, old=old_text,
                       new=new_text, severity="info", silent=True)
            return
        severity = assessment.severity if assessment is not None else target.severity
        layer = rule.resolved_layer() if rule is not None else ""
        event_kind = "browser" if spec.kind == "browser" else "registry"
        if rule is not None and layer == "trust" and not confirmed:
            self._emit(event_kind, "allowed", subject, "info",
                       detail=f"规则「{rule.name}」分层为 trust，已信任放行",
                       rule=rule.id, change=change_type, layer=layer, silent=True)
            return
        if (rule is not None and layer == "prompt" and not confirmed
                and self.ask and self._prompts is not None
                and self.mode == "protect" and rule.action == "restore"):
            if self._prompt_registry_rule(spec, target, change, old, new, rule,
                                          subject, detail, severity):
                return
        auto = self._auto_registry_action(spec, rule)
        action = "observed"
        ok = False
        error = ""
        if auto:
            if not (old.get("complete") and new.get("complete") and "old" in change
                    and value_name is not None and new.get("exists")):
                error = "没有可还原的旧值或原键已不存在，只告警"
            else:
                try:
                    ok, error = winapi.restore_reg_value(
                        key_for_rule, value_name, change.get("new"), change["old"],
                        authorize_write=self._authorize_write)
                except winapi.WriteCancelled as exc:
                    ok, error = False, str(exc)
                    action = "cancelled"
                else:
                    action = "restored" if ok else "failed"
                if ok:
                    restored = new["subkeys"][name] if change_type.startswith("field_") else new["values"]
                    restored[value_name] = change["old"]
                    with self._lock:
                        self._counts["restored"] += 1
        detail = detail if not error else f"{detail}；{error}"
        if assessment is not None and assessment.reasons:
            detail += "；" + "；".join(assessment.reasons[:3])
        self._emit("browser" if spec.kind == "browser" else "registry", action, subject,
                   "info" if ok else severity, detail=detail,
                   rule=spec.rule_id, change=change_type, old=old_text, new=new_text,
                   severity=severity)

    def _prompt_registry_rule(self, spec: winapi.RegistryWatchSpec, target: Any,
                              change: dict[str, Any], old: dict[str, Any], new: dict[str, Any],
                              rule: Rule, subject: str, detail: str, severity: str) -> bool:
        """注册表规则命中后的询问；不可询问时返回 False 走原有 silent 处置。"""
        manager = self._prompts
        if manager is None:
            return False
        event_kind = "browser" if spec.kind == "browser" else "registry"
        key = hashlib.sha256(
            f"reg-rule|{rule.id}|{spec.key}|{change.get('name') or ''}|"
            f"{change.get('change') or ''}".encode("utf-8", "replace")).hexdigest()
        generation = self.rules.snapshot[0]

        def decide(action: str, remember: bool) -> None:
            with self._reconfig_lock:
                current = self.rules.find_rule(rule.id)
                if (current is None or not current.enabled
                        or generation != self.rules.snapshot[0]
                        or self._reg_specs.get(spec.id) is not spec):
                    self._emit(event_kind, "cancelled", subject, severity,
                               detail="规则或订阅已变化，未执行旧询问决定", rule=rule.id)
                    return
                if action == "allow":
                    self._emit(event_kind, "allowed", subject, "info",
                               detail="用户选择忽略本次注册表变化", rule=rule.id,
                               change=change.get("change"), layer="prompt")
                    if remember and manager.remember(key, action):
                        self._emit("prompt", "remembered", subject, "info",
                                   detail="已记住此注册表规则的处置选择", decision=action)
                else:
                    self._apply_registry_guard(spec, target, change, old, new, confirmed=True)

        try:
            result = manager.ask(
                kind="registry", title=f"注册表规则「{rule.name}」命中", subject=subject,
                options=[{"action": "restore", "label": "还原注册表值"},
                         {"action": "allow", "label": "忽略本次"}],
                default="restore", on_decide=decide,
                detail=f"{detail}；规则要求还原，当前为询问模式",
                remember_key=key, coalesce_key=(str(generation), key), rule_id=rule.id)
        except Exception as exc:  # noqa: BLE001 - 询问失败不能中断监控
            self._note_error("注册表规则询问", f"{type(exc).__name__}: {exc}")
            return False
        status = result.get("status")
        if status == "pending":
            self._emit(event_kind, "ask", subject, severity,
                       detail=f"规则「{rule.name}」命中，等待用户决定是否还原",
                       rule=rule.id, change=change.get("change"), layer="prompt",
                       prompt_id=result.get("id", ""))
            return True
        if status in ("remembered", "coalesced"):
            return True
        if status == "full":
            self._emit(event_kind, "observed", subject, severity,
                       detail="询问队列已满，只记录规则命中，未还原",
                       rule=rule.id, change=change.get("change"), layer="prompt")
            return True
        self._emit(event_kind, "observed", subject, severity,
                   detail=f"规则询问未提交（{status or 'unknown'}），只记录命中",
                   rule=rule.id, change=change.get("change"), layer="prompt")
        return True

    def _auto_registry_action(self, spec: winapi.RegistryWatchSpec, rule: Rule | None) -> bool:
        if (self.mode != "protect" or self._stop.is_set()
                or self._subscription_generation != self.rules.snapshot[0] or self._policy_sync_error
                or self._reg_specs.get(spec.id) is not spec):
            return False
        if rule is not None:
            return rule.action == "restore" and spec.kind == "protected" and spec.rule_id == rule.id
        if spec.kind in ("hardening", "browser"):
            return self.hardening == "restore"
        return spec.kind == "protected" and spec.rule_id.startswith("cli-reg-")

    def _handle_autostart_value(self, spec: winapi.RegistryWatchSpec,
                                change: dict[str, Any]) -> None:
        name = str(change.get("name") or "")
        value_type, value = change.get("new") or (None, None)
        command = value if isinstance(value, str) else ""
        target_path = parse_autostart_command(command)
        entry = {"kind": "reg", "hive": spec.key.split("\\", 1)[0], "key": spec.key,
                 "name": name, "value_type": value_type, "command": command}
        with self._lock:
            self._counts["autostart"] += 1
        allow = self._allow_target(target_path) if target_path else None
        if allow is not None:
            self._emit("autostart", "allowed", target_path or command, "info",
                       detail=f"用户信任规则「{allow.name}」", rule=allow.id, silent=True)
            return
        ctx = self._context_for(target_path, command) if target_path else None
        severity = ctx.severity if ctx is not None else "high"
        verdict = "suspicious" if severity in ("high", "critical") else "info"
        action = "修改" if change["change"] == "value_modified" else "新增"
        detail = f"自启动项{action}：{name} → {command}"
        if ctx is not None:
            entry["risk"] = ctx.to_dict()
            detail += f"；签名={ctx.signed} 风险={ctx.risk}/10"
            if ctx.reasons:
                detail += f"（{'，'.join(ctx.reasons[:2])}）"
        self._emit("autostart", "observed", target_path or command, verdict,
                   detail=detail, entry=entry, rule=spec.rule_id, severity=severity)
        if severity in ("high", "critical") and allow is None:
            self._correlator.observe_signal(
                "persistence", "autostart", exe=target_path or "",
                path=target_path or command, detail=f"自启动项{action}：{name}",
                severity=severity)
        # 可信签名只影响严重度，不跳过引擎：签名文件也可能被滥用/带恶意参数
        if target_path:
            self._submit_scan(target_path, "autostart", {"entry": entry, "rule": spec.rule_id})

    def _handle_service_change(self, spec: winapi.RegistryWatchSpec,
                               change: dict[str, Any]) -> None:
        change_type = change["change"]
        name = str(change.get("name") or "")
        if change_type == "subkey_added":
            fields = change.get("new") or {}
            raw_image = str((fields.get("ImagePath") or (0, ""))[1])
            image = parse_service_image_path(raw_image)
            type_value = (fields.get("Type") or (0, 0))[1]
            start_value = (fields.get("Start") or (0, 0))[1]
            dll = str((fields.get("Parameters.ServiceDll") or (0, ""))[1])
            kind_text = "驱动" if int(type_value or 0) in (1, 2) else "服务"
            allow = self._allow_target(image) if image else None
            ctx = self._context_for(image, raw_image) if image else None
            severity = ctx.severity if ctx is not None else "high"
            if kind_text == "驱动" and severity in ("low", "info"):
                severity = "high"
            if allow is not None:
                severity = "low"
            verdict = "suspicious" if severity in ("high", "critical") else "info"
            detail = f"新增{kind_text}：{name} → {image or '（无 ImagePath）'}"
            if dll:
                detail += f"；ServiceDll={dll}"
            extra: dict[str, Any] = {"service": name, "image": image,
                                     "service_type": int(type_value or 0),
                                     "start": int(start_value or 0),
                                     "service_dll": dll, "rule": spec.rule_id,
                                     "severity": severity}
            if ctx is not None:
                extra["risk"] = ctx.to_dict()
                detail += f"；签名={ctx.signed} 风险={ctx.risk}/10"
            if allow is not None:
                detail += f"；用户信任规则「{allow.name}」"
            self._emit("service", "observed", image or name, verdict, detail=detail, **extra)
            with self._lock:
                self._counts["services"] += 1
            if severity in ("high", "critical") and allow is None:
                self._correlator.observe_signal(
                    "persistence", "service", exe=image or "",
                    path=image or name,
                    detail=f"新增{kind_text}：{name} → {image or name}",
                    severity=severity)
            if image and allow is None:
                self._submit_scan(image, "service", {"service": name, "image": image,
                                                     "command": raw_image})
            return
        if change_type == "subkey_removed":
            self._emit("service", "removed", "", "info",
                       detail=f"服务/驱动已删除：{name}", service=name, rule=spec.rule_id)
            return
        if change_type in ("field_modified", "field_added", "field_deleted"):
            field = str(change.get("field") or "")
            new_value = change.get("new")
            old_value = change.get("old")
            raw_image = new_value[1] if (field == "ImagePath" and new_value
                                         and isinstance(new_value[1], str)) else ""
            new_text = _fmt_value(new_value[1]) if isinstance(new_value, tuple) else ""
            old_text = _fmt_value(old_value[1]) if isinstance(old_value, tuple) else ""
            image = parse_service_image_path(raw_image)
            ctx = self._context_for(image, raw_image) if image else None
            severity = "high" if field in ("ImagePath", "Parameters.ServiceDll", "Type") else "medium"
            if ctx is not None:
                severity = ctx.severity
            allow = self._allow_target(image) if image else None
            if allow is not None:
                severity = "low"
            detail = f"服务/驱动配置变化：{name} [{field}]（{old_text or '∅'} → {new_text or '∅'}）"
            if ctx is not None:
                detail += f"；签名={ctx.signed} 风险={ctx.risk}/10"
            extra = {"service": name, "field": field, "rule": spec.rule_id, "severity": severity}
            if ctx is not None:
                extra["risk"] = ctx.to_dict()
            self._emit("service", "observed", name, severity, detail=detail, **extra)
            if image and allow is None:
                self._submit_scan(image, "service", {"service": name, "image": image,
                                                     "command": raw_image})

    def _handle_task_change(self, spec: winapi.RegistryWatchSpec,
                            change: dict[str, Any]) -> None:
        change_type = change["change"]
        guid = str(change.get("name") or "")
        if change_type == "subkey_added":
            fields = change.get("new") or {}
            task_name = str((fields.get("Path") or (0, ""))[1])
            command, arguments = read_task_command(task_name) if task_name else ("", "")
            target = command.strip('"')
            allow = self._allow_target(target) if target else None
            ctx = self._context_for(target, f"{command} {arguments}".strip()) if target else None
            severity = ctx.severity if ctx is not None else "high"
            if allow is not None:
                severity = "low"
            verdict = "suspicious" if severity in ("high", "critical") else "info"
            detail = f"新增计划任务：{task_name or guid}"
            if command:
                detail += f" → {command} {arguments}".rstrip()
            else:
                detail += "（任务 XML 不可读，无法解析命令）"
            if ctx is not None:
                detail += f"；签名={ctx.signed} 风险={ctx.risk}/10"
            extra: dict[str, Any] = {"task": task_name or guid, "command": command,
                                     "arguments": arguments, "rule": spec.rule_id,
                                     "severity": severity}
            if ctx is not None:
                extra["risk"] = ctx.to_dict()
            self._emit("task", "observed", target or task_name, verdict, detail=detail, **extra)
            with self._lock:
                self._counts["tasks"] += 1
            if severity in ("high", "critical") and allow is None:
                self._correlator.observe_signal(
                    "persistence", "task", exe=target or "",
                    path=target or task_name or guid,
                    detail=f"新增计划任务：{task_name or guid} → {command}",
                    severity=severity)
            if target and allow is None:
                self._submit_scan(target, "task", {"task": task_name, "command": command,
                                                   "arguments": arguments})
            return
        if change_type == "subkey_removed":
            self._emit("task", "removed", "", "info",
                       detail=f"计划任务已删除：{guid}", task=guid, rule=spec.rule_id)
            return
        if change_type == "field_modified":
            self._emit("task", "observed", guid, "medium",
                       detail=f"计划任务配置变化：{guid} [{change.get('field')}]",
                       task=guid, rule=spec.rule_id)

    # ------------------------------------------------------------ 进程事件
    def _on_process(self, exe: str, pid: int, name: str, cmdline: str = "") -> None:
        generation = self.rules.snapshot[0]
        if self._stop.is_set():
            return
        with self._lock:
            self._counts["process_events"] += 1
        rule = self.rules.match_process_rule(exe)
        file_rule = self.rules.match_file_rule(exe)
        if file_rule is not None and (
                file_rule.action == "allow" or file_rule.resolved_layer() == "trust"):
            self._emit("process", "allowed", exe, "info",
                       detail=f"用户信任文件规则「{file_rule.name}」", pid=pid, name=name,
                       rule=file_rule.id, layer=file_rule.resolved_layer(), silent=True)
            return
        if rule is not None and (
                rule.action == "allow" or rule.resolved_layer() == "trust"):
            self._emit("process", "allowed", exe, "info",
                       detail=f"用户信任规则「{rule.name}」", pid=pid, name=name,
                       rule=rule.id, layer=rule.resolved_layer(), silent=True)
            return
        # 系统目录映像：按文件身份判定是否冒牌（复制进 System32 不再自动获得信任）。
        if is_under_windows(exe):
            self._submit_trust_check(exe, pid, name, cmdline)
        # prompt 层对挂起/终止规则走询问；silent 层保持 R3 原有的“只告警”，
        # 因为 core 没有静默结束进程的既有路径（避免升级后突然杀进程）。
        if (rule is not None and rule.resolved_layer() == "prompt"
                and self.ask and self._prompts is not None
                and self.mode == "protect" and rule.action in ("suspend", "terminate")):
            if self._prompt_process_rule(exe, pid, name, rule):
                return
        # 命令行行为规则：即使 exe 本身是系统 LOLBin，也按启动参数告警。
        hidden_ps = is_hidden_powershell(cmdline or "")
        command_rule, hidden_rule, other_rule, sensitive_rule = \
            self._command_rule_context(cmdline)
        # 默认不扫描 System32，所以隐藏 PowerShell 的智能结论由行为回调直接发出；
        # 若调用方随后仍手工/别路触发 _on_process，避免重复事件。
        if hidden_ps and self._take_smart_delivery(pid, exe, cmdline):
            return
        smart = self._take_smart_hidden(pid, exe, cmdline) if hidden_ps else None
        # 智能层只为 cmd.ps_hidden 降误报；任何其它命令规则（编码/下载/删卷影/
        # 改防火墙/加管理员/证书解码等）仍必须告警，不能被隐藏窗口规则吞掉。
        smart_allowed = bool(
            smart is not None and smart.allow and hidden_rule is not None and other_rule is None
        )
        self._correlator.observe_process(
            pid, name, exe, cmdline,
            "" if smart_allowed else (command_rule.id if command_rule is not None else ""),
            "" if smart_allowed else (command_rule.label if command_rule is not None else ""),
            "" if smart_allowed else (command_rule.severity if command_rule is not None else ""),
        )
        if smart_allowed:
            self._emit(
                "process", "allowed", exe, "info",
                detail=f"智能判断放行隐藏 PowerShell：{'; '.join(smart.reasons[:3])}",
                pid=pid, name=name, rule="cmd.ps_hidden",
                command=str(cmdline or "")[:600],
                smart=smart.to_dict(), silent=True,
            )
        elif command_rule is not None:
            extra_smart = smart.to_dict() if smart is not None else None
            if extra_smart is not None and command_rule.id != "cmd.ps_hidden":
                extra_smart["overridden_by_rule"] = command_rule.id
            detail = f"命令行命中「{command_rule.label}」"
            if extra_smart is not None:
                detail += f"；智能评分 {extra_smart['score']}/10"
            self._emit("process", "observed", exe, command_rule.severity,
                       detail=detail, pid=pid, name=name, rule=command_rule.id,
                       command=str(cmdline or "")[:600], smart=extra_smart)
            self._correlator.observe_signal(
                "command", command_rule.id, pid=pid, exe=exe, name=name,
                detail=f"{command_rule.label}：{str(cmdline or '')[:300]}",
                severity=command_rule.severity)
            if command_rule.id in SENSITIVE_ACTION_RULES:
                with self._lock:
                    self._counts["sensitive_events"] += 1
                if self._maybe_block_sensitive_action(
                        command_rule, exe, pid, name, cmdline):
                    return
        elif hidden_ps and smart is not None and hidden_rule is not None:
            # match_command 可能被更高优先级的规则先命中；智能层仍要留下记录。
            self._emit(
                "process", "observed", exe, "high",
                detail=f"隐藏 PowerShell；智能评分 {smart.score}/10",
                pid=pid, name=name, rule="cmd.ps_hidden",
                command=str(cmdline or "")[:600], smart=smart.to_dict(),
            )
        if rule is not None:
            self._emit("process", "observed", exe, rule.severity or "info",
                       detail=f"命中进程规则「{rule.name}」", pid=pid, name=name,
                       rule=rule.id)
            return
        self._submit_scan(exe, "process", {"pid": pid, "name": name, "command": cmdline}, generation=generation)

    def _maybe_block_sensitive_action(self, command_rule: Any, exe: str, pid: int,
                                      name: str, cmdline: str) -> bool:
        """对高置信敏感动作的调用进程执行可选终止（仅 protect + block）。

        R3 在进程启动后由轮询/ETW 观察到命令行，不是执行前内核拦截；因此只
        终止仍存活的发起进程，并把 PID 复用/映像不一致视为失败而不误杀。默认
        ``sensitive_action=alert`` 时只记录事件；不会把 cmd.exe/powershell.exe
        等解释器加入 R0 永久阻止名单（否则会阻断所有后续正常脚本）。
        """
        if self.sensitive_action != "block" or self.mode != "protect":
            return False
        if not pid or psutil is None:
            self._emit(
                "process", "failed", exe, command_rule.severity,
                detail="敏感动作命中，但缺少 PID/psutil，未执行终止",
                pid=pid, name=name, rule=command_rule.id,
                command=str(cmdline or "")[:600])
            return False
        try:
            process = psutil.Process(int(pid))
            actual = os.path.normcase(os.path.abspath(process.exe()))
            expected = os.path.normcase(os.path.abspath(exe))
            if actual != expected:
                raise RuntimeError("进程映像与事件不一致（可能已退出或 PID 复用）")
            process.terminate()
        except Exception as exc:  # noqa: BLE001 - 进程可能已退出/权限不足
            self._emit(
                "process", "failed", exe, command_rule.severity,
                detail=f"敏感动作阻断失败：{type(exc).__name__}: {exc}",
                pid=pid, name=name, rule=command_rule.id,
                command=str(cmdline or "")[:600])
            return False
        with self._lock:
            self._counts["sensitive_blocked"] += 1
            self._counts["terminated"] += 1
        self._emit(
            "process", "blocked", exe, command_rule.severity,
            detail=(f"敏感动作「{command_rule.label}」已阻断："
                    "已终止发起进程（R3 观察后处置，不是执行前拦截）"),
            pid=pid, name=name, rule=command_rule.id,
            command=str(cmdline or "")[:600])
        return True

    # ------------------------------------------------------------ 系统目录冒牌程序
    def _submit_trust_check(self, exe: str, pid: int, name: str, cmdline: str = "") -> None:
        """系统目录映像的信任判定放到独立线程，避免签名/catalog 校验拖慢进程订阅。"""
        pool = self._trust_pool
        if pool is None or self._stop.is_set() or not pid:
            return
        try:
            pool.submit(self._check_process_trust, exe, int(pid), str(name or ""),
                        str(cmdline or "")[:600])
        except RuntimeError:  # 池已关闭（正在停止）
            return

    def _check_process_trust(self, exe: str, pid: int, name: str, cmdline: str = "") -> None:
        if self._stop.is_set():
            return
        trust = evaluate_caller(exe)
        if not trust.impostor:
            return
        key = winapi.norm_path(exe)
        now = time.monotonic()
        with self._lock:
            last = self._impostor_reported.get(key)
            if last is not None and now - last < 120.0:
                return
            self._impostor_reported[key] = now
            self._counts["impostor_events"] += 1
            if len(self._impostor_reported) > 1024:
                self._impostor_reported = {
                    item: stamp for item, stamp in self._impostor_reported.items()
                    if now - stamp < 120.0
                }
        technique = "T1036.005" if trust.renamed_from else "T1036"
        self._emit(
            "process", "observed", exe, "critical",
            detail=f"系统目录冒牌程序：{trust.reason}；已按不可信调用方处理",
            pid=pid, name=name, rule="behavior.system_dir_impostor",
            command=cmdline, technique=technique, trust=trust.level,
            trust_reason=trust.reason, signature=trust.signature,
            renamed_from=trust.renamed_from,
        )
        if trust.may_dispose:
            self._r0_block_image(exe)
        self._act_on_impostor(trust, pid, name, exe)

    def _act_on_impostor(self, trust: Any, pid: int, name: str, exe: str) -> None:
        """冒牌系统程序：仅 protect + 显式挂起/结束、且判定为不可信时处置。"""
        if (self.mode != "protect" or self.behavior_action not in ("suspend", "terminate")
                or not trust.may_dispose or psutil is None or not pid or pid <= 4):
            return
        try:
            process = psutil.Process(int(pid))
            current = os.path.normcase(os.path.abspath(process.exe()))
            expected = os.path.normcase(os.path.abspath(exe))
            if current != expected:      # PID 复用：镜像已经不是当初那一个
                return
            if self.behavior_action == "suspend":
                process.suspend()
                verb = "suspended"
            else:
                process.terminate()
                verb = "terminated"
        except Exception as exc:  # noqa: BLE001 - 进程可能已退出/权限不足
            self._emit("process", "failed", exe, "critical",
                       detail=f"冒牌系统程序处置失败：{type(exc).__name__}: {exc}",
                       pid=pid, name=name, rule="behavior.system_dir_impostor")
            return
        with self._lock:
            self._counts["suspended" if verb == "suspended" else "terminated"] += 1
        self._emit(
            "process", verb, exe, "critical",
            detail=(f"系统目录冒牌程序已{'挂起' if verb == 'suspended' else '结束'}"
                    f"（{trust.reason}）"),
            pid=pid, name=name, rule="behavior.system_dir_impostor",
            technique="T1036.005" if trust.renamed_from else "T1036",
        )

    def _start_api_defense(self) -> None:
        """主程序直连 DreamAVApiGuard 系统租户 + API 行为链主动防御。"""
        with self._api_defense_lock:
            if not self.api_defense or self._api_defense is not None:
                return
            try:
                from .api_defense import ApiDefenseManager

                policy = {
                    "enabled": True,
                    "mode": "protect" if self.mode == "protect" else "monitor",
                    "kernel_guard_enabled": bool(self.api_defense_kernel_guard),
                    "kernel_guard_mode": self.api_defense_mode,
                    "kernel_guard_anchor": True,
                    "kernel_guard_builtin_rules": True,
                    "kernel_guard_poll_interval": 0.2,
                }
                manager = ApiDefenseManager(
                    policy=policy, on_event=self._on_api_defense_event)
                with self._api_defense_lock:
                    self._api_defense = manager
                    self._api_defense_error = ""
                if self.api_defense_kernel_guard:
                    kernel_status = manager.start_kernel_guard()
                    if kernel_status.get("last_error"):
                        with self._api_defense_lock:
                            self._api_defense_error = str(kernel_status.get("last_error") or "")
            except Exception as exc:  # noqa: BLE001 - API 主动防御失败不能拖垮启动
                with self._api_defense_lock:
                    self._api_defense_error = f"{type(exc).__name__}: {exc}"
                self._note_error("API 主动防御", self._api_defense_error)

    def _stop_api_defense(self) -> None:
        with self._api_defense_lock:
            manager = self._api_defense
        if manager is None:
            return
        try:
            manager.stop_kernel_guard()
        except Exception as exc:  # noqa: BLE001 - 驱动可能已卸载
            self._note_error("API 主动防御内核租户释放", f"{type(exc).__name__}: {exc}")
        try:
            manager.stop_watcher()
        except Exception:  # noqa: BLE001
            pass
        with self._api_defense_lock:
            if self._api_defense is manager:
                self._api_defense = None

    def api_defense_status(self) -> dict[str, Any]:
        with self._api_defense_lock:
            manager = self._api_defense
            error = self._api_defense_error
        if manager is None:
            return {
                "enabled": bool(self.api_defense),
                "active": False,
                "kernel_guard": {
                    "tenant": "system", "owner_id": 0, "available": False,
                    "compatible": False, "owned": False, "running": False,
                    "conflict": "", "last_error": error,
                },
                "kernel_policy": {
                    "enabled": bool(self.api_defense_kernel_guard),
                    "mode": self.api_defense_mode,
                    "anchor": True, "builtin_rules": True,
                },
                "guard": {}, "stats": {}, "error": error,
            }
        try:
            result = manager.status()
        except Exception as exc:  # noqa: BLE001
            return {"enabled": bool(self.api_defense), "active": False,
                    "kernel_guard": {}, "kernel_policy": {}, "guard": {}, "stats": {},
                    "error": f"{type(exc).__name__}: {exc}"}
        result = dict(result)
        result["active"] = True
        if error and not result.get("error"):
            result["error"] = error
        return result

    def _on_api_defense_event(self, event: dict[str, Any]) -> None:
        """把 API 主动防御/内核拦截事件接入 Guard 统一审计与通知。"""
        if not isinstance(event, dict):
            return
        source = str(event.get("source") or "dreamav-api-guard")
        action = str(event.get("action") or "api_call")
        subject = event.get("subject") if isinstance(event.get("subject"), dict) else {}
        obj = event.get("object") if isinstance(event.get("object"), dict) else {}
        pid = int(subject.get("pid") or 0)
        image = str(subject.get("image") or "")
        api_name = str(event.get("api") or obj.get("api") or "")
        target = str(obj.get("target_display") or obj.get("target") or "")
        if not target:
            target = " → ".join(part for part in (image, api_name or str(event.get("event") or "")) if part)
        severity = str(event.get("severity") or "high")
        verdict = str(event.get("verdict") or (
            "malicious" if severity in ("high", "critical") else "suspicious"))
        detail_parts = [f"API主动防御[{source}] {action}"]
        if api_name:
            detail_parts.append(f"API={api_name}")
        if obj.get("operation_names"):
            detail_parts.append("操作=" + ",".join(str(item) for item in obj["operation_names"]))
        if obj.get("target"):
            detail_parts.append(f"目标={obj['target']}")
        if obj.get("rule_action"):
            detail_parts.append(f"驱动规则动作={obj['rule_action']}")
        if obj.get("blocked") is not None:
            detail_parts.append("内核已阻断" if obj.get("blocked") else
                                ("驱动将阻断" if obj.get("would_block") else "仅观测"))
        extra: dict[str, Any] = {
            "pid": pid, "image": image, "source": source,
            "api_guard_event_id": str(event.get("event_id") or ""),
            "api_defense": {
                "event_id": str(event.get("event_id") or ""),
                "source": source,
                "action": action,
                "severity": severity,
                "verdict": verdict,
                "labels": list(event.get("labels") or [])[:16],
            },
        }
        if isinstance(obj, dict) and obj.get("target_pid") is not None:
            extra["target_pid"] = int(obj.get("target_pid") or 0)
        if obj.get("rule_action"):
            extra["rule"] = "api_guard.kernel"
        self._emit("threat", action, target, verdict,
                   detail="；".join(detail_parts), **extra)

    def _on_threat_intel(self, hit: dict[str, Any]) -> None:
        """ETW-TI 跨进程操作告警；只告警，不做异步处置。

        TI 事件在操作完成后才到达，目标进程/线程可能已经退出；此处不提供
        suspend/terminate，避免把合法软件（调试器、备份、输入法等）误杀。
        """
        if self._stop.is_set():
            return
        hit = dict(hit)
        with self._api_defense_lock:
            api_defense = self._api_defense
        if api_defense is not None:
            try:
                api_defense.ingest_event(hit)
            except Exception as exc:  # noqa: BLE001 - API 行为链失败不能中断 TI 主链
                with self._api_defense_lock:
                    self._api_defense_error = f"ETW-TI 接入 API 行为链: {type(exc).__name__}: {exc}"
        calling_pid = int(hit.get("calling_pid") or 0)
        target_pid = int(hit.get("target_pid") or 0)
        if calling_pid and not hit.get("calling_process"):
            hit["calling_process"] = self._resolve_process_name(
                calling_pid, str(hit.get("calling_create_time") or ""))
        if target_pid and not hit.get("target_process"):
            hit["target_process"] = self._resolve_process_name(
                target_pid, str(hit.get("target_create_time") or ""))
        # 先交给行为关联引擎：命中复合链时只发一条高置信判定，
        # 不再为链上的每一步单独刷告警。
        if self._correlator.observe_ti(hit):
            return
        operation = str(hit.get("operation") or "unknown")
        key = (calling_pid, target_pid, operation)
        now = time.monotonic()
        # 同一调用方/目标/操作 5 秒内只报一次，避免内存扫描类操作刷屏。
        last = self._threat_recent.get(key)
        if last is not None and now - last < 5.0:
            return
        if len(self._threat_recent) > 2048:
            self._threat_recent = {
                item: stamp for item, stamp in self._threat_recent.items()
                if now - stamp < 30.0
            }
        self._threat_recent[key] = now
        with self._lock:
            # 全局速率限制：ETW-TI 打开全进程 VmLogging 后事件量可能很大，
            # 每分钟最多 60 条告警，其余计入 suppressed，防止刷屏/占满审计。
            self._threat_alert_times = [
                stamp for stamp in self._threat_alert_times if now - stamp < 60.0]
            if len(self._threat_alert_times) >= 60:
                self._threat_suppressed += 1
                suppressed = self._threat_suppressed
            else:
                suppressed = 0
                self._threat_alert_times.append(now)
                self._counts["threat_events"] += 1
        if suppressed:
            if suppressed == 1 or suppressed % 25 == 0:
                self._emit("threat", "overflow", "", "info",
                           detail=f"本次运行累计限流 {suppressed} 条 ETW-TI 单项事件",
                           source="etw-ti", suppressed_total=suppressed)
            return
        caller = hit.get("calling_process") or f"PID {calling_pid}"
        target = hit.get("target_process") or f"PID {target_pid}"
        detail = (f"ETW-TI：{hit.get('note') or operation}；"
                  f"{caller} → {target}（事件 {hit.get('event_id')}）")
        self._emit(
            "threat", "observed", "", str(hit.get("severity") or "high"),
            score=float(hit.get("score") or 0.0), detail=detail,
            pid=calling_pid, target_pid=target_pid, operation=operation,
            event_id=str(hit.get("event_id") or ""), source="etw-ti",
            calling_process=str(hit.get("calling_process") or ""),
            target_process=str(hit.get("target_process") or ""),
            calling_create_time=str(hit.get("calling_create_time") or ""),
            target_create_time=str(hit.get("target_create_time") or ""),
            confidence="observed-operation",
        )

    @staticmethod
    def _parse_ti_time(value: str) -> float | None:
        text = str(value or "").strip()
        if not text:
            return None
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None

    def _resolve_process_name(self, pid: int, create_time: str = "") -> str:
        """把 TI 的 PID 解析成进程名；用创建时间拒绝 PID 复用。"""
        if not pid or pid <= 0 or psutil is None:
            return ""
        now = time.monotonic()
        key = (int(pid), str(create_time or ""))
        cached = self._proc_name_cache.get(key)
        if cached is not None and now - cached[0] <= 30.0:
            return cached[1]
        name = ""
        try:
            process = psutil.Process(int(pid))
            expected = self._parse_ti_time(create_time)
            if expected is None or abs(process.create_time() - expected) <= 2.0:
                name = process.name()
        except Exception:  # noqa: BLE001 - 进程可能已退出/权限不足
            name = ""
        if len(self._proc_name_cache) > 2048:
            self._proc_name_cache = {
                item: value for item, value in self._proc_name_cache.items()
                if now - value[0] <= 30.0
            }
        self._proc_name_cache[key] = (now, name)
        return name

    def observe_external_signal(self, channel: str, signal: str, **payload: Any) -> bool:
        """供 AMSI、WESP 等外部安全源把遥测喂入主动防御场景关联引擎。"""
        if self._stop.is_set():
            return False
        try:
            return self._correlator.observe_signal(channel, signal, **payload)
        except Exception as exc:  # noqa: BLE001 - 外部遥测不能中断监控
            self._note_error("场景信号", f"{type(exc).__name__}: {exc}")
            return False

    def _on_correlation(self, hit: CorrelationHit) -> None:
        """复合行为/多阶段场景判定：先审计，再按显式策略决定是否处置调用方。"""
        if self._stop.is_set():
            return
        with self._lock:
            self._counts["correlation_events"] += 1
        if not hit.rule_id.startswith("scenario."):
            # 关联命中（LSASS 访问、注入链等）继续作为场景引擎的输入信号。
            self._correlator.observe_signal(
                "correlation", hit.rule_id, pid=hit.caller_pid,
                exe=hit.caller_path, name=hit.caller_name,
                create_time=hit.caller_create_time,
                detail=f"{hit.label}：{hit.detail}", severity=hit.severity)
        self._emit(
            "threat", "detected", "", hit.severity, score=hit.score,
            detail=hit.detail, pid=hit.caller_pid, target_pid=hit.target_pid,
            technique=hit.technique, correlation=hit.rule_id,
            source=hit.source or "correlator", steps=list(hit.steps),
            calling_process=hit.caller_name, target_process=hit.target_name,
            calling_create_time=hit.caller_create_time,
            target_create_time=hit.target_create_time,
        )
        if hit.rule_id.startswith(("corr.injection", "corr.lsass", "corr.thread", "corr.apc", "corr.ti_")):
            if hit.rule_id != "corr.injection_chain":
                return
            if not self._correlation_identity_matches(hit):
                self._emit("threat", "cancelled", "", "info",
                           detail="无法核对注入关联的源进程与目标进程身份，未自动处置",
                           pid=hit.caller_pid, target_pid=hit.target_pid,
                           correlation=hit.rule_id, source="correlator")
                return
        self._maybe_r0_block(hit)
        self._act_on_correlation(hit)

    def _correlation_identity_matches(self, hit: CorrelationHit) -> bool:
        if psutil is None or not hit.caller_pid or not hit.target_pid:
            return False
        try:
            for pid, stamp in ((hit.caller_pid, hit.caller_create_time),
                               (hit.target_pid, hit.target_create_time)):
                expected = self._parse_ti_time(stamp)
                if expected is None or abs(psutil.Process(pid).create_time() - expected) > 0.001:
                    return False
            return True
        except Exception:  # 进程已退出或无法读取身份
            return False

    def _maybe_r0_block(self, hit: CorrelationHit) -> None:
        """高置信判定 + 不可信调用方 → 交给 R0 阻止后续启动（与处置开关无关）。

        进程已退出时仍可按场景证据携带的 ``caller_path`` 拉黑映像，阻止攻击者
        再次启动同一恶意载荷。
        """
        if (not self.r0_block or self._r0_client is None
                or hit.severity not in ("critical", "high")):
            return
        exe = str(hit.caller_path or "").strip()
        if not exe:
            if not hit.caller_pid or hit.caller_pid <= 4 or psutil is None:
                return
            try:
                exe = psutil.Process(int(hit.caller_pid)).exe()
            except Exception:  # noqa: BLE001 - 进程已退出
                return
        if not exe:
            return
        if self._allow_target(exe):
            return
        if evaluate_caller(exe).may_dispose and (
                hit.rule_id != "corr.injection_chain" or self._correlation_identity_matches(hit)):
            self._r0_block_image(exe)

    def _act_on_correlation(self, hit: CorrelationHit) -> None:
        """仅在 protect + 显式 suspend/terminate 时处置调用方，默认只告警。

        是否处置按**文件身份**判定（``guard.trust``），不再对 ``%SystemRoot%``
        下的调用方一刀切放行：把样本复制进系统目录不会因此获得信任；系统目录
        内未通过 catalog/嵌入式签名校验、或改名伪装的可执行文件按不可信处置。
        """
        action = (self.scenario_action if hit.rule_id.startswith("scenario.")
                  else self.behavior_action)
        if (self.mode != "protect" or action not in ("suspend", "terminate")
                or not hit.caller_pid or hit.caller_pid <= 4 or psutil is None):
            return
        try:
            process = psutil.Process(int(hit.caller_pid))
            exe = process.exe()
            expected_time = self._parse_ti_time(hit.caller_create_time)
            if expected_time is not None and abs(process.create_time() - expected_time) > 2.0:
                self._emit("threat", "cancelled", exe, hit.severity,
                           detail="调用方 PID 已复用，跳过过期的注入关联处置",
                           pid=hit.caller_pid, correlation=hit.rule_id,
                           source="correlator", silent=True)
                return
        except Exception:  # noqa: BLE001
            return
        if self._allow_target(exe):
            return
        trust = evaluate_caller(exe)
        if not trust.may_dispose:
            self._emit(
                "threat", "observed", exe, hit.severity,
                detail=f"{hit.label}：调用方为{trust.label}（{trust.reason}），未自动处置",
                pid=hit.caller_pid, correlation=hit.rule_id, trust=trust.level,
                trust_reason=trust.reason, signature=trust.signature, silent=True)
            return
        if hit.rule_id == "corr.injection_chain" and not self._correlation_identity_matches(hit):
            return
        try:
            if action == "suspend":
                process.suspend()
                verb = "suspended"
            else:
                process.terminate()
                verb = "terminated"
        except Exception as exc:  # noqa: BLE001
            self._emit("threat", "failed", exe, hit.severity,
                       detail=f"关联处置失败：{type(exc).__name__}: {exc}",
                       pid=hit.caller_pid, correlation=hit.rule_id)
            return
        with self._lock:
            self._counts["suspended" if verb == "suspended" else "terminated"] += 1
        self._emit(
            "threat", verb, exe, hit.severity,
            detail=(f"关联判定「{hit.label}」，已{'挂起' if verb == 'suspended' else '结束'}"
                    f"调用方进程（{trust.label}：{trust.reason}）"),
            pid=hit.caller_pid, correlation=hit.rule_id, technique=hit.technique,
            trust=trust.level, trust_reason=trust.reason, signature=trust.signature,
        )

    def _process_callback_will_run(self, exe: str) -> bool:
        """预览 ProcessWatcher 在行为回调后是否还会调用 _on_process。"""
        if not self.watch_process or self._stop.is_set():
            return False
        if not self.include_system and is_under_windows(exe):
            # 默认跳过 System32 扫描；但行为链回调仍会看到 powershell.exe。
            return False
        if _within(exe, str(self.data_dir)):
            return False
        return True

    def _command_rule_context(
        self, cmdline: str
    ) -> tuple[Any, Any, Any, Any]:
        """返回 (展示/处置规则, cmd.ps_hidden, 其它规则, 敏感动作规则)。

        ``match_command`` 只返回第一条命中；这里检查全部命中，确保隐藏窗口的
        智能放行不会覆盖排在它后面的关键规则（如 cmd.security_service_disable、
        cmd.credential_hive_dump、cmd.localgroup_admin）。
        """
        matched = self.rules.match_commands(str(cmdline or ""))
        hidden_rule = next((item for item in matched if item.id == "cmd.ps_hidden"), None)
        other_rule = next((item for item in matched if item.id != "cmd.ps_hidden"), None)
        sensitive_rule = self.rules.match_sensitive_command(str(cmdline or ""))
        command_rule = sensitive_rule or other_rule or hidden_rule
        return command_rule, hidden_rule, other_rule, sensitive_rule

    def _warm_smart_trust(self, path: str) -> None:
        """后台预热 trust.evaluate 缓存；绝不在进程事件回调线程做签名/整文件哈希。"""
        if not path:
            return
        pool = self._smart_trust_pool
        if pool is None:
            return
        try:
            key = os.path.normcase(os.path.abspath(path))
        except Exception:
            key = str(path)
        with self._lock:
            if key in self._smart_trust_pending or len(self._smart_trust_pending) >= 64:
                return
            self._smart_trust_pending.add(key)

        def run() -> None:
            try:
                evaluate_caller(path)
            except Exception:
                pass
            finally:
                with self._lock:
                    self._smart_trust_pending.discard(key)

        try:
            pool.submit(run)
        except RuntimeError:
            with self._lock:
                self._smart_trust_pending.discard(key)

    def _remember_smart_hidden(self, exe: str, pid: int, name: str, cmdline: str,
                               parent_pid: int, parent_name: str) -> SmartDecision | None:
        """在行为回调里算隐藏 PowerShell 的智能分，并暂存给 _on_process 使用。

        回调线程只做快速路径判定，并从 trust 的内存缓存 ``peek`` 读取已有签名
        结论；缓存未命中时把 evaluate（WinVerifyTrust/整文件哈希）提交给独立
        后台线程预热，**不在回调里同步签名 I/O**。``_smart_hidden`` 同时保存
        (exe, cmdline) 摘要，消费时不一致就丢弃，避免 PID 复用/事件乱序把另一次
        正常命令的“放行”套到恶意命令上。
        """
        if not self.smart_hidden or not pid:
            return None
        if not is_hidden_powershell(cmdline or ""):
            return None
        parent_exe = ""
        if parent_pid and psutil is not None:
            try:
                parent_exe = str(psutil.Process(int(parent_pid)).exe())
            except Exception:
                parent_exe = ""
        process_trust = peek_caller_trust(exe)
        if process_trust is None:
            self._warm_smart_trust(exe)
        parent_trust = peek_caller_trust(parent_exe) if parent_exe else None
        if parent_exe:
            if parent_trust is None:
                self._warm_smart_trust(parent_exe)
        try:
            decision = judge_hidden_powershell(
                exe, cmdline, parent_pid=int(parent_pid),
                parent_name=parent_name, parent_exe=parent_exe,
                process_trust=process_trust, parent_trust=parent_trust,
            )
        except Exception:
            return None
        now = time.monotonic()
        digest = _smart_digest(exe, cmdline)
        with self._lock:
            self._smart_hidden[int(pid)] = (now, decision, digest)
            if len(self._smart_hidden) > 256:
                self._smart_hidden = {
                    key: value for key, value in self._smart_hidden.items()
                    if now - value[0] < 30.0
                }
        return decision

    def _take_smart_hidden(self, pid: int, exe: str = "",
                            cmdline: str = "") -> SmartDecision | None:
        if not pid:
            return None
        with self._lock:
            item = self._smart_hidden.pop(int(pid), None)
        if item is None:
            return None
        stamp, decision, digest = item
        if time.monotonic() - stamp > 30.0:
            return None
        if digest != _smart_digest(exe, cmdline):
            return None
        return decision

    def _mark_smart_delivery(self, exe: str, pid: int, cmdline: str) -> None:
        if not pid:
            return
        now = time.monotonic()
        with self._lock:
            self._smart_delivered[int(pid)] = (now, _smart_digest(exe, cmdline))
            if len(self._smart_delivered) > 256:
                self._smart_delivered = {
                    key: value for key, value in self._smart_delivered.items()
                    if now - value[0] < 30.0
                }

    def _take_smart_delivery(self, pid: int, exe: str, cmdline: str) -> bool:
        if not pid:
            return False
        with self._lock:
            item = self._smart_delivered.pop(int(pid), None)
        if item is None:
            return False
        stamp, digest = item
        return time.monotonic() - stamp <= 30.0 and digest == _smart_digest(exe, cmdline)

    def _emit_smart_hidden(self, exe: str, pid: int, name: str, cmdline: str,
                           smart: SmartDecision) -> None:
        """发出隐藏 PowerShell 的智能结论（用于默认不进入 _on_process 的系统映像）。"""
        command_rule, hidden_rule, other_rule, sensitive_rule = \
            self._command_rule_context(cmdline)
        smart_allowed = bool(
            smart.allow and hidden_rule is not None and other_rule is None
        )
        rule_id = command_rule.id if command_rule is not None else "cmd.ps_hidden"
        label = command_rule.label if command_rule is not None else "PowerShell 隐藏窗口执行"
        severity = command_rule.severity if command_rule is not None else "high"
        self._correlator.observe_process(
            pid, name, exe, cmdline,
            "" if smart_allowed else rule_id,
            "" if smart_allowed else label,
            "" if smart_allowed else severity,
        )
        if smart_allowed:
            self._emit(
                "process", "allowed", exe, "info",
                detail=f"智能判断放行隐藏 PowerShell：{'; '.join(smart.reasons[:3])}",
                pid=pid, name=name, rule="cmd.ps_hidden",
                command=str(cmdline or "")[:600],
                smart=smart.to_dict(), silent=True,
            )
            return
        extra_smart = smart.to_dict()
        if command_rule is not None and command_rule.id != "cmd.ps_hidden":
            extra_smart["overridden_by_rule"] = command_rule.id
        detail = (f"命令行命中「{label}」；智能评分 {extra_smart['score']}/10"
                  if command_rule is not None else
                  f"隐藏 PowerShell；智能评分 {extra_smart['score']}/10")
        self._emit("process", "observed", exe, severity, detail=detail,
                   pid=pid, name=name, rule=rule_id,
                   command=str(cmdline or "")[:600], smart=extra_smart)
        if command_rule is not None and command_rule.id in SENSITIVE_ACTION_RULES:
            with self._lock:
                self._counts["sensitive_events"] += 1
            self._maybe_block_sensitive_action(command_rule, exe, pid, name, cmdline)

    def _on_process_behavior(self, exe: str, pid: int, name: str, cmdline: str = "",
                             parent_pid: int = 0, parent_name: str = "") -> None:
        """进程父子链检测；System32 子进程也会到这里，不受扫描过滤影响。

        默认只发 ``process / observed`` 事件。显式配置 ``behavior_action`` 为
        ``suspend``/``terminate`` 且处于 ``protect`` 模式时，才按同一处置语义
        挂起/结束子进程；命中的是子进程，不是父进程。
        """
        if self._stop.is_set():
            return
        smart = self._remember_smart_hidden(
            exe, pid, name, cmdline, parent_pid, parent_name)
        if (smart is not None and self.smart_hidden
                and not self._process_callback_will_run(exe)):
            # 默认 Guard 不扫描 System32；若不在行为回调里发，系统 powershell.exe
            # 的隐藏执行永远到不了 _on_process，智能判断等于只对复制到用户目录的
            # 解释器生效。先消费已算好的结论并发事件，再登记“已交付”防御重复。
            taken = self._take_smart_hidden(pid, exe, cmdline)
            if taken is not None:
                self._mark_smart_delivery(exe, pid, cmdline)
                self._emit_smart_hidden(exe, pid, name, cmdline, taken)
        if not self.behavior_rules:
            return
        hits = match_process_behaviors(parent_name, name, child_path=exe)
        if not hits:
            return
        trusted = self._allow_target(exe)
        acted = False
        for hit in hits:
            with self._lock:
                self._counts["behavior_events"] += 1
            self._correlator.observe_lineage(
                int(pid), parent_name, name, hit.id, hit.label, hit.severity)
            detail = (f"攻击链：{parent_name or '未知父进程'} → {name or exe}；"
                      f"{hit.note}")
            self._emit(
                "process", "observed", exe, hit.severity, detail=detail,
                pid=pid, name=name, parent_pid=parent_pid, parent=parent_name,
                rule=hit.id, category=hit.category,
                command=str(cmdline or "")[:600],
                trusted=bool(trusted),
            )
            self._correlator.observe_signal(
                "behavior", hit.id, pid=pid, exe=exe, name=name,
                detail=f"{parent_name or '未知父进程'} → {name or Path(exe).name}：{hit.label}",
                severity=hit.severity)
            if (acted or trusted is not None or self.mode != "protect"
                    or self.behavior_action not in ("suspend", "terminate")
                    or not pid or psutil is None):
                continue
            try:
                process = psutil.Process(int(pid))
                if self.behavior_action == "suspend":
                    process.suspend()
                    verb = "suspended"
                else:
                    process.terminate()
                    verb = "terminated"
            except Exception as exc:  # noqa: BLE001 - 进程可能已退出/权限不足
                self._emit("process", "failed", exe, hit.severity,
                           detail=f"行为链处置失败：{type(exc).__name__}: {exc}",
                           pid=pid, name=name, rule=hit.id, parent_pid=parent_pid)
                continue
            acted = True
            with self._lock:
                self._counts["suspended" if verb == "suspended" else "terminated"] += 1
            self._emit("process", verb, exe, hit.severity,
                       detail=f"行为链命中「{hit.label}」，已{'挂起' if verb == 'suspended' else '结束'}子进程",
                       pid=pid, name=name, rule=hit.id, parent_pid=parent_pid,
                       parent=parent_name, command=str(cmdline or "")[:600])

    def _prompt_process_rule(self, exe: str, pid: int, name: str, rule: Rule) -> bool:
        """进程规则（挂起/终止）的询问路径；避免静默杀进程，超时默认放行。"""
        manager = self._prompts
        if manager is None or not pid or psutil is None:
            return False
        action = rule.action
        label = "挂起进程" if action == "suspend" else "终止进程"
        try:
            original_process = psutil.Process(int(pid))
            create_time = original_process.create_time()
            if os.path.normcase(original_process.exe()) != os.path.normcase(exe):
                return False
        except Exception:
            return False
        key = hashlib.sha256(f"process-rule|{rule.id}|{pid}|{create_time}|{exe}".encode(
            "utf-8", "replace")).hexdigest()
        generation = self.rules.snapshot[0]

        def decide(decision: str, remember: bool) -> None:
            with self._reconfig_lock:
                current = self.rules.find_rule(rule.id)
                if (current is None or not current.enabled
                        or generation != self.rules.snapshot[0] or not self.running):
                    self._emit("process", "cancelled", exe, rule.severity or "high",
                               detail="规则或守卫状态已变化，未执行旧询问决定", pid=pid, name=name)
                    return
                if decision == "allow":
                    self._emit("process", "allowed", exe, "info",
                               detail="用户选择放行（进程规则询问）", pid=pid, name=name,
                               rule=rule.id, layer="prompt")
                    if remember and manager.remember(key, decision):
                        self._emit("prompt", "remembered", exe, "info",
                                   detail="已记住此进程规则的处置选择", decision=decision)
                    return
                try:
                    process = psutil.Process(int(pid))
                    if process.create_time() != create_time or not process.is_running():
                        self._emit("process", "cancelled", exe, "info",
                                   detail="原进程已退出或 PID 已复用，未执行询问决定",
                                   pid=pid, name=name, rule=rule.id, layer="prompt")
                        return
                    if decision == "suspend":
                        process.suspend()
                    else:
                        process.terminate()
                except Exception as exc:  # noqa: BLE001 - 进程可能已退出/权限不足
                    self._emit("process", "failed", exe, rule.severity or "high",
                               detail=f"进程处置失败：{type(exc).__name__}: {exc}",
                               pid=pid, name=name, rule=rule.id, layer="prompt")
                    return
                verb = "suspended" if decision == "suspend" else "terminated"
                with self._lock:
                    self._counts["suspended" if decision == "suspend" else "terminated"] += 1
                self._emit("process", verb, exe, rule.severity or "high",
                           detail=f"用户确认后已{label}", pid=pid, name=name,
                           rule=rule.id, layer="prompt")
                if remember:
                    manager.remember(key, decision)

        try:
            result = manager.ask(
                kind="process", title=f"进程规则「{rule.name}」命中", subject=exe,
                options=[{"action": action, "label": label},
                         {"action": "allow", "label": "放行"}],
                default="allow", on_decide=decide,
                detail=f"进程规则要求{label}（{rule.pattern}）；超时默认放行",
                remember_key=key, coalesce_key=(str(generation), key), rule_id=rule.id)
        except Exception as exc:  # noqa: BLE001 - 询问失败不能中断监控
            self._note_error("进程规则询问", f"{type(exc).__name__}: {exc}")
            return False
        status = result.get("status")
        if status == "pending":
            self._emit("process", "ask", exe, rule.severity or "high",
                       detail=f"进程规则「{rule.name}」命中，等待用户决定是否{label}",
                       pid=pid, name=name, rule=rule.id, layer="prompt",
                       prompt_id=result.get("id", ""))
            return True
        if status in ("remembered", "coalesced"):
            return True
        if status == "full":
            self._emit("process", "observed", exe, rule.severity or "high",
                       detail="询问队列已满，只记录进程规则命中，未处置",
                       pid=pid, name=name, rule=rule.id, layer="prompt")
            return True
        self._emit("process", "observed", exe, rule.severity or "high",
                   detail=f"进程规则询问未提交（{status or 'unknown'}），只记录命中",
                   pid=pid, name=name, rule=rule.id, layer="prompt")
        return True

    # ------------------------------------------------------------ 扫描结果
    def scan_external_file(self, path: str | Path, source: str = "wesp") -> bool:
        try:
            path = winapi.safe_file_path(path)
        except OSError:
            return False
        return self._submit_scan(path, "file", {"source": source, "external": True})

    def _on_scan_result(self, task: ScanTask, result: ScanResult) -> None:
        with self._reconfig_lock:
            if self._stop.is_set() or not self._should_scan(task):
                return
            with self._lock:
                self._counts["scanned"] += 1
                if result.verdict is Verdict.MALICIOUS:
                    self._counts["malicious"] += 1
                elif result.verdict is Verdict.SUSPICIOUS:
                    self._counts["suspicious"] += 1
            kind, path, extra = task.kind, task.path, task.extra
            event_kind = {"startup": "autostart", "baseline": "file", "overflow": "file"}.get(kind, kind)
            allow_rule = (self._allow_target(path)
                          if kind in ("process", "autostart", "startup", "service", "task")
                          else self._allow_file(path))
            event_extra = self._safe_extra(extra)
            if kind == "overflow":
                event_extra["source"] = "overflow_rescan"
            if allow_rule is not None:
                self._emit(event_kind, "allowed", path, "info",
                           detail=f"用户信任规则「{allow_rule.name}」", rule=allow_rule.id,
                           silent=True, **event_extra)
                return
            if result.verdict is Verdict.ERROR:
                self._emit(event_kind, "error", path, "error",
                           detail=f"扫描失败：{result.error or '未知错误'}",
                           sha256=result.sha256, **event_extra)
                return
            if result.verdict is Verdict.MALICIOUS:
                self._correlator.observe_signal(
                    "file", "malicious",
                    exe=path if kind == "process" else "", path=path,
                    detail=f"{kind} 扫描判恶意：{'; '.join(str(x) for x in result.reasons[:2])}",
                    severity="critical")
            if result.verdict is Verdict.CLEAN:
                if kind == "process":
                    self._emit(event_kind, "observed", path, result.verdict.value,
                               score=result.score, sha256=result.sha256,
                               detail=extra.get("name", ""), **event_extra)
                return
            details = list(result.reasons[:3])
            if extra.get("entry"):
                details.append(str(extra["entry"].get("command") or ""))
            action, prompt_id = "observed", ""
            if result.verdict is Verdict.MALICIOUS and kind in ("service", "task"):
                details.insert(0, "只告警：无法将按名称删除绑定到已扫描的配置对象")
            if result.verdict is Verdict.MALICIOUS and self._can_act_on_scan(task):
                decision = self._request_malware_action(task, result)
                status = decision["status"]
                if status == "execute":
                    self._apply_action(task, result, decision["action"])
                    return
                if status in ("remembered", "coalesced"):
                    return
                if status == "pending":
                    action, prompt_id = "ask", decision["id"]
                elif status == "full":
                    details.insert(0, "询问队列已满，只告警，未执行默认动作")
                else:
                    details.insert(0, "未提交处置，只告警")
            self._emit(event_kind, action, path, result.verdict.value,
                       score=result.score, sha256=result.sha256,
                       detail="；".join(item for item in details if item),
                       prompt_id=prompt_id, **event_extra)

    def _can_act_on_scan(self, task: ScanTask) -> bool:
        kind, path = task.kind, task.path
        if (self.mode != "protect" or kind not in ("file", "startup", "autostart")
                or self._subscription_generation != task.generation or self._policy_sync_error
                or task.file_identity is None or task.parent_identity is None or not self._should_scan(task)):
            return False
        file_rule = self.rules.match_file_rule(path)
        if file_rule is not None and (
                file_rule.action != "quarantine" or file_rule.resolved_layer() == "trust"):
            return False
        return kind == "file" or self._allow_process(path) is None

    def _on_scan_missing(self, task: ScanTask) -> None:
        with self._reconfig_lock:
            if task.kind == "process" and self._should_scan(task):
                self._emit("process", "observed", task.extra.get("name", ""), "unknown",
                           detail=f"进程映像已不可用，未及扫描：{task.extra.get('name', '')}",
                           pid=task.extra.get("pid"), name=task.extra.get("name", ""))

    def _on_scan_error(self, scope: str, message: str) -> None:
        self._note_error(f"扫描({scope})", message)

    def _on_prompt_event(self, name: str, payload: dict[str, Any]) -> None:
        prompt = payload.get("prompt", payload)
        decision = payload.get("decision", "")
        error = payload.get("error", "")
        title = prompt.get("title", "")
        self._emit("prompt", name, prompt.get("subject", ""), "error" if error else "info",
                   detail=error or (f"{title} → {decision}（已提交）" if decision else title),
                   prompt_id=prompt.get("id", ""), decision=decision,
                   remember_requested=payload.get("remember_requested"))

    def _request_malware_action(self, task: ScanTask, result: ScanResult) -> dict[str, Any]:
        options = self._action_options(task.kind)
        default = options[0]["action"]
        manager = self._prompts
        if not self.ask or manager is None:
            return {"status": "execute", "action": default}
        key = self._remember_key(task, result)

        def decide(action: str, remember: bool) -> None:
            with self._reconfig_lock:
                status = self._apply_action(task, result, action)
                if remember and status in ("allowed", "quarantined", "removed") and manager.remember(key, action):
                    self._emit("prompt", "remembered", task.path, "info", detail="已记住此对象的处置选择",
                               decision=action, policy_generation=task.generation)

        return manager.ask(
            kind=task.kind, title=self._prompt_title(task.kind), subject=task.path,
            options=options, default=default, on_decide=decide,
            detail="；".join(result.reasons[:4]), remember_key=key,
            coalesce_key=(str(task.generation), key), rule_id=task.extra.get("rule") or "",
        )

    @staticmethod
    def _action_options(kind: str) -> list[dict[str, str]]:
        if kind == "autostart":
            return [{"action": "remove", "label": "移除自启动"},
                    {"action": "allow", "label": "放行"}]
        return [{"action": "quarantine", "label": "隔离文件"},
                {"action": "allow", "label": "放行"}]

    @staticmethod
    def _prompt_title(kind: str) -> str:
        return {"process": "发现恶意进程", "autostart": "发现恶意自启动项",
                "startup": "启动目录发现恶意程序", "service": "发现恶意服务/驱动",
                "task": "发现恶意计划任务"}.get(kind, "发现恶意文件")

    def _remember_key(self, task: ScanTask, result: ScanResult) -> str:
        policy = self.rules.snapshot[1]
        policy_key = hashlib.sha256(repr((policy.rules, policy.protected, sorted(policy.disabled))).encode()).hexdigest()
        subject = (policy_key, task.subject, task.parent_identity, task.file_identity, result.sha256)
        return hashlib.sha256(json.dumps(subject, separators=(",", ":")).encode("ascii")).hexdigest()

    def _apply_action(self, task: ScanTask, result: ScanResult, action: str) -> str:
        with self._reconfig_lock:
            if result.verdict is not Verdict.MALICIOUS or not result.sha256 or not self._can_act_on_scan(task):
                event_kind = "autostart" if task.kind == "startup" else task.kind
                self._emit(event_kind, "cancelled", task.path, result.verdict.value,
                           score=result.score, sha256=result.sha256, policy_generation=task.generation,
                           detail="扫描结果不再符合当前处置规则，未执行旧决定",
                           **self._safe_extra(task.extra))
                return "cancelled"
            if action not in ("allow", self._action_options(task.kind)[0]["action"]):
                return "cancelled"
            return self._perform_scan_action(task, result, action)

    def _perform_scan_action(self, task: ScanTask, result: ScanResult, action: str) -> str:
        kind, path, extra = task.kind, task.path, task.extra
        event_kind = "autostart" if kind in ("startup", "autostart") else kind
        if action == "quarantine":
            status, detail = quarantine_file(self.quarantine, path, result, max_bytes=self.max_file_bytes,
                                             parent_identity=task.parent_identity, file_identity=task.file_identity,
                                             authorize_write=self._authorize_write)
            detail = detail or "已隔离"
        else:
            try:
                source = winapi.safe_file_path(path)
                root = Path(extra["watch_root"]) if "watch_root" in extra else source.parent
                with winapi.pinned_parent(source, root, extra.get("root_identity")) as parent:
                    if parent.identity != task.parent_identity:
                        raise OSError("文件父目录已更换，未执行决定")
                    with winapi.checked_file(parent, source.name) as (handle, info):
                        if info.identity != task.file_identity or info.size != result.size:
                            raise OSError("文件对象或大小已变化，未执行决定")
                        data = winapi.read_open_file(handle, info.size)
                        if len(data) != info.size or hashlib.sha256(data).hexdigest() != result.sha256:
                            raise OSError("文件内容已变化，未执行决定")
                        if self._stop.is_set():
                            return "cancelled"
                        if kind == "autostart" and extra.get("entry", {}).get("kind") == "reg":
                            entry = extra["entry"]
                            expected = (entry["value_type"], entry["command"])
                            if action == "remove":
                                try:
                                    ok, error = winapi.restore_reg_value(
                                        entry["key"], entry["name"], expected, None,
                                        authorize_write=self._authorize_write)
                                except winapi.WriteCancelled as exc:
                                    status, detail = "cancelled", str(exc)
                                else:
                                    status, detail = ("removed", f"已移除自启动项 {entry['name']}") if ok else (
                                        "failed", f"移除失败：{error}")
                            else:
                                current = winapi.read_reg_values(entry["key"], [entry["name"]], strict=True)
                                if current.get(entry["name"]) != expected:
                                    raise OSError("自启动项已变化，未执行决定")
                                status, detail = "allowed", "用户选择放行"
                        else:
                            status, detail = "allowed", "用户选择放行"
            except (OSError, ValueError) as exc:
                status, detail = "failed", str(exc)
        with self._lock:
            if status in ("quarantined", "removed"):
                self._counts[status] += 1
            elif status in ("failed", "partial"):
                self._counts["errors"] += 1
        self._emit(event_kind, status, path, result.verdict.value, score=result.score, sha256=result.sha256,
                   detail=detail, policy_generation=task.generation, **self._safe_extra(extra))
        return status

    @staticmethod
    def _safe_extra(extra: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in extra.items():
            if key in ("entry", "pid", "name", "service", "task", "command",
                       "arguments", "image", "field", "source"):
                out[key] = value
        return out

    # ------------------------------------------------------------ 自启动基线
    def _baseline_autostart(self) -> None:
        with self._reconfig_lock:
            generation = self.rules.snapshot[0]
            targets = self._registry_targets()
        count = 0
        for target in targets:
            if target.kind != "autostart":
                continue
            values = winapi.read_reg_values(target.key, None)
            for name, (vtype, value) in values.items():
                if count >= AUTOSTART_BASELINE_LIMIT:
                    return
                command = str(value) if isinstance(value, str) else ""
                path = parse_autostart_command(command)
                if not path or not os.path.isfile(path):
                    continue
                if winapi.norm_path(path).startswith(
                        winapi.norm_path(os.environ.get("SystemRoot") or r"C:\Windows") + "\\"):
                    continue
                entry = {"kind": "reg", "hive": target.key.split("\\", 1)[0], "key": target.key,
                         "name": name, "value_type": vtype, "command": command}
                if self._submit_scan(path, "autostart", {"entry": entry, "baseline": True}, generation=generation):
                    count += 1
        for directory in _startup_dirs():
            try:
                entries = list(os.scandir(directory))
            except OSError:
                continue
            for entry in entries:
                if count >= AUTOSTART_BASELINE_LIMIT:
                    return
                try:
                    if not entry.is_file() or _ext(entry.path) not in EXECUTABLE_EXT:
                        continue
                except OSError:
                    continue
                if self._submit_scan(entry.path, "startup", {
                    "entry": {"kind": "startup_file", "name": entry.name, "command": entry.path},
                    "baseline": True,
                }, generation=generation):
                    count += 1

    # ------------------------------------------------------------ 看门狗
    def _watchdog_loop(self) -> None:
        last_health = last_verify = last_exe_verify = last_self_verify = last_r0_self_guard = 0.0
        while not self._stop.wait(1.0):
            now = time.monotonic()
            with self._reconfig_lock:
                if self._stop.is_set():
                    return
                if now - last_health >= 5.0:
                    last_health = now
                    try:
                        if self._subscription_generation != self.rules.snapshot[0] or self._policy_sync_error:
                            self._configure_subscriptions()
                        else:
                            if self._file_watcher is not None:
                                self._file_watcher.health_check()
                            self._registry_watcher.configure(self._reg_specs)
                        for watch_id in tuple(self._reg_snapshot_errors):
                            self._on_registry_change(self._reg_specs[watch_id])
                    except Exception as exc:
                        self._policy_sync_error = str(exc)
                        self._note_error("监控健康检查", str(exc))
                if now - last_verify >= 10.0:
                    last_verify = now
                    self._report_policy_source(self.rules.verify_source())
                    self._verify_protected_files(small=True)
                if now - last_exe_verify >= 300.0:
                    last_exe_verify = now
                    self._verify_protected_files(small=False)
                if self.self_protection and now - last_self_verify >= self.self_protection_interval:
                    last_self_verify = now
                    try:
                        self._verify_self_protection()
                    except Exception as exc:  # noqa: BLE001 - 自保护校验失败不能拖垮监控
                        self._note_error("自我保护校验", f"{type(exc).__name__}: {exc}")
                if (self._r0_client is not None
                        and now - last_r0_self_guard >= self.self_guard_interval):
                    last_r0_self_guard = now
                    try:
                        self._verify_r0_self_protection()
                    except Exception as exc:  # noqa: BLE001 - 驱动可能被卸载/重启
                        self._note_error("R0 自保护复核", f"{type(exc).__name__}: {exc}")

    def _verify_protected_files(self, *, small: bool) -> None:
        for target in self.vault.targets:
            if self._stop.is_set():
                return
            if target.kind != "file" or self._is_policy_file(target.path):
                continue
            entry = self.vault.entry_for(target.path)
            if entry is None or not entry.exists:
                continue
            quick = entry.size <= 8 * 1024 * 1024 and (target.category != "自我保护" or target.action == "restore")
            if quick != small:
                continue
            key = winapi.norm_path(target.path)
            reason = self.vault.verify_target(target)
            if not reason:
                self._reported_tamper.pop(key, None)
                continue
            kind = "self" if target.category == "自我保护" else "file"
            if self._auto_file_action(target):
                result, detail = self.vault.restore_result(target.path, target, authorize_write=self._authorize_write)
                if result == "cancelled":
                    return
                if result == "restored":
                    self._reported_tamper.pop(key, None)
                    with self._lock:
                        self._counts["restored"] += 1
                elif result == "unchanged" or self._reported_tamper.get(key) == detail:
                    continue
                else:
                    self._reported_tamper[key] = detail
                self._emit(kind, result, target.path, "high" if result == "restored" else "error",
                           detail=f"周期校验异常（{reason}）：{detail}", rule=target.rule_id)
            elif self._reported_tamper.get(key) != reason:
                self._reported_tamper[key] = reason
                self._emit(kind, "observed", target.path, target.severity,
                           detail=f"周期校验异常（{reason}），未自动处置", rule=target.rule_id)

    # ------------------------------------------------------------ 声明式自保护
    def _prepare_self_protection(self) -> None:
        """建立/加载 protect_dirs & protect_keys 基线，并处置启动时发现的问题。"""
        issues = self._self_monitor.initialize()
        for issue in issues:
            if self._stop.is_set():
                return
            self._report_self_issue(issue)

    def _verify_self_protection(self) -> list[dict[str, Any]]:
        """周期校验；返回本轮问题列表（便于测试/状态展示）。"""
        if not self.self_protection or self._stop.is_set():
            return []
        issues = self._self_monitor.check()
        for issue in issues:
            if self._stop.is_set():
                break
            self._report_self_issue(issue)
        return issues

    def _self_restore_allowed(self) -> bool:
        return bool(self.self_protection and self.mode == "protect"
                    and self.hardening == "restore" and not self._stop.is_set())

    def _self_vault_target(self, path: str) -> Any:
        """找到能覆盖该路径、且授权还原的 vault 目标。"""
        for target in self.vault.targets_for(path):
            if target.action != "restore":
                continue
            if target.kind == "file":
                entry = self.vault.entry_for(path)
                if entry is not None and entry.exists and entry.backup:
                    return target
            elif self.vault.has_directory_member(target, path):
                return target
        return None

    def _report_self_issue(self, issue: dict[str, Any]) -> None:
        key = str(issue.get("id") or "")
        reason = str(issue.get("reason") or "校验失败")
        path = str(issue.get("path") or "")
        severity = str(issue.get("severity") or "high")
        source = str(issue.get("source") or "config")
        if not key or not path:
            return
        if issue.get("kind") == "registry":
            if self._self_reported.get(key) == reason:
                return
            self._self_reported[key] = reason
            self._emit("self_protection", "observed", path, severity,
                       detail=f"自我完整性校验异常（{reason}）：{path}",
                       rule="self_protection.key", registry_key=issue.get("key"),
                       value=issue.get("value"), source=source)
            return
        if self._self_reported.get(key) == reason:
            return
        target = self._self_vault_target(path) if self._self_restore_allowed() else None
        if target is not None:
            result, detail = self.vault.restore_result(
                path, target, authorize_write=self._authorize_write)
            if result == "cancelled":
                return
            if result == "restored":
                self._self_reported.pop(key, None)
                self._self_monitor.refresh(issue)
                with self._lock:
                    self._counts["restored"] += 1
                self._emit("self_protection", "restored", path, "info",
                           detail=f"自我完整性校验异常（{reason}）：{detail}",
                           rule=target.rule_id, source=source)
                return
            if result == "unchanged":
                self._self_reported.pop(key, None)
                self._self_monitor.refresh(issue)
                return
            self._self_reported[key] = reason
            self._emit("self_protection", "failed", path, severity,
                       detail=f"自我完整性校验异常（{reason}）：恢复失败：{detail}",
                       rule=target.rule_id, source=source)
            return
        self._self_reported[key] = reason
        if not self._self_restore_allowed():
            why = "加固策略不是 restore 或当前为监控模式"
        else:
            why = "保护库里没有该对象的可用备份"
        self._emit("self_protection", "observed", path, severity,
                   detail=f"自我完整性校验异常（{reason}），未自动恢复：{why}；"
                          "R3 没有内核拦截，无法在删除/改写前阻止",
                   rule="self_protection.manifest", source=source)

    # ------------------------------------------------------------ 回调错误
    def _on_watcher_error(self, path: str, message: str) -> None:
        self._note_error(f"文件订阅 {path}", message)

    def _on_registry_watch_error(self, watch_id: str, message: str) -> None:
        self._note_error(f"注册表订阅 {watch_id}", message)

    def _note_error(self, scope: str, message: str) -> None:
        self._last_error = f"{scope}: {message}"
        self._emit("system", "error", "", "error", detail=f"{scope}: {message}")

    # ------------------------------------------------------------ 事件/工具
    def record_external_event(self, kind: str, action: str, path: str = "",
                              verdict: str = "info", score: float = 0.0,
                              detail: str = "", **extra: Any) -> dict[str, Any]:
        """记录来自 WESP 等外部后端的只读事件；不自动处置。"""
        with self._lock:
            if kind == "process":
                self._counts["process_events"] += 1
        return self._emit(kind, action, path, verdict, score, detail, **extra)

    def _emit(self, kind: str, action: str, path: str = "", verdict: str = "info",
              score: float = 0.0, detail: str = "", **extra: Any) -> dict[str, Any]:
        event: dict[str, Any] = {
            "kind": str(kind), "action": str(action), "path": str(path or ""),
            "verdict": str(verdict or "info"), "score": float(score or 0.0),
            "detail": str(detail or ""), "mode": self.mode,
        }
        for key, value in extra.items():
            if value is None or key in ("silent",):
                continue
            if key not in event:
                try:
                    json_ok = isinstance(value, (str, int, float, bool, list, dict)) or value is None
                except Exception:
                    json_ok = False
                event[key] = value if json_ok else str(value)
        with self._lock:
            self._counts["events"] += 0 if extra.get("silent") else 1
        return self.audit.emit(event, mode=self.mode, persist=not bool(extra.get("silent")))

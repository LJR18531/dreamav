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
from .adaptive import AdaptiveDefenseEngine, AdaptivePolicy, tier_severity
from .ai_assistant import GuardAiAssistant, normalize_settings_changes
from .audit import AuditLog
from .behavior import BEHAVIOR_RULES, match_process_behaviors
from .behavior_graph import BehaviorGraph
from .containment import ContainmentLedger
from .correlator import BehaviorCorrelator, CorrelationHit
from .driver_passport import DriverPassport, PassportPolicy
from .event_budget import EventBudget
from .evidence_confirm import EvidenceConfirmation
from .policy_snapshot import PolicySnapshotStore, compile_policy_snapshot
from .rule_studio import BehaviorRuleStudio, MAX_SIMULATE_EVENTS
from .self_attest import SelfProtectionAttestor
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
    repair_infected_file,
)
from .rules import RegTarget, Rule, RuleSet, SENSITIVE_ACTION_RULES, match_file_pattern, norm_pattern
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
# 同一进程（PID+创建时间）同一检测器弹窗处置后，在该静默窗口内不重复弹窗（仍审计）。
_API_PROMPT_QUIET_S = 30.0
AUTOSTART_BASELINE_LIMIT = 30
EXECUTABLE_EXT = {".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1",
                  ".vbs", ".js", ".jse", ".wsf", ".hta", ".lnk", ".msi", ".jar"}
# 落地在下载/临时/启动/桌面/公共/AppData 等高风险目录的可执行文件优先扫描，
# 在勒索/批量投放风暴中先于普通文档扫描任务抢占判定窗口。
URGENT_SCAN_PRIORITY = 2
URGENT_SCAN_TOKENS = (
    "\\downloads\\", "\\temp\\", "\\tmp\\", "\\startup\\", "\\desktop\\",
    "\\users\\public\\", "\\appdata\\local\\", "\\appdata\\roaming\\",
)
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


def _file_rule_watch_root(pattern: str) -> str | None:
    """Return an existing local directory root to watch for a file rule.

    Rules may target files outside the default real-time scan directories; the
    Rust watcher can only pre-filter paths under its configured roots. Exact
    paths watch their parent (or itself when it is a directory), wildcard
    patterns watch the deepest existing directory before the first wildcard.
    UNC/remote paths and drive roots are skipped (drive-root watching is banned
    for performance, remote paths must not trigger blocking SMB probing).
    """
    try:
        pat = norm_pattern(pattern)
    except Exception:  # noqa: BLE001
        return None
    if not pat or pat.startswith("\\\\"):
        return None
    wildcard = min((pat.find(ch) for ch in "*?[]" if ch in pat), default=-1)
    if wildcard >= 0:
        base = pat[:wildcard]
        candidate = base.rstrip("\\") if base.endswith("\\") else os.path.dirname(base)
    else:
        candidate = pat if os.path.isdir(pat) else os.path.dirname(pat)
    probe = candidate
    while probe and not os.path.isdir(probe):
        parent = os.path.dirname(probe)
        if parent == probe:
            return None
        probe = parent
    if not probe or not os.path.splitdrive(probe)[1].strip("\\/"):
        return None
    try:
        return os.path.abspath(probe)
    except OSError:
        return None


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


def _urgent_scan_priority(path: str, extra: dict[str, Any] | None = None) -> int | None:
    """高风险目录/下载来源新落地可执行文件返回提权优先级，否则 None。"""
    data = extra or {}
    if data.get("scan_priority") is not None:
        return None
    if not path or _ext(path) not in EXECUTABLE_EXT:
        return None
    source = str(data.get("heuristic_source") or "").strip().lower()
    if source in ("download", "usb", "web"):
        return URGENT_SCAN_PRIORITY
    norm = "\\" + str(path).replace("/", "\\").lower().lstrip("\\")
    if any(token in norm for token in URGENT_SCAN_TOKENS):
        return URGENT_SCAN_PRIORITY
    return None


# 保留模块级别名，兼容旧测试/诊断代码；新逻辑统一调用 is_hidden_powershell()。
_HIDDEN_PS_RE = re.compile(HIDDEN_POWERSHELL_PATTERN, re.IGNORECASE)


def _smart_digest(exe: str, cmdline: str) -> str:
    """PID 复用/乱序防护：智能结论只绑定到同一映像与完整命令行。"""
    return hashlib.sha256(
        (str(exe or "") + "\0" + str(cmdline or "")).encode("utf-8", "replace")
    ).hexdigest()


def _digest_hex_list(items: Any) -> list[str]:
    """把 SHA-256 摘要列表归一化为 64 位小写十六进制字符串。

    ``driver_blocklist.hashes()`` 返回 32 字节原始摘要（bytes），而驱动控制策略同步
    里是十六进制字符串；统一在此转换，避免 ``str(bytes)`` 产生非十六进制文本被
    ``bytes.fromhex`` 静默丢弃（曾导致驱动漏洞名单实际下发为 0）。
    """
    result: list[str] = []
    seen: set[str] = set()
    for item in items or ():
        if isinstance(item, (bytes, bytearray)):
            if len(item) != 32:
                continue
            text = bytes(item).hex()
        else:
            text = str(item or "").strip().lower()
            if len(text) != 64:
                continue
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result


@dataclass
class _PendingFile:
    change: winapi.FileChange
    ready: float
    overflow_parent: tuple[int, int, int] | None = None
    signature: tuple[int, int, int, int] | None = None
    attempts: int = 0


@dataclass
class _PendingExternal:
    """WESP/外部文件事件：等待写入静默后再提交扫描，避免扫到半成品 PE。"""
    path: str
    source: str
    ready: float
    signature: tuple[int, int, int, int] | None = None
    attempts: int = 0
    wesp_external: bool = False


WESP_SCAN_EXT = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".msi", ".msix",
    ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta",
    ".jar", ".lnk", ".iso", ".img", ".zip", ".rar", ".7z", ".cab", ".url", ".reg",
}
WESP_PATH_TOKENS = ("\\temp\\", "\\downloads\\", "\\startup\\", "\\desktop\\", "\\public\\", "\\appdata\\")


class Guard:
    def __init__(self, settings: dict[str, Any] | None = None,
                 engine_factory: Callable[[], Any] | None = None,
                 log_path: Path | None = None,
                 data_dir: Path | None = None, rules: RuleSet | None = None) -> None:
        cfg = dict(settings or {})
        self._initial_settings = dict(cfg)
        self.data_dir = Path(data_dir) if data_dir else Path(DATA_DIR)
        self.mode = str(cfg.get("mode") or "monitor").lower()
        if self.mode not in ("monitor", "protect"):
            self.mode = "monitor"
        # 自适应熔断器在初始化末尾按配置实例化；先置默认值，保证构造期
        # 任何早到事件都不会访问未定义属性。
        self.adaptive_defense = False
        self.adaptive_action = "alert"
        self._adaptive: AdaptiveDefenseEngine | None = None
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

        def _adaptive_float(name: str, default: float, low: float, high: float) -> float:
            try:
                value = float(cfg.get(name, default))
            except (TypeError, ValueError):
                value = float(default)
            if value != value:  # NaN
                value = float(default)
            return max(low, min(high, value))

        # 自适应熔断：按对象累计带衰减的风险积分，跨阈值输出 watch/contain/
        # lockdown 分级事件。默认开启但只告警；protect + 显式 adaptive_action
        # 才挂起/结束调用方（仍复用信任判定与 PID 创建时间校验）。
        self.adaptive_defense = bool(cfg.get("adaptive_defense", True))
        adaptive_action = str(cfg.get("adaptive_action") or "alert").lower()
        self.adaptive_action = (
            adaptive_action if adaptive_action in ("alert", "suspend", "terminate") else "alert"
        )
        self.adaptive_threshold = _adaptive_float("adaptive_threshold", 80.0, 40.0, 120.0)
        self.adaptive_half_life_s = _adaptive_float("adaptive_half_life_s", 180.0, 15.0, 3600.0)
        self.adaptive_recovery_quiet_s = _adaptive_float(
            "adaptive_recovery_quiet_s", 60.0, 5.0, 600.0)
        self.adaptive_cooldown_s = _adaptive_float("adaptive_cooldown_s", 300.0, 30.0, 3600.0)
        self._adaptive = AdaptiveDefenseEngine(
            self._on_adaptive_event,
            threshold=self.adaptive_threshold,
            half_life_s=self.adaptive_half_life_s,
            recovery_quiet_s=self.adaptive_recovery_quiet_s,
            cooldown_s=self.adaptive_cooldown_s,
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
        self._driver_control_sync: dict[str, Any] = {}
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
        raw_api_policy = cfg.get("api_defense_policy")
        self.api_defense_policy: dict[str, Any] = (
            dict(raw_api_policy) if isinstance(raw_api_policy, dict) else {})
        self._api_defense: Any = None
        self._api_defense_error = ""
        self._api_defense_lock = threading.RLock()
        # API 主动防御弹窗拦截时禁止结束的系统关键进程（防止用户误点破坏系统）。
        self._api_prompt_deny = frozenset({
            "system", "registry", "memory compression", "smss.exe", "csrss.exe",
            "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
            "fontdrvhost.exe", "dwm.exe",
        })
        # 同一进程同一检测器弹窗处置后的静默窗口，避免连续命中反复弹窗。
        self._api_prompt_quiet: dict[tuple[int, int, str], float] = {}
        self._api_prompt_full_notice = 0.0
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
        self.bruteforce_action = str(cfg.get("bruteforce_action") or "block").lower()
        if self.bruteforce_action not in ("block", "ask"):
            self.bruteforce_action = "block"
        self.bruteforce_poll = max(1.0, float(cfg.get("bruteforce_poll_s", 5.0)))
        self.bruteforce_allow_ips = tuple(
            str(item) for item in (cfg.get("bruteforce_allow_ips") or ()) if str(item).strip())
        self.bruteforce_include_local = bool(cfg.get("bruteforce_include_local", False))
        self._bruteforce_monitor: Any = None
        self.max_file_bytes = int(cfg.get("max_file_mb", 64)) * 1024 * 1024
        self.interval = max(0.3, float(cfg.get("interval", 0.8)))
        self.process_interval = max(0.3, float(cfg.get("process_interval", 1.0)))
        self.file_debounce = max(0.1, float(cfg.get("file_debounce", 0.2)))
        # 文件写入静默窗口：必须等大小/mtime 稳定这么久才扫描，避免把半成品 PE
        # 当样本；WESP 落盘事件与 RDCW 文件事件共用。
        self.file_stable_age = max(0.05, float(cfg.get("file_stable_age", 0.2)))
        # 实时文件扫描（烛龙快速查感染 + HVM + 自动清毒修复）
        self.realtime_scan = bool(cfg.get("realtime_scan", True))
        self.realtime_hvm = bool(cfg.get("realtime_hvm", True))
        try:
            hvm_seconds = float(cfg.get("realtime_hvm_seconds", 1.5))
        except (TypeError, ValueError):
            hvm_seconds = 1.5
        self.realtime_hvm_seconds = max(0.4, min(hvm_seconds, 4.0))
        self.realtime_repair = bool(cfg.get("realtime_repair", True))
        try:
            fast_mb = int(cfg.get("realtime_fast_scan_mb", 16))
        except (TypeError, ValueError):
            fast_mb = 16
        # 超过该阈值的大文件走 Rust 实时快扫（流式哈希 + 4MB 前缀），不再整块
        # 读入 Python 或交给 YARA；设为 0 可关闭（回退完整引擎）。
        self.realtime_fast_scan_mb = max(0, min(64, fast_mb))
        self.prompt_timeout = max(3.0, float(cfg.get("prompt_timeout", 25.0)))
        try:
            _api_prompt_quiet = float(cfg.get("api_prompt_quiet_s", _API_PROMPT_QUIET_S))
        except (TypeError, ValueError):
            _api_prompt_quiet = _API_PROMPT_QUIET_S
        self.api_prompt_quiet_s = max(0.0, min(_api_prompt_quiet, 600.0))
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
        self._file_queue: queue.Queue[tuple[int, winapi.FileChange | None]] = queue.Queue(MAX_FILE_QUEUE)
        self._pending_files: dict[str, _PendingFile] = {}
        self._pending_external: dict[str, _PendingExternal] = {}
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
            "quarantined": 0, "repaired": 0, "suspended": 0, "terminated": 0, "removed": 0,
            "restored": 0, "blocked": 0, "events": 0, "file_events": 0,
            "process_events": 0, "registry_events": 0, "autostart": 0,
            "services": 0, "tasks": 0, "dropped": 0, "skipped": 0,
            "behavior_events": 0, "threat_events": 0, "correlation_events": 0,
            "impostor_events": 0, "lateral_events": 0, "bruteforce_events": 0,
            "memory_events": 0, "memory_cleared": 0, "memory_quarantined": 0,
            "sensitive_events": 0, "sensitive_blocked": 0,
            "adaptive_events": 0, "adaptive_actions": 0, "rule_matches": 0,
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
        # ---- 原创主动防御增强：证据治理层（预算/因果图/复核/快照/护照/自证/租约/可逆台账）
        self._event_budget = EventBudget()
        self._behavior_graph = BehaviorGraph()
        self._evidence_confirm = EvidenceConfirmation()
        self._policy_snapshot_store = PolicySnapshotStore()
        try:
            self_attest_interval = float(cfg.get("self_attestation_interval", 30.0))
        except (TypeError, ValueError):
            self_attest_interval = 30.0
        if self_attest_interval != self_attest_interval:
            self_attest_interval = 30.0
        self.self_attestation_interval = max(5.0, min(300.0, self_attest_interval))
        self._self_attestation = SelfProtectionAttestor(
            self._collect_self_attestation, interval_s=self.self_attestation_interval)
        self._containment = ContainmentLedger()
        self._driver_passport = DriverPassport(
            policy=PassportPolicy(ttl_s=300.0),
            trust_evaluator=evaluate_caller,
            blocked_names=set(self._driver_block_names),
            allowed_names=set(self._driver_allow_names),
        )
        # 原创行为规则工作台：模板、布尔匹配、作用域信任、静态体检、回放模拟。
        self._rule_studio = BehaviorRuleStudio(self.data_dir / "guard" / "rule_studio.json")
        # AI 配置助手（OpenAI 兼容接口）：配置独立持久化，规则/设置动作必须经计划确认。
        self._ai = GuardAiAssistant(
            self.data_dir / "guard" / "ai_config.json",
            rule_studio=self._rule_studio,
            settings_provider=self.ai_settings_snapshot,
            settings_applier=self.apply_ai_settings,
            context_provider=self._ai_context,
            events_provider=self._ai_recent_events,
            on_change=self._rule_studio_changed,
        )
        # 高级防护中心：软件安装/驱动控制/执行控制/敏感数据/零信任/日志/流量/隐私工具与 NPU。
        self._advanced: Any = None
        self._advanced_error = ""
        self._lifecycle_monitor: Any = None
        self._advanced_init()
        self._refresh_policy_snapshot(emit=False)
        # 安全体验中心（通知抑制/场景自动识别）与用户态策略回调（安装拦截/驱动首次加载）。
        self._experience: Any = None
        self._scenario_stop: threading.Event | None = None
        self._scenario_thread: threading.Thread | None = None
        self._memory_stop: threading.Event | None = None
        self._memory_thread: threading.Thread | None = None
        self._scenario_interval = 4.0
        self._install_seen: dict[str, float] = {}
        self._last_driver_callback_error = ""

    def _advanced_init(self) -> Any:
        """实例化高级防护中心；任何初始化错误只记录，不影响 Guard 其他模块。"""
        if self._advanced is not None:
            return self._advanced
        try:
            from .advanced_defense import AdvancedDefenseCenter

            center = AdvancedDefenseCenter(self.data_dir / "guard", settings=self._initial_settings)
            center.set_block_callback(self._advanced_log_block_callback)
            center.set_kernel_event_callback(self._kernel_bridge_emit)
            center.set_runtime_event_callback(self._kernel_bridge_emit)
            center.set_brute_enforcers(
                block=lambda ip: self._block_remote_ip(ip, ttl=self.bruteforce_block_s),
                allow=self._advanced_allow_bruteforce_ip,
            )
            try:
                current = center.brute.get("action", "block")
                if self.bruteforce_action != current:
                    center.brute.configure({"action": self.bruteforce_action})
            except Exception:  # noqa: BLE001
                pass
            self._advanced = center
            self._advanced_error = ""
        except Exception as exc:  # noqa: BLE001
            self._advanced_error = f"{type(exc).__name__}: {exc}"
            self._last_error = f"高级防护中心初始化: {self._advanced_error}"
        return self._advanced

    def _start_lifecycle_monitor(self, reason: str = "主动防御已启动") -> Any:
        """启动系统事件监控：进程创建、驱动加载与 Windows 防火墙变更日志。"""
        try:
            from .lifecycle_monitor import LifecycleMonitor

            monitor = self._lifecycle_monitor
            if monitor is None:
                monitor = LifecycleMonitor(self.data_dir, self._log_path)
                self._lifecycle_monitor = monitor
            monitor.set_driver_callback(self._on_lifecycle_driver_load)
            monitor.start(reason=reason)
            return monitor
        except Exception as exc:  # noqa: BLE001
            self._note_error("系统事件日志", f"{type(exc).__name__}: {exc}")
            return None

    def system_events_status(self) -> dict[str, Any]:
        monitor = self._lifecycle_monitor
        if monitor is None:
            return {"enabled": False, "running": False, "error": "",
                    "log_path": str(self._log_path)}
        try:
            return monitor.status()
        except Exception as exc:  # noqa: BLE001
            return {"enabled": False, "running": False,
                    "error": f"{type(exc).__name__}: {exc}"}

    def configure_system_events(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        """修改系统事件监控设置，并在主动防御运行期间即时启停监控线程。"""
        try:
            from .lifecycle_monitor import LifecycleMonitor

            monitor = self._lifecycle_monitor
            if monitor is None:
                monitor = LifecycleMonitor(self.data_dir, self._log_path)
                self._lifecycle_monitor = monitor
            monitor.set_driver_callback(self._on_lifecycle_driver_load)
            was_running = bool(getattr(monitor, "_thread", None) is not None
                               and monitor._thread.is_alive())
            result = monitor.configure(dict(patch or {}))
            enabled = bool((result.get("settings") or {}).get("enabled", True))
            if was_running and not enabled:
                monitor.stop(reason="系统事件监控已在设置中关闭")
            elif enabled and not was_running and self.running:
                monitor.start(reason="系统事件监控已在设置中开启")
            return {"ok": True, "settings": dict(monitor.status().get("settings") or {}),
                    "status": self.system_events_status()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "status": self.system_events_status()}

    # ------------------------------------------------------------ 体验中心：通知与场景联动
    def set_experience_center(self, center: Any, *, scenario_interval: float = 4.0) -> dict[str, Any]:
        """绑定安全体验中心：重要主动防御事件进入通知中心，并定期自动识别游戏/办公等场景。

        ``center`` 可为 None 解除绑定；自动识别线程只在绑定期存活，Guard 停止时退出。
        """
        self._experience = center
        self._stop_scenario_monitor()
        try:
            self._scenario_interval = max(0.05, float(scenario_interval))
        except (TypeError, ValueError):
            self._scenario_interval = 4.0
        if center is None:
            return {"ok": True, "bound": False}
        stop = threading.Event()
        thread = threading.Thread(
            target=self._scenario_loop, args=(center, stop),
            name="DreamAV-ScenarioAuto", daemon=True)
        self._scenario_stop = stop
        self._scenario_thread = thread
        thread.start()
        return {"ok": True, "bound": True, "interval": self._scenario_interval}

    def _stop_scenario_monitor(self) -> None:
        stop, thread = self._scenario_stop, self._scenario_thread
        self._scenario_stop = None
        self._scenario_thread = None
        if stop is not None:
            stop.set()
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=0.6)

    def _scenario_loop(self, center: Any, stop: threading.Event) -> None:
        while not stop.wait(self._scenario_interval):
            if self._stop.is_set():
                return
            try:
                detect = getattr(center, "detect_scenario", None)
                if callable(detect):
                    try:
                        detect(auto=True)
                    except TypeError:
                        detect()
            except Exception as exc:  # noqa: BLE001 - 场景识别失败不影响防护
                self._last_error = f"场景自动识别: {type(exc).__name__}: {exc}"

    def _start_memory_tuner(self) -> None:
        """启动自适应内存调度线程：与体验中心解耦，Guard 启动期间始终按间隔采样。"""
        self._stop_memory_tuner()
        stop = threading.Event()

        def _loop() -> None:
            while not stop.wait(5.0):
                if self._stop.is_set():
                    return
                try:
                    center = self._advanced
                    tick = getattr(getattr(center, "memory", None), "tick", None)
                    if callable(tick):
                        tick()
                except Exception as exc:  # noqa: BLE001 - 内存调度失败不影响防护
                    self._last_error = f"内存自适应: {type(exc).__name__}: {exc}"

        thread = threading.Thread(target=_loop, name="DreamAV-MemoryAuto", daemon=True)
        self._memory_stop = stop
        self._memory_thread = thread
        thread.start()

    def _stop_memory_tuner(self) -> None:
        stop, thread = self._memory_stop, self._memory_thread
        self._memory_stop = None
        self._memory_thread = None
        if stop is not None:
            stop.set()
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=0.6)

    def _notify_experience(self, event: dict[str, Any], *, silent: bool = False) -> None:
        """把高价值 Guard 事件送入通知中心；静默审计、提示音与免打扰由体验中心统一裁决。"""
        if silent:
            return
        center = self._experience
        if center is None:
            return
        kind = str(event.get("kind") or "").strip().lower()
        action = str(event.get("action") or "").strip().lower()
        verdict = str(event.get("verdict") or "").strip().lower()
        if kind in ("prompt", "system", "event", "adaptive", "rule_match", "self",
                    "registry", "autostart", "service", "task"):
            return
        notable_verdict = verdict in ("critical", "high", "malicious", "error") or (
            kind in ("install", "driver") and verdict in ("medium", "warning", "suspicious"))
        notable_action = action in (
            "blocked", "terminated", "quarantined", "failed", "ask",
            "install_blocked", "install_pending", "install_detected", "kernel_blocked")
        if kind == "process" and action == "observed" and verdict in ("high", "critical"):
            notable_action = True
        if not (notable_verdict or notable_action):
            return
        if verdict == "critical":
            severity = "critical"
        elif verdict in ("high", "malicious", "error"):
            severity = "high"
        elif verdict in ("medium", "warning", "suspicious"):
            severity = "medium"
        else:
            severity = "info"
        detail = str(event.get("detail") or "").strip()
        path = str(event.get("path") or "").strip()
        title = detail[:90] or f"主动防御 {kind or '安全'}事件"
        app_source = str(event.get("name") or event.get("process_name")
                         or event.get("driver_name") or path or "").strip()
        app = os.path.basename(app_source.replace("/", "\\")) if app_source else ""
        body = detail or title
        if path and path not in body:
            body = f"{body} · {path}" if body else path
        push = getattr(center, "push_notification", None)
        if not callable(push):
            return
        push(
            title, body[:1000], severity=severity, app=app, category=kind or "guard",
            group_key=f"guard:{kind}:{action}:{path}", critical=(verdict == "critical"),
        )

    def advanced_status(self) -> dict[str, Any]:
        center = self._advanced_init()
        if center is None:
            return {"ok": False, "error": self._advanced_error or "高级防护中心不可用"}
        try:
            return center.status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def advanced_query(self, domain: str, action: str = "status",
                       payload: Any = None) -> dict[str, Any]:
        center = self._advanced_init()
        if center is None:
            return {"ok": False, "error": self._advanced_error or "高级防护中心不可用"}
        if str(domain or "").strip().lower() == "logs" and str(action or "").strip().lower() in (
                "lifecycle_status", "system_events_status"):
            return {"ok": True, **self.system_events_status()}
        return center.query(domain, action, payload)

    def advanced_action(self, domain: str, action: str, payload: Any = None) -> dict[str, Any]:
        if str(domain or "").strip().lower() == "logs" and str(action or "").strip().lower() in (
                "configure_system_events", "system_events_configure", "configure"):
            return self.configure_system_events(payload if isinstance(payload, dict) else {})
        center = self._advanced_init()
        if center is None:
            return {"ok": False, "error": self._advanced_error or "高级防护中心不可用"}
        result = center.action(domain, action, payload)
        # 爆破处置策略与执行控制临时规则需要在 Guard 内即时生效。
        if isinstance(result, dict) and result.get("ok"):
            if domain == "brute" and action == "configure" and result.get("action") in ("block", "ask"):
                self.bruteforce_action = result["action"]
            if domain == "password_guard" and action == "update":
                # 策略本身已落盘；无需重启 Guard。
                pass
        return result

    def advanced_set_access_control(self, access_control: Any) -> None:
        center = self._advanced_init()
        if center is not None:
            center.set_access_control(access_control)

    def _kernel_bridge_emit(self, record: dict[str, Any]) -> None:
        """把内核回调桥的标准化记录并入 Guard 统一事件链。"""
        fields = dict(record or {})
        kind = str(fields.pop("kind", "system") or "system")
        action = str(fields.pop("action", "observed") or "observed")
        path = str(fields.pop("path", "") or "")
        verdict = str(fields.pop("verdict", "info") or "info")
        try:
            score = float(fields.pop("score", 0.0) or 0.0)
        except (TypeError, ValueError):
            score = 0.0
        detail = str(fields.pop("detail", "") or "")
        self._emit(kind, action, path, verdict, score, detail, **fields)

    def _advanced_log_block_callback(self, address: str, blocked: bool) -> None:
        """日志中取消自动拦截时回调：若地址仍在临时封禁表中则尝试解封。"""
        if blocked:
            return
        for ip in str(address or "").split(","):
            ip = ip.strip()
            if not ip:
                continue
            with self._lock:
                entry = self._ip_blocks.pop(ip, None)
            if entry is None:
                continue
            try:
                from ..network import wfp_backend

                _stamp, key, backend = self._normalize_ip_block(entry)
                result = wfp_backend.unblock(key)
                if result.get("ok"):
                    self._emit("network", "unblocked", ip, "info",
                               detail=f"日志中取消自动拦截，已解封来源 IP {ip}（后端 {backend or 'unknown'}）",
                               rule="log.cancel_auto_block", backend=backend)
            except Exception as exc:  # noqa: BLE001
                self._note_error("取消自动拦截", f"{type(exc).__name__}: {exc}")

    def _advanced_allow_bruteforce_ip(self, ip: str) -> dict[str, Any]:
        addr = str(ip or "").strip()
        if not addr:
            return {"ok": False, "error": "缺少 IP"}
        monitor = self._bruteforce_monitor
        if monitor is not None:
            try:
                with monitor._lock:
                    monitor._allow = frozenset(set(monitor._allow) | {addr})
            except Exception:  # noqa: BLE001
                pass
        self._emit("network", "allowed", addr, "info",
                   detail=f"用户选择放行爆破来源 IP {addr}，已加入永久信任",
                   rule="bruteforce.ask")
        return {"ok": True, "ip": addr}

    def _bruteforce_monitor_blocker(self, ip: str) -> dict[str, Any]:
        """爆破监控器封禁入口：询问模式只生成待处理询问，不自行封禁。"""
        center = self._advanced_init()
        if center is not None:
            try:
                data = center.brute.snapshot()
                if ip in (data.get("trusted_ips") or []) or ip in (data.get("permanent_allowlist") or []):
                    return {"ok": False, "error": "该 IP 位于爆破防护信任名单"}
                if str(data.get("action") or "block") == "ask":
                    return {"ok": False, "error": "当前为询问模式，等待用户确认"}
            except Exception:  # noqa: BLE001
                pass
        return self._block_remote_ip(ip, ttl=self.bruteforce_block_s)

    # ------------------------------------------------------------ 策略快照/自证/增强接口
    def _compile_policy_snapshot(self) -> dict[str, Any]:
        try:
            from ..wesp.defense import RULES as wesp_rules
        except Exception:  # noqa: BLE001
            wesp_rules = []
        try:
            guard_rules = self.rules.user_rules
            protected = self.rules.protected
        except Exception:  # noqa: BLE001
            guard_rules, protected = [], []
        adaptive_policy = {
            "enabled": bool(self.adaptive_defense),
            "action": self.adaptive_action,
            "threshold": self.adaptive_threshold,
            "half_life_s": self.adaptive_half_life_s,
            "recovery_quiet_s": self.adaptive_recovery_quiet_s,
            "cooldown_s": self.adaptive_cooldown_s,
        }
        driver_policy = {
            "vulnerable_driver": bool(self.vulnerable_driver),
            "blocked_names": list(self._driver_block_names),
            "allowed_names": list(self._driver_allow_names),
            "r0_block": bool(self.r0_block),
            "r0_registry_block": bool(self.r0_registry_block),
        }
        extra = {
            "mode": self.mode,
            "hardening": self.hardening,
            "memory_hvm_recheck": bool(self.memory_policy.hvm_recheck),
            "rule_studio_hash": self._rule_studio.policy_hash(),
        }
        return compile_policy_snapshot(
            wesp_rules=wesp_rules, guard_rules=guard_rules,
            protected=[item.to_dict() if hasattr(item, "to_dict") else item for item in protected],
            adaptive_policy=adaptive_policy, driver_policy=driver_policy, extra=extra)

    def _refresh_policy_snapshot(self, *, emit: bool = True) -> dict[str, Any]:
        try:
            snapshot = self._compile_policy_snapshot()
            result = self._policy_snapshot_store.update(snapshot)
        except Exception as exc:  # noqa: BLE001 - 策略编译失败不能影响主流程
            return {"changed": False, "error": f"{type(exc).__name__}: {exc}"}
        if emit and result.get("changed"):
            diff = result.get("diff") or {}
            self._emit("system", "policy_snapshot", "", "info",
                       detail=("策略编译快照已更新："
                               f"{snapshot.get('snapshot_hash', '')[:12]}，"
                               f"变更 {diff.get('total_changes', 0)} 项"),
                       snapshot_hash=snapshot.get("snapshot_hash", ""),
                       policy_changes=diff.get("total_changes", 0))
        return result

    def policy_snapshot_status(self, *, include_rules: bool = False) -> dict[str, Any]:
        return self._policy_snapshot_store.status(include_rules=include_rules)

    def rollback_policy_snapshot(self) -> dict[str, Any]:
        result = self._policy_snapshot_store.rollback()
        if result.get("ok"):
            self._emit("system", "policy_snapshot_rollback", "", "info",
                       detail=f"策略快照已回退至 {result.get('snapshot_hash', '')[:12]}")
            result["note"] = "已回退审计快照；磁盘规则/配置需通过规则接口另行恢复"
        return result

    def _collect_self_attestation(self) -> dict[str, Any]:
        try:
            self_monitor = self._self_monitor.status()
        except Exception:  # noqa: BLE001
            self_monitor = {}
        # SelfProtectionMonitor.status()["issues"] 是问题数量（int），旧版/其他实现
        # 可能返回问题列表；两种形态都要兼容，避免 len(int) 让健康证明误降级。
        raw_issues = self_monitor.get("issues") if isinstance(self_monitor, dict) else 0
        if isinstance(raw_issues, bool):
            issue_count = 0
        elif isinstance(raw_issues, (list, tuple, set, frozenset, dict)):
            issue_count = len(raw_issues)
        elif isinstance(raw_issues, (int, float)):
            issue_count = max(0, int(raw_issues))
        else:
            issue_count = 0
        return {
            "mode": self.mode,
            "self_protection": {
                "enabled": bool(self.self_protection),
                "interval": float(self.self_protection_interval),
                "monitor_running": bool(self_monitor.get("running", False)),
                "issues": issue_count,
            },
            "kernel": {
                "kernel_active": bool(self._self_kernel_active),
                "handle_active": bool(self._self_handle_active),
                "ppl_applied": bool((self._self_ppl_status or {}).get("applied")),
            },
            "adaptive": {
                "enabled": bool(self.adaptive_defense),
                "action": self.adaptive_action,
            },
            "policy_snapshot": self._policy_snapshot_store.current_hash(),
        }

    def self_attestation_status(self) -> dict[str, Any]:
        return self._self_attestation.status()

    def rollback_containment(self, entry_id: str, reason: str = "manual") -> dict[str, Any]:
        result = self._containment.rollback(entry_id, reason=reason)
        if result.get("ok"):
            self._emit("adaptive", "containment_rollback", "", "info",
                       detail=f"已撤销分级处置条目 {entry_id}：{reason}",
                       containment_id=entry_id)
        return result

    def check_driver_passport(self, path: str, *, emit: bool = False) -> dict[str, Any]:
        decision = self._driver_passport.check(path)
        if emit and not decision.get("cached") and decision.get("verdict") in ("audit", "block"):
            self._emit("driver", f"passport_{decision.get('verdict')}", path,
                       "suspicious" if decision.get("verdict") == "block" else "info",
                       0.7 if decision.get("verdict") == "block" else 0.2,
                       detail=("驱动准入护照：" + "；".join(decision.get("reasons") or [])),
                       rule="driver.passport", identity_hash=decision.get("identity_hash", ""))
        return decision

    def explain_behavior(self, query: str, *, depth: int = 2) -> dict[str, Any]:
        return self._behavior_graph.explain(query, depth=depth)

    # ------------------------------------------------------------ 原创行为规则工作台接口
    def _observe_rule_studio_event(self, event: dict[str, Any]) -> None:
        try:
            result = self._rule_studio.evaluate_event(event)
        except Exception as exc:  # noqa: BLE001 - 规则工作台失败不能中断事件主链
            self._last_error = f"行为规则工作台: {type(exc).__name__}: {exc}"
            return
        if not result.get("matched"):
            return
        with self._lock:
            self._counts["rule_matches"] += len(result.get("matches") or [])
        if not result.get("record"):
            return
        names = result.get("rule_names") or []
        label = "、".join(names[:3]) + ("…" if len(names) > 3 else "")
        final_action = str(result.get("final_action") or "observe")
        rule_ids = result.get("rule_ids") or []
        self._emit(
            "rule_match", final_action, str(event.get("path") or ""),
            str(result.get("verdict") or "info"), float(result.get("score") or 0.0),
            detail=f"行为规则命中：{label}（裁决：{final_action}）",
            rule=label, rule_id=rule_ids[0] if rule_ids else "",
            matched_rules=rule_ids, rule_actions=list(result.get("actions") or []),
            rule_trust_overrides=list(result.get("trust_overrides") or []),
            severity=str(result.get("severity") or "medium"),
            _from_rule_studio=True,
        )

    def _rule_studio_changed(self) -> None:
        try:
            self._refresh_policy_snapshot(emit=False)
        except Exception as exc:  # noqa: BLE001
            self._last_error = f"规则工作台策略快照: {type(exc).__name__}: {exc}"

    def rule_studio_status(self) -> dict[str, Any]:
        return self._rule_studio.status()

    def rule_studio_list(self) -> dict[str, Any]:
        return {"ok": True, "rules": self._rule_studio.list_rules(),
                "templates": self._rule_studio.templates(),
                "status": self._rule_studio.status()}

    def rule_studio_add_rule(self, payload: dict[str, Any]) -> dict[str, Any]:
        result = self._rule_studio.add_rule(payload or {})
        if result.get("ok"):
            self._rule_studio_changed()
        return result

    def rule_studio_update_rule(self, rule_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        result = self._rule_studio.update_rule(rule_id, patch or {})
        if result.get("ok"):
            self._rule_studio_changed()
        return result

    def rule_studio_delete_rule(self, rule_id: str) -> dict[str, Any]:
        result = self._rule_studio.delete_rule(rule_id)
        if result.get("ok"):
            self._rule_studio_changed()
        return result

    def rule_studio_set_enabled(self, rule_id: str, enabled: bool) -> dict[str, Any]:
        result = self._rule_studio.set_enabled(rule_id, bool(enabled))
        if result.get("ok"):
            self._rule_studio_changed()
        return result

    def rule_studio_import_rules(self, payload: Any, mode: str = "keep_trust") -> dict[str, Any]:
        result = self._rule_studio.import_rules(payload, mode)
        if result.get("ok"):
            self._rule_studio_changed()
        return result

    def rule_studio_export_rules(self, ids: list[str] | None = None) -> dict[str, Any]:
        return self._rule_studio.export_rules(ids)

    def rule_studio_lint(self) -> dict[str, Any]:
        return self._rule_studio.lint()

    def rule_studio_rule_packs(self) -> dict[str, Any]:
        return self._rule_studio.rule_packs()

    def rule_studio_install_pack(self, pack_id: str, overwrite: bool = False) -> dict[str, Any]:
        result = self._rule_studio.install_pack(pack_id, overwrite=bool(overwrite))
        if result.get("ok") and any(result.get(key) for key in ("added", "updated", "duplicated")):
            self._rule_studio_changed()
        return result

    def rule_studio_set_rule_tests(self, rule_id: str, tests: Any) -> dict[str, Any]:
        result = self._rule_studio.set_rule_tests(rule_id, tests)
        if result.get("ok") and not result.get("unchanged"):
            self._rule_studio_changed()
        return result

    def rule_studio_run_tests(self, rule_id: str | None = None) -> dict[str, Any]:
        """只读运行规则自测用例，不修改规则命中统计与决策缓存。"""
        return self._rule_studio.run_rule_tests(rule_id)

    def rule_studio_simulate(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        return self._rule_studio.simulate(events)

    def rule_studio_explain(self, event: dict[str, Any]) -> dict[str, Any]:
        return self._rule_studio.explain_event(event)

    def rule_studio_remember_choice(self, rule_id: str, event: dict[str, Any], choice: str,
                                    ttl_s: float = 900.0, *, add_trust: bool = False) -> dict[str, Any]:
        result = self._rule_studio.remember_choice(rule_id, event, choice, ttl_s, add_trust=add_trust)
        if result.get("ok"):
            self._rule_studio_changed()
        return result

    def rule_studio_remember_trust(self, rule_id: str, event: dict[str, Any],
                                   ttl_s: float = 0.0, *, field: str | None = None,
                                   note: str = "") -> dict[str, Any]:
        result = self._rule_studio.remember_trust(rule_id, event, ttl_s, field=field, note=note)
        if result.get("ok"):
            self._rule_studio_changed()
        return result

    def rule_studio_remove_trust(self, rule_id: str, trust_id: str) -> dict[str, Any]:
        result = self._rule_studio.remove_trust(rule_id, trust_id)
        if result.get("ok"):
            self._rule_studio_changed()
        return result

    def rule_studio_clear_decisions(self) -> dict[str, Any]:
        result = self._rule_studio.clear_decisions()
        if result.get("ok"):
            self._rule_studio_changed()
        return result

    def rule_studio_preview_import(self, payload: Any, mode: str = "keep_trust") -> dict[str, Any]:
        """在隔离副本上预检导入结果，不改变现有规则与策略快照。"""
        return self._rule_studio.preview_import(payload if payload is not None else {}, mode)

    def rule_studio_history(self, limit: int = 30) -> dict[str, Any]:
        return self._rule_studio.history(limit)

    def rule_studio_rollback(self, rev: int) -> dict[str, Any]:
        result = self._rule_studio.rollback_revision(rev)
        if result.get("ok") and not result.get("noop"):
            self._rule_studio_changed()
        return result

    def rule_studio_simulate_recent(self, limit: int = 100) -> dict[str, Any]:
        """回放最近的真实行为事件（排除规则/自适应/系统元事件），不修改统计。"""
        try:
            cap = max(1, min(MAX_SIMULATE_EVENTS, int(limit or 100)))
        except (TypeError, ValueError):
            cap = 100
        try:
            raw = self.events(MAX_SIMULATE_EVENTS)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        skip_kinds = {"rule_match", "adaptive", "system", "prompt"}
        filtered = [
            item for item in raw
            if isinstance(item, dict) and str(item.get("kind") or "")
            and str(item.get("kind") or "") not in skip_kinds
        ]
        replay = filtered[-cap:]
        result = self._rule_studio.simulate(replay)
        if isinstance(result, dict) and result.get("ok"):
            result["recent"] = True
            result["source_events"] = len(replay)
            result["skipped_meta_events"] = max(0, len(raw) - len(filtered))
        return result

    # ------------------------------------------------------------ AI 配置助手接口
    def ai_settings_snapshot(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "ask": bool(self.ask),
            "hardening": self.hardening,
            "behavior_rules": bool(self.behavior_rules),
            "behavior_action": self.behavior_action,
            "scenario_action": self.scenario_action,
            "adaptive_defense": bool(self.adaptive_defense),
            "adaptive_action": self.adaptive_action,
            "adaptive_threshold": float(self.adaptive_threshold),
            "adaptive_half_life_s": float(self.adaptive_half_life_s),
            "adaptive_recovery_quiet_s": float(self.adaptive_recovery_quiet_s),
            "adaptive_cooldown_s": float(self.adaptive_cooldown_s),
            "smart_hidden": bool(self.smart_hidden),
            "sensitive_action": self.sensitive_action,
        }

    def _set_ai_settings_values(self, values: dict[str, Any]) -> None:
        if "mode" in values:
            self.mode = str(values["mode"])
        if "ask" in values:
            self.ask = bool(values["ask"])
        if "hardening" in values:
            self.hardening = self._normalize_hardening(values["hardening"])
        if "behavior_rules" in values:
            self.behavior_rules = bool(values["behavior_rules"])
        if "behavior_action" in values:
            self.behavior_action = str(values["behavior_action"])
        if "scenario_action" in values:
            self.scenario_action = str(values["scenario_action"])
        if "adaptive_defense" in values:
            self.adaptive_defense = bool(values["adaptive_defense"])
        if "adaptive_action" in values:
            self.adaptive_action = str(values["adaptive_action"])
        if "adaptive_threshold" in values:
            self.adaptive_threshold = float(values["adaptive_threshold"])
        if "adaptive_half_life_s" in values:
            self.adaptive_half_life_s = float(values["adaptive_half_life_s"])
        if "adaptive_recovery_quiet_s" in values:
            self.adaptive_recovery_quiet_s = float(values["adaptive_recovery_quiet_s"])
        if "adaptive_cooldown_s" in values:
            self.adaptive_cooldown_s = float(values["adaptive_cooldown_s"])
        if "smart_hidden" in values:
            self.smart_hidden = bool(values["smart_hidden"])
        if "sensitive_action" in values:
            self.sensitive_action = str(values["sensitive_action"])
        if self._adaptive is not None:
            self._adaptive.policy = AdaptivePolicy(
                threshold=self.adaptive_threshold,
                half_life_s=self.adaptive_half_life_s,
                recovery_quiet_s=self.adaptive_recovery_quiet_s,
                cooldown_s=self.adaptive_cooldown_s,
            ).normalized()

    def apply_ai_settings(self, changes: dict[str, Any]) -> dict[str, Any]:
        try:
            normalized = normalize_settings_changes(changes)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}
        before = self.ai_settings_snapshot()
        unchanged = all(before.get(key) == value for key, value in normalized.items())
        if unchanged:
            return {"ok": True, "applied": [], "settings": before, "unchanged": True}
        try:
            self._set_ai_settings_values(normalized)
            self._refresh_policy_snapshot(emit=False)
        except Exception as exc:  # noqa: BLE001
            try:
                self._set_ai_settings_values(before)
                self._refresh_policy_snapshot(emit=False)
            except Exception:  # noqa: BLE001
                pass
            return {"ok": False, "error": f"应用设置失败: {type(exc).__name__}: {exc}"}
        applied = [{"key": key, "old": before.get(key), "new": value}
                   for key, value in normalized.items()]
        detail = "AI 应用防护设置：" + "；".join(
            f"{item['key']} {item['old']}→{item['new']}" for item in applied[:6])
        self._emit("system", "ai_settings_applied", "", "info", detail=detail, changes=applied)
        return {"ok": True, "applied": applied, "settings": self.ai_settings_snapshot()}

    def _ai_recent_events(self, limit: int = 5) -> list[dict[str, Any]]:
        recent: list[dict[str, Any]] = []
        try:
            count = max(1, min(50, int(limit)))
        except (TypeError, ValueError):
            count = 5
        try:
            for event in self.events(count):
                recent.append({
                    "kind": event.get("kind"),
                    "action": event.get("action"),
                    "path": str(event.get("path") or "")[:240],
                    "verdict": event.get("verdict"),
                    "severity": event.get("severity"),
                    "detail": str(event.get("detail") or "")[:160],
                    "ts": event.get("ts"),
                })
        except Exception:  # noqa: BLE001
            recent = []
        return recent

    def _ai_context(self) -> dict[str, Any]:
        recent = self._ai_recent_events(5)
        with self._lock:
            counts = {key: int(value) for key, value in self._counts.items()
                      if isinstance(value, (int, float))}
        return {
            "running": bool(self.running),
            "mode": self.mode,
            "hardening": self.hardening,
            "ask": bool(self.ask),
            "counts": counts,
            "recent_events": recent,
        }

    def ai_status(self) -> dict[str, Any]:
        return self._ai.status()

    def ai_configure(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._ai.configure(patch or {})

    def ai_test_connection(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._ai.test_connection(patch)

    def ai_chat(self, message: str = "", session_id: str = "default",
                auto_apply: bool = False) -> dict[str, Any]:
        return self._ai.chat(str(message or ""), session_id=str(session_id or "default"),
                             auto_apply=bool(auto_apply))

    def ai_history(self, session_id: str = "default") -> dict[str, Any]:
        return self._ai.history(session_id)

    def ai_clear_history(self, session_id: str | None = None) -> dict[str, Any]:
        return self._ai.clear_history(session_id)

    def ai_plans(self) -> dict[str, Any]:
        return self._ai.list_plans()

    def ai_apply_plan(self, plan_id: str = "", confirmed: bool = True) -> dict[str, Any]:
        """应用 AI 计划。由用户在前端确认后调用，默认视为已手动确认；
        传入 confirmed=False 可用于只做预检/强制拒绝。"""
        result = self._ai.apply_plan(str(plan_id or ""), confirmed=bool(confirmed))
        if result.get("ok"):
            applied = result.get("applied") or []
            summaries = [str(item.get("summary") or item.get("type") or "") for item in applied]
            self._emit(
                "system", "ai_plan_applied", "", "info",
                detail=("AI 计划已应用（用户手动确认）：" + "；".join(summaries[:5])) if summaries else "AI 计划已应用（用户手动确认）",
                plan_id=str(plan_id or ""), applied_count=len(summaries),
                confirmed_by_user=True,
            )
        return result

    def ai_reject_plan(self, plan_id: str = "", reason: str = "") -> dict[str, Any]:
        return self._ai.reject_plan(str(plan_id or ""), str(reason or ""))

    def enhanced_defense_status(self, *, memory: dict[str, Any] | None = None) -> dict[str, Any]:
        memory_status = memory if isinstance(memory, dict) else self.memory_status()
        hvm_status = dict(memory_status.get("hvm_recheck") or {})
        return {
            "hvm_recheck": hvm_status,
            "event_budget": self._event_budget.status(),
            "behavior_graph": self._behavior_graph.status(),
            "evidence_confirmation": self._evidence_confirm.status(),
            "policy_snapshot": self._policy_snapshot_store.status(),
            "driver_passport": self._driver_passport.status(),
            "self_attestation": self._self_attestation.status(),
            "containment": self._containment.status(),
        }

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
            base_factory = self._engine_factory or self._default_engine
            center = self._advanced_init()
            self._start_memory_tuner()
            self._start_lifecycle_monitor(reason="主动防御已启动")
            if center is not None:
                heuristic_policy = center.heuristic

                def scoped_factory(source_factory: Callable[[], Any] = base_factory,
                                   policy: Any = heuristic_policy) -> Any:
                    base = source_factory()
                    scope_setter = getattr(base, "set_heuristic_scope", None)
                    if callable(scope_setter):
                        scope_setter(policy)
                    return base

                base_factory = scoped_factory

            if self.realtime_scan:
                from .realtime_engine import RealtimeScanEngine

                data_dir = self.data_dir
                realtime_hvm = self.realtime_hvm
                realtime_hvm_seconds = self.realtime_hvm_seconds
                realtime_repair = self.realtime_repair
                fast_scan_bytes = self.realtime_fast_scan_mb * 1024 * 1024

                def realtime_factory(source_factory: Callable[[], Any] = base_factory,
                                     state_dir: Any = data_dir) -> Any:
                    return RealtimeScanEngine(
                        source_factory, data_dir=state_dir,
                        hvm_enabled=realtime_hvm,
                        hvm_seconds=realtime_hvm_seconds,
                        repair_hint=realtime_repair,
                        fast_scan_threshold=fast_scan_bytes,
                    )

                base_factory = realtime_factory

            self._scan = ScanService(
                engine_factory=base_factory,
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
        self._stop_memory_tuner()
        self._stop_scenario_monitor()
        self._stop_api_defense()
        with self._reg_cond:
            self._reg_cond.notify_all()
        pending = []
        monitor = self._lifecycle_monitor
        if monitor is not None:
            try:
                stopped = monitor.stop(reason="主动防御已停止", timeout=1.5)
                if stopped.get("running"):
                    pending.append("系统事件监控")
            except Exception as exc:  # noqa: BLE001
                self._note_error("系统事件日志", f"{type(exc).__name__}: {exc}")
            self._lifecycle_monitor = None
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
        self._pending_external.clear()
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
            "adaptive": self.adaptive_defense,
            "hvm_recheck": bool(self.memory_policy.hvm_recheck),
            "event_budget": True,
            "behavior_graph": True,
            "policy_snapshot": True,
            "driver_passport": True,
            "self_attestation": bool(self.self_protection),
            "rule_studio": True,
            "ai": self._ai.enabled,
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
    def _driver_control_policy(self) -> dict[str, Any]:
        """把高级中心「驱动控制」规则/例外换算成内核可执行的名单与哈希。"""
        out: dict[str, Any] = {"active": False, "block_names": [], "allow_names": [],
                               "hashes": [], "allowed_hashes": [], "rules": 0, "exceptions": 0}
        try:
            center = self._advanced if self._advanced is not None else self._advanced_init()
            control = getattr(center, "driver", None)
            if control is None:
                return out
            st = control.status()
        except Exception as exc:  # noqa: BLE001 - 规则读取失败不影响内置名单
            out["error"] = f"{type(exc).__name__}: {exc}"
            return out
        if not isinstance(st, dict) or not st.get("ok"):
            return out
        enabled = bool(st.get("enabled"))
        out["enabled"] = enabled
        if not enabled:
            return out
        out["active"] = True
        _hex = set("0123456789abcdef")
        for rule in st.get("rules") or []:
            if not isinstance(rule, dict) or not rule.get("enabled"):
                continue
            if str(rule.get("action") or "").lower() != "block":
                continue
            value = str(rule.get("driver") or "").strip()
            if not value:
                continue
            low = value.lower()
            if len(low) == 64 and set(low) <= _hex:
                out["hashes"].append(low)
            else:
                name = low.replace("/", "\\").rsplit("\\", 1)[-1]
                if name and name not in out["block_names"]:
                    out["block_names"].append(name)
            out["rules"] += 1
        for ex in st.get("exceptions") or []:
            if not isinstance(ex, dict) or not ex.get("enabled"):
                continue
            value = str(ex.get("value") or "").strip()
            low = value.lower()
            match_type = str(ex.get("match_type") or "").lower()
            if not value:
                continue
            if match_type == "hash" or (len(low) == 64 and set(low) <= _hex):
                if len(low) == 64 and set(low) <= _hex:
                    out["allowed_hashes"].append(low)
                    out["exceptions"] += 1
            elif match_type in ("path", "publisher", "signature"):
                name = low.replace("/", "\\").rsplit("\\", 1)[-1]
                if name.endswith(".sys") and name not in out["allow_names"]:
                    out["allow_names"].append(name)
                    out["exceptions"] += 1
        out["hashes"] = list(dict.fromkeys(out["hashes"]))
        out["allowed_hashes"] = list(dict.fromkeys(out["allowed_hashes"]))
        return out

    def reapply_driver_policy(self) -> dict[str, Any]:
        """规则变更后重新合并内置漏洞名单与驱动控制，并下发运行中的内核。"""
        guard = self._driver_guard
        if guard is None:
            return {"ok": False, "error": "驱动拦截尚未启动"}
        sync = self._driver_control_policy()
        try:
            from .driver_blocklist import hashes as blocklist_hashes

            base_hashes = _digest_hex_list(blocklist_hashes())
        except Exception:  # noqa: BLE001
            base_hashes = _digest_hex_list(guard.hashes or ())
        allow_hashes = set(sync.get("allowed_hashes") or [])
        merged_hashes = [h for h in dict.fromkeys(base_hashes + list(sync.get("hashes") or []))
                         if h not in allow_hashes]
        block_names = sorted(set(self._driver_block_names) | set(sync.get("block_names") or []))
        allow_names = sorted((set(self._driver_allow_names) | set(sync.get("allow_names") or []))
                             - set(block_names))
        guard.enabled = True
        guard.set_lists(block_names=block_names, allow_names=allow_names)
        guard.hashes = tuple(bytes.fromhex(h) for h in merged_hashes if len(h) == 64)
        status = guard.apply()
        self._driver_control_sync = {
            "active": bool(sync.get("active")),
            "enabled": bool(sync.get("enabled")),
            "rules": int(sync.get("rules") or 0),
            "exceptions": int(sync.get("exceptions") or 0),
            "block_names": len(sync.get("block_names") or []),
            "allow_names": len(sync.get("allow_names") or []),
            "hashes": len(sync.get("hashes") or []),
            "allowed_hashes": len(sync.get("allowed_hashes") or []),
            "kernel_block_count": status.get("block_count"),
            "kernel_allow_count": status.get("allow_count"),
            "kernel_hash_count": status.get("hash_count"),
            "error": str(status.get("error") or status.get("hash_error") or sync.get("error") or ""),
            "updated_at": time.time(),
        }
        if isinstance(self._driver_blocklist, dict):
            self._driver_blocklist["control_sync"] = dict(self._driver_control_sync)
        ok = not status.get("error") and not status.get("hash_error")
        return {"ok": ok, "status": status, "sync": dict(self._driver_control_sync)}

    def _start_driver_block(self) -> None:
        from .driver_blocklist import hashes as blocklist_hashes, load as load_blocklist

        document = load_blocklist()
        digest_list = blocklist_hashes()
        control = self._driver_control_policy()
        allow_hex = set(control.get("allowed_hashes") or [])
        digest_hex = _digest_hex_list(digest_list)
        extra_hex = [item for item in (control.get("hashes") or []) if item not in allow_hex]
        merged_hex = [item for item in dict.fromkeys(digest_hex + extra_hex) if item not in allow_hex]
        merged_hashes = tuple(bytes.fromhex(item) for item in merged_hex if len(item) == 64)
        block_names = sorted(set(self._driver_block_names) | set(control.get("block_names") or []))
        allow_names = sorted((set(self._driver_allow_names) | set(control.get("allow_names") or []))
                             - set(block_names))
        self._driver_passport.set_lists(
            blocked_names=set(self._driver_block_names),
            allowed_names=set(self._driver_allow_names),
            blocked_hashes=set(digest_hex),
        )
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
            enabled=True, block_names=tuple(block_names),
            allow_names=tuple(allow_names), hashes=merged_hashes)
        status = guard.apply()
        self._driver_guard = guard
        self._driver_guard_ready = bool(
            status.get("enabled") and not status.get("error") and not status.get("hash_error")
            and int(status.get("hash_count") or 0) == len(merged_hex))
        self._driver_blocklist["delivered"] = int(status.get("hash_count") or 0)
        self._driver_blocklist["requested"] = len(merged_hex)
        self._driver_blocklist["control_sync"] = {
            "active": bool(control.get("active")),
            "enabled": bool(control.get("enabled")),
            "rules": int(control.get("rules") or 0),
            "exceptions": int(control.get("exceptions") or 0),
            "block_names": len(control.get("block_names") or []),
            "allow_names": len(control.get("allow_names") or []),
            "hashes": len(control.get("hashes") or []),
            "allowed_hashes": len(control.get("allowed_hashes") or []),
            "kernel_block_count": status.get("block_count"),
            "kernel_allow_count": status.get("allow_count"),
            "kernel_hash_count": status.get("hash_count"),
            "error": str(control.get("error") or ""),
            "updated_at": time.time(),
        }
        self._driver_control_sync = dict(self._driver_blocklist["control_sync"])
        if status.get("hash_error"):
            self._startup_warnings.append(
                f"驱动 SHA-256 名单未下发：{status.get('hash_error')}")
        if status.get("error"):
            self._startup_warnings.append(
                f"漏洞驱动拦截未启用：{status.get('error') or 'R0 驱动不可用'}")
            return
        if (not status.get("hash_error")
                and int(status.get("hash_count") or 0) != len(merged_hex)):
            self._startup_warnings.append(
                f"驱动哈希名单下发不完整：内核 {int(status.get('hash_count') or 0)}"
                f"/{len(merged_hex)} 条（请确认驱动为 0.13.13+）")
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
                    collected: dict[str, Any] = {}
                    batch = evaluate_client_batch(client, collect=collected)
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
                # 0.17.0 进程命令行回调 + 系统模式映像加载回调接入高级防护策略。
                try:
                    center = self._advanced_init()
                    if center is not None:
                        center.poll_kernel_bridge(client, images=collected.get("images") or [])
                except Exception as exc:  # noqa: BLE001 - 桥接失败不能中断原有遥测
                    self._last_error = f"内核回调桥: {type(exc).__name__}: {exc}"

        thread = threading.Thread(target=_loop, name="DreamAV-R0-Telemetry", daemon=True)
        self._r0_telemetry_thread = thread
        thread.start()

    def _record_r0_telemetry(self, item: dict[str, Any]) -> None:
        event = item.get("normalized") or {}
        name = str(event.get("event") or "")
        kind = "registry" if name.startswith("reg_") else "process"
        if name == "process_load_image":
            image_path = str(event.get("image") or event.get("path") or "")
            if image_path.lower().endswith(".sys") and hasattr(self, "_driver_passport"):
                try:
                    self.check_driver_passport(image_path, emit=True)
                except Exception as exc:  # noqa: BLE001 - 护照失败不影响遥测
                    self._last_error = f"驱动准入护照: {type(exc).__name__}: {exc}"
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
            blocker=(self._bruteforce_monitor_blocker
                     if (self.bruteforce_block or self.bruteforce_action == "ask") else None),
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
        decision: dict[str, Any] = {}
        attempted_block = False
        center = self._advanced_init()
        if center is not None and ip:
            try:
                decision = center.brute.handle_detection(detection)
                if (decision.get("action") == "block" and not detection.get("blocked")
                        and self.bruteforce_block):
                    # 永久黑名单或询问确认需要立即封禁；临时黑名单已有监控器处理。
                    if decision.get("reason") == "permanent_blacklist":
                        block_result = self._block_remote_ip(ip, ttl=self.bruteforce_block_s)
                        attempted_block = True
                        decision = {**decision, "enforce_result": block_result}
            except Exception as exc:  # noqa: BLE001
                decision = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        self._emit(
            "network", "observed", ip, str(detection.get("severity") or "high"),
            score=float(detection.get("score") or 0.0),
            detail=str(detection.get("detail") or ""),
            rule=str(detection.get("rule") or "bruteforce.detected"),
            ip=ip, source="bruteforce",
            count=int(detection.get("count") or 0),
            protocol=str(detection.get("protocol") or ""),
            blocked=bool(detection.get("blocked") or
                         (attempted_block and decision.get("enforce_result", {}).get("ok"))),
            block_error=str(detection.get("block_error") or ""),
            brute_decision=str(decision.get("action") or ""),
            decision_id=str(decision.get("id") or ""),
            decision_status=str(decision.get("status") or ""),
            question=str(decision.get("question") or ""),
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
        center = self._advanced_init()
        brute_extra: dict[str, Any] = {}
        if center is not None:
            try:
                b = center.brute.status()
                brute_extra = {
                    "action": b.get("action", self.bruteforce_action),
                    "pending": b.get("pending") or [],
                    "permanent_blacklist": b.get("permanent_blacklist") or [],
                    "permanent_allowlist": b.get("permanent_allowlist") or [],
                    "trusted_ips": b.get("trusted_ips") or [],
                }
            except Exception:  # noqa: BLE001
                brute_extra = {}
        if monitor is None:
            return {
                "enabled": bool(self.bruteforce_defense),
                "active": False,
                "block": bool(self.bruteforce_block),
                "threshold": self.bruteforce_threshold,
                "window_s": self.bruteforce_window,
                "error": "" if not self.bruteforce_defense else "监控未启动",
                **brute_extra,
            }
        status = monitor.status()
        status["active"] = True
        status["enabled"] = bool(self.bruteforce_defense)
        status["block"] = bool(self.bruteforce_block)
        status["running"] = True
        status.update({k: v for k, v in brute_extra.items() if k not in status or k in ("action", "pending")})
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
                    "memory_quarantine", "memory_hvm_recheck", "memory_hvm_user_read",
                    "memory_guard_mode"):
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
            "memory_hvm_recheck": self.memory_policy.hvm_recheck,
            "memory_hvm_user_read": self.memory_policy.hvm_user_read,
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
            "hvm_recheck": {
                "enabled": bool(self.memory_policy.hvm_recheck),
                "checked": 0, "errors": 0, "last_summary": {},
                "rechecker": {"enabled": bool(self.memory_policy.hvm_recheck)},
            },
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
        hvm_recheck = as_bool(pick("hvm_recheck", "memory_hvm_recheck",
                                   default=self.memory_policy.hvm_recheck),
                              self.memory_policy.hvm_recheck)
        hvm_user_read = as_bool(pick("hvm_user_read", "memory_hvm_user_read",
                                     default=self.memory_policy.hvm_user_read),
                                self.memory_policy.hvm_user_read)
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
                quarantine_backup=quarantine, hvm_recheck=hvm_recheck,
                hvm_user_read=hvm_user_read, guard_mode=guard_mode)
            persist_error = self._save_memory_policy()
            if hasattr(self, "_policy_snapshot_store"):
                try:
                    self._refresh_policy_snapshot(emit=True)
                except Exception as exc:  # noqa: BLE001
                    self._last_error = f"策略快照刷新: {type(exc).__name__}: {exc}"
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
        hvm = finding.get("hvm_recheck") if isinstance(finding.get("hvm_recheck"), dict) else None
        hvm_extra: dict[str, Any] = {}
        if hvm:
            hvm_extra = {
                "hvm_outcome": hvm.get("outcome"),
                "hvm_verdict": hvm.get("verdict"),
                "hvm_reasons": list(hvm.get("reasons") or [])[:6],
                "hvm_confidence_score": hvm.get("confidence_score"),
            }
            if hvm.get("outcome"):
                detail += f"；HVM 双视图复核：{hvm.get('outcome')}"
        with self._lock:
            self._counts["memory_events"] += 1
        verdict = "malicious" if high else "suspicious"
        score = 1.0 if high else 0.3
        if not high or self.memory_policy.action == "record":
            self._emit("memory", "observed", path, verdict, score,
                       detail=detail, pid=pid, name=name,
                       memory_address=hex(address), signature=signature,
                       confidence=confidence, layer="monitor", **hvm_extra)
            return
        if self.memory_policy.action == "prompt":
            manager = self._prompts
            if manager is None:
                self._emit("memory", "observed", path, verdict, score,
                           detail=f"{detail}；询问队列不可用，未处置",
                           pid=pid, name=name, memory_address=hex(address),
                           signature=signature, layer="prompt", **hvm_extra)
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
                           layer="prompt", **hvm_extra)
            elif status == "full":
                self._emit("memory", "observed", path, "malicious", 1.0,
                           detail=f"{detail}；询问队列已满，未处置",
                           pid=pid, name=name, memory_address=hex(address),
                           signature=signature, layer="prompt", **hvm_extra)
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
        hvm = finding.get("hvm_recheck") if isinstance(finding.get("hvm_recheck"), dict) else None
        hvm_extra: dict[str, Any] = {}
        if hvm:
            hvm_extra = {
                "hvm_outcome": hvm.get("outcome"),
                "hvm_verdict": hvm.get("verdict"),
                "hvm_confidence_score": hvm.get("confidence_score"),
            }
        event = self._emit(
            "memory", "cleared" if cleared else "failed", path,
            "malicious" if cleared else "error", 1.0 if cleared else 0.0,
            detail=detail, pid=pid, name=name, memory_address=hex(address),
            signature=signature, quarantine=backup_status,
            layer=layer, error=error, backend=clear_method or "kernel-failed",
            **hvm_extra)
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
            "rule_studio": {},
            "ai": {},
            "advanced": {},
            "realtime_scan": self._realtime_status(None),
            "hvm_recheck": {},
            "enhanced_defense": {},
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
        enhanced_status = self.enhanced_defense_status(memory=memory_status)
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
            "adaptive_defense": self.adaptive_status(),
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
            "hvm_recheck": enhanced_status["hvm_recheck"],
            "enhanced_defense": enhanced_status,
            "rule_studio": self._rule_studio.status(),
            "ai": self._ai.status(),
            "advanced": self.advanced_status(),
            "system_events": self.system_events_status(),
            "realtime_scan": self._realtime_status(scan),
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

    def _realtime_status(self, scan: Any) -> dict[str, Any]:
        """实时文件扫描状态：配置 + 烛龙/HVM 就绪 + 快速通道统计。"""
        out: dict[str, Any] = {
            "display_name": "烛龙实时文件扫描",
            "enabled": bool(self.realtime_scan),
            "hvm_enabled": bool(self.realtime_hvm),
            "hvm_seconds": self.realtime_hvm_seconds,
            "auto_repair": bool(self.realtime_repair),
            "fast_scan_threshold_mb": self.realtime_fast_scan_mb,
            "file_debounce": self.file_debounce,
            "file_stable_age": self.file_stable_age,
            "pending_external": len(self._pending_external),
        }
        engine_info: dict[str, Any] | None = None
        fn = getattr(scan, "engine_status", None) if scan is not None else None
        if callable(fn):
            try:
                engine_info = fn()
            except Exception as exc:  # noqa: BLE001
                engine_info = {"error": f"{type(exc).__name__}: {exc}"}
        out["engine"] = engine_info if isinstance(engine_info, dict) else {}
        return out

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
            "pending_external": len(self._pending_external),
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

    # ------------------------------------------------------------ API 处置记忆管理
    def _api_prompt_store(self) -> PromptManager | None:
        """运行中使用活动 PromptManager；未运行时读取/维护已持久化决策文件。"""
        manager = self._prompts
        if manager is not None:
            return manager
        data_dir = getattr(self, "data_dir", None)
        if data_dir is None:
            return None
        try:
            return PromptManager(Path(data_dir) / "guard" / "decisions.json")
        except Exception:  # noqa: BLE001 - 记忆文件损坏不应中断界面查询
            return None

    def api_prompt_decisions(self) -> list[dict[str, Any]]:
        """列出已记住的 API 主动防御处置选择（可跨重启查看/撤销）。"""
        manager = self._api_prompt_store()
        if manager is None:
            return []
        try:
            from .api_defense import DETECTOR_LABELS
        except Exception:  # noqa: BLE001
            DETECTOR_LABELS = {}
        items: list[dict[str, Any]] = []
        for row in manager.decisions():
            meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
            if meta.get("kind") != "api":
                continue
            detector = str(meta.get("detector") or "")
            label = str(meta.get("detector_label") or "") or DETECTOR_LABELS.get(detector, detector)
            created = float(row.get("created") or 0.0)
            items.append({
                "key": row.get("key") or "",
                "action": row.get("action") or "",
                "action_label": "拦截" if row.get("action") == "block" else "放行",
                "detector": detector,
                "label": label,
                "image": str(meta.get("image") or ""),
                "created": created,
                "created_text": (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(created))
                                 if created > 0 else ""),
                "kind": "api",
            })
        return items

    def forget_api_prompt_decision(self, key: str) -> dict[str, Any]:
        manager = self._api_prompt_store()
        if manager is None:
            return {"ok": False, "error": "主动防御未启动且无法读取处置记忆"}
        key = str(key or "").strip()
        if not key:
            return {"ok": False, "error": "缺少记忆键"}
        target = next((row for row in manager.decisions()
                       if row.get("key") == key
                       and (row.get("meta") or {}).get("kind") == "api"), None)
        if target is None:
            return {"ok": False, "error": "未找到该 API 处置记忆"}
        removed = manager.forget(key)
        return {"ok": bool(removed), "removed": bool(removed), "key": key}

    def clear_api_prompt_decisions(self) -> dict[str, Any]:
        manager = self._api_prompt_store()
        if manager is None:
            return {"ok": True, "removed": 0}
        removed = 0
        for row in manager.decisions():
            meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
            if meta.get("kind") == "api" and manager.forget(str(row.get("key") or "")):
                removed += 1
        return {"ok": True, "removed": removed}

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
                    "audit": self.rules.audit(),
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
                    self._file_watcher.configure(self._watch_roots(),
                                                 policy=self._realtime_watch_policy())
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
            self._file_watcher.configure(self._watch_roots(), policy=self._realtime_watch_policy())
            self._file_watcher.start()
        self._configure_registry()
        self._subscription_generation = self.rules.snapshot[0]
        self._policy_sync_error = ""

    def _after_rules_changed(self, changed: bool) -> None:
        self._report_policy_source("")
        if hasattr(self, "_policy_snapshot_store"):
            try:
                self._refresh_policy_snapshot(emit=bool(changed))
            except Exception as exc:  # noqa: BLE001 - 快照刷新失败不能阻断规则变更
                self._last_error = f"策略快照刷新: {type(exc).__name__}: {exc}"
        if changed:
            self._pending_files.clear()
            self._pending_external.clear()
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

    def _realtime_watch_policy(self) -> dict[str, Any]:
        """Rust 实时监控过滤/聚合策略；与 Python 旧路径保持同一安全边界。"""
        sensitive_prefixes: set[str] = set()
        sensitive_paths: set[str] = set()
        for target in self.vault.targets:
            try:
                sensitive_prefixes.add(winapi.norm_path(target.path))
            except Exception:  # noqa: BLE001
                continue
        if self.watch_autostart:
            for item in _startup_dirs():
                try:
                    sensitive_prefixes.add(winapi.norm_path(item))
                except Exception:  # noqa: BLE001
                    continue
        if self.decoys_enabled and self.decoys.enabled:
            try:
                sensitive_prefixes.add(winapi.norm_path(self.decoys.root))
                sensitive_paths.update(self.decoys.expected_paths())
            except Exception:  # noqa: BLE001
                pass
        rules_path = getattr(self.rules, "path", None)
        if rules_path:
            try:
                sensitive_paths.add(winapi.norm_path(rules_path))
            except Exception:  # noqa: BLE001
                pass
        ignore_prefixes = [
            winapi.norm_path(self.data_dir),
            winapi.norm_path(self.data_dir / "quarantine"),
            winapi.norm_path(self.data_dir / "guard" / "backup"),
            winapi.norm_path(PROJECT_ROOT / ".venv"),
            winapi.norm_path(PROJECT_ROOT / "tools"),
            winapi.norm_path(PROJECT_ROOT / "dist"),
            winapi.norm_path(PROJECT_ROOT / "__pycache__"),
            winapi.norm_path(PROJECT_ROOT / "node_modules"),
        ]
        try:
            rules = list(self.rules.snapshot[1].rules)
        except Exception:  # noqa: BLE001
            rules = []
        # 将启用的文件规则模式下发给 Rust 预过滤：精确路径/前缀与 *、? 通配在
        # Rust 内直接匹配，未命中的原始通知不再逐条进入 Python。仅当规则含
        # fnmatch 字符类 [ 等 Rust 不支持的语法时回退 emit_all 全量转发，保证
        # 旧行为与规则语义不变。
        rule_patterns: list[str] = []
        emit_all = False
        for rule in rules:
            if not (rule.enabled and rule.target == "file"):
                continue
            try:
                pat = norm_pattern(rule.pattern)
            except Exception:  # noqa: BLE001
                pat = ""
            if not pat or "[" in pat or "]" in pat:
                emit_all = True
                continue
            rule_patterns.append(pat)
        return {
            "sensitive_prefixes": sorted(sensitive_prefixes),
            "sensitive_paths": sorted(sensitive_paths),
            "ignore_prefixes": sorted(set(ignore_prefixes)),
            "emit_all": bool(emit_all),
            "rule_patterns": sorted(set(rule_patterns)),
            "ransomware_enabled": bool(self.ransomware_burst),
            "ransomware_window_ms": int(max(0.0, float(self.ransomware_window)) * 1000),
            "ransomware_threshold": int(max(1, self.ransomware_threshold)),
            "ransomware_cooldown_ms": int(max(0.0, float(self.ransomware_cooldown)) * 1000),
            "debounce_ms": int(max(0.0, float(self.file_debounce)) * 1000),
            "stable_age_ms": int(max(0.0, float(self.file_stable_age)) * 1000),
            "max_file_bytes": int(self.max_file_bytes),
            "ransom_ext": sorted(self._RANSOM_EXT),
            "interesting_ext": sorted(EXECUTABLE_EXT),
            "skip_ext": sorted(SKIP_SCAN_EXT),
            "internal_name_prefixes": ["~$", *INTERNAL_TEMP_PREFIXES],
        }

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
        try:
            rule_list = list(self.rules.snapshot[1].rules)
        except Exception:  # noqa: BLE001
            rule_list = []
        for rule in rule_list:
            if not (rule.enabled and rule.target == "file"):
                continue
            # 内置文件规则由受保护目标/启动目录覆盖，不额外为它们挂整目录递归监控
            # （例如 DreamAV.exe 规则不应导致整个项目目录被递归监听）。
            if str(getattr(rule, "source", "") or "").lower() == "builtin":
                continue
            root = _file_rule_watch_root(rule.pattern)
            if root is not None:
                roots.append((root, True))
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

    def _next_pending_deadline(self) -> float | None:
        with self._reconfig_lock:
            deadlines = [item.ready for item in self._pending_files.values()]
            deadlines.extend(item.ready for item in self._pending_external.values())
        return min(deadlines) if deadlines else None

    def _wake_file_loop(self) -> None:
        """外部线程排入待扫描文件后立即唤醒文件调度线程。"""
        queue_obj = getattr(self, "_file_queue", None)
        if queue_obj is None:
            return
        try:
            queue_obj.put_nowait((0, None))
        except queue.Full:
            pass

    def _file_loop(self) -> None:
        while not self._stop.is_set():
            timeout = 0.2
            deadline = self._next_pending_deadline()
            if deadline is not None:
                delay = deadline - time.monotonic()
                timeout = 0.0 if delay <= 0 else min(0.2, delay + 0.001)
            try:
                change = (self._file_queue.get_nowait() if timeout <= 0
                          else self._file_queue.get(timeout=timeout))
            except queue.Empty:
                change = None
            if change is not None:
                generation, file_change = change
                if file_change is not None:
                    try:
                        self._handle_file_change(file_change, generation=generation)
                    except Exception as exc:  # noqa: BLE001 - 单个事件失败不影响监控
                        self._note_error("文件事件", f"{type(exc).__name__}: {exc}")
            try:
                with self._reconfig_lock:
                    self._drain_pending_files()
                    self._drain_pending_external()
            except Exception as exc:  # noqa: BLE001
                self._note_error("文件扫描调度", f"{type(exc).__name__}: {exc}")

    # ------------------------------------------------------------ 勒索行为
    _RANSOM_EXT = {
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".rtf",
        ".csv", ".md", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff",
        ".psd", ".ai", ".svg", ".zip", ".rar", ".7z", ".mp3", ".mp4", ".mov",
        ".avi", ".mkv", ".wav", ".flac", ".sql", ".mdb", ".bak", ".vhd", ".vhdx",
    }

    def _zero_trust_file_check(self, path: str, trigger: str) -> dict[str, Any] | None:
        """把文件篡改/勒索突发登记到零信任守卫；来源未归因时不冒充已阻断。"""
        center = self._advanced
        guard = getattr(center, "zero_trust", None) if center is not None else None
        if guard is None or not path:
            return None
        try:
            result = guard.check("", str(path))
            if isinstance(result, dict):
                result = dict(result)
                result["trigger"] = trigger
                result["attribution"] = "unknown"
                result["enforced"] = False
            return result
        except Exception:  # noqa: BLE001 - 零信任联动失败不影响主告警
            return None

    def _burst_path_blocked(self, path: str) -> bool:
        try:
            norm = winapi.norm_path(path)
        except Exception:  # noqa: BLE001
            return True
        blocked = (
            os.environ.get("SystemRoot") or r"C:\Windows",
            os.environ.get("ProgramFiles") or r"C:\Program Files",
            os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)",
            os.environ.get("ProgramData") or r"C:\ProgramData",
        )
        for item in blocked:
            base = winapi.norm_path(item)
            if norm == base or norm.startswith(base + "\\"):
                return True
        data_root = winapi.norm_path(self.data_dir)
        return norm == data_root or norm.startswith(data_root + "\\")

    def _report_ransomware_burst(self, key: str, sample_path: str, count: int) -> None:
        """勒索批量改写告警的公共出口（Python 计数路径与 Rust 突发事件共用）。"""
        if self._burst_path_blocked(sample_path):
            return
        zt = self._zero_trust_file_check(sample_path, "ransomware.burst")
        zt_note = ""
        if zt and zt.get("protected"):
            zt_note = f"；零信任文件守卫已登记（模式 {zt.get('action') or 'ask'}，来源未归因，未自动阻断）"
        self._emit("file", "observed", key, "critical",
                   detail=f"短时间内 {count} 个文档/图片/数据文件被改写，"
                          f"疑似勒索软件批量加密；当前为只告警，未自动处置{zt_note}",
                   rule="ransomware.burst", count=count,
                   window_s=round(self.ransomware_window, 1),
                   zero_trust_protected=bool(zt and zt.get("protected")),
                   zero_trust_action=str((zt or {}).get("action") or ""),
                   attribution="unknown", enforced=False)
        self._correlator.observe_signal(
            "ransomware", "ransomware.burst", path=key,
            detail=f"短时间内 {count} 个数据文件被改写",
            severity="critical")

    def _handle_file_burst(self, change: winapi.FileChange, *, generation: int | None = None) -> None:
        with self._reconfig_lock:
            watcher = self._file_watcher
            if (self._stop.is_set()
                    or (generation is not None and generation != self.rules.snapshot[0])
                    or (watcher is not None and not watcher.accepts(change))):
                return
            with self._lock:
                self._counts["file_events"] += 1
                if not self._burst_path_blocked(change.path):
                    self._burst_alerts += 1
        count = int(change.count or self.ransomware_threshold)
        self._report_ransomware_burst(
            winapi.norm_path(change.root), change.path, count)

    def _observe_file_burst(self, path: str, root: str = "") -> None:
        """短窗口内大量数据文件被改写 → 一次 critical 告警（不自动处置）。

        这是 Python 降级路径；Rust 原生 watcher 在 Rust 内完成同一统计并发送
        ``burst`` 事件，避免逐文件事件进入 Python。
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
        if self._burst_path_blocked(path):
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
            sample_path = next(reversed(bucket)) if bucket else norm
            bucket.clear()
            self._burst_cooldown[key] = now
            self._burst_alerts += 1
        self._report_ransomware_burst(key, sample_path, count)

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
        if change.action == "burst":
            self._handle_file_burst(change, generation=generation)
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
                    if decoy_state in ("changed", "missing"):
                        zt = self._zero_trust_file_check(path, "ransomware.decoy")
                    else:
                        zt = None
                    zt_note = ""
                    if zt and zt.get("protected"):
                        zt_note = (f"；零信任文件守卫已登记（模式 {zt.get('action') or 'ask'}，"
                                   f"来源未归因，未自动阻断）")
                    self._emit(
                        "file", "tampered" if decoy_state in ("changed", "missing") else "observed",
                        path, "critical",
                        detail=f"勒索诱饵收到 {change.action} 通知；不能据此判断来源，未采取阻断{zt_note}。",
                        rule="ransomware.decoy", change_action=change.action, root=change.root,
                        decoy_state=decoy_state,
                        zero_trust_protected=bool(zt and zt.get("protected")),
                        zero_trust_action=str((zt or {}).get("action") or ""),
                        attribution="unknown", enforced=False,
                    )
                    if decoy_state in ("changed", "missing"):
                        self._correlator.observe_signal(
                            "ransomware", "ransomware.decoy", path=path,
                            detail=f"勒索诱饵被触碰：{Path(path).name}（{change.action}）",
                            severity="critical")
                    return
            if self._handle_protected_change(path, change.action):
                return
            file_rule = None if removed else self.rules.match_file_rule(path)
            scan_root = self._file_scan_root(path)
            startup = self.watch_autostart and self._is_startup_path(path)
            if scan_root is None and not startup and file_rule is None:
                return
            pending_signature: tuple[int, int, int, int] | None = None
            if not removed:
                try:
                    info = os.lstat(path)
                except OSError:
                    return
                if not stat.S_ISREG(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    return
                pending_signature = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
            if scan_root is not None and not change.burst_counted:
                self._observe_file_burst(path, scan_root)
            if removed:
                return
            if file_rule is not None and self._handle_user_file_rule(change, file_rule):
                return
            if startup:
                self._handle_startup_file(change)
            elif scan_root is not None and not self._is_scan_ignored(path):
                # Rust sidecar 候选事件已完成 debounce/稳定期校验：直接以当前
                # lstat 签名排入就绪队列（drain 仍会复核签名与 mtime，变动则回退去抖），
                # 去掉 Python 侧额外的 200ms 等待与首轮签名不匹配造成的二次等待。
                self._schedule_pending_file(
                    change, delay=0.0 if change.stabilized else None,
                    signature=pending_signature,
                )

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
                               overflow_parent: tuple[int, int, int] | None = None,
                               signature: tuple[int, int, int, int] | None = None) -> bool:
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
        self._pending_files[key] = _PendingFile(change, ready, overflow_parent, signature=signature)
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
                root = self._external_scan_root(path, kind, wesp_external=bool(extra.get("wesp_external")))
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
            if not extra.get("heuristic_source"):
                derived = self._heuristic_source_for_path(path, extra)
                if derived:
                    extra = {**extra, "heuristic_source": derived}
            if change is not None and kind == "file":
                urgent = _urgent_scan_priority(path, extra)
                if urgent is not None:
                    extra = {**extra, "scan_priority": urgent}
            return self._scan.submit(path, kind, extra, generation=active)

    def _heuristic_source_for_path(self, path: str, extra: dict[str, Any] | None = None) -> str:
        """识别 U 盘/下载/Web 高启发范围；未识别返回空字符串。"""
        data = extra or {}
        explicit = str(data.get("heuristic_source") or data.get("source") or "").strip().lower()
        if explicit in ("usb", "removable", "external", "u盘", "外置存储"):
            return "usb"
        if explicit in ("download", "downloaded", "downloader", "下载"):
            return "download"
        if explicit in ("web", "browser", "tls_proxy", "http", "https"):
            return "web"
        raw = str(path or "")
        if not raw:
            return ""
        try:
            if os.name == "nt":
                root = Path(raw).anchor or raw[:3]
                if root and int(winapi.kernel32.GetDriveTypeW(root)) == 2:
                    return "usb"
        except Exception:  # noqa: BLE001 - 驱动类型探测失败按普通路径处理
            pass
        try:
            profile = os.environ.get("USERPROFILE") or str(Path.home())
            downloads = os.path.join(profile, "Downloads")
            if _within(raw, downloads):
                return "download"
            rows = data.get("entry") if isinstance(data.get("entry"), dict) else None
            if rows and _within(raw, downloads):
                return "download"
        except Exception:  # noqa: BLE001
            pass
        return ""

    def _wesp_scan_root(self, path: str) -> str | None:
        """WESP 文件事件允许的实时扫描范围（与 WESP 文件过滤口径一致）。

        WESP 会报告 Temp/Downloads/Desktop/Startup/Public/AppData 中的可执行文件落地；
        这些目录常常不在 Guard 的 ``dirs`` 里。若仍按旧逻辑直接拒绝，WESP 事件就
        只能记为「仅告警」。这里把 WESP 已按扩展名/目录筛选过的事件纳入实时扫描，
        以文件所在父目录作为固定根，避免跨目录令牌替换风险。
        """
        if _ext(path) not in WESP_SCAN_EXT or self._scan_excluded(path):
            return None
        try:
            norm = winapi.norm_path(path)
        except OSError:
            return None
        lower = norm.lower()
        project = winapi.norm_path(PROJECT_ROOT).lower().rstrip("\\")
        data_root = winapi.norm_path(self.data_dir).lower().rstrip("\\")
        if lower.startswith(project + "\\") or lower.startswith(data_root + "\\"):
            return None
        base = os.path.basename(lower)
        if base.startswith(INTERNAL_TEMP_PREFIXES) or base.startswith("~$"):
            return None
        if not any(token in lower for token in WESP_PATH_TOKENS):
            return None
        parent = str(Path(path).parent)
        try:
            winapi.safe_file_path(path)
            if not os.path.isdir(parent):
                return None
        except OSError:
            return None
        return winapi.norm_path(parent)

    def _external_scan_root(self, path: str, kind: str, *, wesp_external: bool = False) -> str | None:
        if self._scan_excluded(path):
            return None
        if wesp_external:
            root = self._wesp_scan_root(path)
            if root is not None:
                return root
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
                root = self._external_scan_root(
                    path, task.kind, wesp_external=bool(task.extra.get("wesp_external")))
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
                if item.signature != signature or time.time() - info.st_mtime < self.file_stable_age:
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

    def _drain_pending_external(self) -> None:
        """WESP 等外部文件事件：等文件写入静默后提交，避免扫到半成品。"""
        now = time.monotonic()
        due = [key for key, item in self._pending_external.items() if item.ready <= now]
        for key in due[:200]:
            if self._stop.is_set():
                return
            item = self._pending_external[key]
            path = item.path
            try:
                info = os.lstat(path)
            except OSError:
                self._pending_external.pop(key, None)
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                self._pending_external.pop(key, None)
                continue
            if info.st_size <= 0 or info.st_size > self.max_file_bytes:
                self._pending_external.pop(key, None)
                with self._lock:
                    self._counts["skipped"] += 1
                continue
            signature = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
            if item.signature != signature or time.time() - info.st_mtime < self.file_stable_age:
                item.signature = signature
                item.attempts += 1
                if item.attempts < 12:
                    item.ready = now + min(self.file_debounce, 0.15)
                    continue
                self._pending_external.pop(key, None)
                with self._lock:
                    self._counts["skipped"] += 1
                continue
            self._pending_external.pop(key, None)
            extra: dict[str, Any] = {"source": item.source, "external": True}
            if item.wesp_external:
                extra["wesp_external"] = True
            if not self._submit_scan(path, "file", extra):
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
    @staticmethod
    def _process_context(pid: Any) -> dict[str, Any]:
        """采集事件时刻的父子链快照（当前进程 → 父进程 → …），供威胁溯源离线还原进程树。

        只读 psutil，任何进程退出/权限不足都静默降级为空字典，不影响事件上报。
        """
        if not pid or psutil is None:
            return {}
        try:
            pid_int = int(pid)
        except (TypeError, ValueError):
            return {}
        if pid_int <= 4:
            return {}
        try:
            cursor = psutil.Process(pid_int)
        except Exception:  # noqa: BLE001 - 进程可能已退出
            return {}
        rows: list[dict[str, Any]] = []
        parent_pid, parent_name = 0, ""
        for depth in range(8):
            try:
                ppid = int(cursor.ppid() or 0)
                try:
                    path = str(cursor.exe() or "")
                except Exception:  # noqa: BLE001 - 权限不足时保留名称即可
                    path = ""
                row = {"pid": int(cursor.pid), "ppid": ppid,
                       "name": str(cursor.name() or ""), "path": path}
            except Exception:  # noqa: BLE001
                break
            if depth == 1:
                parent_pid, parent_name = row["pid"], row["name"]
            rows.append(row)
            if ppid <= 4 or ppid == row["pid"]:
                break
            try:
                parent = cursor.parent()
            except Exception:  # noqa: BLE001
                parent = None
            if parent is None:
                break
            cursor = parent
        context: dict[str, Any] = {}
        if rows:
            context["ancestry"] = rows
            if rows[0].get("ppid"):
                context["ppid"] = rows[0]["ppid"]
        if parent_pid > 4:
            context["parent_pid"] = parent_pid
            if parent_name:
                context["parent"] = parent_name
        return context

    def _terminate_observed_process(self, pid: int, name: str) -> tuple[bool, str]:
        """终止已观察到的进程；校验进程名避免 PID 复用误杀。"""
        if not pid or psutil is None:
            return False, "缺少 PID 或 psutil 不可用"
        try:
            process = psutil.Process(int(pid))
            actual = process.name() or ""
            if name and actual and actual.casefold() != str(name).casefold():
                return False, f"进程名不一致（当前 {actual}）"
            self._terminate_with_psutil(process)
            with self._lock:
                self._counts["terminated"] += 1
            return True, ""
        except Exception as exc:  # noqa: BLE001
            return False, f"{type(exc).__name__}: {exc}"

    # ------------------------------------------------------------ 用户态策略回调
    @staticmethod
    def _resolve_driver_image_path(image: str) -> str:
        """把注册表 ImagePath 规范化成本机文件路径。"""
        text = str(image or "").strip().strip('"')
        if not text:
            return ""
        try:
            from .lateral import service_image_path

            text = service_image_path(text) or text
        except Exception:  # noqa: BLE001
            pass
        lower = text.casefold()
        if lower.startswith("\\??\\"):
            text = text[4:]
            lower = text.casefold()
        root = os.environ.get("SystemRoot") or r"C:\Windows"
        if lower.startswith("\\systemroot\\"):
            text = root.rstrip("\\") + "\\" + text[len("\\systemroot\\"):]
        elif lower.startswith("system32\\") or lower.startswith("\\system32\\"):
            text = root.rstrip("\\") + "\\" + text.lstrip("\\")
        try:
            text = os.path.expandvars(text)
        except Exception:  # noqa: BLE001
            pass
        return os.path.normpath(text) if text else ""

    @staticmethod
    def _inspect_driver_signature(path: str) -> dict[str, Any]:
        """校验驱动签名并区分 Windows WHQL 基础驱动与第三方未知签名驱动。"""
        info: dict[str, Any] = {
            "signature": "", "publisher": "", "signature_valid": None,
            "signature_type": "unknown", "whql": False, "error": "",
        }
        try:
            from .trust import _signature_state

            in_windows = is_under_windows(path)
            sig_type, subject, error = _signature_state(path, in_windows)
            subject = str(subject or "").strip()
            lowered = subject.casefold()
            valid = None if sig_type in ("unknown", "") else sig_type in ("embedded", "catalog")
            whql = bool(valid and (
                (sig_type == "catalog" and in_windows)
                or ("microsoft" in lowered and ("hardware compatibility" in lowered or "windows" in lowered))
            ))
            info.update(
                signature=subject if valid else sig_type,
                publisher=subject if valid else "",
                signature_valid=valid,
                signature_type=sig_type or "unknown",
                whql=whql,
                error=str(error or ""),
            )
        except Exception as exc:  # noqa: BLE001 - 签名探测失败不阻断驱动审计
            info["error"] = f"{type(exc).__name__}: {exc}"
        return info

    def _on_lifecycle_driver_load(self, service_name: str, row: dict[str, Any],
                                  image: str) -> None:
        """系统事件监控发现新运行驱动时，接入驱动控制做首次加载审计/未知签名提示。"""
        center = self._advanced_init()
        if center is None:
            return
        path = self._resolve_driver_image_path(image)
        if not path:
            return
        if not os.path.isfile(path):
            self._last_driver_callback_error = f"驱动文件不存在：{path}"
            return
        sig = self._inspect_driver_signature(path)
        driver_name = os.path.basename(path) or str(service_name)
        display = str(row.get("display_name") or service_name)
        try:
            from ..scan.file_meta import file_version
            driver_version = str(file_version(path) or "")
        except Exception:  # noqa: BLE001
            driver_version = ""
        try:
            result = center.driver.evaluate(
                path, initiator=f"service:{service_name}", version=driver_version,
                signature=str(sig.get("signature") or ""),
                publisher=str(sig.get("publisher") or ""),
                signature_valid=sig.get("signature_valid"), whql=bool(sig.get("whql")))
        except Exception as exc:  # noqa: BLE001
            self._last_driver_callback_error = f"{type(exc).__name__}: {exc}"
            self._note_error("驱动首次加载审计", self._last_driver_callback_error)
            return
        if not result.get("ok", True):
            self._last_driver_callback_error = str(result.get("error") or "驱动控制评估失败")
            return
        self._last_driver_callback_error = ""
        decision = str(result.get("decision") or "allow")
        first_load = bool(result.get("first_load"))
        if decision == "ignore":
            return
        if decision == "allow" and not first_load:
            return
        if decision == "ask":
            action, verdict = "ask", "high"
            detail = (f"首次加载未知签名驱动：{driver_name}（服务 {service_name}），"
                      f"策略要求询问；用户态仅审计并提示，驱动已记录待确认")
        elif decision in ("block", "blocked"):
            action, verdict = "observed", "high"
            detail = (f"首次加载未知签名驱动：{driver_name}（服务 {service_name}），"
                      f"策略要求阻止；用户态仅审计并提示，未卸载已运行驱动")
        elif first_load and decision in ("notify", "audit"):
            action, verdict = "observed", "medium"
            detail = (f"首次加载未知签名驱动：{driver_name}（服务 {service_name}，"
                      f"签名类型 {sig.get('signature_type') or 'unknown'}），已记录待确认")
        elif first_load:
            action, verdict = "observed", "info"
            detail = f"首次加载驱动：{driver_name}（服务 {service_name}，策略放行并记录）"
        else:
            action, verdict = "observed", "info"
            detail = f"驱动控制事件：{driver_name}（{result.get('detail') or result.get('reason') or decision}）"
        self._emit(
            "driver", action, path, verdict, detail=detail,
            rule="driver.first_load" if first_load else "driver.control",
            driver_name=driver_name, service_name=str(service_name), display_name=display,
            driver_path=path, initiator=f"service:{service_name}", first_load=first_load,
            driver_decision=decision, reason=str(result.get("reason") or ""),
            signature=str(sig.get("signature") or ""), publisher=str(sig.get("publisher") or ""),
            signature_type=str(sig.get("signature_type") or "unknown"),
            version=str(result.get("version") or driver_version),
            sha256=str(result.get("sha256") or ""),
            enforcement="user_mode_audit", service_state=int(row.get("state") or 0),
        )

    def _handle_user_install_event(self, center: Any, exe: str, pid: int, name: str,
                                   cmdline: str, context: dict[str, Any]) -> bool:
        """用户态进程观察到的安装程序接入软件安装拦截；返回是否已终止安装进程。"""
        thread = getattr(self, "_r0_telemetry_thread", None)
        if thread is not None and thread.is_alive():
            # 内核回调桥已负责安装检测与拓扑，用户态不重复评估。
            return False
        try:
            if is_under_windows(exe):
                return False
        except Exception:  # noqa: BLE001
            pass
        try:
            if not bool(center.install.snapshot().get("enabled", True)):
                return False
        except Exception:  # noqa: BLE001
            return False
        key = f"{pid}:{exe.casefold()}"
        now = time.monotonic()
        with self._lock:
            for old_key, seen_at in list(self._install_seen.items()):
                if now - seen_at > 15.0:
                    self._install_seen.pop(old_key, None)
            if key in self._install_seen and now - self._install_seen[key] < 2.0:
                return False
            self._install_seen[key] = now
        ancestry = context.get("ancestry") or []
        parent_path = ""
        if len(ancestry) > 1 and isinstance(ancestry[1], dict):
            parent_path = str(ancestry[1].get("path") or ancestry[1].get("name") or "")
        initiator = parent_path or exe
        result = center.install.evaluate(
            exe, cmdline or "", process_path=initiator, source="user_process_watcher")
        decision = str(result.get("decision") or "ignore")
        if decision == "ignore" or not result.get("ok", True):
            return False
        install_name = str(result.get("name") or name or os.path.basename(exe) or "安装程序")
        kind = str(result.get("kind") or "exe")
        silent_args = result.get("silent_args") or []
        silent_text = " ".join(str(a) for a in silent_args if str(a).strip())
        silent_suffix = f"，静默安装参数：{silent_text}" if silent_text else ""
        extra = {
            "rule": "install.guard", "installer_event_id": str(result.get("id") or ""),
            "installer_kind": kind, "installer_name": install_name,
            "silent_install": bool(result.get("silent")), "silent_args": silent_text,
            "user_rule": bool(result.get("user_rule")),
            "uac_inherited": bool(result.get("uac_inherited")), "install_decision": decision,
            "initiator": initiator, "pid": pid, "name": name, **context,
        }
        if decision == "ask":
            prompt_id = ""
            if self.ask and self._prompts is not None:
                try:
                    prompt = self._prompt_install_event(
                        center, result, exe, pid, name, kind, silent_suffix)
                    if prompt is not None:
                        prompt_id = str(prompt.get("id") or "")
                except Exception as exc:  # noqa: BLE001
                    self._note_error("软件安装询问", f"{type(exc).__name__}: {exc}")
            self._emit(
                "install", "ask", exe, "high",
                detail=(f"发现软件安装「{install_name}」（{kind}），等待用户确认{silent_suffix}；"
                        f"发起程序 {os.path.basename(initiator)}"),
                prompt_id=prompt_id, **extra)
            return False
        if decision == "notify":
            self._emit(
                "install", "observed", exe, "medium",
                detail=f"发现软件安装「{install_name}」（仅提示模式，未阻止）{silent_suffix}",
                **extra)
            return False
        if decision == "allow_audit":
            reason = str(result.get("detail") or "放行")
            self._emit(
                "install", "allowed", exe, "info",
                detail=f"软件安装放行：{install_name}（{reason}）{silent_suffix}",
                **extra)
            return False
        if decision in ("block", "blocked"):
            terminated, term_error = False, ""
            if self.mode == "protect":
                terminated, term_error = self._terminate_observed_process(pid, name)
            self._emit(
                "install", "blocked" if terminated else "observed", exe,
                "high", detail=f"软件安装被策略拒绝：{install_name}{silent_suffix}",
                terminated=terminated, error=term_error, **extra)
            return terminated
        return False

    def _prompt_install_event(self, center: Any, result: dict[str, Any], exe: str, pid: int,
                              name: str, kind: str, silent_suffix: str) -> dict[str, Any] | None:
        manager = self._prompts
        if manager is None:
            return None
        event_id = str(result.get("id") or "")
        install_name = str(result.get("name") or name or os.path.basename(exe))
        initiator = str(result.get("initiator") or exe)
        detail = (f"安装类型：{kind}{silent_suffix}；发起：{initiator}；"
                  "超时默认拒绝安装。允许后本次安装会话继承 UAC 授权 8 小时。")
        generation = self.rules.snapshot[0]

        def decide(decision: str, remember: bool) -> None:
            allow = decision == "allow"
            try:
                decided = center.install.decide(event_id, allow=allow, remember_uac=allow)
            except Exception as exc:  # noqa: BLE001
                self._emit("install", "failed", exe, "high",
                           detail=f"安装处置失败：{type(exc).__name__}: {exc}",
                           installer_event_id=event_id, pid=pid, name=name)
                return
            if not decided.get("ok"):
                return
            extra = {
                "rule": "install.guard", "installer_event_id": event_id,
                "installer_kind": kind, "installer_name": install_name,
                "user_rule": True, "pid": pid, "name": name, "layer": "prompt",
                "silent_args": str(result.get("silent_args") or ""),
            }
            if allow:
                self._emit("install", "allowed", exe, "info",
                           detail=f"用户允许安装「{install_name}」（UAC 授权继承 8 小时）",
                           **extra)
                return
            if self.mode == "protect":
                terminated, term_error = self._terminate_observed_process(pid, name)
                if terminated:
                    self._emit("install", "blocked", exe, "high",
                               detail=f"用户拒绝安装「{install_name}」，已终止安装进程",
                               terminated=True, **extra)
                else:
                    self._emit("install", "blocked", exe, "high",
                               detail=(f"用户拒绝安装「{install_name}」；"
                                       f"终止安装进程失败：{term_error or '进程可能已退出'}"),
                               terminated=False, error=term_error, **extra)
            else:
                self._emit("install", "observed", exe, "high",
                           detail=f"用户拒绝安装「{install_name}」（监控模式仅记录，未终止进程）",
                           terminated=False, **extra)

        return manager.ask(
            kind="install", title=f"发现软件安装：{install_name}", subject=exe,
            options=[{"action": "allow", "label": "允许安装"},
                     {"action": "reject", "label": "拒绝安装"}],
            default="reject", on_decide=decide, detail=detail,
            coalesce_key=(str(generation), "install", event_id), rule_id="install.guard")

    def _on_process(self, exe: str, pid: int, name: str, cmdline: str = "") -> None:
        generation = self.rules.snapshot[0]
        if self._stop.is_set():
            return
        with self._lock:
            self._counts["process_events"] += 1
        context = self._process_context(pid)
        # 程序执行控制：先消费文件解除占用 30 秒临时规则与自定义执行控制规则。
        exec_center = getattr(self, "_advanced", None)
        if exec_center is not None:
            try:
                exec_verdict = exec_center.execution.evaluate(exe, name=name)
            except Exception as exc:  # noqa: BLE001 - 策略读取失败不阻断原有流程
                exec_verdict = {"ok": False, "action": "none"}
                self._note_error("程序执行控制", f"{type(exc).__name__}: {exc}")
            exec_action = str(exec_verdict.get("action") or "none")
            if exec_action in ("block", "allow", "audit"):
                rule_info = exec_verdict.get("rule") or {}
                matched_name = str(rule_info.get("name") or "执行控制规则")
                detail = f"程序执行控制「{matched_name}」：{exec_verdict.get('detail') or exec_action}"
                extra_exec: dict[str, Any] = {
                    "rule": str(rule_info.get("id") or "execution.control"),
                    "exec_rule": matched_name, "exec_action": exec_action,
                    "temporary": bool(exec_verdict.get("temporary")),
                    "remaining_s": exec_verdict.get("remaining_s"),
                    "pid": pid, "name": name, **context,
                }
                if exec_action == "allow":
                    self._emit("process", "allowed", exe, "info", detail=detail,
                               silent=True, **extra_exec)
                    return
                if exec_action == "audit":
                    self._emit("process", "observed", exe, "info", detail=detail, **extra_exec)
                    # 仅审计：继续原有规则与扫描流程。
                else:
                    terminated, term_error = False, ""
                    if self.mode == "protect":
                        terminated, term_error = self._terminate_observed_process(pid, name)
                    if terminated:
                        self._emit("process", "blocked", exe, "high", detail=detail,
                                   blocked=True, terminated=True, **extra_exec)
                    elif self.mode == "protect":
                        self._emit("process", "failed", exe, "high",
                                   detail=f"{detail}；终止进程失败：{term_error or '未知原因'}",
                                   blocked=False, terminated=False, error=term_error, **extra_exec)
                    else:
                        self._emit("process", "observed", exe, "high",
                                   detail=f"{detail}（监控模式仅审计，未阻止）",
                                   blocked=False, terminated=False, **extra_exec)
                    return
            try:
                if self._handle_user_install_event(
                        exec_center, exe, pid, name, cmdline or "", context):
                    return
            except Exception as exc:  # noqa: BLE001 - 安装策略失败不阻断原有流程
                self._note_error("软件安装拦截", f"{type(exc).__name__}: {exc}")
        rule = self.rules.match_process_rule(exe)
        file_rule = self.rules.match_file_rule(exe)
        if file_rule is not None and (
                file_rule.action == "allow" or file_rule.resolved_layer() == "trust"):
            self._emit("process", "allowed", exe, "info",
                       detail=f"用户信任文件规则「{file_rule.name}」", pid=pid, name=name,
                       rule=file_rule.id, layer=file_rule.resolved_layer(), silent=True,
                       **context)
            return
        if rule is not None and (
                rule.action == "allow" or rule.resolved_layer() == "trust"):
            self._emit("process", "allowed", exe, "info",
                       detail=f"用户信任规则「{rule.name}」", pid=pid, name=name,
                       rule=rule.id, layer=rule.resolved_layer(), silent=True, **context)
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
                smart=smart.to_dict(), silent=True, **context,
            )
        elif command_rule is not None:
            try:
                self.rules.record_command_hit(command_rule.id)
            except Exception:  # noqa: BLE001 - 统计失败不影响告警
                pass
            extra_smart = smart.to_dict() if smart is not None else None
            if extra_smart is not None and command_rule.id != "cmd.ps_hidden":
                extra_smart["overridden_by_rule"] = command_rule.id
            detail = f"命令行命中「{command_rule.label}」"
            if extra_smart is not None:
                detail += f"；智能评分 {extra_smart['score']}/10"
            self._emit("process", "observed", exe, command_rule.severity,
                       detail=detail, pid=pid, name=name, rule=command_rule.id,
                       command=str(cmdline or "")[:600], smart=extra_smart, **context)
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
            try:
                self.rules.record_command_hit("cmd.ps_hidden")
            except Exception:  # noqa: BLE001
                pass
            self._emit(
                "process", "observed", exe, "high",
                detail=f"隐藏 PowerShell；智能评分 {smart.score}/10",
                pid=pid, name=name, rule="cmd.ps_hidden",
                command=str(cmdline or "")[:600], smart=smart.to_dict(), **context,
            )
        if rule is not None:
            self._emit("process", "observed", exe, rule.severity or "info",
                       detail=f"命中进程规则「{rule.name}」", pid=pid, name=name,
                       rule=rule.id, **context)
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
        context = self._process_context(pid)
        if not pid or psutil is None:
            self._emit(
                "process", "failed", exe, command_rule.severity,
                detail="敏感动作命中，但缺少 PID/psutil，未执行终止",
                pid=pid, name=name, rule=command_rule.id,
                command=str(cmdline or "")[:600], **context)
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
                command=str(cmdline or "")[:600], **context)
            return False
        with self._lock:
            self._counts["sensitive_blocked"] += 1
            self._counts["terminated"] += 1
        self._emit(
            "process", "blocked", exe, command_rule.severity,
            detail=(f"敏感动作「{command_rule.label}」已阻断："
                    "已终止发起进程（R3 观察后处置，不是执行前拦截）"),
            pid=pid, name=name, rule=command_rule.id,
            command=str(cmdline or "")[:600], **context)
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
                # 应用界面保存的策略覆盖项；个别字段无效时只忽略策略覆盖，
                # 不能拖垮默认 API 主动防御本身。
                saved_patch = dict(self.api_defense_policy)
                if saved_patch:
                    try:
                        manager.configure(saved_patch)
                    except Exception as exc:  # noqa: BLE001
                        with self._api_defense_lock:
                            self._api_defense_error = (
                                f"已忽略无效的 API 防御策略: {type(exc).__name__}: {exc}")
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
        from .api_defense import build_api_defense_status, detector_catalog

        with self._api_defense_lock:
            manager = self._api_defense
            error = self._api_defense_error
            saved_policy = dict(self.api_defense_policy)
        if manager is None:
            policy = {
                "mode": "protect" if self.mode == "protect" else "monitor",
                "kernel_guard_enabled": bool(self.api_defense_kernel_guard),
                "kernel_guard_mode": self.api_defense_mode,
            }
            policy.update(saved_policy)
            return build_api_defense_status(
                policy, enabled=bool(self.api_defense), error=error)
        try:
            # Guard 状态每 1.5s 被界面轮询：不重复序列化 329 条内置内核规则摘要，
            # 仅保留 rule_count / builtin_rule_count 等计数（完整规则由 kernel_guard_status 提供）。
            result = manager.status(include_kernel_rules=False)
        except Exception as exc:  # noqa: BLE001
            return {"enabled": bool(self.api_defense), "active": False,
                    "kernel_guard": {}, "kernel_policy": {}, "guard": {},
                    "detector_catalog": detector_catalog(), "stats": {},
                    "error": f"{type(exc).__name__}: {exc}"}
        result = dict(result)
        result["active"] = True
        result["detector_catalog"] = detector_catalog()
        if error and not result.get("error"):
            result["error"] = error
        return result

    def api_defense_configure(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        """Validate and apply API-level defense policy changes live (or save for next start)."""
        if patch is None:
            patch = {}
        if not isinstance(patch, dict):
            raise ValueError("API defense policy must be an object")
        patch = dict(patch)
        with self._api_defense_lock:
            manager = self._api_defense
        if manager is not None:
            manager.configure(patch)
        else:
            from .api_defense import ApiDefenseManager

            probe = ApiDefenseManager()
            try:
                probe.configure(patch)
            finally:
                probe.close()
        with self._api_defense_lock:
            self.api_defense_policy.update(patch)
        return {"ok": True, **self.api_defense_status()}

    def _on_api_defense_event(self, event: dict[str, Any]) -> None:
        """把 API 主动防御/内核拦截事件接入 Guard 统一审计与通知，并按需弹窗询问处置。"""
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
        detector = str(obj.get("detector") or "")
        if not detector:
            for label in (event.get("labels") or []):
                if isinstance(label, str) and label.startswith("detector:"):
                    detector = label.split(":", 1)[1]
                    break
        reason = str(obj.get("reason") or "")
        rule_title = str(obj.get("rule_title") or "")
        detector_label = rule_title or ""
        event_score = obj.get("score")
        if event_score is None:
            event_score = obj.get("rule_score")
        detail_parts = [f"API主动防御[{source}] {action}"]
        if image:
            detail_parts.append(f"进程={image}（PID {pid}）")
        if api_name:
            detail_parts.append(f"API={api_name}")
        if detector:
            detail_parts.append(f"检测器={detector}")
        if rule_title:
            detail_parts.append(f"规则={rule_title}")
        if event_score not in (None, ""):
            try:
                detail_parts.append(f"评分={float(event_score):.0f}")
            except (TypeError, ValueError):
                pass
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
                "detector": detector,
                "reason": reason,
                "labels": list(event.get("labels") or [])[:16],
            },
        }
        if isinstance(obj, dict) and obj.get("target_pid") is not None:
            extra["target_pid"] = int(obj.get("target_pid") or 0)
        if obj.get("rule_action"):
            extra["rule"] = "api_guard.kernel"
        prompt_id = ""
        prompt_pending = False
        if detector and obj.get("blocked") is not True:
            prompt_id, prompt_pending = self._maybe_prompt_api_defense_event(
                pid=pid, image=image,
                create_time=int(subject.get("create_time") or 0),
                detector=detector, api_name=api_name, reason=reason,
                severity=severity, source=source,
                detector_label=detector_label, score=event_score)
        if prompt_pending:
            detail_parts.append("等待用户选择拦截或放行")
            extra["prompt_id"] = prompt_id
            extra["layer"] = "prompt"
            extra["prompt_pending"] = True
            extra["_skip_experience_notify"] = True
        self._emit("threat", action, target, verdict,
                   detail="；".join(detail_parts), **extra)

    def _api_prompt_blockable(self, pid: int, image: str) -> bool:
        if pid <= 4 or pid == os.getpid():
            return False
        normalized = str(image or "").strip().replace("/", "\\")
        if not normalized:
            return False
        name = normalized.rsplit("\\", 1)[-1].lower()
        if not name or name in self._api_prompt_deny:
            return False
        return True

    def _maybe_prompt_api_defense_event(self, *, pid: int, image: str, create_time: int,
                                        detector: str, api_name: str, reason: str,
                                        severity: str, source: str,
                                        detector_label: str = "",
                                        score: Any = None) -> tuple[str, bool]:
        """高危 API 行为命中时弹窗询问拦截/放行；返回 (prompt_id, 是否待处理)。"""
        if not self.ask or self.mode != "protect" or self._prompts is None:
            return "", False
        if self._stop.is_set() or severity not in ("high", "critical"):
            return "", False
        if not self._api_prompt_blockable(pid, image):
            return "", False
        normalized = str(image or "").strip().replace("/", "\\")
        base = normalized.rsplit("\\", 1)[-1] or normalized
        try:
            from .api_defense import DETECTOR_LABELS
            label = detector_label or DETECTOR_LABELS.get(detector, detector)
        except Exception:  # noqa: BLE001
            label = detector_label or detector
        manager = self._prompts
        remember_key = hashlib.sha256(
            f"api-defense|{detector}|{normalized.lower()}".encode("utf-8", "replace")).hexdigest()
        remember_meta = {"kind": "api", "detector": detector,
                         "detector_label": label, "image": normalized}
        # 已记住的选择仍由 PromptManager 自动回放（保留审计事件）；
        # 未记住时，同一进程同一检测器在静默窗口内不重复弹窗，避免弹窗风暴。
        if manager.remembered_action(remember_key) not in ("block", "allow"):
            quiet = getattr(self, "_api_prompt_quiet", None)
            if quiet is None:
                quiet = {}
                self._api_prompt_quiet = quiet
            now_mono = time.monotonic()
            qkey = (int(pid), int(create_time), str(detector))
            expiry = quiet.get(qkey)
            if expiry is not None and now_mono < expiry:
                self._counts["api_prompt_suppressed"] = (
                    self._counts.get("api_prompt_suppressed", 0) + 1)
                return "", False
            if len(quiet) > 512:
                quiet = {k: v for k, v in quiet.items() if v > now_mono}
                self._api_prompt_quiet = quiet
        coalesce_key = ("api", str(pid), str(create_time))
        subject_text = f"{base}（PID {pid}）· {api_name or detector}"
        score_text = ""
        if score not in (None, ""):
            try:
                score_text = f"；评分：{float(score):.0f}"
            except (TypeError, ValueError):
                score_text = ""
        detail = (f"检测器：{label}（{detector}）；严重度：{severity}{score_text}；来源：{source}\n"
                  f"进程：{normalized or base}（PID {pid}）；API：{api_name or '—'}\n"
                  f"原因：{reason or 'API 行为链命中'}\n"
                  "选择拦截将结束该进程；选择放行仅本次不处置。超时默认放行；"
                  "勾选“记住选择”后同一映像+检测器后续命中按已记住动作自动处理。")
        prompt_ref: dict[str, str] = {}

        def decide(decision: str, remember: bool) -> None:
            try:
                if decision == "block":
                    self._apply_api_defense_block(
                        pid=pid, image=normalized, detector=detector,
                        detector_label=label, api_name=api_name, severity=severity,
                        source=source, remember=remember, remember_key=remember_key,
                        prompt_id=prompt_ref.get("id", ""), remember_meta=remember_meta)
                else:
                    self._apply_api_defense_allow(
                        image=normalized, pid=pid, detector=detector,
                        detector_label=label, api_name=api_name, severity=severity,
                        source=source, remember=remember, remember_key=remember_key,
                        prompt_id=prompt_ref.get("id", ""), remember_meta=remember_meta)
            except Exception as exc:  # noqa: BLE001 - 处置失败不能中断监控
                self._note_error("API 主动防御询问处置", f"{type(exc).__name__}: {exc}")
            finally:
                self._note_api_prompt_quiet(pid, create_time, detector)

        try:
            result = manager.ask(
                kind="api",
                title=f"API 主动防御命中：{label}",
                subject=subject_text,
                options=[{"action": "block", "label": "拦截（结束该进程）"},
                         {"action": "allow", "label": "放行（不处置）"}],
                default="allow",
                on_decide=decide,
                detail=detail,
                remember_key=remember_key,
                coalesce_key=coalesce_key,
                rule_id=detector,
            )
        except Exception as exc:  # noqa: BLE001
            self._note_error("API 主动防御询问", f"{type(exc).__name__}: {exc}")
            return "", False
        status = str(result.get("status") or "")
        if status in ("pending", "coalesced"):
            prompt_id = str(result.get("id") or "")
            prompt_ref["id"] = prompt_id
            return prompt_id, True
        if status == "full":
            now_mono = time.monotonic()
            last = float(getattr(self, "_api_prompt_full_notice", 0.0) or 0.0)
            if now_mono - last >= 30.0:
                self._api_prompt_full_notice = now_mono
                self._emit(
                    "prompt", "queue_full", subject_text, "info",
                    detail=(f"API 主动防御询问队列已满，已跳过弹窗（{label} / {detector}）；"
                            "事件仍记录并按策略继续判定。"),
                    detector=detector, pid=pid)
        return "", False

    def _note_api_prompt_quiet(self, pid: int, create_time: int, detector: str) -> None:
        try:
            ttl = float(getattr(self, "api_prompt_quiet_s", _API_PROMPT_QUIET_S))
        except (TypeError, ValueError):
            ttl = _API_PROMPT_QUIET_S
        if ttl <= 0:
            return
        quiet = getattr(self, "_api_prompt_quiet", None)
        if quiet is None:
            quiet = {}
            self._api_prompt_quiet = quiet
        now_mono = time.monotonic()
        if len(quiet) > 512:
            quiet = {k: v for k, v in quiet.items() if v > now_mono}
            self._api_prompt_quiet = quiet
        quiet[(int(pid), int(create_time), str(detector))] = now_mono + ttl

    def _api_prompt_record_remember(self, remember_key: str, decision: str,
                                    subject: str, label: str,
                                    meta: dict[str, Any] | None = None) -> None:
        manager = self._prompts
        if manager is None or not remember_key:
            return
        try:
            if manager.remember(remember_key, decision, meta=meta):
                action_text = "拦截" if decision == "block" else "放行"
                self._emit("prompt", "remembered", subject, "info",
                           detail=f"已记住 API 主动防御选择：{label} → {action_text}",
                           decision=decision, detector=(meta or {}).get("detector", ""))
        except Exception as exc:  # noqa: BLE001
            self._note_error("API 主动防御记住选择", f"{type(exc).__name__}: {exc}")

    def _apply_api_defense_allow(self, *, image: str, pid: int, detector: str,
                                 detector_label: str, api_name: str, severity: str,
                                 source: str, remember: bool, remember_key: str,
                                 prompt_id: str = "",
                                 remember_meta: dict[str, Any] | None = None) -> None:
        name = image.replace("/", "\\").rsplit("\\", 1)[-1]
        if self._stop.is_set():
            self._emit("api", "cancelled", image, severity,
                       detail=f"主动防御已停止，未执行 API 放行（{detector_label}）",
                       pid=pid, name=name, detector=detector, api=api_name,
                       source=source, layer="prompt", prompt_id=prompt_id)
            return
        self._emit("api", "allowed", image, "info",
                   detail=f"用户选择放行 API 主动防御命中「{detector_label}」：{api_name or detector}（仅本次不处置）",
                   pid=pid, name=name, detector=detector, api=api_name,
                   source=source, layer="prompt", user_rule=True,
                   prompt_id=prompt_id, remembered=bool(remember))
        if remember:
            self._api_prompt_record_remember(remember_key, "allow", image, detector_label,
                                             meta=remember_meta)

    def _apply_api_defense_block(self, *, pid: int, image: str, detector: str,
                                 detector_label: str, api_name: str, severity: str,
                                 source: str, remember: bool, remember_key: str,
                                 prompt_id: str = "",
                                 remember_meta: dict[str, Any] | None = None) -> None:
        normalized = image.replace("/", "\\")
        name = normalized.rsplit("\\", 1)[-1] or normalized
        base_extra: dict[str, Any] = {
            "pid": pid, "name": name, "detector": detector, "api": api_name,
            "source": source, "layer": "prompt", "user_rule": True,
            "prompt_id": prompt_id, "remembered": bool(remember),
        }
        if self._stop.is_set() or not self.running:
            self._emit("api", "cancelled", normalized, severity,
                       detail=f"主动防御状态已变化，未执行 API 拦截「{detector_label}」",
                       **base_extra)
            return
        if not self._api_prompt_blockable(pid, normalized):
            self._emit("api", "failed", normalized, severity,
                       detail=f"目标进程受保护或 PID 无效，已拒绝结束进程（{detector_label}）",
                       terminated=False, **base_extra)
            return
        terminated, error = self._terminate_observed_process(pid, name)
        if terminated:
            with self._lock:
                self._counts["blocked"] += 1
            self._emit("api", "blocked", normalized, severity,
                       detail=f"用户确认拦截 API 主动防御命中「{detector_label}」，已结束进程 {name or pid}",
                       terminated=True, **base_extra)
            if remember:
                self._api_prompt_record_remember(remember_key, "block", normalized,
                                                 detector_label, meta=remember_meta)
        else:
            self._emit("api", "failed", normalized, severity,
                       detail=f"用户确认拦截但终止进程失败：{error}",
                       terminated=False, error=error, **base_extra)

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
        context = self._process_context(hit.caller_pid)
        self._emit(
            "threat", "detected", "", hit.severity, score=hit.score,
            detail=hit.detail, pid=hit.caller_pid, target_pid=hit.target_pid,
            technique=hit.technique, correlation=hit.rule_id,
            source=hit.source or "correlator", steps=list(hit.steps),
            calling_process=hit.caller_name, target_process=hit.target_name,
            calling_create_time=hit.caller_create_time,
            target_create_time=hit.target_create_time,
            **context,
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

    # ------------------------------------------------------------ 自适应熔断
    def _observe_adaptive_event(self, kind: str, action: str, path: str,
                                verdict: str, score: float, detail: str,
                                extra: dict[str, Any]) -> None:
        """把已记录的高价值 Guard 事件喂给风险账本；失败不能影响主事件链。"""
        if (not self.adaptive_defense or self._adaptive is None
                or kind in ("adaptive", "system", "prompt", "error")
                or extra.get("adaptive_feedback")):
            return
        try:
            pid = int(extra.get("pid") or extra.get("process_pid") or 0)
        except (TypeError, ValueError):
            pid = 0
        exe = str(extra.get("exe") or extra.get("process_path") or "").strip()
        if not exe and kind in ("file", "process"):
            exe = str(path or "")
        payload = {
            "channel": kind, "action": action, "path": path,
            "verdict": verdict, "score": score, "pid": pid,
            "exe": exe,
            "name": str(extra.get("calling_process") or extra.get("name") or ""),
            "create_time": str(extra.get("calling_create_time")
                               or extra.get("create_time") or ""),
            "rule": str(extra.get("rule") or extra.get("correlation") or ""),
            "technique": str(extra.get("technique") or ""),
            "detail": detail,
            "kind": kind, "severity": str(extra.get("severity") or ""),
            "calling_process": str(extra.get("calling_process") or ""),
            "target_process": str(extra.get("target_process") or ""),
            "target_pid": extra.get("target_pid"),
        }
        try:
            confirmation = self._evidence_confirm.confirm(
                payload, budget_count=int(extra.get("_budget_count") or 1))
            if confirmation.get("level") in ("confirmed", "weakened"):
                try:
                    base_score = float(payload.get("score") or 0.0)
                except (TypeError, ValueError):
                    base_score = 0.0
                payload["score"] = round(max(0.0, min(1.0,
                    base_score + float(confirmation.get("delta") or 0.0))), 4)
            payload["confirmation"] = confirmation.get("level")
        except Exception as exc:  # noqa: BLE001 - 复核异常保留原始分数
            self._last_error = f"二次确认: {type(exc).__name__}: {exc}"
        try:
            self._adaptive.observe(payload)
        except Exception as exc:  # noqa: BLE001 - 熔断器异常不能中断监控
            self._last_error = f"自适应熔断: {type(exc).__name__}: {exc}"

    def _on_adaptive_event(self, event: dict[str, Any]) -> None:
        if self._stop.is_set():
            return
        tier = str(event.get("tier") or "normal")
        phase = str(event.get("phase") or "opened")
        try:
            risk = float(event.get("risk") or 0.0)
        except (TypeError, ValueError):
            risk = 0.0
        with self._lock:
            self._counts["adaptive_events"] = self._counts.get("adaptive_events", 0) + 1
        try:
            pid = int(event.get("pid") or 0)
        except (TypeError, ValueError):
            pid = 0
        context = self._process_context(pid)
        self._emit(
            "adaptive", phase, str(event.get("exe") or ""), tier_severity(tier),
            score=min(1.0, risk / 100.0), detail=str(event.get("summary") or ""),
            pid=pid, adaptive_tier=tier, previous_tier=event.get("previous_tier"),
            actor=str(event.get("actor") or ""), risk=risk,
            distinct_signals=int(event.get("distinct_signals") or 0),
            techniques=list(event.get("techniques") or []),
            calling_process=str(event.get("label") or ""),
            calling_create_time=str(event.get("create_time") or ""),
            signals=list(event.get("signals") or []), **context,
        )
        if phase in ("opened", "escalated") and tier in ("contain", "lockdown"):
            self._maybe_adaptive_action(event)
        elif phase in ("released", "deescalated"):
            actor = str(event.get("actor") or "")
            try:
                released = self._containment.release_actor(actor, reason=phase)
                if released:
                    self._emit(
                        "adaptive", "containment_release", str(event.get("exe") or ""),
                        "info", detail=(f"风险等级回落（{phase}），已撤销 "
                                        f"{len(released)} 个可逆处置"),
                        pid=pid, actor=actor, adaptive_feedback=True,
                        released=sum(1 for item in released if item.get("ok")),
                    )
            except Exception as exc:  # noqa: BLE001 - 回退失败不能中断事件通知
                self._last_error = f"可逆处置释放: {type(exc).__name__}: {exc}"

    def _maybe_adaptive_action(self, event: dict[str, Any]) -> None:
        if self.mode != "protect" or self.adaptive_action not in ("suspend", "terminate"):
            return
        try:
            pid = int(event.get("pid") or 0)
        except (TypeError, ValueError):
            pid = 0
        if pid <= 4 or psutil is None:
            return
        if self._executor is None:
            return
        try:
            self._dispatch_action(lambda: self._apply_adaptive_action(event))
        except RuntimeError as exc:
            self._emit(
                "adaptive", "skipped", str(event.get("exe") or ""), "high",
                detail=f"自适应处置未执行：{exc}", pid=pid,
                adaptive_tier=event.get("tier"), adaptive_feedback=True,
            )

    def _apply_adaptive_action(self, event: dict[str, Any]) -> None:
        if (self._stop.is_set() or self.mode != "protect"
                or self.adaptive_action not in ("suspend", "terminate") or psutil is None):
            return
        tier = str(event.get("tier") or "")
        try:
            pid = int(event.get("pid") or 0)
        except (TypeError, ValueError):
            return
        if pid <= 4:
            return
        expected_exe = str(event.get("exe") or "").strip()
        try:
            process = psutil.Process(pid)
            exe = str(process.exe() or "")
            if expected_exe and exe:
                if os.path.normcase(os.path.abspath(exe)) != os.path.normcase(
                        os.path.abspath(expected_exe)):
                    self._emit(
                        "adaptive", "skipped", exe, "high",
                        detail="自适应处置跳过：进程映像与事件记录不一致",
                        pid=pid, adaptive_tier=tier, adaptive_feedback=True, silent=True,
                    )
                    return
            expected_time = self._parse_ti_time(str(event.get("create_time") or ""))
            if expected_time is not None and abs(process.create_time() - expected_time) > 2.0:
                self._emit(
                    "adaptive", "skipped", exe, "high",
                    detail="自适应处置跳过：PID 已复用（创建时间不匹配）",
                    pid=pid, adaptive_tier=tier, adaptive_feedback=True, silent=True,
                )
                return
        except Exception:  # 进程已退出/权限不足：不视为失败，也不谎报处置
            return
        if not exe or self._allow_target(exe):
            return
        trust = evaluate_caller(exe)
        if not trust.may_dispose:
            self._emit(
                "adaptive", "skipped", exe, "high",
                detail=f"自适应熔断判断可信对象（{trust.label}：{trust.reason}），未自动处置",
                pid=pid, adaptive_tier=tier, adaptive_feedback=True, silent=True,
                trust=trust.level, trust_reason=trust.reason,
            )
            return
        context = self._process_context(pid)
        try:
            if self.adaptive_action == "suspend":
                process.suspend()
                verb = "suspended"
                label = "自适应熔断：已挂起调用方"
            else:
                process.terminate()
                verb = "terminated"
                label = "自适应熔断：已结束调用方"
        except Exception as exc:  # noqa: BLE001
            self._emit(
                "adaptive", "failed", exe, "high",
                detail=f"自适应处置失败：{type(exc).__name__}: {exc}",
                pid=pid, adaptive_tier=tier, adaptive_feedback=True, **context,
            )
            return
        with self._lock:
            self._counts[verb] = self._counts.get(verb, 0) + 1
            self._counts["adaptive_actions"] = self._counts.get("adaptive_actions", 0) + 1
        actor = str(event.get("actor") or exe)
        entry: dict[str, Any] = {}
        try:
            if verb == "suspended":
                entry = self._containment.record(
                    actor=actor, action="suspend", tier=tier, pid=pid, exe=exe,
                    create_time=event.get("create_time"),
                    ttl_s=max(60.0, float(self.adaptive_cooldown_s or 300.0)),
                    reversible=True,
                    rollback=lambda item: self._resume_contained_process(item),
                    evidence=str(event.get("summary") or ""))
            else:
                entry = self._containment.record(
                    actor=actor, action="terminate", tier=tier, pid=pid, exe=exe,
                    create_time=event.get("create_time"), reversible=False,
                    evidence=str(event.get("summary") or ""))
        except Exception as exc:  # noqa: BLE001 - 台账失败不影响已执行处置
            self._last_error = f"处置台账: {type(exc).__name__}: {exc}"
        self._emit(
            "adaptive", verb, exe, "critical" if tier == "lockdown" else "high",
            score=min(1.0, float(event.get("risk") or 0.0) / 100.0),
            detail=f"{label}（{tier}，风险积分 {event.get('risk')}）",
            pid=pid, adaptive_tier=tier, adaptive_feedback=True,
            trust=trust.level, trust_reason=trust.reason,
            containment_id=entry.get("id", ""), reversible=bool(entry.get("reversible")),
            **context,
        )
        if self.r0_block and tier == "lockdown":
            self._r0_block_image(exe)

    def _resume_contained_process(self, entry: dict[str, Any]) -> dict[str, Any]:
        """可逆挂起的回退回调：先核对 PID/映像/创建时间，再恢复进程。"""
        try:
            pid = int(entry.get("pid") or 0)
        except (TypeError, ValueError):
            pid = 0
        if pid <= 4 or psutil is None:
            return {"ok": False, "error": "PID 无效或 psutil 不可用"}
        expected_exe = str(entry.get("exe") or "").strip()
        expected_time = self._parse_ti_time(str(entry.get("create_time") or ""))
        try:
            process = psutil.Process(pid)
            current_exe = str(process.exe() or "")
            if expected_exe and current_exe and os.path.normcase(os.path.abspath(current_exe)) != \
                    os.path.normcase(os.path.abspath(expected_exe)):
                return {"ok": False, "error": "进程映像已变化，拒绝恢复"}
            if expected_time is not None and abs(process.create_time() - expected_time) > 2.0:
                return {"ok": False, "error": "PID 已复用（创建时间不一致），拒绝恢复"}
            process.resume()
            return {"ok": True}
        except psutil.NoSuchProcess:
            return {"ok": True, "note": "进程已退出"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def adaptive_status(self) -> dict[str, Any]:
        base = {
            "enabled": bool(self.adaptive_defense),
            "action": self.adaptive_action,
            "enforcement_active": bool(
                self.adaptive_defense and self.mode == "protect"
                and self.adaptive_action in ("suspend", "terminate")),
            "mode": self.mode,
            "containment": self._containment.status(),
        }
        if self._adaptive is None:
            return {
                **base, "tracked": 0, "active": 0,
                "levels": {"watch": 0, "contain": 0, "lockdown": 0},
                "thresholds": {}, "observed": 0, "transitions": 0,
                "suppressed": 0, "actors": [], "recent": [],
            }
        return {**base, **self._adaptive.status()}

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
                           source="correlator", silent=True, adaptive_feedback=True)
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
                trust_reason=trust.reason, signature=trust.signature, silent=True,
                calling_process=hit.caller_name, target_process=hit.target_name,
                target_pid=hit.target_pid, adaptive_feedback=True)
            return
        if hit.rule_id == "corr.injection_chain" and not self._correlation_identity_matches(hit):
            return
        context = self._process_context(hit.caller_pid)
        lineage = {"calling_process": hit.caller_name, "target_process": hit.target_name,
                   "target_pid": hit.target_pid, **context}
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
                       pid=hit.caller_pid, correlation=hit.rule_id, adaptive_feedback=True, **lineage)
            return
        with self._lock:
            self._counts["suspended" if verb == "suspended" else "terminated"] += 1
        self._emit(
            "threat", verb, exe, hit.severity,
            detail=(f"关联判定「{hit.label}」，已{'挂起' if verb == 'suspended' else '结束'}"
                    f"调用方进程（{trust.label}：{trust.reason}）"),
            pid=hit.caller_pid, correlation=hit.rule_id, technique=hit.technique,
            trust=trust.level, trust_reason=trust.reason, signature=trust.signature,
            steps=list(hit.steps), score=hit.score, adaptive_feedback=True, **lineage,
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
        # 全部命中已按规则定义顺序返回；直接取第一条敏感动作规则，避免对同一
        # 命令行再跑一遍 33 条敏感规则的独立匹配。
        sensitive_rule = next(
            (item for item in matched if item.id in SENSITIVE_ACTION_RULES), None)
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
        try:
            self.rules.record_command_hit(rule_id)
        except Exception:  # noqa: BLE001 - 统计失败不影响告警
            pass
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
        ancestry = self._process_context(pid).get("ancestry")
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
                trusted=bool(trusted), ancestry=ancestry,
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
                           pid=pid, name=name, rule=hit.id, parent_pid=parent_pid,
                           ancestry=ancestry)
                continue
            acted = True
            with self._lock:
                self._counts["suspended" if verb == "suspended" else "terminated"] += 1
            self._emit("process", verb, exe, hit.severity,
                       detail=f"行为链命中「{hit.label}」，已{'挂起' if verb == 'suspended' else '结束'}子进程",
                       pid=pid, name=name, rule=hit.id, parent_pid=parent_pid,
                       parent=parent_name, command=str(cmdline or "")[:600],
                       ancestry=ancestry)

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
        path_str = str(path)
        wesp_external = False
        src = str(source or "wesp")
        if src.lower().startswith("wesp") and self._file_scan_root(path_str) is None:
            wesp_external = self._wesp_scan_root(path_str) is not None
        if self._external_scan_root(path_str, "file", wesp_external=wesp_external) is None:
            return False
        try:
            info = os.lstat(path_str)
        except OSError:
            return False
        if not stat.S_ISREG(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return False
        if info.st_size <= 0 or info.st_size > self.max_file_bytes:
            return False
        key = winapi.norm_path(path_str)
        signature = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
        now = time.monotonic()
        ready = now if time.time() - info.st_mtime >= self.file_stable_age else now + min(self.file_debounce, 0.15)
        with self._reconfig_lock:
            existing = self._pending_external.get(key)
            if existing is not None:
                # 同一路径持续收到写入事件：顺延稳定窗口，等最后一次写入安静下来。
                if existing.signature == signature:
                    return True
                existing.signature = signature
                existing.ready = ready
                existing.attempts = 0
                existing.source = src
                existing.wesp_external = wesp_external
                self._wake_file_loop()
                return True
            if len(self._pending_external) >= MAX_PENDING_FILES:
                return False
            self._pending_external[key] = _PendingExternal(
                path=path_str, source=src, ready=ready, signature=signature,
                attempts=0, wesp_external=wesp_external,
            )
            self._wake_file_loop()
            return True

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
            realtime_meta = self._realtime_meta(result)
            if realtime_meta is not None:
                event_extra["realtime"] = realtime_meta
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
            heuristic_meta = dict((result.factors or {}).get("high_heuristic") or {})
            if result.verdict is Verdict.MALICIOUS and heuristic_meta.get("source") and heuristic_meta.get("apply"):
                record_decision: dict[str, Any] | None = None
                center = getattr(self, "_advanced", None)
                if center is not None:
                    try:
                        record_decision = center.heuristic.decide(
                            str(heuristic_meta["source"]), os.path.basename(path),
                            signed=bool((result.factors or {}).get("is_signed")),
                            archive=bool(heuristic_meta.get("archive")),
                            archive_malicious=True, size=result.size)
                    except Exception:  # noqa: BLE001 - 决策异常继续走常规处置
                        record_decision = None
                if isinstance(record_decision, dict) and record_decision.get("ok") and record_decision.get("record_only"):
                    self._emit(
                        event_kind, "record_only", path, result.verdict.value,
                        score=result.score, sha256=result.sha256,
                        detail=f"高启发范围（{record_decision.get('source')}）: "
                               f"{record_decision.get('reason')}；命中：{details[0] if details else '恶意文件'}",
                        high_heuristic={**heuristic_meta, "action": "record_only",
                                        "record_only": True,
                                        "reason": record_decision.get("reason") or ""},
                        **event_extra)
                    return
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

    @staticmethod
    def _realtime_meta(result: ScanResult | None) -> dict[str, Any] | None:
        if result is None:
            return None
        if isinstance(result.factors, dict):
            rt = result.factors.get("realtime")
            if isinstance(rt, dict):
                return rt
        if isinstance(result.cobra, dict):
            rt = result.cobra.get("realtime")
            if isinstance(rt, dict):
                return rt
        return None

    @staticmethod
    def _repair_available(result: ScanResult | None, enabled: bool = True) -> bool:
        """结果是否携带可落地的“清除感染代码并修复宿主”方案。"""
        if result is None or not enabled:
            return False
        cobra = result.cobra
        if not isinstance(cobra, dict):
            return False
        repair = cobra.get("repair")
        if not isinstance(repair, dict):
            return False
        return bool(repair.get("available")) and str(repair.get("strategy") or "") == "repair-pe-infection"

    def _request_malware_action(self, task: ScanTask, result: ScanResult) -> dict[str, Any]:
        repair_allowed = self.realtime_repair and self._repair_available(result)
        options = self._action_options(task.kind, result, repair_allowed=repair_allowed)
        default = options[0]["action"]
        manager = self._prompts
        if not self.ask or manager is None:
            return {"status": "execute", "action": default}
        key = self._remember_key(task, result)

        def decide(action: str, remember: bool) -> None:
            with self._reconfig_lock:
                status = self._apply_action(task, result, action)
                if remember and status in ("allowed", "quarantined", "removed", "repaired") and manager.remember(key, action):
                    self._emit("prompt", "remembered", task.path, "info", detail="已记住此对象的处置选择",
                               decision=action, policy_generation=task.generation)

        return manager.ask(
            kind=task.kind, title=self._prompt_title(task.kind), subject=task.path,
            options=options, default=default, on_decide=decide,
            detail="；".join(result.reasons[:4]), remember_key=key,
            coalesce_key=(str(task.generation), key), rule_id=task.extra.get("rule") or "",
        )

    @staticmethod
    def _action_options(kind: str, result: ScanResult | None = None, *,
                        repair_allowed: bool = False) -> list[dict[str, str]]:
        if kind == "autostart":
            return [{"action": "remove", "label": "移除自启动"},
                    {"action": "allow", "label": "放行"}]
        if repair_allowed and result is not None and kind in ("file", "startup", "autostart"):
            # 感染型病毒：首选“清除病毒代码并修复宿主”，原件先备份到隔离区。
            return [{"action": "repair", "label": "清除感染代码并修复宿主（原文件先备份到隔离区）"},
                    {"action": "quarantine", "label": "隔离文件"},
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
            repair_allowed = self.realtime_repair and self._repair_available(result)
            allowed = {item["action"] for item in self._action_options(
                task.kind, result, repair_allowed=repair_allowed)}
            if action not in allowed:
                return "cancelled"
            if action == "repair" and not repair_allowed:
                return "cancelled"
            return self._perform_scan_action(task, result, action)

    def _perform_scan_action(self, task: ScanTask, result: ScanResult, action: str) -> str:
        kind, path, extra = task.kind, task.path, task.extra
        event_kind = "autostart" if kind in ("startup", "autostart") else kind
        repair_info: dict[str, Any] | None = None
        if action == "repair":
            status, detail, repair_info = repair_infected_file(
                self.quarantine, path, result, max_bytes=self.max_file_bytes,
                parent_identity=task.parent_identity, file_identity=task.file_identity,
                root=extra.get("watch_root"), root_identity=extra.get("root_identity"),
                authorize_write=self._authorize_write,
            )
            detail = detail or "已清除感染代码并修复宿主"
        elif action == "quarantine":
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
            if status in ("quarantined", "removed", "repaired"):
                self._counts[status] += 1
            elif status in ("failed", "partial"):
                self._counts["errors"] += 1
        event_extra = self._safe_extra(extra)
        realtime_meta = self._realtime_meta(result)
        if realtime_meta is not None:
            event_extra["realtime"] = realtime_meta
        if isinstance(repair_info, dict):
            event_extra["repair"] = repair_info
        self._emit(event_kind, status, path, result.verdict.value, score=result.score, sha256=result.sha256,
                   detail=detail, policy_generation=task.generation, **event_extra)
        return status

    @staticmethod
    def _safe_extra(extra: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in extra.items():
            if key in ("entry", "pid", "name", "service", "task", "command",
                       "arguments", "image", "field", "source", "realtime",
                       "repair", "wesp_external"):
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
        last_self_attest = last_policy_refresh = -1e9
        self_attest_degraded = False
        while not self._stop.wait(1.0):
            now = time.monotonic()
            if self.adaptive_defense and self._adaptive is not None:
                try:
                    self._adaptive.tick(now)
                except Exception as exc:  # noqa: BLE001 - 熔断衰减失败不能拖垮监控
                    self._last_error = f"自适应熔断衰减: {type(exc).__name__}: {exc}"
            try:
                expired = self._containment.expire(now)
                if expired:
                    self._emit(
                        "adaptive", "containment_expire", "", "info",
                        detail=(f"可逆处置租约到期，自动撤销 {len(expired)} 项"
                                f"（成功 {sum(1 for item in expired if item.get('ok'))}）"),
                        adaptive_feedback=True,
                        released=sum(1 for item in expired if item.get("ok")),
                    )
            except Exception as exc:  # noqa: BLE001 - 台账到期处理失败不能拖垮监控
                self._last_error = f"可逆处置到期: {type(exc).__name__}: {exc}"
            if now - last_self_attest >= self.self_attestation_interval:
                last_self_attest = now
                try:
                    attest = self._self_attestation.attest(now=now, force=True)
                    degraded = bool(attest.get("degraded"))
                    if degraded and not self_attest_degraded:
                        self._emit(
                            "system", "self_attestation_degraded", "", "suspicious",
                            detail=("自保护健康证明降级：" +
                                    "；".join(attest.get("issues") or [])),
                            digest=str(attest.get("digest") or "")[:32],
                            chain_length=int(attest.get("chain_length") or 0),
                        )
                    self_attest_degraded = degraded
                except Exception as exc:  # noqa: BLE001
                    self._last_error = f"自保护健康证明: {type(exc).__name__}: {exc}"
            if now - last_policy_refresh >= 60.0:
                last_policy_refresh = now
                try:
                    self._refresh_policy_snapshot(emit=True)
                    self._rule_studio.flush()
                except Exception as exc:  # noqa: BLE001
                    self._last_error = f"策略快照: {type(exc).__name__}: {exc}"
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
            if value is None or key in ("silent", "adaptive_feedback") or key.startswith("_"):
                continue
            if key not in event:
                try:
                    json_ok = isinstance(value, (str, int, float, bool, list, dict)) or value is None
                except Exception:
                    json_ok = False
                event[key] = value if json_ok else str(value)
        with self._lock:
            self._counts["events"] += 0 if extra.get("silent") else 1
        adaptive_extra = extra
        try:
            budget = self._event_budget.observe(event)
            adaptive_extra = dict(extra)
            if isinstance(budget, dict):
                adaptive_extra["_budget_count"] = int(budget.get("count") or 1)
        except Exception as exc:  # noqa: BLE001 - 治理层失败不能中断事件主链
            self._last_error = f"事件预算: {type(exc).__name__}: {exc}"
        # 行为规则工作台先评估，产生的 rule_match 事件会先写入审计；
        # 原始触发事件最后写入，事件顺序与既有调用方预期一致。
        if kind not in ("adaptive", "system", "prompt", "rule_match") and not extra.get("_from_rule_studio"):
            self._observe_rule_studio_event(event)
        # 先喂自适应账本（其升级事件会先写入审计），再写触发事件本身，
        # 保证事件流的最后一条始终是原始触发事件，便于调用方/测试定位。
        self._observe_adaptive_event(kind, action, path, verdict, score, detail, adaptive_extra)
        result = self.audit.emit(event, mode=self.mode, persist=not bool(extra.get("silent")))
        try:
            if kind not in ("system", "prompt"):
                self._behavior_graph.ingest(result)
        except Exception as exc:  # noqa: BLE001 - 因果图失败不能中断事件主链
            self._last_error = f"行为因果图: {type(exc).__name__}: {exc}"
        # 高级防护：0 日/自动化行为链观测 + 智能安全日志（失败不得影响 Guard 主链）。
        advanced_center = getattr(self, "_advanced", None)
        if advanced_center is not None and not extra.get("_skip_advanced_log"):
            try:
                advanced_center.observe_guard_event(result)
            except Exception as exc:  # noqa: BLE001
                self._last_error = f"高级防护观测: {type(exc).__name__}: {exc}"
        # 安全体验中心：重要事件进入通知中心并遵循场景免打扰；静默审计不打扰。
        if not extra.get("silent") and not extra.get("_skip_experience_notify"):
            try:
                self._notify_experience(result)
            except Exception as exc:  # noqa: BLE001
                self._last_error = f"体验中心通知: {type(exc).__name__}: {exc}"
        return result

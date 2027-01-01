"""声明式自保护清单（R3 用户态，事后完整性校验）。

诚实边界：本模块**没有**内核文件过滤驱动/对象回调，不能在写入或删除前拦截。
它做的是：

1. 在 Guard 启动时把 ``self_protection.protect_dirs`` / ``protect_keys`` 里的
   文件、目录、注册表键/值记录成轻量基线（存在性 + 大小 + mtime；注册表值类型与
   内容摘要），基线持久化到 ``data/guard/self_protection.json``，保护库调用方可以
   在重启后仍发现“上次运行期间被删”的对象；
2. 由 Guard 的 watchdog 周期复核；发现缺失/篡改 → 返回问题描述，由 Guard 发事件；
3. 文件问题能否自动恢复由 Guard 决定：只有 ``hardening=restore`` 且
   ``FileProtectionManager`` 里确实有该文件的备份时才还原，否则只告警。

配置非法（非字符串、相对路径、坏 hive、未知类型）一律跳过并累积 warning，
调用方不会因为一条坏配置起不来。
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import winapi

STATE_VERSION = 2
DEFAULT_INTERVAL = 30.0
MIN_INTERVAL = 1.0
MAX_INTERVAL = 3600.0
MAX_SNAPSHOT_RECORDS = 1024
MAX_HASH_BYTES = 64 * 1024 * 1024
HASH_CHUNK = 1024 * 1024

PROGRAM_EXT = {".exe", ".dll"}
DATA_EXT = {".exe", ".dll", ".sys"}

# 这些目录不是 DreamAV 程序资产；递归清单跳过它们，避免把开发机/用户数据卷进来。
SKIP_DIR_NAMES = {
    ".git", ".venv", ".venv-phase0", "__pycache__", "node_modules", ".pytest_cache",
    ".mypy_cache", ".ruff_cache",
}

SERVICE_CANDIDATES = (
    "DreamAV",
    "DreamAVGuard",
    "DreamAVSvc",
    "DreamAVWfp",
    "DreamAVR3",
)
RUN_KEYS = (
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
)
RUN_VALUE = "DreamAV"


# ---------------------------------------------------------------- 配置模型
@dataclass(frozen=True)
class SelfProtectPath:
    path: str
    kind: str = "file"          # file|dir
    mode: str = "tree"          # program|data|tree（只对 dir 有意义）
    source: str = "config"      # install|data|service|run|config
    severity: str = "high"


@dataclass(frozen=True)
class SelfProtectKey:
    key: str
    value: str | None = None
    source: str = "config"
    severity: str = "high"
    label: str = ""


@dataclass
class SelfProtectionConfig:
    enabled: bool = True
    protect_dirs: list[SelfProtectPath] = field(default_factory=list)
    protect_keys: list[SelfProtectKey] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    interval: float = DEFAULT_INTERVAL
    hash_files: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "interval": self.interval,
            "hash_files": self.hash_files,
            "protect_dirs": [
                {"path": item.path, "kind": item.kind, "mode": item.mode,
                 "source": item.source, "severity": item.severity}
                for item in self.protect_dirs
            ],
            "protect_keys": [
                {"key": item.key, "value": item.value, "source": item.source,
                 "severity": item.severity, "label": item.label}
                for item in self.protect_keys
            ],
            "warnings": list(self.warnings),
        }


def _clean_path(raw: Any, *, base: Path, warnings: list[str], label: str) -> str:
    if not isinstance(raw, str):
        warnings.append(f"{label} 不是字符串（{type(raw).__name__}），已跳过")
        return ""
    text = os.path.expandvars(os.path.expanduser(raw.strip().strip('"')))
    if not text:
        warnings.append(f"{label} 为空，已跳过")
        return ""
    if "\x00" in text:
        warnings.append(f"{label} 含 NUL 字符，已跳过")
        return ""
    if not os.path.isabs(text):
        warnings.append(f"{label} 不是绝对路径，已按安装目录解析：{text}")
        text = os.path.join(str(base), text)
    try:
        return os.path.normpath(text)
    except (OSError, ValueError) as exc:
        warnings.append(f"{label} 路径无法规范化，已跳过：{exc}")
        return ""


def _clean_key(raw: Any, *, warnings: list[str], label: str) -> tuple[str, str | None] | None:
    if not isinstance(raw, str):
        warnings.append(f"{label} 不是字符串（{type(raw).__name__}），已跳过")
        return None
    text = raw.strip().replace("/", "\\")
    if not text or "\x00" in text:
        warnings.append(f"{label} 为空或含 NUL 字符，已跳过")
        return None
    key, _, value = text.partition("|")
    key = key.rstrip("\\")
    value = value.strip()
    if value and not value.isprintable():
        warnings.append(f"{label} 的值名包含不可打印字符，已跳过")
        return None
    try:
        hive, sub = winapi.split_reg_path(key)
    except (ValueError, OSError) as exc:
        warnings.append(f"{label} 注册表键无效，已跳过：{exc}")
        return None
    if not sub:
        warnings.append(f"{label} 只有根键没有子键，已跳过")
        return None
    normalized = f"{hive}\\{sub}"
    return normalized, (value or None)


def _parse_interval(raw: Any, warnings: list[str]) -> float:
    if raw is None:
        return DEFAULT_INTERVAL
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
        warnings.append(f"self_protection.interval 类型无效（{type(raw).__name__}），使用默认值")
        return DEFAULT_INTERVAL
    try:
        value = float(raw)
    except (TypeError, ValueError):
        warnings.append(f"self_protection.interval 不是数字（{raw!r}），使用默认值")
        return DEFAULT_INTERVAL
    if value != value:  # NaN
        warnings.append("self_protection.interval 不是有效数字，使用默认值")
        return DEFAULT_INTERVAL
    if value < MIN_INTERVAL:
        warnings.append(f"self_protection.interval={value} 过小，已提升到 {MIN_INTERVAL:g}s")
        return MIN_INTERVAL
    if value > MAX_INTERVAL:
        warnings.append(f"self_protection.interval={value} 过大，已限制到 {MAX_INTERVAL:g}s")
        return MAX_INTERVAL
    return value


def default_self_protection(project_root: Path, data_dir: Path) -> tuple[list[SelfProtectPath], list[SelfProtectKey]]:
    """开箱默认清单：安装目录/数据目录、自己的服务键（存在才加）、Run 项。"""
    dirs = [
        SelfProtectPath(str(project_root), "dir", "program", "install", "critical"),
        SelfProtectPath(str(data_dir), "dir", "data", "data", "high"),
    ]
    # 安全关键配置/数据文件：Guard 自身不改写它们，但被篡改会削弱保护策略。
    # 仅在文件真实存在时加入，避免在测试/新部署目录中制造缺失告警。
    for candidate, source, severity in (
        (project_root / "config.json", "install", "high"),
        (data_dir / "guard" / "vulnerable_drivers.json", "data", "critical"),
    ):
        try:
            if candidate.is_file():
                dirs.append(SelfProtectPath(str(candidate), "file", "data", source, severity))
        except OSError:
            continue
    keys: list[SelfProtectKey] = []
    for name in SERVICE_CANDIDATES:
        key = f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}"
        try:
            if winapi.reg_key_exists(key):
                keys.append(SelfProtectKey(key, None, "service", "critical", f"DreamAV 服务 {name}"))
        except (OSError, ValueError):
            continue
    for key in RUN_KEYS:
        keys.append(SelfProtectKey(key, RUN_VALUE, "run", "high", "DreamAV 自启动项"))
    return dirs, keys


def load_self_protection_config(raw: Any, *, project_root: Path,
                                data_dir: Path) -> SelfProtectionConfig:
    """解析 Guard 配置里的 ``self_protection``，非法项跳过并写 warning，绝不抛异常。

    支持两种旧/新形态：
    - ``"self_protection": true`` / ``false``（旧布尔开关，行为不变）
    - ``"self_protection": {"enabled": true, "protect_dirs": [...],
      "protect_keys": [...], "interval": 30}``
    提供了 ``protect_dirs`` / ``protect_keys`` 时，对应类别使用显式清单；
    未提供时使用默认清单（安装目录/数据目录/服务键/Run 项）。
    """
    warnings: list[str] = []
    enabled = True
    explicit_dirs: Any = None
    explicit_keys: Any = None
    interval = DEFAULT_INTERVAL
    hash_files = True

    if isinstance(raw, dict):
        value = raw.get("enabled", True)
        if isinstance(value, bool):
            enabled = value
        else:
            warnings.append(f"self_protection.enabled 不是布尔值（{value!r}），按开启处理")
        explicit_dirs = raw.get("protect_dirs")
        explicit_keys = raw.get("protect_keys")
        if explicit_dirs is not None and not isinstance(explicit_dirs, (list, tuple)):
            warnings.append("self_protection.protect_dirs 必须为列表，已改用默认清单")
            explicit_dirs = None
        if explicit_keys is not None and not isinstance(explicit_keys, (list, tuple)):
            warnings.append("self_protection.protect_keys 必须为列表，已改用默认清单")
            explicit_keys = None
        interval = _parse_interval(raw.get("interval"), warnings)
        raw_hash = raw.get("hash_files", True)
        if isinstance(raw_hash, bool):
            hash_files = raw_hash
        else:
            warnings.append(f"self_protection.hash_files 不是布尔值（{raw_hash!r}），按开启处理")
    elif isinstance(raw, bool):
        enabled = raw
    elif raw is None:
        enabled = True
    else:
        warnings.append(f"self_protection 配置类型无效（{type(raw).__name__}），按默认开启处理")

    if not enabled:
        return SelfProtectionConfig(enabled=False, warnings=warnings, interval=interval,
                                    hash_files=hash_files)

    default_dirs, default_keys = default_self_protection(project_root, data_dir)
    paths: list[SelfProtectPath] = []
    if explicit_dirs is None:
        paths = list(default_dirs)
    else:
        seen: set[str] = set()
        for index, item in enumerate(explicit_dirs):
            path = _clean_path(item, base=project_root, warnings=warnings,
                               label=f"self_protection.protect_dirs[{index}]")
            if not path:
                continue
            key = winapi.norm_path(path)
            if key in seen:
                continue
            seen.add(key)
            try:
                info = os.stat(path, follow_symlinks=False)
                is_dir = stat.S_ISDIR(info.st_mode)
            except FileNotFoundError:
                warnings.append(f"self_protection.protect_dirs[{index}] 当前不存在：{path}")
                is_dir = path.endswith(("\\", "/"))
            except OSError as exc:
                warnings.append(f"self_protection.protect_dirs[{index}] 无法读取，已按文件保护：{exc}")
                is_dir = False
            mode = "program" if is_dir and key == winapi.norm_path(project_root) else "tree"
            paths.append(SelfProtectPath(path, "dir" if is_dir else "file", mode, "config", "high"))

    keys: list[SelfProtectKey] = []
    if explicit_keys is None:
        keys = list(default_keys)
    else:
        seen_keys: set[tuple[str, str | None]] = set()
        for index, item in enumerate(explicit_keys):
            parsed = _clean_key(item, warnings=warnings,
                                label=f"self_protection.protect_keys[{index}]")
            if parsed is None:
                continue
            key, value = parsed
            marker = (key.lower(), (value or "").lower())
            if marker in seen_keys:
                continue
            seen_keys.add(marker)
            keys.append(SelfProtectKey(key, value, "config", "high", "用户配置的受保护注册表"))
    return SelfProtectionConfig(True, paths, keys, warnings, interval, hash_files)


# ---------------------------------------------------------------- 基线/校验
def _file_key(path: str) -> str:
    return "file:" + winapi.norm_path(path)


def _reg_key(item: SelfProtectKey) -> str:
    return "reg:" + item.key.lower() + "|" + (item.value or "")


def _severity_rank(value: str) -> int:
    return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4, "error": 5}.get(
        str(value or "").lower(), 0)


class SelfProtectionMonitor:
    """把清单展开为轻量基线，并周期比较当前状态。无副作用（恢复动作在 Guard）。"""

    def __init__(self, config: SelfProtectionConfig, state_path: Path | str) -> None:
        self.config = config
        self.state_path = Path(state_path)
        self._lock = threading.RLock()
        self._records: dict[str, dict[str, Any]] = {}
        self._warnings = list(config.warnings)
        self._last_error = ""
        self._last_check = 0.0
        self._checks = 0
        self._issues = 0
        self._capped = False
        # 运行时自保护附加项：进程令牌基线（Ring3 令牌盲化）与 MagicDot 进程路径巡检。
        self._token_guard: Any = None
        self._token_last_check = 0.0
        self._magicdot_last = 0.0
        self._magicdot_checks = 0
        self._magicdot_checked = 0
        self._magicdot_errors = 0

    # ------------------------------------------------------------ 状态
    def status(self) -> dict[str, Any]:
        with self._lock:
            records = list(self._records.values())
            count = len(records)
            files = sum(1 for item in records if item.get("kind") in ("file", "dir"))
            keys = sum(1 for item in records if item.get("kind") == "registry")
            warnings = list(self._warnings)
            return {
                "enabled": bool(self.config.enabled),
                "baseline": count,
                "files": files,
                "keys": keys,
                "interval_s": float(self.config.interval),
                "hash_files": bool(self.config.hash_files),
                "hashed_files": sum(1 for item in records if item.get("sha256")),
                "hash_limit_bytes": MAX_HASH_BYTES,
                "last_check": self._last_check,
                "checks": self._checks,
                "issues": self._issues,
                "warnings": warnings,
                "last_error": self._last_error,
                "state_path": str(self.state_path),
                "token_guard": (self._token_guard.status()
                                if self._token_guard is not None else {"supported": os.name == "nt",
                                                                        "tracked": 0, "checks": 0,
                                                                        "findings": 0}),
                "magicdot": {"checks": self._magicdot_checks, "last_check": self._magicdot_last,
                             "checked_processes": self._magicdot_checked,
                             "errors": self._magicdot_errors},
            }

    # ------------------------------------------------------------ 运行时附加自保护
    @staticmethod
    def _runtime_issue(issue_id: str, kind: str, path: str, reason: str,
                       severity: str = "critical") -> dict[str, Any]:
        return {
            "id": issue_id,
            "kind": kind,
            "path": path,
            "reason": reason,
            "severity": severity,
            "source": "self_protection_runtime",
            "exists": True,
            "error": "",
        }

    def _runtime_issues_locked(self) -> list[dict[str, Any]]:
        """进程令牌降级/清空巡检（Windows，best effort）。

        令牌快照是毫秒级只读查询，可随周期自检运行；MagicDot 进程枚举耗时
        可达秒级，不在此处同步执行（由 WESP 实时规则与按需
        ``dreamav.magicdot.collect_process_findings()`` 覆盖）。
        """
        issues: list[dict[str, Any]] = []
        if os.name != "nt":
            return issues
        now = time.time()
        if self._token_guard is None:
            try:
                from .token_guard import TokenBaselineGuard
                self._token_guard = TokenBaselineGuard(
                    include_self=True, discover_names=False,
                    interval_s=max(1.0, float(self.config.interval)))
                self._token_guard.capture_baseline()
                self._token_last_check = now
            except Exception:  # noqa: BLE001 - 自保护附加项失败不得影响主校验
                self._token_guard = None
            return issues
        # 低频令牌基线比对：避免每次周期自检都增加持锁时间。
        token_interval = max(30.0, float(self.config.interval))
        if now - self._token_last_check < token_interval:
            return issues
        self._token_last_check = now
        try:
            for finding in self._token_guard.check_once():
                pid = int(finding.get("pid") or 0)
                issues.append(self._runtime_issue(
                    f"token:{pid}", "token", f"pid:{pid}",
                    "进程令牌被降级/清空（疑似 Ring3 令牌盲化）："
                    + str(finding.get("reason") or "令牌状态异常")))
        except Exception:  # noqa: BLE001
            pass
        return issues

    # ------------------------------------------------------------ 目标展开
    def _expand_targets(self) -> dict[str, dict[str, Any]]:
        targets: dict[str, dict[str, Any]] = {}
        for item in self.config.protect_dirs:
            try:
                key = _file_key(item.path)
            except (OSError, ValueError) as exc:
                self._warnings.append(f"自保护路径无效，已跳过：{item.path}（{exc}）")
                continue
            targets[key] = {"kind": item.kind, "path": item.path, "source": item.source,
                            "severity": item.severity, "mode": item.mode}
            if item.kind != "dir":
                continue
            for member in self._enumerate_dir(item):
                member_key = _file_key(member)
                if member_key in targets:
                    continue
                targets[member_key] = {"kind": "file", "path": member, "source": item.source,
                                       "severity": item.severity, "mode": item.mode}
        for item in self.config.protect_keys:
            targets[_reg_key(item)] = {"kind": "registry", "key": item.key,
                                       "value": item.value, "source": item.source,
                                       "severity": item.severity, "label": item.label}
        return targets

    def _enumerate_dir(self, item: SelfProtectPath) -> list[str]:
        root = Path(item.path)
        out: list[str] = []
        try:
            if not root.is_dir():
                return out
        except OSError:
            return out
        if item.mode in ("program", "data"):
            wanted = PROGRAM_EXT if item.mode == "program" else DATA_EXT
            try:
                with os.scandir(root) as entries:
                    for entry in entries:
                        try:
                            if entry.is_file(follow_symlinks=False) and \
                                    Path(entry.name).suffix.lower() in wanted:
                                out.append(entry.path)
                        except OSError:
                            continue
            except OSError as exc:
                self._warnings.append(f"自保护目录无法枚举：{root}（{exc}）")
            return out
        # tree：显式配置的目录递归做轻量清单，跳过开发/缓存目录并封顶。
        state_key = ""
        try:
            state_key = winapi.norm_path(self.state_path)
        except (OSError, ValueError):
            pass
        for current, dirnames, filenames in os.walk(str(root), onerror=lambda _exc: None):
            dirnames[:] = [name for name in dirnames if name.lower() not in SKIP_DIR_NAMES]
            for name in filenames:
                if len(out) >= MAX_SNAPSHOT_RECORDS:
                    self._capped = True
                    self._warnings.append(
                        f"自保护目录 {root} 超过 {MAX_SNAPSHOT_RECORDS} 个文件，仅记录前一部分")
                    return out
                path = os.path.join(current, name)
                try:
                    info = os.stat(path, follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                try:
                    if winapi.norm_path(path) == state_key:
                        continue
                except (OSError, ValueError):
                    pass
                out.append(path)
        return out

    # ------------------------------------------------------------ 基线
    def initialize(self) -> list[dict[str, Any]]:
        """加载/建立基线；返回与旧基线不一致的问题列表（启动时调用）。"""
        with self._lock:
            previous, load_warnings = self._load_state()
            self._warnings.extend(load_warnings)
            targets = self._expand_targets()
            merged: dict[str, dict[str, Any]] = {}
            for key, target in targets.items():
                merged[key] = target
            # 持久化基线里仍在配置范围内的记录也要保留：文件被删后在重启时
            # 无法再从目录枚举出来，只有旧基线能证明“它曾经存在”。
            for key, record in previous.items():
                if key in merged:
                    continue
                if self._record_in_scope(record):
                    merged[key] = record
            records: dict[str, dict[str, Any]] = {}
            issues: list[dict[str, Any]] = []
            for key, target in merged.items():
                current = self._snapshot(target)
                old = previous.get(key)
                if old is None:
                    records[key] = current
                    continue
                reason = self._compare(old, current)
                if reason:
                    records[key] = old
                    issues.append(self._issue(old, current, reason))
                else:
                    records[key] = current
            self._records = records
            try:
                self._save_locked()
            except OSError as exc:
                self._last_error = str(exc)
                self._warnings.append(f"自保护基线无法保存：{exc}")
            self._last_check = time.time()
            issues.extend(self._runtime_issues_locked())
            self._issues += len(issues)
            return issues

    def check(self) -> list[dict[str, Any]]:
        """比较内存基线；返回问题列表，不修改基线（由 Guard 决定刷新时机）。"""
        with self._lock:
            issues: list[dict[str, Any]] = []
            for baseline in self._records.values():
                current = self._snapshot(baseline)
                reason = self._compare(baseline, current)
                if reason:
                    issues.append(self._issue(baseline, current, reason))
            self._last_check = time.time()
            issues.extend(self._runtime_issues_locked())
            self._checks += 1
            self._issues += len(issues)
            return issues

    def refresh(self, issue_or_key: dict[str, Any] | str) -> bool:
        key = issue_or_key.get("id") if isinstance(issue_or_key, dict) else str(issue_or_key)
        if not key:
            return False
        with self._lock:
            baseline = self._records.get(key)
            if baseline is None:
                return False
            self._records[key] = self._snapshot(baseline)
            try:
                self._save_locked()
            except OSError as exc:
                self._last_error = str(exc)
                self._warnings.append(f"自保护基线无法保存：{exc}")
                return False
        return True

    def _record_in_scope(self, record: dict[str, Any]) -> bool:
        kind = record.get("kind")
        if kind == "registry":
            key = str(record.get("key") or "").lower()
            value = record.get("value")
            for item in self.config.protect_keys:
                if item.key.lower() != key:
                    continue
                if item.value is None or item.value == value:
                    return True
            return False
        try:
            path = winapi.norm_path(record.get("path") or "")
        except (OSError, ValueError):
            return False
        for item in self.config.protect_dirs:
            try:
                root = winapi.norm_path(item.path)
            except (OSError, ValueError):
                continue
            if item.kind == "file":
                if path == root:
                    return True
            elif path == root or path.startswith(root + "\\"):
                return True
        return False

    # ------------------------------------------------------------ 单项快照
    def _snapshot(self, target: dict[str, Any]) -> dict[str, Any]:
        kind = target.get("kind")
        if kind == "registry":
            return self._snapshot_registry(target)
        return self._snapshot_file(target)

    def _snapshot_file(self, target: dict[str, Any]) -> dict[str, Any]:
        record = {
            "kind": target.get("kind") or "file",
            "path": str(target.get("path") or ""),
            "source": target.get("source") or "config",
            "severity": target.get("severity") or "high",
            "exists": False,
            "size": 0,
            "mtime_ns": 0,
            "sha256": "",
            "hash_error": "",
            "error": "",
        }
        try:
            info = os.stat(record["path"], follow_symlinks=False)
        except FileNotFoundError:
            return record
        except OSError as exc:
            record["error"] = str(exc)
            return record
        record["exists"] = True
        if record["kind"] == "file":
            record["size"] = int(info.st_size)
            record["mtime_ns"] = int(info.st_mtime_ns)
            # 内容哈希用于识别“大小与 mtime 被恢复”的篡改；大文件跳过并在
            # 状态/文档中明示只有 size/mtime 保护，不假装已做内容绑定。
            if self.config.hash_files and record["size"] <= MAX_HASH_BYTES:
                try:
                    digest = hashlib.sha256()
                    with open(record["path"], "rb") as handle:
                        while True:
                            chunk = handle.read(HASH_CHUNK)
                            if not chunk:
                                break
                            digest.update(chunk)
                    record["sha256"] = digest.hexdigest()
                except OSError as exc:
                    record["hash_error"] = str(exc)
        return record

    @staticmethod
    def _snapshot_registry(target: dict[str, Any]) -> dict[str, Any]:
        key = str(target.get("key") or "")
        value = target.get("value")
        record: dict[str, Any] = {
            "kind": "registry", "key": key, "value": value,
            "source": target.get("source") or "config",
            "severity": target.get("severity") or "high",
            "label": target.get("label") or "",
            "key_exists": False, "exists": False,
            "value_type": None, "value_text": "", "values": [],
        }
        try:
            record["key_exists"] = bool(winapi.reg_key_exists(key))
            if value is None:
                values = winapi.read_reg_values(key, None) if record["key_exists"] else {}
                record["values"] = sorted(str(name) for name in values)[:512]
            else:
                current = winapi.read_reg_values(key, [value]) if record["key_exists"] else {}
                if value in current:
                    vtype, data = current[value]
                    record["exists"] = True
                    record["value_type"] = int(vtype)
                    record["value_text"] = _value_text(vtype, data)
        except (OSError, ValueError) as exc:
            record["error"] = str(exc)
        return record

    # ------------------------------------------------------------ 比较
    @staticmethod
    def _compare(baseline: dict[str, Any], current: dict[str, Any]) -> str:
        if baseline.get("kind") == "registry":
            return _compare_registry(baseline, current)
        missing_word = "目录缺失" if baseline.get("kind") == "dir" else "文件缺失"
        if current.get("error") and not current.get("exists"):
            return f"无法校验：{current['error']}"
        if baseline.get("exists"):
            if not current.get("exists"):
                return missing_word
            if baseline.get("kind") == "file":
                if int(baseline.get("size") or 0) != int(current.get("size") or 0):
                    return "文件被修改（大小变化）"
                if int(baseline.get("mtime_ns") or 0) != int(current.get("mtime_ns") or 0):
                    return "文件被修改（修改时间变化）"
                baseline_hash = str(baseline.get("sha256") or "")
                current_hash = str(current.get("sha256") or "")
                if baseline_hash:
                    if not current_hash:
                        return "无法校验文件内容：" + str(
                            current.get("hash_error") or "未取得 SHA-256")
                    if baseline_hash.lower() != current_hash.lower():
                        return "文件内容被修改（SHA-256 变化）"
        return ""

    @staticmethod
    def _issue(baseline: dict[str, Any], current: dict[str, Any], reason: str) -> dict[str, Any]:
        kind = str(baseline.get("kind") or "file")
        if kind == "registry":
            key = str(baseline.get("key") or "")
            path = key + (f"\\{baseline['value']}" if baseline.get("value") else "")
        else:
            path = str(baseline.get("path") or "")
        issue = {
            "id": _file_key(path) if kind != "registry" else (
                "reg:" + str(baseline.get("key") or "").lower() + "|"
                + str(baseline.get("value") or "")),
            "kind": kind,
            "path": path,
            "reason": reason,
            "severity": str(baseline.get("severity") or "high"),
            "source": str(baseline.get("source") or "config"),
            "exists": bool(current.get("exists")),
            "error": str(current.get("error") or ""),
        }
        if kind == "registry":
            issue["key"] = str(baseline.get("key") or "")
            issue["value"] = baseline.get("value")
            issue["value_type"] = baseline.get("value_type")
            issue["value_text"] = str(baseline.get("value_text") or "")
            issue["key_exists"] = bool(current.get("key_exists"))
        elif kind == "file":
            issue["sha256_baseline"] = str(baseline.get("sha256") or "")
            issue["sha256_current"] = str(current.get("sha256") or "")
        return issue

    # ------------------------------------------------------------ 持久化
    def _load_state(self) -> tuple[dict[str, dict[str, Any]], list[str]]:
        warnings: list[str] = []
        if not self.state_path.is_file():
            return {}, warnings
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            return {}, [f"自保护基线读取失败，将重建：{exc}"]
        if not isinstance(data, dict) or data.get("version") != STATE_VERSION:
            return {}, ["自保护基线版本不受支持，将重建"]
        rows = data.get("records")
        if not isinstance(rows, list):
            return {}, ["自保护基线格式无效，将重建"]
        records: dict[str, dict[str, Any]] = {}
        for item in rows:
            if not isinstance(item, dict):
                continue
            kind = item.get("kind")
            if kind == "registry":
                key = str(item.get("key") or "")
                if not key:
                    continue
                record = {
                    "kind": "registry", "key": key, "value": item.get("value"),
                    "source": str(item.get("source") or "config"),
                    "severity": str(item.get("severity") or "high"),
                    "label": str(item.get("label") or ""),
                    "key_exists": bool(item.get("key_exists")),
                    "exists": bool(item.get("exists")),
                    "value_type": item.get("value_type"),
                    "value_text": str(item.get("value_text") or ""),
                    "values": [str(name) for name in (item.get("values") or []) if isinstance(name, str)][:512],
                }
            elif kind in ("file", "dir"):
                path = str(item.get("path") or "")
                if not path:
                    continue
                try:
                    record = {
                        "kind": kind, "path": path,
                        "source": str(item.get("source") or "config"),
                        "severity": str(item.get("severity") or "high"),
                        "exists": bool(item.get("exists")),
                        "size": int(item.get("size") or 0),
                        "mtime_ns": int(item.get("mtime_ns") or 0),
                        "sha256": str(item.get("sha256") or ""),
                        "hash_error": "",
                        "error": "",
                    }
                except (TypeError, ValueError):
                    continue
            else:
                continue
            try:
                records[_file_key(path) if kind != "registry" else (
                    "reg:" + key.lower() + "|" + str(record.get("value") or ""))] = record
            except (OSError, ValueError):
                continue
        return records, warnings

    def _save_locked(self) -> None:
        payload = {
            "version": STATE_VERSION,
            "updated": time.strftime("%Y-%m-%d %H:%M:%S"),
            "records": list(self._records.values()),
        }
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.state_path.with_name(self.state_path.name + ".tmp")
        try:
            temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(temp, self.state_path)
        finally:
            try:
                if temp.exists():
                    temp.unlink()
            except OSError:
                pass


def _value_text(vtype: Any, data: Any) -> str:
    """把注册表值转成稳定、可持久化的比较文本（不追求可逆）。"""
    try:
        kind = int(vtype)
    except (TypeError, ValueError):
        kind = -1
    if isinstance(data, bytes):
        body = data.hex()
    elif isinstance(data, (list, tuple)):
        body = "|".join(str(item) for item in data)
    else:
        body = str(data)
    return f"{kind}:{body[:2000]}"


def _compare_registry(baseline: dict[str, Any], current: dict[str, Any]) -> str:
    if baseline.get("error"):
        return ""  # 基线自身不可读时不重复告警
    if baseline.get("key_exists") and not current.get("key_exists"):
        return "注册表键缺失"
    if baseline.get("value") is not None:
        if baseline.get("exists") and not current.get("exists"):
            return "注册表值缺失"
        if baseline.get("exists") and current.get("exists"):
            if (baseline.get("value_type") != current.get("value_type")
                    or str(baseline.get("value_text") or "") != str(current.get("value_text") or "")):
                return "注册表值被修改"
        return ""
    wanted = [str(name) for name in (baseline.get("values") or [])]
    if wanted:
        have = set(str(name) for name in (current.get("values") or []))
        missing = [name for name in wanted if name not in have]
        if missing:
            return "注册表值缺失：" + "、".join(missing[:3])
    return ""

"""DreamAV 主程序侧 API 级主动防御（ETW-TI + 主程序直连内核驱动 + 行为链）。

与 ``dreamav.api_guard`` 的分工：

* ``ApiBehaviorGuard`` 提供无策略倾向的 API 行为链状态机；
* 本模块为 DreamAV 主程序提供内置检测策略、默认监控模式、ETW-TI 消费者托管、
  主程序直连 ``DreamAVApiGuard`` 系统租户（owner 0）的内核 API 拦截，以及
  ``dreamav.event.v1`` 审计事件输出。

真实拦截边界：ETW-TI 事件在 API 调用完成后到达，只能告警/事后处置；
``DreamAVApiGuard`` 的内核事件在 block 模式下由驱动在 API 生效前剥离访问权限/
拒绝注册表写/拒绝进程创建；``synchronous=True`` 的 API 钩子可在调用前读取
``decision.action``。本模块不会假装 ETW-TI 能做到调用前阻断。
"""
from __future__ import annotations

import fnmatch
import math
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any

from ..api_guard import (
    API_CALL_EVENT,
    API_CALL_SCHEMA,
    DETECTORS,
    ApiBehaviorGuard,
)
from . import api_rulepack
from .kernel_api_guard import (
    KernelApiGuardService,
    kernel_event_audit,
    kernel_event_to_api_call,
)
from .threat_intel import ThreatIntelWatcher

_KERNEL_POLICY_KEYS = (
    "kernel_guard_enabled", "kernel_guard_mode", "kernel_guard_anchor",
    "kernel_guard_builtin_rules", "kernel_guard_poll_interval",
)
_LOCAL_POLICY_KEYS = (
    "builtin_api_rules", "auto_block_after_critical",
    "kill_chain_threshold", "kill_chain_window_s", "block_detectors",
)
# 高危熔断：critical 级行为链/规则命中后，在 protect 模式下短期阻断该主体的
# 后续同步 API 调用（只影响同步阻断建议，不替代调用方/Kernel 的执行）。
_FUSE_TTL_S = 300.0
_FUSE_MAX_ENTRIES = 256
# 多阶段攻击链关联：同一主体在时间窗口内累计命中 N 类不同高风险检测器/规则类别
# （含 high 级）后升级为 kill_chain_correlation critical 判定。
_KILL_CHAIN_DEFAULT_WINDOW_S = 300.0
_KILL_CHAIN_MIN_WINDOW_S = 10.0
_KILL_CHAIN_MAX_WINDOW_S = 3600.0
_KILL_CHAIN_MAX_THRESHOLD = 10
_KILL_CHAIN_MAX_ENTRIES = 256
_KILL_CHAIN_MAX_EVENTS = 64
_KILL_CHAIN_ALERT_MAX_ENTRIES = 4096
_KILL_CHAIN_IGNORED_DETECTORS = frozenset({"actor_fuse", "kill_chain_correlation"})
_RULE_COOLDOWN_MAX_ENTRIES = 8192
# 这些规则属于不可逆的磁盘/启动链破坏行为：即使 API 主动防御处于默认 monitor
# 模式，同步钩子（调用前回调）命中时也必须返回 block，避免“只告警后系统已不可启动”。
# 规则仍须自身 enforcement 为 block/terminate 才会触发硬阻断；异步事件保持告警语义。
_HARD_BLOCK_RULE_PREFIXES = (
    "dreamav.api.impact.device_rawdisk_write",
    "dreamav.api.impact.device_rawvolume_drive_write",
    "dreamav.api.impact.device_volume_write",
    "dreamav.api.impact.device_harddiskvolume_write",
    "dreamav.api.impact.device_vss_write",
    "dreamav.api.impact.section_rawdisk_write",
    "dreamav.api.impact.ioctl_",
    "dreamav.api.impact.write_efi_bootloader_",
    "dreamav.api.impact.write_bcd_store_",
    "dreamav.api.impact.write_boot_kernel_",
    "dreamav.api.impact.write_winre_image_",
    "dreamav.api.impact.move_to_efi_bootloader_",
    "dreamav.api.impact.move_to_bcd_store_",
    "dreamav.api.impact.move_efi_bootloaders",
    "dreamav.api.impact.move_winre_image",
    "dreamav.api.impact.move_boot_kernel_",
    "dreamav.api.impact.move_bcd_store_away",
    "dreamav.api.impact.delete_efi_bootloaders",
    "dreamav.api.impact.delete_bcd_store",
    "dreamav.api.impact.delete_winre_image",
    "dreamav.api.impact.delete_boot_kernel_",
    "dreamav.api.impact.delete_hive_bcd",
    "dreamav.api.impact.cmd_diskpart_",
    "dreamav.api.impact.cmd_diskshadow_script_suspicious",
    "dreamav.api.impact.cmd_bootrec_repair_suspicious",
    "dreamav.api.impact.cmd_bcdboot_rewrite_suspicious",
    "dreamav.api.impact.cmd_mountvol_mount_efi_suspicious",
    "dreamav.api.impact.cmd_bcdedit_disable_recovery",
    "dreamav.api.impact.cmd_bcdedit_delete",
    "dreamav.api.impact.driver_unload_core_boot_driver",
    "dreamav.api.defense_tamper.service_config_trustedinstaller",
    "dreamav.api.privilege_escalation.service_start_trustedinstaller_suspicious",
    "dreamav.api.defense_tamper.reg_trustedinstaller_service_tamper",
    "dreamav.api.defense_tamper.reg_trustedinstaller_service_delete",
    "dreamav.api.defense_tamper.firmware_secure_boot_tamper",
    "dreamav.api.defense_tamper.firmware_env_write_suspicious",
)


def _is_hard_block_rule(row: Mapping[str, Any]) -> bool:
    if str(row.get("enforcement") or "") not in ("block", "terminate"):
        return False
    rule_id = str(row.get("rule_id") or row.get("detector") or "")
    return any(rule_id == prefix or rule_id.startswith(prefix)
               for prefix in _HARD_BLOCK_RULE_PREFIXES)
_RULE_EVALUABLE_OPERATIONS = frozenset({
    "hook", "process_create", "registry_set", "service", "token_use",
    "pipe_open", "pipe_create", "registry_delete", "driver_load",
    "file_delete", "file_move", "file_write", "device_open", "device_control",
    "device_write",
    "network_download", "network_connect", "module_load",
    "defense_evasion", "driver_unload", "dpapi_decrypt", "section", "lsa_query",
    "credential_query", "debug_attach", "clipboard_read", "firmware_set",
})

DEFAULT_API_DEFENSE_POLICY: dict[str, Any] = {
    "enabled": True,
    "mode": "monitor",
    "window_s": 15.0,
    "cooldown_s": 60.0,
    "auto_terminate": False,
    "allow_images": [],
    "allow_pids": [],
    "credential_targets": ["lsass.exe"],
    "privileged_targets": ["lsass.exe", "winlogon.exe", "services.exe", "wininit.exe"],
    "detectors": list(DETECTORS),
    "allow_kernel_callers": False,
    # 主程序侧内置 API 行为规则包（dreamav.api.*），默认开启；不进入合作加载器。
    "builtin_api_rules": True,
    # 高危熔断：critical 命中后在 protect 模式下短期阻断同一进程的后续同步 API 调用。
    "auto_block_after_critical": False,
    # 多阶段攻击链关联：0 关闭；>=2 时同一主体在窗口内累计 N 类高风险检测即升级为
    # critical 判定（kill_chain_correlation）。
    "kill_chain_threshold": 0,
    "kill_chain_window_s": 300.0,
    # 定向阻断检测器：即使全局为 monitor 模式，同步调用命中这些检测器时也返回
    # block 建议（仅作用于同步 API 调用，不改变异步事件语义）。
    "block_detectors": [],
    # 主程序直连 DreamAVApiGuard 系统租户（owner 0）；不会触碰合作租户 owner 1。
    "kernel_guard_enabled": True,
    "kernel_guard_mode": "auto",  # auto: 行为链 monitor->驱动 monitor, protect->驱动 block
    "kernel_guard_anchor": True,
    "kernel_guard_builtin_rules": True,
    "kernel_guard_poll_interval": 0.2,
}
_ENABLED_KEY = "enabled"

# 面向设置界面的检测器短标签；未登记的新检测器回退使用原始 ID，避免遗漏。
DETECTOR_LABELS: dict[str, str] = {
    "remote_injection": "远程注入",
    "thread_hijack": "线程劫持",
    "process_hollowing": "进程镂空",
    "credential_access": "凭据访问",
    "exec_memory": "可执行内存",
    "token_abuse": "令牌滥用",
    "token_privilege_abuse": "令牌提权",
    "global_hook": "全局钩子",
    "shadow_copy_abuse": "卷影副本滥用",
    "persistence_abuse": "持久化滥用",
    "defense_tamper": "安全防护篡改",
    "uac_bypass": "UAC 绕过",
    "scheduled_task_abuse": "计划任务滥用",
    "com_hijack": "COM 劫持",
    "named_pipe_abuse": "命名管道滥用",
    "process_termination_abuse": "关键进程终止",
    "driver_load_abuse": "驱动加载滥用",
    "behavior_context_chain": "行为上下文链",
    "file_tamper_abuse": "文件篡改",
    "dll_side_load_abuse": "DLL 侧加载",
    "evasion_abuse": "规避检测",
    "network_download_abuse": "网络下载执行",
    "lateral_execution_abuse": "横向执行",
    "process_masquerade_abuse": "进程伪装",
    "registry_secret_abuse": "注册表敏感读取",
    "mass_file_abuse": "批量文件操作",
    "browser_secret_abuse": "浏览器凭据窃取",
    "account_manipulation_abuse": "账户操纵",
    "firewall_tamper_abuse": "防火墙篡改",
    "office_spawn_abuse": "Office 派生进程",
    "wmi_abuse": "WMI 滥用",
    "browser_policy_abuse": "浏览器策略篡改",
    "network_config_abuse": "网络配置篡改",
    "lsa_query_abuse": "LSA 查询",
    "log_tamper_abuse": "日志清除",
    "amsi_evasion_abuse": "AMSI 绕过",
    "credential_store_abuse": "凭据管理器访问",
    "debug_attach_abuse": "调试附加",
    "file_assoc_hijack_abuse": "文件关联劫持",
    "office_macro_abuse": "Office 宏配置篡改",
    "lolbin_command_abuse": "系统工具滥用",
    "root_cert_install_abuse": "根证书安装",
    "shell_folder_abuse": "Shell 文件夹劫持",
    "native_messaging_abuse": "本机消息宿主滥用",
    "print_provider_abuse": "打印提供程序滥用",
    "lsa_package_abuse": "LSA 包篡改",
    "office_addin_abuse": "Office 加载项滥用",
    "winlogon_extension_abuse": "Winlogon 扩展劫持",
    "kill_chain_correlation": "多阶段攻击链关联",
    "actor_fuse": "高危熔断",
}


_DETECTOR_CATALOG_TEMPLATE = tuple(
    (name, DETECTOR_LABELS.get(name, name)) for name in (*DETECTORS, "kill_chain_correlation")
)


def detector_catalog() -> list[dict[str, str]]:
    """检测器目录（含定向阻断可选的聚合检测器），供界面渲染中文标签。"""
    return [{"name": name, "label": label} for name, label in _DETECTOR_CATALOG_TEMPLATE]


def build_api_defense_status(policy: dict[str, Any] | None = None, *,
                             enabled: bool = True, error: str = "") -> dict[str, Any]:
    """非运行态（或预览）API 防御状态，字段结构与 ApiDefenseManager.status 对齐。"""
    from . import api_rulepack

    merged = dict(DEFAULT_API_DEFENSE_POLICY)
    if isinstance(policy, dict):
        merged.update(policy)
    effective_enabled = bool(enabled) and bool(merged.get("enabled", True))
    raw_block = merged.get("block_detectors")
    if isinstance(raw_block, str):
        block_detectors = [raw_block]
    elif isinstance(raw_block, (list, tuple)):
        block_detectors = [str(item) for item in raw_block]
    else:
        block_detectors = []
    try:
        threshold = int(merged.get("kill_chain_threshold") or 0)
    except (TypeError, ValueError):
        threshold = 0
    try:
        window_s = float(merged.get("kill_chain_window_s") or 300.0)
    except (TypeError, ValueError):
        window_s = 300.0
    try:
        guard_window = float(merged.get("window_s") or 15.0)
    except (TypeError, ValueError):
        guard_window = 15.0
    try:
        cooldown = float(merged.get("cooldown_s") or 60.0)
    except (TypeError, ValueError):
        cooldown = 60.0
    try:
        poll = float(merged.get("kernel_guard_poll_interval") or 0.2)
    except (TypeError, ValueError):
        poll = 0.2
    detectors = merged.get("detectors")
    detector_list = [str(item) for item in detectors] if isinstance(
        detectors, (list, tuple)) else list(DETECTORS)
    allow_images = merged.get("allow_images")
    allow_pids = merged.get("allow_pids")
    mode = str(merged.get("mode") or "monitor")
    kernel_mode = str(merged.get("kernel_guard_mode") or "auto")
    builtin = bool(merged.get("builtin_api_rules", True))
    auto_fuse = bool(merged.get("auto_block_after_critical", False))
    return {
        "enabled": effective_enabled,
        "active": False,
        "builtin_api_rules": builtin,
        "auto_block_after_critical": auto_fuse,
        "fuse": {"enabled": auto_fuse, "ttl_s": _FUSE_TTL_S, "active": 0},
        "kill_chain": {"enabled": threshold > 0, "threshold": threshold,
                       "window_s": window_s, "active_actors": 0},
        "block_detectors": block_detectors,
        "api_rules": {
            "enabled": builtin,
            "version": api_rulepack.API_RULEPACK_VERSION,
            "namespace": api_rulepack.API_RULEPACK_NAMESPACE,
            "count": len(api_rulepack.BUILTIN_API_RULES),
            "evaluator": _rule_evaluator_state(),
            "evaluate_mode": str((api_rulepack.rust_backend_status() or {}).get("evaluate_mode") or ""),
            "stats": {"matches": 0, "findings": 0,
                      "suppressed_cooldown": 0, "rule_counts": {}},
        },
        "guard": {
            "backend": "idle",
            "mode": mode,
            "window_s": guard_window,
            "cooldown_s": cooldown,
            "auto_terminate": bool(merged.get("auto_terminate", False)),
            "allow_images": list(allow_images) if isinstance(allow_images, (list, tuple)) else [],
            "allow_pids": list(allow_pids) if isinstance(allow_pids, (list, tuple)) else [],
            "allow_kernel_callers": bool(merged.get("allow_kernel_callers", False)),
            "detectors": detector_list,
        },
        "watcher": {"running": False},
        "kernel_guard": {
            "tenant": "system", "owner_id": 0, "available": False,
            "compatible": False, "owned": False, "running": False,
            "conflict": "", "last_error": error,
        },
        "kernel_policy": {
            "enabled": bool(merged.get("kernel_guard_enabled", True)),
            "mode": kernel_mode,
            "effective_mode": "block" if (kernel_mode == "block" or (
                kernel_mode == "auto" and mode == "protect")) else "monitor",
            "anchor": bool(merged.get("kernel_guard_anchor", True)),
            "builtin_rules": bool(merged.get("kernel_guard_builtin_rules", True)),
            "poll_interval": poll,
        },
        "detector_catalog": detector_catalog(),
        "stats": {},
        "error": error,
    }


class ApiDefenseManager:
    """主程序 API 主动防御管理器（可独立实例化并接入 Guard/Web API）。"""

    def __init__(self, policy: dict[str, Any] | None = None,
                 on_event: Callable[[dict[str, Any]], None] | None = None,
                 *, kernel_client_factory: Callable[[], Any] | None = None) -> None:
        self._lock = threading.RLock()
        self._guard = ApiBehaviorGuard()
        self._enabled = True
        self._on_event = on_event
        self._watcher: ThreatIntelWatcher | None = None
        self._kernel = KernelApiGuardService(client_factory=kernel_client_factory)
        self._kernel_enabled = True
        self._kernel_mode = "auto"
        self._kernel_anchor = True
        self._kernel_builtin_rules = True
        self._kernel_poll_interval = 0.2
        self._builtin_rules = True
        self._auto_block_after_critical = False
        self._kill_chain_threshold = 0
        self._kill_chain_window_s = _KILL_CHAIN_DEFAULT_WINDOW_S
        self._block_detectors: tuple[str, ...] = ()
        self._fuse: OrderedDict[tuple[int, int], float] = OrderedDict()
        self._chain_events: OrderedDict[tuple[int, int], deque[tuple[float, str]]] = OrderedDict()
        self._chain_last_alert: OrderedDict[tuple[int, int], float] = OrderedDict()
        self._last_clock = 0.0
        self._policy_cache: dict[str, Any] = {}
        # 热路径只读视图：configure 时整体替换，摄入事件时无需持锁复制整份策略。
        self._policy_view: Mapping[str, Any] = MappingProxyType({})
        self._rule_last_alert: OrderedDict[tuple[int, int, int, str], float] = OrderedDict()
        self._rule_counts: dict[str, int] = {}
        self._stats: dict[str, int] = {
            "events": 0, "ignored": 0, "invalid": 0, "findings": 0,
            "events_emitted": 0, "watcher_hits": 0, "callback_errors": 0,
            "kernel_events": 0, "kernel_invalid": 0, "kernel_findings": 0,
            "kernel_audit_events": 0,
            "rule_matches": 0, "rule_findings": 0, "rule_suppressed_cooldown": 0,
            "fuse_tripped": 0, "fuse_blocks": 0,
            "kill_chain_hits": 0, "kill_chain_blocks": 0,
            "block_detector_blocks": 0,
        }
        self.configure(policy or {})
        # 后台预热 Rust 内置规则评估器，避免首个 API 事件承担加载耗时；
        # 加载完成前事件由 Python 同语义回退处理。
        try:
            api_rulepack.warmup_async()
        except Exception:  # noqa: BLE001
            pass

    # --------------------------------------------------------------- policy
    def configure(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        if patch is None:
            patch = {}
        if not isinstance(patch, dict):
            raise ValueError("API defense policy must be an object")
        guard_patch = {
            key: value for key, value in patch.items()
            if key != _ENABLED_KEY and key not in _KERNEL_POLICY_KEYS
            and key not in _LOCAL_POLICY_KEYS
        }
        unknown = sorted(set(guard_patch) - set(DEFAULT_API_DEFENSE_POLICY) - set(
            (self._guard.policy() or {}).keys()))
        if unknown:
            raise ValueError(f"unknown API defense policy keys: {unknown}")
        if _ENABLED_KEY in patch and not isinstance(patch[_ENABLED_KEY], bool):
            raise ValueError("enabled must be a boolean")
        if "builtin_api_rules" in patch and not isinstance(patch["builtin_api_rules"], bool):
            raise ValueError("builtin_api_rules must be a boolean")
        if "auto_block_after_critical" in patch \
                and not isinstance(patch["auto_block_after_critical"], bool):
            raise ValueError("auto_block_after_critical must be a boolean")
        kill_chain_threshold = self._kill_chain_threshold
        kill_chain_window_s = self._kill_chain_window_s
        if "kill_chain_threshold" in patch:
            raw = patch["kill_chain_threshold"]
            if isinstance(raw, bool) or not isinstance(raw, int) \
                    or not 0 <= raw <= _KILL_CHAIN_MAX_THRESHOLD:
                raise ValueError(
                    f"kill_chain_threshold must be an integer in [0, {_KILL_CHAIN_MAX_THRESHOLD}]")
            kill_chain_threshold = raw
        if "kill_chain_window_s" in patch:
            raw = patch["kill_chain_window_s"]
            if isinstance(raw, bool) or not isinstance(raw, (int, float)) \
                    or not math.isfinite(float(raw)) \
                    or not _KILL_CHAIN_MIN_WINDOW_S <= float(raw) <= _KILL_CHAIN_MAX_WINDOW_S:
                raise ValueError(
                    f"kill_chain_window_s must be a number in "
                    f"[{_KILL_CHAIN_MIN_WINDOW_S}, {_KILL_CHAIN_MAX_WINDOW_S}]")
            kill_chain_window_s = float(raw)
        block_detectors = self._block_detectors
        if "block_detectors" in patch:
            raw = patch["block_detectors"]
            if isinstance(raw, str):
                raw = [raw]
            if not isinstance(raw, (list, tuple)) or len(raw) > 64:
                raise ValueError("block_detectors must be a list of <=64 detector names")
            allowed_detectors = set(DETECTORS) | {"kill_chain_correlation"}
            parsed: list[str] = []
            for item in raw:
                if not isinstance(item, str):
                    raise ValueError("block_detectors entries must be strings")
                name = item.strip()
                if not name or name not in allowed_detectors:
                    raise ValueError(f"unknown block_detectors entry {item!r}")
                if name not in parsed:
                    parsed.append(name)
            block_detectors = tuple(parsed)
        for key in ("kernel_guard_enabled", "kernel_guard_anchor",
                    "kernel_guard_builtin_rules"):
            if key in patch and not isinstance(patch[key], bool):
                raise ValueError(f"{key} must be a boolean")
        kernel_mode = self._kernel_mode
        if "kernel_guard_mode" in patch:
            if not isinstance(patch["kernel_guard_mode"], str):
                raise ValueError("kernel_guard_mode must be auto, monitor or block")
            kernel_mode = patch["kernel_guard_mode"].strip().lower()
            if kernel_mode not in ("auto", "monitor", "block"):
                raise ValueError("kernel_guard_mode must be auto, monitor or block")
        kernel_interval = self._kernel_poll_interval
        if "kernel_guard_poll_interval" in patch:
            raw = patch["kernel_guard_poll_interval"]
            if isinstance(raw, bool) or not isinstance(raw, (int, float)):
                raise ValueError("kernel_guard_poll_interval must be a number")
            kernel_interval = float(raw)
            if not 0.05 <= kernel_interval <= 5.0:
                raise ValueError("kernel_guard_poll_interval must be in 0.05..5.0")
        # Validate atomically: ApiBehaviorGuard.configure validates before applying.
        builtin_toggled = "kernel_guard_builtin_rules" in patch
        self._guard.configure(guard_patch)
        # 缓存静态策略，热路径不再为每条事件多次跨 FFI 拉取完整 status JSON。
        new_policy = dict(self._guard.policy() or {})
        # 预归一化规则作用域，避免每条 API 事件重复构建 allow_pids 集合、
        # 重复小写化 allow_images 通配符。
        scope_pids: set[int] = set()
        for item in new_policy.get("allow_pids") or []:
            try:
                scope_pids.add(int(item))
            except (TypeError, ValueError):
                continue
        new_policy["_scope_allow_pids"] = frozenset(scope_pids)
        new_policy["_scope_allow_images"] = tuple(
            str(item).replace("/", "\\").lower()
            for item in (new_policy.get("allow_images") or []) if str(item)
        )
        new_policy["_scope_allow_kernel"] = bool(
            new_policy.get("allow_kernel_callers"))
        with self._lock:
            self._policy_cache = new_policy
            self._policy_view = MappingProxyType(new_policy)
            if _ENABLED_KEY in patch:
                self._enabled = bool(patch[_ENABLED_KEY])
            if "builtin_api_rules" in patch:
                self._builtin_rules = bool(patch["builtin_api_rules"])
            if "auto_block_after_critical" in patch:
                self._auto_block_after_critical = bool(patch["auto_block_after_critical"])
                if not self._auto_block_after_critical:
                    self._fuse.clear()
            if "kill_chain_threshold" in patch:
                self._kill_chain_threshold = int(kill_chain_threshold)
                if self._kill_chain_threshold <= 0:
                    self._chain_events.clear()
                    self._chain_last_alert.clear()
            if "kill_chain_window_s" in patch:
                self._kill_chain_window_s = float(kill_chain_window_s)
            if "block_detectors" in patch:
                self._block_detectors = tuple(block_detectors)
            if "kernel_guard_enabled" in patch:
                self._kernel_enabled = bool(patch["kernel_guard_enabled"])
            if "kernel_guard_anchor" in patch:
                self._kernel_anchor = bool(patch["kernel_guard_anchor"])
            if "kernel_guard_builtin_rules" in patch:
                self._kernel_builtin_rules = bool(patch["kernel_guard_builtin_rules"])
            self._kernel_mode = kernel_mode
            self._kernel_poll_interval = kernel_interval
            enabled = self._enabled and self._kernel_enabled
            use_builtin = bool(self._kernel_builtin_rules)
        self._sync_kernel_runtime(should_run=enabled)
        if builtin_toggled and enabled and (self._kernel.status().get("owned")
                                            or self._kernel.status().get("running")):
            self._kernel.set_use_builtin(use_builtin)
        return self.status()

    def _effective_kernel_mode(self) -> str:
        mode = self._kernel_mode
        if mode == "auto":
            guard_mode = str(self._policy_view.get("mode") or "monitor")
            return "block" if guard_mode == "protect" else "monitor"
        return mode

    def _policy_snapshot(self) -> Mapping[str, Any]:
        # 只读映射，调用方不得修改；configure 会原子替换整个对象。
        return self._policy_view

    def _sync_kernel_runtime(self, *, should_run: bool) -> None:
        kernel_status = self._kernel.status()
        running = bool(kernel_status.get("running") or kernel_status.get("owned"))
        if not should_run:
            if running:
                self._kernel.stop()
            return
        if not running:
            return
        self._kernel.apply_mode(self._effective_kernel_mode())

    def refresh_kernel_rules(self, rules: list[dict[str, Any]] | None = None, *,
                             use_builtin: bool | None = None) -> dict[str, Any]:
        """Replace system-tenant (owner 0) rules only; partner tenant untouched."""
        with self._lock:
            if use_builtin is not None:
                self._kernel_builtin_rules = bool(use_builtin)
                effective_builtin = bool(use_builtin)
            elif rules is not None:
                self._kernel_builtin_rules = False
                effective_builtin = False
            else:
                effective_builtin = None
        return self._kernel.refresh_rules(rules, use_builtin=effective_builtin)

    def status(self, *, include_kernel_rules: bool = True) -> dict[str, Any]:
        with self._lock:
            watcher = self._watcher
            stats = dict(self._stats)
            enabled = self._enabled
            builtin_rules = bool(self._builtin_rules)
            auto_fuse = bool(self._auto_block_after_critical)
            chain_threshold = int(self._kill_chain_threshold)
            chain_window_s = float(self._kill_chain_window_s)
            block_detectors = list(self._block_detectors)
            rule_counts = dict(self._rule_counts)
            self._prune_fuse_locked(self._last_clock)
            fuse_active = len(self._fuse)
            self._prune_chain_locked(self._last_clock)
            chain_active = len(self._chain_events)
            kernel_policy = {
                "enabled": bool(self._kernel_enabled),
                "mode": self._kernel_mode,
                "effective_mode": self._effective_kernel_mode(),
                "anchor": bool(self._kernel_anchor),
                "builtin_rules": bool(self._kernel_builtin_rules),
                "poll_interval": float(self._kernel_poll_interval),
            }
        return {
            "enabled": enabled,
            "schema": API_CALL_SCHEMA,
            "event": API_CALL_EVENT,
            "builtin_api_rules": builtin_rules,
            "auto_block_after_critical": auto_fuse,
            "fuse": {
                "enabled": auto_fuse,
                "ttl_s": _FUSE_TTL_S,
                "active": fuse_active,
            },
            "kill_chain": {
                "enabled": chain_threshold > 0,
                "threshold": chain_threshold,
                "window_s": chain_window_s,
                "active_actors": chain_active,
            },
            "block_detectors": block_detectors,
            "api_rules": {
                "enabled": builtin_rules,
                "version": api_rulepack.API_RULEPACK_VERSION,
                "namespace": api_rulepack.API_RULEPACK_NAMESPACE,
                "count": len(api_rulepack.BUILTIN_API_RULES),
                "evaluator": _rule_evaluator_state(),
                "evaluate_mode": str((api_rulepack.rust_backend_status() or {}).get("evaluate_mode") or ""),
                "stats": {
                    "matches": int(stats.get("rule_matches") or 0),
                    "findings": int(stats.get("rule_findings") or 0),
                    "suppressed_cooldown": int(stats.get("rule_suppressed_cooldown") or 0),
                    "rule_counts": rule_counts,
                },
            },
            "guard": self._guard.status(),
            "watcher": watcher.status() if watcher is not None else {"running": False},
            "kernel_guard": self._kernel.status(include_rules=include_kernel_rules),
            "kernel_policy": kernel_policy,
            "detector_catalog": detector_catalog(),
            "stats": stats,
        }

    def close(self) -> None:
        """释放行为链原生句柄；仅在测试/临时校验实例上使用，运行中的管理器由 Guard 托管。"""
        try:
            self.stop_watcher()
        except Exception:  # noqa: BLE001
            pass
        try:
            status = self._kernel.status()
            if status.get("owned") or status.get("running"):
                self._kernel.stop()
        except Exception:  # noqa: BLE001
            pass
        try:
            self._guard.close()
        except Exception:  # noqa: BLE001
            pass

    def reset(self) -> None:
        self._guard.reset()
        with self._lock:
            kernel_stats = {key: int(value) for key, value in self._stats.items()
                            if key.startswith("kernel_")}
            self._stats = {key: 0 for key in self._stats}
            self._stats.update(kernel_stats)
            self._fuse.clear()
            self._chain_events.clear()
            self._chain_last_alert.clear()
            self._rule_last_alert.clear()
            self._rule_counts.clear()

    # ------------------------------------------------------------ actor fuse
    def _prune_fuse_locked(self, now: float) -> None:
        expired = [key for key, expires in self._fuse.items() if expires <= now]
        for key in expired:
            self._fuse.pop(key, None)

    def _fuse_active_locked(self, pid: int, create_time: int, now: float) -> bool:
        if pid <= 4:
            return False
        self._prune_fuse_locked(now)
        key = (int(pid), int(create_time))
        if key not in self._fuse:
            return False
        self._fuse.move_to_end(key)
        return True

    def _trip_fuse_locked(self, pid: int, create_time: int, now: float) -> None:
        if pid <= 4:
            return
        key = (int(pid), int(create_time))
        self._fuse.pop(key, None)
        self._fuse[key] = now + _FUSE_TTL_S
        while len(self._fuse) > _FUSE_MAX_ENTRIES:
            self._fuse.popitem(last=False)
        self._stats["fuse_tripped"] += 1

    # ------------------------------------------------------- kill chain
    def _prune_chain_locked(self, now: float) -> None:
        cutoff = float(now) - self._kill_chain_window_s
        expired: list[tuple[int, int]] = []
        for key, entries in self._chain_events.items():
            while entries and entries[0][0] < cutoff:
                entries.popleft()
            if not entries:
                expired.append(key)
        for key in expired:
            self._chain_events.pop(key, None)

    @staticmethod
    def _chain_labels(findings: list[dict[str, Any]]) -> list[str]:
        labels: list[str] = []
        for row in findings:
            if str(row.get("severity") or "") not in ("high", "critical"):
                continue
            detector = str(row.get("detector") or "")
            if not detector or detector in _KILL_CHAIN_IGNORED_DETECTORS:
                continue
            if row.get("source") == "builtin_api_rules":
                category = str(row.get("category") or "").strip() or "general"
                label = "rule:" + category
            else:
                label = detector
            if label not in labels:
                labels.append(label)
        return labels

    def _update_chain_locked(self, pid: int, create_time: int,
                             labels: list[str], now: float) -> list[str]:
        if self._kill_chain_threshold <= 0 or pid <= 4 or not labels:
            return []
        self._prune_chain_locked(now)
        key = (int(pid), int(create_time))
        entries = self._chain_events.pop(key, None)
        if entries is None:
            entries = deque(maxlen=_KILL_CHAIN_MAX_EVENTS)
        for label in labels:
            entries.append((now, label))
        self._chain_events[key] = entries
        while len(self._chain_events) > _KILL_CHAIN_MAX_ENTRIES:
            self._chain_events.popitem(last=False)
        return sorted({label for _, label in entries})

    def _chain_alert_allowed_locked(self, pid: int, create_time: int, now: float,
                                    cooldown: float) -> bool:
        key = (int(pid), int(create_time))
        last = self._chain_last_alert.get(key)
        if last is not None and cooldown > 0 and now - last < cooldown:
            return False
        self._chain_last_alert.pop(key, None)
        self._chain_last_alert[key] = now
        while len(self._chain_last_alert) > _KILL_CHAIN_ALERT_MAX_ENTRIES:
            self._chain_last_alert.popitem(last=False)
        return True

    # ------------------------------------------------------- kernel guard (direct)
    def start_kernel_guard(self) -> dict[str, Any]:
        """主程序直接启动 DreamAVApiGuard 系统租户（owner 0）。"""
        with self._lock:
            if not self._enabled or not self._kernel_enabled:
                return self._kernel.status()
            mode = self._effective_kernel_mode()
            anchor = bool(self._kernel_anchor)
            use_builtin = bool(self._kernel_builtin_rules)
            interval = float(self._kernel_poll_interval)
        self._kernel.start(
            mode=mode, anchor=anchor, use_builtin_rules=use_builtin,
            rules=None, poll_interval=interval, on_events=self._on_kernel_events,
            start_thread=True,
        )
        return self._kernel.status()

    def stop_kernel_guard(self) -> dict[str, Any]:
        return self._kernel.stop()

    def kernel_guard_status(self) -> dict[str, Any]:
        return self._kernel.status()

    def set_kernel_guard_mode(self, mode: str) -> dict[str, Any]:
        """Set explicit kernel driver mode (monitor/block) and persist in policy."""
        value = str(mode or "").strip().lower()
        if value not in ("auto", "monitor", "block"):
            raise ValueError("kernel_guard_mode must be auto, monitor or block")
        return self.configure({"kernel_guard_mode": value})

    def _on_kernel_events(self, events: list[dict[str, Any]]) -> None:
        for raw in events:
            self.ingest_kernel_event(raw)

    def ingest_kernel_event(self, raw: Any, *, now: float | None = None) -> dict[str, Any]:
        """Ingest one decoded DreamAVApiGuard event into behavior chain + audit log."""
        if not isinstance(raw, dict):
            with self._lock:
                self._stats["kernel_invalid"] += 1
            return {"ok": False, "error": "kernel API guard event must be an object",
                    "events": [], "audit": None, "assessment": None}
        with self._lock:
            self._stats["kernel_events"] += 1
            enabled = self._enabled
        if not enabled:
            with self._lock:
                self._stats["ignored"] += 1
            return {"ok": True, "enabled": False, "ignored": True,
                    "events": [], "audit": None, "assessment": None}
        api_raw = kernel_event_to_api_call(raw)
        if api_raw is None:
            with self._lock:
                self._stats["kernel_invalid"] += 1
            return {"ok": False, "error": "unsupported kernel API guard event type",
                    "events": [], "audit": None, "assessment": None}
        result = self.ingest_event(api_raw, now=now)
        audit = kernel_event_audit(raw)
        with self._lock:
            self._stats["kernel_findings"] += len(result.get("events") or [])
            self._stats["kernel_audit_events"] += 1
        self._emit(audit)
        return {"ok": bool(result.get("ok", True)), "audit": audit,
                "assessment": result.get("assessment"), "event": result.get("event"),
                "events": result.get("events") or [], "decision": result.get("decision") or {}}

    # ----------------------------------------------------------- ingestion
    @staticmethod
    def _rule_in_scope(context: dict[str, Any], policy: Mapping[str, Any]) -> bool:
        api = context.get("api") if isinstance(context.get("api"), dict) else {}
        obj = context.get("object") if isinstance(context.get("object"), dict) else {}
        subject = context.get("subject") if isinstance(context.get("subject"), dict) else {}
        operation = str(api.get("operation") or "")
        if operation == "local":
            return False
        if not obj.get("remote") and operation not in _RULE_EVALUABLE_OPERATIONS:
            return False
        try:
            pid = int(subject.get("pid") or 0)
        except (TypeError, ValueError):
            pid = 0
        allow_pids = policy.get("_scope_allow_pids")
        if allow_pids is None:
            fallback_pids: set[int] = set()
            for item in policy.get("allow_pids") or []:
                try:
                    fallback_pids.add(int(item))
                except (TypeError, ValueError):
                    continue
            allow_pids = fallback_pids
        if pid in allow_pids:
            return False
        allow_kernel = policy.get("_scope_allow_kernel",
                                  policy.get("allow_kernel_callers"))
        if subject.get("kernel_caller") and not allow_kernel:
            return False
        image = str(subject.get("image") or "").strip().replace("/", "\\").lower()
        # 调用方镜像未知的 ETW-TI 事件仅由行为链检测器处理，规则层不重复告警。
        if not image:
            return False
        normalized_images = policy.get("_scope_allow_images")
        if normalized_images is None:
            normalized_images = tuple(
                str(pattern).replace("/", "\\").lower()
                for pattern in (policy.get("allow_images") or []) if str(pattern)
            )
        for normalized in normalized_images:
            if fnmatch.fnmatchcase(image, normalized):
                return False
        return True

    @staticmethod
    def _prefer_stronger_decision(existing: Mapping[str, Any],
                                 incoming: Mapping[str, Any]) -> dict[str, Any]:
        """Keep a behavior-chain decision unless the rule decision is stronger.

        Events such as remote write into lsass can match both a behavior
        detector (e.g. ``credential_access``) and high-confidence API rules.
        Merging must add rule findings without downgrading an existing
        block/terminate decision back to alert.
        """
        rank = {"allow": 0, "alert": 1, "terminate": 2, "block": 3}
        existing_action = str(existing.get("action") or "allow")
        incoming_action = str(incoming.get("action") or "allow")
        if rank.get(incoming_action, 0) > rank.get(existing_action, 0):
            return dict(incoming)
        return dict(existing) if existing else dict(incoming)

    def _collect_rule_findings(self, context: dict[str, Any], current: float,
                               policy: Mapping[str, Any],
                               *, matches: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        if matches is None:
            matches = api_rulepack.evaluate_builtin_api_rules(context)
        if not matches:
            return []
        with self._lock:
            self._stats["rule_matches"] += len(matches)
        subject = context.get("subject") if isinstance(context.get("subject"), dict) else {}
        obj = context.get("object") if isinstance(context.get("object"), dict) else {}
        try:
            actor_pid = int(subject.get("pid") or 0)
            create_time = int(subject.get("create_time") or 0)
            target_pid = int(obj.get("target_pid") or 0)
        except (TypeError, ValueError):
            actor_pid, create_time, target_pid = 0, 0, 0
        cooldown = float(policy.get("cooldown_s") or 0.0)
        # 同步调用前拦截必须每次都返回规则命中，不能被告警冷却吞掉，否则
        # 攻击者在冷却窗口内重复调用同一破坏 API 会从 block 变成放行。
        synchronous = bool(obj.get("synchronous"))
        findings: list[dict[str, Any]] = []
        for match in matches:
            rule_id = str(match.get("rule_id") or "")
            if not rule_id:
                continue
            key = (actor_pid, create_time, target_pid, rule_id)
            with self._lock:
                last = self._rule_last_alert.get(key)
                if (not synchronous and last is not None and cooldown > 0
                        and current - last < cooldown):
                    self._stats["rule_suppressed_cooldown"] += 1
                    continue
                if not synchronous:
                    self._rule_last_alert[key] = current
                    self._rule_last_alert.move_to_end(key)
                    while len(self._rule_last_alert) > _RULE_COOLDOWN_MAX_ENTRIES:
                        self._rule_last_alert.popitem(last=False)
            title = str(match.get("title") or rule_id)
            description = str(match.get("description") or "")
            findings.append({
                "detector": rule_id,
                "severity": str(match.get("severity") or "high"),
                "score": float(match.get("score") or 0.0),
                "title": title,
                "reason": f"[{rule_id}] {title}：{description}" if description else
                          f"[{rule_id}] {title}",
                "rule_id": rule_id,
                "rule_title": title,
                "enforcement": str(match.get("enforcement") or "alert"),
                "category": str(match.get("category") or ""),
                "mitre": list(match.get("mitre") or []),
                "source": "builtin_api_rules",
            })
        return findings

    @staticmethod
    def _rule_decision(rule_findings: list[dict[str, Any]], context: dict[str, Any],
                       policy: Mapping[str, Any]) -> dict[str, Any]:
        top = rule_findings[0]
        acting = top
        mode = str(policy.get("mode") or "monitor")
        auto_terminate = bool(policy.get("auto_terminate"))
        obj = context.get("object") if isinstance(context.get("object"), dict) else {}
        synchronous = bool(obj.get("synchronous"))
        action = "alert"
        if mode == "protect":
            blockable = [row for row in rule_findings
                         if str(row.get("enforcement") or "") in ("block", "terminate")]
            if synchronous and blockable:
                action = "block"
                acting = blockable[0]
            elif not synchronous and auto_terminate:
                critical_blockable = [row for row in blockable
                                      if str(row.get("severity") or "") == "critical"]
                if critical_blockable:
                    action = "terminate"
                    acting = critical_blockable[0]
        elif synchronous:
            hard_blockable = [row for row in rule_findings
                              if _is_hard_block_rule(row)]
            if hard_blockable:
                action = "block"
                acting = hard_blockable[0]
        return {
            "action": action,
            "detector": str(acting.get("detector") or ""),
            "severity": str(acting.get("severity") or "high"),
            "reason": str(acting.get("reason") or ""),
            "block": action == "block",
            "terminate": action == "terminate",
            "enforce": mode == "protect" or action == "block",
            "matched": True,
            "rule_id": str(acting.get("rule_id") or ""),
            "rule_enforcement": str(acting.get("enforcement") or "alert"),
        }

    def ingest_event(self, raw: Any, *, now: float | None = None) -> dict[str, Any]:
        """评估一条 ETW-TI / API 钩子事件并生成审计事件（不抛出输入异常）。"""
        with self._lock:
            self._stats["events"] += 1
            enabled = self._enabled
            builtin_rules = bool(self._builtin_rules)
            fuse_enabled = bool(self._auto_block_after_critical)
            chain_threshold = int(self._kill_chain_threshold)
            chain_window_s = float(self._kill_chain_window_s)
            block_detectors = self._block_detectors
        if not enabled:
            with self._lock:
                self._stats["ignored"] += 1
            return {"ok": True, "enabled": False, "ignored": True,
                    "assessment": None, "event": None, "events": [],
                    "decision": {"action": "allow", "block": False,
                                 "terminate": False, "matched": False}}
        current = time.monotonic() if now is None else float(now)
        with self._lock:
            self._last_clock = current
        # 主动防御热路径：Rust Guard 后端在启用内置规则时走合并 C ABI，
        # 一次调用完成事件摄入 + 规则评估，省去规则上下文的二次 JSON 往返。
        combined: dict[str, Any] | None = None
        if (builtin_rules
                and getattr(api_rulepack, "_RUST_STATE", "") == "ready"
                and getattr(self._guard, "backend", "") == "rust"):
            ingest_with_rules = getattr(self._guard, "ingest_with_rules", None)
            if callable(ingest_with_rules):
                combined = ingest_with_rules(raw, now=current, limit=4)
                if not isinstance(combined, dict) \
                        or not isinstance(combined.get("assessment"), dict):
                    combined = None
        if combined is not None:
            assessment = combined["assessment"]
        else:
            assessment = self._guard.ingest(raw, now=current)
        if not assessment.get("ok"):
            with self._lock:
                self._stats["invalid"] += 1
            return {"ok": False, "enabled": True, "ignored": False,
                    "error": str(assessment.get("error") or "invalid API event"),
                    "assessment": assessment, "event": None, "events": [],
                    "decision": assessment.get("decision")}
        findings = list(assessment.get("findings") or [])
        context = assessment.get("event")
        # 每次事件只读取一次缓存策略；此前无规则命中时最多会重复 4 次调用
        # ApiBehaviorGuard.policy()（跨 ctypes/JSON 往返），是热路径 Python 开销之一。
        policy = self._policy_snapshot()
        # 行为链命中与内置规则同时评估：同一事件（如远程写 lsass）可能既触发
        # credential_access 又命中高置信规则；不能因行为链已有 findings 就跳过
        # 规则评估，否则规则 ID、规则统计与仅靠规则配置的阻断会丢失。
        # 即使行为守卫对重复命中做了去重（deduplicated），也必须继续评估内置规则：
        # 同一进程的第二次同步磁盘/启动破坏调用若被跳过规则层，就会失去规则 ID 与阻断。
        if (builtin_rules and isinstance(context, dict)):
            if self._rule_in_scope(context, policy):
                rule_matches: list[dict[str, Any]] | None = None
                if combined is not None and combined.get("rules_ready"):
                    raw_matches = combined.get("rule_matches")
                    rule_matches = raw_matches if isinstance(raw_matches, list) else []
                rule_findings = self._collect_rule_findings(
                    context, current, policy, matches=rule_matches)
                if rule_findings:
                    findings = findings + rule_findings
                    rule_decision = self._rule_decision(rule_findings, context, policy)
                    decision = self._prefer_stronger_decision(
                        assessment.get("decision") or {}, rule_decision)
                    assessment = {**assessment, "findings": findings, "decision": decision}
        if fuse_enabled and isinstance(context, dict):
            mode = str(policy.get("mode") or "monitor")
            subject = context.get("subject") if isinstance(context.get("subject"), dict) else {}
            obj = context.get("object") if isinstance(context.get("object"), dict) else {}
            try:
                actor_pid = int(subject.get("pid") or 0)
                actor_create_time = int(subject.get("create_time") or 0)
            except (TypeError, ValueError):
                actor_pid, actor_create_time = 0, 0
            with self._lock:
                fused = self._fuse_active_locked(actor_pid, actor_create_time, current)
            decision = assessment.get("decision") or {}
            if mode == "protect" and fused and bool(obj.get("synchronous")) \
                    and str(decision.get("action") or "") != "block":
                image = str(subject.get("image") or "").replace("/", "\\") or "(未知映像)"
                reason = (
                    f"进程 PID {actor_pid}（{image}）在 {int(_FUSE_TTL_S)} 秒内已触发 critical 级"
                    " API 主动防御命中，熔断期内自动阻断其同步 API 调用。")
                api = context.get("api") if isinstance(context.get("api"), dict) else {}
                fuse_finding = {
                    "detector": "actor_fuse",
                    "severity": "critical",
                    "score": 99.0,
                    "title": "高危行为链熔断",
                    "reason": reason,
                    "source": "actor_fuse",
                    "caller_pid": actor_pid,
                    "target_pid": int(obj.get("target_pid") or 0),
                    "target_image": str(obj.get("target_image") or ""),
                    "operations": [str(api.get("operation") or "")],
                    "api_names": [str(api.get("name") or "")],
                }
                findings = findings + [fuse_finding]
                decision = {
                    "action": "block",
                    "detector": "actor_fuse",
                    "severity": "critical",
                    "reason": reason,
                    "block": True,
                    "terminate": False,
                    "enforce": True,
                    "matched": True,
                }
                assessment = {**assessment, "findings": findings, "decision": decision}
                with self._lock:
                    self._stats["fuse_blocks"] += 1
        if chain_threshold > 0 and isinstance(context, dict):
            labels = self._chain_labels(findings)
            if labels:
                subject = context.get("subject") \
                    if isinstance(context.get("subject"), dict) else {}
                obj = context.get("object") \
                    if isinstance(context.get("object"), dict) else {}
                try:
                    actor_pid = int(subject.get("pid") or 0)
                    actor_create_time = int(subject.get("create_time") or 0)
                except (TypeError, ValueError):
                    actor_pid, actor_create_time = 0, 0
                with self._lock:
                    distinct = self._update_chain_locked(
                        actor_pid, actor_create_time, labels, current)
                if len(distinct) >= chain_threshold:
                    active_policy = policy
                    cooldown = float(active_policy.get("cooldown_s") or 0.0)
                    with self._lock:
                        emit_chain = self._chain_alert_allowed_locked(
                            actor_pid, actor_create_time, current, cooldown)
                    if emit_chain:
                        mode = str(active_policy.get("mode") or "monitor")
                        auto_terminate = bool(active_policy.get("auto_terminate"))
                        synchronous = bool(obj.get("synchronous"))
                        image = str(subject.get("image") or "").replace("/", "\\") \
                            or "(未知映像)"
                        reason = (
                            f"进程 PID {actor_pid}（{image}）在 {int(chain_window_s)} 秒内累计触发 "
                            f"{len(distinct)} 类高风险检测（{'、'.join(distinct[:8])}），"
                            f"达到多阶段攻击链阈值 {chain_threshold}。")
                        api = context.get("api") \
                            if isinstance(context.get("api"), dict) else {}
                        chain_finding = {
                            "detector": "kill_chain_correlation",
                            "severity": "critical",
                            "score": 98.0,
                            "title": "多阶段攻击行为链关联",
                            "reason": reason,
                            "source": "kill_chain_correlation",
                            "caller_pid": actor_pid,
                            "target_pid": int(obj.get("target_pid") or 0),
                            "target_image": str(obj.get("target_image") or ""),
                            "operations": [str(api.get("operation") or "")],
                            "api_names": [str(api.get("name") or "")],
                        }
                        findings = findings + [chain_finding]
                        decision = assessment.get("decision") or {}
                        current_action = str(decision.get("action") or "allow")
                        if current_action in ("block", "terminate"):
                            action = current_action
                        elif mode == "protect":
                            if synchronous:
                                action = "block"
                            elif auto_terminate:
                                action = "terminate"
                            else:
                                action = "alert"
                        else:
                            action = "alert"
                        decision = {
                            "action": action,
                            "detector": "kill_chain_correlation",
                            "severity": "critical",
                            "reason": reason,
                            "block": action == "block",
                            "terminate": action == "terminate",
                            "enforce": mode == "protect",
                            "matched": True,
                        }
                        assessment = {**assessment, "findings": findings,
                                      "decision": decision}
                        with self._lock:
                            self._stats["kill_chain_hits"] += 1
                            if action == "block":
                                self._stats["kill_chain_blocks"] += 1
        # 熔断登记放在攻击链评估之后：kill_chain_correlation 也是 critical 命中，
        # 首次由攻击链升级的 critical 行为同样应让该主体进入熔断窗口。
        if fuse_enabled and isinstance(context, dict):
            active_policy = policy
            if str(active_policy.get("mode") or "monitor") == "protect" and any(
                    str(row.get("severity") or "") == "critical"
                    and row.get("detector") != "actor_fuse" for row in findings):
                subject = context.get("subject") \
                    if isinstance(context.get("subject"), dict) else {}
                try:
                    actor_pid = int(subject.get("pid") or 0)
                    actor_create_time = int(subject.get("create_time") or 0)
                except (TypeError, ValueError):
                    actor_pid, actor_create_time = 0, 0
                with self._lock:
                    self._trip_fuse_locked(actor_pid, actor_create_time, current)
        if block_detectors and isinstance(context, dict) and findings:
            block_detectors_set = set(block_detectors)
            obj = context.get("object") if isinstance(context.get("object"), dict) else {}
            if bool(obj.get("synchronous")):
                current_decision = assessment.get("decision") or {}
                if str(current_decision.get("action") or "") != "block":
                    matched = [row for row in findings
                               if str(row.get("detector") or "") in block_detectors_set]
                    if matched:
                        severity_rank = {"info": 0, "low": 1, "medium": 2,
                                         "high": 3, "critical": 4}
                        top = max(matched, key=lambda row: (
                            severity_rank.get(str(row.get("severity") or ""), 0),
                            float(row.get("score") or 0.0),
                            str(row.get("detector") or "")))
                        reason = str(top.get("reason") or "")
                        decision = {
                            "action": "block",
                            "detector": str(top.get("detector") or ""),
                            "severity": str(top.get("severity") or "high"),
                            "reason": reason,
                            "block": True,
                            "terminate": False,
                            "enforce": True,
                            "matched": True,
                        }
                        assessment = {**assessment, "findings": findings,
                                      "decision": decision}
                        with self._lock:
                            self._stats["block_detector_blocks"] += 1
        events: list[dict[str, Any]] = []
        for finding in findings:
            event = self._guard.event_for(assessment, finding)
            if event is None:
                continue
            if finding.get("source") == "builtin_api_rules":
                obj = event.setdefault("object", {})
                obj["rule_id"] = str(finding.get("rule_id") or "")
                obj["rule_title"] = str(finding.get("rule_title") or "")
                obj["rule_category"] = str(finding.get("category") or "")
                obj["rule_enforcement"] = str(finding.get("enforcement") or "alert")
                obj["rule_score"] = float(finding.get("score") or 0.0)
                obj["rule_mitre"] = list(finding.get("mitre") or [])
                labels = list(event.get("labels") or [])
                labels.append(("rule:" + str(finding.get("rule_id") or ""))[:64])
                labels.append("dreamav-api-rulepack")
                event["labels"] = labels[:32]
            events.append(event)
        rule_emitted = [row for row in findings
                        if row.get("source") == "builtin_api_rules"]
        with self._lock:
            self._stats["findings"] += len(findings)
            self._stats["events_emitted"] += len(events)
            if rule_emitted:
                self._stats["rule_findings"] += len(rule_emitted)
                for row in rule_emitted:
                    rule_id = str(row.get("rule_id") or "")
                    if rule_id:
                        self._rule_counts[rule_id] = self._rule_counts.get(rule_id, 0) + 1
        if findings:
            for event in events:
                self._emit(event)
        return {
            "ok": True,
            "enabled": True,
            "ignored": False,
            "assessment": assessment,
            "event": events[0] if events else None,
            "events": events,
            "decision": assessment.get("decision") or {},
        }

    # 语义别名：调用前同步 API 钩子应传 synchronous=True 并读取 decision.block。
    def handle_api_call(self, raw: Any, *, now: float | None = None) -> dict[str, Any]:
        if isinstance(raw, dict) and "synchronous" not in raw:
            raw = {**raw, "synchronous": True}
        return self.ingest_event(raw, now=now)

    def _emit(self, event: dict[str, Any]) -> None:
        callback = self._on_event
        if callback is None:
            return
        try:
            callback(event)
        except Exception:  # noqa: BLE001 - 单条审计回调失败不能中断检测
            with self._lock:
                self._stats["callback_errors"] += 1

    # ------------------------------------------------------ ETW-TI watcher
    def start_watcher(self, *, sidecar_factory: Callable[..., Any] | None = None
                      ) -> bool:
        """启动 ETW-TI 常驻消费者；旧系统/无 sidecar 时返回 False 并暴露错误。"""
        with self._lock:
            watcher = self._watcher
            if watcher is None:
                watcher = ThreatIntelWatcher(
                    self._on_watcher_hit,
                    sidecar_factory=sidecar_factory,
                )
                self._watcher = watcher
        return watcher.start()

    def stop_watcher(self, timeout: float = 3.0) -> None:
        with self._lock:
            watcher = self._watcher
            self._watcher = None
        if watcher is not None:
            watcher.stop(timeout=timeout)

    def _on_watcher_hit(self, hit: dict[str, Any]) -> None:
        with self._lock:
            self._stats["watcher_hits"] += 1
        self.ingest_event(hit)


def _rule_evaluator_state() -> str:
    """内置 API 规则评估器当前状态：rust / warming / python-fallback。"""
    state = str((api_rulepack.rust_backend_status() or {}).get("state") or "unloaded")
    if state == "ready":
        return "rust"
    if state == "disabled":
        return "python-fallback"
    return "warming" if state == "unloaded" else "python-fallback"


def run_api_defense_self_test(policy: dict[str, Any] | None = None) -> dict[str, Any]:
    """无副作用自检：用临时管理器验证行为链、内置规则、白名单与正常行为不误报。

    不会加载驱动、启用内核守卫、结束任何进程，也不会写入真实管理器的统计或事件。
    """
    started = time.perf_counter()
    base_policy: dict[str, Any] = {
        "mode": "protect",
        "kernel_guard_enabled": False,
        "builtin_api_rules": True,
        "auto_block_after_critical": False,
        "kill_chain_threshold": 0,
        "allow_pids": [],
        "allow_images": [],
        "block_detectors": [],
    }
    if isinstance(policy, dict):
        # 仅保留会影响检测结果的字段，强制保护模式验证阻断链路；
        # 不复制真实策略中的白名单，确保自检覆盖核心检测能力。
        for key in ("auto_terminate", "cooldown_s"):
            if key in policy:
                base_policy[key] = policy[key]
    cases: list[dict[str, Any]] = []
    manager: ApiDefenseManager | None = None
    backend = "unknown"
    # 手工自检允许等待一次（通常 ~30 ms）同步加载 Rust 规则评估器，
    # 确保报告真实反映 Rust 规则评估链路；不影响真实防护线程。
    try:
        api_rulepack.warmup(wait=True)
    except Exception:  # noqa: BLE001
        pass
    try:
        manager = ApiDefenseManager(base_policy, kernel_client_factory=lambda: None)
        backend = str(getattr(manager._guard, "backend", "unknown"))
        cases.append({
            "id": "rust_backend",
            "label": "Rust 原生行为链核心",
            "passed": backend == "rust",
            "detail": "apiguard 后端为 rust" if backend == "rust"
                      else f"当前后端为 {backend}（建议检查 dreamav_core.dll 是否部署）",
        })
        raw_event = {
            "api": "NtWriteVirtualMemory",
            "pid": 4242,
            "create_time": 123,
            "image": r"C:\Users\Public\dreamav-selftest.exe",
            "target_pid": 4,
            "target_image": r"C:\Windows\System32\lsass.exe",
            "synchronous": True,
        }
        result = manager.ingest_event(raw_event, now=10.0)
        assessment = result.get("assessment") or {}
        findings = list(assessment.get("findings") or [])
        decision = result.get("decision") or {}
        detectors = [str(row.get("detector") or "") for row in findings if isinstance(row, dict)]
        behavior_ok = bool(
            result.get("ok") and findings
            and "credential_access" in detectors
            and str(decision.get("action") or "") == "block"
            and bool(decision.get("block"))
        )
        cases.append({
            "id": "behavior_block",
            "label": "高危 API 行为链阻断",
            "passed": behavior_ok,
            "detail": (
                f"命中 {', '.join(detectors[:4])}；protect 决策 {decision.get('action') or 'allow'}"
                if findings else (str(result.get("error") or "未命中任何检测器"))
            ),
        })
        rule_context = {
            "event": "api_call",
            "api": {
                "name": "NtWriteVirtualMemory", "operation": "write",
                "remote": True, "family": "memory",
            },
            "subject": {
                "pid": 4242, "create_time": 123,
                "image": r"C:\Users\Public\dreamav-selftest.exe",
            },
            "object": {
                "target_pid": 4, "target_image": r"C:\Windows\System32\lsass.exe",
                "remote": True, "synchronous": True,
            },
        }
        matches = api_rulepack.evaluate_builtin_api_rules(rule_context)
        rule_ids = [str(row.get("rule_id") or "") for row in matches if isinstance(row, dict)]
        rule_findings = manager._collect_rule_findings(
            rule_context, 10.5, {"cooldown_s": 0.0})
        rule_decision = manager._rule_decision(
            rule_findings, rule_context, {"mode": "protect", "auto_terminate": False})
        rule_backend = str((api_rulepack.rust_backend_status() or {}).get("state") or "")
        rule_eval_mode = str((api_rulepack.rust_backend_status() or {}).get("evaluate_mode") or "")
        evaluator_detail = (
            "Rust 直通 C ABI" if rule_backend == "ready" and rule_eval_mode == "direct-c-abi"
            else ("Rust" if rule_backend == "ready" else "Python 回退")
        )
        rule_ok = bool(
            rule_ids and "dreamav.api.memory_injection.remote_write_lsass" in rule_ids
            and str(rule_decision.get("action") or "") == "block"
            and bool(rule_decision.get("block"))
        )
        cases.append({
            "id": "rulepack_block",
            "label": "内置 API 规则命中与阻断",
            "passed": rule_ok,
            "detail": (
                f"命中 {len(rule_ids)} 条规则（首位 {rule_ids[0]}）；"
                f"protect 决策 {rule_decision.get('action') or 'allow'}；"
                f"评估器 {evaluator_detail}"
                if rule_ids else "内置规则未命中测试事件（请检查规则包）"
            ),
        })
        benign_context = {
            "event": "api_call",
            "api": {
                "name": "NtOpenProcess", "operation": "open_process",
                "remote": False, "family": "process",
            },
            "subject": {
                "pid": 100, "create_time": 1,
                "image": r"C:\Windows\explorer.exe",
            },
            "object": {
                "target_pid": 2000, "target_image": r"C:\Program Files\notepad.exe",
                "remote": False, "synchronous": True,
            },
        }
        benign_matches = api_rulepack.evaluate_builtin_api_rules(benign_context)
        cases.append({
            "id": "benign_quiet",
            "label": "正常行为不误报",
            "passed": not benign_matches,
            "detail": (
                "正常打开记事本未产生规则命中" if not benign_matches
                else f"正常行为误命中 {len(benign_matches)} 条规则"
            ),
        })
        allow_image = r"C:\Users\Public\dreamav-selftest.exe"
        allow_manager = ApiDefenseManager(
            {**base_policy, "allow_images": [allow_image]},
            kernel_client_factory=lambda: None,
        )
        try:
            allow_result = allow_manager.ingest_event({
                "api": "LdrLoadDll",
                "pid": 4242,
                "create_time": 123,
                "image": allow_image,
                "module": r"C:\Users\Public\evil.dll",
            }, now=10.0)
            allow_events = list(allow_result.get("events") or [])
            allow_decision = allow_result.get("decision") or {}
            scope_ok = bool(
                allow_result.get("ok") and not allow_events
                and not allow_decision.get("block")
                and not allow_decision.get("terminate")
            )
            cases.append({
                "id": "scope_allow",
                "label": "允许映像白名单生效",
                "passed": scope_ok,
                "detail": (
                    "白名单映像命中测试行为时被正确跳过" if scope_ok
                    else f"白名单未生效：事件 {len(allow_events)} 条，"
                         f"决策 {allow_decision.get('action') or 'allow'}"
                ),
            })
        finally:
            try:
                allow_manager.close()
            except Exception:  # noqa: BLE001
                pass
    except Exception as exc:  # noqa: BLE001
        cases.append({
            "id": "selftest_error",
            "label": "自检执行",
            "passed": False,
            "detail": f"{type(exc).__name__}: {exc}",
        })
    finally:
        if manager is not None:
            try:
                manager.close()
            except Exception:  # noqa: BLE001
                pass
    passed = sum(1 for item in cases if item.get("passed"))
    total = len(cases)
    return {
        "ok": bool(total and passed == total),
        "passed": passed,
        "total": total,
        "failed": total - passed,
        "backend": backend,
        "duration_ms": round((time.perf_counter() - started) * 1000, 2),
        "cases": cases,
        "note": "临时管理器自检，未加载驱动、未结束任何进程、未写入真实防护统计。",
    }


__all__ = [
    "DEFAULT_API_DEFENSE_POLICY",
    "ApiDefenseManager",
    "run_api_defense_self_test",
]
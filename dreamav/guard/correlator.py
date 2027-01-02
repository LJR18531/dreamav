"""主动防御行为关联引擎（Kaspersky System Watcher 式多步判定）。

单个 ETW-TI 事件或单条父子链往往不足以定性。这里把短时间窗内的多个证据
（跨进程分配 → 写入 → APC/线程上下文；命令行转储 LSASS + TI 跨进程访问；
父子链 + 高信号命令行）关联成一个复合判定，减少“每一步都报一次”的噪声，
同时提高真正攻击链的置信度。

这里只做判定与告警文本，不直接处置；处置由 Guard 按现有
``behavior_action``/``mode`` 策略执行。时间窗和去重都在本模块内完成，
状态有上限，避免长跑占用内存。
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .. import rust_core as _rust_core

# TI operation -> 归一化阶段
_STAGE = {
    "remote_alloc": "alloc",
    "remote_protect": "protect",
    "remote_mapview": "mapview",
    "remote_apc": "apc",
    "remote_thread_context": "context",
    "remote_read": "read",
    "remote_write": "write",
}
_EXEC_STAGES = {"apc", "context"}
_STAGING_STAGES = {"write", "mapview"}
# 同映像的多进程浏览器/运行时会在进程间做可执行内存管理，单独
# “分配+写入”不升级为注入；APC/线程上下文链仍保留。
_SELF_JIT_IMAGES = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
    "java.exe", "javaw.exe", "node.exe", "dotnet.exe", "devenv.exe", "code.exe",
}

# ---------------------------------------------------------------------------
# 跨源多阶段场景规则（Kaspersky System Watcher 式行为链）
#
# Guard 把命令规则、父子链、勒索诱饵/批量改写、持久化写入、文件扫描、暴破、
# 横向移动和 ETW-TI 关联命中统一归一化为 ``channel:signal``。这里在短时间窗
# 内按阶段聚合；只有同一场景的全部阶段都出现才升级为复合判定。多数规则用
# global 作用域（跨进程），横向移动按来源 IP 聚合；状态有上限并按窗口过期。
# ---------------------------------------------------------------------------
_RECOVERY_OR_DESTRUCTIVE = frozenset({
    "command:cmd.vssadmin_shadow_delete",
    "command:cmd.vssadmin_shadowstorage_shrink",
    "command:cmd.wbadmin_delete",
    "command:cmd.wbadmin_delete_backup",
    "command:cmd.wmic_shadowcopy_delete",
    "command:cmd.ps_shadowcopy_delete",
    "command:cmd.recovery_disable",
    "command:cmd.reagentc_disable",
    "command:cmd.computerrestore_disable",
    "command:cmd.bcdedit_modify",
    "command:cmd.bootsect_write",
    "command:cmd.raw_disk_write",
    "command:cmd.diskpart_script",
    "command:cmd.disk_wipe_powershell",
    "command:cmd.format_drive",
    "command:cmd.physicaldrive_open",
    "command:cmd.fsutil_setzerodata",
    "command:cmd.fsutil_usn_delete",
    "command:cmd.cipher_wipe",
    "command:cmd.mountvol_delete",
    "command:cmd.volume_dismount",
    "command:cmd.bitlocker_protector_delete",
    "command:cmd.bitlocker_disable",
    # R0 WESP 直接观察到恢复/安全组件篡改、磁盘破坏、BitLocker 关闭与日志篡改。
    "wesp:wesp.process.recovery_or_defender_tamper",
    "wesp:wesp.process.disk_or_volume_wipe",
    "wesp:wesp.process.bitlocker_tamper",
    "wesp:wesp.process.eventlog_tamper",
})
_RANSOMWARE_EVIDENCE = frozenset({
    "ransomware:ransomware.burst",
    "ransomware:ransomware.decoy",
})
_CREDENTIAL_ACCESS = frozenset({
    "correlation:corr.lsass_access",
    "command:cmd.lsass_dump",
    "command:cmd.credential_hive_dump",
    "wesp:wesp.handle.lsass_dangerous_access",
    "wesp:wesp.reg.hive_save",
})
_CREDENTIAL_COLLECTION = frozenset({
    "command:cmd.lsass_dump",
    "command:cmd.credential_hive_dump",
    "command:cmd.ntlm_dump",
    "command:cmd.wlan_key_export",
    "wesp:wesp.handle.lsass_dangerous_access",
    "wesp:wesp.file.sensitive_credential_access",
    "wesp:wesp.fs.credential_store_query",
    "wesp:wesp.reg.credential_hive_access",
    "wesp:wesp.reg.hive_save",
})
_DEFENSE_SABOTAGE = frozenset({
    "command:cmd.defender_disable",
    "command:cmd.defender_exclusion",
    "command:cmd.defender_reg_tamper",
    "command:cmd.defender_reg_delete",
    "command:cmd.security_service_stop",
    "command:cmd.security_service_disable",
    "command:cmd.firewall_off",
    "command:cmd.firewall_policy_disable",
    "command:cmd.eventlog_disable",
    "command:cmd.wevtutil_clear",
    "command:cmd.auditpol_clear",
    "command:cmd.forensic_clean",
    "command:cmd.amsi_bypass",
    "command:cmd.etw_patch",
    "command:cmd.uac_disable",
    "command:cmd.uac_bypass_registry",
    "command:cmd.dism_disable_defender",
    "command:cmd.mpcmdrun_remove_defs",
    "command:cmd.security_center_exclusion",
    "command:cmd.wuauserv_disable",
    "wesp:wesp.process.recovery_or_defender_tamper",
    "wesp:wesp.reg.security_tamper",
    "wesp:wesp.reg.uac_bypass_hijack",
    "wesp:wesp.reg.policy_restriction",
    "wesp:wesp.reg.winsock_tamper",
    "wesp:wesp.process.terminate_security_process",
    "wesp:wesp.process.eventlog_tamper",
})
_PERSISTENCE_SIGNALS = frozenset({
    "command:cmd.schtasks_create",
    "command:cmd.schtasks_logon",
    "command:cmd.schtasks_security_task",
    "command:cmd.schtasks_temp_xml",
    "command:cmd.ps_register_scheduled_task",
    "command:cmd.sc_create_temp",
    "command:cmd.remote_service_create",
    "command:cmd.ps_new_service",
    "command:cmd.reg_run_add",
    "command:cmd.winlogon_persist",
    "command:cmd.appinit_persist",
    "command:cmd.ifeo_debugger",
    "command:cmd.com_clsid_hijack",
    "command:cmd.wmi_subscription",
    "command:cmd.ps_startup_write",
    "persistence:autostart",
    "persistence:service",
    "persistence:task",
    "wesp:wesp.reg.persistence_write",
    "wesp:wesp.reg.service_imagepath",
    "wesp:wesp.reg.ifeo_hijack",
    "wesp:wesp.reg.com_hijack",
    "wesp:wesp.reg.shell_extension_hijack",
    "wesp:wesp.reg.uac_bypass_hijack",
    "wesp:wesp.file.startup_drop",
    "wesp:wesp.file.system_binary_drop",
    "wesp:wesp.process.local_account_tamper",
    "wesp:wesp.process.password_policy_tamper",
})
_DOWNLOAD_COMMANDS = frozenset({
    "command:cmd.powershell_download",
    "command:cmd.certutil_urlcache",
    "command:cmd.bitsadmin_transfer",
    "command:cmd.curl_download",
    "command:cmd.curl_pipe_shell",
    "command:cmd.curl_temp",
    "command:cmd.mshta_remote",
    "command:cmd.regsvr32_remote",
    "command:cmd.installutil_remote",
    "command:cmd.msiexec_remote",
    "command:cmd.remote_script",
    "command:cmd.ftp_script",
    "command:cmd.powershell_temp_file",
    "command:cmd.wmic_xsl",
})
_PAYLOAD_EVIDENCE = frozenset({
    "file:malicious",
    "behavior:behavior.office_shell",
    "behavior:behavior.browser_shell",
    "behavior:behavior.archive_shell",
    "behavior:behavior.script_host_shell",
    "behavior:behavior.system_host_shell",
    "behavior:behavior.lsass_shell",
    "behavior:behavior.winlogon_shell",
    "behavior:behavior.reader_shell",
    "behavior:behavior.installer_shell",
    "behavior:behavior.userdir_child",
}) | _DOWNLOAD_COMMANDS
_EXECUTION_EVIDENCE = frozenset({
    "file:malicious",
    "behavior:behavior.office_shell",
    "behavior:behavior.browser_shell",
    "behavior:behavior.archive_shell",
    "behavior:behavior.script_host_shell",
    "behavior:behavior.system_host_shell",
    "behavior:behavior.lsass_shell",
    "behavior:behavior.winlogon_shell",
    "behavior:behavior.reader_shell",
    "behavior:behavior.installer_shell",
    "behavior:behavior.userdir_child",
    "wesp:wesp.process.powershell_download",
    "wesp:wesp.process.lolbin_download_execute",
    "wesp:wesp.process.encoded_powershell",
    "wesp:wesp.process.powershell_hidden_bypass",
    "wesp:wesp.thread.remote_create",
    "wesp:wesp.thread.start_user_writable_image",
    "wesp:wesp.file.system_binary_drop",
})
_HIGH_RISK_BEHAVIOR = frozenset({
    "behavior:behavior.office_shell",
    "behavior:behavior.browser_shell",
    "behavior:behavior.archive_shell",
    "behavior:behavior.script_host_shell",
    "behavior:behavior.system_host_shell",
    "behavior:behavior.lsass_shell",
    "behavior:behavior.winlogon_shell",
    "behavior:behavior.reader_shell",
    "behavior:behavior.userdir_child",
})
_SCRIPT_DETECTION_EVIDENCE = frozenset({
    "amsi:detected",
    "file:malicious",
    "wesp:wesp.file.startup_drop",
    "wesp:wesp.file.double_extension",
    "wesp:wesp.process.powershell_hidden_bypass",
    "wesp:wesp.process.encoded_powershell",
})
_BRUTEFORCE_SIGNALS = frozenset({"bruteforce:bruteforce.detected"})
_LATERAL_SIGNALS = frozenset({
    "lateral:lateral.remote_service_install",
    "lateral:lateral.remote_task_create",
    "lateral:lateral.admin_share_access",
    "lateral:lateral.service_userdir",
    "network:network.wfp_inbound_blocked",
    "network:network.wfp_policy_inbound_blocked",
})
_NETWORK_OUTBOUND_BLOCK = frozenset({
    "network:network.wfp_outbound_blocked",
    "network:network.wfp_http_exploit_blocked",
})
_NETWORK_EGRESS_VELOCITY = frozenset({
    "network:network.wfp_egress_velocity",
})
_NETWORK_INBOUND_SWEEP = frozenset({
    "network:network.wfp_inbound_sweep",
    "network:network.wfp_inbound_blocked",
})
_NETWORK_OUTBOUND_SCAN = frozenset({
    "network:network.wfp_outbound_scan",
    "network:network.wfp_outbound_port_scan_blocked",
})


@dataclass(frozen=True)
class ScenarioRule:
    """跨源多阶段规则：每个 stage 是信号集合，全部阶段在 window 内命中才触发。"""

    rule_id: str
    label: str
    severity: str
    score: float
    technique: str
    stages: tuple[frozenset[str], ...]
    window: float = 90.0
    scope: str = "global"  # global | ip | path
    distinct: bool = False
    description: str = ""


SCENARIO_RULES: tuple[ScenarioRule, ...] = (
    ScenarioRule(
        "scenario.ransomware_chain",
        "勒索软件攻击链（破坏恢复/备份 + 批量改写或诱饵触发）",
        "critical", 98.0, "T1486",
        (_RECOVERY_OR_DESTRUCTIVE, _RANSOMWARE_EVIDENCE),
        window=180.0,
        description="先破坏卷影/备份/恢复环境，随后出现大量数据文件改写或勒索诱饵异常",
    ),
    ScenarioRule(
        "scenario.credential_theft_chain",
        "凭据窃取攻击链（LSASS/凭据转储 + 凭据存储收集）",
        "critical", 97.0, "T1003",
        (_CREDENTIAL_ACCESS, _CREDENTIAL_COLLECTION),
        window=120.0, distinct=True,
        description="出现 LSASS 访问/转储与其他本地凭据收集行为",
    ),
    ScenarioRule(
        "scenario.defense_evasion_chain",
        "防御规避攻击链（连续关闭/清空安全防护）",
        "critical", 95.0, "T1562",
        (_DEFENSE_SABOTAGE, _DEFENSE_SABOTAGE),
        window=90.0, distinct=True,
        description="短时间内出现两种不同的关闭 Defender/防火墙/日志/AMSI 等行为",
    ),
    ScenarioRule(
        "scenario.persistence_payload_chain",
        "持久化投放攻击链（自启动/服务/计划任务 + 高危载荷）",
        "high", 90.0, "T1547",
        (_PERSISTENCE_SIGNALS, _PAYLOAD_EVIDENCE),
        window=180.0,
        description="注册自启动/服务/计划任务前后，又出现恶意文件、可疑父子链或下载执行命令",
    ),
    ScenarioRule(
        "scenario.download_execution_chain",
        "下载执行攻击链（远程下载命令 + 恶意落地/高危执行）",
        "high", 92.0, "T1204",
        (_DOWNLOAD_COMMANDS, _EXECUTION_EVIDENCE),
        window=300.0,
        description="LOLBin/PowerShell 等执行下载命令后，短时间内出现恶意文件或漏洞利用链",
    ),
    ScenarioRule(
        "scenario.lateral_movement_chain",
        "横向移动攻击链（同源 IP 暴破后出现远程服务/任务/共享操作）",
        "critical", 96.0, "T1021",
        (_BRUTEFORCE_SIGNALS, _LATERAL_SIGNALS),
        window=1800.0, scope="ip",
        description="同一来源 IP 在暴力破解后被观察到远程服务安装、计划任务或管理共享访问",
    ),
    ScenarioRule(
        "scenario.exploit_execution_chain",
        "漏洞利用执行链（高危父子链 + AMSI/恶意文件/脚本落地）",
        "critical", 94.0, "T1204",
        (_HIGH_RISK_BEHAVIOR, _SCRIPT_DETECTION_EVIDENCE),
        window=120.0,
        description="Office/浏览器/阅读器/脚本宿主等异常拉起子进程后，又出现 AMSI 恶意脚本或恶意文件",
    ),
    ScenarioRule(
        "scenario.network_c2_chain",
        "网络外联阻断攻击链（内核阻断出站 + 恶意文件/脚本/高危行为）",
        "high", 92.0, "T1071",
        (_NETWORK_OUTBOUND_BLOCK, _SCRIPT_DETECTION_EVIDENCE),
        window=300.0,
        description="DreamAVWfp 以非网络控制规则阻断进程出站后，短时间内出现恶意文件、AMSI 命中或高危落地信号",
    ),
    ScenarioRule(
        "scenario.egress_velocity_chain",
        "出口速度异常外联攻击链（内核出口连接频率/目标分散度异常 + 恶意载荷/脚本）",
        "high", 90.0, "T1071",
        (_NETWORK_EGRESS_VELOCITY, _SCRIPT_DETECTION_EVIDENCE),
        window=300.0,
        description="DreamAVWfp 出口速度守卫在监测模式命中进程出口连接频率或目标分散度阈值后，短时间内出现恶意文件、AMSI 命中或高危脚本落地",
    ),
    ScenarioRule(
        "scenario.inbound_sweep_chain",
        "入站扫描探测攻击链（内核入站扫描守卫告警/刹车 + 恶意载荷/脚本）",
        "high", 90.0, "T1595",
        (_NETWORK_INBOUND_SWEEP, _SCRIPT_DETECTION_EVIDENCE),
        window=300.0,
        description="DreamAVWfp 入站扫描守卫发现来源地址入站扫描/端口探测告警或刹车阻断后，短时间内出现恶意文件、AMSI 命中或高危脚本落地",
    ),
    ScenarioRule(
        "scenario.outbound_scan_chain",
        "出站端口扫描攻击链（内核出站端口扫描守卫告警/刹车 + 恶意载荷/脚本）",
        "high", 90.0, "T1046",
        (_NETWORK_OUTBOUND_SCAN, _SCRIPT_DETECTION_EVIDENCE),
        window=300.0,
        description="DreamAVWfp 出站端口扫描守卫发现进程在窗口内探测过多远端主机或端口并告警/刹车后，短时间内出现恶意文件、AMSI 命中或高危脚本落地",
    ),
)


_IP_SCENARIO_SIGNALS = frozenset(sid for rule in SCENARIO_RULES if rule.scope == "ip"
                                 for stage in rule.stages for sid in stage)
_OTHER_SCENARIO_SIGNALS = frozenset(sid for rule in SCENARIO_RULES if rule.scope != "ip"
                                    for stage in rule.stages for sid in stage)


def _stage(operation: str) -> str:
    text = str(operation or "")
    if text.endswith("_kernel_caller"):
        text = text[: -len("_kernel_caller")]
    return _STAGE.get(text, text)


def _exec_protection(value: Any) -> bool:
    """PAGE_EXECUTE*/RWX 的保护位（0x10/0x20/0x40/0x80）。"""
    text = str(value or "").strip()
    if not text:
        return False
    try:
        number = int(text, 0)
    except ValueError:
        return False
    return bool(number & (0x10 | 0x20 | 0x40 | 0x80))


def _base_name(name: str) -> str:
    text = str(name or "").strip().strip('"').replace("/", "\\")
    return text.rsplit("\\", 1)[-1].lower()


@dataclass(frozen=True)
class CorrelationHit:
    rule_id: str
    label: str
    severity: str
    score: float
    technique: str
    detail: str
    caller_pid: int = 0
    target_pid: int = 0
    caller_name: str = ""
    target_name: str = ""
    steps: tuple[str, ...] = field(default_factory=tuple)
    caller_create_time: str = ""
    target_create_time: str = ""
    caller_path: str = ""
    source: str = "correlator"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id, "label": self.label,
            "severity": self.severity, "score": self.score,
            "technique": self.technique, "detail": self.detail,
            "caller_pid": self.caller_pid, "target_pid": self.target_pid,
            "caller_name": self.caller_name, "target_name": self.target_name,
            "steps": list(self.steps), "caller_create_time": self.caller_create_time,
            "target_create_time": self.target_create_time,
            "caller_path": self.caller_path, "source": self.source,
        }


_RUST_RULES_CACHE: list[dict[str, Any]] | None = None


def _rust_rules_payload() -> list[dict[str, Any]]:
    """把 Python 侧规则定义序列化给 Rust，保持单一规则来源。"""
    global _RUST_RULES_CACHE
    if _RUST_RULES_CACHE is None:
        _RUST_RULES_CACHE = [
            {
                "rule_id": rule.rule_id,
                "label": rule.label,
                "severity": rule.severity,
                "score": float(rule.score),
                "technique": rule.technique,
                "stages": [sorted(stage) for stage in rule.stages],
                "window": float(rule.window),
                "scope": rule.scope,
                "distinct": bool(rule.distinct),
                "description": rule.description,
            }
            for rule in SCENARIO_RULES
        ]
    return _RUST_RULES_CACHE


class BehaviorCorrelator:
    """维护短窗口证据并输出复合判定。

    ``on_detection`` 在调用线程内同步执行；Guard 只做入队/审计，不能阻塞。
    ``name_resolver(pid, create_time)`` 用于把 TI 目标 PID 解析成进程名
    （LSASS 判定需要）；解析失败时返回空串，不影响其他规则。
    """

    MAX_TI_SESSIONS = 4096
    MAX_PROCESSES = 2048
    MAX_DEDUPE = 4096
    MAX_SCENARIO_STATES = 4096

    def __init__(
        self,
        on_detection: Callable[[CorrelationHit], None],
        *,
        name_resolver: Callable[[int, str], str] | None = None,
        ti_window: float = 15.0,
        process_window: float = 30.0,
        lineage_window: float = 10.0,
        dedupe_window: float = 120.0,
        scenario_dedupe_window: float = 180.0,
        clock: Callable[[], float] = time.monotonic,
        use_rust: bool = True,
    ) -> None:
        self._on_detection = on_detection
        self._name_resolver = name_resolver
        self._ti_window = max(2.0, float(ti_window))
        self._process_window = max(5.0, float(process_window))
        self._lineage_window = max(2.0, float(lineage_window))
        self._dedupe_window = max(10.0, float(dedupe_window))
        self._scenario_dedupe_window = max(30.0, float(scenario_dedupe_window))
        self._clock = clock
        self._ti: dict[tuple[int, str, int, str], dict[str, Any]] = {}
        self._processes: dict[int, dict[str, Any]] = {}
        self._lineage: dict[int, dict[str, Any]] = {}
        self._dedupe: dict[tuple[str, int, str, int, str], float] = {}
        self._scenarios: dict[tuple[str, str], dict[str, Any]] = {}
        self._scenario_last: dict[tuple[str, str], float] = {}
        self._scenario_counts: dict[str, int] = {}
        self.detections = 0
        self.suppressed = 0
        self.scenario_detections = 0
        self.scenario_suppressed = 0
        self._lock = threading.RLock()
        self._rust_handle: int | None = None
        if use_rust:
            self._init_rust_backend()

    @property
    def backend(self) -> str:
        return "rust" if self._rust_handle is not None else "python"

    def _init_rust_backend(self) -> None:
        try:
            if not (_rust_core.available() and _rust_core.correlator_available()):
                return
            created = _rust_core.call(
                "correlator.create",
                rules=_rust_rules_payload(),
                ti_window=self._ti_window,
                process_window=self._process_window,
                lineage_window=self._lineage_window,
                dedupe_window=self._dedupe_window,
                scenario_dedupe_window=self._scenario_dedupe_window,
                max_ti_sessions=self.MAX_TI_SESSIONS,
                max_processes=self.MAX_PROCESSES,
                max_dedupe=self.MAX_DEDUPE,
                max_scenario_states=self.MAX_SCENARIO_STATES,
                self_jit_images=sorted(_SELF_JIT_IMAGES),
                exec_stages=sorted(_EXEC_STAGES),
                staging_stages=sorted(_STAGING_STAGES),
            )
            handle = int((created or {}).get("handle") or 0)
        except Exception:  # noqa: BLE001 - 旧 DLL/接口异常时自动回退 Python
            self._rust_handle = None
            return
        self._rust_handle = handle if handle > 0 else None

    def _rust_disable(self) -> None:
        self._rust_handle = None

    def close(self) -> None:
        handle = self._rust_handle
        self._rust_handle = None
        if handle is None:
            return
        try:
            _rust_core.call("correlator.destroy", handle=int(handle))
        except BaseException:  # noqa: BLE001 - 退出阶段可能已卸载核心库
            pass

    def __del__(self) -> None:
        try:
            self.close()
        except BaseException:  # noqa: BLE001
            pass

    def _sync_rust_counters(self, response: dict[str, Any]) -> None:
        counters = response.get("counters")
        source = counters if isinstance(counters, dict) else response
        for key in ("detections", "suppressed", "scenario_detections",
                    "scenario_suppressed"):
            if key in source:
                try:
                    setattr(self, key, int(source[key] or 0))
                except (TypeError, ValueError):
                    pass

    @staticmethod
    def _hit_from_rust(payload: dict[str, Any]) -> CorrelationHit:
        steps = payload.get("steps") or []
        if not isinstance(steps, (list, tuple)):
            steps = [steps]
        try:
            score = float(payload.get("score") or 0.0)
        except (TypeError, ValueError):
            score = 0.0
        return CorrelationHit(
            rule_id=str(payload.get("rule_id") or ""),
            label=str(payload.get("label") or ""),
            severity=str(payload.get("severity") or ""),
            score=score,
            technique=str(payload.get("technique") or ""),
            detail=str(payload.get("detail") or ""),
            caller_pid=int(payload.get("caller_pid") or 0),
            target_pid=int(payload.get("target_pid") or 0),
            caller_name=str(payload.get("caller_name") or ""),
            target_name=str(payload.get("target_name") or ""),
            steps=tuple(str(item) for item in steps),
            caller_create_time=str(payload.get("caller_create_time") or ""),
            target_create_time=str(payload.get("target_create_time") or ""),
            caller_path=str(payload.get("caller_path") or ""),
            source=str(payload.get("source") or "correlator"),
        )

    def _dispatch_rust_hits(self, response: dict[str, Any]) -> None:
        for payload in response.get("hits") or []:
            if isinstance(payload, dict):
                self._on_detection(self._hit_from_rust(payload))

    def _rust_ti_payload(self, hit: dict[str, Any]) -> dict[str, Any]:
        data = dict(hit)
        try:
            calling_pid = int(hit.get("calling_pid") or 0)
            target_pid = int(hit.get("target_pid") or 0)
        except (TypeError, ValueError):
            calling_pid = target_pid = 0
        if calling_pid and target_pid and calling_pid != target_pid:
            caller_time = str(hit.get("calling_create_time") or "")
            target_time = str(hit.get("target_create_time") or "")
            caller_name = str(hit.get("calling_process") or "")
            if not caller_name:
                caller_name = self._name(calling_pid, caller_time)
            target_name = str(hit.get("target_process") or "")
            if not target_name:
                target_name = self._name(target_pid, target_time)
            data["calling_process"] = caller_name
            data["target_process"] = target_name
        return data

    def observe_ti(self, hit: dict[str, Any]) -> bool:
        with self._lock:
            if self._rust_handle is not None:
                handle = self._rust_handle
                try:
                    payload = self._rust_ti_payload(hit)
                    response = _rust_core.call(
                        "correlator.observe_ti", handle=handle, hit=payload,
                        now=self._clock())
                except Exception:  # noqa: BLE001 - 运行期异常回退 Python
                    self._rust_disable()
                else:
                    self._sync_rust_counters(response)
                    self._dispatch_rust_hits(response)
                    return bool(response.get("triggered"))
            return self._observe_ti(hit)

    def observe_lineage(self, child_pid: int, parent_name: str, child_name: str,
                        rule_id: str, label: str, severity: str) -> None:
        with self._lock:
            if self._rust_handle is not None:
                if not child_pid:
                    return
                handle = self._rust_handle
                try:
                    response = _rust_core.call(
                        "correlator.observe_lineage", handle=handle,
                        child_pid=int(child_pid), parent_name=str(parent_name or ""),
                        child_name=str(child_name or ""), rule_id=str(rule_id or ""),
                        label=str(label or ""), severity=str(severity or ""),
                        now=self._clock())
                except Exception:  # noqa: BLE001
                    self._rust_disable()
                else:
                    self._sync_rust_counters(response)
                    return
            self._observe_lineage(child_pid, parent_name, child_name,
                                  rule_id, label, severity)

    def observe_process(self, pid: int, name: str, exe: str, cmdline: str,
                        command_rule_id: str = "", command_label: str = "",
                        command_severity: str = "") -> None:
        with self._lock:
            if self._rust_handle is not None:
                if not pid:
                    return
                handle = self._rust_handle
                try:
                    response = _rust_core.call(
                        "correlator.observe_process", handle=handle, pid=int(pid),
                        name=str(name or ""), exe=str(exe or ""),
                        cmdline=str(cmdline or ""),
                        command_rule_id=str(command_rule_id or ""),
                        command_label=str(command_label or ""),
                        command_severity=str(command_severity or ""),
                        now=self._clock())
                except Exception:  # noqa: BLE001
                    self._rust_disable()
                else:
                    self._sync_rust_counters(response)
                    self._dispatch_rust_hits(response)
                    return
            self._observe_process(pid, name, exe, cmdline, command_rule_id,
                                  command_label, command_severity)

    def observe_signal(self, channel: str, signal: str, *,
                       pid: int = 0, exe: str = "", name: str = "",
                       path: str = "", remote: str = "", detail: str = "",
                       severity: str = "", create_time: str = "",
                       **_extra: Any) -> bool:
        """喂入一条任意来源的归一化安全信号；返回是否产生了场景复合判定。"""
        with self._lock:
            payload = {
                "pid": int(pid or 0), "exe": str(exe or "")[:520],
                "name": str(name or "")[:120], "path": str(path or "")[:520],
                "remote": str(remote or "").strip()[:120],
                "detail": str(detail or "")[:420],
                "severity": str(severity or "").lower()[:20],
                "create_time": str(create_time or "")[:80],
            }
            channel_norm = str(channel or "").strip().lower()
            signal_norm = str(signal or "").strip()
            sid = f"{channel_norm}:{signal_norm}"
            if sid in _IP_SCENARIO_SIGNALS:
                remote_text = str(remote or _extra.get("remote_address") or _extra.get("remote_ip") or "").strip()
                try:
                    address = ipaddress.ip_address(remote_text)
                    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                        address = address.ipv4_mapped
                    if address.is_unspecified or address.is_multicast:
                        raise ValueError("not a source address")
                except ValueError:
                    # Never join unknown peers under one global wildcard. For
                    # signals also used by non-IP scenarios retain those stages.
                    if sid not in _OTHER_SCENARIO_SIGNALS:
                        return False
                    payload["remote"] = ""
                    return self._observe_signal(channel_norm, signal_norm, payload)
                payload["remote"] = str(address)
            if self._rust_handle is not None and channel_norm and signal_norm:
                handle = self._rust_handle
                try:
                    response = _rust_core.call(
                        "correlator.observe_signal", handle=handle,
                        channel=channel_norm, signal=signal_norm, payload=payload,
                        now=self._clock())
                except Exception:  # noqa: BLE001
                    self._rust_disable()
                else:
                    self._sync_rust_counters(response)
                    self._dispatch_rust_hits(response)
                    return bool(response.get("emitted"))
            return self._observe_signal(channel, signal, payload)

    def status(self) -> dict[str, Any]:
        with self._lock:
            if self._rust_handle is not None:
                handle = self._rust_handle
                try:
                    response = _rust_core.call(
                        "correlator.status", handle=handle, now=self._clock())
                except Exception:  # noqa: BLE001
                    self._rust_disable()
                else:
                    if isinstance(response, dict):
                        self._sync_rust_counters(response)
                        return response
            return self._status()

    # ------------------------------------------------------------ 内部
    def _name(self, pid: int, create_time: str) -> str:
        if not pid or self._name_resolver is None:
            return ""
        try:
            return str(self._name_resolver(int(pid), str(create_time or "")) or "")
        except Exception:  # noqa: BLE001 - 解析失败不能中断关联
            return ""

    def _prune(self, now: float) -> None:
        if len(self._ti) > self.MAX_TI_SESSIONS:
            self._ti = {
                key: item for key, item in self._ti.items()
                if now - float(item.get("last") or 0.0) <= self._ti_window
            } or dict(list(self._ti.items())[-self.MAX_TI_SESSIONS // 2:])
        if len(self._processes) > self.MAX_PROCESSES:
            self._processes = {
                pid: item for pid, item in self._processes.items()
                if now - float(item.get("ts") or 0.0) <= self._process_window
            } or dict(list(self._processes.items())[-self.MAX_PROCESSES // 2:])
        if len(self._lineage) > self.MAX_PROCESSES:
            self._lineage = {
                pid: item for pid, item in self._lineage.items()
                if now - float(item.get("ts") or 0.0) <= self._lineage_window
            }
        if len(self._dedupe) > self.MAX_DEDUPE:
            self._dedupe = {
                key: stamp for key, stamp in self._dedupe.items()
                if now - stamp <= self._dedupe_window
            }
        if len(self._scenario_last) > self.MAX_DEDUPE:
            self._scenario_last = {
                key: stamp for key, stamp in self._scenario_last.items()
                if now - stamp <= self._scenario_dedupe_window
            }
        if len(self._scenarios) > self.MAX_SCENARIO_STATES:
            max_window = max((rule.window for rule in SCENARIO_RULES), default=180.0)
            kept = {
                key: state for key, state in self._scenarios.items()
                if now - float(state.get("last") or 0.0) <= max_window
            }
            if len(kept) > self.MAX_SCENARIO_STATES:
                ordered = sorted(kept.items(), key=lambda item: float(item[1].get("last") or 0.0))
                kept = dict(ordered[-self.MAX_SCENARIO_STATES // 2:])
            self._scenarios = kept

    def _emit(self, hit: CorrelationHit, now: float) -> bool:
        key = (hit.rule_id, hit.caller_pid, hit.caller_create_time,
               hit.target_pid, hit.target_create_time)
        last = self._dedupe.get(key)
        if last is not None and now - last < self._dedupe_window:
            self.suppressed += 1
            return False
        self._dedupe[key] = now
        self.detections += 1
        self._on_detection(hit)
        return True

    # ------------------------------------------------------------ TI 关联
    def _observe_ti(self, hit: dict[str, Any]) -> bool:
        """喂入一条 ETW-TI 命中；返回 True 表示已产生复合判定。"""
        now = self._clock()
        self._prune(now)
        calling_pid = int(hit.get("calling_pid") or 0)
        target_pid = int(hit.get("target_pid") or 0)
        if not calling_pid or not target_pid or calling_pid == target_pid:
            return False
        caller_time = str(hit.get("calling_create_time") or "")
        target_time = str(hit.get("target_create_time") or "")
        caller_name = str(hit.get("calling_process") or "") or self._name(calling_pid, caller_time)
        target_name = str(hit.get("target_process") or "") or self._name(target_pid, target_time)
        stage = _stage(str(hit.get("operation") or ""))
        key = (calling_pid, caller_time, target_pid, target_time)
        session = self._ti.get(key)
        if session is None:
            session = {"ops": {}, "first": now, "last": now}
            self._ti[key] = session
        session["ops"][stage] = now
        session["last"] = now
        ops: dict[str, float] = session["ops"]
        steps = tuple(sorted(ops, key=ops.get))
        emitted = False
        process = self._processes.get(calling_pid)
        process_note = ""
        if process and now - float(process.get("ts") or 0.0) <= self._process_window:
            rule_label = str(process.get("command_label") or "")
            rule_sev = str(process.get("command_severity") or "").lower()
            if rule_label and rule_sev in ("high", "critical"):
                process_note = f"；调用方近期命令行命中「{rule_label}」"
        target_base = _base_name(target_name)

        # 只有读取才提示凭据访问风险；其他操作按各自的行为证据判断。
        if target_base == "lsass.exe" and stage == "read":
            verb = "读取"
            self._emit(CorrelationHit(
                "corr.lsass_access", f"LSASS 凭据{verb}",
                "critical", 96.0, "T1003.001",
                f"ETW-TI 捕获 {caller_name or calling_pid} {verb} LSASS "
                f"（{target_pid}）{process_note}",
                calling_pid, target_pid, caller_name, target_name, steps, caller_time, target_time,
            ), now)
            return True

        # 2) 注入链：写入/映射 + APC/线程上下文 = 跨进程注入执行。
        if ops.keys() & _EXEC_STAGES and ops.keys() & _STAGING_STAGES:
            exec_stage = "APC" if "apc" in ops else "线程上下文"
            self._emit(CorrelationHit(
                "corr.injection_chain", "跨进程注入执行链",
                "critical", 94.0, "T1055",
                f"{caller_name or calling_pid} → {target_name or target_pid}："
                f"{' → '.join(steps)}（{exec_stage} 执行阶段）{process_note}",
                calling_pid, target_pid, caller_name, target_name, steps, caller_time, target_time,
            ), now)
            return True

        # 3) 远程写入前已有远程分配：注入准备阶段。
        same_image_jit = (
            _base_name(caller_name) == _base_name(target_name)
            and _base_name(caller_name) in _SELF_JIT_IMAGES
        )
        if "write" in ops and "alloc" in ops and not same_image_jit:
            self._emit(CorrelationHit(
                "corr.injection_stage", "跨进程注入准备（分配+写入）",
                "high", 86.0, "T1055",
                f"{caller_name or calling_pid} → {target_name or target_pid}："
                f"远程分配后写入内存{process_note}",
                calling_pid, target_pid, caller_name, target_name, steps, caller_time, target_time,
            ), now)
            emitted = True

        # 4) 单独的远程线程上下文 / APC：线程劫持或 APC 注入。
        if not emitted and stage in _EXEC_STAGES:
            label = "远程线程上下文修改" if stage == "context" else "远程 APC 排队"
            technique = "T1055.003" if stage == "context" else "T1055.004"
            self._emit(CorrelationHit(
                "corr.thread_hijack" if stage == "context" else "corr.apc_injection",
                label, "medium", 65.0, technique,
                f"{caller_name or calling_pid} → {target_name or target_pid}：{label}{process_note}",
                calling_pid, target_pid, caller_name, target_name, steps, caller_time, target_time,
            ), now)
            emitted = True

        # 5) 单独的远程可执行分配/保护不单独定性：浏览器 JIT、.NET、Java
        #    也会跨进程分配 RWX。只有和写入/映射同时出现时才进入上面的
        #    injection_stage/injection_chain，避免把正常 JIT 当注入。

        # 6) 调用方近期有高信号命令行（如 LSASS 转储）时，把远程访问升级为链。
        if not emitted and process_note:
            self._emit(CorrelationHit(
                "corr.ti_command_chain", "命令行 + 跨进程内存操作",
                "high", 85.0, "T1055",
                f"{caller_name or calling_pid} → {target_name or target_pid}："
                f"{hit.get('note') or stage}{process_note}",
                calling_pid, target_pid, caller_name, target_name, steps, caller_time, target_time,
            ), now)
            emitted = True
        return emitted

    # ------------------------------------------------------------ 进程关联
    def _observe_lineage(self, child_pid: int, parent_name: str, child_name: str,
                        rule_id: str, label: str, severity: str) -> None:
        if not child_pid:
            return
        now = self._clock()
        self._lineage[int(child_pid)] = {
            "parent": parent_name, "child": child_name, "rule_id": rule_id,
            "label": label, "severity": severity, "ts": now,
        }

    def _observe_process(self, pid: int, name: str, exe: str, cmdline: str,
                        command_rule_id: str = "", command_label: str = "",
                        command_severity: str = "") -> None:
        """记录进程启动；若与已记录父子链在窗口内合并，输出复合判定。"""
        if not pid:
            return
        now = self._clock()
        self._prune(now)
        self._processes[int(pid)] = {
            "name": name, "exe": exe, "cmdline": str(cmdline or "")[:600],
            "command_rule_id": command_rule_id, "command_label": command_label,
            "command_severity": command_severity, "ts": now,
        }
        lineage = self._lineage.pop(int(pid), None)
        if lineage is None or now - float(lineage.get("ts") or 0.0) > self._lineage_window:
            return
        lineage_sev = str(lineage.get("severity") or "").lower()
        command_sev = str(command_severity or "").lower()
        if lineage_sev not in ("high", "critical") or command_sev not in ("medium", "high", "critical"):
            return
        severity = "critical" if "critical" in (lineage_sev, command_sev) else "high"
        score = 95.0 if severity == "critical" else 86.0
        technique = "T1204" if "office" in str(lineage.get("rule_id")) else "T1059"
        child = str(name or lineage.get("child") or "")
        parent = str(lineage.get("parent") or "")
        self._emit(CorrelationHit(
            "corr.lineage_command", "父子链 + 高信号命令行",
            severity, score, technique,
            f"攻击链：{parent or '未知父进程'} → {child}；"
            f"父子链「{lineage.get('label')}」+ 命令行「{command_label}」",
            int(pid), 0, child, parent, (str(lineage.get("rule_id")), command_rule_id),
        ), now)

    # ------------------------------------------------------------ 场景关联
    @staticmethod
    def _scenario_scope(rule: ScenarioRule, payload: dict[str, Any]) -> str:
        if rule.scope == "ip":
            return str(payload.get("remote") or "").strip().lower()
        if rule.scope == "path":
            return str(payload.get("path") or "").strip().lower() or "*"
        return "*"

    @staticmethod
    def _scenario_actor(payloads: list[dict[str, Any]]) -> dict[str, Any]:
        # 优先取最近一条带进程身份（PID/映像）的证据作为可处置调用方；
        # 文件路径/诱饵证据没有 PID，不能拿来当“进程调用方”。
        for payload in reversed(payloads):
            if payload.get("exe") or payload.get("pid"):
                return payload
        return payloads[0] if payloads else {}

    def _build_scenario_hit(self, rule: ScenarioRule, matched: list[dict[str, Any]],
                            scope: str) -> CorrelationHit:
        payloads = [slot.get("payload") or {} for slot in matched]
        actor = self._scenario_actor(payloads)
        target: dict[str, Any] = {}
        for payload in payloads:
            if payload is actor:
                continue
            if payload.get("name") or payload.get("path") or payload.get("remote"):
                target = payload
                break
        caller_pid = int(actor.get("pid") or 0)
        caller_path = str(actor.get("exe") or "")
        caller_name = (str(actor.get("name") or "")
                       or _base_name(caller_path)
                       or str(actor.get("remote") or ""))
        target_name = str(target.get("name") or target.get("path")
                          or target.get("remote") or "")
        parts: list[str] = []
        for slot in matched:
            payload = slot.get("payload") or {}
            text = str(payload.get("detail") or "").strip()
            if not text:
                text = str(payload.get("name") or payload.get("path")
                           or payload.get("remote") or slot.get("sid") or "")
            if text and text not in parts:
                parts.append(text)
        detail = f"{rule.label}：" + " → ".join(parts)
        if rule.scope == "ip" and scope and scope != "*":
            detail += f"（来源 IP {scope}）"
        if rule.description:
            detail += f"（{rule.description}）"
        if len(detail) > 900:
            detail = detail[:897] + "…"
        steps = tuple(str(slot.get("sid") or "") for slot in matched)
        return CorrelationHit(
            rule.rule_id, rule.label, rule.severity, rule.score, rule.technique,
            detail, caller_pid, 0, caller_name, target_name, steps,
            str(actor.get("create_time") or ""), "", caller_path, "scenarios",
        )

    def _observe_signal(self, channel: str, signal: str,
                        payload: dict[str, Any]) -> bool:
        channel = str(channel or "").strip().lower()
        signal = str(signal or "").strip()
        if not channel or not signal:
            return False
        sid = f"{channel}:{signal}"
        now = self._clock()
        self._prune(now)
        emitted = False
        for rule in SCENARIO_RULES:
            if not any(sid in stage for stage in rule.stages):
                continue
            scope_key = self._scenario_scope(rule, payload)
            if not scope_key:
                continue
            key = (rule.rule_id, scope_key)
            state = self._scenarios.get(key)
            if state is None:
                state = {"slots": [None] * len(rule.stages), "last": now}
                self._scenarios[key] = state
            slots: list[dict[str, Any] | None] = state["slots"]
            for index, slot in enumerate(slots):
                if slot is not None and now - float(slot.get("ts") or 0.0) > rule.window:
                    slots[index] = None
            state["last"] = now
            if rule.distinct and any(
                    slot is not None and slot.get("sid") == sid for slot in slots):
                continue
            placed = False
            for index, stage in enumerate(rule.stages):
                if slots[index] is None and sid in stage:
                    slots[index] = {"sid": sid, "ts": now, "payload": payload}
                    placed = True
                    break
            if not placed or not all(slots):
                continue
            matched = [slot for slot in slots if slot is not None]
            self._scenarios.pop(key, None)
            last = self._scenario_last.get(key)
            if last is not None and now - last < self._scenario_dedupe_window:
                self.scenario_suppressed += 1
                continue
            self._scenario_last[key] = now
            hit = self._build_scenario_hit(rule, matched, scope_key)
            self.scenario_detections += 1
            self.detections += 1
            self._scenario_counts[rule.rule_id] = (
                self._scenario_counts.get(rule.rule_id, 0) + 1)
            self._on_detection(hit)
            emitted = True
        return emitted

    # ------------------------------------------------------------ 状态
    def _status(self) -> dict[str, Any]:
        now = self._clock()
        self._prune(now)
        return {
            "enabled": True,
            "detections": self.detections,
            "suppressed": self.suppressed,
            "ti_sessions": len(self._ti),
            "tracked_processes": len(self._processes),
            "lineage": len(self._lineage),
            "scenario_rules": len(SCENARIO_RULES),
            "scenario_detections": self.scenario_detections,
            "scenario_suppressed": self.scenario_suppressed,
            "scenario_states": len(self._scenarios),
            "scenario_hits": dict(self._scenario_counts),
        }

"""高级防护中心聚合层：把策略、网络、隐私、多语言与推理加速统一成可查询/可操作的接口。

Web API 只暴露 ``status`` / ``query`` / ``action`` 三个入口，读写严格分离：
- query 只允许只读动作，不修改任何配置或状态文件；
- action 只允许显式写动作，供服务器写会话保护与访问密码保护。
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..access_control import PROTECTION_DEFAULTS
from ..models.acceleration import AccelerationManager
from ..network.tls_proxy import TlsInspectionProxy
from .kernel_bridge import KernelTelemetryBridge
from .memory_tuner import AdaptiveMemoryOptimizer
from .network_privacy import (
    EncryptedTrafficGuard,
    HighHeuristicPolicy,
    OemEngineManager,
    TrafficContentInspector,
    WebContentGuard,
    ZeroDayAutomatedGuard,
)
from .privacy_tools import (
    BrowserExtensionScanner,
    I18nCatalog,
    IdentityLeakMonitor,
    PasswordManager,
    PrivacyCleaner,
)
from .protection_policies import (
    BruteForceDecisionPolicy,
    DriverControl,
    ExecutionControl,
    LogIntelligence,
    SensitiveDataGuard,
    SoftwareInstallGuard,
    ZeroTrustRansomGuard,
)
from .unlocker import FileUnlockService


def _p(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _cert_input(p: dict[str, Any]) -> Any:
    """Extract certificate material from a query/action payload."""
    if p.get("cert") is not None:
        return p.get("cert")
    if p.get("cert_pem"):
        return str(p.get("cert_pem"))
    if p.get("cert_hex"):
        return bytes.fromhex(str(p.get("cert_hex")).replace(" ", ""))
    return b""


class AdvancedDefenseCenter:
    def __init__(self, root: str | os.PathLike[str], *, settings: dict[str, Any] | None = None,
                 access_control: Any = None,
                 unlocker_state_path: str | os.PathLike[str] | None = None,
                 clock: Callable[[], float] | None = None,
                 acceleration_probe: Any = None) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.clock = clock or time.time
        self.settings = dict(settings or {})
        self.unlocker = FileUnlockService(
            clock=self.clock,
            state_path=unlocker_state_path or (self.root / "unlocker_temp_rules.json"),
        )
        self.install = SoftwareInstallGuard(self.root / "install_guard.json")
        self.driver = DriverControl(self.root / "driver_control.json")
        self.execution = ExecutionControl(self.root / "execution_control.json", self.unlocker)
        self.sensitive = SensitiveDataGuard(self.root / "sensitive_data.json")
        self.zerotrust = ZeroTrustRansomGuard(self.root / "zero_trust.json")
        self.logs = LogIntelligence(self.root / "log_intelligence.json")
        # 密码保护策略已并入 AccessControl，与访问密码共用 data/security/access.json。
        self._access = access_control
        self.brute = BruteForceDecisionPolicy(self.root / "brute_guard.json", clock=self.clock)
        self.traffic = TrafficContentInspector()
        self.encrypted = EncryptedTrafficGuard(self.root / "encrypted_traffic.json", clock=self.clock)
        self.web = WebContentGuard(self.root / "web_content_guard.json")
        self.heuristic = HighHeuristicPolicy(self.root / "heuristic_scope.json")
        self.zeroday = ZeroDayAutomatedGuard(self.root / "zeroday_guard.json", clock=self.clock)
        self.acceleration = AccelerationManager(self.root / "acceleration.json",
                                                provider_probe=acceleration_probe)
        self.oem = OemEngineManager(self.root / "oem_engines.json")
        self._runtime_event_callback: Callable[[dict[str, Any]], Any] | None = None
        self.tls_proxy = TlsInspectionProxy(
            self.root / "tls_proxy", traffic=self.traffic, encrypted=self.encrypted,
            web=self.web, clock=self.clock, event_callback=self._proxy_event)
        self.kernel_bridge = KernelTelemetryBridge(self)
        self.passwords = PasswordManager(self.root / "password_manager.dat", clock=self.clock)
        self.identity = IdentityLeakMonitor(self.root / "identity_leaks.json", clock=self.clock)
        self.cleaner = PrivacyCleaner(self.root / "privacy_cleaner.json", clock=self.clock)
        self.extensions = BrowserExtensionScanner(self.root / "browser_extensions.json", clock=self.clock)
        self.i18n = I18nCatalog(self.root / "locale.json")
        self.memory = AdaptiveMemoryOptimizer(self.root / "memory_tuner.json", clock=self.clock)

    # ------------------------------------------------------------ 外部接线
    def set_access_control(self, access_control: Any) -> None:
        self._access = access_control

    @staticmethod
    def _fallback_protection() -> dict[str, Any]:
        """未接线 AccessControl 时的只读默认视图（写操作仍拒绝）。"""
        config = dict(PROTECTION_DEFAULTS)
        return {
            "ok": True,
            "readonly": True,
            "config": config,
            "uninstall": {
                "requires_password": any(bool(v) for k, v in config.items() if k.startswith("protect_")),
                "password_always_required": True,
                "reason": "只要设置任意一项密码保护，卸载 DreamAV 都必须验证密码，避免重装绕过。",
                "gray_update_requires_password": False,
            },
            "note": "预览不需要密码；修改该配置需要 DreamAV 访问密码。",
        }

    def set_block_callback(self, callback: Callable[[str, bool], Any] | None) -> None:
        self.logs.set_block_callback(callback)

    def set_brute_enforcers(self, *, block: Callable[[str], Any] | None = None,
                            allow: Callable[[str], Any] | None = None) -> None:
        self.brute.set_enforcers(block=block, allow=allow)

    def set_kernel_event_callback(self, callback: Callable[[dict[str, Any]], Any] | None) -> None:
        """Guard 注入 _emit 回调；回调存在时由 Guard 统一写日志/0 日/预算治理。"""
        self.kernel_bridge.set_event_callback(callback)

    def set_runtime_event_callback(self, callback: Callable[[dict[str, Any]], Any] | None) -> None:
        """TLS 代理等运行时模块的事件回调。"""
        self._runtime_event_callback = callback
        self.tls_proxy.set_event_callback(self._proxy_event)

    def memory_tick(self) -> dict[str, Any]:
        """Guard 周期调度：按用户配置的间隔采样，需要时回收本进程工作集。"""
        try:
            return self.memory.tick()
        except Exception as exc:  # noqa: BLE001 - 内存调度失败不能影响防护
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _proxy_event(self, record: dict[str, Any]) -> None:
        callback = self._runtime_event_callback
        if callable(callback):
            callback(record)
        else:
            self.observe_guard_event(record)

    def poll_kernel_bridge(self, client: Any = None, *,
                           images: list[dict[str, Any]] | None = None,
                           limit: int = 128) -> dict[str, Any]:
        """消费内核进程命令行回调与映像加载回调，接入安装/驱动策略。"""
        return self.kernel_bridge.poll_once(client, images=images, limit=limit)

    def observe_guard_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """Guard ``_emit`` 的统一观察入口：0 日/自动化行为链 + 日志入库。"""
        out: dict[str, Any] = {"ok": True, "alert": None, "log_id": ""}
        if not isinstance(event, dict):
            return out
        kind = str(event.get("kind") or "")
        str(event.get("action") or "")
        if kind in ("prompt", "notification", "adaptive", "rule_match"):
            return out
        try:
            z = self.zeroday.observe(event)
            out["alert"] = z.get("alert")
        except Exception as exc:  # noqa: BLE001 - 观测失败不能中断 Guard
            out["zeroday_error"] = f"{type(exc).__name__}: {exc}"
        if not bool(event.get("_from_rule_studio")):
            try:
                row = self.logs.ingest({**event, "source": event.get("source") or kind})
                out["log_id"] = row.get("id", "")
            except Exception as exc:  # noqa: BLE001
                out["log_error"] = f"{type(exc).__name__}: {exc}"
        return out

    # ------------------------------------------------------------ 汇总状态
    def status(self) -> dict[str, Any]:
        try:
            install = self.install.status()
            driver = self.driver.status()
            execution = self.execution.status()
            sensitive = self.sensitive.status()
            zero = self.zerotrust.status()
            logs = self.logs.stats()
            pw = (self._access.protection_status() if self._access is not None
                  else self._fallback_protection())
            brute = self.brute.status()
            traffic = self.traffic.status()
            encrypted = self.encrypted.status()
            web = self.web.status()
            heuristic = self.heuristic.status()
            zeroday = self.zeroday.status()
            accel = self.acceleration.status()
            oem = self.oem.status()
            passwords = self.passwords.status()
            identity = self.identity.status()
            cleaner = self.cleaner.status()
            extensions = self.extensions.status()
            i18n = self.i18n.status()
            memory = self.memory.status()
            kernel_bridge = self.kernel_bridge.status()
            tls_proxy = self.tls_proxy.status()
            try:
                from ..crypto.pq import pq_status
                pq = pq_status()
            except Exception:  # noqa: BLE001
                pq = {}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        return {
            "ok": True,
            "crypto": {
                "active": pq.get("active"),
                "rust_available": bool(pq.get("rust_available")),
                "rust_version": (pq.get("rust") or {}).get("version"),
                "hybrid_scheme": (pq.get("rust") or {}).get("pq", {}).get("hybrid"),
            },
            "kernel_bridge": kernel_bridge,
            "tls_proxy": {
                "running": tls_proxy["running"], "host": tls_proxy["host"],
                "port": tls_proxy["port"], "proxy_url": tls_proxy["proxy_url"],
                "stats": tls_proxy["stats"], "ca_path": tls_proxy["ca"]["path"],
            },
            "sections": {
                "install": {"enabled": install["enabled"], "notify_only": install["notify_only"],
                            "uac_inherit": install["uac_inherit"],
                            "pending": len(install["pending"]), "whitelist": len(install["whitelist"]),
                            "topology_count": install["topology_count"]},
                "driver": {"enabled": driver["enabled"], "rules": len(driver["rules"]),
                           "exceptions": len(driver["exceptions"]),
                           "first_loads": driver["first_load_count"],
                           "unacknowledged": driver["unacknowledged"],
                           "bridge": {
                               "attached": kernel_bridge["attached"],
                               "command_line_supported": kernel_bridge["command_line_supported"],
                               "driver_version": kernel_bridge["driver_version_text"],
                               "process_events": kernel_bridge["stats"]["process_events"],
                               "installer_events": kernel_bridge["stats"]["installer_events"],
                               "driver_events": kernel_bridge["stats"]["driver_events"],
                           }},
                "execution": {"rules": execution["count"], "temp_rules": len(execution["temp_rules"])},
                "sensitive": {"enabled": sensitive["enabled"], "rules": len(sensitive["rules"]),
                              "modes": sensitive["modes"]},
                "zerotrust": {"enabled": zero["enabled"], "mode": zero["mode"],
                              "extension_count": len(zero["extensions"])},
                "logs": logs,
                "password_guard": {"config": pw["config"], "uninstall": pw["uninstall"]},
                "brute": {"action": brute["action"], "pending": len(brute["pending"]),
                          "blacklist": len(brute["permanent_blacklist"]),
                          "allowlist": len(brute["permanent_allowlist"])},
                "traffic": traffic["stats"],
                "encrypted": {"enabled": encrypted["enabled"], "whitelist": len(encrypted["whitelist"]),
                              "stats": encrypted["stats"],
                              "proxy": {"running": tls_proxy["running"], "port": tls_proxy["port"],
                                        "blocked": tls_proxy["stats"]["blocked"],
                                        "tls_intercepted": tls_proxy["stats"]["tls_intercepted"]}},
                "web": {"exclusions": len(web["exclusions"]),
                        "url_whitelist": len(web["url_whitelist"]),
                        "popup_for_url_block": web["popup_for_url_block"]},
                "heuristic": {"usb": heuristic["usb"], "download": heuristic["download"],
                              "web": heuristic["web"]},
                "zeroday": {"enabled": zeroday["enabled"], "stats": zeroday["stats"],
                            "alerts": len(zeroday["alerts"])},
                "acceleration": {"preference": accel["preference"], "mode": accel["mode"],
                                 "npu_available": accel["npu_available"]},
                "oem": {"slots": [{"slot": s["slot"], "installed": s["installed"],
                                   "enabled": s["enabled"]} for s in oem["slots"]]},
                "passwords": {"initialized": passwords["initialized"], "locked": passwords["locked"]},
                "identity": {"accounts": len(identity["accounts"]),
                             "local_hash_count": identity["local_hash_count"]},
                "cleaner": {"roots": len(cleaner["roots"]),
                            "default_roots": len(cleaner["default_roots"]),
                            "last_scan_count": cleaner["last_scan_count"]},
                "extensions": {"custom_roots": len(extensions["custom_roots"]),
                               "removed": len(extensions["removed"])},
                "i18n": {"locale": i18n["locale"], "supported": i18n["supported"]},
                "memory": {
                    "enabled": bool(memory["config"].get("enabled")),
                    "tier": memory["effective"]["tier"],
                    "profile": memory["effective"]["profile"],
                    "pressure": memory["effective"]["pressure"],
                    "load_percent": memory["effective"]["load_percent"],
                    "own_working_set_mb": memory["effective"]["own_working_set_mb"],
                    "cache_budget_mb": memory["effective"]["cache_budget_mb"],
                    "scan_workers": memory["effective"]["scan_workers"],
                    "trim_threshold_mb": memory["effective"]["trim_threshold_mb"],
                    "trims": memory["stats"].get("trims", 0),
                },
            },
            "checklist": [
                {"id": "install", "label": "软件安装拦截增强", "ready": True},
                {"id": "driver", "label": "驱动控制/未知驱动审计", "ready": True},
                {"id": "execution", "label": "程序执行控制与临时规则消费", "ready": True},
                {"id": "sensitive", "label": "Cookies/聊天缓存/截屏录音权限", "ready": True},
                {"id": "zerotrust", "label": "零信任勒索防护", "ready": True},
                {"id": "logs", "label": "日志检索与取消自动拦截", "ready": True},
                {"id": "password_guard", "label": "密码保护策略", "ready": True},
                {"id": "traffic", "label": "流量内容抓取与极简抓包", "ready": True},
                {"id": "encrypted", "label": "加密流量与后量子证书", "ready": True},
                {"id": "web", "label": "Web 排除项编辑与内容控制", "ready": True},
                {"id": "heuristic", "label": "高启发扫描范围开关", "ready": True},
                {"id": "zeroday", "label": "0 日/自动化攻击行为链", "ready": True},
                {"id": "acceleration", "label": "NPU/推理加速选择", "ready": True},
                {"id": "oem", "label": "可选外部引擎槽位", "ready": True},
                {"id": "passwords", "label": "密码管理器", "ready": True},
                {"id": "identity", "label": "身份泄漏监控", "ready": True},
                {"id": "cleaner", "label": "隐私清理", "ready": True},
                {"id": "extensions", "label": "浏览器插件管理", "ready": True},
                {"id": "i18n", "label": "多语言界面", "ready": True},
                {"id": "memory", "label": "按内存与负载自适应优化", "ready": True},
            ],
        }

    # ------------------------------------------------------------ 只读分派
    def query(self, domain: str, action: str = "status", payload: Any = None) -> dict[str, Any]:
        dom = str(domain or "").strip().lower()
        act = str(action or "status").strip().lower()
        p = _p(payload)
        try:
            if dom == "install":
                if act == "status":
                    return self.install.status()
                if act == "pending":
                    return {"ok": True, "items": self.install.pending()}
                if act == "topology":
                    return self.install.topology(p.get("root") or None)
                if act == "detect":
                    from .protection_policies import detect_installer
                    return {"ok": True, **detect_installer(str(p.get("path") or ""), str(p.get("cmdline") or ""))}
            elif dom == "driver":
                if act == "status":
                    return self.driver.status()
                if act == "version_compare":
                    from .protection_policies import version_matches
                    return {"ok": True, "match": version_matches(
                        str(p.get("version") or ""), str(p.get("op") or ""),
                        str(p.get("expected") or ""))}
                if act in ("bridge", "bridge_status"):
                    return self.kernel_bridge.status()
            elif dom == "execution":
                if act == "status":
                    return self.execution.status()
                if act == "search":
                    rows = self.execution.search(str(p.get("query") or ""))
                    return {"ok": True, "items": rows, "count": len(rows)}
                if act == "temp_rules":
                    return {"ok": True, "items": self.execution.status()["temp_rules"]}
            elif dom == "sensitive":
                if act == "status":
                    return self.sensitive.status()
            elif dom == "zerotrust":
                if act == "status":
                    return self.zerotrust.status()
            elif dom == "logs":
                if act == "search":
                    return self.logs.search(
                        str(p.get("query") or ""), app=str(p.get("app") or ""),
                        pid=p.get("pid"), address=str(p.get("address") or ""),
                        kind=str(p.get("kind") or ""), limit=int(p.get("limit") or 200))
                if act == "tail":
                    return {"ok": True, "items": self.logs.tail(int(p.get("limit") or 200))}
                if act == "blocked":
                    return self.logs.blocked()
                if act in ("status", "stats"):
                    return {"ok": True, "stats": self.logs.stats()}
            elif dom == "password_guard":
                if self._access is None:
                    if act in ("status", "preview"):
                        return self._fallback_protection()
                    if act == "uninstall_requirement":
                        return {"ok": True, **self._fallback_protection()["uninstall"]}
                    if act == "requires":
                        return {"ok": True, "requires_password": False,
                                "reason": "访问保护组件不可用"}
                    return {"ok": False, "error": "访问保护组件不可用"}
                if act in ("status", "preview"):
                    return self._access.protection_preview()
                if act == "uninstall_requirement":
                    return {"ok": True, **self._access.uninstall_requirement()}
                if act == "requires":
                    return {"ok": True, **self._access.requires_password_for(str(p.get("action") or ""))}
            elif dom == "brute":
                if act == "status":
                    return self.brute.status()
                if act == "pending":
                    return {"ok": True, "items": self.brute.pending()}
            elif dom in ("traffic", "capture"):
                if act == "status":
                    st = self.traffic.status()
                    if dom == "capture":
                        st["profiles"] = self.traffic.status()["profiles"]
                    return st
                if act == "query":
                    return self.traffic.query(
                        host=str(p.get("host") or ""), process=str(p.get("process") or ""),
                        flag=str(p.get("flag") or ""), min_risk=int(p.get("min_risk") or 0),
                        limit=int(p.get("limit") or 100))
                if act == "export_capture":
                    return self.traffic.export_capture(str(p.get("capture_id") or ""))
            elif dom == "encrypted":
                if act == "status":
                    return self.encrypted.status()
                if act == "proxy_status":
                    return self.tls_proxy.status()
                if act == "proxy_ca":
                    return self.tls_proxy.ca_info()
                if act == "check_whitelist":
                    row = self.encrypted.is_whitelisted(str(p.get("domain") or ""))
                    return {"ok": True, "whitelisted": row is not None, "item": row}
                if act == "parse_hello":
                    from .network_privacy import parse_client_hello
                    raw = p.get("data")
                    if raw is None and p.get("data_hex"):
                        raw = bytes.fromhex(str(p["data_hex"]).replace(" ", ""))
                    return parse_client_hello(raw if raw is not None else b"")
                if act == "pq_status":
                    from ..crypto.pq import pq_status
                    return {"ok": True, **pq_status()}
                if act == "cert_parse":
                    from ..crypto.pq_cert import parse_certificate
                    return {"ok": True, "info": parse_certificate(_cert_input(p))}
                if act == "cert_verify":
                    from ..crypto.pq_cert import verify_certificate
                    issuer_public = p.get("issuer_public")
                    if issuer_public is None and p.get("issuer_public_hex"):
                        issuer_public = bytes.fromhex(str(p["issuer_public_hex"]).replace(" ", ""))
                    now = int(p["now"]) if p.get("now") is not None else None
                    return {"ok": True, **verify_certificate(
                        _cert_input(p), issuer_public=issuer_public, now=now)}
                if act == "pq_selftest":
                    from ..crypto import pq
                    kp = pq.generate_hybrid_keypair()
                    env = pq.seal_hybrid(b"dreamav-pq-selftest", x25519_public=kp["x25519_public"],
                                         mlkem_public=kp["mlkem_public"], aad=b"selftest")
                    opened = pq.open_hybrid(env, x25519_private=kp["x25519_private"],
                                            mlkem_private=kp["mlkem_private"], aad=b"selftest")
                    sk = pq.mldsa_keypair()
                    sig = pq.mldsa_sign(b"dreamav-pq-selftest", sk["private"])
                    return {"ok": opened == b"dreamav-pq-selftest"
                            and pq.mldsa_verify(b"dreamav-pq-selftest", sig, sk["public"])
                            and not pq.mldsa_verify(b"tampered", sig, sk["public"]),
                            "backend": pq.resolve_backend(),
                            "kem_ciphertext_bytes": len(env["mlkem_ciphertext"]),
                            "signature_bytes": len(sig)}
            elif dom == "web":
                if act == "status":
                    return self.web.status()
                if act == "should_scan":
                    return self.web.should_scan(str(p.get("url") or ""), str(p.get("process") or ""))
                if act == "classify":
                    cats = self.web.classify_content(str(p.get("text") or ""))
                    return {"ok": True, "categories": cats}
                if act == "is_excluded":
                    row = self.web.is_excluded(str(p.get("value") or ""))
                    return {"ok": True, "excluded": row is not None, "item": row}
                if act == "is_whitelisted":
                    row = self.web.is_whitelisted(str(p.get("value") or ""))
                    return {"ok": True, "whitelisted": row is not None, "item": row}
            elif dom == "heuristic":
                if act == "status":
                    return self.heuristic.status()
            elif dom == "zeroday":
                if act == "status":
                    return self.zeroday.status()
                if act == "alerts":
                    return {"ok": True, "items": self.zeroday.alerts(int(p.get("limit") or 100))}
            elif dom == "acceleration":
                if act == "status":
                    return self.acceleration.status()
            elif dom == "oem":
                if act == "status":
                    return self.oem.status()
                if act == "reference":
                    return {"ok": True, **self.oem.reference_cli()}
                if act == "install_reference":
                    return self.oem.install_reference(str(p.get("slot") or "slot1"))
            elif dom == "passwords":
                if act == "status":
                    return self.passwords.status()
                if act == "list":
                    return self.passwords.list_entries(str(p.get("query") or ""), bool(p.get("reveal")))
                if act == "reveal":
                    return self.passwords.reveal(str(p.get("entry_id") or ""))
                if act == "generate":
                    return PasswordManager.generate_password(
                        int(p.get("length") or 20), symbols=bool(p.get("symbols", True)),
                        digits=bool(p.get("digits", True)), uppercase=bool(p.get("uppercase", True)))
            elif dom == "identity":
                if act == "status":
                    return self.identity.status()
            elif dom == "cleaner":
                if act == "status":
                    return self.cleaner.status()
                if act == "scan":
                    roots = p.get("roots") if isinstance(p.get("roots"), list) else None
                    return self.cleaner.scan(roots=roots)
            elif dom == "extensions":
                if act == "status":
                    return self.extensions.status()
                if act == "scan":
                    roots = p.get("roots") if isinstance(p.get("roots"), list) else None
                    return self.extensions.scan(roots=roots)
            elif dom == "i18n":
                if act == "status":
                    return self.i18n.status()
                if act == "bundle":
                    return self.i18n.bundle(p.get("locale") or None)
            elif dom == "memory":
                if act in ("status", "sample"):
                    return self.memory.status()
                if act == "tiers":
                    return self.memory.tiers()
                if act == "history":
                    st = self.memory.status()
                    limit = max(1, min(60, int(p.get("limit") or 20)))
                    return {"ok": True, "items": st["history"][-limit:],
                            "stats": st["stats"], "last_trim": st["last_trim"]}
            return {"ok": False, "error": f"未知只读操作: {dom}.{act}"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ 写操作分派
    def action(self, domain: str, action: str, payload: Any = None) -> dict[str, Any]:
        dom = str(domain or "").strip().lower()
        act = str(action or "").strip().lower()
        p = _p(payload)
        try:
            if dom == "install":
                if act == "configure":
                    return self.install.configure(p)
                if act == "add_whitelist":
                    return self.install.add_whitelist(
                        str(p.get("value") or ""), kind=str(p.get("kind") or "process"),
                        note=str(p.get("note") or ""))
                if act == "update_whitelist":
                    return self.install.update_whitelist(
                        str(p.get("item_id") or ""), p)
                if act == "remove_whitelist":
                    return self.install.remove_whitelist(str(p.get("item_id") or ""))
                if act == "evaluate":
                    return self.install.evaluate(
                        str(p.get("path") or ""), str(p.get("cmdline") or ""),
                        str(p.get("process_path") or ""), sha256=str(p.get("sha256") or ""),
                        signature=str(p.get("signature") or ""), publisher=str(p.get("publisher") or ""),
                        uac_requested=bool(p.get("uac_requested")),
                        installer_only=bool(p.get("installer_only")))
                if act == "decide":
                    return self.install.decide(
                        str(p.get("event_id") or ""), bool(p.get("allow")),
                        remember_uac=bool(p.get("remember_uac")),
                        delete_installer=p.get("delete_installer")
                        if "delete_installer" in p else None)
                if act == "record_action":
                    return self.install.record_install_action(
                        str(p.get("root") or ""), str(p.get("child") or ""),
                        str(p.get("action_type") or "other"), str(p.get("target") or ""),
                        root_path=str(p.get("root_path") or ""),
                        child_path=str(p.get("child_path") or ""))
            elif dom == "driver":
                if act == "configure":
                    return self.driver.configure(p)
                if act == "add_exception":
                    return self.driver.add_exception(
                        str(p.get("value") or ""), match_type=str(p.get("match_type") or "path"),
                        version_op=str(p.get("version_op") or ""), version=str(p.get("version") or ""),
                        note=str(p.get("note") or ""))
                if act == "update_exception":
                    return self.driver.update_exception(str(p.get("exception_id") or ""), p)
                if act == "remove_exception":
                    return self.driver.remove_exception(str(p.get("exception_id") or ""))
                if act == "add_rule":
                    return self.driver.add_rule(
                        str(p.get("initiator") or "*"), str(p.get("driver") or ""),
                        str(p.get("action") or "ask"), note=str(p.get("note") or ""),
                        version_op=str(p.get("version_op") or ""), version=str(p.get("version") or ""))
                if act == "remove_rule":
                    return self.driver.remove_rule(str(p.get("rule_id") or ""))
                if act == "evaluate":
                    return self.driver.evaluate(
                        str(p.get("driver_path") or ""), initiator=str(p.get("initiator") or ""),
                        version=str(p.get("version") or ""), signature=str(p.get("signature") or ""),
                        publisher=str(p.get("publisher") or ""), sha256=str(p.get("sha256") or ""),
                        whql=bool(p.get("whql")), known=p.get("known"))
                if act == "acknowledge":
                    return self.driver.acknowledge_first_load(str(p.get("key") or ""))
                if act == "bridge_poll":
                    return self.kernel_bridge.poll_once(None, limit=int(p.get("limit") or 128))
                if act == "bridge_clear":
                    return self.kernel_bridge.clear_events()
            elif dom == "execution":
                if act == "add_rule":
                    return self.execution.add_rule(
                        str(p.get("name") or ""), str(p.get("match_type") or "path"),
                        str(p.get("pattern") or ""), str(p.get("action") or "block"),
                        note=str(p.get("note") or ""))
                if act == "update_rule":
                    return self.execution.update_rule(str(p.get("rule_id") or ""), p)
                if act == "remove_rule":
                    return self.execution.remove_rule(str(p.get("rule_id") or ""))
                if act == "evaluate":
                    return self.execution.evaluate(
                        str(p.get("process_path") or ""), name=str(p.get("name") or ""),
                        sha256=str(p.get("sha256") or ""), signature=str(p.get("signature") or ""))
                if act == "clear_temp_rules":
                    return self.unlocker.clear_temp_rules()
            elif dom == "sensitive":
                if act == "configure":
                    return self.sensitive.configure(p)
                if act == "add_rule":
                    return self.sensitive.add_rule(
                        str(p.get("kind") or ""), str(p.get("process") or "*"),
                        str(p.get("action") or ""), note=str(p.get("note") or ""))
                if act == "remove_rule":
                    return self.sensitive.remove_rule(str(p.get("rule_id") or ""))
                if act == "check":
                    return self.sensitive.check(
                        str(p.get("kind") or ""), str(p.get("process_path") or ""),
                        signed=bool(p.get("signed", True)), is_system=bool(p.get("is_system")),
                        self_access=bool(p.get("self_access")),
                        target_browser=str(p.get("target_browser") or ""))
            elif dom == "zerotrust":
                if act == "configure":
                    return self.zerotrust.configure(p)
                if act == "check":
                    return self.zerotrust.check(
                        str(p.get("process_path") or ""), str(p.get("target_path") or ""),
                        signed=bool(p.get("signed")), publisher=str(p.get("publisher") or ""),
                        signature=str(p.get("signature") or ""))
                if act == "check_quarantine":
                    return self.zerotrust.check_quarantine_access(
                        str(p.get("process_path") or ""), str(p.get("target_path") or ""),
                        quarantine_root=str(p.get("quarantine_root") or ""),
                        action=str(p.get("operation") or "read"),
                        copy_or_decrypt=bool(p.get("copy_or_decrypt", True)))
            elif dom == "logs":
                if act == "ingest":
                    return {"ok": True, "item": self.logs.ingest(p)}
                if act == "record_lifecycle":
                    return {"ok": True, "item": self.logs.record_lifecycle(
                        str(p.get("event_type") or "start"), str(p.get("reason") or ""),
                        **{k: v for k, v in p.items() if k not in ("event_type", "reason")})}
                if act == "cancel_auto_block":
                    return self.logs.cancel_auto_block(
                        event_id=str(p.get("event_id") or ""), address=str(p.get("address") or ""),
                        app=str(p.get("app") or ""), pid=p.get("pid"),
                        add_allow=bool(p.get("add_allow", True)))
                if act == "clear_auto_block":
                    return self.logs.clear_auto_block(str(p.get("address") or ""))
                if act == "compact":
                    return self.logs.compact_repeated()
            elif dom == "password_guard":
                if self._access is None:
                    return {"ok": False, "error": "访问保护组件不可用"}
                if act == "update":
                    return self._access.protection_update(p.get("patch") or p,
                                                          password=p.get("password"))
                if act == "authorize":
                    return self._access.authorize(str(p.get("action") or ""),
                                                  password=p.get("password"))
            elif dom == "brute":
                if act == "configure":
                    return self.brute.configure(p)
                if act == "add_trusted_ip":
                    return self.brute.add_trusted_ip(str(p.get("ip") or ""))
                if act == "handle_detection":
                    return self.brute.handle_detection(p)
                if act == "respond":
                    return self.brute.respond(str(p.get("decision_id") or ""), str(p.get("choice") or ""))
            elif dom in ("traffic", "capture"):
                if act == "configure":
                    return self.traffic.configure(p)
                if act == "ingest":
                    return self.traffic.ingest(p)
                if act == "parse_http":
                    from .network_privacy import TrafficContentInspector
                    return TrafficContentInspector.parse_http(
                        p.get("raw") or p.get("raw_http") or "", str(p.get("direction") or "outbound"))
                if act == "clear":
                    return self.traffic.clear()
                if act == "profile" or (dom == "capture" and act == "run_profile"):
                    return self.traffic.run_profile(
                        str(p.get("profile") or "network"), processes=p.get("processes"),
                        events=p.get("events"), connections=p.get("connections"))
            elif dom == "encrypted":
                if act == "configure":
                    return self.encrypted.configure(p)
                if act == "proxy_start":
                    return self.tls_proxy.start()
                if act == "proxy_stop":
                    return self.tls_proxy.stop()
                if act == "proxy_configure":
                    return self.tls_proxy.configure(p)
                if act == "inspect_handshake":
                    data = p.get("data")
                    if data is None and p.get("data_hex"):
                        data = bytes.fromhex(str(p["data_hex"]).strip())
                    return self.encrypted.inspect_handshake(str(p.get("domain") or ""), data or b"")
                if act == "inspect_certificate":
                    return self.encrypted.inspect_certificate(str(p.get("domain") or ""), _cert_input(p))
                if act == "cert_self_sign":
                    from ..crypto.pq_cert import self_sign_certificate
                    res = self_sign_certificate(
                        str(p.get("subject") or "DreamAV Local"),
                        issuer=(str(p["issuer"]) if p.get("issuer") else None),
                        serial=int(p.get("serial") or 1),
                        validity_days=int(p.get("validity_days") or 365),
                        include_mlkem=bool(p.get("include_mlkem", True)))
                    if not res.get("der"):
                        return {"ok": False, "error": res.get("error") or "证书签发失败"}
                    return {"ok": True, **res}
                if act == "cert_issue":
                    from ..crypto.pq_cert import issue_certificate
                    if not p.get("subject") or not p.get("subject_public") or not p.get("issuer_private"):
                        return {"ok": False, "error": "cert_issue 需要 subject、subject_public、issuer_private"}
                    mlkem_public = p.get("mlkem_public")
                    if mlkem_public is None and p.get("mlkem_public_hex"):
                        mlkem_public = bytes.fromhex(str(p["mlkem_public_hex"]).replace(" ", ""))
                    subject_public = p.get("subject_public")
                    if subject_public is None and p.get("subject_public_hex"):
                        subject_public = bytes.fromhex(str(p["subject_public_hex"]).replace(" ", ""))
                    issuer_private = p.get("issuer_private")
                    if issuer_private is None and p.get("issuer_private_hex"):
                        issuer_private = bytes.fromhex(str(p["issuer_private_hex"]).replace(" ", ""))
                    res = issue_certificate(
                        str(p["subject"]), subject_public, issuer_private,
                        issuer=str(p.get("issuer") or "DreamAV PQ Root"),
                        serial=int(p.get("serial") or 1),
                        validity_days=int(p.get("validity_days") or 365),
                        not_before=int(p["not_before"]) if p.get("not_before") is not None else None,
                        not_after=int(p["not_after"]) if p.get("not_after") is not None else None,
                        mlkem_public=mlkem_public)
                    if not res.get("der"):
                        return {"ok": False, "error": res.get("error") or "证书签发失败"}
                    return {"ok": True, **res}
                if act == "add_whitelist":
                    return self.encrypted.add_whitelist(str(p.get("domain") or ""), str(p.get("note") or ""))
                if act == "remove_whitelist":
                    return self.encrypted.remove_whitelist(str(p.get("domain") or ""))
                if act == "record_error":
                    return self.encrypted.record_scan_error(str(p.get("domain") or ""), str(p.get("error") or ""))
            elif dom == "web":
                if act == "configure":
                    return self.web.configure(p)
                if act == "add_exclusion":
                    return self.web.add_exclusion(str(p.get("pattern") or ""),
                                                  str(p.get("kind") or "domain"), str(p.get("note") or ""))
                if act == "edit_exclusion":
                    return self.web.edit_exclusion(str(p.get("item_id") or ""), str(p.get("pattern") or ""),
                                                   p.get("note") if "note" in p else None)
                if act == "remove_exclusion":
                    return self.web.remove_exclusion(str(p.get("item_id") or ""))
                if act == "merge_exclusions":
                    return self.web.merge_exclusions(str(p.get("suffix") or ""))
                if act == "add_whitelist":
                    return self.web.add_whitelist(str(p.get("pattern") or ""),
                                                  str(p.get("kind") or "url"), str(p.get("note") or ""))
                if act == "remove_whitelist":
                    return self.web.remove_whitelist(str(p.get("item") or p.get("item_id") or ""))
                if act == "evaluate_url":
                    res = self.web.evaluate_url(
                        str(p.get("url") or ""), str(p.get("process") or ""),
                        url_classification=p.get("url_classification") if isinstance(p.get("url_classification"), dict) else None,
                        content=str(p.get("content") or ""))
                    if res.get("block"):
                        self.web.record_event({"url": p.get("url"), "host": res.get("host"),
                                               "categories": res.get("categories"), "reason": res.get("reason")})
                    return res
                if act == "record_event":
                    return self.web.record_event(p)
            elif dom == "heuristic":
                if act == "configure":
                    return self.heuristic.configure(p)
                if act == "evaluate":
                    return self.heuristic.evaluate(
                        str(p.get("source") or ""), str(p.get("file_name") or ""),
                        signed=bool(p.get("signed", True)),
                        archive=p.get("archive") if "archive" in p else None,
                        archive_malicious=bool(p.get("archive_malicious")),
                        size=int(p.get("size") or 0))
            elif dom == "zeroday":
                if act == "configure":
                    return self.zeroday.configure(p)
                if act == "observe":
                    return self.zeroday.observe(p)
                if act == "clear":
                    return self.zeroday.clear()
            elif dom == "acceleration":
                if act == "configure":
                    return self.acceleration.configure(p)
                if act == "selftest":
                    self.acceleration.selftest(force=True)
                    return self.acceleration.status()
            elif dom == "oem":
                if act == "configure":
                    return self.oem.configure(str(p.get("slot") or ""), p)
                if act == "probe":
                    return self.oem.probe(str(p.get("slot") or ""))
                if act == "install_reference":
                    return self.oem.install_reference(str(p.get("slot") or "slot1"))
                if act == "scan":
                    return self.oem.scan(str(p.get("slot") or ""), str(p.get("path") or ""))
            elif dom == "passwords":
                if act == "initialize":
                    return self.passwords.initialize(str(p.get("password") or ""))
                if act == "unlock":
                    return self.passwords.unlock(str(p.get("password") or ""), p.get("ttl_s"))
                if act == "lock":
                    return self.passwords.lock()
                if act == "add_entry":
                    return self.passwords.add_entry(
                        str(p.get("name") or ""), str(p.get("username") or ""),
                        str(p.get("password") or ""), str(p.get("url") or ""),
                        str(p.get("notes") or ""), p.get("tags"))
                if act == "update_entry":
                    return self.passwords.update_entry(str(p.get("entry_id") or ""), p)
                if act == "delete_entry":
                    return self.passwords.delete_entry(str(p.get("entry_id") or ""))
                if act == "change_password":
                    return self.passwords.change_password(str(p.get("old_password") or ""),
                                                          str(p.get("new_password") or ""))
            elif dom == "identity":
                if act == "add_account":
                    return self.identity.add_account(str(p.get("email") or ""), str(p.get("note") or ""))
                if act == "remove_account":
                    return self.identity.remove_account(str(p.get("account_id") or ""))
                if act == "add_local_hash":
                    return self.identity.add_local_hash(str(p.get("hash") or ""))
                if act == "check":
                    return self.identity.check(str(p.get("email") or ""), base_url=str(p.get("base_url") or ""))
                if act == "check_accounts":
                    return self.identity.check_accounts(base_url=str(p.get("base_url") or ""))
            elif dom == "cleaner":
                if act == "configure":
                    return self.cleaner.configure(p)
                if act == "scan":
                    roots = p.get("roots") if isinstance(p.get("roots"), list) else None
                    return self.cleaner.scan(roots=roots)
                if act == "clean":
                    ids = p.get("item_ids") if isinstance(p.get("item_ids"), list) else None
                    roots = p.get("roots") if isinstance(p.get("roots"), list) else None
                    return self.cleaner.clean(ids, dry_run=bool(p.get("dry_run", True)), roots=roots)
            elif dom == "extensions":
                if act == "configure":
                    return self.extensions.configure(p)
                if act == "scan":
                    roots = p.get("roots") if isinstance(p.get("roots"), list) else None
                    return self.extensions.scan(roots=roots)
                if act == "remove_extension":
                    return self.extensions.remove_extension(str(p.get("extension_id") or ""))
            elif dom == "i18n":
                if act == "set_locale":
                    return self.i18n.set_locale(str(p.get("locale") or ""))
            elif dom == "memory":
                if act == "configure":
                    return self.memory.configure(p)
                if act == "apply":
                    return self.memory.sample(
                        apply=True, ignore_cooldown=bool(p.get("ignore_cooldown", True)))
                if act == "tick":
                    return self.memory.tick()
            return {"ok": False, "error": f"未知写操作: {dom}.{act}"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
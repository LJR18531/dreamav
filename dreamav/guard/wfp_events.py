"""DreamAVWfp 内核阻断事件 -> Guard 审计/场景信号的纯逻辑适配。

驱动环形队列包含阻断和监测命中；本模块负责游标推进、驱动重载复位、
丢失事件检测与短窗口聚合，避免默认拒绝/高频封禁把 Guard 日志刷爆。
"""
from __future__ import annotations

from typing import Any

_DIRECTION_TEXT = {"outbound": "出站", "inbound": "入站"}
_EVENT_FLAG_HTTP_EXPLOIT = 0x0800


class WfpEventTracker:
    """维护 WFP 事件读取游标与去重窗口（线程安全由调用方保证）。"""

    def __init__(self, *, dedupe_window: float = 15.0, max_entries: int = 1024) -> None:
        self.dedupe_window = max(1.0, float(dedupe_window))
        self.max_entries = max(64, int(max_entries))
        self.cursor = 0
        self._recent: dict[tuple[Any, ...], list[Any]] = {}

    def reset(self) -> None:
        self.cursor = 0
        self._recent.clear()

    @staticmethod
    def _key(event: dict[str, Any]) -> tuple[Any, ...]:
        return (
            event.get("rule_id"), event.get("direction"), event.get("process_id"),
            event.get("family"), event.get("protocol"),
            event.get("local_address"), event.get("local_port"),
            event.get("remote_address"), event.get("remote_port"),
            str(event.get("action") or "block").strip().lower(),
            event.get("rule_flags", 0), event.get("flags", 0), event.get("app_id"),
            event.get("http_exploit_rule"),
            bool(event.get("rule_network_policy")), bool(event.get("flow_evicted")),
            bool(event.get("velocity") or event.get("rule_velocity")),
            bool(event.get("sweep") or event.get("rule_sweep")),
            bool(event.get("port_scan") or event.get("rule_port_scan")),
        )

    def _prune(self, now: float) -> None:
        if len(self._recent) <= self.max_entries:
            return
        kept = {
            key: value for key, value in self._recent.items()
            if now - float(value[0]) <= self.dedupe_window
        }
        if len(kept) > self.max_entries:
            ordered = sorted(kept.items(), key=lambda item: float(item[1][0]))
            kept = dict(ordered[-self.max_entries // 2:])
        self._recent = kept

    def accept_batch(self, batch: dict[str, Any], now: float) -> tuple[list[tuple[dict[str, Any], int]], int]:
        """消费 ``wfp_backend.events()`` 返回值。

        返回 ``(需要上报的 [(event, occurrences)], 丢失事件数)``；所有游标与
        去重状态更新均在此完成。``batch`` 必须带有 ``events``/``next_sequence``。
        """
        events = list(batch.get("events") or [])
        next_sequence = int(batch.get("next_sequence") or 0)
        # 驱动重载后序列从 1 重新开始；旧游标会导致永久跳过新事件。
        if next_sequence and next_sequence <= self.cursor:
            self.cursor = 0
            self._recent.clear()
        fresh = self.cursor == 0
        lost = 0
        emitted: list[tuple[dict[str, Any], int]] = []
        if events:
            for event in events:
                sequence = int(event.get("sequence") or 0)
                if sequence <= self.cursor:
                    continue
                # First sequence already includes any overwritten prefix.
                # Count every subsequent gap, even within the first batch.
                if self.cursor and sequence > self.cursor + 1:
                    lost += sequence - self.cursor - 1
                self.cursor = sequence
                key = self._key(event)
                recent = self._recent.get(key)
                if recent is not None and 0 <= now - float(recent[0]) < self.dedupe_window:
                    recent[1] = int(recent[1]) + 1
                    continue
                occurrences = (int(recent[1]) if recent is not None else 0) + 1
                self._recent[key] = [now, 0]
                emitted.append((event, occurrences))
        elif next_sequence > self.cursor + 1:
            # 有事件产生但已被后续阻断覆盖，无法恢复明细，只能记录丢失数量。
            # 首次启动（cursor=0）时把既有序列视为历史起点，不误报丢失。
            if not fresh:
                lost += next_sequence - self.cursor - 1
            self.cursor = next_sequence - 1
        if lost:
            # dropped 是驱动累计覆盖计数；调用方只需要知道本轮存在缺口，
            # 具体丢失数量由 lost 给出。
            _ = int(batch.get("dropped") or 0)
        self._prune(now)
        return emitted, lost

    @staticmethod
    def format_audit(event: dict[str, Any], occurrences: int = 1) -> dict[str, Any]:
        direction = str(event.get("direction") or "outbound")
        policy = bool(event.get("rule_network_policy"))
        lease = bool(event.get("rule_lease") or (int(event.get("rule_flags") or 0) & 0x40))
        flow_evicted = bool(event.get("flow_evicted") or (int(event.get("flags") or 0) & 0x04))
        lockdown = bool(event.get("lockdown") or event.get("rule_lockdown") or
                        (int(event.get("flags") or 0) & 0x08) or
                        (int(event.get("rule_flags") or 0) & 0x80))
        velocity = bool(event.get("velocity") or event.get("rule_velocity") or
                        (int(event.get("flags") or 0) & 0x10) or
                        (int(event.get("rule_flags") or 0) & 0x100))
        sweep = bool(event.get("sweep") or event.get("rule_sweep") or
                     (int(event.get("flags") or 0) & 0x20) or
                     (int(event.get("rule_flags") or 0) & 0x200))
        port_scan = bool(event.get("port_scan") or event.get("rule_port_scan") or
                         (int(event.get("flags") or 0) & 0x40) or
                         (int(event.get("rule_flags") or 0) & 0x400))
        http_exploit = bool(event.get("http_exploit") or
                            (int(event.get("flags") or 0) & _EVENT_FLAG_HTTP_EXPLOIT))
        http_exploit_rule = str(event.get("http_exploit_rule") or
                                (event.get("url_domain") if http_exploit else "") or "")
        url_kind = str(event.get("url_kind") or ("http_exploit" if http_exploit else ""))
        url_domain = str(event.get("url_domain") or "")
        raw_action = event.get("action")
        action = str(raw_action or ("unknown" if http_exploit else "block")).strip().lower()
        monitor_action = action != "block" and not flow_evicted
        http_exploit_blocked = http_exploit and action == "block"
        observed = ((monitor_action and not (velocity or sweep or port_scan)) or
                    (http_exploit and not http_exploit_blocked))
        velocity_monitor = velocity and monitor_action
        sweep_monitor = sweep and monitor_action
        port_scan_monitor = port_scan and monitor_action
        if http_exploit_blocked:
            verdict = "high"
        elif observed:
            verdict = "info"
        elif sweep_monitor or port_scan_monitor:
            verdict = "suspicious"
        elif sweep or port_scan:
            verdict = "high"
        elif velocity_monitor:
            verdict = "suspicious"
        elif velocity:
            verdict = "high"
        elif lockdown:
            verdict = "info"
        elif not policy:
            verdict = "high"
        elif direction == "outbound":
            verdict = "suspicious"
        else:
            verdict = "info"
        if http_exploit_blocked:
            signal = "network.wfp_http_exploit_blocked"
        elif observed:
            signal = "network.wfp_observed"
        elif sweep_monitor:
            signal = "network.wfp_inbound_sweep"
        elif sweep:
            signal = ("network.wfp_policy_inbound_blocked" if policy
                      else "network.wfp_inbound_blocked")
        elif port_scan_monitor:
            signal = "network.wfp_outbound_scan"
        elif port_scan:
            signal = "network.wfp_outbound_port_scan_blocked"
        elif velocity_monitor:
            signal = "network.wfp_egress_velocity"
        elif policy:
            signal = ("network.wfp_policy_outbound_blocked" if direction == "outbound"
                      else "network.wfp_policy_inbound_blocked")
        else:
            signal = ("network.wfp_outbound_blocked" if direction == "outbound"
                      else "network.wfp_inbound_blocked")
        app_id = str(event.get("app_id") or "")
        url_filter = bool(event.get("url_filter"))
        path = app_id if "\\" in app_id and not url_filter else ""
        protocol = str(event.get("protocol") or "")
        local = f"{event.get('local_address') or '*'}:{event.get('local_port') or 0}"
        remote = f"{event.get('remote_address') or '*'}:{event.get('remote_port') or 0}"
        direction_text = _DIRECTION_TEXT.get(direction, direction)
        pid = int(event.get("process_id") or 0)
        rule_id = int(event.get("rule_id") or 0)
        if http_exploit_blocked:
            # STREAM exploit events carry the signature ID in AppId; it is not
            # the numeric WFP rule index and must remain visible to Guard.
            detail = (f"DreamAVWfp HTTP 漏洞盾阻断{direction_text}请求"
                      f"（规则 {http_exploit_rule or f'#{rule_id}'}；"
                      f"{protocol} {local} → {remote}）")
        elif http_exploit:
            detail = (f"DreamAVWfp HTTP 漏洞盾事件（未确认阻断，规则 "
                      f"{http_exploit_rule or f'#{rule_id}'}；{protocol} {local} → {remote}）")
        elif observed:
            detail = f"DreamAVWfp 连接监测（未确认阻断）{direction_text} {protocol} {local} → {remote}"
        elif sweep and flow_evicted:
            detail = f"DreamAVWfp 入站扫描守卫刹车追断已建立连接{direction_text} {protocol} {local} → {remote}"
        elif sweep_monitor:
            detail = (f"DreamAVWfp 入站扫描守卫监测到入站扫描/端口探测异常（仅告警，未阻断）"
                      f"{direction_text} {protocol} {local} → {remote}")
        elif sweep:
            detail = f"DreamAVWfp 入站扫描守卫刹车阻断{direction_text} {protocol} {local} → {remote}"
        elif port_scan and flow_evicted:
            detail = f"DreamAVWfp 出站端口扫描守卫刹车追断已建立连接{direction_text} {protocol} {local} → {remote}"
        elif port_scan_monitor:
            detail = (f"DreamAVWfp 出站端口扫描守卫监测到出站端口扫描/横向探测异常（仅告警，未阻断）"
                      f"{direction_text} {protocol} {local} → {remote}")
        elif port_scan:
            detail = f"DreamAVWfp 出站端口扫描守卫刹车阻断{direction_text} {protocol} {local} → {remote}"
        elif velocity and flow_evicted:
            detail = f"DreamAVWfp 出口速度守卫刹车追断已建立连接{direction_text} {protocol} {local} → {remote}"
        elif velocity_monitor:
            detail = (f"DreamAVWfp 出口速度守卫监测到出口连接频率/目标分散度异常（仅告警，未阻断）"
                      f"{direction_text} {protocol} {local} → {remote}")
        elif velocity:
            detail = f"DreamAVWfp 出口速度守卫刹车阻断{direction_text} {protocol} {local} → {remote}"
        elif lockdown and flow_evicted:
            detail = f"DreamAVWfp 应急网络锁定追断已建立连接{direction_text} {protocol} {local} → {remote}"
        elif lockdown:
            detail = f"DreamAVWfp 应急网络锁定阻断{direction_text} {protocol} {local} → {remote}"
        elif lease and flow_evicted:
            detail = f"DreamAVWfp 隔离租约追断已建立连接{direction_text} {protocol} {local} → {remote}"
        elif lease:
            detail = f"DreamAVWfp 隔离租约阻断{direction_text} {protocol} {local} → {remote}"
        else:
            detail = f"DreamAVWfp 内核阻断{direction_text} {protocol} {local} → {remote}"
        if pid:
            detail += f"（PID {pid}）"
        if not http_exploit:
            detail += (f" 入站守卫 #{rule_id}" if sweep else
                       (f" 端口扫描守卫 #{rule_id}" if port_scan else
                        (f" 出口守卫 #{rule_id}" if velocity else
                         (f" 网络锁定 #{rule_id}" if lockdown else
                          (f" 租约 #{rule_id}" if lease else f" 规则 #{rule_id}")))))
        if occurrences > 1:
            detail += f"（{occurrences} 次）"
        if url_filter and not http_exploit:
            detail += f" URL {url_kind or '未知类型'} {url_domain or '(域名未知)'}"
        if http_exploit:
            rule_name = (f"wfp.http_exploit.{http_exploit_rule}"
                         if http_exploit_rule else "wfp.http_exploit")
            enforced = http_exploit_blocked
        elif sweep:
            rule_name = f"wfp.sweep.{rule_id}"
            enforced = not monitor_action
        elif port_scan:
            rule_name = f"wfp.port_scan.{rule_id}"
            enforced = not monitor_action
        elif velocity:
            rule_name = f"wfp.velocity.{rule_id}"
            enforced = not monitor_action
        else:
            rule_name = f"wfp.rule.{rule_id}"
            enforced = not monitor_action
        extra = {
            "wfp_action": action,
            "enforced": enforced,
            "rule": rule_name,
            "rule_id": rule_id,
            "http_exploit": http_exploit,
            "http_exploit_blocked": http_exploit_blocked,
            "http_exploit_rule": http_exploit_rule,
            "url_filter": url_filter,
            "url_kind": url_kind,
            "url_domain": url_domain,
            "rule_flags": int(event.get("rule_flags") or 0),
            "network_policy": policy,
            "containment_lease": lease,
            "lease_id": rule_id if lease else 0,
            "network_lockdown": lockdown,
            "lockdown_id": rule_id if lockdown else 0,
            "inbound_sweep": sweep,
            "sweep_monitor": sweep_monitor,
            "sweep_id": rule_id if sweep else 0,
            "egress_velocity": velocity,
            "velocity_monitor": velocity_monitor,
            "velocity_id": rule_id if velocity else 0,
            "outbound_port_scan": port_scan,
            "port_scan_monitor": port_scan_monitor,
            "port_scan_id": rule_id if port_scan else 0,
            "flow_evicted": flow_evicted,
            "match_all": bool(event.get("rule_match_all")),
            "direction": direction,
            "protocol": protocol,
            "family": int(event.get("family") or 0),
            "local_address": str(event.get("local_address") or ""),
            "local_port": int(event.get("local_port") or 0),
            "remote_address": str(event.get("remote_address") or ""),
            "remote_port": int(event.get("remote_port") or 0),
            "pid": pid,
            "app_id": app_id,
            "sequence": int(event.get("sequence") or 0),
            "occurrences": int(occurrences),
            "backend": "dreamav-wfp",
        }
        signal_payload: dict[str, Any] = {
            "pid": pid,
            "exe": path,
            "name": app_id.replace("/", "\\").rsplit("\\", 1)[-1] if path else "",
            "remote": str(event.get("remote_address") or ""),
            "detail": detail,
            "severity": verdict,
            "wfp_action": action,
            "url_filter": url_filter,
            "url_kind": url_kind,
            "url_domain": url_domain,
            "source": ("wfp_http_exploit" if http_exploit else
                       ("wfp_sweep" if sweep else
                        ("wfp_port_scan" if port_scan else
                         ("wfp_velocity" if velocity else
                          ("wfp_lockdown" if lockdown else
                           ("wfp_lease" if lease else "wfp_rule")))))),
        }
        if sweep:
            signal_payload["inbound_sweep"] = True
            signal_payload["sweep_id"] = rule_id
            signal_payload["sweep_monitor"] = sweep_monitor
        if port_scan:
            signal_payload["outbound_port_scan"] = True
            signal_payload["port_scan_id"] = rule_id
            signal_payload["port_scan_monitor"] = port_scan_monitor
        if velocity:
            signal_payload["egress_velocity"] = True
            signal_payload["velocity_id"] = rule_id
            signal_payload["velocity_monitor"] = velocity_monitor
        if lockdown:
            signal_payload["network_lockdown"] = True
            signal_payload["lockdown_id"] = rule_id
        if lease:
            signal_payload["lease_id"] = rule_id
        if flow_evicted:
            signal_payload["flow_evicted"] = True
        if http_exploit:
            signal_payload["http_exploit"] = True
            signal_payload["http_exploit_blocked"] = http_exploit_blocked
            signal_payload["http_exploit_rule"] = http_exploit_rule
        return {
            "kind": "network",
            "action": ("wfp_http_exploit" if http_exploit_blocked else
                       "wfp_observed" if observed else "wfp_inbound_sweep" if sweep_monitor else
                       ("wfp_outbound_scan" if port_scan_monitor else
                        ("wfp_velocity" if velocity_monitor else "wfp_blocked"))),
            "path": path,
            "verdict": verdict,
            "detail": detail,
            "extra": extra,
            "signal": signal,
            "signal_payload": signal_payload,
        }

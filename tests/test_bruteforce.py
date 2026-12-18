"""暴破攻击防护（Security 4625 + 临时封 IP）的离线测试。

时间、日志内容、blocker/unblocker 全部是注入的假对象：不读真实事件日志，
也不碰真实防火墙。4625 XML 片段按本机真实 Security 日志的字段结构裁剪而来
（去掉机器名/用户名等真实信息）。
"""

from __future__ import annotations

import subprocess
from typing import Any

from dreamav.guard.bruteforce import (
    EVENT_ID,
    BruteForceConfig,
    BruteForceMonitor,
    SecurityLogSource,
    is_local_ip,
    normalize_ip,
    parse_events,
)

# 2026-12-13T01:50:49Z，与真实 4625 样本同一时刻，便于验证 SystemTime 转换。
BASE_TS = 1797126649.0
SAMPLE_TS = 1797126649.825549
PUBLIC_IP = "45.77.12.9"
PUBLIC_IP2 = "104.21.8.7"


# ---------------------------------------------------------------- 假对象
class FakeClock:
    """单调时钟：封禁到期测试直接推进。"""

    def __init__(self, value: float = 0.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


class FakeWall:
    """墙钟：给事件窗口一个可控的「现在」。"""

    def __init__(self, value: float = BASE_TS + 1.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value


class FakeSource:
    """按批次返回事件的日志源；用完后返回空列表。"""

    def __init__(self, batches: list[list[dict[str, Any]]] | None = None) -> None:
        self.batches = [list(batch) for batch in (batches or [])]
        self.calls = 0

    def poll(self) -> list[dict[str, Any]]:
        self.calls += 1
        if self.batches:
            return self.batches.pop(0)
        return []

    def status(self) -> dict[str, Any]:
        return {"calls": self.calls, "events": 0, "error": ""}


class FakeFirewall:
    """记录 blocker/unblocker 调用次数；可配置失败。"""

    def __init__(self, block_ok: bool = True, unblock_ok: bool = True) -> None:
        self.block_ok = block_ok
        self.unblock_ok = unblock_ok
        self.block_calls: list[str] = []
        self.unblock_calls: list[str] = []

    def block(self, ip: str) -> dict[str, Any]:
        self.block_calls.append(ip)
        if not self.block_ok:
            return {"ok": False, "error": "access denied"}
        return {"ok": True}

    def unblock(self, ip: str) -> dict[str, Any]:
        self.unblock_calls.append(ip)
        if not self.unblock_ok:
            return {"ok": False, "error": "rule busy"}
        return {"ok": True}


def _events(count: int, *, ts: float = BASE_TS, ip: str = PUBLIC_IP,
            logon_type: str = "10", port: int = 0,
            record_start: int = 1, step: float = 0.0) -> list[dict[str, Any]]:
    return [
        {
            "ts": ts + step * index,
            "ip": ip,
            "logon_type": logon_type,
            "port": port,
            "user": "Administrator",
            "workstation": "ATTACKER",
            "status": "0xc000006d",
            "sub_status": "0xc000006a",
            "record_id": record_start + index,
        }
        for index in range(count)
    ]


def _monitor(batches: list[list[dict[str, Any]]] | None = None, *,
             threshold: int = 5, window_s: float = 300.0, block_s: float = 600.0,
             allow_ips: tuple[str, ...] = (), include_local: bool = False,
             protocols: dict[Any, str] | None = None,
             blocker: Any = None, unblocker: Any = None,
             clock: FakeClock | None = None, wall: FakeWall | None = None,
             enabled: bool = True,
             on_event: Any = None) -> tuple[BruteForceMonitor, FakeSource]:
    config: dict[str, Any] = {
        "enabled": enabled,
        "threshold": threshold,
        "window_s": window_s,
        "block_s": block_s,
        "allow_ips": list(allow_ips),
        "include_local": include_local,
    }
    if protocols is not None:
        config["protocols"] = protocols
    source = FakeSource(batches)
    monitor = BruteForceMonitor(
        config, on_event, source=source, blocker=blocker, unblocker=unblocker,
        clock=clock or FakeClock(), wall_clock=wall or FakeWall())
    return monitor, source


# ---------------------------------------------------------------- IP 工具
def test_normalize_ip_handles_mapped_and_invalid() -> None:
    assert normalize_ip(" 45.77.12.9 ") == "45.77.12.9"
    assert normalize_ip("[2606:4700::1111]") == "2606:4700::1111"
    assert normalize_ip("::ffff:45.77.12.9") == "45.77.12.9"
    for bad in ("", "-", "not-an-ip", "45.77.12.9:443", "fe80::1%12", None):
        assert normalize_ip(bad) == ""


def test_is_local_ip_flags_loopback_and_private_only() -> None:
    for address in ("127.0.0.1", "::1", "192.168.1.10", "10.0.0.5",
                    "172.16.3.4", "169.254.1.1", "fe80::1", "0.0.0.0"):
        assert is_local_ip(address) is True, address
    for address in (PUBLIC_IP, PUBLIC_IP2, "2606:4700::1111"):
        assert is_local_ip(address) is False, address


# ---------------------------------------------------------------- 4625 解析
def _event_xml(record_id: int, *, ip: str, port: str, logon_type: str = "3",
               user: str = "Administrator", domain: str = "WORKGROUP",
               workstation: str = "ATTACKER", status: str = "0xc000006d",
               sub_status: str = "0xc000006a",
               system_time: str = "2026-12-13T01:50:49.8255496Z",
               event_id: int = 4625) -> str:
    """按真实 Security 日志结构裁剪的 4625 XML（单引号属性与 wevtutil 一致）。"""
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System>"
        "<Provider Name='Microsoft-Windows-Security-Auditing' "
        "Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/>"
        f"<EventID>{event_id}</EventID>"
        "<Version>0</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode>"
        "<Keywords>0x8010000000000000</Keywords>"
        f"<TimeCreated SystemTime='{system_time}'/>"
        f"<EventRecordID>{record_id}</EventRecordID>"
        "<Correlation/><Execution ProcessID='1852' ThreadID='198624'/>"
        "<Channel>Security</Channel><Computer>TESTHOST</Computer><Security/>"
        "</System><EventData>"
        "<Data Name='SubjectUserSid'>S-1-5-18</Data>"
        "<Data Name='SubjectUserName'>TESTHOST$</Data>"
        "<Data Name='SubjectDomainName'>WORKGROUP</Data>"
        "<Data Name='SubjectLogonId'>0x3e7</Data>"
        "<Data Name='TargetUserSid'>S-1-0-0</Data>"
        f"<Data Name='TargetUserName'>{user}</Data>"
        f"<Data Name='TargetDomainName'>{domain}</Data>"
        f"<Data Name='Status'>{status}</Data>"
        "<Data Name='FailureReason'>%%2313</Data>"
        f"<Data Name='SubStatus'>{sub_status}</Data>"
        f"<Data Name='LogonType'>{logon_type}</Data>"
        "<Data Name='LogonProcessName'>NtLmSsp </Data>"
        "<Data Name='AuthenticationPackageName'>NTLM</Data>"
        f"<Data Name='WorkstationName'>{workstation}</Data>"
        "<Data Name='TransmittedServices'>-</Data>"
        "<Data Name='LmPackageName'>-</Data>"
        "<Data Name='KeyLength'>0</Data>"
        "<Data Name='ProcessId'>0x0</Data>"
        "<Data Name='ProcessName'>-</Data>"
        f"<Data Name='IpAddress'>{ip}</Data>"
        f"<Data Name='IpPort'>{port}</Data>"
        "</EventData></Event>"
    )


def test_parse_events_reads_real_4625_shape() -> None:
    # wevtutil 默认 /rd:true 是倒序；解析后应按时间升序，方便窗口统计。
    newer = _event_xml(1002, ip=PUBLIC_IP2, port="51000", logon_type="10",
                       user="root", domain="WORKGROUP", workstation="KALI",
                       system_time="2026-12-13T01:57:00.5000000Z")
    older = _event_xml(1001, ip=PUBLIC_IP, port="49812", logon_type="3")
    local = _event_xml(1003, ip="-", port="-", logon_type="2",
                       user="Lenovo", workstation="TESTHOST")
    events = parse_events(newer + older)

    assert [item["record_id"] for item in events] == [1001, 1002]
    first, second = events
    assert first["event_id"] == EVENT_ID
    assert first["ip"] == PUBLIC_IP
    assert first["port"] == 49812
    assert first["logon_type"] == "3"
    assert first["user"] == "Administrator"
    assert first["domain"] == "WORKGROUP"
    assert first["status"] == "0xc000006d"
    assert first["sub_status"] == "0xc000006a"
    assert first["workstation"] == "ATTACKER"
    # 7 位 100ns 小数要截断到微秒，不能解析失败。
    assert abs(first["ts"] - SAMPLE_TS) < 0.001
    assert second["ip"] == PUBLIC_IP2
    assert second["logon_type"] == "10"

    # 本机交互式登录的 IpAddress 是 "-"，统一转成空串，交给监控器忽略。
    parsed_local = parse_events(local)
    assert len(parsed_local) == 1
    assert parsed_local[0]["ip"] == ""
    assert parsed_local[0]["port"] == 0


def test_parse_events_skips_other_event_ids_and_broken_xml() -> None:
    forged = _event_xml(2001, ip=PUBLIC_IP, port="1", event_id=4624)
    broken = "<Event xmlns='x'><System><EventID>4625"
    assert parse_events(forged + broken) == []
    assert parse_events("") == []
    assert parse_events(b"  \r\n") == []


def test_security_log_source_command_matches_wevtutil_query() -> None:
    source = SecurityLogSource(count=50)
    assert source.command() == [
        "wevtutil", "qe", "Security",
        "/q:*[System[(EventID=4625)]]", "/f:xml", "/c:50", "/rd:true",
    ]
    assert source.count == 50


def test_security_log_source_uses_injected_runner_and_decodes_gbk() -> None:
    # 真实 wevtutil 在中文系统按 cp936 输出；这里模拟同样的字节流。
    payload = (_event_xml(3001, ip=PUBLIC_IP, port="50000", logon_type="10",
                          user="管理员", workstation="攻击机")).encode("cp936")
    source = SecurityLogSource(runner=lambda command: subprocess.CompletedProcess(
        command, 0, stdout=payload, stderr=b""))

    events = source.poll()

    assert len(events) == 1
    assert events[0]["ip"] == PUBLIC_IP
    assert events[0]["user"] == "管理员"
    assert events[0]["workstation"] == "攻击机"
    status = source.status()
    assert status["queries"] == 1
    assert status["events"] == 1
    assert status["error"] == ""
    assert "4625" in status["note"]


def test_security_log_source_reports_access_denied_without_raising() -> None:
    source = SecurityLogSource(
        runner=lambda command: subprocess.CompletedProcess(
            command, 5, stdout=b"", stderr="Access is denied.".encode("cp936")),
    )
    assert source.poll() == []
    status = source.status()
    assert "rc=5" in status["error"]
    assert "Access is denied" in status["error"]
    assert status["events"] == 0


def test_security_log_source_survives_runner_exception_and_bad_output() -> None:
    def boom(command: list[str]) -> Any:
        raise PermissionError("拒绝访问")

    source = SecurityLogSource(runner=boom)
    assert source.poll() == []
    assert "PermissionError" in source.status()["error"]

    weird = SecurityLogSource(
        runner=lambda command: subprocess.CompletedProcess(
            command, 0, stdout=b"<html>not an event</html>", stderr=b""))
    assert weird.poll() == []
    assert "无法解析" in weird.status()["error"]


# ---------------------------------------------------------------- 阈值/窗口
def test_below_threshold_does_not_alert_or_block() -> None:
    firewall = FakeFirewall()
    monitor, _source = _monitor([_events(5)], blocker=firewall.block,
                                unblocker=firewall.unblock)
    outcome = monitor.poll()

    assert outcome["new"] == 5
    assert outcome["detections"] == []
    assert firewall.block_calls == []
    status = monitor.status()
    assert status["events"] == 5
    assert status["detections"] == 0
    assert status["blocked"] == []


def test_exceeding_threshold_alerts_once_and_blocks_once() -> None:
    firewall = FakeFirewall()
    monitor, _source = _monitor(
        [_events(6, record_start=1), _events(4, ts=BASE_TS + 1.0, record_start=10)],
        blocker=firewall.block, unblocker=firewall.unblock)

    first = monitor.poll()
    assert len(first["detections"]) == 1
    detection = first["detections"][0]
    assert detection["rule"] == "bruteforce.detected"
    assert detection["ip"] == PUBLIC_IP
    assert detection["count"] == 6
    assert detection["protocol"] == "RDP"
    assert detection["window_s"] == 300.0
    assert detection["threshold"] == 5
    assert detection["blocked"] is True
    assert "登录失败 6 次" in detection["detail"]
    assert firewall.block_calls == [PUBLIC_IP]

    # 同一 (ip, protocol) 继续失败：不再重复告警、不再重复调用 blocker。
    second = monitor.poll()
    assert second["detections"] == []
    assert firewall.block_calls == [PUBLIC_IP]
    status = monitor.status()
    assert status["events"] == 10
    assert status["detections"] == 1
    assert status["blocked_ips"] == [PUBLIC_IP]


def test_events_outside_window_do_not_accumulate() -> None:
    firewall = FakeFirewall()
    wall = FakeWall(BASE_TS)
    monitor, _source = _monitor(
        [_events(5, ts=BASE_TS, record_start=1),
         _events(1, ts=BASE_TS + 301.0, record_start=10)],
        blocker=firewall.block, wall=wall)

    monitor.poll()
    wall.value = BASE_TS + 301.0
    outcome = monitor.poll()

    assert outcome["detections"] == []
    assert firewall.block_calls == []


def test_protocols_are_counted_separately() -> None:
    firewall = FakeFirewall()
    monitor, _source = _monitor(
        [_events(3, record_start=1, logon_type="10")
         + _events(3, record_start=10, logon_type="3"),
         _events(3, ts=BASE_TS + 2.0, record_start=20, logon_type="10")],
        blocker=firewall.block)

    first = monitor.poll()
    assert first["detections"] == []
    assert firewall.block_calls == []

    second = monitor.poll()
    assert len(second["detections"]) == 1
    detection = second["detections"][0]
    assert detection["protocol"] == "RDP"
    assert detection["count"] == 6


def test_configured_protocol_names_are_used() -> None:
    monitor, _source = _monitor(
        [_events(6, logon_type="10")],
        protocols={3389: "RemoteDesktop"})
    detection = monitor.poll()["detections"][0]
    assert detection["protocol"] == "RemoteDesktop"


# ---------------------------------------------------------------- 过滤
def test_allow_ips_are_ignored_exactly() -> None:
    firewall = FakeFirewall()
    monitor, _source = _monitor([_events(6)], allow_ips=(PUBLIC_IP,),
                                blocker=firewall.block)
    outcome = monitor.poll()

    assert outcome["detections"] == []
    assert outcome["ignored"] == 6
    assert firewall.block_calls == []
    status = monitor.status()
    assert status["events"] == 6
    assert status["ignored"] == 6
    assert status["detections"] == 0


def test_local_addresses_ignored_unless_include_local() -> None:
    firewall = FakeFirewall()
    monitor, _source = _monitor([_events(6, ip="192.168.1.10")],
                                blocker=firewall.block)
    outcome = monitor.poll()
    assert outcome["detections"] == []
    assert outcome["ignored"] == 6
    assert monitor.status()["ignored"] == 6

    local_monitor, _source = _monitor([_events(6, ip="192.168.1.10")],
                                      include_local=True, blocker=firewall.block)
    detection = local_monitor.poll()["detections"][0]
    assert detection["ip"] == "192.168.1.10"

    # 回环永远不处置，即使显式 include_local：封 127.0.0.1/::1 只会伤到自己。
    for loopback in ("127.0.0.1", "::1"):
        loop_monitor, _source = _monitor([_events(6, ip=loopback)],
                                         include_local=True, blocker=firewall.block)
        assert loop_monitor.poll()["detections"] == []
        assert loop_monitor.status()["ignored"] == 6


def test_empty_and_dash_ip_are_ignored() -> None:
    monitor, _source = _monitor([_events(6, ip="") + _events(6, ip="-", record_start=10)])
    outcome = monitor.poll()
    assert outcome["detections"] == []
    assert outcome["ignored"] == 12


def test_invalid_ip_is_never_sent_to_blocker() -> None:
    firewall = FakeFirewall()
    monitor, _source = _monitor([_events(6, ip="evil.example.com")],
                                blocker=firewall.block)
    assert monitor.poll()["detections"] == []
    assert firewall.block_calls == []


# ---------------------------------------------------------------- 封禁生命周期
def test_block_expires_and_unblocks_once() -> None:
    firewall = FakeFirewall()
    clock = FakeClock(0.0)
    monitor, _source = _monitor([_events(6)], blocker=firewall.block,
                                unblocker=firewall.unblock, clock=clock,
                                block_s=600.0)
    monitor.poll()
    assert firewall.block_calls == [PUBLIC_IP]
    assert monitor.status()["blocked_ips"] == [PUBLIC_IP]

    clock.advance(599.0)
    assert monitor.poll()["unblocked"] == []
    assert firewall.unblock_calls == []

    clock.advance(2.0)
    outcome = monitor.poll()
    assert outcome["unblocked"] == [PUBLIC_IP]
    assert firewall.unblock_calls == [PUBLIC_IP]
    status = monitor.status()
    assert status["blocked"] == []
    assert status["blocked_ips"] == []
    assert status["unblocks"] == 1

    # 解封后再来一轮新的暴破，仍会重新告警并重新封禁。
    monitor._source.batches.append(_events(6, ts=BASE_TS + 3.0, record_start=50))
    again = monitor.poll()
    assert len(again["detections"]) == 1
    assert firewall.block_calls == [PUBLIC_IP, PUBLIC_IP]


def test_missing_blocker_only_alerts() -> None:
    monitor, _source = _monitor([_events(6)])
    detection = monitor.poll()["detections"][0]
    assert detection["blocked"] is False
    assert "未注入 blocker" in detection["block_error"]
    assert monitor.status()["blocked"] == []
    assert monitor.status()["detections"] == 1


def test_blocker_failure_is_reported_and_cools_down() -> None:
    firewall = FakeFirewall(block_ok=False)
    clock = FakeClock(0.0)
    monitor, _source = _monitor(
        [_events(6, record_start=1),
         _events(3, ts=BASE_TS + 1.0, record_start=20)],
        blocker=firewall.block, unblocker=firewall.unblock, clock=clock)
    detection = monitor.poll()["detections"][0]
    assert detection["blocked"] is False
    assert "access denied" in detection["block_error"]
    assert "封禁" in monitor.status()["error"]

    # 冷却期内不再重复调用 blocker / 不再重复告警。
    monitor.poll()
    assert firewall.block_calls == [PUBLIC_IP]

    # 冷却期结束后清掉状态，允许下一轮暴破重新尝试封禁。
    clock.advance(601.0)
    monitor.poll()
    assert monitor.status()["blocked"] == []
    monitor._source.batches.append(_events(6, ts=BASE_TS + 4.0, record_start=60))
    assert len(monitor.poll()["detections"]) == 1
    assert firewall.block_calls == [PUBLIC_IP, PUBLIC_IP]


def test_unblock_failure_is_retried_with_backoff() -> None:
    firewall = FakeFirewall(unblock_ok=False)
    clock = FakeClock(0.0)
    monitor, _source = _monitor([_events(6)], blocker=firewall.block,
                                unblocker=firewall.unblock, clock=clock,
                                block_s=60.0)
    monitor.poll()
    clock.advance(61.0)

    outcome = monitor.poll()
    assert outcome["unblocked"] == []
    assert firewall.unblock_calls == [PUBLIC_IP]
    assert "解封" in monitor.status()["error"]
    assert monitor.status()["blocked_ips"] == [PUBLIC_IP]

    clock.advance(30.0)
    monitor.poll()
    assert firewall.unblock_calls == [PUBLIC_IP]

    clock.advance(31.0)
    monitor.poll()
    assert firewall.unblock_calls == [PUBLIC_IP, PUBLIC_IP]


# ---------------------------------------------------------------- 事件源/回调
def test_duplicate_poll_of_same_events_is_deduplicated() -> None:
    batch = _events(6)
    monitor, source = _monitor([batch, batch])
    assert len(monitor.poll()["detections"]) == 1
    second = monitor.poll()
    assert second["new"] == 0
    assert second["detections"] == []
    assert monitor.status()["events"] == 6


def test_events_without_record_id_use_signature_dedup() -> None:
    batch = _events(6, step=1.0)
    for event in batch:
        event.pop("record_id", None)
    monitor, _source = _monitor([batch, list(batch)])
    assert monitor.poll()["new"] == 6
    assert monitor.poll()["new"] == 0
    assert monitor.status()["events"] == 6


def test_plain_callable_source_is_supported() -> None:
    monitor = BruteForceMonitor(
        {"enabled": True, "threshold": 1},
        None,
        source=lambda: [
            {"ts": BASE_TS, "ip": PUBLIC_IP, "logon_type": "10", "record_id": 1},
            {"ts": BASE_TS + 0.5, "ip": PUBLIC_IP, "logon_type": "10",
             "record_id": 2},
        ],
        clock=FakeClock(), wall_clock=FakeWall())
    detection = monitor.poll()["detections"][0]
    assert detection["count"] == 2


def test_on_event_exception_does_not_break_poll() -> None:
    def boom(detection: dict[str, Any]) -> None:
        raise RuntimeError("ui down")

    monitor, _source = _monitor([_events(6)], on_event=boom)
    outcome = monitor.poll()
    assert len(outcome["detections"]) == 1
    assert "on_event" in monitor.status()["error"]


def test_disabled_monitor_does_not_fetch_events() -> None:
    class ExplodingSource:
        def poll(self) -> list[dict[str, Any]]:
            raise AssertionError("disabled monitor must not poll")

        def status(self) -> dict[str, Any]:
            return {"error": ""}

    monitor = BruteForceMonitor({"enabled": False}, None, source=ExplodingSource(),
                                clock=FakeClock(), wall_clock=FakeWall())
    outcome = monitor.poll()
    assert outcome["enabled"] is False
    assert outcome["fetched"] == 0
    assert monitor.status()["enabled"] is False
    assert monitor.start() is False


def test_source_failure_surfaces_in_status_without_raising() -> None:
    class BrokenSource:
        def poll(self) -> list[dict[str, Any]]:
            raise OSError("log service down")

        def status(self) -> dict[str, Any]:
            return {"error": "log service down"}

    monitor = BruteForceMonitor({"enabled": True}, None, source=BrokenSource(),
                                clock=FakeClock(), wall_clock=FakeWall())
    outcome = monitor.poll()
    assert outcome["ok"] is False
    assert "OSError" in outcome["error"]
    status = monitor.status()
    assert "OSError" in status["error"]
    assert status["detections"] == 0


def test_source_status_is_embedded_in_monitor_status() -> None:
    source = SecurityLogSource(
        runner=lambda command: subprocess.CompletedProcess(
            command, 5, stdout=b"", stderr=b"Access is denied."))
    monitor = BruteForceMonitor({"enabled": True}, None, source=source,
                                clock=FakeClock(), wall_clock=FakeWall())
    outcome = monitor.poll()
    assert outcome["ok"] is True  # 日志源已自行兜底：返回空列表，不抛异常
    status = monitor.status()
    assert "rc=5" in status["source"]["error"]
    assert "wevtutil" in status["source"]["error"]
    # 日志源错误要提升到监控器顶层，避免 events=0 被误读成「一切正常」。
    assert "rc=5" in status["error"]


# ---------------------------------------------------------------- 配置/状态
def test_config_defaults_and_coercion() -> None:
    config = BruteForceConfig.from_settings({})
    assert config.enabled is False
    assert config.threshold == 5
    assert config.window_s == 300.0
    assert config.block_s == 600.0
    assert config.poll_s == 5.0
    assert config.include_local is False
    assert config.allow_ips == ()
    assert config.protocols[3389] == "RDP"
    assert config.protocols[445] == "SMB"

    coerced = BruteForceConfig.from_settings({
        "enabled": "true",
        "threshold": "3",
        "window_s": "60",
        "block_s": "900",
        "poll_s": "2",
        "include_local": "1",
        "allow_ips": "45.77.12.9, 104.21.8.7 not-an-ip",
        "protocols": {"3389": "远程桌面"},
    })
    assert coerced.enabled is True
    assert coerced.threshold == 3
    assert coerced.window_s == 60.0
    assert coerced.block_s == 900.0
    assert coerced.poll_s == 2.0
    assert coerced.include_local is True
    assert coerced.allow_ips == (PUBLIC_IP, PUBLIC_IP2)
    assert coerced.protocols == {3389: "远程桌面"}
    assert coerced.to_dict()["protocols"] == {"3389": "远程桌面"}


def test_status_contains_required_diagnostic_fields() -> None:
    firewall = FakeFirewall()
    monitor, _source = _monitor([_events(6)], blocker=firewall.block,
                                unblocker=firewall.unblock)
    monitor.poll()
    status = monitor.status()

    for key in ("enabled", "events", "ignored", "detections", "recent",
                "recent_events", "blocked", "blocked_ips", "unblocks",
                "polls", "last_poll_at", "last_poll_epoch", "last_poll_events",
                "threshold", "window_s", "block_s", "poll_s", "include_local",
                "allow_ips", "protocols", "error", "source"):
        assert key in status, key
    assert status["enabled"] is True
    assert status["events"] == 6
    assert status["detections"] == 1
    assert status["polls"] == 1
    assert status["last_poll_events"] == 6
    assert status["blocked"][0]["ip"] == PUBLIC_IP
    assert status["blocked"][0]["blocked"] is True
    assert status["blocked"][0]["remaining_s"] == 600.0
    assert status["recent"][0]["rule"] == "bruteforce.detected"
    assert status["recent_events"][0]["ip"] == PUBLIC_IP
    assert status["source"]["calls"] == 1

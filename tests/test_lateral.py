"""横向渗透防护：5140/5145 → 7045/4697/4698 关联、XML 解析与封禁语义。"""

from __future__ import annotations

import re
from types import SimpleNamespace

import pytest

from dreamav.guard import lateral as lateral_mod
from dreamav.guard.lateral import (
    RULE_ADMIN_SHARE_ACCESS,
    RULE_REMOTE_SERVICE_INSTALL,
    RULE_REMOTE_TASK_CREATE,
    RULE_SERVICE_USERDIR,
    LateralConfig,
    LateralEvent,
    LateralMonitor,
    SecurityLogSource,
    admin_share_name,
    is_local_ip,
    parse_event_time,
    parse_wevtutil_xml,
    service_image_path,
    user_writable_path,
)


# ---------------------------------------------------------------- 测试替身
class FakeClock:
    """可推进的单调查询时钟，避免测试等待真实时间。"""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = float(now)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


class FakeSource:
    """假日志源：记录 read 次数，可返回合成事件。"""

    def __init__(self, events=None) -> None:
        self.events = list(events or [])
        self.calls = 0

    def read(self):
        self.calls += 1
        return list(self.events)

    def status(self):
        return {"backend": "fake", "events": len(self.events), "error": ""}


class BrokenSource:
    def read(self):
        raise OSError("日志不可读")


def _monitor(clock: FakeClock, *, config=None, source=None, blocker=None):
    seen: list[dict] = []
    monitor = LateralMonitor(
        {"window_s": 60, **(config or {})},
        seen.append,
        source=source if source is not None else FakeSource(),
        blocker=blocker,
        clock=clock,
    )
    return monitor, seen


def _share(event_id: int = 5140, ip: str = "10.0.0.5", user: str = "alice",
           share: str = r"\\*\C$", record_id: int = 0) -> LateralEvent:
    return LateralEvent(event_id=event_id, log="Security", ip=ip, user=user,
                        share=share, record_id=record_id)


def _service(event_id: int = 7045, service: str = "TestSvc",
             image: str = r"C:\Windows\System32\svchost.exe",
             ip: str = "", user: str = "", record_id: int = 0) -> LateralEvent:
    return LateralEvent(event_id=event_id, log="System" if event_id == 7045 else "Security",
                        service=service, image=image, ip=ip, user=user,
                        record_id=record_id)


def _task(task: str = r"\EvilTask", ip: str = "", user: str = "alice",
          record_id: int = 0) -> LateralEvent:
    return LateralEvent(event_id=4698, log="Security", task=task, ip=ip,
                        user=user, record_id=record_id)


# ---------------------------------------------------------------- XML 片段
def _xml(event_id: int, channel: str, record_id: int, system_time: str,
         data: str, provider: str = "TestProvider") -> str:
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='%s'/>"
        "<EventID Qualifiers='0'>%d</EventID><Version>0</Version><Level>4</Level>"
        "<TimeCreated SystemTime='%s'/><EventRecordID>%d</EventRecordID>"
        "<Correlation/><Execution ProcessID='4' ThreadID='88'/>"
        "<Channel>%s</Channel><Computer>HOST1</Computer></System>"
        "<EventData>%s</EventData></Event>"
        % (provider, event_id, system_time, record_id, channel, data)
    )


_DATA_5140 = (
    "<Data Name='SubjectUserSid'>S-1-5-21-1-2-3-1001</Data>"
    "<Data Name='SubjectUserName'>alice</Data>"
    "<Data Name='SubjectDomainName'>CONTOSO</Data>"
    "<Data Name='SubjectLogonId'>0x123456</Data>"
    "<Data Name='ObjectType'>File</Data>"
    "<Data Name='IpAddress'>10.0.0.5</Data>"
    "<Data Name='IpPort'>49876</Data>"
    "<Data Name='ShareName'>\\\\*\\C$</Data>"
    "<Data Name='ShareLocalPath'>\\??\\C:\\Windows</Data>"
    "<Data Name='AccessMask'>0x1</Data>"
)
_DATA_5145 = (
    "<Data Name='SubjectUserName'>alice</Data>"
    "<Data Name='IpAddress'>10.0.0.5</Data>"
    "<Data Name='ShareName'>\\\\*\\ADMIN$</Data>"
    "<Data Name='RelativeTargetName'>Windows\\System32\\evil.exe</Data>"
)
_DATA_7045 = (
    "<Data Name='ServiceName'>PSEXESVC</Data>"
    "<Data Name='ImagePath'>C:\\Windows\\System32\\PSEXESVC.exe</Data>"
    "<Data Name='ServiceType'>user mode service</Data>"
    "<Data Name='StartType'>demand start</Data>"
    "<Data Name='AccountName'>LocalSystem</Data>"
)
_DATA_7045_CN = (
    "<Data Name='ServiceName'>KernelSvc</Data>"
    "<Data Name='ImagePath'>C:\\Windows\\System32\\drivers\\k.sys</Data>"
    "<Data Name='ServiceType'>内核模式驱动程序</Data>"
)
_DATA_4697 = (
    "<Data Name='SubjectUserName'>bob</Data>"
    "<Data Name='ServiceName'>EvilSvc</Data>"
    "<Data Name='ServiceFileName'>"
    "C:\\Users\\alice\\AppData\\Local\\Temp\\evil.exe</Data>"
    "<Data Name='ServiceType'>0x10</Data>"
)
_DATA_4698 = (
    "<Data Name='SubjectUserName'>alice</Data>"
    "<Data Name='TaskName'>\\EvilTask</Data>"
    "<Data Name='TaskContent'>&lt;Task&gt;&lt;/Task&gt;</Data>"
)

XML_5140 = _xml(5140, "Security", 900001, "2026-12-13T02:00:00.1234567Z", _DATA_5140)
XML_5145 = _xml(5145, "Security", 900002, "2026-12-13T02:00:01.0000000Z", _DATA_5145)
XML_7045 = _xml(7045, "System", 900003, "2026-12-13T02:00:02.0000000Z", _DATA_7045,
                provider="Service Control Manager")
XML_7045_CN = _xml(7045, "System", 900004, "2026-12-13T02:00:03.0000000Z",
                   _DATA_7045_CN, provider="Service Control Manager")
XML_4697 = _xml(4697, "Security", 900005, "2026-12-13T02:00:04.0000000Z", _DATA_4697)
XML_4698 = _xml(4698, "Security", 900006, "2026-12-13T02:00:05.0000000Z", _DATA_4698)


# ---------------------------------------------------------------- XML 解析
def test_parse_5140_fields_and_share_name() -> None:
    events = parse_wevtutil_xml(XML_5140, log="Security")
    assert len(events) == 1
    event = events[0]
    assert event.event_id == 5140
    assert event.log == "Security"
    assert event.record_id == 900001
    assert event.ip == "10.0.0.5"
    assert event.user == "alice"
    assert event.share == r"\\*\C$"
    assert admin_share_name(event.share) == "c$"
    assert event.timestamp == pytest.approx(1797127200.1234567, abs=0.01)
    assert event.fields["SubjectDomainName"] == "CONTOSO"


def test_parse_5145_admin_share() -> None:
    event = parse_wevtutil_xml(XML_5145, log="Security")[0]
    assert event.event_id == 5145
    assert event.user == "alice"
    assert admin_share_name(event.share) == "admin$"
    assert event.fields["RelativeTargetName"].lower().endswith("evil.exe")


def test_parse_7045_system_log_fields() -> None:
    event = parse_wevtutil_xml(XML_7045, log="System")[0]
    assert event.event_id == 7045
    assert event.log == "System"
    assert event.service == "PSEXESVC"
    assert event.image.lower().endswith("psexesvc.exe")
    assert event.user == "LocalSystem"          # 7045 用 AccountName
    assert event.ip == ""
    assert event.is_remote is False
    assert user_writable_path(event.image) is False


def test_parse_4697_uses_servicefilename_as_image() -> None:
    event = parse_wevtutil_xml(XML_4697, log="Security")[0]
    assert event.event_id == 4697
    assert event.service == "EvilSvc"
    assert event.image.lower().endswith("evil.exe")
    assert event.user == "bob"
    assert user_writable_path(event.image) is True


def test_parse_4698_task_name() -> None:
    event = parse_wevtutil_xml(XML_4698, log="Security")[0]
    assert event.event_id == 4698
    assert event.task == r"\EvilTask"
    assert event.user == "alice"


def test_parse_multiple_events_and_xml_declaration() -> None:
    text = "<?xml version='1.0' encoding='UTF-8'?>\n" + XML_5140 + "\n" + XML_4697
    events = parse_wevtutil_xml(text)
    assert [event.event_id for event in events] == [5140, 4697]
    wrapped = "<Events>" + XML_7045 + XML_4698 + "</Events>"
    assert [event.event_id for event in parse_wevtutil_xml(wrapped)] == [7045, 4698]


def test_parse_malformed_xml_returns_empty_without_raising() -> None:
    assert parse_wevtutil_xml("not xml at all") == []
    assert parse_wevtutil_xml(b"") == []
    assert parse_wevtutil_xml("<Event><broken>") == []


def test_parse_event_time_formats() -> None:
    assert parse_event_time("") == 0.0
    assert parse_event_time("2026-12-13T02:00:00Z") == pytest.approx(1797127200.0)
    assert parse_event_time("2026-12-13T10:00:00+08:00") == pytest.approx(1797127200.0)
    assert parse_event_time("bad-time") == 0.0


# ---------------------------------------------------------------- 日志源
def test_source_queries_security_and_system_separately() -> None:
    calls: list[list[str]] = []

    def runner(args):
        calls.append(list(args))
        log = args[2]
        match = re.search(r"EventID=(\d+)", args[3])
        event_id = int(match.group(1)) if match else 0
        if log == "Security" and event_id == 5140:
            return 0, XML_5140, ""
        if log == "System" and event_id == 7045:
            return 0, XML_7045, ""
        return 0, "", ""

    source = SecurityLogSource(runner=runner, count=10)
    events = source.read()
    assert [event.event_id for event in events] == [5140, 7045]
    assert len(calls) == 5
    queried: list[tuple[str, int]] = []
    for args in calls:
        assert "/f:xml" in args and "/rd:true" in args and "/c:10" in args
        match = re.search(r"EventID=(\d+)", args[3])
        assert match is not None
        queried.append((args[2], int(match.group(1))))
    assert set(queried) == {
        ("Security", 5140), ("Security", 5145), ("Security", 4697),
        ("Security", 4698), ("System", 7045),
    }
    status = source.status()
    assert status["events"] == 2
    assert status["errors"] == 0
    assert status["last_read"] > 0


def test_source_access_denied_returns_empty_and_records_error() -> None:
    source = SecurityLogSource(runner=lambda args: (5, "", "拒绝访问。"))
    assert source.read() == []
    status = source.status()
    assert status["errors"] == 5
    assert "拒绝访问" in status["error"]
    assert status["errors_by_query"]


def test_source_runner_exception_is_contained() -> None:
    def runner(args):
        raise PermissionError("denied")

    source = SecurityLogSource(runner=runner)
    assert source.read() == []
    assert "PermissionError" in source.status()["error"]


def test_source_decodes_gbk_wevtutil_output() -> None:
    # 实测中文 Windows 的 wevtutil /f:xml 输出是 cp936 而不是 UTF-8。
    payload = XML_7045_CN.encode("gbk")

    def runner(args):
        if args[2] == "System" and "EventID=7045" in args[3]:
            return 0, payload, b""
        return 0, b"", b""

    events = SecurityLogSource(runner=runner).read()
    assert len(events) == 1
    assert events[0].fields["ServiceType"] == "内核模式驱动程序"


# ---------------------------------------------------------------- 规则 a/b
@pytest.mark.parametrize("service_id", [7045, 4697])
def test_remote_service_install_after_admin_share(service_id: int) -> None:
    clock = FakeClock()
    monitor, seen = _monitor(clock, config={"alert_admin_shares": False})
    assert monitor.handle_event(_share(record_id=1)) == []
    # 真实 7045/4697 通常不带 IpAddress，靠 SubjectUserName/AccountName 关联。
    out = monitor.handle_event(_service(event_id=service_id, record_id=2,
                                        user="alice"))
    assert len(out) == 1
    assert out[0]["rule"] == RULE_REMOTE_SERVICE_INSTALL
    assert out[0]["verdict"] == "critical"
    assert out[0]["ip"] == "10.0.0.5"
    assert out[0]["ip_source"] == "user_correlated"
    assert out[0]["technique"] == "T1021.002"
    assert seen == out


def test_remote_service_install_with_event_ip() -> None:
    monitor, _ = _monitor(FakeClock(), config={"alert_admin_shares": False})
    monitor.handle_event(_share(record_id=1))
    out = monitor.handle_event(_service(record_id=2, ip="10.0.0.5"))
    assert len(out) == 1
    assert out[0]["ip"] == "10.0.0.5"
    assert out[0]["ip_source"] == "event"


def test_remote_task_create_after_admin_share() -> None:
    clock = FakeClock()
    monitor, _ = _monitor(clock, config={"alert_admin_shares": False})
    monitor.handle_event(_share(record_id=1))
    out = monitor.handle_event(_task(record_id=2))
    assert len(out) == 1
    assert out[0]["rule"] == RULE_REMOTE_TASK_CREATE
    assert out[0]["verdict"] == "critical"
    assert out[0]["ip"] == "10.0.0.5"
    assert out[0]["task"] == r"\EvilTask"


def test_service_before_share_does_not_correlate() -> None:
    monitor, _ = _monitor(FakeClock(), config={"alert_admin_shares": False})
    assert monitor.handle_event(_service(user="alice")) == []
    assert monitor.handle_event(_share()) == []


def test_window_expiry_breaks_correlation() -> None:
    clock = FakeClock(1000.0)
    monitor, _ = _monitor(clock, config={"alert_admin_shares": False})
    monitor.handle_event(_share(user="alice", record_id=1))
    clock.advance(60.5)   # 超过 60 秒窗口
    assert monitor.handle_event(_service(user="alice", record_id=2)) == []


def test_share_just_inside_window_correlates() -> None:
    clock = FakeClock(1000.0)
    monitor, _ = _monitor(clock, config={"alert_admin_shares": False})
    monitor.handle_event(_share(user="alice", record_id=1))
    clock.advance(59.0)
    out = monitor.handle_event(_service(user="alice", record_id=2))
    assert len(out) == 1
    assert out[0]["ip_source"] == "user_correlated"


def test_no_ip_correlates_by_subject_user() -> None:
    monitor, _ = _monitor(FakeClock(), config={"alert_admin_shares": False})
    monitor.handle_event(_share(user=r"CONTOSO\alice", record_id=1))
    out = monitor.handle_event(_service(user="alice", record_id=2))
    assert len(out) == 1
    assert out[0]["ip"] == "10.0.0.5"
    assert out[0]["ip_source"] == "user_correlated"
    assert out[0]["correlated_user"] == r"CONTOSO\alice"


def test_unmatched_user_does_not_fabricate_ip() -> None:
    monitor, _ = _monitor(FakeClock(), config={"alert_admin_shares": False})
    monitor.handle_event(_share(user="alice", record_id=1))
    out = monitor.handle_event(_service(user="bob", record_id=2))
    assert out == []


def test_unmatched_user_still_reports_userdir_service() -> None:
    monitor, _ = _monitor(FakeClock(), config={"alert_admin_shares": False})
    monitor.handle_event(_share(user="alice", record_id=1))
    out = monitor.handle_event(_service(
        service="TempSvc", user="bob", record_id=2,
        image=r"C:\Users\public\svc.exe"))
    assert len(out) == 1
    assert out[0]["rule"] == RULE_SERVICE_USERDIR
    assert out[0]["ip"] == ""


# ---------------------------------------------------------------- 规则 c
@pytest.mark.parametrize("path", [
    r"C:\Users\alice\AppData\Local\Temp\evil.exe",
    r"C:\Windows\Temp\evil.exe",
    r"C:\Users\alice\Downloads\evil.exe",
    r"C:\Users\Public\evil.exe",
    r"C:\ProgramData\evil.exe",
])
def test_service_userdir_rule_without_ip(path: str) -> None:
    monitor, _ = _monitor(FakeClock())
    out = monitor.handle_event(_service(service="S", image=path))
    assert len(out) == 1
    assert out[0]["rule"] == RULE_SERVICE_USERDIR
    assert out[0]["verdict"] == "high"
    assert out[0]["ip"] == ""


def test_normal_system_service_image_is_not_userdir() -> None:
    monitor, _ = _monitor(FakeClock())
    assert monitor.handle_event(_service(service="S")) == []


def test_userdir_dedupes_by_service_name_within_window() -> None:
    clock = FakeClock()
    monitor, _ = _monitor(clock)
    image = r"C:\Users\alice\AppData\Local\Temp\evil.exe"
    assert len(monitor.handle_event(_service(service="Evil", image=image))) == 1
    assert monitor.handle_event(_service(service="Evil", image=image)) == []
    assert len(monitor.handle_event(_service(service="Other", image=image))) == 1
    clock.advance(61)
    assert len(monitor.handle_event(_service(service="Evil", image=image))) == 1


# ---------------------------------------------------------------- 规则 d
def test_admin_share_access_is_medium() -> None:
    monitor, _ = _monitor(FakeClock())
    out = monitor.handle_event(_share())
    assert len(out) == 1
    assert out[0]["rule"] == RULE_ADMIN_SHARE_ACCESS
    assert out[0]["verdict"] == "medium"
    assert out[0]["ip"] == "10.0.0.5"
    assert out[0]["path"] == r"\\*\C$"


def test_non_admin_share_is_ignored() -> None:
    monitor, _ = _monitor(FakeClock())
    assert monitor.handle_event(_share(share=r"\\*\Data")) == []


def test_admin_share_alert_can_be_disabled_but_still_correlates() -> None:
    monitor, _ = _monitor(FakeClock(), config={"alert_admin_shares": False})
    assert monitor.handle_event(_share(record_id=1)) == []
    out = monitor.handle_event(_service(record_id=2, user="alice"))
    assert len(out) == 1
    assert out[0]["rule"] == RULE_REMOTE_SERVICE_INSTALL


def test_admin_share_alert_alias_config() -> None:
    config = LateralConfig.from_mapping({"admin_share_alert": False})
    assert config.alert_admin_shares is False


def test_local_share_source_is_not_remote() -> None:
    clock = FakeClock()
    monitor, _ = _monitor(clock)
    assert monitor.handle_event(_share(ip="-", user="alice", record_id=1)) == []
    assert monitor.handle_event(_share(ip="127.0.0.1", user="alice", record_id=2)) == []
    assert monitor.handle_event(_service(user="alice", record_id=3)) == []


def test_allow_ips_suppresses_detection_and_block() -> None:
    calls: list[str] = []
    clock = FakeClock()
    monitor, _ = _monitor(
        clock, config={"allow_ips": ["10.0.0.5"], "block": True},
        blocker=lambda ip: calls.append(ip))
    assert monitor.handle_event(_share(record_id=1)) == []
    assert monitor.handle_event(_service(record_id=2)) == []
    assert calls == []


# ---------------------------------------------------------------- 去重
def test_dedupe_same_rule_and_ip_within_window() -> None:
    clock = FakeClock()
    monitor, _ = _monitor(clock, config={"alert_admin_shares": False})
    monitor.handle_event(_share(record_id=1))
    assert len(monitor.handle_event(_service(record_id=2, user="alice"))) == 1
    monitor.handle_event(_share(record_id=3))
    assert monitor.handle_event(_service(record_id=4, user="alice")) == []
    clock.advance(61)
    monitor.handle_event(_share(record_id=5))
    assert len(monitor.handle_event(_service(record_id=6, user="alice"))) == 1


# ---------------------------------------------------------------- 封禁
def test_blocker_called_once_per_block_window() -> None:
    clock = FakeClock()
    calls: list[str] = []

    def blocker(ip: str):
        calls.append(ip)
        return {"ok": True}

    monitor, _ = _monitor(clock, config={"alert_admin_shares": False, "block": True,
                                         "block_s": 900}, blocker=blocker)
    monitor.handle_event(_share(record_id=1))
    first = monitor.handle_event(_service(record_id=2, user="alice"))
    assert calls == ["10.0.0.5"]
    assert first[0]["blocked"] is True
    assert first[0]["block_status"] == "ok"
    assert monitor.status()["blocked"] == 1
    assert monitor.status()["blocked_ips"][0]["ip"] == "10.0.0.5"

    clock.advance(120)   # 关联窗口过期，但封禁冷却仍在
    monitor.handle_event(_share(record_id=3))
    second = monitor.handle_event(_service(record_id=4, user="alice"))
    assert len(second) == 1
    assert second[0]["block_status"] == "duplicate"
    assert calls == ["10.0.0.5"]

    clock.advance(800)   # 900 秒冷却已过
    monitor.handle_event(_share(record_id=5))
    monitor.handle_event(_service(record_id=6, user="alice"))
    assert calls == ["10.0.0.5", "10.0.0.5"]


def test_blocker_exception_is_reported_not_raised() -> None:
    def blocker(ip: str):
        raise RuntimeError("firewall denied")

    clock = FakeClock()
    monitor, _ = _monitor(clock, config={"alert_admin_shares": False, "block": True},
                          blocker=blocker)
    monitor.handle_event(_share(record_id=1))
    out = monitor.handle_event(_service(record_id=2, user="alice"))
    assert len(out) == 1
    assert out[0]["blocked"] is False
    assert out[0]["block_status"] == "failed"
    assert "firewall denied" in out[0]["block_error"]
    status = monitor.status()
    assert status["block_errors"] == 1
    assert "firewall denied" in status["error"]


def test_block_disabled_does_not_call_blocker() -> None:
    calls: list[str] = []
    monitor, _ = _monitor(FakeClock(), config={"alert_admin_shares": False},
                          blocker=lambda ip: calls.append(ip))
    monitor.handle_event(_share(record_id=1))
    out = monitor.handle_event(_service(record_id=2, user="alice"))
    assert out[0]["blocked"] is False
    assert calls == []


# ---------------------------------------------------------------- poll/状态
def test_poll_reads_dict_events_and_dedupes_records() -> None:
    clock = FakeClock()
    source = FakeSource([
        {"event_id": 7045, "log": "System", "record_id": 502, "timestamp": 2.0,
         "user": "alice", "service": "EvilSvc",
         "image": r"C:\Windows\System32\evil.exe"},
        {"event_id": 5140, "log": "Security", "record_id": 501, "timestamp": 1.0,
         "ip": "10.0.0.7", "user": "alice", "share": r"\\*\ADMIN$"},
    ])
    monitor, _ = _monitor(clock, config={"alert_admin_shares": False}, source=source)
    out = monitor.poll()
    assert [item["rule"] for item in out] == [RULE_REMOTE_SERVICE_INSTALL]
    assert out[0]["ip"] == "10.0.0.7"
    assert source.calls == 1
    assert monitor.poll() == []          # 同一 EventRecordID 不再重复处理
    assert monitor.status()["last_poll"] == clock.now


def test_poll_returns_empty_when_disabled() -> None:
    source = FakeSource([{"event_id": 5140, "record_id": 1, "ip": "10.0.0.5",
                          "share": r"\\*\C$"}])
    monitor, _ = _monitor(FakeClock(), config={"enabled": False}, source=source)
    assert monitor.poll() == []
    assert source.calls == 0
    assert monitor.status()["enabled"] is False


def test_poll_contains_source_exception() -> None:
    monitor, _ = _monitor(FakeClock(), source=BrokenSource())
    assert monitor.poll() == []
    status = monitor.status()
    assert status["errors"] == 1
    assert "日志不可读" in status["error"]
    assert status["source"] == {}


def test_status_counts_events_detections_and_rules() -> None:
    monitor, _ = _monitor(FakeClock())
    monitor.handle_event(_share(record_id=1))
    monitor.handle_event(_service(user="alice", record_id=2))
    status = monitor.status()
    assert status["events"] == 2
    assert status["detections"] == 2
    assert status["by_rule"][RULE_ADMIN_SHARE_ACCESS] == 1
    assert status["by_rule"][RULE_REMOTE_SERVICE_INSTALL] == 1
    assert status["blocked"] == 0
    assert status["errors"] == 0
    assert status["last_event"]["record_id"] == 2
    assert [item["id"] for item in status["rules"]] == [
        RULE_REMOTE_SERVICE_INSTALL, RULE_REMOTE_TASK_CREATE,
        RULE_SERVICE_USERDIR, RULE_ADMIN_SHARE_ACCESS,
    ]


def test_unknown_event_is_only_counted() -> None:
    monitor, _ = _monitor(FakeClock())
    event = LateralEvent(event_id=4624, log="Security", user="alice", ip="10.0.0.5")
    assert monitor.handle_event(event) == []
    assert monitor.status()["events"] == 1


# ---------------------------------------------------------------- 配置/工具
def test_config_defaults_and_attribute_object() -> None:
    config = LateralConfig.from_mapping(None)
    assert config.enabled is True
    assert config.window_s == 60.0
    assert config.block is False
    assert config.block_s == 900.0
    assert config.admin_shares == ("C$", "ADMIN$", "IPC$")
    assert config.alert_admin_shares is True

    other = LateralConfig.from_mapping(SimpleNamespace(
        enabled=False, window_s=10, block=True, block_s=20,
        allow_ips=["10.1.1.1"], admin_shares="C$,ADMIN$"))
    assert other.enabled is False
    assert other.window_s == 10.0
    assert other.block is True
    assert other.block_s == 20.0
    assert other.allow_ips == ("10.1.1.1",)
    assert other.admin_shares == ("C$", "ADMIN$")


def test_is_local_ip_helpers() -> None:
    assert is_local_ip("")
    assert is_local_ip("-")
    assert is_local_ip("127.0.0.1")
    assert is_local_ip("::1")
    assert is_local_ip("localhost")
    assert is_local_ip("[::1]")
    assert not is_local_ip("10.0.0.5")
    assert not is_local_ip("2001:db8::1")


def test_service_image_path_extraction() -> None:
    assert service_image_path(
        r'"C:\Program Files\App\svc.exe" -k netsvcs') == r"C:\Program Files\App\svc.exe"
    assert service_image_path(
        r"C:\Windows\system32\svchost.exe -k netsvcs") == \
        r"C:\Windows\system32\svchost.exe"
    assert service_image_path(
        r"\??\C:\Windows\System32\drivers\x.sys") == \
        r"C:\Windows\System32\drivers\x.sys"
    assert service_image_path("") == ""
    assert user_writable_path(
        r'"C:\Users\alice\AppData\Local\Temp\evil.exe" --silent') is True
    assert user_writable_path(r"C:\Program Files\App\svc.exe") is False


def test_admin_share_name_normalization() -> None:
    assert admin_share_name(r"\\*\C$") == "c$"
    assert admin_share_name(r"\\*\ADMIN$") == "admin$"
    assert admin_share_name(r"\\*\IPC$") == "ipc$"
    assert admin_share_name("C$/") == "c$"
    assert admin_share_name("") == ""


def test_monitor_never_raises_on_garbage_event() -> None:
    monitor, _ = _monitor(FakeClock())
    assert monitor.handle_event(None) == []
    assert monitor.handle_event({}) == []
    assert monitor.handle_event({"event_id": "5140"}) == []
    assert monitor.handle_event([1, 2, 3]) == []
    # 假日志源返回非法数据也不能崩
    source = FakeSource([object()])
    monitor2, _ = _monitor(FakeClock(), source=source)
    assert monitor2.poll() == []


def test_module_constants_cover_expected_ids() -> None:
    assert lateral_mod.SHARE_EVENT_IDS == frozenset({5140, 5145})
    assert lateral_mod.SERVICE_EVENT_IDS == frozenset({4697, 7045})
    assert lateral_mod.TASK_EVENT_IDS == frozenset({4698})

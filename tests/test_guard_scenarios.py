"""多阶段主动防御场景（System Watcher 式跨源行为链）测试。"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from dreamav.guard import core as core_mod
from dreamav.guard.core import Guard
from dreamav.guard.correlator import (
    SCENARIO_RULES,
    BehaviorCorrelator,
    CorrelationHit,
)
from dreamav.guard.trust import LEVEL_UNTRUSTED, CallerTrust


class _Clock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _correlator(clock: _Clock | None = None) -> tuple[BehaviorCorrelator, list[CorrelationHit]]:
    hits: list[CorrelationHit] = []
    correlator = BehaviorCorrelator(hits.append, clock=clock or _Clock())
    return correlator, hits


def test_scenario_rules_are_complete_and_documented() -> None:
    assert len(SCENARIO_RULES) >= 6
    ids = [rule.rule_id for rule in SCENARIO_RULES]
    assert len(ids) == len(set(ids))
    assert all(rule.rule_id.startswith("scenario.") for rule in SCENARIO_RULES)
    assert all(len(rule.stages) >= 2 for rule in SCENARIO_RULES)
    assert all(rule.description for rule in SCENARIO_RULES)


def test_ransomware_chain_requires_prep_and_evidence() -> None:
    correlator, hits = _correlator()
    # 只有批量改写证据，没有恢复/备份破坏前置行为：不升级为场景。
    assert correlator.observe_signal(
        "ransomware", "ransomware.burst", path=r"C:\Users\x\Documents",
        detail="短时间 30 个数据文件被改写") is False
    assert hits == []

    # 另一个独立场景：只有破坏卷影命令，没有批量加密/诱饵证据：仍不升级。
    prep_only, prep_hits = _correlator()
    assert prep_only.observe_signal(
        "command", "cmd.vssadmin_shadow_delete", pid=424,
        exe=r"C:\Users\x\AppData\Local\Temp\dropper.exe",
        name="dropper.exe", detail="vssadmin 删除卷影副本") is False
    assert prep_hits == []

    # 同窗口出现诱饵触发：升级为勒索攻击链，并携带可处置调用方。
    assert correlator.observe_signal(
        "command", "cmd.vssadmin_shadow_delete", pid=424,
        exe=r"C:\Users\x\AppData\Local\Temp\dropper.exe",
        name="dropper.exe", detail="vssadmin 删除卷影副本") is True
    assert len(hits) == 1
    hit = hits[0]
    assert hit.rule_id == "scenario.ransomware_chain"
    assert hit.severity == "critical"
    assert hit.caller_pid == 424
    assert hit.caller_path.endswith("dropper.exe")
    assert hit.source == "scenarios"
    assert hit.steps == ("command:cmd.vssadmin_shadow_delete", "ransomware:ransomware.burst")
    status = correlator.status()
    assert status["scenario_detections"] == 1
    assert status["scenario_hits"]["scenario.ransomware_chain"] == 1
    assert status["scenario_rules"] == len(SCENARIO_RULES)


def test_credential_chain_requires_two_distinct_signals() -> None:
    correlator, hits = _correlator()
    first = dict(pid=11, exe=r"C:\Temp\dump.exe", name="dump.exe", detail="LSASS 读取")
    assert correlator.observe_signal("correlation", "corr.lsass_access", **first) is False
    # 同一信号重复不能填满第二个 distinct 阶段。
    assert correlator.observe_signal("correlation", "corr.lsass_access", **first) is False
    assert hits == []
    assert correlator.observe_signal(
        "command", "cmd.credential_hive_dump", pid=22, exe=r"C:\Temp\dump.exe",
        name="dump.exe", detail="reg save 导出 SAM/SECURITY") is True
    assert [hit.rule_id for hit in hits] == ["scenario.credential_theft_chain"]
    assert hits[0].severity == "critical"
    assert hits[0].technique == "T1003"


def test_defense_evasion_requires_two_distinct_sabotage_actions() -> None:
    correlator, hits = _correlator()
    assert correlator.observe_signal(
        "command", "cmd.defender_disable", pid=1, exe=r"C:\Temp\a.exe",
        detail="关闭实时防护") is False
    assert correlator.observe_signal(
        "command", "cmd.defender_disable", pid=2, exe=r"C:\Temp\b.exe",
        detail="再次关闭实时防护") is False
    assert hits == []
    assert correlator.observe_signal(
        "command", "cmd.firewall_off", pid=3, exe=r"C:\Temp\c.exe",
        detail="关闭防火墙") is True
    assert hits[0].rule_id == "scenario.defense_evasion_chain"
    assert hits[0].severity == "critical"


def test_scenario_window_expiry_breaks_chain() -> None:
    clock = _Clock(1000.0)
    correlator, hits = _correlator(clock)
    assert correlator.observe_signal(
        "command", "cmd.defender_disable", pid=1, detail="关闭 Defender") is False
    clock.now += 120.0  # 超过 defense_evasion 的 90s 窗口
    assert correlator.observe_signal(
        "command", "cmd.firewall_off", pid=2, detail="关闭防火墙") is False
    assert hits == []


def test_persistence_payload_and_download_execution_chains() -> None:
    correlator, hits = _correlator()
    assert correlator.observe_signal(
        "persistence", "service", exe=r"C:\Temp\svc.exe",
        detail="新增服务：evil → C:\\Temp\\svc.exe") is False
    assert correlator.observe_signal(
        "file", "malicious", path=r"C:\Temp\svc.exe",
        detail="process 扫描判恶意") is True
    assert [hit.rule_id for hit in hits] == ["scenario.persistence_payload_chain"]
    assert hits[0].severity == "high"
    assert hits[0].caller_path.endswith("svc.exe")

    correlator2, hits2 = _correlator()
    assert correlator2.observe_signal(
        "command", "cmd.curl_download", pid=77, exe=r"C:\Windows\System32\curl.exe",
        name="curl.exe", detail="curl 下载到临时目录") is False
    # 只有下载命令本身不会触发下载执行链。
    assert hits2 == []
    assert correlator2.observe_signal(
        "behavior", "behavior.office_shell", pid=78, exe=r"C:\Windows\System32\powershell.exe",
        name="powershell.exe", detail="WINWORD.EXE → powershell.exe") is True
    assert [hit.rule_id for hit in hits2] == ["scenario.download_execution_chain"]
    assert hits2[0].technique == "T1204"


def test_lateral_movement_chain_is_scoped_by_source_ip() -> None:
    correlator, hits = _correlator()
    assert correlator.observe_signal(
        "bruteforce", "bruteforce.detected", remote="10.0.0.5",
        detail="RDP 暴破 20 次") is False
    # 不同来源 IP 的事件不能拼接。
    assert correlator.observe_signal(
        "lateral", "lateral.remote_service_install", remote="10.0.0.6",
        detail="远程服务安装") is False
    assert hits == []
    assert correlator.observe_signal(
        "lateral", "lateral.remote_service_install", remote="10.0.0.5",
        detail="远程服务安装") is True
    assert hits[0].rule_id == "scenario.lateral_movement_chain"
    assert hits[0].severity == "critical"
    assert "10.0.0.5" in hits[0].detail


def test_scenario_dedupe_suppresses_repeat_then_allows_after_cooldown() -> None:
    clock = _Clock(1000.0)
    correlator, hits = _correlator(clock)

    def trigger() -> None:
        correlator.observe_signal("command", "cmd.defender_disable", pid=1, detail="关闭 Defender")
        correlator.observe_signal("command", "cmd.wevtutil_clear", pid=2, detail="清空日志")

    trigger()
    assert len(hits) == 1
    trigger()
    assert len(hits) == 1
    assert correlator.status()["scenario_suppressed"] >= 1
    clock.now += 200.0  # 超过 scenario_dedupe_window=180
    trigger()
    assert len(hits) == 2


def test_exploit_execution_chain_combines_behavior_and_amsi() -> None:
    correlator, hits = _correlator()
    assert correlator.observe_signal(
        "behavior", "behavior.office_shell", pid=555,
        exe=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        name="powershell.exe",
        detail="WINWORD.EXE → powershell.exe：Office 进程启动命令行/脚本宿主") is False
    assert correlator.observe_signal(
        "amsi", "detected", name="invoice.ps1",
        detail="AMSI 脚本检测阻断：AMSI 脚本高危行为链：ps_amsi_bypass") is True
    assert len(hits) == 1
    hit = hits[0]
    assert hit.rule_id == "scenario.exploit_execution_chain"
    assert hit.severity == "critical"
    assert hit.caller_pid == 555
    assert hit.caller_name == "powershell.exe"
    assert hit.technique == "T1204"


def test_guard_accepts_cross_layer_wesp_signal_into_scenario(tmp_path: Path) -> None:
    guard = _guard(tmp_path)
    try:
        assert guard.observe_external_signal(
            "wesp", "wesp.reg.service_imagepath",
            path=r"C:\Temp\evil svc", detail="WESP 服务配置写入") is False
        assert guard.observe_external_signal(
            "file", "malicious", path=r"C:\Temp\evil.exe",
            detail="process 扫描判恶意") is True
        assert any(event.get("correlation") == "scenario.persistence_payload_chain"
                   and event.get("source") == "scenarios"
                   for event in guard.events())
    finally:
        guard.stop()


def test_new_wesp_process_rules_feed_guard_scenarios() -> None:
    actor = dict(pid=808, exe=r"C:\Users\x\AppData\Local\Temp\dropper.exe",
                 name="dropper.exe")
    # 磁盘破坏/BitLocker/日志篡改进入勒索与防御规避场景
    correlate, hits = _correlator()
    assert correlate.observe_signal(
        "wesp", "wesp.process.disk_or_volume_wipe",
        detail="diskpart 脚本清盘", **actor) is False
    assert correlate.observe_signal(
        "ransomware", "ransomware.burst", path=r"C:\Users\x\Documents",
        detail="短时间大量文件改写") is True
    assert hits[-1].rule_id == "scenario.ransomware_chain"

    correlate, hits = _correlator()
    assert correlate.observe_signal(
        "wesp", "wesp.process.eventlog_tamper",
        detail="wevtutil 停用 Security 通道", **actor) is False
    assert correlate.observe_signal(
        "wesp", "wesp.process.recovery_or_defender_tamper",
        detail="Set-MpPreference 关闭实时防护", **actor) is True
    assert hits[-1].rule_id == "scenario.defense_evasion_chain"

    # 本地账户/口令策略篡改 + 恶意载荷进入持久化投放场景
    correlate, hits = _correlator()
    assert correlate.observe_signal(
        "wesp", "wesp.process.password_policy_tamper",
        detail="net accounts /minpwlen:0", **actor) is False
    assert correlate.observe_signal(
        "file", "malicious", path=r"C:\Users\x\AppData\Local\Temp\payload.exe",
        detail="扫描判恶意") is True
    assert hits[-1].rule_id == "scenario.persistence_payload_chain"


def test_wfp_kernel_block_signals_feed_network_and_lateral_scenarios() -> None:
    actor = dict(pid=909, exe=r"C:\Users\x\AppData\Local\Temp\dropper.exe",
                 name="dropper.exe")
    correlate, hits = _correlator()
    assert correlate.observe_signal(
        "network", "network.wfp_outbound_blocked", remote="203.0.113.9",
        detail="DreamAVWfp 内核阻断出站 TCP 443", **actor) is False
    assert correlate.observe_signal(
        "file", "malicious", path=r"C:\Users\x\AppData\Local\Temp\dropper.exe",
        detail="扫描判恶意") is True
    assert hits[-1].rule_id == "scenario.network_c2_chain"

    correlate, hits = _correlator()
    assert correlate.observe_signal(
        "bruteforce", "bruteforce.detected", remote="198.51.100.7",
        detail="短时间失败登录") is False
    assert correlate.observe_signal(
        "network", "network.wfp_inbound_blocked", remote="198.51.100.7",
        detail="DreamAVWfp 内核阻断入站") is True
    assert hits[-1].rule_id == "scenario.lateral_movement_chain"


def _guard(tmp_path: Path, **options) -> Guard:
    return Guard({
        "mode": "monitor", "file": False, "autostart": False, "process": False,
        "registry": False, "services": False, "tasks": False, "browser": False,
        "self_protection": False, **options,
    }, engine_factory=lambda: None, data_dir=tmp_path / "data")


def test_guard_feeds_lateral_and_bruteforce_into_scenario(tmp_path: Path) -> None:
    guard = _guard(tmp_path)
    try:
        guard._on_bruteforce_event({
            "ip": "10.9.8.7", "severity": "high", "detail": "RDP 暴破",
            "rule": "bruteforce.detected"})
        guard._on_lateral_event({
            "ip": "10.9.8.7", "verdict": "high", "rule": "lateral.remote_service_install",
            "detail": "检测到远程服务安装"})
        events = guard.events()
        assert any(event.get("correlation") == "scenario.lateral_movement_chain"
                   and event.get("source") == "scenarios" for event in events)
        status = guard.status()
        assert status["correlation"]["scenario_detections"] >= 1
        assert status["correlation"]["scenario_hits"].get("scenario.lateral_movement_chain") == 1
    finally:
        guard.stop()


def test_guard_feeds_ransomware_burst_and_command_into_scenario(tmp_path: Path) -> None:
    guard = _guard(tmp_path, ransomware_threshold=3, ransomware_window=10,
                   ransomware_cooldown=60)
    docs = tmp_path / "docs"
    docs.mkdir()
    try:
        guard._correlator.observe_signal(
            "command", "cmd.vssadmin_shadow_delete", pid=4242,
            exe=r"C:\Users\x\AppData\Local\Temp\dropper.exe",
            name="dropper.exe", detail="vssadmin 删除卷影副本")
        for index in range(6):
            guard._observe_file_burst(str(docs / f"doc{index}.docx"), str(docs))
        events = guard.events()
        assert any(event.get("correlation") == "scenario.ransomware_chain"
                   for event in events)
        assert any(event.get("rule") == "ransomware.burst" for event in events)
    finally:
        guard.stop()


def test_guard_scenario_action_config_and_status(tmp_path: Path) -> None:
    guard = _guard(tmp_path, scenario_action="terminate")
    try:
        assert guard.scenario_action == "terminate"
        assert guard.status()["scenario_action"] == "terminate"
    finally:
        guard.stop()
    bad = _guard(tmp_path / "bad", scenario_action="delete-everything")
    try:
        assert bad.scenario_action == "alert"
    finally:
        bad.stop()


def test_scenario_hit_blocks_untrusted_path_via_r0_even_without_pid(tmp_path, monkeypatch) -> None:
    class FakeR0:
        def __init__(self) -> None:
            self.added: list[str] = []
            self.mode = ""
            self.closed = False

        def add_process(self, path: str) -> None:
            self.added.append(path)

        def set_mode(self, mode: str) -> None:
            self.mode = mode

        def close(self) -> None:
            self.closed = True

    exe = r"C:\Users\x\AppData\Local\Temp\dropper.exe"
    fake_r0 = FakeR0()
    monkeypatch.setattr(core_mod, "evaluate_caller", lambda _exe: CallerTrust(
        path=exe, level=LEVEL_UNTRUSTED, reason="用户可写目录未签名程序",
        signature="unsigned", in_windows=False))
    guard = Guard({"mode": "protect", "r0_block": True,
                   "file": False, "process": False, "autostart": False,
                   "registry": False, "services": False, "tasks": False,
                   "browser": False, "self_protection": False},
                  engine_factory=lambda: None, data_dir=tmp_path)
    guard._r0_client = fake_r0
    try:
        hit = CorrelationHit(
            "scenario.ransomware_chain", "勒索软件攻击链", "critical", 98.0,
            "T1486", "破坏恢复环境 → 批量改写", caller_pid=0, target_pid=0,
            caller_name="dropper.exe", caller_path=exe, source="scenarios")
        guard._on_correlation(hit)
        assert fake_r0.added == [exe]
    finally:
        guard._r0_client = None
        guard.stop()


def test_scenario_action_terminates_untrusted_caller(tmp_path, monkeypatch) -> None:
    class FakeProcess:
        def __init__(self) -> None:
            self.terminated = False

        def exe(self) -> str:
            return r"C:\Users\x\AppData\Local\Temp\dropper.exe"

        def create_time(self) -> float:
            return 100.0

        def terminate(self) -> None:
            self.terminated = True

        def suspend(self) -> None:
            raise AssertionError("应按 scenario_action=terminate 结束进程")

    proc = FakeProcess()
    monkeypatch.setattr(core_mod, "psutil", SimpleNamespace(Process=lambda _pid: proc))
    monkeypatch.setattr(core_mod, "evaluate_caller", lambda _exe: CallerTrust(
        path=proc.exe(), level=LEVEL_UNTRUSTED, reason="用户可写目录未签名程序",
        signature="unsigned", in_windows=False))
    guard = Guard({"mode": "protect", "behavior_action": "alert",
                   "scenario_action": "terminate", "r0_block": False,
                   "file": False, "process": False, "autostart": False,
                   "registry": False, "services": False, "tasks": False,
                   "browser": False, "self_protection": False},
                  engine_factory=lambda: None, data_dir=tmp_path)
    try:
        hit = CorrelationHit(
            "scenario.ransomware_chain", "勒索软件攻击链", "critical", 98.0,
            "T1486", "破坏恢复环境 → 批量改写", caller_pid=4242,
            caller_create_time="1970-01-01T00:01:40Z", caller_path=proc.exe(),
            source="scenarios")
        guard._on_correlation(hit)
        assert proc.terminated is True
        assert any(event.get("action") == "terminated"
                   and event.get("correlation") == "scenario.ransomware_chain"
                   for event in guard.events())
    finally:
        guard.stop()
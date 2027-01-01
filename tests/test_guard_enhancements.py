"""原创主动防御增强模块测试：HVM 双视图、策略快照、事件治理、可逆处置等。"""
from __future__ import annotations

import hashlib
import struct
import threading
import time
from pathlib import Path
from typing import Any

from dreamav.guard import memory_protect
from dreamav.guard.behavior_graph import BehaviorGraph
from dreamav.guard.containment import ContainmentLedger
from dreamav.guard.core import Guard
from dreamav.guard.decision_lease import DecisionLeaseCache
from dreamav.guard.driver_passport import DriverPassport, PassportPolicy
from dreamav.guard.event_budget import BudgetPolicy, EventBudget
from dreamav.guard.evidence_confirm import EvidenceConfirmation
from dreamav.guard.hvm_recheck import (
    DualViewHvmRechecker,
    HvmRecheckPolicy,
    classify_finding,
    parse_pe_header,
)
from dreamav.guard.policy_snapshot import (
    PolicySnapshotStore,
    compile_policy_snapshot,
    diff_snapshots,
)
from dreamav.guard.self_attest import SelfProtectionAttestor


def _minimal_pe() -> bytes:
    data = bytearray(512)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 2, 1700000000, 0, 0, 0xF0, 0x22)
    opt = 0x80 + 24
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 56, 0x12000)
    return bytes(data)


def _finding(**overrides: Any) -> dict[str, Any]:
    base = {
        "pid": 4321, "address": 0x20000000, "size": 0x1000,
        "protection": 0x40, "mem_type": 0x20000,
        "signature": "MZ/PE in private executable memory",
        "signature_bits": "mz", "confidence": "high", "confidence_score": 0.9,
        "note": "private executable", "backend": "kernel",
    }
    base.update(overrides)
    return base


def test_parse_pe_header_and_hidden_pe_confirmed(tmp_path: Path) -> None:
    pe = _minimal_pe()
    parsed = parse_pe_header(pe)
    assert parsed["valid_pe"] is True
    assert parsed["valid_mz"] is True
    assert parsed["size_of_image"] == 0x12000
    exe = tmp_path / "host.exe"
    exe.write_bytes(pe)
    result = classify_finding(
        _finding(pid=4321), memory_head=pe, modules=[],
        process={"pid": 4321, "name": "host.exe", "exe": str(exe)},
        disk={"exists": True, "size": len(pe)},
    )
    assert result["outcome"] == "confirmed_hidden_pe"
    assert result["verdict"] == "confirmed"
    assert result["confidence"] == "high"
    assert result["confidence_score"] >= 0.96
    assert result["memory_view"]["valid_pe"] is True
    assert result["module_view"]["module_backed"] is False


def test_hvm_module_overlap_downgrades_to_benign(tmp_path: Path) -> None:
    pe = _minimal_pe()
    exe = tmp_path / "host.exe"
    exe.write_bytes(pe)
    result = classify_finding(
        _finding(address=0x10000000),
        memory_head=pe,
        modules=[{"base": 0x10000000, "size": 0x20000, "path": str(exe)}],
        process={"pid": 4321, "name": "host.exe", "exe": str(exe)},
        disk={"exists": True, "size": len(pe)},
    )
    assert result["outcome"] == "module_backed_runtime"
    assert result["verdict"] == "benign"
    assert result["confidence"] == "low"
    assert result["module_view"]["module_backed"] is True


def test_hvm_low_confidence_clue_dynamic_host_vs_normal(tmp_path: Path) -> None:
    exe = tmp_path / "runtime.exe"
    exe.write_bytes(b"MZ" + b"\x00" * 64)
    low = _finding(signature="shellcode marker strings", signature_bits="",
                   confidence="low", confidence_score=0.25)
    dynamic = classify_finding(
        low, modules=[], process={"pid": 1, "name": "node.exe", "exe": str(exe)},
        disk={"exists": True, "size": 66})
    assert dynamic["outcome"] == "benign_runtime_clue"
    assert dynamic["verdict"] == "benign"
    normal = classify_finding(
        low, modules=[], process={"pid": 2, "name": "notepad.exe", "exe": str(exe)},
        disk={"exists": True, "size": 66})
    assert normal["outcome"] == "probable_hidden_code"
    assert normal["confidence"] == "medium"


def test_hvm_inconclusive_preserves_high_confidence() -> None:
    result = classify_finding(
        _finding(), memory_head=b"", modules=[],
        process={"pid": 9, "name": "unknown.exe", "exe": "C:\\missing\\unknown.exe"},
        disk={"exists": False})
    assert result["outcome"] == "probable_hidden_pe"
    assert result["confidence"] == "high"
    assert result["confidence_score"] >= 0.9


def test_hvm_rechecker_lease_reuse_and_batch_downgrade(tmp_path: Path) -> None:
    pe = _minimal_pe()
    exe = tmp_path / "a.exe"
    exe.write_bytes(pe)
    module_calls: list[int] = []
    read_calls: list[int] = []

    def module_lister(pid: int, _exe: str) -> list[dict[str, Any]]:
        module_calls.append(pid)
        return [{"base": 0x20000000, "size": 0x2000, "path": str(exe)}]

    def reader(pid: int, _addr: int, _size: int, _limit: int) -> bytes:
        read_calls.append(pid)
        return pe

    clock = [1000.0]
    rechecker = DualViewHvmRechecker(
        HvmRecheckPolicy(enabled=True, allow_user_read=True, ttl_s=20.0),
        module_lister=module_lister, memory_reader=reader,
        file_probe=lambda path: {"exists": path == str(exe), "size": len(pe)},
        clock=lambda: clock[0],
    )
    finding = _finding(pid=777, address=0x20000000)
    first = rechecker.recheck(finding, process={"pid": 777, "name": "a.exe", "exe": str(exe)})
    assert first["outcome"] == "module_backed_runtime"
    assert first["from_lease"] is False
    assert read_calls == [777]
    second = rechecker.recheck(finding, process={"pid": 777, "name": "a.exe", "exe": str(exe)})
    assert second["from_lease"] is True
    assert second["outcome"] == "module_backed_runtime"
    assert read_calls == [777]  # lease 命中不重复读取
    batch = rechecker.recheck_batch([finding], process_meta={777: {
        "pid": 777, "name": "a.exe", "exe": str(exe)}})
    item = batch["findings"][0]
    assert item["hvm_downgraded"] is True
    assert item["confidence"] == "low"
    assert batch["summary"]["verdict"] == "clue"
    status = rechecker.status()
    assert status["lease_hits"] >= 1
    assert status["checked"] >= 1


def test_hvm_disabled_returns_disabled() -> None:
    rechecker = DualViewHvmRechecker(HvmRecheckPolicy(enabled=False))
    result = rechecker.recheck(_finding())
    assert result["enabled"] is False
    assert result["outcome"] == "disabled"


def test_memory_monitor_uses_hvm_recheck_and_reports_status() -> None:
    exe = Path("C:/Windows/System32/notepad.exe")
    pe = _minimal_pe()

    def modules(_pid: int, _exe: str) -> list[dict[str, Any]]:
        return [{"base": 0x20000000, "size": 0x2000, "path": str(exe)}]

    rechecker = DualViewHvmRechecker(
        HvmRecheckPolicy(enabled=True, allow_user_read=True),
        module_lister=modules, memory_reader=lambda *_: pe,
        file_probe=lambda path: {"exists": True, "size": len(pe)},
    )
    received: list[dict[str, Any]] = []

    def scan_fn(**_kwargs: Any) -> dict[str, Any]:
        return {"ok": True, "findings": [_finding(pid=888, name="notepad.exe", path=str(exe))],
                "backend": "kernel"}

    monitor = memory_protect.MemoryProtectionMonitor(
        memory_protect.MemoryPolicy(enabled=True, sensitivity="medium", hvm_recheck=True),
        lambda item, _result: received.append(item),
        threading.Event(), scan_fn=scan_fn, hvm_rechecker=rechecker)
    result = monitor.scan_once()
    assert result["ok"] is True
    assert received and received[0]["hvm_recheck"]["outcome"] == "module_backed_runtime"
    assert received[0]["confidence"] == "low"
    status = monitor.status()
    assert status["hvm_recheck"]["enabled"] is True
    assert status["hvm_recheck"]["checked"] == 1
    assert status["hvm_recheck"]["last_summary"]["verdict"] == "clue"


def test_memory_policy_hvm_settings_roundtrip() -> None:
    policy = memory_protect.MemoryPolicy.from_settings({
        "memory_protection": True, "memory_hvm_recheck": False, "memory_hvm_user_read": False})
    assert policy.hvm_recheck is False
    assert policy.hvm_user_read is False
    assert policy.to_dict()["hvm_recheck_enabled"] is False


def test_policy_snapshot_compile_diff_rollback() -> None:
    rules = [
        {"id": "r1", "label": "one", "severity": "high", "verdict": "malicious"},
        {"id": "r2", "label": "two", "severity": "low", "verdict": "suspicious"},
    ]
    snap1 = compile_policy_snapshot(wesp_rules=rules, guard_rules=[],
                                    protected=[{"id": "p1", "path": "C:\\a"}],
                                    adaptive_policy={"threshold": 80})
    snap2 = compile_policy_snapshot(wesp_rules=rules + [
        {"id": "r3", "label": "three", "severity": "critical"}],
        guard_rules=[], protected=[{"id": "p1", "path": "C:\\a"}],
        adaptive_policy={"threshold": 70})
    assert snap1["snapshot_hash"] != snap2["snapshot_hash"]
    diff = diff_snapshots(snap1, snap2)
    assert diff["changed"] is True
    assert "r3" in diff["sections"]["wesp"]["added"]
    assert diff["sections"]["adaptive"]["changed"]
    store = PolicySnapshotStore()
    first = store.update(snap1)
    assert first["changed"] is True
    assert store.update(snap1)["same"] is True
    second = store.update(snap2)
    assert second["changed"] is True
    assert store.current_hash() == snap2["snapshot_hash"]
    rolled = store.rollback()
    assert rolled["ok"] is True
    assert store.current_hash() == snap1["snapshot_hash"]
    assert store.status()["rollbacks"] == 1


def test_event_budget_dedupes_and_keeps_critical() -> None:
    budget = EventBudget(BudgetPolicy(window_s=60.0))
    t = [100.0]
    event = {"kind": "file", "action": "observed", "verdict": "suspicious",
             "severity": "medium", "path": "C:\\x.exe", "pid": 100, "name": "a.exe"}
    first = budget.observe(event, now=100.0)
    second = budget.observe(event, now=101.0)
    third = budget.observe(event, now=102.0)
    assert first["kept"] is True and first["duplicate"] is False
    assert second["duplicate"] is True and third["count"] == 3
    assert budget.status()["suppressed"] == 2
    critical = {**event, "verdict": "malicious", "severity": "critical"}
    kept = budget.observe(critical, now=103.0)
    assert kept["kept"] is True and kept["critical"] is True
    # 窗口结束后重新保留
    reset = budget.observe(event, now=300.0)
    assert reset["kept"] is True and reset["count"] == 1
    assert budget.evidence(5)


def test_behavior_graph_ingest_and_explain() -> None:
    graph = BehaviorGraph(clock=lambda: 50.0)
    env = {"pid": 1234, "name": "evil.exe", "exe": "C:\\Temp\\evil.exe"}
    graph.ingest({"kind": "file", "action": "observed", "path": "C:\\Temp\\drop.exe",
                  "verdict": "suspicious", "rule": "file.drop", **env}, now=50.0)
    graph.ingest({"kind": "registry", "action": "tamper", "path": "HKCU\\Software\\Run\\x",
                  "verdict": "malicious", "rule": "reg.run", **env}, now=51.0)
    graph.ingest({"kind": "network", "action": "connection", "path": "1.2.3.4:443",
                  "verdict": "suspicious", "rule": "net.c2", **env}, now=52.0)
    explained = graph.explain("evil.exe")
    assert len(explained["edges"]) >= 3
    relations = {edge["relation"] for edge in explained["edges"]}
    assert "file:observed" in relations
    assert "registry:tamper" in relations
    assert "network:connection" in relations
    status = graph.status()
    assert status["nodes"] >= 4 and status["edges"] == 3


def test_evidence_confirmation_confirms_and_weakens(tmp_path: Path) -> None:
    exe = tmp_path / "C\\Temp\\bad.exe"
    confirm = EvidenceConfirmation(exists_fn=lambda p: True)
    strong = confirm.confirm({
        "kind": "file", "action": "blocked", "verdict": "suspicious",
        "severity": "high", "path": "C:\\Users\\a\\AppData\\Temp\\x.exe",
        "pid": 4321, "name": "x.exe", "rule": "file.drop",
        "target_process": "lsass.exe", "score": 0.9,
    }, budget_count=3)
    assert strong["level"] == "confirmed"
    assert strong["delta"] > 0
    weak = confirm.confirm({
        "kind": "file", "action": "observed", "verdict": "suspicious",
        "severity": "low", "path": "", "pid": 0, "name": "",
    }, budget_count=1)
    assert weak["level"] == "weakened"
    assert weak["delta"] < 0
    status = confirm.status()
    assert status["checked"] == 2 and status["confirmed"] == 1 and status["weakened"] == 1


def test_driver_passport_identity_cache_and_block(tmp_path: Path) -> None:
    driver = tmp_path / "bad.sys"
    driver.write_bytes(b"MZ" + b"x" * 512)
    calls: list[str] = []

    def trust(path: str) -> dict[str, Any]:
        calls.append(path)
        return {"level": "untrusted", "reason": "unsigned"}

    passport = DriverPassport(policy=PassportPolicy(ttl_s=60.0), trust_evaluator=trust,
                              blocked_names={"known-bad.sys"})
    clock = [100.0]
    passport._clock = lambda: clock[0]
    passport._lease._clock = lambda: clock[0]
    first = passport.check(str(driver))
    assert first["verdict"] == "block"
    assert first["cached"] is False
    assert first["file_identity"]["exists"] is True
    second = passport.check(str(driver))
    assert second["cached"] is True
    assert len(calls) == 1
    # 文件内容变化导致身份摘要变化，旧缓存失效
    driver.write_bytes(b"MZ" + b"y" * 1024)
    third = passport.check(str(driver))
    assert third["cached"] is False
    assert third["identity_hash"] != first["identity_hash"]
    # 显式允许名单优先
    allowed = DriverPassport(trust_evaluator=lambda p: {"level": "unknown"},
                             allowed_names={driver.name.lower()})
    assert allowed.check(str(driver))["verdict"] == "allow"
    # 文件哈希封禁
    digest = hashlib.sha256(driver.read_bytes()).hexdigest()
    hashed = DriverPassport(trust_evaluator=lambda p: {"level": "system"},
                            blocked_hashes={digest})
    blocked = hashed.check(str(driver))
    assert blocked["verdict"] == "block"
    assert blocked["sha256"] == digest


def test_decision_lease_expiry_snapshot_and_actor_invalidation() -> None:
    now = [10.0]
    cache = DecisionLeaseCache(ttl_s=5.0, clock=lambda: now[0])
    lease = cache.issue("actorA", "target1", "allow", "allow",
                        snapshot_hash="snap1", ttl_s=5.0)
    assert lease.verdict == "allow"
    assert cache.lookup("actorA", "target1", "allow", snapshot_hash="snap1") is not None
    assert cache.lookup("actorA", "target1", "allow", snapshot_hash="snap2") is None
    now[0] = 20.0
    assert cache.lookup("actorA", "target1", "allow") is None
    cache.issue("actorA", "t2", "block", "block")
    cache.issue("actorB", "t2", "block", "block")
    assert cache.invalidate_actor("actorA") == 1
    status = cache.status()
    assert status["hits"] == 1 and status["misses"] >= 2 and status["active"] == 1


def test_self_attestation_chain_and_degrade() -> None:
    state = {"enabled": True, "paths": 3}
    attestor = SelfProtectionAttestor(lambda: dict(state), interval_s=5.0)
    first = attestor.attest(now=100.0, force=True)
    assert first["ok"] is True and first["degraded"] is False
    assert first["chain_length"] == 1
    second = attestor.attest(now=101.0)  # interval 内复用
    assert second["chain_length"] == 1
    state["enabled"] = False
    third = attestor.attest(now=106.0, force=True)
    assert third["degraded"] is True
    assert third["chain_length"] == 2
    assert third["chain_hash"] != first["chain_hash"]
    assert attestor.status()["degraded_events"] == 1
    reset = attestor.reset_baseline()
    assert reset["ok"] is True


def test_containment_ledger_rollback_expire_and_actor_release() -> None:
    now = [100.0]
    ledger = ContainmentLedger(clock=lambda: now[0])
    resumed: list[int] = []
    entry = ledger.record(actor="a", action="suspend", tier="contain", pid=55,
                          exe="x.exe", ttl_s=30.0, reversible=True,
                          rollback=lambda item: resumed.append(int(item["pid"])) or {"ok": True})
    assert entry["state"] == "active"
    assert ledger.status()["active"] == 1
    result = ledger.rollback(entry["id"])
    assert result["ok"] is True and result["entry"]["state"] == "released"
    assert resumed == [55]
    # 不具备回退回调的可逆动作记为 failed，不伪装成功
    bad = ledger.record(actor="b", action="suspend", pid=56, reversible=True, rollback=None)
    assert bad["state"] == "failed"

    def refuse(_item: dict[str, Any]) -> dict[str, Any]:
        return {"ok": False, "error": "image changed"}

    failing = ledger.record(actor="c", action="suspend", pid=57, ttl_s=10.0,
                            reversible=True, rollback=refuse)
    now[0] = 120.0
    expired = ledger.expire()
    assert expired and expired[0]["ok"] is False
    assert ledger.status()["failed"] >= 2

    released: list[int] = []
    ledger.record(actor="d", action="suspend", pid=58, ttl_s=60.0, reversible=True,
                  rollback=lambda item: released.append(int(item["pid"])) or {"ok": True})
    results = ledger.release_actor("d", reason="released")
    assert results and released == [58]
    irreversible = ledger.record(actor="e", action="terminate", pid=59, reversible=False)
    assert irreversible["state"] == "active_irreversible"


def test_guard_status_emit_and_enhanced_controls(tmp_path: Path) -> None:
    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }, data_dir=tmp_path / "data")
    status = guard.status()
    assert "hvm_recheck" in status and "enhanced_defense" in status
    assert "containment" in status["adaptive_defense"]
    assert status["enhanced_defense"]["policy_snapshot"]["snapshot_hash"]
    assert status["enhanced_defense"]["policy_snapshot"]["counts"]["wesp"] >= 1
    assert status["modules"]["hvm_recheck"] is True
    # _emit 驱动事件预算、行为因果图与二次确认
    event = {"kind": "file", "action": "observed", "path": "C:\\Temp\\drop.exe",
             "verdict": "suspicious", "severity": "medium", "name": "evil.exe", "pid": 4321}
    guard._emit(event["kind"], event["action"], event["path"], event["verdict"],
                0.5, detail="test", name=event["name"], pid=event["pid"],
                rule="file.drop", severity="medium")
    guard._emit(event["kind"], event["action"], event["path"], event["verdict"],
                0.5, detail="test", name=event["name"], pid=event["pid"],
                rule="file.drop", severity="medium")
    enhanced = guard.enhanced_defense_status()
    assert enhanced["event_budget"]["observed"] >= 2
    assert enhanced["event_budget"]["suppressed"] >= 1
    assert enhanced["behavior_graph"]["edges"] >= 1
    assert enhanced["evidence_confirmation"]["checked"] >= 1
    explained = guard.explain_behavior("evil.exe")
    assert explained["edges"]
    # 配置 HVM 双视图开关并持久化
    res = guard.configure_memory({"enabled": True, "sensitivity": "medium",
                                  "action": "record", "hvm_recheck": False})
    assert res["ok"] is True
    assert res["memory"]["hvm_recheck_enabled"] is False
    assert res["memory"]["hvm_recheck"]["enabled"] is False
    reloaded = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }, data_dir=tmp_path / "data")
    assert reloaded.memory_policy.hvm_recheck is False
    assert reloaded.status()["hvm_recheck"]["enabled"] is False
    # 可逆处置台账接口
    entry = guard._containment.record(
        actor="test", action="suspend", pid=123, reversible=True, ttl_s=30.0,
        rollback=lambda _item: {"ok": True})
    rollback = guard.rollback_containment(entry["id"])
    assert rollback["ok"] is True
    # 驱动准入护照接口
    driver = tmp_path / "x.sys"
    driver.write_bytes(b"MZ" + b"z" * 32)
    decision = guard.check_driver_passport(str(driver))
    assert decision["verdict"] in ("allow", "audit", "block")
    assert "file_identity" in decision


def test_adaptive_upgrade_keeps_trigger_event_last(tmp_path: Path) -> None:
    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }, data_dir=tmp_path / "data")
    result = guard._emit(
        "file", "observed", "C:\\Temp\\drop.exe", "malicious", 0.93,
        detail="single malicious file observation", severity="high", rule="file.scan",
    )
    events = guard.events()
    assert events[-1]["kind"] == "file"
    assert events[-1]["verdict"] == "malicious"
    assert events[-1]["ts"] == result["ts"]
    assert any(item["kind"] == "adaptive" for item in events[:-1])
    adaptive = guard.status()["adaptive_defense"]
    assert adaptive["levels"]["watch"] >= 1


def test_enhanced_defense_api_routes(tmp_path: Path) -> None:
    from dreamav.gui_web import server as server_mod
    from dreamav.gui_web.api import WebApi

    names = (
        "guard_enhanced_status", "guard_behavior_explain", "guard_containment_rollback",
        "guard_policy_snapshot_rollback", "guard_driver_passport_check",
    )
    for name in names:
        assert name in server_mod._ALLOWED
    for name in ("guard_containment_rollback", "guard_policy_snapshot_rollback",
                 "guard_driver_passport_check"):
        assert name in server_mod._GUARD_WRITES
        assert name in server_mod._ACCESS_PROTECTED

    api = WebApi()
    assert api.guard_enhanced_status()["enabled"] is False
    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
    }, data_dir=tmp_path / "data")
    api._guard = guard
    assert api.guard_enhanced_status()["ok"] is True
    guard._emit("file", "observed", "C:\\Temp\\drop.exe", "suspicious", 0.5,
                detail="api smoke", severity="medium", rule="file.drop")
    explained = api.guard_behavior_explain("drop.exe")
    assert explained["ok"] is True and explained["edges"]
    entry = guard._containment.record(
        actor="api", action="suspend", pid=321, reversible=True, ttl_s=30.0,
        rollback=lambda _item: {"ok": True})
    assert api.guard_containment_rollback(entry["id"])["ok"] is True
    assert "ok" in api.guard_policy_snapshot_rollback()
    driver = tmp_path / "api.sys"
    driver.write_bytes(b"MZ" + b"z" * 32)
    checked = api.guard_driver_passport_check(str(driver))
    assert checked["ok"] is True and checked["decision"]["verdict"] in ("allow", "audit", "block")
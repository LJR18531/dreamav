"""Threat trace engine: normalization, clustering, export and timeline helpers."""
from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

from dreamav.gui_web.timeline import TimelineStore
from dreamav.gui_web.trace import (
    ThreatTraceEngine,
    attach_relations,
    build_traces,
    export_bundle,
    export_trace,
    normalize_event,
)


def _chain_events(base: float = 1_700_000_000.0) -> list[dict]:
    """6-step chain: process create -> child process -> file write -> memory injection
    -> cmd.exe command -> vssadmin shadow copy delete."""
    return [
        {"ts": base + 0, "kind": "process", "action": "allowed", "source": "wesp",
         "process": "veyra-worker.exe", "pid": 4200, "ppid": 3112, "parent": "explorer.exe",
         "rule_id": "proc.create", "verdict": "clean", "severity": "low",
         "ancestry": [{"pid": 3112, "name": "explorer.exe", "ppid": 1000}],
         "detail": "explorer.exe 启动 veyra-worker.exe"},
        {"ts": base + 10, "kind": "process", "action": "blocked", "source": "wesp",
         "process": "powershell.exe", "pid": 5100, "ppid": 4200, "parent": "veyra-worker.exe",
         "process_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         "ancestry": [
             {"pid": 5100, "name": "powershell.exe", "ppid": 4200},
             {"pid": 4200, "name": "veyra-worker.exe", "ppid": 3112},
             {"pid": 3112, "name": "explorer.exe", "ppid": 1000},
         ],
         "command": "powershell.exe -enc SQBFAFgA", "rule_id": "proc.create",
         "verdict": "malicious", "severity": "critical", "detail": "子进程创建被阻止"},
        {"ts": base + 20, "kind": "file", "action": "observed", "source": "wesp",
         "process": "powershell.exe", "pid": 5100, "path": r"C:\Users\Public\staged.bin",
         "ancestry": [
             {"pid": 5100, "name": "powershell.exe", "ppid": 4200},
             {"pid": 4200, "name": "veyra-worker.exe", "ppid": 3112},
             {"pid": 3112, "name": "explorer.exe", "ppid": 1000},
         ],
         "rule_id": "file.write", "detail": "写入文件 staged.bin",
         "verdict": "suspicious", "severity": "high"},
        {"ts": base + 30, "kind": "memory", "action": "quarantined", "source": "wesp",
         "process": "powershell.exe", "pid": 5100, "calling_process": "powershell.exe",
         "ancestry": [
             {"pid": 5100, "name": "powershell.exe", "ppid": 4200},
             {"pid": 4200, "name": "veyra-worker.exe", "ppid": 3112},
             {"pid": 3112, "name": "explorer.exe", "ppid": 1000},
         ],
         "target_process": "lsass.exe", "target_pid": 660, "rule_id": "memory.injection",
         "technique": "T1055", "verdict": "malicious", "severity": "critical",
         "detail": "跨进程写入内存（WriteProcessMemory）；已隔离"},
        {"ts": base + 40, "kind": "process", "action": "observed", "source": "guard",
         "process": "cmd.exe", "pid": 5300, "ppid": 5100, "parent": "powershell.exe",
         "ancestry": [
             {"pid": 5300, "name": "cmd.exe", "ppid": 5100},
             {"pid": 5100, "name": "powershell.exe", "ppid": 4200},
             {"pid": 4200, "name": "veyra-worker.exe", "ppid": 3112},
             {"pid": 3112, "name": "explorer.exe", "ppid": 1000},
         ],
         "command": "cmd.exe /c vssadmin delete shadows /all /quiet",
         "rule_id": "cmd.shadow_copy", "detail": "命令行执行卷影删除",
         "verdict": "suspicious", "severity": "high"},
        {"ts": base + 50, "kind": "process", "action": "terminated", "source": "guard",
         "process": "vssadmin.exe", "pid": 5400, "ppid": 5300, "parent": "cmd.exe",
         "ancestry": [
             {"pid": 5400, "name": "vssadmin.exe", "ppid": 5300},
             {"pid": 5300, "name": "cmd.exe", "ppid": 5100},
             {"pid": 5100, "name": "powershell.exe", "ppid": 4200},
             {"pid": 4200, "name": "veyra-worker.exe", "ppid": 3112},
             {"pid": 3112, "name": "explorer.exe", "ppid": 1000},
         ],
         "command": "vssadmin delete shadows /all /quiet", "rule_id": "proc.shadow_copy",
         "detail": "删除卷影副本", "verdict": "malicious", "severity": "critical"},
    ]


def test_normalize_event_classification_rules() -> None:
    child = normalize_event(_chain_events()[1])
    assert child is not None
    assert child["action_code"] == "child_process"
    assert child["process"] == "veyra-worker.exe"
    assert child["pid"] == 4200
    assert child["target"].startswith("powershell.exe")
    assert child["decision_label"] == "已阻止"
    assert child["is_anchor"] is True

    first = normalize_event(_chain_events()[0])
    assert first is not None
    assert first["action_code"] == "process_create"
    assert first["process"] == "explorer.exe"
    assert first["decision_label"] == "放行"
    assert first["is_anchor"] is False

    cmd = normalize_event(_chain_events()[4])
    assert cmd is not None
    assert cmd["action_code"] == "command_exec"
    assert cmd["process"] == "cmd.exe"

    shadow = normalize_event(_chain_events()[5])
    assert shadow is not None
    assert shadow["action_code"] == "shadow_copy_delete"
    assert shadow["decision_label"] == "已终止"

    # WESP 进程事件只带 path（进程映像、没有 process 字段）时回填为进程名。
    encoded = normalize_event({
        "ts": 100.0, "kind": "process", "action": "detected", "source": "wesp",
        "path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "rule_id": "cmd.powershell_encoded", "verdict": "suspicious", "severity": "high",
        "command": "powershell.exe -EncodedCommand SQBFAFgA",
    })
    assert encoded is not None
    assert encoded["process"] == "powershell.exe"
    assert encoded["action_code"] == "command_exec"

    # 勒索 / 启动项 / 注册表自启动 / 扫描
    ransom = normalize_event({"ts": 1.0, "kind": "file", "action": "detected",
                              "process": "locker.exe", "rule_id": "file.ransomware",
                              "detail": "勒索软件批量加密", "verdict": "malicious",
                              "severity": "critical", "path": r"C:\docs\a.docx"})
    assert ransom is not None and ransom["action_code"] == "ransomware_burst"

    startup = normalize_event({"ts": 1.0, "kind": "file", "action": "observed",
                               "rule_id": "file.startup", "detail": "启动校验异常",
                               "path": r"C:\ProgramData\Microsoft\Windows\Start Menu\a.lnk"})
    assert startup is not None and startup["action_code"] == "startup_tamper"

    autorun = normalize_event({"ts": 1.0, "kind": "registry", "action": "blocked",
                               "process": "evil.exe",
                               "registry_key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\evil"})
    assert autorun is not None and autorun["action_code"] == "autostart_write"

    scan = normalize_event({"ts": 1.0, "kind": "scan", "action": "observed",
                            "path": r"C:\Users\Public\eicar.com", "detection": "EICAR-Test",
                            "verdict": "malicious", "severity": "high"})
    assert scan is not None
    assert scan["action_code"] == "threat_detected"
    assert scan["decision_label"] == "已检出"

    # Guard 关联事件按历史约定把 critical/high 写在 verdict 字段：应还原为恶意裁决。
    threat = normalize_event({
        "ts": 1.0, "kind": "threat", "action": "terminated", "source": "guard",
        "correlation": "corr.injection_chain", "calling_process": "veyra-worker.exe",
        "target_process": "payload-host.exe", "verdict": "critical", "severity": None,
        "detail": "关联判定「跨进程注入执行链」，已结束调用方进程",
    })
    assert threat is not None
    assert threat["action_code"] == "memory_injection"
    assert threat["verdict_class"] == "malicious"
    assert threat["verdict_label"] == "恶意"
    assert threat["decision_label"] == "已终止"


def test_build_traces_chain_matches_expected_shape() -> None:
    traces = build_traces(_chain_events())
    assert len(traces) == 1
    trace = traces[0]
    assert trace["id"].startswith("T")
    assert len(trace["id"]) == 13
    assert trace["title"] == "跨进程写入内存（WriteProcessMemory）"
    assert trace["category"] == "进程注入"
    assert trace["severity"] == "critical"
    # 进程已被阻止/终止时，整体裁决优先取「已阻止」类（最新的终止节点显示「已终止」）。
    assert trace["decision_label"] == "已终止"
    assert trace["summary"] == (
        "进程创建 → 子进程创建 → 文件写入 → 内存注入 → 命令行执行 → 卷影删除"
    )
    assert trace["stats"]["nodes"] == 6
    assert trace["stats"]["quarantined"] == 1
    assert trace["stats"]["blocked"] == 2
    assert trace["stats"]["allowed"] == 1
    assert trace["seq"] == 1
    edges = [(e["from"], e["to"]) for e in trace["edges"]]
    ids = [n["id"] for n in trace["nodes"]]
    assert edges == [(ids[i], ids[i + 1]) for i in range(5)]
    assert "T1055" in trace["iocs"]["mitre"]
    assert r"C:\Users\Public\staged.bin" in trace["iocs"]["paths"]
    # public nodes must not leak internal scoring fields
    assert all(not key.startswith("_") for node in trace["nodes"] for key in node)
    # same events -> stable id
    assert build_traces(_chain_events())[0]["id"] == trace["id"]


def test_build_traces_seq_orders_oldest_first_and_list_newest_first() -> None:
    events = _chain_events(base=1_700_000_000.0)
    events += [
        {"ts": 1_700_000_100.0, "kind": "file", "action": "detected",
         "process": "other-locker.exe", "pid": 9001, "rule_id": "file.ransomware",
         "detail": "勒索软件批量加密", "path": r"C:\docs\b.docx",
         "verdict": "malicious", "severity": "critical"},
    ]
    traces = build_traces(events)
    assert len(traces) == 2
    assert traces[0]["last_ts"] > traces[1]["last_ts"]
    assert traces[0]["seq"] == 2 and traces[1]["seq"] == 1
    # No anchors -> no traces
    assert build_traces([{"ts": 1.0, "kind": "process", "action": "allowed",
                          "process": "notepad.exe", "pid": 5}]) == []


def test_export_trace_formats(tmp_path: Path) -> None:
    trace = build_traces(_chain_events())[0]
    out = tmp_path / "traces"

    json_res = export_trace(trace, "json", out_dir=out)
    assert json_res["ok"] is True
    assert json_res["filename"].startswith(f"DreamAV-trace-{trace['id']}-")
    assert json_res["filename"].endswith(".json")
    payload = json.loads(Path(json_res["path"]).read_text(encoding="utf-8"))
    assert payload["generator"] == "DreamAV ThreatTrace"
    assert payload["trace"]["id"] == trace["id"]
    assert "exported_at" in payload

    csv_res = export_trace(trace, "csv", out_dir=out)
    assert csv_res["ok"] is True
    raw = Path(csv_res["path"]).read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")  # utf-8-sig for Excel
    text = raw.decode("utf-8-sig")
    header = text.splitlines()[0]
    assert header.startswith("序号,时间,时间戳,操作类型,进程")
    assert "最终裁决" in header and "ATT&CK" in header
    import csv
    import io

    rows = list(csv.reader(io.StringIO(text)))
    assert len(rows) == 7  # header + 6 nodes
    assert all(len(row) == 15 for row in rows)

    html_res = export_trace(trace, "html", out_dir=out)
    assert html_res["ok"] is True
    html_text = Path(html_res["path"]).read_text(encoding="utf-8")
    assert "DreamAV 威胁溯源" in html_text
    assert "跨进程写入内存" in html_text
    assert "跨进程写入内存（WriteProcessMemory）" in html_text  # escaped-safe
    assert "<script" not in html_text.lower()

    bad = export_trace(trace, "pdf", out_dir=out)
    assert bad["ok"] is False and "json / csv / html" in bad["error"]


def test_engine_list_filters_cache_and_detail(tmp_path: Path) -> None:
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    events = _chain_events(base=1_700_000_000.0)
    events += [
        {"ts": 1_700_000_500.0, "kind": "scan", "action": "observed",
         "path": r"C:\Users\Public\eicar.com", "detection": "EICAR-Test-File",
         "verdict": "malicious", "severity": "high"},
        {"ts": 1_700_000_600.0, "kind": "process", "action": "allowed",
         "process": "notepad.exe", "pid": 5, "rule_id": "proc.create"},
    ]
    assert store.add_many(events) == len(events)
    assert store.add_many(events) == 0

    engine = ThreatTraceEngine(store)
    result = engine.list(limit=10)
    assert result["stats"]["total"] == 2
    assert result["stats"]["blocked"] == 1  # chain trace overall decision: blocked/terminated
    assert result["stats"]["quarantined"] == 0
    assert result["stats"]["alert"] == 1
    assert [t["seq"] for t in result["traces"]] == [2, 1]
    assert result["traces"][0]["title"] == "EICAR-Test-File"
    assert engine._build_count == 1
    engine.list()
    assert engine._build_count == 1  # cached by (total,newest) + ttl

    only_blocked = engine.list(decision="alert")
    assert only_blocked["stats"]["matched"] == 1
    assert only_blocked["traces"][0]["seq"] == 2
    assert engine.list(query="vssadmin")["stats"]["matched"] == 1
    assert engine.list(severity="critical")["stats"]["matched"] == 1
    assert engine.list(query="no-such-thing")["stats"]["matched"] == 0

    full = engine.detail(result["traces"][0]["id"])
    assert full is not None and full["seq"] == 2
    assert engine._build_count == 1  # cached hit does not rebuild
    assert len(full["nodes"]) == 1 and full["nodes"][0]["detection"] == "EICAR-Test-File"
    assert engine.detail("Tdoesnotexist") is None

    exported = engine.export(full["id"], "csv", out_dir=tmp_path / "out")
    assert exported["ok"] is True and Path(exported["path"]).is_file()
    assert engine.export("Tdoesnotexist", "json", out_dir=tmp_path / "out")["ok"] is False

    builds_before = engine._build_count
    engine.invalidate()
    engine.list()
    assert engine._build_count == builds_before + 1


def test_timeline_add_many_meta_recent_and_stats(tmp_path: Path) -> None:
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    events = [
        {"ts": 300.0, "kind": "memory", "action": "quarantined", "source": "wesp",
         "pid": 77, "process": "evil.exe", "target_process": "lsass.exe", "target_pid": 660,
         "calling_process": "evil.exe", "correlation": "corr-1", "technique": "T1055",
         "target": "lsass.exe", "operation": "WriteProcessMemory", "reasons": ["r1", "r2"],
         "detection": "内存注入", "score": 91, "verdict": "malicious", "severity": "high"},
        {"ts": 100.0, "kind": "file", "action": "observed", "source": "guard",
         "pid": 42, "process": "cmd.exe", "path": r"C:\tmp\a.bin",
         "rule_id": "file.write", "verdict": "suspicious"},
        {"ts": 200.0, "kind": "process", "action": "observed", "source": "guard",
         "pid": 43, "process": "cmd.exe", "rule_id": "cmd.test"},
    ]
    assert store.add_many(events) == 3
    assert store.add_many(events) == 0
    recent = store.recent(limit=10)
    assert [row["ts"] for row in recent] == [100.0, 200.0, 300.0]

    meta_row = next(row for row in recent if row["pid"] == 77)
    assert meta_row["correlation"] == "corr-1"
    assert meta_row["technique"] == "T1055"
    assert meta_row["target_process"] == "lsass.exe"
    assert meta_row["reasons"] == ["r1", "r2"]
    assert meta_row["score"] == 91
    # severity derived from verdict when guard log has none
    suspicious = next(row for row in recent if row["pid"] == 42)
    assert suspicious["severity"] == "medium"
    assert store.stats()["total"] == 3

    # batch dedupes identical fingerprints inside the same call
    assert store.add_many([events[2], dict(events[2], ts=200.0)]) == 0


def test_collapse_observed_blocked_and_filter_clean_scan_noise() -> None:
    base = 1_700_000_000.0
    events = [
        # Guard 例行扫描通过记录：不带规则/命令行的 clean 确认不进入攻击链
        {"ts": base, "kind": "process", "action": "observed", "source": "guard",
         "process": "powershell.exe",
         "process_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         "path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         "pid": 5100, "verdict": "clean", "severity": "info", "detail": "powershell.exe"},
        # 同一 PID/规则：先 observed 后 blocked，合并为一条保留最终裁决
        {"ts": base + 1, "kind": "process", "action": "observed", "source": "guard",
         "process": "cmd.exe", "pid": 5300, "parent": "sample.exe", "parent_pid": 4200,
         "command": "cmd.exe /c echo vssadmin delete shadows /all /quiet",
         "rule_id": "cmd.vssadmin_shadow_delete", "detail": "命令行命中「删除卷影副本」",
         "severity": "critical", "verdict": "suspicious"},
        {"ts": base + 1.5, "kind": "process", "action": "blocked", "source": "guard",
         "process": "cmd.exe", "pid": 5300, "parent": "sample.exe", "parent_pid": 4200,
         "command": "cmd.exe /c echo vssadmin delete shadows /all /quiet",
         "rule_id": "cmd.vssadmin_shadow_delete", "detail": "敏感动作已阻断",
         "severity": "critical", "verdict": "suspicious"},
    ]
    traces = build_traces(events)
    assert len(traces) == 1
    nodes = traces[0]["nodes"]
    assert len(nodes) == 1
    assert nodes[0]["action_code"] == "command_exec"
    assert nodes[0]["action"] == "blocked"
    assert nodes[0]["decision_label"] == "已阻止"


def test_guard_process_context_snapshots_lineage() -> None:
    import os

    from dreamav.guard.core import Guard

    context = Guard._process_context(os.getpid())
    assert context["ancestry"][0]["pid"] == os.getpid()
    assert context["parent_pid"] == os.getppid()
    assert context["ancestry"][1]["pid"] == os.getppid()
    assert Guard._process_context(0) == {}


def test_timeline_sync_jsonl_incremental(tmp_path: Path) -> None:
    log = tmp_path / "guard.jsonl"
    first = {"ts": 10.0, "kind": "process", "action": "blocked", "process": "a.exe",
             "pid": 10, "rule_id": "proc.test", "detail": "first", "verdict": "malicious"}
    second = {"ts": 20.0, "kind": "file", "action": "observed", "process": "a.exe",
              "pid": 10, "path": r"C:\tmp\x.bin", "detail": "second"}
    line1 = json.dumps(first) + "\n"
    line2 = json.dumps(second)
    # incomplete trailing line must not be consumed
    log.write_bytes((line1 + line2[:10]).encode("utf-8"))
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    added, offset = store.sync_jsonl(log, offset=0)
    assert added == 1
    assert offset == len(line1.encode("utf-8"))
    assert [row["detail"] for row in store.query(limit=10)] == ["first"]

    # finish the second line; re-reading from the old offset picks it up exactly once
    log.write_bytes((line1 + line2 + "\n").encode("utf-8"))
    added2, offset2 = store.sync_jsonl(log, offset=offset)
    assert added2 == 1
    assert offset2 == len((line1 + line2 + "\n").encode("utf-8"))
    assert store.stats()["total"] == 2
    added3, offset3 = store.sync_jsonl(log, offset=offset2)
    assert added3 == 0 and offset3 == offset2

    # truncated / rotated log resets offset; corrupt line is skipped
    log.write_bytes(("{broken json\n" + json.dumps({**first, "detail": "third", "ts": 30.0}) + "\n").encode("utf-8"))
    added4, _ = store.sync_jsonl(log, offset=offset2)
    assert added4 == 1
    assert any(row["detail"] == "third" for row in store.query(limit=10))
    assert store.sync_jsonl(tmp_path / "missing.jsonl", offset=5) == (0, 5)


def test_ioc_items_telemetry_evidence_and_cross_case_relations(tmp_path: Path) -> None:
    events = _chain_events(base=1_700_000_000.0)
    trace = build_traces(events)[0]
    types = {item["type"] for item in trace["ioc_items"]}
    assert {"process", "file", "command", "rule", "technique"} <= types
    assert trace["ioc_count"] == len(trace["ioc_items"])
    assert any(item["type"] == "technique" and item["value"] == "T1055"
               for item in trace["ioc_items"])
    assert any(item["type"] == "process" and item["value"] == "veyra-worker.exe"
               for item in trace["ioc_items"])
    # 原始事件证据（不含内部字段）与遥测来源标注
    first = trace["nodes"][0]
    assert first["evidence"]["kind"] == "process"
    assert first["evidence"]["action"] == "allowed"
    assert first["telemetry"] == "wesp"
    assert trace["demo_telemetry"] is False and trace["real_telemetry"] is False

    demo = normalize_event({
        "ts": 10.0, "kind": "threat", "action": "terminated", "source": "guard",
        "correlation": "corr.injection_chain", "calling_process": "veyra-worker.exe",
        "target_process": "payload-host.exe", "verdict": "critical",
        "telemetry_source": "sample-self-report",
    })
    assert demo is not None
    assert demo["telemetry"] == "sample-self-report"
    assert demo["telemetry_label"] == "样本自报（演示）"
    etw = normalize_event({
        "ts": 11.0, "kind": "threat", "action": "observed", "source": "guard",
        "event_source": "etw-ti", "correlation": "corr.lsass_access",
        "calling_process": "evil.exe", "target_process": "lsass.exe",
        "verdict": "critical",
    })
    assert etw is not None and etw["telemetry"] == "etw-ti"

    # 同源关联：两个案件共享命中规则 / 进程名
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    store.add_many(events)
    store.add_many([
        {"ts": 1_700_000_300.0, "kind": "process", "action": "blocked", "source": "guard",
         "process": "veyra-worker.exe", "pid": 9001, "rule_id": "cmd.shadow_copy",
         "command": "vssadmin delete shadows /all /quiet", "detail": "卷影删除",
         "verdict": "malicious", "severity": "critical"},
    ])
    engine = ThreatTraceEngine(store)
    result = engine.list()
    assert result["stats"]["total"] == 2
    assert all(item["related_count"] == 1 for item in result["traces"])
    detail = engine.detail(result["traces"][0]["id"])
    assert detail["related_traces"] and detail["related_traces"][0]["shared"]


def test_engine_range_stats_ignore_fold_and_persistence(tmp_path: Path) -> None:
    import time as _time

    now = _time.time()
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    store.add_many([
        {"ts": now - 5, "kind": "process", "action": "blocked", "source": "guard",
         "process": "veyra-worker.exe", "pid": 4200, "rule_id": "cmd.ps_encoded",
         "command": "powershell.exe -EncodedCommand SQBFAFgA", "technique": "T1059.001",
         "detail": "编码命令", "verdict": "malicious", "severity": "critical"},
        {"ts": now - 40 * 86400, "kind": "scan", "action": "observed", "source": "scan",
         "path": r"C:\Users\Public\old-eicar.com", "detection": "Old-EICAR",
         "verdict": "malicious", "severity": "high"},
        # 同一 PID/规则先 observed 后 blocked：默认折叠为一条
        {"ts": now - 2, "kind": "process", "action": "observed", "source": "guard",
         "process": "cmd.exe", "pid": 5300, "rule_id": "cmd.vssadmin_shadow_delete",
         "detail": "命令行命中", "verdict": "suspicious", "severity": "critical"},
        {"ts": now - 1.5, "kind": "process", "action": "blocked", "source": "guard",
         "process": "cmd.exe", "pid": 5300, "rule_id": "cmd.vssadmin_shadow_delete",
         "detail": "敏感动作已阻断", "verdict": "suspicious", "severity": "critical"},
    ])
    state = tmp_path / "trace_state.json"
    engine = ThreatTraceEngine(store, state_path=state)
    all_data = engine.list()
    assert all_data["stats"]["total"] == 3
    assert all_data["stats"]["handled"] == 2 and all_data["stats"]["handled_rate"] == 67
    assert len(all_data["trend"]) == 7 and all_data["trend"][-1]["count"] >= 1
    assert all_data["top_techniques"][0] == {"technique": "T1059.001", "count": 1}
    week = engine.list(range_key="7d")
    assert week["stats"]["total"] == 2 and week["range"] == "7d"
    assert engine.list(range_key="30d")["stats"]["total"] == 2
    assert engine.list(range_key="today")["stats"]["total"] >= 1

    target = week["traces"][0]["id"]
    ignored = engine.ignore(target, note="误报演练")
    assert ignored["ok"] is True
    hidden = engine.list()
    assert hidden["stats"]["total"] == 2
    assert hidden["settings"]["ignored_count"] == 1
    with_ignored = engine.list(include_ignored=True)
    assert any(item["id"] == target and item["ignored"] for item in with_ignored["traces"])
    # 重新加载状态文件后仍保持忽略
    engine2 = ThreatTraceEngine(store, state_path=state)
    assert engine2.list()["stats"]["total"] == 2
    assert engine2.unignore(target)["ok"] is True
    assert engine2.list()["stats"]["total"] == 3

    # 找被折叠的案件（cmd 规则）：关闭折叠后，观察 + 阻断保留为两个节点
    folded_id = next(item["id"] for item in engine2.list()["traces"]
                     if "vssadmin" in (item.get("title") or "").lower()
                     or "卷影" in (item.get("title") or "")
                     or any(n.get("rule_id") == "cmd.vssadmin_shadow_delete"
                            for n in engine2.detail(item["id"])["nodes"]))
    assert len(engine2.detail(folded_id)["nodes"]) == 1
    assert engine2.set_fold_duplicates(False)["fold_duplicates"] is False
    assert len(engine2.detail(folded_id)["nodes"]) == 2
    assert engine2.set_fold_duplicates(True)["changed"] is True
    assert len(engine2.detail(folded_id)["nodes"]) == 1


def test_export_svg_png_and_redacted_html_and_report_sections(tmp_path: Path) -> None:
    trace = build_traces(_chain_events())[0]
    out = tmp_path / "out"
    svg = export_trace(trace, "svg", out_dir=out)
    assert svg["ok"] is True and Path(svg["path"]).read_text(encoding="utf-8").startswith("<svg")
    assert "攻击链" in Path(svg["path"]).read_text(encoding="utf-8")
    png = export_trace(trace, "png", out_dir=out)
    assert png["ok"] is True
    payload = Path(png["path"]).read_bytes()
    assert payload.startswith(b"\x89PNG\r\n\x1a\n") and len(payload) > 5000

    html_full = export_trace(trace, "html", out_dir=out)
    text = Path(html_full["path"]).read_text(encoding="utf-8")
    assert "安全结论与处置建议" in text and "IOC 汇总" in text
    assert "打印 / 另存 PDF" in text and "DreamAV 威胁溯源" in text
    assert "<script" not in text.lower()
    assert "powershell.exe -enc SQBFAFgA" in text

    html_hidden = export_trace(trace, "html", out_dir=out, include_commands=False)
    hidden = Path(html_hidden["path"]).read_text(encoding="utf-8")
    assert "已隐藏命令行" in hidden and "SQBFAFgA" not in hidden
    csv_hidden = export_trace(trace, "csv", out_dir=out, include_commands=False)
    csv_text = Path(csv_hidden["path"]).read_text(encoding="utf-8-sig")
    assert "SQBFAFgA" not in csv_text and "已隐藏命令行" in csv_text
    bad = export_trace(trace, "pdf", out_dir=out)
    assert bad["ok"] is False and "json / csv / html" in bad["error"]


def test_trace_write_endpoints_registered() -> None:
    from dreamav.gui_web import server

    for name in ("threat_trace_demo_start", "threat_trace_demo_status",
                 "threat_trace_act", "threat_trace_ignore", "threat_trace_prefs",
                 "threat_trace_case", "threat_trace_batch"):
        assert name in server._ALLOWED
    for name in ("threat_trace_demo_start", "threat_trace_act",
                 "threat_trace_ignore", "threat_trace_prefs",
                 "threat_trace_case", "threat_trace_batch"):
        assert name in server._TRACE_WRITES


def _two_trace_store(tmp_path: Path):
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    events = _chain_events(base=1_700_000_000.0)
    events += [
        {"ts": 1_700_000_500.0, "kind": "scan", "action": "observed",
         "path": r"C:\Users\Public\eicar.com", "detection": "EICAR-Test-File",
         "verdict": "malicious", "severity": "high"},
    ]
    assert store.add_many(events) == len(events)
    return store


def test_trace_sort_status_notes_and_persistence(tmp_path: Path) -> None:
    store = _two_trace_store(tmp_path)
    state = tmp_path / "trace_state.json"
    engine = ThreatTraceEngine(store, state_path=state)
    base = engine.list()
    assert [t["seq"] for t in base["traces"]] == [2, 1]
    assert base["sort"] == "newest" and base["status"] == "all"
    assert all(t["status"] == "open" and t["status_label"] == "待处理" for t in base["traces"])
    assert base["stats"]["status_counts"]["open"] == 2
    assert base["stats"]["status_counts"]["all"] == 2
    chain_id = next(t["id"] for t in base["traces"] if t["seq"] == 1)
    eicar_id = next(t["id"] for t in base["traces"] if t["seq"] == 2)

    assert [t["seq"] for t in engine.list(sort="oldest")["traces"]] == [1, 2]
    assert engine.list(sort="severity")["traces"][0]["id"] == chain_id
    assert engine.list(sort="handled")["traces"][0]["id"] == chain_id
    assert engine.list(sort="nodes")["traces"][0]["id"] == chain_id
    assert engine.list(sort="ioc")["traces"][0]["id"] == chain_id
    assert engine.list(sort="related")["traces"][0]["seq"] in (1, 2)
    assert engine.list(sort="bogus")["sort"] == "newest"

    res = engine.update_case(eicar_id, status="investigating", note="  排查中  ")
    assert res["ok"] is True and res["changed"] is True
    assert res["status"] == "investigating" and res["status_label"] == "处理中"
    assert res["case_note"] == "排查中" and res["case_updated_at"]
    inv = engine.list(status_key="investigating")
    assert inv["stats"]["matched"] == 1 and inv["traces"][0]["id"] == eicar_id
    assert engine.list(status_key="open")["traces"][0]["id"] == chain_id
    assert engine.list(status_key="closed")["stats"]["matched"] == 0
    assert engine.list(status_key="all")["stats"]["status_counts"]["investigating"] == 1
    detail = engine.detail(eicar_id)
    assert detail["status"] == "investigating" and detail["case_note"] == "排查中"

    assert engine.update_case(eicar_id, status="bad")["ok"] is False
    assert "无效的处置状态" in engine.update_case(eicar_id, status="bad")["error"]
    assert engine.update_case(eicar_id)["ok"] is False
    assert engine.update_case("Tmissing", status="closed")["ok"] is False

    # 持久化到 state_path，重启引擎后仍保留
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved["cases"][eicar_id]["status"] == "investigating"
    assert saved["cases"][eicar_id]["note"] == "排查中"
    engine2 = ThreatTraceEngine(store, state_path=state)
    assert engine2.detail(eicar_id)["status"] == "investigating"
    assert engine2.detail(eicar_id)["case_note"] == "排查中"
    assert engine2.list(status_key="investigating")["stats"]["matched"] == 1

    cleared = engine2.update_case(eicar_id, status="closed", note="")
    assert cleared["ok"] is True and cleared["changed"] is True
    assert cleared["status_label"] == "已闭环" and cleared["case_note"] == ""
    counts = engine2.list()["stats"]["status_counts"]
    assert counts["closed"] == 1 and counts["open"] == 1


def test_trace_batch_ignore_unignore_clear_and_export_bundle(tmp_path: Path) -> None:
    store = _two_trace_store(tmp_path)
    engine = ThreatTraceEngine(store, state_path=tmp_path / "state.json")
    listed = engine.list()["traces"]
    ids = [t["id"] for t in listed]
    assert len(ids) == 2

    res = engine.ignore_many([ids[0]], note="批量忽略")
    assert res["ok"] is True and res["count"] == 1 and res["ids"] == [ids[0]]
    assert engine.list()["stats"]["total"] == 1
    shown = engine.list(include_ignored=True)
    assert len(shown["traces"]) == 2 and shown["stats"]["matched"] == 2
    ignored_item = next(t for t in shown["traces"] if t["id"] == ids[0])
    assert ignored_item["ignored"] is True and ignored_item["ignored_note"] == "批量忽略"
    only_ignored = engine.list(status_key="ignored")
    assert only_ignored["stats"]["matched"] == 1
    assert only_ignored["traces"][0]["id"] == ids[0] and only_ignored["traces"][0]["ignored"] is True
    assert engine.ignore_many([])["ok"] is False
    assert engine.ignore_many(["Tmissing"])["ok"] is False

    restored = engine.unignore_many([ids[0]])
    assert restored["ok"] is True and restored["count"] == 1
    again = engine.unignore_many([ids[0]])
    assert again["ok"] is True and again["count"] == 0 and again["message"]
    assert engine.list()["stats"]["total"] == 2

    engine.ignore_many(ids)
    assert engine.list()["stats"]["total"] == 0
    cleared = engine.clear_ignored()
    assert cleared["ok"] is True and cleared["count"] == 2 and cleared["ignored_count"] == 0
    assert engine.clear_ignored()["count"] == 0
    assert engine.list()["stats"]["total"] == 2

    # 单案件 zip
    out = tmp_path / "out"
    one = engine.export(ids[0], "zip", out_dir=out)
    assert one["ok"] is True and one["format"] == "zip" and one["file_count"] == 5
    archive_path = Path(one["path"])
    assert archive_path.suffix == ".zip" and archive_path.stat().st_size > 1000
    with zipfile.ZipFile(archive_path) as archive:
        names = archive.namelist()
        assert "manifest.json" in names
        manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
        assert manifest["case_count"] == 1 and manifest["file_count"] == 5
        case = manifest["cases"][0]
        assert case["id"] == ids[0]
        assert set(case["files"]) == {"json", "csv", "html", "svg", "png"}
        for kind, meta in case["files"].items():
            data = archive.read(meta["path"])
            assert hashlib.sha256(data).hexdigest() == meta["sha256"], kind
            assert len(data) == meta["size"]
        trace_json = json.loads(archive.read(case["files"]["json"]["path"]).decode("utf-8"))
        assert trace_json["integrity"]["trace_sha256"] == case["trace_sha256"]
        assert trace_json["trace"]["id"] == ids[0]
        assert archive.read(case["files"]["png"]["path"]).startswith(b"\x89PNG\r\n\x1a\n")
        assert "完整性校验" in archive.read(case["files"]["html"]["path"]).decode("utf-8")

    # 批量 zip（隐藏命令行）与缺失 ID
    bundle = engine.export_many([ids[0], ids[1], "Tmissing"], "zip", out_dir=out, include_commands=False)
    assert bundle["ok"] is True and bundle["count"] == 2 and bundle["file_count"] == 10
    assert bundle["missing"] == ["Tmissing"]
    with zipfile.ZipFile(bundle["path"]) as archive:
        manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
        assert manifest["case_count"] == 2
        assert manifest["options"]["include_commands"] is False
        assert len(manifest["cases"]) == 2
        for case in manifest["cases"]:
            raw = archive.read(case["files"]["json"]["path"]).decode("utf-8")
            assert "SQBFAFgA" not in raw
            if case["id"] == ids[1]:
                assert "已隐藏命令行" in raw
            assert case["trace_sha256"] == json.loads(raw)["integrity"]["trace_sha256"]
    assert export_bundle([], "zip", out_dir=out)["ok"] is False
    assert engine.export_many([], "csv", out_dir=out)["ok"] is False

    # 单案件 JSON / HTML 完整性哈希一致
    trace = engine.detail(ids[0])
    json_res = export_trace(trace, "json", out_dir=out)
    payload = json.loads(Path(json_res["path"]).read_text(encoding="utf-8"))
    html_res = export_trace(trace, "html", out_dir=out)
    html_text = Path(html_res["path"]).read_text(encoding="utf-8")
    assert "完整性校验" in html_text
    assert payload["integrity"]["trace_sha256"] in html_text
    bad_zip = export_trace(trace, "zip", out_dir=out)
    assert bad_zip["ok"] is True and bad_zip["format"] == "zip"


def test_export_trace_atomic_unique_csv_safe_and_metadata(tmp_path: Path) -> None:
    import csv
    import io

    trace = json.loads(json.dumps(build_traces(_chain_events())[0], ensure_ascii=False))
    trace["nodes"][1]["command"] = "=cmd|' /C calc'!A0"
    trace["nodes"][1]["detail"] = "+SUM(1,1)"
    out = tmp_path / "out"
    first = export_trace(trace, "csv", out_dir=out)
    second = export_trace(trace, "csv", out_dir=out)
    assert first["ok"] is True and second["ok"] is True
    assert first["path"] != second["path"]
    first_bytes = Path(first["path"]).read_bytes()
    assert first["bytes"] == first["size"] == len(first_bytes)
    assert first["sha256"] == hashlib.sha256(first_bytes).hexdigest()
    assert len(first["integrity"]["trace_sha256"]) == 64
    rows = list(csv.reader(io.StringIO(first_bytes.decode("utf-8-sig"))))
    assert len(rows) == 7
    assert rows[2][12] == "'=cmd|' /C calc'!A0"
    assert rows[2][13] == "'+SUM(1,1)"

    json_res = export_trace(trace, "json", out_dir=out)
    assert json_res["ok"] is True
    payload = json.loads(Path(json_res["path"]).read_text(encoding="utf-8"))
    assert json_res["integrity"]["trace_sha256"] == payload["integrity"]["trace_sha256"]

    blocked = tmp_path / "blocked"
    blocked.write_text("not a directory", encoding="utf-8")
    failed = export_trace(trace, "json", out_dir=blocked)
    assert failed["ok"] is False and "创建导出目录失败" in failed["error"]

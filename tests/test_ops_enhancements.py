"""跨模块增强（隔离区自动清理 / 启动项 / 信任区 / 规则统计 / 网络 / 时间线 / 报告 / 备份 / 剧本）。"""
from __future__ import annotations

import json
import time
import zipfile
from pathlib import Path

import pytest

from dreamav.gui_web import ops
from dreamav.gui_web import api as api_module
from dreamav.gui_web.api import WebApi


# ------------------------------------------------------------------ 隔离区
def _quarantine_entries(tmp_path: Path, count: int = 1, *, pq: bool = False):
    from dreamav.scan.quarantine import Quarantine

    data_dir = tmp_path / "data"
    qroot = data_dir / "quarantine"
    q = Quarantine(qroot, pq=pq)
    entries = []
    for i in range(count):
        src = tmp_path / f"sample_{i}.bin"
        payload = f"sample-{i}".encode()
        src.write_bytes(payload)
        digest = __import__("hashlib").sha256(payload).hexdigest()
        file_entry = q.add(src, digest, "malicious", 0.9, ["test"])
        entries.append(file_entry)
        src.unlink()
    return q, data_dir, entries


def test_auto_clean_manual_switch_days_and_safety(tmp_path: Path, monkeypatch):
    now = 1_800_000_000.0
    monkeypatch.setattr(ops, "_now", lambda: now)
    q, data_dir, entries = _quarantine_entries(tmp_path, 2)
    old, fresh = entries
    # 把其中一个条目改成 30 天前隔离的旧条目
    old_meta_path = data_dir / "quarantine" / f"{old.sha256}.json"
    old_meta = json.loads(old_meta_path.read_text(encoding="utf-8"))
    old_meta["quarantined_at"] = time.strftime("%Y-%m-%dT%H:%M:%S",
                                               time.localtime(now - 30 * 86400))
    old_meta_path.write_text(json.dumps(old_meta, ensure_ascii=False), encoding="utf-8")
    fresh_meta_path = data_dir / "quarantine" / f"{fresh.sha256}.json"
    fresh_meta = json.loads(fresh_meta_path.read_text(encoding="utf-8"))
    fresh_meta["quarantined_at"] = time.strftime("%Y-%m-%dT%H:%M:%S",
                                                 time.localtime(now - 86400))
    fresh_meta_path.write_text(json.dumps(fresh_meta, ensure_ascii=False), encoding="utf-8")
    # 默认关闭
    cfg = ops.auto_clean_config(data_dir)
    assert cfg["enabled"] is False and cfg["days"] == 30
    # 非法天数
    bad = ops.auto_clean_set(data_dir, enabled=True, days=0)
    assert bad["ok"] is False
    # 开启开关并设 7 天：不删除任何东西，旧条目受启用时刻保护
    saved = ops.auto_clean_set(data_dir, enabled=True, days=7)
    assert saved["ok"] and saved["enabled"] is True and saved["days"] == 7
    assert q.contains(old.sha256) and q.contains(fresh.sha256)
    preview = ops.auto_clean_preview(data_dir)
    assert preview["auto_count"] == 0
    assert preview["protected_count"] >= 1
    auto_run = ops.auto_clean_run(data_dir, dry_run=False, confirm=True, scope="auto")
    assert auto_run["ok"] is True and auto_run["deleted"] == 0
    assert q.contains(old.sha256)
    # 手动清理：未确认不删；预览只读；确认后才删除过期旧条目，新条目保留
    applied_unconfirmed = ops.auto_clean_run(data_dir, dry_run=False, confirm=False, scope="manual")
    assert applied_unconfirmed["ok"] is False and q.contains(old.sha256)
    preview_manual = ops.auto_clean_run(data_dir, dry_run=True, scope="manual")
    assert preview_manual["ok"] and preview_manual["count"] == 1 and q.contains(old.sha256)
    applied = ops.auto_clean_run(data_dir, dry_run=False, confirm=True, scope="manual")
    assert applied["ok"] and applied["deleted"] == 1
    assert not q.contains(old.sha256) and q.contains(fresh.sha256)
    # 关闭开关后 tick 不会删除任何东西
    ops.auto_clean_set(data_dir, enabled=False, days=1)
    tick = ops.auto_clean_tick(data_dir)
    assert tick.get("skipped") == "disabled"


def test_auto_clean_tick_only_deletes_post_arm_entries(tmp_path: Path, monkeypatch):
    clock = {"now": 1_800_000_000.0}
    monkeypatch.setattr(ops, "_now", lambda: clock["now"])
    q, data_dir, _ = _quarantine_entries(tmp_path, 1)
    qroot = data_dir / "quarantine"
    # 1) 开启前的旧样本（受保护）
    pre_src = tmp_path / "pre.bin"
    pre_src.write_bytes(b"pre-existing")
    pre = q.add(pre_src, "1" * 64, "malicious", 0.9, ["pre"])
    pre_src.unlink()
    pre_meta_path = qroot / f"{pre.sha256}.json"
    meta = json.loads(pre_meta_path.read_text(encoding="utf-8"))
    meta["quarantined_at"] = time.strftime("%Y-%m-%dT%H:%M:%S",
                                           time.localtime(clock["now"] - 60 * 86400))
    pre_meta_path.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
    # 2) 开启自动清理（7 天）
    assert ops.auto_clean_set(data_dir, enabled=True, days=7)["ok"]
    # 3) 开启后新隔离一个样本，时间推进 8 天
    post_src = tmp_path / "post.bin"
    post_src.write_bytes(b"post-arm")
    post = q.add(post_src, "2" * 64, "malicious", 0.9, ["post"])
    post_src.unlink()
    post_meta_path = qroot / f"{post.sha256}.json"
    post_meta = json.loads(post_meta_path.read_text(encoding="utf-8"))
    post_meta["quarantined_at"] = time.strftime("%Y-%m-%dT%H:%M:%S",
                                                time.localtime(clock["now"] + 3600))
    post_meta_path.write_text(json.dumps(post_meta, ensure_ascii=False), encoding="utf-8")
    clock["now"] += 8 * 86400
    tick = ops.auto_clean_tick(data_dir)
    assert tick["ok"] and tick["deleted"] == 1
    assert not q.contains(post.sha256)
    assert q.contains(pre.sha256)  # 开启前旧样本绝不能被自动删掉
    # 一小时内不重复检查
    assert ops.auto_clean_tick(data_dir).get("skipped") == "recent_check"


def test_quarantine_batch_restore_never_overwrites_and_delete(tmp_path: Path):
    q, data_dir, entries = _quarantine_entries(tmp_path, 3)
    # 重建原路径：其中两个目标已存在、一个目标不存在
    targets = [tmp_path / f"restore_{i}.bin" for i in range(3)]
    for i, entry in enumerate(entries):
        meta_path = data_dir / "quarantine" / f"{entry.sha256}.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["original_path"] = str(targets[i])
        meta_path.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
    targets[0].write_bytes(b"existing-user-file")
    targets[2].write_bytes(b"existing-2")
    # 未确认拒绝
    assert ops.quarantine_batch(data_dir, action="restore", hashes=[e.sha256 for e in entries],
                                confirm=False)["ok"] is False
    res = ops.quarantine_batch(data_dir, action="restore", hashes=[e.sha256 for e in entries],
                               confirm=True)
    assert res["restored"] == 1
    assert res["items"][0]["vault_removed"] is True
    assert targets[1].read_bytes() in (b"sample-0", b"sample-1", b"sample-2")
    assert targets[0].read_bytes() == b"existing-user-file"
    assert targets[2].read_bytes() == b"existing-2"
    assert len(res["failed"]) == 2 and "目标已存在" in res["failed"][0]["error"]
    # 已还原条目从隔离区移除；失败条目保留
    assert not q.contains(entries[1].sha256)
    assert q.contains(entries[0].sha256) and q.contains(entries[2].sha256)
    # 批量删除需要确认，且仅删隔离副本
    assert ops.quarantine_batch(data_dir, action="delete", hashes=[entries[0].sha256],
                                confirm=False)["ok"] is False
    deleted = ops.quarantine_batch(data_dir, action="delete", hashes=[entries[0].sha256,
                                                                     entries[2].sha256],
                                   confirm=True)
    assert deleted["ok"] and deleted["deleted"] == 2
    assert not q.contains(entries[0].sha256) and not q.contains(entries[2].sha256)
    assert targets[0].read_bytes() == b"existing-user-file"


# ------------------------------------------------------------------ 启动项
def test_startup_risk_tags_filter_and_sort():
    items = [
        {"id": "a", "name": "Good", "command": "C:\\Program Files\\Good\\app.exe",
         "path": "C:\\Program Files\\Good\\app.exe", "exists": True, "enabled": True,
         "source": "HKCU\\Run", "trusted_publisher": True, "signature_status": "valid",
         "user_writable": False},
        {"id": "b", "name": "Suspicious", "command": "powershell.exe -EncodedCommand AAA",
         "path": "C:\\Users\\x\\AppData\\Local\\Temp\\a.ps1", "exists": True, "enabled": True,
         "source": "HKCU\\Run", "trusted_publisher": False, "signature_status": "",
         "user_writable": True},
        {"id": "c", "name": "Missing", "command": "C:\\missing.exe",
         "path": "C:\\missing.exe", "exists": False, "enabled": True,
         "source": "HKCU\\Run", "trusted_publisher": False, "signature_status": "",
         "user_writable": False},
        {"id": "d", "name": "Disabled", "command": "cmd.exe /c x", "path": "C:\\Windows\\cmd.exe",
         "exists": True, "enabled": False, "source": "HKCU\\Run",
         "trusted_publisher": False, "signature_status": "valid", "user_writable": False},
    ]
    out = {x["id"]: x for x in ops.enrich_startup_items(items)}
    assert out["a"]["risk_level"] == "none"
    assert out["b"]["risk_level"] in ("high", "critical")
    assert "PowerShell 启动" in out["b"]["risk_tags"]
    assert "用户可写目录" in out["b"]["risk_tags"]
    assert "目标不存在" in out["c"]["risk_tags"]
    # 启动项损坏只表示失效，不再计入风险等级
    assert out["c"]["broken"] is True and out["c"]["risk_level"] == "none"
    assert out["c"]["risk_score"] == 0
    assert out["a"]["broken"] is False
    ordered = ops.startup_filter(list(out.values()), sort="risk")
    assert ordered[0]["id"] == "b"
    filtered = ops.startup_filter(list(out.values()), query="powershell", risk="risky")
    assert [x["id"] for x in filtered] == ["b"]
    broken_only = ops.startup_filter(list(out.values()), risk="broken")
    assert [x["id"] for x in broken_only] == ["c"]
    assert [x["id"] for x in ops.startup_filter(list(out.values()), risk="none")] == ["a"]
    broken_first = ops.startup_filter(list(out.values()), sort="broken")
    assert broken_first[0]["id"] == "c"
    stats = ops.startup_stats(list(out.values()))
    assert stats["total"] == 4 and stats["risky"] == 1 and stats["broken"] == 1


def test_startup_batch_api_reports_partial_failure(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(api_module, "PROJECT_ROOT", tmp_path)
    api = WebApi()
    calls = []

    def fake_disable(item_id):
        calls.append(("disable", item_id))
        return {"ok": item_id == "a", "error": "" if item_id == "a" else "管理员权限不足"}

    def fake_enable(item_id):
        calls.append(("enable", item_id))
        return {"ok": True}

    monkeypatch.setattr(api, "startup_disable", fake_disable)
    monkeypatch.setattr(api, "startup_enable", fake_enable)
    bad = api.startup_batch("explode", ["a"])
    assert bad["ok"] is False
    res = api.startup_batch("disable", ["a", "b"])
    assert res["ok"] is False and res["succeeded"] == 1
    assert res["failed"][0]["id"] == "b" and "管理员" in res["failed"][0]["error"]
    ok = api.startup_batch("enable", ["a"])
    assert ok["ok"] is True and ok["succeeded"] == 1
    assert calls[-1] == ("enable", "a")


# ------------------------------------------------------------------ 信任区
def test_trust_temp_expiry_meta_and_cleanup(tmp_path: Path, monkeypatch):
    import dreamav.trust.store as store_module

    data_dir = tmp_path / "data"
    models = data_dir / "models"
    monkeypatch.setattr(store_module, "DATA_DIR", data_dir)
    monkeypatch.setattr(store_module, "MODELS_DIR", models)
    api = WebApi()
    good = tmp_path / "good.exe"
    good.write_bytes(b"good-content")
    stale = tmp_path / "stale.exe"
    stale.write_bytes(b"v1")
    missing = tmp_path / "missing.exe"
    missing.write_bytes(b"missing")
    # 永久文件信任
    r1 = api.trust_add_file(str(good))
    assert r1["ok"] and r1["meta"]["temporary"] is False
    # 临时信任 1 小时
    r2 = api.trust_add_file(str(stale), 1, "临时放行")
    assert r2["ok"] and r2["meta"]["temporary"] is True and r2["meta"]["expires_at"] > time.time()
    # 文件内容变化 -> changed
    stale.write_bytes(b"v2-changed")
    # 路径消失 -> missing
    r3 = api.trust_add_file(str(missing))
    assert r3["ok"]
    missing.unlink()
    # 再添加一个短期信任并让它过期
    exp_file = tmp_path / "expiring.exe"
    exp_file.write_bytes(b"expiring")
    r4 = api.trust_add_file(str(exp_file), 2, "会过期")
    assert r4["ok"]
    meta = ops.trust_meta_load(data_dir)
    meta[r4["sha256"]]["expires_at"] = time.time() - 10
    ops.trust_meta_save(data_dir, meta)
    enhanced = api.trust_enhanced(query="", kind="all", status="all", sort="newest", limit=50)
    assert enhanced["ok"] is True
    by_sha = {x["sha256"]: x for x in enhanced["items"]}
    assert r4["sha256"] not in by_sha  # 过期临时信任被自动撤销
    assert by_sha[r1["sha256"]]["status"] == "valid"
    assert by_sha[r1["sha256"]]["kind"] == "file"
    assert by_sha[r2["sha256"]]["status"] == "changed"
    assert by_sha[r3["sha256"]]["status"] == "missing"
    temp = api.trust_enhanced(kind="temporary", limit=50)
    assert [x["sha256"] for x in temp["items"]] == [r2["sha256"]]
    # 失效清理：预览 -> 未确认拒绝 -> 确认清理
    preview = api.trust_cleanup(scope="invalid", dry_run=True)
    assert preview["ok"] and preview["count"] == 2
    refused = api.trust_cleanup(scope="invalid", dry_run=False, confirm=False)
    assert refused["ok"] is False
    applied = api.trust_cleanup(scope="invalid", dry_run=False, confirm=True)
    assert applied["ok"] and applied["removed"] == 2
    after = api.trust_enhanced(limit=50)
    assert all(x["status"] not in ("changed", "missing") for x in after["items"])
    assert not (models / "hash_whitelist.txt").read_text(encoding="utf-8").count(r2["sha256"])


# ------------------------------------------------------------------ 规则统计 / 误报反馈
def test_guard_rule_stats_and_feedback(tmp_path: Path, monkeypatch):
    data_dir = tmp_path / "data"
    log = tmp_path / "guard.jsonl"
    now = time.time()
    events = [
        {"ts": now - 3600, "rule": "user-r1", "action": "blocked", "detail": "blocked cmd"},
        {"ts": now - 7200, "rule_id": "user-r1", "action": "observed", "detail": "observed file"},
        {"ts": now - 8000, "rule_id": "user-r1", "action": "allowed", "detail": "allowed once"},
        {"ts": now - 4000, "rule": "telemetry-rule", "action": "alert", "detail": "etw"},
        {"ts": now - 40 * 86400, "rule": "user-r1", "action": "blocked", "detail": "too old"},
    ]
    log.write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in events) + "\n",
                   encoding="utf-8")
    rules = [{"id": "user-r1", "name": "测试规则", "target": "command", "severity": "high",
              "enabled": True, "source": "user"}]
    res = ops.guard_rule_stats(data_dir, log, rules, days=7)
    assert res["ok"] and res["days"] == 7
    rule = res["rules"][0]
    assert rule["hits"] == 3 and rule["blocked"] == 1 and rule["allowed"] == 1 and rule["alerted"] == 1
    assert sum(rule["daily"]) == 3 and rule["last_time"]
    assert res["summary"]["total_hits"] == 4
    assert res["extra_rules"][0]["id"] == "telemetry-rule"
    # API 层误报反馈持久化
    monkeypatch.setattr(api_module, "PROJECT_ROOT", tmp_path)
    api = WebApi()
    fb = api.guard_rule_feedback("user-r1", True, "内部测试工具")
    assert fb["ok"] and fb["false_positive"] is True
    assert ops.rule_feedback_load(data_dir)["user-r1"]["false_positive"] is True
    cleared = api.guard_rule_feedback("user-r1", False)
    assert cleared["ok"] and cleared["false_positive"] is False
    assert "user-r1" not in ops.rule_feedback_load(data_dir)


# ------------------------------------------------------------------ 网络风险
def test_network_risk_scoring_filter_and_quick_block(tmp_path: Path, monkeypatch):
    conns = [
        {"pid": 101, "process": "powershell.exe", "exe": r"C:\Users\a\AppData\Local\Temp\powershell.exe",
         "remote": "203.0.113.9:4444", "protocol": "TCP", "user_writable": True,
         "trusted_publisher": False, "signature_status": ""},
        {"pid": 102, "process": "chrome.exe", "exe": r"C:\Program Files\Chrome\chrome.exe",
         "remote": "142.250.72.14:443", "protocol": "TCP", "user_writable": False,
         "trusted_publisher": True, "signature_status": "valid"},
        {"pid": 103, "process": "svc.exe", "exe": r"C:\Program Files\Svc\svc.exe",
         "remote": "198.51.100.7:4444", "protocol": "TCP", "user_writable": False,
         "trusted_publisher": False, "signature_status": ""},
    ]
    enriched = ops.enrich_network_connections(conns, [{"address": "198.51.100.7", "port": 4444}])
    by_pid = {x["pid"]: x for x in enriched}
    assert by_pid[101]["risk_level"] == "critical"
    assert "高风险端口 4444" in by_pid[101]["risk_tags"]
    assert by_pid[102]["risk_level"] == "none"
    assert by_pid[103]["blocked"] is True and "已有阻断规则" in by_pid[103]["risk_tags"]
    filtered = ops.network_filter(enriched, risk="risky", sort="risk")
    assert filtered[0]["pid"] in (101, 103)
    assert len(ops.network_filter(enriched, query="chrome", risk="all")) == 1
    stats = ops.network_stats(enriched)
    assert stats["total"] == 3 and stats["critical"] >= 1

    # API quick block：拒绝回环、校验端口、记录审计
    monkeypatch.setattr(api_module, "PROJECT_ROOT", tmp_path)
    api = WebApi()
    assert api.network_quick_block(remote_address="127.0.0.1", remote_port=80)["ok"] is False
    assert api.network_quick_block(remote_address="1.2.3.4", remote_port="abc")["ok"] is False
    captured = {}

    def fake_wfp_block(addr, port, proto, direction, program, name, backend=""):
        captured.update({"addr": addr, "port": port, "proto": proto,
                         "direction": direction, "program": program, "name": name})
        return {"ok": True, "rule": {"id": "wfp-1"}}

    monkeypatch.setattr(api, "wfp_block", fake_wfp_block)
    blocked = api.network_quick_block("203.0.113.9", "4444", "tcp", "outbound",
                                      r"C:\x\evil.exe", "手工封禁")
    assert blocked["ok"] is True
    assert captured["addr"] == "203.0.113.9" and captured["port"] == 4444
    assert captured["proto"] == "TCP" and captured["direction"] == "Outbound"
    audits = ops.audit_tail(tmp_path / "data", 10)
    assert any(a["action"] == "quick_block" and a["ok"] for a in audits)


# ------------------------------------------------------------------ 网络风险：低误报 v2 评分
def test_network_low_false_positive_scoring_v2():
    conns = [
        # 普通已签名应用（非可信名单但签名有效）在 AppData 外联：不应报风险
        {"pid": 201, "process": "Doubao.exe", "exe": r"C:\Users\a\AppData\Local\Doubao\Doubao.exe",
         "remote": "203.0.113.10:443", "user_writable": True,
         "trusted_publisher": False, "signature_status": "valid"},
        # 可信签名普通外联
        {"pid": 202, "process": "msedge.exe", "exe": r"C:\Program Files (x86)\Microsoft\Edge\msedge.exe",
         "remote": "203.0.113.11:8443", "user_writable": False,
         "trusted_publisher": True, "signature_status": "valid"},
        # 未验证签名（status 为空/unknown）：保持中性，不因“无法验证”加分
        {"pid": 203, "process": "tool.exe", "exe": r"C:\Program Files\Tool\tool.exe",
         "remote": "203.0.113.12:51820", "user_writable": False,
         "trusted_publisher": False, "signature_status": ""},
        {"pid": 204, "process": "tool2.exe", "exe": r"C:\Program Files\Tool2\tool2.exe",
         "remote": "203.0.113.13:9000", "user_writable": False,
         "trusted_publisher": False, "signature_status": "unknown"},
        # 未签名 + 普通 AppData：只给低危，不再直接中/高危
        {"pid": 205, "process": "util.exe", "exe": r"C:\Users\a\AppData\Local\Util\util.exe",
         "remote": "203.0.113.14:443", "user_writable": True,
         "trusted_publisher": False, "signature_status": "unsigned"},
        # 未签名 + 临时目录：中危
        {"pid": 206, "process": "drop.exe", "exe": r"C:\Users\a\AppData\Local\Temp\drop.exe",
         "remote": "203.0.113.15:443", "user_writable": True,
         "trusted_publisher": False, "signature_status": "unsigned"},
        # 系统进程名伪装在临时目录：严重
        {"pid": 207, "process": "svchost.exe", "exe": r"C:\Users\a\AppData\Local\Temp\svchost.exe",
         "remote": "203.0.113.16:443", "user_writable": True,
         "trusted_publisher": False, "signature_status": "unsigned"},
        # 签名校验失败：显著加分
        {"pid": 208, "process": "tampered.exe", "exe": r"C:\Program Files\App\tampered.exe",
         "remote": "203.0.113.17:443", "user_writable": False,
         "trusted_publisher": False, "signature_status": "invalid-chain"},
    ]
    out = {x["pid"]: x for x in ops.enrich_network_connections(conns)}
    assert out[201]["risk_level"] == "none" and out[201]["risk_score"] == 0
    assert "有效签名" in out[201]["risk_tags"]
    assert out[202]["risk_level"] == "none" and "可信签名" in out[202]["risk_tags"]
    assert out[203]["risk_level"] == "none" and out[204]["risk_level"] == "none"
    assert "未签名/无法验证" not in out[203]["risk_tags"] and "未签名/无法验证" not in out[204]["risk_tags"]
    assert not any("非常用端口" in x for x in out[203]["risk_tags"] + out[204]["risk_tags"])
    assert out[205]["risk_level"] == "low" and out[205]["risk_score"] < 30
    assert out[206]["risk_level"] == "medium" and "临时/下载目录" in out[206]["risk_tags"]
    assert out[207]["risk_level"] == "critical" and "系统进程路径异常" in out[207]["risk_tags"]
    assert out[208]["risk_level"] == "medium" and out[208]["risk_score"] == 40
    assert "外联" not in out[201]["risk_tags"]


# ------------------------------------------------------------------ 时间线标记
def test_timeline_marks_and_summary(tmp_path: Path, monkeypatch):
    data_dir = tmp_path / "data"
    res = ops.timeline_mark_set(data_dir, fingerprint="fp1", marked=True, note="关键", summary="cmd")
    assert res["ok"] and res["count"] == 1
    events = [
        {"id": 1, "fingerprint": "fp1", "kind": "process", "severity": "high",
         "process": "cmd.exe", "rule_id": "cmd.echo", "source": "guard", "marked": True},
        {"id": 2, "fingerprint": "fp2", "kind": "file", "severity": "info",
         "process": "explorer.exe", "source": "scan", "marked": False},
    ]
    summary = ops.timeline_summary(events, ops.timeline_marks_load(data_dir))
    assert summary["total"] == 2 and summary["marked"] == 1
    assert summary["by_severity"]["high"] == 1
    assert summary["top_rules"][0]["id"] == "cmd.echo"

    # API mark 通过 event_id 查指纹
    monkeypatch.setattr(api_module, "PROJECT_ROOT", tmp_path)
    api = WebApi()

    class FakeTimeline:
        def query(self, limit=5000):
            return events

    monkeypatch.setattr(api, "_timeline", lambda: FakeTimeline())
    marked = api.timeline_mark(event_id=2, marked=True, note="复核")
    assert marked["ok"] and marked["count"] == 2
    marks = api.timeline_marks()
    assert marks["count"] == 2 and marks["marks"]["fp2"]["note"] == "复核"
    unmarked = api.timeline_mark(event_id=1, marked=False)
    assert unmarked["ok"] and unmarked["count"] == 1


# ------------------------------------------------------------------ 定时报告
def test_report_schedule_and_comparison(tmp_path: Path, monkeypatch):
    data_dir = tmp_path / "data"
    bad = ops.report_schedule_set(data_dir, {"enabled": True, "time": "99:99"})
    assert bad["ok"] is False
    saved = ops.report_schedule_set(data_dir, {"enabled": True, "frequency": "daily",
                                               "time": "09:30", "weekday": 0})
    assert saved["ok"] and saved["enabled"] is True and saved["next_run_ts"] > time.time()
    disabled = ops.report_schedule_set(data_dir, {"enabled": False})
    assert disabled["ok"] and disabled["enabled"] is False and disabled["next_run_ts"] == 0
    # 首次记录 + 第二次评分变化对比
    first, comp1 = ops.report_record_result(
        data_dir, {"generated_at": "t1", "quarantine": {"count": 2}, "trust": {"count": 10},
                   "network": {"total": 3}, "startup": {"count": 5}},
        {"score": 80, "grade": "良好"})
    assert comp1["has_previous"] is False and first["score"] == 80
    second, comp2 = ops.report_record_result(
        data_dir, {"generated_at": "t2", "quarantine": {"count": 1}, "trust": {"count": 12},
                   "network": {"total": 0}, "startup": {"count": 5}},
        {"score": 88, "grade": "良好"})
    assert comp2["has_previous"] is True and comp2["score_delta"] == 8
    changes = {c["key"]: c for c in comp2["changes"]}
    assert changes["quarantine"]["delta"] == -1 and changes["trust"]["delta"] == 2
    # API：mock security_report 生成文件后 run_now 记录快照
    monkeypatch.setattr(api_module, "PROJECT_ROOT", tmp_path)
    api = WebApi()
    reports = tmp_path / "reports"
    reports.mkdir(parents=True, exist_ok=True)

    def fake_security_report():
        md = reports / "sr.md"
        js = reports / "sr.json"
        md.write_text("# report", encoding="utf-8")
        js.write_text(json.dumps({"generated_at": "t3", "quarantine": {"count": 0},
                                  "trust": {"count": 1}, "network": {"total": 2},
                                  "startup": {"count": 4}}), encoding="utf-8")
        return {"ok": True, "markdown": str(md), "json": str(js), "score": 90, "grade": "优秀"}

    monkeypatch.setattr(api, "security_report", fake_security_report)
    run = api.report_schedule_run_now()
    assert run["ok"] and run["comparison"]["score_delta"] == 2
    assert run["schedule"]["last_summary"]["score"] == 90
    hist = api.report_history()
    assert hist["ok"] and hist["items"][0]["score"] == 90


# ------------------------------------------------------------------ 配置备份
def test_config_backup_export_preview_tamper_and_restore(tmp_path: Path, monkeypatch):
    root = tmp_path / "root"
    (root / "data" / "guard").mkdir(parents=True)
    (root / "data" / "trust").mkdir(parents=True)
    (root / "config.json").write_text('{"theme":"light"}', encoding="utf-8")
    (root / "data" / "guard" / "rules.json").write_text('{"rules":[1]}', encoding="utf-8")
    (root / "data" / "trust" / "trust.json").write_text('{"entries":[]}', encoding="utf-8")
    (root / "data" / "not-included.txt").write_text("secret", encoding="utf-8")
    reports = tmp_path / "reports"
    exp = ops.config_backup_export(root, reports, label="测试备份")
    assert exp["ok"] and Path(exp["path"]).is_file() and exp["file_count"] == 3
    with zipfile.ZipFile(exp["path"]) as zf:
        names = set(zf.namelist())
        assert "manifest.json" in names and "config.json" in names
        assert "data/guard/rules.json" in names and "data/not-included.txt" not in names
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest["format"] == "dreamav-config-backup"
    listed = ops.config_backup_list(root, reports)
    assert listed["ok"] and listed["count"] == 1 and listed["items"][0]["valid"] is True
    # 文件变化后预览显示 changed
    (root / "config.json").write_text('{"theme":"dark"}', encoding="utf-8")
    preview = ops.config_backup_preview(root, reports, exp["name"])
    assert preview["ok"] and preview["safe"] is True
    assert "config.json" in preview["changed"] and preview["unchanged_count"] == 2
    # 未确认拒绝恢复
    refused = ops.config_backup_restore(root, reports, exp["name"], confirm=False)
    assert refused["ok"] is False
    restored = ops.config_backup_restore(root, reports, exp["name"], confirm=True)
    assert restored["ok"] and restored["count"] == 3
    assert (root / "config.json").read_text(encoding="utf-8") == '{"theme":"light"}'
    assert restored["safety_backup"]["ok"] and len(restored["safety_backup"]["files"]) == 3
    # 安全备份里保留的是恢复前的 dark 配置
    with zipfile.ZipFile(restored["safety_backup"]["path"]) as zf:
        assert zf.read("config.json") == b'{"theme":"dark"}'
    # 篡改 ZIP 内文件 -> 预览拒绝 + 恢复拒绝
    tampered_path = Path(exp["path"])
    with zipfile.ZipFile(tampered_path, "r") as zf:
        blobs = {n: zf.read(n) for n in zf.namelist()}
    blobs["config.json"] = b'{"theme":"evil"}'
    with zipfile.ZipFile(tampered_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in blobs.items():
            zf.writestr(name, data)
    tampered = ops.config_backup_preview(root, reports, exp["name"])
    assert tampered["ok"] is False and tampered["safe"] is False
    assert any("SHA-256" in x for x in tampered["tampered"])
    refused_tamper = ops.config_backup_restore(root, reports, exp["name"], confirm=True)
    assert refused_tamper["ok"] is False
    # 不在备份目录的 zip 被拒绝
    outside = tmp_path / "outside.zip"
    outside.write_bytes(tampered_path.read_bytes())
    assert ops.config_backup_preview(root, reports, str(outside))["ok"] is False


# ------------------------------------------------------------------ 扫描误报
def test_scan_false_positive_and_poll_annotation(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(api_module, "PROJECT_ROOT", tmp_path)
    api = WebApi()
    sha = "a" * 64
    res = api.scan_mark_false_positive([sha, "bad"], marked=True, note="已知工具")
    assert res["ok"] and res["count"] == 1
    assert api.scan_fp_list()["items"][sha]["note"] == "已知工具"
    api._emit({"type": "result", "payload": {"sha256": sha, "path": "x"}})
    events = api.poll_events()["events"]
    assert events[0]["payload"]["false_positive"] is True
    assert events[0]["payload"]["false_positive_note"] == "已知工具"
    cleared = api.scan_mark_false_positive([sha], marked=False)
    assert cleared["ok"] and cleared["count"] == 1 and api.scan_fp_list()["count"] == 0


# ------------------------------------------------------------------ 一键应急处置剧本
def test_incident_playbook_preview_and_execute(tmp_path: Path, monkeypatch):
    from dreamav.gui_web import ops as ops_mod

    root = tmp_path / "root"
    (root / "data").mkdir(parents=True)
    (root / "reports").mkdir(parents=True)
    monkeypatch.setattr(api_module, "PROJECT_ROOT", root)
    monkeypatch.setattr(api_module, "REPORTS_DIR", tmp_path / "reports")
    sample = tmp_path / "evil.exe"
    sample.write_bytes(b"demo-malware")
    api = WebApi()

    fake_trace = {
        "id": "T-test", "title": "测试案件", "severity_label": "高危",
        "decision_label": "已阻止", "pid": 0, "path": str(sample),
        "process": "evil.exe", "rule_id": "user-r1", "case_note": "",
        "ioc_items": [{"type": "ip", "value": "8.8.8.8"}, {"type": "ip", "value": "10.0.0.1"}],
        "nodes": [],
    }
    monkeypatch.setattr(api, "threat_trace_detail",
                        lambda trace_id="": {"ok": True, "trace": fake_trace})
    monkeypatch.setattr(api, "startup_items", lambda: {"ok": True, "items": []})
    preview = api.incident_playbook_preview(trace_id="T-test")
    assert preview["ok"] and preview["ready"]
    target = preview["target"]
    assert target["path"] == str(sample) and target["remote_address"] == "8.8.8.8"
    acts = {a["id"]: a for a in preview["actions"]}
    assert acts["evidence"]["available"] and acts["quarantine_file"]["available"]
    assert acts["block_network"]["available"] and acts["mark_case"]["available"]
    assert "evidence" in preview["default_selected"] and "mark_case" in preview["default_selected"]
    assert "terminate_process" not in preview["default_selected"]

    calls = []
    monkeypatch.setattr(api, "incident_evidence",
                        lambda pid=None, path="", note="": (calls.append(("evidence", path)) or
                                                            {"ok": True, "path": str(root / "reports" / "ev.zip")}))
    monkeypatch.setattr(api, "network_quick_block",
                        lambda **kw: (calls.append(("block", kw.get("remote_address"))) or {"ok": True}))
    monkeypatch.setattr(api, "threat_trace_act",
                        lambda action="", **kw: (calls.append((action, kw)) or {"ok": True, "action": action}))

    class FakeEngine:
        def update_case(self, trace_id, status=None, note=None):
            calls.append(("mark_case", trace_id, status, note))
            return {"ok": True, "trace": {"id": trace_id, "status": status, "case_note": note}}

    monkeypatch.setattr(api, "_trace_engine_for", lambda *a, **k: FakeEngine())
    monkeypatch.setattr(api, "_timeline", lambda: object())
    executed = api.incident_playbook_execute(
        trace_id="T-test", actions=["evidence", "quarantine_file", "block_network", "mark_case"],
        note="隔离并封禁")
    assert executed["ok"] and executed["success"] == 4 and executed["failed"] == 0
    assert executed["playbook_id"].startswith("PB-")
    assert [c[0] for c in calls] == ["evidence", "quarantine", "block", "mark_case"]
    assert calls[-1][3].startswith("隔离并封禁") and "证据包" in calls[-1][3]
    hist = api.incident_playbook_history()
    assert hist["count"] == 1 and hist["items"][0]["id"] == executed["playbook_id"]
    assert any(a["action"] == "execute" for a in ops_mod.audit_tail(root / "data"))
    # 未勾选任何动作被拒绝
    assert api.incident_playbook_execute(trace_id="T-test", actions=[])["ok"] is False


# ------------------------------------------------------------------ 全局搜索 / 白名单
def test_global_search_and_server_whitelist(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(api_module, "PROJECT_ROOT", tmp_path)
    api = WebApi()

    class FakeEngine:
        def list(self, **kwargs):
            return {"traces": [{"id": "T1", "title": "Veyra 测试", "severity_label": "高危",
                                "decision_label": "已阻止", "process": "veyra.exe"}]}

    monkeypatch.setattr(api, "_timeline", lambda: object())
    monkeypatch.setattr(api, "_trace_engine_for", lambda *a, **k: FakeEngine())
    monkeypatch.setattr(api, "guard_rules_search",
                        lambda query="", limit=10: {"rules": [{"id": "user-1", "name": "Veyra 规则",
                                                               "target": "command", "severity": "high",
                                                               "pattern": "veyra"}]})
    monkeypatch.setattr(api, "startup_items",
                        lambda: {"ok": True, "items": [{"id": "s1", "name": "Veyra 启动项",
                                                        "command": "veyra.exe", "enabled": True,
                                                        "risk_label": "低危"}]})
    res = api.global_search("veyra")
    assert res["ok"]
    found = {x["type"] for x in res["results"]}
    assert {"trace", "rule", "startup"} <= found
    assert res["results"][0]["type"] == "trace"

    from dreamav.gui_web import server

    for name in ["quarantine_enhanced", "quarantine_batch", "quarantine_auto_clean_set",
                 "quarantine_auto_clean_run", "startup_enhanced", "startup_batch",
                 "trust_enhanced", "trust_cleanup", "guard_rule_stats", "guard_rule_feedback",
                 "network_enhanced", "network_quick_block", "timeline_mark",
                 "report_schedule_set", "report_schedule_run_now", "config_backup_export",
                 "config_backup_restore", "scan_mark_false_positive",
                 "incident_playbook_preview", "incident_playbook_execute", "global_search"]:
        assert name in server._ALLOWED, name
    for name in ["quarantine_batch", "quarantine_auto_clean_set", "quarantine_auto_clean_run",
                 "startup_batch", "trust_cleanup", "guard_rule_feedback", "network_quick_block",
                 "timeline_mark", "report_schedule_set", "report_schedule_run_now",
                 "config_backup_export", "config_backup_restore", "scan_mark_false_positive",
                 "incident_playbook_execute"]:
        assert name in server._OPS_WRITES, name
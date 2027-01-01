"""0.85.0 回归：Rust 稳定候选事件直通、状态轮询减负与 Rust 过滤观测。"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

import pytest

from dreamav.guard.api_defense import ApiDefenseManager
from dreamav.guard.core import Guard
from dreamav.guard.kernel_api_guard import (
    builtin_rule_count,
    builtin_rule_summaries,
    builtin_system_rules,
)
from dreamav.guard.rust_watcher import RustRealtimeSidecar
from dreamav.guard.winapi import FileChange


class _PendingHost:
    def __init__(self) -> None:
        self._pending_files: dict[str, object] = {}
        self.file_debounce = 0.2
        self.file_stable_age = 0.2
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._counts = {"skipped": 0}
        self.scanned: list[tuple[str, str, dict]] = []

    def _submit_scan(self, path: str, kind: str, extra: dict) -> bool:
        self.scanned.append((path, kind, extra))
        return True


def test_kernel_rule_summary_cache_and_include_rules_flag():
    rules = builtin_system_rules()
    summaries = builtin_rule_summaries()
    assert builtin_rule_count() == len(rules) == len(summaries)

    # 摘要返回独立副本：修改返回值不得污染缓存模板。
    original_ops = list(summaries[0]["operations"])
    summaries[0]["operations"].append("__mutated__")
    summaries[0]["target"] = "__mutated__"
    fresh = builtin_rule_summaries()
    assert fresh[0]["operations"] == original_ops
    assert fresh[0]["target"] != "__mutated__"

    # 规则本体也保持防御性拷贝语义。
    rules[0]["action"] = "__mutated__"
    assert builtin_system_rules()[0]["action"] != "__mutated__"


def test_api_defense_status_compact_payload_skips_kernel_rules():
    manager = ApiDefenseManager({
        "kernel_guard_enabled": False, "builtin_api_rules": True,
        "auto_block_after_critical": True, "kill_chain_threshold": 3,
    })
    try:
        full = manager.status()
        compact = manager.status(include_kernel_rules=False)
        expected = builtin_rule_count()
        assert len(full["kernel_guard"]["rules"]) == expected
        assert full["kernel_guard"]["rules_omitted"] is False

        kg = compact["kernel_guard"]
        assert kg["rules"] == []
        assert kg["rules_omitted"] is True
        assert kg["builtin_rule_count"] == expected
        assert kg["rule_count"] == full["kernel_guard"]["rule_count"]
        assert compact["detector_catalog"]

        # 每 1.5s 的界面轮询不再序列化全部内核规则摘要。
        full_size = len(json.dumps(full, ensure_ascii=False))
        compact_size = len(json.dumps(compact, ensure_ascii=False))
        assert compact_size < full_size // 2, (compact_size, full_size)

        direct = manager._kernel.status(include_rules=False)
        assert direct["rules"] == [] and direct["rules_omitted"] is True
    finally:
        manager.close()


def test_rust_watcher_preserves_stabilized_flag():
    sidecar = object.__new__(RustRealtimeSidecar)
    changes: list[FileChange] = []
    sidecar._on_change = changes.append

    sidecar._handle_watch_event({
        "type": "change", "root": r"C:\Users\u\Downloads", "source": 1,
        "action": "modified", "path": r"C:\Users\u\Downloads\setup.exe",
        "sensitive": False, "stabilized": True,
    })
    sidecar._handle_watch_event({
        "type": "change", "root": r"C:\Data", "source": 1,
        "action": "modified", "path": r"C:\Data\readme.txt",
        "sensitive": False,
    })
    sidecar._handle_watch_event({
        "type": "burst", "root": r"C:\Data", "source": 1,
        "path": r"C:\Data\bulk", "count": 12,
    })
    assert len(changes) == 3
    assert changes[0].stabilized is True
    assert changes[1].stabilized is False
    assert changes[2].stabilized is False


def test_pending_file_prefilled_signature_skips_second_debounce(tmp_path: Path):
    target = tmp_path / "stable.exe"
    target.write_bytes(b"MZ" + b"0" * 128)
    old = time.time() - 5
    os.utime(target, (old, old))
    info = os.lstat(target)
    signature = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)

    host = _PendingHost()
    change = FileChange(str(tmp_path), "modified", str(target), 0, stabilized=True)
    assert Guard._schedule_pending_file(host, change, delay=0.0, signature=signature) is True
    Guard._drain_pending_files(host)
    assert [item[0] for item in host.scanned] == [str(target)]
    assert host._pending_files == {}
    assert host._counts["skipped"] == 0


def test_pending_file_revalidates_changed_signature_and_redebounces(tmp_path: Path):
    target = tmp_path / "growing.exe"
    target.write_bytes(b"MZ" + b"0" * 128)
    old = time.time() - 5
    os.utime(target, (old, old))
    info = os.lstat(target)
    stale = (info.st_dev, info.st_ino, info.st_size + 1, info.st_mtime_ns)

    host = _PendingHost()
    change = FileChange(str(tmp_path), "modified", str(target), 0, stabilized=True)
    assert Guard._schedule_pending_file(host, change, delay=0.0, signature=stale) is True
    Guard._drain_pending_files(host)
    assert host.scanned == [], "签名变化必须回退去抖，不得直接提交扫描"
    item = next(iter(host._pending_files.values()))
    assert item.attempts == 1
    assert item.signature == (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    # 稳定后下一轮即可提交。
    item.ready = time.monotonic() - 0.01
    Guard._drain_pending_files(host)
    assert [entry[0] for entry in host.scanned] == [str(target)]


@pytest.mark.skipif(os.name != "nt", reason="Windows Rust 实时监控 sidecar")
def test_rust_sidecar_marks_stabilized_candidates(tmp_path: Path):
    from dreamav import rust_core
    from dreamav.guard.watchers import FileWatcherManager

    if rust_core.realtime_watcher_path() is None:
        pytest.skip("未找到 dreamav-realtime sidecar")
    changes: list[FileChange] = []
    errors: list[tuple[str, str]] = []
    lock = threading.Lock()
    stop = threading.Event()
    policy = {
        "debounce_ms": 40, "stable_age_ms": 40, "ransomware_threshold": 1000,
        "max_file_bytes": 64 * 1024 * 1024, "emit_all": False, "rule_patterns": [],
    }

    def on_change(change: FileChange) -> None:
        with lock:
            changes.append(change)

    mgr = FileWatcherManager(on_change, stop, lambda root, message: errors.append((root, message)))
    mgr.configure([(str(tmp_path), True)], policy=policy)
    mgr.start()
    try:
        target = tmp_path / "candidate.bin"
        target.write_bytes(b"candidate-bytes")
        deadline = time.monotonic() + 4.0
        matched: list[FileChange] = []
        while time.monotonic() < deadline:
            with lock:
                matched = [c for c in changes
                           if c.path.lower().endswith("candidate.bin") and c.action != "removed"]
            if matched:
                break
            time.sleep(0.03)
        assert matched, changes
        assert all(c.stabilized for c in matched), matched
        assert all(c.burst_counted for c in matched), "非敏感候选事件应标记 burst_counted"
        rust = mgr.status()["rust"]
        assert rust["counts"]["candidate_events"] >= 1, rust
        assert not errors, errors
    finally:
        stop.set()
        assert mgr.stop() is True


def test_webui_watchers_line_exposes_rust_filter_stats():
    root = Path(__file__).resolve().parents[1]
    js = (root / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    assert "rust_handled_share" in js
    assert "Rust 过滤" in js
    assert "rule_matched_events" in js

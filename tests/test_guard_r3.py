"""主动防御 R3 完整版回归测试。

覆盖：规则匹配/持久化、注册表保护（真实 RegNotify）、文件保护（真实 RDCW）、
弹窗处置、扫描服务有界队列、规则换代、完整模块启停、服务/任务解析。
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import threading
import time
import uuid
import winreg
from collections.abc import Callable
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock

import pytest

from dreamav.guard import Guard, winapi
from dreamav.guard.prompts import PromptManager
from dreamav.guard.protect import (
    FileProtectionManager,
    FileTarget,
    parse_service_image_path,
    parse_task_xml,
    quarantine_file,
)
from dreamav.guard.rules import RuleSet, match_file_pattern, match_registry_pattern
from dreamav.guard.scanner import ScanService, ScanTask
from dreamav.scan.quarantine import Quarantine
from dreamav.scan.verdict import ScanResult, Verdict


class FakeEngine:
    def __init__(self, verdict: Verdict = Verdict.MALICIOUS, delay: float = 0.0) -> None:
        self.verdict = verdict
        self.delay = delay
        self.scanned: list[str] = []
        self._cache: dict[str, tuple[Verdict, float]] = {}

    def scan_file(self, path: str | Path) -> ScanResult:
        return self.scan_bytes(Path(path).read_bytes(), label=str(path), detached=False)

    def scan_bytes(self, data: bytes, *, label: str, detached: bool) -> ScanResult:
        if self.delay:
            time.sleep(self.delay)
        digest = hashlib.sha256(data).hexdigest()
        cached = digest in self._cache
        if not cached:
            self.scanned.append(digest)
            self._cache[digest] = (self.verdict, 0.93 if self.verdict is Verdict.MALICIOUS else 0.01)
        verdict, score = self._cache[digest]
        return ScanResult(path=label, sha256=digest, size=len(data), verdict=verdict,
                          score=score, reasons=["fake engine"], cached=cached)


def wait_for(predicate, timeout: float = 12.0, interval: float = 0.08):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return None


def _read_hkcu(key: str, name: str) -> object:
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as handle:
        return winreg.QueryValueEx(handle, name)[0]


def test_rules_matching_and_persistence(tmp_path: Path) -> None:
    assert match_file_pattern(r"C:\Temp\*", r"C:\Temp\a.exe") is True
    assert match_file_pattern(r"C:\Temp\a.txt", r"C:\Temp\a.txt.bak") is False
    assert match_registry_pattern(r"HKCU\Software\Foo\*", r"HKCU\Software\Foo\Bar", "x") is True
    assert match_registry_pattern(r"HKCU\Software\Foo|Value", r"HKCU\Software\Foo", "Value") is True
    rules = RuleSet(tmp_path / "rules.json", tmp_path, tmp_path / "data")
    rule, error = rules.add_rule("保护目录", "file", str(tmp_path / "prot"), "alert")
    assert rule is not None, error
    assert rules.match_file_rule(str(tmp_path / "prot" / "x.txt")).id == rule.id
    rules.set_enabled("file.hosts", False)
    assert "file.hosts" in rules.disabled
    rules2 = RuleSet(tmp_path / "rules.json", tmp_path, tmp_path / "data")
    assert rules2.user_rules and rules2.user_rules[0].id == rule.id
    assert rules2.disabled == {"file.hosts"}
    assert rules2.remove_rule(rule.id)[0] is True


def test_file_protection_manager_restore(tmp_path: Path) -> None:
    target_file = tmp_path / "config.ini"
    target_file.write_text("known-good", encoding="utf-8")
    manager = FileProtectionManager(tmp_path / "data", tmp_path)
    manager.set_targets([FileTarget(str(target_file), action="restore", category="自定义保护")])
    assert manager.initialize() == []
    target_file.write_text("tampered", encoding="utf-8")
    problems = manager.initialize()
    assert problems and "修改" in problems[0]["reason"]
    ok, detail = manager.restore(str(target_file))
    assert ok, detail
    assert target_file.read_text(encoding="utf-8") == "known-good"


def test_file_guard_restores_real_change(tmp_path: Path) -> None:
    watch = tmp_path / "watch"
    watch.mkdir()
    protected = tmp_path / "protected.txt"
    protected.write_text("good", encoding="utf-8")
    guard = Guard({
        "file": True, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False, "hardening": "off",
        "self_protection": False, "dirs": [str(watch)], "mode": "protect",
        "baseline_scan": False,
    }, engine_factory=lambda: FakeEngine(Verdict.CLEAN), data_dir=tmp_path / "data")
    added = guard.add_protected("file", str(protected), "restore")
    assert added["ok"], added
    assert guard.start()["ok"]
    try:
        protected.write_text("tampered", encoding="utf-8")
        event = wait_for(lambda: next((e for e in guard.events(80)
                                      if "protected.txt" in e.get("path", "")
                                      and e.get("action") == "restored"), None))
        assert event is not None, guard.events(80)
        assert protected.read_text(encoding="utf-8") == "good"
    finally:
        guard.stop()


def test_registry_protection_restores_value(tmp_path: Path) -> None:
    key_name = f"Software\\DreamAVGuardR3_{uuid.uuid4().hex[:8]}"
    full = "HKCU\\" + key_name
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_name) as handle:
        winreg.SetValueEx(handle, "Value", 0, winreg.REG_SZ, "good")
    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": True,
        "services": False, "tasks": False, "browser": False, "hardening": "off",
        "hardening_enabled": False, "self_protection": False, "mode": "protect",
        "baseline_scan": False,
    }, engine_factory=lambda: FakeEngine(Verdict.CLEAN), data_dir=tmp_path / "data")
    try:
        rule = guard.add_rule("测试注册表", "registry", full + "\\*", "restore")
        assert rule["ok"], rule
        assert guard.start()["ok"]
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_name, 0, winreg.KEY_SET_VALUE) as handle:
            winreg.SetValueEx(handle, "Value", 0, winreg.REG_SZ, "bad")
        restored = wait_for(lambda: _read_hkcu(key_name, "Value") == "good")
        assert restored, guard.events(80)
        assert any(e.get("action") == "restored" and "DreamAVGuardR3" in str(e.get("path"))
                   for e in guard.events(80))
    finally:
        guard.stop()
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_name)
        except OSError:
            pass


def test_prompt_decision_quarantines(tmp_path: Path) -> None:
    drop = tmp_path / "drop"
    drop.mkdir()
    guard = Guard({
        "file": True, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False, "hardening": "off",
        "self_protection": False, "dirs": [str(drop)], "mode": "protect", "ask": True,
        "prompt_timeout": 20, "baseline_scan": False,
    }, engine_factory=lambda: FakeEngine(), data_dir=tmp_path / "data")
    assert guard.start()["ok"]
    try:
        sample = drop / "prompt-evil.exe"
        sample.write_bytes(b"MZ" + b"\x00" * 128)
        prompt = wait_for(lambda: (guard.prompts() or [None])[0])
        assert prompt is not None, guard.events(80)
        decided = guard.decide_prompt(prompt["id"], "quarantine", remember=False)
        assert decided["ok"], decided
        assert wait_for(lambda: not sample.exists()) is True
    finally:
        guard.stop()


def test_prompt_manager_timeout_and_explicit_remember(tmp_path: Path) -> None:
    calls: list[tuple[str, bool]] = []
    path = tmp_path / "decisions.json"
    manager = PromptManager(path, timeout=60, max_pending=1)
    request = dict(kind="file", title="测试", subject="a", options=[
        {"action": "block", "label": "阻止"}, {"action": "allow", "label": "放行"}],
        default="block", on_decide=lambda action, remember: calls.append((action, remember)),
        remember_key="same")
    try:
        first = manager.ask(**request)
        assert first["status"] == "pending"
        assert manager.ask(**request)["status"] == "full"
        assert calls == []
        manager._expire(first["id"])
        assert calls == [("block", False)]
        assert manager.status()["timeout"] == 1
        assert manager.status()["timeout_s"] == 60
        second = manager.ask(**request)
        assert manager.decide(second["id"], "allow", remember=True)["ok"]
        assert calls[-1] == ("allow", True)
        assert manager.status()["remembered_rules"] == 0
        assert not path.exists()
        assert manager.remember("same", "allow")
        assert PromptManager(path).ask(**request)["status"] == "remembered"
        assert calls[-1] == ("allow", False)
    finally:
        manager.cancel_all()


@pytest.fixture
def guard_without_watchers(tmp_path: Path) -> Guard:
    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False, "hardening": "off",
        "self_protection": False, "dirs": [str(tmp_path)], "mode": "protect", "ask": True,
        "baseline_scan": False, "audit_mode": "off",
    }, engine_factory=FakeEngine, data_dir=tmp_path / "data")
    guard._started_at = 1.0
    guard._subscription_generation = guard.rules.snapshot[0]
    return guard


def _file_task(path: Path, generation: int, *, kind: str = "file") -> ScanTask:
    with winapi.pinned_directory(path.parent) as parent:
        with winapi.checked_file(parent, path.name) as (_, info):
            return ScanTask(3, 1, str(path), kind, generation,
                            file_identity=info.identity, parent_identity=parent.identity)


def test_old_scan_and_prompt_decision_are_invalidated_by_rule_change(
        tmp_path: Path, guard_without_watchers: Guard) -> None:
    guard = guard_without_watchers
    sample, other = tmp_path / "sample.exe", tmp_path / "other.exe"
    sample.write_bytes(b"first fixture")
    other.write_bytes(b"second fixture")
    generation = guard.rules.snapshot[0]
    task, pending_task = _file_task(sample, generation), _file_task(other, generation)
    engine = FakeEngine()
    result, pending_result = engine.scan_file(sample), engine.scan_file(other)
    decisions = tmp_path / "decisions.json"
    queued: list[Callable[[], None]] = []
    manager = PromptManager(decisions, timeout=60, dispatch=queued.append, on_event=guard._on_prompt_event)
    guard._prompts = manager
    try:
        guard._on_scan_result(task, result)
        submitted, = guard.prompts()
        assert guard.decide_prompt(submitted["id"], "quarantine", remember=True)["ok"]
        assert len(queued) == 1
        guard._on_scan_result(pending_task, pending_result)
        pending, = guard.prompts()
        assert pending["subject"] == str(other)

        changed = guard.add_rule("换代", "file", str(tmp_path / "unrelated.exe"), "alert")
        assert changed["ok"], changed
        new_generation = guard.rules.snapshot[0]
        assert new_generation > generation
        assert guard.prompts() == []
        assert not guard.decide_prompt(pending["id"], "quarantine", remember=True)["ok"]
        assert len(queued) == 1
        before = guard.events()
        guard._on_scan_result(task, result)
        assert guard.events() == before
        queued.pop()()
        assert any(event["action"] == "cancelled" and event["path"] == str(sample)
                   and event["policy_generation"] == generation for event in guard.events())
        assert manager.status()["remembered_rules"] == 0
        assert not decisions.exists()
        assert sample.read_bytes() == b"first fixture" and other.read_bytes() == b"second fixture"
        assert list(guard.quarantine.root.iterdir()) == []

        guard._on_scan_result(replace(task, generation=new_generation), result)
        current, = guard.prompts()
        assert current["subject"] == str(sample) and current["id"] != submitted["id"]
        assert len(queued) == 0
    finally:
        manager.cancel_all()


@pytest.mark.parametrize("kind", ["baseline", "overflow"])
def test_rescan_only_reports_even_with_file_identity(
        tmp_path: Path, guard_without_watchers: Guard, kind: str) -> None:
    guard = guard_without_watchers
    guard.ask = False
    sample = tmp_path / "rescan.exe"
    sample.write_bytes(b"rescan fixture")
    task = _file_task(sample, guard.rules.snapshot[0], kind=kind)
    result = FakeEngine().scan_file(sample)
    assert guard._can_act_on_scan(replace(task, kind="file"))
    guard._on_scan_result(task, result)
    event = guard.events()[-1]
    assert (event["kind"], event["action"], event["verdict"]) == ("file", "observed", "malicious")
    if kind == "overflow":
        assert event["source"] == "overflow_rescan"
    assert sample.read_bytes() == b"rescan fixture"
    assert list(guard.quarantine.root.iterdir()) == []


@pytest.mark.parametrize(("deny_at", "expected"), [(1, "cancelled"), (2, "partial"), (None, "quarantined")])
def test_quarantine_write_authorization_boundaries(
        tmp_path: Path, guard_without_watchers: Guard, deny_at: int | None, expected: str) -> None:
    guard = guard_without_watchers
    sample = tmp_path / "sample.exe"
    content = b"authorization fixture"
    sample.write_bytes(content)
    result = FakeEngine().scan_file(sample)
    task = _file_task(sample, guard.rules.snapshot[0])
    calls = 0

    def authorize() -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            assert list(guard.quarantine.root.iterdir()) == []
        elif calls == 2:
            assert guard.quarantine.read_bytes(result.sha256) == content
        if calls == deny_at:
            guard._stop.set()
        guard._authorize_write()

    status, detail = quarantine_file(guard.quarantine, sample, result, max_bytes=1024,
                                     parent_identity=task.parent_identity, file_identity=task.file_identity,
                                     authorize_write=authorize)
    assert status == expected, detail
    assert calls == (1 if deny_at == 1 else 2)
    if deny_at is not None:
        assert sample.read_bytes() == content
    else:
        assert not sample.exists()
    if deny_at == 1:
        assert list(guard.quarantine.root.iterdir()) == []
    else:
        assert guard.quarantine.read_bytes(result.sha256) == content


def test_quarantine_rejects_replaced_file_with_same_contents(tmp_path: Path) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"same contents")
    result = FakeEngine().scan_file(sample)
    original = _file_task(sample, 1)
    moved = sample.rename(tmp_path / "original.exe")
    sample.write_bytes(moved.read_bytes())
    replacement = _file_task(sample, 1)
    assert replacement.parent_identity == original.parent_identity
    assert replacement.file_identity != original.file_identity
    vault = Quarantine(tmp_path / "quarantine")
    status, detail = quarantine_file(vault, sample, result, max_bytes=1024,
                                     parent_identity=original.parent_identity, file_identity=original.file_identity)
    assert status == "failed" and "文件对象已更换" in detail
    assert sample.read_bytes() == moved.read_bytes() == b"same contents"
    assert list(vault.root.iterdir()) == []


def test_scan_service_uses_content_cache_and_reports_missing(tmp_path: Path) -> None:
    engine = FakeEngine(Verdict.CLEAN)
    results: list[tuple[ScanTask, ScanResult]] = []
    missing: list[str] = []
    service = ScanService(lambda: engine, lambda task, result: results.append((task, result)),
                          on_missing=lambda task: missing.append(task.path)).start()
    try:
        sample = tmp_path / "a.exe"
        sample.write_bytes(b"first")
        before = sample.stat()
        extra = {"watch_root": str(tmp_path)}
        assert service.submit(sample, extra=extra)
        assert wait_for(lambda: len(results) == 1, timeout=5)
        assert service.submit(sample, extra=extra)
        assert wait_for(lambda: len(results) == 2, timeout=5)
        sample.write_bytes(b"other")
        os.utime(sample, ns=(before.st_atime_ns, before.st_mtime_ns))
        assert sample.stat().st_mtime_ns == before.st_mtime_ns
        assert sample.stat().st_size == before.st_size
        assert service.submit(sample, extra=extra)
        assert wait_for(lambda: len(results) == 3, timeout=5)
        first, repeated, changed = (result for _, result in results)
        assert not first.cached and repeated.cached and not changed.cached
        assert first.sha256 == repeated.sha256 == hashlib.sha256(b"first").hexdigest()
        assert changed.sha256 == hashlib.sha256(b"other").hexdigest()
        assert len(engine.scanned) == 2
        assert service.status()["counts"]["cache_hits"] == 1
        assert all(task.file_identity and task.parent_identity for task, _ in results)
        assert service.submit(tmp_path / "gone.exe", extra=extra)
        assert wait_for(lambda: missing, timeout=5) == [str(tmp_path / "gone.exe")]
    finally:
        service.stop()


def test_scan_queue_deduplicates_within_generation_and_discards_on_reload(tmp_path: Path) -> None:
    service = ScanService(FakeEngine, lambda task, result: None, queue_size=16)
    path = tmp_path / "same.exe"
    assert service.submit(path, generation=1)
    assert not service.submit(path, generation=1)
    assert service.submit(path, generation=2)
    for index in range(14):
        assert service.submit(tmp_path / f"sample-{index}.exe", generation=2)
    assert not service.submit(tmp_path / "overflow.exe", generation=2)
    counts = service.status()["counts"]
    assert counts["deduped"] == counts["queue_full"] == 1
    service.discard_pending()
    assert service.queue_depth == 0
    assert service.status()["counts"]["skipped"] == 16
    assert service.submit(path, generation=2)


def test_full_modules_start_stop(tmp_path: Path) -> None:
    guard = Guard({
        "file": True, "autostart": True, "process": False, "registry": True,
        "services": True, "tasks": True, "browser": True, "hardening": "alert",
        "self_protection": False, "dirs": [str(tmp_path)], "mode": "monitor",
        "baseline_scan": False,
    }, engine_factory=lambda: FakeEngine(Verdict.CLEAN), data_dir=tmp_path / "data")
    started = guard.start()
    assert started["ok"], started
    try:
        status = guard.status()
        assert status["running"] is True
        assert status["modules"]["services"] is True
        assert status["watchers"]["registry"]["keys"] >= 20
        assert status["watchers"]["file"]["roots"]
        assert status["performance"]["threads"] >= 5
    finally:
        t0 = time.time()
        guard.stop()
        assert time.time() - t0 < 5.0
    assert guard.status()["running"] is False


def test_service_and_task_parsing() -> None:
    assert parse_service_image_path(r'"C:\Windows\System32\svchost.exe" -k netsvcs') == \
        r"C:\Windows\System32\svchost.exe"
    xml = b'''<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions><Exec><Command>C:\\Windows\\System32\\cmd.exe</Command><Arguments>/c calc</Arguments></Exec></Actions>
</Task>'''
    # 声明 UTF-16 但字节是 UTF-8 时按真实任务 XML 的 UTF-16 再测一次
    utf16 = xml.decode("utf-8").encode("utf-16")
    assert parse_task_xml(utf16) == (r"C:\Windows\System32\cmd.exe", "/c calc")


class _Fake:
    def scan_file(self, path):
        p = Path(path)
        data = p.read_bytes()
        return self.scan_bytes(data, label=str(p), detached=False)

    def scan_bytes(self, data: bytes, *, label: str, detached: bool) -> ScanResult:
        digest = hashlib.sha256(data).hexdigest()
        return ScanResult(label, digest, len(data), Verdict.CLEAN, 0.0, reasons=[])


def _wait(predicate, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.1)
    return None


def test_start_stop_restart(tmp_path: Path) -> None:
    drop = tmp_path / "drop"
    drop.mkdir()
    guard = Guard({
        "file": True, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False, "hardening": "off",
        "self_protection": False, "dirs": [str(drop)], "mode": "monitor",
        "baseline_scan": False,
    }, engine_factory=lambda: _Fake(), data_dir=tmp_path / "data")
    assert guard.start()["ok"]
    assert guard.start()["ok"]  # 幂等
    guard.stop()
    guard.stop()  # 幂等
    assert guard.start()["ok"]
    try:
        sample = drop / "again.exe"
        sample.write_bytes(b"MZ" + b"\x00" * 64)
        assert _wait(lambda: guard.status()["counts"]["scanned"] >= 1)
    finally:
        guard.stop()


def test_cli_guard_short_run(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parent.parent
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root)
    proc = subprocess.run(
        [sys.executable, "-m", "dreamav", "guard", "--dirs", str(tmp_path),
         "--no-file", "--no-autostart", "--no-process", "--no-registry",
         "--no-services", "--no-tasks", "--no-browser", "--no-self",
         "--no-hardening", "--no-baseline", "--duration", "1", "--json"],
        cwd=root, env=env, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=40,
    )
    assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
    assert "Traceback" not in (proc.stderr or "")
    assert "主动防御" in ((proc.stdout or "") + (proc.stderr or ""))


@pytest.fixture
def local_web_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from dreamav.gui_web import api as web

    api = web.WebApi(project_root=tmp_path)
    api._guard_ruleset = RuleSet(tmp_path / "rules.json", tmp_path, tmp_path / "data")
    monkeypatch.setattr(web, "load_config", lambda: {"security.backend": "r0"})
    monkeypatch.setattr(web, "elevation_status", lambda: {"elevated": False})
    monkeypatch.setattr(api, "_r0_status", lambda: {"available": False})
    return api


def test_web_api_guard_surface(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, local_web_api) -> None:
    from dreamav import guard as guard_module

    api = local_web_api

    def make_guard(options, *, rules, engine_factory=None):
        return Guard(options, engine_factory=engine_factory, data_dir=tmp_path / "data", rules=rules)

    monkeypatch.setattr(guard_module, "Guard", make_guard)
    monkeypatch.setattr(api, "_guard_engine", _Fake)
    status = api.guard_status()
    assert status["ok"] and status["running"] is False
    assert api.guard_prompts() == {"ok": True, "prompts": []}
    rules = api.guard_rules()
    assert rules["ok"] and len(rules["rules"]) > 10
    added = api.guard_rule_add("tmp", "file", str(tmp_path / "x"), "alert")
    assert added["ok"], added
    tested = api.guard_rule_test("file", str(tmp_path / "x"))
    assert tested["ok"] and any(item["id"] == added["rule"]["id"] for item in tested["matches"]), tested
    assert api.guard_rule_remove(added["rule"]["id"])["ok"]
    started = api.guard_start({"dirs": [str(tmp_path)], "file": False, "autostart": False,
                               "process": False, "registry": False, "services": False,
                               "tasks": False, "browser": False, "self_protection": False,
                               "hardening": "off", "baseline_scan": False})
    try:
        assert started["ok"], started
        assert api.guard_status()["running"] is True
    finally:
        stopped = api.guard_stop()
    assert stopped["ok"], stopped
    assert api.guard_status()["running"] is False


@pytest.mark.parametrize("published", [False, True])
def test_web_stop_during_start_is_visible_and_retryable(
        local_web_api, monkeypatch: pytest.MonkeyPatch, published: bool) -> None:
    from dreamav import guard as guard_module
    from dreamav.gui_web import api as web

    api = local_web_api
    entered, release = threading.Event(), threading.Event()
    guard = Mock(spec=Guard)
    guard.lifecycle_status.return_value = {"running": False, "stopping": published}
    guard.status.return_value = {"running": False}
    guard.stop.return_value = {"ok": True, "status": {"running": False}}
    monitor = Mock()
    monitor.stop.return_value = {"ok": True, "state": "stopped"}
    api._wesp_monitor = monitor
    monkeypatch.setattr(web, "load_config", lambda: {"security.backend": "wesp"})

    def pause_startup() -> None:
        entered.set()
        assert release.wait(5), "test did not release startup"

    def make_guard(*args, **kwargs):
        if not published:
            pause_startup()
        return guard

    def start(*, cancel):
        if published:
            pause_startup()
        assert cancel is api._guard_stop_requested
        return {"ok": False, "error": "启动已取消"} if cancel.is_set() else {"ok": True}

    guard.start.side_effect = start
    monkeypatch.setattr(guard_module, "Guard", make_guard)
    replies = []
    starter = threading.Thread(target=lambda: replies.append(api.guard_start()), daemon=True)
    starter.start()
    try:
        assert entered.wait(5)
        status = api.guard_status()
        assert status["starting"] and status["details_pending"] and not status["retry_stop"]
        busy = api.guard_stop()
        assert not busy["ok"] and busy["retry_stop"]
        status = api.guard_status()
        assert status["starting"] and status["details_pending"] and status["retry_stop"]
        assert guard.request_stop.call_count == int(published)
        guard.status.assert_not_called()
        guard.stop.assert_not_called()
        monitor.stop.assert_not_called()
    finally:
        release.set()
        starter.join(timeout=5)
    assert not starter.is_alive()
    assert replies == [{"ok": False, "error": "启动已取消"}]
    monitor.start.assert_not_called()
    assert api.guard_status()["retry_stop"]
    stopped = api.guard_stop()
    assert stopped["ok"] and not stopped["retry_stop"]
    guard.stop.assert_called_once_with()
    monitor.stop.assert_called_once_with()
    status = api.guard_status()
    assert not status["running"] and not status["starting"] and not status["retry_stop"]


def test_web_wesp_stop_failure_blocks_restart_until_cleanup_confirms(local_web_api) -> None:
    api = local_web_api
    monitor = Mock()
    monitor.stop.side_effect = [
        {"ok": False, "state": "error", "error": "cleanup unconfirmed"},
        {"ok": True, "state": "stopped"},
    ]
    monitor.start.return_value = {"ok": True, "state": "starting"}
    api._wesp_monitor = monitor
    assert api.wesp_start()["ok"]

    stopped = api.guard_stop()
    assert not stopped["ok"] and stopped["retry_stop"]
    assert stopped["status"]["wesp_stop_error"] == "cleanup unconfirmed"
    assert api.guard_status()["wesp_stop_error"] == "cleanup unconfirmed"
    assert not api.guard_start()["ok"] and not api.wesp_start()["ok"]
    assert api._guard is None
    monitor.start.assert_called_once()

    assert api.wesp_stop()["ok"]
    assert api.guard_status()["wesp_stop_error"] == ""
    assert api.wesp_start()["ok"]
    assert monitor.start.call_count == 2


def test_web_status_error_is_not_serialized_as_stopped(local_web_api) -> None:
    from dreamav.gui_web.server import _Handler

    local_web_api._guard = Mock(spec=Guard)
    local_web_api._guard.status.side_effect = RuntimeError("status unavailable")
    handler = _Handler.__new__(_Handler)
    handler.api = local_web_api
    handler.path = "/api/guard_status"
    handler.headers = {"Content-Length": "2"}
    handler.rfile = BytesIO(b"{}")
    handler._json = Mock()

    handler.do_POST()

    handler._json.assert_called_once_with(500, {"ok": False, "error": "RuntimeError: status unavailable"})


def test_autostart_value_handler(tmp_path: Path) -> None:
    guard = Guard({"file": False, "autostart": False, "process": False, "registry": False,
                   "services": False, "tasks": False, "browser": False,
                   "hardening": "off", "self_protection": False},
                  engine_factory=lambda: _Fake(), data_dir=tmp_path / "data")
    spec = type("Spec", (), {
        "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        "rule_id": "reg.run.hkcu", "kind": "autostart",
    })()
    target = tmp_path / "autorun.exe"
    target.write_bytes(b"MZ")
    guard._handle_autostart_value(spec, {
        "change": "value_added", "name": "Test", "new": (1, f'"{target}" /x'),
    })
    events = [e for e in guard.events(20) if e.get("kind") == "autostart"]
    assert events and "Test" in events[-1].get("detail", "")
    assert events[-1].get("entry", {}).get("command", "").endswith("/x")

"""用户态安装/驱动策略闭环、通知与场景自动识别联动回归。"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from dreamav.guard.core import Guard
from dreamav.guard.experience import ExperienceCenter
from dreamav.guard.lifecycle_monitor import LifecycleMonitor
from dreamav.guard.prompts import PromptManager
from dreamav.report.log_center import _parse_guard


def _guard(tmp_path: Path, **extra) -> Guard:
    opts = {
        "mode": "monitor", "ask": False, "file": False, "autostart": False, "process": False,
        "registry": False, "services": False, "tasks": False, "browser": False,
        "behavior_rules": False, "adaptive_defense": False,
    }
    opts.update(extra)
    guard = Guard(opts, data_dir=str(tmp_path))
    guard._submit_scan = lambda *a, **k: None  # type: ignore[method-assign]
    guard._process_context = lambda pid: {}  # type: ignore[method-assign]
    return guard


def _rows(guard: Guard) -> list[dict]:
    path = Path(guard.data_dir) / "logs" / "guard.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def _wait_rows(guard: Guard, predicate, timeout: float = 2.0) -> list[dict]:
    deadline = time.monotonic() + timeout
    rows = _rows(guard)
    while time.monotonic() < deadline:
        rows = _rows(guard)
        if predicate(rows):
            return rows
        time.sleep(0.02)
    return rows


def test_guard_user_install_ask_records_silent_args_and_pending(tmp_path: Path):
    guard = _guard(tmp_path)
    try:
        setup = tmp_path / "SetupApp.exe"
        guard._on_process(str(setup), 999999, "SetupApp.exe", f'"{setup}" /S /quiet')
        center = guard.advanced_status() and guard._advanced
        pending = center.install.pending()
        assert len(pending) == 1
        event = pending[0]
        assert event["silent"] is True
        assert event["silent_args"] == ["/S", "/quiet"]
        assert "/S" in event["cmdline"]
        rows = _wait_rows(guard, lambda rs: any(
            r.get("kind") == "install" and r.get("action") == "ask" for r in rs))
        ask_rows = [r for r in rows if r.get("kind") == "install" and r.get("action") == "ask"]
        assert len(ask_rows) == 1
        row = ask_rows[0]
        assert row["installer_event_id"] == event["id"]
        assert row["silent_install"] is True
        assert row["silent_args"] == "/S /quiet"
        assert "静默安装参数：/S /quiet" in row["detail"]
        assert row["rule"] == "install.guard"
        decided = center.install.decide(event["id"], allow=True, remember_uac=True)
        assert decided["ok"] and decided["event"]["status"] == "allowed"
    finally:
        guard.audit.close()


def test_guard_user_install_whitelist_user_rule_and_notify_only(tmp_path: Path):
    guard = _guard(tmp_path)
    try:
        setup = tmp_path / "setup_exe.exe"
        guard._advanced.install.add_whitelist(str(setup), kind="process", note="可信安装器")
        guard._on_process(str(setup), 888888, "setup_exe.exe", f'"{setup}" /norestart')
        rows = _wait_rows(guard, lambda rs: any(
            r.get("kind") == "install" and r.get("action") == "allowed" for r in rs))
        allowed = [r for r in rows if r.get("kind") == "install" and r.get("action") == "allowed"]
        assert len(allowed) == 1
        assert allowed[0]["user_rule"] is True
        assert "可信安装器" in allowed[0]["detail"] or "白名单" in allowed[0]["detail"]

        guard._advanced.install.configure({"notify_only": True})
        setup2 = tmp_path / "setup_other.exe"
        guard._on_process(str(setup2), 777777, "setup_other.exe", f'"{setup2}" /quiet')
        rows = _wait_rows(guard, lambda rs: any(
            r.get("kind") == "install" and r.get("action") == "observed"
            and r.get("installer_name") == "setup_other.exe" for r in rs))
        observed = [r for r in rows if r.get("kind") == "install"
                    and r.get("action") == "observed" and r.get("installer_name") == "setup_other.exe"]
        assert len(observed) == 1
        assert observed[0]["verdict"] == "medium"
        assert observed[0]["install_decision"] == "notify"
        assert "仅提示模式" in observed[0]["detail"]
        assert observed[0]["silent_args"] == "/quiet"
    finally:
        guard.audit.close()


def test_guard_install_prompt_reject_terminates_and_updates_policy(tmp_path: Path):
    guard = _guard(tmp_path, mode="protect", ask=True)
    manager = PromptManager(tmp_path / "prompt_decisions.json", timeout=30.0)
    guard._prompts = manager
    calls: list[tuple[int, str]] = []
    guard._terminate_observed_process = lambda pid, name: (calls.append((pid, name)) or (True, ""))  # type: ignore[method-assign]
    try:
        setup = tmp_path / "installer_x.exe"
        guard._on_process(str(setup), 666666, "installer_x.exe", f'"{setup}" /S')
        pending = manager.pending()
        assert len(pending) == 1
        prompt = pending[0]
        assert prompt["kind"] == "install"
        assert "静默安装参数：/S" in prompt["detail"]
        assert prompt["default"] == "reject"
        assert prompt["options"] and {o["action"] for o in prompt["options"]} == {"allow", "reject"}
        rows = _wait_rows(guard, lambda rs: any(
            r.get("kind") == "install" and r.get("action") == "ask" for r in rs))
        ask = [r for r in rows if r.get("kind") == "install" and r.get("action") == "ask"]
        assert ask and ask[-1]["prompt_id"] == prompt["id"]

        result = manager.decide(prompt["id"], "reject", False)
        assert result["ok"] is True
        assert calls == [(666666, "installer_x.exe")]
        assert guard._advanced.install.pending() == []
        decisions = guard._advanced.install.get("events", [])
        assert decisions[-1]["status"] == "rejected"
        rows = _wait_rows(guard, lambda rs: any(
            r.get("kind") == "install" and r.get("action") == "blocked" for r in rs))
        blocked = [r for r in rows if r.get("kind") == "install" and r.get("action") == "blocked"]
        assert len(blocked) == 1
        assert blocked[0]["terminated"] is True
        assert "用户拒绝安装" in blocked[0]["detail"]
    finally:
        manager.cancel_all()
        guard.audit.close()


def test_guard_driver_callback_populates_first_load_and_dedupes(tmp_path: Path):
    guard = _guard(tmp_path)
    driver_file = tmp_path / "evilflt.sys"
    driver_file.write_bytes(b"MZ" + b"\x00" * 64)
    guard._resolve_driver_image_path = lambda image: str(driver_file)  # type: ignore[method-assign]
    guard._inspect_driver_signature = lambda path: {  # type: ignore[method-assign]
        "signature": "unsigned", "publisher": "", "signature_valid": False,
        "signature_type": "unsigned", "whql": False, "error": "",
    }
    try:
        guard._advanced.driver.configure({"enabled": True, "unknown_action": "notify"})
        guard._on_lifecycle_driver_load("evilflt", {"display_name": "Unknown Filter", "state": 4},
                                        r"\SystemRoot\System32\drivers\evilflt.sys")
        status = guard._advanced.driver.status()
        assert status["first_load_count"] == 1
        item = status["first_loads"][-1]
        assert item["driver_name"] == "evilflt.sys"
        assert item["driver_path"] == str(driver_file)
        rows = _wait_rows(guard, lambda rs: any(r.get("kind") == "driver" for r in rs))
        drv = [r for r in rows if r.get("kind") == "driver"]
        assert len(drv) == 1
        row = drv[0]
        assert row["first_load"] is True
        assert row["driver_decision"] == "notify"
        assert row["service_name"] == "evilflt"
        assert row["enforcement"] == "user_mode_audit"
        assert "首次加载未知签名驱动" in row["detail"]

        # 第二次相同驱动已是已知驱动：不再重复提示或写事件。
        count_before = len(rows)
        guard._on_lifecycle_driver_load("evilflt", {"display_name": "Unknown Filter", "state": 4},
                                        r"\SystemRoot\System32\drivers\evilflt.sys")
        time.sleep(0.08)
        assert len(_rows(guard)) == count_before
    finally:
        guard.audit.close()


def test_lifecycle_monitor_invokes_driver_callback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    log_path = tmp_path / "guard.jsonl"
    monitor = LifecycleMonitor(tmp_path, log_path)
    seen: list[tuple[str, dict, str]] = []
    monitor.set_driver_callback(lambda name, row, image: seen.append((name, row, image)))
    drivers = iter([
        {"disk": {"display_name": "Disk Driver", "state": 4}},
        {"disk": {"display_name": "Disk Driver", "state": 4},
         "newdrv": {"display_name": "New Driver", "state": 4}},
    ])
    monkeypatch.setattr("dreamav.guard.lifecycle_monitor.enumerate_running_drivers",
                        lambda: next(drivers))
    monkeypatch.setattr("dreamav.guard.lifecycle_monitor.driver_image_path",
                        lambda name: rf"\SystemRoot\System32\drivers\{name}.sys")
    assert monitor._poll_drivers() == 0
    assert monitor._poll_drivers() == 1
    assert len(seen) == 1
    name, row, image = seen[0]
    assert name == "newdrv" and row["display_name"] == "New Driver"
    assert image.endswith("newdrv.sys")


def test_guard_experience_notifications_and_scenario_thread(tmp_path: Path):
    guard = _guard(tmp_path, mode="protect")
    center = ExperienceCenter(tmp_path / "security_suite" / "experience.json")
    detected = threading.Event()
    calls = {"n": 0}
    real_detect = center.detect_scenario

    def fake_detect(*args, **kwargs):
        calls["n"] += 1
        detected.set()
        return real_detect(*args, **kwargs)

    center.detect_scenario = fake_detect  # type: ignore[method-assign]
    try:
        bound = guard.set_experience_center(center, scenario_interval=0.05)
        assert bound["ok"] and bound["bound"] is True
        guard._emit("process", "blocked", r"C:\Tools\bad.exe", "high",
                    detail="已终止高危程序 bad.exe", pid=4321, name="bad.exe")
        notes = center.notifications()
        assert notes["total"] == 1
        item = notes["items"][0]
        assert item["title"] == "已终止高危程序 bad.exe"
        assert item["severity"] == "high" and item["category"] == "process"
        assert item["app"].casefold() == "bad.exe"
        assert "bad.exe" in item["body"]

        # 信息级普通观察不打扰通知中心。
        guard._emit("process", "observed", r"C:\Tools\ok.exe", "info",
                    detail="普通观察记录", pid=1234, name="ok.exe")
        assert center.notifications()["total"] == 1

        # 静默事件不进入通知中心。
        guard._emit("process", "blocked", r"C:\Tools\quiet.exe", "high",
                    detail="静默处置", silent=True, pid=5555, name="quiet.exe")
        assert center.notifications()["total"] == 1

        assert detected.wait(1.5), "场景自动识别线程未触发"
        assert calls["n"] >= 1
    finally:
        guard.set_experience_center(None)
        guard.audit.close()
    # 解除绑定后线程停止，不再继续识别。
    snapshot = calls["n"]
    time.sleep(0.15)
    assert calls["n"] == snapshot


def test_file_meta_reads_fixed_file_version(tmp_path: Path):
    import os
    import re

    from dreamav.scan.file_meta import file_version

    if os.name != "nt":
        pytest.skip("仅 Windows 有版本资源")
    kernel32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "kernel32.dll"
    if not kernel32.exists():
        pytest.skip("缺少系统 DLL 样本")
    assert re.fullmatch(r"\d+\.\d+\.\d+\.\d+", file_version(kernel32))
    bad = tmp_path / "not_a_pe.sys"
    bad.write_bytes(b"not a pe")
    assert file_version(bad) == ""


def test_log_center_parses_install_and_driver_policy_fields():
    text = "\n".join([
        json.dumps({
            "kind": "install", "action": "ask", "path": r"C:\Setup.exe", "verdict": "high",
            "detail": "发现软件安装「Setup.exe」（exe），等待用户确认，静默安装参数：/S",
            "installer_kind": "exe", "installer_name": "Setup.exe",
            "installer_event_id": "inst_abc", "silent_install": True, "silent_args": "/S",
            "user_rule": False, "uac_inherited": True, "install_decision": "ask",
            "initiator": r"C:\Tools\launcher.exe", "rule": "install.guard", "ts": 1760000000,
        }, ensure_ascii=False),
        json.dumps({
            "kind": "driver", "action": "observed", "path": r"C:\Windows\System32\drivers\x.sys",
            "verdict": "medium", "detail": "首次加载未知签名驱动：x.sys",
            "driver_name": "x.sys", "service_name": "xsvc", "first_load": True,
            "driver_decision": "notify", "signature_type": "unsigned",
            "enforcement": "user_mode_audit", "ts": 1760000001,
        }, ensure_ascii=False),
    ])
    records, errors = _parse_guard(text)
    assert errors == 0 and len(records) == 2
    install, driver = records
    assert install["category"] == "软件安装" and install["level"] == "error"
    assert install["fields"]["安装程序"] == "Setup.exe"
    assert install["fields"]["静默参数"] == "/S"
    assert install["fields"]["安装类型"] == "exe"
    assert install["fields"]["发起程序"] == r"C:\Tools\launcher.exe"
    assert install["fields"]["UAC 继承"] in ("是", "True", True)
    assert driver["category"] == "驱动" and driver["level"] == "warn"
    assert driver["fields"]["首次加载"] in ("是", "True", True)
    assert driver["fields"]["签名类型"] == "unsigned"
    assert driver["fields"]["执行方式"] == "user_mode_audit"
"""声明式自保护清单（protect_dirs / protect_keys）回归测试。

只启动关闭了文件/注册表/进程订阅的 Guard（fake engine + tmp_path），
校验基线、删除检测、vault 恢复路径与非法配置容错。
"""
from __future__ import annotations

import hashlib
import os
import time
import uuid
import winreg
from pathlib import Path

from dreamav.guard import Guard
from dreamav.guard.selfprotect import (
    DEFAULT_INTERVAL,
    load_self_protection_config,
)
from dreamav.scan.verdict import ScanResult, Verdict


class FakeEngine:
    def scan_file(self, path):
        data = Path(path).read_bytes()
        return self.scan_bytes(data, label=str(path), detached=False)

    def scan_bytes(self, data, *, label, detached):
        return ScanResult(label, hashlib.sha256(data).hexdigest(), len(data),
                          Verdict.CLEAN, 0.0, reasons=["fake"])


def _make_guard(tmp_path: Path, self_protection, *, hardening: str = "restore",
                mode: str = "protect") -> Guard:
    return Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": hardening, "self_protection": self_protection,
        "mode": mode, "baseline_scan": False, "audit_mode": "off",
    }, engine_factory=lambda: FakeEngine(), data_dir=tmp_path / "data")


def _self_events(guard: Guard) -> list[dict]:
    return [event for event in guard.events(50)
            if event.get("kind") == "self_protection"]


def _wait_for(predicate, timeout: float = 6.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.1)
    return None


def test_watchdog_runs_self_protection_periodically(tmp_path: Path) -> None:
    target = tmp_path / "install" / "config.json"
    target.parent.mkdir()
    target.write_text("{}", encoding="utf-8")
    guard = _make_guard(tmp_path, {
        "protect_dirs": [str(target)], "protect_keys": [], "interval": 1,
    }, hardening="alert")
    assert guard.start()["ok"]
    try:
        assert guard.status()["self_protection"]["interval_s"] == 1.0
        target.unlink()
        event = _wait_for(lambda: next((item for item in _self_events(guard)
                                        if "config.json" in item.get("path", "")), None))
        assert event is not None, guard.events(30)
        assert event["action"] == "observed"
    finally:
        guard.stop()


def test_self_protection_detects_deleted_file_and_restores_from_vault(tmp_path: Path) -> None:
    target = tmp_path / "install" / "DreamAV.exe"
    target.parent.mkdir()
    target.write_bytes(b"known-good-binary")
    guard = _make_guard(tmp_path, {
        "enabled": True, "interval": 1,
        "protect_dirs": [str(target)], "protect_keys": [],
    })
    added = guard.add_protected("file", str(target), "restore")
    assert added["ok"], added
    started = guard.start()
    assert started["ok"], started
    try:
        status = guard.status()
        assert status["self_protection"]["enabled"] is True
        assert status["self_protection"]["baseline"] == 1
        assert status["modules"]["self"] is True

        target.unlink()
        issues = guard._verify_self_protection()
        assert issues and "文件缺失" in issues[0]["reason"]
        assert target.exists(), guard.events(20)
        assert target.read_bytes() == b"known-good-binary"
        events = _self_events(guard)
        assert events and events[-1]["action"] == "restored"
        assert events[-1]["detail"]
        # 恢复后基线已刷新，同一问题不再重复触发事件。
        before = len(_self_events(guard))
        assert guard._verify_self_protection() == []
        assert len(_self_events(guard)) == before
    finally:
        guard.stop()


def test_self_protection_without_vault_backup_only_alerts(tmp_path: Path) -> None:
    target = tmp_path / "install" / "rules.json"
    target.parent.mkdir()
    target.write_text("precious", encoding="utf-8")
    guard = _make_guard(tmp_path, {
        "protect_dirs": [str(target)], "protect_keys": [],
    })
    assert guard.start()["ok"]
    try:
        target.unlink()
        issues = guard._verify_self_protection()
        assert issues and issues[0]["reason"] == "文件缺失"
        assert not target.exists()
        events = _self_events(guard)
        assert events and events[-1]["action"] == "observed"
        assert "没有该对象的可用备份" in events[-1]["detail"]
        # 同一问题不刷屏。
        assert guard._verify_self_protection()
        assert len(_self_events(guard)) == len(events)
    finally:
        guard.stop()


def test_self_protection_detects_deleted_registry_value(tmp_path: Path) -> None:
    key_name = f"Software\\DreamAVSelfProtect_{uuid.uuid4().hex[:8]}"
    full = "HKCU\\" + key_name
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_name) as handle:
        winreg.SetValueEx(handle, "Value", 0, winreg.REG_SZ, "good")
    guard = _make_guard(tmp_path, {
        "protect_dirs": [], "protect_keys": [full + "|Value"],
    })
    assert guard.start()["ok"]
    try:
        assert guard.status()["self_protection"]["baseline"] == 1
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_name, 0, winreg.KEY_SET_VALUE) as handle:
            winreg.DeleteValue(handle, "Value")
        issues = guard._verify_self_protection()
        assert issues and issues[0]["kind"] == "registry"
        assert "注册表值缺失" in issues[0]["reason"]
        events = _self_events(guard)
        assert events and events[-1]["action"] == "observed"
        assert "注册表值缺失" in events[-1]["detail"]
    finally:
        guard.stop()
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_name)
        except OSError:
            pass


def test_self_protection_registry_value_tamper_is_detected(tmp_path: Path) -> None:
    key_name = f"Software\\DreamAVSelfTamper_{uuid.uuid4().hex[:8]}"
    full = "HKCU\\" + key_name
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_name) as handle:
        winreg.SetValueEx(handle, "Value", 0, winreg.REG_SZ, "good")
    guard = _make_guard(tmp_path, {
        "protect_dirs": [], "protect_keys": [full + "|Value"],
    }, hardening="alert")
    assert guard.start()["ok"]
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_name, 0, winreg.KEY_SET_VALUE) as handle:
            winreg.SetValueEx(handle, "Value", 0, winreg.REG_SZ, "bad")
        issues = guard._verify_self_protection()
        assert issues and "值被修改" in issues[0]["reason"]
        assert _self_events(guard)
    finally:
        guard.stop()
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_name)
        except OSError:
            pass


def test_invalid_self_protection_config_does_not_crash(tmp_path: Path) -> None:
    raw = {
        "enabled": True,
        "protect_dirs": ["", None, 123, "C:\\bad\x00path", "relative-file.txt"],
        "protect_keys": ["BAD", 42, "HKXX\\Foo", "", "HKLM\\"],
        "interval": "not-a-number",
    }
    config = load_self_protection_config(raw, project_root=tmp_path,
                                         data_dir=tmp_path / "data")
    assert config.enabled is True
    assert config.interval == DEFAULT_INTERVAL
    assert config.warnings
    assert all(isinstance(item.path, str) for item in config.protect_dirs)
    assert config.protect_keys == []  # 非法键全部跳过，没有虚构条目

    # 布尔旧配置继续可用。
    assert load_self_protection_config(False, project_root=tmp_path,
                                       data_dir=tmp_path / "data").enabled is False
    defaults = load_self_protection_config(True, project_root=tmp_path,
                                           data_dir=tmp_path / "data")
    assert defaults.enabled is True
    assert len(defaults.protect_dirs) == 2
    assert any(item.value == "DreamAV" for item in defaults.protect_keys)

    # 未知类型也不崩：按默认开启 + warning。
    fallback = load_self_protection_config("bogus", project_root=tmp_path,
                                           data_dir=tmp_path / "data")
    assert fallback.enabled is True and fallback.warnings

    guard = _make_guard(tmp_path, raw)
    warnings = guard.status()["warnings"]
    assert any("自我保护" in message for message in warnings), warnings
    assert guard.status()["self_protection"]["config"]["protect_dirs"]


def test_self_protection_detects_same_size_mtime_sha256_tamper(tmp_path: Path) -> None:
    target = tmp_path / "install" / "rules.json"
    target.parent.mkdir()
    target.write_bytes(b"good-content")
    guard = _make_guard(tmp_path, {
        "protect_dirs": [str(target)], "protect_keys": [],
    }, hardening="alert")
    assert guard.start()["ok"]
    try:
        status = guard.status()["self_protection"]
        assert status["hash_files"] is True
        assert status["hashed_files"] == 1
        original = target.stat()
        target.write_bytes(b"evil-content")  # 相同长度
        os.utime(target, ns=(original.st_atime_ns, original.st_mtime_ns))
        issues = guard._verify_self_protection()
        assert issues, "相同大小与 mtime 的内容替换必须被 SHA-256 发现"
        assert "SHA-256" in issues[0]["reason"]
        assert issues[0]["sha256_baseline"] != issues[0]["sha256_current"]
        event = _self_events(guard)[-1]
        assert event["action"] == "observed"
        assert "SHA-256" in event["detail"]
    finally:
        guard.stop()


def test_self_protection_hash_files_can_be_disabled(tmp_path: Path) -> None:
    target = tmp_path / "install" / "rules.json"
    target.parent.mkdir()
    target.write_bytes(b"good-content")
    guard = _make_guard(tmp_path, {
        "protect_dirs": [str(target)], "protect_keys": [], "hash_files": False,
    }, hardening="alert")
    assert guard.start()["ok"]
    try:
        status = guard.status()["self_protection"]
        assert status["hash_files"] is False
        assert status["hashed_files"] == 0
        original = target.stat()
        target.write_bytes(b"evil-content")
        os.utime(target, ns=(original.st_atime_ns, original.st_mtime_ns))
        assert guard._verify_self_protection() == []
    finally:
        guard.stop()


def test_default_self_protection_includes_existing_security_files(tmp_path: Path) -> None:
    config = tmp_path / "config.json"
    config.write_text("{}", encoding="utf-8")
    blocklist = tmp_path / "data" / "guard" / "vulnerable_drivers.json"
    blocklist.parent.mkdir(parents=True)
    blocklist.write_text("{}", encoding="utf-8")
    loaded = load_self_protection_config(True, project_root=tmp_path,
                                         data_dir=tmp_path / "data")
    paths = {item.path for item in loaded.protect_dirs}
    assert str(config) in paths
    assert str(blocklist) in paths
    assert len(loaded.protect_dirs) == 4
    assert loaded.hash_files is True

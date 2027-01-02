"""首次运行安装指引：驱动探测、脚本调用、标记与 UAC 门控（不实际安装驱动）。"""

from __future__ import annotations

import hashlib
import json
import subprocess
from types import SimpleNamespace

import pytest

from dreamav import elevation, onboarding, r0
from dreamav.network import arp_client, wfp_client
from dreamav.r0 import api_guard_client, filter_client, system_protection
from dreamav.r0 import client as r0_client


@pytest.fixture(autouse=True)
def probes(monkeypatch, tmp_path):
    """默认五项均缺席；漏配探针也绝不允许打开设备、执行安装脚本或请求 UAC。"""
    def forbidden(*args, **kwargs):
        pytest.fail("引导单元测试不允许访问真实设备、进程、提权或安装脚本")

    def no_broker(*args, **kwargs):
        pytest.fail("只读探测不得连接独占 broker 端口")

    monkeypatch.setattr(onboarding, "is_admin", lambda: False)
    monkeypatch.setattr(onboarding, "DATA_DIR", tmp_path)
    monkeypatch.setattr(onboarding, "_powershell", lambda: "mock-powershell")
    monkeypatch.setattr(onboarding, "_default_runner", forbidden)
    monkeypatch.setattr(elevation, "is_admin", forbidden)
    monkeypatch.setattr(elevation, "request_elevation", forbidden)
    monkeypatch.setattr(system_protection, "protect_system_processes", forbidden)
    for cls in (r0_client.R0Client, filter_client.FilterClient, arp_client.ArpClient,
                api_guard_client.ApiGuardClient):
        monkeypatch.setattr(cls, "open", forbidden)
    monkeypatch.setattr(wfp_client.WfpClient, "__enter__", forbidden)
    monkeypatch.setattr(filter_client, "probe_filter", no_broker)
    monkeypatch.setattr(r0, "probe_filter", no_broker)

    states = {name: {"available": False} for name in onboarding.PARTNER_COMPONENTS}
    states["wfp"] = {"loaded": False, "ready": False}
    monkeypatch.setattr(r0_client, "probe", lambda: states["kernel"])
    monkeypatch.setattr(wfp_client, "driver_status", lambda: states["wfp"])
    monkeypatch.setattr(filter_client, "filter_status", lambda: states["filter"])
    monkeypatch.setattr(arp_client, "probe", lambda: states["arp"])
    monkeypatch.setattr(api_guard_client, "probe", lambda: states["api_guard"])
    return states


@pytest.fixture
def bundle(tmp_path, monkeypatch):
    root = tmp_path / "bundle"
    (root / "driver").mkdir(parents=True)
    for script, _ in onboarding.INSTALL_SCRIPTS.values():
        (root / "driver" / script).touch()
    monkeypatch.setattr(onboarding, "PROJECT_ROOT", root)


def _version() -> dict:
    return {"protocol_version": 1, "driver_version": 0x1401, "read_only": False}


@pytest.fixture
def defaults(probes):
    probes["kernel"] = {
        **_version(), "available": True, "driver_version_text": "0.20.1",
        "callbacks": {"object": True, "process": True, "image": True, "thread": True},
        "driver_hash_unlimited": True, "self_protection": True,
    }
    probes["wfp"] = {
        "loaded": True, "ready": True, "version": "1.2.0", "abi": 2, "rule_count": 1,
        "capabilities": {"default_deny": True, "cidr": True},
    }
    probes["filter"] = {"available": True, "version": 11, "connected": 1,
                        "gate_enabled": 1, "broker_pid": 123}
    return probes


@pytest.fixture
def partner(defaults):
    defaults["arp"] = {"available": True, "version": 1, "driver_version": 0x10100,
                       "active": True, "mode": "monitor", "attached_interfaces": 2}
    common = {"abi_version": 1, "driver_version_code": 0x10801, "driver_version": "1.8.1",
              "callback_mask": 0x3F}
    defaults["api_guard"] = {
        **common, "available": True, "enabled": True, "mode": "monitor", "rule_count": 2,
        "version": {**common, "max_rules": 512, "max_events": 128, "event_batch": 16,
                    "max_owners": 2, "events_per_owner": 64},
        "callback_names": list(api_guard_client.CB_NAMES.values()),
    }
    return defaults


def _components(**ready: bool) -> dict:
    base = {name: {"installed": False, "ready": False, "error": ""}
            for name in onboarding.PARTNER_COMPONENTS}
    for name, value in ready.items():
        base[name].update(ready=bool(value), installed=bool(value))
    missing = [name for name in onboarding.COMPONENTS if not base[name]["ready"]]
    partner_missing = [name for name in onboarding.PARTNER_COMPONENTS if not base[name]["ready"]]
    return {"ok": True, "admin": True, "root": "x", "components": base,
            "partner_missing": partner_missing, "partner_ready": not partner_missing,
            "missing": missing, "ready": not missing, "error": ""}


def test_probe_setup_combines_kernel_wfp_and_filter(defaults) -> None:
    status = onboarding.probe_setup()
    assert status["ready"] is True
    assert status["missing"] == []
    assert not status["partner_ready"] and status["partner_missing"] == ["arp", "api_guard"]
    assert status["components"]["kernel"]["hash_unlimited"] is True
    assert status["components"]["kernel"]["self_ppl"] is False
    assert status["components"]["kernel"]["callbacks"] == defaults["kernel"]["callbacks"]
    assert not status["components"]["kernel"].get("active")
    assert status["components"]["wfp"]["ready"] is True
    assert status["components"]["wfp"]["rule_count"] == 1
    flt = status["components"]["filter"]
    assert flt["ready"] and flt["active"] and flt["broker_pid"] == 123
    assert flt["port"] == filter_client.STATUS_PORT != filter_client.FILTER_PORT


def test_probe_setup_reports_missing_without_raising(probes) -> None:
    probes["kernel"]["error"] = "file not found"
    probes["wfp"]["error"] = "not loaded"
    probes["filter"]["error"] = "port missing"
    status = onboarding.probe_setup()
    assert status["ready"] is False
    assert status["missing"] == ["kernel", "wfp", "filter"]
    assert not status["partner_ready"] and status["partner_missing"] == list(onboarding.PARTNER_COMPONENTS)
    assert "file not found" in status["components"]["kernel"]["error"]
    assert status["components"]["filter"]["error"] == "port missing"


@pytest.mark.parametrize("change", [
    {"read_only": True}, {"read_only": None}, {"read_only": 0}, {"protocol_version": 2},
    {"protocol_version": True}, {"driver_version": 0xD0E}, {"callbacks": None},
])
def test_probe_setup_visible_kernel_may_not_be_ready(partner, change) -> None:
    partner["kernel"].update(change)
    status = onboarding.probe_setup()
    kernel = status["components"]["kernel"]
    assert kernel["installed"] and kernel["available"] and not kernel["ready"] and kernel["error"]
    assert kernel["read_only"] == partner["kernel"]["read_only"]
    assert status["missing"] == status["partner_missing"] == ["kernel"]
    assert not status["ready"] and not status["partner_ready"]


@pytest.mark.parametrize("name, value", [
    ("object", False), ("process", 1), ("image", "true"), ("thread", None),
])
def test_probe_setup_requires_all_kernel_callbacks(defaults, name, value) -> None:
    callbacks = defaults["kernel"]["callbacks"]
    if value is None:
        del callbacks[name]
    else:
        callbacks[name] = value
    kernel = onboarding.probe_setup()["components"]["kernel"]
    assert kernel["available"] and not kernel["ready"] and name in kernel["error"]


@pytest.mark.parametrize("change", [
    {"capabilities": {"default_deny": False}}, {"version": "1.1.0"}, {"abi": 1}, {"abi": "2"},
])
def test_probe_setup_rejects_legacy_wfp_driver(defaults, change) -> None:
    defaults["wfp"].update(change)
    status = onboarding.probe_setup()
    assert status["components"]["wfp"]["ready"] is False
    assert "1.2.0" in status["components"]["wfp"]["error"]
    assert status["missing"] == ["wfp"]


@pytest.mark.parametrize("change", [{"loaded": False}, {"loaded": None}, {"ready": False}])
def test_probe_setup_needs_loaded_ready_wfp(defaults, change) -> None:
    defaults["wfp"].update(change)
    status = onboarding.probe_setup()
    assert status["missing"] == ["wfp"]
    assert status["components"]["wfp"]["installed"] is (defaults["wfp"]["loaded"] is True)


@pytest.mark.parametrize("change", [
    {"connected": 0}, {"gate_enabled": 0}, {"gate_enabled": "1"}, {"broker_pid": 0},
    {"broker_pid": True}, {"broker_pid": None},
])
def test_probe_setup_filter_ready_without_active_gate(partner, change) -> None:
    partner["filter"].update(change)
    status = onboarding.probe_setup()
    assert status["partner_ready"] and not status["partner_missing"]
    assert not status["components"]["filter"]["active"]


def test_probe_setup_filter_requires_current_status_and_isolates_errors(partner, monkeypatch) -> None:
    partner["filter"]["version"] = 10
    flt = onboarding.probe_setup()["components"]["filter"]
    assert flt["available"] and not flt["ready"] and not flt["active"] and "11" in flt["error"]

    def unavailable():
        raise OSError("status port unavailable")

    monkeypatch.setattr(filter_client, "filter_status", unavailable)
    status = onboarding.probe_setup()
    assert status["missing"] == status["partner_missing"] == ["filter"]
    assert "status port unavailable" in status["components"]["filter"]["error"]
    assert not status["components"]["filter"]["active"]
    assert status["components"]["api_guard"]["active"]


def test_first_run_state_prompt_and_decline(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(onboarding, "probe_setup", lambda root=None: _components(wfp=True, filter=True))
    state = onboarding.first_run_state(data_dir=tmp_path)
    assert state["needs_prompt"] is True
    onboarding.record_declined(data_dir=tmp_path, reason="test")
    state = onboarding.first_run_state(data_dir=tmp_path)
    assert state["needs_prompt"] is False
    assert state["declined"] is True
    onboarding.clear_declined(data_dir=tmp_path)
    assert onboarding.first_run_state(data_dir=tmp_path)["needs_prompt"] is True


def test_first_run_state_no_prompt_when_all_ready(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(onboarding, "probe_setup",
                        lambda root=None: _components(kernel=True, wfp=True, filter=True))
    state = onboarding.first_run_state(data_dir=tmp_path)
    assert state["needs_prompt"] is False
    assert state["status"]["ready"] is True


def test_install_drivers_requires_admin(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(onboarding, "is_admin", lambda: False)
    result = onboarding.install_drivers(data_dir=tmp_path)
    assert result["ok"] is False
    assert result["needs_elevation"] is True
    assert not (tmp_path / "guard" / "onboarding.json").exists()


def test_install_drivers_runs_three_scripts_and_marks_complete(tmp_path, monkeypatch, bundle) -> None:
    monkeypatch.setattr(onboarding, "is_admin", lambda: True)
    monkeypatch.setattr(onboarding, "probe_setup",
                        lambda root=None: _components(kernel=True, wfp=True, filter=True))
    calls: list[tuple[list[str], int]] = []

    def runner(command, timeout):
        calls.append((list(command), timeout))
        return subprocess.CompletedProcess(command, 0, "installed ok", "")

    result = onboarding.install_drivers(data_dir=tmp_path, runner=runner)
    assert result["ok"] is True
    assert len(calls) == 3
    joined = "\n".join(" ".join(command) for command, _ in calls)
    for script in ("install-test.ps1", "install-wfp.ps1", "install-filter-test.ps1"):
        assert script in joined
    assert "-TrustTestCertificate" in calls[0][0]
    assert "-Start" in calls[0][0]
    assert "-Load" in calls[2][0]
    marker = onboarding.load_marker(tmp_path)
    assert marker["last_ok"] is True
    assert marker["components"] == {"kernel": True, "wfp": True, "filter": True}
    assert marker["completed_at"] > 0
    assert onboarding.first_run_state(data_dir=tmp_path)["needs_prompt"] is False


def test_install_drivers_reports_partial_failure(tmp_path, monkeypatch, bundle) -> None:
    monkeypatch.setattr(onboarding, "is_admin", lambda: True)
    monkeypatch.setattr(onboarding, "probe_setup",
                        lambda root=None: _components(kernel=True, filter=True))

    def runner(command, timeout):
        ok = "install-wfp.ps1" not in " ".join(command)
        return subprocess.CompletedProcess(
            command, 0 if ok else 1, "ok" if ok else "", "" if ok else "pnputil failed")

    result = onboarding.install_drivers(data_dir=tmp_path, runner=runner)
    assert result["ok"] is False
    assert result["failed"] == ["wfp"]
    assert "pnputil failed" in result["results"]["wfp"]["output"]
    marker = onboarding.load_marker(tmp_path)
    assert marker["last_ok"] is False
    assert "completed_at" not in marker


def test_install_drivers_reports_script_failure_when_components_already_ready(tmp_path, monkeypatch, bundle) -> None:
    """安装包漏带脚本/驱动时组件可能已就绪，不能因此返回空错误（界面会显示未知错误）。"""
    monkeypatch.setattr(onboarding, "is_admin", lambda: True)
    monkeypatch.setattr(onboarding, "probe_setup",
                        lambda root=None: _components(kernel=True, wfp=True, filter=True))

    def runner(command, timeout):
        return subprocess.CompletedProcess(command, 1, "", "找不到完整控制驱动包文件")

    result = onboarding.install_drivers(data_dir=tmp_path, runner=runner)
    assert result["ok"] is False
    assert result["failed"] == ["kernel", "wfp", "filter"]
    assert "驱动安装脚本执行失败" in result["error"]
    assert "找不到完整控制驱动包文件" in result["error"]
    marker = onboarding.load_marker(tmp_path)
    assert marker["last_ok"] is False
    assert marker["last_error"] == result["error"]


def test_install_drivers_missing_bundle_reports_clear_error(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(onboarding, "is_admin", lambda: True)
    monkeypatch.setattr(onboarding, "probe_setup",
                        lambda root=None: _components(kernel=True, wfp=True, filter=True))
    called: list[list[str]] = []

    def runner(command, timeout):
        called.append(list(command))
        return subprocess.CompletedProcess(command, 0, "", "")

    result = onboarding.install_drivers(data_dir=tmp_path, project_root=tmp_path, runner=runner)
    assert result["ok"] is False
    assert called == []
    assert set(result["failed"]) == {"kernel", "wfp", "filter"}
    assert "找不到安装脚本" in result["error"]
    assert "install-test.ps1" in result["error"]
    payload = onboarding.driver_payload_status(project_root=tmp_path)
    assert payload["ok"] is False
    assert any("install-test.ps1" in item for item in payload["missing"])
    assert any("DreamAVKernelPackage" in item for item in payload["missing"])


def test_onboarding_apply_reports_missing_payload_before_elevation(tmp_path, monkeypatch) -> None:
    from dreamav.gui_web.api import WebApi

    monkeypatch.setattr(onboarding, "PROJECT_ROOT", tmp_path)
    # 仅调用被测入口；不构造含网络、访问控制等后台依赖的 GUI 实例。
    result = WebApi.onboarding_apply(SimpleNamespace(root=tmp_path))
    assert result["ok"] is False
    assert "缺少驱动安装组件" in result["error"]
    assert "install-test.ps1" in result["error"]
    assert result["missing_payload"]
    assert not onboarding.marker_path(tmp_path).exists()


def test_install_drivers_rejects_unknown_component(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(onboarding, "is_admin", lambda: True)
    result = onboarding.install_drivers(["kernel", "nope"], data_dir=tmp_path)
    assert result["ok"] is False
    assert "未知驱动组件" in result["error"]


def test_probe_setup_includes_arp_component(partner) -> None:
    status = onboarding.probe_setup()
    assert status["ready"] is True and status["missing"] == []
    assert status["partner_ready"] is True and status["partner_missing"] == []
    assert status["components"]["arp"]["ready"] is True
    assert status["components"]["arp"]["active"] is True
    assert status["components"]["arp"]["attached_interfaces"] == 2

    del partner["arp"]["driver_version"]
    old = onboarding.probe_setup()["components"]["arp"]
    assert old["installed"] and not old["ready"] and not old["active"] and "1.1.0" in old["error"]

    partner["arp"] = {"available": False, "error": "device missing"}
    status = onboarding.probe_setup()
    assert status["ready"] is True
    assert not status["partner_ready"] and status["partner_missing"] == ["arp"]
    assert status["components"]["arp"]["ready"] is False
    assert "device missing" in status["components"]["arp"]["error"]


@pytest.mark.parametrize("change", [{"active": False}, {"mode": "off"}, {"attached_interfaces": 0}])
def test_probe_setup_arp_compatible_but_inactive(partner, change):
    partner["arp"].update(change)
    status = onboarding.probe_setup()
    assert status["partner_ready"]
    assert not status["components"]["arp"]["active"]


def test_probe_setup_api_guard_requires_current_status_and_rules(partner):
    guard = partner["api_guard"]
    assert onboarding.probe_setup()["components"]["api_guard"]["active"]
    guard.update(ready=True, active=True, rule_count=0)
    status = onboarding.probe_setup()
    assert status["partner_ready"] and not status["components"]["api_guard"]["active"]
    guard.update(rule_count=1, callback_mask=0x3E)
    status = onboarding.probe_setup()
    component = status["components"]["api_guard"]
    assert status["ready"] and not status["partner_ready"] and status["partner_missing"] == ["api_guard"]
    assert component["installed"] and not component["active"] and "callback_mask" in component["error"]
    guard.update(callback_mask=0x3F)
    guard["version"]["max_rules"] = 256
    component = onboarding.probe_setup()["components"]["api_guard"]
    assert not component["ready"] and not component["active"] and "max_rules" in component["error"]


def test_kernel_payload_needs_manifest_helper_and_release_copies(tmp_path):
    release = tmp_path / "bin/x64/Release"
    package = release / "DreamAVKernelPackage"
    package.mkdir(parents=True)
    for suffix in (".sys", ".inf", ".cat"):
        (package / ("DreamAVKernel" + suffix)).touch()
    (tmp_path / "driver").mkdir()
    (tmp_path / "driver/install-test.ps1").touch()
    payload = onboarding.driver_payload_status(tmp_path, ["kernel"])
    assert not payload["ok"] and len(payload["missing"]) == 4
    (tmp_path / "driver/kernel-package.ps1").touch()
    for name in ("DreamAVKernel.sys", "DreamAVKernel.inf", "build-info.json"):
        (release / name).touch()
    assert onboarding.driver_payload_status(tmp_path, ["kernel"])["ok"]


def test_runtime_setup_skips_retired_self_ppl(monkeypatch):
    calls = []

    def version():
        calls.append("version")
        return _version()

    def protect(handle, **kwargs):
        assert handle is client
        calls.append("protect")
        return {"enabled": True}

    def retired(*args, **kwargs):
        pytest.fail("不得访问退役的 self-PPL 接口")

    client = SimpleNamespace(version=version, add_protected_process=lambda pid: calls.append("self"),
                             protection_status=lambda: dict(object_callbacks_registered=True, enabled=True,
                                                            protected_processes=1),
                             self_protection_status=retired, set_self_protection=retired)
    monkeypatch.setattr(system_protection, "protect_system_processes", protect)
    result = onboarding.enable_runtime_protection(client, names=(), protect_self=True)
    assert calls == ["version", "protect", "self"]
    assert result["ok"] and not result["errors"]
    assert result["self_ppl"]["skipped"] and not result["self_ppl"]["supported"]
    assert not result["self_ppl"]["status"]["applied"]


@pytest.mark.parametrize("change", [{"enabled": False}, {"object_callbacks_registered": False},
                                     {"protected_processes": 0}, {"protected_processes": True}])
def test_runtime_setup_requires_positive_readback(monkeypatch, change):
    monkeypatch.setattr(system_protection, "protect_system_processes", lambda *a, **k: {"enabled": True})
    status = dict(object_callbacks_registered=True, enabled=True, protected_processes=1)
    client = SimpleNamespace(version=_version, protection_status=lambda: {**status, **change})
    result = onboarding.enable_runtime_protection(client, protect_self=False)
    assert result["errors"] and not result["ok"]


@pytest.mark.parametrize("change", [
    {"read_only": True}, {"read_only": None}, {"driver_version": 0xD0E}, {"protocol_version": 2},
    {"protocol_version": True}, {"available": False},
])
def test_runtime_setup_rejects_wrong_handle_before_any_write(defaults, change):
    client = SimpleNamespace(version=lambda: {**_version(), **change},
                             add_protected_process=lambda pid: pytest.fail("不得尝试写入"))
    result = onboarding.enable_runtime_protection(client)
    assert not result["ok"] and result["errors"] and not result["key_process"]


def test_runtime_setup_closes_own_client_on_failed_version(monkeypatch):
    calls = []

    def fail_version():
        calls.append("version")
        raise OSError("version failed")

    client = SimpleNamespace(version=fail_version, close=lambda: calls.append("close"))
    monkeypatch.setattr(r0_client, "R0Client", lambda: SimpleNamespace(open=lambda: client))
    result = onboarding.enable_runtime_protection()
    assert not result["ok"] and "version failed" in result["errors"][0]
    assert calls == ["version", "close"]


def _arp_package(tmp_path):
    package = tmp_path / "bin/x64/Release/DreamAVArpPackage"
    package.mkdir(parents=True)
    files = []
    for name in ("DreamAVArp.sys", "DreamAVArp.inf", "dreamavarp.cat"):
        data = f"inert {name}".encode("ascii")
        (package / name).write_bytes(data)
        files.append({"name": name.upper(), "sha256": hashlib.sha256(data).hexdigest().upper()})
    (tmp_path / "driver").mkdir()
    (tmp_path / "driver/install-arp.ps1").touch()
    return package / "build-info.json", {
        "driver": "DreamAVArp", "configuration": "Release", "driver_version": "1.1.0.0",
        "abi": 1, "signature": "test-only", "files": files,
    }


def test_arp_payload_needs_matching_helper_and_manifest(tmp_path):
    manifest, info = _arp_package(tmp_path)
    payload = onboarding.driver_payload_status(tmp_path, ["arp"])
    assert not payload["ok"] and len(payload["missing"]) == 2
    (tmp_path / "driver/arp-package.ps1").touch()
    for signature in ("test-only", "production"):
        info["signature"] = signature
        manifest.write_text(json.dumps(info), encoding="utf-8-sig")
        assert onboarding.driver_payload_status(tmp_path, ["arp"])["ok"]


@pytest.mark.parametrize("change", [
    {"signature": "unsigned"}, {"signature": None}, {"signature": ["test-only"]},
    {"driver": "other"}, {"configuration": "Debug"}, {"driver_version": "1.0.0.0"},
    {"abi": True}, {"abi": 1.0}, {"abi": "1"}, {"abi": 2},
    {"files": {}}, {"files": []}, {"files": [None, None, None]},
])
def test_arp_payload_rejects_invalid_metadata(tmp_path, change):
    manifest, info = _arp_package(tmp_path)
    (tmp_path / "driver/arp-package.ps1").touch()
    manifest.write_text(json.dumps({**info, **change}), encoding="utf-8")
    result = onboarding.driver_payload_status(tmp_path, ["arp"])
    assert not result["ok"] and "build-info.json" in result["missing"][0]


def test_arp_payload_rejects_malformed_or_mixed_package(tmp_path):
    manifest, info = _arp_package(tmp_path)
    (tmp_path / "driver/arp-package.ps1").touch()
    raw = json.dumps(info).encode("utf-8")
    for data in (b"", b"{", b"\xff", b"[" + raw + b"]", b'{"abi":2,' + raw[1:]):
        manifest.write_bytes(data)
        assert not onboarding.driver_payload_status(tmp_path, ["arp"])["ok"]
    first = info["files"][0]
    for change in ({"name": "dreamavarp.inf"}, {"name": "../DreamAVArp.sys"}, {"name": []},
                   {"sha256": []}, {"sha256": "a" * 64}):
        info["files"][0] = {**first, **change}
        manifest.write_text(json.dumps(info), encoding="utf-8")
        assert not onboarding.driver_payload_status(tmp_path, ["arp"])["ok"]
    manifest.write_bytes(raw)
    sys = manifest.parent / "DreamAVArp.sys"
    sys.write_bytes(b"changed after build")
    assert not onboarding.driver_payload_status(tmp_path, ["arp"])["ok"]
    sys.write_bytes(b"")
    info["files"][0] = {**first, "sha256": hashlib.sha256(b"").hexdigest()}
    manifest.write_text(json.dumps(info), encoding="utf-8")
    assert not onboarding.driver_payload_status(tmp_path, ["arp"])["ok"]


def test_partner_install_drivers_loads_arp_component(tmp_path, monkeypatch, bundle) -> None:
    monkeypatch.setattr(onboarding, "is_admin", lambda: True)
    monkeypatch.setattr(
        onboarding, "probe_setup",
        lambda root=None: _components(kernel=True, wfp=True, filter=True, arp=True))
    calls: list[list[str]] = []

    def runner(command, timeout):
        calls.append(list(command))
        return subprocess.CompletedProcess(command, 0, "installed ok", "")

    assert onboarding.PARTNER_COMPONENTS == ("kernel", "wfp", "filter", "arp", "api_guard")
    result = onboarding.install_drivers(["arp"], data_dir=tmp_path, runner=runner)
    assert result["ok"] is True
    assert len(calls) == 1 and "install-arp.ps1" in " ".join(calls[0])
    assert "-TrustTestCertificate" in calls[0]
    marker = onboarding.load_marker(tmp_path)
    assert marker["components"]["arp"] is True
    assert marker["last_components"] == ["arp"]


def test_guard_self_ppl_config_default_and_disable(tmp_path) -> None:
    from dreamav.guard.core import Guard

    guard = Guard({}, data_dir=tmp_path)
    try:
        assert guard.self_ppl is True
        status = guard.self_ppl_status()
        assert status["enabled"] is True and status["active"] is False
    finally:
        guard.stop()
    disabled = Guard({"self_ppl": False}, data_dir=tmp_path)
    try:
        assert disabled.self_ppl is False
        assert disabled.self_ppl_status()["enabled"] is False
    finally:
        disabled.stop()


def test_gui_exposes_onboarding_endpoints() -> None:
    from dreamav.gui_web import server

    assert {"onboarding_status", "onboarding_apply", "onboarding_decline"} <= server._ALLOWED
    assert {"onboarding_apply", "onboarding_decline"} <= server._GUARD_WRITES


def test_guide_marker_prevents_repeated_wizard(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(onboarding, "probe_setup", lambda root=None: _components(wfp=True, filter=True))
    initial = onboarding.first_run_state(data_dir=tmp_path)
    assert initial["needs_guide"] is True
    onboarding.complete_guide(data_dir=tmp_path)
    done = onboarding.first_run_state(data_dir=tmp_path)
    assert done["needs_guide"] is False
    assert done["guide_completed"] is True
    assert done["guide_skipped"] is False


def test_guide_skip_also_marks_seen(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(onboarding, "probe_setup", lambda root=None: _components(wfp=True, filter=True))
    onboarding.complete_guide(data_dir=tmp_path, skipped=True)
    state = onboarding.first_run_state(data_dir=tmp_path)
    assert state["needs_guide"] is False
    assert state["guide_skipped"] is True


def test_gui_exposes_guide_completion_endpoint() -> None:
    from dreamav.gui_web import server

    assert "onboarding_guide_complete" in server._ALLOWED

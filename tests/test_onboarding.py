"""首次运行安装指引：驱动探测、脚本调用、标记与 UAC 门控（不实际安装驱动）。"""

from __future__ import annotations

import subprocess

import pytest

from dreamav import onboarding


def _components(**ready: bool) -> dict:
    base = {name: {"installed": False, "ready": False, "error": ""}
            for name in onboarding.COMPONENTS}
    base["arp"] = {"installed": False, "ready": False, "error": ""}
    base["api_guard"] = {"installed": False, "ready": False, "error": ""}
    for name, value in ready.items():
        base[name].update(ready=bool(value), installed=bool(value))
    missing = [name for name in onboarding.COMPONENTS if not base[name]["ready"]]
    return {"ok": True, "admin": True, "root": "x", "components": base,
            "missing": missing, "ready": not missing, "error": ""}


def test_probe_setup_combines_kernel_wfp_and_filter(monkeypatch) -> None:
    from dreamav.network import wfp_client
    from dreamav.r0 import client as r0_client
    from dreamav.r0 import filter_client

    monkeypatch.setattr(r0_client, "probe", lambda *a, **k: {
        "available": True, "driver_version": 0xD0E, "driver_version_text": "0.13.14",
        "driver_hash_unlimited": True, "self_protection": True})
    monkeypatch.setattr(wfp_client, "driver_status", lambda: {
        "loaded": True, "ready": True, "version": "1.2.0", "abi": 2,
        "capabilities": {"default_deny": True, "cidr": True}})
    monkeypatch.setattr(filter_client, "probe_filter", lambda *a, **k: {
        "available": True, "port": r"\DreamAVFilterPort"})
    status = onboarding.probe_setup()
    assert status["ready"] is True
    assert status["missing"] == []
    assert status["components"]["kernel"]["hash_unlimited"] is True
    assert status["components"]["wfp"]["ready"] is True
    assert status["components"]["filter"]["ready"] is True


def test_probe_setup_reports_missing_without_raising(monkeypatch) -> None:
    from dreamav.network import wfp_client
    from dreamav.r0 import client as r0_client
    from dreamav.r0 import filter_client

    monkeypatch.setattr(r0_client, "probe", lambda *a, **k: {
        "available": False, "error": "file not found"})
    monkeypatch.setattr(wfp_client, "driver_status", lambda: {
        "loaded": False, "ready": False, "error": "not loaded"})
    monkeypatch.setattr(filter_client, "probe_filter", lambda *a, **k: {
        "available": False, "error": "port missing"})
    status = onboarding.probe_setup()
    assert status["ready"] is False
    assert status["missing"] == ["kernel", "wfp", "filter"]
    assert "file not found" in status["components"]["kernel"]["error"]


def test_probe_setup_rejects_legacy_wfp_driver(monkeypatch) -> None:
    from dreamav.network import wfp_client
    from dreamav.r0 import client as r0_client
    from dreamav.r0 import filter_client

    monkeypatch.setattr(r0_client, "probe", lambda *a, **k: {"available": True})
    monkeypatch.setattr(wfp_client, "driver_status", lambda: {
        "loaded": True, "ready": True, "version": "1.1.0", "abi": 2,
        "capabilities": {"default_deny": False}})
    monkeypatch.setattr(filter_client, "probe_filter", lambda *a, **k: {"available": True})
    status = onboarding.probe_setup()
    assert status["components"]["wfp"]["ready"] is False
    assert "1.2.0" in status["components"]["wfp"]["error"]
    assert "wfp" in status["missing"]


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


def test_install_drivers_runs_three_scripts_and_marks_complete(tmp_path, monkeypatch) -> None:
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


def test_install_drivers_reports_partial_failure(tmp_path, monkeypatch) -> None:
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


def test_install_drivers_reports_script_failure_when_components_already_ready(tmp_path, monkeypatch) -> None:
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
    result = WebApi(project_root=tmp_path).onboarding_apply()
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


def test_probe_setup_includes_arp_component(monkeypatch) -> None:
    from dreamav.network import wfp_client, arp_client
    from dreamav.r0 import client as r0_client
    from dreamav.r0 import filter_client

    monkeypatch.setattr(r0_client, "probe", lambda *a, **k: {"available": True})
    monkeypatch.setattr(wfp_client, "driver_status", lambda: {
        "loaded": True, "ready": True, "version": "1.2.0", "abi": 2,
        "capabilities": {"default_deny": True}})
    monkeypatch.setattr(filter_client, "probe_filter", lambda *a, **k: {"available": True})
    monkeypatch.setattr(arp_client, "probe", lambda *a, **k: {
        "available": True, "version": 0x10000, "mode": "monitor",
        "attached_interfaces": 2})
    status = onboarding.probe_setup()
    assert status["ready"] is True and status["missing"] == []
    assert status["components"]["arp"]["ready"] is True
    assert status["components"]["arp"]["attached_interfaces"] == 2

    monkeypatch.setattr(arp_client, "probe", lambda *a, **k: {
        "available": False, "error": "device missing"})
    status = onboarding.probe_setup()
    assert status["ready"] is True
    assert status["components"]["arp"]["ready"] is False
    assert "device missing" in status["components"]["arp"]["error"]


def test_partner_install_drivers_loads_arp_component(tmp_path, monkeypatch) -> None:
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

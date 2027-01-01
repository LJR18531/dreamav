"""0.90.0：补齐 5 个 API 行为链检测器（Shell 扩展/BHO、IME 模块、WSH 策略、
启动/任务目录写入与剪贴板读取）双后端正负例、对等性与原生 Hook 接线回归。"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from dreamav.api_guard import DETECTORS, ApiBehaviorGuard
from dreamav.guard.api_defense import ApiDefenseManager

NEW_DETECTORS = (
    "shell_extension_abuse",
    "ime_hijack_abuse",
    "wsh_policy_abuse",
    "startup_folder_abuse",
    "clipboard_access_abuse",
)

CMD = r"C:/Windows/System32/cmd.exe"
REG = r"C:/Windows/System32/reg.exe"
PUBLIC_EXE = r"C:/Users/Public/tool.exe"
PF_SETUP = r"C:/Program Files/Vendor/setup.exe"
PF_SVC = r"C:/Program Files/Vendor/svc.exe"
STARTUP = r"C:/Users/bob/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"
COMMON_STARTUP = r"C:/ProgramData/Microsoft/Windows/Start Menu/Programs/Startup"
SHELL_HOOKS = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks"
SHELL_DELAY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjectDelayLoad"
OVERLAY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers"
BHO = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"
LAYOUT = r"HKLM\SYSTEM\CurrentControlSet\Control\Keyboard Layouts\E0200804"
WSH_HKLM = r"HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings"
WSH_HKCU = r"HKCU\Software\Microsoft\Windows Script Host\Settings"


def _available_backends() -> list[str]:
    backends = ["python"]
    try:
        guard = ApiBehaviorGuard(backend="rust")
    except Exception:  # noqa: BLE001
        return backends
    assert guard.backend == "rust"
    guard.close()
    backends.append("rust")
    return backends


BACKENDS = _available_backends()


def _reg(image: str, path: str, name: str, data: str) -> dict[str, Any]:
    return {
        "api": "RegSetValueExW",
        "image": image,
        "target_pid": 0,
        "synchronous": True,
        "registry_path": path,
        "value_name": name,
        "value_data": data,
    }


def _file_write(image: str, path: str, api: str = "CreateFileW") -> dict[str, Any]:
    return {
        "api": api,
        "operation": "file_write",
        "image": image,
        "target_pid": 0,
        "synchronous": True,
        "file_path": path,
    }


def _file_move(image: str, source: str, target: str) -> dict[str, Any]:
    return {
        "api": "MoveFileExW",
        "image": image,
        "target_pid": 0,
        "synchronous": True,
        "file_path": source,
        "file_target": target,
    }


def _clip(image: str) -> dict[str, Any]:
    return {
        "api": "GetClipboardData",
        "image": image,
        "target_pid": 0,
        "synchronous": True,
    }


# (用例名, 事件, 期望命中检测器, 期望严重度)；严重度为 None 表示不应命中该检测器。
_MATRIX: list[tuple[str, dict[str, Any], str, str | None]] = [
    # 1. shell_extension_abuse
    ("shell_hook_clsid_high",
     _reg(CMD, SHELL_HOOKS, "{11111111-2222-3333-4444-555555555555}", "{ABCDEF01}"),
     "shell_extension_abuse", "high"),
    ("shell_hook_path_critical",
     _reg(PF_SETUP, SHELL_HOOKS, "evil", r"C:/ProgramData/evil/hook.dll"),
     "shell_extension_abuse", "critical"),
    ("shell_hook_susp_caller_critical",
     _reg(PUBLIC_EXE, SHELL_HOOKS, "hook", "{AAAA}"),
     "shell_extension_abuse", "critical"),
    ("shell_delayload_critical",
     _reg(PUBLIC_EXE, SHELL_DELAY, "ev", "{BBBB}"),
     "shell_extension_abuse", "critical"),
    ("shell_subkey_high",
     _reg(PF_SETUP, SHELL_HOOKS + r"\{ABC}", "", "evil.dll"),
     "shell_extension_abuse", "high"),
    ("overlay_ok_neg",
     _reg(PF_SETUP, OVERLAY + r"\Sync", "", "{AAAA-BBBB}"),
     "shell_extension_abuse", None),
    ("overlay_public_critical",
     _reg(CMD, OVERLAY + r"\Evil", "", r"C:/Users/Public/evil.dll"),
     "shell_extension_abuse", "critical"),
    ("bho_susp_critical",
     _reg(PUBLIC_EXE, BHO + r"\{1234}", "", "{AAAA}"),
     "shell_extension_abuse", "critical"),
    ("shell_other_key_neg",
     _reg(PUBLIC_EXE, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
          "Startup", r"C:/Users/Public/start"),
     "shell_extension_abuse", None),
    # 2. ime_hijack_abuse
    ("ime_public_high",
     _reg(CMD, LAYOUT, "Ime File", r"C:/Users/Public/ime.dll"),
     "ime_hijack_abuse", "high"),
    ("ime_unc_critical",
     _reg(CMD, LAYOUT, "Layout File", r"\\srv\share\ime.dll"),
     "ime_hijack_abuse", "critical"),
    ("ime_susp_caller_critical",
     _reg(PUBLIC_EXE, LAYOUT, "Ime File", r"C:/Program Files/Vendor/ime.dll"),
     "ime_hijack_abuse", "critical"),
    ("ime_system_neg",
     _reg(PF_SETUP, LAYOUT, "Ime File", r"C:/Windows/System32/msctfime.ime"),
     "ime_hijack_abuse", None),
    ("ime_plain_neg",
     _reg(REG, LAYOUT, "Ime File", "msctfime.ime"),
     "ime_hijack_abuse", None),
    ("ime_other_value_neg",
     _reg(PUBLIC_EXE, LAYOUT, "Layout Text", r"C:/Users/Public/ime.dll"),
     "ime_hijack_abuse", None),
    # 3. wsh_policy_abuse
    ("wsh_hklm_critical",
     _reg(PUBLIC_EXE, WSH_HKLM, "Enabled", "0"),
     "wsh_policy_abuse", "critical"),
    ("wsh_hkcu_high",
     _reg(REG, WSH_HKCU, "Enabled", "false"),
     "wsh_policy_abuse", "high"),
    ("wsh_on_neg",
     _reg(PUBLIC_EXE, WSH_HKCU, "Enabled", "1"),
     "wsh_policy_abuse", None),
    ("wsh_other_value_neg",
     _reg(PUBLIC_EXE, WSH_HKCU, "DisplayLogo", "0"),
     "wsh_policy_abuse", None),
    # 4. startup_folder_abuse
    ("startup_cmd_critical",
     _file_write(CMD, STARTUP + r"\evil.cmd"),
     "startup_folder_abuse", "critical"),
    ("startup_susp_lnk_critical",
     _file_write(PUBLIC_EXE, STARTUP + r"\evil.lnk"),
     "startup_folder_abuse", "critical"),
    ("startup_lnk_ok_neg",
     _file_write(PF_SETUP, STARTUP + r"\App.lnk"),
     "startup_folder_abuse", None),
    ("startup_common_bat_critical",
     _file_write(PF_SETUP, COMMON_STARTUP + r"\run.bat"),
     "startup_folder_abuse", "critical"),
    ("startup_read_neg",
     {"api": "CreateFileW", "image": PUBLIC_EXE, "target_pid": 0, "synchronous": True,
      "file_path": STARTUP + r"\evil.cmd"},
     "startup_folder_abuse", None),
    ("tasks_susp_critical",
     _file_write(PUBLIC_EXE, r"C:/Windows/System32/Tasks/EvilTask"),
     "startup_folder_abuse", "critical"),
    ("tasks_high",
     _file_write(PF_SVC, r"C:/Windows/System32/Tasks/VendorTask"),
     "startup_folder_abuse", "high"),
    ("tasks_service_neg",
     _file_write(r"C:/Windows/System32/svchost.exe",
                 r"C:/Windows/System32/Tasks/Microsoft/Windows/Foo"),
     "startup_folder_abuse", None),
    ("startup_move_lnk_critical",
     _file_move(PUBLIC_EXE, r"C:/Temp/a.lnk", STARTUP + r"\a.lnk"),
     "startup_folder_abuse", "critical"),
    ("startup_move_benign_neg",
     _file_move(PF_SETUP, r"C:/Temp/a.lnk", STARTUP + r"\a.lnk"),
     "startup_folder_abuse", None),
    # 5. clipboard_access_abuse
    ("clip_public_critical",
     _clip(PUBLIC_EXE), "clipboard_access_abuse", "critical"),
    ("clip_temp_critical",
     _clip(r"C:/Users/bob/AppData/Local/Temp/x.exe"), "clipboard_access_abuse", "critical"),
    ("clip_pf_neg",
     _clip(r"C:/Program Files/App/app.exe"), "clipboard_access_abuse", None),
]


def _prepared_events() -> list[tuple[str, dict[str, Any], str, str | None]]:
    prepared = []
    for index, (name, event, detector, severity) in enumerate(_MATRIX):
        row = dict(event)
        row["pid"] = 9000 + index * 10
        row["create_time"] = 100 + index
        prepared.append((name, row, detector, severity))
    return prepared


CASES = _prepared_events()


def test_new_detectors_registered_and_counted():
    assert len(DETECTORS) >= 64
    for name in NEW_DETECTORS:
        assert name in DETECTORS
    for backend in BACKENDS:
        guard = ApiBehaviorGuard(backend=backend)
        policy = guard.policy()
        assert all(name in policy["detectors"] for name in NEW_DETECTORS)
        counts = guard.status()["stats"]["detector_counts"]
        assert len(counts) == len(DETECTORS)
        assert all(name in counts for name in NEW_DETECTORS)
        guard.close()


def test_new_detectors_can_be_disabled_individually():
    for name in NEW_DETECTORS:
        guard = ApiBehaviorGuard(backend="python")
        try:
            guard.configure({"detectors": [d for d in DETECTORS if d != name]})
            for case_name, row, detector, _severity in CASES:
                if detector != name:
                    continue
                result = guard.ingest(dict(row), now=float(row["create_time"]))
                assert not any(f["detector"] == name for f in result["findings"]), case_name
        finally:
            guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
def test_detector_matrix_hits_and_negatives(backend: str):
    guard = ApiBehaviorGuard(backend=backend)
    try:
        for case_name, row, detector, severity in CASES:
            result = guard.ingest(dict(row), now=float(row["create_time"]))
            hits = [f for f in result["findings"] if f["detector"] == detector]
            if severity is None:
                assert hits == [], f"{backend}/{case_name} 误报: {hits}"
            else:
                assert hits, f"{backend}/{case_name} 未命中 {detector}: {result['findings']}"
                assert hits[0]["severity"] == severity, f"{backend}/{case_name}: {hits[0]}"
    finally:
        guard.close()


def test_new_detector_titles_and_scores():
    expected = {
        "shell_extension_abuse": ("Shell 扩展/BHO 注册劫持", 94.0, 86.0),
        "ime_hijack_abuse": ("输入法(IME)模块加载劫持", 94.0, 86.0),
        "wsh_policy_abuse": ("Windows Script Host 策略被禁用", 93.0, 85.0),
        "startup_folder_abuse": ("启动目录/计划任务目录写入", 94.0, 86.0),
        "clipboard_access_abuse": ("可疑进程读取剪贴板数据", 93.0, 85.0),
    }
    guard = ApiBehaviorGuard(backend="python")
    try:
        for case_name, row, detector, severity in CASES:
            if severity is None:
                continue
            result = guard.ingest(dict(row), now=float(row["create_time"]))
            hit = next(f for f in result["findings"] if f["detector"] == detector)
            title, critical_score, high_score = expected[detector]
            assert hit["title"] == title, case_name
            assert hit["score"] == (critical_score if severity == "critical" else high_score)
    finally:
        guard.close()


def test_python_and_rust_findings_are_equivalent_on_matrix():
    if "rust" not in BACKENDS:
        pytest.skip("Rust 核心不可用")
    for case_name, row, _detector, _severity in CASES:
        py_guard = ApiBehaviorGuard(backend="python")
        rs_guard = ApiBehaviorGuard(backend="rust")
        try:
            py_result = py_guard.ingest(dict(row), now=float(row["create_time"]))
            rs_result = rs_guard.ingest(dict(row), now=float(row["create_time"]))
        finally:
            py_guard.close()
            rs_guard.close()

        def _fields(result: dict[str, Any]) -> list[tuple[Any, ...]]:
            return [
                (f["detector"], f["severity"], f["score"], f["title"], f["reason"])
                for f in result["findings"]
            ]

        assert _fields(py_result) == _fields(rs_result), case_name
        assert py_result["decision"] == rs_result["decision"], case_name


def test_benign_daily_activity_has_no_new_detector_findings():
    benign = [
        _reg(PF_SETUP, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
             "Startup", STARTUP),
        _reg(PF_SETUP, LAYOUT, "Ime File", r"C:/Windows/System32/msctfime.ime"),
        _reg(REG, WSH_HKCU, "Enabled", "1"),
        _file_write(PF_SETUP, STARTUP + r"\Vendor App.lnk"),
        _file_write(r"C:/Windows/System32/svchost.exe",
                    r"C:/Windows/System32/Tasks/Microsoft/Windows/Foo"),
        _clip(r"C:/Program Files/App/app.exe"),
    ]
    for backend in BACKENDS:
        guard = ApiBehaviorGuard(backend=backend)
        try:
            for index, event in enumerate(benign):
                row = dict(event)
                row["pid"] = 12000 + index
                row["create_time"] = 200 + index
                result = guard.ingest(row, now=float(row["create_time"]))
                hits = [f for f in result["findings"] if f["detector"] in NEW_DETECTORS]
                assert hits == [], f"{backend} 良性事件误报: {event} -> {hits}"
        finally:
            guard.close()


def test_manager_block_detectors_accepts_new_detector_names():
    manager = ApiDefenseManager({
        "kernel_guard_enabled": False,
        "builtin_api_rules": False,
        "mode": "protect",
        "block_detectors": ["startup_folder_abuse", "clipboard_access_abuse"],
    })
    try:
        event = _file_write(PUBLIC_EXE, STARTUP + r"\evil.lnk")
        event.update({"pid": 14001, "create_time": 300})
        result = manager.ingest_event(event, now=300.0)
        assert result["decision"]["action"] == "block"
        assert result["decision"]["detector"] == "startup_folder_abuse"
        benign = _clip(r"C:/Program Files/App/app.exe")
        benign.update({"pid": 14002, "create_time": 301})
        benign_result = manager.ingest_event(benign, now=301.0)
        assert benign_result["decision"]["action"] != "block"
    finally:
        manager.close()


def test_native_hook_source_wires_new_events():
    source = (Path(__file__).resolve().parents[1] / "native" / "api_hook" /
              "DreamAVApiHook.cpp").read_text(encoding="utf-8")
    assert 'std::strcmp(operation, "file_write") == 0' in source
    assert 'std::strcmp(operation, "clipboard_read") == 0' in source
    assert "Detour_GetClipboardData" in source
    assert 'InstallOne("GetClipboardData", L"user32.dll"' in source
    assert 'BuildFileWriteEvent("CreateFileW"' in source
    assert 'BuildFileWriteEvent("CreateFileA"' in source

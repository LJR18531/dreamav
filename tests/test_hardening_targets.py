"""系统加固目标表回归：新增启动/任务/驱动目录与高价值注册表目标。

只锁定本任务追加的目标（id、路径展开、结构与追加顺序），不改变
``tests/test_guard_rules_*.py`` 既有断言的语义。
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from dreamav.guard.rules import (
    REG_TARGETS,
    FileTarget,
    RegTarget,
    RuleSet,
    builtin_file_targets,
    match_registry_pattern,
)

OLD_FILE_TARGET_IDS = ("hosts", "self.config", "self.rules", "self.exe", "self.brew")
NEW_FILE_TARGET_IDS = ("startup.user", "startup.common", "system.tasks")

# 任务前 REG_TARGETS 已有 74 项；本任务在列表末尾追加 5 项。
OLD_REGISTRY_TARGET_COUNT = 74
OLD_LAST_REGISTRY_ID = "securityhealth.service"

NEW_REGISTRY_TARGETS = (
    {
        "id": "gpextensions",
        "key": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions",
        "values": (), "subtree": True, "subkeys": True, "fields": ("DllName",),
        "category": "系统持久化",
    },
    {
        "id": "safeboot",
        "key": r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot",
        "values": (), "subtree": True, "subkeys": True, "fields": ("",),
        "category": "系统加固",
    },
    {
        "id": "winlogon.cached_logons",
        "key": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "values": ("CachedLogonsCount",),
        "subtree": False, "subkeys": False, "fields": (),
        "category": "系统加固",
    },
    {
        "id": "context_menu_handlers",
        "key": r"HKLM\SOFTWARE\Classes\*\shellex\ContextMenuHandlers",
        "values": (), "subtree": True, "subkeys": True, "fields": (),
        "category": "系统持久化",
    },
    {
        "id": "shell_icon_overlay_identifiers",
        "key": (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
                r"\ShellIconOverlayIdentifiers"),
        "values": (), "subtree": True, "subkeys": True, "fields": (),
        "category": "系统持久化",
    },
)

NEW_REGISTRY_IDS = tuple(spec["id"] for spec in NEW_REGISTRY_TARGETS)


def _file_targets(tmp_path: Path) -> dict[str, FileTarget]:
    targets = builtin_file_targets(tmp_path, tmp_path / "data")
    return {target.id: target for target in targets}


def _reg_target(target_id: str) -> RegTarget:
    return next(target for target in REG_TARGETS if target.id == target_id)


# ---------------------------------------------------------------- 文件/目录目标
def test_file_targets_are_appended_after_existing_ones(tmp_path: Path) -> None:
    targets = builtin_file_targets(tmp_path, tmp_path / "data")
    ids = [target.id for target in targets]
    assert len(ids) == len(set(ids))
    assert set(OLD_FILE_TARGET_IDS) <= set(ids)
    assert set(NEW_FILE_TARGET_IDS) <= set(ids)
    assert len(targets) >= len(OLD_FILE_TARGET_IDS) + len(NEW_FILE_TARGET_IDS)
    old_last = ids.index("self.brew")
    assert all(ids.index(target_id) > old_last for target_id in NEW_FILE_TARGET_IDS)


def test_old_file_target_paths_unchanged(tmp_path: Path) -> None:
    targets = _file_targets(tmp_path)
    system_root = Path(os.environ.get("SystemRoot") or r"C:\Windows")
    assert targets["hosts"].path == str(system_root / "System32" / "drivers" / "etc" / "hosts")
    assert targets["self.config"].path == str(tmp_path / "config.json")
    assert targets["self.rules"].path == str(tmp_path / "data" / "guard" / "rules.json")
    assert targets["self.exe"].path == str(tmp_path / "DreamAV.exe")
    assert targets["self.brew"].path == str(tmp_path / "DreamAV.BrewTotal.exe")


@pytest.mark.parametrize("target_id", NEW_FILE_TARGET_IDS)
def test_new_file_target_shape(target_id: str, tmp_path: Path) -> None:
    target = _file_targets(tmp_path)[target_id]
    assert target.kind == "dir"
    assert target.action == "restore"
    assert target.category == "系统加固"
    assert target.severity in ("low", "medium", "high", "critical")
    assert target.label.strip()
    assert os.path.isabs(target.path)
    assert "%" not in target.path


def test_new_file_target_paths_expand_at_call_time(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """%APPDATA%/%ProgramData%/%SystemRoot% 必须在调用时展开，而不是导入时。"""
    monkeypatch.setenv("SystemRoot", r"D:\DreamAVTest\Windows")
    monkeypatch.setenv("APPDATA", r"D:\DreamAVTest\Roaming")
    monkeypatch.setenv("ProgramData", r"D:\DreamAVTest\ProgramData")
    targets = _file_targets(tmp_path)
    startup = Path("Microsoft") / "Windows" / "Start Menu" / "Programs" / "Startup"
    assert targets["startup.user"].path == str(Path(r"D:\DreamAVTest\Roaming") / startup)
    assert targets["startup.common"].path == (
        str(Path(r"D:\DreamAVTest\ProgramData") / startup))
    assert targets["system.tasks"].path == str(
        Path(r"D:\DreamAVTest\Windows") / "System32" / "Tasks")

    # 再次调用必须读取新值：若在导入时固化，这里仍会得到旧路径。
    monkeypatch.setenv("APPDATA", r"D:\DreamAVTest\Roaming2")
    again = _file_targets(tmp_path)
    assert again["startup.user"].path == str(Path(r"D:\DreamAVTest\Roaming2") / startup)


# ---------------------------------------------------------------- 注册表目标
def test_registry_targets_increased_and_appended() -> None:
    ids = [target.id for target in REG_TARGETS]
    assert len(ids) == len(set(ids))
    assert len(REG_TARGETS) >= OLD_REGISTRY_TARGET_COUNT + len(NEW_REGISTRY_TARGETS)
    assert set(NEW_REGISTRY_IDS) <= set(ids)
    old_last = ids.index(OLD_LAST_REGISTRY_ID)
    assert all(ids.index(target_id) > old_last for target_id in NEW_REGISTRY_IDS)


@pytest.mark.parametrize("spec", NEW_REGISTRY_TARGETS, ids=NEW_REGISTRY_IDS)
def test_new_registry_target_structure(spec: dict) -> None:
    target = _reg_target(spec["id"])
    assert target.key == spec["key"]
    assert target.values == spec["values"]
    assert target.subtree is spec["subtree"]
    assert target.subkeys is spec["subkeys"]
    assert target.fields == spec["fields"]
    assert target.category == spec["category"]
    assert target.severity in ("low", "medium", "high", "critical")
    assert target.label.strip()
    if target.subtree:
        assert target.subkeys is True
        assert target.values == ()
    if target.fields:
        assert target.subkeys is True


@pytest.mark.parametrize("spec", NEW_REGISTRY_TARGETS, ids=NEW_REGISTRY_IDS)
def test_new_registry_target_matches_its_key(spec: dict) -> None:
    target = _reg_target(spec["id"])
    assert match_registry_pattern(target.key, target.key) is True
    # Classes\* 里的 * 是真实键名（表示所有文件类型），匹配器按通配符处理；
    # 内嵌通配符的目标只保证键本身命中，子键由 subtree 快照负责。
    if "*" not in target.key:
        assert match_registry_pattern(target.key, target.key + r"\Child") is True
    assert match_registry_pattern(
        target.key, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run") is False
    if target.values:
        value = target.values[0]
        assert match_registry_pattern(f"{target.key}|{value}", target.key, value) is True
        assert match_registry_pattern(f"{target.key}|{value}", target.key, "Other") is False


def test_winlogon_target_not_modified_by_cached_logons() -> None:
    winlogon = _reg_target("winlogon")
    assert winlogon.key == r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    assert winlogon.values == ("Shell", "Userinit", "Taskman", "AppSetup", "GinaDLL")
    assert winlogon.subtree is False and winlogon.subkeys is False
    cached = _reg_target("winlogon.cached_logons")
    assert cached is not winlogon
    assert cached.key == winlogon.key
    assert cached.values == ("CachedLogonsCount",)


def test_ruleset_exposes_new_targets(tmp_path: Path) -> None:
    rules = RuleSet(None, tmp_path, tmp_path / "data")
    builtin = {rule.id for rule in rules.builtin_rules()}
    assert {f"file.{target_id}" for target_id in NEW_FILE_TARGET_IDS} <= builtin
    assert {f"reg.{target_id}" for target_id in NEW_REGISTRY_IDS} <= builtin
    assert set(NEW_FILE_TARGET_IDS) <= {target.id for target in rules.enabled_file_targets()}
    assert set(NEW_REGISTRY_IDS) <= {target.id for target in rules.enabled_reg_targets()}

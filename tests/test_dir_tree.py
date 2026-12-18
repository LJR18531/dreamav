"""目录树选择器的后端接口测试。"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from dreamav.gui_web.api import WebApi

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="目录树按 Windows 路径实现")


@pytest.fixture()
def api() -> WebApi:
    return WebApi()


def test_list_dirs_returns_only_directories_sorted(api: WebApi, tmp_path: Path) -> None:
    for name in ("beta", "Alpha", "gamma"):
        (tmp_path / name).mkdir()
    (tmp_path / "note.txt").write_text("x", encoding="utf-8")

    result = api.list_dirs(str(tmp_path))
    assert result["ok"] is True
    assert [entry["name"] for entry in result["entries"]] == ["Alpha", "beta", "gamma"]
    assert all(Path(entry["path"]).is_dir() for entry in result["entries"])
    assert result["truncated"] is False


def test_list_dirs_limit_marks_truncated(api: WebApi, tmp_path: Path) -> None:
    for index in range(25):
        (tmp_path / f"d{index:02d}").mkdir()
    result = api.list_dirs(str(tmp_path), 20)  # limit 下限被夹到 20
    assert result["truncated"] is True
    assert len(result["entries"]) == 20


def test_list_dirs_roots_are_drives(api: WebApi) -> None:
    result = api.list_dirs("")
    assert result["ok"] is True
    drives = [entry["path"] for entry in result["entries"]]
    assert drives, "至少应返回一个磁盘"
    assert all(drive.endswith(":\\") for drive in drives)


def test_list_dirs_missing_path(api: WebApi, tmp_path: Path) -> None:
    result = api.list_dirs(str(tmp_path / "nope"))
    assert result["ok"] is False
    assert result["entries"] == []
    assert result["error"]


def test_scan_presets_only_existing_paths(api: WebApi) -> None:
    presets = api.scan_presets()
    assert isinstance(presets, list)
    for group in presets:
        assert group["id"] and group["label"]
        assert group["paths"], "空预设组不应返回"
        assert all(Path(path).is_dir() for path in group["paths"])


def test_expand_env_is_case_insensitive(api: WebApi) -> None:
    # Windows 环境变量名大小写不敏感，%SystemRoot% 必须命中 SYSTEMROOT。
    expanded = api._expand_env(r"%SystemRoot%\System32")
    assert "%" not in expanded
    assert Path(expanded).is_dir()

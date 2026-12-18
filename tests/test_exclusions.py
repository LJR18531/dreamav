from __future__ import annotations

from pathlib import Path

from dreamav.scan import exclusions


def test_exclusions_add_match_remove(tmp_path: Path, monkeypatch) -> None:
    file = tmp_path / "exclusions.json"
    excluded_dir = tmp_path / "skipme"
    excluded_dir.mkdir()
    child = excluded_dir / "child.txt"
    child.write_text("x", encoding="utf-8")
    other = tmp_path / "keep.txt"
    other.write_text("x", encoding="utf-8")

    item = exclusions.add(str(excluded_dir), file_path=file)
    assert item["kind"] == "dir"
    items = exclusions.list_items(file)
    assert exclusions.is_excluded(child, items)
    assert exclusions.is_excluded(excluded_dir, items)
    assert not exclusions.is_excluded(other, items)
    assert exclusions.remove(item["id"], file_path=file) is True
    assert exclusions.list_items(file) == []


def test_exclusions_reject_root_and_missing(tmp_path: Path) -> None:
    file = tmp_path / "exclusions.json"
    try:
        exclusions.add(str(Path(tmp_path.anchor)), file_path=file)
    except ValueError as exc:
        assert "根目录" in str(exc)
    else:
        raise AssertionError("磁盘根目录不应允许排除")
    try:
        exclusions.add(str(tmp_path / "does-not-exist"), file_path=file)
    except ValueError as exc:
        assert "不存在" in str(exc)
    else:
        raise AssertionError("不存在的路径应被拒绝")

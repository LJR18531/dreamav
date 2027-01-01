"""系统扫描范围（启动项/服务/驱动/进程映像/系统目录）解析测试。

只验证「解析出来的路径真实存在、去重、说明齐全」，不启动扫描、不修改系统。
引导区已是只读巡检项目（由 BootGuard 直接分析 MBR/GPT/VBR 与启动链），不展开为文件路径。
"""
from __future__ import annotations

import os
import sys

import pytest

from dreamav.scan import categories as cats

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="系统范围按 Windows 实现")


def test_category_meta_has_six_entries_and_boot_audit_only() -> None:
    meta = cats.category_meta()
    assert [item["id"] for item in meta] == [
        "boot", "processes", "autostart", "services", "components", "critical",
    ]
    boot = meta[0]
    assert boot["label"] == "引导区"
    assert boot["available"] is True
    assert boot["audit_only"] is True
    assert all(item["label"] for item in meta)


def test_resolve_boot_is_audit_only_without_paths() -> None:
    result = cats.resolve("boot")
    assert result["ok"] is True
    assert result["available"] is True
    assert result["audit_only"] is True
    assert result["paths"] == []
    assert result["count"] == 0
    assert "BootGuard" in result["note"]


def test_resolve_unknown_category() -> None:
    result = cats.resolve("not-a-category")
    assert result["ok"] is False
    assert "未知" in result["error"]


@pytest.mark.parametrize("category_id", ["processes", "autostart", "services",
                                         "components", "critical"])
def test_resolve_returns_existing_unique_paths(category_id: str) -> None:
    result = cats.resolve(category_id)
    assert result["ok"] is True and result["available"] is True
    paths = result["paths"]
    assert isinstance(paths, list)
    assert result["count"] == len(paths)
    assert result["note"]
    keys = {os.path.normcase(os.path.abspath(path)) for path in paths}
    assert len(keys) == len(paths), "路径必须去重"
    for path in paths:
        assert os.path.exists(path), path


def test_components_cover_system32() -> None:
    result = cats.resolve("components")
    lowered = [path.lower() for path in result["paths"]]
    assert any(path.endswith("system32") for path in lowered)
    assert any(path.endswith("syswow64") for path in lowered)


def test_critical_covers_drivers_and_tasks() -> None:
    result = cats.resolve("critical")
    lowered = [path.lower() for path in result["paths"]]
    assert any(path.endswith("system32\\drivers") for path in lowered)
    assert any(path.endswith("system32\\tasks") for path in lowered)


def test_process_images_are_files_and_note_memory() -> None:
    result = cats.resolve("processes")
    assert result["count"] > 0
    assert all(os.path.isfile(path) for path in result["paths"])
    assert "内存" in result["note"]


def test_risk_rank_puts_user_dirs_first() -> None:
    temp_dir = os.environ.get("TEMP") or os.environ.get("TMP")
    if temp_dir:
        assert cats._risk_rank(os.path.join(temp_dir, "evil.dll")) == 0
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    assert cats._risk_rank(os.path.join(system_root, "System32", "x.dll")) >= 3
    assert cats._risk_rank(os.path.join(system_root, "explorer.exe")) == 2


def test_resolved_paths_are_risk_sorted() -> None:
    result = cats.resolve("processes", force=True)
    keys = []
    for path in result["paths"]:
        rank = cats._risk_rank(path)
        tier = cats._vendor_tier(path) if rank <= 1 else 0
        keys.append((rank, tier))
    assert keys == sorted(keys), "用户目录/无公司信息的模块应排在前面"


def test_company_name_reads_version_resource() -> None:
    from dreamav.scan.file_meta import company_name

    kernel32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                            "System32", "kernel32.dll")
    assert "microsoft" in company_name(kernel32).lower()


def test_vendor_tier_unknown_before_microsoft(tmp_path) -> None:
    unknown = tmp_path / "unknown.dll"
    unknown.write_bytes(b"MZ")
    kernel32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                            "System32", "kernel32.dll")
    assert cats._vendor_tier(str(unknown)) == 0
    assert cats._vendor_tier(kernel32) == 3


def test_browser_extension_paths_are_directories() -> None:
    for path in cats._browser_extension_paths():
        assert os.path.isdir(path)
    note = cats.resolve("autostart", force=True)["note"]
    assert "扩展目录" in note

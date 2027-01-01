"""0.94 安全文件粉碎测试：计划/确认/覆写/目录/保护边界/历史/API 白名单。"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from dreamav.guard.security_suite import SecuritySuite
from dreamav.guard.shredder import FileShredder, protected_reason


def test_single_file_plan_and_explicit_confirmation(tmp_path: Path) -> None:
    state = tmp_path / "state"
    target = tmp_path / "secret.txt"
    target.write_bytes(b"top-secret-data-" * 64)
    shredder = FileShredder(state, prefer_r0=False)

    plan = shredder.plan(str(target), passes=3)
    assert plan["ok"] is True and plan["kind"] == "file"
    assert plan["file_count"] == 1 and plan["total_bytes"] == target.stat().st_size
    assert plan["passes"] == 3 and plan["requires_confirmation"] is True
    assert "_files" not in plan and "_dirs" not in plan
    assert target.exists()

    # 默认不执行；字符串真值也不得触发执行
    gate = shredder.shred(str(target))
    assert gate["ok"] is False and gate["confirmation_required"] is True and gate["executed"] is False
    gate2 = shredder.shred(str(target), confirm="true")
    assert gate2["executed"] is False and target.exists()

    # 自定义随机源验证确实覆写：1 遍 0xAA；若文件仍存在，内容应为 0xAA
    written = []
    result = shredder.shred(str(target), confirm=True, passes=2,
                            random_source=lambda n: written.append(n) or b"\xAA" * n)
    assert result["ok"] is True and result["executed"] is True
    assert result["files_shredded"] == 1 and result["passes"] == 2
    assert result["status"] == "shredded" and not target.exists()
    assert sum(written) == 2 * plan["total_bytes"]

    history = shredder.history()
    assert len(history) == 1
    row = history[0]
    assert row["status"] == "shredded" and row["files"] == 1
    assert row["passes"] == 2 and row["bytes"] == plan["total_bytes"]
    assert "secret" in row["path"] and "top-secret" not in str(row)


def test_directory_requires_recursive_and_removes_tree(tmp_path: Path) -> None:
    state = tmp_path / "state"
    folder = tmp_path / "folder"
    sub = folder / "sub"
    sub.mkdir(parents=True)
    f1 = folder / "a.bin"
    f2 = sub / "b.bin"
    f1.write_bytes(b"A" * 1000)
    f2.write_bytes(b"B" * 2000)
    shredder = FileShredder(state, prefer_r0=False)

    plan = shredder.plan(str(folder))
    assert plan["ok"] is False and "recursive=True" in "；".join(plan["reasons"])
    assert f1.exists() and f2.exists()

    plan = shredder.plan(str(folder), recursive=True, passes=1)
    assert plan["ok"] is True and plan["kind"] == "directory"
    assert plan["file_count"] == 2 and plan["dir_count"] == 2
    assert plan["total_bytes"] == 3000 and plan["entries_truncated"] is False

    # 取消确认不改变任何文件
    gate = shredder.shred(str(folder), recursive=True, passes=1)
    assert gate["executed"] is False and f1.exists() and f2.exists()

    res = shredder.shred(str(folder), confirm=True, recursive=True, passes=1,
                         random_source=lambda n: b"\x00" * n)
    assert res["ok"] is True and res["executed"] is True
    assert res["files_shredded"] == 2 and res["dirs_removed"] == 2
    assert res["bytes_shredded"] == 3000
    assert not folder.exists()
    assert len(shredder.history()) == 1


def test_empty_directory_and_missing_target(tmp_path: Path) -> None:
    shredder = FileShredder(tmp_path / "state", prefer_r0=False)
    empty = tmp_path / "empty"
    empty.mkdir()
    plan = shredder.plan(str(empty))
    assert plan["ok"] is True and plan["kind"] == "directory" and plan["file_count"] == 0
    res = shredder.shred(str(empty), confirm=True)
    assert res["ok"] is True and res["dirs_removed"] == 1 and not empty.exists()

    missing = shredder.plan(str(tmp_path / "does-not-exist.txt"))
    assert missing["ok"] is False and "目标不存在" in "；".join(missing["reasons"])


def test_protected_paths_and_ancestors(tmp_path: Path) -> None:
    state = tmp_path / "state"
    guarded = tmp_path / "protected"
    guarded.mkdir()
    keep = guarded / "keep.txt"
    keep.write_text("do not shred", encoding="utf-8")
    shredder = FileShredder(state, protected_roots=[guarded])

    blocked = shredder.plan(str(keep))
    assert blocked["ok"] is False and blocked["blocked"] is True
    assert "受保护目录" in "；".join(blocked["reasons"])

    # 包含受保护子目录的上级目录也拒绝
    ancestor = shredder.plan(str(tmp_path), recursive=True)
    assert ancestor["ok"] is False and ancestor["blocked"] is True
    assert "上级目录" in "；".join(ancestor["reasons"])

    res = shredder.shred(str(keep), confirm=True)
    assert res["ok"] is False and res["executed"] is False
    assert keep.read_text(encoding="utf-8") == "do not shred"

    # 常规路径保护
    assert protected_reason("relative/path.txt")
    assert protected_reason("")
    assert protected_reason("bad\x00path")
    if os.name == "nt":
        assert "根目录" in protected_reason("C:\\")
        assert protected_reason(r"C:\Windows\System32\drivers\etc\hosts")
        assert protected_reason(r"C:\Program Files\app\a.dll")
        assert protected_reason(r"D:\backup\pagefile.sys")
        # 当前用户目录下的普通文件应允许（至少不被系统目录规则拦截）
        home_file = str(Path.home() / "dreamav_shred_probe_never_created.txt")
        assert protected_reason(home_file) == ""


def test_failed_file_keeps_original_and_records_partial(tmp_path: Path, monkeypatch) -> None:
    state = tmp_path / "state"
    target = tmp_path / "locked.bin"
    target.write_bytes(b"still here")
    shredder = FileShredder(state, prefer_r0=False)
    monkeypatch.setattr(FileShredder, "_overwrite_file",
                        staticmethod(lambda path, passes, **kwargs: {"ok": False, "error": "文件被占用"}))
    res = shredder.shred(str(target), confirm=True, passes=1)
    assert res["ok"] is False and res["executed"] is True
    assert res["status"] == "failed" and "文件被占用" in res["error"]
    assert target.exists() and target.read_bytes() == b"still here"
    row = shredder.history()[0]
    assert row["status"] == "failed" and row["failed_count"] == 1


def test_passes_clamped_and_random_source_validation(tmp_path: Path) -> None:
    shredder = FileShredder(tmp_path / "state")
    target = tmp_path / "x.bin"
    target.write_bytes(b"x" * 10)
    assert shredder.plan(str(target), passes=99)["passes"] == 7
    assert shredder.plan(str(target), passes=0)["passes"] == 1
    res = shredder.shred(str(target), confirm=True, passes=1,
                         random_source=lambda n: b"short")
    assert res["ok"] is False and target.exists()


def test_security_suite_integration_and_web_api_gate(tmp_path: Path) -> None:
    suite = SecuritySuite(tmp_path / "suite")
    status = suite.status()
    assert any(c["id"] == "file_shred" and c["ready"] for c in status["checklist"])

    target = tmp_path / "note.txt"
    target.write_text("private", encoding="utf-8")
    plan = suite.file_shred_plan(str(target), recursive=False, passes=2)
    assert plan["ok"] is True
    history = suite.file_shred_history(5)
    assert history["ok"] is True and history["items"] == []

    # 套件入口也只接受严格布尔 True；字符串 / 非 1 真值不得触发粉碎
    refused = suite.file_shred_execute(str(target), confirm="false", recursive=False, passes=2)
    assert refused["ok"] is False and refused["executed"] is False and target.exists()
    refused2 = suite.file_shred_execute(str(target), confirm=1, recursive=False, passes=2)
    assert refused2["ok"] is False and refused2["executed"] is False and target.exists()

    done = suite.file_shred_execute(str(target), confirm=True, recursive=False, passes=2)
    assert done["ok"] is True and done["executed"] is True and not target.exists()
    hist = suite.file_shred_history(5)
    assert hist["ok"] is True and len(hist["items"]) == 1

    # 静态核对 WebApi 桥接层与写接口白名单（避免在单测里拉起完整 api 重导入链）
    root = Path(__file__).resolve().parents[1]
    api_src = (root / "dreamav" / "gui_web" / "api.py").read_text(encoding="utf-8")
    for frag in ("def file_shred_plan(", "def file_shred_execute(", "def file_shred_history(",
                 "def network_doctor_report(", "def network_doctor_repair(",
                 "def dhcp_guard_audit(", "def dhcp_guard_trust(",
                 "confirmed = confirm is True", "confirm=confirm is True",
                 "active=active is True"):
        assert frag in api_src
    server_src = (root / "dreamav" / "gui_web" / "server.py").read_text(encoding="utf-8")
    for frag in ('"file_shred_plan"', '"file_shred_history"', '"network_doctor_report"',
                 '"dhcp_guard_audit"', '"file_shred_execute"', '"network_doctor_repair"',
                 '"dhcp_guard_trust"', "*_SECURITY_WRITES", "*_SECURITY_READS"):
        assert frag in server_src

    # 前端安全体验中心已挂载新卡片与分组
    webui = root / "dreamav" / "gui_web" / "webui"
    index = (webui / "index.html").read_text(encoding="utf-8")
    for dom_id in ("suite-netdoctor-card", "suite-shred-card", "suite-shred-plan",
                   "suite-shred-exec", "suite-netdoctor-run"):
        assert dom_id in index
    clarity = (webui / "clarity.js").read_text(encoding="utf-8")
    assert "suite-netdoctor-card" in clarity and "suite-shred-card" in clarity
    js = (webui / "security_suite.js").read_text(encoding="utf-8")
    assert "bindNetworkDoctor" in js and "bindShred" in js

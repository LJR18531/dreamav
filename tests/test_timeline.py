"""Local security timeline store."""
from __future__ import annotations

from pathlib import Path

from dreamav.gui_web.timeline import TimelineStore


def test_timeline_add_query_dedupe_and_clear(tmp_path: Path) -> None:
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    event = {
        "ts": 1000.0, "kind": "process", "action": "observed",
        "source": "guard", "pid": 42, "process": "powershell.exe",
        "path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "rule": "cmd.powershell_encoded", "severity": "high",
        "detail": "命令行命中 PowerShell 编码命令",
    }
    assert store.add(event)
    assert not store.add(dict(event))
    assert store.add({**event, "ts": 1001.0, "kind": "file",
                      "process": "", "path": r"C:\Users\Public\a.exe", "pid": None})
    rows = store.query(limit=10)
    assert len(rows) == 2
    assert rows[0]["kind"] == "file"
    assert any(row["pid"] == 42 for row in store.query(query="powershell"))
    stats = store.stats()
    assert stats["total"] == 2
    assert stats["by_source"]["guard"] == 2
    store.clear()
    assert store.query(limit=10) == []


def test_timeline_prune_keeps_recent(tmp_path: Path) -> None:
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    store.add({"ts": 1.0, "kind": "scan", "action": "observed", "path": "old"})
    store.add({"ts": 2_000_000_000.0, "kind": "scan", "action": "observed", "path": "new"})
    assert store.prune(1) == 1
    rows = store.query(limit=10)
    assert [row["path"] for row in rows] == ["new"]


def test_timeline_process_tree_uses_ancestry(tmp_path: Path) -> None:
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    store.add({
        "ts": 1000.0, "kind": "process", "action": "observed", "pid": 20,
        "process": "payload.exe", "path": "C:/Temp/payload.exe",
        "ancestry": [
            {"pid": 20, "ppid": 10, "name": "payload.exe", "path": "C:/Temp/payload.exe"},
            {"pid": 10, "ppid": 4, "name": "powershell.exe", "path": "C:/Windows/powershell.exe"},
            {"pid": 4, "ppid": 1, "name": "explorer.exe", "path": "C:/Windows/explorer.exe"},
        ],
    })
    tree = store.process_tree(pid=20)
    assert tree["roots"] == [20]
    nodes = {node["pid"]: node for node in tree["nodes"]}
    assert nodes[20]["ppid"] == 10
    assert nodes[10]["ppid"] == 4
    assert 20 in nodes[10]["children"]

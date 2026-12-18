"""安装会话（根进程 + 时间窗）聚合回归测试。"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from dreamav.gui_web.timeline import TimelineStore

EXPLORER = {"pid": 50, "ppid": 1, "name": "explorer.exe",
            "path": r"C:\Windows\explorer.exe"}
SETUP = {"pid": 100, "ppid": 50, "name": "setup.exe",
         "path": r"C:\Users\me\Downloads\setup.exe"}
MSIEXEC = {"pid": 101, "ppid": 100, "name": "msiexec.exe",
           "path": r"C:\Windows\System32\msiexec.exe"}
OTHER = {"pid": 200, "ppid": 50, "name": "other-setup.exe",
         "path": r"C:\Users\me\Downloads\other-setup.exe"}


def _add(store: TimelineStore, ts: float, pid: int, chain: list[dict], kind: str, *,
         path: str = "", registry_key: str = "", severity: str = "medium",
         action: str = "observed") -> bool:
    return store.add({
        "ts": ts, "kind": kind, "action": action, "severity": severity,
        "pid": pid, "ancestry": chain, "path": path, "registry_key": registry_key,
        "process": chain[0]["name"] if chain else "",
        "process_path": chain[0]["path"] if chain else "",
    })


def _install_burst(store: TimelineStore, start: float, root: dict,
                   child: dict, *, severity: str = "critical") -> None:
    _add(store, start, root["pid"], [root, EXPLORER], "process", path=root["path"])
    _add(store, start + 1, child["pid"], [child, root, EXPLORER], "file",
         path=r"C:\Program Files\App\app.exe", severity=severity)
    _add(store, start + 2, child["pid"], [child, root, EXPLORER], "registry",
         registry_key=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run")
    _add(store, start + 3, child["pid"], [child, root, EXPLORER], "service",
         path="AppService", severity="high")
    _add(store, start + 4, child["pid"], [child, root, EXPLORER], "autostart",
         path=r"C:\Program Files\App\app.exe")
    _add(store, start + 5, child["pid"], [child, root, EXPLORER], "task",
         path="AppUpdateTask")


def test_sessions_aggregate_process_tree_events(tmp_path: Path) -> None:
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    _install_burst(store, 1000.0, SETUP, MSIEXEC)
    _install_burst(store, 1100.0, OTHER, {"pid": 201, "ppid": 200,
                                         "name": "other-child.exe",
                                         "path": r"C:\Temp\other-child.exe"})
    sessions = store.sessions(limit=10)
    assert len(sessions) == 2, sessions
    latest, earlier = sessions
    assert latest["root_pid"] == 200 and latest["root_name"] == "other-setup.exe"
    assert earlier["root_pid"] == 100 and earlier["root_name"] == "setup.exe"
    assert earlier["event_count"] == 6
    assert earlier["counts"] == {"process": 1, "file": 1, "registry": 1,
                                 "service": 1, "autostart": 1, "task": 1}
    assert earlier["has_file"] and earlier["has_registry"]
    assert earlier["has_service"] and earlier["has_autostart"] and earlier["has_task"]
    assert earlier["max_severity"] == "critical"
    assert r"C:\Program Files\App\app.exe" in earlier["paths"]
    assert r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run" in earlier["registry_keys"]
    assert {item["pid"] for item in earlier["processes"]} == {100, 101, 50}
    assert earlier["end"] - earlier["start"] == 5.0
    assert earlier["duration_s"] == 5.0
    assert earlier["session_id"].startswith("S")
    assert earlier["start_time"] and earlier["end_time"]


def test_sessions_respect_window_and_root_pid(tmp_path: Path) -> None:
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    _install_burst(store, 1000.0, SETUP, MSIEXEC)
    # 同一根进程 90s 后再次活动：默认 90s 窗口不合并（1005 -> 1096 相差 91s）。
    _add(store, 1096.0, 101, [MSIEXEC, SETUP, EXPLORER], "file",
         path=r"C:\Program Files\App\second.exe")
    same_root = [session for session in store.sessions(window=90) if session["root_pid"] == 100]
    assert len(same_root) == 2
    assert same_root[0]["start"] == 1096.0
    assert same_root[1]["end"] == 1005.0
    merged = [session for session in store.sessions(window=200) if session["root_pid"] == 100]
    assert len(merged) == 1 and merged[0]["event_count"] == 7

    filtered = store.sessions(root_pid=100)
    assert {session["root_pid"] for session in filtered} == {100}
    assert store.sessions(root_pid=999) == []
    assert store.sessions(limit=1)[0]["root_pid"] == 100  # 最近的是 1096 那次

    # 显式指定更上层的根进程（explorer）时，按 ancestry 归属并正确取根名称。
    explorer_sessions = store.sessions(root_pid=50)
    assert {session["root_name"] for session in explorer_sessions} == {"explorer.exe"}
    assert sum(session["event_count"] for session in explorer_sessions) == 7


def test_sessions_without_root_process_do_not_crash(tmp_path: Path) -> None:
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    store.add({"ts": 1000.0, "kind": "file", "action": "observed",
               "path": r"C:\Temp\orphan.exe", "severity": "high"})
    store.add({"ts": 1001.0, "kind": "scan", "action": "observed",
               "path": r"C:\Temp\scan.exe"})
    store.add({"ts": 1002.0, "kind": "file", "action": "observed", "pid": None,
               "path": r"C:\Temp\no-pid.exe"})
    assert store.sessions() == []
    assert store.sessions(root_pid=12345) == []

    _add(store, 1003.0, 100, [SETUP, EXPLORER], "process", path=SETUP["path"])
    sessions = store.sessions()
    assert len(sessions) == 1 and sessions[0]["root_pid"] == 100


def test_sessions_ignore_scan_prompt_events(tmp_path: Path) -> None:
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    _add(store, 1000.0, 100, [SETUP, EXPLORER], "process", path=SETUP["path"])
    store.add({"ts": 1001.0, "kind": "prompt", "action": "pending", "pid": 100,
               "ancestry": [MSIEXEC, SETUP, EXPLORER], "path": "x"})
    store.add({"ts": 1002.0, "kind": "system", "action": "started", "pid": 100,
               "ancestry": [MSIEXEC, SETUP, EXPLORER], "path": "y"})
    session, = store.sessions()
    assert session["event_count"] == 1
    assert session["counts"] == {"process": 1}


def test_timeline_migrates_old_database_and_rebuilds_sessions(tmp_path: Path) -> None:
    path = tmp_path / "old.sqlite3"
    connection = sqlite3.connect(str(path))
    connection.executescript("""
        CREATE TABLE events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fingerprint TEXT NOT NULL UNIQUE,
            ts REAL NOT NULL,
            time TEXT NOT NULL,
            source TEXT NOT NULL,
            kind TEXT NOT NULL,
            action TEXT NOT NULL,
            severity TEXT NOT NULL,
            pid INTEGER, ppid INTEGER, process TEXT, process_path TEXT,
            path TEXT, registry_key TEXT, remote_ip TEXT, remote_port INTEGER,
            verdict TEXT, rule_id TEXT, detail TEXT, command TEXT, ancestry TEXT
        );
        CREATE INDEX idx_events_ts ON events(ts DESC);
    """)
    connection.execute(
        """INSERT INTO events
        (fingerprint,ts,time,source,kind,action,severity,pid,ppid,process,
         process_path,path,registry_key,remote_ip,remote_port,verdict,rule_id,
         detail,command,ancestry)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        ("old|1", 1000.0, "2026-01-01 00:00:00", "guard", "process", "observed",
         "high", 100, 50, "setup.exe", SETUP["path"], SETUP["path"], "", "", None,
         "", "", "", "", json.dumps([SETUP, EXPLORER])),
    )
    connection.commit()
    connection.close()

    store = TimelineStore(path)
    old = store.query(limit=1)[0]
    assert old["root_pid"] is None  # 旧数据无新列
    sessions = store.sessions()
    assert len(sessions) == 1 and sessions[0]["root_pid"] == 100

    _add(store, 1001.0, 101, [MSIEXEC, SETUP, EXPLORER], "file", path="C:\\App\\a.exe")
    rows = {row["path"]: row for row in store.query(limit=10)}
    assert rows["C:\\App\\a.exe"]["root_pid"] == 100


def test_api_timeline_sessions_is_read_only(tmp_path: Path) -> None:
    from dreamav.gui_web import api as web
    from dreamav.gui_web import server

    instance = web.WebApi(project_root=tmp_path)
    store = TimelineStore(tmp_path / "timeline.sqlite3")
    instance._timeline_store = store
    instance._guard = None
    instance._wesp_monitor = None
    _install_burst(store, 1000.0, SETUP, MSIEXEC)
    result = instance.timeline_sessions(limit=5)
    assert result["ok"] is True
    assert result["sessions"] and result["sessions"][0]["root_pid"] == 100
    assert "timeline_sessions" in server._ALLOWED
    assert "timeline_sessions" not in server._GUARD_WRITES

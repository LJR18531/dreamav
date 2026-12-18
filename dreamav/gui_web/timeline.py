"""Local security-event timeline.

The store is intentionally append-only and local. It consumes the events that
DreamAV already produces (Guard audit, WESP, scan results) and never uploads
them. SQLite is used only as an index; source logs remain authoritative.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable

try:  # psutil is optional; timeline still works without ancestry.
    import psutil
except Exception:  # noqa: BLE001
    psutil = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    ts REAL NOT NULL,
    time TEXT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    action TEXT NOT NULL,
    severity TEXT NOT NULL,
    pid INTEGER,
    ppid INTEGER,
    process TEXT,
    process_path TEXT,
    path TEXT,
    registry_key TEXT,
    remote_ip TEXT,
    remote_port INTEGER,
    verdict TEXT,
    rule_id TEXT,
    detail TEXT,
    command TEXT,
    ancestry TEXT,
    root_pid INTEGER
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_pid ON events(pid);
CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);
CREATE INDEX IF NOT EXISTS idx_events_rule ON events(rule_id);
"""

# 安装会话只关心这些事件；system/prompt/scan 等噪声不参与聚合。
SESSION_KINDS = frozenset({"file", "registry", "autostart", "service", "task", "process"})

# 会话根停在常见启动器/系统宿主上：explorer 启动的 setup.exe 是一个会话根，
# 而不是把所有东西都算到 explorer.exe 头上。
SESSION_BOUNDARY_NAMES = frozenset({
    "explorer.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
    "cscript.exe", "mshta.exe", "services.exe", "svchost.exe", "winlogon.exe",
    "userinit.exe", "wininit.exe", "smss.exe", "csrss.exe", "taskeng.exe",
    "system", "system idle process", "registry", "memcompression",
})

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4, "error": 5}


def _text(value: Any, limit: int = 4000) -> str:
    if value is None:
        return ""
    text = str(value)
    return text[:limit]


def _node_name(node: dict[str, Any]) -> str:
    name = _text(node.get("name"), 240).strip()
    if name:
        return name
    path = _text(node.get("path"), 2000).strip()
    return os.path.basename(path) if path else ""


def _chain_pids(chain: list[dict[str, Any]]) -> set[int]:
    pids: set[int] = set()
    for item in chain:
        if not isinstance(item, dict):
            continue
        try:
            pid = int(item.get("pid") or 0)
        except (TypeError, ValueError):
            continue
        if pid > 0:
            pids.add(pid)
    return pids


def _session_root(chain: list[dict[str, Any]], pid: Any) -> dict[str, Any] | None:
    """从 ancestry（child -> parent）推出「安装会话根进程」。"""
    nodes = [item for item in (chain or []) if isinstance(item, dict)]
    if not nodes:
        return None
    start = 0
    if pid is not None:
        try:
            wanted = int(pid)
            start = next((index for index, item in enumerate(nodes)
                          if int(item.get("pid") or 0) == wanted), 0)
        except (TypeError, ValueError):
            start = 0
    root = nodes[start]
    for node in nodes[start + 1:]:
        if _node_name(node).lower() in SESSION_BOUNDARY_NAMES:
            break
        root = node
    return root


def _root_pid_from_ancestry(chain: list[dict[str, Any]], pid: Any) -> int | None:
    root = _session_root(chain, pid)
    if root is not None:
        try:
            value = int(root.get("pid") or 0)
        except (TypeError, ValueError):
            value = 0
        if value > 0:
            return value
    try:
        value = int(pid or 0)
    except (TypeError, ValueError):
        value = 0
    return value if value > 0 else None


def _proc_ancestry(pid: Any) -> tuple[int | None, list[dict[str, Any]]]:
    """Return (ppid, ancestors) from the live process table when possible."""
    if psutil is None or not isinstance(pid, int) or pid <= 0:
        return None, []
    try:
        process = psutil.Process(pid)
        parent = process.ppid()
        rows: list[dict[str, Any]] = []
        cursor = process
        for _ in range(8):
            try:
                rows.append({
                    "pid": int(cursor.pid),
                    "ppid": int(cursor.ppid()),
                    "name": _text(cursor.name(), 120),
                    "path": _text(cursor.exe(), 1000),
                })
                ppid = cursor.ppid()
                if ppid <= 0:
                    break
                cursor = cursor.parent()
            except (psutil.Error, OSError):
                break
        return parent if parent > 0 else None, rows
    except (psutil.Error, OSError, ValueError):
        return None, []


class TimelineStore:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        with self._connect() as db:
            db.executescript(SCHEMA)
            self._migrate(db)

    @staticmethod
    def _migrate(db: sqlite3.Connection) -> None:
        """旧库补 root_pid 列；旧数据保持可用（会话按 ancestry 回退重建）。"""
        columns = {row[1] for row in db.execute("PRAGMA table_info(events)").fetchall()}
        if "root_pid" not in columns:
            db.execute("ALTER TABLE events ADD COLUMN root_pid INTEGER")
        db.execute("CREATE INDEX IF NOT EXISTS idx_events_root_ts ON events(root_pid, ts DESC)")

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(str(self.path), timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=NORMAL")
        return connection

    def add(self, event: dict[str, Any]) -> bool:
        if not isinstance(event, dict):
            return False
        ts = float(event.get("ts") or event.get("time_ts") or time.time())
        kind = _text(event.get("kind") or event.get("event") or "event", 80).lower()
        source = _text(event.get("source") or "dreamav", 40).lower()
        action = _text(event.get("action") or "observed", 80).lower()
        pid = event.get("pid")
        try:
            pid = int(pid) if pid is not None and int(pid) > 0 else None
        except (TypeError, ValueError):
            pid = None
        ppid, ancestry = _proc_ancestry(pid)
        supplied = event.get("ancestry")
        if isinstance(supplied, list) and supplied:
            ancestry = [item for item in supplied if isinstance(item, dict)]
            try:
                ppid = int(ancestry[0].get("ppid") or ppid or 0) or None
            except (TypeError, ValueError):
                pass
        process_path = _text(event.get("process_path") or event.get("image") or "", 2000)
        process = _text(event.get("process") or event.get("name") or "", 240)
        path = _text(event.get("path") or event.get("file") or "", 4000)
        registry = _text(event.get("registry_key") or event.get("key") or "", 4000)
        remote_ip = _text(event.get("remote_ip") or event.get("ip") or "", 120)
        try:
            remote_port = int(event.get("remote_port") or event.get("port") or 0) or None
        except (TypeError, ValueError):
            remote_port = None
        rule_id = _text(event.get("rule_id") or event.get("rule") or "", 200)
        detail = _text(event.get("detail") or event.get("message") or "", 4000)
        command = _text(event.get("command") or event.get("command_line") or "", 4000)
        verdict = _text(event.get("verdict") or "", 80).lower()
        severity = _text(event.get("severity") or "info", 40).lower()
        try:
            root_pid = int(event.get("root_pid") or 0) or None
        except (TypeError, ValueError):
            root_pid = None
        if root_pid is None:
            root_pid = _root_pid_from_ancestry(ancestry, pid)
        explicit = _text(event.get("fingerprint"), 200)
        fingerprint = explicit or hashlib.sha256(
            f"{source}|{round(ts, 3)}|{kind}|{pid}|{path}|{rule_id}|{action}|{detail}".encode(
                "utf-8", "replace")
        ).hexdigest()
        with self._lock, self._connect() as db:
            cur = db.execute(
                """INSERT OR IGNORE INTO events
                (fingerprint,ts,time,source,kind,action,severity,pid,ppid,process,
                 process_path,path,registry_key,remote_ip,remote_port,verdict,rule_id,
                 detail,command,ancestry,root_pid)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (fingerprint, ts, time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)),
                 source, kind, action, severity, pid, ppid, process, process_path,
                 path, registry, remote_ip, remote_port, verdict, rule_id, detail,
                 command, json.dumps(ancestry, ensure_ascii=False), root_pid),
            )
            return cur.rowcount > 0

    def add_many(self, events: Iterable[dict[str, Any]]) -> int:
        return sum(1 for event in events if self.add(event))

    def sync_guard(self, events: Iterable[dict[str, Any]]) -> int:
        rows = []
        for event in events or []:
            if not isinstance(event, dict):
                continue
            row = dict(event)
            row["source"] = "guard"
            row.setdefault("kind", event.get("kind") or "event")
            rows.append(row)
        return self.add_many(rows)

    def sync_wesp(self, events: Iterable[dict[str, Any]]) -> int:
        rows = []
        for event in events or []:
            if not isinstance(event, dict):
                continue
            row = dict(event)
            row["source"] = "wesp"
            row.setdefault("kind", event.get("event") or "event")
            row.setdefault("fingerprint", "wesp|" + "|".join(str(event.get(key) or "")
                          for key in ("event_type", "pid", "path", "event", "image")))
            rows.append(row)
        return self.add_many(rows)

    def sync_scan(self, events: Iterable[dict[str, Any]]) -> int:
        rows = []
        for event in events or []:
            if not isinstance(event, dict):
                continue
            row = dict(event)
            row["source"] = "scan"
            row.setdefault("kind", "scan")
            rows.append(row)
        return self.add_many(rows)

    def query(self, *, limit: int = 200, query: str = "", kind: str = "",
              severity: str = "", pid: Any = None, since: float = 0) -> list[dict[str, Any]]:
        try:
            limit = max(1, min(int(limit), 1000))
        except (TypeError, ValueError):
            limit = 200
        clauses: list[str] = []
        args: list[Any] = []
        text = str(query or "").strip().lower()
        if text:
            clauses.append("(lower(process) LIKE ? OR lower(path) LIKE ? OR lower(detail) LIKE ? "
                           "OR lower(rule_id) LIKE ? OR lower(command) LIKE ?)")
            args.extend([f"%{text}%"] * 5)
        if kind:
            clauses.append("kind = ?")
            args.append(str(kind).lower())
        if severity:
            clauses.append("severity = ?")
            args.append(str(severity).lower())
        if pid not in (None, ""):
            try:
                clauses.append("pid = ?")
                args.append(int(pid))
            except (TypeError, ValueError):
                pass
        if since:
            clauses.append("ts >= ?")
            args.append(float(since))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM events{where} ORDER BY ts DESC, id DESC LIMIT ?"
        args.append(limit)
        with self._lock, self._connect() as db:
            rows = db.execute(sql, args).fetchall()
        return [self._row(item) for item in rows]

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        try:
            item["ancestry"] = json.loads(item.get("ancestry") or "[]")
        except (TypeError, json.JSONDecodeError):
            item["ancestry"] = []
        return item

    def process_tree(self, pid: int | None = None, limit: int = 400) -> dict[str, Any]:
        """Build a best-effort process tree from stored ancestry snapshots."""
        events = self.query(limit=max(1, min(int(limit), 1000)))
        nodes: dict[int, dict[str, Any]] = {}
        edges: set[tuple[int, int]] = set()

        def ensure(node: dict[str, Any]) -> int | None:
            try:
                node_pid = int(node.get("pid") or 0)
            except (TypeError, ValueError):
                return None
            if node_pid <= 0:
                return None
            current = nodes.setdefault(node_pid, {
                "pid": node_pid, "ppid": None, "name": "", "path": "",
                "events": 0, "children": [],
            })
            current["name"] = str(node.get("name") or current["name"] or "")
            current["path"] = str(node.get("path") or current["path"] or "")
            return node_pid

        for event in events:
            chain = event.get("ancestry") if isinstance(event.get("ancestry"), list) else []
            normalized = [{**item} for item in chain if isinstance(item, dict)]
            if event.get("pid"):
                normalized.insert(0, {
                    "pid": event.get("pid"), "ppid": event.get("ppid"),
                    "name": event.get("process"), "path": event.get("process_path"),
                })
            last = None
            for item in normalized:
                current = ensure(item)
                if current is None:
                    continue
                if last is not None and last != current:
                    # normalized order is child -> parent; edges are parent -> child.
                    edges.add((current, last))
                last = current
            if normalized:
                first = ensure(normalized[0])
                if first is not None:
                    nodes[first]["events"] += 1

        for parent, child in edges:
            if child not in nodes[parent]["children"]:
                nodes[parent]["children"].append(child)
            nodes[child]["ppid"] = parent
        roots = sorted([key for key, node in nodes.items()
                        if node["ppid"] is None and node["events"] > 0])
        if pid is not None:
            try:
                wanted = int(pid)
            except (TypeError, ValueError):
                wanted = 0
            if wanted in nodes:
                roots = [wanted]
        return {"nodes": list(nodes.values()), "roots": roots}

    # ------------------------------------------------------------ 安装会话
    @staticmethod
    def _event_root(event: dict[str, Any]) -> tuple[int | None, str, str]:
        """返回 (根进程 PID, 名称, 路径)。旧事件没有 root_pid 时按 ancestry 回退。"""
        chain = event.get("ancestry") if isinstance(event.get("ancestry"), list) else []
        chain = [item for item in chain if isinstance(item, dict)]
        try:
            pid = int(event.get("pid") or 0) or None
        except (TypeError, ValueError):
            pid = None
        try:
            root_pid = int(event.get("root_pid") or 0) or None
        except (TypeError, ValueError):
            root_pid = None
        node = None
        if root_pid is not None:
            for item in chain:
                try:
                    if int(item.get("pid") or 0) == root_pid:
                        node = item
                        break
                except (TypeError, ValueError):
                    continue
        if node is None and root_pid is not None and pid == root_pid:
            node = {"pid": pid, "name": event.get("process"),
                    "path": event.get("process_path")}
        if node is None:
            node = _session_root(chain, pid)
            if node is not None:
                try:
                    value = int(node.get("pid") or 0)
                except (TypeError, ValueError):
                    value = 0
                if value > 0:
                    root_pid = value
        if root_pid is None and pid is not None:
            root_pid = pid
        if root_pid is None:
            return None, "", ""
        if node is None:
            node = {"pid": root_pid, "name": event.get("process"),
                    "path": event.get("process_path")}
        return root_pid, _node_name(node), _text(node.get("path"), 2000)

    @staticmethod
    def _root_in_chain(event: dict[str, Any], root_pid: int) -> bool:
        try:
            if int(event.get("root_pid") or 0) == root_pid:
                return True
        except (TypeError, ValueError):
            pass
        try:
            if int(event.get("pid") or 0) == root_pid:
                return True
        except (TypeError, ValueError):
            pass
        chain = event.get("ancestry") if isinstance(event.get("ancestry"), list) else []
        return root_pid in _chain_pids(chain)

    def sessions(self, *, window: float = 90.0, root_pid: Any = None,
                 limit: int = 20, since: float = 0.0) -> list[dict[str, Any]]:
        """按「根进程 + 时间窗」聚合安装会话摘要（只读）。"""
        try:
            window_s = float(window)
        except (TypeError, ValueError):
            window_s = 90.0
        if window_s != window_s or window_s <= 0:  # NaN / 非正数
            window_s = 90.0
        window_s = max(1.0, min(window_s, 86400.0))
        try:
            max_sessions = max(1, min(int(limit), 100))
        except (TypeError, ValueError):
            max_sessions = 20
        try:
            wanted_root = int(root_pid) if root_pid not in (None, "") else None
        except (TypeError, ValueError):
            wanted_root = None
        try:
            since_value = float(since or 0)
        except (TypeError, ValueError):
            since_value = 0.0
        if since_value != since_value or since_value < 0:
            since_value = 0.0
        clauses = ["ts >= ?"] if since_value else []
        args: list[Any] = [since_value] if since_value else []
        sql = "SELECT * FROM events"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY ts DESC, id DESC LIMIT ?"
        args.append(10000)
        with self._lock, self._connect() as db:
            rows = db.execute(sql, args).fetchall()
        groups: dict[int, list[tuple[dict[str, Any], str, str]]] = {}
        for row in reversed(rows):
            event = self._row(row)
            kind = _text(event.get("kind"), 80).lower()
            if kind not in SESSION_KINDS:
                continue
            event_root, root_name, root_path = self._event_root(event)
            if event_root is None:
                continue
            if wanted_root is not None:
                if not self._root_in_chain(event, wanted_root):
                    continue
                event_root = wanted_root
                chain = event.get("ancestry") if isinstance(event.get("ancestry"), list) else []
                node = next((item for item in chain if isinstance(item, dict)
                             and str(item.get("pid") or "") == str(wanted_root)), None)
                if node is not None:
                    root_name = _node_name(node)
                    root_path = _text(node.get("path"), 2000)
                elif not root_name:
                    root_name = f"pid {wanted_root}"
            groups.setdefault(event_root, []).append((event, root_name, root_path))
        sessions: list[dict[str, Any]] = []
        for pid, entries in groups.items():
            entries.sort(key=lambda item: (float(item[0].get("ts") or 0),
                                           int(item[0].get("id") or 0)))
            current: dict[str, Any] | None = None
            for event, root_name, root_path in entries:
                ts = float(event.get("ts") or 0)
                if current is None or ts - current["end"] > window_s:
                    current = self._new_session(pid, root_name, root_path, ts)
                    sessions.append(current)
                self._extend_session(current, event, ts)
        for session in sessions:
            session.pop("_severity_rank", None)
            session["duration_s"] = round(max(0.0, session["end"] - session["start"]), 1)
            session["start_time"] = time.strftime(
                "%Y-%m-%d %H:%M:%S", time.localtime(session["start"]))
            session["end_time"] = time.strftime(
                "%Y-%m-%d %H:%M:%S", time.localtime(session["end"]))
        sessions.sort(key=lambda item: item["start"], reverse=True)
        return sessions[:max_sessions]

    @staticmethod
    def _new_session(pid: int, root_name: str, root_path: str, ts: float) -> dict[str, Any]:
        return {
            "session_id": "S" + hashlib.sha1(f"{pid}|{ts:.3f}".encode("utf-8")).hexdigest()[:12],
            "root_pid": pid,
            "root_name": root_name,
            "root_path": root_path,
            "start": ts,
            "end": ts,
            "event_count": 0,
            "counts": {},
            "paths": [],
            "registry_keys": [],
            "processes": [],
            "max_severity": "info",
            "_severity_rank": -1,
            "has_file": False,
            "has_registry": False,
            "has_autostart": False,
            "has_service": False,
            "has_task": False,
            "has_process": False,
        }

    @staticmethod
    def _extend_session(session: dict[str, Any], event: dict[str, Any], ts: float) -> None:
        kind = _text(event.get("kind"), 80).lower()
        session["end"] = max(float(session["end"]), ts)
        session["event_count"] += 1
        session["counts"][kind] = session["counts"].get(kind, 0) + 1
        flag = f"has_{kind}"
        if flag in session:
            session[flag] = True
        path = _text(event.get("path"), 4000)
        if path and path not in session["paths"] and len(session["paths"]) < 100:
            session["paths"].append(path)
        registry = _text(event.get("registry_key"), 4000)
        if not registry and kind == "registry":
            registry = path
        if registry and registry not in session["registry_keys"] \
                and len(session["registry_keys"]) < 100:
            session["registry_keys"].append(registry)
        severity = _text(event.get("severity"), 40).lower() or "info"
        rank = _SEVERITY_RANK.get(severity, 0)
        if rank > session["_severity_rank"]:
            session["_severity_rank"] = rank
            session["max_severity"] = severity
        chain = event.get("ancestry") if isinstance(event.get("ancestry"), list) else []
        for node in chain:
            if not isinstance(node, dict):
                continue
            try:
                pid = int(node.get("pid") or 0)
            except (TypeError, ValueError):
                continue
            if pid <= 0:
                continue
            if any(item.get("pid") == pid for item in session["processes"]):
                continue
            if len(session["processes"]) >= 50:
                break
            session["processes"].append({
                "pid": pid, "name": _node_name(node),
                "path": _text(node.get("path"), 2000),
            })

    def stats(self) -> dict[str, Any]:
        with self._lock, self._connect() as db:
            total = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            by_source = {str(k): int(v) for k, v in db.execute(
                "SELECT source, COUNT(*) FROM events GROUP BY source").fetchall()}
            newest = db.execute("SELECT MAX(ts) FROM events").fetchone()[0]
        return {"total": int(total), "by_source": by_source, "newest": newest or 0}

    def clear(self) -> None:
        with self._lock, self._connect() as db:
            db.execute("DELETE FROM events")

    def prune(self, keep_days: int = 14) -> int:
        cutoff = time.time() - max(1, int(keep_days)) * 86400
        with self._lock, self._connect() as db:
            cur = db.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            return cur.rowcount

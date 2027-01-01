"""高级本地防护策略引擎（全部为 DreamAV 原创实现，纯用户态）。

覆盖：
- 软件安装拦截增强：发起程序/哈希/签名白名单、仅提示、UAC 继承、拒绝时删除安装包、静默参数展示、捆绑拓扑图；
- 驱动控制：自定义规则、例外列表版本匹配（= / <= 等）、首次加载未知签名驱动提示与记录；
- 程序执行控制：临时规则真实消费、哈希/签名/路径规则、备注与搜索；
- 敏感数据访问：浏览器 Cookies、聊天工具缓存、屏幕/声音/麦克风等权限决策；
- 零信任勒索防护：关键扩展名写保护、隔离区外部拷贝/解密检测；
- 日志智能：进程创建/驱动加载/防火墙修改/本体退出启动记录，按应用/PID/地址检索，日志内取消自动拦截；
- 密码保护策略：仅预览不可无密码修改、退出/隔离区退出校验、卸载始终需密码；
- 爆破攻击“询问我”：挂起决定、永久封禁/永久放行。

策略只返回结构化决策，不假装是内核执行前拦截；真正结束进程/封禁网络由 Guard/内核层调用方执行。
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import tempfile
import threading
import time
import uuid
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable

DEFAULT_SENSITIVE_MODES: dict[str, str] = {
    "cookies": "ask",
    "chat_data": "ask",
    "screen": "ask",
    "audio_capture": "ask",
    "clipboard": "ask",
    "location": "ask",
}
VALID_MODES = ("allow", "ask", "block", "notify")
SCREENSHOT_AUDIO_KINDS = ("screen", "audio_capture", "clipboard")

BROWSER_PROCESSES = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
    "vivaldi.exe", "iexplore.exe", "360se.exe", "qqbrowser.exe",
}

DEFAULT_PROTECTED_EXTENSIONS = [
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "odt", "rtf",
    "txt", "md", "csv", "wps",
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "tif", "tiff", "heic", "raw",
    "psd", "ai", "eps", "cdr", "dwg", "dxf", "step", "stp", "igs",
    "mp4", "mov", "avi", "mkv", "wav", "flac", "mp3",
    "zip", "rar", "7z", "tar", "gz",
    "sqlite", "db", "mdb", "accdb", "bak",
]

DEFAULT_TRUSTED_SIGNATURES = {
    "microsoft windows", "microsoft corporation", "dreamav", "dreamav security",
}

WINDOWS_SYSTEM_DIRS = (
    os.environ.get("SystemRoot") or r"C:\Windows",
    os.environ.get("ProgramFiles") or r"C:\Program Files",
)


def _now() -> float:
    return time.time()


def _iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(float(ts if ts is not None else _now())).strftime(
        "%Y-%m-%d %H:%M:%S")


def _atomic_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def _read_json(path: Path, default: Any) -> Any:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return default
    return value if isinstance(value, type(default)) else default


def _text(value: Any, limit: int = 512) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit]


def _match_glob(pattern: str, value: str, *, path: bool = False) -> bool:
    pat = str(pattern or "").strip()
    val = str(value or "").strip()
    if not pat or not val:
        return False
    if path:
        pat = os.path.normcase(os.path.normpath(pat))
        val = os.path.normcase(os.path.normpath(val))
    else:
        pat = pat.casefold()
        val = val.casefold()
    if pat == "*":
        return True
    if fnmatch.fnmatchcase(val, pat):
        return True
    # 仅写程序名时匹配路径末段
    if path and ("\\" not in pat and "/" not in pat):
        return fnmatch.fnmatchcase(os.path.basename(val), pat)
    return False


def _basename(path: str) -> str:
    return os.path.basename(str(path or "").replace("\\", "/").rstrip("/"))


def _id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


def parse_version(value: str) -> tuple[int, int, int, int] | None:
    text = str(value or "").strip()
    if not text:
        return None
    parts = text.split(".")
    if len(parts) > 4 or any(not re.fullmatch(r"\d{1,6}", p) for p in parts):
        return None
    nums = [int(p) for p in parts] + [0] * (4 - len(parts))
    return tuple(nums)  # type: ignore[return-value]


def version_matches(version: str, op: str = "", expected: str = "") -> bool:
    """版本匹配：op/expected 留空表示任意版本；支持 =、<=、<、>=、>、!=。"""
    op = str(op or "").strip()
    if op not in ("", "=", "==", "<=", "<", ">=", ">", "!=", "<>"):
        raise ValueError(f"不支持的版本比较符: {op}")
    if not op:
        return True
    want = parse_version(expected)
    if want is None:
        raise ValueError("版本号格式无效（示例：1.2.3.4）")
    got = parse_version(version)
    if got is None:
        return False
    if op in ("=", "=="):
        return got == want
    if op == "<=":
        return got <= want
    if op == "<":
        return got < want
    if op == ">=":
        return got >= want
    if op == ">":
        return got > want
    return got != want


def _safe_rate_limit(events: list[dict[str, Any]], limit: int = 300) -> None:
    if len(events) > limit:
        del events[:-limit]


class _JsonState:
    """带锁的小型 JSON 状态持久化。"""

    def __init__(self, path: Path, defaults: dict[str, Any], *, max_events: int = 200) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self._max_events = max_events
        raw = _read_json(self.path, {})
        self._data: dict[str, Any] = {**defaults, **raw}
        for key, value in defaults.items():
            if isinstance(value, list) and not isinstance(self._data.get(key), list):
                self._data[key] = list(value)
            elif isinstance(value, dict) and not isinstance(self._data.get(key), dict):
                self._data[key] = dict(value)
            elif isinstance(value, bool) and not isinstance(self._data.get(key), bool):
                self._data[key] = bool(value)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._data, ensure_ascii=False))

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return json.loads(json.dumps(self._data.get(key, default), ensure_ascii=False))

    def update(self, **values: Any) -> None:
        with self._lock:
            self._data.update(values)
            self._save_locked()

    def mutate(self, fn: Callable[[dict[str, Any]], Any]) -> Any:
        with self._lock:
            result = fn(self._data)
            self._save_locked()
            return result

    def append_event(self, event: dict[str, Any], key: str = "events") -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            events = data.setdefault(key, [])
            events.append(event)
            if len(events) > self._max_events:
                del events[:-self._max_events]
            return event
        return self.mutate(_apply)

    def _save_locked(self) -> None:
        try:
            _atomic_json(self.path, self._data)
        except OSError:
            # 磁盘错误不应让安全决策链崩溃；保留内存状态。
            pass


# =========================================================================
# 软件安装拦截
# =========================================================================

_INSTALL_HINTS = (
    "setup", "install", "installer", "unins", "update", "upgrade", "patch",
    "bundle", "redist", "msiexec", "appinstaller",
)
_SILENT_FLAGS = (
    "/s", "/silent", "/quiet", "/qn", "/qb", "/verysilent", "/supressmsgboxes",
    "--silent", "--quiet", "--very-quiet", "-s", "-q", "/passive", "/quietly",
)


def detect_installer(path: str, cmdline: str = "") -> dict[str, Any]:
    """判断目标是否像安装包，并提取静默安装参数（仅分析，不执行）。"""
    p = str(path or "").strip().strip('"')
    name = _basename(p).casefold()
    ext = Path(name).suffix.casefold()
    cmd = str(cmdline or "")
    lower_cmd = f" {cmd.casefold()} "
    silent_args = [flag for flag in _SILENT_FLAGS if f" {flag} " in lower_cmd or lower_cmd.rstrip().endswith(f" {flag}")]
    # 保留原始大小写参数
    raw_args = []
    for token in re.findall(r"(?:^|\s)([/\-][A-Za-z][A-Za-z0-9:\-]*)", cmd):
        if token.casefold() in _SILENT_FLAGS and token not in raw_args:
            raw_args.append(token)
    is_msi = ext in (".msi", ".msp", ".msix", ".appx", ".appxbundle", ".msixbundle")
    is_exe = ext == ".exe"
    hint = any(h in name for h in _INSTALL_HINTS)
    # 安装包文件名不明显但带静默安装参数，也按安装行为对待。
    looks = is_msi or (is_exe and (hint or bool(raw_args)))
    kind = "msi" if is_msi else ("exe" if is_exe else (ext.lstrip(".") or "unknown"))
    return {
        "is_installer": looks,
        "kind": kind,
        "silent": bool(raw_args),
        "silent_args": raw_args,
        "hint": hint,
        "name": _basename(p),
    }


class SoftwareInstallGuard(_JsonState):
    def __init__(self, path: Path | str) -> None:
        super().__init__(Path(path), {
            "enabled": True,
            "notify_only": False,
            "uac_inherit": True,
            "delete_installer_on_reject": False,
            "whitelist": [],
            "uac_grants": [],
            "events": [],
            "topologies": {},
        }, max_events=300)

    # ------------------------------------------------------------ 配置/白名单
    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            for key in ("enabled", "notify_only", "uac_inherit", "delete_installer_on_reject"):
                if key in patch:
                    data[key] = bool(patch[key])
            if "installer_only" in patch:
                data["installer_only"] = bool(patch["installer_only"])
            return self.status_locked(data)
        return self.mutate(_apply)

    def add_whitelist(self, value: str, *, kind: str = "process", note: str = "") -> dict[str, Any]:
        raw = _text(value, 512).strip()
        if not raw:
            return {"ok": False, "error": "白名单内容不能为空"}
        kind = str(kind or "process").lower()
        if kind not in ("process", "name", "hash", "signature", "publisher"):
            return {"ok": False, "error": "白名单类型只能是 process/name/hash/signature/publisher"}
        if kind == "hash":
            raw = raw.lower()
            if not re.fullmatch(r"[0-9a-f]{64}", raw):
                return {"ok": False, "error": "哈希白名单需要完整 SHA-256（64 位十六进制）"}
        entry = {"id": _id("instwl"), "kind": kind, "value": raw, "note": _text(note, 200),
                 "created_at": _iso(), "user_rule": True}

        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("whitelist", [])
            if any(r.get("kind") == kind and str(r.get("value", "")).casefold() == raw.casefold()
                   for r in rows):
                return {"ok": False, "error": "该白名单已存在"}
            rows.append(entry)
            return {"ok": True, "item": entry, "count": len(rows)}
        return self.mutate(_apply)

    def update_whitelist(self, item_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        """编辑已有安装白名单条目（类型/内容/备注），用于替代“先删再加”。"""
        row_id = str(item_id or "").strip()
        if not row_id:
            return {"ok": False, "error": "缺少白名单条目 ID"}

        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("whitelist", [])
            row = next((r for r in rows if r.get("id") == row_id), None)
            if row is None:
                return {"ok": False, "error": "未找到该安装白名单条目"}
            kind = str(patch.get("kind", row.get("kind") or "process") or "process").lower()
            if kind not in ("process", "name", "hash", "signature", "publisher"):
                return {"ok": False, "error": "白名单类型只能是 process/name/hash/signature/publisher"}
            raw = _text(patch.get("value", row.get("value") or ""), 512).strip()
            if not raw:
                return {"ok": False, "error": "白名单内容不能为空"}
            if kind == "hash":
                raw = raw.lower()
                if not re.fullmatch(r"[0-9a-f]{64}", raw):
                    return {"ok": False, "error": "哈希白名单需要完整 SHA-256（64 位十六进制）"}
            for other in rows:
                if other is row:
                    continue
                if (str(other.get("kind") or "").lower() == kind
                        and str(other.get("value") or "").casefold() == raw.casefold()):
                    return {"ok": False, "error": "与已有白名单条目重复"}
            row["kind"] = kind
            row["value"] = raw
            if "note" in patch:
                row["note"] = _text(patch.get("note") or "", 200)
            row["user_rule"] = True
            row["updated_at"] = _iso()
            return {"ok": True, "item": dict(row), "count": len(rows)}

        return self.mutate(_apply)

    def remove_whitelist(self, item_id: str) -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("whitelist", [])
            kept = [r for r in rows if r.get("id") != str(item_id)]
            data["whitelist"] = kept
            return {"ok": len(kept) != len(rows), "count": len(kept)}
        return self.mutate(_apply)

    def _whitelist_match(self, data: dict[str, Any], initiator: str, sha256: str,
                         signature: str, publisher: str, name: str) -> dict[str, Any] | None:
        for row in data.get("whitelist", []):
            kind = row.get("kind")
            value = str(row.get("value") or "")
            hit = False
            if kind == "process":
                hit = _match_glob(value, initiator, path=True) or _match_glob(value, name)
            elif kind == "name":
                hit = _match_glob(value, _basename(initiator) or name)
            elif kind == "hash":
                hit = bool(sha256) and value.casefold() == sha256.casefold()
            elif kind in ("signature", "publisher"):
                hit = bool(publisher or signature) and value.casefold() in (
                    publisher.casefold(), signature.casefold())
            if hit:
                return row
        return None

    def _uac_grant_active(self, data: dict[str, Any], key: str) -> dict[str, Any] | None:
        now = _now()
        for row in data.get("uac_grants", []):
            if row.get("key") == key and float(row.get("expires_at") or 0) > now:
                return row
        return None

    # ------------------------------------------------------------ 裁决
    def evaluate(self, path: str, cmdline: str = "", process_path: str = "", *,
                 sha256: str = "", signature: str = "", publisher: str = "",
                 uac_requested: bool = False, installer_only: bool = False,
                 event_id: str | None = None, source: str = "process") -> dict[str, Any]:
        """评估一次安装尝试，返回 ask / notify / allow_audit / ignore。"""
        path = _text(path, 1024)
        info = detect_installer(path, cmdline)
        if installer_only and not info["is_installer"]:
            info["is_installer"] = False
        if not info["is_installer"]:
            return {"ok": True, "decision": "ignore", **info}
        event_id = event_id or _id("inst")
        initiator = _text(process_path or path, 1024)
        name = _basename(initiator)

        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            now = _now()
            base = {
                "id": event_id, "ts": now, "time": _iso(now), "path": path,
                "initiator": initiator, "initiator_name": name, "name": info["name"],
                "kind": info["kind"], "silent": info["silent"],
                "silent_args": info["silent_args"], "uac_requested": bool(uac_requested),
                "cmdline": _text(cmdline, 2048),
                "source": str(source), "sha256": _text(sha256, 128),
                "signature": _text(signature, 256), "publisher": _text(publisher, 256),
                "status": "pending", "user_rule": False, "uac_inherited": False,
                "decision": "", "detail": "",
            }
            if not data.get("enabled", True):
                base.update(decision="allow_audit", status="auto", detail="软件安装拦截已关闭")
                self._append(data, base)
                return {"ok": True, **base}
            wl = self._whitelist_match(data, initiator, base["sha256"], base["signature"],
                                       base["publisher"], name)
            if wl is not None:
                base.update(decision="allow_audit", status="auto", user_rule=True,
                            detail=f"发起程序白名单命中（{wl.get('kind')}: {wl.get('value')}）")
                self._append(data, base)
                return {"ok": True, **base}
            if data.get("uac_inherit", True):
                # 同一发起程序的本次批准会话继承；也支持按安装包路径继承（同一安装包后续子安装）。
                grant = self._uac_grant_active(data, f"proc:{os.path.normcase(initiator)}") \
                    or self._uac_grant_active(data, f"pkg:{os.path.normcase(path)}")
                if grant is not None:
                    base.update(decision="allow_audit", status="auto", uac_inherited=True,
                                detail="UAC 继承：同一次安装会话后续提权仅审计")
                    self._append(data, base)
                    return {"ok": True, **base}
            silent_note = (f"（静默参数：{' '.join(info['silent_args'])}）"
                           if info.get("silent_args") else "")
            if data.get("notify_only", False):
                base.update(decision="notify", status="auto",
                            detail=f"仅提示模式：记录并提示，不阻断安装{silent_note}")
                self._append(data, base)
                return {"ok": True, **base}
            base.update(decision="ask", status="pending",
                        detail=f"发现软件安装行为，等待用户确认（30 秒超时默认不安装）{silent_note}")
            self._append(data, base)
            return {"ok": True, **base}

        return self.mutate(_apply)

    def _append(self, data: dict[str, Any], event: dict[str, Any]) -> None:
        rows = data.setdefault("events", [])
        rows.append(event)
        if len(rows) > self._max_events:
            del rows[:-self._max_events]

    def pending(self) -> list[dict[str, Any]]:
        return [e for e in self.get("events", []) if e.get("status") == "pending"]

    def decide(self, event_id: str, allow: bool, *, remember_uac: bool = False,
               delete_installer: bool | None = None,
               deleter: Callable[[str], Any] | None = None) -> dict[str, Any]:
        """用户对安装事件的最终决定；拒绝时可按设置删除安装包。"""
        delete_requested = False
        path_to_delete = ""
        deleted = False
        delete_error = ""

        def _apply(data: dict[str, Any]) -> dict[str, Any] | None:
            nonlocal delete_requested, path_to_delete, deleted, delete_error
            row = next((e for e in data.get("events", []) if e.get("id") == str(event_id)), None)
            if row is None:
                return None
            if row.get("status") != "pending":
                return {"ok": False, "error": "该安装事件已处理", "event": row}
            now = _now()
            should_delete = bool(data.get("delete_installer_on_reject", False)) \
                if delete_installer is None else bool(delete_installer)
            if allow:
                row.update(status="allowed", decision="allow_audit", decided_at=now,
                           user_rule=True, detail="用户允许本次安装")
                if remember_uac and data.get("uac_inherit", True):
                    # 清理同 key 旧项后写入默认 8 小时继承授权（单次安装通常远短于此）。
                    key_proc = f"proc:{os.path.normcase(str(row.get('initiator') or ''))}"
                    key_pkg = f"pkg:{os.path.normcase(str(row.get('path') or ''))}"
                    data["uac_grants"] = [
                        g for g in data.get("uac_grants", [])
                        if g.get("key") not in (key_proc, key_pkg)
                    ]
                    data.setdefault("uac_grants", []).extend([
                        {"key": key_proc, "expires_at": now + 8 * 3600, "created_at": now},
                        {"key": key_pkg, "expires_at": now + 8 * 3600, "created_at": now},
                    ])
                    row["uac_inherited_for"] = 8 * 3600
            else:
                row.update(status="rejected", decision="block", decided_at=now,
                           detail="用户拒绝本次安装")
                if should_delete:
                    delete_requested = True
                    path_to_delete = str(row.get("path") or "")
            return {"ok": True, "event": row, "delete_requested": delete_requested,
                    "installer_path": path_to_delete}

        result = self.mutate(_apply)
        if result is None:
            return {"ok": False, "error": "未找到该安装事件"}
        if not result.get("ok"):
            return result
        if delete_requested and path_to_delete and os.path.isfile(path_to_delete):
            try:
                if deleter is not None:
                    deleter(path_to_delete)
                else:
                    os.remove(path_to_delete)
                deleted = True
            except Exception as exc:  # noqa: BLE001
                delete_error = f"{type(exc).__name__}: {exc}"
        result["installer_deleted"] = deleted
        result["delete_error"] = delete_error
        return result

    # ------------------------------------------------------------ 捆绑拓扑图
    def record_install_action(self, root_process: str, child_process: str,
                              action_type: str, target: str = "",
                              *, timestamp: float | None = None,
                              root_path: str = "", child_path: str = "") -> dict[str, Any]:
        """记录安装拓扑：主程序 -> 捆绑程序 -> 注册表/磁盘/服务/计划任务/DLL 注入等行为。"""
        root_process = _text(root_process, 256)
        child_process = _text(child_process, 256)
        action_type = _text(action_type, 64) or "unknown"
        if not root_process or not child_process:
            return {"ok": False, "error": "主程序与子程序名称不能为空"}
        ts = float(timestamp if timestamp is not None else _now())
        allowed_actions = {
            "registry_write", "disk_write", "file_modify", "dll_inject",
            "scheduled_task", "startup_create", "service_create", "process_create",
            "network", "other",
        }
        if action_type not in allowed_actions:
            action_type = "other"

        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            graphs = data.setdefault("topologies", {})
            graph = graphs.get(root_process)
            if not isinstance(graph, dict):
                graph = {"root": root_process, "root_path": _text(root_path, 1024),
                         "children": {}, "actions": [], "created_at": _iso(ts)}
                graphs[root_process] = graph
            kids = graph.setdefault("children", {})
            if child_process not in kids:
                kids[child_process] = {
                    "name": child_process, "path": _text(child_path, 1024),
                    "first_seen": _iso(ts), "actions": 0,
                }
            kids[child_process]["actions"] = int(kids[child_process].get("actions") or 0) + 1
            action = {
                "id": _id("topoact"), "ts": ts, "time": _iso(ts),
                "root": root_process, "child": child_process,
                "action": action_type, "target": _text(target, 1024),
            }
            actions = graph.setdefault("actions", [])
            actions.append(action)
            if len(actions) > 1000:
                del actions[:-1000]
            return {"ok": True, "root": root_process, "action": action,
                    "child_actions": kids[child_process]["actions"]}
        return self.mutate(_apply)

    def topology(self, root_process: str | None = None) -> dict[str, Any]:
        graphs = self.get("topologies", {})
        if root_process:
            graph = graphs.get(str(root_process))
            return {"ok": bool(graph), "graph": self._graph_view(graph) if graph else None}
        return {"ok": True, "graphs": [self._graph_view(g) for g in graphs.values()][:50],
                "count": len(graphs)}

    @staticmethod
    def _graph_view(graph: dict[str, Any] | None) -> dict[str, Any] | None:
        if not isinstance(graph, dict):
            return None
        actions = graph.get("actions") or []
        nodes = [{
            "id": graph.get("root"), "role": "root", "path": graph.get("root_path", ""),
            "actions": 0, "first_seen": graph.get("created_at", ""),
        }]
        edges: list[dict[str, Any]] = []
        for name, row in (graph.get("children") or {}).items():
            nodes.append({
                "id": name, "role": "bundle", "path": row.get("path", ""),
                "actions": int(row.get("actions") or 0),
                "first_seen": row.get("first_seen", ""),
            })
            edges.append({"from": graph.get("root"), "to": name, "type": "installs"})
            for act in actions:
                if act.get("child") == name:
                    edges.append({
                        "from": name, "to": act.get("target", ""),
                        "type": act.get("action", "other"), "timestamp": act.get("ts"),
                        "time": act.get("time", ""),
                    })
        return {"root": graph.get("root"), "nodes": nodes, "edges": edges,
                "action_count": len(actions)}

    def status_locked(self, data: dict[str, Any]) -> dict[str, Any]:
        events = data.get("events") or []
        return {
            "ok": True,
            "enabled": bool(data.get("enabled", True)),
            "notify_only": bool(data.get("notify_only", False)),
            "uac_inherit": bool(data.get("uac_inherit", True)),
            "delete_installer_on_reject": bool(data.get("delete_installer_on_reject", False)),
            "whitelist": data.get("whitelist") or [],
            "pending": [e for e in events if e.get("status") == "pending"],
            "events": events[-100:],
            "uac_grants": [g for g in data.get("uac_grants", []) if float(g.get("expires_at") or 0) > _now()],
            "topology_count": len(data.get("topologies") or {}),
        }

    def status(self) -> dict[str, Any]:
        return self.mutate(lambda data: self.status_locked(data))


# =========================================================================
# 驱动控制与首次加载未知签名驱动
# =========================================================================

class DriverControl(_JsonState):
    def __init__(self, path: Path | str) -> None:
        super().__init__(Path(path), {
            "enabled": False,
            "first_load_audit": True,
            "unknown_action": "notify",
            "rules": [],
            "exceptions": [],
            "first_loads": {},
            "events": [],
        }, max_events=300)

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            if "enabled" in patch:
                data["enabled"] = bool(patch["enabled"])
            if "first_load_audit" in patch:
                data["first_load_audit"] = bool(patch["first_load_audit"])
            if "unknown_action" in patch:
                action = str(patch["unknown_action"]).lower()
                if action not in ("notify", "allow", "block", "ask"):
                    raise ValueError("unknown_action 只能是 notify/allow/block/ask")
                data["unknown_action"] = action
            return self._status(data)
        try:
            return self.mutate(_apply)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    def add_exception(self, value: str, *, match_type: str = "path",
                      version_op: str = "", version: str = "", note: str = "") -> dict[str, Any]:
        raw = _text(value, 512).strip()
        match_type = str(match_type or "path").lower()
        if not raw:
            return {"ok": False, "error": "例外内容不能为空"}
        if match_type not in ("path", "signature", "publisher", "hash"):
            return {"ok": False, "error": "例外类型只能是 path/signature/publisher/hash"}
        try:
            if version_op or version:
                version_matches("0.0.0.0", version_op or "=", version)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        row = {"id": _id("drex"), "match_type": match_type, "value": raw,
               "version_op": version_op or "", "version": version or "",
               "note": _text(note, 200), "enabled": True, "created_at": _iso()}

        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("exceptions", [])
            if len(rows) >= 500:
                return {"ok": False, "error": "例外列表已达上限 500"}
            rows.append(row)
            return {"ok": True, "item": row, "count": len(rows)}
        return self.mutate(_apply)

    def update_exception(self, exception_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        try:
            if "version_op" in patch or "version" in patch:
                version_matches("0.0.0.0",
                                str(patch.get("version_op", "=") or "="),
                                str(patch.get("version", "0.0.0.0") or "0.0.0.0"))
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            row = next((r for r in data.get("exceptions", []) if r.get("id") == str(exception_id)), None)
            if row is None:
                return {"ok": False, "error": "未找到该例外"}
            for key in ("value", "version_op", "version", "note"):
                if key in patch:
                    row[key] = _text(patch[key], 512)
            if "match_type" in patch and str(patch["match_type"]) in ("path", "signature", "publisher", "hash"):
                row["match_type"] = str(patch["match_type"])
            if "enabled" in patch:
                row["enabled"] = bool(patch["enabled"])
            return {"ok": True, "item": row}
        return self.mutate(_apply)

    def remove_exception(self, exception_id: str) -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("exceptions", [])
            kept = [r for r in rows if r.get("id") != str(exception_id)]
            data["exceptions"] = kept
            return {"ok": len(kept) != len(rows), "count": len(kept)}
        return self.mutate(_apply)

    def add_rule(self, initiator: str, driver: str, action: str = "ask", *,
                 note: str = "", version_op: str = "", version: str = "") -> dict[str, Any]:
        initiator = _text(initiator, 512).strip() or "*"
        driver = _text(driver, 512).strip()
        action = str(action or "ask").lower()
        if not driver:
            return {"ok": False, "error": "驱动匹配内容不能为空"}
        if action not in ("allow", "ask", "block", "notify"):
            return {"ok": False, "error": "动作只能是 allow/ask/block/notify"}
        try:
            version_matches("0.0.0.0", version_op or "=", version or "0.0.0.0")
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        row = {"id": _id("drrule"), "initiator": initiator, "driver": driver,
               "action": action, "note": _text(note, 200),
               "version_op": version_op or "", "version": version or "",
               "enabled": True, "created_at": _iso()}

        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("rules", [])
            if len(rows) >= 500:
                return {"ok": False, "error": "驱动控制规则已达上限 500"}
            rows.append(row)
            return {"ok": True, "item": row, "count": len(rows)}
        return self.mutate(_apply)

    def remove_rule(self, rule_id: str) -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("rules", [])
            kept = [r for r in rows if r.get("id") != str(rule_id)]
            data["rules"] = kept
            return {"ok": len(kept) != len(rows), "count": len(kept)}
        return self.mutate(_apply)

    @staticmethod
    def _exception_matches(row: dict[str, Any], driver_path: str, version: str,
                           signature: str, publisher: str, sha256: str) -> bool:
        if not row.get("enabled", True):
            return False
        kind = row.get("match_type")
        value = str(row.get("value") or "").strip()
        hit = False
        if kind == "path":
            hit = _match_glob(value, driver_path, path=True) or \
                _basename(value).casefold() == _basename(driver_path).casefold()
        elif kind == "signature":
            hit = bool(signature) and value.casefold() in signature.casefold()
        elif kind == "publisher":
            hit = bool(publisher) and value.casefold() in publisher.casefold()
        elif kind == "hash":
            hit = bool(sha256) and value.casefold() == sha256.casefold()
        if not hit:
            return False
        try:
            return version_matches(version, str(row.get("version_op") or ""),
                                   str(row.get("version") or ""))
        except ValueError:
            return False

    @staticmethod
    def _rule_matches(row: dict[str, Any], initiator: str, driver_path: str, version: str,
                      signature: str, publisher: str, sha256: str) -> bool:
        if not row.get("enabled", True):
            return False
        if not _match_glob(str(row.get("initiator") or "*"), initiator, path=True):
            return False
        target = str(row.get("driver") or "")
        hit = (
            _match_glob(target, driver_path, path=True)
            or (bool(publisher) and target.casefold() in publisher.casefold())
            or (bool(signature) and target.casefold() in signature.casefold())
            or (bool(sha256) and target.casefold() == sha256.casefold())
        )
        if not hit:
            return False
        try:
            return version_matches(version, str(row.get("version_op") or ""),
                                   str(row.get("version") or ""))
        except ValueError:
            return False

    def evaluate(self, driver_path: str, *, initiator: str = "", version: str = "",
                 signature: str = "", publisher: str = "", sha256: str = "",
                 signature_valid: bool | None = None,
                 whql: bool = False, known: bool | None = None,
                 now: float | None = None) -> dict[str, Any]:
        """驱动加载裁决。WHQL/Windows Update 基础硬件驱动直接忽略。"""
        driver_path = _text(driver_path, 1024)
        initiator = _text(initiator, 1024)
        version = _text(version, 64)
        signature = _text(signature, 256)
        publisher = _text(publisher, 256)
        sha256 = str(sha256 or "").lower()
        if not driver_path:
            return {"ok": False, "error": "缺少驱动路径"}
        if not sha256 and os.path.isfile(driver_path):
            try:
                with open(driver_path, "rb") as handle:
                    sha256 = hashlib.sha256(handle.read(32 * 1024 * 1024)).hexdigest()
            except OSError:
                sha256 = ""
        if whql or (publisher and "microsoft windows hardware compatibility" in publisher.casefold()):
            return {"ok": True, "decision": "ignore", "reason": "whql", "driver_path": driver_path}
        ts = float(now if now is not None else _now())
        key = sha256 or os.path.normcase(driver_path) or _basename(driver_path).casefold()

        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            first_loads = data.setdefault("first_loads", {})
            prior = first_loads.get(key)
            is_known = bool(prior) if known is None else bool(known)
            base = {
                "id": _id("drv"), "ts": ts, "time": _iso(ts), "driver_path": driver_path,
                "driver_name": _basename(driver_path), "initiator": initiator,
                "version": version, "signature": signature, "publisher": publisher,
                "sha256": sha256, "first_load": False, "decision": "allow",
                "reason": "", "ask": False, "block": False, "formal_rule": False,
            }
            if not data.get("enabled", False):
                # 违规驱动拦截未开启时仍可记录首次加载（若开启审计）。
                if data.get("first_load_audit", True) and not is_known:
                    base.update(first_load=True, reason="first_load_unknown",
                                detail="首次加载未知驱动已记录（驱动控制未启用）")
                    self._remember_load(data, key, base, ts)
                    self._append(data, {**base, "decision": "audit"})
                    return {"ok": True, **base, "decision": "audit"}
                return {"ok": True, **base}
            for row in data.get("exceptions", []):
                if self._exception_matches(row, driver_path, version, signature, publisher, sha256):
                    base.update(decision="allow", reason="exception", formal_rule=True,
                                detail=f"例外列表命中（{row.get('match_type')}: {row.get('value')}）")
                    self._append(data, base)
                    return {"ok": True, **base}
            for row in data.get("rules", []):
                if self._rule_matches(row, initiator, driver_path, version, signature, publisher, sha256):
                    act = str(row.get("action") or "ask")
                    base.update(decision=act, reason="custom_rule", formal_rule=True,
                                rule_id=row.get("id"),
                                detail=f"自定义驱动规则「{row.get('note') or row.get('id')}」")
                    if act == "block":
                        base["block"] = True
                    elif act == "ask":
                        base["ask"] = True
                    self._append(data, base)
                    return {"ok": True, **base}
            if not is_known and data.get("first_load_audit", True):
                action = str(data.get("unknown_action") or "notify")
                base.update(first_load=True, reason="first_load_unknown", decision=action,
                            detail="首次加载未知签名驱动，已记录并提示")
                if action == "block":
                    base["block"] = True
                elif action == "ask":
                    base["ask"] = True
                self._remember_load(data, key, base, ts)
                self._append(data, base)
                return {"ok": True, **base}
            if signature_valid is False:
                base.update(decision="notify", reason="invalid_signature", detail="驱动数字签名无效")
            else:
                base.update(decision="allow", reason="known_driver" if is_known else "default_allow")
            self._append(data, base)
            return {"ok": True, **base}

        return self.mutate(_apply)

    def _remember_load(self, data: dict[str, Any], key: str, base: dict[str, Any], ts: float) -> None:
        rows = data.setdefault("first_loads", {})
        if key in rows:
            rows[key]["count"] = int(rows[key].get("count") or 1) + 1
            rows[key]["last_seen"] = ts
        else:
            rows[key] = {
                "key": key, "driver_path": base["driver_path"],
                "driver_name": base["driver_name"], "version": base["version"],
                "publisher": base["publisher"], "sha256": base["sha256"],
                "initiator": base["initiator"], "first_seen": ts,
                "first_seen_text": _iso(ts), "count": 1, "last_seen": ts,
                "acknowledged": False,
            }
        # 控制表大小
        if len(rows) > 5000:
            oldest = sorted(rows.items(), key=lambda kv: float(kv[1].get("last_seen") or 0))
            for k, _ in oldest[:len(rows) - 5000]:
                rows.pop(k, None)

    def _append(self, data: dict[str, Any], event: dict[str, Any]) -> None:
        rows = data.setdefault("events", [])
        rows.append(event)
        if len(rows) > self._max_events:
            del rows[:-self._max_events]

    def acknowledge_first_load(self, key: str) -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            row = (data.get("first_loads") or {}).get(str(key))
            if row is None:
                return {"ok": False, "error": "未找到首次加载记录"}
            row["acknowledged"] = True
            row["acknowledged_at"] = _iso()
            return {"ok": True, "item": row}
        return self.mutate(_apply)

    def _status(self, data: dict[str, Any]) -> dict[str, Any]:
        loads = list((data.get("first_loads") or {}).values())
        return {
            "ok": True,
            "enabled": bool(data.get("enabled", False)),
            "first_load_audit": bool(data.get("first_load_audit", True)),
            "unknown_action": str(data.get("unknown_action") or "notify"),
            "rules": data.get("rules") or [],
            "exceptions": data.get("exceptions") or [],
            "first_loads": loads[-100:],
            "first_load_count": len(loads),
            "unacknowledged": sum(1 for x in loads if not x.get("acknowledged")),
            "events": (data.get("events") or [])[-100:],
        }

    def status(self) -> dict[str, Any]:
        return self.mutate(lambda data: self._status(data))


# =========================================================================
# 程序执行控制：临时规则真实消费 + 自定义规则/备注/搜索
# =========================================================================

class ExecutionControl(_JsonState):
    def __init__(self, path: Path | str, unlocker: Any = None) -> None:
        super().__init__(Path(path), {"rules": [], "events": []}, max_events=300)
        self._unlocker = unlocker

    def set_unlocker(self, unlocker: Any) -> None:
        self._unlocker = unlocker

    def add_rule(self, name: str, match_type: str, pattern: str, action: str = "block",
                 *, note: str = "") -> dict[str, Any]:
        name = _text(name, 120).strip()
        pattern = _text(pattern, 1024).strip()
        action = str(action or "block").lower()
        if not name or not pattern:
            return {"ok": False, "error": "规则名称和匹配内容不能为空"}
        if match_type not in ("path", "name", "sha256", "signature"):
            return {"ok": False, "error": "匹配类型只能是 path/name/sha256/signature"}
        if action not in ("allow", "block", "audit"):
            return {"ok": False, "error": "动作只能是 allow/block/audit"}
        if match_type == "sha256":
            pattern = pattern.lower()
            if not re.fullmatch(r"[0-9a-f]{64}", pattern):
                return {"ok": False, "error": "SHA-256 需要 64 位十六进制"}
        row = {"id": _id("exec"), "name": name, "match_type": match_type,
               "pattern": pattern, "action": action, "note": _text(note, 300),
               "enabled": True, "created_at": _iso(), "hits": 0}

        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("rules", [])
            if len(rows) >= 1000:
                return {"ok": False, "error": "执行控制规则已达上限 1000"}
            rows.append(dict(row))
            return {"ok": True, "item": dict(row), "count": len(rows)}
        return self.mutate(_apply)

    def update_rule(self, rule_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            row = next((r for r in data.get("rules", []) if r.get("id") == str(rule_id)), None)
            if row is None:
                return {"ok": False, "error": "未找到该执行控制规则"}
            if "name" in patch:
                name = _text(patch["name"], 120).strip()
                if not name:
                    return {"ok": False, "error": "规则名称不能为空"}
                row["name"] = name
            if "pattern" in patch:
                pattern = _text(patch["pattern"], 1024).strip()
                if not pattern:
                    return {"ok": False, "error": "匹配内容不能为空"}
                row["pattern"] = pattern
            if "match_type" in patch:
                match_type = str(patch.get("match_type") or "").lower()
                if match_type not in ("path", "name", "sha256", "signature"):
                    return {"ok": False, "error": "匹配类型只能是 path/name/sha256/signature"}
                row["match_type"] = match_type
            if row.get("match_type") == "sha256":
                digest = str(row.get("pattern") or "").lower()
                if not re.fullmatch(r"[0-9a-f]{64}", digest):
                    return {"ok": False, "error": "SHA-256 需要 64 位十六进制"}
                row["pattern"] = digest
            if "note" in patch:
                row["note"] = _text(patch["note"], 300)
            if "action" in patch:
                if patch["action"] not in ("allow", "block", "audit"):
                    return {"ok": False, "error": "动作只能是 allow/block/audit"}
                row["action"] = patch["action"]
            if "enabled" in patch:
                row["enabled"] = bool(patch["enabled"])
            row["updated_at"] = _iso()
            return {"ok": True, "item": dict(row)}
        return self.mutate(_apply)

    def remove_rule(self, rule_id: str) -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("rules", [])
            kept = [r for r in rows if r.get("id") != str(rule_id)]
            data["rules"] = kept
            return {"ok": len(kept) != len(rows), "count": len(kept)}
        return self.mutate(_apply)

    def search(self, query: str = "") -> list[dict[str, Any]]:
        q = str(query or "").strip().casefold()
        rows = self.get("rules", [])
        if not q:
            return rows
        return [r for r in rows if q in json.dumps(r, ensure_ascii=False).casefold()]

    def evaluate(self, process_path: str, *, name: str = "", sha256: str = "",
                 signature: str = "") -> dict[str, Any]:
        path = _text(process_path, 1024)
        proc_name = _text(name or _basename(path), 256)
        sha = str(sha256 or "").lower()
        # 1) 文件解除占用后的 30 秒临时规则：真实读取共享状态。
        if self._unlocker is not None:
            try:
                temp = self._unlocker.is_temp_blocked(path)
            except Exception:  # noqa: BLE001
                temp = None
            if temp is not None:
                return {
                    "ok": True, "action": "block", "matched": True, "temporary": True,
                    "rule": {"id": temp.get("id"), "name": "文件解除占用临时执行控制",
                             "type": "program_execution_control"},
                    "reason": "temp_unlocker", "remaining_s": temp.get("remaining_s"),
                    "temp": temp, "detail": "解除占用后 30 秒临时程序执行控制",
                }
        # 2) 自定义规则：按顺序第一条命中生效。
        for row in self.get("rules", []):
            if not row.get("enabled", True):
                continue
            kind = row.get("match_type")
            pattern = str(row.get("pattern") or "")
            hit = False
            if kind == "path":
                hit = _match_glob(pattern, path, path=True)
            elif kind == "name":
                hit = _match_glob(pattern, proc_name) or _match_glob(pattern, _basename(path))
            elif kind == "sha256":
                hit = bool(sha) and pattern.casefold() == sha
            elif kind == "signature":
                hit = bool(signature) and pattern.casefold() in signature.casefold()
            if hit:
                return {
                    "ok": True, "action": row.get("action", "block"), "matched": True,
                    "temporary": False, "rule": dict(row), "reason": "custom_rule",
                    "detail": f"执行控制规则「{row.get('name')}」", "remaining_s": None,
                }
        return {"ok": True, "action": "none", "matched": False, "temporary": False,
                "rule": None, "reason": "", "detail": ""}

    def status(self) -> dict[str, Any]:
        temp = []
        if self._unlocker is not None:
            try:
                temp = self._unlocker.temp_rules()
            except Exception:  # noqa: BLE001
                temp = []
        rows = self.get("rules", [])
        return {"ok": True, "rules": rows, "count": len(rows), "temp_rules": temp,
                "events": self.get("events", [])[-100:]}


# =========================================================================
# 敏感数据访问：Cookies / 聊天缓存 / 屏幕 / 内部录音 / 剪贴板 / 位置
# =========================================================================

class SensitiveDataGuard(_JsonState):
    def __init__(self, path: Path | str) -> None:
        super().__init__(Path(path), {
            "enabled": True,
            "modes": dict(DEFAULT_SENSITIVE_MODES),
            "rules": [],
            "events": [],
        }, max_events=300)

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            return {"ok": False, "error": "配置必须是对象"}

        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            if "enabled" in patch:
                data["enabled"] = bool(patch["enabled"])
            modes = data.setdefault("modes", dict(DEFAULT_SENSITIVE_MODES))
            for key, value in (patch.get("modes") or {}).items():
                if key in DEFAULT_SENSITIVE_MODES and str(value) in VALID_MODES:
                    modes[key] = str(value)
            for key in DEFAULT_SENSITIVE_MODES:
                if key in patch and str(patch[key]) in VALID_MODES:
                    modes[key] = str(patch[key])
            return self._status(data)
        return self.mutate(_apply)

    def add_rule(self, kind: str, process: str, action: str, *, note: str = "") -> dict[str, Any]:
        kind = str(kind or "").strip().lower()
        if kind not in DEFAULT_SENSITIVE_MODES:
            return {"ok": False, "error": f"不支持的敏感类型: {kind}"}
        action = str(action or "").lower()
        if action not in VALID_MODES:
            return {"ok": False, "error": "动作只能是 allow/ask/block/notify"}
        process = _text(process or "*", 512).strip() or "*"
        row = {"id": _id("sens"), "kind": kind, "process": process, "action": action,
               "note": _text(note, 200), "enabled": True, "created_at": _iso()}

        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("rules", [])
            rows.append(row)
            return {"ok": True, "item": row, "count": len(rows)}
        return self.mutate(_apply)

    def remove_rule(self, rule_id: str) -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            rows = data.setdefault("rules", [])
            kept = [r for r in rows if r.get("id") != str(rule_id)]
            data["rules"] = kept
            return {"ok": len(kept) != len(rows), "count": len(kept)}
        return self.mutate(_apply)

    def check(self, kind: str, process_path: str, *, signed: bool = True,
              is_system: bool = False, self_access: bool = False,
              target_browser: str = "") -> dict[str, Any]:
        kind = str(kind or "").strip().lower()
        if kind not in DEFAULT_SENSITIVE_MODES:
            return {"ok": False, "error": f"不支持的敏感类型: {kind}", "action": "block"}
        proc = _text(process_path, 1024)
        pname = _basename(proc).casefold()
        ts = _now()
        result: dict[str, Any] = {
            "ok": True, "kind": kind, "process": proc, "process_name": pname,
            "action": "allow", "require_prompt": False, "reason": "", "ts": ts,
        }
        if is_system:
            result.update(action="allow", reason="system_process")
        elif kind == "cookies" and self_access and pname in BROWSER_PROCESSES:
            result.update(action="allow", reason="browser_self_access")
        elif kind == "cookies" and signed and pname in BROWSER_PROCESSES and (
                not target_browser or target_browser.casefold() == pname):
            result.update(action="allow", reason="browser_self_access")
        else:
            snap = self.snapshot()
            if not snap.get("enabled", True):
                result.update(action="allow", reason="disabled")
            else:
                rule = None
                for row in snap.get("rules", []):
                    if not row.get("enabled", True) or row.get("kind") != kind:
                        continue
                    pat = str(row.get("process") or "*")
                    if _match_glob(pat, proc, path=True) or _match_glob(pat, pname):
                        rule = row
                        break
                if rule is not None:
                    act = rule.get("action", "ask")
                    result.update(action=act, reason="custom_rule",
                                  rule_id=rule.get("id"), require_prompt=(act == "ask"))
                else:
                    # 非浏览器程序访问 cookies / 聊天缓存默认询问；
                    # 无有效签名的非系统程序请求屏幕/内录音/剪贴板默认询问。
                    default = str((snap.get("modes") or {}).get(kind, "ask"))
                    if kind in ("cookies", "chat_data") and pname in BROWSER_PROCESSES \
                            and not self_access:
                        # 其他浏览器读取本浏览器 cookies 属于跨浏览器访问，默认询问。
                        default = "ask"
                    if kind in SCREENSHOT_AUDIO_KINDS and not signed:
                        default = str((snap.get("modes") or {}).get(kind, "ask"))
                    result.update(action=default, reason="default_policy",
                                  require_prompt=(default == "ask"))
        event = {**result, "time": _iso(ts)}
        self.append_event(event)
        return result

    @staticmethod
    def _status(data: dict[str, Any]) -> dict[str, Any]:
        return {
            "ok": True, "enabled": bool(data.get("enabled", True)),
            "modes": dict(data.get("modes") or DEFAULT_SENSITIVE_MODES),
            "rules": data.get("rules") or [],
            "events": (data.get("events") or [])[-60:],
        }

    def status(self) -> dict[str, Any]:
        return self.mutate(lambda data: self._status(data))


# =========================================================================
# 零信任勒索防护 + 隔离区外部访问检测
# =========================================================================

class ZeroTrustRansomGuard(_JsonState):
    def __init__(self, path: Path | str) -> None:
        super().__init__(Path(path), {
            "enabled": True,
            "mode": "ask",
            "extensions": list(DEFAULT_PROTECTED_EXTENSIONS),
            "trusted_signatures": sorted(DEFAULT_TRUSTED_SIGNATURES),
            "events": [],
        }, max_events=300)

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            if "enabled" in patch:
                data["enabled"] = bool(patch["enabled"])
            if "mode" in patch:
                mode = str(patch["mode"]).lower()
                if mode not in ("ask", "block", "notify", "allow"):
                    raise ValueError("mode 只能是 ask/block/notify/allow")
                data["mode"] = mode
            if "extensions" in patch and isinstance(patch["extensions"], list):
                exts = []
                for ext in patch["extensions"]:
                    cleaned = str(ext or "").strip().lstrip(".").lower()
                    if cleaned and re.fullmatch(r"[a-z0-9_+-]{1,16}", cleaned):
                        exts.append(cleaned)
                data["extensions"] = sorted(set(exts)) or list(DEFAULT_PROTECTED_EXTENSIONS)
            if "trusted_signatures" in patch and isinstance(patch["trusted_signatures"], list):
                data["trusted_signatures"] = [str(s).strip().casefold() for s in patch["trusted_signatures"] if str(s).strip()]
            return self._status(data)
        try:
            return self.mutate(_apply)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    def check(self, process_path: str, target_path: str, *, signed: bool = False,
              publisher: str = "", signature: str = "") -> dict[str, Any]:
        target = _text(target_path, 1024)
        ext = Path(target).suffix.casefold().lstrip(".")
        proc = _text(process_path, 1024)
        snap = self.snapshot()
        exts = {str(e).casefold() for e in snap.get("extensions", [])}
        result = {
            "ok": True, "protected": False, "action": "allow", "reason": "",
            "extension": ext, "process": proc, "target": target, "require_prompt": False,
            "ts": _now(),
        }
        if not snap.get("enabled", True) or ext not in exts:
            return result
        result["protected"] = True
        trusted_sigs = {str(s).casefold() for s in snap.get("trusted_signatures", [])}
        signer = f"{publisher} {signature}".casefold()
        trusted_signer = any(sig and sig in signer for sig in trusted_sigs)
        if signed and trusted_signer:
            result.update(action="allow", reason="trusted_signer")
        elif signed:
            result.update(action="allow", reason="signed_process")
        else:
            mode = str(snap.get("mode") or "ask")
            result.update(action=mode, reason="unsigned_write",
                          require_prompt=(mode == "ask"),
                          detail="无有效签名的程序修改关键扩展名文件")
        event = {**result, "time": _iso(result["ts"])}
        self.append_event(event)
        return result

    def check_quarantine_access(self, process_path: str, target_path: str, *,
                                quarantine_root: str = "", action: str = "read",
                                copy_or_decrypt: bool = True) -> dict[str, Any]:
        """检测外部程序试图拷贝/解密隔离区文件。DreamAV 自身进程通过 trusted 标记放行。"""
        proc = _text(process_path, 1024)
        target = _text(target_path, 1024)
        root = os.path.normcase(os.path.abspath(quarantine_root)) if quarantine_root else ""
        norm_target = os.path.normcase(os.path.abspath(target)) if target else ""
        inside = bool(root and norm_target and (norm_target == root or norm_target.startswith(root + os.sep)))
        own = _basename(proc).casefold() in {
            "python.exe", "pythonw.exe", "dreamav.exe", "dreamav.gui.exe", "dreamav.webhost.exe"}
        result = {
            "ok": True, "suspicious": bool(inside and not own and copy_or_decrypt),
            "inside_quarantine": inside, "action": "block" if (inside and not own and copy_or_decrypt) else "allow",
            "rule": "quarantine_external_access", "process": proc, "target": target,
            "operation": str(action), "ts": _now(),
        }
        if result["suspicious"]:
            self.append_event({**result, "time": _iso(result["ts"]),
                               "detail": "外部程序试图访问/复制/解密隔离区文件"})
        return result

    @staticmethod
    def _status(data: dict[str, Any]) -> dict[str, Any]:
        return {
            "ok": True, "enabled": bool(data.get("enabled", True)),
            "mode": str(data.get("mode") or "ask"),
            "extensions": list(data.get("extensions") or DEFAULT_PROTECTED_EXTENSIONS),
            "trusted_signatures": list(data.get("trusted_signatures") or []),
            "events": (data.get("events") or [])[-80:],
        }

    def status(self) -> dict[str, Any]:
        return self.mutate(lambda data: self._status(data))


# =========================================================================
# 日志智能：检索、取消自动拦截、重复联网日志压缩、系统事件记录
# =========================================================================

class LogIntelligence:
    def __init__(self, path: Path | str | None = None, *,
                 max_events: int = 5000,
                 block_callback: Callable[[str, bool], Any] | None = None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.RLock()
        self._events: deque[dict[str, Any]] = deque(maxlen=max_events)
        self._blocked: dict[str, dict[str, Any]] = {}
        self._rules: list[dict[str, Any]] = []
        self._block_callback = block_callback
        self._seq = 0
        raw = _read_json(self.path, {}) if self.path else {}
        if isinstance(raw, dict):
            for row in raw.get("events") or []:
                if isinstance(row, dict) and len(self._events) < max_events:
                    self._events.append(row)
            self._seq = int(raw.get("seq") or 0)
            self._blocked = {str(k): v for k, v in (raw.get("blocked") or {}).items()
                             if isinstance(v, dict)}
            self._rules = [r for r in (raw.get("rules") or []) if isinstance(r, dict)]

    def set_block_callback(self, callback: Callable[[str, bool], Any] | None) -> None:
        self._block_callback = callback

    def _save(self) -> None:
        if not self.path:
            return
        try:
            _atomic_json(self.path, {
                "seq": self._seq, "events": list(self._events)[-2000:],
                "blocked": self._blocked, "rules": self._rules,
            })
        except OSError:
            pass

    @staticmethod
    def _norm_event(event: dict[str, Any]) -> dict[str, Any]:
        address = _text(
            event.get("address") or event.get("ip") or event.get("remote") or
            event.get("remote_address") or "", 256)
        process = _text(event.get("process") or event.get("process_path") or
                        event.get("path") or event.get("image") or "", 1024)
        name = _text(event.get("process_name") or event.get("name") or _basename(process), 256)
        pid_raw = event.get("pid")
        try:
            pid = int(pid_raw) if pid_raw not in (None, "") else None
        except (TypeError, ValueError):
            pid = None
        return {
            "timestamp": float(event.get("timestamp") or event.get("ts") or _now()),
            "time": str(event.get("time") or "") or _iso(event.get("timestamp") or event.get("ts")),
            "kind": _text(event.get("kind") or event.get("category") or "other", 64),
            "action": _text(event.get("action") or "", 64),
            "path": _text(event.get("path") or "", 1024),
            "target": _text(event.get("target") or event.get("resource") or "", 1024),
            "process": process, "process_name": name, "pid": pid,
            "address": address,
            "port": event.get("port"),
            "detail": _text(event.get("detail") or "", 1024),
            "severity": _text(event.get("severity") or event.get("verdict") or "info", 32),
            "blocked": bool(event.get("blocked", False)),
            "source": _text(event.get("source") or "system", 64),
            "extra": {k: v for k, v in event.items()
                      if k in ("rule", "layer", "backend", "reason", "protocol")},
            "occurrences": int(event.get("occurrences") or 1),
        }

    def ingest(self, event: dict[str, Any]) -> dict[str, Any]:
        row = self._norm_event(event)
        with self._lock:
            self._seq += 1
            row["id"] = f"log_{self._seq}"
            # 网络重复日志当日智能合并（同应用 + 同地址 + 同动作 + 已拦截）
            if row["kind"] in ("network", "connection", "net") and row["blocked"]:
                for old in reversed(self._events):
                    if (old.get("kind") == row["kind"] and old.get("address") == row["address"]
                            and old.get("process_name") == row["process_name"]
                            and old.get("action") == row["action"]
                            and old.get("blocked") and
                            abs(float(old.get("timestamp") or 0) - row["timestamp"]) <= 86400):
                        old["occurrences"] = int(old.get("occurrences") or 1) + 1
                        old["last_ts"] = row["timestamp"]
                        old["last_time"] = row["time"]
                        self._save()
                        return dict(old)
            self._events.append(row)
            if row["address"] and row["blocked"] and row["kind"] in ("network", "connection", "net"):
                self._auto_block(row)
            self._save()
            return dict(row)

    def _auto_block(self, row: dict[str, Any]) -> None:
        addr = row["address"]
        if not addr or addr in self._blocked:
            return
        self._blocked[addr] = {
            "address": addr, "rule": "auto_block_from_log", "created_at": _now(),
            "created_text": _iso(), "last_event_id": row.get("id"),
            "process_name": row.get("process_name", ""),
            "note": "日志自动拦截规则（可在日志中取消）",
        }

    def record_lifecycle(self, event_type: str, reason: str = "", **extra: Any) -> dict[str, Any]:
        """记录本体启动/退出及异常原因、进程创建、驱动加载（非漏洞拦截仅审计）、防火墙修改。"""
        kinds = {
            "start": "system", "exit": "system", "exit_abnormal": "system",
            "process_create": "process", "driver_load": "driver",
            "firewall_change": "firewall",
        }
        event = {
            "kind": kinds.get(event_type, "other"), "action": event_type,
            "detail": _text(reason, 1024), "severity": "warning" if "abnormal" in event_type else "info",
            "source": "lifecycle", **extra,
        }
        return self.ingest(event)

    def search(self, query: str = "", *, app: str = "", pid: int | None = None,
               address: str = "", kind: str = "", limit: int = 200) -> dict[str, Any]:
        q = str(query or "").strip().casefold()
        app_q = str(app or "").strip().casefold()
        addr_q = str(address or "").strip().casefold()
        kind_q = str(kind or "").strip().casefold()
        try:
            want_pid = int(pid) if pid not in (None, "") else None
        except (TypeError, ValueError):
            want_pid = None
        out: list[dict[str, Any]] = []
        with self._lock:
            for row in reversed(self._events):
                if kind_q and str(row.get("kind") or "").casefold() != kind_q:
                    continue
                if app_q and app_q not in (
                        str(row.get("process_name") or "").casefold(),
                        str(row.get("process") or "").casefold()):
                    continue
                if want_pid is not None and row.get("pid") != want_pid:
                    continue
                if addr_q and addr_q not in str(row.get("address") or "").casefold():
                    continue
                if q:
                    hay = " ".join(str(row.get(k) or "") for k in (
                        "kind", "action", "path", "target", "process", "process_name",
                        "pid", "address", "detail", "rule")).casefold()
                    if q not in hay:
                        continue
                item = dict(row)
                rule = self._blocked.get(str(row.get("address") or ""))
                if rule:
                    item["auto_block_rule"] = dict(rule)
                out.append(item)
                if len(out) >= max(1, min(int(limit or 200), 1000)):
                    break
        return {"ok": True, "items": out, "count": len(out),
                "stats": self.stats()}

    def cancel_auto_block(self, *, event_id: str = "", address: str = "",
                          app: str = "", pid: int | None = None,
                          add_allow: bool = True) -> dict[str, Any]:
        """在日志检索结果中一次操作取消自动拦截规则，可同时写入放行记录。"""
        target_addr = str(address or "").strip()
        with self._lock:
            if not target_addr and event_id:
                row = next((r for r in self._events if r.get("id") == str(event_id)), None)
                if row:
                    target_addr = str(row.get("address") or "")
            if target_addr:
                removed = self._blocked.pop(target_addr, None)
            else:
                # 按应用/PID 批量取消，解决“手残党逐个点”的问题。
                removed_keys = []
                for addr, rule in list(self._blocked.items()):
                    last = next((r for r in reversed(self._events)
                                 if r.get("id") == rule.get("last_event_id")), None)
                    app_hit = bool(app) and last is not None and (
                        str(last.get("process_name") or "").casefold() == app.casefold())
                    pid_hit = pid is not None and last is not None and last.get("pid") == pid
                    if app_hit or pid_hit:
                        removed_keys.append(addr)
                removed = [self._blocked.pop(k, None) for k in removed_keys]
                target_addr = ",".join(removed_keys)
            if not removed:
                return {"ok": False, "error": "未找到对应的自动拦截项"}
            callback_error = ""
            if self._block_callback is not None and target_addr:
                try:
                    self._block_callback(target_addr, False)
                except Exception as exc:  # noqa: BLE001
                    callback_error = f"{type(exc).__name__}: {exc}"
            if add_allow:
                self._rules.append({
                    "id": _id("logallow"), "address": target_addr,
                    "app": _text(app, 256), "pid": pid, "note": "日志中取消自动拦截并放行",
                    "created_at": _iso(),
                })
            self._save()
        return {"ok": True, "removed": removed, "address": target_addr,
                "allow_added": bool(add_allow), "callback_error": callback_error}

    def clear_auto_block(self, address: str = "") -> dict[str, Any]:
        with self._lock:
            if address:
                removed = self._blocked.pop(str(address), None)
            else:
                removed = list(self._blocked.values())
                self._blocked.clear()
            self._save()
        return {"ok": True, "removed": removed}

    def blocked(self) -> dict[str, Any]:
        with self._lock:
            return {"ok": True, "items": [dict(v) for v in self._blocked.values()],
                    "count": len(self._blocked)}

    def compact_repeated(self) -> dict[str, Any]:
        """扫描历史重复联网拦截日志并合并（用于旧日志清理）。"""
        with self._lock:
            before = len(self._events)
            merged: list[dict[str, Any]] = []
            index: dict[tuple[Any, ...], dict[str, Any]] = {}
            for row in self._events:
                key = (row.get("kind"), row.get("action"), row.get("address"),
                       row.get("process_name"), row.get("pid"), row.get("blocked"),
                       str(row.get("timestamp") or "")[:10])
                if row.get("kind") in ("network", "connection", "net") and row.get("blocked") and key in index:
                    old = index[key]
                    old["occurrences"] = int(old.get("occurrences") or 1) + int(row.get("occurrences") or 1)
                    old["last_ts"] = row.get("timestamp")
                    old["last_time"] = row.get("time")
                    continue
                item = dict(row)
                merged.append(item)
                if row.get("kind") in ("network", "connection", "net") and row.get("blocked"):
                    index[key] = item
            self._events = deque(merged, maxlen=self._events.maxlen)
            self._save()
            return {"ok": True, "before": before, "after": len(merged),
                    "merged": before - len(merged)}

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "total": len(self._events),
                "blocked_addresses": len(self._blocked),
                "by_kind": self._count_by("kind"),
                "by_action": dict(sorted(
                    ((str(k), len(list(v))) for k, v in self._group_by("action").items()))),
            }

    def _group_by(self, key: str) -> dict[str, list[dict[str, Any]]]:
        out: dict[str, list[dict[str, Any]]] = {}
        for row in self._events:
            out.setdefault(str(row.get(key) or ""), []).append(row)
        return out

    def _count_by(self, key: str) -> dict[str, int]:
        return {k: len(v) for k, v in sorted(self._group_by(key).items())}

    def tail(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in list(self._events)[-max(1, min(int(limit or 200), 1000)):]]


# =========================================================================
# 密码保护策略
# =========================================================================

class PasswordProtectionPolicy(_JsonState):
    """与访问保护/访问密码联动：仅预览不需要密码，编辑/退出/卸载按策略校验。

    重要语义：只要启用了任意一项保护（或密码保护总开关），卸载 DreamAV 始终必须输入密码，
    防止通过“重装”绕过密码保护。
    """

    _PROTECTED_ACTIONS = {
        "exit": "protect_exit",
        "quarantine_exit": "protect_quarantine_exit",
        "arp_exit": "protect_arp_exit",
        "settings": "protect_settings",
        "rule_change": "protect_rule_changes",
        "trust": "protect_trust",
        "risk_action": "protect_high_risk_actions",
        "virus_ignore": "protect_high_risk_actions",
        "memory_action": "protect_high_risk_actions",
        "hardening_action": "protect_high_risk_actions",
        "app_hardening_action": "protect_high_risk_actions",
        "risk_software_action": "protect_high_risk_actions",
    }

    def __init__(self, path: Path | str, access_control: Any = None) -> None:
        super().__init__(Path(path), {
            "enabled": False,
            "protect_exit": True,
            "protect_quarantine_exit": True,
            "protect_arp_exit": True,
            "protect_settings": True,
            "protect_rule_changes": True,
            "protect_trust": True,
            "protect_high_risk_actions": True,
            "gray_update_no_password": True,
            "secure_desktop_for_password": True,
            "uninstall_requires_password": True,
        })
        self._access = access_control

    def set_access_control(self, access_control: Any) -> None:
        self._access = access_control

    def preview(self) -> dict[str, Any]:
        """只读预览，不需要密码；不含任何密码哈希。"""
        data = self.snapshot()
        return {
            "ok": True,
            "readonly": True,
            "config": data,
            "uninstall": self.uninstall_requirement(data),
            "note": "预览不需要密码；修改该配置需要 DreamAV 访问密码。",
        }

    def uninstall_requirement(self, data: dict[str, Any] | None = None) -> dict[str, Any]:
        data = data if data is not None else self.snapshot()
        any_enabled = bool(data.get("enabled")) or any(
            bool(v) for k, v in data.items() if k.startswith("protect_"))
        return {
            "requires_password": bool(any_enabled),
            "password_always_required": True,
            "reason": "只要设置任意一项密码保护，卸载 DreamAV 都必须验证密码，避免重装绕过。",
            "gray_update_requires_password": not bool(data.get("gray_update_no_password", True)),
        }

    def _verify(self, password: str | None) -> tuple[bool, str]:
        if self._access is None:
            return False, "访问保护组件不可用"
        if not self._access.is_enabled():
            return False, "未设置 DreamAV 访问密码，请先在访问保护中设置密码"
        result = self._access.verify_password(str(password or ""))
        if not result.get("ok"):
            return False, str(result.get("error") or "访问密码不正确")
        return True, ""

    def update(self, patch: dict[str, Any], *, password: str | None = None) -> dict[str, Any]:
        """修改密码保护策略。未设置密码保护且从未配置密码时允许首次开启？仍需先有访问密码。"""
        if not isinstance(patch, dict):
            return {"ok": False, "error": "配置必须是对象"}
        ok, err = self._verify(password)
        if not ok:
            return {"ok": False, "error": err, "confirmation_required": True}

        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            for key, value in patch.items():
                if key in data and isinstance(data[key], bool):
                    data[key] = bool(value)
            # 卸载永远需要密码，不允许关闭
            data["uninstall_requires_password"] = True
            return {"ok": True, "config": dict(data),
                    "uninstall": self.uninstall_requirement(data)}
        return self.mutate(_apply)

    def requires_password_for(self, action: str) -> dict[str, Any]:
        data = self.snapshot()
        if action == "uninstall":
            return self.uninstall_requirement(data)
        if action in ("gray_update", "gray_rollback"):
            return {"requires_password": not bool(data.get("gray_update_no_password", True)),
                    "reason": "灰度覆盖默认无需密码（可配置）"}
        flag = self._PROTECTED_ACTIONS.get(str(action))
        if flag is None:
            return {"requires_password": bool(data.get("enabled")),
                    "reason": "未知操作按总开关判定"}
        return {
            "requires_password": bool(data.get("enabled")) and bool(data.get(flag)),
            "reason": f"密码保护项 {flag}",
            "secure_desktop": bool(data.get("secure_desktop_for_password", True)),
        }

    def authorize(self, action: str, *, password: str | None = None) -> dict[str, Any]:
        need = self.requires_password_for(action)
        if not need.get("requires_password"):
            return {"ok": True, "required": False, "authorized": True}
        if str(action) not in ("uninstall", "gray_update", "gray_rollback") \
                and not bool(self.snapshot().get("enabled")):
            return {"ok": True, "required": False, "authorized": True}
        ok, err = self._verify(password)
        if not ok:
            return {"ok": False, "required": True, "authorized": False, "error": err,
                    "confirmation_required": True}
        return {"ok": True, "required": True, "authorized": True,
                "secure_desktop": bool(self.snapshot().get("secure_desktop_for_password", True))}

    def status(self) -> dict[str, Any]:
        data = self.snapshot()
        return {"ok": True, "config": data, "uninstall": self.uninstall_requirement(data)}


# =========================================================================
# 爆破攻击防护“询问我”
# =========================================================================

class BruteForceDecisionPolicy(_JsonState):
    def __init__(self, path: Path | str, *, clock: Callable[[], float] | None = None) -> None:
        super().__init__(Path(path), {
            "action": "block",
            "trusted_ips": [],
            "permanent_allowlist": [],
            "permanent_blacklist": [],
            "temp_blacklist": [],
            "pending": [],
            "decisions": [],
        }, max_events=300)
        self._clock = clock or time.time
        self._enforcers: dict[str, Callable[[str], Any]] = {}

    def set_enforcers(self, *, block: Callable[[str], Any] | None = None,
                      allow: Callable[[str], Any] | None = None) -> None:
        self._enforcers = {}
        if block:
            self._enforcers["block"] = block
        if allow:
            self._enforcers["allow"] = allow

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            if "action" in patch:
                action = str(patch["action"]).lower()
                if action not in ("block", "ask"):
                    raise ValueError("爆破攻击处置只能是 block 或 ask")
                data["action"] = action
            return self._status(data)
        try:
            return self.mutate(_apply)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    def add_trusted_ip(self, ip: str) -> dict[str, Any]:
        ip = _text(ip, 64).strip()
        if not ip:
            return {"ok": False, "error": "IP 不能为空"}
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            for key in ("trusted_ips", "permanent_allowlist"):
                rows = data.setdefault(key, [])
                if ip not in rows:
                    rows.append(ip)
            return {"ok": True, "trusted_ips": list(data["trusted_ips"])}
        return self.mutate(_apply)

    def handle_detection(self, detection: dict[str, Any]) -> dict[str, Any]:
        ip = _text(detection.get("ip"), 64).strip()
        if not ip:
            return {"ok": False, "error": "缺少来源 IP"}
        now = float(self._clock())
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            if ip in data.get("trusted_ips", []) or ip in data.get("permanent_allowlist", []):
                return {"ok": True, "action": "allow", "ip": ip, "reason": "trusted"}
            if ip in data.get("permanent_blacklist", []):
                return {"ok": True, "action": "block", "ip": ip, "permanent": True,
                        "reason": "permanent_blacklist"}
            # 清理过期临时黑名单
            data["temp_blacklist"] = [x for x in data.get("temp_blacklist", [])
                                      if float(x.get("expires_at") or 0) > now]
            if any(x.get("ip") == ip for x in data["temp_blacklist"]):
                return {"ok": True, "action": "block", "ip": ip, "temporary": True}
            if str(data.get("action") or "block") == "block":
                return {"ok": True, "action": "block", "ip": ip, "reason": "auto_block"}
            pending = data.setdefault("pending", [])
            existing = next((p for p in pending if p.get("ip") == ip and p.get("status") == "pending"), None)
            if existing:
                return {"ok": True, **existing, "action": "ask", "duplicate": True}
            row = {
                "id": _id("bruteask"), "ip": ip, "status": "pending", "ts": now,
                "time": _iso(now), "count": int(detection.get("count") or 0),
                "protocol": str(detection.get("protocol") or ""),
                "detail": str(detection.get("detail") or ""),
                "question": f"检测到来自 {ip} 的爆破攻击，是否阻止？阻止将加入永久黑名单，放行将加入永久信任。",
            }
            pending.append(row)
            return {"ok": True, **row, "action": "ask", "decision": "ask"}
        return self.mutate(_apply)

    def respond(self, decision_id: str, choice: str) -> dict[str, Any]:
        choice = str(choice or "").lower()
        if choice not in ("block", "allow"):
            return {"ok": False, "error": "选择只能是 block 或 allow"}
        now = float(self._clock())
        result: dict[str, Any] = {"ok": False, "error": "未找到待处理的询问"}
        def _apply(data: dict[str, Any]) -> dict[str, Any]:
            row = next((p for p in data.get("pending", [])
                        if p.get("id") == str(decision_id) and p.get("status") == "pending"), None)
            if row is None:
                return {"ok": False, "error": "该询问已处理或不存在"}
            ip = str(row.get("ip") or "")
            row["status"] = "blocked" if choice == "block" else "allowed"
            row["decided_at"] = now
            row["decided_text"] = _iso(now)
            if choice == "block":
                rows = data.setdefault("permanent_blacklist", [])
                if ip and ip not in rows:
                    rows.append(ip)
            else:
                rows = data.setdefault("permanent_allowlist", [])
                if ip and ip not in rows:
                    rows.append(ip)
            data.setdefault("decisions", []).append({
                "id": row["id"], "ip": ip, "choice": choice, "ts": now,
            })
            if len(data["decisions"]) > 500:
                del data["decisions"][:-500]
            return {"ok": True, "ip": ip, "choice": choice, "permanent": True,
                    "row": dict(row), "permanent_blacklist": list(data["permanent_blacklist"]),
                    "permanent_allowlist": list(data["permanent_allowlist"])}
        result = self.mutate(_apply)
        if result.get("ok"):
            cb = self._enforcers.get(choice)
            if cb is not None:
                try:
                    enforced = cb(result["ip"])
                    result["enforced"] = enforced
                except Exception as exc:  # noqa: BLE001
                    result["enforce_error"] = f"{type(exc).__name__}: {exc}"
        return result

    def pending(self) -> list[dict[str, Any]]:
        return [p for p in self.get("pending", []) if p.get("status") == "pending"]

    def _status(self, data: dict[str, Any]) -> dict[str, Any]:
        now = float(self._clock())
        temp = [x for x in data.get("temp_blacklist", []) if float(x.get("expires_at") or 0) > now]
        return {
            "ok": True, "action": str(data.get("action") or "block"),
            "trusted_ips": list(data.get("trusted_ips") or []),
            "permanent_blacklist": list(data.get("permanent_blacklist") or []),
            "permanent_allowlist": list(data.get("permanent_allowlist") or []),
            "temp_blacklist": temp,
            "pending": [p for p in data.get("pending", []) if p.get("status") == "pending"],
            "decisions": (data.get("decisions") or [])[-50:],
        }

    def status(self) -> dict[str, Any]:
        return self.mutate(lambda data: self._status(data))
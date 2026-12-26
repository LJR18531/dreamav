"""用户保险库的显式文件夹定时/自动入库（不绕过锁定口令）。

设计边界
--------
* 只有用户明确添加的文件夹才会被遍历；不扫描整盘、系统目录、保险库自身或临时提取文件。
* 计划器只在 DreamAV 主程序运行且保险库已经解锁时加密入库；锁库时计划保持到期
  等待用户解锁，不持久化口令/DEK，也不调用 DPAPI 自动解锁。
* 只加密复制，不删除/移动/修改原件；增量跳过依据已加密元数据里的原路径、大小、
  mtime（纳秒）。文件内容发生变化（大小或 mtime 改变）会作为新版本加入；同一内容
  可通过界面再次手动加入，不做全盘去重。源文件被恶意伪造成相同大小+mtime 时可能
  被增量逻辑跳过，重要资料可随时手动“立即入库”或从保险库提取验证。
* 每次运行有文件数量上限、单文件上限与容量硬限制；遇到容量不足停止并明确报告，
  不自动删除/挤占已有安全副本。计划配置文件只包含用户选择的源文件夹路径和运行
  结果摘要，不包含库内资料内容或明文哈希。
"""

from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from .config import DATA_DIR
from .user_vault import UserVault, VaultError

__all__ = ["VaultBackupError", "VaultBackupManager"]

MAX_JOBS = 32
MIN_INTERVAL_MINUTES = 5
MAX_INTERVAL_MINUTES = 7 * 24 * 60
DEFAULT_INTERVAL_MINUTES = 60
DEFAULT_MAX_FILES_PER_RUN = 200


class VaultBackupError(ValueError):
    """可直接展示的保险库备份计划错误。"""


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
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


def _is_reparse(info: os.stat_result) -> bool:
    attributes = int(getattr(info, "st_file_attributes", 0) or 0)
    return stat.S_ISLNK(info.st_mode) or bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


class VaultBackupManager:
    """持久化备份计划并在主程序运行期间调度；线程为 daemon，不阻塞退出。"""

    def __init__(self, vault: UserVault, *, schedule_path: Path | str | None = None,
                 clock: Callable[[], float] | None = None,
                 max_files_per_run: int = DEFAULT_MAX_FILES_PER_RUN,
                 scheduler_poll_seconds: float = 15.0) -> None:
        self.vault = vault
        self.schedule_path = Path(schedule_path or (vault.root.parent / "user_vault_schedules.json"))
        self._clock = clock or time.time
        self.max_files_per_run = max(1, min(int(max_files_per_run), 5000))
        self.scheduler_poll_seconds = max(0.2, min(float(scheduler_poll_seconds), 300.0))
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._scheduler_error = ""

    # ---------------------------------------------------------------- 计划存储
    def _empty(self) -> dict[str, Any]:
        return {"version": 1, "jobs": []}

    def _validate(self, raw: Any) -> dict[str, Any]:
        if not isinstance(raw, dict) or raw.get("version") != 1 or not isinstance(raw.get("jobs"), list):
            raise VaultBackupError("保险库备份计划文件格式损坏")
        jobs = raw["jobs"]
        if len(jobs) > MAX_JOBS:
            raise VaultBackupError("保险库备份计划数量超过上限")
        clean: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        seen_roots: set[str] = set()
        for row in jobs:
            if not isinstance(row, dict):
                raise VaultBackupError("保险库备份计划包含无效条目")
            job_id = row.get("id")
            root = row.get("root")
            interval = row.get("interval_minutes")
            if (not isinstance(job_id, str) or not job_id.startswith("vaultjob-")
                    or len(job_id) > 64 or job_id in seen_ids):
                raise VaultBackupError("保险库备份计划 ID 无效或重复")
            if not isinstance(root, str) or not root:
                raise VaultBackupError("保险库备份计划源目录无效")
            key = os.path.normcase(os.path.abspath(root)).rstrip("\\/")
            if key in seen_roots:
                raise VaultBackupError("保险库备份计划包含重复源目录")
            if type(interval) is not int or not MIN_INTERVAL_MINUTES <= interval <= MAX_INTERVAL_MINUTES:
                raise VaultBackupError("保险库备份计划间隔超出允许范围")
            if type(row.get("enabled")) is not bool:
                raise VaultBackupError("保险库备份计划 enabled 必须是布尔值")
            seen_ids.add(job_id)
            seen_roots.add(key)
            name = str(row.get("name") or Path(root).name or "备份目录")[:80]
            clean.append({
                "id": job_id, "name": name, "root": root, "interval_minutes": interval,
                "enabled": row["enabled"], "created": float(row.get("created") or 0.0),
                "updated": float(row.get("updated") or 0.0), "revision": int(row.get("revision") or 1),
                "last_run": float(row.get("last_run") or 0.0),
                "last_attempt": float(row.get("last_attempt") or 0.0),
                "next_run": float(row.get("next_run") or 0.0),
                "last_status": str(row.get("last_status") or "never"),
                "last_added": int(row.get("last_added") or 0),
                "last_skipped": int(row.get("last_skipped") or 0),
                "last_failed": int(row.get("last_failed") or 0),
                "last_truncated": bool(row.get("last_truncated")),
                "last_error": str(row.get("last_error") or "")[:500],
            })
        return {"version": 1, "jobs": clean}

    def _load(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.schedule_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return self._empty()
        except (OSError, ValueError) as exc:
            raise VaultBackupError("保险库备份计划无法读取或不是有效 JSON") from exc
        return self._validate(raw)

    def _save(self, document: dict[str, Any]) -> None:
        checked = self._validate(document)
        _atomic_json(self.schedule_path, checked)

    # ---------------------------------------------------------------- 源目录校验
    def _normalize_root(self, root: Any) -> str:
        raw = str(root or "").strip().strip("\"'")
        if not raw:
            raise VaultBackupError("源文件夹路径不能为空")
        path = Path(os.path.expandvars(os.path.expanduser(raw)))
        try:
            info = path.lstat()
        except OSError as exc:
            raise VaultBackupError("源文件夹不存在或无法访问") from exc
        if not stat.S_ISDIR(info.st_mode) or _is_reparse(info):
            raise VaultBackupError("源路径必须是普通本地文件夹（不支持符号链接/重解析点）")
        resolved = path.resolve()
        if resolved.parent == resolved:
            raise VaultBackupError("不能选择整个磁盘根目录")
        vault_root = self.vault.root.resolve()
        try:
            resolved.relative_to(vault_root)
            raise VaultBackupError("不能把保险库自身或其子目录加入自动备份")
        except ValueError:
            pass
        if vault_root.is_relative_to(resolved):
            raise VaultBackupError("不能选择包含保险库自身目录的上级文件夹")
        blocked: list[Path] = []
        for env in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
            raw_block = os.environ.get(env)
            if raw_block:
                try:
                    blocked.append(Path(raw_block).resolve())
                except OSError:
                    pass
        for base in blocked:
            if resolved == base or resolved.is_relative_to(base) or base.is_relative_to(resolved):
                # 允许用户目录下的普通文件夹；禁止系统目录及其祖先（如 C:\\）。
                raise VaultBackupError("不能选择 Windows/Program Files 等系统目录或其上级")
        return str(resolved)

    # ---------------------------------------------------------------- 计划管理
    def _public(self, job: dict[str, Any]) -> dict[str, Any]:
        return dict(job)

    def _vault_public_state(self) -> dict[str, Any]:
        try:
            state = self.vault.status()
        except Exception as exc:  # noqa: BLE001
            return {"initialized": False, "unlocked": False, "error": str(exc)}
        return {"initialized": bool(state.get("initialized")),
                "unlocked": bool(state.get("unlocked"))}

    def status(self) -> dict[str, Any]:
        with self._lock:
            document = self._load()
            state = self._vault_public_state()
            return {
                "ok": True, "jobs": [self._public(job) for job in document["jobs"]],
                "job_count": len(document["jobs"]),
                "vault_initialized": state.get("initialized", False),
                "vault_unlocked": state.get("unlocked", False),
                "scheduler_running": bool(self._thread and self._thread.is_alive()),
                "scheduler_error": self._scheduler_error,
                "poll_seconds": self.scheduler_poll_seconds,
                "max_files_per_run": self.max_files_per_run,
                "note": "仅主程序运行时调度；保险库锁定时不绕过口令，下次解锁后继续到期计划。",
            }

    def add_job(self, name: str = "", root: Any = None,
                interval_minutes: int = DEFAULT_INTERVAL_MINUTES) -> dict[str, Any]:
        root_text = self._normalize_root(root)
        if type(interval_minutes) is not int or not MIN_INTERVAL_MINUTES <= interval_minutes <= MAX_INTERVAL_MINUTES:
            raise VaultBackupError(
                f"备份间隔必须是 {MIN_INTERVAL_MINUTES} 到 {MAX_INTERVAL_MINUTES} 分钟的整数")
        clean_name = str(name or "").strip() or Path(root_text).name or "备份目录"
        if len(clean_name) > 80 or "\x00" in clean_name:
            raise VaultBackupError("备份计划名称最长 80 个字符")
        with self._lock:
            document = self._load()
            if len(document["jobs"]) >= MAX_JOBS:
                raise VaultBackupError(f"最多 {MAX_JOBS} 个备份计划")
            key = os.path.normcase(root_text)
            if any(os.path.normcase(os.path.abspath(job["root"])) == key for job in document["jobs"]):
                raise VaultBackupError("该源文件夹已有备份计划")
            now = self._clock()
            job = {
                "id": f"vaultjob-{uuid.uuid4().hex[:12]}", "name": clean_name[:80],
                "root": root_text, "interval_minutes": interval_minutes, "enabled": True,
                "created": now, "updated": now, "revision": 1,
                "last_run": 0.0, "last_attempt": 0.0, "next_run": now,
                "last_status": "never", "last_added": 0, "last_skipped": 0,
                "last_failed": 0, "last_truncated": False, "last_error": "",
            }
            document["jobs"].append(job)
            self._save(document)
            return self._public(job)

    def update_job(self, job_id: str, *, name: Any = None, root: Any = None,
                   interval_minutes: Any = None, enabled: Any = None,
                   expected_revision: Any = None) -> dict[str, Any]:
        with self._lock:
            document = self._load()
            job = next((row for row in document["jobs"] if row["id"] == job_id), None)
            if job is None:
                raise VaultBackupError("备份计划不存在")
            if expected_revision is not None and job["revision"] != expected_revision:
                raise VaultBackupError("备份计划已被其他操作修改，请刷新后重试")
            updated = dict(job)
            if root is not None:
                root_text = self._normalize_root(root)
                key = os.path.normcase(root_text)
                if any(row["id"] != job_id and os.path.normcase(os.path.abspath(row["root"])) == key
                       for row in document["jobs"]):
                    raise VaultBackupError("该源文件夹已有备份计划")
                updated["root"] = root_text
            if name is not None:
                cleaned = str(name or "").strip()
                if not cleaned or len(cleaned) > 80 or "\x00" in cleaned:
                    raise VaultBackupError("备份计划名称长度必须为 1 到 80 个字符")
                updated["name"] = cleaned
            if interval_minutes is not None:
                if (type(interval_minutes) is not int
                        or not MIN_INTERVAL_MINUTES <= interval_minutes <= MAX_INTERVAL_MINUTES):
                    raise VaultBackupError(
                        f"备份间隔必须是 {MIN_INTERVAL_MINUTES} 到 {MAX_INTERVAL_MINUTES} 分钟的整数")
                updated["interval_minutes"] = interval_minutes
            if enabled is not None:
                if type(enabled) is not bool:
                    raise VaultBackupError("enabled 必须是布尔值")
                updated["enabled"] = enabled
            now = self._clock()
            if (updated["interval_minutes"] != job["interval_minutes"] or root is not None
                    or (updated["enabled"] and not job["enabled"])):
                updated["next_run"] = now if not updated["last_run"] else min(updated["next_run"], now)
            if updated["enabled"] and job["next_run"] and now > updated["next_run"]:
                updated["next_run"] = now
            updated["revision"] = int(job["revision"]) + 1
            updated["updated"] = now
            document["jobs"] = [updated if row["id"] == job_id else row for row in document["jobs"]]
            self._save(document)
            return self._public(updated)

    def remove_job(self, job_id: str) -> bool:
        with self._lock:
            document = self._load()
            jobs = [row for row in document["jobs"] if row["id"] != job_id]
            if len(jobs) == len(document["jobs"]):
                return False
            document["jobs"] = jobs
            self._save(document)
            return True

    # ---------------------------------------------------------------- 遍历与运行
    def _iter_files(self, root: Path):
        """逐个产出普通文件；不跟随链接/重解析点，不进入保险库自身。"""
        vault_root = self.vault.root.resolve()
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            current = Path(dirpath)
            kept_dirs: list[str] = []
            for name in sorted(dirnames):
                child = current / name
                try:
                    info = child.lstat()
                except OSError:
                    continue
                if _is_reparse(info):
                    continue
                try:
                    resolved = child.resolve()
                    if resolved == vault_root or resolved.is_relative_to(vault_root):
                        continue
                except OSError:
                    continue
                kept_dirs.append(name)
            dirnames[:] = kept_dirs
            for name in sorted(filenames):
                if name.startswith(".dreamav-") or name.startswith("~$"):
                    continue
                path = current / name
                try:
                    info = path.lstat()
                except OSError:
                    continue
                if not stat.S_ISREG(info.st_mode) or _is_reparse(info):
                    continue
                yield path, info

    def run_job(self, job_id: str, *, manual: bool = False) -> dict[str, Any]:
        with self._lock:
            document = self._load()
            job = next((row for row in document["jobs"] if row["id"] == job_id), None)
            if job is None:
                raise VaultBackupError("备份计划不存在")
            if not job["enabled"] and not manual:
                raise VaultBackupError("备份计划已停用；如需单次执行请点击“立即备份”")
            state = self.vault.status()
            if not state.get("initialized"):
                raise VaultBackupError("保险库尚未初始化")
            if not state.get("unlocked"):
                return {"ok": False, "status": "waiting_unlocked", "added": 0, "skipped": 0,
                        "failed": 0, "truncated": False, "error": "保险库已锁定，解锁后才会执行备份",
                        "job": self._public(job)}
            root = Path(job["root"])
            try:
                info = root.lstat()
                if not stat.S_ISDIR(info.st_mode) or _is_reparse(info):
                    raise OSError("invalid root")
            except OSError:
                error = "源文件夹不存在或已变为符号链接/重解析点"
                job.update({"last_status": "error", "last_attempt": self._clock(),
                            "last_error": error, "next_run": self._clock() + job["interval_minutes"] * 60})
                self._save(document)
                return {"ok": False, "status": "error", "error": error,
                        "added": 0, "skipped": 0, "failed": 0, "truncated": False,
                        "job": self._public(job)}
            existing = self.vault.list_items()
            by_path: dict[str, list[dict[str, Any]]] = {}
            for meta in existing:
                key = os.path.normcase(os.path.abspath(str(meta.get("source_path") or "")))
                by_path.setdefault(key, []).append(meta)
            started = self._clock()
            added = skipped = failed = 0
            errors: list[str] = []
            stop_reason = ""
            truncated = False
            attempted = 0
            max_file_bytes = int(state.get("max_file_bytes") or 0)
            for path, stat_info in self._iter_files(root):
                key = os.path.normcase(os.path.abspath(str(path.resolve())))
                if any(int(meta.get("size") or 0) == int(stat_info.st_size)
                       and int(meta.get("mtime_ns") or 0) == int(stat_info.st_mtime_ns)
                       for meta in by_path.get(key, [])):
                    skipped += 1
                    continue
                if attempted >= self.max_files_per_run:
                    truncated = True
                    break
                attempted += 1
                if stat_info.st_size > max_file_bytes:
                    failed += 1
                    if len(errors) < 20:
                        errors.append(f"{path.name}: 超过单文件上限")
                    continue
                try:
                    result = self.vault.add_file(path)
                except VaultError as exc:
                    text = str(exc)
                    if "锁定" in text:
                        stop_reason = "locked"
                        break
                    if "容量不足" in text or "最多" in text or "条目数" in text:
                        stop_reason = "capacity"
                        if len(errors) < 20:
                            errors.append(text)
                        break
                    failed += 1
                    if len(errors) < 20:
                        errors.append(f"{path.name}: {text[:160]}")
                    continue
                added += 1
                meta = result["item"]
                by_path.setdefault(key, []).append(meta)
            now = self._clock()
            status = "ok" if not failed and not stop_reason and not truncated else "partial"
            if stop_reason == "locked" and added == 0:
                status = "waiting_unlocked"
            error_text = "；".join(errors[:4])
            if stop_reason == "capacity" and not error_text:
                error_text = "保险库容量或条目数已满，剩余文件未继续备份"
            if truncated and not error_text:
                error_text = f"本次最多处理 {self.max_files_per_run} 个文件，其余文件下次继续"
            job.update({
                "last_run": now, "last_attempt": now,
                "next_run": now + job["interval_minutes"] * 60,
                "last_status": status, "last_added": added, "last_skipped": skipped,
                "last_failed": failed, "last_truncated": bool(truncated),
                "last_error": error_text[:500],
            })
            self._save(document)
            return {"ok": status == "ok", "status": status, "added": added,
                    "skipped": skipped, "failed": failed, "truncated": bool(truncated),
                    "stop_reason": stop_reason, "error": error_text,
                    "elapsed_s": round(max(0.0, now - started), 3),
                    "job": self._public(job)}

    def run_due(self, *, now: float | None = None) -> dict[str, Any]:
        moment = self._clock() if now is None else float(now)
        with self._lock:
            document = self._load()
            due = [row for row in document["jobs"]
                   if row["enabled"] and float(row["next_run"] or 0) <= moment]
            if not due:
                return {"ok": True, "ran": [], "waiting_unlocked": False, "due": 0}
            state = self._vault_public_state()
            if not state.get("initialized"):
                return {"ok": True, "ran": [], "waiting_unlocked": False, "due": len(due),
                        "error": "保险库尚未初始化"}
            if not state.get("unlocked"):
                # 锁库时保持到期状态，不推进 next_run，也不保存任何解锁材料。
                return {"ok": True, "ran": [], "waiting_unlocked": True, "due": len(due)}
        results: list[dict[str, Any]] = []
        for row in due:
            try:
                result = self.run_job(row["id"], manual=False)
            except Exception as exc:  # noqa: BLE001 - 单个计划失败不影响其他计划
                result = {"ok": False, "status": "error", "error": f"{type(exc).__name__}: {exc}",
                          "added": 0, "skipped": 0, "failed": 0}
            results.append({"job_id": row["id"], **result})
        return {"ok": all(item.get("ok") or item.get("status") == "waiting_unlocked" for item in results),
                "ran": results, "waiting_unlocked": any(item.get("status") == "waiting_unlocked" for item in results),
                "due": len(due)}

    # ---------------------------------------------------------------- 后台调度线程
    def _loop(self) -> None:
        while not self._stop.wait(self.scheduler_poll_seconds):
            try:
                self.run_due()
                self._scheduler_error = ""
            except Exception as exc:  # noqa: BLE001 - 线程不能因计划文件/单次失败退出
                self._scheduler_error = f"{type(exc).__name__}: {str(exc)[:200]}"

    def start_scheduler(self) -> bool:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return True
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, name="vault-backup-scheduler", daemon=True)
            self._thread.start()
            return True

    def stop_scheduler(self) -> None:
        with self._lock:
            thread = self._thread
            self._stop.set()
            self._thread = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2.0)

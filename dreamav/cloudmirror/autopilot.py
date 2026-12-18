"""云镜 Pro 自动送检、闭环响应与任务中心后端。

职责边界：
- 只把 DreamAV 本地判定为可疑/恶意的文件送进云镜；不递归送检云镜衍生物。
- 队列单线程，按 SHA256/路径去重、限流、限制队列长度；所有任务落 JSONL 历史。
- 响应动作（隔离原文件 / 拉黑哈希 / 拉黑衍生物哈希 / 安全日志）都必须显式配置开启；
  默认只记录，不删除用户文件。
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import queue
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Iterable

from ..config import PROJECT_ROOT, QUARANTINE_DIR, load_config
from .client import CloudMirrorClient, CloudMirrorResult
from .jobs import JobStore
from .netblock import NetworkBlocker, extract_ip_iocs

log = logging.getLogger(__name__)

_DEFAULT_POLICY: dict[str, Any] = {
    "auto_submit": False,
    "auto_submit_verdicts": ["suspicious"],
    "auto_submit_min_score": 0.35,
    "auto_submit_sources": ["scan", "manual", "schedule", "removable", "r0"],
    "auto_submit_max_per_minute": 6,
    "auto_submit_cooldown_s": 600,
    "auto_submit_max_queue": 32,
    "auto_quarantine": False,
    "auto_quarantine_verdicts": ["malicious"],
    "auto_block_hash": False,
    "auto_block_verdicts": ["malicious"],
    "auto_block_network": False,
    "auto_block_network_verdicts": ["malicious"],
    "block_derivative_hashes": True,
    "notify": True,
    "keepalive": True,
    "keepalive_interval_s": 120,
    "auto_reconnect": False,
    "max_quarantine_bytes": 256 * 1024 * 1024,
}


def _sha256_file(path: Path, limit: int = 512 * 1024 * 1024) -> str:
    try:
        if path.stat().st_size > limit:
            return ""
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return ""


def _normalized_hash(value: Any) -> str:
    text = str(value or "").strip().lower()
    return text if len(text) == 64 and all(ch in "0123456789abcdef" for ch in text) else ""


def _as_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


class CloudMirrorAutopilot:
    """单工作线程的自动送检队列 + 任务中心 + 闭环响应。"""

    def __init__(
        self,
        *,
        config: Any | None = None,
        client_factory: Callable[[], CloudMirrorClient] | None = None,
        store: JobStore | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        hash_reload: Callable[[], None] | None = None,
        hash_filter_factory: Callable[[], Any] | None = None,
        quarantine_root: Path | str | None = None,
        network_blocker: Any | None = None,
    ) -> None:
        if config is None:
            self._config = load_config
        elif callable(config):
            self._config = config
        else:
            self._config = lambda: config
        self._client_factory = client_factory or CloudMirrorClient.from_config
        self._store = store or JobStore()
        self._on_event = on_event
        self._hash_reload = hash_reload
        self._hash_filter_factory = hash_filter_factory or self._default_hash_filter
        self._quarantine_root = Path(quarantine_root) if quarantine_root else QUARANTINE_DIR
        self._network_blocker = network_blocker
        self._lock = threading.RLock()
        self._queue: queue.Queue[str] = queue.Queue()
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self._health_thread: threading.Thread | None = None
        self._recent: dict[str, float] = {}
        self._submit_times: deque[float] = deque()
        self._cancel_ids: set[str] = set()
        self._active: dict[str, Any] = {}
        self._counters: dict[str, int] = {
            "submitted": 0, "rejected": 0, "completed": 0, "errors": 0,
            "cancelled": 0, "quarantined": 0, "blocked_hashes": 0,
            "blocked_network": 0,
        }
        self._health: dict[str, Any] = {
            "ok": False, "checked_at": 0.0, "error": "尚未检查",
            "agent": "", "version": "", "reconnects": 0,
        }

    # ------------------------------------------------------------------ config
    def _policy(self) -> dict[str, Any]:
        try:
            cfg = self._config()
        except Exception:
            cfg = None
        values: dict[str, Any] = {}
        for key, default in _DEFAULT_POLICY.items():
            try:
                values[key] = cfg.get(f"cloudmirror.{key}", default) if cfg is not None else default
            except Exception:
                values[key] = default
        policy = dict(values)
        for key in ("auto_submit_verdicts", "auto_submit_sources",
                    "auto_quarantine_verdicts", "auto_block_verdicts",
                    "auto_block_network_verdicts"):
            raw = values.get(key, [])
            if isinstance(raw, str):
                raw = [item.strip() for item in raw.split(",") if item.strip()]
            policy[key] = {str(item).strip().lower() for item in (raw or [])}
        for key in ("auto_submit", "auto_quarantine", "auto_block_hash",
                    "auto_block_network", "block_derivative_hashes",
                    "notify", "keepalive", "auto_reconnect"):
            policy[key] = bool(values.get(key))
        policy["auto_submit_min_score"] = max(0.0, min(1.0, _as_float(
            values.get("auto_submit_min_score"), 0.35)))
        policy["auto_submit_max_per_minute"] = max(1, _as_int(
            values.get("auto_submit_max_per_minute"), 6))
        policy["auto_submit_cooldown_s"] = max(0, _as_int(
            values.get("auto_submit_cooldown_s"), 600))
        policy["auto_submit_max_queue"] = max(1, _as_int(
            values.get("auto_submit_max_queue"), 32))
        policy["keepalive_interval_s"] = max(15, _as_int(
            values.get("keepalive_interval_s"), 120))
        policy["max_quarantine_bytes"] = max(1, _as_int(
            values.get("max_quarantine_bytes"), 256 * 1024 * 1024))
        return policy

    def settings(self) -> dict[str, Any]:
        policy = self._policy()
        keys = ("auto_submit", "auto_submit_verdicts", "auto_submit_min_score",
                "auto_submit_sources", "auto_submit_max_per_minute",
                "auto_submit_cooldown_s", "auto_submit_max_queue",
                "auto_quarantine", "auto_quarantine_verdicts",
                "auto_block_hash", "auto_block_verdicts",
                "auto_block_network", "auto_block_network_verdicts",
                "block_derivative_hashes", "notify", "keepalive",
                "keepalive_interval_s", "auto_reconnect")
        result: dict[str, Any] = {}
        for key in keys:
            value = policy.get(key)
            result[key] = sorted(value) if isinstance(value, set) else value
        return result

    def update_settings(self, **changes: Any) -> dict[str, Any]:
        allowed = {
            "auto_submit": "cloudmirror.auto_submit",
            "auto_quarantine": "cloudmirror.auto_quarantine",
            "auto_block_hash": "cloudmirror.auto_block_hash",
            "auto_block_network": "cloudmirror.auto_block_network",
            "block_derivative_hashes": "cloudmirror.block_derivative_hashes",
            "notify": "cloudmirror.notify",
            "keepalive": "cloudmirror.keepalive",
            "auto_reconnect": "cloudmirror.auto_reconnect",
        }
        try:
            cfg = self._config()
        except Exception:
            cfg = load_config()
        changed: dict[str, Any] = {}
        for key, dotted in allowed.items():
            if key in changes and changes[key] is not None:
                cfg.set(dotted, bool(changes[key]))
                changed[key] = bool(changes[key])
        if changed:
            cfg.save()
            self._emit("settings", message="云镜自动响应设置已更新", settings=self.settings())
        return {"ok": True, "changed": changed, "settings": self.settings()}

    def _emit(self, action: str, *, message: str = "", job: dict[str, Any] | None = None,
              **extra: Any) -> None:
        if self._on_event is None:
            return
        payload = {"action": action, "message": message, "job": job or {}}
        payload.update(extra)
        try:
            self._on_event({"type": "cloudmirror", "payload": payload})
        except Exception:  # noqa: BLE001 - UI 回调失败不影响后台任务
            log.debug("云镜事件回调失败", exc_info=True)

    # ------------------------------------------------------------------ queue
    def start(self) -> None:
        with self._lock:
            if self._worker is not None and self._worker.is_alive():
                return
            self._stop.clear()
            self._worker = threading.Thread(target=self._worker_loop,
                                            name="cloudmirror-autopilot", daemon=True)
            self._worker.start()
            policy = self._policy()
            if policy.get("keepalive") and (
                    self._health_thread is None or not self._health_thread.is_alive()):
                self._health_thread = threading.Thread(target=self._health_loop,
                                                       name="cloudmirror-health", daemon=True)
                self._health_thread.start()

    def shutdown(self) -> None:
        self._stop.set()
        try:
            self._queue.put_nowait("")
        except queue.Full:
            pass
        for thread in (self._worker, self._health_thread):
            if thread is not None and thread.is_alive():
                thread.join(timeout=2.0)

    def submit(self, path: str | Path, *, source: str = "manual",
               scan_verdict: str = "", scan_score: float = 0.0,
               sha256: str = "", reason: str = "", force: bool = False,
               dedupe: bool = True) -> dict[str, Any]:
        sample = Path(path)
        if not sample.is_file():
            self._counters["rejected"] += 1
            return {"ok": False, "accepted": False, "error": f"文件不存在：{sample}"}
        source = str(source or "manual").lower()
        policy = self._policy()
        verdict = str(scan_verdict or "").lower()
        if not force:
            if not policy["auto_submit"]:
                self._counters["rejected"] += 1
                return {"ok": False, "accepted": False, "error": "未开启自动送检"}
            if source not in policy["auto_submit_sources"]:
                self._counters["rejected"] += 1
                return {"ok": False, "accepted": False,
                        "error": f"来源 {source} 不在自动送检范围"}
            if verdict and verdict not in policy["auto_submit_verdicts"]:
                self._counters["rejected"] += 1
                return {"ok": False, "accepted": False,
                        "error": f"本地判定 {verdict or 'unknown'} 不触发自动送检"}
            if float(scan_score or 0) < policy["auto_submit_min_score"]:
                self._counters["rejected"] += 1
                return {"ok": False, "accepted": False,
                        "error": f"本地分数低于阈值 {policy['auto_submit_min_score']}"}
        digest = _normalized_hash(sha256) or _sha256_file(sample)
        key = digest or str(sample.resolve()).lower()
        now = time.time()
        with self._lock:
            if self._queue.qsize() >= policy["auto_submit_max_queue"]:
                self._counters["rejected"] += 1
                return {"ok": False, "accepted": False, "error": "云镜队列已满"}
            while self._submit_times and now - self._submit_times[0] >= 60:
                self._submit_times.popleft()
            if len(self._submit_times) >= policy["auto_submit_max_per_minute"]:
                self._counters["rejected"] += 1
                return {"ok": False, "accepted": False,
                        "error": f"达到每分钟送检上限 {policy['auto_submit_max_per_minute']}"}
            if dedupe:
                last = self._recent.get(key)
                if last is not None and now - last < policy["auto_submit_cooldown_s"]:
                    self._counters["rejected"] += 1
                    return {"ok": False, "accepted": False, "error": "冷却期内重复样本"}
            if dedupe:
                self._recent[key] = now
            self._submit_times.append(now)
            record = self._store.append({
                "path": str(sample),
                "name": sample.name,
                "sha256": digest,
                "source": source,
                "scan_verdict": verdict,
                "scan_score": round(float(scan_score or 0), 4),
                "reason": str(reason or ""),
                "status": "queued",
                "mode": "static",
                "actions": [],
            })
            self._queue.put(record["id"])
        self._counters["submitted"] += 1
        self.start()
        self._emit("queued", message=f"已加入云镜队列：{sample.name}", job=record)
        return {"ok": True, "accepted": True, "job": record}

    def submit_many(self, paths: list[str] | tuple[str, ...], *,
                    source: str = "batch", force: bool = True) -> dict[str, Any]:
        accepted: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        for raw in paths or []:
            result = self.submit(raw, source=source, force=force)
            if result.get("accepted"):
                accepted.append(result["job"])
            else:
                rejected.append({"path": str(raw), "error": result.get("error")})
        return {"ok": True, "accepted": len(accepted), "rejected": len(rejected),
                "jobs": accepted[:50], "errors": rejected[:20]}

    def scan_now(self, path: str | Path, *, source: str = "manual",
                 scan_verdict: str = "", scan_score: float = 0.0,
                 sha256: str = "", reason: str = "") -> dict[str, Any]:
        sample = Path(path)
        if not sample.is_file():
            return {"ok": False, "error": f"文件不存在：{sample}"}
        digest = _normalized_hash(sha256) or _sha256_file(sample)
        record = self._store.append({
            "path": str(sample), "name": sample.name, "sha256": digest,
            "source": str(source), "scan_verdict": str(scan_verdict),
            "scan_score": round(float(scan_score or 0), 4),
            "reason": str(reason), "status": "running", "mode": "static", "actions": [],
        })
        self._counters["submitted"] += 1
        try:
            return self._execute(record, sample)
        except Exception as exc:  # noqa: BLE001 - 手动分析也要落一条失败记录
            updated = self._store.update(
                str(record.get("id") or ""), status="error",
                error=f"{type(exc).__name__}: {exc}",
                finished_at=time.strftime("%Y-%m-%d %H:%M:%S"),
                finished_ts=time.time())
            return {"ok": False, "error": str(exc), "record": updated}

    # ------------------------------------------------------------------ worker
    def _worker_loop(self) -> None:
        while not self._stop.is_set():
            try:
                job_id = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if not job_id or self._stop.is_set():
                continue
            record = self._store.get(job_id)
            if record is None:
                continue
            if job_id in self._cancel_ids:
                self._mark_cancelled(job_id)
                continue
            try:
                self._execute(record, Path(str(record.get("path") or "")))
            except Exception as exc:  # noqa: BLE001 - 保证工作线程不因单任务退出
                log.exception("云镜任务处理异常")
                self._store.update(job_id, status="error",
                                   error=f"{type(exc).__name__}: {exc}",
                                   finished_at=time.strftime("%Y-%m-%d %H:%M:%S"))
                self._counters["errors"] += 1
            self._queue.task_done()

    def _execute(self, record: dict[str, Any], sample: Path) -> dict[str, Any]:
        job_id = str(record.get("id") or "")
        self._store.update(job_id, status="running", started_at=time.strftime("%Y-%m-%d %H:%M:%S"),
                           started_ts=time.time())
        with self._lock:
            self._active = {"id": job_id, "path": str(sample), "cloud_job_id": ""}
        started = time.perf_counter()

        def on_job(cloud_job_id: str) -> None:
            with self._lock:
                if self._active.get("id") == job_id:
                    self._active["cloud_job_id"] = str(cloud_job_id)
            self._store.update(job_id, job_id=str(cloud_job_id))
            self._emit("running", message=f"云镜已接收：{sample.name}", job=self._store.get(job_id))

        try:
            client = self._client_factory()
            result = client.scan_file(sample, on_job=on_job)
        except Exception as exc:  # noqa: BLE001 - 单任务失败不终止队列
            self._counters["errors"] += 1
            updated = self._store.update(
                job_id, status="error", error=f"{type(exc).__name__}: {exc}",
                finished_at=time.strftime("%Y-%m-%d %H:%M:%S"),
                finished_ts=time.time())
            self._emit("error", message=f"云镜任务失败：{sample.name}", job=updated)
            with self._lock:
                self._active = {}
            return {"ok": False, "error": str(exc), "record": updated}

        if job_id in self._cancel_ids:
            self._mark_cancelled(job_id, result=result)
            with self._lock:
                self._active = {}
            return {"ok": False, "cancelled": True,
                    "result": result.to_dict(), "record": self._store.get(job_id)}

        try:
            actions = self._apply_response(record, result, sample)
        except Exception as exc:  # noqa: BLE001 - 处置失败不应中断任务队列
            actions = [{"action": "response", "ok": False,
                        "error": f"{type(exc).__name__}: {exc}"}]
        status = ("completed" if result.status == "completed"
                  else "error" if result.status in ("error", "unavailable", "denied")
                  else "incomplete")
        fields = {
            "status": status,
            "verdict": result.verdict,
            "risk_score": round(float(result.risk_score), 4),
            "total_risk": round(float(result.total_risk), 2),
            "risk_level": result.risk_level,
            "transport": result.transport,
            "mode": result.mode,
            "job_id": result.job_id,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
            "error": result.error,
            "note": result.note,
            "report_json": result.report_json,
            "report_html": result.report_html,
            "artifact_summary": result.artifact_summary,
            "artifacts": [
                {"name": item.get("name"), "sha256": item.get("sha256"),
                 "verdict": (item.get("analysis") or {}).get("verdict", ""),
                 "intel": (item.get("intel") or {}).get("status", ""),
                 "downloaded": bool((item.get("local") or {}).get("downloaded"))}
                for item in result.artifacts[:20]
            ],
            "actions": actions,
            "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "finished_ts": time.time(),
        }
        updated = self._store.update(job_id, **fields)
        if status == "completed":
            self._counters["completed"] += 1
        else:
            self._counters["errors"] += 1
        self._emit("result", message=f"云镜完成：{sample.name} · {result.verdict}",
                   job=updated)
        with self._lock:
            self._active = {}
        return {"ok": status == "completed", "result": result.to_dict(), "record": updated}

    def _mark_cancelled(self, job_id: str, result: CloudMirrorResult | None = None) -> None:
        self._cancel_ids.discard(job_id)
        self._counters["cancelled"] += 1
        fields: dict[str, Any] = {
            "status": "cancelled",
            "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "finished_ts": time.time(),
        }
        if result is not None:
            fields.update(verdict=result.verdict, error=result.error,
                          report_json=result.report_json,
                          artifact_summary=result.artifact_summary)
        self._store.update(job_id, **fields)
        self._emit("cancelled", message="云镜任务已取消", job=self._store.get(job_id))

    # ------------------------------------------------------------------ response
    def _apply_response(self, record: dict[str, Any], result: CloudMirrorResult,
                        sample: Path) -> list[dict[str, Any]]:
        policy = self._policy()
        verdict = str(result.verdict or "").lower()
        actions: list[dict[str, Any]] = []
        digest = _normalized_hash(result.sample.get("sha256"))
        digest = digest or _normalized_hash(record.get("sha256"))
        if policy["auto_quarantine"] and verdict in policy["auto_quarantine_verdicts"]:
            actions.append(self._quarantine(sample, result, digest, policy))
        if policy["auto_block_hash"] and verdict in policy["auto_block_verdicts"]:
            actions.append(self._block_hashes([digest], "云镜判定"))
        if policy["block_derivative_hashes"]:
            hashes: list[str] = []
            for artifact in result.artifacts:
                analysis = artifact.get("analysis") or {}
                intel = artifact.get("intel") or {}
                if intel.get("status") == "blacklisted" or analysis.get("verdict") == "malicious":
                    value = _normalized_hash(artifact.get("sha256"))
                    if value:
                        hashes.append(value)
            if hashes:
                actions.append(self._block_hashes(hashes, "云镜衍生物"))
        # 网络遏制只对「动态沙箱且样本确实执行」生效：静态报告里的 ioc.ip
        # 可能只是样本里的配置字符串，直接封公网 IP 会误伤正常网络。
        if (policy["auto_block_network"]
                and result.status == "completed"
                and verdict in policy["auto_block_network_verdicts"]
                and result.mode == "dynamic"
                and bool((result.capture or {}).get("sampleExecuted"))):
            addresses = extract_ip_iocs(result.iocs)
            if addresses:
                actions.append(self._block_network(
                    addresses, reason="云镜动态沙箱恶意外联 IOC",
                    job_id=result.job_id, verdict=verdict))
        actions = [item for item in actions if item]
        if policy["notify"]:
            self._write_security_event(record, result, actions)
        return actions

    def _quarantine(self, sample: Path, result: CloudMirrorResult, digest: str,
                    policy: dict[str, Any]) -> dict[str, Any]:
        try:
            if sample.is_symlink() or not sample.is_file():
                return {"action": "quarantine", "ok": False, "error": "不是普通文件"}
            resolved = sample.resolve()
            roots = [PROJECT_ROOT.resolve(), QUARANTINE_DIR.resolve(),
                     self._quarantine_root.resolve()]
            system_root = Path(os.environ.get("SystemRoot", r"C:\Windows")).resolve()
            roots.append(system_root)
            for root in roots:
                if resolved == root or root in resolved.parents:
                    return {"action": "quarantine", "ok": False,
                            "error": f"拒绝隔离受保护路径：{root}"}
            size = resolved.stat().st_size
            if size > policy["max_quarantine_bytes"]:
                return {"action": "quarantine", "ok": False, "error": "文件超过隔离大小上限"}
            actual = _sha256_file(resolved, policy["max_quarantine_bytes"])
            if digest and actual and actual != digest:
                return {"action": "quarantine", "ok": False, "error": "SHA-256 与云镜样本不一致"}
            from ..scan.quarantine import Quarantine

            quarantine = Quarantine(self._quarantine_root)
            reasons = [f"云镜：{result.verdict} {result.risk_level}",
                       f"task {result.job_id}"]
            entry = quarantine.add(resolved, actual or digest, result.verdict,
                                   float(result.risk_score), reasons)
            try:
                resolved.unlink()
                removed = True
            except OSError:
                removed = False
            self._counters["quarantined"] += 1
            return {"action": "quarantine", "ok": True, "copied": True,
                    "removed": removed, "sha256": entry.sha256,
                    "path": str(resolved)}
        except Exception as exc:  # noqa: BLE001
            return {"action": "quarantine", "ok": False,
                    "error": f"{type(exc).__name__}: {exc}"}

    def _network(self) -> NetworkBlocker:
        with self._lock:
            if self._network_blocker is None:
                self._network_blocker = NetworkBlocker()
            return self._network_blocker

    def _block_network(self, addresses: list[str], *, reason: str,
                       job_id: str = "", verdict: str = "") -> dict[str, Any]:
        try:
            outcome = self._network().block(
                addresses, reason=reason, job_id=job_id, verdict=verdict)
            added = outcome.get("added") or []
            if added:
                self._counters["blocked_network"] += len(added)
            return {"action": "block-network", **outcome}
        except Exception as exc:  # noqa: BLE001
            return {"action": "block-network", "ok": False,
                    "error": f"{type(exc).__name__}: {exc}"}

    def block_network(self, addresses: Iterable[Any], *, reason: str = "手动封禁",
                      job_id: str = "", verdict: str = "") -> dict[str, Any]:
        """手动把公网 IP 加入 DreamAV 防火墙封禁（不经过自动策略）。"""
        if isinstance(addresses, (str, bytes)):
            addresses = [addresses.decode("utf-8", "replace") if isinstance(addresses, bytes)
                         else addresses]
        return self._block_network(list(addresses or []), reason=reason,
                                   job_id=job_id, verdict=verdict)

    def network_blocks(self) -> dict[str, Any]:
        try:
            return self._network().status()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "count": 0, "entries": [],
                    "error": f"{type(exc).__name__}: {exc}"}

    def unblock_network(self, address: str) -> dict[str, Any]:
        try:
            return self._network().unblock(str(address or ""))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def clear_network_blocks(self) -> dict[str, Any]:
        try:
            return self._network().clear()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _block_hashes(self, hashes: list[str], reason: str) -> dict[str, Any]:
        try:
            filters = self._hash_filter_factory()
            added: list[str] = []
            for value in hashes:
                digest = _normalized_hash(value)
                if not digest or filters.is_whitelisted(digest) or filters.is_blacklisted(digest):
                    continue
                filters.add_black(digest)
                added.append(digest)
            if not added:
                return {"action": "block-hash", "ok": True, "added": 0,
                        "error": "无需新增（已存在或白名单）"}
            filters.save()
            if self._hash_reload is not None:
                try:
                    self._hash_reload()
                except Exception:
                    pass
            self._counters["blocked_hashes"] += len(added)
            return {"action": "block-hash", "ok": True, "added": len(added),
                    "hashes": added[:20], "reason": reason}
        except Exception as exc:  # noqa: BLE001
            return {"action": "block-hash", "ok": False,
                    "error": f"{type(exc).__name__}: {exc}"}

    def _write_security_event(self, record: dict[str, Any], result: CloudMirrorResult,
                              actions: list[dict[str, Any]]) -> None:
        try:
            from ..report.security_log import (CAT_VIRUS, FUNC_SCAN, SecurityEvent,
                                               SecurityLog)

            cfg = self._config()
            log_path = Path(str(cfg.get("logging.security_log",
                                        "data/logs/security.log")))
            quarantined = any(item.get("action") == "quarantine" and item.get("ok")
                              for item in actions)
            blocked = any(item.get("action") == "block-hash" and item.get("added")
                          for item in actions)
            network_actions = [item for item in actions
                               if item.get("action") == "block-network"]
            network_blocked = any(item.get("added") for item in network_actions)
            network_partial = network_blocked and any(not item.get("ok")
                                                      for item in network_actions)
            result_text = ("已隔离" if quarantined else "部分封禁网络" if network_partial
                           else "已封禁网络" if network_blocked
                           else "已拉黑哈希" if blocked else "已记录")
            details = {
                "判定": f"{result.verdict}（{result.risk_level} · {result.total_risk}/100）",
                "来源": str(record.get("source") or "auto"),
                "云镜任务": result.job_id or "-",
                "传输": result.transport or "-",
                "本地判定": str(record.get("scan_verdict") or "-"),
            }
            if result.artifacts:
                details["衍生物"] = str(len(result.artifacts))
            ips = [value for item in actions if item.get("action") == "block-network"
                   for value in (item.get("added") or [])]
            if ips:
                details["封禁 IP"] = "、".join(ips[:8]) + (" 等" if len(ips) > 8 else "")
            network_errors = [str(item.get("error") or "")
                              for item in network_actions if item.get("error")]
            if network_errors:
                details["封禁失败"] = "；".join(network_errors[:3])
            event = SecurityEvent(
                category=CAT_VIRUS, function=FUNC_SCAN,
                subject=Path(str(record.get("path") or "")).name or "样本",
                action="云镜沙箱判定", result=result_text,
                details=details, source_path=str(record.get("path") or ""))
            security_log = SecurityLog(log_path).load()
            security_log.append(event)
            security_log.flush()
        except Exception:  # noqa: BLE001 - 日志失败不影响响应
            log.debug("安全日志写入失败", exc_info=True)

    # ------------------------------------------------------------------ management
    def jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._store.list(limit)

    def job(self, job_id: str) -> dict[str, Any] | None:
        return self._store.get(job_id)

    def clear(self) -> int:
        return self._store.clear()

    def cancel(self, job_id: str) -> dict[str, Any]:
        record = self._store.get(job_id)
        if record is None:
            for item in self._store.list(200):
                if str(item.get("job_id") or "") == job_id:
                    record = item
                    break
        if record is None:
            return {"ok": False, "error": "未知云镜任务"}
        local_id = str(record.get("id") or "")
        self._cancel_ids.add(local_id)
        cloud_job_id = str(record.get("job_id") or "")
        if not cloud_job_id:
            with self._lock:
                if self._active.get("id") == local_id:
                    cloud_job_id = str(self._active.get("cloud_job_id") or "")
        if cloud_job_id:
            try:
                client = self._client_factory()
                client.cancel(cloud_job_id)
            except Exception as exc:  # noqa: BLE001
                log.debug("云镜取消请求失败: %s", exc)
        self._store.update(local_id, status="cancelling")
        return {"ok": True, "job": self._store.get(local_id),
                "cloud_job_id": cloud_job_id}

    def retry(self, job_id: str) -> dict[str, Any]:
        record = self._store.get(job_id)
        if record is None:
            return {"ok": False, "error": "未知云镜任务"}
        return self.submit(record.get("path") or "", source="retry", force=True,
                           dedupe=False, reason=f"retry {job_id}")

    def status(self) -> dict[str, Any]:
        with self._lock:
            active = dict(self._active)
            counters = dict(self._counters)
            health = dict(self._health)
        return {
            "ok": True,
            "queue": self._queue.qsize(),
            "worker": bool(self._worker and self._worker.is_alive()),
            "active": active,
            "counters": counters,
            "health": health,
            "settings": self.settings(),
        }

    # ------------------------------------------------------------------ health
    @staticmethod
    def _default_hash_filter() -> Any:
        from ..rules.hashes import HashFilter

        return HashFilter.from_files()

    def _health_loop(self) -> None:
        last_error = ""
        while not self._stop.is_set():
            policy = self._policy()
            interval = int(policy.get("keepalive_interval_s") or 120)
            checked = time.time()
            try:
                client = self._client_factory()
                info = client.info()
                ok = bool(info.get("ok"))
                error = "" if ok else str(info.get("error") or "连接失败")
                reconnects = 0
                if not ok and policy.get("auto_reconnect"):
                    try:
                        connected = client.connect(save=False)
                        reconnects = 1 if connected.get("ok") else 0
                        ok = bool(connected.get("ok"))
                        if ok:
                            info = connected.get("info") or {}
                            error = ""
                    except Exception as exc:  # noqa: BLE001
                        error = f"{type(exc).__name__}: {exc}"
                health = {
                    "ok": ok,
                    "checked_at": checked,
                    "error": error,
                    "agent": str(info.get("agent") or ""),
                    "version": str(info.get("version") or ""),
                    "reconnects": reconnects,
                }
                changed = (ok != self._health.get("ok")
                           or error != self._health.get("error")
                           or bool(reconnects))
                self._health = health
                if changed:
                    self._emit("health", message=("云镜 agent 在线" if ok
                                                  else f"云镜 agent 不可用：{error}"),
                               health=health)
                last_error = error
            except Exception as exc:  # noqa: BLE001
                self._health = {"ok": False, "checked_at": checked,
                                "error": f"{type(exc).__name__}: {exc}",
                                "agent": "", "version": "", "reconnects": 0}
                if str(self._health["error"]) != last_error:
                    self._emit("health", message=f"云镜健康检查失败：{exc}",
                               health=dict(self._health))
                    last_error = str(self._health["error"])
            if self._stop.wait(interval):
                break

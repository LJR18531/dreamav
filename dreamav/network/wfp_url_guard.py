"""Kernel-level malicious website enforcement for DreamAVWfp 2.0.0+.

The user-mode URL library (hundreds of thousands of domains) is hashed into a
sorted FNV-1a 64-bit table and pushed to the WFP driver. The driver inspects
outbound DNS queries, TLS ClientHello SNI and HTTP Host headers and drops the
packet before it leaves the machine, independent of any browser extension.

This module owns the background synchronizer that re-sends the library after
a driver reload/reboot and follows URL library updates. It never raises into
the GUI/service path; failures are reported in ``status()``.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterable
from typing import Any

from ..scan import url_library
from . import wfp_client as abi

_CATEGORY_PRIORITY = {"ransomware": 0, "malware": 1, "scam": 2, "phishing": 3}
_DEFAULT_INTERVAL = 15.0


def _library_stamp() -> tuple[Any, ...]:
    paths = [url_library.URL_LIBRARY_FILE,
             url_library.URL_LIBRARY_FILE.with_name(url_library.URL_LIBRARY_FILE.name + ".gz"),
             url_library.URL_LIBRARY_FILE.with_name(url_library.URL_LIBRARY_FILE.name + ".index.json")]
    stamp: list[Any] = []
    for path in paths:
        try:
            stat = path.stat()
            stamp.append((path.name, stat.st_mtime_ns, stat.st_size))
        except OSError:
            stamp.append((path.name, None, None))
    return tuple(stamp)


def select_driver_domains(data: dict[str, Any], limit: int = abi.MAX_URL_DOMAINS) -> list[str]:
    """Normalize and cap the library, prioritizing high-confidence categories."""
    entries = data.get("entries")
    if limit <= 0:
        return []
    if isinstance(entries, list) and entries:
        candidates: list[tuple[int, int, str]] = []
        for index, item in enumerate(entries):
            if not isinstance(item, dict):
                continue
            domain = abi.normalize_url_domain(item.get("domain") or "")
            if not domain or "." not in domain:
                continue
            categories = item.get("categories") or ()
            priority = min((_CATEGORY_PRIORITY.get(str(cat).lower(), 9)
                            for cat in categories), default=9)
            candidates.append((priority, index, domain))
        if len(candidates) > limit:
            candidates.sort(key=lambda row: (row[0], row[1]))
        ordered = candidates
    else:
        ordered = [(9, index, abi.normalize_url_domain(raw))
                   for index, raw in enumerate(data.get("domains") or ())]
        ordered = [row for row in ordered if row[2] and "." in row[2]]
    seen: set[str] = set()
    result: list[str] = []
    for _, _, domain in ordered:
        if domain in seen:
            continue
        seen.add(domain)
        result.append(domain)
        if len(result) >= limit:
            break
    return result


class UrlDriverGuard:
    def __init__(self, interval: float = _DEFAULT_INTERVAL) -> None:
        self._interval = max(2.0, float(interval))
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._state_lock = threading.RLock()
        self._sync_lock = threading.Lock()
        self._last_stamp: tuple[Any, ...] | None = None
        self._last_synced_count = -1
        # 区分最近一次下发的是完整网址库还是调用方临时指定的域名列表；
        # 临时列表不能复用完整网址库的“库未变化”快速返回，否则会误以为
        # 驱动里仍是完整库而停止同步。
        self._last_sync_was_library = False
        self._state: dict[str, Any] = {
            "running": False, "synced": False, "enforcement": False,
            "count": 0, "library_count": 0, "truncated": 0,
            "active": False, "available": None, "driver_version": "",
            "generation": 0, "inspected": 0, "dns_blocked": 0,
            "tls_blocked": 0, "http_blocked": 0, "blocked_total": 0,
            "last_sync": "", "last_error": "",
        }

    def status(self) -> dict[str, Any]:
        with self._state_lock:
            state = dict(self._state)
            state["running"] = bool(self._thread is not None and self._thread.is_alive())
            return state

    def _update(self, **values: Any) -> dict[str, Any]:
        with self._state_lock:
            self._state.update(values)
            return self.status()

    def start(self) -> None:
        with self._state_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._loop, name="url-driver-guard", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)
        with self._state_lock:
            if thread is None or not thread.is_alive():
                self._thread = None

    def notify(self) -> None:
        self._wake.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            # 先清除唤醒标记再同步：同步期间到达的 notify() 会让下面的
            # wait() 立即返回并触发下一轮，不会被 wait 后的 clear() 吞掉。
            self._wake.clear()
            try:
                self.sync_once()
            except Exception as exc:  # noqa: BLE001 - 后台同步不能让服务退出
                self._update(last_error=f"{type(exc).__name__}: {exc}")
            if self._stop.is_set():
                break
            self._wake.wait(self._interval)

    def sync_once(self, *, domains: Iterable[str] | None = None, force: bool = False,
                  client_factory: Any = None) -> dict[str, Any]:
        with self._sync_lock:
            factory = client_factory or abi.WfpClient
            try:
                with factory(write=True) as client:
                    version = client.version()
                    capabilities = version.get("capabilities") or {}
                    if not capabilities.get("url_filter"):
                        state = self._update(
                            available=False, synced=False, enforcement=False,
                            active=False, driver_version=str(version.get("version") or ""),
                            last_error="DreamAVWfp 驱动不支持内核恶意网址过滤（需要 2.0.0+）")
                        return {"ok": False, "changed": False, **state}
                    driver_state = client.url_filter_status()
                    stamp: tuple[Any, ...] | None = None
                    library_count = 0
                    if domains is None:
                        stamp = _library_stamp()
                        with self._state_lock:
                            same = (not force and self._last_sync_was_library and
                                    stamp == self._last_stamp and
                                    driver_state["count"] == self._last_synced_count)
                        if same:
                            return self._update(
                                available=True, synced=True,
                                enforcement=driver_state["count"] > 0, active=driver_state["count"] > 0,
                                driver_version=str(version.get("version") or ""),
                                count=driver_state["count"], generation=driver_state["generation"],
                                inspected=driver_state["inspected"],
                                dns_blocked=driver_state["dns_blocked"],
                                tls_blocked=driver_state["tls_blocked"],
                                http_blocked=driver_state["http_blocked"],
                                blocked_total=driver_state["blocked_total"],
                                last_error="")
                        data = url_library.load()
                        raw_domains = data.get("domains") or []
                        library_count = len(raw_domains)
                        selected = select_driver_domains(data, abi.MAX_URL_DOMAINS)
                        # url_library.load() may dedupe/normalize; library_count is its count.
                        if int(data.get("count") or 0):
                            library_count = int(data.get("count") or library_count)
                    else:
                        normalized: list[str] = []
                        seen: set[str] = set()
                        for raw in domains:
                            domain = abi.normalize_url_domain(raw)
                            if domain and "." in domain and domain not in seen:
                                seen.add(domain)
                                normalized.append(domain)
                        selected = normalized[:abi.MAX_URL_DOMAINS]
                        library_count = len(normalized)
                        force = True
                    if not selected:
                        final = client.clear_url_filter()
                    else:
                        final = client.set_url_filter(selected)
                    if final["count"] != len(selected):
                        raise OSError("DreamAVWfp 恶意网址过滤响应与下发数量不一致")
                    truncated = max(0, library_count - len(selected))
                    with self._state_lock:
                        if domains is None:
                            self._last_stamp = stamp
                            self._last_sync_was_library = True
                        else:
                            self._last_stamp = None
                            self._last_sync_was_library = False
                        self._last_synced_count = final["count"]
                        self._state.update({
                            "available": True, "synced": True,
                            "enforcement": final["count"] > 0, "active": final["count"] > 0,
                            "count": final["count"], "library_count": library_count,
                            "truncated": truncated,
                            "driver_version": str(version.get("version") or ""),
                            "generation": final["generation"],
                            "inspected": final["inspected"],
                            "dns_blocked": final["dns_blocked"],
                            "tls_blocked": final["tls_blocked"],
                            "http_blocked": final["http_blocked"],
                            "blocked_total": final["blocked_total"],
                            "last_sync": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "last_error": "",
                        })
                    return {"ok": True, "changed": True, **self.status()}
            except Exception as exc:  # noqa: BLE001 - 驱动未加载/旧版时保持可重试状态
                return {"ok": False, "changed": False,
                        **self._update(available=False, synced=False, enforcement=False,
                                       active=False,
                                       last_error=f"{type(exc).__name__}: {exc}")}


_guard = UrlDriverGuard()


def start() -> None:
    _guard.start()


def stop() -> None:
    _guard.stop()


def notify() -> None:
    _guard.notify()


def status() -> dict[str, Any]:
    return _guard.status()


def sync_once(**kwargs: Any) -> dict[str, Any]:
    return _guard.sync_once(**kwargs)

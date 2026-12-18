"""Small ETW trace backend using logman/tracerpt.

This is a real ETW capture path, but it is *file-based*, not a live PPL ETW-TI
consumer. The secure `Microsoft-Windows-Threat-Intelligence` provider may still
deny logman access even with test signing; that error is returned honestly.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

PROVIDERS = {
    "etw-ti": {
        "name": "Microsoft-Windows-Threat-Intelligence",
        "guid": "{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}",
    },
    "sysmon": {
        "name": "Microsoft-Windows-Sysmon",
        "guid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}",
    },
    "powershell": {
        "name": "Microsoft-Windows-PowerShell",
        "guid": "{A0C1853B-5C40-4B15-8766-3CF1C58F985A}",
    },
    # 普通（非 PPL）ETW provider：用于离线进程/映像事件采集。
    "kernel-process": {
        "name": "Microsoft-Windows-Kernel-Process",
        "guid": "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}",
    },
}


class EtwError(RuntimeError):
    pass


def _run(args: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)


def _is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def probe() -> dict[str, Any]:
    checks: dict[str, Any] = {}
    for key, item in PROVIDERS.items():
        try:
            proc = _run(["logman", "query", "providers", item["guid"]], timeout=15)
            checks[key] = {"provider": item["name"], "guid": item["guid"],
                           "available": "Microsoft-Windows" in (proc.stdout or "")
                           or item["name"] in (proc.stdout or ""),
                           "error": "" if proc.returncode == 0 else (proc.stderr or "").strip()[:200]}
        except Exception as exc:  # noqa: BLE001
            checks[key] = {"available": False, "error": f"{type(exc).__name__}: {exc}"}
    sidecar: dict[str, Any] = {"available": False, "path": "", "error": ""}
    try:
        from . import etw_sidecar

        path = etw_sidecar.sidecar_path()
        sidecar = {"available": etw_sidecar.available(), "path": str(path),
                   "admin": etw_sidecar.is_admin(), "error": ""}
    except Exception as exc:  # noqa: BLE001 - 状态页不能因 sidecar 探测失败而崩
        sidecar["error"] = f"{type(exc).__name__}: {exc}"
    return {"ok": True, "admin": _is_admin(), "test_signing": _test_signing(),
            "providers": checks, "backend": "logman/tracerpt", "sidecar": sidecar,
            "note": "ETW-TI 是受保护提供程序；logman/tracerpt 路径仍会被拒绝。"
                    "实验性实时路径由自保护 sidecar（--provider etw-ti --self-ppl）"
                    "提供，需要 DreamAVKernel 已加载。"}


def capabilities() -> dict[str, Any]:
    """诚实的能力矩阵：文件式普通 ETW 可用；官方 ETW-TI 授权不可得。

    ``etw_ti`` 表示“官方/受信任的 ETW-TI 访问”，仍为 False；``etw_ti_experimental``
    表示自保护 sidecar 是否就绪（真正能否订阅还取决于 DreamAVKernel 是否加载）。
    """
    try:
        from . import etw_sidecar

        live = bool(etw_sidecar.available())
    except Exception:  # noqa: BLE001
        live = False
    return {
        "etw_file": True,
        "etw_ti": False,
        "etw_ti_experimental": live,
        "etw_live_kernel_process": live,
        "backend": "logman/tracerpt",
        "live_backend": "rust-sidecar" if live else "",
        "reason": ("ETW-TI 是 PPL/Microsoft 受保护 provider；testsigning 不会授予官方访问权限。"
                   "本仓库的 PPL-like 自保护 + sidecar 可实验性订阅，但需要 DreamAVKernel，"
                   "且任何内核驱动都能撤销该 patch。"),
        "providers": sorted(PROVIDERS),
    }


def _test_signing() -> bool:
    try:
        proc = _run(["bcdedit", "/enum", "{current}"], timeout=10)
        return "testsigning             Yes" in (proc.stdout or "")
    except Exception:
        return False


class TraceSession:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._name = ""
        self._etl = Path()
        self._provider = ""
        self._started_at = 0.0
        self._events: list[dict[str, Any]] = []
        self._error = ""

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {"ok": True, "running": bool(self._name),
                    "provider": self._provider, "started_at": self._started_at,
                    "events": len(self._events), "error": self._error}

    def start(self, provider: str = "etw-ti", keywords: str = "0xffffffffffffffff",
              level: int = 5, max_mb: int = 64) -> dict[str, Any]:
        key = str(provider or "").lower()
        item = PROVIDERS.get(key)
        if item is None:
            return {"ok": False, "error": "未知 ETW provider"}
        if not _is_admin():
            return {"ok": False, "error": "ETW 捕获需要管理员权限"}
        with self._lock:
            if self._name:
                return {"ok": False, "error": "ETW 会话已在运行"}
            name = f"DreamAV-ETW-{int(time.time())}"
            root = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "DreamAV" / "etw"
            root.mkdir(parents=True, exist_ok=True)
            etl = root / f"{name}.etl"
            try:
                proc = _run([
                    "logman", "create", "trace", name,
                    "-p", item["guid"], str(keywords), hex(int(level)),
                    "-o", str(etl), "-f", "bincirc", "-max", str(int(max_mb)), "-ets",
                ], timeout=30)
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            if proc.returncode != 0:
                return {"ok": False, "error": (proc.stderr or proc.stdout or "logman 启动失败").strip()[:500]}
            self._name = name
            self._etl = etl
            self._provider = key
            self._started_at = time.time()
            self._events = []
            self._error = ""
            return {"ok": True, "session": name, "provider": key, "etl": str(etl)}

    def stop(self) -> dict[str, Any]:
        with self._lock:
            name = self._name
            etl = self._etl
            provider = self._provider
            if not name:
                return {"ok": True, "events": []}
            try:
                _run(["logman", "stop", name, "-ets"], timeout=30)
            except Exception:
                pass
            try:
                _run(["logman", "delete", name, "-ets"], timeout=30)
            except Exception:
                pass
            self._name = ""
            self._etl = Path()
            self._provider = ""
        events: list[dict[str, Any]] = []
        if etl.is_file():
            try:
                xml_path = etl.with_suffix(".xml")
                proc = _run(["tracerpt", str(etl), "-o", str(xml_path), "-of", "XML", "-y"], timeout=90)
                if proc.returncode == 0 and xml_path.is_file():
                    events = _parse_events(xml_path)
                    xml_path.unlink(missing_ok=True)
            except Exception as exc:  # noqa: BLE001
                self._error = f"{type(exc).__name__}: {exc}"
        with self._lock:
            self._events = events[:2000]
        return {"ok": True, "provider": provider, "events": len(events),
                "error": self._error, "etl": str(etl)}

    def events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events[-max(1, min(1000, int(limit))):])


def _parse_events(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        return rows
    for event in root.iter():
        if not event.tag.endswith("Event"):
            continue
        system = next((child for child in event if child.tag.endswith("System")), None)
        if system is None:
            continue
        values: dict[str, Any] = {}
        for node in system:
            tag = node.tag.rsplit("}", 1)[-1]
            if tag == "Provider":
                values["Provider"] = node.attrib.get("Name", "")
            elif tag == "TimeCreated":
                values["TimeCreated"] = node.attrib.get("SystemTime", "")
            elif tag == "Execution":
                values["Execution"] = node.attrib.get("ProcessID", "")
            else:
                name = node.attrib.get("Name") or tag
                values[name] = (node.text or "").strip()
        fields: dict[str, str] = {}
        for data in event.iter():
            if not data.tag.endswith("Data"):
                continue
            name = data.attrib.get("Name")
            if name:
                fields[name] = (data.text or "").strip()[:2000]
        rows.append({
            "provider": values.get("Provider", ""),
            "event_id": values.get("EventID", ""),
            "time": values.get("TimeCreated", ""),
            "process_id": values.get("Execution", ""),
            "fields": fields,
        })
    return rows

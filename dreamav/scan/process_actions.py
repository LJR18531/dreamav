"""从网络连接视图结束进程（只允许普通用户进程，不碰系统关键进程）。

这是有破坏性的动作，因此：
- 必须有明确确认（UI confirm）；
- 拒绝 PID 0/4、当前进程、内核/会话核心进程；
- 校验 PID + 进程名/路径，降低 PID 复用误杀；
- 只写本机 audit JSONL，不上传。
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

try:
    import psutil
except Exception:  # noqa: BLE001
    psutil = None  # type: ignore[assignment]

from ..config import DATA_DIR

AUDIT_FILE = DATA_DIR / "logs" / "process_actions.jsonl"
_CRITICAL_NAMES = {
    "system", "registry", "idle", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "winlogon.exe",
}


def _audit(payload: dict[str, Any]) -> None:
    try:
        AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_FILE.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _forensics_summary(forensics: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(forensics, dict):
        return None
    manifest = forensics.get("manifest") if isinstance(forensics.get("manifest"), dict) else {}
    return {
        "ok": bool(forensics.get("ok")),
        "directory": forensics.get("directory"),
        "regions": int(forensics.get("regions") or len(manifest.get("regions") or [])),
        "total_bytes": int(forensics.get("total_bytes") or manifest.get("total_bytes") or 0),
        "peb_findings": len(forensics.get("peb_findings") or manifest.get("peb_findings") or []),
        "error": forensics.get("error") or (manifest.get("errors") or [None])[0],
    }


def terminate(pid: int, *, expected_name: str = "",
              expected_exe: str = "",
              capture_forensics: bool = True,
              forensics_dir: str | None = None,
              max_forensics_bytes: int = 16 * 1024 * 1024) -> dict[str, Any]:
    if psutil is None:
        return {"ok": False, "error": "psutil 不可用"}
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return {"ok": False, "error": "PID 无效"}
    if pid <= 4:
        return {"ok": False, "error": "拒绝结束系统关键进程"}
    if pid == os.getpid():
        return {"ok": False, "error": "拒绝结束 DreamAV 自身"}
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        exe = ""
        try:
            exe = proc.exe()
        except (psutil.AccessDenied, OSError):
            pass
        if name.lower() in _CRITICAL_NAMES:
            return {"ok": False, "error": f"拒绝结束系统关键进程 {name}"}
        if expected_name and expected_name.lower() != name.lower():
            return {"ok": False, "error": "PID 已被复用，进程名不匹配，已取消"}
        if expected_exe and exe and os.path.normcase(exe) != os.path.normcase(expected_exe):
            return {"ok": False, "error": "PID 已被复用，可执行路径不匹配，已取消"}
        forensics: dict[str, Any] | None = None
        if capture_forensics:
            try:
                from ..forensics import pre_termination_capture
                forensics = pre_termination_capture(
                    pid, out_dir=forensics_dir, reason="pre_terminate",
                    max_total_bytes=max(0, int(max_forensics_bytes)))
            except Exception as exc:  # noqa: BLE001
                forensics = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except psutil.TimeoutExpired:
            pass
        running = False
        try:
            running = proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            running = False
        if running:
            payload = {
                "ts": round(time.time(), 3), "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                "action": "terminate", "pid": pid, "name": name, "exe": exe, "ok": False,
                "error": "terminate requested but process still running",
                "forensics": _forensics_summary(forensics),
            }
            _audit(payload)
            return {"ok": False, "pid": pid, "name": name,
                    "error": "已请求终止，但进程仍在运行", "forensics": forensics}
        payload = {
            "ts": round(time.time(), 3), "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "action": "terminate", "pid": pid, "name": name, "exe": exe, "ok": True,
            "forensics": _forensics_summary(forensics),
        }
        _audit(payload)
        return {"ok": True, "pid": pid, "name": name, "exe": exe,
                "forensics": forensics}
    except psutil.NoSuchProcess:
        return {"ok": False, "error": "进程已退出"}
    except psutil.AccessDenied:
        return {"ok": False, "error": "权限不足；请以管理员身份运行 DreamAV"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

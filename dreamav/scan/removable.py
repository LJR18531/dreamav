"""可移动盘（U 盘/移动硬盘）接入检测。

只做「发现新盘符 + 提示用户扫描」，不自动执行、不读盘内容。Windows 上用
``GetDriveTypeW`` 判断 ``DRIVE_REMOVABLE``；非 Windows/无盘时返回空列表。
"""

from __future__ import annotations

import ctypes
import os
import string
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

DRIVE_REMOVABLE = 2
_DRIVE_LABELS = {2: "可移动盘", 3: "本地磁盘", 4: "网络驱动器", 5: "光驱", 6: "内存盘"}


def _volume_label(root: str) -> str:
    if os.name != "nt":
        return ""
    try:
        buffer = ctypes.create_unicode_buffer(261)
        filesystem = ctypes.create_unicode_buffer(64)
        serial = ctypes.c_uint32()
        max_component = ctypes.c_uint32()
        flags = ctypes.c_uint32()
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(root), buffer, len(buffer), ctypes.byref(serial),
            ctypes.byref(max_component), ctypes.byref(flags), filesystem,
            len(filesystem),
        )
        return buffer.value if ok else ""
    except Exception:  # noqa: BLE001
        return ""


def _space(root: str) -> tuple[int, int]:
    if os.name != "nt":
        return 0, 0
    try:
        free = ctypes.c_ulonglong()
        total = ctypes.c_ulonglong()
        ok = ctypes.windll.kernel32.GetDiskFreeSpaceExW(
            ctypes.c_wchar_p(root), ctypes.byref(free),
            ctypes.byref(total), None,
        )
        return (int(free.value), int(total.value)) if ok else (0, 0)
    except Exception:  # noqa: BLE001
        return 0, 0


def list_removable_drives() -> list[dict[str, Any]]:
    """返回当前可移动盘；包含盘符、卷标、剩余/总空间。"""
    if os.name != "nt":
        return []
    out: list[dict[str, Any]] = []
    try:
        mask = int(ctypes.windll.kernel32.GetLogicalDrives())
    except Exception:  # noqa: BLE001
        mask = 0
    for index, letter in enumerate(string.ascii_uppercase):
        if not (mask & (1 << index)):
            continue
        root = f"{letter}:\\"
        try:
            drive_type = int(ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)))
        except Exception:  # noqa: BLE001
            continue
        if drive_type != DRIVE_REMOVABLE:
            continue
        free, total = _space(root)
        out.append({
            "drive": root,
            "letter": letter,
            "label": _volume_label(root),
            "type": drive_type,
            "type_label": _DRIVE_LABELS.get(drive_type, "可移动盘"),
            "free_bytes": free,
            "total_bytes": total,
            "free_gb": round(free / 1024 ** 3, 2) if free else 0.0,
            "total_gb": round(total / 1024 ** 3, 2) if total else 0.0,
        })
    return out


class RemovableWatcher:
    """轮询盘符变化；``poll_once`` 可在测试里直接驱动。"""

    def __init__(self, on_event: Callable[[dict[str, Any]], None],
                 interval: float = 5.0,
                 provider: Callable[[], list[dict[str, Any]]] | None = None) -> None:
        self._on_event = on_event
        self._interval = max(1.0, float(interval))
        self._provider = provider or list_removable_drives
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.RLock()
        self._snapshot: dict[str, dict[str, Any]] = {}
        self._events = 0
        self._last_error = ""
        self._started_at = 0.0

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _current(self) -> dict[str, dict[str, Any]]:
        try:
            return {str(item.get("drive") or "").upper(): item
                    for item in self._provider() if item.get("drive")}
        except Exception as exc:  # noqa: BLE001
            self._last_error = f"{type(exc).__name__}: {exc}"
            return {}

    def poll_once(self) -> list[dict[str, Any]]:
        current = self._current()
        with self._lock:
            previous = dict(self._snapshot)
            self._snapshot = current
        emitted: list[dict[str, Any]] = []
        for drive, info in current.items():
            if drive not in previous:
                event = {"action": "arrived", **info}
                emitted.append(event)
        for drive, info in previous.items():
            if drive not in current:
                emitted.append({"action": "removed", **info})
        for event in emitted:
            self._events += 1
            try:
                self._on_event(event)
            except Exception as exc:  # noqa: BLE001
                self._last_error = f"{type(exc).__name__}: {exc}"
        return emitted

    def _loop(self) -> None:
        self.poll_once()  # 建立基线：启动前已插着的盘不当作新插入
        while not self._stop.wait(self._interval):
            self.poll_once()

    def start(self) -> "RemovableWatcher":
        with self._lock:
            if self.running:
                return self
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, name="removable-watch", daemon=True)
            self._thread.start()
            self._started_at = time.time()
        return self

    def stop(self) -> None:
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(1.5)

    def status(self) -> dict[str, Any]:
        with self._lock:
            drives = list(self._snapshot.values())
        return {
            "running": self.running,
            "drives": drives,
            "events": self._events,
            "interval_s": self._interval,
            "started_at": self._started_at,
            "last_error": self._last_error,
        }


def eject_drive(drive: str) -> dict[str, Any]:
    """请求 Windows 安全弹出可移动盘；不强制卸载、不结束占用进程。

    使用 Shell 的 ``Eject`` 谓词（与资源管理器右键「弹出」同一条路径），
    由系统判断卷是否可安全移除。返回 ``requested`` 而不是谎称“必然成功”。
    """
    root = str(drive or "").strip().upper()
    if len(root) == 2 and root[1] == ":":
        root += "\\"
    if not (len(root) == 3 and root[1] == ":" and root[2] == "\\"):
        return {"ok": False, "error": "盘符格式应为 E:\\"}
    current = {item["drive"].upper() for item in list_removable_drives()}
    if root not in current:
        return {"ok": False, "drive": root, "error": "当前不是可移动盘或盘符不存在"}
    if os.name != "nt":
        return {"ok": False, "drive": root, "error": "仅 Windows 支持安全弹出"}
    script = (
        "$ErrorActionPreference='Stop';"
        "$shell=New-Object -ComObject Shell.Application;"
        f"$item=$shell.Namespace(17).ParseName('{root[0]}:') ;"
        "if($null -eq $item){exit 2};"
        "$item.InvokeVerb('Eject');"
        "exit 0"
    )
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "drive": root, "error": f"{type(exc).__name__}: {exc}"}
    time.sleep(1.0)
    still = root in {item["drive"].upper() for item in list_removable_drives()}
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()[:300]
        return {"ok": False, "drive": root, "requested": True, "still_present": still,
                "error": detail or f"Shell Eject 返回 {completed.returncode}"}
    return {
        "ok": True,
        "drive": root,
        "requested": True,
        "still_present": still,
        "message": "已向系统发送安全弹出请求；若仍有文件占用，系统会拒绝，请关闭占用程序后重试。",
    }


def drive_for_path(path: str | Path) -> str:
    raw = os.path.abspath(str(path))
    return (os.path.splitdrive(raw)[0] + "\\").upper()

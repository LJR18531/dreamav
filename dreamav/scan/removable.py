"""可移动盘（U 盘/移动硬盘）接入检测。

只做「发现新盘符 + 提示用户扫描」，不自动执行、不读盘内容。Windows 上用
``GetDriveTypeW`` 判断 ``DRIVE_REMOVABLE``；非 Windows/无盘时返回空列表。
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import re
import string
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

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

    def start(self) -> RemovableWatcher:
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


# ------------------------------------------------------------------ autorun.inf 巡检
MAX_AUTORUN_BYTES = 256 * 1024
MAX_HASH_BYTES = 32 * 1024 * 1024
_EXECUTABLE_EXTENSIONS = {
    ".exe", ".com", ".scr", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".ps1", ".msi", ".msp", ".lnk", ".hta", ".jar", ".cpl", ".dll",
}
_SUSPICIOUS_COMMAND_TOKENS = (
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "certutil", "bitsadmin", "schtasks", "cmd.exe", "cmd /c", "cmd /k", "wmic",
    "-encodedcommand", "-enc ", "-w hidden", "http://", "https://", "\\\\",
)
_RISK_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}


def _decode_inf(raw: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-16", "mbcs", "gbk"):
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def _split_inf_entries(text: str) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    section = ""
    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("\ufeff")
        if not line or line.startswith(";") or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1].strip()
        if not key or not value:
            continue
        entries.append({"section": section, "key": key, "value": value})
    return entries


def _command_target(command: str) -> str:
    text = str(command or "").strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        target = text[1:end] if end > 0 else text[1:]
    else:
        target = text.split()[0]
    return target.strip().strip('"').strip()


def _safe_target_path(root: Path, target: str) -> Path | None:
    if not target:
        return None
    if target.startswith("\\\\.\\") or target.startswith("//./"):
        return None
    if target.startswith("\\\\") or target.startswith("//"):
        return None
    normalized = target.replace("\\", os.sep)
    try:
        base = root.resolve()
        candidate = Path(normalized) if (re.match(r"^[a-zA-Z]:[\\/]", target)
                                          or normalized.startswith(os.sep)) else (base / normalized.lstrip(os.sep))
        resolved = candidate.resolve()
        resolved.relative_to(base)
        return resolved
    except (OSError, ValueError):
        return None


def _hash_file(path: Path, max_bytes: int = MAX_HASH_BYTES) -> tuple[str, int]:
    try:
        size = path.stat().st_size
        if size > max_bytes:
            return "", size
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest(), size
    except OSError:
        return "", 0


def inspect_autorun(root: str | Path, *, hash_targets: bool = False) -> dict[str, Any]:
    """只读检查指定根目录下的 ``autorun.inf``，不执行其中任何命令。

    识别自动执行键（``open`` / ``shellexecute`` / ``shell\\*\\command``）、
    可执行目标、脚本解释器/下载器命令、绝对路径与 UNC 路径等风险线索。
    """
    base = Path(root)
    inf_path = base / "autorun.inf"
    if not inf_path.is_file():
        return {"ok": True, "present": False, "path": str(inf_path), "risk": "none",
                "severity": "none", "score": 0, "reasons": [], "commands": [],
                "entries": [], "targets": []}
    try:
        stat = inf_path.stat()
        with inf_path.open("rb") as handle:
            raw = handle.read(MAX_AUTORUN_BYTES + 1)
    except OSError as exc:
        return {"ok": False, "present": True, "path": str(inf_path),
                "error": f"{type(exc).__name__}: {exc}", "risk": "low",
                "severity": "low", "score": 0, "reasons": ["无法读取 autorun.inf"],
                "commands": [], "entries": [], "targets": []}
    truncated = len(raw) > MAX_AUTORUN_BYTES
    if truncated:
        raw = raw[:MAX_AUTORUN_BYTES]
    text = _decode_inf(raw)
    entries = _split_inf_entries(text)
    inf_sha = hashlib.sha256(raw).hexdigest()

    commands: list[dict[str, Any]] = []
    targets: list[dict[str, Any]] = []
    icon_target = ""
    reasons: list[str] = []
    suspicious = False
    for entry in entries:
        section = entry["section"]
        key = entry["key"]
        value = entry["value"]
        is_command = (
            (section == "autorun" and (key == "open" or key == "shellexecute"
                                       or (key.startswith("shell") and key.endswith("command"))))
            or (section.startswith("shell") and key == "command")
        )
        if is_command:
            target = _command_target(value)
            lower_cmd = value.lower()
            hit_tokens = [token for token in _SUSPICIOUS_COMMAND_TOKENS if token in lower_cmd]
            target_path = _safe_target_path(base, target)
            exists = bool(target_path and target_path.is_file())
            ext = Path(target.replace("\\", "/")).suffix.lower() if target else ""
            executable = ext in _EXECUTABLE_EXTENSIONS
            target_sha = ""
            target_size = 0
            if exists and target_path is not None:
                try:
                    target_size = int(target_path.stat().st_size)
                except OSError:
                    target_size = 0
                if hash_targets:
                    target_sha, target_size = _hash_file(target_path)
            command_risks: list[str] = []
            if hit_tokens:
                command_risks.append("命令包含脚本解释器/下载器/隐藏窗口特征：" + ", ".join(hit_tokens[:4]))
                suspicious = True
            if executable:
                command_risks.append("目标为可执行/脚本文件")
            if exists:
                command_risks.append("引用的目标文件存在")
            elif executable:
                command_risks.append("引用的可执行目标不在该盘根目录内或当前不存在")
            if target and (re.match(r"^[a-zA-Z]:", target) or target.startswith("\\\\")):
                command_risks.append("使用绝对路径或 UNC 路径")
                suspicious = True
            if target and ".." in target.replace("\\", "/").split("/"):
                command_risks.append("路径包含目录穿越")
                suspicious = True
            commands.append({
                "section": section, "key": key, "command": value, "target": target,
                "target_exists": exists, "target_size": target_size, "target_sha256": target_sha,
                "executable": executable, "risks": command_risks,
            })
            targets.append({"target": target, "exists": exists, "size": target_size,
                            "sha256": target_sha, "executable": executable})
        elif section == "autorun" and key == "icon":
            icon_target = value
            if Path(value.replace("\\", "/")).suffix.lower() in _EXECUTABLE_EXTENSIONS:
                reasons.append("icon 指向可执行/脚本文件，可能被滥用于伪装图标")
                suspicious = True

    if truncated:
        reasons.append("autorun.inf 超过 256 KB，异常偏大，可能隐藏额外内容")
        suspicious = True
    if commands:
        if any(cmd["executable"] and cmd["target_exists"] for cmd in commands):
            reasons.insert(0, "存在自动执行命令且引用的可执行文件在盘内存在")
        if any(cmd["executable"] for cmd in commands):
            reasons.insert(0, "autorun.inf 包含可执行/脚本自动运行入口")
        if suspicious:
            reasons.insert(0, "autorun.inf 含高危命令特征（解释器/隐藏执行/远程路径或异常内容）")

    if suspicious:
        severity, score = "high", 90
    elif commands and any(cmd["executable"] for cmd in commands):
        severity, score = "high", 80
    elif commands:
        severity, score = "medium", 55
    elif reasons:
        severity, score = "low", 20
    else:
        severity, score = "low", 10
        reasons.append("autorun.inf 存在，但未见自动执行命令（仅标签/图标等）")
    if not reasons:
        reasons.append("autorun.inf 存在，包含自动执行入口")

    return {
        "ok": True,
        "present": True,
        "path": str(inf_path),
        "size": stat.st_size,
        "truncated": truncated,
        "sha256": inf_sha,
        "entries": entries,
        "commands": commands,
        "targets": targets,
        "icon": icon_target,
        "risk": severity,
        "severity": severity,
        "score": score,
        "reasons": reasons,
    }


def autorun_policy_status() -> dict[str, Any]:
    """只读读取当前用户/系统的 AutoRun 策略值，仅作参考，不修改注册表。"""
    if os.name != "nt":
        return {"ok": True, "supported": False}
    try:
        import winreg
    except ImportError:
        return {"ok": True, "supported": False}
    values: dict[str, Any] = {}
    disabled = False
    for label, hive, subkey in (
        ("user", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"),
        ("machine", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"),
    ):
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                for name in ("NoDriveTypeAutoRun", "NoAutorun"):
                    try:
                        raw, _kind = winreg.QueryValueEx(key, name)
                    except OSError:
                        continue
                    values[f"{label}_{name.lower()}"] = raw
                    try:
                        numeric = int(raw)
                    except (TypeError, ValueError):
                        continue
                    if name == "NoAutorun" and numeric == 1:
                        disabled = True
                    elif name == "NoDriveTypeAutoRun":
                        # 0x04 对应可移动盘不自动运行
                        disabled = disabled or bool(numeric & 0x04)
        except OSError:
            continue
    return {
        "ok": True,
        "supported": True,
        "values": values,
        "removable_autorun_disabled": disabled,
        "note": "仅读取注册表策略提示，不代表系统一定不会弹出自启动确认；请以实际策略和系统提示为准。",
    }


def audit_removable_autoruns(roots: list[Any] | None = None,
                             *, hash_targets: bool = False) -> dict[str, Any]:
    """巡检可移动盘根目录的 autorun.inf；不执行、不删除、不改写任何盘内文件。"""
    drives: list[dict[str, Any]] = []
    if roots is None:
        try:
            drives = list_removable_drives()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "checked": 0, "drives": [], "findings": [], "risky_count": 0,
                    "present_count": 0}
    else:
        for item in roots:
            if isinstance(item, dict):
                root = str(item.get("drive") or item.get("root") or "")
                drives.append({**item, "drive": root})
            else:
                text = str(item or "")
                if len(text) == 2 and text[1] == ":":
                    text += "\\"
                drives.append({"drive": text, "letter": text[:2].upper(),
                               "label": _volume_label(text) if os.name == "nt" else ""})
    scanned: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for drive in drives:
        root = str(drive.get("drive") or "")
        if not root:
            continue
        result = inspect_autorun(root, hash_targets=hash_targets)
        row = {**drive, "autorun": result}
        scanned.append(row)
        if result.get("present"):
            findings.append({"drive": root, "letter": drive.get("letter", ""),
                             "label": drive.get("label", ""), **result})
    findings.sort(key=lambda row: (-_RISK_RANK.get(str(row.get("severity") or "none"), 0),
                                   -int(row.get("score") or 0), row.get("drive", "")))
    risky = sum(1 for row in findings if row.get("severity") in ("high", "critical"))
    return {
        "ok": True,
        "checked": len(scanned),
        "drives": scanned,
        "findings": findings,
        "present_count": len(findings),
        "risky_count": risky,
        "policy": autorun_policy_status(),
        "note": "只读巡检 autorun.inf 与命令入口，不自动运行、不删除文件；发现可执行入口时请先扫描再决定是否清理。",
    }

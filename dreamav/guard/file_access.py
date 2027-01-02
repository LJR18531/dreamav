"""高级文件保护：按路径保护文件/文件夹，并按进程 EXE 精确授权读取/修改/删除/重命名。

策略持久化在 ``data/guard/file_access.json``。启用后，通过 DreamAVFilter 的
独立保护端口 ``\\DreamAVFilterProtectPort`` 把规则原子下发给内核微过滤器：

* 受保护的目录会覆盖自身及全部子项，受保护的文件也覆盖其备用数据流；
* 只有被显式授权的可执行程序可以按授权位访问对应路径（读取 / 修改 / 删除 / 重命名）；
* 其他所有用户态进程（资源管理器、cmd、PowerShell、任务管理器以及以管理员
  身份启动的未授权程序等）都会被内核以「拒绝访问」拦截，包括当前用户自己；
* 权限位彼此独立：仅「读取」只能打开/读取；「修改」允许写入内容、截断、写属性、
  ACL、扩展属性以及新建/覆盖；「删除」允许删除文件/目录项；「重命名」允许改名/移动/
  创建硬链接。对目录执行删除或重命名时，其下受保护子项也必须具备对应权限位；
* 规则条数与每条规则的授权程序数不设固定上限，驱动按需动态扩容，仅受系统内存限制；
  单条受保护路径最多 400 字符、程序路径最多 300 字符；
* DreamAV 自身后端进程保留管理通道，退出 DreamAV 时内核策略自动解除，
  下次启动且策略仍为启用状态时自动重新下发。

本模块只负责策略管理、校验、持久化与驱动同步；图形界面通过
``gui_web/server.py`` 暴露的 API 操作。
"""

from __future__ import annotations

import copy
import ctypes
import json
import os
import re
import tempfile
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Iterable
from typing import Any

from ..config import DATA_DIR
from ..guard.audit import AuditLog
from ..r0.filter_client import (
    ACCESS_PERM_ALL,
    ACCESS_PERM_DELETE,
    ACCESS_PERM_READ,
    ACCESS_PERM_RENAME,
    ACCESS_PERM_WRITE,
    ACCESS_PROC_PATH_CHARS,
    ACCESS_RULE_PATH_CHARS,
    FILE_FLAG_BACKUP_SEMANTICS,
    FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ_WRITE,
    FILE_STANDARD_INFO,
    INVALID_HANDLE_VALUE,
    OPEN_EXISTING,
    PROTECT_PORT,
    STATUS_PORT,
    VOLUME_NAME_NT,
    FilterClient,
    _FileStandardInfo,
    _kernel32,
    dos_to_native_path,
)

# Windows API constants
_DRIVE_REMOVABLE = 2
_DRIVE_FIXED = 3
_NOTES = [
    "受保护的文件夹覆盖其自身和全部子项；受保护的文件覆盖自身（含备用数据流）。",
    "只有被授权且具备对应权限位的程序可以访问；其他所有程序（资源管理器、命令行、脚本、管理员启动的未授权程序等）包括当前用户都会被内核拒绝访问。规则条数与每条规则的授权程序数不设固定上限，驱动按需动态扩容，仅受系统内存限制。",
    "权限细分为「读取」「修改」「删除」「重命名」四项，可按需任意组合：读取=查看内容/列目录；修改=写入、截断、覆盖/新建、改属性或权限；删除=删除文件或目录项（删除目录时同时校验其下受保护子项）；重命名=改名/移动/创建硬链接。",
    "授权按可执行程序（EXE）的完整路径精确匹配，不按程序名、发布者或子进程继承；删除或重命名受保护文件通常还需要读取权限来定位路径。",
    "DreamAV 自身进程保留管理通道；退出 DreamAV 或断开保护端口时内核策略自动解除，下次启动且保持启用状态时会自动重新下发。",
    "系统关键目录（如 Windows、Program Files、ProgramData、用户目录根等）及其上级目录不能添加，避免系统无法正常使用。",
]

_ALLOWED_PROCESS_EXTS = {".exe", ".com", ".scr"}
_MAX_LABEL_CHARS = 60
_STORE_VERSION = 2
_CONNECT_RETRY_SECONDS = 3.0
_PERMISSION_BITS = {
    "read": ACCESS_PERM_READ,
    "write": ACCESS_PERM_WRITE,
    "delete": ACCESS_PERM_DELETE,
    "rename": ACCESS_PERM_RENAME,
}
_PERMISSION_LABELS = {
    "read": "读取",
    "write": "修改",
    "delete": "删除",
    "rename": "重命名",
}
_PERMISSION_ORDER = ("read", "write", "delete", "rename")
_PERMISSION_ERROR = "授权权限只能是读取、修改、删除、重命名中的一项或多项组合（用 + 连接）"


class FileAccessError(RuntimeError):
    """高级文件保护的参数校验或驱动同步错误（消息可直接展示给用户）。"""


def _now() -> float:
    return time.time()


def _format_time(ts: float | None) -> str:
    if not ts:
        return ""
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
    except Exception:
        return ""


def _default_state() -> dict:
    return {"version": _STORE_VERSION, "enabled": False, "items": [], "updated_at": 0.0}


def permission_bits(value: Any) -> int:
    """把权限字符串/列表/位掩码转换为内核权限位（位0读、位1改、位2删、位3重命名）。"""
    if isinstance(value, bool):
        raise FileAccessError(_PERMISSION_ERROR)
    if isinstance(value, int):
        bits = int(value)
        if bits == 0 or (bits & ~ACCESS_PERM_ALL) != 0:
            raise FileAccessError(_PERMISSION_ERROR)
        return bits
    if isinstance(value, (list, tuple, set, frozenset)):
        raw = "+".join(str(part).strip() for part in value if str(part).strip())
    else:
        raw = str(value or "").strip()
    text = raw.lower().replace("-", "_")
    if text in ("", "readonly", "read_only", "read", "r", "只读"):
        return ACCESS_PERM_READ
    # 新语义按字面解析：write=仅修改、read_write/rw=读取+修改、full=四项全选。
    # 旧版存储文件（version<2）里的 "write" 在 _load 中单独迁移为四项全选。
    if text in ("read_write", "readwrite", "rw"):
        return ACCESS_PERM_READ | ACCESS_PERM_WRITE
    if text in ("full", "all", "完全控制"):
        return ACCESS_PERM_ALL
    if text in ("读写", "读取和修改"):
        return ACCESS_PERM_READ | ACCESS_PERM_WRITE
    bits = 0
    tokens = [tok for tok in re.split(r"[+,|;/\s、]+", text) if tok]
    if not tokens:
        raise FileAccessError(_PERMISSION_ERROR)
    for token in tokens:
        if token in ("read", "r", "读取", "只读"):
            bits |= ACCESS_PERM_READ
        elif token in ("write", "w", "modify", "修改", "写入"):
            bits |= ACCESS_PERM_WRITE
        elif token in ("delete", "del", "d", "删除"):
            bits |= ACCESS_PERM_DELETE
        elif token in ("rename", "move", "mv", "重命名", "移动", "改名"):
            bits |= ACCESS_PERM_RENAME
        elif token in ("full", "all", "完全控制"):
            bits |= ACCESS_PERM_ALL
        else:
            raise FileAccessError(_PERMISSION_ERROR)
    if bits == 0:
        raise FileAccessError(_PERMISSION_ERROR)
    return bits


def permissions_from_bits(bits: int) -> str:
    mask = int(bits)
    if mask == 0 or (mask & ~ACCESS_PERM_ALL) != 0:
        raise FileAccessError(_PERMISSION_ERROR)
    return "+".join(name for name in _PERMISSION_ORDER if mask & _PERMISSION_BITS[name])


def _normalize_permissions(value: Any) -> str:
    return permissions_from_bits(permission_bits(value))


def permission_label(permissions: Any) -> str:
    bits = permission_bits(permissions)
    return "、".join(_PERMISSION_LABELS[name] for name in _PERMISSION_ORDER
                    if bits & _PERMISSION_BITS[name])


def _strip_quotes(text: str) -> str:
    value = str(text or "").strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1].strip()
    return value


def _native_relation(child: str, parent: str) -> str:
    """返回 'same' / 'below' / 'above' / 'none'（native 路径边界比较）。"""
    c = child.rstrip("\\").lower()
    p = parent.rstrip("\\").lower()
    if c == p:
        return "same"
    if c.startswith(p + "\\"):
        return "below"
    if p.startswith(c + "\\"):
        return "above"
    return "none"


def _get_final_native_path(handle: int) -> str:
    buffer = ctypes.create_unicode_buffer(32768)
    length = _kernel32.GetFinalPathNameByHandleW(
        handle, buffer, len(buffer), VOLUME_NAME_NT
    )
    if length == 0:
        raise OSError(ctypes.get_last_error(), "GetFinalPathNameByHandleW 失败")
    if length >= len(buffer):
        raise OSError(206, "路径过长")
    return buffer.value.rstrip("\\")


def _resolve_existing_object(raw: Any) -> dict:
    """解析并校验一个已存在的本机文件/文件夹，拒绝符号链接、目录联结和路径别名。

    返回 ``{"path": 规范化后的用户路径, "native_path": 内核设备路径, "is_dir": bool}``。
    """
    text = _strip_quotes(raw)
    if not text:
        raise FileAccessError("路径不能为空")
    if "\x00" in text or any(ord(ch) < 32 for ch in text):
        raise FileAccessError("路径包含非法控制字符")
    text = os.path.expandvars(text)
    if not os.path.isabs(text):
        raise FileAccessError("请输入本地磁盘上的绝对路径")
    norm = os.path.normpath(text)
    drive, tail = os.path.splitdrive(norm)
    if (
        len(drive) != 2
        or drive[1] != ":"
        or not drive[0].isalpha()
        or not tail.startswith("\\")
        or tail in ("\\", "")
    ):
        raise FileAccessError("仅支持本地盘符下的文件或文件夹，不接受磁盘根目录、网络路径或设备路径")
    if ":" in tail:
        raise FileAccessError("不支持备用数据流（冒号）路径，请直接选择文件或文件夹")
    drive_type = _kernel32.GetDriveTypeW(drive + "\\")
    if drive_type not in (_DRIVE_FIXED, _DRIVE_REMOVABLE):
        raise FileAccessError("仅支持本地固定磁盘或可移动磁盘上的路径（不支持网络映射盘、光驱或虚拟盘）")

    expected = dos_to_native_path(norm)
    handle = _kernel32.CreateFileW(
        norm,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ_WRITE,
        None,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        None,
    )
    if handle == INVALID_HANDLE_VALUE:
        err = ctypes.get_last_error()
        raise FileAccessError(f"路径不存在或无法访问（错误 {err}）：{norm}")
    try:
        info = _FileStandardInfo()
        ok = _kernel32.GetFileInformationByHandleEx(
            handle,
            FILE_STANDARD_INFO,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            raise FileAccessError(f"无法读取路径属性：{norm}")
        if info.delete_pending:
            raise FileAccessError(f"该路径正在被删除，无法保护：{norm}")
        try:
            native = _get_final_native_path(handle)
        except OSError as exc:
            raise FileAccessError(f"无法解析路径真实位置：{norm}（{exc}）") from exc
        if not native or os.path.normcase(native) != os.path.normcase(expected):
            raise FileAccessError(
                "该路径是符号链接、目录联结或路径别名，请选择它的真实位置后再添加"
            )
        return {"path": norm, "native_path": native, "is_dir": bool(info.directory)}
    finally:
        _kernel32.CloseHandle(handle)


def _critical_native_roots() -> list[tuple[str, str]]:
    """系统关键目录（native 小写路径 + 展示名）。这些目录本身或其祖先不能被保护。"""
    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()
    env_names = [
        ("SystemRoot", "Windows 系统目录"),
        ("windir", "Windows 系统目录"),
        ("ProgramFiles", "Program Files 目录"),
        ("ProgramFiles(x86)", "Program Files (x86) 目录"),
        ("ProgramW6432", "Program Files 目录"),
        ("ProgramData", "ProgramData 目录"),
        ("USERPROFILE", "当前用户配置目录"),
        ("APPDATA", "AppData\\Roaming 目录"),
        ("LOCALAPPDATA", "AppData\\Local 目录"),
    ]
    system_drive = os.environ.get("SystemDrive") or "C:"
    candidates.append((system_drive + "\\Users", "用户目录根 C:\\Users"))
    for env_name, label in env_names:
        raw = os.environ.get(env_name)
        if raw:
            candidates.append((raw, label))
    roots: list[tuple[str, str]] = []
    for raw, label in candidates:
        try:
            resolved = _resolve_existing_object(raw)
        except FileAccessError:
            continue
        key = resolved["native_path"].rstrip("\\").lower()
        if key in seen:
            continue
        seen.add(key)
        roots.append((key, label))
    return roots


def _ensure_not_critical(native_path: str) -> None:
    """拒绝保护系统关键目录、用户配置根目录及其祖先（例如 C:\\ 或 C:\\Users）。"""
    lowered = native_path.rstrip("\\").lower()
    for crit, label in _critical_native_roots():
        rel = _native_relation(lowered, crit)
        if rel in ("same", "above"):
            raise FileAccessError(
                f"不能保护系统关键目录或它的上级目录（{label}），请改为选择其中的具体子文件夹或文件"
            )


def validate_protected_path(raw: Any, kind: str | None = None) -> dict:
    """校验待保护路径，返回 ``{"path", "native_path", "kind"}``。"""
    resolved = _resolve_existing_object(raw)
    actual_kind = "directory" if resolved["is_dir"] else "file"
    wanted = str(kind or "").strip().lower()
    if wanted in ("folder", "dir", "directory"):
        wanted = "directory"
    elif wanted in ("file",):
        wanted = "file"
    elif wanted:
        raise FileAccessError("保护类型只能是文件或文件夹")
    if wanted and wanted != actual_kind:
        expected = "文件夹" if wanted == "directory" else "文件"
        raise FileAccessError(f"所选路径不是{expected}，请重新选择")
    _ensure_not_critical(resolved["native_path"])
    if len(resolved["native_path"]) > ACCESS_RULE_PATH_CHARS:
        raise FileAccessError(
            f"路径过长（{len(resolved['native_path'])} 个字符），内核保护上限为 {ACCESS_RULE_PATH_CHARS} 个字符"
        )
    return {"path": resolved["path"], "native_path": resolved["native_path"], "kind": actual_kind}


def validate_process_path(raw: Any) -> dict:
    """校验被授权进程的可执行文件路径，返回 ``{"path", "native_path", "name"}``。"""
    resolved = _resolve_existing_object(raw)
    if resolved["is_dir"]:
        raise FileAccessError("授权对象必须是可执行程序文件（.exe/.com/.scr），不能选择文件夹")
    ext = os.path.splitext(resolved["path"])[1].lower()
    if ext not in _ALLOWED_PROCESS_EXTS:
        raise FileAccessError("授权对象必须是可执行程序文件（.exe/.com/.scr）")
    if len(resolved["native_path"]) > ACCESS_PROC_PATH_CHARS:
        raise FileAccessError(
            f"程序路径过长（{len(resolved['native_path'])} 个字符），内核授权上限为 {ACCESS_PROC_PATH_CHARS} 个字符"
        )
    return {
        "path": resolved["path"],
        "native_path": resolved["native_path"],
        "name": os.path.basename(resolved["path"]),
    }


def _path_key(path: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(str(path))))


def _rule_specs(items: Iterable[dict]) -> list[dict]:
    """把持久化项转换为内核规则列表；遇到失效路径或超限时抛出 FileAccessError。"""
    rules: list[dict] = []
    for item in items:
        try:
            info = validate_protected_path(item.get("path"), item.get("kind"))
        except FileAccessError as exc:
            label = item.get("label") or item.get("path") or "未命名项目"
            raise FileAccessError(f"受保护项「{label}」无效：{exc}") from exc
        processes: list[dict] = []
        for proc in item.get("processes", []) or []:
            try:
                pinfo = validate_process_path(proc.get("path"))
            except FileAccessError as exc:
                raise FileAccessError(
                    f"受保护项「{item.get('label') or item.get('path')}」的授权程序无效：{exc}"
                ) from exc
            perms = _normalize_permissions(proc.get("permissions"))
            bits = permission_bits(perms)
            processes.append({
                "path": pinfo["path"],
                "native_path": pinfo["native_path"],
                "permissions": perms,
                "permission_bits": bits,
            })
        rules.append({
            "item_id": str(item.get("id") or ""),
            "path": info["path"],
            "native_path": info["native_path"],
            "kind": info["kind"],
            "directory": info["kind"] == "directory",
            "processes": processes,
        })
    return rules


class FilterAccessTransport:
    """通过 DreamAVFilter 的独立保护端口下发与查询高级文件保护策略。"""

    def __init__(self, port: str = PROTECT_PORT) -> None:
        self._port = port
        self._client: FilterClient | None = None
        self.last_error = ""

    @property
    def connected(self) -> bool:
        return self._client is not None

    def connect(self) -> None:
        if self._client is not None:
            return
        client = FilterClient(self._port)
        try:
            client.open()
        except Exception as exc:
            self.last_error = self._describe_connect_error(exc)
            try:
                client.close()
            except Exception:
                pass
            raise FileAccessError(self.last_error) from exc
        self._client = client
        self.last_error = ""

    @staticmethod
    def _describe_connect_error(exc: Exception) -> str:
        raw = str(exc) or exc.__class__.__name__
        lowered = raw.lower()
        # 端口被另一个 DreamAV 实例占用
        if "busy" in lowered or "0x800700aa" in lowered or "设备忙" in raw or "正在使用" in raw:
            return f"已有另一个 DreamAV 实例占用高级文件保护端口：{raw}"
        # 探测普通状态端口，区分“驱动未加载”与“旧驱动没有保护端口”
        status_loaded = False
        probe = None
        try:
            probe = FilterClient(STATUS_PORT)
            probe.open()
            status_loaded = True
        except Exception:
            status_loaded = False
        finally:
            if probe is not None:
                try:
                    probe.close()
                except Exception:
                    pass
        if status_loaded:
            return (
                "DreamAVFilter 驱动版本过旧，未提供高级文件保护端口；"
                f"请安装新版驱动后重试（{raw}）"
            )
        return (
            "无法连接 DreamAVFilter 高级文件保护端口：驱动未加载、DreamAV 服务未运行，"
            f"或当前进程权限不足（需要管理员身份运行 DreamAV）。（{raw}）"
        )

    def _require(self) -> FilterClient:
        if self._client is None:
            raise FileAccessError("高级文件保护尚未连接到驱动")
        return self._client

    def apply_policy(self, rules: list[dict]) -> dict:
        """事务式下发整套规则；失败时丢弃 staging，保持驱动内旧策略不变。"""
        client = self._require()
        try:
            client.access_begin()
            for idx, rule in enumerate(rules):
                client.access_add_rule(
                    rule["native_path"], directory=bool(rule.get("directory"))
                )
                for proc in rule.get("processes", []):
                    bits = proc.get("permission_bits")
                    if bits is None:
                        bits = permission_bits(proc.get("permissions"))
                    client.access_add_process(idx, proc["native_path"], permissions=int(bits))
            client.access_commit()
        except Exception as exc:
            try:
                client.access_begin()  # 清空失败残留的 staging
            except Exception:
                pass
            raise FileAccessError(f"下发高级文件保护策略失败：{exc}") from exc
        return self.read_status()

    def clear_policy(self) -> None:
        client = self._require()
        try:
            client.access_clear()
        except Exception as exc:
            raise FileAccessError(f"清除内核高级文件保护策略失败：{exc}") from exc

    def read_status(self) -> dict:
        client = self._require()
        try:
            return client.access_status()
        except Exception as exc:
            raise FileAccessError(f"读取高级文件保护状态失败：{exc}") from exc

    def close(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
        self.last_error = ""


def _empty_stats() -> dict:
    return {
        "blocked_open": 0,
        "blocked_read": 0,
        "blocked_write": 0,
        "blocked_set_info": 0,
        "blocked_query": 0,
        "blocked_directory": 0,
        "allowed_open": 0,
        "allowed_read": 0,
        "allowed_write": 0,
        "name_errors": 0,
        "process_path_errors": 0,
        "blocked_total": 0,
        "allowed_total": 0,
    }


class FileAccessManager:
    """高级文件保护策略管理与驱动同步。"""

    def __init__(
        self,
        store_path: str | os.PathLike | None = None,
        *,
        transport_factory: Callable[[], Any] | None = None,
        log_path: str | os.PathLike | None = None,
        event_sink: Callable[[dict], None] | None = None,
        now: Callable[[], float] | None = None,
    ) -> None:
        self._store_path = os.fspath(store_path) if store_path is not None else os.path.join(
            DATA_DIR, "guard", "file_access.json"
        )
        if log_path is None:
            log_path = os.path.join(DATA_DIR, "logs", "file_access.jsonl")
        self._log_path = os.fspath(log_path)
        self._transport_factory = transport_factory or FilterAccessTransport
        self._event_sink = event_sink
        self._now = now or _now
        self._lock = threading.RLock()
        self._transport: Any | None = None
        self._applied = False
        self._last_error = ""
        self._load_error = ""
        self._last_sync_at = 0.0
        self._last_attempt_at = 0.0
        self._live_status: dict | None = None
        self._driver_error = ""
        self._recent: deque[dict] = deque(maxlen=80)
        self._data = _default_state()
        self._load()
        self._audit = AuditLog(
            self._log_path,
            persist_mode="all",
            max_bytes=8 * 1024 * 1024,
        )

    # ------------------------------------------------------------------ 持久化
    def _load(self) -> None:
        path = self._store_path
        if not os.path.exists(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as fp:
                raw = json.load(fp)
        except Exception as exc:
            self._load_error = f"策略文件读取失败，已使用空白策略：{exc}"
            return
        if not isinstance(raw, dict):
            self._load_error = "策略文件格式无效，已使用空白策略"
            return
        try:
            raw_version = int(raw.get("version") or 1)
        except Exception:
            raw_version = 1
        items: list[dict] = []
        raw_items = raw.get("items")
        if isinstance(raw_items, list):
            for entry in raw_items:
                if not isinstance(entry, dict):
                    continue
                p = str(entry.get("path") or "").strip()
                if not p:
                    continue
                kind = "directory" if entry.get("kind") == "directory" else "file"
                procs: list[dict] = []
                for proc in entry.get("processes") or []:
                    if not isinstance(proc, dict):
                        continue
                    pp = str(proc.get("path") or "").strip()
                    if not pp:
                        continue
                    try:
                        raw_perm = str(proc.get("permissions") or "").strip().lower().replace("-", "_")
                        # 旧版（version 1）的「write / 读取和修改」原本包含删除和重命名，
                        # 升级时等价迁移为四项全选，避免已有授权丢失删除/改名能力。
                        if raw_version < 2 and raw_perm in (
                            "write", "read_write", "readwrite", "rw", "modify", "full",
                            "读写", "读取和修改", "完全控制",
                        ):
                            perms = "read+write+delete+rename"
                        else:
                            perms = _normalize_permissions(proc.get("permissions"))
                    except FileAccessError:
                        perms = "read"
                    procs.append({
                        "path": pp,
                        "name": str(proc.get("name") or os.path.basename(pp)),
                        "permissions": perms,
                        "added_at": float(proc.get("added_at") or 0.0),
                    })
                items.append({
                    "id": str(entry.get("id") or uuid.uuid4().hex[:12]),
                    "path": p,
                    "kind": kind,
                    "label": str(entry.get("label") or os.path.basename(p) or p)[:_MAX_LABEL_CHARS],
                    "processes": procs,
                    "created_at": float(entry.get("created_at") or 0.0),
                })
        self._data = {
            "version": _STORE_VERSION,
            "enabled": bool(raw.get("enabled")),
            "items": items,
            "updated_at": float(raw.get("updated_at") or 0.0),
        }

    def _persist_locked(self) -> None:
        directory = os.path.dirname(self._store_path) or "."
        os.makedirs(directory, exist_ok=True)
        payload = json.dumps(self._data, ensure_ascii=False, indent=2) + "\n"
        fd, tmp_path = tempfile.mkstemp(prefix=".file_access.", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fp:
                fp.write(payload)
                fp.flush()
                os.fsync(fp.fileno())
            os.replace(tmp_path, self._store_path)
        finally:
            try:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
            except Exception:
                pass

    # ------------------------------------------------------------------ 审计
    def _audit_log(self, action: str, *, verdict: str = "info", detail: str = "",
                   target: str = "") -> None:
        record = {
            "kind": "file_access",
            "action": action,
            "verdict": verdict,
            "target": target,
            "detail": detail,
        }
        try:
            event = self._audit.emit(record)
            with self._lock:
                self._recent.append(event)
        except Exception:
            event = dict(record, ts=self._now(), time=_format_time(self._now()))
            with self._lock:
                self._recent.append(event)
        sink = self._event_sink
        if callable(sink):
            try:
                sink(event)
            except Exception:
                pass

    def events(self, limit: int = 40) -> list[dict]:
        """返回最近的高级文件保护操作记录（持久化日志 + 尚未刷盘的内存记录去重合并）。"""
        try:
            count = max(1, min(200, int(limit)))
        except Exception:
            count = 40
        persisted: list[dict] = []
        if self._log_path and os.path.exists(self._log_path):
            try:
                lines = deque(maxlen=max(count * 3, 120))
                with open(self._log_path, "r", encoding="utf-8", errors="replace") as fp:
                    for line in fp:
                        text = line.strip()
                        if text:
                            lines.append(text)
                for text in lines:
                    try:
                        entry = json.loads(text)
                    except Exception:
                        continue
                    if isinstance(entry, dict):
                        persisted.append(entry)
            except Exception:
                persisted = []
        with self._lock:
            memory = list(self._recent)
        merged: list[dict] = []
        seen: set[tuple] = set()
        for entry in persisted + memory:
            key = (
                entry.get("ts"), entry.get("action"), entry.get("target"),
                entry.get("detail"), entry.get("time"),
            )
            if key in seen:
                continue
            seen.add(key)
            merged.append(entry)
        return merged[-count:]

    # ------------------------------------------------------------------ 驱动连接
    def _new_transport(self) -> Any:
        return self._transport_factory()

    @staticmethod
    def _transport_connected(transport: Any | None) -> bool:
        if transport is None:
            return False
        try:
            return bool(transport.connected)
        except Exception:
            return False

    def _close_transport_locked(self) -> None:
        transport, self._transport = self._transport, None
        self._applied = False
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass

    def _ensure_connected_locked(self) -> bool:
        if self._transport_connected(self._transport):
            return True
        self._close_transport_locked()
        transport = self._new_transport()
        try:
            transport.connect()
        except Exception as exc:
            self._driver_error = str(exc) or exc.__class__.__name__
            self._live_status = None
            try:
                transport.close()
            except Exception:
                pass
            return False
        self._transport = transport
        self._driver_error = ""
        return True

    def _apply_items_locked(self, items: list[dict]) -> tuple[bool, str]:
        """连接驱动并原子下发 items；成功返回 (True, "")，失败返回 (False, 错误信息)。"""
        try:
            rules = _rule_specs(items)
        except FileAccessError as exc:
            self._last_error = str(exc)
            return False, str(exc)
        if not self._ensure_connected_locked():
            self._last_error = self._driver_error or "无法连接到 DreamAVFilter 驱动"
            return False, self._last_error
        try:
            live = self._transport.apply_policy(rules)
        except Exception as exc:
            self._last_error = str(exc) or exc.__class__.__name__
            self._applied = False
            # 若端口已失效（驱动卸载等），关闭连接，后续 status 会尝试重连
            if not self._transport_connected(self._transport):
                self._close_transport_locked()
            return False, self._last_error
        self._applied = True
        self._last_error = ""
        self._last_sync_at = self._now()
        if isinstance(live, dict):
            self._live_status = live
        return True, ""

    def _clear_live_locked(self) -> str:
        """让驱动解除当前高级保护；返回可能的警告文本。"""
        if not self._transport_connected(self._transport):
            self._close_transport_locked()
            self._applied = False
            return ""
        try:
            self._transport.clear_policy()
            self._applied = False
            self._last_sync_at = self._now()
            self._last_error = ""
            try:
                self._live_status = self._transport.read_status()
            except Exception:
                self._live_status = None
            return ""
        except Exception as exc:
            # 清除失败时主动断开保护端口，驱动会在断连时清空策略并关闭保护
            self._close_transport_locked()
            self._last_error = str(exc)
            return f"内核策略清除失败，已通过断开保护端口解除保护：{exc}"

    def _refresh_driver_locked(self, *, force_apply: bool = False, throttle: bool = False) -> None:
        if throttle:
            elapsed = self._now() - self._last_attempt_at
            if elapsed < _CONNECT_RETRY_SECONDS and not self._transport_connected(self._transport):
                return
            if elapsed < 1.0 and self._transport_connected(self._transport):
                return
        self._last_attempt_at = self._now()
        if not self._transport_connected(self._transport):
            self._applied = False
            if not self._ensure_connected_locked():
                return
        enabled = bool(self._data.get("enabled"))
        if enabled:
            if not self._applied or force_apply:
                ok, _err = self._apply_items_locked(self._data["items"])
                if not ok:
                    # 下发失败可能意味着端口失效；下次 status 再尝试
                    if not self._transport_connected(self._transport):
                        self._close_transport_locked()
                return
            # 已应用：读一次实时状态；若端口断开则标记并等待下次重连
            try:
                self._live_status = self._transport.read_status()
                self._driver_error = ""
            except Exception as exc:
                self._driver_error = f"读取驱动状态失败：{exc}"
                self._close_transport_locked()
            return
        # 未启用：保持连接并读取驱动状态（rules 应为 0）；若仅探测连接则不必读
        try:
            self._live_status = self._transport.read_status()
            self._applied = False
        except Exception as exc:
            self._driver_error = f"读取驱动状态失败：{exc}"
            self._close_transport_locked()

    def ensure_applied(self) -> dict:
        """启动或定期调用：自动连接并恢复持久化的启用策略，不抛异常。"""
        with self._lock:
            self._refresh_driver_locked(force_apply=True, throttle=True)
            return self.status()

    # ------------------------------------------------------------------ 展示数据
    def _stats_from_live(self, live: dict | None) -> dict:
        stats = _empty_stats()
        if not isinstance(live, dict):
            return stats
        mapping = {
            "blocked_open": live.get("blocked_open"),
            "blocked_read": live.get("blocked_read"),
            "blocked_write": live.get("blocked_write"),
            "blocked_set_info": live.get("blocked_set_info"),
            "blocked_query": live.get("blocked_query"),
            "blocked_directory": live.get("blocked_directory"),
            "allowed_open": live.get("allowed_open"),
            "allowed_read": live.get("allowed_read"),
            "allowed_write": live.get("allowed_write"),
            "name_errors": live.get("name_errors"),
            "process_path_errors": live.get("process_path_errors"),
        }
        for key, val in mapping.items():
            try:
                stats[key] = int(val or 0)
            except Exception:
                stats[key] = 0
        stats["blocked_total"] = sum(stats[k] for k in (
            "blocked_open", "blocked_read", "blocked_write",
            "blocked_set_info", "blocked_query", "blocked_directory",
        ))
        stats["allowed_total"] = (
            stats["allowed_open"] + stats["allowed_read"] + stats["allowed_write"]
        )
        return stats

    @staticmethod
    def _item_view(item: dict) -> dict:
        path = item["path"]
        exists = False
        try:
            exists = os.path.exists(path)
        except Exception:
            exists = False
        procs_view: list[dict] = []
        for proc in item.get("processes", []):
            pexists = False
            try:
                pexists = os.path.isfile(proc["path"])
            except Exception:
                pexists = False
            bits = permission_bits(proc.get("permissions"))
            procs_view.append({
                "path": proc["path"],
                "name": proc.get("name") or os.path.basename(proc["path"]),
                "permissions": proc["permissions"],
                "permission_bits": bits,
                "permissions_label": permission_label(proc["permissions"]),
                "exists": pexists,
                "added_at": proc.get("added_at", 0.0),
            })
        return {
            "id": item["id"],
            "path": path,
            "kind": item["kind"],
            "kind_label": "文件夹" if item["kind"] == "directory" else "文件",
            "label": item.get("label") or os.path.basename(path) or path,
            "name": os.path.basename(path.rstrip("\\")) or path,
            "exists": exists,
            "processes": procs_view,
            "process_count": len(procs_view),
            "has_authorized_process": bool(procs_view),
            "has_write_process": any(p["permission_bits"] & ACCESS_PERM_WRITE for p in procs_view),
            "has_delete_process": any(p["permission_bits"] & ACCESS_PERM_DELETE for p in procs_view),
            "has_rename_process": any(p["permission_bits"] & ACCESS_PERM_RENAME for p in procs_view),
            "created_at": item.get("created_at", 0.0),
        }

    def status(self, *, force_refresh: bool = True) -> dict:
        with self._lock:
            if force_refresh:
                self._refresh_driver_locked(force_apply=False, throttle=True)
            return self._build_status_locked()

    # ------------------------------------------------------------------ 变更操作
    @staticmethod
    def _new_item_id(existing: Iterable[dict]) -> str:
        taken = {str(it.get("id")) for it in existing}
        for _ in range(8):
            candidate = uuid.uuid4().hex[:12]
            if candidate not in taken:
                return candidate
        return uuid.uuid4().hex[:32]

    def _proposed_commit_locked(
        self,
        proposed_items: list[dict],
        *,
        proposed_enabled: bool,
        audit_action: str,
        audit_target: str = "",
        audit_detail: str = "",
    ) -> dict:
        """把 proposed_items 下发给驱动并持久化；失败保持原配置与原驱动策略。"""
        old_items = copy.deepcopy(self._data["items"])
        old_enabled = bool(self._data.get("enabled"))
        old_live = copy.deepcopy(self._live_status)
        if proposed_enabled:
            ok, err = self._apply_items_locked(proposed_items)
            if not ok:
                return {"ok": False, "error": err, "status": self._build_status_locked()}
        elif old_enabled:
            warn = self._clear_live_locked()
            if warn:
                self._last_error = warn
        self._data["items"] = proposed_items
        self._data["enabled"] = bool(proposed_enabled)
        self._data["updated_at"] = self._now()
        try:
            self._persist_locked()
        except Exception as exc:
            # 持久化失败：尝试恢复旧配置并回滚驱动策略
            self._data["items"] = old_items
            self._data["enabled"] = old_enabled
            if old_enabled:
                self._apply_items_locked(old_items)
            else:
                self._clear_live_locked()
            self._live_status = old_live
            return {
                "ok": False,
                "error": f"保存高级文件保护策略失败：{exc}",
                "status": self._build_status_locked(),
            }
        self._audit_log(audit_action, detail=audit_detail, target=audit_target)
        return {"ok": True, "status": self._build_status_locked()}

    def _build_status_locked(self) -> dict:
        # 在已持锁的情况下生成与 status() 一致的快照（不再触发驱动刷新）
        saved_transport = self._transport
        # status(force_refresh=False) 内部会调用 _refresh_driver_locked(throttle=True)
        # 这里复用 status() 并禁用刷新以避免重复读驱动/递归问题。
        enabled = bool(self._data.get("enabled"))
        items = [self._item_view(it) for it in self._data["items"]]
        connected = self._transport_connected(saved_transport)
        applied = bool(enabled and connected and self._applied)
        if not enabled:
            state, state_label = "disabled", ("已停用" if items else "未配置")
        elif applied:
            state, state_label = "active", "保护生效中"
        else:
            state, state_label = "degraded", "保护未生效"
        error = self._last_error or self._driver_error
        live = self._live_status if connected else None
        live_rules = None
        if isinstance(live, dict):
            live_rules = {
                "enabled": bool(live.get("enabled")),
                "rule_count": int(live.get("rule_count") or 0),
                "process_count": int(live.get("process_count") or 0),
                "generation": int(live.get("generation") or 0),
                "controller_connected": bool(live.get("controller_connected")),
                "controller_pid": int(live.get("controller_pid") or 0),
            }
        return {
            "ok": True,
            "enabled": enabled,
            "state": state,
            "state_label": state_label,
            "active": applied,
            "driver_connected": connected,
            "driver_supported": connected or not self._driver_error,
            "driver_error": self._driver_error,
            "last_error": error,
            "load_error": self._load_error,
            "last_sync_at": self._last_sync_at,
            "last_sync_text": _format_time(self._last_sync_at),
            "items": items,
            "item_count": len(items),
            "process_count": sum(len(it.get("processes", [])) for it in items),
            "limits": {
                "max_rules": None,
                "max_processes": None,
                "unlimited": True,
                "limit_note": "规则条数与每条规则的授权程序数不设固定上限，驱动按需动态扩容，仅受系统内存限制",
                "rule_path_chars": ACCESS_RULE_PATH_CHARS,
                "process_path_chars": ACCESS_PROC_PATH_CHARS,
                "permission_bits": {
                    "read": ACCESS_PERM_READ,
                    "write": ACCESS_PERM_WRITE,
                    "delete": ACCESS_PERM_DELETE,
                    "rename": ACCESS_PERM_RENAME,
                },
            },
            "permission_options": [
                {"key": "read", "bit": ACCESS_PERM_READ, "label": "读取",
                 "description": "查看内容、列目录、读取属性"},
                {"key": "write", "bit": ACCESS_PERM_WRITE, "label": "修改",
                 "description": "写入、截断、新建/覆盖、改属性/权限"},
                {"key": "delete", "bit": ACCESS_PERM_DELETE, "label": "删除",
                 "description": "删除文件/文件夹项"},
                {"key": "rename", "bit": ACCESS_PERM_RENAME, "label": "重命名",
                 "description": "改名、移动、创建硬链接"},
            ],
            "stats": self._stats_from_live(live),
            "live": live_rules,
            "notes": list(_NOTES),
        }

    def enable(self) -> dict:
        with self._lock:
            if self._data.get("enabled") and self._applied and self._transport_connected(self._transport):
                return {"ok": True, "status": self.status(force_refresh=False)}
            items = copy.deepcopy(self._data["items"])
            if not items:
                return {
                    "ok": False,
                    "error": "请先添加至少一个要保护的文件或文件夹",
                    "status": self._build_status_locked(),
                }
            try:
                _rule_specs(items)
            except FileAccessError as exc:
                self._last_error = str(exc)
                return {"ok": False, "error": str(exc), "status": self._build_status_locked()}
            if not self._ensure_connected_locked():
                return {
                    "ok": False,
                    "error": self._driver_error or "无法连接到 DreamAVFilter 驱动",
                    "status": self._build_status_locked(),
                }
            ok, err = self._apply_items_locked(items)
            if not ok:
                return {"ok": False, "error": err, "status": self._build_status_locked()}
            self._data["enabled"] = True
            self._data["updated_at"] = self._now()
            try:
                self._persist_locked()
            except Exception as exc:
                self._data["enabled"] = False
                self._clear_live_locked()
                self._last_error = f"保存高级文件保护策略失败：{exc}"
                return {"ok": False, "error": self._last_error, "status": self._build_status_locked()}
            self._audit_log("enable", detail=f"已启用高级文件保护，共 {len(items)} 个受保护路径")
            # 读取一次最新拦截统计
            try:
                self._live_status = self._transport.read_status()
            except Exception:
                pass
            return {"ok": True, "status": self._build_status_locked()}

    def disable(self) -> dict:
        with self._lock:
            if not self._data.get("enabled") and not self._transport_connected(self._transport):
                # 仍然尝试刷新一次连接状态，便于界面显示驱动状态
                self._refresh_driver_locked(throttle=False)
                return {"ok": True, "status": self._build_status_locked()}
            warn = self._clear_live_locked()
            self._data["enabled"] = False
            self._data["updated_at"] = self._now()
            try:
                self._persist_locked()
            except Exception as exc:
                self._last_error = f"保存高级文件保护策略失败：{exc}"
                return {"ok": False, "error": self._last_error, "status": self._build_status_locked()}
            self._audit_log("disable", detail="已停用高级文件保护")
            result: dict = {"ok": True, "status": self._build_status_locked()}
            if warn:
                result["warning"] = warn
            return result

    def add_item(self, path: str, kind: str | None = None, label: str | None = None) -> dict:
        with self._lock:
            try:
                info = validate_protected_path(path, kind)
            except FileAccessError as exc:
                return {"ok": False, "error": str(exc), "status": self._build_status_locked()}
            key = _path_key(info["path"])
            for item in self._data["items"]:
                if _path_key(item["path"]) == key:
                    return {
                        "ok": False,
                        "error": "该路径已在受保护列表中",
                        "status": self._build_status_locked(),
                    }
            clean_label = _strip_quotes(label or "") or os.path.basename(info["path"].rstrip("\\")) or info["path"]
            clean_label = clean_label[:_MAX_LABEL_CHARS]
            item = {
                "id": self._new_item_id(self._data["items"]),
                "path": info["path"],
                "kind": info["kind"],
                "label": clean_label,
                "processes": [],
                "created_at": self._now(),
            }
            proposed = copy.deepcopy(self._data["items"]) + [item]
            return self._proposed_commit_locked(
                proposed,
                proposed_enabled=bool(self._data.get("enabled")),
                audit_action="add_item",
                audit_target=info["path"],
                audit_detail=f"添加受保护{'文件夹' if info['kind'] == 'directory' else '文件'}：{info['path']}",
            )

    def _find_item_index(self, item_id: str) -> int:
        for idx, item in enumerate(self._data["items"]):
            if str(item.get("id")) == str(item_id):
                return idx
        return -1

    def remove_item(self, item_id: str) -> dict:
        with self._lock:
            idx = self._find_item_index(item_id)
            if idx < 0:
                return {"ok": False, "error": "找不到该受保护项", "status": self._build_status_locked()}
            removed = self._data["items"][idx]
            proposed = copy.deepcopy(self._data["items"])
            proposed.pop(idx)
            was_enabled = bool(self._data.get("enabled"))
            new_enabled = was_enabled and bool(proposed)
            result = self._proposed_commit_locked(
                proposed,
                proposed_enabled=new_enabled,
                audit_action="remove_item",
                audit_target=removed.get("path", ""),
                audit_detail=f"移除受保护项：{removed.get('path', '')}",
            )
            if result.get("ok") and was_enabled and not new_enabled:
                result["disabled"] = True
                result["notice"] = "最后一个受保护项已移除，高级文件保护已自动停用"
            return result

    def grant_process(self, item_id: str, process_path: str, permissions: str = "read") -> dict:
        with self._lock:
            idx = self._find_item_index(item_id)
            if idx < 0:
                return {"ok": False, "error": "找不到该受保护项", "status": self._build_status_locked()}
            self._data["items"][idx]
            try:
                pinfo = validate_process_path(process_path)
                perms = _normalize_permissions(permissions)
            except FileAccessError as exc:
                return {"ok": False, "error": str(exc), "status": self._build_status_locked()}
            proposed = copy.deepcopy(self._data["items"])
            target_item = proposed[idx]
            procs = target_item.setdefault("processes", [])
            pkey = _path_key(pinfo["path"])
            existing = None
            for proc in procs:
                try:
                    if _path_key(proc.get("path", "")) == pkey:
                        existing = proc
                        break
                except Exception:
                    continue
            if existing is not None:
                existing["permissions"] = perms
                existing["name"] = pinfo["name"]
                existing["path"] = pinfo["path"]
                detail = f"更新授权：{pinfo['path']} → {permission_label(perms)}"
            else:
                procs.append({
                    "path": pinfo["path"],
                    "name": pinfo["name"],
                    "permissions": perms,
                    "added_at": self._now(),
                })
                detail = f"授权程序：{pinfo['path']} → {permission_label(perms)}（{target_item['path']}）"
            result = self._proposed_commit_locked(
                proposed,
                proposed_enabled=bool(self._data.get("enabled")),
                audit_action="grant_process",
                audit_target=pinfo["path"],
                audit_detail=detail,
            )
            if result.get("ok"):
                result["process_id"] = pkey
            return result

    def revoke_process(self, item_id: str, process_path: str) -> dict:
        with self._lock:
            idx = self._find_item_index(item_id)
            if idx < 0:
                return {"ok": False, "error": "找不到该受保护项", "status": self._build_status_locked()}
            item = self._data["items"][idx]
            target_key = ""
            try:
                target_key = _path_key(process_path)
            except Exception:
                target_key = os.path.normcase(str(process_path or "").strip())
            proposed = copy.deepcopy(self._data["items"])
            procs = proposed[idx].get("processes", [])
            kept = []
            removed = None
            for proc in procs:
                try:
                    pkey = _path_key(proc.get("path", ""))
                except Exception:
                    pkey = os.path.normcase(str(proc.get("path", "")))
                if removed is None and pkey == target_key:
                    removed = proc
                    continue
                kept.append(proc)
            if removed is None:
                return {"ok": False, "error": "该程序不在授权列表中", "status": self._build_status_locked()}
            proposed[idx]["processes"] = kept
            return self._proposed_commit_locked(
                proposed,
                proposed_enabled=bool(self._data.get("enabled")),
                audit_action="revoke_process",
                audit_target=removed.get("path", ""),
                audit_detail=f"撤销程序授权：{removed.get('path', '')}（{item['path']}）",
            )

    def reapply(self) -> dict:
        with self._lock:
            if not self._data.get("enabled"):
                ok = self._ensure_connected_locked()
                if not ok:
                    return {
                        "ok": False,
                        "error": self._driver_error or "无法连接到 DreamAVFilter 驱动",
                        "status": self._build_status_locked(),
                    }
                return {"ok": True, "status": self.status()}
            if not self._ensure_connected_locked():
                return {
                    "ok": False,
                    "error": self._driver_error or "无法连接到 DreamAVFilter 驱动",
                    "status": self._build_status_locked(),
                }
            ok, err = self._apply_items_locked(self._data["items"])
            if not ok:
                return {"ok": False, "error": err, "status": self._build_status_locked()}
            self._audit_log("reapply", detail="重新下发高级文件保护策略到内核驱动")
            return {"ok": True, "status": self._build_status_locked()}

    def shutdown(self) -> None:
        with self._lock:
            self._close_transport_locked()
            self._live_status = None
            try:
                self._audit.close()
            except Exception:
                pass


def create_file_access_manager(**kwargs: Any) -> FileAccessManager:
    """工厂：便于测试替换 transport/store 路径。"""
    return FileAccessManager(**kwargs)
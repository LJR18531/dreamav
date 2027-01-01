"""安全文件粉碎（用户显式确认后执行，原创实现）。

定位：补齐「文件解除占用」之前的用户主动清理能力，面向需要彻底删除的单个文件或
目录；不是自动处置通道，绝不因扫描/告警自动调用，也不会结束占用进程或绕过权限。

引擎：
- 默认优先通过 DreamAVKernel 0.20.0+ 的 ``DREAMAV_IOCTL_SHRED_FILE``（0x835）在
  R0 完成逐遍随机覆写、刷新、截断为 0 与删除（POSIX 删除优先，旧系统回退经典删除）；
  驱动未加载/版本过旧/无写权限时，明确回退到 R3 用户态覆写并如实记录所用引擎；
- R0 仍以管理员令牌做文件访问检查，不绕过 ACL；单文件 >16 GiB 由 R0 返回
  ``STATUS_FILE_TOO_LARGE``，不会静默当作成功。

安全边界：
- 只接受绝对路径；先做计划（dry-run），列出文件数/字节数/跳过项；
- 拒绝系统盘根目录、Windows/Program Files/ProgramData/回收站/系统卷信息等系统目录，
  拒绝用户配置文件根目录及上级目录（允许用户自己目录下的普通文件），拒绝 DreamAV
  自身程序与状态目录；拒绝符号链接/重解析点（目录遍历时遇到直接跳过，不跟随）；
- 拒绝分页/休眠/注册表配置单元等关键文件名；默认不递归，递归需显式 ``recursive=True``；
- ``shred(..., confirm=False)`` 只返回待确认计划，不写任何字节；必须显式
  ``confirm=True`` 才执行；执行前逐文件重新校验路径保护规则；
- 覆写采用多遍随机数据 + 刷新落盘 + 截断 + 随机改名后删除（默认 3 遍，可设 1-7 遍）；
  正在被占用的文件记录失败并原样保留，提示先用文件解除占用处理；
- 历史只记录路径、大小、遍数、结果与时间，不保存文件内容；写入失败不影响主流程；
- 诚实说明：在 SSD、写时复制文件系统、快照/备份或日志型文件系统上，覆写无法保证
  物理介质彻底擦除，重要数据请配合全盘加密与备份策略使用。
"""
from __future__ import annotations

import json
import os
import secrets
import stat
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

MAX_FILES = 2000
MAX_TOTAL_BYTES = 256 * 1024 * 1024 * 1024
MAX_SINGLE_FILE_BYTES = 64 * 1024 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024
DEFAULT_PASSES = 3
MAX_PASSES = 7
PLAN_PREVIEW_LIMIT = 200
_R0_UNAVAILABLE_WINERRORS = frozenset({1, 2, 3, 5, 50, 87, 1168})


def _r0_unavailable_error(exc: BaseException) -> bool:
    """设备不存在/拒绝访问或旧驱动不支持该 IOCTL → 可安全回退 R3。"""
    return getattr(exc, "winerror", None) in _R0_UNAVAILABLE_WINERRORS

_WINDOWS_SYSTEM_NAMES = {
    "pagefile.sys", "hiberfil.sys", "swapfile.sys", "bootmgr", "bootnxt",
    "ntldr", "ntdetect.com", "ntuser.dat", "usrclass.dat", "sam", "system",
    "security", "software", "default", "bcd", "bootstat.dat", "winload.exe",
    "winload.efi", "ci.dll",
}
_REPARSE_POINT = 0x400


def _norm(path: str | os.PathLike[str]) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(os.fspath(path))))


def _is_same_or_child(child: str, root: str) -> bool:
    try:
        return os.path.commonpath([child, root]) == root
    except ValueError:
        return False


def _is_ancestor(parent: str, child: str) -> bool:
    if parent == child:
        return False
    try:
        return os.path.commonpath([parent, child]) == parent
    except ValueError:
        return False


def _is_reparse(st: os.stat_result) -> bool:
    attrs = getattr(st, "st_file_attributes", 0) or 0
    return bool(attrs & _REPARSE_POINT)


def _protected_spec(state_dir: Path | None, extra_roots: Iterable[str | os.PathLike[str]] = ()) -> tuple[set[str], set[str]]:
    """返回 (exact_blocked, tree_blocked) 规范化路径集合。"""
    exact: set[str] = set()
    trees: set[str] = set()

    def add_exact(p: str | os.PathLike[str] | None) -> None:
        if p:
            try:
                exact.add(_norm(p))
            except (OSError, ValueError):
                pass

    def add_tree(p: str | os.PathLike[str] | None) -> None:
        if p:
            try:
                trees.add(_norm(p))
            except (OSError, ValueError):
                pass

    if os.name == "nt":
        system_root = os.environ.get("SystemRoot") or r"C:\Windows"
        drive = os.path.splitdrive(system_root)[0] + os.path.sep
        add_exact(drive)
        add_exact(os.path.join(drive, "Users"))
        add_exact(os.path.join(drive, "Documents and Settings"))
        user_profile = os.environ.get("USERPROFILE") or str(Path.home())
        add_exact(user_profile)
        add_tree(system_root)
        for env_key, fallback in (
            ("ProgramFiles", "Program Files"),
            ("ProgramFiles(x86)", "Program Files (x86)"),
            ("ProgramData", "ProgramData"),
        ):
            add_tree(os.environ.get(env_key) or os.path.join(drive, fallback))
        for name in ("$Recycle.Bin", "System Volume Information", "Recovery", "Boot", "EFI"):
            add_tree(os.path.join(drive, name))
        users_dir = os.path.dirname(user_profile)
        for name in ("Public", "Default", "Default User", "All Users"):
            add_tree(os.path.join(users_dir, name))
    else:
        for p in ("/", "/etc", "/bin", "/sbin", "/usr", "/lib", "/boot", "/dev", "/proc", "/sys"):
            add_tree(p)
        home = str(Path.home())
        add_exact(home)
        add_exact("/home")
        add_exact("/root")

    app_dir = Path(__file__).resolve().parents[1]      # dreamav 包目录
    repo_root = app_dir.parent
    add_tree(app_dir)
    add_tree(repo_root / "data")
    if state_dir is not None:
        add_tree(state_dir)
    if getattr(sys, "frozen", False):
        try:
            add_tree(Path(sys.executable).resolve().parent)
        except OSError:
            pass
    for extra in extra_roots or ():
        add_tree(extra)
    return exact, trees


def protected_reason(path: str | os.PathLike[str], *, state_dir: Path | None = None,
                     extra_roots: Iterable[str | os.PathLike[str]] = ()) -> str:
    """返回路径被保护的原因；空字符串表示允许。"""
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip():
        return "路径不能为空"
    if "\x00" in raw:
        return "路径包含非法空字符"
    if not os.path.isabs(raw):
        return "必须提供绝对路径"
    try:
        logical = _norm(raw)
    except (OSError, ValueError) as exc:
        return f"路径无效：{exc}"
    try:
        real = _norm(os.path.realpath(raw))
    except (OSError, ValueError):
        real = logical
    drive, tail = os.path.splitdrive(logical)
    if os.name == "nt" and drive and tail in (os.path.sep, ""):
        return "拒绝粉碎磁盘根目录"
    if os.name != "nt" and logical == os.path.sep:
        return "拒绝粉碎根目录"
    exact, trees = _protected_spec(state_dir, extra_roots)
    for candidate in {logical, real}:
        base = os.path.basename(candidate).lower()
        if base in _WINDOWS_SYSTEM_NAMES:
            return f"拒绝粉碎受保护的关键系统文件：{os.path.basename(candidate)}"
        if candidate in exact:
            return f"拒绝粉碎受保护目录或用户配置根目录：{candidate}"
        for root in trees:
            if _is_same_or_child(candidate, root):
                return f"路径位于受保护目录内：{root}"
            if _is_ancestor(candidate, root):
                return f"拒绝粉碎包含受保护目录的上级目录：{root}"
    return ""


def normalize_passes(passes: Any) -> int:
    try:
        value = int(passes)
    except (TypeError, ValueError):
        return DEFAULT_PASSES
    return max(1, min(MAX_PASSES, value))


def _human_size(num: int) -> str:
    value = float(num or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{int(value)} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} TB"


class FileShredder:
    """文件/目录粉碎器；所有破坏性操作都需要显式 ``confirm=True``。"""

    def __init__(self, state_dir: str | os.PathLike[str] | None = None, *,
                 clock: Callable[[], float] | None = None,
                 protected_roots: Iterable[str | os.PathLike[str]] = (),
                 r0_client: Any | None = None,
                 prefer_r0: bool = True) -> None:
        self.state_dir = Path(state_dir) if state_dir else None
        self._clock = clock or time.time
        self._protected_roots = tuple(protected_roots or ())
        self._lock = threading.RLock()
        self._prefer_r0 = bool(prefer_r0)
        self._r0_client = r0_client
        self._r0_checked = r0_client is not None
        self._r0_reason = ""

    # ------------------------------------------------------------ R0 引擎
    def _get_r0_client(self) -> tuple[Any | None, bool]:
        """返回 (client, auto_created)；未注入且不可用时缓存原因，避免反复打开设备。"""
        if not self._prefer_r0 or os.name != "nt":
            return None, False
        if self._r0_checked:
            return self._r0_client, False
        self._r0_checked = True
        try:
            from ..r0.client import R0Client

            client = R0Client()
            client.open()
            self._r0_client = client
            self._r0_reason = ""
            return client, True
        except Exception as exc:  # noqa: BLE001 - 设备缺失/无权限/只读均回退 R3
            self._r0_client = None
            self._r0_reason = f"{type(exc).__name__}: {exc}"
            return None, False

    def r0_status(self) -> dict[str, Any]:
        """只读探测 R0 粉碎可用性（不会加载驱动，不修改任何状态）。"""
        if os.name != "nt":
            return {"available": False, "connected": False, "driver_version": "",
                    "reason": "仅 Windows 支持 R0 安全删除"}
        if not self._prefer_r0 and self._r0_client is None:
            return {"available": False, "connected": False, "driver_version": "",
                    "reason": "已配置为仅使用 R3 用户态引擎"}
        client = self._r0_client
        close_after = False
        if client is None:
            if self._r0_checked:
                return {"available": False, "connected": False, "driver_version": "",
                        "reason": self._r0_reason or "R0 控制设备不可用"}
            try:
                from ..r0.client import R0Client

                client = R0Client()
                client.open()
                close_after = True
            except Exception as exc:  # noqa: BLE001
                return {"available": False, "connected": False, "driver_version": "",
                        "reason": f"{type(exc).__name__}: {exc}"}
        try:
            version_fn = getattr(client, "version", None)
            if callable(version_fn):
                info = version_fn()
                secure = bool(info.get("secure_delete"))
                return {
                    "available": secure,
                    "connected": True,
                    "driver_version": str(info.get("driver_version_text") or ""),
                    "reason": "" if secure else "驱动版本低于 0.20.0，不支持 R0 安全删除 IOCTL",
                }
            # 测试注入的最小客户端：只要提供 shred_file 即视为可用
            return {
                "available": callable(getattr(client, "shred_file", None)),
                "connected": True,
                "driver_version": "injected",
                "reason": "" if callable(getattr(client, "shred_file", None)) else "客户端无 shred_file 方法",
            }
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "connected": True, "driver_version": "",
                    "reason": f"{type(exc).__name__}: {exc}"}
        finally:
            if close_after:
                try:
                    client.close()
                except Exception:  # noqa: BLE001
                    pass

    # ------------------------------------------------------------ 计划
    def plan(self, path: str | os.PathLike[str], *, recursive: bool = False,
             passes: Any = DEFAULT_PASSES) -> dict[str, Any]:
        result = self._plan(path, recursive=recursive, passes=passes)
        return {k: v for k, v in result.items() if not k.startswith("_")}

    def _plan(self, path: str | os.PathLike[str], *, recursive: bool = False,
              passes: Any = DEFAULT_PASSES) -> dict[str, Any]:
        passes_n = normalize_passes(passes)
        raw = os.fspath(path) if path is not None else ""
        base: dict[str, Any] = {
            "ok": False,
            "path": str(raw or ""),
            "kind": "",
            "exists": False,
            "blocked": False,
            "reasons": [],
            "warnings": [],
            "entries": [],
            "entries_total": 0,
            "entries_truncated": False,
            "file_count": 0,
            "dir_count": 0,
            "total_bytes": 0,
            "total_size_text": "0 B",
            "recursive": bool(recursive),
            "passes": passes_n,
            "requires_confirmation": True,
            "executed": False,
            "note": "覆写删除在 SSD/写时复制文件系统/快照上无法保证物理介质彻底擦除，重要数据请配合全盘加密。",
        }
        reason = protected_reason(raw, state_dir=self.state_dir, extra_roots=self._protected_roots)
        if reason:
            base["blocked"] = True
            base["reasons"].append(reason)
            return base
        if not str(raw).strip():
            base["reasons"].append("路径不能为空")
            return base
        abs_path = os.path.abspath(raw)
        base["path"] = abs_path
        try:
            st = os.lstat(abs_path)
        except FileNotFoundError:
            base["reasons"].append("目标不存在")
            return base
        except OSError as exc:
            base["reasons"].append(f"无法读取目标属性：{type(exc).__name__}: {exc}")
            return base
        if stat.S_ISLNK(st.st_mode) or _is_reparse(st):
            base["blocked"] = True
            base["reasons"].append("拒绝粉碎符号链接或重解析点（不会跟随到其他路径）")
            return base
        base["exists"] = True
        if stat.S_ISREG(st.st_mode):
            base["kind"] = "file"
            entry = {"path": abs_path, "kind": "file", "size": int(st.st_size)}
            base["entries"] = [entry]
            base["entries_total"] = 1
            base["file_count"] = 1
            base["total_bytes"] = int(st.st_size)
            base["total_size_text"] = _human_size(base["total_bytes"])
            if getattr(st, "st_nlink", 1) > 1:
                base["warnings"].append("该文件存在硬链接，覆写内容会同时影响其他硬链接")
            if st.st_size > MAX_SINGLE_FILE_BYTES:
                base["reasons"].append("单文件超过粉碎上限（64 GB）")
                return base
            base["ok"] = True
            return base
        if not stat.S_ISDIR(st.st_mode):
            base["blocked"] = True
            base["reasons"].append("仅支持粉碎普通文件或目录")
            return base

        base["kind"] = "directory"
        if not recursive:
            try:
                with os.scandir(abs_path) as it:
                    has_child = any(True for _ in it)
            except OSError as exc:
                base["reasons"].append(f"无法读取目录：{type(exc).__name__}: {exc}")
                return base
            if has_child:
                base["reasons"].append("目标是目录且非空；如确需粉碎整个目录，请显式传入 recursive=True")
                return base
            base["ok"] = True
            base["entries_total"] = 1
            base["dir_count"] = 1
            base["_files"] = []
            base["_dirs"] = [abs_path]
            return base

        files: list[dict[str, Any]] = []
        dirs: list[str] = []
        skipped: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        stack = [abs_path]
        total_bytes = 0
        while stack:
            current = stack.pop()
            dirs.append(current)
            try:
                with os.scandir(current) as it:
                    children = list(it)
            except OSError as exc:
                errors.append({"path": current, "error": f"{type(exc).__name__}: {exc}"})
                continue
            for child in children:
                child_path = os.path.join(current, child.name)
                try:
                    cst = child.stat(follow_symlinks=False)
                except OSError as exc:
                    errors.append({"path": child_path, "error": f"{type(exc).__name__}: {exc}"})
                    continue
                if child.is_symlink() or _is_reparse(cst):
                    skipped.append({"path": child_path, "reason": "符号链接/重解析点，不跟随也不粉碎"})
                    continue
                if stat.S_ISDIR(cst.st_mode):
                    if len(dirs) + len(files) > MAX_FILES:
                        errors.append({"path": child_path, "error": f"条目数超过上限 {MAX_FILES}"})
                        break
                    stack.append(child_path)
                    continue
                if not stat.S_ISREG(cst.st_mode):
                    skipped.append({"path": child_path, "reason": "非普通文件"})
                    continue
                if child.name.lower() in _WINDOWS_SYSTEM_NAMES:
                    errors.append({"path": child_path, "error": "包含受保护的关键系统文件名"})
                    continue
                files.append({"path": child_path, "kind": "file", "size": int(cst.st_size)})
                total_bytes += int(cst.st_size)
                if len(files) > MAX_FILES:
                    errors.append({"path": child_path, "error": f"文件数量超过上限 {MAX_FILES}"})
                    break
                if total_bytes > MAX_TOTAL_BYTES:
                    errors.append({"path": child_path, "error": "目录总大小超过粉碎上限（256 GB）"})
                    break
            if errors and any("上限" in str(e.get("error") or "") for e in errors):
                break
        if skipped:
            base["warnings"].append(f"发现 {len(skipped)} 个符号链接/非普通文件，将跳过（不会跟随）")
            base["skipped"] = skipped[:50]
        if errors:
            base["errors"] = errors[:20]
            base["reasons"].append(
                f"目录枚举不完整：{len(errors)} 个条目无法读取或超过限制，为避免只粉碎部分内容已拒绝计划")
            return base
        all_entries = files + [{"path": d, "kind": "dir", "size": 0} for d in dirs]
        base["entries"] = all_entries[:PLAN_PREVIEW_LIMIT]
        base["entries_total"] = len(all_entries)
        base["entries_truncated"] = len(all_entries) > PLAN_PREVIEW_LIMIT
        base["file_count"] = len(files)
        base["dir_count"] = len(dirs)
        base["total_bytes"] = total_bytes
        base["total_size_text"] = _human_size(total_bytes)
        base["_files"] = [f["path"] for f in files]          # 内部执行用，输出前移除
        base["_dirs"] = dirs
        base["ok"] = True
        return base

    # ------------------------------------------------------------ 历史
    def _history_path(self) -> Path | None:
        return (self.state_dir / "history.jsonl") if self.state_dir is not None else None

    def _append_history(self, entry: dict[str, Any]) -> bool:
        path = self._history_path()
        if path is None:
            return False
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with self._lock:
                with path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
            return True
        except OSError:
            return False

    def history(self, limit: int = 50) -> list[dict[str, Any]]:
        path = self._history_path()
        if path is None or not path.is_file():
            return []
        try:
            limit = max(1, min(500, int(limit)))
        except (TypeError, ValueError):
            limit = 50
        rows: list[dict[str, Any]] = []
        try:
            with self._lock:
                with path.open("r", encoding="utf-8", errors="replace") as handle:
                    lines = handle.readlines()
        except OSError:
            return []
        for line in reversed(lines):
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                rows.append(row)
            if len(rows) >= limit:
                break
        return rows

    # ------------------------------------------------------------ 执行
    @staticmethod
    def _overwrite_file(path: str, passes: int, *, random_source: Callable[[int], bytes] | None = None,
                        chunk_size: int = CHUNK_SIZE) -> dict[str, Any]:
        """多遍随机覆写一个普通文件并截断；调用方保证路径已通过保护与类型校验。"""
        rng = random_source or os.urandom
        size_before = 0
        last_ino = None
        try:
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode) or _is_reparse(st):
                return {"ok": False, "error": "目标变为符号链接/重解析点，已中止"}
            if not stat.S_ISREG(st.st_mode):
                return {"ok": False, "error": "目标不是普通文件，已中止"}
            size_before = int(st.st_size)
            last_ino = (getattr(st, "st_dev", 0), getattr(st, "st_ino", 0))
            # 清除只读属性，保证 r+b 可写
            try:
                os.chmod(path, (st.st_mode & 0o7777) | stat.S_IWUSR)
            except OSError:
                pass
            with open(path, "r+b", buffering=0) as handle:
                fst = os.fstat(handle.fileno())
                if not stat.S_ISREG(fst.st_mode):
                    return {"ok": False, "error": "打开目标不是普通文件，已中止"}
                if last_ino is not None and last_ino[1] and (getattr(fst, "st_ino", 0) or 0) not in (0, last_ino[1]):
                    return {"ok": False, "error": "目标文件在校验后被替换，已中止"}
                for pass_index in range(passes):
                    handle.seek(0)
                    remaining = size_before
                    while remaining > 0:
                        n = min(chunk_size, remaining)
                        block = rng(n)
                        if not isinstance(block, (bytes, bytearray)) or len(block) != n:
                            raise RuntimeError("随机覆写数据源返回长度无效")
                        handle.write(block)
                        remaining -= n
                    handle.flush()
                    os.fsync(handle.fileno())
                handle.truncate(0)
                handle.flush()
                os.fsync(handle.fileno())
        except PermissionError as exc:
            return {"ok": False, "error": f"文件被占用或权限不足，无法粉碎：{exc}"}
        except OSError as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        # 随机改名后删除，避免原文件名残留在目录项
        directory = os.path.dirname(path)
        renamed = ""
        try:
            for _ in range(8):
                candidate = os.path.join(directory, f".dav_{secrets.token_hex(8)}")
                if not os.path.exists(candidate):
                    os.rename(path, candidate)
                    renamed = candidate
                    break
            target = renamed or path
            try:
                os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
            os.unlink(target)
        except OSError as exc:
            return {"ok": False, "error": f"覆写完成但删除/改名失败：{type(exc).__name__}: {exc}"}
        return {"ok": True, "size": size_before, "passes": passes}

    def shred(self, path: str | os.PathLike[str], *, confirm: bool = False,
              recursive: bool = False, passes: Any = DEFAULT_PASSES,
              random_source: Callable[[int], bytes] | None = None) -> dict[str, Any]:
        plan = self._plan(path, recursive=recursive, passes=passes)
        passes_n = int(plan.get("passes") or normalize_passes(passes))
        if not plan.get("ok"):
            return {**plan, "ok": False, "executed": False, "confirmation_required": True}
        target_path = plan["path"]
        if confirm is not True:
            return {
                **{k: v for k, v in plan.items() if not k.startswith("_")},
                "ok": False,
                "confirmation_required": True,
                "executed": False,
                "message": "文件粉碎必须显式传入 confirm=True 才会执行；本次未写入或删除任何文件。",
            }
        started = float(self._clock())
        file_results: list[dict[str, Any]] = []
        succeeded: list[str] = []
        succeeded_bytes = 0
        failed: list[dict[str, Any]] = []
        skipped_during_run: list[dict[str, Any]] = []
        kind = plan["kind"]
        if kind == "file":
            reason = protected_reason(target_path, state_dir=self.state_dir, extra_roots=self._protected_roots)
            if reason:
                failed.append({"path": target_path, "error": reason})
                file_paths = []
            else:
                file_paths = [target_path]
            dirs: list[str] = []
        else:
            file_paths = list(plan.get("_files") or [])
            dirs = list(plan.get("_dirs") or [])

        r0_files = 0
        r3_files = 0
        r0_client: Any | None = None
        r0_created: Any | None = None
        if random_source is None and file_paths and self._prefer_r0:
            r0_client, r0_auto = self._get_r0_client()
            if r0_auto:
                r0_created = r0_client
        r0_available = r0_client is not None
        try:
            for fpath in file_paths:
                reason = protected_reason(fpath, state_dir=self.state_dir, extra_roots=self._protected_roots)
                if reason:
                    failed.append({"path": fpath, "error": reason})
                    continue
                try:
                    lst = os.lstat(fpath)
                except FileNotFoundError:
                    skipped_during_run.append({"path": fpath, "reason": "执行前文件已不存在"})
                    continue
                except OSError as exc:
                    failed.append({"path": fpath, "error": f"{type(exc).__name__}: {exc}"})
                    continue
                if stat.S_ISLNK(lst.st_mode) or _is_reparse(lst):
                    skipped_during_run.append({"path": fpath, "reason": "执行前变为符号链接/重解析点"})
                    continue

                # 优先 R0：随机覆写 + 刷新 + 截断 + 删除均在驱动内完成。
                if r0_client is not None:
                    try:
                        r0_res = r0_client.shred_file(fpath, passes=passes_n)
                    except Exception as exc:  # noqa: BLE001
                        if _r0_unavailable_error(exc):
                            # 驱动未加载/版本过旧/无写权限：标记不可用，当前文件回退 R3。
                            self._r0_checked = True
                            self._r0_client = None
                            self._r0_reason = f"{type(exc).__name__}: {exc}"
                            r0_client = None
                        else:
                            error_text = f"R0 粉碎失败：{type(exc).__name__}: {exc}"
                            failed.append({"path": fpath, "error": error_text, "engine": "r0"})
                            file_results.append({"path": fpath, "ok": False, "engine": "r0", "error": error_text})
                            continue
                    else:
                        if r0_res.get("ok"):
                            nbytes = int(r0_res.get("file_size") or 0)
                            succeeded.append(fpath)
                            succeeded_bytes += nbytes
                            r0_files += 1
                            file_results.append({
                                "path": fpath, "ok": True, "engine": "r0", "bytes": nbytes,
                                "passes_completed": int(r0_res.get("passes_completed") or 0),
                                "bytes_written": int(r0_res.get("bytes_written") or 0),
                                "deleted": True, "delete_pending": False,
                            })
                        else:
                            # R0 已实际尝试过该文件：不回退 R3 二次操作，如实记录失败。
                            error_text = f"R0 粉碎失败：{r0_res.get('error') or '未知错误'}"
                            failed.append({"path": fpath, "error": error_text, "engine": "r0",
                                           "ntstatus": int(r0_res.get("ntstatus") or 0)})
                            file_results.append({
                                "path": fpath, "ok": False, "engine": "r0", "error": error_text,
                                "ntstatus": int(r0_res.get("ntstatus") or 0),
                                "delete_pending": bool(r0_res.get("delete_pending")),
                            })
                        continue

                # R3 用户态引擎（或明确回退）。
                try:
                    res = self._overwrite_file(fpath, passes_n, random_source=random_source)
                except Exception as exc:  # random_source 等可注入依赖失败时不得中断整个粉碎流程
                    res = {"ok": False, "error": f"粉碎内部错误：{type(exc).__name__}: {exc}"}
                if res.get("ok"):
                    nbytes = int(res.get("size") or 0)
                    succeeded.append(fpath)
                    succeeded_bytes += nbytes
                    r3_files += 1
                    file_results.append({"path": fpath, "ok": True, "engine": "r3", "bytes": nbytes})
                else:
                    error_text = str(res.get("error") or "粉碎失败")
                    failed.append({"path": fpath, "error": error_text, "engine": "r3"})
                    file_results.append({"path": fpath, "ok": False, "engine": "r3", "error": error_text})
        finally:
            if r0_created is not None:
                try:
                    r0_created.close()
                except Exception:  # noqa: BLE001
                    pass

        removed_dirs = 0
        dir_errors: list[dict[str, Any]] = []
        if kind == "directory" and not failed:
            for directory in reversed(dirs):
                try:
                    lst = os.lstat(directory)
                    if stat.S_ISLNK(lst.st_mode) or _is_reparse(lst):
                        dir_errors.append({"path": directory, "error": "目录变为符号链接/重解析点，未删除"})
                        continue
                    os.rmdir(directory)
                    removed_dirs += 1
                except OSError as exc:
                    dir_errors.append({"path": directory, "error": f"{type(exc).__name__}: {exc}"})
        elif kind == "directory" and plan.get("skipped"):
            dir_errors.append({"path": target_path, "error": "目录内含被跳过的符号链接/非普通文件，保留目录未删除"})

        failed.extend(dir_errors)
        total_files = plan.get("file_count", 0)
        if kind == "file":
            total_files = 1
        all_ok = not failed
        status = "shredded" if all_ok else ("partial" if succeeded or removed_dirs else "failed")
        if r0_files and r3_files:
            engine_summary = "mixed"
        elif r0_files:
            engine_summary = "r0"
        elif r3_files:
            engine_summary = "r3"
        else:
            engine_summary = "none"
        fallback_reason = self._r0_reason if (r3_files > 0 and self._r0_reason and self._prefer_r0) else ""
        elapsed = max(0.0, float(self._clock()) - started)
        entry = {
            "ts": float(self._clock()),
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self._clock())),
            "path": target_path,
            "kind": kind,
            "passes": passes_n,
            "files": len(succeeded),
            "bytes": int(succeeded_bytes),
            "status": status,
            "engine": engine_summary,
            "r0_files": r0_files,
            "r3_files": r3_files,
            "r0_fallback_reason": fallback_reason,
            "failed_count": len(failed),
            "errors": failed[:10],
            "elapsed_ms": int(elapsed * 1000),
        }
        history_written = self._append_history(entry)
        result: dict[str, Any] = {
            "ok": all_ok,
            "executed": True,
            "confirmation_required": True,
            "path": target_path,
            "kind": kind,
            "passes": passes_n,
            "engine": engine_summary,
            "r0_files": r0_files,
            "r3_files": r3_files,
            "r0_available": bool(r0_available),
            "r0_fallback_reason": fallback_reason,
            "files_total": total_files,
            "files_shredded": len(succeeded),
            "bytes_shredded": int(succeeded_bytes),
            "dirs_removed": removed_dirs,
            "total_bytes": int(plan.get("total_bytes", 0)),
            "total_size_text": plan.get("total_size_text", "0 B"),
            "status": status,
            "file_results": file_results[:50],
            "failed": failed[:50],
            "skipped": (plan.get("skipped") or [])[:50] + skipped_during_run[:50],
            "warnings": plan.get("warnings") or [],
            "elapsed_ms": int(elapsed * 1000),
            "history_written": history_written,
        }
        if not all_ok:
            result["error"] = "；".join(f"{Path(f['path']).name}: {f['error']}" for f in failed[:3])
            result["message"] = ("部分文件未能粉碎（可能仍被占用或权限不足），已成功项无法恢复；"
                                 "可先使用文件解除占用后重试。")
        elif engine_summary == "r0":
            result["message"] = ("文件粉碎已完成（R0 内核随机覆写 + 截断 + 删除）；历史已记录。"
                                 "SSD/快照/备份介质上无法保证物理彻底擦除。")
        elif engine_summary == "mixed":
            result["message"] = (f"文件粉碎已完成（R0 {r0_files} 个、R3 {r3_files} 个）；历史已记录。"
                                 "SSD/快照/备份介质上无法保证物理彻底擦除。")
        elif engine_summary == "r3":
            reason_text = f"；R0 回退原因：{fallback_reason}" if fallback_reason else ""
            result["message"] = ("文件粉碎已完成（R3 用户态覆写删除" + reason_text +
                                 "）；历史已记录。SSD/快照/备份介质上无法保证物理彻底擦除。")
        else:
            result["message"] = "文件粉碎流程完成，没有文件被粉碎；历史已记录。"
        return result

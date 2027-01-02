"""R0 系统关键进程句柄保护（LSASS 等）。

边界：
- 这是 DreamAVKernel 的对象回调：登记目标进程后，回调削减其他进程对该进程的
  部分句柄权限（终止/创建线程/VM 操作等），**不是 PPL/ELAM**，也不能防住已取得
  内核权限的攻击者。
- 只登记位于 ``%SystemRoot%\\System32`` 的真实系统进程，拒绝同名临时目录冒牌进程。
- 需要 DreamAVKernel 已加载并以管理员/SYSTEM 打开控制设备；默认不启用。
- LSASS 被其他安全产品/备份软件访问时可能受影响，必须先在小范围验证。
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable
from typing import Any

DEFAULT_SYSTEM_PROCESSES = ("lsass.exe",)
_MAX_NAMES = 16


def normalize_process_names(names: Iterable[str] | None) -> list[str]:
    """只接受 basename，自动补 .exe；拒绝路径/通配符/空值。"""
    result: list[str] = []
    for raw in names or DEFAULT_SYSTEM_PROCESSES:
        text = str(raw or "").strip().strip('"').replace("/", "\\")
        text = os.path.basename(text).lower()
        if not text:
            continue
        if not text.endswith(".exe"):
            text += ".exe"
        if not text[:-4] or any(ch in text for ch in "*?\\<>|:"):
            raise ValueError(f"无效的系统进程名：{raw!r}")
        if text not in result:
            result.append(text)
    if not result:
        raise ValueError("至少提供一个系统进程名")
    if len(result) > _MAX_NAMES:
        raise ValueError(f"一次最多保护 {_MAX_NAMES} 个进程名")
    return result


def _system32_root(system_root: str | None = None) -> str:
    root = system_root or os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.normcase(os.path.normpath(os.path.join(root, "System32")))


def find_system_processes(
    names: Iterable[str] | None = DEFAULT_SYSTEM_PROCESSES,
    *,
    system_root: str | None = None,
    process_iter: Callable[..., Iterable[Any]] | None = None,
) -> list[dict[str, Any]]:
    """查找位于真实 System32 下的目标进程；返回 pid/name/exe，稳定按 pid 排序。"""
    wanted = set(normalize_process_names(names))
    root = _system32_root(system_root)
    if process_iter is None:
        try:
            import psutil  # type: ignore[import-untyped]
        except Exception:
            return []
        process_iter = psutil.process_iter
    found: list[dict[str, Any]] = []
    try:
        iterator = process_iter(["pid", "name", "exe"])
    except Exception:
        return []
    for proc in iterator:
        try:
            info = proc.info if hasattr(proc, "info") else proc
            name = str(info.get("name") or "").strip().lower()
            pid = int(info.get("pid") or 0)
            exe = str(info.get("exe") or "")
        except (TypeError, ValueError, AttributeError):
            continue
        if not pid or name not in wanted or not exe:
            continue
        norm = os.path.normcase(os.path.normpath(exe))
        if os.path.dirname(norm) != root:
            continue
        found.append({"pid": pid, "name": name, "exe": norm})
    found.sort(key=lambda item: item["pid"])
    return found


def protect_self(client: Any, *, enable: bool = True) -> dict[str, Any]:
    """登记当前进程并开启/关闭 R0 句柄保护。

    API/服务器进程调用时保护的是 DreamAV 自身进程；CLI 调用只能保护该 CLI 进程，
    不能保护另一个 GUI 进程。关闭只切 mode，不清空其他受保护进程（例如 LSASS）。
    """
    pid = os.getpid()
    errors: list[str] = []
    if enable:
        try:
            client.add_protected_process(pid)
            client.set_protection_mode("enabled")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{type(exc).__name__}: {exc}")
        result: dict[str, Any] = {"ok": not errors, "enabled": not errors,
                                  "mode": "enabled" if not errors else "unchanged",
                                  "pid": pid, "errors": errors}
    else:
        try:
            client.set_protection_mode("disabled")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{type(exc).__name__}: {exc}")
        result = {"ok": not errors, "enabled": False,
                  "mode": "disabled" if not errors else "unchanged",
                  "pid": pid, "errors": errors}
    status = getattr(client, "protection_status", None)
    if callable(status):
        try:
            result["status"] = status()
        except Exception as exc:  # noqa: BLE001
            result["status_error"] = f"{type(exc).__name__}: {exc}"
    result["note"] = ("R0 对象回调削减部分句柄权限，不是 PPL；关闭 mode 不会清空 "
                      "LSASS 等其他受保护进程。")
    return result


def protect_system_processes(
    client: Any,
    *,
    names: Iterable[str] | None = DEFAULT_SYSTEM_PROCESSES,
    enable: bool = True,
    clear: bool = False,
    system_root: str | None = None,
    process_iter: Callable[..., Iterable[Any]] | None = None,
) -> dict[str, Any]:
    """登记目标进程并开启/关闭句柄保护；返回每个目标的真实结果。

    ``client`` 需提供 ``add_protected_process(pid)``、``set_protection_mode(mode)``，
    可选 ``clear_protected_processes()`` 与 ``protection_status()``。
    """
    try:
        wanted = normalize_process_names(names)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    if not enable:
        errors: list[str] = []
        try:
            if clear:
                client.clear_protected_processes()
            client.set_protection_mode("disabled")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{type(exc).__name__}: {exc}")
        result: dict[str, Any] = {"ok": not errors, "enabled": False,
                                  "mode": "disabled", "cleared": bool(clear),
                                  "errors": errors}
        status = getattr(client, "protection_status", None)
        if callable(status):
            try:
                result["status"] = status()
            except Exception as exc:  # noqa: BLE001
                result["status_error"] = f"{type(exc).__name__}: {exc}"
        return result

    targets = find_system_processes(wanted, system_root=system_root,
                                    process_iter=process_iter)
    registered: list[dict[str, Any]] = []
    errors: list[str] = []
    if not targets:
        return {"ok": False, "enabled": False, "mode": "unchanged",
                "names": wanted, "registered": [], "targets": [],
                "error": "没有找到位于 System32 的目标进程（可能未运行或权限不足）"}
    for target in targets:
        try:
            client.add_protected_process(int(target["pid"]))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{target['name']}({target['pid']}): {type(exc).__name__}: {exc}")
            continue
        registered.append(target)
    mode = "unchanged"
    if registered:
        try:
            client.set_protection_mode("enabled")
            mode = "enabled"
        except Exception as exc:  # noqa: BLE001
            errors.append(f"开启句柄保护失败：{type(exc).__name__}: {exc}")
    status = getattr(client, "protection_status", None)
    payload: dict[str, Any] = {
        "ok": bool(registered) and not errors,
        "enabled": bool(registered) and mode == "enabled",
        "mode": mode,
        "names": wanted,
        "registered": registered,
        "targets": targets,
        "errors": errors,
        "note": "R0 对象回调只削减部分句柄权限，不是 PPL/ELAM；需保持驱动加载。",
    }
    if callable(status):
        try:
            payload["status"] = status()
        except Exception as exc:  # noqa: BLE001
            payload["status_error"] = f"{type(exc).__name__}: {exc}"
    return payload

"""主动防御首次运行指引：探测/安装内核驱动、WFP、文件过滤器与运行时保护。

本模块只做三件事，全部结果都按实际探测如实返回：

1. ``probe_setup``：只读探测 DreamAVKernel / DreamAVWfp / DreamAVFilter / DreamAVArp / DreamAVApiGuard 是否就绪；
2. ``install_drivers``：在已提权进程中调用 driver/ 下的安装脚本（UAC 由调用方请求）；
3. ``enable_runtime_protection``：对 DreamAVKernel 启用 self-only PPL-like 自保护
   与关键进程句柄保护，供独立诊断/首次指引使用。

边界：
- 测试签名驱动只能在开启 test signing、关闭 Secure Boot 的隔离/测试机加载；
  这不是可对外分发的 WHQL/正式签名方案。
- 安装脚本安装的是本仓库构建出的包；本模块不会下载或替换驱动。
- “self-PPL”是 DreamAVKernel 对调用进程自身的 EPROCESS 字节修改，不是
  Microsoft 官方 PPL/ELAM 授权。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from .config import DATA_DIR, PROJECT_ROOT
from .elevation import is_admin

COMPONENTS: tuple[str, ...] = ("kernel", "wfp", "filter")
# Partner loader owns the full active-defense stack, including the NDIS ARP guard
# and the kernel API interception driver (DreamAVApiGuard).
PARTNER_COMPONENTS: tuple[str, ...] = ("kernel", "wfp", "filter", "arp", "api_guard")
COMPONENT_LABELS = {
    "kernel": "DreamAVKernel 内核控制驱动（注册表/进程阻止、BYOVD 哈希、self-PPL、句柄保护）",
    "wfp": "DreamAVWfp 网络过滤驱动（WFP ALE callout）",
    "filter": "DreamAVFilter 文件微过滤器（执行门控/文件事件）",
    "arp": "DreamAVArp NDIS 轻量筛选器（ARP 欺骗检测与阻断）",
    "api_guard": "DreamAVApiGuard 内核态 API 拦截驱动（进程/线程句柄、注册表写、进程创建）",
}
MARKER_RELATIVE = Path("guard") / "onboarding.json"
INSTALL_SCRIPTS = {
    "kernel": ("install-test.ps1", ["-Configuration", "Release", "-Start"]),
    "wfp": ("install-wfp.ps1", ["-Configuration", "Release"]),
    "filter": ("install-filter-test.ps1", ["-Configuration", "Release", "-Load"]),
    "arp": ("install-arp.ps1", ["-Configuration", "Release"]),
    "api_guard": ("install-api-guard.ps1", ["-Configuration", "Release", "-Start"]),
}
# 安装脚本依赖的冻结包文件/目录（相对程序根目录）。发布包若漏带 driver/ 或
# bin/x64/Release 驱动包，必须在请求 UAC 前明确报错，不能让提权子进程静默失败。
PAYLOAD_PACKAGE_DIRS = {
    "kernel": "DreamAVKernelPackage",
    "wfp": "DreamAVWfpPackage",
    "filter": "DreamAVFilterPackage",
    "arp": "DreamAVArpPackage",
    "api_guard": "DreamAVApiGuardPackage",
}
PAYLOAD_EXTRA_FILES = {
    "filter": ("driver/filter-package.ps1",),
}

Runner = Callable[[list[str], int], subprocess.CompletedProcess[str]]


def driver_payload_status(
    project_root: Path | str | None = None,
    components: Iterable[str] = COMPONENTS,
) -> dict[str, Any]:
    """只读检查安装包是否随包携带指定组件的安装脚本与驱动包。"""
    root = Path(project_root or PROJECT_ROOT)
    selected = [str(item) for item in components]
    missing: list[str] = []
    for name in selected:
        script_name, _ = INSTALL_SCRIPTS.get(name, ("", []))
        if not script_name or not (root / "driver" / script_name).is_file():
            missing.append(str(root / "driver" / script_name) if script_name else f"未知组件 {name}")
        package_name = PAYLOAD_PACKAGE_DIRS.get(name)
        if package_name:
            package = root / "bin" / "x64" / "Release" / package_name
            for suffix in (".sys", ".inf", ".cat"):
                if not list(package.glob(f"*{suffix}")):
                    missing.append(str(package / f"*{suffix}"))
        for relative in PAYLOAD_EXTRA_FILES.get(name, ()):
            if not (root / relative).is_file():
                missing.append(str(root / relative))
    return {"ok": not missing, "root": str(root), "components": selected, "missing": missing}


def marker_path(data_dir: Path | str | None = None) -> Path:
    return Path(data_dir or DATA_DIR) / MARKER_RELATIVE


def load_marker(data_dir: Path | str | None = None) -> dict[str, Any]:
    path = marker_path(data_dir)
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
        return value if isinstance(value, dict) else {}
    except Exception:  # noqa: BLE001 - 未首次运行/损坏都按空标记处理
        return {}


def _write_marker(document: dict[str, Any], data_dir: Path | str | None = None) -> None:
    path = marker_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(document, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        try:
            if temp.exists():
                temp.unlink()
        except OSError:
            pass


def record_declined(data_dir: Path | str | None = None, reason: str = "用户跳过") -> dict[str, Any]:
    document = load_marker(data_dir)
    document.update({"declined_at": int(time.time()), "declined_reason": reason})
    _write_marker(document, data_dir)
    return document


def clear_declined(data_dir: Path | str | None = None) -> dict[str, Any]:
    document = load_marker(data_dir)
    document.pop("declined_at", None)
    document.pop("declined_reason", None)
    _write_marker(document, data_dir)
    return document


def probe_setup(project_root: Path | str | None = None) -> dict[str, Any]:
    """只读探测三个驱动；不安装、不启动、不修改策略。"""
    root = Path(project_root or PROJECT_ROOT)
    result: dict[str, Any] = {
        "ok": True, "admin": is_admin(), "root": str(root),
        "components": {}, "missing": [], "ready": False, "error": "",
    }
    components: dict[str, Any] = result["components"]  # type: ignore[assignment]
    try:
        from .r0.client import probe as r0_probe

        r0 = r0_probe()
        components["kernel"] = {
            "installed": bool(r0.get("available")),
            "ready": bool(r0.get("available")),
            "available": bool(r0.get("available")),
            "driver_version": r0.get("driver_version"),
            "driver_version_text": r0.get("driver_version_text", ""),
            "hash_unlimited": bool(r0.get("driver_hash_unlimited")),
            "self_ppl": bool(r0.get("self_protection")),
            "error": str(r0.get("error") or ""),
        }
    except Exception as exc:  # noqa: BLE001
        components["kernel"] = {"installed": False, "ready": False, "available": False,
                                "error": f"{type(exc).__name__}: {exc}"}
    try:
        from .network import wfp_client

        wfp = wfp_client.driver_status()
        capabilities = wfp.get("capabilities") if isinstance(wfp.get("capabilities"), dict) else {}
        capable = bool(capabilities.get("default_deny"))
        components["wfp"] = {
            "installed": bool(wfp.get("loaded")),
            "ready": bool(wfp.get("ready") and capable),
            "loaded": wfp.get("loaded"),
            "version": wfp.get("version"),
            "abi": wfp.get("abi"),
            "capabilities": dict(capabilities),
            "requires": "1.2.0+ (ABI 2, 默认拒绝)",
            "error": str(wfp.get("error") or ("" if capable or not wfp.get("ready") else
                                             "DreamAVWfp 版本过旧，需要 1.2.0 或更高版本")),
        }
    except Exception as exc:  # noqa: BLE001
        components["wfp"] = {"installed": False, "ready": False, "loaded": False,
                             "error": f"{type(exc).__name__}: {exc}"}
    try:
        from .r0.filter_client import probe_filter

        flt = probe_filter()
        components["filter"] = {
            "installed": bool(flt.get("available")),
            "ready": bool(flt.get("available")),
            "available": bool(flt.get("available")),
            "port": flt.get("port", ""),
            "error": str(flt.get("error") or ""),
        }
    except Exception as exc:  # noqa: BLE001
        components["filter"] = {"installed": False, "ready": False, "available": False,
                                "error": f"{type(exc).__name__}: {exc}"}
    try:
        from .network import arp_client

        arp = arp_client.probe()
        components["arp"] = {
            "installed": bool(arp.get("available")),
            "ready": bool(arp.get("available")),
            "available": bool(arp.get("available")),
            "version": arp.get("version"),
            "mode": arp.get("mode"),
            "attached_interfaces": arp.get("attached_interfaces"),
            "error": str(arp.get("error") or ""),
        }
    except Exception as exc:  # noqa: BLE001
        components["arp"] = {"installed": False, "ready": False, "available": False,
                             "error": f"{type(exc).__name__}: {exc}"}
    try:
        from .r0 import api_guard_client

        guard = api_guard_client.probe()
        components["api_guard"] = {
            "installed": bool(guard.get("available")),
            "ready": bool(guard.get("available")),
            "available": bool(guard.get("available")),
            "driver_version": guard.get("driver_version"),
            "abi_version": guard.get("abi_version"),
            "mode": guard.get("mode"),
            "rule_count": guard.get("rule_count"),
            "callback_names": list(guard.get("callback_names") or []),
            "error": str(guard.get("error") or ""),
        }
    except Exception as exc:  # noqa: BLE001
        components["api_guard"] = {"installed": False, "ready": False, "available": False,
                                   "error": f"{type(exc).__name__}: {exc}"}
    missing = [name for name in COMPONENTS if not components[name].get("ready")]
    result["missing"] = missing
    result["ready"] = not missing
    return result


def first_run_state(project_root: Path | str | None = None,
                    data_dir: Path | str | None = None) -> dict[str, Any]:
    """首次运行是否需要自动询问；用户拒绝后不在后续启动反复打扰。"""
    status = probe_setup(project_root)
    marker = load_marker(data_dir)
    declined = bool(marker.get("declined_at"))
    return {
        "needs_prompt": bool(not status["ready"] and not declined),
        "guide_completed": bool(marker.get("guide_completed_at") or marker.get("guide_skipped_at")),
        "guide_skipped": bool(marker.get("guide_skipped_at")),
        "needs_guide": bool(not (marker.get("guide_completed_at") or marker.get("guide_skipped_at"))),
        "declined": declined,
        "status": status,
        "marker": marker,
        "marker_path": str(marker_path(data_dir)),
    }


def complete_guide(data_dir: Path | str | None = None, *, skipped: bool = False,
                   backend: str | None = None, preset: str | None = None) -> dict[str, Any]:
    """记录首次使用向导已看过/已跳过；之后不再每次启动自动弹出。

    ``backend`` / ``preset`` 记录用户在向导里选择的主动防御后端与防护档位，
    便于后续诊断“首次引导选择了什么”，真正的配置以 config.json 为准。
    """
    document = load_marker(data_dir)
    now = int(time.time())
    if skipped:
        document.setdefault("guide_skipped_at", now)
    else:
        document["guide_completed_at"] = now
        document["guide_version"] = 3
        if backend in ("wesp", "r0"):
            document["guide_backend"] = backend
        if preset:
            document["guide_preset"] = str(preset)
        document.pop("guide_skipped_at", None)
    _write_marker(document, data_dir)
    return document


def _default_runner(command: list[str], timeout: int = 300) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace")


def _powershell() -> str:
    return shutil.which("powershell.exe") or shutil.which("powershell") or "powershell.exe"


def install_drivers(
    components: Iterable[str] = COMPONENTS,
    *,
    project_root: Path | str | None = None,
    data_dir: Path | str | None = None,
    runner: Runner | None = None,
    trust_test_certificate: bool = True,
    timeout: int = 300,
) -> dict[str, Any]:
    """安装并启动驱动包；必须在管理员进程中调用，否则返回 needs_elevation。

    每个组件独立执行并记录成功/失败，单个组件失败不掩盖其他组件的结果。只有
    所有请求的组件探测为 ready 时 ok 才为 True。安装结果写入 onboarding 标记。
    """
    root = Path(project_root or PROJECT_ROOT)
    selected = [str(item) for item in components]
    unknown = [item for item in selected if item not in INSTALL_SCRIPTS]
    if unknown:
        return {"ok": False, "error": f"未知驱动组件：{', '.join(unknown)}",
                "results": {}, "status": probe_setup(root)}
    if not is_admin():
        return {"ok": False, "needs_elevation": True,
                "error": "需要管理员权限（UAC）才能安装/启动内核驱动",
                "results": {}, "status": probe_setup(root)}
    run = runner or _default_runner
    results: dict[str, Any] = {}
    for name in selected:
        script_name, args = INSTALL_SCRIPTS[name]
        script = root / "driver" / script_name
        if not script.is_file():
            results[name] = {"ok": False, "error": f"找不到安装脚本：{script}"}
            continue
        command = [_powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass",
                   "-File", str(script), *args]
        if trust_test_certificate:
            command.append("-TrustTestCertificate")
        started = time.time()
        try:
            proc = run(command, timeout)
            output = ((proc.stdout or "") + (proc.stderr or "")).strip()
            results[name] = {
                "ok": proc.returncode == 0,
                "returncode": proc.returncode,
                "output": output[-2500:],
                "seconds": round(time.time() - started, 2),
            }
            if proc.returncode != 0:
                results[name]["error"] = (output.splitlines()[-1] if output else
                                          f"安装脚本退出码 {proc.returncode}")
        except Exception as exc:  # noqa: BLE001 - 一个组件失败不影响其他组件
            results[name] = {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                             "seconds": round(time.time() - started, 2)}
    status = probe_setup(root)
    requested_ready = all(bool(status["components"].get(name, {}).get("ready"))
                          for name in selected)
    script_failed = [name for name, item in results.items() if not item.get("ok")]
    payload: dict[str, Any] = {
        "ok": bool(requested_ready and not script_failed),
        "admin": True,
        "results": results,
        "status": status,
        "requested": selected,
        "completed_at": int(time.time()),
    }
    errors: list[str] = []
    failed_names: list[str] = []
    if not requested_ready:
        failed = [name for name in selected
                  if not status["components"].get(name, {}).get("ready")]
        errors.append("驱动未全部就绪：" + "、".join(failed))
        failed_names.extend(failed)
    if script_failed:
        details: list[str] = []
        for name in script_failed:
            item = results.get(name) or {}
            reason = str(item.get("error") or "安装脚本返回非零退出码").strip()
            if len(reason) > 300:
                reason = reason[-300:]
            details.append(f"{name}（{reason}）")
            if name not in failed_names:
                failed_names.append(name)
        errors.append("驱动安装脚本执行失败：" + "；".join(details))
    if errors:
        payload["error"] = "；".join(errors)
        payload["failed"] = failed_names
    document = load_marker(data_dir)
    recorded_names = list(COMPONENTS) + [name for name in selected if name not in COMPONENTS]
    document.update({
        "last_attempt_at": int(time.time()),
        "last_components": selected,
        "last_ok": bool(payload["ok"]),
        "last_error": str(payload.get("error") or ""),
        "components": {name: bool(status["components"].get(name, {}).get("ready"))
                       for name in recorded_names},
    })
    if payload["ok"]:
        document.update({"completed_at": int(time.time()), "version": 1})
        document.pop("declined_at", None)
    _write_marker(document, data_dir)
    return payload


def enable_runtime_protection(
    client: Any | None = None,
    *,
    names: Iterable[str] = ("lsass.exe",),
    protect_self: bool = True,
) -> dict[str, Any]:
    """对当前进程启用 self-PPL 近似自保护，并登记关键进程句柄保护。

    返回的 ``applied`` 来自驱动状态查询，不以调用成功冒充已生效。该函数在
    独立进程里执行时只保护那个进程；Guard 启动时会对自己重复相同步骤。
    """
    own = client is None
    errors: list[str] = []
    result: dict[str, Any] = {"ok": False, "self_ppl": {}, "key_process": {},
                              "admin": is_admin(), "errors": errors}
    if own:
        try:
            from .r0.client import R0Client

            client = R0Client().open()
        except Exception as exc:  # noqa: BLE001
            errors.append(f"打开 DreamAVKernel 失败：{type(exc).__name__}: {exc}")
            return result
    try:
        try:
            enabled = client.set_self_protection(True)
            state = client.self_protection_status()
            result["self_ppl"] = {"enable": enabled, "status": state}
            if not (enabled.get("ok") and state.get("applied")):
                errors.append("self-PPL 未实际生效")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"self-PPL 失败：{type(exc).__name__}: {exc}")
        try:
            from .r0.system_protection import protect_system_processes

            protected = protect_system_processes(client, names=list(names), enable=True)
            if protect_self and protected.get("enabled"):
                try:
                    client.add_protected_process(os.getpid())
                    protected["self_registered_pid"] = os.getpid()
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"本进程句柄保护登记失败：{type(exc).__name__}: {exc}")
            result["key_process"] = protected
            if not protected.get("enabled"):
                errors.append(str(protected.get("error") or "关键进程句柄保护未启用"))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"关键进程句柄保护失败：{type(exc).__name__}: {exc}")
        if hasattr(client, "protection_status"):
            try:
                result["protection_status"] = client.protection_status()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"读取保护状态失败：{type(exc).__name__}: {exc}")
        result["ok"] = not errors
        return result
    finally:
        if own and client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass

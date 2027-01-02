"""主动防御首次运行指引：探测/安装内核驱动、WFP、文件过滤器与运行时保护。

本模块只做三件事，全部结果都按实际探测如实返回：

1. ``probe_setup``：只读探测 DreamAVKernel / DreamAVWfp / DreamAVFilter / DreamAVArp / DreamAVApiGuard 是否就绪；
2. ``install_drivers``：在已提权进程中调用 driver/ 下的安装脚本（UAC 由调用方请求）；
3. ``enable_runtime_protection``：请求进程句柄保护，供独立诊断/首次指引使用。

边界：
- 测试签名驱动只能在开启 test signing、关闭 Secure Boot 的隔离/测试机加载；
  这不是可对外分发的 WHQL/正式签名方案。
- 安装脚本安装的是本仓库构建出的包；本模块不会下载或替换驱动。
- 旧版 self-PPL 已停用，不能将句柄保护等同于 Microsoft PPL/ELAM 授权。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from .config import DATA_DIR, PROJECT_ROOT
from .elevation import is_admin

COMPONENTS: tuple[str, ...] = ("kernel", "wfp", "filter")
# Partner loader owns the full active-defense stack, including the NDIS ARP guard
# and the kernel API interception driver (DreamAVApiGuard).
PARTNER_COMPONENTS: tuple[str, ...] = ("kernel", "wfp", "filter", "arp", "api_guard")
COMPONENT_LABELS = {
    "kernel": "DreamAVKernel 内核控制驱动（注册表/进程阻止、BYOVD 哈希、句柄保护）",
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
    "kernel": ("driver/kernel-package.ps1", "bin/x64/Release/build-info.json",
               "bin/x64/Release/DreamAVKernel.sys", "bin/x64/Release/DreamAVKernel.inf"),
    "filter": ("driver/filter-package.ps1",),
    "arp": ("driver/arp-package.ps1", "bin/x64/Release/DreamAVArpPackage/build-info.json"),
}

Runner = Callable[[list[str], int], subprocess.CompletedProcess[str]]


def _check_arp_payload(package: Path) -> None:
    """提权前只校验清单与包内容；INF 身份、目录签名及信任仍由安装脚本复核。"""
    from .policy_reload import MAX_POLICY_BYTES, decode_policy_json

    def check_file(path: Path) -> None:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_size <= 0
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError(f"{path.name} 为空或不是普通文件")

    manifest = package / "build-info.json"
    check_file(manifest)
    with manifest.open("rb") as stream:
        info = decode_policy_json(stream.read(MAX_POLICY_BYTES + 1))
    if (not isinstance(info, dict) or info.get("driver") != "DreamAVArp"
            or info.get("configuration") != "Release" or info.get("driver_version") != "1.1.0.0"
            or type(info.get("abi")) is not int or info["abi"] != 1):
        raise ValueError("需要 DreamAVArp Release 1.1.0.0（ABI 1）清单")
    if info.get("signature") not in ("test-only", "production"):
        raise ValueError("缺少有效的 DreamAVArp 签名声明")

    names = ("DreamAVArp.inf", "DreamAVArp.sys", "dreamavarp.cat")
    files = info.get("files")
    if not isinstance(files, list) or len(files) != len(names):
        raise ValueError("DreamAVArp 文件清单不完整")
    hashes: dict[str, str] = {}
    for entry in files:
        if (not isinstance(entry, dict) or not isinstance(entry.get("name"), str)
                or not isinstance(entry.get("sha256"), str)):
            raise ValueError("DreamAVArp 文件清单格式无效")
        hashes[entry["name"].lower()] = entry["sha256"].lower()
    # 只从固定路径读取，不将清单中的名字拼入路径。三项各出现一次才会全部匹配。
    for name in names:
        path = package / name
        check_file(path)
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != hashes.get(name.lower()):
                raise ValueError(f"{name} 缺少唯一匹配的 SHA-256 摘要")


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
            if name == "arp" and (package / "build-info.json").is_file():
                try:
                    _check_arp_payload(package)
                except (OSError, ValueError, RecursionError) as exc:
                    missing.append(f"{package / 'build-info.json'}：{exc}")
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


def _kernel_access_error(info: dict[str, Any]) -> str:
    from .r0.client import readiness_error

    error = readiness_error(info)
    if not error and info.get("read_only") is not False:
        return "DreamAVKernel 未确认当前连接可写"
    return error


def _probe_kernel() -> dict[str, Any]:
    from .r0.client import probe

    r0 = probe()
    available = r0.get("available") is True
    callbacks = r0.get("callbacks") if isinstance(r0.get("callbacks"), dict) else {}
    missing = [name for name in ("object", "process", "image", "thread")
               if callbacks.get(name) is not True]
    error = r0.get("error") or _kernel_access_error(r0)
    if not error and missing:
        error = "DreamAVKernel 未确认注册回调：" + "、".join(missing)
    # 已注册回调只说明可下发策略，不代表已有规则或目标正在受保护。
    return {
        "installed": available, "available": available, "ready": available and not error,
        "protocol_version": r0.get("protocol_version"), "read_only": r0.get("read_only"),
        "driver_version": r0.get("driver_version"),
        "driver_version_text": r0.get("driver_version_text", ""),
        "callbacks": dict(callbacks), "hash_unlimited": bool(r0.get("driver_hash_unlimited")),
        "self_ppl": False, "error": str(error or ""),
    }


def _probe_wfp() -> dict[str, Any]:
    from .network import wfp_client

    wfp = wfp_client.driver_status()
    loaded = wfp.get("loaded") is True
    capabilities = wfp.get("capabilities") if isinstance(wfp.get("capabilities"), dict) else {}
    version = wfp.get("version")
    match = re.fullmatch(r"([0-9]{1,5})\.([0-9]{1,3})\.([0-9]{1,3})", str(version))
    requires = "1.2.0+ (ABI 2, 默认拒绝)"
    error = wfp.get("error")
    if not error and (not loaded or wfp.get("ready") is not True):
        error = "DreamAVWfp 未加载或过滤引擎尚未就绪"
    if not error and (type(wfp.get("abi")) is not int or wfp["abi"] != wfp_client.ABI
                      or capabilities.get("default_deny") is not True
                      or not match or tuple(map(int, match.groups())) < (1, 2, 0)):
        error = f"DreamAVWfp 版本或能力不匹配，需要 {requires}"
    return {
        "installed": loaded, "available": loaded, "ready": loaded and not error,
        "loaded": wfp.get("loaded"), "version": version, "abi": wfp.get("abi"),
        "capabilities": dict(capabilities), "rule_count": wfp.get("rule_count"),
        "requires": requires, "error": str(error or ""),
    }


def _probe_filter() -> dict[str, Any]:
    from .r0 import filter_client

    # 只读状态端口与执行门控的独占 broker 端口分离，不能用连接后者来试探。
    flt = filter_client.filter_status()
    available = flt.get("available") is True
    version = flt.get("version")
    error = flt.get("error")
    if available and (type(version) is not int or version != filter_client.PROTOCOL_VERSION):
        error = error or f"DreamAVFilter 需要协议版本 {filter_client.PROTOCOL_VERSION}"
    ready = available and not error
    # filter_status 将 ULONG 标志解码为整数；字符串和其他非零值不是有效标志。
    connected = isinstance(flt.get("connected"), int) and flt["connected"] == 1
    gate_enabled = isinstance(flt.get("gate_enabled"), int) and flt["gate_enabled"] == 1
    pid = flt.get("broker_pid")
    return {
        "installed": available, "available": available, "ready": ready,
        "port": filter_client.STATUS_PORT, "version": version,
        "connected": connected, "gate_enabled": gate_enabled, "broker_pid": pid,
        "active": ready and connected and gate_enabled and type(pid) is int and pid > 0,
        "error": str(error or ""),
    }


def _probe_arp() -> dict[str, Any]:
    from .network import arp_client

    arp = arp_client.probe()
    available = arp.get("available") is True
    compatible = (type(arp.get("version")) is int and type(arp.get("driver_version")) is int
                  and arp_client.compatible_status(arp))
    ready = available and compatible and not arp.get("error")
    interfaces = arp.get("attached_interfaces")
    return {
        "installed": available, "available": available, "ready": ready,
        "version": arp.get("version"), "driver_version": arp.get("driver_version"),
        "requires": "1.1.0 (ABI 1)", "mode": arp.get("mode"),
        "attached_interfaces": interfaces,
        "active": (ready and arp.get("active") is True and arp.get("mode") in ("monitor", "block")
                   and type(interfaces) is int and interfaces > 0),
        "error": str(arp.get("error") or (arp_client.VERSION_ERROR if available and not compatible else "")),
    }


def _probe_api_guard() -> dict[str, Any]:
    from .r0 import api_guard_client

    guard = api_guard_client.probe()
    available = guard.get("available") is True
    error = guard.get("error")
    if available and not error:
        error = api_guard_client.readiness_error(guard.get("version"), guard)
    ready = available and not error and guard.get("ready", True) is True
    count = guard.get("rule_count")
    return {
        "installed": available, "available": available, "ready": ready,
        "driver_version": guard.get("driver_version"), "abi_version": guard.get("abi_version"),
        "mode": guard.get("mode"), "rule_count": count, "enabled": guard.get("enabled"),
        "active": ready and type(count) is int and count > 0,
        "callback_mask": guard.get("callback_mask"),
        "callback_names": list(guard.get("callback_names") or []),
        "error": str(error or ""),
    }


def probe_setup(project_root: Path | str | None = None) -> dict[str, Any]:
    """只读探测五个组件；默认安装只要求三个就绪，active 另据实际策略状态报告。"""
    components: dict[str, Any] = {}
    probes = {"kernel": _probe_kernel, "wfp": _probe_wfp, "filter": _probe_filter,
              "arp": _probe_arp, "api_guard": _probe_api_guard}
    for name, probe in probes.items():
        try:
            components[name] = probe()
        except Exception as exc:  # noqa: BLE001 - 单个组件出错不掩盖其他组件的状态
            components[name] = {"installed": False, "available": False, "ready": False,
                                "error": f"{type(exc).__name__}: {exc}"}
            if name in ("filter", "arp", "api_guard"):
                components[name]["active"] = False
            elif name == "kernel":
                components[name]["self_ppl"] = False
            elif name == "wfp":
                components[name]["loaded"] = False
    missing = [name for name in COMPONENTS if not components[name]["ready"]]
    partner_missing = [name for name in PARTNER_COMPONENTS if not components[name]["ready"]]
    return {
        "ok": True, "admin": is_admin(), "root": str(Path(project_root or PROJECT_ROOT)),
        "components": components, "error": "", "missing": missing, "ready": not missing,
        "partner_missing": partner_missing, "partner_ready": not partner_missing,
    }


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
    """请求关键进程句柄保护；不向新旧驱动发送已停用的 self-PPL 写请求。"""
    own = client is None
    errors: list[str] = []
    result: dict[str, Any] = {
        "ok": False, "key_process": {}, "admin": is_admin(), "errors": errors,
        "self_ppl": {"supported": False, "applied": False, "skipped": True,
                     "status": {"applied": False, "error": "旧版 self-PPL 已停用"}},
    }
    if own:
        try:
            from .r0.client import R0Client

            client = R0Client().open()
        except Exception as exc:  # noqa: BLE001
            errors.append(f"打开 DreamAVKernel 失败：{type(exc).__name__}: {exc}")
            return result
    try:
        try:
            # 必须检查将用于写入的同一连接，不能信任先前探测或其他句柄的状态。
            error = _kernel_access_error(client.version())
        except Exception as exc:  # noqa: BLE001
            error = f"读取 DreamAVKernel 版本失败：{type(exc).__name__}: {exc}"
        if error:
            errors.append(error)
            return result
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
        try:
            status = result["protection_status"] = client.protection_status()
            if (status.get("object_callbacks_registered") is not True or status.get("enabled") is not True
                    or type(status.get("protected_processes")) is not int or status["protected_processes"] < 1):
                errors.append("未确认对象回调注册、句柄保护模式和受保护进程，不能认定防护已生效")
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

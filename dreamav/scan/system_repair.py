"""Windows 系统修复与补丁巡检（只读体检 + 需显式确认的修复命令）。

原创实现，面向用户主动发起的系统健康排查，不自动运行、不自动重启、不修改
Windows Update/服务配置，也不主动下载或安装补丁：
- 体检：挂起重启标记、Windows Update / Windows Modules Installer 服务配置、
  当前系统版本与 UBR、已安装补丁列表与最近补丁日期、核心系统文件签名/Catalog
  完整性（复用 system_integrity 的只读校验）；
- 修复：仅提供两条固定命令，必须 ``confirm is True`` 才执行——
  ``sfc /scannow`` 与 ``DISM /Online /Cleanup-Image /RestoreHealth``；命令使用
  System32 下的绝对路径，不经过 shell，不接受任意命令/参数；不自动重启。
- 补丁日期、服务状态仅作事实提示，不声称“缺少某个具体补丁”。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Callable

_MAX_OUTPUT_CHARS = 4000
_PATCH_STALE_DAYS = 120
_PENDING_CHECKS: tuple[tuple[str, str, str], ...] = (
    ("cbs_reboot_pending",
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
     "组件服务挂起重启（CBS RebootPending）"),
    ("wu_reboot_required",
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
     "Windows Update 要求重启"),
)
_SERVICE_LABELS = {0: "Boot", 1: "System", 2: "自动", 3: "手动", 4: "已禁用"}


def _system32_exe(name: str, system_root: str | None = None) -> str:
    root = os.path.abspath(system_root or os.environ.get("SystemRoot") or r"C:\Windows")
    return os.path.join(root, "System32", name)


def _decode_output(data: Any) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    try:
        raw = bytes(data)
    except Exception:  # noqa: BLE001
        return str(data)
    for enc in ("utf-8", "mbcs", "gbk", "cp1252"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def _tail(text: str, limit: int = _MAX_OUTPUT_CHARS) -> str:
    value = str(text or "")
    return value if len(value) <= limit else value[-limit:]


def _default_runner(command: list[str], timeout: float) -> dict[str, Any]:
    """Run one fixed command without a shell; never raises on non-zero/timeout."""
    kwargs: dict[str, Any] = dict(
        capture_output=True, timeout=float(timeout), check=False,
        stdin=subprocess.DEVNULL,
    )
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(command, **kwargs)  # noqa: S603 - fixed allowlisted commands only
        return {
            "code": int(proc.returncode),
            "stdout": _decode_output(proc.stdout),
            "stderr": _decode_output(proc.stderr),
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "code": -1,
            "stdout": _decode_output(exc.stdout),
            "stderr": _decode_output(exc.stderr),
            "timed_out": True,
            "error": f"命令执行超过 {int(timeout)} 秒已中止",
        }
    except OSError as exc:
        return {
            "code": -1, "stdout": "", "stderr": "", "timed_out": False,
            "error": f"{type(exc).__name__}: {exc}",
        }


# ------------------------------------------------------------------ 只读读取

def _reg_read_value(root_name: str, path: str, value_name: str | None) -> Any | None:
    if os.name != "nt":
        return None
    try:
        import winreg
    except ImportError:
        return None
    try:
        access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(getattr(winreg, root_name), path, 0, access) as key:
            value, _kind = winreg.QueryValueEx(key, value_name or "")
            return value
    except OSError:
        return None


def _reg_key_exists(root_name: str, path: str) -> bool:
    if os.name != "nt":
        return False
    try:
        import winreg
    except ImportError:
        return False
    try:
        access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(getattr(winreg, root_name), path, 0, access):
            return True
    except OSError:
        return False


def read_os_info() -> dict[str, Any]:
    """Read current Windows version/build from the registry (read-only)."""
    key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    info: dict[str, Any] = {}
    for name, out_key in (
        ("ProductName", "product_name"),
        ("DisplayVersion", "display_version"),
        ("ReleaseId", "release_id"),
        ("CurrentBuildNumber", "build"),
        ("CurrentBuild", "build"),
        ("UBR", "ubr"),
    ):
        if info.get(out_key) not in (None, ""):
            continue
        value = _reg_read_value("HKEY_LOCAL_MACHINE", key, name)
        if value is not None:
            info[out_key] = value if isinstance(value, int) else str(value)
    if info.get("build"):
        info["build_full"] = f"{info['build']}.{info['ubr']}" if info.get("ubr") not in (None, "") else str(info["build"])
    else:
        info["build_full"] = ""
    raw_arch = (os.environ.get("PROCESSOR_ARCHITEW6432")
                or os.environ.get("PROCESSOR_ARCHITECTURE") or "").strip().upper()
    if raw_arch:
        info["architecture"] = {"AMD64": "x64", "X86": "x86", "ARM64": "ARM64",
                                "IA64": "IA64"}.get(raw_arch, raw_arch)
    return info


def pending_reboot_flags() -> list[dict[str, str]]:
    """Read common pending-reboot markers without changing anything."""
    out: list[dict[str, str]] = []
    if os.name != "nt":
        return out
    for source, path, label in _PENDING_CHECKS:
        if _reg_key_exists("HKEY_LOCAL_MACHINE", path):
            out.append({"source": source, "label": label})
    try:
        import winreg

        access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager",
            0, access,
        ) as key:
            value, _kind = winreg.QueryValueEx(key, "PendingFileRenameOperations")
            if value:
                out.append({"source": "pending_file_rename", "label": "存在挂起的文件重命名/删除操作"})
    except OSError:
        pass
    return out


def read_service_start(service_name: str) -> int | None:
    """Return a service Start DWORD (2 auto, 3 manual, 4 disabled) or None."""
    name = str(service_name or "").strip()
    if not name or any(ch in name for ch in "\\/\x00"):
        return None
    value = _reg_read_value(
        "HKEY_LOCAL_MACHINE",
        rf"SYSTEM\CurrentControlSet\Services\{name}",
        "Start",
    )
    return int(value) if isinstance(value, int) else None


def _parse_installed_on(value: Any) -> tuple[str, float | None]:
    """Parse Win32_QuickFixEngineering.InstalledOn (DateTime JSON/string)."""
    if value is None:
        return "", None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        ts = float(value)
        if ts > 1e12:
            ts /= 1000.0
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        return dt.date().isoformat(), ts
    text = str(value).strip()
    if not text:
        return "", None
    m = re.search(r"/Date\((-?\d+)(?:[+-]\d+)?\)/", text)
    if m:
        ts = int(m.group(1)) / 1000.0
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        return dt.date().isoformat(), ts
    # Common localized CIM date formats
    cleaned = text.split("T")[0].strip()
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y", "%d/%m/%Y", "%Y%m%d"):
        try:
            dt = datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
            return dt.date().isoformat(), dt.timestamp()
        except ValueError:
            continue
    # datetime strings such as 2026-01-01T00:00:00 or 2026-01-01 00:00:00
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            dt = datetime.strptime(text[:19], fmt).replace(tzinfo=timezone.utc)
            return dt.date().isoformat(), dt.timestamp()
        except ValueError:
            continue
    return text[:40], None


def normalize_hotfixes(records: Any) -> list[dict[str, Any]]:
    """Normalize a list/dict of Win32_QuickFixEngineering-like records."""
    if records is None:
        return []
    if isinstance(records, dict):
        records = [records]
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in records or []:
        if not isinstance(row, dict):
            continue
        hfid = str(row.get("hotfix_id") or row.get("HotFixID") or row.get("HotFixId") or "").strip()
        if not hfid or hfid.lower() in seen:
            continue
        seen.add(hfid.lower())
        raw_date = row.get("installed_on") if "installed_on" in row else row.get("InstalledOn")
        installed_on, ts = _parse_installed_on(raw_date)
        if row.get("installed_ts") not in (None, ""):
            try:
                ts = float(row["installed_ts"])
                if ts > 1e12:
                    ts /= 1000.0
                installed_on = datetime.fromtimestamp(ts, tz=timezone.utc).date().isoformat()
            except (TypeError, ValueError, OSError):
                pass
        out.append({"hotfix_id": hfid[:64], "installed_on": installed_on, "installed_ts": ts})
    out.sort(key=lambda r: (r["installed_ts"] is not None, r["installed_ts"] or 0.0, r["hotfix_id"]))
    return out


def parse_hotfix_output(text: str) -> list[dict[str, Any]]:
    text = str(text or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    return normalize_hotfixes(data)


def list_hotfixes(*, runner: Callable[..., Any] | None = None,
                  timeout: float = 25.0) -> dict[str, Any]:
    """Read installed hotfixes via CIM (read-only); returns error instead of raising."""
    if os.name != "nt":
        return {"ok": False, "items": [], "error": "仅 Windows 支持补丁巡检"}
    ps = _system32_exe(r"WindowsPowerShell\v1.0\powershell.exe")
    script = ("Get-CimInstance -ClassName Win32_QuickFixEngineering | "
              "Select-Object HotFixID,InstalledOn | ConvertTo-Json -Compress")
    command = [ps, "-NoProfile", "-NonInteractive", "-Command", script]
    fn = runner or _default_runner
    res = _normalize_run_result(fn(command, float(timeout)))
    if res.get("timed_out"):
        return {"ok": False, "items": [], "error": "读取已安装补丁列表超时"}
    if res.get("code") != 0:
        return {"ok": False, "items": [],
                "error": str(res.get("error") or res.get("stderr") or "读取补丁列表失败")[:300]}
    items = parse_hotfix_output(str(res.get("stdout") or ""))
    return {"ok": True, "items": items, "error": ""}


def _age_days(ts: float | None, now: float) -> int | None:
    if ts is None:
        return None
    return max(0, int((now - ts) // 86400))


# ------------------------------------------------------------------ 体检报告

def _check(check_id: str, label: str, status: str, summary: str, detail: str = "") -> dict[str, Any]:
    return {"id": check_id, "label": label, "status": status, "summary": summary, "detail": detail}


def system_health_report(
    *,
    now: float | None = None,
    os_info: dict[str, Any] | None = None,
    pending_reboot: list[dict[str, str]] | None = None,
    services: dict[str, int | None] | None = None,
    hotfixes: Any = None,
    hotfix_error: str = "",
    integrity: dict[str, Any] | None = None,
    include_integrity: bool = True,
    integrity_checker: Callable[[], dict[str, Any]] | None = None,
    hotfix_runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Build a read-only system health / patch / update posture report."""
    now_ts = float(now if now is not None else time.time())
    info = dict(os_info) if os_info is not None else read_os_info()
    pending = list(pending_reboot) if pending_reboot is not None else pending_reboot_flags()
    if services is None:
        svc = {
            "wuauserv": read_service_start("wuauserv"),
            "TrustedInstaller": read_service_start("TrustedInstaller"),
        }
    else:
        svc = dict(services)

    checks: list[dict[str, Any]] = []

    # 系统版本（事实展示，不按版本号猜测漏洞）
    build = str(info.get("build_full") or info.get("build") or "").strip()
    if build:
        product = str(info.get("product_name") or "Windows").strip()
        disp = str(info.get("display_version") or info.get("release_id") or "").strip()
        arch = str(info.get("architecture") or "").strip()
        version_text = f"{product} {disp}（Build {build}{' · ' + arch if arch else ''}）"
        checks.append(_check("os_build", "系统版本", "info",
                             " ".join(version_text.split()),
                             "仅展示当前版本与架构；不根据版本号推断缺少某个具体补丁。"))
    else:
        checks.append(_check("os_build", "系统版本", "warn", "无法读取当前系统版本信息"))

    # 挂起重启
    if pending:
        checks.append(_check("pending_reboot", "挂起重启", "warn",
                             f"检测到 {len(pending)} 项挂起重启标记，建议保存工作后重启",
                             "；".join(str(p.get("label") or p.get("source") or "") for p in pending)))
    else:
        checks.append(_check("pending_reboot", "挂起重启", "ok", "未发现挂起重启标记"))

    # Windows Update 服务配置
    wu_start = svc.get("wuauserv")
    if wu_start is None:
        checks.append(_check("windows_update_service", "Windows Update 服务", "warn",
                             "无法读取 wuauserv 服务启动配置"))
    elif int(wu_start) == 4:
        checks.append(_check("windows_update_service", "Windows Update 服务", "warn",
                             "Windows Update 服务（wuauserv）启动类型为已禁用；系统可能无法自动获取补丁",
                             "请确认这是否是有意设置；DreamAV 不会自动修改该服务。"))
    elif int(wu_start) in (0, 1, 2, 3):
        checks.append(_check("windows_update_service", "Windows Update 服务", "ok",
                             f"wuauserv 启动类型：{_SERVICE_LABELS.get(int(wu_start), str(wu_start))}"))
    else:
        checks.append(_check("windows_update_service", "Windows Update 服务", "warn",
                             f"wuauserv 启动类型异常：{wu_start}"))

    # Windows Modules Installer（SFC/DISM 依赖）
    ti_start = svc.get("TrustedInstaller")
    if ti_start is None:
        checks.append(_check("trusted_installer_service", "Windows Modules Installer", "warn",
                             "无法读取 TrustedInstaller 服务启动配置"))
    elif int(ti_start) == 4:
        checks.append(_check("trusted_installer_service", "Windows Modules Installer", "warn",
                             "TrustedInstaller 已被禁用，SFC / DISM 修复可能无法启动",
                             "如需修复，请先确认服务配置为手动；DreamAV 不会自动改动。"))
    else:
        checks.append(_check("trusted_installer_service", "Windows Modules Installer", "ok",
                             f"TrustedInstaller 启动类型：{_SERVICE_LABELS.get(int(ti_start), str(ti_start))}"))

    # 补丁列表与日期
    hf_items: list[dict[str, Any]] = []
    hf_err = str(hotfix_error or "")
    if hotfixes is None and hf_err:
        hf_items = []
    elif hotfixes is None:
        hf = list_hotfixes(runner=hotfix_runner)
        hf_items = list(hf.get("items") or [])
        hf_err = str(hf.get("error") or "")
    else:
        hf_items = normalize_hotfixes(hotfixes)
    dated = [h for h in hf_items if h.get("installed_ts") is not None]
    latest = dated[-1] if dated else None
    if hf_err:
        checks.append(_check("patch_level", "补丁巡检", "warn", f"无法读取已安装补丁列表：{hf_err}"))
    elif not hf_items:
        checks.append(_check("patch_level", "补丁巡检", "warn",
                             "未读取到已安装补丁记录；请运行 Windows Update 检查更新",
                             "可能是系统使用其他更新通道或 CIM 查询受限；这不表示系统一定未安装补丁。"))
    elif latest is None:
        checks.append(_check("patch_level", "补丁巡检", "warn",
                             f"已读取 {len(hf_items)} 条补丁记录，但无法解析安装日期；请运行 Windows Update 检查更新"))
    else:
        age = _age_days(latest["installed_ts"], now_ts)
        if age is not None and age > _PATCH_STALE_DAYS:
            checks.append(_check("patch_level", "补丁巡检", "warn",
                                 f"最新可读补丁日期为 {latest['installed_on']}（约 {age} 天前，超过 {_PATCH_STALE_DAYS} 天）；建议运行 Windows Update 检查更新",
                                 "仅依据已安装补丁列表的日期判断，不表示系统一定缺少某个具体补丁。"))
        else:
            checks.append(_check("patch_level", "补丁巡检", "ok",
                                 f"已读取 {len(hf_items)} 条补丁记录；最新可读补丁日期：{latest['installed_on']}（约 {age} 天前）"))

    # 核心系统文件完整性（只读签名/Catalog 校验）
    integrity_view: dict[str, Any] | None = None
    if integrity is not None:
        integrity_view = dict(integrity)
    elif include_integrity:
        checker = integrity_checker
        if checker is None:
            try:
                from ..guard.system_integrity import check_system_integrity

                checker = check_system_integrity
            except Exception as exc:  # noqa: BLE001
                checks.append(_check("system_files", "核心系统文件完整性", "warn",
                                     f"无法加载完整性校验器：{type(exc).__name__}: {exc}"))
        if checker is not None:
            try:
                integrity_view = dict(checker())
            except Exception as exc:  # noqa: BLE001
                checks.append(_check("system_files", "核心系统文件完整性", "warn",
                                     f"完整性校验失败：{type(exc).__name__}: {exc}"))
    if integrity_view is not None:
        if integrity_view.get("ok"):
            checked = int(integrity_view.get("checked") or 0)
            checks.append(_check("system_files", "核心系统文件完整性", "ok",
                                 f"已校验 {checked} 个核心系统文件，未发现缺失或签名/Catalog 异常"))
        else:
            failed = int(integrity_view.get("failed") or 0)
            missing = int(integrity_view.get("missing") or 0)
            tampered = [str(x) for x in (integrity_view.get("tampered") or [])[:5]]
            missing_paths = [str(x) for x in (integrity_view.get("missing_paths") or [])[:5]]
            checks.append(_check("system_files", "核心系统文件完整性", "error",
                                 f"发现 {failed} 个文件未通过签名/Catalog 校验、{missing} 个文件缺失；可考虑运行 SFC / DISM 修复",
                                 "；".join(tampered + missing_paths)))
    elif include_integrity and integrity is None and not any(c["id"] == "system_files" for c in checks):
        checks.append(_check("system_files", "核心系统文件完整性", "warn", "未执行核心系统文件完整性校验"))

    errors = sum(1 for c in checks if c["status"] == "error")
    warnings = sum(1 for c in checks if c["status"] == "warn")
    status = "error" if errors else ("warn" if warnings else "ok")
    actions = [
        {
            "id": "sfc_scan", "label": "SFC 系统文件扫描修复",
            "description": "运行 sfc /scannow，扫描并修复受保护的系统文件；需要管理员权限，可能耗时数分钟到数十分钟，不自动重启。",
            "requires_admin": True, "confirmation_required": True, "timeout_s": 1800,
        },
        {
            "id": "dism_restorehealth", "label": "DISM 组件存储修复",
            "description": "运行 DISM /Online /Cleanup-Image /RestoreHealth 修复组件存储；需要管理员权限与网络/本地源，耗时较长，不自动重启。",
            "requires_admin": True, "confirmation_required": True, "timeout_s": 3600,
        },
    ]
    return {
        "ok": True,
        "status": status,
        "errors": errors,
        "warnings": warnings,
        "checks": checks,
        "actions": actions,
        "os": info,
        "pending_reboot": pending,
        "services": {"wuauserv": wu_start, "TrustedInstaller": ti_start},
        "hotfixes": hf_items[-12:][::-1],
        "hotfix_count": len(hf_items),
        "latest_hotfix": latest,
        "integrity": integrity_view,
        "note": "本工具只读体检；不自动安装补丁、不修改服务配置、不自动重启。",
    }


# ------------------------------------------------------------------ 修复动作

def _normalize_run_result(raw: Any) -> dict[str, Any]:
    if isinstance(raw, tuple):
        code = raw[0] if len(raw) > 0 else -1
        stdout = raw[1] if len(raw) > 1 else ""
        stderr = raw[2] if len(raw) > 2 else ""
        return {"code": int(code), "stdout": _decode_output(stdout),
                "stderr": _decode_output(stderr), "timed_out": False, "error": ""}
    if isinstance(raw, dict):
        out = dict(raw)
        out["code"] = int(out.get("code", -1))
        out["stdout"] = _decode_output(out.get("stdout", ""))
        out["stderr"] = _decode_output(out.get("stderr", ""))
        out["timed_out"] = bool(out.get("timed_out", False))
        out["error"] = str(out.get("error") or (out["stderr"] if out["code"] != 0 else ""))
        return out
    return {"code": -1, "stdout": "", "stderr": "", "timed_out": False,
            "error": "执行器返回了不支持的格式"}


def repair_command_for(action: str, *, system_root: str | None = None) -> list[str] | None:
    act = str(action or "").strip().lower()
    if act == "sfc_scan":
        return [_system32_exe("sfc.exe", system_root), "/scannow"]
    if act == "dism_restorehealth":
        return [_system32_exe("Dism.exe", system_root),
                "/Online", "/Cleanup-Image", "/RestoreHealth"]
    return None


def repair_system(action: str, *, confirm: bool = False,
                  runner: Callable[..., Any] | None = None,
                  timeout: float | None = None,
                  system_root: str | None = None) -> dict[str, Any]:
    """Run one allowlisted Windows repair command; requires confirm is True."""
    act = str(action or "").strip().lower()
    command = repair_command_for(act, system_root=system_root)
    if command is None:
        return {"ok": False, "executed": False, "action": act,
                "error": "不支持的系统修复动作（仅支持 sfc_scan / dism_restorehealth）"}
    timeout_default = 1800.0 if act == "sfc_scan" else 3600.0
    try:
        timeout_n = float(timeout) if timeout is not None else timeout_default
    except (TypeError, ValueError):
        return {"ok": False, "executed": False, "action": act, "error": "timeout 无效"}
    timeout_n = max(30.0, min(7200.0, timeout_n))
    if confirm is not True:
        return {
            "ok": False, "executed": False, "action": act,
            "confirmation_required": True, "command": command, "timeout_s": timeout_n,
            "message": "系统修复命令会长时间占用系统资源；必须显式传入 confirm=True 才会执行。",
            "error": "",
        }
    if os.name != "nt":
        return {"ok": False, "executed": False, "action": act,
                "error": "仅 Windows 支持系统修复命令"}
    fn = runner or _default_runner
    started = time.monotonic()
    try:
        raw = fn(command, timeout_n)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "executed": True, "action": act, "command": command,
                "error": f"执行器异常：{type(exc).__name__}: {exc}",
                "timed_out": False, "returncode": -1}
    res = _normalize_run_result(raw)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    timed_out = bool(res.get("timed_out"))
    code = int(res.get("code", -1))
    ok = (not timed_out) and code == 0
    error = ""
    if not ok:
        if timed_out:
            error = str(res.get("error") or f"命令执行超过 {int(timeout_n)} 秒已中止")
        elif code != 0:
            error = str(res.get("error") or res.get("stderr") or f"命令退出码 {code}")[:500]
        else:
            error = "命令执行失败"
    return {
        "ok": ok,
        "executed": True,
        "action": act,
        "command": command,
        "timeout_s": timeout_n,
        "returncode": code,
        "timed_out": timed_out,
        "elapsed_ms": elapsed_ms,
        "stdout_tail": _tail(str(res.get("stdout") or "")),
        "stderr_tail": _tail(str(res.get("stderr") or ""), 1200),
        "error": error,
        "note": "修复命令已结束；不会自动重启，请保存工作后按需手动重启并再次体检。",
    }


def system_repair_action(action: str, *, confirm: bool = False,
                         runner: Callable[..., Any] | None = None,
                         timeout: float | None = None) -> dict[str, Any]:
    """Backward-friendly alias used by API/tests."""
    return repair_system(action, confirm=confirm, runner=runner, timeout=timeout)

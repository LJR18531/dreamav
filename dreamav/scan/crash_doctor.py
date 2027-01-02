"""蓝屏与崩溃诊断（原创只读小工具）。

只读取：
- 常见转储目录中的 ``.dmp`` 文件元数据（名称、大小、修改时间；不解析转储内容）；
- Windows ``System`` 事件日志中最近 30 天的 BugCheck（事件 ID 1001）与意外重启（事件 ID 41）
  摘要，并尽量从消息中提取停止代码，给出常见停止代码的中文含义与排查方向。

本模块**只读**：不读取/上传内存转储内容、不加载调试器、不修改系统设置，也不声称定位到
具体致因（停止代码仅作为排查线索）。事件日志查询与转储目录均可注入，便于离线测试。
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import time
from datetime import datetime
from typing import Any, Callable

from .. import rust_core

_MAX_EVENTS = 50
_MAX_DUMPS = 200
_MAX_MESSAGE = 1200
_SUPPORTED_DAYS = (1, 365)

# 常见蓝屏停止代码（BugCheck code -> 名称、含义、排查方向）
_BUGCHECK_INFO: dict[int, tuple[str, str, str]] = {
    0x0000000A: ("IRQL_NOT_LESS_OR_EQUAL", "内核模式进程在过高 IRQL 访问了分页内存。",
                 "检查最近安装的驱动/安全软件，更新或回滚相关驱动；结合 Minidump 分析定位模块。"),
    0x0000001E: ("KMODE_EXCEPTION_NOT_HANDLED", "内核模式程序产生了未处理的异常。",
                 "检查最近更新的驱动与硬件驱动；结合转储定位异常模块与异常代码。"),
    0x0000003B: ("SYSTEM_SERVICE_EXCEPTION", "执行系统服务例程时发生异常。",
                 "检查显卡/网络/安全软件驱动是否兼容，更新系统补丁后复测。"),
    0x00000050: ("PAGE_FAULT_IN_NONPAGED_AREA", "访问了无效或不可分页的内存地址。",
                 "检查内存硬件、驱动兼容性与最近安装的过滤驱动。"),
    0x0000007E: ("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "系统线程产生未处理异常。",
                 "检查最近安装的驱动、更新或安全软件；结合 Minidump 定位异常模块。"),
    0x000000D1: ("DRIVER_IRQL_NOT_LESS_OR_EQUAL", "驱动在过高 IRQL 访问了可分页内存。",
                 "常见于网卡/无线/显卡/过滤驱动；更新或回滚最近变动的驱动并分析转储。"),
    0x000000EF: ("CRITICAL_PROCESS_DIED", "关键系统进程意外终止。",
                 "检查系统文件完整性与磁盘健康，排查安全软件/驱动冲突。"),
    0x000000F4: ("CRITICAL_OBJECT_TERMINATION", "关键系统对象/进程被终止。",
                 "检查磁盘与存储驱动状态，排查安全软件/过滤驱动与系统文件完整性。"),
    0x0000009F: ("DRIVER_POWER_STATE_FAILURE", "驱动电源状态切换失败。",
                 "检查网卡/显卡/蓝牙/USB 驱动的电源管理设置并更新驱动。"),
    0x00000133: ("DPC_WATCHDOG_VIOLATION", "DPC 看门狗检测到长时间运行的例程。",
                 "检查存储/网络/显卡驱动与固件，排查驱动长时间占用高 IRQL。"),
    0x00000139: ("KERNEL_SECURITY_CHECK_FAILURE", "内核检测到数据结构损坏。",
                 "检查驱动兼容性、内存硬件与最近系统更新；结合转储定位触发模块。"),
}
_KEYWORD_CODE_RE = re.compile(
    r"(?i)(?:bugcheck|stop\s*code|停止代码|错误检查|blue\s*screen|蓝屏)[^0-9a-fx]{0,40}"
    r"(?:0x)?([0-9a-f]{1,8})"
)
_FALLBACK_CODE_RE = re.compile(r"(?i)\b0x0{4,6}[0-9a-f]{2,4}\b")


def _system32_exe(name: str) -> str:
    root = os.path.abspath(os.environ.get("SystemRoot") or r"C:\Windows")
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


def _format_size(size: int) -> str:
    n = float(max(0, int(size or 0)))
    if n < 1024:
        return f"{int(n)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        n /= 1024.0
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if n >= 100 else f"{n:.1f} {unit}"
    return f"{int(size)} B"


def _iso_time(ts: float) -> str:
    try:
        return datetime.fromtimestamp(float(ts)).astimezone().isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        return ""


def _extract_bugcheck_code_py(text: str) -> str:
    """Python fallback: extract and normalize a BugCheck stop code."""
    message = str(text or "")
    match = _KEYWORD_CODE_RE.search(message)
    value: int | None = None
    if match:
        try:
            value = int(match.group(1), 16)
        except ValueError:
            value = None
    if value is None:
        fallback = _FALLBACK_CODE_RE.search(message)
        if fallback:
            try:
                value = int(fallback.group(0), 16)
            except ValueError:
                value = None
    if value is None or value <= 0 or value > 0xFFFFFFFF:
        return ""
    return f"0x{value & 0xFFFFFFFF:08X}"


def extract_bugcheck_code(text: str) -> str:
    """Extract a BugCheck stop code from a message and normalize as 0xXXXXXXXX.

    Rust analyzer is tried first; on failure the semantically identical Python
    implementation is used.
    """
    message = str(text or "")
    try:
        result = rust_core.tool_analyze("crash_doctor_audit", {"mode": "extract", "text": message})
        if isinstance(result, dict) and isinstance(result.get("code"), str):
            return result["code"]
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _extract_bugcheck_code_py(message)


def _describe_bugcheck_py(code: str) -> dict[str, str]:
    text = str(code or "").strip().upper()
    if not text:
        return {"code": "", "name": "", "meaning": "", "advice": ""}
    try:
        value = int(text, 16)
    except ValueError:
        return {"code": text, "name": "", "meaning": "", "advice": ""}
    info = _BUGCHECK_INFO.get(value)
    if info:
        return {"code": f"0x{value:08X}", "name": info[0], "meaning": info[1], "advice": info[2]}
    return {"code": f"0x{value:08X}", "name": "未收录的停止代码",
            "meaning": "该停止代码不在本地常见代码表中。",
            "advice": "请记录停止代码并结合 Minidump/系统日志进一步分析。"}


def describe_bugcheck(code: str) -> dict[str, str]:
    text = str(code or "")
    try:
        result = rust_core.tool_analyze("crash_doctor_audit", {"mode": "describe", "code": text})
        if isinstance(result, dict) and all(k in result for k in ("code", "name", "meaning", "advice")):
            return {k: str(result.get(k) or "") for k in ("code", "name", "meaning", "advice")}
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _describe_bugcheck_py(text)


def _collect_event_log(days: int) -> list[dict[str, Any]]:
    """Fixed PowerShell script: read System log Event ID 41/1001; returns event rows."""
    if os.name != "nt":
        raise OSError("事件日志诊断仅支持 Windows")
    script = r"""
$ErrorActionPreference = 'SilentlyContinue'
try { try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {} } catch {}
$since = (Get-Date).AddDays(-__DAYS__)
$rows = @()
try {
  $events = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Id=41,1001; StartTime=$since } -MaxEvents 50 -ErrorAction SilentlyContinue)
  foreach ($e in $events) {
    $rows += [pscustomobject]@{
      id = [int]$e.Id
      time = [string]($e.TimeCreated.ToString('o'))
      provider = [string]$e.ProviderName
      message = [string]$e.Message
    }
  }
  [pscustomobject]@{ ok = $true; events = $rows } | ConvertTo-Json -Depth 4 -Compress
} catch {
  [pscustomobject]@{ ok = $false; error = [string]$_.Exception.Message; events = @() } | ConvertTo-Json -Depth 4 -Compress
}
""".strip().replace("__DAYS__", str(int(days)))
    cmd = [_system32_exe(r"WindowsPowerShell\v1.0\powershell.exe"),
           "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]
    kwargs: dict[str, Any] = dict(capture_output=True, timeout=25.0, check=False,
                                  stdin=subprocess.DEVNULL)
    kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(cmd, **kwargs)  # noqa: S603 - fixed read-only system query
    stdout = _decode_output(proc.stdout).strip()
    stderr = _decode_output(proc.stderr).strip()
    if int(proc.returncode) != 0:
        raise RuntimeError(f"读取系统事件日志失败（退出码 {proc.returncode}）：{(stderr or stdout)[:300]}")
    payload = _parse_json_output(stdout)
    if not isinstance(payload, dict):
        raise RuntimeError("读取系统事件日志返回格式无效")
    if payload.get("ok") is not True:
        raise RuntimeError(str(payload.get("error") or "读取系统事件日志失败"))
    rows = payload.get("events")
    if isinstance(rows, dict):
        return [rows]
    return [x for x in rows if isinstance(x, dict)] if isinstance(rows, list) else []


def _parse_json_output(text: str) -> Any:
    raw = str(text or "").strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        pass
    for line in reversed(raw.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            return json.loads(line)
        except ValueError:
            continue
    start = raw.find("{")
    end = raw.rfind("}")
    if 0 <= start < end:
        try:
            return json.loads(raw[start:end + 1])
        except ValueError:
            return None
    return None


def _normalize_event(raw: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    try:
        event_id = int(raw.get("id") if raw.get("id") is not None else raw.get("event_id", 0))
    except (TypeError, ValueError):
        return None
    message = str(raw.get("message") or "")[:_MAX_MESSAGE]
    provider = str(raw.get("provider") or raw.get("provider_name") or "")[:120]
    when = str(raw.get("time") or raw.get("TimeCreated") or raw.get("created_at") or "")[:40]
    code = extract_bugcheck_code(message)
    combined = f"{provider} {message}".casefold()
    if event_id == 1001:
        if not (code or "bugcheck" in combined or "错误检查" in combined or "蓝屏" in combined):
            return None
    elif event_id != 41:
        return None
    info = describe_bugcheck(code) if code else {"code": "", "name": "", "meaning": "", "advice": ""}
    title = ("系统蓝屏错误检查" if event_id == 1001 else "系统未正常关机/意外重启")
    if code:
        title += f"（{code}）"
    return {
        "id": event_id, "time": when, "provider": provider, "message": message,
        "title": title, "bugcheck_code": code,
        "bugcheck_name": info.get("name", ""), "meaning": info.get("meaning", ""),
        "advice": info.get("advice", ""),
    }


def _default_dump_dirs() -> list[tuple[str, str]]:
    root = os.path.abspath(os.environ.get("SystemRoot") or r"C:\Windows")
    local = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
    return [("系统 Minidump", os.path.join(root, "Minidump")),
            ("应用崩溃转储", os.path.join(local, "CrashDumps"))]


def _scan_dumps(dump_dirs: list[Any], limit: int) -> tuple[list[dict[str, Any]], int, list[str]]:
    dumps: list[dict[str, Any]] = []
    errors: list[str] = []
    seen: set[str] = set()
    for item in dump_dirs:
        if isinstance(item, dict):
            label = str(item.get("label") or "转储目录")
            path = str(item.get("path") or "")
        elif isinstance(item, (list, tuple)) and len(item) >= 2:
            label, path = str(item[0]), str(item[1])
        else:
            label, path = "转储目录", str(item or "")
        if not path:
            continue
        norm = os.path.normcase(os.path.normpath(os.path.abspath(path)))
        if norm in seen:
            continue
        seen.add(norm)
        try:
            with os.scandir(path) as entries:
                for entry in entries:
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & 0x400):
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        if not entry.name.casefold().endswith(".dmp"):
                            continue
                        dumps.append({
                            "name": entry.name[:200], "directory": path,
                            "directory_label": label, "path": os.path.join(path, entry.name),
                            "size": max(0, int(st.st_size)),
                            "size_text": _format_size(int(st.st_size)),
                            "mtime": float(st.st_mtime),
                            "modified_at": _iso_time(float(st.st_mtime)),
                        })
                    except OSError:
                        continue
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors.append(f"{path}: {type(exc).__name__}: {exc}")
    dumps.sort(key=lambda x: x["mtime"], reverse=True)
    total = len(dumps)
    return dumps[:limit], total, errors


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Python fallback for the crash diagnostic aggregation contract."""
    if not isinstance(snapshot, dict):
        return {"ok": False, "error": "崩溃诊断快照格式无效", "dumps": [], "events": [], "codes": []}
    if not snapshot.get("ok", True):
        return {"ok": False, "error": str(snapshot.get("error") or "崩溃诊断快照读取失败"),
                "dumps": [], "events": [], "codes": []}
    dumps = list(snapshot.get("dumps") or [])
    try:
        total_dumps = int(snapshot.get("dump_count", len(dumps)) or 0)
    except (TypeError, ValueError):
        total_dumps = len(dumps)
    dump_errors = list(snapshot.get("dump_errors") or [])
    event_log_error = str(snapshot.get("event_log_error") or "")
    raw_events: Any = snapshot.get("raw_events", [])
    if isinstance(raw_events, dict):
        if "events" in raw_events:
            if raw_events.get("ok") is False and not event_log_error:
                event_log_error = str(raw_events.get("error") or "读取系统事件日志失败")
            rows = raw_events.get("events")
            if isinstance(rows, dict):
                rows = [rows]
            raw_events = rows if isinstance(rows, list) else []
        elif raw_events.get("ok") is False:
            if not event_log_error:
                event_log_error = str(raw_events.get("error") or "读取系统事件日志失败")
            raw_events = []
        else:
            raw_events = [raw_events]
    if not isinstance(raw_events, list):
        if not event_log_error:
            event_log_error = "事件日志返回格式无效"
        raw_events = []

    events: list[dict[str, Any]] = []
    for raw in raw_events:
        try:
            normalized = _normalize_event(raw if isinstance(raw, dict) else {})
        except Exception:  # noqa: BLE001
            normalized = None
        if normalized:
            events.append(normalized)
    events = events[:_MAX_EVENTS]
    code_counts: dict[str, int] = {}
    for ev in events:
        code = ev.get("bugcheck_code") or ""
        if code:
            code_counts[code] = code_counts.get(code, 0) + 1
    codes = []
    for code, count in sorted(code_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        info = describe_bugcheck(code)
        info["occurrences"] = count
        codes.append(info)

    latest_event_time = ""
    if events:
        latest_event_time = max((str(e.get("time") or "") for e in events), default="")
    latest_dump = dumps[0] if dumps else None
    status = "warn" if (dumps or events or dump_errors or event_log_error) else "ok"
    warnings = []
    if event_log_error:
        warnings.append(f"系统事件日志读取失败：{event_log_error}")
    if dump_errors:
        warnings.append(f"部分转储目录读取失败：共 {len(dump_errors)} 个")
    try:
        days_n = int(snapshot.get("days", 30))
    except (TypeError, ValueError):
        days_n = 30
    try:
        generated_at = float(snapshot.get("generated_at", 0.0))
    except (TypeError, ValueError):
        generated_at = 0.0
    return {
        "ok": True,
        "status": status,
        "dumps": dumps,
        "dump_count": total_dumps,
        "dumps_returned": len(dumps),
        "latest_dump": latest_dump,
        "latest_dump_time": latest_dump["modified_at"] if latest_dump else "",
        "events": events,
        "event_count": len(events),
        "latest_event_time": latest_event_time,
        "bugcheck_codes": codes,
        "latest_crash_time": latest_event_time or (latest_dump["modified_at"] if latest_dump else ""),
        "dump_errors": dump_errors,
        "event_log_error": event_log_error,
        "warnings": warnings,
        "days": days_n,
        "generated_at": generated_at,
        "note": ("只读检查转储文件元数据与 System 事件日志（事件 ID 41/1001）；不读取转储内容、"
                 "不加载调试器，停止代码含义仅作排查线索，具体致因需进一步分析。"),
    }


def analyze_crash_diagnostics(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a crash diagnostic snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _analyze_python(snapshot)
    try:
        result = rust_core.tool_analyze("crash_doctor_audit", snapshot)
        if isinstance(result, dict):
            return result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def scan_crash_diagnostics(*, dump_dirs: list[Any] | None = None,
                           event_runner: Callable[[], Any] | None = None,
                           days: int = 30, limit: int = _MAX_DUMPS,
                           now: float | None = None) -> dict[str, Any]:
    """Read-only crash diagnostics: dump file metadata + recent BugCheck event summaries."""
    try:
        days_n = max(_SUPPORTED_DAYS[0], min(_SUPPORTED_DAYS[1], int(days)))
    except (TypeError, ValueError):
        days_n = 30
    try:
        limit_n = max(1, min(500, int(limit)))
    except (TypeError, ValueError):
        limit_n = _MAX_DUMPS
    dirs: list[Any]
    if dump_dirs is None:
        dirs = _default_dump_dirs()
    elif isinstance(dump_dirs, (list, tuple)):
        dirs = list(dump_dirs)
    else:
        return {"ok": False, "error": "dump_dirs 必须为目录列表", "dumps": [], "events": [], "codes": []}

    dumps, total_dumps, dump_errors = _scan_dumps(dirs, limit_n)
    raw_events: Any = []
    event_log_error = ""
    try:
        if event_runner is not None:
            raw_events = event_runner()
        else:
            raw_events = _collect_event_log(days_n)
    except Exception as exc:  # noqa: BLE001 - event log failure should not hide dumps
        event_log_error = f"{type(exc).__name__}: {exc}"
        raw_events = []
    snapshot = {
        "ok": True,
        "dumps": dumps,
        "dump_count": total_dumps,
        "dump_errors": dump_errors,
        "raw_events": raw_events,
        "event_log_error": event_log_error,
        "days": days_n,
        "generated_at": float(now) if now is not None else time.time(),
    }
    return analyze_crash_diagnostics(snapshot)

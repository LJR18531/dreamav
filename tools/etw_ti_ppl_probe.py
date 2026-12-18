"""Test whether self-only PPL-like protection grants ETW-TI access.

The probe enables DreamAV's experimental self-protection, calls StartTraceW and
EnableTraceEx2 for Microsoft-Windows-Threat-Intelligence from the same process,
then stops the session and clears the protection. It reports real Win32 errors.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from dreamav.r0.client import R0Client  # noqa: E402

PROCESS_ENABLE_READWRITE_VM_LOGGING = 87
PROCESS_READWRITEVM_LOGGING_ENABLE_READVM = 0x1
PROCESS_READWRITEVM_LOGGING_ENABLE_WRITEVM = 0x2

ETWTI_GUID = "{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}"
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
EVENT_TRACE_CONTROL_STOP = 1
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_FILE_MODE_SEQUENTIAL = 0x00000001
WNODE_FLAG_TRACED_GUID = 0x00020000
ERROR_ACCESS_DENIED = 5
ERROR_ALREADY_EXISTS = 183


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WNODE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wintypes.ULONG),
        ("ProviderId", wintypes.ULONG),
        ("HistoricalContext", ctypes.c_uint64),
        ("TimeStamp", ctypes.c_int64),
        ("Guid", GUID),
        ("ClientContext", wintypes.ULONG),
        ("Flags", wintypes.ULONG),
    ]


class EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [
        ("Wnode", WNODE_HEADER),
        ("BufferSize", wintypes.ULONG),
        ("MinimumBuffers", wintypes.ULONG),
        ("MaximumBuffers", wintypes.ULONG),
        ("MaximumFileSize", wintypes.ULONG),
        ("LogFileMode", wintypes.ULONG),
        ("FlushTimer", wintypes.ULONG),
        ("EnableFlags", wintypes.ULONG),
        ("AgeLimit", wintypes.LONG),
        ("NumberOfBuffers", wintypes.ULONG),
        ("FreeBuffers", wintypes.ULONG),
        ("EventsLost", wintypes.ULONG),
        ("BuffersWritten", wintypes.ULONG),
        ("LogBuffersLost", wintypes.ULONG),
        ("RealTimeBuffersLost", wintypes.ULONG),
        ("LoggerThreadId", wintypes.HANDLE),
        ("LogFileNameOffset", wintypes.ULONG),
        ("LoggerNameOffset", wintypes.ULONG),
    ]


def _guid(text: str) -> GUID:
    value = GUID()
    ctypes.windll.ole32.CLSIDFromString(ctypes.c_wchar_p(text), ctypes.byref(value))
    return value


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    result: dict[str, object] = {"ok": False, "checks": {}, "errors": []}
    checks: dict[str, object] = result["checks"]  # type: ignore[assignment]
    errors: list[str] = result["errors"]  # type: ignore[assignment]
    client: R0Client | None = None
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.StartTraceW.argtypes = [
        ctypes.POINTER(ctypes.c_uint64), wintypes.LPCWSTR,
        ctypes.POINTER(EVENT_TRACE_PROPERTIES)]
    advapi32.StartTraceW.restype = wintypes.ULONG
    advapi32.EnableTraceEx2.argtypes = [
        ctypes.c_uint64, ctypes.POINTER(GUID), wintypes.ULONG,
        ctypes.c_ubyte, ctypes.c_uint64, ctypes.c_uint64,
        wintypes.ULONG, ctypes.c_void_p]
    advapi32.EnableTraceEx2.restype = wintypes.ULONG
    advapi32.ControlTraceW.argtypes = [
        ctypes.c_uint64, wintypes.LPCWSTR, ctypes.POINTER(EVENT_TRACE_PROPERTIES),
        wintypes.ULONG]
    advapi32.ControlTraceW.restype = wintypes.ULONG

    session = f"DreamAV-ETWTI-SelfPPL-{os.getpid()}"
    etl_path = out_path.with_suffix(".etl")
    xml_path = out_path.with_suffix(".xml")
    try:
        etl_path.unlink(missing_ok=True)
        xml_path.unlink(missing_ok=True)
    except Exception:  # noqa: BLE001
        pass
    size = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
    logger_bytes = (len(session) + 1) * ctypes.sizeof(ctypes.c_wchar)
    logfile_bytes = (len(str(etl_path)) + 1) * ctypes.sizeof(ctypes.c_wchar)
    raw = ctypes.create_string_buffer(size + logger_bytes + logfile_bytes)
    props = ctypes.cast(raw, ctypes.POINTER(EVENT_TRACE_PROPERTIES))
    props.contents.Wnode.BufferSize = ctypes.sizeof(raw)
    props.contents.Wnode.Flags = WNODE_FLAG_TRACED_GUID
    props.contents.Wnode.ClientContext = 1
    props.contents.LogFileMode = EVENT_TRACE_FILE_MODE_SEQUENTIAL
    props.contents.MaximumFileSize = 32
    props.contents.FlushTimer = 1
    props.contents.LoggerNameOffset = size
    props.contents.LogFileNameOffset = size + logger_bytes
    base = ctypes.addressof(raw)
    ctypes.memmove(base + size, session,
                   (len(session) + 1) * ctypes.sizeof(ctypes.c_wchar))
    ctypes.memmove(base + size + logger_bytes, str(etl_path),
                   (len(str(etl_path)) + 1) * ctypes.sizeof(ctypes.c_wchar))
    handle = ctypes.c_uint64(0)
    trace_started = False
    try:
        client = R0Client().open()
        checks["version"] = client.version()
        enabled = client.set_self_protection(True)
        checks["self_ppl"] = enabled
        if not enabled.get("ok"):
            errors.append(f"self-PPL enable failed: {enabled.get('error')}")
            return 1

        # 每进程 VmLogging 默认可能关闭；EDR 需要自己为进程打开读/写日志。
        # 该 class 在 Windows 11 上要求 PPL Antimalware（正好是 0x31）。
        try:
            from ctypes import wintypes as _wt

            ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
            ntdll.NtSetInformationProcess.argtypes = [
                _wt.HANDLE, ctypes.c_int, ctypes.c_void_p, _wt.ULONG]
            ntdll.NtSetInformationProcess.restype = ctypes.c_long
            flags = ctypes.c_ulong(
                PROCESS_READWRITEVM_LOGGING_ENABLE_READVM
                | PROCESS_READWRITEVM_LOGGING_ENABLE_WRITEVM)
            logging_status = int(ntdll.NtSetInformationProcess(
                _wt.HANDLE(-1), PROCESS_ENABLE_READWRITE_VM_LOGGING,
                ctypes.byref(flags), ctypes.sizeof(flags)))
            checks["enable_vm_logging_status"] = logging_status
            checks["enable_vm_logging_ok"] = logging_status == 0
            if logging_status != 0:
                errors.append(
                    f"NtSetInformationProcess(ProcessEnableReadWriteVmLogging) "
                    f"failed: 0x{logging_status & 0xFFFFFFFF:08X}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"enable VM logging failed: {type(exc).__name__}: {exc}")

        status = int(advapi32.StartTraceW(
            ctypes.byref(handle), session, props))
        checks["start_trace_status"] = status
        checks["start_trace_handle"] = int(handle.value)
        checks["start_trace_error"] = ctypes.get_last_error()
        trace_started = status == 0
        if status != 0:
            errors.append(f"StartTraceW failed: {status}")
        else:
            provider = _guid(ETWTI_GUID)
            enabled_status = int(advapi32.EnableTraceEx2(
                handle.value, ctypes.byref(provider),
                EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5,
                0xFFFFFFFFFFFFFFFF, 0, 0, None))
            checks["enable_trace_status"] = enabled_status
            checks["enable_trace_error"] = ctypes.get_last_error()
            if enabled_status == ERROR_ACCESS_DENIED:
                errors.append("ETW-TI EnableTraceEx2 returned ACCESS_DENIED")
            elif enabled_status != 0:
                errors.append(f"ETW-TI EnableTraceEx2 failed: {enabled_status}")
            else:
                checks["etw_ti_allowed"] = True
                time.sleep(0.5)
                executable = getattr(sys, "_base_executable", "") or sys.executable
                trigger = subprocess.Popen(
                    [executable, "-c", "import time; time.sleep(0.5)"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    trigger.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    trigger.kill()
                # 跨进程读 16 字节，验证 READVM_REMOTE（事件 13）是否出现。
                try:
                    from etw_ti_sidecar_probe import _remote_read_once

                    checks["remote_read"] = _remote_read_once(enable_logging=True)
                except Exception as exc:  # noqa: BLE001
                    checks["remote_read_error"] = f"{type(exc).__name__}: {exc}"
                time.sleep(1.5)
    except Exception as exc:  # noqa: BLE001
        import traceback

        errors.append(f"{type(exc).__name__}: {exc}")
        result["traceback"] = traceback.format_exc()
    finally:
        if trace_started:
            advapi32.ControlTraceW(handle.value, session, props,
                                   EVENT_TRACE_CONTROL_STOP)
        if etl_path.exists():
            checks["etl_bytes"] = etl_path.stat().st_size
            try:
                tracerpt = subprocess.run(
                    [str(Path(os.environ.get("SystemRoot", r"C:\Windows")) /
                          "System32" / "tracerpt.exe"),
                     str(etl_path), "-o", str(xml_path), "-of", "XML", "-y"],
                    capture_output=True, text=True, timeout=30)
                checks["tracerpt_exit"] = tracerpt.returncode
                checks["tracerpt_stderr"] = (tracerpt.stderr or "")[-1000:]
                if xml_path.exists():
                    xml = xml_path.read_text(encoding="utf-8", errors="replace")
                    checks["xml_bytes"] = len(xml.encode("utf-8"))
                    import re
                    from collections import Counter

                    event_ids = Counter(re.findall(
                        r"<EventID[^>]*>(\d+)</EventID>", xml))
                    checks["event_ids"] = dict(event_ids)
                    checks["remote_read_event_seen"] = bool(event_ids.get("13"))
                    ti_count = xml.lower().count("threat-intelligence") + \
                        xml.lower().count("f4e1897c-bb5d-5668-f1d8-040f4d8dd344")
                    checks["ti_events"] = ti_count
                    if ti_count <= 0:
                        errors.append("ETW-TI session produced no recognizable TI events")
                else:
                    errors.append("tracerpt did not create XML output")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"tracerpt failed: {type(exc).__name__}: {exc}")
        elif trace_started:
            errors.append("ETW-TI session produced no ETL file")
        if client is not None:
            try:
                disabled = client.set_self_protection(False)
                checks["self_ppl_disable"] = disabled
            except Exception as exc:  # noqa: BLE001
                checks["self_ppl_disable_error"] = f"{type(exc).__name__}: {exc}"
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
        result["ok"] = not errors
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                            encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

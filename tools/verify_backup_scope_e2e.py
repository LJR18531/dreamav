"""端到端验证写前备份范围与空间策略（需要管理员权限）。

验证点：
1. 未配置受保护路径时，普通写入/删除不产生任何备份。
2. 高级文件保护规则覆盖的路径：覆盖写入与截断会备份原文件；
   默认不备份普通删除和重命名。
3. 备份完成后恢复访问保护状态并清理测试文件。
"""
from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dreamav.r0.filter_client import (  # noqa: E402
    ACCESS_PERM_ALL,
    PROTECT_PORT,
    FilterClient,
    dos_to_native_path,
)

WORK = ROOT / "data" / "tmp" / "backup_scope_e2e"
BACKUPS = WORK / "backups"
REPORT_PATH = ROOT / "evidence" / "backup_scope_e2e.json"


def current_process_native_image() -> str:
    class UnicodeString(ctypes.Structure):
        _fields_ = [
            ("Length", wintypes.USHORT),
            ("MaximumLength", wintypes.USHORT),
            ("Buffer", wintypes.LPWSTR),
        ]

    ntdll = ctypes.WinDLL("ntdll")
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    ntdll.NtQueryInformationProcess.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
        wintypes.ULONG, ctypes.POINTER(wintypes.ULONG),
    ]
    ntdll.NtQueryInformationProcess.restype = ctypes.c_long
    buffer = ctypes.create_string_buffer(8192)
    returned = wintypes.ULONG(0)
    status = ntdll.NtQueryInformationProcess(
        kernel32.GetCurrentProcess(), 27, buffer, len(buffer), ctypes.byref(returned))
    if status != 0:
        raise OSError(f"NtQueryInformationProcess failed: 0x{status & 0xffffffff:08X}")
    info = UnicodeString.from_buffer(buffer)
    path = info.Buffer or ""
    if not path.lower().startswith("\\device\\harddiskvolume"):
        raise OSError(f"unexpected process image path: {path!r}")
    return path


def manifest_records() -> list[dict]:
    path = BACKUPS / "manifest.jsonl"
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def main() -> int:
    principal = ctypes.windll.shell32.IsUserAnAdmin()
    if not principal:
        print(json.dumps({"ok": False, "error": "administrator required"}, ensure_ascii=False))
        return 2
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True, exist_ok=True)
    BACKUPS.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    broker = None
    report: dict = {"ok": False, "checks": []}
    try:
        broker = subprocess.Popen(
            [sys.executable, "-m", "dreamav.r0", "backup-broker",
             "--backup-dir", str(BACKUPS), "--duration", "8",
             "--max-file-mb", "1", "--max-total-mb", "1"],
            cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(1.0)
        report["broker_exit_after_start"] = broker.poll()

        outside = WORK / "outside.txt"
        outside.write_text("outside-original", encoding="utf-8")
        ret = subprocess.run(
            [sys.executable, "-c",
             "import sys; p=sys.argv[1]; open(p,'wb').write(b'outside-new')",
             str(outside)], capture_output=True, text=True, timeout=20)
        report["checks"].append({
            "name": "未配置受保护路径时写入不备份",
            "passed": ret.returncode == 0 and len(manifest_records()) == 0,
            "records": len(manifest_records()),
        })

        protected = WORK / "protected"
        protected.mkdir()
        write_file = protected / "write.txt"
        truncate_file = protected / "truncate.txt"
        delete_file = protected / "delete.txt"
        rename_file = protected / "rename.txt"
        write_file.write_text("write-original", encoding="utf-8")
        truncate_file.write_text("truncate-original", encoding="utf-8")
        delete_file.write_text("delete-original", encoding="utf-8")
        rename_file.write_text("rename-original", encoding="utf-8")
        proc_native = current_process_native_image()

        with FilterClient(PROTECT_PORT) as client:
            client.access_clear()
            client.access_begin()
            client.access_add_rule(dos_to_native_path(str(protected)), directory=True)
            client.access_add_process(0, proc_native, permissions=ACCESS_PERM_ALL)
            client.access_commit()
            status = client.access_status()
            report["checks"].append({
                "name": "受保护规则已生效",
                "passed": status.get("enabled") == 1 and status.get("rule_count") == 1,
                "status": status,
            })

            with open(write_file, "wb") as handle:
                handle.write(b"write-new")
            with open(truncate_file, "r+b") as handle:
                handle.truncate(0)
            os.unlink(delete_file)
            os.replace(rename_file, protected / "renamed.txt")

            records = manifest_records()
            operations = sorted(record.get("operation") for record in records)
            report["checks"].append({
                "name": "受保护路径仅备份写入与截断（默认跳过删除/重命名）",
                "passed": operations == ["truncate", "write"],
                "operations": operations,
                "records": records,
            })
            by_operation = {record["operation"]: record for record in records}
            write_ok = "write" in by_operation and Path(
                by_operation["write"]["backup"]).read_bytes() == b"write-original"
            truncate_ok = "truncate" in by_operation and Path(
                by_operation["truncate"]["backup"]).read_bytes() == b"truncate-original"
            report["checks"].append({
                "name": "备份内容为变更前原文件",
                "passed": write_ok and truncate_ok,
            })
            report["checks"].append({
                "name": "删除/重命名未生成额外备份",
                "passed": not any(record.get("path") in (str(delete_file), str(rename_file))
                                  for record in records),
                "backup_count": len(records),
            })
            client.access_clear()

        # 清空规则后再次写入，不应再产生备份。
        before = len(manifest_records())
        with open(outside, "wb") as handle:
            handle.write(b"outside-after-clear")
        time.sleep(0.3)
        report["checks"].append({
            "name": "清空规则后不再触发备份",
            "passed": len(manifest_records()) == before,
            "before": before,
            "after": len(manifest_records()),
        })
        report["ok"] = all(check["passed"] for check in report["checks"])
        return 0 if report["ok"] else 1
    except Exception as exc:  # noqa: BLE001
        report["error"] = f"{type(exc).__name__}: {exc}"
        return 1
    finally:
        try:
            with FilterClient(PROTECT_PORT) as client:
                client.access_clear()
        except Exception:  # noqa: BLE001
            pass
        if broker is not None:
            try:
                out, err = broker.communicate(timeout=12)
            except Exception:  # noqa: BLE001
                broker.kill()
                out, err = broker.communicate(timeout=2)
            report["broker_returncode"] = broker.returncode
            report["broker_stdout"] = (out or "")[-2000:]
            report["broker_stderr"] = (err or "")[-2000:]
        REPORT_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2),
                               encoding="utf-8")
        print(json.dumps(report, ensure_ascii=False))
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

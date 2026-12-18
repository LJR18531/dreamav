"""真机探针：高置信判定联动 R0 精确进程阻止是否真的生效。

加载 DreamAVKernel 0.13.11，把一个受控副本加入 R0 进程阻止名单，然后尝试
启动它：进程创建应在 ``PsSetCreateProcessNotifyRoutineEx`` 中被拒绝。对照组为
原始系统程序，必须正常启动。结束后停止/删除探针服务并清理文件。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SERVICE = "DreamAVKernelProbeR0"


def _run(*args: str) -> tuple[int, str]:
    result = subprocess.run(args, capture_output=True, text=True, timeout=60)
    return result.returncode, (result.stdout or "") + (result.stderr or "")


def _create_service(sys_path: Path) -> tuple[bool, str]:
    code, output = _run("sc.exe", "create", SERVICE, "type=", "kernel",
                        "start=", "demand", f"binPath={sys_path}")
    if code != 0 and "183" not in output and "already exists" not in output.lower():
        return False, output
    code, output = _run("sc.exe", "start", SERVICE)
    return code == 0, output


def _delete_service() -> None:
    for _ in range(3):
        _run("sc.exe", "stop", SERVICE)
        code, output = _run("sc.exe", "delete", SERVICE)
        if code == 0 or "1060" in output:
            break
        time.sleep(0.5)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--driver", default=str(
        ROOT / "bin" / "x64" / "Release" / "DreamAVKernelPackage" / "DreamAVKernel.sys"))
    args = parser.parse_args()

    from dreamav.elevation import is_admin

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    result: dict[str, object] = {
        "ok": False, "started_at": datetime.now().astimezone().isoformat(),
        "checks": {}, "errors": [],
    }
    checks: dict[str, object] = result["checks"]  # type: ignore[assignment]
    errors: list[str] = result["errors"]  # type: ignore[assignment]

    source = Path(args.driver)
    target = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / f"{SERVICE}.sys"
    guard = None
    probe = Path(tempfile.gettempdir()) / "dreamav_r0_block_probe.exe"
    try:
        checks["admin"] = is_admin()
        if not checks["admin"]:
            errors.append("需要管理员权限")
            return 1
        if not source.is_file():
            errors.append(f"找不到驱动：{source}")
            return 1
        shutil.copy2(source, target)
        ok, output = _create_service(target)
        checks["service_start"] = {"ok": ok, "output": output[-1500:]}
        if not ok:
            errors.append("驱动服务启动失败")
            return 1
        time.sleep(0.8)

        from dreamav.guard.core import Guard

        guard = Guard({
            "file": False, "autostart": False, "process": False, "registry": False,
            "services": False, "tasks": False, "browser": False,
            "hardening": "off", "self_protection": False, "baseline_scan": False,
            "behavior_rules": False, "etw_ti": "off", "r0_block": True,
        }, data_dir=Path(tempfile.mkdtemp(prefix="dreamav-guard-r0-")),
            engine_factory=lambda: None)
        startup = guard.start()
        checks["guard_start"] = bool(startup.get("ok"))
        if not startup.get("ok"):
            errors.append(f"Guard 启动失败：{startup.get('error')}")
            return 1
        checks["r0_status"] = guard.status().get("r0_block")

        shutil.copy2(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "cmd.exe", probe)
        checks["block_added"] = guard._r0_block_image(str(probe))
        if not checks["block_added"]:
            errors.append("加入 R0 阻止名单失败")
        exit_code = None
        blocked_error = ""
        try:
            child = subprocess.Popen([str(probe), "/c", "exit", "0"],
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            exit_code = child.wait(timeout=10)
            blocked_error = "process started"
        except OSError as exc:
            blocked_error = f"{type(exc).__name__}: winerror={getattr(exc, 'winerror', '')} {exc}"
        checks["blocked_start"] = {"exit_code": exit_code, "error": blocked_error}
        if exit_code is not None:
            errors.append("被阻止的映像仍然成功启动")

        control = None
        try:
            control = subprocess.Popen(
                [str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "cmd.exe"),
                 "/c", "exit", "0"],
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            checks["control_exit_code"] = control.wait(timeout=10)
        except OSError as exc:
            checks["control_exit_code"] = None
            errors.append(f"对照组启动失败：{exc}")
        result["ok"] = not errors
        return 0 if result["ok"] else 1
    finally:
        if guard is not None:
            try:
                guard.stop()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Guard 停止异常：{type(exc).__name__}: {exc}")
        _delete_service()
        try:
            probe.unlink(missing_ok=True)
        except OSError as exc:
            errors.append(f"探针文件清理失败：{exc}")
        try:
            target.unlink(missing_ok=True)
        except OSError as exc:
            errors.append(f"驱动文件清理失败：{exc}")
        code, _output = _run("sc.exe", "query", SERVICE)
        checks["service_removed"] = code != 0 and not target.exists() and not probe.exists()
        result["finished_at"] = datetime.now().astimezone().isoformat()
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"ok": result["ok"], "errors": errors, "out": str(out_path)},
                         ensure_ascii=False))


if __name__ == "__main__":
    raise SystemExit(main())

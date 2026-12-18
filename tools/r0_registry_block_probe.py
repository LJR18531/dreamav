"""真机探针：系统加固注册表是否在 R0 写前被拒绝（不是事后回滚）。

加载 DreamAVKernel 0.13.11，Guard 以 ``r0_registry_block`` 启动，把 hardening
目标同步到驱动并切 block 模式。用一个**不同映像路径**的 Python 副本尝试写
IFEO 测试子键（不存在的映像名，安全）：

1. 策略前：写入成功（对照）；
2. 策略后：同一写入被内核拒绝（PermissionError / WinError 5）；
3. Guard 停止：恢复 monitor 模式并清空键规则，写入重新成功。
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
import winreg
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SERVICE = "DreamAVKernelProbeReg"
PROTECTED_KEY = r"SYSTEM\CurrentControlSet\Control\SafeBoot"
TEST_VALUE = "DreamAVProbeValue"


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


def _cleanup_key() -> None:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PROTECTED_KEY, 0,
                            winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
            winreg.DeleteValue(key, TEST_VALUE)
    except OSError:
        pass


def _value_exists() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PROTECTED_KEY, 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            winreg.QueryValueEx(key, TEST_VALUE)
            return True
    except OSError:
        return False


def _attempt(probe: Path) -> str:
    code, output = _run(str(probe), "add", f"HKLM\\{PROTECTED_KEY}",
                        "/v", TEST_VALUE, "/d", "dreamav-probe", "/f")
    text = (output or "").lower()
    if code == 0:
        return "OK"
    if "denied" in text or "拒绝访问" in text or "access is denied" in text:
        return "DENIED"
    return f"ERROR rc={code} {output.strip()[:200]}"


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
    probe = Path(tempfile.gettempdir()) / "dreamav_r0_registry_probe.exe"
    guard = None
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
        checks["service_start"] = {"ok": ok, "output": output[-1200:]}
        if not ok:
            errors.append("驱动服务启动失败")
            return 1
        time.sleep(0.8)
        shutil.copy2(Path(os.environ["SystemRoot"]) / "System32" / "reg.exe", probe)

        _cleanup_key()
        checks["before_policy"] = _attempt(probe)
        checks["before_value"] = _value_exists()
        _cleanup_key()
        if checks["before_policy"] != "OK":
            errors.append(f"策略前对照写入未成功：{checks['before_policy']}")

        from dreamav.guard.core import Guard

        guard = Guard({
            "file": False, "autostart": False, "process": False, "registry": False,
            "services": False, "tasks": False, "browser": False,
            "hardening": "off", "self_protection": False, "baseline_scan": False,
            "behavior_rules": False, "etw_ti": "off", "r0_registry_block": True,
        }, data_dir=Path(tempfile.mkdtemp(prefix="dreamav-guard-r0reg-")),
            engine_factory=lambda: None)
        startup = guard.start()
        checks["guard_start"] = bool(startup.get("ok"))
        checks["r0_registry"] = (startup.get("status") or {}).get("r0_registry")
        if not startup.get("ok"):
            errors.append(f"Guard 启动失败：{startup.get('error')}")
            return 1
        if not (checks["r0_registry"] or {}).get("added"):
            errors.append("没有同步任何注册表加固规则")

        checks["after_policy"] = _attempt(probe)
        checks["after_value"] = _value_exists()
        if checks["after_policy"] != "DENIED":
            errors.append(f"策略后写入未被拒绝：{checks['after_policy']}")
        if checks["after_value"]:
            errors.append("策略后测试值仍然写入成功")

        guard.stop()
        guard = None
        checks["after_stop"] = _attempt(probe)
        if checks["after_stop"] != "OK":
            errors.append(f"停止后写入未恢复：{checks['after_stop']}")
        result["ok"] = not errors
        return 0 if result["ok"] else 1
    finally:
        _cleanup_key()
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

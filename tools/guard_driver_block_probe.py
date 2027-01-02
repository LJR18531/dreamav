"""End-to-end probe: 漏洞驱动拦截（BYOVD）是否真的在内核拒绝驱动服务加载。

复现攻击路径：把 `.sys` 放到用户可写目录（或使用已知易受攻击驱动名），
通过注册表创建服务并写 `ImagePath`，再 `NtLoadDriver`。DreamAVKernel 的
注册表回调在 `ImagePath` 写入时拒绝，驱动镜像根本不会进入加载流程。

需要管理员 + test signing。探针使用独立服务名和独立注册表键，结束后删除，
不修改系统已有服务。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import winreg
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SERVICE = "DreamAVKernelProbe"
TEST_KEY = r"SYSTEM\CurrentControlSet\Services\DreamAVProbeBlocked"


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


def _write_image_path(path: str) -> str:
    """返回 ok / denied / other:<err>。"""
    try:
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, TEST_KEY, 0,
                                winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
            winreg.SetValueEx(key, "ImagePath", 0, winreg.REG_EXPAND_SZ, path)
        return "ok"
    except PermissionError:
        return "denied"
    except OSError as exc:
        return f"other:{exc.winerror}:{exc.strerror}"


def _delete_test_key() -> None:
    try:
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, TEST_KEY)
    except OSError:
        pass


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--driver", default=str(
        ROOT / "bin" / "x64" / "Release" / "DreamAVKernelPackage" / "DreamAVKernel.sys"))
    args = parser.parse_args()

    from dreamav.elevation import is_admin

    result: dict[str, object] = {
        "ok": False, "started_at": datetime.now().astimezone().isoformat(),
        "checks": {}, "errors": [],
    }
    checks: dict[str, object] = result["checks"]  # type: ignore[assignment]
    errors: list[str] = result["errors"]  # type: ignore[assignment]
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    source = Path(args.driver)
    target = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / f"{SERVICE}.sys"
    checks["admin"] = is_admin()
    checks["driver_source"] = str(source)
    checks["driver_target"] = str(target)
    if not checks["admin"]:
        errors.append("需要管理员权限")
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        return 1
    if not source.is_file():
        errors.append(f"找不到驱动：{source}；先运行 driver\\build.ps1")
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        return 1

    client = None
    guard = None
    try:
        shutil.copy2(source, target)
        ok, output = _create_service(target)
        checks["service_start"] = {"ok": ok, "output": output[-2000:]}
        if not ok:
            errors.append("驱动服务启动失败")
            return 1
        time.sleep(0.8)

        from dreamav.guard.vulnerable_driver import (
            BUILTIN_BLOCKED_DRIVERS,
            DEFAULT_ALLOWED_DRIVERS,
            VulnerableDriverGuard,
        )
        from dreamav.r0.client import R0Client

        client = R0Client().open()
        checks["version"] = client.version()
        if not checks["version"].get("driver_block"):
            errors.append("驱动版本不支持 driver_block（需要 0.13.11）")
            return 1

        _delete_test_key()
        checks["before_policy_userdir"] = _write_image_path(r"C:\Windows\Temp\vulnprobe.sys")
        _delete_test_key()
        if checks["before_policy_userdir"] != "ok":
            errors.append(f"策略开启前的对照写入未成功：{checks['before_policy_userdir']}")

        guard = VulnerableDriverGuard(client=client, enabled=True)
        checks["policy"] = guard.apply()
        checks["blocked_names"] = list(BUILTIN_BLOCKED_DRIVERS)[:8]
        checks["allowed_names"] = list(DEFAULT_ALLOWED_DRIVERS)

        checks["userdir_imagepath"] = _write_image_path(r"C:\Windows\Temp\vulnprobe.sys")
        _delete_test_key()
        checks["blocklisted_name"] = _write_image_path(r"System32\drivers\dbutil_2_3.sys")
        _delete_test_key()
        checks["legit_driver_path"] = _write_image_path(r"System32\drivers\legitprobe.sys")
        _delete_test_key()

        guard.set_allow(["dbutil_2_3.sys"])
        checks["allowlisted_name"] = _write_image_path(r"System32\drivers\dbutil_2_3.sys")
        _delete_test_key()

        checks["blocked_events"] = [
            item for item in (client.drain_events() or [])
            if item.get("action") == "blocked"]
        checks["driver_policy_status"] = client.driver_policy()

        if checks["userdir_imagepath"] != "denied":
            errors.append("用户可写目录的 ImagePath 未被拒绝")
        if checks["blocklisted_name"] != "denied":
            errors.append("名单内驱动的 ImagePath 未被拒绝")
        if checks["legit_driver_path"] != "ok":
            errors.append("正常 System32\\drivers 路径被误拦")
        if checks["allowlisted_name"] != "ok":
            errors.append("例外驱动未被放行")
        if int(checks["driver_policy_status"].get("blocked_loads") or 0) < 2:
            errors.append("驱动拦截计数没有增加")
        result["ok"] = not errors
        return 0 if result["ok"] else 1
    finally:
        _delete_test_key()
        if guard is not None:
            try:
                guard.clear()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"清理驱动策略失败：{type(exc).__name__}: {exc}")
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
        _delete_service()
        try:
            target.unlink(missing_ok=True)
        except OSError as exc:
            errors.append(f"清理驱动文件失败：{exc}")
        code, _output = _run("sc.exe", "query", SERVICE)
        checks["service_removed"] = code != 0 and not target.exists()
        result["finished_at"] = datetime.now().astimezone().isoformat()
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"ok": result["ok"], "errors": errors, "out": str(out_path)},
                         ensure_ascii=False))


if __name__ == "__main__":
    raise SystemExit(main())

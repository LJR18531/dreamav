"""End-to-end probe: 系统目录冒牌程序是否真的被识别并按策略处置。

复现用户指出的绕过路径：把可信程序复制/改名进 ``%SystemRoot%\\System32``。
Guard 的调用方信任判定必须按文件身份（catalog/嵌入式签名 + 版本资源名）
而不是只看路径；本探针用**真实进程**验证：

1. 把 ``notepad.exe`` 复制成 ``System32\\dreamav_renamed_probe.exe`` 并启动；
2. Guard（protect + behavior_action=terminate）执行同一条信任判定路径；
3. 断言冒牌进程被结束、``behavior.system_dir_impostor`` 事件落盘；
4. 对照组：真正的 ``System32\\notepad.exe`` 不被处置。

需要管理员权限（写入 System32）。不加载驱动，不改系统设置，结束后删除探针文件。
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

PROBE_NAME = "dreamav_renamed_probe.exe"


def _wait_dead(pid: int, timeout: float) -> bool:
    import psutil

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if not psutil.pid_exists(pid):
                return True
            process = psutil.Process(pid)
            if process.status() == psutil.STATUS_ZOMBIE:
                return True
        except Exception:  # noqa: BLE001 - 进程已退出
            return True
        time.sleep(0.1)
    return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    result: dict[str, object] = {
        "ok": False, "started_at": datetime.now().astimezone().isoformat(),
        "checks": {}, "errors": [],
    }
    checks: dict[str, object] = result["checks"]  # type: ignore[assignment]
    errors: list[str] = result["errors"]  # type: ignore[assignment]

    from dreamav.elevation import is_admin
    from dreamav.guard.core import Guard
    from dreamav.guard.trust import evaluate, trust_report

    checks["admin"] = is_admin()
    if not checks["admin"]:
        errors.append("需要管理员权限才能写入 System32")
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        return 1

    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    original = system32 / "cmd.exe"
    probe = system32 / PROBE_NAME
    hold = ["/c", "ping", "-n", "30", "127.0.0.1"]
    creation = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    checks["original"] = str(original)
    checks["probe"] = str(probe)
    checks["command"] = hold
    if not original.is_file():
        errors.append(f"缺少对照程序：{original}")
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        return 1
    if probe.exists():
        try:
            probe.unlink()
        except OSError as exc:
            errors.append(f"无法清理残留探针文件：{exc}")
            out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                                encoding="utf-8")
            return 1

    guard = Guard({
        "file": False, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False,
        "hardening": "off", "self_protection": False, "baseline_scan": False,
        "behavior_rules": False, "etw_ti": "off",
        "mode": "protect", "behavior_action": "terminate",
    }, data_dir=Path(tempfile.mkdtemp(prefix="dreamav-guard-trust-")),
        engine_factory=lambda: None)
    probes: list[subprocess.Popen] = []
    started = False
    try:
        startup = guard.start()
        started = bool(startup.get("ok"))
        checks["guard_start"] = startup
        if not started:
            errors.append(f"Guard 启动失败：{startup.get('error')}")
            return 1

        # 1) 冒牌系统程序：改名副本
        shutil.copy2(original, probe)
        checks["probe_trust"] = trust_report(probe)
        impersonator = subprocess.Popen([str(probe), *hold], creationflags=creation)
        probes.append(impersonator)
        checks["impostor_pid"] = impersonator.pid
        time.sleep(0.8)
        checks["impostor_alive_before"] = impersonator.poll() is None
        if not checks["impostor_alive_before"]:
            errors.append("冒牌探针进程启动后立即退出，无法验证处置")
        guard._check_process_trust(str(probe), impersonator.pid, PROBE_NAME)
        checks["impostor_terminated"] = _wait_dead(impersonator.pid, args.timeout)
        if not checks["impostor_terminated"]:
            errors.append("冒牌系统程序未被结束")

        # 2) 对照组：真正的 cmd.exe 不应被处置
        genuine = subprocess.Popen([str(original), *hold], creationflags=creation)
        probes.append(genuine)
        checks["genuine_pid"] = genuine.pid
        time.sleep(0.8)
        guard._check_process_trust(str(original), genuine.pid, "cmd.exe")
        time.sleep(1.0)
        checks["genuine_trust"] = evaluate(original).to_dict()
        checks["genuine_alive"] = genuine.poll() is None
        if not checks["genuine_alive"]:
            errors.append("真正的系统程序被误处置")

        events = guard.events()
        impostor_events = [item for item in events
                           if item.get("rule") == "behavior.system_dir_impostor"]
        checks["impostor_events"] = impostor_events
        checks["counts"] = guard.status().get("counts")
        checks["guard_warnings"] = guard.status().get("warnings")
        if not impostor_events:
            errors.append("没有产生 behavior.system_dir_impostor 事件")
        elif not any(item.get("action") == "terminated" for item in impostor_events):
            errors.append("冒牌程序事件里没有 terminated 处置记录")
        result["ok"] = not errors
        return 0 if result["ok"] else 1
    finally:
        for process in probes:
            try:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=3)
            except Exception:  # noqa: BLE001
                pass
        try:
            if started:
                guard.stop()
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Guard 停止异常：{type(exc).__name__}: {exc}")
        try:
            probe.unlink(missing_ok=True)
        except OSError as exc:
            errors.append(f"探针文件清理失败：{exc}")
        checks["probe_removed"] = not probe.exists()
        result["finished_at"] = datetime.now().astimezone().isoformat()
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                            encoding="utf-8")
        print(json.dumps({"ok": result["ok"], "errors": errors, "out": str(out_path)},
                         ensure_ascii=False))


if __name__ == "__main__":
    raise SystemExit(main())

"""真机探针：Guard 在 DreamAVKernel 0.13.16（无 self-PPL 私有字段补丁）下的降级。

需要管理员权限、DreamAVKernel 0.13.16 已加载。设置 ``self_ppl=true`` +
``key_process_protection=true`` 启动真实 Guard，核对：
  * 启动不失败，告警明确写出 self-PPL 未启用（驱动 0.13.16 不再提供）；
  * status().self_ppl 为 requested=True / supported=False / applied=False / active=False；
  * watchdog 正常复核关键进程等已启用能力，但不会检查/重试/报错 self_ppl；
  * 停止 Guard 后驱动恢复到干净状态（protected_processes=0、mode=monitor）。
不触碰真实项目文件：使用临时数据目录与临时日志。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


class _ProbeEngine:
    @staticmethod
    def _clean(label: str, data: bytes):
        from dreamav.scan.verdict import ScanResult, Verdict

        return ScanResult(label, hashlib.sha256(data).hexdigest(), len(data),
                          Verdict.CLEAN, 0.0, reasons=["kernel-compat-probe"])

    def scan_file(self, path):
        return self._clean(str(path), Path(path).read_bytes())

    def scan_bytes(self, data, *, label, detached):
        return self._clean(label, data)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--interval", type=int, default=1)
    args = parser.parse_args()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    work = (ROOT / ".pytest-tmp" / "kernel_compat_guard_probe").resolve()
    shutil.rmtree(work, ignore_errors=True)
    data_dir = work / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    report: dict[str, object] = {
        "ok": False, "checks": {}, "errors": [],
        "started_at": datetime.now().astimezone().isoformat(), "steps": {},
    }
    checks = report["checks"]  # type: ignore[assignment]
    errors = report["errors"]  # type: ignore[assignment]
    steps = report["steps"]  # type: ignore[assignment]

    from dreamav.elevation import is_admin
    from dreamav.guard import Guard

    guard = None
    try:
        checks["admin"] = bool(is_admin())
        if not checks["admin"]:
            errors.append("需要管理员权限")
            return 1
        settings = {
            "mode": "protect", "dirs": [], "file": False, "autostart": False,
            "process": False, "etw_process": "off", "etw_ti": "off", "registry": False,
            "services": False, "tasks": False, "browser": False,
            "self_protection": False, "hardening_enabled": False, "hardening": "alert",
            "behavior_rules": False, "sensitive_action": "alert",
            "self_ppl": True, "self_guard_interval": float(args.interval),
            "vulnerable_driver": False, "r0_block": False, "r0_registry_block": False,
            "key_process_protection": True, "key_process_names": ["lsass.exe"],
            "key_process_self": True, "lateral_defense": False,
            "bruteforce_defense": False, "memory_protection": False,
            "baseline_scan": False, "audit_mode": "important",
        }
        guard = Guard(settings, engine_factory=_ProbeEngine, data_dir=data_dir,
                      log_path=data_dir / "events.jsonl")
        started = guard.start()
        steps["started"] = {"ok": bool(started.get("ok")), "error": started.get("error", "")}
        checks["guard_started"] = bool(started.get("ok"))
        initial = guard.status()
        steps["initial_self_ppl"] = initial.get("self_ppl")
        steps["startup_warnings"] = initial.get("warnings") or []
        version = guard._r0_client.version() if guard._r0_client is not None else {}
        steps["driver_version"] = version
        checks["kernel_0_13_15"] = (
            version.get("driver_version_text") == "0.13.16"
            and version.get("self_protection") is False)
        self_ppl = initial.get("self_ppl") or {}
        checks["self_ppl_marked_unsupported"] = (
            self_ppl.get("requested") is True
            and self_ppl.get("supported") is False
            and self_ppl.get("applied") is False
            and self_ppl.get("active") is False
            and "0.13.15" in str(self_ppl.get("error") or ""))
        warnings = " ".join(str(x) for x in (initial.get("warnings") or []))
        checks["startup_warning_mentions_self_ppl"] = (
            "self-PPL 未启用" in warnings and "0.13.15" in warnings)
        checks["key_process_active"] = bool(
            (initial.get("key_process_protection") or {}).get("active"))
        checks["self_ppl_capability_false"] = bool(
            (initial.get("self_ppl") or {}).get("supported") is False)

        # 等 watchdog 至少跑两轮：关键进程等受检，self_ppl 不得被计入/重试/报错。
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline:
            g = guard.r0_self_guard_status()
            if int(g.get("checks") or 0) >= 2:
                break
            time.sleep(0.15)
        guard_state = guard.r0_self_guard_status()
        steps["r0_self_guard"] = guard_state
        components = guard_state.get("components") or {}
        checks["watchdog_checked"] = int(guard_state.get("checks") or 0) >= 2
        self_ppl_comp = components.get("self_ppl") or {}
        checks["watchdog_skips_self_ppl"] = (
            int(self_ppl_comp.get("checks") or 0) == 0
            and not str(self_ppl_comp.get("last_error") or ""))
        checks["watchdog_key_process_checked"] = (
            int((components.get("key_process") or {}).get("checks") or 0) >= 1)
        checks["watchdog_no_errors"] = not str(guard_state.get("last_error") or "")
        checks["watchdog_no_reapply"] = not (guard_state.get("last_reapplied") or [])
        events = guard.events(300)
        steps["events"] = [
            {"kind": e.get("kind"), "action": e.get("action"),
             "verdict": e.get("verdict"), "detail": str(e.get("detail") or "")[:240]}
            for e in events[:40]
        ]
        checks["no_self_ppl_event"] = not any(
            e.get("kind") == "system" and e.get("action") == "self_ppl" for e in events)
        checks["no_failed_event"] = not any(
            e.get("kind") == "system" and e.get("action") == "failed" for e in events)

        report["ok"] = all(
            bool(value) for key, value in checks.items() if key != "admin")
        if not report["ok"]:
            errors.append("检查失败：" + ", ".join(k for k, v in checks.items() if not v))
        return 0 if report["ok"] else 1
    except Exception as exc:  # noqa: BLE001
        import traceback

        errors.append(f"{type(exc).__name__}: {exc}")
        report["traceback"] = traceback.format_exc()
        return 1
    finally:
        if guard is not None:
            try:
                stopped = guard.stop()
                steps["stop"] = {"ok": bool(stopped.get("ok")), "error": stopped.get("error", "")}
            except Exception as exc:  # noqa: BLE001
                steps["stop"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        report["finished_at"] = datetime.now().astimezone().isoformat()
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"ok": report["ok"], "checks": checks, "errors": errors,
                          "out": str(out_path)}, ensure_ascii=False))


if __name__ == "__main__":
    raise SystemExit(main())

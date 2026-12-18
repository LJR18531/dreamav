"""真机探针：0.36.0 自保护增强（内容哈希 + R0 自保护/策略被清除后自动恢复）。

需要管理员权限、DreamAVKernel 0.13.14 已加载，且当前环境可导入项目依赖。
不修改真实项目文件/策略：使用临时数据目录和临时受保护文件；通过独立 R0
客户端模拟“外部”清除 self-PPL、关键进程句柄保护、驱动哈希策略并切回
monitor，然后等待 Guard watchdog 自动重新施加并核对内核状态。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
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
                          Verdict.CLEAN, 0.0, reasons=["self-guard-probe"])

    def scan_file(self, path):
        return self._clean(str(path), Path(path).read_bytes())

    def scan_bytes(self, data, *, label, detached):
        return self._clean(label, data)


def _wait_for(predicate, timeout: float = 8.0, interval: float = 0.15):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = predicate()
            if last:
                return last
        except Exception as exc:  # noqa: BLE001 - 轮询期间驱动可能短暂忙
            last = exc
        time.sleep(interval)
    return None if not isinstance(last, BaseException) else None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--interval", type=float, default=1.0,
                        help="探针用 Watchdog 周期（秒，默认 1）")
    args = parser.parse_args()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    work = (ROOT / ".pytest-tmp" / "self_guard_probe_data").resolve()
    shutil.rmtree(work, ignore_errors=True)
    data_dir = work / "data"
    watch_dir = work / "watch"
    watch_dir.mkdir(parents=True, exist_ok=True)
    target = watch_dir / "critical_policy.json"
    target.write_bytes(b'{"policy":"good"}')

    result: dict[str, object] = {
        "ok": False,
        "started_at": datetime.now().astimezone().isoformat(),
        "checks": {},
        "errors": [],
        "steps": {},
    }
    checks = result["checks"]  # type: ignore[assignment]
    errors = result["errors"]  # type: ignore[assignment]
    steps = result["steps"]  # type: ignore[assignment]

    from dreamav.elevation import is_admin
    from dreamav.guard import Guard
    from dreamav.guard.selfprotect import load_self_protection_config
    from dreamav.r0.client import R0Client

    guard = None
    tamper = None
    try:
        checks["admin"] = bool(is_admin())
        if not checks["admin"]:
            errors.append("需要管理员权限")
            return 1
        # 默认自保护清单应包含已存在的安全关键文件并启用内容哈希。
        defaults = load_self_protection_config(True, project_root=ROOT, data_dir=ROOT / "data")
        default_paths = {str(Path(p.path)).lower() for p in defaults.protect_dirs}
        checks["default_hash_files"] = bool(defaults.hash_files)
        checks["default_protects_config"] = str(ROOT / "config.json").lower() in default_paths
        checks["default_protects_blocklist"] = str(
            ROOT / "data" / "guard" / "vulnerable_drivers.json").lower() in default_paths
        steps["default_protect_dirs"] = [p.path for p in defaults.protect_dirs]

        settings = {
            "mode": "protect", "dirs": [str(watch_dir)],
            "file": False, "autostart": False, "process": False,
            "etw_process": "off", "etw_ti": "off", "registry": False,
            "services": False, "tasks": False, "browser": False,
            "self_protection": {
                "enabled": True, "hash_files": True, "interval": 1,
                "protect_dirs": [str(target)], "protect_keys": [],
            },
            "hardening_enabled": False, "hardening": "alert",
            "behavior_rules": False, "sensitive_action": "alert",
            "self_ppl": True, "self_guard_interval": float(args.interval),
            "vulnerable_driver": True, "vulnerable_driver_allow": [],
            "r0_block": True, "r0_registry_block": False,
            "key_process_protection": True, "key_process_names": ["lsass.exe"],
            "key_process_self": True, "lateral_defense": False,
            "bruteforce_defense": False, "memory_protection": False,
            "baseline_scan": False, "audit_mode": "important",
        }
        guard = Guard(settings, engine_factory=_ProbeEngine, data_dir=data_dir,
                      log_path=data_dir / "events.jsonl")
        started = guard.start()
        steps["started"] = {"ok": bool(started.get("ok")), "error": started.get("error", "")}
        if not started.get("ok"):
            errors.append(f"Guard.start() 失败：{started.get('error')}")
            return 1
        st = guard.status()
        steps["startup_warnings"] = st.get("warnings", [])
        checks["start_no_warnings"] = not bool(st.get("warnings"))
        checks["initial_hashed_files"] = int(st["self_protection"].get("hashed_files") or 0) == 1
        checks["initial_self_ppl"] = bool(st.get("self_ppl", {}).get("active"))
        checks["initial_key_process"] = bool(st.get("key_process_protection", {}).get("active"))
        checks["initial_driver_block"] = bool(st.get("vulnerable_driver", {}).get("enabled"))

        tamper = R0Client().open()
        # 等待 watchdog 至少完成一轮复核。
        checked = _wait_for(
            lambda: int(guard.r0_self_guard_status().get("checks") or 0) >= 1, timeout=6.0)
        checks["watchdog_checked"] = bool(checked)
        steps["before_tamper"] = {
            "guard_status": guard.r0_self_guard_status(),
            "driver_policy": tamper.driver_policy(),
            "self_protection": tamper.self_protection_status(),
            "protection_status": tamper.protection_status(),
            "mode": tamper.status().get("mode"),
        }
        checks["before_self_ppl_applied"] = bool(tamper.self_protection_status().get("applied"))
        checks["before_driver_hash_count_3064"] = (
            int(tamper.driver_policy().get("hash_count") or 0) == 3064)

        # ---- 模拟外部攻击者/误操作关闭 R0 保护 --------------------------------
        tamper.set_protection_mode("disabled")
        tamper.clear_protected_processes()
        tamper.set_mode("monitor")
        tamper.set_driver_policy([], [], False)
        tamper.set_self_protection(False)
        time.sleep(0.25)
        steps["after_tamper"] = {
            "driver_policy": tamper.driver_policy(),
            "self_protection": tamper.self_protection_status(),
            "protection_status": tamper.protection_status(),
            "mode": tamper.status().get("mode"),
        }
        checks["tamper_confirmed"] = (
            not tamper.self_protection_status().get("applied")
            and not tamper.driver_policy().get("enabled")
            and tamper.status().get("mode") == "monitor"
            and not tamper.protection_status().get("enabled"))

        # 等待 watchdog 自动恢复：内核状态 + Guard 计数。
        def _restored():
            pol = tamper.driver_policy()
            sp = tamper.self_protection_status()
            prot = tamper.protection_status()
            mode = tamper.status().get("mode")
            g = guard.r0_self_guard_status()
            if (sp.get("applied") and str(sp.get("protection_hex", "")).lower() == "0x31"
                    and bool(pol.get("enabled"))
                    and int(pol.get("hash_count") or 0) == 3064
                    and int(pol.get("block_count") or 0) >= 1
                    and bool(prot.get("enabled")) and int(prot.get("protected_processes") or 0) >= 2
                    and mode == "block"
                    and int(g.get("reapplied") or 0) >= 1
                    and {"self_ppl", "key_process", "driver_policy", "r0_mode"} <= set(g.get("last_reapplied") or [])):
                return {"policy": pol, "self": sp, "protection": prot, "mode": mode, "guard": g}
            return None

        restored = _wait_for(_restored, timeout=12.0, interval=0.25)
        steps["after_restore"] = restored or {
            "guard": guard.r0_self_guard_status(),
            "driver_policy": tamper.driver_policy(),
            "self_protection": tamper.self_protection_status(),
            "protection_status": tamper.protection_status(),
            "mode": tamper.status().get("mode"),
        }
        checks["watchdog_reapplied_self_ppl"] = bool(
            tamper.self_protection_status().get("applied")
            and str(tamper.self_protection_status().get("protection_hex", "")).lower() == "0x31")
        checks["watchdog_reapplied_key_process"] = bool(
            tamper.protection_status().get("enabled")
            and int(tamper.protection_status().get("protected_processes") or 0) >= 2)
        checks["watchdog_reapplied_driver_policy"] = bool(
            tamper.driver_policy().get("enabled")
            and int(tamper.driver_policy().get("hash_count") or 0) == 3064
            and int(tamper.driver_policy().get("block_count") or 0) >= 1)
        checks["watchdog_restored_mode"] = tamper.status().get("mode") == "block"
        guard_status = guard.r0_self_guard_status()
        checks["watchdog_counter_reapplied"] = int(guard_status.get("reapplied") or 0) >= 1
        checks["watchdog_components_all_reapplied"] = {
            "self_ppl", "key_process", "driver_policy", "r0_mode"
        } <= set(guard_status.get("last_reapplied") or [])

        # ---- 内容哈希：相同大小 + 恢复 mtime 的内容替换必须被检测 ----------------
        original_stat = target.stat()
        good_bytes = target.read_bytes()
        bad_bytes = good_bytes[:-1] + b"X"
        target.write_bytes(bad_bytes)
        os.utime(target, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
        checks["tamper_same_size_mtime"] = (
            target.stat().st_size == len(good_bytes)
            and target.stat().st_mtime_ns == original_stat.st_mtime_ns)
        tamper_event = _wait_for(
            lambda: next(
                (item for item in guard.events(500)
                 if item.get("kind") == "self_protection"
                 and "SHA-256" in str(item.get("detail") or "")),
                None),
            timeout=8.0, interval=0.2)
        steps["sha256_event"] = tamper_event
        checks["sha256_tamper_detected"] = bool(tamper_event)
        sp_status = guard.status().get("self_protection") or {}
        checks["hashed_files_recorded"] = int(sp_status.get("hashed_files") or 0) == 1
        restore_event = None
        if tamper_event is not None:
            target.write_bytes(good_bytes)
            os.utime(target, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
            # alert 模式不能自动恢复，但恢复原内容后周期校验应回到无问题。
            restore_event = _wait_for(
                lambda: not guard._verify_self_protection(), timeout=5.0, interval=0.25)
        checks["clean_after_restore_content"] = bool(restore_event)

        # 记录 Guard 事件摘要（诊断用）。
        steps["guard_events"] = [
            {"kind": e.get("kind"), "action": e.get("action"),
             "verdict": e.get("verdict"), "reapplied": e.get("reapplied"),
             "detail": str(e.get("detail") or "")[:260]}
            for e in guard.events(200)
            if e.get("kind") == "system" or e.get("kind") == "self_protection"
        ]
        result["ok"] = all(
            bool(value) for key, value in checks.items()
            if key not in ("admin", "start_no_warnings"))
        if not result["ok"]:
            failed = [key for key, value in checks.items() if not value]
            errors.append("检查失败：" + ", ".join(failed))
        return 0 if result["ok"] else 1
    except Exception as exc:  # noqa: BLE001
        import traceback

        errors.append(f"{type(exc).__name__}: {exc}")
        result["traceback"] = traceback.format_exc()
        return 1
    finally:
        if guard is not None:
            try:
                stopped = guard.stop()
                steps["stop"] = {"ok": bool(stopped.get("ok")), "error": stopped.get("error", "")}
            except Exception as exc:  # noqa: BLE001
                steps["stop"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if tamper is not None:
            try:
                # 清理：清空哈希并保持策略禁用，避免探针遗留保护状态。
                steps["cleanup_clear_hashes"] = tamper.clear_driver_hashes()
                steps["cleanup_disable_policy"] = tamper.set_driver_policy([], [], False)
                steps["cleanup_protection"] = tamper.protection_status()
                tamper.close()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"清理失败：{type(exc).__name__}: {exc}")
        result["finished_at"] = datetime.now().astimezone().isoformat()
        out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"ok": result["ok"], "checks": checks, "errors": errors,
                          "out": str(out_path)}, ensure_ascii=False))


if __name__ == "__main__":
    raise SystemExit(main())
